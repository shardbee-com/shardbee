"""Opt-in paid-seeding integration for `shardbee seedbox --earn`."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import os
import re
import stat
import sys
import time
from collections.abc import AsyncIterator, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, Self
from urllib.parse import urlsplit

from shardbee import evm, manifest, safety
from shardbee.bounty import donate_recipe
from shardbee.bounty import events as b_ev
from shardbee.constants import ShardBeePaths
from shardbee.donations.common import RPC_ENV_BY_CHAIN, WorkerLock
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair, encode_nsec
from shardbee.seedbox import SeedboxMountError, parse_forbidden_bt_ips
from shardbee.store import Store
from shardbee.torrent.profile import TorrentMeta, parse_torrent

if TYPE_CHECKING:
    from shardbee.seedbox import Seedbox

_KEY_UNSAFE = "error: earning key is invalid or has unsafe permissions; refusing to replace it"
_KEY_MISSING = (
    "error: earning key is missing but earning state exists; refusing to create a new key"
)


class SeedboxEarnError(ValueError):
    """Configuration or state error for `shardbee seedbox --earn`."""


class EarnBackend(Protocol):
    def list_eligible_btmhs(self) -> set[str]: ...
    def is_still_eligible(self, btmh: str) -> bool: ...
    async def resolve_release(
        self, offer: dict[str, Any], *, require_pieces: bool = False
    ) -> tuple[dict[str, Any], TorrentMeta, Path]: ...
    def approve_enrollment(
        self, bounty_id: str, offer: dict[str, Any], pubkey_hex: str
    ) -> tuple[bool, str]: ...
    def withdraw(self, bounty_id: str) -> None: ...


_LDH_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def _is_valid_hostname(host: str) -> bool:
    h = host.removesuffix(".")
    if not h or len(h) > 253:
        return False
    labels = h.split(".")
    return all(_LDH_LABEL_RE.fullmatch(lbl) for lbl in labels) and not labels[-1].isdigit()


def _is_valid_rpc_url(raw_url: str, *, allow_loopback: bool) -> bool:
    if not raw_url or any(ch.isspace() or ord(ch) < 0x20 for ch in raw_url):
        return False
    try:
        p = urlsplit(raw_url)
        port = p.port
    except ValueError:
        return False
    scheme = p.scheme.lower()
    host_part = p.netloc.rsplit("@", 1)[-1]
    if (
        not p.hostname
        or p.username is not None
        or p.password is not None
        or host_part.endswith(":")
        or (port is not None and not (1 <= port <= 65535))
        or scheme not in ("https", "http")
    ):
        return False
    try:
        ip = ipaddress.ip_address(p.hostname)
    except ValueError:
        if host_part.startswith("["):
            return False
        low = p.hostname.lower()
        if not _is_valid_hostname(low):
            return False
        base = low.removesuffix(".")
        local = base in ("localhost", "localhost.localdomain") or base.endswith(".localhost")
        return scheme == "https" and (allow_loopback or not local)
    eff = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    if eff.is_loopback:
        return allow_loopback
    if scheme != "https":
        return False
    with contextlib.suppress(safety.SSRFError):
        safety.check_ip_allowed(eff, allow_loopback=False)
        return True
    return False


def _listen_ports(spec: str) -> set[int]:
    ports: set[int] = set()
    for tok in (s.strip() for s in (spec or "").split(",")):
        ps = (
            tok[i + 2 :]
            if tok.startswith("[") and (i := tok.find("]:")) > 0
            else (tok.rsplit(":", 1)[1] if tok.count(":") == 1 else "")
        )
        if ps.isdigit():
            ports.add(int(ps))
    return ports


def _stat_ok(st: os.stat_result, uid: int) -> bool:
    return stat.S_ISREG(st.st_mode) and st.st_uid == uid and (stat.S_IMODE(st.st_mode) & 0o077) == 0


def _load_or_create_key(key_path: Path, db_path: Path) -> KeyPair:
    nf = getattr(os, "O_NOFOLLOW", 0)
    try:
        st_info = os.lstat(key_path)
    except FileNotFoundError:
        if db_path.exists() or db_path.is_symlink():
            raise SeedboxEarnError(_KEY_MISSING) from None
        kp = KeyPair.generate()
        try:
            fd = os.open(str(key_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | nf, 0o600)
            with os.fdopen(fd, "wb") as fh:
                os.fchmod(fh.fileno(), 0o600)
                fh.write((encode_nsec(kp.seckey.hex()) + "\n").encode("ascii"))
                fh.flush()
                os.fsync(fh.fileno())
            return kp
        except OSError:
            raise SeedboxEarnError(_KEY_UNSAFE) from None
    except OSError:
        raise SeedboxEarnError(_KEY_UNSAFE) from None

    uid = os.getuid()
    if not _stat_ok(st_info, uid):
        raise SeedboxEarnError(_KEY_UNSAFE)
    try:
        with os.fdopen(os.open(str(key_path), os.O_RDONLY | nf), "rb") as fh:
            if not _stat_ok(os.fstat(fh.fileno()), uid):
                raise SeedboxEarnError(_KEY_UNSAFE)
            text = fh.read(4096).decode("utf-8").strip()
        if not text:
            raise SeedboxEarnError(_KEY_UNSAFE)
        return KeyPair.from_nsec(text)
    except (OSError, UnicodeDecodeError, ValueError):
        raise SeedboxEarnError(_KEY_UNSAFE) from None


def _validate_config(a: argparse.Namespace, *, relays: Sequence[str]) -> tuple[str, int, str, bool]:
    if getattr(a, "once", False):
        raise SeedboxEarnError("error: --earn cannot be used with --once")
    if getattr(a, "allow_primary_ip", False):
        raise SeedboxEarnError("error: --earn cannot be used with --allow-primary-ip")
    max_b = 25 if (rm := getattr(a, "max_bounties", None)) is None else int(rm)
    if max_b < 1:
        raise SeedboxEarnError("error: --max-bounties must be >= 1")
    raw_pay = getattr(a, "payout_address", None)
    if not isinstance(raw_pay, str) or not raw_pay.strip():
        raise SeedboxEarnError("error: --earn requires --payout-address <0x...>")
    try:
        payout = evm.normalize_evm_address(raw_pay, require_checksum_if_mixed=True)
    except ValueError:
        raise SeedboxEarnError(
            "error: invalid --payout-address: expected a 0x EVM address with a valid checksum"
        ) from None
    if evm.is_zero_address(payout):
        raise SeedboxEarnError("error: --payout-address must not be the zero address")
    if payout.lower() == evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower():
        raise SeedboxEarnError("error: --payout-address must not be the escrow contract")
    raw_ep = getattr(a, "endpoint", None)
    if not isinstance(raw_ep, str) or not raw_ep.strip():
        raise SeedboxEarnError("error: --earn requires --endpoint <ip:port>")
    try:
        ep_host, ep_port = b_ev.parse_endpoint(raw_ep.strip())
    except (b_ev.BountyEventError, ValueError):
        raise SeedboxEarnError("error: invalid --endpoint: expected <public-ipv4>:<port>") from None
    ep_ip = ipaddress.ip_address(ep_host)
    if isinstance(ep_ip, ipaddress.IPv6Address):
        raise SeedboxEarnError("error: --endpoint must be IPv4; verifiers do not probe IPv6")
    allow_lb = bool(getattr(a, "allow_loopback", False))
    try:
        safety.check_ip_allowed(ep_ip, allow_loopback=allow_lb)
    except safety.SSRFError:
        raise SeedboxEarnError("error: --endpoint must be a public IP address") from None
    if ep_host in parse_forbidden_bt_ips(getattr(a, "forbid_bt_ip", None) or ()):
        raise SeedboxEarnError("error: --endpoint is a forbidden primary IP")
    rpcs = [(e, v) for e in RPC_ENV_BY_CHAIN.values() if (v := os.environ.get(e, "").strip())]
    if not rpcs:
        raise SeedboxEarnError(
            "error: --earn requires SHARDBEE_RPC_BASE, SHARDBEE_RPC_ARBITRUM "
            "or SHARDBEE_RPC_POLYGON in the environment"
        )
    for env, raw_url in rpcs:
        if not _is_valid_rpc_url(raw_url, allow_loopback=allow_lb):
            raise SeedboxEarnError(f"error: invalid RPC URL in {env}")
    if not relays:
        raise SeedboxEarnError("error: --earn requires at least one relay")
    try:
        donate_recipe.resolve_donation_publisher()
        donate_recipe.resolve_public_verifiers()
    except donate_recipe.PublicVerifierConfigError:
        raise SeedboxEarnError(
            "error: --earn requires a configured donation publisher and public verifiers"
        ) from None
    mismatch = ep_port not in _listen_ports(str(getattr(a, "bt_listen", "") or ""))
    return f"{ep_host}:{ep_port}", max_b, payout, mismatch


class SeedboxEarner:
    """Lifecycle, identity, eligibility, and watcher supervisor for `shardbee seedbox --earn`."""

    @classmethod
    def open(
        cls,
        a: argparse.Namespace,
        *,
        relays: Sequence[str],
        state_dir: Path,
        poll_interval_s: float = 2.0,
        enroll_interval_s: float = 60.0,
    ) -> SeedboxEarner:
        relays_t = tuple(relays)
        endpoint, max_b, payout, mismatch = _validate_config(a, relays=relays_t)
        earn_dir = Path(state_dir) / "earn"
        earn_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(earn_dir, 0o700)
        lock = WorkerLock(earn_dir / ".lock")
        try:
            lock.acquire()
        except RuntimeError:
            raise SeedboxEarnError(
                "error: another process is using the earning state directory"
            ) from None
        store: Store | None = None
        try:
            db_path = earn_dir / "index.sqlite3"
            kp = _load_or_create_key(earn_dir / "identity.nsec", db_path)
            store = Store(db_path)
            os.chmod(earn_dir, 0o700)
            for suf in ("", "-wal", "-shm"):
                if (fp := Path(f"{db_path}{suf}")).exists() and not fp.is_symlink():
                    os.chmod(fp, 0o600)
            self = cls.__new__(cls)
            self.earn_dir, self._lock, self.store = earn_dir, lock, store
            self.npub, self.pubkey_hex = kp.npub, kp.pubkey_hex
            self.peer_fingerprint = b_ev.peer_fingerprint_for(kp.pubkey_hex)
            self.peer_id = b_ev.derive_peer_id(kp.pubkey_hex)
            self.endpoint, self.payout_address = endpoint, payout
            self._max_bounties, self._relays = max_b, relays_t
            self._allow_loopback = bool(getattr(a, "allow_loopback", False))
            self._poll_interval_s, self._enroll_interval_s = (
                float(poll_interval_s),
                float(enroll_interval_s),
            )
            self._restart_delay_s, self._sb, self._closed = 60.0, None, False
            self._challenges_answered = 0
            self._last_error_class: str | None = None
            self._last_printed_error_class: str | None = None
            self._last_skip_reason: str | None = None
            self._last_skip_by_bounty: dict[str, str] = {}
            if mismatch:
                self._emit(
                    "warning: --endpoint port does not match --bt-listen; make sure it is forwarded"
                )
            self._emit(
                f"earn: enabled npub={self.npub} peer_id={self.peer_id} "
                f"endpoint={self.endpoint} payout={self.payout_address}"
            )
            return self
        except BaseException:
            if store is not None:
                with contextlib.suppress(Exception):
                    store.close()
            lock.release()
            raise

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            with contextlib.suppress(Exception):
                self.store.close()
            self._lock.release()

    def _emit(self, line: str) -> None:
        print(line, file=sys.stderr, flush=True)

    def _record_error(self, err_class: str) -> None:
        cls_name = str(err_class).strip() or "Exception"
        self._last_error_class = cls_name
        if self._last_printed_error_class != cls_name:
            self._last_printed_error_class = cls_name
            self._emit(f"earn: error class={cls_name}; seeding continues")

    def _on_progress(self, kind: str, data: dict[str, Any]) -> None:
        if kind == "enrolled":
            bid = str(data.get("bounty_id") or "")
            self._last_skip_by_bounty.pop(bid, None)
            ack = "yes" if data.get("acked") else "no"
            self._emit(f"earn: enrolled bounty={bid} chain={data.get('chain_id')} relay_ack={ack}")
        elif kind == "skipped":
            bid = str(data.get("bounty_id") or "")
            short = str(data.get("reason") or "").split(":", 1)[0].strip()
            self._last_skip_reason = short or None
            if self._last_skip_by_bounty.get(bid) != short:
                self._last_skip_by_bounty[bid] = short
                self._emit(f"earn: skipped bounty={bid} reason={short}")
        elif kind == "answered":
            self._challenges_answered += 1
            self._emit(
                f"earn: answered bounty={data.get('bounty_id')} challenge={data.get('challenge_id')}"
            )
        elif kind == "error":
            self._record_error(str(data.get("error_class") or "Exception"))
        elif kind == "recovery":
            self._emit(
                "earn: recovery scan done "
                f"registered={int(data.get('registered', 0))} "
                f"cached={int(data.get('cached', 0))} "
                f"waiting={int(data.get('waiting', 0))} "
                f"failed={int(data.get('failed', 0))} "
                f"cache_write_errors={int(data.get('cache_write_errors', 0))}"
            )

    def is_enrolled(self, btmh: str) -> bool:
        return (
            not self._closed
            and bool(btmh)
            and self.store.has_active_bounty(btmh.strip().lower(), int(time.time()))
        )

    def status(self) -> dict[str, Any]:
        active = 0 if self._closed else len(self.store.active_bounty_enrolments(int(time.time())))
        return {
            "enabled": True,
            "npub": self.npub,
            "peer_id": self.peer_id,
            "endpoint": self.endpoint,
            "payout_address": self.payout_address,
            "active_enrollments": active,
            "challenges_answered": self._challenges_answered,
            "last_error_class": self._last_error_class,
            "last_skip_reason": self._last_skip_reason,
        }

    def _eligible_row(self, btmh: str, *, require_engine: bool) -> dict[str, Any] | None:
        sb = self._sb
        if sb is None or sb.store is None or (require_engine and sb._curator_sync_incomplete):
            return None
        key = btmh.strip().lower()
        row = sb.store.get_swarm(key)
        if (
            row is None
            or str(row.get("release_kind") or "") != "hybrid"
            or str(row.get("state") or "") != "active"
            or row.get("completed_at") is None
            or str(row.get("btmh") or "").lower() != key
            or not sb._is_publisher_authorized(str(row.get("pubkey") or ""))
            or not sb._is_row_eligible(row)
        ):
            return None
        if not require_engine:
            return row
        eng = sb.engine
        if eng is None or not eng.has_torrent(key):
            return None
        with contextlib.suppress(KeyError):
            st = eng.status(key)
            if st.is_finished and not st.is_paused and "checking" not in st.state.lower():
                return row
        return None

    def list_eligible_btmhs(self) -> set[str]:
        sb = self._sb
        if sb is None or sb.store is None or sb.engine is None or sb._curator_sync_incomplete:
            return set()
        return {
            btmh
            for row in sb.store.list_swarms(state="active")
            if (btmh := str(row.get("btmh") or "").strip().lower())
            and self._eligible_row(btmh, require_engine=True) is not None
        }

    def is_still_eligible(self, btmh: str) -> bool:
        return self._eligible_row(btmh, require_engine=False) is not None

    def _find_manifest_event(self, sb: Seedbox, btmh: str, want_dig: str) -> Event | None:
        def _ok(ev: Event, body: Any) -> bool:
            if not isinstance(body, dict):
                return False
            with contextlib.suppress(ValueError, KeyError, TypeError, AttributeError):
                return (
                    str(manifest.primary_torrent_entry(body).get("btmh") or "").lower() == btmh
                    and b_ev.manifest_digest(body) == want_dig
                    and sb._is_publisher_authorized(ev.pubkey)
                    and sb._is_release_eligible(body, ev.pubkey)
                )
            return False

        with contextlib.suppress(ValueError, RecursionError, KeyError, TypeError, AttributeError):
            if (cached := self.store.get_bounty_manifest(want_dig)) is not None and _ok(*cached):
                return cached[0]
        assert sb.store is not None
        for drow in sb.store.list_discovered():
            if (
                str(drow.get("release_kind") or "") != "hybrid"
                or str(drow.get("btmh") or "").lower() != btmh
            ):
                continue
            with contextlib.suppress(
                ValueError, RecursionError, KeyError, TypeError, AttributeError
            ):
                ev_d = json.loads(str(drow["event_json"]))
                body_d = json.loads(str(drow["manifest_json"]))
                if isinstance(ev_d, dict) and _ok(ev_obj := Event.from_dict(ev_d), body_d):
                    return ev_obj
        return None

    async def resolve_release(
        self, offer: dict[str, Any], *, require_pieces: bool = False
    ) -> tuple[dict[str, Any], TorrentMeta, Path]:
        sb = self._sb
        if sb is None or sb.store is None:
            raise RuntimeError("seedbox not running")
        btmh = str(offer.get("btmh") or "").strip().lower()
        want_dig = str(offer.get("manifest_digest") or "").strip().lower()
        row = self._eligible_row(btmh, require_engine=require_pieces)
        if row is None:
            raise ValueError("release not eligible")
        found_ev = self._find_manifest_event(sb, btmh, want_dig)
        if found_ev is None:
            raise ValueError("matching manifest not found")
        meta_path = sb._metadata_path(btmh)
        if not meta_path.is_file():
            raise FileNotFoundError("local torrent metadata missing")
        raw_t = meta_path.read_bytes()
        meta = parse_torrent(raw_t)
        if meta.btmh.lower() != btmh:
            raise ValueError("local torrent btmh mismatch")
        body = manifest.verify_manifest_event(
            found_ev, torrent_bytes=raw_t, pinned_btmh=btmh, check_torrent_sha=False
        )
        if (
            b_ev.manifest_digest(body) != want_dig
            or not sb._is_publisher_authorized(found_ev.pubkey)
            or not sb._is_release_eligible(body, found_ev.pubkey)
        ):
            raise ValueError("verified manifest mismatch or ineligible dataset")
        self.store.save_bounty_manifest(want_dig, btmh, found_ev, body, replace=True)
        save_dir = sb._validate_contained_save_dir("hybrid", btmh, str(row["save_path"]))
        if require_pieces:
            eng = sb.engine
            if eng is None or not eng.has_torrent(btmh):
                raise RuntimeError("torrent not loaded in engine")
            h, prios = eng._get_handle(btmh), eng.get_file_priorities(btmh)
            fmap = manifest.primary_torrent_entry(body).get("file_map") or {}
            idx_by_path = {f.path: i for i, f in enumerate(meta.files) if not f.is_pad}
            plen = meta.piece_length
            for mf in body.get("files") or []:
                rel = str(mf["path"])
                fidx = idx_by_path.get(fmap.get(rel, rel))
                if fidx is None or fidx >= len(prios) or prios[fidx] <= 0:
                    raise ValueError(f"release file not selected: {rel}")
                tf = meta.files[fidx]
                if tf.length > 0 and any(
                    not h.have_piece(p)
                    for p in range(
                        tf.piece_offset // plen, (tf.piece_offset + tf.length - 1) // plen + 1
                    )
                ):
                    raise ValueError(f"release missing verified pieces: {rel}")
        return body, meta, save_dir

    def approve_enrollment(
        self, bounty_id: str, offer: dict[str, Any], pubkey_hex: str
    ) -> tuple[bool, str]:
        end_at = int(offer.get("end_at") or 0)
        if end_at <= int(time.time()):
            return False, "bounty offer has already ended"
        btmh = str(offer.get("btmh") or "").strip().lower()
        row = self._eligible_row(btmh, require_engine=True)
        if row is None or self._sb is None or not self._sb._is_row_eligible(row):
            return False, "release is no longer eligible for enrollment"
        try:
            save_dir = self._sb._validate_contained_save_dir("hybrid", btmh, str(row["save_path"]))
        except SeedboxMountError:
            return False, "invalid save directory"
        if not save_dir.is_dir():
            return False, "release directory missing"
        self.store.upsert_bounty_enrolment(bounty_id, btmh, pubkey_hex, end_at, False)
        return True, ""

    def withdraw(self, bounty_id: str) -> None:
        if self._closed:
            return
        now_s = int(time.time())
        with self.store._lock, self.store._conn:
            cur = self.store._conn.execute(
                "UPDATE bounty_enrolments SET end_at=? WHERE bounty_id=? AND end_at>?",
                (now_s, bounty_id, now_s),
            )
        if cur.rowcount > 0:
            self._emit(f"earn: released bounty={bounty_id}")

    async def _supervise(self, sb: Seedbox) -> None:
        from shardbee.cli import _serve_all_bounties

        ns = argparse.Namespace(
            watch=True,
            max_seconds=0,
            poll_interval=self._poll_interval_s,
            now=None,
            data_dir=None,
            auto_enrol=True,
            enrol_interval=self._enroll_interval_s,
            max_bounties=self._max_bounties,
            endpoint=self.endpoint,
            payout_address=self.payout_address,
            rpc_url=None,
            any_sponsor=False,
            trusted_sponsor=None,
            sponsor=None,
            trusted_crawler=sorted(getattr(sb, "_trusted_crawlers", ())),
        )
        paths = ShardBeePaths(data_dir=self.earn_dir, config_dir=self.earn_dir)
        while not sb.shutdown_event.is_set():
            self._last_printed_error_class = None
            try:
                rc = await _serve_all_bounties(
                    ns,
                    self.store,
                    paths,
                    self._relays,
                    self._allow_loopback,
                    backend=self,
                    background_enroll=True,
                    progress=self._on_progress,
                    emit_json=False,
                )
                if sb.shutdown_event.is_set():
                    return
                self._record_error("RuntimeError" if rc != 0 else "StopAsyncIteration")
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self._record_error(type(exc).__name__)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(sb.shutdown_event.wait(), timeout=self._restart_delay_s)

    @contextlib.asynccontextmanager
    async def running(self, sb: Seedbox) -> AsyncIterator[Self]:
        self._sb = sb
        task = asyncio.create_task(self._supervise(sb))
        try:
            yield self
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            self._sb = None
