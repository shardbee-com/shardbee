"""ShardBee daemon: single LibtorrentEngine + WebSeedShim + Index/Store + HF proxy + loopback control API (D8)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import threading
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, TextIO

from aiohttp import web

from shardbee import safety
from shardbee.bounty.events import (
    BountyEventError,
    get_offer_settlement,
    peer_fingerprint_for,
    validate_escrow_offer,
    verify_bounty_offer,
)
from shardbee.constants import (
    APP_NAME,
    DEFAULT_BT_LISTEN_INTERFACES,
    DEFAULT_CONTROL_PORT,
    DEFAULT_HF_ENDPOINT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    KIND_BOUNTY_OFFER,
    ShardBeePaths,
    get_paths,
)
from shardbee.dataset_policy import release_eligible
from shardbee.engine import (
    LibtorrentEngine,
    SessionConfig,
    add_manifest_torrent,
    default_peer_fingerprint,
    manifest_file_priorities,
    manifest_url_seeds,
    merge_resume_priorities,
    resume_file_priorities,
)
from shardbee.evm import SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.fetch import fetch_torrent_metadata
from shardbee.index import Index
from shardbee.manifest import (
    ManifestError,
    PinConflictError,
    classify_manifest_path,
    is_external,
    jcs_bytes,
    manifest_asset_type,
    primary_torrent_entry,
    verify_manifest_event,
    verify_torrent_against_manifest,
)
from shardbee.names import NameResolver
from shardbee.net import (
    format_host_port,
    is_loopback_host,
    is_official_hf_origin,
    open_http_safe,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import encode_npub
from shardbee.nostr.relay import RelayPool
from shardbee.proxy import HFProxyServer, ProxyConfig
from shardbee.seeding import (
    NO_UPLOAD_SETTINGS,
    InsufficientCapacityError,
    SeedingConfig,
    SeedingManager,
    SwapBusyError,
    maybe_emit_first_run_notice,
)
from shardbee.store import (
    AdoptedPartialSelection,
    MalformedPartialSelectionError,
    Store,
    derive_selection_totals,
    parse_adopted_partial,
)
from shardbee.torrent.profile import TorrentMeta, parse_torrent
from shardbee.ui.ledger_view import (
    read_ledger_snapshot,
    redact_text,
)
from shardbee.ui.server import (
    UISessionStore,
    build_control_security_middleware,
    register_ui_routes,
)
from shardbee.webseed_shim import WebSeedShim

_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_CHECKING_STATES = frozenset({"checking_files", "checking_resume_data", "queued_for_checking"})


def is_valid_btmh(btmh: Any) -> bool:
    return isinstance(btmh, str) and bool(_HEX64.match(btmh))


def _safe_npub(pubkey: str) -> str:
    try:
        return encode_npub(pubkey)
    except ValueError:
        return ""


def sanitize_torrent_item_for_ui(item: dict[str, Any]) -> dict[str, Any]:
    """Strip local filesystem paths (save_path/view_dir) before sending telemetry to browser UI."""
    return {k: v for k, v in item.items() if k not in ("save_path", "view_dir")}


class DaemonAlreadyRunningError(RuntimeError):
    """Raised when another daemon instance already holds the data-dir lockfile."""


def release_locks(*fps: Any) -> None:
    for fp in fps:
        if fp is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                fp.close()


def acquire_daemon_locks(paths: ShardBeePaths, *, create_lock_file: bool = True) -> tuple[Any, Any]:
    """Acquire exclusive owner.lock and (optionally creating) daemon.lock without blocking."""
    paths.owner_lock.parent.mkdir(parents=True, exist_ok=True)
    owner_fp = paths.owner_lock.open("a+", encoding="utf-8")
    try:
        fcntl.flock(owner_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        owner_fp.close()
        raise DaemonAlreadyRunningError(
            f"another daemon or offline task holds {paths.owner_lock}"
        ) from exc
    lock_fp: Any = None
    if create_lock_file or paths.lock_file.is_file():
        lock_fp = paths.lock_file.open("a+", encoding="utf-8")
        try:
            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            lock_fp.close()
            release_locks(owner_fp)
            raise DaemonAlreadyRunningError(
                f"another daemon holds lockfile {paths.lock_file}"
            ) from exc
    return owner_fp, lock_fp


def write_secret_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fp:
        fp.write(text)


@dataclass
class DaemonConfig:
    paths: ShardBeePaths = field(default_factory=get_paths)
    proxy_host: str = DEFAULT_PROXY_HOST
    proxy_port: int = DEFAULT_PROXY_PORT
    control_host: str = DEFAULT_PROXY_HOST
    control_port: int = DEFAULT_CONTROL_PORT
    bt_listen_interfaces: str = DEFAULT_BT_LISTEN_INTERFACES
    bt_outgoing_interfaces: str = ""
    bt_announce_ip: str = ""
    forbidden_bt_ips: tuple[str, ...] = ()
    allow_primary_ip: bool = False
    hf_upstream: str = DEFAULT_HF_ENDPOINT
    hf_token: str | None = None
    allow_hf_fallback: bool = True
    allow_loopback: bool = False
    enforce_profile_plen: bool = True
    relays: tuple[str, ...] = ()
    seeding: SeedingConfig = field(default_factory=SeedingConfig)
    emit_notice: bool = True
    notice_stream: TextIO | None = None
    disk_usage: Callable[[Path], Any] | None = None
    max_temp_read_sessions: int = 4
    ui_enabled: bool = True
    enable_dht: bool = False
    trusted_crawlers: frozenset[str] = frozenset()


class Daemon:
    """Single-process ShardBee daemon owning Engine, WebSeedShim, Store/Index, SeedingManager, Proxy, and Control API."""

    def __init__(self, config: DaemonConfig | None = None) -> None:
        self.config = config or DaemonConfig()
        if not is_loopback_host(self.config.control_host) or not is_loopback_host(
            self.config.proxy_host
        ):
            raise ValueError("proxy and control API must bind to loopback only")
        self.paths = self.config.paths
        self.paths.ensure_dirs()
        self._lock_fp: Any = None
        self._owner_lock_fp: Any = None
        self.control_token, self._wrote_token, self.notice_emitted, self.control_port = (
            "",
            False,
            False,
            0,
        )

        self.store = Store(self.paths.db_path)
        self.relay_pool = (
            RelayPool(self.config.relays, allow_loopback=self.config.allow_loopback)
            if self.config.relays
            else None
        )
        self.index = Index(self.store, self.relay_pool)
        self.resolver = NameResolver(
            self.store,
            allow_hf_fallback=self.config.allow_hf_fallback,
            allow_loopback=self.config.allow_loopback,
        )
        raw_tok = (
            self.config.hf_token if self.config.hf_token is not None else os.environ.get("HF_TOKEN")
        )
        self.shim = WebSeedShim(
            hf_base=self.config.hf_upstream,
            hf_token=raw_tok if is_official_hf_origin(self.config.hf_upstream) else None,
            allow_loopback=self.config.allow_loopback,
            secret=secrets.token_hex(16),
            restrict_registered=True,
        )
        self.seeding = SeedingManager(
            self.store,
            self.paths,
            self.config.seeding,
            **(
                {"disk_usage": self.config.disk_usage} if self.config.disk_usage is not None else {}
            ),
        )
        self._engine: LibtorrentEngine | None = None
        self._proxy: HFProxyServer | None = None
        self._ctrl_runner: web.AppRunner | None = None
        self._ctrl_site: web.TCPSite | None = None
        self._meta_cache: dict[str, TorrentMeta] = {}
        self._selected_files: dict[str, set[str]] = {}
        self._verified_manifests: set[tuple[str, str]] = set()
        self._verified_inventory: dict[str, dict[str, Any]] = {}
        self._torrent_locks: dict[str, asyncio.Lock] = {}
        self._admitting: set[str] = set()
        self._temp_read_slots: int = 0
        self._active_temp_engines: set[LibtorrentEngine] = set()
        self._enrol_timer: asyncio.Task[Any] | None = None
        self._ui_sessions = UISessionStore()
        self.shutdown_event = asyncio.Event()

    @property
    def engine(self) -> LibtorrentEngine:
        assert self._engine is not None, "daemon not started"
        return self._engine

    @property
    def proxy(self) -> HFProxyServer:
        assert self._proxy is not None, "daemon not started"
        return self._proxy

    @property
    def proxy_url(self) -> str:
        return self.proxy.base_url

    @property
    def control_url(self) -> str:
        return f"http://{format_host_port(self.config.control_host, self.control_port)}"

    def _acquire_lock(self) -> None:
        self._owner_lock_fp, self._lock_fp = acquire_daemon_locks(self.paths, create_lock_file=True)

    def _release_lock(self) -> None:
        if self._lock_fp is not None:
            with contextlib.suppress(OSError):
                self.paths.lock_file.unlink(missing_ok=True)
        release_locks(self._lock_fp, self._owner_lock_fp)
        self._lock_fp = self._owner_lock_fp = None

    @staticmethod
    def _disk_file_bytes(meta: TorrentMeta, f: Any, dest: Path) -> int:
        with contextlib.suppress(OSError):
            if (fp := dest / meta.name / f.path).is_file():
                return min(f.length, fp.stat().st_size)
        return 0

    @classmethod
    def _accounted_bytes(cls, meta: TorrentMeta, selected: set[str], dest: Path) -> int:
        return sum(
            f.length if f.path in selected else cls._disk_file_bytes(meta, f, dest)
            for f in meta.regular_files
        )

    @classmethod
    def _needed_bytes(
        cls, meta: TorrentMeta, prios: list[int], dest: Path, *, read_only: bool
    ) -> int:
        return (
            0
            if read_only
            else sum(
                max(0, f.length - cls._disk_file_bytes(meta, f, dest))
                for i, f in enumerate(meta.files)
                if not f.is_pad and i < len(prios) and prios[i] > 0
            )
        )

    @staticmethod
    def _selected_set(meta: TorrentMeta, prios: list[int]) -> set[str]:
        return {
            f.path
            for i, f in enumerate(meta.files)
            if not f.is_pad and i < len(prios) and prios[i] > 0
        }

    def _verify_manifest(
        self,
        pubkey: str,
        repo: str,
        body: dict[str, Any],
        raw: bytes,
        *,
        entry: dict[str, Any],
        check_sha: bool,
    ) -> None:
        if self.store.get_manifest(pubkey, repo, body["revision"]) is not None:
            self.index.verify_and_pin_manifest(
                pubkey,
                repo,
                body["revision"],
                raw,
                enforce_profile_plen=self.config.enforce_profile_plen,
                check_torrent_sha=check_sha,
            )
        else:
            verify_torrent_against_manifest(
                body,
                raw,
                torrent_entry=entry,
                enforce_profile_plen=self.config.enforce_profile_plen,
                require_piece_layers=check_sha,
            )

    def _manifest_cache_key(
        self, pubkey: str, repo: str, body: dict[str, Any], btmh: str
    ) -> tuple[str, str]:
        found_m = self.store.get_manifest(pubkey, repo, body["revision"])
        return (
            btmh,
            found_m[0].id if found_m is not None else hashlib.sha256(jcs_bytes(body)).hexdigest(),
        )

    def _ensure_manifest_verified(
        self,
        pubkey: str,
        repo: str,
        body: dict[str, Any],
        *,
        entry: dict[str, Any],
        meta: TorrentMeta,
        raw_t: bytes | None = None,
    ) -> None:
        btmh = entry["btmh"]
        m_key = self._manifest_cache_key(pubkey, repo, body, btmh)
        if m_key in self._verified_manifests:
            return
        if raw_t is None:
            cur = self.store.get_seeding_entry(btmh)
            raw_t = (
                self.store.get_torrent_blob(cur["torrent_sha"])
                if cur and cur.get("torrent_sha")
                else None
            )
        if raw_t is None:
            raise ManifestError(f"missing cached torrent blob for live handle {btmh}")
        self._verify_manifest(
            pubkey, repo, body, raw_t, entry=entry, check_sha=not meta.bep9_v1_fallback
        )
        self._verified_manifests.add(m_key)

    def _clear_btmh_caches(self, btmh: str) -> None:
        self._meta_cache.pop(btmh, None)
        self._selected_files.pop(btmh, None)
        self._verified_inventory.pop(btmh, None)

    def _snapshot_incumbent(self, btmh: str) -> dict[str, Any]:
        se = self.store.get_seeding_entry(btmh)
        had = self.engine.has_torrent(btmh)
        st = self.engine.status(btmh) if had else None
        found = self.store.get_manifest(se["pubkey"], se["repo"], se["revision"]) if se else None
        return {
            "had": had,
            "se": se,
            "save_path": Path(se["save_path"]) if se else None,
            "read_only": bool(se and se["read_only"]),
            "prios": self.engine.get_file_priorities(btmh) if had else None,
            "paused": bool(st and st.is_paused),
            "meta": self._meta_cache.get(btmh),
            "sel": set(self._selected_files[btmh]) if btmh in self._selected_files else None,
            "body": found[1] if found else None,
            "raw": (
                self.store.get_torrent_blob(se["torrent_sha"])
                if (se and se.get("torrent_sha"))
                else None
            ),
        }

    async def _install_handle_and_register(
        self,
        *,
        pubkey: str,
        body: dict[str, Any],
        raw_t: bytes,
        t_sha: str,
        meta: TorrentMeta,
        dest: Path,
        accounted_sz: int,
        sel_tor: set[str],
        pin: bool,
        read_only: bool,
        default_priority: int,
        selected_files: set[str] | None,
        resume_data: bytes | None = None,
        partial: AdoptedPartialSelection | None = None,
        wait_check: bool = False,
        require_finished: bool = False,
        min_verified_bytes: int = 0,
        cleanup_new_on_fail: Callable[[], None] | None = None,
        retire_old_managed: bool = False,
    ) -> str:
        """Single atomic handoff: install handle -> optional check -> register DB under _admitting -> retire old; full rollback on any failure."""
        entry = primary_torrent_entry(body)
        btmh, repo, revision = entry["btmh"], body["repo"], body["revision"]
        snap = self._snapshot_incumbent(btmh)
        self._admitting.add(btmh)
        try:
            if self.engine.has_torrent(btmh):
                self.engine.remove_torrent(btmh, delete_files=False)
            key = await asyncio.to_thread(
                add_manifest_torrent,
                self.engine,
                body,
                raw_t,
                dest,
                shim=None if read_only else self.shim,
                torrent_entry=entry,
                resume_data=None if read_only else resume_data,
                default_priority=default_priority,
                selected_files=selected_files,
                read_only=read_only,
            )
            if wait_check:
                checked_done = await self.engine.wait_checked_with_progress(key, stall_timeout=30.0)
                if require_finished and not checked_done:
                    raise ValueError("libtorrent verification check failed for adopted view")
                if (
                    min_verified_bytes > 0
                    and self.engine.status(key).total_done < min_verified_bytes
                ):
                    raise ValueError("libtorrent recheck of promoted managed copies failed")
            if read_only:
                if not self.config.seeding.seed_enabled:
                    with contextlib.suppress(Exception):
                        self.engine.pause_torrent(key)
                (self.paths.resume_dir / f"{btmh}.resume").unlink(missing_ok=True)
            self.store.put_torrent_blob(raw_t, btmh)
            self.seeding.register(
                key,
                pubkey,
                repo,
                revision,
                dest,
                accounted_sz,
                pinned=pin,
                read_only=read_only,
                torrent_sha=t_sha,
                partial=partial if read_only else None,
            )
            self._meta_cache[key] = meta
            self._selected_files[key] = set(sel_tor)
            self._verified_inventory.pop(btmh, None)
        except BaseException:
            if self.engine.has_torrent(btmh):
                self.engine.remove_torrent(btmh, delete_files=False)
            if cleanup_new_on_fail is not None:
                cleanup_new_on_fail()
            self._clear_btmh_caches(btmh)
            if snap["meta"] is not None:
                self._meta_cache[btmh] = snap["meta"]
            if snap["sel"] is not None:
                self._selected_files[btmh] = set(snap["sel"])
            old_sp = snap["save_path"]
            if snap["had"] and old_sp and old_sp.is_dir() and snap["raw"] and snap["body"]:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(
                        add_manifest_torrent,
                        self.engine,
                        snap["body"],
                        snap["raw"],
                        old_sp,
                        shim=None if snap["read_only"] else self.shim,
                        read_only=snap["read_only"],
                        file_priorities=snap["prios"],
                    )
                    if snap["paused"]:
                        self.engine.pause_torrent(btmh)
            raise
        finally:
            self._admitting.discard(btmh)

        old_se = snap["se"]
        if old_se is not None and os.path.abspath(old_se["save_path"]) != os.path.abspath(dest):
            if old_se["read_only"]:
                self.seeding.safe_remove_view(Path(old_se["save_path"]))
            elif retire_old_managed:
                self.seeding._safe_remove_managed_dir(old_se)
        return key

    def _verify_incoming_manifest_ev(
        self, pubkey: str, repo: str, body: dict[str, Any], manifest_ev: Event, raw_t: bytes | None
    ) -> None:
        if manifest_ev.pubkey != pubkey or raw_t is None:
            raise ManifestError("signed manifest event requires matching pubkey and exact torrent")
        pin_info = self.store.get_revision_pin_info(manifest_ev.pubkey, repo, body["revision"])
        ev_body = verify_manifest_event(
            manifest_ev,
            torrent_bytes=raw_t,
            pinned_btmh=pin_info[0] if pin_info else None,
            pinned_is_bridged=pin_info[1] if pin_info else None,
            enforce_profile_plen=self.config.enforce_profile_plen,
            check_torrent_sha=True,
        )
        if ev_body["repo"] != repo or ev_body["revision"] != body["revision"] or ev_body != body:
            raise ManifestError("signed manifest event does not match publication body")
        if not self.store.would_accept_manifest(manifest_ev, body, torrent_verified=True):
            raise ManifestError("stale manifest event loses to stored manifest")

    async def ensure_torrent(
        self,
        pubkey: str,
        repo: str,
        body: dict[str, Any],
        *,
        manifest_ev: Event | None = None,
        torrent_bytes: bytes | None = None,
        save_path: Path | str | None = None,
        pin: bool = False,
        read_only: bool = False,
        default_priority: int = 4,
        requested_file: str | None = None,
        selected_files: set[str] | None = None,
        partial: AdoptedPartialSelection | None = None,
    ) -> tuple[str, TorrentMeta, dict[str, Any]]:
        """Unified production add path wired to WebSeedShim.seed_url_for_manifest and SeedingManager."""
        entry = primary_torrent_entry(body)
        btmh = entry["btmh"]
        m_key = self._manifest_cache_key(pubkey, repo, body, btmh)
        async with self._torrent_locks.setdefault(btmh, asyncio.Lock()):
            if manifest_ev is not None:
                self._verify_incoming_manifest_ev(pubkey, repo, body, manifest_ev, torrent_bytes)
            cur_se = self.store.get_seeding_entry(btmh)
            cur_is_ro = bool(cur_se and cur_se["read_only"])
            need_replace = (
                (read_only and save_path is not None)
                or (not read_only and cur_is_ro and save_path is not None)
                or (
                    save_path is not None
                    and cur_se is not None
                    and os.path.abspath(save_path) != os.path.abspath(cur_se["save_path"])
                )
            )
            if self.engine.has_torrent(btmh) and btmh in self._meta_cache and not need_replace:
                meta = self._meta_cache[btmh]
                if manifest_ev is not None:
                    assert torrent_bytes is not None
                    new_meta = parse_torrent(torrent_bytes)
                    new_t_sha = self.store.put_torrent_blob(torrent_bytes, btmh)
                    if cur_se is not None and not cur_is_ro:
                        self.store.update_seeding_torrent_sha(btmh, new_t_sha)
                        await asyncio.to_thread(
                            self.engine.set_trackers,
                            btmh,
                            list(
                                dict.fromkeys([*new_meta.trackers, *(body.get("trackers") or [])])
                            ),
                        )
                        base_seeds = [] if is_external(entry) else list(new_meta.url_list)
                        await asyncio.to_thread(
                            self.engine.set_url_seeds,
                            btmh,
                            [
                                *base_seeds,
                                *manifest_url_seeds(
                                    body,
                                    shim=self.shim,
                                    torrent_entry=entry,
                                    torrent_name=new_meta.name,
                                ),
                            ],
                        )
                        self._meta_cache[btmh] = meta = new_meta
                    self.store.upsert_manifest(
                        manifest_ev, body, torrent_verified=True, exact_torrent_bytes=torrent_bytes
                    )
                    self._verified_manifests.add((btmh, manifest_ev.id))
                else:
                    self._ensure_manifest_verified(
                        pubkey, repo, body, entry=entry, meta=meta, raw_t=torrent_bytes
                    )
                if (
                    not read_only
                    and not cur_is_ro
                    and (requested_file is not None or default_priority > 0)
                ):
                    sel_req = {requested_file} if requested_file is not None else None
                    want_p = manifest_file_priorities(
                        meta,
                        body,
                        torrent_entry=entry,
                        default_priority=default_priority,
                        selected_files=sel_req,
                    )
                    cur_sel = (
                        set(self._selected_files[btmh])
                        if btmh in self._selected_files
                        else self._selected_set(meta, self.engine.get_file_priorities(btmh))
                    )
                    add_p = [
                        want_p[i]
                        if (not f.is_pad and want_p[i] > 0 and f.path not in cur_sel)
                        else 0
                        for i, f in enumerate(meta.files)
                    ]
                    newly_req = any(add_p)
                    dest_cur = (
                        Path(cur_se["save_path"]) if cur_se else (self.paths.torrents_dir / btmh)
                    )
                    needed_add = self._needed_bytes(meta, add_p, dest_cur, read_only=False)
                    rtok = secrets.token_hex(8)
                    try:
                        await self.seeding.check_capacity(
                            needed_add, self.engine, protect={btmh}, reserve_token=rtok
                        )
                        promoted = False
                        for i, f in enumerate(meta.files):
                            if not f.is_pad and (
                                add_p[i] > 0 or (requested_file is not None and want_p[i] > 0)
                            ):
                                promoted |= self.engine.promote_file(
                                    btmh, f.path, want_p[i], force=add_p[i] > 0
                                )
                                cur_sel.add(f.path)
                        if newly_req or promoted:
                            self._selected_files[btmh] = cur_sel
                            if save_path is not None:
                                self.engine._get_handle(btmh).force_recheck()
                            self.seeding.update_size(
                                btmh, self._accounted_bytes(meta, cur_sel, dest_cur)
                            )
                    finally:
                        self.seeding.unreserve(rtok)
                    if newly_req or promoted:
                        self.seeding.enforce(self.engine, protect={btmh})
                self.seeding.touch(btmh)
                if pin:
                    self.seeding.pin(btmh)
                return btmh, meta, entry

            rtok = secrets.token_hex(8)
            try:
                raw, exact, rebuilt_dir, from_bep9 = torrent_bytes, True, None, False
                if raw is None:
                    before_rb = (
                        (
                            lambda tot: self.seeding.check_capacity(
                                tot, self.engine, protect={btmh}, reserve_token=rtok
                            )
                        )
                        if not read_only
                        else None
                    )
                    res = await fetch_torrent_metadata(
                        body,
                        store=self.store,
                        engine=self.engine,
                        rebuild_dir=self.paths.torrents_dir / "_rebuilt" / btmh,
                        hf_base=self.config.hf_upstream if body.get("hf_origin") else None,
                        allow_loopback=self.config.allow_loopback,
                        enforce_profile_plen=self.config.enforce_profile_plen,
                        before_rebuild=before_rb,
                    )
                    raw, exact, rebuilt_dir, from_bep9 = (
                        res.torrent_bytes,
                        res.exact_torrent,
                        res.rebuilt_dir,
                        (res.source == "bep9"),
                    )

                if manifest_ev is None:
                    self._verify_manifest(pubkey, repo, body, raw, entry=entry, check_sha=exact)
                    self._verified_manifests.add(m_key)

                meta = parse_torrent(raw)
                if from_bep9 and meta.is_hybrid and not meta.piece_layers:
                    meta = replace(meta, bep9_v1_fallback=True)
                dest = (
                    Path(save_path)
                    if save_path is not None
                    else (rebuilt_dir.parent if rebuilt_dir else (self.paths.torrents_dir / btmh))
                )
                sel = (
                    set(selected_files)
                    if selected_files is not None
                    else ({requested_file} if requested_file is not None else None)
                )
                prios = manifest_file_priorities(
                    meta,
                    body,
                    torrent_entry=entry,
                    default_priority=default_priority,
                    selected_files=sel,
                )
                sel_set = self._selected_set(meta, prios)
                needed_sz = self._needed_bytes(meta, prios, dest, read_only=read_only)
                accounted_sz = self._accounted_bytes(meta, sel_set, dest)
                replacing_live = self.engine.has_torrent(btmh)
                if replacing_live and need_replace and self.seeding.is_leased(btmh):
                    raise SwapBusyError("release is busy with active reads; retry later")
                if need_replace and cur_se is not None:
                    self.reconcile_bounty_enrolments()
                    if self.store.has_active_bounty(btmh):
                        raise SwapBusyError("cannot displace an active paid bounty source")
                if not read_only and rebuilt_dir is None:
                    await self.seeding.check_capacity(
                        needed_sz, self.engine, protect={btmh}, reserve_token=rtok
                    )

                t_sha = hashlib.sha256(raw).hexdigest()
                dest.mkdir(parents=True, exist_ok=True)
                resume_p = self.paths.resume_dir / f"{btmh}.resume"
                if replacing_live:
                    resume_p.unlink(missing_ok=True)
                key = await self._install_handle_and_register(
                    pubkey=pubkey,
                    body=body,
                    raw_t=raw,
                    t_sha=t_sha,
                    meta=meta,
                    dest=dest,
                    accounted_sz=accounted_sz,
                    sel_tor=sel_set,
                    pin=pin,
                    read_only=read_only,
                    default_priority=default_priority,
                    selected_files=sel,
                    resume_data=(
                        None
                        if (read_only or replacing_live)
                        else (resume_p.read_bytes() if resume_p.is_file() else None)
                    ),
                    partial=partial,
                    wait_check=replacing_live,
                    require_finished=read_only and replacing_live,
                )
                if manifest_ev is not None:
                    self.store.upsert_manifest(
                        manifest_ev, body, torrent_verified=True, exact_torrent_bytes=raw
                    )
                    self._verified_manifests.add((btmh, manifest_ev.id))
            finally:
                self.seeding.unreserve(rtok)
            self.seeding.enforce(self.engine, protect={key})
            return key, meta, entry

    def should_prewarm(self, btmh: str) -> bool:
        """HEAD/prewarm never expands read-only adopted entries (D6)."""
        entry = self.store.get_seeding_entry(btmh)
        return not bool(entry and entry["read_only"])

    def _is_self_peer(self, ip: str, port: int) -> bool:
        if port != self.engine.listen_port:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        if addr.is_loopback or addr.is_unspecified:
            return True
        for item in self.config.bt_listen_interfaces.split(","):
            host = item.strip().rsplit(":", 1)[0].strip("[]")
            if host and host not in ("0.0.0.0", "::"):
                with contextlib.suppress(ValueError):
                    if ipaddress.ip_address(host) == addr:
                        return True
        return False

    @staticmethod
    def _read_source_tuple(
        eng: LibtorrentEngine,
        key: str,
        meta: TorrentMeta,
        entry: dict[str, Any],
        t_path: str,
        is_transient: bool,
    ) -> tuple[str, TorrentMeta, dict[str, Any], Any, Any, bool]:
        return (
            key,
            meta,
            entry,
            lambda k, tp, off, ln, to: eng.read_range(k, tp, off, ln, timeout=to),
            lambda next_off: eng.prewarm_range(key, t_path, next_off, pieces_ahead=3),
            is_transient,
        )

    @contextlib.asynccontextmanager
    async def open_proxy_read_source(
        self, pubkey: str, repo: str, body: dict[str, Any], rel_path: str
    ) -> AsyncIterator[tuple[str, TorrentMeta, dict[str, Any], Any, Any, bool]]:
        """Serve present RO files directly; fetch missing files on partial RO via a bounded download-only session (D6)."""
        from shardbee import safety

        entry = primary_torrent_entry(body)
        btmh = entry["btmh"]
        t_path = (entry.get("file_map") or {}).get(rel_path, rel_path)
        with self.seeding.lease(btmh, self.engine):
            cur_entry = self.store.get_seeding_entry(btmh)
            is_missing_on_ro = bool(
                cur_entry
                and cur_entry["read_only"]
                and self.engine.has_torrent(btmh)
                and t_path not in self._selected_files.get(btmh, set())
            )
            if not is_missing_on_ro:
                key, meta, entry = await self.ensure_torrent(
                    pubkey, repo, body, default_priority=0, requested_file=rel_path
                )
                yield self._read_source_tuple(self.engine, key, meta, entry, t_path, False)
                return

            classify_manifest_path(body, rel_path)
            mf = next((f for f in body.get("files") or [] if f["path"] == rel_path), None)
            if mf is None:
                raise FileNotFoundError(f"file not in manifest: {rel_path}")
            raw_t = (
                self.store.get_torrent_blob(cur_entry["torrent_sha"])
                if cur_entry and cur_entry.get("torrent_sha")
                else None
            )
            if raw_t is None:
                raise ManifestError(f"missing cached torrent blob for read-only handle {btmh}")
            meta = self._meta_cache.get(btmh) or parse_torrent(raw_t)
            self._ensure_manifest_verified(pubkey, repo, body, entry=entry, meta=meta, raw_t=raw_t)

            if self._temp_read_slots >= max(1, int(self.config.max_temp_read_sessions)):
                raise SwapBusyError("concurrent selective read limit reached; retry later")
            self._temp_read_slots += 1
            rtok = secrets.token_hex(8)
            tmp_dir: Path | None = None
            tmp_eng: LibtorrentEngine | None = None
            try:
                await self.seeding.check_capacity(
                    int(mf["size"]), self.engine, protect={btmh}, reserve_token=rtok
                )
                self.paths.torrents_dir.mkdir(parents=True, exist_ok=True)
                tmp_dir = self.paths.torrents_dir / f".tmp-read-{secrets.token_hex(6)}"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                tmp_eng = LibtorrentEngine(
                    SessionConfig(
                        listen_interfaces="127.0.0.1:0",
                        enable_incoming_tcp=False,
                        enable_utp=False,
                        allow_loopback_urls=self.config.allow_loopback,
                        allowed_url_prefixes=(self.shim.url_prefix,),
                        upload_rate_limit=0,
                    )
                )
                tmp_eng.start()
                tmp_eng.apply_settings(dict(NO_UPLOAD_SETTINGS))
                self._active_temp_engines.add(tmp_eng)
                key = await asyncio.to_thread(
                    add_manifest_torrent,
                    tmp_eng,
                    body,
                    raw_t,
                    tmp_dir,
                    shim=self.shim,
                    torrent_entry=entry,
                    resume_data=None,
                    default_priority=0,
                    selected_files={rel_path},
                    read_only=False,
                )
                with contextlib.suppress(Exception):
                    for pi in self.engine._get_handle(btmh).get_peer_info():
                        ip, port = pi.ip
                        if port <= 0 or self._is_self_peer(ip, port):
                            continue
                        with contextlib.suppress(safety.SSRFError, ValueError):
                            safety.check_ip_allowed(ip, allow_loopback=self.config.allow_loopback)
                            tmp_eng.connect_peer(key, ip, port)
                yield self._read_source_tuple(tmp_eng, key, meta, entry, t_path, True)
            finally:
                if tmp_eng is not None:
                    self._active_temp_engines.discard(tmp_eng)
                    with contextlib.suppress(Exception):
                        tmp_eng.stop()
                if tmp_dir is not None:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                self.seeding.unreserve(rtok)
                self._temp_read_slots -= 1

    @staticmethod
    def _copy_verified_partial_files_sync(
        *,
        adopted_dir: Path,
        old_view: Path,
        repo_cache_dir: Path,
        meta: TorrentMeta,
        body: dict[str, Any],
        selected_paths: tuple[str, ...],
        stage_root: Path,
        cancel_ev: threading.Event | None = None,
    ) -> int:
        from shardbee import safety
        from shardbee.adopt import SnapshotIntegrityError, require_view_under, resolve_view_link

        require_view_under(adopted_dir, old_view)
        repo_r = repo_cache_dir.resolve(strict=True)
        fmap = primary_torrent_entry(body).get("file_map") or {}
        by_path = {mf["path"]: mf for mf in body["files"]}
        copied_bytes = 0
        for rel in selected_paths:
            if cancel_ev is not None and cancel_ev.is_set():
                raise InterruptedError("promotion copy cancelled")
            mf = by_path[rel]
            exp_sz, exp_sha = int(mf["size"]), mf["sha256"]
            tor_rel = fmap.get(rel, rel)
            tf = meta.file_by_path(tor_rel)
            if tf is None or tf.length != exp_sz:
                raise ValueError(f"torrent mismatch for {rel!r}")
            try:
                src_blob = resolve_view_link(old_view, meta.name, tor_rel, rel, repo_root=repo_r)
                assert src_blob is not None
                safety.validate_open_file(rel, src_blob, asset_type=manifest_asset_type(body))
            except (ValueError, safety.SafetyError, FileNotFoundError) as exc:
                raise SnapshotIntegrityError(str(exc), failed_path=rel) from exc
            dst = stage_root / meta.name / tor_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            h, total = hashlib.sha256(), 0
            with src_blob.open("rb") as inp:
                fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(fd, "wb") as out:
                    while chunk := inp.read(65536):
                        if cancel_ev is not None and cancel_ev.is_set():
                            raise InterruptedError("promotion copy cancelled")
                        h.update(chunk)
                        out.write(chunk)
                        total += len(chunk)
            if total != exp_sz or h.hexdigest() != exp_sha:
                raise SnapshotIntegrityError(
                    f"copied file sha256/size mismatch for {rel!r}",
                    failed_path=rel,
                    failed_blob=src_blob,
                )
            copied_bytes += total
        return copied_bytes

    async def promote_partial_ro_for_pull(
        self,
        pubkey: str,
        repo: str,
        body: dict[str, Any],
        *,
        caller_leases: int = 1,
    ) -> tuple[str, TorrentMeta, dict[str, Any]] | None:
        """Promote a partial RO entry to managed storage for explicit full pull without deadlocking caller leases (D6)."""
        entry = primary_torrent_entry(body)
        btmh, rev = entry["btmh"], body["revision"]
        async with self._torrent_locks.setdefault(btmh, asyncio.Lock()):
            existing = self.store.get_seeding_entry(btmh)
            if (
                existing is None
                or not existing["read_only"]
                or not self.store.has_adopted_partial(btmh)
            ):
                return None
            if self.seeding.lease_count(btmh) > caller_leases:
                raise SwapBusyError("release is busy with active reads; retry pull later")
            found = self.store.get_manifest(pubkey, repo, rev)
            if found is None:
                raise ManifestError(f"verified manifest missing for {repo}@{rev}")
            ev, m_body = found
            t_sha = str(existing.get("torrent_sha") or "")
            raw_t = self.store.get_torrent_blob(t_sha) if t_sha else None
            if raw_t is None:
                raise ManifestError(f"missing torrent blob for {btmh}")
            self._verify_manifest(pubkey, repo, body, raw_t, entry=entry, check_sha=True)
            meta = parse_torrent(raw_t)
            raw_p = self.store.get_adopted_partial_raw(btmh)
            assert raw_p is not None
            parsed = parse_adopted_partial(raw_p, manifest_ev=ev, body=m_body, torrent_sha=t_sha)
            total_bytes = sum(int(mf["size"]) for mf in body["files"])

            managed_root = self.paths.torrents_dir / btmh

            def _require_dest_free() -> None:
                if managed_root.is_symlink() or (
                    managed_root.exists()
                    and (not managed_root.is_dir() or any(managed_root.iterdir()))
                ):
                    raise FileExistsError(
                        f"retained managed path exists at {managed_root}; refusing to overwrite"
                    )

            _require_dest_free()
            rtok = secrets.token_hex(8)
            stage_root: Path | None = None
            handed_off = False
            try:
                await self.seeding.check_capacity(
                    total_bytes, self.engine, protect={btmh}, reserve_token=rtok
                )
                self.paths.torrents_dir.mkdir(parents=True, exist_ok=True)
                stage_root = (
                    self.paths.torrents_dir / f".promote-{btmh[:12]}-{secrets.token_hex(4)}"
                )
                stage_root.mkdir(parents=True, exist_ok=True)
                cancel_ev = threading.Event()
                copy_task = asyncio.create_task(
                    asyncio.to_thread(
                        self._copy_verified_partial_files_sync,
                        adopted_dir=self.paths.adopted_dir,
                        old_view=Path(existing["save_path"]),
                        repo_cache_dir=Path(parsed.repo_cache_dir),
                        meta=meta,
                        body=body,
                        selected_paths=parsed.selected_paths,
                        stage_root=stage_root,
                        cancel_ev=cancel_ev,
                    )
                )
                try:
                    copied_bytes = await asyncio.shield(copy_task)
                except BaseException as exc:
                    cancel_ev.set()
                    while not copy_task.done():
                        with contextlib.suppress(BaseException):
                            await asyncio.shield(copy_task)
                    from shardbee.adopt import SnapshotIntegrityError

                    if isinstance(exc, SnapshotIntegrityError):
                        self._withdraw_ro(btmh, expected_save_path=existing["save_path"])
                    raise
                if self.seeding.lease_count(btmh) > caller_leases:
                    raise SwapBusyError("release became busy during copy; retry pull later")

                _require_dest_free()
                stage_root.rename(managed_root)
                stage_root = None

                was_pinned = bool(existing["pinned"])
                fmap = entry.get("file_map") or {}
                all_tor = {fmap.get(mf["path"], mf["path"]) for mf in body["files"]}
                await self._install_handle_and_register(
                    pubkey=pubkey,
                    body=body,
                    raw_t=raw_t,
                    t_sha=t_sha,
                    meta=meta,
                    dest=managed_root,
                    accounted_sz=total_bytes,
                    sel_tor=all_tor,
                    pin=was_pinned,
                    read_only=False,
                    default_priority=4,
                    selected_files=None,
                    wait_check=True,
                    min_verified_bytes=copied_bytes,
                    cleanup_new_on_fail=lambda: shutil.rmtree(managed_root, ignore_errors=True),
                )
                handed_off = True
                return btmh, meta, entry
            finally:
                if not handed_off and stage_root is not None:
                    shutil.rmtree(stage_root, ignore_errors=True)
                self.seeding.unreserve(rtok)

    async def admit_adopted(self, cand: Any, *, pin: bool = False) -> tuple[str, Path, bool]:
        """Single-owner serialized admission for full/partial read-only HF cache adoption (D4)."""
        from shardbee.adopt import prepare_adopt_admission

        entry = primary_torrent_entry(cand.body)
        btmh, pk, repo, commit = (
            entry["btmh"],
            cand.ev.pubkey,
            cand.body["repo"],
            cand.body["revision"],
        )
        verified_set = set(cand.verified_paths)
        async with self._torrent_locks.setdefault(btmh, asyncio.Lock()):
            st_live = self.engine.status(btmh) if self.engine.has_torrent(btmh) else None
            decision, _, view, partial_sel, totals = await prepare_adopt_admission(
                self.store,
                self.paths,
                cand,
                live_status=st_live,
                is_leased=self.seeding.is_leased(btmh),
                require_live=True,
            )
            if decision == "skip":
                return "skip", Path(), False
            if decision == "idempotent":
                assert st_live is not None
                if pin:
                    self.seeding.pin(btmh)
                self.seeding.touch(btmh)
                return (
                    "adopted",
                    view,
                    self.config.seeding.seed_enabled
                    and not st_live.is_paused
                    and st_live.is_finished,
                )
            is_partial = bool(totals["partial"])
            self.reconcile_bounty_enrolments()
            eff_pin = pin or (not is_partial and self.store.has_active_bounty(btmh))
            await self._install_handle_and_register(
                pubkey=pk,
                body=cand.body,
                raw_t=cand.raw_t,
                t_sha=cand.t_sha,
                meta=cand.meta,
                dest=view,
                accounted_sz=int(totals["verified_bytes"]),
                sel_tor=set(cand.tor_map),
                pin=eff_pin,
                read_only=True,
                default_priority=0 if is_partial else 4,
                selected_files=verified_set if is_partial else None,
                partial=partial_sel,
                wait_check=True,
                require_finished=True,
                cleanup_new_on_fail=lambda: self.seeding.safe_remove_view(view),
                retire_old_managed=True,
            )
            self._verified_manifests.add((btmh, cand.ev.id))
            if not is_partial:
                from shardbee.bounty.proof import file_stat_sig

                fmap_ad = entry.get("file_map") or {}
                self._verified_inventory[btmh] = {
                    mf["path"]: file_stat_sig(cand.tor_map[fmap_ad.get(mf["path"], mf["path"])])
                    for mf in cand.body["files"]
                }
            self.store.mark_manifest_files_verified(
                pk, repo, commit, cand.body, btmh, selected=verified_set
            )
            self.seeding.enforce(self.engine, protect={btmh})
            st_now = self.engine.status(btmh)
            return (
                "adopted",
                view,
                self.config.seeding.seed_enabled and not st_now.is_paused and st_now.is_finished,
            )

    @staticmethod
    def files_complete(
        save_p: Path,
        meta: TorrentMeta,
        body: dict[str, Any],
        *,
        selected: set[str] | None = None,
        require_readable: bool = False,
    ) -> bool:
        fmap = primary_torrent_entry(body).get("file_map") or {}
        return all(
            (fp := save_p / meta.name / fmap.get(mf["path"], mf["path"])).is_file()
            and fp.stat().st_size == int(mf["size"])
            and (not require_readable or os.access(fp, os.R_OK))
            for mf in body.get("files") or []
            if selected is None or mf["path"] in selected
        )

    def _restore_ro_entry(
        self, e: dict[str, Any], ev: Any, body: dict[str, Any], raw: bytes
    ) -> None:
        from shardbee import safety
        from shardbee.adopt import (
            build_private_view,
            require_view_under,
            resolve_contained_path,
            resolve_view_link,
        )

        btmh, save_p, t_sha = e["btmh"], Path(e["save_path"]), str(e.get("torrent_sha") or "")
        (self.paths.resume_dir / f"{btmh}.resume").unlink(missing_ok=True)
        pin_info = self.store.get_revision_pin_info(e["pubkey"], e["repo"], e["revision"])
        if (
            not self.store.is_manifest_verified(e["pubkey"], e["repo"], e["revision"])
            or pin_info is None
            or hashlib.sha256(raw).hexdigest() != t_sha
        ):
            raise ValueError("unverified or mismatched metadata on RO restore")
        verify_manifest_event(
            ev,
            torrent_bytes=raw,
            pinned_btmh=pin_info[0],
            pinned_is_bridged=pin_info[1],
            enforce_profile_plen=self.config.enforce_profile_plen,
            check_torrent_sha=True,
        )
        require_view_under(self.paths.adopted_dir, save_p)
        meta = parse_torrent(raw)
        entry = primary_torrent_entry(body)
        fmap = entry.get("file_map") or {}
        by_path = {mf["path"]: int(mf["size"]) for mf in body.get("files") or []}

        raw_p = self.store.get_adopted_partial_raw(btmh)
        if raw_p is None:
            if not self.files_complete(save_p, meta, body, require_readable=True):
                raise ValueError("incomplete or unreadable legacy full RO snapshot")
            use_save = save_p
            sel_paths: set[str] | None = None
            sel_tor = {fmap.get(mf["path"], mf["path"]) for mf in body["files"]}
        else:
            parsed = parse_adopted_partial(raw_p, manifest_ev=ev, body=body, torrent_sha=t_sha)
            repo_root = Path(parsed.repo_cache_dir).resolve(strict=True)
            snap_p = Path(parsed.snapshot_dir)
            snap_resolved = resolve_contained_path(
                repo_root,
                repo_root,
                list(snap_p.relative_to(repo_root).parts),
                snap_p.name,
                expect_dir=True,
            )
            assert snap_resolved is not None

            surviving_paths: list[str] = []
            surviving_tor_map: dict[str, Path] = {}
            for rel in parsed.selected_paths:
                exp_sz, tor_rel = by_path[rel], fmap.get(rel, rel)
                blob_v = resolve_view_link(
                    save_p, meta.name, tor_rel, rel, repo_root=repo_root, allow_missing=True
                )
                blob_s = (
                    resolve_contained_path(
                        repo_root,
                        snap_resolved,
                        safety.validate_rel_path(rel),
                        rel,
                        allow_missing=True,
                    )
                    if blob_v is not None
                    else None
                )
                if blob_v is None or blob_s is None:
                    continue
                for p_chk in (blob_v, blob_s):
                    if not os.access(p_chk, os.R_OK) or p_chk.stat().st_size != exp_sz:
                        raise ValueError(f"corrupt or unreadable RO file on restore: {rel}")
                surviving_paths.append(rel)
                surviving_tor_map[tor_rel] = blob_v

            sorted_surv = tuple(sorted(surviving_paths))
            totals = derive_selection_totals(body, set(sorted_surv))
            if not sorted_surv or int(totals["verified_bytes"]) <= 0:
                raise ValueError("partial RO selection became empty on restore")
            use_save = save_p
            if sorted_surv != parsed.selected_paths:
                use_save = build_private_view(
                    self.paths.adopted_dir, btmh, meta.name, surviving_tor_map
                )
                self.seeding.register(
                    btmh,
                    e["pubkey"],
                    e["repo"],
                    e["revision"],
                    use_save,
                    int(totals["verified_bytes"]),
                    pinned=bool(e["pinned"]),
                    read_only=True,
                    torrent_sha=t_sha,
                    partial=replace(parsed, selected_paths=sorted_surv),
                )
                self.seeding.safe_remove_view(save_p)
            sel_paths, sel_tor = set(sorted_surv), set(surviving_tor_map)

        key = add_manifest_torrent(
            self.engine,
            body,
            raw,
            use_save,
            shim=None,
            torrent_entry=entry,
            resume_data=None,
            default_priority=0 if sel_paths is not None else 4,
            selected_files=sel_paths,
            read_only=True,
        )
        self._meta_cache[key] = meta
        self._selected_files[key] = sel_tor

    def _restore_seeding_entries(self) -> None:
        for e in self.seeding.list_entries():
            found = self.store.get_manifest(e["pubkey"], e["repo"], e["revision"])
            raw = self.store.get_torrent_blob(e["torrent_sha"]) if e.get("torrent_sha") else None
            save_p, is_ro = Path(e["save_path"]), bool(e["read_only"])
            if found is None or raw is None or not save_p.exists():
                if is_ro:
                    self.seeding.remove_entry(self.engine, e["btmh"], delete_files=False)
                continue
            if is_ro:
                try:
                    self._restore_ro_entry(e, found[0], found[1], raw)
                except Exception:
                    self.seeding.remove_entry(self.engine, e["btmh"], delete_files=False)
                continue
            rp = self.paths.resume_dir / f"{e['btmh']}.resume"
            try:
                meta = parse_torrent(raw)
                if (
                    meta.is_hybrid
                    and not meta.piece_layers
                    and e.get("torrent_sha") != (found[1].get("torrent_file") or {}).get("sha256")
                ):
                    meta = replace(meta, bep9_v1_fallback=True)
                rdata = rp.read_bytes() if rp.is_file() else None
                fmap = primary_torrent_entry(found[1]).get("file_map") or {}
                r_def, r_sel = (
                    (4, None)
                    if (e["pinned"] or rdata is not None)
                    else (
                        0,
                        {
                            mf["path"]
                            for mf in found[1].get("files") or []
                            if (save_p / meta.name / fmap.get(mf["path"], mf["path"])).is_file()
                        },
                    )
                )
                r_prios = merge_resume_priorities(
                    manifest_file_priorities(
                        meta, found[1], default_priority=r_def, selected_files=r_sel
                    ),
                    resume_file_priorities(rdata),
                )
                sel_now = self._selected_set(meta, r_prios)
                key = add_manifest_torrent(
                    self.engine,
                    found[1],
                    raw,
                    save_p,
                    shim=self.shim,
                    resume_data=rdata,
                    default_priority=r_def,
                    selected_files=r_sel,
                    read_only=False,
                    preserve_resume_priorities=rdata is not None,
                )
                self._meta_cache[key] = meta
                self._selected_files[key] = sel_now
                self.seeding.update_size(key, self._accounted_bytes(meta, sel_now, save_p))
            except Exception:
                pass

    def _initial_peer_fingerprint(self) -> str:
        """Use `-SB01-` peer_id only during an active bounty enrollment; else libtorrent default."""
        if active := self.store.active_bounty_enrolments(int(time.time())):
            return peer_fingerprint_for(active[0]["pubkey"])
        return ""

    def _schedule_enrol_expiry(self) -> None:
        if self._enrol_timer is not None and not self._enrol_timer.done():
            self._enrol_timer.cancel()
        self._enrol_timer = None
        if active := self.store.active_bounty_enrolments(int(time.time())):
            delay = max(0.05, float(active[0]["end_at"]) - time.time() + 0.05)

            async def _wait() -> None:
                await asyncio.sleep(delay)
                self.reconcile_bounty_enrolments()

            self._enrol_timer = asyncio.create_task(_wait())

    def reconcile_bounty_enrolments(self, now: int | None = None) -> None:
        """Expire finished bounty enrollments and restore default peer_fingerprint if none left."""
        unpin_btmhs, active = self.store.expire_bounty_enrolments(
            int(time.time()) if now is None else int(now)
        )
        for btmh in unpin_btmhs:
            self.seeding.unpin(btmh)
        if self._engine is not None:
            self._engine.apply_settings(
                {
                    "peer_fingerprint": peer_fingerprint_for(active[0]["pubkey"])
                    if active
                    else default_peer_fingerprint()
                }
            )
        self._schedule_enrol_expiry()

    def activate_bounty_peer_id(self, pubkey_hex: str) -> str:
        fp = peer_fingerprint_for(pubkey_hex)
        self.engine.apply_settings({"peer_fingerprint": fp})
        return fp

    def _on_torrent_finished(self, btmh: str) -> None:
        if not self.config.seeding.seed_enabled and not self.seeding.is_leased(btmh):
            with contextlib.suppress(Exception):
                self.engine.pause_torrent(btmh)

    def _withdraw_ro(self, btmh: str, *, expected_save_path: str | None = None) -> bool:
        if btmh in self._admitting:
            return False
        e = self.store.get_seeding_entry(btmh)
        if e is None or not e["read_only"]:
            return False
        if expected_save_path is not None and os.path.abspath(e["save_path"]) != os.path.abspath(
            expected_save_path
        ):
            return False
        self.seeding.remove_entry(self.engine, btmh, delete_files=False)
        self._clear_btmh_caches(btmh)
        self.store.clear_verified_files_for_btmh(btmh)
        self.store.clear_failed_files_for_btmh(btmh)
        if self._proxy is not None:
            self._proxy.streamer.invalidate(btmh)
        return True

    async def withdraw_corrupt_ro(self, btmh: str, *, expected_save_path: str) -> bool:
        async with self._torrent_locks.setdefault(btmh, asyncio.Lock()):
            return self._withdraw_ro(btmh, expected_save_path=expected_save_path)

    def _on_torrent_checked(self, btmh: str, is_finished: bool) -> None:
        if btmh in self._admitting:
            return
        if not is_finished:
            self._withdraw_ro(btmh)
        elif not self.config.seeding.seed_enabled and not self.seeding.is_leased(btmh):
            with contextlib.suppress(Exception):
                self.engine.pause_torrent(btmh)

    def _on_torrent_error(self, btmh: str, _msg: str) -> None:
        self._withdraw_ro(btmh)

    def _runtime_secrets(self) -> tuple[str, ...]:
        vals = (
            self.control_token,
            getattr(self.shim, "_secret", ""),
            self.config.hf_token or "",
            os.environ.get("HF_TOKEN", ""),
        )
        return tuple(v for v in vals if v)

    def _torrent_report_items(self) -> list[dict[str, Any]]:
        partials = self.store.list_adopted_partials_raw()
        active_bounty_btmhs = {
            r["btmh"] for r in self.store.active_bounty_enrolments(int(time.time()))
        }
        items: list[dict[str, Any]] = []
        for e in self.seeding.list_entries():
            btmh = e["btmh"]
            st = self.engine.status(btmh) if self.engine.has_torrent(btmh) else None
            found = self.store.get_manifest(e["pubkey"], e["repo"], e["revision"])
            raw_p = partials.get(btmh)
            totals = {**derive_selection_totals({}, None), "partial": raw_p is not None}
            role, profile, hf_repo, lic = "", "", None, ""
            if found is not None:
                ev, body = found
                lic = str(body.get("license", ""))
                hf_repo = (body.get("hf_origin") or {}).get("repo")
                with contextlib.suppress(ManifestError):
                    primary = primary_torrent_entry(body)
                    role = str(primary.get("role", "own"))
                    profile = str(primary.get("profile", ""))
                failed_keys = self.store.list_failed_file_keys(btmh)
                failed_paths = {
                    mf["path"]
                    for mf in body.get("files") or []
                    if (mf["path"], str(mf.get("sha256") or "")) in failed_keys
                }
                if raw_p is not None:
                    try:
                        parsed = parse_adopted_partial(
                            raw_p,
                            manifest_ev=ev,
                            body=body,
                            torrent_sha=str(e.get("torrent_sha") or ""),
                        )
                        totals = derive_selection_totals(
                            body, set(parsed.selected_paths) - failed_paths
                        )
                    except MalformedPartialSelectionError:
                        totals = {**derive_selection_totals(body, set()), "partial": True}
                elif e["read_only"]:
                    totals = (
                        derive_selection_totals(
                            body,
                            {mf["path"] for mf in body.get("files") or []} - failed_paths,
                        )
                        if failed_paths
                        else derive_selection_totals(body, None)
                    )
                else:
                    fmap = primary_torrent_entry(body).get("file_map") or {}
                    meta_m = self._meta_cache.get(btmh)
                    if meta_m is None and e.get("torrent_sha"):
                        raw_m = self.store.get_torrent_blob(str(e["torrent_sha"]))
                        if raw_m is not None:
                            with contextlib.suppress(Exception):
                                meta_m = parse_torrent(raw_m)
                    done_m: set[str] = set()
                    if meta_m is not None:
                        save_m = Path(e["save_path"])
                        verified_m = self.store.list_verified_file_keys(
                            e["pubkey"], e["repo"], e["revision"]
                        )
                        if st is not None:
                            fprog = self.engine.file_progress(btmh)
                            prios_m = self.engine.get_file_priorities(btmh)
                            idx_map = {
                                f.path: i for i, f in enumerate(meta_m.files) if not f.is_pad
                            }
                            is_chk = st.state in _CHECKING_STATES
                            for mf in body.get("files") or []:
                                rel, exp_sz = mf["path"], int(mf["size"])
                                sha = str(mf.get("sha256") or "")
                                if (rel, sha) in failed_keys:
                                    continue
                                tor_rel = fmap.get(rel, rel)
                                idx = idx_map.get(tor_rel)
                                prio = (
                                    int(prios_m[idx])
                                    if (idx is not None and idx < len(prios_m))
                                    else 0
                                )
                                if exp_sz == 0:
                                    if not (is_chk and prio > 0) and (
                                        (save_m / meta_m.name / tor_rel).is_file()
                                        or (prio > 0 and st.is_finished)
                                        or (rel, sha) in verified_m
                                    ):
                                        done_m.add(rel)
                                else:
                                    raw_d = (
                                        int(fprog[idx])
                                        if (idx is not None and idx < len(fprog))
                                        else 0
                                    )
                                    if not (is_chk and (prio > 0 or raw_d > 0)) and raw_d >= exp_sz:
                                        done_m.add(rel)
                        else:
                            for mf in body.get("files") or []:
                                rel, exp_sz = mf["path"], int(mf["size"])
                                sha = str(mf.get("sha256") or "")
                                if (rel, sha) in failed_keys or (rel, sha) not in verified_m:
                                    continue
                                fp_m = save_m / meta_m.name / fmap.get(rel, rel)
                                if fp_m.is_file() and fp_m.stat().st_size == exp_sz:
                                    done_m.add(rel)
                    totals = derive_selection_totals(body, done_m)
            tb = int(totals["total_bytes"])
            if st is None:
                eff_progress = 0.0
            elif raw_p is not None:
                cov = (min(st.total_done, int(totals["verified_bytes"])) / tb) if tb > 0 else 0.0
                eff_progress = (
                    min(cov, int(totals["verified_files"]) / max(1, int(totals["total_files"])))
                    if cov >= 1.0
                    else cov
                )
            elif not e["read_only"] and tb > 0:
                eff_progress = min(1.0, st.total_done / tb)
            else:
                eff_progress = st.progress
            serving = (
                st is not None
                and self.config.seeding.seed_enabled
                and not st.is_paused
                and (st.is_finished if e["read_only"] else (st.is_finished or st.total_done > 0))
            )
            mode = (
                "partial_ro"
                if (e["read_only"] and raw_p is not None)
                else ("full_ro" if e["read_only"] else "managed")
            )
            items.append(
                {
                    **e,
                    "pinned": bool(e["pinned"]),
                    "read_only": bool(e["read_only"]),
                    "live": st is not None,
                    "registered": True,
                    "serving": serving,
                    "progress": eff_progress,
                    "selected_progress": st.progress if st else 0.0,
                    "is_seeding": st.is_seeding if st else False,
                    "num_peers": st.num_peers if st else 0,
                    "download_rate": st.download_rate if st else 0,
                    "upload_rate": st.upload_rate if st else 0,
                    "state": st.state if st else "stopped",
                    "is_paused": st.is_paused if st else False,
                    "is_finished": st.is_finished if st else False,
                    "total_done": st.total_done if st else 0,
                    "total_wanted": st.total_wanted if st else 0,
                    "role": role,
                    "profile": profile,
                    "hf_repo": hf_repo,
                    "license": lic,
                    "leased": self.seeding.is_leased(btmh),
                    "has_active_bounty": btmh in active_bounty_btmhs,
                    "mode": mode,
                    "npub": _safe_npub(e["pubkey"]),
                    **totals,
                }
            )
        return items

    def _torrent_files_detail(self, btmh: str) -> dict[str, Any] | None:
        """Per-file shard coverage and external skipped_unsafe/skipped_unlisted breakdown (D4)."""
        if not is_valid_btmh(btmh):
            raise ValueError("invalid btmh")
        e = self.store.get_seeding_entry(btmh)
        if e is None:
            return None
        found = self.store.get_manifest(e["pubkey"], e["repo"], e["revision"])
        meta = self._meta_cache.get(btmh)
        if meta is None and e.get("torrent_sha"):
            raw_t = self.store.get_torrent_blob(str(e["torrent_sha"]))
            if raw_t is not None:
                with contextlib.suppress(Exception):
                    meta = parse_torrent(raw_t)

        is_ro = bool(e["read_only"])
        raw_p = self.store.get_adopted_partial_raw(btmh)
        is_partial_row = raw_p is not None
        mode = "partial_ro" if (is_ro and is_partial_row) else ("full_ro" if is_ro else "managed")
        failed_keys = self.store.list_failed_file_keys(btmh)
        verified_keys = self.store.list_verified_file_keys(e["pubkey"], e["repo"], e["revision"])

        has_live = self._engine is not None and self.engine.has_torrent(btmh)
        st = self.engine.status(btmh) if has_live else None
        fprog = self.engine.file_progress(btmh) if has_live else []
        prios = self.engine.get_file_priorities(btmh) if has_live else []
        is_checking = bool(st is not None and st.state in _CHECKING_STATES)
        is_actively_seeding = bool(
            st is not None
            and self.config.seeding.seed_enabled
            and not st.is_paused
            and (st.is_finished if is_ro else (st.is_finished or st.total_done > 0))
        )

        role, profile, hf_repo = "", "", None
        m_files: list[dict[str, Any]] = []
        primary: dict[str, Any] = {}
        fmap: dict[str, str] = {}
        partial_selected: set[str] | None = None
        partial_malformed = False
        if found is not None:
            ev, body = found
            hf_repo = (body.get("hf_origin") or {}).get("repo")
            m_files = list(body.get("files") or [])
            with contextlib.suppress(ManifestError):
                primary = primary_torrent_entry(body)
                role = str(primary.get("role", "own"))
                profile = str(primary.get("profile", ""))
                fmap = dict(primary.get("file_map") or {})
            if is_partial_row:
                try:
                    parsed = parse_adopted_partial(
                        raw_p,
                        manifest_ev=ev,
                        body=body,
                        torrent_sha=str(e.get("torrent_sha") or ""),
                    )
                    partial_selected = set(parsed.selected_paths)
                except MalformedPartialSelectionError:
                    partial_selected = set()
                    partial_malformed = True

        safe_total_files = len(m_files)
        safe_total_bytes = sum(int(mf["size"]) for mf in m_files)

        if found is None or meta is None:
            fallback_files = [
                {
                    "path": mf["path"],
                    "size": int(mf["size"]),
                    "done_bytes": 0,
                    "priority": 0,
                    "role": str(mf.get("role") or ""),
                    "status": (
                        "failed"
                        if (mf["path"], str(mf.get("sha256") or "")) in failed_keys
                        else "missing"
                    ),
                }
                for mf in m_files
            ]
            return {
                "btmh": btmh,
                "repo": e["repo"],
                "revision": e["revision"],
                "role": role,
                "profile": profile,
                "hf_repo": hf_repo,
                "mode": mode,
                "read_only": is_ro,
                "partial": is_partial_row,
                "coverage_known": False,
                "safe_total_files": safe_total_files,
                "safe_total_bytes": safe_total_bytes,
                "verified_files": 0,
                "verified_bytes": 0,
                "done_bytes": 0,
                "skipped_unsafe_count": 0,
                "skipped_unlisted_count": 0,
                "files": fallback_files,
                "skipped_files": [],
            }

        idx_map = {tf.path: i for i, tf in enumerate(meta.files) if not tf.is_pad}
        save_p = Path(e["save_path"])
        files_out: list[dict[str, Any]] = []
        verified_files, verified_bytes, total_done_bytes = 0, 0, 0

        for mf in m_files:
            rel = str(mf["path"])
            exp_sz = int(mf["size"])
            sha = str(mf.get("sha256") or "")
            tor_rel = fmap.get(rel, rel)
            idx = idx_map.get(tor_rel)
            prio = int(prios[idx]) if (idx is not None and idx < len(prios)) else 0
            fp = save_p / meta.name / tor_rel
            raw_done = int(fprog[idx]) if (idx is not None and idx < len(fprog)) else 0

            done_b, status = 0, "missing"
            if (rel, sha) in failed_keys:
                done_b, status = 0, "failed"
            elif is_ro:
                unselected_partial = is_partial_row and (
                    partial_malformed or partial_selected is None or rel not in partial_selected
                )
                if unselected_partial:
                    done_b, prio, status = 0, 0, "missing"
                elif is_checking:
                    done_b, status = min(exp_sz, max(0, raw_done)), "checking"
                elif st is not None:
                    done_b = 0 if exp_sz == 0 else min(exp_sz, max(0, raw_done))
                    complete = (
                        bool(st.is_finished or fp.is_file()) if exp_sz == 0 else done_b >= exp_sz
                    )
                    status = (
                        ("seeding" if is_actively_seeding else "verified")
                        if complete
                        else "missing"
                    )
                elif fp.is_file() and fp.stat().st_size == exp_sz:
                    done_b, status = exp_sz, "verified"
            elif st is not None:
                if exp_sz == 0:
                    complete = bool(
                        fp.is_file() or (prio > 0 and st.is_finished) or (rel, sha) in verified_keys
                    )
                    if is_checking and prio > 0:
                        status = "checking"
                    elif complete:
                        status = "seeding" if (is_actively_seeding and prio > 0) else "verified"
                    elif prio > 0:
                        status = "downloading"
                else:
                    done_b = min(exp_sz, max(0, raw_done))
                    if is_checking and (prio > 0 or done_b > 0):
                        status = "checking"
                    elif done_b >= exp_sz:
                        status = "seeding" if is_actively_seeding else "verified"
                    elif prio > 0:
                        status = "downloading"
            elif fp.is_file():
                if (rel, sha) in verified_keys and fp.stat().st_size == exp_sz:
                    done_b, status = exp_sz, "verified"

            if status in ("seeding", "verified"):
                verified_files += 1
                verified_bytes += exp_sz
            total_done_bytes += done_b
            files_out.append(
                {
                    "path": rel,
                    "size": exp_sz,
                    "done_bytes": done_b,
                    "priority": prio,
                    "role": str(mf.get("role") or ""),
                    "status": status,
                }
            )

        skipped_files: list[dict[str, Any]] = []
        skipped_unsafe_count, skipped_unlisted_count = 0, 0
        if primary and is_external(primary):
            mapped_tor_paths = set(fmap.values())
            for tf in meta.regular_files:
                if tf.path in mapped_tor_paths:
                    continue
                try:
                    safety.classify_file_role(tf.path)
                except safety.SafetyError as exc:
                    st_skip = "skipped_unsafe"
                    reason = str(exc)
                    skipped_unsafe_count += 1
                else:
                    st_skip = "skipped_unlisted"
                    reason = "not listed in signed manifest"
                    skipped_unlisted_count += 1
                skipped_files.append(
                    {
                        "path": tf.path,
                        "size": int(tf.length),
                        "done_bytes": 0,
                        "priority": 0,
                        "status": st_skip,
                        "reason": reason,
                    }
                )

        return {
            "btmh": btmh,
            "repo": e["repo"],
            "revision": e["revision"],
            "role": role,
            "profile": profile,
            "hf_repo": hf_repo,
            "mode": mode,
            "read_only": is_ro,
            "partial": is_partial_row or verified_files < safe_total_files,
            "coverage_known": True,
            "safe_total_files": safe_total_files,
            "safe_total_bytes": safe_total_bytes,
            "verified_files": verified_files,
            "verified_bytes": verified_bytes,
            "done_bytes": total_done_bytes,
            "skipped_unsafe_count": skipped_unsafe_count,
            "skipped_unlisted_count": skipped_unlisted_count,
            "files": files_out,
            "skipped_files": skipped_files,
        }

    def _models_search(self, query: str = "", *, limit: int = 100) -> list[dict[str, Any]]:
        """Local-only trust-ranked model search with canonical IDs and pull commands (D6)."""
        rows = self.index.search_detailed(query, limit=limit)
        by_btmh = {it["btmh"]: it for it in self._torrent_report_items()}
        out: list[dict[str, Any]] = []
        for r in rows:
            npub = _safe_npub(r["pubkey"])
            canonical_id = f"{npub}/{r['repo']}" if npub else r["repo"]
            pull_cmd = (
                f"{APP_NAME} pull --hf-cache {shlex.quote(canonical_id)} "
                f"--revision {shlex.quote(r['revision'])}"
            )
            tracked_item = by_btmh.get(r["btmh"])
            out.append(
                {
                    **r,
                    "npub": npub,
                    "canonical_id": canonical_id,
                    "pull_command": pull_cmd,
                    "tracked": tracked_item is not None,
                    "serving": bool(tracked_item and tracked_item["serving"]),
                }
            )
        return out

    async def _bounties_view(self) -> dict[str, Any]:
        """Pure read-only local bounties and payment ledger view (D7; zero mutations, zero network)."""
        now = int(time.time())
        se_by_btmh = {e["btmh"]: e for e in self.seeding.list_entries()}
        enrollments: list[dict[str, Any]] = []
        for row in self.store.active_bounty_enrolments(now):
            se = se_by_btmh.get(row["btmh"])
            enrollments.append(
                {
                    "bounty_id": str(row["bounty_id"]),
                    "btmh": str(row["btmh"]),
                    "pubkey": str(row["pubkey"]),
                    "npub": _safe_npub(str(row["pubkey"])),
                    "end_at": int(row["end_at"]),
                    "expires_in_s": max(0, int(row["end_at"]) - now),
                    "repo": str(se["repo"]) if se else "",
                    "revision": str(se["revision"]) if se else "",
                }
            )

        offers: list[dict[str, Any]] = []
        for ev in self.store.list_bounty_events(kind=KIND_BOUNTY_OFFER):
            try:
                body = verify_bounty_offer(ev)
            except (BountyEventError, ValueError):
                continue
            esc_st = get_offer_settlement(body)
            if esc_st is None:
                continue
            if (
                int(esc_st["chain_id"]) != 31337
                and str(esc_st["contract"]).lower() != SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
            ):
                continue
            start_at, end_at = int(body["start_at"]), int(body["end_at"])
            status = str(body["status"])
            offers.append(
                {
                    "bounty_id": str(body["bounty_id"]),
                    "sponsor_pubkey": ev.pubkey,
                    "sponsor_npub": _safe_npub(ev.pubkey),
                    "btmh": str(body["btmh"]),
                    "revision": str(body["revision"]),
                    "chain_asset": str(body["chain_asset"]),
                    "amount_per_epoch": str(body["amount_per_epoch"]),
                    "budget": str(body["budget"]),
                    "max_slots": int(body["max_slots"]),
                    "epoch_length_s": int(body["epoch_length_s"]),
                    "start_at": start_at,
                    "end_at": end_at,
                    "status": status,
                    "active_now": status == "active" and start_at <= now < end_at,
                }
            )

        ledger = await asyncio.to_thread(
            read_ledger_snapshot, self.paths.ledger_path, extra_secrets=self._runtime_secrets()
        )
        return {
            "read_only": True,
            "note": (
                "Read-only local view. ShardBee never auto-pays and makes zero network requests "
                "from the UI."
            ),
            "enrolments": enrollments,
            "offers": offers,
            "ledger": ledger,
        }

    async def pin_torrent_guarded(self, btmh: str) -> tuple[int, dict[str, Any]]:
        if not is_valid_btmh(btmh):
            return 400, {"ok": False, "error": "invalid btmh"}
        if (entry := self.store.get_seeding_entry(btmh)) is None:
            return 404, {"ok": False, "seed_enabled": self.config.seeding.seed_enabled}
        if (
            not entry["read_only"]
            and (
                found := self.store.get_manifest(entry["pubkey"], entry["repo"], entry["revision"])
            )
            is not None
        ):
            try:
                await self.ensure_torrent(
                    entry["pubkey"],
                    entry["repo"],
                    found[1],
                    save_path=None if self.engine.has_torrent(btmh) else entry["save_path"],
                    pin=True,
                    default_priority=4,
                    requested_file=None,
                )
            except InsufficientCapacityError as exc:
                return 507, {
                    "ok": False,
                    "error": redact_text(str(exc), extra_secrets=self._runtime_secrets()),
                }
            except SwapBusyError as exc:
                return 503, {
                    "ok": False,
                    "error": redact_text(str(exc), extra_secrets=self._runtime_secrets()),
                }
        else:
            self.seeding.pin(btmh)
        return 200, {"ok": True, "seed_enabled": self.config.seeding.seed_enabled}

    async def unpin_torrent_guarded(self, btmh: str) -> tuple[int, dict[str, Any]]:
        if not is_valid_btmh(btmh):
            return 400, {"ok": False, "error": "invalid btmh"}
        async with self._torrent_locks.setdefault(btmh, asyncio.Lock()):
            if self.store.get_seeding_entry(btmh) is None:
                return 404, {"ok": False, "seed_enabled": self.config.seeding.seed_enabled}
            self.reconcile_bounty_enrolments()
            if self.store.has_active_bounty(btmh):
                return 409, {
                    "ok": False,
                    "error": "cannot unpin release with an active paid bounty enrollment",
                    "seed_enabled": self.config.seeding.seed_enabled,
                }
            ok = self.seeding.unpin(btmh)
            return (200 if ok else 404), {
                "ok": ok,
                "seed_enabled": self.config.seeding.seed_enabled,
            }

    async def remove_torrent_guarded(
        self, btmh: str, *, delete_files: bool = False
    ) -> tuple[int, dict[str, Any]]:
        if not is_valid_btmh(btmh):
            return 400, {"removed": False, "error": "invalid btmh"}
        async with self._torrent_locks.setdefault(btmh, asyncio.Lock()):
            if self.store.get_seeding_entry(btmh) is None:
                return 404, {"removed": False, "error": "torrent not found"}
            self.reconcile_bounty_enrolments()
            if self.store.has_active_bounty(btmh):
                return 409, {
                    "removed": False,
                    "error": "cannot remove release with an active paid bounty enrollment",
                }
            if self.seeding.is_leased(btmh):
                return 503, {
                    "removed": False,
                    "error": "release is busy with active reads; retry later",
                }
            ok = self.seeding.remove_entry(self.engine, btmh, delete_files=delete_files)
            self._clear_btmh_caches(btmh)
            if self._proxy is not None:
                self._proxy.streamer.invalidate(btmh)
            return (200 if ok else 404), {"removed": ok}

    def _build_control_app(self) -> web.Application:
        app = web.Application(middlewares=[build_control_security_middleware(self)])

        async def _status(_req: web.Request) -> web.Response:
            c = self.config.seeding
            items = self._torrent_report_items()
            return web.json_response(
                {
                    "pid": os.getpid(),
                    "proxy_url": self.proxy_url,
                    "control_url": self.control_url,
                    "bt_port": self.engine.listen_port,
                    "seed_enabled": c.seed_enabled,
                    "caps": {
                        "max_upload_bps": c.max_upload_bps,
                        "max_storage_bytes": c.max_storage_bytes,
                        "max_active_torrents": c.max_active_torrents,
                        "min_free_bytes": c.min_free_bytes,
                    },
                    "active_torrents": len(self.engine.list_keys()),
                    "tracked_torrents": len(items),
                    "managed_bytes": self.seeding.total_managed_bytes(),
                    "torrents": items,
                }
            )

        async def _torrents(_req: web.Request) -> web.Response:
            return web.json_response({"torrents": self._torrent_report_items()})

        async def _add(req: web.Request) -> web.Response:
            d = await req.json()
            raw = base64.b64decode(d["torrent_b64"]) if d.get("torrent_b64") else None
            try:
                m_ev = Event.from_dict(d["manifest_ev"]) if d.get("manifest_ev") else None
                key, meta, _ = await self.ensure_torrent(
                    d["pubkey"],
                    d["repo"],
                    d["manifest"],
                    manifest_ev=m_ev,
                    torrent_bytes=raw,
                    save_path=d.get("save_path"),
                    pin=bool(d.get("pin", False)),
                    read_only=bool(d.get("read_only", False)),
                    default_priority=int(d.get("default_priority", 4)),
                )
            except InsufficientCapacityError as exc:
                return web.json_response({"error": str(exc)}, status=507)
            except SwapBusyError as exc:
                return web.json_response({"error": str(exc)}, status=503)
            except (ManifestError, PinConflictError, ValueError) as exc:
                return web.json_response({"error": str(exc)}, status=409)
            se = self.store.get_seeding_entry(key)
            return web.json_response(
                {
                    "btmh": key,
                    "btih": meta.btih,
                    "name": meta.name,
                    "torrent_sha": (se or {}).get("torrent_sha", ""),
                    "seed_enabled": self.config.seeding.seed_enabled,
                }
            )

        async def _pin(req: web.Request) -> web.Response:
            btmh = req.match_info["btmh"]
            if req.method == "DELETE":
                st_code, payload = await self.unpin_torrent_guarded(btmh)
                return web.json_response(payload, status=st_code)
            st_code, payload = await self.pin_torrent_guarded(btmh)
            return web.json_response(payload, status=st_code)

        async def _delete(req: web.Request) -> web.Response:
            btmh = req.match_info["btmh"]
            del_files = req.query.get("delete_files", "").lower() in ("1", "true", "yes")
            st_code, payload = await self.remove_torrent_guarded(btmh, delete_files=del_files)
            return web.json_response(payload, status=st_code)

        async def _bounty_enrol(req: web.Request) -> web.Response:
            def _deny(msg: str) -> web.Response:
                return web.json_response({"ok": False, "error": msg}, status=409)

            self.reconcile_bounty_enrolments()
            d = await req.json()
            btmh, pubkey, bid, end_at = (
                str(d.get("btmh") or ""),
                str(d.get("pubkey") or ""),
                str(d.get("bounty_id") or ""),
                int(d.get("end_at") or 0),
            )
            if end_at and end_at <= int(time.time()):
                return _deny("bounty offer has already ended")
            if not self.config.seeding.seed_enabled:
                return _deny("daemon is running with --no-seed; cannot enroll in paid seeding")
            if bid:
                for ev in self.store.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_OFFER):
                    try:
                        offer_body = verify_bounty_offer(ev)
                    except (BountyEventError, ValueError):
                        continue
                    try:
                        validate_escrow_offer(offer_body)
                    except ValueError as exc:
                        return _deny(str(exc))
                    break
            with self.seeding.lease(btmh, self.engine):
                entry = self.store.get_seeding_entry(btmh)
                if self.store.has_adopted_partial(btmh):
                    return _deny(
                        "partial adopted releases are not eligible for paid bounties; full safe manifest coverage is required"
                    )
                st = self.engine.status(btmh) if self.engine.has_torrent(btmh) else None
                if entry is None or st is None or not st.is_finished or st.is_paused:
                    return _deny(
                        "release must be fully downloaded and actively seeding before enrollment"
                    )
                found, meta = (
                    self.store.get_manifest(entry["pubkey"], entry["repo"], entry["revision"]),
                    self._meta_cache.get(btmh),
                )
                if found is None or meta is None:
                    return _deny("verified manifest metadata missing for release")
                ok_elig, elig_reason = release_eligible(
                    found[1], found[0].pubkey, trusted_crawlers=self.config.trusted_crawlers
                )
                if not ok_elig:
                    return _deny(elig_reason)
                from shardbee.bounty.proof import ProofError, verify_full_safe_coverage

                body, fmap, save_p = (
                    found[1],
                    primary_torrent_entry(found[1]).get("file_map") or {},
                    Path(entry["save_path"]),
                )
                if entry["read_only"]:
                    from shardbee import safety as _safety
                    from shardbee.adopt import require_view_under

                    try:
                        require_view_under(self.paths.adopted_dir, save_p)
                    except _safety.SafetyError:
                        return _deny("read-only release view is outside adopted_dir")
                h = self.engine._get_handle(btmh)
                prios = self.engine.get_file_priorities(btmh)
                idx_by_path = {f.path: i for i, f in enumerate(meta.files) if not f.is_pad}
                plen = meta.piece_length
                for mf in body.get("files") or []:
                    rel = mf["path"]
                    fidx = idx_by_path.get(fmap.get(rel, rel))
                    if fidx is None or fidx >= len(prios) or prios[fidx] <= 0:
                        return _deny(f"release file not selected for seeding: {rel}")
                    tf = meta.files[fidx]
                    if tf.length > 0 and any(
                        not h.have_piece(p)
                        for p in range(
                            tf.piece_offset // plen, (tf.piece_offset + tf.length - 1) // plen + 1
                        )
                    ):
                        return _deny(f"release missing verified pieces for: {rel}")
                inv = self._verified_inventory.get(btmh)
                try:
                    new_inv = await asyncio.to_thread(
                        verify_full_safe_coverage,
                        save_p,
                        meta,
                        body,
                        allow_symlinks=bool(entry["read_only"]),
                        check_sha256=True,
                        inventory=dict(inv) if inv is not None else None,
                    )
                except ProofError as exc:
                    self._verified_inventory.pop(btmh, None)
                    if entry["read_only"]:
                        await self.withdraw_corrupt_ro(btmh, expected_save_path=str(save_p))
                    return _deny(str(exc))
                cur_entry = self.store.get_seeding_entry(btmh)
                cur_st = self.engine.status(btmh) if self.engine.has_torrent(btmh) else None
                if (
                    cur_entry is None
                    or cur_st is None
                    or not cur_st.is_finished
                    or cur_st.is_paused
                    or self.store.has_adopted_partial(btmh)
                    or os.path.abspath(cur_entry["save_path"]) != os.path.abspath(save_p)
                    or bool(cur_entry["read_only"]) != bool(entry["read_only"])
                ):
                    self._verified_inventory.pop(btmh, None)
                    return _deny("release changed or was removed during enrollment verification")
                self._verified_inventory[btmh] = new_inv
                self.store.mark_manifest_files_verified(
                    entry["pubkey"], entry["repo"], entry["revision"], body, btmh
                )
                self.store.upsert_bounty_enrolment(
                    bid or btmh,
                    btmh,
                    pubkey,
                    end_at or int(time.time()) + 86400,
                    bool(cur_entry["pinned"]),
                )
                self.seeding.pin(btmh)
                self.activate_bounty_peer_id(pubkey)
                self._schedule_enrol_expiry()
                return web.json_response(
                    {"ok": True, "btmh": btmh, "bt_port": self.engine.listen_port, "pinned": True}
                )

        async def _adopt(req: web.Request) -> web.Response:
            from shardbee.adopt import adopt_hf_cache

            d = await req.json()
            rep = await adopt_hf_cache(
                d.get("hf_cache_dir"),
                paths=self.paths,
                daemon=self,
                pin=bool(d.get("pin", False)),
                partial=bool(d.get("partial", False)),
            )
            return web.json_response(
                {"adopted": [x.to_dict(full=True) for x in rep.adopted], "rejected": rep.rejected}
            )

        async def _shutdown(_req: web.Request) -> web.Response:
            self.shutdown_event.set()
            return web.json_response({"shutting_down": True})

        for m, path, fn in (
            ("GET", "/v1/status", _status),
            ("GET", "/v1/torrents", _torrents),
            ("POST", "/v1/torrents/add", _add),
            ("POST", "/v1/adopt", _adopt),
            ("POST", "/v1/torrents/{btmh}/pin", _pin),
            ("DELETE", "/v1/torrents/{btmh}/pin", _pin),
            ("DELETE", "/v1/torrents/{btmh}", _delete),
            ("POST", "/v1/bounties/enrol", _bounty_enrol),
            ("POST", "/v1/shutdown", _shutdown),
        ):
            app.router.add_route(m, path, fn)
        register_ui_routes(app, self)
        return app

    async def start(self) -> Daemon:
        from shardbee.seedbox import check_primary_ip_guard, parse_forbidden_bt_ips

        try:
            check_primary_ip_guard(
                bt_listen=self.config.bt_listen_interfaces,
                bt_outgoing=self.config.bt_outgoing_interfaces,
                bt_announce_ip=self.config.bt_announce_ip,
                allow_primary_ip=self.config.allow_primary_ip,
                forbidden_ips=parse_forbidden_bt_ips(self.config.forbidden_bt_ips),
            )
            self._acquire_lock()
        except BaseException:
            self.store.close()
            raise
        try:
            if self.config.emit_notice:
                self.notice_emitted = maybe_emit_first_run_notice(
                    self.paths, stream=self.config.notice_stream
                )
            self.control_token = secrets.token_hex(32)
            if self.relay_pool is not None:
                await self.relay_pool.__aenter__()

            self.shim.start()
            self.reconcile_bounty_enrolments()
            scfg = SessionConfig(
                listen_interfaces=self.config.bt_listen_interfaces,
                allow_loopback_urls=self.config.allow_loopback,
                allowed_url_prefixes=(self.shim.url_prefix,),
                upload_rate_limit=self.config.seeding.max_upload_bps
                if self.config.seeding.seed_enabled
                else 0,
                peer_fingerprint=self._initial_peer_fingerprint(),
                enable_dht=self.config.enable_dht,
                outgoing_interfaces=self.config.bt_outgoing_interfaces,
                announce_ip=self.config.bt_announce_ip,
            )
            self._engine = LibtorrentEngine(
                scfg,
                on_finished=self._on_torrent_finished,
                on_checked=self._on_torrent_checked,
                on_error=self._on_torrent_error,
            )
            self._engine.start()
            self._engine.apply_settings(self.seeding.session_settings())
            await asyncio.to_thread(self.seeding.sweep_stale_evictions)
            await asyncio.to_thread(self._restore_seeding_entries)
            for ev_k in self.seeding.enforce(self._engine):
                self._clear_btmh_caches(ev_k)
            self._proxy = HFProxyServer(
                store=self.store,
                index=self.index,
                resolver=self.resolver,
                engine=self._engine,
                ensure_torrent=lambda pk, r, b, req_f=None: self.ensure_torrent(
                    pk, r, b, default_priority=0, requested_file=req_f
                ),
                on_file_verified=lambda _pk, _r, _rev, _rel, _sha, k: self.seeding.touch(k),
                lease_fn=lambda k, enf=True: self.seeding.lease(k, self.engine, run_enforce=enf),
                open_read_source=self.open_proxy_read_source,
                should_prewarm=self.should_prewarm,
                on_integrity_failure=self._withdraw_ro,
                config=ProxyConfig(
                    host=self.config.proxy_host,
                    port=self.config.proxy_port,
                    hf_upstream=self.config.hf_upstream,
                    allow_hf_fallback=self.config.allow_hf_fallback,
                    allow_loopback_upstream=self.config.allow_loopback,
                    enforce_profile_plen=self.config.enforce_profile_plen,
                ),
            )
            await self._proxy.start()
            self._ctrl_runner = web.AppRunner(self._build_control_app())
            await self._ctrl_runner.setup()
            self._ctrl_site = web.TCPSite(
                self._ctrl_runner, self.config.control_host, self.config.control_port
            )
            await self._ctrl_site.start()
            self.control_port = self._ctrl_site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            assert self._lock_fp is not None
            self._lock_fp.seek(0)
            self._lock_fp.truncate()
            self._lock_fp.write(
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "proxy_url": self.proxy_url,
                        "control_url": self.control_url,
                        "bt_port": self.engine.listen_port,
                        "ui_enabled": self.config.ui_enabled,
                    }
                )
                + "\n"
            )
            self._lock_fp.flush()
            write_secret_file(self.paths.token_file, self.control_token + "\n")
            self._wrote_token = True
            return self
        except BaseException:
            await self.stop()
            raise

    async def stop(self) -> None:
        if self._enrol_timer is not None and not self._enrol_timer.done():
            self._enrol_timer.cancel()
        self._enrol_timer = None
        if self._engine is not None:
            for k in self._engine.list_keys():
                if (se := self.store.get_seeding_entry(k)) is not None and se["read_only"]:
                    continue
                with contextlib.suppress(Exception):
                    (self.paths.resume_dir / f"{k}.resume").write_bytes(
                        await self._engine.save_resume_data(k, timeout=2.0)
                    )
        for tmp_eng in list(self._active_temp_engines):
            with contextlib.suppress(Exception):
                tmp_eng.stop()
        self._active_temp_engines.clear()
        if self._proxy is not None:
            await self._proxy.stop()
            self._proxy = None
        if self._ctrl_runner is not None:
            await self._ctrl_runner.cleanup()
            self._ctrl_runner = self._ctrl_site = None
        self._ui_sessions.clear()
        if self._engine is not None:
            self._engine.stop()
            self._engine = None
        await self.seeding.wait_evictions()
        self.shim.stop()
        if self.relay_pool is not None:
            await self.relay_pool.close()
        self.store.close()
        if self._wrote_token:
            with contextlib.suppress(OSError):
                self.paths.token_file.unlink(missing_ok=True)
            self._wrote_token = False
        self._release_lock()

    async def __aenter__(self) -> Daemon:
        return await self.start()

    async def __aexit__(self, *exc: Any) -> None:
        await self.stop()


_DEFAULT_TIMEOUT = object()


class ControlClient:
    """Thin loopback HTTP client for the daemon's token-protected control API."""

    def __init__(self, control_url: str, token: str, *, timeout: float = 10.0) -> None:
        self.control_url, self.token, self.timeout = control_url.rstrip("/"), token.strip(), timeout

    @classmethod
    def from_paths(cls, paths: ShardBeePaths | None = None) -> ControlClient:
        p = paths or get_paths()
        return cls(
            json.loads(p.lock_file.read_text(encoding="utf-8"))["control_url"],
            p.token_file.read_text(encoding="utf-8").strip(),
        )

    def call(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        check: bool = True,
        timeout: float | None | object = _DEFAULT_TIMEOUT,
    ) -> tuple[int, dict[str, Any]]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        hdrs = {
            "Authorization": f"Bearer {self.token}",
            **({"Content-Type": "application/json"} if body is not None else {}),
        }
        eff_timeout: float | None = self.timeout if timeout is _DEFAULT_TIMEOUT else timeout  # type: ignore[assignment]
        with open_http_safe(
            method,
            f"{self.control_url}{path}",
            headers=hdrs,
            body=body,
            timeout=eff_timeout,
            max_redirects=0,
            allow_loopback=True,
        ) as (status, _, resp, _):
            raw = resp.read()
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
            except ValueError as exc:
                raise RuntimeError(
                    f"control {method} {path} returned invalid JSON ({status}): {raw[:200]!r}"
                ) from exc
        if check and status != 200:
            raise RuntimeError(f"control {method} {path} failed ({status}): {parsed}")
        return status, parsed
