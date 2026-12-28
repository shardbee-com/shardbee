"""Shared worker utilities for shardbee-donations publish and verify services."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import hashlib
import ipaddress
import os
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any, Self
from urllib.parse import quote, urlsplit

import aiohttp

from shardbee import safety
from shardbee.bounty.donate_recipe import extract_inline_torrent_bytes
from shardbee.catalog.indexer import read_torrent_blob_from_dir
from shardbee.constants import DATASET_REPO_PREFIX, TORRENT_BLOB_MAX_BYTES
from shardbee.evm import MAINNET_ESCROW_CHAIN_IDS, get_chain_by_slug, get_chain_spec
from shardbee.manifest import primary_torrent_entry
from shardbee.nostr.keys import KeyPair, decode_nip19, encode_npub
from shardbee.payments.escrow import _PinnedResolver, parse_evm_privkey
from shardbee.store import Store
from shardbee.torrent.profile import TorrentMeta, parse_torrent

DEFAULT_CHAIN_CONFIRMATIONS: dict[int, int] = {
    8453: 10,  # Base
    42161: 10,  # Arbitrum One
    137: 64,  # Polygon PoS
}

RPC_ENV_BY_CHAIN: dict[int, str] = {
    8453: "SHARDBEE_RPC_BASE",
    42161: "SHARDBEE_RPC_ARBITRUM",
    137: "SHARDBEE_RPC_POLYGON",
}

DEFAULT_PUBLISH_PACE_S = 1.2  # 50 events/min ceiling (< 60/min relay write_policy)


def write_worker_heartbeat(state_dir: Path, *, now: int | None = None) -> Path:
    """Atomically touch/write worker heartbeat timestamp for container healthchecks."""
    state_dir.mkdir(parents=True, exist_ok=True)
    hb = state_dir / "heartbeat"
    tmp = state_dir / f".heartbeat.{os.getpid()}.tmp"
    ts = int(time.time()) if now is None else int(now)
    tmp.write_text(f"{ts}\n", encoding="ascii")
    os.replace(tmp, hb)
    return hb


class WorkerLock:
    """Exclusive non-blocking process lock guarding local SQLite worker state."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = Path(lock_path)
        self._fd: int | None = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.ftruncate(fd, 0)
            os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            self._fd = fd
        except OSError as exc:
            os.close(fd)
            raise RuntimeError(
                f"another worker instance already holds lock {self.lock_path}: {exc}"
            ) from exc

    def release(self) -> None:
        if self._fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(self._fd)
            self._fd = None

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


def load_nostr_key_from_path(path: Path) -> KeyPair:
    """Load a Nostr KeyPair from an nsec1... or 64-hex secret file (e.g. Docker secret or 0600 file)."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Nostr key file not found: {p}")
    raw = p.read_text(encoding="ascii").strip()
    if not raw:
        raise ValueError(f"Nostr key file is empty: {p}")
    if raw.lower().startswith("nsec1"):
        hrp, hex_sk = decode_nip19(raw)
        if hrp != "nsec":
            raise ValueError(f"expected nsec in {p}, got {hrp!r}")
        return KeyPair.from_hex(hex_sk)
    return KeyPair.from_hex(raw)


def load_evm_privkey_from_path(path: Path) -> bytes:
    """Load a 32-byte EVM private key from a 0600 key file or Docker secret."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"EVM private key file not found: {p}")
    raw = p.read_text(encoding="ascii").strip()
    if not raw:
        raise ValueError(f"EVM private key file is empty: {p}")
    return parse_evm_privkey(raw)


def parse_chain_id_key(raw: str) -> int:
    s = raw.strip().lower()
    if s.isdigit():
        cid = int(s)
        if get_chain_spec(cid) is None:
            raise ValueError(f"unsupported EVM chain_id: {cid}")
        return cid
    return get_chain_by_slug(s).chain_id


def parse_chain_rpc_map(
    cli_items: Sequence[str] = (),
    *,
    read_env: bool = True,
) -> dict[int, str]:
    """Parse per-chain RPC URLs from env vars and --rpc-url <chain>=<url> overrides."""
    out: dict[int, str] = {}
    if read_env:
        for cid, env_name in RPC_ENV_BY_CHAIN.items():
            val = os.environ.get(env_name, "").strip()
            if val:
                out[cid] = val
    for item in cli_items:
        s = str(item).strip()
        if "=" not in s:
            raise ValueError(f"invalid --rpc-url {item!r}: expected <chain>=<url>")
        k, v = s.split("=", 1)
        cid = parse_chain_id_key(k)
        url = v.strip()
        if not url:
            raise ValueError(f"empty RPC URL for chain {k!r}")
        out[cid] = url
    return out


def parse_chain_int_map(
    cli_items: Sequence[str] = (),
    *,
    defaults: dict[int, int] | None = None,
    min_value: int = 0,
) -> dict[int, int]:
    """Parse per-chain integer overrides (<chain>=<n> or global <n>)."""
    out: dict[int, int] = dict(defaults or {})
    for item in cli_items:
        s = str(item).strip()
        if "=" in s:
            k, v = s.split("=", 1)
            cid = parse_chain_id_key(k)
            val = int(v.strip())
            if val < min_value:
                raise ValueError(f"value for {k!r} must be >= {min_value}")
            out[cid] = val
        else:
            val = int(s)
            if val < min_value:
                raise ValueError(f"value {val} must be >= {min_value}")
            for cid in MAINNET_ESCROW_CHAIN_IDS:
                out[cid] = val
    return out


def resolve_torrent_meta_safe(
    manifest_body: dict[str, Any],
    *,
    store: Store | None = None,
    torrent_blob_dir: Path | None = None,
    fallback_bytes: bytes | None = None,
) -> tuple[TorrentMeta, bytes] | None:
    """Resolve BEP 52 TorrentMeta from verified local/inline/passed bytes (keyed by torrent_file.sha256)."""
    try:
        entry = primary_torrent_entry(manifest_body)
    except Exception:  # noqa: BLE001
        return None
    btmh = str(entry.get("btmh") or "").strip().lower()
    if len(btmh) != 64:
        return None

    tf = manifest_body.get("torrent_file")
    exp_sha = (
        str(tf.get("sha256") or "").strip().lower()
        if isinstance(tf, dict) and isinstance(tf.get("sha256"), str)
        else ""
    )
    has_valid_sha = len(exp_sha) == 64 and all(c in "0123456789abcdef" for c in exp_sha)

    candidates: list[bytes] = []
    if fallback_bytes:
        candidates.append(fallback_bytes)
    inline = extract_inline_torrent_bytes(manifest_body)
    if inline:
        candidates.append(inline)
    if has_valid_sha:
        if store is not None:
            blob = store.get_torrent_blob(exp_sha)
            if blob:
                candidates.append(blob)
        if torrent_blob_dir is not None:
            blob = read_torrent_blob_from_dir(
                Path(torrent_blob_dir), exp_sha, max_bytes=TORRENT_BLOB_MAX_BYTES
            )
            if blob:
                candidates.append(blob)

    for raw in candidates:
        if not (0 < len(raw) <= TORRENT_BLOB_MAX_BYTES):
            continue
        if exp_sha and hashlib.sha256(raw).hexdigest() != exp_sha:
            continue
        try:
            meta = parse_torrent(raw)
        except (ValueError, KeyError, TypeError):
            continue
        if meta.btmh.lower() == btmh:
            return meta, raw
    return None


def validate_catalog_base_url(url: str, *, allow_loopback: bool = False) -> str:
    """Validate and normalize an optional catalog base URL (HTTPS only unless loopback)."""
    base = str(url).strip().rstrip("/")
    p = urlsplit(base)
    if p.scheme.lower() not in ("https", "http") or not p.hostname or p.query or p.fragment:
        raise ValueError(f"invalid catalog_url: {url!r}")
    if p.scheme.lower() == "http" and not allow_loopback:
        raise ValueError("catalog_url must use https:// (pass --allow-loopback for loopback tests)")
    return base


async def fetch_catalog_torrent_bytes(
    catalog_url: str,
    *,
    pubkey_hex: str,
    repo: str,
    revision: str,
    expected_sha256: str,
    allow_loopback: bool = False,
    timeout: float = 15.0,
    max_bytes: int = TORRENT_BLOB_MAX_BYTES,
) -> bytes | None:
    """Fetch a missing non-inline .torrent from a catalog server and verify its exact sha256."""
    exp_sha = str(expected_sha256).strip().lower()
    if len(exp_sha) != 64 or not all(c in "0123456789abcdef" for c in exp_sha):
        return None
    repo_clean = str(repo).strip().strip("/")
    rev_clean = str(revision).strip()
    if not repo_clean or not rev_clean:
        return None
    base = validate_catalog_base_url(catalog_url, allow_loopback=allow_loopback)
    npub = encode_npub(pubkey_hex)
    if repo_clean.startswith(DATASET_REPO_PREFIX):
        ds_name = repo_clean[len(DATASET_REPO_PREFIX) :]
        if not ds_name:
            return None
        encoded_name = "/".join(quote(seg, safe="") for seg in ds_name.split("/"))
        url = (
            f"{base}/api/v1/datasets/{quote(npub, safe='')}/{encoded_name}/release.torrent"
            f"?rev={quote(rev_clean, safe='')}"
        )
    else:
        encoded_repo = "/".join(quote(seg, safe="") for seg in repo_clean.split("/"))
        url = (
            f"{base}/api/v1/models/{quote(npub, safe='')}/{encoded_repo}/release.torrent"
            f"?rev={quote(rev_clean, safe='')}"
        )
    p = urlsplit(url)
    host = p.hostname or ""
    ips = safety.resolve_url_ips(
        url,
        allow_loopback=allow_loopback,
        allowed_schemes=frozenset({"https", "http"} if allow_loopback else {"https"}),
    )
    if p.scheme.lower() == "http":
        for ip in ips:
            if not ipaddress.ip_address(ip).is_loopback:
                raise safety.SSRFError(f"plain http catalog_url disallowed for non-loopback {ip}")
    connector = aiohttp.TCPConnector(resolver=_PinnedResolver(host, ips), force_close=True)
    client_timeout = aiohttp.ClientTimeout(total=timeout)
    try:
        async with (
            aiohttp.ClientSession(connector=connector, timeout=client_timeout) as session,
            session.get(
                url,
                headers={"Accept": "application/x-bittorrent"},
                allow_redirects=False,
            ) as resp,
        ):
            if resp.status != 200:
                return None
            buf = bytearray()
            async for chunk in resp.content.iter_chunked(16384):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    return None
            raw = bytes(buf)
    except (aiohttp.ClientError, TimeoutError, OSError):
        return None
    if not raw or hashlib.sha256(raw).hexdigest() != exp_sha:
        return None
    return raw


class RelayPublishPacer:
    """Paces Nostr event publication below the relay's 60 events/min per-pubkey limit."""

    def __init__(
        self,
        min_interval_s: float = DEFAULT_PUBLISH_PACE_S,
        *,
        monotonic_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.min_interval_s = max(0.0, float(min_interval_s))
        self._monotonic = monotonic_fn
        self._sleep = sleep_fn
        self._lock = asyncio.Lock()
        self._next_allowed = 0.0

    async def wait_turn(self) -> None:
        if self.min_interval_s <= 0:
            return
        async with self._lock:
            now = self._monotonic()
            delay = self._next_allowed - now
            if delay > 0:
                await self._sleep(delay)
                now = self._monotonic()
            self._next_allowed = now + self.min_interval_s
