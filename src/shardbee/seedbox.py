"""Standalone unprivileged, strictly keyless BitTorrent seedbox over LibtorrentEngine (M9 D9).

Key invariants:
- Strictly keyless: never creates or reads identity.nsec and never publishes Nostr EVENTs.
- Clean SSD (--state-dir) vs HDD (--data-dir) separation; refuses to start or download if
  --data-dir is missing so weights never spill onto the OS root filesystem.
- Refuses to bind/run on operator-configured forbidden primary IPs (via SHARDBEE_FORBIDDEN_BT_IPS
  or repeatable --forbid-bt-ip) unless explicitly overridden with --allow-primary-ip.
- Independent seedbox.sqlite3 (NOT Daemon / seeding_entries): supports BOTH hybrid v1+v2
  and pure safe BT v1 (ext-btv1-1) swarms with metadata-first safe-file & size gating,
  full logical total_wanted quota reservation, physical-deletion wait before replacement
  admission, pinned protection, 24h eviction hysteresis, and fastresume across restarts.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit

from shardbee import net, safety
from shardbee.catalog.downloads import build_magnet_uri
from shardbee.catalog.scraper import fetch_scrape_batch
from shardbee.constants import (
    CURATOR_MAX_FUTURE_SKEW_S,
    CURATOR_TRUST_D,
    DEFAULT_BT_LISTEN_INTERFACES,
    DEFAULT_HF_ENDPOINT,
    DEFAULT_NOSTR_RELAYS,
    DEFAULT_SCRAPE_BATCH_SIZE,
    DEFAULT_SEEDBOX_EVICT_HYSTERESIS_S,
    DEFAULT_SEEDBOX_POLL_INTERVAL_S,
    DEFAULT_SEEDBOX_STATUS_INTERVAL_S,
    FORBIDDEN_BT_IPS_ENV,
    FORBIDDEN_PRIMARY_BT_IPS,
    KIND_MANIFEST,
    PRIMARY_TRACKER_ANNOUNCE,
    PRIMARY_TRACKER_SCRAPE,
    TORRENT_BLOB_MAX_BYTES,
)
from shardbee.curator import (
    CURATOR_EVENTS_TABLE_SQL,
    CuratorError,
    fetch_curator_docs_resilient,
    load_curator_events as _load_curator_events,
    merge_trust_policies,
    upsert_curator_event as _upsert_curator_event,
)
from shardbee.dataset_policy import is_dataset_body, release_eligible
from shardbee.engine import (
    MAX_RESUME_BYTES,
    LibtorrentEngine,
    SessionConfig,
    manifest_file_priorities,
)
from shardbee.manifest import (
    ManifestError,
    is_ext_btv1_manifest,
    is_external,
    manifest_asset_type,
    primary_torrent_entry,
    verify_manifest_event,
)
from shardbee.nostr.event import Event, select_winning_event
from shardbee.nostr.keys import decode_nip19
from shardbee.nostr.relay import RelayPool
from shardbee.torrent.profile import parse_torrent
from shardbee.torrent.v1 import parse_v1_torrent
from shardbee.webseed_shim import WebSeedShim

_LOG = logging.getLogger(__name__)
DEFAULT_OFFICIAL_SEEDER_NPUB = "npub1wxlx6y8am4wsq6yqusgdv4sjy30rl3lgl6nut56a79st9e8hlxrqa652wl"
DEFAULT_SEEDBOX_MIN_FREE = "20GB"
DEFAULT_SEEDBOX_META_BACKOFF_S = 900.0
DEFAULT_SEEDBOX_MAX_META_ATTEMPTS = 4
DEFAULT_SEEDBOX_SYNC_MAX_PAGES = 10
_MAX_SEEDBOX_TRACKERS = 16
_ALLOWED_TRACKER_SCHEMES = frozenset({"http", "https", "udp"})
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_CHECKING_RESUME_STATES = frozenset(
    {"checking_files", "queued_for_checking", "checking_resume_data"}
)

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)\s*\Z")
_SIZE_UNITS: dict[str, int] = {
    "": 1,
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "pb": 1000**5,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
    "pib": 1024**5,
}

_SEEDBOX_SCHEMA_SQL = (
    """
CREATE TABLE IF NOT EXISTS swarms (
    swarm_key TEXT PRIMARY KEY,
    release_kind TEXT NOT NULL,
    btih TEXT NOT NULL,
    btmh TEXT NOT NULL DEFAULT '',
    pubkey TEXT NOT NULL,
    repo TEXT NOT NULL,
    revision TEXT NOT NULL,
    save_path TEXT NOT NULL,
    total_wanted INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    official INTEGER NOT NULL DEFAULT 0,
    seeders INTEGER,
    state TEXT NOT NULL DEFAULT 'active',
    admitted_at REAL NOT NULL,
    completed_at REAL,
    updated_at REAL NOT NULL,
    trackers_json TEXT NOT NULL,
    manifest_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discovered_manifests (
    swarm_key TEXT PRIMARY KEY,
    release_kind TEXT NOT NULL,
    btih TEXT NOT NULL,
    btmh TEXT NOT NULL DEFAULT '',
    pubkey TEXT NOT NULL,
    repo TEXT NOT NULL,
    revision TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    estimated_bytes INTEGER,
    trackers_json TEXT NOT NULL,
    event_json TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    last_meta_fail_at REAL
);
"""
    + CURATOR_EVENTS_TABLE_SQL
)


class SeedboxError(RuntimeError):
    """Base error for standalone seedbox operations."""


class SeedboxMountError(SeedboxError):
    """Raised when --data-dir is missing, unmounted, or not writable."""


class PrimaryIPGuardError(SeedboxError):
    """Raised when seedbox would emit BitTorrent traffic from a forbidden primary host IP."""


def parse_byte_size(raw: str | int, *, allow_zero: bool = False) -> int:
    """Parse decimal SI (KB/MB/GB/TB = 10^3n) or binary IEC (KiB/MiB/GiB/TiB = 2^10n) byte sizes."""
    if isinstance(raw, bool):
        raise TypeError("byte size cannot be a boolean")
    if isinstance(raw, int):
        if raw < 0 or (raw == 0 and not allow_zero):
            raise ValueError(f"byte size must be positive: {raw}")
        return raw
    if not isinstance(raw, str):
        raise TypeError(f"byte size must be str or int, got {type(raw).__name__}")
    m = _SIZE_RE.match(raw)
    if not m:
        raise ValueError(f"invalid byte size: {raw!r} (expected e.g. '2TB', '500GiB', '20GB')")
    num_s, unit_s = m.group(1), m.group(2).lower()
    mult = _SIZE_UNITS.get(unit_s)
    if mult is None:
        raise ValueError(
            f"unsupported byte size unit {m.group(2)!r} (use B, KB/MB/GB/TB or KiB/MiB/GiB/TiB)"
        )
    val = int(float(num_s) * mult)
    if val < 0 or (val == 0 and not allow_zero):
        raise ValueError(f"byte size must be positive: {raw!r}")
    return val


def parse_pubkey_or_npub(raw: str) -> str:
    s = raw.strip()
    if s.startswith("npub1"):
        hrp, hex_pk = decode_nip19(s)
        if hrp != "npub" or len(hex_pk) != 64:
            raise ValueError(f"invalid npub: {raw!r}")
        return hex_pk.lower()
    low = s.lower()
    if len(low) == 64 and all(c in "0123456789abcdef" for c in low):
        return low
    raise ValueError(f"invalid pubkey or npub: {raw!r}")


def _normalize_ip_token(raw: str) -> str | None:
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


def parse_forbidden_bt_ips(
    cli_values: str | Iterable[str] = (),
    *,
    env_value: str | None = None,
    read_env: bool = True,
) -> frozenset[str]:
    """Parse & validate forbidden BitTorrent IPs from SHARDBEE_FORBIDDEN_BT_IPS and --forbid-bt-ip."""
    out: set[str] = set()
    sources: list[str] = list(FORBIDDEN_PRIMARY_BT_IPS)
    raw_env = (
        os.environ.get(FORBIDDEN_BT_IPS_ENV, "")
        if (read_env and env_value is None)
        else (env_value or "")
    )
    if raw_env:
        sources.append(raw_env)
    if isinstance(cli_values, str):
        sources.append(cli_values)
    else:
        sources.extend(cli_values)
    for item in sources:
        for tok in re.split(r"[\s,]+", str(item).strip()):
            if not tok:
                continue
            try:
                out.add(str(ipaddress.ip_address(tok)))
            except ValueError as exc:
                raise ValueError(f"invalid forbidden BitTorrent IP: {tok!r}") from exc
    return frozenset(out)


def _extract_ips_from_spec(spec: str) -> set[str]:
    ips: set[str] = set()
    for part in spec.split(","):
        tok = part.strip()
        if not tok:
            continue
        if tok.startswith("["):
            end = tok.find("]")
            host = tok[1:end] if end > 0 else tok
        elif tok.count(":") == 1:
            host = tok.split(":", 1)[0]
        else:
            host = tok
        host = host.strip()
        if host:
            norm = _normalize_ip_token(host)
            ips.add(norm if norm is not None else host)
    return ips


def detect_local_ipv4_addresses() -> frozenset[str]:
    """Read local Linux IPv4 host addresses from /proc/net/fib_trie without opening sockets."""
    fib = Path("/proc/net/fib_trie")
    if not fib.is_file():
        return frozenset()
    found: set[str] = set()
    try:
        lines = fib.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return frozenset()
    prev_ip: str | None = None
    ip_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    for ln in lines:
        if "/32 host LOCAL" in ln and prev_ip is not None:
            found.add(prev_ip)
            prev_ip = None
        else:
            m = ip_re.search(ln)
            if m:
                prev_ip = m.group(1)
    return frozenset(found)


def check_primary_ip_guard(
    *,
    bt_listen: str,
    bt_outgoing: str,
    bt_announce_ip: str,
    allow_primary_ip: bool = False,
    forbidden_ips: frozenset[str] | None = None,
    local_ips: frozenset[str] | None = None,
) -> None:
    """Refuse running BitTorrent on forbidden primary host IPs unless explicitly overridden."""
    if allow_primary_ip:
        return
    eff_forbidden = (
        parse_forbidden_bt_ips()
        if forbidden_ips is None
        else parse_forbidden_bt_ips(forbidden_ips, read_env=False)
    )
    if not eff_forbidden:
        listen_ips = _extract_ips_from_spec(bt_listen)
        if not listen_ips or bool(listen_ips & {"0.0.0.0", "::"}):
            _LOG.warning(
                "SHARDBEE_FORBIDDEN_BT_IPS is empty while BitTorrent listens on wildcard %r; "
                "set SHARDBEE_FORBIDDEN_BT_IPS or --forbid-bt-ip on multi-IP hosts",
                bt_listen or "0.0.0.0",
            )
        return
    explicit = (
        _extract_ips_from_spec(bt_listen)
        | _extract_ips_from_spec(bt_outgoing)
        | _extract_ips_from_spec(bt_announce_ip)
    )
    bad_explicit = explicit & eff_forbidden
    if bad_explicit:
        raise PrimaryIPGuardError(
            f"refusing BitTorrent binding on forbidden primary IP(s) {sorted(bad_explicit)}; "
            "bind a dedicated failover/seedbox IP or pass --allow-primary-ip"
        )
    raw_host_ips = detect_local_ipv4_addresses() if local_ips is None else local_ips
    host_ips = frozenset(_normalize_ip_token(x) or x for x in raw_host_ips)
    bad_host = host_ips & eff_forbidden
    if bad_host:
        outgoing_ips = _extract_ips_from_spec(bt_outgoing)
        listen_ips = _extract_ips_from_spec(bt_listen)
        unbound_outgoing = not outgoing_ips or bool(outgoing_ips & {"0.0.0.0", "::"})
        unbound_listen = not listen_ips or bool(listen_ips & {"0.0.0.0", "::"})
        if unbound_outgoing or unbound_listen:
            raise PrimaryIPGuardError(
                f"host owns forbidden primary IP(s) {sorted(bad_host)} and BitTorrent listen/outgoing "
                "interfaces are not pinned to a separate IP; bind --bt-listen and --bt-outgoing to "
                "a non-primary IP or pass --allow-primary-ip"
            )


def _sanitize_seedbox_trackers(*sources: Any, include_primary: bool = True) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    if include_primary:
        out.append(PRIMARY_TRACKER_ANNOUNCE)
        seen.add(PRIMARY_TRACKER_ANNOUNCE)
    for src in sources:
        if src is None or isinstance(src, (str, bytes, bytearray)) or not isinstance(src, Iterable):
            continue
        for raw in src:
            if not isinstance(raw, str):
                continue
            s = raw.strip()
            if (
                not s
                or len(s) > 256
                or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)
                or "#" in s
                or safety.is_openface_url(s)
                or "openface.co" in s.lower()
            ):
                continue
            try:
                p = urlsplit(s)
                _ = p.port
            except ValueError:
                continue
            if (
                p.scheme.lower() not in _ALLOWED_TRACKER_SCHEMES
                or not p.hostname
                or p.username is not None
                or p.password is not None
            ):
                continue
            if s not in seen and len(out) < _MAX_SEEDBOX_TRACKERS:
                seen.add(s)
                out.append(s)
    return out


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with tmp.open("wb") as fp:
        fp.write(data)
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(tmp, path)


def make_primary_tracker_seeders_lookup(
    *,
    scrape_url: str = PRIMARY_TRACKER_SCRAPE,
    allow_loopback: bool = False,
    timeout: float = 8.0,
    shutdown_event: asyncio.Event | None = None,
) -> Callable[[list[str]], dict[str, int]]:
    """Return a bounded primary-tracker BEP 48 scrape lookup (graceful {} fallback on errors)."""

    def _lookup(btihs: list[str]) -> dict[str, int]:
        uniq = sorted({b.strip().lower() for b in btihs if _HEX40_RE.match(b.strip().lower())})
        out: dict[str, int] = {}
        for idx in range(0, len(uniq), DEFAULT_SCRAPE_BATCH_SIZE):
            if shutdown_event is not None and shutdown_event.is_set():
                break
            chunk = uniq[idx : idx + DEFAULT_SCRAPE_BATCH_SIZE]
            raw_hashes = [bytes.fromhex(h) for h in chunk]
            try:
                res = fetch_scrape_batch(
                    scrape_url,
                    raw_hashes,
                    timeout=timeout,
                    allow_loopback=allow_loopback,
                )
            except Exception as exc:  # noqa: BLE001 - degrade gracefully to unknown seeders
                _LOG.debug("seedbox primary tracker scrape batch failed: %s", exc)
                break
            for ih_bytes, counts in res.items():
                out[ih_bytes.hex()] = int(counts.seeders)
        return out

    return _lookup


@dataclass(frozen=True)
class SeedboxConfig:
    data_dir: Path
    state_dir: Path
    max_disk_bytes: int
    min_free_bytes: int = parse_byte_size(DEFAULT_SEEDBOX_MIN_FREE)
    relays: tuple[str, ...] = DEFAULT_NOSTR_RELAYS
    publishers: tuple[str, ...] = (parse_pubkey_or_npub(DEFAULT_OFFICIAL_SEEDER_NPUB),)
    official_publishers: frozenset[str] = frozenset(
        {parse_pubkey_or_npub(DEFAULT_OFFICIAL_SEEDER_NPUB)}
    )
    curators: tuple[str, ...] = ()
    pins: frozenset[str] = frozenset()
    trusted_crawlers: frozenset[str] = frozenset()
    enable_hf_webseed: bool = True
    hf_upstream: str = DEFAULT_HF_ENDPOINT
    curator_startup_timeout_s: float = 5.0
    bt_listen: str = DEFAULT_BT_LISTEN_INTERFACES
    bt_outgoing: str = ""
    bt_announce_ip: str = ""
    max_upload_bps: int = 0
    enable_dht: bool = True
    allow_loopback: bool = False
    allow_primary_ip: bool = False
    forbidden_bt_ips: tuple[str, ...] = ()
    require_mount: bool = False
    include_primary_tracker: bool = True
    extra_trackers: tuple[str, ...] = ()
    poll_interval_s: float = float(DEFAULT_SEEDBOX_POLL_INTERVAL_S)
    evict_hysteresis_s: float = float(DEFAULT_SEEDBOX_EVICT_HYSTERESIS_S)
    metadata_timeout_s: float = 30.0
    metadata_backoff_s: float = DEFAULT_SEEDBOX_META_BACKOFF_S
    max_meta_attempts_per_poll: int = DEFAULT_SEEDBOX_MAX_META_ATTEMPTS
    max_meta_poll_s: float = 60.0
    max_concurrent_admissions: int = 4
    peer_fingerprint: str = ""
    status_interval_s: float = DEFAULT_SEEDBOX_STATUS_INTERVAL_S


class SeedboxStore:
    """Dedicated SQLite store under --state-dir/seedbox.sqlite3 (completely separate from Daemon)."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA temp_store=MEMORY")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SEEDBOX_SCHEMA_SQL)
            cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(discovered_manifests)").fetchall()
            }
            if "last_meta_fail_at" not in cols:
                self._conn.execute(
                    "ALTER TABLE discovered_manifests ADD COLUMN last_meta_fail_at REAL"
                )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def upsert_discovered(
        self,
        *,
        swarm_key: str,
        release_kind: str,
        btih: str,
        btmh: str,
        ev: Event,
        body: dict[str, Any],
        estimated_bytes: int | None,
        trackers: list[str],
    ) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "SELECT created_at, event_id FROM discovered_manifests WHERE swarm_key=?",
                (swarm_key,),
            ).fetchone()
            if cur is not None:
                c_ts, c_id = int(cur["created_at"]), str(cur["event_id"])
                if (ev.created_at < c_ts) or (ev.created_at == c_ts and ev.id >= c_id):
                    return False
            self._conn.execute(
                "INSERT OR REPLACE INTO discovered_manifests"
                "(swarm_key, release_kind, btih, btmh, pubkey, repo, revision, created_at, "
                "event_id, estimated_bytes, trackers_json, event_json, manifest_json) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    swarm_key,
                    release_kind,
                    btih,
                    btmh,
                    ev.pubkey,
                    str(body["repo"]),
                    str(body["revision"]),
                    ev.created_at,
                    ev.id,
                    estimated_bytes,
                    json.dumps(trackers),
                    json.dumps(ev.to_dict()),
                    json.dumps(body),
                ),
            )
            return True

    def list_discovered(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM discovered_manifests ORDER BY swarm_key ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_swarms(self, *, state: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if state is None:
                rows = self._conn.execute(
                    "SELECT * FROM swarms ORDER BY admitted_at ASC, swarm_key ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM swarms WHERE state=? ORDER BY admitted_at ASC, swarm_key ASC",
                    (state,),
                ).fetchall()
        return [dict(r) for r in rows]

    def list_status_rows(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT swarm_key, btih, btmh, repo, revision, total_wanted, pinned, state "
                "FROM swarms ORDER BY admitted_at ASC, swarm_key ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_swarm(self, swarm_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM swarms WHERE swarm_key=?", (swarm_key,)
            ).fetchone()
        return dict(row) if row is not None else None

    def upsert_swarm(
        self,
        *,
        swarm_key: str,
        release_kind: str,
        btih: str,
        btmh: str,
        pubkey: str,
        repo: str,
        revision: str,
        save_path: str,
        total_wanted: int,
        pinned: bool,
        official: bool,
        seeders: int | None,
        state: str,
        admitted_at: float,
        updated_at: float,
        trackers: list[str],
        body: dict[str, Any],
        completed_at: float | None = None,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO swarms"
                "(swarm_key, release_kind, btih, btmh, pubkey, repo, revision, save_path, "
                "total_wanted, pinned, official, seeders, state, admitted_at, completed_at, "
                "updated_at, trackers_json, manifest_json) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    swarm_key,
                    release_kind,
                    btih,
                    btmh,
                    pubkey,
                    repo,
                    revision,
                    save_path,
                    int(total_wanted),
                    int(pinned),
                    int(official),
                    seeders,
                    state,
                    float(admitted_at),
                    completed_at,
                    float(updated_at),
                    json.dumps(trackers),
                    json.dumps(body),
                ),
            )

    def set_swarm_state(self, swarm_key: str, state: str, *, updated_at: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE swarms SET state=?, updated_at=? WHERE swarm_key=?",
                (state, float(updated_at), swarm_key),
            )

    def set_swarm_pinned(self, swarm_key: str, pinned: bool, *, updated_at: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE swarms SET pinned=?, updated_at=? WHERE swarm_key=?",
                (int(bool(pinned)), float(updated_at), swarm_key),
            )

    def upsert_curator_event(
        self,
        event: Event,
        *,
        allowed_authors: Iterable[str] | None = None,
        expected_d: str | None = None,
        now: int | None = None,
        max_future_skew_s: int | None = CURATOR_MAX_FUTURE_SKEW_S,
    ) -> tuple[bool, str, dict[str, Any]]:
        with self._lock, self._conn:
            return _upsert_curator_event(
                self._conn,
                event,
                allowed_authors=allowed_authors,
                expected_d=expected_d,
                now=now,
                max_future_skew_s=max_future_skew_s,
                commit=False,
            )

    def load_curator_events(
        self,
        *,
        authors: Iterable[str],
        d_tags: Iterable[str] | None = None,
    ) -> dict[tuple[str, str], tuple[Event, dict[str, Any]]]:
        with self._lock:
            return _load_curator_events(self._conn, authors=authors, d_tags=d_tags)

    def mark_swarm_completed(self, swarm_key: str, *, completed_at: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE swarms SET completed_at=COALESCE(completed_at, ?), updated_at=? "
                "WHERE swarm_key=?",
                (float(completed_at), float(completed_at), swarm_key),
            )

    def delete_swarm(self, swarm_key: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM swarms WHERE swarm_key=?", (swarm_key,))

    def record_meta_failure(self, swarm_key: str, *, failed_at: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE discovered_manifests SET last_meta_fail_at=? WHERE swarm_key=?",
                (float(failed_at), swarm_key),
            )

    def clear_meta_failure(self, swarm_key: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE discovered_manifests SET last_meta_fail_at=NULL WHERE swarm_key=?",
                (swarm_key,),
            )

    def total_reserved_bytes(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(total_wanted), 0) AS total FROM swarms "
                "WHERE state IN ('active', 'evicting', 'broken', 'paused_revoked')"
            ).fetchone()
        return int(row["total"]) if row is not None else 0


@dataclass(frozen=True)
class _PriorityKey:
    pinned_rank: int
    official_rank: int
    seeders_rank: int
    size_rank: int
    swarm_key: str

    def as_tuple(self) -> tuple[int, int, int, int, str]:
        return (
            self.pinned_rank,
            self.official_rank,
            self.seeders_rank,
            self.size_rank,
            self.swarm_key,
        )


def compute_priority_key(
    *,
    pinned: bool,
    official: bool,
    seeders: int | None,
    size_bytes: int | None,
    swarm_key: str,
    is_dataset: bool = False,
) -> tuple[int, int, int, int, str]:
    """Deterministic admission/eviction priority: pinned > official > fewest seeders > smallest > swarm_key."""
    return _PriorityKey(
        pinned_rank=0 if pinned else 1,
        official_rank=2 if is_dataset else (0 if official else 1),
        seeders_rank=int(seeders) if seeders is not None else 1_000_000_000,
        size_rank=int(size_bytes) if size_bytes is not None else (1 << 62),
        swarm_key=swarm_key,
    ).as_tuple()


class Seedbox:
    """Standalone keyless BitTorrent seedbox supporting hybrid v1+v2 and safe ext-btv1-1 swarms."""

    def __init__(
        self,
        config: SeedboxConfig,
        *,
        clock: Callable[[], float] = time.time,
        disk_free_fn: Callable[[Path], int] | None = None,
        local_ips_fn: Callable[[], frozenset[str]] | None = None,
        seeders_lookup: Callable[[list[str]], dict[str, int]] | None = None,
        peer_hints: dict[str, tuple[str, int]] | None = None,
        shutdown_event: asyncio.Event | None = None,
        is_enrolled: Callable[[str], bool] | None = None,
    ) -> None:
        self.config = config
        self._clock = clock
        self._disk_free_fn = disk_free_fn or (lambda p: int(shutil.disk_usage(p).free))
        self._local_ips_fn = local_ips_fn
        self._seeders_lookup = seeders_lookup
        self._peer_hints: dict[str, tuple[str, int]] = dict(peer_hints or {})
        self.shutdown_event = shutdown_event or asyncio.Event()
        self._is_enrolled = is_enrolled

        self._lock_fp: Any | None = None
        self.store: SeedboxStore | None = None
        self.shim: WebSeedShim | None = None
        self.engine: LibtorrentEngine | None = None
        self._last_fetch_used_bep9: bool = False
        self._last_fetch_used_http: bool = False
        self._last_fetch_http_attempts: int = 0
        curators_seen: set[str] = set()
        curators_ord: list[str] = []
        for raw_c in self.config.curators:
            pk_c = parse_pubkey_or_npub(raw_c)
            if pk_c not in curators_seen:
                curators_seen.add(pk_c)
                curators_ord.append(pk_c)
        self._curators: tuple[str, ...] = tuple(curators_ord)
        # Fix Loop #9: curator-dependent authorization starts incomplete when curators+relays are configured.
        self._curator_sync_incomplete: bool = bool(self._curators and self.config.relays)
        self._static_publishers: frozenset[str] = frozenset(
            parse_pubkey_or_npub(p) for p in self.config.publishers
        )
        self._static_pins: frozenset[str] = frozenset(self.config.pins)
        self._trusted_crawlers: frozenset[str] = frozenset(
            parse_pubkey_or_npub(c) for c in self.config.trusted_crawlers
        )
        self._curator_trust_docs: dict[str, dict[str, Any]] = {}
        self._effective_publishers: frozenset[str] = self._static_publishers
        self._effective_ignored: frozenset[str] = frozenset()
        self._effective_pins: frozenset[str] = self._static_pins
        self._effective_official_publishers: frozenset[str] = frozenset(
            self.config.official_publishers
        )

    @property
    def _enforce_allowlist(self) -> bool:
        """Fail closed whenever static publishers OR dynamic curators are configured (M10 D7)."""
        return bool(self.config.publishers or self._curators)

    def _is_publisher_authorized(self, pubkey: str) -> bool:
        if not self._enforce_allowlist:
            return True
        return pubkey.strip().lower() in self._effective_publishers

    def _is_release_eligible(self, body: Any, signer_hex: Any) -> bool:
        ok, _reason = release_eligible(body, signer_hex, trusted_crawlers=self._trusted_crawlers)
        return ok

    def _is_row_eligible(self, row: Mapping[str, Any]) -> bool:
        try:
            body = json.loads(str(row["manifest_json"]))
        except (ValueError, TypeError, KeyError):
            return False
        return self._is_release_eligible(body, str(row.get("pubkey") or ""))

    def _recompute_policy(self) -> None:
        policy = merge_trust_policies(
            self._curators,
            self._curator_trust_docs,
            static_seedbox_publishers=self._static_publishers,
            static_seedbox_pins=self._static_pins,
        )
        self._effective_publishers = policy.seedbox_publishers
        self._effective_ignored = policy.ignored_publishers
        self._effective_pins = policy.seedbox_pins
        self._effective_official_publishers = (
            frozenset(self.config.official_publishers) | frozenset(policy.verified_creators)
        ) - self._effective_ignored

    def _load_persisted_curators(self) -> None:
        assert self.store is not None
        if self._curators:
            loaded = self.store.load_curator_events(
                authors=self._curators, d_tags=[CURATOR_TRUST_D]
            )
            self._curator_trust_docs = {pk: body for (pk, _slot), (_ev, body) in loaded.items()}
        else:
            self._curator_trust_docs = {}
        self._recompute_policy()

    def ingest_curator_events(self, events: Iterable[Event], *, now: int | None = None) -> int:
        """Verify and monotonically apply Kind 33012 curator trust docs (strictly read-only Nostr)."""
        assert self.store is not None
        if not self._curators:
            return 0
        ts_now = int(self._clock()) if now is None else int(now)
        updated = 0
        for ev in events:
            if not isinstance(ev, Event) or ev.pubkey not in self._curators:
                continue
            try:
                stored, _d_tag, _body = self.store.upsert_curator_event(
                    ev,
                    allowed_authors=self._curators,
                    expected_d=CURATOR_TRUST_D,
                    now=ts_now,
                )
            except CuratorError:
                continue
            if stored:
                updated += 1
        if updated > 0:
            self._load_persisted_curators()
        return updated

    async def sync_curators_once(self, *, timeout: float | None = None) -> int:
        """Read-only Nostr REQ fetch of Kind 33012 shardbee:curator:trust with fail-closed retry (#47/#48)."""
        if not self._curators or not self.config.relays:
            self._curator_sync_incomplete = False
            return 0
        eff_timeout = 10.0 if timeout is None else float(timeout)
        fetched, complete = await fetch_curator_docs_resilient(
            self.config.relays,
            authors=self._curators,
            d_tags=[CURATOR_TRUST_D],
            allow_loopback=self.config.allow_loopback,
            timeout=eff_timeout,
            now=int(self._clock()),
        )
        if complete:
            self._curator_sync_incomplete = False
            return self.ingest_curator_events([ev for ev, _body in fetched.values()])

        # Completeness still unavailable after isolated per-relay retry (#47/#48):
        # apply verified newer revocations seen, withhold new grants, suspend auth-dependent work.
        self._curator_sync_incomplete = True
        assert self.store is not None
        persisted = self.store.load_curator_events(authors=self._curators, d_tags=[CURATOR_TRUST_D])
        restricted_docs: dict[str, dict[str, Any]] = {
            pk: dict(body) for (pk, _slot), (_ev, body) in persisted.items()
        }
        for (pk, slot), (ev, new_body) in fetched.items():
            if slot != CURATOR_TRUST_D or pk not in self._curators:
                continue
            prev_pair = persisted.get((pk, slot))
            if prev_pair is not None and select_winning_event(prev_pair[0], ev) is not ev:
                continue
            old_body = restricted_docs.get(pk) or {}
            old_ign = {
                str(p).strip().lower()
                for p in (old_body.get("ignored_publishers") or ())
                if isinstance(p, str)
            }
            new_ign = {
                str(p).strip().lower()
                for p in (new_body.get("ignored_publishers") or ())
                if isinstance(p, str)
            }
            old_pubs = {
                str(p).strip().lower()
                for p in (old_body.get("seedbox_publishers") or ())
                if isinstance(p, str)
            }
            new_pubs = {
                str(p).strip().lower()
                for p in (new_body.get("seedbox_publishers") or ())
                if isinstance(p, str)
            }
            old_pins = {str(p) for p in (old_body.get("seedbox_pins") or ()) if isinstance(p, str)}
            new_pins = {str(p) for p in (new_body.get("seedbox_pins") or ()) if isinstance(p, str)}
            old_vc = (
                dict(old_body.get("verified_creators"))
                if isinstance(old_body.get("verified_creators"), dict)
                else {}
            )
            new_vc = (
                new_body.get("verified_creators")
                if isinstance(new_body.get("verified_creators"), dict)
                else {}
            )
            restricted_docs[pk] = {
                **old_body,
                "ignored_publishers": sorted(old_ign | new_ign),
                "seedbox_publishers": sorted(old_pubs & new_pubs) if old_body else [],
                "seedbox_pins": sorted(old_pins & new_pins) if old_body else [],
                "verified_creators": {k: v for k, v in old_vc.items() if k in new_vc}
                if old_body
                else {},
            }
        policy = merge_trust_policies(
            self._curators,
            restricted_docs,
            static_seedbox_publishers=self._static_publishers,
            static_seedbox_pins=self._static_pins,
        )
        self._effective_publishers = policy.seedbox_publishers
        self._effective_ignored = policy.ignored_publishers
        self._effective_pins = policy.seedbox_pins
        self._effective_official_publishers = (
            frozenset(self.config.official_publishers) | frozenset(policy.verified_creators)
        ) - self._effective_ignored
        self._enforce_live_revocations()
        return 0

    def _refresh_curators_startup_sync(self) -> None:
        """Attempt bounded Kind 33012 curator refresh in start() BEFORE destructive startup recovery (D7)."""
        if not self._curators or not self.config.relays:
            return
        timeout_s = max(0.5, float(self.config.curator_startup_timeout_s))

        def _worker() -> None:
            with contextlib.suppress(Exception):
                asyncio.run(self.sync_curators_once(timeout=timeout_s))

        try:
            asyncio.get_running_loop()
            in_loop = True
        except RuntimeError:
            in_loop = False
        if in_loop:
            t = threading.Thread(target=_worker, name="shardbee-sb-curator-init", daemon=True)
            t.start()
            t.join(timeout=timeout_s + 1.0)
        else:
            _worker()

    def _enforce_live_revocations(self) -> int:
        """Immediately unload active handles whose publisher was revoked/ignored or dataset is ineligible."""
        if self.store is None:
            return 0
        now = float(self._clock())
        revoked = 0
        for row in self.store.list_swarms(state="active"):
            key = str(row["swarm_key"])
            ineligible = not self._is_row_eligible(row)
            unauthorized = not self._is_publisher_authorized(str(row["pubkey"]))
            if ineligible or unauthorized:
                is_loaded = self.engine is not None and self.engine.has_torrent(key)
                if not ineligible and not is_loaded and not self._curators:
                    continue
                if is_loaded and self.engine is not None:
                    with contextlib.suppress(KeyError, OSError, RuntimeError):
                        self.engine.remove_torrent(key, delete_files=False)
                self.store.set_swarm_state(key, "paused_revoked", updated_at=now)
                revoked += 1
        return revoked

    @property
    def state_dir(self) -> Path:
        return self.config.state_dir

    @property
    def data_dir(self) -> Path:
        return self.config.data_dir

    @property
    def resume_dir(self) -> Path:
        return self.state_dir / "resume"

    @property
    def metadata_dir(self) -> Path:
        return self.state_dir / "metadata"

    @property
    def metadata_tmp_dir(self) -> Path:
        return self.state_dir / "metadata_tmp"

    @property
    def db_path(self) -> Path:
        return self.state_dir / "seedbox.sqlite3"

    @property
    def lock_path(self) -> Path:
        return self.state_dir / "seedbox.lock"

    def _check_data_dir_ready(self) -> None:
        """Refuse to run or write if --data-dir mount/directory does not exist or is not writable."""
        if not self.data_dir.exists() or not self.data_dir.is_dir():
            raise SeedboxMountError(
                f"seedbox --data-dir does not exist or is not mounted: {self.data_dir}"
            )
        if self.config.require_mount and not os.path.ismount(self.data_dir):
            raise SeedboxMountError(
                f"seedbox --data-dir is not a mountpoint (--require-mount): {self.data_dir}"
            )
        if not os.access(self.data_dir, os.W_OK | os.X_OK):
            raise SeedboxMountError(f"seedbox --data-dir is not writable: {self.data_dir}")

    def _swarm_save_dir(self, release_kind: str, swarm_key: str) -> Path:
        key = swarm_key.strip().lower()
        if release_kind == "hybrid":
            if not _HEX64_RE.match(key):
                raise SeedboxMountError(f"invalid hybrid swarm key: {swarm_key!r}")
            prefix = "btmh"
        elif release_kind == "ext_btv1":
            if not _HEX40_RE.match(key):
                raise SeedboxMountError(f"invalid v1 swarm key: {swarm_key!r}")
            prefix = "btih"
        else:
            raise SeedboxMountError(f"unknown release_kind: {release_kind!r}")
        return self.data_dir.resolve() / f"{prefix}-{key}"

    def _validate_contained_save_dir(
        self, release_kind: str, swarm_key: str, raw_save_path: str
    ) -> Path:
        """Ensure persisted save_path resolves strictly to the expected direct child of data_dir."""
        expected = self._swarm_save_dir(release_kind, swarm_key)
        raw_p = Path(raw_save_path)
        if raw_p.is_symlink():
            raise SeedboxMountError(f"refusing symlink save_path: {raw_save_path!r}")
        resolved = raw_p.resolve()
        if resolved != expected or resolved.parent != self.data_dir.resolve():
            raise SeedboxMountError(
                f"refusing out-of-root save_path {raw_save_path!r} (expected {expected})"
            )
        return resolved

    def _is_pinned(
        self,
        *,
        swarm_key: str,
        btih: str,
        btmh: str,
        repo: str,
        body: Any = None,
        pubkey: str | None = None,
    ) -> bool:
        if body is not None and not self._is_release_eligible(body, pubkey):
            return False
        pins = self._effective_pins
        if not pins:
            return False
        low_pins = {p.strip().lower() for p in pins}
        return (
            swarm_key.lower() in low_pins
            or btih.lower() in low_pins
            or (bool(btmh) and btmh.lower() in low_pins)
            or repo.lower() in low_pins
        )

    def _resume_path(self, swarm_key: str) -> Path:
        return self.resume_dir / f"{swarm_key}.fastresume"

    def _bad_resume_path(self, swarm_key: str) -> Path:
        return self.resume_dir / f"{swarm_key}.fastresume.bad"

    def _drop_resume(self, swarm_key: str) -> None:
        self._resume_path(swarm_key).unlink(missing_ok=True)
        self._bad_resume_path(swarm_key).unlink(missing_ok=True)

    def _quarantine_resume(self, swarm_key: str, size: int, reason: str) -> None:
        src = self._resume_path(swarm_key)
        dst = self._bad_resume_path(swarm_key)
        try:
            os.replace(src, dst)
        except OSError as exc:
            _LOG.warning(
                "unreadable fastresume for %s (%d bytes, %s); could not keep a copy (%s), rechecking from metadata",
                swarm_key,
                size,
                reason,
                type(exc).__name__,
            )
        else:
            _LOG.warning(
                "unreadable fastresume for %s (%d bytes, %s); kept as .bad, rechecking from metadata",
                swarm_key,
                size,
                reason,
            )

    def _load_resume_bytes(self, swarm_key: str) -> bytes | None:
        res_path = self._resume_path(swarm_key)
        try:
            st = res_path.stat()
        except FileNotFoundError:
            return None
        except OSError as exc:
            self._quarantine_resume(swarm_key, 0, type(exc).__name__)
            return None
        size = st.st_size
        if size > MAX_RESUME_BYTES:
            mb = size // (1024 * 1024)
            try:
                res_path.unlink(missing_ok=True)
                _LOG.warning(
                    "resume for %s is %d MB, over libtorrent's limit; removed, rechecking once; new saves are compact",
                    swarm_key,
                    mb,
                )
            except OSError as exc:
                _LOG.warning(
                    "resume for %s is %d MB, over libtorrent's limit; %s, rechecking once; new saves are compact",
                    swarm_key,
                    mb,
                    type(exc).__name__,
                )
            return None
        if size == 0:
            self._quarantine_resume(swarm_key, 0, "empty file")
            return None
        try:
            data = res_path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            self._quarantine_resume(swarm_key, size, type(exc).__name__)
            return None
        if not data:
            self._quarantine_resume(swarm_key, 0, "empty file")
            return None
        return data

    def _metadata_path(self, swarm_key: str) -> Path:
        return self.metadata_dir / f"{swarm_key}.torrent"

    def _acquire_lock(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        fp = self.lock_path.open("a+", encoding="utf-8")
        try:
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            fp.close()
            raise SeedboxError(f"another seedbox instance holds lock {self.lock_path}") from exc
        fp.seek(0)
        fp.truncate()
        fp.write(f"{os.getpid()}\n")
        fp.flush()
        self._lock_fp = fp

    def _release_lock(self) -> None:
        if self._lock_fp is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._lock_fp.fileno(), fcntl.LOCK_UN)
                self._lock_fp.close()
            self._lock_fp = None

    def _add_swarm_to_engine(
        self,
        *,
        release_kind: str,
        swarm_key: str,
        btih: str,
        torrent_bytes: bytes,
        body: dict[str, Any],
        save_dir: Path,
        trackers: list[str],
        resume_data: bytes | None,
        signer_pubkey: str = "",
    ) -> str:
        assert self.engine is not None
        ok_elig, elig_reason = release_eligible(
            body, signer_pubkey, trusted_crawlers=self._trusted_crawlers
        )
        if not ok_elig:
            raise SeedboxError(f"refusing to add ineligible dataset to engine: {elig_reason}")
        save_dir.mkdir(parents=True, exist_ok=True)
        eff_trackers = _sanitize_seedbox_trackers(
            trackers,
            self.config.extra_trackers,
            include_primary=self.config.include_primary_tracker,
        )
        if release_kind == "hybrid":
            meta = parse_torrent(torrent_bytes)
            prios = manifest_file_priorities(meta, body)
            # D7: pass shim.seed_url_for_manifest() directly (NEVER manifest_url_seeds())
            # with ignore_torrent_url_seeds=True on both fresh admission & fastresume restore!
            url_seeds: list[str] = []
            if self.shim is not None:
                ws_url = self.shim.seed_url_for_manifest(body, torrent_name=meta.name)
                if ws_url is not None:
                    url_seeds = [ws_url]
            key = self.engine.add_torrent(
                torrent_bytes,
                save_dir,
                file_priorities=prios,
                url_seeds=url_seeds,
                trackers=eff_trackers,
                resume_data=resume_data,
                ignore_torrent_url_seeds=True,
                preserve_resume_priorities=False,
            )
        else:
            key = self.engine.add_v1_torrent(
                torrent_bytes,
                save_dir,
                expected_btih=btih,
                trackers=eff_trackers,
                resume_data=resume_data,
                require_all_safe=True,
            )
        if hint := self._peer_hints.get(swarm_key) or self._peer_hints.get(btih):
            with contextlib.suppress(KeyError, OSError):
                self.engine.connect_peer(key, hint[0], hint[1])
        return key

    def _start_before_curator_sync(self) -> None:
        """Validate primary IP & HDD mount, acquire SSD lock, open DB, and load cached curators."""
        check_primary_ip_guard(
            bt_listen=self.config.bt_listen,
            bt_outgoing=self.config.bt_outgoing,
            bt_announce_ip=self.config.bt_announce_ip,
            allow_primary_ip=self.config.allow_primary_ip,
            forbidden_ips=parse_forbidden_bt_ips(self.config.forbidden_bt_ips),
            local_ips=self._local_ips_fn() if self._local_ips_fn is not None else None,
        )
        self._check_data_dir_ready()
        self._acquire_lock()
        try:
            self.resume_dir.mkdir(parents=True, exist_ok=True)
            self.metadata_dir.mkdir(parents=True, exist_ok=True)
            self.metadata_tmp_dir.mkdir(parents=True, exist_ok=True)
            self.store = SeedboxStore(self.db_path)
            self._load_persisted_curators()
        except BaseException:
            self._cleanup_sync()
            raise

    def _is_curator_dependent_pubkey(self, pubkey: str) -> bool:
        return bool(self._curators) and (pubkey.strip().lower() not in self._static_publishers)

    def _finish_crash_evictions(self) -> None:
        assert self.store is not None
        for evicting in self.store.list_swarms(state="evicting"):
            ekey = str(evicting["swarm_key"])
            if not self._is_publisher_authorized(str(evicting["pubkey"])):
                _LOG.warning("skipping crash-eviction of unauthorized publisher swarm %s", ekey)
                continue
            try:
                sp = self._validate_contained_save_dir(
                    str(evicting["release_kind"]), ekey, str(evicting["save_path"])
                )
            except SeedboxMountError as exc:
                _LOG.warning("skipping crash-eviction of unsafe save_path for %s: %s", ekey, exc)
                continue
            try:
                if sp.exists():
                    shutil.rmtree(sp, ignore_errors=False)
            except OSError as exc:
                _LOG.warning("failed removing evicted directory %s: %s", sp, exc)
                continue
            self._drop_resume(ekey)
            self.store.delete_swarm(ekey)

    def _start_after_curator_sync(self) -> Self:
        """Finish crash-evictions, start WebSeedShim & LibtorrentEngine, and reload swarms."""
        assert self.store is not None
        # Fix Loop #9: defer destructive interrupted evictions while curator refresh is incomplete.
        if not self._curator_sync_incomplete:
            self._finish_crash_evictions()

        # Start ONE loopback WebSeedShim (restrict_registered=True) BEFORE LibtorrentEngine (D7).
        if self.config.enable_hf_webseed:
            self.shim = WebSeedShim(
                hf_base=self.config.hf_upstream,
                allow_loopback=self.config.allow_loopback,
                secret=secrets.token_hex(16),
                restrict_registered=True,
            )
            self.shim.start()

        self.engine = LibtorrentEngine(
            SessionConfig(
                listen_interfaces=self.config.bt_listen,
                enable_dht=self.config.enable_dht,
                enable_lsd=False,
                enable_upnp=False,
                enable_natpmp=False,
                enable_utp=False,
                ssrf_mitigation=True,
                allow_loopback_urls=self.config.allow_loopback,
                allowed_url_prefixes=((self.shim.url_prefix,) if self.shim is not None else ()),
                upload_rate_limit=self.config.max_upload_bps,
                outgoing_interfaces=self.config.bt_outgoing,
                announce_ip=self.config.bt_announce_ip,
                **(
                    {"peer_fingerprint": self.config.peer_fingerprint}
                    if self.config.peer_fingerprint
                    else {}
                ),
            )
        )
        self.engine.start()

        # Reload persisted active swarms: account for on-disk unauthorized, paused_revoked,
        # broken, evicting, and completed reservations before checking incomplete restores.
        now = float(self._clock())
        for prow in self.store.list_swarms(state="paused_revoked"):
            # Only auto-restore COMPLETED reauthorized rows directly in start(); leave incomplete
            # reauthorized rows in paused_revoked so reconcile_once() checks --min-free first (Round 2 Item 4).
            if (
                not (
                    self._curator_sync_incomplete
                    and self._is_curator_dependent_pubkey(str(prow["pubkey"]))
                )
                and self._is_publisher_authorized(str(prow["pubkey"]))
                and self._is_row_eligible(prow)
                and prow.get("completed_at") is not None
            ):
                self.store.set_swarm_state(str(prow["swarm_key"]), "active", updated_at=now)

        active_rows = self.store.list_swarms(state="active")
        active_rows.sort(
            key=lambda r: (
                0
                if not self._is_publisher_authorized(str(r["pubkey"]))
                else (1 if r.get("completed_at") is not None else 2),
                float(r["admitted_at"]),
                str(r["swarm_key"]),
            )
        )
        resumed_reserved = 0
        for brow in (
            self.store.list_swarms(state="broken")
            + self.store.list_swarms(state="evicting")
            + self.store.list_swarms(state="paused_revoked")
        ):
            bkey = str(brow["swarm_key"])
            try:
                bdir = self._validate_contained_save_dir(
                    str(brow["release_kind"]), bkey, str(brow["save_path"])
                )
                if bdir.exists():
                    resumed_reserved += int(brow["total_wanted"])
            except SeedboxMountError:
                pass
        for row in active_rows:
            key = str(row["swarm_key"])
            rel_kind = str(row["release_kind"])
            wanted = int(row["total_wanted"])
            is_complete = row.get("completed_at") is not None
            if self._curator_sync_incomplete and self._is_curator_dependent_pubkey(
                str(row["pubkey"])
            ):
                _LOG.warning(
                    "keeping curator-dependent swarm %s paused until complete curator refresh", key
                )
                self.store.set_swarm_state(key, "paused_revoked", updated_at=now)
                try:
                    p_dir = self._validate_contained_save_dir(rel_kind, key, str(row["save_path"]))
                    if p_dir.exists():
                        resumed_reserved += wanted
                except SeedboxMountError:
                    pass
                continue
            if not self._is_row_eligible(row):
                _LOG.warning("skipping restore of ineligible dataset swarm %s", key)
                self.store.set_swarm_state(key, "paused_revoked", updated_at=now)
                try:
                    u_dir = self._validate_contained_save_dir(rel_kind, key, str(row["save_path"]))
                    if u_dir.exists():
                        resumed_reserved += wanted
                except SeedboxMountError:
                    pass
                continue
            if not self._is_publisher_authorized(str(row["pubkey"])):
                if self._curators:
                    _LOG.warning("marking unauthorized publisher swarm %s paused_revoked", key)
                    self.store.set_swarm_state(key, "paused_revoked", updated_at=now)
                else:
                    _LOG.warning("skipping restore of unauthorized publisher swarm %s", key)
                try:
                    u_dir = self._validate_contained_save_dir(rel_kind, key, str(row["save_path"]))
                    if u_dir.exists():
                        resumed_reserved += wanted
                except SeedboxMountError:
                    pass
                continue
            try:
                save_dir = self._validate_contained_save_dir(rel_kind, key, str(row["save_path"]))
            except SeedboxMountError as exc:
                _LOG.warning("refusing to restore swarm %s: %s", key, exc)
                continue
            body = json.loads(str(row["manifest_json"]))
            is_pinned = self._is_pinned(
                swarm_key=key,
                btih=str(row["btih"]),
                btmh=str(row["btmh"]),
                repo=str(row["repo"]),
                body=body,
                pubkey=str(row["pubkey"]),
            )
            if bool(row["pinned"]) != is_pinned:
                self.store.set_swarm_pinned(key, is_pinned, updated_at=now)
            if not is_complete and resumed_reserved + wanted > self.config.max_disk_bytes:
                if is_pinned or self._curator_sync_incomplete:
                    _LOG.warning(
                        "leaving incomplete swarm %s unloaded on startup: exceeds --max-disk%s",
                        key,
                        " (curator sync incomplete)" if self._curator_sync_incomplete else "",
                    )
                    resumed_reserved += wanted
                    continue
                _LOG.warning("evicting incomplete swarm %s on startup: exceeds --max-disk", key)
                try:
                    if save_dir.exists():
                        shutil.rmtree(save_dir, ignore_errors=False)
                except OSError as exc:
                    _LOG.warning("failed removing over-quota incomplete dir %s: %s", save_dir, exc)
                    self.store.set_swarm_state(key, "evicting", updated_at=now)
                    continue
                self._drop_resume(key)
                self.store.delete_swarm(key)
                continue
            meta_path = self._metadata_path(key)
            if not meta_path.is_file():
                self.store.set_swarm_state(key, "broken", updated_at=now)
                continue
            resume_bytes = self._load_resume_bytes(key)
            torrent_bytes = meta_path.read_bytes()
            trackers = json.loads(str(row["trackers_json"]))
            added = False
            if resume_bytes is not None:
                try:
                    self._add_swarm_to_engine(
                        release_kind=rel_kind,
                        swarm_key=key,
                        btih=str(row["btih"]),
                        torrent_bytes=torrent_bytes,
                        body=body,
                        save_dir=save_dir,
                        trackers=trackers,
                        resume_data=resume_bytes,
                        signer_pubkey=str(row["pubkey"]),
                    )
                    added = True
                except safety.SafetyError as exc:
                    _LOG.warning("marking swarm %s broken on restore failure: %s", key, exc)
                    self.store.set_swarm_state(key, "broken", updated_at=now)
                    continue
                except (RuntimeError, ValueError, TypeError, OSError) as exc:
                    self._quarantine_resume(key, len(resume_bytes), type(exc).__name__)
            if not added:
                try:
                    self._add_swarm_to_engine(
                        release_kind=rel_kind,
                        swarm_key=key,
                        btih=str(row["btih"]),
                        torrent_bytes=torrent_bytes,
                        body=body,
                        save_dir=save_dir,
                        trackers=trackers,
                        resume_data=None,
                        signer_pubkey=str(row["pubkey"]),
                    )
                except (
                    RuntimeError,
                    ValueError,
                    TypeError,
                    safety.SafetyError,
                    OSError,
                ) as exc:
                    _LOG.warning("marking swarm %s broken on restore failure: %s", key, exc)
                    self.store.set_swarm_state(key, "broken", updated_at=now)
                    continue
            resumed_reserved += wanted
        return self

    def start(self) -> Self:
        """Validate primary IP & HDD mount, acquire SSD lock, sync curators, open engine & reload."""
        self._start_before_curator_sync()
        try:
            self._refresh_curators_startup_sync()
            return self._start_after_curator_sync()
        except BaseException:
            self._cleanup_sync()
            raise

    async def start_async(self) -> Self:
        """Async start path: non-blocking bounded curator refresh BEFORE destructive recovery (D7)."""
        self._start_before_curator_sync()
        try:
            if self._curators and self.config.relays:
                timeout_s = max(0.5, float(self.config.curator_startup_timeout_s))
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        self.sync_curators_once(timeout=timeout_s),
                        timeout=timeout_s + 1.0,
                    )
            return self._start_after_curator_sync()
        except BaseException:
            self._cleanup_sync()
            raise

    def _cleanup_sync(self) -> None:
        if self.engine is not None:
            with contextlib.suppress(Exception):
                self.engine.stop()
            self.engine = None
        if self.shim is not None:
            with contextlib.suppress(Exception):
                self.shim.stop()
            self.shim = None
        if self.store is not None:
            with contextlib.suppress(Exception):
                self.store.close()
            self.store = None
        self._release_lock()

    def _validate_completed_tokenizers(self, key: str, row: dict[str, Any]) -> bool:
        """Validate completed protobuf tokenizers, .basalt headers, and .npz files; fail closed if invalid/missing."""
        assert self.store is not None and self.engine is not None

        def _fail_broken(reason: str) -> bool:
            _LOG.warning("stopping swarm %s: %s", key, reason)
            with contextlib.suppress(KeyError, OSError):
                self.engine.remove_torrent(key, delete_files=False)
            self._drop_resume(key)
            self.store.set_swarm_state(key, "broken", updated_at=float(self._clock()))
            return False

        meta_path = self._metadata_path(key)
        if not meta_path.is_file():
            return _fail_broken("missing torrent metadata for tokenizer validation")
        try:
            save_dir = self._validate_contained_save_dir(
                str(row["release_kind"]), key, str(row["save_path"])
            )
            raw = meta_path.read_bytes()
            file_pairs: list[tuple[str, str]] = []
            body: dict[str, Any] | None = None
            if str(row["release_kind"]) == "hybrid":
                h_meta = parse_torrent(raw)
                body = json.loads(str(row["manifest_json"]))
                prios = manifest_file_priorities(h_meta, body)
                wanted = {
                    f.path
                    for f, p in zip(h_meta.files, prios, strict=True)
                    if p > 0 and not f.is_pad
                }
                t_name = h_meta.name
                entry = primary_torrent_entry(body)
                fmap = entry.get("file_map") if isinstance(entry.get("file_map"), dict) else {}
                ext = is_external(entry)
                for mf in body.get("files") or []:
                    rel = mf.get("path")
                    if not isinstance(rel, str):
                        raise safety.SafetyError(f"invalid manifest file path: {rel!r}")
                    t_path = fmap.get(rel, rel) if ext else rel
                    if not isinstance(t_path, str):
                        raise safety.SafetyError(f"invalid file_map target for {rel!r}")
                    if t_path not in wanted:
                        raise safety.SafetyError(
                            f"manifest file {rel!r} missing from torrent {t_path!r}"
                        )
                    file_pairs.append((rel, t_path))
                single = False
            else:
                v1_meta = parse_v1_torrent(
                    raw, expected_btih=str(row["btih"]), require_all_safe=True
                )
                t_name = v1_meta.name
                file_pairs = [(f.path, f.path) for f in v1_meta.regular_files]
                single = v1_meta.is_single_file
        except (SeedboxMountError, safety.SafetyError, ValueError, TypeError, OSError) as exc:
            return _fail_broken(f"tokenizer validation metadata error: {exc}")

        for manifest_path, torrent_path in file_pairs:
            is_proto = Path(manifest_path).name.lower() in safety.ALLOWED_PROTOBUF_NAMES
            is_model_file = (
                Path(manifest_path.lower()).suffix in (".basalt", ".npz")
                or safety.pinned_runtime_pack(manifest_path) is not None
            )
            if not is_proto and not is_model_file:
                continue
            cand_path = (save_dir / torrent_path) if single else (save_dir / t_name / torrent_path)
            if not cand_path.is_file():
                alt = save_dir / torrent_path
                cand_path = alt if alt.is_file() else cand_path
            if is_proto:
                if not cand_path.is_file():
                    return _fail_broken(f"missing expected protobuf tokenizer {manifest_path}")
                try:
                    if not cand_path.resolve().is_relative_to(save_dir):
                        raise safety.SafetyError(
                            f"tokenizer path escapes save_dir: {torrent_path!r}"
                        )
                    fsize = cand_path.stat().st_size
                    if fsize > safety.MAX_PROTOBUF_MODEL_BYTES:
                        raise safety.SafetyError(f"protobuf model exceeds size cap ({fsize} bytes)")
                    safety.validate_protobuf_model(cand_path.read_bytes(), file_size=fsize)
                except (safety.SafetyError, OSError) as exc:
                    return _fail_broken(f"invalid protobuf tokenizer {manifest_path} ({exc})")
            else:
                try:
                    if not cand_path.resolve().is_relative_to(save_dir):
                        raise safety.SafetyError(
                            f"model file path escapes save_dir: {torrent_path!r}"
                        )
                    if not cand_path.is_file():
                        raise safety.SafetyError(f"missing expected file {torrent_path!r}")
                    safety.validate_open_file(
                        manifest_path,
                        cand_path,
                        asset_type=manifest_asset_type(body),
                    )
                except (safety.SafetyError, OSError) as exc:
                    return _fail_broken(f"invalid model file {manifest_path} ({exc})")
        return True

    async def save_all_resume_data(self) -> int:
        """Validate newly completed tokenizers and persist fastresume files into --state-dir/resume/."""
        if self.engine is None or self.store is None:
            return 0
        saved = 0
        now = float(self._clock())
        for key in self.engine.list_keys():
            try:
                st = self.engine.status(key)
                if st.state.rsplit(".", 1)[-1] in _CHECKING_RESUME_STATES:
                    continue
                if st.is_finished:
                    row = self.store.get_swarm(key)
                    if (
                        row is not None
                        and row.get("completed_at") is None
                        and not self._validate_completed_tokenizers(key, row)
                    ):
                        continue
                    self.store.mark_swarm_completed(key, completed_at=now)
                buf = await self.engine.save_resume_data(key, timeout=10.0)
                _atomic_write_bytes(self._resume_path(key), buf)
                saved += 1
            except KeyError:
                continue
            except (TimeoutError, OSError, RuntimeError) as exc:
                _LOG.warning(
                    "could not save fastresume for %s (%s); keeping the previous file",
                    key,
                    type(exc).__name__,
                )
                continue
        return saved

    async def stop(self) -> None:
        """Flush fastresume data for all active swarms, stop libtorrent, close DB & release lock."""
        with contextlib.suppress(Exception):
            await self.save_all_resume_data()
        self._cleanup_sync()

    async def __aenter__(self) -> Self:
        return await self.start_async()

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    def ingest_manifest_events(self, events: Iterable[Event]) -> int:
        """Verify and store manifests strictly from trusted publishers (zero Nostr publishing)."""
        assert self.store is not None
        accepted = 0
        for ev in events:
            if not isinstance(ev, Event) or ev.kind != KIND_MANIFEST:
                continue
            if not self._is_publisher_authorized(ev.pubkey):
                continue
            try:
                body = verify_manifest_event(ev)
                if not self._is_release_eligible(body, ev.pubkey):
                    continue
                is_ext = is_ext_btv1_manifest(body)
                primary = primary_torrent_entry(body)
                btih = str(primary["btih"]).lower()
                btmh = "" if is_ext else str(primary["btmh"]).lower()
                swarm_key = btih if is_ext else btmh
                release_kind = "ext_btv1" if is_ext else "hybrid"
                files = body.get("files") or []
                est_bytes: int | None = (
                    None if (is_ext and not files) else sum(int(f["size"]) for f in files)
                )
                trackers = _sanitize_seedbox_trackers(
                    body.get("trackers") or (),
                    self.config.extra_trackers,
                    include_primary=self.config.include_primary_tracker,
                )
                if self.store.upsert_discovered(
                    swarm_key=swarm_key,
                    release_kind=release_kind,
                    btih=btih,
                    btmh=btmh,
                    ev=ev,
                    body=body,
                    estimated_bytes=est_bytes,
                    trackers=trackers,
                ):
                    accepted += 1
            except (ManifestError, safety.SafetyError, ValueError, TypeError, KeyError):
                continue
        return accepted

    async def sync_relays_once(self) -> int:
        """Read-only Nostr REQ query: sync Kind 33012 curators first, revoke live, then fetch manifests."""
        if not self.config.relays:
            return 0
        if self._curators:
            try:
                await self.sync_curators_once()
            except Exception:  # noqa: BLE001 - fail closed on unexpected curator sync error
                self._curator_sync_incomplete = True
        self._enforce_live_revocations()
        if self._curator_sync_incomplete:
            return 0

        authors = sorted(self._effective_publishers)
        if self._enforce_allowlist and not authors:
            return 0
        if not authors:
            return 0
        page_limit = 500
        until: int | None = None
        seen_ids: set[str] = set()
        collected: list[Event] = []
        async with RelayPool(
            list(self.config.relays),
            timeout=15.0,
            allow_loopback=self.config.allow_loopback,
            max_msg_size=262_144,
            max_events_per_query=page_limit,
            max_bytes_per_query=16 * 1024 * 1024,
        ) as pool:
            for _page in range(DEFAULT_SEEDBOX_SYNC_MAX_PAGES):
                if self.shutdown_event.is_set():
                    break
                flt: dict[str, Any] = {
                    "kinds": [KIND_MANIFEST],
                    "authors": authors,
                    "limit": page_limit,
                }
                if until is not None:
                    flt["until"] = until
                rows, _ok, _trunc, _rx = await pool.query_bounded([flt])
                if not rows:
                    break
                page_evs = [ev for ev, _arr in rows]
                new_this_page = 0
                min_ts: int | None = None
                for ev in page_evs:
                    if min_ts is None or ev.created_at < min_ts:
                        min_ts = ev.created_at
                    if ev.id not in seen_ids:
                        seen_ids.add(ev.id)
                        collected.append(ev)
                        new_this_page += 1
                if (
                    (len(page_evs) < page_limit and not _trunc)
                    or new_this_page == 0
                    or min_ts is None
                    or min_ts <= 0
                ):
                    break
                until = min_ts - 1 if (until is not None and min_ts >= until) else min_ts
        return self.ingest_manifest_events(collected)

    async def _wait_metadata_interruptible(
        self, mkey: str, *, timeout: float | None = None
    ) -> bytes | None:
        assert self.engine is not None
        eff_t = (
            self.config.metadata_timeout_s
            if timeout is None
            else max(0.05, min(self.config.metadata_timeout_s, float(timeout)))
        )
        meta_task = asyncio.create_task(self.engine.wait_metadata(mkey, timeout=eff_t))
        stop_task = asyncio.create_task(self.shutdown_event.wait())
        try:
            done, pending = await asyncio.wait(
                {meta_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
            )
            for p in pending:
                p.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await p
            if stop_task in done and meta_task not in done:
                return None
            return meta_task.result()
        except asyncio.CancelledError:
            for t in (meta_task, stop_task):
                if not t.done():
                    t.cancel()
            for t in (meta_task, stop_task):
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await t
            raise
        except (TimeoutError, KeyError, RuntimeError, OSError):
            return None

    def _fetch_exact_torrent_from_urls(
        self,
        urls: Iterable[Any],
        expected_sha256: str,
        *,
        poll_deadline: float | None = None,
        max_attempts: int = 4,
    ) -> bytes | None:
        """Fetch <= 2 MiB exact SHA-256-verified .torrent from manifest torrent_file.urls with wall-clock deadlines (#42)."""
        exp = expected_sha256.strip().lower()
        if not _HEX64_RE.match(exp):
            return None
        allowed_schemes = (
            frozenset({"http", "https"}) if self.config.allow_loopback else frozenset({"https"})
        )
        limit = max(0, min(4, int(max_attempts)))
        tried = 0
        for raw_u in urls:
            if tried >= limit or self.shutdown_event.is_set():
                break
            if not isinstance(raw_u, str):
                continue
            u = raw_u.strip()
            if not u or safety.is_openface_url(u) or "openface.co" in u.lower():
                continue
            url_deadline = 30.0
            if poll_deadline is not None:
                rem = poll_deadline - time.monotonic()
                if rem <= 0:
                    break
                url_deadline = min(url_deadline, rem)
            tried += 1
            self._last_fetch_used_http = True
            self._last_fetch_http_attempts += 1
            try:
                data = net.read_http_safe(
                    u,
                    timeout=min(15.0, url_deadline),
                    deadline_s=url_deadline,
                    max_redirects=3,
                    max_bytes=TORRENT_BLOB_MAX_BYTES,
                    allow_loopback=self.config.allow_loopback,
                    allowed_schemes=allowed_schemes,
                )
            except Exception:  # noqa: BLE001
                continue
            if hashlib.sha256(data).hexdigest() == exp:
                return data
        return None

    async def _fetch_and_validate_metadata(
        self,
        row: dict[str, Any],
        *,
        allow_bep9: bool = True,
        allow_http: bool = True,
        poll_deadline: float | None = None,
        remaining_meta_attempts: int = 4,
    ) -> tuple[bytes, int, bool] | None:
        """Obtain & validate .torrent bytes BEFORE allocating HDD weights.

        Returns `(raw, total_wanted, used_bep9)` or `None` on failure/rejection.
        """
        assert self.engine is not None
        self._last_fetch_used_bep9 = False
        self._last_fetch_used_http = False
        self._last_fetch_http_attempts = 0
        swarm_key = str(row["swarm_key"])
        release_kind = str(row["release_kind"])
        btih = str(row["btih"])
        btmh = str(row["btmh"])
        body = json.loads(str(row["manifest_json"]))
        ev = Event.from_dict(json.loads(str(row["event_json"])))
        if not self._is_release_eligible(body, ev.pubkey):
            return None
        trackers = json.loads(str(row["trackers_json"]))

        meta_path = self._metadata_path(swarm_key)
        raw: bytes | None = meta_path.read_bytes() if meta_path.is_file() else None
        from_cache = raw is not None
        is_exact = False
        used_bep9 = False

        if raw is None and release_kind == "hybrid":
            tf = body.get("torrent_file")
            if isinstance(tf, dict):
                if isinstance(tf.get("inline_b64"), str):
                    with contextlib.suppress(ValueError, TypeError):
                        raw = base64.b64decode(tf["inline_b64"], validate=True)
                        is_exact = True
                if (
                    raw is None
                    and allow_http
                    and remaining_meta_attempts > 0
                    and isinstance(tf.get("urls"), list)
                    and tf["urls"]
                    and isinstance(tf.get("sha256"), str)
                    and not self.shutdown_event.is_set()
                ):
                    http_coro = asyncio.to_thread(
                        self._fetch_exact_torrent_from_urls,
                        tf["urls"],
                        str(tf["sha256"]),
                        poll_deadline=poll_deadline,
                        max_attempts=remaining_meta_attempts,
                    )
                    if poll_deadline is not None:
                        rem_wait = poll_deadline - time.monotonic()
                        if rem_wait > 0:
                            with contextlib.suppress(TimeoutError):
                                raw = await asyncio.wait_for(http_coro, timeout=rem_wait)
                        else:
                            http_coro.close()
                    else:
                        raw = await http_coro
                    if raw is not None:
                        is_exact = True

        if raw is None:
            bep9_rem = (poll_deadline - time.monotonic()) if poll_deadline is not None else None
            if (
                not allow_bep9
                or self.shutdown_event.is_set()
                or self._last_fetch_http_attempts >= remaining_meta_attempts
                or (bep9_rem is not None and bep9_rem < 5.0)
            ):
                return None
            used_bep9 = True
            self._last_fetch_used_bep9 = True
            mag = build_magnet_uri(
                btih,
                btmh if release_kind == "hybrid" else None,
                str(row["repo"]),
                trackers,
            )
            mkey, tok = self.engine.acquire_metadata_handle(
                mag, self.metadata_tmp_dir, trackers=trackers
            )
            try:
                if hint := self._peer_hints.get(swarm_key) or self._peer_hints.get(btih):
                    with contextlib.suppress(KeyError, OSError):
                        self.engine.connect_peer(mkey, hint[0], hint[1])
                raw = await self._wait_metadata_interruptible(mkey, timeout=bep9_rem)
            finally:
                self.engine.release_metadata_handle(mkey, tok)
            if raw is None:
                return None

        # Strictly verify metadata + safe files + compute exact logical total_wanted!
        try:
            if release_kind == "hybrid":
                verify_manifest_event(ev, torrent_bytes=raw, check_torrent_sha=is_exact)
                h_meta = parse_torrent(raw)
                if h_meta.btmh != btmh or h_meta.btih != btih:
                    return None
                prios = manifest_file_priorities(h_meta, body)
                total_wanted = sum(
                    f.length
                    for f, p in zip(h_meta.files, prios, strict=True)
                    if p > 0 and not f.is_pad
                )
            else:
                if body.get("files"):
                    verify_manifest_event(ev, torrent_bytes=raw)
                v1_meta = parse_v1_torrent(raw, expected_btih=btih, require_all_safe=True)
                total_wanted = v1_meta.total_bytes
        except (ManifestError, safety.SafetyError, ValueError, TypeError):
            return None

        if total_wanted <= 0:
            return None
        if not from_cache:
            _atomic_write_bytes(meta_path, raw)
        return raw, int(total_wanted), used_bep9

    async def _evict_swarm_and_wait_physical_delete(self, swarm_row: dict[str, Any]) -> None:
        """Evict a swarm and wait for physical disk deletion BEFORE freeing its quota."""
        assert self.store is not None and self.engine is not None
        key = str(swarm_row["swarm_key"])
        save_dir = self._validate_contained_save_dir(
            str(swarm_row["release_kind"]), key, str(swarm_row["save_path"])
        )
        self.store.set_swarm_state(key, "evicting", updated_at=float(self._clock()))

        if self.engine.has_torrent(key):
            with contextlib.suppress(TimeoutError, KeyError, OSError):
                await self.engine.remove_torrent_and_wait(key, delete_files=True, timeout=30.0)

        if save_dir.exists():
            shutil.rmtree(save_dir, ignore_errors=False)
        if save_dir.exists():
            raise SeedboxError(f"failed to physically delete evicted swarm directory: {save_dir}")
        self._drop_resume(key)
        self.store.delete_swarm(key)

    def _pending_unwritten_bytes(self) -> int:
        """Unwritten logical bytes across currently loaded downloading swarms (for free-space math)."""
        if self.engine is None or self.store is None:
            return 0
        pending = 0
        for row in self.store.list_swarms(state="active"):
            key = str(row["swarm_key"])
            if not self.engine.has_torrent(key):
                continue
            wanted = int(row["total_wanted"])
            done = 0
            with contextlib.suppress(KeyError):
                done = min(wanted, self.engine.status(key).total_done)
            pending += max(0, wanted - done)
        return pending

    async def reconcile_once(self) -> dict[str, int]:
        """Reconcile desired swarms against --max-disk & --min-free with hysteresis eviction."""
        assert self.store is not None and self.engine is not None
        self._check_data_dir_ready()
        now = float(self._clock())

        # M10 D7: Live revocation, dynamic non-sticky pin recompute, and paused_revoked re-admission!
        self._enforce_live_revocations()
        if self._curator_sync_incomplete:
            return {
                "admitted": 0,
                "readmitted": 0,
                "evicted": 0,
                "skipped": 0,
                "active_swarms": len(self.store.list_swarms(state="active")),
                "reserved_bytes": self.store.total_reserved_bytes(),
            }
        self._finish_crash_evictions()
        for arow in self.store.list_swarms(state="active"):
            akey = str(arow["swarm_key"])
            a_body = json.loads(str(arow["manifest_json"]))
            now_pin = self._is_pinned(
                swarm_key=akey,
                btih=str(arow["btih"]),
                btmh=str(arow["btmh"]),
                repo=str(arow["repo"]),
                body=a_body,
                pubkey=str(arow["pubkey"]),
            )
            if bool(arow["pinned"]) != now_pin:
                self.store.set_swarm_pinned(akey, now_pin, updated_at=now)

        readmitted = 0
        for prow in self.store.list_swarms(state="paused_revoked"):
            if self.shutdown_event.is_set():
                break
            if not self._is_publisher_authorized(str(prow["pubkey"])):
                continue
            if not self._is_row_eligible(prow):
                continue
            pkey = str(prow["swarm_key"])
            rel_kind = str(prow["release_kind"])
            if prow.get("completed_at") is None:
                wanted = int(prow["total_wanted"])
                disk_free = self._disk_free_fn(self.data_dir)
                pending_unwritten = self._pending_unwritten_bytes()
                if (
                    self.store.total_reserved_bytes() > self.config.max_disk_bytes
                    or (disk_free - pending_unwritten) - wanted < self.config.min_free_bytes
                ):
                    continue
            try:
                save_dir = self._validate_contained_save_dir(rel_kind, pkey, str(prow["save_path"]))
            except SeedboxMountError:
                continue
            meta_path = self._metadata_path(pkey)
            if not meta_path.is_file():
                continue
            torrent_bytes = meta_path.read_bytes()
            body = json.loads(str(prow["manifest_json"]))
            trackers = json.loads(str(prow["trackers_json"]))
            resume_bytes = self._load_resume_bytes(pkey)
            now_pin = self._is_pinned(
                swarm_key=pkey,
                btih=str(prow["btih"]),
                btmh=str(prow["btmh"]),
                repo=str(prow["repo"]),
                body=body,
                pubkey=str(prow["pubkey"]),
            )
            added = False
            if resume_bytes is not None:
                try:
                    self._add_swarm_to_engine(
                        release_kind=rel_kind,
                        swarm_key=pkey,
                        btih=str(prow["btih"]),
                        torrent_bytes=torrent_bytes,
                        body=body,
                        save_dir=save_dir,
                        trackers=trackers,
                        resume_data=resume_bytes,
                        signer_pubkey=str(prow["pubkey"]),
                    )
                    added = True
                except safety.SafetyError:
                    continue
                except (RuntimeError, ValueError, TypeError, OSError) as exc:
                    self._quarantine_resume(pkey, len(resume_bytes), type(exc).__name__)
            if not added:
                with contextlib.suppress(
                    RuntimeError, ValueError, TypeError, safety.SafetyError, OSError
                ):
                    self._add_swarm_to_engine(
                        release_kind=rel_kind,
                        swarm_key=pkey,
                        btih=str(prow["btih"]),
                        torrent_bytes=torrent_bytes,
                        body=body,
                        save_dir=save_dir,
                        trackers=trackers,
                        resume_data=None,
                        signer_pubkey=str(prow["pubkey"]),
                    )
                    added = True
            if not added:
                continue
            self.store.set_swarm_pinned(pkey, now_pin, updated_at=now)
            self.store.set_swarm_state(pkey, "active", updated_at=now)
            readmitted += 1

        discovered = self.store.list_discovered()
        seeder_counts: dict[str, int] = {}
        if self._seeders_lookup is not None and discovered:
            btihs = [str(r["btih"]) for r in discovered]
            with contextlib.suppress(Exception):
                seeder_counts = dict(await asyncio.to_thread(self._seeders_lookup, btihs))

        # Rank trusted discovered candidates: within each (pinned, official) tier, prefer
        # never-attempted candidates ahead of retries (oldest failure first) to prevent starvation.
        ranked: list[
            tuple[
                tuple[int, int, int, float, int, int, str], dict[str, Any], bool, bool, int | None
            ]
        ] = []
        for row in discovered:
            if not self._is_publisher_authorized(str(row["pubkey"])):
                continue
            try:
                cand_body = json.loads(str(row["manifest_json"]))
            except (ValueError, TypeError):
                continue
            if not self._is_release_eligible(cand_body, str(row["pubkey"])):
                continue
            key = str(row["swarm_key"])
            btih = str(row["btih"])
            btmh = str(row["btmh"])
            repo = str(row["repo"])
            row_is_dataset = is_dataset_body(cand_body)
            pinned = self._is_pinned(
                swarm_key=key,
                btih=btih,
                btmh=btmh,
                repo=repo,
                body=cand_body,
                pubkey=str(row["pubkey"]),
            )
            official = (
                False
                if row_is_dataset
                else (str(row["pubkey"]) in self._effective_official_publishers)
            )
            s_cnt = seeder_counts.get(btih)
            est = int(row["estimated_bytes"]) if row["estimated_bytes"] is not None else None
            pk = compute_priority_key(
                pinned=pinned,
                official=official,
                seeders=s_cnt,
                size_bytes=est,
                swarm_key=key,
                is_dataset=row_is_dataset,
            )
            last_fail = row.get("last_meta_fail_at")
            sort_key = (
                pk[0],
                pk[1],
                0 if last_fail is None else 1,
                float(last_fail) if last_fail is not None else 0.0,
                pk[2],
                pk[3],
                pk[4],
            )
            ranked.append((sort_key, row, pinned, official, s_cnt))
        ranked.sort(key=lambda item: item[0])

        admitted = 0
        evicted = 0
        skipped = 0
        meta_attempts = 0
        poll_meta_deadline = time.monotonic() + float(self.config.max_meta_poll_s)

        for _est_pk, row, pinned, official, s_cnt in ranked:
            if self.shutdown_event.is_set() or admitted >= self.config.max_concurrent_admissions:
                break
            key = str(row["swarm_key"])
            if self.store.get_swarm(key) is not None:
                continue

            # Backoff recently failed metadata fetches (15m default) & cap network metadata attempts (HTTP + BEP-9, #42)
            last_fail = row.get("last_meta_fail_at")
            if last_fail is not None and (now - float(last_fail)) < self.config.metadata_backoff_s:
                skipped += 1
                continue
            body_preview = json.loads(str(row["manifest_json"]))
            tf_preview = (
                body_preview.get("torrent_file") if isinstance(body_preview, dict) else None
            )
            has_local_source = self._metadata_path(key).is_file() or (
                str(row["release_kind"]) == "hybrid"
                and isinstance(tf_preview, dict)
                and isinstance(tf_preview.get("inline_b64"), str)
            )
            within_poll_deadline = time.monotonic() < poll_meta_deadline
            allow_net = (
                meta_attempts < self.config.max_meta_attempts_per_poll and within_poll_deadline
            )
            if not has_local_source and not allow_net:
                skipped += 1
                continue

            # Re-verify HDD mount before every metadata/admission step
            self._check_data_dir_ready()
            fetched = await self._fetch_and_validate_metadata(
                row,
                allow_bep9=allow_net,
                allow_http=allow_net,
                poll_deadline=poll_meta_deadline,
                remaining_meta_attempts=max(
                    0, self.config.max_meta_attempts_per_poll - meta_attempts
                ),
            )
            meta_attempts += self._last_fetch_http_attempts + (
                1 if self._last_fetch_used_bep9 else 0
            )
            if fetched is None:
                if not self.shutdown_event.is_set() and (
                    self._last_fetch_http_attempts > 0 or self._last_fetch_used_bep9
                ):
                    self.store.record_meta_failure(key, failed_at=float(self._clock()))
                skipped += 1
                continue
            torrent_bytes, total_wanted, _used_bep9 = fetched
            self.store.clear_meta_failure(key)
            if total_wanted > self.config.max_disk_bytes:
                skipped += 1
                continue

            cand_is_dataset = is_dataset_body(body_preview)
            cand_prio = compute_priority_key(
                pinned=pinned,
                official=official,
                seeders=s_cnt,
                size_bytes=total_wanted,
                swarm_key=key,
                is_dataset=cand_is_dataset,
            )

            reserved = self.store.total_reserved_bytes()
            disk_free = self._disk_free_fn(self.data_dir)
            pending_unwritten = self._pending_unwritten_bytes()
            need_quota = max(0, (reserved + total_wanted) - self.config.max_disk_bytes)
            need_free = max(
                0,
                (self.config.min_free_bytes + total_wanted) - (disk_free - pending_unwritten),
            )
            need_bytes = max(need_quota, need_free)

            if need_bytes > 0:
                # Find evictable active swarms: unpinned, lower priority than candidate, past 24h hysteresis
                active_rows = self.store.list_swarms(state="active")
                evictable: list[tuple[tuple[int, int, int, int, str], dict[str, Any]]] = []
                for arow in active_rows:
                    if not self._is_publisher_authorized(str(arow["pubkey"])):
                        continue
                    a_body = json.loads(str(arow["manifest_json"]))
                    a_is_dataset = is_dataset_body(a_body)
                    if cand_is_dataset and not a_is_dataset:
                        continue
                    # D7: recompute dynamic pin state instead of OR'ing stale DB row["pinned"]!
                    a_pinned = self._is_pinned(
                        swarm_key=str(arow["swarm_key"]),
                        btih=str(arow["btih"]),
                        btmh=str(arow["btmh"]),
                        repo=str(arow["repo"]),
                        body=a_body,
                        pubkey=str(arow["pubkey"]),
                    )
                    if a_pinned:
                        continue
                    a_btmh = str(arow["btmh"] or "")
                    if self._is_enrolled is not None and a_btmh and self._is_enrolled(a_btmh):
                        continue
                    age = now - float(arow["admitted_at"])
                    if age < self.config.evict_hysteresis_s:
                        continue
                    a_prio = compute_priority_key(
                        pinned=False,
                        official=(
                            False
                            if a_is_dataset
                            else (str(arow["pubkey"]) in self._effective_official_publishers)
                        ),
                        seeders=seeder_counts.get(str(arow["btih"]), arow["seeders"]),
                        size_bytes=int(arow["total_wanted"]),
                        swarm_key=str(arow["swarm_key"]),
                        is_dataset=a_is_dataset,
                    )
                    if a_prio > cand_prio:
                        evictable.append((a_prio, arow))

                # Evict lowest-priority (largest tuple) first
                evictable.sort(key=lambda item: item[0], reverse=True)
                to_evict: list[dict[str, Any]] = []
                reclaim = 0
                for _ap, arow in evictable:
                    to_evict.append(arow)
                    reclaim += int(arow["total_wanted"])
                    if reclaim >= need_bytes:
                        break

                if reclaim < need_bytes:
                    skipped += 1
                    continue

                evict_failed = False
                for arow in to_evict:
                    a_btmh = str(arow["btmh"] or "")
                    if self._is_enrolled is not None and a_btmh and self._is_enrolled(a_btmh):
                        evict_failed = True
                        break
                    try:
                        await self._evict_swarm_and_wait_physical_delete(arow)
                        evicted += 1
                    except (OSError, SeedboxMountError, SeedboxError) as exc:
                        _LOG.warning(
                            "eviction failed for %s (%s); keeping evicting state",
                            arow["swarm_key"],
                            exc,
                        )
                        evict_failed = True
                        break
                if evict_failed:
                    skipped += 1
                    continue

                # Re-check disk free space and logical quota AFTER physical deletion completes!
                self._check_data_dir_ready()
                reserved = self.store.total_reserved_bytes()
                disk_free = self._disk_free_fn(self.data_dir)
                pending_unwritten = self._pending_unwritten_bytes()
                if (
                    reserved + total_wanted > self.config.max_disk_bytes
                    or (disk_free - pending_unwritten) - total_wanted < self.config.min_free_bytes
                ):
                    skipped += 1
                    continue

            save_dir = self._swarm_save_dir(str(row["release_kind"]), key)
            trackers = json.loads(str(row["trackers_json"]))
            body = json.loads(str(row["manifest_json"]))
            if not self._is_release_eligible(body, str(row["pubkey"])):
                skipped += 1
                continue
            self.store.upsert_swarm(
                swarm_key=key,
                release_kind=str(row["release_kind"]),
                btih=str(row["btih"]),
                btmh=str(row["btmh"]),
                pubkey=str(row["pubkey"]),
                repo=str(row["repo"]),
                revision=str(row["revision"]),
                save_path=str(save_dir),
                total_wanted=total_wanted,
                pinned=pinned,
                official=official,
                seeders=s_cnt,
                state="active",
                admitted_at=now,
                updated_at=now,
                trackers=trackers,
                body=body,
            )
            try:
                self._add_swarm_to_engine(
                    release_kind=str(row["release_kind"]),
                    swarm_key=key,
                    btih=str(row["btih"]),
                    torrent_bytes=torrent_bytes,
                    body=body,
                    save_dir=save_dir,
                    trackers=trackers,
                    resume_data=None,
                    signer_pubkey=str(row["pubkey"]),
                )
            except BaseException:
                self.store.delete_swarm(key)
                raise
            admitted += 1

        return {
            "admitted": admitted,
            "readmitted": readmitted,
            "evicted": evicted,
            "skipped": skipped,
            "active_swarms": len(self.store.list_swarms(state="active")),
            "reserved_bytes": self.store.total_reserved_bytes(),
        }

    async def poll_once(self) -> dict[str, int]:
        synced = await self.sync_relays_once()
        rec = await self.reconcile_once()
        saved_resume = await self.save_all_resume_data()
        return {"synced": synced, "saved_resume": saved_resume, **rec}

    def progress_rows(self) -> list[dict[str, Any]]:
        store, engine = self.store, self.engine
        if store is None or engine is None:
            raise RuntimeError("seedbox is not running")
        rows = store.list_status_rows()
        for row in rows:
            key = str(row["swarm_key"])
            eng_st = None
            try:
                if engine.has_torrent(key):
                    eng_st = engine.status(key)
            except (KeyError, RuntimeError):
                eng_st = None
            row["engine"] = eng_st
        return rows

    def status_snapshot(self) -> dict[str, Any]:
        assert self.store is not None and self.engine is not None
        items: list[dict[str, Any]] = []
        for row in self.store.list_swarms(state="active"):
            key = str(row["swarm_key"])
            eng_st = None
            if self.engine.has_torrent(key):
                with contextlib.suppress(KeyError):
                    eng_st = self.engine.status(key)
            items.append(
                {
                    "swarm_key": key,
                    "release_kind": str(row["release_kind"]),
                    "btih": str(row["btih"]),
                    "btmh": str(row["btmh"]) or None,
                    "repo": str(row["repo"]),
                    "save_path": str(row["save_path"]),
                    "total_wanted": int(row["total_wanted"]),
                    "pinned": bool(row["pinned"]),
                    "official": bool(row["official"]),
                    "progress": eng_st.progress if eng_st else 0.0,
                    "is_seeding": eng_st.is_seeding if eng_st else False,
                    "is_finished": eng_st.is_finished if eng_st else False,
                    "num_peers": eng_st.num_peers if eng_st else 0,
                }
            )
        return {
            "data_dir": str(self.data_dir),
            "state_dir": str(self.state_dir),
            "listen_port": self.engine.listen_port,
            "max_disk_bytes": self.config.max_disk_bytes,
            "min_free_bytes": self.config.min_free_bytes,
            "reserved_bytes": self.store.total_reserved_bytes(),
            "swarms": items,
        }
