"""Thin BitTorrent Engine protocol and libtorrent 2.x implementation (D1/F2/F5/F9/F14)."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

import libtorrent as lt

from shardbee import safety
from shardbee.constants import APP_NAME
from shardbee.manifest import classify_manifest_path, is_external, primary_torrent_entry
from shardbee.torrent.profile import TorrentMeta, bencode, parse_torrent
from shardbee.torrent.v1 import check_v1_partial_selection, parse_v1_torrent

_Waiter = tuple[asyncio.AbstractEventLoop, asyncio.Future[Any]]
_TRACKER_SCHEMES, _HTTP_SCHEMES = frozenset({"http", "https", "udp"}), frozenset({"http", "https"})
MAX_ENGINE_TRACKERS = 32
MAX_ENGINE_WEBSEEDS = 16
MAX_RESUME_BYTES = 536_870_911
_RESUME_LIMITS = {
    "max_decode_tokens": 20_000_000,
    "max_buffer_size": MAX_RESUME_BYTES,
}


def read_resume(buf: bytes) -> Any:
    return lt.read_resume_data(buf, dict(_RESUME_LIMITS))


def _compact_resume(params: Any) -> bytes:
    entry = lt.write_resume_data(params)
    entry.pop(b"trees", None)
    entry.pop("trees", None)
    return lt.bencode(entry)


def _url_scheme_host_port(url: str, *, schemes: frozenset[str]) -> tuple[str, str, int] | None:
    if not isinstance(url, str):
        return None
    try:
        p = urlsplit(url)
        scheme = p.scheme.lower()
        if (
            scheme not in schemes
            or not p.hostname
            or p.username is not None
            or p.password is not None
        ):
            return None
        port = p.port or (443 if scheme == "https" else (80 if scheme == "http" else 6969))
        return scheme, p.hostname.lower().rstrip("."), port
    except ValueError:
        return None


def default_peer_fingerprint() -> str:
    """Return libtorrent's stock default peer_fingerprint (e.g. '-LT2130-') for non-enrolled daemons (D10)."""
    return str(lt.default_settings()["peer_fingerprint"])


@dataclass(frozen=True)
class SessionConfig:
    listen_interfaces: str = "127.0.0.1:0"
    enable_dht: bool = False
    enable_lsd: bool = False
    enable_upnp: bool = False
    enable_natpmp: bool = False
    enable_utp: bool = False
    enable_incoming_tcp: bool = True
    allow_multiple_connections_per_ip: bool = True
    ssrf_mitigation: bool = True
    allow_loopback_urls: bool = False
    allowed_url_prefixes: tuple[str, ...] = ()
    upload_rate_limit: int = 0
    peer_fingerprint: str = ""
    outgoing_interfaces: str = ""
    announce_ip: str = ""


@dataclass(frozen=True)
class TorrentStatus:
    key: str
    btih: str
    btmh: str
    state: str
    progress: float
    is_finished: bool
    is_seeding: bool
    has_metadata: bool
    num_peers: int
    total_done: int
    total_wanted: int
    download_rate: int
    upload_rate: int
    is_paused: bool = False
    total_wanted_done: int | None = None
    error: str = ""
    download_payload_rate: int | None = None
    upload_payload_rate: int | None = None


@runtime_checkable
class Engine(Protocol):
    @property
    def listen_port(self) -> int: ...
    def start(self) -> None: ...
    def stop(self) -> None: ...
    def has_torrent(self, key: str) -> bool: ...
    def add_torrent(
        self,
        torrent_bytes: bytes,
        save_path: Path | str,
        *,
        file_priorities: list[int] | None = None,
        url_seeds: list[str] | None = None,
        trackers: list[str] | None = None,
        resume_data: bytes | None = None,
    ) -> str: ...
    def add_magnet(
        self,
        magnet_uri: str,
        save_path: Path | str,
        *,
        trackers: list[str] | None = None,
        metadata_only: bool = False,
    ) -> str: ...
    def acquire_metadata_handle(
        self, magnet_uri: str, save_path: Path | str, *, trackers: list[str] | None = None
    ) -> tuple[str, str | None]: ...
    def release_metadata_handle(self, key: str, token: str | None) -> None: ...
    def remove_torrent(self, key: str, *, delete_files: bool = False) -> None: ...
    def set_file_priorities(self, key: str, priorities: list[int]) -> None: ...
    def add_url_seed(self, key: str, url: str) -> None: ...
    def connect_peer(self, key: str, ip: str, port: int) -> None: ...
    def status(self, key: str) -> TorrentStatus: ...
    async def read_range(
        self, key: str, file_path: str, offset: int, length: int, *, timeout: float = 30.0
    ) -> bytes: ...
    async def wait_metadata(self, key: str, *, timeout: float = 30.0) -> bytes: ...
    async def wait_complete(self, key: str, *, timeout: float = 30.0) -> None: ...
    async def save_resume_data(self, key: str, *, timeout: float = 10.0) -> bytes: ...


def _ih_key(ih: Any) -> str:
    return str(ih.v2) if ih.has_v2() else str(ih.v1)


def _ti_to_torrent_bytes(ti: lt.torrent_info, trackers: list[str] | None = None) -> bytes:
    prefix = b"d" + (
        bencode(b"announce")
        + bencode(trackers[0])
        + bencode(b"announce-list")
        + bencode([[t] for t in trackers])
        if trackers
        else b""
    )
    return prefix + b"4:info" + bytes(ti.info_section()) + b"e"


def _settle(waiters: list[_Waiter], value: Any, *, err: bool = False) -> None:
    for loop, fut in waiters:
        if not loop.is_closed():
            loop.call_soon_threadsafe(
                lambda f=fut, v=value: (
                    None if f.done() else (f.set_exception(v) if err else f.set_result(v))
                )
            )


class LibtorrentEngine:
    """Thread-backed libtorrent 2.x Engine with selective downloads, SSRF filtering, and safe waiter cleanup."""

    def __init__(
        self,
        config: SessionConfig | None = None,
        *,
        on_finished: Callable[[str], None] | None = None,
        on_checked: Callable[[str, bool], None] | None = None,
        on_error: Callable[[str, str], None] | None = None,
    ) -> None:
        self.config, self._on_finished, self._on_checked, self._on_error = (
            config or SessionConfig(),
            on_finished,
            on_checked,
            on_error,
        )
        self._session: lt.session | None = None
        self._handles: dict[str, lt.torrent_handle] = {}
        self._temp_handles: dict[str, set[str]] = {}
        self._lock, self._stop_ev = threading.RLock(), threading.Event()
        self._thread: threading.Thread | None = None
        self._piece_w: dict[tuple[str, int], list[_Waiter]] = {}
        self._meta_w: dict[str, list[_Waiter]] = {}
        self._resume_w: dict[str, list[_Waiter]] = {}
        self._done_w: dict[str, list[_Waiter]] = {}
        self._checked_w: dict[str, list[_Waiter]] = {}
        self._deleted_w: dict[str, list[_Waiter]] = {}
        self._checked_result: dict[str, bool] = {}
        self._handle_save_paths: dict[str, str] = {}
        self.url_seed_errors: dict[str, list[str]] = {}
        self.hash_failures: dict[str, int] = {}

    @property
    def listen_port(self) -> int:
        return int(self._require_session().listen_port())

    def start(self) -> None:
        if self._session is not None:
            return
        c, ac = self.config, lt.alert_category
        self._session = lt.session(
            {
                "listen_interfaces": c.listen_interfaces,
                "enable_dht": c.enable_dht,
                "enable_lsd": c.enable_lsd,
                "enable_upnp": c.enable_upnp,
                "enable_natpmp": c.enable_natpmp,
                "enable_outgoing_utp": c.enable_utp,
                "enable_incoming_utp": c.enable_utp,
                "enable_outgoing_tcp": True,
                "enable_incoming_tcp": c.enable_incoming_tcp,
                "allow_multiple_connections_per_ip": c.allow_multiple_connections_per_ip,
                "ssrf_mitigation": c.ssrf_mitigation,
                "upload_rate_limit": c.upload_rate_limit,
                "announce_to_all_trackers": True,
                "announce_to_all_tiers": True,
                "stop_tracker_timeout": 1,
                "min_reconnect_time": 1,
                "alert_mask": ac.storage
                | ac.status
                | ac.piece_progress
                | ac.error
                | ac.tracker
                | ac.peer,
                **({"peer_fingerprint": c.peer_fingerprint} if c.peer_fingerprint else {}),
                **({"outgoing_interfaces": c.outgoing_interfaces} if c.outgoing_interfaces else {}),
                **({"announce_ip": c.announce_ip} if c.announce_ip else {}),
            }
        )
        self._stop_ev.clear()
        self._thread = threading.Thread(
            target=self._alert_loop, name=f"{APP_NAME}-lt-alerts", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        with self._lock:
            exc = RuntimeError("engine stopped")
            for tbl in (
                self._piece_w,
                self._meta_w,
                self._resume_w,
                self._done_w,
                self._checked_w,
                self._deleted_w,
            ):
                for ws in tbl.values():
                    _settle(ws, exc, err=True)
                tbl.clear()
            self._checked_result.clear()
            self._handle_save_paths.clear()
            if self._session is not None:
                for h in list(self._handles.values()):
                    if h.is_valid():
                        self._session.remove_torrent(h)
                self._handles.clear()
                self._temp_handles.clear()
                self._session = None

    def __enter__(self) -> LibtorrentEngine:
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def _require_session(self) -> lt.session:
        if self._session is None:
            raise RuntimeError("engine not started")
        return self._session

    def has_torrent(self, key: str) -> bool:
        with self._lock:
            h = self._handles.get(key)
        return h is not None and h.is_valid()

    def _get_handle(self, key: str) -> lt.torrent_handle:
        with self._lock:
            h = self._handles.get(key)
        if h is None or not h.is_valid():
            raise KeyError(f"unknown torrent key: {key}")
        return h

    def _is_url_allowed(self, url: str, *, schemes: frozenset[str]) -> bool:
        if any(url.startswith(p) for p in self.config.allowed_url_prefixes):
            return True
        try:
            safety.validate_url(
                url, allow_loopback=self.config.allow_loopback_urls, allowed_schemes=schemes
            )
            return True
        except safety.DNSResolutionError:
            return True  # G14: let libtorrent resolve later under ssrf_mitigation=True
        except safety.SSRFError:
            return False

    def _filter_urls(
        self, urls: list[str], *, schemes: frozenset[str], max_urls: int | None = None
    ) -> list[str]:
        """Filter URLs with SSRF/DNS checks: preserve allowed_url_prefixes first, dedup (scheme, host, port), cap count (#28/#15)."""
        limit = max_urls if (max_urls is not None and max_urls > 0) else None
        out: list[str] = []
        others: list[tuple[str, tuple[str, str, int]]] = []
        seen_shp: set[tuple[str, str, int]] = set()
        for u in dict.fromkeys(urls):
            if any(u.startswith(p) for p in self.config.allowed_url_prefixes):
                out.append(u)
                if limit is not None and len(out) >= limit:
                    return out
                continue
            shp = _url_scheme_host_port(u, schemes=schemes)
            if shp is None or shp in seen_shp:
                continue
            seen_shp.add(shp)
            others.append((u, shp))
        dns_lookups = 0
        for u, (_scheme, host, _port) in others:
            if limit is not None and len(out) >= limit:
                break
            is_lit_or_local = host in ("localhost", "localhost.localdomain") or host.endswith(
                ".localhost"
            )
            if not is_lit_or_local:
                try:
                    ipaddress.ip_address(host)
                    is_lit_or_local = True
                except ValueError:
                    is_lit_or_local = False
            if not is_lit_or_local:
                if limit is not None and dns_lookups >= limit:
                    break
                dns_lookups += 1
            if self._is_url_allowed(u, schemes=schemes):
                out.append(u)
        return out

    def add_torrent(
        self,
        torrent_bytes: bytes,
        save_path: Path | str,
        *,
        file_priorities: list[int] | None = None,
        url_seeds: list[str] | None = None,
        trackers: list[str] | None = None,
        resume_data: bytes | None = None,
        ignore_torrent_url_seeds: bool = False,
        read_only: bool = False,
        preserve_resume_priorities: bool = False,
    ) -> str:
        ses, meta = self._require_session(), parse_torrent(torrent_bytes)
        norm_sp = os.path.abspath(os.fspath(save_path))
        atp = read_resume(resume_data) if resume_data else lt.add_torrent_params()
        atp.ti, atp.save_path = lt.torrent_info(torrent_bytes), norm_sp
        atp.flags = (
            (atp.flags & ~(lt.torrent_flags.paused | lt.torrent_flags.auto_managed))
            | lt.torrent_flags.override_trackers
            | lt.torrent_flags.override_web_seeds
        )
        if read_only:
            atp.flags |= lt.torrent_flags.upload_mode
        if file_priorities is not None:
            atp.file_priorities = merge_resume_priorities(
                file_priorities,
                list(atp.file_priorities) if (resume_data and preserve_resume_priorities) else None,
            )
        atp.trackers = self._filter_urls(
            [*meta.trackers, *(trackers or [])],
            schemes=_TRACKER_SCHEMES,
            max_urls=MAX_ENGINE_TRACKERS,
        )
        base_seeds = [] if (ignore_torrent_url_seeds or read_only) else list(meta.url_list)
        atp.url_seeds = (
            []
            if read_only
            else self._filter_urls(
                [*base_seeds, *(url_seeds or [])],
                schemes=_HTTP_SCHEMES,
                max_urls=MAX_ENGINE_WEBSEEDS,
            )
        )
        key = _ih_key(atp.ti.info_hashes())
        with self._lock:
            if self._session is not ses:
                raise RuntimeError("engine stopped")
            adopted = self._temp_handles.pop(key, None) is not None
            if adopted and (old := self._handles.pop(key, None)) is not None and old.is_valid():
                ses.remove_torrent(old)
            h = ses.add_torrent(atp)
            key = _ih_key(h.info_hashes())
            self._handles[key] = h
            self._handle_save_paths[key] = norm_sp
            self._checked_result.pop(key, None)
            if adopted and (ws := self._meta_w.pop(key, None)):
                _settle(ws, _ti_to_torrent_bytes(atp.ti, atp.trackers))
        return key

    def add_v1_torrent(
        self,
        torrent_bytes: bytes,
        save_path: Path | str,
        *,
        expected_btih: str | None = None,
        file_priorities: list[int] | None = None,
        trackers: list[str] | None = None,
        resume_data: bytes | None = None,
        require_all_safe: bool = True,
        read_only: bool = False,
        preserve_resume_priorities: bool = False,
    ) -> str:
        """Add a strictly validated pure BitTorrent v1 torrent (with optional fastresume) to the session."""
        ses = self._require_session()
        meta = parse_v1_torrent(
            torrent_bytes,
            expected_btih=expected_btih,
            require_all_safe=require_all_safe,
        )
        eff_prios: list[int] | None = file_priorities
        if not require_all_safe and eff_prios is None:
            safe_paths = [f.path for f in meta.safe_files]
            if not safe_paths:
                raise safety.SafetyError("pure v1 torrent contains no safe files")
            check_v1_partial_selection(meta, safe_paths)
            eff_prios = [0 if (f.is_pad or not f.is_safe) else 4 for f in meta.files]
        elif eff_prios is not None and len(meta.unsafe_files) > 0:
            selected = [
                f.path for f, p in zip(meta.files, eff_prios, strict=True) if p > 0 and not f.is_pad
            ]
            if any(not f.is_safe for f, p in zip(meta.files, eff_prios, strict=True) if p > 0):
                raise safety.SafetyError("cannot select unsafe files in pure v1 torrent")
            check_v1_partial_selection(meta, selected)

        norm_sp = os.path.abspath(os.fspath(save_path))
        atp = read_resume(resume_data) if resume_data else lt.add_torrent_params()
        atp.ti, atp.save_path = lt.torrent_info(torrent_bytes), norm_sp
        atp.flags = (
            (atp.flags & ~(lt.torrent_flags.paused | lt.torrent_flags.auto_managed))
            | lt.torrent_flags.override_trackers
            | lt.torrent_flags.override_web_seeds
        )
        if read_only:
            atp.flags |= lt.torrent_flags.upload_mode
        if eff_prios is not None:
            atp.file_priorities = merge_resume_priorities(
                eff_prios,
                list(atp.file_priorities) if (resume_data and preserve_resume_priorities) else None,
            )
        atp.trackers = self._filter_urls(
            [*meta.trackers, *(trackers or [])],
            schemes=_TRACKER_SCHEMES,
            max_urls=MAX_ENGINE_TRACKERS,
        )
        atp.url_seeds = []
        key = _ih_key(atp.ti.info_hashes())
        with self._lock:
            if self._session is not ses:
                raise RuntimeError("engine stopped")
            adopted = self._temp_handles.pop(key, None) is not None
            if adopted and (old := self._handles.pop(key, None)) is not None and old.is_valid():
                ses.remove_torrent(old)
            h = ses.add_torrent(atp)
            key = _ih_key(h.info_hashes())
            self._handles[key] = h
            self._handle_save_paths[key] = norm_sp
            self._checked_result.pop(key, None)
            if adopted and (ws := self._meta_w.pop(key, None)):
                _settle(ws, _ti_to_torrent_bytes(atp.ti, atp.trackers))
        return key

    def _add_temp_token(self, key: str) -> str:
        tok = secrets.token_hex(8)
        self._temp_handles.setdefault(key, set()).add(tok)
        return tok

    def _add_magnet_atp(
        self,
        ses: lt.session,
        atp: Any,
        save_path: Path | str,
        filtered_trackers: list[str],
        *,
        metadata_only: bool,
    ) -> tuple[str, lt.torrent_handle]:
        atp.save_path = str(save_path)
        atp.flags = (
            (atp.flags & ~(lt.torrent_flags.paused | lt.torrent_flags.auto_managed))
            | lt.torrent_flags.override_trackers
            | lt.torrent_flags.override_web_seeds
            | (lt.torrent_flags.default_dont_download if metadata_only else 0)
        )
        atp.trackers, atp.url_seeds = filtered_trackers, []
        h = ses.add_torrent(atp)
        key = _ih_key(h.info_hashes())
        self._handles[key] = h
        return key, h

    def add_magnet(
        self,
        magnet_uri: str,
        save_path: Path | str,
        *,
        trackers: list[str] | None = None,
        metadata_only: bool = False,
    ) -> str:
        ses, atp = self._require_session(), lt.parse_magnet_uri(magnet_uri)
        key = _ih_key(atp.info_hashes)
        with self._lock:
            if self.has_torrent(key) and (metadata_only or key not in self._temp_handles):
                return key
        filtered = self._filter_urls(
            [*atp.trackers, *(trackers or [])],
            schemes=_TRACKER_SCHEMES,
            max_urls=MAX_ENGINE_TRACKERS,
        )
        with self._lock:
            if self._session is not ses:
                raise RuntimeError("engine stopped")
            if not metadata_only and self._temp_handles.pop(key, None) is not None:
                if (old := self._handles.pop(key, None)) is not None and old.is_valid():
                    ses.remove_torrent(old)
            elif self.has_torrent(key):
                return key
            key, _ = self._add_magnet_atp(
                ses, atp, save_path, filtered, metadata_only=metadata_only
            )
        return key

    def acquire_metadata_handle(
        self, magnet_uri: str, save_path: Path | str, *, trackers: list[str] | None = None
    ) -> tuple[str, str | None]:
        """Borrow a live handle or create a temporary metadata-only handle owned by a lookup token (F9/G4/P3)."""
        ses, atp = self._require_session(), lt.parse_magnet_uri(magnet_uri)
        key = _ih_key(atp.info_hashes)
        with self._lock:
            if self.has_torrent(key):
                return (
                    (key, self._add_temp_token(key)) if key in self._temp_handles else (key, None)
                )
        filtered = self._filter_urls(
            [*atp.trackers, *(trackers or [])],
            schemes=_TRACKER_SCHEMES,
            max_urls=MAX_ENGINE_TRACKERS,
        )
        with self._lock:
            if self._session is not ses:
                raise RuntimeError("engine stopped")
            if self.has_torrent(key):
                return (
                    (key, self._add_temp_token(key)) if key in self._temp_handles else (key, None)
                )
            key, _ = self._add_magnet_atp(ses, atp, save_path, filtered, metadata_only=True)
            return key, self._add_temp_token(key)

    def release_metadata_handle(self, key: str, token: str | None) -> None:
        """Release lookup ownership; remove handle only if still exclusively temporary (G4)."""
        if token is None:
            return
        with self._lock:
            owners = self._temp_handles.get(key)
            if not owners:
                return
            owners.discard(token)
            if owners:
                return
            self._temp_handles.pop(key, None)
            self.remove_torrent(key)

    def remove_torrent(self, key: str, *, delete_files: bool = False) -> None:
        ses, exc = self._require_session(), KeyError(f"torrent removed: {key}")
        with self._lock:
            self._temp_handles.pop(key, None)
            self._checked_result.pop(key, None)
            self._handle_save_paths.pop(key, None)
            h = self._handles.pop(key, None)
            for tbl in (self._meta_w, self._resume_w, self._done_w, self._checked_w):
                if ws := tbl.pop(key, None):
                    _settle(ws, exc, err=True)
            for pk in [k for k in self._piece_w if k[0] == key]:
                _settle(self._piece_w.pop(pk), exc, err=True)
        if h is not None and h.is_valid():
            ses.remove_torrent(h, lt.options_t.delete_files if delete_files else 0)

    async def remove_torrent_and_wait(
        self, key: str, *, delete_files: bool = True, timeout: float = 30.0
    ) -> None:
        """Remove a torrent and, when delete_files=True, wait for libtorrent's physical deletion alert."""
        if not delete_files:
            self.remove_torrent(key, delete_files=False)
            return
        ses, exc = self._require_session(), KeyError(f"torrent removed: {key}")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        with self._lock:
            self._temp_handles.pop(key, None)
            self._checked_result.pop(key, None)
            self._handle_save_paths.pop(key, None)
            h = self._handles.pop(key, None)
            for tbl in (self._meta_w, self._resume_w, self._done_w, self._checked_w):
                if ws := tbl.pop(key, None):
                    _settle(ws, exc, err=True)
            for pk in [k for k in self._piece_w if k[0] == key]:
                _settle(self._piece_w.pop(pk), exc, err=True)
            if h is None or not h.is_valid():
                return
            self._deleted_w.setdefault(key, []).append((loop, fut))
        ses.remove_torrent(h, lt.options_t.delete_files)
        try:
            async with asyncio.timeout(timeout):
                await fut
        finally:
            with self._lock:
                self._drop_waiter(self._deleted_w, key, fut)

    def set_file_priorities(self, key: str, priorities: list[int]) -> None:
        self._get_handle(key).prioritize_files(list(priorities))

    def get_file_priorities(self, key: str) -> list[int]:
        return list(self._get_handle(key).get_file_priorities())

    def get_url_seeds(self, key: str) -> list[str]:
        return list(self._get_handle(key).url_seeds())

    def file_progress(self, key: str) -> list[int]:
        return [int(x) for x in self._get_handle(key).file_progress()]

    def list_keys(self) -> list[str]:
        with self._lock:
            return [
                k for k, h in self._handles.items() if h.is_valid() and k not in self._temp_handles
            ]

    def pause_torrent(self, key: str) -> None:
        self._get_handle(key).pause()

    def apply_settings(self, settings: dict[str, Any]) -> None:
        ses = self._require_session()
        ses.apply_settings(settings)
        if settings.get("unchoke_slots_limit") == 0:
            for attr in ("local_peer_class_id", "tcp_peer_class_id", "global_peer_class_id"):
                cid = getattr(ses, attr)
                ses.set_peer_class(cid, {**ses.get_peer_class(cid), "ignore_unchoke_slots": False})

    def promote_file(
        self, key: str, file_path: str, priority: int = 4, *, force: bool = False
    ) -> bool:
        """Promote a file from priority 0 to active download priority; resume if paused with missing pieces."""
        h = self._get_handle(key)
        if (ti := h.torrent_file()) is None:
            return False
        idx, fs, plen = self._resolve_file_index(ti, file_path), ti.layout(), ti.piece_length()
        newly = h.file_priority(idx) == 0
        if newly or force:
            h.file_priority(idx, priority)
        fsize = fs.file_size(idx)
        missing = fsize > 0 and any(
            not h.have_piece(p)
            for p in range(
                fs.file_offset(idx) // plen, (fs.file_offset(idx) + fsize - 1) // plen + 1
            )
        )
        if (h.flags() & lt.torrent_flags.paused) and (newly or force or missing):
            h.resume()
        return newly or force

    def prewarm_range(
        self,
        key: str,
        file_path: str,
        offset: int = 0,
        length: int | None = None,
        *,
        pieces_ahead: int = 4,
    ) -> None:
        h = self._get_handle(key)
        if (ti := h.torrent_file()) is None:
            return
        idx, fs = self._resolve_file_index(ti, file_path), ti.layout()
        fsize = fs.file_size(idx)
        if h.file_priority(idx) == 0 or fsize <= 0 or offset >= fsize:
            return
        plen = ti.piece_length()
        p0 = (fs.file_offset(idx) + offset) // plen
        file_p_end = (fs.file_offset(idx) + fsize - 1) // plen
        p1 = (
            min(file_p_end, p0 + max(1, pieces_ahead) - 1)
            if length is None
            else min(
                file_p_end, (fs.file_offset(idx) + min(fsize, offset + max(1, length)) - 1) // plen
            )
        )
        for i, p in enumerate(range(p0, min(p1 + 1, p0 + max(1, pieces_ahead)))):
            if not h.have_piece(p):
                h.set_piece_deadline(p, i * 50)

    def add_url_seed(self, key: str, url: str) -> None:
        if not self._is_url_allowed(url, schemes=_HTTP_SCHEMES):
            raise safety.SSRFError(f"blocked URL seed: {url!r}")
        self._get_handle(key).add_url_seed(url)

    def set_url_seeds(self, key: str, urls: list[str]) -> None:
        want = self._filter_urls(urls, schemes=_HTTP_SCHEMES, max_urls=MAX_ENGINE_WEBSEEDS)
        h = self._get_handle(key)
        cur = set(h.url_seeds())
        for u in cur - set(want):
            h.remove_url_seed(u)
        for u in want:
            if u not in cur:
                h.add_url_seed(u)

    def set_trackers(self, key: str, trackers: list[str]) -> None:
        filtered = self._filter_urls(
            trackers, schemes=_TRACKER_SCHEMES, max_urls=MAX_ENGINE_TRACKERS
        )
        self._get_handle(key).replace_trackers([lt.announce_entry(u) for u in filtered])

    def connect_peer(self, key: str, ip: str, port: int) -> None:
        self._get_handle(key).connect_peer((ip, int(port)))

    def status(self, key: str) -> TorrentStatus:
        h = self._get_handle(key)
        st, ih = h.status(), h.info_hashes()
        errc = st.errc
        return TorrentStatus(
            key,
            str(ih.v1) if ih.has_v1() else "",
            str(ih.v2) if ih.has_v2() else "",
            str(st.state),
            float(st.progress),
            bool(st.is_finished),
            bool(st.is_seeding),
            bool(st.has_metadata),
            int(st.num_peers),
            int(st.total_done),
            int(st.total_wanted),
            int(st.download_rate),
            int(st.upload_rate),
            bool(st.flags & lt.torrent_flags.paused),
            total_wanted_done=int(st.total_wanted_done),
            error=str(errc.message()) if errc.value() != 0 else "",
            download_payload_rate=int(st.download_payload_rate),
            upload_payload_rate=int(st.upload_payload_rate),
        )

    def _resolve_file_index(self, ti: lt.torrent_info, file_path: str) -> int:
        fs, prefix, norm, fallback = ti.layout(), f"{ti.name()}/", file_path.lstrip("/"), None
        for i in range(fs.num_files()):
            if not (fs.file_flags(i) & fs.flag_pad_file):
                fp = fs.file_path(i).replace("\\", "/")
                if (fp[len(prefix) :] if fp.startswith(prefix) else fp) == norm:
                    return i
                if fallback is None and fp == norm:
                    fallback = i
        if fallback is not None:
            return fallback
        raise FileNotFoundError(f"file not found in torrent: {file_path!r}")

    def _drop_waiter(
        self, table: dict[Any, list[_Waiter]], k: Any, fut: asyncio.Future[Any]
    ) -> None:
        if ws := table.get(k):
            if rem := [(lp, ft) for lp, ft in ws if ft is not fut]:
                table[k] = rem
            else:
                table.pop(k, None)

    async def _await_key(
        self,
        table: dict[str, list[_Waiter]],
        key: str,
        timeout: float,
        *,
        immediate: Callable[[], tuple[bool, Any]] | None = None,
        trigger: Callable[[], None] | None = None,
    ) -> Any:
        loop = asyncio.get_running_loop()
        with self._lock:
            if immediate is not None and (res := immediate())[0]:
                return res[1]
            fut: asyncio.Future[Any] = loop.create_future()
            table.setdefault(key, []).append((loop, fut))
        if trigger is not None:
            trigger()
        try:
            async with asyncio.timeout(timeout):
                return await fut
        finally:
            with self._lock:
                self._drop_waiter(table, key, fut)

    async def read_range(
        self, key: str, file_path: str, offset: int, length: int, *, timeout: float = 30.0
    ) -> bytes:
        h = self._get_handle(key)
        if (ti := h.torrent_file()) is None:
            raise RuntimeError("torrent metadata not yet available")
        idx, fs = self._resolve_file_index(ti, file_path), ti.layout()
        if h.file_priority(idx) == 0:
            raise PermissionError(f"cannot read priority-0 excluded file: {file_path!r}")
        if offset < 0 or length < 0 or offset + length > fs.file_size(idx):
            raise ValueError(
                f"range [{offset}, {offset + length}) out of bounds for size {fs.file_size(idx)}"
            )
        if length == 0:
            return b""

        plen = ti.piece_length()
        abs_start, abs_end = fs.file_offset(idx) + offset, fs.file_offset(idx) + offset + length
        p0, p1 = abs_start // plen, (abs_end - 1) // plen
        loop, futs = asyncio.get_running_loop(), []
        with self._lock:
            for p in range(p0, p1 + 1):
                fut: asyncio.Future[bytes] = loop.create_future()
                self._piece_w.setdefault((key, p), []).append((loop, fut))
                futs.append((p, fut))
        for i, (p, _) in enumerate(futs):
            h.read_piece(p) if h.have_piece(p) else h.set_piece_deadline(
                p, i * 50, lt.deadline_flags_t.alert_when_available
            )
        try:
            async with asyncio.timeout(timeout):
                pieces = await asyncio.gather(*(f for _, f in futs))
        finally:
            with self._lock:
                for p, fut in futs:
                    self._drop_waiter(self._piece_w, (key, p), fut)
        return b"".join(pieces)[abs_start - p0 * plen : abs_end - p0 * plen]

    async def wait_metadata(self, key: str, *, timeout: float = 30.0) -> bytes:
        h = self._get_handle(key)
        return await self._await_key(
            self._meta_w,
            key,
            timeout,
            immediate=lambda: (
                (True, _ti_to_torrent_bytes(ti, [t["url"] for t in h.trackers()]))
                if ((ti := h.torrent_file()) is not None and h.status().has_metadata)
                else (False, b"")
            ),
        )

    async def wait_complete(self, key: str, *, timeout: float = 30.0) -> None:
        h = self._get_handle(key)
        await self._await_key(
            self._done_w, key, timeout, immediate=lambda: (h.status().is_finished, None)
        )

    async def wait_checked(self, key: str, *, timeout: float = 30.0) -> bool:
        self._get_handle(key)
        return bool(
            await self._await_key(
                self._checked_w,
                key,
                timeout,
                immediate=lambda: (
                    (True, self._checked_result[key])
                    if key in self._checked_result
                    else (False, False)
                ),
            )
        )

    async def wait_checked_with_progress(
        self, key: str, *, stall_timeout: float = 30.0, poll_interval: float = 0.2
    ) -> bool:
        """Wait for torrent check completion, resetting deadline while check progress advances; returns is_finished."""
        loop = asyncio.get_running_loop()
        last_prog, last_done, last_at = -1.0, -1, loop.time()
        step = min(poll_interval, max(0.01, stall_timeout / 4))
        while True:
            try:
                return await self.wait_checked(key, timeout=step)
            except TimeoutError:
                pass
            st = self.status(key)
            if st.progress > last_prog or st.total_done > last_done:
                last_prog, last_done, last_at = st.progress, st.total_done, loop.time()
            elif loop.time() - last_at >= stall_timeout:
                raise TimeoutError(
                    f"torrent {key} check stalled for {stall_timeout}s "
                    f"(state={st.state}, progress={st.progress:.4f}, done={st.total_done}/{st.total_wanted})"
                )

    async def wait_complete_with_progress(
        self, key: str, *, stall_timeout: float = 120.0, poll_interval: float = 0.2
    ) -> None:
        """Wait for torrent completion, resetting the deadline whenever new verified bytes arrive."""
        loop = asyncio.get_running_loop()
        last_done, last_at = -1, loop.time()
        while True:
            st = self.status(key)
            if st.is_finished:
                return
            if st.total_done > last_done:
                last_done, last_at = st.total_done, loop.time()
            elif loop.time() - last_at >= stall_timeout:
                raise TimeoutError(
                    f"torrent {key} stalled for {stall_timeout}s ({st.total_done}/{st.total_wanted} bytes)"
                )
            await asyncio.sleep(min(poll_interval, max(0.02, stall_timeout / 4)))

    async def save_resume_data(self, key: str, *, timeout: float = 10.0) -> bytes:
        h = self._get_handle(key)
        return await self._await_key(
            self._resume_w,
            key,
            timeout,
            trigger=lambda: h.save_resume_data(lt.save_resume_flags_t.flush_disk_cache),
        )

    def _alert_loop(self) -> None:
        while not self._stop_ev.is_set():
            if (ses := self._session) is None:
                return
            if ses.wait_for_alert(50) is None:
                continue
            for alert in ses.pop_alerts():
                try:
                    self._dispatch(alert)
                except Exception:
                    continue

    def _pop_settle(
        self, table: dict[Any, list[_Waiter]], k: Any, val: Any, *, err: bool = False
    ) -> None:
        with self._lock:
            ws = table.pop(k, [])
        if ws:
            _settle(ws, val, err=err)

    def _is_current_handle(self, key: str, h: lt.torrent_handle) -> bool:
        with self._lock:
            cur_h = self._handles.get(key)
            exp_sp = self._handle_save_paths.get(key)
        if cur_h is None or cur_h != h:
            return False
        if exp_sp is not None:
            try:
                if os.path.abspath(str(h.status().save_path)) != exp_sp:
                    return False
            except Exception:
                return False
        return True

    def _dispatch(self, alert: Any) -> None:
        if isinstance(alert, (lt.torrent_deleted_alert, lt.torrent_delete_failed_alert)):
            k_del = _ih_key(alert.info_hashes)
            ok_del = isinstance(alert, lt.torrent_deleted_alert)
            self._pop_settle(
                self._deleted_w,
                k_del,
                None if ok_del else OSError(alert.error.message()),
                err=not ok_del,
            )
            return
        h = getattr(alert, "handle", None)
        if h is not None and not h.is_valid():
            return
        if isinstance(alert, lt.read_piece_alert):
            btmh_k = _ih_key(h.info_hashes())
            k = (btmh_k, alert.piece)
            err_v = bool(alert.error.value())
            self._pop_settle(
                self._piece_w,
                k,
                OSError(f"read_piece({alert.piece}) failed: {alert.error.message()}")
                if err_v
                else bytes(alert.buffer),
                err=err_v,
            )
            if err_v and self._on_error is not None and self._is_current_handle(btmh_k, h):
                self._on_error(btmh_k, alert.error.message())
        elif isinstance(alert, lt.metadata_received_alert) and (ti := h.torrent_file()) is not None:
            self._pop_settle(
                self._meta_w,
                _ih_key(h.info_hashes()),
                _ti_to_torrent_bytes(ti, [t["url"] for t in h.trackers()]),
            )
        elif isinstance(alert, (lt.save_resume_data_alert, lt.save_resume_data_failed_alert)):
            k_res = _ih_key(h.info_hashes())
            if isinstance(alert, lt.save_resume_data_alert):
                try:
                    val: Any = _compact_resume(alert.params)
                    err = False
                except Exception as exc:
                    val = OSError(f"resume serialization failed: {type(exc).__name__}")
                    err = True
            else:
                val, err = OSError(alert.error.message()), True
            self._pop_settle(self._resume_w, k_res, val, err=err)
        elif isinstance(alert, (lt.torrent_finished_alert, lt.torrent_checked_alert)):
            k_done = _ih_key(h.info_hashes())
            if not self._is_current_handle(k_done, h):
                return
            done = bool(h.status().is_finished)
            if isinstance(alert, lt.torrent_checked_alert):
                with self._lock:
                    self._checked_result[k_done] = done
                if self._on_checked is not None:
                    self._on_checked(k_done, done)
                self._pop_settle(self._checked_w, k_done, done)
            if done:
                if self._on_finished is not None:
                    self._on_finished(k_done)
                self._pop_settle(self._done_w, k_done, None)
        elif isinstance(alert, (lt.file_error_alert, lt.torrent_error_alert)):
            k_err = _ih_key(h.info_hashes())
            if self._on_error is not None and self._is_current_handle(k_err, h):
                self._on_error(k_err, alert.message())
        elif isinstance(alert, lt.hash_failed_alert):
            k = _ih_key(h.info_hashes())
            with self._lock:
                self.hash_failures[k] = self.hash_failures.get(k, 0) + 1
        elif isinstance(alert, lt.url_seed_alert):
            with self._lock:
                self.url_seed_errors.setdefault(_ih_key(h.info_hashes()), []).append(
                    alert.message()
                )


def merge_resume_priorities(
    file_priorities: list[int], saved: list[int] | None = None
) -> list[int]:
    return (
        [
            0 if p == 0 else (saved[i] if i < len(saved) else p)
            for i, p in enumerate(file_priorities)
        ]
        if saved
        else list(file_priorities)
    )


def resume_file_priorities(resume_data: bytes | None) -> list[int] | None:
    return list(read_resume(resume_data).file_priorities) if resume_data else None


def manifest_file_priorities(
    meta: TorrentMeta,
    body: dict[str, Any],
    *,
    torrent_entry: dict[str, Any] | None = None,
    default_priority: int = 4,
    selected_files: set[str] | None = None,
) -> list[int]:
    """Compute per-file libtorrent priorities: safe manifest-mapped files get default_priority, all other/unsafe/pad files get 0 (D9/D11)."""
    entry = torrent_entry or primary_torrent_entry(body)
    fmap = entry.get("file_map") if isinstance(entry.get("file_map"), dict) else {}
    safe_targets: set[str] = set()
    for mf in body.get("files") or []:
        rel = mf.get("path")
        if isinstance(rel, str):
            classify_manifest_path(body, rel)
            if selected_files is not None and rel not in selected_files:
                continue
            target = fmap.get(rel, rel) if is_external(entry) else rel
            if isinstance(target, str):
                safe_targets.add(target)
    return [
        0
        if (f.is_pad or f.path not in safe_targets)
        else (4 if selected_files is not None else default_priority)
        for f in meta.files
    ]


def manifest_url_seeds(
    body: dict[str, Any],
    *,
    shim: Any | None = None,
    torrent_entry: dict[str, Any] | None = None,
    torrent_name: str | None = None,
) -> list[str]:
    """Compute BEP 19 URL seeds via WebSeedShim (renamed external never gets an HF seed)."""
    entry = torrent_entry or primary_torrent_entry(body)
    seeds: list[str] = [] if is_external(entry) else list(body.get("web_seeds") or [])
    if shim is not None:
        ws = (
            shim.seed_url_for_manifest(body, entry, torrent_name=torrent_name)
            if torrent_name is not None
            else shim.seed_url_for_manifest(body, entry)
        )
        if ws and ws not in seeds:
            seeds.append(ws)
    return seeds


def add_manifest_torrent(
    engine: LibtorrentEngine,
    body: dict[str, Any],
    torrent_bytes: bytes,
    save_path: Path | str,
    *,
    shim: Any | None = None,
    torrent_entry: dict[str, Any] | None = None,
    resume_data: bytes | None = None,
    default_priority: int = 4,
    selected_files: set[str] | None = None,
    read_only: bool = False,
    preserve_resume_priorities: bool = False,
    file_priorities: list[int] | None = None,
) -> str:
    """Unified production add path: enforces D9/D11 priority-0 exclusion, read_only upload_mode, and WebSeedShim.seed_url_for_manifest."""
    meta = parse_torrent(torrent_bytes)
    entry = torrent_entry or primary_torrent_entry(body)
    prios = (
        list(file_priorities)
        if file_priorities is not None
        else manifest_file_priorities(
            meta,
            body,
            torrent_entry=entry,
            default_priority=default_priority,
            selected_files=selected_files,
        )
    )
    seeds = (
        []
        if read_only
        else manifest_url_seeds(body, shim=shim, torrent_entry=entry, torrent_name=meta.name)
    )
    trackers = list(dict.fromkeys(body.get("trackers") or []))
    return engine.add_torrent(
        torrent_bytes,
        save_path,
        file_priorities=prios,
        url_seeds=seeds,
        trackers=trackers,
        resume_data=resume_data,
        ignore_torrent_url_seeds=(is_external(entry) or read_only),
        read_only=read_only,
        preserve_resume_priorities=preserve_resume_priorities,
    )
