"""Pure-Python (libtorrent-free) SSRF-safe BEP 48 HTTP/HTTPS BitTorrent tracker scraper (M9 D7)."""

from __future__ import annotations

import asyncio
import http.client
import ipaddress
import re
import socket
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote_from_bytes, urlsplit, urlunsplit

from shardbee import net, safety
from shardbee.constants import (
    DEFAULT_SCRAPE_BATCH_SIZE,
    DEFAULT_SCRAPE_MAX_BYTES,
    DEFAULT_SCRAPE_STALE_AFTER_S,
    INTERNAL_SCRAPE_XFF,
    INTERNAL_TRACKER_SCRAPE_PATH,
    INTERNAL_TRACKER_SCRAPE_PORT,
    NEUTRAL_USER_AGENT,
    PRIMARY_TRACKER_SCRAPE,
)
from shardbee.net import open_http_safe
from shardbee.store import Store
from shardbee.torrent.profile import bdecode

_HTTP_SCHEMES = frozenset({"http", "https"})
MAX_TRACKER_URL_LEN = 256
_MAX_METRIC_INT = (1 << 53) - 1
_INTERNAL_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}\Z")
_INTERNAL_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}\Z")
MAX_INTERNAL_TRACKERS = 4
INTERNAL_SCRAPE_PASS_TIMEOUT_S = 120.0
RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


@dataclass(frozen=True)
class ScrapeCounts:
    seeders: int
    leechers: int
    completed: int


@dataclass
class ScrapeCycleStats:
    swarms_total: int = 0
    swarms_updated: int = 0
    swarms_live: int = 0
    trackers_ok: int = 0
    trackers_failed: int = 0
    checked_at: float = 0.0


def compute_swarm_status(
    *,
    seeders: int | None,
    last_ok_at: float | None,
    trackers_ok: int,
    trackers_total: int,
    now: float,
    stale_after_s: float = DEFAULT_SCRAPE_STALE_AFTER_S,
) -> str:
    """Derive honest swarm health status: live | no_peers | partial | stale | unknown."""
    if last_ok_at is None or seeders is None:
        return "unknown"
    if trackers_ok <= 0 or (now - last_ok_at) > stale_after_s:
        return "stale"
    if seeders > 0:
        return "live"
    if trackers_total > 0 and trackers_ok < trackers_total:
        return "partial"
    return "no_peers"


def _has_ctrl_or_space(s: str) -> bool:
    return any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def announce_to_scrape_url(url: str) -> str | None:
    """Convert a public HTTP/HTTPS announce URL to its BEP 48 scrape URL, or None if unsupported."""
    if not isinstance(url, str):
        return None
    s = url.strip()
    if (
        not (1 <= len(s) <= MAX_TRACKER_URL_LEN)
        or _has_ctrl_or_space(s)
        or "#" in s
        or safety.is_openface_url(s)
        or "openface.co" in s.lower()
    ):
        return None
    try:
        p = urlsplit(s)
        _ = p.port
    except ValueError:
        return None
    if (
        p.scheme.lower() not in _HTTP_SCHEMES
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or p.fragment
    ):
        return None
    path = p.path or ""
    slash = path.rfind("/")
    if slash == -1:
        return None
    tail = path[slash + 1 :]
    if tail.startswith("scrape"):
        new_path = path
    elif tail.startswith("announce"):
        new_path = path[: slash + 1] + "scrape" + tail[len("announce") :]
    else:
        return None
    return urlunsplit((p.scheme.lower(), p.netloc, new_path, p.query, ""))


def _is_primary_tracker_url(tracker_url: str, primary_scrape_url: str) -> bool:
    converted = announce_to_scrape_url(tracker_url)
    if converted is None or not primary_scrape_url:
        return False
    p1 = urlsplit(converted)
    p2 = urlsplit(primary_scrape_url)
    return (
        p1.scheme.lower() == p2.scheme.lower()
        and (p1.hostname or "").lower().rstrip(".") == (p2.hostname or "").lower().rstrip(".")
        and p1.port == p2.port
        and p1.path == p2.path
    )


def build_scrape_request_url(scrape_url: str, info_hashes: list[bytes]) -> str:
    """Append BEP 48 raw-byte percent-encoded info_hash query params to a scrape URL."""
    qs = "&".join(f"info_hash={quote_from_bytes(ih, safe=b'')}" for ih in info_hashes)
    if not qs:
        return scrape_url
    sep = "&" if "?" in scrape_url else "?"
    return f"{scrape_url}{sep}{qs}"


def _nonneg_int(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return 0


def parse_scrape_response(raw: bytes, requested_hashes: list[bytes]) -> dict[bytes, ScrapeCounts]:
    """Decode a BEP 48 bencoded scrape body; omitted hashes in a valid 200 files dict count as 0."""
    doc = bdecode(raw, max_bytes=DEFAULT_SCRAPE_MAX_BYTES)
    if not isinstance(doc, dict):
        raise TypeError("tracker scrape response must be a bencoded dict")
    if b"failure reason" in doc:
        reason = doc[b"failure reason"]
        msg = reason.decode("utf-8", errors="replace") if isinstance(reason, bytes) else str(reason)
        raise ValueError(f"tracker scrape failure: {msg[:128]}")
    files = doc.get(b"files")
    if not isinstance(files, dict):
        raise TypeError("tracker scrape response missing 'files' dict")

    out: dict[bytes, ScrapeCounts] = {}
    for ih in requested_hashes:
        entry = files.get(ih)
        if isinstance(entry, dict):
            out[ih] = ScrapeCounts(
                seeders=_nonneg_int(entry.get(b"complete")),
                leechers=_nonneg_int(entry.get(b"incomplete")),
                completed=_nonneg_int(entry.get(b"downloaded")),
            )
        else:
            # Torrust uses remove_peerless_torrents=true: omission in a valid 200 reply means 0 peers.
            out[ih] = ScrapeCounts(seeders=0, leechers=0, completed=0)
    return out


def strict_downloaded_from_doc(doc: Any, hashes: list[bytes]) -> dict[bytes, int]:
    """Extract explicit non-bool int downloaded >= 0 readings from a decoded BEP 48 scrape doc."""
    if not isinstance(doc, dict):
        raise TypeError("tracker scrape response must be a bencoded dict")
    if b"failure reason" in doc:
        reason = doc[b"failure reason"]
        msg = reason.decode("utf-8", errors="replace") if isinstance(reason, bytes) else str(reason)
        raise ValueError(f"tracker scrape failure: {msg[:128]}")
    files = doc.get(b"files")
    if not isinstance(files, dict):
        raise TypeError("tracker scrape response missing 'files' dict")

    out: dict[bytes, int] = {}
    for ih in hashes:
        entry = files.get(ih)
        if not isinstance(entry, dict):
            continue
        val = entry.get(b"downloaded")
        if isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= _MAX_METRIC_INT:
            out[ih] = val
    return out


def parse_scrape_downloaded_strict(raw: bytes, hashes: list[bytes]) -> dict[bytes, int]:
    """Decode a BEP 48 scrape body strictly; omitted or invalid downloaded counts are absent."""
    doc = bdecode(raw, max_bytes=DEFAULT_SCRAPE_MAX_BYTES)
    return strict_downloaded_from_doc(doc, hashes)


def is_ip_literal(host: str) -> bool:
    """Return True if host is an IPv4/IPv6 literal (including shorthand/octal/int IPv4 forms)."""
    if not isinstance(host, str) or not host:
        return False
    stripped = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(stripped)
    except ValueError:
        pass
    else:
        return True
    try:
        socket.inet_aton(stripped)
    except OSError:
        return False
    return True


def parse_internal_networks(
    raw: Iterable[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse internal tracker CIDRs (default RFC1918); reject broad, loopback or special ranges."""
    out: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw:
        net_obj = ipaddress.ip_network(str(item).strip(), strict=True)
        if net_obj.prefixlen < 8 or any(
            (
                net_obj.is_loopback,
                net_obj.is_link_local,
                net_obj.is_multicast,
                net_obj.is_unspecified,
            )
        ):
            raise ValueError(f"invalid internal tracker network: {item!r}")
        out.append(net_obj)
    return tuple(out) or RFC1918_NETWORKS


def validate_internal_trackers(
    entries: Iterable[tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    """Validate up to 4 (id, host) internal tracker scrape pairs with unique ids and hosts."""
    out: list[tuple[str, str]] = []
    seen_ids: set[str] = set()
    seen_hosts: set[str] = set()
    for tid, host in entries:
        if not isinstance(tid, str) or not _INTERNAL_ID_RE.match(tid):
            raise ValueError(f"invalid internal tracker id: {tid!r}")
        if not isinstance(host, str) or not _INTERNAL_HOST_RE.match(host) or is_ip_literal(host):
            raise ValueError(f"invalid internal tracker host: {host!r}")
        if tid in seen_ids:
            raise ValueError(f"duplicate internal tracker id: {tid!r}")
        if host in seen_hosts:
            raise ValueError(f"duplicate internal tracker host: {host!r}")
        seen_ids.add(tid)
        seen_hosts.add(host)
        out.append((tid, host))
        if len(out) > MAX_INTERNAL_TRACKERS:
            raise ValueError(f"at most {MAX_INTERNAL_TRACKERS} internal trackers are allowed")
    return tuple(out)


def fetch_scrape_batch(
    scrape_url: str,
    info_hashes: list[bytes],
    *,
    timeout: float = 10.0,
    max_bytes: int = DEFAULT_SCRAPE_MAX_BYTES,
    allow_loopback: bool = False,
    resolver: Callable[[str, int], Iterable[str]] | None = None,
) -> dict[bytes, ScrapeCounts]:
    """Perform one SSRF-safe HTTP/HTTPS BEP 48 /scrape batch (max_redirects=0, 256 KiB cap)."""
    if not info_hashes:
        return {}
    if len(info_hashes) > DEFAULT_SCRAPE_BATCH_SIZE:
        raise ValueError(f"scrape batch exceeds {DEFAULT_SCRAPE_BATCH_SIZE} hashes")
    if safety.is_openface_url(scrape_url) or "openface.co" in scrape_url.lower():
        raise safety.SSRFError("openface.co trackers are forbidden")
    req_url = build_scrape_request_url(scrape_url, info_hashes)
    with open_http_safe(
        "GET",
        req_url,
        headers={"User-Agent": NEUTRAL_USER_AGENT},
        timeout=timeout,
        max_redirects=0,
        return_redirects=False,
        allow_loopback=allow_loopback,
        resolver=resolver,
    ) as (status, _hdrs, resp, _final_url):
        if status != 200:
            raise OSError(f"tracker scrape returned HTTP {status}")
        buf = bytearray()
        while chunk := resp.read(16384):
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"tracker scrape response exceeds {max_bytes} byte cap")
    return parse_scrape_response(bytes(buf), info_hashes)


def fetch_internal_scrape_batch(
    host: str,
    hashes: list[bytes],
    *,
    allowed_hosts: Iterable[str],
    timeout: float = 10.0,
    port: int = INTERNAL_TRACKER_SCRAPE_PORT,
    resolver: Callable[[str, int], Iterable[str]] | None = None,
    allowed_networks: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network] = RFC1918_NETWORKS,
) -> dict[bytes, int]:
    """Fetch strict BEP 48 downloaded counts from an allow-listed RFC1918 internal tracker host."""
    if not isinstance(host, str) or not _INTERNAL_HOST_RE.match(host) or is_ip_literal(host):
        raise safety.SSRFError(f"invalid internal tracker host: {host!r}")
    allowed = frozenset(allowed_hosts)
    if host not in allowed:
        raise safety.SSRFError(f"internal tracker host not allow-listed: {host!r}")
    port_int = int(port)
    if not (1 <= port_int <= 65535):
        raise ValueError(f"invalid internal tracker port: {port!r}")
    if not hashes:
        return {}
    if len(hashes) > DEFAULT_SCRAPE_BATCH_SIZE:
        raise ValueError(f"scrape batch exceeds {DEFAULT_SCRAPE_BATCH_SIZE} hashes")

    try:
        raw_ips = (
            list(resolver(host, port_int))
            if resolver is not None
            else [
                info[4][0] for info in socket.getaddrinfo(host, port_int, type=socket.SOCK_STREAM)
            ]
        )
    except OSError as exc:
        raise safety.DNSResolutionError(f"DNS resolution failed for {host}: {exc}") from exc
    ips = list(dict.fromkeys(str(ip) for ip in raw_ips))
    if not ips:
        raise safety.DNSResolutionError(f"DNS returned no addresses for {host}")

    nets = tuple(allowed_networks)
    for addr in ips:
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError as exc:
            raise safety.SSRFError(f"invalid resolved IP for {host}: {addr!r}") from exc
        if not any(ip_obj.version == net_obj.version and ip_obj in net_obj for net_obj in nets):
            raise safety.SSRFError(f"internal tracker IP outside allowed networks: {ip_obj}")

    req_target = build_scrape_request_url(INTERNAL_TRACKER_SCRAPE_PATH, hashes)
    headers = {
        "Host": f"{host}:{port_int}",
        "User-Agent": NEUTRAL_USER_AGENT,
        "X-Forwarded-For": INTERNAL_SCRAPE_XFF,
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    conn = net._PinnedHTTPConnection(host, port_int, ips, timeout=float(timeout))
    try:
        conn.request("GET", req_target, headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            raise OSError(f"internal tracker scrape returned HTTP {resp.status}")
        buf = bytearray()
        while chunk := resp.read(16384):
            buf.extend(chunk)
            if len(buf) > DEFAULT_SCRAPE_MAX_BYTES:
                raise ValueError(
                    f"tracker scrape response exceeds {DEFAULT_SCRAPE_MAX_BYTES} byte cap"
                )
    finally:
        conn.close()
    return parse_scrape_downloaded_strict(bytes(buf), hashes)


class TrackerScraper:
    """Periodic primary-IP-safe HTTP/HTTPS tracker scraper persisting results in SQLite swarm_stats."""

    def __init__(
        self,
        store: Store,
        *,
        primary_scrape_url: str = PRIMARY_TRACKER_SCRAPE,
        scrape_external_trackers: bool = False,
        batch_size: int = DEFAULT_SCRAPE_BATCH_SIZE,
        timeout_s: float = 10.0,
        stale_after_s: float = float(DEFAULT_SCRAPE_STALE_AFTER_S),
        backoff_base_s: float = 30.0,
        allow_loopback: bool = False,
        resolver: Callable[[str, int], Iterable[str]] | None = None,
        clock: Callable[[], float] = time.time,
        internal_trackers: Iterable[tuple[str, str]] = (),
        metrics: Any = None,
        run_metrics_io: Callable[..., Any] | None = None,
        internal_scrape_port: int = INTERNAL_TRACKER_SCRAPE_PORT,
        internal_allowed_networks: Iterable[
            ipaddress.IPv4Network | ipaddress.IPv6Network
        ] = RFC1918_NETWORKS,
    ) -> None:
        self.store = store
        self.primary_scrape_url = primary_scrape_url.strip()
        self.scrape_external_trackers = bool(scrape_external_trackers)
        self.batch_size = max(1, min(int(batch_size), DEFAULT_SCRAPE_BATCH_SIZE))
        self.timeout_s = float(timeout_s)
        self.stale_after_s = float(stale_after_s)
        self.backoff_base_s = float(backoff_base_s)
        self.allow_loopback = bool(allow_loopback)
        self.resolver = resolver
        self._clock = clock
        self.internal_trackers = validate_internal_trackers(internal_trackers)
        self._internal_allowed_hosts = frozenset(h for _tid, h in self.internal_trackers)
        self.metrics = metrics
        self._run_metrics_io = run_metrics_io
        self._internal_scrape_port = int(internal_scrape_port)
        self._internal_allowed_networks = tuple(internal_allowed_networks)
        self._tracker_backoff: dict[str, tuple[int, float]] = {}
        self.last_stats = ScrapeCycleStats()
        self.last_scrape_at: float | None = None

    async def _call_metrics_io(self, fn: Callable[..., Any], *args: Any) -> Any:
        if self._run_metrics_io is not None:
            return await self._run_metrics_io(fn, *args)
        return await asyncio.to_thread(fn, *args)

    async def _scrape_internal_trackers(
        self,
        swarm_plan: list[tuple[str, str, list[bytes], list[str], int]],
        now: float,
    ) -> None:
        metrics = self.metrics
        assert metrics is not None
        await self._call_metrics_io(metrics.reconcile)

        hash_targets: dict[bytes, list[tuple[str, str]]] = {}
        all_hashes: list[bytes] = []
        for btih, btmh, _ihs, _active_urls, _total_trackers in swarm_plan:
            v1_bytes = bytes.fromhex(btih)
            if v1_bytes not in hash_targets:
                all_hashes.append(v1_bytes)
            hash_targets.setdefault(v1_bytes, []).append((btih, "v1"))
            if len(btmh) == 64:
                v2_bytes = bytes.fromhex(btmh[:40])
                if v2_bytes != v1_bytes:
                    if v2_bytes not in hash_targets:
                        all_hashes.append(v2_bytes)
                    hash_targets.setdefault(v2_bytes, []).append((btih, "v2"))

        ok_count = 0
        for tid, host in self.internal_trackers:
            backoff_key = f"internal:{tid}"
            if self._is_backed_off(backoff_key, now):
                continue
            pre = await self._call_metrics_io(metrics.snapshot_tracker_pairs, tid)
            merged_raw: dict[bytes, int] = {}
            failed = False
            for i in range(0, len(all_hashes), self.batch_size):
                chunk = all_hashes[i : i + self.batch_size]
                try:
                    batch_res = await asyncio.to_thread(
                        fetch_internal_scrape_batch,
                        host,
                        chunk,
                        allowed_hosts=self._internal_allowed_hosts,
                        timeout=self.timeout_s,
                        port=self._internal_scrape_port,
                        resolver=self.resolver,
                        allowed_networks=self._internal_allowed_networks,
                    )
                    merged_raw.update(batch_res)
                except (
                    OSError,
                    http.client.HTTPException,
                    TypeError,
                    ValueError,
                    safety.SafetyError,
                ):
                    failed = True
                    break
            if failed:
                self._record_tracker_failure(backoff_key, now)
            else:
                self._record_tracker_success(backoff_key)
                ok_count += 1
            if merged_raw:
                readings: dict[tuple[str, str], int] = {}
                for raw_ih, dl_count in merged_raw.items():
                    for target_btih, target_kind in hash_targets.get(raw_ih, ()):
                        readings[(target_btih, target_kind)] = dl_count
                await self._call_metrics_io(metrics.apply_tracker_readings, tid, pre, readings)

        metrics.record_internal_status(ok_count, len(self.internal_trackers))

    def _is_backed_off(self, url: str, now: float) -> bool:
        entry = self._tracker_backoff.get(url)
        return entry is not None and now < entry[1]

    def _record_tracker_failure(self, url: str, now: float) -> None:
        fails = (self._tracker_backoff.get(url) or (0, 0.0))[0] + 1
        delay = min(3600.0, self.backoff_base_s * (2 ** min(fails - 1, 7)))
        self._tracker_backoff[url] = (fails, now + delay)

    def _record_tracker_success(self, url: str) -> None:
        self._tracker_backoff.pop(url, None)

    async def scrape_once(self) -> ScrapeCycleStats:
        """Scrape all indexed swarms in bounded batches and persist aggregated counts."""
        now = float(self._clock())
        swarms = await asyncio.to_thread(self.store.list_swarms_for_scrape)
        stats = ScrapeCycleStats(swarms_total=len(swarms), checked_at=now)
        if not swarms:
            self.last_stats = stats
            self.last_scrape_at = now
            return stats

        # Map each swarm to its 20-byte hashes (v1 + optional truncated v2) and tracker set.
        tracker_to_hashes: dict[str, list[bytes]] = {}
        tracker_hash_seen: dict[str, set[bytes]] = {}
        swarm_plan: list[tuple[str, str, list[bytes], list[str], int]] = []
        model_swarm_plan: list[tuple[str, str, list[bytes], list[str], int]] = []

        for sw in swarms:
            btih = sw["btih"]
            btmh = sw["btmh"]
            ihs = [bytes.fromhex(btih)]
            if len(btmh) == 64:
                v2_trunc = bytes.fromhex(btmh[:40])
                if v2_trunc != ihs[0]:
                    ihs.append(v2_trunc)

            active_urls: list[str] = []
            if self.primary_scrape_url:
                active_urls.append(self.primary_scrape_url)
            unscraped_external = 0
            seen_ext: set[str] = set()

            for raw_tr in sw["trackers"]:
                if safety.is_openface_url(raw_tr) or "openface.co" in raw_tr.lower():
                    continue
                if _is_primary_tracker_url(raw_tr, self.primary_scrape_url):
                    continue
                scrape_u = announce_to_scrape_url(raw_tr)
                if scrape_u is not None:
                    if scrape_u in seen_ext or scrape_u == self.primary_scrape_url:
                        continue
                    seen_ext.add(scrape_u)
                    if self.scrape_external_trackers:
                        active_urls.append(scrape_u)
                    else:
                        unscraped_external += 1
                else:
                    # Non-HTTP tracker (e.g. udp:// or wss://) is intentionally not scraped.
                    if raw_tr not in seen_ext:
                        seen_ext.add(raw_tr)
                        unscraped_external += 1

            total_trackers = len(active_urls) + unscraped_external
            plan_entry = (btih, btmh, ihs, active_urls, total_trackers)
            swarm_plan.append(plan_entry)
            if sw.get("has_model", True):
                model_swarm_plan.append(plan_entry)
            for u in active_urls:
                h_seen = tracker_hash_seen.setdefault(u, set())
                h_list = tracker_to_hashes.setdefault(u, [])
                for ih in ihs:
                    if ih not in h_seen:
                        h_seen.add(ih)
                        h_list.append(ih)

        # Fetch batches per tracker URL, respecting exponential backoff.
        tracker_results: dict[str, dict[bytes, ScrapeCounts]] = {}
        tracker_errors: dict[str, str] = {}

        for url, hashes in tracker_to_hashes.items():
            if self._is_backed_off(url, now):
                tracker_errors[url] = "backoff"
                stats.trackers_failed += 1
                continue
            merged: dict[bytes, ScrapeCounts] = {}
            failed_err = ""
            for i in range(0, len(hashes), self.batch_size):
                chunk = hashes[i : i + self.batch_size]
                try:
                    batch_res = await asyncio.to_thread(
                        fetch_scrape_batch,
                        url,
                        chunk,
                        timeout=self.timeout_s,
                        allow_loopback=self.allow_loopback,
                        resolver=self.resolver,
                    )
                    merged.update(batch_res)
                except (
                    OSError,
                    http.client.HTTPException,
                    TypeError,
                    ValueError,
                    safety.SafetyError,
                ) as exc:
                    failed_err = str(exc)
                    break
            if failed_err:
                self._record_tracker_failure(url, now)
                tracker_errors[url] = failed_err
                stats.trackers_failed += 1
            else:
                self._record_tracker_success(url)
                tracker_results[url] = merged
                stats.trackers_ok += 1

        # Aggregate via max() across v1/v2 keys & responsive trackers, then persist.
        for btih, btmh, ihs, active_urls, total_trackers in swarm_plan:
            ok_trackers = 0
            max_seeders = 0
            max_leechers = 0
            max_completed = 0
            last_err = ""

            for u in active_urls:
                t_map = tracker_results.get(u)
                if t_map is None:
                    if not last_err:
                        last_err = tracker_errors.get(u, "scrape failed")
                    continue
                ok_trackers += 1
                for ih in ihs:
                    cnt = t_map.get(ih)
                    if cnt is not None:
                        max_seeders = max(max_seeders, cnt.seeders)
                        max_leechers = max(max_leechers, cnt.leechers)
                        max_completed = max(max_completed, cnt.completed)

            existing = self.store.get_swarm_stats(btih)
            if ok_trackers > 0:
                status = compute_swarm_status(
                    seeders=max_seeders,
                    last_ok_at=now,
                    trackers_ok=ok_trackers,
                    trackers_total=total_trackers,
                    now=now,
                    stale_after_s=self.stale_after_s,
                )
                self.store.upsert_swarm_stats(
                    btih=btih,
                    btmh=btmh,
                    seeders=max_seeders,
                    leechers=max_leechers,
                    completed=max_completed,
                    checked_at=now,
                    trackers_ok=ok_trackers,
                    trackers_total=total_trackers,
                    scrape_status=status,
                    last_error="",
                )
                if status == "live":
                    stats.swarms_live += 1
            else:
                has_prev = existing is not None and existing.get("last_ok_at") is not None
                status = "stale" if has_prev else "unknown"
                self.store.upsert_swarm_stats(
                    btih=btih,
                    btmh=btmh,
                    seeders=None,
                    leechers=None,
                    completed=None,
                    checked_at=now,
                    trackers_ok=0,
                    trackers_total=total_trackers,
                    scrape_status=status,
                    last_error=last_err,
                )
            stats.swarms_updated += 1

        if self.metrics is not None and self.internal_trackers and self.metrics.ready():
            try:
                await asyncio.wait_for(
                    self._scrape_internal_trackers(model_swarm_plan, now),
                    timeout=INTERNAL_SCRAPE_PASS_TIMEOUT_S,
                )
            except TimeoutError:
                self.metrics.record_internal_status(0, len(self.internal_trackers))

        self.last_stats = stats
        self.last_scrape_at = now
        return stats

    def health_summary(self) -> dict[str, Any]:
        """Return safe /healthz summary with zero tracker URLs."""
        return {
            "enabled": True,
            "external_trackers": self.scrape_external_trackers,
            "last_scrape_at": self.last_scrape_at,
            "swarms_total": self.last_stats.swarms_total,
            "swarms_live": self.last_stats.swarms_live,
            "trackers_ok": self.last_stats.trackers_ok,
            "trackers_failed": self.last_stats.trackers_failed,
        }
