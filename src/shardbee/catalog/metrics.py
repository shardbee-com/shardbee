"""Durable aggregate-only download metrics state, reconciliation, and snapshots (MR-2).

Stdlib-only module: never stores IPs, user agents, cookies, or per-request records.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from shardbee.store import Store

SNAPSHOT_SCHEMA = "shardbee.download-metrics"
SNAPSHOT_VERSION = 1
MAX_METRIC_INT = (1 << 53) - 1
MAX_BTIHS_PER_TRACKER = 50_000
MAX_SHAS = 50_000
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024

_TRACKER_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}\Z")
_REPLICA_ID_RE = re.compile(r"^[0-9a-f]{16}\Z")
_SNAPSHOT_FILE_RE = re.compile(r"^replica-([0-9a-f]{16})\.json\Z")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_VALID_KINDS = frozenset({"v1", "v2"})

Pair = tuple[int, int]
AKey = tuple[str, str, str]


def _is_valid_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= MAX_METRIC_INT


def pair_key(pair: Pair) -> tuple[int, int]:
    """Total-order key for (banked, last_seen): lexicographic (banked + last_seen, banked)."""
    return (pair[0] + pair[1], pair[0])


def maxpair(a: Pair | None, b: Pair | None) -> Pair:
    """Return the larger (banked, last_seen) pair under pair_key (associative, commutative, idempotent)."""
    if a is None:
        assert b is not None
        return b
    if b is None:
        return a
    return a if pair_key(a) >= pair_key(b) else b


def step_pair(pair: Pair | None, obs: int) -> Pair:
    """Apply an explicit valid reading obs >= 0 to an existing (banked, last_seen) pair."""
    if pair is None:
        return (0, obs)
    banked, last_seen = pair
    if obs < last_seen:
        return (min(banked + last_seen, MAX_METRIC_INT), obs)
    return (banked, obs)


@dataclass(frozen=True)
class _ParsedSnapshot:
    replica_id: str
    since: int
    written_at: int
    a: dict[AKey, Pair]
    b: dict[str, int]


def parse_snapshot_bytes(
    raw: bytes,
    expected_id: str,
    *,
    max_bytes: int = MAX_SNAPSHOT_BYTES,
    max_btihs_per_tracker: int = MAX_BTIHS_PER_TRACKER,
    max_shas: int = MAX_SHAS,
) -> _ParsedSnapshot | None:
    """Validate and decode a v1 snapshot payload; returns None on any schema or bound violation."""
    if len(raw) > max_bytes:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    if doc.get("schema") != SNAPSHOT_SCHEMA:
        return None
    ver = doc.get("version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver != SNAPSHOT_VERSION:
        return None
    rid = doc.get("replica_id")
    if not isinstance(rid, str) or not _REPLICA_ID_RE.match(rid) or rid != expected_id:
        return None
    since = doc.get("since")
    written_at = doc.get("written_at")
    if not _is_valid_int(since) or not _is_valid_int(written_at):
        return None

    a_raw = doc.get("a")
    b_raw = doc.get("b")
    if not isinstance(a_raw, dict) or not isinstance(b_raw, dict):
        return None
    if len(b_raw) > max_shas:
        return None

    a_out: dict[AKey, Pair] = {}
    for tid, btih_map in a_raw.items():
        if not isinstance(tid, str) or not _TRACKER_ID_RE.match(tid):
            return None
        if not isinstance(btih_map, dict) or len(btih_map) > max_btihs_per_tracker:
            return None
        for btih, kind_map in btih_map.items():
            if not isinstance(btih, str) or not _HEX40_RE.match(btih):
                return None
            if not isinstance(kind_map, dict):
                return None
            for kind, pair in kind_map.items():
                if kind not in _VALID_KINDS:
                    return None
                if (
                    not isinstance(pair, list)
                    or len(pair) != 2
                    or not _is_valid_int(pair[0])
                    or not _is_valid_int(pair[1])
                ):
                    return None
                a_out[(tid, btih, kind)] = (pair[0], pair[1])

    b_out: dict[str, int] = {}
    for sha, n in b_raw.items():
        if not isinstance(sha, str) or not _HEX64_RE.match(sha) or not _is_valid_int(n):
            return None
        b_out[sha] = n

    return _ParsedSnapshot(
        replica_id=rid,
        since=since,
        written_at=written_at,
        a=a_out,
        b=b_out,
    )


def _read_snapshot_file(
    path: Path,
    expected_id: str,
    *,
    max_bytes: int,
    max_btihs_per_tracker: int,
    max_shas: int,
) -> tuple[_ParsedSnapshot | None, bool]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None, True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None, False
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None, True
    finally:
        if fd >= 0:
            os.close(fd)
    return (
        parse_snapshot_bytes(
            raw,
            expected_id,
            max_bytes=max_bytes,
            max_btihs_per_tracker=max_btihs_per_tracker,
            max_shas=max_shas,
        ),
        False,
    )


class DownloadMetrics:
    """In-memory, SQLite-backed, and shared-dir replicated download metrics (A & B)."""

    def __init__(
        self,
        store: Store,
        *,
        metrics_dir: str | Path | None = None,
        tracker_ids: Iterable[str] = (),
        clock: Callable[[], float] = time.time,
        max_btihs_per_tracker: int = MAX_BTIHS_PER_TRACKER,
        max_shas: int = MAX_SHAS,
        max_snapshot_bytes: int = MAX_SNAPSHOT_BYTES,
    ) -> None:
        self._store = store
        self._metrics_dir: Path | None = Path(metrics_dir) if metrics_dir is not None else None
        tids: list[str] = []
        for tid in tracker_ids:
            if not isinstance(tid, str) or not _TRACKER_ID_RE.match(tid):
                raise ValueError(f"invalid internal tracker id: {tid!r}")
            if tid not in tids:
                tids.append(tid)
        self._tracker_ids: tuple[str, ...] = tuple(tids)
        self._tracker_id_set: frozenset[str] = frozenset(self._tracker_ids)
        self._clock = clock
        self._max_btihs = max(1, int(max_btihs_per_tracker))
        self._max_shas = max(1, int(max_shas))
        self._max_bytes = max(256, int(max_snapshot_bytes))

        self._b_lock = threading.Lock()
        self._sync_lock = threading.Lock()

        raw_id = store.get_catalog_meta("dl_metrics_replica_id")
        if isinstance(raw_id, str) and _REPLICA_ID_RE.match(raw_id):
            self.replica_id = raw_id
        else:
            self.replica_id = secrets.token_hex(8)
            store.set_catalog_meta("dl_metrics_replica_id", self.replica_id)

        raw_since = store.get_catalog_meta("dl_metrics_since")
        parsed_since: int | None = None
        if isinstance(raw_since, str) and raw_since.isdigit():
            val = int(raw_since)
            if 0 <= val <= MAX_METRIC_INT:
                parsed_since = val
        if parsed_since is None:
            parsed_since = max(0, min(int(self._clock()), MAX_METRIC_INT))
            store.set_catalog_meta("dl_metrics_since", str(parsed_since))
        self._since: int = parsed_since

        self._a: dict[AKey, Pair] = {}
        self._a_btihs_by_tracker: dict[str, set[str]] = {t: set() for t in self._tracker_ids}
        self._a_capacity_hit: bool = False
        for (tid, btih, kind), pair in store.dl_load_tracker_state().items():
            if tid not in self._tracker_id_set or kind not in _VALID_KINDS:
                continue
            if not _HEX40_RE.match(btih):
                continue
            b_val, l_val = pair
            if not (_is_valid_int(b_val) and _is_valid_int(l_val)):
                continue
            btih_set = self._a_btihs_by_tracker.setdefault(tid, set())
            if btih not in btih_set and len(btih_set) >= self._max_btihs:
                self._a_capacity_hit = True
                continue
            self._a[(tid, btih, kind)] = (b_val, l_val)
            btih_set.add(btih)

        self._own_b: dict[str, int] = {}
        self._b_capacity_hit: bool = False
        for sha, n in store.dl_load_torrent_gets().items():
            if not _HEX64_RE.match(sha) or not _is_valid_int(n):
                continue
            if len(self._own_b) >= self._max_shas:
                self._b_capacity_hit = True
                continue
            self._own_b[sha] = n
        self._own_b_total: int = sum(self._own_b.values())

        self._a_view: dict[str, int] = {}
        self._a_global_total: int | None = None
        self._rebuild_a_view()

        self._peer_snapshots: dict[str, _ParsedSnapshot] = {}
        self._peer_b: dict[str, int] = {}
        self._peer_b_total: int = 0

        self._ready: bool = self._metrics_dir is None
        self._dir_ok: bool = self._metrics_dir is None
        self._own_file_merged: bool = False
        self._a_dirty: bool = False
        self._b_gen: int = 0
        self._flushed_b_gen: int = 0
        self._written_b_gen: int = 0

        self._internal_trackers_ok: int = 0
        self._internal_trackers_total: int = len(self._tracker_ids)
        self._last_flush_at: float | None = None

    def ready(self) -> bool:
        return self._ready

    def btih_totals(self) -> Mapping[str, int] | None:
        """Return read-only btih -> completed downloads mapping, or None when unavailable."""
        if not self._ready or not self._tracker_ids:
            return None
        return self._a_view

    def _rebuild_a_view(self) -> None:
        by_btih_tracker: dict[str, dict[str, int]] = {}
        for (tid, btih, _kind), (banked, last_seen) in self._a.items():
            if tid not in self._tracker_id_set:
                continue
            tot = banked + last_seen
            per_t = by_btih_tracker.setdefault(btih, {})
            prev = per_t.get(tid)
            if prev is None or tot > prev:
                per_t[tid] = tot
        view = {btih: sum(per_t.values()) for btih, per_t in by_btih_tracker.items()}
        self._a_view = view
        self._a_global_total = sum(view.values()) if (self._tracker_ids and view) else None

    def record_torrent_get(self, sha: str) -> None:
        """O(1) memory-only increment for an uncached, non-Range GET 200 .torrent response."""
        if not isinstance(sha, str):
            return
        norm = sha.strip().lower()
        if not _HEX64_RE.match(norm):
            return
        with self._b_lock:
            cur = self._own_b.get(norm)
            if cur is None:
                if len(self._own_b) >= self._max_shas:
                    self._b_capacity_hit = True
                    return
                self._own_b[norm] = 1
                self._own_b_total += 1
                self._b_gen += 1
            elif cur < MAX_METRIC_INT:
                self._own_b[norm] = cur + 1
                self._own_b_total += 1
                self._b_gen += 1

    def snapshot_tracker_pairs(self, tracker_id: str) -> dict[tuple[str, str], Pair]:
        """Capture current (btih, kind) -> (banked, last_seen) pairs before fetching tracker_id."""
        with self._sync_lock:
            return {
                (btih, kind): pair
                for (tid, btih, kind), pair in self._a.items()
                if tid == tracker_id
            }

    def apply_tracker_readings(
        self,
        tracker_id: str,
        pre: Mapping[tuple[str, str], Pair],
        readings: Mapping[tuple[str, str], int],
    ) -> int:
        """Apply explicit tracker downloaded readings with the D3 rule-1 ordering guard."""
        if tracker_id not in self._tracker_id_set or not readings:
            return 0
        now = float(self._clock())
        changed: list[tuple[str, str, str, int, int, float]] = []
        with self._sync_lock:
            btih_set = self._a_btihs_by_tracker.setdefault(tracker_id, set())
            for (raw_btih, kind), obs in readings.items():
                if kind not in _VALID_KINDS or not _is_valid_int(obs):
                    continue
                btih = raw_btih.strip().lower() if isinstance(raw_btih, str) else ""
                if not _HEX40_RE.match(btih):
                    continue
                if btih not in btih_set and len(btih_set) >= self._max_btihs:
                    self._a_capacity_hit = True
                    continue
                key = (tracker_id, btih, kind)
                pre_pair = pre.get((btih, kind))
                cur_pair = self._a.get(key)
                stepped = step_pair(pre_pair, obs)
                new_pair = stepped if cur_pair == pre_pair else maxpair(cur_pair, stepped)
                if new_pair != cur_pair:
                    self._a[key] = new_pair
                    btih_set.add(btih)
                    changed.append((tracker_id, btih, kind, new_pair[0], new_pair[1], now))
            if changed:
                self._store.dl_upsert_tracker_state(changed)
                self._a_dirty = True
                self._rebuild_a_view()
        return len(changed)

    def _merge_a_snapshot_locked(
        self,
        snap_a: Mapping[AKey, Pair],
        now: float,
        changed: list[tuple[str, str, str, int, int, float]],
    ) -> None:
        for (tid, btih, kind), p_pair in snap_a.items():
            if tid not in self._tracker_id_set:
                continue
            btih_set = self._a_btihs_by_tracker.setdefault(tid, set())
            if btih not in btih_set and len(btih_set) >= self._max_btihs:
                self._a_capacity_hit = True
                continue
            key = (tid, btih, kind)
            cur_pair = self._a.get(key)
            merged = maxpair(cur_pair, p_pair)
            if merged != cur_pair:
                self._a[key] = merged
                btih_set.add(btih)
                changed.append((tid, btih, kind, merged[0], merged[1], now))

    def _reconcile_locked(self) -> bool:
        if self._metrics_dir is None:
            return True
        try:
            entries = sorted(os.listdir(self._metrics_dir))
        except OSError:
            self._dir_ok = False
            return False

        now = float(self._clock())
        own_parsed: _ParsedSnapshot | None = None
        own_read_err = False
        seen_peers: set[str] = set()
        for name in entries:
            if name.startswith("."):
                continue
            m = _SNAPSHOT_FILE_RE.match(name)
            if m is None:
                continue
            file_id = m.group(1)
            parsed, read_err = _read_snapshot_file(
                self._metrics_dir / name,
                file_id,
                max_bytes=self._max_bytes,
                max_btihs_per_tracker=self._max_btihs,
                max_shas=self._max_shas,
            )
            if file_id == self.replica_id:
                own_parsed = parsed
                own_read_err = read_err
                continue
            seen_peers.add(name)
            if parsed is not None:
                self._peer_snapshots[name] = parsed

        for stale_name in [k for k in self._peer_snapshots if k not in seen_peers]:
            self._peer_snapshots.pop(stale_name, None)

        changed_a: list[tuple[str, str, str, int, int, float]] = []
        if not self._own_file_merged:
            if own_read_err:
                self._dir_ok = False
                return False
            self._own_file_merged = True
            if own_parsed is not None:
                self._merge_a_snapshot_locked(own_parsed.a, now, changed_a)
                with self._b_lock:
                    for sha, file_n in own_parsed.b.items():
                        cur_n = self._own_b.get(sha)
                        if cur_n is None:
                            if len(self._own_b) >= self._max_shas:
                                self._b_capacity_hit = True
                                continue
                            self._own_b[sha] = file_n
                            self._own_b_total += file_n
                            self._b_gen += 1
                        elif file_n > cur_n:
                            self._own_b[sha] = file_n
                            self._own_b_total += file_n - cur_n
                            self._b_gen += 1
                    own_b_diff = self._own_b != own_parsed.b
                own_a_configured = {
                    k: v for k, v in own_parsed.a.items() if k[0] in self._tracker_id_set
                }
                if own_b_diff or self._a != own_a_configured:
                    self._a_dirty = True
            elif self._a or self._own_b_total > 0:
                self._a_dirty = True

        for snap in self._peer_snapshots.values():
            self._merge_a_snapshot_locked(snap.a, now, changed_a)

        if changed_a:
            self._store.dl_upsert_tracker_state(changed_a)
            self._a_dirty = True
            self._rebuild_a_view()

        peer_b: dict[str, int] = {}
        for snap in self._peer_snapshots.values():
            for sha, n in snap.b.items():
                peer_b[sha] = peer_b.get(sha, 0) + n
        self._peer_b = peer_b
        self._peer_b_total = sum(peer_b.values())

        sinces = [self._since]
        if own_parsed is not None:
            sinces.append(own_parsed.since)
        sinces.extend(snap.since for snap in self._peer_snapshots.values())
        min_since = min(sinces)
        if min_since < self._since:
            self._since = min_since
            self._store.set_catalog_meta("dl_metrics_since", str(min_since))

        self._ready = True
        self._dir_ok = True
        return True

    def reconcile(self) -> bool:
        """Read peer snapshot files, adopt dominant A pairs, and refresh peer B / since."""
        with self._sync_lock:
            return self._reconcile_locked()

    def _encode_snapshot_bounded(self, own_b: dict[str, int]) -> bytes:
        a_nested: dict[str, dict[str, dict[str, list[int]]]] = {}
        for (tid, btih, kind), (banked, last_seen) in sorted(self._a.items()):
            if tid not in self._tracker_id_set:
                continue
            a_nested.setdefault(tid, {}).setdefault(btih, {})[kind] = [banked, last_seen]
        b_copy = dict(sorted(own_b.items()))
        written_at = max(0, min(int(self._clock()), MAX_METRIC_INT))

        def _dump(a_obj: dict[str, Any], b_obj: dict[str, int]) -> bytes:
            return json.dumps(
                {
                    "schema": SNAPSHOT_SCHEMA,
                    "version": SNAPSHOT_VERSION,
                    "replica_id": self.replica_id,
                    "since": self._since,
                    "written_at": written_at,
                    "a": a_obj,
                    "b": b_obj,
                },
                separators=(",", ":"),
            ).encode("utf-8")

        raw = _dump(a_nested, b_copy)
        if len(raw) <= self._max_bytes:
            return raw

        self._a_capacity_hit = True
        # Trim b keys, then a btih keys until encoded bytes fit <= self._max_bytes.
        b_keys = list(b_copy.keys())
        while len(raw) > self._max_bytes and b_keys:
            drop = max(1, len(b_keys) // 2)
            for k in b_keys[-drop:]:
                b_copy.pop(k, None)
            del b_keys[-drop:]
            raw = _dump(a_nested, b_copy)

        if len(raw) > self._max_bytes:
            a_items = [(tid, btih) for tid, m in a_nested.items() for btih in m]
            while len(raw) > self._max_bytes and a_items:
                drop = max(1, len(a_items) // 2)
                for tid, btih in a_items[-drop:]:
                    a_nested[tid].pop(btih, None)
                    if not a_nested[tid]:
                        a_nested.pop(tid, None)
                del a_items[-drop:]
                raw = _dump(a_nested, b_copy)
        return raw

    def _write_snapshot_locked(self, own_b: dict[str, int], snap_b_gen: int) -> bool:
        assert self._metrics_dir is not None
        own_path = self._metrics_dir / f"replica-{self.replica_id}.json"
        own_exists = os.path.lexists(own_path)
        has_state = bool(self._a) or bool(own_b)
        needs_write = self._a_dirty or (snap_b_gen != self._written_b_gen) or (not own_exists)
        if not needs_write:
            return True
        if not has_state and own_exists:
            return True

        raw = self._encode_snapshot_bounded(own_b)
        if (
            parse_snapshot_bytes(
                raw,
                self.replica_id,
                max_bytes=self._max_bytes,
                max_btihs_per_tracker=self._max_btihs,
                max_shas=self._max_shas,
            )
            is None
        ):
            self._a_capacity_hit = True
            return False

        tmp_path = self._metrics_dir / f".replica-{self.replica_id}.json.tmp-{os.getpid()}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(tmp_path, flags, 0o640)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    fh.write(raw)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
            os.replace(tmp_path, own_path)
            dir_fd = os.open(self._metrics_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            self._dir_ok = False
            return False

        self._a_dirty = False
        self._written_b_gen = snap_b_gen
        return True

    def tick(self) -> None:
        """Flush B to SQLite, reconcile peer snapshots, publish own snapshot, update since."""
        with self._sync_lock:
            now = float(self._clock())
            with self._b_lock:
                b_gen = self._b_gen
                b_copy = dict(self._own_b)
            if b_gen != self._flushed_b_gen and b_copy:
                self._store.dl_flush_torrent_gets(((sha, n, now) for sha, n in b_copy.items()))
                self._flushed_b_gen = b_gen

            if self._metrics_dir is None:
                self._last_flush_at = float(self._clock())
                return

            if not self._reconcile_locked():
                return

            with self._b_lock:
                snap_b_gen = self._b_gen
                b_snap = dict(self._own_b)
            if snap_b_gen != self._flushed_b_gen and b_snap:
                self._store.dl_flush_torrent_gets(((sha, n, now) for sha, n in b_snap.items()))
                self._flushed_b_gen = snap_b_gen

            if self._own_file_merged and self._write_snapshot_locked(b_snap, snap_b_gen):
                self._last_flush_at = float(self._clock())

    def record_internal_status(self, ok_count: int, total_count: int) -> None:
        self._internal_trackers_ok = max(0, int(ok_count))
        self._internal_trackers_total = max(0, int(total_count))

    def view(self) -> dict[str, int | None]:
        """Return immutable global download metrics view without touching SQLite or disk."""
        if not self._ready:
            return {"tracker_completed": None, "torrent_files": None, "since": None}
        with self._b_lock:
            own_b_total = self._own_b_total
        return {
            "tracker_completed": self._a_global_total,
            "torrent_files": self._peer_b_total + own_b_total,
            "since": self._since,
        }

    def model_totals(self, btihs: Iterable[str], shas: Iterable[str]) -> dict[str, int | None]:
        """Return per-model download metrics summed over distinct btih and distinct sha sets."""
        if not self._ready:
            return {"tracker_completed": None, "torrent_files": None, "since": None}
        btih_set = {
            b.strip().lower()
            for b in btihs
            if isinstance(b, str) and _HEX40_RE.match(b.strip().lower())
        }
        sha_set = {
            s.strip().lower()
            for s in shas
            if isinstance(s, str) and _HEX64_RE.match(s.strip().lower())
        }
        if not self._tracker_ids:
            a_total: int | None = None
        else:
            a_view = self._a_view
            matched = [a_view[b] for b in btih_set if b in a_view]
            a_total = sum(matched) if matched else None
        peer_b = self._peer_b
        peer_sum = sum(peer_b.get(s, 0) for s in sha_set)
        with self._b_lock:
            own_sum = sum(self._own_b.get(s, 0) for s in sha_set)
        return {
            "tracker_completed": a_total,
            "torrent_files": peer_sum + own_sum,
            "since": self._since,
        }

    def health(self) -> dict[str, Any]:
        """Return privacy-safe /healthz summary with zero totals, hostnames, or identifiers."""
        if self._metrics_dir is None:
            snap_status = "disabled"
        elif not self._dir_ok or not self._ready:
            snap_status = "unavailable"
        elif self._a_capacity_hit or self._b_capacity_hit:
            snap_status = "capacity"
        else:
            snap_status = "ok"
        return {
            "enabled": True,
            "internal_trackers_ok": self._internal_trackers_ok,
            "internal_trackers_total": self._internal_trackers_total,
            "snapshot_dir": snap_status,
            "peer_snapshots": len(self._peer_snapshots),
            "last_flush_at": self._last_flush_at,
        }
