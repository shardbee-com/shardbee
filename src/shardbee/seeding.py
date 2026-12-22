"""Seeding policy manager: configurable caps, LRU eviction, pins, --no-seed, and first-run IP notice (D8)."""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import shutil
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from shardbee.constants import (
    DEFAULT_MAX_ACTIVE_TORRENTS,
    DEFAULT_MAX_STORAGE_BYTES,
    DEFAULT_MAX_UPLOAD_BPS,
    DEFAULT_MIN_FREE_BYTES,
    ShardBeePaths,
)
from shardbee.engine import LibtorrentEngine
from shardbee.store import AdoptedPartialSelection, Store


class InsufficientCapacityError(OSError):
    """Raised when a requested download cannot fit above min_free_bytes even after LRU reclamation."""


class SwapBusyError(RuntimeError):
    """Raised when a read-only swap or bounded temporary read slot is busy and should be retried."""


FIRST_RUN_NOTICE = (
    "ShardBee notice: BitTorrent downloads and seeding expose your IP address to peers and trackers.\n"
    "Seeding is enabled only while the daemon runs (2 MB/s upload, 50 GB LRU, 20 active torrents, 10 GB min free).\n"
    "Pass --no-seed to disable seeding.\n"
)


NO_UPLOAD_SETTINGS: dict[str, Any] = {
    "upload_rate_limit": 0,
    "unchoke_slots_limit": 0,
    "num_optimistic_unchoke_slots": 0,
    "allowed_fast_set_size": 0,
    "seeding_outgoing_connections": False,
}


@dataclass
class SeedingConfig:
    max_upload_bps: int = DEFAULT_MAX_UPLOAD_BPS
    max_storage_bytes: int = DEFAULT_MAX_STORAGE_BYTES
    max_active_torrents: int = DEFAULT_MAX_ACTIVE_TORRENTS
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES
    seed_enabled: bool = True


def maybe_emit_first_run_notice(
    paths: ShardBeePaths, *, stream: TextIO | None = None, notice_text: str = FIRST_RUN_NOTICE
) -> bool:
    """Emit the one-time IP visibility notice once per data directory; returns True if emitted."""
    if paths.notice_file.exists():
        return False
    paths.data_dir.mkdir(parents=True, exist_ok=True)
    out = sys.stderr if stream is None else stream
    out.write(notice_text)
    out.flush()
    paths.notice_file.write_text(f"{int(time.time())}\n", encoding="utf-8")
    return True


class SeedingManager:
    """Tracks seeded torrents, enforces storage/active/min-free LRU caps, and preserves pinned releases."""

    def __init__(
        self,
        store: Store,
        paths: ShardBeePaths,
        config: SeedingConfig | None = None,
        *,
        clock: Callable[[], float] = time.time,
        disk_usage: Callable[[Path], Any] = shutil.disk_usage,
    ) -> None:
        self.store, self.paths, self.config, self._clock, self._disk_usage = (
            store,
            paths,
            config or SeedingConfig(),
            clock,
            disk_usage,
        )
        self._leases: dict[str, int] = {}
        self._reserved: dict[str, int] = {}
        self._evict_tasks: set[asyncio.Task[Any]] = set()
        self._lease_lock = threading.Lock()

    def acquire(self, btmh: str) -> None:
        with self._lease_lock:
            self._leases[btmh] = self._leases.get(btmh, 0) + 1

    def release(
        self, btmh: str, engine: LibtorrentEngine | None = None, *, run_enforce: bool = True
    ) -> None:
        with self._lease_lock:
            n = self._leases.get(btmh, 0) - 1
            self._leases.pop(btmh, None) if n <= 0 else self._leases.__setitem__(btmh, n)
        if n <= 0 and engine is not None:
            if (
                not self.config.seed_enabled
                and engine.has_torrent(btmh)
                and engine.status(btmh).is_finished
            ):
                engine.pause_torrent(btmh)
            if run_enforce:
                self.enforce(engine)

    @contextlib.contextmanager
    def lease(
        self, btmh: str, engine: LibtorrentEngine | None = None, *, run_enforce: bool = True
    ) -> Iterator[None]:
        self.acquire(btmh)
        try:
            yield
        finally:
            self.release(btmh, engine, run_enforce=run_enforce)

    def is_leased(self, btmh: str) -> bool:
        with self._lease_lock:
            return self._leases.get(btmh, 0) > 0

    def lease_count(self, btmh: str) -> int:
        with self._lease_lock:
            return self._leases.get(btmh, 0)

    def update_size(self, btmh: str, size_bytes: int) -> None:
        self.store.update_seeding_size(btmh, int(size_bytes), last_accessed=self._clock())

    def session_settings(self) -> dict[str, Any]:
        if not self.config.seed_enabled:
            return dict(NO_UPLOAD_SETTINGS)
        return {
            "upload_rate_limit": max(0, int(self.config.max_upload_bps)),
            "unchoke_slots_limit": 8,
            "seeding_outgoing_connections": True,
        }

    def register(
        self,
        btmh: str,
        pubkey: str,
        repo: str,
        revision: str,
        save_path: Path | str,
        size_bytes: int,
        *,
        pinned: bool = False,
        read_only: bool = False,
        torrent_sha: str = "",
        partial: AdoptedPartialSelection | None = None,
    ) -> None:
        self.store.upsert_seeding_entry(
            btmh,
            pubkey,
            repo,
            revision,
            str(save_path),
            int(size_bytes),
            pinned=pinned,
            read_only=read_only,
            last_accessed=self._clock(),
            torrent_sha=torrent_sha,
            partial=partial,
        )

    def touch(self, btmh: str) -> None:
        self.store.touch_seeding_entry(btmh, accessed_at=self._clock())

    def pin(self, btmh: str) -> bool:
        return self.store.set_seeding_pin(btmh, True)

    def unpin(self, btmh: str) -> bool:
        return self.store.set_seeding_pin(btmh, False)

    def list_entries(self) -> list[dict[str, Any]]:
        return self.store.list_seeding_entries()

    def total_managed_bytes(self) -> int:
        return sum(
            int(e["size_bytes"]) for e in self.store.list_seeding_entries() if not e["read_only"]
        )

    def _remove_dir_under(self, base: Path, raw_p: Path) -> None:
        base_r = base.resolve()
        if not raw_p.exists() and not raw_p.is_symlink():
            return
        resolved = raw_p.resolve()
        if resolved == base_r or not resolved.is_relative_to(base_r):
            return
        try:
            loop = asyncio.get_running_loop()
            trash = raw_p.with_name(f".evict-{raw_p.name}-{secrets.token_hex(4)}")
            raw_p.rename(trash)
            task = loop.create_task(asyncio.to_thread(shutil.rmtree, trash, True))
            self._evict_tasks.add(task)
            task.add_done_callback(self._evict_tasks.discard)
        except (RuntimeError, OSError):
            shutil.rmtree(raw_p, ignore_errors=True)

    def safe_remove_view(self, view_path: Path) -> None:
        """Delete ONLY the exact retired adopted view directory under adopted_dir (never parent or HF cache)."""
        self._remove_dir_under(self.paths.adopted_dir, view_path)

    def _safe_remove_managed_dir(self, entry: dict[str, Any]) -> None:
        if entry["read_only"]:
            self._remove_dir_under(self.paths.adopted_dir, Path(entry["save_path"]))
            return
        base = self.paths.torrents_dir
        for raw_p in (Path(entry["save_path"]), base / entry["btmh"]):
            self._remove_dir_under(base, raw_p)

    def remove_entry(
        self, engine: LibtorrentEngine, btmh: str, *, delete_files: bool = False
    ) -> bool:
        entry = self.store.get_seeding_entry(btmh)
        if engine.has_torrent(btmh):
            engine.remove_torrent(btmh, delete_files=False)
        (self.paths.resume_dir / f"{btmh}.resume").unlink(missing_ok=True)
        if entry is None:
            return False
        self.store.delete_seeding_entry(btmh)
        if delete_files or entry["read_only"]:
            self._safe_remove_managed_dir(entry)
        return True

    def _outstanding_bytes(self, engine: LibtorrentEngine, entries: list[dict[str, Any]]) -> int:
        in_flight = sum(
            max(0, (st := engine.status(e["btmh"])).total_wanted - st.total_done)
            for e in entries
            if not e["read_only"] and engine.has_torrent(e["btmh"])
        )
        with self._lease_lock:
            return in_flight + sum(self._reserved.values())

    def unreserve(self, token: str) -> None:
        with self._lease_lock:
            self._reserved.pop(token, None)

    async def wait_evictions(self) -> None:
        if tasks := list(self._evict_tasks):
            await asyncio.gather(*tasks, return_exceptions=True)

    def sweep_stale_evictions(self) -> None:
        for base in (
            self.paths.torrents_dir,
            self.paths.torrents_dir / "_rebuilt",
            self.paths.adopted_dir,
        ):
            if base.is_dir():
                for pat in (".evict-*", ".tmp-read-*", ".promote-*"):
                    for p in base.glob(pat):
                        shutil.rmtree(p, ignore_errors=True)

    async def check_capacity(
        self,
        needed_bytes: int,
        engine: LibtorrentEngine,
        *,
        protect: set[str] | None = None,
        reserve_token: str | None = None,
    ) -> None:
        """Ensure needed_bytes fits above min_free_bytes accounting for outstanding downloads (reclaiming LRU first)."""
        if needed_bytes <= 0:
            return
        self.paths.torrents_dir.mkdir(parents=True, exist_ok=True)
        for attempt in range(2):
            out = self._outstanding_bytes(engine, self.store.list_seeding_entries())
            free = int(self._disk_usage(self.paths.torrents_dir).free)
            if free - out - needed_bytes >= self.config.min_free_bytes:
                if reserve_token is not None:
                    with self._lease_lock:
                        self._reserved[reserve_token] = needed_bytes
                return
            if attempt == 0:
                self.enforce(engine, protect=protect, extra_needed=out + needed_bytes)
                await self.wait_evictions()
        raise InsufficientCapacityError(
            f"insufficient free space: need {needed_bytes} B (+ {out} B reserved) plus {self.config.min_free_bytes} B min free, have {free} B"
        )

    def enforce(
        self, engine: LibtorrentEngine, *, protect: set[str] | None = None, extra_needed: int = 0
    ) -> list[str]:
        """Evict least-recently-used unpinned/unleased torrents until all configured D8 caps hold."""
        self.paths.torrents_dir.mkdir(parents=True, exist_ok=True)
        entries = self.store.list_seeding_entries()
        managed = sum(int(e["size_bytes"]) for e in entries if not e["read_only"])
        active, free, protected, evicted = (
            len(entries),
            int(self._disk_usage(self.paths.torrents_dir).free),
            protect or set(),
            [],
        )
        for e in entries:
            if (
                managed <= self.config.max_storage_bytes
                and active <= self.config.max_active_torrents
                and (free - extra_needed) >= self.config.min_free_bytes
            ):
                break
            btmh = e["btmh"]
            if e["pinned"] or btmh in protected or self.is_leased(btmh):
                continue
            if e["read_only"] and active <= self.config.max_active_torrents:
                continue
            self.remove_entry(engine, btmh, delete_files=not bool(e["read_only"]))
            active -= 1
            if not e["read_only"]:
                sz = int(e["size_bytes"])
                managed, free = max(0, managed - sz), free + sz
            evicted.append(btmh)
        return evicted
