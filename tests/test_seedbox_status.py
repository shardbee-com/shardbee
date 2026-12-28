"""Tests for shardbee seedbox status writer, publisher, and progress snapshots."""

from __future__ import annotations

import asyncio
import builtins
import errno
import fcntl
import io
import json
import logging
import math
import os
import shlex
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Self

import pytest

from shardbee import cli as cli_mod
from shardbee import engine as engine_mod
from shardbee import seedbox as seedbox_mod
from shardbee import seedbox_status as ss
from shardbee.constants import (
    SEEDBOX_STATUS_FILE_SCHEMA,
    SEEDBOX_STATUS_FILENAME,
    SEEDBOX_STATUS_SCHEMA,
)
from shardbee.engine import LibtorrentEngine, SessionConfig, TorrentStatus
from shardbee.manifest import build_ext_v1_manifest
from shardbee.nostr.keys import KeyPair
from shardbee.seedbox import Seedbox, SeedboxConfig, SeedboxError, SeedboxStore, parse_byte_size
from shardbee.seedbox_status import (
    RateTracker,
    _PublishGate,
    build_models,
    build_report,
    evaluate_health,
    format_duration,
    format_rate,
    make_payload,
    publish_status,
    render_table,
    resolve_state_dir,
    write_status_file,
)
from shardbee.torrent.profile import parse_torrent
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker
from tests.test_engine import _build_fixture
from tests.test_seedbox import (
    _make_hybrid_release,
    _make_v1_torrent_and_files,
    _stage_hybrid_files,
)


def _eng(
    *,
    key: str = "k1",
    state: str = "downloading",
    progress: float = 0.5,
    is_finished: bool = False,
    is_seeding: bool = False,
    num_peers: int = 3,
    total_done: int = 500,
    total_wanted: int = 1000,
    download_rate: int = 200_000,
    upload_rate: int = 10_000,
    is_paused: bool = False,
    total_wanted_done: int | None = 500,
    error: str = "",
    download_payload_rate: int | None = 180_000,
    upload_payload_rate: int | None = 9_000,
) -> TorrentStatus:
    return TorrentStatus(
        key=key,
        btih="a" * 40,
        btmh="b" * 64,
        state=state,
        progress=progress,
        is_finished=is_finished,
        is_seeding=is_seeding,
        has_metadata=True,
        num_peers=num_peers,
        total_done=total_done,
        total_wanted=total_wanted,
        download_rate=download_rate,
        upload_rate=upload_rate,
        is_paused=is_paused,
        total_wanted_done=total_wanted_done,
        error=error,
        download_payload_rate=download_payload_rate,
        upload_payload_rate=upload_payload_rate,
    )


def _row(
    *,
    swarm_key: str = "k1",
    btih: str = "a" * 40,
    btmh: str = "b" * 64,
    repo: str = "org/model-a",
    revision: str = "4db78c21aa00",
    total_wanted: int = 1000,
    pinned: int = 0,
    state: str = "active",
    engine: Any = None,
) -> dict[str, Any]:
    return {
        "swarm_key": swarm_key,
        "btih": btih,
        "btmh": btmh,
        "repo": repo,
        "revision": revision,
        "total_wanted": total_wanted,
        "pinned": pinned,
        "state": state,
        "engine": engine,
    }


def _count_open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


_LOOPBACK_SESSION_CFG = SessionConfig(
    listen_interfaces="127.0.0.1:0",
    enable_dht=False,
    enable_lsd=False,
    enable_upnp=False,
    enable_natpmp=False,
    ssrf_mitigation=False,
    allow_loopback_urls=True,
)


def _loopback_seedbox(
    hdd_dir: Path,
    ssd_dir: Path,
    *,
    relays: tuple[str, ...] = (),
    publishers: tuple[str, ...] = (),
    trackers: tuple[str, ...] = (),
    peer_hints: dict[str, tuple[str, int]] | None = None,
    status_interval_s: float = 60.0,
) -> Seedbox:
    cfg = SeedboxConfig(
        data_dir=hdd_dir,
        state_dir=ssd_dir,
        max_disk_bytes=parse_byte_size("10MB"),
        min_free_bytes=0,
        relays=relays,
        publishers=publishers,
        bt_listen="127.0.0.1:0",
        enable_dht=False,
        allow_loopback=True,
        include_primary_tracker=False,
        extra_trackers=trackers,
        status_interval_s=status_interval_s,
    )
    return Seedbox(
        cfg,
        disk_free_fn=lambda _p: 100 * 1024 * 1024,
        local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        peer_hints=peer_hints,
    )


# ---------------------------------------------------------------------------
# Group A: Labels and bytes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stored_state", "eng", "expected_state", "expected_engine_state", "expected_err"),
    [
        ("evicting", None, "removing", None, None),
        (
            "evicting",
            _eng(state="downloading", error="boom", is_paused=True),
            "removing",
            "downloading",
            "boom",
        ),
        ("broken", None, "broken", None, None),
        ("paused_revoked", None, "paused", None, None),
        ("weird_stored", None, "unknown", None, None),
        ("active", None, "not loaded", None, None),
        (
            "active",
            _eng(state="downloading", error="disk full", is_paused=True),
            "error",
            "downloading",
            "disk full",
        ),
        ("active", _eng(state="checking_files", is_paused=True), "paused", "checking_files", None),
        ("active", _eng(state="queued_for_checking"), "queued", "queued_for_checking", None),
        (
            "active",
            _eng(state="states.checking_files", progress=0.375),
            "checking",
            "checking_files",
            None,
        ),
        (
            "active",
            _eng(state="checking_resume_data", progress=0.5),
            "checking",
            "checking_resume_data",
            None,
        ),
        ("active", _eng(state="downloading_metadata"), "metadata", "downloading_metadata", None),
        ("active", _eng(state="states.downloading"), "downloading", "downloading", None),
        ("active", _eng(state="finished", is_finished=True), "finished", "finished", None),
        (
            "active",
            _eng(state="seeding", is_finished=True, is_seeding=True),
            "seeding",
            "seeding",
            None,
        ),
        ("active", _eng(state="allocating"), "allocating", "allocating", None),
        ("active", _eng(state="states.future_unknown"), "unknown", "future_unknown", None),
    ],
)
def test_state_labels_every_row(
    stored_state: str,
    eng: TorrentStatus | None,
    expected_state: str,
    expected_engine_state: str | None,
    expected_err: str | None,
) -> None:
    models = build_models([_row(state=stored_state, engine=eng)], RateTracker(), mono=10.0)
    assert len(models) == 1
    m = models[0]
    assert m["state"] == expected_state
    assert m["engine_state"] == expected_engine_state
    assert m["error"] == expected_err


def test_check_percent_only_for_checking_files() -> None:
    cases = [
        ("checking_files", 0.379, 37.9),
        ("checking_files", 0.0, 0.0),
        ("checking_files", 1.0, 100.0),
        ("checking_files", -0.5, 0.0),
        ("checking_files", 1.75, 100.0),
        ("checking_files", float("nan"), 0.0),
        ("checking_resume_data", 0.5, None),
        ("queued_for_checking", 0.5, None),
        ("downloading", 0.5, None),
        ("finished", 1.0, None),
        ("seeding", 1.0, None),
    ]
    for st_name, prog, expected in cases:
        m = build_models([_row(engine=_eng(state=st_name, progress=prog))], RateTracker(), 10.0)[0]
        assert m["check_percent"] == expected, (st_name, prog)

    # Error or paused suppresses check_percent even when raw state is checking_files
    m_err = build_models(
        [_row(engine=_eng(state="checking_files", progress=0.5, error="io"))], RateTracker(), 10.0
    )[0]
    assert m_err["check_percent"] is None
    m_paused = build_models(
        [_row(engine=_eng(state="checking_files", progress=0.5, is_paused=True))],
        RateTracker(),
        10.0,
    )[0]
    assert m_paused["check_percent"] is None


def test_percent_is_floored_never_100_when_incomplete() -> None:
    m_near = build_models(
        [
            _row(
                total_wanted=1_000_000_000,
                engine=_eng(total_wanted=1_000_000_000, total_wanted_done=999_999_999),
            )
        ],
        RateTracker(),
        10.0,
    )[0]
    assert m_near["percent"] == 99.9

    m_exact = build_models(
        [
            _row(
                total_wanted=1_000_000_000,
                engine=_eng(total_wanted=1_000_000_000, total_wanted_done=1_000_000_000),
            )
        ],
        RateTracker(),
        10.0,
    )[0]
    assert m_exact["percent"] == 100.0

    m_zero_total = build_models(
        [_row(total_wanted=0, engine=_eng(total_wanted=0, total_wanted_done=0, total_done=0))],
        RateTracker(),
        10.0,
    )[0]
    assert m_zero_total["percent"] is None


def test_bytes_fall_back_to_total_done_and_stored_total() -> None:
    # total_wanted_done is None -> fall back to total_done; eng.total_wanted == 0 -> stored total
    m1 = build_models(
        [
            _row(
                total_wanted=2000,
                engine=_eng(total_wanted=0, total_wanted_done=None, total_done=750),
            )
        ],
        RateTracker(),
        10.0,
    )[0]
    assert m1["completed_bytes"] == 750
    assert m1["total_bytes"] == 2000
    assert m1["percent"] == 37.5

    # total_wanted_done == 0 must NOT fall back to total_done
    m2 = build_models(
        [
            _row(
                total_wanted=2000,
                engine=_eng(total_wanted=2000, total_wanted_done=0, total_done=900),
            )
        ],
        RateTracker(),
        10.0,
    )[0]
    assert m2["completed_bytes"] == 0
    assert m2["percent"] == 0.0

    # Clamped to [0, total]
    m3 = build_models(
        [_row(total_wanted=1000, engine=_eng(total_wanted=1000, total_wanted_done=5000))],
        RateTracker(),
        10.0,
    )[0]
    assert m3["completed_bytes"] == 1000
    assert m3["percent"] == 100.0


def test_unloaded_and_non_active_rows_have_null_live_values() -> None:
    rows = [
        _row(swarm_key="r1", state="evicting", total_wanted=5000, engine=_eng(key="r1")),
        _row(swarm_key="r2", state="broken", total_wanted=6000, engine=None),
        _row(swarm_key="r3", state="paused_revoked", total_wanted=7000, engine=None),
        _row(swarm_key="r4", state="other_state", total_wanted=8000, engine=None),
        _row(swarm_key="r5", state="active", total_wanted=9000, engine=None),
    ]
    tracker = RateTracker()
    models = build_models(rows, tracker, 10.0)
    assert len(models) == 5
    for m in models:
        assert m["download_bytes_per_s"] is None
        assert m["upload_bytes_per_s"] is None
        assert m["peers"] is None
        assert m["eta_seconds"] is None
    # Unloaded rows have null completed_bytes and percent, stored total_bytes
    for m, expected_total in zip(models[1:], [6000, 7000, 8000, 9000], strict=True):
        assert m["completed_bytes"] is None
        assert m["percent"] is None
        assert m["total_bytes"] == expected_total
    # Tracker has no entries for rows 1-5
    assert tracker._entries == {}


# ---------------------------------------------------------------------------
# Group B: Rates and ETA
# ---------------------------------------------------------------------------


def test_rate_tracker_ewma_and_resets() -> None:
    tr = RateTracker()
    # First sample
    d1, u1, n1 = tr.update(
        "k", mono=100.0, state="downloading", completed_bytes=1000, raw_down=100_000, raw_up=10_000
    )
    assert (d1, u1, n1) == (100_000.0, 10_000.0, 1)

    # Normal step dt=5.0
    d2, u2, n2 = tr.update(
        "k", mono=105.0, state="downloading", completed_bytes=2000, raw_down=200_000, raw_up=30_000
    )
    alpha5 = 1.0 - math.exp(-5.0 / 20.0)
    assert math.isclose(d2, 100_000.0 + alpha5 * 100_000.0)
    assert math.isclose(u2, 10_000.0 + alpha5 * 20_000.0)
    assert n2 == 2

    # dt == 60.0 does NOT reset
    _d3, _u3, n3 = tr.update(
        "k", mono=165.0, state="downloading", completed_bytes=3000, raw_down=200_000, raw_up=30_000
    )
    assert n3 == 3

    # dt > 60.0 resets
    d4, u4, n4 = tr.update(
        "k", mono=225.1, state="downloading", completed_bytes=4000, raw_down=50_000, raw_up=5_000
    )
    assert (d4, u4, n4) == (50_000.0, 5_000.0, 1)

    # State change resets
    d5, u5, n5 = tr.update(
        "k", mono=230.0, state="checking", completed_bytes=4000, raw_down=0, raw_up=0
    )
    assert (d5, u5, n5) == (0.0, 0.0, 1)

    # Byte regression resets
    tr.update(
        "k", mono=235.0, state="downloading", completed_bytes=5000, raw_down=100_000, raw_up=0
    )
    tr.update(
        "k", mono=240.0, state="downloading", completed_bytes=6000, raw_down=100_000, raw_up=0
    )
    d6, u6, n6 = tr.update(
        "k", mono=245.0, state="downloading", completed_bytes=4000, raw_down=80_000, raw_up=1_000
    )
    assert (d6, u6, n6) == (80_000.0, 1_000.0, 1)

    # Removed swarm is dropped after build_models pass
    build_models([], tr, mono=250.0)
    assert "k" not in tr._entries


@pytest.mark.parametrize("pause_kind", ["paused_revoked", "engine_paused"])
def test_paused_model_restarts_rate_history(pause_kind: str) -> None:
    tr = RateTracker()
    dl_eng = lambda done: _eng(
        state="downloading",
        total_wanted=100_000_000,
        total_wanted_done=done,
        download_payload_rate=1_000_000,
        upload_payload_rate=0,
    )
    # 3 downloading samples -> ETA present
    for i in range(3):
        m = build_models(
            [_row(total_wanted=100_000_000, engine=dl_eng(i * 1000))], tr, 10.0 + i * 5.0
        )[0]
    assert m["eta_seconds"] is not None

    # Pause at t=25
    if pause_kind == "paused_revoked":
        paused_row = _row(state="paused_revoked", total_wanted=100_000_000, engine=None)
    else:
        paused_row = _row(
            state="active",
            total_wanted=100_000_000,
            engine=_eng(
                state="downloading",
                is_paused=True,
                total_wanted=100_000_000,
                total_wanted_done=3000,
                download_payload_rate=0,
            ),
        )
    build_models([paused_row], tr, 25.0)

    # Resume downloading within 60 s -> starts fresh from 1 sample, so ETA is None until sample 3
    m1 = build_models([_row(total_wanted=100_000_000, engine=dl_eng(4000))], tr, 30.0)[0]
    assert m1["eta_seconds"] is None
    assert tr._entries["k1"].samples == 1
    m2 = build_models([_row(total_wanted=100_000_000, engine=dl_eng(5000))], tr, 35.0)[0]
    assert m2["eta_seconds"] is None
    m3 = build_models([_row(total_wanted=100_000_000, engine=dl_eng(6000))], tr, 40.0)[0]
    assert m3["eta_seconds"] is not None


def test_payload_rate_preferred_else_plain_rate() -> None:
    # Payload rate present (including 0) wins over plain rate
    m_payload = build_models(
        [
            _row(
                engine=_eng(
                    download_rate=999_000,
                    upload_rate=888_000,
                    download_payload_rate=0,
                    upload_payload_rate=123_000,
                )
            )
        ],
        RateTracker(),
        10.0,
    )[0]
    assert m_payload["download_bytes_per_s"] == 0
    assert m_payload["upload_bytes_per_s"] == 123_000

    # Payload rate None falls back to plain rate
    m_plain = build_models(
        [
            _row(
                engine=_eng(
                    download_rate=999_000,
                    upload_rate=888_000,
                    download_payload_rate=None,
                    upload_payload_rate=None,
                )
            )
        ],
        RateTracker(),
        10.0,
    )[0]
    assert m_plain["download_bytes_per_s"] == 999_000
    assert m_plain["upload_bytes_per_s"] == 888_000


@pytest.mark.parametrize(
    ("name", "state", "total", "done", "rates", "expected_eta"),
    [
        ("ok_baseline", "downloading", 1_000_000, 0, [100_000, 100_000, 100_000], 10),
        ("ceil_rounding", "downloading", 1_000_001, 0, [100_000, 100_000, 100_000], 11),
        ("wrong_state_checking", "checking_files", 1_000_000, 0, [100_000, 100_000, 100_000], None),
        ("wrong_state_seeding", "seeding", 1_000_000, 0, [100_000, 100_000, 100_000], None),
        ("zero_remaining", "downloading", 1_000_000, 1_000_000, [100_000, 100_000, 100_000], None),
        ("too_few_samples_1", "downloading", 1_000_000, 0, [100_000], None),
        ("too_few_samples_2", "downloading", 1_000_000, 0, [100_000, 100_000], None),
        ("raw_down_zero", "downloading", 1_000_000, 0, [500_000, 500_000, 0], None),
        ("avg_below_65536", "downloading", 1_000_000, 0, [65_535, 65_535, 65_535], None),
        ("avg_at_65536", "downloading", 65_536 * 10, 0, [65_536, 65_536, 65_536], 10),
        ("eta_at_30d", "downloading", 65_536 * 2_592_000, 0, [65_536, 65_536, 65_536], 2_592_000),
        ("eta_over_30d", "downloading", 65_536 * 2_592_000 + 1, 0, [65_536, 65_536, 65_536], None),
    ],
)
def test_eta_requires_every_gate(
    name: str,
    state: str,
    total: int,
    done: int,
    rates: list[int],
    expected_eta: int | None,
) -> None:
    tr = RateTracker()
    m: dict[str, Any] = {}
    for i, rate in enumerate(rates):
        m = build_models(
            [
                _row(
                    total_wanted=total,
                    engine=_eng(
                        state=state,
                        total_wanted=total,
                        total_wanted_done=done,
                        download_payload_rate=rate,
                        upload_payload_rate=0,
                    ),
                )
            ],
            tr,
            mono=10.0 + i * 5.0,
        )[0]
    assert m["eta_seconds"] == expected_eta, name


# ---------------------------------------------------------------------------
# Group C: Writer and publisher
# ---------------------------------------------------------------------------


def test_write_status_file_mode_and_atomic_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = _PublishGate()
    p1 = make_payload([], 1798000000.1234)
    assert write_status_file(tmp_path, p1, gate) is True

    dest = tmp_path / SEEDBOX_STATUS_FILENAME
    assert stat.S_IMODE(dest.stat().st_mode) == 0o640
    assert list(tmp_path.glob(".status-*.tmp")) == []
    old_bytes = dest.read_bytes()
    assert json.loads(old_bytes) == {
        "schema": SEEDBOX_STATUS_FILE_SCHEMA,
        "running": True,
        "pid": os.getpid(),
        "updated_at": 1798000000.123,
        "stopped_at": None,
        "models": [],
    }

    # Failure in os.replace preserves original error, old file, no temp file, no leaked FD
    fds_before = _count_open_fds()
    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", lambda _s, _d: (_ for _ in ()).throw(OSError(28, "No space")))
        with pytest.raises(OSError, match="No space"):
            write_status_file(tmp_path, make_payload([], 1798000099.0), gate)
    assert dest.read_bytes() == old_bytes
    assert list(tmp_path.glob(".status-*.tmp")) == []
    assert _count_open_fds() == fds_before

    # Failure in json.dump preserves original TypeError, old file, no temp file, no leaked FD
    fds_before = _count_open_fds()
    with pytest.raises(TypeError):
        write_status_file(tmp_path, {"bad": object()}, gate)
    assert dest.read_bytes() == old_bytes
    assert list(tmp_path.glob(".status-*.tmp")) == []
    assert _count_open_fds() == fds_before

    # Failure in os.fdopen closes fd and removes temp file
    fds_before = _count_open_fds()
    with monkeypatch.context() as mp:
        mp.setattr(
            os, "fdopen", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("fdopen fail"))
        )
        with pytest.raises(RuntimeError, match="fdopen fail"):
            write_status_file(tmp_path, make_payload([], 1798000100.0), gate)
    assert dest.read_bytes() == old_bytes
    assert list(tmp_path.glob(".status-*.tmp")) == []
    assert _count_open_fds() == fds_before


def test_publisher_write_failure_logs_once_and_recovers(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    calls = 0
    done = asyncio.Event()

    class _FlakySeedbox:
        def progress_rows(self) -> list[dict[str, Any]]:
            nonlocal calls
            calls += 1
            if calls in (1, 2, 3, 6, 7):
                raise RuntimeError("transient")
            if calls >= 8:
                done.set()
            return []

    async def _run() -> None:
        with caplog.at_level(logging.WARNING, logger="shardbee.seedbox_status"):
            async with publish_status(_FlakySeedbox(), tmp_path, interval_s=0.01):
                await asyncio.wait_for(done.wait(), timeout=5.0)

    asyncio.run(_run())
    warnings = [r.message for r in caplog.records if "could not update seedbox status" in r.message]
    assert len(warnings) == 2  # Once for streak 1-3, once for streak 6-7
    data = json.loads((tmp_path / SEEDBOX_STATUS_FILENAME).read_text(encoding="utf-8"))
    assert data["running"] is False


def test_updated_at_is_taken_before_sampling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1798000000.1234]
    sampled = asyncio.Event()

    class _SlowSampleSeedbox:
        def progress_rows(self) -> list[dict[str, Any]]:
            now[0] += 25.5
            sampled.set()
            return []

    monkeypatch.setattr(ss.time, "time", lambda: now[0])

    async def _run() -> None:
        async with publish_status(_SlowSampleSeedbox(), tmp_path, interval_s=60.0):
            await asyncio.wait_for(sampled.wait(), timeout=5.0)
            # Wait briefly for file to be written
            dest = tmp_path / SEEDBOX_STATUS_FILENAME
            deadline = time.monotonic() + 5.0
            while not dest.is_file() and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            live = json.loads(dest.read_text(encoding="utf-8"))
            assert live["updated_at"] == 1798000000.123
            assert live["running"] is True

    asyncio.run(_run())


def test_slow_poll_does_not_stop_publication(tmp_path: Path) -> None:
    tick_count = 0

    class _CountingSeedbox:
        def progress_rows(self) -> list[dict[str, Any]]:
            nonlocal tick_count
            tick_count += 1
            return []

    async def _run() -> None:
        async with publish_status(_CountingSeedbox(), tmp_path, interval_s=0.02):
            # Simulate a long-running poll coroutine
            await asyncio.sleep(0.25)
            assert tick_count >= 4
            assert (tmp_path / SEEDBOX_STATUS_FILENAME).is_file()

    asyncio.run(_run())


def test_inflight_worker_finishes_before_stop_marker(tmp_path: Path) -> None:
    entered = threading.Event()
    release = threading.Event()
    exited = asyncio.Event()

    class _BlockingSeedbox:
        def progress_rows(self) -> list[dict[str, Any]]:
            entered.set()
            release.wait(timeout=5.0)
            return [_row(engine=_eng(state="seeding", is_finished=True, is_seeding=True))]

    async def _run() -> None:
        cm = publish_status(_BlockingSeedbox(), tmp_path, interval_s=60.0)
        await cm.__aenter__()
        assert await asyncio.to_thread(entered.wait, 5.0)

        async def _exit() -> None:
            await cm.__aexit__(None, None, None)
            exited.set()

        exit_task = asyncio.create_task(_exit())
        await asyncio.sleep(0.05)
        assert not exited.is_set()
        release.set()
        await asyncio.wait_for(exit_task, timeout=5.0)

    asyncio.run(_run())
    data = json.loads((tmp_path / SEEDBOX_STATUS_FILENAME).read_text(encoding="utf-8"))
    assert data["running"] is False
    assert data["stopped_at"] is not None
    assert len(data["models"]) == 1
    assert data["models"][0]["state"] == "seeding"


@pytest.mark.parametrize("hold_point", ["during_sample", "before_commit"])
def test_late_worker_cannot_publish_after_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold_point: str
) -> None:
    monkeypatch.setattr(ss, "STOP_WAIT_S", 0.05)
    entered = threading.Event()
    release = threading.Event()
    worker_done = threading.Event()

    class _HoldSeedbox:
        def progress_rows(self) -> list[dict[str, Any]]:
            if hold_point == "during_sample":
                entered.set()
                release.wait(timeout=5.0)
            return [_row(repo="org/stale-worker", engine=_eng())]

    orig_write = ss.write_status_file
    orig_commit = _PublishGate.commit

    def _wrapped_write(state_dir: Path, payload: dict[str, Any], gate: _PublishGate) -> bool:
        try:
            return orig_write(state_dir, payload, gate)
        finally:
            worker_done.set()

    def _wrapped_commit(self: _PublishGate, tmp: Path, dest: Path) -> bool:
        if hold_point == "before_commit":
            entered.set()
            release.wait(timeout=5.0)
        return orig_commit(self, tmp, dest)

    monkeypatch.setattr(ss, "write_status_file", _wrapped_write)
    if hold_point == "before_commit":
        monkeypatch.setattr(_PublishGate, "commit", _wrapped_commit)

    dest = tmp_path / SEEDBOX_STATUS_FILENAME
    replacement = b'{"schema":"replacement","running":true}'

    async def _run() -> None:
        async with publish_status(_HoldSeedbox(), tmp_path, interval_s=60.0):
            assert await asyncio.to_thread(entered.wait, 5.0)
        # Publisher has exited and closed its gate. A replacement instance writes status.json.
        dest.write_bytes(replacement)
        release.set()
        assert await asyncio.to_thread(worker_done.wait, 5.0)

    asyncio.run(_run())
    assert dest.read_bytes() == replacement
    assert list(tmp_path.glob(".status-*.tmp")) == []


def test_slow_stop_marker_times_out_and_is_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ss, "MARKER_WAIT_S", 0.08)
    first_written = threading.Event()
    marker_entered = threading.Event()
    marker_release = threading.Event()
    marker_done = threading.Event()

    orig_write = ss.write_status_file

    def _wrapped_write(state_dir: Path, payload: dict[str, Any], gate: _PublishGate) -> bool:
        if payload.get("running") is True:
            ok = orig_write(state_dir, payload, gate)
            first_written.set()
            return ok
        marker_entered.set()
        marker_release.wait(timeout=5.0)
        try:
            return orig_write(state_dir, payload, gate)
        finally:
            marker_done.set()

    monkeypatch.setattr(ss, "write_status_file", _wrapped_write)

    class _OkSeedbox:
        def progress_rows(self) -> list[dict[str, Any]]:
            return []

    dest = tmp_path / SEEDBOX_STATUS_FILENAME
    loop_ticks = 0

    async def _run() -> None:
        nonlocal loop_ticks
        stop_ticker = asyncio.Event()

        async def _ticker() -> None:
            nonlocal loop_ticks
            while not stop_ticker.is_set():
                loop_ticks += 1
                await asyncio.sleep(0.01)

        ticker_task = asyncio.create_task(_ticker())
        try:
            async with publish_status(_OkSeedbox(), tmp_path, interval_s=60.0):
                assert await asyncio.to_thread(first_written.wait, 5.0)
                t0 = time.monotonic()
                loop_ticks = 0
            elapsed = time.monotonic() - t0
            assert elapsed < 1.5
            assert marker_entered.is_set()
            assert loop_ticks >= 3
        finally:
            stop_ticker.set()
            await ticker_task

        before_release = dest.read_bytes()
        assert json.loads(before_release)["running"] is True
        marker_release.set()
        assert await asyncio.to_thread(marker_done.wait, 5.0)
        assert dest.read_bytes() == before_release
        assert list(tmp_path.glob(".status-*.tmp")) == []

    asyncio.run(_run())


@pytest.mark.timeout(45)
@pytest.mark.parametrize("failure_mode", ["failing", "hung"])
def test_status_failure_at_shutdown_still_saves_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_mode: str
) -> None:
    kp = KeyPair.generate()
    src_dir = tmp_path / "src"
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()
    files = {"config.json": b'{"k":1}\n', "weights.safetensors": b"W" * 32_768}
    release = threading.Event()
    entered = threading.Event()

    async def _run(tracker: FakeTracker) -> None:
        async with FakeRelay() as relay:
            ev, _b, raw, rev, _btih, btmh = _make_hybrid_release(
                kp, "org/resume-guard", files, trackers=[tracker.announce_url]
            )
            _stage_hybrid_files(src_dir, rev, files)
            relay.inject_event(ev)

            src_eng = LibtorrentEngine(_LOOPBACK_SESSION_CFG)
            src_eng.start()
            try:
                k_src = src_eng.add_torrent(raw, src_dir, trackers=[tracker.announce_url])
                await src_eng.wait_complete(k_src, timeout=15.0)
                monkeypatch.setattr(ss, "STOP_WAIT_S", 0.05)

                if failure_mode == "failing":
                    monkeypatch.setattr(
                        ss,
                        "write_status_file",
                        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")),
                    )
                else:
                    orig_write = ss.write_status_file

                    def _hang_write(
                        state_dir: Path, payload: dict[str, Any], gate: _PublishGate
                    ) -> bool:
                        entered.set()
                        release.wait(timeout=5.0)
                        return orig_write(state_dir, payload, gate)

                    monkeypatch.setattr(ss, "write_status_file", _hang_write)

                resume_path = ssd_dir / "resume" / f"{btmh}.fastresume"
                # Real context order from cli._cmd_seedbox: Seedbox outer, publish_status inner
                async with (
                    _loopback_seedbox(
                        hdd_dir,
                        ssd_dir,
                        relays=(relay.url,),
                        publishers=(kp.pubkey_hex,),
                        trackers=(tracker.announce_url,),
                        peer_hints={btmh: ("127.0.0.1", src_eng.listen_port)},
                    ) as sb,
                    publish_status(sb, sb.config.state_dir, sb.config.status_interval_s),
                ):
                    await sb.poll_once()
                    assert sb.engine is not None
                    await sb.engine.wait_complete(btmh, timeout=20.0)
                    # Remove any resume saved by poll_once() so shutdown must recreate it
                    resume_path.unlink(missing_ok=True)
                    assert not resume_path.exists()
                    if failure_mode == "hung":
                        assert await asyncio.to_thread(entered.wait, 5.0)
            finally:
                release.set()
                src_eng.stop()

            assert resume_path.is_file()

    with FakeTracker() as tracker:
        asyncio.run(_run(tracker))


def test_once_does_not_publish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hdd = tmp_path / "hdd"
    ssd = tmp_path / "ssd"
    hdd.mkdir()
    ssd.mkdir()
    called = False

    class _FakeSeedbox:
        def __init__(self, cfg: SeedboxConfig, **_kw: object) -> None:
            self.shutdown_event = asyncio.Event()

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def poll_once(self) -> dict[str, int]:
            return {"synced": 0, "admitted": 0}

        def status_snapshot(self) -> dict[str, Any]:
            return {"swarms": []}

        def progress_rows(self) -> list[dict[str, Any]]:
            nonlocal called
            called = True
            return []

    monkeypatch.setattr(cli_mod, "Seedbox", _FakeSeedbox)
    rc = cli_mod.main(
        [
            "seedbox",
            "--max-disk",
            "1GB",
            "--data-dir",
            str(hdd),
            "--state-dir",
            str(ssd),
            "--no-relays",
            "--once",
        ]
    )
    assert rc == 0
    assert called is False
    assert not (ssd / SEEDBOX_STATUS_FILENAME).exists()


# ---------------------------------------------------------------------------
# Group D: Real engine, loopback
# ---------------------------------------------------------------------------


@pytest.mark.timeout(45)
def test_progress_rows_lists_paused_broken_and_removing(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    src_dir = tmp_path / "src"
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()
    files = {"config.json": b'{"k":1}\n', "weights.safetensors": b"P" * 32_768}

    async def _run(tracker: FakeTracker) -> None:
        async with FakeRelay() as relay:
            ev, _b, raw, rev, _btih, btmh = _make_hybrid_release(
                kp, "org/active-model", files, trackers=[tracker.announce_url]
            )
            _stage_hybrid_files(src_dir, rev, files)
            relay.inject_event(ev)

            src_eng = LibtorrentEngine(_LOOPBACK_SESSION_CFG)
            src_eng.start()
            try:
                k_src = src_eng.add_torrent(raw, src_dir, trackers=[tracker.announce_url])
                await src_eng.wait_complete(k_src, timeout=15.0)
                async with _loopback_seedbox(
                    hdd_dir,
                    ssd_dir,
                    relays=(relay.url,),
                    publishers=(kp.pubkey_hex,),
                    trackers=(tracker.announce_url,),
                    peer_hints={btmh: ("127.0.0.1", src_eng.listen_port)},
                ) as sb:
                    await sb.poll_once()
                    assert sb.engine is not None and sb.store is not None
                    await sb.engine.wait_complete(btmh, timeout=20.0)

                    # Insert paused_revoked, broken, evicting, and an unloaded active row
                    for idx, (st_name, repo_name) in enumerate(
                        [
                            ("paused_revoked", "org/paused-model"),
                            ("broken", "org/broken-model"),
                            ("evicting", "org/removing-model"),
                            ("active", "org/unloaded-model"),
                        ],
                        start=1,
                    ):
                        sk = f"{idx:040x}"
                        sb.store.upsert_swarm(
                            swarm_key=sk,
                            release_kind="hybrid",
                            btih=sk,
                            btmh="",
                            pubkey=kp.pubkey_hex,
                            repo=repo_name,
                            revision=f"rev{idx:08d}",
                            save_path=str(hdd_dir / f"btih-{sk}"),
                            total_wanted=12345 * idx,
                            pinned=(st_name == "active"),
                            official=False,
                            seeders=None,
                            state=st_name,
                            admitted_at=100.0 + idx,
                            updated_at=100.0 + idx,
                            trackers=[],
                            body={},
                        )

                    rows = sb.progress_rows()
                    by_repo = {r["repo"]: r for r in rows}
                    assert set(by_repo) == {
                        "org/active-model",
                        "org/paused-model",
                        "org/broken-model",
                        "org/removing-model",
                        "org/unloaded-model",
                    }
                    assert by_repo["org/active-model"]["engine"] is not None
                    for name in (
                        "org/paused-model",
                        "org/broken-model",
                        "org/removing-model",
                        "org/unloaded-model",
                    ):
                        assert by_repo[name]["engine"] is None

                    models = {m["repo"]: m for m in build_models(rows, RateTracker(), 10.0)}
                    assert models["org/active-model"]["state"] in ("finished", "seeding")
                    assert models["org/paused-model"]["state"] == "paused"
                    assert models["org/broken-model"]["state"] == "broken"
                    assert models["org/removing-model"]["state"] == "removing"
                    assert models["org/unloaded-model"]["state"] == "not loaded"
            finally:
                src_eng.stop()

    with FakeTracker() as tracker:
        asyncio.run(_run(tracker))


def test_handle_removed_mid_sample_keeps_other_rows(tmp_path: Path) -> None:
    store = SeedboxStore(tmp_path / "seedbox.sqlite3")
    try:
        for idx, sk in enumerate(("k_ok", "k_keyerr", "k_runerr"), start=1):
            store.upsert_swarm(
                swarm_key=sk,
                release_kind="hybrid",
                btih=f"{idx:040x}",
                btmh="",
                pubkey="0" * 64,
                repo=f"org/m-{sk}",
                revision="rev00001",
                save_path=str(tmp_path / sk),
                total_wanted=1000,
                pinned=False,
                official=False,
                seeders=None,
                state="active",
                admitted_at=float(idx),
                updated_at=float(idx),
                trackers=[],
                body={},
            )

        class _RacyEngine:
            def has_torrent(self, key: str) -> bool:
                return True

            def status(self, key: str) -> TorrentStatus:
                if key == "k_keyerr":
                    raise KeyError(key)
                if key == "k_runerr":
                    raise RuntimeError("invalid torrent handle used")
                return _eng(key=key, state="seeding", is_finished=True, is_seeding=True)

        sb = Seedbox(
            SeedboxConfig(data_dir=tmp_path, state_dir=tmp_path, max_disk_bytes=10_000_000)
        )
        sb.store = store
        sb.engine = _RacyEngine()  # type: ignore[assignment]
        rows = {r["swarm_key"]: r for r in sb.progress_rows()}
        assert rows["k_ok"]["engine"] is not None
        assert rows["k_ok"]["engine"].state == "seeding"
        assert rows["k_keyerr"]["engine"] is None
        assert rows["k_runerr"]["engine"] is None
    finally:
        store.close()


@pytest.mark.timeout(45)
def test_filtered_hybrid_bytes_and_finished_state(tmp_path: Path) -> None:
    async def _run() -> None:
        seed_root = tmp_path / "seeder"
        dl_root = tmp_path / "downloader"
        dl_root.mkdir()

        with FakeTracker(interval=1) as tracker:
            raw_torrent, btmh, weights, _config = _build_fixture(seed_root, tracker.announce_url)
            with (
                LibtorrentEngine(_LOOPBACK_SESSION_CFG) as seeder,
                LibtorrentEngine(_LOOPBACK_SESSION_CFG) as downloader,
            ):
                k_seed = seeder.add_torrent(raw_torrent, seed_root)
                await seeder.wait_complete(k_seed, timeout=15.0)
                st_seed = seeder.status(k_seed)
                assert st_seed.is_seeding
                m_seed = build_models(
                    [_row(swarm_key=btmh, total_wanted=st_seed.total_wanted, engine=st_seed)],
                    RateTracker(),
                    10.0,
                )[0]
                assert m_seed["state"] == "seeding"

                # Download only weights.safetensors; config.json and pads at priority 0
                meta = parse_torrent(raw_torrent)
                prios = [
                    0 if f.path == "config.json" else (0 if f.is_pad else 4) for f in meta.files
                ]
                k_dl = downloader.add_torrent(raw_torrent, dl_root, file_priorities=prios)
                downloader.connect_peer(k_dl, "127.0.0.1", seeder.listen_port)
                await downloader.wait_complete(k_dl, timeout=20.0)
                st_dl = downloader.status(k_dl)
                assert st_dl.is_finished
                assert st_dl.total_wanted == len(weights)
                assert st_dl.total_wanted_done == len(weights)
                m_dl = build_models(
                    [_row(swarm_key=btmh, total_wanted=len(weights), engine=st_dl)],
                    RateTracker(),
                    10.0,
                )[0]
                assert m_dl["state"] == "finished"
                assert m_dl["completed_bytes"] == len(weights)
                assert m_dl["total_bytes"] == len(weights)
                assert m_dl["percent"] == 100.0

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_v1_bytes_match_stored_total(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    src_v1_dir = tmp_path / "src_v1"
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()
    v1_files = {"config.json": b'{"v":1}\n', "model.gguf": b"V" * 32_768}
    expected_total = sum(len(v) for v in v1_files.values())

    async def _run(tracker: FakeTracker) -> None:
        async with FakeRelay() as relay:
            raw_v1, btih_v1 = _make_v1_torrent_and_files(
                src_v1_dir, "v1-model", v1_files, announce=tracker.announce_url
            )
            ev_v1, _ = build_ext_v1_manifest(
                kp,
                repo="org/v1-model",
                btih=btih_v1,
                license_spdx="MIT",
                files=[],
                trackers=[tracker.announce_url],
                created_at=1_750_000_010,
            )
            relay.inject_event(ev_v1)

            src_eng = LibtorrentEngine(_LOOPBACK_SESSION_CFG)
            src_eng.start()
            try:
                k_src = src_eng.add_v1_torrent(
                    raw_v1, src_v1_dir, expected_btih=btih_v1, trackers=[tracker.announce_url]
                )
                await src_eng.wait_complete(k_src, timeout=15.0)
                async with _loopback_seedbox(
                    hdd_dir,
                    ssd_dir,
                    relays=(relay.url,),
                    publishers=(kp.pubkey_hex,),
                    trackers=(tracker.announce_url,),
                    peer_hints={btih_v1: ("127.0.0.1", src_eng.listen_port)},
                ) as sb:
                    await sb.poll_once()
                    assert sb.engine is not None
                    await sb.engine.wait_complete(btih_v1, timeout=20.0)
                    rows = sb.progress_rows()
                    assert len(rows) == 1
                    assert rows[0]["total_wanted"] == expected_total
                    m = build_models(rows, RateTracker(), 10.0)[0]
                    assert m["completed_bytes"] == expected_total
                    assert m["total_bytes"] == expected_total
                    assert m["percent"] == 100.0
                    assert m["btmh"] is None
            finally:
                src_eng.stop()

    with FakeTracker() as tracker:
        asyncio.run(_run(tracker))


@pytest.mark.timeout(30)
def test_refused_second_instance_leaves_status_file_identical(tmp_path: Path) -> None:
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()
    cfg = SeedboxConfig(
        data_dir=hdd_dir,
        state_dir=ssd_dir,
        max_disk_bytes=parse_byte_size("10MB"),
        min_free_bytes=0,
        relays=(),
        bt_listen="127.0.0.1:0",
        enable_dht=False,
        allow_loopback=True,
        include_primary_tracker=False,
        status_interval_s=60.0,
    )

    async def _run() -> None:
        dest = ssd_dir / SEEDBOX_STATUS_FILENAME
        async with (
            Seedbox(
                cfg,
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
            ) as sb1,
            publish_status(sb1, cfg.state_dir, cfg.status_interval_s),
        ):
            deadline = time.monotonic() + 5.0
            while not dest.is_file() and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            assert dest.is_file()
            before_bytes = dest.read_bytes()
            before_mtime = dest.stat().st_mtime_ns

            with pytest.raises(SeedboxError, match="holds lock"):
                async with (
                    Seedbox(
                        cfg,
                        disk_free_fn=lambda _p: 100 * 1024 * 1024,
                        local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                    ) as sb2,
                    publish_status(sb2, cfg.state_dir, cfg.status_interval_s),
                ):
                    pass

            assert dest.read_bytes() == before_bytes
            assert dest.stat().st_mtime_ns == before_mtime

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group E: Legacy output
# ---------------------------------------------------------------------------


def test_legacy_json_and_once_output_exact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hdd = tmp_path / "hdd"
    ssd = tmp_path / "ssd"
    hdd.mkdir()
    ssd.mkdir()

    fixed_cycle = {"synced": 1, "saved_resume": 0, "admitted": 1}
    fixed_snap = {
        "data_dir": str(hdd),
        "state_dir": str(ssd),
        "listen_port": 6881,
        "max_disk_bytes": 1_000_000_000,
        "min_free_bytes": 0,
        "reserved_bytes": 0,
        "swarms": [],
    }

    # --once: one indent=2 object
    class _OnceFake:
        def __init__(self, cfg: SeedboxConfig, **_kw: object) -> None:
            self.shutdown_event = asyncio.Event()

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def poll_once(self) -> dict[str, int]:
            return dict(fixed_cycle)

        def status_snapshot(self) -> dict[str, Any]:
            return dict(fixed_snap)

    monkeypatch.setattr(cli_mod, "Seedbox", _OnceFake)
    rc_once = cli_mod.main(
        [
            "seedbox",
            "--max-disk",
            "1GB",
            "--min-free",
            "0",
            "--data-dir",
            str(hdd),
            "--state-dir",
            str(ssd),
            "--no-relays",
            "--once",
        ]
    )
    assert rc_once == 0
    expected_once = json.dumps({"cycle": fixed_cycle, "status": fixed_snap}, indent=2) + "\n"
    assert capsys.readouterr().out == expected_once

    # --json without --once: compact line per poll + final indent=2 object
    class _LoopFake:
        def __init__(self, cfg: SeedboxConfig, **kw: Any) -> None:
            self.shutdown_event = kw.get("shutdown_event") or asyncio.Event()
            self._polls = 0

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def poll_once(self) -> dict[str, int]:
            self._polls += 1
            if self._polls >= 2:
                self.shutdown_event.set()
            return {**fixed_cycle, "synced": self._polls}

        def status_snapshot(self) -> dict[str, Any]:
            return dict(fixed_snap)

        def progress_rows(self) -> list[dict[str, Any]]:
            return []

    monkeypatch.setattr(cli_mod, "Seedbox", _LoopFake)
    rc_json = cli_mod.main(
        [
            "seedbox",
            "--max-disk",
            "1GB",
            "--min-free",
            "0",
            "--data-dir",
            str(hdd),
            "--state-dir",
            str(ssd),
            "--no-relays",
            "--poll-interval",
            "0.01",
            "--json",
        ]
    )
    assert rc_json == 0
    iter1 = {"cycle": {**fixed_cycle, "synced": 1}, "status": fixed_snap}
    iter2 = {"cycle": {**fixed_cycle, "synced": 2}, "status": fixed_snap}
    expected_json = (
        json.dumps(iter1) + "\n" + json.dumps(iter2) + "\n" + json.dumps(iter2, indent=2) + "\n"
    )
    assert capsys.readouterr().out == expected_json
    # Continuous CLI run must wire publish_status and leave the stop marker
    status_file = ssd / SEEDBOX_STATUS_FILENAME
    assert status_file.is_file()
    marker = json.loads(status_file.read_text(encoding="utf-8"))
    assert marker["schema"] == SEEDBOX_STATUS_FILE_SCHEMA
    assert marker["running"] is False
    assert marker["stopped_at"] is not None


def test_status_snapshot_exact_serialization(tmp_path: Path) -> None:
    hdd = tmp_path / "hdd"
    ssd = tmp_path / "ssd"
    store = SeedboxStore(ssd / "seedbox.sqlite3")
    try:
        btih = "1" * 40
        btmh = "2" * 64
        store.upsert_swarm(
            swarm_key=btmh,
            release_kind="hybrid",
            btih=btih,
            btmh=btmh,
            pubkey="a" * 64,
            repo="org/legacy-model",
            revision="abcdef123456",
            save_path=str(hdd / f"btmh-{btmh}"),
            total_wanted=4096,
            pinned=True,
            official=False,
            seeders=3,
            state="active",
            admitted_at=100.0,
            updated_at=100.0,
            trackers=[],
            body={},
        )
        # Non-active row must remain excluded from status_snapshot()
        store.upsert_swarm(
            swarm_key="3" * 40,
            release_kind="ext-btv1-1",
            btih="3" * 40,
            btmh="",
            pubkey="a" * 64,
            repo="org/broken-excluded",
            revision="deadbeef",
            save_path=str(hdd / f"btih-{'3' * 40}"),
            total_wanted=2048,
            pinned=False,
            official=False,
            seeders=None,
            state="broken",
            admitted_at=200.0,
            updated_at=200.0,
            trackers=[],
            body={},
        )

        class _FixedEngine:
            listen_port = 16881

            def has_torrent(self, key: str) -> bool:
                return key == btmh

            def status(self, key: str) -> TorrentStatus:
                return _eng(
                    key=key,
                    state="seeding",
                    progress=1.0,
                    is_finished=True,
                    is_seeding=True,
                    num_peers=5,
                    total_done=4096,
                    total_wanted=4096,
                    total_wanted_done=4096,
                )

        sb = Seedbox(
            SeedboxConfig(
                data_dir=hdd,
                state_dir=ssd,
                max_disk_bytes=10_000_000,
                min_free_bytes=1_000_000,
            )
        )
        sb.store = store
        sb.engine = _FixedEngine()  # type: ignore[assignment]
        expected = {
            "data_dir": str(hdd),
            "state_dir": str(ssd),
            "listen_port": 16881,
            "max_disk_bytes": 10_000_000,
            "min_free_bytes": 1_000_000,
            "reserved_bytes": 6144,
            "swarms": [
                {
                    "swarm_key": btmh,
                    "release_kind": "hybrid",
                    "btih": btih,
                    "btmh": btmh,
                    "repo": "org/legacy-model",
                    "save_path": str(hdd / f"btmh-{btmh}"),
                    "total_wanted": 4096,
                    "pinned": True,
                    "official": False,
                    "progress": 1.0,
                    "is_seeding": True,
                    "is_finished": True,
                    "num_peers": 5,
                }
            ],
        }
        assert json.dumps(sb.status_snapshot()) == json.dumps(expected)
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Commit 2 helpers and isolation fixture (Groups F-K)
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def isolated_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    fake_default = tmp_path / "var_lib_seedbox"
    fake_home = tmp_path / "home"
    fake_xdg = tmp_path / "xdg_data"
    fake_home.mkdir()
    monkeypatch.setattr(ss, "DEFAULT_SEEDBOX_STATE_DIR", str(fake_default))
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
    monkeypatch.delenv("SHARDBEE_HOME", raising=False)
    return {
        "default": fake_default,
        "home": fake_home,
        "xdg": fake_xdg,
        "xdg_seedbox": fake_xdg / "shardbee" / "seedbox",
    }


def _model_entry(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "repo": "org/model-a",
        "revision": "4db78c21aa00",
        "swarm_key": "b" * 64,
        "btih": "a" * 40,
        "btmh": "b" * 64,
        "state": "downloading",
        "engine_state": "downloading",
        "error": None,
        "completed_bytes": 312_400_000_000,
        "total_bytes": 743_200_000_000,
        "percent": 42.0,
        "check_percent": None,
        "download_bytes_per_s": 84_200_000,
        "upload_bytes_per_s": 1_100_000,
        "peers": 14,
        "eta_seconds": 5117,
        "pinned": False,
    }
    base.update(overrides)
    return base


def _write_raw_status(state_dir: Path, payload: dict[str, Any]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / SEEDBOX_STATUS_FILENAME
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _sample_file_payload(
    *,
    models: list[dict[str, Any]] | None = None,
    running: bool = True,
    pid: Any = None,
    updated_at: float | None = None,
    stopped_at: float | None = None,
) -> dict[str, Any]:
    return {
        "schema": SEEDBOX_STATUS_FILE_SCHEMA,
        "running": running,
        "pid": os.getpid() if pid is None else pid,
        "updated_at": round(time.time(), 3) if updated_at is None else updated_at,
        "stopped_at": stopped_at,
        "models": [_model_entry()] if models is None else models,
    }


# ---------------------------------------------------------------------------
# Group F: Parser
# ---------------------------------------------------------------------------


def test_unit_execstart_parses_to_same_values() -> None:
    lines = (
        (REPO_ROOT / "deploy" / "seedbox" / "shardbee-seedbox.service")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    cmd_parts: list[str] = []
    collecting = False
    for ln in lines:
        if ln.startswith("ExecStart="):
            collecting = True
            ln = ln[len("ExecStart=") :]
        if collecting:
            if ln.endswith("\\"):
                cmd_parts.append(ln[:-1])
            else:
                cmd_parts.append(ln)
                break
    argv = shlex.split(" ".join(cmd_parts))[1:]
    ns = vars(cli_mod.build_parser().parse_args(argv))
    ns.pop("func", None)
    ns.pop("seedbox_cmd", None)
    expected = {
        "allow_loopback": False,
        "allow_primary_ip": False,
        "bt_announce_ip": "",
        "bt_listen": "0.0.0.0:6881,[::]:6881",
        "bt_outgoing": "",
        "cmd": "seedbox",
        "curator": None,
        "data_dir": "/mnt/hdd/shardbee",
        "earn": False,
        "endpoint": None,
        "evict_hysteresis": 86400.0,
        "forbid_bt_ip": [],
        "home": None,
        "json": False,
        "max_bounties": None,
        "max_disk": "2TB",
        "max_upload_bps": 0,
        "min_free": "50GB",
        "no_dht": False,
        "no_hf_webseed": False,
        "no_relays": False,
        "no_scrape": False,
        "official_publisher": None,
        "once": False,
        "payout_address": None,
        "pin": None,
        "poll_interval": 300.0,
        "publisher": ["npub1wxlx6y8am4wsq6yqusgdv4sjy30rl3lgl6nut56a79st9e8hlxrqa652wl"],
        "relay": None,
        "require_mount": False,
        "state_dir": "/var/lib/shardbee-seedbox",
        "tracker": None,
    }
    assert ns == expected


@pytest.mark.parametrize(
    ("extra_args", "expected_missing"),
    [
        ([], "--max-disk, --data-dir"),
        (["--max-disk", "1GB"], "--data-dir"),
        (["--data-dir", "/nonexistent"], "--max-disk"),
    ],
)
def test_missing_service_flags_exit_2_before_any_state(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    extra_args: list[str],
    expected_missing: str,
) -> None:
    state_dir = tmp_path / "must_not_be_created"
    # Include --endpoint without --earn to verify missing required flags fail BEFORE --earn checks
    rc = cli_mod.main(
        ["seedbox", "--state-dir", str(state_dir), "--endpoint", "192.0.2.1:6881", *extra_args]
    )
    cap = capsys.readouterr()
    assert rc == 2
    assert cap.out == ""
    assert (
        cap.err
        == f"shardbee seedbox: error: the following arguments are required: {expected_missing}\n"
    )
    assert not state_dir.exists()


def test_max_disk_and_data_dir_rejected_with_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], isolated_lookup: dict[str, Path]
) -> None:
    sd = tmp_path / "sd"
    _write_raw_status(sd, _sample_file_payload())

    for bad_prefix in (
        ["--max-disk", "2TB"],
        ["--data-dir", str(tmp_path)],
        ["--max-disk", "2TB", "--data-dir", str(tmp_path)],
    ):
        rc = cli_mod.main(["seedbox", *bad_prefix, "status", "--state-dir", str(sd)])
        cap = capsys.readouterr()
        assert rc == 2
        assert cap.out == ""
        assert cap.err == "error: --max-disk and --data-dir can't be used with status\n"

    # After `status`, argparse exits 2
    for bad_suffix in (["--max-disk", "2TB"], ["--data-dir", str(tmp_path)]):
        with pytest.raises(SystemExit) as exc_info:
            cli_mod.main(["seedbox", "status", *bad_suffix])
        assert exc_info.value.code == 2
        capsys.readouterr()

    # Other service flags before `status` are accepted and ignored
    rc_ok = cli_mod.main(["seedbox", "--poll-interval", "300", "status", "--state-dir", str(sd)])
    cap_ok = capsys.readouterr()
    assert rc_ok == 0
    assert "Seedbox running" in cap_ok.out
    assert cap_ok.err == ""


def test_state_dir_and_json_accepted_before_or_after_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], isolated_lookup: dict[str, Path]
) -> None:
    sd = tmp_path / "sd"
    _write_raw_status(sd, _sample_file_payload())
    combos = [
        ["seedbox", "--state-dir", str(sd), "--json", "status"],
        ["seedbox", "status", "--state-dir", str(sd), "--json"],
        ["seedbox", "--state-dir", str(sd), "status", "--json"],
        ["seedbox", "--json", "status", "--state-dir", str(sd)],
        ["seedbox", "--json", "status", "model-a", "--state-dir", str(sd)],
        ["seedbox", "status", "model-a", "--state-dir", str(sd), "--json"],
    ]
    for argv in combos:
        rc = cli_mod.main(argv)
        cap = capsys.readouterr()
        assert rc == 0, argv
        data = json.loads(cap.out)
        assert data["state_dir"] == str(sd)
        assert data["health"] == "running"
        assert len(data["models"]) == 1


# ---------------------------------------------------------------------------
# Group G: Lookup and reading
# ---------------------------------------------------------------------------


def test_state_dir_lookup_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_lookup: dict[str, Path],
) -> None:
    explicit = tmp_path / "explicit"
    cli_home = tmp_path / "cli_home"
    env_home = tmp_path / "env_home"
    env_home.mkdir()
    isolated_lookup["default"].mkdir()
    isolated_lookup["xdg_seedbox"].mkdir(parents=True)

    # 1. --state-dir wins over everything
    monkeypatch.setenv("SHARDBEE_HOME", str(env_home))
    assert resolve_state_dir(explicit, cli_home) == explicit

    # 2. --home wins over SHARDBEE_HOME and default (also verified through CLI)
    assert resolve_state_dir(None, cli_home) == cli_home / "data" / "seedbox"
    _write_raw_status(cli_home / "data" / "seedbox", _sample_file_payload())
    assert cli_mod.main(["--home", str(cli_home), "seedbox", "status"]) == 0
    assert "Seedbox running" in capsys.readouterr().out

    # 3. SHARDBEE_HOME: direct if marker file present, else data/seedbox
    assert resolve_state_dir(None, None) == env_home / "data" / "seedbox"
    for marker in (SEEDBOX_STATUS_FILENAME, "seedbox.lock", "seedbox.sqlite3"):
        d = tmp_path / f"env_marker_{marker}"
        d.mkdir()
        (d / marker).write_text("", encoding="utf-8")
        monkeypatch.setenv("SHARDBEE_HOME", str(d))
        assert resolve_state_dir(None, None) == d

    # SHARDBEE_HOME PermissionError on listdir -> keeps SHARDBEE_HOME
    monkeypatch.setenv("SHARDBEE_HOME", str(env_home))
    with monkeypatch.context() as mp:
        mp.setattr(os, "listdir", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
        assert resolve_state_dir(None, None) == env_home

    # 4. No flags/env: default if dir exists (even empty, while xdg exists)
    monkeypatch.delenv("SHARDBEE_HOME", raising=False)
    assert resolve_state_dir(None, None) == isolated_lookup["default"]

    # Default missing, xdg exists -> falls back to xdg
    isolated_lookup["default"].rmdir()
    assert resolve_state_dir(None, None) == isolated_lookup["xdg_seedbox"]

    # Neither exists -> reports standard path
    isolated_lookup["xdg_seedbox"].rmdir()
    assert resolve_state_dir(None, None) == isolated_lookup["default"]


def test_lookup_messages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_lookup: dict[str, Path],
) -> None:
    # 1. Permission denied
    perm_dir = tmp_path / "perm"
    perm_file = _write_raw_status(perm_dir, _sample_file_payload())
    orig_open = Path.open

    def _deny_status(self: Path, *a: Any, **kw: Any) -> Any:
        if self == perm_file:
            raise PermissionError("denied")
        return orig_open(self, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "open", _deny_status)
        rc = cli_mod.main(["seedbox", "status", "--state-dir", str(perm_dir)])
        cap = capsys.readouterr()
        expected = (
            f"Can't read {perm_file}. Run with sudo (sudo shardbee seedbox status) "
            "or pass --state-dir."
        )
        assert rc == 1 and cap.out == "" and cap.err == f"error: {expected}\n"

        rc_j = cli_mod.main(["seedbox", "status", "--state-dir", str(perm_dir), "--json"])
        cap_j = capsys.readouterr()
        assert rc_j == 1 and cap_j.err == ""
        assert json.loads(cap_j.out)["message"] == expected

    # 2. Directory exists, no status.json
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    rc2 = cli_mod.main(["seedbox", "status", "--state-dir", str(empty_dir)])
    cap2 = capsys.readouterr()
    expected2 = (
        f"No status yet at {empty_dir / SEEDBOX_STATUS_FILENAME}. "
        "The seedbox is starting, offline, or running an older version: restart it after upgrading."
    )
    assert rc2 == 1 and cap2.out == "" and cap2.err == f"error: {expected2}\n"

    # 3. No state directory
    missing_dir = tmp_path / "missing_dir"
    rc3 = cli_mod.main(["seedbox", "status", "--state-dir", str(missing_dir)])
    cap3 = capsys.readouterr()
    assert rc3 == 1 and cap3.out == ""
    assert cap3.err == f"error: No seedbox found at {missing_dir}. Pass --state-dir.\n"

    # 4. Bad JSON
    bad_dir = tmp_path / "bad_dir"
    bad_dir.mkdir()
    bad_file = bad_dir / SEEDBOX_STATUS_FILENAME
    bad_file.write_text("{broken", encoding="utf-8")
    rc4 = cli_mod.main(["seedbox", "status", "--state-dir", str(bad_dir)])
    cap4 = capsys.readouterr()
    assert rc4 == 1 and cap4.out == ""
    assert cap4.err == f"error: Status file at {bad_file} isn't readable by this version.\n"


def test_permission_error_never_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_lookup: dict[str, Path],
) -> None:
    # Populate xdg_seedbox with a valid status file; default dir exists but raises PermissionError
    _write_raw_status(isolated_lookup["xdg_seedbox"], _sample_file_payload())
    default_dir = isolated_lookup["default"]
    default_dir.mkdir()
    default_file = default_dir / SEEDBOX_STATUS_FILENAME

    # Case A: open() on default status.json raises PermissionError
    orig_open = Path.open

    def _deny_open(self: Path, *a: Any, **kw: Any) -> Any:
        if self == default_file:
            raise PermissionError("denied")
        return orig_open(self, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "open", _deny_open)
        rc = cli_mod.main(["seedbox", "status"])
        cap = capsys.readouterr()
        assert rc == 1
        assert f"Can't read {default_file}." in cap.err

    # Case B: os.stat(default_dir) itself raises PermissionError -> still no fallback
    orig_stat = os.stat

    def _deny_stat(path: Any, *a: Any, **kw: Any) -> Any:
        if Path(path) == default_dir:
            raise PermissionError("denied")
        return orig_stat(path, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(os, "stat", _deny_stat)
        assert resolve_state_dir(None, None) == default_dir


def test_non_enoent_oserror_on_default_dir_does_not_fall_back(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_lookup: dict[str, Path],
) -> None:
    _write_raw_status(isolated_lookup["xdg_seedbox"], _sample_file_payload())
    default_dir = isolated_lookup["default"]
    default_file = default_dir / SEEDBOX_STATUS_FILENAME
    orig_stat, orig_open = os.stat, Path.open

    def _io_stat(path: Any, *a: Any, **kw: Any) -> Any:
        if Path(path) == default_dir:
            raise OSError(errno.EIO, "I/O error")
        return orig_stat(path, *a, **kw)

    def _io_open(self: Path, *a: Any, **kw: Any) -> Any:
        if self == default_file:
            raise OSError(errno.EIO, "I/O error")
        return orig_open(self, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(os, "stat", _io_stat)
        mp.setattr(Path, "open", _io_open)
        assert resolve_state_dir(None, None) == default_dir
        rc = cli_mod.main(["seedbox", "status"])
        cap = capsys.readouterr()
        assert rc == 1
        assert cap.out == ""
        assert cap.err == f"error: Status file at {default_file} isn't readable by this version.\n"


def test_huge_integers_report_unreadable_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    huge = 10**400
    for name, payload in (
        ("updated_at", {**_sample_file_payload(), "updated_at": huge}),
        ("completed_bytes", _sample_file_payload(models=[_model_entry(completed_bytes=huge)])),
    ):
        sd = tmp_path / name
        sf = _write_raw_status(sd, payload)
        expected = f"Status file at {sf} isn't readable by this version."

        rc = cli_mod.main(["seedbox", "status", "--state-dir", str(sd)])
        cap = capsys.readouterr()
        assert rc == 1 and cap.out == "" and cap.err == f"error: {expected}\n"

        rc_j = cli_mod.main(["seedbox", "status", "--state-dir", str(sd), "--json"])
        cap_j = capsys.readouterr()
        assert rc_j == 1 and cap_j.err == ""
        obj = json.loads(cap_j.out)
        assert obj["health"] == "error" and obj["message"] == expected


@pytest.mark.parametrize(
    "raw_content",
    [
        b"{bad json",
        b"\xff\xfe\xfd",
        b"[]",
        json.dumps(
            {**_sample_file_payload(), "schema": "shardbee.seedbox.status_file.v99"}
        ).encode(),
        json.dumps(_sample_file_payload(models=[_model_entry(repo=None)])).encode(),
        json.dumps(
            _sample_file_payload(models=[_model_entry(download_bytes_per_s="fast")])
        ).encode(),
        json.dumps(_sample_file_payload(models=[_model_entry(download_bytes_per_s=True)])).encode(),
        b'{"schema":"shardbee.seedbox.status_file.v1","running":true,"pid":1,"updated_at":NaN,"stopped_at":null,"models":[]}',
        b'{"schema":"shardbee.seedbox.status_file.v1","running":true,"pid":1,"updated_at":Infinity,"stopped_at":null,"models":[]}',
        json.dumps({**_sample_file_payload(), "updated_at": True}).encode(),
        json.dumps({**_sample_file_payload(), "stopped_at": "never"}).encode(),
        json.dumps({**_sample_file_payload(), "stopped_at": False}).encode(),
        b'{"schema":"shardbee.seedbox.status_file.v1","running":true,"pid":1,"updated_at":1798000000.0,"stopped_at":NaN,"models":[]}',
        json.dumps({k: v for k, v in _sample_file_payload().items() if k != "stopped_at"}).encode(),
        json.dumps(
            _sample_file_payload(
                models=[{k: v for k, v in _model_entry().items() if k != "pinned"}]
            )
        ).encode(),
        ("[" * 5000 + "]" * 5000).encode(),
    ],
)
def test_malformed_files_report_unreadable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], raw_content: bytes
) -> None:
    sd = tmp_path / "bad"
    sd.mkdir()
    sf = sd / SEEDBOX_STATUS_FILENAME
    sf.write_bytes(raw_content)

    rc = cli_mod.main(["seedbox", "status", "--state-dir", str(sd)])
    cap = capsys.readouterr()
    assert rc == 1
    assert cap.out == ""
    assert cap.err == f"error: Status file at {sf} isn't readable by this version.\n"


def test_unknown_extra_keys_ignored_and_not_forwarded(tmp_path: Path) -> None:
    sd = tmp_path / "extra"
    payload = _sample_file_payload(models=[{**_model_entry(), "future_field": "ignored"}])
    payload["extra_top"] = 123
    _write_raw_status(sd, payload)
    report = build_report(state_dir=sd, now=payload["updated_at"] + 2.0)
    assert report["health"] == "running"
    assert "extra_top" not in report
    assert "future_field" not in report["models"][0]


# ---------------------------------------------------------------------------
# Group H: Freshness
# ---------------------------------------------------------------------------


def test_health_every_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    base_now = 1_798_001_000.0

    # Clean stop using stopped_at
    p_stop = _sample_file_payload(
        running=False, updated_at=base_now - 1000, stopped_at=base_now - 720, pid=1234
    )
    assert evaluate_health(p_stop, base_now) == ("offline", "stopped 12m ago", 1000, 1234)

    # Clean stop with stopped_at=None falls back to updated_at
    p_stop_null = _sample_file_payload(
        running=False, updated_at=base_now - 180, stopped_at=None, pid=1234
    )
    assert evaluate_health(p_stop_null, base_now) == ("offline", "stopped 3m ago", 180, 1234)

    # Running at 30 s boundary and small negative age clamped to 0
    assert evaluate_health(
        _sample_file_payload(updated_at=base_now - 30.0, pid=1234), base_now
    ) == (
        "running",
        None,
        30,
        1234,
    )
    assert evaluate_health(_sample_file_payload(updated_at=base_now + 5.0, pid=1234), base_now) == (
        "running",
        None,
        0,
        1234,
    )
    assert evaluate_health(
        _sample_file_payload(updated_at=base_now + 60.0, pid=1234), base_now
    ) == (
        "running",
        None,
        0,
        1234,
    )

    # Clock skew (< -60 s)
    assert evaluate_health(
        _sample_file_payload(updated_at=base_now + 60.1, pid=1234), base_now
    ) == (
        "stale",
        "clock skew, last update is in the future",
        0,
        1234,
    )

    # Older than 30 s: PID gone -> offline
    old_payload = _sample_file_payload(updated_at=base_now - 720.0, pid=4242)
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda _p, _s: (_ for _ in ()).throw(ProcessLookupError()))
        assert evaluate_health(old_payload, base_now) == (
            "offline",
            "stopped unexpectedly, last update 12m ago",
            720,
            4242,
        )

    # Older than 30 s: PID alive -> stale
    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", lambda _p, _s: None)
        assert evaluate_health(old_payload, base_now) == (
            "stale",
            "service not updating for 12m",
            720,
            4242,
        )

    # Older than 30 s: PermissionError / OverflowError -> stale
    for exc in (PermissionError(), OverflowError()):
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", lambda _p, _s, e=exc: (_ for _ in ()).throw(e))
            assert evaluate_health(old_payload, base_now) == (
                "stale",
                "service not updating for 12m",
                720,
                4242,
            )

    # Invalid PIDs: never call os.kill, report stale and pid=None
    kill_called = False

    def _fail_kill(_p: int, _s: int) -> None:
        nonlocal kill_called
        kill_called = True

    with monkeypatch.context() as mp:
        mp.setattr(os, "kill", _fail_kill)
        for bad_pid in (0, -1, True, False, "1234", 12.5):
            p_bad = {**_sample_file_payload(updated_at=base_now - 180.0), "pid": bad_pid}
            assert evaluate_health(p_bad, base_now) == (
                "stale",
                "service not updating for 3m",
                180,
                None,
            )
    assert kill_called is False


def test_offline_and_stale_mask_live_values(tmp_path: Path) -> None:
    now = 1_798_001_000.0
    for label, payload in (
        ("offline", _sample_file_payload(running=False, updated_at=now - 100, stopped_at=now - 60)),
        ("stale", _sample_file_payload(running=True, updated_at=now + 120)),
    ):
        sd = tmp_path / label
        _write_raw_status(sd, payload)
        report = build_report(state_dir=sd, now=now)
        assert report["health"] == label
        m = report["models"][0]
        assert m["download_bytes_per_s"] is None
        assert m["upload_bytes_per_s"] is None
        assert m["peers"] is None
        assert m["eta_seconds"] is None
        assert m["completed_bytes"] == 312_400_000_000
        assert m["percent"] == 42.0
        table = render_table(report)
        assert "down — · up —" in table


# ---------------------------------------------------------------------------
# Group I: Output
# ---------------------------------------------------------------------------


def test_names_disambiguated_before_filter(tmp_path: Path) -> None:
    now = 1_798_000_010.0
    models = [
        _model_entry(repo="org/solo", revision="1111aaaa9999", btih="1" * 40, swarm_key="s1"),
        _model_entry(
            repo="org/dup", revision="2222bbbb0001", btih="22222222" + "0" * 32, swarm_key="s2"
        ),
        _model_entry(
            repo="org/dup", revision="2222bbbb9999", btih="33333333" + "0" * 32, swarm_key="s3"
        ),
        _model_entry(
            repo="org/dup", revision="4444cccc1111", btih="44444444" + "0" * 32, swarm_key="s4"
        ),
        _model_entry(
            repo="org/dup@4444cccc",
            revision="9999dddd0000",
            btih="55555555" + "0" * 32,
            swarm_key="s5",
        ),
    ]
    sd = tmp_path / "names"
    _write_raw_status(sd, _sample_file_payload(models=models, updated_at=now - 2))

    unfiltered = build_report(state_dir=sd, now=now)
    names_all = {m["swarm_key"]: m["name"] for m in unfiltered["models"]}
    assert names_all == {
        "s1": "org/solo",
        "s2": "org/dup@2222bbbb [22222222]",
        "s3": "org/dup@2222bbbb [33333333]",
        "s4": "org/dup@4444cccc [44444444]",
        "s5": "org/dup@4444cccc [55555555]",
    }

    # Filtering to "@4444" excludes s4 (the colliding sibling); s5 must still keep its btih suffix
    filtered = build_report(state_dir=sd, status_filter="@4444", now=now)
    assert {m["swarm_key"]: m["name"] for m in filtered["models"]} == {
        "s5": "org/dup@4444cccc [55555555]",
    }


def test_filter_matches_repo_only(tmp_path: Path) -> None:
    now = 1_798_000_010.0
    m = _model_entry(
        repo="org/llama-8b",
        revision="70b000001234",
        btih="70b" + "a" * 37,
        btmh="70b" + "b" * 61,
        swarm_key="70b" + "b" * 61,
    )
    sd = tmp_path / "flt"
    _write_raw_status(sd, _sample_file_payload(models=[m], updated_at=now - 1))

    no_hit = build_report(state_dir=sd, status_filter="70b", now=now)
    assert no_hit["models"] == []
    assert no_hit["total_models"] == 1
    assert no_hit["message"] == 'No models matching "70b" (1 model).'

    hit = build_report(state_dir=sd, status_filter="LLAMA", now=now)
    assert len(hit["models"]) == 1
    assert hit["message"] is None


def test_sort_groups(tmp_path: Path) -> None:
    now = 1_798_000_010.0
    all_states = [
        ("seeding", "org/z-seed", "k01"),
        ("finished", "org/a-fin", "k02"),
        ("unknown", "org/u-unk", "k03"),
        ("not loaded", "org/n-unloaded", "k04"),
        ("removing", "org/r-rem", "k05"),
        ("paused", "org/p-pause", "k06"),
        ("allocating", "org/a-alloc", "k07"),
        ("metadata", "org/m-meta", "k08"),
        ("queued", "org/q-queue", "k09"),
        ("checking", "org/c-check", "k10"),
        ("downloading", "org/d-down", "k11"),
        ("broken", "org/b-broken", "k12"),
        ("error", "org/e-err", "k13"),
    ]
    models = [_model_entry(state=s, repo=r, swarm_key=k) for s, r, k in all_states]
    sd = tmp_path / "sort"
    _write_raw_status(sd, _sample_file_payload(models=models, updated_at=now - 1))
    report = build_report(state_dir=sd, now=now)
    ordered = [(m["state"], m["name"]) for m in report["models"]]
    assert ordered == [
        ("broken", "org/b-broken"),
        ("error", "org/e-err"),
        ("downloading", "org/d-down"),
        ("allocating", "org/a-alloc"),
        ("checking", "org/c-check"),
        ("metadata", "org/m-meta"),
        ("queued", "org/q-queue"),
        ("not loaded", "org/n-unloaded"),
        ("paused", "org/p-pause"),
        ("removing", "org/r-rem"),
        ("unknown", "org/u-unk"),
        ("finished", "org/a-fin"),
        ("seeding", "org/z-seed"),
    ]


def test_table_footer_and_empty_messages(tmp_path: Path) -> None:
    assert format_duration(-10) == "0s"
    assert format_duration(45) == "45s"
    assert format_duration(720) == "12m"
    assert format_duration(5117) == "1h 25m"
    assert format_duration(3 * 3600 + 14 * 60) == "3h 14m"
    assert format_duration(2 * 86400 + 5 * 3600) == "2d 5h"
    assert format_rate(None) == "—"
    assert format_rate(0) == "0.0 KB/s"
    assert format_rate(99_999) == "100.0 KB/s"
    assert format_rate(100_000) == "0.1 MB/s"

    now = 1_798_000_004.0
    models = [
        _model_entry(
            repo="org/model-a-with-a-very-long-name-that-must-not-be-truncated",
            swarm_key="k1",
            state="downloading",
            completed_bytes=312_400_000_000,
            total_bytes=743_200_000_000,
            percent=42.0,
            download_bytes_per_s=84_200_000,
            upload_bytes_per_s=1_100_000,
            peers=14,
            eta_seconds=5117,
        ),
        _model_entry(
            repo="org/model-b",
            swarm_key="k2",
            state="checking",
            engine_state="checking_files",
            check_percent=37.9,
            completed_bytes=120_000_000_000,
            total_bytes=410_000_000_000,
            percent=29.2,
            download_bytes_per_s=0,
            upload_bytes_per_s=0,
            peers=0,
            eta_seconds=None,
        ),
        _model_entry(
            repo="org/model-c",
            swarm_key="k3",
            state="paused",
            engine_state=None,
            completed_bytes=None,
            total_bytes=88_000_000_000,
            percent=None,
            download_bytes_per_s=None,
            upload_bytes_per_s=None,
            peers=None,
            eta_seconds=None,
        ),
        _model_entry(
            repo="org/model-d",
            swarm_key="k4",
            state="finished",
            engine_state="finished",
            completed_bytes=81_200_000_000,
            total_bytes=81_200_000_000,
            percent=100.0,
            download_bytes_per_s=0,
            upload_bytes_per_s=12_700_000,
            peers=8,
            eta_seconds=None,
        ),
    ]
    sd = tmp_path / "tbl"
    _write_raw_status(sd, _sample_file_payload(models=models, updated_at=now - 4))
    text = render_table(build_report(state_dir=sd, now=now))
    lines = text.splitlines()

    assert lines[0] == "Seedbox running · updated 4s ago"
    assert lines[1] == ""
    assert lines[-2] == ""
    assert lines[-1] == "4 models · down 84.2 MB/s · up 13.8 MB/s"
    for ln in lines:
        assert ln == ln.rstrip()

    hdr = lines[2]
    for col in ("MODEL", "STATE", "DONE / TOTAL", "%", "DOWN", "UP", "PEERS", "ETA"):
        assert col in hdr
    # Full long name preserved without truncation
    assert "org/model-a-with-a-very-long-name-that-must-not-be-truncated" in lines[3]
    assert "1h 25m" in lines[3]
    assert "checking 37%" in lines[4]
    assert "— / 88.0 GB" in lines[5]
    assert "100.0%" in lines[6] and "12.7 MB/s" in lines[6]

    # Single model footer uses singular "1 model"
    one = render_table(build_report(state_dir=sd, status_filter="model-c", now=now))
    assert one.splitlines()[-1] == "1 model · down — · up —"

    # Empty store -> "No models yet."
    sd_empty = tmp_path / "empty_models"
    _write_raw_status(sd_empty, _sample_file_payload(models=[], updated_at=now - 4))
    assert render_table(build_report(state_dir=sd_empty, now=now)) == (
        "Seedbox running · updated 4s ago\n\nNo models yet."
    )

    # No match -> plural and singular
    no_match = render_table(build_report(state_dir=sd, status_filter="glm", now=now))
    assert no_match == 'Seedbox running · updated 4s ago\n\nNo models matching "glm" (4 models).'


def test_json_schema_keys_order_and_error_object(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = 1_798_000_010.0
    sd = tmp_path / "json_ok"
    _write_raw_status(
        sd,
        _sample_file_payload(
            models=[_model_entry(swarm_key="k1"), _model_entry(repo="org/model-b", swarm_key="k2")],
            updated_at=now - 4,
        ),
    )
    report = build_report(state_dir=sd, now=now)
    assert report["schema"] == SEEDBOX_STATUS_SCHEMA
    assert list(report.keys()) == [
        "schema",
        "health",
        "message",
        "age_seconds",
        "updated_at",
        "stopped_at",
        "pid",
        "state_dir",
        "filter",
        "total_models",
        "models",
    ]
    assert list(report["models"][0].keys()) == [
        "name",
        "repo",
        "revision",
        "swarm_key",
        "btih",
        "btmh",
        "state",
        "engine_state",
        "error",
        "completed_bytes",
        "total_bytes",
        "percent",
        "check_percent",
        "download_bytes_per_s",
        "upload_bytes_per_s",
        "peers",
        "eta_seconds",
        "pinned",
    ]

    # Running with no-match filter sets message
    nomatch = build_report(state_dir=sd, status_filter="glm", now=now)
    assert nomatch["health"] == "running"
    assert nomatch["message"] == 'No models matching "glm" (2 models).'
    assert nomatch["total_models"] == 2
    assert nomatch["models"] == []

    # Error object printed to stdout with indent=2, nothing on stderr
    missing = tmp_path / "missing_json"
    rc = cli_mod.main(["seedbox", "status", "glm", "--state-dir", str(missing), "--json"])
    cap = capsys.readouterr()
    assert rc == 1
    assert cap.err == ""
    err_obj = json.loads(cap.out)
    assert list(err_obj.keys()) == list(report.keys())
    assert err_obj == {
        "schema": SEEDBOX_STATUS_SCHEMA,
        "health": "error",
        "message": f"No seedbox found at {missing}. Pass --state-dir.",
        "age_seconds": None,
        "updated_at": None,
        "stopped_at": None,
        "pid": None,
        "state_dir": str(missing),
        "filter": "glm",
        "total_models": 0,
        "models": [],
    }


def test_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], isolated_lookup: dict[str, Path]
) -> None:
    now = time.time()
    sd_run = tmp_path / "run"
    _write_raw_status(sd_run, _sample_file_payload(updated_at=now))
    assert cli_mod.main(["seedbox", "status", "--state-dir", str(sd_run)]) == 0
    assert cli_mod.main(["seedbox", "status", "nomatch", "--state-dir", str(sd_run)]) == 0

    sd_empty = tmp_path / "empty_models"
    _write_raw_status(sd_empty, _sample_file_payload(models=[], updated_at=now))
    assert cli_mod.main(["seedbox", "status", "--state-dir", str(sd_empty)]) == 0

    sd_off = tmp_path / "off"
    _write_raw_status(
        sd_off, _sample_file_payload(running=False, updated_at=now - 10, stopped_at=now - 5)
    )
    assert cli_mod.main(["seedbox", "status", "--state-dir", str(sd_off)]) == 1
    assert cli_mod.main(["seedbox", "status", "--state-dir", str(sd_off), "--json"]) == 1

    sd_stale = tmp_path / "stale"
    _write_raw_status(sd_stale, _sample_file_payload(running=True, updated_at=now + 120))
    assert cli_mod.main(["seedbox", "status", "--state-dir", str(sd_stale)]) == 1

    assert cli_mod.main(["seedbox", "status", "--state-dir", str(tmp_path / "nope")]) == 1
    assert cli_mod.main(["seedbox", "--max-disk", "1GB", "status", "--state-dir", str(sd_run)]) == 2
    capsys.readouterr()


# ---------------------------------------------------------------------------
# Group J: Reader isolation
# ---------------------------------------------------------------------------


def test_reader_touches_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_lookup: dict[str, Path],
) -> None:
    sd = tmp_path / "state"
    sd.mkdir()
    _write_raw_status(sd, _sample_file_payload())
    (sd / "seedbox.lock").write_text("1234\n", encoding="utf-8")
    (sd / "seedbox.sqlite3").write_bytes(b"sqlite-placeholder")
    (sd / "resume").mkdir()
    (sd / "resume" / "x.fastresume").write_bytes(b"resume-bytes")

    def _snapshot_tree(root: Path) -> dict[str, tuple[bytes, int]]:
        out: dict[str, tuple[bytes, int]] = {}
        for p in sorted(root.rglob("*")):
            if p.is_file():
                out[str(p.relative_to(root))] = (p.read_bytes(), p.stat().st_mtime_ns)
        return out

    before = _snapshot_tree(sd)

    def _forbid(name: str) -> Any:
        def _boom(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError(f"reader must not call {name}")

        return _boom

    orig_builtin_open = builtins.open
    orig_io_open = io.open
    orig_os_open = os.open
    orig_os_stat = os.stat
    orig_os_lstat = os.lstat

    def _guard_path(path: Any, label: str) -> None:
        s = os.fspath(path) if isinstance(path, (str, bytes, os.PathLike)) else ""
        s_str = s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
        if "seedbox.lock" in s_str or "seedbox.sqlite3" in s_str:
            raise AssertionError(f"reader must not {label} {s_str}")

    def _guarded_open(file: Any, *a: Any, **kw: Any) -> Any:
        _guard_path(file, "open")
        return orig_builtin_open(file, *a, **kw)

    def _guarded_io_open(file: Any, *a: Any, **kw: Any) -> Any:
        _guard_path(file, "io.open")
        return orig_io_open(file, *a, **kw)

    def _guarded_os_open(path: Any, *a: Any, **kw: Any) -> int:
        _guard_path(path, "os.open")
        return orig_os_open(path, *a, **kw)

    def _guarded_stat(path: Any, *a: Any, **kw: Any) -> os.stat_result:
        _guard_path(path, "stat")
        return orig_os_stat(path, *a, **kw)

    def _guarded_lstat(path: Any, *a: Any, **kw: Any) -> os.stat_result:
        _guard_path(path, "lstat")
        return orig_os_lstat(path, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(seedbox_mod, "Seedbox", _forbid("Seedbox"))
        mp.setattr(cli_mod, "Seedbox", _forbid("cli.Seedbox"))
        mp.setattr(engine_mod, "LibtorrentEngine", _forbid("LibtorrentEngine"))
        mp.setattr(fcntl, "flock", _forbid("fcntl.flock"))
        mp.setattr(sqlite3, "connect", _forbid("sqlite3.connect"))
        mp.setattr(socket, "socket", _forbid("socket.socket"))
        mp.setattr(os, "mkdir", _forbid("os.mkdir"))
        mp.setattr(Path, "mkdir", _forbid("Path.mkdir"))
        mp.setattr(builtins, "open", _guarded_open)
        mp.setattr(io, "open", _guarded_io_open)
        mp.setattr(os, "open", _guarded_os_open)
        mp.setattr(os, "stat", _guarded_stat)
        mp.setattr(os, "lstat", _guarded_lstat)

        assert cli_mod.main(["seedbox", "status", "--state-dir", str(sd)]) == 0
        assert cli_mod.main(["seedbox", "status", "--state-dir", str(sd), "--json"]) == 0
        mp.setenv("SHARDBEE_HOME", str(sd))
        assert cli_mod.main(["seedbox", "status"]) == 0
        capsys.readouterr()

    after = _snapshot_tree(sd)
    assert after == before


def test_module_import_does_not_load_libtorrent(tmp_path: Path) -> None:
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    env = {
        "HOME": str(empty_home),
        "TMPDIR": str(empty_home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(REPO_ROOT / "src"),
    }
    code = (
        "import sys, shardbee.seedbox_status\n"
        "forbidden = ('libtorrent', 'shardbee.engine', 'shardbee.seedbox', 'shardbee.cli')\n"
        "loaded = [m for m in forbidden if m in sys.modules]\n"
        "assert not loaded, f'unexpected modules loaded: {loaded}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


# ---------------------------------------------------------------------------
# Group K: End to end
# ---------------------------------------------------------------------------


@pytest.mark.timeout(60)
def test_e2e_service_publishes_and_cli_reads(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    src_dir = tmp_path / "src"
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    cli_home = tmp_path / "cli_home"
    hdd_dir.mkdir()
    cli_home.mkdir()

    files = {"config.json": b'{"e2e":true}\n', "weights.safetensors": b"E" * 32_768}
    expected_bytes = sum(len(v) for v in files.values())

    cli_env = {
        "HOME": str(cli_home),
        "TMPDIR": str(cli_home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(REPO_ROOT / "src"),
        "SHARDBEE_NO_DEFAULT_RELAYS": "1",
    }

    def _run_cli(*extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "shardbee.cli",
                "seedbox",
                "status",
                "--state-dir",
                str(ssd_dir),
                *extra,
            ],
            env=cli_env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    async def _run(tracker: FakeTracker) -> None:
        async with FakeRelay() as relay:
            ev, _b, raw, rev, _btih, btmh = _make_hybrid_release(
                kp, "org/e2e-model", files, trackers=[tracker.announce_url]
            )
            _stage_hybrid_files(src_dir, rev, files)
            relay.inject_event(ev)

            src_eng = LibtorrentEngine(_LOOPBACK_SESSION_CFG)
            src_eng.start()
            try:
                k_src = src_eng.add_torrent(raw, src_dir, trackers=[tracker.announce_url])
                await src_eng.wait_complete(k_src, timeout=15.0)
                async with (
                    _loopback_seedbox(
                        hdd_dir,
                        ssd_dir,
                        relays=(relay.url,),
                        publishers=(kp.pubkey_hex,),
                        trackers=(tracker.announce_url,),
                        peer_hints={btmh: ("127.0.0.1", src_eng.listen_port)},
                        status_interval_s=0.05,
                    ) as sb,
                    publish_status(sb, sb.config.state_dir, sb.config.status_interval_s),
                ):
                    lock_path = ssd_dir / "seedbox.lock"
                    lock_before = (lock_path.read_bytes(), lock_path.stat().st_mtime_ns)

                    await sb.poll_once()
                    assert sb.engine is not None
                    await sb.engine.wait_complete(btmh, timeout=20.0)

                    # Wait until status.json reflects the completed model
                    status_path = ssd_dir / SEEDBOX_STATUS_FILENAME
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        if status_path.is_file():
                            snap = json.loads(status_path.read_text(encoding="utf-8"))
                            if (
                                snap["models"]
                                and snap["models"][0]["completed_bytes"] == expected_bytes
                            ):
                                break
                        await asyncio.sleep(0.05)

                    proc_json = await asyncio.to_thread(_run_cli, "--json")
                    assert proc_json.returncode == 0, proc_json.stderr
                    data = json.loads(proc_json.stdout)
                    assert data["health"] == "running"
                    assert len(data["models"]) == 1
                    m = data["models"][0]
                    assert m["repo"] == "org/e2e-model"
                    assert m["completed_bytes"] == expected_bytes
                    assert m["total_bytes"] == expected_bytes
                    assert m["percent"] == 100.0
                    assert m["state"] in ("finished", "seeding")

                    proc_human = await asyncio.to_thread(_run_cli)
                    assert proc_human.returncode == 0, proc_human.stderr
                    assert "Seedbox running" in proc_human.stdout
                    assert "org/e2e-model" in proc_human.stdout

                    # Lock file untouched by CLI reads
                    assert (lock_path.read_bytes(), lock_path.stat().st_mtime_ns) == lock_before
            finally:
                src_eng.stop()

        # After clean stop, CLI says OFFLINE and exits 1
        proc_off = await asyncio.to_thread(_run_cli)
        assert proc_off.returncode == 1
        assert "Seedbox OFFLINE" in proc_off.stdout

        proc_off_json = await asyncio.to_thread(_run_cli, "--json")
        assert proc_off_json.returncode == 1
        off_data = json.loads(proc_off_json.stdout)
        assert off_data["health"] == "offline"
        assert off_data["models"][0]["download_bytes_per_s"] is None
        assert off_data["models"][0]["peers"] is None

    with FakeTracker() as tracker:
        asyncio.run(_run(tracker))
