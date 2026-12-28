"""Seedbox status file publisher and read-only CLI reader (stdlib + shardbee.constants only)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import os
import stat
import tempfile
import threading
import time
from collections import Counter
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee.constants import (
    DEFAULT_SEEDBOX_STATE_DIR,
    DEFAULT_SEEDBOX_STATUS_INTERVAL_S,
    SEEDBOX_STATUS_FILE_SCHEMA,
    SEEDBOX_STATUS_FILENAME,
    SEEDBOX_STATUS_SCHEMA,
    SEEDBOX_STATUS_STALE_S,
    get_paths,
)

_LOG = logging.getLogger(__name__)
STOP_WAIT_S, MARKER_WAIT_S = 5.0, 2.0
_EWMA_TAU_S, _EWMA_RESET_DT_S = 20.0, 60.0
_ETA_MIN_RATE_BPS, _ETA_MAX_SECONDS = 65_536, 2_592_000
_MARKER_FILES = frozenset({SEEDBOX_STATUS_FILENAME, "seedbox.lock", "seedbox.sqlite3"})
_STORED_NON_ACTIVE = {"evicting": "removing", "broken": "broken", "paused_revoked": "paused"}
_ENGINE_STATES = {
    "queued_for_checking": "queued",
    "checking_files": "checking",
    "checking_resume_data": "checking",
    "downloading_metadata": "metadata",
    "downloading": "downloading",
    "finished": "finished",
    "seeding": "seeding",
    "allocating": "allocating",
}
_SORT_GROUPS = {
    s: g
    for g, states in (
        (1, ("error", "broken")),
        (2, ("downloading",)),
        (3, ("checking", "queued", "metadata", "allocating")),
        (4, ("paused", "removing", "not loaded", "unknown")),
        (5, ("finished", "seeding")),
    )
    for s in states
}
_MODEL_HEAD_KEYS = (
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
)
_LIVE_KEYS = ("download_bytes_per_s", "upload_bytes_per_s", "peers", "eta_seconds")
_MODEL_FIELD_KINDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("str", ("repo", "revision", "swarm_key", "btih", "state")),
    ("opt_str", ("btmh", "engine_state", "error")),
    ("opt_int", ("completed_bytes", "total_bytes", *_LIVE_KEYS)),
    ("opt_num", ("percent", "check_percent")),
    ("bool", ("pinned",)),
)


@dataclass
class _RateEntry:
    mono: float
    state: str
    completed_bytes: int
    avg_down: float
    avg_up: float
    samples: int


class RateTracker:
    """Time-aware EWMA over payload download and upload rates per swarm."""

    def __init__(self) -> None:
        self._entries: dict[str, _RateEntry] = {}

    def update(
        self,
        key: str,
        *,
        mono: float,
        state: str,
        completed_bytes: int,
        raw_down: int,
        raw_up: int,
    ) -> tuple[float, float, int]:
        prev = self._entries.get(key)
        dt = (mono - prev.mono) if prev is not None else 0.0
        if (
            prev is None
            or prev.state != state
            or completed_bytes < prev.completed_bytes
            or dt < 0.0
            or dt > _EWMA_RESET_DT_S
        ):
            entry = _RateEntry(mono, state, completed_bytes, float(raw_down), float(raw_up), 1)
        else:
            alpha = 1.0 - math.exp(-dt / _EWMA_TAU_S)
            entry = _RateEntry(
                mono,
                state,
                completed_bytes,
                prev.avg_down + alpha * (raw_down - prev.avg_down),
                prev.avg_up + alpha * (raw_up - prev.avg_up),
                prev.samples + 1,
            )
        self._entries[key] = entry
        return entry.avg_down, entry.avg_up, entry.samples

    def retain(self, keys: set[str]) -> None:
        for k in list(self._entries):
            if k not in keys:
                del self._entries[k]


def _classify_state(
    stored_state: str, eng: Any
) -> tuple[str, str | None, str | None, float | None, bool]:
    eng_state = str(eng.state).rsplit(".", 1)[-1] if eng is not None else None
    raw_err = getattr(eng, "error", "") if eng is not None else ""
    err = str(raw_err) if raw_err else None
    if stored_state != "active":
        return _STORED_NON_ACTIVE.get(stored_state, "unknown"), eng_state, err, None, False
    if eng is None:
        return "not loaded", None, None, None, False
    if err:
        return "error", eng_state, err, None, True
    if bool(eng.is_paused):
        return "paused", eng_state, err, None, True
    state = _ENGINE_STATES.get(eng_state or "", "unknown")
    check_pct: float | None = None
    if eng_state == "checking_files":
        prog = float(eng.progress)
        prog = 0.0 if not math.isfinite(prog) else max(0.0, min(1.0, prog))
        check_pct = int(prog * 1000) / 10
    return state, eng_state, err, check_pct, True


def _compute_eta(
    state: str, remaining: int, samples: int, raw_down: int, avg_down: float
) -> int | None:
    if (
        state != "downloading"
        or remaining <= 0
        or samples < 3
        or raw_down <= 0
        or avg_down < _ETA_MIN_RATE_BPS
    ):
        return None
    eta = math.ceil(remaining / avg_down)
    return eta if eta <= _ETA_MAX_SECONDS else None


def build_models(
    rows: Iterable[dict[str, Any]], tracker: RateTracker, mono: float
) -> list[dict[str, Any]]:
    models: list[dict[str, Any]] = []
    active_keys: set[str] = set()
    for row in rows:
        key, eng = str(row["swarm_key"]), row.get("engine")
        state, eng_state, err, check_pct, is_live = _classify_state(str(row["state"]), eng)
        stored_total = int(row["total_wanted"])
        if eng is not None:
            eng_total = int(eng.total_wanted)
            total_bytes = eng_total if eng_total > 0 else stored_total
            raw_done = getattr(eng, "total_wanted_done", None)
            done = max(
                0, min(int(eng.total_done if raw_done is None else raw_done), max(0, total_bytes))
            )
            pct: float | None = (done * 1000 // total_bytes) / 10 if total_bytes > 0 else None
        else:
            total_bytes, done, pct = stored_total, None, None

        if is_live and done is not None:
            rd_p, ru_p = (
                getattr(eng, "download_payload_rate", None),
                getattr(eng, "upload_payload_rate", None),
            )
            raw_down = max(0, int(eng.download_rate if rd_p is None else rd_p))
            raw_up = max(0, int(eng.upload_rate if ru_p is None else ru_p))
            avg_d, avg_u, samples = tracker.update(
                key,
                mono=mono,
                state=state,
                completed_bytes=done,
                raw_down=raw_down,
                raw_up=raw_up,
            )
            down_bps, up_bps, peers = round(avg_d), round(avg_u), int(eng.num_peers)
            eta = _compute_eta(state, max(0, total_bytes - done), samples, raw_down, avg_d)
            active_keys.add(key)
        else:
            down_bps = up_bps = peers = eta = None

        models.append(
            {
                "repo": str(row["repo"]),
                "revision": str(row["revision"]),
                "swarm_key": key,
                "btih": str(row["btih"]),
                "btmh": str(row["btmh"]) or None,
                "state": state,
                "engine_state": eng_state,
                "error": err,
                "completed_bytes": done,
                "total_bytes": total_bytes,
                "percent": pct,
                "check_percent": check_pct,
                "download_bytes_per_s": down_bps,
                "upload_bytes_per_s": up_bps,
                "peers": peers,
                "eta_seconds": eta,
                "pinned": bool(row["pinned"]),
            }
        )
    tracker.retain(active_keys)
    return models


def make_payload(models: list[dict[str, Any]], sampled_at: float) -> dict[str, Any]:
    return {
        "schema": SEEDBOX_STATUS_FILE_SCHEMA,
        "running": True,
        "pid": os.getpid(),
        "updated_at": round(float(sampled_at), 3),
        "stopped_at": None,
        "models": models,
    }


class _PublishGate:
    """Nothing can replace status.json once the gate is closed."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._closed = False

    def commit(self, tmp: Path, dest: Path) -> bool:
        with self._lock:
            if self._closed:
                return False
            os.replace(tmp, dest)
            return True

    def close(self) -> None:
        with self._lock:
            self._closed = True


def write_status_file(state_dir: Path, payload: dict[str, Any], gate: _PublishGate) -> bool:
    fd, name = tempfile.mkstemp(dir=state_dir, prefix=".status-", suffix=".tmp")
    tmp, committed = Path(name), False
    try:
        try:
            fp = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        with fp:
            os.fchmod(fp.fileno(), 0o640)
            json.dump(payload, fp)
        committed = gate.commit(tmp, state_dir / SEEDBOX_STATUS_FILENAME)
        return committed
    finally:
        if not committed:
            with contextlib.suppress(OSError):
                tmp.unlink()


@contextlib.asynccontextmanager
async def publish_status(
    sb: Any, state_dir: Path, interval_s: float = DEFAULT_SEEDBOX_STATUS_INTERVAL_S
) -> AsyncIterator[None]:
    tracker, gate, stop = RateTracker(), _PublishGate(), asyncio.Event()
    last: dict[str, Any] | None = None
    failing = False

    def _tick() -> None:  # worker thread; one at a time
        nonlocal last, failing
        try:
            sampled_at = time.time()
            models = build_models(sb.progress_rows(), tracker, time.monotonic())
            payload = make_payload(models, sampled_at)
            if write_status_file(state_dir, payload, gate):
                last = payload
            failing = False
        except Exception as exc:  # noqa: BLE001 - status must never affect the service
            if not failing:
                _LOG.warning("could not update seedbox status: %s", type(exc).__name__)
            failing = True

    def _write_marker(payload: dict[str, Any]) -> None:  # worker thread
        try:
            write_status_file(state_dir, payload, gate)
        except Exception as exc:  # noqa: BLE001 - stop marker must never disrupt shutdown
            _LOG.warning("could not write seedbox stop marker: %s", type(exc).__name__)

    async def _loop() -> None:
        while True:
            await asyncio.to_thread(_tick)
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval_s)
                return
            except TimeoutError:
                pass

    task = asyncio.create_task(_loop())
    try:
        yield
    finally:
        stop.set()
        try:
            _done, pending = await asyncio.wait({task}, timeout=STOP_WAIT_S)
            if not pending and last is not None:
                marker = {**last, "running": False, "stopped_at": round(time.time(), 3)}
                await asyncio.wait(
                    {asyncio.create_task(asyncio.to_thread(_write_marker, marker))},
                    timeout=MARKER_WAIT_S,
                )
        finally:
            gate.close()
            task.cancel()


_MAX_INT_BOUND = 1 << 63


def _is_finite_num(v: Any) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) < _MAX_INT_BOUND
    return isinstance(v, float) and math.isfinite(v)


def _check_kind(kind: str, v: Any) -> bool:
    if kind == "str":
        return isinstance(v, str)
    if kind == "bool":
        return isinstance(v, bool)
    if v is None:
        return True
    if kind == "opt_str":
        return isinstance(v, str)
    if kind == "opt_int":
        return isinstance(v, int) and not isinstance(v, bool) and abs(v) < _MAX_INT_BOUND
    return _is_finite_num(v)


def _dir_exists_or_denied(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except FileNotFoundError:
        return False
    except OSError:
        return True


def resolve_state_dir(state_dir: str | Path | None = None, home: str | Path | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir)
    if home:
        return get_paths(home).data_dir / "seedbox"
    env_home = os.environ.get("SHARDBEE_HOME")
    if env_home:
        env_path = Path(env_home)
        try:
            names = os.listdir(env_path)
        except PermissionError:
            return env_path
        except OSError:
            names = []
        return (
            env_path if any(n in _MARKER_FILES for n in names) else get_paths().data_dir / "seedbox"
        )
    default_dir = Path(DEFAULT_SEEDBOX_STATE_DIR)
    if _dir_exists_or_denied(default_dir):
        return default_dir
    xdg_dir = get_paths().data_dir / "seedbox"
    return xdg_dir if _dir_exists_or_denied(xdg_dir) else default_dir


def _validate_payload(data: Any) -> bool:
    if not isinstance(data, dict) or data.get("schema") != SEEDBOX_STATUS_FILE_SCHEMA:
        return False
    if not isinstance(data.get("running"), bool) or not _is_finite_num(data.get("updated_at")):
        return False
    if "stopped_at" not in data or (
        data["stopped_at"] is not None and not _is_finite_num(data["stopped_at"])
    ):
        return False
    models = data.get("models")
    return isinstance(models, list) and all(
        isinstance(m, dict)
        and all(
            k in m and _check_kind(kind, m[k]) for kind, keys in _MODEL_FIELD_KINDS for k in keys
        )
        for m in models
    )


def read_status_file(state_dir: Path) -> tuple[dict[str, Any] | None, str | None]:
    status_file = state_dir / SEEDBOX_STATUS_FILENAME
    perm_msg = (
        f"Can't read {status_file}. Run with sudo (sudo shardbee seedbox status) "
        "or pass --state-dir."
    )
    bad_msg = f"Status file at {status_file} isn't readable by this version."
    try:
        with status_file.open("r", encoding="utf-8") as fp:
            data = json.load(fp)
    except PermissionError:
        return None, perm_msg
    except FileNotFoundError:
        try:
            is_dir = stat.S_ISDIR(os.stat(state_dir).st_mode)
        except PermissionError:
            return None, perm_msg
        except FileNotFoundError:
            return None, f"No seedbox found at {state_dir}. Pass --state-dir."
        except OSError:
            return None, bad_msg
        if is_dir:
            return None, (
                f"No status yet at {status_file}. The seedbox is starting, offline, "
                "or running an older version: restart it after upgrading."
            )
        return None, f"No seedbox found at {state_dir}. Pass --state-dir."
    except (OSError, ValueError, RecursionError):
        return None, bad_msg
    return (data, None) if _validate_payload(data) else (None, bad_msg)


def format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "—"
    val = float(max(0, int(num_bytes)))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1000.0:
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1000.0
    return f"{val:.1f} TB"


def format_rate(bps: int | None) -> str:
    if bps is None:
        return "—"
    val = max(0, int(bps))
    return f"{val / 1000:.1f} KB/s" if val < 100_000 else f"{val / 1_000_000:.1f} MB/s"


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    s = max(0, math.floor(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        return f"{s // 3600}h {(s % 3600) // 60}m"
    return f"{s // 86400}d {(s % 86400) // 3600}h"


def evaluate_health(payload: dict[str, Any], now: float) -> tuple[str, str | None, int, int | None]:
    raw_pid = payload.get("pid")
    pid = (
        raw_pid
        if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0
        else None
    )
    updated_at = float(payload["updated_at"])
    age = now - updated_at
    age_s = max(0, math.floor(age))
    if not payload["running"]:
        ref = float(payload["stopped_at"]) if payload["stopped_at"] is not None else updated_at
        return (
            "offline",
            f"stopped {format_duration(max(0, math.floor(now - ref)))} ago",
            age_s,
            pid,
        )
    if age < -60.0:
        return "stale", "clock skew, last update is in the future", age_s, pid
    if age <= SEEDBOX_STATUS_STALE_S:
        return "running", None, age_s, pid
    if pid is not None:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return (
                "offline",
                f"stopped unexpectedly, last update {format_duration(age_s)} ago",
                age_s,
                pid,
            )
        except (OverflowError, OSError):
            pass
    return "stale", f"service not updating for {format_duration(age_s)}", age_s, pid


def _no_match_message(flt: str, total: int) -> str:
    return f'No models matching "{flt}" ({total} {"model" if total == 1 else "models"}).'


def build_report(
    *,
    state_dir: str | Path | None = None,
    home: str | Path | None = None,
    status_filter: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    resolved = resolve_state_dir(state_dir, home)
    flt = status_filter if status_filter else None
    payload, err = read_status_file(resolved)
    if err is not None or payload is None:
        return {
            "schema": SEEDBOX_STATUS_SCHEMA,
            "health": "error",
            "message": err,
            "age_seconds": None,
            "updated_at": None,
            "stopped_at": None,
            "pid": None,
            "state_dir": str(resolved),
            "filter": flt,
            "total_models": 0,
            "models": [],
        }

    health, message, age_s, pid = evaluate_health(
        payload, time.time() if now is None else float(now)
    )
    raw = payload["models"]
    total = len(raw)
    repo_n = Counter(m["repo"] for m in raw)
    base = [f"{m['repo']}@{m['revision'][:8]}" if repo_n[m["repo"]] > 1 else m["repo"] for m in raw]
    base_n = Counter(base)
    names = [
        f"{b} [{m['btih'][:8]}]" if base_n[b] > 1 else b for b, m in zip(base, raw, strict=True)
    ]

    needle = flt.lower() if flt is not None else None
    masked = health != "running"
    models = [
        {
            "name": name,
            **{k: m[k] for k in _MODEL_HEAD_KEYS},
            **{k: None if masked else m[k] for k in _LIVE_KEYS},
            "pinned": m["pinned"],
        }
        for name, m in zip(names, raw, strict=True)
        if needle is None or needle in m["repo"].lower()
    ]
    models.sort(key=lambda m: (_SORT_GROUPS.get(m["state"], 4), m["name"].lower(), m["swarm_key"]))
    if health == "running" and flt is not None and total > 0 and not models:
        message = _no_match_message(flt, total)

    return {
        "schema": SEEDBOX_STATUS_SCHEMA,
        "health": health,
        "message": message,
        "age_seconds": age_s,
        "updated_at": payload["updated_at"],
        "stopped_at": payload["stopped_at"],
        "pid": pid,
        "state_dir": str(resolved),
        "filter": flt,
        "total_models": total,
        "models": models,
    }


def render_table(report: dict[str, Any]) -> str:
    health = report["health"]
    if health == "running":
        header = f"Seedbox running · updated {format_duration(report['age_seconds'])} ago"
    elif health == "offline":
        header = f"Seedbox OFFLINE · {report['message']} · showing last known progress"
    else:
        header = f"Seedbox STALE · {report['message']} · showing last known progress"

    models, total = report["models"], report["total_models"]
    if total == 0:
        return f"{header}\n\nNo models yet."
    if not models:
        return f"{header}\n\n{_no_match_message(str(report['filter']), total)}"

    headers = ("MODEL", "STATE", "DONE / TOTAL", "%", "DOWN", "UP", "PEERS", "ETA")
    rows = [headers] + [
        (
            str(m["name"]),
            f"checking {int(m['check_percent'])}%"
            if m["state"] == "checking" and m["check_percent"] is not None
            else str(m["state"]),
            f"{format_bytes(m['completed_bytes'])} / {format_bytes(m['total_bytes'])}",
            f"{m['percent']:.1f}%" if m["percent"] is not None else "—",
            format_rate(m["download_bytes_per_s"]),
            format_rate(m["upload_bytes_per_s"]),
            str(m["peers"]) if m["peers"] is not None else "—",
            format_duration(m["eta_seconds"]),
        )
        for m in models
    ]
    widths = [max(len(r[i]) for r in rows) for i in range(len(headers))]
    lines = [
        "  ".join(
            c.ljust(widths[i]) if i < 2 else c.rjust(widths[i]) for i, c in enumerate(r)
        ).rstrip()
        for r in rows
    ]
    downs = [m["download_bytes_per_s"] for m in models if m["download_bytes_per_s"] is not None]
    ups = [m["upload_bytes_per_s"] for m in models if m["upload_bytes_per_s"] is not None]
    noun = "model" if len(models) == 1 else "models"
    footer = (
        f"{len(models)} {noun} · down {format_rate(sum(downs)) if downs else '—'} "
        f"· up {format_rate(sum(ups)) if ups else '—'}"
    )
    return "\n".join([header, "", *lines, "", footer])
