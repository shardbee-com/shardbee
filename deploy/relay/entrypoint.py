#!/usr/bin/env python3
"""Stdlib-only supervisor entrypoint for a redundant ShardBee strfry relay.

Runs inside the relay container (same PID namespace as `strfry relay` so LMDB
reader locks stay healthy):
1. Bounded startup pull (`strfry sync <peer> --dir down`) — never blocks boot
   if the peer is unreachable or times out.
2. Supervises `strfry relay` (relay exit == container exit).
3. If `strfry stream --help` is supported and a peer is set via env, runs
   `strfry stream <peer> --dir down` for live pull with exponential backoff.
4. Periodically runs `strfry sync <peer> --dir down` (one run at a time) for
   gap repair; failures are logged and never fatal.

All peer configuration comes strictly from environment variables.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from typing import Any

DEFAULT_STRFRY_BIN = "/app/strfry"
DEFAULT_STRFRY_CONFIG = "/app/strfry.conf"
DEFAULT_SYNC_INTERVAL_S = 120.0
DEFAULT_STARTUP_SYNC_TIMEOUT_S = 120.0
DEFAULT_SYNC_TIMEOUT_S = 120.0
DEFAULT_STREAM_BACKOFF_MIN_S = 2.0
DEFAULT_STREAM_BACKOFF_MAX_S = 60.0
_CHILD_STOP_GRACE_S = 5.0


def _log(msg: str) -> None:
    print(f"[relay-entrypoint] {msg}", file=sys.stderr, flush=True)


def _env_float(name: str, default: float, *, minimum: float = 0.05) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    return max(minimum, val)


def _parse_sync_peer(raw: str | None) -> str | None:
    if not raw:
        return None
    peer = raw.strip()
    if not peer:
        return None
    if not (peer.startswith(("ws://", "wss://"))) or any(c.isspace() for c in peer):
        _log(f"WARN ignoring invalid SHARDBEE_RELAY_SYNC_PEER: {peer!r}")
        return None
    return peer


def _terminate_proc(
    proc: subprocess.Popen[Any] | None, *, grace_s: float = _CHILD_STOP_GRACE_S
) -> None:
    if proc is None or proc.poll() is not None:
        return
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=2.0)


def _supports_stream(strfry_bin: str) -> bool:
    try:
        res = subprocess.run(
            [strfry_bin, "stream", "--help"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    combined = f"{res.stdout}\n{res.stderr}"
    if "unknown command" in combined.lower():
        return False
    return res.returncode == 0 or "--dir" in combined


def _run_bounded_sync(
    strfry_bin: str,
    strfry_config: str,
    peer: str,
    *,
    timeout_s: float,
    stop_event: threading.Event,
    label: str,
) -> bool:
    """Run one bounded `strfry sync <peer> --dir down`. Never fatal; returns True iff rc == 0."""
    cmd = [strfry_bin, "--config", strfry_config, "sync", peer, "--dir", "down"]
    try:
        proc = subprocess.Popen(cmd)
    except OSError as exc:
        _log(f"WARN {label} failed to launch: {exc}")
        return False
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            rc = proc.poll()
            if rc is not None:
                if rc == 0:
                    _log(f"INFO {label} completed")
                    return True
                _log(f"WARN {label} exited rc={rc} (peer unreachable or sync error)")
                return False
            if stop_event.is_set():
                _terminate_proc(proc)
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                _log(f"WARN {label} timed out after {timeout_s:.1f}s; terminating")
                _terminate_proc(proc)
                return False
            stop_event.wait(timeout=min(0.1, remaining))
    finally:
        if proc.poll() is None:
            _terminate_proc(proc)


def run_entrypoint(argv: list[str] | None = None) -> int:
    strfry_bin = os.environ.get("SHARDBEE_STRFRY_BIN", "").strip() or DEFAULT_STRFRY_BIN
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        os.execv(strfry_bin, [strfry_bin, *args])
    strfry_config = os.environ.get("SHARDBEE_STRFRY_CONFIG", "").strip() or DEFAULT_STRFRY_CONFIG
    peer = _parse_sync_peer(os.environ.get("SHARDBEE_RELAY_SYNC_PEER"))
    sync_interval_s = _env_float("SHARDBEE_RELAY_SYNC_INTERVAL_S", DEFAULT_SYNC_INTERVAL_S)
    startup_timeout_s = _env_float(
        "SHARDBEE_RELAY_STARTUP_SYNC_TIMEOUT_S", DEFAULT_STARTUP_SYNC_TIMEOUT_S
    )
    sync_timeout_s = _env_float("SHARDBEE_RELAY_SYNC_TIMEOUT_S", DEFAULT_SYNC_TIMEOUT_S)
    backoff_min_s = _env_float("SHARDBEE_RELAY_STREAM_BACKOFF_MIN_S", DEFAULT_STREAM_BACKOFF_MIN_S)
    backoff_max_s = max(
        backoff_min_s,
        _env_float("SHARDBEE_RELAY_STREAM_BACKOFF_MAX_S", DEFAULT_STREAM_BACKOFF_MAX_S),
    )

    stop_event = threading.Event()
    signalled = [False]

    def _on_signal(signum: int, _frame: Any) -> None:
        _log(f"INFO received signal {signum}; shutting down")
        signalled[0] = True
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, _on_signal)

    # 1. Bounded startup pull (never blocks single-node or cold boot).
    if peer is not None and not stop_event.is_set():
        _run_bounded_sync(
            strfry_bin,
            strfry_config,
            peer,
            timeout_s=startup_timeout_s,
            stop_event=stop_event,
            label="startup sync",
        )
    if stop_event.is_set():
        return 0

    # 2. Launch and supervise `strfry relay`.
    relay_cmd = [strfry_bin, "--config", strfry_config, "relay"]
    try:
        relay_proc = subprocess.Popen(relay_cmd)
    except OSError as exc:
        _log(f"ERROR failed to start relay: {exc}")
        return 1

    workers: list[threading.Thread] = []
    if peer is not None:
        # 3. Live pull via `strfry stream <peer> --dir down` if supported by binary.
        if _supports_stream(strfry_bin):

            def _stream_loop() -> None:
                backoff = backoff_min_s
                cmd = [strfry_bin, "--config", strfry_config, "stream", peer, "--dir", "down"]
                while not stop_event.is_set():
                    started = time.monotonic()
                    try:
                        proc = subprocess.Popen(cmd)
                    except OSError as exc:
                        _log(f"WARN stream launch failed: {exc}")
                        if stop_event.wait(timeout=backoff):
                            return
                        backoff = min(backoff_max_s, backoff * 2.0)
                        continue
                    try:
                        while proc.poll() is None and not stop_event.is_set():
                            stop_event.wait(timeout=0.1)
                        if stop_event.is_set():
                            _terminate_proc(proc)
                            return
                        rc = proc.returncode
                    finally:
                        if proc.poll() is None:
                            _terminate_proc(proc)
                    uptime = time.monotonic() - started
                    if uptime >= 60.0:
                        backoff = backoff_min_s
                    _log(f"WARN stream exited rc={rc}; restarting in {backoff:.1f}s")
                    if stop_event.wait(timeout=backoff):
                        return
                    backoff = min(backoff_max_s, backoff * 2.0)

            t_stream = threading.Thread(target=_stream_loop, name="relay-stream", daemon=True)
            t_stream.start()
            workers.append(t_stream)
        else:
            _log("INFO strfry binary does not support 'stream'; using periodic sync only")

        # 4. Periodic gap-repair sync (strictly one run at a time).
        def _periodic_sync_loop() -> None:
            while not stop_event.wait(timeout=sync_interval_s):
                _run_bounded_sync(
                    strfry_bin,
                    strfry_config,
                    peer,
                    timeout_s=sync_timeout_s,
                    stop_event=stop_event,
                    label="periodic sync",
                )

        t_sync = threading.Thread(target=_periodic_sync_loop, name="relay-sync", daemon=True)
        t_sync.start()
        workers.append(t_sync)

    relay_rc: int | None = None
    try:
        while True:
            relay_rc = relay_proc.poll()
            if relay_rc is not None:
                _log(f"INFO relay exited rc={relay_rc}")
                stop_event.set()
                break
            if stop_event.is_set():
                _terminate_proc(relay_proc)
                relay_rc = relay_proc.returncode
                break
            stop_event.wait(timeout=0.1)
    finally:
        stop_event.set()
        _terminate_proc(relay_proc)
        for worker in workers:
            worker.join(timeout=10.0)

    if signalled[0]:
        return 0
    if relay_rc is None:
        return 1
    return int(relay_rc) if relay_rc >= 0 else (128 + abs(int(relay_rc)))


if __name__ == "__main__":
    raise SystemExit(run_entrypoint())
