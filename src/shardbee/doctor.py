"""Environment and runtime diagnostics for `shardbee doctor` (Step 17)."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import socket
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp
import libtorrent as lt

from shardbee import safety
from shardbee.constants import (
    DEFAULT_CONTROL_PORT,
    DEFAULT_HF_TIMEOUT,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    ShardBeePaths,
    get_paths,
)
from shardbee.net import is_loopback_host


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class DoctorReport:
    checks: tuple[CheckResult, ...]

    @property
    def ok(self) -> bool:
        return all(c.status != "fail" for c in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks": [
                {"name": c.name, "status": c.status, "detail": c.detail} for c in self.checks
            ],
        }

    def format_text(self) -> str:
        return "\n".join(
            [
                *(f"[{c.status.upper():4s}] {c.name}: {c.detail}" for c in self.checks),
                "overall: OK" if self.ok else "overall: FAILED",
            ]
        )


def _tcp_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _port_free(host: str, port: int) -> bool:
    try:
        fam, stype, proto, _, sa = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0]
        with socket.socket(fam, stype, proto) as s:
            s.bind(sa)
            return True
    except OSError:
        return False


async def _probe_relay(url: str, *, allow_loopback: bool, timeout: float = 3.0) -> CheckResult:
    try:
        safety.validate_url(
            url, allow_loopback=allow_loopback, allowed_schemes=frozenset({"ws", "wss"})
        )
        async with asyncio.timeout(timeout), aiohttp.ClientSession() as sess, sess.ws_connect(url):
            return CheckResult(f"relay:{url}", "ok", "reachable")
    except Exception as exc:
        return CheckResult(f"relay:{url}", "fail", f"unreachable ({exc})")


async def run_doctor(
    *,
    paths: ShardBeePaths | None = None,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    control_port: int = DEFAULT_CONTROL_PORT,
    relays: Sequence[str] = (),
    offline: bool = False,
    allow_loopback: bool = False,
) -> DoctorReport:
    p, checks, vi = paths or get_paths(), [], sys.version_info
    extras = [
        f"{k}={v}"
        for k in ("SHARDBEE_PY314", "SHARDBEE_PY_HF036")
        if (v := os.environ.get(k)) and Path(v).is_file()
    ]
    checks.append(
        CheckResult(
            "python",
            "ok" if (3, 12) <= (vi.major, vi.minor) < (3, 14) else "warn",
            f"{vi.major}.{vi.minor}.{vi.micro}" + (f" ({', '.join(extras)})" if extras else ""),
        )
    )
    lt_ver = getattr(lt, "__version__", "unknown")
    checks.append(
        CheckResult(
            "libtorrent", "ok" if lt_ver.startswith("2.") else "fail", f"libtorrent {lt_ver}"
        )
    )
    try:
        p.ensure_dirs()
        checks.append(
            CheckResult(
                "dirs",
                "ok"
                if (os.access(p.data_dir, os.W_OK) and os.access(p.config_dir, os.W_OK))
                else "fail",
                f"data={p.data_dir} config={p.config_dir}",
            )
        )
    except OSError as exc:
        checks.append(CheckResult("dirs", "fail", f"cannot initialize dirs: {exc}"))
    for label, sf in (("key_perms", p.key_file), ("token_perms", p.token_file)):
        if sf.is_file():
            mode = stat.S_IMODE(sf.stat().st_mode)
            checks.append(
                CheckResult(label, "ok" if mode == 0o600 else "warn", f"{sf} mode={oct(mode)}")
            )
    running_info: dict[str, Any] | None = None
    if p.lock_file.is_file():
        with p.lock_file.open("a+", encoding="utf-8") as fp:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                checks.append(
                    CheckResult("daemon_lock", "warn", f"stale lockfile at {p.lock_file}")
                )
            except BlockingIOError:
                fp.seek(0)
                try:
                    running_info = json.loads(fp.read() or "{}")
                except json.JSONDecodeError:
                    running_info = {}
                checks.append(
                    CheckResult(
                        "daemon_lock",
                        "ok",
                        f"daemon running pid={running_info.get('pid')} proxy={running_info.get('proxy_url')}",
                    )
                )
    else:
        checks.append(CheckResult("daemon_lock", "ok", "no daemon running"))
    if offline:
        checks.append(CheckResult("ports", "skip", "skipped (offline mode)"))
    elif running_info and isinstance(pu := running_info.get("proxy_url"), str):
        u = urlsplit(pu)
        r_host, r_port = u.hostname or "", u.port or 0
        checks.append(
            CheckResult(
                "ports",
                "ok" if _tcp_open(r_host, r_port) else "fail",
                f"proxy {r_host}:{r_port} reachable",
            )
            if (r_host and r_port and is_loopback_host(r_host))
            else CheckResult("ports", "warn", f"non-loopback or malformed proxy_url: {pu!r}")
        )
    else:
        p_free, c_free = _port_free(host, port), _port_free(host, control_port)
        checks.append(
            CheckResult(
                "ports",
                "ok" if (p_free and c_free) else "warn",
                f"proxy {host}:{port} {'free' if p_free else 'in-use'}, control {host}:{control_port} {'free' if c_free else 'in-use'}",
            )
        )
    ep_h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    expected_ep = (
        running_info.get("proxy_url") if running_info else None
    ) or f"http://{ep_h}:{port}"
    hf_ep, hf_to = os.environ.get("HF_ENDPOINT", ""), os.environ.get("HF_HUB_DOWNLOAD_TIMEOUT", "")
    checks.append(
        CheckResult(
            "hf_endpoint",
            "ok" if hf_ep == expected_ep else "warn",
            f"HF_ENDPOINT={hf_ep or 'unset'} (expected {expected_ep}, timeout={hf_to or DEFAULT_HF_TIMEOUT}s)",
        )
    )
    if offline or not relays:
        checks.append(
            CheckResult(
                "relays", "skip", "skipped (offline mode)" if offline else "no relays configured"
            )
        )
    else:
        relay_results = list(
            await asyncio.gather(*(_probe_relay(u, allow_loopback=allow_loopback) for u in relays))
        )
        if any(r.status == "ok" for r in relay_results):
            relay_results = [
                CheckResult(r.name, "warn", r.detail) if r.status == "fail" else r
                for r in relay_results
            ]
        checks.extend(relay_results)
    return DoctorReport(tuple(checks))
