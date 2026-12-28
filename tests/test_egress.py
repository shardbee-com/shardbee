"""Commit 2 tests: source-bound Unix-socket egress helper and RPC client."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from shardbee import constants, egress, net, nip05

REPO_ROOT = Path(__file__).resolve().parents[1]
_PK_VALID = "a" * 64


@contextlib.contextmanager
def _short_sock_path(name: str = "eg.sock") -> Iterator[Path]:
    """Create a short temporary directory so Unix socket paths stay well under 107 bytes."""
    with tempfile.TemporaryDirectory(prefix="sbeg-") as tmp_dir:
        yield Path(tmp_dir) / name


async def _raw_unix_exchange(sock_path: Path, payload: bytes, *, timeout_s: float = 2.0) -> bytes:
    reader, writer = await asyncio.open_unix_connection(str(sock_path))
    try:
        try:
            if payload:
                writer.write(payload)
                await writer.drain()
            return await asyncio.wait_for(reader.read(4096), timeout=timeout_s)
        except ConnectionResetError:
            return b""
    finally:
        writer.close()
        with contextlib.suppress(OSError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=0.5)


def test_round_trips_socket_mode_and_ping_source_state() -> None:
    bind_ok = {"val": True}
    outcomes: dict[str, nip05.Nip05Result] = {
        "found.example": nip05.Nip05Result("found", _PK_VALID, "ok"),
        "absent.example": nip05.Nip05Result("absent", None, "HTTP 404"),
        "tls.example": nip05.Nip05Result("transient", None, "cert error", error_class="tls"),
        "bind.example": nip05.Nip05Result(
            "transient", None, "cannot assign", error_class="bind_failed"
        ),
    }

    async def _run() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                fetcher=lambda dom: outcomes[dom],
                bind_check=lambda _ip: bind_ok["val"],
            )
            async with srv:
                mode = stat.S_IMODE(os.lstat(sock_path).st_mode)
                assert mode == 0o600

                # Ping OK
                await egress.ping(socket_path=sock_path)

                # Found round-trip
                r_found = await egress.check("found.example", socket_path=sock_path)
                assert r_found == nip05.Nip05Result("found", _PK_VALID, "ok")

                # Absent round-trip
                r_absent = await egress.check("absent.example", socket_path=sock_path)
                assert r_absent.kind == "absent" and r_absent.pubkey is None

                # Remote transient round-trip
                r_tls = await egress.check("tls.example", socket_path=sock_path)
                assert (
                    r_tls.kind == "transient"
                    and r_tls.pubkey is None
                    and r_tls.error_class == "tls"
                )

                # Helper-sent bind_failed becomes EgressUnavailable("bind_failed")
                with pytest.raises(egress.EgressUnavailable) as ei_bind:
                    await egress.check("bind.example", socket_path=sock_path)
                assert ei_bind.value.error_class == "bind_failed"

                # Ping after source IP vanishes -> source_ok: false -> bind_failed
                bind_ok["val"] = False
                with pytest.raises(egress.EgressUnavailable) as ei_ping:
                    await egress.ping(socket_path=sock_path)
                assert ei_ping.value.error_class == "bind_failed"

            assert not sock_path.exists()

    asyncio.run(_run())

    # check_blocking wrapper works synchronously from a worker thread
    async def _run_blocking_in_thread() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                fetcher=lambda _dom: nip05.Nip05Result("found", _PK_VALID, "ok"),
            )
            async with srv:
                res = await asyncio.to_thread(
                    egress.check_blocking, "found.example", socket_path=sock_path
                )
                assert res.kind == "found" and res.pubkey == _PK_VALID

    asyncio.run(_run_blocking_in_thread())


def test_address_rules_refuse_overlay_forbidden_own_source_private_mixed_and_v4_mapped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_connect(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("network dialler must never be called for blocked addresses")

    monkeypatch.setattr(net, "_connect_pinned", _no_connect)

    forbidden_ip = "1.1.1.1"
    source_ip = "8.8.8.8"
    other_testnet = "203.0.113.9"
    priv_rfc1918 = str(ipaddress.IPv4Address((10 << 24) | 5))
    mapped_forbidden = str(
        ipaddress.IPv6Address((0xFFFF << 32) | int(ipaddress.IPv4Address(forbidden_ip)))
    )
    mapped_source = str(
        ipaddress.IPv6Address((0xFFFF << 32) | int(ipaddress.IPv4Address(source_ip)))
    )
    pub_v6 = str(ipaddress.IPv6Address(0x2606_4700_4700_0000_0000_0000_0000_1111))

    async def _run() -> None:
        # 1. Overlay CIDR uses an otherwise-permitted public IP (1.1.1.1/32, not forbidden or source)
        with _short_sock_path() as overlay_sock:
            overlay_addrs: list[str] = []
            mapped_overlay = str(
                ipaddress.IPv6Address((0xFFFF << 32) | int(ipaddress.IPv4Address("1.1.1.1")))
            )
            srv_ov = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=overlay_sock,
                internal_networks=("1.1.1.1/32",),
                forbidden_ips="",
                base_resolver=lambda _h, _p: list(overlay_addrs),
            )
            async with srv_ov:
                for addrs in (
                    ["1.1.1.1"],
                    ["8.8.8.8", "1.1.1.1"],
                    [pub_v6, "1.1.1.1"],
                    [mapped_overlay],
                ):
                    overlay_addrs[:] = addrs
                    res = await egress.check("overlay.example", socket_path=overlay_sock)
                    assert (
                        res.kind == "transient"
                        and res.pubkey is None
                        and res.error_class == "blocked_address"
                    ), (addrs, res)

        # 2. Forbidden, own-source, private RFC1918, TEST-NET, mixed, and v4-mapped answers
        cases: list[list[str]] = [
            [forbidden_ip],
            [source_ip],
            [priv_rfc1918],
            [other_testnet],
            [pub_v6, forbidden_ip],
            [pub_v6, source_ip],
            [pub_v6, "192.0.2.1"],
            [mapped_forbidden],
            [mapped_source],
        ]
        with _short_sock_path() as sock_path:
            current_addrs: list[str] = []
            srv = egress.EgressServer(
                source_ip=source_ip,
                socket_path=sock_path,
                forbidden_ips=forbidden_ip,
                base_resolver=lambda _h, _p: list(current_addrs),
                bind_check=lambda _ip: True,
            )
            async with srv:
                for addrs in cases:
                    current_addrs[:] = addrs
                    res = await egress.check("blocked.example", socket_path=sock_path)
                    assert (
                        res.kind == "transient"
                        and res.pubkey is None
                        and res.error_class == "blocked_address"
                    ), (addrs, res)

    asyncio.run(_run())


def test_reserved_and_malformed_domains_return_refused_without_lookup() -> None:
    resolver_called = False

    def _forbid_resolver(_host: str, _port: int) -> list[str]:
        nonlocal resolver_called
        resolver_called = True
        raise AssertionError("resolver must not be called for refused domains")

    async def _run() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                base_resolver=_forbid_resolver,
            )
            async with srv:
                for bad_domain in (
                    "shardbee.com",
                    "my-shardbee.example",
                    "openface.co",
                    "pirateface.co",
                    "localhost",
                    "192.0.2.1",
                    "Example.ORG",
                    "example.org.",
                    "bad domain",
                    "_@example.org",
                    "Alice@example.org",
                    "a@b@example.org",
                    "shardbee@example.org",
                    f"{'a' * 33}@example.org",
                    "",
                ):
                    res = await egress.check(bad_domain, socket_path=sock_path)
                    assert (
                        res.kind == "transient"
                        and res.pubkey is None
                        and res.error_class == "refused"
                    ), (bad_domain, res)
            assert resolver_called is False

    asyncio.run(_run())


def test_bad_requests_close_without_reply_and_server_survives(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                fetcher=lambda _d: nip05.Nip05Result("absent", None, "absent"),
                request_timeout_s=0.15,
            )
            async with srv:
                # 1. Exact request limit (512 bytes including \n) succeeds
                ping_prefix = b'{"op":"ping"'
                pad_512 = egress.MAX_REQUEST_BYTES - len(ping_prefix) - 2
                exact_512 = ping_prefix + (b" " * pad_512) + b"}\n"
                assert len(exact_512) == egress.MAX_REQUEST_BYTES
                resp_512 = await _raw_unix_exchange(sock_path, exact_512)
                assert json.loads(resp_512.decode("utf-8")) == {"kind": "pong", "source_ok": True}

                # 2. One byte over limit (513 bytes including \n) closes with no reply
                over_513 = ping_prefix + (b" " * (pad_512 + 1)) + b"}\n"
                assert len(over_513) == egress.MAX_REQUEST_BYTES + 1
                assert await _raw_unix_exchange(sock_path, over_513) == b""

                # 3. Missing newline closes with no reply (after EOF)
                reader, writer = await asyncio.open_unix_connection(str(sock_path))
                try:
                    writer.write(b'{"op":"ping"}')
                    await writer.drain()
                    writer.write_eof()
                    assert await asyncio.wait_for(reader.read(4096), timeout=2.0) == b""
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()

                # 4. Malformed, deeply nested, extra-key, unknown op, missing/non-str domain
                bad_payloads = [
                    b"not-json\n",
                    b"[]\n",
                    b"123\n",
                    (b"[" * 250) + (b"]" * 250) + b"\n",
                    b'{"op":"ping","extra":1}\n',
                    b'{"op":"unknown"}\n',
                    b'{"op":"check"}\n',
                    b'{"op":"check","domain":123}\n',
                    b'{"op":"check","domain":null}\n',
                    b'{"op":"check","domain":"example.org","extra":true}\n',
                    b"\xff\xfe\n",
                ]
                for payload in bad_payloads:
                    assert await _raw_unix_exchange(sock_path, payload) == b"", payload

                # 5. Slow request (never sends newline) times out and closes with no reply
                assert await _raw_unix_exchange(sock_path, b'{"op":"ping"', timeout_s=1.5) == b""

                # 6. RecursionError from json.loads closes cleanly and server keeps serving
                with monkeypatch.context() as mp:
                    mp.setattr(
                        net.json,
                        "loads",
                        lambda *_a, **_kw: (_ for _ in ()).throw(RecursionError("too deep")),
                    )
                    assert await _raw_unix_exchange(sock_path, b'{"op":"ping"}\n') == b""
                    with pytest.raises(egress.EgressUnavailable) as ei_rec:
                        await egress.check("example.org", socket_path=sock_path)
                    assert ei_rec.value.error_class == "bad_reply"

                # Server still answers the next ping
                await egress.ping(socket_path=sock_path)

    asyncio.run(_run())


def test_reply_frame_bounds_and_malformed_replies_become_bad_reply() -> None:
    async def _run() -> None:
        with _short_sock_path() as sock_path:
            next_raw: dict[str, bytes] = {"payload": b""}

            async def _fake_server(
                reader: asyncio.StreamReader, writer: asyncio.StreamWriter
            ) -> None:
                try:
                    await asyncio.wait_for(reader.readuntil(b"\n"), timeout=1.0)
                    payload = next_raw["payload"]
                    if payload:
                        writer.write(payload)
                        await writer.drain()
                except (TimeoutError, asyncio.IncompleteReadError, OSError):
                    pass
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()

            srv = await asyncio.start_unix_server(_fake_server, path=str(sock_path))
            try:
                # 1. Exact reply limit (1024 bytes including \n) accepted
                pong_prefix = b'{"kind":"pong","source_ok":true'
                pad_1024 = egress.MAX_REPLY_BYTES - len(pong_prefix) - 2
                exact_1024 = pong_prefix + (b" " * pad_1024) + b"}\n"
                assert len(exact_1024) == egress.MAX_REPLY_BYTES
                next_raw["payload"] = exact_1024
                await egress.ping(socket_path=sock_path)

                # 2. One byte over limit (1025 bytes including \n) -> bad_reply
                next_raw["payload"] = pong_prefix + (b" " * (pad_1024 + 1)) + b"}\n"
                assert len(next_raw["payload"]) == egress.MAX_REPLY_BYTES + 1
                with pytest.raises(egress.EgressUnavailable) as ei:
                    await egress.ping(socket_path=sock_path)
                assert ei.value.error_class == "bad_reply"

                # 3. Reply without final newline -> bad_reply
                next_raw["payload"] = b'{"kind":"pong","source_ok":true}'
                with pytest.raises(egress.EgressUnavailable) as ei:
                    await egress.ping(socket_path=sock_path)
                assert ei.value.error_class == "bad_reply"

                # 4. Malformed ping replies
                bad_ping_replies = [
                    b"",
                    b"not-json\n",
                    b"[]\n",
                    b'{"kind":"pong","source_ok":1}\n',
                    b'{"kind":"pong","source_ok":0}\n',
                    b'{"kind":"pong","source_ok":"true"}\n',
                    b'{"kind":"pong","source_ok":true,"extra":1}\n',
                    b'{"kind":"absent","pubkey":null,"error_class":null}\n',
                    b'{"kind":"pong"}\n',
                ]
                for raw in bad_ping_replies:
                    next_raw["payload"] = raw
                    with pytest.raises(egress.EgressUnavailable) as ei:
                        await egress.ping(socket_path=sock_path)
                    assert ei.value.error_class == "bad_reply", raw

                # 5. Malformed check replies (including client-only error classes!)
                bad_check_replies = [
                    b"",
                    b"not-json\n",
                    b"[]\n",
                    (b"[" * 500) + (b"]" * 500) + b"\n",
                    b'{"kind":"pong","source_ok":true}\n',
                    b'{"kind":"found","pubkey":"' + b"A" * 64 + b'","error_class":null}\n',
                    b'{"kind":"found","pubkey":"abcd","error_class":null}\n',
                    b'{"kind":"found","pubkey":null,"error_class":null}\n',
                    b'{"kind":"found","pubkey":"'
                    + _PK_VALID.encode()
                    + b'","error_class":"tls"}\n',
                    b'{"kind":"found","pubkey":"'
                    + _PK_VALID.encode()
                    + b'","error_class":null,"x":1}\n',
                    b'{"kind":"absent","pubkey":"'
                    + _PK_VALID.encode()
                    + b'","error_class":null}\n',
                    b'{"kind":"absent","pubkey":null,"error_class":"dns"}\n',
                    b'{"kind":"transient","pubkey":"'
                    + _PK_VALID.encode()
                    + b'","error_class":"tls"}\n',
                    b'{"kind":"transient","pubkey":null,"error_class":null}\n',
                    b'{"kind":"transient","pubkey":null,"error_class":123}\n',
                    b'{"kind":"transient","pubkey":null,"error_class":"unknown_cls"}\n',
                    b'{"kind":"transient","pubkey":null,"error_class":"unreachable"}\n',
                    b'{"kind":"transient","pubkey":null,"error_class":"timeout"}\n',
                    b'{"kind":"transient","pubkey":null,"error_class":"bad_reply"}\n',
                    b'{"kind":"other","pubkey":null,"error_class":null}\n',
                ]
                for raw in bad_check_replies:
                    next_raw["payload"] = raw
                    with pytest.raises(egress.EgressUnavailable) as ei:
                        await egress.check("example.org", socket_path=sock_path)
                    assert ei.value.error_class == "bad_reply", raw
            finally:
                srv.close()
                await srv.wait_closed()

    asyncio.run(_run())


def test_wrong_peer_uid_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _run() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
            )
            async with srv:
                monkeypatch.setattr(egress, "_get_peer_uid", lambda _w: os.geteuid() + 1)
                assert await _raw_unix_exchange(sock_path, b'{"op":"ping"}\n') == b""
                with pytest.raises(egress.EgressUnavailable) as ei:
                    await egress.ping(socket_path=sock_path)
                assert ei.value.error_class == "bad_reply"

                monkeypatch.setattr(egress, "_get_peer_uid", lambda _w: None)
                assert await _raw_unix_exchange(sock_path, b'{"op":"ping"}\n') == b""

    asyncio.run(_run())


def test_four_blocked_checks_return_busy_keep_ping_responsive_and_hold_slots() -> None:
    release = threading.Event()
    started = threading.Barrier(egress.MAX_ACTIVE + 1)

    def _blocked_fetch(domain: str) -> nip05.Nip05Result:
        if domain.startswith("slow"):
            with contextlib.suppress(threading.BrokenBarrierError):
                started.wait(timeout=3.0)
            release.wait(timeout=5.0)
            return nip05.Nip05Result("found", _PK_VALID, "ok")
        return nip05.Nip05Result("found", _PK_VALID, "ok")

    async def _run() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                fetcher=_blocked_fetch,
                remote_budget_s=0.2,
            )
            async with srv:
                try:
                    tasks = [
                        asyncio.create_task(
                            egress.check(f"slow{i}.example", socket_path=sock_path, timeout_s=2.0)
                        )
                        for i in range(egress.MAX_ACTIVE)
                    ]
                    await asyncio.to_thread(started.wait, 3.0)
                    assert srv.active_checks == egress.MAX_ACTIVE

                    # 5th check gets busy immediately (never queued)
                    t0 = time.monotonic()
                    with pytest.raises(egress.EgressUnavailable) as ei_busy:
                        await egress.check("fifth.example", socket_path=sock_path, timeout_s=2.0)
                    assert ei_busy.value.error_class == "busy"
                    assert time.monotonic() - t0 < 0.5

                    # Ping still answers immediately on the event loop
                    t1 = time.monotonic()
                    await egress.ping(socket_path=sock_path, timeout_s=1.0)
                    assert time.monotonic() - t1 < 0.5

                    # Wait for the 4 blocked checks to hit remote_timeout
                    results = await asyncio.gather(*tasks)
                    assert all(
                        r.kind == "transient" and r.error_class == "remote_timeout" for r in results
                    )

                    # Slots MUST remain occupied until the worker threads really finish!
                    assert srv.active_checks == egress.MAX_ACTIVE
                    with pytest.raises(egress.EgressUnavailable) as ei_still_busy:
                        await egress.check("sixth.example", socket_path=sock_path, timeout_s=2.0)
                    assert ei_still_busy.value.error_class == "busy"

                    # Release the blocked threads -> slots free -> new check succeeds
                    release.set()
                    for _ in range(50):
                        if srv.active_checks == 0:
                            break
                        await asyncio.sleep(0.02)
                    assert srv.active_checks == 0

                    ok = await egress.check("fast.example", socket_path=sock_path, timeout_s=2.0)
                    assert ok.kind == "found" and ok.pubkey == _PK_VALID
                finally:
                    release.set()

    asyncio.run(_run())


def test_silent_server_timeout_and_missing_or_stale_socket_unreachable() -> None:
    async def _run() -> None:
        # 1. Missing socket -> unreachable for ping and check
        with _short_sock_path() as missing_sock:
            with pytest.raises(egress.EgressUnavailable) as ei_p:
                await egress.ping(socket_path=missing_sock)
            assert ei_p.value.error_class == "unreachable"

            with pytest.raises(egress.EgressUnavailable) as ei_c:
                await egress.check("example.org", socket_path=missing_sock)
            assert ei_c.value.error_class == "unreachable"

            # 2. Stale Unix socket (bound then closed, inode left behind) -> unreachable
            stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stale.bind(str(missing_sock))
            stale.close()
            assert stat.S_ISSOCK(os.lstat(missing_sock).st_mode)

            with pytest.raises(egress.EgressUnavailable) as ei_sp:
                await egress.ping(socket_path=missing_sock)
            assert ei_sp.value.error_class == "unreachable"

            with pytest.raises(egress.EgressUnavailable) as ei_sc:
                await egress.check("example.org", socket_path=missing_sock)
            assert ei_sc.value.error_class == "unreachable"

        # 3. Silent server (accepts and never replies) -> timeout for both ping and check
        with _short_sock_path() as silent_sock:
            hold = asyncio.Event()

            async def _silent(_r: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    await hold.wait()
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()

            srv = await asyncio.start_unix_server(_silent, path=str(silent_sock))
            try:
                with pytest.raises(egress.EgressUnavailable) as ei_tp:
                    await egress.ping(socket_path=silent_sock, timeout_s=0.15)
                assert ei_tp.value.error_class == "timeout"

                with pytest.raises(egress.EgressUnavailable) as ei_tc:
                    await egress.check("example.org", socket_path=silent_sock, timeout_s=0.15)
                assert ei_tc.value.error_class == "timeout"
            finally:
                hold.set()
                srv.close()
                await srv.wait_closed()

    asyncio.run(_run())


def test_startup_validation_socket_path_guards_and_internal_networks(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pub_v6 = str(ipaddress.IPv6Address(0x2606_4700_4700_0000_0000_0000_0000_1111))
    loopback_cidr = f"{constants.DEFAULT_PROXY_HOST}/32"

    # 1. Invalid sources refused with exit 2 and no IP address in output
    bad_sources = [
        [],  # missing --source-ip
        ["--source-ip", ""],
        ["--source-ip", "not-an-ip"],
        ["--source-ip", pub_v6],
        ["--source-ip", "0.0.0.0"],
        ["--source-ip", "192.0.2.1"],  # unbindable TEST-NET
    ]
    monkeypatch.delenv(egress.FORBIDDEN_ENV, raising=False)
    for argv in bad_sources:
        rc = egress.main(["serve", *argv])
        captured = capsys.readouterr()
        assert rc == 2, argv
        for leak in (pub_v6, "0.0.0.0", "192.0.2.1", "not-an-ip"):
            assert leak not in captured.err and leak not in captured.out

    # Wildcard, multicast, and broadcast sources are rejected before binding even if bind succeeds
    for bad_src in (
        "0.0.0.0",
        str(ipaddress.IPv4Address((224 << 24) | 1)),
        str(ipaddress.IPv4Address(0xFFFFFFFF)),
    ):
        with pytest.raises(ValueError):
            egress.validate_source_ip(bad_src, (), bind_check=lambda _ip: True)

    # 2. Forbidden source IP refused, and unparseable SHARDBEE_FORBIDDEN_EGRESS_IPS refused
    monkeypatch.setenv(egress.FORBIDDEN_ENV, constants.DEFAULT_PROXY_HOST)
    rc_forb = egress.main(["serve", "--source-ip", constants.DEFAULT_PROXY_HOST])
    cap_forb = capsys.readouterr()
    assert rc_forb == 2
    assert constants.DEFAULT_PROXY_HOST not in cap_forb.err

    monkeypatch.setenv(egress.FORBIDDEN_ENV, "not-an-ip, 192.0.2.1")
    rc_bad_env = egress.main(["serve", "--source-ip", constants.DEFAULT_PROXY_HOST])
    cap_bad_env = capsys.readouterr()
    assert rc_bad_env == 2
    assert "192.0.2.1" not in cap_bad_env.err and "not-an-ip" not in cap_bad_env.err

    monkeypatch.delenv(egress.FORBIDDEN_ENV, raising=False)

    # 3. Loopback / link-local / multicast / unspecified / prefix<8 / non-strict internal networks refused
    link_local_cidr = f"{ipaddress.IPv4Address((169 << 24) | (254 << 16))}/16"
    multicast_cidr = f"{ipaddress.IPv4Address(224 << 24)}/8"
    broad_cidr = f"{ipaddress.IPv4Address(10 << 24)}/7"
    for bad_net in (
        loopback_cidr,
        link_local_cidr,
        multicast_cidr,
        "0.0.0.0/32",
        "0.0.0.0/8",
        broad_cidr,
        "192.0.2.1/24",  # strict=True host bits set
    ):
        with pytest.raises(ValueError):
            egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                internal_networks=(bad_net,),
            )

    # 4. Loopback source accepted while loopback --internal-network is refused
    async def _run_socket_guards() -> None:
        with _short_sock_path() as sock_path:
            # 4a. Stale socket is replaced cleanly
            stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stale.bind(str(sock_path))
            stale.close()
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
            )
            async with srv:
                await egress.ping(socket_path=sock_path)

            # 4b. Regular file is refused and preserved untouched
            sock_path.write_text("keep-me", encoding="utf-8")
            srv_reg = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
            )
            with pytest.raises(RuntimeError):
                async with srv_reg:
                    pass
            assert sock_path.read_text(encoding="utf-8") == "keep-me"
            sock_path.unlink()

            # 4c. Dangling symlink is refused and preserved untouched
            os.symlink(str(sock_path.parent / "nonexistent"), str(sock_path))
            srv_sym = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
            )
            with pytest.raises(RuntimeError):
                async with srv_sym:
                    pass
            assert sock_path.is_symlink()
            sock_path.unlink()

            # 4d. Symlink pointing to a real socket is also refused (lstat check)
            real_sock = sock_path.parent / "real.sock"
            s_obj = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_obj.bind(str(real_sock))
            s_obj.close()
            os.symlink(str(real_sock), str(sock_path))
            srv_sym_sock = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
            )
            with pytest.raises(RuntimeError):
                async with srv_sym_sock:
                    pass
            assert sock_path.is_symlink()
            assert real_sock.exists()

    asyncio.run(_run_socket_guards())


def test_cli_check_output_exit_codes_and_no_leaks(
    capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    secret_exc = "SECRET-EXC-CANARY-999"
    secret_domain = "canary-domain.example"
    secret_ip = "198.51.100.77"

    def _fetcher(domain: str) -> nip05.Nip05Result:
        if domain == "found.example":
            return nip05.Nip05Result("found", _PK_VALID, "ok")
        if domain == "absent.example":
            return nip05.Nip05Result("absent", None, "HTTP 404")
        if domain == "tls.example":
            return nip05.Nip05Result(
                "transient", None, f"{secret_exc} {secret_ip}", error_class="tls"
            )
        if domain == secret_domain:
            raise RuntimeError(f"{secret_exc} {secret_domain} {secret_ip}")
        return nip05.Nip05Result("absent", None, "absent")

    async def _run_cli_in_thread(argv: list[str]) -> tuple[int, str, str]:
        rc = await asyncio.to_thread(egress.main, argv)
        out = capsys.readouterr()
        return rc, out.out.strip(), out.err.strip()

    async def _run() -> None:
        with _short_sock_path() as sock_path:
            bind_ok = {"val": True}
            with caplog.at_level(logging.INFO, logger="shardbee.egress"):
                srv = egress.EgressServer(
                    source_ip=constants.DEFAULT_PROXY_HOST,
                    socket_path=sock_path,
                    fetcher=_fetcher,
                    bind_check=lambda _ip: bind_ok["val"],
                )
                async with srv:
                    # 1. Ping OK -> exit 0
                    rc, out, _err = await _run_cli_in_thread(["check", "--socket", str(sock_path)])
                    assert rc == 0
                    assert json.loads(out) == {"kind": "pong", "source_ok": True}

                    # 2. Ping source_ok=False -> exit 1
                    bind_ok["val"] = False
                    rc, out, _err = await _run_cli_in_thread(["check", "--socket", str(sock_path)])
                    assert rc == 1
                    assert json.loads(out) == {"kind": "pong", "source_ok": False}
                    bind_ok["val"] = True

                    # 3. check DOMAIN: found -> exit 0, absent -> exit 0, transient -> exit 1
                    rc, out, _err = await _run_cli_in_thread(
                        ["check", "--socket", str(sock_path), "found.example"]
                    )
                    assert rc == 0
                    assert out == json.dumps(
                        {"kind": "found", "pubkey": _PK_VALID, "error_class": None},
                        separators=(",", ":"),
                    )

                    rc, out, _err = await _run_cli_in_thread(
                        ["check", "--socket", str(sock_path), "absent.example"]
                    )
                    assert rc == 0
                    assert out == '{"kind":"absent","pubkey":null,"error_class":null}'

                    rc, out, _err = await _run_cli_in_thread(
                        ["check", "--socket", str(sock_path), "tls.example"]
                    )
                    assert rc == 1
                    assert out == '{"kind":"transient","pubkey":null,"error_class":"tls"}'
                    assert secret_exc not in out and secret_ip not in out

                    # 4. Unexpected exception -> replies connect and logs ONLY exception class name
                    rc, out, _err = await _run_cli_in_thread(
                        ["check", "--socket", str(sock_path), secret_domain]
                    )
                    assert rc == 1
                    assert out == '{"kind":"transient","pubkey":null,"error_class":"connect"}'
                    assert secret_exc not in out
                    assert secret_domain not in out
                    assert secret_ip not in out

            # 5. Unreachable socket -> prints unreachable JSON and exits 1
            rc, out, _err = await _run_cli_in_thread(
                ["check", "--socket", str(sock_path), "found.example"]
            )
            assert rc == 1
            assert out == '{"kind":"transient","pubkey":null,"error_class":"unreachable"}'

            rc, _out, _err = await _run_cli_in_thread(["check", "--socket", str(sock_path)])
            assert rc == 1

            # Verify startup "ready" log and ZERO leaks across all helper logs
            messages = [rec.getMessage() for rec in caplog.records]
            assert any("ready" in msg for msg in messages)
            assert any("RuntimeError" in msg for msg in messages)
            all_logs = "\n".join(messages)
            for forbidden in (
                secret_exc,
                secret_domain,
                secret_ip,
                constants.DEFAULT_PROXY_HOST,
                "found.example",
                "tls.example",
            ):
                assert forbidden not in all_logs, (forbidden, all_logs)

    asyncio.run(_run())


def test_signal_shutdown_unlinks_socket_and_import_boundary(tmp_path: Path) -> None:
    env = {
        "HOME": str(tmp_path),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(REPO_ROOT / "src"),
    }

    # 1. Importing shardbee.egress loads no libtorrent, aiohttp, coincurve, or shardbee.catalog
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys\n"
                "for m in ('libtorrent', 'aiohttp', 'coincurve'):\n"
                "    sys.modules[m] = None\n"
                "import shardbee.egress as eg\n"
                "loaded = set(sys.modules)\n"
                "assert not any(k == 'shardbee.catalog' or k.startswith('shardbee.catalog.') for k in loaded)\n"
                "assert eg.SOCKET_PATH == '/run/shardbee-egress/egress.sock'\n"
                "print('OK')\n"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "OK" in proc.stdout

    # 2. SIGTERM and SIGINT stop serve_forever cleanly with exit 0 and unlink the socket
    for sig in (signal.SIGTERM, signal.SIGINT):
        with _short_sock_path() as sock_path:
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import asyncio, sys; "
                        "from shardbee import constants, egress; "
                        "srv = egress.EgressServer(source_ip=constants.DEFAULT_PROXY_HOST, socket_path=sys.argv[1]); "
                        "asyncio.run(srv.serve_forever())"
                    ),
                    str(sock_path),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                for _ in range(100):
                    if sock_path.exists():
                        break
                    time.sleep(0.02)
                assert sock_path.exists(), f"socket did not appear for {sig}"
                asyncio.run(egress.ping(socket_path=sock_path))
                child.send_signal(sig)
                rc = child.wait(timeout=5.0)
                assert rc == 0, (
                    f"sig={sig} rc={rc} stderr={child.stderr.read() if child.stderr else ''}"
                )
                assert not sock_path.exists()
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2.0)


def test_busy_reply_client_hangup_does_not_stall_event_loop() -> None:
    release = threading.Event()
    started = threading.Barrier(egress.MAX_ACTIVE + 1)

    def _blocked_fetch(_domain: str) -> nip05.Nip05Result:
        with contextlib.suppress(threading.BrokenBarrierError):
            started.wait(timeout=3.0)
        release.wait(timeout=5.0)
        return nip05.Nip05Result("absent", None, "absent")

    async def _hangup_busy_client(sock_path: Path) -> None:
        _r, w = await asyncio.open_unix_connection(str(sock_path))
        w.write(b'{"op":"check","domain":"drop.example"}\n')
        await w.drain()
        w.close()

    async def _run() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                fetcher=_blocked_fetch,
                remote_budget_s=2.0,
            )
            async with srv:
                try:
                    blockers = [
                        asyncio.create_task(
                            egress.check(f"blk{i}.example", socket_path=sock_path, timeout_s=5.0)
                        )
                        for i in range(egress.MAX_ACTIVE)
                    ]
                    await asyncio.to_thread(started.wait, 3.0)
                    for _ in range(10):
                        drop_tasks = [
                            asyncio.create_task(_hangup_busy_client(sock_path)) for _ in range(4)
                        ]
                        with pytest.raises(egress.EgressUnavailable) as ei:
                            await egress.check(
                                "probe.example", socket_path=sock_path, timeout_s=1.0
                            )
                        assert ei.value.error_class == "busy"
                        await asyncio.gather(*drop_tasks)
                    await egress.ping(socket_path=sock_path, timeout_s=1.0)
                    release.set()
                    await asyncio.gather(*blockers)
                finally:
                    release.set()

    asyncio.run(_run())


def test_multi_ip_unresponsive_frees_slot_within_one_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    third_public = str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("1.1.1.1")) + 1))
    mode = {"ips": ["1.1.1.1", "8.8.8.8", third_public]}

    def _slow_dns(_host: str, _port: int) -> list[str]:
        time.sleep(0.05)
        return list(mode["ips"])

    real_socket = socket.socket

    class _HangingSocket:
        def __init__(self, _family: int, _sock_type: int) -> None:
            self._t: float = 1.0

        def settimeout(self, t: float | None) -> None:
            self._t = 1.0 if t is None else float(t)

        def bind(self, _addr: tuple[str, int]) -> None:
            return

        def getsockname(self) -> tuple[str, int]:
            return (constants.DEFAULT_PROXY_HOST, 45000)

        def connect(self, _addr: tuple[str, int]) -> None:
            time.sleep(self._t)
            raise TimeoutError("blackholed")

        def close(self) -> None:
            return

    def _socket_factory(family: int = -1, sock_type: int = -1, *args: Any, **kwargs: Any) -> Any:
        if family == socket.AF_INET:
            return _HangingSocket(family, sock_type)
        return real_socket(family, sock_type, *args, **kwargs)

    monkeypatch.setattr(net.socket, "socket", _socket_factory)

    async def _run() -> None:
        budget = 0.35
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                base_resolver=_slow_dns,
                bind_check=lambda _ip: True,
                remote_budget_s=budget,
                max_active=1,
            )
            async with srv:
                t0 = time.monotonic()
                res = await egress.check(
                    "multi-timeout.example", socket_path=sock_path, timeout_s=2.0
                )
                elapsed = time.monotonic() - t0
                assert res.kind == "transient" and res.error_class == "remote_timeout"
                assert elapsed < budget + 1.0
                assert srv.active_checks == 0

                # Slot is already free: next check is not rejected as busy
                mode["ips"] = []
                res2 = await egress.check("next.example", socket_path=sock_path, timeout_s=2.0)
                assert res2.kind == "transient" and res2.error_class == "dns"

    asyncio.run(_run())


def test_named_claim_fetches_that_name(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, str | None]] = []
    pk_alice = "a" * 64
    pk_root = "b" * 64

    def _fake_fetch_name(
        domain: str,
        name: str,
        *,
        timeout_s: float = 5.0,
        max_bytes: int = 65_536,
        resolver: Any = None,
        allow_loopback: bool = False,
        base_url: str | None = None,
        source_ip: str | None = None,
    ) -> nip05.Nip05Result:
        calls.append((domain, name, source_ip))
        if domain == "example.org" and name == "alice":
            return nip05.Nip05Result("found", pk_alice, "ok")
        if domain == "example.org" and name == "_":
            return nip05.Nip05Result("found", pk_root, "ok")
        return nip05.Nip05Result("absent", None, "absent")

    monkeypatch.setattr(egress.nip05, "fetch_name", _fake_fetch_name)

    async def _run() -> None:
        with _short_sock_path() as sock_path:
            srv = egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                bind_check=lambda _ip: True,
            )
            async with srv:
                r_named = await egress.check("alice@example.org", socket_path=sock_path)
                assert r_named.kind == "found" and r_named.pubkey == pk_alice

                r_root = await egress.check("example.org", socket_path=sock_path)
                assert r_root.kind == "found" and r_root.pubkey == pk_root

        assert calls == [
            ("example.org", "alice", constants.DEFAULT_PROXY_HOST),
            ("example.org", "_", constants.DEFAULT_PROXY_HOST),
        ]

    asyncio.run(_run())
