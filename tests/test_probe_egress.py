"""Tests for M15 Step 0: fail-closed BitTorrent probe egress source binding."""

from __future__ import annotations

import asyncio
import socket

import pytest

from shardbee.bounty.probe import (
    ProbeEgressError,
    _bt_v2_peer,
    parse_probe_egress_config,
    probe_bt_reachable,
)

_BT_PSTR = b"\x13BitTorrent protocol"


def _make_fake_bt_server(info_hash: bytes, peer_id: bytes):
    seen_peers: list[str] = []
    seen_bytes: list[bytes] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if isinstance(peer, tuple) and peer:
            seen_peers.append(str(peer[0]))
        try:
            data = await asyncio.wait_for(reader.readexactly(68), timeout=2.0)
            seen_bytes.append(data)
            writer.write(_BT_PSTR + b"\x00\x00\x00\x00\x00\x00\x00\x10" + info_hash + peer_id)
            await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, OSError):
            pass
        finally:
            writer.close()

    return _handle, seen_peers, seen_bytes


def test_parse_probe_egress_config_validation_and_forbidden() -> None:
    cfg = parse_probe_egress_config(
        outgoing="198.51.100.20, 2001:db8::20",
        forbidden="198.51.100.10,203.0.113.10",
        read_env=False,
    )
    assert cfg.ipv4 == "198.51.100.20"
    assert cfg.ipv6 == "2001:db8::20"
    assert cfg.forbidden == frozenset({"198.51.100.10", "203.0.113.10"})

    # Configured outgoing IP overlaps forbidden list -> fail closed.
    with pytest.raises(ProbeEgressError, match="SHARDBEE_FORBIDDEN_BT_IPS"):
        parse_probe_egress_config(
            outgoing="198.51.100.10",
            forbidden="198.51.100.10",
            read_env=False,
        )

    # IPv4-mapped IPv6 form also blocked against IPv4 forbidden entry.
    with pytest.raises(ProbeEgressError, match="SHARDBEE_FORBIDDEN_BT_IPS"):
        parse_probe_egress_config(
            outgoing="::ffff:198.51.100.10",
            forbidden="198.51.100.10",
            read_env=False,
        )

    # Wildcard rejected.
    for bad in ("0.0.0.0", "::", "not-an-ip"):
        with pytest.raises(ProbeEgressError):
            parse_probe_egress_config(outgoing=bad, read_env=False)

    # Duplicate address family rejected.
    with pytest.raises(ProbeEgressError, match="multiple IPv4"):
        parse_probe_egress_config(outgoing="198.51.100.20,198.51.100.21", read_env=False)

    # require_outgoing fails closed when unset.
    with pytest.raises(ProbeEgressError, match="must be configured"):
        parse_probe_egress_config(outgoing="", read_env=False, require_outgoing=True)

    # verify_bind checks local host forbidden ownership when outgoing is unset.
    with pytest.raises(ProbeEgressError, match="host owns forbidden"):
        parse_probe_egress_config(
            outgoing="",
            forbidden="198.51.100.10",
            read_env=False,
            verify_bind=True,
            local_ips=frozenset({"127.0.0.1", "198.51.100.10"}),
        )

    # verify_bind succeeds on loopback and fails closed on non-local address.
    ok_cfg = parse_probe_egress_config(
        outgoing="127.0.0.2",
        forbidden="198.51.100.10",
        read_env=False,
        verify_bind=True,
    )
    assert ok_cfg.ipv4 == "127.0.0.2"

    with pytest.raises(ProbeEgressError, match="bt_egress_bind_failed"):
        parse_probe_egress_config(
            outgoing="192.0.2.99",
            read_env=False,
            verify_bind=True,
        )


def test_probe_uses_configured_outgoing_source(monkeypatch: pytest.MonkeyPatch) -> None:
    info_hash = b"\x11" * 20
    peer_id = b"-SBTEST0000000000001"
    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "127.0.0.2")
    monkeypatch.setenv("SHARDBEE_FORBIDDEN_BT_IPS", "198.51.100.10")

    async def _run() -> None:
        handler, seen_peers, seen_bytes = _make_fake_bt_server(info_hash, peer_id)
        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            res = await probe_bt_reachable(
                endpoint=f"127.0.0.1:{port}",
                info_hash_20=info_hash,
                expected_peer_id=peer_id.hex(),
                allow_loopback=True,
            )
            assert res.ok, res
            assert seen_peers == ["127.0.0.2"]
            assert len(seen_bytes) == 1
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(_run())


def test_probe_refuses_forbidden_source_before_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    info_hash = b"\x22" * 20
    peer_id = b"-SBTEST0000000000002"

    # Case 1: configured SHARDBEE_BT_OUTGOING is forbidden -> refused before connect.
    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "127.0.0.1")
    monkeypatch.setenv("SHARDBEE_FORBIDDEN_BT_IPS", "127.0.0.1")

    async def _run_case1() -> None:
        handler, seen_peers, seen_bytes = _make_fake_bt_server(info_hash, peer_id)
        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            with pytest.raises(ProbeEgressError, match="SHARDBEE_FORBIDDEN_BT_IPS"):
                await probe_bt_reachable(
                    endpoint=f"127.0.0.1:{port}",
                    info_hash_20=info_hash,
                    expected_peer_id=peer_id.hex(),
                    allow_loopback=True,
                )
            assert seen_peers == []
            assert seen_bytes == []
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(_run_case1())

    # Case 2: SHARDBEE_BT_OUTGOING unset, route selects forbidden 127.0.0.1 -> refused before connect.
    monkeypatch.delenv("SHARDBEE_BT_OUTGOING", raising=False)
    monkeypatch.setenv("SHARDBEE_FORBIDDEN_BT_IPS", "127.0.0.1")

    async def _run_case2() -> None:
        handler, seen_peers, seen_bytes = _make_fake_bt_server(info_hash, peer_id)
        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            with pytest.raises(ProbeEgressError, match="bt_egress_forbidden_source"):
                await probe_bt_reachable(
                    endpoint=f"127.0.0.1:{port}",
                    info_hash_20=info_hash,
                    expected_peer_id=peer_id.hex(),
                    allow_loopback=True,
                )
            assert seen_peers == []
            assert seen_bytes == []
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(_run_case2())

    # Case 3: post-connect sockname check catches forbidden source even if precheck skipped.
    monkeypatch.setattr("shardbee.bounty.probe._check_route_source_not_forbidden", lambda *a: None)

    async def _run_case3() -> None:
        handler, _seen_peers, seen_bytes = _make_fake_bt_server(info_hash, peer_id)
        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            with pytest.raises(ProbeEgressError, match="bt_egress_forbidden_source:127.0.0.1"):
                await probe_bt_reachable(
                    endpoint=f"127.0.0.1:{port}",
                    info_hash_20=info_hash,
                    expected_peer_id=peer_id.hex(),
                    allow_loopback=True,
                )
            # Socket closed BEFORE any handshake bytes were written.
            assert seen_bytes == []
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(_run_case3())


def test_probe_route_check_oserror_fails_closed_when_forbidden_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """m2: if route lookup raises OSError while SHARDBEE_FORBIDDEN_BT_IPS is set, fail closed."""
    monkeypatch.delenv("SHARDBEE_BT_OUTGOING", raising=False)
    monkeypatch.setenv("SHARDBEE_FORBIDDEN_BT_IPS", "198.51.100.10")

    real_socket = socket.socket

    class _FailingSock:
        def connect(self, _addr: tuple[str, int]) -> None:
            raise OSError("network unreachable")

        def close(self) -> None:
            pass

    def _dgram_fails(
        family: int = socket.AF_INET, type: int = socket.SOCK_STREAM, *a: object, **kw: object
    ):
        if type == socket.SOCK_DGRAM:
            return _FailingSock()
        return real_socket(family, type, *a, **kw)

    monkeypatch.setattr("shardbee.bounty.probe.socket.socket", _dgram_fails)

    async def _run() -> None:
        with pytest.raises(ProbeEgressError, match="bt_egress_route_check_failed"):
            await probe_bt_reachable(
                endpoint="127.0.0.1:6881",
                info_hash_20=b"\x55" * 20,
                expected_peer_id=(b"\x00" * 20).hex(),
                allow_loopback=True,
            )

    asyncio.run(_run())


def test_probe_bind_failure_raises_egress_error_not_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "192.0.2.99")
    monkeypatch.delenv("SHARDBEE_FORBIDDEN_BT_IPS", raising=False)

    async def _run() -> None:
        with pytest.raises(ProbeEgressError, match="bt_egress_bind_failed"):
            await probe_bt_reachable(
                endpoint="127.0.0.1:6881",
                info_hash_20=b"\x33" * 20,
                expected_peer_id=(b"\x00" * 20).hex(),
                allow_loopback=True,
            )

    asyncio.run(_run())


def test_probe_refuses_ipv6_without_ipv6_source_and_allows_with_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    info_hash = b"\x44" * 20
    peer_id = b"-SBTEST0000000000004"

    # Unset SHARDBEE_BT_OUTGOING -> non-loopback IPv6 refused without connecting.
    monkeypatch.delenv("SHARDBEE_BT_OUTGOING", raising=False)
    monkeypatch.delenv("SHARDBEE_FORBIDDEN_BT_IPS", raising=False)

    async def _run_refused_direct(target_ip: str) -> None:
        with pytest.raises(ProbeEgressError, match="bt_egress_ipv6_unconfigured"):
            async with _bt_v2_peer(target_ip, 6881, info_hash, b"-SBPR01-"):
                pass

    async def _run_refused_target(target_ip: str, *, allow_loopback: bool) -> None:
        await _run_refused_direct(target_ip)
        with pytest.raises(ProbeEgressError, match="bt_egress_ipv6_unconfigured"):
            await probe_bt_reachable(
                endpoint=f"[{target_ip}]:6881",
                info_hash_20=info_hash,
                expected_peer_id=peer_id.hex(),
                allow_loopback=allow_loopback,
            )

    asyncio.run(_run_refused_direct("2001:db8::1"))

    # IPv4-only SHARDBEE_BT_OUTGOING -> even loopback IPv6 refused (never falls back unbound!).
    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "127.0.0.2")
    asyncio.run(_run_refused_target("::1", allow_loopback=True))

    # SHARDBEE_FORBIDDEN_BT_IPS set without IPv6 source -> loopback IPv6 also refused.
    monkeypatch.delenv("SHARDBEE_BT_OUTGOING", raising=False)
    monkeypatch.setenv("SHARDBEE_FORBIDDEN_BT_IPS", "198.51.100.10")
    asyncio.run(_run_refused_target("::1", allow_loopback=True))
    monkeypatch.delenv("SHARDBEE_FORBIDDEN_BT_IPS", raising=False)

    # Configured IPv6 source ::1 -> allowed if kernel supports IPv6 loopback.
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            s.bind(("::1", 0))
        finally:
            s.close()
    except OSError:
        pytest.skip("IPv6 loopback unavailable in kernel")

    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "127.0.0.2,::1")

    async def _run_allowed() -> None:
        handler, seen_peers, seen_bytes = _make_fake_bt_server(info_hash, peer_id)
        srv = await asyncio.start_server(handler, "::1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            res = await probe_bt_reachable(
                endpoint=f"[::1]:{port}",
                info_hash_20=info_hash,
                expected_peer_id=peer_id.hex(),
                allow_loopback=True,
            )
            assert res.ok, res
            assert seen_peers == ["::1"]
            assert len(seen_bytes) == 1
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(_run_allowed())
