"""Commit 1 tests: shared libtorrent-free NIP-05 parser, refusal rules, and fetch_name."""

from __future__ import annotations

import http.client
import http.server
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Self
from urllib.parse import parse_qs, urlsplit

import pytest

from shardbee import constants, net, nip05, safety

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_parse_domain_rules() -> None:
    assert nip05.parse_domain("Example.ORG") == "example.org"
    assert nip05.parse_domain("sub.example.co.uk") == "sub.example.co.uk"
    assert nip05.parse_domain("a.b") == "a.b"
    assert nip05.parse_domain("a1-b2.c3-d4.io") == "a1-b2.c3-d4.io"
    assert nip05.parse_domain("xn--bcher-kva.example") == "xn--bcher-kva.example"
    assert nip05.parse_domain("foo.xn--p1ai") == "foo.xn--p1ai"

    # Exactly 64 chars passes; 65 fails
    dom64 = ("a" * 52) + ".example.org"
    assert len(dom64) == 64
    assert nip05.parse_domain(dom64) == dom64
    assert nip05.parse_domain("a" + dom64) is None

    # Rejected cases: single label, localhost, IPs, ports, paths, hyphens, trailing dot, unicode
    for bad in (
        "",
        "localhost",
        "example",
        "1.2.3.4",
        "192.0.2.1",
        "127.0.0.1",
        "0x7f.1",
        "127.0x1",
        "0x7f.0x1",
        "192.0.2.0x1",
        "[::1]",
        "::1",
        "example.org:443",
        "example.org/path",
        "https://example.org",
        "example.org.",
        ".example.org",
        "example..org",
        "-example.org",
        "example-.org",
        "example.-org",
        "example.123",
        " example.org",
        "example.org ",
        "bücher.example",
        "ex\u00e9mple.org",
        "example_host.org",
        ("a" * 64) + ".io",  # label > 63 chars and total > 64
    ):
        assert nip05.parse_domain(bad) is None, f"expected None for {bad!r}"

    assert nip05.parse_domain(None) is None  # type: ignore[arg-type]
    assert nip05.parse_domain(123) is None  # type: ignore[arg-type]


def test_refused_domains_and_root_vs_address_rules() -> None:
    of_host = (urlsplit(constants.DEFAULT_OF_API).hostname or "").lower()
    pf_host = (urlsplit(constants.DEFAULT_PF_API).hostname or "").lower()
    assert of_host and pf_host

    for refused in (
        "shardbee.com",
        "sub.shardbee.com",
        "my-shardbee.example.org",
        "shardbee.ai",
        "SHARDBEE.NET",
        of_host,
        f"sub.{of_host}",
        f"not{of_host}",
        f"my{of_host}.uk",
        pf_host,
        f"a.b.{pf_host}",
    ):
        assert nip05.is_refused_domain(refused) is True, refused
        assert nip05.parse_root_claim(f"_@{refused}") is None, refused

    for allowed in (
        "example.org",
        "alice.github.io",
        f"not{pf_host}",
        "xn--bcher-kva.example",
    ):
        assert nip05.is_refused_domain(allowed) is False, allowed
        assert nip05.parse_root_claim(f"_@{allowed}") == allowed

    # parse_address accepts named addresses and refused domains (used by `shardbee profile`)
    assert nip05.parse_address("crawler@shardbee.com") == ("crawler", "shardbee.com")
    assert nip05.parse_address("Curator@ShardBee.COM") == ("curator", "shardbee.com")
    assert nip05.parse_address("_@shardbee.com") == ("_", "shardbee.com")
    assert nip05.parse_address("alice.bob-1_2@Example.Org") == ("alice.bob-1_2", "example.org")
    assert nip05.parse_address("alice@example.org") == ("alice", "example.org")

    # parse_root_claim strictly accepts ONLY _@domain on non-refused domains
    assert nip05.parse_root_claim("alice@example.org") is None
    assert nip05.parse_root_claim("crawler@shardbee.com") is None
    assert nip05.parse_root_claim("_@shardbee.com") is None
    assert nip05.parse_root_claim("_@Example.ORG") == "example.org"
    assert nip05.parse_root_claim("example.org") is None
    assert nip05.parse_root_claim("@example.org") is None
    assert nip05.parse_root_claim("a@b@example.org") is None
    assert nip05.parse_root_claim("al ice@example.org") is None
    assert nip05.parse_root_claim("ü@example.org") is None


class _Nip05TestServer:
    def __init__(self, handler_fn: Any) -> None:
        self._handler_fn = handler_fn
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self.requests: list[tuple[str, dict[str, str]]] = []

    def __enter__(self) -> Self:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                parent.requests.append((self.path, hdrs))
                parent._handler_fn(self)

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def test_fetch_name_all_response_table_cases() -> None:
    pk_good = "a" * 64
    mode: dict[str, Any] = {"case": "ok"}

    def _handle(req: http.server.BaseHTTPRequestHandler) -> None:
        c = mode["case"]
        parsed = urlsplit(req.path)
        qs = parse_qs(parsed.query)
        q_name = qs.get("name", [""])[0]

        if c == "ok":
            body = json.dumps({"names": {q_name: pk_good}}).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Type", "application/json")
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "missing_name":
            body = json.dumps({"names": {"other": pk_good}}).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "malformed_pk_upper":
            body = json.dumps({"names": {q_name: "A" * 64}}).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "malformed_pk_short":
            body = json.dumps({"names": {q_name: "abcd"}}).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "malformed_pk_non_str":
            body = json.dumps({"names": {q_name: 12345}}).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c in (404, 410, 500, 503, 403):
            req.send_response(c)
            req.send_header("Content-Length", "0")
            req.end_headers()
        elif c == "invalid_json":
            body = b"{not-json"
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "no_names":
            body = json.dumps({"relays": {}}).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "names_not_dict":
            body = json.dumps({"names": ["_"]}).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "root_not_dict":
            body = json.dumps(["not", "a", "dict"]).encode("utf-8")
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "oversized":
            body = b'{"names":{"_":"' + (b"a" * 2048) + b'"}}'
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif c == "redirect":
            req.send_response(302)
            req.send_header("Location", "https://example.org/.well-known/nostr.json?name=_")
            req.send_header("Content-Length", "0")
            req.end_headers()
        elif c == "slow_headers":
            time.sleep(0.5)
            req.send_response(200)
            req.send_header("Content-Length", "2")
            req.end_headers()
            try:
                req.wfile.write(b"{}")
            except OSError:
                pass
        elif c == "slow_body":
            req.send_response(200)
            req.send_header("Content-Length", "64")
            req.end_headers()
            try:
                req.wfile.write(b'{"names":')
                req.wfile.flush()
                time.sleep(0.5)
                req.wfile.write(b" " * 55)
            except OSError:
                pass

    with _Nip05TestServer(_handle) as srv:
        # 1. Found + headers + never refuses shardbee.com
        mode["case"] = "ok"
        res = nip05.fetch_name(
            "shardbee.com", "crawler", allow_loopback=True, base_url=srv.base_url
        )
        assert res == nip05.Nip05Result("found", pk_good, "ok")
        req_path, req_hdrs = srv.requests[-1]
        assert req_path == "/.well-known/nostr.json?name=crawler"
        assert req_hdrs["user-agent"] == constants.NEUTRAL_USER_AGENT
        assert req_hdrs["accept"] == "application/json"

        # 2. 200 with missing or malformed pubkey -> absent
        for case in (
            "missing_name",
            "malformed_pk_upper",
            "malformed_pk_short",
            "malformed_pk_non_str",
        ):
            mode["case"] = case
            r = nip05.fetch_name("example.org", "_", allow_loopback=True, base_url=srv.base_url)
            assert r.kind == "absent" and r.pubkey is None, (case, r)

        # 3. 404 / 410 -> absent
        for code in (404, 410):
            mode["case"] = code
            r = nip05.fetch_name("example.org", "_", allow_loopback=True, base_url=srv.base_url)
            assert r.kind == "absent" and r.pubkey is None, (code, r)

        # 4. 200 invalid JSON, missing names, non-dict names, non-dict root -> transient
        for case in ("invalid_json", "no_names", "names_not_dict", "root_not_dict"):
            mode["case"] = case
            r = nip05.fetch_name("example.org", "_", allow_loopback=True, base_url=srv.base_url)
            assert r.kind == "transient" and r.pubkey is None and r.error_class == "bad_document", (
                case,
                r,
            )

        # 5. Oversized body -> transient
        mode["case"] = "oversized"
        r_big = nip05.fetch_name(
            "example.org", "_", max_bytes=128, allow_loopback=True, base_url=srv.base_url
        )
        assert (
            r_big.kind == "transient"
            and r_big.pubkey is None
            and r_big.error_class == "bad_document"
        )

        # 6. Redirect and other non-200 statuses -> transient (never followed)
        for case in ("redirect", 500, 503, 403):
            mode["case"] = case
            before_n = len(srv.requests)
            r = nip05.fetch_name("example.org", "_", allow_loopback=True, base_url=srv.base_url)
            assert r.kind == "transient" and r.pubkey is None and r.error_class == "http_status", (
                case,
                r,
            )
            assert len(srv.requests) == before_n + 1

        # 7. Timeouts (headers and body) -> transient
        for case in ("slow_headers", "slow_body"):
            mode["case"] = case
            t0 = time.monotonic()
            r = nip05.fetch_name(
                "example.org", "_", timeout_s=0.15, allow_loopback=True, base_url=srv.base_url
            )
            elapsed = time.monotonic() - t0
            assert (
                r.kind == "transient" and r.pubkey is None and r.error_class == "remote_timeout"
            ), (case, r)
            assert elapsed < 1.5

        # 8. http:// disallowed without allow_loopback=True
        r_no_lb = nip05.fetch_name("example.org", "_", allow_loopback=False, base_url=srv.base_url)
        assert (
            r_no_lb.kind == "transient"
            and r_no_lb.pubkey is None
            and r_no_lb.error_class == "refused"
        )


def test_fetch_name_dns_blocked_ip_and_tls_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    # DNS failure -> transient
    def _dns_fail(_host: str, _port: int) -> list[str]:
        raise OSError("nxdomain")

    r_dns = nip05.fetch_name("example.org", "_", resolver=_dns_fail)
    assert r_dns.kind == "transient" and r_dns.pubkey is None

    # Blocked IP (TEST-NET-1 192.0.2.1 is non-public) -> transient without connecting
    r_ssrf = nip05.fetch_name("example.org", "_", resolver=lambda _h, _p: ["192.0.2.1"])
    assert r_ssrf.kind == "transient" and r_ssrf.pubkey is None

    # TLS error -> transient
    def _tls_fail(*_a: Any, **_kw: Any) -> Any:
        raise ssl.SSLCertVerificationError("bad cert")

    monkeypatch.setattr(nip05.net, "_connect_pinned", _tls_fail)
    r_tls = nip05.fetch_name("example.org", "_", resolver=lambda _h, _p: ["1.1.1.1"])
    assert r_tls.kind == "transient" and r_tls.pubkey is None

    # Connection refused on loopback -> transient
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()
    r_ref = nip05.fetch_name(
        "example.org",
        "_",
        allow_loopback=True,
        base_url=f"http://127.0.0.1:{closed_port}",
    )
    assert r_ref.kind == "transient" and r_ref.pubkey is None


def test_nip05_imports_without_libtorrent(tmp_path: Path) -> None:
    env = {
        "HOME": str(tmp_path),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(REPO_ROOT / "src"),
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.modules['libtorrent'] = None; "
                "import shardbee.nip05 as m; "
                "assert m.parse_root_claim('_@example.org') == 'example.org'; "
                "print('OK')"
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


def test_source_bound_connect_order_and_retry_binds_each_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[int, str, Any]] = []
    created: list[Any] = []

    class _RecordingSocket:
        def __init__(self, family: int, sock_type: int) -> None:
            self.idx = len(created)
            self.family = family
            self.sock_type = sock_type
            self.bound_to: tuple[str, int] | None = None
            self.closed = False
            created.append(self)
            events.append((self.idx, "socket", (family, sock_type)))

        def settimeout(self, t: float | None) -> None:
            events.append((self.idx, "settimeout", t))

        def bind(self, addr: tuple[str, int]) -> None:
            self.bound_to = addr
            events.append((self.idx, "bind", addr))

        def getsockname(self) -> tuple[str, int]:
            events.append((self.idx, "getsockname", self.bound_to))
            assert self.bound_to is not None
            return (self.bound_to[0], 40000 + self.idx)

        def connect(self, addr: tuple[str, int]) -> None:
            events.append((self.idx, "connect", addr))
            if addr[0] == "1.1.1.1":
                raise ConnectionRefusedError("first target refused")

        def close(self) -> None:
            self.closed = True
            events.append((self.idx, "close", None))

    def _forbid_create_connection(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("create_connection must not be used when source_ip is set")

    monkeypatch.setattr(net.socket, "socket", _RecordingSocket)
    monkeypatch.setattr(net.socket, "create_connection", _forbid_create_connection)

    sock = net._connect_pinned(
        "example.org", 443, ["1.1.1.1", "8.8.8.8"], timeout=3.5, source_ip="192.0.2.10"
    )
    assert sock is created[1]
    assert created[0].closed is True
    assert created[1].closed is False

    # Every address tried must run bind -> getsockname -> connect in strict order.
    for idx, target in ((0, "1.1.1.1"), (1, "8.8.8.8")):
        ops = [ev[1] for ev in events if ev[0] == idx]
        assert ops[:5] == ["socket", "settimeout", "bind", "getsockname", "connect"]
        assert (idx, "bind", ("192.0.2.10", 0)) in events
        assert (idx, "connect", (target, 443)) in events


def test_source_bound_bind_failure_and_mismatch_never_connect_or_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Bind failure: no connect, no second address tried, socket closed, fetch_name -> bind_failed
    attempts: list[str] = []
    closed_flags: list[bool] = []

    class _BindFailSocket:
        def __init__(self, _family: int, _sock_type: int) -> None:
            attempts.append("socket")
            self._closed = False

        def settimeout(self, _t: float | None) -> None:
            attempts.append("settimeout")

        def bind(self, _addr: tuple[str, int]) -> None:
            attempts.append("bind")
            raise OSError(99, "Cannot assign requested address")

        def getsockname(self) -> tuple[str, int]:
            attempts.append("getsockname")
            raise AssertionError("getsockname must not run after bind failure")

        def connect(self, _addr: tuple[str, int]) -> None:
            attempts.append("connect")
            raise AssertionError("connect must never run after bind failure")

        def close(self) -> None:
            self._closed = True
            closed_flags.append(True)

    monkeypatch.setattr(net.socket, "socket", _BindFailSocket)
    with pytest.raises(net.EgressBindError):
        net._connect_pinned(
            "example.org", 443, ["1.1.1.1", "8.8.8.8"], timeout=2.0, source_ip="192.0.2.10"
        )
    assert attempts == ["socket", "settimeout", "bind"]
    assert closed_flags == [True]

    attempts.clear()
    closed_flags.clear()
    res_bind = nip05.fetch_name(
        "example.org",
        "_",
        resolver=lambda _h, _p: ["1.1.1.1", "8.8.8.8"],
        source_ip="192.0.2.10",
    )
    assert res_bind.kind == "transient"
    assert res_bind.pubkey is None
    assert res_bind.error_class == "bind_failed"
    assert "connect" not in attempts
    assert attempts == ["socket", "settimeout", "bind"]

    # 2. getsockname mismatch: no connect, no second address tried, socket closed, bind_failed
    mismatch_ops: list[str] = []
    mismatch_closed: list[bool] = []

    class _MismatchSocket:
        def __init__(self, _family: int, _sock_type: int) -> None:
            mismatch_ops.append("socket")

        def settimeout(self, _t: float | None) -> None:
            mismatch_ops.append("settimeout")

        def bind(self, _addr: tuple[str, int]) -> None:
            mismatch_ops.append("bind")

        def getsockname(self) -> tuple[str, int]:
            mismatch_ops.append("getsockname")
            return ("198.51.100.99", 50000)

        def connect(self, _addr: tuple[str, int]) -> None:
            mismatch_ops.append("connect")
            raise AssertionError("connect must never run after source mismatch")

        def close(self) -> None:
            mismatch_closed.append(True)

    monkeypatch.setattr(net.socket, "socket", _MismatchSocket)
    res_mis = nip05.fetch_name(
        "example.org",
        "_",
        resolver=lambda _h, _p: ["1.1.1.1", "8.8.8.8"],
        source_ip="192.0.2.10",
    )
    assert res_mis.kind == "transient"
    assert res_mis.pubkey is None
    assert res_mis.error_class == "bind_failed"
    assert mismatch_ops == ["socket", "settimeout", "bind", "getsockname"]
    assert mismatch_closed == [True]

    # 3. Direct non-IPv4 target or wildcard/multicast/broadcast source raises EgressBindError without creating a socket
    pub_v6 = str(ipaddress.IPv6Address(0x2606_4700_4700_0000_0000_0000_0000_1111))
    mismatch_ops.clear()
    with pytest.raises(net.EgressBindError):
        net._connect_pinned("example.org", 443, [pub_v6], timeout=2.0, source_ip="192.0.2.10")
    for bad_src in (
        "0.0.0.0",
        str(ipaddress.IPv4Address((224 << 24) | 1)),
        str(ipaddress.IPv4Address(0xFFFFFFFF)),
    ):
        with pytest.raises(net.EgressBindError):
            net._connect_pinned("example.org", 443, ["1.1.1.1"], timeout=2.0, source_ip=bad_src)
    assert mismatch_ops == []


def test_source_bound_ipv4_filtering_mixed_ipv6_only_and_blocked_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub_v6 = str(ipaddress.IPv6Address(0x2606_4700_4700_0000_0000_0000_0000_1111))
    loopback_v6 = str(ipaddress.IPv6Address(1))
    mapped_blocked = str(
        ipaddress.IPv6Address((0xFFFF << 32) | int(ipaddress.IPv4Address("192.0.2.1")))
    )
    dialed: list[list[str]] = []

    def _spy_connect(
        _host: str,
        _port: int,
        ips: list[str],
        _timeout: float | None,
        _ctx: ssl.SSLContext | None = None,
        *,
        source_ip: str | None = None,
    ) -> Any:
        dialed.append(list(ips))
        assert source_ip == "192.0.2.10"
        raise ConnectionRefusedError("stop after recording dialed IPs")

    monkeypatch.setattr(net, "_connect_pinned", _spy_connect)

    # 1. Mixed A and AAAA -> dials ONLY IPv4
    res_mixed = nip05.fetch_name(
        "example.org",
        "_",
        resolver=lambda _h, _p: [pub_v6, "1.1.1.1", "8.8.8.8"],
        source_ip="192.0.2.10",
    )
    assert res_mixed.kind == "transient" and res_mixed.error_class == "connect"
    assert dialed == [["1.1.1.1", "8.8.8.8"]]

    # 2. IPv6-only answer -> dns with zero dials
    dialed.clear()
    res_v6_only = nip05.fetch_name(
        "example.org",
        "_",
        resolver=lambda _h, _p: [pub_v6],
        source_ip="192.0.2.10",
    )
    assert res_v6_only.kind == "transient" and res_v6_only.error_class == "dns"
    assert dialed == []

    # 3. Mixed answers containing any blocked address (v4, v6, or v4-mapped) -> blocked_address, zero dials
    for blocked_mix in (
        ["1.1.1.1", "192.0.2.1"],
        ["1.1.1.1", loopback_v6],
        ["1.1.1.1", mapped_blocked],
    ):
        dialed.clear()
        res_blk = nip05.fetch_name(
            "example.org",
            "_",
            resolver=lambda _h, _p, ips=blocked_mix: ips,
            source_ip="192.0.2.10",
        )
        assert res_blk.kind == "transient" and res_blk.error_class == "blocked_address", (
            blocked_mix,
            res_blk,
        )
        assert dialed == []


def test_source_bound_timeout_none_and_unbound_create_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Bound path with timeout=None sets 10.0s before connect, then clears to None after connect
    timeouts: list[float | None] = []
    call_log: list[str] = []

    class _TimeoutRecSocket:
        def __init__(self, _family: int, _sock_type: int) -> None:
            call_log.append("socket")

        def settimeout(self, t: float | None) -> None:
            timeouts.append(t)
            call_log.append(f"settimeout:{t}")

        def bind(self, _addr: tuple[str, int]) -> None:
            call_log.append("bind")

        def getsockname(self) -> tuple[str, int]:
            call_log.append("getsockname")
            return ("192.0.2.10", 45000)

        def connect(self, _addr: tuple[str, int]) -> None:
            call_log.append("connect")

        def close(self) -> None:
            call_log.append("close")

    monkeypatch.setattr(net.socket, "socket", _TimeoutRecSocket)
    sock = net._connect_pinned(
        "example.org", 443, ["1.1.1.1"], timeout=None, source_ip="192.0.2.10"
    )
    assert isinstance(sock, _TimeoutRecSocket)
    assert timeouts == [10.0, None]
    assert call_log == [
        "socket",
        "settimeout:10.0",
        "bind",
        "getsockname",
        "connect",
        "settimeout:None",
    ]

    # 2. Unbound path (source_ip=None) keeps socket.create_connection exactly as before
    cc_calls: list[tuple[tuple[str, int], float]] = []

    class _DummyCCSock:
        def __init__(self) -> None:
            self.cleared = False

        def settimeout(self, t: float | None) -> None:
            if t is None:
                self.cleared = True

        def close(self) -> None:
            return

    dummy = _DummyCCSock()

    def _fake_create_connection(addr: tuple[str, int], timeout: float) -> Any:
        cc_calls.append((addr, timeout))
        return dummy

    def _forbid_raw_socket(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("unbound path must use socket.create_connection")

    monkeypatch.setattr(net.socket, "create_connection", _fake_create_connection)
    monkeypatch.setattr(net.socket, "socket", _forbid_raw_socket)
    got = net._connect_pinned("example.org", 443, ["1.1.1.1"], timeout=None)
    assert got is dummy
    assert cc_calls == [(("1.1.1.1", 443), 10.0)]
    assert dummy.cleared is True


def test_fetch_name_error_class_table_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Invalid base_url -> refused
    r_empty = nip05.fetch_name("example.org", "_", base_url="")
    assert r_empty.kind == "transient" and r_empty.error_class == "refused"
    r_bad_type = nip05.fetch_name("example.org", "_", base_url=123)  # type: ignore[arg-type]
    assert r_bad_type.kind == "transient" and r_bad_type.error_class == "refused"

    # 2. HTTP without allow_loopback -> refused
    r_http = nip05.fetch_name(
        "example.org", "_", allow_loopback=False, base_url=f"http://{constants.DEFAULT_PROXY_HOST}"
    )
    assert r_http.kind == "transient" and r_http.error_class == "refused"

    # 3. Direct exception classes via _connect_pinned / resolver
    cases: list[tuple[Exception, str]] = [
        (net.EgressBindError("bind fail"), "bind_failed"),
        (TimeoutError("connect timed out"), "remote_timeout"),
        (ssl.SSLError("tls handshake failed"), "tls"),
        (safety.DNSResolutionError("nxdomain"), "dns"),
        (safety.SSRFError("blocked"), "blocked_address"),
        (safety.SafetyError("unsafe"), "blocked_address"),
        (http.client.BadStatusLine("bad"), "bad_document"),
        (http.client.RemoteDisconnected("closed"), "bad_document"),
        (OSError("network unreachable"), "connect"),
    ]
    for exc_obj, expected_cls in cases:

        def _raise_exc(*_a: Any, _exc: Exception = exc_obj, **_kw: Any) -> Any:
            raise _exc

        monkeypatch.setattr(nip05.net, "_connect_pinned", _raise_exc)
        res = nip05.fetch_name("example.org", "_", resolver=lambda _h, _p: ["1.1.1.1"])
        assert res.kind == "transient", (exc_obj, res)
        assert res.pubkey is None, (exc_obj, res)
        assert res.error_class == expected_cls, (exc_obj, res)
        assert res.detail, (exc_obj, res)


def test_parse_and_split_badge_claim_rules() -> None:
    of_host = (urlsplit(constants.DEFAULT_OF_API).hostname or "").lower()
    pf_host = (urlsplit(constants.DEFAULT_PF_API).hostname or "").lower()
    assert of_host and pf_host
    assert nip05.MAX_BADGE_NAME_LEN == 32

    # Root claims: bare domain or _@domain normalize to bare domain
    assert nip05.parse_badge_claim("example.org") == "example.org"
    assert nip05.parse_badge_claim("Example.ORG") == "example.org"
    assert nip05.parse_badge_claim("_@example.org") == "example.org"
    assert nip05.parse_badge_claim("_@Example.ORG") == "example.org"
    assert nip05.split_badge_claim("example.org") == ("_", "example.org")
    assert nip05.split_badge_claim("_@example.org") == ("_", "example.org")

    # Named claims: normalized to lowercase name@domain
    assert nip05.parse_badge_claim("alice@example.org") == "alice@example.org"
    assert nip05.parse_badge_claim("Alice@example.org") == "alice@example.org"
    assert nip05.parse_badge_claim("Alice.Bob_1-2@Example.ORG") == "alice.bob_1-2@example.org"
    assert nip05.split_badge_claim("alice@example.org") == ("alice", "example.org")

    # Exact length boundary: 32 accepted, 33 rejected
    name32 = "a" * 32
    name33 = "a" * 33
    assert nip05.parse_badge_claim(f"{name32}@example.org") == f"{name32}@example.org"
    assert nip05.split_badge_claim(f"{name32}@example.org") == (name32, "example.org")
    assert nip05.parse_badge_claim(f"{name33}@example.org") is None

    # Refused names, refused/invalid domains, invalid characters, multiple @
    for bad in (
        "",
        "@example.org",
        "a@b@example.org",
        "al ice@example.org",
        "alice+1@example.org",
        "alice/bob@example.org",
        "ü@example.org",
        "alice@localhost",
        "alice@192.0.2.1",
        "alice@shardbee.com",
        "shardbee.com",
        "_@shardbee.com",
        f"alice@{of_host}",
        f"alice@{pf_host}",
        "shardbee@example.org",
        "my-shardbee-1@example.org",
        "SHARDBEE@example.org",
        f"{of_host}@example.org",
        f"x.{of_host}.y@example.org",
        f"{pf_host}@example.org",
        f"my.{pf_host}@example.org",
        f"{name33}@example.org",
    ):
        assert nip05.parse_badge_claim(bad) is None, f"expected None for {bad!r}"
        with pytest.raises(ValueError):
            nip05.split_badge_claim(bad)

    assert nip05.parse_badge_claim(None) is None  # type: ignore[arg-type]
    assert nip05.parse_badge_claim(123) is None  # type: ignore[arg-type]
