"""Shared SSRF-pinned streaming HTTP client: resolves once, connects to validated IP, keeps TLS SNI & Host (F5)."""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

from shardbee import safety

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_IPV4_BROADCAST = ipaddress.IPv4Address(0xFFFFFFFF)
MAX_JSON_CONTAINERS = 100_000


def parse_json_bytes_bounded(raw: bytes, *, max_containers: int = MAX_JSON_CONTAINERS) -> Any:
    """Reject dense/deeply nested JSON before decoding (#22)."""
    if raw.count(b"{") + raw.count(b"[") > max_containers:
        raise ValueError(f"JSON container count exceeds {max_containers} limit")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"invalid or overly nested JSON: {exc}") from exc


def is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def format_host_port(host: str, port: int) -> str:
    """Format host:port with IPv6 brackets when needed."""
    clean = host.strip().strip("[]")
    fmt = f"[{clean}]" if ":" in clean else clean
    return f"{fmt}:{int(port)}"


def _parse_port(port_str: str) -> int | None:
    if not port_str or not port_str.isascii() or not port_str.isdigit():
        return None
    if len(port_str) > 1 and port_str[0] == "0":
        return None
    port = int(port_str)
    return port if 1 <= port <= 65535 else None


def host_header_is_loopback(raw_host: str | None, *, expected_port: int | None = None) -> bool:
    """Validate a single Host header is syntactically valid loopback (and matches expected_port if set)."""
    if not raw_host or raw_host != raw_host.strip():
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_host) or "," in raw_host:
        return False
    if expected_port is not None and (not isinstance(expected_port, int) or expected_port <= 0):
        return False

    port: int | None = None
    if raw_host.startswith("["):
        end = raw_host.find("]")
        if end <= 1:
            return False
        host_part, tail = raw_host[1:end], raw_host[end + 1 :]
        if tail:
            if not tail.startswith(":"):
                return False
            port = _parse_port(tail[1:])
            if port is None:
                return False
        try:
            ip = ipaddress.ip_address(host_part)
        except ValueError:
            return False
        if not isinstance(ip, ipaddress.IPv6Address) or not ip.is_loopback:
            return False
    else:
        if "[" in raw_host or "]" in raw_host or raw_host.count(":") > 1:
            return False
        if ":" in raw_host:
            host_part, port_str = raw_host.split(":", 1)
            port = _parse_port(port_str)
            if port is None:
                return False
        else:
            host_part = raw_host
        if host_part.lower() != "localhost":
            try:
                ip4 = ipaddress.ip_address(host_part)
            except ValueError:
                return False
            if not isinstance(ip4, ipaddress.IPv4Address) or not ip4.is_loopback:
                return False

    if expected_port is not None:
        return (port if port is not None else 80) == expected_port
    return True


def host_headers_are_loopback(hosts: Sequence[str], *, expected_port: int | None = None) -> bool:
    """Require exactly one valid loopback Host header matching expected_port when specified."""
    return len(hosts) == 1 and host_header_is_loopback(hosts[0], expected_port=expected_port)


def effective_request_port(configured_port: int, transport: Any) -> int | None:
    """Resolve bound server port, falling back to socket sockname when configured_port == 0."""
    if configured_port > 0:
        return configured_port
    if transport is not None:
        sockname = transport.get_extra_info("sockname")
        if (
            isinstance(sockname, tuple)
            and len(sockname) >= 2
            and isinstance(sockname[1], int)
            and sockname[1] > 0
        ):
            return sockname[1]
    return None


def is_official_hf_origin(url: str) -> bool:
    p = urlsplit(url)
    return (
        p.scheme.lower() == "https"
        and (p.hostname or "").lower() in ("huggingface.co", "hf.co")
        and p.port in (None, 443)
    )


class EgressBindError(OSError):
    """Raised when binding an outbound socket to a required source IP fails."""


def _connect_pinned(
    host: str,
    port: int,
    ips: list[str],
    timeout: float | None,
    ctx: ssl.SSLContext | None = None,
    *,
    source_ip: str | None = None,
) -> socket.socket:
    if source_ip is not None:
        try:
            src_addr = ipaddress.ip_address(source_ip)
        except ValueError as exc:
            raise EgressBindError("source address is not IPv4") from exc
        if (
            not isinstance(src_addr, ipaddress.IPv4Address)
            or src_addr.is_unspecified
            or src_addr.is_multicast
            or src_addr == _IPV4_BROADCAST
        ):
            raise EgressBindError("source address is not a valid unicast IPv4")
    deadline = (
        (time.monotonic() + float(timeout))
        if (source_ip is not None and timeout is not None)
        else None
    )
    last: OSError | None = None
    for ip in ips:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"connect deadline exceeded for {host}")
        else:
            rem = 10.0 if timeout is None else timeout
        raw: socket.socket | None = None
        try:
            if source_ip is None:
                raw = socket.create_connection((ip, port), 10.0 if timeout is None else timeout)
                if timeout is None:
                    raw.settimeout(None)
            else:
                try:
                    target_addr = ipaddress.ip_address(ip)
                except ValueError as exc:
                    raise EgressBindError("target address is not IPv4") from exc
                if not isinstance(target_addr, ipaddress.IPv4Address):
                    raise EgressBindError("target address is not IPv4")
                raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                raw.settimeout(rem)
                try:
                    raw.bind((source_ip, 0))
                    bound = raw.getsockname()
                except OSError as exc:
                    raise EgressBindError("failed to bind source address") from exc
                if not isinstance(bound, tuple) or not bound or bound[0] != source_ip:
                    raise EgressBindError("bound source address mismatch")
                raw.connect((ip, port))
                if timeout is None:
                    raw.settimeout(None)
                elif ctx is not None and deadline is not None:
                    rem_tls = deadline - time.monotonic()
                    if rem_tls <= 0:
                        raise TimeoutError(f"connect deadline exceeded for {host}")
                    raw.settimeout(rem_tls)
            return ctx.wrap_socket(raw, server_hostname=host) if ctx is not None else raw
        except BaseException as exc:
            if raw is not None:
                raw.close()
            if isinstance(exc, (ssl.SSLCertVerificationError, EgressBindError)) or not isinstance(
                exc, OSError
            ):
                raise
            last = exc
    raise last or OSError(f"no addresses for {host}")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: int,
        pinned_ips: list[str],
        *,
        timeout: float | None,
        source_ip: str | None = None,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ips = pinned_ips
        self._source_ip = source_ip

    def connect(self) -> None:
        self.sock = _connect_pinned(
            self.host, self.port, self._pinned_ips, self.timeout, source_ip=self._source_ip
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        pinned_ips: list[str],
        *,
        timeout: float | None,
        source_ip: str | None = None,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ips = pinned_ips
        self._source_ip = source_ip

    def connect(self) -> None:
        self.sock = _connect_pinned(
            self.host,
            self.port,
            self._pinned_ips,
            self.timeout,
            self._context,
            source_ip=self._source_ip,
        )


@contextlib.contextmanager
def open_http_safe(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    header_factory: Callable[[str], dict[str, str]] | None = None,
    body: bytes | None = None,
    timeout: float | None = 15.0,
    max_redirects: int = 5,
    return_redirects: bool = False,
    allow_loopback: bool = False,
    allowed_schemes: frozenset[str] = frozenset({"http", "https"}),
    resolver: Callable[[str, int], Iterable[str]] | None = None,
    redirects_out: list[tuple[str, dict[str, str]]] | None = None,
    deadline_s: float | None = None,
    source_ip: str | None = None,
) -> Iterator[tuple[int, dict[str, str], http.client.HTTPResponse, str]]:
    """Open an SSRF-validated streaming HTTP response pinned to the validated IPs (F5/G1)."""
    cur = url
    end_ts = (time.monotonic() + float(deadline_s)) if deadline_s is not None else None
    for hop in range(max_redirects + 1):
        eff_timeout: float | None = None if timeout is None else float(timeout)
        if end_ts is not None:
            rem = end_ts - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"HTTP deadline exceeded for {cur}")
            eff_timeout = rem if eff_timeout is None else min(eff_timeout, rem)
        req_hdrs = dict(header_factory(cur) if header_factory is not None else (headers or {}))
        ips = list(
            dict.fromkeys(
                safety.resolve_url_ips(
                    cur,
                    allow_loopback=allow_loopback,
                    allowed_schemes=allowed_schemes,
                    resolver=resolver,
                )
            )
        )
        if source_ip is not None:
            ipv4_ips: list[str] = []
            for addr in ips:
                try:
                    parsed_ip = ipaddress.ip_address(addr)
                except ValueError:
                    continue
                if isinstance(parsed_ip, ipaddress.IPv4Address):
                    ipv4_ips.append(addr)
            if not ipv4_ips:
                raise safety.DNSResolutionError(f"no IPv4 addresses for {cur}")
            ips = ipv4_ips
            if end_ts is not None:
                rem = end_ts - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"HTTP deadline exceeded for {cur}")
                eff_timeout = rem if eff_timeout is None else min(eff_timeout, rem)
        p = urlsplit(cur)
        scheme, host = p.scheme.lower(), p.hostname or ""
        port = p.port or (443 if scheme == "https" else 80)
        fmt_host = f"[{host}]" if ":" in host else host
        req_hdrs.setdefault(
            "Host", fmt_host if port == (443 if scheme == "https" else 80) else f"{fmt_host}:{port}"
        )
        req_hdrs.setdefault("Accept-Encoding", "identity")
        req_hdrs["Connection"] = "close"
        conn: http.client.HTTPConnection = (
            _PinnedHTTPSConnection if scheme == "https" else _PinnedHTTPConnection
        )(host, port, ips, timeout=eff_timeout, source_ip=source_ip)
        timer: threading.Timer | None = None
        timed_out = False
        try:
            if end_ts is not None:
                rem_h = end_ts - time.monotonic()
                if rem_h <= 0:
                    raise TimeoutError(f"HTTP deadline exceeded for {cur}")

                def _abort_slow_headers(c: http.client.HTTPConnection = conn) -> None:
                    nonlocal timed_out
                    timed_out = True
                    sock_obj = c.sock
                    if sock_obj is not None:
                        with contextlib.suppress(OSError):
                            sock_obj.shutdown(socket.SHUT_RDWR)
                        with contextlib.suppress(OSError):
                            sock_obj.close()

                timer = threading.Timer(rem_h, _abort_slow_headers)
                timer.daemon = True
                timer.start()
            conn.request(
                method,
                (p.path or "/") + (f"?{p.query}" if p.query else ""),
                body=body,
                headers=req_hdrs,
            )
            resp = conn.getresponse()
            if timed_out or (end_ts is not None and time.monotonic() >= end_ts):
                raise TimeoutError(f"HTTP header deadline exceeded for {cur}")
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in _REDIRECT_CODES and "location" in hdrs and not return_redirects:
                conn.close()
                if hop >= max_redirects:
                    raise safety.SSRFError(f"redirects disallowed or limit exceeded for {cur}")
                nxt = urljoin(cur, hdrs["location"])
                if redirects_out is not None:
                    redirects_out.append((nxt, hdrs))
                cur = nxt
                continue
        except BaseException:
            conn.close()
            if timed_out:
                raise TimeoutError(f"HTTP header deadline exceeded for {cur}") from None
            raise
        finally:
            if timer is not None:
                timer.cancel()
        try:
            resp._shardbee_sock = conn.sock  # type: ignore[attr-defined]
            yield resp.status, hdrs, resp, cur
        finally:
            conn.close()
        return
    raise safety.SSRFError(f"too many redirects for {url}")


def read_http_safe(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    header_factory: Callable[[str], dict[str, str]] | None = None,
    timeout: float = 15.0,
    max_redirects: int = 5,
    max_bytes: int = 16 * 1024 * 1024,
    allow_loopback: bool = False,
    allowed_schemes: frozenset[str] = frozenset({"http", "https"}),
    resolver: Callable[[str, int], Iterable[str]] | None = None,
    chunk_size: int = 65536,
    deadline_s: float | None = 30.0,
) -> bytes:
    end_ts = (time.monotonic() + float(deadline_s)) if deadline_s is not None else None
    with open_http_safe(
        "GET",
        url,
        headers=headers,
        header_factory=header_factory,
        timeout=timeout,
        max_redirects=max_redirects,
        allow_loopback=allow_loopback,
        allowed_schemes=allowed_schemes,
        resolver=resolver,
        deadline_s=deadline_s,
    ) as (status, _, resp, final_url):
        if status != 200:
            raise OSError(f"HTTP {status} for {final_url}")
        sock = getattr(resp, "_shardbee_sock", None)
        read_fn = getattr(resp, "read1", resp.read)
        buf = bytearray()
        while True:
            if end_ts is not None:
                rem = end_ts - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"HTTP read deadline exceeded for {final_url}")
                if sock is not None:
                    sock_to = rem if timeout is None else min(float(timeout), rem)
                    with contextlib.suppress(OSError):
                        sock.settimeout(max(0.001, sock_to))
            chunk = read_fn(chunk_size)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"response exceeds {max_bytes} byte limit")
        return bytes(buf)
