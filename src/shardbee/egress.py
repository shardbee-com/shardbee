"""Source-bound Unix-socket egress helper and client for publisher-domain NIP-05 checks.

Imports only the Python standard library plus ``shardbee.constants``, ``shardbee.net``,
``shardbee.nip05``, and ``shardbee.safety`` so the helper never loads ``libtorrent``,
``aiohttp``, ``coincurve``, or ``shardbee.catalog``.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import stat
import struct
import sys
import threading
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Self

from shardbee import constants, net, nip05, safety

_LOG = logging.getLogger(__name__)

SOCKET_PATH = "/run/shardbee-egress/egress.sock"
FORBIDDEN_ENV = "SHARDBEE_FORBIDDEN_EGRESS_IPS"
MAX_REQUEST_BYTES = 512
MAX_REPLY_BYTES = 1024
REQUEST_TIMEOUT_S = 2.0
PING_TIMEOUT_S = 2.0
REMOTE_BUDGET_S = 4.5
WORKER_GRACE_S = 0.5
RPC_DEADLINE_S = 6.0
MAX_ACTIVE = 4

HELPER_EGRESS_CLASSES: frozenset[str] = frozenset({"bind_failed", "busy"})
CLIENT_EGRESS_CLASSES: frozenset[str] = frozenset({"unreachable", "timeout", "bad_reply"})
EGRESS_FAILURE_CLASSES: frozenset[str] = HELPER_EGRESS_CLASSES | CLIENT_EGRESS_CLASSES
REMOTE_FAILURE_CLASSES: frozenset[str] = frozenset(
    {
        "dns",
        "blocked_address",
        "connect",
        "tls",
        "remote_timeout",
        "http_status",
        "bad_document",
        "refused",
    }
)
HELPER_TRANSIENT_CLASSES: frozenset[str] = HELPER_EGRESS_CLASSES | REMOTE_FAILURE_CLASSES

RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_IPV4_BROADCAST = ipaddress.IPv4Address(0xFFFFFFFF)


class EgressUnavailable(Exception):
    """Raised when the local egress helper cannot complete a ping or domain check."""

    def __init__(self, error_class: str) -> None:
        clean = error_class if error_class in EGRESS_FAILURE_CLASSES else "bad_reply"
        self.error_class = clean
        super().__init__(clean)


def build_overlay_aware_resolver(
    internal_networks: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network],
    *,
    base_resolver: Callable[[str, int], Iterable[str]] | None = None,
) -> Callable[[str, int], list[str]]:
    """Return a DNS resolver that refuses the host if ANY address is in *internal_networks*."""
    nets = tuple(internal_networks)

    def _resolve(host: str, port: int) -> list[str]:
        raw_addrs = (
            list(base_resolver(host, port))
            if base_resolver is not None
            else [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
        )
        addrs = [str(a) for a in raw_addrs]
        for raw_addr in addrs:
            try:
                ip = ipaddress.ip_address(raw_addr)
            except ValueError as exc:
                raise safety.SSRFError(f"invalid resolved IP {raw_addr!r} for {host}") from exc
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            for net_obj in nets:
                if ip.version == net_obj.version and ip in net_obj:
                    raise safety.SSRFError(f"internal network IP blocked: {ip}")
        return addrs

    return _resolve


def parse_internal_networks(
    raw: Iterable[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse blocked internal CIDRs (default RFC1918); reject broad, loopback, or special ranges."""
    out: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw:
        try:
            net_obj = ipaddress.ip_network(str(item).strip(), strict=True)
        except ValueError as exc:
            raise ValueError("invalid internal network") from exc
        if net_obj.prefixlen < 8 or any(
            (
                net_obj.is_loopback,
                net_obj.is_link_local,
                net_obj.is_multicast,
                net_obj.is_unspecified,
                net_obj.network_address.is_unspecified,
            )
        ):
            raise ValueError("invalid internal network")
        out.append(net_obj)
    return tuple(out) or RFC1918_NETWORKS


def parse_forbidden_ips(
    raw: str | Iterable[str] | None,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """Parse forbidden egress IPs from a comma/space-separated string or iterable."""
    if raw is None:
        return ()
    items = [raw] if isinstance(raw, str) else [str(x) for x in raw]
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for item in items:
        for tok in re.split(r"[\s,]+", item.strip()):
            if not tok:
                continue
            try:
                ip = ipaddress.ip_address(tok)
            except ValueError as exc:
                raise ValueError("invalid forbidden egress IP") from exc
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
    return tuple(out)


def can_bind_source_ip(source_ip: str) -> bool:
    """Return True iff *source_ip* can be bound on an IPv4 TCP socket right now."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((source_ip, 0))
        bound = sock.getsockname()
        return isinstance(bound, tuple) and bool(bound) and bound[0] == source_ip
    except OSError:
        return False
    finally:
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()


def validate_source_ip(
    raw: str | None,
    forbidden: Iterable[ipaddress.IPv4Address | ipaddress.IPv6Address],
    *,
    bind_check: Callable[[str], bool] = can_bind_source_ip,
) -> str:
    """Validate that *raw* is a non-wildcard, non-forbidden, bindable IPv4 source address."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("missing source IP")
    try:
        ip = ipaddress.IPv4Address(raw.strip())
    except ValueError as exc:
        raise ValueError("source IP must be IPv4") from exc
    if ip.is_unspecified or ip.is_multicast or ip == _IPV4_BROADCAST:
        raise ValueError("source IP is not allowed")
    forbidden_set = set(forbidden)
    if ip in forbidden_set:
        raise ValueError("source IP is forbidden")
    norm = str(ip)
    if not bind_check(norm):
        raise ValueError("source IP is not bindable")
    return norm


def _get_peer_uid(writer: asyncio.StreamWriter) -> int | None:
    """Return the peer effective UID via Linux SO_PEERCRED, or None if unavailable."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return None
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("iII"))
        _pid, uid, _gid = struct.unpack("iII", raw)
        return int(uid)
    except (OSError, struct.error):
        return None


def _prepare_socket_path(path: Path) -> None:
    """Unlink an existing stale Unix socket; refuse any non-socket file or symlink."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise RuntimeError("socket path exists and is not a Unix socket")
    os.unlink(path)


def _encode_line(obj: dict[str, Any], *, max_bytes: int) -> bytes:
    raw = (json.dumps(obj, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError("encoded RPC frame exceeds size limit")
    return raw


def _reply_for_result(res: nip05.Nip05Result) -> dict[str, Any]:
    if res.kind == "found" and type(res.pubkey) is str and _HEX64_RE.match(res.pubkey):
        return {"kind": "found", "pubkey": res.pubkey, "error_class": None}
    if res.kind == "absent":
        return {"kind": "absent", "pubkey": None, "error_class": None}
    err_cls = res.error_class if res.error_class in HELPER_TRANSIENT_CLASSES else "connect"
    return {"kind": "transient", "pubkey": None, "error_class": err_cls}


class EgressServer:
    """Local Unix-socket server that performs source-bound NIP-05 domain checks."""

    def __init__(
        self,
        *,
        source_ip: str | None,
        socket_path: str | Path = SOCKET_PATH,
        internal_networks: Iterable[str] = (),
        forbidden_ips: str | Iterable[str] | None = None,
        base_resolver: Callable[[str, int], Iterable[str]] | None = None,
        fetcher: Callable[[str], nip05.Nip05Result] | None = None,
        bind_check: Callable[[str], bool] = can_bind_source_ip,
        remote_budget_s: float = REMOTE_BUDGET_S,
        request_timeout_s: float = REQUEST_TIMEOUT_S,
        max_active: int = MAX_ACTIVE,
    ) -> None:
        raw_forbidden = (
            os.environ.get(FORBIDDEN_ENV, "") if forbidden_ips is None else forbidden_ips
        )
        self._forbidden_ips = parse_forbidden_ips(raw_forbidden)
        self._internal_networks = parse_internal_networks(internal_networks)
        self._bind_check = bind_check
        self.source_ip = validate_source_ip(
            source_ip, self._forbidden_ips, bind_check=self._bind_check
        )
        self.socket_path = Path(socket_path)
        self._remote_budget_s = max(0.05, float(remote_budget_s))
        self._request_timeout_s = max(0.05, float(request_timeout_s))
        self._max_active = max(1, int(max_active))
        blocked_nets = (
            *self._internal_networks,
            *(ipaddress.ip_network(ip) for ip in self._forbidden_ips),
            ipaddress.ip_network(self.source_ip),
        )
        self._resolver = build_overlay_aware_resolver(blocked_nets, base_resolver=base_resolver)
        self._fetcher = fetcher
        self._lock = threading.Lock()
        self._active_checks = 0
        self._closed = False
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=self._max_active, thread_name_prefix=f"{constants.APP_NAME}-egress"
        )
        self._server: asyncio.Server | None = None
        self._bound_socket = False
        self._client_tasks: set[asyncio.Task[None]] = set()

    @property
    def active_checks(self) -> int:
        with self._lock:
            return self._active_checks

    async def start(self) -> None:
        """Bind the Unix socket with mode 0600 and start accepting local connections."""
        _prepare_socket_path(self.socket_path)
        old_umask = os.umask(0o177)
        try:
            self._server = await asyncio.start_unix_server(
                self._handle_client,
                path=str(self.socket_path),
                limit=MAX_REQUEST_BYTES - 1,
            )
            self._bound_socket = True
        finally:
            os.umask(old_umask)
        _LOG.info("ready")

    def _unlink_socket_if_socket(self) -> None:
        if not self._bound_socket:
            return
        self._bound_socket = False
        try:
            st = os.lstat(self.socket_path)
        except FileNotFoundError:
            return
        except OSError:
            return
        if stat.S_ISSOCK(st.st_mode):
            with contextlib.suppress(OSError):
                os.unlink(self.socket_path)

    async def stop(self) -> None:
        """Stop accepting, cancel pending handlers, remove socket, and shut down workers."""
        with self._lock:
            self._closed = True
            executor = self._executor
            self._executor = None
        srv = self._server
        self._server = None
        if srv is not None:
            srv.close()
        for task in list(self._client_tasks):
            task.cancel()
        if self._client_tasks:
            await asyncio.gather(*list(self._client_tasks), return_exceptions=True)
        if srv is not None:
            with contextlib.suppress(TimeoutError, OSError):
                await asyncio.wait_for(srv.wait_closed(), timeout=1.0)
        self._unlink_socket_if_socket()
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

    async def __aenter__(self) -> Self:
        try:
            await self.start()
        except BaseException:
            await self.stop()
            raise
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()

    async def serve_forever(self) -> None:
        """Run until SIGINT or SIGTERM, then stop and unlink the socket."""
        stop_ev = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, stop_ev.set)
        try:
            await self.start()
            await stop_ev.wait()
        finally:
            await self.stop()

    def _run_fetch(self, domain: str) -> nip05.Nip05Result:
        if self._fetcher is not None:
            return self._fetcher(domain)
        name, bare_domain = nip05.split_badge_claim(domain)
        return nip05.fetch_name(
            bare_domain,
            name,
            timeout_s=self._remote_budget_s,
            resolver=self._resolver,
            source_ip=self.source_ip,
        )

    async def _send_reply(self, writer: asyncio.StreamWriter, payload: dict[str, Any]) -> None:
        data = _encode_line(payload, max_bytes=MAX_REPLY_BYTES)
        with contextlib.suppress(OSError, ConnectionError):
            writer.write(data)
            await writer.drain()

    async def _handle_check(self, domain: str, writer: asyncio.StreamWriter) -> None:
        if nip05.parse_badge_claim(domain) != domain:
            _LOG.warning("egress failure: %s", "refused")
            await self._send_reply(
                writer,
                {"kind": "transient", "pubkey": None, "error_class": "refused"},
            )
            return

        with self._lock:
            if self._closed or self._executor is None or self._active_checks >= self._max_active:
                executor = None
            else:
                self._active_checks += 1
                executor = self._executor
        if executor is None:
            _LOG.warning("egress failure: %s", "busy")
            await self._send_reply(
                writer,
                {"kind": "transient", "pubkey": None, "error_class": "busy"},
            )
            return

        loop = asyncio.get_running_loop()
        done_fut: asyncio.Future[nip05.Nip05Result] = loop.create_future()

        def _worker(dom: str) -> nip05.Nip05Result:
            try:
                return self._run_fetch(dom)
            finally:
                with self._lock:
                    self._active_checks = max(0, self._active_checks - 1)

        try:
            cf: Future[nip05.Nip05Result] = executor.submit(_worker, domain)
        except RuntimeError:
            with self._lock:
                self._active_checks = max(0, self._active_checks - 1)
            _LOG.warning("egress failure: %s", "busy")
            await self._send_reply(
                writer,
                {"kind": "transient", "pubkey": None, "error_class": "busy"},
            )
            return

        def _on_done(fut: Future[nip05.Nip05Result]) -> None:
            if done_fut.done() or loop.is_closed():
                with contextlib.suppress(BaseException):
                    fut.exception()
                return
            if fut.cancelled():
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(
                        lambda: (
                            (not done_fut.done())
                            and done_fut.set_result(
                                nip05.Nip05Result("transient", None, "", error_class="connect")
                            )
                        )
                    )
                return
            exc = fut.exception()
            if exc is not None:
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(
                        lambda e=exc: (not done_fut.done()) and done_fut.set_exception(e)
                    )
            else:
                result = fut.result()
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(
                        lambda r=result: (not done_fut.done()) and done_fut.set_result(r)
                    )

        cf.add_done_callback(_on_done)

        try:
            res = await asyncio.wait_for(done_fut, timeout=self._remote_budget_s + WORKER_GRACE_S)
        except TimeoutError:
            _LOG.warning("egress failure: %s", "remote_timeout")
            await self._send_reply(
                writer,
                {"kind": "transient", "pubkey": None, "error_class": "remote_timeout"},
            )
            return
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("egress error: %s", type(exc).__name__)
            await self._send_reply(
                writer,
                {"kind": "transient", "pubkey": None, "error_class": "connect"},
            )
            return

        reply = _reply_for_result(res)
        if reply["kind"] == "transient":
            _LOG.warning("egress failure: %s", reply["error_class"])
        await self._send_reply(writer, reply)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        try:
            peer_uid = _get_peer_uid(writer)
            if peer_uid is None or peer_uid != os.geteuid():
                return

            try:
                raw = await asyncio.wait_for(
                    reader.readuntil(b"\n"), timeout=self._request_timeout_s
                )
            except (
                TimeoutError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                OSError,
            ):
                return

            if len(raw) > MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
                return

            try:
                req = net.parse_json_bytes_bounded(raw)
            except ValueError:
                return

            if not isinstance(req, dict):
                return

            op = req.get("op")
            if op == "ping":
                if set(req.keys()) != {"op"}:
                    return
                source_ok = bool(self._bind_check(self.source_ip))
                if not source_ok:
                    _LOG.warning("egress failure: %s", "bind_failed")
                await self._send_reply(writer, {"kind": "pong", "source_ok": source_ok})
                return

            if op == "check":
                if set(req.keys()) != {"op", "domain"} or type(req.get("domain")) is not str:
                    return
                await self._handle_check(req["domain"], writer)
                return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("egress error: %s", type(exc).__name__)
        finally:
            if task is not None:
                self._client_tasks.discard(task)
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)


async def _rpc(
    request: dict[str, Any],
    *,
    socket_path: str | Path,
    timeout_s: float,
) -> dict[str, Any]:
    req_bytes = (json.dumps(request, separators=(",", ":"), ensure_ascii=True) + "\n").encode(
        "utf-8"
    )
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(max(0.05, float(timeout_s))):
            try:
                reader, writer = await asyncio.open_unix_connection(
                    path=str(socket_path),
                    limit=MAX_REPLY_BYTES - 1,
                )
            except OSError as exc:
                raise EgressUnavailable("unreachable") from exc
            if len(req_bytes) > MAX_REQUEST_BYTES:
                raise EgressUnavailable("bad_reply")
            try:
                writer.write(req_bytes)
                await writer.drain()
                raw = await reader.readuntil(b"\n")
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError) as exc:
                raise EgressUnavailable("bad_reply") from exc
    except TimeoutError as exc:
        raise EgressUnavailable("timeout") from exc
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)

    if len(raw) > MAX_REPLY_BYTES or not raw.endswith(b"\n"):
        raise EgressUnavailable("bad_reply")
    try:
        obj = net.parse_json_bytes_bounded(raw)
    except ValueError as exc:
        raise EgressUnavailable("bad_reply") from exc
    if not isinstance(obj, dict):
        raise EgressUnavailable("bad_reply")
    return obj


async def ping(
    socket_path: str | Path = SOCKET_PATH,
    *,
    timeout_s: float = PING_TIMEOUT_S,
) -> None:
    """Ping the local egress helper; raise EgressUnavailable on any failure."""
    reply = await _rpc({"op": "ping"}, socket_path=socket_path, timeout_s=timeout_s)
    if set(reply.keys()) != {"kind", "source_ok"}:
        raise EgressUnavailable("bad_reply")
    if reply["kind"] != "pong":
        raise EgressUnavailable("bad_reply")
    source_ok = reply["source_ok"]
    if type(source_ok) is not bool:
        raise EgressUnavailable("bad_reply")
    if not source_ok:
        raise EgressUnavailable("bind_failed")


async def check(
    domain: str,
    socket_path: str | Path = SOCKET_PATH,
    *,
    timeout_s: float = RPC_DEADLINE_S,
) -> nip05.Nip05Result:
    """Ask the local egress helper to check a badge claim (`domain` or `name@domain`); raise EgressUnavailable on egress error."""
    if type(domain) is not str:
        raise EgressUnavailable("bad_reply")
    reply = await _rpc(
        {"op": "check", "domain": domain},
        socket_path=socket_path,
        timeout_s=timeout_s,
    )
    if set(reply.keys()) != {"kind", "pubkey", "error_class"}:
        raise EgressUnavailable("bad_reply")
    kind = reply["kind"]
    pubkey = reply["pubkey"]
    err_cls = reply["error_class"]
    if kind == "found":
        if type(pubkey) is not str or not _HEX64_RE.match(pubkey) or err_cls is not None:
            raise EgressUnavailable("bad_reply")
        return nip05.Nip05Result("found", pubkey, "ok")
    if kind == "absent":
        if pubkey is not None or err_cls is not None:
            raise EgressUnavailable("bad_reply")
        return nip05.Nip05Result("absent", None, "absent")
    if kind == "transient":
        if pubkey is not None or type(err_cls) is not str:
            raise EgressUnavailable("bad_reply")
        if err_cls not in HELPER_TRANSIENT_CLASSES:
            raise EgressUnavailable("bad_reply")
        if err_cls in HELPER_EGRESS_CLASSES:
            raise EgressUnavailable(err_cls)
        return nip05.Nip05Result("transient", None, err_cls, error_class=err_cls)
    raise EgressUnavailable("bad_reply")


def check_blocking(
    domain: str,
    socket_path: str | Path = SOCKET_PATH,
    *,
    timeout_s: float = RPC_DEADLINE_S,
) -> nip05.Nip05Result:
    """Synchronous wrapper around ``check`` for worker threads."""
    return asyncio.run(check(domain, socket_path=socket_path, timeout_s=timeout_s))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m shardbee.egress",
        description="Source-bound egress helper for ShardBee publisher-domain checks",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_serve = sub.add_parser("serve", help="Run the local Unix-socket egress helper")
    p_serve.add_argument(
        "--source-ip",
        default=None,
        help="Required bindable IPv4 source address for outbound domain checks",
    )
    p_serve.add_argument(
        "--internal-network",
        action="append",
        default=None,
        metavar="CIDR",
        help="Blocked internal CIDR (repeatable; replaces the default RFC1918 ranges)",
    )

    p_check = sub.add_parser("check", help="Ping the helper or check a publisher domain")
    p_check.add_argument(
        "--socket",
        default=SOCKET_PATH,
        metavar="PATH",
        help=f"Unix socket path (default: {SOCKET_PATH})",
    )
    p_check.add_argument(
        "domain",
        nargs="?",
        default=None,
        help="Optional publisher domain to check (omit to ping the helper)",
    )
    return parser


def _cmd_serve(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        server = EgressServer(
            source_ip=args.source_ip,
            internal_networks=args.internal_network or (),
        )
    except ValueError:
        print("error: invalid egress helper configuration", file=sys.stderr)
        return 2
    except OSError:
        print("error: unable to initialize egress helper", file=sys.stderr)
        return 2
    try:
        asyncio.run(server.serve_forever())
    except RuntimeError:
        print("error: invalid egress socket path", file=sys.stderr)
        return 2
    except OSError:
        print("error: failed to bind egress socket", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    if args.domain is None:
        try:
            asyncio.run(ping(socket_path=args.socket))
        except EgressUnavailable as exc:
            if exc.error_class == "bind_failed":
                print(json.dumps({"kind": "pong", "source_ok": False}, separators=(",", ":")))
            else:
                print(
                    json.dumps(
                        {"kind": "transient", "pubkey": None, "error_class": exc.error_class},
                        separators=(",", ":"),
                    )
                )
            return 1
        print(json.dumps({"kind": "pong", "source_ok": True}, separators=(",", ":")))
        return 0

    try:
        res = asyncio.run(check(args.domain, socket_path=args.socket))
    except EgressUnavailable as exc:
        print(
            json.dumps(
                {"kind": "transient", "pubkey": None, "error_class": exc.error_class},
                separators=(",", ":"),
            )
        )
        return 1

    reply = _reply_for_result(res)
    print(json.dumps(reply, separators=(",", ":")))
    return 0 if reply["kind"] in ("found", "absent") else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "serve":
        return _cmd_serve(args)
    if args.subcommand == "check":
        return _cmd_check(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
