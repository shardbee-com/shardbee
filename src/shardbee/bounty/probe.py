"""Direct BitTorrent wire-protocol retrieval probe and BEP 52 piece-layer fetcher (D10/N8)."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import re
import secrets
import socket
import struct
import time
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.bounty.events import BountyEventError, parse_endpoint
from shardbee.bounty.proof import ProofError, _file_map, resolve_regular_file
from shardbee.constants import BT_OUTGOING_ENV, FORBIDDEN_BT_IPS_ENV
from shardbee.torrent.profile import (
    BLOCK,
    TorrentFileEntry,
    TorrentMeta,
    _merkle,
    _zero_subtree_hash,
    blocks_per_piece,
    ceil_blocks,
)

_BT_PSTR = b"\x13BitTorrent protocol"
_MSG_CHOKE, _MSG_UNCHOKE, _MSG_INTERESTED, _MSG_PIECE, _MSG_REJECT = 0, 1, 2, 7, 16
_MAX_BT_MSG, _MAX_BT_MSGS, _MAX_BT_TOTAL_BYTES = 256 * 1024, 64, 512 * 1024
_FIB_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


class ProbeEgressError(RuntimeError):
    """Fail-closed BitTorrent probe egress/source-binding violation."""


@dataclass(frozen=True)
class ProbeEgressConfig:
    ipv4: str | None = None
    ipv6: str | None = None
    forbidden: frozenset[str] = frozenset()


def _normalize_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    tok = raw.strip()
    if tok.startswith("[") and tok.endswith("]"):
        tok = tok[1:-1]
    try:
        addr = ipaddress.ip_address(tok)
    except ValueError as exc:
        raise ProbeEgressError(f"invalid IP address in probe egress config: {raw!r}") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _detect_local_ipv4s() -> frozenset[str]:
    fib = Path("/proc/net/fib_trie")
    if not fib.is_file():
        return frozenset()
    try:
        lines = fib.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return frozenset()
    found: set[str] = set()
    prev_ip: str | None = None
    for ln in lines:
        if "/32 host LOCAL" in ln and prev_ip is not None:
            with contextlib.suppress(ProbeEgressError):
                found.add(str(_normalize_ip(prev_ip)))
            prev_ip = None
        else:
            m = _FIB_IP_RE.search(ln)
            if m:
                prev_ip = m.group(1)
    return frozenset(found)


def _check_bindable(ip_str: str, forbidden: frozenset[str]) -> None:
    addr = _normalize_ip(ip_str)
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((str(addr), 0))
        bound = sock.getsockname()
        if not isinstance(bound, tuple) or not bound:
            raise ProbeEgressError(f"bt_egress_bind_failed:{ip_str}:no sockname")
        bound_ip = str(_normalize_ip(str(bound[0])))
        if bound_ip in forbidden:
            raise ProbeEgressError(f"bt_egress_forbidden_source:{bound_ip}")
        if bound_ip != str(addr):
            raise ProbeEgressError(f"bt_egress_source_mismatch:{bound_ip}!={addr}")
    except OSError as exc:
        raise ProbeEgressError(f"bt_egress_bind_failed:{ip_str}:{exc}") from exc
    finally:
        sock.close()


def parse_probe_egress_config(
    *,
    outgoing: str | None = None,
    forbidden: str | Iterable[str] | None = None,
    read_env: bool = True,
    require_outgoing: bool = False,
    verify_bind: bool = False,
    local_ips: frozenset[str] | None = None,
) -> ProbeEgressConfig:
    """Parse and fail-closed validate SHARDBEE_BT_OUTGOING and SHARDBEE_FORBIDDEN_BT_IPS."""
    raw_out = (
        os.environ.get(BT_OUTGOING_ENV, "") if (outgoing is None and read_env) else (outgoing or "")
    )
    ipv4: str | None = None
    ipv6: str | None = None
    for tok in re.split(r"[\s,]+", str(raw_out).strip()):
        if not tok:
            continue
        addr = _normalize_ip(tok)
        if addr.is_unspecified:
            raise ProbeEgressError(f"wildcard address {tok!r} is forbidden in {BT_OUTGOING_ENV}")
        if addr.version == 4:
            if ipv4 is not None and ipv4 != str(addr):
                raise ProbeEgressError(f"multiple IPv4 addresses in {BT_OUTGOING_ENV}")
            ipv4 = str(addr)
        else:
            if ipv6 is not None and ipv6 != str(addr):
                raise ProbeEgressError(f"multiple IPv6 addresses in {BT_OUTGOING_ENV}")
            ipv6 = str(addr)

    raw_forb: list[str] = []
    if forbidden is None:
        if read_env:
            env_forb = os.environ.get(FORBIDDEN_BT_IPS_ENV, "")
            if env_forb:
                raw_forb.append(env_forb)
    elif isinstance(forbidden, str):
        raw_forb.append(forbidden)
    else:
        raw_forb.extend(str(x) for x in forbidden)

    forb_set: set[str] = set()
    for item in raw_forb:
        for tok in re.split(r"[\s,]+", item.strip()):
            if not tok:
                continue
            forb_set.add(str(_normalize_ip(tok)))
    forb = frozenset(forb_set)

    if ipv4 is not None and ipv4 in forb:
        raise ProbeEgressError(f"configured {BT_OUTGOING_ENV}={ipv4} is in {FORBIDDEN_BT_IPS_ENV}")
    if ipv6 is not None and ipv6 in forb:
        raise ProbeEgressError(f"configured {BT_OUTGOING_ENV}={ipv6} is in {FORBIDDEN_BT_IPS_ENV}")
    if require_outgoing and ipv4 is None and ipv6 is None:
        raise ProbeEgressError(f"{BT_OUTGOING_ENV} must be configured to a non-forbidden local IP")

    if verify_bind:
        if ipv4 is not None:
            _check_bindable(ipv4, forb)
        if ipv6 is not None:
            _check_bindable(ipv6, forb)
        if forb and ipv4 is None and ipv6 is None:
            host_ips = (
                _detect_local_ipv4s()
                if local_ips is None
                else frozenset(str(_normalize_ip(x)) for x in local_ips)
            )
            bad_host = host_ips & forb
            if bad_host:
                raise ProbeEgressError(
                    f"host owns forbidden BT IP(s) {sorted(bad_host)} and {BT_OUTGOING_ENV} is unset"
                )

    return ProbeEgressConfig(ipv4=ipv4, ipv6=ipv6, forbidden=forb)


def _check_route_source_not_forbidden(target_ip: str, port: int, forbidden: frozenset[str]) -> None:
    """Fail-closed route-source precheck so no TCP SYN leaves from a forbidden IP."""
    if not forbidden:
        return
    addr = _normalize_ip(target_ip)
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect((str(addr), port))
        sockname = sock.getsockname()
        if isinstance(sockname, tuple) and sockname:
            src_ip = str(_normalize_ip(str(sockname[0])))
            if src_ip in forbidden:
                raise ProbeEgressError(f"bt_egress_forbidden_source:{src_ip}")
    except ProbeEgressError:
        raise
    except OSError as exc:
        # Fail closed when a forbidden-IP policy is active: never let a TCP SYN leave unverified.
        raise ProbeEgressError(f"bt_egress_route_check_failed:{target_ip}:{exc}") from exc
    finally:
        sock.close()


def endpoint_egress_compatible(endpoint: str, egress: ProbeEgressConfig | None = None) -> bool:
    """Return False iff endpoint IP family is intentionally unconfigured in BT probe egress (q7)."""
    cfg = parse_probe_egress_config() if egress is None else egress
    try:
        ip, _ = parse_endpoint(endpoint)
        target = _normalize_ip(ip)
    except (BountyEventError, ProbeEgressError, ValueError):
        return True
    if target.version == 6:
        return not (
            cfg.ipv6 is None and (not target.is_loopback or cfg.ipv4 is not None or cfg.forbidden)
        )
    return not (cfg.ipv4 is None and cfg.ipv6 is not None)


@dataclass(frozen=True)
class ProbeResult:
    ok: bool
    peer_id: str
    block_bytes: bytes
    elapsed_s: float
    reason: str


@contextlib.asynccontextmanager
async def _bt_v2_peer(
    ip: str,
    port: int,
    info_hash: bytes,
    prefix: bytes,
    *,
    egress: ProbeEgressConfig | None = None,
) -> AsyncIterator[tuple[asyncio.StreamReader, asyncio.StreamWriter, str]]:
    """Open a direct BEP 52 TCP peer connection, validate handshake, and guarantee bounded close."""
    cfg = parse_probe_egress_config() if egress is None else egress
    target_addr = _normalize_ip(ip)
    local_addr: tuple[str, int] | None = None
    if target_addr.version == 6:
        if cfg.ipv6 is None:
            if not target_addr.is_loopback or cfg.ipv4 is not None or cfg.forbidden:
                raise ProbeEgressError("bt_egress_ipv6_unconfigured")
        else:
            local_addr = (cfg.ipv6, 0)
    else:
        if cfg.ipv4 is not None:
            local_addr = (cfg.ipv4, 0)
        elif cfg.ipv6 is not None:
            raise ProbeEgressError("bt_egress_ipv4_unconfigured")
        elif cfg.forbidden:
            _check_route_source_not_forbidden(str(target_addr), port, cfg.forbidden)

    writer: asyncio.StreamWriter | None = None
    try:
        try:
            open_kwargs: dict[str, Any] = {}
            if local_addr is not None:
                open_kwargs["local_addr"] = local_addr
            reader, writer = await asyncio.open_connection(str(target_addr), port, **open_kwargs)
        except OSError:
            if local_addr is not None:
                _check_bindable(local_addr[0], cfg.forbidden)
            raise
        if cfg.forbidden or local_addr is not None:
            sockname = writer.get_extra_info("sockname")
            if not isinstance(sockname, tuple) or not sockname:
                raise ProbeEgressError("bt_egress_unknown_source")
            src_ip = str(_normalize_ip(str(sockname[0])))
            if src_ip in cfg.forbidden:
                raise ProbeEgressError(f"bt_egress_forbidden_source:{src_ip}")
            if local_addr is not None and src_ip != local_addr[0]:
                raise ProbeEgressError(f"bt_egress_source_mismatch:{src_ip}!={local_addr[0]}")
        writer.write(
            _BT_PSTR
            + b"\x00\x00\x00\x00\x00\x00\x00\x10"
            + info_hash
            + prefix
            + secrets.token_hex(6).encode("ascii")
        )
        await writer.drain()
        hs = await reader.readexactly(68)
        if hs[:20] != _BT_PSTR or hs[28:48] != info_hash:
            raise ValueError("bt_bad_handshake")
        yield reader, writer, hs[48:68].hex()
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                async with asyncio.timeout(0.5):
                    await writer.wait_closed()


async def probe_bt_block(
    *,
    endpoint: str,
    meta: TorrentMeta,
    manifest_body: dict[str, Any],
    file_path: str,
    block_index: int,
    expected_block: bytes | None = None,
    expected_peer_id: str | None = None,
    timeout: float = 5.0,
    allow_loopback: bool = False,
) -> ProbeResult:
    """Fetch a single challenged 16 KiB block directly over BitTorrent from endpoint."""
    t0, remote_pid = time.monotonic(), ""
    _res = lambda ok, reason, blk=b"": ProbeResult(
        ok, remote_pid, blk, time.monotonic() - t0, reason
    )
    try:
        ip, port = parse_endpoint(endpoint)
        safety.check_ip_allowed(ip, allow_loopback=allow_loopback)
        tf, _ = resolve_regular_file(meta, manifest_body, file_path)
    except (BountyEventError, safety.SSRFError, ProofError) as exc:
        return _res(False, f"bt_probe_invalid:{exc}")
    plen, per_piece = meta.piece_length, blocks_per_piece(meta.piece_length)
    if not (0 <= block_index < ceil_blocks(tf.length)):
        return _res(False, "bt_probe_out_of_bounds")
    g_piece, begin, exp_len = (
        (tf.piece_offset // plen) + (block_index // per_piece),
        (block_index % per_piece) * BLOCK,
        min(BLOCK, tf.length - block_index * BLOCK),
    )
    try:
        async with (
            asyncio.timeout(timeout),
            _bt_v2_peer(ip, port, bytes.fromhex(meta.btmh)[:20], b"-SBPR01-") as (
                reader,
                writer,
                remote_pid,
            ),
        ):
            if expected_peer_id is not None and remote_pid != expected_peer_id:
                return _res(False, "bt_peer_id_mismatch")
            writer.write(struct.pack("!IB", 1, _MSG_INTERESTED))
            await writer.drain()
            requested, msgs_read, bytes_read = False, 0, 0
            while True:
                if (msgs_read := msgs_read + 1) > _MAX_BT_MSGS:
                    return _res(False, "bt_protocol_flood")
                if (mlen := struct.unpack("!I", await reader.readexactly(4))[0]) == 0:
                    continue
                if mlen > _MAX_BT_MSG:
                    return _res(False, "bt_oversized_msg")
                if (bytes_read := bytes_read + 4 + mlen) > _MAX_BT_TOTAL_BYTES:
                    return _res(False, "bt_protocol_flood")
                payload = await reader.readexactly(mlen)
                mid = payload[0]
                if mid == _MSG_UNCHOKE and not requested:
                    writer.write(struct.pack("!IBIII", 13, 6, g_piece, begin, exp_len))
                    await writer.drain()
                    requested = True
                elif mid == _MSG_REJECT:
                    return _res(False, "bt_request_rejected")
                elif mid == _MSG_CHOKE and requested:
                    return _res(False, "bt_choked")
                elif (
                    requested
                    and mid == _MSG_PIECE
                    and len(payload) >= 9
                    and struct.unpack("!II", payload[1:9]) == (g_piece, begin)
                ):
                    block = payload[9:]
                    if len(block) != exp_len:
                        return _res(False, "bt_short_block", block)
                    if expected_block is not None and block != expected_block:
                        return _res(False, "bt_block_mismatch", block)
                    return _res(True, "ok", block)
    except ValueError as exc:
        return _res(False, str(exc))
    except TimeoutError:
        return _res(False, "bt_timeout")
    except (OSError, asyncio.IncompleteReadError):
        return _res(False, "bt_unreachable")


ENROL_PROBE_MAX_CANDIDATES = 16
ENROL_PROBE_CONCURRENCY = 4
# Busy seedboxes (many swarms downloading onto a slow array) can take several seconds to answer a
# handshake across an ocean. Match the 30 s challenge deadline so a healthy but busy seeder is not
# skipped at enrollment; probes run concurrently, so a longer timeout barely slows a slot pass.
ENROL_PROBE_TIMEOUT_S = 30.0


async def probe_bt_reachable(
    *,
    endpoint: str,
    info_hash_20: bytes,
    expected_peer_id: str,
    timeout: float = ENROL_PROBE_TIMEOUT_S,
    allow_loopback: bool = False,
) -> ProbeResult:
    """Bounded provisional BEP 52 reachability + derived peer_id handshake check before slot reservation (#8/#35)."""
    t0, remote_pid = time.monotonic(), ""

    def _res(ok: bool, reason: str) -> ProbeResult:
        return ProbeResult(ok, remote_pid, b"", time.monotonic() - t0, reason)

    try:
        ip, port = parse_endpoint(endpoint)
        safety.check_ip_allowed(ip, allow_loopback=allow_loopback)
    except (BountyEventError, safety.SSRFError) as exc:
        return _res(False, f"bt_probe_invalid:{exc}")
    if len(info_hash_20) != 20:
        return _res(False, "bt_probe_invalid_info_hash")
    try:
        async with (
            asyncio.timeout(timeout),
            _bt_v2_peer(ip, port, info_hash_20, b"-SBPR01-") as (_r, _w, remote_pid),
        ):
            if remote_pid != expected_peer_id:
                return _res(False, "bt_peer_id_mismatch")
            return _res(True, "ok")
    except ValueError as exc:
        return _res(False, str(exc))
    except TimeoutError:
        return _res(False, "bt_timeout")
    except (OSError, asyncio.IncompleteReadError):
        return _res(False, "bt_unreachable")


async def probe_accept_candidates(
    candidates: list[tuple[Any, str, str]],
    *,
    btmh: str,
    allow_loopback: bool = False,
    max_candidates: int = ENROL_PROBE_MAX_CANDIDATES,
    concurrency: int = ENROL_PROBE_CONCURRENCY,
    timeout: float = ENROL_PROBE_TIMEOUT_S,
    probe_fn: Any = None,
) -> list[tuple[Any, ProbeResult]]:
    """Probe at most `max_candidates` prospective accepts with bounded concurrency (#8/#35)."""
    info_hash_20 = bytes.fromhex(btmh)[:20]
    eff_probe = probe_bt_reachable if probe_fn is None else probe_fn
    capped = candidates[: max(0, int(max_candidates))]
    sem = asyncio.Semaphore(max(1, int(concurrency)))

    async def _one(item: tuple[Any, str, str]) -> tuple[Any, ProbeResult]:
        ev, endpoint, expected_pid = item
        async with sem:
            res = await eff_probe(
                endpoint=endpoint,
                info_hash_20=info_hash_20,
                expected_peer_id=expected_pid,
                timeout=timeout,
                allow_loopback=allow_loopback,
            )
            return ev, res

    if not capped:
        return []
    return list(await asyncio.gather(*(_one(c) for c in capped)))


def manifest_piece_layer_files(
    meta: TorrentMeta, manifest_body: dict[str, Any]
) -> list[TorrentFileEntry]:
    """Return unique multi-piece regular TorrentFileEntries referenced by manifest_body only (D7)."""
    fmap = _file_map(manifest_body)
    seen_roots: set[bytes] = set()
    out: list[TorrentFileEntry] = []
    for mf in manifest_body.get("files") or []:
        rel = mf.get("path")
        if not isinstance(rel, str):
            continue
        tf = meta.file_by_path(fmap.get(rel, rel))
        if (
            tf is None
            or tf.is_pad
            or tf.length <= meta.piece_length
            or not tf.pieces_root
            or tf.pieces_root in seen_roots
        ):
            continue
        seen_roots.add(tf.pieces_root)
        out.append(tf)
    return out


async def fetch_v2_piece_layers(
    endpoint: str,
    meta: TorrentMeta,
    *,
    manifest_body: dict[str, Any],
    timeout: float = 5.0,
    allow_loopback: bool = False,
) -> dict[bytes, bytes]:
    """Fetch missing BEP 52 piece layers for manifest files via HASH_REQUEST (21) and verify."""
    if not isinstance(manifest_body, dict):
        raise TypeError("manifest_body must be a dict")
    candidates = manifest_piece_layer_files(meta, manifest_body)
    seen_roots: set[bytes] = set()
    needed: list[TorrentFileEntry] = []
    for tf in candidates:
        if (
            tf.length > meta.piece_length
            and tf.pieces_root
            and tf.pieces_root not in meta.piece_layers
            and tf.pieces_root not in seen_roots
        ):
            seen_roots.add(tf.pieces_root)
            needed.append(tf)
    if not needed:
        return {}
    ip, port = parse_endpoint(endpoint)
    safety.check_ip_allowed(ip, allow_loopback=allow_loopback)
    per_piece, base_layer = (
        blocks_per_piece(meta.piece_length),
        (meta.piece_length // BLOCK).bit_length() - 1,
    )
    piece_pad, out = _zero_subtree_hash(per_piece), {}
    with contextlib.suppress(OSError, ValueError, TimeoutError, asyncio.IncompleteReadError):
        async with (
            asyncio.timeout(timeout),
            _bt_v2_peer(ip, port, bytes.fromhex(meta.btmh)[:20], b"-SBHR01-") as (
                reader,
                writer,
                _,
            ),
        ):
            for tf in needed:
                n_pieces, chunks = -(-tf.length // meta.piece_length), []
                for off in range(0, n_pieces, 512):
                    rem = min(512, n_pieces - off)
                    req = struct.pack(
                        "!B32sIIII",
                        21,
                        tf.pieces_root,
                        base_layer,
                        off,
                        max(2, 1 << (rem - 1).bit_length()),
                        0,
                    )
                    writer.write(struct.pack("!I", len(req)) + req)
                    await writer.drain()
                    got = b""
                    for _ in range(_MAX_BT_MSGS):
                        if (mlen := struct.unpack("!I", await reader.readexactly(4))[0]) == 0:
                            continue
                        if mlen > _MAX_BT_MSG:
                            return out
                        msg = await reader.readexactly(mlen)
                        if (
                            msg[0] == 22
                            and len(msg) >= 49
                            and struct.unpack("!32sII", msg[1:41])
                            == (tf.pieces_root, base_layer, off)
                        ):
                            got = msg[49 : 49 + rem * 32]
                            break
                        if msg[0] == 23:
                            break
                    if len(got) != rem * 32:
                        chunks = []
                        break
                    chunks.append(got)
                layer = b"".join(chunks)
                if (
                    len(layer) == n_pieces * 32
                    and _merkle([layer[i : i + 32] for i in range(0, len(layer), 32)], piece_pad)
                    == tf.pieces_root
                ):
                    out[tf.pieces_root] = layer
    return out
