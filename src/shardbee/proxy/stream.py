"""Piece-authenticated v2 streaming with header-first checks and held-last-chunk sha256 verification (D6b/D9)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from aiohttp import web

from shardbee import safety
from shardbee.torrent.profile import (
    BLOCK,
    ZERO,
    TorrentMeta,
    _merkle,
    blocks_per_piece,
    file_has_v1_pad,
)

_RANGE_RE = re.compile(r"^bytes=(?:(\d+)-(\d*)|-(\d+))\Z", re.A)
_STREAM_CHUNK = 65536
_MAX_FULL_TEXT_VALIDATE = 32 * 1024 * 1024

RangeReader = Callable[[str, str, int, int, float], Awaitable[bytes]]


class UnsatisfiableRange(ValueError):
    """Raised when an HTTP Range header is malformed or outside the file bounds (416)."""


class StreamIntegrityError(ValueError):
    """Raised when v2 piece hash, header validation, or full-file sha256 verification fails."""


def parse_http_range(range_hdr: str, total: int) -> tuple[int, int]:
    """Parse a single HTTP byte Range header into inclusive (start, end) or raise UnsatisfiableRange."""
    m = _RANGE_RE.match(range_hdr.strip())
    if not m or total <= 0:
        raise UnsatisfiableRange(f"unsatisfiable range: {range_hdr!r} for size {total}")
    if m.group(3) is not None:
        suffix = int(m.group(3))
        if suffix <= 0:
            raise UnsatisfiableRange("zero suffix range")
        return max(0, total - suffix), total - 1
    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else total - 1
    if start >= total or start > end:
        raise UnsatisfiableRange(f"range [{start}, {end}] out of bounds for {total}")
    return start, min(end, total - 1)


def verify_v2_piece(
    piece_bytes: bytes,
    piece_index: int,
    file_size: int,
    plen: int,
    pieces_root: bytes,
    piece_layers: dict[bytes, bytes],
    *,
    allow_v1_fallback: bool = False,
    v1_pieces: bytes = b"",
    file_piece_offset: int = 0,
    padded_v1: bool = False,
) -> None:
    """Cryptographically verify a single aligned file piece against the signed BEP 52 tree (or BEP 9 info.pieces)."""
    if file_size <= 0:
        if piece_bytes:
            raise StreamIntegrityError("non-empty piece for empty file")
        return
    expected_len = min(plen, file_size - piece_index * plen)
    if piece_index < 0 or expected_len <= 0 or len(piece_bytes) != expected_len:
        raise StreamIntegrityError(
            f"piece {piece_index} length mismatch: got {len(piece_bytes)}, expected {expected_len}"
        )
    leaves = [
        hashlib.sha256(piece_bytes[i : i + BLOCK]).digest()
        for i in range(0, len(piece_bytes), BLOCK)
    ]
    if file_size <= plen:
        if piece_index != 0 or _merkle(leaves, ZERO) != pieces_root:
            raise StreamIntegrityError("single-piece v2 pieces_root mismatch")
        return
    layer = piece_layers.get(pieces_root)
    if layer is None and allow_v1_fallback and v1_pieces:
        g_off = (file_piece_offset + piece_index) * 20
        exp_sha1 = v1_pieces[g_off : g_off + 20]
        buf = (
            piece_bytes + bytes(plen - len(piece_bytes))
            if (padded_v1 and len(piece_bytes) < plen)
            else piece_bytes
        )
        if len(exp_sha1) != 20 or hashlib.sha1(buf).digest() != exp_sha1:
            raise StreamIntegrityError(f"BEP 9 v1 piece hash mismatch at piece {piece_index}")
        return
    off = piece_index * 32
    if layer is None or off + 32 > len(layer):
        raise StreamIntegrityError(f"missing v2 piece layer hash for piece {piece_index}")
    per_piece = blocks_per_piece(plen)
    if _merkle(leaves + [ZERO] * (per_piece - len(leaves)), ZERO) != layer[off : off + 32]:
        raise StreamIntegrityError(f"v2 piece layer hash mismatch at piece {piece_index}")


class VerifiedStreamer:
    """Streams v2-verified pieces after header checks, holding the last chunk until full-file sha256 matches."""

    def __init__(self, *, store: Any, chunk_size: int = _STREAM_CHUNK) -> None:
        self._chunk_size, self._store = max(1, chunk_size), store
        self._validated_headers: set[tuple[str, str, str, str]] = set()

    def invalidate(self, btmh: str) -> None:
        self._validated_headers = {k for k in self._validated_headers if k[0] != btmh}

    async def _read_verified_piece(
        self,
        reader: RangeReader,
        key: str,
        torrent_path: str,
        piece_idx: int,
        file_size: int,
        meta: TorrentMeta,
        timeout: float,
    ) -> bytes:
        tf = meta.file_by_path(torrent_path)
        if tf is None or tf.length != file_size:
            raise StreamIntegrityError(f"torrent file metadata mismatch for {torrent_path!r}")
        plen = meta.piece_length
        offset = piece_idx * plen
        length = min(plen, file_size - offset)
        data = await reader(key, torrent_path, offset, length, timeout)
        verify_v2_piece(
            data,
            piece_idx,
            file_size,
            plen,
            tf.pieces_root,
            meta.piece_layers,
            allow_v1_fallback=meta.bep9_v1_fallback,
            v1_pieces=meta.v1_pieces,
            file_piece_offset=tf.piece_offset // plen,
            padded_v1=file_has_v1_pad(meta, tf),
        )
        return data

    async def ensure_header_valid(
        self,
        reader: RangeReader,
        key: str,
        torrent_path: str,
        rel_path: str,
        file_size: int,
        meta: TorrentMeta,
        *,
        timeout: float = 60.0,
        keep_pieces: tuple[int, int] | None = None,
    ) -> dict[int, bytes]:
        """Validate safetensors/GGUF/Basalt/NPZ/pinned-pack/protobuf/text header BEFORE sending any byte."""
        safety.classify_file_role(rel_path)
        suffix, pin = Path(rel_path.lower()).suffix, safety.pinned_runtime_pack(rel_path)
        if pin is not None and (pin[0] <= 0 or file_size != pin[0]):
            raise safety.SafetyError(
                f"{rel_path}: pinned runtime pack size mismatch ({file_size} != {pin[0]})"
            )
        if file_size == 0 and suffix in (*safety.SAFETENSORS_EXTENSIONS, ".basalt", ".npz"):
            raise safety.SafetyError(f"empty {suffix} file rejected: {rel_path}")
        cache_key = (meta.btmh, torrent_path, rel_path, pin[1] if pin is not None else "")
        cached_pieces: dict[int, bytes] = {}
        if cache_key in self._validated_headers or file_size == 0:
            return cached_pieces

        if suffix == ".npz" and file_size > safety.MAX_NPZ_BYTES:
            raise safety.SafetyError(
                f"{rel_path}: NPZ size ({file_size}) exceeds {safety.MAX_NPZ_BYTES} bytes"
            )

        p0 = await self._read_verified_piece(reader, key, torrent_path, 0, file_size, meta, timeout)
        cached_pieces[0] = p0
        if pin is not None:
            h, seen, p_idx = hashlib.sha256(p0), len(p0), 1
            if keep_pieces is not None and not (keep_pieces[0] <= 0 <= keep_pieces[1]):
                cached_pieces.pop(0, None)
            while seen < file_size:
                nxt = await self._read_verified_piece(
                    reader, key, torrent_path, p_idx, file_size, meta, timeout
                )
                h.update(nxt)
                seen += len(nxt)
                if keep_pieces is None or (keep_pieces[0] <= p_idx <= keep_pieces[1]):
                    cached_pieces[p_idx] = nxt
                p_idx += 1
            if seen != pin[0] or h.hexdigest() != pin[1]:
                cached_pieces.clear()
                raise safety.SafetyError(f"{rel_path}: pinned runtime pack sha256 mismatch")
        elif suffix in safety.SAFETENSORS_EXTENSIONS:
            needed = safety.safetensors_header_needed_bytes(p0[:8])
            if needed > file_size:
                raise safety.SafetyError(
                    f"safetensors header ({needed}) exceeds file size ({file_size})"
                )
            buf = bytearray(p0)
            p_idx = 1
            while len(buf) < needed:
                nxt = await self._read_verified_piece(
                    reader, key, torrent_path, p_idx, file_size, meta, timeout
                )
                cached_pieces[p_idx] = nxt
                buf.extend(nxt)
                p_idx += 1
            safety.validate_safetensors_header(bytes(buf[:needed]), file_size)
        elif suffix == ".gguf":
            safety.validate_gguf_header(p0[:24], file_size)
        elif suffix == ".basalt":
            needed = min(safety.BASALT_HEADER_BYTES, file_size)
            if len(p0) >= needed:
                hdr_bytes = p0[:needed]
            else:
                buf = bytearray(p0)
                p_idx = 1
                while len(buf) < needed:
                    nxt = await self._read_verified_piece(
                        reader, key, torrent_path, p_idx, file_size, meta, timeout
                    )
                    cached_pieces[p_idx] = nxt
                    buf.extend(nxt[: needed - len(buf)])
                    p_idx += 1
                hdr_bytes = bytes(buf)
            safety.validate_basalt_header(hdr_bytes, file_size, rel_path)
        elif suffix == ".npz":
            buf = bytearray(p0)
            try:
                p_idx = 1
                while len(buf) < file_size:
                    nxt = await self._read_verified_piece(
                        reader, key, torrent_path, p_idx, file_size, meta, timeout
                    )
                    cached_pieces[p_idx] = nxt
                    buf.extend(nxt)
                    p_idx += 1
                safety.validate_npz(buf)
            finally:
                buf.clear()
        else:
            safety.validate_stream_header(rel_path, p0, file_size)

        if len(self._validated_headers) > 4096:
            self._validated_headers.clear()
        self._validated_headers.add(cache_key)
        return cached_pieces

    async def stream_file(
        self,
        request: web.Request,
        *,
        reader: RangeReader,
        key: str,
        torrent_path: str,
        rel_path: str,
        file_size: int,
        expected_sha256: str,
        commit: str,
        meta: TorrentMeta,
        range_hdr: str | None = None,
        timeout: float = 60.0,
        on_verified: Callable[[], Any] | None = None,
        on_integrity_failure: Callable[[], Any] | None = None,
        record_failure: bool = True,
        prewarm_fn: Callable[[int], Any] | None = None,
    ) -> web.StreamResponse:
        """Serve 200/206/416 with header validation first, v2 piece checks, and held-last-chunk sha256 check."""
        if self._store.is_file_failed(meta.btmh, rel_path, expected_sha256):
            return web.json_response(
                {"error": f"verification failed: prior integrity failure for {rel_path!r}"},
                status=502,
            )
        base_headers = {
            "X-Repo-Commit": commit,
            "ETag": f'"{expected_sha256}"',
            "Accept-Ranges": "bytes",
            "Content-Type": "application/octet-stream",
            "X-Content-Type-Options": "nosniff",
            "Cross-Origin-Resource-Policy": "same-origin",
        }
        pin = safety.pinned_runtime_pack(rel_path)
        cache_key = (meta.btmh, torrent_path, rel_path, pin[1] if pin is not None else "")
        try:
            safety.classify_file_role(rel_path)
            if pin is not None and (
                pin[0] <= 0 or file_size != pin[0] or expected_sha256 != pin[1]
            ):
                raise safety.SafetyError(f"{rel_path}: pinned runtime pack size/sha256 mismatch")
            if file_size == 0:
                suffix = Path(rel_path.lower()).suffix
                if suffix in (*safety.SAFETENSORS_EXTENSIONS, ".basalt", ".npz"):
                    raise safety.SafetyError(f"empty {suffix} file rejected: {rel_path}")
                if range_hdr:
                    return web.Response(status=416, headers={"Content-Range": "bytes */0"})
                if hashlib.sha256(b"").hexdigest() != expected_sha256:
                    raise StreamIntegrityError("empty file sha256 mismatch")
                if on_verified is not None:
                    on_verified()
                return web.Response(
                    status=200, body=b"", headers={**base_headers, "Content-Length": "0"}
                )
            if range_hdr:
                try:
                    start, end = parse_http_range(range_hdr, file_size)
                except UnsatisfiableRange:
                    return web.Response(
                        status=416, headers={"Content-Range": f"bytes */{file_size}"}
                    )
                status, headers = (
                    206,
                    {
                        **base_headers,
                        "Content-Range": f"bytes {start}-{end}/{file_size}",
                        "Content-Length": str(end - start + 1),
                    },
                )
            else:
                start, end, status, headers = (
                    0,
                    file_size - 1,
                    200,
                    {**base_headers, "Content-Length": str(file_size)},
                )
            plen = meta.piece_length
            p_start, p_end = start // plen, end // plen
            prefetched = await self.ensure_header_valid(
                reader, key, torrent_path, rel_path, file_size, meta,
                timeout=timeout, keep_pieces=(p_start, p_end),
            )
        except (safety.SafetyError, StreamIntegrityError) as exc:
            self._validated_headers.discard(cache_key)
            if on_integrity_failure is not None:
                on_integrity_failure()
            return web.json_response({"error": f"verification failed: {exc}"}, status=502)

        resp = web.StreamResponse(status=status, headers=headers)
        await resp.prepare(request)
        is_full = start == 0 and end == file_size - 1
        need_full_validate = (
            is_full
            and file_size <= _MAX_FULL_TEXT_VALIDATE
            and pin is None
            and Path(rel_path.lower()).suffix
            not in (*safety.SAFETENSORS_EXTENSIONS, ".gguf", ".basalt", ".npz")
        )
        hasher, full_buf, pending = (
            (hashlib.sha256() if is_full else None),
            (bytearray() if need_full_validate else None),
            None,
        )
        try:
            for p_idx in range(p_start, p_end + 1):
                if prewarm_fn is not None and (next_off := (p_idx + 1) * plen) < file_size:
                    prewarm_fn(next_off)
                piece = prefetched.pop(p_idx, None) or await self._read_verified_piece(
                    reader, key, torrent_path, p_idx, file_size, meta, timeout
                )
                p_off = p_idx * plen
                view = memoryview(piece)[max(0, start - p_off) : min(len(piece), end - p_off + 1)]
                for off in range(0, len(view), self._chunk_size):
                    chunk = bytes(view[off : off + self._chunk_size])
                    if not chunk:
                        continue
                    if is_full:
                        assert hasher is not None
                        hasher.update(chunk)
                        if full_buf is not None:
                            full_buf.extend(chunk)
                        if pending is not None:
                            await resp.write(pending)
                        pending = chunk
                    else:
                        await resp.write(chunk)
            if is_full:
                assert hasher is not None
                if hasher.hexdigest() != expected_sha256:
                    raise StreamIntegrityError(f"full-file sha256 mismatch for {rel_path!r}")
                if full_buf is not None:
                    safety.validate_file_bytes(rel_path, bytes(full_buf))
                if pending is not None:
                    await resp.write(pending)
                if on_verified is not None:
                    on_verified()
            await resp.write_eof()
        except Exception as exc:
            if isinstance(exc, (StreamIntegrityError, safety.SafetyError)):
                if record_failure:
                    self._store.mark_file_failed(meta.btmh, rel_path, expected_sha256)
                self._validated_headers.discard(cache_key)
                if on_integrity_failure is not None:
                    on_integrity_failure()
            resp.force_close()
            if (tr := request.transport) is not None:
                tr.close()
        return resp
