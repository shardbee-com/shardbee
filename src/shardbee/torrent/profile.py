"""Hybrid (BitTorrent v1 + v2, BEP 52) torrent builder, parser, and block-hash sidecar.

Ported from Pirate Face CLI (https://github.com/pirateface/pirateface_cli):

MIT License

Copyright (c) 2026 Pirate Face

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee.constants import (
    APP_NAME,
    PROFILE_NATIVE,
    PROFILE_OF_CANONICAL,
    PROFILE_PF_HYBRID,
)

BLOCK, ZERO = 16384, bytes(32)
MIN_EXP, MAX_EXP, TARGET_PIECES, MAX_PIECES = 18, 26, 2000, 57_000
_MAX_PIECE_LEN = 1 << (MAX_EXP + 2)  # 256 MiB profile ceiling (G9)
_MAX_DEPTH, _MAX_ITEMS, _MAX_BYTES = 64, 200_000, 64 * 1024 * 1024
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_INT_RE, _LEN_RE = re.compile(rb"^(?:0|-?[1-9][0-9]*)\Z"), re.compile(rb"^(?:0|[1-9][0-9]*)\Z")


def _key(k: str | bytes) -> bytes:
    return k.encode() if isinstance(k, str) else k


def bencode(x: Any) -> bytes:
    if isinstance(x, bool):
        raise TypeError("booleans are not bencode integers")
    if isinstance(x, int):
        return b"i%de" % x
    if isinstance(x, str):
        x = x.encode("utf-8")
    if isinstance(x, (bytes, bytearray, memoryview)):
        b = bytes(x)
        return b"%d:%s" % (len(b), b)
    if isinstance(x, list):
        return b"l" + b"".join(map(bencode, x)) + b"e"
    if isinstance(x, dict):
        return b"d" + b"".join(bencode(k) + bencode(x[k]) for k in sorted(x, key=_key)) + b"e"
    raise TypeError(f"unsupported bencode type: {type(x).__name__}")


def bdecode_with_info_span(data: bytes, *, max_bytes: int = _MAX_BYTES) -> tuple[Any, bytes | None]:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("bencode input must be bytes")
    raw_b = bytes(data)
    n = len(raw_b)
    if not (0 < n <= max_bytes):
        raise ValueError(f"bencode payload size out of bounds: {n}")
    items, info_span = 0, None

    def _parse(pos: int, depth: int) -> tuple[Any, int]:
        nonlocal items, info_span
        items += 1
        if depth > _MAX_DEPTH or items > _MAX_ITEMS or pos >= n:
            raise ValueError("bencode limit exceeded or unexpected EOF")
        ch = raw_b[pos]
        if ch == 105:  # 'i'
            end = raw_b.find(b"e", pos + 1)
            raw = raw_b[pos + 1 : end] if end != -1 else b""
            if not _INT_RE.match(raw):
                raise ValueError(f"non-canonical bencode int: {raw!r}")
            return int(raw), end + 1
        if ch == 108:  # 'l'
            pos, out = pos + 1, []
            while pos < n and raw_b[pos] != 101:
                v, pos = _parse(pos, depth + 1)
                out.append(v)
            if pos >= n:
                raise ValueError("unterminated bencode list")
            return out, pos + 1
        if ch == 100:  # 'd'
            pos, out_d, prev = pos + 1, {}, None
            while pos < n and raw_b[pos] != 101:
                k, pos = _parse(pos, depth + 1)
                if not isinstance(k, bytes) or (prev is not None and k <= prev):
                    raise ValueError("invalid or unsorted bencode dict key")
                v0 = pos
                val, pos = _parse(pos, depth + 1)
                if depth == 0 and k == b"info":
                    info_span = raw_b[v0:pos]
                prev, out_d[k] = k, val
            if pos >= n:
                raise ValueError("unterminated bencode dict")
            return out_d, pos + 1
        if 48 <= ch <= 57:  # '0'-'9'
            colon = raw_b.find(b":", pos)
            rlen = raw_b[pos:colon] if colon != -1 else b""
            if not _LEN_RE.match(rlen):
                raise ValueError(f"non-canonical bencode length: {rlen!r}")
            start = colon + 1
            end = start + int(rlen)
            if end > n:
                raise ValueError("truncated bencode string")
            return raw_b[start:end], end
        raise ValueError(f"invalid bencode token at {pos}")

    val, end = _parse(0, 0)
    if end != n:
        raise ValueError(f"trailing bytes at {end}")
    return val, info_span


_bdecode_with_info_span = bdecode_with_info_span


def bdecode(data: bytes, *, max_bytes: int = _MAX_BYTES) -> Any:
    return bdecode_with_info_span(data, max_bytes=max_bytes)[0]


def piece_length(total_size: int) -> int:
    exp = MIN_EXP
    while exp < MAX_EXP and total_size / (1 << exp) > TARGET_PIECES:
        exp += 1
    while total_size / (1 << exp) > MAX_PIECES and exp < MAX_EXP + 2:
        exp += 1
    return 1 << exp


def blocks_per_piece(plen: int) -> int:
    return plen // BLOCK


def ceil_blocks(size: int) -> int:
    return -(-size // BLOCK)


def _merkle_levels(layer: list[bytes], pad: bytes, width: int) -> list[list[bytes]]:
    layer = layer + [pad] * (width - len(layer))
    levels = [layer]
    while len(layer) > 1:
        layer = [hashlib.sha256(layer[i] + layer[i + 1]).digest() for i in range(0, len(layer), 2)]
        levels.append(layer)
    return levels


def _merkle(layer: list[bytes], pad: bytes) -> bytes:
    n = 1
    while n < len(layer):
        n *= 2
    return _merkle_levels(layer, pad, n)[-1][0]


def _zero_subtree_hash(num_leaves: int) -> bytes:
    """Compute Merkle root of num_leaves zero hashes via repeated hashing without allocating a list (G9)."""
    h, n = ZERO, num_leaves
    while n > 1:
        h = hashlib.sha256(h + h).digest()
        n //= 2
    return h


class _V1Pieces:
    def __init__(self, plen: int) -> None:
        self.plen, self.done, self.hash, self.filled = plen, [], hashlib.sha1(), 0

    def add(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            take = min(len(view), self.plen - self.filled)
            self.hash.update(view[:take])
            self.filled += take
            view = view[take:]
            if self.filled == self.plen:
                self.done.append(self.hash.digest())
                self.hash, self.filled = hashlib.sha1(), 0

    def add_zeros(self, count: int) -> None:
        if count <= 0:
            return
        zeros = bytes(min(count, 32768))
        rem = count
        while rem > 0:
            take = min(rem, len(zeros))
            self.add(zeros[:take])
            rem -= take

    def finish(self, *, pad: bool = False) -> bytes:
        if not self.filled:
            return b"".join(self.done)
        h = self.hash.copy()
        if pad:
            rem = self.plen - self.filled
            zeros = bytes(min(rem, 32768))
            while rem > 0:
                take = min(rem, len(zeros))
                h.update(zeros[:take])
                rem -= take
        return b"".join([*self.done, h.digest()])


class BlockHashes:
    """Sidecar storing every 16 KiB block SHA-256 hash; atomically replaces target on clean exit (F15)."""

    def __init__(self, path: Path | str | None = None) -> None:
        self._target = Path(path) if path is not None else None
        self._tmp_path: Path | None = None
        if self._target is None:
            self._file = tempfile.TemporaryFile(prefix=f"{APP_NAME}-blocks-")
        else:
            self._target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self._target.parent, prefix=f".{APP_NAME}-blocks-")
            self._tmp_path, self._file = Path(tmp), os.fdopen(fd, "w+b")
        self._files, self._count, self._current = {}, 0, [0, 0]

    def __enter__(self) -> BlockHashes:
        return self

    def __exit__(self, exc_type: Any, *exc: Any) -> None:
        self._file.flush()
        self._file.close()
        if self._tmp_path and self._target:
            os.replace(self._tmp_path, self._target) if exc_type is None else self._tmp_path.unlink(
                missing_ok=True
            )

    def begin(self, path: str) -> None:
        self._current = self._files.setdefault(path, [self._count, 0])

    def add(self, digest: bytes) -> None:
        self._file.write(digest)
        self._count += 1
        self._current[1] += 1

    def siblings(self, picks: Iterable[tuple[str, int]], plen: int) -> bytes:
        self._file.flush()
        per_piece, out, tree, levels = blocks_per_piece(plen), bytearray(), None, []
        for path, block in picks:
            first, count = self._files[path]
            if not 0 <= block < count:
                raise ValueError(f"block {block} out of range for {path} ({count})")
            base, width = (
                (block - block % per_piece, per_piece)
                if count > per_piece
                else (0, 1 << (count - 1).bit_length())
            )
            if tree != (path, base):
                self._file.seek(32 * (first + base))
                raw = self._file.read(32 * min(width, count - base))
                tree, levels = (
                    (path, base),
                    _merkle_levels([raw[i : i + 32] for i in range(0, len(raw), 32)], ZERO, width),
                )
            idx = block - base
            for level in levels[:-1]:
                out += level[idx ^ 1]
                idx //= 2
        return bytes(out)

    def siblings_for(self, path: str, block: int, plen: int) -> list[bytes]:
        raw = self.siblings([(path, block)], plen)
        return [raw[i : i + 32] for i in range(0, len(raw), 32)]


def verify_block_proof(
    block_bytes: bytes,
    block_index: int,
    file_size: int,
    plen: int,
    siblings: Iterable[bytes],
    expected_hash: bytes,
) -> bool:
    if file_size <= 0 or not (0 < len(block_bytes) <= BLOCK):
        return False
    count, per_piece = ceil_blocks(file_size), blocks_per_piece(plen)
    if not 0 <= block_index < count:
        return False
    base, depth = (
        (block_index - block_index % per_piece, per_piece.bit_length() - 1)
        if count > per_piece
        else (0, (count - 1).bit_length())
    )
    sibs = list(siblings)
    if len(sibs) != depth or any(len(s) != 32 for s in sibs):
        return False
    h, idx = hashlib.sha256(block_bytes).digest(), block_index - base
    for sib in sibs:
        h = hashlib.sha256(h + sib if (idx & 1) == 0 else sib + h).digest()
        idx //= 2
    return h == expected_hash


def torrent_order(parts: list[str]) -> list[bytes]:
    return [s.encode("utf-8") for s in parts]


def from_folder(
    root: Path | str, paths: Iterable[list[str]]
) -> list[tuple[list[str], Callable[[], Any]]]:
    root_p = Path(root)
    return [
        (p, lambda p=p: root_p.joinpath(*p).open("rb")) for p in sorted(paths, key=torrent_order)
    ]


def files_under(root: Path | str) -> list[list[str]]:
    root_p = Path(root)
    return [
        p
        for d, _, names in root_p.walk(follow_symlinks=True)
        for f in names
        if (p := list((d / f).relative_to(root_p).parts))[0] != ".pad"
    ]


def profile_torrent_name(
    profile: str, *, repo: str | None = None, revision: str | None = None
) -> str:
    if profile == PROFILE_PF_HYBRID:
        if not repo or "/" not in repo or not repo.split("/")[-1]:
            raise ValueError(f"{PROFILE_PF_HYBRID} requires repo in 'org/model' form")
        return repo.split("/")[-1]
    if profile == PROFILE_NATIVE:
        if not revision or not _HEX40_RE.match(revision):
            raise ValueError(f"{PROFILE_NATIVE} requires a 40-hex revision id")
        return revision
    if profile == PROFILE_OF_CANONICAL:
        from shardbee.torrent.of_canonical import of_torrent_name

        return of_torrent_name(repo, revision)
    raise ValueError(f"unknown torrent profile: {profile!r}")


def profile_piece_length(profile: str, total_size: int) -> int:
    """Return the deterministic piece length for a given torrent profile."""
    if profile in (PROFILE_PF_HYBRID, PROFILE_NATIVE):
        return piece_length(total_size)
    if profile == PROFILE_OF_CANONICAL:
        from shardbee.torrent.of_canonical import of_piece_length

        return of_piece_length(total_size)
    raise ValueError(f"unknown torrent profile: {profile!r}")


@dataclass(frozen=True)
class TorrentFileEntry:
    path: str
    length: int
    pieces_root: bytes
    is_pad: bool = False
    piece_offset: int = 0


@dataclass(frozen=True)
class TorrentMeta:
    info_bytes: bytes
    btih: str
    btmh: str
    name: str
    piece_length: int
    files: tuple[TorrentFileEntry, ...]
    piece_layers: dict[bytes, bytes]
    trackers: tuple[str, ...]
    url_list: tuple[str, ...]
    is_hybrid: bool = True
    v1_pieces: bytes = b""
    bep9_v1_fallback: bool = False

    @property
    def regular_files(self) -> tuple[TorrentFileEntry, ...]:
        return tuple(f for f in self.files if not f.is_pad)

    def file_by_path(self, path: str) -> TorrentFileEntry | None:
        return next((f for f in self.files if not f.is_pad and f.path == path), None)


def file_has_v1_pad(meta: TorrentMeta, target: TorrentFileEntry | str) -> bool:
    """Return True iff a BEP 47 pad entry immediately follows the regular file in info.files."""
    path = target.path if isinstance(target, TorrentFileEntry) else target
    for i, f in enumerate(meta.files):
        if not f.is_pad and f.path == path:
            return i + 1 < len(meta.files) and meta.files[i + 1].is_pad
    return False


@dataclass(frozen=True)
class HashedSources:
    files: list[dict[str, Any]]
    tree: dict[str, Any]
    layers: dict[bytes, bytes]
    v1_pieces: bytes
    piece_length: int
    file_hashes: dict[str, str]
    file_roots: dict[str, bytes]
    file_sizes: dict[str, int]


@dataclass(frozen=True)
class BuiltTorrent:
    raw: bytes
    info_bytes: bytes
    btih: str
    btmh: str
    profile: str
    name: str
    piece_length: int
    file_hashes: dict[str, str]
    file_roots: dict[str, str]
    file_sizes: dict[str, int]


@dataclass(frozen=True)
class StreamingFileSource:
    """Zero-disk streaming file descriptor for build_profile_torrent_from_sources() (M10 D4)."""

    path: str
    size: int
    open_stream: Callable[[], Any]
    expected_sha256: str | None = None
    expected_git_sha1: str | None = None


class _ExactBlockStreamReader:
    """Block-accumulating reader guaranteeing exact BLOCK-sized reads before EOF.

    Adapts arbitrarily chunked byte iterators or raw `.read()` streams to `_hash_file()`
    without duplicating any BEP 52 Merkle or v1 piece-hashing logic, while enforcing
    exact byte length, optional SHA-256, and optional git-blob SHA-1 in bounded RAM.
    """

    def __init__(self, source: StreamingFileSource) -> None:
        if source.size < 0 or isinstance(source.size, bool):
            raise ValueError(f"{source.path}: invalid expected size {source.size!r}")
        if source.expected_sha256 is not None and not re.match(
            r"^[0-9a-fA-F]{64}\Z", source.expected_sha256
        ):
            raise ValueError(f"{source.path}: invalid expected_sha256")
        if source.expected_git_sha1 is not None and not re.match(
            r"^[0-9a-fA-F]{40}\Z", source.expected_git_sha1
        ):
            raise ValueError(f"{source.path}: invalid expected_git_sha1")
        self._source = source
        self._raw_ctx: Any = None
        self._stream: Any = None
        self._iter: Iterator[bytes] | None = None
        self._buf = bytearray()
        self._eof = False
        self._verified = False
        self._total = 0
        self._sha256 = hashlib.sha256() if source.expected_sha256 is not None else None
        self._git_sha1 = hashlib.sha1() if source.expected_git_sha1 is not None else None
        if self._git_sha1 is not None:
            self._git_sha1.update(f"blob {source.size}\x00".encode("ascii"))

    def __enter__(self) -> _ExactBlockStreamReader:
        raw = self._source.open_stream()
        if hasattr(raw, "__enter__") and hasattr(raw, "__exit__"):
            self._raw_ctx = raw
            self._stream = raw.__enter__()
        else:
            self._stream = raw
        if not hasattr(self._stream, "read"):
            self._iter = iter(self._stream)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            if self._raw_ctx is not None:
                self._raw_ctx.__exit__(exc_type, exc_val, exc_tb)
            elif self._stream is not None and hasattr(self._stream, "close"):
                with contextlib.suppress(Exception):
                    self._stream.close()
        finally:
            self._raw_ctx = None
            self._stream = None
            self._iter = None

    def _consume_chunk(self, chunk: bytes | bytearray | memoryview) -> None:
        n = len(chunk)
        if n == 0:
            return
        self._total += n
        if self._total > self._source.size:
            raise ValueError(
                f"{self._source.path}: stream exceeded expected size "
                f"({self._total} > {self._source.size} bytes)"
            )
        if self._sha256 is not None:
            self._sha256.update(chunk)
        if self._git_sha1 is not None:
            self._git_sha1.update(chunk)
        self._buf.extend(chunk)

    def _finalize_and_verify(self) -> None:
        if self._verified:
            return
        self._verified = True
        if self._total != self._source.size:
            raise ValueError(
                f"{self._source.path}: truncated stream "
                f"({self._total} != expected {self._source.size} bytes)"
            )
        if self._sha256 is not None and self._source.expected_sha256 is not None:
            got = self._sha256.hexdigest()
            exp = self._source.expected_sha256.lower()
            if got != exp:
                raise ValueError(f"{self._source.path}: sha256 mismatch ({got} != {exp})")
        if self._git_sha1 is not None and self._source.expected_git_sha1 is not None:
            got = self._git_sha1.hexdigest()
            exp = self._source.expected_git_sha1.lower()
            if got != exp:
                raise ValueError(f"{self._source.path}: git-blob sha1 mismatch ({got} != {exp})")

    def read(self, n: int = BLOCK) -> bytes:
        if n <= 0:
            return b""
        while len(self._buf) < n and not self._eof:
            if self._iter is not None:
                try:
                    chunk = next(self._iter)
                except StopIteration:
                    self._eof = True
                    break
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise TypeError(
                        f"{self._source.path}: stream yielded non-bytes {type(chunk).__name__}"
                    )
                if len(chunk) == 0:
                    continue
                self._consume_chunk(chunk)
            else:
                want = max(n - len(self._buf), 1)
                chunk = self._stream.read(want)
                if not chunk:
                    self._eof = True
                    break
                self._consume_chunk(chunk)

        if self._eof:
            self._finalize_and_verify()

        if not self._buf:
            return b""
        take = min(n, len(self._buf))
        out = bytes(self._buf[:take])
        del self._buf[:take]
        return out


def _hash_file(
    path: str,
    opener: Callable[[], Any],
    *,
    per_piece: int,
    plen: int,
    piece_pad: bytes,
    v1: _V1Pieces | None,
    blocks: BlockHashes | None,
    sums: dict[str, str] | None,
) -> tuple[int, bytes, bytes]:
    size, leaves, piece_roots, root, layer = 0, [], [], b"", b""
    whole = hashlib.sha256() if sums is not None else None
    if blocks is not None:
        blocks.begin(path)
    with opener() as f:
        while block := f.read(BLOCK):
            size += len(block)
            if v1 is not None:
                v1.add(block)
            if whole:
                whole.update(block)
            d = hashlib.sha256(block).digest()
            leaves.append(d)
            if blocks is not None:
                blocks.add(d)
            if len(leaves) == per_piece:
                piece_roots.append(_merkle(leaves, ZERO))
                leaves = []
    if whole:
        sums[path] = whole.hexdigest()
    if size > plen:
        if leaves:
            piece_roots.append(_merkle(leaves + [ZERO] * (per_piece - len(leaves)), ZERO))
        root, layer = _merkle(piece_roots, piece_pad), b"".join(piece_roots)
    elif size:
        root = piece_roots[0] if piece_roots else _merkle(leaves, ZERO)
    return size, root, layer


def recheck_file(
    path: Path,
    plen: int,
    *,
    compute_v1: bool = False,
    padded_v1: bool = False,
    fd: int | None = None,
) -> tuple[int, str, bytes, bytes, bytes]:
    """Hash a regular file on disk once -> (size, sha256_hex, v2_pieces_root, v2_piece_layer, v1_pieces)."""
    pp, sums = blocks_per_piece(plen), {}
    v1 = _V1Pieces(plen) if compute_v1 else None

    def _open_src() -> Any:
        if fd is None:
            return path.open("rb")
        dup_fd = os.dup(fd)
        try:
            os.lseek(dup_fd, 0, os.SEEK_SET)
            return os.fdopen(dup_fd, "rb")
        except BaseException:
            os.close(dup_fd)
            raise

    size, root, layer = _hash_file(
        "f",
        _open_src,
        per_piece=pp,
        plen=plen,
        piece_pad=_zero_subtree_hash(pp),
        v1=v1,
        blocks=None,
        sums=sums,
    )
    v1_bytes = v1.finish(pad=(padded_v1 and size > 0)) if v1 is not None else b""
    return size, sums["f"], root, layer, v1_bytes


def recheck_file_v1_both(path: Path, plen: int) -> tuple[int, str, bytes, bytes, bytes, bytes]:
    """Hash a file once -> (size, sha256_hex, v2_root, v2_layer, v1_unpadded, v1_padded)."""
    pp, sums = blocks_per_piece(plen), {}
    v1 = _V1Pieces(plen)
    size, root, layer = _hash_file(
        "f",
        lambda: path.open("rb"),
        per_piece=pp,
        plen=plen,
        piece_pad=_zero_subtree_hash(pp),
        v1=v1,
        blocks=None,
        sums=sums,
    )
    return size, sums["f"], root, layer, v1.finish(pad=False), v1.finish(pad=(size > 0))


def hash_sources_once(
    sources: list[tuple[list[str], Callable[[], Any]]],
    plen: int,
    *,
    blocks: BlockHashes | None = None,
    compute_sums: bool = True,
    pad_style: str = "pf",
) -> HashedSources:
    if not sources:
        raise ValueError("no files to put in the torrent")
    if pad_style not in ("pf", "of"):
        raise ValueError(f"unknown pad_style: {pad_style!r}")
    pp = blocks_per_piece(plen)
    piece_pad = _zero_subtree_hash(pp)
    files: list[dict[str, Any]] = []
    tree: dict[str, Any] = {}
    layers: dict[bytes, bytes] = {}
    sums: dict[str, str] | None = {} if compute_sums else None
    roots: dict[str, bytes] = {}
    sizes: dict[str, int] = {}

    if pad_style == "pf":
        v1 = _V1Pieces(plen)
        pad_idx, padded = 0, len(sources) > 1
        for parts, opener in sources:
            path = "/".join(parts)
            size, root, layer = _hash_file(
                path,
                opener,
                per_piece=pp,
                plen=plen,
                piece_pad=piece_pad,
                v1=v1,
                blocks=blocks,
                sums=sums,
            )
            if padded and (pad := -size % plen):
                v1.add_zeros(pad)
            roots[path], sizes[path] = root, size
            if layer:
                layers[root] = layer
            node = tree
            for p in parts:
                node = node.setdefault(p, {})
            node[""] = {"length": size, **({"pieces root": root} if root else {})}
            files.append({"length": size, "path": parts})
            if padded and (pad := -size % plen):
                pad_idx += 1
                files.append({"attr": "p", "length": pad, "path": [".pad", f"{pad_idx}-{pad}"]})
        v1_pieces = v1.finish()
    else:
        # OpenFace style: `.pad/<padLen>` only after a non-empty unaligned file when a later
        # non-empty file exists. Deferred flush keeps hashing strictly single-pass.
        v1_parts: list[bytes] = []
        pending: tuple[int, _V1Pieces, int] | None = None
        for parts, opener in sources:
            path = "/".join(parts)
            fv1 = _V1Pieces(plen)
            size, root, layer = _hash_file(
                path,
                opener,
                per_piece=pp,
                plen=plen,
                piece_pad=piece_pad,
                v1=fv1,
                blocks=blocks,
                sums=sums,
            )
            if size > 0 and pending is not None:
                p_idx, p_v1, p_pad = pending
                v1_parts.append(p_v1.finish(pad=True))
                files.insert(p_idx, {"attr": "p", "length": p_pad, "path": [".pad", str(p_pad)]})
                pending = None
            roots[path], sizes[path] = root, size
            if layer:
                layers[root] = layer
            node = tree
            for p in parts:
                node = node.setdefault(p, {})
            node[""] = {"length": size, **({"pieces root": root} if root else {})}
            files.append({"length": size, "path": parts})
            if size > 0:
                if pad := -size % plen:
                    pending = (len(files), fv1, pad)
                else:
                    v1_parts.append(fv1.finish(pad=False))
        if pending is not None:
            _, p_v1, _ = pending
            v1_parts.append(p_v1.finish(pad=False))
        v1_pieces = b"".join(v1_parts)

    return HashedSources(files, tree, layers, v1_pieces, plen, sums or {}, roots, sizes)


def finalize_hybrid_torrent(
    name: str, hashed: HashedSources, trackers: list[str], *, web_seeds: list[str] | None = None
) -> tuple[bytes, bytes, str, str]:
    info = {
        "file tree": hashed.tree,
        "files": hashed.files,
        "meta version": 2,
        "name": name,
        "piece length": hashed.piece_length,
        "pieces": hashed.v1_pieces,
    }
    torrent: dict[str, Any] = {"info": info, "piece layers": hashed.layers}
    if trackers:
        torrent.update({"announce": trackers[0], "announce-list": [[t] for t in trackers]})
    if web_seeds:
        torrent["url-list"] = list(web_seeds)
    info_bytes = bencode(info)
    return (
        bencode(torrent),
        info_bytes,
        hashlib.sha1(info_bytes).hexdigest(),
        hashlib.sha256(info_bytes).hexdigest(),
    )


def build_from(
    name: str,
    sources: list[tuple[list[str], Callable[[], Any]]],
    trackers: list[str],
    plen: int,
    sums: dict[str, str] | None = None,
    blocks: BlockHashes | None = None,
    *,
    web_seeds: list[str] | None = None,
) -> tuple[bytes, str, str]:
    hashed = hash_sources_once(sources, plen, blocks=blocks, compute_sums=sums is not None)
    if sums is not None:
        sums.update(hashed.file_hashes)
    raw, _, btih, btmh = finalize_hybrid_torrent(name, hashed, trackers, web_seeds=web_seeds)
    return raw, btih, btmh


def build_profile_torrent(
    profile: str,
    root: Path | str,
    trackers: list[str],
    *,
    repo: str | None = None,
    revision: str | None = None,
    plen: int | None = None,
    paths: list[str] | None = None,
    blocks: BlockHashes | None = None,
    web_seeds: list[str] | None = None,
) -> BuiltTorrent:
    if profile == PROFILE_OF_CANONICAL:
        from shardbee.torrent.of_canonical import build_of_torrent

        if repo is None or revision is None:
            raise ValueError(f"{PROFILE_OF_CANONICAL} requires repo and revision")
        return build_of_torrent(
            root,
            trackers,
            repo=repo,
            revision=revision,
            plen=plen,
            paths=paths,
            blocks=blocks,
            web_seeds=web_seeds,
        )
    root_p, t_name = Path(root), profile_torrent_name(profile, repo=repo, revision=revision)
    parts_list = [p.split("/") for p in paths] if paths is not None else files_under(root_p)
    if not parts_list:
        raise ValueError("no files to put in the torrent")
    eff_plen = (
        profile_piece_length(profile, sum(root_p.joinpath(*p).stat().st_size for p in parts_list))
        if plen is None
        else plen
    )
    hashed = hash_sources_once(
        from_folder(root_p, parts_list), eff_plen, blocks=blocks, compute_sums=True
    )
    raw, info_bytes, btih, btmh = finalize_hybrid_torrent(
        t_name, hashed, trackers, web_seeds=web_seeds
    )
    return BuiltTorrent(
        raw,
        info_bytes,
        btih,
        btmh,
        profile,
        t_name,
        eff_plen,
        hashed.file_hashes,
        {k: v.hex() for k, v in hashed.file_roots.items()},
        hashed.file_sizes,
    )


def build_profile_torrent_from_sources(
    profile: str,
    sources: Iterable[StreamingFileSource],
    trackers: list[str],
    *,
    repo: str | None = None,
    revision: str | None = None,
    plen: int | None = None,
    blocks: BlockHashes | None = None,
    web_seeds: list[str] | None = None,
) -> BuiltTorrent:
    """Build a deterministic hybrid torrent directly from byte streams with zero disk writes (M10 D4).

    Reuses the exact `hash_sources_once` / `finalize_hybrid_torrent` pipeline via
    `_ExactBlockStreamReader` so outputs are byte-identical to `build_profile_torrent()`.
    """
    if profile not in (PROFILE_PF_HYBRID, PROFILE_NATIVE):
        raise ValueError(
            f"streaming builder supports {PROFILE_PF_HYBRID!r} and {PROFILE_NATIVE!r}, got {profile!r}"
        )
    src_list = list(sources)
    if not src_list:
        raise ValueError("no files to put in the torrent")
    t_name = profile_torrent_name(profile, repo=repo, revision=revision)

    seen_paths: set[str] = set()
    parsed: list[tuple[list[str], StreamingFileSource]] = []
    total_size = 0
    for src in src_list:
        if not src.path or src.path.startswith("/") or src.path.endswith("/"):
            raise ValueError(f"invalid streaming source path: {src.path!r}")
        parts = src.path.split("/")
        if any(not p or p in (".", "..") for p in parts) or parts[0] == ".pad":
            raise ValueError(f"illegal streaming source path: {src.path!r}")
        if src.path in seen_paths:
            raise ValueError(f"duplicate streaming source path: {src.path!r}")
        if src.size < 0 or isinstance(src.size, bool):
            raise ValueError(f"invalid streaming source size for {src.path!r}: {src.size!r}")
        seen_paths.add(src.path)
        total_size += src.size
        parsed.append((parts, src))

    parsed.sort(key=lambda item: torrent_order(item[0]))
    eff_plen = profile_piece_length(profile, total_size) if plen is None else plen
    wrapped: list[tuple[list[str], Callable[[], Any]]] = [
        (parts, lambda s=src: _ExactBlockStreamReader(s)) for parts, src in parsed
    ]
    hashed = hash_sources_once(wrapped, eff_plen, blocks=blocks, compute_sums=True, pad_style="pf")
    raw, info_bytes, btih, btmh = finalize_hybrid_torrent(
        t_name, hashed, trackers, web_seeds=web_seeds
    )
    return BuiltTorrent(
        raw,
        info_bytes,
        btih,
        btmh,
        profile,
        t_name,
        eff_plen,
        hashed.file_hashes,
        {k: v.hex() for k, v in hashed.file_roots.items()},
        hashed.file_sizes,
    )


def _check_part(raw_part: Any, *, allow_pad: bool = False) -> str:
    if not isinstance(raw_part, bytes):
        raise ValueError("path component must be bytes")
    seg = raw_part.decode("utf-8")
    if (
        not seg
        or seg in (".", "..")
        or any(c in seg for c in "/\\\x00")
        or (not allow_pad and seg == ".pad")
    ):
        raise ValueError(f"illegal torrent path component: {seg!r}")
    return seg


def _walk_file_tree(
    node: Any, prefix: list[str], out: dict[str, tuple[int, bytes]], depth: int = 0
) -> None:
    if depth > _MAX_DEPTH or not isinstance(node, dict):
        raise ValueError("invalid or overly deep file tree")
    if b"" in node and len(node) > 1:
        raise ValueError("file/directory prefix collision in file tree")
    for k, v in node.items():
        if not isinstance(k, bytes) or not isinstance(v, dict):
            raise ValueError("invalid file tree entry")
        if k == b"":
            length, proot = v.get(b"length"), v.get(b"pieces root")
            if not prefix or not isinstance(length, int) or isinstance(length, bool) or length < 0:
                raise ValueError("invalid file tree leaf")
            if (length == 0 and proot is not None) or (
                length > 0 and (not isinstance(proot, bytes) or len(proot) != 32)
            ):
                raise ValueError("invalid pieces root in file tree")
            out["/".join(prefix)] = (length, proot or b"")
        else:
            _walk_file_tree(v, [*prefix, _check_part(k)], out, depth + 1)


def parse_torrent(raw: bytes) -> TorrentMeta:
    """Strictly parse v2/hybrid .torrent: original info slice hash, v1/v2 reconciliation, piece-layer Merkle check (F4)."""
    try:
        doc, info_bytes = _bdecode_with_info_span(raw)
        if (
            not isinstance(doc, dict)
            or not isinstance(info := doc.get(b"info"), dict)
            or info_bytes is None
        ):
            raise ValueError("missing or invalid info dictionary")
        if info.get(b"meta version") != 2 or not isinstance(info.get(b"file tree"), dict):
            raise ValueError("torrent must be v2/hybrid (meta version 2 + file tree)")
        name, plen = _check_part(info.get(b"name")), info.get(b"piece length")
        if (
            not isinstance(plen, int)
            or isinstance(plen, bool)
            or not (BLOCK <= plen <= _MAX_PIECE_LEN)
            or (plen & (plen - 1)) != 0
        ):
            raise ValueError(f"invalid piece length: {plen!r}")

        tree_map: dict[str, tuple[int, bytes]] = {}
        _walk_file_tree(info[b"file tree"], [], tree_map)
        if not tree_map:
            raise ValueError("empty file tree")

        entries, offset, seen_reg = [], 0, {}
        if b"files" in info and b"length" in info:
            raise ValueError("info cannot contain both files and length")
        if b"files" in info:
            if not isinstance(info[b"files"], list):
                raise ValueError("info.files must be a list")
            for f in info[b"files"]:
                if (
                    not isinstance(f, dict)
                    or not isinstance(raw_p := f.get(b"path"), list)
                    or not raw_p
                ):
                    raise ValueError("invalid file entry")
                length, attr = f.get(b"length"), f.get(b"attr", b"")
                if (
                    not isinstance(length, int)
                    or isinstance(length, bool)
                    or length < 0
                    or not isinstance(attr, bytes)
                ):
                    raise ValueError("invalid file length or attr")
                is_pad = b"p" in attr  # P5: require BEP 47 attr 'p' (no pathname inference)
                path = "/".join(_check_part(p, allow_pad=is_pad) for p in raw_p)
                proot = b""
                if not is_pad:
                    if path in seen_reg or path not in tree_map or tree_map[path][0] != length:
                        raise ValueError(f"v1/v2 file mismatch for {path!r}")
                    proot = tree_map[path][1]
                    seen_reg[path] = (length, proot)
                entries.append(TorrentFileEntry(path, length, proot, is_pad, offset))
                offset += length
            if seen_reg != tree_map:
                raise ValueError("file tree entries missing from info.files")
        else:
            if b"length" in info:
                sf_len = info[b"length"]
                if (
                    not isinstance(sf_len, int)
                    or isinstance(sf_len, bool)
                    or sf_len < 0
                    or len(tree_map) != 1
                    or next(iter(tree_map.values()))[0] != sf_len
                ):
                    raise ValueError("single-file v1 length does not match file tree")
            for path, (length, proot) in sorted(
                tree_map.items(), key=lambda kv: torrent_order(kv[0].split("/"))
            ):
                entries.append(TorrentFileEntry(path, length, proot, False, offset))
                offset += length

        v1_pieces = b""
        if b"pieces" in info:
            v1_pieces = info[b"pieces"]
            exp_v1_len = (-(-offset // plen) * 20) if offset > 0 else 0
            if not isinstance(v1_pieces, bytes) or len(v1_pieces) != exp_v1_len:
                raise ValueError(
                    f"invalid v1 pieces length: got {len(v1_pieces) if isinstance(v1_pieces, bytes) else type(v1_pieces).__name__}, expected {exp_v1_len}"
                )

        layers: dict[bytes, bytes] = {}
        if (raw_layers := doc.get(b"piece layers")) is not None:
            if not isinstance(raw_layers, dict):
                raise ValueError("piece layers must be a dict")
            piece_pad = _zero_subtree_hash(blocks_per_piece(plen))
            for k, v in raw_layers.items():
                if (
                    not isinstance(k, bytes)
                    or len(k) != 32
                    or not isinstance(v, bytes)
                    or not v
                    or len(v) % 32 != 0
                ):
                    raise ValueError("invalid piece layers entry")
                if _merkle([v[i : i + 32] for i in range(0, len(v), 32)], piece_pad) != k:
                    raise ValueError("piece layer merkle root mismatch")
                layers[k] = v
            for e in entries:
                if not e.is_pad and e.length > plen and e.pieces_root:
                    if (
                        e.pieces_root not in layers
                        or len(layers[e.pieces_root]) != -(-e.length // plen) * 32
                    ):
                        raise ValueError(f"missing or bad piece layer for {e.path!r}")

        trackers: list[str] = []
        if isinstance(alist := doc.get(b"announce-list"), list):
            for tier in alist:
                if not isinstance(tier, list) or not all(isinstance(t, bytes) for t in tier):
                    raise ValueError("invalid announce-list")
                trackers.extend(u for t in tier if (u := t.decode("utf-8")) not in trackers)
        elif isinstance(ann := doc.get(b"announce"), bytes):
            trackers.append(ann.decode("utf-8"))

        raw_urls = doc.get(b"url-list")
        if raw_urls is not None and not (
            isinstance(raw_urls, bytes)
            or (isinstance(raw_urls, list) and all(isinstance(u, bytes) for u in raw_urls))
        ):
            raise ValueError("invalid url-list")
        url_list = (
            []
            if raw_urls is None
            else (
                [raw_urls.decode("utf-8")]
                if isinstance(raw_urls, bytes)
                else [u.decode("utf-8") for u in raw_urls]
            )
        )

        is_hybrid = b"files" in info and b"pieces" in info
        return TorrentMeta(
            info_bytes,
            hashlib.sha1(info_bytes).hexdigest(),
            hashlib.sha256(info_bytes).hexdigest(),
            name,
            plen,
            tuple(entries),
            layers,
            tuple(trackers),
            tuple(url_list),
            is_hybrid=is_hybrid,
            v1_pieces=v1_pieces,
        )
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"malformed torrent: {exc}") from exc
