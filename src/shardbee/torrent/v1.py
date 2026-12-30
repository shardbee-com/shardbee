"""Pure-Python (libtorrent-free) BitTorrent v1 .torrent parser and piece-overlap checker (M9 D2)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from shardbee import safety
from shardbee.torrent.profile import (
    _MAX_PIECE_LEN,
    BLOCK,
    bdecode_with_info_span,
    torrent_order,
)

DEFAULT_V1_TORRENT_MAX_BYTES = 4 * 1024 * 1024
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_DISALLOWED_ATTR_BYTES = frozenset({ord("l"), ord("x")})


@dataclass(frozen=True)
class V1FileEntry:
    path: str
    length: int
    offset: int
    role: str = ""
    is_pad: bool = False
    is_safe: bool = True


@dataclass(frozen=True)
class V1TorrentMeta:
    info_bytes: bytes
    btih: str
    name: str
    piece_length: int
    is_single_file: bool
    files: tuple[V1FileEntry, ...]
    total_bytes: int
    stream_bytes: int
    num_pieces: int
    trackers: tuple[str, ...]
    unsafe_files: tuple[str, ...]

    @property
    def regular_files(self) -> tuple[V1FileEntry, ...]:
        return tuple(f for f in self.files if not f.is_pad)

    @property
    def safe_files(self) -> tuple[V1FileEntry, ...]:
        return tuple(f for f in self.files if not f.is_pad and f.is_safe)

    @property
    def all_safe(self) -> bool:
        return not self.unsafe_files and bool(self.regular_files)

    def manifest_files(
        self, *, selected_paths: Iterable[str] | None = None
    ) -> list[dict[str, Any]]:
        """Return bytewise-sorted manifest file entries ({path, size, role}) for safe files."""
        sel = set(selected_paths) if selected_paths is not None else None
        entries: list[dict[str, Any]] = []
        for f in self.regular_files:
            if sel is not None and f.path not in sel:
                continue
            if not f.is_safe:
                raise safety.SafetyError(f"cannot include unsafe file in manifest: {f.path!r}")
            entries.append({"path": f.path, "size": f.length, "role": f.role})
        entries.sort(key=lambda item: torrent_order(item["path"].split("/")))
        return entries


def _decode_utf8_bytes(raw: Any, *, field: str) -> str:
    if not isinstance(raw, bytes):
        raise TypeError(f"torrent {field} must be bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"torrent {field} is not valid UTF-8") from exc


def _check_part(raw_part: Any, *, allow_pad: bool = False) -> str:
    if not isinstance(raw_part, bytes):
        raise TypeError("torrent path component must be bytes")
    if len(raw_part) > safety.MAX_PATH_SEGMENT_BYTES:
        raise ValueError(f"torrent path component exceeds {safety.MAX_PATH_SEGMENT_BYTES} bytes")
    seg = _decode_utf8_bytes(raw_part, field="path component")
    if (
        not seg
        or seg in (".", "..")
        or any(c in seg for c in "/\\\x00")
        or (not allow_pad and seg == ".pad")
    ):
        raise ValueError(f"illegal torrent path component: {seg!r}")
    return seg


def _parse_v1_path(raw_path: Any, *, allow_pad: bool = False, field: str = "path") -> list[str]:
    if not isinstance(raw_path, list) or not raw_path:
        raise ValueError(f"v1 file entry has invalid {field} list")
    if len(raw_path) > safety.MAX_REL_PATH_SEGMENTS:
        raise ValueError(f"v1 file {field} exceeds {safety.MAX_REL_PATH_SEGMENTS} segments")
    total_bytes = len(raw_path) - 1
    parts: list[str] = []
    for seg in raw_path:
        if not isinstance(seg, bytes):
            raise TypeError("torrent path component must be bytes")
        if len(seg) > safety.MAX_PATH_SEGMENT_BYTES:
            raise ValueError(
                f"v1 file {field} segment exceeds {safety.MAX_PATH_SEGMENT_BYTES} bytes"
            )
        total_bytes += len(seg)
        if total_bytes > safety.MAX_REL_PATH_BYTES:
            raise ValueError(f"v1 file {field} exceeds {safety.MAX_REL_PATH_BYTES} UTF-8 bytes")
        parts.append(_check_part(seg, allow_pad=allow_pad))
    return parts


def _extract_trackers(doc: dict[bytes, Any]) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()

    def _add(raw_url: Any) -> None:
        if not isinstance(raw_url, bytes):
            return
        try:
            u = raw_url.decode("utf-8").strip()
        except UnicodeDecodeError:
            return
        if not u or u in seen or safety.is_openface_url(u) or "openface.co" in u.lower():
            return
        seen.add(u)
        out.append(u)

    if isinstance(alist := doc.get(b"announce-list"), list):
        for tier in alist:
            if isinstance(tier, list):
                for entry in tier:
                    _add(entry)
    if b"announce" in doc:
        _add(doc.get(b"announce"))
    return tuple(out)


def parse_v1_torrent(
    raw: bytes,
    *,
    expected_btih: str | None = None,
    require_all_safe: bool = True,
    max_bytes: int = DEFAULT_V1_TORRENT_MAX_BYTES,
) -> V1TorrentMeta:
    """Strictly parse a pure BitTorrent v1 .torrent file (zero libtorrent).

    Hashes the exact original bencoded `info` bytes, rejects v2/hybrid, private,
    symlink/executable, and malformed piece-table torrents, and classifies every
    regular file through the D9 safety gate.
    """
    doc, info_bytes = bdecode_with_info_span(raw, max_bytes=max_bytes)
    if (
        not isinstance(doc, dict)
        or not isinstance(info := doc.get(b"info"), dict)
        or info_bytes is None
    ):
        raise ValueError("missing or invalid info dictionary")

    if b"meta version" in info or b"file tree" in info or b"piece layers" in doc:
        raise ValueError("v2 or hybrid torrent rejected by pure-v1 parser")

    if b"private" in info:
        priv = info[b"private"]
        if isinstance(priv, bool) or not isinstance(priv, int):
            raise ValueError("invalid info.private value")
        if priv != 0:
            raise ValueError("private torrents are not supported")

    btih = hashlib.sha1(info_bytes).hexdigest()
    if expected_btih is not None:
        exp = expected_btih.strip().lower()
        if not _HEX40_RE.match(exp) or btih != exp:
            raise ValueError(f"v1 infohash mismatch: got {btih}, expected {exp}")

    name = _check_part(info.get(b"name"))
    if b"name.utf-8" in info:
        name_utf8 = _check_part(info.get(b"name.utf-8"))
        if name_utf8 != name:
            raise ValueError("mismatched info.name.utf-8 in v1 torrent")
    safety.validate_rel_path(name)
    plen = info.get(b"piece length")
    if isinstance(plen, bool) or not isinstance(plen, int) or not (BLOCK <= plen <= _MAX_PIECE_LEN):
        raise ValueError(f"invalid v1 piece length: {plen!r}")

    has_files = b"files" in info
    has_length = b"length" in info
    if has_files == has_length:
        raise ValueError("v1 info dict must contain exactly one of 'files' or 'length'")

    entries: list[V1FileEntry] = []
    unsafe_files: list[str] = []
    offset = 0
    total_regular = 0

    if has_length:
        if b"symlink path" in info:
            raise ValueError("symlink entry rejected in single-file v1 torrent")
        attr = info.get(b"attr", b"")
        if not isinstance(attr, bytes) or any(b in _DISALLOWED_ATTR_BYTES for b in attr):
            raise ValueError("disallowed file attribute in single-file v1 torrent")
        length = info[b"length"]
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise ValueError(f"invalid single-file length: {length!r}")
        safety.validate_rel_path(name)
        try:
            role = safety.classify_file_role(name, allow_pinned_packs=False)
            is_safe = True
        except safety.SafetyError:
            role = ""
            is_safe = False
            unsafe_files.append(name)
        entries.append(V1FileEntry(name, length, 0, role=role, is_pad=False, is_safe=is_safe))
        offset = length
        total_regular = length
    else:
        raw_files = info[b"files"]
        if not isinstance(raw_files, list) or not raw_files:
            raise ValueError("v1 info.files must be a non-empty list")
        for f in raw_files:
            if not isinstance(f, dict):
                raise TypeError("v1 file entry must be a dict")
            if b"symlink path" in f:
                raise ValueError("symlink entry rejected in v1 torrent")
            attr = f.get(b"attr", b"")
            if not isinstance(attr, bytes) or any(b in _DISALLOWED_ATTR_BYTES for b in attr):
                raise ValueError("symlink or executable attribute rejected in v1 torrent")
            is_pad = b"p" in attr
            raw_path = f.get(b"path")
            parts = _parse_v1_path(raw_path, allow_pad=is_pad, field="path")
            if b"path.utf-8" in f:
                raw_path_utf8 = f.get(b"path.utf-8")
                parts_utf8 = _parse_v1_path(raw_path_utf8, allow_pad=is_pad, field="path.utf-8")
                if parts_utf8 != parts:
                    raise ValueError("mismatched file path.utf-8 in v1 torrent")
            rel_path = "/".join(parts)
            length = f.get(b"length")
            if isinstance(length, bool) or not isinstance(length, int) or length < 0:
                raise ValueError(f"invalid v1 file length for {rel_path!r}")
            if is_pad:
                entries.append(V1FileEntry(rel_path, length, offset, is_pad=True, is_safe=True))
            else:
                safety.validate_rel_path(rel_path)
                try:
                    role = safety.classify_ext_v1_file_role(rel_path)
                    is_safe = True
                except safety.SafetyError:
                    role = ""
                    is_safe = False
                    unsafe_files.append(rel_path)
                entries.append(
                    V1FileEntry(rel_path, length, offset, role=role, is_pad=False, is_safe=is_safe)
                )
                total_regular += length
            offset += length

    regular_paths = [e.path for e in entries if not e.is_pad]
    if not regular_paths:
        raise ValueError("v1 torrent contains no regular files")
    safety.validate_path_set(regular_paths)

    pieces = info.get(b"pieces")
    exp_pieces = ((offset + plen - 1) // plen) if offset > 0 else 0
    if not isinstance(pieces, bytes) or len(pieces) != exp_pieces * 20:
        got_len = len(pieces) if isinstance(pieces, bytes) else type(pieces).__name__
        raise ValueError(f"invalid v1 pieces length: got {got_len}, expected {exp_pieces * 20}")

    if require_all_safe and unsafe_files:
        preview = ", ".join(unsafe_files[:5])
        suffix = f" (+{len(unsafe_files) - 5} more)" if len(unsafe_files) > 5 else ""
        raise safety.SafetyError(f"unsafe files in v1 torrent: {preview}{suffix}")

    return V1TorrentMeta(
        info_bytes=info_bytes,
        btih=btih,
        name=name,
        piece_length=plen,
        is_single_file=has_length,
        files=tuple(entries),
        total_bytes=total_regular,
        stream_bytes=offset,
        num_pieces=exp_pieces,
        trackers=_extract_trackers(doc),
        unsafe_files=tuple(unsafe_files),
    )


def _piece_span(offset: int, length: int, piece_length: int) -> tuple[int, int] | None:
    if length <= 0:
        return None
    return offset // piece_length, (offset + length - 1) // piece_length


def check_v1_partial_selection(
    meta: V1TorrentMeta, selected_paths: Iterable[str] | None = None
) -> tuple[str, ...]:
    """Verify a partial v1 file selection is safe and shares zero pieces with any excluded file.

    In BitTorrent v1 without BEP 47 padding, adjacent files can share a piece boundary.
    Downloading a selected safe file whose piece overlaps an excluded/unsafe file would
    force the BitTorrent client to fetch bytes of the excluded file. Reject any overlap.
    """
    reg_by_path = {f.path: f for f in meta.regular_files}
    if selected_paths is None:
        selected_set = {f.path for f in meta.safe_files}
    else:
        selected_set = set(selected_paths)
    if not selected_set:
        raise safety.SafetyError("partial v1 selection is empty")
    for p in sorted(selected_set):
        entry = reg_by_path.get(p)
        if entry is None:
            raise safety.SafetyError(f"selected path not found in v1 torrent: {p!r}")
        if not entry.is_safe:
            raise safety.SafetyError(f"selected path is unsafe: {p!r}")

    selected_spans: list[tuple[int, int, str]] = []
    excluded_spans: list[tuple[int, int, str]] = []
    for f in meta.regular_files:
        span = _piece_span(f.offset, f.length, meta.piece_length)
        if span is None:
            continue
        if f.path in selected_set:
            selected_spans.append((span[0], span[1], f.path))
        else:
            excluded_spans.append((span[0], span[1], f.path))

    for s0, s1, spath in selected_spans:
        for u0, u1, upath in excluded_spans:
            if s0 <= u1 and u0 <= s1:
                overlap_piece = max(s0, u0)
                raise safety.SafetyError(
                    f"v1 piece-boundary overlap at piece {overlap_piece} between "
                    f"selected file {spath!r} and excluded file {upath!r}"
                )

    return tuple(sorted(selected_set, key=lambda p: torrent_order(p.split("/"))))
