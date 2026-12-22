"""OpenFace canonical packing profile (`of-canonical-1`), frozen to upstream commit 74ec5e9 (D1/D5).

Derived from OpenFace (https://github.com/openface-ai/openface, commit 74ec5e9):

MIT License

Copyright (c) 2026 OpenFace Contributors (openface.co)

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

import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from shardbee.constants import PROFILE_OF_CANONICAL
from shardbee.torrent.profile import (
    BlockHashes,
    BuiltTorrent,
    TorrentMeta,
    files_under,
    finalize_hybrid_torrent,
    hash_sources_once,
    torrent_order,
)

OF_UPSTREAM_COMMIT = "74ec5e9"

_MIB = 1024 * 1024
_GIB = 1024 * _MIB
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")


class OrderConflictError(ValueError):
    """Raised when OpenFace whole-path bytewise order disagrees with BEP 52 per-segment order."""


def of_piece_length(total_bytes: int) -> int:
    """Deterministic piece length per OpenFace Spec v1 Section 3 (merkle.go @ 74ec5e9)."""
    if total_bytes < 0:
        raise ValueError(f"total_bytes must be non-negative, got {total_bytes}")
    if total_bytes <= 64 * _MIB:
        return 256 * 1024
    if total_bytes <= 512 * _MIB:
        return 1 * _MIB
    if total_bytes <= 4 * _GIB:
        return 4 * _MIB
    if total_bytes <= 32 * _GIB:
        return 8 * _MIB
    return 16 * _MIB


def of_torrent_name(repo_id: str | None, revision: str | None) -> str:
    """Canonical revision-pinned OpenFace torrent name: `<org>--<repo>@<commit12>` (D4)."""
    if not repo_id:
        raise ValueError(f"{PROFILE_OF_CANONICAL} requires repo in 'org/model' form")
    parts = repo_id.strip("/").split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError(f"{PROFILE_OF_CANONICAL} requires repo in 'org/model' form: {repo_id!r}")
    if not revision or not _HEX40_RE.match(revision):
        raise ValueError(f"{PROFILE_OF_CANONICAL} requires a 40-hex revision id: {revision!r}")
    return f"{parts[0]}--{parts[1]}@{revision[:12]}"


def of_whole_path_order(path_or_parts: str | list[str]) -> bytes:
    """Raw UTF-8 whole-path bytewise sort key matching OpenFace `pack.go` (`RelPath < RelPath`)."""
    rel = "/".join(path_or_parts) if isinstance(path_or_parts, list) else path_or_parts
    return rel.encode("utf-8")


def has_order_conflict(paths: Iterable[str]) -> bool:
    """Return True iff whole-path UTF-8 order differs from BEP 52 per-segment order."""
    plist = list(paths)
    whole = sorted(plist, key=of_whole_path_order)
    per_seg = sorted(plist, key=lambda p: torrent_order(p.split("/")))
    return whole != per_seg


def check_of_layout(meta: TorrentMeta) -> None:
    """Enforce OpenFace whole-path order, pure-Python order gate, and exact `.pad/<padLen>` layout.

    Pads appear after a non-empty unaligned file ONLY when a later non-empty file exists;
    the last non-empty file is NOT tail-padded.
    """
    reg, plen = meta.regular_files, meta.piece_length
    paths = [f.path for f in reg]
    if paths != sorted(paths, key=of_whole_path_order):
        raise ValueError("torrent files not sorted in OpenFace whole-path bytewise order")
    if paths != sorted(paths, key=lambda p: torrent_order(p.split("/"))):
        raise OrderConflictError(
            "OpenFace whole-path file order conflicts with per-segment v2 file tree order"
        )
    last_non_empty = max((i for i, f in enumerate(reg) if f.length > 0), default=-1)
    exp_layout: list[tuple[str, int, bool]] = []
    for i, tf in enumerate(reg):
        exp_layout.append((tf.path, tf.length, False))
        if tf.length > 0 and i < last_non_empty:
            pad = -tf.length % plen
            if pad:
                exp_layout.append((f".pad/{pad}", pad, True))
    if [(f.path, f.length, f.is_pad) for f in meta.files] != exp_layout:
        raise ValueError("malformed OpenFace BEP 47 padding layout in torrent")


def pack_of_sources(
    name: str,
    sources: list[tuple[list[str], Callable[[], Any]]],
    trackers: list[str],
    plen: int,
    *,
    blocks: BlockHashes | None = None,
    web_seeds: list[str] | None = None,
    check_order: bool = True,
) -> BuiltTorrent:
    """Pack `(parts, opener)` sources under `of-canonical-1` (sorted by whole-path UTF-8 bytes)."""
    ordered = sorted(sources, key=lambda item: of_whole_path_order(item[0]))
    if check_order and has_order_conflict("/".join(parts) for parts, _ in ordered):
        raise OrderConflictError(
            "OpenFace whole-path file order conflicts with per-segment v2 file tree order"
        )
    hashed = hash_sources_once(ordered, plen, blocks=blocks, compute_sums=True, pad_style="of")
    raw, info_bytes, btih, btmh = finalize_hybrid_torrent(
        name, hashed, trackers, web_seeds=web_seeds
    )
    return BuiltTorrent(
        raw,
        info_bytes,
        btih,
        btmh,
        PROFILE_OF_CANONICAL,
        name,
        plen,
        hashed.file_hashes,
        {k: v.hex() for k, v in hashed.file_roots.items()},
        hashed.file_sizes,
    )


def build_of_torrent(
    root: Path | str,
    trackers: list[str],
    *,
    repo: str,
    revision: str,
    plen: int | None = None,
    paths: list[str] | None = None,
    blocks: BlockHashes | None = None,
    web_seeds: list[str] | None = None,
    check_order: bool = True,
) -> BuiltTorrent:
    """Build an `of-canonical-1` hybrid torrent from a directory tree (mainly for tests/parity)."""
    root_p = Path(root)
    t_name = of_torrent_name(repo, revision)
    parts_list = [p.split("/") for p in paths] if paths is not None else files_under(root_p)
    if not parts_list:
        raise ValueError("no files to put in the torrent")
    eff_plen = (
        of_piece_length(sum(root_p.joinpath(*p).stat().st_size for p in parts_list))
        if plen is None
        else plen
    )
    sources = [(p, lambda p=p: root_p.joinpath(*p).open("rb")) for p in parts_list]
    return pack_of_sources(
        t_name,
        sources,
        trackers,
        eff_plen,
        blocks=blocks,
        web_seeds=web_seeds,
        check_order=check_order,
    )
