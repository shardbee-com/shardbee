"""Shared strict offline verifier for candidate external (Pirate Face / OpenFace) torrents (D11/M4)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.manifest import ManifestError, check_exact_padding
from shardbee.torrent.of_canonical import OrderConflictError
from shardbee.torrent.profile import (
    TorrentMeta,
    bdecode,
    bencode,
    file_has_v1_pad,
    parse_torrent,
    profile_piece_length,
    profile_torrent_name,
    recheck_file_v1_both,
    torrent_order,
)


def sanitize_torrent_wrapper(raw: bytes, *, trackers: Iterable[str] = ()) -> bytes:
    """Rebuild torrent wrapper with ONLY `info`, optional `piece layers`, and explicit trackers."""
    orig = parse_torrent(raw)
    root = bdecode(raw)
    if not isinstance(root, dict) or b"info" not in root:
        raise ValueError("torrent root must be a dict containing info")
    clean: dict[bytes, Any] = {b"info": root[b"info"]}
    if b"piece layers" in root:
        clean[b"piece layers"] = root[b"piece layers"]
    trs = [t for t in dict.fromkeys(trackers) if isinstance(t, str) and t]
    if trs:
        clean[b"announce"] = trs[0].encode("utf-8")
        clean[b"announce-list"] = [[t.encode("utf-8")] for t in trs]
    rebuilt = bencode(clean)
    after = parse_torrent(rebuilt)
    if after.btih != orig.btih or after.btmh != orig.btmh:
        raise ValueError("sanitizing torrent wrapper altered infohash")
    return rebuilt


@dataclass(frozen=True)
class VerifiedExternalTorrent:
    raw: bytes
    meta: TorrentMeta
    file_map: dict[str, str]
    file_roots: dict[str, str]
    trackers: tuple[str, ...]


def verify_external_torrent(
    profile: str,
    hf_repo: str,
    torrent_bytes: bytes,
    staged_dir: Path,
    safe_files: dict[str, tuple[int, str]],
    *,
    commit: str | None = None,
    expected_btih: str | None = None,
    expected_btmh: str | None = None,
    require_identity_map: bool = False,
    enforce_profile_plen: bool = True,
    extra_trackers: list[str] | None = None,
    error_cls: type[Exception] = ValueError,
    order_conflict_cls: type[Exception] | None = None,
) -> VerifiedExternalTorrent:
    """Strictly verify a candidate PF/OF .torrent against staged verified HF files.

    Enforces: exact infohashes (when given), hybrid v1+v2, profile info.name, path safety,
    piece-length rule, profile layout/padding + order gate, unique (and optionally identity)
    file mapping, per-file sha256/pieces_root/piece_layers, and per-file v1 tail padding.
    """
    try:
        meta = parse_torrent(torrent_bytes)
    except ValueError as exc:
        raise error_cls(f"invalid candidate torrent: {exc}") from exc

    if expected_btih is not None and meta.btih != expected_btih.lower():
        raise error_cls(f"torrent infohash_v1 {meta.btih} != expected {expected_btih.lower()}")
    if expected_btmh is not None and meta.btmh != expected_btmh.lower():
        raise error_cls(f"torrent infohash_v2 {meta.btmh} != expected {expected_btmh.lower()}")

    try:
        expected_name = profile_torrent_name(profile, repo=hf_repo, revision=commit)
    except ValueError as exc:
        raise error_cls(str(exc)) from exc
    if not meta.is_hybrid or meta.name != expected_name:
        raise error_cls(
            f"candidate torrent must be hybrid with info.name == {expected_name!r} (got {meta.name!r})"
        )

    reg, plen = meta.regular_files, meta.piece_length
    try:
        safety.validate_path_set([f.path for f in reg])
    except safety.SafetyError as exc:
        raise error_cls(str(exc)) from exc

    exp_plen = profile_piece_length(profile, sum(f.length for f in reg))
    if enforce_profile_plen and plen != exp_plen:
        raise error_cls(f"candidate torrent piece length {plen} != profile rule {exp_plen}")

    try:
        check_exact_padding(meta, profile=profile)
    except ManifestError as exc:
        if isinstance(exc.__cause__, OrderConflictError) and order_conflict_cls is not None:
            raise order_conflict_cls(str(exc)) from exc
        raise error_cls(str(exc)) from exc

    if any(
        f.length > plen
        and (
            f.pieces_root not in meta.piece_layers
            or len(meta.piece_layers[f.pieces_root]) != -(-f.length // plen) * 32
        )
        for f in reg
    ):
        raise error_cls("candidate torrent missing required v2 piece layers")

    file_map: dict[str, str] = {}
    file_roots: dict[str, str] = {}
    used: set[str] = set()
    for hf_path, (exp_sz, exp_sha) in sorted(
        safe_files.items(), key=lambda kv: torrent_order(kv[0].split("/"))
    ):
        size, sha, root, layer, v1_unpadded, v1_padded = recheck_file_v1_both(
            safety.validate_local_file(staged_dir, hf_path), plen
        )
        if size != exp_sz or sha != exp_sha:
            raise error_cls(f"staged file digest mismatch for {hf_path!r}")
        cand = meta.file_by_path(hf_path)
        if (
            cand is not None
            and cand.length == size
            and cand.pieces_root == root
            and cand.path not in used
        ):
            chosen = cand
        elif require_identity_map:
            raise error_cls(f"candidate torrent lacks exact identity file match for {hf_path!r}")
        else:
            matches = [
                tf
                for tf in reg
                if tf.path not in used and tf.length == size and tf.pieces_root == root
            ]
            if len(matches) != 1:
                raise error_cls(f"candidate torrent lacks unique matching file for {hf_path!r}")
            chosen = matches[0]

        if size > plen and meta.piece_layers.get(chosen.pieces_root) != layer:
            raise error_cls(f"candidate torrent piece layer mismatch for {hf_path!r}")
        if size > 0:
            f_v1 = v1_padded if file_has_v1_pad(meta, chosen) else v1_unpadded
            p0 = chosen.piece_offset // plen
            if meta.v1_pieces[p0 * 20 : p0 * 20 + len(f_v1)] != f_v1:
                raise error_cls(f"candidate torrent v1 piece hash mismatch for {hf_path!r}")
            file_roots[hf_path] = root.hex()
        used.add(chosen.path)
        file_map[hf_path] = chosen.path

    return VerifiedExternalTorrent(
        torrent_bytes,
        meta,
        file_map,
        file_roots,
        tuple(dict.fromkeys([*meta.trackers, *(extra_trackers or [])])),
    )
