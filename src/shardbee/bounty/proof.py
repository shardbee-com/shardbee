"""BEP 52 v2 availability proofs: non-pad block picking, disk proving, and strict offline verification (D10)."""

from __future__ import annotations

import base64
import bisect
import hashlib
import random
import stat
import time
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.bounty.events import (
    BountyEventError,
    build_response,
    verify_challenge,
    verify_response,
)
from shardbee.constants import BOUNTY_DEFAULT_K
from shardbee.manifest import classify_manifest_path, is_external, primary_torrent_entry
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.profile import (
    BLOCK,
    ZERO,
    BlockHashes,
    TorrentFileEntry,
    TorrentMeta,
    _merkle_levels,
    blocks_per_piece,
    ceil_blocks,
    verify_block_proof,
)


class ProofError(ValueError):
    def __init__(self, message: str, *, code: str = "invalid_proof") -> None:
        super().__init__(message)
        self.code = code


class PadChallengeError(ProofError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="pad_challenge")


def _file_map(manifest_body: dict[str, Any]) -> dict[str, str]:
    entry = primary_torrent_entry(manifest_body)
    return (
        entry["file_map"] if is_external(entry) and isinstance(entry.get("file_map"), dict) else {}
    )


def resolve_regular_file(
    meta: TorrentMeta, manifest_body: dict[str, Any], rel_path: str
) -> tuple[TorrentFileEntry, str]:
    """Resolve a manifest relative path to its non-pad TorrentFileEntry (rejects .pad and unsafe paths)."""
    if not isinstance(rel_path, str) or not rel_path:
        raise ProofError("empty file_path")
    if (
        rel_path.startswith(".pad/")
        or "/.pad/" in f"/{rel_path}/"
        or any(e.is_pad and e.path == rel_path for e in meta.files)
    ):
        raise PadChallengeError(f"pad file challenge rejected: {rel_path!r}")
    try:
        classify_manifest_path(manifest_body, rel_path)
    except safety.SafetyError as exc:
        raise ProofError(f"unsafe file_path rejected: {exc}") from exc
    if (
        m_file := next(
            (f for f in manifest_body.get("files") or [] if f.get("path") == rel_path), None
        )
    ) is None:
        raise ProofError(f"file not in manifest: {rel_path!r}")
    tor_path = _file_map(manifest_body).get(rel_path, rel_path)
    if (tf := meta.file_by_path(tor_path)) is None or tf.is_pad:
        raise PadChallengeError(f"missing or pad torrent entry for {rel_path!r}")
    if tf.length <= 0 or tf.length != int(m_file["size"]):
        raise ProofError(f"empty or size-mismatched file cannot be challenged: {rel_path!r}")
    return tf, tor_path


def eligible_piece_ranges(
    meta: TorrentMeta, manifest_body: dict[str, Any]
) -> tuple[list[tuple[int, int, str, int]], list[int]]:
    """Return disjoint regular-file piece ranges (start_piece, count, rel_path, file_size) and prefix totals in O(#files)."""
    plen, fmap, ranges, cum, total = meta.piece_length, _file_map(manifest_body), [], [], 0
    for mf in manifest_body.get("files") or []:
        rel = mf["path"]
        if (tf := meta.file_by_path(fmap.get(rel, rel))) is None or tf.is_pad or tf.length <= 0:
            continue
        n_pieces = -(-tf.length // plen)
        ranges.append((tf.piece_offset // plen, n_pieces, rel, tf.length))
        total += n_pieces
        cum.append(total)
    return ranges, cum


def pick_challenge_blocks(
    meta: TorrentMeta, manifest_body: dict[str, Any], *, nonce: str, k: int = BOUNTY_DEFAULT_K
) -> list[dict[str, Any]]:
    """Sample k distinct non-pad pieces from file ranges in O(#files + k) memory, then pick 1 block inside each piece (L16)."""
    ranges, cum = eligible_piece_ranges(meta, manifest_body)
    if (total := cum[-1] if cum else 0) < k:
        raise ProofError(f"torrent has only {total} regular pieces; need {k} distinct pieces")
    per_piece = blocks_per_piece(meta.piece_length)
    rng = random.Random(
        int.from_bytes(hashlib.sha256(f"{meta.btmh}:{nonce}".encode("ascii")).digest(), "big")
    )
    picks: list[dict[str, Any]] = []
    for ord_idx in rng.sample(range(total), k):
        ri = bisect.bisect_right(cum, ord_idx)
        start_p, _, rel, fsize = ranges[ri]
        local_p = ord_idx - (cum[ri - 1] if ri > 0 else 0)
        b_lo = local_p * per_piece
        picks.append(
            {
                "file_path": rel,
                "piece_index": start_p + local_p,
                "block_index": rng.randrange(b_lo, min(b_lo + per_piece, ceil_blocks(fsize))),
            }
        )
    return picks


def expected_piece_hash(meta: TorrentMeta, tf: TorrentFileEntry, block_index: int) -> bytes:
    """Return the signed v2 piece-layer hash (or pieces_root for <=1-piece files) covering block_index."""
    if tf.length > meta.piece_length:
        layer, local_p = (
            meta.piece_layers.get(tf.pieces_root),
            block_index // blocks_per_piece(meta.piece_length),
        )
        if layer is None or (local_p + 1) * 32 > len(layer):
            raise ProofError(f"missing v2 piece layer for {tf.path!r} piece {local_p}")
        return layer[local_p * 32 : (local_p + 1) * 32]
    if len(tf.pieces_root) != 32:
        raise ProofError(f"missing pieces_root for {tf.path!r}")
    return tf.pieces_root


def validate_challenge_picks(
    meta: TorrentMeta,
    manifest_body: dict[str, Any],
    picks: list[dict[str, Any]],
    *,
    expected_k: int | None = None,
) -> list[tuple[TorrentFileEntry, str, int, int]]:
    """Strictly validate challenge picks: exact k, distinct pieces, regular non-pad files, valid offsets."""
    if not picks or (expected_k is not None and len(picks) != expected_k):
        raise ProofError(f"expected {expected_k} picks, got {len(picks)}")
    plen, per_piece, seen, resolved = (
        meta.piece_length,
        blocks_per_piece(meta.piece_length),
        set(),
        [],
    )
    for pick in picks:
        rel, pidx, bidx = pick["file_path"], int(pick["piece_index"]), int(pick["block_index"])
        tf, tor_path = resolve_regular_file(meta, manifest_body, rel)
        if not (0 <= bidx < ceil_blocks(tf.length)) or pidx != (tf.piece_offset // plen) + (
            bidx // per_piece
        ):
            raise PadChallengeError(
                f"out-of-bounds or piece mismatch for {rel!r} piece {pidx} block {bidx}"
            )
        if pidx in seen:
            raise ProofError(f"duplicate piece_index {pidx} in challenge picks")
        seen.add(pidx)
        resolved.append((tf, tor_path, pidx, bidx))
    return resolved


def _locate_local_file(
    root_p: Path, torrent_name: str, tor_path: str, *, allow_symlinks: bool = True
) -> Path | None:
    parts = safety.validate_rel_path(tor_path)
    for base in (root_p / torrent_name, root_p):
        cand = base.joinpath(*parts)
        if allow_symlinks:
            if cand.is_file():
                return cand
        elif cand.exists() or cand.is_symlink():
            try:
                return safety.validate_local_file(base, tor_path)
            except safety.SafetyError as exc:
                raise ProofError(str(exc), code="missing_data") from exc
    return None


def prove_block_from_disk(
    data_dir: Path | str,
    meta: TorrentMeta,
    manifest_body: dict[str, Any],
    file_path: str,
    block_index: int,
    *,
    block_hashes: BlockHashes | None = None,
) -> dict[str, Any]:
    """Read challenged 16 KiB block from disk and build Merkle siblings up to the v2 piece layer."""
    tf, tor_path = resolve_regular_file(meta, manifest_body, file_path)
    plen, per_piece, count = (
        meta.piece_length,
        blocks_per_piece(meta.piece_length),
        ceil_blocks(tf.length),
    )
    if not (0 <= block_index < count):
        raise PadChallengeError(f"block_index {block_index} out of bounds for {file_path!r}")
    fp = _locate_local_file(Path(data_dir), meta.name, tor_path, allow_symlinks=True)
    if fp is None or fp.stat().st_size != tf.length:
        raise ProofError(f"missing or truncated local data for {file_path!r}", code="missing_data")
    exp_len = min(BLOCK, tf.length - block_index * BLOCK)
    if block_hashes is not None and tor_path in block_hashes._files:
        with fp.open("rb") as f:
            f.seek(block_index * BLOCK)
            block_bytes = f.read(exp_len)
        sibs = block_hashes.siblings_for(tor_path, block_index, plen)
    else:
        base, width = (
            (block_index - block_index % per_piece, per_piece)
            if count > per_piece
            else (0, 1 << (count - 1).bit_length())
        )
        leaves, block_bytes = [], b""
        with fp.open("rb") as f:
            f.seek(base * BLOCK)
            for i in range(min(width, count - base)):
                if not (chunk := f.read(min(BLOCK, tf.length - (base + i) * BLOCK))):
                    raise ProofError(f"truncated local file {file_path!r}", code="missing_data")
                if base + i == block_index:
                    block_bytes = chunk
                leaves.append(hashlib.sha256(chunk).digest())
        levels, idx, sibs = _merkle_levels(leaves, ZERO, width), block_index - base, []
        for level in levels[:-1]:
            sibs.append(level[idx ^ 1])
            idx //= 2
    if len(block_bytes) != exp_len:
        raise ProofError(f"short read for {file_path!r}", code="missing_data")
    return {
        "file_path": file_path,
        "piece_index": (tf.piece_offset // plen) + (block_index // per_piece),
        "block_index": block_index,
        "block_b64": base64.b64encode(block_bytes).decode("ascii"),
        "siblings": [s.hex() for s in sibs],
    }


FileStatSig = tuple[str, int, int, int, int, int]
VerifiedInventory = dict[str, FileStatSig]


def file_stat_sig(path: Path) -> FileStatSig:
    resolved = path.resolve(strict=True)
    st = resolved.stat()
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"not a regular file: {path}")
    return (str(resolved), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def verify_full_safe_coverage(
    data_dir: Path | str,
    meta: TorrentMeta,
    manifest_body: dict[str, Any],
    *,
    allow_symlinks: bool = True,
    check_sha256: bool = True,
    inventory: VerifiedInventory | None = None,
) -> VerifiedInventory:
    """Require complete current safe manifest coverage on disk (D7; reuses matching stat inventory when unchanged)."""
    files = manifest_body.get("files") or []
    if not files:
        raise ProofError("manifest has no safe files", code="missing_data")
    fmap, root_p, out = _file_map(manifest_body), Path(data_dir), {}
    for mf in files:
        rel, exp_sz, exp_sha = mf["path"], int(mf["size"]), mf["sha256"]
        tor_path = fmap.get(rel, rel)
        try:
            classify_manifest_path(manifest_body, rel)
            fp = _locate_local_file(root_p, meta.name, tor_path, allow_symlinks=allow_symlinks)
        except safety.SafetyError as exc:
            raise ProofError(f"unsafe manifest path {rel!r}: {exc}", code="missing_data") from exc
        tf = meta.file_by_path(tor_path)
        if tf is None or tf.is_pad or tf.length != exp_sz:
            raise ProofError(f"manifest/torrent mismatch for {rel!r}", code="missing_data")
        if fp is None:
            if inventory is not None:
                inventory.pop(rel, None)
            raise ProofError(f"missing safe manifest file: {rel!r}", code="missing_data")
        try:
            sig = file_stat_sig(fp)
            if sig[3] != exp_sz:
                raise ProofError(f"size mismatch for safe file: {rel!r}", code="missing_data")
            if check_sha256 and not (inventory is not None and inventory.get(rel) == sig):
                with fp.open("rb") as f:
                    if hashlib.file_digest(f, "sha256").hexdigest() != exp_sha:
                        raise ProofError(
                            f"current SHA-256 mismatch for safe file: {rel!r}",
                            code="missing_data",
                        )
            out[rel] = sig
        except (ProofError, OSError) as exc:
            if inventory is not None:
                inventory.pop(rel, None)
            if isinstance(exc, ProofError):
                raise
            raise ProofError(f"unreadable safe file {rel!r}: {exc}", code="missing_data") from exc
    if inventory is not None:
        inventory.clear()
        inventory.update(out)
    return out


def inventory_is_current(
    data_dir: Path | str,
    meta: TorrentMeta,
    manifest_body: dict[str, Any],
    inventory: VerifiedInventory,
    *,
    allow_symlinks: bool = True,
) -> bool:
    """Stat-only check whether every safe manifest file matches inventory without reading bytes."""
    files = manifest_body.get("files") or []
    if not files:
        return False
    fmap, root_p = _file_map(manifest_body), Path(data_dir)
    for mf in files:
        rel = mf.get("path")
        if not isinstance(rel, str) or rel not in inventory:
            return False
        try:
            exp_sz = int(mf["size"])
            tor_path = fmap.get(rel, rel)
            classify_manifest_path(manifest_body, rel)
            fp = _locate_local_file(root_p, meta.name, tor_path, allow_symlinks=allow_symlinks)
            tf = meta.file_by_path(tor_path)
            if fp is None or tf is None or tf.is_pad or tf.length != exp_sz:
                return False
            sig = file_stat_sig(fp)
        except (OSError, safety.SafetyError, ProofError, KeyError, TypeError, ValueError):
            return False
        if sig[3] != exp_sz or inventory.get(rel) != sig:
            return False
    return True


def answer_challenge(
    seeder_key: KeyPair,
    challenge_ev: Event,
    *,
    sponsor_pubkey: str,
    meta: TorrentMeta,
    manifest_body: dict[str, Any],
    data_dir: Path | str,
    peer_id: str,
    now: int | None = None,
    block_hashes: BlockHashes | None = None,
    verified_inventory: VerifiedInventory | None = None,
    expected_k: int | None = None,
) -> Event:
    """Verify sponsor's challenge (refusing pads), prove each block from local disk, and sign Response."""
    try:
        ch = verify_challenge(challenge_ev, expected_pubkey=sponsor_pubkey)
    except BountyEventError as exc:
        raise ProofError(
            f"invalid challenge signature or format: {exc}", code="forged_signature"
        ) from exc
    if ch["seeder_pubkey"] != seeder_key.pubkey_hex or ch["btmh"] != meta.btmh:
        raise ProofError("challenge not addressed to this seeder or torrent")
    validate_challenge_picks(meta, manifest_body, ch["picks"], expected_k=expected_k)
    verify_full_safe_coverage(
        data_dir,
        meta,
        manifest_body,
        allow_symlinks=True,
        check_sha256=True,
        inventory=verified_inventory,
    )
    proofs = [
        prove_block_from_disk(
            data_dir,
            meta,
            manifest_body,
            p["file_path"],
            p["block_index"],
            block_hashes=block_hashes,
        )
        for p in ch["picks"]
    ]
    ts = int(time.time()) if now is None else int(now)
    return build_response(
        seeder_key,
        sponsor_pubkey=sponsor_pubkey,
        bounty_id=ch["bounty_id"],
        challenge_id=ch["challenge_id"],
        challenge_event_id=challenge_ev.id,
        epoch=ch["epoch"],
        nonce=ch["nonce"],
        responded_at=ts,
        peer_id=peer_id,
        proofs=proofs,
        created_at=ts,
    )


def verify_proof_response(
    challenge_ev: Event,
    response_ev: Event,
    *,
    sponsor_pubkey: str,
    seeder_pubkey: str,
    meta: TorrentMeta,
    manifest_body: dict[str, Any],
    current_epoch: int,
    received_at: int | float,
    expected_k: int | None = None,
    expected_peer_id: str | None = None,
    seen_challenges: set[str] | None = None,
    expected_bounty_id: str | None = None,
) -> list[tuple[dict[str, Any], bytes]]:
    """Verify challenge + seeder response: sigs -> replay -> epoch -> deadline -> picks -> v2 Merkle proofs."""
    try:
        ch, resp = (
            verify_challenge(challenge_ev, expected_pubkey=sponsor_pubkey),
            verify_response(response_ev, expected_pubkey=seeder_pubkey),
        )
    except BountyEventError as exc:
        raise ProofError(
            f"signature/format verification failed: {exc}", code="forged_signature"
        ) from exc
    if expected_bounty_id is not None and ch["bounty_id"] != expected_bounty_id:
        raise ProofError("challenge bounty_id mismatch (cross-bounty replay)", code="replay")
    if ch["btmh"] != meta.btmh or ch["seeder_pubkey"] != seeder_pubkey:
        raise ProofError("challenge btmh or seeder mismatch")
    if (
        resp["bounty_id"],
        resp["challenge_id"],
        resp["challenge_event_id"],
        resp["nonce"],
        resp["epoch"],
    ) != (ch["bounty_id"], ch["challenge_id"], challenge_ev.id, ch["nonce"], ch["epoch"]):
        raise ProofError("response does not match challenge binding", code="replay")
    if seen_challenges is not None and (
        ch["challenge_id"] in seen_challenges or ch["nonce"] in seen_challenges
    ):
        raise ProofError("replayed challenge_id or nonce", code="replay")
    if ch["epoch"] != current_epoch:
        raise ProofError(
            f"stale or future epoch {ch['epoch']} != current {current_epoch}", code="stale_epoch"
        )
    if not (
        ch["issued_at"] - 30 <= resp["responded_at"] <= ch["deadline_at"] + 30
        and ch["issued_at"] <= received_at <= ch["deadline_at"]
    ):
        raise ProofError(
            f"response outside deadline window [{ch['issued_at']}, {ch['deadline_at']}]",
            code="too_slow",
        )
    if expected_peer_id is not None and resp["peer_id"] != expected_peer_id:
        raise ProofError("peer_id mismatch", code="peer_id_mismatch")
    resolved = validate_challenge_picks(meta, manifest_body, ch["picks"], expected_k=expected_k)
    if len(resp["proofs"]) != len(resolved):
        raise ProofError("proof count mismatch")
    verified: list[tuple[dict[str, Any], bytes]] = []
    for (tf, _, pidx, bidx), pick, pr in zip(resolved, ch["picks"], resp["proofs"], strict=True):
        if (pr["file_path"], pr["piece_index"], pr["block_index"]) != (
            pick["file_path"],
            pidx,
            bidx,
        ):
            raise ProofError("proof entry does not match challenge pick")
        try:
            raw_block = base64.b64decode(pr["block_b64"], validate=True)
        except Exception as exc:
            raise ProofError(f"invalid block_b64: {exc}") from exc
        if len(raw_block) != min(BLOCK, tf.length - bidx * BLOCK) or not verify_block_proof(
            raw_block,
            bidx,
            tf.length,
            meta.piece_length,
            [bytes.fromhex(s) for s in pr["siblings"]],
            expected_piece_hash(meta, tf, bidx),
        ):
            raise ProofError(
                f"v2 Merkle proof or length failed for {pick['file_path']} block {bidx}"
            )
        verified.append((pick, raw_block))
    return verified
