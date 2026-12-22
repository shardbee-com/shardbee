"""M4 Step 1 tests: OpenFace `of-canonical-1` profile, golden vectors byte-for-byte parity, order gate, pad helpers."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import libtorrent as lt
import pytest

from shardbee.constants import PROFILE_OF_CANONICAL, PROFILE_PF_HYBRID
from shardbee.torrent.of_canonical import (
    OF_UPSTREAM_COMMIT,
    OrderConflictError,
    build_of_torrent,
    check_of_layout,
    has_order_conflict,
    of_piece_length,
    of_torrent_name,
)
from shardbee.torrent.profile import (
    bdecode,
    bencode,
    build_profile_torrent,
    file_has_v1_pad,
    parse_torrent,
    profile_piece_length,
    profile_torrent_name,
)

VECTORS_PATH = Path(__file__).parent / "vectors" / "openface_canonical_v1.json"


def _load_vectors() -> list[dict[str, Any]]:
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    return list(data["fixtures"])


def _synth_bytes(size: int, seed: int) -> bytes:
    return bytes((j * 7 + seed) % 256 for j in range(size))


def _write_fixture_tree(root: Path, fixture: dict[str, Any]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for spec in fixture["files"]:
        p = root / spec["path"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(_synth_bytes(int(spec["size"]), int(spec["seed"])))
    return root


@pytest.mark.parametrize(
    "fixture",
    [f for f in _load_vectors() if f["id"] != "order_conflict"],
    ids=lambda f: f["id"],
)
def test_openface_golden_vectors_match_byte_for_byte(
    tmp_path: Path, fixture: dict[str, Any]
) -> None:
    """Every loadable Go OpenFace vector matches byte-for-byte and passes libtorrent + layout."""
    golden_raw = base64.b64decode(fixture["torrent_b64"])
    golden_meta = parse_torrent(golden_raw)

    assert golden_meta.name == fixture["name"]
    assert golden_meta.piece_length == fixture["piece_length"]
    assert golden_meta.btih == fixture["infohash_v1"]
    assert golden_meta.btmh == fixture["infohash_v2"]

    # Upstream vector loads cleanly in libtorrent 2.1.3 with matching btih/btmh.
    ti_golden = lt.torrent_info(golden_raw)
    assert str(ti_golden.info_hashes().v1) == fixture["infohash_v1"]
    assert str(ti_golden.info_hashes().v2) == fixture["infohash_v2"]

    # Layout check passes on the golden vector.
    check_of_layout(golden_meta)

    # Rebuild from synthetic recipe bytes using our pure-Python of-canonical-1 packer.
    folder = _write_fixture_tree(tmp_path / fixture["id"], fixture)
    built = build_profile_torrent(
        PROFILE_OF_CANONICAL,
        folder,
        [],
        repo=fixture["repo_id"],
        revision=fixture["revision"],
    )
    built_meta = parse_torrent(built.raw)

    # Exact byte-for-byte info dict match (name, piece length, file order, pads, pieces, file tree).
    assert built.info_bytes == golden_meta.info_bytes
    assert built.info_bytes == bytes(ti_golden.info_section())
    assert built.name == fixture["name"]
    assert built.piece_length == fixture["piece_length"]
    assert built.btih == fixture["infohash_v1"]
    assert built.btmh == fixture["infohash_v2"]
    assert built_meta.piece_layers == golden_meta.piece_layers
    assert built_meta.files == golden_meta.files
    assert built_meta.v1_pieces == golden_meta.v1_pieces

    # Per-file SHA-256 and BEP-52 pieces_root match Go packer output.
    for pf in fixture["packed_files"]:
        rel = pf["Path"]
        assert built.file_sizes[rel] == pf["SizeBytes"]
        assert built.file_hashes[rel] == pf["SHA256Hex"]
        assert built.file_roots[rel] == pf["PiecesRootHex"]

    # Built torrent loads in libtorrent 2.1.3 with identical infohashes.
    ti_built = lt.torrent_info(built.raw)
    assert str(ti_built.info_hashes().v1) == fixture["infohash_v1"]
    assert str(ti_built.info_hashes().v2) == fixture["infohash_v2"]
    check_of_layout(built_meta)


def test_order_conflict_vector_rejected_by_gate_and_libtorrent(tmp_path: Path) -> None:
    """order_conflict matches Go's info bytes unchecked and is rejected by our gate + libtorrent."""
    fixture = next(f for f in _load_vectors() if f["id"] == "order_conflict")
    golden_raw = base64.b64decode(fixture["torrent_b64"])
    golden_meta = parse_torrent(golden_raw)

    assert golden_meta.btih == fixture["infohash_v1"]
    assert golden_meta.btmh == fixture["infohash_v2"]

    # Pure-Python order gate rejects it.
    assert has_order_conflict([f["path"] for f in fixture["files"]])
    with pytest.raises(OrderConflictError):
        check_of_layout(golden_meta)

    # libtorrent 2.1.3 also rejects it.
    with pytest.raises(RuntimeError):
        lt.torrent_info(golden_raw)

    # Default build rejects it; unchecked build reproduces Go's info bytes byte-for-byte.
    folder = _write_fixture_tree(tmp_path / "order_conflict", fixture)
    with pytest.raises(OrderConflictError):
        build_of_torrent(folder, [], repo=fixture["repo_id"], revision=fixture["revision"])
    raw_unchecked = build_of_torrent(
        folder, [], repo=fixture["repo_id"], revision=fixture["revision"], check_order=False
    )
    assert raw_unchecked.info_bytes == golden_meta.info_bytes
    assert raw_unchecked.btih == fixture["infohash_v1"]
    assert raw_unchecked.btmh == fixture["infohash_v2"]


def test_of_piece_length_table_and_names() -> None:
    mib, gib = 1024 * 1024, 1024**3
    assert OF_UPSTREAM_COMMIT == "74ec5e9"
    assert of_piece_length(0) == 256 * 1024
    assert of_piece_length(64 * mib) == 256 * 1024
    assert of_piece_length(64 * mib + 1) == 1 * mib
    assert of_piece_length(512 * mib) == 1 * mib
    assert of_piece_length(512 * mib + 1) == 4 * mib
    assert of_piece_length(4 * gib) == 4 * mib
    assert of_piece_length(4 * gib + 1) == 8 * mib
    assert of_piece_length(32 * gib) == 8 * mib
    assert of_piece_length(32 * gib + 1) == 16 * mib
    assert profile_piece_length(PROFILE_OF_CANONICAL, 100) == 256 * 1024
    with pytest.raises(ValueError):
        of_piece_length(-1)

    rev = "a09a35458c70" + "0" * 28
    assert of_torrent_name("Qwen/Qwen2.5-7B-Instruct", rev) == (
        "Qwen--Qwen2.5-7B-Instruct@a09a35458c70"
    )
    assert profile_torrent_name(PROFILE_OF_CANONICAL, repo="org/repo", revision=rev) == (
        "org--repo@a09a35458c70"
    )
    for bad_repo in ("", "noslash", "a/b/c", "/b", "a/"):
        with pytest.raises(ValueError):
            of_torrent_name(bad_repo, rev)
    for bad_rev in ("", "short", "g" * 40):
        with pytest.raises(ValueError):
            of_torrent_name("org/repo", bad_rev)


def test_file_has_v1_pad_and_layout_edge_cases(tmp_path: Path) -> None:
    rev = "1" * 40
    # OpenFace with empty file BETWEEN two non-empty files and trailing empty file.
    mid = tmp_path / "mid_empty"
    mid.mkdir()
    (mid / "a.json").write_bytes(b"A" * 100)
    (mid / "b_empty.txt").write_bytes(b"")
    (mid / "c.json").write_bytes(b"C" * 200)
    (mid / "z_empty.txt").write_bytes(b"")
    built_of = build_of_torrent(mid, [], repo="org/m", revision=rev, plen=32768)
    meta_of = parse_torrent(built_of.raw)
    check_of_layout(meta_of)
    # Pad immediately follows a.json (before b_empty.txt); c.json (last non-empty) has NO pad!
    assert [(f.path, f.is_pad) for f in meta_of.files] == [
        ("a.json", False),
        (".pad/32668", True),
        ("b_empty.txt", False),
        ("c.json", False),
        ("z_empty.txt", False),
    ]
    assert file_has_v1_pad(meta_of, "a.json") is True
    assert file_has_v1_pad(meta_of, "b_empty.txt") is False
    assert file_has_v1_pad(meta_of, "c.json") is False
    assert file_has_v1_pad(meta_of, "z_empty.txt") is False
    assert lt.torrent_info(built_of.raw) is not None

    # Compare with pf-hybrid-1 where c.json IS padded.
    built_pf = build_profile_torrent(PROFILE_PF_HYBRID, mid, [], repo="org/m", plen=32768)
    meta_pf = parse_torrent(built_pf.raw)
    assert file_has_v1_pad(meta_pf, "a.json") is True
    assert file_has_v1_pad(meta_pf, "c.json") is True
    # PF layout MUST be rejected by check_of_layout (indexed .pad/1-... and padded final file).
    with pytest.raises(ValueError, match="padding"):
        check_of_layout(meta_pf)

    # Tampered OF torrent with missing pad between a.json and c.json is rejected.
    doc = copy.deepcopy(bdecode(built_of.raw))
    doc[b"info"][b"files"] = [f for f in doc[b"info"][b"files"] if b"attr" not in f]
    doc[b"info"][b"pieces"] = b"\x00" * 20
    with pytest.raises(ValueError, match="padding"):
        check_of_layout(parse_torrent(bencode(doc)))


def test_gg7_conservative_order_gate_rejects_empty_file_divergence(tmp_path: Path) -> None:
    """GG7: empty a.json & a/x.txt before nonempty b.txt loads in libtorrent but is rejected by our gate."""
    rev = "7" * 40
    folder = tmp_path / "empty_conflict"
    (folder / "a").mkdir(parents=True)
    (folder / "a.json").write_bytes(b"")
    (folder / "a" / "x.txt").write_bytes(b"")
    (folder / "b.txt").write_bytes(b"nonempty payload\n")
    paths = ["a.json", "a/x.txt", "b.txt"]

    assert has_order_conflict(paths) is True
    with pytest.raises(OrderConflictError):
        build_of_torrent(folder, [], repo="org/empty-conflict", revision=rev)

    # Unchecked OpenFace packing loads in libtorrent 2.1.3, yet our conservative gate still rejects it.
    unchecked = build_of_torrent(
        folder, [], repo="org/empty-conflict", revision=rev, check_order=False
    )
    ti = lt.torrent_info(unchecked.raw)
    ih = ti.info_hashes()
    assert str(ih.v1) == unchecked.btih and str(ih.v2) == unchecked.btmh
    with pytest.raises(OrderConflictError):
        check_of_layout(parse_torrent(unchecked.raw))
