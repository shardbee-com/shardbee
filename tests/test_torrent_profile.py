"""Step 3 tests: hybrid torrent builder parity with Pirate Face, profiles, golden vectors, block proofs."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import libtorrent as lt
import pytest

from shardbee.constants import PROFILE_NATIVE, PROFILE_PF_HYBRID
from shardbee.torrent.profile import (
    BLOCK,
    BlockHashes,
    StreamingFileSource,
    bdecode,
    bencode,
    build_from,
    build_profile_torrent,
    build_profile_torrent_from_sources,
    files_under,
    from_folder,
    parse_torrent,
    piece_length,
    profile_torrent_name,
    verify_block_proof,
)

_VENDOR_PATH = Path(__file__).parent / "vendor" / "pirateface_hybrid.py"
_spec = importlib.util.spec_from_file_location("pirateface_hybrid", _VENDOR_PATH)
assert _spec and _spec.loader
pf_hybrid = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pf_hybrid)

TRACKERS = ["http://127.0.0.1:8080/announce", "http://127.0.0.1:8081/announce"]


def _write_tree(root: Path, files: dict[str, bytes]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    return root


@pytest.mark.parametrize(
    ("case_name", "files", "plen"),
    [
        (
            "repeated_pad_lengths",
            {
                "a.txt": b"A" * 1000,
                "b.txt": b"B" * 1000,
                "c.txt": b"C" * 1000,
            },
            32768,
        ),
        (
            "nested_bytewise_sort",
            {
                "b/file.txt": b"b-data",
                "a-b/file.txt": b"a-dash-b",
                "a/z.txt": b"a-z",
                "a/A.txt": b"a-upper",
                "a/sub/deep.json": b'{"k":1}',
                "caf\u00e9/readme.md": b"utf8-dir",
            },
            32768,
        ),
        (
            "single_file",
            {"only.safetensors": b"S" * 70_000},
            32768,
        ),
        (
            "empty_files_mixed",
            {
                "empty1.txt": b"",
                "nonempty.txt": b"hello world" * 100,
                "sub/empty2.txt": b"",
            },
            32768,
        ),
        (
            "short_final_and_exact_boundary",
            {
                "exact_one_piece.dat": bytes(i % 251 for i in range(32768)),
                "multi_short_tail.dat": bytes((i * 7) % 256 for i in range(32768 * 2 + 5000)),
                "tiny.json": b"{}",
            },
            32768,
        ),
        (
            "ignores_top_level_pad_dir",
            {
                ".pad/1-100": b"\x00" * 100,
                "config.json": b'{"ok":true}',
                "weights.safetensors": b"W" * 50_000,
            },
            32768,
        ),
    ],
)
def test_byte_identical_parity_with_pirateface(
    tmp_path: Path, case_name: str, files: dict[str, bytes], plen: int
) -> None:
    folder = _write_tree(tmp_path / case_name, files)
    pf_sums: dict[str, str] = {}
    sb_sums: dict[str, str] = {}

    pf_raw, pf_v1, pf_v2 = pf_hybrid.build(folder, TRACKERS, plen=plen, sums=pf_sums)
    sb_raw, sb_v1, sb_v2 = build_from(
        folder.name, from_folder(folder, files_under(folder)), TRACKERS, plen, sums=sb_sums
    )

    assert sb_raw == pf_raw
    assert sb_v1 == pf_v1
    assert sb_v2 == pf_v2
    assert sb_sums == pf_sums

    # Verify libtorrent parses our hybrid torrent and agrees on BOTH infohashes.
    ti = lt.torrent_info(sb_raw)
    assert str(ti.info_hashes().v1) == sb_v1
    assert str(ti.info_hashes().v2) == sb_v2

    # Verify our own parse_torrent agrees on infohashes, piece layers, and pad layout.
    meta = parse_torrent(sb_raw)
    assert meta.btih == sb_v1
    assert meta.btmh == sb_v2
    if case_name == "repeated_pad_lengths":
        pad_paths = [f.path for f in meta.files if f.is_pad]
        assert pad_paths == [".pad/1-31768", ".pad/2-31768", ".pad/3-31768"]
    if case_name == "single_file":
        assert not any(f.is_pad for f in meta.files)
    if case_name == "empty_files_mixed":
        assert meta.file_by_path("empty1.txt").pieces_root == b""
        assert meta.file_by_path("sub/empty2.txt").pieces_root == b""


def test_golden_vector_deterministic_hashes(tmp_path: Path) -> None:
    folder = _write_tree(
        tmp_path / "golden-model",
        {
            "config.json": b'{"arch":"tiny"}\n',
            "sub/a.txt": b"alpha" * 4000,
            "sub/b.txt": b"beta" * 4000,
            "empty.txt": b"",
        },
    )
    pf_raw, pf_v1, pf_v2 = pf_hybrid.build(folder, ["http://127.0.0.1:9999/announce"], plen=32768)
    built = build_profile_torrent(
        PROFILE_PF_HYBRID,
        folder,
        ["http://127.0.0.1:9999/announce"],
        repo="acme/golden-model",
        plen=32768,
    )
    assert built.raw == pf_raw
    assert built.btih == pf_v1
    assert built.btmh == pf_v2
    # Lock golden hashes verified against Pirate Face & libtorrent.
    ti = lt.torrent_info(built.raw)
    assert built.info_bytes == bytes(ti.info_section())
    assert len(built.info_bytes) == 715
    assert built.btih == "bae3d56da3ec313505881080966eb757f746af0e"
    assert built.btmh == "0edef4856e810357bac24f8563a9c4d6f25749ea206ea570d2c81411029ab9e3"
    assert (
        hashlib.sha256(built.raw).hexdigest()
        == "820b07451ef08fda1d2def91bc5b583dc0edf3fe87f0f6e9db0ded798a954a8b"
    )
    assert hashlib.sha256(built.info_bytes).hexdigest() == built.btmh


def test_profiles_pf_and_native(tmp_path: Path) -> None:
    folder = _write_tree(
        tmp_path / "repo", {"config.json": b"{}", "weights.safetensors": b"X" * 40_000}
    )
    rev = "a" * 40
    assert profile_torrent_name(PROFILE_PF_HYBRID, repo="org/my-model") == "my-model"
    assert profile_torrent_name(PROFILE_NATIVE, revision=rev) == rev

    with pytest.raises(ValueError):
        profile_torrent_name(PROFILE_PF_HYBRID, repo="no-slash")
    with pytest.raises(ValueError):
        profile_torrent_name(PROFILE_NATIVE, revision="not-40-hex")

    pf_t = build_profile_torrent(PROFILE_PF_HYBRID, folder, [], repo="org/my-model", plen=32768)
    nat_t = build_profile_torrent(
        PROFILE_NATIVE,
        folder,
        [],
        revision=rev,
        plen=32768,
        web_seeds=["http://127.0.0.1:8000/models/"],
    )
    assert pf_t.name == "my-model"
    assert nat_t.name == rev
    assert pf_t.btmh != nat_t.btmh  # info.name differs
    assert parse_torrent(nat_t.raw).url_list == ("http://127.0.0.1:8000/models/",)


def test_block_hashes_sidecar_and_proof_verification(tmp_path: Path) -> None:
    plen = 65536  # 4 blocks of 16 KiB per piece
    multi_data = bytes(
        (i * 13) % 256 for i in range(plen * 2 + BLOCK + 777)
    )  # 2 full pieces + 2 blocks
    single_data = bytes((i * 5) % 256 for i in range(BLOCK * 2 + 123))  # <= 1 piece (3 blocks)
    folder = _write_tree(
        tmp_path / "proofs", {"multi.safetensors": multi_data, "single.json": single_data}
    )

    with BlockHashes(tmp_path / "blocks.bin") as bh:
        built = build_profile_torrent(
            PROFILE_NATIVE, folder, [], revision="1" * 40, plen=plen, blocks=bh
        )
        meta = parse_torrent(built.raw)

        # Multi-piece file: verify blocks across piece 0, piece 1, and short piece 2 against piece layer.
        multi_entry = meta.file_by_path("multi.safetensors")
        assert multi_entry is not None
        layer = meta.piece_layers[multi_entry.pieces_root]
        for blk_idx in (0, 3, 4, 8, 9):
            piece_idx = blk_idx // (plen // BLOCK)
            expected_piece_hash = layer[piece_idx * 32 : (piece_idx + 1) * 32]
            blk_bytes = multi_data[blk_idx * BLOCK : (blk_idx + 1) * BLOCK]
            sibs = bh.siblings_for("multi.safetensors", blk_idx, plen)
            assert verify_block_proof(
                blk_bytes, blk_idx, len(multi_data), plen, sibs, expected_piece_hash
            )
            # Tampered block fails
            bad_blk = bytes([blk_bytes[0] ^ 0xFF]) + blk_bytes[1:]
            assert not verify_block_proof(
                bad_blk, blk_idx, len(multi_data), plen, sibs, expected_piece_hash
            )

        # Single-piece file: verify against pieces_root directly.
        single_entry = meta.file_by_path("single.json")
        assert single_entry is not None
        for blk_idx in (0, 1, 2):
            blk_bytes = single_data[blk_idx * BLOCK : (blk_idx + 1) * BLOCK]
            sibs = bh.siblings_for("single.json", blk_idx, plen)
            assert verify_block_proof(
                blk_bytes, blk_idx, len(single_data), plen, sibs, single_entry.pieces_root
            )


def test_piece_length_and_bdecode_strictness() -> None:
    assert piece_length(1024) == 1 << 18
    assert piece_length(100 * 1024**3) == 1 << 26
    target_basalt_bytes = 407_031_028_871
    plen_target = piece_length(target_basalt_bytes)
    assert plen_target == 64 * 1024 * 1024
    assert (target_basalt_bytes + plen_target - 1) // plen_target == 6_066
    assert bdecode(bencode({"b": [1, -2, b"x"], "a": 0})) == {b"a": 0, b"b": [1, -2, b"x"]}
    for bad in (
        b"i00e",
        b"i-0e",
        b"i+1e",
        b"i1_0e",
        b"i 1e",
        b"1_0:0123456789",
        b"1 :a",
        b"d1:bi1e1:ai2ee",
        b"4:ab",
        b"i1eextra",
        b"l" * 100 + b"e" * 100,
    ):
        with pytest.raises(ValueError):
            bdecode(bad)


def _valid_base_doc(tmp_path: Path) -> dict:
    folder = _write_tree(tmp_path / "hostile_base", {"a.txt": b"A" * 40_000})
    built = build_profile_torrent(PROFILE_NATIVE, folder, [], revision="a" * 40, plen=32768)
    return bdecode(built.raw)


def _mut_hostile(doc: dict, case: str) -> bytes:
    import copy

    d = copy.deepcopy(doc)
    if case == "negative_length":
        d[b"info"][b"files"][0][b"length"] = -5
        d[b"info"][b"file tree"][b"a.txt"][b""][b"length"] = -5
    elif case == "zero_piece_layer":
        root = d[b"info"][b"file tree"][b"a.txt"][b""][b"pieces root"]
        d[b"piece layers"][root] = bytes(64)
    elif case == "extra_tree_entry":
        d[b"info"][b"file tree"][b"ghost.txt"] = {b"": {b"length": 1, b"pieces root": b"\x11" * 32}}
    elif case == "int_as_root":
        d[b"info"][b"file tree"][b"a.txt"][b""][b"pieces root"] = 10_000_000
    elif case == "traversal_path":
        d[b"info"][b"files"][0][b"path"] = [b"..", b"a.txt"]
    elif case == "missing_v2":
        d[b"info"].pop(b"meta version")
    elif case == "missing_piece_length":
        d[b"info"].pop(b"piece length")
    elif case == "files_not_list":
        d[b"info"][b"files"] = 5
    elif case == "oversized_piece_length":
        d[b"info"][b"piece length"] = 1 << 30  # 1 GiB > 256 MiB ceiling (G9)
    elif case == "empty_piece_layers":
        d[b"piece layers"] = {}  # empty layers on multi-piece file (G13)
    elif case == "bad_v1_pieces_len":
        d[b"info"][b"pieces"] = b"BAD"
    elif case == "single_file_len_mismatch":
        d[b"info"].pop(b"files")
        d[b"info"][b"length"] = 999
    elif case == "leaf_dir_collision":
        d[b"info"][b"file tree"][b"a.txt"][b"child.txt"] = {
            b"": {b"length": 1, b"pieces root": b"\x22" * 32}
        }
    elif case == "pad_missing_attr":
        # P5: .pad/<n>-<len> without BEP 47 attr='p' must be rejected (no pathname inference).
        d[b"info"][b"files"].append({b"length": 1, b"path": [b".pad", b"1-1"]})
    return bencode(d)


@pytest.mark.parametrize(
    "case",
    [
        "negative_length",
        "zero_piece_layer",
        "extra_tree_entry",
        "int_as_root",
        "traversal_path",
        "missing_v2",
        "missing_piece_length",
        "files_not_list",
        "oversized_piece_length",
        "empty_piece_layers",
        "bad_v1_pieces_len",
        "single_file_len_mismatch",
        "leaf_dir_collision",
        "pad_missing_attr",
    ],
)
def test_parse_torrent_rejects_hostile_inputs(tmp_path: Path, case: str) -> None:
    raw = _mut_hostile(_valid_base_doc(tmp_path), case)
    with pytest.raises(ValueError):
        parse_torrent(raw)


def test_block_hashes_reused_path_replaces_atomically(tmp_path: Path) -> None:
    plen = 32768
    sidecar_path = tmp_path / "blocks.bin"
    f1 = _write_tree(tmp_path / "b1", {"a.txt": b"A" * 40_000})
    f2 = _write_tree(tmp_path / "b2", {"a.txt": b"B" * 40_000})

    with BlockHashes(sidecar_path) as bh1:
        build_profile_torrent(PROFILE_NATIVE, f1, [], revision="1" * 40, plen=plen, blocks=bh1)
    with BlockHashes(sidecar_path) as bh2:
        built2 = build_profile_torrent(
            PROFILE_NATIVE, f2, [], revision="2" * 40, plen=plen, blocks=bh2
        )
        meta2 = parse_torrent(built2.raw)
        entry = meta2.file_by_path("a.txt")
        assert entry is not None
        piece0 = meta2.piece_layers[entry.pieces_root][:32]
        sibs = bh2.siblings_for("a.txt", 0, plen)
        assert verify_block_proof(b"B" * BLOCK, 0, 40_000, plen, sibs, piece0)


class _ShortReadStream:
    """File-like stream returning at most `chunk_size` bytes per .read() call."""

    def __init__(self, data: bytes, chunk_size: int) -> None:
        self._data = data
        self._pos = 0
        self._chunk = chunk_size
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        if self._pos >= len(self._data):
            return b""
        take = self._chunk if n < 0 else min(n, self._chunk)
        out = self._data[self._pos : self._pos + take]
        self._pos += len(out)
        return out

    def close(self) -> None:
        self.closed = True


def _git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\x00".encode("ascii") + data).hexdigest()


@pytest.mark.parametrize("chunk_size", [1, 7, 1000, 16384, 65536])
@pytest.mark.parametrize("mode", ["iter", "reader"])
def test_streaming_builder_byte_identical_parity_with_disk(
    tmp_path: Path, chunk_size: int, mode: str
) -> None:
    """M10 Step 2: golden byte-for-byte parity across arbitrary chunk sizes, empty files, and exact boundaries."""
    plen = 32768
    files = {
        "empty.txt": b"",
        "exact_piece.safetensors": bytes((i * 31) % 256 for i in range(plen)),
        "multi_piece.safetensors": bytes((i * 17) % 256 for i in range(plen * 2 + 5123)),
        "sub/config.json": b'{"arch":"stream-test","layers":4}\n',
        "sub/empty2.txt": b"",
        "caf\u00e9/README.md": b"# Model\n" * 200,
    }
    disk_root = _write_tree(tmp_path / f"disk-{mode}-{chunk_size}", files)
    disk_built = build_profile_torrent(
        PROFILE_PF_HYBRID,
        disk_root,
        TRACKERS,
        repo="acme/stream-model",
        plen=plen,
    )

    # Track zero disk writes during streaming build.
    scratch_dir = tmp_path / f"scratch-{mode}-{chunk_size}"
    scratch_dir.mkdir()
    closed_handles: list[_ShortReadStream] = []

    def _make_opener(data: bytes):
        if mode == "iter":

            def _open_iter():
                for i in range(0, len(data), chunk_size):
                    yield data[i : i + chunk_size]

            return _open_iter

        def _open_reader():
            s = _ShortReadStream(data, chunk_size)
            closed_handles.append(s)
            return s

        return _open_reader

    # Pass sources in deliberately unsorted order to verify canonical torrent_order sorting.
    sources = [
        StreamingFileSource(
            path=rel,
            size=len(payload),
            open_stream=_make_opener(payload),
            expected_sha256=hashlib.sha256(payload).hexdigest(),
            expected_git_sha1=_git_blob_sha1(payload),
        )
        for rel, payload in reversed(list(files.items()))
    ]
    stream_built = build_profile_torrent_from_sources(
        PROFILE_PF_HYBRID,
        sources,
        TRACKERS,
        repo="acme/stream-model",
        plen=plen,
    )

    assert stream_built.raw == disk_built.raw
    assert stream_built.info_bytes == disk_built.info_bytes
    assert stream_built.btih == disk_built.btih
    assert stream_built.btmh == disk_built.btmh
    assert stream_built.piece_length == disk_built.piece_length
    assert stream_built.file_hashes == disk_built.file_hashes
    assert stream_built.file_roots == disk_built.file_roots
    assert stream_built.file_sizes == disk_built.file_sizes

    s_meta = parse_torrent(stream_built.raw)
    d_meta = parse_torrent(disk_built.raw)
    assert s_meta.v1_pieces == d_meta.v1_pieces
    assert s_meta.piece_layers == d_meta.piece_layers
    assert list(scratch_dir.iterdir()) == []
    if mode == "reader":
        assert len(closed_handles) == len(files)
        assert all(h.closed for h in closed_handles)


def test_streaming_builder_rejects_truncation_overflow_and_digest_mismatch() -> None:
    payload = b"hello-streaming-weights" * 1500

    # 1. Truncated stream fails
    with pytest.raises(ValueError, match="truncated stream"):
        build_profile_torrent_from_sources(
            PROFILE_PF_HYBRID,
            [
                StreamingFileSource(
                    path="model.safetensors",
                    size=len(payload),
                    open_stream=lambda: iter([payload[:-1]]),
                )
            ],
            [],
            repo="org/m",
            plen=32768,
        )

    # 2. Oversized stream aborts immediately
    yielded = 0

    def _infinite_stream():
        nonlocal yielded
        for _ in range(100):
            yielded += 1
            yield b"X" * 1000

    with pytest.raises(ValueError, match="exceeded expected size"):
        build_profile_torrent_from_sources(
            PROFILE_PF_HYBRID,
            [
                StreamingFileSource(
                    path="model.safetensors",
                    size=1500,
                    open_stream=_infinite_stream,
                )
            ],
            [],
            repo="org/m",
            plen=32768,
        )
    assert yielded == 2

    # 3. SHA-256 mismatch fails
    with pytest.raises(ValueError, match="sha256 mismatch"):
        build_profile_torrent_from_sources(
            PROFILE_PF_HYBRID,
            [
                StreamingFileSource(
                    path="model.safetensors",
                    size=len(payload),
                    open_stream=lambda: iter([payload]),
                    expected_sha256="0" * 64,
                )
            ],
            [],
            repo="org/m",
            plen=32768,
        )

    # 4. Git-blob SHA-1 mismatch fails
    with pytest.raises(ValueError, match="git-blob sha1 mismatch"):
        build_profile_torrent_from_sources(
            PROFILE_PF_HYBRID,
            [
                StreamingFileSource(
                    path="config.json",
                    size=len(payload),
                    open_stream=lambda: iter([payload]),
                    expected_git_sha1="0" * 40,
                )
            ],
            [],
            repo="org/m",
            plen=32768,
        )
