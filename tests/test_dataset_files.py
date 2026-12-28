"""MR1 Commit 3 tests: DatasetFileChecker, bounded 1 MiB reads, section 10 policy, and dataset proof/file dispatch."""

from __future__ import annotations

import os
import stat
import types
from pathlib import Path

import pytest

from shardbee import safety
from shardbee.bounty.proof import (
    pick_challenge_blocks,
    prove_block_from_disk,
    resolve_regular_file,
    verify_full_safe_coverage,
)
from shardbee.constants import DATASET_MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.engine import manifest_file_priorities
from shardbee.manifest import derive_native_revision, make_torrent_file_entry
from shardbee.safety import (
    DATASET_READ_CHUNK_BYTES,
    DatasetFileChecker,
    SafetyError,
    classify_dataset_file_role,
    classify_file_role,
    validate_file_on_disk,
    validate_open_fd,
    validate_open_file,
)
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    from_folder,
    hash_sources_once,
    parse_torrent,
    piece_length,
)


@pytest.mark.parametrize(
    ("path", "expected_role"),
    [
        ("LICENSE", "license"),
        ("LICENCE", "license"),
        ("NOTICE", "license"),
        ("COPYING", "license"),
        ("license.txt", "license"),
        ("LICENSE.md", "license"),
        ("README", "doc"),
        ("README.md", "doc"),
        ("SCHEMA.md", "doc"),
        ("notes.markdown", "doc"),
        ("SHA256SUMS", "doc"),
        ("files.sha256", "doc"),
        ("files.md5", "doc"),
        ("dataset.yaml", "config"),
        ("config/train.yml", "config"),
        ("dataset_info.json", "config"),
        ("dataset_infos.json", "config"),
        ("dataset_dict.json", "config"),
        ("train/state.json", "config"),
        ("manifest.json", "config"),
        ("schema.json", "config"),
        ("metadata.json", "config"),
        ("croissant.json", "config"),
        ("schema.sql", "doc"),
        ("data/000.parquet", "data"),
        ("data/000.arrow", "data"),
        ("data/000.ipc", "data"),
        ("data/000.feather", "data"),
        ("data/train.jsonl", "data"),
        ("data/train.ndjson", "data"),
        ("data/records.json", "data"),
        ("coverage.csv", "data"),
        ("table.tsv", "data"),
        ("corpus.txt", "data"),
    ],
)
def test_section_10_allowed_file_roles(path: str, expected_role: str) -> None:
    assert classify_dataset_file_role(path) == expected_role


@pytest.mark.parametrize(
    "path",
    [
        ".gitattributes",
        ".hidden",
        "data/.secret.parquet",
        "archive.tar",
        "archive.zip",
        "data.gz",
        "data.zst",
        "data.bz2",
        "data.xz",
        "data.7z",
        "data.rar",
        "shard.webdataset",
        "weights.pickle",
        "weights.pt",
        "weights.pth",
        "weights.ckpt",
        "weights.bin",
        "arr.npy",
        "arr.npz",
        "data.h5",
        "load.py",
        "run.sh",
        "nb.ipynb",
        "prog.exe",
        "img.png",
        "img.jpg",
        "clip.wav",
        "clip.mp4",
        "model.safetensors",
        "model.st",
        "MODEL.ST",
        "model.gguf",
    ],
)
def test_section_10_disallowed_dataset_files(path: str) -> None:
    with pytest.raises(SafetyError):
        classify_dataset_file_role(path)


def test_parquet_checker_head_tail_and_min_size() -> None:
    valid = b"PAR1" + b"\x00\x01\x02\x03" + b"PAR1"
    c = DatasetFileChecker("data/000.parquet", len(valid))
    for i in range(0, len(valid), 3):
        c.feed(valid[i : i + 3])
    assert c.finish() == "data"

    # Too short (< 12 bytes)
    with pytest.raises(SafetyError, match="shorter than 12"):
        DatasetFileChecker("data/000.parquet", 11)

    # Bad head
    bad_head = b"NOPE" + b"\x00\x01\x02\x03" + b"PAR1"
    c2 = DatasetFileChecker("data/000.parquet", len(bad_head))
    with pytest.raises(SafetyError, match="header"):
        c2.feed(bad_head)

    # Bad tail
    bad_tail = b"PAR1" + b"\x00\x01\x02\x03" + b"PAR2"
    c3 = DatasetFileChecker("data/000.parquet", len(bad_tail))
    c3.feed(bad_tail)
    with pytest.raises(SafetyError, match="footer"):
        c3.finish()


def test_arrow_both_forms_and_min_sizes() -> None:
    # Form 1: ARROW1 file (>= 18 bytes, ARROW1 at start and end)
    arrow_file = b"ARROW1" + b"\x00" * 6 + b"ARROW1"
    for ext in (".arrow", ".ipc", ".feather"):
        c = DatasetFileChecker(f"data/part{ext}", len(arrow_file))
        for b in arrow_file:
            c.feed(bytes([b]))
        assert c.finish() == "data"

    # ARROW1 file < 18 bytes rejected
    short_arrow = b"ARROW1" + b"\x00" * 5 + b"ARROW1"
    assert len(short_arrow) == 17
    c_short = DatasetFileChecker("data/part.arrow", len(short_arrow))
    with pytest.raises(SafetyError, match="18"):
        c_short.feed(short_arrow)

    # ARROW1 file with bad footer rejected
    bad_footer = b"ARROW1" + b"\x00" * 6 + b"ARROW2"
    c_bf = DatasetFileChecker("data/part.arrow", len(bad_footer))
    c_bf.feed(bad_footer)
    with pytest.raises(SafetyError):
        c_bf.finish()

    # Form 2: IPC stream starting with FF FF FF FF, >= 8 bytes
    ipc_stream = b"\xff\xff\xff\xff" + b"\x10\x00\x00\x00"
    c_stream = DatasetFileChecker("data/stream.ipc", len(ipc_stream))
    c_stream.feed(ipc_stream[:2])
    c_stream.feed(ipc_stream[2:])
    assert c_stream.finish() == "data"

    # IPC stream < 8 bytes rejected
    with pytest.raises(SafetyError, match="8"):
        DatasetFileChecker("data/stream.ipc", 7)

    # Bad magic rejected
    c_bad = DatasetFileChecker("data/bad.feather", 24)
    with pytest.raises(SafetyError, match="magic"):
        c_bad.feed(b"NOTARROW" + b"\x00" * 16)


def test_text_checker_utf8_split_nul_zip_shebang_and_unparsed_json() -> None:
    # Multi-byte UTF-8 character (4-byte emoji + 3-byte CJK) split across 1-byte chunks
    payload = "col1,col2\n你好,🚀\n".encode("utf-8")
    c = DatasetFileChecker("data/split.csv", len(payload))
    for i in range(len(payload)):
        c.feed(payload[i : i + 1])
    assert c.finish() == "data"

    # Truncated multi-byte UTF-8 rejected at finish()
    trunc = "🚀".encode("utf-8")[:2]
    c_trunc = DatasetFileChecker("data/trunc.txt", len(trunc))
    c_trunc.feed(trunc)
    with pytest.raises(SafetyError, match="UTF-8"):
        c_trunc.finish()

    # Invalid UTF-8 (latin-1) rejected
    c_l1 = DatasetFileChecker("data/latin1.csv", 4)
    with pytest.raises(SafetyError, match="UTF-8"):
        c_l1.feed(b"a,\xe9\n")

    # NUL byte rejected
    c_nul = DatasetFileChecker("data/has_nul.jsonl", 6)
    with pytest.raises(SafetyError, match="NUL"):
        c_nul.feed(b"abc\x00de")

    # ZIP magic rejected
    for zmag in (b"PK\x03\x04rest", b"PK\x05\x06rest", b"PK\x07\x08rest"):
        c_zip = DatasetFileChecker("data/fake.json", len(zmag))
        with pytest.raises(SafetyError, match="ZIP"):
            c_zip.feed(zmag)

    # Shebang rejected (even split 1 byte at a time)
    c_sh = DatasetFileChecker("data/run.txt", 12)
    c_sh.feed(b"#")
    with pytest.raises(SafetyError, match="shebang"):
        c_sh.feed(b"!/bin/sh\ne")

    # JSON and JSONL are NOT parsed (non-JSON valid UTF-8 passes text check)
    raw_json = b"not { valid json [ at all\n"
    c_j = DatasetFileChecker("data/records.json", len(raw_json))
    c_j.feed(raw_json)
    assert c_j.finish() == "data"

    # Empty data file rejected; empty doc allowed
    with pytest.raises(SafetyError, match="empty"):
        DatasetFileChecker("data/empty.csv", 0)
    c_doc = DatasetFileChecker("README.md", 0)
    assert c_doc.finish() == "doc"

    # Size limits on .sql (1 MiB) and doc (32 MiB)
    with pytest.raises(SafetyError, match="limit"):
        DatasetFileChecker("schema.sql", 1 * 1024 * 1024 + 1)
    with pytest.raises(SafetyError, match="limit"):
        DatasetFileChecker("README.md", 32 * 1024 * 1024 + 1)


def test_validate_open_fd_never_reads_more_than_1mib_for_multi_gb_dataset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_size = 5 * 1024 * 1024 * 1024  # 5 GiB

    class _StrictBoundedFile:
        def __init__(self, *, seekable_flag: bool, kind: str) -> None:
            self._pos = 0
            self._seekable = seekable_flag
            self._kind = kind
            self.read_calls: list[int] = []

        def __enter__(self) -> _StrictBoundedFile:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def seekable(self) -> bool:
            return self._seekable

        def seek(self, offset: int) -> int:
            if not self._seekable:
                raise OSError("not seekable")
            self._pos = offset
            return self._pos

        def read(self, n: int = -1) -> bytes:
            if n is None or n < 0 or n > DATASET_READ_CHUNK_BYTES:
                raise AssertionError(f"illegal unbounded or >1MiB read({n!r})")
            self.read_calls.append(n)
            if self._pos >= fake_size:
                return b""
            rem = min(n, fake_size - self._pos)
            start = self._pos
            self._pos += rem
            if self._kind == "parquet":
                buf = bytearray(rem)
                if start < 4:
                    head = b"PAR1"[start : start + rem]
                    buf[: len(head)] = head
                if self._pos > fake_size - 4:
                    tail_off = max(0, (fake_size - 4) - start)
                    tail_src_start = max(0, start - (fake_size - 4))
                    tail = b"PAR1"[tail_src_start : tail_src_start + (rem - tail_off)]
                    buf[tail_off : tail_off + len(tail)] = tail
                return bytes(buf)
            return b"a" * rem

    fake_stat = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=fake_size)
    monkeypatch.setattr(os, "fstat", lambda fd: fake_stat)
    monkeypatch.setattr(os, "dup", lambda fd: 999)
    monkeypatch.setattr(os, "lseek", lambda fd, off, whence: 0)
    monkeypatch.setattr(os, "close", lambda fd: None)

    # 1. Seekable 5 GiB Parquet file
    pq_file = _StrictBoundedFile(seekable_flag=True, kind="parquet")
    monkeypatch.setattr(os, "fdopen", lambda fd, mode: pq_file)
    assert validate_open_fd("data/huge.parquet", 123, asset_type="dataset") == "data"
    assert pq_file.read_calls and all(0 < n <= DATASET_READ_CHUNK_BYTES for n in pq_file.read_calls)

    # 2. Multi-MiB text CSV file streamed in 1 MiB chunks (no unbounded read())
    small_big = 3 * DATASET_READ_CHUNK_BYTES + 17
    fake_size = small_big
    fake_stat = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=small_big)
    csv_file = _StrictBoundedFile(seekable_flag=False, kind="csv")
    monkeypatch.setattr(os, "fdopen", lambda fd, mode: csv_file)
    assert validate_open_fd("data/huge.csv", 123, asset_type="dataset") == "data"
    assert len(csv_file.read_calls) >= 4
    assert all(0 < n <= DATASET_READ_CHUNK_BYTES for n in csv_file.read_calls)


def test_validate_on_disk_and_model_classification_unchanged(tmp_path: Path) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "000.parquet").write_bytes(b"PAR1" + b"\x00\x01\x02\x03" + b"PAR1")
    (tmp_path / "data" / "bad.parquet").write_bytes(b"NOPE" + b"\x00\x01\x02\x03" + b"PAR1")
    (tmp_path / "coverage.csv").write_bytes(b"a,b\n1,2\n")

    assert validate_file_on_disk(tmp_path, "data/000.parquet", asset_type="dataset") == "data"
    assert (
        validate_open_file("coverage.csv", tmp_path / "coverage.csv", asset_type="dataset")
        == "data"
    )
    with pytest.raises(SafetyError):
        validate_file_on_disk(tmp_path, "data/bad.parquet", asset_type="dataset")

    # Model classifier untouched
    assert classify_file_role("model.safetensors") == "weights"
    assert classify_file_role("config.json") == "config"
    assert classify_file_role("tokenizer.model") == "tokenizer"
    with pytest.raises(SafetyError):
        classify_file_role("data/000.parquet")
    with pytest.raises(SafetyError):
        validate_file_on_disk(tmp_path, "data/000.parquet", asset_type="model")


def test_engine_priorities_and_bounty_proof_accept_dataset_files(tmp_path: Path) -> None:
    ds_dir = tmp_path / "ds"
    (ds_dir / "data").mkdir(parents=True)
    pq = b"PAR1" + (b"x" * 70_000) + b"PAR1"
    (ds_dir / "data" / "000.parquet").write_bytes(pq)
    (ds_dir / "coverage.csv").write_bytes(b"split,n\ntrain,10\n")

    rels = ["coverage.csv", "data/000.parquet"]
    plen = piece_length(sum((ds_dir / p).stat().st_size for p in rels))
    hashed = hash_sources_once(
        from_folder(ds_dir, [p.split("/") for p in rels]), plen, compute_sums=True
    )
    files = [
        {
            "path": p,
            "size": hashed.file_sizes[p],
            "sha256": hashed.file_hashes[p],
            "pieces_root": hashed.file_roots[p].hex(),
            "role": classify_dataset_file_role(p),
        }
        for p in rels
    ]
    draft = {
        "schema": DATASET_MANIFEST_SCHEMA,
        "repo": "datasets/org/proof-ds",
        "files": files,
        "license": "MIT",
        "dataset": {"skipped": {"files": 0, "bytes": 0}},
        "ext": {},
    }
    rev = derive_native_revision(draft)
    raw, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, [])
    body = {
        **draft,
        "revision": rev,
        "torrents": [{"btih": btih, "btmh": btmh, "profile": PROFILE_NATIVE, "role": "own"}],
        "torrent_file": make_torrent_file_entry(raw),
        "web_seeds": [],
        "trackers": [],
    }
    meta = parse_torrent(raw)

    prios = manifest_file_priorities(meta, body)
    assert any(p == 4 for p in prios)

    tf, tor_path = resolve_regular_file(meta, body, "data/000.parquet")
    assert tf.length == len(pq) and tor_path == "data/000.parquet"
    picks = pick_challenge_blocks(meta, body, nonce="abc", k=1)
    proof = prove_block_from_disk(
        ds_dir, meta, body, picks[0]["file_path"], picks[0]["block_index"]
    )
    assert proof["file_path"] in rels
    inv = verify_full_safe_coverage(ds_dir, meta, body)
    assert set(inv) == set(rels)
