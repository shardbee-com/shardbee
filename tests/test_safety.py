"""Adversarial unit tests for safety.py (Step 2 / D9)."""

from __future__ import annotations

import json
import os
import pickle
import stat
import struct
import types
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from shardbee import safety
from shardbee.safety import (
    MAX_SAFETENSORS_HEADER,
    SafetyError,
    SSRFError,
    classify_file_role,
    safetensors_header_needed_bytes,
    validate_file_bytes,
    validate_file_on_disk,
    validate_gguf_header,
    validate_open_fd,
    validate_path_set,
    validate_protobuf_model,
    validate_rel_path,
    validate_safetensors_header,
    validate_stream_header,
    validate_url,
)


def _make_safetensors(header: dict, tensor_bytes: bytes) -> bytes:
    raw_hdr = json.dumps(header).encode("utf-8")
    return struct.pack("<Q", len(raw_hdr)) + raw_hdr + tensor_bytes


def _make_gguf(version: int = 3, tensors: int = 1, kvs: int = 2) -> bytes:
    return b"GGUF" + struct.pack("<IQQ", version, tensors, kvs) + b"\x00" * 16


def _make_protobuf_sentencepiece() -> bytes:
    # Valid SentencePiece ModelProto: field 1 (SentencePiece, wire 2) + field 2 (TrainerSpec, wire 2)
    piece = b"\x0a\x05hello"  # piece="hello"
    trainer = b"\x18\x20"  # vocab_size=32
    return b"\x0a" + bytes([len(piece)]) + piece + b"\x12" + bytes([len(trainer)]) + trainer


def _make_zip_bytes() -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", b"not-safe")
    return buf.getvalue()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/etc/passwd",
        "weights/",
        "../secret.json",
        "a/../b.json",
        "./config.json",
        "a//b.json",
        "a\\b.json",
        "bad\x00name.json",
        "bad\nname.json",
        "CON",
        "con.json",
        "CON .json",
        "sub/NUL.txt",
        "COM1.md",
        "LPT9.yaml",
        "config.json ",
        "config.json.",
        "sub /config.json",
        "bad:colon.json",
        ".pad/1-4096",
        ".git/config",
        ".shardbee/manifest.nostr.json",
    ],
)
def test_bad_paths_rejected(bad_path: str) -> None:
    with pytest.raises(SafetyError):
        validate_rel_path(bad_path)


def test_path_set_collisions() -> None:
    validate_path_set(["config.json", "sub/model.safetensors", "README.md"])
    with pytest.raises(SafetyError, match="collision"):
        validate_path_set(["Config.json", "config.json"])
    with pytest.raises(SafetyError, match="collision"):
        validate_path_set(["sub", "sub/config.json"])


@pytest.mark.parametrize(
    ("path", "expected_role"),
    [
        ("model.safetensors", "weights"),
        ("model.st", "weights"),
        ("MODEL.ST", "weights"),
        ("shards/layer-01.St", "weights"),
        ("model.st.json", "config"),
        ("model.st.sha256", "doc"),
        ("shards/model-00001.gguf", "weights"),
        ("model.basalt", "weights"),
        ("m-01.basalt", "weights"),
        ("edit.npz", "config"),
        ("tokenizer.model", "tokenizer"),
        ("tokenizer.model.v3", "tokenizer"),
        ("sub/tokenizer.model.v3", "tokenizer"),
        ("sub/spiece.model", "tokenizer"),
        ("config.json", "config"),
        ("tokenizer.json", "tokenizer"),
        ("vocab.txt", "tokenizer"),
        ("chat_template.jinja", "config"),
        ("cl100k.tiktoken", "tokenizer"),
        ("params.yaml", "config"),
        ("README.md", "doc"),
        ("LICENSE", "license"),
        ("LICENSE.txt", "license"),
        ("release.nfo", "doc"),
        ("RELEASE.NFO", "doc"),
        ("sub/Mistral-Nano.nfo", "doc"),
        ("checksums.sfv", "doc"),
        ("CHECKSUMS.SFV", "doc"),
        ("weights.md5", "doc"),
        ("WEIGHTS.MD5", "doc"),
        ("weights.sha1", "doc"),
        ("weights.sha256", "doc"),
        ("WEIGHTS.SHA256", "doc"),
        ("weights.sha512", "doc"),
        ("tokenizer.json.sha256", "doc"),
        ("vocab.md5", "doc"),
        ("LICENSE.nfo", "doc"),
        ("SHA256SUMS", "doc"),
        ("MD5SUMS", "doc"),
        ("SHA1SUMS", "doc"),
        ("SHA512SUMS", "doc"),
        ("sub/sha256sums", "doc"),
        ("SHA256SUMS.txt", "config"),
    ],
)
def test_allowed_filenames(path: str, expected_role: str) -> None:
    assert classify_file_role(path) == expected_role


@pytest.mark.parametrize(
    "blocked_path",
    [
        "pytorch_model.bin",
        "weights.pt",
        "weights.pth",
        "model.ckpt",
        "data.pkl",
        "model.h5",
        "arr.npy",
        "modeling.py",
        "run.sh",
        "lib.so",
        "payload.exe",
        "archive.zip",
        "custom.onnx",
        "unknown.dat",
        "other.model.v3",
        "tokenizer.model.v4",
        "weights.v3",
        ".st",
        "model.st.bak",
        "model.st.py",
        "model.st.zip",
        "model.st2",
        "model.rst",
        "model.list",
    ],
)
def test_blocked_filenames(blocked_path: str) -> None:
    with pytest.raises(SafetyError):
        classify_file_role(blocked_path)


def test_safetensors_validation() -> None:
    good = _make_safetensors(
        {
            "__metadata__": {"format": "pt"},
            "w": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
        },
        b"\x00" * 16,
    )
    assert validate_file_bytes("model.safetensors", good) == "weights"
    assert safetensors_header_needed_bytes(good[:8]) == len(good) - 16

    # Header > 25 MiB
    oversized = struct.pack("<Q", MAX_SAFETENSORS_HEADER + 1) + b"{}"
    with pytest.raises(SafetyError):
        validate_safetensors_header(oversized, len(oversized) + MAX_SAFETENSORS_HEADER + 100)

    # Offsets out of bounds
    oob = _make_safetensors(
        {"w": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}}, b"\x00" * 8
    )
    with pytest.raises(SafetyError):
        validate_safetensors_header(oob, len(oob))

    # Overlapping offsets
    overlap = _make_safetensors(
        {
            "a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
            "b": {"dtype": "F32", "shape": [2], "data_offsets": [4, 12]},
        },
        b"\x00" * 16,
    )
    with pytest.raises(SafetyError):
        validate_safetensors_header(overlap, len(overlap))

    # Length != shape * dtype
    bad_len = _make_safetensors(
        {"w": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 8]}}, b"\x00" * 16
    )
    with pytest.raises(SafetyError):
        validate_safetensors_header(bad_len, len(bad_len))

    # Gap between tensors and trailing unclaimed bytes (F11)
    gap = _make_safetensors(
        {
            "a": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "b": {"dtype": "F32", "shape": [1], "data_offsets": [8, 12]},
        },
        b"\x00" * 12,
    )
    with pytest.raises(SafetyError, match="non-contiguous"):
        validate_safetensors_header(gap, len(gap))

    trailing = _make_safetensors(
        {"a": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}, b"\x00" * 8
    )
    with pytest.raises(SafetyError, match="trailing"):
        validate_safetensors_header(trailing, len(trailing))


def test_gguf_validation() -> None:
    assert validate_gguf_header(_make_gguf(version=2), 40)["version"] == 2
    assert validate_gguf_header(_make_gguf(version=3), 40)["version"] == 3
    for bad in (
        b"GGML" + b"\x00" * 20,
        _make_gguf(version=1),
        _make_gguf(version=4),
        b"GGUF" + b"\x00" * 8,
    ):
        with pytest.raises(SafetyError):
            validate_gguf_header(bad, len(bad))


def test_protobuf_and_adversarial_tokenizer_models() -> None:
    good = _make_protobuf_sentencepiece()
    assert validate_file_bytes("tokenizer.model", good) == "tokenizer"
    assert validate_file_bytes("tokenizer.model.v3", good) == "tokenizer"
    assert validate_file_bytes("spiece.model", good) == "tokenizer"

    # Reject pickle, ZIP, and ELF disguised as tokenizer.model.v3
    with pytest.raises(SafetyError):
        validate_file_bytes("tokenizer.model.v3", pickle.dumps({"evil": 1}, protocol=4))
    with pytest.raises(SafetyError):
        validate_file_bytes("tokenizer.model.v3", _make_zip_bytes())
    with pytest.raises(SafetyError):
        validate_file_bytes("tokenizer.model.v3", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)

    # Reject pickle protocols 0..5 disguised as tokenizer.model
    for proto in range(6):
        pkl = pickle.dumps({"evil": [1, 2, 3]}, protocol=proto)
        with pytest.raises(SafetyError):
            validate_protobuf_model(pkl)

    # Reject protocol-0 GLOBAL opcode payload
    with pytest.raises(SafetyError):
        validate_protobuf_model(b"cos\nsystem\n(S'id'\ntR.")

    # Reject ZIP (PyTorch archive) disguised as tokenizer.model
    with pytest.raises(SafetyError):
        validate_protobuf_model(_make_zip_bytes())

    # Reject ELF executable disguised as tokenizer.model
    with pytest.raises(SafetyError):
        validate_protobuf_model(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)

    # Reject 0x4a pickle-in-protobuf polyglot (F11) and 0x8a 0x00 overlong-varint polyglot (G11)
    polyglot = b"\x4a\x21\x00\x00\x000cbuiltins\nlen\n(S'PWNED_POLYGLOT'\ntR."
    overlong_poly = b"\x8a\x00\x30" + b"cbuiltins\nlen\n(S'PWNED_OVERLONG_VARINT'\ntR." + b"x" * 7
    for bad_poly in (polyglot, overlong_poly):
        with pytest.raises(SafetyError):
            validate_file_bytes("tokenizer.model", bad_poly)
        with pytest.raises(SafetyError):
            validate_stream_header("tokenizer.model", bad_poly[:16], len(bad_poly) + 100)

    # Reject non-minimal overlong length varint inside valid tag 0x0a in BOTH full-file and streaming prefix paths (G11/P10)
    with pytest.raises(SafetyError):
        validate_protobuf_model(b"\x0a\x81\x00x")
    with pytest.raises(SafetyError):
        validate_stream_header("tokenizer.model", b"\x0a\x81\x00x", 1024)
    # Valid multi-byte minimal length varint in streaming prefix passes!
    validate_stream_header("tokenizer.model", b"\x0a\x80\x01" + b"a" * 16, 1024)

    # Reject truncated/invalid wire types or non-ModelProto top-level fields
    for bad in (
        b"",
        b"\x08",
        b"\x0a\x10short",
        b"\x0b\x00",
        b"\x00\x01",
        b"\x1a\x02hi",
        b"\x32\x02hi",
    ):
        with pytest.raises(SafetyError):
            validate_protobuf_model(bad)


def test_text_and_executable_sniffing() -> None:
    assert validate_file_bytes("config.json", b'{"model_type": "llama"}') == "config"
    assert validate_file_bytes("README.md", b"# Hello\nModel card.") == "doc"

    for payload in (
        b"\x7fELF\x02\x01\x01\x00",
        b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00",
        b"#!/bin/sh\necho pwn\n",
        _make_zip_bytes(),
        b"\xfe\xed\xfa\xcf\x00\x00\x00\x00",
    ):
        with pytest.raises(SafetyError):
            validate_file_bytes("README.md", payload)

    # Doc sidecar (.nfo / .sha256 / SHA256SUMS): strict UTF-8 & executable/binary checks apply
    assert validate_file_bytes("release.nfo", "Mistral Nano — UTF-8 notes\n".encode()) == "doc"
    assert validate_file_bytes("weights.sha256", b"0" * 64 + b"  model.safetensors\n") == "doc"
    assert validate_file_bytes("SHA256SUMS", b"0" * 64 + b"  model.safetensors\n") == "doc"
    for bad_nfo in (
        b"release\x00notes",
        _make_zip_bytes(),
        b"#!/bin/sh\necho pwn\n",
        b"\x80\x81\xffCP437-invalid-utf8",
    ):
        with pytest.raises(SafetyError):
            validate_file_bytes("release.nfo", bad_nfo)

    with pytest.raises(SafetyError):
        validate_file_bytes("config.json", b"{not valid json")

    # Stream header helper works on partial safetensors & gguf
    st = _make_safetensors(
        {"a": {"dtype": "F16", "shape": [4], "data_offsets": [0, 8]}}, b"\x00" * 8
    )
    validate_stream_header("model.safetensors", st[:-4], len(st))


def test_symlink_rejected_on_disk(tmp_path: Path) -> None:
    real = tmp_path / "real.json"
    real.write_text('{"ok": true}', encoding="utf-8")
    link = tmp_path / "config.json"
    link.symlink_to(real)

    assert validate_file_on_disk(tmp_path, "real.json") == "config"
    with pytest.raises(SafetyError, match="symlink"):
        validate_file_on_disk(tmp_path, "config.json")


def test_ssrf_filter() -> None:
    public_resolver = lambda host, port: ["93.184.216.34"]
    private_resolver = lambda host, port: ["10.0.0.5"]
    mixed_resolver = lambda host, port: ["93.184.216.34", "169.254.169.254"]
    loopback_resolver = lambda host, port: ["127.0.0.1"]

    assert (
        validate_url("https://example.com/file", resolver=public_resolver)
        == "https://example.com/file"
    )
    assert (
        validate_url("http://127.0.0.1:8080/ws/", allow_loopback=True)
        == "http://127.0.0.1:8080/ws/"
    )
    assert validate_url("http://[::1]:8080/ws/", allow_loopback=True) == "http://[::1]:8080/ws/"

    for bad_url in (
        "file:///etc/passwd",
        "gopher://example.com/",
        "https://user:pass@example.com/",
        "http://127.0.0.1/secret",
        "http://[::1]/secret",
        "http://[::ffff:127.0.0.1]/secret",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://localhost/admin",
    ):
        with pytest.raises(SSRFError):
            validate_url(bad_url, resolver=public_resolver)

    # Even with allow_loopback=True, private/metadata IPs stay blocked.
    with pytest.raises(SSRFError):
        validate_url("http://169.254.169.254/latest/meta-data/", allow_loopback=True)
    with pytest.raises(SSRFError):
        validate_url("http://10.0.0.1/", allow_loopback=True)

    # DNS rebinding / multi-record / private resolution blocked
    with pytest.raises(SSRFError):
        validate_url("https://internal.example/", resolver=private_resolver)
    with pytest.raises(SSRFError):
        validate_url("https://rebind.example/", resolver=mixed_resolver)
    with pytest.raises(SSRFError):
        validate_url("https://loop.example/", resolver=loopback_resolver)


def test_disallowed_file_never_opened_or_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G10: validate_file_on_disk rejects pytorch_model.bin before reading a single byte."""
    bad = tmp_path / "pytorch_model.bin"
    bad.write_bytes(b"huge-weights")
    reads: list[Path] = []
    orig_read_bytes = Path.read_bytes

    def _spy(self: Path) -> bytes:
        reads.append(self)
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _spy)
    with pytest.raises(SafetyError, match="blocked"):
        validate_file_on_disk(tmp_path, "pytorch_model.bin")
    assert reads == []


@pytest.mark.parametrize(
    "case",
    ["bdecode_int", "bdecode_len", "event_sig", "profile_rev", "nip05_user", "hf_fallback"],
)
def test_regex_rejects_trailing_newline(case: str) -> None:
    """G12: \\Z anchors reject trailing \\n everywhere."""
    from shardbee.constants import PROFILE_NATIVE
    from shardbee.names import NameResolver, ResolutionError
    from shardbee.nostr import Event, KeyPair, sign_event, verify_event
    from shardbee.store import Store
    from shardbee.torrent.profile import bdecode, profile_torrent_name

    if case == "bdecode_int":
        with pytest.raises(ValueError):
            bdecode(b"i1\ne")
    elif case == "bdecode_len":
        with pytest.raises(ValueError):
            bdecode(b"1\n:a")
    elif case == "event_sig":
        ev = sign_event(KeyPair.generate(), 1, "hi", [], created_at=10)
        assert verify_event(Event.from_dict({**ev.to_dict(), "sig": ev.sig + "\n"})) is False
    elif case == "profile_rev":
        with pytest.raises(ValueError):
            profile_torrent_name(PROFILE_NATIVE, revision="a" * 40 + "\n")
    elif case == "nip05_user":
        with Store(":memory:") as st, pytest.raises(ResolutionError):
            NameResolver(st, nip05_fetcher=lambda u, d: "0" * 64).resolve("alice\n@example.com/m")
    elif case == "hf_fallback":
        with Store(":memory:") as st, pytest.raises(ResolutionError):
            NameResolver(st).resolve("org/model\n")


def test_rel_path_bounds_and_safetensors_shape_bounds() -> None:
    """PR1 (#31/#37/#39/#40): path byte/segment/depth caps and checked safetensors shape product."""
    # Exact boundaries pass: 16 segments, 255-byte segment, 512-byte total path.
    assert len(validate_rel_path("/".join(["a"] * 16))) == 16
    assert validate_rel_path("a" * 255) == ["a" * 255]
    exact_512 = "/".join(["a" * 100, "b" * 100, "c" * 100, "d" * 100, "e" * 108])
    assert len(exact_512.encode("utf-8")) == 512
    validate_rel_path(exact_512)

    # Exceeding segment count, segment byte length, total UTF-8 byte length, or lone surrogate fails.
    for bad_path in (
        "/".join(["a"] * 17),
        "a" * 256,
        "a" * 255 + "/" + "b" * 255 + "/c",
        "\u00e9" * 128,  # 256 UTF-8 bytes in a single segment
        "\u00e9" * 100 + "/" + "\u00e9" * 100 + "/" + "\u00e9" * 56,  # 514 UTF-8 bytes
        "bad\ud800name.json",
    ):
        with pytest.raises(SafetyError):
            validate_rel_path(bad_path)

    # Safetensors: rank > 64, dim >= 2^63, and huge incremental products abort fast; zero dims allowed.
    for bad_shape, offsets in (
        ([1] * 65, [0, 4]),
        ([1 << 63], [0, 4]),
        ([1 << 63, 0], [0, 0]),
        ([1 << 62, 1 << 62], [0, 4]),
        ([2] * 60, [0, 4]),
        ([100, 0], [0, 4]),
        ([1], [0, 999]),
    ):
        raw = _make_safetensors(
            {"t": {"dtype": "F32", "shape": bad_shape, "data_offsets": offsets}},
            b"\x00" * 4,
        )
        with pytest.raises(SafetyError):
            validate_safetensors_header(raw, len(raw))

    # Zero-sized tensor with large valid dim (< 2^63) and [0, 0] offsets passes.
    zero_raw = _make_safetensors(
        {"z": {"dtype": "F32", "shape": [10**12, 0], "data_offsets": [0, 0]}}, b""
    )
    validate_safetensors_header(zero_raw, len(zero_raw))


def test_safetensors_st_alias_validation_and_bounded_disk_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert safety.SAFETENSORS_EXTENSIONS == (".safetensors", ".st")
    big = _make_safetensors(
        {
            "__metadata__": {"p": "x" * 70_000},
            "w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]},
        },
        b"\x00" * 16,
    )
    for name in ("model.st", "MODEL.ST"):
        assert validate_file_bytes(name, big) == "weights"
        validate_stream_header(name, big[:-8], len(big))
        (tmp_path / name).write_bytes(big)
        assert validate_file_on_disk(tmp_path, name) == "weights"
    for bad in (
        b"",
        b"\x01\x02\x03\x04",
        big[:100],
        struct.pack("<Q", 4) + b"{bad" + b"\x00" * 8,
        _make_safetensors(
            {"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}, b"\x00" * 8
        ),
        struct.pack("<Q", MAX_SAFETENSORS_HEADER + 1) + b"{}",
    ):
        with pytest.raises(SafetyError):
            validate_file_bytes("model.st", bad)

    tlen = 5 * 1024**3
    hdr = json.dumps(
        {
            "__metadata__": {"p": "x" * 70_000},
            "w": {"dtype": "U8", "shape": [tlen], "data_offsets": [0, tlen]},
        }
    ).encode()
    prefix, read_calls = struct.pack("<Q", len(hdr)) + hdr, []

    class _BoundedStFile(BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            assert size is not None and 0 <= size <= len(prefix)
            read_calls.append(size)
            return super().read(size)

    fake_stat = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=len(prefix) + tlen)
    for attr, fn in (
        ("fstat", lambda _fd: fake_stat),
        ("dup", lambda _fd: 999),
        ("lseek", lambda _fd, _off, _w: 0),
        ("close", lambda _fd: None),
        ("fdopen", lambda _fd, _mode: _BoundedStFile(prefix)),
    ):
        monkeypatch.setattr(os, attr, fn)
    assert validate_open_fd("weights/HUGE.ST", 123) == "weights"
    assert read_calls == [8, len(hdr)]


def test_pinned_runtime_packs_table_classification_bytes_and_bounded_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D1/D2/D3: exact pinned pack table, wrong-case/generic-gz/bare exclusions, bytes & bounded FD checks."""
    import hashlib

    assert len(safety.PINNED_RUNTIME_PACKS) == 41
    assert safety.PINNED_RUNTIME_PACKS["models/yue.tzf.gz"] == (
        39_728_127, "8e7cce5aed5c546930259bb7f0eb5073b72194c2a403775b5b30e00c32fec29e",
    )
    assert safety.PINNED_RUNTIME_PACKS["models/tinypar.tpar.gz"][0] == 714_826
    for exact in ("models/ar.tzf.gz", "models/yue.tzf.gz", "models/silero_vad.onnx.gz", "models/tinylid.bin.gz", "models/tinypar.tpar.gz"):
        assert safety.classify_file_role(exact) == "weights"
        for fn in (safety.classify_ext_v1_file_role, safety.classify_dataset_file_role):
            with pytest.raises(SafetyError):
                fn(exact)
    for bad in ("models/AR.tzf.gz", "MODELS/ar.tzf.gz", "ar.tzf.gz", "models/other.tzf.gz", "archive.gz", "models/tinylid.bin", "models/silero_vad.onnx", "models/tinypar.tpar", "../models/ar.tzf.gz"):
        with pytest.raises(SafetyError):
            safety.classify_file_role(bad)

    payload = b"\x1f\x8b\x08\x00" + bytes((i * 31) % 256 for i in range(140_000))
    sha, pack = hashlib.sha256(payload).hexdigest(), "models/ar.tzf.gz"
    monkeypatch.setattr(safety, "PINNED_RUNTIME_PACKS", {pack: (len(payload), sha)})
    assert validate_file_bytes(pack, payload) == "weights"
    for bad_data in (b"", payload[:-1], payload + b"\x00", payload[:-1] + bytes([payload[-1] ^ 1])):
        with pytest.raises(SafetyError):
            validate_file_bytes(pack, bad_data)
    for prefix in (payload[:64], payload):
        with pytest.raises(SafetyError):
            validate_stream_header(pack, prefix, len(payload))

    p = tmp_path / pack
    p.parent.mkdir(parents=True)
    p.write_bytes(payload)
    read_sizes, orig_fdopen = [], os.fdopen

    class _SpyReader:
        def __init__(self, inner: object) -> None: self._inner = inner
        def read(self, n: int = -1) -> bytes:
            assert 0 < n <= safety.PINNED_PACK_CHUNK_BYTES
            d = self._inner.read(n)  # type: ignore[attr-defined]
            read_sizes.append(len(d))
            return d
        def __enter__(self) -> object: return self
        def __exit__(self, *a: object) -> None: self._inner.close()  # type: ignore[attr-defined]

    monkeypatch.setattr(os, "fdopen", lambda fd, mode="r", *a, **kw: _SpyReader(orig_fdopen(fd, mode, *a, **kw)))
    assert validate_file_on_disk(tmp_path, pack) == "weights"
    assert len(read_sizes) >= 3 and sum(read_sizes) == len(payload)
    for wrong_bytes, zero_reads in ((b"", True), (payload[:-1], True), (payload + b"x", True), (payload[:-1] + bytes([payload[-1] ^ 0xFF]), False)):
        p.write_bytes(wrong_bytes)
        read_sizes.clear()
        with pytest.raises(SafetyError):
            validate_file_on_disk(tmp_path, pack)
        assert (read_sizes == []) is zero_reads

    assert safety.verify_pinned_pack_lfs_metadata(pack, {"size": len(payload), "sha256": sha}) == (len(payload), sha)
    for bad_lfs in (None, {}, {"size": len(payload)}, {"size": len(payload) - 1, "sha256": sha}, {"size": len(payload), "sha256": "0" * 64}, {"size": len(payload), "sha256": sha, "oid": "0" * 64}):
        with pytest.raises(SafetyError):
            safety.verify_pinned_pack_lfs_metadata(pack, bad_lfs)
