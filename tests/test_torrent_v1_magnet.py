"""M9 Step 2 tests: pure-Python BitTorrent v1 .torrent parser, piece overlap check, and magnet parser."""

from __future__ import annotations

import base64
import hashlib
import io
from pathlib import Path

import pytest

from shardbee import safety
from shardbee.catalog.downloads import build_magnet_uri
from shardbee.torrent.magnet import normalize_btih, parse_magnet_uri
from shardbee.torrent.profile import (
    bdecode,
    bdecode_with_info_span,
    bencode,
    finalize_hybrid_torrent,
    hash_sources_once,
    parse_torrent,
)
from shardbee.torrent.v1 import check_v1_partial_selection, parse_v1_torrent


def _make_v1_torrent(
    *,
    name: str = "Mistral-Small-3",
    files: list[tuple[list[str], bytes, bytes]] | None = None,
    single_data: bytes | None = None,
    piece_length: int = 16384,
    trackers: list[str] | None = None,
    extra_info: dict[bytes, object] | None = None,
    extra_doc: dict[bytes, object] | None = None,
) -> tuple[bytes, str]:
    info: dict[bytes, object] = {b"name": name.encode("utf-8"), b"piece length": piece_length}
    stream = bytearray()
    if single_data is not None:
        info[b"length"] = len(single_data)
        stream.extend(single_data)
    else:
        assert files is not None
        entries = []
        for parts, data, attr in files:
            ent: dict[bytes, object] = {
                b"length": len(data),
                b"path": [p.encode("utf-8") for p in parts],
            }
            if attr:
                ent[b"attr"] = attr
            entries.append(ent)
            stream.extend(data)
        info[b"files"] = entries

    pieces = b"".join(
        hashlib.sha1(bytes(stream[i : i + piece_length])).digest()
        for i in range(0, len(stream), piece_length)
    )
    info[b"pieces"] = pieces
    if extra_info:
        info.update(extra_info)

    doc: dict[bytes, object] = {b"info": info}
    if trackers:
        doc[b"announce"] = trackers[0].encode("utf-8")
        doc[b"announce-list"] = [[t.encode("utf-8")] for t in trackers]
    if extra_doc:
        doc.update(extra_doc)

    raw = bencode(doc)
    btih = hashlib.sha1(bencode(info)).hexdigest()
    return raw, btih


def test_bdecode_bounded_and_hybrid_parser_unchanged() -> None:
    raw_v1, _ = _make_v1_torrent(name="model.gguf", single_data=b"GGUF" + b"\x00" * 64)
    doc, info_span = bdecode_with_info_span(raw_v1, max_bytes=len(raw_v1))
    assert isinstance(doc, dict) and info_span is not None
    assert bdecode(raw_v1, max_bytes=len(raw_v1)) == doc
    with pytest.raises(ValueError, match="out of bounds"):
        bdecode(raw_v1, max_bytes=len(raw_v1) - 1)
    # Hybrid parse_torrent MUST still reject pure v1 torrents
    with pytest.raises(ValueError, match="v2/hybrid"):
        parse_torrent(raw_v1)


def test_parse_v1_single_and_multi_file_and_openface_tracker_strip() -> None:
    raw_sf, btih_sf = _make_v1_torrent(
        name="qwen-35b.gguf",
        single_data=b"GGUF" + b"\x00" * 100,
        trackers=[
            "https://tracker.shardbee.com/announce",
            "https://tracker.openface.co/announce",
            "https://academictorrents.com/announce.php",
        ],
    )
    meta_sf = parse_v1_torrent(raw_sf, expected_btih=btih_sf)
    assert meta_sf.btih == btih_sf
    assert meta_sf.is_single_file is True
    assert meta_sf.total_bytes == 104
    assert meta_sf.num_pieces == 1
    assert meta_sf.all_safe is True
    assert meta_sf.manifest_files() == [{"path": "qwen-35b.gguf", "size": 104, "role": "weights"}]
    assert meta_sf.trackers == (
        "https://tracker.shardbee.com/announce",
        "https://academictorrents.com/announce.php",
    )

    raw_mf, btih_mf = _make_v1_torrent(
        name="Mistral-Small-3",
        files=[
            (["tokenizer.model.v3"], b"proto", b""),
            (["consolidated.safetensors"], b"w" * 20000, b""),
            (["params.json"], b"{}", b""),
        ],
        piece_length=16384,
    )
    meta_mf = parse_v1_torrent(raw_mf, expected_btih=btih_mf)
    assert meta_mf.btih == btih_mf
    assert meta_mf.is_single_file is False
    assert meta_mf.total_bytes == 20007
    assert meta_mf.num_pieces == 2
    assert [f["path"] for f in meta_mf.manifest_files()] == [
        "consolidated.safetensors",
        "params.json",
        "tokenizer.model.v3",
    ]
    assert [f["role"] for f in meta_mf.manifest_files()] == ["weights", "config", "tokenizer"]


def test_parse_v1_rejections() -> None:
    # 1. Hybrid v1+v2 torrent rejected
    hashed = hash_sources_once([(["config.json"], lambda: io.BytesIO(b"{}"))], 16384)
    hybrid_raw, _, _, _ = finalize_hybrid_torrent("hyb", hashed, [])
    with pytest.raises(ValueError, match="v2 or hybrid"):
        parse_v1_torrent(hybrid_raw)

    # 2. Private torrent rejected
    priv_raw, _ = _make_v1_torrent(name="m.gguf", single_data=b"abc", extra_info={b"private": 1})
    with pytest.raises(ValueError, match="private"):
        parse_v1_torrent(priv_raw)

    # 3. Symlink & executable attr rejected
    sym_raw, _ = _make_v1_torrent(
        files=[(["config.json"], b"{}", b"l")],
    )
    with pytest.raises(ValueError, match="symlink|executable"):
        parse_v1_torrent(sym_raw)

    sym_path_raw, _ = _make_v1_torrent(
        name="m.gguf", single_data=b"abc", extra_info={b"symlink path": [b"other"]}
    )
    with pytest.raises(ValueError, match="symlink"):
        parse_v1_torrent(sym_path_raw)

    # 4. Bad pieces table length rejected
    bad_p_raw, _ = _make_v1_torrent(
        name="m.gguf", single_data=b"a" * 20000, extra_info={b"pieces": b"\x00" * 20}
    )
    with pytest.raises(ValueError, match="pieces length"):
        parse_v1_torrent(bad_p_raw)

    # 5. Unsafe .pth pickle file rejected when require_all_safe=True
    pth_raw, pth_btih = _make_v1_torrent(
        name="mixtral-8x7b",
        files=[
            (["consolidated.00.pth"], b"pickle", b""),
            (["params.json"], b"{}", b""),
        ],
    )
    with pytest.raises(safety.SafetyError, match="unsafe files"):
        parse_v1_torrent(pth_raw, require_all_safe=True)
    # Inspectable with require_all_safe=False so caller sees exact unsafe_files
    meta_pth = parse_v1_torrent(pth_raw, expected_btih=pth_btih, require_all_safe=False)
    assert meta_pth.unsafe_files == ("consolidated.00.pth",)
    assert meta_pth.all_safe is False

    # 6. Infohash mismatch rejected
    with pytest.raises(ValueError, match="infohash mismatch"):
        parse_v1_torrent(pth_raw, expected_btih="0" * 40, require_all_safe=False)


def test_v1_piece_boundary_overlap_check() -> None:
    # Unpadded adjacent safe + unsafe file in same 16 KiB piece -> REJECTED!
    overlap_raw, _ = _make_v1_torrent(
        name="mixed-unpadded",
        files=[
            (["config.json"], b"{" + b" " * 98 + b"}", b""),
            (["evil.pth"], b"P" * 100, b""),
        ],
        piece_length=16384,
    )
    meta_ov = parse_v1_torrent(overlap_raw, require_all_safe=False)
    with pytest.raises(safety.SafetyError, match="piece-boundary overlap"):
        check_v1_partial_selection(meta_ov)

    # BEP 47 pad file separates safe file from unsafe file -> ALLOWED!
    padded_raw, _ = _make_v1_torrent(
        name="mixed-padded",
        files=[
            (["config.json"], b"{" + b" " * 98 + b"}", b""),
            ([".pad", "16284"], b"\x00" * (16384 - 100), b"p"),
            (["evil.pth"], b"P" * 100, b""),
        ],
        piece_length=16384,
    )
    meta_pad = parse_v1_torrent(padded_raw, require_all_safe=False)
    assert check_v1_partial_selection(meta_pad) == ("config.json",)

    # Exact piece-aligned safe file followed by unsafe file -> ALLOWED!
    aligned_raw, _ = _make_v1_torrent(
        name="mixed-aligned",
        files=[
            (["model.safetensors"], b"S" * 16384, b""),
            (["evil.pth"], b"P" * 100, b""),
        ],
        piece_length=16384,
    )
    meta_al = parse_v1_torrent(aligned_raw, require_all_safe=False)
    assert check_v1_partial_selection(meta_al) == ("model.safetensors",)


def test_magnet_parser_hex_base32_mixed_and_openface_strip() -> None:
    raw_hash = bytes.fromhex("7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b")
    hex_hash = raw_hash.hex()
    b32_hash = base64.b32encode(raw_hash).decode("ascii")
    assert len(b32_hash) == 32
    assert normalize_btih(hex_hash.upper()) == hex_hash
    assert normalize_btih(b32_hash.lower()) == hex_hash

    uri = (
        f"magnet:?xt=urn:btih:{b32_hash}"
        "&dn=Mistral-Small-3"
        "&tr=https%3A%2F%2Ftracker.openface.co%2Fannounce"
        "&tr=https%3A%2F%2Ftracker.shardbee.com%2Fannounce"
        "&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce"
        "&ws=https%3A%2F%2Fopenface.co%2Ffiles%2F"
        "&ws=https%3A%2F%2Fcdn.example.org%2Ffiles%2F"
    )
    parsed = parse_magnet_uri(uri, allow_v2=False, reject_mixed=True)
    assert parsed.btih == hex_hash
    assert parsed.btmh is None
    assert parsed.display_name == "Mistral-Small-3"
    assert parsed.trackers == (
        "https://tracker.shardbee.com/announce",
        "udp://tracker.opentrackr.org:1337/announce",
    )
    assert parsed.web_seeds == ("https://cdn.example.org/files/",)

    # Mixed btih+btmh rejected cleanly when reject_mixed=True
    mixed = f"magnet:?xt=urn:btih:{hex_hash}&xt=urn:btmh:1220{'b' * 64}&dn=Hybrid"
    parsed_mix = parse_magnet_uri(mixed)
    assert parsed_mix.is_mixed is True
    assert parsed_mix.btmh == "b" * 64
    with pytest.raises(ValueError, match="mixed btih\\+btmh"):
        parse_magnet_uri(mixed, reject_mixed=True)

    # Pure v2 rejected when allow_v2=False
    v2_only = f"magnet:?xt=urn:btmh:1220{'c' * 64}"
    with pytest.raises(ValueError, match="BitTorrent v2"):
        parse_magnet_uri(v2_only, allow_v2=False)

    # build_magnet_uri supports btmh=None for v1-only magnets and preserves hybrid behavior
    v1_mag = build_magnet_uri(
        hex_hash, None, "mistralai/Mistral-Small-3", ["https://tracker.shardbee.com/announce"]
    )
    assert v1_mag is not None
    assert v1_mag.startswith(f"magnet:?xt=urn:btih:{hex_hash}&dn=")
    assert "btmh" not in v1_mag
    assert build_magnet_uri(hex_hash, "not-64-hex", "m") is None


def test_v1_parser_rejects_mismatched_utf8_name_and_path() -> None:
    payload = b"GGUF" + b"\x00" * 64
    piece_hash = hashlib.sha1(payload).digest()

    # Single-file: name="model.gguf" disguised with name.utf-8="model.pth" MUST fail!
    single_bad = bencode(
        {
            b"info": {
                b"name": b"model.gguf",
                b"name.utf-8": b"model.pth",
                b"piece length": 16384,
                b"length": len(payload),
                b"pieces": piece_hash,
            }
        }
    )
    with pytest.raises(ValueError, match="mismatched info.name.utf-8"):
        parse_v1_torrent(single_bad)

    # Multi-file: path=["model.gguf"] disguised with path.utf-8=["model.pth"] MUST fail!
    multi_bad = bencode(
        {
            b"info": {
                b"name": b"safe-dir",
                b"piece length": 16384,
                b"pieces": piece_hash,
                b"files": [
                    {
                        b"length": len(payload),
                        b"path": [b"model.gguf"],
                        b"path.utf-8": [b"model.pth"],
                    }
                ],
            }
        }
    )
    with pytest.raises(ValueError, match="mismatched file path.utf-8"):
        parse_v1_torrent(multi_bad)

    # Matching name.utf-8 and path.utf-8 pass cleanly
    multi_ok = bencode(
        {
            b"info": {
                b"name": b"safe-dir",
                b"name.utf-8": b"safe-dir",
                b"piece length": 16384,
                b"pieces": piece_hash,
                b"files": [
                    {
                        b"length": len(payload),
                        b"path": [b"model.gguf"],
                        b"path.utf-8": [b"model.gguf"],
                    }
                ],
            }
        }
    )
    meta = parse_v1_torrent(multi_ok)
    assert [f.path for f in meta.regular_files] == ["model.gguf"]


def test_v1_parser_rejects_excessive_path_segments_and_bytes() -> None:
    """PR1 (#44): flat v1 path lists must be bounded before joining or prefix validation."""
    payload = b"GGUF" + b"\x00" * 64
    piece_hash = hashlib.sha1(payload).digest()

    for bad_parts in (
        [b"a"] * 16 + [b"model.gguf"],  # 17 segments (> 16)
        [b"a" * 256],  # single segment > 255 bytes
        [b"a" * 200, b"b" * 200, b"c" * 120],  # > 512 UTF-8 bytes total
    ):
        raw = bencode(
            {
                b"info": {
                    b"name": b"safe-dir",
                    b"piece length": 16384,
                    b"pieces": piece_hash,
                    b"files": [{b"length": len(payload), b"path": bad_parts}],
                }
            }
        )
        with pytest.raises(ValueError, match="exceeds"):
            parse_v1_torrent(raw)


def test_mistral_shaped_v1_torrent_with_nfo_and_sha256_verifies_and_rejects_role_tamper() -> None:
    """Synthetic Mistral-shaped v1 torrent (4 safetensors + .nfo + .sha256): unchanged btih, safe, manifest verifies, role tamper fails."""
    import copy

    from shardbee.constants import KIND_MANIFEST
    from shardbee.manifest import (
        ManifestError,
        build_ext_v1_manifest,
        jcs_canonicalize,
        verify_manifest_event,
    )
    from shardbee.nostr.event import sign_event
    from shardbee.nostr.keys import KeyPair

    raw, btih = _make_v1_torrent(
        name="Mistral-Nano-Synth",
        files=[
            (["model-00001-of-00004.safetensors"], b"S" * 4096, b""),
            (["model-00002-of-00004.safetensors"], b"S" * 4096, b""),
            (["model-00003-of-00004.safetensors"], b"S" * 4096, b""),
            (["model-00004-of-00004.safetensors"], b"S" * 4096, b""),
            (["release.nfo"], b"Mistral release notes (UTF-8)\n", b""),
            (
                ["model.safetensors.sha256"],
                b"0" * 64 + b"  model-00001-of-00004.safetensors\n",
                b"",
            ),
        ],
        trackers=["https://tracker.shardbee.com/announce"],
    )
    meta = parse_v1_torrent(raw, expected_btih=btih, require_all_safe=True)
    assert meta.btih == btih
    assert meta.all_safe is True
    mfiles = meta.manifest_files()
    assert len(mfiles) == 6
    by_path = {f["path"]: f["role"] for f in mfiles}
    assert by_path["release.nfo"] == "doc"
    assert by_path["model.safetensors.sha256"] == "doc"
    assert all(by_path[f"model-0000{i}-of-00004.safetensors"] == "weights" for i in range(1, 5))

    kp = KeyPair.generate()
    ev, body = build_ext_v1_manifest(
        kp,
        repo="mistralai/Mistral-Nano-Synth",
        btih=btih,
        license_spdx="MiSTRAL 5 MEOW",
        files=mfiles,
        trackers=["https://tracker.shardbee.com/announce"],
        created_at=1_760_000_000,
    )
    verified = verify_manifest_event(ev, torrent_bytes=raw, expected_pubkey=kp.pubkey_hex)
    assert verified["license"] == "MiSTRAL 5 MEOW"
    assert verified["revision"] == btih

    # Tampered role on .nfo rejected by verify_manifest_event
    tampered = copy.deepcopy(body)
    for f in tampered["files"]:
        if f["path"] == "release.nfo":
            f["role"] = "config"
    ev_bad = sign_event(
        kp, KIND_MANIFEST, jcs_canonicalize(tampered), ev.tags, created_at=ev.created_at
    )
    with pytest.raises(ManifestError, match="role mismatch"):
        verify_manifest_event(ev_bad)


def test_pinned_runtime_packs_rejected_on_all_external_v1_registry_magnet_and_nip35_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D1/D3: single/multi v1, has_safe_weights, NIP-35, Academic Torrents, official registry, magnet stay closed."""
    import asyncio
    import json

    from shardbee.constants import KIND_NIP35_TORRENT
    from shardbee.crawler.policy import has_safe_weights
    from shardbee.crawler.registry import load_official_registry
    from shardbee.crawler.sources import academictorrents as at_src
    from shardbee.crawler.sources.nostr35 import parse_nip35_event
    from shardbee.importer_magnet import import_magnet
    from shardbee.nostr.event import sign_event
    from shardbee.nostr.keys import KeyPair

    pack, payload = "models/ar.tzf.gz", b"\x1f\x8b\x08\x00" + b"Z" * 128
    sha = hashlib.sha256(payload).hexdigest()
    monkeypatch.setattr(safety, "PINNED_RUNTIME_PACKS", {pack: (len(payload), sha), "ar.tzf.gz": (len(payload), sha)})
    raw_sf, btih_sf = _make_v1_torrent(name="ar.tzf.gz", single_data=payload)
    raw_mf, btih_mf = _make_v1_torrent(name="TinyASR", files=[(["models", "ar.tzf.gz"], payload, b"")])
    for raw_t, btih in ((raw_sf, btih_sf), (raw_mf, btih_mf)):
        with pytest.raises(safety.SafetyError):
            parse_v1_torrent(raw_t, expected_btih=btih, require_all_safe=True)
    assert not has_safe_weights([{"path": pack, "size": len(payload), "role": "weights"}])
    assert at_src.evaluate_academictorrents_torrent(at_src.AcademicTorrentsItem(btih_mf, "TinyASR weights", "Dataset", "model", "MIT", ""), raw_mf) is None
    ev_n35 = sign_event(KeyPair.generate(), KIND_NIP35_TORRENT, "TinyASR weights", [["x", btih_mf], ["title", "TinyASR"], ["file", pack, str(len(payload))]], created_at=1_760_000_000)
    assert parse_nip35_event(ev_n35, own_pubkey="0" * 64) is None
    reg_file = tmp_path / "official_registry.json"
    reg_file.write_text(json.dumps({"entries": [{"btih": btih_mf, "creator": "org", "repo": "org/tinyasr", "license": "MIT", "trackers": [], "files": [{"path": pack, "size": len(payload)}]}]}), encoding="utf-8")
    with pytest.raises(safety.SafetyError):
        load_official_registry(reg_file)
    tor_path = tmp_path / "tiny.torrent"
    tor_path.write_bytes(raw_mf)
    with pytest.raises(safety.SafetyError):
        asyncio.run(import_magnet(f"magnet:?xt=urn:btih:{btih_mf}", repo="org/tinyasr", license_spdx="MIT", torrent_file=tor_path, dry_run=True))
