"""M4 Step 3 tests: external roles, per-file BEP 9 unpadded streaming, and D7 layer filter."""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from shardbee.bounty.probe import fetch_v2_piece_layers
from shardbee.bounty.proof import eligible_piece_ranges, resolve_regular_file
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_OF_CANONICAL
from shardbee.engine import (
    LibtorrentEngine,
    SessionConfig,
    add_manifest_torrent,
    manifest_file_priorities,
)
from shardbee.manifest import make_torrent_file_entry
from shardbee.proxy.stream import VerifiedStreamer, verify_v2_piece
from shardbee.store import Store
from shardbee.torrent.of_canonical import build_of_torrent
from shardbee.torrent.profile import bdecode, bencode, file_has_v1_pad, parse_torrent


def _make_safetensors(n_bytes: int, seed: int = 5) -> bytes:
    data = bytes((i * seed + 7) % 256 for i in range(n_bytes))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(data)], "data_offsets": [0, len(data)]}}
    ).encode("utf-8")
    return struct.pack("<Q", len(hdr)) + hdr + data


def _make_of_manifest_and_torrent(
    root: Path, *, repo: str = "acme/of-test", commit: str = "a" * 40, plen: int = 32768
) -> tuple[dict[str, Any], bytes, dict[str, bytes]]:
    root.mkdir(parents=True, exist_ok=True)
    # Multi-piece earlier safe file (padded), multi-piece unsafe file (priority 0),
    # and multi-piece final safe file (UNPADDED under of-canonical-1!).
    safe_a = _make_safetensors(plen + 5000, seed=11)  # 2 pieces, padded
    unsafe_bin = b"\x80\x04\x95" + bytes((i * 13) % 256 for i in range(plen + 7000))
    # Final file: > 1 piece, unaligned, valid JSON!
    pad_txt = "x" * (plen + 4321)
    safe_final = json.dumps({"vocab": pad_txt}).encode("utf-8")
    files = {
        "a_model.safetensors": safe_a,
        "pytorch_model.bin": unsafe_bin,
        "z_tokenizer.json": safe_final,
    }
    for rel, content in files.items():
        (root / rel).write_bytes(content)
    built = build_of_torrent(
        root,
        [],
        repo=repo,
        revision=commit,
        plen=plen,
        web_seeds=["https://openface.co/ws/model/acme/of-test/"],
    )
    safe_paths = ("a_model.safetensors", "z_tokenizer.json")
    body: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
        "files": [
            {
                "path": p,
                "size": built.file_sizes[p],
                "sha256": built.file_hashes[p],
                "pieces_root": built.file_roots[p],
                "role": "weights" if p.endswith(".safetensors") else "tokenizer",
            }
            for p in safe_paths
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_OF_CANONICAL,
                "role": "of",
                "file_map": {p: p for p in safe_paths},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": ["https://should-be-ignored.example/ws/"],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    return body, built.raw, files


@pytest.mark.timeout(20)
def test_role_of_engine_priorities_ignores_url_list_and_proof_file_map(tmp_path: Path) -> None:
    """External role='of' gets priority 0 on unsafe/unlisted files, ignores torrent url-list, and works in proof.py."""
    body, raw, _ = _make_of_manifest_and_torrent(tmp_path / "src")
    meta = parse_torrent(raw)
    assert meta.url_list == ("https://openface.co/ws/model/acme/of-test/",)
    assert file_has_v1_pad(meta, "a_model.safetensors") is True
    assert file_has_v1_pad(meta, "pytorch_model.bin") is True
    assert file_has_v1_pad(meta, "z_tokenizer.json") is False

    prios = manifest_file_priorities(meta, body)
    by_path = {f.path: prios[i] for i, f in enumerate(meta.files) if not f.is_pad}
    assert by_path == {"a_model.safetensors": 4, "pytorch_model.bin": 0, "z_tokenizer.json": 4}

    with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
        key = add_manifest_torrent(eng, body, raw, tmp_path / "dl")
        # Both torrent's openface.co url-list and manifest web_seeds are ignored for external role='of'.
        assert eng.get_url_seeds(key) == []
        eng_prios = eng.get_file_priorities(key)
        eng_by_path = {f.path: eng_prios[i] for i, f in enumerate(meta.files) if not f.is_pad}
        assert eng_by_path == by_path

    # proof.py eligible ranges include only manifest safe files, never pytorch_model.bin.
    ranges, _ = eligible_piece_ranges(meta, body)
    assert [r[2] for r in ranges] == ["a_model.safetensors", "z_tokenizer.json"]
    tf, tor_p = resolve_regular_file(meta, body, "z_tokenizer.json")
    assert tor_p == "z_tokenizer.json" and tf.path == "z_tokenizer.json"


@pytest.mark.timeout(20)
def test_bep9_streaming_of_padded_and_unpadded_final_file(tmp_path: Path) -> None:
    """BEP 9 v1 fallback verifies both padded earlier files and unpadded final file (of-canonical-1)."""
    body, raw, files = _make_of_manifest_and_torrent(tmp_path / "src")
    # Strip top-level piece layers to simulate BEP 9 info-only metadata!
    doc = bdecode(raw)
    doc.pop(b"piece layers", None)
    bep9_meta = replace(parse_torrent(bencode(doc)), bep9_v1_fallback=True)
    assert bep9_meta.piece_layers == {}

    plen = bep9_meta.piece_length
    # Direct verify_v2_piece check on the final partial piece of the unpadded final file.
    tf_last = bep9_meta.file_by_path("z_tokenizer.json")
    assert tf_last is not None
    last_data = files["z_tokenizer.json"]
    tail_idx = len(last_data) // plen
    tail_piece = last_data[tail_idx * plen :]
    assert 0 < len(tail_piece) < plen
    # Must pass with padded_v1=False (file_has_v1_pad is False), and FAIL if wrongly padded!
    verify_v2_piece(
        tail_piece,
        tail_idx,
        len(last_data),
        plen,
        tf_last.pieces_root,
        {},
        allow_v1_fallback=True,
        v1_pieces=bep9_meta.v1_pieces,
        file_piece_offset=tf_last.piece_offset // plen,
        padded_v1=file_has_v1_pad(bep9_meta, tf_last),
    )
    with pytest.raises(ValueError, match="v1 piece hash"):
        verify_v2_piece(
            tail_piece,
            tail_idx,
            len(last_data),
            plen,
            tf_last.pieces_root,
            {},
            allow_v1_fallback=True,
            v1_pieces=bep9_meta.v1_pieces,
            file_piece_offset=tf_last.piece_offset // plen,
            padded_v1=True,
        )

    # Full VerifiedStreamer._read_verified_piece over EVERY piece of BOTH padded earlier file and unpadded final file!
    async def _run() -> None:
        with Store(":memory:") as st:
            streamer = VerifiedStreamer(store=st)

            async def _reader(_k: str, tpath: str, off: int, length: int, _timeout: float) -> bytes:
                return files[tpath][off : off + length]

            for rel in ("a_model.safetensors", "z_tokenizer.json"):
                content = files[rel]
                n_pieces = -(-len(content) // plen)
                reassembled = bytearray()
                for pi in range(n_pieces):
                    chunk = await streamer._read_verified_piece(
                        _reader, bep9_meta.btmh, rel, pi, len(content), bep9_meta, 5.0
                    )
                    reassembled.extend(chunk)
                assert bytes(reassembled) == content
                assert hashlib.sha256(reassembled).hexdigest() == next(
                    f["sha256"] for f in body["files"] if f["path"] == rel
                )

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_fetch_v2_piece_layers_filters_to_manifest_files_only(tmp_path: Path) -> None:
    """D7: fetch_v2_piece_layers sends HASH_REQUEST only for manifest files, never unsafe ones."""
    body, raw, _ = _make_of_manifest_and_torrent(tmp_path / "src")
    full_meta = parse_torrent(raw)
    doc = bdecode(raw)
    doc.pop(b"piece layers", None)
    bep9_meta = parse_torrent(bencode(doc))

    safe_roots = {
        full_meta.file_by_path("a_model.safetensors").pieces_root,  # type: ignore[union-attr]
        full_meta.file_by_path("z_tokenizer.json").pieces_root,  # type: ignore[union-attr]
    }
    unsafe_root = full_meta.file_by_path("pytorch_model.bin").pieces_root  # type: ignore[union-attr]
    requested_roots: list[bytes] = []

    async def _run() -> None:
        async def _handle_peer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                hs = await reader.readexactly(68)
                writer.write(
                    b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x10"
                    + hs[28:48]
                    + b"-LT2130-fakepeer1234"
                )
                await writer.drain()
                while True:
                    hdr = await reader.readexactly(4)
                    mlen = struct.unpack("!I", hdr)[0]
                    if mlen == 0:
                        continue
                    msg = await reader.readexactly(mlen)
                    if msg[0] == 21 and len(msg) >= 49:
                        root, base_layer, idx, length, proof_layers = struct.unpack(
                            "!32sIIII", msg[1:49]
                        )
                        requested_roots.append(root)
                        layer = full_meta.piece_layers.get(root)
                        if layer is not None:
                            hashes = layer[idx * 32 : (idx + length) * 32]
                            resp = (
                                struct.pack(
                                    "!B32sIIII", 22, root, base_layer, idx, length, proof_layers
                                )
                                + hashes
                            )
                        else:
                            resp = struct.pack(
                                "!B32sIIII", 23, root, base_layer, idx, length, proof_layers
                            )
                        writer.write(struct.pack("!I", len(resp)) + resp)
                        await writer.drain()
            except (asyncio.IncompleteReadError, OSError):
                pass
            finally:
                writer.close()

        srv = await asyncio.start_server(_handle_peer, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            with pytest.raises(TypeError):
                await fetch_v2_piece_layers(f"127.0.0.1:{port}", bep9_meta)  # type: ignore[call-arg]
            got = await fetch_v2_piece_layers(
                f"127.0.0.1:{port}", bep9_meta, manifest_body=body, allow_loopback=True
            )
            assert set(got) == safe_roots
            for r in safe_roots:
                assert got[r] == full_meta.piece_layers[r]
            assert set(requested_roots) == safe_roots
            assert unsafe_root not in requested_roots
        finally:
            srv.close()
            await srv.wait_closed()

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_stealth_non_enrolled_daemon_uses_libtorrent_default_peer_fingerprint(
    tmp_path: Path,
) -> None:
    """D10: non-enrolled daemons use libtorrent's default peer fingerprint; '-SB01-' ONLY while enrolled."""
    from shardbee.bounty.events import derive_peer_id
    from shardbee.bounty.probe import probe_bt_block
    from shardbee.constants import get_paths
    from shardbee.daemon import Daemon, DaemonConfig
    from shardbee.engine import default_peer_fingerprint
    from shardbee.nostr import KeyPair

    body, raw, files = _make_of_manifest_and_torrent(tmp_path / "src")
    meta = parse_torrent(raw)
    seeder_kp = KeyPair.generate()
    paths = get_paths(tmp_path / "stealth_home")
    lt_pfx = default_peer_fingerprint().encode("ascii")
    assert lt_pfx.startswith(b"-LT")

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(cfg) as d:
            seed_root = paths.torrents_dir / meta.btmh
            model_dir = seed_root / meta.name
            model_dir.mkdir(parents=True)
            for rel in ("a_model.safetensors", "z_tokenizer.json"):
                (model_dir / rel).write_bytes(files[rel])
            key, _, _ = await d.ensure_torrent(
                seeder_kp.pubkey_hex,
                body["repo"],
                body,
                torrent_bytes=raw,
                save_path=seed_root,
                pin=True,
            )
            await d.engine.wait_complete(key, timeout=15.0)
            assert not (paths.data_dir / "peer_id.txt").exists()

            # Non-enrolled daemon MUST advertise stock libtorrent fingerprint, never '-SB01-'.
            pr_default = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="z_tokenizer.json",
                block_index=0,
                timeout=5.0,
                allow_loopback=True,
            )
            assert pr_default.ok
            raw_pid0 = bytes.fromhex(pr_default.peer_id)
            assert raw_pid0.startswith(lt_pfx) and not raw_pid0.startswith(b"-SB")

            # Enrolled daemon advertises '-SB01-<pubkey[:14]>'.
            d.activate_bounty_peer_id(seeder_kp.pubkey_hex)
            pr_enrol = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="z_tokenizer.json",
                block_index=0,
                expected_peer_id=derive_peer_id(seeder_kp.pubkey_hex),
                timeout=5.0,
                allow_loopback=True,
            )
            assert pr_enrol.ok and bytes.fromhex(pr_enrol.peer_id).startswith(b"-SB01-")

            # After enrollment expires, reconcile restores stock libtorrent fingerprint.
            d.reconcile_bounty_enrolments()
            pr_after = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="z_tokenizer.json",
                block_index=0,
                timeout=5.0,
                allow_loopback=True,
            )
            assert pr_after.ok
            raw_pid2 = bytes.fromhex(pr_after.peer_id)
            assert raw_pid2.startswith(lt_pfx) and not raw_pid2.startswith(b"-SB")

    asyncio.run(_run())
