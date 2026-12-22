"""M4.5 Step 7 (D8) E2E proof: complementary partial RO seeders serving clean clients over real libtorrent (PF mapped + OF caution_pickle unpadded tail) across restart with wire sniffers & real HF client."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from shardbee import safety
from shardbee.adopt import adopt_hf_cache
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_PF_HYBRID, get_paths
from shardbee.daemon import Daemon
from shardbee.manifest import build_manifest_event, build_refs_event, make_torrent_file_entry
from shardbee.nostr import KeyPair
from shardbee.pull import PullResult, pull_to_hf_cache
from shardbee.torrent.profile import build_profile_torrent, file_has_v1_pad, parse_torrent
from tests.fakes.partial_helpers import (
    build_of_release as _build_of_release,
    chmod_tree as _chmod_tree,
    make_daemon_config as _dcfg,
    make_safetensors as _make_safetensors,
    populate_hf_snapshot as _populate_hf_snapshot,
    snapshot_tree_fingerprint as _snapshot_tree_fingerprint,
    start_bidir_bt_sniffer as _start_bidir_bt_sniffer,
)

PY314 = os.environ.get("SHARDBEE_PY314") or sys.executable


async def _run_complementary_pull(
    da: Daemon,
    db: Daemon,
    client_paths: Any,
    *,
    repo: str,
    hf_cache_dir: Path,
    seed_store: Any,
    expected_files: dict[str, bytes],
    min_a_bytes: int,
    min_b_bytes: int,
    forbidden_pieces: set[int] = frozenset(),
    absent_files: tuple[str, ...] = (),
) -> PullResult:
    """Pull a release from two disjoint partial RO seeders through bidirectional BT sniffers and verify wire proofs."""
    sp_a, srv_a, stop_a, st_a = _start_bidir_bt_sniffer(da.engine.listen_port)
    sp_b, srv_b, stop_b, st_b = _start_bidir_bt_sniffer(db.engine.listen_port)
    try:
        async with Daemon(_dcfg(client_paths)) as dc:
            dc.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
            seed_store(dc)
            res = await pull_to_hf_cache(
                repo,
                hf_cache_dir=hf_cache_dir,
                daemon=dc,
                peers=[("127.0.0.1", sp_a), ("127.0.0.1", sp_b)],
                allow_loopback=True,
            )
            assert set(res.files_written) == set(expected_files)
            for rel, data in expected_files.items():
                assert (res.snapshot_dir / rel).read_bytes() == data
            for absent in absent_files:
                assert not (res.snapshot_dir / absent).exists()
            assert st_a.seeder_to_client_piece_bytes >= min_a_bytes
            assert st_b.seeder_to_client_piece_bytes >= min_b_bytes
            assert st_a.seeder_to_client_requests == set()
            assert st_b.seeder_to_client_requests == set()
            if forbidden_pieces:
                rx_reqs = st_a.client_to_seeder_requests | st_b.client_to_seeder_requests
                assert rx_reqs and not (rx_reqs & forbidden_pieces)
            return res
    finally:
        stop_a.set()
        stop_b.set()
        srv_a.close()
        srv_b.close()


@pytest.mark.timeout(60)
def test_d8_complementary_partial_swarm_pf_mapped_real_hf_client_and_restart(
    tmp_path: Path,
) -> None:
    """D8: two disjoint partial RO caches (PF renamed file_map, multi-piece) serve empty client + real py3.14 HF client with zero original source/HTTP fallback, both live and after restart."""
    kp = KeyPair.generate()
    repo, commit = "acme/comp-pf-bert", "e" * 40
    cfg = json.dumps(
        {
            "model_type": "bert",
            "architectures": ["BertModel"],
            "vocab_size": 16,
            "hidden_size": 16,
            "num_hidden_layers": 1,
            "num_attention_heads": 2,
            "intermediate_size": 32,
        }
    ).encode("utf-8")
    tok_cfg = json.dumps({"tokenizer_class": "BertTokenizer", "do_lower_case": True}).encode(
        "utf-8"
    )
    vocab = (
        "\n".join(
            [
                "[PAD]",
                "[UNK]",
                "[CLS]",
                "[SEP]",
                "[MASK]",
                "hello",
                "world",
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g",
                "h",
                "i",
            ]
        )
        + "\n"
    ).encode("utf-8")
    # Multi-piece weights (>256 KiB each under pf-hybrid-1's 256 KiB piece length).
    shard_a = _make_safetensors(290_000, seed=5)
    shard_b = _make_safetensors(290_000, seed=17)
    all_files = {
        "config.json": cfg,
        "shard_a.safetensors": shard_a,
        "shard_b.safetensors": shard_b,
        "tokenizer_config.json": tok_cfg,
        "vocab.txt": vocab,
    }
    rename = {
        "config.json": "pf-config.json",
        "shard_a.safetensors": "weights/part-0001.safetensors",
        "shard_b.safetensors": "weights/part-0002.safetensors",
        "tokenizer_config.json": "pf-tok-config.json",
        "vocab.txt": "pf-vocab.txt",
    }

    build_dir = tmp_path / "pf_build"
    for m_rel, data in all_files.items():
        fp = build_dir / rename[m_rel]
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(data)
    built = build_profile_torrent(PROFILE_PF_HYBRID, build_dir, [], repo=repo)
    meta = parse_torrent(built.raw)
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
        "files": [
            {
                "path": p,
                "size": len(all_files[p]),
                "sha256": hashlib.sha256(all_files[p]).hexdigest(),
                "pieces_root": built.file_roots[rename[p]],
                "role": safety.classify_file_role(p),
            }
            for p in sorted(all_files)
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": rename,
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body, created_at=100)
    refs_ev = build_refs_event(kp, repo, {"main": commit}, created_at=100)

    # Disjoint partial HF caches (read-only 0555/0444); original build_dir is deleted so no original source exists!
    hf_a = tmp_path / "hf_a"
    hf_b = tmp_path / "hf_b"
    _populate_hf_snapshot(hf_a, repo, commit, {"config.json": cfg, "shard_a.safetensors": shard_a})
    _populate_hf_snapshot(
        hf_b,
        repo,
        commit,
        {"shard_b.safetensors": shard_b, "tokenizer_config.json": tok_cfg, "vocab.txt": vocab},
    )
    shutil.rmtree(build_dir)
    fp_a_before = _snapshot_tree_fingerprint(hf_a)
    fp_b_before = _snapshot_tree_fingerprint(hf_b)

    pa, pb, pc, pd = (
        get_paths(tmp_path / "ha"),
        get_paths(tmp_path / "hb"),
        get_paths(tmp_path / "hc"),
        get_paths(tmp_path / "hd"),
    )

    def _seed_store(d: Daemon) -> None:
        d.index.ingest_manifest(ev, torrent_bytes=built.raw)
        d.index.ingest_refs(refs_ev)
        d.store.put_torrent_blob(built.raw, built.btmh)
        d.store.set_alias(repo, kp.pubkey_hex, repo)

    async def _run() -> None:
        _chmod_tree(hf_a, dir_mode=0o555, file_mode=0o444)
        _chmod_tree(hf_b, dir_mode=0o555, file_mode=0o444)
        try:
            # Round 1: fresh adoption on A & B -> clean client C pulls all safe files via sniffers AND real py3.14 HF client loads offline!
            async with Daemon(_dcfg(pa)) as da, Daemon(_dcfg(pb)) as db:
                da.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                db.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                _seed_store(da)
                _seed_store(db)
                ra = await adopt_hf_cache(hf_a, paths=pa, daemon=da, partial=True)
                rb = await adopt_hf_cache(hf_b, paths=pb, daemon=db, partial=True)
                assert ra.adopted[0].partial is True and ra.adopted[0].verified_files == 2
                assert rb.adopted[0].partial is True and rb.adopted[0].verified_files == 3

                xdg_c = tmp_path / "xdg_c"
                await _run_complementary_pull(
                    da,
                    db,
                    pc,
                    repo=repo,
                    hf_cache_dir=xdg_c / "huggingface" / "hub",
                    seed_store=_seed_store,
                    expected_files=all_files,
                    min_a_bytes=len(shard_a),
                    min_b_bytes=len(shard_b),
                )
                # Real Python 3.14 huggingface_hub + transformers load via offline cache!
                env_hf = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": str(tmp_path / "hf_client_home"),
                    "XDG_CACHE_HOME": str(xdg_c),
                    "HF_HUB_OFFLINE": "1",
                    "HF_HUB_DISABLE_TELEMETRY": "1",
                    "DO_NOT_TRACK": "1",
                }
                code = f"""
import importlib.util
from pathlib import Path
from huggingface_hub import hf_hub_download

rid = {repo!r}
assert Path(hf_hub_download(rid, "shard_a.safetensors", local_files_only=True)).stat().st_size == {len(shard_a)}
assert Path(hf_hub_download(rid, "shard_b.safetensors", local_files_only=True)).stat().st_size == {len(shard_b)}
if importlib.util.find_spec("transformers") is not None:
    from transformers import AutoConfig, AutoTokenizer
    cfg = AutoConfig.from_pretrained(rid, local_files_only=True)
    tok = AutoTokenizer.from_pretrained(rid, local_files_only=True)
    assert cfg.model_type == "bert" and len(tok("hello world")["input_ids"]) >= 4
print("REAL_HF_PARTIAL_SWARM_OK")
"""
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [PY314, "-c", code],
                    env=env_hf,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
                assert "REAL_HF_PARTIAL_SWARM_OK" in proc.stdout

            # Round 2: RESTART Seeder A and Seeder B -> fresh clean Client D still gets all safe files with positive contribution from each!
            async with Daemon(_dcfg(pa)) as da2, Daemon(_dcfg(pb)) as db2:
                da2.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                db2.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                await da2.engine.wait_complete(built.btmh, timeout=15.0)
                await db2.engine.wait_complete(built.btmh, timeout=15.0)
                await _run_complementary_pull(
                    da2,
                    db2,
                    pd,
                    repo=repo,
                    hf_cache_dir=tmp_path / "hf_out_d",
                    seed_store=_seed_store,
                    expected_files=all_files,
                    min_a_bytes=len(shard_a),
                    min_b_bytes=len(shard_b),
                )
        finally:
            _chmod_tree(hf_a, dir_mode=0o755, file_mode=0o644)
            _chmod_tree(hf_b, dir_mode=0o755, file_mode=0o644)

        assert _snapshot_tree_fingerprint(hf_a) == fp_a_before
        assert _snapshot_tree_fingerprint(hf_b) == fp_b_before

    asyncio.run(_run())


@pytest.mark.timeout(60)
def test_d8_complementary_partial_swarm_openface_caution_pickle_unpadded_tail_wire_proof(
    tmp_path: Path,
) -> None:
    """D8: OpenFace caution_pickle disjoint partial RO caches (padded multi-piece + unpadded multi-piece tail, unlisted .bin ignored) with wire proof of zero unsafe/missing requests."""
    kp = KeyPair.generate()
    repo, commit = "acme/comp-of-caution", "f" * 40
    # 256 KiB piece length under of-canonical-1; both safe files span 2 pieces and z_tokenizer.json is UNPADDED!
    w_a = _make_safetensors(280_000, seed=41)
    unsafe_bin = b"\x80\x04\x95unsafe-pickle-payload" + bytes((i * 7) % 256 for i in range(280_000))
    z_tok = json.dumps({"vocab": "x" * 280_000}).encode("utf-8")
    all_of = {
        "a_weights.safetensors": w_a,
        "pytorch_model.bin": unsafe_bin,
        "z_tokenizer.json": z_tok,
    }
    ev, refs_ev, body, of_built, of_src = _build_of_release(
        kp, tmp_path, repo, commit, all_of, ("a_weights.safetensors", "z_tokenizer.json")
    )
    of_meta = parse_torrent(of_built.raw)
    assert file_has_v1_pad(of_meta, "a_weights.safetensors") is True
    assert file_has_v1_pad(of_meta, "pytorch_model.bin") is True
    assert file_has_v1_pad(of_meta, "z_tokenizer.json") is False

    # Disjoint caches: A has a_weights + unlisted unsafe pytorch_model.bin; B has ONLY unpadded final z_tokenizer.json!
    hf_a = tmp_path / "of_hf_a"
    hf_b = tmp_path / "of_hf_b"
    _populate_hf_snapshot(
        hf_a, repo, commit, {"a_weights.safetensors": w_a, "pytorch_model.bin": unsafe_bin}
    )
    _populate_hf_snapshot(hf_b, repo, commit, {"z_tokenizer.json": z_tok})
    shutil.rmtree(of_src)
    fp_a_before = _snapshot_tree_fingerprint(hf_a)
    fp_b_before = _snapshot_tree_fingerprint(hf_b)

    tf_unsafe = of_meta.file_by_path("pytorch_model.bin")
    assert tf_unsafe is not None
    plen = of_meta.piece_length
    unsafe_pieces = set(
        range(
            tf_unsafe.piece_offset // plen,
            (tf_unsafe.piece_offset + tf_unsafe.length - 1) // plen + 1,
        )
    )

    pa, pb, pc = (
        get_paths(tmp_path / "ofa"),
        get_paths(tmp_path / "ofb"),
        get_paths(tmp_path / "ofc"),
    )

    def _seed_store(d: Daemon) -> None:
        d.index.ingest_manifest(ev, torrent_bytes=of_built.raw)
        d.index.ingest_refs(refs_ev)
        d.store.put_torrent_blob(of_built.raw, of_built.btmh)
        d.store.set_alias(repo, kp.pubkey_hex, repo)

    async def _run() -> None:
        _chmod_tree(hf_a, dir_mode=0o555, file_mode=0o444)
        _chmod_tree(hf_b, dir_mode=0o555, file_mode=0o444)
        try:
            async with Daemon(_dcfg(pa)) as da, Daemon(_dcfg(pb)) as db:
                da.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                db.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                _seed_store(da)
                _seed_store(db)
                ra = await adopt_hf_cache(hf_a, paths=pa, daemon=da, partial=True)
                rb = await adopt_hf_cache(hf_b, paths=pb, daemon=db, partial=True)
                assert ra.adopted[0].partial is True and ra.adopted[0].verified_files == 1
                assert rb.adopted[0].partial is True and rb.adopted[0].verified_files == 1

                safe_of = {"a_weights.safetensors": w_a, "z_tokenizer.json": z_tok}
                await _run_complementary_pull(
                    da,
                    db,
                    pc,
                    repo=repo,
                    hf_cache_dir=tmp_path / "of_out_c",
                    seed_store=_seed_store,
                    expected_files=safe_of,
                    min_a_bytes=len(w_a),
                    min_b_bytes=len(z_tok),
                    forbidden_pieces=unsafe_pieces,
                    absent_files=("pytorch_model.bin",),
                )

            # Repeat OpenFace complementary transfer after restarting both partial RO seeders!
            pd_of = get_paths(tmp_path / "ofd")
            async with Daemon(_dcfg(pa)) as da2, Daemon(_dcfg(pb)) as db2:
                da2.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                db2.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                await da2.engine.wait_complete(of_built.btmh, timeout=15.0)
                await db2.engine.wait_complete(of_built.btmh, timeout=15.0)
                await _run_complementary_pull(
                    da2,
                    db2,
                    pd_of,
                    repo=repo,
                    hf_cache_dir=tmp_path / "of_out_d",
                    seed_store=_seed_store,
                    expected_files=safe_of,
                    min_a_bytes=len(w_a),
                    min_b_bytes=len(z_tok),
                    forbidden_pieces=unsafe_pieces,
                    absent_files=("pytorch_model.bin",),
                )
        finally:
            _chmod_tree(hf_a, dir_mode=0o755, file_mode=0o644)
            _chmod_tree(hf_b, dir_mode=0o755, file_mode=0o644)

        assert _snapshot_tree_fingerprint(hf_a) == fp_a_before
        assert _snapshot_tree_fingerprint(hf_b) == fp_b_before

    asyncio.run(_run())
