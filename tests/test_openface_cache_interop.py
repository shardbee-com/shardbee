"""M4 Step 10 tests: `pull --hf-cache` and full read-only `adopt-cache` over OpenFace swarms."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import libtorrent as lt
import pytest

from shardbee.adopt import adopt_hf_cache
from shardbee.bridge import import_hf
from shardbee.constants import PROFILE_OF_CANONICAL, get_paths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.engine import LibtorrentEngine, SessionConfig, add_manifest_torrent
from shardbee.publish import keygen
from shardbee.pull import hf_repo_cache_dir, pull_to_hf_cache
from shardbee.store import Store
from shardbee.torrent.of_canonical import build_of_torrent
from shardbee.torrent.profile import bdecode, bencode, parse_torrent
from tests.fakes.hf import FakeHF
from tests.fakes.openface import FakeOpenFace
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker

PY314 = os.environ.get("SHARDBEE_PY314") or sys.executable


def _chmod_tree(root: Path, *, dir_mode: int, file_mode: int) -> None:
    if dir_mode & 0o200:
        for cur, _, files in os.walk(root, topdown=True):
            os.chmod(cur, dir_mode)
            for fname in files:
                fp = Path(cur) / fname
                if not fp.is_symlink():
                    os.chmod(fp, file_mode)
    else:
        for cur, _, files in os.walk(root, topdown=False):
            for fname in files:
                fp = Path(cur) / fname
                if not fp.is_symlink():
                    os.chmod(fp, file_mode)
            os.chmod(cur, dir_mode)


def _make_of_bert_files(seed: int = 0) -> dict[str, bytes]:
    """Build a realistic caution_pickle HF tree with multi-piece weights and unpadded final file."""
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
                "open",
                "face",
                "shard",
                "bee",
                "a",
                "b",
                "c",
                "d",
                "e",
            ]
        )
        + "\n"
    ).encode("utf-8")
    # >256 KiB so model.safetensors spans 2 pieces under OpenFace's canonical 256 KiB piece length.
    tbytes = bytes((i * 19 + 7 + seed) % 256 for i in range(280_000))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tbytes)], "data_offsets": [0, len(tbytes)]}}
    ).encode("utf-8")
    st_bytes = struct.pack("<Q", len(hdr)) + hdr + tbytes
    return {
        ".gitattributes": b"*.safetensors filter=lfs diff=lfs merge=lfs -text\n",
        "config.json": cfg,
        "model.safetensors": st_bytes,
        "pytorch_model.bin": b"\x80\x04\x95unsafe-pickle-payload" + bytes(4096),
        "subdir/notes.txt": f"openface-cache-note-{seed}\n".encode("utf-8"),
        "tokenizer_config.json": tok_cfg,
        "vocab.txt": vocab,
    }


def _build_of_catalog_torrent(
    tmp_path: Path,
    repo: str,
    commit: str,
    files: dict[str, bytes],
    *,
    tracker_url: str,
    of_ws_url: str,
) -> tuple[Path, bytes, dict[str, str], str]:
    """Create a canonical OpenFace catalog torrent (with OpenFace url-list) + seeder root."""
    src_dir = tmp_path / f"of_src_{repo.replace('/', '_')}_{commit[:8]}"
    src_dir.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        fp = src_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(data)

    built = build_of_torrent(src_dir, [tracker_url], repo=repo, revision=commit)
    decoded = bdecode(built.raw)
    assert isinstance(decoded, dict)
    # Include an OpenFace /ws/ url-list like real catalog torrents to verify ShardBee ignores it.
    decoded[b"url-list"] = [of_ws_url.encode("utf-8")]
    raw = bencode(decoded)

    seed_root = tmp_path / f"of_seed_{repo.replace('/', '_')}_{commit[:8]}"
    model_dir = seed_root / built.name
    model_dir.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        dst = model_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
    return seed_root, raw, built.file_hashes, built.btmh


def _populate_hf_snapshot(
    hf_cache: Path, repo_id: str, commit: str, files: dict[str, bytes]
) -> Path:
    rdir = hf_repo_cache_dir(hf_cache, repo_id)
    bdir = rdir / "blobs"
    sdir = rdir / "snapshots" / commit
    (rdir / "refs").mkdir(parents=True, exist_ok=True)
    bdir.mkdir(parents=True, exist_ok=True)
    sdir.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        sha = hashlib.sha256(data).hexdigest()
        bf = bdir / sha
        bf.write_bytes(data)
        sf = sdir / rel
        sf.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(os.path.relpath(bf, sf.parent), sf)
    (rdir / "refs" / "main").write_text(commit, encoding="utf-8")
    return rdir


@pytest.mark.timeout(60)
def test_openface_pull_hf_cache_and_offline_hub_load(tmp_path: Path) -> None:
    """`pull --hf-cache` over a caution_pickle OpenFace swarm writes only safe files & loads offline."""
    repo = "acme/of-bert"
    commit = "a" * 40
    all_files = _make_of_bert_files(seed=1)
    safe_names = {
        "config.json",
        "model.safetensors",
        "subdir/notes.txt",
        "tokenizer_config.json",
        "vocab.txt",
    }

    paths_imp = get_paths(tmp_path / "imp_home")
    paths_pull = get_paths(tmp_path / "pull_home")
    kp = keygen(paths_imp)
    xdg_cache = tmp_path / "xdg_cache"
    hf_cache = xdg_cache / "huggingface" / "hub"

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker, FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            seed_root, raw_t, file_hashes, of_btmh = _build_of_catalog_torrent(
                tmp_path,
                repo,
                commit,
                all_files,
                tracker_url=tracker.announce_url,
                of_ws_url=f"{fake_of.base_url}/ws/",
            )
            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            for rel, data in all_files.items():
                fake_hf.add_file(repo, commit, rel, data, is_lfs=rel.endswith(".safetensors"))
            entry = fake_of.register_torrent(
                repo,
                commit,
                raw_t,
                file_hashes,
                license_name="apache-2.0",
                seeder_count=3,
            )
            assert entry["manifest"]["security"]["status"] == "caution_pickle"

            async with FakeRelay() as relay:
                imp = await import_hf(
                    f"{repo}@{commit}",
                    paths=paths_imp,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    of_base=fake_of.base_url,
                    relays=[relay.url],
                    trackers=[tracker.announce_url],
                    allow_loopback=True,
                    stage_into_daemon=False,
                )
                assert imp.role == "of"
                assert imp.profile == PROFILE_OF_CANONICAL
                assert imp.btmh == of_btmh

                # Bind local alias in the pulling client's store (mirrors `import hf` / `pin` alias).
                paths_pull.ensure_dirs()
                with Store(paths_pull.db_path) as st_pull:
                    st_pull.set_alias(repo, kp.pubkey_hex, repo)

                # Volunteer OpenFace seeder serving the full catalog torrent over BitTorrent.
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as of_seeder:
                    k_seed = of_seeder.add_torrent(raw_t, seed_root)
                    await of_seeder.wait_complete(k_seed, timeout=15.0)

                    res = await pull_to_hf_cache(
                        repo,
                        revision="main",
                        hf_cache_dir=hf_cache,
                        paths=paths_pull,
                        relays=[relay.url],
                        hf_upstream="http://127.0.0.1:9",
                        peers=[("127.0.0.1", of_seeder.listen_port)],
                        allow_loopback=True,
                    )

                assert res.commit == commit
                assert res.btmh == of_btmh
                assert set(res.files_written) == safe_names

                # Verify exact HF cache layout and absence of excluded/unsafe files.
                repo_dir = hf_repo_cache_dir(hf_cache, repo)
                assert (repo_dir / "refs" / "main").read_text(encoding="utf-8") == commit
                snap_dir = repo_dir / "snapshots" / commit
                assert not (snap_dir / "pytorch_model.bin").exists()
                assert not (snap_dir / ".gitattributes").exists()
                for rel in safe_names:
                    snap_f = snap_dir / rel
                    assert snap_f.is_symlink()
                    link_target = os.readlink(snap_f)
                    assert not os.path.isabs(link_target) and "blobs/" in link_target
                    sha = hashlib.sha256(all_files[rel]).hexdigest()
                    assert (repo_dir / "blobs" / sha).read_bytes() == all_files[rel]

                # Real Python 3.14 huggingface_hub + transformers load purely offline from hf_cache.
                offline_env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": str(tmp_path / "offline_home"),
                    "XDG_CACHE_HOME": str(xdg_cache),
                    "HF_HUB_OFFLINE": "1",
                    "HF_HUB_DISABLE_TELEMETRY": "1",
                    "DO_NOT_TRACK": "1",
                }
                code = f"""
import importlib.util
from pathlib import Path
from huggingface_hub import hf_hub_download, snapshot_download

repo_id = {repo!r}
p_w = Path(hf_hub_download(repo_id, "model.safetensors", local_files_only=True))
assert p_w.stat().st_size == {len(all_files["model.safetensors"])}
snap = Path(snapshot_download(repo_id, local_files_only=True))
assert (snap / "subdir" / "notes.txt").read_text() == "openface-cache-note-1\\n"
assert not (snap / "pytorch_model.bin").exists()
if importlib.util.find_spec("transformers") is not None:
    from transformers import AutoConfig, AutoTokenizer
    cfg = AutoConfig.from_pretrained(repo_id, local_files_only=True)
    tok = AutoTokenizer.from_pretrained(repo_id, local_files_only=True)
    assert cfg.model_type == "bert" and len(tok("hello world")["input_ids"]) >= 4
print("OF_OFFLINE_CACHE_OK")
"""
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [PY314, "-c", code],
                    env=offline_env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                assert proc.returncode == 0, (
                    f"Offline HF cache load failed:\n{proc.stdout}\n{proc.stderr}"
                )
                assert "OF_OFFLINE_CACHE_OK" in proc.stdout

    asyncio.run(_run())


@pytest.mark.timeout(60)
def test_openface_adopt_cache_readonly_seeds_and_survives_restart(tmp_path: Path) -> None:
    """Full read-only `adopt-cache` joins caution_pickle OpenFace swarms, seeds safe files, survives restart."""
    paths = get_paths(tmp_path / "adopt_of_home")
    kp = keygen(paths)
    hf_cache = tmp_path / "ro_hf_cache"

    repo_clean, commit_clean = "acme/of-adopt-clean", "b" * 40
    repo_extra, commit_extra = "acme/of-adopt-extra", "c" * 40
    files_clean = _make_of_bert_files(seed=2)
    files_extra = _make_of_bert_files(seed=3)
    safe_names = {
        "config.json",
        "model.safetensors",
        "subdir/notes.txt",
        "tokenizer_config.json",
        "vocab.txt",
    }

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker, FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            _, raw_clean, hashes_clean, btmh_clean = _build_of_catalog_torrent(
                tmp_path,
                repo_clean,
                commit_clean,
                files_clean,
                tracker_url=tracker.announce_url,
                of_ws_url=f"{fake_of.base_url}/ws/",
            )
            _, raw_extra, hashes_extra, btmh_extra = _build_of_catalog_torrent(
                tmp_path,
                repo_extra,
                commit_extra,
                files_extra,
                tracker_url=tracker.announce_url,
                of_ws_url=f"{fake_of.base_url}/ws/",
            )
            for repo, commit, files, raw, hashes in (
                (repo_clean, commit_clean, files_clean, raw_clean, hashes_clean),
                (repo_extra, commit_extra, files_extra, raw_extra, hashes_extra),
            ):
                fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
                for rel, data in files.items():
                    fake_hf.add_file(repo, commit, rel, data, is_lfs=rel.endswith(".safetensors"))
                entry = fake_of.register_torrent(
                    repo,
                    commit,
                    raw,
                    hashes,
                    license_name="apache-2.0",
                    seeder_count=2,
                )
                assert entry["manifest"]["security"]["status"] == "caution_pickle"

            # Snapshot 1: ONLY safe files (e.g. written by `pull --hf-cache`).
            _populate_hf_snapshot(
                hf_cache,
                repo_clean,
                commit_clean,
                {k: v for k, v in files_clean.items() if k in safe_names},
            )
            # Snapshot 2: Full HF cache INCLUDING unsafe pytorch_model.bin & .gitattributes.
            _populate_hf_snapshot(hf_cache, repo_extra, commit_extra, files_extra)

            dcfg = DaemonConfig(
                paths=paths,
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream="http://127.0.0.1:9",
                allow_hf_fallback=False,
                allow_loopback=True,
                emit_notice=False,
            )

            # Lock the ENTIRE HF cache strictly read-only (0555 dirs, 0444 blobs).
            _chmod_tree(hf_cache, dir_mode=0o555, file_mode=0o444)
            try:
                async with Daemon(dcfg) as d:
                    imp_clean = await import_hf(
                        f"{repo_clean}@{commit_clean}",
                        paths=paths,
                        keypair=kp,
                        hf_base=fake_hf.base_url,
                        of_base=fake_of.base_url,
                        daemon=d,
                        allow_loopback=True,
                        stage_into_daemon=False,
                    )
                    imp_extra = await import_hf(
                        f"{repo_extra}@{commit_extra}",
                        paths=paths,
                        keypair=kp,
                        hf_base=fake_hf.base_url,
                        of_base=fake_of.base_url,
                        daemon=d,
                        allow_loopback=True,
                        stage_into_daemon=False,
                    )
                    assert imp_clean.role == "of" and imp_clean.btmh == btmh_clean
                    assert imp_extra.role == "of" and imp_extra.btmh == btmh_extra

                    rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d)
                    assert rep.rejected == {}
                    assert {a.btmh for a in rep.adopted} == {btmh_clean, btmh_extra}
                    by_btmh = {a.btmh: a for a in rep.adopted}

                    for btmh, raw_t, files, imp in (
                        (btmh_clean, raw_clean, files_clean, imp_clean),
                        (btmh_extra, raw_extra, files_extra, imp_extra),
                    ):
                        ad = by_btmh[btmh]
                        meta = parse_torrent(raw_t)
                        assert "@" in meta.name
                        view_model_dir = ad.view_dir / meta.name
                        # Only safe manifest files are symlinked into the adopted view.
                        view_files = {
                            p.relative_to(view_model_dir).as_posix()
                            for p in view_model_dir.rglob("*")
                            if p.is_symlink() or p.is_file()
                        }
                        assert view_files == safe_names
                        assert not (view_model_dir / "pytorch_model.bin").exists()
                        assert not (view_model_dir / ".gitattributes").exists()

                        # Daemon finished checking in upload_mode with zero URL seeds.
                        st = d.engine.status(btmh)
                        safe_total = sum(len(files[n]) for n in safe_names)
                        assert st.is_finished
                        assert st.total_done == st.total_wanted == safe_total
                        assert d.engine.get_url_seeds(btmh) == []
                        h = d.engine._get_handle(btmh)
                        assert bool(h.flags() & lt.torrent_flags.upload_mode)

                        # Every piece of unsafe pytorch_model.bin is absent; safe pieces are held.
                        unsafe_tf = meta.file_by_path("pytorch_model.bin")
                        assert unsafe_tf is not None and unsafe_tf.length > 0
                        u_start = unsafe_tf.piece_offset // meta.piece_length
                        u_end = (unsafe_tf.piece_offset + unsafe_tf.length - 1) // meta.piece_length
                        for p_idx in range(u_start, u_end + 1):
                            assert not h.have_piece(p_idx)
                        safe_tf = meta.file_by_path("model.safetensors")
                        assert safe_tf is not None and safe_tf.length > 0
                        s_start = safe_tf.piece_offset // meta.piece_length
                        s_end = (safe_tf.piece_offset + safe_tf.length - 1) // meta.piece_length
                        for p_idx in range(s_start, s_end + 1):
                            assert h.have_piece(p_idx)

                        # Leecher downloads all safe files (multi-piece + unpadded final vocab.txt).
                        leech_dir = tmp_path / f"leech_{btmh[:8]}"
                        leech_dir.mkdir()
                        mbody = json.loads(imp.manifest_event.content)
                        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as leecher:
                            k_l = add_manifest_torrent(
                                leecher,
                                mbody,
                                raw_t,
                                leech_dir,
                                torrent_entry=mbody["torrents"][0],
                            )
                            leecher.connect_peer(k_l, "127.0.0.1", d.engine.listen_port)
                            await leecher.wait_complete(k_l, timeout=20.0)
                            for rel in safe_names:
                                got = (leech_dir / meta.name / rel).read_bytes()
                                assert got == files[rel]
                            assert not (leech_dir / meta.name / "pytorch_model.bin").exists()

                # Restart daemon with HF cache STILL read-only -> both OpenFace entries survive!
                async with Daemon(dcfg) as d2:
                    for btmh, files in ((btmh_clean, files_clean), (btmh_extra, files_extra)):
                        await d2.engine.wait_complete(btmh, timeout=15.0)
                        st2 = d2.engine.status(btmh)
                        safe_total = sum(len(files[n]) for n in safe_names)
                        assert st2.is_finished
                        assert st2.total_done == st2.total_wanted == safe_total
                        se = d2.store.get_seeding_entry(btmh)
                        assert se is not None and se["read_only"] == 1

                    # Evicting an adopted OpenFace entry removes only view_dir, never HF blobs.
                    ad_clean = by_btmh[btmh_clean]
                    assert d2.seeding.remove_entry(d2.engine, btmh_clean, delete_files=True) is True
                    assert not ad_clean.view_dir.exists()
                    cfg_blob = (
                        hf_repo_cache_dir(hf_cache, repo_clean)
                        / "blobs"
                        / hashlib.sha256(files_clean["config.json"]).hexdigest()
                    )
                    assert cfg_blob.read_bytes() == files_clean["config.json"]
            finally:
                _chmod_tree(hf_cache, dir_mode=0o755, file_mode=0o644)

    asyncio.run(_run())
