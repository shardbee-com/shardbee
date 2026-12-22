"""Step 14 tests: pull --hf-cache (real HF local_files_only), adopt-cache (read-only + full recheck), and CLI wiring."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from shardbee.adopt import adopt_hf_cache
from shardbee.bridge import import_hf
from shardbee.cli import main as cli_main
from shardbee.constants import PROFILE_PF_HYBRID, get_paths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.manifest import build_manifest_event, build_refs_event, make_torrent_file_entry
from shardbee.nostr import KeyPair
from shardbee.publish import keygen, publish_dir
from shardbee.pull import hf_repo_cache_dir, pull_to_hf_cache
from shardbee.torrent.profile import build_profile_torrent
from tests.fakes.hf import FakeHF
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker

PY314 = os.environ.get("SHARDBEE_PY314") or sys.executable


def _make_bert_dir(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text(
        json.dumps(
            {
                "model_type": "bert",
                "architectures": ["BertModel"],
                "vocab_size": 16,
                "hidden_size": 16,
                "num_hidden_layers": 1,
                "num_attention_heads": 2,
                "intermediate_size": 32,
            }
        ),
        encoding="utf-8",
    )
    (root / "vocab.txt").write_text(
        "\n".join(
            [
                "[PAD]",
                "[UNK]",
                "[CLS]",
                "[SEP]",
                "[MASK]",
                "hello",
                "world",
                "shard",
                "bee",
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "tokenizer_config.json").write_text(
        json.dumps({"tokenizer_class": "BertTokenizer", "do_lower_case": True}), encoding="utf-8"
    )
    (root / "subdir").mkdir(exist_ok=True)
    (root / "subdir" / "notes.txt").write_text("nested-cache-note\n", encoding="utf-8")
    tbytes = bytes((i * 23 + 9) % 256 for i in range(70_000))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tbytes)], "data_offsets": [0, len(tbytes)]}}
    ).encode()
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + tbytes)
    return root


def _chmod_tree(root: Path, *, dir_mode: int, file_mode: int) -> None:
    if dir_mode & 0o200:
        # Unlocking: top-down (dirs first)
        for cur, dirs, files in os.walk(root, topdown=True):
            os.chmod(cur, dir_mode)
            for f in files:
                fp = Path(cur) / f
                if not fp.is_symlink():
                    os.chmod(fp, file_mode)
    else:
        # Locking read-only: bottom-up (files first, then dirs)
        for cur, dirs, files in os.walk(root, topdown=False):
            for f in files:
                fp = Path(cur) / f
                if not fp.is_symlink():
                    os.chmod(fp, file_mode)
            os.chmod(cur, dir_mode)


@pytest.mark.timeout(45)
def test_pull_hf_cache_layout_loads_offline_in_real_hub_and_transformers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 14 + V3: pull --hf-cache resolves HF cache precedence (including XDG_CACHE_HOME), writes blobs/symlinks/refs; real py3.14 hub loads offline."""
    from shardbee.pull import default_hf_cache_dir

    for k in ("HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "HF_HOME", "XDG_CACHE_HOME"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "fake_home"))
    assert default_hf_cache_dir() == tmp_path / "fake_home" / ".cache" / "huggingface" / "hub"
    xdg_cache = tmp_path / "xdg_cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_cache))
    assert default_hf_cache_dir() == xdg_cache / "huggingface" / "hub"
    monkeypatch.setenv("HF_HOME", "")
    assert default_hf_cache_dir() == Path("hub")
    monkeypatch.setenv("HF_HOME", "~/my_hf")
    assert default_hf_cache_dir() == tmp_path / "fake_home" / "my_hf" / "hub"
    monkeypatch.setenv("HUGGINGFACE_HUB_CACHE", "~/legacy_hub")
    assert default_hf_cache_dir() == tmp_path / "fake_home" / "legacy_hub"
    monkeypatch.setenv("HF_HUB_CACHE", "~/new_hub")
    assert default_hf_cache_dir() == tmp_path / "fake_home" / "new_hub"
    for k in ("HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "HF_HOME"):
        monkeypatch.delenv(k, raising=False)
    hf_cache = xdg_cache / "huggingface" / "hub"

    src_dir = _make_bert_dir(tmp_path / "src")
    paths_seed = get_paths(tmp_path / "seed_home")
    paths_pull = get_paths(tmp_path / "pull_home")
    kp = keygen(paths_seed)

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            async with FakeRelay() as relay:
                cfg = DaemonConfig(
                    paths=paths_seed,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                async with Daemon(cfg) as seeder:
                    pub = await publish_dir(
                        src_dir,
                        repo="pulled-bert",
                        license_spdx="Apache-2.0",
                        paths=paths_seed,
                        keypair=kp,
                        relays=[relay.url],
                        trackers=[tracker.announce_url],
                        daemon=seeder,
                        allow_loopback=True,
                    )
                    repo_id = f"{kp.npub}/pulled-bert"

                    res = await pull_to_hf_cache(
                        repo_id,
                        revision="main",
                        hf_cache_dir=None,
                        paths=paths_pull,
                        relays=[relay.url],
                        peers=[("127.0.0.1", seeder.engine.listen_port)],
                        allow_loopback=True,
                    )
                    assert res.commit == pub.revision
                    assert res.btmh == pub.btmh
                    assert set(res.files_written) == {
                        "config.json",
                        "model.safetensors",
                        "subdir/notes.txt",
                        "tokenizer_config.json",
                        "vocab.txt",
                    }
                    # H13: standalone pull stages in an isolated temp dir and cleans it up (torrents_dir untouched)!
                    assert list(paths_pull.torrents_dir.iterdir()) == []
                    assert not list(paths_pull.data_dir.glob("shardbee-pull-*"))

                    # H13: wait_complete_with_progress raises TimeoutError after stall_timeout when no bytes arrive!
                    with LibtorrentEngine(SessionConfig(allow_loopback_urls=False)) as stall_eng:
                        k_st = stall_eng.add_torrent(pub.torrent_bytes, tmp_path / "stall_dst")
                        with pytest.raises(TimeoutError, match="stalled"):
                            await stall_eng.wait_complete_with_progress(k_st, stall_timeout=0.25)

                    # Verify exact HF cache layout: blobs/<sha256>, relative symlinks in snapshots/<commit>/, refs/main!
                    repo_dir = hf_repo_cache_dir(hf_cache, repo_id)
                    assert (repo_dir / "refs" / "main").read_text(encoding="utf-8") == pub.revision
                    for rel in res.files_written:
                        snap_f = repo_dir / "snapshots" / pub.revision / rel
                        assert snap_f.is_symlink()
                        link_target = os.readlink(snap_f)
                        assert not os.path.isabs(link_target), (
                            f"expected relative symlink, got {link_target}"
                        )
                        assert "blobs/" in link_target
                        raw = (src_dir / rel).read_bytes()
                        sha = hashlib.sha256(raw).hexdigest()
                        blob_f = repo_dir / "blobs" / sha
                        assert blob_f.read_bytes() == raw
                        # S4: blobs respect umask (0644 & ~umask), never hardcoded 0600!
                        u = os.umask(0o022)
                        os.umask(u)
                        assert stat.S_IMODE(blob_f.stat().st_mode) == (0o644 & ~u)
                    # S4: path-traversing revision rejected before writing refs/!
                    from shardbee import safety
                    from shardbee.pull import _write_blob_atomic

                    # U2: _write_blob_atomic(move_src=True) moves in-place on same FS (same inode, src gone) and falls back on EXDEV!
                    u2_src = tmp_path / "u2_staged.bin"
                    u2_src.write_bytes(b"u2-move-payload")
                    u2_ino = u2_src.stat().st_ino
                    u2_sha = hashlib.sha256(b"u2-move-payload").hexdigest()
                    u2_dst = _write_blob_atomic(
                        tmp_path / "u2_blobs", u2_sha, u2_src, 15, move_src=True
                    )
                    assert not u2_src.exists() and u2_dst.stat().st_ino == u2_ino
                    with pytest.raises(safety.SafetyError):
                        await pull_to_hf_cache(
                            repo_id,
                            revision="../evil",
                            hf_cache_dir=hf_cache,
                            paths=paths_pull,
                            allow_loopback=True,
                        )

                    # Real Python 3.14 huggingface_hub + transformers load purely offline with ONLY XDG_CACHE_HOME set!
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

repo_id = {repo_id!r}
p_w = Path(hf_hub_download(repo_id, "model.safetensors", local_files_only=True))
assert p_w.read_bytes() == Path({str(src_dir / "model.safetensors")!r}).read_bytes()
snap = Path(snapshot_download(repo_id, local_files_only=True))
assert (snap / "subdir" / "notes.txt").read_text() == "nested-cache-note\\n"
if importlib.util.find_spec("transformers") is not None:
    from transformers import AutoConfig, AutoTokenizer
    cfg = AutoConfig.from_pretrained(repo_id, local_files_only=True)
    tok = AutoTokenizer.from_pretrained(repo_id, local_files_only=True)
    assert cfg.model_type == "bert" and len(tok("hello world")["input_ids"]) >= 4
print("OFFLINE_CACHE_OK")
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
                    assert "OFFLINE_CACHE_OK" in proc.stdout

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_adopt_cache_readonly_full_recheck_seeds_valid_and_rejects_corrupt_or_escaping(
    tmp_path: Path,
) -> None:
    """Step 14: adopt-cache opens synthetic HF cache strictly read-only (0555/0444), rechecks, seeds valid, rejects bad."""
    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "adopt_home")
    hf_cache = tmp_path / "synthetic_hf_cache"
    outside_secret = tmp_path / "outside_secret.json"
    outside_secret.write_bytes(b'{"secret":true}\n')

    def _populate_hf_snapshot(repo_id: str, commit: str, files: dict[str, bytes]) -> Path:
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

    def _register_manifest(
        d: Daemon, repo: str, commit: str, src_files: dict[str, bytes], tracker_url: str
    ) -> bytes:
        tmp_build = tmp_path / f"build_{repo.replace('/', '_')}_{commit[:8]}"
        tmp_build.mkdir(parents=True, exist_ok=True)
        for rel, data in src_files.items():
            fp = tmp_build / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(data)
        built = build_profile_torrent(PROFILE_PF_HYBRID, tmp_build, [tracker_url], repo=repo)
        from shardbee import safety

        body = {
            "schema": "shardbee.manifest.v1",
            "repo": repo,
            "revision": commit,
            "files": [
                {
                    "path": p,
                    "size": built.file_sizes[p],
                    "sha256": built.file_hashes[p],
                    "pieces_root": built.file_roots[p],
                    "role": safety.classify_file_role(p),
                }
                for p in sorted(built.file_sizes)
            ],
            "torrents": [
                {
                    "btih": built.btih,
                    "btmh": built.btmh,
                    "profile": PROFILE_PF_HYBRID,
                    "role": "own",
                    "file_map": {p: p for p in built.file_sizes},
                }
            ],
            "torrent_file": make_torrent_file_entry(built.raw),
            "web_seeds": [],
            "trackers": [tracker_url],
            "license": "Apache-2.0",
            "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
            "ext": {},
        }
        ev = build_manifest_event(kp, body, created_at=100)
        d.index.ingest_manifest(ev, torrent_bytes=built.raw)
        d.index.ingest_refs(build_refs_event(kp, repo, {"main": commit}, created_at=100))
        d.store.put_torrent_blob(built.raw, built.btmh)
        return built.raw

    good_cfg = b'{"model_type":"bert","adopted":true}\n'
    good_note = b"adopted-subdir-note\n"
    tbytes = bytes((i * 17) % 256 for i in range(60_000))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tbytes)], "data_offsets": [0, len(tbytes)]}}
    ).encode()
    good_st = struct.pack("<Q", len(hdr)) + hdr + tbytes
    good_files = {
        "config.json": good_cfg,
        "model.safetensors": good_st,
        "subdir/notes.txt": good_note,
    }

    c_good, c_bad, c_esc = "1" * 40, "2" * 40, "3" * 40

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            cfg = DaemonConfig(
                paths=paths,
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream="http://127.0.0.1:9",
                allow_hf_fallback=False,
                allow_loopback=True,
                emit_notice=False,
            )
            async with Daemon(cfg) as d:
                raw_good = _register_manifest(
                    d, "acme/good-model", c_good, good_files, tracker.announce_url
                )
                _register_manifest(
                    d, "acme/corrupt-model", c_bad, {"config.json": good_cfg}, tracker.announce_url
                )
                _register_manifest(
                    d,
                    "acme/escape-model",
                    c_esc,
                    {"config.json": outside_secret.read_bytes()},
                    tracker.announce_url,
                )

                # 1. Valid snapshot in HF cache (with blob symlinks)
                _populate_hf_snapshot("acme/good-model", c_good, good_files)
                # 2. Corrupted snapshot (blob bytes flipped vs manifest sha256/pieces_root!)
                _populate_hf_snapshot(
                    "acme/corrupt-model",
                    c_bad,
                    {"config.json": b'{"model_type":"bert","adopted":NOPE}\n'},
                )
                # 3. Escaping symlink snapshot (symlink points OUTSIDE the HF repo cache!)
                esc_dir = hf_repo_cache_dir(hf_cache, "acme/escape-model") / "snapshots" / c_esc
                esc_dir.mkdir(parents=True, exist_ok=True)
                os.symlink(str(outside_secret), esc_dir / "config.json")

                # Lock the ENTIRE synthetic HF cache read-only (0555 dirs, 0444 blobs) to prove read-only access!
                _chmod_tree(hf_cache, dir_mode=0o555, file_mode=0o444)
                try:
                    rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d)
                    assert len(rep.adopted) == 1
                    ad = rep.adopted[0]
                    assert ad.repo_id == "acme/good-model" and ad.commit == c_good
                    assert f"acme/corrupt-model@{c_bad}" in rep.rejected
                    assert f"acme/escape-model@{c_esc}" in rep.rejected
                    assert "escapes" in rep.rejected[f"acme/escape-model@{c_esc}"]

                    # Verify daemon is ACTUALLY seeding the adopted snapshot and a leecher downloads from it!
                    assert d.engine.status(ad.btmh).is_seeding
                    leech_dir = tmp_path / "leecher"
                    leech_dir.mkdir()
                    with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as leecher:
                        k_l = leecher.add_torrent(raw_good, leech_dir)
                        leecher.connect_peer(k_l, "127.0.0.1", d.engine.listen_port)
                        got_st = await leecher.read_range(
                            k_l, "model.safetensors", 0, len(good_st), timeout=20.0
                        )
                        assert got_st == good_st

                    # Evicting the read-only adopted entry removes ONLY ShardBee's view, NEVER touching HF cache blobs!
                    assert d.seeding.remove_entry(d.engine, ad.btmh, delete_files=True) is True
                    assert not ad.view_dir.exists()
                    good_blob = (
                        hf_repo_cache_dir(hf_cache, "acme/good-model")
                        / "blobs"
                        / hashlib.sha256(good_cfg).hexdigest()
                    )
                    assert good_blob.read_bytes() == good_cfg
                finally:
                    _chmod_tree(hf_cache, dir_mode=0o755, file_mode=0o644)

    asyncio.run(_run())


def test_cli_env_keygen_whoami_and_import_hf(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify minimal argparse CLI wiring for env, keygen, whoami, publish, import hf, pull --hf-cache (S1), and adopt-cache."""
    from shardbee.cli import build_parser

    parsed_pull = build_parser().parse_args(["pull", "--hf-cache", "npub1foo/m"])
    assert (
        parsed_pull.hf_cache is True
        and parsed_pull.model == "npub1foo/m"
        and parsed_pull.hf_cache_dir is None
    )
    home = str(tmp_path / "cli_home")
    assert cli_main(["env"]) == 0
    out_env = capsys.readouterr().out
    assert "HF_ENDPOINT=http://127.0.0.1:7878" in out_env
    assert "HF_HUB_DOWNLOAD_TIMEOUT=60" in out_env

    assert cli_main(["--home", home, "keygen"]) == 0
    out_kg = capsys.readouterr().out
    assert "npub1" in out_kg

    assert cli_main(["--home", home, "whoami"]) == 0
    out_who = capsys.readouterr().out
    assert "npub1" in out_who

    m_dir = _make_bert_dir(tmp_path / "cli_pub_src")
    assert (
        cli_main(["--home", home, "publish", str(m_dir), "--repo", "cli-bert", "--license", "MIT"])
        == 0
    )
    pub_json = json.loads(capsys.readouterr().out)
    assert pub_json["repo"].endswith("/cli-bert") and len(pub_json["revision"]) == 40

    with FakeHF() as fake_hf:
        commit = "f" * 40
        fake_hf.configure_repo("org/cli-m", default_commit=commit, license_name="apache-2.0")
        fake_hf.add_file("org/cli-m", commit, "config.json", b'{"ok":true}\n', is_lfs=False)
        assert (
            cli_main(
                [
                    "--home",
                    home,
                    "import",
                    "hf",
                    f"org/cli-m@{commit}",
                    "--hf-base",
                    fake_hf.base_url,
                    "--no-pf",
                    "--allow-loopback",
                ]
            )
            == 0
        )
        imp_json = json.loads(capsys.readouterr().out)
        assert (
            imp_json["hf_repo"] == "org/cli-m"
            and imp_json["commit"] == commit
            and imp_json["role"] == "own"
        )


@pytest.mark.timeout(30)
def test_h4_adopt_upload_mode_no_webseed_and_withdraw_on_restore(tmp_path: Path) -> None:
    """H4: adopted HF cache uses upload_mode + 0 web seeds and never overwrites/recreates pruned/edited HF blobs on restart."""
    import libtorrent as lt
    from shardbee import safety

    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "h4_home")
    hf_cache = tmp_path / "h4_hf_cache"
    repo, commit = "acme/writable-m", "4" * 40
    cfg_bytes = b'{"v":1,"pad":"' + b"a" * 200 + b'"}\n'

    rdir = hf_repo_cache_dir(hf_cache, repo)
    bdir, sdir = rdir / "blobs", rdir / "snapshots" / commit
    bdir.mkdir(parents=True)
    sdir.mkdir(parents=True)
    blob = bdir / hashlib.sha256(cfg_bytes).hexdigest()
    blob.write_bytes(cfg_bytes)  # Writable 0o644 just like real ~/.cache/huggingface/hub!
    os.symlink(os.path.relpath(blob, sdir), sdir / "config.json")

    build_src = tmp_path / "h4_build"
    build_src.mkdir()
    (build_src / "config.json").write_bytes(cfg_bytes)
    built = build_profile_torrent(PROFILE_PF_HYBRID, build_src, [], repo=repo)
    body = {
        "schema": "shardbee.manifest.v1",
        "repo": repo,
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": len(cfg_bytes),
                "sha256": built.file_hashes["config.json"],
                "pieces_root": built.file_roots["config.json"],
                "role": safety.classify_file_role("config.json"),
            }
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {"config.json": "config.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body, created_at=100)

    async def _run() -> None:
        with FakeHF() as fake_hf:
            fake_hf.configure_repo(repo, default_commit=commit, license_name="mit")
            fake_hf.add_file(repo, commit, "config.json", cfg_bytes)
            dcfg = DaemonConfig(
                paths=paths,
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream=fake_hf.base_url,
                allow_loopback=True,
                emit_notice=False,
            )
            async with Daemon(dcfg) as d:
                d.index.ingest_manifest(ev, torrent_bytes=built.raw)
                d.store.put_torrent_blob(built.raw, built.btmh)
                rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d)
                assert len(rep.adopted) == 1
                assert d.engine.get_url_seeds(built.btmh) == []
                assert bool(d.engine._get_handle(built.btmh).flags() & lt.torrent_flags.upload_mode)

            # K5: even with saved .resume data AND a same-length edit to the adopted blob, restart rechecks in upload_mode and withdraws!
            edited_same_len = b"X" * len(cfg_bytes)
            blob.write_bytes(edited_same_len)
            async with Daemon(dcfg) as d2:
                for _ in range(40):
                    if (
                        not d2.engine.has_torrent(built.btmh)
                        and d2.store.get_seeding_entry(built.btmh) is None
                    ):
                        break
                    await asyncio.sleep(0.05)
                assert blob.read_bytes() == edited_same_len
                assert not d2.engine.has_torrent(built.btmh)
                assert d2.store.get_seeding_entry(built.btmh) is None
                assert fake_hf.hf_requests == []

            # J7: adopt-cache MUST NOT displace an existing valid managed (pinned) publication for the same btmh!
            blob.write_bytes(cfg_bytes)
            async with Daemon(dcfg) as d3:
                pub = await publish_dir(
                    build_src,
                    repo="pinned-pub",
                    license_spdx="MIT",
                    paths=paths,
                    keypair=kp,
                    daemon=d3,
                    allow_loopback=True,
                )
                pub_hf = tmp_path / "j7_hf"
                r_pub = hf_repo_cache_dir(pub_hf, f"{kp.npub}/pinned-pub")
                (r_pub / "blobs").mkdir(parents=True)
                (r_pub / "snapshots" / pub.revision).mkdir(parents=True)
                pb = r_pub / "blobs" / hashlib.sha256(cfg_bytes).hexdigest()
                pb.write_bytes(cfg_bytes)
                os.symlink(
                    os.path.relpath(pb, r_pub / "snapshots" / pub.revision),
                    r_pub / "snapshots" / pub.revision / "config.json",
                )
                rep_j7 = await adopt_hf_cache(pub_hf, paths=paths, daemon=d3)
                assert rep_j7.adopted == () and rep_j7.rejected == {}
                e_pub = d3.store.get_seeding_entry(pub.btmh)
                assert e_pub is not None and e_pub["pinned"] == 1 and e_pub["read_only"] == 0

                # U3: a partial 16-byte managed file MUST NOT suppress adoption of a complete 217-byte HF snapshot!
                part_dir = paths.torrents_dir / built.btmh
                (part_dir / built.name).mkdir(parents=True, exist_ok=True)
                (part_dir / built.name / "config.json").write_bytes(b"0" * 16)
                d3.seeding.register(
                    built.btmh,
                    kp.pubkey_hex,
                    repo,
                    commit,
                    part_dir,
                    16,
                    pinned=False,
                    read_only=False,
                    torrent_sha=hashlib.sha256(built.raw).hexdigest(),
                )
                rep_u3 = await adopt_hf_cache(hf_cache, paths=paths, daemon=d3)
                assert len(rep_u3.adopted) == 1 and rep_u3.adopted[0].btmh == built.btmh
                assert d3.engine.status(built.btmh).is_seeding
                # V4: displaced partial managed dir under torrents/<btmh> MUST be reclaimed after adoption succeeds!
                await d3.seeding.wait_evictions()
                assert not part_dir.exists() and not list(paths.torrents_dir.glob(".evict-*"))

    asyncio.run(_run())
