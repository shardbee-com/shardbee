"""Step 12 tests: keygen (0600), whoami, publish <dir>, and 3-peer loopback E2E after publisher A stops."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from shardbee.constants import get_paths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.manifest import verify_bundle
from shardbee.publish import keygen, load_keypair, publish_dir, whoami
from shardbee.seeding import SeedingConfig
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker

PY313 = os.environ.get("SHARDBEE_PY313") or sys.executable
PY314 = os.environ.get("SHARDBEE_PY314") or sys.executable


def _make_model_dir(root: Path) -> Path:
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
    tensor_bytes = bytes(
        (i * 37 + 5) % 256 for i in range(300_000)
    )  # >256 KiB -> spans 2 real D2 pieces!
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tensor_bytes)], "data_offsets": [0, len(tensor_bytes)]}}
    ).encode()
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + tensor_bytes)
    return root


def test_keygen_0600_and_whoami(tmp_path: Path) -> None:
    paths = get_paths(tmp_path / "id_home")
    kp = keygen(paths)
    assert paths.key_file.is_file()
    assert stat.S_IMODE(paths.key_file.stat().st_mode) == 0o600
    assert paths.key_file.read_text(encoding="utf-8").strip().startswith("nsec1")

    with pytest.raises(FileExistsError):
        keygen(paths, force=False)

    loaded = load_keypair(paths)
    assert loaded.pubkey_hex == kp.pubkey_hex
    info = whoami(paths)
    assert info["npub"] == kp.npub and info["pubkey"] == kp.pubkey_hex


@pytest.mark.timeout(60)
def test_e2e_publish_peer_a_handoff_to_c_a_stops_peer_b_loads_via_hf_endpoint(
    tmp_path: Path,
) -> None:
    """Step 12 E2E: A publishes native model -> C joins & seeds -> A STOPS -> B resolves on Nostr & loads via HF_ENDPOINT."""
    model_src = _make_model_dir(tmp_path / "creator_model")
    expected_weights = (model_src / "model.safetensors").read_bytes()

    paths_a = get_paths(tmp_path / "home_a")
    paths_c = get_paths(tmp_path / "home_c")
    paths_b = get_paths(tmp_path / "home_b")
    kp_a = keygen(paths_a)

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            async with FakeRelay() as relay:
                # 1. Peer A starts, publishes native model to FakeRelay + FakeTracker, and seeds it (pinned).
                cfg_a = DaemonConfig(
                    paths=paths_a,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                cfg_c = DaemonConfig(
                    paths=paths_c,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                cfg_b = DaemonConfig(
                    paths=paths_b,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                    seeding=SeedingConfig(seed_enabled=True),
                )

                async with Daemon(cfg_c) as daemon_c:
                    async with Daemon(cfg_a) as daemon_a:
                        pub = await publish_dir(
                            model_src,
                            repo="native-bert",
                            license_spdx="Apache-2.0",
                            paths=paths_a,
                            keypair=kp_a,
                            relays=[relay.url],
                            trackers=[tracker.announce_url],
                            daemon=daemon_a,
                            allow_loopback=True,
                        )
                        assert pub.relay_results["manifest"][relay.url][0] is True
                        assert pub.relay_results["refs"][relay.url][0] is True
                        assert pub.relay_results["nip35"][relay.url][0] is True
                        # Offline bundle verifies cleanly without any relay or network!
                        _, b_body, _ = verify_bundle(
                            pub.bundle_dir, expected_pubkey=kp_a.pubkey_hex
                        )
                        assert b_body["revision"] == pub.revision
                        # Publication is pinned in A's seeding manager!
                        entry_a = daemon_a.store.get_seeding_entry(pub.btmh)
                        assert entry_a is not None and entry_a["pinned"] == 1

                        # 2. Third peer C resolves from FakeRelay, joins swarm via FakeTracker, downloads from A, and seeds!
                        _, body_c = await daemon_c.index.resolve_revision(
                            kp_a.pubkey_hex, "native-bert", "main"
                        )
                        key_c, _, _ = await daemon_c.ensure_torrent(
                            kp_a.pubkey_hex, "native-bert", body_c, pin=True
                        )
                        await daemon_c.engine.wait_complete(key_c, timeout=25.0)
                        assert daemon_c.engine.status(key_c).is_seeding

                    # 3. Peer A has NOW STOPPED completely! Only Peer C remains seeding on the swarm!
                    assert not paths_a.lock_file.exists()

                    # 4. Peer B starts cold, discovers the model via FakeRelay, fetches from C via FakeTracker,
                    #    and serves it to real Python 3.14 transformers + huggingface_hub over HF_ENDPOINT!
                    async with Daemon(cfg_b) as daemon_b:
                        repo_id = f"{kp_a.npub}/native-bert"
                        hf_home_b = tmp_path / "hf_home_b"
                        env_b = {
                            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                            "HOME": str(hf_home_b),
                            "HF_ENDPOINT": daemon_b.proxy_url,
                            "HF_HOME": str(hf_home_b),
                            "HF_HUB_CACHE": str(hf_home_b / "hub"),
                            "HF_HUB_DISABLE_TELEMETRY": "1",
                            "DO_NOT_TRACK": "1",
                            "HF_HUB_DOWNLOAD_TIMEOUT": "45",
                        }
                        client_code = f"""
import importlib.util
import json
from pathlib import Path
from huggingface_hub import hf_hub_download

repo_id = {repo_id!r}
cfg_path = Path(hf_hub_download(repo_id, "config.json"))
assert json.loads(cfg_path.read_text(encoding="utf-8"))["model_type"] == "bert"
w_path = Path(hf_hub_download(repo_id, "model.safetensors"))
assert w_path.read_bytes() == Path({str(model_src / "model.safetensors")!r}).read_bytes()
if importlib.util.find_spec("transformers") is not None:
    from transformers import AutoConfig, AutoTokenizer
    cfg = AutoConfig.from_pretrained(repo_id)
    tok = AutoTokenizer.from_pretrained(repo_id)
    assert cfg.model_type == "bert"
    assert len(tok("hello world")["input_ids"]) >= 4
print("PEER_B_E2E_OK")
"""
                        proc = await asyncio.to_thread(
                            subprocess.run,
                            [PY314, "-c", client_code],
                            env=env_b,
                            capture_output=True,
                            text=True,
                            timeout=45,
                        )
                        assert proc.returncode == 0, (
                            f"Peer B client failed:\n{proc.stdout}\n{proc.stderr}"
                        )
                        assert "PEER_B_E2E_OK" in proc.stdout
                        assert len(expected_weights) > 90_000

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_h2_bep9_non_inline_multipiece_shard_streams_200_and_exact_missing_layers_rejected(
    tmp_path: Path,
) -> None:
    """H2: non-inline (>32 KiB) torrent discovered via BEP 9 streams multi-piece shard with 200; exact missing layers still fail."""
    from shardbee.net import open_http_safe
    from shardbee.proxy.stream import StreamIntegrityError, verify_v2_piece
    from shardbee.torrent.profile import parse_torrent

    big_src = tmp_path / "non_inline_model"
    big_src.mkdir()
    for i in range(260):
        (big_src / f"cfg_{i:03d}.json").write_text(f'{{"i":{i}}}\n', encoding="utf-8")
    t_bytes = bytes((i * 41 + 7) % 256 for i in range(600_000))  # 3 pieces at 256 KiB!
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(t_bytes)], "data_offsets": [0, len(t_bytes)]}}
    ).encode()
    weights = struct.pack("<Q", len(hdr)) + hdr + t_bytes
    (big_src / "model.safetensors").write_bytes(weights)

    paths_a, paths_b = get_paths(tmp_path / "h2_a"), get_paths(tmp_path / "h2_b")
    kp = keygen(paths_a)

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            async with FakeRelay() as relay:
                cfg_a = DaemonConfig(
                    paths=paths_a,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                cfg_b = DaemonConfig(
                    paths=paths_b,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                async with Daemon(cfg_a) as da, Daemon(cfg_b) as db:
                    pub = await publish_dir(
                        big_src,
                        repo="big-bep9-m",
                        license_spdx="Apache-2.0",
                        paths=paths_a,
                        keypair=kp,
                        relays=[relay.url],
                        trackers=[tracker.announce_url],
                        daemon=da,
                        allow_loopback=True,
                    )
                    manifest_body = json.loads(pub.manifest_event.content)
                    assert (
                        len(pub.torrent_bytes) > 32768
                        and "inline_b64" not in manifest_body["torrent_file"]
                    )

                    # Cold Peer B has NO local .torrent and NO inline_b64 -> MUST discover via BEP 9 from Peer A!
                    def _get(url: str) -> tuple[int, bytes]:
                        with open_http_safe("GET", url, max_redirects=2, allow_loopback=True) as (
                            st,
                            _,
                            resp,
                            _,
                        ):
                            return st, resp.read()

                    st, got = await asyncio.to_thread(
                        _get,
                        f"{db.proxy_url}/{kp.npub}/big-bep9-m/resolve/{pub.revision}/model.safetensors",
                    )
                    assert st == 200 and got == weights

                    # Exact .torrent with omitted piece layers is rejected at admission (T2) AND at read time (H2), while BEP 9 passes!
                    from shardbee.manifest import ManifestError, verify_torrent_against_manifest
                    from shardbee.torrent.profile import bdecode, bencode

                    meta = parse_torrent(pub.torrent_bytes)
                    doc_nolayer = {
                        k: v for k, v in bdecode(pub.torrent_bytes).items() if k != b"piece layers"
                    }
                    raw_nolayer = bencode(doc_nolayer)
                    with pytest.raises(ManifestError, match="missing required v2 piece layers"):
                        verify_torrent_against_manifest(
                            manifest_body, raw_nolayer, require_piece_layers=True
                        )
                    verify_torrent_against_manifest(
                        manifest_body, raw_nolayer, require_piece_layers=False
                    )
                    tf = meta.file_by_path("model.safetensors")
                    assert tf is not None
                    with pytest.raises(StreamIntegrityError, match="missing v2 piece layer"):
                        verify_v2_piece(
                            weights[: meta.piece_length],
                            0,
                            len(weights),
                            meta.piece_length,
                            tf.pieces_root,
                            {},
                            allow_v1_fallback=False,
                            v1_pieces=meta.v1_pieces,
                        )

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_h6_offline_publish_and_import_seeded_on_daemon_start_and_warns_on_notify_fail(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """H6: publish/import done before daemon starts are persisted pinned and automatically seeded when daemon starts."""
    import logging
    from shardbee.bridge import import_hf
    from tests.fakes.hf import FakeHF

    paths = get_paths(tmp_path / "h6_home")
    kp = keygen(paths)
    src = _make_model_dir(tmp_path / "h6_src")

    # Place a stale lock/token so ControlClient notification fails -> must log warning (not silently swallow) AND still persist!
    paths.ensure_dirs()
    paths.lock_file.write_text('{"control_url":"http://127.0.0.1:9"}\n', encoding="utf-8")
    paths.token_file.write_text("stale-tok\n", encoding="utf-8")

    async def _run() -> None:
        with FakeHF() as fake_hf, caplog.at_level(logging.WARNING, logger="shardbee.publish"):
            commit = "6" * 40
            fake_hf.configure_repo("org/h6-hf", default_commit=commit, license_name="mit")
            fake_hf.add_file("org/h6-hf", commit, "config.json", b'{"h6":1}\n', is_lfs=False)

            import hashlib

            orig_cfg_sha = hashlib.sha256((src / "config.json").read_bytes()).hexdigest()
            pub = await publish_dir(
                src,
                repo="h6-native",
                license_spdx="Apache-2.0",
                paths=paths,
                keypair=kp,
                allow_loopback=True,
            )
            # K3: publish makes an independent copy so editing source in place leaves old signed revision digest intact!
            assert (src / "model.safetensors").stat().st_ino != (
                pub.seed_root / pub.revision / "model.safetensors"
            ).stat().st_ino
            (src / "config.json").write_text('{"edited":"v2"}\n', encoding="utf-8")
            assert (
                hashlib.sha256(
                    (pub.seed_root / pub.revision / "config.json").read_bytes()
                ).hexdigest()
                == orig_cfg_sha
            )
            imp = await import_hf(
                f"org/h6-hf@{commit}",
                paths=paths,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
            )
            assert not list(paths.data_dir.glob("shardbee-import-*"))
            assert any("failed to notify running daemon" in rec.message for rec in caplog.records)

        # Clean stale lockfile, then start Daemon -> both offline releases MUST be restored, pinned, and live!
        paths.lock_file.unlink(missing_ok=True)
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            emit_notice=False,
        )
        async with Daemon(cfg) as d:
            assert d.engine.has_torrent(pub.btmh) and d.engine.has_torrent(imp.btmh)
            e_pub, e_imp = d.store.get_seeding_entry(pub.btmh), d.store.get_seeding_entry(imp.btmh)
            assert e_pub is not None and e_pub["pinned"] == 1
            assert e_imp is not None and e_imp["pinned"] == 1
            await d.engine.wait_complete(pub.btmh, timeout=15.0)
            await d.engine.wait_complete(imp.btmh, timeout=15.0)
            assert d.engine.status(pub.btmh).is_seeding and d.engine.status(imp.btmh).is_seeding

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_pr7_publish_dir_stage_first_nofollow_republish_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR7 (#30/#38): publish_dir stages regular files via O_NOFOLLOW+fstat into 0o700 dir before hashing, handles identical republish, cleans staging on failure."""
    import os
    from typing import Any

    from shardbee import publish as pub_mod
    from shardbee import safety
    from shardbee.nostr import KeyPair

    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "pr7_pub_home")
    src = tmp_path / "pr7_src"
    src.mkdir()
    orig_bytes = b'{"stage_first":1}\n'
    (src / "config.json").write_bytes(orig_bytes)

    # 1) Mutating source file right when build_native_release starts MUST NOT affect staged/signed release!
    orig_build = pub_mod.build_native_release
    mutated = False

    def _spy_build(keypair: Any, root: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal mutated
        # Confirm build_native_release is running on a private 0o700 staged copy, not src!
        assert Path(root) != src
        assert (Path(root).stat().st_mode & 0o777) == 0o700
        (src / "config.json").write_bytes(b'{"mutated_after_stage":999}\n')
        mutated = True
        return orig_build(keypair, root, *args, **kwargs)

    monkeypatch.setattr(pub_mod, "build_native_release", _spy_build)
    res1 = asyncio.run(
        publish_dir(
            src,
            repo="stage-model",
            license_spdx="MIT",
            paths=paths,
            keypair=kp,
            allow_loopback=True,
            notify_daemon=False,
            plen=32768,
        )
    )
    assert mutated is True
    assert (res1.seed_root / res1.revision / "config.json").read_bytes() == orig_bytes
    assert stat.S_IMODE((res1.seed_root / res1.revision).stat().st_mode) == 0o755
    assert not list(paths.torrents_dir.glob(".publish-stage-*"))

    # 2) Identical republish handles existing rev_dir cleanly without error or leftover staging dirs
    monkeypatch.setattr(pub_mod, "build_native_release", orig_build)
    (src / "config.json").write_bytes(orig_bytes)
    res2 = asyncio.run(
        publish_dir(
            src,
            repo="stage-model",
            license_spdx="MIT",
            paths=paths,
            keypair=kp,
            allow_loopback=True,
            notify_daemon=False,
            plen=32768,
        )
    )
    assert res2.revision == res1.revision and res2.btmh == res1.btmh
    assert not list(paths.torrents_dir.glob(".publish-stage-*"))

    # 3) Symlink in source dir rejected with SafetyError and leaves zero staging dirs
    sym_src = tmp_path / "pr7_sym_src"
    sym_src.mkdir()
    secret_f = tmp_path / "secret.json"
    secret_f.write_bytes(b'{"secret":true}\n')
    os.symlink(secret_f, sym_src / "config.json")
    with pytest.raises(safety.SafetyError):
        asyncio.run(
            publish_dir(
                sym_src,
                repo="sym-model",
                license_spdx="MIT",
                paths=paths,
                keypair=kp,
                allow_loopback=True,
                notify_daemon=False,
                plen=32768,
            )
        )
    assert not list(paths.torrents_dir.glob(".publish-stage-*"))


def test_publish_skips_hidden_and_publishes_basalt_npz(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Hidden files/dirs are pruned & reported; .git silently skipped; .basalt and .npz publish."""
    import io
    import zipfile

    from shardbee import safety
    from shardbee.cli import main as cli_main

    src = tmp_path / "basalt_repo"
    src.mkdir()

    # Valid .basalt (v2, 2 MiB + 4 KiB)
    basalt_size = safety.BASALT_SECTION_ALIGN + 4096
    hdr = bytearray(safety.BASALT_HEADER_BYTES)
    struct.pack_into(
        "<8sIIQBB6s32s", hdr, 0, b"BASALTMF", 2, 1, basalt_size, 0, 0, b"\x00" * 6, b"\x00" * 32
    )
    struct.pack_into(
        "<64sQQ32sB15s",
        hdr,
        64,
        b"meta".ljust(64, b"\x00"),
        safety.BASALT_SECTION_ALIGN,
        4096,
        b"\x00" * 32,
        0,
        b"\x00" * 15,
    )
    with (src / "model.basalt").open("wb") as f:
        f.write(hdr)
        f.truncate(basalt_size)

    # Valid numeric .npz
    npy_hdr = b"{'descr': '<f4', 'fortran_order': False, 'shape': (2,), }\n"
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(npy_hdr)) + npy_hdr + b"\x00" * 8
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("w.npy", npy)
    (src / "edit.npz").write_bytes(zbuf.getvalue())
    (src / "README.md").write_text("# Basalt model\n", encoding="utf-8")

    # Hidden files & dirs: .gitattributes, .env, .cache/x, and silent .git/objects/y
    (src / ".gitattributes").write_text("*.basalt filter=lfs\n", encoding="utf-8")
    (src / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (src / ".cache").mkdir()
    (src / ".cache" / "x").write_bytes(b"should never be walked")
    (src / ".git" / "objects").mkdir(parents=True)
    (src / ".git" / "objects" / "y").write_bytes(b"silent git object")

    visited_dirs: list[Path] = []
    orig_walk = Path.walk

    def _spy_walk(self: Path, *args: object, **kwargs: object):
        for d, dirnames, filenames in orig_walk(self, *args, **kwargs):
            visited_dirs.append(d)
            yield d, dirnames, filenames

    monkeypatch.setattr(Path, "walk", _spy_walk)

    paths = get_paths(tmp_path / "pub_home")
    kp = keygen(paths)
    res = asyncio.run(
        publish_dir(
            src,
            repo="basalt-hidden",
            license_spdx="Apache-2.0",
            paths=paths,
            keypair=kp,
            allow_loopback=True,
            notify_daemon=False,
        )
    )
    assert res.skipped_hidden == (".cache/", ".env", ".gitattributes")
    assert (src / ".cache") not in visited_dirs
    assert (src / ".git") not in visited_dirs
    body = json.loads(res.manifest_event.content)
    manifest_paths = [f["path"] for f in body["files"]]
    assert manifest_paths == ["README.md", "edit.npz", "model.basalt"]
    assert all(not safety.is_hidden_path(p) for p in manifest_paths)
    roles = {f["path"]: f["role"] for f in body["files"]}
    assert roles == {"README.md": "doc", "edit.npz": "config", "model.basalt": "weights"}

    # CLI JSON includes skipped_hidden and prints stderr warning
    cli_home = tmp_path / "cli_home"
    keygen(get_paths(cli_home))
    rc = cli_main(
        [
            "--home",
            str(cli_home),
            "publish",
            str(src),
            "--repo",
            "basalt-cli",
            "--license",
            "Apache-2.0",
            "--no-relays",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["skipped_hidden"] == [".cache/", ".env", ".gitattributes"]
    assert "skipped hidden files: .cache/, .env, .gitattributes" in captured.err
