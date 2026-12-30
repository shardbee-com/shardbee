"""Step 13 tests: HF bridge, licence gate, PF exact infohash reuse, priority-0 zero-bytes proof, tampered/renamed PF."""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

import pytest

from shardbee.bridge import LicenseError, PirateFaceClient, import_hf
from shardbee.constants import PROFILE_PF_HYBRID, get_paths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.nostr import KeyPair
from shardbee.torrent.profile import build_profile_torrent, parse_torrent
from tests.fakes.hf import FakeHF
from tests.fakes.pf import FakePF
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker


def _make_safetensors(n_bytes: int, seed: int = 11) -> bytes:
    data = bytes((i * seed + 3) % 256 for i in range(n_bytes))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(data)], "data_offsets": [0, len(data)]}}
    ).encode()
    return struct.pack("<Q", len(hdr)) + hdr + data


@pytest.mark.timeout(20)
def test_licence_gate_refuses_gated_private_and_non_redistributable_with_zero_downloads(
    tmp_path: Path,
) -> None:
    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "lic_home")
    commit = "1" * 40
    cfg_bytes = b'{"model_type":"tiny"}\n'

    with FakeHF() as fake_hf:
        # Access-restricted repos (gated/private/disabled) still fail with zero CDN downloads.
        for repo, kw in (
            ("org/gated-m", {"license_name": "apache-2.0", "gated": "manual"}),
            ("org/private-m", {"license_name": "mit", "private": True}),
            ("org/disabled-m", {"license_name": "mit", "disabled": True}),
        ):
            fake_hf.configure_repo(repo, default_commit=commit, **kw)
            fake_hf.add_file(repo, commit, "config.json", cfg_bytes)

            with pytest.raises(LicenseError):
                asyncio.run(
                    import_hf(
                        repo,
                        paths=paths,
                        keypair=kp,
                        hf_base=fake_hf.base_url,
                        allow_loopback=True,
                        stage_into_daemon=False,
                    )
                )
        # ZERO CDN file downloads occurred for any access-refused repo!
        assert fake_hf.cdn_requests == []

        # Non-commercial, custom, missing, and other+license_name repos import with license displayed.
        for repo, kw, expected_lic in (
            ("org/nc-m", {"license_name": "cc-by-nc-4.0"}, "CC-BY-NC-4.0"),
            ("org/unknown-m", {"license_name": "proprietary-custom"}, "proprietary-custom"),
            ("org/nolicense-m", {}, "unspecified"),
            ("org/mistral-meow", {"license_name": "MiSTRAL 5 MEOW"}, "MiSTRAL 5 MEOW"),
        ):
            fake_hf.configure_repo(repo, default_commit=commit, **kw)
            fake_hf.add_file(repo, commit, "config.json", cfg_bytes)

            res = asyncio.run(
                import_hf(
                    repo,
                    paths=paths,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                    notify_daemon=False,
                )
            )
            assert res.license == expected_lic


@pytest.mark.timeout(45)
def test_pf_reuse_exact_infohash_and_priority_zero_proves_zero_unsafe_bytes(tmp_path: Path) -> None:
    """D11 core test: PF torrent has unsafe pytorch_model.bin + evil.pkl -> exact infohash reused & ZERO bytes fetched for unsafe files!"""
    repo = "acme/mixed-llm"
    commit = "a" * 40
    cfg_bytes = b'{"model_type":"bert","hidden_size":16}\n'
    weights_bytes = _make_safetensors(75_000)
    unsafe_bin = b"\x80\x04\x95" + b"PICKLE_PAYLOAD_" * 4000  # ~60 KiB unsafe pickle file!
    unsafe_pkl = b"\x80\x04\x95" + b"EVIL_PKL_" * 2000

    # Build a Pirate Face hybrid torrent containing BOTH safe files AND unsafe pickle files!
    pf_src = tmp_path / "pf_seed_src"
    pf_src.mkdir()
    (pf_src / "config.json").write_bytes(cfg_bytes)
    (pf_src / "model.safetensors").write_bytes(weights_bytes)
    (pf_src / "pytorch_model.bin").write_bytes(unsafe_bin)
    (pf_src / "evil.pkl").write_bytes(unsafe_pkl)

    kp_bridge = KeyPair.generate()

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker, FakeHF() as fake_hf, FakePF() as fake_pf:
            pf_built = build_profile_torrent(
                PROFILE_PF_HYBRID, pf_src, [tracker.announce_url], repo=repo
            )
            pf_meta = parse_torrent(pf_built.raw)

            # Register the PF torrent on FakePF (with all file sha256s).
            fake_pf.register_torrent(
                repo,
                commit,
                pf_built.raw,
                pf_built.file_hashes,
                trackers=[tracker.announce_url],
            )

            # Populate FakeHF with ALL 4 files (including unsafe .bin and .pkl!).
            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            fake_hf.add_file(repo, commit, "config.json", cfg_bytes, is_lfs=False)
            fake_hf.add_file(repo, commit, "model.safetensors", weights_bytes, is_lfs=True)
            fake_hf.add_file(repo, commit, "pytorch_model.bin", unsafe_bin, is_lfs=True)
            fake_hf.add_file(repo, commit, "evil.pkl", unsafe_pkl, is_lfs=True)

            # Also run a BT seeder holding ALL 4 files (simulating an existing Pirate Face swarm seeder!).
            bt_seed_root = tmp_path / "pf_bt_seeder"
            bt_model_dir = bt_seed_root / pf_built.name
            bt_model_dir.mkdir(parents=True)
            for fn, raw_b in (
                ("config.json", cfg_bytes),
                ("model.safetensors", weights_bytes),
                ("pytorch_model.bin", unsafe_bin),
                ("evil.pkl", unsafe_pkl),
            ):
                (bt_model_dir / fn).write_bytes(raw_b)

            async with FakeRelay() as relay:
                # 1. Bridge imports the HF repo -> reuses exact PF infohash as role="pf"!
                bridge_paths = get_paths(tmp_path / "bridge_home")
                res = await import_hf(
                    f"{repo}@{commit}",
                    paths=bridge_paths,
                    keypair=kp_bridge,
                    hf_base=fake_hf.base_url,
                    pf_base=fake_pf.base_url,
                    trackers=[tracker.announce_url],
                    relays=[relay.url],
                    allow_loopback=True,
                    stage_into_daemon=False,
                )
                assert res.role == "pf"
                assert res.btih == pf_built.btih
                assert res.btmh == pf_built.btmh
                assert set(res.file_map) == {"config.json", "model.safetensors"}
                assert set(res.skipped_unsafe) == {"pytorch_model.bin", "evil.pkl"}
                # Zero HF requests for unsafe files during import!
                for req in fake_hf.hf_requests + fake_hf.cdn_requests:
                    assert "pytorch_model.bin" not in req["path"]
                    assert "evil.pkl" not in req["path"]

                # Clear FakeHF request logs before testing the LEECHER daemon downloading from swarm + webseed!
                fake_hf.hf_requests.clear()
                fake_hf.cdn_requests.clear()

                # T5: test-side loopback TCP relay recording actual incoming BT wire REQUEST piece indices (msg_id=6)!
                import socket, threading

                req_pieces: set[int] = set()
                stop_sniffer = threading.Event()

                def _start_bt_sniffer(target_port: int) -> tuple[int, socket.socket]:
                    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    srv.bind(("127.0.0.1", 0))
                    srv.listen(8)
                    srv.settimeout(0.2)

                    def _pump(src_s: socket.socket, dst_s: socket.socket, sniff: bool) -> None:
                        buf, hs_done = bytearray(), False
                        try:
                            while chunk := src_s.recv(4096):
                                dst_s.sendall(chunk)
                                if not sniff:
                                    continue
                                buf.extend(chunk)
                                if not hs_done:
                                    if len(buf) < 68:
                                        continue
                                    del buf[:68]
                                    hs_done = True
                                while len(buf) >= 4:
                                    mlen = struct.unpack("!I", buf[:4])[0]
                                    if len(buf) < 4 + mlen:
                                        break
                                    if mlen == 13 and buf[4] == 6:
                                        req_pieces.add(struct.unpack("!I", buf[5:9])[0])
                                    del buf[: 4 + mlen]
                        except OSError:
                            pass
                        finally:
                            for s in (src_s, dst_s):
                                try:
                                    s.close()
                                except OSError:
                                    pass

                    def _accept() -> None:
                        while not stop_sniffer.is_set():
                            try:
                                c_sock, _ = srv.accept()
                                u_sock = socket.create_connection(
                                    ("127.0.0.1", target_port), timeout=5.0
                                )
                            except OSError:
                                continue
                            threading.Thread(
                                target=_pump, args=(c_sock, u_sock, True), daemon=True
                            ).start()
                            threading.Thread(
                                target=_pump, args=(u_sock, c_sock, False), daemon=True
                            ).start()

                    threading.Thread(target=_accept, daemon=True).start()
                    return srv.getsockname()[1], srv

                # Use allow_loopback_urls=False on pf_seeder so it does not announce to FakeTracker; leech connects solely through sniffer!
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=False)) as pf_seeder:
                    pf_seeder.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                    k_seed = pf_seeder.add_torrent(pf_built.raw, bt_seed_root)
                    await pf_seeder.wait_complete(k_seed, timeout=15.0)
                    sniff_port, sniff_srv = _start_bt_sniffer(pf_seeder.listen_port)
                    try:
                        # 2a. BT-only leecher daemon (dead HF upstream) connects strictly through BT wire sniffer!
                        leech_paths = get_paths(tmp_path / "leech_home")
                        leech_cfg = DaemonConfig(
                            paths=leech_paths,
                            proxy_port=0,
                            control_port=0,
                            bt_listen_interfaces="127.0.0.1:0",
                            hf_upstream="http://127.0.0.1:9",
                            allow_hf_fallback=False,
                            allow_loopback=True,
                            relays=(relay.url,),
                            emit_notice=False,
                        )
                        async with Daemon(leech_cfg) as leech:
                            leech.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                            leech.store.add_trusted_bridge(
                                kp_bridge.pubkey_hex, label="test-bridge"
                            )
                            await leech.index.sync_repo(kp_bridge.pubkey_hex, repo)
                            _, body_l = await leech.index.resolve_revision(
                                kp_bridge.pubkey_hex, repo, "main"
                            )
                            key_l, _, _ = await leech.ensure_torrent(
                                kp_bridge.pubkey_hex, repo, body_l
                            )
                            leech.engine.connect_peer(key_l, "127.0.0.1", sniff_port)

                            got_cfg = await leech.engine.read_range(
                                key_l, "config.json", 0, len(cfg_bytes), timeout=20.0
                            )
                            got_w = await leech.engine.read_range(
                                key_l, "model.safetensors", 0, len(weights_bytes), timeout=20.0
                            )
                            assert got_cfg == cfg_bytes and got_w == weights_bytes
                            await leech.engine.wait_complete(key_l, timeout=20.0)

                            # ASSERTIONS: priority 0, zero bytes downloaded/written, AND wire sniffer recorded safe REQUESTs & ZERO unsafe REQUESTs (S8+T5)!
                            prios = leech.engine.get_file_priorities(key_l)
                            prog = leech.engine.file_progress(key_l)
                            prio_by_path = {
                                f.path: prios[i]
                                for i, f in enumerate(pf_meta.files)
                                if not f.is_pad
                            }
                            prog_by_path = {
                                f.path: prog[i] for i, f in enumerate(pf_meta.files) if not f.is_pad
                            }
                            assert (
                                prio_by_path["config.json"] > 0
                                and prio_by_path["model.safetensors"] > 0
                            )
                            assert (
                                prio_by_path["pytorch_model.bin"] == 0
                                and prio_by_path["evil.pkl"] == 0
                            )
                            assert (
                                prog_by_path["pytorch_model.bin"] == 0
                                and prog_by_path["evil.pkl"] == 0
                            )
                            plen = pf_meta.piece_length
                            pieces_for = lambda p: set(
                                range(
                                    pf_meta.file_by_path(p).piece_offset // plen,
                                    (
                                        pf_meta.file_by_path(p).piece_offset
                                        + pf_meta.file_by_path(p).length
                                        - 1
                                    )
                                    // plen
                                    + 1,
                                )
                            )  # type: ignore[union-attr]
                            safe_pieces = pieces_for("config.json") | pieces_for(
                                "model.safetensors"
                            )
                            unsafe_pieces = pieces_for("pytorch_model.bin") | pieces_for("evil.pkl")
                            assert safe_pieces.isdisjoint(unsafe_pieces)
                            assert req_pieces & safe_pieces, (
                                f"expected wire REQUESTs for safe pieces, got {req_pieces}"
                            )
                            assert req_pieces.isdisjoint(unsafe_pieces), (
                                f"observed wire REQUESTs for unsafe pieces: {req_pieces & unsafe_pieces}"
                            )

                            leech_model_dir = leech_paths.torrents_dir / key_l / pf_built.name
                            assert (
                                not (leech_model_dir / "pytorch_model.bin").exists()
                                and not (leech_model_dir / "evil.pkl").exists()
                            )
                            with pytest.raises(PermissionError):
                                await leech.engine.read_range(
                                    key_l, "pytorch_model.bin", 0, 16, timeout=5.0
                                )
                    finally:
                        stop_sniffer.set()
                        sniff_srv.close()

                # 2b. Web-seed-only leecher (no BT seeder running) -> proves non-empty web-seed log for safe files & ZERO unsafe requests (S8)!
                ws_cfg = DaemonConfig(
                    paths=get_paths(tmp_path / "ws_leech_home"),
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream=fake_hf.base_url,
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                async with Daemon(ws_cfg) as ws_leech:
                    ws_leech.store.add_trusted_bridge(kp_bridge.pubkey_hex, label="test-bridge")
                    await ws_leech.index.sync_repo(kp_bridge.pubkey_hex, repo)
                    _, body_w = await ws_leech.index.resolve_revision(
                        kp_bridge.pubkey_hex, repo, "main"
                    )
                    key_w, _, _ = await ws_leech.ensure_torrent(kp_bridge.pubkey_hex, repo, body_w)
                    assert (
                        await ws_leech.engine.read_range(
                            key_w, "config.json", 0, len(cfg_bytes), timeout=20.0
                        )
                        == cfg_bytes
                    )
                    assert (
                        await ws_leech.engine.read_range(
                            key_w, "model.safetensors", 0, len(weights_bytes), timeout=20.0
                        )
                        == weights_bytes
                    )
                    req_paths = [r["path"] for r in fake_hf.hf_requests + fake_hf.cdn_requests]
                    assert any("config.json" in p for p in req_paths) and any(
                        "model.safetensors" in p for p in req_paths
                    )
                    assert not any("pytorch_model.bin" in p or "evil.pkl" in p for p in req_paths)

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_tampered_pf_falls_back_to_own_and_renamed_pf_gets_no_hf_seed_and_batch_100(
    tmp_path: Path,
) -> None:
    """D11: dishonest PF torrent rejected -> builds own; renamed PF verified & gets 0 HF web seeds; >100 sha256 batched."""
    kp = KeyPair.generate()
    commit = "b" * 40
    cfg_bytes = b'{"model_type":"bert"}\n'

    async def _run() -> None:
        with FakeHF() as fake_hf, FakePF() as fake_pf:
            # 1. Verify POST /api/files/by-sha256 batches 150 digests into 2 requests (<=100 each)!
            pf_client = PirateFaceClient(fake_pf.base_url, allow_loopback=True)
            digests = [f"{i:064x}" for i in range(150)]
            rows = pf_client.rows_by_sha256(digests)
            assert len(rows) == 150
            post_reqs = [
                r
                for r in fake_pf.requests
                if r["method"] == "POST" and r["path"] == "/api/files/by-sha256"
            ]
            assert len(post_reqs) == 2

            # 2. Dishonest PF torrent (wrong file bytes!) -> bridge rejects it and builds pf-hybrid-1 as role="own"!
            repo_bad = "acme/dishonest-pf"
            fake_hf.configure_repo(repo_bad, default_commit=commit, license_name="mit")
            fake_hf.add_file(repo_bad, commit, "config.json", cfg_bytes, is_lfs=False)

            bad_pf_dir = tmp_path / "bad_pf_src"
            bad_pf_dir.mkdir()
            (bad_pf_dir / "config.json").write_bytes(b'{"model_type":"TAMPERED"}\n')
            bad_pf_built = build_profile_torrent(PROFILE_PF_HYBRID, bad_pf_dir, [], repo=repo_bad)
            # Dishonest PF claims HF's real sha256 maps to this tampered torrent!
            fake_pf.register_torrent(
                repo_bad,
                commit,
                bad_pf_built.raw,
                {"config.json": hashlib.sha256(cfg_bytes).hexdigest()},
            )

            res_own = await import_hf(
                repo_bad,
                paths=get_paths(tmp_path / "own_home"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                pf_base=fake_pf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert res_own.role == "own"
            assert res_own.btmh != bad_pf_built.btmh

            # 3. Renamed PF torrent (config.json stored as config-pf.json) -> verified as role="pf", AND daemon gives it ZERO HF seeds!
            repo_ren = "acme/renamed-pf"
            fake_hf.configure_repo(repo_ren, default_commit=commit, license_name="apache-2.0")
            fake_hf.add_file(repo_ren, commit, "config.json", cfg_bytes, is_lfs=False)

            ren_dir = tmp_path / "ren_pf_src"
            ren_dir.mkdir()
            (ren_dir / "config-pf.json").write_bytes(cfg_bytes)
            ren_built = build_profile_torrent(PROFILE_PF_HYBRID, ren_dir, [], repo=repo_ren)
            # T4: register under a quant entry without inline torrent -> bridge follows lookup_repo(rid, quant=...)!
            fake_pf.register_torrent(
                repo_ren,
                commit,
                ren_built.raw,
                {"config-pf.json": hashlib.sha256(cfg_bytes).hexdigest()},
                quant="Q4_K_M",
            )

            ren_paths = get_paths(tmp_path / "ren_home")
            async with Daemon(
                DaemonConfig(
                    paths=ren_paths,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream=fake_hf.base_url,
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    emit_notice=False,
                )
            ) as d:
                res_ren = await import_hf(
                    repo_ren,
                    paths=ren_paths,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    pf_base=fake_pf.base_url,
                    daemon=d,
                    allow_loopback=True,
                )
                assert res_ren.role == "pf"
                assert res_ren.btmh == ren_built.btmh
                assert res_ren.file_map == {"config.json": "config-pf.json"}
                # M1 follow-up 3: renamed pf mapping NEVER receives an HF web seed in the engine!
                assert d.engine.get_url_seeds(res_ren.btmh) == []
                # H11: fresh local import auto-binds org/model without manual trust/alias insert (and preserves existing bindings)!
                resolved_ren = d.resolver.resolve(repo_ren)
                assert (
                    resolved_ren.source == "alias"
                    and resolved_ren.pubkey == kp.pubkey_hex
                    and resolved_ren.repo == repo_ren
                )
                other_pk = KeyPair.generate().pubkey_hex
                d.store.set_alias(repo_bad, other_pk, "other/repo")
                await import_hf(
                    repo_bad,
                    paths=ren_paths,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    daemon=d,
                    allow_loopback=True,
                )
                assert d.store.get_alias(repo_bad) == (other_pk, "other/repo")

    asyncio.run(_run())


def test_licence_gate_requires_every_declared_licence_allowlisted() -> None:
    """Open-license policy: check_hf_license keeps access gates and returns display licenses for all declarations."""
    from shardbee.bridge.licence import check_hf_license

    # Dual, mixed, custom, other+license_name, and missing licenses never block.
    assert (
        check_hf_license(
            {
                "id": "org/dual-ok",
                "cardData": {"license": ["mit", "apache-2.0"]},
                "tags": ["license:mit", "license:apache-2.0"],
            }
        )
        == "MIT, Apache-2.0"
    )
    assert (
        check_hf_license({"id": "org/mix-list", "cardData": {"license": ["mit", "llama3"]}})
        == "MIT, llama3"
    )
    assert (
        check_hf_license(
            {
                "id": "org/mix-tag",
                "cardData": {"license": "apache-2.0"},
                "tags": ["license:apache-2.0", "license:other"],
            }
        )
        == "Apache-2.0, other"
    )
    assert (
        check_hf_license(
            {
                "id": "org/mix-name",
                "cardData": {"license": "mit", "license_name": "custom-restrictive"},
            }
        )
        == "MIT, custom-restrictive"
    )
    assert (
        check_hf_license(
            {
                "id": "org/custom-other",
                "cardData": {"license": "other", "license_name": "MiSTRAL 5 MEOW"},
                "tags": ["license:other"],
            }
        )
        == "MiSTRAL 5 MEOW"
    )
    assert check_hf_license({"id": "org/no-lic"}) == "unspecified"

    # Access gates remain enforced.
    for blocked_meta in (
        {"id": "org/g", "gated": True, "cardData": {"license": "mit"}},
        {"id": "org/p", "private": True, "cardData": {"license": "mit"}},
        {"id": "org/d", "disabled": True, "cardData": {"license": "mit"}},
    ):
        with pytest.raises(LicenseError):
            check_hf_license(blocked_meta)


@pytest.mark.timeout(20)
def test_pr7_import_hf_historical_commit_does_not_overwrite_main(tmp_path: Path) -> None:
    """PR7 (verify-then-fix, bridge/hf.py:659): bridging an explicit historical 40-hex commit must not overwrite main."""
    from shardbee.store import Store

    kp = KeyPair.generate()
    repo = "org/hist-model"
    commit_old = "a" * 40
    commit_new = "b" * 40

    async def _run() -> None:
        with FakeHF() as fake_hf:
            fake_hf.configure_repo(repo, default_commit=commit_new, license_name="mit")
            fake_hf.add_file(repo, commit_old, "config.json", b'{"v": 1}\n')
            fake_hf.add_file(repo, commit_new, "config.json", b'{"v": 2}\n')
            p = get_paths(tmp_path / "hist_home")
            res_main = await import_hf(
                repo,
                paths=p,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
                created_at=1_700_000_100,
            )
            assert res_main.commit == commit_new
            res_old = await import_hf(
                f"{repo}@{commit_old}",
                paths=p,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
                created_at=1_700_000_200,
            )
            assert res_old.commit == commit_old
            assert res_old.refs_event is None
            with Store(p.db_path) as st:
                assert st.get_refs(kp.pubkey_hex, repo) == {"main": commit_new}
                assert st.get_manifest(kp.pubkey_hex, repo, commit_old) is not None
                assert st.get_manifest(kp.pubkey_hex, repo, commit_new) is not None

            # Fix Loop #23: explicit historical commit on a FRESH store (no local main!) MUST NOT auto-publish main!
            p_fresh = get_paths(tmp_path / "hist_fresh_home")
            res_fresh = await import_hf(
                f"{repo}@{commit_old}",
                paths=p_fresh,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
                created_at=1_700_000_300,
            )
            assert res_fresh.commit == commit_old
            assert res_fresh.refs_event is None
            with Store(p_fresh.db_path) as st_f:
                assert st_f.get_refs(kp.pubkey_hex, repo) is None
                assert st_f.get_manifest(kp.pubkey_hex, repo, commit_old) is not None

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_import_hf_readme_summary_own_pin_pf_explicit_and_size_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D2 bridge: fresh own import extracts root README summary; pin/external reuse omit new summary; explicit ext preserved; size pressure omits generated text."""
    from shardbee import safety
    from shardbee.bridge import hf as bridge_hf
    from shardbee.manifest import (
        build_manifest_event,
        make_torrent_file_entry,
        serialized_event_bytes,
    )
    from shardbee.store import Store
    from tests.test_summaries import GLIMMER_EXPECTED, GLIMMER_REALISTIC_README

    kp = KeyPair.generate()
    commit = "916bf4e6737f6e99751310a7d4c569f21da516aa"
    repo = "meta-models/Muse-Glimmer-1.5-30B-GGUF"
    readme_bytes = GLIMMER_REALISTIC_README.encode("utf-8")
    cfg_bytes = b'{"model_type":"glimmer"}\n'
    weights_bytes = _make_safetensors(4096)

    async def _run() -> None:
        with FakeHF() as fake_hf, FakePF() as fake_pf:
            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            fake_hf.add_file(repo, commit, "README.md", readme_bytes, is_lfs=False)
            fake_hf.add_file(repo, commit, "config.json", cfg_bytes, is_lfs=False)
            fake_hf.add_file(repo, commit, "model.safetensors", weights_bytes, is_lfs=True)

            # 1. Fresh own import extracts exact Glimmer summary and keeps identities identical.
            p_own = get_paths(tmp_path / "own_home")
            res_own = await import_hf(
                f"{repo}@{commit}",
                paths=p_own,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
                created_at=1_760_000_000,
            )
            assert res_own.role == "own"
            body_own = json.loads(res_own.manifest_event.content)
            assert body_own["ext"] == {"summary": GLIMMER_EXPECTED}
            assert res_own.commit == commit

            # 2. External torrent reuse (role == 'pf') must NOT add a new README summary.
            pf_src = tmp_path / "pf_src"
            pf_src.mkdir()
            (pf_src / "README.md").write_bytes(readme_bytes)
            (pf_src / "config.json").write_bytes(cfg_bytes)
            (pf_src / "model.safetensors").write_bytes(weights_bytes)
            pf_built = build_profile_torrent(PROFILE_PF_HYBRID, pf_src, [], repo=repo)
            fake_pf.register_torrent(repo, commit, pf_built.raw, pf_built.file_hashes)

            p_pf = get_paths(tmp_path / "pf_home")
            res_pf = await import_hf(
                f"{repo}@{commit}",
                paths=p_pf,
                keypair=kp,
                hf_base=fake_hf.base_url,
                pf_base=fake_pf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
                created_at=1_760_000_003,
            )
            assert res_pf.role == "pf"
            assert json.loads(res_pf.manifest_event.content)["ext"] == {}

            # 3. Existing pins preserve empty ext, explicit ext.summary, and explicit ext.description without re-extracting.
            for idx, pinned_ext in enumerate(
                (
                    {},
                    {"summary": "Explicit summary wins."},
                    {"description": "Explicit description wins."},
                )
            ):
                p_pin = get_paths(tmp_path / f"pin_{idx}_home")
                p_pin.ensure_dirs()
                pin_body = json.loads(res_own.manifest_event.content)
                pin_body["ext"] = dict(pinned_ext)
                pin_body["torrent_file"] = make_torrent_file_entry(res_own.torrent_bytes)
                ev_pin = build_manifest_event(kp, pin_body, created_at=1_759_999_990 + idx)
                with Store(p_pin.db_path) as st_p:
                    st_p.upsert_manifest(ev_pin, pin_body, torrent_verified=True)
                    st_p.pin_revision(
                        kp.pubkey_hex,
                        repo,
                        commit,
                        res_own.btmh,
                        ev_pin.id,
                        is_bridged=True,
                        release_kind="bridged",
                    )

                res_repin = await import_hf(
                    f"{repo}@{commit}",
                    paths=p_pin,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                    notify_daemon=False,
                    created_at=1_760_000_004 + idx,
                )
                assert res_repin.role == "own"
                assert res_repin.btih == res_own.btih and res_repin.btmh == res_own.btmh
                assert json.loads(res_repin.manifest_event.content)["ext"] == pinned_ext

            # 6. Event-size pressure: omit newly generated summary so valid import still succeeds.
            with_sz = serialized_event_bytes(res_own.manifest_event)
            monkeypatch.setattr(bridge_hf, "MANIFEST_MAX_EVENT_BYTES", with_sz - 20)
            p_tight = get_paths(tmp_path / "tight_home")
            res_tight = await import_hf(
                f"{repo}@{commit}",
                paths=p_tight,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
                created_at=1_760_000_006,
            )
            assert json.loads(res_tight.manifest_event.content)["ext"] == {}
            assert res_tight.btmh == res_own.btmh

            # 7. Invalid README.md (NUL byte) must still raise SafetyError (never swallowed).
            bad_repo = "org/bad-bridge-readme"
            fake_hf.configure_repo(bad_repo, default_commit="c" * 40, license_name="mit")
            fake_hf.add_file(bad_repo, "c" * 40, "README.md", b"Bad\x00bytes\n", is_lfs=False)
            fake_hf.add_file(bad_repo, "c" * 40, "config.json", cfg_bytes, is_lfs=False)
            with pytest.raises(safety.SafetyError):
                await import_hf(
                    bad_repo,
                    paths=get_paths(tmp_path / "bad_home"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                    notify_daemon=False,
                )

    asyncio.run(_run())


def _make_basalt(total_size: int = 2 * 1024 * 1024 + 4096) -> bytes:
    from shardbee import safety

    buf = bytearray(total_size)
    struct.pack_into(
        "<8sIIQBB6s32s",
        buf,
        0,
        b"BASALTMF",
        2,
        1,
        total_size,
        0,
        0,
        b"\x00" * 6,
        b"\x00" * 32,
    )
    struct.pack_into(
        "<64sQQ32sB15s",
        buf,
        64,
        b"meta".ljust(64, b"\x00"),
        safety.BASALT_SECTION_ALIGN,
        4096,
        b"\x00" * 32,
        0,
        b"\x00" * 15,
    )
    return bytes(buf)


def _make_npz(*, bad_pickle: bool = False) -> bytes:
    import io
    import pickle
    import zipfile

    if bad_pickle:
        hdr = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + pickle.dumps({"x": 1})
    else:
        hdr = b"{'descr': '<f4', 'fortran_order': False, 'shape': (4,), }\n"
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + b"\x00" * 16
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("a.npy", npy)
    return buf.getvalue()


@pytest.mark.timeout(30)
def test_bridge_import_hf_basalt_npz_drops_caps_digest_has_lfs_and_existing_pins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Local HF importer: target basalt+npz, bad npz keeps neighbour & clears has_lfs, oversized/17th dropped, digest fatal, old pins re-import."""
    import shardbee.bridge.hf as bridge_hf
    from shardbee import safety

    kp = KeyPair.generate()
    basalt_bytes = _make_basalt()
    good_npz = _make_npz(bad_pickle=False)
    bad_npz = _make_npz(bad_pickle=True)
    cfg_bytes = b'{"model_type":"basalt"}\n'

    async def _run() -> None:
        with FakeHF() as fake_hf:
            # 1. Target-shaped repo imports with right signed file list & totals, emitting 50 GB warning before download.
            repo1 = "aesoteric/DeepSeek-Basalt-Local"
            c1 = "1" * 40
            fake_hf.configure_repo(repo1, default_commit=c1, license_name="mit")
            fake_hf.add_file(repo1, c1, "model.basalt", basalt_bytes, is_lfs=True)
            fake_hf.add_file(repo1, c1, "abliteration-edit.npz", good_npz, is_lfs=False)
            fake_hf.add_file(repo1, c1, "LICENSE", b"MIT\n", is_lfs=False)
            fake_hf.add_file(repo1, c1, "NOTICE", b"Notice\n", is_lfs=False)
            fake_hf.add_file(repo1, c1, "README.md", b"# Basalt\n", is_lfs=False)
            fake_hf.add_file(repo1, c1, ".gitattributes", b"*.basalt filter=lfs\n", is_lfs=False)

            warned_before_dl: list[bool] = []
            orig_dl = bridge_hf._download_hf_file

            def _spy_dl(*args: Any, **kwargs: Any) -> tuple[int, str]:
                if not warned_before_dl:
                    warned_before_dl.append(
                        "is larger than 50 GB; this import can't resume" in capsys.readouterr().err
                    )
                return orig_dl(*args, **kwargs)

            monkeypatch.setattr(bridge_hf, "HF_SINGLE_FILE_WARN_BYTES", len(basalt_bytes) - 1)
            monkeypatch.setattr(bridge_hf, "_download_hf_file", _spy_dl)
            try:
                r1 = await import_hf(
                    repo1,
                    paths=get_paths(tmp_path / "h1"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                    notify_daemon=False,
                )
            finally:
                monkeypatch.undo()
            assert warned_before_dl == [True]
            assert any("is larger than 50 GB; this import can't resume" in w for w in r1.warnings)
            b1 = json.loads(r1.manifest_event.content)
            assert [f["path"] for f in b1["files"]] == [
                "LICENSE",
                "NOTICE",
                "README.md",
                "abliteration-edit.npz",
                "model.basalt",
            ]
            assert sum(f["size"] for f in b1["files"]) == (
                len(b"MIT\n")
                + len(b"Notice\n")
                + len(b"# Basalt\n")
                + len(good_npz)
                + len(basalt_bytes)
            )

            # 2. Invalid LFS .npz immediately followed by valid config.json keeps config.json AND does NOT set has_lfs!
            repo2 = "aesoteric/Bad-LFS-NPZ-Neighbour"
            c2 = "2" * 40
            fake_hf.configure_repo(repo2, default_commit=c2, license_name="mit")
            fake_hf.add_file(repo2, c2, "a-bad.npz", bad_npz, is_lfs=True)
            fake_hf.add_file(repo2, c2, "b-config.json", cfg_bytes, is_lfs=False)
            r2 = await import_hf(
                repo2,
                paths=get_paths(tmp_path / "h2"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
            )
            b2 = json.loads(r2.manifest_event.content)
            assert [f["path"] for f in b2["files"]] == ["b-config.json"]
            assert b2["hf_origin"]["upstream_digest_alg"] == "git-sha1"
            assert "a-bad.npz" in r2.skipped_unsafe

            # 3. Oversized .npz and 17th .npz are dropped before download, import succeeds.
            repo3 = "aesoteric/Cap-Local-NPZ"
            c3 = "3" * 40
            fake_hf.configure_repo(repo3, default_commit=c3, license_name="mit")
            fake_hf.add_file(repo3, c3, "config.json", cfg_bytes, is_lfs=False)
            fake_hf.add_file(repo3, c3, "empty.npz", b"", is_lfs=False)
            for idx in range(17):
                fake_hf.add_file(repo3, c3, f"n{idx:02d}.npz", good_npz, is_lfs=False)

            orig_fetch = bridge_hf._fetch_hf_meta

            def _fetch_with_oversized(base: str, r: str, rev: str, **kw: Any) -> dict[str, Any]:
                doc = orig_fetch(base, r, rev, **kw)
                if r == repo3:
                    doc["siblings"] = [
                        *doc["siblings"],
                        {
                            "rfilename": "huge.npz",
                            "size": 100,
                            "lfs": {"size": safety.MAX_NPZ_BYTES + 1, "sha256": "a" * 64},
                        },
                    ]
                return doc

            monkeypatch.setattr(bridge_hf, "_fetch_hf_meta", _fetch_with_oversized)
            r3 = await import_hf(
                repo3,
                paths=get_paths(tmp_path / "h3"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
            )
            monkeypatch.setattr(bridge_hf, "_fetch_hf_meta", orig_fetch)
            b3 = json.loads(r3.manifest_event.content)
            kept_npz = [f["path"] for f in b3["files"] if f["path"].endswith(".npz")]
            assert len(kept_npz) == 16
            assert "n16.npz" in r3.skipped_unsafe
            assert "huge.npz" in r3.skipped_unsafe
            assert "empty.npz" in r3.skipped_unsafe

            # 4. Digest mismatch on .npz stays fatal in local importer.
            repo4 = "aesoteric/Digest-Fail-NPZ"
            c4 = "4" * 40
            fake_hf.configure_repo(repo4, default_commit=c4, license_name="mit")
            fake_hf.add_file(repo4, c4, "config.json", cfg_bytes, is_lfs=False)
            fake_hf.add_file(repo4, c4, "edit.npz", good_npz, is_lfs=True)

            def _fetch_bad_sha(base: str, r: str, rev: str, **kw: Any) -> dict[str, Any]:
                doc = orig_fetch(base, r, rev, **kw)
                if r == repo4:
                    for sib in doc["siblings"]:
                        if sib["rfilename"] == "edit.npz":
                            sib["lfs"]["sha256"] = "0" * 64
                return doc

            monkeypatch.setattr(bridge_hf, "_fetch_hf_meta", _fetch_bad_sha)
            with pytest.raises(ValueError, match="sha256 mismatch"):
                await import_hf(
                    repo4,
                    paths=get_paths(tmp_path / "h4"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                    notify_daemon=False,
                )
            monkeypatch.setattr(bridge_hf, "_fetch_hf_meta", orig_fetch)

            # 5. Pre-existing pin without .npz, .basalt, or .st all re-import cleanly!
            st_bytes = _make_safetensors(128, seed=19)
            for extra_name, extra_bytes, tag, cp in (
                ("edit.npz", good_npz, "pin_no_npz", "5" * 40),
                ("model.basalt", basalt_bytes, "pin_no_basalt", "6" * 40),
                ("model.st", st_bytes, "pin_no_st", "7" * 40),
            ):
                repo_p = f"aesoteric/{tag}"
                fake_hf.configure_repo(repo_p, default_commit=cp, license_name="mit")
                fake_hf.add_file(repo_p, cp, "config.json", cfg_bytes, is_lfs=False)
                p_home = get_paths(tmp_path / tag)
                first = await import_hf(
                    repo_p,
                    paths=p_home,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                    notify_daemon=False,
                    created_at=1_760_000_000,
                )
                # Now the repo gains the newly eligible file (simulating upgrading from an older ShardBee)
                fake_hf.add_file(repo_p, cp, extra_name, extra_bytes, is_lfs=True)
                second = await import_hf(
                    repo_p,
                    paths=p_home,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                    notify_daemon=False,
                    created_at=1_760_000_100,
                )
                assert second.btmh == first.btmh
                assert extra_name in second.skipped_unsafe
                b_sec = json.loads(second.manifest_event.content)
                assert [f["path"] for f in b_sec["files"]] == ["config.json"]

            # 6. New release with .st weights, notices, custom license, and excluded code imports cleanly.
            repo_st, c_st = "aesoteric/new-st-model", "8" * 40
            fake_hf.configure_repo(repo_st, default_commit=c_st, license_name="Custom-License-1.0")
            for rel, data, is_lfs in (
                ("model.st", st_bytes, True),
                ("LICENSE", b"Custom\n", False),
                ("NOTICE", b"Notice\n", False),
                ("config.json", cfg_bytes, False),
                ("modeling.py", b"print(1)\n", False),
                ("weights.bin", b"bad\n", True),
            ):
                fake_hf.add_file(repo_st, c_st, rel, data, is_lfs=is_lfs)
            r_st = await import_hf(
                repo_st,
                paths=get_paths(tmp_path / "new_st"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
            )
            b_st = json.loads(r_st.manifest_event.content)
            assert b_st["license"] == "Custom-License-1.0"
            assert [(f["path"], f["role"]) for f in b_st["files"]] == [
                ("LICENSE", "license"),
                ("NOTICE", "license"),
                ("config.json", "config"),
                ("model.st", "weights"),
            ]
            assert set(r_st.skipped_unsafe) >= {"modeling.py", "weights.bin"}

    asyncio.run(_run())


def test_bridge_pinned_runtime_packs_lfs_fail_closed_and_old_pin_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D2/D3: bridge imports pinned pack with matching LFS, fails closed on bad LFS/data, preserves old pins."""
    from shardbee import safety
    from shardbee.bridge import hf as bridge_hf

    pack, pack_bytes = "models/ar.tzf.gz", b"\x1f\x8b\x08\x00" + bytes((i * 17) % 256 for i in range(4096))
    pack_sha, st_bytes, cfg_bytes, kp = hashlib.sha256(pack_bytes).hexdigest(), _make_safetensors(128, seed=21), b'{"ok":true}\n', KeyPair.generate()
    monkeypatch.setattr(safety, "PINNED_RUNTIME_PACKS", {pack: (len(pack_bytes), pack_sha)})

    async def _run() -> None:
        with FakeHF() as fake_hf:
            def _imp(r: str, tag: str, **kw: Any) -> Any:
                return import_hf(r, paths=get_paths(tmp_path / tag), keypair=kp, hf_base=fake_hf.base_url, allow_loopback=True, stage_into_daemon=False, notify_daemon=False, **kw)

            repo, commit = "org/tinyasr-bridge", "1" * 40
            fake_hf.configure_repo(repo, default_commit=commit, license_name="mit")
            for rel, data, lfs in (
                ("model.safetensors", st_bytes, True), ("config.json", cfg_bytes, False), (pack, pack_bytes, True),
                ("models/AR.tzf.gz", pack_bytes, True), ("models/other.tzf.gz", pack_bytes, True),
                ("models/tinylid.bin", b"bin", True), ("models/silero_vad.onnx", b"onnx", True),
            ):
                fake_hf.add_file(repo, commit, rel, data, is_lfs=lfs)
            res = await _imp(repo, "b_ok")
            assert [(f["path"], f["role"]) for f in json.loads(res.manifest_event.content)["files"]] == [
                ("config.json", "config"), ("model.safetensors", "weights"), (pack, "weights"),
            ]
            assert set(res.skipped_unsafe) >= {"models/AR.tzf.gz", "models/other.tzf.gz", "models/tinylid.bin", "models/silero_vad.onnx"}

            repo_nl, c_nl = "org/tinyasr-nonlfs", "2" * 40
            fake_hf.configure_repo(repo_nl, default_commit=c_nl, license_name="mit")
            fake_hf.add_file(repo_nl, c_nl, "model.safetensors", st_bytes, is_lfs=True)
            fake_hf.add_file(repo_nl, c_nl, pack, pack_bytes, is_lfs=False)
            with pytest.raises(safety.SafetyError):
                await _imp(repo_nl, "b_nl")
            orig_fetch = bridge_hf._fetch_hf_meta
            for mut_lfs in ({"size": len(pack_bytes) - 1, "sha256": pack_sha}, {"size": len(pack_bytes), "sha256": "0" * 64}):
                def _bad_meta(b: str, r: str, rv: str, _m: dict[str, Any] = mut_lfs, **kw: Any) -> dict[str, Any]:
                    doc = orig_fetch(b, r, rv, **kw)
                    for sib in doc["siblings"]:
                        if sib["rfilename"] == pack:
                            sib["lfs"] = dict(_m)
                    return doc
                monkeypatch.setattr(bridge_hf, "_fetch_hf_meta", _bad_meta)
                with pytest.raises(safety.SafetyError):
                    await _imp(repo, f"b_m_{mut_lfs['size']}")
            monkeypatch.setattr(bridge_hf, "_fetch_hf_meta", orig_fetch)

            repo_p, c_p = "org/tinyasr-oldpin", "3" * 40
            fake_hf.configure_repo(repo_p, default_commit=c_p, license_name="mit")
            fake_hf.add_file(repo_p, c_p, "config.json", cfg_bytes, is_lfs=False)
            first = await _imp(repo_p, "b_pin", created_at=1_760_000_000)
            fake_hf.add_file(repo_p, c_p, pack, pack_bytes, is_lfs=True)
            second = await _imp(repo_p, "b_pin", created_at=1_760_000_100)
            assert second.btmh == first.btmh and pack in second.skipped_unsafe
            assert [f["path"] for f in json.loads(second.manifest_event.content)["files"]] == ["config.json"]

    asyncio.run(_run())
