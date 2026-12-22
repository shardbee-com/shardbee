"""M4 Step 5 tests: OpenFaceClient (GET-only, neutral UA, caching, 400/404/429, placeholders) and shared verifier."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import struct
import threading
from pathlib import Path

import pytest

from shardbee import constants as sb_constants
from shardbee.bridge import (
    OpenFaceClient,
    OpenFaceError,
    OpenFaceOrderConflictError,
    PirateFaceError,
    import_hf,
    is_openface_url,
    verify_of_torrent_for_files,
)
from shardbee.cli import main as cli_main
from shardbee.constants import (
    NEUTRAL_USER_AGENT,
    OF_REUSE_DEFAULT,
    PROFILE_OF_CANONICAL,
    PROFILE_PF_HYBRID,
    get_paths,
)
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.index import Index
from shardbee.manifest import (
    PinConflictError,
    build_manifest_event,
    make_torrent_file_entry,
)
from shardbee.names import NameResolver
from shardbee.nostr import KeyPair
from shardbee.store import Store
from shardbee.torrent.of_canonical import build_of_torrent
from shardbee.torrent.profile import bdecode, bencode, build_profile_torrent, parse_torrent
from tests.fakes.hf import FakeHF
from tests.fakes.openface import FakeOpenFace
from tests.fakes.pf import FakePF
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker


@pytest.mark.timeout(20)
def test_openface_client_lookup_cache_placeholders_and_error_shapes(tmp_path: Path) -> None:
    commit = "a1b2c3d4e5f6" + "0" * 28
    repo = "acme/tiny-llm"
    src = tmp_path / "src"
    src.mkdir()
    cfg = b'{"model_type":"bert"}\n'
    weights = bytes((i * 7 + 1) % 256 for i in range(40_000))
    unsafe = b"\x80\x04\x95" + b"PICKLE" * 100
    (src / "config.json").write_bytes(cfg)
    (src / "model.safetensors").write_bytes(weights)
    (src / "pytorch_model.bin").write_bytes(unsafe)
    built = build_of_torrent(
        src,
        [
            "udp://tracker.openface.co:6969/announce",
            "udp://tracker.opentrackr.org:1337/announce",
        ],
        repo=repo,
        revision=commit,
        plen=32768,
    )

    cache_dir = tmp_path / "of_cache"
    with FakeOpenFace() as fake_of:
        fake_of.register_torrent(repo, commit, built.raw, built.file_hashes)
        fake_of.register_placeholder("acme/placeholder-model")
        fake_of.register_torrent(
            "acme/ds-only", commit, built.raw, built.file_hashes, repo_type="dataset"
        )
        fake_of.register_torrent(
            "acme/sub-model", commit, built.raw, built.file_hashes, subset="fp16"
        )
        fake_of.register_torrent(
            "acme/part-model",
            commit,
            built.raw,
            built.file_hashes,
            part_index=1,
            part_total=2,
        )

        client = OpenFaceClient(
            fake_of.base_url, allow_loopback=True, cache_dir=cache_dir, cache_ttl=300.0
        )

        # 1. Eligible verified model entry succeeds and caches across calls and client restarts.
        entry = client.lookup_repo(repo)
        assert entry is not None
        assert entry.repo_id == repo and entry.revision == commit
        assert entry.infohash_v1 == built.btih and entry.infohash_v2 == built.btmh
        assert entry.security_status == "caution_pickle" and entry.has_pickle_files is True
        assert all(not is_openface_url(t) for t in entry.trackers)
        assert "udp://tracker.opentrackr.org:1337/announce" in entry.trackers

        # Second call + fresh client with same cache_dir hit cache -> still only 1 HTTP request!
        assert client.lookup_repo(repo) == entry
        client2 = OpenFaceClient(
            fake_of.base_url, allow_loopback=True, cache_dir=cache_dir, cache_ttl=300.0
        )
        assert client2.lookup_repo(repo) == entry
        assert len(fake_of.requests) == 1
        assert fake_of.requests[0]["headers"].get("user-agent") == NEUTRAL_USER_AGENT
        assert "shardbee" not in fake_of.requests[0]["headers"].get("user-agent", "").lower()

        # 2. Torrent download hits /api/v1/torrents/<v2>.torrent; cached only after verification!
        raw_t = client.download_torrent(entry.infohash_v2)
        assert raw_t == built.raw
        assert client2.download_torrent(entry.infohash_v2) == built.raw
        torrent_reqs = [r for r in fake_of.requests if r["path"].startswith("/api/v1/torrents/")]
        assert len(torrent_reqs) == 2
        client.cache_verified_torrent(entry.infohash_v2, raw_t)
        assert client2.download_torrent(entry.infohash_v2) == built.raw
        torrent_reqs = [r for r in fake_of.requests if r["path"].startswith("/api/v1/torrents/")]
        assert len(torrent_reqs) == 2

        # 3. Placeholders (files:[], has_torrent_blob:false), datasets, subsets, parts, 404 -> None.
        assert client.lookup_repo("acme/placeholder-model") is None
        assert client.lookup_repo("acme/ds-only") is None
        assert client.lookup_repo("acme/sub-model") is None
        assert client.lookup_repo("acme/part-model") is None
        assert client.lookup_repo("acme/does-not-exist") is None

        # 4. 429 and 400 error bodies raise OpenFaceError with server error message.
        fake_of.inject_error(429, "rate limit exceeded")
        with pytest.raises(OpenFaceError, match="429.*rate limit"):
            client.lookup_repo("acme/rate-limited")
        fake_of.inject_error(400, "bad repo path")
        with pytest.raises(OpenFaceError, match="400.*bad repo path"):
            client.lookup_repo("acme/bad-req")
        with pytest.raises(OpenFaceError, match="invalid infohash_v2"):
            client.download_torrent("not-hex")

        # 5. Direct /ws/ call blocked client-side (zero /ws/ hits on FakeOpenFace!).
        with pytest.raises(OpenFaceError, match="/ws/"):
            client._get("/ws/model/acme/tiny-llm/x", accept="*/*", max_bytes=1024)

        # 6. Verify candidate OpenFace torrent against staged safe files (skips unsafe .bin!).
        staged = tmp_path / "staged"
        staged.mkdir()
        (staged / "config.json").write_bytes(cfg)
        (staged / "model.safetensors").write_bytes(weights)
        safe_files = {
            "config.json": (len(cfg), hashlib.sha256(cfg).hexdigest()),
            "model.safetensors": (len(weights), hashlib.sha256(weights).hexdigest()),
        }
        verified = verify_of_torrent_for_files(
            repo,
            commit,
            raw_t,
            staged,
            safe_files,
            entry=entry,
            enforce_profile_plen=False,
        )
        assert verified.meta.btmh == built.btmh
        assert verified.file_map == {
            "config.json": "config.json",
            "model.safetensors": "model.safetensors",
        }
        assert all(not is_openface_url(t) for t in verified.trackers)


@pytest.mark.timeout(20)
def test_openface_verifier_rejects_order_conflict_tamper_and_wrong_commit(tmp_path: Path) -> None:
    commit = "b" * 40
    repo = "acme/order-repo"
    src = tmp_path / "src"
    (src / "tokenizer").mkdir(parents=True)
    f1 = b'{"a":1}\n'
    f2 = b'{"b":2}\n'
    (src / "tokenizer.json").write_bytes(f1)
    (src / "tokenizer/sub.json").write_bytes(f2)
    oc_built = build_of_torrent(src, [], repo=repo, revision=commit, check_order=False)
    safe_files = {
        "tokenizer.json": (len(f1), hashlib.sha256(f1).hexdigest()),
        "tokenizer/sub.json": (len(f2), hashlib.sha256(f2).hexdigest()),
    }
    with pytest.raises(OpenFaceOrderConflictError):
        verify_of_torrent_for_files(repo, commit, oc_built.raw, src, safe_files)

    # Valid layout: test exact infohash mismatch, wrong commit, and tampered bytes.
    ok_src = tmp_path / "ok_src"
    ok_src.mkdir()
    a_bytes = json.dumps({"a": 1}).encode("utf-8")
    z_bytes = json.dumps({"z": "x" * 40_000}).encode("utf-8")  # unpadded multi-piece final file
    (ok_src / "a.json").write_bytes(a_bytes)
    (ok_src / "z.json").write_bytes(z_bytes)
    ok_built = build_of_torrent(ok_src, [], repo="acme/ok", revision=commit, plen=32768)
    ok_safe = {
        "a.json": (len(a_bytes), hashlib.sha256(a_bytes).hexdigest()),
        "z.json": (len(z_bytes), hashlib.sha256(z_bytes).hexdigest()),
    }
    v = verify_of_torrent_for_files(
        "acme/ok", commit, ok_built.raw, ok_src, ok_safe, enforce_profile_plen=False
    )
    assert v.meta.btmh == ok_built.btmh

    # Wrong commit -> name mismatch!
    with pytest.raises(OpenFaceError, match="info.name"):
        verify_of_torrent_for_files(
            "acme/ok", "c" * 40, ok_built.raw, ok_src, ok_safe, enforce_profile_plen=False
        )

    # Tampered staged file -> digest mismatch!
    bad_stage = tmp_path / "bad_stage"
    bad_stage.mkdir()
    (bad_stage / "a.json").write_bytes(a_bytes)
    (bad_stage / "z.json").write_bytes(b'{"z":"tampered"}')
    with pytest.raises(OpenFaceError, match="digest mismatch"):
        verify_of_torrent_for_files(
            "acme/ok", commit, ok_built.raw, bad_stage, ok_safe, enforce_profile_plen=False
        )


def _make_safetensors(n_bytes: int, seed: int = 11) -> bytes:
    data = bytes((i * seed + 3) % 256 for i in range(n_bytes))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(data)], "data_offsets": [0, len(data)]}}
    ).encode("utf-8")
    return struct.pack("<Q", len(hdr)) + hdr + data


@pytest.mark.timeout(45)
def test_openface_import_reuses_exact_infohash_and_wire_sniffer_zero_unsafe_requests(
    tmp_path: Path,
) -> None:
    """M4 step 6: import reuses exact OF infohash, omits openface.co URLs, zero unsafe REQUESTs."""
    repo = "acme/of-mixed"
    commit = "a1b2c3d4e5f6" + "7" * 28
    gitattr = b"*.safetensors filter=lfs\n"
    cfg_bytes = b'{"model_type":"bert","hidden_size":16}\n'
    weights_bytes = _make_safetensors(300_000, seed=17)  # > 1 piece at canonical 256 KiB
    unsafe_bin = b"\x80\x04\x95" + b"PICKLE_PAYLOAD_" * 4000
    tok_bytes = json.dumps({"vocab": ["a", "b", "c"], "tail": "z" * 1000}).encode("utf-8")

    of_src = tmp_path / "of_src"
    of_src.mkdir()
    all_files = {
        ".gitattributes": gitattr,
        "config.json": cfg_bytes,
        "model.safetensors": weights_bytes,
        "pytorch_model.bin": unsafe_bin,
        "tokenizer.json": tok_bytes,
    }
    for rel, content in all_files.items():
        (of_src / rel).write_bytes(content)

    kp_bridge = KeyPair.generate()

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker, FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            of_built = build_of_torrent(
                of_src,
                [
                    "udp://tracker.openface.co:6969/announce",
                    tracker.announce_url,
                ],
                repo=repo,
                revision=commit,
                web_seeds=[f"{fake_of.base_url}/ws/model/{repo}/{commit}/"],
            )
            of_meta = parse_torrent(of_built.raw)
            fake_of.register_torrent(
                repo,
                commit,
                of_built.raw,
                of_built.file_hashes,
                trackers=["udp://tracker.openface.co:6969/announce", tracker.announce_url],
                webseeds=[f"{fake_of.base_url}/ws/model/{repo}/{commit}/"],
            )

            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            for rel, content in all_files.items():
                fake_hf.add_file(
                    repo, commit, rel, content, is_lfs=rel.endswith((".safetensors", ".bin"))
                )

            bt_seed_root = tmp_path / "of_bt_seeder"
            bt_model_dir = bt_seed_root / of_built.name
            bt_model_dir.mkdir(parents=True)
            for rel, content in all_files.items():
                (bt_model_dir / rel).write_bytes(content)

            async with FakeRelay() as relay:
                bridge_paths = get_paths(tmp_path / "bridge_home")
                res = await import_hf(
                    f"{repo}@{commit}",
                    paths=bridge_paths,
                    keypair=kp_bridge,
                    hf_base=fake_hf.base_url,
                    of_base=fake_of.base_url,
                    relays=[relay.url],
                    allow_loopback=True,
                    stage_into_daemon=False,
                )
                assert res.role == "of"
                assert res.profile == PROFILE_OF_CANONICAL
                assert res.btih == of_built.btih
                assert res.btmh == of_built.btmh
                assert set(res.file_map) == {"config.json", "model.safetensors", "tokenizer.json"}
                assert set(res.skipped_unsafe) == {"pytorch_model.bin"}

                # D10: manifest contains ZERO openface.co URLs (torrent_file.urls, web_seeds, trackers, tags).
                m_body = json.loads(res.manifest_event.content)
                assert m_body["torrent_file"]["urls"] == []
                assert m_body["web_seeds"] == []
                assert all(not is_openface_url(t) for t in m_body["trackers"])
                assert "openface.co" not in json.dumps(
                    {
                        "torrents": m_body["torrents"],
                        "urls": m_body["torrent_file"]["urls"],
                        "web_seeds": m_body["web_seeds"],
                        "trackers": m_body["trackers"],
                        "tags": res.manifest_event.tags,
                    }
                )
                for req in fake_hf.hf_requests + fake_hf.cdn_requests:
                    assert "pytorch_model.bin" not in req["path"]
                    assert ".gitattributes" not in req["path"]

                # Wire sniffer between leecher daemon and OpenFace BT seeder!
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

                with LibtorrentEngine(SessionConfig(allow_loopback_urls=False)) as of_seeder:
                    of_seeder.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                    k_seed = of_seeder.add_torrent(of_built.raw, bt_seed_root)
                    await of_seeder.wait_complete(k_seed, timeout=15.0)
                    sniff_port, sniff_srv = _start_bt_sniffer(of_seeder.listen_port)
                    try:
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

                            assert (
                                await leech.engine.read_range(
                                    key_l, "config.json", 0, len(cfg_bytes), timeout=20.0
                                )
                                == cfg_bytes
                            )
                            assert (
                                await leech.engine.read_range(
                                    key_l, "model.safetensors", 0, len(weights_bytes), timeout=20.0
                                )
                                == weights_bytes
                            )
                            assert (
                                await leech.engine.read_range(
                                    key_l, "tokenizer.json", 0, len(tok_bytes), timeout=20.0
                                )
                                == tok_bytes
                            )
                            await leech.engine.wait_complete(key_l, timeout=20.0)

                            # Priorities & wire REQUEST assertions: ZERO requests for unsafe/unlisted pieces!
                            prios = leech.engine.get_file_priorities(key_l)
                            prog = leech.engine.file_progress(key_l)
                            prio_by_path = {
                                f.path: prios[i]
                                for i, f in enumerate(of_meta.files)
                                if not f.is_pad
                            }
                            prog_by_path = {
                                f.path: prog[i] for i, f in enumerate(of_meta.files) if not f.is_pad
                            }
                            assert prio_by_path[".gitattributes"] == 0
                            assert prio_by_path["pytorch_model.bin"] == 0
                            assert prog_by_path[".gitattributes"] == 0
                            assert prog_by_path["pytorch_model.bin"] == 0

                            plen = of_meta.piece_length
                            pieces_for = lambda name: set(
                                range(
                                    of_meta.file_by_path(name).piece_offset // plen,
                                    (
                                        of_meta.file_by_path(name).piece_offset
                                        + of_meta.file_by_path(name).length
                                        - 1
                                    )
                                    // plen
                                    + 1,
                                )
                            )  # type: ignore[union-attr]
                            safe_pieces = (
                                pieces_for("config.json")
                                | pieces_for("model.safetensors")
                                | pieces_for("tokenizer.json")
                            )
                            excluded_pieces = pieces_for(".gitattributes") | pieces_for(
                                "pytorch_model.bin"
                            )
                            assert safe_pieces.isdisjoint(excluded_pieces)
                            assert req_pieces & safe_pieces
                            assert req_pieces.isdisjoint(excluded_pieces), (
                                f"observed wire REQUESTs for excluded pieces: {req_pieces & excluded_pieces}"
                            )
                            leech_dir = leech_paths.torrents_dir / key_l / of_built.name
                            assert not (leech_dir / "pytorch_model.bin").exists()
                            assert not (leech_dir / ".gitattributes").exists()
                            with pytest.raises(PermissionError):
                                await leech.engine.read_range(
                                    key_l, "pytorch_model.bin", 0, 16, timeout=5.0
                                )
                    finally:
                        stop_sniffer.set()
                        sniff_srv.close()

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_openface_selection_order_prefer_flags_pin_precedence_and_fallbacks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """M4 step 6: selection order, --prefer {pf,of}, fallbacks, and off-by-default gate."""
    assert OF_REUSE_DEFAULT is False
    kp = KeyPair.generate()
    commit = "1" * 40
    other_commit = "2" * 40
    cfg_bytes = b'{"model_type":"bert"}\n'

    async def _run() -> None:
        with FakeHF() as fake_hf, FakePF() as fake_pf, FakeOpenFace() as fake_of:
            # 1. Both PF and OF have repo -> default picks PF; --prefer of picks OF!
            repo_both = "acme/both"
            fake_hf.configure_repo(repo_both, default_commit=commit, license_name="mit")
            fake_hf.add_file(repo_both, commit, "config.json", cfg_bytes, is_lfs=False)
            src_both = tmp_path / "src_both"
            src_both.mkdir()
            (src_both / "config.json").write_bytes(cfg_bytes)
            pf_built = build_profile_torrent(PROFILE_PF_HYBRID, src_both, [], repo=repo_both)
            of_built = build_of_torrent(src_both, [], repo=repo_both, revision=commit)
            fake_pf.register_torrent(repo_both, commit, pf_built.raw, pf_built.file_hashes)
            fake_of.register_torrent(repo_both, commit, of_built.raw, of_built.file_hashes)

            res_pf = await import_hf(
                f"{repo_both}@{commit}",
                paths=get_paths(tmp_path / "h_pf"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                pf_base=fake_pf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert res_pf.role == "pf" and res_pf.btmh == pf_built.btmh

            of_home = get_paths(tmp_path / "h_of")
            res_of = await import_hf(
                f"{repo_both}@{commit}",
                paths=of_home,
                keypair=kp,
                hf_base=fake_hf.base_url,
                pf_base=fake_pf.base_url,
                of_base=fake_of.base_url,
                prefer="of",
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert res_of.role == "of" and res_of.profile == PROFILE_OF_CANONICAL
            assert res_of.btmh == of_built.btmh

            # 2. Existing pin takes precedence over PF & OF (zero new PF/OF HTTP calls)!
            pf_before, of_before = len(fake_pf.requests), len(fake_of.requests)
            res_pinned = await import_hf(
                f"{repo_both}@{commit}",
                paths=of_home,
                keypair=kp,
                hf_base=fake_hf.base_url,
                pf_base=fake_pf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert res_pinned.role == "of" and res_pinned.btmh == of_built.btmh
            assert len(fake_pf.requests) == pf_before and len(fake_of.requests) == of_before
            # Conflicting --prefer against existing pin fails loudly!
            with pytest.raises(PinConflictError):
                await import_hf(
                    f"{repo_both}@{commit}",
                    paths=of_home,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    pf_base=fake_pf.base_url,
                    of_base=fake_of.base_url,
                    prefer="pf",
                    allow_loopback=True,
                    stage_into_daemon=False,
                )

            # 3. Order-conflict OF torrent falls back cleanly to own (and fails loudly under --prefer of)!
            repo_oc = "acme/order-conflict"
            fake_hf.configure_repo(repo_oc, default_commit=commit, license_name="mit")
            fake_hf.add_file(repo_oc, commit, "tokenizer.json", b'{"a":1}\n', is_lfs=False)
            fake_hf.add_file(repo_oc, commit, "tokenizer/sub.json", b'{"b":2}\n', is_lfs=False)
            oc_src = tmp_path / "src_oc"
            (oc_src / "tokenizer").mkdir(parents=True)
            (oc_src / "tokenizer.json").write_bytes(b'{"a":1}\n')
            (oc_src / "tokenizer/sub.json").write_bytes(b'{"b":2}\n')
            oc_built = build_of_torrent(
                oc_src, [], repo=repo_oc, revision=commit, check_order=False
            )
            fake_of.register_torrent(repo_oc, commit, oc_built.raw, oc_built.file_hashes)

            res_oc_fb = await import_hf(
                f"{repo_oc}@{commit}",
                paths=get_paths(tmp_path / "h_oc_fb"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert res_oc_fb.role == "own" and res_oc_fb.profile == PROFILE_PF_HYBRID
            assert any("order gate" in w for w in res_oc_fb.warnings)

            with pytest.raises(OpenFaceOrderConflictError):
                await import_hf(
                    f"{repo_oc}@{commit}",
                    paths=get_paths(tmp_path / "h_oc_strict"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    of_base=fake_of.base_url,
                    prefer="of",
                    allow_loopback=True,
                    stage_into_daemon=False,
                )

            # 4. Revision mismatch prints OpenFace's revision, does NOT fetch .torrent, and falls back!
            repo_mis = "acme/rev-mismatch"
            fake_hf.configure_repo(repo_mis, default_commit=commit, license_name="mit")
            fake_hf.add_file(repo_mis, commit, "config.json", cfg_bytes, is_lfs=False)
            mis_built = build_of_torrent(src_both, [], repo=repo_mis, revision=other_commit)
            fake_of.register_torrent(repo_mis, other_commit, mis_built.raw, mis_built.file_hashes)

            capsys.readouterr()
            res_mis = await import_hf(
                f"{repo_mis}@{commit}",
                paths=get_paths(tmp_path / "h_mis"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            err_out = capsys.readouterr().err
            assert res_mis.role == "own"
            assert other_commit in err_out and f"import hf {repo_mis}@{other_commit}" in err_out
            assert any(other_commit in w for w in res_mis.warnings)
            # Zero .torrent download attempted for mismatched revision!
            assert not any(mis_built.btmh in r["path"] for r in fake_of.requests)
            with pytest.raises(OpenFaceError, match=other_commit):
                await import_hf(
                    f"{repo_mis}@{commit}",
                    paths=get_paths(tmp_path / "h_mis_strict"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    of_base=fake_of.base_url,
                    prefer="of",
                    allow_loopback=True,
                    stage_into_daemon=False,
                )

            # 5. --prefer pf fails loudly when PF misses (does NOT fall back to OF or own!).
            repo_of_only = "acme/of-only"
            fake_hf.configure_repo(repo_of_only, default_commit=commit, license_name="mit")
            fake_hf.add_file(repo_of_only, commit, "config.json", cfg_bytes, is_lfs=False)
            of_only_built = build_of_torrent(src_both, [], repo=repo_of_only, revision=commit)
            fake_of.register_torrent(
                repo_of_only, commit, of_only_built.raw, of_only_built.file_hashes
            )
            with pytest.raises(PirateFaceError):
                await import_hf(
                    f"{repo_of_only}@{commit}",
                    paths=get_paths(tmp_path / "h_pref_pf"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    pf_base=fake_pf.base_url,
                    of_base=fake_of.base_url,
                    prefer="pf",
                    allow_loopback=True,
                    stage_into_daemon=False,
                )

            # 6. CLI flags: off by default; --of-api enables; --no-of disables; --prefer conflicts fail.
            cli_home_off = str(tmp_path / "cli_off")
            assert await asyncio.to_thread(cli_main, ["--home", cli_home_off, "keygen"]) == 0
            capsys.readouterr()
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        cli_home_off,
                        "import",
                        "hf",
                        f"{repo_of_only}@{commit}",
                        "--hf-base",
                        fake_hf.base_url,
                        "--no-pf",
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            out_off = json.loads(capsys.readouterr().out)
            assert out_off["role"] == "own"

            cli_home_on = str(tmp_path / "cli_on")
            assert await asyncio.to_thread(cli_main, ["--home", cli_home_on, "keygen"]) == 0
            capsys.readouterr()
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        cli_home_on,
                        "import",
                        "hf",
                        f"{repo_of_only}@{commit}",
                        "--hf-base",
                        fake_hf.base_url,
                        "--no-pf",
                        "--of-api",
                        fake_of.base_url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            out_on = json.loads(capsys.readouterr().out)
            assert out_on["role"] == "of" and out_on["btmh"] == of_only_built.btmh

            # Flipping OF_REUSE_DEFAULT = True enables OpenFace by default (still overridable by --no-of)!
            monkeypatch.setattr(sb_constants, "OF_REUSE_DEFAULT", True)
            cli_home_no_of = str(tmp_path / "cli_no_of")
            assert await asyncio.to_thread(cli_main, ["--home", cli_home_no_of, "keygen"]) == 0
            capsys.readouterr()
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        cli_home_no_of,
                        "import",
                        "hf",
                        f"{repo_of_only}@{commit}",
                        "--hf-base",
                        fake_hf.base_url,
                        "--no-pf",
                        "--of-api",
                        fake_of.base_url,
                        "--no-of",
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            assert json.loads(capsys.readouterr().out)["role"] == "own"
            with pytest.raises(ValueError, match="conflicts"):
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        cli_home_no_of,
                        "import",
                        "hf",
                        f"{repo_of_only}@{commit}",
                        "--prefer",
                        "of",
                        "--no-of",
                    ],
                )

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_gg1_bep9_pin_without_local_blob_honoured_and_no_staged_leftovers(tmp_path: Path) -> None:
    """GG1: BEP 9 pin over inline limit without local blob is honoured or fails cleanly with no leftovers."""
    kp = KeyPair.generate()
    repo, commit = "acme/large-of-pin", "1" * 40
    cfg = b'{"model_type":"bert"}\n'

    # Build >32 KiB OpenFace torrent (1 safe file + 260 tiny unlisted .bin files) so inline_b64 is omitted.
    of_src = tmp_path / "of_src"
    of_src.mkdir()
    (of_src / "config.json").write_bytes(cfg)
    for i in range(260):
        (of_src / f"extra_{i:03d}.bin").write_bytes(f"bin-{i:03d}-payload!".encode())
    of_built = build_of_torrent(of_src, [], repo=repo, revision=commit)
    assert len(of_built.raw) > sb_constants.INLINE_TORRENT_MAX_BYTES

    pf_src = tmp_path / "pf_src"
    pf_src.mkdir()
    (pf_src / "config.json").write_bytes(cfg)
    pf_built = build_profile_torrent(PROFILE_PF_HYBRID, pf_src, [], repo=repo)
    assert pf_built.btmh != of_built.btmh

    # BEP 9 info-only metadata (no piece layers, no exact .torrent blob cached locally).
    bep9_raw = bencode({b"info": bdecode(of_built.raw)[b"info"]})
    of_body = {
        "schema": sb_constants.MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": len(cfg),
                "sha256": of_built.file_hashes["config.json"],
                "pieces_root": of_built.file_roots["config.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": of_built.btih,
                "btmh": of_built.btmh,
                "profile": PROFILE_OF_CANONICAL,
                "role": "of",
                "file_map": {"config.json": "config.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(of_built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "git-sha1"},
        "ext": {},
    }
    assert "inline_b64" not in of_body["torrent_file"]
    of_ev = build_manifest_event(kp, of_body, created_at=100)

    def _seed_bep9_pin(paths: sb_constants.ShardBeePaths) -> None:
        paths.ensure_dirs()
        with Store(paths.db_path) as st:
            idx = Index(st)
            idx.ingest_manifest(of_ev)
            idx.verify_and_pin_manifest(
                kp.pubkey_hex, repo, commit, bep9_raw, check_torrent_sha=False
            )
            assert st.get_torrent_blob(of_body["torrent_file"]["sha256"]) is None

    async def _run() -> None:
        with FakeHF() as fake_hf, FakePF() as fake_pf, FakeOpenFace() as fake_of:
            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            fake_hf.add_file(repo, commit, "config.json", cfg, is_lfs=False)
            fake_pf.register_torrent(repo, f"{repo}.torrent", pf_built.raw, pf_built.file_hashes)
            fake_of.register_torrent(
                repo, commit, of_built.raw, of_built.file_hashes, license_name="apache-2.0"
            )

            # 1. Both gateways valid: BEP 9 OpenFace pin is honoured via metadata recovery, PF is not staged.
            p_recover = get_paths(tmp_path / "home_recover")
            _seed_bep9_pin(p_recover)
            imp = await import_hf(
                f"{repo}@{commit}",
                paths=p_recover,
                keypair=kp,
                hf_base=fake_hf.base_url,
                pf_base=fake_pf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=True,
                notify_daemon=False,
            )
            assert imp.role == "of" and imp.btmh == of_built.btmh
            assert not (p_recover.torrents_dir / pf_built.btmh).exists()
            assert (
                p_recover.torrents_dir / of_built.btmh / of_built.name / "config.json"
            ).is_file()

            # 2. Pinned OF metadata unreachable while PF is valid: PinConflictError & zero staged leftovers.
            p_conflict = get_paths(tmp_path / "home_conflict")
            _seed_bep9_pin(p_conflict)
            with pytest.raises(PinConflictError):
                await import_hf(
                    f"{repo}@{commit}",
                    paths=p_conflict,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    pf_base=fake_pf.base_url,
                    of_base=None,
                    allow_loopback=True,
                    stage_into_daemon=True,
                    notify_daemon=False,
                )
            assert list(p_conflict.torrents_dir.iterdir()) == []

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_gg2_no_openface_co_in_inline_torrent_or_manifest_across_outcomes(tmp_path: Path) -> None:
    """GG2: strip external outer torrent metadata and filter openface.co trackers on OF/PF/own."""
    kp = KeyPair.generate()
    commit = "2" * 40
    cfg = b'{"model_type":"bert"}\n'
    src = tmp_path / "src"
    src.mkdir()
    (src / "config.json").write_bytes(cfg)

    repo_of, repo_pf, repo_own = "acme/gg2-of", "acme/gg2-pf", "acme/gg2-own"
    of_built = build_of_torrent(src, [], repo=repo_of, revision=commit)
    of_dict = bdecode(of_built.raw)
    of_dict[b"announce"] = b"udp://tracker.openface.co:6969/announce"
    of_dict[b"announce-list"] = [
        [b"udp://tracker.openface.co:6969/announce"],
        [b"udp://tracker.opentrackr.org:1337/announce"],
    ]
    of_dict[b"url-list"] = [f"https://openface.co/ws/model/{repo_of}/{commit}/".encode()]
    of_dict[b"creation date"] = 1700000000
    of_dict[b"created by"] = b"openface/1.0"
    of_dict[b"comment"] = b"archived by openface.co"
    of_raw = bencode(of_dict)

    pf_built = build_profile_torrent(
        PROFILE_PF_HYBRID,
        src,
        ["udp://tracker.openface.co:6969/announce", "udp://tracker.opentrackr.org:1337/announce"],
        repo=repo_pf,
    )
    pf_dict = bdecode(pf_built.raw)
    pf_dict[b"url-list"] = [b"https://openface.co/ws/leak/"]
    pf_dict[b"creation date"] = 1700000001
    pf_dict[b"created by"] = b"pf/1.0"
    pf_dict[b"comment"] = b"pf comment"
    pf_raw = bencode(pf_dict)

    supplied_trackers = [
        "udp://tracker.openface.co:6969/announce",
        "udp://tracker.opentrackr.org:1337/announce",
    ]
    stripped_keys = {
        b"announce",
        b"announce-list",
        b"url-list",
        b"creation date",
        b"created by",
        b"comment",
    }

    async def _run() -> None:
        with FakeHF() as fake_hf, FakePF() as fake_pf, FakeOpenFace() as fake_of:
            for r in (repo_of, repo_pf, repo_own):
                fake_hf.configure_repo(r, default_commit=commit, license_name="apache-2.0")
                fake_hf.add_file(r, commit, "config.json", cfg, is_lfs=False)
            fake_of.register_torrent(
                repo_of, commit, of_raw, of_built.file_hashes, license_name="apache-2.0"
            )
            fake_pf.register_torrent(repo_pf, f"{repo_pf}.torrent", pf_raw, pf_built.file_hashes)

            imp_of = await import_hf(
                f"{repo_of}@{commit}",
                paths=get_paths(tmp_path / "h_of"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                trackers=supplied_trackers,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            imp_pf = await import_hf(
                f"{repo_pf}@{commit}",
                paths=get_paths(tmp_path / "h_pf"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                pf_base=fake_pf.base_url,
                trackers=supplied_trackers,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            imp_own = await import_hf(
                f"{repo_own}@{commit}",
                paths=get_paths(tmp_path / "h_own"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                trackers=supplied_trackers,
                allow_loopback=True,
                stage_into_daemon=False,
            )

            assert (
                imp_of.role == "of"
                and imp_of.btih == of_built.btih
                and imp_of.btmh == of_built.btmh
            )
            assert (
                imp_pf.role == "pf"
                and imp_pf.btih == pf_built.btih
                and imp_pf.btmh == pf_built.btmh
            )
            assert imp_own.role == "own"

            for imp, check_strip in ((imp_of, True), (imp_pf, True), (imp_own, False)):
                assert "openface.co" not in imp.manifest_event.content.lower()
                body = json.loads(imp.manifest_event.content)
                assert body["trackers"] == ["udp://tracker.opentrackr.org:1337/announce"]
                inl_raw = base64.b64decode(body["torrent_file"]["inline_b64"], validate=True)
                assert b"openface.co" not in inl_raw.lower()
                assert hashlib.sha256(inl_raw).hexdigest() == body["torrent_file"]["sha256"]
                parsed = parse_torrent(inl_raw)
                assert parsed.btih == imp.btih and parsed.btmh == imp.btmh
                if check_strip:
                    assert stripped_keys.isdisjoint(bdecode(inl_raw).keys())

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_gg3_openface_repo_capitalisation_uses_catalog_spelling(tmp_path: Path) -> None:
    """GG3: lowercase CLI import matches mixed-case OpenFace catalog spelling for info.name & hf_origin."""
    kp = KeyPair.generate()
    commit = "3" * 40
    cfg = b'{"model_type":"bert"}\n'
    src = tmp_path / "src"
    src.mkdir()
    (src / "config.json").write_bytes(cfg)

    cat_repo, cli_repo = "Acme/MixedModel", "acme/mixedmodel"
    of_built = build_of_torrent(src, [], repo=cat_repo, revision=commit)
    assert of_built.name == f"Acme--MixedModel@{commit[:12]}"

    async def _run() -> None:
        with FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            fake_hf.configure_repo(cli_repo, default_commit=commit, license_name="apache-2.0")
            fake_hf.add_file(cli_repo, commit, "config.json", cfg, is_lfs=False)
            fake_of.register_torrent(
                cat_repo, commit, of_built.raw, of_built.file_hashes, license_name="apache-2.0"
            )

            paths = get_paths(tmp_path / "h_case")
            imp = await import_hf(
                f"{cli_repo}@{commit}",
                paths=paths,
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            body = json.loads(imp.manifest_event.content)
            assert imp.role == "of" and imp.btmh == of_built.btmh
            assert body["hf_origin"]["repo"] == cat_repo
            assert parse_torrent(imp.torrent_bytes).name == of_built.name

            # Re-importing via the same lowercase CLI spec honours the pin cleanly.
            imp2 = await import_hf(
                f"{cli_repo}@{commit}",
                paths=paths,
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert imp2.role == "of" and imp2.btmh == of_built.btmh
            assert json.loads(imp2.manifest_event.content)["hf_origin"]["repo"] == cat_repo

            # HH3: a separate reader trusting the bridge resolves both lowercase & catalog spellings.
            with Store(tmp_path / "reader.db") as r_store:
                r_store.add_trusted_bridge(kp.pubkey_hex, "bridge")
                r_idx = Index(r_store)
                r_idx.ingest_manifest(imp.manifest_event, torrent_bytes=imp.torrent_bytes)
                r_idx.ingest_refs(imp.refs_event)
                resolver = NameResolver(r_store, allow_hf_fallback=True, allow_loopback=True)
                for query in (cli_repo, cat_repo):
                    res = resolver.resolve(query)
                    assert res.source == "bridge" and res.trust == "trusted_bridge"
                    assert res.pubkey == kp.pubkey_hex and res.repo == cli_repo
                    _, resolved_body = await r_idx.resolve_revision(res.pubkey, res.repo, "main")
                    assert resolved_body["revision"] == commit
                    assert resolved_body["hf_origin"]["repo"] == cat_repo
                # II3: case-insensitive lookup uses idx_manifests_hf_repo_lower (no full scan).
                plan = " ".join(
                    str(row["detail"])
                    for row in r_store._conn.execute(
                        "EXPLAIN QUERY PLAN SELECT m.pubkey, m.repo, m.revision, m.btmh, m.hf_repo "
                        "FROM manifests m INNER JOIN trusted_bridges tb ON tb.pubkey = m.pubkey "
                        "WHERE lower(m.hf_repo) = lower(?) "
                        "ORDER BY (m.hf_repo = ?) DESC, m.created_at DESC LIMIT 1",
                        (cli_repo, cli_repo),
                    ).fetchall()
                )
                assert "idx_manifests_hf_repo_lower" in plan

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_gg5_cache_only_after_verification_and_require_all_piece_layers(tmp_path: Path) -> None:
    """GG5: missing piece layers (even for unlisted >plen file) rejected & uncached; fixed blob works."""
    kp = KeyPair.generate()
    repo, commit = "acme/gg5-layers", "5" * 40
    cfg = b'{"model_type":"bert"}\n'
    # Unlisted unsafe file > 256 KiB requires a v2 piece layer even though manifest only lists config.json.
    big_unsafe = bytes((i * 11 + 3) % 256 for i in range(300_000))
    src = tmp_path / "src"
    src.mkdir()
    (src / "config.json").write_bytes(cfg)
    (src / "pytorch_model.bin").write_bytes(big_unsafe)
    of_built = build_of_torrent(src, [], repo=repo, revision=commit)
    stripped_layers = bencode(
        {k: v for k, v in bdecode(of_built.raw).items() if k != b"piece layers"}
    )

    async def _run() -> None:
        with FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            fake_hf.add_file(repo, commit, "config.json", cfg, is_lfs=False)
            fake_hf.add_file(repo, commit, "pytorch_model.bin", big_unsafe, is_lfs=True)
            fake_of.register_torrent(
                repo,
                commit,
                of_built.raw,
                of_built.file_hashes,
                license_name="apache-2.0",
                torrent_blob_override=stripped_layers,
            )

            # 1st import sees missing piece layers -> rejects OF cleanly (falls back to own) and does NOT cache.
            paths1 = get_paths(tmp_path / "h1")
            imp1 = await import_hf(
                f"{repo}@{commit}",
                paths=paths1,
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert imp1.role == "own"

            # Server fixes the torrent blob; even with a legacy unversioned cache entry holding the
            # broken round-1 blob, a fresh import refetches via the v2/ cache key and succeeds!
            fake_of.register_torrent(
                repo, commit, of_built.raw, of_built.file_hashes, license_name="apache-2.0"
            )
            paths2 = get_paths(tmp_path / "h2")
            paths2.ensure_dirs()
            cache_dir = paths1.data_dir / "cache" / "openface"
            legacy_url = f"{fake_of.base_url}/api/v1/torrents/{of_built.btmh}.torrent"
            legacy_client = OpenFaceClient(
                fake_of.base_url, allow_loopback=True, cache_dir=cache_dir
            )
            legacy_client._write_cache(legacy_url, 200, stripped_layers, 86400.0 * 365)
            (paths2.data_dir / "cache").mkdir(parents=True, exist_ok=True)
            (paths2.data_dir / "cache" / "openface").symlink_to(cache_dir)
            imp2 = await import_hf(
                f"{repo}@{commit}",
                paths=paths2,
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert imp2.role == "of" and imp2.btmh == of_built.btmh
            # Verified torrent is now cached: subsequent download_torrent makes zero extra HTTP calls.
            t_reqs_before = sum(
                1 for r in fake_of.requests if r["path"].startswith("/api/v1/torrents/")
            )
            c_check = OpenFaceClient(fake_of.base_url, allow_loopback=True, cache_dir=cache_dir)
            assert c_check.download_torrent(of_built.btmh) == of_built.raw
            t_reqs_after = sum(
                1 for r in fake_of.requests if r["path"].startswith("/api/v1/torrents/")
            )
            assert t_reqs_after == t_reqs_before

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_gg9_malformed_null_non_integer_openface_json_falls_back_cleanly(tmp_path: Path) -> None:
    """GG9: null/non-integer OpenFace JSON fields reject the candidate cleanly and fall back."""
    kp = KeyPair.generate()
    commit = "9" * 40
    cfg = b'{"model_type":"bert"}\n'
    src = tmp_path / "src"
    src.mkdir()
    (src / "config.json").write_bytes(cfg)

    repo_null_sz = "acme/gg9-null-sz"
    repo_bad_int = "acme/gg9-bad-int"
    repo_str_bool = "acme/hh6-str-bool"
    repo_ok = "acme/gg9-ok"
    b_null = build_of_torrent(src, [], repo=repo_null_sz, revision=commit)
    b_bad = build_of_torrent(src, [], repo=repo_bad_int, revision=commit)
    b_str = build_of_torrent(src, [], repo=repo_str_bool, revision=commit)
    b_ok = build_of_torrent(src, [], repo=repo_ok, revision=commit)

    async def _run() -> None:
        with FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            for r in (repo_null_sz, repo_bad_int, repo_str_bool, repo_ok):
                fake_hf.configure_repo(r, default_commit=commit, license_name="apache-2.0")
                fake_hf.add_file(r, commit, "config.json", cfg, is_lfs=False)

            e_null = fake_of.register_torrent(
                repo_null_sz, commit, b_null.raw, b_null.file_hashes, license_name="apache-2.0"
            )
            e_null["manifest"]["files"][0]["size_bytes"] = None

            e_bad = fake_of.register_torrent(
                repo_bad_int, commit, b_bad.raw, b_bad.file_hashes, license_name="apache-2.0"
            )
            e_bad["manifest"]["piece_length"] = "not-an-int"
            e_bad["seeder_count"] = None

            e_str = fake_of.register_torrent(
                repo_str_bool, commit, b_str.raw, b_str.file_hashes, license_name="apache-2.0"
            )
            e_str["has_torrent_blob"] = "false"

            fake_of.register_torrent(
                repo_ok, commit, b_ok.raw, b_ok.file_hashes, license_name="apache-2.0"
            )

            # Malformed file size_bytes: null, bad ints, and string "false" -> all fall back cleanly.
            for tag, r in (("null", repo_null_sz), ("bad", repo_bad_int), ("str", repo_str_bool)):
                imp = await import_hf(
                    f"{r}@{commit}",
                    paths=get_paths(tmp_path / f"h_{tag}"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    of_base=fake_of.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                )
                assert imp.role == "own"

            # Shared parser also filters all three malformed entries out of `bounty suggest`.
            client = OpenFaceClient(fake_of.base_url, allow_loopback=True)
            endangered_ids = [e.repo_id for e in client.fetch_endangered(limit=10)]
            assert repo_null_sz not in endangered_ids
            assert repo_bad_int not in endangered_ids
            assert repo_str_bool not in endangered_ids
            assert repo_ok in endangered_ids

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_hh1_reimported_own_pin_and_httpseeds_external_strip_openface_urls(
    tmp_path: Path,
) -> None:
    """HH1: re-imported own pin & external httpseeds drop openface.co and extra top-level keys."""
    kp = KeyPair.generate()
    commit = "a" * 40
    cfg = b'{"model_type":"bert"}\n'
    src = tmp_path / "src"
    src.mkdir()
    (src / "config.json").write_bytes(cfg)

    # 1. Old-style round-1 `own` pin whose stored inline .torrent carries an OpenFace tracker + httpseeds.
    repo_own = "acme/hh1-old-own"
    own_built = build_profile_torrent(
        PROFILE_PF_HYBRID,
        src,
        ["udp://tracker.openface.co:6969/announce"],
        repo=repo_own,
    )
    dirty_own_dict = bdecode(own_built.raw)
    dirty_own_dict[b"httpseeds"] = [b"https://openface.co/httpseed/"]
    dirty_own_dict[b"comment"] = b"legacy openface.co comment"
    dirty_own_raw = bencode(dirty_own_dict)
    old_body = {
        "schema": sb_constants.MANIFEST_SCHEMA,
        "repo": repo_own,
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": len(cfg),
                "sha256": own_built.file_hashes["config.json"],
                "pieces_root": own_built.file_roots["config.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": own_built.btih,
                "btmh": own_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {"config.json": "config.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(dirty_own_raw),
        "web_seeds": [],
        "trackers": ["udp://tracker.openface.co:6969/announce"],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo_own, "commit": commit, "upstream_digest_alg": "git-sha1"},
        "ext": {},
    }
    old_ev = build_manifest_event(kp, old_body, created_at=100)
    paths_own = get_paths(tmp_path / "h_own")
    paths_own.ensure_dirs()
    with Store(paths_own.db_path) as st:
        Index(st).ingest_manifest(old_ev, torrent_bytes=dirty_own_raw)
        st.put_torrent_blob(dirty_own_raw, own_built.btmh)

    # 2. External OpenFace torrent with a top-level `httpseeds` pointing at openface.co.
    repo_ext = "acme/hh1-ext-httpseeds"
    of_built = build_of_torrent(src, [], repo=repo_ext, revision=commit)
    of_dict = bdecode(of_built.raw)
    of_dict[b"httpseeds"] = [b"https://openface.co/httpseed/model"]
    of_raw = bencode(of_dict)

    async def _run() -> None:
        with FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            for r in (repo_own, repo_ext):
                fake_hf.configure_repo(r, default_commit=commit, license_name="apache-2.0")
                fake_hf.add_file(r, commit, "config.json", cfg, is_lfs=False)
            fake_of.register_torrent(
                repo_ext, commit, of_raw, of_built.file_hashes, license_name="apache-2.0"
            )

            # Re-import old own pin with no supplied trackers -> clean inline torrent & manifest.
            imp_own = await import_hf(
                f"{repo_own}@{commit}",
                paths=paths_own,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert imp_own.role == "own" and imp_own.btmh == own_built.btmh
            assert "openface.co" not in imp_own.manifest_event.content.lower()
            b_own = json.loads(imp_own.manifest_event.content)
            assert b_own["trackers"] == []
            inl_own = base64.b64decode(b_own["torrent_file"]["inline_b64"], validate=True)
            assert b"openface.co" not in inl_own.lower()
            assert set(bdecode(inl_own).keys()) <= {b"info", b"piece layers"}
            assert parse_torrent(inl_own).btih == own_built.btih
            assert parse_torrent(inl_own).btmh == own_built.btmh

            # Import external OF torrent carrying `httpseeds` -> wrapper has ONLY info + piece layers.
            imp_ext = await import_hf(
                f"{repo_ext}@{commit}",
                paths=get_paths(tmp_path / "h_ext"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                of_base=fake_of.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
            )
            assert imp_ext.role == "of" and imp_ext.btmh == of_built.btmh
            b_ext = json.loads(imp_ext.manifest_event.content)
            inl_ext = base64.b64decode(b_ext["torrent_file"]["inline_b64"], validate=True)
            assert b"openface.co" not in inl_ext.lower()
            assert set(bdecode(inl_ext).keys()) <= {b"info", b"piece layers"}
            assert parse_torrent(inl_ext).btih == of_built.btih
            assert parse_torrent(inl_ext).btmh == of_built.btmh

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_hh2_bep9_own_pin_rebuilds_deterministically_or_conflicts_cleanly(tmp_path: Path) -> None:
    """HH2: BEP 9 `own` pin >32 KiB without local blob rebuilds & matches, or conflicts with no leftovers."""
    kp = KeyPair.generate()
    repo, commit = "acme/hh2-large-own", "b" * 40
    src = tmp_path / "src"
    src.mkdir()
    files_map = {f"f_{i:03d}.txt": f"safe-text-{i:03d}\n".encode() for i in range(210)}
    for name, data in files_map.items():
        (src / name).write_bytes(data)

    own_built = build_profile_torrent(PROFILE_PF_HYBRID, src, [], repo=repo)
    assert len(own_built.raw) > sb_constants.INLINE_TORRENT_MAX_BYTES
    bep9_raw = bencode({b"info": bdecode(own_built.raw)[b"info"]})

    # Alternate valid torrent with non-default piece length to test pin-mismatch conflict cleanly.
    alt_built = build_profile_torrent(PROFILE_PF_HYBRID, src, [], repo=repo, plen=32768)
    assert alt_built.btmh != own_built.btmh
    alt_bep9_raw = bencode({b"info": bdecode(alt_built.raw)[b"info"]})

    def _make_own_ev(built: object) -> tuple[dict[str, object], object]:
        body = {
            "schema": sb_constants.MANIFEST_SCHEMA,
            "repo": repo,
            "revision": commit,
            "files": [
                {
                    "path": p,
                    "size": len(files_map[p]),
                    "sha256": built.file_hashes[p],  # type: ignore[attr-defined]
                    "pieces_root": built.file_roots[p],  # type: ignore[attr-defined]
                    "role": "config",
                }
                for p in sorted(files_map)
            ],
            "torrents": [
                {
                    "btih": built.btih,  # type: ignore[attr-defined]
                    "btmh": built.btmh,  # type: ignore[attr-defined]
                    "profile": PROFILE_PF_HYBRID,
                    "role": "own",
                    "file_map": {p: p for p in sorted(files_map)},
                }
            ],
            "torrent_file": make_torrent_file_entry(built.raw),  # type: ignore[attr-defined]
            "web_seeds": [],
            "trackers": [],
            "license": "Apache-2.0",
            "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "git-sha1"},
            "ext": {},
        }
        assert "inline_b64" not in body["torrent_file"]
        return body, build_manifest_event(kp, body, created_at=100)

    own_body, own_ev = _make_own_ev(own_built)
    _, alt_ev = _make_own_ev(alt_built)

    def _seed_pin(
        paths: sb_constants.ShardBeePaths, ev: object, info_raw: bytes, *, enforce_plen: bool
    ) -> None:
        paths.ensure_dirs()
        with Store(paths.db_path) as st:
            idx = Index(st)
            idx.ingest_manifest(ev)  # type: ignore[arg-type]
            idx.verify_and_pin_manifest(
                kp.pubkey_hex,
                repo,
                commit,
                info_raw,
                enforce_profile_plen=enforce_plen,
                check_torrent_sha=False,
            )

    async def _run() -> None:
        with FakeHF() as fake_hf:
            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            for name, data in files_map.items():
                fake_hf.add_file(repo, commit, name, data, is_lfs=False)

            # 1. Matching BEP 9 own pin -> deterministic rebuild succeeds and stages cleanly.
            p_ok = get_paths(tmp_path / "h_own_ok")
            _seed_pin(p_ok, own_ev, bep9_raw, enforce_plen=True)
            imp = await import_hf(
                f"{repo}@{commit}",
                paths=p_ok,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                stage_into_daemon=True,
                notify_daemon=False,
            )
            assert imp.role == "own" and imp.btmh == own_built.btmh
            assert (p_ok.torrents_dir / own_built.btmh / own_built.name / "f_000.txt").is_file()

            # 2. Mismatched BEP 9 own pin -> clean PinConflictError and zero staged leftovers.
            p_bad = get_paths(tmp_path / "h_own_bad")
            _seed_pin(p_bad, alt_ev, alt_bep9_raw, enforce_plen=False)
            with pytest.raises(PinConflictError):
                await import_hf(
                    f"{repo}@{commit}",
                    paths=p_bad,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    stage_into_daemon=True,
                    notify_daemon=False,
                )
            assert list(p_bad.torrents_dir.iterdir()) == []

    asyncio.run(_run())


def test_parse_openface_entry_null_or_missing_license_defaults_to_unspecified() -> None:
    """OpenFace JSON entries with null/missing/blank license no longer drop the whole entry."""
    from shardbee.bridge.openface import parse_openface_entry

    base_manifest = {
        "repo_type": "model",
        "repo_id": "mistralai/Mistral-Nano",
        "revision": "a" * 40,
        "infohash_v1": "b" * 40,
        "infohash_v2": "c" * 64,
        "piece_length": 16384,
        "total_size_bytes": 1024,
        "files": [{"path": "model.safetensors", "size_bytes": 1024, "sha256": "d" * 64}],
        "security": {"status": "safe", "has_pickle_files": False},
    }
    for lic_patch in ({"license": None}, {}, {"license": "   "}):
        raw = {
            "has_torrent_blob": True,
            "health": "healthy",
            "seeder_count": 2,
            "tracker_seeders": 2,
            "manifest": {**base_manifest, **lic_patch},
        }
        entry = parse_openface_entry(raw)
        assert entry is not None
        assert entry.license == "unspecified"
        assert entry.repo_id == "mistralai/Mistral-Nano"

    # Malformed non-string, non-null license still rejected
    bad_raw = {
        "has_torrent_blob": True,
        "health": "healthy",
        "seeder_count": 2,
        "tracker_seeders": 2,
        "manifest": {**base_manifest, "license": 42},
    }
    assert parse_openface_entry(bad_raw) is None
