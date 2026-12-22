"""M4.5 Steps 5–6 tests: D6 selective proxy reads & safe full pull promotion; D7 full-only bounty guards."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
from collections import namedtuple
from pathlib import Path

import pytest

from shardbee import safety
from shardbee.adopt import adopt_hf_cache
from shardbee.constants import get_paths
from shardbee.daemon import ControlClient, Daemon, DaemonConfig
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.net import open_http_safe
from shardbee.nostr import KeyPair
from shardbee.pull import pull_to_hf_cache
from shardbee.seeding import InsufficientCapacityError, SeedingConfig, SwapBusyError
from shardbee.torrent.profile import parse_torrent
from tests.fakes.partial_helpers import build_of_release as _build_of_release
from tests.fakes.partial_helpers import build_pf_release as _build_pf_release
from tests.fakes.partial_helpers import make_safetensors as _make_safetensors
from tests.fakes.partial_helpers import populate_hf_snapshot as _populate_hf_snapshot
from tests.fakes.partial_helpers import start_bidir_bt_sniffer as _start_bidir_bt_sniffer
from tests.fakes.tracker import FakeTracker

_DU = namedtuple("_DU", ["total", "used", "free"])


@pytest.mark.timeout(45)
def test_d6_proxy_head_present_and_missing_get_uses_bounded_temp_session_preserving_seed(
    tmp_path: Path,
) -> None:
    """D6: HEAD never expands RO; present GET stays RO; tiny missing GET uses temp download-only session without copying big weights or dropping unpinned RO seed."""
    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "d6_proxy_home")
    hf_cache = tmp_path / "d6_hf"
    repo, commit = "acme/d6-model", "a" * 40
    big_w = _make_safetensors(400_000, seed=11)
    tiny_cfg = b'{"model_type":"bert","tiny_miss":true}\n'
    files = {"big_weights.safetensors": big_w, "config.json": tiny_cfg}

    # Partial HF cache holds ONLY the large weights (unpinned!); tiny config.json is missing.
    _populate_hf_snapshot(hf_cache, repo, commit, {"big_weights.safetensors": big_w})

    # Tight free space: enough for tiny config.json (~40 B) above min_free, NOWHERE near big_weights (400 KB)!
    fake_free = [55_000]  # 5,000 B allocatable above min_free=50_000

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            ev, refs_ev, body, raw_t, peer_seed_root = _build_pf_release(
                kp, tmp_path, repo, commit, files, [tracker.announce_url]
            )
            btmh = body["torrents"][0]["btmh"]
            meta = parse_torrent(raw_t)

            with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as peer_seeder:
                k_peer = peer_seeder.add_torrent(raw_t, peer_seed_root)
                await peer_seeder.wait_complete(k_peer, timeout=15.0)

                dcfg = DaemonConfig(
                    paths=paths,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    emit_notice=False,
                    seeding=SeedingConfig(
                        max_storage_bytes=1_000_000,
                        max_active_torrents=10,
                        min_free_bytes=50_000,
                    ),
                    disk_usage=lambda _p: _DU(1_000_000, 945_000, fake_free[0]),
                )
                async with Daemon(dcfg) as d:
                    d.index.ingest_manifest(ev, torrent_bytes=raw_t)
                    d.index.ingest_refs(refs_ev)
                    d.store.put_torrent_blob(raw_t, btmh)
                    d.store.set_alias(repo, kp.pubkey_hex, repo)

                    rep = await adopt_hf_cache(
                        hf_cache, paths=paths, daemon=d, partial=True, pin=False
                    )
                    assert len(rep.adopted) == 1 and rep.adopted[0].partial is True
                    orig_view = rep.adopted[0].view_dir

                    def _http(method: str, path: str) -> tuple[int, bytes]:
                        with open_http_safe(
                            method,
                            f"{d.proxy_url}{path}",
                            max_redirects=0,
                            return_redirects=True,
                            allow_loopback=True,
                        ) as (st, _, resp, _):
                            return st, resp.read()

                    # 1. HEAD on missing config.json MUST NOT expand RO priorities or create temp/managed files!
                    st_h, _ = await asyncio.to_thread(
                        _http, "HEAD", f"/{repo}/resolve/{commit}/config.json"
                    )
                    assert st_h == 200
                    await asyncio.sleep(0.15)
                    prios = d.engine.get_file_priorities(btmh)
                    by_p = {f.path: prios[i] for i, f in enumerate(meta.files) if not f.is_pad}
                    assert by_p == {"big_weights.safetensors": 4, "config.json": 0}
                    assert list(paths.torrents_dir.iterdir()) == []

                    # 2. GET on PRESENT big_weights.safetensors stays RO (served directly from RO handle, zero copies)!
                    st_p, got_w = await asyncio.to_thread(
                        _http, "GET", f"/{repo}/resolve/{commit}/big_weights.safetensors"
                    )
                    assert st_p == 200 and got_w == big_w
                    assert d.store.get_seeding_entry(btmh)["read_only"] == 1  # type: ignore[index]
                    assert list(paths.torrents_dir.iterdir()) == []

                    # 3. GET on MISSING tiny config.json succeeds even though 400 KB big_weights wouldn't fit!
                    # Preserves unpinned RO seed + cleans temp dir + releases reservation!
                    st_m, got_cfg = await asyncio.to_thread(
                        _http, "GET", f"/{repo}/resolve/{commit}/config.json"
                    )
                    assert st_m == 200 and got_cfg == tiny_cfg
                    se_after = d.store.get_seeding_entry(btmh)
                    assert se_after is not None and se_after["read_only"] == 1
                    assert Path(se_after["save_path"]) == orig_view
                    assert d.store.has_adopted_partial(btmh) is True
                    assert d.engine.has_torrent(btmh) and d.engine.status(btmh).is_finished
                    # Zero copied weights or leftover temp dirs in torrents_dir; zero leaked reservations!
                    assert list(paths.torrents_dir.iterdir()) == []
                    assert d.seeding._reserved == {}
                    assert d._temp_read_slots == 0

                    # 4. When even the tiny missing file cannot fit above min_free -> 507 before creating temp session!
                    fake_free[0] = 50_010  # 10 B allocatable < 39 B config.json
                    st_507, _ = await asyncio.to_thread(
                        _http, "GET", f"/{repo}/resolve/{commit}/config.json"
                    )
                    assert st_507 == 507
                    assert d.engine.has_torrent(btmh) and d.seeding._reserved == {}

                    # 5. Bounded temp read slots: saturating max_temp_read_sessions returns retryable 503!
                    fake_free[0] = 55_000
                    d._temp_read_slots = d.config.max_temp_read_sessions
                    try:
                        st_503, _ = await asyncio.to_thread(
                            _http, "GET", f"/{repo}/resolve/{commit}/config.json"
                        )
                        assert st_503 == 503
                    finally:
                        d._temp_read_slots = 0

                    # 6. Cancelling an in-flight temp selective read releases temp dir, slot, engine & reservation!
                    entered = asyncio.Event()
                    hold = asyncio.Event()

                    async def _cancel_me() -> None:
                        async with d.open_proxy_read_source(
                            kp.pubkey_hex, repo, body, "config.json"
                        ) as (
                            _,
                            _,
                            _,
                            _,
                            _,
                            is_tr,
                        ):
                            assert is_tr is True
                            entered.set()
                            await hold.wait()

                    task_c = asyncio.create_task(_cancel_me())
                    await entered.wait()
                    assert d._temp_read_slots == 1 and len(d.seeding._reserved) == 1
                    task_c.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await task_c
                    assert d._temp_read_slots == 0
                    assert d.seeding._reserved == {}
                    assert d._active_temp_engines == set()
                    assert list(paths.torrents_dir.iterdir()) == []

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_d6_full_pull_promotes_partial_ro_safely_and_handles_full_ro_507_busy_and_cancel(
    tmp_path: Path,
) -> None:
    """D6: explicit full pull checks 507/busy first, copies verified regular files (not hardlinks), downloads only gaps, preserves pin, retires RO after handoff; full RO pull resolves blobs without weakening validate_local_file."""
    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "d6_pull_home")
    hf_cache_seed = tmp_path / "d6_hf_seed"
    hf_cache_out_partial = tmp_path / "d6_hf_out_part"
    hf_cache_out_full = tmp_path / "d6_hf_out_full"
    repo_p, c_p = "acme/d6-pull-part", "b" * 40
    repo_f, c_f = "acme/d6-pull-full", "c" * 40
    w_present = _make_safetensors(280_000, seed=21)
    w_missing = _make_safetensors(280_000, seed=29)
    cfg = b'{"model_type":"bert","pull":true}\n'
    files_p = {
        "a_present.safetensors": w_present,
        "b_missing.safetensors": w_missing,
        "config.json": cfg,
    }
    files_f = {"a_present.safetensors": w_present, "config.json": cfg}

    rdir_p = _populate_hf_snapshot(
        hf_cache_seed, repo_p, c_p, {"a_present.safetensors": w_present, "config.json": cfg}
    )
    rdir_f = _populate_hf_snapshot(hf_cache_seed, repo_f, c_f, files_f)
    present_blob = rdir_p / "blobs" / hashlib.sha256(w_present).hexdigest()
    present_blob_ino = present_blob.stat().st_ino

    fake_free = [100_000]  # Too small for full ~560 KB release initially (507 test!)

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            ev_p, ref_p, body_p, raw_p, peer_root_p = _build_pf_release(
                kp, tmp_path, repo_p, c_p, files_p, [tracker.announce_url]
            )
            ev_f, ref_f, body_f, raw_f, _ = _build_pf_release(
                kp, tmp_path, repo_f, c_f, files_f, [tracker.announce_url]
            )
            btmh_p, btmh_f = body_p["torrents"][0]["btmh"], body_f["torrents"][0]["btmh"]
            meta_p = parse_torrent(raw_p)

            # Peer seeder holding full model behind sniffer -> verify zero requests for already-present pieces!
            with LibtorrentEngine(SessionConfig(allow_loopback_urls=False)) as peer:
                peer.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                k_peer = peer.add_torrent(raw_p, peer_root_p)
                await peer.wait_complete(k_peer, timeout=15.0)
                sniff_port, srv, stop_sniff, wire = _start_bidir_bt_sniffer(peer.listen_port)
                req_pieces = wire.client_to_seeder_requests
                try:
                    dcfg = DaemonConfig(
                        paths=paths,
                        proxy_port=0,
                        control_port=0,
                        bt_listen_interfaces="127.0.0.1:0",
                        hf_upstream="http://127.0.0.1:9",
                        allow_hf_fallback=False,
                        allow_loopback=True,
                        emit_notice=False,
                        seeding=SeedingConfig(
                            max_storage_bytes=5_000_000,
                            max_active_torrents=10,
                            min_free_bytes=50_000,
                        ),
                        disk_usage=lambda _p: _DU(5_000_000, 100_000, fake_free[0]),
                    )
                    async with Daemon(dcfg) as d:
                        d.engine.apply_settings({"in_enc_policy": 2, "out_enc_policy": 2})
                        for ev, ref, raw, rname in (
                            (ev_p, ref_p, raw_p, repo_p),
                            (ev_f, ref_f, raw_f, repo_f),
                        ):
                            d.index.ingest_manifest(ev, torrent_bytes=raw)
                            d.index.ingest_refs(ref)
                            d.store.put_torrent_blob(raw, parse_torrent(raw).btmh)
                            d.store.set_alias(rname, kp.pubkey_hex, rname)

                        rep = await adopt_hf_cache(
                            hf_cache_seed, paths=paths, daemon=d, partial=True, pin=True
                        )
                        by_repo = {a.repo_id: a for a in rep.adopted}
                        old_part_view = by_repo[repo_p].view_dir
                        full_ro_view = by_repo[repo_f].view_dir
                        assert by_repo[repo_p].partial is True and by_repo[repo_f].partial is False

                        # 1. Full RO pull works directly on symlinked view WITHOUT weakening safety.validate_local_file!
                        with pytest.raises(safety.SafetyError, match="symlink"):
                            safety.validate_local_file(
                                full_ro_view / parse_torrent(raw_f).name, "config.json"
                            )
                        res_f = await pull_to_hf_cache(
                            repo_f, hf_cache_dir=hf_cache_out_full, daemon=d, allow_loopback=True
                        )
                        assert set(res_f.files_written) == {"a_present.safetensors", "config.json"}
                        assert d.store.get_seeding_entry(btmh_f)["read_only"] == 1  # type: ignore[index]
                        assert (
                            res_f.snapshot_dir / "a_present.safetensors"
                        ).read_bytes() == w_present

                        # 2. Partial RO pull with insufficient capacity fails with 507 BEFORE any destructive action!
                        with pytest.raises(InsufficientCapacityError):
                            await pull_to_hf_cache(
                                repo_p,
                                hf_cache_dir=hf_cache_out_partial,
                                daemon=d,
                                peers=[("127.0.0.1", sniff_port)],
                                allow_loopback=True,
                            )
                        assert d.store.get_seeding_entry(btmh_p)["read_only"] == 1  # type: ignore[index]
                        assert old_part_view.is_dir() and d.seeding._reserved == {}

                        # 3. Active external lease blocks promotion with retryable SwapBusyError (never interrupts active read)!
                        fake_free[0] = 2_000_000
                        with d.seeding.lease(btmh_p, d.engine, run_enforce=False):
                            with pytest.raises(SwapBusyError):
                                await pull_to_hf_cache(
                                    repo_p,
                                    hf_cache_dir=hf_cache_out_partial,
                                    daemon=d,
                                    peers=[("127.0.0.1", sniff_port)],
                                    allow_loopback=True,
                                )
                        assert d.store.get_seeding_entry(btmh_p)["read_only"] == 1  # type: ignore[index]
                        assert old_part_view.is_dir()

                        # 3b. G1: remove-without-delete -> partial adoption -> pull must NOT delete retained managed dir or follow symlink!
                        d.seeding.remove_entry(d.engine, btmh_p, delete_files=False)
                        retained_root = paths.torrents_dir / btmh_p
                        shutil.copytree(peer_root_p / meta_p.name, retained_root / meta_p.name)
                        await d.ensure_torrent(
                            kp.pubkey_hex,
                            repo_p,
                            body_p,
                            torrent_bytes=raw_p,
                            save_path=retained_root,
                        )
                        st_del, _ = await asyncio.to_thread(
                            ControlClient.from_paths(paths).call,
                            "DELETE",
                            f"/v1/torrents/{btmh_p}",
                            check=False,
                        )
                        assert st_del == 200
                        retained_missing = retained_root / meta_p.name / "b_missing.safetensors"
                        rep_g1 = await adopt_hf_cache(
                            hf_cache_seed, paths=paths, daemon=d, partial=True, pin=True
                        )
                        old_part_view = next(
                            a.view_dir for a in rep_g1.adopted if a.repo_id == repo_p
                        )
                        with pytest.raises(FileExistsError):
                            await pull_to_hf_cache(
                                repo_p,
                                hf_cache_dir=hf_cache_out_partial,
                                daemon=d,
                                peers=[("127.0.0.1", sniff_port)],
                                allow_loopback=True,
                            )
                        assert retained_missing.read_bytes() == w_missing
                        assert d.store.get_seeding_entry(btmh_p)["read_only"] == 1  # type: ignore[index]
                        assert d.engine.has_torrent(btmh_p) and old_part_view.is_dir()
                        shutil.rmtree(retained_root)
                        decoy = tmp_path / "g1_symlink_target"
                        decoy.mkdir()
                        (decoy / "keep.bin").write_bytes(b"precious")
                        os.symlink(str(decoy), retained_root)
                        with pytest.raises(FileExistsError):
                            await pull_to_hf_cache(
                                repo_p,
                                hf_cache_dir=hf_cache_out_partial,
                                daemon=d,
                                peers=[("127.0.0.1", sniff_port)],
                                allow_loopback=True,
                            )
                        assert (
                            retained_root.is_symlink()
                            and (decoy / "keep.bin").read_bytes() == b"precious"
                        )
                        retained_root.unlink()

                        # 4. Explicit full pull succeeds (never deadlocking on caller's own lease!):
                        # Copies verified regular files (distinct inode, NOT hardlinks!), downloads ONLY gaps, preserves pin, retires RO view!
                        res_p = await pull_to_hf_cache(
                            repo_p,
                            hf_cache_dir=hf_cache_out_partial,
                            daemon=d,
                            peers=[("127.0.0.1", sniff_port)],
                            allow_loopback=True,
                        )
                        assert set(res_p.files_written) == set(files_p)
                        for rel, expected_b in files_p.items():
                            assert (res_p.snapshot_dir / rel).read_bytes() == expected_b
                        se_m = d.store.get_seeding_entry(btmh_p)
                        assert se_m is not None and se_m["read_only"] == 0 and se_m["pinned"] == 1
                        assert d.store.has_adopted_partial(btmh_p) is False
                        managed_present = (
                            Path(se_m["save_path"]) / meta_p.name / "a_present.safetensors"
                        )
                        assert managed_present.is_file() and not managed_present.is_symlink()
                        assert managed_present.stat().st_ino != present_blob_ino
                        assert present_blob.read_bytes() == w_present
                        await d.seeding.wait_evictions()
                        assert not old_part_view.exists()
                        assert d.seeding._reserved == {}

                        # Verify wire sniffer saw requests ONLY for b_missing.safetensors, ZERO for already-present files!
                        tf_pres = meta_p.file_by_path("a_present.safetensors")
                        tf_cfg = meta_p.file_by_path("config.json")
                        tf_miss = meta_p.file_by_path("b_missing.safetensors")
                        assert tf_pres and tf_cfg and tf_miss
                        plen = meta_p.piece_length
                        present_pieces = set(
                            range(
                                tf_pres.piece_offset // plen,
                                (tf_pres.piece_offset + tf_pres.length - 1) // plen + 1,
                            )
                        ) | set(
                            range(
                                tf_cfg.piece_offset // plen,
                                (tf_cfg.piece_offset + tf_cfg.length - 1) // plen + 1,
                            )
                        )
                        missing_pieces = set(
                            range(
                                tf_miss.piece_offset // plen,
                                (tf_miss.piece_offset + tf_miss.length - 1) // plen + 1,
                            )
                        )
                        assert req_pieces & missing_pieces
                        assert not (req_pieces & present_pieces), (
                            f"re-requested present pieces: {req_pieces & present_pieces}"
                        )
                finally:
                    stop_sniff.set()
                    srv.close()

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_d7_bounty_guards_reject_partial_enrol_serve_and_cached_retry_while_allowing_full_of(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """D7: reject partial enroll (even with is_finished & historical marks), serve, and cached response retry; preserve full OF with unlisted priority-0 extras & explicit --data-dir."""
    import time

    from shardbee.bounty import (
        BountyCoordinator,
        ProofError,
        answer_challenge,
        build_bounty_accept,
        build_bounty_offer,
        derive_peer_id,
        manifest_digest,
    )
    from shardbee.cli import main as cli_main
    from shardbee.constants import KIND_BOUNTY_RESPONSE
    from shardbee.daemon import ControlClient
    from shardbee.publish import keygen
    from tests.fakes.relay import FakeRelay

    sponsor_kp = KeyPair.generate()
    seeder_home = str(tmp_path / "d7_seeder_home")
    seeder_paths = get_paths(seeder_home)
    seeder_kp = keygen(seeder_paths)
    hf_cache = tmp_path / "d7_hf"

    # Build a caution_pickle OpenFace model with 2 safe multi-piece files + 1 unsafe priority-0 extra!
    repo, commit = "acme/d7-of-model", "d" * 40
    w_a = _make_safetensors(280_000, seed=31)
    w_b = _make_safetensors(280_000, seed=37)
    unsafe_bin = b"\x80\x04\x95unsafe-pickle" + bytes(4096)
    all_of = {
        "a_weights.safetensors": w_a,
        "b_weights.safetensors": w_b,
        "pytorch_model.bin": unsafe_bin,
    }
    of_ev, _, of_body, of_built, _ = _build_of_release(
        sponsor_kp,
        tmp_path,
        repo,
        commit,
        all_of,
        ("a_weights.safetensors", "b_weights.safetensors"),
    )
    of_meta = parse_torrent(of_built.raw)
    from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS

    t0 = int(time.time()) - 10
    offer_ev = build_bounty_offer(
        sponsor_kp,
        manifest_dig=manifest_digest(of_body),
        btmh=of_built.btmh,
        revision=commit,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        k_blocks=1,
        start_at=t0,
        end_at=t0 + 7200,
        repo=repo,
        manifest_event_id=of_ev.id,
        created_at=t0,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [
                {
                    "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                    "nostr_pubkey": sponsor_kp.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": t0 + 7200 + 14 * 86_400,
        },
    )
    bid = next(t[1] for t in offer_ev.tags if len(t) >= 2 and t[0] == "d")

    _populate_hf_snapshot(hf_cache, repo, commit, {"a_weights.safetensors": w_a})

    full_safe_dir = tmp_path / "d7_full_safe_dir"
    (full_safe_dir / of_meta.name).mkdir(parents=True)
    (full_safe_dir / of_meta.name / "a_weights.safetensors").write_bytes(w_a)
    (full_safe_dir / of_meta.name / "b_weights.safetensors").write_bytes(w_b)

    partial_dir = tmp_path / "d7_partial_dir"
    (partial_dir / of_meta.name).mkdir(parents=True)
    (partial_dir / of_meta.name / "a_weights.safetensors").write_bytes(w_a)

    coord = BountyCoordinator(
        sponsor_kp, offer_ev, meta=of_meta, manifest_body=of_body, allow_loopback=True
    )
    acc_ev = build_bounty_accept(
        seeder_kp,
        bounty_id=bid,
        sponsor_pubkey=sponsor_kp.pubkey_hex,
        btmh=of_built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address="0x1111111111111111111111111111111111111111",
        chain_asset="polygon/usdc",
    )
    coord.enrol_seeder(acc_ev)
    ch_hitting_a = None
    for n in range(100):
        cand = coord.issue_challenge(seeder_kp.pubkey_hex, epoch=0, now=t0 + 10, nonce=f"{n:064x}")
        picks = json.loads(cand.content)["picks"]
        if all(p["file_path"] == "a_weights.safetensors" for p in picks):
            ch_hitting_a = cand
            break
    assert ch_hitting_a is not None

    # 1. answer_challenge MUST reject partial_dir even though the challenge pick ONLY touches a_weights.safetensors!
    with pytest.raises(ProofError) as exc_p:
        answer_challenge(
            seeder_kp,
            ch_hitting_a,
            sponsor_pubkey=sponsor_kp.pubkey_hex,
            meta=of_meta,
            manifest_body=of_body,
            data_dir=partial_dir,
            peer_id=derive_peer_id(seeder_kp.pubkey_hex),
            now=t0 + 11,
        )
    assert exc_p.value.code == "missing_data"

    # Full safe-only explicit dir (without unsafe pytorch_model.bin) DOES generate valid response!
    cached_resp = answer_challenge(
        seeder_kp,
        ch_hitting_a,
        sponsor_pubkey=sponsor_kp.pubkey_hex,
        meta=of_meta,
        manifest_body=of_body,
        data_dir=full_safe_dir,
        peer_id=derive_peer_id(seeder_kp.pubkey_hex),
        now=t0 + 11,
    )

    async def _run() -> None:
        async with FakeRelay() as relay:
            dcfg = DaemonConfig(
                paths=seeder_paths,
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream="http://127.0.0.1:9",
                allow_hf_fallback=False,
                allow_loopback=True,
                emit_notice=False,
            )
            async with Daemon(dcfg) as d:
                d.index.ingest_manifest(of_ev, torrent_bytes=of_built.raw)
                d.store.put_torrent_blob(of_built.raw, of_built.btmh)
                d.store.save_bounty_manifest(
                    manifest_digest(of_body), of_built.btmh, of_ev, of_body
                )
                d.store.upsert_bounty_event(offer_ev, bid)
                d.store.upsert_bounty_event(acc_ev, bid)
                d.store.upsert_bounty_event(ch_hitting_a, bid, challenge_delivered=True)
                d.store.upsert_bounty_event(cached_resp, bid)
                for mf in of_body["files"]:
                    d.store.mark_file_verified(
                        sponsor_kp.pubkey_hex,
                        repo,
                        commit,
                        mf["path"],
                        mf["sha256"],
                        of_built.btmh,
                    )

                rep_part = await adopt_hf_cache(
                    hf_cache, paths=seeder_paths, daemon=d, partial=True
                )
                assert len(rep_part.adopted) == 1 and rep_part.adopted[0].partial is True
                assert d.engine.status(of_built.btmh).is_finished is True

                # 2. Enrollment on partial RO MUST be explicitly rejected (409) despite is_finished=True & historical file marks!
                cc = ControlClient.from_paths(seeder_paths)
                st_enrol, body_enrol = await asyncio.to_thread(
                    cc.call,
                    "POST",
                    "/v1/bounties/enrol",
                    {
                        "bounty_id": bid,
                        "btmh": of_built.btmh,
                        "pubkey": seeder_kp.pubkey_hex,
                        "end_at": t0 + 7200,
                    },
                    check=False,
                )
                assert st_enrol == 409 and "partial" in body_enrol["error"].lower()

                # 3. `bounty serve` MUST refuse partial release AND MUST NOT retry the cached response to relay!
                rc_srv_part = await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        seeder_home,
                        "bounty",
                        "serve",
                        bid,
                        "--now",
                        str(t0 + 12),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_srv_part == 1
                capsys.readouterr()
                assert not any(e.kind == KIND_BOUNTY_RESPONSE for e in relay.all_events())

                # 4. `bounty serve --data-dir <partial_dir>` ALSO refuses retrying cached response!
                rc_srv_pdir = await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        seeder_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(partial_dir),
                        "--now",
                        str(t0 + 12),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_srv_pdir == 1
                capsys.readouterr()
                assert not any(e.kind == KIND_BOUNTY_RESPONSE for e in relay.all_events())

                # 5. Upgrade to FULL safe OpenFace RO (still NO unsafe pytorch_model.bin, unlisted priority 0!) -> enroll & serve BOTH succeed!
                _populate_hf_snapshot(
                    hf_cache,
                    repo,
                    commit,
                    {"a_weights.safetensors": w_a, "b_weights.safetensors": w_b},
                )
                rep_full = await adopt_hf_cache(
                    hf_cache, paths=seeder_paths, daemon=d, partial=True
                )
                assert len(rep_full.adopted) == 1 and rep_full.adopted[0].partial is False
                st_ok, body_ok = await asyncio.to_thread(
                    cc.call,
                    "POST",
                    "/v1/bounties/enrol",
                    {
                        "bounty_id": bid,
                        "btmh": of_built.btmh,
                        "pubkey": seeder_kp.pubkey_hex,
                        "end_at": t0 + 7200,
                    },
                    check=False,
                )
                assert st_ok == 200 and body_ok["ok"] is True

                # 6. Explicit `--data-dir <full_safe_dir>` workflow succeeds cleanly!
                rc_srv_ok = await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        seeder_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(full_safe_dir),
                        "--now",
                        str(t0 + 12),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_srv_ok == 0
                srv_out = json.loads(capsys.readouterr().out)
                assert len(srv_out["answered"]) == 1
                assert any(e.kind == KIND_BOUNTY_RESPONSE for e in relay.all_events())

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_f2_bounty_serve_and_enrol_reuse_inventory_and_reject_changes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """F2: single startup hash pass across multiple challenges, fast change/missing rejection on fresh & cached retry, enroll inventory reuse, and standalone answer_challenge preserved."""
    import time

    from shardbee.bounty import (
        ProofError,
        answer_challenge,
        build_bounty_accept,
        build_bounty_offer,
        build_challenge,
        derive_peer_id,
        manifest_digest,
        verify_proof_response,
    )
    from shardbee.cli import main as cli_main
    from shardbee.constants import KIND_BOUNTY_RESPONSE
    from shardbee.daemon import ControlClient
    from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
    from shardbee.publish import keygen
    from shardbee.store import Store
    from tests.fakes.partial_helpers import make_daemon_config
    from tests.fakes.relay import FakeRelay

    sp_kp = KeyPair.generate()
    home = str(tmp_path / "f2_home")
    paths = get_paths(home)
    sd_kp = keygen(paths)
    repo, commit = "acme/f2-fast-bounty", "2" * 40
    w_a, w_b = _make_safetensors(280_000, 41), _make_safetensors(280_000, 43)
    ev, ref_ev, body, raw_t, seed_root = _build_pf_release(
        sp_kp, tmp_path, repo, commit, {"a.safetensors": w_a, "b.safetensors": w_b}, []
    )
    meta, btmh = parse_torrent(raw_t), body["torrents"][0]["btmh"]
    data_dir = seed_root / meta.name
    t0 = int(time.time()) - 10
    offer_ev = build_bounty_offer(
        sp_kp,
        manifest_dig=manifest_digest(body),
        btmh=btmh,
        revision=commit,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=5,
        k_blocks=1,
        start_at=t0,
        end_at=t0 + 7200,
        repo=repo,
        manifest_event_id=ev.id,
        created_at=t0,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [
                {
                    "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                    "nostr_pubkey": sp_kp.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": t0 + 7200 + 14 * 86_400,
        },
    )
    bid = next(t[1] for t in offer_ev.tags if len(t) >= 2 and t[0] == "d")
    acc_ev = build_bounty_accept(
        sd_kp,
        bounty_id=bid,
        sponsor_pubkey=sp_kp.pubkey_hex,
        btmh=btmh,
        endpoint="127.0.0.1:6881",
        payout_address="0x1111111111111111111111111111111111111111",
        chain_asset="polygon/usdc",
    )

    def _ch(n: int, blk: int, ts: int):
        return build_challenge(
            sp_kp,
            bounty_id=bid,
            seeder_pubkey=sd_kp.pubkey_hex,
            btmh=btmh,
            epoch=0,
            challenge_id=f"{n:032x}",
            nonce=f"{n:064x}",
            issued_at=ts,
            deadline_at=ts + 5,
            picks=[{"file_path": "a.safetensors", "piece_index": 0, "block_index": blk}],
            created_at=ts,
        )

    # 3 distinct challenges picking only a.safetensors (leaving b.safetensors unchallenged).
    ch_evs = [_ch(i + 1, i, t0 + 10 + i) for i in range(3)]

    orig_digest = hashlib.file_digest
    digest_calls = 0

    def _counting_digest(fp: object, alg: str, *args: object, **kw: object):
        nonlocal digest_calls
        digest_calls += 1
        return orig_digest(fp, alg, *args, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(hashlib, "file_digest", _counting_digest)

    async def _run() -> None:
        nonlocal digest_calls
        with Store(paths.db_path) as st:
            st.upsert_manifest(ev, body, torrent_verified=True)
            st.upsert_refs(ref_ev, {"repo": repo, "refs": {"main": commit}})
            st.put_torrent_blob(raw_t, btmh)
            st.save_bounty_manifest(manifest_digest(body), btmh, ev, body)
            st.upsert_bounty_event(offer_ev, bid)
            st.upsert_bounty_event(acc_ev, bid)

        async with FakeRelay() as relay:
            relay.inject_event(offer_ev)
            relay.inject_event(acc_ev)
            for ce in ch_evs:
                relay.inject_event(ce)
            digest_calls = 0
            rc = await asyncio.to_thread(
                cli_main,
                [
                    "--home",
                    home,
                    "bounty",
                    "serve",
                    bid,
                    "--data-dir",
                    str(seed_root),
                    "--now",
                    str(t0 + 12),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert rc == 0
            out = json.loads(capsys.readouterr().out)
            assert len(out["answered"]) == 3
            # Only ONE startup full-model hash pass (2 files), NOT repeated per challenge!
            assert digest_calls == 2
            resps = [e for e in relay.all_events() if e.kind == KIND_BOUNTY_RESPONSE]
            assert len(resps) == 3
            for ch_e in ch_evs:
                r_e = next(
                    r for r in resps if json.loads(r.content)["challenge_event_id"] == ch_e.id
                )
                verify_proof_response(
                    ch_e,
                    r_e,
                    sponsor_pubkey=sp_kp.pubkey_hex,
                    seeder_pubkey=sd_kp.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    current_epoch=0,
                    received_at=t0 + 13,
                    expected_k=1,
                    expected_peer_id=derive_peer_id(sd_kp.pubkey_hex),
                )

            # Mutate unchallenged b.safetensors mid-run (same-length atomic replace) -> BOTH fresh AND cached retry refused!
            ch_cached, ch_fresh = _ch(10, 0, t0 + 20), _ch(11, 1, t0 + 21)
            cached_resp = answer_challenge(
                sd_kp,
                ch_cached,
                sponsor_pubkey=sp_kp.pubkey_hex,
                meta=meta,
                manifest_body=body,
                data_dir=seed_root,
                peer_id=derive_peer_id(sd_kp.pubkey_hex),
                now=t0 + 21,
            )
            with Store(paths.db_path) as st:
                st.upsert_bounty_event(cached_resp, bid)

            # Run watch-mode serve: wait until first poll completes, then replace b.safetensors before delivering ch_cached & ch_fresh!
            mutated_b = w_b[:-8] + bytes(x ^ 0xFF for x in w_b[-8:])
            tmp_b = data_dir / ".b.tmp"
            tmp_b.write_bytes(mutated_b)

            async def _inject_after_startup() -> None:
                await asyncio.sleep(0.25)
                os.replace(tmp_b, data_dir / "b.safetensors")
                relay.inject_event(ch_cached)
                relay.inject_event(ch_fresh)

            srv_task = asyncio.create_task(
                asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(seed_root),
                        "--now",
                        str(t0 + 22),
                        "--watch",
                        "--poll-interval",
                        "0.05",
                        "--max-seconds",
                        "0.8",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
            )
            await _inject_after_startup()
            assert await srv_task == 0
            out_mut = json.loads(capsys.readouterr().out)
            ans_ids = {x["challenge_id"] for x in out_mut["answered"]}
            assert f"{10:032x}" not in ans_ids and f"{11:032x}" not in ans_ids

            # Standalone answer_challenge still enforces full safe coverage (rejects mutated unchallenged b.safetensors).
            with pytest.raises(ProofError):
                answer_challenge(
                    sd_kp,
                    ch_fresh,
                    sponsor_pubkey=sp_kp.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    data_dir=seed_root,
                    peer_id=derive_peer_id(sd_kp.pubkey_hex),
                    now=t0 + 22,
                )

            # Daemon enroll reuses verified adoption inventory (0 extra file_digest calls when unmodified) and rejects post-adopt mutation.
            hf_cache = tmp_path / "f2_hf"
            rdir = _populate_hf_snapshot(
                hf_cache, repo, commit, {"a.safetensors": w_a, "b.safetensors": w_b}
            )
            async with Daemon(make_daemon_config(paths)) as d:
                rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=False)
                assert len(rep.adopted) == 1 and rep.adopted[0].serving is True
                cc = ControlClient.from_paths(paths)
                digest_calls = 0
                st_ok, _ = await asyncio.to_thread(
                    cc.call,
                    "POST",
                    "/v1/bounties/enrol",
                    {
                        "bounty_id": bid,
                        "btmh": btmh,
                        "pubkey": sd_kp.pubkey_hex,
                        "end_at": t0 + 7200,
                    },
                    check=False,
                )
                assert st_ok == 200 and digest_calls == 0
                # Now replace b.safetensors blob with same-length corrupt bytes -> enroll re-hashes changed file and rejects 409!
                blob_b = rdir / "blobs" / hashlib.sha256(w_b).hexdigest()
                tmp_bb = blob_b.with_suffix(".tmp")
                tmp_bb.write_bytes(mutated_b)
                os.replace(tmp_bb, blob_b)
                digest_calls = 0
                st_bad, _ = await asyncio.to_thread(
                    cc.call,
                    "POST",
                    "/v1/bounties/enrol",
                    {
                        "bounty_id": bid + "-2",
                        "btmh": btmh,
                        "pubkey": sd_kp.pubkey_hex,
                        "end_at": t0 + 7200,
                    },
                    check=False,
                )
                assert st_bad == 409 and digest_calls == 1
                # G2c: confirmed RO corruption detected during enroll withdraws active RO without deleting HF blob; repair restores service.
                assert not d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is None
                assert blob_b.exists()
                tmp_bb.write_bytes(w_b)
                os.replace(tmp_bb, blob_b)
                rep_fix = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=False)
                assert len(rep_fix.adopted) == 1 and rep_fix.adopted[0].serving is True
                # H3: repaired complete RO with active enrollment regains effective retention pin automatically (even without --pin) and resists cap-1 eviction!
                assert d.store.get_seeding_entry(btmh)["pinned"] == 1  # type: ignore[index]
                d.seeding.config.max_active_torrents = 1
                hf_other = tmp_path / "f2_hf_other"
                ev_o, ref_o, body_o, raw_o, _ = _build_pf_release(
                    sp_kp, tmp_path, "acme/f2-other", "3" * 40, {"a.safetensors": w_a}, []
                )
                d.index.ingest_manifest(ev_o, torrent_bytes=raw_o)
                d.store.put_torrent_blob(raw_o, body_o["torrents"][0]["btmh"])
                _populate_hf_snapshot(hf_other, "acme/f2-other", "3" * 40, {"a.safetensors": w_a})
                await adopt_hf_cache(hf_other, paths=paths, daemon=d, partial=False)
                assert d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is not None
                st_ok2, _ = await asyncio.to_thread(
                    cc.call,
                    "POST",
                    "/v1/bounties/enrol",
                    {
                        "bounty_id": bid + "-3",
                        "btmh": btmh,
                        "pubkey": sd_kp.pubkey_hex,
                        "end_at": t0 + 7200,
                    },
                    check=False,
                )
                assert st_ok2 == 200
                # Expiry restores prior user pin state (prev_pinned=0 -> unpinned, no permanent new user pin).
                d.reconcile_bounty_enrolments(now=t0 + 7201)
                assert d.store.get_seeding_entry(btmh)["pinned"] == 0  # type: ignore[index]
                # Offline repair without --pin while enrollment is active also regains retention pin!
                d.store.upsert_bounty_enrolment(
                    bid + "-off", btmh, sd_kp.pubkey_hex, t0 + 9000, False
                )
                d.seeding.remove_entry(d.engine, btmh, delete_files=False)
            rep_off_h3 = await adopt_hf_cache(
                hf_cache, paths=paths, partial=False, notify_daemon=False
            )
            assert len(rep_off_h3.adopted) == 1
            with Store(paths.db_path) as st_chk:
                assert st_chk.get_seeding_entry(btmh)["pinned"] == 1  # type: ignore[index]

    asyncio.run(_run())
