"""M4.5 Steps 2–4 tests: partial snapshot classifier, CLI/status reporting, ownership/rescan, restart/eviction."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from shardbee.adopt import adopt_hf_cache
from shardbee.cli import build_parser, main as cli_main
from shardbee.constants import get_paths
from shardbee.daemon import ControlClient, Daemon, DaemonConfig
from shardbee.nostr import KeyPair
from shardbee.store import Store
from shardbee.torrent.profile import parse_torrent
from tests.fakes.partial_helpers import (
    build_of_release as _build_of_release,
    make_safetensors as _make_safetensors,
    populate_hf_snapshot as _populate_hf_snapshot,
    register_pf_model as _register_pf_model,
)


@pytest.mark.timeout(30)
def test_d1_d2_opt_in_partial_classifier_pf_mapping_of_tail_and_views(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """D1+D2: default rejects missing; --partial accepts missing/dangling-in-repo, PF map, OF tail, private views, CLI/status."""
    parsed = build_parser().parse_args(["adopt-cache", "--partial", "--pin"])
    assert parsed.partial is True and parsed.pin is True
    assert build_parser().parse_args(["adopt-cache"]).partial is False

    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "home")
    hf_cache = tmp_path / "hf_cache"
    commit = "1" * 40
    cfg = b'{"model_type":"bert"}\n'
    w_a = _make_safetensors(280_000, seed=5)
    w_b = _make_safetensors(280_000, seed=9)
    files = {
        "a_weights.safetensors": w_a,
        "b_weights.safetensors": w_b,
        "config.json": cfg,
    }
    rename = {
        "a_weights.safetensors": "shard-00001.safetensors",
        "b_weights.safetensors": "shard-00002.safetensors",
        "config.json": "cfg.json",
    }

    # OpenFace caution_pickle model with unpadded final file.
    of_repo, of_commit = "acme/of-partial", "2" * 40
    of_files = {
        "a_model.safetensors": _make_safetensors(280_000, seed=13),
        "pytorch_model.bin": b"\x80\x04\x95unsafe-pickle" + bytes(4096),
        "z_tokenizer.json": json.dumps({"vocab": "v" * 280_000}).encode("utf-8"),
    }
    of_ev, _, of_body, of_built, _ = _build_of_release(
        kp,
        tmp_path,
        of_repo,
        of_commit,
        of_files,
        ("a_model.safetensors", "z_tokenizer.json"),
    )

    # Populate PF snapshot with config.json + a_weights, dangling in-repo symlink for b_weights, plus unlisted extra.
    pf_rdir = _populate_hf_snapshot(
        hf_cache,
        "acme/pf-part",
        commit,
        {"config.json": cfg, "a_weights.safetensors": w_a},
    )
    os.symlink(
        "../../blobs/missing_blob_within_repo",
        pf_rdir / "snapshots" / commit / "b_weights.safetensors",
    )
    (pf_rdir / "snapshots" / commit / "unlisted_extra.bin").write_bytes(b"ignore-me")

    # Populate OF snapshot with ONLY unpadded final z_tokenizer.json + unlisted unsafe pytorch_model.bin.
    _populate_hf_snapshot(
        hf_cache,
        of_repo,
        of_commit,
        {
            "z_tokenizer.json": of_files["z_tokenizer.json"],
            "pytorch_model.bin": of_files["pytorch_model.bin"],
        },
    )

    async def _run() -> None:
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
        async with Daemon(dcfg) as d:
            _, pf_body, pf_raw = _register_pf_model(
                d.store, kp, tmp_path, "acme/pf-part", commit, files, rename_map=rename
            )
            d.store.upsert_manifest(of_ev, of_body, torrent_verified=True)
            d.store.put_torrent_blob(of_built.raw, of_built.btmh)

            # Default full-only mode MUST reject both partial snapshots!
            rep_full = await adopt_hf_cache(hf_cache, paths=paths, daemon=d)
            assert rep_full.adopted == ()
            assert f"acme/pf-part@{commit}" in rep_full.rejected
            assert f"{of_repo}@{of_commit}" in rep_full.rejected

            # Opt-in --partial adopts both cleanly!
            rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
            assert rep.rejected == {}
            assert len(rep.adopted) == 2
            by_repo = {a.repo_id: a for a in rep.adopted}

            pf_ad = by_repo["acme/pf-part"]
            assert pf_ad.partial is True
            assert pf_ad.verified_files == 2 and pf_ad.total_files == 3
            assert pf_ad.verified_bytes == len(cfg) + len(w_a)
            assert pf_ad.total_bytes == len(cfg) + len(w_a) + len(w_b)
            assert pf_ad.registered is True and pf_ad.serving is True
            # Fresh private sibling view (0700) with ONLY verified mapped symlinks pointing to resolved blobs!
            assert pf_ad.view_dir.parent == paths.adopted_dir
            assert pf_ad.view_dir.name != pf_ad.btmh
            assert stat.S_IMODE(pf_ad.view_dir.stat().st_mode) == 0o700
            pf_meta = parse_torrent(pf_raw)
            v_links = {
                p.relative_to(pf_ad.view_dir / pf_meta.name).as_posix()
                for p in (pf_ad.view_dir / pf_meta.name).rglob("*")
                if p.is_symlink() or p.is_file()
            }
            assert v_links == {"cfg.json", "shard-00001.safetensors"}
            # Only verified paths marked in verified_files!
            assert d.store.is_file_verified(
                kp.pubkey_hex,
                "acme/pf-part",
                commit,
                "config.json",
                hashlib.sha256(cfg).hexdigest(),
            )
            assert not d.store.is_file_verified(
                kp.pubkey_hex,
                "acme/pf-part",
                commit,
                "b_weights.safetensors",
                hashlib.sha256(w_b).hexdigest(),
            )

            # OpenFace partial snapshot has ONLY z_tokenizer.json (unpadded final file) in view and priority>0!
            of_ad = by_repo[of_repo]
            assert of_ad.partial is True
            assert of_ad.verified_files == 1 and of_ad.total_files == 2
            assert of_ad.verified_bytes == len(of_files["z_tokenizer.json"])
            of_meta = parse_torrent(of_built.raw)
            of_vlinks = {
                p.relative_to(of_ad.view_dir / of_meta.name).as_posix()
                for p in (of_ad.view_dir / of_meta.name).rglob("*")
                if p.is_symlink() or p.is_file()
            }
            assert of_vlinks == {"z_tokenizer.json"}
            of_prios = d.engine.get_file_priorities(of_ad.btmh)
            by_p = {f.path: of_prios[i] for i, f in enumerate(of_meta.files) if not f.is_pad}
            assert by_p == {
                "a_model.safetensors": 0,
                "pytorch_model.bin": 0,
                "z_tokenizer.json": 4,
            }

            # Daemon status & torrents report partial fields and partial progress < 1.0 (never looks full!).
            cc = ControlClient.from_paths(paths)
            _, st_json = await asyncio.to_thread(cc.call, "GET", "/v1/status")
            _, tor_json = await asyncio.to_thread(cc.call, "GET", "/v1/torrents")
            for key in ("pid", "proxy_url", "seed_enabled", "active_torrents", "managed_bytes"):
                assert key in st_json
            assert len(st_json["torrents"]) == 2
            for item in (*st_json["torrents"], *tor_json["torrents"]):
                assert item["partial"] is True
                assert item["verified_files"] < item["total_files"]
                assert item["verified_bytes"] < item["total_bytes"]
                assert item["progress"] < 1.0
                assert item["registered"] is True and item["serving"] is True

    asyncio.run(_run())

    # Offline CLI adopt-cache --partial reports registered=True, serving=False and new fields while keeping old fields!
    cli_home = str(tmp_path / "cli_home")
    cli_paths = get_paths(cli_home)
    cli_paths.ensure_dirs()
    with Store(cli_paths.db_path) as st_cli:
        _register_pf_model(
            st_cli, kp, tmp_path / "cli_b", "acme/pf-part", commit, files, rename_map=rename
        )
    assert (
        cli_main(["--home", cli_home, "adopt-cache", "--hf-cache", str(hf_cache), "--partial"]) == 0
    )
    out = json.loads(capsys.readouterr().out)
    assert len(out["adopted"]) == 1
    row = out["adopted"][0]
    assert row["repo_id"] == "acme/pf-part" and row["commit"] == commit and len(row["btmh"]) == 64
    assert row["partial"] is True
    assert row["verified_files"] == 2 and row["total_files"] == 3
    assert row["verified_bytes"] == len(cfg) + len(w_a)
    assert row["total_bytes"] == len(cfg) + len(w_a) + len(w_b)
    assert row["registered"] is True and row["serving"] is False


@pytest.mark.timeout(30)
def test_d2_classifier_rejects_unsafe_links_corrupt_zero_bytes_and_pending_manifest(
    tmp_path: Path,
) -> None:
    """D2: reject escaping dangling/parent links, nonregular/unreadable, truncated/corrupt, 0-byte partial, pending manifest."""
    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "rej_home")
    paths.ensure_dirs()
    hf_cache = tmp_path / "rej_hf"
    outside = tmp_path / "outside.json"
    outside.write_bytes(b'{"secret":1}\n')
    cfg = b'{"ok":true}\n'
    note = b"some-real-bytes\n"

    cases = {
        "acme/esc-dangling": ("3" * 40, {"config.json": cfg, "notes.txt": note}),
        "acme/esc-parent": ("4" * 40, {"config.json": cfg, "sub/notes.txt": note}),
        "acme/nonreg": ("5" * 40, {"config.json": cfg, "notes.txt": note}),
        "acme/unreadable": ("6" * 40, {"config.json": cfg, "notes.txt": note}),
        "acme/corrupt": ("7" * 40, {"config.json": cfg, "notes.txt": note}),
        "acme/zero-bytes": ("8" * 40, {"empty.txt": b"", "notes.txt": note}),
        "acme/pending-only": ("9" * 40, {"config.json": cfg, "notes.txt": note}),
    }

    with Store(paths.db_path) as st:
        for repo, (rev, mfiles) in cases.items():
            is_pend = repo == "acme/pending-only"
            _register_pf_model(
                st,
                kp,
                tmp_path,
                repo,
                rev,
                mfiles,
                verified=not is_pend,
                store_blob=True,
                include_inline=not is_pend,
            )

    # 1. Escaping dangling symlink
    r1 = _populate_hf_snapshot(hf_cache, "acme/esc-dangling", "3" * 40, {"config.json": cfg})
    os.symlink(str(tmp_path / "outside_missing.txt"), r1 / "snapshots" / ("3" * 40) / "notes.txt")

    # 2. Escaping parent directory symlink with missing target inside it
    r2 = _populate_hf_snapshot(hf_cache, "acme/esc-parent", "4" * 40, {"config.json": cfg})
    os.symlink(str(tmp_path), r2 / "snapshots" / ("4" * 40) / "sub")

    # 3. Nonregular present file (FIFO)
    r3 = _populate_hf_snapshot(hf_cache, "acme/nonreg", "5" * 40, {"config.json": cfg})
    os.mkfifo(r3 / "snapshots" / ("5" * 40) / "notes.txt")

    # 4. Unreadable present file (chmod 000)
    r4 = _populate_hf_snapshot(
        hf_cache, "acme/unreadable", "6" * 40, {"config.json": cfg, "notes.txt": note}
    )
    unreadable_blob = r4 / "blobs" / hashlib.sha256(note).hexdigest()
    os.chmod(unreadable_blob, 0o000)

    # 5. Truncated / same-size mismatched file
    r5 = _populate_hf_snapshot(
        hf_cache, "acme/corrupt", "7" * 40, {"config.json": cfg, "notes.txt": b"X" * len(note)}
    )

    # 6. Zero verified bytes (only 0-byte empty.txt present, notes.txt missing)
    _populate_hf_snapshot(hf_cache, "acme/zero-bytes", "8" * 40, {"empty.txt": b""})

    # 7. Pending unverified index entry (verified=0)
    _populate_hf_snapshot(
        hf_cache, "acme/pending-only", "9" * 40, {"config.json": cfg, "notes.txt": note}
    )

    try:
        rep = asyncio.run(adopt_hf_cache(hf_cache, paths=paths, partial=True, notify_daemon=False))
        assert rep.adopted == ()
        for repo, (rev, _) in cases.items():
            assert f"{repo}@{rev}" in rep.rejected, f"expected {repo}@{rev} to be rejected"
        assert "escapes" in rep.rejected[f"acme/esc-dangling@{'3' * 40}"]
        assert "escapes" in rep.rejected[f"acme/esc-parent@{'4' * 40}"]
        assert "regular" in rep.rejected[f"acme/nonreg@{'5' * 40}"]
        assert "zero" in rep.rejected[f"acme/zero-bytes@{'8' * 40}"].lower()
        assert "verified" in rep.rejected[f"acme/pending-only@{'9' * 40}"].lower()
    finally:
        os.chmod(unreadable_blob, 0o644)


@pytest.mark.timeout(45)
def test_d4_live_rpc_ownership_no_downgrade_upgrade_repair_and_exact_view_retirement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """D4: CLI adopts via live daemon RPC, enforces no-downgrade/idempotent/upgrade/repair/lease/bounty/offline locks."""
    from shardbee.daemon import DaemonAlreadyRunningError
    from shardbee.seeding import SeedingManager

    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "d4_home")
    hf_cache = tmp_path / "d4_hf"
    hf_cache_smaller = tmp_path / "d4_hf_small"
    commit = "a" * 40
    cfg = b'{"model_type":"bert","step":"d4"}\n'
    w1 = _make_safetensors(120_000, seed=3)
    w2 = _make_safetensors(120_000, seed=7)
    all_files = {"config.json": cfg, "w1.safetensors": w1, "w2.safetensors": w2}

    # Initial HF cache has only config.json + w1 (partial 2/3).
    rdir = _populate_hf_snapshot(
        hf_cache, "acme/d4-m", commit, {"config.json": cfg, "w1.safetensors": w1}
    )
    # Smaller cache has only config.json (1/3) — must NEVER downgrade healthy 2/3!
    _populate_hf_snapshot(hf_cache_smaller, "acme/d4-m", commit, {"config.json": cfg})

    async def _run() -> None:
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
        async with Daemon(dcfg) as d:
            _, body, raw_t = _register_pf_model(
                d.store, kp, tmp_path, "acme/d4-m", commit, all_files
            )
            btmh = body["torrents"][0]["btmh"]

            # 1. External CLI `adopt-cache --partial` routes through live daemon authenticated RPC (no early DB upsert)!
            rc = await asyncio.to_thread(
                cli_main,
                [
                    "--home",
                    str(tmp_path / "d4_home"),
                    "adopt-cache",
                    "--hf-cache",
                    str(hf_cache),
                    "--partial",
                ],
            )
            assert rc == 0
            out1 = json.loads(capsys.readouterr().out)
            assert len(out1["adopted"]) == 1 and out1["rejected"] == {}
            assert out1["adopted"][0]["partial"] is True
            assert out1["adopted"][0]["verified_files"] == 2
            assert out1["adopted"][0]["serving"] is True
            assert d.engine.has_torrent(btmh)
            v1_path = Path(d.store.get_seeding_entry(btmh)["save_path"])  # type: ignore[index]
            assert v1_path.is_dir()

            # 2. Offline adopt-cache with notify_daemon=False MUST refuse while live daemon holds ownership lock!
            with pytest.raises(DaemonAlreadyRunningError):
                await adopt_hf_cache(hf_cache, paths=paths, partial=True, notify_daemon=False)

            # 3. Healthy incumbent refuses downgrade to smaller subset (1/3) without displacing incumbent!
            rep_down = await adopt_hf_cache(hf_cache_smaller, paths=paths, daemon=d, partial=True)
            assert rep_down.adopted == () and f"acme/d4-m@{commit}" in rep_down.rejected
            assert Path(d.store.get_seeding_entry(btmh)["save_path"]) == v1_path  # type: ignore[index]
            assert d.engine.status(btmh).is_finished

            # 4. Idempotent rescan keeps exact same healthy view without churn and can apply --pin!
            rep_idem = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True, pin=True)
            assert len(rep_idem.adopted) == 1 and rep_idem.rejected == {}
            assert rep_idem.adopted[0].view_dir == v1_path
            assert d.store.get_seeding_entry(btmh)["pinned"] == 1  # type: ignore[index]

            # 5. Active lease blocks upgrade/swap without displacing incumbent!
            _populate_hf_snapshot(hf_cache, "acme/d4-m", commit, all_files)
            with d.seeding.lease(btmh, d.engine, run_enforce=False):
                rep_leased = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
                assert rep_leased.adopted == () and f"acme/d4-m@{commit}" in rep_leased.rejected
                assert Path(d.store.get_seeding_entry(btmh)["save_path"]) == v1_path  # type: ignore[index]

            # 6. Strict-superset upgrade (2/3 partial -> 3/3 full!) clears adopted_partial, preserves pin, retires ONLY v1!
            # Create a sibling decoy view at adopted_dir/<btmh> to prove seeding.py:195 fallback is GONE!
            decoy_sibling = paths.adopted_dir / btmh
            decoy_sibling.mkdir(parents=True, exist_ok=True)
            (decoy_sibling / "keep.txt").write_text("do-not-delete", encoding="utf-8")

            rep_up = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
            assert len(rep_up.adopted) == 1 and rep_up.rejected == {}
            up_ad = rep_up.adopted[0]
            assert up_ad.partial is False and up_ad.verified_files == 3 and up_ad.total_files == 3
            assert d.store.has_adopted_partial(btmh) is False
            assert d.store.get_seeding_entry(btmh)["pinned"] == 1  # type: ignore[index]
            await d.seeding.wait_evictions()
            assert not v1_path.exists()
            assert up_ad.view_dir.is_dir() and up_ad.view_dir != v1_path
            assert (decoy_sibling / "keep.txt").read_text(encoding="utf-8") == "do-not-delete"

            # 6b. G5: while pinned full RO is in startup checking_files, smaller candidate MUST be refused as busy (not treated as degraded)!
            from dataclasses import replace as dc_replace

            orig_status = d.engine.status
            d.engine.status = (  # type: ignore[method-assign]
                lambda k: (
                    dc_replace(
                        orig_status(k), state="checking_files", is_finished=False, total_done=0
                    )
                    if k == btmh
                    else orig_status(k)
                )
            )
            try:
                rep_chk = await adopt_hf_cache(
                    hf_cache_smaller, paths=paths, daemon=d, partial=True
                )
            finally:
                d.engine.status = orig_status  # type: ignore[method-assign]
            assert rep_chk.adopted == () and "checking" in rep_chk.rejected[f"acme/d4-m@{commit}"]
            assert d.store.has_adopted_partial(btmh) is False
            assert Path(d.store.get_seeding_entry(btmh)["save_path"]) == up_ad.view_dir  # type: ignore[index]

            # 7. Active paid bounty source cannot be displaced even if we attempt rescan/upgrade!
            d.store.upsert_bounty_enrolment("bid-1", btmh, kp.pubkey_hex, 2_000_000_000, True)
            rep_paid = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
            assert rep_paid.adopted == () and f"acme/d4-m@{commit}" in rep_paid.rejected
            d.store.expire_bounty_enrolments(2_000_000_001)

            # 8. Degraded incumbent (missing blob in old view) CAN be repaired by explicit partial rescan!
            w2_blob = rdir / "blobs" / hashlib.sha256(w2).hexdigest()
            w2_blob.unlink()
            rep_rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
            assert len(rep_rep.adopted) == 1 and rep_rep.rejected == {}
            assert rep_rep.adopted[0].partial is True and rep_rep.adopted[0].verified_files == 2
            await d.seeding.wait_evictions()
            assert not up_ad.view_dir.exists()
            assert d.store.has_adopted_partial(btmh) is True

            # 8b. H5: unrelated empty cache must NOT evict healthy incumbent; deleting final blobs in THIS snapshot withdraws empty incumbent!
            hf_empty_other = tmp_path / "d4_hf_empty_other"
            (hf_empty_other / "models--acme--d4-m" / "snapshots" / commit).mkdir(parents=True)
            rep_e_other = await adopt_hf_cache(hf_empty_other, paths=paths, daemon=d, partial=True)
            assert f"acme/d4-m@{commit}" in rep_e_other.rejected and d.engine.has_torrent(btmh)
            (rdir / "blobs" / hashlib.sha256(cfg).hexdigest()).unlink()
            (rdir / "blobs" / hashlib.sha256(w1).hexdigest()).unlink()
            rep_empty = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
            assert f"acme/d4-m@{commit}" in rep_empty.rejected
            assert not d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is None
            await d.seeding.wait_evictions()
            assert not rep_rep.adopted[0].view_dir.exists()

            # 9. Active managed download cannot be displaced even by a full snapshot!
            _, body_dl, raw_dl = _register_pf_model(
                d.store,
                kp,
                tmp_path / "dl_b",
                "acme/d4-dl",
                "b" * 40,
                {"config.json": cfg, "w1.safetensors": w1},
            )
            btmh_dl = body_dl["torrents"][0]["btmh"]
            await d.ensure_torrent(
                kp.pubkey_hex, "acme/d4-dl", body_dl, torrent_bytes=raw_dl, default_priority=4
            )
            _populate_hf_snapshot(
                hf_cache, "acme/d4-dl", "b" * 40, {"config.json": cfg, "w1.safetensors": w1}
            )
            rep_dl = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=False)
            assert f"acme/d4-dl@{'b' * 40}" in rep_dl.rejected
            assert d.store.get_seeding_entry(btmh_dl)["read_only"] == 0  # type: ignore[index]

    asyncio.run(_run())

    # 10. Offline ownership lock blocks concurrent Daemon.start() cleanly (even accounting for lockfile unlink on stop)!
    from shardbee.adopt import _acquire_owner_lock

    with _acquire_owner_lock(paths):
        dcfg_blk = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            emit_notice=False,
        )
        with pytest.raises(DaemonAlreadyRunningError):
            asyncio.run(Daemon(dcfg_blk).start())


@pytest.mark.timeout(45)
def test_d5_restart_narrow_withdraw_live_error_stale_alert_eviction_and_noseed(
    tmp_path: Path,
) -> None:
    """D5: restart narrows partial on absence, withdraws corrupt/same-len/malformed/legacy-incomplete, live file_error, stale alert ignored, byte-vs-active eviction, pinned partial, --no-seed."""
    from collections import namedtuple
    import libtorrent as lt
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.seeding import SeedingConfig

    _DU = namedtuple("_DU", ["total", "used", "free"])
    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "d5_home")
    hf_cache = tmp_path / "d5_hf"
    cfg = b'{"model_type":"bert","step":"d5"}\n'
    w1 = _make_safetensors(120_000, seed=17)
    w2 = _make_safetensors(120_000, seed=23)
    w3 = _make_safetensors(120_000, seed=29)
    files3 = {"config.json": cfg, "w1.safetensors": w1, "w2.safetensors": w2}
    files2 = {"config.json": cfg, "w3.safetensors": w3}
    c1, c2, c3, c4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40

    # m1: partial (config + w1; w2 missing), pinned!
    r1 = _populate_hf_snapshot(
        hf_cache, "acme/d5-part", c1, {"config.json": cfg, "w1.safetensors": w1}
    )
    # m2: full legacy RO
    r2 = _populate_hf_snapshot(hf_cache, "acme/d5-full", c2, files2)
    # m3: partial for same-length edit withdrawal
    r3 = _populate_hf_snapshot(
        hf_cache, "acme/d5-samelen", c3, {"config.json": cfg, "w1.safetensors": w1}
    )
    # m4: partial for malformed adopted_partial withdrawal (never widen to full!)
    _populate_hf_snapshot(
        hf_cache, "acme/d5-malformed", c4, {"config.json": cfg, "w1.safetensors": w1}
    )

    fake_free = [500_000]

    def _dcfg(
        *, seed_enabled: bool = True, max_storage: int = 500_000, max_active: int = 10
    ) -> DaemonConfig:
        return DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            emit_notice=False,
            seeding=SeedingConfig(
                max_storage_bytes=max_storage,
                max_active_torrents=max_active,
                min_free_bytes=50_000,
                seed_enabled=seed_enabled,
            ),
            disk_usage=lambda _p: _DU(1_000_000, 500_000, fake_free[0]),
        )

    async def _run() -> None:
        async with Daemon(_dcfg()) as d:
            _, b1, raw1 = _register_pf_model(d.store, kp, tmp_path, "acme/d5-part", c1, files3)
            _, b2, raw2 = _register_pf_model(d.store, kp, tmp_path, "acme/d5-full", c2, files2)
            _, b3, raw3 = _register_pf_model(d.store, kp, tmp_path, "acme/d5-samelen", c3, files3)
            _, b4, raw4 = _register_pf_model(d.store, kp, tmp_path, "acme/d5-malformed", c4, files3)
            k1, k2, k3, k4 = (
                b1["torrents"][0]["btmh"],
                b2["torrents"][0]["btmh"],
                b3["torrents"][0]["btmh"],
                b4["torrents"][0]["btmh"],
            )
            rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True, pin=True)
            assert len(rep.adopted) == 4 and rep.rejected == {}

            # No .resume files created for RO entries on stop!
            # Also verify upload_mode, 0 web seeds, and pinned partial keeps priority 0 on missing w2!
            meta1 = parse_torrent(raw1)
            prios1 = d.engine.get_file_priorities(k1)
            by_p1 = {f.path: prios1[i] for i, f in enumerate(meta1.files) if not f.is_pad}
            assert by_p1 == {"config.json": 4, "w1.safetensors": 4, "w2.safetensors": 0}
            assert bool(d.engine._get_handle(k1).flags() & lt.torrent_flags.upload_mode)
            assert d.engine.get_url_seeds(k1) == []

            # Stale alert after swap MUST be ignored!
            old_h = d.engine._get_handle(k2)
            old_sp = d.store.get_seeding_entry(k2)["save_path"]  # type: ignore[index]
            d.engine._handle_save_paths[k2] = str(Path(old_sp).with_name("simulated-new-gen"))
            assert d.engine._is_current_handle(k2, old_h) is False
            d.engine._handle_save_paths[k2] = old_sp

        # Verify zero .resume files saved for RO entries!
        for k in (k1, k2, k3, k4):
            assert not (paths.resume_dir / f"{k}.resume").exists()

        # Mutate HF cache before restart:
        # 1. m1 (partial, pinned): delete w1 blob -> MUST narrow to {config.json} ONLY, keeping pin & priority 0 on w1/w2!
        (r1 / "blobs" / hashlib.sha256(w1).hexdigest()).unlink()
        # 2. m2 (legacy full): delete w3 blob -> incomplete legacy full MUST withdraw!
        (r2 / "blobs" / hashlib.sha256(w3).hexdigest()).unlink()
        # 3. m3 (partial): same-length in-place edit on w1 -> libtorrent async recheck MUST fail & withdraw without editing blob!
        b3_w1 = r3 / "blobs" / hashlib.sha256(w1).hexdigest()
        edited_w1 = b"Z" * len(w1)
        b3_w1.write_bytes(edited_w1)
        # 4. m4 (partial): corrupt adopted_partial JSON -> MUST withdraw, NEVER widen to full!
        with Store(paths.db_path) as st_m:
            st_m._exec(
                "UPDATE adopted_partial SET selected_paths_json=? WHERE btmh=?", ("{corrupt", k4)
            )

        async with Daemon(_dcfg()) as d2:
            # Wait for async rechecks to settle
            for _ in range(60):
                if (
                    d2.engine.has_torrent(k1)
                    and d2.engine.status(k1).is_finished
                    and not d2.engine.has_torrent(k3)
                    and d2.store.get_seeding_entry(k3) is None
                ):
                    break
                await asyncio.sleep(0.05)

            # m1 narrowed cleanly on absence, still pinned, priority >0 ONLY on config.json!
            assert d2.engine.has_torrent(k1) and d2.engine.status(k1).is_finished
            e1 = d2.store.get_seeding_entry(k1)
            assert e1 is not None and e1["pinned"] == 1 and e1["read_only"] == 1
            p1_row = d2.store.get_adopted_partial_raw(k1)
            assert p1_row is not None and json.loads(p1_row["selected_paths_json"]) == [
                "config.json"
            ]
            prios1_after = d2.engine.get_file_priorities(k1)
            by_p1_after = {
                f.path: prios1_after[i] for i, f in enumerate(meta1.files) if not f.is_pad
            }
            assert by_p1_after == {"config.json": 4, "w1.safetensors": 0, "w2.safetensors": 0}

            # m2 (incomplete legacy full), m3 (same-length corruption), m4 (malformed partial) ALL withdrawn!
            for kw in (k2, k3, k4):
                assert not d2.engine.has_torrent(kw)
                assert d2.store.get_seeding_entry(kw) is None
                assert d2.store.has_adopted_partial(kw) is False
            # HF blob on m3 was NEVER modified back or deleted!
            assert b3_w1.read_bytes() == edited_w1

            # Byte-only eviction pressure MUST NOT evict unpinned RO entries!
            d2.seeding.unpin(k1)
            d2.seeding.config.max_storage_bytes = 1
            fake_free[0] = 1_000  # below min_free_bytes=50_000, but active=1 <= max_active=10!
            assert d2.seeding.enforce(d2.engine) == []
            assert d2.engine.has_torrent(k1)
            assert d2.seeding.total_managed_bytes() == 0

            # Active-torrent cap pressure DOES evict unpinned RO (removing ONLY view, never HF blobs)!
            cfg_blob_1 = r1 / "blobs" / hashlib.sha256(cfg).hexdigest()
            d2.seeding.config.max_active_torrents = 0
            assert d2.seeding.enforce(d2.engine) == [k1]
            assert not d2.engine.has_torrent(k1)
            assert cfg_blob_1.read_bytes() == cfg

            # Live file error withdrawal: re-adopt m1 (now only config.json), unlink blob while seeding, peer requests -> withdraws!
            d2.seeding.config.max_active_torrents = 10
            d2.seeding.config.max_storage_bytes = 500_000
            fake_free[0] = 500_000
            _populate_hf_snapshot(
                hf_cache, "acme/d5-part", c1, {"config.json": cfg, "w1.safetensors": w1}
            )
            rep_live = await adopt_hf_cache(hf_cache, paths=paths, daemon=d2, partial=True)
            assert any(a.btmh == k1 for a in rep_live.adopted)
            live_view = Path(d2.store.get_seeding_entry(k1)["save_path"])  # type: ignore[index]
            (r1 / "blobs" / hashlib.sha256(w1).hexdigest()).unlink()
            with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as leech:
                kl = leech.add_torrent(raw1, tmp_path / "d5_leech_err")
                leech.connect_peer(kl, "127.0.0.1", d2.engine.listen_port)
                for _ in range(60):
                    if not d2.engine.has_torrent(k1) and d2.store.get_seeding_entry(k1) is None:
                        break
                    await asyncio.sleep(0.05)
            assert not d2.engine.has_torrent(k1)
            assert d2.store.get_seeding_entry(k1) is None
            await d2.seeding.wait_evictions()
            assert not live_view.exists()
            assert cfg_blob_1.read_bytes() == cfg

        # --no-seed on partial RO uploads 0 bytes both live and after restart (even pinned)!
        _populate_hf_snapshot(
            hf_cache, "acme/d5-part", c1, {"config.json": cfg, "w1.safetensors": w1}
        )
        async with Daemon(_dcfg(seed_enabled=False)) as d_ns:
            rep_ns = await adopt_hf_cache(
                hf_cache, paths=paths, daemon=d_ns, partial=True, pin=True
            )
            ad_ns = next(a for a in rep_ns.adopted if a.btmh == k1)
            assert ad_ns.registered is True and ad_ns.serving is False
            with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as l_ns:
                k_lns = l_ns.add_torrent(raw1, tmp_path / "d5_ns_leech1")
                l_ns.connect_peer(k_lns, "127.0.0.1", d_ns.engine.listen_port)
                await asyncio.sleep(1.2)
                assert l_ns.status(k_lns).total_done == 0
        async with Daemon(_dcfg(seed_enabled=False)) as d_ns2:
            await asyncio.sleep(0.3)
            assert d_ns2.engine.has_torrent(k1)
            with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as l_ns2:
                k_lns2 = l_ns2.add_torrent(raw1, tmp_path / "d5_ns_leech2")
                l_ns2.connect_peer(k_lns2, "127.0.0.1", d_ns2.engine.listen_port)
                await asyncio.sleep(1.2)
                assert l_ns2.status(k_lns2).total_done == 0

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_f1_detected_corruption_withdraws_ro_and_repairs_cleanly(tmp_path: Path) -> None:
    """F1: same-length edit withdraws affected RO on rescan or proxy GET, preserves healthy incumbent on unrelated/full/temp failures, and repairs cleanly."""
    from shardbee.engine import LibtorrentEngine, SessionConfig, manifest_file_priorities
    from shardbee.net import open_http_safe
    from tests.fakes.partial_helpers import make_daemon_config
    import contextlib

    kp, paths = KeyPair.generate(), get_paths(tmp_path / "f1_home")
    cache_a, cache_b = tmp_path / "f1_cache_a", tmp_path / "f1_cache_b"
    repo, commit = "acme/f1-corrupt", "f" * 40
    cfg, w_a, w_b = (
        b'{"model_type":"bert"}\n',
        _make_safetensors(280_000, 7),
        _make_safetensors(280_000, 13),
    )
    sha_a, sha_b = hashlib.sha256(w_a).hexdigest(), hashlib.sha256(w_b).hexdigest()
    rdir_a = _populate_hf_snapshot(
        cache_a, repo, commit, {"config.json": cfg, "a.safetensors": w_a}
    )
    blob_a = rdir_a / "blobs" / sha_a
    bad_w_a = w_a[:-16] + bytes(b ^ 0xFF for b in w_a[-16:])
    bad_hdr_a = bytes(b ^ 0xFF for b in w_a[:16]) + w_a[16:]

    async def _get(url: str) -> tuple[int, bytes]:
        def _do() -> tuple[int, bytes]:
            with open_http_safe("GET", url, allow_loopback=True) as (st_c, _, resp, _):
                return st_c, resp.read()

        return await asyncio.to_thread(_do)

    async def _run() -> None:
        async with Daemon(make_daemon_config(paths)) as d:
            _, body, raw_t = _register_pf_model(
                d.store,
                kp,
                tmp_path,
                repo,
                commit,
                {"config.json": cfg, "a.safetensors": w_a, "b.safetensors": w_b},
            )
            btmh = body["torrents"][0]["btmh"]
            d.store.set_alias(repo, kp.pubkey_hex, repo)
            rep0 = await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=True)
            assert len(rep0.adopted) == 1 and rep0.adopted[0].serving is True
            view0 = rep0.adopted[0].view_dir
            assert d.store.is_file_verified(kp.pubkey_hex, repo, commit, "a.safetensors", sha_a)

            # Negative guards: default incomplete scan, unrelated corrupt cache, corrupt non-selected file -> incumbent stays live.
            assert (
                f"{repo}@{commit}"
                in (await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=False)).rejected
            )
            rdir_b = _populate_hf_snapshot(
                cache_b, repo, commit, {"config.json": cfg, "a.safetensors": w_a}
            )
            (rdir_b / "blobs" / sha_a).write_bytes(bad_w_a)
            assert (
                f"{repo}@{commit}"
                in (await adopt_hf_cache(cache_b, paths=paths, daemon=d, partial=True)).rejected
            )
            bad_b_file = rdir_a / "snapshots" / commit / "b.safetensors"
            bad_b_file.write_bytes(b"corrupt" + bytes(len(w_b) - 7))
            assert (
                f"{repo}@{commit}"
                in (await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=True)).rejected
            )
            bad_b_file.unlink()
            assert d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is not None

            # Temp gap read integrity failure (pre-header AND body-phase, G7a) does NOT withdraw healthy RO or poison failed_files; healthy retry succeeds!
            import http.client

            orig_open = d.proxy._open_read_source
            temp_payload = [b"\x00" * len(w_b)]

            @contextlib.asynccontextmanager
            async def _temp_open(pk: str, rp: str, bd: dict, rel: str):
                if rel == "b.safetensors":

                    async def _rd(_k: str, _tp: str, off: int, ln: int, _to: float) -> bytes:
                        return temp_payload[0][off : off + ln]

                    yield (btmh, parse_torrent(raw_t), body["torrents"][0], _rd, None, True)
                    return
                async with orig_open(pk, rp, bd, rel) as res:
                    yield res

            d.proxy._open_read_source = _temp_open
            st_tmp, _ = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/b.safetensors")
            assert st_tmp == 502
            # Body-phase mismatch on piece 1 of transient gap read must abort AND NOT persist failed_files!
            temp_payload[0] = w_b[:-16] + bytes(x ^ 0xFF for x in w_b[-16:])
            try:
                st_tb, got_tb = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/b.safetensors")
                assert st_tb == 502 or got_tb != w_b
            except (OSError, http.client.HTTPException):
                pass
            assert not d.store.is_file_failed(btmh, "b.safetensors", sha_b)
            assert not d.store.has_failed_files(btmh)
            # Healthy retry on transient source MUST succeed (200), not stick at 502!
            temp_payload[0] = w_b
            st_tok, got_tok = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/b.safetensors")
            assert st_tok == 200 and got_tok == w_b
            d.proxy._open_read_source = orig_open
            assert d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is not None

            # 1. Same-length edit + rescan withdraws active RO, invalidates state, stops BT service, keeps cache blob.
            blob_a.write_bytes(bad_w_a)
            assert (
                f"{repo}@{commit}"
                in (await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=True)).rejected
            )
            assert not d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is None
            assert not d.store.is_file_verified(kp.pubkey_hex, repo, commit, "a.safetensors", sha_a)
            await d.seeding.wait_evictions()
            assert not view0.exists() and blob_a.exists()
            with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as peer0:
                k0 = peer0.add_torrent(raw_t, tmp_path / "f1_peer_zero")
                peer0.connect_peer(k0, "127.0.0.1", d.engine.listen_port)
                await asyncio.sleep(0.5)
                assert peer0.status(k0).total_done == 0

            # Replace blob + rescan -> repairs cleanly and serves healthy BT transfer + proxy GET.
            blob_a.write_bytes(w_a)
            rep_ok = await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=True)
            assert len(rep_ok.adopted) == 1 and rep_ok.adopted[0].serving is True
            st_ok, got_ok = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
            assert st_ok == 200 and got_ok == w_a

            # 2. Same-length edit detected on proxy GET (body phase AND pre-header phase) also withdraws active RO immediately!
            import http.client

            blob_a.write_bytes(bad_hdr_a)
            try:
                st_bad, got_bad = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
                assert st_bad == 502 or got_bad != w_a
            except (OSError, http.client.HTTPException):
                pass
            assert not d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is None
            assert not d.store.is_file_verified(kp.pubkey_hex, repo, commit, "a.safetensors", sha_a)
            assert blob_a.exists()

            # Repair, then corrupt before any cached header validation -> pre-header 502 withdraws RO too!
            blob_a.write_bytes(w_a)
            assert (
                len((await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=True)).adopted)
                == 1
            )
            blob_a.write_bytes(bad_hdr_a)
            st_hdr, _ = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
            assert st_hdr == 502 and not d.engine.has_torrent(btmh)
            assert d.store.get_seeding_entry(btmh) is None

            # Repair again -> rescan clears failed_files & serves healthy proxy GET + real BT transfer!
            blob_a.write_bytes(w_a)
            rep_fix = await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=True)
            assert len(rep_fix.adopted) == 1 and rep_fix.adopted[0].serving is True
            st2, got2 = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
            assert st2 == 200 and got2 == w_a
            with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as peer:
                meta = parse_torrent(raw_t)
                prios = manifest_file_priorities(
                    meta, body, default_priority=0, selected_files={"a.safetensors", "config.json"}
                )
                kp_key = peer.add_torrent(raw_t, tmp_path / "f1_peer", file_priorities=prios)
                peer.connect_peer(kp_key, "127.0.0.1", d.engine.listen_port)
                await peer.wait_complete(kp_key, timeout=15.0)
                assert (tmp_path / "f1_peer" / meta.name / "a.safetensors").read_bytes() == w_a

            # 3. G2a: confirmed RO corruption during promotion copy withdraws RO (no deadlock, HF blob intact); repair restores service.
            from shardbee.pull import pull_to_hf_cache

            blob_a.write_bytes(bad_w_a)
            with pytest.raises(ValueError, match="sha256/size mismatch"):
                with d.seeding.lease(btmh, d.engine):
                    await d.promote_partial_ro_for_pull(kp.pubkey_hex, repo, body, caller_leases=1)
            assert not d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is None
            assert blob_a.exists()
            blob_a.write_bytes(w_a)
            rep_g2a = await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=True)
            assert len(rep_g2a.adopted) == 1 and rep_g2a.adopted[0].serving is True
            st_g2a, got_g2a = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
            assert st_g2a == 200 and got_g2a == w_a

            # 4. G2b: confirmed RO corruption during full RO pull withdraws RO; destination OSError does NOT withdraw RO; repair + pull succeeds.
            _populate_hf_snapshot(
                cache_a,
                repo,
                commit,
                {"config.json": cfg, "a.safetensors": w_a, "b.safetensors": w_b},
            )
            rep_full_ro = await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=False)
            assert len(rep_full_ro.adopted) == 1 and rep_full_ro.adopted[0].partial is False
            bad_dst = tmp_path / "g2b_file_not_dir"
            bad_dst.write_bytes(b"not-a-dir")
            with pytest.raises(OSError):
                await pull_to_hf_cache(
                    repo, revision=commit, hf_cache_dir=bad_dst, daemon=d, allow_loopback=True
                )
            assert d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is not None
            blob_a.write_bytes(bad_w_a)
            with pytest.raises(ValueError, match="integrity mismatch"):
                await pull_to_hf_cache(
                    repo,
                    revision=commit,
                    hf_cache_dir=tmp_path / "g2b_out_bad",
                    daemon=d,
                    allow_loopback=True,
                )
            assert not d.engine.has_torrent(btmh) and d.store.get_seeding_entry(btmh) is None
            assert blob_a.exists()
            blob_a.write_bytes(w_a)
            rep_g2b = await adopt_hf_cache(cache_a, paths=paths, daemon=d, partial=False)
            assert len(rep_g2b.adopted) == 1 and rep_g2b.adopted[0].serving is True
            res_g2b = await pull_to_hf_cache(
                repo,
                revision=commit,
                hf_cache_dir=tmp_path / "g2b_out_ok",
                daemon=d,
                allow_loopback=True,
            )
            assert (res_g2b.snapshot_dir / "a.safetensors").read_bytes() == w_a

            # 5. G7b: body-phase RO corruption withdrawal -> clean managed recovery (no rescan) -> proxy GET 200 live AND across restart!
            blob_a.write_bytes(bad_w_a)
            try:
                st_g7, got_g7 = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
                assert st_g7 == 502 or got_g7 != w_a
            except (OSError, http.client.HTTPException):
                pass
            assert not d.engine.has_torrent(btmh) and not d.store.is_file_failed(
                btmh, "a.safetensors", sha_a
            )
            clean_m = paths.torrents_dir / btmh
            (clean_m / meta.name).mkdir(parents=True, exist_ok=True)
            for fn, fdata in (("config.json", cfg), ("a.safetensors", w_a), ("b.safetensors", w_b)):
                (clean_m / meta.name / fn).write_bytes(fdata)
            await d.ensure_torrent(
                kp.pubkey_hex, repo, body, torrent_bytes=raw_t, save_path=clean_m, pin=True
            )
            await d.engine.wait_complete(btmh, timeout=15.0)
            st_rec, got_rec = await _get(f"{d.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
            assert st_rec == 200 and got_rec == w_a

        async with Daemon(make_daemon_config(paths)) as d_restart:
            await d_restart.engine.wait_complete(btmh, timeout=15.0)
            st_r, got_r = await _get(f"{d_restart.proxy_url}/{repo}/resolve/{commit}/a.safetensors")
            assert st_r == 200 and got_r == w_a

    asyncio.run(_run())


def test_r1_adopt_hf_cache_matches_npub_prefixed_multi_segment_repos(tmp_path: Path) -> None:
    """R1: pull --hf-cache <npub>/<org>/<model> -> adopt-cache --pin works for bridged & multi-segment native repos."""
    from shardbee.publish import build_native_release

    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "home")
    hf_cache = tmp_path / "hf_cache"
    cfg = b'{"model_type":"bert"}\n'
    w_br = _make_safetensors(40_000, seed=17)
    w_nat = _make_safetensors(40_000, seed=23)

    br_repo, br_commit = "open-llm/bridged-model", "a" * 40
    br_files = {"config.json": cfg, "model.safetensors": w_br}

    nat_repo = "research/native-multi"
    nat_src = tmp_path / "nat_src"
    nat_src.mkdir()
    (nat_src / "config.json").write_bytes(cfg)
    (nat_src / "model.safetensors").write_bytes(w_nat)
    nat_ev, nat_body, nat_built = build_native_release(
        kp, nat_src, repo=nat_repo, license_spdx="Apache-2.0"
    )

    # Both snapshots sit in the exact cache dirs written by `pull --hf-cache <npub>/<org>/<model>`
    _populate_hf_snapshot(hf_cache, f"{kp.npub}/{br_repo}", br_commit, br_files)
    _populate_hf_snapshot(
        hf_cache,
        f"{kp.npub}/{nat_repo}",
        nat_body["revision"],
        {"config.json": cfg, "model.safetensors": w_nat},
    )

    with Store(paths.db_path) as store:
        _register_pf_model(store, kp, tmp_path, br_repo, br_commit, br_files)
        store.upsert_manifest(nat_ev, nat_body, torrent_verified=True)
        store.put_torrent_blob(nat_built.raw, nat_built.btmh)

        rep = asyncio.run(adopt_hf_cache(hf_cache, paths=paths, store=store, pin=True))
        assert rep.rejected == {}
        adopted_ids = {(a.repo_id, a.repo, a.commit) for a in rep.adopted}
        assert (f"{kp.npub}/{br_repo}", br_repo, br_commit) in adopted_ids
        assert (f"{kp.npub}/{nat_repo}", nat_repo, nat_body["revision"]) in adopted_ids


def test_pr7_adopt_incumbent_only_withdrawal_and_fstat_nofollow_guard(tmp_path: Path) -> None:
    """PR7 (#7/#46): conflicting publisher manifest never withdraws healthy RO incumbent; corrupt incumbent still withdrawn even with active bounty; O_NOFOLLOW/S_ISREG enforced."""
    import copy
    import os

    from shardbee import safety
    from shardbee.adopt import resolve_contained_path
    from shardbee.manifest import build_manifest_event, primary_torrent_entry

    kp_a, kp_b = KeyPair.generate(), KeyPair.generate()
    paths = get_paths(tmp_path / "pr7_adopt_home")
    hf_cache = tmp_path / "pr7_hf_cache"
    repo, commit = "acme/pr7-model", "c" * 40
    cfg = b'{"model_type":"bert"}\n'
    weights = _make_safetensors(40_000, seed=31)
    files = {"config.json": cfg, "model.safetensors": weights}
    _populate_hf_snapshot(hf_cache, repo, commit, files)

    with Store(paths.db_path) as store:
        _, body_a, _ = _register_pf_model(store, kp_a, tmp_path / "a", repo, commit, files)
        btmh = primary_torrent_entry(body_a)["btmh"]
        rep1 = asyncio.run(adopt_hf_cache(hf_cache, paths=paths, store=store, pin=True))
        assert len(rep1.adopted) == 1 and rep1.rejected == {}
        assert store.get_seeding_entry(btmh) is not None

        # Publisher B signs a conflicting bridged manifest for the SAME (repo, commit, btmh) with bogus file sha256!
        body_b = copy.deepcopy(body_a)
        body_b["files"][0]["sha256"] = "0" * 64
        ev_b = build_manifest_event(kp_b, body_b, created_at=1_700_000_500)
        store.upsert_manifest(ev_b, body_b, torrent_verified=True)

        # Rescan rejects B's manifest WITHOUT withdrawing A's healthy RO incumbent!
        rep2 = asyncio.run(adopt_hf_cache(hf_cache, paths=paths, store=store, pin=True))
        assert store.get_seeding_entry(btmh) is not None
        assert store.get_seeding_entry(btmh)["pubkey"] == kp_a.pubkey_hex  # type: ignore[index]
        assert any("mismatch" in v for v in rep2.rejected.values())

        # Corrupt incumbent A's OWN adopted blob on disk -> withdrawn EVEN WITH active bounty enrollment!
        store.upsert_bounty_enrolment("b" * 32, btmh, kp_a.pubkey_hex, 2_000_000_000, True)
        assert store.has_active_bounty(btmh, now=1_700_000_600)
        snap_cfg = (
            hf_cache / f"models--{repo.replace('/', '--')}" / "snapshots" / commit / "config.json"
        ).resolve(strict=True)
        snap_cfg.write_bytes(b'{"corrupt":true}\n')
        rep3 = asyncio.run(adopt_hf_cache(hf_cache, paths=paths, store=store, pin=True))
        assert rep3.adopted == ()
        assert store.get_seeding_entry(btmh) is None

    # #46: validate_open_file uses O_NOFOLLOW + fstat(S_ISREG); resolve_contained_path rejects non-regular chained targets
    real_cfg = tmp_path / "real_cfg.json"
    real_cfg.write_bytes(b'{"ok":true}\n')
    sym_cfg = tmp_path / "sym_cfg.json"
    os.symlink(real_cfg, sym_cfg)
    with pytest.raises(safety.SafetyError, match="symlink"):
        safety.validate_open_file("config.json", sym_cfg)
    fifo_dir = tmp_path / "fifo_repo"
    (fifo_dir / "snapshots" / commit).mkdir(parents=True)
    fifo_p = fifo_dir / "snapshots" / commit / "config.json"
    os.mkfifo(fifo_p)
    with pytest.raises(safety.SafetyError, match="regular file"):
        resolve_contained_path(
            fifo_dir, fifo_dir / "snapshots" / commit, ["config.json"], "config.json"
        )
    with pytest.raises(safety.SafetyError, match="regular file"):
        safety.validate_open_file("config.json", fifo_p)
