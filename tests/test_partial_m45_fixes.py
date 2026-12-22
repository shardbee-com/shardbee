"""M4.5 Round-1 focused regression tests (F3-F6, F8) with deterministic barriers & revert-proof compatibility."""

from __future__ import annotations

import asyncio
import os
import threading
from pathlib import Path
from typing import Any

import pytest

from shardbee.adopt import adopt_hf_cache
from shardbee.bridge import import_hf
from shardbee.cli import main as cli_main
from shardbee.constants import get_paths
from shardbee.daemon import Daemon
from shardbee.net import open_http_safe
from shardbee.nostr import KeyPair
from shardbee.publish import keygen
from shardbee.torrent.profile import parse_torrent
from tests.fakes.hf import FakeHF
from tests.fakes.partial_helpers import (
    make_daemon_config,
    make_safetensors,
    populate_hf_snapshot,
    register_pf_model,
)


@pytest.mark.timeout(45)
def test_f3_live_cli_fakehf_import_replaces_partial_ro_and_serves_formerly_absent_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """F3/G3: actual CLI `import hf` over live partial RO refuses safely on lease/RPC-OSError/500/startup without clobbering DB or view, resolves relative --home, and switches handle on success."""
    from shardbee.daemon import ControlClient, DaemonAlreadyRunningError

    home = str(tmp_path / "f3_cli_home")
    paths = get_paths(home)
    kp = keygen(paths)
    hf_cache = tmp_path / "f3_hf_cache"
    repo, commit = "org/f3-live-imp", "3" * 40
    cfg = b'{"model_type":"bert"}\n'
    w_a, w_b = make_safetensors(280_000, 3), make_safetensors(280_000, 5)

    async def _get(url: str) -> tuple[int, bytes]:
        def _do() -> tuple[int, bytes]:
            with open_http_safe("GET", url, allow_loopback=True) as (st_c, _, resp, _):
                return st_c, resp.read()

        return await asyncio.to_thread(_do)

    async def _run() -> None:
        with FakeHF() as fake_hf:
            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            fake_hf.add_file(repo, commit, "config.json", cfg, is_lfs=False)
            fake_hf.add_file(repo, commit, "a.safetensors", w_a, is_lfs=True)
            fake_hf.add_file(repo, commit, "b.safetensors", w_b, is_lfs=True)

            # First discover exact manifest/torrent via non-staging import into a scratch home (earlier timestamp -> distinct event ID on later CLI retry!), then adopt partial RO on real daemon.
            scratch_p = get_paths(tmp_path / "f3_scratch")
            imp0 = await import_hf(
                f"{repo}@{commit}",
                paths=scratch_p,
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                notify_daemon=False,
                stage_into_daemon=False,
                created_at=1_700_000_000,
            )
            _populate = populate_hf_snapshot(
                hf_cache, repo, commit, {"config.json": cfg, "a.safetensors": w_a}
            )
            assert _populate.is_dir()

            async with Daemon(make_daemon_config(paths)) as d:
                d.index.ingest_manifest(imp0.manifest_event, torrent_bytes=imp0.torrent_bytes)
                d.index.ingest_refs(imp0.refs_event)
                d.store.put_torrent_blob(imp0.torrent_bytes, imp0.btmh)
                d.store.set_alias(repo, kp.pubkey_hex, repo)

                rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
                assert len(rep.adopted) == 1 and rep.adopted[0].partial is True
                old_view = rep.adopted[0].view_dir
                btmh = imp0.btmh

                # Refusal while leased must NOT early-upsert or clobber RO DB state!
                with d.seeding.lease(btmh, d.engine):
                    with pytest.raises(RuntimeError):
                        await asyncio.to_thread(
                            cli_main,
                            [
                                "--home",
                                home,
                                "import",
                                "hf",
                                f"{repo}@{commit}",
                                "--hf-base",
                                fake_hf.base_url,
                                "--no-pf",
                                "--no-of",
                                "--allow-loopback",
                            ],
                        )
                    se_busy = d.store.get_seeding_entry(btmh)
                    assert se_busy is not None and se_busy["read_only"] == 1
                    assert d.store.has_adopted_partial(btmh)
                    # G4: busy refusal with newer timestamp MUST preserve verified manifest identity & partial coverage!
                    m_after = d.store.get_manifest(kp.pubkey_hex, repo, commit)
                    assert m_after is not None and m_after[0].id == imp0.manifest_event.id
                    row_busy = next(r for r in d._torrent_report_items() if r["btmh"] == btmh)
                    assert row_busy["partial"] is True and row_busy["verified_files"] == 2

                # G3a: disconnected RPC (OSError) while daemon live MUST NOT fall back offline or delete RO view!
                orig_call = ControlClient.call
                cli_args = [
                    "--home",
                    home,
                    "import",
                    "hf",
                    f"{repo}@{commit}",
                    "--hf-base",
                    fake_hf.base_url,
                    "--no-pf",
                    "--no-of",
                    "--allow-loopback",
                ]
                monkeypatch.setattr(
                    ControlClient,
                    "call",
                    lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionResetError("gone")),
                )
                with pytest.raises(DaemonAlreadyRunningError):
                    await asyncio.to_thread(cli_main, cli_args)
                assert d.store.get_seeding_entry(btmh)["read_only"] == 1 and old_view.is_dir()  # type: ignore[index]

                # G3b: plain-text HTTP 500 from live daemon MUST raise RuntimeError (not JSONDecodeError fallback)!
                from contextlib import contextmanager
                import io
                import shardbee.daemon as daemon_mod

                @contextmanager
                def _fake_500(*_a: Any, **_kw: Any):
                    yield 500, {}, io.BytesIO(b"Internal Server Error"), ""

                monkeypatch.setattr(ControlClient, "call", orig_call)
                monkeypatch.setattr(daemon_mod, "open_http_safe", _fake_500)
                with pytest.raises(RuntimeError, match="invalid JSON"):
                    await asyncio.to_thread(cli_main, cli_args)
                assert d.store.get_seeding_entry(btmh)["read_only"] == 1 and old_view.is_dir()  # type: ignore[index]
                monkeypatch.undo()

                # G3c: daemon startup window (owner.lock held, token_file absent) MUST refuse offline fallback!
                tok_backup = paths.token_file.read_text(encoding="utf-8")
                paths.token_file.unlink()
                try:
                    with pytest.raises(DaemonAlreadyRunningError):
                        await asyncio.to_thread(cli_main, cli_args)
                    assert d.store.get_seeding_entry(btmh)["read_only"] == 1 and old_view.is_dir()  # type: ignore[index]
                finally:
                    paths.token_file.write_text(tok_backup, encoding="utf-8")

            # G4: RESTART daemon after busy/failed CLI refusals BEFORE eventual retry -> partial RO MUST survive intact!
            async with Daemon(make_daemon_config(paths)) as d2:
                await d2.engine.wait_checked_with_progress(btmh, stall_timeout=15.0)
                assert d2.engine.has_torrent(btmh) and d2.store.has_adopted_partial(btmh)
                row_r = next(r for r in d2._torrent_report_items() if r["btmh"] == btmh)
                assert row_r["partial"] is True and row_r["verified_files"] == 2
                assert row_r["serving"] is True

                # G4b/H2: non-inline equivalent event via FakeRelay.sync_repo verifies against local blob & keeps partial bound;
                # unavailable non-inline relay event must NOT downgrade verified selection; survives daemon restart!
                import copy
                import json
                from shardbee.manifest import build_manifest_event
                from shardbee.nostr.relay import RelayPool
                from tests.fakes.relay import FakeRelay

                imp_eq = await import_hf(
                    f"{repo}@{commit}",
                    paths=get_paths(tmp_path / "f3_eq_scratch"),
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    allow_loopback=True,
                    notify_daemon=False,
                    stage_into_daemon=False,
                    created_at=1_700_000_100,
                )
                eq_no_inline = json.loads(imp_eq.manifest_event.content)
                eq_no_inline["torrent_file"].pop("inline_b64", None)
                relay_eq_ev = build_manifest_event(kp, eq_no_inline, created_at=1_700_000_200)
                unavail_body = copy.deepcopy(eq_no_inline)
                unavail_body["torrent_file"]["sha256"] = "0" * 64
                relay_unavail_ev = build_manifest_event(kp, unavail_body, created_at=1_700_000_300)
                async with FakeRelay() as f_relay:
                    f_relay.inject_event(relay_eq_ev)
                    async with RelayPool([f_relay.url], allow_loopback=True) as rpool:
                        d2.index.relay_pool = rpool
                        try:
                            synced, errs = await d2.index.sync_repo(kp.pubkey_hex, repo)
                            assert synced >= 1 and errs == []
                            assert d2.store.is_manifest_verified(kp.pubkey_hex, repo, commit)
                            assert (
                                d2.store.get_manifest(kp.pubkey_hex, repo, commit)[0].id
                                == relay_eq_ev.id
                            )  # type: ignore[index]
                            row_eq = next(
                                r for r in d2._torrent_report_items() if r["btmh"] == btmh
                            )
                            assert row_eq["partial"] is True and row_eq["verified_files"] == 2
                            # P1: newer signed relay event with CHANGED tracker (new exact inline wrapper SHA) atomically rebinds seeding & partial; GET works before and after restart!
                            imp_tr = await import_hf(
                                f"{repo}@{commit}",
                                paths=get_paths(tmp_path / "f3_tr_scratch"),
                                keypair=kp,
                                hf_base=fake_hf.base_url,
                                trackers=["http://127.0.0.1:9/announce"],
                                allow_loopback=True,
                                notify_daemon=False,
                                stage_into_daemon=False,
                                created_at=1_700_000_250,
                            )
                            tr_sha = json.loads(imp_tr.manifest_event.content)["torrent_file"][
                                "sha256"
                            ]
                            assert tr_sha != eq_no_inline["torrent_file"]["sha256"]
                            f_relay.inject_event(imp_tr.manifest_event)
                            synced_tr, errs_tr = await d2.index.sync_repo(kp.pubkey_hex, repo)
                            assert synced_tr >= 1 and errs_tr == []
                            assert (
                                d2.store.get_seeding_entry(btmh)["torrent_sha"] == tr_sha  # type: ignore[index]
                            )
                            row_tr = next(
                                r for r in d2._torrent_report_items() if r["btmh"] == btmh
                            )
                            assert row_tr["partial"] is True and row_tr["verified_files"] == 2
                            st_tr1, got_tr1 = await _get(
                                f"{d2.proxy_url}/{repo}/resolve/{commit}/config.json"
                            )
                            assert st_tr1 == 200 and got_tr1 == cfg
                            # Duplicate re-sync has no deferred error; unavailable newer non-inline update reports deferred error and is NOT counted (P2)!
                            assert (await d2.index.sync_repo(kp.pubkey_hex, repo))[1] == []
                            f_relay.inject_event(relay_unavail_ev)
                            synced_u, errs_u = await d2.index.sync_repo(kp.pubkey_hex, repo)
                            assert synced_u == 0 and any(
                                "deferred" in e and "unavailable" in e for e in errs_u
                            )
                            assert d2.store.is_manifest_verified(kp.pubkey_hex, repo, commit)
                            assert (
                                d2.store.get_manifest(kp.pubkey_hex, repo, commit)[0].id
                                == imp_tr.manifest_event.id
                            )  # type: ignore[index]
                        finally:
                            d2.index.relay_pool = None

            # Verify partial RO survives another restart AFTER changed-wrapper relay sync (incl. GET)!
            async with Daemon(make_daemon_config(paths)) as d2:
                await d2.engine.wait_checked_with_progress(btmh, stall_timeout=15.0)
                assert d2.engine.has_torrent(btmh) and d2.store.has_adopted_partial(btmh)
                row_r2 = next(r for r in d2._torrent_report_items() if r["btmh"] == btmh)
                assert (
                    row_r2["partial"] is True
                    and row_r2["verified_files"] == 2
                    and row_r2["serving"] is True
                )
                st_tr2, got_tr2 = await _get(f"{d2.proxy_url}/{repo}/resolve/{commit}/config.json")
                assert st_tr2 == 200 and got_tr2 == cfg

                # Now run actual CLI `import hf` from a DIFFERENT cwd using relative --home (G3/Codex #7) -> atomic handoff!
                other_cwd = tmp_path / "other_cwd"
                other_cwd.mkdir()
                rel_home = os.path.relpath(home, other_cwd)
                monkeypatch.chdir(other_cwd)
                rc = await asyncio.to_thread(
                    cli_main,
                    ["--home", rel_home, *cli_args[2:]],
                )
                assert rc == 0
                capsys.readouterr()

                se = d2.store.get_seeding_entry(btmh)
                expected_root = paths.torrents_dir / btmh
                assert se is not None and se["read_only"] == 0 and se["pinned"] == 1
                assert os.path.abspath(se["save_path"]) == os.path.abspath(expected_root)
                assert not d2.store.has_adopted_partial(btmh)
                # Live libtorrent handle MUST now point at managed storage (not old RO view)!
                live_sp = os.path.abspath(str(d2.engine._get_handle(btmh).status().save_path))
                assert live_sp == os.path.abspath(expected_root)
                assert d2.engine.status(btmh).is_finished is True
                await d2.seeding.wait_evictions()
                assert not old_view.exists()

                # Formerly absent file b.safetensors serves directly from the live managed handle (no temp session!).
                st_b, got_b = await _get(f"{d2.proxy_url}/{repo}/resolve/{commit}/b.safetensors")
                assert st_b == 200 and got_b == w_b
                assert d2._temp_read_slots == 0

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_f3_rollback_restores_managed_and_ro_incumbents_on_check_or_db_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F3: failed recheck or DB registration restores previous managed (with exact priorities) OR RO incumbent with zero data loss."""
    kp, paths = KeyPair.generate(), get_paths(tmp_path / "f3_rb_home")
    hf_cache = tmp_path / "f3_rb_hf"
    repo, commit = "acme/f3-rollback", "4" * 40
    cfg, w_a, w_b = b'{"rb":1}\n', make_safetensors(280_000, 7), make_safetensors(280_000, 11)

    async def _run() -> None:
        populate_hf_snapshot(
            hf_cache, repo, commit, {"config.json": cfg, "a.safetensors": w_a, "b.safetensors": w_b}
        )
        async with Daemon(make_daemon_config(paths)) as d:
            ev, body, raw_t = register_pf_model(
                d.store,
                kp,
                tmp_path,
                repo,
                commit,
                {"config.json": cfg, "a.safetensors": w_a, "b.safetensors": w_b},
            )
            btmh = body["torrents"][0]["btmh"]
            meta = parse_torrent(raw_t)

            # 1. Idle incomplete managed incumbent (only a.safetensors prioritized, paused so eligible for replacement).
            managed_root = paths.torrents_dir / btmh
            (managed_root / meta.name).mkdir(parents=True, exist_ok=True)
            (managed_root / meta.name / "a.safetensors").write_bytes(w_a)
            await d.ensure_torrent(
                kp.pubkey_hex,
                repo,
                body,
                torrent_bytes=raw_t,
                save_path=managed_root,
                default_priority=0,
                selected_files={"a.safetensors"},
            )
            d.engine.pause_torrent(btmh)
            orig_prios = d.engine.get_file_priorities(btmh)
            orig_sel = set(d._selected_files[btmh])

            # 1a. Simulated check failure during full RO adoption -> rolls back to managed handle + exact priorities!
            async def _fail_check(*_a: Any, **_kw: Any) -> bool:
                return False

            for attr in ("wait_checked_with_progress", "wait_checked"):
                if hasattr(d.engine, attr):
                    monkeypatch.setattr(d.engine, attr, _fail_check)
            rep_fail = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=False)
            assert f"{repo}@{commit}" in rep_fail.rejected
            assert d.engine.has_torrent(btmh)
            assert os.path.abspath(
                str(d.engine._get_handle(btmh).status().save_path)
            ) == os.path.abspath(managed_root)
            assert d.engine.get_file_priorities(btmh) == orig_prios
            assert d._selected_files[btmh] == orig_sel
            assert d.store.get_seeding_entry(btmh)["read_only"] == 0  # type: ignore[index]
            assert (managed_root / meta.name / "a.safetensors").read_bytes() == w_a
            await d.seeding.wait_evictions()
            assert list(paths.adopted_dir.iterdir()) == []
            monkeypatch.undo()

            # 1b. Simulated DB registration failure during RO adoption -> ALSO restores managed handle!
            orig_reg = d.seeding.register

            def _boom_reg(*_a: Any, **_kw: Any) -> None:
                raise RuntimeError("simulated DB register failure")

            monkeypatch.setattr(d.seeding, "register", _boom_reg)
            rep_db = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=False)
            assert f"{repo}@{commit}" in rep_db.rejected
            assert d.engine.has_torrent(btmh)
            assert os.path.abspath(
                str(d.engine._get_handle(btmh).status().save_path)
            ) == os.path.abspath(managed_root)
            assert d.engine.get_file_priorities(btmh) == orig_prios
            assert d.store.get_seeding_entry(btmh)["read_only"] == 0  # type: ignore[index]
            await d.seeding.wait_evictions()
            assert list(paths.adopted_dir.iterdir()) == []
            monkeypatch.setattr(d.seeding, "register", orig_reg)

            # 2. Partial RO incumbent -> DB registration failure during promote_partial_ro_for_pull restores partial RO!
            d.seeding.remove_entry(d.engine, btmh, delete_files=True)
            await d.seeding.wait_evictions()
            hf_part = tmp_path / "f3_rb_part"
            populate_hf_snapshot(hf_part, repo, commit, {"config.json": cfg, "a.safetensors": w_a})
            rep_p = await adopt_hf_cache(hf_part, paths=paths, daemon=d, partial=True, pin=True)
            assert len(rep_p.adopted) == 1
            old_view = rep_p.adopted[0].view_dir
            ro_prios = d.engine.get_file_priorities(btmh)
            ro_sel = set(d._selected_files[btmh])

            monkeypatch.setattr(d.seeding, "register", _boom_reg)
            with pytest.raises(RuntimeError, match="simulated DB register failure"):
                with d.seeding.lease(btmh, d.engine):
                    await d.promote_partial_ro_for_pull(kp.pubkey_hex, repo, body, caller_leases=1)
            monkeypatch.setattr(d.seeding, "register", orig_reg)

            assert d.engine.has_torrent(btmh)
            assert os.path.abspath(
                str(d.engine._get_handle(btmh).status().save_path)
            ) == os.path.abspath(old_view)
            assert d.engine.get_file_priorities(btmh) == ro_prios
            assert d._selected_files[btmh] == ro_sel
            se_ro = d.store.get_seeding_entry(btmh)
            assert se_ro is not None and se_ro["read_only"] == 1 and se_ro["pinned"] == 1
            assert d.store.has_adopted_partial(btmh) and old_view.is_dir()
            assert not (paths.torrents_dir / btmh).exists()

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_f3_alert_order_interleaving_cannot_withdraw_promoted_managed_handle(
    tmp_path: Path,
) -> None:
    """F3: deterministic alert-order regression — incomplete checked alert on promoted managed handle & stale old-handle alerts cannot withdraw valid new handle."""
    kp, paths = KeyPair.generate(), get_paths(tmp_path / "f3_alert_home")
    hf_cache = tmp_path / "f3_alert_hf"
    repo, commit = "acme/f3-alert", "5" * 40
    cfg, w_a, w_b = b'{"al":1}\n', make_safetensors(280_000, 13), make_safetensors(280_000, 17)

    async def _run() -> None:
        populate_hf_snapshot(hf_cache, repo, commit, {"config.json": cfg, "a.safetensors": w_a})
        async with Daemon(make_daemon_config(paths)) as d:
            _, body, _ = register_pf_model(
                d.store,
                kp,
                tmp_path,
                repo,
                commit,
                {"config.json": cfg, "a.safetensors": w_a, "b.safetensors": w_b},
            )
            btmh = body["torrents"][0]["btmh"]
            rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)
            assert len(rep.adopted) == 1
            old_handle = d.engine._get_handle(btmh)

            # Controlled interleaving: delay _on_checked slightly on alert thread to expose any race where
            # wait_checked wakes up and discards _admitting BEFORE _on_checked runs!
            checked_calls: list[tuple[str, bool, bool]] = []
            orig_on_checked = d.engine._on_checked
            gate = threading.Event()

            def _delayed_on_checked(k: str, done: bool) -> None:
                if k == btmh:
                    gate.wait(timeout=0.15)
                    checked_calls.append((k, done, k in d._admitting))
                if orig_on_checked is not None:
                    orig_on_checked(k, done)

            d.engine._on_checked = _delayed_on_checked

            # Also wrap seeding.register to release gate ONLY after wait_checked returned, before DB switches read_only=0!
            orig_register = d.seeding.register

            def _gated_register(*args: Any, **kwargs: Any) -> None:
                gate.set()
                orig_register(*args, **kwargs)

            d.seeding.register = _gated_register  # type: ignore[method-assign]

            with d.seeding.lease(btmh, d.engine):
                promoted = await d.promote_partial_ro_for_pull(
                    kp.pubkey_hex, repo, body, caller_leases=1
                )
            assert promoted is not None
            # Give alert thread a moment to settle if anything was still pending.
            await asyncio.sleep(0.05)

            # Promoted managed handle (with missing b.safetensors -> done=False!) MUST remain live and registered!
            assert any(k == btmh and done is False and in_adm for k, done, in_adm in checked_calls)
            assert d.engine.has_torrent(btmh)
            se = d.store.get_seeding_entry(btmh)
            assert se is not None and se["read_only"] == 0
            assert not d.store.has_adopted_partial(btmh)
            # Stale old handle must NOT pass _is_current_handle!
            assert d.engine._is_current_handle(btmh, old_handle) is False

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_f4_progress_sensitive_check_wait_and_bulk_rpc_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F4: progressing check exceeding stall limit succeeds (distinguishing checked vs finished), real stalls timeout, and bulk RPCs allow >default timeout."""
    from shardbee.daemon import ControlClient
    from shardbee.engine import LibtorrentEngine, SessionConfig, TorrentStatus

    async def _run() -> None:
        # 1. Progress-sensitive check wait: advancing progress across 3x stall_timeout succeeds (both finished=True and checked-incomplete=False); stalled check raises TimeoutError.
        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
            assert hasattr(eng, "wait_checked_with_progress")
            prog = [0.0]
            key_ok = "a" * 64
            eng._handles[key_ok] = type("_H", (), {"is_valid": lambda _s: False})()  # type: ignore[assignment]
            monkeypatch.setattr(eng, "_get_handle", lambda k: eng._handles[k])
            monkeypatch.setattr(
                eng,
                "status",
                lambda k: TorrentStatus(
                    k,
                    "",
                    k,
                    "checking_files",
                    prog[0],
                    False,
                    False,
                    True,
                    0,
                    int(prog[0] * 1000),
                    1000,
                    0,
                    0,
                    False,
                ),
            )

            async def _advance(done_val: bool) -> None:
                for p_v in (0.25, 0.5, 0.75, 1.0):
                    await asyncio.sleep(0.06)
                    prog[0] = p_v
                eng._checked_result[key_ok] = done_val
                eng._pop_settle(eng._checked_w, key_ok, done_val)

            # Total duration ~0.24s > stall_timeout=0.12s, yet progresses every 0.06s -> returns True!
            adv1 = asyncio.create_task(_advance(True))
            assert (
                await eng.wait_checked_with_progress(key_ok, stall_timeout=0.12, poll_interval=0.02)
                is True
            )
            await adv1

            # Checked but incomplete (e.g. promoted managed with gaps) -> returns False (distinguishes checked from finished)!
            eng._checked_result.pop(key_ok, None)
            prog[0] = 0.0
            adv2 = asyncio.create_task(_advance(False))
            assert (
                await eng.wait_checked_with_progress(key_ok, stall_timeout=0.12, poll_interval=0.02)
                is False
            )
            await adv2

            # Real stall (progress never advances) -> raises TimeoutError!
            eng._checked_result.pop(key_ok, None)
            prog[0] = 0.1
            with pytest.raises(TimeoutError, match="stalled"):
                await eng.wait_checked_with_progress(key_ok, stall_timeout=0.08, poll_interval=0.02)

        # 2. Bulk RPC (/v1/adopt) works past ControlClient's short default timeout (no fixed 300s/120s hard bottleneck).
        paths = get_paths(tmp_path / "f4_rpc_home")
        async with Daemon(make_daemon_config(paths)) as d:
            import shardbee.adopt as adopt_mod

            orig_adopt = adopt_mod.adopt_hf_cache

            async def _slow_adopt(*a: Any, **kw: Any):
                if kw.get("daemon") is not None:
                    await asyncio.sleep(0.25)
                return await orig_adopt(*a, **kw)

            monkeypatch.setattr(adopt_mod, "adopt_hf_cache", _slow_adopt)
            # Shorten ControlClient default timeout to 0.05s: bulk /v1/adopt passes timeout=None so 0.25s succeeds!
            seen_to: list[Any] = []
            orig_call = ControlClient.call

            def _rec_call(self_c: ControlClient, *ca: Any, **ckw: Any):
                seen_to.append(ckw.get("timeout"))
                return orig_call(self_c, *ca, **ckw)

            monkeypatch.setattr(ControlClient, "call", _rec_call)
            monkeypatch.setattr(
                ControlClient,
                "from_paths",
                classmethod(
                    lambda cls, p=None: ControlClient(d.control_url, d.control_token, timeout=0.05)
                ),
            )
            rep = await adopt_mod._adopt_via_control_rpc(
                paths, tmp_path / "empty_hf", pin=False, partial=True
            )
            assert rep.adopted == () and rep.rejected == {} and seen_to == [None]

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_f5_promotion_cancel_joins_delayed_worker_and_avoids_double_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F5: cancelling promotion joins delayed copier before cleanup/unreserve, leaves no recreated staging, keeps RO intact, opens source before dst fd, and drops redundant recheck hash."""
    import shardbee.torrent.profile as prof_mod

    kp, paths = KeyPair.generate(), get_paths(tmp_path / "f5_home")
    hf_cache = tmp_path / "f5_hf"
    repo, commit = "acme/f5-cancel", "6" * 40
    cfg, w_a, w_b = b'{"f5":1}\n', make_safetensors(280_000, 19), make_safetensors(280_000, 23)

    async def _run() -> None:
        populate_hf_snapshot(hf_cache, repo, commit, {"config.json": cfg, "a.safetensors": w_a})
        async with Daemon(make_daemon_config(paths)) as d:
            _, body, _ = register_pf_model(
                d.store,
                kp,
                tmp_path,
                repo,
                commit,
                {"config.json": cfg, "a.safetensors": w_a, "b.safetensors": w_b},
            )
            btmh = body["torrents"][0]["btmh"]
            rep = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True, pin=True)
            old_view = rep.adopted[0].view_dir

            started = threading.Event()
            release = threading.Event()
            worker_state = {"done": False, "saw_cancel_ev": False}
            orig_copy = d._copy_verified_partial_files_sync

            def _delayed_copy(**kw: Any) -> int:
                started.set()
                release.wait(timeout=3.0)
                if (cev := kw.get("cancel_ev")) is not None:
                    worker_state["saw_cancel_ev"] = bool(cev.is_set())
                # If cleanup raced ahead of join, writing here would recreate files/staging!
                marker = Path(kw["stage_root"]) / "late_marker"
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_bytes(b"late")
                worker_state["done"] = True
                return orig_copy(**kw)

            monkeypatch.setattr(d, "_copy_verified_partial_files_sync", _delayed_copy)

            async def _promote() -> None:
                with d.seeding.lease(btmh, d.engine):
                    await d.promote_partial_ro_for_pull(kp.pubkey_hex, repo, body, caller_leases=1)

            task = asyncio.create_task(_promote())
            try:
                while not started.is_set():
                    await asyncio.sleep(0.01)
                task.cancel()
                await asyncio.sleep(0.08)
                # Must NOT abandon worker or release reservation before worker exits!
                assert not task.done() and not worker_state["done"]
                assert len(d.seeding._reserved) == 1
                release.set()
                with pytest.raises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
            assert worker_state["done"] is True and worker_state["saw_cancel_ev"] is True
            assert list(paths.torrents_dir.glob(".promote-*")) == []
            assert d.seeding._reserved == {}
            assert d.engine.has_torrent(btmh) and d.store.has_adopted_partial(btmh)
            assert old_view.is_dir()

            # Normal promotion avoids redundant recheck_file full-file hash pass after streaming SHA-256 copy!
            monkeypatch.setattr(d, "_copy_verified_partial_files_sync", orig_copy)
            recheck_calls = 0
            orig_recheck = prof_mod.recheck_file

            def _count_recheck(*a: Any, **kw: Any):
                nonlocal recheck_calls
                recheck_calls += 1
                return orig_recheck(*a, **kw)

            monkeypatch.setattr(prof_mod, "recheck_file", _count_recheck)
            with d.seeding.lease(btmh, d.engine):
                promoted = await d.promote_partial_ro_for_pull(
                    kp.pubkey_hex, repo, body, caller_leases=1
                )
            assert promoted is not None and recheck_calls == 0

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_f6_temp_slot_reserved_before_capacity_await_and_same_port_remote_peer_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F6: reserve temp read slot before capacity await with guaranteed release; keep remote peers on same default port while skipping genuine self and private IPs."""
    from types import SimpleNamespace
    from shardbee.engine import LibtorrentEngine
    from shardbee.seeding import InsufficientCapacityError, SwapBusyError

    kp, paths = KeyPair.generate(), get_paths(tmp_path / "f6_home")
    hf_cache = tmp_path / "f6_hf"
    repo, commit = "acme/f6-slots", "7" * 40
    cfg, w_a, w_b = b'{"f6":1}\n', make_safetensors(280_000, 29), make_safetensors(64_000, 31)

    async def _run() -> None:
        populate_hf_snapshot(hf_cache, repo, commit, {"config.json": cfg, "a.safetensors": w_a})
        async with Daemon(make_daemon_config(paths, max_temp_read_sessions=1)) as d:
            _, body, _ = register_pf_model(
                d.store,
                kp,
                tmp_path,
                repo,
                commit,
                {"config.json": cfg, "a.safetensors": w_a, "b.safetensors": w_b},
            )
            btmh = body["torrents"][0]["btmh"]
            await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=True)

            # 1. Suspend first gap read inside check_capacity -> second concurrent gap read MUST fail SwapBusyError immediately!
            orig_cap = d.seeding.check_capacity
            in_cap, go_cap = asyncio.Event(), asyncio.Event()
            fail_next = [False]

            async def _slow_cap(*a: Any, **kw: Any) -> None:
                in_cap.set()
                await go_cap.wait()
                if fail_next[0]:
                    raise InsufficientCapacityError("disk full")
                await orig_cap(*a, **kw)

            monkeypatch.setattr(d.seeding, "check_capacity", _slow_cap)

            async def _open_one() -> None:
                async with d.open_proxy_read_source(kp.pubkey_hex, repo, body, "b.safetensors"):
                    pass

            t1 = asyncio.create_task(_open_one())
            try:
                await in_cap.wait()
                assert d._temp_read_slots == 1
                with pytest.raises(SwapBusyError):
                    await _open_one()
                # Release t1 with capacity error -> slot MUST still be released cleanly!
                fail_next[0] = True
                go_cap.set()
                with pytest.raises(InsufficientCapacityError):
                    await t1
            finally:
                go_cap.set()
            assert d._temp_read_slots == 0

            # 2. Same-port remote public peer kept; genuine self and private IPs skipped (zero external contact).
            monkeypatch.setattr(d.seeding, "check_capacity", orig_cap)
            self_port = d.engine.listen_port
            fake_peers = [
                SimpleNamespace(ip=("127.0.0.1", self_port)),
                SimpleNamespace(ip=("93.184.216.34", self_port)),
                SimpleNamespace(ip=("10.0.0.5", self_port)),
                SimpleNamespace(ip=("127.0.0.1", self_port + 1)),
            ]
            connected: list[tuple[str, int]] = []
            orig_get_h = d.engine._get_handle
            monkeypatch.setattr(
                d.engine,
                "_get_handle",
                lambda k: (
                    SimpleNamespace(get_peer_info=lambda: fake_peers)
                    if k == btmh
                    else orig_get_h(k)
                ),
            )
            monkeypatch.setattr(
                LibtorrentEngine,
                "connect_peer",
                lambda _s, _k, ip, port: connected.append((ip, int(port))),
            )
            d.config.allow_loopback = False
            async with d.open_proxy_read_source(kp.pubkey_hex, repo, body, "b.safetensors"):
                pass
            assert connected == [("93.184.216.34", self_port)]
            assert d._temp_read_slots == 0

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_f8_post_restore_cap_relative_paths_and_honest_managed_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F8: enforce active cap after restore (respecting pins/RO), normalize relative save & RPC cache paths, and report honest managed verified counts."""
    import shardbee.adopt as adopt_mod
    from shardbee.daemon import ControlClient
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.seeding import SeedingConfig
    from shardbee.store import Store

    kp, paths = KeyPair.generate(), get_paths(tmp_path / "f8_home")
    hf_cache = tmp_path / "f8_hf"
    cfg = b'{"f8":1}\n'
    w_a, w_b = make_safetensors(280_000, 3), make_safetensors(280_000, 5)

    async def _run() -> None:
        # 1. Active cap enforced after restore (oldest pinned kept, oldest unpinned RO evicted, HF cache untouched).
        btmhs: list[str] = []
        with Store(paths.db_path) as st:
            for i in range(3):
                repo_i, c_i = f"acme/f8-cap-{i}", f"{i + 1}" * 40
                f_i = {"config.json": cfg, "a.safetensors": make_safetensors(64_000, 7 + i)}
                _, body_i, _ = register_pf_model(st, kp, tmp_path, repo_i, c_i, f_i)
                populate_hf_snapshot(hf_cache, repo_i, c_i, f_i)
                btmhs.append(body_i["torrents"][0]["btmh"])
        rep_off = await adopt_hf_cache(hf_cache, paths=paths, partial=False)
        assert len(rep_off.adopted) == 3
        with Store(paths.db_path) as st:
            st.set_seeding_pin(btmhs[0], True)
            st.touch_seeding_entry(btmhs[0], accessed_at=100.0)
            st.touch_seeding_entry(btmhs[1], accessed_at=200.0)
            st.touch_seeding_entry(btmhs[2], accessed_at=300.0)
        dcfg = make_daemon_config(paths, seeding=SeedingConfig(max_active_torrents=2))
        async with Daemon(dcfg) as d:
            assert len(d.engine.list_keys()) == 2
            assert d.engine.has_torrent(btmhs[0]) and d.engine.has_torrent(btmhs[2])
            assert not d.engine.has_torrent(btmhs[1])
            # 1b. G8: bulk adopt under active cap 1 must refresh registered/serving against final state (evicted entries report False)!
            for k_rm in list(btmhs):
                d.seeding.remove_entry(d.engine, k_rm, delete_files=False)
            d.seeding.config.max_active_torrents = 1
            rep_cap1 = await adopt_hf_cache(hf_cache, paths=paths, daemon=d, partial=False)
            assert len(rep_cap1.adopted) == 3
            assert sum(1 for a in rep_cap1.adopted if a.registered) == 1
            assert sum(1 for a in rep_cap1.adopted if a.serving) == 1
            for a in rep_cap1.adopted:
                assert a.registered == (d.store.get_seeding_entry(a.btmh) is not None)
                assert a.serving == d.engine.has_torrent(a.btmh)

        # 2a. Relative save_path normalized in engine._is_current_handle.
        p2 = get_paths(tmp_path / "f8_rel_home")
        with Store(p2.db_path) as st2:
            _, body_m, raw_m = register_pf_model(
                st2,
                kp,
                tmp_path,
                "acme/f8-rel",
                "8" * 40,
                {"a.safetensors": w_a, "b.safetensors": w_b},
            )
        rel_dir = tmp_path / "rel_save"
        rel_dir.mkdir()
        rel_arg = os.path.relpath(rel_dir, os.getcwd())
        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
            k_rel = eng.add_torrent(raw_m, rel_arg)
            assert eng._is_current_handle(k_rel, eng._get_handle(k_rel)) is True

        # 2b. Relative hf_cache_dir normalized before POST /v1/adopt RPC.
        sent_payloads: list[dict[str, Any]] = []
        monkeypatch.setattr(
            ControlClient,
            "from_paths",
            classmethod(lambda cls, p=None: ControlClient("http://127.0.0.1:9", "t")),
        )
        monkeypatch.setattr(
            ControlClient,
            "call",
            lambda _s, _m, _path, payload=None, **_kw: (
                sent_payloads.append(dict(payload or {})),
                (200, {"adopted": [], "rejected": {}}),
            )[1],
        )
        await adopt_mod._adopt_via_control_rpc(
            p2, Path("./relative_hf_cache"), pin=False, partial=True
        )
        assert sent_payloads and os.path.isabs(sent_payloads[0]["hf_cache_dir"])

        # 3. Managed entry with 1 complete file and 1 selected-but-unfinished file reports honest verified counts (not priorities).
        meta_m = parse_torrent(raw_m)
        btmh_m = body_m["torrents"][0]["btmh"]
        save_m = p2.torrents_dir / btmh_m
        (save_m / meta_m.name).mkdir(parents=True, exist_ok=True)
        (save_m / meta_m.name / "a.safetensors").write_bytes(w_a)
        async with Daemon(make_daemon_config(p2)) as d2:
            await d2.ensure_torrent(
                kp.pubkey_hex,
                "acme/f8-rel",
                body_m,
                torrent_bytes=raw_m,
                save_path=save_m,
                default_priority=4,
            )
            await d2.engine.wait_checked(btmh_m, timeout=10.0)
            row = next(r for r in d2._torrent_report_items() if r["btmh"] == btmh_m)
            assert row["verified_files"] == 1 and row["total_files"] == 2
            assert row["verified_bytes"] == len(w_a) and row["verified_bytes"] < row["total_bytes"]
            assert row["progress"] < 1.0

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_g6_enrol_lease_revalidation_and_paid_source_managed_switch_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G6: enrollment holds lease against concurrent LRU eviction, revalidates against removal before commit, and active paid/leased sources refuse managed storage replacement."""
    import time
    import shardbee.bounty.proof as proof_mod
    from shardbee.daemon import ControlClient
    from shardbee.seeding import SeedingConfig, SwapBusyError

    home = str(tmp_path / "g6_home")
    paths = get_paths(home)
    kp = keygen(paths)
    hf_a, hf_b = tmp_path / "g6_hf_a", tmp_path / "g6_hf_b"
    repo_a, c_a = "org/g6-paid-a", "a" * 40
    repo_b, c_b = "org/g6-other-b", "b" * 40
    cfg, w_a, w_b = b'{"g6":1}\n', make_safetensors(120_000, 3), make_safetensors(120_000, 5)

    async def _run() -> None:
        with FakeHF() as fake_hf:
            fake_hf.configure_repo(repo_a, default_commit=c_a, license_name="apache-2.0")
            fake_hf.add_file(repo_a, c_a, "config.json", cfg, is_lfs=False)
            fake_hf.add_file(repo_a, c_a, "a.safetensors", w_a, is_lfs=True)
            imp_a = await import_hf(
                f"{repo_a}@{c_a}",
                paths=get_paths(tmp_path / "g6_scratch"),
                keypair=kp,
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                notify_daemon=False,
                stage_into_daemon=False,
            )
            populate_hf_snapshot(hf_a, repo_a, c_a, {"config.json": cfg, "a.safetensors": w_a})
            populate_hf_snapshot(hf_b, repo_b, c_b, {"config.json": cfg, "b.safetensors": w_b})

            dcfg = make_daemon_config(paths, seeding=SeedingConfig(max_active_torrents=1))
            async with Daemon(dcfg) as d:
                d.index.ingest_manifest(imp_a.manifest_event, torrent_bytes=imp_a.torrent_bytes)
                d.index.ingest_refs(imp_a.refs_event)
                d.store.put_torrent_blob(imp_a.torrent_bytes, imp_a.btmh)
                _, body_b, _ = register_pf_model(
                    d.store, kp, tmp_path, repo_b, c_b, {"config.json": cfg, "b.safetensors": w_b}
                )
                btmh_a, btmh_b = imp_a.btmh, body_b["torrents"][0]["btmh"]

                rep_a = await adopt_hf_cache(hf_a, paths=paths, daemon=d, partial=False)
                assert len(rep_a.adopted) == 1
                view_a = rep_a.adopted[0].view_dir
                d._verified_inventory.pop(btmh_a, None)

                # 1. Suspend enrollment hash -> concurrent admission of B under cap=1 must NOT evict leased A!
                in_hash, go_hash = threading.Event(), threading.Event()
                orig_verify = proof_mod.verify_full_safe_coverage

                def _gated_verify(*a: Any, **kw: Any):
                    in_hash.set()
                    go_hash.wait(timeout=5.0)
                    return orig_verify(*a, **kw)

                monkeypatch.setattr(proof_mod, "verify_full_safe_coverage", _gated_verify)
                cc = ControlClient.from_paths(paths)
                t_end = int(time.time()) + 3600
                enrol_task = asyncio.create_task(
                    asyncio.to_thread(
                        cc.call,
                        "POST",
                        "/v1/bounties/enrol",
                        {
                            "bounty_id": "g6-bid-a",
                            "btmh": btmh_a,
                            "pubkey": kp.pubkey_hex,
                            "end_at": t_end,
                        },
                        check=False,
                    )
                )
                try:
                    while not in_hash.is_set():
                        await asyncio.sleep(0.01)
                    await adopt_hf_cache(hf_b, paths=paths, daemon=d, partial=False)
                    assert d.engine.has_torrent(btmh_a)
                    go_hash.set()
                    st_e, _ = await enrol_task
                finally:
                    go_hash.set()
                assert st_e == 200 and d.engine.has_torrent(btmh_a)
                se_a = d.store.get_seeding_entry(btmh_a)
                assert se_a is not None and se_a["pinned"] == 1 and view_a.is_dir()

                # 2. Real same-hash CLI `import hf` while A is enrolled MUST be refused without deleting paid RO view!
                with pytest.raises(RuntimeError):
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            home,
                            "import",
                            "hf",
                            f"{repo_a}@{c_a}",
                            "--hf-base",
                            fake_hf.base_url,
                            "--no-pf",
                            "--no-of",
                            "--allow-loopback",
                        ],
                    )
                se_a2 = d.store.get_seeding_entry(btmh_a)
                assert se_a2 is not None and se_a2["read_only"] == 1 and view_a.is_dir()
                assert d.engine.has_torrent(btmh_a)

                # 3. Deletion during delayed enrollment hash -> revalidation refuses 409 (no stale 200/enrolment)!
                await adopt_hf_cache(hf_b, paths=paths, daemon=d, partial=False)
                d._verified_inventory.pop(btmh_b, None)
                in_hash.clear()
                go_hash.clear()
                enrol_b = asyncio.create_task(
                    asyncio.to_thread(
                        cc.call,
                        "POST",
                        "/v1/bounties/enrol",
                        {
                            "bounty_id": "g6-bid-b",
                            "btmh": btmh_b,
                            "pubkey": kp.pubkey_hex,
                            "end_at": t_end,
                        },
                        check=False,
                    )
                )
                try:
                    while not in_hash.is_set():
                        await asyncio.sleep(0.01)
                    d.seeding.remove_entry(d.engine, btmh_b, delete_files=False)
                    go_hash.set()
                    st_b, _ = await enrol_b
                finally:
                    go_hash.set()
                assert st_b == 409
                assert not any(
                    r["btmh"] == btmh_b for r in d.store.active_bounty_enrolments(int(time.time()))
                )

                # 4. Agy #3: leased managed handle refuses switched save_path replacement!
                monkeypatch.setattr(proof_mod, "verify_full_safe_coverage", orig_verify)
                m1, m2 = tmp_path / "g6_m1", tmp_path / "g6_m2"
                m1.mkdir()
                m2.mkdir()
                await d.ensure_torrent(
                    kp.pubkey_hex,
                    repo_b,
                    body_b,
                    torrent_bytes=d.store.get_torrent_blob(body_b["torrent_file"]["sha256"]),
                    save_path=m1,
                )
                with d.seeding.lease(btmh_b, d.engine, run_enforce=False):
                    with pytest.raises(SwapBusyError):
                        await d.ensure_torrent(
                            kp.pubkey_hex,
                            repo_b,
                            body_b,
                            torrent_bytes=d.store.get_torrent_blob(
                                body_b["torrent_file"]["sha256"]
                            ),
                            save_path=m2,
                        )

            # 5. H4: with daemon STOPPED, offline CLI same-hash `import hf` while A is enrolled MUST refuse and preserve paid view & enrollment across restart!
            with pytest.raises(SwapBusyError, match="paid bounty"):
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "import",
                        "hf",
                        f"{repo_a}@{c_a}",
                        "--hf-base",
                        fake_hf.base_url,
                        "--no-pf",
                        "--no-of",
                        "--allow-loopback",
                    ],
                )
            assert view_a.is_dir()
            async with Daemon(dcfg) as d_off_r:
                await d_off_r.engine.wait_checked_with_progress(btmh_a, stall_timeout=15.0)
                se_r = d_off_r.store.get_seeding_entry(btmh_a)
                assert se_r is not None and se_r["read_only"] == 1 and view_a.is_dir()
                assert d_off_r.engine.has_torrent(btmh_a)
                assert d_off_r.store.has_active_bounty(btmh_a)

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_h1_live_republish_changed_tracker_pending_and_stale_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """H1: live CLI republish with changed tracker/wrapper (warm & cold), pending old event, and stale rejection keep manifest/blob/seeding/handle consistent live and across restart."""
    from shardbee.manifest import ManifestError, build_native_release

    home = str(tmp_path / "h1_home")
    paths = get_paths(home)
    kp = keygen(paths)
    src = tmp_path / "h1_src"
    src.mkdir()
    cfg = b'{"model_type":"bert","h1":1}\n'
    (src / "config.json").write_bytes(cfg)
    (src / "w.safetensors").write_bytes(make_safetensors(64_000, 9))
    repo = "h1-repub"

    async def _get(url: str) -> tuple[int, bytes]:
        def _do() -> tuple[int, bytes]:
            with open_http_safe("GET", url, allow_loopback=True) as (st_c, _, resp, _):
                return st_c, resp.read()

        return await asyncio.to_thread(_do)

    async def _pub(r: str, *extra: str) -> None:
        args = [
            "--home",
            home,
            "publish",
            str(src),
            "--repo",
            r,
            "--license",
            "Apache-2.0",
            *extra,
            "--allow-loopback",
        ]
        assert await asyncio.to_thread(cli_main, args) == 0
        capsys.readouterr()

    async def _run() -> None:
        async with Daemon(make_daemon_config(paths)) as d:
            # 1. First CLI publish (no prior manifest) -> GET warms _verified_manifests!
            await _pub(repo)
            found1 = d.store.get_manifest(
                kp.pubkey_hex, repo, d.store.resolve_ref_target(kp.pubkey_hex, repo, "main") or ""
            )
            assert found1 is not None
            ev1, b1 = found1
            btmh, rev = b1["torrents"][0]["btmh"], b1["revision"]
            st1, got1 = await _get(f"{d.proxy_url}/{kp.npub}/{repo}/resolve/{rev}/config.json")
            assert st1 == 200 and got1 == cfg

            # 2. Warm republish with --tracker and --web-seed A (different wrapper SHA, newer timestamp)!
            await asyncio.sleep(1.05)
            t1, ws_a, ws_b = (
                "http://127.0.0.1:9/announce",
                "http://127.0.0.1:18081/seed/",
                "http://127.0.0.1:18082/seed/",
            )
            await _pub(repo, "--tracker", t1, "--web-seed", ws_a)
            found2 = d.store.get_manifest(kp.pubkey_hex, repo, rev)
            assert found2 is not None and found2[0].id != ev1.id
            sha2 = found2[1]["torrent_file"]["sha256"]
            assert sha2 != b1["torrent_file"]["sha256"]
            se2 = d.store.get_seeding_entry(btmh)
            assert se2 is not None and se2["torrent_sha"] == sha2
            assert t1 in [tr["url"] for tr in d.engine._get_handle(btmh).trackers()]
            assert ws_a in d.engine._get_handle(btmh).url_seeds()
            st2, got2 = await _get(f"{d.proxy_url}/{kp.npub}/{repo}/resolve/{rev}/config.json")
            assert st2 == 200 and got2 == cfg

        # 3. Restart -> GET still 200, hashes match, and COLD republish with new tracker succeeds!
        async with Daemon(make_daemon_config(paths)) as d2:
            await d2.engine.wait_complete(btmh, timeout=15.0)
            st3, got3 = await _get(f"{d2.proxy_url}/{kp.npub}/{repo}/resolve/{rev}/config.json")
            assert st3 == 200 and got3 == cfg
            assert t1 in [tr["url"] for tr in d2.engine._get_handle(btmh).trackers()]

            # Clear verification cache (cold) and republish with tracker t2 and web-seed B (replacing A live, P3)!
            d2._verified_manifests.clear()
            await asyncio.sleep(1.05)
            t2 = "http://127.0.0.1:10/announce"
            await _pub(repo, "--tracker", t2, "--web-seed", ws_b)
            found3 = d2.store.get_manifest(kp.pubkey_hex, repo, rev)
            assert found3 is not None
            sha3 = found3[1]["torrent_file"]["sha256"]
            se3 = d2.store.get_seeding_entry(btmh)
            assert se3 is not None and se3["torrent_sha"] == sha3
            assert t2 in [tr["url"] for tr in d2.engine._get_handle(btmh).trackers()]
            seeds_b = d2.engine._get_handle(btmh).url_seeds()
            assert ws_b in seeds_b and ws_a not in seeds_b
            # P3: republish B -> no web seeds removes B live before restart!
            await asyncio.sleep(1.05)
            await _pub(repo, "--tracker", t2)
            found3 = d2.store.get_manifest(kp.pubkey_hex, repo, rev)
            assert found3 is not None
            sha3 = found3[1]["torrent_file"]["sha256"]
            assert d2.engine._get_handle(btmh).url_seeds() == []
            st4, got4 = await _get(f"{d2.proxy_url}/{kp.npub}/{repo}/resolve/{rev}/config.json")
            assert st4 == 200 and got4 == cfg

            # 4. Stale losing manifest_ev MUST be refused without mutating live state or stored sha!
            stale_ev, stale_body, stale_built = build_native_release(
                kp,
                src,
                repo=repo,
                license_spdx="Apache-2.0",
                trackers=["http://127.0.0.1:11/a"],
                created_at=10,
            )
            with pytest.raises(ManifestError, match="stale"):
                await d2.ensure_torrent(
                    kp.pubkey_hex,
                    repo,
                    stale_body,
                    manifest_ev=stale_ev,
                    torrent_bytes=stale_built.raw,
                    save_path=paths.torrents_dir / btmh,
                )
            assert d2.store.get_seeding_entry(btmh)["torrent_sha"] == sha3  # type: ignore[index]
            assert d2.store.get_manifest(kp.pubkey_hex, repo, rev)[0].id == found3[0].id  # type: ignore[index]

            # 5. Pending unverified manifest (verified=0) for a new repo upgraded cleanly by live CLI publish!
            pend_repo = "h1-pending"
            pend_ev, pend_body, _ = build_native_release(
                kp, src, repo=pend_repo, license_spdx="Apache-2.0", created_at=100
            )
            pend_body["torrent_file"].pop("inline_b64", None)
            from shardbee.manifest import build_manifest_event

            pend_ev0 = build_manifest_event(kp, pend_body, created_at=100)
            d2.index.ingest_manifest(pend_ev0)
            assert not d2.store.is_manifest_verified(
                kp.pubkey_hex, pend_repo, pend_body["revision"]
            )
            await _pub(pend_repo, "--tracker", t1)
            assert d2.store.is_manifest_verified(kp.pubkey_hex, pend_repo, pend_body["revision"])
            st_p, got_p = await _get(
                f"{d2.proxy_url}/{kp.npub}/{pend_repo}/resolve/{pend_body['revision']}/config.json"
            )
            assert st_p == 200 and got_p == cfg

    asyncio.run(_run())
