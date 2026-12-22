"""API, read-only ledger, store helper, and daemon telemetry tests for Milestone 5 UI (D4-D7)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shlex
import sqlite3
import stat
import time
from pathlib import Path

import pytest

from shardbee.bounty.events import build_bounty_offer, manifest_digest
from shardbee.constants import (
    APP_NAME,
    KIND_BOUNTY_OFFER,
    PROFILE_PF_HYBRID,
    ShardBeePaths,
)
from shardbee.daemon import ControlClient, Daemon, DaemonConfig
from shardbee.index import Index
from shardbee.manifest import build_manifest_event, build_native_release
from shardbee.nostr.event import sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.payments.ledger import PaymentLedger
from shardbee.seeding import SeedingConfig
from shardbee.store import AdoptedPartialSelection, Store
from shardbee.torrent.profile import build_profile_torrent, parse_torrent
from shardbee.ui.ledger_view import read_ledger_snapshot, redact_text


def test_ledger_snapshot_missing_file_does_not_create_db(tmp_path: Path) -> None:
    ledger_p = tmp_path / "data" / "ledger.sqlite3"
    assert not ledger_p.exists()
    snap = read_ledger_snapshot(ledger_p)
    assert snap["available"] is False
    assert not ledger_p.exists()
    assert not Path(f"{ledger_p}-wal").exists()
    assert not Path(f"{ledger_p}-shm").exists()


def test_ledger_snapshot_reads_open_wal_and_closed_ledger_and_chmods_sidecars(
    tmp_path: Path,
) -> None:
    ledger_p = tmp_path / "data" / "ledger.sqlite3"
    kp = KeyPair.generate()

    led = PaymentLedger(ledger_p)
    try:
        led.register_escrow_bounty(
            "b1",
            chain_id=8453,
            contract="0xadba176999cA1cBe2931eBae70a0577d814A904B",
            token="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            bounty_id_bytes32="0x" + "11" * 32,
            sponsor_pubkey=kp.pubkey_hex,
            claim_deadline=1_900_000_000,
        )

        # Simulate overly permissive sidecars while WAL is open.
        for sfx in ("-wal", "-shm"):
            sp = Path(f"{ledger_p}{sfx}")
            if sp.exists():
                os.chmod(sp, 0o644)

        # Read while writer connection is still open (live WAL mode).
        snap_open = read_ledger_snapshot(ledger_p)
        assert snap_open["available"] is False
        assert snap_open["reason"]
        assert snap_open["unpaid_balances"] == []
        assert snap_open["held_awards"] == []
        assert snap_open["intents"] == []
        assert snap_open["chains"] == []
        assert "payouts" not in json.dumps(snap_open).lower()

        for sfx in ("-wal", "-shm"):
            sp = Path(f"{ledger_p}{sfx}")
            if sp.exists():
                assert stat.S_IMODE(sp.stat().st_mode) == 0o600
    finally:
        led.close()

    # Read again after ledger is cleanly closed.
    snap_closed = read_ledger_snapshot(ledger_p)
    assert snap_closed["available"] is False
    assert snap_closed["unpaid_balances"] == []
    assert snap_closed["intents"] == []


def test_ledger_snapshot_corrupt_and_old_schema_fail_gracefully(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.sqlite3"
    corrupt.write_bytes(b"not a sqlite file at all")
    snap_bad = read_ledger_snapshot(corrupt)
    assert snap_bad["available"] is False
    assert snap_bad["reason"]

    old_db = tmp_path / "old.sqlite3"
    conn = sqlite3.connect(old_db)
    conn.execute("CREATE TABLE legacy_only (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()
    snap_old = read_ledger_snapshot(old_db)
    assert snap_old["available"] is False
    assert snap_old["reason"]


def test_redact_text_scrubs_secrets() -> None:
    kp = KeyPair.generate()
    from shardbee.nostr.keys import encode_nsec

    nsec = encode_nsec(kp.seckey.hex())
    raw = (
        f"fail {nsec} hf_AbCdEfGhIjKlMnOpQrSt Bearer mytok123 "
        f"api_key=bb_live_key_999 custom_secret_val "
        f'{{"api_key": "json_secret_111"}} api_key="eq_secret_222" secret=\'sq_secret_333\''
    )
    redacted = redact_text(raw, extra_secrets=("custom_secret_val",))
    for secret in (
        nsec,
        "hf_AbCdEfGhIjKlMnOpQrSt",
        "mytok123",
        "bb_live_key_999",
        "custom_secret_val",
        "json_secret_111",
        "eq_secret_222",
        "sq_secret_333",
    ):
        assert secret not in redacted


def test_store_file_keys_and_index_trust_ranked_detailed_search(tmp_path: Path) -> None:
    st = Store(tmp_path / "index.sqlite3")
    try:
        btmh_a = "1" * 64
        btmh_b = "2" * 64
        kp_untrusted = KeyPair.generate()
        kp_alias = KeyPair.generate()
        kp_bridge = KeyPair.generate()

        def _make_manifest(
            kp: KeyPair, repo: str, btmh: str, created_at: int, hf_repo: str | None = None
        ):
            body = {
                "schema": "shardbee.manifest.v1",
                "repo": repo,
                "revision": "a" * 40,
                "parent_revision": None,
                "files": [
                    {
                        "path": "config.json",
                        "size": 100,
                        "sha256": "3" * 64,
                        "role": "config",
                        "pieces_root": "4" * 64,
                    }
                ],
                "license": "Apache-2.0",
                "torrents": [
                    {
                        "btih": "5" * 40,
                        "btmh": btmh,
                        "profile": "pf-hybrid-1" if hf_repo else "shardbee-1",
                        "role": "pf" if hf_repo else "own",
                        "file_map": {"config.json": "config.json"},
                    }
                ],
                "torrent_file": {"sha256": "6" * 64, "size": 200, "urls": []},
                "web_seeds": [],
                "trackers": [],
                "ext": {},
                **({"hf_origin": {"repo": hf_repo, "commit": "a" * 40}} if hf_repo else {}),
            }
            ev = build_manifest_event(kp, body, created_at=created_at)
            st.upsert_manifest(ev, body, torrent_verified=True)

        # Untrusted has the newest created_at, alias has the oldest!
        _make_manifest(kp_untrusted, "llama-demo", btmh_a, created_at=3000)
        _make_manifest(
            kp_bridge, "llama-bridged", btmh_b, created_at=2000, hf_repo="org/llama-bridged"
        )
        _make_manifest(kp_alias, "llama-aliased", "7" * 64, created_at=1000)
        st.set_alias("my-llama", kp_alias.pubkey_hex, "llama-aliased")
        st.add_trusted_bridge(kp_bridge.pubkey_hex, "bridge")

        idx = Index(st)
        # Slicing limit=2 MUST rank trust BEFORE slicing, so local_alias + trusted_bridge win over newer untrusted!
        top2 = idx.search_detailed("llama", limit=2)
        assert [r["trust"] for r in top2] == ["local_alias", "trusted_bridge"]
        assert top2[0]["repo"] == "llama-aliased"
        assert top2[0]["verified"] is True
        assert top2[1]["role"] == "pf"

        st.mark_file_failed(btmh_a, "config.json", "3" * 64)
        assert ("config.json", "3" * 64) in st.list_failed_file_keys(btmh_a)
        st.mark_file_verified(
            kp_untrusted.pubkey_hex, "llama-demo", "a" * 40, "config.json", "3" * 64, btmh_a
        )
        assert ("config.json", "3" * 64) not in st.list_failed_file_keys(btmh_a)
        assert ("config.json", "3" * 64) in st.list_verified_file_keys(
            kp_untrusted.pubkey_hex, "llama-demo", "a" * 40
        )
    finally:
        st.close()


def _paths(tmp_path: Path, name: str = "home") -> ShardBeePaths:
    base = tmp_path / name
    return ShardBeePaths(data_dir=base / "data", config_dir=base / "config")


def _daemon_cfg(paths: ShardBeePaths, *, seed_enabled: bool = True) -> DaemonConfig:
    return DaemonConfig(
        paths=paths,
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_host="127.0.0.1",
        control_port=0,
        bt_listen_interfaces="127.0.0.1:0",
        allow_hf_fallback=False,
        allow_loopback=True,
        enforce_profile_plen=False,
        emit_notice=False,
        seeding=SeedingConfig(seed_enabled=seed_enabled),
    )


@pytest.mark.timeout(45)
def test_daemon_telemetry_shard_breakdown_and_external_skipped_files(tmp_path: Path) -> None:
    async def _run() -> None:
        paths = _paths(tmp_path, "shards")
        kp = KeyPair.generate()

        # 1. Native managed release with a real file + a 0-byte file.
        nat_dir = tmp_path / "nat_model"
        nat_dir.mkdir()
        (nat_dir / "config.json").write_bytes(b'{"arch":"tiny"}')
        (nat_dir / "empty.txt").write_bytes(b"")
        ev_nat, body_nat, built_nat = build_native_release(
            kp, nat_dir, repo="nat-zero", license_spdx="Apache-2.0", plen=32768
        )

        # 2. External PF release containing: safe config.json (selected), safe model.safetensors (unselected prio 0),
        #    unsafe bad.pkl (excluded by policy -> skipped_unsafe), and unlisted extra.txt (-> skipped_unlisted).
        pf_dir = tmp_path / "pf_model"
        pf_dir.mkdir()
        (pf_dir / "config.json").write_bytes(b'{"pf":true}')
        # Minimal valid safetensors: 8-byte header length + valid JSON header.
        st_hdr = b'{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
        (pf_dir / "model.safetensors").write_bytes(
            len(st_hdr).to_bytes(8, "little") + st_hdr + b"\x00\x00\x00\x00"
        )
        (pf_dir / "bad.pkl").write_bytes(b"pickle-payload-never-served")
        (pf_dir / "extra.txt").write_bytes(b"unlisted-text-file")
        built_pf = build_profile_torrent(
            PROFILE_PF_HYBRID, pf_dir, [], repo="org/pf-demo", plen=32768
        )
        commit_pf = "a" * 40
        meta_pf = parse_torrent(built_pf.raw)
        safe_manifest_files = []
        for name, role in (("config.json", "config"), ("model.safetensors", "weights")):
            raw_b = (pf_dir / name).read_bytes()
            tf = meta_pf.file_by_path(name)
            assert tf is not None
            safe_manifest_files.append(
                {
                    "path": name,
                    "size": len(raw_b),
                    "sha256": hashlib.sha256(raw_b).hexdigest(),
                    "role": role,
                    "pieces_root": tf.pieces_root.hex(),
                }
            )
        body_pf = {
            "schema": "shardbee.manifest.v1",
            "repo": "pf-demo",
            "revision": commit_pf,
            "files": safe_manifest_files,
            "license": "MIT",
            "hf_origin": {"repo": "org/pf-demo", "commit": commit_pf},
            "torrents": [
                {
                    "btih": built_pf.btih,
                    "btmh": built_pf.btmh,
                    "profile": PROFILE_PF_HYBRID,
                    "role": "pf",
                    "file_map": {
                        "config.json": "config.json",
                        "model.safetensors": "model.safetensors",
                    },
                }
            ],
            "torrent_file": {
                "sha256": hashlib.sha256(built_pf.raw).hexdigest(),
                "size": len(built_pf.raw),
                "urls": [],
            },
            "web_seeds": [],
            "trackers": [],
            "ext": {},
        }
        ev_pf = build_manifest_event(kp, body_pf)

        async with Daemon(_daemon_cfg(paths)) as d:
            # Stage native files under managed save_path.
            save_nat = paths.torrents_dir / built_nat.btmh
            meta_nat = parse_torrent(built_nat.raw)
            (save_nat / meta_nat.name).mkdir(parents=True, exist_ok=True)
            (save_nat / meta_nat.name / "config.json").write_bytes(b'{"arch":"tiny"}')
            (save_nat / meta_nat.name / "empty.txt").write_bytes(b"")
            d.store.upsert_manifest(
                ev_nat, body_nat, torrent_verified=True, exact_torrent_bytes=built_nat.raw
            )
            await d.ensure_torrent(
                kp.pubkey_hex,
                "nat-zero",
                body_nat,
                torrent_bytes=built_nat.raw,
                save_path=save_nat,
                pin=True,
                default_priority=4,
            )
            await d.engine.wait_checked_with_progress(built_nat.btmh, stall_timeout=10.0)

            # Stage PF release with ONLY config.json selected (model.safetensors at priority 0!).
            save_pf = paths.torrents_dir / built_pf.btmh
            (save_pf / meta_pf.name).mkdir(parents=True, exist_ok=True)
            (save_pf / meta_pf.name / "config.json").write_bytes(b'{"pf":true}')
            d.store.upsert_manifest(
                ev_pf, body_pf, torrent_verified=True, exact_torrent_bytes=built_pf.raw
            )
            await d.ensure_torrent(
                kp.pubkey_hex,
                "pf-demo",
                body_pf,
                torrent_bytes=built_pf.raw,
                save_path=save_pf,
                default_priority=0,
                selected_files={"config.json"},
            )
            await d.engine.wait_checked_with_progress(built_pf.btmh, stall_timeout=10.0)

            # Additive telemetry fields on _torrent_report_items.
            report = {it["btmh"]: it for it in d._torrent_report_items()}
            nat_item = report[built_nat.btmh]
            for fld in (
                "download_rate",
                "upload_rate",
                "state",
                "is_paused",
                "is_finished",
                "total_done",
                "total_wanted",
                "role",
                "profile",
                "hf_repo",
                "license",
                "leased",
                "has_active_bounty",
            ):
                assert fld in nat_item, f"missing {fld}"
            assert nat_item["role"] == "own"
            assert nat_item["license"] == "Apache-2.0"
            assert report[built_pf.btmh]["role"] == "pf"
            assert report[built_pf.btmh]["hf_repo"] == "org/pf-demo"

            # Native detail: both config.json and 0-byte empty.txt are seeding!
            det_nat = d._torrent_files_detail(built_nat.btmh)
            assert det_nat is not None and det_nat["coverage_known"] is True
            by_p_nat = {f["path"]: f for f in det_nat["files"]}
            assert by_p_nat["config.json"]["status"] == "seeding"
            assert by_p_nat["empty.txt"]["size"] == 0
            assert by_p_nat["empty.txt"]["status"] == "seeding"
            assert det_nat["skipped_files"] == []

            # Mark empty.txt as failed -> BOTH summary and detail must agree (1/2 verified)!
            empty_sha = next(f["sha256"] for f in body_nat["files"] if f["path"] == "empty.txt")
            d.store.mark_file_failed(built_nat.btmh, "empty.txt", empty_sha)
            det_nat_fail = d._torrent_files_detail(built_nat.btmh)
            rep_nat_fail = {it["btmh"]: it for it in d._torrent_report_items()}[built_nat.btmh]
            assert det_nat_fail is not None
            assert {f["path"]: f["status"] for f in det_nat_fail["files"]}["empty.txt"] == "failed"
            assert det_nat_fail["verified_files"] == rep_nat_fail["verified_files"] == 1

            # Partial managed release with an absent priority-0 0-byte file and a failed present file
            # MUST agree on 0/2 verified between summary and detail!
            nat_p_dir = tmp_path / "nat_p_model"
            nat_p_dir.mkdir()
            (nat_p_dir / "config.json").write_bytes(b'{"p":1}')
            (nat_p_dir / "empty.txt").write_bytes(b"")
            ev_np, body_np, built_np = build_native_release(
                kp, nat_p_dir, repo="nat-partial-zero", license_spdx="Apache-2.0", plen=32768
            )
            meta_np = parse_torrent(built_np.raw)
            save_np = paths.torrents_dir / built_np.btmh
            (save_np / meta_np.name).mkdir(parents=True, exist_ok=True)
            (save_np / meta_np.name / "config.json").write_bytes(b'{"p":1}')
            d.store.upsert_manifest(
                ev_np, body_np, torrent_verified=True, exact_torrent_bytes=built_np.raw
            )
            await d.ensure_torrent(
                kp.pubkey_hex,
                "nat-partial-zero",
                body_np,
                torrent_bytes=built_np.raw,
                save_path=save_np,
                default_priority=0,
                selected_files={"config.json"},
            )
            await d.engine.wait_checked_with_progress(built_np.btmh, stall_timeout=10.0)
            cfg_np_sha = next(f["sha256"] for f in body_np["files"] if f["path"] == "config.json")
            d.store.mark_file_failed(built_np.btmh, "config.json", cfg_np_sha)
            det_np = d._torrent_files_detail(built_np.btmh)
            rep_np = {it["btmh"]: it for it in d._torrent_report_items()}[built_np.btmh]
            assert det_np is not None
            assert det_np["verified_files"] == rep_np["verified_files"] == 0

            # Inactive managed torrent (st is None): unverified/oversized disk file MUST NOT read verified!
            d.engine.remove_torrent(built_np.btmh, delete_files=False)
            d.store.clear_failed_files_for_btmh(built_np.btmh)
            (save_np / meta_np.name / "config.json").write_bytes(b"X" * 100)
            det_inact = d._torrent_files_detail(built_np.btmh)
            rep_inact = {it["btmh"]: it for it in d._torrent_report_items()}[built_np.btmh]
            assert det_inact is not None
            assert det_inact["verified_files"] == rep_inact["verified_files"] == 0
            assert {f["path"]: f["status"] for f in det_inact["files"]}["config.json"] == "missing"
            (save_np / meta_np.name / "config.json").write_bytes(b'{"p":1}')
            assert d._torrent_files_detail(built_np.btmh)["verified_files"] == 0  # type: ignore[index]
            d.store.mark_file_verified(
                kp.pubkey_hex,
                "nat-partial-zero",
                body_np["revision"],
                "config.json",
                cfg_np_sha,
                built_np.btmh,
            )
            det_inact_ok = d._torrent_files_detail(built_np.btmh)
            rep_inact_ok = {it["btmh"]: it for it in d._torrent_report_items()}[built_np.btmh]
            assert det_inact_ok is not None
            assert det_inact_ok["verified_files"] == rep_inact_ok["verified_files"] == 1
            assert {f["path"]: f["status"] for f in det_inact_ok["files"]}[
                "config.json"
            ] == "verified"

            # External PF detail: unselected safe model.safetensors is "missing" (NOT skipped_unlisted!),
            # bad.pkl is skipped_unsafe with reason, extra.txt is skipped_unlisted, and both are excluded from safe totals!
            det_pf = d._torrent_files_detail(built_pf.btmh)
            assert det_pf is not None and det_pf["coverage_known"] is True
            by_p_pf = {f["path"]: f for f in det_pf["files"]}
            assert set(by_p_pf) == {"config.json", "model.safetensors"}
            assert by_p_pf["config.json"]["status"] == "seeding"
            assert by_p_pf["model.safetensors"]["status"] == "missing"
            assert by_p_pf["model.safetensors"]["priority"] == 0

            skipped = {f["path"]: f for f in det_pf["skipped_files"]}
            assert set(skipped) == {"bad.pkl", "extra.txt"}
            assert skipped["bad.pkl"]["status"] == "skipped_unsafe"
            assert skipped["bad.pkl"]["done_bytes"] == 0
            assert skipped["bad.pkl"]["priority"] == 0
            assert skipped["bad.pkl"]["reason"]
            assert skipped["extra.txt"]["status"] == "skipped_unlisted"
            assert skipped["extra.txt"]["done_bytes"] == 0
            assert skipped["extra.txt"]["priority"] == 0
            assert det_pf["safe_total_files"] == 2
            assert det_pf["safe_total_bytes"] == sum(int(f["size"]) for f in safe_manifest_files)
            assert det_pf["skipped_unsafe_count"] == 1
            assert det_pf["skipped_unlisted_count"] == 1

            # Malformed partial selection row must NOT widen to full coverage!
            d.seeding.register(
                built_nat.btmh,
                kp.pubkey_hex,
                "nat-zero",
                body_nat["revision"],
                save_nat,
                15,
                pinned=False,
                read_only=True,
                torrent_sha=hashlib.sha256(built_nat.raw).hexdigest(),
                partial=AdoptedPartialSelection(
                    btmh=built_nat.btmh,
                    pubkey=kp.pubkey_hex,
                    repo="nat-zero",
                    revision=body_nat["revision"],
                    manifest_event_id=ev_nat.id,
                    torrent_sha=hashlib.sha256(built_nat.raw).hexdigest(),
                    repo_cache_dir=str(tmp_path),
                    snapshot_dir=str(tmp_path),
                    selected_paths=("config.json",),
                ),
            )
            d.store._exec(
                "UPDATE adopted_partial SET selected_paths_json=? WHERE btmh=?",
                ("{corrupt-json", built_nat.btmh),
            )
            det_mal = d._torrent_files_detail(built_nat.btmh)
            assert det_mal is not None
            assert det_mal["partial"] is True
            assert det_mal["verified_files"] == 0
            assert det_mal["verified_bytes"] == 0
            assert all(f["done_bytes"] == 0 for f in det_mal["files"])

            # Missing local .torrent blob -> coverage_known: False.
            missing_btmh = "9" * 64
            d.seeding.register(
                missing_btmh,
                kp.pubkey_hex,
                "nat-zero",
                body_nat["revision"],
                tmp_path / "missing_dir",
                10,
                read_only=False,
                torrent_sha="",
            )
            det_miss = d._torrent_files_detail(missing_btmh)
            assert det_miss is not None and det_miss["coverage_known"] is False

            # Invalid btmh raises ValueError and does not touch _torrent_locks.
            with pytest.raises(ValueError):
                d._torrent_files_detail("not-hex")
            assert "not-hex" not in d._torrent_locks

            # Local model search returns npub, canonical_id, shell-quoted pull_command, tracked/serving.
            models = d._models_search("pf-demo", limit=10)
            assert len(models) == 1
            m0 = models[0]
            assert m0["npub"] == kp.npub
            assert m0["canonical_id"] == f"{kp.npub}/pf-demo"
            assert m0["pull_command"] == (
                f"{APP_NAME} pull --hf-cache {shlex.quote(m0['canonical_id'])} "
                f"--revision {shlex.quote(commit_pf)}"
            )
            assert m0["tracked"] is True
            assert m0["serving"] is True
            assert m0["file_count"] == 2

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_shared_hardened_remove_unpin_and_pure_readonly_bounties(tmp_path: Path) -> None:
    async def _run() -> None:
        paths = _paths(tmp_path, "guards")
        kp = KeyPair.generate()
        nat_dir = tmp_path / "guard_model"
        nat_dir.mkdir()
        (nat_dir / "config.json").write_bytes(b'{"guard":1}')
        ev_nat, body_nat, built_nat = build_native_release(
            kp, nat_dir, repo="guard-m", license_spdx="Apache-2.0", plen=32768
        )

        async with Daemon(_daemon_cfg(paths)) as d:
            save_nat = paths.torrents_dir / built_nat.btmh
            meta_nat = parse_torrent(built_nat.raw)
            (save_nat / meta_nat.name).mkdir(parents=True, exist_ok=True)
            (save_nat / meta_nat.name / "config.json").write_bytes(b'{"guard":1}')
            d.store.upsert_manifest(
                ev_nat, body_nat, torrent_verified=True, exact_torrent_bytes=built_nat.raw
            )
            await d.ensure_torrent(
                kp.pubkey_hex,
                "guard-m",
                body_nat,
                torrent_bytes=built_nat.raw,
                save_path=save_nat,
                pin=True,
                default_priority=4,
            )
            await d.engine.wait_checked_with_progress(built_nat.btmh, stall_timeout=10.0)

            cc = ControlClient.from_paths(paths)

            # Invalid btmh rejected with 400 BEFORE _torrent_locks allocation.
            st_bad, _ = await asyncio.to_thread(
                cc.call, "DELETE", "/v1/torrents/not-a-valid-btmh", check=False
            )
            assert st_bad == 400
            assert "not-a-valid-btmh" not in d._torrent_locks

            # Insert an expired enrollment AND an active enrollment; verify _bounties_view is pure read-only!
            now = int(time.time())
            d.store.upsert_bounty_enrolment("expired-b", "8" * 64, kp.pubkey_hex, now - 60, False)
            d.store.upsert_bounty_enrolment(
                "active-b", built_nat.btmh, kp.pubkey_hex, now + 3600, True
            )

            # Also store one valid signed bounty offer + one invalid offer event in bounty_events.
            from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS

            offer_ev = build_bounty_offer(
                kp,
                manifest_dig=manifest_digest(body_nat),
                btmh=built_nat.btmh,
                revision=body_nat["revision"],
                repo="guard-m",
                manifest_event_id=ev_nat.id,
                chain_asset="polygon/usdc",
                amount_per_epoch="0.50",
                budget="10.00",
                max_slots=4,
                epoch_length_s=3600,
                start_at=now - 10,
                end_at=now + 7200,
                settlement={
                    "mode": "evm_escrow_v1",
                    "chain_id": 137,
                    "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                    "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
                    "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                    "verifiers": [
                        {
                            "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                            "nostr_pubkey": kp.pubkey_hex,
                        }
                    ],
                    "threshold": 1,
                    "claim_deadline": now + 7200 + 14 * 86_400,
                },
            )
            offer_body = json.loads(offer_ev.content)
            d.store.upsert_bounty_event(offer_ev, offer_body["bounty_id"])
            bad_offer_ev = sign_event(kp, KIND_BOUNTY_OFFER, '{"bad":true}', [["d", "bad-id"]])
            d.store.upsert_bounty_event(bad_offer_ev, "bad-id")

            # _bounties_view MUST NOT create ledger.sqlite3 and MUST NOT delete the expired enrollment!
            bview = await d._bounties_view()
            assert bview["read_only"] is True
            assert bview["ledger"]["available"] is False
            assert not paths.ledger_path.exists()
            assert len(bview["enrolments"]) == 1
            assert bview["enrolments"][0]["bounty_id"] == "active-b"
            assert bview["enrolments"][0]["expires_in_s"] > 0
            assert len(bview["offers"]) == 1
            assert bview["offers"][0]["bounty_id"] == offer_body["bounty_id"]
            # Confirm expired-b row is STILL in SQLite (no mutation on GET!).
            row_exp = d.store._one(
                "SELECT bounty_id FROM bounty_enrolments WHERE bounty_id=?", ("expired-b",)
            )
            assert row_exp is not None

            # Active bounty blocks BOTH unpin (409) AND delete (409) on /v1!
            st_unpin, _ = await asyncio.to_thread(
                cc.call, "DELETE", f"/v1/torrents/{built_nat.btmh}/pin", check=False
            )
            assert st_unpin == 409
            st_del_bounty, _ = await asyncio.to_thread(
                cc.call, "DELETE", f"/v1/torrents/{built_nat.btmh}", check=False
            )
            assert st_del_bounty == 409

            # Expire active-b, then verify lease blocks delete with 503.
            d.store.upsert_bounty_enrolment(
                "active-b", built_nat.btmh, kp.pubkey_hex, now - 10, True
            )
            st_unpin_ok, _ = await asyncio.to_thread(
                cc.call, "DELETE", f"/v1/torrents/{built_nat.btmh}/pin", check=False
            )
            assert st_unpin_ok == 200

            with d.seeding.lease(built_nat.btmh, d.engine):
                st_leased, _ = await asyncio.to_thread(
                    cc.call, "DELETE", f"/v1/torrents/{built_nat.btmh}", check=False
                )
                assert st_leased == 503

            # Verify streamer invalidation on successful removal.
            invalidated: list[str] = []
            orig_inv = d.proxy.streamer.invalidate

            def _track_inv(key: str) -> None:
                invalidated.append(key)
                orig_inv(key)

            d.proxy.streamer.invalidate = _track_inv  # type: ignore[method-assign]
            st_del_ok, del_body = await asyncio.to_thread(
                cc.call, "DELETE", f"/v1/torrents/{built_nat.btmh}", check=False
            )
            assert st_del_ok == 200 and del_body["removed"] is True
            assert built_nat.btmh in invalidated
            # Managed files retained when delete_files is not requested.
            assert (save_nat / meta_nat.name / "config.json").is_file()

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_ui_api_http_endpoints_actions_adopt_and_ro_blob_preservation(tmp_path: Path) -> None:
    import aiohttp

    from shardbee.ui.server import SESSION_HEADER

    async def _run() -> None:
        paths = _paths(tmp_path, "ui_http")
        kp = KeyPair.generate()

        # Build a native model to adopt from a synthetic HF cache AND a managed model.
        src_dir = tmp_path / "ro_src"
        src_dir.mkdir()
        cfg_bytes = b'{"adopted_ui":true}'
        w_bytes = b"0123456789abcdef" * 2048
        (src_dir / "config.json").write_bytes(cfg_bytes)
        (src_dir / "weights.txt").write_bytes(w_bytes)
        ev_ro, body_ro, built_ro = build_native_release(
            kp, src_dir, repo="ui-adopt-m", license_spdx="Apache-2.0", plen=32768
        )
        rev_ro = body_ro["revision"]

        # Create synthetic HF cache snapshot layout for ui-adopt-m (partial: only config.json present).
        hf_cache = tmp_path / "hf_hub"
        repo_dir = hf_cache / f"models--{kp.npub}--ui-adopt-m"
        blobs = repo_dir / "blobs"
        snaps = repo_dir / "snapshots" / rev_ro
        blobs.mkdir(parents=True)
        snaps.mkdir(parents=True)
        cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
        blob_cfg = blobs / cfg_sha
        blob_cfg.write_bytes(cfg_bytes)
        os.symlink(os.path.relpath(blob_cfg, snaps), snaps / "config.json")

        async with Daemon(_daemon_cfg(paths)) as d:
            d.store.upsert_manifest(
                ev_ro, body_ro, torrent_verified=True, exact_torrent_bytes=built_ro.raw
            )
            origin = d.control_url
            async with aiohttp.ClientSession() as sess:
                async with sess.post(
                    f"{origin}/v1/ui/bootstrap",
                    headers={"Authorization": f"Bearer {d.control_token}"},
                ) as r:
                    assert r.status == 200
                    nonce = (await r.json())["nonce"]
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={"Content-Type": "application/json", "Origin": origin},
                    data=json.dumps({"nonce": nonce}),
                ) as r:
                    assert r.status == 200
                    tok = (await r.json())["token"]

                hdrs_get = {SESSION_HEADER: tok}
                hdrs_mut = {
                    SESSION_HEADER: tok,
                    "Origin": origin,
                    "Content-Type": "application/json",
                }

                # 1. Oversized body -> 413.
                async with sess.post(
                    f"{origin}/ui/api/adopt",
                    headers=hdrs_mut,
                    data=json.dumps({"hf_cache_dir": "x" * 20000}),
                ) as r:
                    assert r.status == 413

                # 2. Adopt partial HF cache via POST /ui/api/adopt -> to_dict(full=False), no view_dir!
                async with sess.post(
                    f"{origin}/ui/api/adopt",
                    headers=hdrs_mut,
                    data=json.dumps({"hf_cache_dir": str(hf_cache), "partial": True, "pin": False}),
                ) as r:
                    assert r.status == 200
                    ad = await r.json()
                    assert len(ad["adopted"]) == 1
                    item = ad["adopted"][0]
                    assert item["btmh"] == built_ro.btmh
                    assert item["partial"] is True
                    assert item["verified_files"] == 1
                    assert item["total_files"] == 2
                    assert "view_dir" not in item
                    assert str(paths.adopted_dir) not in json.dumps(ad)

                # 3. GET /ui/api/overview and /ui/api/torrents omit save_path.
                async with sess.get(f"{origin}/ui/api/overview", headers=hdrs_get) as r:
                    assert r.status == 200
                    ov = await r.json()
                    assert ov["proxy_url"] == d.proxy_url
                    assert ov["tracked_torrents"] == 1
                    assert len(ov["torrents"]) == 1
                    assert "save_path" not in ov["torrents"][0]
                    assert ov["torrents"][0]["mode"] == "partial_ro"

                # 4. GET /ui/api/torrents/{btmh}/files shows partial RO accurately.
                async with sess.get(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}/files", headers=hdrs_get
                ) as r:
                    assert r.status == 200
                    fd = await r.json()
                    assert fd["coverage_known"] is True
                    assert fd["partial"] is True
                    assert {f["path"]: f["status"] for f in fd["files"]} == {
                        "config.json": "seeding",
                        "weights.txt": "missing",
                    }
                async with sess.get(
                    f"{origin}/ui/api/torrents/not-hex/files", headers=hdrs_get
                ) as r:
                    assert r.status == 400

                # 5. Pin & Unpin via UI API; active bounty blocks unpin with 409.
                async with sess.post(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}/pin",
                    headers=hdrs_mut,
                    data="{}",
                ) as r:
                    assert r.status == 200
                now = int(time.time())
                d.store.upsert_bounty_enrolment(
                    "b-ui", built_ro.btmh, kp.pubkey_hex, now + 3600, False
                )
                async with sess.delete(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}/pin",
                    headers={SESSION_HEADER: tok, "Origin": origin},
                ) as r:
                    assert r.status == 409

                # 6. DELETE /ui/api/torrents/{btmh} guards: delete_files forbidden in JSON & query, confirm required, bounty 409, lease 503.
                async with sess.delete(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}",
                    headers=hdrs_mut,
                    data=json.dumps({"confirm": built_ro.btmh, "delete_files": True}),
                ) as r:
                    assert r.status == 400
                async with sess.delete(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}?delete_files=1",
                    headers=hdrs_mut,
                    data=json.dumps({"confirm": built_ro.btmh}),
                ) as r:
                    assert r.status == 400
                async with sess.delete(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}",
                    headers=hdrs_mut,
                    data=json.dumps({"confirm": "0" * 64}),
                ) as r:
                    assert r.status == 400
                async with sess.delete(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}",
                    headers=hdrs_mut,
                    data=json.dumps({"confirm": built_ro.btmh}),
                ) as r:
                    assert r.status == 409

                # Expire bounty, check lease 503, then remove cleanly & verify HF blob preserved!
                d.store.upsert_bounty_enrolment(
                    "b-ui", built_ro.btmh, kp.pubkey_hex, now - 5, False
                )
                with d.seeding.lease(built_ro.btmh, d.engine):
                    async with sess.delete(
                        f"{origin}/ui/api/torrents/{built_ro.btmh}",
                        headers=hdrs_mut,
                        data=json.dumps({"confirm": built_ro.btmh}),
                    ) as r:
                        assert r.status == 503

                async with sess.delete(
                    f"{origin}/ui/api/torrents/{built_ro.btmh}",
                    headers=hdrs_mut,
                    data=json.dumps({"confirm": built_ro.btmh}),
                ) as r:
                    assert r.status == 200
                    assert (await r.json())["removed"] is True
                # HF cache blob MUST remain untouched!
                assert blob_cfg.is_file() and blob_cfg.read_bytes() == cfg_bytes

                # 7. GET /ui/api/models & /ui/api/bounties.
                async with sess.get(
                    f"{origin}/ui/api/models?q=ui-adopt&limit=5", headers=hdrs_get
                ) as r:
                    assert r.status == 200
                    ms = (await r.json())["models"]
                    assert len(ms) == 1 and ms[0]["repo"] == "ui-adopt-m"
                async with sess.get(f"{origin}/ui/api/models?limit=abc", headers=hdrs_get) as r:
                    assert r.status == 400
                async with sess.get(f"{origin}/ui/api/bounties", headers=hdrs_get) as r:
                    assert r.status == 200
                    bv = await r.json()
                    assert bv["read_only"] is True
                    assert bv["ledger"]["available"] is False
                    assert not paths.ledger_path.exists()

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_full_ro_external_of_skipped_unsafe_and_live_wal_bounties_endpoint(
    tmp_path: Path,
) -> None:
    import aiohttp

    from shardbee.constants import PROFILE_OF_CANONICAL
    from shardbee.ui.server import SESSION_HEADER

    async def _run() -> None:
        paths = _paths(tmp_path, "of_ro_wal")
        kp = KeyPair.generate()

        # 1. Full RO native release adopted from HF cache.
        full_src = tmp_path / "full_src"
        full_src.mkdir()
        cfg_b = b'{"full_ro":true}'
        (full_src / "config.json").write_bytes(cfg_b)
        ev_full, body_full, built_full = build_native_release(
            kp, full_src, repo="full-ro-m", license_spdx="Apache-2.0", plen=32768
        )
        hf_cache = tmp_path / "hf_full"
        repo_dir = hf_cache / f"models--{kp.npub}--full-ro-m"
        blobs = repo_dir / "blobs"
        snaps = repo_dir / "snapshots" / body_full["revision"]
        blobs.mkdir(parents=True)
        snaps.mkdir(parents=True)
        blob_p = blobs / hashlib.sha256(cfg_b).hexdigest()
        blob_p.write_bytes(cfg_b)
        os.symlink(os.path.relpath(blob_p, snaps), snaps / "config.json")

        # 2. External OpenFace (of-canonical-1, role='of') release with blocked pytorch_model.bin.
        of_dir = tmp_path / "of_src"
        of_dir.mkdir()
        of_cfg = b'{"of":true}'
        (of_dir / "config.json").write_bytes(of_cfg)
        (of_dir / "pytorch_model.bin").write_bytes(b"unsafe-bin-never-served")
        of_commit = "b" * 40
        built_of = build_profile_torrent(
            PROFILE_OF_CANONICAL,
            of_dir,
            [],
            repo="org/of-demo",
            revision=of_commit,
            plen=32768,
        )
        meta_of = parse_torrent(built_of.raw)
        tf_cfg = meta_of.file_by_path("config.json")
        assert tf_cfg is not None
        body_of = {
            "schema": "shardbee.manifest.v1",
            "repo": "of-demo",
            "revision": of_commit,
            "files": [
                {
                    "path": "config.json",
                    "size": len(of_cfg),
                    "sha256": hashlib.sha256(of_cfg).hexdigest(),
                    "role": "config",
                    "pieces_root": tf_cfg.pieces_root.hex(),
                }
            ],
            "license": "MIT",
            "hf_origin": {"repo": "org/of-demo", "commit": of_commit},
            "torrents": [
                {
                    "btih": built_of.btih,
                    "btmh": built_of.btmh,
                    "profile": PROFILE_OF_CANONICAL,
                    "role": "of",
                    "file_map": {"config.json": "config.json"},
                }
            ],
            "torrent_file": {
                "sha256": hashlib.sha256(built_of.raw).hexdigest(),
                "size": len(built_of.raw),
                "urls": [],
            },
            "web_seeds": [],
            "trackers": [],
            "ext": {},
        }
        ev_of = build_manifest_event(kp, body_of)

        async with Daemon(_daemon_cfg(paths)) as d:
            d.store.upsert_manifest(
                ev_full, body_full, torrent_verified=True, exact_torrent_bytes=built_full.raw
            )
            d.store.upsert_manifest(
                ev_of, body_of, torrent_verified=True, exact_torrent_bytes=built_of.raw
            )
            save_of = paths.torrents_dir / built_of.btmh
            (save_of / meta_of.name).mkdir(parents=True, exist_ok=True)
            (save_of / meta_of.name / "config.json").write_bytes(of_cfg)
            await d.ensure_torrent(
                kp.pubkey_hex,
                "of-demo",
                body_of,
                torrent_bytes=built_of.raw,
                save_path=save_of,
                default_priority=4,
            )
            await d.engine.wait_checked_with_progress(built_of.btmh, stall_timeout=10.0)

            origin = d.control_url
            async with aiohttp.ClientSession() as sess:
                async with sess.post(
                    f"{origin}/v1/ui/bootstrap",
                    headers={"Authorization": f"Bearer {d.control_token}"},
                ) as r:
                    nonce = (await r.json())["nonce"]
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={"Content-Type": "application/json", "Origin": origin},
                    data=json.dumps({"nonce": nonce}),
                ) as r:
                    tok = (await r.json())["token"]

                hdrs_get = {SESSION_HEADER: tok}
                hdrs_mut = {
                    SESSION_HEADER: tok,
                    "Origin": origin,
                    "Content-Type": "application/json",
                }

                # Full RO adopt (partial=False).
                async with sess.post(
                    f"{origin}/ui/api/adopt",
                    headers=hdrs_mut,
                    data=json.dumps({"hf_cache_dir": str(hf_cache), "partial": False, "pin": True}),
                ) as r:
                    assert r.status == 200
                    assert len((await r.json())["adopted"]) == 1

                async with sess.get(
                    f"{origin}/ui/api/torrents/{built_full.btmh}/files", headers=hdrs_get
                ) as r:
                    assert r.status == 200
                    fd_full = await r.json()
                    assert fd_full["mode"] == "full_ro"
                    assert fd_full["partial"] is False
                    assert fd_full["files"][0]["status"] == "seeding"

                # External OF files: pytorch_model.bin is skipped_unsafe & excluded from safe totals!
                async with sess.get(
                    f"{origin}/ui/api/torrents/{built_of.btmh}/files", headers=hdrs_get
                ) as r:
                    assert r.status == 200
                    fd_of = await r.json()
                    assert fd_of["role"] == "of"
                    assert fd_of["safe_total_files"] == 1
                    assert fd_of["safe_total_bytes"] == len(of_cfg)
                    assert fd_of["skipped_unsafe_count"] == 1
                    assert fd_of["skipped_files"][0]["path"] == "pytorch_model.bin"
                    assert fd_of["skipped_files"][0]["status"] == "skipped_unsafe"
                    assert fd_of["skipped_files"][0]["done_bytes"] == 0
                    assert fd_of["skipped_files"][0]["priority"] == 0

                # Open live WAL PaymentLedger and verify GET /ui/api/bounties returns empty read-only shape!
                led = PaymentLedger(paths.ledger_path)
                try:
                    led.register_escrow_bounty(
                        "bof1",
                        chain_id=8453,
                        contract="0xadba176999cA1cBe2931eBae70a0577d814A904B",
                        token="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                        bounty_id_bytes32="0x" + "22" * 32,
                        sponsor_pubkey=kp.pubkey_hex,
                        claim_deadline=1_900_000_000,
                    )
                    async with sess.get(f"{origin}/ui/api/bounties", headers=hdrs_get) as r:
                        assert r.status == 200
                        bv = await r.json()
                        assert bv["ledger"]["available"] is False
                        assert bv["ledger"]["unpaid_balances"] == []
                        assert bv["ledger"]["held_awards"] == []
                        assert bv["ledger"]["intents"] == []
                        assert bv["ledger"]["chains"] == []
                        assert "cli_reconcile_cmd" not in bv
                        assert "manual_approval_note" not in bv
                        assert "payouts" not in json.dumps(bv).lower()
                finally:
                    led.close()

    asyncio.run(_run())
