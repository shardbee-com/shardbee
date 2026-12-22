"""Workflow, isolation, and CLI E2E tests for M11 Step 4 (D3, D5).

Covers:
- Escrow-only PaymentLedger (0600/WAL, escrow_bounties / escrow_awards / outbox, legacy DB compat)
- Payout-address pinning in 33007 slots & split-brain prevention across replaceable 33006 accepts
- Sponsor-offline 2-of-3 multi-verifier verification & durable escrow_voucher_outbox
- Offline-seeder M-of-N quorum recovery from FakeRelay
- Settlement downgrade rejection
- Full CLI E2E: escrow keygen|address|status, bounty create --escrow, funding-gated publish,
  bounty verify --assign-slots-only, bounty serve, bounty vouchers, bounty claim, bounty reclaim
  against real compiled ShardBeeEscrow.sol on loopback Anvil.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from shardbee import cli, evm
from shardbee.bounty import (
    BountyCoordinator,
    BountyEventError,
    ProbeResult,
    SlotError,
    answer_challenge,
    build_bounty_accept,
    build_bounty_offer,
    derive_peer_id,
    manifest_digest,
    select_claimable_milestone,
    verify_bounty_offer,
    verify_bounty_voucher,
    verify_slot_assignment,
)
from shardbee.constants import (
    KIND_BOUNTY_ATTESTATION,
    KIND_BOUNTY_OFFER,
    KIND_BOUNTY_VOUCHER,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
    get_paths,
)
from shardbee.manifest import (
    build_manifest_event,
    build_refs_event,
    derive_native_revision,
    jcs_canonicalize,
    make_torrent_file_entry,
)
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair, encode_nsec
from shardbee.nostr.relay import RelayPool
from shardbee.payments import PaymentLedger, escrow
from shardbee.store import Store
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    hash_sources_once,
    parse_torrent,
    piece_length,
)
from tests.fakes.relay import FakeRelay
from tests.test_escrow_anvil_e2e import (
    ANVIL_ACCOUNTS,
    SEL_MINT,
    _deploy_contract,
    _load_artifact_bytecode,
    _start_anvil,
    _wait_for_anvil,
)


def _make_sample_release(
    tmp_path: Path, pub_kp: KeyPair, repo: str = "demo/escrow-m"
) -> tuple[Path, Event, dict[str, Any], bytes, Any]:
    data_dir = tmp_path / "model_files"
    data_dir.mkdir(parents=True, exist_ok=True)
    f_cfg = data_dir / "config.json"
    f_wt = data_dir / "model.safetensors"
    f_cfg.write_bytes(b'{"model_type":"demo","hidden_size":16}\n')
    # Valid tiny safetensors blob (8-byte LE header len + JSON header + tensor bytes)
    st_hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode(
        "utf-8"
    )
    f_wt.write_bytes(len(st_hdr).to_bytes(8, "little") + st_hdr + b"\x00" * 16)
    rel_paths = ["config.json", "model.safetensors"]
    plen = piece_length(sum((data_dir / p).stat().st_size for p in rel_paths))
    hashed = hash_sources_once(
        [(p.split("/"), lambda fp=data_dir / p: fp.open("rb")) for p in rel_paths],
        plen,
        compute_sums=True,
    )
    draft = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "files": [
            {
                "path": p,
                "size": hashed.file_sizes[p],
                "sha256": hashed.file_hashes[p],
                "role": "config" if p.endswith(".json") else "weights",
                "pieces_root": hashed.file_roots[p].hex(),
            }
            for p in rel_paths
        ],
        "license": "Apache-2.0",
        "ext": {},
    }
    rev = derive_native_revision(draft)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, [])
    body = {
        **draft,
        "revision": rev,
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": PROFILE_NATIVE,
                "role": "own",
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": make_torrent_file_entry(raw_t),
        "web_seeds": [],
        "trackers": [],
    }
    ev_m = build_manifest_event(pub_kp, body, created_at=1_799_999_000)
    return data_dir, ev_m, body, raw_t, parse_torrent(raw_t)


def _write_identity(home: Path, kp: KeyPair) -> None:
    paths = get_paths(home)
    paths.ensure_dirs()
    paths.key_file.write_text(encode_nsec(kp.seckey.hex()) + "\n", encoding="ascii")
    os.chmod(paths.key_file, 0o600)


def _run_cli_json(argv: list[str], *, expect_rc: int = 0) -> tuple[int, Any, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = cli.main(argv)
    assert rc == expect_rc, (
        f"argv={argv}\nrc={rc}\nstdout={out_buf.getvalue()}\nstderr={err_buf.getvalue()}"
    )
    txt = out_buf.getvalue().strip()
    return rc, (json.loads(txt) if txt else None), err_buf.getvalue()


async def _ok_probe(**kwargs: Any) -> ProbeResult:
    return ProbeResult(
        ok=True,
        reason="ok",
        peer_id=kwargs["expected_peer_id"],
        elapsed_s=0.01,
        block_bytes=kwargs["expected_block"],
    )


def test_ledger_escrow_outbox_permissions_wal_and_legacy_db_compat(tmp_path: Path) -> None:
    """D4/D5: escrow ledger enforces 0600+WAL, durable voucher outbox, legacy DB compat, and rejects non-escrow coordinator."""
    import sqlite3

    sponsor = KeyPair.from_hex("11" * 32)
    seeder = KeyPair.from_hex("22" * 32)
    v_kp = KeyPair.from_hex("33" * 32)
    v_evm_pk = (9001).to_bytes(32, "big")
    v_evm_addr = escrow.evm_address_from_privkey(v_evm_pk)
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    contract = "0xadba176999cA1cBe2931eBae70a0577d814A904B"
    token = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"

    data_dir, ev_m, m_body, raw_t, meta = _make_sample_release(tmp_path, sponsor)
    start_at = 1_800_000_000
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(m_body),
        btmh=meta.btmh,
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="2.50",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=start_at,
        end_at=start_at + 7200,
        k_blocks=1,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": contract,
            "token": token,
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [{"address": v_evm_addr, "nostr_pubkey": v_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": start_at + 7200 + 14 * 86400,
        },
        created_at=start_at - 10,
    )
    offer = verify_bounty_offer(offer_ev)
    escrow_bid = offer["bounty_id"]

    # D4: BountyCoordinator rejects legacy off-chain offers with BountyEventError.
    legacy_offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(m_body),
        btmh=meta.btmh,
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="2.50",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=start_at,
        end_at=start_at + 7200,
        k_blocks=1,
        created_at=start_at - 10,
    )
    with pytest.raises(BountyEventError, match="legacy off-chain"):
        BountyCoordinator(sponsor, legacy_offer, meta=meta, manifest_body=m_body)

    # D4: Fresh ledger uses 0600 permissions + WAL mode and creates ONLY escrow/slot tables.
    ledger_path = tmp_path / "ledger.sqlite3"
    with PaymentLedger(ledger_path) as led:
        assert stat.S_IMODE(ledger_path.stat().st_mode) == 0o600
        mode_row = led._conn.execute("PRAGMA journal_mode").fetchone()
        assert mode_row is not None and str(mode_row[0]).lower() == "wal"
        tables = {
            r[0]
            for r in led._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {
            "escrow_bounties",
            "escrow_awards",
            "escrow_verdicts",
            "escrow_voucher_outbox",
            "bounty_slots",
            "bounty_slot_misses",
        }.issubset(tables)
        assert not (
            tables
            & {
                "chain_configs",
                "awards",
                "payout_intents",
                "pending_settlements",
                "acknowledged_requests",
                "imported_settlements",
                "bounty_verdicts",
            }
        )

        # Sponsor assigns slot (with pinned payout_address); verifier evaluates epoch 0 -> Kind 33013 voucher
        sp_coord = BountyCoordinator(
            sponsor, offer_ev, meta=meta, manifest_body=m_body, allow_loopback=True, ledger=led
        )
        acc_ev = build_bounty_accept(
            seeder,
            bounty_id=escrow_bid,
            sponsor_pubkey=sponsor.pubkey_hex,
            btmh=meta.btmh,
            endpoint="127.0.0.1:6881",
            payout_address=seeder_evm,
            chain_asset="polygon/usdc",
        )
        slot = sp_coord.enrol_seeder(acc_ev, epoch=0)
        assert verify_slot_assignment(slot.slot_event, offer=offer)["payout_address"] == seeder_evm

        v_coord = BountyCoordinator(
            v_kp,
            offer_ev,
            meta=meta,
            manifest_body=m_body,
            allow_loopback=True,
            probe_fn=_ok_probe,
            ledger=led,
            signer_key=v_kp,
            sponsor_pubkey=sponsor.pubkey_hex,
            verifier_evm_privkey=v_evm_pk,
        )
        v_coord.restore_slot(slot.slot_event, acc_ev, epoch=0)
        ch_ev = v_coord.issue_challenge(seeder.pubkey_hex, epoch=0, now=start_at + 10)
        resp_ev = answer_challenge(
            seeder,
            ch_ev,
            sponsor_pubkey=v_kp.pubkey_hex,
            meta=meta,
            manifest_body=m_body,
            data_dir=data_dir,
            peer_id=derive_peer_id(seeder.pubkey_hex),
            now=start_at + 11,
        )
        v_ev = asyncio.run(
            v_coord.evaluate_response(ch_ev, resp_ev, current_epoch=0, received_at=start_at + 11)
        )
        assert v_ev is not None and v_ev.kind == KIND_BOUNTY_VOUCHER
        vb = verify_bounty_voucher(v_ev, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)
        assert vb["cumulative_amount"] == "2500000"

        # Verify durable outbox recorded the unpublished voucher
        outbox = led.list_unpublished_vouchers(escrow_bid)
        assert len(outbox) == 1 and outbox[0]["event_id"] == v_ev.id
        assert led.is_escrow_bounty(escrow_bid) is True
        assert led.escrow_bounty_spent_atomic(escrow_bid) == 2_500_000

    # D5: Opening an old ledger DB containing legacy tables never crashes and never drops them.
    old_db = tmp_path / "legacy_ledger.sqlite3"
    conn = sqlite3.connect(old_db)
    conn.executescript(
        """
        CREATE TABLE chain_configs (ticker TEXT PRIMARY KEY, family TEXT NOT NULL);
        CREATE TABLE awards (award_id TEXT PRIMARY KEY, bounty_id TEXT NOT NULL, amount TEXT NOT NULL);
        CREATE TABLE payout_intents (intent_id TEXT PRIMARY KEY, status TEXT NOT NULL);
        CREATE TABLE pending_settlements (receipt_id TEXT PRIMARY KEY);
        CREATE TABLE acknowledged_requests (request_id TEXT PRIMARY KEY);
        CREATE TABLE imported_settlements (bounty_id TEXT NOT NULL, payout_id TEXT NOT NULL, PRIMARY KEY (bounty_id, payout_id));
        CREATE TABLE bounty_verdicts (bounty_id TEXT NOT NULL, epoch INTEGER NOT NULL, seeder_pubkey TEXT NOT NULL, PRIMARY KEY (bounty_id, epoch, seeder_pubkey));
        INSERT INTO awards VALUES ('old-a1', 'old-b1', '5.00');
        INSERT INTO payout_intents VALUES ('old-i1', 'done');
        """
    )
    conn.commit()
    conn.close()
    with PaymentLedger(old_db) as old_led:
        old_led.register_escrow_bounty(
            escrow_bid,
            chain_id=137,
            contract=contract,
            token=token,
            bounty_id_bytes32=offer["settlement"]["bounty_id_bytes32"],
            sponsor_pubkey=sponsor.pubkey_hex,
            claim_deadline=offer["settlement"]["claim_deadline"],
        )
        assert old_led.is_escrow_bounty(escrow_bid) is True
        # Legacy rows remain untouched (never dropped or migrated).
        assert old_led._conn.execute("SELECT COUNT(*) FROM awards").fetchone()[0] == 1
        assert old_led._conn.execute("SELECT COUNT(*) FROM payout_intents").fetchone()[0] == 1


def test_sponsor_offline_2of3_pinning_splitbrain_prevention_and_offline_seeder_recovery(
    tmp_path: Path,
) -> None:
    """Sponsor assigns 33007 slot then goes offline; 2-of-3 verifiers run independently; offline seeder recovers quorum."""
    sponsor = KeyPair.from_hex("11" * 32)
    seeder1 = KeyPair.from_hex("22" * 32)
    seeder2 = KeyPair.from_hex("23" * 32)
    seeder1_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    attacker_evm = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
    contract = "0x1111111111111111111111111111111111111111"
    token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

    # 3 verifiers completely separate from sponsor!
    raw_vs = [
        (KeyPair.from_hex(f"{40 + i:064x}"), (5000 + i).to_bytes(32, "big")) for i in range(3)
    ]
    verifiers = sorted(
        [(kp, pk, escrow.evm_address_from_privkey(pk)) for kp, pk in raw_vs],
        key=lambda t: int(t[2], 16),
    )

    data_dir, ev_m, m_body, raw_t, meta = _make_sample_release(tmp_path, sponsor)
    start_at = 1_800_000_000
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(m_body),
        btmh=meta.btmh,
        revision=m_body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="1.50",
        max_slots=2,
        budget="9.00",  # 2 slots * 3 epochs * 1.50
        epoch_length_s=3600,
        start_at=start_at,
        end_at=start_at + 3 * 3600,
        k_blocks=1,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": contract,
            "token": token,
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [
                {"address": addr, "nostr_pubkey": kp.pubkey_hex} for kp, _, addr in verifiers
            ],
            "threshold": 2,
            "claim_deadline": start_at + 3 * 3600 + 14 * 86400,
        },
        created_at=start_at - 100,
    )
    offer = verify_bounty_offer(offer_ev)
    bid = offer["bounty_id"]

    # Settlement downgrade rejection in coordinator
    downgraded_body = {k: v for k, v in offer.items() if k != "settlement"}
    downgraded_ev = sign_event(
        sponsor,
        KIND_BOUNTY_OFFER,
        jcs_canonicalize(downgraded_body),
        offer_ev.tags,
        created_at=start_at - 50,
    )
    with pytest.raises(BountyEventError, match="bounty_id"):
        BountyCoordinator(
            sponsor, downgraded_ev, meta=meta, manifest_body=m_body, allow_loopback=True
        )

    # Sponsor assigns slot for seeder1 (pinning seeder1_evm) and rejects duplicate payout_address from seeder2!
    sp_led = PaymentLedger(tmp_path / "sponsor_ledger.sqlite3")
    sp_coord = BountyCoordinator(
        sponsor, offer_ev, meta=meta, manifest_body=m_body, allow_loopback=True, ledger=sp_led
    )
    acc1 = build_bounty_accept(
        seeder1,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=seeder1_evm,
        chain_asset="base/usdc",
        created_at=start_at - 20,
    )
    slot1 = sp_coord.enrol_seeder(acc1, epoch=0)
    assert slot1.payout_address == seeder1_evm

    # Duplicate payout_address on a second seeder MUST be rejected!
    acc2_dup = build_bounty_accept(
        seeder2,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.1.1:6882",
        payout_address=seeder1_evm,
        chain_asset="base/usdc",
        created_at=start_at - 19,
    )
    with pytest.raises(SlotError, match="already assigned"):
        sp_coord.enrol_seeder(acc2_dup, epoch=0)
    sp_led.close()

    # Seeder1 later publishes a replaceable 33006 Accept trying to swap payout_address to attacker_evm!
    acc1_mutated = build_bounty_accept(
        seeder1,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=attacker_evm,
        chain_asset="base/usdc",
        created_at=start_at - 10,
    )

    # Sponsor is now OFFLINE. Verifiers 0 and 2 independently verify epochs 0 and 1.
    async def _run_relay_flow() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(offer_ev)
                await rp.publish(slot1.slot_event)

            for v_idx in (0, 2):
                v_kp, v_pk, v_addr = verifiers[v_idx]
                v_led = PaymentLedger(tmp_path / f"v{v_idx}_ledger.sqlite3")
                v_coord = BountyCoordinator(
                    v_kp,
                    offer_ev,
                    meta=meta,
                    manifest_body=m_body,
                    allow_loopback=True,
                    probe_fn=_ok_probe,
                    ledger=v_led,
                    signer_key=v_kp,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    verifier_evm_privkey=v_pk,
                )
                # Non-sponsor verifier MUST NEVER assign 33007 slots!
                with pytest.raises(SlotError, match="only the bounty sponsor"):
                    v_coord.enrol_seeder(acc1, epoch=0)

                # Without a prior validated local pin, mismatched/missing 33006 MUST be rejected!
                assert v_coord.restore_slot(slot1.slot_event, acc1_mutated, epoch=0) is None
                assert v_coord.restore_slot(slot1.slot_event, None, epoch=0) is None

                # Pin with genuine acc1, then verify restart with acc1_mutated preserves sponsor-pinned seeder1_evm!
                pinned = v_coord.restore_slot(slot1.slot_event, acc1, epoch=0)
                assert pinned is not None and pinned.payout_address == seeder1_evm
                v_coord = BountyCoordinator(
                    v_kp,
                    offer_ev,
                    meta=meta,
                    manifest_body=m_body,
                    allow_loopback=True,
                    probe_fn=_ok_probe,
                    ledger=v_led,
                    signer_key=v_kp,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    verifier_evm_privkey=v_pk,
                )
                restored = v_coord.restore_slot(slot1.slot_event, acc1_mutated, epoch=0)
                assert restored is not None and restored.payout_address == seeder1_evm

                for ep in (0, 1):
                    ts_ep = start_at + ep * 3600 + 30 + v_idx
                    ch_ev = v_coord.issue_challenge(seeder1.pubkey_hex, epoch=ep, now=ts_ep)
                    resp_ev = answer_challenge(
                        seeder1,
                        ch_ev,
                        sponsor_pubkey=v_kp.pubkey_hex,
                        meta=meta,
                        manifest_body=m_body,
                        data_dir=data_dir,
                        peer_id=derive_peer_id(seeder1.pubkey_hex),
                        now=ts_ep + 1,
                    )
                    v_ev = await v_coord.evaluate_response(
                        ch_ev, resp_ev, current_epoch=ep, received_at=ts_ep + 1
                    )
                    assert v_ev is not None and v_ev.kind == KIND_BOUNTY_VOUCHER
                    vb = verify_bounty_voucher(v_ev, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)
                    # Both verifiers signed for pinned seeder1_evm (NOT attacker_evm!)
                    assert vb["seeder"] == seeder1_evm
                    assert vb["cumulative_amount"] == str((ep + 1) * 1_500_000)

                # Flush outbox to FakeRelay
                with Store(tmp_path / f"v{v_idx}_store.sqlite3") as vst:
                    pub_ids, pend_ids = await cli._flush_unpublished_vouchers(
                        vst, v_led, [relay.url], allow_loopback=True, bounty_id=bid, pace_s=0.0
                    )
                    assert len(pub_ids) == 2 and pend_ids == []
                v_led.close()

            # Zero sponsor-only Kind 33010 attestations were published by non-sponsor verifiers!
            assert not any(ev.kind == KIND_BOUNTY_ATTESTATION for ev in relay.all_events())

            # Offline seeder wakes up with a BRAND NEW empty Store and recovers 2-of-3 quorum from relay!
            with Store(tmp_path / "fresh_seeder_store.sqlite3") as seeder_st:
                added = await cli._sync_and_cache_vouchers(
                    seeder_st, [relay.url], offer_ev, offer, allow_loopback=True
                )
                assert added == 4  # 2 verifiers * 2 milestones (independently addressable!)
                cached = seeder_st.list_escrow_vouchers(
                    chain_id=8453,
                    contract=contract,
                    bounty_id_bytes32=offer["settlement"]["bounty_id_bytes32"],
                    seeder=seeder1_evm,
                )
                best = select_claimable_milestone(
                    cached,
                    authorized_verifiers=[v[2] for v in verifiers],
                    threshold=2,
                )
                assert best is not None
                assert best["cumulative_amount"] == 3_000_000
                assert best["verifiers"] == [verifiers[0][2], verifiers[2][2]]

    asyncio.run(_run_relay_flow())


def test_cli_escrow_e2e_on_anvil_and_fake_relay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full CLI E2E: keygen -> create --escrow -> funding-gated publish -> status -> vouchers -> claim -> reclaim."""

    async def _ok_reach(**kw: Any) -> ProbeResult:
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr(cli, "probe_bt_reachable", _ok_reach)
    escrow_creation, _ = _load_artifact_bytecode("ShardBeeEscrow.sol/ShardBeeEscrow.json")
    usdc_creation, _ = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")

    proc, rpc_url = _start_anvil()
    try:
        sponsor_pk, sponsor_evm = ANVIL_ACCOUNTS[0]
        seeder_pk, seeder_evm = ANVIL_ACCOUNTS[1]

        # 1. Deploy ShardBeeEscrow + MockERC20 on loopback Anvil
        async def _setup_chain() -> tuple[str, str, int]:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True)
            await _wait_for_anvil(rpc, proc)
            e_addr = await _deploy_contract(rpc, sponsor_pk, escrow_creation)
            t_addr = await _deploy_contract(rpc, sponsor_pk, usdc_creation)
            blk = await rpc.eth_get_block_by_number("latest")
            return e_addr, t_addr, int(blk["timestamp"], 16)

        escrow_addr, token_addr, chain_now = asyncio.run(_setup_chain())

        # 2. Configure separate homes for Sponsor, Verifier 0, Verifier 1, and Seeder
        sp_home = tmp_path / "sponsor_home"
        v0_home = tmp_path / "v0_home"
        v1_home = tmp_path / "v1_home"
        seeder_home = tmp_path / "seeder_home"
        sp_kp = KeyPair.from_hex("a1" * 32)
        v0_kp = KeyPair.from_hex("b1" * 32)
        v1_kp = KeyPair.from_hex("b2" * 32)
        seeder_kp = KeyPair.from_hex("c1" * 32)
        for h, kp in (
            (sp_home, sp_kp),
            (v0_home, v0_kp),
            (v1_home, v1_kp),
            (seeder_home, seeder_kp),
        ):
            _write_identity(h, kp)

        # CLI: `shardbee escrow keygen` & `address` for V0 and V1 (0600 keyfile, no clobber)
        _, kg0, _ = _run_cli_json(["--home", str(v0_home), "escrow", "keygen"])
        _, addr0, _ = _run_cli_json(["--home", str(v0_home), "escrow", "address"])
        assert kg0["address"] == addr0["address"]
        assert stat.S_IMODE(os.stat(kg0["key_path"]).st_mode) == 0o600
        _run_cli_json(["--home", str(v0_home), "escrow", "keygen"], expect_rc=1)

        _, kg1, _ = _run_cli_json(["--home", str(v1_home), "escrow", "keygen"])
        v0_evm, v1_evm = kg0["address"], kg1["address"]

        # Seed sponsor Store with local release manifest + refs
        data_dir, ev_m, m_body, raw_t, meta = _make_sample_release(
            tmp_path, sp_kp, repo="org/cli-m"
        )
        ev_refs = build_refs_event(
            sp_kp, "org/cli-m", {"main": m_body["revision"]}, created_at=chain_now - 10
        )
        with Store(get_paths(sp_home).db_path) as sp_st:
            sp_st.put_torrent_blob(raw_t, meta.btmh)
            sp_st.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)
            sp_st.upsert_refs(
                ev_refs, {"repo": "org/cli-m", "refs": {"main": m_body["revision"]}, "tags": {}}
            )

        # 3. CLI: `shardbee bounty create` (saves locally ONLY, prints calldata + cast)
        start_at = chain_now
        _, created, _ = _run_cli_json(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/cli-m",
                "--no-relays",
                "--chain",
                "anvil",
                "--asset",
                "usdc",
                "--contract",
                escrow_addr,
                "--token",
                token_addr,
                "--sponsor-address",
                sponsor_evm,
                "--verifier",
                f"{v0_evm}:{v0_kp.npub}",
                "--verifier",
                f"{v1_evm}:{v1_kp.npub}",
                "--threshold",
                "2",
                "--amount",
                "5.00",
                "--budget",
                "10.00",
                "--max-slots",
                "1",
                "--duration-epochs",
                "2",
                "--epoch-length",
                "3600",
                "--k-blocks",
                "1",
                "--start-at",
                str(start_at),
                "--claim-grace-days",
                "3",
            ]
        )
        assert created["publication_status"] == "saved_locally_unfunded"
        bid = created["bounty_id"]
        bid32 = created["settlement"]["bounty_id_bytes32"]
        assert created["funding"]["amount_atomic"] == "10000000"

        # 4. Start FakeRelay: funding-gated `bounty publish` MUST REJECT before on-chain funding!
        async def _run_with_relay() -> None:
            async with FakeRelay() as relay:
                # Publish manifest & refs so verifier/seeder can resolve if needed
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(ev_m)
                    await rp.publish(ev_refs)

                # Unfunded publish fails!
                await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(sp_home),
                        "bounty",
                        "publish",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                    ],
                    expect_rc=1,
                )

                # Fund on-chain using the exact calldata printed by `bounty create --escrow`!
                rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True)
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=sponsor_pk,
                    expected_chain_id=31337,
                    contract=token_addr,
                    calldata=SEL_MINT
                    + evm.encode_address(sponsor_evm)
                    + evm.encode_uint256(20_000_000),
                    wait=True,
                    expected_runtime_code_hash=None,
                )
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=sponsor_pk,
                    expected_chain_id=31337,
                    contract=token_addr,
                    calldata=bytes.fromhex(created["funding"]["approve_calldata"][2:]),
                    wait=True,
                    expected_runtime_code_hash=None,
                )
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=sponsor_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=bytes.fromhex(created["funding"]["create_bounty_calldata"][2:]),
                    wait=True,
                )

                # Now `bounty publish --rpc-url` succeeds!
                _, pub_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(sp_home),
                        "bounty",
                        "publish",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                    ],
                )
                assert pub_res["published"] and not pub_res["pending"]

                # CLI `escrow status` confirms funded & terms_match == True!
                _, st_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(seeder_home),
                        "escrow",
                        "status",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                        "--seeder",
                        seeder_evm,
                    ],
                )
                assert st_res["funded"] is True and st_res["terms_match"] is True
                assert st_res["bytecode_verified"] is True
                assert st_res["remaining_atomic"] == "10000000"
                assert st_res["seeder_claimed_atomic"] == "0"

                # Spoofed escrow contract (pointing at MockERC20 bytecode) fails `escrow status` cleanly (rc=1, no crash!)
                spoof_ev = build_bounty_offer(
                    sp_kp,
                    manifest_dig=manifest_digest(m_body),
                    manifest_event_id=ev_m.id,
                    repo="org/cli-m",
                    revision=m_body["revision"],
                    btmh=meta.btmh,
                    chain_asset="anvil/usdc",
                    amount_per_epoch="5.00",
                    max_slots=1,
                    budget="10.00",
                    epoch_length_s=3600,
                    challenge_deadline_s=30,
                    k_blocks=1,
                    start_at=start_at,
                    end_at=start_at + 7200,
                    settlement={
                        "mode": "evm_escrow_v1",
                        "chain_id": 31337,
                        "contract": token_addr,
                        "token": token_addr,
                        "sponsor_address": sponsor_evm,
                        "verifiers": [
                            {"address": v0_evm, "nostr_pubkey": v0_kp.pubkey_hex},
                            {"address": v1_evm, "nostr_pubkey": v1_kp.pubkey_hex},
                        ],
                        "threshold": 2,
                        "claim_deadline": int(created["settlement"]["claim_deadline"]),
                    },
                    created_at=start_at - 1,
                )
                spoof_bid = verify_bounty_offer(spoof_ev)["bounty_id"]
                with Store(get_paths(seeder_home).db_path) as sst:
                    sst.upsert_bounty_event(spoof_ev, spoof_bid)
                _, sp_st, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(seeder_home),
                        "escrow",
                        "status",
                        spoof_bid,
                        "--no-relays",
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                    ],
                    expect_rc=1,
                )
                assert sp_st["terms_match"] is False and sp_st["bytecode_verified"] is False
                assert "runtime code hash" in sp_st["mismatch_error"]

                # Seeder publishes Accept -> Sponsor runs `bounty verify --assign-slots-only` (sponsor outside quorum!)
                acc_ev = build_bounty_accept(
                    seeder_kp,
                    bounty_id=bid,
                    sponsor_pubkey=sp_kp.pubkey_hex,
                    btmh=meta.btmh,
                    endpoint="127.0.0.1:6881",
                    payout_address=seeder_evm,
                    chain_asset="anvil/usdc",
                    created_at=start_at + 1,
                )
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(acc_ev)

                _, assign_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(sp_home),
                        "bounty",
                        "verify",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--assign-slots-only",
                        "--now",
                        str(start_at + 5),
                    ],
                )
                assert assign_res["assign_slots_only"] is True and assign_res["slots"] == 1

                # Verifiers V0 & V1 sign and publish 2-of-2 vouchers for 5.00 USDC (5_000_000)
                v0_pk = escrow.load_verifier_privkey(get_paths(v0_home).config_dir)
                v1_pk = escrow.load_verifier_privkey(get_paths(v1_home).config_dir)
                from shardbee.bounty import build_bounty_voucher

                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    for v_kp_i, v_pk_i, v_addr_i in (
                        (v0_kp, v0_pk, v0_evm),
                        (v1_kp, v1_pk, v1_evm),
                    ):
                        sig_i = escrow.sign_voucher(
                            v_pk_i,
                            chain_id=31337,
                            contract=escrow_addr,
                            bounty_id_bytes32=bid32,
                            seeder=seeder_evm,
                            cumulative_amount=5_000_000,
                        )
                        v_ev = build_bounty_voucher(
                            v_kp_i,
                            sponsor_pubkey=sp_kp.pubkey_hex,
                            bounty_id=bid,
                            bounty_id_bytes32=bid32,
                            chain_id=31337,
                            contract=escrow_addr,
                            token=token_addr,
                            seeder_pubkey=seeder_kp.pubkey_hex,
                            seeder=seeder_evm,
                            cumulative_amount=5_000_000,
                            through_epoch=0,
                            verifier=v_addr_i,
                            signature=sig_i,
                            created_at=start_at + 100,
                        )
                        await rp.publish(v_ev)

                # CLI `bounty vouchers` & `bounty claim` WITHOUT --address on a brand-new empty local cache!
                fresh_seeder_home = tmp_path / "fresh_seeder_home"
                _write_identity(fresh_seeder_home, seeder_kp)
                _, vo_fresh, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(fresh_seeder_home),
                        "bounty",
                        "vouchers",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert vo_fresh["seeder"] == seeder_evm
                assert vo_fresh["claimable"]["cumulative_amount"] == 5_000_000

                fresh_claim_home = tmp_path / "fresh_claim_home"
                _write_identity(fresh_claim_home, seeder_kp)
                _, cl_offline, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(fresh_claim_home),
                        "bounty",
                        "claim",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert cl_offline["seeder"] == seeder_evm
                assert cl_offline["cumulative_amount_atomic"] == "5000000"
                assert cl_offline["already_claimed_atomic"] is None
                assert cl_offline["claimable_delta_atomic"] is None
                assert cl_offline["claimable_delta_decimal"] is None

                # CLI `bounty vouchers` recovers 2-of-2 quorum for fresh seeder!
                _, vo_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "vouchers",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--address",
                        seeder_evm,
                    ],
                )
                assert vo_res["claimable"]["cumulative_amount"] == 5_000_000
                assert len(vo_res["claimable"]["signatures"]) == 2

                # CLI `bounty claim --rpc-url --private-key-env --wait` executes real on-chain claim!
                monkeypatch.setenv("SHARDBEE_TEST_SEEDER_PK", seeder_pk)
                _, cl_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "claim",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--address",
                        seeder_evm,
                        "--rpc-url",
                        rpc_url,
                        "--private-key-env",
                        "SHARDBEE_TEST_SEEDER_PK",
                        "--wait",
                    ],
                )
                assert cl_res["tx"]["status"] == 1
                assert await rpc.get_token_balance(token_addr, seeder_evm) == 5_000_000

                # Advance Anvil past claim_deadline -> expired `bounty claim --rpc-url` fails cleanly,
                # and CLI `bounty reclaim --private-key-env --wait` refunds remaining 5 USDC!
                claim_dl = int(created["settlement"]["claim_deadline"])
                await rpc.call("evm_setNextBlockTimestamp", [claim_dl + 10])
                await rpc.call("evm_mine", [])
                _, _, expired_err = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "claim",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                    ],
                    expect_rc=1,
                )
                assert "claim deadline has passed" in expired_err
                sp_bal_before = await rpc.get_token_balance(token_addr, sponsor_evm)
                monkeypatch.setenv("SHARDBEE_TEST_SPONSOR_PK", sponsor_pk)
                _, rec_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(sp_home),
                        "bounty",
                        "reclaim",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                        "--private-key-env",
                        "SHARDBEE_TEST_SPONSOR_PK",
                        "--wait",
                    ],
                )
                assert rec_res["tx"]["status"] == 1
                assert (
                    await rpc.get_token_balance(token_addr, sponsor_evm)
                    == sp_bal_before + 5_000_000
                )

        asyncio.run(_run_with_relay())
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_round1_cli_verifier_hydration_slot_safety_and_ack_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Focused Round-1 regressions: independent verifier CLI with 33007 slot, fresh-DB hydration,
    dishonest sponsor payout swap refusal, unacked 33007 failure, enroll validation, and --assign-slots-only guard.
    """
    from shardbee.bounty import awards as awards_mod
    from shardbee.bounty import build_slot_assignment

    monkeypatch.setattr(awards_mod, "probe_bt_block", _ok_probe)

    async def _ok_reach(**kw: Any) -> ProbeResult:
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr(cli, "probe_bt_reachable", _ok_reach)
    sponsor_kp = KeyPair.from_hex("d1" * 32)
    verifier_kp = KeyPair.from_hex("d2" * 32)
    seeder_kp = KeyPair.from_hex("d3" * 32)
    sponsor_evm = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    attacker_evm = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
    contract_addr = "0xadba176999cA1cBe2931eBae70a0577d814A904B"
    token_addr = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

    sp_home = tmp_path / "sp_home"
    v_home = tmp_path / "v_home"
    s_home = tmp_path / "s_home"
    for h, kp in ((sp_home, sponsor_kp), (v_home, verifier_kp), (s_home, seeder_kp)):
        _write_identity(h, kp)
    _, v_kg, _ = _run_cli_json(["--home", str(v_home), "escrow", "keygen"])
    v_evm = v_kg["address"]

    data_dir, ev_m, m_body, raw_t, meta = _make_sample_release(tmp_path, sponsor_kp, repo="org/r1")
    start_at = 1_800_000_000
    offer_ev = build_bounty_offer(
        sponsor_kp,
        manifest_dig=manifest_digest(m_body),
        manifest_event_id=ev_m.id,
        repo="org/r1",
        revision=m_body["revision"],
        btmh=meta.btmh,
        chain_asset="base/usdc",
        amount_per_epoch="1.50",
        max_slots=1,
        budget="6.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        k_blocks=1,
        start_at=start_at,
        end_at=start_at + 4 * 3600,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": contract_addr,
            "token": token_addr,
            "sponsor_address": sponsor_evm,
            "verifiers": [{"address": v_evm, "nostr_pubkey": verifier_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": start_at + 4 * 3600 + 3 * 86400,
        },
        created_at=start_at - 60,
    )
    offer = verify_bounty_offer(offer_ev)
    bid = offer["bounty_id"]

    # Seed manifest + torrent in sponsor, verifier, and seeder stores
    for h in (sp_home, v_home, s_home):
        with Store(get_paths(h).db_path) as st_i:
            st_i.put_torrent_blob(raw_t, meta.btmh)
            st_i.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)
            st_i.upsert_bounty_event(offer_ev, bid)

    # 1. `bounty enroll` rejects bad EIP-55 checksum, zero address, and contract address BEFORE daemon call!
    for bad_addr in (
        "0x70997970c51812dc3A010C7d01b50e0d17dc79C8",  # broken mixed-case checksum
        "0x0000000000000000000000000000000000000000",  # zero address
        contract_addr,  # escrow contract address
    ):
        _run_cli_json(
            [
                "--home",
                str(s_home),
                "bounty",
                "enroll",
                bid,
                "--no-relays",
                "--endpoint",
                "127.0.0.1:6881",
                "--payout-address",
                bad_addr,
            ],
            expect_rc=1,
        )

    # 2. Dishonest sponsor 33007 swapping payout_address rejected by coordinator AND refused by `bounty serve`!
    orig_acc = build_bounty_accept(
        seeder_kp,
        bounty_id=bid,
        sponsor_pubkey=sponsor_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=seeder_evm,
        chain_asset="base/usdc",
        created_at=start_at - 20,
    )
    tampered_slot = build_slot_assignment(
        sponsor_kp,
        bounty_id=bid,
        seeder_pubkey=seeder_kp.pubkey_hex,
        accept_event_id=orig_acc.id,
        slot_index=0,
        subnet_key="127.0.0.0/24",
        payout_address=attacker_evm,
        created_at=start_at - 10,
    )
    v_led_tmp = PaymentLedger(":memory:")
    coord_chk = BountyCoordinator(
        verifier_kp,
        offer_ev,
        meta=meta,
        manifest_body=m_body,
        allow_loopback=True,
        ledger=v_led_tmp,
        signer_key=verifier_kp,
        sponsor_pubkey=sponsor_kp.pubkey_hex,
        verifier_evm_privkey=escrow.load_verifier_privkey(get_paths(v_home).config_dir),
    )
    assert coord_chk.restore_slot(tampered_slot, orig_acc, epoch=0) is None
    assert seeder_kp.pubkey_hex not in coord_chk.slots
    # Fabricated accept_event_id bypass (mismatched 33006 payout_address on fresh ledger) MUST also be rejected!
    fabricated_slot = build_slot_assignment(
        sponsor_kp,
        bounty_id=bid,
        seeder_pubkey=seeder_kp.pubkey_hex,
        accept_event_id="f" * 64,
        slot_index=0,
        subnet_key="127.0.0.0/24",
        payout_address=attacker_evm,
        created_at=start_at - 9,
    )
    assert coord_chk.restore_slot(fabricated_slot, orig_acc, epoch=0) is None
    assert seeder_kp.pubkey_hex not in coord_chk.slots
    v_led_tmp.close()

    # Unenrolled seeder (no 33006 accept) MUST fail closed on `bounty serve`!
    _, _, unenrolled_err = _run_cli_json(
        [
            "--home",
            str(s_home),
            "bounty",
            "serve",
            bid,
            "--no-relays",
            "--data-dir",
            str(data_dir),
        ],
        expect_rc=1,
    )
    assert "no enrolled Kind 33006 accept" in unenrolled_err

    # Malformed --address CLI args fail cleanly with rc=1 (no unhandled ValueError traceback!)
    for bad_sub in ("vouchers", "claim"):
        _, _, bad_addr_err = _run_cli_json(
            [
                "--home",
                str(s_home),
                "bounty",
                bad_sub,
                bid,
                "--no-relays",
                "--address",
                "0xNOT_A_VALID_ADDR",
            ],
            expect_rc=1,
        )
        assert "error:" in bad_addr_err

    with Store(get_paths(s_home).db_path) as s_st:
        s_st.upsert_bounty_event(orig_acc, bid)
        s_st.upsert_bounty_event(tampered_slot, bid)
    _, _, serve_err = _run_cli_json(
        [
            "--home",
            str(s_home),
            "bounty",
            "serve",
            bid,
            "--no-relays",
            "--data-dir",
            str(data_dir),
        ],
        expect_rc=1,
    )
    assert "does not match enrolled payout_address" in serve_err

    # 3. Honest slot + relay flow: non-sponsor --assign-slots-only rejected, unacked slot fails non-zero,
    #    independent verifier CLI runs with existing 33007 slot, and fresh-DB verifier hydrates epoch 0!
    honest_slot = build_slot_assignment(
        sponsor_kp,
        bounty_id=bid,
        seeder_pubkey=seeder_kp.pubkey_hex,
        accept_event_id=orig_acc.id,
        slot_index=0,
        subnet_key="127.0.0.0/24",
        payout_address=seeder_evm,
        created_at=start_at - 5,
    )
    # Replace tampered slot in seeder store with honest slot
    with Store(get_paths(s_home).db_path) as s_st:
        s_st.upsert_bounty_event(honest_slot, bid)

    async def _run_relay_checks() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(ev_m)
                await rp.publish(offer_ev)
                await rp.publish(orig_acc)

            # Non-sponsor --assign-slots-only MUST fail with exit code 1!
            _, _, nsp_err = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(v_home),
                    "bounty",
                    "verify",
                    bid,
                    "--sponsor",
                    sponsor_kp.npub,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--assign-slots-only",
                    "--now",
                    str(start_at + 10),
                ],
                expect_rc=1,
            )
            assert "--assign-slots-only requires the bounty sponsor key" in nsp_err

            # Unacked 33007 slot publish MUST fail non-zero and report slots_pending!
            orig_pub_bounty = cli._pub_bounty

            async def _unacked_pub(relays_a: Any, events_a: Any, **kw: Any) -> dict[str, bool]:
                return {e.id: False for e in events_a}

            monkeypatch.setattr(cli, "_pub_bounty", _unacked_pub)
            _, unacked_out, unacked_err = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(sp_home),
                    "bounty",
                    "verify",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--assign-slots-only",
                    "--now",
                    str(start_at + 10),
                ],
                expect_rc=1,
            )
            monkeypatch.setattr(cli, "_pub_bounty", orig_pub_bounty)
            assert unacked_out["slots_pending"] and not unacked_out["slots_published"]
            assert "failed to get relay acknowledgement" in unacked_err
            pending_slot_id = unacked_out["slots_pending"][0]

            # Next run retries the durable unpublished 33007 slot, succeeds, and a 3rd run is a no-op!
            _, retry_out, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(sp_home),
                    "bounty",
                    "verify",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--assign-slots-only",
                    "--now",
                    str(start_at + 10),
                ],
            )
            assert retry_out["slots_published"] == [pending_slot_id]
            assert retry_out["slots_pending"] == []
            _, noop_out, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(sp_home),
                    "bounty",
                    "verify",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--assign-slots-only",
                    "--now",
                    str(start_at + 10),
                ],
            )
            assert noop_out["slots_published"] == [] and noop_out["slots_pending"] == []

            # Mid-watch protection: if sponsor swaps 33007 payout_address AFTER `bounty serve --watch` starts,
            # `bounty serve` aborts with rc=1 without answering!
            watch_home = tmp_path / "watch_seeder_home"
            _write_identity(watch_home, seeder_kp)
            with Store(get_paths(watch_home).db_path) as wst:
                wst.put_torrent_blob(raw_t, meta.btmh)
                wst.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)
                wst.upsert_bounty_event(offer_ev, bid)
                wst.upsert_bounty_event(orig_acc, bid)
            late_tampered_slot = build_slot_assignment(
                sponsor_kp,
                bounty_id=bid,
                seeder_pubkey=seeder_kp.pubkey_hex,
                accept_event_id=orig_acc.id,
                slot_index=0,
                subnet_key="127.0.0.0/24",
                payout_address=attacker_evm,
                created_at=start_at + 50,
            )

            async def _publish_late_swap() -> None:
                await asyncio.sleep(0.2)
                async with RelayPool([relay.url], allow_loopback=True) as rp_w:
                    await rp_w.publish(late_tampered_slot)

            watch_task = asyncio.create_task(_publish_late_swap())
            _, _, watch_err = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(watch_home),
                    "bounty",
                    "serve",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--data-dir",
                    str(data_dir),
                    "--watch",
                    "--poll-interval",
                    "0.05",
                    "--max-seconds",
                    "2.5",
                ],
                expect_rc=1,
            )
            await watch_task
            assert "does not match enrolled payout_address" in watch_err

            # Publish a fresh honest slot (newer created_at) onto relay for independent verifier checks
            fresh_honest_slot = build_slot_assignment(
                sponsor_kp,
                bounty_id=bid,
                seeder_pubkey=seeder_kp.pubkey_hex,
                accept_event_id=orig_acc.id,
                slot_index=0,
                subnet_key="127.0.0.0/24",
                payout_address=seeder_evm,
                created_at=start_at + 60,
            )
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(fresh_honest_slot)

            # Independent verifier CLI epoch 0: issue-only -> seeder `bounty serve` -> evaluate-only!
            _, iss0, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(v_home),
                    "bounty",
                    "verify",
                    bid,
                    "--sponsor",
                    sponsor_kp.npub,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--issue-only",
                    "--now",
                    str(start_at + 10),
                ],
            )
            assert iss0["slots"] == 1 and len(iss0["challenges_issued"]) == 1

            _, srv0, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(s_home),
                    "bounty",
                    "serve",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--data-dir",
                    str(data_dir),
                    "--now",
                    str(start_at + 12),
                ],
            )
            assert len(srv0["answered"]) == 1

            _, ev0, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(v_home),
                    "bounty",
                    "verify",
                    bid,
                    "--sponsor",
                    sponsor_kp.npub,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--evaluate-only",
                    "--now",
                    str(start_at + 15),
                ],
            )
            assert len(ev0["vouchers"]) == 1
            assert ev0["vouchers"][0]["cumulative_amount"] == "1500000"
            assert len(ev0["vouchers_published"]) == 1 and not ev0["vouchers_pending"]

            # Wipe verifier's local SQLite DBs (ledger + store) to simulate fresh-host recovery!
            v_paths = get_paths(v_home)
            for p_rm in (v_paths.ledger_path, v_paths.db_path):
                if p_rm.exists():
                    p_rm.unlink()
            with Store(v_paths.db_path) as v_st:
                v_st.put_torrent_blob(raw_t, meta.btmh)
                v_st.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)

            # Run epoch 1 on fresh SQLite DB: MUST hydrate epoch 0 (1_500_000) and produce 3_000_000!
            _, iss1, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(v_home),
                    "bounty",
                    "verify",
                    bid,
                    "--sponsor",
                    sponsor_kp.npub,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--issue-only",
                    "--now",
                    str(start_at + 3610),
                ],
            )
            assert iss1["epoch"] == 1 and len(iss1["challenges_issued"]) == 1

            _, srv1, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(s_home),
                    "bounty",
                    "serve",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--data-dir",
                    str(data_dir),
                    "--now",
                    str(start_at + 3612),
                ],
            )
            assert len(srv1["answered"]) == 1

            _, ev1, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(v_home),
                    "bounty",
                    "verify",
                    bid,
                    "--sponsor",
                    sponsor_kp.npub,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--evaluate-only",
                    "--now",
                    str(start_at + 3615),
                ],
            )
            assert len(ev1["vouchers"]) == 1
            assert ev1["vouchers"][0]["cumulative_amount"] == "3000000"
            assert ev1["vouchers"][0]["through_epoch"] == 1

    asyncio.run(_run_relay_checks())


def test_pr6_escrow_restore_pin_fee_caps_ssrf_and_assign_only_reconciliation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR6 (#53/#34/#8/#35 + M11): strict restore_slot, immutable escrow payout pin & enroll logging,
    event-id-bound revocation acks, assignment-only reconciliation, per-chain fee caps, and SSRFError CLI errors.
    """
    from shardbee.bounty import SlotError, build_challenge, build_slot_assignment
    from shardbee.bounty.proof import pick_challenge_blocks

    sponsor_kp = KeyPair.from_hex("a1" * 32)
    verifier_kp = KeyPair.from_hex("a2" * 32)
    s1_kp = KeyPair.from_hex("a3" * 32)
    s2_kp = KeyPair.from_hex("a4" * 32)
    sponsor_evm = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    s1_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    s1_evm_new = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
    s2_evm = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
    v_priv = bytes.fromhex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
    v_evm = escrow.evm_address_from_privkey(v_priv)
    contract = "0xadba176999cA1cBe2931eBae70a0577d814A904B"
    token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

    _, ev_m, m_body, raw_t, meta = _make_sample_release(tmp_path / "rel", sponsor_kp)
    start_at = 1_800_000_000
    offer_ev = build_bounty_offer(
        sponsor_kp,
        manifest_dig=manifest_digest(m_body),
        manifest_event_id=ev_m.id,
        repo=m_body["repo"],
        revision=m_body["revision"],
        btmh=meta.btmh,
        chain_asset="base/usdc",
        amount_per_epoch="2.00",
        max_slots=1,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        k_blocks=1,
        start_at=start_at,
        end_at=start_at + 10 * 3600,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": contract,
            "token": token,
            "sponsor_address": sponsor_evm,
            "verifiers": [{"address": v_evm, "nostr_pubkey": verifier_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": start_at + 10 * 3600 + 3 * 86400,
        },
        created_at=start_at - 60,
    )
    offer = verify_bounty_offer(offer_ev)
    bid = offer["bounty_id"]
    acc1 = build_bounty_accept(
        s1_kp,
        bounty_id=bid,
        sponsor_pubkey=sponsor_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=s1_evm,
        chain_asset="base/usdc",
        created_at=start_at + 1,
    )
    acc2 = build_bounty_accept(
        s2_kp,
        bounty_id=bid,
        sponsor_pubkey=sponsor_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.2:6882",
        payout_address=s2_evm,
        chain_asset="base/usdc",
        created_at=start_at + 2,
    )

    # 1) #53: strict restore_slot rejects duplicate signed index, over-capacity, and existing-row index conflict with zero mutation
    with PaymentLedger(tmp_path / "pr6_53.sqlite3") as led:
        coord = BountyCoordinator(
            sponsor_kp,
            offer_ev,
            meta=meta,
            manifest_body=m_body,
            allow_loopback=True,
            ledger=led,
            sponsor_pubkey=sponsor_kp.pubkey_hex,
        )
        sl1 = coord.enrol_seeder(acc1, epoch=0)
        assert sl1.slot_index == 0

        # Conflicting signed slot_index=0 for s2 (duplicate signed index & over capacity max_slots=1) -> rejected, zero mutation
        dup_idx_slot = build_slot_assignment(
            sponsor_kp,
            bounty_id=bid,
            seeder_pubkey=s2_kp.pubkey_hex,
            accept_event_id=acc2.id,
            slot_index=0,
            subnet_key="127.0.1.0/24",
            payout_address=s2_evm,
            created_at=start_at + 5,
        )
        assert coord.restore_slot(dup_idx_slot, acc2, epoch=0) is None
        assert s2_kp.pubkey_hex not in coord.slots
        assert "127.0.1.0/24" not in coord._subnets
        assert s2_evm.lower() not in coord._payout_addrs

        # Existing-row index mismatch on 2-slot bounty: s1 already owns idx=0 in ledger -> restore with idx=1 MUST fail without moving!
        offer2_ev = build_bounty_offer(
            sponsor_kp,
            manifest_dig=manifest_digest(m_body),
            manifest_event_id=ev_m.id,
            repo=m_body["repo"],
            revision=m_body["revision"],
            btmh=meta.btmh,
            chain_asset="base/usdc",
            amount_per_epoch="2.00",
            max_slots=2,
            budget="40.00",
            epoch_length_s=3600,
            challenge_deadline_s=30,
            k_blocks=1,
            start_at=start_at + 10,
            end_at=start_at + 10 + 10 * 3600,
            settlement={
                "mode": "evm_escrow_v1",
                "chain_id": 8453,
                "contract": contract,
                "token": token,
                "sponsor_address": sponsor_evm,
                "verifiers": [{"address": v_evm, "nostr_pubkey": verifier_kp.pubkey_hex}],
                "threshold": 1,
                "claim_deadline": start_at + 10 + 10 * 3600 + 3 * 86400,
            },
            created_at=start_at - 50,
        )
        bid2 = verify_bounty_offer(offer2_ev)["bounty_id"]
        acc1_b2 = build_bounty_accept(
            s1_kp,
            bounty_id=bid2,
            sponsor_pubkey=sponsor_kp.pubkey_hex,
            btmh=meta.btmh,
            endpoint="127.0.0.1:6881",
            payout_address=s1_evm,
            chain_asset="base/usdc",
            created_at=start_at + 11,
        )
        c2a = BountyCoordinator(
            sponsor_kp, offer2_ev, meta=meta, manifest_body=m_body, allow_loopback=True, ledger=led
        )
        assert c2a.enrol_seeder(acc1_b2, epoch=0).slot_index == 0
        wrong_idx_ev = build_slot_assignment(
            sponsor_kp,
            bounty_id=bid2,
            seeder_pubkey=s1_kp.pubkey_hex,
            accept_event_id=acc1_b2.id,
            slot_index=1,
            subnet_key="127.0.0.0/24",
            payout_address=s1_evm,
            created_at=start_at + 12,
        )
        c2b = BountyCoordinator(
            sponsor_kp, offer2_ev, meta=meta, manifest_body=m_body, allow_loopback=True, ledger=led
        )
        assert c2b.restore_slot(wrong_idx_ev, acc1_b2, epoch=0) is None
        assert s1_kp.pubkey_hex not in c2b.slots
        assert led.latest_bounty_slot(bid2, s1_kp.pubkey_hex)["slot_index"] == 0  # never moved!

        # 2) Escrow payout pin immutability (live + durable after revocation) & same-address endpoint update allowed
        acc1_swap = build_bounty_accept(
            s1_kp,
            bounty_id=bid,
            sponsor_pubkey=sponsor_kp.pubkey_hex,
            btmh=meta.btmh,
            endpoint="127.0.0.1:6885",
            payout_address=s1_evm_new,
            chain_asset="base/usdc",
            created_at=start_at + 20,
        )
        with pytest.raises(
            SlotError, match="cannot change pinned payout_address on an existing escrow slot"
        ):
            coord.enrol_seeder(acc1_swap, epoch=0)
        assert coord.slots[s1_kp.pubkey_hex].payout_address == s1_evm

        acc1_same_addr_new_ep = build_bounty_accept(
            s1_kp,
            bounty_id=bid,
            sponsor_pubkey=sponsor_kp.pubkey_hex,
            btmh=meta.btmh,
            endpoint="127.0.0.1:6899",
            payout_address=s1_evm,
            chain_asset="base/usdc",
            created_at=start_at + 25,
        )
        updated_sl = coord.enrol_seeder(acc1_same_addr_new_ep, epoch=0)
        assert updated_sl.endpoint == "127.0.0.1:6899" and updated_sl.payout_address == s1_evm

        # 3) Event-id-bound revocation ack: acking assign_ev does NOT ack newer rev_ev, and acking rev_ev does NOT resurrect assign_ev
        assign_ev_id = updated_sl.slot_event.id
        rev_ev = coord.revoke_slot(s1_kp.pubkey_hex, epoch=1, created_at=start_at + 3700)
        led.mark_bounty_slot_published(bid, s1_kp.pubkey_hex, event_id=assign_ev_id)
        unpub = led.list_unpublished_bounty_slots(bid)
        assert len(unpub) == 1 and unpub[0]["slot_event_id"] == rev_ev.id
        led.mark_bounty_slot_published(bid, s1_kp.pubkey_hex, event_id=rev_ev.id)
        assert led.list_unpublished_bounty_slots(bid) == []

        # Durable pin persists after revocation in a fresh coordinator!
        coord_fresh = BountyCoordinator(
            sponsor_kp, offer_ev, meta=meta, manifest_body=m_body, allow_loopback=True, ledger=led
        )
        assert coord_fresh.restore_slot(rev_ev, acc1_same_addr_new_ep, epoch=2) is None
        with pytest.raises(
            SlotError, match="cannot change pinned payout_address on an existing escrow slot"
        ):
            coord_fresh.enrol_seeder(acc1_swap, epoch=2)

    # 4) #34: per-chain fee caps refuse BEFORE signing (never clamp) & overrides work
    async def _check_fee_caps() -> None:
        sign_called = 0
        orig_sign = escrow.sign_eip1559_tx

        def _spy_sign(*args: Any, **kwargs: Any) -> tuple[bytes, str]:
            nonlocal sign_called
            sign_called += 1
            return orig_sign(*args, **kwargs)

        monkeypatch.setattr(escrow, "sign_eip1559_tx", _spy_sign)

        class _FakeRpc:
            def __init__(self, cid: int, gas: int, prio: int, base_fee: int) -> None:
                self._cid, self._gas, self._prio, self._base = cid, gas, prio, base_fee

            async def eth_chain_id(self) -> int:
                return self._cid

            async def eth_get_code(self, _a: str) -> bytes:
                return b"\x60\x00"

            async def eth_call(self, _to: str, _data: bytes, *, sender: str | None = None) -> bytes:
                return b""

            async def eth_get_transaction_count(self, _a: str, _tag: str = "pending") -> int:
                return 0

            async def eth_estimate_gas(self, _tx: dict[str, Any]) -> int:
                return self._gas

            async def eth_max_priority_fee_per_gas(self) -> int:
                return self._prio

            async def eth_get_block_by_number(self, _tag: str) -> dict[str, Any]:
                return {"baseFeePerGas": hex(self._base)}

            async def eth_send_raw_transaction(self, raw_tx: bytes) -> str:
                from shardbee.evm import keccak256

                return "0x" + keccak256(raw_tx).hex()

        # Base (8453): default maxFee=20 gwei, maxPrio=2 gwei, maxGas=1M, maxTx=0.01 ETH
        # Gas limit too high (est 900k * 1.2 = 1.08M > 1M) -> refused before signing!
        with pytest.raises(escrow.EscrowVerificationError, match="gas_limit"):
            await escrow.submit_escrow_tx(
                _FakeRpc(8453, 900_000, 10**9, 10**9),  # type: ignore[arg-type]
                privkey=v_priv,
                expected_chain_id=8453,
                contract=contract,
                calldata=b"\x01\x02\x03\x04",
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
        # Priority fee too high (3 gwei > 2 gwei) -> refused before signing!
        with pytest.raises(escrow.EscrowVerificationError, match="maxPriorityFeePerGas"):
            await escrow.submit_escrow_tx(
                _FakeRpc(8453, 100_000, 3 * 10**9, 10**9),  # type: ignore[arg-type]
                privkey=v_priv,
                expected_chain_id=8453,
                contract=contract,
                calldata=b"\x01\x02\x03\x04",
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
        # Max fee too high (base 15 gwei -> 2*15+1 = 31 gwei > 20 gwei) -> refused before signing!
        with pytest.raises(escrow.EscrowVerificationError, match="maxFeePerGas"):
            await escrow.submit_escrow_tx(
                _FakeRpc(8453, 100_000, 10**9, 15 * 10**9),  # type: ignore[arg-type]
                privkey=v_priv,
                expected_chain_id=8453,
                contract=contract,
                calldata=b"\x01\x02\x03\x04",
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
        # Worst-case total tx fee too high (700k*1.2=840k gas * 15 gwei = 0.0126 ETH > 0.01 ETH) -> refused!
        with pytest.raises(escrow.EscrowVerificationError, match="worst-case tx fee"):
            await escrow.submit_escrow_tx(
                _FakeRpc(8453, 700_000, 10**9, 7 * 10**9),  # type: ignore[arg-type]
                privkey=v_priv,
                expected_chain_id=8453,
                contract=contract,
                calldata=b"\x01\x02\x03\x04",
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
        assert sign_called == 0  # NEVER signed or clamped!

        # Explicit overrides permit signing
        res = await escrow.submit_escrow_tx(
            _FakeRpc(8453, 700_000, 10**9, 7 * 10**9),  # type: ignore[arg-type]
            privkey=v_priv,
            expected_chain_id=8453,
            contract=contract,
            calldata=b"\x01\x02\x03\x04",
            expected_runtime_code_hash=None,
            expected_contract_address=None,
            max_tx_fee_wei=2 * 10**16,
        )
        assert sign_called == 1 and res["tx_hash"].startswith("0x") and len(res["tx_hash"]) == 66

    asyncio.run(_check_fee_caps())

    # 5) M11: SSRFError caught cleanly on escrow status / claim / reclaim + assign-only reconciliation + enroll error logged
    sp_home = tmp_path / "sp_pr6"
    _write_identity(sp_home, sponsor_kp)
    with Store(get_paths(sp_home).db_path) as st:
        st.put_torrent_blob(raw_t, meta.btmh)
        st.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)
        st.upsert_bounty_event(offer_ev, bid)
        st.upsert_bounty_event(acc1, bid)

    # Plain http RPC without --allow-loopback -> clean rc=1 error, no unhandled SSRFError traceback!
    for argv in (
        [
            "--home",
            str(sp_home),
            "escrow",
            "status",
            bid,
            "--no-relays",
            "--rpc-url",
            "http://127.0.0.1:8545",
        ],
        [
            "--home",
            str(sp_home),
            "bounty",
            "claim",
            bid,
            "--no-relays",
            "--address",
            s1_evm,
            "--rpc-url",
            "http://127.0.0.1:8545",
        ],
        [
            "--home",
            str(sp_home),
            "bounty",
            "reclaim",
            bid,
            "--no-relays",
            "--rpc-url",
            "http://127.0.0.1:8545",
        ],
    ):
        _, _, err_s = _run_cli_json(argv, expect_rc=1)
        assert "error:" in err_s and "Traceback" not in err_s

    # Assignment-only escrow sponsor reconciliation + non-silent enroll error logging
    probe_ok = True

    async def _dyn_probe(**kw: Any) -> ProbeResult:
        if probe_ok:
            return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")
        return ProbeResult(False, b"", b"", 0.01, "bt_unreachable")

    monkeypatch.setattr(cli, "probe_bt_reachable", _dyn_probe)
    # Epoch 0: enroll s1 when reachable
    _, r0, _ = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "verify",
            bid,
            "--no-relays",
            "--assign-slots-only",
            "--allow-loopback",
            "--now",
            str(start_at + 10),
        ]
    )
    assert r0["slots"] == 1 and r0["slots_revoked"] == []

    # Swap attempt by s1 logs SlotError to stderr (not silently swallowed!)
    acc1_swap_cli = build_bounty_accept(
        s1_kp,
        bounty_id=bid,
        sponsor_pubkey=sponsor_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=s1_evm_new,
        chain_asset="base/usdc",
        created_at=start_at + 15,
    )
    with Store(get_paths(sp_home).db_path) as st:
        st.upsert_bounty_event(acc1_swap_cli, bid)
    _, _, swap_err = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "verify",
            bid,
            "--no-relays",
            "--assign-slots-only",
            "--allow-loopback",
            "--now",
            str(start_at + 20),
        ]
    )
    assert "cannot change pinned payout_address on an existing escrow slot" in swap_err

    # Missing vouchers alone (no verifier progress!) MUST NOT record misses even when probe fails!
    probe_ok = False
    _, r_no_prog, _ = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "verify",
            bid,
            "--no-relays",
            "--assign-slots-only",
            "--allow-loopback",
            "--now",
            str(start_at + 3650),
        ]
    )
    assert r_no_prog["slots"] == 1 and r_no_prog["slots_revoked"] == []

    # Signed verifier elapsed challenge in epoch 1 + failed direct probe -> 1 miss (still NOT revoked)
    ch_v1 = build_challenge(
        verifier_kp,
        bounty_id=bid,
        btmh=meta.btmh,
        challenge_id="7" * 32,
        epoch=1,
        seeder_pubkey=s1_kp.pubkey_hex,
        nonce="7" * 64,
        issued_at=start_at + 3610,
        deadline_at=start_at + 3620,
        picks=pick_challenge_blocks(meta, m_body, nonce="7" * 64, k=1),
        created_at=start_at + 3610,
    )
    with Store(get_paths(sp_home).db_path) as st:
        st.upsert_bounty_event(ch_v1, bid)
    _, r_m1, _ = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "verify",
            bid,
            "--no-relays",
            "--assign-slots-only",
            "--allow-loopback",
            "--now",
            str(start_at + 3650),
        ]
    )
    assert r_m1["slots"] == 1 and r_m1["slots_revoked"] == []

    # Signed verifier elapsed challenge in epoch 2 + failed direct probe -> 2nd miss -> REVOKED!
    ch_v2 = build_challenge(
        verifier_kp,
        bounty_id=bid,
        btmh=meta.btmh,
        challenge_id="8" * 32,
        epoch=2,
        seeder_pubkey=s1_kp.pubkey_hex,
        nonce="8" * 64,
        issued_at=start_at + 7210,
        deadline_at=start_at + 7220,
        picks=pick_challenge_blocks(meta, m_body, nonce="8" * 64, k=1),
        created_at=start_at + 7210,
    )
    with Store(get_paths(sp_home).db_path) as st:
        st.upsert_bounty_event(ch_v2, bid)
    _, r_m2, _ = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "verify",
            bid,
            "--no-relays",
            "--assign-slots-only",
            "--allow-loopback",
            "--now",
            str(start_at + 7250),
        ]
    )
    assert r_m2["slots"] == 0 and len(r_m2["slots_revoked"]) == 1


def test_bounty_create_managed_default_and_self_managed_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M15 Step 3 (D3) + M14 validation: managed default, --self-managed, --verifier self, custom-flag & eligibility guards."""
    sp_home = tmp_path / "sp_home"
    sp_kp = KeyPair.from_hex("a1" * 32)
    other_kp = KeyPair.from_hex("b2" * 32)
    _write_identity(sp_home, sp_kp)
    _, ev_m, m_body, raw_t, _ = _make_sample_release(tmp_path, sp_kp, repo="org/m14-create")
    ev_refs = build_refs_event(
        sp_kp, "org/m14-create", {"main": m_body["revision"]}, created_at=1_799_999_010
    )

    # Also build a >=4-piece donation-eligible release
    elig_dir = tmp_path / "elig_files"
    elig_dir.mkdir(parents=True, exist_ok=True)
    elig_paths = [
        "config.json",
        "s1.safetensors",
        "s2.safetensors",
        "s3.safetensors",
        "s4.safetensors",
    ]
    for idx, name in enumerate(elig_paths):
        (elig_dir / name).write_bytes(f"elig-shard-{idx}-".encode("ascii") * 64)
    elig_plen = piece_length(sum((elig_dir / p).stat().st_size for p in elig_paths))
    elig_hashed = hash_sources_once(
        [(p.split("/"), lambda fp=elig_dir / p: fp.open("rb")) for p in elig_paths],
        elig_plen,
        compute_sums=True,
    )
    elig_draft = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/m15-eligible",
        "files": [
            {
                "path": p,
                "size": elig_hashed.file_sizes[p],
                "sha256": elig_hashed.file_hashes[p],
                "role": "config" if p.endswith(".json") else "weights",
                "pieces_root": elig_hashed.file_roots[p].hex(),
            }
            for p in elig_paths
        ],
        "license": "Apache-2.0",
        "ext": {},
    }
    elig_rev = derive_native_revision(elig_draft)
    elig_raw_t, _, elig_btih, elig_btmh = finalize_hybrid_torrent(elig_rev, elig_hashed, [])
    elig_body = {
        **elig_draft,
        "revision": elig_rev,
        "torrents": [
            {
                "btih": elig_btih,
                "btmh": elig_btmh,
                "profile": PROFILE_NATIVE,
                "role": "own",
                "file_map": {p: p for p in elig_paths},
            }
        ],
        "torrent_file": make_torrent_file_entry(elig_raw_t),
        "web_seeds": [],
        "trackers": [],
    }
    elig_ev_m = build_manifest_event(sp_kp, elig_body, created_at=1_799_999_020)
    elig_ev_refs = build_refs_event(
        sp_kp, "org/m15-eligible", {"main": elig_rev}, created_at=1_799_999_030
    )

    with Store(get_paths(sp_home).db_path) as st:
        st.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)
        st.upsert_refs(
            ev_refs, {"repo": "org/m14-create", "refs": {"main": m_body["revision"]}, "tags": {}}
        )
        st.upsert_manifest(
            elig_ev_m, elig_body, torrent_verified=True, exact_torrent_bytes=elig_raw_t
        )
        st.upsert_refs(
            elig_ev_refs, {"repo": "org/m15-eligible", "refs": {"main": elig_rev}, "tags": {}}
        )

    sponsor_evm = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    v_key_path = escrow.verifier_key_path(get_paths(sp_home).config_dir)
    assert not v_key_path.exists()

    # 0a. Managed mode (no --verifier, no --self-managed): fails closed until public verifiers configured
    monkeypatch.delenv("SHARDBEE_PUBLIC_VERIFIERS", raising=False)
    monkeypatch.delenv("SHARDBEE_DONATION_PUBLISHER", raising=False)
    monkeypatch.setattr(evm, "PUBLIC_VERIFIERS", ())
    monkeypatch.setattr(evm, "PUBLIC_DONATION_PUBLISHER_NPUB", "")
    with pytest.raises(ValueError, match="not configured"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m15-eligible",
                "--no-relays",
                "--budget",
                "20",
                "--sponsor-address",
                sponsor_evm,
            ]
        )
    assert not v_key_path.exists()

    # Configure test 2-of-3 public verifiers + publisher (anvil test keys)
    pub_kp = KeyPair.from_hex("c3" * 32)
    pv_kps = [KeyPair.from_hex("d4" * 32), KeyPair.from_hex("e5" * 32), KeyPair.from_hex("f6" * 32)]
    pv_addrs = [
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    ]
    monkeypatch.setenv(
        "SHARDBEE_PUBLIC_VERIFIERS",
        ",".join(f"{a}:{k.npub}" for a, k in zip(pv_addrs, pv_kps, strict=True)),
    )
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    # 0b. Managed mode rejects custom-economics flags unless --self-managed or --verifier passed
    for bad_flag, bad_val in (
        ("--amount", "0.50"),
        ("--max-slots", "3"),
        ("--epoch-length", "3600"),
        ("--duration-epochs", "10"),
        ("--start-at", "1800000000"),
        ("--k-blocks", "2"),
    ):
        with pytest.raises(ValueError, match="not allowed in managed mode"):
            cli.main(
                [
                    "--home",
                    str(sp_home),
                    "bounty",
                    "create",
                    f"{sp_kp.npub}/org/m15-eligible",
                    "--no-relays",
                    "--budget",
                    "20",
                    bad_flag,
                    bad_val,
                    "--sponsor-address",
                    sponsor_evm,
                ]
            )

    # 0c. Managed mode rejects release with < 4 challengeable pieces
    with pytest.raises(ValueError, match="not eligible for managed bounties"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--budget",
                "20",
                "--sponsor-address",
                sponsor_evm,
            ]
        )

    # 0d. Managed mode works WITHOUT a local Nostr identity, saves/publishes NOTHING!
    keyless_home = tmp_path / "keyless_home"
    get_paths(keyless_home).ensure_dirs()
    with Store(get_paths(keyless_home).db_path) as st_k:
        st_k.upsert_manifest(
            elig_ev_m, elig_body, torrent_verified=True, exact_torrent_bytes=elig_raw_t
        )
        st_k.upsert_refs(
            elig_ev_refs, {"repo": "org/m15-eligible", "refs": {"main": elig_rev}, "tags": {}}
        )
    assert not get_paths(keyless_home).key_file.exists()
    _, m_out, m_err = _run_cli_json(
        [
            "--home",
            str(keyless_home),
            "bounty",
            "create",
            f"{sp_kp.npub}/org/m15-eligible",
            "--no-relays",
            "--budget",
            "20",
            "--sponsor-address",
            sponsor_evm,
        ]
    )
    assert m_out["managed"] is True
    assert m_out["publication_status"] == "managed_unfunded"
    assert m_out["chain_asset"] == "base/usdc"
    assert m_out["publisher_npub"] == pub_kp.npub
    assert m_out["settlement"]["threshold"] == 2
    assert [v["address"] for v in m_out["settlement"]["verifiers"]] == pv_addrs
    assert m_out["recipe"]["max_slots"] == 2
    assert m_out["recipe"]["duration_epochs"] == 50
    assert m_out["recipe"]["amount_per_epoch"] == "0.2"
    assert m_out["funding"]["approve_calldata"].startswith("0x095ea7b3")
    assert m_out["funding"]["create_bounty_calldata"].startswith("0x")
    assert m_out["bounty_id_bytes32"].startswith("0x") and len(m_out["bounty_id_bytes32"]) == 66
    assert (
        m_out["reclaim_command"]
        == f"shardbee bounty reclaim {m_out['bounty_id_bytes32']} --chain base --rpc-url <RPC_URL>"
    )
    assert m_out["reclaim_calldata"].startswith("0x")
    assert "Nothing saved or published locally" in m_err
    assert not get_paths(keyless_home).key_file.exists()
    assert not escrow.verifier_key_path(get_paths(keyless_home).config_dir).exists()
    with Store(get_paths(keyless_home).db_path) as st_k:
        assert st_k.list_bounty_events(kind=KIND_BOUNTY_OFFER) == []

    # Direct offer-independent reclaim by 0x bytes32 works even without any offer in store
    _, rec_out, _ = _run_cli_json(
        [
            "--home",
            str(keyless_home),
            "bounty",
            "reclaim",
            m_out["bounty_id_bytes32"],
            "--chain",
            "base",
            "--no-relays",
        ]
    )
    assert rec_out["bounty_id_bytes32"] == m_out["bounty_id_bytes32"]
    assert rec_out["calldata"] == m_out["reclaim_calldata"]

    # 1. --escrow flag is removed (rejected by argparse)
    with pytest.raises(SystemExit):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--escrow",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
            ]
        )

    # 2. --threshold 2 with --self-managed (or --verifier self) errors BEFORE any verifier key is created
    with pytest.raises(ValueError, match="--threshold > 1"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
                "--threshold",
                "2",
            ]
        )
    assert not v_key_path.exists()

    # 3. Chain-prefix conflicts and unsupported legacy rails rejected before key creation
    with pytest.raises(ValueError, match="conflicting --chain"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--chain",
                "base",
                "--asset",
                "polygon/usdc",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
            ]
        )
    for bad_asset in ("sol/usdc", "bep20/usdt"):
        with pytest.raises(ValueError, match="not supported by on-chain escrow"):
            cli.main(
                [
                    "--home",
                    str(sp_home),
                    "bounty",
                    "create",
                    f"{sp_kp.npub}/org/m14-create",
                    "--no-relays",
                    "--self-managed",
                    "--asset",
                    bad_asset,
                    "--amount",
                    "0.50",
                    "--budget",
                    "120",
                    "--sponsor-address",
                    sponsor_evm,
                ]
            )
    assert not v_key_path.exists()

    # 4. Non-canonical --contract and mainnet --token rejected; claim_deadline > now + 730d rejected
    with pytest.raises(ValueError, match="non-canonical"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
                "--contract",
                "0x1111111111111111111111111111111111111111",
            ]
        )
    with pytest.raises(ValueError, match="anvil"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
                "--token",
                "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            ]
        )
    with pytest.raises(ValueError, match="claim window"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
                "--claim-grace-days",
                "735",
            ]
        )
    assert not v_key_path.exists()

    # 5. Split d: multiple bare --verifier 0x... gives a clear error asking for distinct :npub bindings
    with pytest.raises(ValueError, match="distinct 0x\\.\\.\\.:<npub>"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
                "--verifier",
                "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
                "--verifier",
                "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
            ]
        )
    assert not v_key_path.exists()

    # 5b. Offer build/validation failure (e.g. bad --deadline) must NOT create verifier_evm.key
    with pytest.raises(BountyEventError, match="challenge_deadline_s"):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--deadline",
                "999",
                "--sponsor-address",
                sponsor_evm,
            ]
        )
    assert not v_key_path.exists()

    # 6. --verifier self: targets canonical 0xadba... on Base USDC, auto-generates 0600 verifier_evm.key
    _, c1, err1 = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "create",
            f"{sp_kp.npub}/org/m14-create",
            "--no-relays",
            "--verifier",
            "self",
            "--amount",
            "0.50",
            "--budget",
            "120",
            "--sponsor-address",
            sponsor_evm,
        ]
    )
    assert c1["managed"] is False
    assert c1["chain_asset"] == "base/usdc"
    assert c1["settlement"]["chain_id"] == 8453
    assert c1["settlement"]["contract"] == evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS
    assert c1["settlement"]["token"] == evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    assert c1["settlement"]["threshold"] == 1
    assert c1["default_verifier_used"] is True
    assert c1["verifier_key_generated"] is True
    assert c1["verifier_key_path"] == str(v_key_path)
    assert c1["verifier_address"] == c1["settlement"]["verifiers"][0]["address"]
    assert c1["settlement"]["verifiers"][0]["nostr_pubkey"] == sp_kp.pubkey_hex
    assert v_key_path.is_file()
    assert stat.S_IMODE(os.stat(v_key_path).st_mode) == 0o600
    assert "bounty verify" in c1["verifier_reminder"]
    assert "escrow keygen --force" in c1["verifier_reminder"]
    assert "bountyIdOf" in c1["funding_wallet_warning"]
    assert "default_verifier_used=true" in err1
    assert "verifier_key_generated=true" in err1
    assert "bounty verify" in err1
    assert "escrow keygen --force" in err1
    assert "bountyIdOf" in err1

    # 7. Second create with --self-managed --asset polygon/usdc infers Polygon (137) and reuses existing key
    first_key_bytes = v_key_path.read_bytes()
    _, c2, err2 = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "create",
            f"{sp_kp.npub}/org/m14-create",
            "--no-relays",
            "--self-managed",
            "--asset",
            "polygon/usdc",
            "--amount",
            "0.50",
            "--budget",
            "120",
            "--sponsor-address",
            sponsor_evm,
        ]
    )
    assert c2["chain_asset"] == "polygon/usdc"
    assert c2["settlement"]["chain_id"] == 137
    assert c2["settlement"]["contract"] == evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS
    assert c2["settlement"]["token"] == evm.EVM_ESCROW_CHAINS[137].tokens["USDC"].address
    assert c2["default_verifier_used"] is True
    assert c2["verifier_key_generated"] is False
    assert c2["verifier_address"] == c1["verifier_address"]
    assert v_key_path.read_bytes() == first_key_bytes
    assert "verifier_key_generated=false" in err2

    # 8. Explicit --verifier with distinct :npub succeeds with default_verifier_used=False
    _, c3, _ = _run_cli_json(
        [
            "--home",
            str(sp_home),
            "bounty",
            "create",
            f"{sp_kp.npub}/org/m14-create",
            "--no-relays",
            "--amount",
            "0.50",
            "--budget",
            "120",
            "--sponsor-address",
            sponsor_evm,
            "--verifier",
            f"0x70997970C51812dc3A010C7d01b50e0d17dc79C8:{sp_kp.npub}",
            "--verifier",
            f"0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC:{other_kp.npub}",
            "--threshold",
            "2",
        ]
    )
    assert c3["default_verifier_used"] is False
    assert c3["verifier_key_generated"] is False
    assert c3["verifier_key_path"] is None
    assert c3["verifier_address"] is None
    assert "verifier_reminder" not in c3

    # 9. Corrupt verifier_evm.key raises error and is NEVER overwritten
    corrupt_bytes = b"not-a-valid-hex-private-key\n"
    v_key_path.write_bytes(corrupt_bytes)
    with pytest.raises(ValueError):
        cli.main(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/m14-create",
                "--no-relays",
                "--self-managed",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                sponsor_evm,
            ]
        )
    assert v_key_path.read_bytes() == corrupt_bytes


@pytest.mark.timeout(120)
def test_cli_escrow_base_mainnet_acceptance_on_anvil_8453(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M14 Step 3 acceptance: anvil --chain-id 8453 with canonical 0xadba... + Base USDC + real CLI flow."""
    import sys
    import time

    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.daemon import Daemon, DaemonConfig
    from shardbee.seeding import SeedingConfig

    # Standard Arachnid CREATE2 deterministic deployer runtime bytecode (fallback if anvil lacks it)
    create2_proxy_runtime = (
        "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234"
        "f58015156039578182fd5b8082525050506014600cf3"
    )
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    _, usdc_deployed = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    proc, rpc_url = _start_anvil(chain_id=8453)
    try:
        sponsor_pk, sponsor_evm = ANVIL_ACCOUNTS[0]
        seeder_pk, seeder_evm = ANVIL_ACCOUNTS[1]

        async def _setup_base_8453() -> int:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc, expected_chain_id=8453)

            # 1. Ensure CREATE2 proxy exists at 0x4e59... and deploy ShardBeeEscrow to canonical 0xadba...
            proxy_code = await rpc.eth_get_code(evm.CREATE2_PROXY)
            if not proxy_code:
                await rpc.call("anvil_setCode", [evm.CREATE2_PROXY, create2_proxy_runtime])
            deploy_salt = evm.keccak256(b"ShardBeeEscrow:v1")
            nonce = await rpc.eth_get_transaction_count(sponsor_evm, "pending")
            raw_tx, _ = escrow.sign_eip1559_tx(
                privkey=sponsor_pk,
                chain_id=8453,
                nonce=nonce,
                max_priority_fee_per_gas=1_000_000_000,
                max_fee_per_gas=50_000_000_000,
                gas_limit=3_000_000,
                to=evm.CREATE2_PROXY,
                value=0,
                data=deploy_salt + escrow_creation,
            )
            txh = await rpc.eth_send_raw_transaction(raw_tx)
            rcpt = await rpc.wait_for_receipt(txh, timeout=15.0)
            assert int(rcpt["status"], 16) == 1
            deployed_code = await rpc.eth_get_code(canonical_contract)
            assert deployed_code == escrow_deployed
            assert evm.keccak256_hex(deployed_code) == evm.SHARDBEE_ESCROW_RUNTIME_CODE_HASH

            # 2. Install MockERC20 at Base USDC address, initialize storage-backed decimals=6 (slot 2), mint
            await rpc.call("anvil_setCode", [base_usdc, "0x" + usdc_deployed.hex()])
            await rpc.call(
                "anvil_setStorageAt",
                [
                    base_usdc,
                    "0x" + (2).to_bytes(32, "big").hex(),
                    "0x" + (6).to_bytes(32, "big").hex(),
                ],
            )
            assert await rpc.get_token_decimals(base_usdc) == 6
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=SEL_MINT
                + evm.encode_address(sponsor_evm)
                + evm.encode_uint256(20_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
            assert await rpc.get_token_balance(base_usdc, sponsor_evm) == 20_000_000
            blk = await rpc.eth_get_block_by_number("latest")
            return int(blk["timestamp"], 16)

        chain_now = asyncio.run(_setup_base_8453())

        sp_home = tmp_path / "sp_home"
        seeder_home = tmp_path / "seeder_home"
        sp_kp = KeyPair.from_hex("d1" * 32)
        seeder_kp = KeyPair.from_hex("d2" * 32)
        _write_identity(sp_home, sp_kp)
        _write_identity(seeder_home, seeder_kp)

        data_dir, ev_m, m_body, raw_t, meta = _make_sample_release(
            tmp_path, sp_kp, repo="org/base-e2e"
        )
        ev_refs = build_refs_event(
            sp_kp, "org/base-e2e", {"main": m_body["revision"]}, created_at=chain_now - 20
        )
        with Store(get_paths(sp_home).db_path) as sp_st:
            sp_st.put_torrent_blob(raw_t, meta.btmh)
            sp_st.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)
            sp_st.upsert_refs(
                ev_refs,
                {"repo": "org/base-e2e", "refs": {"main": m_body["revision"]}, "tags": {}},
            )

        # 3. CLI: self-managed `bounty create` with --verifier self on Base USDC
        start_at = min(chain_now, int(time.time())) - 10
        _, created, create_err = _run_cli_json(
            [
                "--home",
                str(sp_home),
                "bounty",
                "create",
                f"{sp_kp.npub}/org/base-e2e",
                "--no-relays",
                "--verifier",
                "self",
                "--amount",
                "5.00",
                "--budget",
                "10.00",
                "--max-slots",
                "1",
                "--duration-epochs",
                "2",
                "--epoch-length",
                "3600",
                "--k-blocks",
                "1",
                "--start-at",
                str(start_at),
                "--claim-grace-days",
                "3",
                "--sponsor-address",
                sponsor_evm,
            ]
        )
        assert created["chain_asset"] == "base/usdc"
        assert created["settlement"]["chain_id"] == 8453
        assert created["settlement"]["contract"] == canonical_contract
        assert created["settlement"]["token"] == base_usdc
        assert created["default_verifier_used"] is True
        assert created["verifier_key_generated"] is True
        assert "bounty verify" in create_err
        bid = created["bounty_id"]
        verifier_addr = created["verifier_address"]

        async def _run_e2e() -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            # 4. Fund on-chain using the exact approve + createBounty calldata from `bounty create`
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=bytes.fromhex(created["funding"]["approve_calldata"][2:]),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=8453,
                contract=canonical_contract,
                calldata=bytes.fromhex(created["funding"]["create_bounty_calldata"][2:]),
                wait=True,
            )
            assert await rpc.get_token_balance(base_usdc, sponsor_evm) == 10_000_000

            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(ev_m)
                    await rp.publish(ev_refs)

                # 5. CLI: `bounty publish --rpc-url`
                _, pub_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(sp_home),
                        "bounty",
                        "publish",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                    ],
                )
                assert pub_res["published"] and not pub_res["pending"]

                # 6. Start real seeder Daemon seeding the release, then CLI `bounty enroll --rpc-url`
                seeder_paths = get_paths(seeder_home)
                d_cfg = DaemonConfig(
                    paths=seeder_paths,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    seeding=SeedingConfig(seed_enabled=True, min_free_bytes=0),
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                async with Daemon(d_cfg) as d_seeder:
                    seed_root = tmp_path / "seeder_files"
                    (seed_root / meta.name).mkdir(parents=True, exist_ok=True)
                    for f_ent in m_body["files"]:
                        rel_p = str(f_ent["path"])
                        dst = seed_root / meta.name / rel_p
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_bytes((data_dir / rel_p).read_bytes())
                    key, _, _ = await d_seeder.ensure_torrent(
                        sp_kp.pubkey_hex,
                        "org/base-e2e",
                        m_body,
                        torrent_bytes=raw_t,
                        save_path=seed_root,
                        pin=False,
                    )
                    await d_seeder.engine.wait_complete(key, timeout=15.0)
                    d_seeder.store.upsert_manifest(
                        ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t
                    )

                    seeder_ep = f"127.0.0.1:{d_seeder.engine.listen_port}"
                    _, enrol_res, _ = await asyncio.to_thread(
                        _run_cli_json,
                        [
                            "--home",
                            str(seeder_home),
                            "bounty",
                            "enroll",
                            bid,
                            "--endpoint",
                            seeder_ep,
                            "--payout-address",
                            seeder_evm,
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                            "--rpc-url",
                            rpc_url,
                        ],
                    )
                    assert enrol_res["pinned"] is True
                    assert enrol_res["escrow_verified_onchain"] is True

                    # 7. Real CLI `bounty serve --watch` + ONE sponsor `bounty verify` (self-verifier) -> REAL 33013 voucher!
                    src_dir = str(Path(__file__).resolve().parents[1] / "src")
                    serve_env = {
                        "HOME": os.environ.get("HOME", str(tmp_path)),
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "PYTHONPATH": src_dir,
                        "PYTHONDONTWRITEBYTECODE": "1",
                        "SHARDBEE_NO_DEFAULT_RELAYS": "1",
                    }
                    serve_proc = await asyncio.create_subprocess_exec(
                        sys.executable,
                        "-m",
                        "shardbee.cli",
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "serve",
                        bid,
                        "--watch",
                        "--poll-interval",
                        "0.1",
                        "--max-seconds",
                        "25",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        env=serve_env,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    try:
                        await asyncio.sleep(0.4)
                        _, ver_res, _ = await asyncio.to_thread(
                            _run_cli_json,
                            [
                                "--home",
                                str(sp_home),
                                "bounty",
                                "verify",
                                bid,
                                "--relay",
                                relay.url,
                                "--allow-loopback",
                                "--wait-s",
                                "15",
                                "--jitter-s",
                                "0",
                            ],
                        )
                    finally:
                        serve_proc.terminate()
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(serve_proc.wait(), timeout=5.0)
                        if serve_proc.returncode is None:
                            serve_proc.kill()
                            await asyncio.wait_for(serve_proc.wait(), timeout=5.0)

                assert ver_res["mode"] == "evm_escrow_v1"
                assert ver_res["slots"] == 1
                assert len(ver_res["vouchers"]) == 1
                assert ver_res["vouchers_published"] and not ver_res["vouchers_pending"]
                v0 = ver_res["vouchers"][0]
                assert v0["verifier"] == verifier_addr
                assert v0["seeder"] == seeder_evm
                assert int(v0["cumulative_amount"]) == 5_000_000

                # Verify the REAL 33013 voucher event is on the relay
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    relay_vouchers = await rp.query(
                        [{"kinds": [KIND_BOUNTY_VOUCHER], "#t": [f"bounty:{bid}"]}]
                    )
                assert len(relay_vouchers) == 1
                checked_v = verify_bounty_voucher(
                    relay_vouchers[0],
                    expected_pubkey=sp_kp.pubkey_hex,
                    offer=created,
                    sponsor_pubkey=sp_kp.pubkey_hex,
                )
                assert int(checked_v["cumulative_amount"]) == 5_000_000

                # 8. CLI: `bounty claim --private-key-env --wait` -> assert seeder USDC balance increased!
                assert await rpc.get_token_balance(base_usdc, seeder_evm) == 0
                monkeypatch.setenv("SHARDBEE_M14_SEEDER_PK", seeder_pk)
                _, cl_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "claim",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                        "--private-key-env",
                        "SHARDBEE_M14_SEEDER_PK",
                        "--wait",
                    ],
                )
                assert cl_res["tx"]["status"] == 1
                assert await rpc.get_token_balance(base_usdc, seeder_evm) == 5_000_000

                # 9. Advance anvil time past claim_deadline -> CLI `bounty reclaim --private-key-env --wait`
                advance_s = int(created["settlement"]["claim_deadline"]) - chain_now + 60
                await rpc.call("evm_increaseTime", [advance_s])
                await rpc.call("evm_mine", [])
                monkeypatch.setenv("SHARDBEE_M14_SPONSOR_PK", sponsor_pk)
                _, rec_res, _ = await asyncio.to_thread(
                    _run_cli_json,
                    [
                        "--home",
                        str(sp_home),
                        "bounty",
                        "reclaim",
                        bid,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                        "--rpc-url",
                        rpc_url,
                        "--private-key-env",
                        "SHARDBEE_M14_SPONSOR_PK",
                        "--wait",
                    ],
                )
                assert rec_res["tx"]["status"] == 1
                assert await rpc.get_token_balance(base_usdc, sponsor_evm) == 15_000_000

                # 10. Ingest the published offer into a live CatalogIndexer and assert escrow object!
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    offer_evs = await rp.query([{"kinds": [KIND_BOUNTY_OFFER], "#d": [bid]}])
                assert len(offer_evs) == 1
                with Store(tmp_path / "catalog.sqlite3") as cat_st:
                    idx = CatalogIndexer(
                        cat_st,
                        CatalogConfig(mode="live", relays=(relay.url,), allow_loopback=True),
                    )
                    rep = idx.ingest_events([ev_m, ev_refs, offer_evs[0]], now=start_at + 60)
                    assert rep.accepted >= 1
                    cat_item = idx.get_bounty_detail(bid)
                    assert cat_item is not None
                    assert cat_item["settlement_mode"] == "evm_escrow_v1"
                    esc_cat = cat_item["escrow"]
                    assert esc_cat is not None
                    assert esc_cat["chain_id"] == 8453
                    assert esc_cat["chain_name"] == "Base"
                    assert esc_cat["contract"] == canonical_contract
                    assert esc_cat["contract_explorer_url"] == (
                        f"https://basescan.org/address/{canonical_contract}"
                    )
                    assert esc_cat["token"] == base_usdc
                    assert esc_cat["testnet"] is False
                    assert esc_cat["threshold"] == 1
                    assert esc_cat["verifier_count"] == 1
                    assert esc_cat["quorum"] == "1 of 1 verifiers"
                    assert esc_cat["sponsor_is_verifier"] is True
                    assert esc_cat["claim_deadline"] == int(created["settlement"]["claim_deadline"])
                    assert (
                        cat_item["claim_command"]
                        == f"shardbee bounty claim {bid} --rpc-url <your-rpc-url>"
                    )

        asyncio.run(_run_e2e())
    finally:
        proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_step4_cli_and_daemon_refuse_legacy_and_non_canonical_offers(tmp_path: Path) -> None:
    """M14 Step 4 (D6, D7): _require_offer refuses legacy & non-canonical offers consistently across commands."""
    import time

    from shardbee.daemon import Daemon, DaemonConfig

    home = tmp_path / "step4_home"
    kp = KeyPair.from_hex("e1" * 32)
    _write_identity(home, kp)
    _, ev_m, m_body, _raw_t, meta = _make_sample_release(tmp_path, kp, repo="org/step4-m")
    now = int(time.time())

    # 1. Legacy off-chain offer
    leg_ev = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m_body),
        btmh=meta.btmh,
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now - 60,
        end_at=now + 7200,
        repo="org/step4-m",
        manifest_event_id=ev_m.id,
        created_at=now - 60,
    )
    leg_bid = verify_bounty_offer(leg_ev)["bounty_id"]
    leg_acc = build_bounty_accept(
        kp,
        bounty_id=leg_bid,
        sponsor_pubkey=kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6881",
        payout_address="0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        chain_asset="polygon/usdc",
        created_at=now - 50,
    )

    # 2. Non-canonical contract on Base mainnet (chain 8453)
    noncanon_ev = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m_body),
        btmh=meta.btmh,
        revision=m_body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="1.00",
        max_slots=1,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now - 60,
        end_at=now + 7200,
        repo="org/step4-m",
        manifest_event_id=ev_m.id,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": "0x1111111111111111111111111111111111111111",
            "token": evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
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
        created_at=now - 55,
    )
    noncanon_bid = verify_bounty_offer(noncanon_ev)["bounty_id"]

    # 3. Valid canonical Base mainnet escrow offer
    good_ev = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m_body),
        btmh=meta.btmh,
        revision=m_body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="1.00",
        max_slots=1,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now - 60,
        end_at=now + 7200,
        repo="org/step4-m",
        manifest_event_id=ev_m.id,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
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
        created_at=now - 50,
    )
    good_bid = verify_bounty_offer(good_ev)["bounty_id"]

    paths = get_paths(home)
    with Store(paths.db_path) as st:
        st.upsert_bounty_event(leg_ev, leg_bid)
        st.upsert_bounty_event(leg_acc, leg_bid)
        st.upsert_bounty_event(noncanon_ev, noncanon_bid)
        st.upsert_bounty_event(good_ev, good_bid)

    # Every CLI command refuses the legacy offer with the EXACT same clear message
    legacy_cmds = [
        [
            "escrow",
            "status",
            leg_bid,
            "--no-relays",
            "--rpc-url",
            "http://127.0.0.1:1",
            "--allow-loopback",
        ],
        ["bounty", "publish", leg_bid, "--relay", "ws://127.0.0.1:1", "--allow-loopback"],
        [
            "bounty",
            "publish",
            leg_bid,
            "--event-id",
            leg_acc.id,
            "--relay",
            "ws://127.0.0.1:1",
            "--allow-loopback",
        ],
        [
            "bounty",
            "enroll",
            leg_bid,
            "--no-relays",
            "--endpoint",
            "127.0.0.1:6881",
            "--payout-address",
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        ],
        ["bounty", "serve", leg_bid, "--no-relays"],
        ["bounty", "verify", leg_bid, "--no-relays"],
        ["bounty", "vouchers", leg_bid, "--no-relays"],
        ["bounty", "claim", leg_bid, "--no-relays"],
        ["bounty", "reclaim", leg_bid, "--no-relays"],
        ["bounty", "status", leg_bid, "--no-relays"],
    ]
    seen_leg_msgs: set[str] = set()
    for sub_argv in legacy_cmds:
        with pytest.raises(ValueError, match="legacy off-chain settlement") as ei:
            cli.main(["--home", str(home), *sub_argv])
        seen_leg_msgs.add(str(ei.value))
    assert len(seen_leg_msgs) == 1

    # Non-canonical contract on public chain 8453 is ALSO refused offline across commands (incl. claim/reclaim calldata!)
    noncanon_cmds = [
        [
            "escrow",
            "status",
            noncanon_bid,
            "--no-relays",
            "--rpc-url",
            "http://127.0.0.1:1",
            "--allow-loopback",
        ],
        ["bounty", "publish", noncanon_bid, "--relay", "ws://127.0.0.1:1", "--allow-loopback"],
        [
            "bounty",
            "enroll",
            noncanon_bid,
            "--no-relays",
            "--endpoint",
            "127.0.0.1:6881",
            "--payout-address",
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        ],
        ["bounty", "serve", noncanon_bid, "--no-relays"],
        ["bounty", "verify", noncanon_bid, "--no-relays"],
        ["bounty", "vouchers", noncanon_bid, "--no-relays"],
        ["bounty", "claim", noncanon_bid, "--no-relays"],
        ["bounty", "reclaim", noncanon_bid, "--no-relays"],
        ["bounty", "status", noncanon_bid, "--no-relays"],
    ]
    seen_nc_msgs: set[str] = set()
    for sub_argv in noncanon_cmds:
        with pytest.raises(ValueError, match="non-canonical escrow contract") as ei:
            cli.main(["--home", str(home), *sub_argv])
        seen_nc_msgs.add(str(ei.value))
    assert len(seen_nc_msgs) == 1

    # `bounty list` filters out both legacy and non-canonical offers, returning only canonical escrow
    _, listed, _ = _run_cli_json(["--home", str(home), "bounty", "list", "--no-relays"])
    assert [o["bounty_id"] for o in listed] == [good_bid]

    # `bounty status` succeeds on canonical escrow offer without stale attestations field
    _, st_out, _ = _run_cli_json(["--home", str(home), "bounty", "status", good_bid, "--no-relays"])
    assert st_out["offer"]["bounty_id"] == good_bid
    assert "attestations" not in st_out

    # `bounty reclaim` offline clearly says prepared calldata
    _, rec_off, rec_err = _run_cli_json(
        ["--home", str(home), "bounty", "reclaim", good_bid, "--no-relays"]
    )
    assert rec_off["action"] == "prepared_calldata"
    assert "prepared calldata" in rec_off["status_message"]
    assert "prepared calldata" in rec_err

    # Daemon bounties snapshot & enrollment endpoint filter/reject legacy & non-canonical offers
    from shardbee.daemon import ControlClient

    async def _check_daemon() -> None:
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            relays=(),
            emit_notice=False,
        )
        async with Daemon(cfg) as d:
            snap = await d._bounties_view()
            assert [o["bounty_id"] for o in snap["offers"]] == [good_bid]
            cc = ControlClient.from_paths(paths)
            st_leg, body_leg = await asyncio.to_thread(
                cc.call,
                "POST",
                "/v1/bounties/enrol",
                {
                    "bounty_id": leg_bid,
                    "btmh": meta.btmh,
                    "pubkey": kp.pubkey_hex,
                    "end_at": now + 7200,
                },
                check=False,
            )
            assert st_leg == 409 and "legacy off-chain settlement" in body_leg["error"]
            st_nc, body_nc = await asyncio.to_thread(
                cc.call,
                "POST",
                "/v1/bounties/enrol",
                {
                    "bounty_id": noncanon_bid,
                    "btmh": meta.btmh,
                    "pubkey": kp.pubkey_hex,
                    "end_at": now + 7200,
                },
                check=False,
            )
            assert st_nc == 409 and "non-canonical escrow contract" in body_nc["error"]

    asyncio.run(_check_daemon())


@pytest.mark.timeout(30)
def test_scheduled_escrow_offers_monotonic_wall_clock_timestamps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ported DD3: same --start-at offers stay distinct & future --start-at keeps wall-clock created_at."""
    import time

    from shardbee.bounty.probe import ProbeResult

    async def _ok_reach(**kw: Any) -> ProbeResult:
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr(cli, "probe_bt_reachable", _ok_reach)
    home = tmp_path / "sched_home"
    sponsor = KeyPair.from_hex("c1" * 32)
    seeder = KeyPair.from_hex("c2" * 32)
    _write_identity(home, sponsor)
    paths = get_paths(home)

    releases: list[tuple[str, str, str]] = []
    for idx in (1, 2, 3):
        repo = f"sched/m{idx}"
        _, ev_m, m_body, raw_t, meta = _make_sample_release(
            tmp_path / f"r{idx}", sponsor, repo=repo
        )
        with Store(paths.db_path) as st:
            st.upsert_manifest(ev_m, m_body, torrent_verified=True, exact_torrent_bytes=raw_t)
        releases.append((repo, m_body["revision"], meta.btmh))

    now_s = int(time.time())
    shared_start = now_s - 100
    future_start = now_s + 86400 * 7
    sponsor_evm = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

    bids: list[str] = []
    for (repo, rev, _), s_at in zip(
        releases, (shared_start, shared_start, future_start), strict=True
    ):
        _, out_c, _ = _run_cli_json(
            [
                "--home",
                str(home),
                "bounty",
                "create",
                f"{sponsor.npub}/{repo}",
                "--revision",
                rev,
                "--no-relays",
                "--self-managed",
                "--amount",
                "1.00",
                "--budget",
                "20.00",
                "--max-slots",
                "2",
                "--duration-epochs",
                "10",
                "--epoch-length",
                "3600",
                "--k-blocks",
                "1",
                "--start-at",
                str(s_at),
                "--sponsor-address",
                sponsor_evm,
            ]
        )
        bids.append(out_c["bounty_id"])

    assert len(set(bids)) == 3
    with Store(paths.db_path) as st:
        off_evs = st.list_bounty_events(kind=KIND_BOUNTY_OFFER)
    assert len(off_evs) == 3
    ts_list = sorted(e.created_at for e in off_evs)
    assert len(set(ts_list)) == 3
    assert max(ts_list) <= int(time.time()) + 60

    async def _verify_first() -> None:
        async with FakeRelay() as relay:
            acc = build_bounty_accept(
                seeder,
                bounty_id=bids[0],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=releases[0][2],
                endpoint="127.0.0.1:6881",
                payout_address=seeder_evm,
                chain_asset="base/usdc",
            )
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(acc)
            _, out_v, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(home),
                    "bounty",
                    "verify",
                    bids[0],
                    "--epoch",
                    "0",
                    "--now",
                    str(shared_start + 50),
                    "--issue-only",
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert len(out_v["challenges_issued"]) == 1

    asyncio.run(_verify_first())


@pytest.mark.timeout(25)
def test_bounty_status_scoped_on_busy_relay_escrow(tmp_path: Path) -> None:
    """Ported DD4: bounty status from a fresh home finds escrow offer + slot on a cap-100 busy relay."""
    from shardbee.bounty import build_slot_assignment

    sponsor, other, seeder = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    t0 = 1_800_000_000
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    offer = build_bounty_offer(
        sponsor,
        manifest_dig="1" * 64,
        btmh="2" * 64,
        revision="a" * 40,
        chain_asset="base/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [{"address": seeder_evm, "nostr_pubkey": sponsor.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": t0 + 7200 + 14 * 86_400,
        },
        created_at=t0,
    )
    bid = verify_bounty_offer(offer)["bounty_id"]
    slot = build_slot_assignment(
        sponsor,
        bounty_id=bid,
        seeder_pubkey=seeder.pubkey_hex,
        accept_event_id="3" * 64,
        slot_index=0,
        subnet_key="198.51.100.0/24",
        payout_address=seeder_evm,
        created_at=t0 + 5,
    )
    noise = [
        build_slot_assignment(
            sponsor if i % 2 == 0 else other,
            bounty_id="other-busy-bounty",
            seeder_pubkey=KeyPair.generate().pubkey_hex,
            accept_event_id=f"{i + 1:064x}",
            slot_index=0,
            subnet_key="203.0.113.0/24",
            payout_address=seeder_evm,
            created_at=t0 + 100 + i,
        )
        for i in range(105)
    ]

    async def _run() -> None:
        async with FakeRelay(max_events_per_req=100) as relay:
            for ev in (offer, slot, *noise):
                relay.inject_event(ev)
            _, out, _ = await asyncio.to_thread(
                _run_cli_json,
                [
                    "--home",
                    str(tmp_path / "dd4_fresh"),
                    "bounty",
                    "status",
                    bid,
                    "--sponsor",
                    sponsor.pubkey_hex,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert out["offer"]["bounty_id"] == bid
            assert len(out["slots"]) == 1

    asyncio.run(_run())


def test_p4_managed_bounty_create_requires_catalog_hosted_non_inline_torrent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P4: managed CLI refuses non-inline releases absent from catalog (even if local), succeeds when catalog serves SHA256-matching torrent."""
    import hashlib
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    sp_kp = KeyPair.from_hex("c1" * 32)
    pub_kp = KeyPair.from_hex("c2" * 32)
    pv_kps = [KeyPair.from_hex("d1" * 32), KeyPair.from_hex("d2" * 32), KeyPair.from_hex("d3" * 32)]
    pv_addrs = [
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    ]
    monkeypatch.setenv(
        "SHARDBEE_PUBLIC_VERIFIERS",
        ",".join(f"{a}:{k.npub}" for a, k in zip(pv_addrs, pv_kps, strict=True)),
    )
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    model_dir = tmp_path / "p4_model"
    model_dir.mkdir()
    paths = ["config.json", "s1.safetensors", "s2.safetensors", "s3.safetensors", "s4.safetensors"]
    for idx, name in enumerate(paths):
        (model_dir / name).write_bytes(f"p4-shard-{idx}-".encode("ascii") * 64)
    plen = piece_length(sum((model_dir / fp).stat().st_size for fp in paths))
    hashed = hash_sources_once(
        [(fp.split("/"), lambda p_f=model_dir / fp: p_f.open("rb")) for fp in paths],
        plen,
        compute_sums=True,
    )
    draft: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/p4-non-inline",
        "files": [
            {
                "path": fp,
                "size": hashed.file_sizes[fp],
                "sha256": hashed.file_hashes[fp],
                "role": "config" if fp.endswith(".json") else "weights",
                "pieces_root": hashed.file_roots[fp].hex(),
            }
            for fp in paths
        ],
        "license": "Apache-2.0",
        "ext": {},
    }
    rev = derive_native_revision(draft)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, [])
    exp_sha = hashlib.sha256(raw_t).hexdigest()
    # Non-inline manifest: torrent_file has sha256/size/url only (no inline b64)
    body = {
        **draft,
        "revision": rev,
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": PROFILE_NATIVE,
                "role": "own",
                "file_map": {fp: fp for fp in paths},
            }
        ],
        "torrent_file": {"sha256": exp_sha, "size": len(raw_t), "url": ""},
        "web_seeds": [],
        "trackers": [],
    }
    ev_m = build_manifest_event(sp_kp, body, created_at=1_799_999_020)
    ev_refs = build_refs_event(sp_kp, "org/p4-non-inline", {"main": rev}, created_at=1_799_999_030)

    home = tmp_path / "p4_home"
    p = get_paths(home)
    p.ensure_dirs()
    # Sponsor DOES have the torrent locally in Store + torrents_dir — managed mode must still require catalog confirmation!
    (p.torrents_dir / f"{exp_sha}.torrent").write_bytes(raw_t)
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True, exact_torrent_bytes=raw_t)
        st.upsert_refs(ev_refs, {"repo": "org/p4-non-inline", "refs": {"main": rev}, "tags": {}})

    serve_mode = {"mode": "404"}
    expected_path = f"/api/v1/models/{sp_kp.npub}/org/p4-non-inline/release.torrent?rev={rev}"

    class _CatalogHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != expected_path or serve_mode["mode"] == "404":
                self.send_response(404)
                self.end_headers()
                return
            payload = raw_t if serve_mode["mode"] == "ok" else b"corrupt-torrent"
            self.send_response(200)
            self.send_header("Content-Type", "application/x-bittorrent")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _CatalogHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base_argv = [
            "--home",
            str(home),
            "bounty",
            "create",
            f"{sp_kp.npub}/org/p4-non-inline",
            "--no-relays",
            "--allow-loopback",
            "--catalog-url",
            f"http://127.0.0.1:{port}",
            "--budget",
            "20",
            "--sponsor-address",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        ]
        # 1. Catalog 404 -> refuse managed mode (suggest --self-managed)
        with pytest.raises(ValueError, match="--self-managed"):
            cli.main(base_argv)

        # 2. Catalog serves wrong SHA256 bytes -> refuse managed mode
        serve_mode["mode"] = "corrupt"
        with pytest.raises(ValueError, match="--self-managed"):
            cli.main(base_argv)

        # 3. Catalog serves SHA256-matching torrent -> managed mode succeeds
        serve_mode["mode"] = "ok"
        _, out, _ = _run_cli_json(base_argv)
        assert out["managed"] is True
        assert out["publication_status"] == "managed_unfunded"
        assert out["funding"]["create_bounty_calldata"].startswith("0x")
        assert len(out["bounty_id_bytes32"]) == 66
    finally:
        srv.shutdown()
        srv.server_close()
