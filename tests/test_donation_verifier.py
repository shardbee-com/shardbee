"""Tests for M15 Step 5: 2-of-3 public verifier service (`shardbee-donations verify`)."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from shardbee import evm, safety
from shardbee.bounty.donate_recipe import (
    build_donation_offer_draft,
    build_donation_offer_event,
    parse_public_verifiers_spec,
)
from shardbee.bounty.events import (
    BountyEventError,
    build_bounty_accept,
    build_bounty_passes,
    build_slot_assignment,
    derive_peer_id,
    get_d_tag,
    select_claimable_milestone,
    verify_any_bounty_event,
    verify_bounty_passes,
    verify_bounty_voucher,
    verify_challenge,
)
from shardbee.bounty.probe import ProbeEgressError, ProbeResult
from shardbee.bounty.proof import answer_challenge
from shardbee.constants import (
    KIND_BOUNTY_CHALLENGE,
    KIND_BOUNTY_VOUCHER,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
)
from shardbee.donations.common import RelayPublishPacer
from shardbee.donations.verifier import PublicVerifierService, VerifierConfig
from shardbee.manifest import (
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.payments import escrow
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
    _load_artifact_bytecode,
    _start_anvil,
    _wait_for_anvil,
)

CREATE2_PROXY_RUNTIME = (
    "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234"
    "f58015156039578182fd5b8082525050506014600cf3"
)


def _make_disk_release(
    tmp_path: Path, pub_kp: KeyPair, *, repo: str = "org/verifier-model"
) -> tuple[Path, Any, dict[str, Any], bytes, Any]:
    data_dir = tmp_path / "model_data"
    data_dir.mkdir(parents=True, exist_ok=True)
    files_map = {
        "config.json": b'{"model_type":"test","hidden_size":16}\n' * 16,
        "shard-1.safetensors": b"shard-one-data-block!" * 64,
        "shard-2.safetensors": b"shard-two-data-block!" * 64,
        "shard-3.safetensors": b"shard-three-data-blk!" * 64,
        "shard-4.safetensors": b"shard-four-data-blck!" * 64,
    }
    for name, raw in files_map.items():
        (data_dir / name).write_bytes(raw)
    rel_paths = sorted(files_map)
    plen = piece_length(sum(len(b) for b in files_map.values()))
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
                "role": safety.classify_file_role(p),
                "pieces_root": hashed.file_roots[p].hex(),
            }
            for p in rel_paths
        ],
        "license": "Apache-2.0",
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
    ev_m = build_manifest_event(pub_kp, body, created_at=1_750_000_000)
    return data_dir, ev_m, body, raw_t, parse_torrent(raw_t)


async def _ok_block_probe(**kwargs: Any) -> ProbeResult:
    return ProbeResult(
        ok=True,
        peer_id=kwargs["expected_peer_id"],
        block_bytes=kwargs["expected_block"],
        elapsed_s=0.01,
        reason="ok",
    )


async def _fail_block_probe(**kwargs: Any) -> ProbeResult:
    return ProbeResult(
        ok=False,
        peer_id="",
        block_bytes=b"",
        elapsed_s=0.01,
        reason="bt_block_mismatch",
    )


@pytest.mark.timeout(120)
def test_verifier_2of3_offline_disagreement_milestone_and_anvil_claim(tmp_path: Path) -> None:
    """Step 5 acceptance: 3 verifiers (2-of-3), 1 offline still pays, disagreement refuses payout, unfunded ignored, grace flush."""
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    _, usdc_deployed = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    pub_kp = KeyPair.from_hex("10" * 32)
    model_kp = KeyPair.from_hex("20" * 32)
    seeder_kp = KeyPair.from_hex("30" * 32)
    donor_pk, donor_addr = ANVIL_ACCOUNTS[0]
    seeder_pk, seeder_evm = ANVIL_ACCOUNTS[4]

    # 3 distinct public verifiers (each own Nostr key + own EVM verifier key)
    raw_vs = [
        (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("a1" * 32)),
        (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("a2" * 32)),
        (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("a3" * 32)),
    ]
    raw_vs.sort(key=lambda item: int(item[1], 16))
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]

    data_dir, ev_m, m_body, _raw_t, meta = _make_disk_release(tmp_path, model_kp)

    proc, rpc_url = _start_anvil(chain_id=8453)
    try:

        async def _run() -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc, expected_chain_id=8453)

            if not await rpc.eth_get_code(evm.CREATE2_PROXY):
                await rpc.call("anvil_setCode", [evm.CREATE2_PROXY, CREATE2_PROXY_RUNTIME])
            nonce = await rpc.eth_get_transaction_count(donor_addr, "pending")
            raw_deploy, _ = escrow.sign_eip1559_tx(
                privkey=donor_pk,
                chain_id=8453,
                nonce=nonce,
                max_priority_fee_per_gas=1_000_000_000,
                max_fee_per_gas=50_000_000_000,
                gas_limit=3_000_000,
                to=evm.CREATE2_PROXY,
                value=0,
                data=evm.CREATE2_SALT + escrow_creation,
            )
            txd = await rpc.eth_send_raw_transaction(raw_deploy)
            assert int((await rpc.wait_for_receipt(txd))["status"], 16) == 1
            assert await rpc.eth_get_code(canonical_contract) == escrow_deployed

            await rpc.call("anvil_setCode", [base_usdc, "0x" + usdc_deployed.hex()])
            await rpc.call(
                "anvil_setStorageAt",
                [
                    base_usdc,
                    "0x" + (2).to_bytes(32, "big").hex(),
                    "0x" + (6).to_bytes(32, "big").hex(),
                ],
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=SEL_MINT + evm.encode_address(donor_addr) + evm.encode_uint256(50_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )

            blk = await rpc.eth_get_block_by_number("latest")
            chain_now = int(blk["timestamp"], 16)
            start_at = chain_now - 60

            # 1) Funded $10 offer ($0.10 = 100_000 atomic per epoch)
            q_funded = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=m_body,
                manifest_event_id=ev_m.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_at,
                verifiers=offer_vs,
                threshold=2,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=bytes.fromhex(q_funded.approve_calldata[2:]),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=canonical_contract,
                calldata=bytes.fromhex(q_funded.create_bounty_calldata[2:]),
                wait=True,
            )
            ev_funded = build_donation_offer_event(pub_kp, q_funded, created_at=start_at)

            # 2) Unfunded offer (published to relay without on-chain deposit -> MUST be rejected!)
            q_unfunded = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=m_body,
                manifest_event_id=ev_m.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="5.00",
                start_at=start_at - 10,
                verifiers=offer_vs,
                threshold=2,
            )
            ev_unfunded = build_donation_offer_event(pub_kp, q_unfunded, created_at=start_at - 10)

            acc_ev = build_bounty_accept(
                seeder_kp,
                bounty_id=q_funded.bounty_id,
                sponsor_pubkey=pub_kp.pubkey_hex,
                btmh=meta.btmh,
                endpoint="127.0.0.1:6881",
                payout_address=seeder_evm,
                chain_asset="base/usdc",
                created_at=start_at + 1,
            )
            slot_ev = build_slot_assignment(
                pub_kp,
                bounty_id=q_funded.bounty_id,
                seeder_pubkey=seeder_kp.pubkey_hex,
                accept_event_id=acc_ev.id,
                slot_index=0,
                subnet_key="127.0.0.0/24",
                status="assigned",
                payout_address=seeder_evm,
                created_at=start_at + 2,
            )

            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    for ev in (ev_m, ev_funded, ev_unfunded, acc_ev, slot_ev):
                        await rp.publish(ev)

                # Background responder simulating live seeder answering all verifier challenges
                stop_seeder = asyncio.Event()
                answered_ids: set[str] = set()
                sim_now = [start_at + 100]

                async def _seeder_responder() -> None:
                    async with RelayPool([relay.url], allow_loopback=True) as srp:
                        while not stop_seeder.is_set():
                            chs = await srp.query(
                                [
                                    {
                                        "kinds": [KIND_BOUNTY_CHALLENGE],
                                        "#p": [seeder_kp.pubkey_hex],
                                    }
                                ]
                            )
                            for ch in chs:
                                if ch.id in answered_ids:
                                    continue
                                answered_ids.add(ch.id)
                                verify_challenge(ch, expected_pubkey=ch.pubkey)
                                resp = answer_challenge(
                                    seeder_kp,
                                    ch,
                                    sponsor_pubkey=ch.pubkey,
                                    meta=meta,
                                    manifest_body=m_body,
                                    data_dir=data_dir,
                                    peer_id=derive_peer_id(seeder_kp.pubkey_hex),
                                    now=sim_now[0],
                                    expected_k=int(q_funded.offer_body["k_blocks"]),
                                )
                                await srp.publish(resp)
                            with contextlib.suppress(TimeoutError):
                                await asyncio.wait_for(stop_seeder.wait(), timeout=0.05)

                seeder_task = asyncio.create_task(_seeder_responder())
                try:
                    verifiers: list[PublicVerifierService] = []
                    for idx, (v_evm_pk, _v_addr, v_kp) in enumerate(raw_vs):
                        cfg = VerifierConfig(
                            state_dir=tmp_path / f"v{idx}",
                            relays=(relay.url,),
                            rpc_urls={8453: rpc_url},
                            jitter_enabled=False,
                            publish_pace_s=0.0,
                            response_poll_interval_s=0.05,
                            allow_loopback=True,
                        )
                        verifiers.append(
                            PublicVerifierService(
                                v_kp,
                                v_evm_pk,
                                cfg,
                                clock=lambda: sim_now[0],
                                pacer=RelayPublishPacer(0.0),
                                probe_fn=_ok_block_probe,
                            )
                        )

                    def _verified_vouchers(raw_evs: list[Any]) -> list[dict[str, Any]]:
                        out: list[dict[str, Any]] = []
                        for ev in raw_evs:
                            if get_d_tag(ev).startswith("passes:"):
                                with pytest.raises(BountyEventError):
                                    verify_bounty_voucher(
                                        ev,
                                        expected_pubkey=ev.pubkey,
                                        offer=q_funded.offer_body,
                                        sponsor_pubkey=pub_kp.pubkey_hex,
                                    )
                                continue
                            out.append(
                                verify_bounty_voucher(
                                    ev,
                                    expected_pubkey=ev.pubkey,
                                    offer=q_funded.offer_body,
                                    sponsor_pubkey=pub_kp.pubkey_hex,
                                )
                            )
                        return out

                    try:
                        # --- EPOCH 0: V0 and V1 run; V2 is OFFLINE! ---
                        r_v0_e0 = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                        r_v1_e0 = await verifiers[1].run_once(now=sim_now[0], ignore_jitter=True)
                        r_v0_e0_conv = await verifiers[0].run_once(
                            now=sim_now[0], ignore_jitter=True
                        )

                        # Unfunded offer MUST be rejected on funding check (zero challenges!)
                        by_id_v0 = {b["bounty_id"]: b for b in r_v0_e0["bounties"]}
                        assert by_id_v0[q_unfunded.bounty_id]["phase"] == "unfunded"
                        assert by_id_v0[q_funded.bounty_id]["phase"] == "verified"
                        assert len(by_id_v0[q_funded.bounty_id]["passes_published"]) == 1
                        assert by_id_v0[q_funded.bounty_id]["vouchers_published"] == []
                        by_id_v1 = {b["bounty_id"]: b for b in r_v1_e0["bounties"]}
                        assert len(by_id_v1[q_funded.bounty_id]["vouchers_published"]) == 1
                        by_id_v0c = {b["bounty_id"]: b for b in r_v0_e0_conv["bounties"]}
                        assert len(by_id_v0c[q_funded.bounty_id]["vouchers_published"]) == 1

                        # Collect Kind 33013 vouchers -> 2 of 3 reached for 100_000 even with V2 offline!
                        async with RelayPool([relay.url], allow_loopback=True) as rp:
                            v_evs_e0 = await rp.query(
                                [
                                    {
                                        "kinds": [KIND_BOUNTY_VOUCHER],
                                        "#t": [f"bounty:{q_funded.bounty_id}"],
                                    }
                                ]
                            )
                        verified_e0 = _verified_vouchers(v_evs_e0)
                        ms_e0 = select_claimable_milestone(
                            verified_e0,
                            authorized_verifiers=[v.address for v in v_specs],
                            threshold=2,
                            already_claimed=0,
                        )
                        assert ms_e0 is not None
                        assert ms_e0["cumulative_amount"] == 100_000
                        assert len(ms_e0["signatures"]) == 2

                        # Claim on Anvil 8453 with the 2-of-3 signatures!
                        claim_cd = evm.encode_claim(
                            q_funded.bounty_id_bytes32,
                            seeder_evm,
                            ms_e0["cumulative_amount"],
                            ms_e0["signatures"],
                        )
                        await escrow.submit_escrow_tx(
                            rpc,
                            privkey=seeder_pk,
                            expected_chain_id=8453,
                            contract=canonical_contract,
                            calldata=claim_cd,
                            wait=True,
                        )
                        assert await rpc.get_token_balance(base_usdc, seeder_evm) == 100_000

                        # --- EPOCH 1: DISAGREEMENT! V0 passes (publishes pass), V1 probe FAILS, V2 offline ---
                        sim_now[0] = start_at + 43200 + 100
                        verifiers[1]._probe_fn = _fail_block_probe
                        r_v0_e1 = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                        r_v1_e1 = await verifiers[1].run_once(now=sim_now[0], ignore_jitter=True)
                        b_v0_e1 = next(
                            b for b in r_v0_e1["bounties"] if b["bounty_id"] == q_funded.bounty_id
                        )
                        b_v1_e1 = next(
                            b for b in r_v1_e1["bounties"] if b["bounty_id"] == q_funded.bounty_id
                        )
                        assert len(b_v0_e1["passes_published"]) == 1
                        assert b_v0_e1["vouchers_published"] == []
                        assert b_v1_e1["vouchers_issued"] == []  # V1 failed probe -> no voucher!
                        assert (
                            b_v1_e1["failed_reasons"].get(seeder_kp.pubkey_hex)
                            == "bt_block_mismatch"
                        )

                        # Only 1 verifier passed epoch 1 -> NOT claimable!
                        async with RelayPool([relay.url], allow_loopback=True) as rp:
                            v_evs_e1 = await rp.query(
                                [
                                    {
                                        "kinds": [KIND_BOUNTY_VOUCHER],
                                        "#t": [f"bounty:{q_funded.bounty_id}"],
                                    }
                                ]
                            )
                        verified_e1 = _verified_vouchers(v_evs_e1)
                        ms_e1 = select_claimable_milestone(
                            verified_e1,
                            authorized_verifiers=[v.address for v in v_specs],
                            threshold=2,
                            already_claimed=100_000,
                        )
                        assert ms_e1 is None  # Seeder is NOT paid for Epoch 1!

                        # --- EPOCH 2: V1 recovers + V0 passes -> both agree on {0, 2} = 200_000! ---
                        sim_now[0] = start_at + 2 * 43200 + 100
                        verifiers[1]._probe_fn = _ok_block_probe
                        await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                        await verifiers[1].run_once(now=sim_now[0], ignore_jitter=True)
                        await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)

                        async with RelayPool([relay.url], allow_loopback=True) as rp:
                            v_evs_e2 = await rp.query(
                                [
                                    {
                                        "kinds": [KIND_BOUNTY_VOUCHER],
                                        "#t": [f"bounty:{q_funded.bounty_id}"],
                                    }
                                ]
                            )
                        verified_e2 = _verified_vouchers(v_evs_e2)
                        ms_e2 = select_claimable_milestone(
                            verified_e2,
                            authorized_verifiers=[v.address for v in v_specs],
                            threshold=2,
                            already_claimed=100_000,
                        )
                        assert ms_e2 is not None
                        assert ms_e2["cumulative_amount"] == 200_000
                        assert len(ms_e2["signatures"]) == 2

                        # Claim incremental +100_000 on Anvil -> total balance 200_000!
                        claim_cd2 = evm.encode_claim(
                            q_funded.bounty_id_bytes32,
                            seeder_evm,
                            ms_e2["cumulative_amount"],
                            ms_e2["signatures"],
                        )
                        await escrow.submit_escrow_tx(
                            rpc,
                            privkey=seeder_pk,
                            expected_chain_id=8453,
                            contract=canonical_contract,
                            calldata=claim_cd2,
                            wait=True,
                        )
                        assert await rpc.get_token_balance(base_usdc, seeder_evm) == 200_000

                        # --- GRACE PERIOD OUTBOX FLUSH ---
                        # Queue an unpublished voucher in V2's ledger, advance past end_at (inside 14d grace),
                        # confirm V2 flushes outbox without issuing new challenges.
                        verifiers[2].state.upsert_offer(
                            bounty_id=q_funded.bounty_id,
                            claim_deadline=q_funded.claim_deadline,
                            offer_event=ev_funded,
                        )
                        # Simulate V2 signing a voucher during active epoch when relay was down
                        v2_no_relay_cfg = VerifierConfig(
                            state_dir=tmp_path / "v2_grace",
                            relays=(),
                            rpc_urls={8453: rpc_url},
                            jitter_enabled=False,
                            publish_pace_s=0.0,
                            allow_loopback=True,
                        )
                        with PublicVerifierService(
                            raw_vs[2][2],
                            raw_vs[2][0],
                            v2_no_relay_cfg,
                            clock=lambda: sim_now[0],
                            pacer=RelayPublishPacer(0.0),
                            probe_fn=_ok_block_probe,
                        ) as v2_off:
                            # Inject an unpublished voucher row directly via V2's own signed voucher
                            sig_v2 = escrow.sign_voucher(
                                raw_vs[2][0],
                                chain_id=8453,
                                contract=canonical_contract,
                                bounty_id_bytes32=q_funded.bounty_id_bytes32,
                                seeder=seeder_evm,
                                cumulative_amount=100_000,
                            )
                            from shardbee.bounty.events import build_bounty_voucher

                            v2_ev = build_bounty_voucher(
                                raw_vs[2][2],
                                sponsor_pubkey=pub_kp.pubkey_hex,
                                bounty_id=q_funded.bounty_id,
                                bounty_id_bytes32=q_funded.bounty_id_bytes32,
                                chain_id=8453,
                                contract=canonical_contract,
                                token=base_usdc,
                                seeder_pubkey=seeder_kp.pubkey_hex,
                                seeder=seeder_evm,
                                cumulative_amount=100_000,
                                through_epoch=0,
                                verifier=raw_vs[2][1],
                                signature=sig_v2,
                                created_at=sim_now[0],
                            )
                            v2_off.ledger.commit_escrow_passing_award(
                                bounty_id=q_funded.bounty_id,
                                epoch=0,
                                seeder_pubkey=seeder_kp.pubkey_hex,
                                seeder_evm=seeder_evm,
                                amount_atomic=100_000,
                                budget_atomic=q_funded.amount_atomic,
                                sign_voucher_event=lambda _cum, _ev=v2_ev: _ev,
                            )
                            assert len(v2_off.ledger.list_unpublished_vouchers()) == 1

                        # Now reopen V2 with relay during CLAIM GRACE (end_at + 100 < claim_deadline)
                        grace_now = q_funded.end_at + 100
                        v2_grace_cfg = VerifierConfig(
                            state_dir=tmp_path / "v2_grace",
                            relays=(relay.url,),
                            rpc_urls={8453: rpc_url},
                            jitter_enabled=False,
                            publish_pace_s=0.0,
                            allow_loopback=True,
                        )
                        with PublicVerifierService(
                            raw_vs[2][2],
                            raw_vs[2][0],
                            v2_grace_cfg,
                            clock=lambda: grace_now,
                            pacer=RelayPublishPacer(0.0),
                            probe_fn=_ok_block_probe,
                        ) as v2_grace:
                            res_g = await v2_grace.run_once(now=grace_now, ignore_jitter=True)
                            assert v2_grace.ledger.list_unpublished_vouchers() == []
                            b_g = next(
                                b for b in res_g["bounties"] if b["bounty_id"] == q_funded.bounty_id
                            )
                            assert b_g["phase"] == "grace_flush"
                            assert v2_ev.id in b_g["vouchers_published"]
                    finally:
                        for v in verifiers:
                            v.close()
                finally:
                    stop_seeder.set()
                    await seeder_task

        asyncio.run(_run())
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


def test_verifier_pacing_and_fail_closed_egress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. RelayPublishPacer enforces minimum interval under 60/min limit
    sleeps: list[float] = []
    t_box = [100.0]

    async def _fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        t_box[0] += dt

    pacer = RelayPublishPacer(
        1.2,
        monotonic_fn=lambda: t_box[0],
        sleep_fn=_fake_sleep,
    )

    async def _run_pace() -> None:
        for _ in range(4):
            await pacer.wait_turn()

    asyncio.run(_run_pace())
    assert len(sleeps) == 3
    assert all(abs(s - 1.2) < 1e-6 for s in sleeps)

    # 2. Fail-closed egress check at verifier startup
    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "198.51.100.10")
    monkeypatch.setenv("SHARDBEE_FORBIDDEN_BT_IPS", "198.51.100.10")
    cfg = VerifierConfig(
        state_dir=tmp_path / "bad_v",
        relays=(),
        rpc_urls={8453: "http://127.0.0.1:1"},
        allow_loopback=True,
    )
    with pytest.raises(ProbeEgressError):
        PublicVerifierService(KeyPair.from_hex("99" * 32), ANVIL_ACCOUNTS[1][0], cfg)


def test_non_inline_sha256_torrent_blob_prepare_publisher_and_verifier_dir_or_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B3: non-inline <sha256>.torrent flows catalog prepare -> publisher -> verifier (blob dir & HTTP fetch)."""
    import hashlib

    from aiohttp import web

    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.catalog.server import CatalogServer
    from shardbee.donations.publisher import DonationPublisher, PublisherConfig
    from shardbee.store import Store
    from tests.test_donation_publisher import _encode_bounty_created_log, _FakeEvmRpc

    pub_kp = KeyPair.from_hex("71" * 32)
    model_kp = KeyPair.from_hex("72" * 32)
    v1_kp = KeyPair.from_hex("73" * 32)
    v2_kp = KeyPair.from_hex("74" * 32)
    v3_kp = KeyPair.from_hex("75" * 32)
    v_specs = parse_public_verifiers_spec(
        [
            {"address": ANVIL_ACCOUNTS[1][1], "npub": v1_kp.npub},
            {"address": ANVIL_ACCOUNTS[2][1], "npub": v2_kp.npub},
            {"address": ANVIL_ACCOUNTS[3][1], "npub": v3_kp.npub},
        ]
    )
    pv_env = ",".join(f"{v.address}:{v.npub}" for v in v_specs)
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)
    monkeypatch.setenv("SHARDBEE_PUBLIC_VERIFIERS", pv_env)
    monkeypatch.delenv("SHARDBEE_BT_OUTGOING", raising=False)
    monkeypatch.delenv("SHARDBEE_FORBIDDEN_BT_IPS", raising=False)

    # Build a release and STRIP inline_b64 so only torrent_file.{sha256, size} exists!
    _dir, _orig_ev, body, raw_t, _meta = _make_disk_release(
        tmp_path, model_kp, repo="org/non-inline-model"
    )
    tor_sha = hashlib.sha256(raw_t).hexdigest()
    body["torrent_file"] = {"sha256": tor_sha, "size": len(raw_t)}
    assert "inline_b64" not in body["torrent_file"]
    ev_m = build_manifest_event(model_kp, body, created_at=1_750_000_000)

    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()
    (blob_dir / f"{tor_sha}.torrent").write_bytes(raw_t)

    now = 1_750_005_000
    donor_addr = ANVIL_ACCOUNTS[0][1]
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address

    # 1. Catalog prepare_donation reads <sha256>.torrent from blob_dir
    cat_store = Store(tmp_path / "catalog.sqlite3")
    cat_store.upsert_manifest(ev_m, body)
    cat_cfg = CatalogConfig(torrent_blob_dir=blob_dir, relays=())
    indexer = CatalogIndexer(cat_store, cat_cfg, clock=lambda: float(now))
    status, prep = indexer.prepare_donation(
        pubkey=model_kp.pubkey_hex,
        repo="org/non-inline-model",
        rev=body["revision"],
        chain_id=8453,
        token="USDC",
        amount="10.00",
        sponsor_address=donor_addr,
        start_at=now - 30,
    )
    assert status == 200, prep

    code_bytes = b"\x60\x80"
    code_hash = evm.keccak256_hex(code_bytes)
    fake_rpc = _FakeEvmRpc(chain_id=8453, code_bytes=code_bytes)
    fake_rpc.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 10)})
    bid32 = str(prep["bounty_id_bytes32"])
    tx_hash = "0x" + "de" * 32
    fake_rpc.txs[tx_hash] = {
        "hash": tx_hash,
        "from": donor_addr,
        "to": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "input": prep["transactions"]["create_bounty"]["data"],
    }
    fake_rpc.bounties[bid32.lower()] = evm.OnChainBounty(
        sponsor=donor_addr,
        claim_deadline=int(prep["claim_deadline"]),
        threshold=2,
        token=base_usdc,
        deposited=10_000_000,
        remaining=10_000_000,
        verifiers=tuple(v.address for v in v_specs),
    )
    fake_rpc.logs.append(
        _encode_bounty_created_log(
            bounty_id_bytes32=bid32,
            sponsor=donor_addr,
            token=base_usdc,
            amount=10_000_000,
            claim_deadline=int(prep["claim_deadline"]),
            threshold=2,
            verifiers=[v.address for v in v_specs],
            block_number=5,
            block_hash=fake_rpc.blocks[5],
            tx_hash=tx_hash,
        )
    )

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(ev_m)

            # 2. Publisher reads <sha256>.torrent from blob_dir and publishes offer!
            pub_cfg = PublisherConfig(
                state_dir=tmp_path / "pub_b3",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                torrent_blob_dir=blob_dir,
                expected_runtime_code_hash=code_hash,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(
                pub_kp,
                pub_cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type,return-value]
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                res_p = await pub.run_once(now=now, reconcile_slots=False)
                assert res_p["manifests_added"] == 1
                assert res_p["chains"][8453]["counts"].get("published") == 1

            # 3a. Verifier WITH blob_dir resolves <sha256>.torrent locally
            v_dir_cfg = VerifierConfig(
                state_dir=tmp_path / "ver_dir",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                torrent_blob_dir=blob_dir,
                expected_runtime_code_hash=code_hash,
                publish_pace_s=0.0,
                jitter_enabled=False,
                allow_loopback=True,
            )
            with PublicVerifierService(
                v1_kp,
                ANVIL_ACCOUNTS[1][0],
                v_dir_cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type,return-value]
                pacer=RelayPublishPacer(0.0),
            ) as v_dir:
                res_dir = await v_dir.run_once(now=now, ignore_jitter=True)
                assert res_dir["bounties"][0]["phase"] == "no_slots"

            # 3b. Verifier WITHOUT blob_dir and WITHOUT catalog_url returns missing_manifest_or_meta
            v_none_cfg = VerifierConfig(
                state_dir=tmp_path / "ver_none",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                expected_runtime_code_hash=code_hash,
                publish_pace_s=0.0,
                jitter_enabled=False,
                allow_loopback=True,
            )
            with PublicVerifierService(
                v2_kp,
                ANVIL_ACCOUNTS[2][0],
                v_none_cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type,return-value]
                pacer=RelayPublishPacer(0.0),
            ) as v_none:
                res_none = await v_none.run_once(now=now, ignore_jitter=True)
                assert res_none["bounties"][0]["phase"] == "missing_manifest_or_meta"

            # 3c. Verifier WITHOUT blob_dir, WITH loopback CatalogServer --catalog-url fetches & verifies sha256!
            srv_cfg = CatalogConfig(
                host="127.0.0.1",
                port=0,
                torrent_blob_dir=blob_dir,
                relays=(),
                scrape_enabled=False,
            )
            srv = CatalogServer(
                srv_cfg,
                store=cat_store,
                clock=lambda: float(now),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            await srv.start()
            cat_url = f"http://127.0.0.1:{srv.port}"
            try:
                v_http_cfg = VerifierConfig(
                    state_dir=tmp_path / "ver_http",
                    relays=(relay.url,),
                    rpc_urls={8453: "http://127.0.0.1:1"},
                    catalog_url=cat_url,
                    expected_runtime_code_hash=code_hash,
                    publish_pace_s=0.0,
                    jitter_enabled=False,
                    allow_loopback=True,
                )
                with PublicVerifierService(
                    v3_kp,
                    ANVIL_ACCOUNTS[3][0],
                    v_http_cfg,
                    rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type,return-value]
                    pacer=RelayPublishPacer(0.0),
                ) as v_http:
                    res_http = await v_http.run_once(now=now, ignore_jitter=True)
                    assert res_http["bounties"][0]["phase"] == "no_slots"
                    # Cached into local store keyed by sha256!
                    assert v_http.store.get_torrent_blob(tor_sha) == raw_t
            finally:
                await srv.stop()

            # 3d. Tampered HTTP response (wrong sha256) is rejected!
            async def _bad_handler(_r: web.Request) -> web.Response:
                return web.Response(body=b"corrupted-torrent-bytes")

            bad_app = web.Application()
            bad_app.router.add_get("/{tail:.*}", _bad_handler)
            bad_runner = web.AppRunner(bad_app)
            await bad_runner.setup()
            bad_site = web.TCPSite(bad_runner, "127.0.0.1", 0)
            await bad_site.start()
            bad_port = bad_site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            try:
                v_bad_cfg = VerifierConfig(
                    state_dir=tmp_path / "ver_bad_http",
                    relays=(relay.url,),
                    rpc_urls={8453: "http://127.0.0.1:1"},
                    catalog_url=f"http://127.0.0.1:{bad_port}",
                    expected_runtime_code_hash=code_hash,
                    publish_pace_s=0.0,
                    jitter_enabled=False,
                    allow_loopback=True,
                )
                with PublicVerifierService(
                    v3_kp,
                    ANVIL_ACCOUNTS[3][0],
                    v_bad_cfg,
                    rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type,return-value]
                    pacer=RelayPublishPacer(0.0),
                ) as v_bad:
                    res_bad = await v_bad.run_once(now=now, ignore_jitter=True)
                    assert res_bad["bounties"][0]["phase"] == "missing_manifest_or_meta"
            finally:
                await bad_runner.cleanup()

    asyncio.run(_run())
    cat_store.close()


def test_verifier_fresh_challenge_clock_after_dead_seeder_and_funding_backoff_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M2 + m4: max_concurrency=1, dead seeder on bounty 1 -> fresh clock lets prompt seeder on bounty 2 pass;
    failed funding checks back off; publisher-signed offers are verified before third-party offers.
    """
    import time

    from shardbee.bounty.events import build_bounty_offer, manifest_digest, verify_bounty_offer
    from tests.test_donation_publisher import _FakeEvmRpc

    pub_kp = KeyPair.from_hex("81" * 32)
    third_kp = KeyPair.from_hex("82" * 32)
    model_kp = KeyPair.from_hex("83" * 32)
    v1_kp = KeyPair.from_hex("84" * 32)
    v2_kp = KeyPair.from_hex("85" * 32)
    v3_kp = KeyPair.from_hex("86" * 32)
    dead_seeder_kp = KeyPair.from_hex("87" * 32)
    honest_seeder_kp = KeyPair.from_hex("88" * 32)

    v_specs = parse_public_verifiers_spec(
        [
            {"address": ANVIL_ACCOUNTS[1][1], "npub": v1_kp.npub},
            {"address": ANVIL_ACCOUNTS[2][1], "npub": v2_kp.npub},
            {"address": ANVIL_ACCOUNTS[3][1], "npub": v3_kp.npub},
        ]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)
    monkeypatch.setenv(
        "SHARDBEE_PUBLIC_VERIFIERS", ",".join(f"{v.address}:{v.npub}" for v in v_specs)
    )
    monkeypatch.delenv("SHARDBEE_BT_OUTGOING", raising=False)
    monkeypatch.delenv("SHARDBEE_FORBIDDEN_BT_IPS", raising=False)

    data_dir, ev_m, body_m, _raw_t, meta = _make_disk_release(
        tmp_path, model_kp, repo="org/clock-test"
    )
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    donor_addr = ANVIL_ACCOUNTS[0][1]
    start_ts = int(time.time()) - 30
    end_ts = start_ts + 3600
    claim_dl = end_ts + 14 * 86400

    def _make_short_dl_offer(
        signer: KeyPair, nonce_byte: str, deadline_s: int
    ) -> tuple[Any, dict[str, Any]]:
        ev = build_bounty_offer(
            signer,
            manifest_dig=manifest_digest(body_m),
            btmh=meta.btmh,
            revision=body_m["revision"],
            chain_asset="base/usdc",
            amount_per_epoch="5",
            max_slots=2,
            budget="10",
            epoch_length_s=3600,
            start_at=start_ts,
            end_at=end_ts,
            challenge_deadline_s=deadline_s,
            k_blocks=4,
            repo=body_m["repo"],
            manifest_event_id=ev_m.id,
            settlement={
                "mode": "evm_escrow_v1",
                "chain_id": 8453,
                "contract": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                "token": base_usdc,
                "sponsor_address": donor_addr,
                "offer_nonce": nonce_byte * 32,
                "verifiers": offer_vs,
                "threshold": 2,
                "claim_deadline": claim_dl,
            },
            created_at=start_ts,
        )
        return ev, ev.to_dict()

    # Bounty 1 (publisher-signed, dead seeder, 2s deadline) & Bounty 2 (publisher-signed, honest seeder, 2s deadline)
    # Bounty 3 (third-party-signed, unfunded -> tests m4 priority & funding backoff)
    ev_o1, _ = _make_short_dl_offer(pub_kp, "a1", 2)
    ev_o2, _ = _make_short_dl_offer(pub_kp, "a2", 2)
    ev_o3_unfunded, _ = _make_short_dl_offer(third_kp, "a3", 2)

    o1 = verify_bounty_offer(ev_o1)
    o2 = verify_bounty_offer(ev_o2)
    o3 = verify_bounty_offer(ev_o3_unfunded)
    bid1, bid2, bid3 = o1["bounty_id"], o2["bounty_id"], o3["bounty_id"]
    # Ensure bounty 1 (dead seeder) runs BEFORE bounty 2 (honest seeder) under max_concurrency=1
    if bid1 > bid2:
        ev_o1, ev_o2, o1, o2, bid1, bid2 = ev_o2, ev_o1, o2, o1, bid2, bid1

    code_bytes = b"\x60\x80"
    code_hash = evm.keccak256_hex(code_bytes)

    class _CountingRpc(_FakeEvmRpc):
        def __init__(self) -> None:
            super().__init__(chain_id=8453, code_bytes=code_bytes)
            self.get_bounty_calls: list[str] = []

        async def get_bounty(
            self, contract: str, bounty_id_bytes32: bytes | str
        ) -> evm.OnChainBounty:
            k = evm.normalize_bytes32(bounty_id_bytes32).lower()
            self.get_bounty_calls.append(k)
            return await super().get_bounty(contract, bounty_id_bytes32)

    rpc = _CountingRpc()
    for o_funded in (o1, o2):
        rpc.bounties[o_funded["settlement"]["bounty_id_bytes32"].lower()] = evm.OnChainBounty(
            sponsor=donor_addr,
            claim_deadline=claim_dl,
            threshold=2,
            token=base_usdc,
            deposited=10_000_000,
            remaining=10_000_000,
            verifiers=tuple(v.address for v in v_specs),
        )

    acc1 = build_bounty_accept(
        dead_seeder_kp,
        bounty_id=bid1,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=ANVIL_ACCOUNTS[4][1],
        chain_asset="base/usdc",
    )
    sl1 = build_slot_assignment(
        pub_kp,
        bounty_id=bid1,
        seeder_pubkey=dead_seeder_kp.pubkey_hex,
        accept_event_id=acc1.id,
        slot_index=0,
        subnet_key="127.0.0.0/24",
        status="assigned",
        payout_address=ANVIL_ACCOUNTS[4][1],
    )
    acc2 = build_bounty_accept(
        honest_seeder_kp,
        bounty_id=bid2,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6882",
        payout_address=ANVIL_ACCOUNTS[5][1],
        chain_asset="base/usdc",
    )
    sl2 = build_slot_assignment(
        pub_kp,
        bounty_id=bid2,
        seeder_pubkey=honest_seeder_kp.pubkey_hex,
        accept_event_id=acc2.id,
        slot_index=0,
        subnet_key="127.0.0.0/24",
        status="assigned",
        payout_address=ANVIL_ACCOUNTS[5][1],
    )

    async def _ok_probe(**kwargs: Any) -> ProbeResult:
        return ProbeResult(
            ok=True,
            peer_id=kwargs["expected_peer_id"],
            block_bytes=kwargs["expected_block"],
            elapsed_s=0.01,
            reason="ok",
        )

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                for ev in (ev_m, ev_o3_unfunded, ev_o1, ev_o2, acc1, sl1, acc2, sl2):
                    await rp.publish(ev)

            # Background honest seeder responder ONLY for bounty 2 (dead seeder ignores bounty 1!)
            stop_honest = asyncio.Event()

            async def _honest_responder() -> None:
                seen_ch: set[str] = set()
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    while not stop_honest.is_set():
                        chs = await rp.query(
                            [
                                {
                                    "kinds": [KIND_BOUNTY_CHALLENGE],
                                    "#p": [honest_seeder_kp.pubkey_hex],
                                }
                            ]
                        )
                        for ch_ev in chs:
                            if ch_ev.id in seen_ch:
                                continue
                            seen_ch.add(ch_ev.id)
                            resp_ev = answer_challenge(
                                honest_seeder_kp,
                                ch_ev,
                                sponsor_pubkey=ch_ev.pubkey,
                                meta=meta,
                                manifest_body=body_m,
                                data_dir=data_dir,
                                peer_id=derive_peer_id(honest_seeder_kp.pubkey_hex),
                                now=int(time.time()),
                            )
                            await rp.publish(resp_ev)
                        await asyncio.sleep(0.05)

            task_honest = asyncio.create_task(_honest_responder())
            try:
                v_cfg = VerifierConfig(
                    state_dir=tmp_path / "ver_m2",
                    relays=(relay.url,),
                    rpc_urls={8453: "http://127.0.0.1:1"},
                    expected_runtime_code_hash=code_hash,
                    max_concurrency=1,
                    publish_pace_s=0.0,
                    jitter_enabled=False,
                    response_poll_interval_s=0.05,
                    allow_loopback=True,
                )
                with PublicVerifierService(
                    v1_kp,
                    ANVIL_ACCOUNTS[1][0],
                    v_cfg,
                    rpc_factory=lambda _c, _u: rpc,  # type: ignore[arg-type,return-value]
                    probe_fn=_ok_probe,
                    pacer=RelayPublishPacer(0.0),
                ) as verifier:
                    res = await verifier.run_once(now=None, ignore_jitter=True)
                    order = [b["bounty_id"] for b in res["bounties"]]
                    # m4: publisher-signed bounties processed BEFORE third-party unfunded offer
                    assert order == [bid1, bid2, bid3], order
                    by_id = {b["bounty_id"]: b for b in res["bounties"]}
                    # Bounty 1 dead seeder timed out (~3s elapsed > 2s deadline)
                    assert by_id[bid1]["failed_reasons"][dead_seeder_kp.pubkey_hex] == "too_slow"
                    # M2: Bounty 2 got a FRESH challenge clock AFTER bounty 1 finished, so honest seeder passed!
                    # X1: Only 1 of 3 verifiers ran -> publishes pass record only (no unilateral 1-of-3 voucher).
                    assert by_id[bid2]["failed_reasons"] == {}
                    assert len(by_id[bid2]["passes_published"]) == 1
                    assert by_id[bid2]["vouchers_issued"] == []
                    assert by_id[bid3]["phase"] == "unfunded"

                    # m4: immediate second run skips RPC funding check for unfunded bid3 (backed off!)
                    b3_hex = o3["settlement"]["bounty_id_bytes32"].lower()
                    calls_before = rpc.get_bounty_calls.count(b3_hex)
                    assert calls_before == 1
                    await verifier.run_once(now=None, ignore_jitter=True)
                    assert rpc.get_bounty_calls.count(b3_hex) == 1
            finally:
                stop_honest.set()
                await task_honest

    asyncio.run(_run())


def test_bounty_passes_codec_relay_policy_and_voucher_isolation(tmp_path: Path) -> None:
    """X1: Kind 33013 passes:<bid>:<seeder> is accepted by relay write policy and rejected by verify_bounty_voucher."""
    import importlib.util
    import sys

    wp_path = Path(__file__).resolve().parents[1] / "deploy" / "relay" / "write_policy.py"
    spec = importlib.util.spec_from_file_location("relay_write_policy_x1", wp_path)
    assert spec is not None and spec.loader is not None
    wp_mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = wp_mod
    spec.loader.exec_module(wp_mod)

    pub_kp = KeyPair.from_hex("11" * 32)
    model_kp = KeyPair.from_hex("21" * 32)
    seeder_kp = KeyPair.from_hex("31" * 32)
    rogue_kp = KeyPair.from_hex("99" * 32)
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("a1" * 32)),
            (ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("a2" * 32)),
            (ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("a3" * 32)),
        ],
        key=lambda item: int(item[0], 16),
    )
    v_specs = parse_public_verifiers_spec([{"address": a, "npub": kp.npub} for a, kp in raw_vs])
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    _dd, ev_m, m_body, _rt, _meta = _make_disk_release(tmp_path, model_kp)
    q = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=ev_m.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=1_800_000_000,
        verifiers=offer_vs,
        threshold=2,
    )
    pass_ev = build_bounty_passes(
        raw_vs[0][1],
        pub_kp.pubkey_hex,
        q.bounty_id,
        seeder_kp.pubkey_hex,
        ANVIL_ACCOUNTS[4][1],
        raw_vs[0][0],
        [2, 0, 2],
        created_at=1_800_000_100,
    )
    assert get_d_tag(pass_ev) == f"passes:{q.bounty_id}:{ANVIL_ACCOUNTS[4][1].lower()}"
    parsed = verify_bounty_passes(pass_ev, offer=q.offer_body, sponsor_pubkey=pub_kp.pubkey_hex)
    assert parsed["epochs"] == [0, 2]
    assert verify_any_bounty_event(pass_ev)[0] == q.bounty_id

    # Relay write policy accepts the Kind 33013 pass record with zero policy changes.
    decision = wp_mod.WritePolicy().evaluate(
        {
            "type": "new",
            "receivedAt": 1_800_000_100,
            "sourceType": "IP4",
            "sourceInfo": "127.0.0.1",
            "event": pass_ev.to_dict(),
        }
    )
    assert decision["action"] == "accept", decision

    # Payable voucher verifier MUST reject pass records (cannot be mistaken by bounty claim).
    with pytest.raises(BountyEventError):
        verify_bounty_voucher(pass_ev, offer=q.offer_body, sponsor_pubkey=pub_kp.pubkey_hex)

    # Unauthorized verifier key rejected when verified against offer.
    rogue_ev = build_bounty_passes(
        rogue_kp,
        pub_kp.pubkey_hex,
        q.bounty_id,
        seeder_kp.pubkey_hex,
        ANVIL_ACCOUNTS[4][1],
        raw_vs[0][0],
        [0],
        created_at=1_800_000_100,
    )
    with pytest.raises(BountyEventError, match="authorized"):
        verify_bounty_passes(rogue_ev, offer=q.offer_body, sponsor_pubkey=pub_kp.pubkey_hex)

    # Out-of-range epoch (>= offer_duration_epochs = 50 for $10 D11 recipe) rejected.
    oob_ev = build_bounty_passes(
        raw_vs[0][1],
        pub_kp.pubkey_hex,
        q.bounty_id,
        seeder_kp.pubkey_hex,
        ANVIL_ACCOUNTS[4][1],
        raw_vs[0][0],
        [50],
        created_at=1_800_000_100,
    )
    with pytest.raises(BountyEventError, match="exceeds offer duration"):
        verify_bounty_passes(oob_ev, offer=q.offer_body, sponsor_pubkey=pub_kp.pubkey_hex)


@pytest.mark.timeout(120)
def test_x1_per_epoch_agreement_astra_scenario_late_convergence_and_restart_rehydration(
    tmp_path: Path,
) -> None:
    """X1 acceptance on Anvil 8453:
    (1) Astra scenario: V2 offline, A passes only epoch 0, B passes only epoch 1 -> 0 payable cumulative > 0; claim impossible.
    (2) Same-epoch agreement: A and B both pass epoch 0 -> both sign 1x; Anvil claim succeeds.
    (3) Late agreement: A learns of B's epoch-1 pass on a later cycle (even while epoch_done) -> total rises to 2x.
    (4) Restart with fresh verifier DB rehydrates passes & vouchers from relay without losing or double-counting epochs.
    """
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    _, usdc_deployed = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    pub_kp = KeyPair.from_hex("14" * 32)
    model_kp = KeyPair.from_hex("24" * 32)
    seeder_kp = KeyPair.from_hex("34" * 32)
    donor_pk, donor_addr = ANVIL_ACCOUNTS[0]
    seeder_pk, seeder_evm = ANVIL_ACCOUNTS[4]

    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("b1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("b2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("b3" * 32)),
        ],
        key=lambda item: int(item[1], 16),
    )
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    data_dir, ev_m, m_body, _raw_t, meta = _make_disk_release(tmp_path, model_kp)

    proc, rpc_url = _start_anvil(chain_id=8453)
    try:

        async def _run() -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc, expected_chain_id=8453)
            if not await rpc.eth_get_code(evm.CREATE2_PROXY):
                await rpc.call("anvil_setCode", [evm.CREATE2_PROXY, CREATE2_PROXY_RUNTIME])
            nonce = await rpc.eth_get_transaction_count(donor_addr, "pending")
            raw_deploy, _ = escrow.sign_eip1559_tx(
                privkey=donor_pk,
                chain_id=8453,
                nonce=nonce,
                max_priority_fee_per_gas=1_000_000_000,
                max_fee_per_gas=50_000_000_000,
                gas_limit=3_000_000,
                to=evm.CREATE2_PROXY,
                value=0,
                data=evm.CREATE2_SALT + escrow_creation,
            )
            txd = await rpc.eth_send_raw_transaction(raw_deploy)
            assert int((await rpc.wait_for_receipt(txd))["status"], 16) == 1
            assert await rpc.eth_get_code(canonical_contract) == escrow_deployed

            await rpc.call("anvil_setCode", [base_usdc, "0x" + usdc_deployed.hex()])
            await rpc.call(
                "anvil_setStorageAt",
                [
                    base_usdc,
                    "0x" + (2).to_bytes(32, "big").hex(),
                    "0x" + (6).to_bytes(32, "big").hex(),
                ],
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=SEL_MINT + evm.encode_address(donor_addr) + evm.encode_uint256(50_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )

            blk = await rpc.eth_get_block_by_number("latest")
            start_at = int(blk["timestamp"], 16) - 60
            ep_len = 43200  # $10 D11 recipe: 50 epochs of 12h, 100_000 atomic per epoch
            q_disjoint = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=m_body,
                manifest_event_id=ev_m.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_at,
                verifiers=offer_vs,
                threshold=2,
            )
            q_agree = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=m_body,
                manifest_event_id=ev_m.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_at + 1,
                verifiers=offer_vs,
                threshold=2,
            )
            for q in (q_disjoint, q_agree):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=donor_pk,
                    expected_chain_id=8453,
                    contract=base_usdc,
                    calldata=bytes.fromhex(q.approve_calldata[2:]),
                    wait=True,
                    expected_runtime_code_hash=None,
                    expected_contract_address=None,
                )
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=donor_pk,
                    expected_chain_id=8453,
                    contract=canonical_contract,
                    calldata=bytes.fromhex(q.create_bounty_calldata[2:]),
                    wait=True,
                )

            peer_id = derive_peer_id(seeder_kp.pubkey_hex)

            def _enroll_pair(q: Any) -> list[Any]:
                ev_o = build_donation_offer_event(pub_kp, q, created_at=start_at)
                acc = build_bounty_accept(
                    seeder_kp,
                    bounty_id=q.bounty_id,
                    sponsor_pubkey=pub_kp.pubkey_hex,
                    btmh=meta.btmh,
                    endpoint="127.0.0.1:6881",
                    payout_address=seeder_evm,
                    chain_asset="base/usdc",
                    created_at=start_at + 2,
                )
                slot = build_slot_assignment(
                    pub_kp,
                    bounty_id=q.bounty_id,
                    seeder_pubkey=seeder_kp.pubkey_hex,
                    accept_event_id=acc.id,
                    slot_index=0,
                    subnet_key="127.0.0.0/24",
                    status="assigned",
                    payout_address=seeder_evm,
                    created_at=start_at + 3,
                )
                return [ev_o, acc, slot]

            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    for ev in (ev_m, *_enroll_pair(q_disjoint)):
                        await rp.publish(ev)

                sim_now = [start_at + 100]
                stop_seeder = asyncio.Event()

                async def _seeder_loop() -> None:
                    seen: set[str] = set()
                    async with RelayPool([relay.url], allow_loopback=True) as rp:
                        while not stop_seeder.is_set():
                            for ch_ev in await rp.query(
                                [{"kinds": [KIND_BOUNTY_CHALLENGE], "#p": [seeder_kp.pubkey_hex]}]
                            ):
                                if ch_ev.id in seen:
                                    continue
                                seen.add(ch_ev.id)
                                resp = answer_challenge(
                                    seeder_kp,
                                    ch_ev,
                                    sponsor_pubkey=ch_ev.pubkey,
                                    meta=meta,
                                    manifest_body=m_body,
                                    data_dir=data_dir,
                                    peer_id=peer_id,
                                    now=sim_now[0],
                                )
                                await rp.publish(resp)
                            await asyncio.sleep(0.03)

                async def _fetch_verified_vouchers(q: Any) -> list[dict[str, Any]]:
                    async with RelayPool([relay.url], allow_loopback=True) as rp:
                        evs = await rp.query(
                            [{"kinds": [KIND_BOUNTY_VOUCHER], "#t": [f"bounty:{q.bounty_id}"]}]
                        )
                    return [
                        verify_bounty_voucher(
                            ev,
                            expected_pubkey=ev.pubkey,
                            offer=q.offer_body,
                            sponsor_pubkey=pub_kp.pubkey_hex,
                        )
                        for ev in evs
                        if not get_d_tag(ev).startswith("passes:")
                    ]

                def _make_v(
                    idx: int, state_dir: Path, probe_fn: Any, *, jitter: bool = False
                ) -> PublicVerifierService:
                    return PublicVerifierService(
                        raw_vs[idx][2],
                        raw_vs[idx][0],
                        VerifierConfig(
                            state_dir=state_dir,
                            relays=(relay.url,),
                            rpc_urls={8453: rpc_url},
                            jitter_enabled=jitter,
                            publish_pace_s=0.0,
                            response_poll_interval_s=0.05,
                            allow_loopback=True,
                        ),
                        clock=lambda: sim_now[0],
                        pacer=RelayPublishPacer(0.0),
                        probe_fn=probe_fn,
                    )

                seeder_task = asyncio.create_task(_seeder_loop())
                v0_dis = _make_v(0, tmp_path / "x1_dis_v0", _ok_block_probe)
                v1_dis = _make_v(1, tmp_path / "x1_dis_v1", _fail_block_probe)
                v0_dir, v1_dir = tmp_path / "x1_v0", tmp_path / "x1_v1"
                v0: PublicVerifierService | None = None
                v1: PublicVerifierService | None = None
                try:
                    # === (1) ASTRA SCENARIO: V2 offline, A passes ONLY epoch 0, B passes ONLY epoch 1 ===
                    # Epoch 0: A passes (publishes passes:[0]), B fails probe
                    r_d0_a = await v0_dis.run_once(now=sim_now[0], ignore_jitter=True)
                    r_d0_b = await v1_dis.run_once(now=sim_now[0], ignore_jitter=True)
                    b_d0_a = next(
                        b for b in r_d0_a["bounties"] if b["bounty_id"] == q_disjoint.bounty_id
                    )
                    b_d0_b = next(
                        b for b in r_d0_b["bounties"] if b["bounty_id"] == q_disjoint.bounty_id
                    )
                    assert b_d0_a["phase"] == "verified" and b_d0_a["failed_reasons"] == {}
                    assert b_d0_b["failed_reasons"].get(seeder_kp.pubkey_hex) == "bt_block_mismatch"
                    # Epoch 1: A fails probe, B passes (publishes passes:[1])
                    sim_now[0] = start_at + ep_len + 100
                    v0_dis._probe_fn = _fail_block_probe
                    v1_dis._probe_fn = _ok_block_probe
                    r_d1_a = await v0_dis.run_once(now=sim_now[0], ignore_jitter=True)
                    r_d1_b = await v1_dis.run_once(now=sim_now[0], ignore_jitter=True)
                    b_d1_a = next(
                        b for b in r_d1_a["bounties"] if b["bounty_id"] == q_disjoint.bounty_id
                    )
                    b_d1_b = next(
                        b for b in r_d1_b["bounties"] if b["bounty_id"] == q_disjoint.bounty_id
                    )
                    assert b_d1_a["failed_reasons"].get(seeder_kp.pubkey_hex) == "bt_block_mismatch"
                    assert b_d1_b["phase"] == "verified" and b_d1_b["failed_reasons"] == {}
                    # Extra convergence ticks on both A and B — MUST still produce zero payable vouchers!
                    await v0_dis.run_once(now=sim_now[0], ignore_jitter=True)
                    await v1_dis.run_once(now=sim_now[0], ignore_jitter=True)

                    disjoint_vouchers = await _fetch_verified_vouchers(q_disjoint)
                    ms_disjoint = select_claimable_milestone(
                        disjoint_vouchers,
                        authorized_verifiers=[v.address for v in v_specs],
                        threshold=2,
                        already_claimed=0,
                    )
                    assert ms_disjoint is None, (
                        f"disjoint epochs must NOT form a claimable milestone: {ms_disjoint}"
                    )
                    assert disjoint_vouchers == [], disjoint_vouchers
                    assert await rpc.get_token_balance(base_usdc, seeder_evm) == 0

                    # === (2) SAME-EPOCH AGREEMENT: A and B both pass epoch 0 -> Anvil claim succeeds ===
                    async with RelayPool([relay.url], allow_loopback=True) as rp:
                        for ev in _enroll_pair(q_agree):
                            await rp.publish(ev)
                    sim_now[0] = start_at + 100
                    v0 = _make_v(0, v0_dir, _ok_block_probe, jitter=True)
                    v1 = _make_v(1, v1_dir, _ok_block_probe, jitter=False)
                    # Epoch 0: A runs first (publishes pass only), B runs (agrees -> signs 1x), A converges -> 1x
                    r_a0 = await v0.run_once(now=sim_now[0], ignore_jitter=True)
                    b_a0 = next(b for b in r_a0["bounties"] if b["bounty_id"] == q_agree.bounty_id)
                    assert len(b_a0["passes_published"]) == 1 and b_a0["vouchers_issued"] == []
                    await v1.run_once(now=sim_now[0], ignore_jitter=True)
                    await v0.run_once(
                        now=sim_now[0], ignore_jitter=False
                    )  # epoch_done convergence!

                    v_e0 = await _fetch_verified_vouchers(q_agree)
                    ms0 = select_claimable_milestone(
                        v_e0,
                        authorized_verifiers=[v.address for v in v_specs],
                        threshold=2,
                        already_claimed=0,
                    )
                    assert ms0 is not None and ms0["cumulative_amount"] == 100_000
                    await escrow.submit_escrow_tx(
                        rpc,
                        privkey=seeder_pk,
                        expected_chain_id=8453,
                        contract=canonical_contract,
                        calldata=evm.encode_claim(
                            q_agree.bounty_id_bytes32,
                            seeder_evm,
                            ms0["cumulative_amount"],
                            ms0["signatures"],
                        ),
                        wait=True,
                    )
                    assert await rpc.get_token_balance(base_usdc, seeder_evm) == 100_000

                    # === (3) LATE AGREEMENT: A passes epoch 1 first, B passes later -> both converge to 2x ===
                    sim_now[0] = start_at + ep_len + 100
                    v0.state.get_or_create_schedule(q_agree.bounty_id, 1, scheduled_at=sim_now[0])
                    r_a1 = await v0.run_once(now=sim_now[0], ignore_jitter=False)
                    b_a1 = next(b for b in r_a1["bounties"] if b["bounty_id"] == q_agree.bounty_id)
                    assert len(b_a1["passes_published"]) == 1 and b_a1["vouchers_issued"] == []
                    # Still only 100_000 claimable until B also passes epoch 1
                    assert (
                        select_claimable_milestone(
                            await _fetch_verified_vouchers(q_agree),
                            authorized_verifiers=[v.address for v in v_specs],
                            threshold=2,
                            already_claimed=100_000,
                        )
                        is None
                    )
                    # Later in epoch 1, B runs and passes epoch 1 -> B sees A's pass and signs 200_000
                    await v1.run_once(now=sim_now[0], ignore_jitter=True)
                    # A's next cycle (in epoch_done, without re-challenging!) sees B's epoch-1 pass -> raises total to 200_000
                    r_a1_late = await v0.run_once(now=sim_now[0], ignore_jitter=False)
                    b_a1_late = next(
                        b for b in r_a1_late["bounties"] if b["bounty_id"] == q_agree.bounty_id
                    )
                    assert b_a1_late["phase"] == "epoch_done"
                    assert len(b_a1_late["vouchers_published"]) == 1

                    ms1 = select_claimable_milestone(
                        await _fetch_verified_vouchers(q_agree),
                        authorized_verifiers=[v.address for v in v_specs],
                        threshold=2,
                        already_claimed=100_000,
                    )
                    assert ms1 is not None and ms1["cumulative_amount"] == 200_000
                    await escrow.submit_escrow_tx(
                        rpc,
                        privkey=seeder_pk,
                        expected_chain_id=8453,
                        contract=canonical_contract,
                        calldata=evm.encode_claim(
                            q_agree.bounty_id_bytes32,
                            seeder_evm,
                            ms1["cumulative_amount"],
                            ms1["signatures"],
                        ),
                        wait=True,
                    )
                    assert await rpc.get_token_balance(base_usdc, seeder_evm) == 200_000

                    # === (4) RESTART WITH FRESH VERIFIER DB: rehydrates without losing or double-counting ===
                    v0.close()
                    shutil.rmtree(v0_dir)
                    v0 = _make_v(0, v0_dir, _ok_block_probe, jitter=False)
                    r_rehyd = await v0.run_once(now=sim_now[0], ignore_jitter=True)
                    b_rehyd = next(
                        b for b in r_rehyd["bounties"] if b["bounty_id"] == q_agree.bounty_id
                    )
                    assert (
                        b_rehyd["challenged"] == 0
                    )  # epoch 1 pass hydrated -> no duplicate challenge
                    assert b_rehyd["passes_published"] == []  # relay already has [0, 1]
                    assert (
                        b_rehyd["vouchers_issued"] == []
                    )  # 200_000 voucher hydrated -> no double count
                    assert sorted(
                        int(r["epoch"]) for r in v0.ledger.list_escrow_passes(q_agree.bounty_id)
                    ) == [0, 1]

                    # Epoch 2 after fresh DB restart: both pass -> exact 300_000 (NOT 400_000 or 500_000!)
                    sim_now[0] = start_at + 2 * ep_len + 100
                    await v0.run_once(now=sim_now[0], ignore_jitter=True)
                    await v1.run_once(now=sim_now[0], ignore_jitter=True)
                    await v0.run_once(now=sim_now[0], ignore_jitter=True)

                    v_e2 = await _fetch_verified_vouchers(q_agree)
                    assert max(int(v["cumulative_amount"]) for v in v_e2) == 300_000
                    ms2 = select_claimable_milestone(
                        v_e2,
                        authorized_verifiers=[v.address for v in v_specs],
                        threshold=2,
                        already_claimed=200_000,
                    )
                    assert ms2 is not None and ms2["cumulative_amount"] == 300_000
                    await escrow.submit_escrow_tx(
                        rpc,
                        privkey=seeder_pk,
                        expected_chain_id=8453,
                        contract=canonical_contract,
                        calldata=evm.encode_claim(
                            q_agree.bounty_id_bytes32,
                            seeder_evm,
                            ms2["cumulative_amount"],
                            ms2["signatures"],
                        ),
                        wait=True,
                    )
                    assert await rpc.get_token_balance(base_usdc, seeder_evm) == 300_000
                finally:
                    v0_dis.close()
                    v1_dis.close()
                    if v0 is not None:
                        v0.close()
                    if v1 is not None:
                        v1.close()
                    stop_seeder.set()
                    await seeder_task

        asyncio.run(_run())
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


@pytest.mark.timeout(120)
def test_p1_rotating_verifier_pairs_converge_to_full_3x_and_anvil_claim(tmp_path: Path) -> None:
    """P1 regression on Anvil 8453: A+B pass e0, B+C pass e1, A+C pass e2 -> all three converge to 3x and claim pays 3x."""
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    _, usdc_deployed = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    pub_kp = KeyPair.from_hex("15" * 32)
    model_kp = KeyPair.from_hex("25" * 32)
    seeder_kp = KeyPair.from_hex("35" * 32)
    donor_pk, donor_addr = ANVIL_ACCOUNTS[0]
    seeder_pk, seeder_evm = ANVIL_ACCOUNTS[4]
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("c1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("c2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("c3" * 32)),
        ],
        key=lambda item: int(item[1], 16),
    )
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    data_dir, ev_m, m_body, _raw_t, meta = _make_disk_release(tmp_path, model_kp)

    proc, rpc_url = _start_anvil(chain_id=8453)
    try:

        async def _run() -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc, expected_chain_id=8453)
            if not await rpc.eth_get_code(evm.CREATE2_PROXY):
                await rpc.call("anvil_setCode", [evm.CREATE2_PROXY, CREATE2_PROXY_RUNTIME])
            nonce = await rpc.eth_get_transaction_count(donor_addr, "pending")
            raw_deploy, _ = escrow.sign_eip1559_tx(
                privkey=donor_pk,
                chain_id=8453,
                nonce=nonce,
                max_priority_fee_per_gas=1_000_000_000,
                max_fee_per_gas=50_000_000_000,
                gas_limit=3_000_000,
                to=evm.CREATE2_PROXY,
                value=0,
                data=evm.CREATE2_SALT + escrow_creation,
            )
            txd = await rpc.eth_send_raw_transaction(raw_deploy)
            assert int((await rpc.wait_for_receipt(txd))["status"], 16) == 1
            assert await rpc.eth_get_code(canonical_contract) == escrow_deployed
            await rpc.call("anvil_setCode", [base_usdc, "0x" + usdc_deployed.hex()])
            await rpc.call(
                "anvil_setStorageAt",
                [
                    base_usdc,
                    "0x" + (2).to_bytes(32, "big").hex(),
                    "0x" + (6).to_bytes(32, "big").hex(),
                ],
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=SEL_MINT + evm.encode_address(donor_addr) + evm.encode_uint256(50_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
            blk = await rpc.eth_get_block_by_number("latest")
            start_at = int(blk["timestamp"], 16) - 60
            ep_len = 43200
            q = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=m_body,
                manifest_event_id=ev_m.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_at,
                verifiers=offer_vs,
                threshold=2,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=bytes.fromhex(q.approve_calldata[2:]),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=canonical_contract,
                calldata=bytes.fromhex(q.create_bounty_calldata[2:]),
                wait=True,
            )
            ev_o = build_donation_offer_event(pub_kp, q, created_at=start_at)
            acc = build_bounty_accept(
                seeder_kp,
                bounty_id=q.bounty_id,
                sponsor_pubkey=pub_kp.pubkey_hex,
                btmh=meta.btmh,
                endpoint="127.0.0.1:6881",
                payout_address=seeder_evm,
                chain_asset="base/usdc",
                created_at=start_at + 1,
            )
            slot = build_slot_assignment(
                pub_kp,
                bounty_id=q.bounty_id,
                seeder_pubkey=seeder_kp.pubkey_hex,
                accept_event_id=acc.id,
                slot_index=0,
                subnet_key="127.0.0.0/24",
                status="assigned",
                payout_address=seeder_evm,
                created_at=start_at + 2,
            )
            peer_id = derive_peer_id(seeder_kp.pubkey_hex)
            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    for ev in (ev_m, ev_o, acc, slot):
                        await rp.publish(ev)

                sim_now = [start_at + 100]
                stop_seeder = asyncio.Event()

                async def _seeder_loop() -> None:
                    seen: set[str] = set()
                    async with RelayPool([relay.url], allow_loopback=True) as rp:
                        while not stop_seeder.is_set():
                            for ch_ev in await rp.query(
                                [{"kinds": [KIND_BOUNTY_CHALLENGE], "#p": [seeder_kp.pubkey_hex]}]
                            ):
                                if ch_ev.id in seen:
                                    continue
                                seen.add(ch_ev.id)
                                resp = answer_challenge(
                                    seeder_kp,
                                    ch_ev,
                                    sponsor_pubkey=ch_ev.pubkey,
                                    meta=meta,
                                    manifest_body=m_body,
                                    data_dir=data_dir,
                                    peer_id=peer_id,
                                    now=sim_now[0],
                                )
                                await rp.publish(resp)
                            await asyncio.sleep(0.03)

                async def _vouchers() -> list[dict[str, Any]]:
                    async with RelayPool([relay.url], allow_loopback=True) as rp:
                        evs = await rp.query(
                            [{"kinds": [KIND_BOUNTY_VOUCHER], "#t": [f"bounty:{q.bounty_id}"]}]
                        )
                    return [
                        verify_bounty_voucher(
                            ev,
                            expected_pubkey=ev.pubkey,
                            offer=q.offer_body,
                            sponsor_pubkey=pub_kp.pubkey_hex,
                        )
                        for ev in evs
                        if not get_d_tag(ev).startswith("passes:")
                    ]

                seeder_task = asyncio.create_task(_seeder_loop())
                vs = [
                    PublicVerifierService(
                        raw_vs[i][2],
                        raw_vs[i][0],
                        VerifierConfig(
                            state_dir=tmp_path / f"p1_v{i}",
                            relays=(relay.url,),
                            rpc_urls={8453: rpc_url},
                            jitter_enabled=False,
                            publish_pace_s=0.0,
                            response_poll_interval_s=0.05,
                            allow_loopback=True,
                        ),
                        clock=lambda: sim_now[0],
                        pacer=RelayPublishPacer(0.0),
                        probe_fn=_ok_block_probe,
                    )
                    for i in range(3)
                ]
                try:
                    # Epoch 0: A + B pass (C offline) -> 100_000
                    await vs[0].run_once(now=sim_now[0], ignore_jitter=True)
                    await vs[1].run_once(now=sim_now[0], ignore_jitter=True)
                    await vs[0].run_once(now=sim_now[0], ignore_jitter=True)
                    ms0 = select_claimable_milestone(
                        await _vouchers(),
                        authorized_verifiers=[v.address for v in v_specs],
                        threshold=2,
                        already_claimed=0,
                    )
                    assert ms0 is not None and ms0["cumulative_amount"] == 100_000

                    # Epoch 1: B + C pass (A offline) -> BOTH B and C converge to 200_000!
                    sim_now[0] = start_at + ep_len + 100
                    await vs[1].run_once(now=sim_now[0], ignore_jitter=True)
                    await vs[2].run_once(now=sim_now[0], ignore_jitter=True)
                    await vs[1].run_once(now=sim_now[0], ignore_jitter=True)
                    ms1 = select_claimable_milestone(
                        await _vouchers(),
                        authorized_verifiers=[v.address for v in v_specs],
                        threshold=2,
                        already_claimed=0,
                    )
                    assert ms1 is not None and ms1["cumulative_amount"] == 200_000

                    # Epoch 2: A + C pass (B offline), then B wakes up -> ALL THREE converge to 300_000!
                    sim_now[0] = start_at + 2 * ep_len + 100
                    await vs[0].run_once(now=sim_now[0], ignore_jitter=True)
                    await vs[2].run_once(now=sim_now[0], ignore_jitter=True)
                    await vs[0].run_once(now=sim_now[0], ignore_jitter=True)
                    await vs[1].run_once(now=sim_now[0], ignore_jitter=True)

                    all_v = await _vouchers()
                    signers_300 = {
                        v["verifier"] for v in all_v if int(v["cumulative_amount"]) == 300_000
                    }
                    assert len(signers_300) == 3, all_v
                    ms2 = select_claimable_milestone(
                        all_v,
                        authorized_verifiers=[v.address for v in v_specs],
                        threshold=2,
                        already_claimed=0,
                    )
                    assert ms2 is not None and ms2["cumulative_amount"] == 300_000
                    await escrow.submit_escrow_tx(
                        rpc,
                        privkey=seeder_pk,
                        expected_chain_id=8453,
                        contract=canonical_contract,
                        calldata=evm.encode_claim(
                            q.bounty_id_bytes32,
                            seeder_evm,
                            ms2["cumulative_amount"],
                            ms2["signatures"],
                        ),
                        wait=True,
                    )
                    assert await rpc.get_token_balance(base_usdc, seeder_evm) == 300_000
                finally:
                    for v in vs:
                        v.close()
                    stop_seeder.set()
                    await seeder_task

        asyncio.run(_run())
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


def test_q4_q5_q8_incremental_sync_m14_import_guard_and_grace_funding_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regressions for q5 (M14 existing-verdict import guard), q4 (incremental since sync + heartbeat), q8 (grace unfunded backoff)."""
    from shardbee.bounty.events import build_bounty_voucher
    from shardbee.payments.ledger import PaymentLedger

    # q5: M14 default import_escrow_voucher rejects import when a failed verdict exists; X1 opt-in allows it without clobbering passed=0.
    led = PaymentLedger(":memory:")
    try:
        seeder_kp = KeyPair.from_hex("36" * 32)
        v_kp = KeyPair.from_hex("a6" * 32)
        bid_q5 = "ab" * 16
        assert (
            led.commit_escrow_failing_verdict(
                bounty_id=bid_q5, epoch=1, seeder_pubkey=seeder_kp.pubkey_hex, reason="too_slow"
            )
            == "ok"
        )
        assert not led.import_escrow_voucher(
            bounty_id=bid_q5,
            epoch=1,
            seeder_pubkey=seeder_kp.pubkey_hex,
            seeder_evm=ANVIL_ACCOUNTS[4][1],
            cumulative_atomic=100_000,
            voucher_event_id="11" * 32,
            voucher_json="{}",
        )
        assert led.list_escrow_awards(bid_q5) == []
        assert led.import_escrow_voucher(
            bounty_id=bid_q5,
            epoch=1,
            seeder_pubkey=seeder_kp.pubkey_hex,
            seeder_evm=ANVIL_ACCOUNTS[4][1],
            cumulative_atomic=100_000,
            voucher_event_id="11" * 32,
            voucher_json="{}",
            allow_existing_verdict=True,
        )
        assert len(led.list_escrow_awards(bid_q5)) == 1
        assert led.list_escrow_verdicts(bid_q5)[0]["passed"] == 0
    finally:
        led.close()

    # q4 + q8: incremental `since` filter on cycle 2, and unfunded grace offer skips relay sync + backs off.
    pub_kp = KeyPair.from_hex("17" * 32)
    model_kp = KeyPair.from_hex("27" * 32)
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("d1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("d2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("d3" * 32)),
        ],
        key=lambda item: int(item[1], 16),
    )
    offer_vs = [{"address": a, "nostr_pubkey": kp.pubkey_hex} for _, a, kp in raw_vs]
    _dd, ev_m, m_body, _rt, _meta = _make_disk_release(tmp_path, model_kp)
    start_active = 1_800_000_000
    q_active = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=ev_m.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=start_active,
        verifiers=offer_vs,
        threshold=2,
    )
    q_grace_unfunded = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=ev_m.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=start_active - 3_000_000,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_active = build_donation_offer_event(pub_kp, q_active, created_at=start_active)
    ev_grace = build_donation_offer_event(
        pub_kp, q_grace_unfunded, created_at=start_active - 3_000_000
    )
    sig_old = escrow.sign_voucher(
        raw_vs[0][0],
        chain_id=8453,
        contract=evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        bounty_id_bytes32=q_active.bounty_id_bytes32,
        seeder=ANVIL_ACCOUNTS[4][1],
        cumulative_amount=100_000,
    )
    old_p_ev = build_bounty_passes(
        raw_vs[0][2],
        pub_kp.pubkey_hex,
        q_active.bounty_id,
        v_kp.pubkey_hex,
        ANVIL_ACCOUNTS[4][1],
        raw_vs[0][1],
        [0],
        created_at=start_active + 500,
    )
    old_v_ev = build_bounty_voucher(
        raw_vs[0][2],
        sponsor_pubkey=pub_kp.pubkey_hex,
        bounty_id=q_active.bounty_id,
        bounty_id_bytes32=q_active.bounty_id_bytes32,
        chain_id=8453,
        contract=evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        token=evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
        seeder_pubkey=v_kp.pubkey_hex,
        seeder=ANVIL_ACCOUNTS[4][1],
        cumulative_amount=100_000,
        through_epoch=0,
        verifier=raw_vs[0][1],
        signature=sig_old,
        created_at=start_active + 1000,
    )

    from shardbee.donations import verifier as ver_mod

    sync_filters: list[tuple[str | None, dict[str, Any]]] = []
    real_sync = ver_mod._sync_bounty

    async def _spy_sync(*args: Any, **kwargs: Any) -> Any:
        if KIND_BOUNTY_VOUCHER in args[2]:
            sync_filters.append((kwargs.get("bounty_id"), dict(kwargs.get("extra_filter") or {})))
        return await real_sync(*args, **kwargs)

    monkeypatch.setattr(ver_mod, "_sync_bounty", _spy_sync)

    funding_calls: list[str] = []

    async def _fake_verify_onchain(_rpc: Any, **kwargs: Any) -> Any:
        bid32 = str(kwargs["bounty_id_bytes32"]).lower()
        funding_calls.append(bid32)
        if bid32 == q_active.bounty_id_bytes32.lower():
            return escrow.OnChainBounty(
                sponsor=ANVIL_ACCOUNTS[0][1],
                token=evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
                deposited=q_active.amount_atomic,
                remaining=q_active.amount_atomic,
                claim_deadline=q_active.claim_deadline,
                threshold=2,
                verifiers=tuple(v["address"] for v in offer_vs),
            )
        raise escrow.EscrowError("not funded")

    monkeypatch.setattr(ver_mod, "verify_escrow_onchain", _fake_verify_onchain)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                for ev in (ev_m, ev_active, ev_grace, old_p_ev, old_v_ev):
                    await rp.publish(ev)
            now_t = start_active + 1200
            assert q_grace_unfunded.end_at <= now_t < q_grace_unfunded.claim_deadline
            cfg = VerifierConfig(
                state_dir=tmp_path / "ver_q4_q8",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                jitter_enabled=True,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with PublicVerifierService(
                raw_vs[0][2],
                raw_vs[0][0],
                cfg,
                clock=lambda: now_t,
                pacer=RelayPublishPacer(0.0),
                probe_fn=_ok_block_probe,
            ) as ver:
                # Cycle 1: active bounty hydrates (no since); unfunded grace bounty hits funding once and skips 33013 sync!
                ver.state.get_or_create_schedule(q_active.bounty_id, 0, scheduled_at=now_t + 300)
                await ver.run_once(now=now_t, ignore_jitter=False)
                assert any(b == q_active.bounty_id and "since" not in f for b, f in sync_filters)
                assert not any(b == q_grace_unfunded.bounty_id for b, _ in sync_filters)
                assert funding_calls.count(q_grace_unfunded.bounty_id_bytes32.lower()) == 1

                # Cycle 2: active bounty syncs incrementally WITH since; unfunded grace bounty stays backed off (0 RPC, 0 sync)!
                sync_filters.clear()
                await ver.run_once(now=now_t + 5, ignore_jitter=False)
                active_c2 = [f for b, f in sync_filters if b == q_active.bounty_id]
                assert (
                    len(active_c2) == 1 and int(active_c2[0].get("since", 0)) == start_active + 100
                )
                assert not any(b == q_grace_unfunded.bounty_id for b, _ in sync_filters)
                assert funding_calls.count(q_grace_unfunded.bounty_id_bytes32.lower()) == 1
                assert (cfg.state_dir / "heartbeat").exists()

    asyncio.run(_run())


def test_q2_q7_response_first_seen_and_ipv6_slot_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regressions for q2 (timely response first_seen beats slow relay return) and q7 (IPv6 slot skipped without aborting IPv4 slot)."""
    import time as _time

    from shardbee.bounty.events import build_bounty_offer, manifest_digest, verify_bounty_offer
    from shardbee.constants import KIND_BOUNTY_RESPONSE
    from shardbee.donations import verifier as ver_mod

    pub_kp = KeyPair.from_hex("18" * 32)
    model_kp = KeyPair.from_hex("28" * 32)
    ipv6_seeder = KeyPair.from_hex("38" * 32)
    ipv4_seeder = KeyPair.from_hex("39" * 32)
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("e1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("e2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("e3" * 32)),
        ],
        key=lambda item: int(item[1], 16),
    )
    offer_vs = [{"address": a, "nostr_pubkey": kp.pubkey_hex} for _, a, kp in raw_vs]
    data_dir, ev_m, m_body, _rt, meta = _make_disk_release(tmp_path, model_kp)
    now_i = int(_time.time())
    start_at = now_i - 60
    ev_o = build_bounty_offer(
        pub_kp,
        manifest_dig=manifest_digest(m_body),
        btmh=meta.btmh,
        revision=m_body["revision"],
        repo=m_body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="base/usdc",
        amount_per_epoch="0.10",
        budget="10.00",
        max_slots=2,
        start_at=start_at,
        end_at=start_at + 43200 * 10,
        epoch_length_s=43200,
        challenge_deadline_s=2,
        k_blocks=4,
        settlement={
            "mode": evm.ESCROW_MODE_EVM_V1,
            "chain_id": 8453,
            "contract": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": ANVIL_ACCOUNTS[0][1],
            "offer_nonce": "ee" * 32,
            "verifiers": offer_vs,
            "threshold": 2,
            "claim_deadline": start_at + 43200 * 10 + 14 * 86400,
        },
        created_at=start_at,
    )
    o_body = verify_bounty_offer(ev_o)
    bid = o_body["bounty_id"]
    acc_v6 = build_bounty_accept(
        ipv6_seeder,
        bounty_id=bid,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="[::1]:6881",
        payout_address=ANVIL_ACCOUNTS[5][1],
        chain_asset="base/usdc",
        created_at=start_at + 1,
    )
    sl_v6 = build_slot_assignment(
        pub_kp,
        bounty_id=bid,
        seeder_pubkey=ipv6_seeder.pubkey_hex,
        accept_event_id=acc_v6.id,
        slot_index=0,
        subnet_key="::/48",
        status="assigned",
        payout_address=ANVIL_ACCOUNTS[5][1],
        created_at=start_at + 2,
    )
    acc_v4 = build_bounty_accept(
        ipv4_seeder,
        bounty_id=bid,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="127.0.0.1:6882",
        payout_address=ANVIL_ACCOUNTS[4][1],
        chain_asset="base/usdc",
        created_at=start_at + 1,
    )
    sl_v4 = build_slot_assignment(
        pub_kp,
        bounty_id=bid,
        seeder_pubkey=ipv4_seeder.pubkey_hex,
        accept_event_id=acc_v4.id,
        slot_index=1,
        subnet_key="127.0.0.0/24",
        status="assigned",
        payout_address=ANVIL_ACCOUNTS[4][1],
        created_at=start_at + 2,
    )

    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "127.0.0.1")

    async def _ok_onchain(*_a: Any, **_kw: Any) -> Any:
        return escrow.OnChainBounty(
            sponsor=ANVIL_ACCOUNTS[0][1],
            token=evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            deposited=10_000_000,
            remaining=10_000_000,
            claim_deadline=o_body["settlement"]["claim_deadline"],
            threshold=2,
            verifiers=tuple(v["address"] for v in offer_vs),
        )

    monkeypatch.setattr(ver_mod, "verify_escrow_onchain", _ok_onchain)

    # Simulate q2: slow second relay delays `_sync_bounty` return by 2.4s (> 2s deadline) AFTER first_seen was already stored timely!
    real_sync = ver_mod._sync_bounty

    async def _delayed_resp_sync(*args: Any, **kwargs: Any) -> Any:
        res = await real_sync(*args, **kwargs)
        if KIND_BOUNTY_RESPONSE in args[2] and res:
            await asyncio.sleep(2.4)
        return res

    monkeypatch.setattr(ver_mod, "_sync_bounty", _delayed_resp_sync)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                for ev in (ev_m, ev_o, acc_v6, sl_v6, acc_v4, sl_v4):
                    await rp.publish(ev)

            stop = asyncio.Event()
            p4 = derive_peer_id(ipv4_seeder.pubkey_hex)

            async def _v4_responder() -> None:
                seen: set[str] = set()
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    while not stop.is_set():
                        for ch_ev in await rp.query(
                            [{"kinds": [KIND_BOUNTY_CHALLENGE], "#p": [ipv4_seeder.pubkey_hex]}]
                        ):
                            if ch_ev.id in seen:
                                continue
                            seen.add(ch_ev.id)
                            resp = answer_challenge(
                                ipv4_seeder,
                                ch_ev,
                                sponsor_pubkey=ch_ev.pubkey,
                                meta=meta,
                                manifest_body=m_body,
                                data_dir=data_dir,
                                peer_id=p4,
                                now=int(_time.time()),
                            )
                            await rp.publish(resp)
                        await asyncio.sleep(0.03)

            t_resp = asyncio.create_task(_v4_responder())
            try:
                cfg = VerifierConfig(
                    state_dir=tmp_path / "ver_q2_q7",
                    relays=(relay.url,),
                    rpc_urls={8453: "http://127.0.0.1:1"},
                    jitter_enabled=False,
                    publish_pace_s=0.0,
                    response_poll_interval_s=0.05,
                    allow_loopback=True,
                )
                with PublicVerifierService(
                    raw_vs[0][2],
                    raw_vs[0][0],
                    cfg,
                    pacer=RelayPublishPacer(0.0),
                    probe_fn=_ok_block_probe,
                ) as ver:
                    res = await ver.run_once(now=None, ignore_jitter=True)
                    b_res = next(b for b in res["bounties"] if b["bounty_id"] == bid)
                    assert b_res["phase"] == "verified"
                    assert ipv6_seeder.pubkey_hex in b_res["egress_skipped"]
                    assert b_res["failed_reasons"] == {}
                    assert len(b_res["passes_published"]) == 1
            finally:
                stop.set()
                await t_resp

    asyncio.run(_run())


def test_r1_r5_future_timestamp_late_second_relay_and_all_egress_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1: future-timestamped peer pass cannot poison since cursor; late pass on a second relay is picked up. R5: all-egress-skipped marks epoch completed."""
    from shardbee.donations import verifier as ver_mod

    pub_kp = KeyPair.from_hex("61" * 32)
    model_kp = KeyPair.from_hex("62" * 32)
    seeder_kp = KeyPair.from_hex("63" * 32)
    dummy_kp = KeyPair.from_hex("64" * 32)
    seeder_evm = ANVIL_ACCOUNTS[4][1]
    dummy_evm = ANVIL_ACCOUNTS[5][1]
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("e1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("e2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("e3" * 32)),
        ],
        key=lambda item: int(item[1], 16),
    )
    offer_vs = [{"address": a, "nostr_pubkey": kp.pubkey_hex} for _, a, kp in raw_vs]
    _dd, ev_m, m_body, _rt, meta = _make_disk_release(tmp_path, model_kp)
    base_now = 1_800_000_000
    q = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=ev_m.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=base_now,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_o = build_donation_offer_event(pub_kp, q, created_at=base_now)
    bid = q.bounty_id

    async def _ok_funded(_rpc: Any, **_kw: Any) -> Any:
        return escrow.OnChainBounty(
            sponsor=ANVIL_ACCOUNTS[0][1],
            token=q.token_address,
            deposited=q.amount_atomic,
            remaining=q.amount_atomic,
            claim_deadline=q.claim_deadline,
            threshold=2,
            verifiers=tuple(v["address"] for v in offer_vs),
        )

    monkeypatch.setattr(ver_mod, "verify_escrow_onchain", _ok_funded)

    async def _run() -> None:
        # 1. R1a: future-timestamped V2 record (+590s) must clamp cursor to now and not hide V1's pass at +20s.
        async with FakeRelay() as r1, FakeRelay() as r2:
            poison_ev = build_bounty_passes(
                raw_vs[2][2],
                pub_kp.pubkey_hex,
                bid,
                dummy_kp.pubkey_hex,
                dummy_evm,
                raw_vs[2][1],
                [0],
                created_at=base_now + 590,
            )
            v0_pass = build_bounty_passes(
                raw_vs[0][2],
                pub_kp.pubkey_hex,
                bid,
                seeder_kp.pubkey_hex,
                seeder_evm,
                raw_vs[0][1],
                [0],
                created_at=base_now + 10,
            )
            for ev in (ev_m, ev_o, poison_ev, v0_pass):
                r1.inject_event(ev)
                r2.inject_event(ev)

            cfg = VerifierConfig(
                state_dir=tmp_path / "ver_r1",
                relays=(r1.url, r2.url),
                rpc_urls={8453: "http://127.0.0.1:1"},
                jitter_enabled=True,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with PublicVerifierService(
                raw_vs[0][2],
                raw_vs[0][0],
                cfg,
                clock=lambda: base_now + 10,
                pacer=RelayPublishPacer(0.0),
                probe_fn=_ok_block_probe,
            ) as ver:
                ver.state.get_or_create_schedule(bid, 0, scheduled_at=base_now + 5000)
                await ver.run_once(now=base_now + 10, ignore_jitter=False)
                # Cursor clamped to now (base_now + 10), NOT poisoned to base_now + 590!
                assert ver._last_33013_sync.get(bid, 0) <= base_now + 10

                # V1 publishes honest pass at base_now + 20; V0 picks it up on next cycle and issues 1x voucher.
                v1_pass = build_bounty_passes(
                    raw_vs[1][2],
                    pub_kp.pubkey_hex,
                    bid,
                    seeder_kp.pubkey_hex,
                    seeder_evm,
                    raw_vs[1][1],
                    [0],
                    created_at=base_now + 20,
                )
                r1.inject_event(v1_pass)
                res2 = await ver.run_once(now=base_now + 40, ignore_jitter=False)
                b2 = next(b for b in res2["bounties"] if b["bounty_id"] == bid)
                assert len(b2["vouchers_issued"]) == 1

                # 2. R1b: an older epoch-1 pass (>900s behind cursor) appearing late ONLY on r2 is picked up on epoch boundary / grace full resync!
                # First advance cursor well ahead at base_now + 4000 via a newer V2 event on r1.
                newer_v2 = build_bounty_passes(
                    raw_vs[2][2],
                    pub_kp.pubkey_hex,
                    bid,
                    dummy_kp.pubkey_hex,
                    dummy_evm,
                    raw_vs[2][1],
                    [0, 1],
                    created_at=base_now + 4000,
                )
                r1.inject_event(newer_v2)
                await ver.run_once(now=base_now + 4000, ignore_jitter=False)
                assert ver._last_33013_sync[bid] == base_now + 4000

                # Late V1 pass with created_at = base_now + 50 (< 4000 - 900) arrives ONLY on r2!
                v1_late = build_bounty_passes(
                    raw_vs[1][2],
                    pub_kp.pubkey_hex,
                    bid,
                    seeder_kp.pubkey_hex,
                    seeder_evm,
                    raw_vs[1][1],
                    [0, 1],
                    created_at=base_now + 50,
                )
                v0_ep1 = build_bounty_passes(
                    raw_vs[0][2],
                    pub_kp.pubkey_hex,
                    bid,
                    seeder_kp.pubkey_hex,
                    seeder_evm,
                    raw_vs[0][1],
                    [0, 1],
                    created_at=base_now + 60,
                )
                r2.inject_event(v1_late)
                r2.inject_event(v0_ep1)

                # On entering epoch 1 (base_now + 43200), periodic full resync picks up r2's late pass and upgrades voucher to 2x!
                ver.state.get_or_create_schedule(bid, 1, scheduled_at=base_now + 43200 + 5000)
                res_ep1 = await ver.run_once(now=base_now + 43200 + 10, ignore_jitter=False)
                b_ep1 = next(b for b in res_ep1["bounties"] if b["bounty_id"] == bid)
                assert len(b_ep1["vouchers_issued"]) == 1

        # 3. R5: all-egress-skipped IPv6-only bounty marks epoch completed!
        monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "127.0.0.1")
        monkeypatch.delenv("SHARDBEE_FORBIDDEN_BT_IPS", raising=False)
        ipv6_acc = build_bounty_accept(
            seeder_kp,
            bounty_id=bid,
            sponsor_pubkey=pub_kp.pubkey_hex,
            btmh=meta.btmh,
            endpoint="[::1]:6881",
            payout_address=seeder_evm,
            chain_asset="base/usdc",
            created_at=base_now + 5,
        )
        ipv6_slot = build_slot_assignment(
            pub_kp,
            bounty_id=bid,
            seeder_pubkey=seeder_kp.pubkey_hex,
            accept_event_id=ipv6_acc.id,
            slot_index=0,
            subnet_key="::/48",
            status="assigned",
            payout_address=seeder_evm,
            created_at=base_now + 6,
        )
        async with FakeRelay() as r_v6:
            for ev in (ev_m, ev_o, ipv6_acc, ipv6_slot):
                r_v6.inject_event(ev)
            cfg_v6 = VerifierConfig(
                state_dir=tmp_path / "ver_r5",
                relays=(r_v6.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                jitter_enabled=True,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with PublicVerifierService(
                raw_vs[0][2],
                raw_vs[0][0],
                cfg_v6,
                clock=lambda: base_now + 100,
                pacer=RelayPublishPacer(0.0),
                probe_fn=_ok_block_probe,
            ) as ver_v6:
                ver_v6.state.get_or_create_schedule(bid, 0, scheduled_at=base_now + 10)
                res_v6 = await ver_v6.run_once(now=base_now + 100, ignore_jitter=False)
                b_v6 = next(b for b in res_v6["bounties"] if b["bounty_id"] == bid)
                assert b_v6["challenged"] == 0
                assert b_v6["egress_skipped"] == [seeder_kp.pubkey_hex]
                _, comp_at = ver_v6.state.get_or_create_schedule(bid, 0, scheduled_at=base_now + 10)
                assert comp_at > 0

    asyncio.run(_run())
