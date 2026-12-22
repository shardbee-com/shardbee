"""Offline end-to-end test for `shardbee seedbox --earn` on non-forked Anvil (Base 8453)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import ipaddress
import json
import socket
import time
from pathlib import Path

import pytest

from shardbee import cli, evm
from shardbee.bounty.donate_recipe import build_donation_offer_draft, parse_public_verifiers_spec
from shardbee.constants import DONATION_PUBLISHER_ENV, KIND_BOUNTY_ACCEPT, PUBLIC_VERIFIERS_ENV
from shardbee.donations.common import RelayPublishPacer
from shardbee.donations.publisher import DonationPublisher, PublisherConfig
from shardbee.donations.verifier import PublicVerifierService, VerifierConfig
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.nostr.keys import KeyPair
from shardbee.payments import escrow
from shardbee.seedbox import Seedbox, SeedboxConfig, parse_byte_size
from shardbee.seedbox_earn import SeedboxEarner
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker
from tests.test_escrow_anvil_e2e import (
    ANVIL_ACCOUNTS,
    _free_port,
    _start_anvil,
    _wait_for_anvil,
)
from tests.test_m15_donations_e2e import _deploy_canonical_escrow_and_token, _erc20_balance
from tests.test_seedbox import _make_hybrid_release, _stage_hybrid_files


@pytest.mark.timeout(240)
def test_seedbox_earn_offline_anvil_e2e(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))

    # 1. Environment: clean forbidden/outgoing/RPC vars; configure test publisher & public verifiers
    for var in (
        "SHARDBEE_FORBIDDEN_BT_IPS",
        "SHARDBEE_BT_OUTGOING",
        "SHARDBEE_RPC_BASE",
        "SHARDBEE_RPC_ARBITRUM",
        "SHARDBEE_RPC_POLYGON",
    ):
        monkeypatch.delenv(var, raising=False)

    pub_kp = KeyPair.from_hex("71" * 32)
    model_kp = KeyPair.from_hex("72" * 32)
    donor_pk, donor_addr = ANVIL_ACCOUNTS[0]
    _, payout_addr = ANVIL_ACCOUNTS[4]
    claimer_pk, _ = ANVIL_ACCOUNTS[5]

    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("81" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("82" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("83" * 32)),
        ],
        key=lambda item: int(item[1], 16),
    )
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]

    monkeypatch.setenv(
        PUBLIC_VERIFIERS_ENV,
        json.dumps([{"address": v.address, "npub": v.npub} for v in v_specs]),
    )
    monkeypatch.setenv(DONATION_PUBLISHER_ENV, pub_kp.npub)
    monkeypatch.setenv("TEST_SEEDBOX_EARN_CLAIM_PK", claimer_pk)

    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    # 2. Chain: non-forked Base 8453 Anvil, canonical escrow + Base USDC mock
    proc, rpc_url = _start_anvil(chain_id=8453)
    try:

        async def _run(tracker: FakeTracker) -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc, expected_chain_id=8453)
            await _deploy_canonical_escrow_and_token(
                rpc,
                chain_id=8453,
                deployer_pk=donor_pk,
                deployer_addr=donor_addr,
                token_address=base_usdc,
                token_artifact="MockTokens.sol/MockERC20.json",
                mint_to=donor_addr,
                mint_amount=50_000_000,
            )
            monkeypatch.setenv("SHARDBEE_RPC_BASE", rpc_url)

            # 3. Seedbox: publish signed hybrid release with inline torrent and 4 weight files (k=4)
            src_dir = tmp_path / "src_release"
            hdd_dir = tmp_path / "hdd_data"
            ssd_dir = tmp_path / "ssd_state"
            hdd_dir.mkdir()

            files_map = {
                "config.json": b'{"model":"seedbox-earn-e2e"}\n' * 16,
                "shard-1.safetensors": b"S1-E2E-BLOCK" * 2048,
                "shard-2.safetensors": b"S2-E2E-BLOCK" * 2048,
                "shard-3.safetensors": b"S3-E2E-BLOCK" * 2048,
                "shard-4.safetensors": b"S4-E2E-BLOCK" * 2048,
            }
            ev_m, body_m, raw_t, rev, _btih, btmh = _make_hybrid_release(
                model_kp,
                "org/seedbox-earn-e2e",
                files_map,
                trackers=[tracker.announce_url],
                inline_torrent=True,
                created_at=int(time.time()) - 120,
            )
            _stage_hybrid_files(src_dir, rev, files_map)

            async with FakeRelay() as relay:
                relay.inject_event(ev_m)

                src_eng = LibtorrentEngine(
                    SessionConfig(
                        listen_interfaces=f"{loopback}:0",
                        enable_dht=False,
                        ssrf_mitigation=False,
                        allow_loopback_urls=True,
                    )
                )
                src_eng.start()
                bt_port = _free_port()
                ns = argparse.Namespace(
                    earn=True,
                    once=False,
                    allow_primary_ip=False,
                    max_bounties=25,
                    payout_address=payout_addr,
                    endpoint=f"{loopback}:{bt_port}",
                    allow_loopback=True,
                    forbid_bt_ip=[],
                    bt_listen=f"{loopback}:{bt_port}",
                )
                earner = SeedboxEarner.open(
                    ns,
                    relays=(relay.url,),
                    state_dir=ssd_dir,
                    poll_interval_s=0.2,
                    enroll_interval_s=1.0,
                )
                publisher = DonationPublisher(
                    pub_kp,
                    PublisherConfig(
                        state_dir=tmp_path / "pub_state",
                        relays=(relay.url,),
                        rpc_urls={8453: rpc_url},
                        confirmations={8453: 0},
                        start_blocks={8453: 0},
                        public_verifiers=v_specs,
                        publish_pace_s=0.0,
                        allow_loopback=True,
                    ),
                    pacer=RelayPublishPacer(min_interval_s=0.0),
                )
                verifiers = [
                    PublicVerifierService(
                        v_kp,
                        v_evm_pk,
                        VerifierConfig(
                            state_dir=tmp_path / f"verifier_{idx}",
                            relays=(relay.url,),
                            rpc_urls={8453: rpc_url},
                            allow_loopback=True,
                            jitter_enabled=False,
                            publish_pace_s=0.0,
                            response_poll_interval_s=0.1,
                        ),
                        pacer=RelayPublishPacer(min_interval_s=0.0),
                    )
                    for idx, (v_evm_pk, _v_addr, v_kp) in enumerate(raw_vs)
                ]
                try:
                    k_src = src_eng.add_torrent(raw_t, src_dir, trackers=[tracker.announce_url])
                    await src_eng.wait_complete(k_src, timeout=20.0)

                    cfg = SeedboxConfig(
                        data_dir=hdd_dir,
                        state_dir=ssd_dir,
                        max_disk_bytes=parse_byte_size("50MB"),
                        min_free_bytes=0,
                        relays=(relay.url,),
                        publishers=(model_kp.pubkey_hex,),
                        official_publishers=frozenset({model_kp.pubkey_hex}),
                        bt_listen=f"{loopback}:{bt_port}",
                        enable_dht=False,
                        allow_loopback=True,
                        include_primary_tracker=False,
                        extra_trackers=(tracker.announce_url,),
                        peer_fingerprint=earner.peer_fingerprint,
                    )
                    async with Seedbox(
                        cfg,
                        disk_free_fn=lambda _p: 100 * 1024 * 1024,
                        local_ips_fn=lambda: frozenset({loopback}),
                        peer_hints={btmh: (loopback, src_eng.listen_port)},
                        is_enrolled=earner.is_enrolled,
                    ) as sb:
                        assert sb.engine is not None and sb.store is not None
                        assert sb.engine.listen_port == bt_port

                        # 4. Completion
                        res = await sb.poll_once()
                        assert res["admitted"] == 1
                        await sb.engine.wait_complete(btmh, timeout=30.0)
                        await sb.save_all_resume_data()
                        row = sb.store.get_swarm(btmh)
                        assert row is not None and row["completed_at"] is not None
                        src_eng.stop()

                        # 5. Funding on Base 8453 with real wall-clock start_at = now - 60
                        draft = build_donation_offer_draft(
                            publisher_pubkey=pub_kp.pubkey_hex,
                            manifest_body=body_m,
                            manifest_event_id=ev_m.id,
                            sponsor_address=donor_addr,
                            chain_id=8453,
                            token="USDC",
                            amount_or_atomic="10.00",
                            start_at=int(time.time()) - 60,
                            verifiers=offer_vs,
                            threshold=2,
                        )
                        await escrow.submit_escrow_tx(
                            rpc,
                            privkey=donor_pk,
                            expected_chain_id=8453,
                            contract=base_usdc,
                            calldata=bytes.fromhex(draft.approve_calldata[2:]),
                            wait=True,
                            expected_runtime_code_hash=None,
                            expected_contract_address=None,
                        )
                        await escrow.submit_escrow_tx(
                            rpc,
                            privkey=donor_pk,
                            expected_chain_id=8453,
                            contract=canonical_contract,
                            calldata=bytes.fromhex(draft.create_bounty_calldata[2:]),
                            wait=True,
                            expected_runtime_code_hash=None,
                            expected_contract_address=None,
                        )
                        pub_stats = await publisher.run_once(reconcile_slots=False)
                        assert pub_stats["chains"][8453]["counts"]["published"] == 1, pub_stats

                        # 6. Enrollment + real reachability probe -> slot assigned
                        async with earner.running(sb):
                            deadline = time.monotonic() + 30.0
                            accepted = False
                            while time.monotonic() < deadline:
                                accs = [
                                    e
                                    for e in relay.all_events()
                                    if e.kind == KIND_BOUNTY_ACCEPT
                                    and e.pubkey == earner.pubkey_hex
                                ]
                                if accs and earner.is_enrolled(btmh):
                                    accepted = True
                                    break
                                await asyncio.sleep(0.1)
                            assert accepted, "seedbox did not publish bounty accept on relay"

                            slot_reports = await publisher.reconcile_live_slots()
                            assert any(
                                r.get("bounty_id") == draft.bounty_id
                                and len(r.get("slots_published") or []) >= 1
                                for r in slot_reports
                            ), slot_reports

                            # 7. Quorum on real wall clock with real BT block probes: V0, V1, V0
                            r0 = await verifiers[0].run_once(ignore_jitter=True)
                            r1 = await verifiers[1].run_once(ignore_jitter=True)
                            r0c = await verifiers[0].run_once(ignore_jitter=True)
                            assert any(
                                b["bounty_id"] == draft.bounty_id
                                and len(b.get("passes_published") or []) == 1
                                for b in r0["bounties"]
                            ), r0
                            assert any(
                                b["bounty_id"] == draft.bounty_id
                                and len(b.get("vouchers_published") or []) == 1
                                for b in r1["bounties"]
                            ), r1
                            assert any(
                                b["bounty_id"] == draft.bounty_id
                                and len(b.get("vouchers_published") or []) == 1
                                for b in r0c["bounties"]
                            ), r0c
                            assert earner.status()["challenges_answered"] >= 2

                        # 8. Claim from an unrelated Anvil account with NO seedbox key!
                        bal_before = await _erc20_balance(rpc, base_usdc, payout_addr)
                        claim_home = tmp_path / "unrelated_claimer_home"

                        def _run_claim() -> tuple[int, dict[str, object]]:
                            buf = io.StringIO()
                            with contextlib.redirect_stdout(buf):
                                rc = cli.main(
                                    [
                                        "--home",
                                        str(claim_home),
                                        "bounty",
                                        "claim",
                                        draft.bounty_id,
                                        "--address",
                                        payout_addr,
                                        "--rpc-url",
                                        rpc_url,
                                        "--private-key-env",
                                        "TEST_SEEDBOX_EARN_CLAIM_PK",
                                        "--wait",
                                        "--relay",
                                        relay.url,
                                        "--allow-loopback",
                                    ]
                                )
                            return rc, json.loads(buf.getvalue())

                        rc_claim, out_claim = await asyncio.to_thread(_run_claim)
                        assert rc_claim == 0, out_claim
                        bal_after = await _erc20_balance(rpc, base_usdc, payout_addr)
                        expected_claimed = int(str(out_claim["claimable_delta_atomic"]))
                        assert expected_claimed == 10_000_000 // (2 * 50)
                        assert bal_after - bal_before == expected_claimed
                finally:
                    with contextlib.suppress(Exception):
                        src_eng.stop()
                    for v in verifiers:
                        with contextlib.suppress(Exception):
                            v.close()
                    with contextlib.suppress(Exception):
                        publisher.close()
                    earner.close()

        with FakeTracker() as tracker:
            asyncio.run(_run(tracker))
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=10)

    cap = capsys.readouterr()
    assert "nsec1" not in cap.out and "nsec1" not in cap.err
