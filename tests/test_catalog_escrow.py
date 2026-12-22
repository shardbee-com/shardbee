"""M11 Step 5 catalog tests: Nostr-only escrow indexing, testnet drop, claimable window, cache t_edge, copy-only UI (D6)."""

from __future__ import annotations

import asyncio
import json

from aiohttp import test_utils

from shardbee.bounty import (
    build_attestation,
    build_bounty_offer,
    build_bounty_voucher,
    build_settlement,
    build_slot_assignment,
    verify_bounty_offer,
)
from shardbee.catalog.indexer import ALLOWED_CATALOG_KINDS, CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.constants import KIND_BOUNTY_VOUCHER
from shardbee.nostr.keys import KeyPair
from shardbee.payments import escrow


def _make_escrow_offer(
    sponsor: KeyPair,
    *,
    chain_id: int,
    chain_asset: str,
    token: str,
    start_at: int,
    end_at: int,
    claim_deadline: int,
    max_slots: int = 1,
    status: str = "active",
):
    v0_kp = KeyPair.from_hex("51" * 32)
    v1_kp = KeyPair.from_hex("52" * 32)
    v2_kp = KeyPair.from_hex("53" * 32)
    v0_addr = escrow.evm_address_from_privkey((701).to_bytes(32, "big"))
    v1_addr = escrow.evm_address_from_privkey((702).to_bytes(32, "big"))
    v2_addr = escrow.evm_address_from_privkey((703).to_bytes(32, "big"))
    verifiers = sorted(
        [
            {"address": v0_addr, "nostr_pubkey": v0_kp.pubkey_hex},
            {"address": v1_addr, "nostr_pubkey": v1_kp.pubkey_hex},
            {"address": v2_addr, "nostr_pubkey": v2_kp.pubkey_hex},
        ],
        key=lambda d: int(d["address"], 16),
    )
    return build_bounty_offer(
        sponsor,
        manifest_dig="1" * 64,
        btmh="2" * 64,
        revision="3" * 40,
        chain_asset=chain_asset,
        amount_per_epoch="2.00",
        max_slots=max_slots,
        budget=str(2 * max_slots * 2) + ".00",
        epoch_length_s=3600,
        start_at=start_at,
        end_at=end_at,
        repo="org/escrow-model",
        status=status,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": chain_id,
            "contract": "0xadba176999cA1cBe2931eBae70a0577d814A904B",
            "token": token,
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": verifiers,
            "threshold": 2,
            "claim_deadline": claim_deadline,
        },
        created_at=start_at - 60,
    )


def test_catalog_rejects_testnets_and_keeps_33013_out_of_allowed_kinds() -> None:
    assert KIND_BOUNTY_VOUCHER not in ALLOWED_CATALOG_KINDS
    sponsor = KeyPair.from_hex("11" * 32)
    start_at = 1_800_000_000
    end_at = start_at + 7200
    claim_dl = end_at + 14 * 86400

    ev_base = _make_escrow_offer(
        sponsor,
        chain_id=8453,
        chain_asset="base/usdc",
        token="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_dl,
    )
    ev_sepolia = _make_escrow_offer(
        sponsor,
        chain_id=84532,
        chain_asset="base-sepolia/usdc",
        token="0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_dl,
    )
    ev_anvil = _make_escrow_offer(
        sponsor,
        chain_id=31337,
        chain_asset="anvil/usdc",
        token="0x2222222222222222222222222222222222222222",
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_dl,
    )

    # Also build a valid Kind 33013 voucher to confirm catalog drops it with dropped_kind=1
    base_body = verify_bounty_offer(ev_base)
    st = base_body["settlement"]
    v0_kp = KeyPair.from_hex("51" * 32)
    v0_pk = (701).to_bytes(32, "big")
    v0_addr = escrow.evm_address_from_privkey(v0_pk)
    seeder_kp = KeyPair.from_hex("22" * 32)
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    sig = escrow.sign_voucher(
        v0_pk,
        chain_id=8453,
        contract=st["contract"],
        bounty_id_bytes32=st["bounty_id_bytes32"],
        seeder=seeder_evm,
        cumulative_amount=2_000_000,
    )
    ev_voucher = build_bounty_voucher(
        v0_kp,
        sponsor_pubkey=sponsor.pubkey_hex,
        bounty_id=base_body["bounty_id"],
        bounty_id_bytes32=st["bounty_id_bytes32"],
        chain_id=8453,
        contract=st["contract"],
        token=st["token"],
        seeder_pubkey=seeder_kp.pubkey_hex,
        seeder=seeder_evm,
        cumulative_amount=2_000_000,
        through_epoch=0,
        verifier=v0_addr,
        signature=sig,
        created_at=start_at + 10,
    )

    # Production mode (allow_loopback=False): accepts Base mainnet, REJECTS Sepolia & Anvil, DROPS 33013
    srv_prod = CatalogServer(
        CatalogConfig(mode="live", db_path=":memory:", allow_loopback=False),
        start_sync_loop=False,
    )
    try:
        res = srv_prod.indexer.ingest_events(
            [ev_base, ev_sepolia, ev_anvil, ev_voucher], now=start_at + 10
        )
        assert res.accepted == 1
        assert res.rejected == 2
        assert res.dropped_kind == 1
        items = srv_prod.indexer.list_bounties()["items"]
        assert len(items) == 1
        assert items[0]["escrow"]["chain_id"] == 8453
    finally:
        srv_prod.close()

    # Loopback/dev mode (allow_loopback=True): accepts testnets too
    srv_dev = CatalogServer(
        CatalogConfig(mode="live", db_path=":memory:", allow_loopback=True),
        start_sync_loop=False,
    )
    try:
        res2 = srv_dev.indexer.ingest_events([ev_base, ev_sepolia, ev_anvil], now=start_at + 10)
        assert res2.accepted == 3
    finally:
        srv_dev.close()


def test_catalog_escrow_lifecycle_claimable_cache_edge_and_no_33010_33011_override() -> None:
    sponsor = KeyPair.from_hex("11" * 32)
    seeder = KeyPair.from_hex("22" * 32)
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    start_at = 1_800_000_000
    end_at = start_at + 7200
    claim_dl = end_at + 4 * 86400

    ev_offer = _make_escrow_offer(
        sponsor,
        chain_id=42161,
        chain_asset="arbitrum/usdc",
        token="0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_dl,
        max_slots=1,
    )
    offer = verify_bounty_offer(ev_offer)
    bid = offer["bounty_id"]

    # Even if sponsor publishes full-budget 33010 + 33011 events, catalog MUST NOT mark evm_escrow_v1 as exhausted/settled!
    ev_slot = build_slot_assignment(
        sponsor,
        bounty_id=bid,
        seeder_pubkey=seeder.pubkey_hex,
        accept_event_id="a" * 64,
        slot_index=0,
        subnet_key="198.51.100.0/24",
        payout_address=seeder_evm,
        created_at=start_at + 5,
    )
    ev_att = build_attestation(
        sponsor,
        bounty_id=bid,
        epoch=0,
        seeder_pubkey=seeder.pubkey_hex,
        passed=True,
        reason="ok",
        evidence_digest="b" * 64,
        challenge_event_id="c" * 64,
        response_event_id="d" * 64,
        bt_probe_passed=True,
        award_amount="4.00",
        chain_asset="arbitrum/usdc",
        created_at=start_at + 10,
    )
    ev_set = build_settlement(
        sponsor,
        bounty_id=bid,
        payout_id="pay-1",
        chain_asset="arbitrum/usdc",
        txid="0x" + "e" * 64,
        outputs={seeder_evm: "4.00"},
        created_at=start_at + 20,
    )

    clock = [start_at - 10]

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", allow_loopback=False),
            start_sync_loop=False,
        )
        srv.indexer._clock = lambda: float(clock[0])
        try:
            st = srv.indexer.ingest_events([ev_offer, ev_att, ev_set], now=start_at - 10)
            assert st.accepted == 3

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # 1. Before start_at -> scheduled
                d0 = await (await cli.get(f"/api/v1/bounties/{bid}")).json()
                assert d0["status"] == "scheduled"
                assert d0["settlement_mode"] == "evm_escrow_v1"
                assert d0["escrow"]["chain_name"] == "Arbitrum One"
                assert d0["escrow"]["chain_id"] == 42161
                assert d0["escrow"]["quorum"] == "2 of 3 verifiers"
                assert d0["escrow"]["sponsor_is_verifier"] is False
                assert (
                    d0["escrow"]["contract_explorer_url"]
                    == "https://arbiscan.io/address/0xadba176999cA1cBe2931eBae70a0577d814A904B"
                )
                assert d0["escrow"]["claim_deadline"] == claim_dl
                assert (
                    d0["claim_command"] == f"shardbee bounty claim {bid} --rpc-url <your-rpc-url>"
                )
                assert (
                    d0["verify_funding_command"]
                    == f"shardbee escrow status {bid} --rpc-url <your-rpc-url>"
                )

                # 2. Inside active window (with 33010+33011 covering full budget!) -> STILL active (never exhausted/settled!)
                clock[0] = start_at + 100
                d1 = await (await cli.get(f"/api/v1/bounties/{bid}")).json()
                assert d1["status"] == "active"

                # 3. Slot filled -> full (still not exhausted/settled)
                assert srv.indexer.ingest_events([ev_slot], now=clock[0]).accepted == 1
                d2 = await (await cli.get(f"/api/v1/bounties/{bid}")).json()
                assert d2["status"] == "full"

                # 4. Between end_at and claim_deadline -> claimable (cache expires cleanly at end_at!)
                clock[0] = end_at + 60
                r_list = await cli.get("/api/v1/bounties?status=claimable")
                assert r_list.status == 200
                l_data = await r_list.json()
                assert l_data["total"] == 1 and l_data["items"][0]["bounty_id"] == bid
                assert l_data["items"][0]["status"] == "claimable"

                # Also verify SSR HTML detail page renders On-Chain Escrow copy cleanly
                r_html = await cli.get(f"/bounties/{bid}")
                assert r_html.status == 200
                html_txt = await r_html.text()
                assert "On-Chain Escrow (EVM)" in html_txt
                assert "Arbitrum One" in html_txt
                assert "0xadba176999cA1cBe2931eBae70a0577d814A904B" in html_txt
                assert (
                    "https://arbiscan.io/address/0xadba176999cA1cBe2931eBae70a0577d814A904B"
                    in html_txt
                )
                assert "2 of 3 verifiers" in html_txt
                assert "sponsor-chosen verifiers" in html_txt
                assert "Claim deadline:" in html_txt

                # 5. Cache t_edge check: at exact claim_deadline still claimable; at claim_deadline + 1 flips to closed WITHOUT any DB write!
                clock[0] = claim_dl
                assert (await (await cli.get(f"/api/v1/bounties/{bid}")).json())[
                    "status"
                ] == "claimable"
                recomputes_before = srv.indexer._bounty_recompute_count
                # Warm cache right before expiry (claim_deadline)
                assert (await (await cli.get("/api/v1/bounties?status=claimable")).json())[
                    "total"
                ] == 1
                clock[0] = claim_dl + 1
                r_after = await cli.get("/api/v1/bounties?status=closed")
                assert r_after.status == 200
                after_data = await r_after.json()
                assert after_data["total"] == 1 and after_data["items"][0]["status"] == "closed"
                assert srv.indexer._bounty_recompute_count > recomputes_before
        finally:
            srv.close()

    asyncio.run(_run())


def test_catalog_skips_malformed_escrow_offer_without_keyerror() -> None:
    from shardbee.constants import KIND_BOUNTY_OFFER
    from shardbee.manifest import jcs_canonicalize
    from shardbee.nostr.event import sign_event

    sponsor = KeyPair.from_hex("11" * 32)
    start_at = 1_800_000_000
    ev_valid = _make_escrow_offer(
        sponsor,
        chain_id=8453,
        chain_asset="base/usdc",
        token="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        start_at=start_at,
        end_at=start_at + 7200,
        claim_deadline=start_at + 7200 + 4 * 86400,
    )
    bad_body = json.loads(ev_valid.content)
    bad_body.pop("repo", None)
    ev_malformed = sign_event(
        sponsor,
        KIND_BOUNTY_OFFER,
        jcs_canonicalize(bad_body),
        ev_valid.tags,
        created_at=start_at - 5,
    )
    srv = CatalogServer(
        CatalogConfig(mode="live", db_path=":memory:", allow_loopback=False),
        start_sync_loop=False,
    )
    try:
        res = srv.indexer.ingest_events([ev_malformed, ev_valid], now=start_at + 10)
        assert res.rejected == 1
        assert res.accepted == 1
        items = srv.indexer.list_bounties()["items"]
        valid_bid = verify_bounty_offer(ev_valid)["bounty_id"]
        assert len(items) == 1 and items[0]["bounty_id"] == valid_bid
        # Legacy 33007 slot without payout_address MUST be rejected for an evm_escrow_v1 offer!
        seeder = KeyPair.from_hex("22" * 32)
        ev_slot_no_payout = build_slot_assignment(
            sponsor,
            bounty_id=valid_bid,
            seeder_pubkey=seeder.pubkey_hex,
            accept_event_id="a" * 64,
            slot_index=0,
            subnet_key="198.51.100.0/24",
            created_at=start_at + 5,
        )
        res_sl = srv.indexer.ingest_events([ev_slot_no_payout], now=start_at + 10)
        assert res_sl.rejected == 1 and res_sl.accepted == 0
    finally:
        srv.close()


def test_step4_catalog_live_rejects_legacy_and_non_canonical_while_demo_keeps_legacy() -> None:
    """M14 Step 4 (D6): live mode rejects legacy & non-canonical offers and filters SQL counters; demo stays intact."""
    sponsor_leg = KeyPair.from_hex("61" * 32)
    sponsor_nc = KeyPair.from_hex("62" * 32)
    sponsor_ok = KeyPair.from_hex("63" * 32)
    start_at = 1_800_000_000
    end_at = start_at + 7200
    claim_dl = end_at + 14 * 86400

    ev_legacy = build_bounty_offer(
        sponsor_leg,
        manifest_dig="1" * 64,
        btmh="2" * 64,
        revision="3" * 40,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=start_at,
        end_at=end_at,
        repo="org/legacy-m",
        created_at=start_at - 10,
    )
    leg_bid = verify_bounty_offer(ev_legacy)["bounty_id"]

    ev_noncanon = build_bounty_offer(
        sponsor_nc,
        manifest_dig="1" * 64,
        btmh="2" * 64,
        revision="3" * 40,
        chain_asset="base/usdc",
        amount_per_epoch="1.00",
        max_slots=1,
        budget="10.00",
        epoch_length_s=3600,
        start_at=start_at,
        end_at=end_at,
        repo="org/nc-m",
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": "0x1111111111111111111111111111111111111111",
            "token": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [
                {
                    "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                    "nostr_pubkey": sponsor_nc.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": claim_dl,
        },
        created_at=start_at - 10,
    )
    nc_bid = verify_bounty_offer(ev_noncanon)["bounty_id"]

    ev_good = _make_escrow_offer(
        sponsor_ok,
        chain_id=8453,
        chain_asset="base/usdc",
        token="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_dl,
    )
    good_bid = verify_bounty_offer(ev_good)["bounty_id"]

    # 1. Live mode rejects legacy & non-canonical offers at ingest
    srv_live = CatalogServer(
        CatalogConfig(mode="live", db_path=":memory:", allow_loopback=False),
        clock=lambda: float(start_at + 60),
        start_sync_loop=False,
    )
    try:
        rep = srv_live.indexer.ingest_events([ev_legacy, ev_noncanon, ev_good], now=start_at + 60)
        assert rep.accepted == 1
        assert rep.rejected == 2
        assert [b["bounty_id"] for b in srv_live.indexer.list_bounties()["items"]] == [good_bid]

        # Even if legacy/non-canonical rows exist directly in SQLite (e.g. upgraded DB), projection & SQL counters ignore them!
        srv_live.store.upsert_bounty_event(ev_legacy, leg_bid)
        srv_live.store.upsert_bounty_event(ev_noncanon, nc_bid)
        srv_live.indexer._ingest_gen += 1
        srv_live.indexer._bounty_cache = None
        srv_live.indexer._bounty_proj_cache.clear()

        assert srv_live.indexer.get_bounty_detail(leg_bid) is None
        assert srv_live.indexer.get_bounty_detail(nc_bid) is None
        assert [b["bounty_id"] for b in srv_live.indexer.list_bounties()["items"]] == [good_bid]

        stats = srv_live.indexer.get_stats()
        assert stats["bounties"] == 1
        assert stats["publishers"] == 1
        assert srv_live.indexer.get_publisher(sponsor_leg.pubkey_hex) is None
        assert srv_live.indexer.get_publisher(sponsor_nc.pubkey_hex) is None
        pub_ok = srv_live.indexer.get_publisher(sponsor_ok.pubkey_hex)
        assert pub_ok is not None and pub_ok["bounty_count"] == 1
        health = srv_live.indexer.get_health()
        assert health["counts"]["bounties"] == 1
        assert health["counts"]["active_bounties"] == 1
        assert health["counts"]["publishers"] == 1
    finally:
        srv_live.close()

    # 2. Demo mode still shows demo.py's legacy offers
    srv_demo = CatalogServer(
        CatalogConfig(mode="demo", db_path=":memory:"),
        start_sync_loop=False,
    )
    try:
        demo_bounties = srv_demo.indexer.list_bounties()["items"]
        assert len(demo_bounties) >= 1
        assert any(b["settlement_mode"] == "offchain" for b in demo_bounties)
    finally:
        srv_demo.close()


def test_step8_catalog_display_explorer_url_quorum_sponsor_verifier_and_ssr_parity() -> None:
    """M14 Step 8 (D8, D9): trusted explorer URL, M of N verifiers, sponsor_is_verifier, claim --rpc-url, SSR/JS parity."""
    from pathlib import Path

    sponsor = KeyPair.from_hex("61" * 32)
    start_at = 1_800_000_000
    end_at = start_at + 7200
    claim_dl = end_at + 14 * 86400
    v_self_addr = escrow.evm_address_from_privkey((801).to_bytes(32, "big"))
    canonical = "0xadba176999cA1cBe2931eBae70a0577d814A904B"

    ev_base_self = build_bounty_offer(
        sponsor,
        manifest_dig="1" * 64,
        btmh="2" * 64,
        revision="3" * 40,
        chain_asset="base/usdc",
        amount_per_epoch="2.00",
        max_slots=1,
        budget="4.00",
        epoch_length_s=3600,
        start_at=start_at,
        end_at=end_at,
        repo="org/self-verified",
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": canonical,
            "token": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [{"address": v_self_addr, "nostr_pubkey": sponsor.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": claim_dl,
        },
        created_at=start_at - 60,
    )
    ev_poly = _make_escrow_offer(
        sponsor,
        chain_id=137,
        chain_asset="polygon/usdc",
        token="0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_dl,
    )
    ev_anvil = _make_escrow_offer(
        sponsor,
        chain_id=31337,
        chain_asset="anvil/usdc",
        token="0x2222222222222222222222222222222222222222",
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_dl,
    )
    bid_self = verify_bounty_offer(ev_base_self)["bounty_id"]
    bid_poly = verify_bounty_offer(ev_poly)["bounty_id"]
    bid_anvil = verify_bounty_offer(ev_anvil)["bounty_id"]

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", allow_loopback=True),
            clock=lambda: float(start_at + 60),
            start_sync_loop=False,
        )
        try:
            assert srv.indexer.ingest_events([ev_base_self, ev_poly, ev_anvil]).accepted == 3
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                d_self = await (await cli.get(f"/api/v1/bounties/{bid_self}")).json()
                assert d_self["escrow"]["contract_explorer_url"] == (
                    f"https://basescan.org/address/{canonical}"
                )
                assert d_self["escrow"]["quorum"] == "1 of 1 verifiers"
                assert d_self["escrow"]["sponsor_is_verifier"] is True
                assert (
                    d_self["claim_command"]
                    == f"shardbee bounty claim {bid_self} --rpc-url <your-rpc-url>"
                )

                d_poly = await (await cli.get(f"/api/v1/bounties/{bid_poly}")).json()
                assert d_poly["escrow"]["contract_explorer_url"] == (
                    f"https://polygonscan.com/address/{canonical}"
                )
                assert d_poly["escrow"]["sponsor_is_verifier"] is False

                d_anvil = await (await cli.get(f"/api/v1/bounties/{bid_anvil}")).json()
                assert d_anvil["escrow"]["contract_explorer_url"] is None

                html_self = await (await cli.get(f"/bounties/{bid_self}")).text()
                assert f"https://basescan.org/address/{canonical}" in html_self
                assert "1 of 1 verifiers" in html_self
                assert "includes sponsor" in html_self
                assert "Claim deadline:" in html_self

                html_list = await (await cli.get("/bounties")).text()
                assert "sponsor-chosen verifiers" in html_list
                assert "payout receipts" not in html_list.lower()
        finally:
            srv.close()

    asyncio.run(_run())

    js_src = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    ).read_text(encoding="utf-8")
    assert "independent EIP-712 verifiers" not in js_src
    assert "sponsor-chosen verifiers" in js_src
    assert "contract_explorer_url" in js_src
    assert "https://" not in js_src
    hero_term_src = js_src.split("function paintHeroTerminal()", 1)[1].split(
        "heroTermHost.append(", 1
    )[0]
    assert "--rpc-url <your-rpc-url>" in hero_term_src
    live_empty_src = hero_term_src.split('else if (MODE === "demo")', 1)[1].split("} else {", 1)[1]
    assert (
        "Automatic spot checks test whether people can download parts of the model"
        in live_empty_src
    )
    assert "claim on-chain" in live_empty_src
    assert "batched by sponsor" not in live_empty_src
    assert "signed Nostr receipts" not in live_empty_src
