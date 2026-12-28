"""Tests for M15 Step 6: catalog donations prepare API, per-revision aggregation, D10 quota, public-verifier badge, and SSR parity."""

from __future__ import annotations

import asyncio
import io
import json
import logging
from typing import Any
from urllib.parse import urlencode

import aiohttp
import pytest
from aiohttp import test_utils

from shardbee import evm, safety
from shardbee.bounty.donate_recipe import (
    DONATION_CUSTOM_DAYS,
    DONATION_CUSTOM_SLOTS,
    DONATION_MIN_PER_CHECK_CENTS,
    build_donation_offer_draft,
    build_donation_offer_event,
    parse_public_verifiers_spec,
)
from shardbee.bounty.events import build_bounty_offer, build_slot_assignment, manifest_digest
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import (
    CATALOG_SECURITY_HEADERS,
    CatalogServer,
)
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    build_refs_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length

ANVIL_V1 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
ANVIL_V2 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ANVIL_V3 = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
DONOR_A = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
DONOR_B = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"


def _make_model(
    kp: KeyPair,
    *,
    repo: str = "org/cat-model",
    tag: str = "v1",
    num_files: int = 5,
    include_inline: bool = True,
    created_at: int = 1_750_000_000,
) -> tuple[Any, dict[str, Any], bytes]:
    files_map: dict[str, bytes] = {}
    for i in range(num_files):
        name = "config.json" if i == 0 else f"shard-{i:02d}.safetensors"
        files_map[name] = (f"{tag}-f{i}-".encode("ascii") * 128)[:1024]
    rel_paths = sorted(files_map)
    plen = piece_length(sum(len(b) for b in files_map.values()))
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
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
    tf = make_torrent_file_entry(raw_t)
    if not include_inline:
        tf.pop("inline_b64", None)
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
        "torrent_file": tf,
        "web_seeds": [],
        "trackers": [],
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body, raw_t


def _make_pv() -> tuple[tuple[evm.PublicVerifierSpec, ...], list[dict[str, str]]]:
    specs = parse_public_verifiers_spec(
        [
            {"address": ANVIL_V1, "npub": KeyPair.from_hex("11" * 32).npub},
            {"address": ANVIL_V2, "npub": KeyPair.from_hex("22" * 32).npub},
            {"address": ANVIL_V3, "npub": KeyPair.from_hex("33" * 32).npub},
        ]
    )
    return specs, [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in specs]


def test_prepare_endpoint_disabled_when_unconfigured_and_405_on_post(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SHARDBEE_PUBLIC_VERIFIERS", raising=False)
    monkeypatch.delenv("SHARDBEE_DONATION_PUBLISHER", raising=False)
    monkeypatch.setattr(evm, "PUBLIC_VERIFIERS", ())
    monkeypatch.setattr(evm, "PUBLIC_DONATION_PUBLISHER_NPUB", "")
    model_kp = KeyPair.from_hex("a1" * 32)
    ev_m, body_m, _ = _make_model(model_kp)

    async def _run() -> None:
        # Unconfigured live catalog fails closed on prepare (503)
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", scrape_enabled=False),
            start_sync_loop=False,
        )
        try:
            srv.indexer.ingest_events([ev_m], now=1_750_000_100)
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                qs = urlencode(
                    {
                        "npub": model_kp.npub,
                        "repo": body_m["repo"],
                        "chain_id": "8453",
                        "token": "USDC",
                        "amount": "10",
                        "sponsor": DONOR_A,
                    }
                )
                r_get = await cli.get(f"/api/v1/donations/prepare?{qs}")
                assert r_get.status == 503
                assert r_get.headers.get("Cache-Control") == "no-store"
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_get.headers.get(k) == v

                r_post = await cli.post(f"/api/v1/donations/prepare?{qs}")
                assert r_post.status == 405
        finally:
            srv.close()

    asyncio.run(_run())


def test_prepare_endpoint_quotes_eligibility_and_access_log_redaction() -> None:
    pub_kp = KeyPair.from_hex("b1" * 32)
    model_kp = KeyPair.from_hex("b2" * 32)
    pv_specs, offer_vs = _make_pv()
    fixed_now = 1_750_010_000

    ev_ok, body_ok, _ = _make_model(model_kp, repo="org/good-model", num_files=5)
    ev_tiny, body_tiny, _ = _make_model(model_kp, repo="org/tiny-model", num_files=2)
    ev_no_tor, body_no_tor, _ = _make_model(
        model_kp, repo="org/no-inline", num_files=5, include_inline=False
    )
    ev_ext, _body_ext = build_ext_v1_manifest(
        model_kp,
        repo="org/ext-model",
        btih="a" * 40,
        license_spdx="Apache-2.0",
        files=[{"path": "weights.gguf", "size": 2048}],
        created_at=1_750_000_050,
    )

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                scrape_enabled=False,
                donation_publisher=pub_kp.pubkey_hex,
                public_verifiers=pv_specs,
            ),
            start_sync_loop=False,
            clock=lambda: float(fixed_now),
        )
        try:
            srv.indexer.ingest_events([ev_ok, ev_tiny, ev_no_tor, ev_ext], now=fixed_now)
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Valid quote across canonical Base USDC ($10) and Polygon USDT ($500 large)
                for cid, tok, amt, exp_large in (
                    (8453, "USDC", "10.00", False),
                    (137, "USDT", "500", True),
                    (42161, "USDT", "1250.50", True),
                ):
                    qs = urlencode(
                        {
                            "npub": model_kp.npub,
                            "repo": body_ok["repo"],
                            "chain_id": str(cid),
                            "token": tok,
                            "amount": amt,
                            "sponsor": DONOR_A,
                        }
                    )
                    resp = await cli.get(f"/api/v1/donations/prepare?{qs}")
                    assert resp.status == 200, await resp.text()
                    assert resp.headers.get("Cache-Control") == "no-store"
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert resp.headers.get(k) == v
                    data = await resp.json()
                    ref = build_donation_offer_draft(
                        publisher_pubkey=pub_kp.pubkey_hex,
                        manifest_body=body_ok,
                        manifest_event_id=ev_ok.id,
                        sponsor_address=DONOR_A,
                        chain_id=cid,
                        token=tok,
                        amount_or_atomic=amt,
                        start_at=fixed_now,
                        verifiers=offer_vs,
                        threshold=2,
                    )
                    assert data["salt"] == ref.salt
                    assert data["bounty_id"] == ref.bounty_id
                    assert data["bounty_id_bytes32"] == ref.bounty_id_bytes32
                    assert data["transactions"]["approve"]["data"] == ref.approve_calldata
                    assert data["transactions"]["approve_zero"]["data"] == ref.approve_zero_calldata
                    assert (
                        data["transactions"]["create_bounty"]["data"] == ref.create_bounty_calldata
                    )
                    assert "reclaim" not in data["transactions"]
                    assert data["is_large_donation"] is exp_large
                    assert data["threshold"] == 2
                    assert [v["address"] for v in data["verifiers"]] == [
                        ANVIL_V1,
                        ANVIL_V2,
                        ANVIL_V3,
                    ]

                # Ineligible releases rejected with 400
                for bad_repo in (body_tiny["repo"], body_no_tor["repo"], "org/ext-model"):
                    qs_bad = urlencode(
                        {
                            "npub": model_kp.npub,
                            "repo": bad_repo,
                            "chain_id": "8453",
                            "token": "USDC",
                            "amount": "10",
                            "sponsor": DONOR_A,
                        }
                    )
                    r_bad = await cli.get(f"/api/v1/donations/prepare?{qs_bad}")
                    assert r_bad.status == 400
                    assert r_bad.headers.get("Cache-Control") == "no-store"

                # Invalid params rejected with 400
                for bad_params in (
                    {"amount": "4.99"},
                    {"amount": "10.001"},
                    {"chain_id": "8453", "token": "USDT"},
                    {"chain_id": "31337"},
                    {"sponsor": "not-an-address"},
                    {"start_at": str(fixed_now + 9999)},
                ):
                    base_p = {
                        "npub": model_kp.npub,
                        "repo": body_ok["repo"],
                        "chain_id": "8453",
                        "token": "USDC",
                        "amount": "10",
                        "sponsor": DONOR_A,
                    }
                    base_p.update(bad_params)
                    r_inv = await cli.get(f"/api/v1/donations/prepare?{urlencode(base_p)}")
                    assert r_inv.status == 400
        finally:
            srv.close()

    asyncio.run(_run())

    # Access logger emits real INFO records through AppRunner + AccessLogger.log() without query strings
    # or Referer wallet addresses (both prepare and bounties routes).
    records: list[str] = []

    class _CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    async def _run_real_access_log() -> None:
        access_logger = logging.getLogger("aiohttp.access")
        prev_level = access_logger.level
        handler = _CaptureHandler()
        access_logger.setLevel(logging.INFO)
        access_logger.addHandler(handler)
        srv2 = CatalogServer(
            CatalogConfig(
                host="127.0.0.1",
                port=0,
                mode="live",
                db_path=":memory:",
                scrape_enabled=False,
                donation_publisher=pub_kp.pubkey_hex,
                public_verifiers=pv_specs,
            ),
            clock=lambda: float(fixed_now),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        srv2.indexer.ingest_events([ev_ok], now=fixed_now)
        await srv2.start()
        try:
            async with aiohttp.ClientSession() as session:
                url_prep = f"http://127.0.0.1:{srv2.port}/api/v1/donations/prepare?" + urlencode(
                    {
                        "npub": model_kp.npub,
                        "repo": body_ok["repo"],
                        "chain_id": "8453",
                        "token": "USDC",
                        "amount": "10",
                        "sponsor": DONOR_A,
                    }
                )
                async with session.get(
                    url_prep,
                    headers={
                        "Referer": f"https://example.test/?sponsor={DONOR_A}",
                        "User-Agent": "SB-TEST-UA-7f3a",
                    },
                ) as r1:
                    assert r1.status == 200
                url_prep_custom = (
                    url_prep.split("?", 1)[0]
                    + "?"
                    + urlencode(
                        {
                            "npub": model_kp.npub,
                            "repo": body_ok["repo"],
                            "chain_id": "8453",
                            "token": "USDC",
                            "amount": "10",
                            "sponsor": DONOR_A,
                            "slots": "3",
                            "days": "14",
                        }
                    )
                )
                async with session.get(
                    url_prep_custom,
                    headers={
                        "Referer": f"https://example.test/?sponsor={DONOR_A}",
                        "User-Agent": "SB-TEST-UA-7f3a",
                    },
                ) as r1c:
                    assert r1c.status == 200
                url_b = f"http://127.0.0.1:{srv2.port}/api/v1/bounties?" + urlencode(
                    {"sponsor_address": DONOR_A}
                )
                async with session.get(
                    url_b,
                    headers={
                        "Referer": f"https://example.test/?sponsor_address={DONOR_A}",
                        "User-Agent": "SB-TEST-UA-7f3a",
                    },
                ) as r2:
                    assert r2.status == 200
                seeder_log_addr = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"
                url_s = f"http://127.0.0.1:{srv2.port}/api/v1/bounties?" + urlencode(
                    {"seeder_address": seeder_log_addr}
                )
                async with session.get(
                    url_s,
                    headers={
                        "Referer": f"https://example.test/?seeder_address={seeder_log_addr}",
                        "User-Agent": "SB-TEST-UA-7f3a",
                    },
                ) as r3:
                    assert r3.status == 200
        finally:
            await srv2.stop()
            access_logger.removeHandler(handler)
            access_logger.setLevel(prev_level)

    asyncio.run(_run_real_access_log())
    assert len(records) >= 4
    assert any("GET /api/v1/donations/prepare HTTP/" in msg for msg in records), records
    assert sum("GET /api/v1/bounties HTTP/" in msg for msg in records) >= 2, records
    for msg in records:
        low = msg.lower()
        assert DONOR_A.lower() not in low, msg
        assert "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65" not in low, msg
        assert "sponsor=" not in low, msg
        assert "sponsor_address=" not in low, msg
        assert "seeder_address=" not in low, msg
        assert "slots" not in low, msg
        assert "days" not in low, msg
        assert "127.0.0.1" not in msg, msg
        assert "SB-TEST-UA-7f3a" not in msg, msg
        assert "sb-test-ua-7f3a" not in low, msg


def test_model_donation_aggregation_public_verifier_badge_and_ssr_parity() -> None:
    pub_kp = KeyPair.from_hex("c1" * 32)
    other_sp_kp = KeyPair.from_hex("c2" * 32)
    model_kp = KeyPair.from_hex("c3" * 32)
    seeder_kp = KeyPair.from_hex("c4" * 32)
    pv_specs, offer_vs = _make_pv()
    fixed_now = 1_750_020_000

    ev_m1, body_m1, _ = _make_model(
        model_kp, repo="org/agg-model", tag="rev1", created_at=1_750_000_000
    )
    ev_m2, body_m2, _ = _make_model(
        model_kp, repo="org/agg-model", tag="rev2", created_at=1_750_000_100
    )
    ev_refs = build_refs_event(
        model_kp, "org/agg-model", {"main": body_m2["revision"]}, created_at=1_750_000_200
    )

    # 1) Active Base USDC $10 from DONOR_A on rev2 (2 slots, 1 filled -> 1 open)
    q_a = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m2,
        manifest_event_id=ev_m2.id,
        sponsor_address=DONOR_A,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=fixed_now - 100,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_a = build_donation_offer_event(pub_kp, q_a, created_at=fixed_now - 100)
    slot_a = build_slot_assignment(
        pub_kp,
        bounty_id=q_a.bounty_id,
        seeder_pubkey=seeder_kp.pubkey_hex,
        accept_event_id="1" * 64,
        slot_index=0,
        subnet_key="198.51.100.0/24",
        status="assigned",
        payout_address=DONOR_B,
        created_at=fixed_now - 50,
    )

    # 2) Active Base USDC $25 from DONOR_B on rev2 (5 slots, 0 filled -> 5 open)
    q_b = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m2,
        manifest_event_id=ev_m2.id,
        sponsor_address=DONOR_B,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="25.00",
        start_at=fixed_now - 50,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_b = build_donation_offer_event(pub_kp, q_b, created_at=fixed_now - 50)

    # 3) Closed Base USDC $5 from DONOR_A on rev2 (past claim_deadline)
    q_closed = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m2,
        manifest_event_id=ev_m2.id,
        sponsor_address=DONOR_A,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="5.00",
        start_at=fixed_now - 60 * 86400,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_closed = build_donation_offer_event(pub_kp, q_closed, created_at=fixed_now - 60 * 86400)

    # 4) Active Polygon USDT $100 from DONOR_A on rev2
    q_poly = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m2,
        manifest_event_id=ev_m2.id,
        sponsor_address=DONOR_A,
        chain_id=137,
        token="USDT",
        amount_or_atomic="100.00",
        start_at=fixed_now - 20,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_poly = build_donation_offer_event(pub_kp, q_poly, created_at=fixed_now - 20)

    # 5) Older revision rev1 donation -> MUST NOT leak into rev2 aggregation!
    q_old_rev = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m1,
        manifest_event_id=ev_m1.id,
        sponsor_address=DONOR_B,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="50.00",
        start_at=fixed_now - 10,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_old_rev = build_donation_offer_event(pub_kp, q_old_rev, created_at=fixed_now - 10)

    # 6) Non-publisher self-managed offer on rev2 with custom verifier -> MUST NOT count in donations & public_verifier=False!
    ev_custom = build_bounty_offer(
        other_sp_kp,
        manifest_dig=manifest_digest(body_m2),
        btmh=body_m2["torrents"][0]["btmh"],
        revision=body_m2["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=fixed_now - 10,
        end_at=fixed_now - 10 + 10 * 3600,
        repo=body_m2["repo"],
        manifest_event_id=ev_m2.id,
        settlement={
            "mode": evm.ESCROW_MODE_EVM_V1,
            "chain_id": 8453,
            "contract": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": DONOR_A,
            "verifiers": [{"address": DONOR_A, "nostr_pubkey": other_sp_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": fixed_now - 10 + 10 * 3600 + 14 * 86400,
        },
        created_at=fixed_now - 10,
    )

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                scrape_enabled=False,
                donation_publisher=pub_kp.pubkey_hex,
                public_verifiers=pv_specs,
            ),
            start_sync_loop=False,
            clock=lambda: float(fixed_now),
        )
        try:
            srv.indexer.ingest_events(
                [
                    ev_m1,
                    ev_m2,
                    ev_refs,
                    ev_a,
                    slot_a,
                    ev_b,
                    ev_closed,
                    ev_poly,
                    ev_old_rev,
                    ev_custom,
                ],
                now=fixed_now,
            )
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Model detail (rev2 = main)
                r_m2 = await cli.get(f"/api/v1/models/{model_kp.npub}/org/agg-model")
                assert r_m2.status == 200
                m2 = await r_m2.json()
                don = m2["donations"]
                assert don["enabled"] is True
                assert don["eligible"] is True
                assert don["revision"] == body_m2["revision"]
                assert don["distinct_donors"] == 2
                assert don["active_count"] == 3
                assert don["closed_count"] == 1
                by_asset = {g["chain_asset"]: g for g in don["groups"]}
                assert set(by_asset) == {"base/usdc", "polygon/usdt"}
                # Base USDC: 10 + 25 + 5 = 40 total donated; 10 + 25 = 35 active pool; 2 donors; (2-1)+5 = 6 open slots
                assert by_asset["base/usdc"]["total_donated"] == "40.00"
                assert by_asset["base/usdc"]["active_pool"] == "35.00"
                assert by_asset["base/usdc"]["distinct_donors"] == 2
                assert by_asset["base/usdc"]["open_slots"] == 6
                assert by_asset["base/usdc"]["funded_through"] == q_b.end_at
                assert by_asset["base/usdc"]["active_count"] == 2
                assert by_asset["base/usdc"]["closed_count"] == 1
                # Polygon USDT: 100 total, 100 active, 1 donor, 5 open slots
                assert by_asset["polygon/usdt"]["total_donated"] == "100.00"
                assert by_asset["polygon/usdt"]["active_pool"] == "100.00"
                assert by_asset["polygon/usdt"]["distinct_donors"] == 1
                assert by_asset["polygon/usdt"]["open_slots"] == 5

                # Model detail (rev1 explicit) only sees ev_old_rev ($50)
                r_m1 = await cli.get(
                    f"/api/v1/models/{model_kp.npub}/org/agg-model?rev={body_m1['revision']}"
                )
                assert r_m1.status == 200
                don1 = (await r_m1.json())["donations"]
                assert len(don1["groups"]) == 1
                assert don1["groups"][0]["total_donated"] == "50.00"

                # SSR model detail parity + never says "unaudited"
                r_html_m = await cli.get(f"/models/{model_kp.npub}/org/agg-model")
                assert r_html_m.status == 200
                html_m = await r_html_m.text()
                assert "Keep this model seeded" in html_m
                assert "Verified by ShardBee public verifiers (2 of 3)" in html_m
                assert "unaudited" not in html_m.lower()

                # Bounty detail: public verifier badge + sponsor_address + zero on-chain remaining
                r_ba = await cli.get(f"/api/v1/bounties/{q_a.bounty_id}")
                assert r_ba.status == 200
                ba = await r_ba.json()
                assert ba["remaining_budget"] is None
                assert ba["escrow"]["public_verifier"] is True
                assert (
                    ba["escrow"]["verifier_badge"]
                    == "Verified by ShardBee public verifiers (2 of 3)"
                )
                assert ba["escrow"]["sponsor_address"] == DONOR_A
                assert ba["escrow"]["is_managed_donation"] is True

                r_html_ba = await cli.get(f"/bounties/{q_a.bounty_id}")
                assert r_html_ba.status == 200
                html_ba = await r_html_ba.text()
                assert "Verified by ShardBee public verifiers (2 of 3)" in html_ba
                assert "unaudited" not in html_ba.lower()

                # Custom verifier bounty has public_verifier=False
                import json

                custom_bid = json.loads(ev_custom.content)["bounty_id"]
                r_bc = await cli.get(f"/api/v1/bounties/{custom_bid}")
                bc = await r_bc.json()
                assert bc["escrow"]["public_verifier"] is False
                assert bc["escrow"]["verifier_badge"] is None

                # sponsor_address filter on /api/v1/bounties
                r_flt = await cli.get(f"/api/v1/bounties?sponsor_address={DONOR_B}")
                assert r_flt.status == 200
                assert r_flt.headers.get("Cache-Control") == "no-store"
                flt_bids = {b["bounty_id"] for b in (await r_flt.json())["items"]}
                assert flt_bids == {q_b.bounty_id, q_old_rev.bounty_id}
        finally:
            srv.close()

    asyncio.run(_run())


def test_d10_bounded_donation_publisher_quota_inside_global_caps() -> None:
    """D10: donation_publisher gets separate bounded allowance inside global caps, NOT blanket exemption."""
    pub_kp = KeyPair.from_hex("d1" * 32)
    other_kp = KeyPair.from_hex("d2" * 32)
    model_kp = KeyPair.from_hex("d3" * 32)
    pv_specs, offer_vs = _make_pv()
    now_ts = 1_750_050_000
    ev_m, body_m, _ = _make_model(model_kp, repo="org/quota-model")

    srv = CatalogServer(
        CatalogConfig(
            mode="live",
            db_path=":memory:",
            scrape_enabled=False,
            donation_publisher=pub_kp.pubkey_hex,
            public_verifiers=pv_specs,
            max_bounties_per_sponsor=2,
            max_bounties_per_donation_publisher=4,
            max_db_bounties=6,
        ),
        start_sync_loop=False,
        clock=lambda: float(now_ts),
    )
    try:
        # Publisher is NOT in _exempt_quota_pubkeys (no blanket exemption or Featured badge)
        assert pub_kp.pubkey_hex not in srv.indexer._exempt_quota_pubkeys()
        srv.indexer.ingest_events([ev_m], now=now_ts)

        # Normal sponsor capped at 2 live offers
        other_offers = [
            build_donation_offer_event(
                other_kp,
                build_donation_offer_draft(
                    publisher_pubkey=other_kp.pubkey_hex,
                    manifest_body=body_m,
                    manifest_event_id=ev_m.id,
                    sponsor_address=DONOR_A,
                    chain_id=8453,
                    token="USDC",
                    amount_or_atomic="10.00",
                    start_at=now_ts + i,
                    verifiers=offer_vs,
                    threshold=2,
                ),
                created_at=now_ts + i,
            )
            for i in range(3)
        ]
        st_other = srv.indexer.ingest_events(other_offers, now=now_ts)
        assert st_other.accepted == 2
        assert st_other.dropped_cap == 1

        # Donation publisher gets its separate bounded allowance (4 > 2), then STILL capped at 4!
        pub_offers = [
            build_donation_offer_event(
                pub_kp,
                build_donation_offer_draft(
                    publisher_pubkey=pub_kp.pubkey_hex,
                    manifest_body=body_m,
                    manifest_event_id=ev_m.id,
                    sponsor_address=DONOR_A,
                    chain_id=8453,
                    token="USDC",
                    amount_or_atomic="10.00",
                    start_at=now_ts + 100 + i,
                    verifiers=offer_vs,
                    threshold=2,
                ),
                created_at=now_ts + 100 + i,
            )
            for i in range(5)
        ]
        st_pub = srv.indexer.ingest_events(pub_offers, now=now_ts)
        assert st_pub.accepted == 4
        assert st_pub.dropped_cap == 1
    finally:
        srv.close()


# Captured verbatim at origin/main (a2a4098) with fixed clock 1_750_010_000 and fixed keys b1/b2.
_GOLDEN_DEFAULT_PREPARE_JSON_A2A4098 = (
    '{"recipe_version": "v1", "quoted_at": 1750010000, "expires_at": 1750010600, '
    '"model": {"npub": "npub1d23a4x6ur4se2crkevcpfl765zvkhtx6u2d6fwy78x6q3ruxa3uqxy0a8k", '
    '"pubkey": "6aa3da9b5c1d61956076cb3014ffdaa0996bacdae29ba4b89e39b4088f86ec78", '
    '"repo": "org/good-model", "revision": "20253427483a660bff5659c0fd754e1b09e91a5a", '
    '"manifest_event_id": "9faa96cdfb413d782b8e8f882646ce687d71bd1e66bc0de344d86b5edcbb5af3", '
    '"manifest_digest": "144595312d9694da9105e4310efe53a843053e26392be5d2a6b6bd810015a898", '
    '"btmh": "0136fa9c9d84c1bd32664a59c98daa346f057e73ed117f031dccd74924b4307b"}, '
    '"chain_id": 8453, "chain_slug": "base", "chain_name": "Base", "chain_asset": "base/usdc", '
    '"native_symbol": "ETH", "explorer_url": "https://basescan.org", '
    '"contract": "0xadba176999cA1cBe2931eBae70a0577d814A904B", "token_symbol": "USDC", '
    '"token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "token_decimals": 6, '
    '"sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", '
    '"publisher_npub": "npub1amcp0prwcvdyfmwxcl5dyc68lxg5wj0ltj33a663ssw4q8n5a4cqnn0lkz", '
    '"publisher_pubkey": "eef017846ec31a44edc6c7e8d26347f9914749ff5ca31eeb51841d501e74ed70", '
    '"verifiers": [{"address": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC", '
    '"npub": "npub1fu64hh9hes90w2808n8tjc2ajp5yhddjef0ctx4s7zmsgp6cwx4qgy4eg9", '
    '"nostr_pubkey": "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"}, '
    '{"address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", '
    '"npub": "npub1gekhljh9v0jukzdq6xrshdvqx3yqgctc0xs5jjw0yg597xaw8uns47vduw", '
    '"nostr_pubkey": "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"}, '
    '{"address": "0x90F79bf6EB2c4f870365E785982E1f101E93b906", '
    '"npub": "npub183e2mk60muy6l98se9xhl6f28p48uux03gwctytrs6aj2dw8kxcsw0rcm2", '
    '"nostr_pubkey": "3c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1"}], '
    '"threshold": 2, "amount_decimal": "10", "amount_atomic": "10000000", '
    '"amount_per_epoch": "0.1", "max_slots": 2, "duration_epochs": 50, '
    '"epoch_length_s": 43200, "claim_grace_days": 14, "k_blocks": 4, '
    '"challenge_deadline_s": 30, "start_at": 1750010000, "end_at": 1752170000, '
    '"claim_deadline": 1753379600, "is_large_donation": false, '
    '"salt": "0x22ce33f793dddd533441b9420428692cc8d0b2f7fdcb296c6e58ca5df7a1af86", '
    '"bounty_id": "90c7ea311a848bb06dd6282de79148b7", '
    '"bounty_id_bytes32": "0xb22fb4f46ff8b234ece792b51bcabf0160822b83aee4d6feda55b7780dba3da1", '
    '"transactions": {"approve": {"to": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", '
    '"data": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000989680", '
    '"value": "0x0"}, "approve_zero": {"to": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", '
    '"data": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000000000", '
    '"value": "0x0"}, "create_bounty": {"to": "0xadba176999cA1cBe2931eBae70a0577d814A904B", '
    '"data": "0x8312766b22ce33f793dddd533441b9420428692cc8d0b2f7fdcb296c6e58ca5df7a1af86000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda029130000000000000000000000000000000000000000000000000000000000989680000000000000000000000000000000000000000000000000000000006882731000000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c800000000000000000000000090f79bf6eb2c4f870365e785982e1f101e93b906", '
    '"value": "0x0"}}}'
)


def test_prepare_custom_slots_days_golden_errors_and_recipe_payload() -> None:
    pub_kp = KeyPair.from_hex("b1" * 32)
    model_kp = KeyPair.from_hex("b2" * 32)
    pv_specs, offer_vs = _make_pv()
    fixed_now = 1_750_010_000
    ev_ok, body_ok, _ = _make_model(model_kp, repo="org/good-model", num_files=5)

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                scrape_enabled=False,
                donation_publisher=pub_kp.pubkey_hex,
                public_verifiers=pv_specs,
            ),
            start_sync_loop=False,
            clock=lambda: float(fixed_now),
        )
        try:
            srv.indexer.ingest_events([ev_ok], now=fixed_now)
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                base_params = [
                    ("npub", model_kp.npub),
                    ("repo", body_ok["repo"]),
                    ("chain_id", "8453"),
                    ("token", "USDC"),
                    ("amount", "10.00"),
                    ("sponsor", DONOR_A),
                ]

                # 1. Default JSON matches literal captured at a2a4098 byte-for-byte
                r_def = await cli.get("/api/v1/donations/prepare?" + urlencode(base_params))
                assert r_def.status == 200
                assert r_def.headers.get("Cache-Control") == "no-store"
                def_text = await r_def.text()
                assert def_text == _GOLDEN_DEFAULT_PREPARE_JSON_A2A4098

                # 2. Explicit tier values (2 seeders, 25 days) return that exact same JSON
                r_tier = await cli.get(
                    "/api/v1/donations/prepare?"
                    + urlencode([*base_params, ("slots", "2"), ("days", "25")])
                )
                assert r_tier.status == 200
                assert r_tier.headers.get("Cache-Control") == "no-store"
                assert await r_tier.text() == _GOLDEN_DEFAULT_PREPARE_JSON_A2A4098

                # 3. $10 with 3 seeders and 14 days matches build_donation_offer_draft
                r_cust = await cli.get(
                    "/api/v1/donations/prepare?"
                    + urlencode([*base_params, ("slots", "3"), ("days", "14")])
                )
                assert r_cust.status == 200
                assert r_cust.headers.get("Cache-Control") == "no-store"
                cust_data = await r_cust.json()
                ref = build_donation_offer_draft(
                    publisher_pubkey=pub_kp.pubkey_hex,
                    manifest_body=body_ok,
                    manifest_event_id=ev_ok.id,
                    sponsor_address=DONOR_A,
                    chain_id=8453,
                    token="USDC",
                    amount_or_atomic="10.00",
                    start_at=fixed_now,
                    verifiers=offer_vs,
                    threshold=2,
                    slots=3,
                    days=14,
                )
                assert set(cust_data.keys()) == set(json.loads(def_text).keys())
                assert cust_data["max_slots"] == 3
                assert cust_data["duration_epochs"] == 28
                assert cust_data["amount_per_epoch"] == "0.119047"
                assert cust_data["end_at"] == ref.end_at
                assert cust_data["claim_deadline"] == ref.claim_deadline
                assert cust_data["salt"] == ref.salt
                assert cust_data["bounty_id"] == ref.bounty_id
                assert cust_data["bounty_id_bytes32"] == ref.bounty_id_bytes32
                assert cust_data["transactions"]["approve"]["data"] == ref.approve_calldata
                assert (
                    cust_data["transactions"]["approve_zero"]["data"] == ref.approve_zero_calldata
                )
                assert (
                    cust_data["transactions"]["create_bounty"]["data"] == ref.create_bounty_calldata
                )

                # 4. Every Section 8 error case: status 400, exact message, Cache-Control: no-store
                error_cases: list[tuple[list[tuple[str, str]], str]] = [
                    ([*base_params, ("slots", "3")], "slots and days must be provided together"),
                    ([*base_params, ("days", "14")], "slots and days must be provided together"),
                    (
                        [*base_params, ("slots", "01"), ("days", "14")],
                        "invalid slots parameter (expected one of 1, 2, 3, 4, 5)",
                    ),
                    (
                        [*base_params, ("slots", "+1"), ("days", "14")],
                        "invalid slots parameter (expected one of 1, 2, 3, 4, 5)",
                    ),
                    (
                        [*base_params, ("slots", "1.0"), ("days", "14")],
                        "invalid slots parameter (expected one of 1, 2, 3, 4, 5)",
                    ),
                    (
                        [*base_params, ("slots", ""), ("days", "14")],
                        "invalid slots parameter (expected one of 1, 2, 3, 4, 5)",
                    ),
                    (
                        [*base_params, ("slots", "\u0661"), ("days", "14")],
                        "invalid slots parameter (expected one of 1, 2, 3, 4, 5)",
                    ),
                    (
                        [*base_params, ("slots", "6"), ("days", "14")],
                        "invalid slots parameter (expected one of 1, 2, 3, 4, 5)",
                    ),
                    (
                        [*base_params, ("slots", "3"), ("slots", "4"), ("days", "14")],
                        "invalid slots parameter (expected one of 1, 2, 3, 4, 5)",
                    ),
                    (
                        [*base_params, ("slots", "3"), ("days", "07")],
                        "invalid days parameter (expected one of 7, 14, 25, 50, 100)",
                    ),
                    (
                        [*base_params, ("slots", "3"), ("days", "+7")],
                        "invalid days parameter (expected one of 7, 14, 25, 50, 100)",
                    ),
                    (
                        [*base_params, ("slots", "3"), ("days", "30")],
                        "invalid days parameter (expected one of 7, 14, 25, 50, 100)",
                    ),
                    (
                        [*base_params, ("slots", "3"), ("days", "")],
                        "invalid days parameter (expected one of 7, 14, 25, 50, 100)",
                    ),
                    (
                        [*base_params, ("slots", "3"), ("days", "14"), ("days", "25")],
                        "invalid days parameter (expected one of 7, 14, 25, 50, 100)",
                    ),
                    (
                        [
                            ("npub", model_kp.npub),
                            ("repo", body_ok["repo"]),
                            ("chain_id", "8453"),
                            ("token", "USDC"),
                            ("amount", "4.99"),
                            ("sponsor", DONOR_A),
                            ("slots", "5"),
                            ("days", "25"),
                        ],
                        "minimum donation is $5.00",
                    ),
                    (
                        [
                            ("npub", model_kp.npub),
                            ("repo", body_ok["repo"]),
                            ("chain_id", "8453"),
                            ("token", "USDC"),
                            ("amount", "5"),
                            ("sponsor", DONOR_A),
                            ("slots", "5"),
                            ("days", "25"),
                        ],
                        "5 seeders for 25 days needs at least $12.50",
                    ),
                    (
                        [
                            ("npub", model_kp.npub),
                            ("repo", body_ok["repo"]),
                            ("chain_id", "8453"),
                            ("token", "USDC"),
                            ("amount", "9.99"),
                            ("sponsor", DONOR_A),
                            ("slots", "1"),
                            ("days", "100"),
                        ],
                        "1 seeder for 100 days needs at least $10.00",
                    ),
                ]
                for params, expected_err in error_cases:
                    r_err = await cli.get("/api/v1/donations/prepare?" + urlencode(params))
                    assert r_err.status == 400, (params, await r_err.text())
                    assert r_err.headers.get("Cache-Control") == "no-store"
                    assert await r_err.json() == {"error": expected_err}

                # 5. POST still returns 405
                r_post = await cli.post(
                    "/api/v1/donations/prepare?"
                    + urlencode([*base_params, ("slots", "3"), ("days", "14")])
                )
                assert r_post.status == 405

                # 6. Model detail donations.recipe.custom matches Python constants; tiers unchanged
                r_det = await cli.get(f"/api/v1/models/{model_kp.npub}/{body_ok['repo']}")
                assert r_det.status == 200
                det = await r_det.json()
                recipe = det["donations"]["recipe"]
                assert recipe["custom"] == {
                    "slots": list(DONATION_CUSTOM_SLOTS),
                    "days": list(DONATION_CUSTOM_DAYS),
                    "min_per_check_cents": DONATION_MIN_PER_CHECK_CENTS,
                }
                assert recipe["tiers"] == [
                    {
                        "min_usd": 5,
                        "max_usd_exclusive": 25,
                        "max_slots": 2,
                        "duration_epochs": 50,
                        "duration_days": 25,
                    },
                    {
                        "min_usd": 25,
                        "max_usd_exclusive": 100,
                        "max_slots": 5,
                        "duration_epochs": 50,
                        "duration_days": 25,
                    },
                    {
                        "min_usd": 100,
                        "max_usd_exclusive": None,
                        "max_slots": 5,
                        "duration_epochs": 100,
                        "duration_days": 50,
                    },
                ]
        finally:
            srv.close()

    asyncio.run(_run())
