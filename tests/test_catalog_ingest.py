"""Hostile-Nostr ingestion, RelayPool bounds, signer-bound bounties, txids, and DB cap tests."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web

from shardbee import safety
from shardbee.bounty.events import (
    build_attestation,
    build_bounty_accept,
    build_bounty_offer,
    build_challenge,
    build_response,
    build_settlement,
    build_slot_assignment,
    derive_peer_id,
    manifest_digest,
)
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.indexer import (
    LABEL_SETTLEMENT,
    LABEL_SIGNATURE_VERIFIED,
    LABEL_TORRENT_VERIFIED,
    CatalogConfig,
    CatalogIndexer,
    open_catalog_store,
    validate_txid,
)
from shardbee.constants import (
    KIND_BOUNTY_ACCEPT,
    KIND_BOUNTY_CHALLENGE,
    KIND_BOUNTY_RESPONSE,
    KIND_MANIFEST,
    MANIFEST_SCHEMA,
    NOSTR_HUB_TAG,
    PROFILE_NATIVE,
)
from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS, to_checksum_address
from shardbee.manifest import (
    build_manifest_event,
    build_refs_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length
from tests.fakes.relay import FakeRelay

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_TEST_SPONSOR_EVM = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_TEST_VERIFIER_EVM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
_TEST_SEEDER_EVM = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"


def _escrow_settlement(
    sponsor: KeyPair,
    *,
    claim_deadline: int,
    chain_id: int = 137,
    symbol: str = "USDC",
    offer_nonce: str | None = None,
) -> dict[str, Any]:
    st: dict[str, Any] = {
        "mode": "evm_escrow_v1",
        "chain_id": chain_id,
        "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "token": EVM_ESCROW_CHAINS[chain_id].tokens[symbol].address,
        "sponsor_address": _TEST_SPONSOR_EVM,
        "verifiers": [
            {
                "address": _TEST_VERIFIER_EVM,
                "nostr_pubkey": sponsor.pubkey_hex,
            }
        ],
        "threshold": 1,
        "claim_deadline": claim_deadline,
    }
    if offer_nonce is not None:
        st["offer_nonce"] = offer_nonce
    return st


def _b58_encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        out.append(_B58_ALPHABET[rem])
    return ("1" * (len(raw) - len(raw.lstrip(b"\x00")))) + "".join(reversed(out))


def _make_manifest(
    kp: KeyPair,
    repo: str,
    *,
    seed: str = "s1",
    created_at: int = DEMO_BASE_TS,
    inline: bool = True,
    extra_trackers: list[str] | None = None,
) -> tuple[Event, dict]:
    files_map = {
        "config.json": _make_json({"seed": seed}),
        "model.safetensors": _make_safetensors(seed),
    }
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
        "ext": {},
    }
    rev = derive_native_revision(draft)
    trackers = list(extra_trackers or ["https://tracker.shardbee.example/announce"])
    raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, trackers)
    tf = make_torrent_file_entry(raw_t)
    if not inline:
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
        "trackers": trackers,
    }
    return build_manifest_event(kp, body, created_at=created_at), body


def test_relay_pool_enforces_schemes_max_msg_events_and_bytes() -> None:
    kp = demo_keypair("relay-bounds")
    evs = [
        sign_event(
            kp,
            1,
            f"payload-{i}-" + ("x" * 120),
            [["t", NOSTR_HUB_TAG]],
            created_at=DEMO_BASE_TS + i,
        )
        for i in range(12)
    ]

    async def _run() -> None:
        closed_subs: list[str] = []
        mode_box = {"mode": "normal"}

        async def _ws_handler(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                frame = json.loads(msg.data)
                if frame[0] == "REQ":
                    sub_id = frame[1]
                    if mode_box["mode"] == "oversize_frame":
                        big = sign_event(kp, 1, "B" * 4096, [], created_at=DEMO_BASE_TS)
                        await ws.send_json(["EVENT", sub_id, big.to_dict()])
                    else:
                        for ev in evs:
                            if ws.closed:
                                break
                            await ws.send_json(["EVENT", sub_id, ev.to_dict()])
                    if not ws.closed:
                        await ws.send_json(["EOSE", sub_id])
                elif frame[0] == "CLOSE":
                    closed_subs.append(str(frame[1]))
            return ws

        app = web.Application()
        app.router.add_get("/", _ws_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        ws_url = f"ws://127.0.0.1:{port}"
        try:
            # 1. wss-only rejects ws:// even with allow_loopback=True
            async with RelayPool(
                [ws_url], allow_loopback=True, allowed_schemes=frozenset({"wss"})
            ) as pool_wss:
                items, ok_n, _, _ = await pool_wss.query_bounded([{"kinds": [1]}])
                assert items == [] and ok_n == 0

            # 2. max_events_per_query enforced BEFORE appending + sends CLOSE + marks truncated
            closed_subs.clear()
            async with RelayPool(
                [ws_url],
                allow_loopback=True,
                allowed_schemes=frozenset({"ws"}),
                max_events_per_query=4,
            ) as pool_ev:
                items, _, trunc, _ = await pool_ev.query_bounded([{"kinds": [1]}])
                assert len(items) == 4
                assert trunc is True
                assert pool_ev.last_query_truncated is True
            await asyncio.sleep(0.05)
            assert len(closed_subs) >= 1

            # 3. max_bytes_per_query enforced BEFORE appending + sends CLOSE + marks truncated
            closed_subs.clear()
            async with RelayPool(
                [ws_url],
                allow_loopback=True,
                allowed_schemes=frozenset({"ws"}),
                max_bytes_per_query=1200,
            ) as pool_bytes:
                items, _, trunc, rx_b = await pool_bytes.query_bounded([{"kinds": [1]}])
                assert 0 < len(items) < len(evs)
                assert rx_b <= 1200
                assert trunc is True

            # 4. max_msg_size rejects oversize WS frame
            mode_box["mode"] = "oversize_frame"
            async with RelayPool(
                [ws_url],
                allow_loopback=True,
                allowed_schemes=frozenset({"ws"}),
                max_msg_size=512,
            ) as pool_msg:
                items, ok_n, trunc, _ = await pool_msg.query_bounded([{"kinds": [1]}])
                assert items == [] and ok_n == 0 and trunc is True
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_hostile_manifest_ingest_bounds_pins_and_storage_caps() -> None:
    kp = demo_keypair("ingest-pub")
    now = DEMO_BASE_TS + 1000
    store = open_catalog_store(":memory:", mode="live")
    try:
        cfg = CatalogConfig(mode="live", max_db_manifests=2)
        idx = CatalogIndexer(store, cfg, clock=lambda: float(now))

        # Valid torrent-verified manifest
        ev1, body1 = _make_manifest(kp, "model-a", seed="a1", created_at=now, inline=True)
        # Valid signature-verified (pending torrent) manifest
        ev2, body2 = _make_manifest(kp, "model-b", seed="b1", created_at=now, inline=False)
        # Forged signature
        forged = replace(ev1, sig="00" * 64)
        # Future timestamp (> 10 min)
        ev_future, _ = _make_manifest(kp, "model-future", seed="f1", created_at=now + 601)
        # 3rd distinct manifest exceeds max_db_manifests=2
        ev3, _ = _make_manifest(kp, "model-c", seed="c1", created_at=now)
        # Excessive file path depth (17 components) and >4096 files
        deep_ev = sign_event(
            kp,
            33003,
            json.dumps(
                {
                    "repo": "deep-model",
                    "revision": "a" * 40,
                    "files": [{"path": "/".join(["d"] * 17) + "/config.json"}],
                }
            ),
            [["d", "deep-model@" + "a" * 40]],
            created_at=now,
        )
        many_files_ev = sign_event(
            kp,
            33003,
            json.dumps(
                {
                    "repo": "many-files",
                    "revision": "b" * 40,
                    "files": [{"path": f"f{i}.json"} for i in range(4097)],
                }
            ),
            [["d", "many-files@" + "b" * 40]],
            created_at=now,
        )

        st = idx.ingest_events([forged, ev_future, deep_ev, many_files_ev, ev1, ev2, ev3], now=now)
        assert st.accepted == 2
        assert st.dropped_future == 1
        assert st.dropped_cap == 1
        assert st.rejected == 3

        # Honest verification labels
        d1 = idx.get_model_detail(kp.pubkey_hex, "model-a")
        d2 = idx.get_model_detail(kp.pubkey_hex, "model-b")
        assert (
            d1 is not None
            and d1["verified"] is True
            and d1["verification_label"] == LABEL_TORRENT_VERIFIED
        )
        assert (
            d2 is not None
            and d2["verified"] is False
            and d2["verification_label"] == LABEL_SIGNATURE_VERIFIED
        )
        assert idx.get_model_detail(kp.pubkey_hex, "model-c") is None

        # Valid replacement of already-tracked key STILL allowed at DB cap!
        ev1_repl, _ = _make_manifest(
            kp,
            "model-a",
            seed="a1",
            created_at=now + 10,
            inline=True,
            extra_trackers=["https://tracker2.shardbee.example/announce"],
        )
        assert idx.ingest_events([ev1_repl], now=now + 10).accepted == 1
        d1_after = idx.get_model_detail(kp.pubkey_hex, "model-a")
        assert (
            d1_after is not None
            and "https://tracker2.shardbee.example/announce" in d1_after["trackers"]
        )

        # Pin conflict on model-a (same repo+rev, mutated btmh) rejected
        bad_body = json.loads(json.dumps(body1))
        bad_body["torrents"][0]["btmh"] = "ff" * 32
        ev1_conflict = build_manifest_event(kp, bad_body, created_at=now + 20)
        assert idx.ingest_events([ev1_conflict], now=now + 20).rejected == 1
    finally:
        store.close()


def test_bounty_forbidden_kinds_signer_binding_slots_txids_and_decimal_totals() -> None:
    sponsor = demo_keypair("bounty-sponsor")
    attacker = demo_keypair("bounty-attacker")
    seeder1 = demo_keypair("bounty-seeder-1")
    seeder2 = demo_keypair("bounty-seeder-2")
    seeder3 = demo_keypair("bounty-seeder-3")
    now = DEMO_BASE_TS + 2000

    m_ev, m_body = _make_manifest(sponsor, "bounty-model", seed="bm1", created_at=now - 100)
    btmh = m_body["torrents"][0]["btmh"]
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(m_body),
        btmh=btmh,
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="0.10",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now - 50,
        end_at=now + 86_400,
        repo="bounty-model",
        manifest_event_id=m_ev.id,
        status="active",
        created_at=now - 50,
    )
    bid = json.loads(offer_ev.content)["bounty_id"]

    # Forbidden kinds 33006 (with IP + payout address) and 33008
    secret_ip = "203.0.113.77:6881"
    secret_addr = "0x1111111111111111111111111111111111111111"
    accept_ev = build_bounty_accept(
        seeder1,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=btmh,
        endpoint=secret_ip,
        payout_address=secret_addr,
        chain_asset="polygon/usdc",
        created_at=now - 40,
    )
    chal_ev = build_challenge(
        sponsor,
        bounty_id=bid,
        btmh=btmh,
        challenge_id="ab" * 16,
        epoch=0,
        seeder_pubkey=seeder1.pubkey_hex,
        nonce="cd" * 32,
        issued_at=now - 30,
        deadline_at=now - 25,
        picks=[{"file_path": "model.safetensors", "piece_index": 0, "block_index": 0}],
    )
    resp_ev = build_response(
        seeder1,
        sponsor_pubkey=sponsor.pubkey_hex,
        bounty_id=bid,
        challenge_id="ab" * 16,
        challenge_event_id=chal_ev.id,
        epoch=0,
        nonce="cd" * 32,
        responded_at=now - 28,
        peer_id=derive_peer_id(seeder1.pubkey_hex),
        proofs=[
            {
                "file_path": "model.safetensors",
                "piece_index": 0,
                "block_index": 0,
                "block_b64": "AAAA",
                "siblings": [],
            }
        ],
    )

    # Valid sponsor-signed Kind 33007 slots (note: NO chain_asset field!)
    slot_ok = build_slot_assignment(
        sponsor,
        bounty_id=bid,
        seeder_pubkey=seeder1.pubkey_hex,
        accept_event_id=accept_ev.id,
        slot_index=0,
        subnet_key="203.0.113.0/24",
        status="assigned",
        created_at=now - 20,
    )
    # Duplicate /24 subnet & out-of-range slot_index should NOT inflate slots_filled
    slot_dup_sub = build_slot_assignment(
        sponsor,
        bounty_id=bid,
        seeder_pubkey=seeder2.pubkey_hex,
        accept_event_id=accept_ev.id,
        slot_index=1,
        subnet_key="203.0.113.0/24",
        status="assigned",
        created_at=now - 19,
    )
    slot_oob = build_slot_assignment(
        sponsor,
        bounty_id=bid,
        seeder_pubkey=seeder3.pubkey_hex,
        accept_event_id=accept_ev.id,
        slot_index=2,  # == max_slots (out of range)
        subnet_key="198.51.100.0/24",
        status="assigned",
        created_at=now - 18,
    )
    # Non-sponsor forged slot, attestation, and settlement
    evil_slot = build_slot_assignment(
        attacker,
        bounty_id=bid,
        seeder_pubkey=seeder3.pubkey_hex,
        accept_event_id=accept_ev.id,
        slot_index=1,
        subnet_key="192.0.2.0/24",
        status="assigned",
        created_at=now - 15,
    )
    evil_att = build_attestation(
        attacker,
        bounty_id=bid,
        epoch=0,
        seeder_pubkey=seeder1.pubkey_hex,
        passed=True,
        reason="forged",
        evidence_digest="aa" * 32,
        challenge_event_id="bb" * 32,
        response_event_id="",
        bt_probe_passed=True,
        award_amount="0.10",
        chain_asset="polygon/usdc",
        created_at=now - 14,
    )
    # Wrong chain_asset on Kind 33010 and Kind 33011 -> dropped!
    bad_asset_att = build_attestation(
        sponsor,
        bounty_id=bid,
        epoch=1,
        seeder_pubkey=seeder1.pubkey_hex,
        passed=True,
        reason="wrong-asset",
        evidence_digest="aa" * 32,
        challenge_event_id="bb" * 32,
        response_event_id="",
        bt_probe_passed=True,
        award_amount="0.10",
        chain_asset="arbitrum/usdt",
        created_at=now - 13,
    )
    bad_asset_set = build_settlement(
        sponsor,
        bounty_id=bid,
        payout_id="p-wrong-asset",
        chain_asset="arbitrum/usdt",
        txid="0x" + ("11" * 32),
        outputs={secret_addr: "99.00"},
        created_at=now - 12,
    )
    # Superseding Kind 33011 for same (sponsor, d_tag) + second payout sharing same txid
    valid_evm_tx = "0x" + ("ab" * 32)
    set_v1 = build_settlement(
        sponsor,
        bounty_id=bid,
        payout_id="p-1",
        chain_asset="polygon/usdc",
        txid=valid_evm_tx,
        outputs={secret_addr: "0.10"},
        created_at=now - 10,
    )
    set_v2 = build_settlement(
        sponsor,
        bounty_id=bid,
        payout_id="p-1",
        chain_asset="polygon/usdc",
        txid=valid_evm_tx,
        outputs={secret_addr: "0.20"},
        created_at=now - 5,
    )
    set_p2_same_tx = build_settlement(
        sponsor,
        bounty_id=bid,
        payout_id="p-2",
        chain_asset="polygon/usdc",
        txid=valid_evm_tx,
        outputs={secret_addr: "0.10"},
        created_at=now - 4,
    )
    set_bad_tx = build_settlement(
        sponsor,
        bounty_id=bid,
        payout_id="p-badtx",
        chain_asset="polygon/usdc",
        txid="javascript:alert(1)",
        outputs={secret_addr: "0.05"},
        created_at=now - 3,
    )

    # D6: Live mode rejects legacy off-chain offers; demo mode continues projecting legacy demo offers/settlements.
    live_store = open_catalog_store(":memory:", mode="live")
    try:
        live_idx = CatalogIndexer(live_store, CatalogConfig(mode="live"), clock=lambda: float(now))
        assert live_idx.ingest_events([offer_ev], now=now).rejected == 1
        assert live_idx.get_bounty_detail(bid) is None
    finally:
        live_store.close()

    store = open_catalog_store(":memory:", mode="demo")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="demo"), clock=lambda: float(now))
        # Deliberately pass children BEFORE offer to verify offer-first ordering!
        st = idx.ingest_events(
            [
                accept_ev,
                chal_ev,
                resp_ev,
                slot_ok,
                slot_dup_sub,
                slot_oob,
                evil_slot,
                evil_att,
                bad_asset_att,
                bad_asset_set,
                set_v1,
                set_v2,
                set_p2_same_tx,
                set_bad_tx,
                offer_ev,
                m_ev,
            ],
            now=now,
        )
        assert st.dropped_kind == 3  # 33006, 33008, and 33009 dropped
        assert store.list_bounty_events(kind=KIND_BOUNTY_ACCEPT) == []
        assert store.list_bounty_events(kind=KIND_BOUNTY_CHALLENGE) == []
        assert store.list_bounty_events(kind=KIND_BOUNTY_RESPONSE) == []

        # Also inject a forged child directly into SQLite to prove query-time filtering!
        store.upsert_bounty_event(evil_slot, bid)
        store.upsert_bounty_event(bad_asset_set, bid)

        detail = idx.get_bounty_detail(bid)
        assert detail is not None
        assert detail["slots_filled"] == 1  # only slot_ok counted (dup subnet, OOB, evil excluded)
        assert detail["attestations_summary"]["total"] == 0
        # 0.20 (superseding v1's 0.10) + 0.10 (p-2 same txid) + 0.05 (p-badtx) = 0.35 exact Decimal!
        assert detail["settlements_summary"]["total_amount"] == "0.35"
        assert detail["settlements_summary"]["verification_label"] == LABEL_SETTLEMENT
        by_pid = {s["payout_id"]: s for s in detail["settlements"]}
        assert by_pid["p-1"]["txid"] == valid_evm_tx and by_pid["p-1"]["txid_status"] == "valid"
        assert by_pid["p-2"]["txid"] == valid_evm_tx and by_pid["p-2"]["txid_status"] == "valid"
        assert (
            by_pid["p-badtx"]["txid"] is None and by_pid["p-badtx"]["txid_status"] == "unrecognized"
        )

        # Privacy check: zero IPs, zero subnets, zero raw payout addresses in JSON output!
        blob = json.dumps(detail)
        assert secret_ip not in blob
        assert "203.0.113" not in blob
        assert secret_addr not in blob.lower()
        assert "event_json" not in blob
    finally:
        store.close()

    # Txid family validation (EVM + Solana)
    sol_sig = _b58_encode(hashlib.sha512(b"solana-tx-sig").digest())
    assert validate_txid("sol/usdc", sol_sig) == (sol_sig, "valid")
    assert validate_txid("sol/usdc", "0x" + ("11" * 32)) == (None, "unrecognized")
    assert validate_txid("sol/usdc", "shortbase58") == (None, "unrecognized")
    assert validate_txid("polygon/usdc", "0x" + ("aa" * 32)) == ("0x" + ("aa" * 32), "valid")
    assert validate_txid("polygon/usdc", sol_sig) == (None, "unrecognized")
    assert validate_txid("polygon/usdc", "https://openface.co/tx/0x1") == (None, "unrecognized")


def test_bounty_storage_caps_and_sync_cycle_budget() -> None:
    kp = demo_keypair("cap-sponsor")
    now = DEMO_BASE_TS + 3000
    _, m1 = _make_manifest(kp, "cap-m1", seed="c1", created_at=now)
    _, m2 = _make_manifest(kp, "cap-m2", seed="c2", created_at=now)
    o1_nonce = "11" * 32
    o1 = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m1),
        btmh=m1["torrents"][0]["btmh"],
        revision=m1["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 7200,
        repo="cap-m1",
        status="active",
        settlement=_escrow_settlement(
            kp, claim_deadline=now + 7200 + 14 * 86_400, chain_id=137, offer_nonce=o1_nonce
        ),
        created_at=now,
    )
    o1_repl = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m1),
        btmh=m1["torrents"][0]["btmh"],
        revision=m1["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 7200,
        repo="cap-m1",
        status="paused",
        settlement=_escrow_settlement(
            kp, claim_deadline=now + 7200 + 14 * 86_400, chain_id=137, offer_nonce=o1_nonce
        ),
        created_at=now + 5,
    )
    o2 = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m2),
        btmh=m2["torrents"][0]["btmh"],
        revision=m2["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 7200,
        repo="cap-m2",
        status="active",
        settlement=_escrow_settlement(kp, claim_deadline=now + 7200 + 14 * 86_400, chain_id=8453),
        created_at=now,
    )

    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(
            store,
            CatalogConfig(mode="live", max_db_bounties=1, max_db_bounty_events=2),
            clock=lambda: float(now + 10),
        )
        st = idx.ingest_events([o1, o2], now=now + 10)
        assert st.accepted == 1 and st.dropped_cap == 1
        # Replacement of tracked bounty key still succeeds at cap!
        assert idx.ingest_events([o1_repl], now=now + 10).accepted == 1
        bid1 = json.loads(o1.content)["bounty_id"]
        assert idx.get_bounty_detail(bid1)["offer_status"] == "paused"  # type: ignore[index]
        # Total bounty_events cap (2): 1st slot accepted, 2nd new slot dropped, replacement of 1st slot allowed
        s1 = build_slot_assignment(
            kp,
            bounty_id=bid1,
            seeder_pubkey=demo_keypair("s1").pubkey_hex,
            accept_event_id="11" * 32,
            slot_index=0,
            subnet_key="198.51.100.0/24",
            payout_address=_TEST_SEEDER_EVM,
            created_at=now + 1,
        )
        s2 = build_slot_assignment(
            kp,
            bounty_id=bid1,
            seeder_pubkey=demo_keypair("s2").pubkey_hex,
            accept_event_id="22" * 32,
            slot_index=1,
            subnet_key="203.0.113.0/24",
            payout_address=_TEST_SEEDER_EVM,
            created_at=now + 2,
        )
        s1_rev = build_slot_assignment(
            kp,
            bounty_id=bid1,
            seeder_pubkey=demo_keypair("s1").pubkey_hex,
            accept_event_id="11" * 32,
            slot_index=0,
            subnet_key="198.51.100.0/24",
            payout_address=_TEST_SEEDER_EVM,
            status="revoked",
            created_at=now + 3,
        )
        st_ev = idx.ingest_events([s1, s2, s1_rev], now=now + 10)
        assert st_ev.accepted == 2 and st_ev.dropped_cap == 1
    finally:
        store.close()

    # Shared sync cycle budget test over FakeRelay
    async def _run_sync() -> None:
        async with FakeRelay() as relay:
            for i in range(6):
                ev, _ = _make_manifest(kp, f"sync-m-{i}", seed=f"sm-{i}", created_at=now + i)
                relay.inject_event(ev)
            store2 = open_catalog_store(":memory:", mode="live")
            try:
                cfg = CatalogConfig(
                    mode="live",
                    relays=(relay.url,),
                    allow_loopback=True,
                    cycle_max_events=3,
                    max_events_per_query=10,
                )
                idx2 = CatalogIndexer(store2, cfg, clock=lambda: float(now + 100))
                res = await idx2.sync_once()
                assert res.fetched == 3
                assert res.truncated is True
                health = idx2.get_health()
                assert health["status"] == "degraded"
                assert relay.url not in json.dumps(health)
            finally:
                store2.close()

    asyncio.run(_run_sync())


def test_hostile_nested_json_recursion_error_does_not_abort_sync() -> None:
    """F1: deeply nested ev.content must be dropped per-event without aborting sync_once."""
    kp = demo_keypair("f1-nested")
    now = DEMO_BASE_TS + 4000
    nested_m = sign_event(
        kp,
        33003,
        "[" * 10_000 + "]" * 10_000,
        [["d", "bad@rev"], ["t", NOSTR_HUB_TAG]],
        created_at=now + 5,
    )
    nested_c = sign_event(
        kp,
        33007,
        "{" * 5_000 + "}" * 5_000,
        [["d", "bad:s"], ["t", "shardbee-bounty"]],
        created_at=now + 6,
    )
    good_ev, _ = _make_manifest(kp, "good-after-nested", seed="good1", created_at=now)

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(nested_m)
            relay.inject_event(nested_c)
            relay.inject_event(good_ev)
            store = open_catalog_store(":memory:", mode="live")
            try:
                cfg = CatalogConfig(mode="live", relays=(relay.url,), allow_loopback=True)
                idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 10))
                res = await idx.sync_once()
                assert res.stats.accepted == 1
                assert res.stats.rejected >= 1
                assert idx.last_sync_at is not None
                assert idx.get_model_detail(kp.pubkey_hex, "good-after-nested") is not None
            finally:
                store.close()

    asyncio.run(_run())


def test_bounty_cache_reuse_scheduled_status_and_degraded_on_cap() -> None:
    """F2: bounty snapshot caches across calls, transitions scheduled->active at start_at, health degrades on cap."""
    kp = demo_keypair("f2-cache")
    clock_now = [float(DEMO_BASE_TS + 5000)]
    m_ev, m_body = _make_manifest(kp, "sched-model", seed="sc1", created_at=int(clock_now[0]))
    o_ev = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m_body),
        btmh=m_body["torrents"][0]["btmh"],
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=3,
        budget="15.00",
        epoch_length_s=3600,
        start_at=int(clock_now[0]) + 300,
        end_at=int(clock_now[0]) + 7200,
        repo="sched-model",
        manifest_event_id=m_ev.id,
        status="active",
        settlement=_escrow_settlement(kp, claim_deadline=int(clock_now[0]) + 7200 + 14 * 86_400),
        created_at=int(clock_now[0]),
    )
    bid = json.loads(o_ev.content)["bounty_id"]
    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(
            store, CatalogConfig(mode="live", max_db_manifests=1), clock=lambda: clock_now[0]
        )
        assert idx.ingest_events([m_ev, o_ev], now=int(clock_now[0])).accepted == 2
        # Lightweight healthz does not trigger bounty snapshot recomputation
        h0 = idx.get_health()
        assert h0["status"] == "ok" and h0["counts"]["active_bounties"] == 0
        assert idx._bounty_recompute_count == 0

        # Multiple reads reuse single snapshot; offer is 'scheduled' before start_at
        assert idx.list_bounties(status="scheduled")["total"] == 1
        assert idx.get_stats()["active_bounties"] == 0
        assert idx.list_models()["total"] == 1
        assert idx._bounty_recompute_count == 1

        # Advancing clock across start_at invalidates cache and flips scheduled -> active
        clock_now[0] += 300.0
        assert idx.list_bounties(status="active")["total"] == 1
        assert idx.get_bounty_detail(bid)["status"] == "active"  # type: ignore[index]
        assert idx._bounty_recompute_count == 2

        # Hitting storage cap marks /healthz degraded
        m2_ev, _ = _make_manifest(kp, "over-cap-model", seed="sc2", created_at=int(clock_now[0]))
        assert idx.ingest_events([m2_ev], now=int(clock_now[0])).dropped_cap == 1
        assert idx.get_health()["status"] == "degraded"
    finally:
        store.close()


def test_relay_pool_shared_multi_relay_budget() -> None:
    """F4: concurrent relays share max_events and max_bytes budgets in query_bounded."""
    kp = demo_keypair("f4-multi")
    now = DEMO_BASE_TS + 6000

    async def _run() -> None:
        async with FakeRelay() as r1, FakeRelay() as r2:
            for i in range(5):
                r1.inject_event(sign_event(kp, 1, f"r1-{i}-" + ("a" * 160), [], created_at=now + i))
                r2.inject_event(
                    sign_event(kp, 1, f"r2-{i}-" + ("b" * 160), [], created_at=now + 10 + i)
                )
            async with RelayPool(
                [r1.url, r2.url], allow_loopback=True, allowed_schemes=frozenset({"ws"})
            ) as pool:
                evs, ok_e, trunc_e, _ = await pool.query_bounded([{"kinds": [1]}], max_events=2)
                assert len(evs) <= 2 and trunc_e is True and ok_e == 2
                assert pool.last_query_events_charged == 2
                _, ok_b, trunc_b, rx_b = await pool.query_bounded([{"kinds": [1]}], max_bytes=1200)
                assert rx_b <= 1200 and trunc_b is True and ok_b == 2

    asyncio.run(_run())


def test_bounty_slots_and_settlements_survive_many_newer_attestations() -> None:
    """F5: >100 newer attestations must never evict older slots (33007) or settlements (33011)."""
    sp = demo_keypair("f5-sponsor")
    now = DEMO_BASE_TS + 7000
    m_ev, m_body = _make_manifest(sp, "busy-bounty-model", seed="f5", created_at=now)
    o_ev = build_bounty_offer(
        sp,
        manifest_dig=manifest_digest(m_body),
        btmh=m_body["torrents"][0]["btmh"],
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="0.25",
        max_slots=3,
        budget="50.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 864_000,
        repo="busy-bounty-model",
        manifest_event_id=m_ev.id,
        status="active",
        created_at=now,
    )
    bid = json.loads(o_ev.content)["bounty_id"]
    seeders = [demo_keypair(f"f5-s-{i}") for i in range(3)]
    slots = [
        build_slot_assignment(
            sp,
            bounty_id=bid,
            seeder_pubkey=sd.pubkey_hex,
            accept_event_id=f"{i:064x}",
            slot_index=i,
            subnet_key=f"198.51.{i + 1}.0/24",
            created_at=now + 1 + i,
        )
        for i, sd in enumerate(seeders)
    ]
    settlement = build_settlement(
        sp,
        bounty_id=bid,
        payout_id="p-early",
        chain_asset="polygon/usdc",
        txid="0x" + ("cc" * 32),
        outputs={"0x" + ("22" * 20): "5.00"},
        created_at=now + 10,
    )
    atts = [
        build_attestation(
            sp,
            bounty_id=bid,
            epoch=ep,
            seeder_pubkey=seeders[0].pubkey_hex,
            passed=True,
            reason="ok",
            evidence_digest=f"{ep:064x}",
            challenge_event_id=f"{ep + 1000:064x}",
            response_event_id="",
            bt_probe_passed=True,
            award_amount="0.25",
            chain_asset="polygon/usdc",
            created_at=now + 100 + ep,
        )
        for ep in range(110)
    ]

    async def _run() -> None:
        # 1. Demo mode: ingesting >100 newer attestations keeps older slots & settlements and slices newest 50 before safe_npub() (G5).
        store = open_catalog_store(":memory:", mode="demo")
        try:
            cfg = CatalogConfig(mode="demo", allow_loopback=True)
            idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 500))
            idx.ingest_events([m_ev, o_ev, *slots, settlement, *atts], now=now + 500)
            detail = idx.get_bounty_detail(bid)
            assert detail is not None
            assert detail["slots_filled"] == 3
            assert detail["settlements_summary"]["count"] == 1
            assert detail["settlements_summary"]["total_amount"] == "5.00"
            assert len(detail["recent_attestations"]) == 50
            assert detail["recent_attestations"][0]["epoch"] == 109
            import shardbee.catalog.indexer as idx_mod

            orig_npub = idx_mod.safe_npub
            calls = [0]

            def _counting_npub(pk: str) -> str:
                calls[0] += 1
                return orig_npub(pk)

            idx_mod.safe_npub = _counting_npub  # type: ignore[assignment]
            try:
                d2 = idx.get_bounty_detail(bid)
                assert d2 is not None and len(d2["recent_attestations"]) == 50
                assert calls[0] <= 56  # sponsor + model + 3 slots + top 50 attestations (not 110)
            finally:
                idx_mod.safe_npub = orig_npub  # type: ignore[assignment]
        finally:
            store.close()

        # 2. Live mode: >100 newer attestations on relay never evict older 33007 slots of an escrow offer during sync_once (F5).
        esc_ev = build_bounty_offer(
            sp,
            manifest_dig=manifest_digest(m_body),
            btmh=m_body["torrents"][0]["btmh"],
            revision=m_body["revision"],
            chain_asset="polygon/usdc",
            amount_per_epoch="0.25",
            max_slots=3,
            budget="50.00",
            epoch_length_s=3600,
            start_at=now,
            end_at=now + 86_400,
            repo="busy-bounty-model",
            manifest_event_id=m_ev.id,
            status="active",
            settlement=_escrow_settlement(sp, claim_deadline=now + 86_400 + 14 * 86_400),
            created_at=now,
        )
        esc_bid = json.loads(esc_ev.content)["bounty_id"]
        esc_slots = [
            build_slot_assignment(
                sp,
                bounty_id=esc_bid,
                seeder_pubkey=sd.pubkey_hex,
                accept_event_id=f"{i:064x}",
                slot_index=i,
                subnet_key=f"198.51.{i + 1}.0/24",
                payout_address=to_checksum_address(f"0x{i + 10:040x}"),
                created_at=now + 1 + i,
            )
            for i, sd in enumerate(seeders)
        ]
        async with FakeRelay() as relay:
            for ev in (m_ev, esc_ev, *esc_slots, *atts):
                relay.inject_event(ev)
            store_live = open_catalog_store(":memory:", mode="live")
            try:
                cfg_live = CatalogConfig(mode="live", relays=(relay.url,), allow_loopback=True)
                idx_live = CatalogIndexer(store_live, cfg_live, clock=lambda: float(now + 500))
                await idx_live.sync_once()
                det_live = idx_live.get_bounty_detail(esc_bid)
                assert det_live is not None and det_live["slots_filled"] == 3
            finally:
                store_live.close()

    asyncio.run(_run())


def test_mirrored_relays_dedup_and_malformed_ws_frame_continuation() -> None:
    """G2: mirrored relays deduplicate shared event budget; bad WS frame does not drop later valid events."""
    kp = demo_keypair("g2-mirror")
    now = DEMO_BASE_TS + 9000
    evs = [
        _make_manifest(kp, f"mirror-m-{i:02d}", seed=f"m-{i}", created_at=now + i, inline=False)[0]
        for i in range(80)
    ]

    async def _run() -> None:
        # 1. Three mirrored loopback relays with 80 models all ingest cleanly with truncated=False & health=ok
        async with FakeRelay() as r1, FakeRelay() as r2, FakeRelay() as r3:
            for ev in evs:
                r1.inject_event(ev)
                r2.inject_event(ev)
                r3.inject_event(ev)
            store = open_catalog_store(":memory:", mode="live")
            try:
                cfg = CatalogConfig(
                    mode="live",
                    relays=(r1.url, r2.url, r3.url),
                    allow_loopback=True,
                )
                idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 200))
                res = await idx.sync_once()
                assert res.truncated is False
                assert res.ok_relays == 3
                assert idx.list_models(limit=100)["total"] == 80
                assert idx.get_health()["status"] == "ok"
            finally:
                store.close()

        # 2. Malformed/nested WS frame before a valid EVENT must continue instead of breaking reader
        good_ev = sign_event(kp, 1, "after-malformed", [], created_at=now + 300)

        async def _ws_bad_then_good(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub_id = frame[1]
                    await ws.send_str("[" * 5_000 + "]" * 5_000)
                    await ws.send_str("{broken-json")
                    await ws.send_json(["EVENT", sub_id, good_ev.to_dict()])
                    await ws.send_json(["EOSE", sub_id])
            return ws

        app = web.Application()
        app.router.add_get("/", _ws_bad_then_good)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            async with RelayPool(
                [f"ws://127.0.0.1:{port}"],
                allow_loopback=True,
                allowed_schemes=frozenset({"ws"}),
                max_msg_size=262_144,
            ) as pool:
                items, ok_n, trunc, _ = await pool.query_bounded([{"kinds": [1]}])
                assert ok_n == 1 and trunc is False
                assert [ev.id for ev, _ in items] == [good_ev.id]
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_bounded_per_kind_historical_backfill_across_sync_cycles() -> None:
    """G3: 11 escrow bounties x 10 slots backfill across cycles until health becomes ok."""
    sp = demo_keypair("g3-sponsor")
    now = DEMO_BASE_TS + 10_000
    seeders = [demo_keypair(f"g3-seeder-{j}") for j in range(10)]
    all_evs: list[Event] = []
    bounty_ids: list[str] = []
    ts_slot = now + 100
    for bi in range(11):
        m_ev, m_body = _make_manifest(
            sp, f"bf-model-{bi:02d}", seed=f"bf-{bi}", created_at=now + bi, inline=False
        )
        o_ev = build_bounty_offer(
            sp,
            manifest_dig=manifest_digest(m_body),
            btmh=m_body["torrents"][0]["btmh"],
            revision=m_body["revision"],
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=10,
            budget="240.00",
            epoch_length_s=3600,
            start_at=now,
            end_at=now + 86_400,
            repo=f"bf-model-{bi:02d}",
            manifest_event_id=m_ev.id,
            status="active",
            settlement=_escrow_settlement(sp, claim_deadline=now + 86_400 + 14 * 86_400),
            created_at=now + 20 + bi,
        )
        bid = json.loads(o_ev.content)["bounty_id"]
        bounty_ids.append(bid)
        all_evs.extend((m_ev, o_ev))
        for si in range(10):
            ts_slot += 1
            all_evs.append(
                build_slot_assignment(
                    sp,
                    bounty_id=bid,
                    seeder_pubkey=seeders[si].pubkey_hex,
                    accept_event_id=f"{bi * 10 + si:064x}",
                    slot_index=si,
                    subnet_key=f"198.51.{si + 1}.0/24",
                    payout_address=to_checksum_address(f"0x{si + 100:040x}"),
                    created_at=ts_slot,
                )
            )

    async def _run() -> None:
        async with FakeRelay() as relay:
            for ev in all_evs:
                relay.inject_event(ev)
            store = open_catalog_store(":memory:", mode="live")
            try:
                cfg = CatalogConfig(mode="live", relays=(relay.url,), allow_loopback=True)
                idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 2_000))
                # Cycle 1 fills newest 100 slots -> backfill pending -> degraded
                await idx.sync_once()
                assert idx.get_health()["status"] == "degraded"
                assert idx.get_bounty_detail(bounty_ids[0])["slots_filled"] == 0  # type: ignore[index]

                # Cycle 2 drains all historical slot backfills -> health ok
                await idx.sync_once()
                for bid in bounty_ids:
                    det = idx.get_bounty_detail(bid)
                    assert det is not None
                    assert det["slots_filled"] == 10
                assert idx.get_health()["status"] == "ok"

                # Cycle 3 (steady state, no new events) stays ok without starving tail streams
                await idx.sync_once()
                assert idx.get_health()["status"] == "ok"
            finally:
                store.close()

            # H1: tight custom cycle_max_events rotates & prioritizes backfill without starving tail streams
            store2 = open_catalog_store(":memory:", mode="live")
            try:
                tight_cfg = CatalogConfig(
                    mode="live",
                    relays=(relay.url,),
                    allow_loopback=True,
                    max_events_per_query=40,
                    cycle_max_events=120,
                )
                idx2 = CatalogIndexer(store2, tight_cfg, clock=lambda: float(now + 2_000))
                for _ in range(18):
                    await idx2.sync_once()
                assert all(
                    idx2.get_bounty_detail(bid)["slots_filled"] == 10  # type: ignore[index]
                    for bid in bounty_ids
                )
                assert idx2.get_health()["status"] == "ok"
            finally:
                store2.close()

    asyncio.run(_run())


def test_offer_backfill_completes_before_dependent_child_backfill() -> None:
    """H2: 201 escrow offers + 201 slots complete offer backfill first so 0 slots are discarded."""
    sp = demo_keypair("h2-sponsor")
    seeder = demo_keypair("h2-seeder")
    now = DEMO_BASE_TS + 12_000
    m_ev, m_body = _make_manifest(sp, "h2-model", seed="h2", created_at=now, inline=False)
    dig, btmh, rev = manifest_digest(m_body), m_body["torrents"][0]["btmh"], m_body["revision"]
    offers, slots_evs, bids = [], [], []
    for i in range(201):
        o_ev = build_bounty_offer(
            sp,
            manifest_dig=dig,
            btmh=btmh,
            revision=rev,
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=2,
            budget=f"{48 + i}.00",
            epoch_length_s=3600,
            start_at=now + i,
            end_at=now + 86_400 + i,
            repo="h2-model",
            manifest_event_id=m_ev.id,
            status="active",
            settlement=_escrow_settlement(sp, claim_deadline=now + 86_400 + i + 14 * 86_400),
            created_at=now + 1 + i,
        )
        bid = json.loads(o_ev.content)["bounty_id"]
        offers.append(o_ev)
        bids.append(bid)
        # Put oldest offer's slot at the newest timestamp so naive parallel backfill would discard it!
        s_ts = now + 2000 if i == 0 else now + 500 + i
        slots_evs.append(
            build_slot_assignment(
                sp,
                bounty_id=bid,
                seeder_pubkey=seeder.pubkey_hex,
                accept_event_id=f"{i + 1:064x}",
                slot_index=0,
                subnet_key="198.51.100.0/24",
                payout_address=_TEST_SEEDER_EVM,
                created_at=s_ts,
            )
        )

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(m_ev)
            for ev in (*offers, *slots_evs):
                relay.inject_event(ev)
            store = open_catalog_store(":memory:", mode="live")
            try:
                cfg = CatalogConfig(
                    mode="live",
                    relays=(relay.url,),
                    allow_loopback=True,
                    featured_pubkeys=(sp.pubkey_hex,),
                )
                idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 5_000))
                for _ in range(6):
                    await idx.sync_once()
                    if idx.get_health()["status"] == "ok":
                        break
                assert idx.get_health()["status"] == "ok"
                assert idx.get_stats()["bounties"] == 201
                oldest = idx.get_bounty_detail(bids[0])
                assert oldest is not None and oldest["slots_filled"] == 1
            finally:
                store.close()

    asyncio.run(_run())


def test_backfill_rearms_when_incomplete_head_becomes_full_and_steps_empty_pages() -> None:
    """H3: second relay joining with older history behind 80 slots re-arms backfill to 120/120; empty pages step."""
    sp = demo_keypair("h3-sponsor")
    now = DEMO_BASE_TS + 15_000
    m_ev, m_body = _make_manifest(sp, "h3-model", seed="h3", created_at=now, inline=False)
    o_ev = build_bounty_offer(
        sp,
        manifest_dig=manifest_digest(m_body),
        btmh=m_body["torrents"][0]["btmh"],
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=120,
        budget="240.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 7200,
        repo="h3-model",
        manifest_event_id=m_ev.id,
        status="active",
        settlement=_escrow_settlement(sp, claim_deadline=now + 7200 + 14 * 86_400),
        created_at=now + 1,
    )
    bid = json.loads(o_ev.content)["bounty_id"]
    slot_evs = [
        build_slot_assignment(
            sp,
            bounty_id=bid,
            seeder_pubkey=demo_keypair(f"h3-sd-{i:03d}").pubkey_hex,
            accept_event_id=f"{i + 1:064x}",
            slot_index=i,
            subnet_key=f"198.51.{i}.0/24",
            payout_address=to_checksum_address(f"0x{i + 200:040x}"),
            created_at=now + 100 + i,
        )
        for i in range(120)
    ]

    async def _run() -> None:
        async with FakeRelay() as r1, FakeRelay() as r2:
            for ev in (m_ev, o_ev, *slot_evs[40:]):
                r1.inject_event(ev)
            for ev in (m_ev, o_ev, *slot_evs):
                r2.inject_event(ev)
            store = open_catalog_store(":memory:", mode="live")
            try:
                # Phase 1: relay 1 only -> 80 slots (incomplete head < 100), health ok
                idx = CatalogIndexer(
                    store,
                    CatalogConfig(mode="live", relays=(r1.url,), allow_loopback=True),
                    clock=lambda: float(now + 2_000),
                )
                await idx.sync_once()
                assert idx.get_bounty_detail(bid)["slots_filled"] == 80  # type: ignore[index]
                assert idx.get_health()["status"] == "ok"

                # Phase 2: second relay with 40 older slots joins -> head hits 100 -> re-arms backfill -> 120/120
                idx.config = CatalogConfig(
                    mode="live", relays=(r1.url, r2.url), allow_loopback=True
                )
                await idx.sync_once()
                assert idx.get_health()["status"] == "degraded"
                await idx.sync_once()
                assert idx.get_bounty_detail(bid)["slots_filled"] == 120  # type: ignore[index]
                assert idx.get_health()["status"] == "ok"
            finally:
                store.close()

        # H3b: empty take on hit_cap (e.g. invalid-sig events at boundary) steps cursor instead of freezing
        bad_dicts = [
            {
                **sign_event(
                    sp, KIND_MANIFEST, f'{{"n":{j}}}', [["t", NOSTR_HUB_TAG]], created_at=now + 50
                ).to_dict(),
                "sig": "00" * 64,
            }
            for j in range(2)
        ]

        async def _ws_bad_sigs(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub_id, flt = frame[1], frame[2]
                    if (
                        flt.get("kinds") == [KIND_MANIFEST]
                        and flt.get("until", now + 50) >= now + 50
                    ):
                        for bd in bad_dicts[: int(flt.get("limit", 2))]:
                            await ws.send_json(["EVENT", sub_id, bd])
                    await ws.send_json(["EOSE", sub_id])
            return ws

        app = web.Application()
        app.router.add_get("/", _ws_bad_sigs)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        store3 = open_catalog_store(":memory:", mode="live")
        try:
            idx3 = CatalogIndexer(
                store3,
                CatalogConfig(
                    mode="live",
                    relays=(f"ws://127.0.0.1:{port}",),
                    allow_loopback=True,
                    max_events_per_query=2,
                ),
                clock=lambda: float(now + 200),
            )
            idx3._backfill_until[("tag", KIND_MANIFEST)] = now + 50
            await idx3.sync_once()
            assert idx3._backfill_until[("tag", KIND_MANIFEST)] == now + 49
            await idx3.sync_once()
            assert ("tag", KIND_MANIFEST) not in idx3._backfill_until
        finally:
            store3.close()
            await runner.cleanup()

    asyncio.run(_run())


def test_hostile_tampered_duplicate_cannot_suppress_honest_event() -> None:
    """H4: a hostile relay sending altered content with an honest event's (id, sig) cannot poison seen_keys."""
    kp = demo_keypair("h4-honest")
    now = DEMO_BASE_TS + 18_000
    honest_ev = sign_event(kp, 1, "authentic-payload", [], created_at=now)
    tampered = {**honest_ev.to_dict(), "content": "tampered-payload"}

    async def _run() -> None:
        hostile_sent = asyncio.Event()

        async def _ws_hostile(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    await ws.send_json(["EVENT", frame[1], tampered])
                    await ws.send_json(["EOSE", frame[1]])
                    hostile_sent.set()
            return ws

        async def _ws_honest(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    await hostile_sent.wait()
                    await asyncio.sleep(0.02)
                    await ws.send_json(["EVENT", frame[1], honest_ev.to_dict()])
                    await ws.send_json(["EOSE", frame[1]])
            return ws

        app = web.Application()
        app.router.add_get("/hostile", _ws_hostile)
        app.router.add_get("/honest", _ws_honest)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            async with RelayPool(
                [f"ws://127.0.0.1:{port}/hostile", f"ws://127.0.0.1:{port}/honest"],
                allow_loopback=True,
                allowed_schemes=frozenset({"ws"}),
            ) as pool:
                items, ok_n, trunc, _ = await pool.query_bounded([{"kinds": [1]}])
                assert ok_n == 2 and trunc is False
                assert len(items) == 1
                assert items[0][0].id == honest_ev.id
                assert items[0][0].content == "authentic-payload"
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_bounty_matches_release_by_signed_manifest_digest_and_event_id() -> None:
    """F6: another publisher reusing the same btmh cannot hijack an existing bounty's target."""
    pub_a = demo_keypair("f6-legit")
    attacker = demo_keypair("f6-hijack")
    now = DEMO_BASE_TS + 8000
    ev_a, body_a = _make_manifest(pub_a, "legit-model", seed="f6-same", created_at=now)
    # Attacker publishes a NEWER pending-torrent manifest reusing the identical torrent btmh under another repo
    hijack_body = json.loads(json.dumps(body_a))
    hijack_body["repo"] = "hijack-model"
    hijack_body["revision"] = derive_native_revision(
        {k: hijack_body[k] for k in ("schema", "repo", "files", "license", "ext")}
    )
    hijack_body["torrent_file"].pop("inline_b64", None)
    # Also construct a second attacker manifest copying body_a verbatim (same btmh, rev & digest, diff event_id!)
    ev_copy = build_manifest_event(attacker, body_a, created_at=now + 50)
    ev_hijack = build_manifest_event(attacker, hijack_body, created_at=now + 60)

    o_ev = build_bounty_offer(
        pub_a,
        manifest_dig=manifest_digest(body_a),
        btmh=body_a["torrents"][0]["btmh"],
        revision=body_a["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="48.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 86_400,
        repo="legit-model",
        manifest_event_id=ev_a.id,
        status="active",
        settlement=_escrow_settlement(pub_a, claim_deadline=now + 86_400 + 14 * 86_400),
        created_at=now + 5,
    )
    bid = json.loads(o_ev.content)["bounty_id"]
    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="live"), clock=lambda: float(now + 100))
        st = idx.ingest_events([ev_a, ev_copy, ev_hijack, o_ev], now=now + 100)
        assert st.accepted == 4
        b = idx.get_bounty_detail(bid)
        assert b is not None
        assert b["model_npub"] == pub_a.npub and b["model_repo"] == "legit-model"
        # Legit model links the bounty; neither attacker manifest sharing btmh/digest does!
        d_legit = idx.get_model_detail(pub_a.pubkey_hex, "legit-model")
        d_copy = idx.get_model_detail(attacker.pubkey_hex, "legit-model")
        d_hijack = idx.get_model_detail(attacker.pubkey_hex, "hijack-model")
        assert d_legit is not None and len(d_legit["bounties"]) == 1
        assert d_copy is not None and d_copy["bounties"] == []
        assert d_hijack is not None and d_hijack["bounties"] == []
        has_b = idx.list_models(has_bounty=True)["items"]
        assert [(m["pubkey"], m["repo"]) for m in has_b] == [(pub_a.pubkey_hex, "legit-model")]
    finally:
        store.close()


def test_r2_exhausted_bounty_pool_excluded_from_open_slots_and_active_budgets() -> None:
    """R2: an active offer whose pool is exhausted by passed attestations/settlements is never advertised open."""
    pub = demo_keypair("r2-sponsor")
    seeder = demo_keypair("r2-seeder")
    now = DEMO_BASE_TS + 9000
    m_ev, m_body = _make_manifest(pub, "r2-pool-model", seed="r2-pool", created_at=now)
    o_ev = build_bounty_offer(
        pub,
        manifest_dig=manifest_digest(m_body),
        btmh=m_body["torrents"][0]["btmh"],
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="0.50",
        max_slots=10,
        budget="5.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 86_400 * 30,
        repo="r2-pool-model",
        manifest_event_id=m_ev.id,
        status="active",
        created_at=now + 1,
    )
    bid = json.loads(o_ev.content)["bounty_id"]
    slot_ev = build_slot_assignment(
        pub,
        bounty_id=bid,
        seeder_pubkey=seeder.pubkey_hex,
        accept_event_id="1" * 64,
        slot_index=0,
        subnet_key="198.51.100.0/24",
        status="assigned",
        created_at=now + 2,
    )
    att_evs = [
        build_attestation(
            pub,
            bounty_id=bid,
            epoch=ep,
            seeder_pubkey=seeder.pubkey_hex,
            passed=True,
            reason="ok",
            evidence_digest=f"{ep:064x}",
            challenge_event_id=f"{ep + 100:064x}",
            response_event_id=f"{ep + 200:064x}",
            bt_probe_passed=True,
            award_amount="0.50",
            chain_asset="polygon/usdc",
            created_at=now + 10 + ep,
        )
        for ep in range(10)
    ]
    set_ev = build_settlement(
        pub,
        bounty_id=bid,
        payout_id="r2-payout-1",
        chain_asset="polygon/usdc",
        txid="0x" + ("ab" * 32),
        outputs={"0x" + ("cd" * 20): "5.00"},
        attestation_ids=[e.id for e in att_evs],
        created_at=now + 50,
    )

    store = open_catalog_store(":memory:", mode="demo")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="demo"), clock=lambda: float(now + 100))
        assert idx.ingest_events([m_ev, o_ev, slot_ev, *att_evs], now=now + 100).accepted == 13
        b_ex = idx.get_bounty_detail(bid)
        assert b_ex is not None and b_ex["status"] == "exhausted" and b_ex["slots_remaining"] == 0
        st_ex = idx.get_stats()
        assert st_ex["open_bounties"] == 0 and st_ex["open_slots"] == 0
        assert st_ex["active_bounties"] == 0 and st_ex["active_budgets_by_asset"] == {}
        assert idx.list_models()["items"][0]["open_bounty_count"] == 0

        assert idx.ingest_events([set_ev], now=now + 100).accepted == 1
        b_set = idx.get_bounty_detail(bid)
        assert b_set is not None and b_set["status"] == "settled" and b_set["slots_remaining"] == 0
        st_set = idx.get_stats()
        assert st_set["open_bounties"] == 0 and st_set["open_slots"] == 0
        assert st_set["active_bounties"] == 0 and st_set["active_budgets_by_asset"] == {}
        assert st_set["settled_bounties"] == 1
        assert st_set["settled_totals_by_asset"] == {"polygon/usdc": "5.00"}
    finally:
        store.close()


def test_pr2_stored_columns_migration_scrape_detail_and_digest_matching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR2 (#3/#4/#12/#14/#43): stored columns migrate on disposable DBs, scrape selects trackers_json only, snapshot/detail avoid manifest_json re-parse."""
    from shardbee.catalog.scraper import TrackerScraper

    now = 1_760_000_000
    pub = KeyPair.generate()
    # 1) Create an older-schema disposable DB (missing the new stored manifest columns) and migrate on open.
    db_file = tmp_path / "legacy_catalog.db"
    st_init = open_catalog_store(db_file, mode="live")
    m_ev, m_body = _make_manifest(
        pub,
        "org/pr2-model",
        created_at=now,
        extra_trackers=[f"https://t{i}.example/announce" for i in range(40)],
    )
    st_init.upsert_manifest(m_ev, m_body, torrent_verified=True)
    # Simulate an older DB by clearing stored columns and reopening Store
    with st_init._conn:
        st_init._conn.execute(
            "UPDATE manifests SET manifest_digest='', role='own', total_bytes=NULL, file_count=0, "
            "summary='', trackers_json='[]', release_kind=''"
        )
    st_init.close()

    st = open_catalog_store(db_file, mode="live")
    try:
        row = st._conn.execute(
            "SELECT manifest_digest, role, total_bytes, file_count, trackers_json, release_kind "
            "FROM manifests WHERE pubkey=? AND repo=?",
            (pub.pubkey_hex, "org/pr2-model"),
        ).fetchone()
        assert row is not None
        assert row["manifest_digest"] == manifest_digest(m_body)
        assert row["role"] == "own"
        assert row["release_kind"] == "native"
        assert row["file_count"] == len(m_body["files"])
        assert row["total_bytes"] == sum(f["size"] for f in m_body["files"])
        assert len(json.loads(row["trackers_json"])) >= 40

        # 2) #3/#43: list_swarms_for_scrape reads trackers_json only, deduplicates via set, caps at 32 per swarm
        swarms = st.list_swarms_for_scrape()
        assert len(swarms) == 1
        assert len(swarms[0]["trackers"]) == 32
        assert len(set(swarms[0]["trackers"])) == 32
        # Verify scrape_once calls list_swarms_for_scrape off the event loop via asyncio.to_thread
        import shardbee.catalog.scraper as scraper_mod

        called_via_thread: list[bool] = []
        orig_to_thread = scraper_mod.asyncio.to_thread

        async def _spy_to_thread(fn: Any, *args: Any, **kwargs: Any) -> Any:
            if getattr(fn, "__name__", "") == "list_swarms_for_scrape":
                called_via_thread.append(True)
            return await orig_to_thread(fn, *args, **kwargs)

        monkeypatch.setattr(scraper_mod.asyncio, "to_thread", _spy_to_thread)
        scraper = TrackerScraper(st, primary_scrape_url="", scrape_external_trackers=False)
        asyncio.run(scraper.scrape_once())
        assert called_via_thread == [True]

        # 3) #4/#12: bounty snapshot uses indexed manifest_digest column, never re-parses manifest_json
        idx = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: float(now + 10))
        o_ev = build_bounty_offer(
            pub,
            manifest_dig=manifest_digest(m_body),
            btmh=m_body["torrents"][0]["btmh"],
            revision=m_body["revision"],
            repo="org/pr2-model",
            manifest_event_id=m_ev.id,
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=3,
            budget="72.00",
            epoch_length_s=3600,
            start_at=now,
            end_at=now + 86400,
            settlement=_escrow_settlement(pub, claim_deadline=now + 86400 + 14 * 86400),
            created_at=now + 1,
        )
        assert idx.ingest_events([o_ev], now=now + 10).accepted == 1
        bid = json.loads(o_ev.content)["bounty_id"]
        # Corrupt manifest_json directly in SQLite would break manifest_digest() if it were re-parsed;
        # instead spy on json.loads / _parse_json_obj in indexer for manifest bodies.
        import shardbee.catalog.indexer as idx_mod

        parse_calls: list[str] = []
        orig_parse = idx_mod._parse_json_obj

        def _spy_parse(raw: str) -> dict[str, Any]:
            if '"files"' in raw and '"torrents"' in raw:
                parse_calls.append("manifest")
            return orig_parse(raw)

        monkeypatch.setattr(idx_mod, "_parse_json_obj", _spy_parse)
        snap = idx._get_bounty_snapshot()
        assert parse_calls == []
        assert bid in snap.by_id
        assert snap.by_id[bid]["model_repo"] == "org/pr2-model"

        # 4) #14: get_model_detail parses ONLY the selected revision (not all revisions) and caches detail
        m_ev2, _ = _make_manifest(pub, "org/pr2-model", created_at=now + 2, seed="v2")
        m_ev3, _ = _make_manifest(pub, "org/pr2-model", created_at=now + 3, seed="v3")
        assert idx.ingest_events([m_ev2, m_ev3], now=now + 10).accepted == 2
        json_loads_count = 0
        orig_jloads = idx_mod.json.loads

        def _spy_jloads(s: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal json_loads_count
            if isinstance(s, str) and '"torrents"' in s:
                json_loads_count += 1
            return orig_jloads(s, *args, **kwargs)

        monkeypatch.setattr(idx_mod.json, "loads", _spy_jloads)
        d1 = idx.get_model_detail(pub.pubkey_hex, "org/pr2-model")
        assert d1 is not None and len(d1["available_revisions"]) == 3
        assert json_loads_count == 1  # only the selected revision's manifest_json parsed!
        d2 = idx.get_model_detail(pub.pubkey_hex, "org/pr2-model")
        assert d2 is not None and d2["revision"] == d1["revision"]
        assert json_loads_count == 1  # second call served from generation-keyed cache!

        # Bounty detail cache hit avoids re-aggregating children
        bd1 = idx.get_bounty_detail(bid)
        assert bd1 is not None
        agg_calls = 0
        orig_agg = idx._aggregate_bounty_children

        def _spy_agg(*args: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal agg_calls
            agg_calls += 1
            return orig_agg(*args, **kwargs)

        monkeypatch.setattr(idx, "_aggregate_bounty_children", _spy_agg)
        bd2 = idx.get_bounty_detail(bid)
        assert bd2 == bd1
        assert agg_calls == 0
    finally:
        st.close()


def test_pr2_bounty_caps_incomplete_coverage_txids_and_timestamp_guard() -> None:
    """PR2 (#1/#13/#17/incomplete coverage): >256 slots and >1536 attestations persist coverage_incomplete and withhold open-slot/remaining-budget/exhausted claims; request_txids capped; >253402300799 dropped."""
    from shardbee.constants import KIND_BOUNTY_ATTESTATION

    now = 1_760_000_000
    pub = KeyPair.generate()
    m_ev, m_body = _make_manifest(pub, "org/pr2-bounty", created_at=now)
    m_dig = manifest_digest(m_body)
    m_btmh = m_body["torrents"][0]["btmh"]
    m_rev = m_body["revision"]

    # 1) #17: Out-of-range offer timestamp (> 253402300799) dropped at ingest
    o_bad_ts = build_bounty_offer(
        pub,
        manifest_dig=m_dig,
        btmh=m_btmh,
        revision=m_rev,
        repo="org/pr2-bounty",
        manifest_event_id=m_ev.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=253_402_300_800,
        end_at=253_402_304_400,
        created_at=now,
    )

    # 2) Offer with > 256 slot assignments (max_slots=300, 260 valid slots -> 256 stored, 4 dropped -> coverage_incomplete)
    o_slots = build_bounty_offer(
        pub,
        manifest_dig=m_dig,
        btmh=m_btmh,
        revision=m_rev,
        repo="org/pr2-bounty",
        manifest_event_id=m_ev.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=300,
        budget="5000.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 86400,
        created_at=now + 1,
    )
    bid_slots = json.loads(o_slots.content)["bounty_id"]
    slot_evs = [
        build_slot_assignment(
            pub,
            bounty_id=bid_slots,
            seeder_pubkey=f"{i + 1:064x}",
            accept_event_id=f"{i + 1000:064x}",
            slot_index=i,
            subnet_key=f"198.51.{i}.0/24" if i < 256 else f"203.0.{i - 256}.0/24",
            status="assigned",
            created_at=now + 2,
        )
        for i in range(260)
    ]

    # 3) Offer over attestation budget (> 1536 attestations) + #13 request_txids cap & set dedup
    o_atts = build_bounty_offer(
        pub,
        manifest_dig=m_dig,
        btmh=m_btmh,
        revision=m_rev,
        repo="org/pr2-bounty",
        manifest_event_id=m_ev.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=5,
        budget="1536.00",
        epoch_length_s=3600,
        start_at=now + 10,
        end_at=now + 86400,
        created_at=now + 2,
    )
    bid_atts = json.loads(o_atts.content)["bounty_id"]
    seeder_hex = "ab" * 32
    att_evs = [
        build_attestation(
            pub,
            bounty_id=bid_atts,
            epoch=ep,
            seeder_pubkey=seeder_hex,
            passed=True,
            reason="ok",
            evidence_digest=f"{ep + 1:064x}",
            challenge_event_id=f"{ep + 10000:064x}",
            response_event_id=f"{ep + 20000:064x}",
            bt_probe_passed=True,
            award_amount="1.00",
            chain_asset="polygon/usdc",
            created_at=now + 100 + ep,
        )
        for ep in range(1540)
    ]

    # Oversized attestation (> 4 KiB) rejected even if reason <= 1024 via huge tags
    huge_att_ev = sign_event(
        pub,
        KIND_BOUNTY_ATTESTATION,
        att_evs[0].content,
        [*[list(t) for t in att_evs[0].tags], ["x", "z" * 4200]],
        created_at=now + 1900,
    )

    # #13: Settlement with > 256 request_txids rejected; settlement with 40 valid txids deduped and capped at 32 for display
    o_set = build_bounty_offer(
        pub,
        manifest_dig=m_dig,
        btmh=m_btmh,
        revision=m_rev,
        repo="org/pr2-bounty",
        manifest_event_id=m_ev.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="100.00",
        epoch_length_s=3600,
        start_at=now + 20,
        end_at=now + 86400,
        created_at=now + 3,
    )
    bid_set = json.loads(o_set.content)["bounty_id"]
    set_too_many = build_settlement(
        pub,
        bounty_id=bid_set,
        payout_id="too-many-tx",
        chain_asset="polygon/usdc",
        txid="",
        request_txids={f"r{i}": f"0x{i + 1:064x}" for i in range(257)},
        outputs={"0x" + ("11" * 20): "1.00"},
        attestation_ids=["a" * 64],
        created_at=now + 30,
    )
    set_ok_40 = build_settlement(
        pub,
        bounty_id=bid_set,
        payout_id="ok-40-tx",
        chain_asset="polygon/usdc",
        txid="",
        request_txids={f"r{i}": f"0x{(i % 40) + 1:064x}" for i in range(60)},
        outputs={"0x" + ("11" * 20): "2.00"},
        attestation_ids=["a" * 64],
        created_at=now + 31,
    )

    store = open_catalog_store(":memory:", mode="demo")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="demo"), clock=lambda: float(now + 2000))
        assert idx.ingest_events([m_ev, o_bad_ts], now=now + 2000).rejected == 1
        assert idx.ingest_events([o_slots, o_atts, o_set], now=now + 2000).accepted == 3

        st_slots = idx.ingest_events(slot_evs, now=now + 2000)
        assert st_slots.accepted == 256
        assert st_slots.dropped_cap == 4

        st_atts = idx.ingest_events([*att_evs, huge_att_ev], now=now + 2000)
        assert st_atts.accepted == 1536
        assert st_atts.dropped_cap == 4
        assert st_atts.rejected == 1

        st_sets = idx.ingest_events([set_too_many, set_ok_40], now=now + 2000)
        assert st_sets.rejected == 1
        assert st_sets.accepted == 1

        # Verify slot-incomplete bounty exposes coverage_incomplete=True and withholds open-slot claim
        b_sl = idx.get_bounty_detail(bid_slots)
        assert b_sl is not None
        assert b_sl["coverage_incomplete"] is True
        assert b_sl["slots_filled"] == 256
        assert b_sl["slots_remaining"] is None

        # Verify attestation-incomplete bounty exposes coverage_incomplete=True, withholds open-slot, remaining-budget, and exhausted claims, and caps recent_attestations to 50
        b_at = idx.get_bounty_detail(bid_atts)
        assert b_at is not None
        assert b_at["coverage_incomplete"] is True
        assert b_at["slots_remaining"] is None
        assert b_at["remaining_budget"] is None
        assert b_at["status"] != "exhausted"
        assert b_at["attestations_summary"]["total"] == 1536
        assert len(b_at["recent_attestations"]) == 50

        # Incomplete bounties must NOT inflate aggregate open_bounties or open_slots!
        stats = idx.get_stats()
        # All 3 non-escrow bounties (incl. o_set whose authenticated >256-txid settlement was discarded) have coverage_incomplete=True!
        assert stats["open_bounties"] == 0
        assert stats["open_slots"] == 0

        # #13 + Fix Loop #14: Authenticated over-limit settlement marks coverage_incomplete before discard; stored settlement keeps <= 32 unique txids
        b_se = idx.get_bounty_detail(bid_set)
        assert b_se is not None and b_se["coverage_incomplete"] is True
        assert len(b_se["settlements"]) == 1
        assert len(b_se["settlements"][0]["txids"]) == 32
    finally:
        store.close()


def test_pr3_catalog_quotas_exempt_reserve_eviction_and_protections() -> None:
    """PR3 (#9/#10): per-publisher caps, exempt set + reserve, verified-before-evict fairness, pins/heads/live-bounty protection."""
    now = DEMO_BASE_TS + 25_000
    spam = demo_keypair("pr3-spam")
    newcomer = demo_keypair("pr3-new")
    exempt_kp = demo_keypair("pr3-exempt")

    # 3 revisions of spam/repo (r1 oldest, r2 protected by live bounty, r3 head via refs.main)
    m_r1, b_r1 = _make_manifest(spam, "spam/repo", seed="pr3-r1", created_at=now + 1)
    m_r2, b_r2 = _make_manifest(spam, "spam/repo", seed="pr3-r2", created_at=now + 2)
    m_r3, b_r3 = _make_manifest(spam, "spam/repo", seed="pr3-r3", created_at=now + 3)
    m_r4, _ = _make_manifest(spam, "spam/repo", seed="pr3-r4", created_at=now + 4)
    # Winning replacement of existing key r3 (newer created_at, same seed -> same revision/btmh)
    m_r3_rep, _ = _make_manifest(
        spam,
        "spam/repo",
        seed="pr3-r3",
        created_at=now + 50,
        extra_trackers=["https://tracker.example.com/announce"],
    )
    ref_spam_live = build_refs_event(
        spam, "spam/repo", refs={"main": b_r3["revision"]}, created_at=now + 5
    )
    ref_spam_orphan1 = build_refs_event(
        spam, "spam/orphan1", refs={"main": "1" * 40}, created_at=now + 6
    )
    ref_spam_orphan2 = build_refs_event(
        spam, "spam/orphan2", refs={"main": "2" * 40}, created_at=now + 7
    )

    m_new1, _ = _make_manifest(newcomer, "new/m1", seed="pr3-n1", created_at=now + 10)
    m_new2, _ = _make_manifest(newcomer, "new/m2", seed="pr3-n2", created_at=now + 11)
    m_bad_sig = replace(m_new2, sig="00" * 64)
    ref_new = build_refs_event(newcomer, "new/m1", refs={"main": "3" * 40}, created_at=now + 12)

    m_ex1, _ = _make_manifest(exempt_kp, "ex/m1", seed="pr3-e1", created_at=now + 20)
    m_ex2, _ = _make_manifest(exempt_kp, "ex/m2", seed="pr3-e2", created_at=now + 21)

    # Live bounty referencing m_r2 (must protect m_r2 from eviction!) + expired bounty + sponsor child cap
    o_live = build_bounty_offer(
        spam,
        manifest_dig=manifest_digest(b_r2),
        btmh=b_r2["torrents"][0]["btmh"],
        revision=b_r2["revision"],
        repo="spam/repo",
        manifest_event_id=m_r2.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="480.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 10 * 86_400,
        settlement=_escrow_settlement(spam, claim_deadline=now + 24 * 86_400),
        created_at=now + 15,
    )
    o_exp = build_bounty_offer(
        spam,
        manifest_dig=manifest_digest(b_r1),
        btmh=b_r1["torrents"][0]["btmh"],
        revision=b_r1["revision"],
        repo="spam/repo",
        manifest_event_id=m_r1.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now - 10 * 86_400,
        end_at=now - 10 * 86_400 + 7200,
        settlement=_escrow_settlement(spam, claim_deadline=now - 86_400),
        created_at=now - 10 * 86_400,
    )
    o_over_sp = build_bounty_offer(
        spam,
        manifest_dig=manifest_digest(b_r3),
        btmh=b_r3["torrents"][0]["btmh"],
        revision=b_r3["revision"],
        repo="spam/repo",
        manifest_event_id=m_r3.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=now + 100,
        end_at=now + 100 + 7200,
        settlement=_escrow_settlement(spam, claim_deadline=now + 100 + 7200 + 3 * 86_400),
        created_at=now + 16,
    )
    o_new = build_bounty_offer(
        newcomer,
        manifest_dig=manifest_digest(b_r3),
        btmh=b_r3["torrents"][0]["btmh"],
        revision=b_r3["revision"],
        repo="spam/repo",
        manifest_event_id=m_r3.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="48.00",
        epoch_length_s=3600,
        start_at=now + 200,
        end_at=now + 200 + 86_400,
        settlement=_escrow_settlement(newcomer, claim_deadline=now + 200 + 86_400 + 14 * 86_400),
        created_at=now + 17,
    )
    bid_live = json.loads(o_live.content)["bounty_id"]
    bid_exp = json.loads(o_exp.content)["bounty_id"]
    bid_new = json.loads(o_new.content)["bounty_id"]

    # 3 slots on o_live -> with max_bounty_children_per_sponsor=2, 3rd dropped & marks coverage_incomplete
    slots_live = [
        build_slot_assignment(
            spam,
            bounty_id=bid_live,
            seeder_pubkey=f"{i + 1:064x}",
            accept_event_id=f"{i + 50:064x}",
            slot_index=i,
            subnet_key=f"198.51.{i}.0/24",
            payout_address=_TEST_SEEDER_EVM,
            status="assigned",
            created_at=now + 20 + i,
        )
        for i in range(3)
    ]

    store = open_catalog_store(":memory:", mode="live")
    try:
        cfg = CatalogConfig(
            mode="live",
            trusted_crawlers=(exempt_kp.pubkey_hex,),
            max_db_manifests=5,
            max_manifests_per_publisher=3,
            max_manifests_per_exempt_publisher=4,
            exempt_manifest_reserve=2,
            max_refs_per_publisher=2,
            max_refs_per_exempt_publisher=4,
            exempt_refs_reserve=3,
            max_db_bounties=2,
            max_bounties_per_sponsor=2,
            max_bounty_children_per_sponsor=2,
        )
        idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 100))

        # Spam hits non-exempt per-publisher cap (3) and non-exempt reserve cap (5-2=3); 4th dropped.
        st1 = idx.ingest_events([m_r1, m_r2, m_r3, m_r4], now=now + 100)
        assert st1.accepted == 3 and st1.dropped_cap == 1
        assert (
            store.get_revision_pin_details(spam.pubkey_hex, "spam/repo", b_r1["revision"])
            is not None
        )

        # Spam refs: 2 allowed (non-exempt reserve 5-3=2), 3rd dropped.
        st_ref = idx.ingest_events(
            [ref_spam_live, ref_spam_orphan1, ref_spam_orphan2], now=now + 100
        )
        assert st_ref.accepted == 2 and st_ref.dropped_cap == 1

        # Ingest live + expired bounty offers (hits max_db_bounties=2 & max_bounties_per_sponsor=2).
        st_bo = idx.ingest_events([o_live, o_exp], now=now + 100)
        assert st_bo.accepted == 2
        # Fix Loop #6: a 3rd offer from spam evicts spam's expired o_exp and succeeds; once 2 LIVE offers exist, a 3rd live offer is dropped!
        o_over_sp2 = build_bounty_offer(
            spam,
            manifest_dig=manifest_digest(b_r3),
            btmh=b_r3["torrents"][0]["btmh"],
            revision=b_r3["revision"],
            repo="spam/repo",
            manifest_event_id=m_r3.id,
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=2,
            budget="48.00",
            epoch_length_s=3600,
            start_at=now + 150,
            end_at=now + 150 + 86_400,
            settlement=_escrow_settlement(spam, claim_deadline=now + 150 + 86_400 + 14 * 86_400),
            created_at=now + 17,
        )
        assert idx.ingest_events([o_over_sp], now=now + 100).accepted == 1
        assert store.catalog_get_bounty_offer(bid_exp) is None
        assert idx.ingest_events([o_over_sp2], now=now + 100).dropped_cap == 1

        # Invalid-signature manifest from newcomer MUST NOT evict anything!
        st_bad = idx.ingest_events([m_bad_sig], now=now + 100)
        assert st_bad.rejected == 1 and store.count_manifests() == 3
        assert store.has_manifest_key(spam.pubkey_hex, "spam/repo", b_r1["revision"])

        # Valid newcomer manifest evicts oldest non-head, non-live-bounty manifest (m_r1), keeping m_r2 (live bounty), m_r3 (head), and m_r1's revision_pin!
        st_new1 = idx.ingest_events([m_new1], now=now + 100)
        assert st_new1.accepted == 1
        assert not store.has_manifest_key(spam.pubkey_hex, "spam/repo", b_r1["revision"])
        assert store.has_manifest_key(spam.pubkey_hex, "spam/repo", b_r2["revision"])
        assert store.has_manifest_key(spam.pubkey_hex, "spam/repo", b_r3["revision"])
        assert (
            store.get_revision_pin_details(spam.pubkey_hex, "spam/repo", b_r1["revision"])
            is not None
        )

        # Second newcomer manifest cannot evict m_r2 (live bounty) or m_r3 (head), so it is dropped!
        st_new2 = idx.ingest_events([m_new2], now=now + 100)
        assert st_new2.dropped_cap == 1
        assert store.has_manifest_key(spam.pubkey_hex, "spam/repo", b_r2["revision"])
        assert store.has_manifest_key(spam.pubkey_hex, "spam/repo", b_r3["revision"])

        # Winning replacement of existing key (m_r3_rep) is ALWAYS admitted even when non-exempt cap is full!
        st_rep = idx.ingest_events([m_r3_rep], now=now + 100)
        assert st_rep.accepted == 1
        got_r3 = store.get_manifest(spam.pubkey_hex, "spam/repo", b_r3["revision"])
        assert got_r3 is not None and got_r3[0].id == m_r3_rep.id

        # Exempt publisher can still use the 2 reserved slots inside max_db_manifests=5!
        st_ex = idx.ingest_events([m_ex1, m_ex2], now=now + 100)
        assert st_ex.accepted == 2 and store.count_manifests() == 5

        # Newcomer ref evicts spam's orphan ref (spam/orphan1), preserving live-manifest ref (spam/repo)!
        st_rnew = idx.ingest_events([ref_new], now=now + 100)
        assert st_rnew.accepted == 1
        assert not store.has_refs_key(spam.pubkey_hex, "spam/orphan1")
        assert store.has_refs_key(spam.pubkey_hex, "spam/repo")
        assert store.has_refs_key(newcomer.pubkey_hex, "new/m1")

        # After o_over_sp's claim_deadline passes (now + 5d), newcomer evicts o_over_sp, NEVER live o_live!
        st_bnew = idx.ingest_events([o_new], now=now + 5 * 86_400)
        assert st_bnew.accepted == 1
        assert store.catalog_get_bounty_offer(bid_exp) is None
        assert store.catalog_get_bounty_offer(bid_live) is not None
        assert store.catalog_get_bounty_offer(bid_new) is not None

        # Per-sponsor child cap (2) drops 3rd slot and persists coverage_incomplete on o_live!
        st_sl = idx.ingest_events(slots_live, now=now + 100)
        assert st_sl.accepted == 2 and st_sl.dropped_cap == 1
        assert store.get_bounty_coverage(bid_live)[0] is True
    finally:
        store.close()


def test_pr3_auxiliary_table_gc_and_purge_publishers() -> None:
    """PR3 (#11): superseded torrent_blobs and bounty_event_seen rows are GC'd on replacement and purge_publishers."""
    now = DEMO_BASE_TS + 26_000
    pub_a = demo_keypair("pr3-gc-a")
    pub_b = demo_keypair("pr3-gc-b")

    # Manifest v1 & v2 for pub_a with same btmh/seed but different tracker wrapper -> different torrent_file.sha256
    m_v1, b_v1 = _make_manifest(
        pub_a,
        "gc/model",
        seed="pr3-gc",
        created_at=now + 1,
        extra_trackers=["https://t1.example.com/announce"],
    )
    m_v2, b_v2 = _make_manifest(
        pub_a,
        "gc/model",
        seed="pr3-gc",
        created_at=now + 2,
        extra_trackers=["https://t2.example.com/announce"],
    )
    # pub_b shares the exact same torrent wrapper as m_v2 (must survive pub_a purge!)
    m_b, b_b = _make_manifest(
        pub_b,
        "gc/model",
        seed="pr3-gc",
        created_at=now + 2,
        extra_trackers=["https://t2.example.com/announce"],
    )
    sha1 = b_v1["torrent_file"]["sha256"]
    sha2 = b_v2["torrent_file"]["sha256"]
    assert sha1 != sha2 and sha2 == b_b["torrent_file"]["sha256"]

    # Also a unique manifest for pub_a whose blob MUST be removed on purge_publishers
    m_uniq, b_uniq = _make_manifest(pub_a, "gc/uniq", seed="pr3-gc-uniq", created_at=now + 3)
    sha_uniq = b_uniq["torrent_file"]["sha256"]

    # Two versions of the same replaceable bounty offer (same bounty_id/d_tag, newer created_at)
    gc_nonce = "aa" * 32
    o_v1 = build_bounty_offer(
        pub_a,
        manifest_dig=manifest_digest(b_v1),
        btmh=b_v1["torrents"][0]["btmh"],
        revision=b_v1["revision"],
        repo="gc/model",
        manifest_event_id=m_v1.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="48.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 86_400,
        status="active",
        settlement=_escrow_settlement(
            pub_a, claim_deadline=now + 86_400 + 14 * 86_400, offer_nonce=gc_nonce
        ),
        created_at=now + 10,
    )
    o_v2 = build_bounty_offer(
        pub_a,
        manifest_dig=manifest_digest(b_v1),
        btmh=b_v1["torrents"][0]["btmh"],
        revision=b_v1["revision"],
        repo="gc/model",
        manifest_event_id=m_v1.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="48.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 86_400,
        status="paused",
        settlement=_escrow_settlement(
            pub_a, claim_deadline=now + 86_400 + 14 * 86_400, offer_nonce=gc_nonce
        ),
        created_at=now + 20,
    )
    assert o_v1.id != o_v2.id

    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="live"), clock=lambda: float(now + 100))
        assert idx.ingest_events([m_v1, m_uniq, o_v1], now=now + 100).accepted == 3
        # Seed torrent_blobs with v1 & uniq blobs (as daemon/verified replacement does)
        import base64

        store.put_torrent_blob(
            base64.b64decode(b_v1["torrent_file"]["inline_b64"]), b_v1["torrents"][0]["btmh"]
        )
        store.put_torrent_blob(
            base64.b64decode(b_uniq["torrent_file"]["inline_b64"]), b_uniq["torrents"][0]["btmh"]
        )
        assert store.get_torrent_blob(sha1) is not None
        assert store.get_event_first_seen(o_v1.id) is not None

        # Replacing m_v1 -> m_v2 stores sha2 and GC's unreferenced sha1; replacing o_v1 -> o_v2 deletes o_v1 from bounty_event_seen!
        assert idx.ingest_events([m_v2, m_b, o_v2], now=now + 100).accepted == 3
        assert store.get_torrent_blob(sha1) is None
        assert store.get_torrent_blob(sha2) is not None
        assert store.get_event_first_seen(o_v1.id) is None
        assert store.get_event_first_seen(o_v2.id) is not None

        # purge_publishers(pub_a) deletes pub_a's bounty_event_seen and unreferenced sha_uniq, while keeping shared sha2!
        assert store.purge_publishers([pub_a.pubkey_hex]) > 0
        assert store.get_torrent_blob(sha_uniq) is None
        assert store.get_torrent_blob(sha2) is not None
        assert store.get_event_first_seen(o_v2.id) is None
    finally:
        store.close()


def test_pr3_sponsor_backfill_batch_rotates_beyond_50() -> None:
    """PR3: sponsor backfill batch rotates across cycles so sponsors beyond lexicographical #50 are not starved."""
    now = DEMO_BASE_TS + 27_000
    pub = demo_keypair("pr3-rot-pub")
    m_ev, m_body = _make_manifest(pub, "rot/model", seed="pr3-rot", created_at=now, inline=False)
    dig, btmh, rev = manifest_digest(m_body), m_body["torrents"][0]["btmh"], m_body["revision"]

    sponsors = sorted(
        (demo_keypair(f"pr3-rot-sp-{i}") for i in range(55)),
        key=lambda kp: kp.pubkey_hex,
    )
    seeder_rot = demo_keypair("pr3-rot-seeder")
    offers: list[Event] = []
    untagged_slots: list[Event] = []
    last_bid = ""
    for i, sp in enumerate(sponsors):
        o_ev = build_bounty_offer(
            sp,
            manifest_dig=dig,
            btmh=btmh,
            revision=rev,
            repo="rot/model",
            manifest_event_id=m_ev.id,
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=2,
            budget="48.00",
            epoch_length_s=3600,
            start_at=now + i,
            end_at=now + 86_400 + i,
            settlement=_escrow_settlement(sp, claim_deadline=now + 86_400 + i + 14 * 86_400),
            created_at=now + 1 + i,
        )
        bid = json.loads(o_ev.content)["bounty_id"]
        offers.append(o_ev)
        # Put slot WITHOUT #t=shardbee-bounty tag so only the sponsor-authored stream finds it!
        s_raw = build_slot_assignment(
            sp,
            bounty_id=bid,
            seeder_pubkey=seeder_rot.pubkey_hex,
            accept_event_id=f"{i + 1:064x}",
            slot_index=0,
            subnet_key="198.51.100.0/24",
            payout_address=_TEST_SEEDER_EVM,
            created_at=now + 200 + i,
        )
        s_untagged = sign_event(
            sp,
            s_raw.kind,
            s_raw.content,
            [list(t) for t in s_raw.tags if t[0] != "t"],
            created_at=s_raw.created_at,
        )
        untagged_slots.append(s_untagged)
        if i == 54:
            last_bid = bid

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(m_ev)
            for ev in (*offers, *untagged_slots):
                relay.inject_event(ev)
            store = open_catalog_store(":memory:", mode="live")
            try:
                cfg = CatalogConfig(mode="live", relays=(relay.url,), allow_loopback=True)
                idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 1000))
                await idx.sync_once()
                # Cycle 1 covers first 50 sponsors (indices 0..49); sponsor #54 slot not yet fetched.
                d1 = idx.get_bounty_detail(last_bid)
                assert d1 is not None and d1["slots_filled"] == 0
                # Cycle 2 rotates batch to include sponsors 50..54 -> sponsor #54's slot is fetched!
                await idx.sync_once()
                d2 = idx.get_bounty_detail(last_bid)
                assert d2 is not None and d2["slots_filled"] == 1
            finally:
                store.close()

    asyncio.run(_run())


def test_r1_catalog_per_sponsor_expired_eviction_and_projection_rules(tmp_path: Path) -> None:
    """Fix Loop #6/#13/#14/#16: per-sponsor expired eviction, escrow/revoked projection, worker sync + direct /healthz, scrape order + blob GC."""
    import threading
    import time

    from aiohttp.test_utils import TestClient, TestServer

    from shardbee.catalog.server import CatalogServer
    from shardbee.constants import KIND_BOUNTY_ATTESTATION
    from shardbee.curator import build_curator_trust_event
    from shardbee.evm import EVM_ESCROW_CHAINS

    now = DEMO_BASE_TS + 80_000
    sp = demo_keypair("r1-sp")
    cur_kp = demo_keypair("r1-cur")
    v_kp = demo_keypair("r1-v")
    m_ev, m_body = _make_manifest(sp, "r1/model", seed="r1-m", created_at=now - 10_000)

    store = open_catalog_store(":memory:", mode="live")
    try:
        # 1) #6: Sponsor with 50 expired offers can still ingest a new active 51st offer!
        idx = CatalogIndexer(
            store,
            CatalogConfig(mode="live", curators=(cur_kp.pubkey_hex,)),
            clock=lambda: float(now),
        )
        idx.ingest_events([m_ev], now=now)
        expired_offers = [
            build_bounty_offer(
                sp,
                manifest_dig=manifest_digest(m_body),
                btmh=m_body["torrents"][0]["btmh"],
                revision=m_body["revision"],
                chain_asset="polygon/usdc",
                amount_per_epoch="0.25",
                max_slots=1,
                budget="5.00",
                epoch_length_s=3600,
                start_at=now - 10 * 86_400 - i,
                end_at=now - 10 * 86_400 + 7200 - i,
                repo="r1/model",
                manifest_event_id=m_ev.id,
                settlement=_escrow_settlement(sp, claim_deadline=now - 86_400 - i),
                created_at=now - 10 * 86_400 - i,
            )
            for i in range(50)
        ]
        assert idx.ingest_events(expired_offers, now=now).accepted == 50
        new_active = build_bounty_offer(
            sp,
            manifest_dig=manifest_digest(m_body),
            btmh=m_body["torrents"][0]["btmh"],
            revision=m_body["revision"],
            chain_asset="polygon/usdc",
            amount_per_epoch="0.25",
            max_slots=1,
            budget="5.00",
            epoch_length_s=3600,
            start_at=now - 10,
            end_at=now + 7200,
            repo="r1/model",
            manifest_event_id=m_ev.id,
            settlement=_escrow_settlement(sp, claim_deadline=now + 7200 + 14 * 86_400),
            created_at=now,
        )
        assert idx.ingest_events([new_active], now=now).accepted == 1
        new_bid = json.loads(new_active.content)["bounty_id"]
        assert idx.get_bounty_detail(new_bid) is not None

        # 2) #14: Revoked slot index stays reserved until next epoch boundary!
        rev_slot = build_slot_assignment(
            sp,
            bounty_id=new_bid,
            seeder_pubkey=demo_keypair("r1-sd-rev").pubkey_hex,
            accept_event_id="a" * 64,
            slot_index=0,
            subnet_key="198.51.100.0/24",
            payout_address=_TEST_SEEDER_EVM,
            status="revoked",
            created_at=now + 5,
        )
        assert idx.ingest_events([rev_slot], now=now + 10).accepted == 1
        # In epoch 0 (revocation epoch): index 0 is reserved -> status='full', slots_remaining=0
        idx._clock = lambda: float(now + 20)
        d_ep0 = idx.get_bounty_detail(new_bid)
        assert d_ep0 is not None and d_ep0["status"] == "full" and d_ep0["slots_remaining"] == 0
        # At epoch 1 boundary (start_at + 3600 = now + 3590): slot 0 reopens -> status='active', slots_remaining=1
        idx._clock = lambda: float(now + 3600)
        d_ep1 = idx.get_bounty_detail(new_bid)
        assert d_ep1 is not None and d_ep1["status"] == "active" and d_ep1["slots_remaining"] == 1

        # 3) #14: Escrow is_open/open_slots ignores attestation coverage_incomplete!
        esc_ev = build_bounty_offer(
            sp,
            manifest_dig=manifest_digest(m_body),
            btmh=m_body["torrents"][0]["btmh"],
            revision=m_body["revision"],
            chain_asset="base/usdc",
            amount_per_epoch="1.00",
            max_slots=3,
            budget="30.00",
            epoch_length_s=3600,
            start_at=now - 10,
            end_at=now + 10_000,
            repo="r1/model",
            manifest_event_id=m_ev.id,
            settlement={
                "mode": "evm_escrow_v1",
                "chain_id": 8453,
                "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
                "sponsor_address": "0x3333333333333333333333333333333333333333",
                "verifiers": [
                    {
                        "address": "0x1111111111111111111111111111111111111111",
                        "nostr_pubkey": v_kp.pubkey_hex,
                    }
                ],
                "threshold": 1,
                "claim_deadline": now + 400_000,
            },
            created_at=now,
        )
        assert idx.ingest_events([esc_ev], now=now + 3600).accepted == 1
        esc_bid = json.loads(esc_ev.content)["bounty_id"]
        store.mark_bounty_coverage_incomplete(
            esc_bid, KIND_BOUNTY_ATTESTATION, now=float(now + 3600)
        )
        idx._ingest_gen += 1
        idx._bounty_cache = None
        idx._bounty_proj_cache.clear()
        st_esc = idx.get_stats()
        # Both new_bid (1 open slot in ep1) and esc_bid (3 open slots despite attestation coverage_incomplete) count!
        assert st_esc["open_bounties"] == 2 and st_esc["open_slots"] == 4

        # 4) #13: _apply_effective_policy bumps _ingest_gen on policy change even when removed == 0!
        gen_before = idx._ingest_gen
        t_ev, _ = build_curator_trust_event(
            cur_kp,
            featured_publishers=[sp.pubkey_hex],
            created_at=now + 100,
        )
        assert idx.ingest_curator_events([t_ev], now=now + 100) == 1
        assert idx._ingest_gen > gen_before

        # 5) #16: Scrape tracker order prioritizes verified + older created_at; blob GC protects bounty_manifests!
        u_pub = demo_keypair("r1-unver")
        v_pub = demo_keypair("r1-ver")
        mv_ev, mv_body = _make_manifest(
            v_pub,
            "r1/shared-swarm",
            seed="same-swarm-16",
            created_at=now + 50,
            extra_trackers=["https://verified.example.com/announce"],
        )
        mu_ev, mu_body = _make_manifest(
            u_pub,
            "r1/shared-swarm",
            seed="same-swarm-16",
            created_at=now + 10,
            extra_trackers=[f"https://unver-{k}.example.com/announce" for k in range(35)],
        )
        store.upsert_manifest(mu_ev, mu_body, torrent_verified=False)
        store.upsert_manifest(mv_ev, mv_body, torrent_verified=True)
        sw = next(
            s
            for s in store.list_swarms_for_scrape(max_trackers_per_swarm=4)
            if s["btih"] == mv_body["torrents"][0]["btih"]
        )
        assert "https://verified.example.com/announce" in sw["trackers"]

        blob_bytes = b"d4:info4:testee"
        blob_sha = store.put_torrent_blob(blob_bytes, "f" * 64)
        store._exec(
            "INSERT OR REPLACE INTO bounty_manifests(manifest_digest, btmh, event_json, manifest_json) "
            "VALUES(?,?,?,?)",
            ("e" * 64, "f" * 64, "{}", "{}"),
        )
        with store._lock, store._conn:
            assert store._gc_torrent_blob_locked(blob_sha) == 0
        assert store.get_torrent_blob(blob_sha) == blob_bytes

        # 6) #13: /healthz calls get_health() directly (never queues behind saturated worker) & sync_once routes through worker!
        async def _check_server_healthz_and_sync_worker() -> None:
            gate = threading.Event()
            worker_tids: list[int] = []
            srv = CatalogServer(
                idx.config, store=store, start_sync_loop=False, start_scrape_loop=False
            )
            async with TestServer(srv.build_app()) as ts, TestClient(ts) as cl:
                # Saturate the single worker thread with a blocking task
                fut = srv._worker.submit(gate.wait, 5.0)
                try:
                    t0 = time.monotonic()
                    resp = await cl.get("/healthz")
                    assert resp.status == 200
                    assert time.monotonic() - t0 < 1.0
                finally:
                    gate.set()
                    fut.result(timeout=5.0)

                # Verify sync_once invokes run_sync_work on the worker thread
                async with FakeRelay() as relay:
                    relay.inject_event(m_ev)
                    idx2 = CatalogIndexer(
                        store,
                        CatalogConfig(mode="live", relays=(relay.url,), allow_loopback=True),
                        clock=lambda: float(now + 4000),
                    )
                    orig_ing = idx2.ingest_events

                    def _spy_ing(evs, **kw):
                        worker_tids.append(threading.get_ident())
                        return orig_ing(evs, **kw)

                    idx2.ingest_events = _spy_ing  # type: ignore[method-assign]
                    main_tid = threading.get_ident()
                    await idx2.sync_once(run_sync_work=srv._run_bg_work)
                    assert worker_tids and worker_tids[0] != main_tid
            srv._worker.shutdown(wait=True)

        asyncio.run(_check_server_healthz_and_sync_worker())
    finally:
        store.close()


def test_r1_old_schema_e6ce1ea_store_migration(tmp_path: Path) -> None:
    """Fix Loop #24: real pre-M12 (e6ce1ea) SQLite schema migrates via ALTER TABLE and backfills stored columns."""
    import sqlite3

    kp = demo_keypair("r1-mig")
    m_ev, m_body = _make_manifest(kp, "mig/old-model", seed="mig-e6ce1ea", created_at=DEMO_BASE_TS)
    db_path = tmp_path / "legacy_e6ce1ea.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE manifests (
            pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL, event_id TEXT NOT NULL,
            created_at INTEGER NOT NULL, btih TEXT NOT NULL, btmh TEXT NOT NULL, hf_repo TEXT, hf_commit TEXT,
            license TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, event_json TEXT NOT NULL,
            manifest_json TEXT NOT NULL, PRIMARY KEY (pubkey, repo, revision));
        """
    )
    conn.execute(
        "INSERT INTO manifests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            m_ev.pubkey,
            m_body["repo"],
            m_body["revision"],
            m_ev.id,
            m_ev.created_at,
            m_body["torrents"][0]["btih"],
            m_body["torrents"][0]["btmh"],
            None,
            None,
            m_body["license"],
            1,
            json.dumps(m_ev.to_dict()),
            json.dumps(m_body),
        ),
    )
    conn.commit()
    conn.close()

    # Open twice via Store to verify ALTER TABLE ADD COLUMN + idempotent backfill
    from shardbee.store import Store

    for _ in range(2):
        st = Store(db_path)
        try:
            row = st._one(
                "SELECT manifest_digest, role, total_bytes, file_count FROM manifests WHERE event_id=?",
                (m_ev.id,),
            )
            assert row is not None
            assert row["manifest_digest"] == manifest_digest(m_body)
            assert row["role"] != "" and int(row["total_bytes"]) > 0 and int(row["file_count"]) > 0
        finally:
            st.close()


def test_r2_per_sponsor_evict_filter_offer_cache_clear_and_detail_epoch_edge(
    tmp_path: Path,
) -> None:
    """Fix Loop 2 (G, H, J): sponsor-scoped eviction avoids global scan; offer_cache clears on eviction; detail expires at revoked epoch edge."""
    from shardbee.bounty.events import (
        build_bounty_offer,
        build_slot_assignment,
        manifest_digest,
        verify_bounty_offer,
    )
    from shardbee.store import Store

    sp, sp_other = demo_keypair("r2-ghj-sp"), demo_keypair("r2-ghj-other")
    seeder = demo_keypair("r2-ghj-sd")
    now = DEMO_BASE_TS + 20_000
    clock_t = [float(now)]
    store = Store(tmp_path / "r2_ghj.sqlite3")
    try:
        idx = CatalogIndexer(
            store,
            CatalogConfig(
                mode="live",
                max_bounties_per_sponsor=5,
                max_bounty_children_per_sponsor=1,
            ),
            clock=lambda: clock_t[0],
        )
        m_ev, m_body = _make_manifest(sp, "r2/ghj-m", seed="r2-ghj-m", created_at=now - 5000)
        assert idx.ingest_events([m_ev], now=now - 5000).accepted == 1
        mdig = manifest_digest(m_body)
        btmh = m_body["torrents"][0]["btmh"]
        rev = m_body["revision"]

        # G + H: expired offer o_exp + live offer o_live; another sponsor's expired offer o_other
        o_exp = build_bounty_offer(
            sp,
            manifest_dig=mdig,
            btmh=btmh,
            revision=rev,
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=2,
            budget="10.00",
            epoch_length_s=3600,
            challenge_deadline_s=30,
            start_at=now - 10 * 86_400,
            end_at=now - 10 * 86_400 + 7200,
            settlement=_escrow_settlement(sp, claim_deadline=now - 86_400),
            created_at=now - 10 * 86_400,
        )
        o_live = build_bounty_offer(
            sp,
            manifest_dig=mdig,
            btmh=btmh,
            revision=rev,
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=1,
            budget="10.00",
            epoch_length_s=3600,
            challenge_deadline_s=30,
            start_at=now - 3599,
            end_at=now + 7200,
            settlement=_escrow_settlement(sp, claim_deadline=now + 7200 + 14 * 86_400),
            created_at=now - 3599,
        )
        o_other = build_bounty_offer(
            sp_other,
            manifest_dig=mdig,
            btmh=btmh,
            revision=rev,
            chain_asset="polygon/usdc",
            amount_per_epoch="1.00",
            max_slots=1,
            budget="10.00",
            epoch_length_s=3600,
            challenge_deadline_s=30,
            start_at=now - 10 * 86_400,
            end_at=now - 10 * 86_400 + 7200,
            settlement=_escrow_settlement(sp_other, claim_deadline=now - 86_400),
            created_at=now - 10 * 86_400,
        )
        bid_exp = verify_bounty_offer(o_exp)["bounty_id"]
        bid_live = verify_bounty_offer(o_live)["bounty_id"]
        bid_other = verify_bounty_offer(o_other)["bounty_id"]
        assert idx.ingest_events([o_exp, o_live, o_other], now=now).accepted == 3

        # Spy on catalog_iter_bounty_offers_paged to confirm G passes pubkey=sponsor_pubkey
        seen_pubkeys: list[str] = []
        orig_iter = store.catalog_iter_bounty_offers_paged

        def _spy_iter(*, pubkey: str = "", **kw: Any):
            seen_pubkeys.append(pubkey)
            return orig_iter(pubkey=pubkey, **kw)

        store.catalog_iter_bounty_offers_paged = _spy_iter  # type: ignore[method-assign]

        # Single batch: [child for o_exp (fills cap=1), child for o_live (evicts o_exp), 2nd child for o_exp (must NOT insert orphan!)]
        s_exp1 = build_slot_assignment(
            sp,
            bounty_id=bid_exp,
            seeder_pubkey=seeder.pubkey_hex,
            slot_index=0,
            subnet_key="93.184.216.0/24",
            accept_event_id="1" * 64,
            payout_address=_TEST_SEEDER_EVM,
            status="assigned",
            created_at=now - 5000,
        )
        s_live = build_slot_assignment(
            sp,
            bounty_id=bid_live,
            seeder_pubkey=seeder.pubkey_hex,
            slot_index=0,
            subnet_key="93.184.216.0/24",
            accept_event_id="2" * 64,
            payout_address=_TEST_SEEDER_EVM,
            status="revoked",
            created_at=now - 10,
        )
        s_exp2 = build_slot_assignment(
            sp,
            bounty_id=bid_exp,
            seeder_pubkey=demo_keypair("r2-ghj-sd2").pubkey_hex,
            slot_index=1,
            subnet_key="198.51.100.0/24",
            accept_event_id="3" * 64,
            payout_address=_TEST_SEEDER_EVM,
            status="assigned",
            created_at=now - 4000,
        )
        idx.ingest_events([s_exp1, s_live, s_exp2], now=now)
        assert sp.pubkey_hex in seen_pubkeys
        assert store.catalog_get_bounty_offer(bid_exp) is None
        assert store.list_bounty_events(bounty_id=bid_exp) == []
        assert bid_exp not in store.get_all_bounty_coverage()
        assert store.catalog_get_bounty_offer(bid_other) is not None

        # J: get_bounty_detail cached 1s before epoch boundary must expire AT epoch boundary (not 60s TTL)
        det_before = idx.get_bounty_detail(bid_live)
        assert det_before is not None and det_before["slots_remaining"] == 0
        # Advance clock by 2s (crosses start_at + 3600 = now + 1, still << 60s cache TTL!)
        clock_t[0] = float(now + 2)
        det_after = idx.get_bounty_detail(bid_live)
        assert det_after is not None and det_after["slots_remaining"] == 1
    finally:
        store.close()


def test_steady_state_full_head_page_overlap_keeps_health_ok() -> None:
    """Full head page overlapping prev_head stays healthy; unhandled cutoff still degrades."""
    kp, now = demo_keypair("steady-head-page"), DEMO_BASE_TS + 19_000
    evs = [
        _make_manifest(kp, f"sh-m-{i}", seed=f"sh-{i}", created_at=now + i, inline=False)[0]
        for i in range(6)
    ]

    async def _run() -> None:
        async with FakeRelay() as r1, FakeRelay() as r2:
            for ev in evs[:5]:
                r1.inject_event(ev)
            for ev in (*evs[:4], evs[5]):
                r2.inject_event(ev)
            store = open_catalog_store(":memory:", mode="live")
            try:
                cfg = CatalogConfig(
                    mode="live",
                    relays=(r1.url, r2.url),
                    allow_loopback=True,
                    max_events_per_query=4,
                )
                idx = CatalogIndexer(store, cfg, clock=lambda: float(now + 100))
                await idx.sync_once()
                assert idx.has_backfill_pending() and idx.get_health()["status"] == "degraded"
                await idx.sync_once()
                assert not idx.has_backfill_pending() and store.count_manifests() == 6
                res = await idx.sync_once()
                assert not res.truncated and not idx.last_sync_truncated
                assert idx.get_health()["status"] == "ok"
                idx.config = replace(cfg, max_msg_size=64)
                res_bad = await idx.sync_once()
                assert res_bad.truncated and idx.last_sync_truncated
                assert idx.get_health()["status"] == "degraded"
            finally:
                store.close()

    asyncio.run(_run())
