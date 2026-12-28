"""Tests for kind 33013 voucher ingest, relay sync, claims API, and /claim page."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee import evm
from shardbee.bounty import (
    build_bounty_passes,
    build_bounty_voucher,
    verify_bounty_offer,
)
from shardbee.bounty.donate_recipe import parse_public_verifiers_spec
from shardbee.catalog import indexer as idx_mod
from shardbee.catalog import server as srv_mod
from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
from shardbee.catalog.server import CATALOG_CSP, CatalogServer
from shardbee.constants import KIND_BOUNTY_VOUCHER, NOSTR_BOUNTY_TAG
from shardbee.manifest import build_refs_event
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.payments import escrow
from shardbee.store import Store
from tests.fakes.relay import FakeRelay
from tests.test_catalog_donations import _make_model
from tests.test_catalog_escrow import _make_escrow_offer

SEEDER_A = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
SEEDER_B = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
POLY_USDT = "0xc2132D05D31c914a87C6611C10748AEb04B58e8F"

_V_KEYS = (
    (KeyPair.from_hex("51" * 32), (701).to_bytes(32, "big")),
    (KeyPair.from_hex("52" * 32), (702).to_bytes(32, "big")),
    (KeyPair.from_hex("53" * 32), (703).to_bytes(32, "big")),
)


def _make_voucher(
    offer_ev: Event,
    offer_body: dict[str, Any],
    *,
    v_idx: int,
    seeder: str = SEEDER_A,
    cumulative: int = 2_000_000,
    through_epoch: int = 0,
    created_at: int | None = None,
    sig_override: str | None = None,
    signer_kp: KeyPair | None = None,
    verifier_addr: str | None = None,
) -> Event:
    v_kp, v_pk = _V_KEYS[v_idx]
    v_addr = verifier_addr or escrow.evm_address_from_privkey(v_pk)
    st = offer_body["settlement"]
    sig = sig_override or escrow.sign_voucher(
        v_pk,
        chain_id=int(st["chain_id"]),
        contract=st["contract"],
        bounty_id_bytes32=st["bounty_id_bytes32"],
        seeder=seeder,
        cumulative_amount=cumulative,
    )
    seeder_kp = KeyPair.from_hex("22" * 32)
    return build_bounty_voucher(
        signer_kp or v_kp,
        sponsor_pubkey=offer_ev.pubkey,
        bounty_id=offer_body["bounty_id"],
        bounty_id_bytes32=st["bounty_id_bytes32"],
        chain_id=int(st["chain_id"]),
        contract=st["contract"],
        token=st["token"],
        seeder_pubkey=seeder_kp.pubkey_hex,
        seeder=seeder,
        cumulative_amount=cumulative,
        through_epoch=through_epoch,
        verifier=v_addr,
        signature=sig,
        created_at=created_at if created_at is not None else int(offer_body["start_at"]) + 60,
    )


def _make_indexer(*, now: int = 1_800_000_100, **cfg_kw: Any) -> CatalogIndexer:
    cfg = CatalogConfig(mode="live", db_path=":memory:", scrape_enabled=False, **cfg_kw)
    return CatalogIndexer(Store(":memory:"), cfg, clock=lambda: float(now))


def _seed_offer(
    idx: CatalogIndexer,
    *,
    sponsor: KeyPair | None = None,
    chain_id: int = 8453,
    chain_asset: str = "base/usdc",
    token: str = BASE_USDC,
    start_at: int = 1_800_000_000,
    end_at: int = 1_800_007_200,
    claim_deadline: int | None = None,
    max_slots: int = 2,
) -> tuple[Event, dict[str, Any]]:
    sp = sponsor or KeyPair.from_hex("11" * 32)
    dl = claim_deadline if claim_deadline is not None else end_at + 14 * 86400
    ev = _make_escrow_offer(
        sp,
        chain_id=chain_id,
        chain_asset=chain_asset,
        token=token,
        start_at=start_at,
        end_at=end_at,
        claim_deadline=dl,
        max_slots=max_slots,
    )
    res = idx.ingest_events([ev], now=start_at + 10)
    assert res.accepted == 1
    return ev, verify_bounty_offer(ev)


def _make_manifest_and_refs(kp: KeyPair, *, repo: str, created_at: int) -> tuple[Event, Event]:
    m_ev, m_body, _ = _make_model(kp, repo=repo, tag=repo, num_files=2, created_at=created_at)
    r_ev = build_refs_event(kp, repo, {"main": m_body["revision"]}, created_at=created_at)
    return m_ev, r_ev


# ---------------------------------------------------------------------------
# Commit 1: Ingest and store
# ---------------------------------------------------------------------------


def test_voucher_ingest_accepts_valid_quorum() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000)
    v1 = _make_voucher(ev_off, off, v_idx=1, cumulative=2_000_000)

    stats = idx.ingest_voucher_events([v0, v1], now=off["start_at"] + 100)
    assert stats.accepted == 2 and stats.rejected == 0 and stats.dropped_cap == 0

    rows = idx.store.list_escrow_vouchers_by_seeder(SEEDER_A)
    assert len(rows) == 2
    for row in rows:
        assert row["bounty_id"] == off["bounty_id"]
        assert row["bounty_id"] != ""
        assert row["verifier_pubkey"] in {_V_KEYS[0][0].pubkey_hex, _V_KEYS[1][0].pubkey_hex}
        assert row["verifier_pubkey"] != ""


def test_voucher_ingest_skips_passes_records() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    v0_kp, v0_pk = _V_KEYS[0]
    ev_pass = build_bounty_passes(
        v0_kp,
        sponsor_pubkey=ev_off.pubkey,
        bounty_id=off["bounty_id"],
        seeder_pubkey=KeyPair.from_hex("22" * 32).pubkey_hex,
        seeder=SEEDER_A,
        verifier=escrow.evm_address_from_privkey(v0_pk),
        epochs=[0, 1],
        created_at=off["start_at"] + 60,
    )
    stats = idx.ingest_voucher_events([ev_pass], now=off["start_at"] + 100)
    assert stats.accepted == 0 and stats.rejected == 0 and stats.dropped_kind == 0
    assert idx.store.count_escrow_vouchers() == 0


def test_voucher_ingest_rejects_bad_sig_unauthorized_unknown_offer_wrong_contract() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    st = off["settlement"]

    # 1) Wrong EIP-712 sig (signed by v1's EVM key, claiming to be v0)
    bad_sig_hex = escrow.sign_voucher(
        _V_KEYS[1][1],
        chain_id=int(st["chain_id"]),
        contract=st["contract"],
        bounty_id_bytes32=st["bounty_id_bytes32"],
        seeder=SEEDER_A,
        cumulative_amount=2_000_000,
    )
    ev_bad_sig = sign_event(
        _V_KEYS[0][0],
        KIND_BOUNTY_VOUCHER,
        json.dumps(
            {
                "schema": "shardbee.bounty.voucher.v1",
                "bounty_id": off["bounty_id"],
                "bounty_id_bytes32": st["bounty_id_bytes32"],
                "chain_id": int(st["chain_id"]),
                "contract": st["contract"],
                "token": st["token"],
                "seeder_pubkey": KeyPair.from_hex("22" * 32).pubkey_hex,
                "seeder": SEEDER_A,
                "verifier": escrow.evm_address_from_privkey(_V_KEYS[0][1]),
                "cumulative_amount": "2000000",
                "through_epoch": 0,
                "signature": bad_sig_hex,
            },
            separators=(",", ":"),
        ),
        tags=[
            ["d", f"voucher:{off['bounty_id']}:{SEEDER_A.lower()}:2000000"],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{off['bounty_id']}"],
            ["p", KeyPair.from_hex("22" * 32).pubkey_hex],
            ["a", f"33005:{ev_off.pubkey}:{off['bounty_id']}"],
        ],
        created_at=off["start_at"] + 60,
    )

    # 2) Unauthorized author pubkey
    rogue_kp = KeyPair.from_hex("99" * 32)
    ev_unauth = sign_event(
        rogue_kp,
        KIND_BOUNTY_VOUCHER,
        ev_bad_sig.content,
        tags=ev_bad_sig.tags,
        created_at=off["start_at"] + 60,
    )

    # 3) Unknown offer
    fake_bid = "f" * 32
    ev_unknown = sign_event(
        _V_KEYS[0][0],
        KIND_BOUNTY_VOUCHER,
        "{}",
        tags=[["d", f"voucher:{fake_bid}:{SEEDER_A.lower()}:2000000"], ["t", NOSTR_BOUNTY_TAG]],
        created_at=off["start_at"] + 60,
    )

    # 4) Wrong contract in stored offer (inserted directly into DB to test guard)
    bad_off_body = json.loads(ev_off.content)
    bad_off_body["bounty_id"] = "e" * 32
    bad_off_body["settlement"]["contract"] = "0x1111111111111111111111111111111111111111"
    bad_off_ev = sign_event(
        KeyPair.from_hex("11" * 32),
        33005,
        json.dumps(bad_off_body, separators=(",", ":")),
        tags=[["d", "e" * 32], ["t", NOSTR_BOUNTY_TAG]],
        created_at=off["start_at"] - 10,
    )
    idx.store.upsert_bounty_event(bad_off_ev, "e" * 32, seen_at=float(off["start_at"]))
    ev_wrong_contract = sign_event(
        _V_KEYS[0][0],
        KIND_BOUNTY_VOUCHER,
        "{}",
        tags=[["d", f"voucher:{'e' * 32}:{SEEDER_A.lower()}:2000000"], ["t", NOSTR_BOUNTY_TAG]],
        created_at=off["start_at"] + 60,
    )

    stats = idx.ingest_voucher_events(
        [ev_bad_sig, ev_unauth, ev_unknown, ev_wrong_contract], now=off["start_at"] + 100
    )
    assert stats.accepted == 0 and stats.rejected == 4
    assert idx.store.count_escrow_vouchers() == 0


def test_voucher_ingest_survives_malformed_and_deeply_nested_event() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    valid = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000)

    nested = sign_event(
        _V_KEYS[0][0],
        KIND_BOUNTY_VOUCHER,
        "[" * 1200 + "]" * 1200,
        tags=[["d", f"voucher:{off['bounty_id']}:{SEEDER_A.lower()}:1000000"]],
        created_at=off["start_at"] + 60,
    )
    bad_d = sign_event(
        _V_KEYS[0][0],
        KIND_BOUNTY_VOUCHER,
        "{}",
        tags=[["d", "voucher:not-valid-d-tag"]],
        created_at=off["start_at"] + 60,
    )
    oversize = sign_event(
        _V_KEYS[0][0],
        KIND_BOUNTY_VOUCHER,
        "x" * 5000,
        tags=[["d", f"voucher:{off['bounty_id']}:{SEEDER_A.lower()}:1000000"]],
        created_at=off["start_at"] + 60,
    )
    wrong_kind = Event(
        id="a" * 64,
        pubkey=_V_KEYS[0][0].pubkey_hex,
        created_at=off["start_at"] + 60,
        kind=33005,
        tags=[],
        content="{}",
        sig="0" * 128,
    )

    stats = idx.ingest_voucher_events(
        ["not-an-event", None, nested, bad_d, oversize, wrong_kind, valid],  # type: ignore[list-item]
        now=off["start_at"] + 100,
    )
    assert stats.accepted == 1
    assert stats.dropped_kind == 1
    assert stats.rejected == 5
    assert idx.store.count_escrow_vouchers() == 1


def test_voucher_resync_skips_signature_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000)
    v1 = _make_voucher(ev_off, off, v_idx=1, cumulative=2_000_000)
    calls = 0
    orig = idx_mod.verify_bounty_voucher

    def _counting(*a: Any, **kw: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return orig(*a, **kw)

    monkeypatch.setattr(idx_mod, "verify_bounty_voucher", _counting)
    # First ingest (single sub-quorum voucher): 1 verify call
    assert idx.ingest_voucher_events([v0], now=off["start_at"] + 100).accepted == 1
    assert calls == 1
    # Re-sync of existing sub-quorum voucher: 0 verify calls
    assert idx.ingest_voucher_events([v0], now=off["start_at"] + 101).accepted == 0
    assert calls == 1
    # Complete quorum with v1: 1 verify call
    assert idx.ingest_voucher_events([v1], now=off["start_at"] + 102).accepted == 1
    assert calls == 2
    # Re-sync both after quorum: 0 verify calls
    assert idx.ingest_voucher_events([v0, v1], now=off["start_at"] + 103).accepted == 0
    assert calls == 2


def test_quorum_prunes_lower_milestones_and_skips_older() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    m1_v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=1_000_000, through_epoch=0)
    m1_v1 = _make_voucher(ev_off, off, v_idx=1, cumulative=1_000_000, through_epoch=0)
    m2_v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000, through_epoch=1)
    m2_v1 = _make_voucher(ev_off, off, v_idx=1, cumulative=2_000_000, through_epoch=1)
    m2_v2 = _make_voucher(ev_off, off, v_idx=2, cumulative=2_000_000, through_epoch=1)
    older_v2 = _make_voucher(ev_off, off, v_idx=2, cumulative=500_000, through_epoch=0)

    assert idx.ingest_voucher_events([m1_v0, m1_v1], now=off["start_at"] + 100).accepted == 2
    assert idx.store.count_escrow_vouchers() == 2

    # Quorum at 2_000_000 prunes 1_000_000
    assert idx.ingest_voucher_events([m2_v0, m2_v1], now=off["start_at"] + 120).accepted == 2
    rows = idx.store.list_escrow_vouchers_by_seeder(SEEDER_A)
    assert {int(r["cumulative"]) for r in rows} == {2_000_000}

    # Older and equal-to-quorum milestones are skipped without error or storage
    st = idx.ingest_voucher_events([older_v2, m2_v2], now=off["start_at"] + 130)
    assert st.accepted == 0 and st.rejected == 0
    assert len(idx.store.list_escrow_vouchers_by_seeder(SEEDER_A)) == 2


def test_incomplete_higher_milestone_keeps_lower_quorum() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    m1_v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=1_000_000, through_epoch=0)
    m1_v1 = _make_voucher(ev_off, off, v_idx=1, cumulative=1_000_000, through_epoch=0)
    m2_v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000, through_epoch=1)

    assert idx.ingest_voucher_events([m1_v0, m1_v1, m2_v0], now=off["start_at"] + 100).accepted == 3
    rows = idx.store.list_escrow_vouchers_by_seeder(SEEDER_A)
    cums = sorted(int(r["cumulative"]) for r in rows)
    assert cums == [1_000_000, 1_000_000, 2_000_000]


def test_voucher_caps_per_bounty_and_global(monkeypatch: pytest.MonkeyPatch) -> None:
    idx = _make_indexer()
    # Per-bounty cap: max_slots=1, epochs=1 (3600s), 3 verifiers -> cap = 3
    ev_off, off = _seed_offer(idx, start_at=1_800_000_000, end_at=1_800_003_600, max_slots=1)
    evs = [
        _make_voucher(ev_off, off, v_idx=0, seeder=SEEDER_A, cumulative=100),
        _make_voucher(ev_off, off, v_idx=0, seeder=SEEDER_A, cumulative=200),
        _make_voucher(ev_off, off, v_idx=0, seeder=SEEDER_B, cumulative=100),
        _make_voucher(ev_off, off, v_idx=0, seeder=SEEDER_B, cumulative=200),
    ]
    st1 = idx.ingest_voucher_events(evs, now=off["start_at"] + 100)
    assert st1.accepted == 3 and st1.dropped_cap == 1
    assert idx.store.count_escrow_vouchers() == 3

    # Global cap = 3: add an expired bounty with 1 voucher, then ingest for a new active bounty
    idx2 = _make_indexer()
    monkeypatch.setattr(idx_mod, "MAX_DB_ESCROW_VOUCHERS", 2)
    ev_exp, off_exp = _seed_offer(
        idx2,
        start_at=1_700_000_000,
        end_at=1_700_007_200,
        claim_deadline=1_700_300_000,
    )
    ev_live, off_live = _seed_offer(
        idx2,
        chain_id=137,
        chain_asset="polygon/usdt",
        token=POLY_USDT,
        start_at=1_800_000_000,
        end_at=1_800_007_200,
        claim_deadline=1_801_000_000,
    )
    idx2.ingest_voucher_events(
        [
            _make_voucher(ev_exp, off_exp, v_idx=0, seeder=SEEDER_A, cumulative=100),
            _make_voucher(ev_live, off_live, v_idx=0, seeder=SEEDER_A, cumulative=100),
        ],
        now=1_800_000_100,
    )
    assert idx2.store.count_escrow_vouchers() == 2

    # Next live voucher triggers once-per-call GC of expired bounty -> succeeds (count=2)
    st_gc = idx2.ingest_voucher_events(
        [
            _make_voucher(ev_live, off_live, v_idx=0, seeder=SEEDER_B, cumulative=100),
            _make_voucher(ev_live, off_live, v_idx=0, seeder=SEEDER_B, cumulative=200),
        ],
        now=1_800_000_200,
    )
    assert st_gc.accepted == 1 and st_gc.dropped_cap == 1
    assert idx2.store.count_escrow_vouchers() == 2


def test_vouchers_removed_on_eviction_and_publisher_purge() -> None:
    idx = _make_indexer()
    sp1 = KeyPair.from_hex("11" * 32)
    sp2 = KeyPair.from_hex("12" * 32)
    ev_exp, off_exp = _seed_offer(
        idx,
        sponsor=sp1,
        start_at=1_700_000_000,
        end_at=1_700_003_600,
        claim_deadline=1_700_300_000,
    )
    ev_live, off_live = _seed_offer(
        idx,
        sponsor=sp2,
        chain_id=137,
        chain_asset="polygon/usdt",
        token=POLY_USDT,
        start_at=1_800_000_000,
        end_at=1_800_007_200,
        claim_deadline=1_801_000_000,
    )
    idx.ingest_voucher_events(
        [
            _make_voucher(ev_exp, off_exp, v_idx=0, cumulative=100),
            _make_voucher(ev_live, off_live, v_idx=0, cumulative=200),
        ],
        now=1_800_000_100,
    )
    assert idx.store.count_escrow_vouchers() == 2

    # 1) Evicting expired bounty removes its vouchers in same transaction
    assert idx.store.evict_expired_bounty_group(now=1_800_000_100, exempt_pubkeys=frozenset())
    assert idx.store.count_escrow_vouchers() == 1
    assert idx.store.list_escrow_voucher_bounty_ids() == [off_live["bounty_id"]]

    # 2) Purging sp2 removes its vouchers without counting them in removed
    removed = idx.store.purge_publishers([sp2.pubkey_hex])
    assert removed == 1  # only the 1 bounty_events offer row
    assert idx.store.count_escrow_vouchers() == 0


def test_voucher_store_methods_accept_lowercase_addresses() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    st = off["settlement"]
    idx.ingest_voucher_events(
        [
            _make_voucher(ev_off, off, v_idx=0, cumulative=100),
            _make_voucher(ev_off, off, v_idx=0, cumulative=200),
        ],
        now=off["start_at"] + 100,
    )
    assert len(idx.store.list_escrow_vouchers_by_seeder(SEEDER_A.lower())) == 2
    assert (
        idx.store.count_escrow_vouchers(
            chain_id=int(st["chain_id"]),
            contract=st["contract"].lower(),
            bounty_id_bytes32=st["bounty_id_bytes32"],
        )
        == 2
    )
    deleted = idx.store.delete_escrow_vouchers_below(
        chain_id=int(st["chain_id"]),
        contract=st["contract"].lower(),
        bounty_id_bytes32=st["bounty_id_bytes32"],
        seeder=SEEDER_A.lower(),
        cumulative=200,
    )
    assert deleted == 1
    assert len(idx.store.list_escrow_vouchers_by_seeder(SEEDER_A.lower())) == 1


def test_voucher_ingest_does_not_invalidate_caches() -> None:
    idx = _make_indexer()
    ev_off, off = _seed_offer(idx)
    snap1 = idx._get_bounty_snapshot()
    recompute1 = idx._bounty_recompute_count
    gen1 = idx._ingest_gen
    last_stats1 = idx.last_sync_stats

    v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000)
    v1 = _make_voucher(ev_off, off, v_idx=1, cumulative=2_000_000)
    st = idx.ingest_voucher_events([v0, v1], now=off["start_at"] + 100)
    assert st.accepted == 2
    assert idx._ingest_gen == gen1
    assert idx.last_sync_stats is last_stats1
    snap2 = idx._get_bounty_snapshot()
    assert snap2 is snap1
    assert idx._bounty_recompute_count == recompute1


def test_seeder_index_added_to_existing_db_without_user_version_bump(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.sqlite3"
    s1 = Store(db_file)
    s1._conn.execute("DROP INDEX IF EXISTS idx_escrow_vouchers_seeder")
    s1._conn.commit()
    s1.close()

    s2 = Store(db_file)
    try:
        uv = int(s2._conn.execute("PRAGMA user_version").fetchone()[0])
        assert uv == 1
        idxs = {
            str(r[1]) for r in s2._conn.execute("PRAGMA index_list(escrow_vouchers)").fetchall()
        }
        assert "idx_escrow_vouchers_seeder" in idxs
    finally:
        s2.close()


# ---------------------------------------------------------------------------
# Commit 1: Relay sync over loopback FakeRelay
# ---------------------------------------------------------------------------


def test_sync_offers_then_vouchers_same_cycle() -> None:
    async def _run() -> None:
        now = 1_800_000_200
        sponsor = KeyPair.from_hex("11" * 32)
        ev_off = _make_escrow_offer(
            sponsor,
            chain_id=8453,
            chain_asset="base/usdc",
            token=BASE_USDC,
            start_at=1_800_000_000,
            end_at=1_800_007_200,
            claim_deadline=1_801_000_000,
        )
        off = verify_bounty_offer(ev_off)
        v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000, created_at=now - 20)
        v1 = _make_voucher(ev_off, off, v_idx=1, cumulative=2_000_000, created_at=now - 10)

        async with FakeRelay() as relay:
            for ev in (ev_off, v0, v1):
                relay.inject_event(ev)
            idx = _make_indexer(now=now, relays=(relay.url,), allow_loopback=True)
            res = await idx.sync_once()
            assert res.ok_relays == 1
            assert idx.store.count_escrow_vouchers() == 2

    asyncio.run(_run())


def test_voucher_stream_waits_for_offer_backfill_and_rearms() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        sponsor = KeyPair.from_hex("11" * 32)
        offers = []
        for i in range(3):
            ev = _make_escrow_offer(
                sponsor,
                chain_id=8453,
                chain_asset="base/usdc",
                token=BASE_USDC,
                start_at=1_800_000_000 + i * 10,
                end_at=1_800_007_200 + i * 10,
                claim_deadline=1_801_000_000,
            )
            offers.append((ev, verify_bounty_offer(ev)))
        # Voucher belongs to the oldest offer (index 0)
        v0 = _make_voucher(offers[0][0], offers[0][1], v_idx=0, created_at=now - 5)

        async with FakeRelay() as relay:
            for ev, _ in offers:
                relay.inject_event(ev)
            relay.inject_event(v0)
            idx = _make_indexer(
                now=now,
                relays=(relay.url,),
                allow_loopback=True,
                max_events_per_query=2,
            )
            # Cycle 1: offer stream hits cutoff -> backfilling, voucher stream does NOT run yet
            r1 = await idx.sync_once()
            assert r1.backfill_pending is True
            assert idx.store.count_escrow_vouchers() == 0
            assert idx_mod._VOUCHER_STREAM_KEY not in idx._primary_head_seen

            # Finish offer backfill -> re-arms and runs voucher stream
            r_last = r1
            for _ in range(5):
                r_last = await idx.sync_once()
                if not r_last.backfill_pending:
                    break
            assert r_last.backfill_pending is False
            assert idx.store.count_escrow_vouchers() == 1
            assert idx_mod._VOUCHER_STREAM_KEY in idx._primary_head_seen
            assert idx_mod._VOUCHER_STREAM_KEY in idx._stream_head_incomplete

    asyncio.run(_run())


def test_voucher_backfill_keeps_readiness_and_health_ok_but_paces_fast(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        now = 1_800_000_500
        kp = KeyPair.from_hex("11" * 32)
        m_ev, r_ev = _make_manifest_and_refs(kp, repo="org/fast-pace", created_at=now - 100)
        ev_off = _make_escrow_offer(
            kp,
            chain_id=8453,
            chain_asset="base/usdc",
            token=BASE_USDC,
            start_at=1_800_000_000,
            end_at=1_800_007_200,
            claim_deadline=1_801_000_000,
            max_slots=5,
        )
        off = verify_bounty_offer(ev_off)
        vouchers = [
            _make_voucher(
                ev_off,
                off,
                v_idx=0,
                seeder=SEEDER_A if i % 2 == 0 else SEEDER_B,
                cumulative=(i + 1) * 100_000,
                created_at=now - 50 + i * 5,
            )
            for i in range(5)
        ]

        async with FakeRelay() as relay:
            for ev in (m_ev, r_ev, ev_off, *vouchers):
                relay.inject_event(ev)
            sleeps: list[float] = []
            done_ev = asyncio.Event()
            orig_sleep = asyncio.sleep

            async def _fake_sleep(delay: float, *a: Any, **kw: Any) -> None:
                if delay < 1.0:
                    await orig_sleep(delay)
                    return
                sleeps.append(delay)
                if len(sleeps) >= 10 or delay >= 300.0:
                    done_ev.set()
                    raise asyncio.CancelledError()
                await orig_sleep(0)

            monkeypatch.setattr(srv_mod.asyncio, "sleep", _fake_sleep)
            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=":memory:",
                    relays=(relay.url,),
                    allow_loopback=True,
                    max_events_per_query=2,
                    scrape_enabled=False,
                    sync_interval_s=300.0,
                ),
                clock=lambda: float(now),
                start_sync_loop=True,
                start_scrape_loop=False,
            )
            try:
                app = srv.build_app()
                ctx = srv._sync_background_ctx(app)
                await ctx.__anext__()
                await asyncio.wait_for(done_ev.wait(), timeout=30.0)
                try:
                    await ctx.__anext__()
                except StopAsyncIteration:
                    pass
                assert sleeps, "sync loop should have paced at least once"
                assert sleeps[0] == srv_mod.FAST_BACKFILL_SLEEP_S
                assert sleeps[-1] >= 300.0
                assert srv.indexer.is_ready() is True
                assert srv.indexer.has_backfill_pending() is False
                assert srv.indexer.get_health()["status"] == "ok"
                assert srv.indexer.store.count_escrow_vouchers() == 5
                assert idx_mod._VOUCHER_STREAM_KEY not in srv.indexer._backfill_until
            finally:
                srv.close()

    asyncio.run(_run())


def test_voucher_stream_runs_when_catalog_budget_is_spent() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        kp = KeyPair.from_hex("11" * 32)
        ev_off = _make_escrow_offer(
            kp,
            chain_id=8453,
            chain_asset="base/usdc",
            token=BASE_USDC,
            start_at=1_800_000_000,
            end_at=1_800_007_200,
            claim_deadline=1_801_000_000,
        )
        off = verify_bounty_offer(ev_off)
        v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=2_000_000, created_at=now - 10)
        # Several manifests to exhaust cycle_max_events=2 before voucher stream runs
        manifests = [
            _make_manifest_and_refs(kp, repo=f"org/m{i}", created_at=now - 20 - i)[0]
            for i in range(4)
        ]

        async with FakeRelay() as relay:
            relay.inject_event(ev_off)
            relay.inject_event(v0)
            for m in manifests:
                relay.inject_event(m)
            idx = _make_indexer(
                now=now,
                relays=(relay.url,),
                allow_loopback=True,
                max_events_per_query=2,
                cycle_max_events=2,
            )
            res = await idx.sync_once()
            assert res.truncated is True
            assert idx.store.count_escrow_vouchers() == 1

    asyncio.run(_run())


def test_voucher_query_failure_leaves_catalog_sync_intact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        now = 1_800_000_500
        kp = KeyPair.from_hex("11" * 32)
        m_ev, r_ev = _make_manifest_and_refs(kp, repo="org/intact", created_at=now - 20)
        ev_off = _make_escrow_offer(
            kp,
            chain_id=8453,
            chain_asset="base/usdc",
            token=BASE_USDC,
            start_at=1_800_000_000,
            end_at=1_800_007_200,
            claim_deadline=1_801_000_000,
        )

        orig_qb = idx_mod.RelayPool.query_bounded

        async def _boom_on_voucher(self: Any, filters: list[dict[str, Any]], **kw: Any) -> Any:
            if filters and filters[0].get("kinds") == [KIND_BOUNTY_VOUCHER]:
                raise RuntimeError("voucher stream boom")
            return await orig_qb(self, filters, **kw)

        monkeypatch.setattr(idx_mod.RelayPool, "query_bounded", _boom_on_voucher)

        async with FakeRelay() as relay:
            for ev in (m_ev, r_ev, ev_off):
                relay.inject_event(ev)
            idx = _make_indexer(now=now, relays=(relay.url,), allow_loopback=True)
            res = await idx.sync_once()
            assert res.ok_relays == 1
            assert res.truncated is False
            assert res.stats.accepted == 3
            assert idx.is_ready() is True
            assert idx.get_health()["status"] == "ok"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Commit 2: Claims API
# ---------------------------------------------------------------------------


def _make_server(*, now: int = 1_800_000_500, mode: str = "live", **cfg_kw: Any) -> CatalogServer:
    return CatalogServer(
        CatalogConfig(mode=mode, db_path=":memory:", scrape_enabled=False, **cfg_kw),
        clock=lambda: float(now),
        start_sync_loop=False,
        start_scrape_loop=False,
    )


def _ingest_quorum(
    srv: CatalogServer,
    ev_off: Event,
    off: dict[str, Any],
    *,
    seeder: str = SEEDER_A,
    cumulative: int = 50_000,
    through_epoch: int = 0,
    now: int = 1_800_000_100,
) -> None:
    v0 = _make_voucher(
        ev_off, off, v_idx=0, seeder=seeder, cumulative=cumulative, through_epoch=through_epoch
    )
    v1 = _make_voucher(
        ev_off, off, v_idx=1, seeder=seeder, cumulative=cumulative, through_epoch=through_epoch
    )
    st = srv.indexer.ingest_voucher_events([v0, v1], now=now)
    assert st.accepted == 2


def test_claims_api_shape_and_calldata_matches_encode_claim() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        pv_specs = parse_public_verifiers_spec(
            [
                {
                    "address": escrow.evm_address_from_privkey(pk),
                    "nostr_pubkey": kp.pubkey_hex,
                }
                for kp, pk in _V_KEYS
            ]
        )
        srv = _make_server(now=now, public_verifiers=pv_specs)
        try:
            ev_off, off = _seed_offer(
                srv.indexer,
                chain_id=137,
                chain_asset="polygon/usdt",
                token=POLY_USDT,
                start_at=1_800_000_000,
                end_at=1_800_007_200,
                claim_deadline=1_801_000_000,
            )
            _ingest_quorum(srv, ev_off, off, cumulative=50_000, through_epoch=0, now=now)
            srv.indexer.last_sync_at = float(now - 10)

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                resp = await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")
                assert resp.status == 200
                data = await resp.json()
                assert data["mode"] == "live"
                assert data["seeder_address"] == SEEDER_A
                assert data["total"] == 1
                assert data["limit"] == 100
                assert data["expired_count"] == 0
                assert data["synced_at"] == now - 10
                assert data["vouchers_syncing"] is False
                assert len(data["items"]) == 1
                it = data["items"][0]
                assert it["bounty_id"] == off["bounty_id"]
                assert it["bounty_id_bytes32"] == off["settlement"]["bounty_id_bytes32"]
                assert it["repo"] == "org/escrow-model"
                assert it["model_npub"] is None
                assert it["status"] == "active"
                assert it["claim_deadline"] == 1_801_000_000
                assert it["chain_id"] == 137
                assert it["chain_name"] == "Polygon PoS"
                assert it["chain_short_name"] == "Polygon"
                assert it["explorer_url"] == "https://polygonscan.com"
                assert it["contract"] == evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS
                assert it["token"] == POLY_USDT
                assert it["token_symbol"] == "USDT"
                assert it["token_decimals"] == 6
                assert it["threshold"] == 2
                assert it["verifier_count"] == 3
                assert it["public_verifier"] is True
                ms = it["milestone"]
                assert ms["cumulative_atomic"] == "50000"
                assert isinstance(ms["cumulative_atomic"], str)
                assert ms["cumulative"] == "0.05"
                assert ms["through_epoch"] == 0
                assert len(ms["verifiers"]) == 2
                assert len(ms["signatures"]) == 2
                expected_cd = (
                    "0x"
                    + evm.encode_claim(
                        off["settlement"]["bounty_id_bytes32"],
                        SEEDER_A,
                        50_000,
                        ms["signatures"],
                    ).hex()
                )
                assert it["calldata"] == expected_cd

            # With relays configured before voucher head seen, vouchers_syncing is True
            srv_sync = _make_server(now=now, relays=("wss://relay.example",))
            try:
                async with test_utils.TestClient(
                    test_utils.TestServer(srv_sync.build_app())
                ) as cli_s:
                    ds = await (
                        await cli_s.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")
                    ).json()
                    assert ds["vouchers_syncing"] is True
                    srv_sync.indexer._primary_head_seen.add(idx_mod._VOUCHER_STREAM_KEY)
                    ds2 = await (
                        await cli_s.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")
                    ).json()
                    assert ds2["vouchers_syncing"] is False
            finally:
                srv_sync.close()
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_withholds_below_threshold() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        srv = _make_server(now=now)
        try:
            ev_off, off = _seed_offer(srv.indexer)
            v0 = _make_voucher(ev_off, off, v_idx=0, cumulative=50_000)
            assert srv.indexer.ingest_voucher_events([v0], now=now).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                data = await (await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")).json()
                assert data["items"] == []
                assert data["total"] == 0
                assert data["expired_count"] == 0
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_picks_highest_quorum_milestone() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        srv = _make_server(now=now)
        try:
            ev_off, off = _seed_offer(srv.indexer)
            _ingest_quorum(srv, ev_off, off, cumulative=100_000, through_epoch=0, now=now)
            # Add an incomplete higher milestone (only 1 sig) -> API must still return 100_000
            v_hi = _make_voucher(ev_off, off, v_idx=0, cumulative=200_000, through_epoch=1)
            assert srv.indexer.ingest_voucher_events([v_hi], now=now).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                d1 = await (await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")).json()
                assert d1["items"][0]["milestone"]["cumulative_atomic"] == "100000"
                # Complete quorum at 200_000 -> API now returns 200_000
                v_hi2 = _make_voucher(ev_off, off, v_idx=1, cumulative=200_000, through_epoch=1)
                assert srv.indexer.ingest_voucher_events([v_hi2], now=now).accepted == 1
                d2 = await (await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")).json()
                assert d2["items"][0]["milestone"]["cumulative_atomic"] == "200000"
                assert d2["items"][0]["milestone"]["through_epoch"] == 1
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_custom_verifiers_flag() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        # Configure different public_verifiers so the offer's verifiers are custom (public_verifier=False)
        other_pv = parse_public_verifiers_spec(
            [
                {
                    "address": escrow.evm_address_from_privkey((801 + i).to_bytes(32, "big")),
                    "nostr_pubkey": KeyPair.from_hex(f"{61 + i:02x}" * 32).pubkey_hex,
                }
                for i in range(3)
            ]
        )
        srv = _make_server(now=now, public_verifiers=other_pv)
        try:
            ev_off, off = _seed_offer(srv.indexer)
            _ingest_quorum(srv, ev_off, off, cumulative=50_000, now=now)
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                data = await (await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")).json()
                assert len(data["items"]) == 1
                assert data["items"][0]["public_verifier"] is False
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_expired_omitted_and_counted() -> None:
    async def _run() -> None:
        dl = 1_800_500_000
        cur_now = [dl]
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", scrape_enabled=False),
            clock=lambda: float(cur_now[0]),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            ev_eq, off_eq = _seed_offer(
                srv.indexer, start_at=1_800_000_000, end_at=1_800_007_200, claim_deadline=dl
            )
            ev_exp, off_exp = _seed_offer(
                srv.indexer,
                chain_id=137,
                chain_asset="polygon/usdt",
                token=POLY_USDT,
                start_at=1_700_000_000,
                end_at=1_700_007_200,
                claim_deadline=1_700_300_000,
            )
            ev_sub, off_sub = _seed_offer(
                srv.indexer,
                sponsor=KeyPair.from_hex("12" * 32),
                start_at=1_700_000_000,
                end_at=1_700_007_200,
                claim_deadline=1_700_300_000,
            )
            _ingest_quorum(srv, ev_eq, off_eq, cumulative=50_000, now=dl)
            _ingest_quorum(srv, ev_exp, off_exp, cumulative=50_000, now=dl)
            # Sub-quorum expired bounty must NOT count in expired_count
            v_sub = _make_voucher(ev_sub, off_sub, v_idx=0, cumulative=50_000)
            assert srv.indexer.ingest_voucher_events([v_sub], now=dl).accepted == 1

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # At now == dl: ev_eq is still claimable, ev_exp is expired
                d1 = await (await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")).json()
                assert [it["bounty_id"] for it in d1["items"]] == [off_eq["bounty_id"]]
                assert d1["expired_count"] == 1
                # At now == dl + 1: both quorum bounties are expired
                cur_now[0] = dl + 1
                d2 = await (await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")).json()
                assert d2["items"] == []
                assert d2["expired_count"] == 2
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_sorted_and_capped_at_100_with_total() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        srv = _make_server(now=now, max_bounties_per_sponsor=200)
        try:
            deadlines: list[tuple[int, str]] = []
            sp = KeyPair.from_hex("11" * 32)
            for i in range(105):
                dl = 1_801_000_000 + ((104 - i) * 100)
                ev_off, off = _seed_offer(
                    srv.indexer,
                    sponsor=sp,
                    start_at=1_800_000_000 + i,
                    end_at=1_800_007_200 + i,
                    claim_deadline=dl,
                )
                _ingest_quorum(srv, ev_off, off, cumulative=50_000, now=now)
                deadlines.append((dl, off["bounty_id"]))
            deadlines.sort()

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                data = await (await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")).json()
                assert data["total"] == 105
                assert data["limit"] == 100
                assert len(data["items"]) == 100
                got = [(it["claim_deadline"], it["bounty_id"]) for it in data["items"]]
                assert got == deadlines[:100]
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_address_validation() -> None:
    async def _run() -> None:
        srv = _make_server()
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Valid: lower, upper, EIP-55 checksummed
                for addr in (SEEDER_A.lower(), "0x" + SEEDER_A[2:].upper(), SEEDER_A):
                    r = await cli.get(f"/api/v1/bounties?seeder_address={addr}")
                    assert r.status == 200
                    assert (await r.json())["seeder_address"] == SEEDER_A

                bad_checksum = SEEDER_A[:-2] + "c" + SEEDER_A[-1]
                assert bad_checksum != SEEDER_A
                cases = [
                    (
                        "/api/v1/bounties?seeder_address=",
                        "seeder_address must be given exactly once",
                    ),
                    (
                        f"/api/v1/bounties?seeder_address={SEEDER_A}&seeder_address={SEEDER_B}",
                        "seeder_address must be given exactly once",
                    ),
                    (
                        f"/api/v1/bounties?seeder_address={SEEDER_A}&status=active",
                        "seeder_address cannot be combined with other filters",
                    ),
                    (
                        f"/api/v1/bounties?seeder_address={SEEDER_A}&limit=10",
                        "seeder_address cannot be combined with other filters",
                    ),
                    ("/api/v1/bounties?seeder_address=0x1234", "invalid seeder_address"),
                    (f"/api/v1/bounties?seeder_address={bad_checksum}", "invalid seeder_address"),
                    (
                        f"/api/v1/bounties?seeder_address={evm.ZERO_ADDRESS}",
                        "seeder_address cannot receive claims",
                    ),
                    (
                        f"/api/v1/bounties?seeder_address={evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS}",
                        "seeder_address cannot receive claims",
                    ),
                    (
                        f"/api/v1/bounties?seeder_address={evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()}",
                        "seeder_address cannot receive claims",
                    ),
                ]
                for url, exp_err in cases:
                    r = await cli.get(url)
                    assert r.status == 400, url
                    assert (await r.json()) == {"error": exp_err}, url
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_no_store_on_success_and_error() -> None:
    async def _run() -> None:
        srv = _make_server()
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r_ok = await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")
                assert r_ok.status == 200
                assert r_ok.headers.get("Cache-Control") == "no-store"
                r_err = await cli.get("/api/v1/bounties?seeder_address=0xdead")
                assert r_err.status == 400
                assert r_err.headers.get("Cache-Control") == "no-store"
        finally:
            srv.close()

    asyncio.run(_run())


def test_claims_api_demo_empty() -> None:
    async def _run() -> None:
        srv = _make_server(mode="demo")
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r = await cli.get(f"/api/v1/bounties?seeder_address={SEEDER_A}")
                assert r.status == 200
                assert r.headers.get("Cache-Control") == "no-store"
                assert (await r.json()) == {
                    "mode": "demo",
                    "seeder_address": SEEDER_A,
                    "items": [],
                    "total": 0,
                    "limit": 100,
                    "expired_count": 0,
                    "synced_at": None,
                    "vouchers_syncing": False,
                }
        finally:
            srv.close()

    asyncio.run(_run())


def test_bounties_endpoint_unchanged_without_param() -> None:
    async def _run() -> None:
        now = 1_800_000_500
        srv = _make_server(now=now)
        try:
            ev_off, off = _seed_offer(srv.indexer)
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r1 = await cli.get("/api/v1/bounties")
                body1 = await r1.read()
                hdrs1 = {k: v for k, v in r1.headers.items() if k.lower() != "date"}

                _ingest_quorum(srv, ev_off, off, cumulative=50_000, now=now)

                r2 = await cli.get("/api/v1/bounties")
                body2 = await r2.read()
                hdrs2 = {k: v for k, v in r2.headers.items() if k.lower() != "date"}

                assert r1.status == 200 and r2.status == 200
                assert body1 == body2
                assert hdrs1 == hdrs2
        finally:
            srv.close()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Commit 3: /claim SSR page, nav, footer, sitemap, llms.txt, scripts, CSP
# ---------------------------------------------------------------------------


def test_claim_page_ssr_title_canonical_noscript() -> None:
    async def _run() -> None:
        srv = _make_server(public_url="https://shardbee.com")
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r = await cli.get("/claim")
                assert r.status == 200
                assert r.headers.get("Content-Security-Policy") == CATALOG_CSP
                html_txt = await r.text()
                assert (
                    "<title>Claim Your Earnings — Seeding Bounties | ShardBee</title>" in html_txt
                )
                assert (
                    '<meta name="description" content="Check what you can claim from ShardBee '
                    'seeding bounties and send the claim from your own wallet.">' in html_txt
                )
                assert '<link rel="canonical" href="https://shardbee.com/claim">' in html_txt
                assert 'data-route="claim"' in html_txt
                assert "<h1>Claim your earnings</h1>" in html_txt
                assert (
                    "ShardBee prepares the claim and your wallet sends it. "
                    "Payment needs enough verifier signatures and funds left in the bounty."
                    in html_txt
                )
                assert (
                    "This page needs JavaScript and a browser wallet. "
                    "You can also prepare a claim from a terminal: "
                    "<code>shardbee bounty claim &lt;bounty_id&gt; --address &lt;payout-address&gt; "
                    "--rpc-url &lt;your-rpc-url&gt;</code>" in html_txt
                )

                # Nav & footer links after Bounties
                nav_b = html_txt.index('data-route="bounties">Bounties</a>')
                nav_c = html_txt.index(
                    '<a href="/claim" class="nav-link" data-nav="1" data-route="claim">Claim</a>'
                )
                nav_p = html_txt.index('data-route="publish">Publish</a>')
                assert nav_b < nav_c < nav_p
                assert (
                    '<a href="/bounties" data-nav="1">Bounties</a>'
                    '<a href="/claim" data-nav="1">Claim</a>'
                    '<a href="/publish" data-nav="1">Publish</a>' in html_txt
                )

                # Deferred script order: donate.js -> claim.js -> catalog.js
                i_don = html_txt.index("/static/donate.js?v=")
                i_clm = html_txt.index("/static/claim.js?v=")
                i_cat = html_txt.index("/static/catalog.js?v=")
                assert i_don < i_clm < i_cat

                # Static /static/claim.js serves cleanly with exact CSP
                r_js = await cli.get("/static/claim.js")
                assert r_js.status == 200
                assert r_js.headers.get("Content-Security-Policy") == CATALOG_CSP
                assert "ShardBeeClaim" in await r_js.text()

                # Sitemap includes /claim right after /bounties
                sm = await (await cli.get("/sitemap.xml")).text()
                assert sm.index("<loc>https://shardbee.com/bounties</loc>") < sm.index(
                    "<loc>https://shardbee.com/claim</loc>"
                )

                # /llms.txt includes Claim page and seeder_address API note
                llms = await (await cli.get("/llms.txt")).text()
                assert (
                    "- [Claim earnings](https://shardbee.com/claim): "
                    "check signed bounty earnings and claim from a browser wallet" in llms
                )
                assert (
                    "- Signed earnings for a payout address: "
                    "`/api/v1/bounties?seeder_address={address}`" in llms
                )

                # /bounties #how-to-earn noscript links /claim while keeping CLI command
                b_html = await (await cli.get("/bounties")).text()
                assert '<a href="/claim">Claim your earnings</a>' in b_html
                assert (
                    "shardbee bounty claim &lt;bounty_id&gt; --rpc-url &lt;your-rpc-url&gt;"
                    in b_html
                )
        finally:
            srv.close()

    asyncio.run(_run())
