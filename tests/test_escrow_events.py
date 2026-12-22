"""Protocol & store tests for M11 D3: evm_escrow_v1 Kind 33005, pinned 33007, Kind 33013 vouchers, insert-only cache."""

from __future__ import annotations

import copy
import json

import pytest

from shardbee import evm
from shardbee.bounty import events
from shardbee.constants import KIND_BOUNTY_OFFER, KIND_BOUNTY_VOUCHER
from shardbee.manifest import jcs_canonicalize
from shardbee.nostr.event import sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.payments import escrow
from shardbee.store import Store


def _make_verifiers(n: int = 3) -> list[tuple[KeyPair, bytes, str]]:
    items: list[tuple[KeyPair, bytes, str]] = []
    for i in range(n):
        kp = KeyPair.from_hex(f"{i + 10:064x}")
        pk = (i + 1001).to_bytes(32, "big")
        addr = escrow.evm_address_from_privkey(pk)
        items.append((kp, pk, addr))
    items.sort(key=lambda t: int(t[2], 16))
    return items


def _make_escrow_offer(
    sponsor_kp: KeyPair,
    verifiers: list[tuple[KeyPair, bytes, str]],
    *,
    chain_id: int = 8453,
    chain_asset: str = "base/usdc",
    token: str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    contract: str = "0x1111111111111111111111111111111111111111",
    sponsor_address: str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    threshold: int = 2,
    max_slots: int = 2,
    amount_per_epoch: str = "1.50",
    budget: str = "12.00",  # 2 slots * 4 epochs * 1.50 = 12.00
    epoch_length_s: int = 3600,
    start_at: int = 1_800_000_000,
    end_at: int = 1_800_014_400,  # 4 epochs
    claim_deadline: int = 1_800_014_400 + 14 * 86400,
    offer_nonce: str = "ab" * 32,
    status: str = "active",
):
    return events.build_bounty_offer(
        sponsor_kp,
        manifest_dig="1" * 64,
        btmh="2" * 64,
        revision="3" * 40,
        chain_asset=chain_asset,
        amount_per_epoch=amount_per_epoch,
        max_slots=max_slots,
        budget=budget,
        epoch_length_s=epoch_length_s,
        start_at=start_at,
        end_at=end_at,
        repo="org/demo-model",
        status=status,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": chain_id,
            "contract": contract,
            "token": token,
            "sponsor_address": sponsor_address,
            "offer_nonce": offer_nonce,
            "verifiers": [
                {"address": addr, "nostr_pubkey": kp.pubkey_hex} for kp, _, addr in verifiers
            ],
            "threshold": threshold,
            "claim_deadline": claim_deadline,
        },
        created_at=start_at - 60,
    )


def test_escrow_offer_binding_status_stability_and_downgrade_rejection() -> None:
    sponsor = KeyPair.from_hex("11" * 32)
    verifiers = _make_verifiers(3)
    ev_active = _make_escrow_offer(sponsor, verifiers, status="active")
    body = events.verify_bounty_offer(ev_active, expected_pubkey=sponsor.pubkey_hex)
    assert events.is_escrow_offer(body)
    st = body["settlement"]
    assert st["mode"] == "evm_escrow_v1"
    assert st["bounty_id_bytes32"] == evm.bounty_id_of_hex(st["sponsor_address"], st["salt"])

    # Status transition preserves exact salt, bounty_id, and bounty_id_bytes32!
    ev_paused = _make_escrow_offer(sponsor, verifiers, status="paused")
    body_paused = events.verify_bounty_offer(ev_paused, expected_pubkey=sponsor.pubkey_hex)
    assert body_paused["bounty_id"] == body["bounty_id"]
    assert body_paused["settlement"]["salt"] == st["salt"]
    assert body_paused["settlement"]["bounty_id_bytes32"] == st["bounty_id_bytes32"]

    # Downgrade attack: stripping settlement with same bounty_id MUST fail verification!
    downgraded = copy.deepcopy(body)
    downgraded.pop("settlement")
    ev_down = sign_event(
        sponsor,
        KIND_BOUNTY_OFFER,
        jcs_canonicalize(downgraded),
        ev_active.tags,
        created_at=1_800_000_001,
    )
    with pytest.raises(events.BountyEventError, match="bounty_id"):
        events.verify_bounty_offer(ev_down)

    # Legacy bounty_id (salt="") differs from escrow bounty_id -> legacy clients reject escrow offers!
    legacy_bid = events.derive_bounty_id(
        sponsor.pubkey_hex,
        body["manifest_digest"],
        body["btmh"],
        body["chain_asset"],
        body["start_at"],
    )
    assert legacy_bid != body["bounty_id"]

    # Mutating any immutable field (e.g. threshold or claim_deadline) without re-deriving fails salt check
    tampered = copy.deepcopy(body)
    tampered["settlement"]["threshold"] = 1
    ev_tamp = sign_event(
        sponsor,
        KIND_BOUNTY_OFFER,
        jcs_canonicalize(tampered),
        ev_active.tags,
        created_at=1_800_000_002,
    )
    with pytest.raises(events.BountyEventError, match="salt"):
        events.verify_bounty_offer(ev_tamp)


def test_escrow_offer_validation_rules_budget_grace_verifiers_and_tokens() -> None:
    sponsor = KeyPair.from_hex("11" * 32)
    verifiers = _make_verifiers(3)

    # Underfunded budget (< max_slots * duration_epochs * amount_per_epoch = 12.00) rejected
    with pytest.raises(events.BountyEventError, match="max-exposure budget"):
        _make_escrow_offer(sponsor, verifiers, budget="11.99")

    # Grace period < 3 days (259200s) rejected
    with pytest.raises(events.BountyEventError, match="3 days grace"):
        _make_escrow_offer(sponsor, verifiers, claim_deadline=1_800_014_400 + 259199)

    # Wrong token address for Base USDC rejected
    with pytest.raises(events.BountyEventError, match="canonical registry"):
        _make_escrow_offer(sponsor, verifiers, token="0xaf88d065e77c8cC2239327C5EDb3A432268e5831")

    # Bridged USDT on Base rejected
    with pytest.raises(events.BountyEventError, match="canonical registry"):
        _make_escrow_offer(
            sponsor,
            verifiers,
            chain_asset="base/usdt",
            token="0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
        )

    # Base Sepolia & Anvil work cleanly
    ev_sep = _make_escrow_offer(
        sponsor,
        verifiers,
        chain_id=84532,
        chain_asset="base-sepolia/usdc",
        token="0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    )
    assert events.verify_bounty_offer(ev_sep)["settlement"]["chain_id"] == 84532

    ev_anvil = _make_escrow_offer(
        sponsor,
        verifiers,
        chain_id=31337,
        chain_asset="anvil/usdc",
        token="0x2222222222222222222222222222222222222222",
    )
    assert events.verify_bounty_offer(ev_anvil)["settlement"]["chain_id"] == 31337

    # Duplicate verifier nostr_pubkey rejected
    dup_npk = [
        (verifiers[0][0], verifiers[0][1], verifiers[0][2]),
        (verifiers[0][0], verifiers[1][1], verifiers[1][2]),
    ]
    with pytest.raises(events.BountyEventError, match="unique nostr_pubkey"):
        _make_escrow_offer(sponsor, dup_npk, threshold=1)

    # Duplicate verifier EVM address rejected
    dup_evm = [
        (verifiers[0][0], verifiers[0][1], verifiers[0][2]),
        (verifiers[1][0], verifiers[0][1], verifiers[0][2]),
    ]
    with pytest.raises(events.BountyEventError, match="strictly ascending"):
        _make_escrow_offer(sponsor, dup_evm, threshold=1)

    # > 7 verifiers rejected
    eight = _make_verifiers(8)
    with pytest.raises(events.BountyEventError, match="1..7"):
        _make_escrow_offer(sponsor, eight, threshold=1)

    # Missing repo / manifest_event_id in escrow offer MUST raise BountyEventError (never KeyError)
    ev = _make_escrow_offer(sponsor, verifiers)
    offer = events.verify_bounty_offer(ev)
    for drop_key in ("repo", "manifest_event_id"):
        broken_body = {k: v for k, v in offer.items() if k != drop_key}
        ev_broken = sign_event(
            sponsor,
            KIND_BOUNTY_OFFER,
            jcs_canonicalize(broken_body),
            ev.tags,
            created_at=1_800_000_010,
        )
        with pytest.raises(events.BountyEventError, match=drop_key):
            events.verify_bounty_offer(ev_broken)

    # claim_deadline MUST be bounded by start_at + 730 days (not end_at + 730 days!)
    with pytest.raises(events.BountyEventError, match="730-day"):
        _make_escrow_offer(
            sponsor,
            verifiers,
            start_at=1_800_000_000,
            end_at=1_800_000_000 + 365 * 86400,
            claim_deadline=1_800_000_000 + 731 * 86400,
            budget="100000.00",
        )


def test_slot_assignment_pins_payout_address_for_escrow_offers() -> None:
    sponsor = KeyPair.from_hex("11" * 32)
    seeder = KeyPair.from_hex("22" * 32)
    verifiers = _make_verifiers(2)
    offer = events.verify_bounty_offer(_make_escrow_offer(sponsor, verifiers, threshold=1))
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

    # Without payout_address: valid standalone (legacy), REJECTED against escrow offer!
    slot_legacy = events.build_slot_assignment(
        sponsor,
        bounty_id=offer["bounty_id"],
        seeder_pubkey=seeder.pubkey_hex,
        accept_event_id="a" * 64,
        slot_index=0,
        subnet_key="198.51.100.0/24",
    )
    assert "payout_address" not in json.loads(slot_legacy.content)
    with pytest.raises(events.BountyEventError, match="payout_address"):
        events.verify_slot_assignment(slot_legacy, offer=offer)

    # With lowercase EVM input: normalized to EIP-55 and passes against escrow offer!
    slot_escrow = events.build_slot_assignment(
        sponsor,
        bounty_id=offer["bounty_id"],
        seeder_pubkey=seeder.pubkey_hex,
        accept_event_id="a" * 64,
        slot_index=0,
        subnet_key="198.51.100.0/24",
        payout_address=seeder_evm.lower(),
    )
    parsed = events.verify_slot_assignment(slot_escrow, offer=offer)
    assert parsed["payout_address"] == seeder_evm


def test_kind_33013_voucher_dual_binding_and_insert_only_quorum_selection() -> None:
    sponsor = KeyPair.from_hex("11" * 32)
    seeder_kp = KeyPair.from_hex("22" * 32)
    seeder_evm = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    verifiers = _make_verifiers(3)
    offer_ev = _make_escrow_offer(sponsor, verifiers, threshold=2)
    offer = events.verify_bounty_offer(offer_ev)
    st = offer["settlement"]

    def make_v(
        v_idx: int,
        cum: int,
        epoch: int,
        *,
        nostr_kp: KeyPair | None = None,
        evm_pk: bytes | None = None,
    ):
        v_kp, v_pk, v_addr = verifiers[v_idx]
        use_kp = v_kp if nostr_kp is None else nostr_kp
        use_pk = v_pk if evm_pk is None else evm_pk
        use_addr = escrow.evm_address_from_privkey(use_pk)
        sig = escrow.sign_voucher(
            use_pk,
            chain_id=st["chain_id"],
            contract=st["contract"],
            bounty_id_bytes32=st["bounty_id_bytes32"],
            seeder=seeder_evm,
            cumulative_amount=cum,
        )
        return events.build_bounty_voucher(
            use_kp,
            sponsor_pubkey=sponsor.pubkey_hex,
            bounty_id=offer["bounty_id"],
            bounty_id_bytes32=st["bounty_id_bytes32"],
            chain_id=st["chain_id"],
            contract=st["contract"],
            token=st["token"],
            seeder_pubkey=seeder_kp.pubkey_hex,
            seeder=seeder_evm,
            cumulative_amount=cum,
            through_epoch=epoch,
            verifier=use_addr,
            signature=sig,
            created_at=1_800_005_000 + epoch,
        )

    # Valid vouchers from verifier 0 and verifier 2 for 3_000_000 (3.00 USDC)
    ev0_m1 = make_v(0, 3_000_000, 1)
    ev2_m1 = make_v(2, 3_000_000, 1)
    b0 = events.verify_bounty_voucher(ev0_m1, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)
    assert b0["cumulative_amount"] == "3000000"
    bid_any, body_any = events.verify_any_bounty_event(ev0_m1)
    assert bid_any == offer["bounty_id"] and body_any["schema"] == "shardbee.bounty.voucher.v1"

    # Cross-key spoofing: verifier 0's Nostr key wrapping verifier 1's valid EIP-712 sig MUST FAIL against offer!
    ev_swapped = make_v(1, 3_000_000, 1, nostr_kp=verifiers[0][0], evm_pk=verifiers[1][1])
    with pytest.raises(events.BountyEventError, match="authorized"):
        events.verify_bounty_voucher(ev_swapped, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)

    # Over-budget cumulative amount (> 12_000_000) rejected against offer!
    ev_over = make_v(0, 12_000_001, 4)
    with pytest.raises(events.BountyEventError, match="exceeds offer budget"):
        events.verify_bounty_voucher(ev_over, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)

    # High-s malleated signature rejected even standalone!
    raw_sig = bytes.fromhex(b0["signature"][2:])
    high_s = (evm.SECP256K1_N - int.from_bytes(raw_sig[32:64], "big")).to_bytes(32, "big")
    mal_sig = "0x" + (raw_sig[:32] + high_s + bytes([28 if raw_sig[64] == 27 else 27])).hex()
    mal_body = {**b0, "signature": mal_sig}
    ev_mal = sign_event(
        verifiers[0][0],
        KIND_BOUNTY_VOUCHER,
        jcs_canonicalize(mal_body),
        ev0_m1.tags,
        created_at=1_800_005_010,
    )
    with pytest.raises(events.BountyEventError, match="high-s|invalid"):
        events.verify_bounty_voucher(ev_mal)

    # Insert-only Store cache + quorum selection with lower-milestone fallback!
    ev0_m2 = make_v(0, 6_000_000, 3)
    ev1_m2 = make_v(1, 6_000_000, 3)
    ev0_m3_solo = make_v(0, 9_000_000, 4)  # only 1 of 2 sigs -> must NOT be selected!

    with Store(":memory:") as store:
        for ev in (ev2_m1, ev0_m1, ev1_m2, ev0_m2, ev0_m3_solo):
            vb = events.verify_bounty_voucher(ev, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)
            inserted = store.insert_escrow_voucher(
                chain_id=vb["chain_id"],
                contract=vb["contract"],
                bounty_id_bytes32=vb["bounty_id_bytes32"],
                seeder=vb["seeder"],
                verifier=vb["verifier"],
                cumulative=vb["cumulative_amount"],
                sig=vb["signature"],
                event_id=ev.id,
                through_epoch=vb["through_epoch"],
                bounty_id=vb["bounty_id"],
                verifier_pubkey=ev.pubkey,
            )
            assert inserted is True

        # Insert-only: attempting to overwrite same PK with a bogus sig returns False and keeps original!
        assert (
            store.insert_escrow_voucher(
                chain_id=st["chain_id"],
                contract=st["contract"],
                bounty_id_bytes32=st["bounty_id_bytes32"],
                seeder=seeder_evm,
                verifier=verifiers[0][2],
                cumulative=3_000_000,
                sig="0x" + "ff" * 65,
                event_id="9" * 64,
            )
            is False
        )

        rows = store.list_escrow_vouchers(
            chain_id=st["chain_id"],
            contract=st["contract"],
            bounty_id_bytes32=st["bounty_id_bytes32"],
            seeder=seeder_evm,
        )
        assert len(rows) == 5
        auth = [v["address"] for v in st["verifiers"]]

        # Highest quorum milestone is 6_000_000 (9_000_000 only has 1 sig), sorted ascending [v0, v1]
        best = events.select_claimable_milestone(rows, authorized_verifiers=auth, threshold=2)
        assert best is not None
        assert best["cumulative_amount"] == 6_000_000
        assert best["delta"] == 6_000_000
        assert best["verifiers"] == [verifiers[0][2], verifiers[1][2]]

        # If on-chain remaining is only 4_000_000, cleanly falls back to lower qualifying milestone 3_000_000 ([v0, v2])!
        fit = events.select_claimable_milestone(
            rows, authorized_verifiers=auth, threshold=2, already_claimed=0, max_remaining=4_000_000
        )
        assert fit is not None
        assert fit["cumulative_amount"] == 3_000_000
        assert fit["verifiers"] == [verifiers[0][2], verifiers[2][2]]
