"""Tests for M15 Step 2: fail-closed 2-of-3 public verifier and donation publisher constants."""

from __future__ import annotations

import json

import pytest

from shardbee import evm
from shardbee.bounty.donate_recipe import (
    PublicVerifierConfigError,
    matches_public_verifiers,
    parse_public_verifiers_spec,
    resolve_donation_publisher,
    resolve_public_donation_config,
    resolve_public_verifiers,
)
from shardbee.nostr.keys import KeyPair

# Standard Anvil test accounts #1, #2, #3 (never real keys)
ANVIL_ADDR_1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ANVIL_ADDR_2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
ANVIL_ADDR_3 = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"


def test_default_placeholders_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """m7: inject empty config explicitly so this fail-closed test stays green once constants are filled."""
    monkeypatch.delenv("SHARDBEE_PUBLIC_VERIFIERS", raising=False)
    monkeypatch.delenv("SHARDBEE_DONATION_PUBLISHER", raising=False)
    monkeypatch.setattr(evm, "PUBLIC_VERIFIERS", ())
    monkeypatch.setattr(evm, "PUBLIC_DONATION_PUBLISHER_NPUB", "")

    assert evm.PUBLIC_VERIFIER_COUNT == 3
    assert evm.PUBLIC_VERIFIER_THRESHOLD == 2

    with pytest.raises(ValueError, match="not configured"):
        evm.validate_public_verifier_specs(evm.PUBLIC_VERIFIERS)
    with pytest.raises(PublicVerifierConfigError, match="not configured"):
        resolve_public_verifiers()
    with pytest.raises(PublicVerifierConfigError, match="not configured"):
        resolve_donation_publisher()
    with pytest.raises(PublicVerifierConfigError, match="not configured"):
        resolve_public_donation_config()

    kps = [KeyPair.generate() for _ in range(3)]
    offer_vs = sorted(
        [
            {"address": ANVIL_ADDR_1, "nostr_pubkey": kps[0].pubkey_hex},
            {"address": ANVIL_ADDR_2, "nostr_pubkey": kps[1].pubkey_hex},
            {"address": ANVIL_ADDR_3, "nostr_pubkey": kps[2].pubkey_hex},
        ],
        key=lambda x: int(x["address"], 16),
    )
    assert not evm.is_public_verifier_set(offer_vs, 2)
    assert not matches_public_verifiers(offer_vs, 2)


def test_python_js_pinned_public_verifier_parity() -> None:
    """m7: evm.PUBLIC_VERIFIERS and donate.js PINNED_PUBLIC_VERIFIERS (plus contract) must always match."""
    import re
    from pathlib import Path

    donate_js = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "donate.js"
    ).read_text(encoding="utf-8")
    m_contract = re.search(
        r'const\s+CANONICAL_ESCROW_CONTRACT\s*=\s*"(0x[0-9a-fA-F]{40})"', donate_js
    )
    assert m_contract is not None
    assert m_contract.group(1).lower() == evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()

    m_verifiers = re.search(
        r"const\s+PINNED_PUBLIC_VERIFIERS\s*=\s*Object\.freeze\(\s*\[([^\]]*)\]\s*\)",
        donate_js,
        re.DOTALL,
    )
    assert m_verifiers is not None
    js_addrs = [a.lower() for a in re.findall(r'"(0x[0-9a-fA-F]{40})"', m_verifiers.group(1))]
    py_addrs = [v.address.lower() for v in evm.PUBLIC_VERIFIERS]
    assert py_addrs == js_addrs, f"evm.py vs donate.js verifier pin drift: {py_addrs} != {js_addrs}"


def test_python_js_claim_selector_parity() -> None:
    """evm.py and claim.js must agree on both claim() and claimed() selectors."""
    import re
    from pathlib import Path

    claim_js = (
        Path(__file__).resolve().parents[1] / "src" / "shardbee" / "catalog" / "static" / "claim.js"
    ).read_text(encoding="utf-8")
    m_claim = re.search(r'const\s+SEL_CLAIM\s*=\s*"(0x[0-9a-fA-F]{8})"', claim_js)
    m_claimed = re.search(r'const\s+SEL_CLAIMED\s*=\s*"(0x[0-9a-fA-F]{8})"', claim_js)
    assert m_claim is not None and m_claimed is not None
    assert m_claim.group(1).lower() == "0x" + evm.SEL_CLAIM.hex()
    assert m_claimed.group(1).lower() == "0x" + evm.SEL_CLAIMED.hex()


def test_python_js_custom_donation_bounds_parity() -> None:
    """donate.js custom menu and floor bounds match donate_recipe.py and all per-chain floors."""
    import re
    from pathlib import Path

    from shardbee.bounty.donate_recipe import (
        DONATION_CUSTOM_DAYS,
        DONATION_CUSTOM_SLOTS,
        DONATION_MIN_PER_CHECK_CENTS,
        DONATION_MIN_PER_CHECK_CENTS_BY_CHAIN,
    )

    donate_js = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "donate.js"
    ).read_text(encoding="utf-8")

    m_slots = re.search(
        r"const\s+CUSTOM_SLOTS\s*=\s*Object\.freeze\(\s*\[([^\]]*)\]\s*\)", donate_js
    )
    m_days = re.search(r"const\s+CUSTOM_DAYS\s*=\s*Object\.freeze\(\s*\[([^\]]*)\]\s*\)", donate_js)
    m_floor = re.search(r"const\s+CUSTOM_MIN_PER_CHECK_CENTS\s*=\s*(\d+)", donate_js)
    assert m_slots is not None and m_days is not None and m_floor is not None

    js_slots = tuple(int(x) for x in re.findall(r"\d+", m_slots.group(1)))
    js_days = tuple(int(x) for x in re.findall(r"\d+", m_days.group(1)))
    js_floor = int(m_floor.group(1))

    assert js_slots == DONATION_CUSTOM_SLOTS
    assert js_days == DONATION_CUSTOM_DAYS
    assert js_floor == DONATION_MIN_PER_CHECK_CENTS
    assert DONATION_MIN_PER_CHECK_CENTS_BY_CHAIN
    for cid, floor_cents in DONATION_MIN_PER_CHECK_CENTS_BY_CHAIN.items():
        assert floor_cents == js_floor, f"chain {cid} floor {floor_cents} != donate.js {js_floor}"


def test_public_verifiers_parse_sort_and_match_with_anvil_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub_kp = KeyPair.generate()
    k1, k2, k3 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()

    # Deliberately supply unsorted addresses (ANVIL_ADDR_2 < ANVIL_ADDR_1 < ANVIL_ADDR_3)
    spec_str = ",".join(
        [
            f"{ANVIL_ADDR_3}:{k3.npub}",
            f"{ANVIL_ADDR_1}:{k1.npub}",
            f"{ANVIL_ADDR_2}:{k2.npub}",
        ]
    )
    monkeypatch.setenv("SHARDBEE_PUBLIC_VERIFIERS", spec_str)
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    cfg = resolve_public_donation_config()
    assert cfg.publisher_pubkey == pub_kp.pubkey_hex
    assert cfg.publisher_npub == pub_kp.npub
    assert cfg.threshold == 2
    assert [v.address for v in cfg.verifiers] == [ANVIL_ADDR_2, ANVIL_ADDR_1, ANVIL_ADDR_3]
    assert [v.nostr_pubkey for v in cfg.verifiers] == [
        k2.pubkey_hex,
        k1.pubkey_hex,
        k3.pubkey_hex,
    ]
    assert [v.npub for v in cfg.verifiers] == [k2.npub, k1.npub, k3.npub]

    offer_vs = cfg.offer_verifiers()
    assert matches_public_verifiers(offer_vs, 2)
    assert not matches_public_verifiers(offer_vs, 1)
    assert not matches_public_verifiers(offer_vs, 3)
    assert not matches_public_verifiers(offer_vs[:2], 2)
    assert not matches_public_verifiers(list(reversed(offer_vs)), 2)

    # JSON env format also supported
    json_env = json.dumps(
        [
            {"address": ANVIL_ADDR_1, "npub": k1.npub},
            {"address": ANVIL_ADDR_2, "nostr_pubkey": k2.pubkey_hex},
            {"address": ANVIL_ADDR_3, "npub": k3.npub, "nostr_pubkey": k3.pubkey_hex},
        ]
    )
    parsed = parse_public_verifiers_spec(json_env)
    assert parsed == cfg.verifiers

    # Direct evm.PUBLIC_VERIFIERS constant fallback (no env)
    monkeypatch.delenv("SHARDBEE_PUBLIC_VERIFIERS", raising=False)
    monkeypatch.delenv("SHARDBEE_DONATION_PUBLISHER", raising=False)
    monkeypatch.setattr(evm, "PUBLIC_VERIFIERS", cfg.verifiers)
    monkeypatch.setattr(evm, "PUBLIC_DONATION_PUBLISHER_NPUB", pub_kp.npub)
    assert resolve_public_verifiers() == cfg.verifiers
    assert resolve_donation_publisher() == (pub_kp.pubkey_hex, pub_kp.npub)
    assert evm.is_public_verifier_set(offer_vs, 2)


def test_public_verifiers_rejects_malformed_configs() -> None:
    k1, k2, k3 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()

    # Wrong count (2 instead of 3)
    with pytest.raises(PublicVerifierConfigError, match="expected 3"):
        parse_public_verifiers_spec(f"{ANVIL_ADDR_1}:{k1.npub},{ANVIL_ADDR_2}:{k2.npub}")

    # Zero address
    with pytest.raises(PublicVerifierConfigError, match="zero address"):
        parse_public_verifiers_spec(
            f"{evm.ZERO_ADDRESS}:{k1.npub},{ANVIL_ADDR_2}:{k2.npub},{ANVIL_ADDR_3}:{k3.npub}"
        )

    # Duplicate address
    with pytest.raises(PublicVerifierConfigError, match="duplicate"):
        parse_public_verifiers_spec(
            f"{ANVIL_ADDR_1}:{k1.npub},{ANVIL_ADDR_1}:{k2.npub},{ANVIL_ADDR_3}:{k3.npub}"
        )

    # Duplicate npub
    with pytest.raises(PublicVerifierConfigError, match="duplicate"):
        parse_public_verifiers_spec(
            f"{ANVIL_ADDR_1}:{k1.npub},{ANVIL_ADDR_2}:{k1.npub},{ANVIL_ADDR_3}:{k3.npub}"
        )

    # Mismatched npub vs nostr_pubkey
    with pytest.raises(PublicVerifierConfigError, match="does not match"):
        parse_public_verifiers_spec(
            [
                {"address": ANVIL_ADDR_1, "npub": k1.npub, "nostr_pubkey": k2.pubkey_hex},
                {"address": ANVIL_ADDR_2, "npub": k2.npub},
                {"address": ANVIL_ADDR_3, "npub": k3.npub},
            ]
        )

    # Unsorted direct validation in evm.py fails closed
    unsorted = (
        evm.PublicVerifierSpec(ANVIL_ADDR_3, k3.npub, k3.pubkey_hex),
        evm.PublicVerifierSpec(ANVIL_ADDR_1, k1.npub, k1.pubkey_hex),
        evm.PublicVerifierSpec(ANVIL_ADDR_2, k2.npub, k2.pubkey_hex),
    )
    with pytest.raises(ValueError, match="strictly ascending"):
        evm.validate_public_verifier_specs(unsorted, require_sorted=True)

    # Wrong threshold fails closed
    sorted_specs = tuple(sorted(unsorted, key=lambda v: int(v.address, 16)))
    with pytest.raises(ValueError, match="threshold must be 2"):
        evm.validate_public_verifier_specs(sorted_specs, threshold=1)

    # m6: all-zero and out-of-range / non-curve x-only Nostr pubkeys fail closed in both modules
    from shardbee.bounty.donate_recipe import parse_nostr_pubkey_or_npub
    from shardbee.nostr.keys import encode_npub

    zero_hex = "00" * 32
    zero_npub = encode_npub(zero_hex)
    out_of_range_hex = "ff" * 32
    for bad_pk in (zero_hex, zero_npub, out_of_range_hex):
        with pytest.raises(PublicVerifierConfigError):
            parse_nostr_pubkey_or_npub(bad_pk, label="publisher")
    with pytest.raises(ValueError, match="invalid public verifier nostr_pubkey"):
        evm.validate_public_verifier_specs(
            (
                evm.PublicVerifierSpec(ANVIL_ADDR_1, zero_npub, zero_hex),
                evm.PublicVerifierSpec(ANVIL_ADDR_2, k2.npub, k2.pubkey_hex),
                evm.PublicVerifierSpec(ANVIL_ADDR_3, k3.npub, k3.pubkey_hex),
            )
        )
