"""Tests for M15 Step 1: pure ABI helpers, unsigned offer draft, D11 recipe, eligibility, and salt determinism."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from shardbee import evm, safety
from shardbee.bounty.donate_recipe import (
    DONATION_CHALLENGE_DEADLINE_S,
    DONATION_CLAIM_GRACE_DAYS,
    DONATION_CLAIM_GRACE_S,
    DONATION_CUSTOM_DAYS,
    DONATION_CUSTOM_SLOTS,
    DONATION_EPOCH_LENGTH_S,
    DONATION_K_BLOCKS,
    DONATION_MIN_PER_CHECK_CENTS,
    DONATION_MIN_PER_CHECK_CENTS_BY_CHAIN,
    DONATION_RECIPE_VERSION,
    DonationRecipeError,
    build_donation_offer_draft,
    build_donation_offer_event,
    check_donation_eligibility,
    compute_donation_recipe,
    derive_donation_offer_nonce,
    donation_min_per_check_cents,
    iter_custom_donation_recipes,
    min_custom_budget_cents,
    parse_donation_choice,
    recover_donation_window,
)
from shardbee.bounty.events import (
    build_bounty_offer,
    build_escrow_offer_draft,
    derive_bounty_id,
    derive_escrow_salt,
    manifest_digest,
    offer_duration_epochs,
    verify_bounty_offer,
)
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.keys import KeyPair
from shardbee.payments import escrow
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length


def _make_manifest(
    *,
    num_files: int = 5,
    file_size: int = 1024,
    include_inline: bool = True,
    repo: str = "org/open-model",
    kp: KeyPair | None = None,
) -> tuple[KeyPair, Any, dict[str, Any], bytes]:
    kp = kp or KeyPair.generate()
    files_map: dict[str, bytes] = {}
    for i in range(num_files):
        name = "config.json" if i == 0 else f"shard-{i:02d}.safetensors"
        files_map[name] = (f"file-{i}-".encode("ascii") * (file_size // 7 + 1))[:file_size]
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
    tf_entry = make_torrent_file_entry(raw_t)
    if not include_inline:
        tf_entry.pop("inline_b64", None)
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
        "torrent_file": tf_entry,
        "web_seeds": [],
        "trackers": [],
    }
    ev = build_manifest_event(kp, body, created_at=1_750_000_000)
    return kp, ev, body, raw_t


def _sample_verifiers() -> list[dict[str, str]]:
    v_kps = [KeyPair.generate() for _ in range(3)]
    addrs = [
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    ]
    return [
        {"address": addr, "nostr_pubkey": kp.pubkey_hex}
        for addr, kp in zip(addrs, v_kps, strict=True)
    ]


def test_pure_abi_encoders_reexported_and_roundtrip() -> None:
    assert escrow.encode_erc20_approve is evm.encode_erc20_approve
    assert escrow.encode_create_bounty is evm.encode_create_bounty
    assert escrow.encode_reclaim is evm.encode_reclaim
    assert escrow.encode_get_bounty is evm.encode_get_bounty
    assert escrow.decode_get_bounty is evm.decode_get_bounty
    assert escrow.SEL_CREATE_BOUNTY == evm.SEL_CREATE_BOUNTY
    assert escrow.OnChainBounty is evm.OnChainBounty

    salt = "0x" + "ab" * 32
    token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    sponsor = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    verifiers = [
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    ]
    cd = evm.encode_create_bounty(salt, token, 10_000_000, 1_760_000_000, verifiers, 2)
    decoded = evm.decode_create_bounty_calldata(cd)
    assert decoded is not None
    assert decoded.salt == salt
    assert decoded.token == token
    assert decoded.amount == 10_000_000
    assert decoded.claim_deadline == 1_760_000_000
    assert decoded.verifiers == tuple(verifiers)
    assert decoded.threshold == 2
    assert evm.decode_create_bounty_calldata("0x" + cd.hex()) == decoded
    assert evm.decode_create_bounty_calldata(b"\x00\x01\x02\x03") is None

    # BountyCreated log decoding
    bid32 = evm.bounty_id_of_hex(sponsor, salt)
    log_data = (
        evm.encode_uint256(10_000_000)
        + evm.encode_uint256(1_760_000_000)
        + evm.encode_uint256(2)
        + evm.encode_uint256(4 * 32)
        + evm.encode_uint256(len(verifiers))
        + b"".join(evm.encode_address(v) for v in verifiers)
    )
    log = {
        "address": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "topics": [
            evm.TOPIC_BOUNTY_CREATED_HEX,
            bid32,
            "0x" + evm.encode_address(sponsor).hex(),
            "0x" + evm.encode_address(token).hex(),
        ],
        "data": "0x" + log_data.hex(),
        "blockNumber": "0x10",
        "blockHash": "0x" + "11" * 32,
        "transactionHash": "0x" + "22" * 32,
        "logIndex": "0x2",
    }
    ev_log = evm.decode_bounty_created_log(log)
    assert ev_log.bounty_id_bytes32 == bid32
    assert ev_log.sponsor == sponsor
    assert ev_log.token == token
    assert ev_log.amount == 10_000_000
    assert ev_log.claim_deadline == 1_760_000_000
    assert ev_log.threshold == 2
    assert ev_log.verifiers == tuple(verifiers)
    assert ev_log.block_number == 16
    assert ev_log.log_index == 2


@pytest.mark.parametrize(
    ("amt_str", "exp_slots", "exp_epochs", "exp_rate", "exp_large"),
    [
        ("5", 2, 50, "0.05", False),
        ("5.00", 2, 50, "0.05", False),
        ("10", 2, 50, "0.1", False),
        ("24.99", 2, 50, "0.2499", False),
        ("25", 5, 50, "0.1", False),
        ("50", 5, 50, "0.2", False),
        ("99.99", 5, 50, "0.39996", False),
        ("100", 5, 100, "0.2", False),
        ("499.99", 5, 100, "0.99998", False),
        ("500", 5, 100, "1", True),
        ("10000", 5, 100, "20", True),  # no upper cap (owner decision 5)
    ],
)
def test_d11_recipe_table_and_exposure_rule(
    amt_str: str,
    exp_slots: int,
    exp_epochs: int,
    exp_rate: str,
    exp_large: bool,
) -> None:
    r_str = compute_donation_recipe(amt_str, decimals=6)
    r_int = compute_donation_recipe(r_str.budget_atomic, decimals=6)
    assert r_str == r_int
    assert r_str.version == DONATION_RECIPE_VERSION
    assert r_str.max_slots == exp_slots
    assert r_str.duration_epochs == exp_epochs
    assert r_str.epoch_length_s == DONATION_EPOCH_LENGTH_S
    assert r_str.claim_grace_days == DONATION_CLAIM_GRACE_DAYS
    assert r_str.challenge_deadline_s == DONATION_CHALLENGE_DEADLINE_S
    assert r_str.k_blocks == DONATION_K_BLOCKS
    assert r_str.amount_per_epoch == exp_rate
    assert r_str.is_large_donation is exp_large
    # Exposure rule holds with zero dust for whole-cent 6-decimal stablecoins.
    assert (
        r_str.max_slots * r_str.duration_epochs * r_str.amount_per_epoch_atomic
        == r_str.budget_atomic
    )
    assert Decimal(r_str.max_slots) * Decimal(r_str.duration_epochs) * Decimal(
        r_str.amount_per_epoch
    ) == Decimal(r_str.budget)

    # Window recovery round-trip
    start_at = 1_750_000_123
    end_at = start_at + r_str.duration_s
    claim_deadline = end_at + DONATION_CLAIM_GRACE_S
    assert recover_donation_window(claim_deadline, r_str) == (start_at, end_at)
    assert offer_duration_epochs(start_at, end_at, r_str.epoch_length_s) == exp_epochs


def test_d11_recipe_rejects_invalid_amounts() -> None:
    for bad in ("0", "-5", "4.99", "10.001", "10.123456", "abc", "", "NaN"):
        with pytest.raises(DonationRecipeError):
            compute_donation_recipe(bad, decimals=6)
    # Non-whole-cent atomic unit rejected
    with pytest.raises(DonationRecipeError):
        compute_donation_recipe(5_000_001, decimals=6)
    # Below $5 atomic rejected
    with pytest.raises(DonationRecipeError):
        compute_donation_recipe(4_990_000, decimals=6)


def test_donation_eligibility_checks() -> None:
    _, ev_ok, body_ok, _raw_ok = _make_manifest(num_files=5, include_inline=True)
    e_ok = check_donation_eligibility(body_ok, manifest_event_id=ev_ok.id)
    assert e_ok.eligible
    assert e_ok.eligible_pieces >= DONATION_K_BLOCKS

    # Stored torrent bytes without inline_b64 -> eligible
    _, ev_stored, body_stored, raw_stored = _make_manifest(num_files=5, include_inline=False)
    e_no_tor = check_donation_eligibility(body_stored, manifest_event_id=ev_stored.id)
    assert not e_no_tor.eligible
    assert "inline or locally stored" in e_no_tor.reason

    e_with_tor = check_donation_eligibility(
        body_stored, manifest_event_id=ev_stored.id, torrent_bytes=raw_stored
    )
    assert e_with_tor.eligible

    # Corrupt torrent_bytes sha256 -> ineligible
    e_bad_sha = check_donation_eligibility(
        body_stored, manifest_event_id=ev_stored.id, torrent_bytes=raw_stored + b"x"
    )
    assert not e_bad_sha.eligible
    assert "sha256" in e_bad_sha.reason

    # Too few pieces (< 4) -> ineligible
    _, ev_tiny, body_tiny, _ = _make_manifest(num_files=2, file_size=512, include_inline=True)
    e_tiny = check_donation_eligibility(body_tiny, manifest_event_id=ev_tiny.id)
    assert not e_tiny.eligible
    assert "challengeable piece" in e_tiny.reason

    # ext-btv1 -> ineligible
    kp_ext = KeyPair.generate()
    ev_ext, body_ext = build_ext_v1_manifest(
        kp_ext,
        repo="org/ext-v1",
        btih="a" * 40,
        license_spdx="Apache-2.0",
        files=[{"path": "weights.gguf", "size": 1024}],
    )
    e_ext = check_donation_eligibility(body_ext, manifest_event_id=ev_ext.id)
    assert not e_ext.eligible
    assert "ext-btv1" in e_ext.reason


def test_draft_and_donation_quote_match_m14_vectors_and_verify() -> None:
    publisher_kp = KeyPair.generate()
    donor_addr = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    verifiers = _sample_verifiers()
    _, m_ev, m_body, _ = _make_manifest(num_files=5, include_inline=True)
    start_at = 1_750_001_000

    # Test all 5 canonical mainnet chain/token pairs
    pairs = [
        (8453, "USDC"),
        (42161, "USDC"),
        (42161, "USDT"),
        (137, "USDC"),
        (137, "USDT"),
    ]
    for chain_id, sym in pairs:
        quote = build_donation_offer_draft(
            publisher_pubkey=publisher_kp.pubkey_hex,
            manifest_body=m_body,
            manifest_event_id=m_ev.id,
            sponsor_address=donor_addr,
            chain_id=chain_id,
            token=sym,
            amount_or_atomic="25.00",
            start_at=start_at,
            verifiers=verifiers,
            threshold=2,
        )
        # Re-deriving directly with build_escrow_offer_draft & M14 build_bounty_offer matches bit-for-bit.
        expected_nonce = derive_donation_offer_nonce(m_ev.id)
        assert quote.offer_body["settlement"]["offer_nonce"] == expected_nonce

        ev_signed = build_donation_offer_event(publisher_kp, quote, created_at=start_at)
        verified = verify_bounty_offer(ev_signed)
        assert verified == quote.offer_body
        assert verified["settlement"]["sponsor_address"] == donor_addr
        assert ev_signed.pubkey == publisher_kp.pubkey_hex

        # Independent M14 salt/id verification against events.py primitives
        m14_draft, m14_bid, _ = build_escrow_offer_draft(
            publisher_kp.pubkey_hex,
            manifest_dig=manifest_digest(m_body),
            btmh=m_body["torrents"][0]["btmh"],
            revision=m_body["revision"],
            chain_asset=quote.chain_asset,
            amount_per_epoch=quote.recipe.amount_per_epoch,
            max_slots=quote.recipe.max_slots,
            budget=quote.recipe.budget,
            epoch_length_s=quote.recipe.epoch_length_s,
            start_at=start_at,
            end_at=quote.end_at,
            challenge_deadline_s=quote.recipe.challenge_deadline_s,
            k_blocks=quote.recipe.k_blocks,
            repo=m_body["repo"],
            manifest_event_id=m_ev.id,
            settlement={
                "mode": evm.ESCROW_MODE_EVM_V1,
                "chain_id": chain_id,
                "contract": quote.contract,
                "token": quote.token_address,
                "sponsor_address": donor_addr,
                "offer_nonce": expected_nonce,
                "verifiers": list(reversed(verifiers)),  # unsorted input must normalize ascending
                "threshold": 2,
                "claim_deadline": quote.claim_deadline,
            },
        )
        assert m14_draft == quote.offer_body
        assert m14_bid == quote.bounty_id

        # Check direct M14 build_bounty_offer parity
        ev_m14 = build_bounty_offer(
            publisher_kp,
            manifest_dig=manifest_digest(m_body),
            btmh=m_body["torrents"][0]["btmh"],
            revision=m_body["revision"],
            chain_asset=quote.chain_asset,
            amount_per_epoch=quote.recipe.amount_per_epoch,
            max_slots=quote.recipe.max_slots,
            budget=quote.recipe.budget,
            epoch_length_s=quote.recipe.epoch_length_s,
            start_at=start_at,
            end_at=quote.end_at,
            challenge_deadline_s=quote.recipe.challenge_deadline_s,
            k_blocks=quote.recipe.k_blocks,
            repo=m_body["repo"],
            manifest_event_id=m_ev.id,
            settlement={
                "mode": evm.ESCROW_MODE_EVM_V1,
                "chain_id": chain_id,
                "contract": quote.contract,
                "token": quote.token_address,
                "sponsor_address": donor_addr,
                "offer_nonce": expected_nonce,
                "verifiers": verifiers,
                "threshold": 2,
                "claim_deadline": quote.claim_deadline,
            },
            created_at=start_at,
        )
        body_m14 = json.loads(ev_m14.content)
        assert body_m14 == quote.offer_body
        assert body_m14["settlement"]["salt"] == quote.salt
        assert body_m14["settlement"]["bounty_id_bytes32"] == quote.bounty_id_bytes32

        # Reconstruction from on-chain (amount, claim_deadline, sponsor) matches quote bit-for-bit
        rec_recipe = compute_donation_recipe(quote.amount_atomic, decimals=quote.token_decimals)
        rec_start, rec_end = recover_donation_window(quote.claim_deadline, rec_recipe)
        assert (rec_start, rec_end) == (quote.start_at, quote.end_at)
        rec_quote = build_donation_offer_draft(
            publisher_pubkey=publisher_kp.pubkey_hex,
            manifest_body=m_body,
            manifest_event_id=m_ev.id,
            sponsor_address=donor_addr,
            chain_id=chain_id,
            token=sym,
            amount_or_atomic=quote.amount_atomic,
            start_at=rec_start,
            verifiers=verifiers,
            threshold=2,
        )
        assert rec_quote.salt == quote.salt
        assert rec_quote.bounty_id_bytes32 == quote.bounty_id_bytes32
        assert rec_quote.bounty_id == quote.bounty_id
        assert rec_quote.create_bounty_calldata == quote.create_bounty_calldata

        # Calldata round-trip check
        decoded_cb = evm.decode_create_bounty_calldata(quote.create_bounty_calldata)
        assert decoded_cb is not None
        assert decoded_cb.salt == quote.salt
        assert decoded_cb.token == quote.token_address
        assert decoded_cb.amount == quote.amount_atomic
        assert decoded_cb.claim_deadline == quote.claim_deadline
        assert decoded_cb.threshold == 2

        # Explicit check against derive_escrow_salt + derive_bounty_id
        salt_hex = derive_escrow_salt(
            publisher_kp.pubkey_hex,
            {k: v for k, v in quote.offer_body.items() if k not in ("bounty_id", "status")}
            | {
                "settlement": {
                    k: v
                    for k, v in quote.offer_body["settlement"].items()
                    if k not in ("salt", "bounty_id_bytes32")
                }
            },
        )
        assert quote.salt == "0x" + salt_hex
        assert quote.bounty_id == derive_bounty_id(
            publisher_kp.pubkey_hex,
            quote.offer_body["manifest_digest"],
            quote.offer_body["btmh"],
            quote.chain_asset,
            start_at,
            salt=salt_hex,
        )


def test_donate_recipe_and_evm_are_catalog_safe_without_libtorrent_or_payments() -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    code = """
import sys
sys.modules["libtorrent"] = None
sys.modules["shardbee.payments"] = None
import shardbee.evm
import shardbee.bounty.donate_recipe
assert "shardbee.payments" not in {k for k, v in sys.modules.items() if v is not None}
assert sys.modules.get("libtorrent") is None
print("CATALOG_SAFE_OK")
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "CATALOG_SAFE_OK" in proc.stdout


_GOLDEN_DONOR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_GOLDEN_START_AT = 1_750_001_000


def _fixed_golden_inputs() -> tuple[KeyPair, list[dict[str, str]], Any, dict[str, Any]]:
    pub_kp = KeyPair.from_hex("aa" * 32)
    author_kp = KeyPair.from_hex("bb" * 32)
    verifiers = [
        {
            "address": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
            "nostr_pubkey": KeyPair.from_hex("11" * 32).pubkey_hex,
        },
        {
            "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
            "nostr_pubkey": KeyPair.from_hex("22" * 32).pubkey_hex,
        },
        {
            "address": "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
            "nostr_pubkey": KeyPair.from_hex("33" * 32).pubkey_hex,
        },
    ]
    _, m_ev, m_body, _ = _make_manifest(num_files=5, include_inline=True, kp=author_kp)
    return pub_kp, verifiers, m_ev, m_body


# Captured verbatim at origin/main (a2a4098) with _fixed_golden_inputs().
_GOLDEN_DEFAULT_QUOTES_A2A4098: dict[str, dict[str, str]] = {
    "5": {
        "offer_nonce": "05ddf6bd237a214d69e79ad6e42da80839f69e9aaf34fd2ec629692be67dadd5",
        "salt": "0xdf1d4a6228f9b6b764913cee8bee428a5d4901b54a266e4cf68d19f4cd33b7c7",
        "bounty_id": "e701f4551fb522afa86b99e7ceff17c6",
        "bounty_id_bytes32": "0xed5964e631228567e9107177abf9664aeb36c4aa92f64c7ad8d036ec7a74b650",
        "approve_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b00000000000000000000000000000000000000000000000000000000004c4b40",
        "approve_zero_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000000000",
        "create_bounty_calldata": "0x8312766bdf1d4a6228f9b6b764913cee8bee428a5d4901b54a266e4cf68d19f4cd33b7c7000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda0291300000000000000000000000000000000000000000000000000000000004c4b400000000000000000000000000000000000000000000000000000000068824fe800000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c800000000000000000000000090f79bf6eb2c4f870365e785982e1f101e93b906",
        "reclaim_calldata": "0x96afb365ed5964e631228567e9107177abf9664aeb36c4aa92f64c7ad8d036ec7a74b650",
    },
    "24.99": {
        "offer_nonce": "05ddf6bd237a214d69e79ad6e42da80839f69e9aaf34fd2ec629692be67dadd5",
        "salt": "0x06b9f0ec2f3aeb71d7404ff819aef45b1e44dfb0d765d935c547807f939a8552",
        "bounty_id": "4ae0d06587b48a634b1e67fef8e26e72",
        "bounty_id_bytes32": "0xcbec3bc33eb91248811c5d05d7161f0033f73f01d62ea91ff60f1660673c8bdb",
        "approve_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b00000000000000000000000000000000000000000000000000000000017d5130",
        "approve_zero_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000000000",
        "create_bounty_calldata": "0x8312766b06b9f0ec2f3aeb71d7404ff819aef45b1e44dfb0d765d935c547807f939a8552000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda0291300000000000000000000000000000000000000000000000000000000017d51300000000000000000000000000000000000000000000000000000000068824fe800000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c800000000000000000000000090f79bf6eb2c4f870365e785982e1f101e93b906",
        "reclaim_calldata": "0x96afb365cbec3bc33eb91248811c5d05d7161f0033f73f01d62ea91ff60f1660673c8bdb",
    },
    "25": {
        "offer_nonce": "05ddf6bd237a214d69e79ad6e42da80839f69e9aaf34fd2ec629692be67dadd5",
        "salt": "0xccfe59a7397bb4db175d97354850ce7ca50304d53527ca5d02beadb02293caaf",
        "bounty_id": "145a9fbce7354e33df6b9ee2d0a659e3",
        "bounty_id_bytes32": "0x6b00e4aea3859eac4ba79801b05dd4b65fde14e4f0a460a13221e4efbc55b8d5",
        "approve_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b00000000000000000000000000000000000000000000000000000000017d7840",
        "approve_zero_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000000000",
        "create_bounty_calldata": "0x8312766bccfe59a7397bb4db175d97354850ce7ca50304d53527ca5d02beadb02293caaf000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda0291300000000000000000000000000000000000000000000000000000000017d78400000000000000000000000000000000000000000000000000000000068824fe800000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c800000000000000000000000090f79bf6eb2c4f870365e785982e1f101e93b906",
        "reclaim_calldata": "0x96afb3656b00e4aea3859eac4ba79801b05dd4b65fde14e4f0a460a13221e4efbc55b8d5",
    },
    "99.99": {
        "offer_nonce": "05ddf6bd237a214d69e79ad6e42da80839f69e9aaf34fd2ec629692be67dadd5",
        "salt": "0xd40f96781b0418d9057f28906d100cd9f326b6eabe38d5232e0b14f942f7babd",
        "bounty_id": "b1b43e83e7fdbc6f17252eec64124dda",
        "bounty_id_bytes32": "0xd3c750f56c527d20a257ee3b61198c239ff565a6d3bf6f8c0fb38792760efb41",
        "approve_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000005f5b9f0",
        "approve_zero_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000000000",
        "create_bounty_calldata": "0x8312766bd40f96781b0418d9057f28906d100cd9f326b6eabe38d5232e0b14f942f7babd000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda029130000000000000000000000000000000000000000000000000000000005f5b9f00000000000000000000000000000000000000000000000000000000068824fe800000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c800000000000000000000000090f79bf6eb2c4f870365e785982e1f101e93b906",
        "reclaim_calldata": "0x96afb365d3c750f56c527d20a257ee3b61198c239ff565a6d3bf6f8c0fb38792760efb41",
    },
    "100": {
        "offer_nonce": "05ddf6bd237a214d69e79ad6e42da80839f69e9aaf34fd2ec629692be67dadd5",
        "salt": "0xebc4bf8784d1db943665f67c37c4fd3a2fa2fa7e6458d1421223a47e45735ea5",
        "bounty_id": "89c2b448f7b7564174b75393c73ad83b",
        "bounty_id_bytes32": "0xd7680575aea604c9ece49ae7045234dcc78c19ab8996f423c3adf4f560b2743f",
        "approve_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000005f5e100",
        "approve_zero_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000000000",
        "create_bounty_calldata": "0x8312766bebc4bf8784d1db943665f67c37c4fd3a2fa2fa7e6458d1421223a47e45735ea5000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda029130000000000000000000000000000000000000000000000000000000005f5e1000000000000000000000000000000000000000000000000000000000068a3456800000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c800000000000000000000000090f79bf6eb2c4f870365e785982e1f101e93b906",
        "reclaim_calldata": "0x96afb365d7680575aea604c9ece49ae7045234dcc78c19ab8996f423c3adf4f560b2743f",
    },
    "500": {
        "offer_nonce": "05ddf6bd237a214d69e79ad6e42da80839f69e9aaf34fd2ec629692be67dadd5",
        "salt": "0xe4e85ed9f1ca770b9fe937bbf6ebb0a6c15c362374c04664a005779afa885791",
        "bounty_id": "3aff0b5ea6365a6aaf95ee0bfd8594ee",
        "bounty_id_bytes32": "0x752908145cc802e86f70f9e7e6bea94fc4c6c4213bb3327feacec770ec6e43bd",
        "approve_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b000000000000000000000000000000000000000000000000000000001dcd6500",
        "approve_zero_calldata": "0x095ea7b3000000000000000000000000adba176999ca1cbe2931ebae70a0577d814a904b0000000000000000000000000000000000000000000000000000000000000000",
        "create_bounty_calldata": "0x8312766be4e85ed9f1ca770b9fe937bbf6ebb0a6c15c362374c04664a005779afa885791000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda02913000000000000000000000000000000000000000000000000000000001dcd65000000000000000000000000000000000000000000000000000000000068a3456800000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000003c44cdddb6a900fa2b585dd299e03d12fa4293bc00000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c800000000000000000000000090f79bf6eb2c4f870365e785982e1f101e93b906",
        "reclaim_calldata": "0x96afb365752908145cc802e86f70f9e7e6bea94fc4c6c4213bb3327feacec770ec6e43bd",
    },
}


@pytest.mark.parametrize(
    ("amt", "tier_slots", "tier_days"),
    [
        ("5", 2, 25),
        ("24.99", 2, 25),
        ("25", 5, 25),
        ("99.99", 5, 25),
        ("100", 5, 50),
        ("500", 5, 50),
    ],
)
def test_default_golden_quotes_and_explicit_tier_parity(
    amt: str, tier_slots: int, tier_days: int
) -> None:
    pub_kp, verifiers, m_ev, m_body = _fixed_golden_inputs()
    expected = _GOLDEN_DEFAULT_QUOTES_A2A4098[amt]

    default_quote = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=m_ev.id,
        sponsor_address=_GOLDEN_DONOR,
        chain_id=8453,
        token="USDC",
        amount_or_atomic=amt,
        start_at=_GOLDEN_START_AT,
        verifiers=verifiers,
        threshold=2,
    )
    assert default_quote.offer_body["settlement"]["offer_nonce"] == expected["offer_nonce"]
    assert default_quote.salt == expected["salt"]
    assert default_quote.bounty_id == expected["bounty_id"]
    assert default_quote.bounty_id_bytes32 == expected["bounty_id_bytes32"]
    assert default_quote.approve_calldata == expected["approve_calldata"]
    assert default_quote.approve_zero_calldata == expected["approve_zero_calldata"]
    assert default_quote.create_bounty_calldata == expected["create_bounty_calldata"]
    assert default_quote.reclaim_calldata == expected["reclaim_calldata"]

    explicit_recipe = compute_donation_recipe(amt, decimals=6, slots=tier_slots, days=tier_days)
    assert explicit_recipe == compute_donation_recipe(amt, decimals=6)

    explicit_quote = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=m_ev.id,
        sponsor_address=_GOLDEN_DONOR,
        chain_id=8453,
        token="USDC",
        amount_or_atomic=amt,
        start_at=_GOLDEN_START_AT,
        verifiers=verifiers,
        threshold=2,
        slots=tier_slots,
        days=tier_days,
    )
    assert explicit_quote == default_quote


def test_custom_recipe_floor_all_pairs_and_examples() -> None:
    assert DONATION_CUSTOM_SLOTS == (1, 2, 3, 4, 5)
    assert DONATION_CUSTOM_DAYS == (7, 14, 25, 50, 100)
    assert DONATION_MIN_PER_CHECK_CENTS == 5
    for cid in evm.MAINNET_ESCROW_CHAIN_IDS:
        assert DONATION_MIN_PER_CHECK_CENTS_BY_CHAIN[cid] == 5
        assert donation_min_per_check_cents(cid) == 5
    assert donation_min_per_check_cents(31337) == 5
    assert donation_min_per_check_cents(None) == 5

    # Every pair: accepted at minimum; 1 cent below rejected with exact message.
    for slots in DONATION_CUSTOM_SLOTS:
        for days in DONATION_CUSTOM_DAYS:
            min_cents = min_custom_budget_cents(slots, days)
            min_str = f"{min_cents // 100}.{min_cents % 100:02d}"
            r = compute_donation_recipe(min_str, decimals=6, slots=slots, days=days)
            assert r.max_slots == slots
            assert r.duration_epochs == days * 2
            assert r.duration_s == days * 86400
            assert r.version == DONATION_RECIPE_VERSION

            below_cents = min_cents - 1
            below_str = f"{below_cents // 100}.{below_cents % 100:02d}"
            seeder_word = "seeder" if slots == 1 else "seeders"
            exp_msg = (
                "minimum donation is $5.00"
                if min_cents == 500
                else f"{slots} {seeder_word} for {days} days needs at least ${min_str}"
            )
            with pytest.raises(DonationRecipeError) as exc_info:
                compute_donation_recipe(below_str, decimals=6, slots=slots, days=days)
            assert str(exc_info.value) == exp_msg

    # Section 5 custom examples
    r1 = compute_donation_recipe("5", decimals=6, slots=1, days=7)
    assert r1.amount_per_epoch_atomic == 357_142
    assert r1.amount_per_epoch == "0.357142"
    assert r1.budget_atomic - r1.amount_per_epoch_atomic * r1.max_slots * r1.duration_epochs == 12
    assert r1.duration_s + r1.claim_grace_s == 1_814_400

    r2 = compute_donation_recipe("10", decimals=6, slots=3, days=14)
    assert r2.amount_per_epoch_atomic == 119_047
    assert r2.amount_per_epoch == "0.119047"
    assert r2.budget_atomic - r2.amount_per_epoch_atomic * r2.max_slots * r2.duration_epochs == 52
    assert r2.duration_s + r2.claim_grace_s == 2_419_200

    r3 = compute_donation_recipe("12.50", decimals=6, slots=5, days=25)
    assert r3.amount_per_epoch_atomic == 50_000
    assert r3.amount_per_epoch == "0.05"
    assert r3.budget_atomic - r3.amount_per_epoch_atomic * r3.max_slots * r3.duration_epochs == 0
    assert r3.duration_s + r3.claim_grace_s == 3_369_600

    with pytest.raises(
        DonationRecipeError, match=r"^5 seeders for 25 days needs at least \$12\.50$"
    ):
        compute_donation_recipe("5", decimals=6, slots=5, days=25)


def test_custom_recipe_remainders_verify_all_25_pairs_and_large_amounts() -> None:
    pub_kp, verifiers, m_ev, m_body = _fixed_golden_inputs()

    for slots in DONATION_CUSTOM_SLOTS:
        for days in DONATION_CUSTOM_DAYS:
            quote = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=m_body,
                manifest_event_id=m_ev.id,
                sponsor_address=_GOLDEN_DONOR,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="50.01",
                start_at=_GOLDEN_START_AT,
                verifiers=verifiers,
                threshold=2,
                slots=slots,
                days=days,
            )
            r = quote.recipe
            divisor = slots * days * 2
            remainder = r.budget_atomic - r.amount_per_epoch_atomic * divisor
            assert 0 <= remainder < divisor <= 1000
            ev = build_donation_offer_event(pub_kp, quote, created_at=_GOLDEN_START_AT)
            verified = verify_bounty_offer(ev)
            assert verified == quote.offer_body

    # 1 seeder x 50 days and 2 seeders x 25 days: equal rate, different salt and ids
    q_1x50 = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=m_ev.id,
        sponsor_address=_GOLDEN_DONOR,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10",
        start_at=_GOLDEN_START_AT,
        verifiers=verifiers,
        threshold=2,
        slots=1,
        days=50,
    )
    q_2x25 = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=m_ev.id,
        sponsor_address=_GOLDEN_DONOR,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10",
        start_at=_GOLDEN_START_AT,
        verifiers=verifiers,
        threshold=2,
        slots=2,
        days=25,
    )
    assert q_1x50.recipe.amount_per_epoch_atomic == q_2x25.recipe.amount_per_epoch_atomic
    assert q_1x50.salt != q_2x25.salt
    assert q_1x50.bounty_id != q_2x25.bounty_id
    assert q_1x50.bounty_id_bytes32 != q_2x25.bounty_id_bytes32

    # No upper cap: $10,000 and $1,000,000 work with custom pairs
    for big_amt in ("10000", "1000000"):
        r_big = compute_donation_recipe(big_amt, decimals=6, slots=3, days=100)
        assert r_big.is_large_donation is True
        assert r_big.max_slots == 3
        assert r_big.duration_epochs == 200
        assert r_big.amount_per_epoch_atomic > 0


def test_custom_choice_validation_and_iter_custom_recipes() -> None:
    assert parse_donation_choice(None, None) is None
    assert parse_donation_choice("3", "14") == (3, 14)

    for s_arg, d_arg, expected_msg in (
        ("3", None, "slots and days must be provided together"),
        (None, "14", "slots and days must be provided together"),
        ("01", "14", "invalid slots parameter (expected one of 1, 2, 3, 4, 5)"),
        ("+1", "14", "invalid slots parameter (expected one of 1, 2, 3, 4, 5)"),
        ("1.0", "14", "invalid slots parameter (expected one of 1, 2, 3, 4, 5)"),
        ("", "14", "invalid slots parameter (expected one of 1, 2, 3, 4, 5)"),
        (" 1 ", "14", "invalid slots parameter (expected one of 1, 2, 3, 4, 5)"),
        ("\u0661", "14", "invalid slots parameter (expected one of 1, 2, 3, 4, 5)"),
        ("6", "14", "invalid slots parameter (expected one of 1, 2, 3, 4, 5)"),
        ("3", "07", "invalid days parameter (expected one of 7, 14, 25, 50, 100)"),
        ("3", "+7", "invalid days parameter (expected one of 7, 14, 25, 50, 100)"),
        ("3", "7.0", "invalid days parameter (expected one of 7, 14, 25, 50, 100)"),
        ("3", "", "invalid days parameter (expected one of 7, 14, 25, 50, 100)"),
        ("3", "30", "invalid days parameter (expected one of 7, 14, 25, 50, 100)"),
    ):
        with pytest.raises(DonationRecipeError) as exc_info:
            parse_donation_choice(s_arg, d_arg)
        assert str(exc_info.value) == expected_msg

    # Bad types, partial pairs, off-menu values rejected by compute_donation_recipe
    for bad_kwargs in (
        {"slots": 3, "days": None},
        {"slots": None, "days": 14},
        {"slots": True, "days": 14},
        {"slots": 3, "days": False},
        {"slots": "3", "days": 14},
        {"slots": 3, "days": "14"},
        {"slots": 3.0, "days": 14},
        {"slots": 0, "days": 14},
        {"slots": 6, "days": 14},
        {"slots": 3, "days": 30},
    ):
        with pytest.raises(DonationRecipeError):
            compute_donation_recipe("50", decimals=6, **bad_kwargs)  # type: ignore[arg-type]

    # iter_custom_donation_recipes: $5 yields 10 non-default qualifying pairs; $50 yields 24
    r5 = list(iter_custom_donation_recipes(5_000_000, decimals=6, min_per_check_cents=5))
    pairs5 = [(r.max_slots, r.duration_s // 86400) for r in r5]
    assert len(pairs5) == 10
    assert (2, 25) not in pairs5
    assert pairs5 == [
        (1, 7),
        (1, 14),
        (1, 25),
        (1, 50),
        (2, 7),
        (2, 14),
        (3, 7),
        (3, 14),
        (4, 7),
        (5, 7),
    ]

    r50 = list(iter_custom_donation_recipes(50_000_000, decimals=6, min_per_check_cents=5))
    pairs50 = [(r.max_slots, r.duration_s // 86400) for r in r50]
    assert len(pairs50) == 24
    assert (5, 25) not in pairs50
    expected_50 = [
        (s, d) for s in DONATION_CUSTOM_SLOTS for d in DONATION_CUSTOM_DAYS if (s, d) != (5, 25)
    ]
    assert pairs50 == expected_50


def test_custom_js_python_golden_salt_and_escrow_id_parity() -> None:
    """Pin the two custom golden vectors shared with tests/test_donate_js.mjs."""
    donor = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    verifiers = [
        {"address": "0x1111111111111111111111111111111111111111", "nostr_pubkey": "1" * 64},
        {"address": "0x2222222222222222222222222222222222222222", "nostr_pubkey": "2" * 64},
        {"address": "0x3333333333333333333333333333333333333333", "nostr_pubkey": "3" * 64},
    ]
    pub_pk = "a" * 64
    manifest_event_id = "e" * 64
    manifest_dig = "b" * 64
    repo = "org/model"
    revision = "d" * 40
    btmh = "f" * 64
    start_at = 1_800_000_000
    tok = evm.resolve_token_spec(8453, "USDC")
    assert tok is not None

    vectors = [
        (
            "5",
            1,
            7,
            "0x0ca982fa4bbd6dfc1c459ddbe7f341632ce790b2c9850a71577583f19ed7f0e4",
            "0xf6af8b0c5d0aca74e175137b3963b851f380335a2fa15f13a99f4762ce0f1dc1",
        ),
        (
            "10",
            3,
            14,
            "0x5558dc6b513fd3b3ab59221d7248788790080e51653bfbe157691ebe47682dfa",
            "0x57474f877cb71a5afc41b654d14a49953a5393915396d11b65c06529388e3149",
        ),
    ]
    for amt, slots, days, exp_salt, exp_bid32 in vectors:
        recipe = compute_donation_recipe(amt, decimals=tok.decimals, slots=slots, days=days)
        end_at = start_at + recipe.duration_s
        claim_deadline = end_at + recipe.claim_grace_s
        nonce = derive_donation_offer_nonce(manifest_event_id, version=recipe.version)
        body, _, _ = build_escrow_offer_draft(
            pub_pk,
            manifest_dig=manifest_dig,
            btmh=btmh,
            revision=revision,
            chain_asset=tok.ticker,
            amount_per_epoch=recipe.amount_per_epoch,
            max_slots=recipe.max_slots,
            budget=recipe.budget,
            epoch_length_s=recipe.epoch_length_s,
            start_at=start_at,
            end_at=end_at,
            challenge_deadline_s=recipe.challenge_deadline_s,
            k_blocks=recipe.k_blocks,
            repo=repo,
            manifest_event_id=manifest_event_id,
            status="active",
            settlement={
                "mode": evm.ESCROW_MODE_EVM_V1,
                "chain_id": 8453,
                "contract": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                "token": tok.address,
                "sponsor_address": donor,
                "offer_nonce": nonce,
                "verifiers": verifiers,
                "threshold": 2,
                "claim_deadline": claim_deadline,
            },
        )
        assert body["settlement"]["salt"] == exp_salt
        assert body["settlement"]["bounty_id_bytes32"] == exp_bid32
