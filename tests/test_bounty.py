"""Step 15 tests (D10): availability bounty events, BEP 52 Merkle proofs, BT retrieval probe, Sybil/slot/budget bounds."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import socket
import struct
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from shardbee.bounty import (
    BountyCoordinator,
    BountyEventError,
    PadChallengeError,
    ProofError,
    SlotError,
    answer_challenge,
    build_bounty_accept,
    build_bounty_offer,
    build_challenge,
    build_response,
    derive_peer_id,
    manifest_digest,
    peer_fingerprint_for,
    probe_bt_block,
    prove_block_from_disk,
    subnet_prefix,
    validate_payout_address,
    verify_attestation,
    verify_bounty_accept,
    verify_bounty_offer,
    verify_bounty_voucher,
    verify_proof_response,
    verify_slot_assignment,
)
from shardbee.constants import KIND_BOUNTY_ACCEPT, KIND_BOUNTY_OFFER, get_paths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.manifest import build_native_release, jcs_canonicalize
from shardbee.nostr import Event, KeyPair, RelayPool, sign_event
from shardbee.payments.escrow import evm_address_from_privkey
from shardbee.publish import publish_dir
from shardbee.seeding import SeedingConfig
from shardbee.store import Store
from shardbee.torrent.profile import BlockHashes, build_from, from_folder, parse_torrent
from tests.fakes.relay import FakeRelay

_EVM_ADDR_1 = "0x1111111111111111111111111111111111111111"
_EVM_ADDR_2 = "0x2222222222222222222222222222222222222222"
_EVM_ADDR_3 = "0x3333333333333333333333333333333333333333"
_EVM_ADDR_4 = "0x4444444444444444444444444444444444444444"
_EVM_ADDR_5 = "0x5555555555555555555555555555555555555555"
_SPONSOR_EVM = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_VERIFIER_EVM_PK = "0x" + "77" * 32
_VERIFIER_EVM_ADDR = evm_address_from_privkey(_VERIFIER_EVM_PK)
_SOL_ADDR_1 = "11111111111111111111111111111111"  # 32 zero bytes in base58


def _make_model_dir(root: Path) -> Path:
    """Create a safe multi-file model with >= 6 regular pieces at plen=32768 (including short, padded, multi-piece)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text(
        json.dumps({"model_type": "tiny", "hidden_size": 16}) + "\n", encoding="utf-8"
    )
    (root / "README.md").write_text("# Tiny Bounty Model\n" * 40, encoding="utf-8")
    (root / "vocab.txt").write_text(
        "\n".join(f"tok_{i}" for i in range(4000)) + "\n", encoding="utf-8"
    )
    tbytes = bytes((i * 37 + 11) % 256 for i in range(140_000))  # ~4.3 pieces at 32 KiB
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tbytes)], "data_offsets": [0, len(tbytes)]}}
    ).encode()
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + tbytes)
    return root


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_offer(
    sponsor: KeyPair,
    body: dict,
    *,
    btmh: str,
    max_slots: int = 3,
    budget: str | None = None,
    amount: str = "0.50",
    chain_asset: str = "polygon/usdc",
    start_at: int = 1_700_000_000,
    epoch_length_s: int = 3600,
    duration_epochs: int = 10,
    deadline_s: int = 5,
    k_blocks: int = 4,
) -> Event:
    end_at = start_at + duration_epochs * epoch_length_s
    min_budget = Decimal(amount) * Decimal(max_slots) * Decimal(duration_epochs)
    eff_budget = str(max(Decimal(budget), min_budget)) if budget is not None else str(min_budget)
    return build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=btmh,
        revision=body["revision"],
        chain_asset=chain_asset,
        amount_per_epoch=amount,
        max_slots=max_slots,
        budget=eff_budget,
        epoch_length_s=epoch_length_s,
        start_at=start_at,
        end_at=end_at,
        challenge_deadline_s=deadline_s,
        k_blocks=k_blocks,
        repo=body["repo"],
        manifest_event_id="0" * 64,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
            "sponsor_address": _SPONSOR_EVM,
            "verifiers": [{"address": _VERIFIER_EVM_ADDR, "nostr_pubkey": sponsor.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": end_at + 14 * 86_400,
        },
        created_at=start_at,
    )


def test_bounty_events_strict_fields_addresses_and_relay_roundtrip(tmp_path: Path) -> None:
    """Events validate strictly: EVM+Solana addresses, no unexpected extra fields allowed, relay + store roundtrip."""
    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    src = _make_model_dir(tmp_path / "src")
    _, body, built = build_native_release(
        sponsor, src, repo="bounty-m", license_spdx="Apache-2.0", plen=32768
    )

    # EVM and Solana payout addresses validate; invalid addresses rejected
    assert validate_payout_address("polygon/usdc", _EVM_ADDR_1) == _EVM_ADDR_1
    assert validate_payout_address("sol/usdc", _SOL_ADDR_1) == _SOL_ADDR_1
    with pytest.raises(BountyEventError):
        validate_payout_address("polygon/usdc", "not-an-evm-address")
    with pytest.raises(BountyEventError):
        validate_payout_address("sol/usdc", _EVM_ADDR_1)
    with pytest.raises(BountyEventError):
        validate_payout_address("polygon/btc", _EVM_ADDR_1)

    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="sol/usdc",
        amount_per_epoch="0.50",
        max_slots=3,
        budget="2.00",
        epoch_length_s=3600,
        start_at=1_700_000_000,
        end_at=1_700_000_000 + 10 * 3600,
        challenge_deadline_s=5,
        k_blocks=4,
        repo=body["repo"],
        created_at=1_700_000_000,
    )
    offer = verify_bounty_offer(offer_ev, expected_pubkey=sponsor.pubkey_hex)
    assert offer["chain_asset"] == "sol/usdc" and offer["k_blocks"] == 4

    acc_ev = build_bounty_accept(
        seeder,
        bounty_id=offer["bounty_id"],
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="93.184.216.10:6881",
        payout_address=_SOL_ADDR_1,
        chain_asset="sol/usdc",
    )
    acc = verify_bounty_accept(acc_ev, chain_asset="sol/usdc", expected_pubkey=seeder.pubkey_hex)
    assert set(acc.keys()) == {
        "schema",
        "bounty_id",
        "btmh",
        "endpoint",
        "peer_id",
        "payout_address",
    }

    # Strict protocol fields only: any unexpected extra field in Accept is strictly rejected!
    extra_body = {**acc, "country": "US"}
    extra_ev = sign_event(
        seeder, KIND_BOUNTY_ACCEPT, jcs_canonicalize(extra_body), [["d", offer["bounty_id"]]]
    )
    with pytest.raises(BountyEventError, match="unexpected extra fields"):
        verify_bounty_accept(extra_ev, chain_asset="sol/usdc")

    # BlockHashes sidecar produces IDENTICAL siblings to prove_block_from_disk!
    meta = parse_torrent(built.raw)
    with BlockHashes() as bh:
        paths = [f.path.split("/") for f in meta.regular_files]
        build_from(meta.name, from_folder(src, paths), [], meta.piece_length, blocks=bh)
        p_disk = prove_block_from_disk(src, meta, body, "model.safetensors", 3)
        p_sidecar = prove_block_from_disk(src, meta, body, "model.safetensors", 3, block_hashes=bh)
        assert p_disk == p_sidecar

    # Relay & SQLite store roundtrip for bounty events
    async def _relay_check() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                assert (await pool.publish(offer_ev))[relay.url][0]
                assert (await pool.publish(acc_ev))[relay.url][0]
                queried = await pool.query(
                    [{"kinds": [KIND_BOUNTY_OFFER, KIND_BOUNTY_ACCEPT], "#d": [offer["bounty_id"]]}]
                )
                assert {e.id for e in queried} == {offer_ev.id, acc_ev.id}
                with Store(tmp_path / "b.sqlite3") as st:
                    for ev in queried:
                        assert st.upsert_bounty_event(ev, offer["bounty_id"])
                    assert len(st.list_bounty_events(bounty_id=offer["bounty_id"])) == 2

    asyncio.run(_relay_check())


@pytest.mark.timeout(30)
def test_honest_seeder_passes_with_live_bt_probe_and_budget_bounds(tmp_path: Path) -> None:
    """Honest LibtorrentEngine seeder passes k=4 Merkle proof + real loopback BT retrieval probe; budget never exceeded."""
    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    src = _make_model_dir(tmp_path / "src")
    _, body, built = build_native_release(
        sponsor, src, repo="honest-m", license_spdx="MIT", plen=32768
    )
    meta = parse_torrent(built.raw)

    seed_root = tmp_path / "seeder_data"
    rev_dir = seed_root / meta.name
    rev_dir.mkdir(parents=True)
    for rel in built.file_sizes:
        (rev_dir / rel).write_bytes((src / rel).read_bytes())

    t0 = 1_700_000_000
    # Budget = 1.00, amount_per_epoch = 0.50 -> exactly 2 paid epochs allowed!
    offer_ev = _make_offer(
        sponsor,
        body,
        btmh=built.btmh,
        max_slots=1,
        duration_epochs=2,
        budget="1.00",
        amount="0.50",
        start_at=t0,
    )
    offer = verify_bounty_offer(offer_ev)
    coord = BountyCoordinator(
        sponsor,
        offer_ev,
        meta=meta,
        manifest_body=body,
        allow_loopback=True,
        verifier_evm_privkey=_VERIFIER_EVM_PK,
    )

    async def _run() -> None:
        scfg = SessionConfig(
            listen_interfaces="127.0.0.1:0",
            allow_loopback_urls=True,
            peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
        )
        with LibtorrentEngine(scfg) as eng:
            key = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(key, timeout=15.0)
            assert eng.status(key).is_seeding

            endpoint = f"127.0.0.1:{eng.listen_port}"
            acc_ev = build_bounty_accept(
                seeder,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=endpoint,
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
            )
            slot = coord.enrol_seeder(acc_ev)
            assert (
                slot.slot_index == 0
                and verify_slot_assignment(slot.slot_event, expected_pubkey=sponsor.pubkey_hex)[
                    "status"
                ]
                == "assigned"
            )

            # Epoch 0 & Epoch 1 pass with real BEP 52 Merkle proof + real direct BT block retrieval!
            for ep in (0, 1):
                now = t0 + ep * 3600 + 100
                ch_ev = coord.issue_challenge(seeder.pubkey_hex, now=now)
                resp_ev = answer_challenge(
                    seeder,
                    ch_ev,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    data_dir=seed_root,
                    peer_id=derive_peer_id(seeder.pubkey_hex),
                    now=now + 1,
                )
                v_ev = await coord.evaluate_response(
                    ch_ev, resp_ev, current_epoch=ep, received_at=now + 2
                )
                assert v_ev is not None and coord.last_eval_reason == "ok"
                vb = verify_bounty_voucher(v_ev, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)
                assert vb["through_epoch"] == ep
                assert int(vb["cumulative_amount"]) == (ep + 1) * 500_000
                rows_ep = [
                    r
                    for r in coord.ledger.list_escrow_awards(offer["bounty_id"])
                    if r["epoch"] == ep
                ]
                assert (
                    len(rows_ep) == 1
                    and int(rows_ep[0]["amount_atomic"]) == 500_000
                    and rows_ep[0]["seeder_evm"] == _EVM_ADDR_1
                )

            assert coord.spent_budget == Decimal("1.00") and coord.remaining_budget == Decimal(
                "0.00"
            )
            # Budget exhausted -> issue_challenge refused within window too!
            coord.attested_epochs.discard((1, seeder.pubkey_hex))
            with pytest.raises(SlotError, match="budget exhausted"):
                coord.issue_challenge(seeder.pubkey_hex, now=t0 + 3600 + 100)

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_bounty_all_adversarial_failures(tmp_path: Path) -> None:
    """Fail: missing data, too slow, forged signature, replay, stale epoch, pad challenge, answers proofs but serves no BT."""
    sponsor, seeder, attacker = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    src = _make_model_dir(tmp_path / "src")
    _, body, built = build_native_release(
        sponsor, src, repo="adv-m", license_spdx="Apache-2.0", plen=32768
    )
    meta = parse_torrent(built.raw)

    seed_root = tmp_path / "seeder_data"
    rev_dir = seed_root / meta.name
    rev_dir.mkdir(parents=True)
    for rel in built.file_sizes:
        (rev_dir / rel).write_bytes((src / rel).read_bytes())

    t0 = 1_700_000_000
    offer_ev = _make_offer(
        sponsor,
        body,
        btmh=built.btmh,
        max_slots=2,
        budget="10.00",
        amount="0.50",
        start_at=t0,
        deadline_s=2,
    )
    offer = verify_bounty_offer(offer_ev)

    async def _run() -> None:
        # Start a live honest seeder for the non-BT failure tests, plus a --no-seed Daemon and a closed port!
        scfg = SessionConfig(
            listen_interfaces="127.0.0.1:0",
            allow_loopback_urls=True,
            peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
        )
        with LibtorrentEngine(scfg) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            live_ep = f"127.0.0.1:{eng.listen_port}"

            acc_ev = build_bounty_accept(
                seeder,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=live_ep,
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
            )

            def _fresh_coord() -> BountyCoordinator:
                c = BountyCoordinator(
                    sponsor,
                    offer_ev,
                    meta=meta,
                    manifest_body=body,
                    allow_loopback=True,
                    verifier_evm_privkey=_VERIFIER_EVM_PK,
                )
                c.enrol_seeder(acc_ev)
                return c

            coord = _fresh_coord()

            # 1. Missing data: deleted file on disk fails answer_challenge AND corrupt/fabricated bytes fail verification!
            missing_dir = tmp_path / "missing_data"
            (missing_dir / meta.name).mkdir(parents=True)
            (missing_dir / meta.name / "config.json").write_bytes(
                (src / "config.json").read_bytes()
            )
            ch0 = coord.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 10)
            with pytest.raises(ProofError) as exc_miss:
                answer_challenge(
                    seeder,
                    ch0,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    data_dir=missing_dir,
                    peer_id=derive_peer_id(seeder.pubkey_hex),
                    now=t0 + 11,
                )
            assert exc_miss.value.code == "missing_data"

            honest_r0 = answer_challenge(
                seeder,
                ch0,
                sponsor_pubkey=sponsor.pubkey_hex,
                meta=meta,
                manifest_body=body,
                data_dir=seed_root,
                peer_id=derive_peer_id(seeder.pubkey_hex),
                now=t0 + 11,
            )
            bad_proofs = json.loads(honest_r0.content)["proofs"]
            raw0 = bytearray(base64.b64decode(bad_proofs[0]["block_b64"]))
            raw0[0] ^= 0xFF
            bad_proofs[0]["block_b64"] = base64.b64encode(bytes(raw0)).decode("ascii")
            ch0_d = json.loads(ch0.content)
            corrupt_r0 = build_response(
                seeder,
                sponsor_pubkey=sponsor.pubkey_hex,
                bounty_id=offer["bounty_id"],
                challenge_id=ch0_d["challenge_id"],
                challenge_event_id=ch0.id,
                epoch=0,
                nonce=ch0_d["nonce"],
                responded_at=t0 + 11,
                peer_id=derive_peer_id(seeder.pubkey_hex),
                proofs=bad_proofs,
            )
            c_corrupt = _fresh_coord()
            v_corrupt = await c_corrupt.evaluate_response(
                ch0, corrupt_r0, current_epoch=0, received_at=t0 + 11
            )
            assert v_corrupt is None and c_corrupt.last_eval_reason != "ok"

            # 2. Too slow: response arrives after deadline_at (or None)!
            c_slow = _fresh_coord()
            assert (
                await c_slow.evaluate_response(
                    ch0, honest_r0, current_epoch=0, received_at=ch0_d["deadline_at"] + 1
                )
                is None
            )
            assert c_slow.last_eval_reason == "too_slow"
            c_none = _fresh_coord()
            assert (
                await c_none.evaluate_response(
                    ch0, None, current_epoch=0, received_at=ch0_d["deadline_at"] + 1
                )
                is None
            )
            assert c_none.last_eval_reason == "too_slow"

            # 3. Forged signature: response signed by attacker OR tampered sig fails!
            forged_r0 = build_response(
                attacker,
                sponsor_pubkey=sponsor.pubkey_hex,
                bounty_id=offer["bounty_id"],
                challenge_id=ch0_d["challenge_id"],
                challenge_event_id=ch0.id,
                epoch=0,
                nonce=ch0_d["nonce"],
                responded_at=t0 + 11,
                peer_id=derive_peer_id(attacker.pubkey_hex),
                proofs=json.loads(honest_r0.content)["proofs"],
            )
            c_forg = _fresh_coord()
            assert (
                await c_forg.evaluate_response(ch0, forged_r0, current_epoch=0, received_at=t0 + 11)
                is None
            )
            assert c_forg.last_eval_reason == "forged_signature"
            tampered_ev = Event(
                honest_r0.id,
                honest_r0.pubkey,
                honest_r0.created_at,
                honest_r0.kind,
                honest_r0.tags,
                honest_r0.content,
                "00" * 64,
            )
            c_tamp = _fresh_coord()
            assert (
                await c_tamp.evaluate_response(
                    ch0, tampered_ev, current_epoch=0, received_at=t0 + 11
                )
                is None
            )
            assert c_tamp.last_eval_reason == "forged_signature"

            # 4. Stale epoch: challenge for epoch 0 evaluated in epoch 1 is rejected BEFORE verdict branch (#21)!
            with pytest.raises(BountyEventError, match="epoch"):
                await _fresh_coord().evaluate_response(
                    ch0, honest_r0, current_epoch=1, received_at=t0 + 11
                )
            with pytest.raises(ProofError) as exc_stale:
                verify_proof_response(
                    ch0,
                    honest_r0,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    seeder_pubkey=seeder.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    current_epoch=1,
                    received_at=t0 + 11,
                    expected_k=int(offer["k_blocks"]),
                    expected_peer_id=derive_peer_id(seeder.pubkey_hex),
                    expected_bounty_id=offer["bounty_id"],
                )
            assert exc_stale.value.code == "stale_epoch"

            # 5. Replay: pass epoch 0 legitimately, then replay SAME (ch0, honest_r0) -> returns existing passed voucher (never overwrites with failed!)
            v_ok = await coord.evaluate_response(
                ch0, honest_r0, current_epoch=0, received_at=t0 + 11
            )
            assert v_ok is not None
            verify_bounty_voucher(v_ok, offer=offer, sponsor_pubkey=sponsor.pubkey_hex)
            v_rep = await coord.evaluate_response(
                ch0, honest_r0, current_epoch=0, received_at=t0 + 11
            )
            assert v_rep is not None and v_rep.id == v_ok.id
            assert len(coord.ledger.list_escrow_awards(offer["bounty_id"])) == 1
            with pytest.raises(ProofError) as exc_rep:
                verify_proof_response(
                    ch0,
                    honest_r0,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    seeder_pubkey=seeder.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    current_epoch=0,
                    received_at=t0 + 11,
                    seen_challenges=coord.seen_challenges,
                )
            assert exc_rep.value.code == "replay"
            # L10: Cross-bounty replay (challenge from bounty A submitted to sponsor's higher-paying bounty B on same btmh) fails!
            offer_b = _make_offer(
                sponsor,
                body,
                btmh=built.btmh,
                max_slots=2,
                budget="50.00",
                amount="5.00",
                start_at=t0 + 1,
            )
            coord_b = BountyCoordinator(
                sponsor, offer_b, meta=meta, manifest_body=body, allow_loopback=True
            )
            coord_b.enrol_seeder(
                build_bounty_accept(
                    seeder,
                    bounty_id=verify_bounty_offer(offer_b)["bounty_id"],
                    sponsor_pubkey=sponsor.pubkey_hex,
                    btmh=built.btmh,
                    endpoint=live_ep,
                    payout_address=_EVM_ADDR_1,
                    chain_asset="polygon/usdc",
                )
            )
            # Cross-bounty challenge rejected BEFORE verdict branch (#21); proof verifier also rejects replay!
            with pytest.raises(BountyEventError, match="bounty_id"):
                await coord_b.evaluate_response(
                    ch0, honest_r0, current_epoch=0, received_at=t0 + 11
                )
            with pytest.raises(ProofError) as exc_xb:
                verify_proof_response(
                    ch0,
                    honest_r0,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    seeder_pubkey=seeder.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    current_epoch=0,
                    received_at=t0 + 11,
                    expected_k=int(offer["k_blocks"]),
                    expected_peer_id=derive_peer_id(seeder.pubkey_hex),
                    expected_bounty_id=verify_bounty_offer(offer_b)["bounty_id"],
                )
            assert exc_xb.value.code == "replay"

            # 6. Pad challenge: targeting a .pad/ file fails on BOTH seeder responder AND verifier!
            pad_entry = next(f for f in meta.files if f.is_pad)
            pad_picks = [
                {
                    "file_path": pad_entry.path,
                    "piece_index": pad_entry.piece_offset // meta.piece_length,
                    "block_index": 0,
                },
                *ch0_d["picks"][1:],
            ]
            pad_ch = build_challenge(
                sponsor,
                bounty_id=offer["bounty_id"],
                btmh=built.btmh,
                challenge_id="a" * 32,
                epoch=2,
                seeder_pubkey=seeder.pubkey_hex,
                nonce="b" * 64,
                issued_at=t0 + 7200,
                deadline_at=t0 + 7205,
                picks=pad_picks,
            )
            with pytest.raises(PadChallengeError):
                answer_challenge(
                    seeder,
                    pad_ch,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    meta=meta,
                    manifest_body=body,
                    data_dir=seed_root,
                    peer_id=derive_peer_id(seeder.pubkey_hex),
                    now=t0 + 7201,
                )
            fake_pad_resp = build_response(
                seeder,
                sponsor_pubkey=sponsor.pubkey_hex,
                bounty_id=offer["bounty_id"],
                challenge_id="a" * 32,
                challenge_event_id=pad_ch.id,
                epoch=2,
                nonce="b" * 64,
                responded_at=t0 + 7201,
                peer_id=derive_peer_id(seeder.pubkey_hex),
                proofs=[
                    {
                        "file_path": pad_entry.path,
                        "piece_index": pad_picks[0]["piece_index"],
                        "block_index": 0,
                        "block_b64": base64.b64encode(b"\x00" * 16).decode(),
                        "siblings": [],
                    },
                    *json.loads(honest_r0.content)["proofs"][1:],
                ],
            )
            assert (
                await coord.evaluate_response(
                    pad_ch, fake_pad_resp, current_epoch=2, received_at=t0 + 7201
                )
                is None
            )
            assert coord.last_eval_reason == "pad_challenge"

            # 7a. "Answers proofs but serves no BT" (closed BT port): proof passes locally, BT probe FAILS!
            closed_ep = f"127.0.0.1:{_unused_loopback_port()}"
            coord_nobt = BountyCoordinator(
                sponsor,
                offer_ev,
                meta=meta,
                manifest_body=body,
                allow_loopback=True,
                verifier_evm_privkey=_VERIFIER_EVM_PK,
            )
            coord_nobt.enrol_seeder(
                build_bounty_accept(
                    seeder,
                    bounty_id=offer["bounty_id"],
                    sponsor_pubkey=sponsor.pubkey_hex,
                    btmh=built.btmh,
                    endpoint=closed_ep,
                    payout_address=_EVM_ADDR_1,
                    chain_asset="polygon/usdc",
                )
            )
            ch_nobt = coord_nobt.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 20)
            resp_nobt = answer_challenge(
                seeder,
                ch_nobt,
                sponsor_pubkey=sponsor.pubkey_hex,
                meta=meta,
                manifest_body=body,
                data_dir=seed_root,
                peer_id=derive_peer_id(seeder.pubkey_hex),
                now=t0 + 21,
            )
            v_nobt = await coord_nobt.evaluate_response(
                ch_nobt, resp_nobt, current_epoch=0, received_at=t0 + 21
            )
            assert v_nobt is None and coord_nobt.last_eval_reason == "bt_unreachable"
            assert coord_nobt.ledger.list_escrow_awards(offer["bounty_id"]) == []

            # 7b. "Answers proofs but serves no BT" (live --no-seed Daemon refuses to upload over BT): probe FAILS!
            ns_paths = get_paths(tmp_path / "noseed_home")
            ns_cfg = DaemonConfig(
                paths=ns_paths,
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream="http://127.0.0.1:9",
                allow_hf_fallback=False,
                allow_loopback=True,
                enforce_profile_plen=False,
                emit_notice=False,
                seeding=SeedingConfig(seed_enabled=False),
            )
            async with Daemon(ns_cfg) as ns_daemon:
                pub_ns = await publish_dir(
                    src,
                    repo="ns-bounty",
                    license_spdx="MIT",
                    paths=ns_paths,
                    keypair=seeder,
                    plen=32768,
                    daemon=ns_daemon,
                    allow_loopback=True,
                )
                ns_meta = parse_torrent(pub_ns.torrent_bytes)
                ns_body = json.loads(pub_ns.manifest_event.content)
                res_ns = await probe_bt_block(
                    endpoint=f"127.0.0.1:{ns_daemon.engine.listen_port}",
                    meta=ns_meta,
                    manifest_body=ns_body,
                    file_path="model.safetensors",
                    block_index=0,
                    timeout=1.0,
                    allow_loopback=True,
                )
                assert res_ns.ok is False

            # 7c. Wrong peer_id bound on live BT port (outsourcing/hijack): probe FAILS with bt_peer_id_mismatch!
            res_pid = await probe_bt_block(
                endpoint=live_ep,
                meta=meta,
                manifest_body=body,
                file_path="model.safetensors",
                block_index=0,
                expected_peer_id=derive_peer_id(attacker.pubkey_hex),
                timeout=2.0,
                allow_loopback=True,
            )
            assert res_pid.ok is False and res_pid.reason == "bt_peer_id_mismatch"

    asyncio.run(_run())


def test_sybil_subnet_caps_and_slot_oversubscription(tmp_path: Path) -> None:
    """/24 IPv4 and /48 IPv6 Sybils get at most 1 slot; slots can never be oversubscribed."""
    sponsor = KeyPair.generate()
    s1, s2, s3, s4, s5 = (KeyPair.generate() for _ in range(5))
    src = _make_model_dir(tmp_path / "src")
    _, body, built = build_native_release(
        sponsor, src, repo="sybil-m", license_spdx="Apache-2.0", plen=32768
    )
    meta = parse_torrent(built.raw)

    offer_ev = _make_offer(sponsor, body, btmh=built.btmh, max_slots=3)
    offer = verify_bounty_offer(offer_ev)
    coord = BountyCoordinator(
        sponsor, offer_ev, meta=meta, manifest_body=body, allow_loopback=False
    )

    def _enrol(kp: KeyPair, ep: str, addr: str = _EVM_ADDR_1):
        return coord.enrol_seeder(
            build_bounty_accept(
                kp,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=ep,
                payout_address=addr,
                chain_asset="polygon/usdc",
            )
        )

    # IPv4 /24 Sybil: two seeders in 93.184.216.0/24 -> only first gets a slot!
    assert subnet_prefix("93.184.216.10") == "93.184.216.0/24"
    assert subnet_prefix("::ffff:93.184.216.99") == "93.184.216.0/24"
    sl1 = _enrol(s1, "93.184.216.10:6881", _EVM_ADDR_1)
    assert sl1.slot_index == 0
    with pytest.raises(SlotError, match="93.184.216.0/24"):
        _enrol(s2, "93.184.216.99:6882", _EVM_ADDR_2)
    # IPv4-mapped IPv6 in same /24 ALSO blocked!
    with pytest.raises(SlotError, match="93.184.216.0/24"):
        _enrol(s2, "[::ffff:93.184.216.42]:6882", _EVM_ADDR_2)

    # Same seeder updating its own endpoint keeps its existing slot (doesn't consume a 2nd slot!); changing pinned payout_address is refused!
    sl1_upd = _enrol(s1, "93.184.216.11:6889", _EVM_ADDR_1)
    assert sl1_upd.slot_index == 0 and len(coord.slots) == 1
    with pytest.raises(SlotError, match="cannot change pinned payout_address"):
        _enrol(s1, "93.184.216.11:6889", _EVM_ADDR_2)

    # Different /24 gets slot 1!
    sl2 = _enrol(s2, "1.2.3.4:6881", _EVM_ADDR_2)
    assert sl2.slot_index == 1

    # IPv6 /48 Sybil: two seeders in 2606:2800:220::/48 -> only first gets slot 2!
    assert subnet_prefix("2606:2800:220:1::1") == "2606:2800:220::/48"
    sl3 = _enrol(s3, "[2606:2800:220:1::1]:6881", _EVM_ADDR_3)
    assert sl3.slot_index == 2
    with pytest.raises(SlotError, match="2606:2800:220::/48"):
        _enrol(s4, "[2606:2800:220:ffff::9]:6881", _EVM_ADDR_4)

    # All 3 slots full -> 4th seeder on a brand-new /24 AND brand-new /48 rejected (cannot oversubscribe)!
    assert len(coord.slots) == 3
    with pytest.raises(SlotError, match="slots are full"):
        _enrol(s4, "1.1.1.1:6881", _EVM_ADDR_4)
    with pytest.raises(SlotError, match="slots are full"):
        _enrol(s5, "[2606:2800:221::1]:6881", _EVM_ADDR_5)
    assert len(coord.slots) == 3

    # Non-public IP rejected when allow_loopback=False!
    with pytest.raises(SlotError, match="non-public IP blocked"):
        _enrol(s4, "10.0.0.5:6881", _EVM_ADDR_4)


def test_l3_concurrent_budget_oversubscription_and_slot_persistence(tmp_path: Path) -> None:
    """L3: concurrent evaluate_response across await cannot overspend budget; slots persist and cannot be evicted by Accept updates."""
    from shardbee.bounty.probe import ProbeResult

    sponsor, s1, s2 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    src = _make_model_dir(tmp_path / "src")
    _, body, built = build_native_release(sponsor, src, repo="l3-m", license_spdx="MIT", plen=32768)
    meta = parse_torrent(built.raw)
    t0 = 1_700_000_000
    offer_ev = _make_offer(
        sponsor,
        body,
        btmh=built.btmh,
        max_slots=2,
        duration_epochs=1,
        budget="1.00",
        amount="0.50",
        start_at=t0,
    )
    offer = verify_bounty_offer(offer_ev)

    async def _slow_probe(**kw):
        await asyncio.sleep(0.05)
        return ProbeResult(True, kw.get("expected_peer_id") or "", kw["expected_block"], 0.05, "ok")

    async def _run() -> None:
        coord = BountyCoordinator(
            sponsor,
            offer_ev,
            meta=meta,
            manifest_body=body,
            allow_loopback=False,
            probe_fn=_slow_probe,
            verifier_evm_privkey=_VERIFIER_EVM_PK,
        )
        # Constrain remaining atomic budget to 1 award (0.50) to exercise concurrent oversubscription guard.
        coord.budget_atomic = 500_000
        coord.enrol_seeder(
            build_bounty_accept(
                s1,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="93.184.216.10:6881",
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
            )
        )
        coord.enrol_seeder(
            build_bounty_accept(
                s2,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="1.2.3.4:6881",
                payout_address=_EVM_ADDR_2,
                chain_asset="polygon/usdc",
            )
        )
        ch1 = coord.issue_challenge(s1.pubkey_hex, epoch=0, now=t0 + 10)
        ch2 = coord.issue_challenge(s2.pubkey_hex, epoch=0, now=t0 + 10)
        r1 = answer_challenge(
            s1,
            ch1,
            sponsor_pubkey=sponsor.pubkey_hex,
            meta=meta,
            manifest_body=body,
            data_dir=src,
            peer_id=derive_peer_id(s1.pubkey_hex),
            now=t0 + 11,
        )
        r2 = answer_challenge(
            s2,
            ch2,
            sponsor_pubkey=sponsor.pubkey_hex,
            meta=meta,
            manifest_body=body,
            data_dir=src,
            peer_id=derive_peer_id(s2.pubkey_hex),
            now=t0 + 11,
        )
        v1, v2 = await asyncio.gather(
            coord.evaluate_response(ch1, r1, current_epoch=0, received_at=t0 + 11),
            coord.evaluate_response(ch2, r2, current_epoch=0, received_at=t0 + 11),
        )
        assert sum(v is not None for v in (v1, v2)) == 1
        assert coord.spent_atomic == 500_000

        # Durable SQLite ledger enforces budget atomically across separate coordinator instances + persists slots!
        from shardbee.payments import PaymentLedger

        with PaymentLedger(tmp_path / "l3_led.sqlite3") as led:
            c_a = BountyCoordinator(
                sponsor,
                offer_ev,
                meta=meta,
                manifest_body=body,
                allow_loopback=False,
                probe_fn=_slow_probe,
                ledger=led,
                verifier_evm_privkey=_VERIFIER_EVM_PK,
            )
            c_b = BountyCoordinator(
                sponsor,
                offer_ev,
                meta=meta,
                manifest_body=body,
                allow_loopback=False,
                probe_fn=_slow_probe,
                ledger=led,
                verifier_evm_privkey=_VERIFIER_EVM_PK,
            )
            c_a.budget_atomic = 500_000
            c_b.budget_atomic = 500_000
            a1 = build_bounty_accept(
                s1,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="93.184.216.10:6881",
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
                created_at=t0,
            )
            a2 = build_bounty_accept(
                s2,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="1.2.3.4:6881",
                payout_address=_EVM_ADDR_2,
                chain_asset="polygon/usdc",
                created_at=t0 + 1,
            )
            sl_a1 = c_a.enrol_seeder(a1, epoch=0)
            c_b.enrol_seeder(a2, epoch=0)
            assert len(led.list_bounty_slots(offer["bounty_id"], 0)) == 2
            ca_ch, cb_ch = (
                c_a.issue_challenge(s1.pubkey_hex, epoch=0, now=t0 + 10),
                c_b.issue_challenge(s2.pubkey_hex, epoch=0, now=t0 + 10),
            )
            ra = answer_challenge(
                s1,
                ca_ch,
                sponsor_pubkey=sponsor.pubkey_hex,
                meta=meta,
                manifest_body=body,
                data_dir=src,
                peer_id=derive_peer_id(s1.pubkey_hex),
                now=t0 + 11,
            )
            rb = answer_challenge(
                s2,
                cb_ch,
                sponsor_pubkey=sponsor.pubkey_hex,
                meta=meta,
                manifest_body=body,
                data_dir=src,
                peer_id=derive_peer_id(s2.pubkey_hex),
                now=t0 + 11,
            )
            d_v1, d_v2 = await asyncio.gather(
                c_a.evaluate_response(ca_ch, ra, current_epoch=0, received_at=t0 + 11),
                c_b.evaluate_response(cb_ch, rb, current_epoch=0, received_at=t0 + 11),
            )
            assert sum(v is not None for v in (d_v1, d_v2)) == 1
            rows = led.list_escrow_awards(offer["bounty_id"])
            assert (
                len(rows) == 1
                and int(rows[0]["amount_atomic"]) == 500_000
                and rows[0]["voucher_json"]
            )

            # Restoring prior sponsor-signed Slot preserves s1 at slot_index=0 even after a newer Accept update!
            s3 = KeyPair.generate()
            c_rest = BountyCoordinator(
                sponsor, offer_ev, meta=meta, manifest_body=body, allow_loopback=False
            )
            a1_new = build_bounty_accept(
                s1,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="93.184.216.22:6882",
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
                created_at=t0 + 100,
            )
            a3_old = build_bounty_accept(
                s3,
                bounty_id=offer["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="93.184.216.55:6881",
                payout_address=_EVM_ADDR_3,
                chain_asset="polygon/usdc",
                created_at=t0 - 50,
            )
            c_rest.restore_slot(sl_a1.slot_event, a1_new, epoch=0)
            with pytest.raises(SlotError, match="93.184.216.0/24"):
                c_rest.enrol_seeder(a3_old, epoch=0)
            assert c_rest.slots[s1.pubkey_hex].slot_index == 0

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_l8_peer_id_bound_to_seeder_key_and_daemon_privacy(tmp_path: Path) -> None:
    """L8: Accept MUST bind peer_id == derive_peer_id(seeder.pubkey); ordinary daemon does NOT leak npub-derived peer_id."""
    sponsor, victim, attacker = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    src = _make_model_dir(tmp_path / "src")
    _, body, built = build_native_release(sponsor, src, repo="l8-m", license_spdx="MIT", plen=32768)
    meta = parse_torrent(built.raw)
    t0 = 1_700_000_000
    offer_ev = _make_offer(sponsor, body, btmh=built.btmh, start_at=t0)
    offer = verify_bounty_offer(offer_ev)
    coord = BountyCoordinator(sponsor, offer_ev, meta=meta, manifest_body=body, allow_loopback=True)

    # Attacker signs Accept claiming victim's peer_id -> MUST be rejected!
    stolen_body = {
        "schema": "shardbee.bounty.accept.v1",
        "bounty_id": offer["bounty_id"],
        "btmh": built.btmh,
        "endpoint": "127.0.0.1:6881",
        "peer_id": derive_peer_id(victim.pubkey_hex),
        "payout_address": _EVM_ADDR_2,
    }
    stolen_ev = sign_event(
        attacker, KIND_BOUNTY_ACCEPT, jcs_canonicalize(stolen_body), [["d", offer["bounty_id"]]]
    )
    with pytest.raises(BountyEventError, match="peer_id"):
        verify_bounty_accept(stolen_ev, chain_asset="polygon/usdc")
    with pytest.raises(SlotError, match="peer_id"):
        coord.enrol_seeder(stolen_ev)

    # Ordinary daemon with identity key (NOT enrolled in a bounty) MUST NOT broadcast Nostr-derived peer_id!
    async def _check_privacy() -> None:
        hp = get_paths(tmp_path / "priv_home")
        from shardbee.publish import keygen

        kp = keygen(hp)
        cfg = DaemonConfig(
            paths=hp,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(cfg) as d:
            pub = await publish_dir(
                src,
                repo="priv-m",
                license_spdx="MIT",
                paths=hp,
                keypair=kp,
                plen=32768,
                daemon=d,
                allow_loopback=True,
            )
            res = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=parse_torrent(pub.torrent_bytes),
                manifest_body=json.loads(pub.manifest_event.content),
                file_path="config.json",
                block_index=0,
                timeout=3.0,
                allow_loopback=True,
            )
            assert res.ok is True and res.peer_id != derive_peer_id(kp.pubkey_hex)

    asyncio.run(_check_privacy())


def test_l16_challenge_picker_is_constant_memory_on_400gib_model() -> None:
    """L16: pick_challenge_blocks samples file piece ranges in O(#files + k) memory even on a 400 GiB release."""
    import tracemalloc

    from shardbee.bounty import pick_challenge_blocks, validate_challenge_picks
    from shardbee.torrent.profile import TorrentFileEntry, TorrentMeta

    plen = 64 * 1024 * 1024  # 64 MiB pieces
    shard_sz = 50 * 1024 * 1024 * 1024  # 50 GiB x 8 shards = 400 GiB (> 26 million 16 KiB blocks!)
    entries, m_files, off = [], [], 0
    for i in range(8):
        name = f"model-0000{i + 1}-of-00008.safetensors"
        entries.append(TorrentFileEntry(name, shard_sz, bytes([i + 1]) * 32, False, off))
        m_files.append(
            {"path": name, "size": shard_sz, "sha256": f"{i + 1:064x}", "role": "weights"}
        )
        off += shard_sz
    meta = TorrentMeta(b"i", "1" * 40, "2" * 64, "a" * 40, plen, tuple(entries), {}, (), ())
    body = {
        "files": m_files,
        "torrents": [
            {
                "btih": "1" * 40,
                "btmh": "2" * 64,
                "profile": "shardbee-1",
                "role": "own",
                "file_map": {f["path"]: f["path"] for f in m_files},
            }
        ],
    }

    tracemalloc.start()
    picks = pick_challenge_blocks(meta, body, nonce="a" * 64, k=4)
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(picks) == 4 and len({p["piece_index"] for p in picks}) == 4
    assert peak < 256 * 1024, f"expected O(k) memory, peaked at {peak} bytes"
    assert len(validate_challenge_picks(meta, body, picks, expected_k=4)) == 4


@pytest.mark.timeout(15)
def test_m3_bt_probe_stops_protocol_flood_fast(tmp_path: Path) -> None:
    """M3: hostile peer flooding unknown BT messages hits bt_protocol_flood cap immediately."""
    sponsor = KeyPair.generate()
    src = _make_model_dir(tmp_path / "src")
    _, body, built = build_native_release(sponsor, src, repo="m3-m", license_spdx="MIT", plen=32768)
    meta = parse_torrent(built.raw)

    async def _run() -> None:
        async def _flood_peer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                hs = await reader.readexactly(68)
                writer.write(hs[:48] + b"-EVIL01-000000000001")
                junk = struct.pack("!IB", 1025, 99) + b"X" * 1024
                for _ in range(200):
                    writer.write(junk)
                await writer.drain()
            except OSError:
                pass
            finally:
                writer.close()

        srv = await asyncio.start_server(_flood_peer, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            res = await probe_bt_block(
                endpoint=f"127.0.0.1:{port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                timeout=5.0,
                allow_loopback=True,
            )
            assert res.ok is False and res.reason == "bt_protocol_flood" and res.elapsed_s < 2.0

    asyncio.run(_run())


def test_l17_spec_golden_vector_verifies_end_to_end(tmp_path: Path) -> None:
    """L17: parse the embedded JSON golden vector straight from spec/SPEC.md and verify every signature and Merkle proof."""
    import re

    spec_text = (Path(__file__).resolve().parent.parent / "spec" / "SPEC.md").read_text(
        encoding="utf-8"
    )
    m = re.search(r"### 5\.4 Signed Test Vector.*?```json\s*(\{.*?\})\s*```", spec_text, re.DOTALL)
    assert m is not None, "golden test vector JSON block missing from spec/SPEC.md"
    vec = json.loads(m.group(1))

    sponsor, seeder = KeyPair.from_hex("11" * 32), KeyPair.from_hex("22" * 32)
    root = tmp_path / "vec"
    root.mkdir()
    (root / "a.txt").write_bytes(b"A" * 20)
    (root / "b.txt").write_bytes(b"B" * 20)
    (root / "c.txt").write_bytes(b"C" * 20)
    (root / "d.txt").write_bytes(b"D" * 16384 + b"E" * 20)
    ev_m, body, built = build_native_release(
        sponsor, root, repo="vec-model", license_spdx="Apache-2.0", created_at=1700000000
    )
    assert built.piece_length == 262144 == vec["piece_length"]
    from shardbee.index import Index

    with Store(":memory:") as st:
        Index(st).ingest_manifest(ev_m, torrent_bytes=built.raw, enforce_profile_plen=True)
    meta = parse_torrent(built.raw)
    assert (
        built.btmh == vec["btmh"]
        and body["revision"] == vec["revision"]
        and manifest_digest(body) == vec["manifest_digest"]
    )

    ch_ev, resp_ev, att_ev = (
        Event.from_dict(vec["challenge"]),
        Event.from_dict(vec["response"]),
        Event.from_dict(vec["attestation"]),
    )
    regen_resp = answer_challenge(
        seeder,
        ch_ev,
        sponsor_pubkey=sponsor.pubkey_hex,
        meta=meta,
        manifest_body=body,
        data_dir=root,
        peer_id=derive_peer_id(seeder.pubkey_hex),
        now=1700000011,
    )
    assert (
        regen_resp.content == resp_ev.content
        and regen_resp.tags == resp_ev.tags
        and regen_resp.id == resp_ev.id
    )
    verified = verify_proof_response(
        ch_ev,
        resp_ev,
        sponsor_pubkey=sponsor.pubkey_hex,
        seeder_pubkey=seeder.pubkey_hex,
        meta=meta,
        manifest_body=body,
        current_epoch=0,
        received_at=1700000012,
        expected_k=4,
        expected_peer_id=derive_peer_id(seeder.pubkey_hex),
        expected_bounty_id=vec["bounty_id"],
    )
    assert len(verified) == 4
    att = verify_attestation(att_ev, expected_pubkey=sponsor.pubkey_hex)
    assert (
        att["passed"] is True
        and att["bt_probe_passed"] is True
        and att["bounty_id"] == vec["bounty_id"]
    )
    from shardbee.bounty.events import build_attestation

    regen_att = build_attestation(
        sponsor,
        bounty_id=vec["bounty_id"],
        epoch=0,
        seeder_pubkey=seeder.pubkey_hex,
        passed=True,
        reason="ok",
        evidence_digest=att["evidence_digest"],
        challenge_event_id=ch_ev.id,
        response_event_id=resp_ev.id,
        bt_probe_passed=True,
        award_amount="0.50",
        chain_asset="polygon/usdc",
        created_at=1700000012,
    )
    assert (
        regen_att.content == att_ev.content
        and regen_att.tags == att_ev.tags
        and regen_att.id == att_ev.id
    )


def test_n4_restored_slot_cannot_steal_another_holders_subnet(tmp_path: Path) -> None:
    """N4: a restored slot restores its durable claimed endpoint; moving onto another holder's /24 never challenges or awards it."""
    from shardbee.payments import PaymentLedger

    sponsor, s1, s2 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "n4_model")
    _, body, built = build_native_release(
        sponsor, root, repo="n4-m", license_spdx="Apache-2.0", plen=32768
    )
    meta = parse_torrent(built.raw)
    t0 = 1_700_000_000
    offer = _make_offer(
        sponsor,
        body,
        btmh=built.btmh,
        max_slots=2,
        duration_epochs=2,
        budget="20.00",
        amount="5.00",
        start_at=t0,
    )
    bid = json.loads(offer.content)["bounty_id"]

    acc1 = build_bounty_accept(
        s1,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="polygon/usdc",
        created_at=t0 + 1,
    )
    acc2_orig = build_bounty_accept(
        s2,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.1.9:6882",
        payout_address=_EVM_ADDR_2,
        chain_asset="polygon/usdc",
        created_at=t0 + 2,
    )
    # Seeder 2 later publishes a newer Accept attempting to move onto Seeder 1's /24 (127.0.0.1)!
    acc2_hijack = build_bounty_accept(
        s2,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6889",
        payout_address=_EVM_ADDR_2,
        chain_asset="polygon/usdc",
        created_at=t0 + 100,
    )

    with PaymentLedger(tmp_path / "n4.sqlite3") as led:
        c0 = BountyCoordinator(
            sponsor, offer, meta=meta, manifest_body=body, allow_loopback=True, ledger=led
        )
        sl1 = c0.enrol_seeder(acc1, epoch=0, created_at=t0 + 5)
        sl2 = c0.enrol_seeder(acc2_orig, epoch=0, created_at=t0 + 6)

        # Case A (with durable ledger snapshot): restoring epoch 1 with newer conflicting Accept keeps old endpoint 127.0.1.9:6882!
        c1 = BountyCoordinator(
            sponsor, offer, meta=meta, manifest_body=body, allow_loopback=True, ledger=led
        )
        c1.restore_slot(sl1.slot_event, acc1, epoch=1)
        c1.restore_slot(sl2.slot_event, acc2_hijack, epoch=1)
        with pytest.raises(SlotError):
            c1.enrol_seeder(acc2_hijack, epoch=1)
        assert c1.slots[s2.pubkey_hex].endpoint == "127.0.1.9:6882"
        assert c1.slots[s2.pubkey_hex].subnet_key == "127.0.1.0/24"

    # Case B (fresh ledger without durable snapshot): restoring slot 2 with only conflicting Accept defers (returns None) & refuses challenge (#21)!
    with PaymentLedger(tmp_path / "n4_fresh.sqlite3") as led2:
        c2 = BountyCoordinator(
            sponsor, offer, meta=meta, manifest_body=body, allow_loopback=True, ledger=led2
        )
        c2.restore_slot(sl1.slot_event, acc1, epoch=1)
        assert c2.restore_slot(sl2.slot_event, acc2_hijack, epoch=1) is None
        with pytest.raises(SlotError):
            c2.enrol_seeder(acc2_hijack, epoch=1)
        assert s2.pubkey_hex not in c2.slots
        with pytest.raises(SlotError):
            c2.issue_challenge(s2.pubkey_hex, epoch=1, now=t0 + 3610)


def test_q7_bt_probe_uses_45s_floor_timeout(tmp_path: Path) -> None:
    """Q7: BT retrieval probe uses max(challenge_deadline_s, 45) so busy seeders have time to unchoke."""
    from shardbee.bounty.probe import ProbeResult

    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "q7_model")
    _, body, built = build_native_release(
        sponsor, root, repo="q7-m", license_spdx="Apache-2.0", plen=32768
    )
    meta = parse_torrent(built.raw)
    t0 = 1_700_000_000
    offer = _make_offer(sponsor, body, btmh=built.btmh, start_at=t0, deadline_s=2)
    bid = json.loads(offer.content)["bounty_id"]
    seen_timeouts: list[float] = []

    async def _cap_probe(**kw):
        seen_timeouts.append(float(kw["timeout"]))
        return ProbeResult(True, kw["expected_peer_id"], kw["expected_block"], 0.01, "ok")

    coord = BountyCoordinator(
        sponsor,
        offer,
        meta=meta,
        manifest_body=body,
        allow_loopback=True,
        probe_fn=_cap_probe,
        verifier_evm_privkey=_VERIFIER_EVM_PK,
    )
    coord.enrol_seeder(
        build_bounty_accept(
            seeder,
            bounty_id=bid,
            sponsor_pubkey=sponsor.pubkey_hex,
            btmh=built.btmh,
            endpoint="127.0.0.1:6881",
            payout_address=_EVM_ADDR_1,
            chain_asset="polygon/usdc",
        )
    )
    with pytest.raises(BountyEventError, match="epoch_of"):
        coord.issue_challenge(
            seeder.pubkey_hex, epoch=1, now=t0 + 10
        )  # R1: future epoch rejected on issuance!
    ch = coord.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 10)
    resp_skew = answer_challenge(
        seeder,
        ch,
        sponsor_pubkey=sponsor.pubkey_hex,
        meta=meta,
        manifest_body=body,
        data_dir=root,
        peer_id=derive_peer_id(seeder.pubkey_hex),
        now=t0,  # T2: 10s behind sponsor's issued_at (within +/-30s skew)!
    )
    assert (
        len(
            verify_proof_response(
                ch,
                resp_skew,
                sponsor_pubkey=sponsor.pubkey_hex,
                seeder_pubkey=seeder.pubkey_hex,
                meta=meta,
                manifest_body=body,
                current_epoch=0,
                received_at=t0 + 11,
            )
        )
        == 4
    )
    resp_bad_skew = answer_challenge(
        seeder,
        ch,
        sponsor_pubkey=sponsor.pubkey_hex,
        meta=meta,
        manifest_body=body,
        data_dir=root,
        peer_id=derive_peer_id(seeder.pubkey_hex),
        now=t0 - 35,  # >30s behind issued_at -> rejected!
    )
    with pytest.raises(ProofError) as exc_sk:
        verify_proof_response(
            ch,
            resp_bad_skew,
            sponsor_pubkey=sponsor.pubkey_hex,
            seeder_pubkey=seeder.pubkey_hex,
            meta=meta,
            manifest_body=body,
            current_epoch=0,
            received_at=t0 + 11,
        )
    assert exc_sk.value.code == "too_slow"
    v_ev = asyncio.run(coord.evaluate_response(ch, resp_skew, current_epoch=0, received_at=t0 + 11))
    assert v_ev is not None and seen_timeouts == [45.0]


@pytest.mark.timeout(25)
def test_q9_first_final_verdict_is_durable_and_restart_reuses_outstanding_challenge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Q9: first final verdict (fail or pass) persists durably and cannot flip; CLI restart reuses an outstanding challenge."""
    from shardbee.bounty.probe import ProbeResult
    from shardbee.cli import main as cli_main

    async def _ok_reach(**kw):
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr("shardbee.cli.probe_bt_reachable", _ok_reach)
    from shardbee.constants import KIND_BOUNTY_CHALLENGE
    from shardbee.payments import PaymentLedger
    from shardbee.publish import load_keypair

    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "q9_model")
    ev_m, body, built = build_native_release(
        sponsor, root, repo="q9-m", license_spdx="Apache-2.0", plen=32768
    )
    meta = parse_torrent(built.raw)
    t0 = 1_700_000_000
    offer = _make_offer(sponsor, body, btmh=built.btmh, start_at=t0, deadline_s=5)
    bid = json.loads(offer.content)["bounty_id"]
    acc = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="polygon/usdc",
    )

    async def _ok_probe(**kw):
        return ProbeResult(True, kw["expected_peer_id"], kw["expected_block"], 0.01, "ok")

    db = tmp_path / "q9.sqlite3"
    with PaymentLedger(db) as led:
        c1 = BountyCoordinator(
            sponsor,
            offer,
            meta=meta,
            manifest_body=body,
            allow_loopback=True,
            probe_fn=_ok_probe,
            ledger=led,
            verifier_evm_privkey=_VERIFIER_EVM_PK,
        )
        c1.enrol_seeder(acc, epoch=0)
        ch_old = c1.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 10)
        ch_new = c1.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 12)
        resp_old = answer_challenge(
            seeder,
            ch_old,
            sponsor_pubkey=sponsor.pubkey_hex,
            meta=meta,
            manifest_body=body,
            data_dir=root,
            peer_id=derive_peer_id(seeder.pubkey_hex),
            now=t0 + 11,
        )

        # 1. Fail verdict committed first on ch_new -> MUST be final in-memory AND durable across restart!
        assert (
            asyncio.run(c1.evaluate_response(ch_new, None, current_epoch=0, received_at=t0 + 20))
            is None
        )
        assert c1.last_eval_reason == "too_slow"

        assert (
            asyncio.run(
                c1.evaluate_response(ch_old, resp_old, current_epoch=0, received_at=t0 + 11)
            )
            is None
        )

        c2 = BountyCoordinator(
            sponsor,
            offer,
            meta=meta,
            manifest_body=body,
            allow_loopback=True,
            probe_fn=_ok_probe,
            ledger=led,
            verifier_evm_privkey=_VERIFIER_EVM_PK,
        )
        c2.enrol_seeder(acc, epoch=0)
        assert (
            asyncio.run(
                c2.evaluate_response(ch_old, resp_old, current_epoch=0, received_at=t0 + 11)
            )
            is None
        )
        assert led.list_escrow_awards(bid) == []
        verds = led.list_escrow_verdicts(bid)
        assert len(verds) == 1 and verds[0]["passed"] == 0

    # 2. CLI restart reuses an outstanding delivered challenge instead of issuing a second one!
    home = str(tmp_path / "q9_cli")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    p = get_paths(home)
    sp2 = load_keypair(p)
    ev_m2, body2, built2 = build_native_release(
        sp2, root, repo="q9-cli", license_spdx="Apache-2.0", plen=32768
    )
    from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
    from shardbee.payments import escrow as _escrow

    v_pk2 = _escrow.generate_evm_privkey()
    _escrow.save_verifier_privkey(p.config_dir, v_pk2, force=True)
    offer2 = build_bounty_offer(
        sp2,
        manifest_dig=manifest_digest(body2),
        btmh=built2.btmh,
        revision=body2["revision"],
        repo=body2["repo"],
        manifest_event_id=ev_m2.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=5,
        start_at=t0,
        end_at=t0 + 7200,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [
                {
                    "address": _escrow.evm_address_from_privkey(v_pk2),
                    "nostr_pubkey": sp2.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": t0 + 7200 + 14 * 86_400,
        },
    )
    bid2 = json.loads(offer2.content)["bounty_id"]
    acc2 = build_bounty_accept(
        seeder,
        bounty_id=bid2,
        sponsor_pubkey=sp2.pubkey_hex,
        btmh=built2.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="polygon/usdc",
    )
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m2, body2, torrent_verified=True)
        st.put_torrent_blob(built2.raw, built2.btmh)
        st.upsert_bounty_event(offer2, bid2)
        st.upsert_bounty_event(acc2, bid2)

    async def _cli_reuse() -> None:
        async with FakeRelay() as relay:
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "verify",
                        bid2,
                        "--epoch",
                        "0",
                        "--now",
                        str(t0 + 10),
                        "--issue-only",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            i1 = json.loads(capsys.readouterr().out)["challenges_issued"]
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "verify",
                        bid2,
                        "--epoch",
                        "0",
                        "--now",
                        str(t0 + 11),
                        "--issue-only",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            i2 = json.loads(capsys.readouterr().out)["challenges_issued"]
            assert len(i1) == 1 and i2 == i1
            with Store(p.db_path) as st:
                assert len(st.list_bounty_events(bounty_id=bid2, kind=KIND_BOUNTY_CHALLENGE)) == 1

    asyncio.run(_cli_reuse())


@pytest.mark.timeout(15)
def test_v1_bt_probe_ignores_unsolicited_piece_before_request(tmp_path: Path) -> None:
    """V1: BT probe accepts a PIECE message only after UNCHOKE + REQUEST has been sent."""
    import struct

    sponsor = KeyPair.generate()
    root = _make_model_dir(tmp_path / "v1_m")
    _, body, built = build_native_release(
        sponsor, root, repo="v1-m", license_spdx="Apache-2.0", plen=32768
    )
    meta = parse_torrent(built.raw)
    cfg_bytes = (root / "config.json").read_bytes()
    info_hash = bytes.fromhex(meta.btmh)[:20]

    async def _run() -> None:
        async def _fake_peer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await reader.readexactly(68)
                writer.write(
                    b"\x13BitTorrent protocol" + b"\x00" * 8 + info_hash + b"-FAKE01-" + b"0" * 12
                )
                # Send unsolicited PIECE immediately (before UNCHOKE / REQUEST!) and close.
                body_p = struct.pack("!BII", 7, 0, 0) + cfg_bytes
                writer.write(struct.pack("!I", len(body_p)) + body_p)
                await writer.drain()
            finally:
                writer.close()

        srv = await asyncio.start_server(_fake_peer, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            res = await probe_bt_block(
                endpoint=f"127.0.0.1:{port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                expected_block=cfg_bytes,
                timeout=2.0,
                allow_loopback=True,
            )
            assert res.ok is False

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_pr6_bounty_probe_revocation_sync_filter_and_challenge_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR6 (#8/#35/#19/#54/#55): pre-enroll reachability + 16-cap, 2-miss revocation, _sync_bounty filter & memoization, forged challenge & pick-count bounds."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.events import build_challenge, verify_challenge
    from shardbee.bounty.probe import (
        ENROL_PROBE_MAX_CANDIDATES,
        ProbeResult,
        probe_accept_candidates,
        probe_bt_reachable,
    )
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.constants import KIND_BOUNTY_CHALLENGE, KIND_BOUNTY_OFFER
    from shardbee.nostr import sign_event
    from shardbee.payments import PaymentLedger

    sponsor, seeder1, seeder2, stranger = (KeyPair.generate() for _ in range(4))
    root = _make_model_dir(tmp_path / "pr6_m")
    _, body, built = build_native_release(
        sponsor, root, repo="pr6-m", license_spdx="Apache-2.0", plen=32768
    )
    meta = parse_torrent(built.raw)
    t0 = 1_700_000_000
    offer = _make_offer(
        sponsor,
        body,
        btmh=built.btmh,
        max_slots=1,
        duration_epochs=10,
        budget="5.00",
        amount="0.50",
        start_at=t0,
        deadline_s=5,
        k_blocks=2,
    )
    bid = json.loads(offer.content)["bounty_id"]
    info_hash = bytes.fromhex(meta.btmh)[:20]
    expected_pid = derive_peer_id(seeder1.pubkey_hex)

    # 1) #8/#35: probe_bt_reachable validates handshake + peer_id; probe_accept_candidates caps at 16
    async def _check_probe() -> None:
        async def _wrong_peer(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                await r.readexactly(68)
                w.write(
                    b"\x13BitTorrent protocol" + b"\x00" * 8 + info_hash + b"-WRONG1-" + b"0" * 12
                )
                await w.drain()
            finally:
                w.close()

        async def _good_peer(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                await r.readexactly(68)
                w.write(
                    b"\x13BitTorrent protocol"
                    + b"\x00" * 8
                    + info_hash
                    + bytes.fromhex(expected_pid)
                )
                await w.drain()
            finally:
                w.close()

        srv_bad = await asyncio.start_server(_wrong_peer, "127.0.0.1", 0)
        srv_ok = await asyncio.start_server(_good_peer, "127.0.0.1", 0)
        try:
            p_bad = srv_bad.sockets[0].getsockname()[1]
            p_ok = srv_ok.sockets[0].getsockname()[1]
            r_bad = await probe_bt_reachable(
                endpoint=f"127.0.0.1:{p_bad}",
                info_hash_20=info_hash,
                expected_peer_id=expected_pid,
                timeout=2.0,
                allow_loopback=True,
            )
            assert r_bad.ok is False and r_bad.reason == "bt_peer_id_mismatch"
            r_ok = await probe_bt_reachable(
                endpoint=f"127.0.0.1:{p_ok}",
                info_hash_20=info_hash,
                expected_peer_id=expected_pid,
                timeout=2.0,
                allow_loopback=True,
            )
            assert r_ok.ok is True
        finally:
            srv_bad.close()
            srv_ok.close()
            await srv_bad.wait_closed()
            await srv_ok.wait_closed()

        calls: list[str] = []

        async def _count_probe(**kw):
            calls.append(kw["endpoint"])
            return ProbeResult(False, b"", b"", 0.01, "bt_unreachable")

        cands = [(f"ev{i}", f"127.0.0.1:{9000 + i}", expected_pid) for i in range(25)]
        res = await probe_accept_candidates(
            cands, btmh=meta.btmh, allow_loopback=True, probe_fn=_count_probe
        )
        assert len(res) == ENROL_PROBE_MAX_CANDIDATES == 16 and len(calls) == 16

    asyncio.run(_check_probe())

    # 2) #54 forged challenge rejected BEFORE verdict commit; #55 >16 picks & expected_k rejected before coverage check
    from shardbee.bounty.events import BOUNTY_CHALLENGE_SCHEMA
    from shardbee.manifest import jcs_bytes

    picks_2 = pick_challenge_blocks(meta, body, nonce="a" * 64, k=2)
    over_picks = [
        {"file_path": "config.json", "piece_index": i, "block_index": 0} for i in range(17)
    ]
    ev_17 = sign_event(
        sponsor,
        kind=KIND_BOUNTY_CHALLENGE,
        content=jcs_bytes(
            {
                "schema": BOUNTY_CHALLENGE_SCHEMA,
                "bounty_id": bid,
                "btmh": meta.btmh,
                "challenge_id": "1" * 32,
                "epoch": 0,
                "seeder_pubkey": seeder1.pubkey_hex,
                "nonce": "b" * 64,
                "issued_at": t0 + 10,
                "deadline_at": t0 + 15,
                "picks": over_picks,
            }
        ).decode("utf-8"),
        tags=[["d", f"{bid}:0:{'1' * 32}"], ["p", seeder1.pubkey_hex], ["t", "shardbee-bounty"]],
        created_at=t0 + 10,
    )
    with pytest.raises(BountyEventError, match="picks"):
        verify_challenge(ev_17, expected_pubkey=sponsor.pubkey_hex)

    ch_2 = build_challenge(
        sponsor,
        bounty_id=bid,
        btmh=meta.btmh,
        challenge_id="2" * 32,
        epoch=0,
        seeder_pubkey=seeder1.pubkey_hex,
        nonce="c" * 64,
        issued_at=t0 + 10,
        deadline_at=t0 + 15,
        picks=picks_2,
        created_at=t0 + 10,
    )
    # expected_k mismatch rejected BEFORE verify_full_safe_coverage (empty dir would otherwise fail coverage)
    with pytest.raises(ProofError, match="expected 4 picks"):
        answer_challenge(
            seeder1,
            ch_2,
            sponsor_pubkey=sponsor.pubkey_hex,
            meta=meta,
            manifest_body=body,
            data_dir=tmp_path / "empty_dir",
            peer_id=expected_pid,
            now=t0 + 12,
            expected_k=4,
        )

    forged_ch = build_challenge(
        stranger,
        bounty_id=bid,
        btmh=meta.btmh,
        challenge_id="3" * 32,
        epoch=0,
        seeder_pubkey=seeder1.pubkey_hex,
        nonce="d" * 64,
        issued_at=t0 + 10,
        deadline_at=t0 + 15,
        picks=picks_2,
        created_at=t0 + 10,
    )

    # 3) #8/#35 revocation after 2 completed misses (not pre-deadline, not 1 miss); capacity reusable in epoch 2; same accept blocked, newer accept works
    acc1 = build_bounty_accept(
        seeder1,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="polygon/usdc",
        created_at=t0 + 1,
    )
    acc2 = build_bounty_accept(
        seeder2,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.2:6882",
        payout_address=_EVM_ADDR_2,
        chain_asset="polygon/usdc",
        created_at=t0 + 2,
    )
    with PaymentLedger(tmp_path / "pr6_led.sqlite3") as led:
        coord = BountyCoordinator(
            sponsor,
            offer,
            meta=meta,
            manifest_body=body,
            allow_loopback=True,
            ledger=led,
            verifier_evm_privkey=_VERIFIER_EVM_PK,
        )
        coord.enrol_seeder(acc1, epoch=0)
        # #54: forged challenge raises BEFORE committing verdict or recording miss
        with pytest.raises(BountyEventError):
            asyncio.run(
                coord.evaluate_response(forged_ch, None, current_epoch=0, received_at=t0 + 20)
            )
        assert (0, seeder1.pubkey_hex) not in coord.attested_epochs
        assert (
            led.count_slot_misses(
                bounty_id=bid, seeder_pubkey=seeder1.pubkey_hex, accept_event_id=acc1.id
            )
            == 0
        )

        # Pre-deadline evaluation must NOT record a miss
        ch0 = coord.issue_challenge(seeder1.pubkey_hex, epoch=0, now=t0 + 10)
        asyncio.run(coord.evaluate_response(ch0, None, current_epoch=0, received_at=t0 + 12))
        assert (
            led.count_slot_misses(
                bounty_id=bid, seeder_pubkey=seeder1.pubkey_hex, accept_event_id=acc1.id
            )
            == 0
        )

        # Real elapsed miss in epoch 1 (1 miss -> NOT revoked yet)
        coord_e1 = BountyCoordinator(
            sponsor,
            offer,
            meta=meta,
            manifest_body=body,
            allow_loopback=True,
            ledger=led,
            verifier_evm_privkey=_VERIFIER_EVM_PK,
        )
        coord_e1.restore_slot(coord.slots[seeder1.pubkey_hex].slot_event, acc1, epoch=1)
        ch1 = coord_e1.issue_challenge(seeder1.pubkey_hex, epoch=1, now=t0 + 3610)
        asyncio.run(coord_e1.evaluate_response(ch1, None, current_epoch=1, received_at=t0 + 3620))
        assert (
            led.count_slot_misses(
                bounty_id=bid, seeder_pubkey=seeder1.pubkey_hex, accept_event_id=acc1.id
            )
            == 1
        )

        # Second real elapsed miss in epoch 2 -> 2 misses -> revoke!
        coord_e2 = BountyCoordinator(
            sponsor,
            offer,
            meta=meta,
            manifest_body=body,
            allow_loopback=True,
            ledger=led,
            verifier_evm_privkey=_VERIFIER_EVM_PK,
        )
        coord_e2.restore_slot(coord_e1.slots[seeder1.pubkey_hex].slot_event, acc1, epoch=2)
        ch2 = coord_e2.issue_challenge(seeder1.pubkey_hex, epoch=2, now=t0 + 7210)
        asyncio.run(coord_e2.evaluate_response(ch2, None, current_epoch=2, received_at=t0 + 7220))
        assert (
            led.count_slot_misses(
                bounty_id=bid, seeder_pubkey=seeder1.pubkey_hex, accept_event_id=acc1.id
            )
            == 2
        )
        rev_ev = coord_e2.revoke_slot(seeder1.pubkey_hex, epoch=2, created_at=t0 + 7225)
        assert (
            verify_slot_assignment(rev_ev, expected_pubkey=sponsor.pubkey_hex)["status"]
            == "revoked"
        )
        # Same epoch (epoch 2): paid-epoch subnet exclusion & capacity STILL held (cannot immediately replace in epoch 2)
        with pytest.raises(SlotError):
            coord_e2.enrol_seeder(acc2, epoch=2)

        # Next epoch (epoch 3): restored revoked slot blocks same acc1, allows seeder2, and allows newer acc1_new!
        coord_e3 = BountyCoordinator(
            sponsor, offer, meta=meta, manifest_body=body, allow_loopback=True, ledger=led
        )
        assert coord_e3.restore_slot(rev_ev, acc1, epoch=3) is None
        with pytest.raises(SlotError, match="revoked"):
            coord_e3.enrol_seeder(acc1, epoch=3)
        sl2 = coord_e3.enrol_seeder(acc2, epoch=3)
        assert sl2.slot_index == 0 and sl2.seeder_pubkey == seeder2.pubkey_hex

        # Newer accept from seeder1 can re-enroll once capacity is open (epoch 4)
        acc1_new = build_bounty_accept(
            seeder1,
            bounty_id=bid,
            sponsor_pubkey=sponsor.pubkey_hex,
            btmh=built.btmh,
            endpoint="127.0.0.1:6889",
            payout_address=_EVM_ADDR_1,
            chain_asset="polygon/usdc",
            created_at=t0 + 10900,
        )
        coord_e4 = BountyCoordinator(
            sponsor, offer, meta=meta, manifest_body=body, allow_loopback=True, ledger=led
        )
        assert coord_e4.restore_slot(rev_ev, acc1, epoch=4) is None
        sl1_re = coord_e4.enrol_seeder(acc1_new, epoch=4)
        assert sl1_re.seeder_pubkey == seeder1.pubkey_hex

    # 4) #19: _sync_bounty stores ONLY matched kind/author/bounty_id/#p events
    async def _check_sync_filter() -> None:
        other_offer = _make_offer(stranger, body, btmh=built.btmh, start_at=t0 + 50, deadline_s=5)
        other_ch = build_challenge(
            stranger,
            bounty_id=bid,
            btmh=meta.btmh,
            challenge_id="4" * 32,
            epoch=0,
            seeder_pubkey=seeder1.pubkey_hex,
            nonce="e" * 64,
            issued_at=t0 + 10,
            deadline_at=t0 + 15,
            picks=picks_2,
            created_at=t0 + 10,
        )
        wrong_p_ch = build_challenge(
            sponsor,
            bounty_id=bid,
            btmh=meta.btmh,
            challenge_id="5" * 32,
            epoch=0,
            seeder_pubkey=seeder2.pubkey_hex,
            nonce="f" * 64,
            issued_at=t0 + 10,
            deadline_at=t0 + 15,
            picks=picks_2,
            created_at=t0 + 10,
        )

        class _SpamPool:
            async def query_detailed(self, filters, *, timeout=None):
                return [(other_offer, 1.0), (other_ch, 1.0), (wrong_p_ch, 1.0), (ch_2, 1.0)], 1

        with Store(tmp_path / "sync_flt.sqlite3") as st:
            added = await cli_mod._sync_bounty(
                st,
                ["ws://127.0.0.1:9999"],
                [KIND_BOUNTY_CHALLENGE],
                bounty_id=bid,
                extra_filter={"authors": [sponsor.pubkey_hex], "#p": [seeder1.pubkey_hex]},
                allow_loopback=True,
                pool=_SpamPool(),  # type: ignore[arg-type]
            )
            assert [e.id for e in added] == [ch_2.id]
            assert st.list_bounty_events(kind=KIND_BOUNTY_OFFER) == []
            assert [e.id for e in st.list_bounty_events(kind=KIND_BOUNTY_CHALLENGE)] == [ch_2.id]

    asyncio.run(_check_sync_filter())

    # 5) #19: serve --watch memoizes challenge verification across polls
    from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS

    sd_home = tmp_path / "pr6_sd_home"
    assert cli_mod.main(["--home", str(sd_home), "keygen"]) == 0
    from shardbee.publish import load_keypair

    sd_kp = load_keypair(get_paths(sd_home))
    m_ev_sd = build_native_release(
        sponsor, root, repo="pr6-m", license_spdx="Apache-2.0", plen=32768
    )[0]
    offer_sd = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo="pr6-m",
        manifest_event_id=m_ev_sd.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=1,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=5,
        start_at=t0,
        end_at=t0 + 7200,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [
                {
                    "address": _EVM_ADDR_1,
                    "nostr_pubkey": sponsor.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": t0 + 7200 + 14 * 86_400,
        },
    )
    bid_sd = json.loads(offer_sd.content)["bounty_id"]
    acc_sd = build_bounty_accept(
        sd_kp,
        bounty_id=bid_sd,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_EVM_ADDR_2,
        chain_asset="polygon/usdc",
    )
    ch_sd = build_challenge(
        sponsor,
        bounty_id=bid_sd,
        btmh=meta.btmh,
        challenge_id="6" * 32,
        epoch=0,
        seeder_pubkey=sd_kp.pubkey_hex,
        nonce="9" * 64,
        issued_at=t0 + 10,
        deadline_at=t0 + 15,
        picks=picks_2,
        created_at=t0 + 10,
    )
    bad_ch_sd = sign_event(
        sponsor,
        kind=KIND_BOUNTY_CHALLENGE,
        content=json.dumps({"bounty_id": bid_sd, "invalid": True}),
        tags=[["d", f"{bid_sd}:0:bad"], ["p", sd_kp.pubkey_hex], ["t", "shardbee-bounty"]],
        created_at=t0 + 10,
    )
    with Store(get_paths(sd_home).db_path) as st:
        st.upsert_manifest(
            m_ev_sd,
            body,
            torrent_verified=True,
        )
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer_sd, bid_sd)
        st.upsert_bounty_event(acc_sd, bid_sd)
        st.upsert_bounty_event(ch_sd, bid_sd)
        st.upsert_bounty_event(bad_ch_sd, bid_sd)
    verify_calls: list[str] = []
    orig_verify_ch = cli_mod.verify_challenge

    def _counting_verify_ch(ev, **kw):
        verify_calls.append(ev.id)
        return orig_verify_ch(ev, **kw)

    monkeypatch.setattr(cli_mod, "verify_challenge", _counting_verify_ch)
    import shutil

    serve_parent = tmp_path / "pr6_serve_dir"
    serve_parent.mkdir()
    shutil.copytree(root, serve_parent / built.name)
    # Past deadline_at + 30 so ch_sd stays undelivered across multiple polls -> memoization keeps verify_calls to 1 per event!
    assert (
        cli_mod.main(
            [
                "--home",
                str(sd_home),
                "bounty",
                "serve",
                bid_sd,
                "--no-relays",
                "--allow-loopback",
                "--data-dir",
                str(serve_parent),
                "--watch",
                "--poll-interval",
                "0.05",
                "--max-seconds",
                "0.25",
                "--now",
                str(t0 + 100),
            ]
        )
        == 0
    )
    assert verify_calls.count(ch_sd.id) == 1
    assert verify_calls.count(bad_ch_sd.id) == 1


def test_r1_probe_starvation_dedupe_and_shuffle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop #2: 16 dead accepts + 1 live accept enrolls the live seeder within 3 epochs via dedupe+shuffle."""
    import random

    from shardbee import cli as cli_mod
    from shardbee.bounty.probe import ProbeResult
    from shardbee.payments import PaymentLedger
    from shardbee.store import Store

    sponsor, live_kp = KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "m_r1_2")
    _, body, built = build_native_release(sponsor, root, repo="r1-probe-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    t0 = 1_761_000_000
    offer_ev = _make_offer(sponsor, body, btmh=built.btmh, max_slots=1, start_at=t0)
    offer = verify_bounty_offer(offer_ev)
    bid = offer["bounty_id"]
    live_ep = "93.184.216.50:6881"

    dead_accepts = [
        build_bounty_accept(
            KeyPair.generate(),
            bounty_id=bid,
            sponsor_pubkey=sponsor.pubkey_hex,
            btmh=built.btmh,
            endpoint=f"1.2.{i}.10:6881",
            payout_address=_EVM_ADDR_1,
            chain_asset="polygon/usdc",
            created_at=t0 + i,
        )
        for i in range(16)
    ]
    # Also add 5 extra dead accepts on the SAME subnet to exercise subnet dedupe
    same_sub_dead = [
        build_bounty_accept(
            KeyPair.generate(),
            bounty_id=bid,
            sponsor_pubkey=sponsor.pubkey_hex,
            btmh=built.btmh,
            endpoint=f"1.2.0.{20 + i}:6881",
            payout_address=_EVM_ADDR_1,
            chain_asset="polygon/usdc",
            created_at=t0 + 20 + i,
        )
        for i in range(5)
    ]
    live_accept = build_bounty_accept(
        live_kp,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint=live_ep,
        payout_address=_EVM_ADDR_2,
        chain_asset="polygon/usdc",
        created_at=t0 + 100,
    )
    all_accepts = dead_accepts + same_sub_dead + [live_accept]

    async def _probe(**kw: Any) -> ProbeResult:
        if kw["endpoint"] == live_ep:
            return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")
        return ProbeResult(False, b"", b"", 0.01, "bt_unreachable")

    monkeypatch.setattr(cli_mod, "probe_bt_reachable", _probe)
    monkeypatch.setattr(cli_mod, "_ENROL_SHUFFLER", random.Random(42))

    async def _run() -> None:
        with Store(tmp_path / "s2.sqlite3") as st, PaymentLedger(tmp_path / "l2.sqlite3") as led:
            coord = BountyCoordinator(
                sponsor, offer_ev, meta=meta, manifest_body=body, allow_loopback=False, ledger=led
            )
            enrolled = False
            for ep in range(3):
                got = await cli_mod._enrol_reachable_accepts(
                    st,
                    led,
                    coord,
                    all_accepts,
                    offer=offer,
                    epoch=ep,
                    allow_loopback=False,
                )
                if live_kp.pubkey_hex in got:
                    enrolled = True
                    break
            assert enrolled and live_kp.pubkey_hex in coord.slots

    asyncio.run(_run())


def test_r1_slot_miss_requires_clean_post_deadline_sync_and_assign_only_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop #3: relays down after delivery -> no miss; assign-only per-seeder/all-fail/success-clear."""
    import time as _time

    from shardbee import cli as cli_mod
    from shardbee.bounty.probe import ProbeResult
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.constants import get_paths

    # Part A: Escrow verify via CLI with a real loopback FakeRelay that shuts down right after challenge delivery -> 0 misses!
    from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
    from shardbee.nostr import encode_nsec
    from shardbee.payments import PaymentLedger
    from shardbee.payments import escrow as _escrow
    from shardbee.store import Store
    from tests.fakes.relay import FakeRelay

    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "m_r1_3a")
    m_ev, body, built = build_native_release(sponsor, root, repo="r1-miss-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    now_live = int(_time.time())
    sp_home = tmp_path / "sp_r1_3"
    paths = get_paths(sp_home)
    paths.ensure_dirs()
    paths.key_file.write_text(encode_nsec(sponsor.seckey.hex()) + "\n", encoding="ascii")
    paths.key_file.chmod(0o600)
    v_pk_a = _escrow.generate_evm_privkey()
    _escrow.save_verifier_privkey(paths.config_dir, v_pk_a, force=True)
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="0.25",
        max_slots=2,
        budget="5.00",
        epoch_length_s=3600,
        challenge_deadline_s=1,
        k_blocks=1,
        start_at=now_live - 30,
        end_at=now_live + 3600,
        repo="r1-miss-m",
        manifest_event_id=m_ev.id,
        created_at=now_live - 30,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [
                {
                    "address": _escrow.evm_address_from_privkey(v_pk_a),
                    "nostr_pubkey": sponsor.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": now_live + 3600 + 14 * 86_400,
        },
    )
    offer = verify_bounty_offer(offer_ev)
    bid = offer["bounty_id"]
    acc_ev = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="polygon/usdc",
        created_at=now_live - 20,
    )
    with Store(paths.db_path) as st:
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_manifest(m_ev, body, torrent_verified=True, exact_torrent_bytes=built.raw)
        st.upsert_bounty_event(offer_ev, bid)
        st.upsert_bounty_event(acc_ev, bid)

    async def _ok_reach(**kw: Any) -> ProbeResult:
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr(cli_mod, "probe_bt_reachable", _ok_reach)

    # Run issue-only while relay is up, then close relay and run evaluate-only -> clean-sync check blocks miss!
    relay_ref: dict[str, Any] = {}

    async def _run_part_a() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(offer_ev)
            relay.inject_event(acc_ev)
            relay_ref["url"] = relay.url
            # Run issue-only synchronously in a worker thread while FakeRelay serves on this loop
            rc1 = await asyncio.to_thread(
                cli_mod.main,
                [
                    "--home",
                    str(sp_home),
                    "bounty",
                    "verify",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--issue-only",
                    "--jitter-s",
                    "0",
                ],
            )
            assert rc1 == 0
        # Relay is now SHUT DOWN; wait past 1s challenge deadline, then evaluate with the dead relay URL
        await asyncio.sleep(1.2)
        # Note: pass --now past deadline AND the dead relay URL -> response sync fails (ok_relays=0) -> NO miss!
        rc2 = await asyncio.to_thread(
            cli_mod.main,
            [
                "--home",
                str(sp_home),
                "bounty",
                "verify",
                bid,
                "--relay",
                relay_ref["url"],
                "--allow-loopback",
                "--evaluate-only",
                "--now",
                str(now_live + 120),
            ],
        )
        # Dead relay -> response sync fails (ok_relays=0) -> ZERO slot misses recorded!
        assert rc2 in (0, 1)
        with PaymentLedger(paths.ledger_path) as led_a:
            assert (
                led_a.count_slot_misses(
                    bounty_id=bid, seeder_pubkey=seeder.pubkey_hex, accept_event_id=acc_ev.id
                )
                == 0
            )

    asyncio.run(_run_part_a())

    # Also test relays going down AFTER initial sync (mid-verify, right after challenge delivery!)
    async def _run_mid_drop() -> None:
        outer_loop = asyncio.get_running_loop()
        orig_pub = cli_mod.RelayPool.publish

        async def _pub_then_kill(self, ev, *args, **kwargs):
            res = await orig_pub(self, ev, *args, **kwargs)
            if ev.kind == 33008 and "relay" in relay_ref:
                r_obj = relay_ref.pop("relay")
                asyncio.run_coroutine_threadsafe(r_obj.stop(), outer_loop).result(timeout=5.0)
            return res

        monkeypatch.setattr(cli_mod.RelayPool, "publish", _pub_then_kill)
        sp_home2 = tmp_path / "sp_r1_3_mid"
        p2 = get_paths(sp_home2)
        p2.ensure_dirs()
        p2.key_file.write_text(encode_nsec(sponsor.seckey.hex()) + "\n", encoding="ascii")
        p2.key_file.chmod(0o600)
        _escrow.save_verifier_privkey(p2.config_dir, v_pk_a, force=True)
        with Store(p2.db_path) as st:
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_manifest(m_ev, body, torrent_verified=True, exact_torrent_bytes=built.raw)
            st.upsert_bounty_event(offer_ev, bid)
            st.upsert_bounty_event(acc_ev, bid)
        relay2 = FakeRelay()
        await relay2.start()
        relay2.inject_event(offer_ev)
        relay2.inject_event(acc_ev)
        relay_ref["relay"] = relay2
        try:
            rc_mid = await asyncio.to_thread(
                cli_mod.main,
                [
                    "--home",
                    str(sp_home2),
                    "bounty",
                    "verify",
                    bid,
                    "--relay",
                    relay2.url,
                    "--allow-loopback",
                    "--jitter-s",
                    "0",
                    "--wait-s",
                    "1.3",
                ],
            )
            assert rc_mid == 0
        finally:
            if "relay" in relay_ref:
                with contextlib.suppress(Exception):
                    await relay_ref.pop("relay").stop()
        with PaymentLedger(p2.ledger_path) as led2:
            assert (
                led2.count_slot_misses(
                    bounty_id=bid, seeder_pubkey=seeder.pubkey_hex, accept_event_id=acc_ev.id
                )
                == 0
            )

    asyncio.run(_run_mid_drop())

    # Part B: Assign-only escrow rules (per-seeder elapsed challenge, all-probes-fail >= 2 -> no miss, success clears)
    from shardbee.evm import EVM_ESCROW_CHAINS

    v_kp, s1, s2 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    esc_off = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        k_blocks=1,
        start_at=now_live - 100,
        end_at=now_live + 7200,
        repo="r1-miss-m",
        manifest_event_id=m_ev.id,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": "0x4444444444444444444444444444444444444444",
            "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [{"address": _EVM_ADDR_1, "nostr_pubkey": v_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": now_live + 400_000,
        },
        created_at=now_live - 100,
    )
    esc_o = verify_bounty_offer(esc_off)
    ebid = esc_o["bounty_id"]
    a1 = build_bounty_accept(
        s1,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="93.184.216.11:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="base/usdc",
        created_at=now_live - 90,
    )
    a2 = build_bounty_accept(
        s2,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="1.2.3.4:6881",
        payout_address=_EVM_ADDR_2,
        chain_asset="base/usdc",
        created_at=now_live - 89,
    )
    ch_s1 = build_challenge(
        v_kp,
        bounty_id=ebid,
        btmh=built.btmh,
        challenge_id="a" * 32,
        epoch=0,
        seeder_pubkey=s1.pubkey_hex,
        nonce="a" * 64,
        issued_at=now_live - 60,
        deadline_at=now_live - 30,
        picks=pick_challenge_blocks(meta, body, nonce="a" * 64, k=1),
        created_at=now_live - 60,
    )
    ch_s2 = build_challenge(
        v_kp,
        bounty_id=ebid,
        btmh=built.btmh,
        challenge_id="b" * 32,
        epoch=0,
        seeder_pubkey=s2.pubkey_hex,
        nonce="b" * 64,
        issued_at=now_live - 60,
        deadline_at=now_live - 30,
        picks=pick_challenge_blocks(meta, body, nonce="b" * 64, k=1),
        created_at=now_live - 60,
    )

    async def _run_part_b() -> None:
        with Store(tmp_path / "s3b.sqlite3") as st, PaymentLedger(tmp_path / "l3b.sqlite3") as led:
            coord = BountyCoordinator(
                sponsor, esc_off, meta=meta, manifest_body=body, allow_loopback=False, ledger=led
            )
            coord.enrol_seeder(a1, epoch=0)
            coord.enrol_seeder(a2, epoch=0)
            # Only s1 has an elapsed challenge -> s2 MUST NOT get probed or miss!
            st.upsert_bounty_event(ch_s1, ebid)
            probe_results: dict[str, bool] = {"93.184.216.11:6881": False, "1.2.3.4:6881": False}

            async def _p_dyn(**kw: Any) -> ProbeResult:
                ok = probe_results[kw["endpoint"]]
                return ProbeResult(
                    ok, kw["expected_peer_id"] if ok else b"", b"", 0.01, "ok" if ok else "down"
                )

            monkeypatch.setattr(cli_mod, "probe_bt_reachable", _p_dyn)
            await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=0,
                now=now_live,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert (
                led.count_slot_misses(
                    bounty_id=ebid, seeder_pubkey=s1.pubkey_hex, accept_event_id=a1.id
                )
                == 1
            )
            assert (
                led.count_slot_misses(
                    bounty_id=ebid, seeder_pubkey=s2.pubkey_hex, accept_event_id=a2.id
                )
                == 0
            )

            # Now BOTH s1 & s2 have elapsed challenges in epoch 0 and BOTH probes fail (>= 2 probes all fail -> sponsor offline -> NO new misses!)
            st.upsert_bounty_event(ch_s2, ebid)
            await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=0,
                now=now_live,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert (
                led.count_slot_misses(
                    bounty_id=ebid, seeder_pubkey=s1.pubkey_hex, accept_event_id=a1.id
                )
                == 1
            )
            assert (
                led.count_slot_misses(
                    bounty_id=ebid, seeder_pubkey=s2.pubkey_hex, accept_event_id=a2.id
                )
                == 0
            )

            # Now s1 probe succeeds -> clears s1's earlier miss!
            probe_results["93.184.216.11:6881"] = True
            await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=0,
                now=now_live,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert (
                led.count_slot_misses(
                    bounty_id=ebid, seeder_pubkey=s1.pubkey_hex, accept_event_id=a1.id
                )
                == 0
            )

    asyncio.run(_run_part_b())


def test_r1_resigned_accept_preserves_misses_until_revoked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop #4: re-signing accept each epoch preserves miss counter; 2 elapsed misses -> revoked."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.probe import ProbeResult
    from shardbee.payments import PaymentLedger
    from shardbee.store import Store

    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "m_r1_4")
    _, body, built = build_native_release(sponsor, root, repo="r1-resign-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    t0 = 1_762_000_000
    offer_ev = _make_offer(sponsor, body, btmh=built.btmh, max_slots=1, start_at=t0)
    offer = verify_bounty_offer(offer_ev)
    bid = offer["bounty_id"]

    async def _ok_reach(**kw: Any) -> ProbeResult:
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr(cli_mod, "probe_bt_reachable", _ok_reach)

    async def _run() -> None:
        with Store(tmp_path / "s4.sqlite3") as st, PaymentLedger(tmp_path / "l4.sqlite3") as led:
            coord = BountyCoordinator(
                sponsor,
                offer_ev,
                meta=meta,
                manifest_body=body,
                allow_loopback=True,
                ledger=led,
                verifier_evm_privkey=_VERIFIER_EVM_PK,
            )
            # Epoch 0: enroll with accept_0, miss elapsed challenge -> 1 miss
            acc0 = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="127.0.0.1:6881",
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
                created_at=t0 + 1,
            )
            await cli_mod._enrol_reachable_accepts(
                st, led, coord, [acc0], offer=offer, epoch=0, allow_loopback=True
            )
            ch0 = coord.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 10)
            await coord.evaluate_response(ch0, None, current_epoch=0, received_at=t0 + 100)
            assert (
                led.count_slot_misses(
                    bounty_id=bid, seeder_pubkey=seeder.pubkey_hex, accept_event_id=acc0.id
                )
                == 1
            )
            assert cli_mod._revoke_missed_slots(st, led, coord, epoch=0, created_at=t0 + 105) == []

            # Epoch 1: seeder re-signs fresh accept_1 (new event id!), updates active slot, misses 2nd challenge -> REVOKED!
            acc1 = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="127.0.0.1:6881",
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
                created_at=t0 + 3601,
            )
            assert acc1.id != acc0.id
            await cli_mod._enrol_reachable_accepts(
                st, led, coord, [acc0, acc1], offer=offer, epoch=1, allow_loopback=True
            )
            assert coord.slots[seeder.pubkey_hex].accept_event_id == acc1.id
            ch1 = coord.issue_challenge(seeder.pubkey_hex, epoch=1, now=t0 + 3610)
            await coord.evaluate_response(ch1, None, current_epoch=1, received_at=t0 + 3700)
            assert (
                led.count_slot_misses(
                    bounty_id=bid, seeder_pubkey=seeder.pubkey_hex, accept_event_id=acc1.id
                )
                == 2
            )
            revoked = cli_mod._revoke_missed_slots(st, led, coord, epoch=1, created_at=t0 + 3705)
            assert len(revoked) == 1 and seeder.pubkey_hex not in coord.slots

            # Epoch 2: genuinely new assignment after revocation resets miss counter to 0
            acc2 = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="127.0.0.1:6881",
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
                created_at=t0 + 7201,
            )
            coord.enrol_seeder(acc2, epoch=2, created_at=t0 + 7202)
            assert (
                led.count_slot_misses(
                    bounty_id=bid, seeder_pubkey=seeder.pubkey_hex, accept_event_id=acc2.id
                )
                == 0
            )

    asyncio.run(_run())


def test_r1_bounty_sync_response_e_filter_seeder_check_and_aggregate_byte_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop #8: _sync_bounty drops orphan/wrong-seeder responses, filters by #e, and caps aggregate bytes."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.constants import KIND_BOUNTY_OFFER, KIND_BOUNTY_RESPONSE
    from shardbee.store import Store
    from tests.fakes.relay import FakeRelay

    sponsor, s_good, s_bad = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "m_r1_8")
    _, body, built = build_native_release(sponsor, root, repo="r1-sync-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    t0 = 1_763_000_000
    offer_ev = _make_offer(sponsor, body, btmh=built.btmh, max_slots=2, start_at=t0)
    offer = verify_bounty_offer(offer_ev)
    bid = offer["bounty_id"]
    ch_ev = build_challenge(
        sponsor,
        bounty_id=bid,
        btmh=built.btmh,
        challenge_id="c" * 32,
        epoch=0,
        seeder_pubkey=s_good.pubkey_hex,
        nonce="c" * 64,
        issued_at=t0 + 10,
        deadline_at=t0 + 40,
        picks=pick_challenge_blocks(meta, body, nonce="c" * 64, k=1),
        created_at=t0 + 10,
    )
    resp_good = answer_challenge(
        s_good,
        ch_ev,
        sponsor_pubkey=sponsor.pubkey_hex,
        meta=meta,
        manifest_body=body,
        data_dir=root,
        peer_id=derive_peer_id(s_good.pubkey_hex),
        now=t0 + 12,
    )
    resp_wrong_seeder = build_response(
        s_bad,
        sponsor_pubkey=sponsor.pubkey_hex,
        bounty_id=bid,
        challenge_id="c" * 32,
        challenge_event_id=ch_ev.id,
        epoch=0,
        nonce="c" * 64,
        responded_at=t0 + 13,
        peer_id=derive_peer_id(s_bad.pubkey_hex),
        proofs=json.loads(resp_good.content)["proofs"],
        created_at=t0 + 13,
    )

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(resp_good)
            relay.inject_event(resp_wrong_seeder)
            with Store(tmp_path / "s8_empty.sqlite3") as st_empty:
                # Empty store (no challenges!) -> ZERO orphan responses stored!
                added0 = await cli_mod._sync_bounty(
                    st_empty,
                    [relay.url],
                    [KIND_BOUNTY_RESPONSE],
                    bounty_id=bid,
                    allow_loopback=True,
                )
                assert added0 == []
                assert st_empty.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_RESPONSE) == []

                # With matching challenge + #e filter -> stores ONLY expected seeder's response!
                st_empty.upsert_bounty_event(ch_ev, bid, challenge_delivered=True)
                added1 = await cli_mod._sync_bounty(
                    st_empty,
                    [relay.url],
                    [KIND_BOUNTY_RESPONSE],
                    bounty_id=bid,
                    allow_loopback=True,
                    extra_filter={"#e": [ch_ev.id]},
                    expected_response_seeders={ch_ev.id: s_good.pubkey_hex},
                )
                assert [e.id for e in added1] == [resp_good.id]

            # Aggregate byte budget across pages fits page 1 (2 offers) and truncates on page 2
            offers_6 = [
                _make_offer(sponsor, body, btmh=built.btmh, max_slots=1, start_at=t0 + 100 + i)
                for i in range(6)
            ]
            for ev_o in offers_6:
                relay.inject_event(ev_o)
            one_offer_bytes = len(json.dumps(["EVENT", "0" * 16, offers_6[0].to_dict()]).encode())
            monkeypatch.setattr(cli_mod, "RELAY_HISTORY_PAGE_LIMIT", 2)
            with Store(tmp_path / "s8_cap.sqlite3") as st_cap:
                st_out: dict[str, Any] = {}
                with pytest.raises(RuntimeError, match="incomplete"):
                    await cli_mod._sync_bounty(
                        st_cap,
                        [relay.url],
                        [KIND_BOUNTY_OFFER],
                        allow_loopback=True,
                        require_complete=True,
                        max_total_bytes=one_offer_bytes * 2 + 256,
                        status_out=st_out,
                    )
                assert st_out["truncated"] is True
                assert len(st_cap.list_bounty_events(kind=KIND_BOUNTY_OFFER)) == 2

    asyncio.run(_run())


def test_r1_challenge_context_binding_and_offchain_restore_slot_defer(tmp_path: Path) -> None:
    """Fix Loop #21: evaluate_response binds bounty/epoch/btmh before verdict; off-chain restore_slot defers w/o endpoint."""
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.payments import PaymentLedger

    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    root1 = _make_model_dir(tmp_path / "m_r1_21a")
    root2 = _make_model_dir(tmp_path / "m_r1_21b")
    (root2 / "extra.txt").write_text("different-btmh\n", encoding="utf-8")
    _, body1, built1 = build_native_release(sponsor, root1, repo="r1-21-a", license_spdx="MIT")
    _, body2, built2 = build_native_release(sponsor, root2, repo="r1-21-b", license_spdx="MIT")
    meta1 = parse_torrent(built1.raw)
    t0 = 1_764_000_000
    offer1_ev = _make_offer(sponsor, body1, btmh=built1.btmh, max_slots=2, start_at=t0)
    offer2_ev = _make_offer(sponsor, body2, btmh=built2.btmh, max_slots=2, start_at=t0)
    offer1 = verify_bounty_offer(offer1_ev)
    offer2 = verify_bounty_offer(offer2_ev)

    async def _run() -> None:
        with PaymentLedger(tmp_path / "l21.sqlite3") as led:
            c1 = BountyCoordinator(
                sponsor,
                offer1_ev,
                meta=meta1,
                manifest_body=body1,
                allow_loopback=True,
                ledger=led,
                verifier_evm_privkey=_VERIFIER_EVM_PK,
            )
            acc = build_bounty_accept(
                seeder,
                bounty_id=offer1["bounty_id"],
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built1.btmh,
                endpoint="127.0.0.1:6881",
                payout_address=_EVM_ADDR_1,
                chain_asset="polygon/usdc",
                created_at=t0 + 1,
            )
            sl = c1.enrol_seeder(acc, epoch=0)
            picks = pick_challenge_blocks(meta1, body1, nonce="d" * 64, k=1)

            # Wrong bounty_id with response_ev=None raises BEFORE committing any verdict or miss!
            ch_wrong_bid = build_challenge(
                sponsor,
                bounty_id=offer2["bounty_id"],
                btmh=built1.btmh,
                challenge_id="1" * 32,
                epoch=0,
                seeder_pubkey=seeder.pubkey_hex,
                nonce="d" * 64,
                issued_at=t0 + 10,
                deadline_at=t0 + 40,
                picks=picks,
                created_at=t0 + 10,
            )
            with pytest.raises(BountyEventError, match="bounty_id"):
                await c1.evaluate_response(ch_wrong_bid, None, current_epoch=0, received_at=t0 + 99)

            # Wrong epoch with response_ev=None raises BEFORE committing any verdict or miss!
            ch_wrong_ep = build_challenge(
                sponsor,
                bounty_id=offer1["bounty_id"],
                btmh=built1.btmh,
                challenge_id="2" * 32,
                epoch=1,
                seeder_pubkey=seeder.pubkey_hex,
                nonce="d" * 64,
                issued_at=t0 + 10,
                deadline_at=t0 + 40,
                picks=picks,
                created_at=t0 + 10,
            )
            with pytest.raises(BountyEventError, match="epoch"):
                await c1.evaluate_response(ch_wrong_ep, None, current_epoch=0, received_at=t0 + 99)

            # Wrong btmh with response_ev=None raises BEFORE committing any verdict or miss!
            ch_wrong_btmh = build_challenge(
                sponsor,
                bounty_id=offer1["bounty_id"],
                btmh=built2.btmh,
                challenge_id="3" * 32,
                epoch=0,
                seeder_pubkey=seeder.pubkey_hex,
                nonce="d" * 64,
                issued_at=t0 + 10,
                deadline_at=t0 + 40,
                picks=picks,
                created_at=t0 + 10,
            )
            with pytest.raises(BountyEventError, match="btmh"):
                await c1.evaluate_response(
                    ch_wrong_btmh, None, current_epoch=0, received_at=t0 + 99
                )

            assert (0, seeder.pubkey_hex) not in c1.attested_epochs
            assert (
                led.count_slot_misses(
                    bounty_id=offer1["bounty_id"], seeder_pubkey=seeder.pubkey_hex
                )
                == 0
            )

        # Off-chain restore_slot without accept or durable snapshot defers (returns None, empty slots)
        with PaymentLedger(tmp_path / "l21_fresh.sqlite3") as led_fresh:
            c_fresh = BountyCoordinator(
                sponsor,
                offer1_ev,
                meta=meta1,
                manifest_body=body1,
                allow_loopback=True,
                ledger=led_fresh,
            )
            assert c_fresh.restore_slot(sl.slot_event, None, epoch=0) is None
            assert c_fresh.slots == {}

    asyncio.run(_run())


def test_r2_sync_money_history_uncapped_and_shared_response_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop 2 (A): money history completes >16 MiB across pages; response sync shares byte budget across relays."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.events import build_attestation, build_response
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.constants import KIND_BOUNTY_ATTESTATION, KIND_BOUNTY_RESPONSE
    from shardbee.store import Store

    sponsor, s1, s2 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    root = _make_model_dir(tmp_path / "m_r2_a")
    _, body, built = build_native_release(sponsor, root, repo="r2-a-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    t0 = 1_765_000_000
    offer_ev = _make_offer(sponsor, body, btmh=built.btmh, max_slots=2, start_at=t0)
    bid = verify_bounty_offer(offer_ev)["bounty_id"]

    # Part 1: 20 pages of ~1 MiB money history with require_complete=True completes (max_total_bytes=None)
    atts = [
        build_attestation(
            sponsor,
            bounty_id=bid,
            epoch=i,
            seeder_pubkey=s1.pubkey_hex,
            passed=True,
            reason="ok",
            evidence_digest=f"{i:064x}",
            challenge_event_id=f"{i + 1:064x}",
            response_event_id=f"{i + 2:064x}",
            bt_probe_passed=True,
            award_amount="1.00",
            chain_asset="polygon/usdc",
            created_at=t0 + 100 + i * 10,
        )
        for i in range(21)
    ]

    class _PagedMoneyPool:
        def __init__(self) -> None:
            self.pages = 0

        async def query_bounded(self, filters, *, timeout=None, max_bytes=None):
            flt = filters[0]
            until = flt.get("until")
            lim = int(flt.get("limit", 100))
            cand = [
                e
                for e in sorted(atts, key=lambda x: -x.created_at)
                if until is None or e.created_at <= until
            ]
            page = [(e, 1.0) for e in cand[:lim]]
            page_rx = 1_048_576 if page else 0
            if max_bytes is not None and page_rx > max_bytes:
                return [], 1, True, page_rx
            if page:
                self.pages += 1
            return page, 1, False, page_rx

    picks = pick_challenge_blocks(meta, body, nonce="a" * 64, k=1)
    ch1 = build_challenge(
        sponsor,
        bounty_id=bid,
        btmh=built.btmh,
        challenge_id="1" * 32,
        epoch=0,
        seeder_pubkey=s1.pubkey_hex,
        nonce="a" * 64,
        issued_at=t0 + 10,
        deadline_at=t0 + 60,
        picks=picks,
        created_at=t0 + 10,
    )
    ch2 = build_challenge(
        sponsor,
        bounty_id=bid,
        btmh=built.btmh,
        challenge_id="2" * 32,
        epoch=0,
        seeder_pubkey=s2.pubkey_hex,
        nonce="b" * 64,
        issued_at=t0 + 10,
        deadline_at=t0 + 60,
        picks=picks,
        created_at=t0 + 10,
    )
    proof_stub = [
        {
            "file_path": picks[0]["file_path"],
            "piece_index": picks[0]["piece_index"],
            "block_index": picks[0]["block_index"],
            "block_b64": "AAAA",
            "siblings": [],
        }
    ]
    r1_ev = build_response(
        s1,
        sponsor_pubkey=sponsor.pubkey_hex,
        bounty_id=bid,
        challenge_id="1" * 32,
        challenge_event_id=ch1.id,
        epoch=0,
        nonce="a" * 64,
        responded_at=t0 + 20,
        peer_id=derive_peer_id(s1.pubkey_hex),
        proofs=proof_stub,
    )
    r2_ev = build_response(
        s2,
        sponsor_pubkey=sponsor.pubkey_hex,
        bounty_id=bid,
        challenge_id="2" * 32,
        challenge_event_id=ch2.id,
        epoch=0,
        nonce="b" * 64,
        responded_at=t0 + 21,
        peer_id=derive_peer_id(s2.pubkey_hex),
        proofs=proof_stub,
    )
    one_resp_bytes = len(json.dumps(["EVENT", "0" * 16, r1_ev.to_dict()]).encode())

    async def _run() -> None:
        monkeypatch.setattr(cli_mod, "RELAY_HISTORY_PAGE_LIMIT", 2)
        with Store(tmp_path / "r2a_money.sqlite3") as st_m:
            st_m_out: dict[str, Any] = {}
            pool_m = _PagedMoneyPool()
            added = await cli_mod._sync_bounty(
                st_m,
                ["ws://127.0.0.1:9999"],
                [KIND_BOUNTY_ATTESTATION],
                bounty_id=bid,
                extra_filter={"authors": [sponsor.pubkey_hex]},
                allow_loopback=True,
                require_complete=True,
                use_bounty_tag=False,
                pool=pool_m,  # type: ignore[arg-type]
                status_out=st_m_out,
            )
            assert len(added) == 21
            assert pool_m.pages >= 20
            assert st_m_out["truncated"] is False
            assert st_m_out["complete_relays"] == 1

        # Part 2: shared aggregate byte budget across 2 loopback relays truncates when combined bytes exceed cap
        async with FakeRelay() as relay_a, FakeRelay() as relay_b:
            relay_a.inject_event(r1_ev)
            relay_b.inject_event(r2_ev)
            with Store(tmp_path / "r2a_resp.sqlite3") as st_r:
                st_r_out: dict[str, Any] = {}
                await cli_mod._sync_bounty(
                    st_r,
                    [relay_a.url, relay_b.url],
                    [KIND_BOUNTY_RESPONSE],
                    bounty_id=bid,
                    allow_loopback=True,
                    extra_filter={"#e": [ch1.id, ch2.id]},
                    expected_response_seeders={ch1.id: s1.pubkey_hex, ch2.id: s2.pubkey_hex},
                    max_total_bytes=one_resp_bytes + 128,
                    status_out=st_r_out,
                )
                assert st_r_out["truncated"] is True
                assert len(st_r.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_RESPONSE)) == 1

    asyncio.run(_run())


def test_r2_assign_only_canary_reconciliation_and_all_failed_safeguard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop 2 (B, I3/I4): 1 healthy canary + 2 offline -> offline revoked in 2 opportunities; all-fail incl. canary -> 0 misses."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.events import build_bounty_voucher, verify_bounty_offer
    from shardbee.bounty.probe import ProbeResult
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.evm import EVM_ESCROW_CHAINS
    from shardbee.payments import PaymentLedger
    from shardbee.payments.escrow import evm_address_from_privkey, sign_voucher
    from shardbee.store import Store

    sponsor, v_kp = KeyPair.generate(), KeyPair.generate()
    s_ok, s_dead1, s_dead2 = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    v_evm_pk = "0x" + "33" * 32
    v_evm_addr = evm_address_from_privkey(v_evm_pk)
    root = _make_model_dir(tmp_path / "m_r2_b")
    m_ev, body, built = build_native_release(sponsor, root, repo="r2-b-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    t0 = 1_765_100_000
    esc_off = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="5.00",
        max_slots=3,
        budget="500.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        start_at=t0,
        end_at=t0 + 72_000,
        repo="r2-b-m",
        manifest_event_id=m_ev.id,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": "0x4444444444444444444444444444444444444444",
            "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [{"address": v_evm_addr, "nostr_pubkey": v_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": t0 + 400_000,
        },
        created_at=t0 - 10,
    )
    esc_o = verify_bounty_offer(esc_off)
    ebid = esc_o["bounty_id"]
    a_ok = build_bounty_accept(
        s_ok,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="93.184.216.10:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="base/usdc",
        created_at=t0 + 1,
    )
    a_d1 = build_bounty_accept(
        s_dead1,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="1.2.3.4:6881",
        payout_address=_EVM_ADDR_2,
        chain_asset="base/usdc",
        created_at=t0 + 2,
    )
    a_d2 = build_bounty_accept(
        s_dead2,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="8.8.8.8:6881",
        payout_address=_EVM_ADDR_3,
        chain_asset="base/usdc",
        created_at=t0 + 3,
    )

    def _mk_ch(spk: str, ep: int, issued: int, cid: str) -> Event:
        return build_challenge(
            v_kp,
            bounty_id=ebid,
            btmh=built.btmh,
            challenge_id=cid,
            epoch=ep,
            seeder_pubkey=spk,
            nonce="c" * 64,
            issued_at=issued,
            deadline_at=issued + 30,
            picks=pick_challenge_blocks(meta, body, nonce="c" * 64, k=1),
            created_at=issued,
        )

    def _mk_voucher(ep: int, cum: int, ts: int) -> Event:
        st_e = esc_o["settlement"]
        sig_hex = sign_voucher(
            v_evm_pk,
            chain_id=int(st_e["chain_id"]),
            contract=str(st_e["contract"]),
            bounty_id_bytes32=str(st_e["bounty_id_bytes32"]),
            seeder=_EVM_ADDR_1,
            cumulative_amount=cum,
        )
        return build_bounty_voucher(
            v_kp,
            sponsor_pubkey=sponsor.pubkey_hex,
            bounty_id=ebid,
            bounty_id_bytes32=str(st_e["bounty_id_bytes32"]),
            chain_id=int(st_e["chain_id"]),
            contract=str(st_e["contract"]),
            token=str(st_e["token"]),
            seeder_pubkey=s_ok.pubkey_hex,
            seeder=_EVM_ADDR_1,
            cumulative_amount=cum,
            through_epoch=ep,
            verifier=v_evm_addr,
            signature=sig_hex,
            created_at=ts,
        )

    async def _run() -> None:
        with (
            Store(tmp_path / "r2b.sqlite3") as st,
            PaymentLedger(tmp_path / "r2b_l.sqlite3") as led,
        ):
            coord = BountyCoordinator(
                sponsor, esc_off, meta=meta, manifest_body=body, allow_loopback=False, ledger=led
            )
            coord.enrol_seeder(a_ok, epoch=0)
            coord.enrol_seeder(a_d1, epoch=0)
            coord.enrol_seeder(a_d2, epoch=0)

            # Epoch 0: s_ok gets voucher, s_dead1 & s_dead2 have elapsed challenges
            st.upsert_bounty_event(_mk_voucher(0, 5_000_000, t0 + 20), ebid)
            st.upsert_bounty_event(_mk_ch(s_dead1.pubkey_hex, 0, t0 + 10, "a1" * 16), ebid)
            st.upsert_bounty_event(_mk_ch(s_dead2.pubkey_hex, 0, t0 + 10, "a2" * 16), ebid)

            probe_ok: dict[str, bool] = {
                "93.184.216.10:6881": False,
                "1.2.3.4:6881": False,
                "8.8.8.8:6881": False,
            }
            probed_eps: list[str] = []

            async def _probe_stub(**kw: Any) -> ProbeResult:
                ep_s = str(kw["endpoint"])
                probed_eps.append(ep_s)
                ok = probe_ok[ep_s]
                return ProbeResult(
                    ok, kw["expected_peer_id"] if ok else b"", b"", 0.01, "ok" if ok else "down"
                )

            monkeypatch.setattr(cli_mod, "probe_bt_reachable", _probe_stub)

            # Sponsor offline (canary + both offline fail) -> ZERO misses recorded (I3)
            rev0 = await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=0,
                now=t0 + 100,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert rev0 == []
            assert "93.184.216.10:6881" in probed_eps
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_dead1.pubkey_hex) == 0
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_dead2.pubkey_hex) == 0

            # Sponsor online (canary succeeds, offline seeders fail) -> miss #1 for both offline seeders
            probe_ok["93.184.216.10:6881"] = True
            rev1 = await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=0,
                now=t0 + 120,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert rev1 == []
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_dead1.pubkey_hex) == 1
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_dead2.pubkey_hex) == 1

            # Epoch 1: s_ok vouchered again, s_dead1 & s_dead2 miss 2nd opportunity -> BOTH revoked!
            st.upsert_bounty_event(_mk_voucher(1, 10_000_000, t0 + 3620), ebid)
            st.upsert_bounty_event(_mk_ch(s_dead1.pubkey_hex, 1, t0 + 3610, "b1" * 16), ebid)
            st.upsert_bounty_event(_mk_ch(s_dead2.pubkey_hex, 1, t0 + 3610, "b2" * 16), ebid)
            rev2 = await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=1,
                now=t0 + 3700,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert len(rev2) == 2
            assert s_dead1.pubkey_hex not in coord.slots and s_dead2.pubkey_hex not in coord.slots
            assert s_ok.pubkey_hex in coord.slots
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_ok.pubkey_hex) == 0

    asyncio.run(_run())


def test_r2_assign_only_preceding_epoch_schedule_and_opportunity_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop 2 (C, I1/I4): sponsor at :55 before verifiers at :05 reconciles preceding epoch once per opportunity."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.events import build_bounty_voucher, verify_bounty_offer
    from shardbee.bounty.probe import ProbeResult
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.evm import EVM_ESCROW_CHAINS
    from shardbee.payments import PaymentLedger
    from shardbee.payments.escrow import evm_address_from_privkey, sign_voucher
    from shardbee.store import Store

    sponsor, v_kp = KeyPair.generate(), KeyPair.generate()
    s_ok, s_dead = KeyPair.generate(), KeyPair.generate()
    v_evm_pk = "0x" + "44" * 32
    v_evm_addr = evm_address_from_privkey(v_evm_pk)
    root = _make_model_dir(tmp_path / "m_r2_c")
    m_ev, body, built = build_native_release(sponsor, root, repo="r2-c-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    # Offer starts at :50 so sponsor at :55 runs 5m into each epoch BEFORE verifiers at :05 (15m into each epoch)
    t0 = 1_765_200_000
    esc_off = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="500.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        start_at=t0,
        end_at=t0 + 72_000,
        repo="r2-c-m",
        manifest_event_id=m_ev.id,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": "0x4444444444444444444444444444444444444444",
            "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [{"address": v_evm_addr, "nostr_pubkey": v_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": t0 + 400_000,
        },
        created_at=t0 - 10,
    )
    esc_o = verify_bounty_offer(esc_off)
    ebid = esc_o["bounty_id"]
    a_ok = build_bounty_accept(
        s_ok,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="93.184.216.20:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="base/usdc",
        created_at=t0 + 1,
    )
    a_dead = build_bounty_accept(
        s_dead,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="1.2.3.4:6881",
        payout_address=_EVM_ADDR_2,
        chain_asset="base/usdc",
        created_at=t0 + 2,
    )

    def _mk_ch(spk: str, ep: int, issued: int, cid: str) -> Event:
        return build_challenge(
            v_kp,
            bounty_id=ebid,
            btmh=built.btmh,
            challenge_id=cid,
            epoch=ep,
            seeder_pubkey=spk,
            nonce="d" * 64,
            issued_at=issued,
            deadline_at=issued + 30,
            picks=pick_challenge_blocks(meta, body, nonce="d" * 64, k=1),
            created_at=issued,
        )

    def _mk_v(spk: str, addr: str, ep: int, cum: int, ts: int) -> Event:
        st_e = esc_o["settlement"]
        sig_hex = sign_voucher(
            v_evm_pk,
            chain_id=int(st_e["chain_id"]),
            contract=str(st_e["contract"]),
            bounty_id_bytes32=str(st_e["bounty_id_bytes32"]),
            seeder=addr,
            cumulative_amount=cum,
        )
        return build_bounty_voucher(
            v_kp,
            sponsor_pubkey=sponsor.pubkey_hex,
            bounty_id=ebid,
            bounty_id_bytes32=str(st_e["bounty_id_bytes32"]),
            chain_id=int(st_e["chain_id"]),
            contract=str(st_e["contract"]),
            token=str(st_e["token"]),
            seeder_pubkey=spk,
            seeder=addr,
            cumulative_amount=cum,
            through_epoch=ep,
            verifier=v_evm_addr,
            signature=sig_hex,
            created_at=ts,
        )

    async def _probe_stub(**kw: Any) -> ProbeResult:
        ok = str(kw["endpoint"]) == "93.184.216.20:6881"
        return ProbeResult(
            ok, kw["expected_peer_id"] if ok else b"", b"", 0.01, "ok" if ok else "down"
        )

    monkeypatch.setattr(cli_mod, "probe_bt_reachable", _probe_stub)

    async def _run() -> None:
        with (
            Store(tmp_path / "r2c.sqlite3") as st,
            PaymentLedger(tmp_path / "r2c_l.sqlite3") as led,
        ):
            coord = BountyCoordinator(
                sponsor, esc_off, meta=meta, manifest_body=body, allow_loopback=False, ledger=led
            )
            coord.enrol_seeder(a_ok, epoch=0)
            coord.enrol_seeder(a_dead, epoch=0)

            # Hour 0 :55 (epoch 0): verifier has not run yet -> 0 misses
            await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=0,
                now=t0 + 300,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_dead.pubkey_hex) == 0

            # Hour 1 :05 (still epoch 0): verifier challenges both; s_ok vouchered, s_dead misses
            st.upsert_bounty_event(_mk_ch(s_ok.pubkey_hex, 0, t0 + 900, "c1" * 16), ebid)
            st.upsert_bounty_event(_mk_ch(s_dead.pubkey_hex, 0, t0 + 900, "c2" * 16), ebid)
            st.upsert_bounty_event(
                _mk_v(s_ok.pubkey_hex, _EVM_ADDR_1, 0, 5_000_000, t0 + 910), ebid
            )

            # Hour 1 :55 (epoch 1, before epoch 1 verifier!): reconciles preceding epoch 0 -> 1 miss for s_dead
            rev1 = await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=1,
                now=t0 + 3900,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert rev1 == []
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_dead.pubkey_hex) == 1
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_ok.pubkey_hex) == 0

            # Re-running in epoch 1 before epoch 1 challenge MUST NOT double-count epoch 0 (I1)!
            rev1_dup = await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=1,
                now=t0 + 4000,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert rev1_dup == []
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_dead.pubkey_hex) == 1

            # Hour 2 :05 (still epoch 1): verifier challenges both; s_ok vouchered, s_dead misses again
            st.upsert_bounty_event(_mk_ch(s_ok.pubkey_hex, 1, t0 + 4500, "d1" * 16), ebid)
            st.upsert_bounty_event(_mk_ch(s_dead.pubkey_hex, 1, t0 + 4500, "d2" * 16), ebid)
            st.upsert_bounty_event(
                _mk_v(s_ok.pubkey_hex, _EVM_ADDR_1, 1, 10_000_000, t0 + 4510), ebid
            )

            # Hour 2 :55 (epoch 2): reconciles preceding epoch 1 -> 2nd miss -> s_dead REVOKED, s_ok intact!
            rev2 = await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=2,
                now=t0 + 7500,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert len(rev2) == 1 and s_dead.pubkey_hex not in coord.slots
            assert s_ok.pubkey_hex in coord.slots
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_ok.pubkey_hex) == 0

            # Matching voucher clears an earlier miss (I4)
            led.record_slot_miss(
                bounty_id=ebid,
                seeder_pubkey=s_ok.pubkey_hex,
                accept_event_id=a_ok.id,
                epoch=0,
                reason="seed_prior_miss",
            )
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_ok.pubkey_hex) == 1
            await cli_mod._reconcile_assign_only_escrow_slots(
                st,
                led,
                coord,
                offer=esc_o,
                esc=esc_o["settlement"],
                epoch=2,
                now=t0 + 7510,
                allow_loopback=False,
                skip_spks=set(),
            )
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_ok.pubkey_hex) == 0

    asyncio.run(_run())


def test_r2_too_slow_requires_clean_sync_and_sqlite_response_dtag_filter(
    tmp_path: Path,
) -> None:
    """Fix Loop 2 (E, F, I2): too_slow requires clean post-deadline sync in both paths; SQLite d_tag filters responses."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.events import build_response, verify_challenge, verify_response
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.constants import KIND_BOUNTY_RESPONSE
    from shardbee.evm import EVM_ESCROW_CHAINS
    from shardbee.payments import PaymentLedger
    from shardbee.payments.escrow import evm_address_from_privkey
    from shardbee.store import Store

    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    v_evm_pk = "0x" + "55" * 32
    v_evm_addr = evm_address_from_privkey(v_evm_pk)
    root = _make_model_dir(tmp_path / "m_r2_ef")
    m_ev, body, built = build_native_release(sponsor, root, repo="r2-ef-m", license_spdx="MIT")
    meta = parse_torrent(built.raw)
    t0 = 1_765_300_000
    esc_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="5.00",
        max_slots=1,
        budget="500.00",
        epoch_length_s=3600,
        challenge_deadline_s=10,
        start_at=t0,
        end_at=t0 + 72_000,
        repo="r2-ef-m",
        manifest_event_id=m_ev.id,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [{"address": v_evm_addr, "nostr_pubkey": sponsor.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": t0 + 400_000,
        },
        created_at=t0 - 10,
    )
    bid_esc = verify_bounty_offer(esc_ev)["bounty_id"]

    async def _run() -> None:
        # Part E: too_slow with response_sync_clean=False records 0 misses; with True records 1 miss (escrow)
        for label, oev, bid_x, vpk, asset in (("esc", esc_ev, bid_esc, v_evm_pk, "base/usdc"),):
            with PaymentLedger(tmp_path / f"l_ef_{label}.sqlite3") as led:
                coord = BountyCoordinator(
                    sponsor,
                    oev,
                    meta=meta,
                    manifest_body=body,
                    allow_loopback=True,
                    ledger=led,
                    verifier_evm_privkey=vpk,
                )
                acc = build_bounty_accept(
                    seeder,
                    bounty_id=bid_x,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    btmh=built.btmh,
                    endpoint="127.0.0.1:6881",
                    payout_address=_EVM_ADDR_1,
                    chain_asset=asset,
                    created_at=t0 + 1,
                )
                coord.enrol_seeder(acc, epoch=0)
                ch0 = coord.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 10)
                ch0_d = verify_challenge(ch0)
                picks0 = ch0_d["picks"]
                resp0 = build_response(
                    seeder,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    bounty_id=bid_x,
                    challenge_id=ch0_d["challenge_id"],
                    challenge_event_id=ch0.id,
                    epoch=0,
                    nonce=ch0_d["nonce"],
                    responded_at=t0 + 12,
                    peer_id=derive_peer_id(seeder.pubkey_hex),
                    proofs=[
                        {
                            "file_path": picks0[0]["file_path"],
                            "piece_index": picks0[0]["piece_index"],
                            "block_index": picks0[0]["block_index"],
                            "block_b64": "AAAA",
                            "siblings": [],
                        }
                    ],
                )
                await coord.evaluate_response(
                    ch0, resp0, current_epoch=0, received_at=t0 + 50, response_sync_clean=False
                )
                assert led.count_slot_misses(bounty_id=bid_x, seeder_pubkey=seeder.pubkey_hex) == 0

                ch1 = coord.issue_challenge(seeder.pubkey_hex, epoch=1, now=t0 + 3610)
                ch1_d = verify_challenge(ch1)
                resp1 = build_response(
                    seeder,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    bounty_id=bid_x,
                    challenge_id=ch1_d["challenge_id"],
                    challenge_event_id=ch1.id,
                    epoch=1,
                    nonce=ch1_d["nonce"],
                    responded_at=t0 + 3612,
                    peer_id=derive_peer_id(seeder.pubkey_hex),
                    proofs=[
                        {
                            "file_path": ch1_d["picks"][0]["file_path"],
                            "piece_index": ch1_d["picks"][0]["piece_index"],
                            "block_index": ch1_d["picks"][0]["block_index"],
                            "block_b64": "AAAA",
                            "siblings": [],
                        }
                    ],
                )
                await coord.evaluate_response(
                    ch1, resp1, current_epoch=1, received_at=t0 + 3650, response_sync_clean=True
                )
                assert led.count_slot_misses(bounty_id=bid_x, seeder_pubkey=seeder.pubkey_hex) == 1

        # Part F: SQLite d_tags filter loads & verifies ONLY matching challenge responses
        picks = pick_challenge_blocks(meta, body, nonce="f" * 64, k=1)
        proof_stub = [
            {
                "file_path": picks[0]["file_path"],
                "piece_index": picks[0]["piece_index"],
                "block_index": picks[0]["block_index"],
                "block_b64": "AAAA",
                "siblings": [],
            }
        ]
        with Store(tmp_path / "r2f.sqlite3") as st_f:
            for i in range(40):
                cid_i = f"{i:032x}"
                r_i = build_response(
                    seeder,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    bounty_id=bid_esc,
                    challenge_id=cid_i,
                    challenge_event_id=f"{i + 1:064x}",
                    epoch=i,
                    nonce="f" * 64,
                    responded_at=t0 + 10 + i,
                    peer_id=derive_peer_id(seeder.pubkey_hex),
                    proofs=proof_stub,
                )
                st_f.upsert_bounty_event(r_i, bid_esc)
            verify_calls = 0

            def _counting_verify(
                ev: Event, *, expected_pubkey: str | None = None
            ) -> dict[str, Any]:
                nonlocal verify_calls
                verify_calls += 1
                return verify_response(ev, expected_pubkey=expected_pubkey)

            target_cid = f"{39:032x}"
            got = cli_mod._verified_bounty(
                st_f,
                KIND_BOUNTY_RESPONSE,
                _counting_verify,
                bounty_id=bid_esc,
                d_tags={target_cid},
            )
            assert len(got) == 1 and got[0][1]["challenge_id"] == target_cid
            assert verify_calls == 1

    asyncio.run(_run())


def test_r3_assign_only_voucher_clears_older_misses_preserving_newer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop 3 (P1, I4): ep0 fail -> ep1 voucher arrives late -> ep2 fail => 1 miss (not revoked); newer miss preserved."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.events import build_bounty_voucher, verify_bounty_offer
    from shardbee.bounty.probe import ProbeResult
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.evm import EVM_ESCROW_CHAINS
    from shardbee.payments import PaymentLedger
    from shardbee.payments.escrow import evm_address_from_privkey, sign_voucher
    from shardbee.store import Store

    sponsor, v_kp, s_main = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    v_evm_pk = "0x" + "66" * 32
    v_evm_addr = evm_address_from_privkey(v_evm_pk)
    m_ev, body, built = build_native_release(
        sponsor, _make_model_dir(tmp_path / "m_r3_p1"), repo="r3-p1-m", license_spdx="MIT"
    )
    meta, t0 = parse_torrent(built.raw), 1_766_000_000
    esc_off = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="5.00",
        max_slots=1,
        budget="500.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        start_at=t0,
        end_at=t0 + 72_000,
        repo="r3-p1-m",
        manifest_event_id=m_ev.id,
        created_at=t0 - 10,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": "0x4444444444444444444444444444444444444444",
            "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [{"address": v_evm_addr, "nostr_pubkey": v_kp.pubkey_hex}],
            "threshold": 1,
            "claim_deadline": t0 + 400_000,
        },
    )
    esc_o = verify_bounty_offer(esc_off)
    ebid, st_e = esc_o["bounty_id"], esc_o["settlement"]
    acc = build_bounty_accept(
        s_main,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="93.184.216.30:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="base/usdc",
        created_at=t0 + 1,
    )
    picks = pick_challenge_blocks(meta, body, nonce="e" * 64, k=1)

    async def _probe_fail(**_kw: Any) -> ProbeResult:
        return ProbeResult(False, b"", b"", 0.01, "down")

    monkeypatch.setattr(cli_mod, "probe_bt_reachable", _probe_fail)

    async def _run() -> None:
        with Store(tmp_path / "p1.sqlite3") as st, PaymentLedger(tmp_path / "p1_l.sqlite3") as led:
            coord = BountyCoordinator(
                sponsor, esc_off, meta=meta, manifest_body=body, allow_loopback=False, ledger=led
            )
            coord.enrol_seeder(acc, epoch=0)
            # Epoch 0: failed opportunity -> 1 miss
            st.upsert_bounty_event(
                build_challenge(
                    v_kp,
                    bounty_id=ebid,
                    btmh=built.btmh,
                    challenge_id="e0" * 16,
                    epoch=0,
                    seeder_pubkey=s_main.pubkey_hex,
                    nonce="e" * 64,
                    issued_at=t0 + 10,
                    deadline_at=t0 + 40,
                    picks=picks,
                    created_at=t0 + 10,
                ),
                ebid,
            )
            assert (
                await cli_mod._reconcile_assign_only_escrow_slots(
                    st,
                    led,
                    coord,
                    offer=esc_o,
                    esc=st_e,
                    epoch=0,
                    now=t0 + 100,
                    allow_loopback=False,
                    skip_spks=set(),
                )
                == []
            )
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_main.pubkey_hex) == 1

            # Epoch 1 voucher arrives late; Epoch 2 fails -> ep1 voucher clears ep0 miss => 1 miss, NO revocation
            sig_hex = sign_voucher(
                v_evm_pk,
                chain_id=int(st_e["chain_id"]),
                contract=str(st_e["contract"]),
                bounty_id_bytes32=str(st_e["bounty_id_bytes32"]),
                seeder=_EVM_ADDR_1,
                cumulative_amount=5_000_000,
            )
            st.upsert_bounty_event(
                build_bounty_voucher(
                    v_kp,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    bounty_id=ebid,
                    bounty_id_bytes32=str(st_e["bounty_id_bytes32"]),
                    chain_id=int(st_e["chain_id"]),
                    contract=str(st_e["contract"]),
                    token=str(st_e["token"]),
                    seeder_pubkey=s_main.pubkey_hex,
                    seeder=_EVM_ADDR_1,
                    cumulative_amount=5_000_000,
                    through_epoch=1,
                    verifier=v_evm_addr,
                    signature=sig_hex,
                    created_at=t0 + 4200,
                ),
                ebid,
            )
            st.upsert_bounty_event(
                build_challenge(
                    v_kp,
                    bounty_id=ebid,
                    btmh=built.btmh,
                    challenge_id="e2" * 16,
                    epoch=2,
                    seeder_pubkey=s_main.pubkey_hex,
                    nonce="e" * 64,
                    issued_at=t0 + 7210,
                    deadline_at=t0 + 7240,
                    picks=picks,
                    created_at=t0 + 7210,
                ),
                ebid,
            )
            assert (
                await cli_mod._reconcile_assign_only_escrow_slots(
                    st,
                    led,
                    coord,
                    offer=esc_o,
                    esc=st_e,
                    epoch=2,
                    now=t0 + 7300,
                    allow_loopback=False,
                    skip_spks=set(),
                )
                == []
            )
            assert s_main.pubkey_hex in coord.slots
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_main.pubkey_hex) == 1

            # Re-running preserves the newer ep2 miss (not cleared by older ep1 voucher);
            # skip the re-probe so a wrongly cleared miss cannot be re-inserted.
            assert (
                await cli_mod._reconcile_assign_only_escrow_slots(
                    st,
                    led,
                    coord,
                    offer=esc_o,
                    esc=st_e,
                    epoch=2,
                    now=t0 + 7350,
                    allow_loopback=False,
                    skip_spks={s_main.pubkey_hex},
                )
                == []
            )
            assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=s_main.pubkey_hex) == 1

    asyncio.run(_run())


def test_r3_assign_only_skips_reconciliation_when_escrow_sync_unclean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop 3 (P3, I2): assign-only escrow sponsor skips slot reconciliation when relay sync fails/truncates."""
    from shardbee import cli as cli_mod
    from shardbee.bounty.events import verify_bounty_offer
    from shardbee.bounty.proof import pick_challenge_blocks
    from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
    from shardbee.payments import PaymentLedger
    from shardbee.payments.escrow import evm_address_from_privkey
    from shardbee.publish import load_keypair
    from shardbee.store import Store

    sp_home = str(tmp_path / "p3_sp")
    assert cli_mod.main(["--home", sp_home, "keygen"]) == 0
    paths = get_paths(sp_home)
    sponsor, v_kp, seeder = load_keypair(paths), KeyPair.generate(), KeyPair.generate()
    m_ev, body, built = build_native_release(
        sponsor, _make_model_dir(tmp_path / "m_r3_p3"), repo="r3-p3-m", license_spdx="MIT"
    )
    meta, t0 = parse_torrent(built.raw), 1_766_100_000
    esc_off = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="5.00",
        max_slots=1,
        budget="500.00",
        epoch_length_s=3600,
        challenge_deadline_s=30,
        start_at=t0,
        end_at=t0 + 72_000,
        repo="r3-p3-m",
        manifest_event_id=m_ev.id,
        created_at=t0 - 10,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
            "sponsor_address": _EVM_ADDR_3,
            "verifiers": [
                {
                    "address": evm_address_from_privkey("0x" + "77" * 32),
                    "nostr_pubkey": v_kp.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": t0 + 400_000,
        },
    )
    ebid = verify_bounty_offer(esc_off)["bounty_id"]
    acc = build_bounty_accept(
        seeder,
        bounty_id=ebid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_EVM_ADDR_1,
        chain_asset="base/usdc",
        created_at=t0 + 1,
    )
    ch0 = build_challenge(
        v_kp,
        bounty_id=ebid,
        btmh=built.btmh,
        challenge_id="f0" * 16,
        epoch=0,
        seeder_pubkey=seeder.pubkey_hex,
        nonce="f" * 64,
        issued_at=t0 + 10,
        deadline_at=t0 + 40,
        picks=pick_challenge_blocks(meta, body, nonce="f" * 64, k=1),
        created_at=t0 + 10,
    )
    with Store(paths.db_path) as st, PaymentLedger(paths.ledger_path) as led:
        st.upsert_manifest(m_ev, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        for ev_x in (esc_off, acc, ch0):
            st.upsert_bounty_event(ev_x, ebid)
        coord = BountyCoordinator(
            sponsor, esc_off, meta=meta, manifest_body=body, allow_loopback=True, ledger=led
        )
        st.upsert_bounty_event(coord.enrol_seeder(acc, epoch=0).slot_event, ebid)

    reconcile_calls: list[int] = []
    orig_rec = cli_mod._reconcile_assign_only_escrow_slots

    async def _spy_rec(*args: Any, **kwargs: Any) -> list[str]:
        reconcile_calls.append(1)
        return await orig_rec(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "_reconcile_assign_only_escrow_slots", _spy_rec)
    cli_mod.main(
        [
            "--home",
            sp_home,
            "bounty",
            "verify",
            ebid,
            "--assign-slots-only",
            "--now",
            str(t0 + 100),
            "--relay",
            "ws://127.0.0.1:1",
            "--allow-loopback",
        ]
    )
    assert reconcile_calls == []
    with PaymentLedger(paths.ledger_path) as led:
        assert led.count_slot_misses(bounty_id=ebid, seeder_pubkey=seeder.pubkey_hex) == 0
