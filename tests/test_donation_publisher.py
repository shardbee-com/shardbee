"""Tests for M15 Step 4: managed donation publisher service (`shardbee-donations publish`)."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
from pathlib import Path
from typing import Any

import pytest

from shardbee import evm, safety
from shardbee.bounty.donate_recipe import (
    DONATION_CLAIM_GRACE_S,
    DONATION_CUSTOM_DAYS,
    DONATION_CUSTOM_SLOTS,
    DONATION_EPOCH_LENGTH_S,
    build_donation_offer_draft,
    derive_donation_offer_nonce,
    parse_public_verifiers_spec,
)
from shardbee.bounty.events import (
    build_bounty_accept,
    build_escrow_offer_draft,
    manifest_digest,
    verify_bounty_offer,
    verify_slot_assignment,
)
from shardbee.bounty.probe import ProbeEgressError, ProbeResult
from shardbee.constants import (
    KIND_BOUNTY_OFFER,
    KIND_BOUNTY_SLOT,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
)
from shardbee.donations import cli as donations_cli
from shardbee.donations.common import RelayPublishPacer
from shardbee.donations.publisher import DonationPublisher, PublisherConfig
from shardbee.manifest import (
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.keys import KeyPair, encode_nsec
from shardbee.nostr.relay import RelayPool
from shardbee.payments import escrow
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length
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


def _make_eligible_manifest(
    pub_kp: KeyPair,
    *,
    repo: str = "org/pub-model",
    tag: str = "v1",
    created_at: int = 1_750_000_000,
) -> tuple[Any, dict[str, Any], bytes]:
    files_map = {
        "config.json": (f'{{"tag":"{tag}"}}'.encode("ascii") * 40)[:512],
        "s1.safetensors": (f"w1-{tag}-".encode("ascii") * 120)[:1024],
        "s2.safetensors": (f"w2-{tag}-".encode("ascii") * 120)[:1024],
        "s3.safetensors": (f"w3-{tag}-".encode("ascii") * 120)[:1024],
        "s4.safetensors": (f"w4-{tag}-".encode("ascii") * 120)[:1024],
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
    ev = build_manifest_event(pub_kp, body, created_at=created_at)
    return ev, body, raw_t


def _make_anvil_public_verifiers() -> tuple[
    tuple[evm.PublicVerifierSpec, ...], list[dict[str, str]]
]:
    v_specs = parse_public_verifiers_spec(
        [
            {"address": ANVIL_ACCOUNTS[1][1], "npub": KeyPair.from_hex("11" * 32).npub},
            {"address": ANVIL_ACCOUNTS[2][1], "npub": KeyPair.from_hex("22" * 32).npub},
            {"address": ANVIL_ACCOUNTS[3][1], "npub": KeyPair.from_hex("33" * 32).npub},
        ]
    )
    return v_specs, [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]


def _encode_bounty_created_log(
    *,
    bounty_id_bytes32: str,
    sponsor: str,
    token: str,
    amount: int,
    claim_deadline: int,
    threshold: int,
    verifiers: list[str],
    block_number: int,
    block_hash: str,
    tx_hash: str,
    log_index: int = 0,
    contract: str = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
) -> dict[str, Any]:
    data = (
        evm.encode_uint256(amount)
        + evm.encode_uint256(claim_deadline)
        + evm.encode_uint256(threshold)
        + evm.encode_uint256(4 * 32)
        + evm.encode_uint256(len(verifiers))
        + b"".join(evm.encode_address(v) for v in verifiers)
    )
    return {
        "address": contract,
        "topics": [
            evm.TOPIC_BOUNTY_CREATED_HEX,
            bounty_id_bytes32,
            "0x" + evm.encode_address(sponsor).hex(),
            "0x" + evm.encode_address(token).hex(),
        ],
        "data": "0x" + data.hex(),
        "blockNumber": hex(block_number),
        "blockHash": block_hash,
        "transactionHash": tx_hash,
        "logIndex": hex(log_index),
    }


class _FakeEvmRpc:
    """In-memory fake EvmRpcClient for deterministic unit tests (chunking, reorgs, confirmations)."""

    def __init__(
        self,
        *,
        chain_id: int = 8453,
        max_log_range: int = 5,
        code_bytes: bytes = b"\x60\x00",
    ) -> None:
        self.chain_id = chain_id
        self.max_log_range = max_log_range
        self.code_bytes = code_bytes
        self.head = 0
        self.blocks: dict[int, str] = {}
        self.logs: list[dict[str, Any]] = []
        self.txs: dict[str, dict[str, Any]] = {}
        self.bounties: dict[str, evm.OnChainBounty] = {}
        self.get_logs_calls: list[tuple[int, int]] = []

    def set_chain(self, block_hashes: dict[int, str]) -> None:
        self.blocks = dict(block_hashes)
        self.head = max(block_hashes) if block_hashes else 0

    async def eth_chain_id(self) -> int:
        return self.chain_id

    async def eth_block_number(self) -> int:
        return self.head

    async def eth_get_code(self, _addr: str) -> bytes:
        return self.code_bytes

    async def eth_get_block_by_number(self, tag: str = "latest") -> dict[str, Any]:
        num = self.head if tag == "latest" else int(tag, 16)
        if num not in self.blocks:
            raise escrow.EscrowRpcError(f"block {num} not found")
        return {"number": hex(num), "hash": self.blocks[num]}

    async def eth_get_transaction_by_hash(self, tx_hash: str) -> dict[str, Any] | None:
        return self.txs.get(tx_hash.lower())

    async def eth_get_logs(
        self,
        *,
        address: str,
        topics: list[Any],
        from_block: int,
        to_block: int,
    ) -> list[dict[str, Any]]:
        self.get_logs_calls.append((from_block, to_block))
        if (to_block - from_block + 1) > self.max_log_range:
            raise escrow.EscrowRpcError("query exceeds max block range", code=-32005)
        out: list[dict[str, Any]] = []
        for lg in self.logs:
            bn = int(lg["blockNumber"], 16)
            if (
                from_block <= bn <= to_block
                and lg["address"].lower() == address.lower()
                and (not topics or lg["topics"][0].lower() == str(topics[0]).lower())
            ):
                out.append(lg)
        return out

    async def eth_get_logs_chunked(
        self,
        *,
        address: str,
        topics: list[Any],
        from_block: int,
        to_block: int,
        max_range: int = 2000,
    ) -> list[dict[str, Any]]:
        return await escrow.EvmRpcClient.eth_get_logs_chunked(
            self,  # type: ignore[arg-type]
            address=address,
            topics=topics,
            from_block=from_block,
            to_block=to_block,
            max_range=max_range,
        )

    async def get_bounty(self, _contract: str, bounty_id_bytes32: bytes | str) -> evm.OnChainBounty:
        key = evm.normalize_bytes32(bounty_id_bytes32).lower()
        return self.bounties.get(
            key,
            evm.OnChainBounty(
                sponsor=evm.ZERO_ADDRESS,
                claim_deadline=0,
                threshold=0,
                token=evm.ZERO_ADDRESS,
                deposited=0,
                remaining=0,
                verifiers=(),
            ),
        )


def test_publisher_offline_chunking_confirmations_reorg_pending_retry_and_expiry(
    tmp_path: Path,
) -> None:
    """Fake-RPC unit suite covering chunking, confirmations, reorgs, pending resync, retry, expiry, and locks."""
    pub_kp = KeyPair.from_hex("aa" * 32)
    model_kp = KeyPair.from_hex("bb" * 32)
    donor_addr = ANVIL_ACCOUNTS[0][1]
    v_specs, offer_vs = _make_anvil_public_verifiers()
    v_addrs = [v.address for v in v_specs]
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address

    ev_m1, body_m1, _ = _make_eligible_manifest(model_kp, repo="org/m1", tag="rev1")
    ev_m2, body_m2, _ = _make_eligible_manifest(model_kp, repo="org/m2", tag="rev1")

    now_box = [1_750_005_000]
    code_bytes = b"\x60\x80\x60\x40"
    code_hash = evm.keccak256_hex(code_bytes)
    fake_rpc = _FakeEvmRpc(chain_id=8453, max_log_range=3, code_bytes=code_bytes)
    fake_rpc.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 21)})

    # Build 3 quotes:
    # q1: normal $10 donation on m1 at block 5 (fast path direct tx)
    q1 = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m1,
        manifest_event_id=ev_m1.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_box[0] - 60,
        verifiers=offer_vs,
        threshold=2,
    )
    # q_expired: already past end_at -> MUST NEVER be published
    q_exp = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m1,
        manifest_event_id=ev_m1.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="5.00",
        start_at=now_box[0] - 30 * 86400,
        verifiers=offer_vs,
        threshold=2,
    )
    # q2: large $1000 donation on m2 at block 18 (unconfirmed while head=20, conf=5; ALSO initially missing m2!)
    q2 = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m2,
        manifest_event_id=ev_m2.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="1000.00",
        start_at=now_box[0] - 30,
        verifiers=offer_vs,
        threshold=2,
    )

    for q, blk, txh, direct in (
        (q1, 5, "0x" + "01" * 32, True),
        (q_exp, 6, "0x" + "02" * 32, True),
        (
            q2,
            18,
            "0x" + "03" * 32,
            False,
        ),  # False simulates smart-contract wallet (fallback match!)
    ):
        fake_rpc.logs.append(
            _encode_bounty_created_log(
                bounty_id_bytes32=q.bounty_id_bytes32,
                sponsor=donor_addr,
                token=base_usdc,
                amount=q.amount_atomic,
                claim_deadline=q.claim_deadline,
                threshold=2,
                verifiers=v_addrs,
                block_number=blk,
                block_hash=fake_rpc.blocks[blk],
                tx_hash=txh,
            )
        )
        if direct:
            fake_rpc.txs[txh.lower()] = {
                "to": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                "input": q.create_bounty_calldata,
            }
        else:
            # Smart wallet / Safe entrypoint tx (not direct createBounty calldata)
            fake_rpc.txs[txh.lower()] = {
                "to": "0x0000000000000000000000000000000000001234",
                "input": "0xdeadbeef",
            }
        fake_rpc.bounties[q.bounty_id_bytes32.lower()] = evm.OnChainBounty(
            sponsor=donor_addr,
            claim_deadline=q.claim_deadline,
            threshold=2,
            token=base_usdc,
            deposited=q.amount_atomic,
            remaining=q.amount_atomic,
            verifiers=tuple(v_addrs),
        )

    async def _run() -> None:
        async with FakeRelay() as relay:
            # Publish ONLY ev_m1 initially
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(ev_m1)

            cfg = PublisherConfig(
                state_dir=tmp_path / "pub_state",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                confirmations={8453: 5},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                log_chunk_size=10,  # exceeds fake_rpc.max_log_range=3 -> tests adaptive chunking!
                resync_cooldown_s=1.0,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type]
                clock=lambda: now_box[0],
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                # Exclusive lock prevents second instance on same state_dir
                with pytest.raises(RuntimeError, match="already holds lock"):
                    DonationPublisher(
                        pub_kp,
                        cfg,
                        rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type]
                    )

                # Poll 1: head=20, confirmations=5 -> safe_head=15.
                # q1 (block 5) published, q_exp (block 6) skipped (expired_window), q2 (block 18) unconfirmed!
                r1 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r1["chains"][8453]["safe_head"] == 15
                assert r1["chains"][8453]["counts"].get("published") == 1
                assert r1["chains"][8453]["counts"].get("expired_window") == 1
                assert not pub.state.has_processed(
                    8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, q_exp.bounty_id_bytes32
                )
                assert not pub.state.has_processed(
                    8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, q2.bounty_id_bytes32
                )
                # Adaptive chunking actually halved range <= 3
                assert any((hi - lo + 1) <= 3 for lo, hi in fake_rpc.get_logs_calls)

                # Poll 2: advance head to 25 -> safe_head=20 -> q2 (block 18) now confirmed,
                # but m2 is NOT yet on relay -> lands in pending_unmatched!
                for b in range(21, 26):
                    fake_rpc.blocks[b] = "0x" + f"{b:064x}"
                fake_rpc.head = 25
                now_box[0] += 10
                r2 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r2["chains"][8453]["counts"].get("pending_unmatched") == 1
                assert len(pub.state.list_pending_unmatched(chain_id=8453, now=now_box[0])) == 1

                # Now publish ev_m2 to relay -> next poll resolves q2 via FALLBACK bountyIdOf match!
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(ev_m2)
                now_box[0] += 10
                r3 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r3["chains"][8453]["counts"].get("pending_published") == 1
                assert pub.state.list_pending_unmatched(chain_id=8453, now=now_box[0]) == []
                assert pub.state.has_processed(
                    8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, q2.bounty_id_bytes32
                )

                # Simulate REORG at block 20 (fork hash changes!) + new donation q3 on winning fork at block 19
                q3 = build_donation_offer_draft(
                    publisher_pubkey=pub_kp.pubkey_hex,
                    manifest_body=body_m1,
                    manifest_event_id=ev_m1.id,
                    sponsor_address=donor_addr,
                    chain_id=8453,
                    token="USDC",
                    amount_or_atomic="25.00",
                    start_at=now_box[0] - 5,
                    verifiers=offer_vs,
                    threshold=2,
                )
                for b in range(19, 27):
                    fake_rpc.blocks[b] = "0x" + f"f{b:063x}"  # forked hashes!
                fake_rpc.head = 26
                tx3 = "0x" + "04" * 32
                fake_rpc.logs.append(
                    _encode_bounty_created_log(
                        bounty_id_bytes32=q3.bounty_id_bytes32,
                        sponsor=donor_addr,
                        token=base_usdc,
                        amount=q3.amount_atomic,
                        claim_deadline=q3.claim_deadline,
                        threshold=2,
                        verifiers=v_addrs,
                        block_number=19,
                        block_hash=fake_rpc.blocks[19],
                        tx_hash=tx3,
                    )
                )
                fake_rpc.txs[tx3.lower()] = {
                    "to": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                    "input": q3.create_bounty_calldata,
                }
                fake_rpc.bounties[q3.bounty_id_bytes32.lower()] = evm.OnChainBounty(
                    sponsor=donor_addr,
                    claim_deadline=q3.claim_deadline,
                    threshold=2,
                    token=base_usdc,
                    deposited=q3.amount_atomic,
                    remaining=q3.amount_atomic,
                    verifiers=tuple(v_addrs),
                )
                now_box[0] += 10
                r4 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r4["chains"][8453]["rewound"] is True
                assert r4["chains"][8453]["counts"].get("published") == 1
                # q1 and q2 were deduped (not republished)
                assert r4["chains"][8453]["counts"].get("duplicate", 0) >= 1

                # Verify all 3 valid offers are on the relay and pass verify_bounty_offer
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    offers = await rp.query(
                        [{"kinds": [KIND_BOUNTY_OFFER], "authors": [pub_kp.pubkey_hex]}]
                    )
                bids = {verify_bounty_offer(e)["bounty_id"] for e in offers}
                assert bids == {q1.bounty_id, q2.bounty_id, q3.bounty_id}

            # Retry exact persisted offer when relay was unreachable during initial processing
            pub_kp2 = KeyPair.from_hex("cc" * 32)
            q_retry = build_donation_offer_draft(
                publisher_pubkey=pub_kp2.pubkey_hex,
                manifest_body=body_m1,
                manifest_event_id=ev_m1.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="15.00",
                start_at=now_box[0] - 10,
                verifiers=offer_vs,
                threshold=2,
            )
            fake_rpc2 = _FakeEvmRpc(chain_id=8453, max_log_range=10, code_bytes=code_bytes)
            fake_rpc2.set_chain({1: "0x" + "a" * 64, 2: "0x" + "b" * 64})
            tx_r = "0x" + "05" * 32
            fake_rpc2.logs.append(
                _encode_bounty_created_log(
                    bounty_id_bytes32=q_retry.bounty_id_bytes32,
                    sponsor=donor_addr,
                    token=base_usdc,
                    amount=q_retry.amount_atomic,
                    claim_deadline=q_retry.claim_deadline,
                    threshold=2,
                    verifiers=v_addrs,
                    block_number=1,
                    block_hash=fake_rpc2.blocks[1],
                    tx_hash=tx_r,
                )
            )
            fake_rpc2.txs[tx_r] = {
                "to": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                "input": q_retry.create_bounty_calldata,
            }
            fake_rpc2.bounties[q_retry.bounty_id_bytes32.lower()] = evm.OnChainBounty(
                sponsor=donor_addr,
                claim_deadline=q_retry.claim_deadline,
                threshold=2,
                token=base_usdc,
                deposited=q_retry.amount_atomic,
                remaining=q_retry.amount_atomic,
                verifiers=tuple(v_addrs),
            )
            # First run with NO relays -> signed offer persisted with published_at IS NULL
            cfg_no_rel = PublisherConfig(
                state_dir=tmp_path / "pub_retry",
                relays=(),
                rpc_urls={8453: "http://127.0.0.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(
                pub_kp2,
                cfg_no_rel,
                rpc_factory=lambda _c, _u: fake_rpc2,  # type: ignore[arg-type]
                clock=lambda: now_box[0],
                pacer=RelayPublishPacer(0.0),
            ) as pub2:
                pub2.register_manifest_event(ev_m1, now=now_box[0])
                res_q = await pub2.poll_chain(8453, now=now_box[0])
                assert res_q["counts"].get("queued_retry") == 1
                unpub = pub2.state.list_unpublished(now=now_box[0])
                assert len(unpub) == 1
                saved_event_id = json.loads(str(unpub[0]["offer_json"]))["id"]

            # Second run with relay online -> retries EXACT SAME offer_event_id!
            cfg_with_rel = PublisherConfig(
                state_dir=tmp_path / "pub_retry",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(
                pub_kp2,
                cfg_with_rel,
                rpc_factory=lambda _c, _u: fake_rpc2,  # type: ignore[arg-type]
                clock=lambda: now_box[0] + 5,
                pacer=RelayPublishPacer(0.0),
            ) as pub2b:
                res_r = await pub2b.poll_chain(8453, now=now_box[0] + 5)
                assert res_r["counts"].get("retried_published") == 1
                assert pub2b.state.list_unpublished(now=now_box[0] + 5) == []
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    evs_r = await rp.query(
                        [{"kinds": [KIND_BOUNTY_OFFER], "authors": [pub_kp2.pubkey_hex]}]
                    )
                assert [e.id for e in evs_r] == [saved_event_id]

    asyncio.run(_run())


def test_publisher_fails_closed_on_bad_egress_at_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pub_kp = KeyPair.from_hex("ab" * 32)
    v_specs, _ = _make_anvil_public_verifiers()
    monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "198.51.100.10")
    monkeypatch.setenv("SHARDBEE_FORBIDDEN_BT_IPS", "198.51.100.10")
    cfg = PublisherConfig(
        state_dir=tmp_path / "bad_egress",
        relays=(),
        rpc_urls={8453: "http://127.0.0.1:1"},
        confirmations={8453: 0},
        start_blocks={8453: 0},
        public_verifiers=v_specs,
        allow_loopback=True,
    )
    with pytest.raises(ProbeEgressError):
        DonationPublisher(pub_kp, cfg)


@pytest.mark.timeout(120)
def test_publisher_anvil_8453_direct_and_slot_reconciliation_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real Anvil (8453) + canonical ShardBeeEscrow + FakeRelay: CLI publish --once, older-rev match, and slot assignment."""
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    _, usdc_deployed = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    pub_kp = KeyPair.from_hex("44" * 32)
    model_kp = KeyPair.from_hex("55" * 32)
    seeder_kp = KeyPair.from_hex("66" * 32)
    donor_pk, donor_addr = ANVIL_ACCOUNTS[0]
    v_specs, offer_vs = _make_anvil_public_verifiers()

    ev_m_old, body_m_old, _ = _make_eligible_manifest(
        model_kp, repo="org/anvil-m", tag="rev1", created_at=1_750_000_000
    )
    ev_m_new, _body_m_new, _ = _make_eligible_manifest(
        model_kp, repo="org/anvil-m", tag="rev2", created_at=1_750_000_100
    )

    proc, rpc_url = _start_anvil(chain_id=8453)
    try:

        async def _run() -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc, expected_chain_id=8453)

            # Deploy canonical ShardBeeEscrow at 0xadba... via CREATE2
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

            # Etch MockERC20 at Base USDC + mint 100 USDC to donor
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
                calldata=SEL_MINT
                + evm.encode_address(donor_addr)
                + evm.encode_uint256(100_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )

            blk = await rpc.eth_get_block_by_number("latest")
            chain_now = int(blk["timestamp"], 16)

            # Donor funds a $10 donation targeting the OLDER revision ev_m_old!
            quote = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=body_m_old,
                manifest_event_id=ev_m_old.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=chain_now - 10,
                verifiers=offer_vs,
                threshold=2,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=bytes.fromhex(quote.approve_calldata[2:]),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=canonical_contract,
                calldata=bytes.fromhex(quote.create_bounty_calldata[2:]),
                wait=True,
            )

            async with FakeRelay() as relay:
                # Publish BOTH older and newer manifest revisions to relay
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(ev_m_old)
                    await rp.publish(ev_m_new)

                key_file = tmp_path / "pub.nsec"
                key_file.write_text(encode_nsec(pub_kp.seckey.hex()) + "\n", encoding="ascii")
                state_dir = tmp_path / "cli_pub_state"

                pv_str = ",".join(f"{v.address}:{v.npub}" for v in v_specs)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = await asyncio.to_thread(
                        donations_cli.main,
                        [
                            "publish",
                            "--state-dir",
                            str(state_dir),
                            "--key-file",
                            str(key_file),
                            "--relay",
                            relay.url,
                            "--rpc-url",
                            f"base={rpc_url}",
                            "--confirmations",
                            "base=0",
                            "--start-block",
                            "base=0",
                            "--public-verifiers",
                            pv_str,
                            "--publish-pace",
                            "0",
                            "--allow-unbound-bt",
                            "--allow-loopback",
                            "--once",
                        ],
                    )
                assert rc == 0
                cli_res = json.loads(buf.getvalue())
                assert cli_res["chains"]["8453"]["counts"].get("published") == 1

                # Offer is on the relay matching the exact older revision and donor sponsor_address
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    offers = await rp.query(
                        [{"kinds": [KIND_BOUNTY_OFFER], "authors": [pub_kp.pubkey_hex]}]
                    )
                assert len(offers) == 1
                verified_off = verify_bounty_offer(offers[0], expected_pubkey=pub_kp.pubkey_hex)
                assert verified_off["bounty_id"] == quote.bounty_id
                assert verified_off["manifest_event_id"] == ev_m_old.id
                assert verified_off["settlement"]["sponsor_address"] == donor_addr

                # Now a seeder enrolls (Kind 33006) -> publisher assigns slot (Kind 33007) with NO EVM key!
                acc_ev = build_bounty_accept(
                    seeder_kp,
                    bounty_id=quote.bounty_id,
                    sponsor_pubkey=pub_kp.pubkey_hex,
                    btmh=quote.offer_body["btmh"],
                    endpoint="127.0.0.1:6881",
                    payout_address=ANVIL_ACCOUNTS[4][1],
                    chain_asset="base/usdc",
                )
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(acc_ev)

                async def _ok_reach(**kwargs: Any) -> ProbeResult:
                    return ProbeResult(
                        ok=True,
                        peer_id=kwargs["expected_peer_id"],
                        block_bytes=b"",
                        elapsed_s=0.01,
                        reason="ok",
                    )

                monkeypatch.setattr("shardbee.cli.probe_bt_reachable", _ok_reach)
                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = await asyncio.to_thread(
                        donations_cli.main,
                        [
                            "publish",
                            "--state-dir",
                            str(state_dir),
                            "--key-file",
                            str(key_file),
                            "--relay",
                            relay.url,
                            "--rpc-url",
                            f"base={rpc_url}",
                            "--confirmations",
                            "base=0",
                            "--public-verifiers",
                            pv_str,
                            "--publish-pace",
                            "0",
                            "--allow-unbound-bt",
                            "--allow-loopback",
                            "--once",
                        ],
                    )
                assert rc2 == 0
                cli_res2 = json.loads(buf2.getvalue())
                assert len(cli_res2["slots"]) == 1
                assert cli_res2["slots"][0]["slots"] == 1
                assert seeder_kp.pubkey_hex in cli_res2["slots"][0]["newly_enrolled"]

                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    slot_evs = await rp.query(
                        [{"kinds": [KIND_BOUNTY_SLOT], "authors": [pub_kp.pubkey_hex]}]
                    )
                assert len(slot_evs) == 1
                sl = verify_slot_assignment(
                    slot_evs[0], expected_pubkey=pub_kp.pubkey_hex, offer=verified_off
                )
                assert sl["seeder_pubkey"] == seeder_kp.pubkey_hex
                assert sl["status"] == "assigned"

        asyncio.run(_run())
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


def test_donations_cli_publish_and_verify_real_entrypoints_without_relay_flag_and_bt_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B1 + m2: real `publish` and `verify` entrypoints resolve relays via paths/env, finish a cycle,
    write heartbeats, and fail closed by default when SHARDBEE_BT_OUTGOING is unset.
    """
    from aiohttp import web

    pub_kp = KeyPair.from_hex("61" * 32)
    ver_kp = KeyPair.from_hex("62" * 32)
    v_specs, _ = _make_anvil_public_verifiers()
    pv_str = ",".join(f"{v.address}:{v.npub}" for v in v_specs)

    pub_key_file = tmp_path / "pub.nsec"
    pub_key_file.write_text(encode_nsec(pub_kp.seckey.hex()) + "\n", encoding="ascii")
    ver_key_file = tmp_path / "ver.nsec"
    ver_key_file.write_text(encode_nsec(ver_kp.seckey.hex()) + "\n", encoding="ascii")
    ver_evm_file = tmp_path / "ver.evm"
    ver_evm_file.write_text(ANVIL_ACCOUNTS[1][0] + "\n", encoding="ascii")

    # Stub JSON-RPC server answering eth_chainId, eth_blockNumber, eth_getCode, eth_getBlockByNumber, eth_getLogs.
    async def _rpc_handler(request: web.Request) -> web.Response:
        body = await request.json()
        method = body.get("method")
        rid = body.get("id", 1)
        if method == "eth_chainId":
            result: Any = hex(8453)
        elif method == "eth_blockNumber":
            result = hex(5)
        elif method == "eth_getCode":
            result = "0x6000"
        elif method == "eth_getBlockByNumber":
            result = {"number": hex(5), "hash": "0x" + "ab" * 32}
        elif method == "eth_getLogs":
            result = []
        else:
            result = None
        return web.json_response({"jsonrpc": "2.0", "id": rid, "result": result})

    async def _run() -> None:
        app = web.Application()
        app.router.add_post("/", _rpc_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        rpc_url = f"http://127.0.0.1:{port}"
        try:
            async with FakeRelay() as relay:
                home_dir = tmp_path / "home"
                cfg_dir = home_dir / "config"
                cfg_dir.mkdir(parents=True)
                (cfg_dir / "relays.json").write_text(
                    json.dumps({"relays": [relay.url]}), encoding="utf-8"
                )
                monkeypatch.delenv("SHARDBEE_RELAYS", raising=False)
                monkeypatch.delenv("SHARDBEE_NO_DEFAULT_RELAYS", raising=False)
                monkeypatch.delenv("SHARDBEE_BT_OUTGOING", raising=False)
                monkeypatch.delenv("SHARDBEE_FORBIDDEN_BT_IPS", raising=False)

                # m2: default startup without SHARDBEE_BT_OUTGOING fails closed for both services.
                with pytest.raises(ProbeEgressError, match="SHARDBEE_BT_OUTGOING"):
                    await asyncio.to_thread(
                        donations_cli.main,
                        [
                            "--home",
                            str(home_dir),
                            "publish",
                            "--state-dir",
                            str(tmp_path / "pub_fail"),
                            "--key-file",
                            str(pub_key_file),
                            "--rpc-url",
                            f"base={rpc_url}",
                            "--public-verifiers",
                            pv_str,
                            "--allow-loopback",
                            "--once",
                        ],
                    )
                with pytest.raises(ProbeEgressError, match="SHARDBEE_BT_OUTGOING"):
                    await asyncio.to_thread(
                        donations_cli.main,
                        [
                            "--home",
                            str(home_dir),
                            "verify",
                            "--state-dir",
                            str(tmp_path / "ver_fail"),
                            "--key-file",
                            str(ver_key_file),
                            "--evm-key-file",
                            str(ver_evm_file),
                            "--rpc-url",
                            f"base={rpc_url}",
                            "--allow-loopback",
                            "--once",
                        ],
                    )

                # B1: with SHARDBEE_BT_OUTGOING set and NO --relay flag (uses relays.json via paths),
                # both `publish` and `verify` start cleanly, complete a cycle, and write heartbeats.
                monkeypatch.setenv("SHARDBEE_BT_OUTGOING", "127.0.0.2")
                pub_state = tmp_path / "pub_ok"
                buf_pub = io.StringIO()
                with contextlib.redirect_stdout(buf_pub):
                    rc_pub = await asyncio.to_thread(
                        donations_cli.main,
                        [
                            "--home",
                            str(home_dir),
                            "publish",
                            "--state-dir",
                            str(pub_state),
                            "--key-file",
                            str(pub_key_file),
                            "--rpc-url",
                            f"base={rpc_url}",
                            "--confirmations",
                            "base=0",
                            "--start-block",
                            "base=0",
                            "--public-verifiers",
                            pv_str,
                            "--publish-pace",
                            "0",
                            "--allow-loopback",
                            "--once",
                        ],
                    )
                assert rc_pub == 0
                out_pub = json.loads(buf_pub.getvalue())
                assert "8453" in out_pub["chains"]
                assert (pub_state / "heartbeat").is_file()

                ver_state = tmp_path / "ver_ok"
                buf_ver = io.StringIO()
                with contextlib.redirect_stdout(buf_ver):
                    rc_ver = await asyncio.to_thread(
                        donations_cli.main,
                        [
                            "--home",
                            str(home_dir),
                            "verify",
                            "--state-dir",
                            str(ver_state),
                            "--key-file",
                            str(ver_key_file),
                            "--evm-key-file",
                            str(ver_evm_file),
                            "--rpc-url",
                            f"base={rpc_url}",
                            "--publish-pace",
                            "0",
                            "--no-jitter",
                            "--allow-loopback",
                            "--once",
                        ],
                    )
                assert rc_ver == 0
                out_ver = json.loads(buf_ver.getvalue())
                assert "discovered" in out_ver
                assert (ver_state / "heartbeat").is_file()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_eth_get_logs_429_backoff_and_publisher_per_chunk_checkpoint_rotation(
    tmp_path: Path,
) -> None:
    """B2(c): HTTP 429/rate-limit retries with backoff without halving chunks; publisher checkpoints
    per chunk and rotates chains across run_once calls during catch-up.
    """

    class _RateLimitedRpc(_FakeEvmRpc):
        def __init__(self, *, chain_id: int) -> None:
            super().__init__(chain_id=chain_id, max_log_range=100)
            self.fail_429_left = 2

        async def eth_get_logs(
            self,
            *,
            address: str,
            topics: list[Any],
            from_block: int,
            to_block: int,
        ) -> list[dict[str, Any]]:
            self.get_logs_calls.append((from_block, to_block))
            if self.fail_429_left > 0:
                self.fail_429_left -= 1
                raise escrow.EscrowRpcError("RPC HTTP 429: rate limit exceeded")
            return []

    async def _run() -> None:
        rpc_rate = _RateLimitedRpc(chain_id=8453)
        sleeps: list[float] = []

        async def _fake_sleep(d: float) -> None:
            sleeps.append(d)

        logs = await escrow.EvmRpcClient.eth_get_logs_chunked(
            rpc_rate,  # type: ignore[arg-type]
            address=evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            topics=[evm.TOPIC_BOUNTY_CREATED_HEX],
            from_block=10,
            to_block=29,
            max_range=20,
            sleep_fn=_fake_sleep,
        )
        assert logs == []
        assert sleeps == [0.5, 1.0]
        # Chunk was NOT halved on 429 — all 3 calls used the full [10, 29] range.
        assert rpc_rate.get_logs_calls == [(10, 29), (10, 29), (10, 29)]

        # Publisher checkpoints per chunk (max_chunks_per_poll=2, chunk_size=3 -> 6 blocks/poll)
        # and rotates between two chains across consecutive run_once calls.
        pub_kp = KeyPair.from_hex("63" * 32)
        v_specs, _ = _make_anvil_public_verifiers()
        code_bytes = b"\x60\x80"
        code_hash = evm.keccak256_hex(code_bytes)
        rpc_base = _FakeEvmRpc(chain_id=8453, max_log_range=10, code_bytes=code_bytes)
        rpc_arb = _FakeEvmRpc(chain_id=42161, max_log_range=10, code_bytes=code_bytes)
        rpc_base.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 21)})
        rpc_arb.set_chain({i: "0x" + f"{(100 + i):064x}" for i in range(1, 21)})

        poll_order: list[int] = []

        async def _track_poll(orig_poll, cid: int, **kw: Any) -> dict[str, Any]:
            poll_order.append(cid)
            return await orig_poll(cid, **kw)

        async with FakeRelay() as relay:
            cfg = PublisherConfig(
                state_dir=tmp_path / "chunk_state",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1", 42161: "http://127.0.0.1:2"},
                confirmations={8453: 0, 42161: 0},
                start_blocks={8453: 1, 42161: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                log_chunk_size=3,
                max_chunks_per_poll=2,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            rpcs = {8453: rpc_base, 42161: rpc_arb}
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda cid, _url: rpcs[cid],  # type: ignore[arg-type,return-value]
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                orig = pub.poll_chain
                pub.poll_chain = lambda cid, **kw: _track_poll(orig, cid, **kw)  # type: ignore[method-assign]

                r1 = await pub.run_once(now=1_750_005_000, reconcile_slots=False)
                # Poll 1: scanned blocks 1..6 on each chain (2 chunks * 3 blocks) and checkpointed!
                assert r1["chains"][8453]["scanned_to"] == 6
                assert r1["chains"][8453]["caught_up"] is False
                assert pub.state.get_cursor(8453) == (6, rpc_base.blocks[6])
                assert pub.state.get_cursor(42161) == (6, rpc_arb.blocks[6])

                r2 = await pub.run_once(now=1_750_005_030, reconcile_slots=False)
                assert r2["chains"][8453]["scanned_to"] == 12
                assert pub.state.get_cursor(8453) == (12, rpc_base.blocks[12])
                # Chain order rotated: [8453, 42161] then [42161, 8453]
                assert poll_order == [8453, 42161, 42161, 8453]

    asyncio.run(_run())


def test_publisher_retries_transient_rpc_error_and_only_builds_quote_for_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M1 + m5: transient EscrowRpcError (429) on get_bounty retains log for retry -> healthy publishes;
    candidate scan builds full quote ONLY for the matching candidate.
    """
    import shardbee.donations.publisher as pub_mod

    pub_kp = KeyPair.from_hex("64" * 32)
    model_kp = KeyPair.from_hex("65" * 32)
    donor_addr = ANVIL_ACCOUNTS[0][1]
    v_specs, offer_vs = _make_anvil_public_verifiers()
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    now = 1_750_005_000

    ev_m1, body_m1, _ = _make_eligible_manifest(model_kp, repo="org/match-m1", tag="v1")
    ev_m2, _b2, _ = _make_eligible_manifest(model_kp, repo="org/other-m2", tag="v1")
    ev_m3, _b3, _ = _make_eligible_manifest(model_kp, repo="org/other-m3", tag="v1")

    q1 = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m1,
        manifest_event_id=ev_m1.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now - 30,
        verifiers=offer_vs,
        threshold=2,
    )

    code_bytes = b"\x60\x80"
    code_hash = evm.keccak256_hex(code_bytes)

    class _FlakyGetBountyRpc(_FakeEvmRpc):
        def __init__(self) -> None:
            super().__init__(chain_id=8453, code_bytes=code_bytes)
            self.fail_get_bounty = True

        async def get_bounty(
            self, contract: str, bounty_id_bytes32: bytes | str
        ) -> evm.OnChainBounty:
            if self.fail_get_bounty:
                raise escrow.EscrowRpcError("RPC HTTP 429: rate limit exceeded")
            return await super().get_bounty(contract, bounty_id_bytes32)

    rpc = _FlakyGetBountyRpc()
    rpc.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 10)})
    rpc.bounties[q1.bounty_id_bytes32.lower()] = evm.OnChainBounty(
        sponsor=donor_addr,
        claim_deadline=q1.claim_deadline,
        threshold=2,
        token=base_usdc,
        deposited=q1.amount_atomic,
        remaining=q1.amount_atomic,
        verifiers=tuple(v.address for v in v_specs),
    )
    rpc.logs.append(
        _encode_bounty_created_log(
            bounty_id_bytes32=q1.bounty_id_bytes32,
            sponsor=donor_addr,
            token=base_usdc,
            amount=q1.amount_atomic,
            claim_deadline=q1.claim_deadline,
            threshold=2,
            verifiers=[v.address for v in v_specs],
            block_number=5,
            block_hash=rpc.blocks[5],
            tx_hash="0x" + "ef" * 32,
        )
    )

    draft_calls: list[str] = []
    orig_draft = pub_mod.build_donation_offer_draft

    def _spy_draft(**kw: Any) -> Any:
        draft_calls.append(str(kw["manifest_event_id"]))
        return orig_draft(**kw)

    monkeypatch.setattr(pub_mod, "build_donation_offer_draft", _spy_draft)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                for ev in (ev_m1, ev_m2, ev_m3):
                    await rp.publish(ev)

            cfg = PublisherConfig(
                state_dir=tmp_path / "m1_state",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda _c, _u: rpc,  # type: ignore[arg-type,return-value]
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                # Poll 1: transient 429 on get_bounty -> retained in pending_unmatched (`rpc_retry`)!
                r1 = await pub.run_once(now=now, reconcile_slots=False)
                assert r1["chains"][8453]["counts"].get("rpc_retry") == 1
                assert len(pub.state.list_pending_unmatched(chain_id=8453, now=now)) == 1
                # m5: full quote was built ONLY for the 1 matching manifest (not m2 or m3)!
                assert draft_calls == [ev_m1.id]

                # Poll 2: RPC healthy -> retried from pending_unmatched and published!
                rpc.fail_get_bounty = False
                r2 = await pub.run_once(now=now + 15, reconcile_slots=False)
                assert r2["chains"][8453]["counts"].get("pending_published") == 1
                assert pub.state.list_pending_unmatched(chain_id=8453, now=now + 15) == []
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    offers = await rp.query(
                        [{"kinds": [KIND_BOUNTY_OFFER], "authors": [pub_kp.pubkey_hex]}]
                    )
                assert len(offers) == 1
                assert verify_bounty_offer(offers[0])["bounty_id"] == q1.bounty_id

    asyncio.run(_run())


def test_p2_multi_relay_per_relay_pagination_full_and_sparse_relays(tmp_path: Path) -> None:
    """P2 regression: Relay 1 has 220 records, Relay 2 has only the single oldest duplicate -> all 220 discovered."""
    from shardbee.bounty.donate_recipe import build_donation_offer_event
    from shardbee.donations.verifier import PublicVerifierService, VerifierConfig

    pub_kp = KeyPair.from_hex("19" * 32)
    model_kp = KeyPair.from_hex("29" * 32)
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("f1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("f2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("f3" * 32)),
        ],
        key=lambda item: int(item[1], 16),
    )
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]

    # Build one real torrent once, then sign 220 distinct valid manifests (distinct author keys) & 220 offers cheaply.
    _ev0, m0_body, _raw_t = _make_eligible_manifest(model_kp, repo="org/p2-m0", tag="m0")
    base_ts = 1_750_000_000
    manifests = []
    offers = []
    for i in range(220):
        author_kp = KeyPair.from_hex(f"{i + 100:064x}")
        ev_m = build_manifest_event(author_kp, m0_body, created_at=base_ts + i)
        manifests.append(ev_m)
        q = build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=m0_body,
            manifest_event_id=ev_m.id,
            sponsor_address=ANVIL_ACCOUNTS[0][1],
            chain_id=8453,
            token="USDC",
            amount_or_atomic="10.00",
            start_at=base_ts + i,
            verifiers=offer_vs,
            threshold=2,
        )
        offers.append(build_donation_offer_event(pub_kp, q, created_at=base_ts + i))

    async def _run() -> None:
        async with FakeRelay() as r_full, FakeRelay() as r_sparse:
            # Seed directly into FakeRelay stores for speed (220 on r_full, ONLY oldest duplicate on r_sparse).
            for ev in (*manifests, *offers):
                r_full.inject_event(ev)
            r_sparse.inject_event(manifests[0])
            r_sparse.inject_event(offers[0])

            pub_cfg = PublisherConfig(
                state_dir=tmp_path / "p2_pub",
                relays=(r_full.url, r_sparse.url),
                rpc_urls={8453: "http://127.0.0.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(pub_kp, pub_cfg, pacer=RelayPublishPacer(0.0)) as pub:
                added = await pub.sync_candidate_manifests(now=base_ts + 500, force=True)
                assert added == 220
                assert len(pub.state.iter_candidate_keys()) == 220

            ver_cfg = VerifierConfig(
                state_dir=tmp_path / "p2_ver",
                relays=(r_full.url, r_sparse.url),
                rpc_urls={8453: "http://127.0.0.1:1"},
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with PublicVerifierService(
                raw_vs[0][2], raw_vs[0][0], ver_cfg, pacer=RelayPublishPacer(0.0)
            ) as ver:
                disc = await ver.discover_offers(now=base_ts + 500)
                assert disc == 220
                assert len(ver.state.list_open_offers(now=base_ts + 500)) == 220

    asyncio.run(_run())


def test_p3_transient_dns_failure_retries_and_publishes_on_recovery(tmp_path: Path) -> None:
    """P3 regression: transient DNSResolutionError in EvmRpcClient translates to EscrowRpcError and retries cleanly."""
    pub_kp = KeyPair.from_hex("1b" * 32)
    model_kp = KeyPair.from_hex("2b" * 32)
    donor_addr = ANVIL_ACCOUNTS[0][1]
    v_specs, offer_vs = _make_anvil_public_verifiers()
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    ev_m, m_body, _raw_t = _make_eligible_manifest(model_kp, repo="org/p3-dns", tag="p3")
    now = 1_750_005_000
    q = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=ev_m.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now - 30,
        verifiers=offer_vs,
        threshold=2,
    )
    code_bytes = b"\x60\x80"
    code_hash = evm.keccak256_hex(code_bytes)

    def _failing_dns(_host: str, _port: int) -> list[str]:
        raise OSError("Temporary failure in name resolution")

    class _DnsFlakyRpc(_FakeEvmRpc):
        def __init__(self) -> None:
            super().__init__(chain_id=8453, code_bytes=code_bytes)
            self.fail_dns = True
            self._real_client = escrow.EvmRpcClient(
                "https://rpc.flaky.test/", resolver=_failing_dns
            )

        async def get_bounty(
            self, contract: str, bounty_id_bytes32: bytes | str
        ) -> evm.OnChainBounty:
            if self.fail_dns:
                # Exercises real EvmRpcClient.call() -> safety.DNSResolutionError -> EscrowRpcError!
                await self._real_client.call("eth_call", [])
            return await super().get_bounty(contract, bounty_id_bytes32)

    rpc = _DnsFlakyRpc()
    rpc.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 10)})
    rpc.bounties[q.bounty_id_bytes32.lower()] = evm.OnChainBounty(
        sponsor=donor_addr,
        claim_deadline=q.claim_deadline,
        threshold=2,
        token=base_usdc,
        deposited=q.amount_atomic,
        remaining=q.amount_atomic,
        verifiers=tuple(v.address for v in v_specs),
    )
    rpc.logs.append(
        _encode_bounty_created_log(
            bounty_id_bytes32=q.bounty_id_bytes32,
            sponsor=donor_addr,
            token=base_usdc,
            amount=q.amount_atomic,
            claim_deadline=q.claim_deadline,
            threshold=2,
            verifiers=[v.address for v in v_specs],
            block_number=5,
            block_hash=rpc.blocks[5],
            tx_hash="0x" + "55" * 32,
        )
    )

    async def _run() -> None:
        # Real SSRF errors (e.g. private IP) MUST remain SSRFError, while DNSResolutionError becomes EscrowRpcError.
        with pytest.raises(escrow.EscrowRpcError, match="DNS"):
            await escrow.EvmRpcClient("https://rpc.flaky.test/", resolver=_failing_dns).call(
                "eth_blockNumber"
            )
        with pytest.raises(safety.SSRFError):
            await escrow.EvmRpcClient(
                "https://rpc.private.test/", resolver=lambda _h, _p: ["10.0.0.1"]
            ).call("eth_blockNumber")

        async with FakeRelay() as relay:
            relay.inject_event(ev_m)
            cfg = PublisherConfig(
                state_dir=tmp_path / "p3_state",
                relays=(relay.url,),
                rpc_urls={8453: "http://127.0.0.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda _c, _u: rpc,  # type: ignore[arg-type,return-value]
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                r1 = await pub.run_once(now=now, reconcile_slots=False)
                assert r1["chains"][8453]["counts"].get("rpc_retry") == 1, r1
                assert len(pub.state.list_pending_unmatched(chain_id=8453, now=now)) == 1

                # DNS recovers -> funded offer retried from pending and published!
                rpc.fail_dns = False
                r2 = await pub.run_once(now=now + 15, reconcile_slots=False)
                assert r2["chains"][8453]["counts"].get("pending_published") == 1, r2
                assert pub.state.list_pending_unmatched(chain_id=8453, now=now + 15) == []
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    offers = await rp.query(
                        [{"kinds": [KIND_BOUNTY_OFFER], "authors": [pub_kp.pubkey_hex]}]
                    )
                assert len(offers) == 1
                assert verify_bounty_offer(offers[0])["bounty_id"] == q.bounty_id

    asyncio.run(_run())


def test_r2_r3_query_paginated_same_timestamp_wall_head_gap_and_max_pages_1() -> None:
    """R2: same-timestamp wall steps down until by 1 instead of stopping early. R3: backfill resume closes head gap and max_pages=1 never regresses cursor."""
    from shardbee.constants import KIND_MANIFEST, NOSTR_HUB_TAG
    from shardbee.nostr.event import sign_event

    kp = KeyPair.from_hex("71" * 32)

    async def _run() -> None:
        # 1. R2: 10 events at t=1000 + 5 older events at t=999 with limit=10 and limit=5.
        wall_evs = [
            sign_event(
                kp,
                KIND_MANIFEST,
                json.dumps({"i": i}),
                [["d", f"same-{i}"], ["t", NOSTR_HUB_TAG]],
                created_at=1000,
            )
            for i in range(10)
        ]
        old_evs = [
            sign_event(
                kp,
                KIND_MANIFEST,
                json.dumps({"old": i}),
                [["d", f"old-{i}"], ["t", NOSTR_HUB_TAG]],
                created_at=999,
            )
            for i in range(5)
        ]
        old_ids = {ev.id for ev in old_evs}
        async with FakeRelay() as r_wall:
            for ev in (*wall_evs, *old_evs):
                r_wall.inject_event(ev)
            async with RelayPool([r_wall.url], timeout=5.0, allow_loopback=True) as rp:
                c10: dict[str, Any] = {}
                got10 = await rp.query_paginated(
                    {"kinds": [KIND_MANIFEST], "#t": [NOSTR_HUB_TAG]},
                    limit=10,
                    max_pages=20,
                    backfill_cursors=c10,
                )
                assert len(got10) == 15
                assert old_ids.issubset({ev.id for ev in got10})
                assert c10 == {}

                c5: dict[str, Any] = {}
                got5 = await rp.query_paginated(
                    {"kinds": [KIND_MANIFEST], "#t": [NOSTR_HUB_TAG]},
                    limit=5,
                    max_pages=20,
                    backfill_cursors=c5,
                )
                # NIP-01 limit=5 returns 5@t=1000 per second + steps down to fetch ALL 5@t=999
                assert old_ids.issubset({ev.id for ev in got5})
                assert len(got5) == 10
                assert c5 == {}

        # 2. R3a: head-gap scenario — 20 initial events (101..120), cycle 1 pauses backfill, 8 new arrive (121..128) -> all 28 discovered!
        async with FakeRelay() as r_gap:
            ev_by_t = {}
            for t in range(101, 121):
                ev = sign_event(
                    kp,
                    KIND_MANIFEST,
                    json.dumps({"t": t}),
                    [["d", f"m-{t}"], ["t", NOSTR_HUB_TAG]],
                    created_at=t,
                )
                r_gap.inject_event(ev)
                ev_by_t[t] = ev

            cursors: dict[str, Any] = {}
            seen_ids: set[str] = set()
            async with RelayPool([r_gap.url], timeout=5.0, allow_loopback=True) as rp:
                c1 = await rp.query_paginated(
                    {"kinds": [KIND_MANIFEST], "#t": [NOSTR_HUB_TAG]},
                    limit=5,
                    max_pages=2,
                    backfill_cursors=cursors,
                )
                seen_ids.update(ev.id for ev in c1)
                assert r_gap.url in cursors

                for t in range(121, 129):
                    ev = sign_event(
                        kp,
                        KIND_MANIFEST,
                        json.dumps({"t": t}),
                        [["d", f"m-{t}"], ["t", NOSTR_HUB_TAG]],
                        created_at=t,
                    )
                    r_gap.inject_event(ev)
                    ev_by_t[t] = ev

                for _ in range(8):
                    cn = await rp.query_paginated(
                        {"kinds": [KIND_MANIFEST], "#t": [NOSTR_HUB_TAG]},
                        limit=5,
                        max_pages=2,
                        backfill_cursors=cursors,
                    )
                    seen_ids.update(ev.id for ev in cn)
                    if not cursors:
                        break
            assert cursors == {}
            assert [t for t, ev in sorted(ev_by_t.items()) if ev.id not in seen_ids] == []

        # 3. R3b: max_pages=1 with existing resume_until=105 must never regress cursor backwards.
        async with FakeRelay() as r_mp1:
            for t in range(101, 115):
                r_mp1.inject_event(
                    sign_event(
                        kp,
                        KIND_MANIFEST,
                        json.dumps({"t": t}),
                        [["d", f"mp1-{t}"], ["t", NOSTR_HUB_TAG]],
                        created_at=t,
                    )
                )
            cursors_mp1: dict[str, Any] = {r_mp1.url: 105}
            async with RelayPool([r_mp1.url], timeout=5.0, allow_loopback=True) as rp:
                await rp.query_paginated(
                    {"kinds": [KIND_MANIFEST], "#t": [NOSTR_HUB_TAG]},
                    limit=5,
                    max_pages=1,
                    backfill_cursors=cursors_mp1,
                )
            assert r_mp1.url not in cursors_mp1 or cursors_mp1[r_mp1.url][0] <= 105

    asyncio.run(_run())


def test_poll_chain_and_run_once_refresh_heartbeat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multi-chunk poll_chain beats after each chunk; run_once beats after each chain."""
    from shardbee.donations import publisher as pub_mod

    v_specs, _ = _make_anvil_public_verifiers()
    rpc_ok = _FakeEvmRpc(chain_id=8453, max_log_range=5)
    rpc_ok.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 10)})
    cfg = PublisherConfig(
        state_dir=tmp_path / "hb_pub",
        relays=(),
        rpc_urls={8453: "http://127.0.0.1:1", 42161: "http://127.0.0.1:2"},
        confirmations={8453: 0, 42161: 0},
        start_blocks={8453: 1, 42161: 1},
        public_verifiers=v_specs,
        log_chunk_size=3,
    )
    hb_chunks: list[int] = []
    real_hb = pub_mod.write_worker_heartbeat

    def _track_hb(state_dir: Path, *, now: int | None = None) -> Path:
        assert state_dir == cfg.state_dir
        hb_chunks.append(len(rpc_ok.get_logs_calls))
        return real_hb(state_dir, now=now)

    monkeypatch.setattr(pub_mod, "write_worker_heartbeat", _track_hb)
    rpcs = {8453: rpc_ok}

    async def _run() -> None:
        with DonationPublisher(
            KeyPair.from_hex("72" * 32),
            cfg,
            rpc_factory=lambda cid, _u: rpcs[cid],  # type: ignore[arg-type,return-value]
            pacer=RelayPublishPacer(0.0),
        ) as pub:
            hb_chunks.clear()
            res = await pub.poll_chain(8453, now=1_750_005_000)
            assert res["scanned_to"] == 9 and hb_chunks == [1, 2, 3]
            hb_chunks.clear()
            out = await pub.run_once(now=1_750_005_010, reconcile_slots=False)
            assert "error" in out["chains"][42161] and len(hb_chunks) == 3

    asyncio.run(_run())


def _register_quote_on_rpc(
    fake_rpc: _FakeEvmRpc,
    *,
    bounty_id_bytes32: str,
    sponsor: str,
    token: str,
    amount: int,
    claim_deadline: int,
    verifiers: list[str],
    block_number: int,
    tx_hash: str,
    calldata: str,
    direct: bool,
    log_index: int = 0,
) -> dict[str, Any]:
    raw_log = _encode_bounty_created_log(
        bounty_id_bytes32=bounty_id_bytes32,
        sponsor=sponsor,
        token=token,
        amount=amount,
        claim_deadline=claim_deadline,
        threshold=2,
        verifiers=verifiers,
        block_number=block_number,
        block_hash=fake_rpc.blocks[block_number],
        tx_hash=tx_hash,
        log_index=log_index,
    )
    fake_rpc.logs.append(raw_log)
    if direct:
        fake_rpc.txs[tx_hash.lower()] = {
            "to": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "input": calldata,
        }
    else:
        fake_rpc.txs[tx_hash.lower()] = {
            "to": "0x0000000000000000000000000000000000001234",
            "input": "0xdeadbeef",
        }
    fake_rpc.bounties[bounty_id_bytes32.lower()] = evm.OnChainBounty(
        sponsor=sponsor,
        claim_deadline=claim_deadline,
        threshold=2,
        token=token,
        deposited=amount,
        remaining=amount,
        verifiers=tuple(verifiers),
    )
    return raw_log


@pytest.mark.parametrize("direct_calldata", [True, False])
def test_publisher_recovers_all_24_custom_pairs(tmp_path: Path, direct_calldata: bool) -> None:
    """All 24 non-default pairs at $50 recover with direct calldata and smart-account txs."""
    pub_kp = KeyPair.from_hex("a1" * 32)
    model_kp = KeyPair.from_hex("b1" * 32)
    donor_addr = ANVIL_ACCOUNTS[0][1]
    v_specs, offer_vs = _make_anvil_public_verifiers()
    v_addrs = [v.address for v in v_specs]
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    ev_m, body_m, _ = _make_eligible_manifest(model_kp, repo="org/custom-all24", tag="v1")

    now = 1_750_010_000
    code_bytes = b"\x60\x80\x60\x40"
    code_hash = evm.keccak256_hex(code_bytes)
    fake_rpc = _FakeEvmRpc(chain_id=8453, max_log_range=50, code_bytes=code_bytes)
    fake_rpc.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 35)})

    non_default_pairs = [
        (s, d) for s in DONATION_CUSTOM_SLOTS for d in DONATION_CUSTOM_DAYS if (s, d) != (5, 25)
    ]
    assert len(non_default_pairs) == 24

    quotes_by_bid: dict[str, Any] = {}
    for idx, (slots, days) in enumerate(non_default_pairs):
        q = build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=body_m,
            manifest_event_id=ev_m.id,
            sponsor_address=donor_addr,
            chain_id=8453,
            token="USDC",
            amount_or_atomic="50.00",
            start_at=now - 1000 + idx,
            verifiers=offer_vs,
            threshold=2,
            slots=slots,
            days=days,
        )
        quotes_by_bid[q.bounty_id] = q
        _register_quote_on_rpc(
            fake_rpc,
            bounty_id_bytes32=q.bounty_id_bytes32,
            sponsor=donor_addr,
            token=base_usdc,
            amount=q.amount_atomic,
            claim_deadline=q.claim_deadline,
            verifiers=v_addrs,
            block_number=2 + idx,
            tx_hash="0x" + f"{idx + 1:064x}",
            calldata=q.create_bounty_calldata,
            direct=direct_calldata,
        )

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(ev_m)

            cfg = PublisherConfig(
                state_dir=tmp_path / f"pub_all24_{direct_calldata}",
                relays=(relay.url,),
                rpc_urls={8453: "http://192.0.2.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                log_chunk_size=50,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type]
                clock=lambda: now,
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                res = await pub.run_once(now=now, reconcile_slots=False)
                assert res["chains"][8453]["counts"].get("published") == 24

            async with RelayPool([relay.url], allow_loopback=True) as rp:
                offers = await rp.query(
                    [{"kinds": [KIND_BOUNTY_OFFER], "authors": [pub_kp.pubkey_hex]}]
                )
            assert len(offers) == 24
            seen_bids: set[str] = set()
            for ev in offers:
                body = verify_bounty_offer(ev, expected_pubkey=pub_kp.pubkey_hex)
                bid = str(body["bounty_id"])
                seen_bids.add(bid)
                assert body == quotes_by_bid[bid].offer_body
            assert seen_bids == set(quotes_by_bid)

    asyncio.run(_run())


def test_publisher_custom_100d_start_at_default_no_phase2_and_rejects_offmenu_or_below_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """100d live immediately; default skips phase 2; off-menu and below-floor never publish."""
    from shardbee.donations import publisher as pub_mod

    pub_kp = KeyPair.from_hex("a2" * 32)
    model_kp = KeyPair.from_hex("b2" * 32)
    donor_addr = ANVIL_ACCOUNTS[0][1]
    v_specs, offer_vs = _make_anvil_public_verifiers()
    v_addrs = [v.address for v in v_specs]
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    ev_m, body_m, _ = _make_eligible_manifest(model_kp, repo="org/custom-rules", tag="v1")

    now = 1_750_020_000
    code_bytes = b"\x60\x80\x60\x40"
    code_hash = evm.keccak256_hex(code_bytes)
    fake_rpc = _FakeEvmRpc(chain_id=8453, max_log_range=20, code_bytes=code_bytes)
    fake_rpc.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 15)})

    phase2_calls = 0
    real_iter = pub_mod.iter_custom_donation_recipes

    def _spy_iter(*args: Any, **kwargs: Any) -> Any:
        nonlocal phase2_calls
        phase2_calls += 1
        return real_iter(*args, **kwargs)

    monkeypatch.setattr(pub_mod, "iter_custom_donation_recipes", _spy_iter)

    # 1. Default $10 donation (block 2) -> must NOT enter phase 2
    q_default = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m,
        manifest_event_id=ev_m.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now - 60,
        verifiers=offer_vs,
        threshold=2,
    )
    _register_quote_on_rpc(
        fake_rpc,
        bounty_id_bytes32=q_default.bounty_id_bytes32,
        sponsor=donor_addr,
        token=base_usdc,
        amount=q_default.amount_atomic,
        claim_deadline=q_default.claim_deadline,
        verifiers=v_addrs,
        block_number=2,
        tx_hash="0x" + "10" * 32,
        calldata=q_default.create_bounty_calldata,
        direct=True,
    )

    # 2. 100-day custom $10 donation (1 seeder x 100 days, block 5)
    q_100d = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m,
        manifest_event_id=ev_m.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now - 30,
        verifiers=offer_vs,
        threshold=2,
        slots=1,
        days=100,
    )

    # 3. Off-menu (6 seeders, 30 days) and below-floor ($5, 5 seeders x 25 days) via build_escrow_offer_draft
    nonce = derive_donation_offer_nonce(ev_m.id)
    mdig = manifest_digest(body_m)
    btmh = body_m["torrents"][0]["btmh"]
    rev = body_m["revision"]

    bad_specs = [
        # (slots, days, budget_str, rate_str, amount_atomic, blk, tx_tag)
        (6, 25, "50", "0.166666", 50_000_000, 6, "21"),
        (2, 30, "50", "0.416666", 50_000_000, 7, "22"),
        (5, 25, "5", "0.02", 5_000_000, 8, "23"),
    ]
    bad_bids: list[str] = []
    bad_logs_specs: list[tuple[str, int, int, int, str, str]] = []
    for slots, days, budget_s, rate_s, amt_atomic, blk, tx_tag in bad_specs:
        s_at = now - 20
        e_at = s_at + days * 86400
        cdl = e_at + DONATION_CLAIM_GRACE_S
        draft, _bid, _ = build_escrow_offer_draft(
            pub_kp.pubkey_hex,
            manifest_dig=mdig,
            btmh=btmh,
            revision=rev,
            chain_asset="base/usdc",
            amount_per_epoch=rate_s,
            max_slots=slots,
            budget=budget_s,
            epoch_length_s=DONATION_EPOCH_LENGTH_S,
            start_at=s_at,
            end_at=e_at,
            challenge_deadline_s=30,
            k_blocks=4,
            repo=body_m["repo"],
            manifest_event_id=ev_m.id,
            status="active",
            settlement={
                "mode": evm.ESCROW_MODE_EVM_V1,
                "chain_id": 8453,
                "contract": evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                "token": base_usdc,
                "sponsor_address": donor_addr,
                "offer_nonce": nonce,
                "verifiers": offer_vs,
                "threshold": 2,
                "claim_deadline": cdl,
            },
        )
        salt = str(draft["settlement"]["salt"])
        bid32 = str(draft["settlement"]["bounty_id_bytes32"])
        cd = "0x" + evm.encode_create_bounty(salt, base_usdc, amt_atomic, cdl, v_addrs, 2).hex()
        bad_bids.append(bid32)
        bad_logs_specs.append((bid32, amt_atomic, cdl, blk, "0x" + tx_tag * 32, cd))

    async def _run() -> None:
        nonlocal phase2_calls
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(ev_m)

            cfg = PublisherConfig(
                state_dir=tmp_path / "pub_rules",
                relays=(relay.url,),
                rpc_urls={8453: "http://192.0.2.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                log_chunk_size=20,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            fake_rpc.head = 3
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type]
                clock=lambda: now,
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                # Poll 1: only default donation exists -> published with 0 phase-2 calls
                r1 = await pub.run_once(now=now, reconcile_slots=False)
                assert r1["chains"][8453]["counts"].get("published") == 1
                assert phase2_calls == 0

                # Now add 100d custom + 3 bad donations at blocks 5..8
                _register_quote_on_rpc(
                    fake_rpc,
                    bounty_id_bytes32=q_100d.bounty_id_bytes32,
                    sponsor=donor_addr,
                    token=base_usdc,
                    amount=q_100d.amount_atomic,
                    claim_deadline=q_100d.claim_deadline,
                    verifiers=v_addrs,
                    block_number=5,
                    tx_hash="0x" + "20" * 32,
                    calldata=q_100d.create_bounty_calldata,
                    direct=True,
                )
                for bid32, amt_atomic, cdl, blk, txh, cd in bad_logs_specs:
                    _register_quote_on_rpc(
                        fake_rpc,
                        bounty_id_bytes32=bid32,
                        sponsor=donor_addr,
                        token=base_usdc,
                        amount=amt_atomic,
                        claim_deadline=cdl,
                        verifiers=v_addrs,
                        block_number=blk,
                        tx_hash=txh,
                        calldata=cd,
                        direct=True,
                    )
                fake_rpc.head = 10
                r2 = await pub.run_once(now=now, reconcile_slots=False)
                assert r2["chains"][8453]["counts"].get("published") == 1
                assert r2["chains"][8453]["counts"].get("pending_unmatched") == 3

                # 100-day custom donation stored quote.start_at and is live for slots immediately
                live = pub.state.list_live_for_slots(now=now)
                by_bid = {str(r["bounty_id"]): r for r in live}
                assert q_100d.bounty_id in by_bid
                assert int(by_bid[q_100d.bounty_id]["start_at"]) == q_100d.start_at
                assert int(by_bid[q_100d.bounty_id]["end_at"]) == q_100d.end_at

                # Off-menu and below-floor were never processed or published
                for bid32 in bad_bids:
                    assert not pub.state.has_processed(
                        8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, bid32
                    )

    asyncio.run(_run())


def test_publisher_custom_miss_cache_rpc_retry_expiry_and_upgrade_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Phase 2 runs once per candidate count; transient RPC retries; expired skipped; old pending recovers."""
    from shardbee.donations import publisher as pub_mod

    pub_kp = KeyPair.from_hex("a3" * 32)
    model_kp = KeyPair.from_hex("b3" * 32)
    donor_addr = ANVIL_ACCOUNTS[0][1]
    v_specs, offer_vs = _make_anvil_public_verifiers()
    v_addrs = [v.address for v in v_specs]
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address

    ev_m1, body_m1, _ = _make_eligible_manifest(model_kp, repo="org/miss-m1", tag="v1")
    ev_m2, body_m2, _ = _make_eligible_manifest(model_kp, repo="org/miss-m2", tag="v1")

    now_box = [1_750_030_000]
    code_bytes = b"\x60\x80\x60\x40"
    code_hash = evm.keccak256_hex(code_bytes)
    fake_rpc = _FakeEvmRpc(chain_id=8453, max_log_range=20, code_bytes=code_bytes)
    fake_rpc.set_chain({i: "0x" + f"{i:064x}" for i in range(1, 20)})

    phase2_calls = 0
    real_iter = pub_mod.iter_custom_donation_recipes

    def _spy_iter(*args: Any, **kwargs: Any) -> Any:
        nonlocal phase2_calls
        phase2_calls += 1
        return real_iter(*args, **kwargs)

    monkeypatch.setattr(pub_mod, "iter_custom_donation_recipes", _spy_iter)

    # q_missing: custom (3, 14) for ev_m2 (initially absent from relay) at block 2
    q_missing = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m2,
        manifest_event_id=ev_m2.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_box[0] - 60,
        verifiers=offer_vs,
        threshold=2,
        slots=3,
        days=14,
    )
    _register_quote_on_rpc(
        fake_rpc,
        bounty_id_bytes32=q_missing.bounty_id_bytes32,
        sponsor=donor_addr,
        token=base_usdc,
        amount=q_missing.amount_atomic,
        claim_deadline=q_missing.claim_deadline,
        verifiers=v_addrs,
        block_number=2,
        tx_hash="0x" + "31" * 32,
        calldata=q_missing.create_bounty_calldata,
        direct=False,
    )

    # q_expired: expired custom (1, 7) at block 3 -> rejected before any scan
    q_expired = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m1,
        manifest_event_id=ev_m1.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="5.00",
        start_at=now_box[0] - 10 * 86400,
        verifiers=offer_vs,
        threshold=2,
        slots=1,
        days=7,
    )
    _register_quote_on_rpc(
        fake_rpc,
        bounty_id_bytes32=q_expired.bounty_id_bytes32,
        sponsor=donor_addr,
        token=base_usdc,
        amount=q_expired.amount_atomic,
        claim_deadline=q_expired.claim_deadline,
        verifiers=v_addrs,
        block_number=3,
        tx_hash="0x" + "32" * 32,
        calldata=q_expired.create_bounty_calldata,
        direct=True,
    )

    # q_rpc_retry: matched custom (1, 7) for ev_m1 at block 6 that hits transient RPC error once
    q_rpc_retry = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m1,
        manifest_event_id=ev_m1.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="5.00",
        start_at=now_box[0] - 40,
        verifiers=offer_vs,
        threshold=2,
        slots=1,
        days=7,
    )

    # q_upgrade: custom (4, 14) for ev_m1 written as a pending row by an old publisher before restart
    q_upgrade = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_m1,
        manifest_event_id=ev_m1.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_box[0] - 30,
        verifiers=offer_vs,
        threshold=2,
        slots=4,
        days=14,
    )

    async def _run() -> None:
        nonlocal phase2_calls
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(ev_m1)

            state_dir = tmp_path / "pub_miss_retry"
            cfg = PublisherConfig(
                state_dir=state_dir,
                relays=(relay.url,),
                rpc_urls={8453: "http://192.0.2.1:1"},
                confirmations={8453: 0},
                start_blocks={8453: 1},
                public_verifiers=v_specs,
                expected_runtime_code_hash=code_hash,
                log_chunk_size=20,
                resync_cooldown_s=1.0,
                publish_pace_s=0.0,
                allow_loopback=True,
            )
            fake_rpc.head = 4
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type]
                clock=lambda: now_box[0],
                pacer=RelayPublishPacer(0.0),
            ) as pub:
                # Expired custom donation rejected before any candidate or phase-2 scan
                orig_match = pub._match_candidates
                match_calls = 0

                def _spy_match(*args: Any, **kwargs: Any) -> Any:
                    nonlocal match_calls
                    match_calls += 1
                    return orig_match(*args, **kwargs)

                pub._match_candidates = _spy_match  # type: ignore[method-assign]
                expired_log = fake_rpc.logs[1]
                exp_status = await pub._process_log(
                    8453,
                    fake_rpc,
                    expired_log,
                    now=now_box[0],  # type: ignore[arg-type]
                )
                assert exp_status == "expired_window"
                assert match_calls == 0
                assert phase2_calls == 0
                pub._match_candidates = orig_match  # type: ignore[method-assign]

                # Poll 1: q_missing scans phase 2 once (n=1); q_expired rejected before any scan
                r1 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r1["chains"][8453]["counts"].get("pending_unmatched") == 1
                assert r1["chains"][8453]["counts"].get("expired_window") == 1
                assert phase2_calls == 1

                # Polls 2 & 3: same candidate count (n=1) even after resync -> phase 2 does NOT repeat
                for _ in range(2):
                    now_box[0] += 5
                    r_again = await pub.run_once(now=now_box[0], reconcile_slots=False)
                    assert r_again["chains"][8453]["counts"].get("pending_pending_unmatched") == 1
                    assert phase2_calls == 1

                # Publish ev_m2 -> candidate count becomes 2 -> phase 2 runs again and publishes
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(ev_m2)
                now_box[0] += 5
                r4 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r4["chains"][8453]["counts"].get("pending_published") == 1
                assert phase2_calls == 2
                assert pub.state.has_processed(
                    8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, q_missing.bounty_id_bytes32
                )

                # Transient RPC error on matched custom donation publishes on the next poll
                _register_quote_on_rpc(
                    fake_rpc,
                    bounty_id_bytes32=q_rpc_retry.bounty_id_bytes32,
                    sponsor=donor_addr,
                    token=base_usdc,
                    amount=q_rpc_retry.amount_atomic,
                    claim_deadline=q_rpc_retry.claim_deadline,
                    verifiers=v_addrs,
                    block_number=6,
                    tx_hash="0x" + "33" * 32,
                    calldata=q_rpc_retry.create_bounty_calldata,
                    direct=True,
                )
                orig_get_bounty = fake_rpc.get_bounty
                fail_once = [True]

                async def _flaky_get_bounty(contract: str, bid32: bytes | str) -> evm.OnChainBounty:
                    if (
                        fail_once[0]
                        and evm.normalize_bytes32(bid32).lower()
                        == q_rpc_retry.bounty_id_bytes32.lower()
                    ):
                        fail_once[0] = False
                        raise escrow.EscrowRpcError("transient rpc timeout")
                    return await orig_get_bounty(contract, bid32)

                fake_rpc.get_bounty = _flaky_get_bounty  # type: ignore[method-assign]
                fake_rpc.head = 7
                now_box[0] += 5
                r5 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r5["chains"][8453]["counts"].get("rpc_retry") == 1
                assert not pub.state.has_processed(
                    8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, q_rpc_retry.bounty_id_bytes32
                )

                now_box[0] += 5
                r6 = await pub.run_once(now=now_box[0], reconcile_slots=False)
                assert r6["chains"][8453]["counts"].get("pending_published") == 1
                assert pub.state.has_processed(
                    8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, q_rpc_retry.bounty_id_bytes32
                )

                # Simulate pending row written under the old publisher behavior before upgrade
                raw_upgrade = _register_quote_on_rpc(
                    fake_rpc,
                    bounty_id_bytes32=q_upgrade.bounty_id_bytes32,
                    sponsor=donor_addr,
                    token=base_usdc,
                    amount=q_upgrade.amount_atomic,
                    claim_deadline=q_upgrade.claim_deadline,
                    verifiers=v_addrs,
                    block_number=7,
                    tx_hash="0x" + "34" * 32,
                    calldata=q_upgrade.create_bounty_calldata,
                    direct=True,
                )
                pub.state.upsert_pending_unmatched(
                    chain_id=8453,
                    contract=evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                    bounty_id_bytes32=q_upgrade.bounty_id_bytes32,
                    log_dict=raw_upgrade,
                    tx_salt=q_upgrade.salt,
                    now=now_box[0],
                    expires_at=q_upgrade.end_at,
                    max_rows=cfg.max_pending_unmatched,
                )

            # New DonationPublisher on the same state_dir recovers the old pending row
            now_box[0] += 5
            with DonationPublisher(
                pub_kp,
                cfg,
                rpc_factory=lambda _c, _u: fake_rpc,  # type: ignore[arg-type]
                clock=lambda: now_box[0],
                pacer=RelayPublishPacer(0.0),
            ) as pub2:
                r7 = await pub2.run_once(now=now_box[0], reconcile_slots=False)
                assert r7["chains"][8453]["counts"].get("pending_published") == 1
                assert pub2.state.has_processed(
                    8453, evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS, q_upgrade.bounty_id_bytes32
                )

    asyncio.run(_run())
