"""Tests for M15 Step 8: `shardbee bounty serve --all --auto-enroll` shared-pool seeder helper (D8)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from shardbee import cli, evm, safety
from shardbee.bounty.donate_recipe import (
    build_donation_offer_draft,
    build_donation_offer_event,
    parse_public_verifiers_spec,
)
from shardbee.bounty.events import (
    build_challenge,
    verify_bounty_accept,
    verify_response,
)
from shardbee.bounty.proof import pick_challenge_blocks
from shardbee.constants import (
    KIND_BOUNTY_ACCEPT,
    KIND_BOUNTY_RESPONSE,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
    PUBLIC_VERIFIERS_ENV,
    get_paths,
)
from shardbee.manifest import (
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.keys import KeyPair, encode_nsec
from shardbee.nostr.relay import RelayPool
from shardbee.payments import escrow
from shardbee.store import AdoptedPartialSelection, Store
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    hash_sources_once,
    parse_torrent,
    piece_length,
)
from tests.fakes.relay import FakeRelay
from tests.test_donation_verifier import CREATE2_PROXY_RUNTIME
from tests.test_escrow_anvil_e2e import (
    ANVIL_ACCOUNTS,
    SEL_MINT,
    _load_artifact_bytecode,
    _start_anvil,
    _wait_for_anvil,
)


def _make_seeded_release(
    root: Path,
    pub_kp: KeyPair,
    *,
    repo: str,
    seed_tag: str,
) -> tuple[Path, Any, dict[str, Any], bytes, Any]:
    data_dir = root / seed_tag
    data_dir.mkdir(parents=True, exist_ok=True)
    files_map = {
        "config.json": f'{{"model":"{seed_tag}"}}\n'.encode("ascii") * 16,
        "shard-1.safetensors": f"{seed_tag}-piece-1!".encode("ascii") * 96,
        "shard-2.safetensors": f"{seed_tag}-piece-2!".encode("ascii") * 96,
        "shard-3.safetensors": f"{seed_tag}-piece-3!".encode("ascii") * 96,
        "shard-4.safetensors": f"{seed_tag}-piece-4!".encode("ascii") * 96,
    }
    for name, raw in files_map.items():
        (data_dir / name).write_bytes(raw)
    rel_paths = sorted(files_map)
    plen = piece_length(sum(len(b) for b in files_map.values()))
    hashed = hash_sources_once(
        [(p.split("/"), lambda fp=data_dir / p: fp.open("rb")) for p in rel_paths],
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
    ev_m = build_manifest_event(pub_kp, body, created_at=1_760_000_000)
    return data_dir, ev_m, body, raw_t, parse_torrent(raw_t)


def _start_stub_daemon_control(paths: Any, enrolled_calls: list[dict[str, Any]]) -> Any:
    token = "test-control-token-serve-all"
    paths.ensure_dirs()
    paths.token_file.write_text(token, encoding="utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.headers.get("Authorization") != f"Bearer {token}":
                self.send_response(401)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            if self.path == "/v1/bounties/enrol":
                enrolled_calls.append(body)
                payload = json.dumps({"ok": True, "btmh": body.get("btmh"), "pinned": True}).encode(
                    "utf-8"
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    paths.lock_file.write_text(
        json.dumps({"control_url": f"http://127.0.0.1:{port}"}),
        encoding="utf-8",
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def test_seedbox_stays_keyless_invariant() -> None:
    """D8: seedbox.py must stay strictly keyless and never import key/payment signing modules."""
    sb_path = Path(__file__).resolve().parents[1] / "src" / "shardbee" / "seedbox.py"
    tree = ast.parse(sb_path.read_text(encoding="utf-8"), filename=str(sb_path))
    forbidden = {"KeyPair", "load_keypair", "build_bounty_accept", "shardbee.payments"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("shardbee.payments")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("shardbee.payments")
            for alias in node.names:
                assert alias.name not in forbidden


def test_bounty_serve_all_cli_fail_closed_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "sb"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec("41" * 32) + "\n", encoding="utf-8")
    monkeypatch.delenv(PUBLIC_VERIFIERS_ENV, raising=False)
    monkeypatch.delenv("SHARDBEE_DONATION_PUBLISHER", raising=False)
    monkeypatch.setattr(evm, "PUBLIC_VERIFIERS", ())
    monkeypatch.setattr(evm, "PUBLIC_DONATION_PUBLISHER_NPUB", "")
    monkeypatch.delenv("SHARDBEE_RPC_BASE", raising=False)
    monkeypatch.delenv("SHARDBEE_RPC_ARBITRUM", raising=False)
    monkeypatch.delenv("SHARDBEE_RPC_POLYGON", raising=False)

    # 1. Neither bounty_id nor --all
    assert cli.main(["--home", str(home), "bounty", "serve"]) == 1
    assert "bounty_id or pass --all" in capsys.readouterr().err

    # 2. Both bounty_id and --all
    assert cli.main(["--home", str(home), "bounty", "serve", "abc", "--all"]) == 1
    assert "cannot specify both" in capsys.readouterr().err

    # 3. --auto-enroll without --all
    assert cli.main(["--home", str(home), "bounty", "serve", "abc", "--auto-enroll"]) == 1
    assert "--auto-enroll requires --all" in capsys.readouterr().err

    # 4. --auto-enroll without --endpoint / --payout-address / --rpc-url
    assert cli.main(["--home", str(home), "bounty", "serve", "--all", "--auto-enroll"]) == 1
    assert "--endpoint" in capsys.readouterr().err

    assert (
        cli.main(
            [
                "--home",
                str(home),
                "bounty",
                "serve",
                "--all",
                "--auto-enroll",
                "--endpoint",
                "198.51.100.10:6881",
                "--payout-address",
                ANVIL_ACCOUNTS[4][1],
            ]
        )
        == 1
    )
    assert "--rpc-url" in capsys.readouterr().err

    # 5. --auto-enroll with --rpc-url but NO configured verifiers or --trusted-sponsor / --any-sponsor
    assert (
        cli.main(
            [
                "--home",
                str(home),
                "bounty",
                "serve",
                "--all",
                "--auto-enroll",
                "--endpoint",
                "198.51.100.10:6881",
                "--payout-address",
                ANVIL_ACCOUNTS[4][1],
                "--rpc-url",
                "base=http://127.0.0.1:8545",
            ]
        )
        == 1
    )
    assert "public verifiers" in capsys.readouterr().err


@pytest.mark.timeout(120)
def test_bounty_serve_all_auto_enrol_shared_pool_funding_coverage_and_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D8 end-to-end: single shared RelayPool, verifies on-chain funding, rejects unfunded/partial/missing-rpc, enforces --max-bounties, answers multi-bounty challenges."""
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    _, usdc_deployed = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")
    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    pub_kp = KeyPair.from_hex("51" * 32)
    model_kp = KeyPair.from_hex("52" * 32)
    seeder_kp = KeyPair.from_hex("53" * 32)
    donor_pk, donor_addr = ANVIL_ACCOUNTS[0]
    _, seeder_evm = ANVIL_ACCOUNTS[4]

    raw_vs = [
        (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("b1" * 32)),
        (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("b2" * 32)),
        (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("b3" * 32)),
    ]
    raw_vs.sort(key=lambda item: int(item[1], 16))
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    monkeypatch.setenv(
        PUBLIC_VERIFIERS_ENV,
        json.dumps([{"address": v.address, "npub": v.npub} for v in v_specs]),
    )
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    home = tmp_path / "seeder_home"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")

    # Create 3 models on disk: A (full), B (full), C (partial adopted -> MUST be rejected!)
    dir_a, ev_a, body_a, tor_a, meta_a = _make_seeded_release(
        tmp_path / "models", model_kp, repo="org/model-a", seed_tag="model-a"
    )
    dir_b, ev_b, body_b, tor_b, meta_b = _make_seeded_release(
        tmp_path / "models", model_kp, repo="org/model-b", seed_tag="model-b"
    )
    dir_c, ev_c, body_c, tor_c, _meta_c = _make_seeded_release(
        tmp_path / "models", model_kp, repo="org/model-c", seed_tag="model-c"
    )

    with Store(p.db_path) as st:
        for ev_m, body, tor_b_bytes, d_dir, is_partial in (
            (ev_a, body_a, tor_a, dir_a, False),
            (ev_b, body_b, tor_b, dir_b, False),
            (ev_c, body_c, tor_c, dir_c, True),
        ):
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            btmh = body["torrents"][0]["btmh"]
            tor_path = p.torrents_dir / f"{btmh}.torrent"
            tor_path.write_bytes(tor_b_bytes)
            t_sha = body["torrent_file"]["sha256"]
            partial_sel = (
                AdoptedPartialSelection(
                    btmh=btmh,
                    pubkey=ev_m.pubkey,
                    repo=body["repo"],
                    revision=body["revision"],
                    manifest_event_id=ev_m.id,
                    torrent_sha=t_sha,
                    repo_cache_dir=str(d_dir),
                    snapshot_dir=str(d_dir),
                    selected_paths=("config.json",),
                )
                if is_partial
                else None
            )
            st.upsert_seeding_entry(
                btmh=btmh,
                pubkey=ev_m.pubkey,
                repo=body["repo"],
                revision=body["revision"],
                save_path=str(d_dir),
                size_bytes=sum(f["size"] for f in body["files"]),
                read_only=is_partial,
                torrent_sha=t_sha,
                partial=partial_sel,
            )

    enrolled_daemon_calls: list[dict[str, Any]] = []
    stub_srv = _start_stub_daemon_control(p, enrolled_daemon_calls)

    proc, rpc_url = _start_anvil(chain_id=8453)
    try:
        start_ts = int(time.time()) + 60

        async def _run_e2e() -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc, expected_chain_id=8453)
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
                calldata=SEL_MINT + evm.encode_address(donor_addr) + evm.encode_uint256(50_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )

            # Build offers:
            # 1) Funded A (Base USDC)
            q_a = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=body_a,
                manifest_event_id=ev_a.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_ts,
                verifiers=offer_vs,
                threshold=2,
            )
            # 2) Funded B (Base USDC)
            q_b = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=body_b,
                manifest_event_id=ev_b.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_ts + 5,
                verifiers=offer_vs,
                threshold=2,
            )
            # 3) UNFUNDED A (Base USDC, NOT submitted on-chain!)
            q_unfunded = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=body_a,
                manifest_event_id=ev_a.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_ts + 10,
                verifiers=offer_vs,
                threshold=2,
            )
            # 4) Funded C (partial-adopted release on seeder -> MUST be refused!)
            q_c = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=body_c,
                manifest_event_id=ev_c.id,
                sponsor_address=donor_addr,
                chain_id=8453,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_ts + 15,
                verifiers=offer_vs,
                threshold=2,
            )
            # 5) Polygon USDC offer (no Polygon RPC configured -> MUST be skipped!)
            q_poly = build_donation_offer_draft(
                publisher_pubkey=pub_kp.pubkey_hex,
                manifest_body=body_a,
                manifest_event_id=ev_a.id,
                sponsor_address=donor_addr,
                chain_id=137,
                token="USDC",
                amount_or_atomic="10.00",
                start_at=start_ts + 20,
                verifiers=offer_vs,
                threshold=2,
            )

            # Fund A, B, and C on-chain on Anvil 8453
            for q in (q_a, q_b, q_c):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=donor_pk,
                    expected_chain_id=8453,
                    contract=base_usdc,
                    calldata=bytes.fromhex(q.approve_calldata[2:]),
                    wait=True,
                    expected_runtime_code_hash=None,
                    expected_contract_address=None,
                )
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=donor_pk,
                    expected_chain_id=8453,
                    contract=canonical_contract,
                    calldata=bytes.fromhex(q.create_bounty_calldata[2:]),
                    wait=True,
                    expected_runtime_code_hash=None,
                    expected_contract_address=None,
                )

            quotes = {"a": q_a, "b": q_b, "unfunded": q_unfunded, "c": q_c, "poly": q_poly}
            metas = {"a": (body_a, meta_a), "b": (body_b, meta_b)}

            relay = FakeRelay()
            await relay.start()
            try:
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    for idx, q in enumerate((q_a, q_b, q_unfunded, q_c, q_poly)):
                        off_ev = build_donation_offer_event(pub_kp, q, created_at=start_ts + idx)
                        await rp.publish(off_ev)

                # Spy RelayPool creation count to prove ONE shared RelayPool is used!
                pool_creations = 0
                orig_init = RelayPool.__init__

                def _counting_init(self_rp: Any, *args: Any, **kwargs: Any) -> None:
                    nonlocal pool_creations
                    pool_creations += 1
                    orig_init(self_rp, *args, **kwargs)

                monkeypatch.setattr(RelayPool, "__init__", _counting_init)

                def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
                    buf = io.StringIO()
                    with pytest.MonkeyPatch.context() as mp:
                        mp.setattr("sys.stdout", buf)
                        rc = cli.main(argv)
                    return rc, json.loads(buf.getvalue())

                # Pass 1: --max-bounties 1 -> enrolls ONLY 1 funded bounty (operator limit respected!)
                rc1, out1 = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--endpoint",
                        "198.51.100.10:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        f"base={rpc_url}",
                        "--max-bounties",
                        "1",
                        "--now",
                        str(start_ts + 30),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc1 == 0, out1
                assert pool_creations == 1, f"expected 1 shared RelayPool, got {pool_creations}"
                assert len(out1["enrolled"]) == 1, out1
                assert len(out1["serving_bounties"]) == 1, out1

                # Pass 2: --max-bounties 5 -> enrolls the 2nd funded bounty, skips unfunded, partial C, and Polygon!
                pool_creations = 0
                rc2, out2 = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--endpoint",
                        "198.51.100.10:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        f"base={rpc_url}",
                        "--max-bounties",
                        "5",
                        "--now",
                        str(start_ts + 40),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc2 == 0, out2
                assert pool_creations == 1
                assert set(out2["serving_bounties"]) == {
                    quotes["a"].bounty_id,
                    quotes["b"].bounty_id,
                }, out2
                skipped_by_id = {s["bounty_id"]: s["reason"] for s in out2["skipped"]}
                assert quotes["unfunded"].bounty_id in skipped_by_id
                assert "funding check failed" in skipped_by_id[quotes["unfunded"].bounty_id]
                assert quotes["poly"].bounty_id in skipped_by_id
                assert "no rpc_url configured" in skipped_by_id[quotes["poly"].bounty_id]
                assert quotes["c"].bounty_id not in out2["serving_bounties"]
                assert len(enrolled_daemon_calls) == 2

                # Verify both Kind 33006 accepts are on the relay & issue challenges across BOTH bounties
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    accs = await rp.query(
                        [{"kinds": [KIND_BOUNTY_ACCEPT], "authors": [seeder_kp.pubkey_hex]}]
                    )
                    acc_bids = {verify_bounty_accept(e)["bounty_id"] for e in accs}
                    assert acc_bids == {quotes["a"].bounty_id, quotes["b"].bounty_id}

                    v0_kp = raw_vs[0][2]
                    v1_kp = raw_vs[1][2]
                    ch_a = build_challenge(
                        v0_kp,
                        bounty_id=quotes["a"].bounty_id,
                        btmh=quotes["a"].offer_body["btmh"],
                        challenge_id="1a" * 16,
                        epoch=0,
                        seeder_pubkey=seeder_kp.pubkey_hex,
                        nonce="aa" * 32,
                        issued_at=start_ts + 50,
                        deadline_at=start_ts + 80,
                        picks=pick_challenge_blocks(
                            metas["a"][1], metas["a"][0], nonce="aa" * 32, k=4
                        ),
                    )
                    ch_b = build_challenge(
                        v1_kp,
                        bounty_id=quotes["b"].bounty_id,
                        btmh=quotes["b"].offer_body["btmh"],
                        challenge_id="2b" * 16,
                        epoch=0,
                        seeder_pubkey=seeder_kp.pubkey_hex,
                        nonce="bb" * 32,
                        issued_at=start_ts + 50,
                        deadline_at=start_ts + 80,
                        picks=pick_challenge_blocks(
                            metas["b"][1], metas["b"][0], nonce="bb" * 32, k=4
                        ),
                    )
                    await rp.publish(ch_a)
                    await rp.publish(ch_b)
                    ch_a_id, ch_b_id = ch_a.id, ch_b.id

                # Pass 3: `bounty serve --all` answers BOTH challenges over ONE shared RelayPool!
                pool_creations = 0
                rc3, out3 = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--now",
                        str(start_ts + 55),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc3 == 0, out3
                assert pool_creations == 1
                ans_bids = {x["bounty_id"] for x in out3["answered"]}
                assert ans_bids == {quotes["a"].bounty_id, quotes["b"].bounty_id}

                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    resps = await rp.query(
                        [{"kinds": [KIND_BOUNTY_RESPONSE], "authors": [seeder_kp.pubkey_hex]}]
                    )
                    ch_ids = {verify_response(e)["challenge_event_id"] for e in resps}
                    assert ch_ids == {ch_a_id, ch_b_id}
            finally:
                await relay.stop()

        asyncio.run(_run_e2e())
    finally:
        stub_srv.shutdown()
        stub_srv.server_close()
        proc.terminate()
        proc.wait(timeout=10)


def test_bounty_serve_all_m4_live_limit_publisher_trust_and_unacked_accept_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M4: --max-bounties counts only live enrollments (ignoring expired historical accepts),
    default trust rejects third-party offers even with public verifiers, and unacked accepts
    are retried with the exact same signed event.
    """
    from shardbee.bounty.events import build_bounty_accept

    pub_kp = KeyPair.from_hex("91" * 32)
    third_kp = KeyPair.from_hex("92" * 32)
    model_kp = KeyPair.from_hex("93" * 32)
    seeder_kp = KeyPair.from_hex("94" * 32)
    donor_addr = ANVIL_ACCOUNTS[0][1]
    seeder_evm = ANVIL_ACCOUNTS[4][1]

    raw_vs = [
        (ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("c1" * 32)),
        (ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("c2" * 32)),
        (ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("c3" * 32)),
    ]
    raw_vs.sort(key=lambda item: int(item[0], 16))
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    monkeypatch.setenv(
        PUBLIC_VERIFIERS_ENV,
        json.dumps([{"address": v.address, "npub": v.npub} for v in v_specs]),
    )
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    home = tmp_path / "m4_home"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")

    dir_a, ev_a, body_a, tor_a, _meta_a = _make_seeded_release(
        tmp_path / "models", model_kp, repo="org/m4-model", seed_tag="m4-model"
    )
    btmh = body_a["torrents"][0]["btmh"]
    (p.torrents_dir / f"{btmh}.torrent").write_bytes(tor_a)

    now_ts = int(time.time())
    # 1) Historical EXPIRED bounty + accept persisted in store (MUST NOT consume --max-bounties 1!)
    q_expired = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_a,
        manifest_event_id=ev_a.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 4_000_000,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_off_exp = build_donation_offer_event(pub_kp, q_expired, created_at=now_ts - 4_000_000)
    ev_acc_exp = build_bounty_accept(
        seeder_kp,
        bounty_id=q_expired.bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset="base/usdc",
        created_at=now_ts - 3_999_000,
    )
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_a, body_a, torrent_verified=True)
        st.upsert_seeding_entry(
            btmh=btmh,
            pubkey=ev_a.pubkey,
            repo=body_a["repo"],
            revision=body_a["revision"],
            save_path=str(dir_a),
            size_bytes=sum(f["size"] for f in body_a["files"]),
            read_only=False,
            torrent_sha=body_a["torrent_file"]["sha256"],
        )
        st.upsert_bounty_event(ev_off_exp, q_expired.bounty_id)
        st.upsert_bounty_event(ev_acc_exp, q_expired.bounty_id)

    # 2) Third-party offer listing exact public verifiers (MUST BE REJECTED by default publisher trust!)
    q_third = build_donation_offer_draft(
        publisher_pubkey=third_kp.pubkey_hex,
        manifest_body=body_a,
        manifest_event_id=ev_a.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 10,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_off_third = build_donation_offer_event(third_kp, q_third, created_at=now_ts)

    # 3) Publisher-signed active offer (MUST BE ACCEPTED even though expired historical accept exists!)
    q_live = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_a,
        manifest_event_id=ev_a.id,
        sponsor_address=donor_addr,
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 5,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_off_live = build_donation_offer_event(pub_kp, q_live, created_at=now_ts + 1)

    async def _fake_funded(*_a: Any, **_kw: Any) -> Any:
        return None

    monkeypatch.setattr(cli, "_verify_offer_funded_onchain", _fake_funded)

    enrolled_daemon_calls: list[dict[str, Any]] = []
    stub_srv = _start_stub_daemon_control(p, enrolled_daemon_calls)
    try:

        def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
            buf = io.StringIO()
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr("sys.stdout", buf)
                rc = cli.main(argv)
            return rc, json.loads(buf.getvalue())

        async def _run() -> None:
            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(ev_off_third)
                    await rp.publish(ev_off_live)

                # Pass 1: --max-bounties 1 ignores expired historical accept, rejects third-party offer,
                # and enrolls ONLY the publisher-signed live offer!
                rc, out = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--endpoint",
                        "198.51.100.10:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        "base=http://127.0.0.1:8545",
                        "--max-bounties",
                        "1",
                        "--now",
                        str(now_ts + 10),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc == 0, out
                assert out["serving_bounties"] == [q_live.bounty_id], out
                assert q_third.bounty_id not in out["serving_bounties"]
                assert len(out["enrolled"]) == 1
                orig_acc_id = out["enrolled"][0]["event_id"]

            # Pass 2: brand new empty relay (simulating unacknowledged accept after restart) ->
            # seeder re-publishes the EXACT same persisted Kind 33006 event ID without re-signing!
            async with FakeRelay() as relay2:
                async with RelayPool([relay2.url], allow_loopback=True) as rp:
                    await rp.publish(ev_off_live)
                rc2, out2 = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--endpoint",
                        "198.51.100.10:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        "base=http://127.0.0.1:8545",
                        "--max-bounties",
                        "1",
                        "--now",
                        str(now_ts + 20),
                        "--relay",
                        relay2.url,
                        "--allow-loopback",
                    ],
                )
                assert rc2 == 0, out2
                assert out2["serving_bounties"] == [q_live.bounty_id]
                assert out2["enrolled"] == []  # did not re-enroll / re-sign
                async with RelayPool([relay2.url], allow_loopback=True) as rp:
                    accs = await rp.query(
                        [{"kinds": [KIND_BOUNTY_ACCEPT], "authors": [seeder_kp.pubkey_hex]}]
                    )
                assert [e.id for e in accs] == [orig_acc_id]

        asyncio.run(_run())
    finally:
        stub_srv.shutdown()
        stub_srv.server_close()


def test_p2_auto_enrol_filters_by_trusted_authors_past_500_noise_offers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2 regression: auto-enroll filters by trusted author so 505 newer third-party offers cannot hide a donation."""
    pub_kp = KeyPair.from_hex("1a" * 32)
    noise_kp = KeyPair.from_hex("9a" * 32)
    model_kp = KeyPair.from_hex("2a" * 32)
    seeder_kp = KeyPair.from_hex("3a" * 32)
    seeder_evm = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("a1" * 32)),
            (ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("a2" * 32)),
            (ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("a3" * 32)),
        ],
        key=lambda item: int(item[0], 16),
    )
    v_specs = parse_public_verifiers_spec([{"address": a, "npub": kp.npub} for a, kp in raw_vs])
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    monkeypatch.setenv(
        PUBLIC_VERIFIERS_ENV,
        json.dumps([{"address": v.address, "npub": v.npub} for v in v_specs]),
    )
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    home = tmp_path / "home_p2"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")
    data_dir, ev_m, m_body, raw_t, meta = _make_seeded_release(
        tmp_path / "p2_models", model_kp, repo="org/p2-m", seed_tag="p2-m"
    )
    (p.torrents_dir / f"{meta.btmh}.torrent").write_bytes(raw_t)
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, m_body, torrent_verified=True)
        st.upsert_seeding_entry(
            btmh=meta.btmh,
            pubkey=ev_m.pubkey,
            repo=m_body["repo"],
            revision=m_body["revision"],
            save_path=str(data_dir),
            size_bytes=sum(f["size"] for f in m_body["files"]),
            read_only=False,
            torrent_sha=m_body["torrent_file"]["sha256"],
        )

    now_ts = 1_800_000_000
    q_real = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=ev_m.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 1000,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_real = build_donation_offer_event(pub_kp, q_real, created_at=now_ts - 1000)

    # 505 newer third-party offers that would evict ev_real from an unfiltered 500-event query!
    noise_offers = []
    for i in range(505):
        q_n = build_donation_offer_draft(
            publisher_pubkey=noise_kp.pubkey_hex,
            manifest_body=m_body,
            manifest_event_id=ev_m.id,
            sponsor_address=ANVIL_ACCOUNTS[0][1],
            chain_id=8453,
            token="USDC",
            amount_or_atomic="10.00",
            start_at=now_ts - 500 + i,
            verifiers=offer_vs,
            threshold=2,
        )
        noise_offers.append(build_donation_offer_event(noise_kp, q_n, created_at=now_ts - 500 + i))

    async def _ok_funded(*_a: Any, **_kw: Any) -> Any:
        return None

    monkeypatch.setattr(cli, "_verify_offer_funded_onchain", _ok_funded)

    def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(argv)
        return rc, json.loads(buf.getvalue())

    stub_srv = _start_stub_daemon_control(p, [])
    try:

        async def _run() -> None:
            async with FakeRelay() as relay:
                relay.inject_event(ev_m)
                relay.inject_event(ev_real)
                for ev_n in noise_offers:
                    relay.inject_event(ev_n)
                rc, out = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--endpoint",
                        "198.51.100.10:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        "base=http://127.0.0.1:8545",
                        "--now",
                        str(now_ts + 20),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc == 0, out
                assert out["serving_bounties"] == [q_real.bounty_id], out

        asyncio.run(_run())
    finally:
        stub_srv.shutdown()
        stub_srv.server_close()


def test_q1_auto_enrol_retries_persisted_accept_after_transient_coverage_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """q1: temporary coverage failure on startup must retry live persisted accept on later auto-enroll ticks without re-signing."""
    from shardbee.bounty import ProofError, build_bounty_accept
    from shardbee.bounty.donate_recipe import (
        build_donation_offer_draft,
        build_donation_offer_event,
    )
    from shardbee.constants import KIND_BOUNTY_ACCEPT

    pub_kp = KeyPair.from_hex("91" * 32)
    model_kp = KeyPair.from_hex("92" * 32)
    seeder_kp = KeyPair.from_hex("93" * 32)
    _, seeder_evm = ANVIL_ACCOUNTS[4]

    raw_vs = [
        (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("b1" * 32)),
        (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("b2" * 32)),
        (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("b3" * 32)),
    ]
    raw_vs.sort(key=lambda item: int(item[1], 16))
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    offer_vs = [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in v_specs]
    monkeypatch.setenv(
        PUBLIC_VERIFIERS_ENV,
        json.dumps([{"address": v.address, "npub": v.npub} for v in v_specs]),
    )
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    home = tmp_path / "home_q1"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")
    data_dir, ev_m, m_body, raw_t, meta = _make_seeded_release(
        tmp_path / "q1_models", model_kp, repo="org/q1-m", seed_tag="q1-m"
    )
    (p.torrents_dir / f"{meta.btmh}.torrent").write_bytes(raw_t)

    now_ts = 1_800_000_000
    quote = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=m_body,
        manifest_event_id=ev_m.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 1000,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_offer = build_donation_offer_event(pub_kp, quote, created_at=now_ts - 1000)
    orig_acc_ev = build_bounty_accept(
        seeder_kp,
        bounty_id=quote.bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta.btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset=quote.chain_asset,
        created_at=now_ts - 500,
    )

    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, m_body, torrent_verified=True)
        st.upsert_seeding_entry(
            btmh=meta.btmh,
            pubkey=ev_m.pubkey,
            repo=m_body["repo"],
            revision=m_body["revision"],
            save_path=str(data_dir),
            size_bytes=sum(f["size"] for f in m_body["files"]),
            read_only=False,
            torrent_sha=m_body["torrent_file"]["sha256"],
        )
        st.upsert_bounty_event(ev_offer, quote.bounty_id)
        st.upsert_bounty_event(orig_acc_ev, quote.bounty_id)

    real_verify_cov = cli.verify_full_safe_coverage
    cov_calls = {"n": 0}

    def _flaky_coverage(*args: Any, **kwargs: Any) -> Any:
        cov_calls["n"] += 1
        if cov_calls["n"] == 1:
            raise ProofError("temporary coverage failure")
        return real_verify_cov(*args, **kwargs)

    monkeypatch.setattr(cli, "verify_full_safe_coverage", _flaky_coverage)
    monkeypatch.setattr(cli, "_SERVE_REGISTER_BACKOFF_S", 0.1)

    def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(argv)
        return rc, json.loads(buf.getvalue())

    stub_srv = _start_stub_daemon_control(p, [])
    try:

        async def _run() -> None:
            async with FakeRelay() as relay:
                relay.inject_event(ev_m)
                relay.inject_event(ev_offer)
                rc, out = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--watch",
                        "--enroll-interval",
                        "0.2",
                        "--poll-interval",
                        "0.1",
                        "--max-seconds",
                        "1.2",
                        "--endpoint",
                        "198.51.100.10:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        "base=http://127.0.0.1:8545",
                        "--now",
                        str(now_ts + 20),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc == 0, out
                assert cov_calls["n"] >= 2
                assert out["serving_bounties"] == [quote.bounty_id], out
                assert out["enrolled"] == [], out
                # Exact original signed accept preserved (no re-sign) and republished to relay
                with Store(p.db_path) as st_after:
                    accs = [
                        e.id
                        for e in st_after.list_bounty_events(kind=KIND_BOUNTY_ACCEPT)
                        if e.pubkey == seeder_kp.pubkey_hex
                    ]
                    assert accs == [orig_acc_ev.id]
                async with RelayPool([relay.url], allow_loopback=True) as rp_chk:
                    relay_accs = await rp_chk.query(
                        [{"kinds": [KIND_BOUNTY_ACCEPT], "authors": [seeder_kp.pubkey_hex]}]
                    )
                assert [e.id for e in relay_accs] == [orig_acc_ev.id]

        asyncio.run(_run())
    finally:
        stub_srv.shutdown()
        stub_srv.server_close()


def test_r4_dropped_bids_not_retried_and_register_failure_backs_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R4: payout-mismatch/partial drops stay skipped on retry, and persistent coverage failures back off per bid instead of re-hashing every tick."""
    from shardbee.bounty import ProofError, build_bounty_accept, build_slot_assignment
    from shardbee.bounty.donate_recipe import (
        build_donation_offer_draft,
        build_donation_offer_event,
    )

    pub_kp = KeyPair.from_hex("a1" * 32)
    model_kp = KeyPair.from_hex("a2" * 32)
    seeder_kp = KeyPair.from_hex("a3" * 32)
    _, seeder_evm = ANVIL_ACCOUNTS[4]
    _, wrong_evm = ANVIL_ACCOUNTS[5]

    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("b1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("b2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("b3" * 32)),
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
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)

    home = tmp_path / "home_r4"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")
    dir_a, ev_a, body_a, tor_a, meta_a = _make_seeded_release(
        tmp_path / "r4_models", model_kp, repo="org/r4-drop", seed_tag="r4-drop"
    )
    dir_b, ev_b, body_b, tor_b, meta_b = _make_seeded_release(
        tmp_path / "r4_models", model_kp, repo="org/r4-fail", seed_tag="r4-fail"
    )
    (p.torrents_dir / f"{meta_a.btmh}.torrent").write_bytes(tor_a)
    (p.torrents_dir / f"{meta_b.btmh}.torrent").write_bytes(tor_b)

    now_ts = 1_800_000_000
    qa = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_a,
        manifest_event_id=ev_a.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 1000,
        verifiers=offer_vs,
        threshold=2,
    )
    qb = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_b,
        manifest_event_id=ev_b.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 900,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_oa = build_donation_offer_event(pub_kp, qa, created_at=now_ts - 1000)
    ev_ob = build_donation_offer_event(pub_kp, qb, created_at=now_ts - 900)
    acc_a = build_bounty_accept(
        seeder_kp,
        bounty_id=qa.bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta_a.btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset=qa.chain_asset,
        created_at=now_ts - 500,
    )
    acc_b = build_bounty_accept(
        seeder_kp,
        bounty_id=qb.bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta_b.btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset=qb.chain_asset,
        created_at=now_ts - 500,
    )
    # Sponsor-signed slot for qa with MISMATCHED payout_address -> triggers intentional drop!
    bad_slot_a = build_slot_assignment(
        pub_kp,
        bounty_id=qa.bounty_id,
        seeder_pubkey=seeder_kp.pubkey_hex,
        accept_event_id=acc_a.id,
        slot_index=0,
        subnet_key="198.51.100.0/24",
        status="assigned",
        payout_address=wrong_evm,
        created_at=now_ts - 400,
    )

    with Store(p.db_path) as st:
        for ev_m, m_body, d_dir, meta_x in (
            (ev_a, body_a, dir_a, meta_a),
            (ev_b, body_b, dir_b, meta_b),
        ):
            st.upsert_manifest(ev_m, m_body, torrent_verified=True)
            st.upsert_seeding_entry(
                btmh=meta_x.btmh,
                pubkey=ev_m.pubkey,
                repo=m_body["repo"],
                revision=m_body["revision"],
                save_path=str(d_dir),
                size_bytes=sum(f["size"] for f in m_body["files"]),
                read_only=False,
                torrent_sha=m_body["torrent_file"]["sha256"],
            )
        st.upsert_bounty_event(ev_oa, qa.bounty_id)
        st.upsert_bounty_event(acc_a, qa.bounty_id)
        st.upsert_bounty_event(ev_ob, qb.bounty_id)
        st.upsert_bounty_event(acc_b, qb.bounty_id)

    real_cov = cli.verify_full_safe_coverage
    cov_by_dir: dict[str, int] = {}

    def _spy_cov(d_dir: Path, *args: Any, **kwargs: Any) -> Any:
        key = str(d_dir)
        cov_by_dir[key] = cov_by_dir.get(key, 0) + 1
        if d_dir == dir_b:
            raise ProofError("corrupt file contents")
        return real_cov(d_dir, *args, **kwargs)

    monkeypatch.setattr(cli, "verify_full_safe_coverage", _spy_cov)

    def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any], str]:
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = cli.main(argv)
        return rc, json.loads(out_buf.getvalue()), err_buf.getvalue()

    stub_srv = _start_stub_daemon_control(p, [])
    try:

        async def _run() -> None:
            async with FakeRelay() as relay:
                for ev in (ev_a, ev_b, ev_oa, ev_ob, bad_slot_a):
                    relay.inject_event(ev)
                rc, out, err = await asyncio.to_thread(
                    _run_cli,
                    [
                        "--home",
                        str(home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--watch",
                        "--enroll-interval",
                        "1",
                        "--poll-interval",
                        "0.1",
                        "--max-seconds",
                        "2.4",
                        "--endpoint",
                        "198.51.100.10:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        "base=http://127.0.0.1:8545",
                        "--now",
                        str(now_ts + 20),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc == 0, out
                assert out["serving_bounties"] == []
                # Bid A dropped for payout mismatch -> warned & hashed ONCE across >= 3 enroll ticks!
                assert err.count(f"dropping bounty {qa.bounty_id}") == 1, err
                assert cov_by_dir.get(str(dir_a), 0) == 1, cov_by_dir
                # Bid B failed coverage -> backed off for 15 min, hashed ONLY ONCE across >= 3 enroll ticks!
                assert cov_by_dir.get(str(dir_b), 0) == 1, cov_by_dir

        asyncio.run(_run())
    finally:
        stub_srv.shutdown()
        stub_srv.server_close()


def _make_backend_test_verifiers(
    monkeypatch: pytest.MonkeyPatch, pub_kp: KeyPair
) -> tuple[list[tuple[str, str, KeyPair]], list[dict[str, str]]]:
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("c1" * 32)),
            (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("c2" * 32)),
            (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("c3" * 32)),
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
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)
    return raw_vs, offer_vs


def test_serve_all_backend_hooks_isolation_require_pieces_and_error_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import argparse
    import ipaddress
    import socket

    from shardbee.bounty import build_bounty_accept, build_slot_assignment

    loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
    pub_kp = KeyPair.from_hex("d1" * 32)
    model_kp = KeyPair.from_hex("d2" * 32)
    seeder_kp = KeyPair.from_hex("d3" * 32)
    _, seeder_evm = ANVIL_ACCOUNTS[4]
    _, offer_vs = _make_backend_test_verifiers(monkeypatch, pub_kp)

    home = tmp_path / "home_bk"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")

    rels = {}
    for tag in ("a_existing", "b_new", "c_bad_res", "d_bad_app", "e_after_err", "f_revoked"):
        d_dir, ev_m, body_m, _tor, meta_m = _make_seeded_release(
            tmp_path / "models", model_kp, repo=f"org/{tag}", seed_tag=tag
        )
        rels[tag] = (d_dir, ev_m, body_m, meta_m)

    now_ts = 1_800_000_000
    offers = {}
    for idx, tag in enumerate(rels):
        _d, ev_m, body_m, _meta = rels[tag]
        draft = build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=body_m,
            manifest_event_id=ev_m.id,
            sponsor_address=ANVIL_ACCOUNTS[0][1],
            chain_id=8453,
            token="USDC",
            amount_or_atomic="10.00",
            start_at=now_ts - 1000 + idx,
            verifiers=offer_vs,
            threshold=2,
        )
        ev_o = build_donation_offer_event(pub_kp, draft, created_at=now_ts - 1000 + idx)
        offers[tag] = (draft, ev_o)

    # Pre-enroll a_existing and f_revoked
    acc_a = build_bounty_accept(
        seeder_kp,
        bounty_id=offers["a_existing"][0].bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=rels["a_existing"][3].btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset=offers["a_existing"][0].chain_asset,
        created_at=now_ts - 500,
    )
    acc_f = build_bounty_accept(
        seeder_kp,
        bounty_id=offers["f_revoked"][0].bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=rels["f_revoked"][3].btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset=offers["f_revoked"][0].chain_asset,
        created_at=now_ts - 500,
    )
    slot_f_rev = build_slot_assignment(
        pub_kp,
        bounty_id=offers["f_revoked"][0].bounty_id,
        seeder_pubkey=seeder_kp.pubkey_hex,
        accept_event_id=acc_f.id,
        slot_index=0,
        subnet_key="198.51.100.0/24",
        status="revoked",
        payout_address=seeder_evm,
        created_at=now_ts - 400,
    )

    def _forbid_call(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("ControlClient and _load_manifest_and_meta must not be called")

    monkeypatch.setattr(cli, "ControlClient", _forbid_call)
    monkeypatch.setattr(cli, "_load_manifest_and_meta", _forbid_call)

    async def _ok_funded(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"funded": True}

    monkeypatch.setattr(cli, "_verify_offer_funded_onchain", _ok_funded)

    by_btmh = {rels[t][3].btmh: (t, rels[t]) for t in rels}
    resolve_calls: list[tuple[str, bool]] = []
    approved: list[str] = []
    withdrawn: list[str] = []
    events_seen: list[tuple[str, dict[str, Any]]] = []

    class _FakeBackend:
        def list_eligible_btmhs(self) -> set[str]:
            return {rels[t][3].btmh for t in ("b_new", "c_bad_res", "d_bad_app", "e_after_err")}

        def is_still_eligible(self, btmh: str) -> bool:
            return btmh in by_btmh

        async def resolve_release(
            self, offer: dict[str, Any], *, require_pieces: bool = False
        ) -> tuple[dict[str, Any], Any, Path]:
            tag, (d_dir, _ev, body_m, meta_m) = by_btmh[str(offer["btmh"])]
            resolve_calls.append((tag, require_pieces))
            if tag == "c_bad_res":
                raise KeyError("unexpected resolve failure")
            return body_m, meta_m, d_dir

        def approve_enrollment(
            self, bounty_id: str, offer: dict[str, Any], pubkey_hex: str
        ) -> tuple[bool, str]:
            tag, _ = by_btmh[str(offer["btmh"])]
            if tag == "d_bad_app":
                raise ZeroDivisionError("unexpected approve failure")
            approved.append(bounty_id)
            return True, ""

        def withdraw(self, bounty_id: str) -> None:
            withdrawn.append(bounty_id)

    async def _run() -> None:
        async with FakeRelay() as relay:
            for _draft, ev_o in offers.values():
                relay.inject_event(ev_o)
            with Store(p.db_path) as st:
                st.upsert_bounty_event(offers["a_existing"][1], offers["a_existing"][0].bounty_id)
                st.upsert_bounty_event(acc_a, offers["a_existing"][0].bounty_id)
                st.upsert_bounty_event(offers["f_revoked"][1], offers["f_revoked"][0].bounty_id)
                st.upsert_bounty_event(acc_f, offers["f_revoked"][0].bounty_id)
                st.upsert_bounty_event(slot_f_rev, offers["f_revoked"][0].bounty_id)

                ns = argparse.Namespace(
                    watch=False,
                    max_seconds=0,
                    poll_interval=0.05,
                    now=now_ts + 10,
                    data_dir=None,
                    auto_enrol=True,
                    enrol_interval=1.0,
                    max_bounties=25,
                    endpoint="198.51.100.10:6881",
                    payout_address=seeder_evm,
                    rpc_url=[f"base=http://{loopback}:8545"],
                    any_sponsor=False,
                    trusted_sponsor=None,
                    sponsor=None,
                )
                rc = await cli._serve_all_bounties(
                    ns,
                    st,
                    p,
                    [relay.url],
                    True,
                    backend=_FakeBackend(),
                    background_enroll=False,
                    progress=lambda k, d: events_seen.append((k, d)),
                    emit_json=False,
                )
                assert rc == 0

    asyncio.run(_run())
    captured = capsys.readouterr()
    assert captured.out == ""
    assert ("a_existing", False) in resolve_calls
    for tag in ("b_new", "c_bad_res", "d_bad_app", "e_after_err"):
        assert (tag, True) in resolve_calls
    enrolled_bids = {d["bounty_id"] for k, d in events_seen if k == "enrolled"}
    assert offers["b_new"][0].bounty_id in enrolled_bids
    assert offers["e_after_err"][0].bounty_id in enrolled_bids
    assert offers["f_revoked"][0].bounty_id in withdrawn
    skip_reasons = {d["bounty_id"]: d["reason"] for k, d in events_seen if k == "skipped"}
    assert skip_reasons.get(offers["d_bad_app"][0].bounty_id) == "enrollment check failed"
    assert skip_reasons.get(offers["c_bad_res"][0].bounty_id, "").startswith(
        "coverage check failed:"
    )


def test_serve_all_background_scan_challenges_nonoverlap_and_cancel_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import argparse
    import ipaddress
    import socket

    from shardbee.bounty import build_bounty_accept

    loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
    pub_kp = KeyPair.from_hex("e1" * 32)
    model_kp = KeyPair.from_hex("e2" * 32)
    seeder_kp = KeyPair.from_hex("e3" * 32)
    _, seeder_evm = ANVIL_ACCOUNTS[4]
    raw_vs, offer_vs = _make_backend_test_verifiers(monkeypatch, pub_kp)
    v0_kp = raw_vs[0][2]

    home = tmp_path / "home_bg"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")

    dir_a, ev_a, body_a, _tor_a, meta_a = _make_seeded_release(
        tmp_path / "bg_models", model_kp, repo="org/bg-a", seed_tag="bg-a"
    )
    dir_b, ev_b, body_b, _tor_b, meta_b = _make_seeded_release(
        tmp_path / "bg_models", model_kp, repo="org/bg-b", seed_tag="bg-b"
    )
    now_ts = int(time.time())
    qa = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_a,
        manifest_event_id=ev_a.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 600,
        verifiers=offer_vs,
        threshold=2,
    )
    qb = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_b,
        manifest_event_id=ev_b.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 500,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_oa = build_donation_offer_event(pub_kp, qa, created_at=now_ts - 600)
    ev_ob = build_donation_offer_event(pub_kp, qb, created_at=now_ts - 500)
    acc_a = build_bounty_accept(
        seeder_kp,
        bounty_id=qa.bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta_a.btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset=qa.chain_asset,
        created_at=now_ts - 400,
    )

    async def _ok_funded(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"funded": True}

    monkeypatch.setattr(cli, "_verify_offer_funded_onchain", _ok_funded)

    # Part 1: blocked worker-thread hash on release B does NOT stop challenges on A;
    # and one raising challenge on A does NOT prevent the second challenge on A from answering.
    b_hash_started = threading.Event()
    b_hash_release = threading.Event()
    real_cov = cli.verify_full_safe_coverage

    def _blocking_cov(d_dir: Path, *args: Any, **kwargs: Any) -> Any:
        if d_dir == dir_b:
            b_hash_started.set()
            b_hash_release.wait(timeout=10.0)
        return real_cov(d_dir, *args, **kwargs)

    monkeypatch.setattr(cli, "verify_full_safe_coverage", _blocking_cov)

    real_answer = cli.answer_challenge
    fail_ch_id: list[str] = []

    def _flaky_answer(kp_arg: Any, ch_ev_arg: Any, *args: Any, **kwargs: Any) -> Any:
        if fail_ch_id and ch_ev_arg.id == fail_ch_id[0]:
            raise RuntimeError("canary-challenge-secret")
        return real_answer(kp_arg, ch_ev_arg, *args, **kwargs)

    monkeypatch.setattr(cli, "answer_challenge", _flaky_answer)

    events_seen: list[tuple[str, dict[str, Any]]] = []
    active_scans = [0]
    max_concurrent_scans = [0]

    class _BgBackend:
        def list_eligible_btmhs(self) -> set[str]:
            return {meta_b.btmh}

        def is_still_eligible(self, btmh: str) -> bool:
            return btmh in {meta_a.btmh, meta_b.btmh}

        async def resolve_release(
            self, offer: dict[str, Any], *, require_pieces: bool = False
        ) -> tuple[dict[str, Any], Any, Path]:
            if offer["btmh"] == meta_a.btmh:
                return body_a, meta_a, dir_a
            active_scans[0] += 1
            max_concurrent_scans[0] = max(max_concurrent_scans[0], active_scans[0])
            try:
                return body_b, meta_b, dir_b
            finally:
                active_scans[0] -= 1

        def approve_enrollment(
            self, bounty_id: str, offer: dict[str, Any], pubkey_hex: str
        ) -> tuple[bool, str]:
            return True, ""

        def withdraw(self, bounty_id: str) -> None:
            return None

    async def _run_part1() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(ev_oa)
            relay.inject_event(ev_ob)
            picks1 = pick_challenge_blocks(meta_a, body_a, nonce="11" * 32, k=4)
            picks2 = pick_challenge_blocks(meta_a, body_a, nonce="22" * 32, k=4)
            ch1 = build_challenge(
                v0_kp,
                bounty_id=qa.bounty_id,
                btmh=meta_a.btmh,
                challenge_id="11" * 16,
                epoch=0,
                seeder_pubkey=seeder_kp.pubkey_hex,
                nonce="11" * 32,
                issued_at=now_ts,
                deadline_at=now_ts + 120,
                picks=picks1,
                created_at=now_ts + 1,
            )
            ch2 = build_challenge(
                v0_kp,
                bounty_id=qa.bounty_id,
                btmh=meta_a.btmh,
                challenge_id="22" * 16,
                epoch=0,
                seeder_pubkey=seeder_kp.pubkey_hex,
                nonce="22" * 32,
                issued_at=now_ts,
                deadline_at=now_ts + 120,
                picks=picks2,
                created_at=now_ts,
            )
            with Store(p.db_path) as st:
                st.upsert_bounty_event(ev_oa, qa.bounty_id)
                st.upsert_bounty_event(acc_a, qa.bounty_id)
                ns = argparse.Namespace(
                    watch=True,
                    max_seconds=0,
                    poll_interval=0.05,
                    now=None,
                    data_dir=None,
                    auto_enrol=True,
                    enrol_interval=1.0,
                    max_bounties=25,
                    endpoint="198.51.100.10:6881",
                    payout_address=seeder_evm,
                    rpc_url=[f"base=http://{loopback}:8545"],
                    any_sponsor=False,
                    trusted_sponsor=None,
                    sponsor=None,
                )
                task = asyncio.create_task(
                    cli._serve_all_bounties(
                        ns,
                        st,
                        p,
                        [relay.url],
                        True,
                        backend=_BgBackend(),
                        background_enroll=True,
                        progress=lambda k, d: events_seen.append((k, d)),
                        emit_json=False,
                    )
                )
                try:
                    # Wait until release B's hash is actively blocked in worker thread
                    for _ in range(100):
                        if b_hash_started.is_set():
                            break
                        await asyncio.sleep(0.05)
                    assert b_hash_started.is_set(), "release B hash did not start"

                    # Inject both challenges on A while B's hash is still blocked!
                    fail_ch_id.append(ch1.id)
                    relay.inject_event(ch1)
                    relay.inject_event(ch2)

                    answered_ids: set[str] = set()
                    for _ in range(100):
                        answered_ids = {
                            d["challenge_id"] for k, d in events_seen if k == "answered"
                        }
                        if "22" * 16 in answered_ids:
                            break
                        await asyncio.sleep(0.05)
                    assert "22" * 16 in answered_ids
                    assert not b_hash_release.is_set()
                finally:
                    b_hash_release.set()
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

            # Verify valid response for ch2 reached relay
            resps = [e for e in relay.all_events() if e.kind == KIND_BOUNTY_RESPONSE]
            assert any(verify_response(r)["challenge_id"] == "22" * 16 for r in resps)

    asyncio.run(_run_part1())
    cap = capsys.readouterr()
    assert "canary-challenge-secret" not in cap.err
    assert "canary-challenge-secret" not in cap.out
    assert ("error", {"error_class": "RuntimeError"}) in events_seen

    # Part 2: scans never overlap AND active scan is cancelled BEFORE RelayPool closes
    monkeypatch.setattr(cli, "verify_full_safe_coverage", real_cov)
    monkeypatch.setattr(cli, "answer_challenge", real_answer)
    lifecycle: list[str] = []
    scan_in_flight = [0]
    scan_max_in_flight = [0]
    scan_entered = asyncio.Event()
    real_relay_pool = cli.RelayPool

    class _TrackedPool(real_relay_pool):  # type: ignore[misc,valid-type]
        async def __aexit__(self, *exc: object) -> None:
            lifecycle.append("pool_closing")
            await super().__aexit__(*exc)

    monkeypatch.setattr(cli, "RelayPool", _TrackedPool)

    class _SlowAsyncBackend:
        def list_eligible_btmhs(self) -> set[str]:
            return {meta_b.btmh}

        def is_still_eligible(self, btmh: str) -> bool:
            return True

        async def resolve_release(
            self, offer: dict[str, Any], *, require_pieces: bool = False
        ) -> tuple[dict[str, Any], Any, Path]:
            scan_in_flight[0] += 1
            scan_max_in_flight[0] = max(scan_max_in_flight[0], scan_in_flight[0])
            scan_entered.set()
            try:
                await asyncio.sleep(60.0)
                return body_b, meta_b, dir_b
            except asyncio.CancelledError:
                lifecycle.append("scan_cancelled")
                raise
            finally:
                scan_in_flight[0] -= 1

        def approve_enrollment(
            self, bounty_id: str, offer: dict[str, Any], pubkey_hex: str
        ) -> tuple[bool, str]:
            return True, ""

        def withdraw(self, bounty_id: str) -> None:
            return None

    async def _run_part2() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(ev_ob)
            home2 = tmp_path / "home_bg2"
            p2 = get_paths(home2)
            p2.ensure_dirs()
            p2.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")
            with Store(p2.db_path) as st2:
                ns2 = argparse.Namespace(
                    watch=True,
                    max_seconds=1.4,
                    poll_interval=0.05,
                    now=None,
                    data_dir=None,
                    auto_enrol=True,
                    enrol_interval=1.0,
                    max_bounties=25,
                    endpoint="198.51.100.10:6881",
                    payout_address=seeder_evm,
                    rpc_url=[f"base=http://{loopback}:8545"],
                    any_sponsor=False,
                    trusted_sponsor=None,
                    sponsor=None,
                )
                rc = await cli._serve_all_bounties(
                    ns2,
                    st2,
                    p2,
                    [relay.url],
                    True,
                    backend=_SlowAsyncBackend(),
                    background_enroll=True,
                    emit_json=False,
                )
                assert rc == 0

    asyncio.run(_run_part2())
    assert scan_entered.is_set()
    assert scan_max_in_flight[0] == 1
    assert lifecycle == ["scan_cancelled", "pool_closing"]


def test_serve_all_temporarily_ineligible_resumes_without_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse
    import ipaddress
    import socket

    from shardbee.bounty import build_bounty_accept

    loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
    pub_kp = KeyPair.from_hex("f1" * 32)
    model_kp = KeyPair.from_hex("f2" * 32)
    seeder_kp = KeyPair.from_hex("f3" * 32)
    _, seeder_evm = ANVIL_ACCOUNTS[4]
    raw_vs, offer_vs = _make_backend_test_verifiers(monkeypatch, pub_kp)
    v0_kp = raw_vs[0][2]

    home = tmp_path / "home_inelig"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")

    dir_a, ev_a, body_a, _tor_a, meta_a = _make_seeded_release(
        tmp_path / "inelig_models", model_kp, repo="org/inelig", seed_tag="inelig"
    )
    now_ts = int(time.time())
    qa = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=body_a,
        manifest_event_id=ev_a.id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="10.00",
        start_at=now_ts - 600,
        verifiers=offer_vs,
        threshold=2,
    )
    ev_oa = build_donation_offer_event(pub_kp, qa, created_at=now_ts - 600)
    acc_a = build_bounty_accept(
        seeder_kp,
        bounty_id=qa.bounty_id,
        sponsor_pubkey=pub_kp.pubkey_hex,
        btmh=meta_a.btmh,
        endpoint="198.51.100.10:6881",
        payout_address=seeder_evm,
        chain_asset=qa.chain_asset,
        created_at=now_ts - 400,
    )

    eligible = [False]
    elig_checks = [0]
    resolve_count = [0]
    answered_events: list[str] = []

    class _ToggleBackend:
        def list_eligible_btmhs(self) -> set[str]:
            return set()

        def is_still_eligible(self, btmh: str) -> bool:
            elig_checks[0] += 1
            return eligible[0]

        async def resolve_release(
            self, offer: dict[str, Any], *, require_pieces: bool = False
        ) -> tuple[dict[str, Any], Any, Path]:
            resolve_count[0] += 1
            return body_a, meta_a, dir_a

        def approve_enrollment(
            self, bounty_id: str, offer: dict[str, Any], pubkey_hex: str
        ) -> tuple[bool, str]:
            return True, ""

        def withdraw(self, bounty_id: str) -> None:
            return None

    async def _run() -> None:
        async with FakeRelay() as relay:
            picks = pick_challenge_blocks(meta_a, body_a, nonce="33" * 32, k=4)
            ch = build_challenge(
                v0_kp,
                bounty_id=qa.bounty_id,
                btmh=meta_a.btmh,
                challenge_id="33" * 16,
                epoch=0,
                seeder_pubkey=seeder_kp.pubkey_hex,
                nonce="33" * 32,
                issued_at=now_ts,
                deadline_at=now_ts + 120,
                picks=picks,
                created_at=now_ts,
            )
            relay.inject_event(ch)
            with Store(p.db_path) as st:
                st.upsert_bounty_event(ev_oa, qa.bounty_id)
                st.upsert_bounty_event(acc_a, qa.bounty_id)
                ns = argparse.Namespace(
                    watch=True,
                    max_seconds=4.0,
                    poll_interval=0.05,
                    now=None,
                    data_dir=None,
                    auto_enrol=True,
                    enrol_interval=1.0,
                    max_bounties=25,
                    endpoint="198.51.100.10:6881",
                    payout_address=seeder_evm,
                    rpc_url=[f"base=http://{loopback}:8545"],
                    any_sponsor=False,
                    trusted_sponsor=None,
                    sponsor=None,
                )

                async def _flip_after_first_check() -> None:
                    while elig_checks[0] == 0:
                        await asyncio.sleep(0.02)
                    assert resolve_count[0] == 0
                    eligible[0] = True

                flipper = asyncio.create_task(_flip_after_first_check())
                try:
                    await cli._serve_all_bounties(
                        ns,
                        st,
                        p,
                        [relay.url],
                        True,
                        backend=_ToggleBackend(),
                        background_enroll=True,
                        progress=lambda k, d: (
                            answered_events.append(d["challenge_id"]) if k == "answered" else None
                        ),
                        emit_json=False,
                    )
                finally:
                    flipper.cancel()
                    await asyncio.gather(flipper, return_exceptions=True)

    asyncio.run(_run())
    # Registered on the next scan (~1 s) without hitting the 900 s backoff!
    assert resolve_count[0] == 1
    assert answered_events == ["33" * 16]


def _make_cache_harness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tags: tuple[str, ...] = ("rel-a",),
) -> dict[str, Any]:
    import argparse
    import ipaddress
    import socket

    from shardbee.bounty import build_bounty_accept

    loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
    pub_kp = KeyPair.from_hex("d1" * 32)
    model_kp = KeyPair.from_hex("d2" * 32)
    seeder_kp = KeyPair.from_hex("d3" * 32)
    _, seeder_evm = ANVIL_ACCOUNTS[4]
    raw_vs, offer_vs = _make_backend_test_verifiers(monkeypatch, pub_kp)
    home = tmp_path / "home_cache"
    p = get_paths(home)
    p.ensure_dirs()
    p.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")
    now_ts = int(time.time())
    items: list[dict[str, Any]] = []
    by_btmh: dict[str, tuple[dict[str, Any], Any, Path]] = {}
    for idx, tag in enumerate(tags):
        d_dir, ev_m, body, raw_t, meta = _make_seeded_release(
            tmp_path / "models", model_kp, repo=f"org/{tag}", seed_tag=tag
        )
        q = build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=body,
            manifest_event_id=ev_m.id,
            sponsor_address=ANVIL_ACCOUNTS[0][1],
            chain_id=8453,
            token="USDC",
            amount_or_atomic="10.00",
            start_at=now_ts - 600 + idx * 10,
            verifiers=offer_vs,
            threshold=2,
        )
        ev_o = build_donation_offer_event(pub_kp, q, created_at=now_ts - 600 + idx * 10)
        acc = build_bounty_accept(
            seeder_kp,
            bounty_id=q.bounty_id,
            sponsor_pubkey=pub_kp.pubkey_hex,
            btmh=meta.btmh,
            endpoint="198.51.100.10:6881",
            payout_address=seeder_evm,
            chain_asset=q.chain_asset,
            created_at=now_ts - 400 + idx,
        )
        by_btmh[meta.btmh] = (body, meta, d_dir)
        items.append(
            {
                "dir": d_dir,
                "ev_m": ev_m,
                "body": body,
                "raw_t": raw_t,
                "meta": meta,
                "q": q,
                "ev_o": ev_o,
                "acc": acc,
            }
        )

    async def _ok_funded(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {"funded": True}

    monkeypatch.setattr(cli, "_verify_offer_funded_onchain", _ok_funded)

    class _MemBackend:
        def list_eligible_btmhs(self) -> set[str]:
            return set(by_btmh)

        def is_still_eligible(self, btmh: str) -> bool:
            return btmh in by_btmh

        async def resolve_release(
            self, offer: dict[str, Any], *, require_pieces: bool = False
        ) -> tuple[dict[str, Any], Any, Path]:
            return by_btmh[str(offer["btmh"])]

        def approve_enrollment(
            self, bounty_id: str, offer: dict[str, Any], pubkey_hex: str
        ) -> tuple[bool, str]:
            return True, ""

        def withdraw(self, bounty_id: str) -> None:
            return None

    def _ns(**over: Any) -> argparse.Namespace:
        base: dict[str, Any] = dict(
            watch=False,
            max_seconds=0,
            poll_interval=0.05,
            now=None,
            data_dir=None,
            auto_enrol=False,
            enrol_interval=60.0,
            max_bounties=25,
            endpoint="198.51.100.10:6881",
            payout_address=seeder_evm,
            rpc_url=[f"base=http://{loopback}:8545"],
            any_sponsor=False,
            trusted_sponsor=None,
            sponsor=None,
        )
        base.update(over)
        return argparse.Namespace(**base)

    return {
        "p": p,
        "pub_kp": pub_kp,
        "seeder_kp": seeder_kp,
        "v0_kp": raw_vs[0][2],
        "offer_vs": offer_vs,
        "now_ts": now_ts,
        "items": items,
        "backend": _MemBackend(),
        "ns": _ns,
    }


def _count_file_digests(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    import hashlib

    seen: list[str] = []
    orig = hashlib.file_digest

    def _spy(fp: Any, alg: str, *a: Any, **kw: Any) -> Any:
        seen.append(str(getattr(fp, "name", "")))
        return orig(fp, alg, *a, **kw)

    monkeypatch.setattr(hashlib, "file_digest", _spy)
    return seen


def _replace_file_atomic(target: Path, data: bytes) -> None:
    import os

    tmp = target.parent / f".{target.name}.new"
    tmp.write_bytes(data)
    os.replace(tmp, target)


@pytest.mark.timeout(30)
def test_restart_reuses_verified_files_without_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    h = _make_cache_harness(tmp_path, monkeypatch, ("reuse-a",))
    it = h["items"][0]
    digests = _count_file_digests(monkeypatch)

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(it["ev_o"])
            with Store(h["p"].db_path) as st:
                rc1 = await cli._serve_all_bounties(
                    h["ns"](auto_enrol=True),
                    st,
                    h["p"],
                    [relay.url],
                    True,
                    backend=h["backend"],
                    emit_json=True,
                )
            assert rc1 == 0
            out1 = json.loads(capsys.readouterr().out)
            assert out1["serving_bounties"] == [it["q"].bounty_id]
            assert len(digests) == len(it["body"]["files"])

            digests.clear()
            picks = pick_challenge_blocks(it["meta"], it["body"], nonce="44" * 32, k=4)
            ch = build_challenge(
                h["v0_kp"],
                bounty_id=it["q"].bounty_id,
                btmh=it["meta"].btmh,
                challenge_id="44" * 16,
                epoch=0,
                seeder_pubkey=h["seeder_kp"].pubkey_hex,
                nonce="44" * 32,
                issued_at=h["now_ts"],
                deadline_at=h["now_ts"] + 120,
                picks=picks,
                created_at=h["now_ts"],
            )
            relay.inject_event(ch)
            events: list[tuple[str, dict[str, Any]]] = []
            with Store(h["p"].db_path) as st2:
                rc2 = await cli._serve_all_bounties(
                    h["ns"](auto_enrol=False),
                    st2,
                    h["p"],
                    [relay.url],
                    True,
                    backend=h["backend"],
                    progress=lambda k, d: events.append((k, d)),
                    emit_json=True,
                )
            assert rc2 == 0
            out2 = json.loads(capsys.readouterr().out)
            assert out2["serving_bounties"] == [it["q"].bounty_id]
            assert digests == []
            assert (
                "recovery",
                {"registered": 1, "cached": 1, "waiting": 0, "failed": 0, "cache_write_errors": 0},
            ) in events
            resps = [e for e in relay.all_events() if e.kind == KIND_BOUNTY_RESPONSE]
            assert any(verify_response(r)["challenge_id"] == "44" * 16 for r in resps)

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_changed_file_is_rehashed_and_others_are_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    h = _make_cache_harness(tmp_path, monkeypatch, ("partial-hash",))
    it = h["items"][0]
    digests = _count_file_digests(monkeypatch)

    async def _run() -> None:
        with Store(h["p"].db_path) as st:
            st.upsert_bounty_event(it["ev_o"], it["q"].bounty_id)
            st.upsert_bounty_event(it["acc"], it["q"].bounty_id)
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st, h["p"], [], True, backend=h["backend"], emit_json=True
                )
                == 0
            )
        capsys.readouterr()
        assert len(digests) == len(it["body"]["files"])

        target = it["dir"] / "shard-1.safetensors"
        _replace_file_atomic(target, target.read_bytes())
        digests.clear()
        with Store(h["p"].db_path) as st2:
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st2, h["p"], [], True, backend=h["backend"], emit_json=True
                )
                == 0
            )
        out2 = json.loads(capsys.readouterr().out)
        assert out2["serving_bounties"] == [it["q"].bounty_id]
        assert len(digests) == 1 and digests[0].endswith("shard-1.safetensors")

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_wrong_content_same_size_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.bounty import manifest_digest

    h = _make_cache_harness(tmp_path, monkeypatch, ("corrupt-same-sz",))
    it = h["items"][0]
    m_dig = manifest_digest(it["body"])

    async def _run() -> None:
        with Store(h["p"].db_path) as st:
            st.upsert_bounty_event(it["ev_o"], it["q"].bounty_id)
            st.upsert_bounty_event(it["acc"], it["q"].bounty_id)
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st, h["p"], [], True, backend=h["backend"], emit_json=True
                )
                == 0
            )
            before_rows = st.get_bounty_verified_files(it["meta"].btmh, m_dig)
        capsys.readouterr()

        target = it["dir"] / "shard-1.safetensors"
        orig_bytes = target.read_bytes()
        _replace_file_atomic(target, bytes(b ^ 0xFF for b in orig_bytes))
        with Store(h["p"].db_path) as st2:
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st2, h["p"], [], True, backend=h["backend"], emit_json=True
                )
                == 0
            )
            after_rows = st2.get_bounty_verified_files(it["meta"].btmh, m_dig)
        out2 = json.loads(capsys.readouterr().out)
        assert out2["serving_bounties"] == []
        assert after_rows["shard-2.safetensors"] == before_rows["shard-2.safetensors"]

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_restart_warm_release_not_delayed_by_replaced_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    h = _make_cache_harness(tmp_path, monkeypatch, ("warm-a", "warm-b"))
    items = sorted(h["items"], key=lambda x: x["q"].bounty_id)
    cold, warm = items[0], items[1]
    assert cold["q"].bounty_id < warm["q"].bounty_id

    async def _run() -> None:
        with Store(h["p"].db_path) as st0:
            for it in (cold, warm):
                st0.upsert_bounty_event(it["ev_o"], it["q"].bounty_id)
                st0.upsert_bounty_event(it["acc"], it["q"].bounty_id)
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st0, h["p"], [], True, backend=h["backend"], emit_json=False
                )
                == 0
            )

        cold_target = cold["dir"] / "shard-1.safetensors"
        _replace_file_atomic(cold_target, cold_target.read_bytes())

        cold_started, cold_release = threading.Event(), threading.Event()
        orig_digest = hashlib.file_digest

        def _blocking_digest(fp: Any, alg: str, *a: Any, **kw: Any) -> Any:
            if Path(str(getattr(fp, "name", ""))) == cold_target:
                cold_started.set()
                cold_release.wait(timeout=10.0)
            return orig_digest(fp, alg, *a, **kw)

        monkeypatch.setattr(hashlib, "file_digest", _blocking_digest)
        events_seen: list[tuple[str, dict[str, Any]]] = []

        async with FakeRelay() as relay:
            warm_picks = pick_challenge_blocks(warm["meta"], warm["body"], nonce="55" * 32, k=4)
            warm_ch = build_challenge(
                h["v0_kp"],
                bounty_id=warm["q"].bounty_id,
                btmh=warm["meta"].btmh,
                challenge_id="55" * 16,
                epoch=0,
                seeder_pubkey=h["seeder_kp"].pubkey_hex,
                nonce="55" * 32,
                issued_at=h["now_ts"],
                deadline_at=h["now_ts"] + 120,
                picks=warm_picks,
                created_at=h["now_ts"],
            )
            cold_picks = pick_challenge_blocks(cold["meta"], cold["body"], nonce="66" * 32, k=4)
            cold_ch = build_challenge(
                h["v0_kp"],
                bounty_id=cold["q"].bounty_id,
                btmh=cold["meta"].btmh,
                challenge_id="66" * 16,
                epoch=0,
                seeder_pubkey=h["seeder_kp"].pubkey_hex,
                nonce="66" * 32,
                issued_at=h["now_ts"],
                deadline_at=h["now_ts"] + 120,
                picks=cold_picks,
                created_at=h["now_ts"] + 1,
            )
            with Store(h["p"].db_path) as st:
                task = asyncio.create_task(
                    cli._serve_all_bounties(
                        h["ns"](watch=True, max_seconds=0, enrol_interval=60.0),
                        st,
                        h["p"],
                        [relay.url],
                        True,
                        backend=h["backend"],
                        background_enroll=True,
                        progress=lambda k, d: events_seen.append((k, d)),
                        emit_json=False,
                    )
                )
                try:
                    for _ in range(100):
                        if cold_started.is_set():
                            break
                        await asyncio.sleep(0.05)
                    assert cold_started.is_set()

                    relay.inject_event(warm_ch)
                    for _ in range(100):
                        if any(
                            verify_response(r)["challenge_id"] == "55" * 16
                            for r in relay.all_events()
                            if r.kind == KIND_BOUNTY_RESPONSE
                        ):
                            break
                        await asyncio.sleep(0.05)
                    assert not cold_release.is_set()
                    assert any(
                        verify_response(r)["challenge_id"] == "55" * 16
                        for r in relay.all_events()
                        if r.kind == KIND_BOUNTY_RESPONSE
                    )
                    assert not any(k == "recovery" for k, _ in events_seen)

                    cold_release.set()
                    for _ in range(100):
                        if any(k == "recovery" for k, _ in events_seen):
                            break
                        await asyncio.sleep(0.05)
                    rec = [d for k, d in events_seen if k == "recovery"]
                    assert rec == [
                        {
                            "registered": 2,
                            "cached": 1,
                            "waiting": 0,
                            "failed": 0,
                            "cache_write_errors": 0,
                        }
                    ]

                    relay.inject_event(cold_ch)
                    for _ in range(100):
                        if any(
                            verify_response(r)["challenge_id"] == "66" * 16
                            for r in relay.all_events()
                            if r.kind == KIND_BOUNTY_RESPONSE
                        ):
                            break
                        await asyncio.sleep(0.05)
                    assert any(
                        verify_response(r)["challenge_id"] == "66" * 16
                        for r in relay.all_events()
                        if r.kind == KIND_BOUNTY_RESPONSE
                    )
                finally:
                    cold_release.set()
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_new_enrollment_uses_and_fills_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    h = _make_cache_harness(tmp_path, monkeypatch, ("two-bounties",))
    it = h["items"][0]
    q2 = build_donation_offer_draft(
        publisher_pubkey=h["pub_kp"].pubkey_hex,
        manifest_body=it["body"],
        manifest_event_id=it["ev_m"].id,
        sponsor_address=ANVIL_ACCOUNTS[0][1],
        chain_id=8453,
        token="USDC",
        amount_or_atomic="12.00",
        start_at=h["now_ts"] - 500,
        verifiers=h["offer_vs"],
        threshold=2,
    )
    ev_o2 = build_donation_offer_event(h["pub_kp"], q2, created_at=h["now_ts"] - 500)
    assert q2.bounty_id != it["q"].bounty_id
    digests = _count_file_digests(monkeypatch)

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(it["ev_o"])
            relay.inject_event(ev_o2)
            with Store(h["p"].db_path) as st:
                rc = await cli._serve_all_bounties(
                    h["ns"](auto_enrol=True),
                    st,
                    h["p"],
                    [relay.url],
                    True,
                    backend=h["backend"],
                    emit_json=True,
                )
            assert rc == 0
            out = json.loads(capsys.readouterr().out)
            assert set(out["serving_bounties"]) == {it["q"].bounty_id, q2.bounty_id}
            assert len(digests) == len(it["body"]["files"])

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_cache_errors_fall_back_to_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import sqlite3

    h = _make_cache_harness(tmp_path, monkeypatch, ("cache-err",))
    it = h["items"][0]
    digests = _count_file_digests(monkeypatch)

    async def _run() -> None:
        with Store(h["p"].db_path) as st:
            st.upsert_bounty_event(it["ev_o"], it["q"].bounty_id)
            st.upsert_bounty_event(it["acc"], it["q"].bounty_id)
            monkeypatch.setattr(
                st,
                "get_bounty_verified_files",
                lambda *_a: (_ for _ in ()).throw(sqlite3.OperationalError("locked")),
            )
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st, h["p"], [], True, backend=h["backend"], emit_json=True
                )
                == 0
            )
        out1 = json.loads(capsys.readouterr().out)
        assert out1["serving_bounties"] == [it["q"].bounty_id]
        assert len(digests) == len(it["body"]["files"])

        digests.clear()
        events: list[tuple[str, dict[str, Any]]] = []
        with Store(h["p"].db_path) as st2:
            st2._conn.execute("DELETE FROM bounty_verified_files")
            st2._conn.commit()
            monkeypatch.setattr(
                st2,
                "replace_bounty_verified_files",
                lambda *_a: (_ for _ in ()).throw(sqlite3.OperationalError("readonly")),
            )
            assert (
                await cli._serve_all_bounties(
                    h["ns"](),
                    st2,
                    h["p"],
                    [],
                    True,
                    backend=h["backend"],
                    progress=lambda k, d: events.append((k, d)),
                    emit_json=True,
                )
                == 0
            )
        out2 = json.loads(capsys.readouterr().out)
        assert out2["serving_bounties"] == [it["q"].bounty_id]
        assert len(digests) == len(it["body"]["files"])
        assert (
            "recovery",
            {"registered": 1, "cached": 0, "waiting": 0, "failed": 0, "cache_write_errors": 1},
        ) in events

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_manifest_digest_or_sha_change_misses_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.bounty import manifest_digest
    from shardbee.bounty.proof import file_stat_sig

    h = _make_cache_harness(tmp_path, monkeypatch, ("cache-miss",))
    it = h["items"][0]
    m_dig = manifest_digest(it["body"])
    digests = _count_file_digests(monkeypatch)
    real_rows = {
        mf["path"]: (mf["sha256"], file_stat_sig(it["dir"] / mf["path"]))
        for mf in it["body"]["files"]
    }

    async def _run() -> None:
        with Store(h["p"].db_path) as st:
            st.upsert_bounty_event(it["ev_o"], it["q"].bounty_id)
            st.upsert_bounty_event(it["acc"], it["q"].bounty_id)
            st.replace_bounty_verified_files(it["meta"].btmh, "0" * 64, real_rows)
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st, h["p"], [], True, backend=h["backend"], emit_json=True
                )
                == 0
            )
        capsys.readouterr()
        assert len(digests) == len(it["body"]["files"])

        digests.clear()
        tampered = dict(real_rows)
        sig0 = real_rows["shard-1.safetensors"][1]
        tampered["shard-1.safetensors"] = ("f" * 64, sig0)
        with Store(h["p"].db_path) as st2:
            st2.replace_bounty_verified_files(it["meta"].btmh, m_dig, tampered)
            assert (
                await cli._serve_all_bounties(
                    h["ns"](), st2, h["p"], [], True, backend=h["backend"], emit_json=True
                )
                == 0
            )
        capsys.readouterr()
        assert len(digests) == 1 and digests[0].endswith("shard-1.safetensors")

    asyncio.run(_run())


def test_bounty_verified_files_store_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "bvf.sqlite3"
    big_dev = (1 << 63) + 7
    big_ino = (1 << 63) + 12345
    row_a = (
        "a" * 64,
        (
            "/tmp/a.bin",
            big_dev,
            big_ino,
            1024,
            1_700_000_000_000_000_000,
            1_700_000_000_000_000_001,
        ),
    )
    row_b = ("b" * 64, ("/tmp/b.bin", 1, 2, 2048, 100, 200))
    row_c = ("c" * 64, ("/tmp/c.bin", 3, 4, 4096, 300, 400))

    with Store(db_path) as st:
        st.replace_bounty_verified_files("1" * 64, "2" * 64, {"a.bin": row_a, "b.bin": row_b})
        assert st.get_bounty_verified_files("1" * 64, "2" * 64) == {"a.bin": row_a, "b.bin": row_b}
        st.replace_bounty_verified_files("1" * 64, "2" * 64, {"c.bin": row_c})
        assert st.get_bounty_verified_files("1" * 64, "2" * 64) == {"c.bin": row_c}
        st._conn.execute("DROP TABLE bounty_verified_files")
        st._conn.commit()

    with Store(db_path) as st2:
        assert st2.get_bounty_verified_files("1" * 64, "2" * 64) == {}
        st2.replace_bounty_verified_files("1" * 64, "2" * 64, {"a.bin": row_a})
        assert st2.get_bounty_verified_files("1" * 64, "2" * 64) == {"a.bin": row_a}
        assert int(st2._conn.execute("PRAGMA user_version").fetchone()[0]) == 1


@pytest.mark.timeout(20)
def test_recovery_counts_ineligible_served_bounty_as_waiting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = _make_cache_harness(tmp_path, monkeypatch, ("rev-wait",))
    it = h["items"][0]
    eligible = [True]
    monkeypatch.setattr(h["backend"], "is_still_eligible", lambda _b: eligible[0])
    recs: list[dict[str, int]] = []

    def _on_prog(kind: str, data: dict[str, Any]) -> None:
        if kind == "recovery":
            recs.append(dict(data))
            if data["registered"] == 1:
                eligible[0] = False

    async def _run() -> None:
        with Store(h["p"].db_path) as st:
            st.upsert_bounty_event(it["ev_o"], it["q"].bounty_id)
            st.upsert_bounty_event(it["acc"], it["q"].bounty_id)
            assert (
                await cli._serve_all_bounties(
                    h["ns"](watch=True, max_seconds=1.6, enrol_interval=1.0),
                    st,
                    h["p"],
                    [],
                    True,
                    backend=h["backend"],
                    progress=_on_prog,
                    emit_json=False,
                )
                == 0
            )

    asyncio.run(_run())
    assert len(recs) == 2
    assert recs[0]["registered"] == 1 and recs[0]["waiting"] == 0
    assert recs[1]["registered"] == 0 and recs[1]["waiting"] == 1
