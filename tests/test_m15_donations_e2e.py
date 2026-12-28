"""M15 Step 9 End-to-End Acceptance Tests (offline/loopback only).

Proves the complete website donation, managed CLI bounty, 2-of-3 public verifier (1 stopped mid-run),
auto-enrolled seeder claiming, and post-deadline donor reclaim flows across:
- Anvil chain 8453 (Base USDC, canonical ShardBeeEscrow via CREATE2)
- Anvil chain 137 (Polygon USDT via MockVoidERC20 with pre-existing non-zero allowance reset-to-zero)
- Real Node driving src/shardbee/catalog/static/donate.js against live loopback CatalogServer + Anvil
- Real DonationPublisher, 3 PublicVerifierServices, shardbee bounty serve --all --auto-enroll,
  shardbee bounty claim, and shardbee bounty create (managed default).
"""

from __future__ import annotations

import asyncio
import io
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web

from shardbee import cli, evm
from shardbee.bounty.donate_recipe import parse_public_verifiers_spec
from shardbee.bounty.events import verify_bounty_offer
from shardbee.bounty.probe import ProbeResult
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.constants import (
    DONATION_PUBLISHER_ENV,
    KIND_BOUNTY_OFFER,
    PUBLIC_VERIFIERS_ENV,
    get_paths,
)
from shardbee.donations.common import RelayPublishPacer
from shardbee.donations.publisher import DonationPublisher, PublisherConfig
from shardbee.donations.verifier import PublicVerifierService, VerifierConfig
from shardbee.nostr.keys import KeyPair, encode_nsec
from shardbee.nostr.relay import RelayPool
from shardbee.payments import escrow
from shardbee.store import Store
from tests.fakes.relay import FakeRelay
from tests.test_bounty_serve_all import _make_seeded_release, _start_stub_daemon_control
from tests.test_donation_verifier import CREATE2_PROXY_RUNTIME
from tests.test_escrow_anvil_e2e import (
    ANVIL_ACCOUNTS,
    SEL_MINT,
    _load_artifact_bytecode,
    _start_anvil,
    _wait_for_anvil,
)

# Inline Node driver that loads real src/shardbee/catalog/static/donate.js and bridges
# EIP-1193 calls directly to local Anvil JSON-RPC + loopback CatalogServer HTTP API.
_NODE_DONATE_DRIVER = r"""
const donate = require(process.env.DONATE_JS_PATH);
const claim = process.env.CLAIM_JS_PATH ? require(process.env.CLAIM_JS_PATH) : null;

const cfg = JSON.parse(process.env.DRIVER_CONFIG);

async function rpcCall(method, params = []) {
  const res = await fetch(cfg.rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = await res.json();
  if (body.error) {
    const err = new Error(body.error.message || "RPC error");
    err.code = body.error.code;
    err.data = body.error.data;
    throw err;
  }
  return body.result;
}

const sentTxs = [];
const stateLog = [];

const provider = {
  async request({ method, params = [] }) {
    if (method === "eth_requestAccounts" || method === "eth_accounts") {
      return [cfg.account];
    }
    if (method === "eth_chainId") {
      return await rpcCall("eth_chainId", []);
    }
    if (method === "wallet_switchEthereumChain") {
      const cur = await rpcCall("eth_chainId", []);
      if (parseInt(cur, 16) !== parseInt(params[0].chainId, 16)) {
        throw new Error("Unexpected chain switch in test driver");
      }
      return null;
    }
    if (method === "eth_sendTransaction") {
      const tx = params[0];
      sentTxs.push({ to: tx.to, data: tx.data, value: tx.value });
      // Optional strict USDT non-zero -> non-zero approve guard on Polygon USDT
      if (
        cfg.enforceStrictUsdtApprove &&
        tx.to.toLowerCase() === cfg.strictTokenAddress.toLowerCase() &&
        tx.data.slice(0, 10).toLowerCase() === donate.SEL_ERC20_APPROVE
      ) {
        const nextAmt = BigInt("0x" + tx.data.slice(74, 138));
        const curHex = await rpcCall("eth_call", [
          {
            to: tx.to,
            data: donate.encodeAllowance(cfg.account, donate.CANONICAL_ESCROW_CONTRACT),
          },
          "latest",
        ]);
        const curAllow = donate.decodeUint256(curHex);
        if (curAllow > 0n && nextAmt > 0n) {
          throw new Error("Strict USDT: cannot approve non-zero while allowance is non-zero");
        }
      }
      const txHash = await rpcCall("eth_sendTransaction", [
        { from: tx.from, to: tx.to, data: tx.data, value: tx.value || "0x0" },
      ]);
      // Wait for Anvil receipt so subsequent reads see mined state immediately
      for (let i = 0; i < 40; i += 1) {
        const rcpt = await rpcCall("eth_getTransactionReceipt", [txHash]);
        if (rcpt) {
          if (parseInt(rcpt.status, 16) !== 1) {
            throw new Error("Transaction reverted on Anvil: " + txHash);
          }
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      return txHash;
    }
    return await rpcCall(method, params);
  },
};

const memMap = new Map();
const storage = {
  getItem: (k) => (memMap.has(k) ? memMap.get(k) : null),
  setItem: (k, v) => memMap.set(k, String(v)),
};

const engine = donate.createDonationEngine({
  pinnedVerifiers: cfg.pinnedVerifiers,
  storage,
  pollIntervalMs: 50,
  pollTimeoutMs: 15000,
  catalogPollTimeoutMs: 5000,
  fetchFn: async (path, init) => {
    return await fetch(cfg.catalogUrl + path, init);
  },
});

(async () => {
  if (cfg.action === "donate") {
    const res = await engine.executeDonation({
      provider,
      npub: cfg.npub,
      repo: cfg.repo,
      rev: cfg.rev,
      chainId: cfg.chainId,
      token: cfg.token,
      amount: cfg.amount,
      custom: cfg.custom || undefined,
      awaitCatalog: Boolean(cfg.awaitCatalog),
      onState: (st) => stateLog.push(st),
    });
    console.log(
      JSON.stringify({
        ok: true,
        quote: res.quote,
        receipt: res.receipt,
        states: stateLog,
        sentTxs,
        savedReceipts: engine.loadReceipts(),
      })
    );
  } else if (cfg.action === "inspect_reclaim") {
    const info = await engine.inspectReclaim({
      provider,
      chainId: cfg.chainId,
      bountyIdBytes32: cfg.bountyIdBytes32,
      txHash: cfg.txHash,
    });
    console.log(
      JSON.stringify({
        ok: true,
        bountyIdBytes32: info.bountyIdBytes32,
        canReclaim: info.canReclaim,
        isSponsor: info.isSponsor,
        pastDeadline: info.pastDeadline,
        remainingAtomic: info.onChain.remaining.toString(),
        remainingFormatted: info.remainingFormatted,
        status: info.status,
      })
    );
  } else if (cfg.action === "reclaim") {
    const res = await engine.executeReclaim({
      provider,
      chainId: cfg.chainId,
      bountyIdBytes32: cfg.bountyIdBytes32,
      txHash: cfg.txHash,
      onState: (st) => stateLog.push(st),
    });
    console.log(
      JSON.stringify({
        ok: true,
        bountyIdBytes32: res.bountyIdBytes32,
        status: res.status,
        txHash: res.txHash,
        afterRemainingAtomic: res.after.remaining.toString(),
        states: stateLog,
      })
    );
  } else if (cfg.action === "claim") {
    if (!claim) throw new Error("CLAIM_JS_PATH not configured");
    const claimEngine = claim.createClaimEngine({
      pollIntervalMs: 50,
      pollTimeoutMs: 15000,
      fetchFn: async (path, init) => await fetch(cfg.catalogUrl + path, init),
    });
    const data = await claimEngine.fetchClaims(cfg.seeder);
    const raw = (data.items || []).find((it) => it.bounty_id === cfg.bountyId);
    if (!raw) throw new Error("Bounty not found in claims API: " + cfg.bountyId);
    const row = claim.parseClaimRow(raw, cfg.seeder);
    const res = await claimEngine.runClaim({
      provider,
      account: cfg.account,
      row,
      onState: (st) => stateLog.push(st),
    });
    console.log(
      JSON.stringify({
        ok: true,
        status: res.status,
        txHash: res.txHash || null,
        claimedAtomic:
          res.claimed !== undefined
            ? res.claimed.toString()
            : res.chainState && res.chainState.claimed !== undefined
              ? res.chainState.claimed.toString()
              : null,
        sentTxs,
        states: stateLog,
      })
    );
  } else {
    throw new Error("Unknown action: " + cfg.action);
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""


def _run_node_driver(cfg: dict[str, Any]) -> dict[str, Any]:
    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")
    donate_js = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "donate.js"
    )
    claim_js = donate_js.with_name("claim.js")
    assert donate_js.is_file() and claim_js.is_file()
    proc = subprocess.run(
        [node, "-e", _NODE_DONATE_DRIVER],
        env={
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "DONATE_JS_PATH": str(donate_js),
            "CLAIM_JS_PATH": str(claim_js),
            "DRIVER_CONFIG": json.dumps(cfg),
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"node failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    return json.loads(proc.stdout.strip().splitlines()[-1])


async def _deploy_canonical_escrow_and_token(
    rpc: escrow.EvmRpcClient,
    *,
    chain_id: int,
    deployer_pk: str | bytes,
    deployer_addr: str,
    token_address: str,
    token_artifact: str,
    mint_to: str,
    mint_amount: int,
) -> None:
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    _, tok_deployed = _load_artifact_bytecode(token_artifact)
    canonical = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    if not await rpc.eth_get_code(evm.CREATE2_PROXY):
        await rpc.call("anvil_setCode", [evm.CREATE2_PROXY, CREATE2_PROXY_RUNTIME])
    if await rpc.eth_get_code(canonical) != escrow_deployed:
        nonce = await rpc.eth_get_transaction_count(deployer_addr, "pending")
        raw_deploy, _ = escrow.sign_eip1559_tx(
            privkey=deployer_pk,
            chain_id=chain_id,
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
        assert await rpc.eth_get_code(canonical) == escrow_deployed

    await rpc.call("anvil_setCode", [token_address, "0x" + tok_deployed.hex()])
    # Set decimals slot = 6 (slot 2 in MockERC20, slot 0 in MockVoidERC20)
    dec_slot = 0 if "MockVoidERC20" in token_artifact else 2
    await rpc.call(
        "anvil_setStorageAt",
        [
            token_address,
            "0x" + dec_slot.to_bytes(32, "big").hex(),
            "0x" + (6).to_bytes(32, "big").hex(),
        ],
    )
    await escrow.submit_escrow_tx(
        rpc,
        privkey=deployer_pk,
        expected_chain_id=chain_id,
        contract=token_address,
        calldata=SEL_MINT + evm.encode_address(mint_to) + evm.encode_uint256(mint_amount),
        wait=True,
        expected_runtime_code_hash=None,
        expected_contract_address=None,
    )


async def _erc20_balance(rpc: escrow.EvmRpcClient, token: str, owner: str) -> int:
    raw = await rpc.eth_call(token, evm.encode_erc20_balance_of(owner))
    return int.from_bytes(raw[:32], "big")


async def _ok_block_probe(**kwargs: Any) -> ProbeResult:
    return ProbeResult(
        ok=True,
        peer_id=kwargs["expected_peer_id"],
        block_bytes=kwargs["expected_block"],
        elapsed_s=0.01,
        reason="ok",
    )


async def _ok_reach_probe(**kwargs: Any) -> ProbeResult:
    return ProbeResult(
        ok=True,
        peer_id=kwargs["expected_peer_id"],
        block_bytes=b"",
        elapsed_s=0.01,
        reason="ok",
    )


@pytest.mark.timeout(240)
def test_m15_full_acceptance_base_usdc_polygon_usdt_and_managed_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 9 acceptance:
    1) Base 8453 USDC: Node drives real donate.js -> approve + createBounty -> publisher reconstructs &
       publishes -> catalog syncs -> auto-enrolled seeder serves -> 3 verifiers (1 stopped mid-run)
       issue 2-of-3 vouchers -> seeder claims (USDC balance up) -> time warp -> donor reclaims via donate.js.
    2) Polygon 137 USDT (MockVoidERC20): pre-existing non-zero allowance -> real donate.js runs
       approve(0) -> approve(amount) -> createBounty -> publisher reconstructs & publishes.
    3) Managed CLI `bounty create` (zero local Nostr key) -> submit printed calldata on Base 8453 ->
       publisher reconstructs & publishes the exact predicted bounty_id / bounty_id_bytes32.
    """
    pub_kp = KeyPair.from_hex("61" * 32)
    model_kp = KeyPair.from_hex("62" * 32)
    seeder_kp = KeyPair.from_hex("63" * 32)

    donor_pk, donor_addr = ANVIL_ACCOUNTS[0]
    seeder_pk, seeder_evm = ANVIL_ACCOUNTS[4]
    cli_donor_pk, cli_donor_addr = ANVIL_ACCOUNTS[5]

    raw_vs = [
        (ANVIL_ACCOUNTS[1][0], ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("c1" * 32)),
        (ANVIL_ACCOUNTS[2][0], ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("c2" * 32)),
        (ANVIL_ACCOUNTS[3][0], ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("c3" * 32)),
    ]
    raw_vs.sort(key=lambda item: int(item[1], 16))
    v_specs = parse_public_verifiers_spec(
        [{"address": addr, "npub": kp.npub} for _, addr, kp in raw_vs]
    )
    pinned_v_addrs = [v.address.lower() for v in v_specs]

    monkeypatch.setenv(
        PUBLIC_VERIFIERS_ENV,
        json.dumps([{"address": v.address, "npub": v.npub} for v in v_specs]),
    )
    monkeypatch.setenv(DONATION_PUBLISHER_ENV, pub_kp.npub)
    monkeypatch.setenv("TEST_SEEDER_CLAIM_PK", seeder_pk)
    monkeypatch.setattr(cli, "probe_bt_reachable", _ok_reach_probe)

    base_usdc = evm.EVM_ESCROW_CHAINS[8453].tokens["USDC"].address
    poly_usdt = evm.EVM_ESCROW_CHAINS[137].tokens["USDT"].address
    canonical_contract = evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    data_dir, ev_m, m_body, tor_bytes, _meta = _make_seeded_release(
        tmp_path / "models", model_kp, repo="org/m15-e2e-model", seed_tag="e2e-model"
    )
    btmh = m_body["torrents"][0]["btmh"]

    # Prepare seeder home with full model seeded + stub daemon control endpoint
    seeder_home = tmp_path / "seeder_home"
    sp = get_paths(seeder_home)
    sp.ensure_dirs()
    sp.key_file.write_text(encode_nsec(seeder_kp.seckey.hex()) + "\n", encoding="utf-8")
    with Store(sp.db_path) as sst:
        sst.upsert_manifest(ev_m, m_body, torrent_verified=True)
        tor_path = sp.torrents_dir / f"{btmh}.torrent"
        tor_path.write_bytes(tor_bytes)
        sst.upsert_seeding_entry(
            btmh=btmh,
            pubkey=ev_m.pubkey,
            repo=m_body["repo"],
            revision=m_body["revision"],
            save_path=str(data_dir),
            size_bytes=sum(f["size"] for f in m_body["files"]),
            read_only=False,
            torrent_sha=m_body["torrent_file"]["sha256"],
        )
    daemon_enrol_calls: list[dict[str, Any]] = []
    stub_daemon = _start_stub_daemon_control(sp, daemon_enrol_calls)

    # Start TWO local Anvil instances: Base (8453) and Polygon (137), strictly offline (no --fork-url)
    proc_base, rpc_base_url = _start_anvil(chain_id=8453)
    proc_poly, rpc_poly_url = _start_anvil(chain_id=137)
    try:

        async def _run_all() -> None:
            rpc_base = escrow.EvmRpcClient(rpc_base_url, allow_loopback=True, timeout=15.0)
            rpc_poly = escrow.EvmRpcClient(rpc_poly_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc_base, proc_base, expected_chain_id=8453)
            await _wait_for_anvil(rpc_poly, proc_poly, expected_chain_id=137)

            # Deploy canonical ShardBeeEscrow + canonical tokens on both Anvil chains
            await _deploy_canonical_escrow_and_token(
                rpc_base,
                chain_id=8453,
                deployer_pk=donor_pk,
                deployer_addr=donor_addr,
                token_address=base_usdc,
                token_artifact="MockTokens.sol/MockERC20.json",
                mint_to=donor_addr,
                mint_amount=100_000_000,  # $100 USDC
            )
            # Also mint Base USDC to CLI donor
            await escrow.submit_escrow_tx(
                rpc_base,
                privkey=donor_pk,
                expected_chain_id=8453,
                contract=base_usdc,
                calldata=SEL_MINT
                + evm.encode_address(cli_donor_addr)
                + evm.encode_uint256(50_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )
            await _deploy_canonical_escrow_and_token(
                rpc_poly,
                chain_id=137,
                deployer_pk=donor_pk,
                deployer_addr=donor_addr,
                token_address=poly_usdt,
                token_artifact="MockTokens.sol/MockVoidERC20.json",
                mint_to=donor_addr,
                mint_amount=100_000_000,  # $100 USDT
            )
            # Pre-set a non-zero insufficient allowance (1_000_000 = $1) on Polygon USDT to trigger reset-to-0!
            await escrow.submit_escrow_tx(
                rpc_poly,
                privkey=donor_pk,
                expected_chain_id=137,
                contract=poly_usdt,
                calldata=evm.encode_erc20_approve(canonical_contract, 1_000_000),
                wait=True,
                expected_runtime_code_hash=None,
                expected_contract_address=None,
            )

            # Start loopback FakeRelay and publish model manifest
            relay = FakeRelay()
            await relay.start()
            async with RelayPool([relay.url], allow_loopback=True) as rp:
                await rp.publish(ev_m)

            # Start live loopback CatalogServer on an ephemeral TCP port so Node fetch() hits it directly!
            cat_srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=":memory:",
                    relays=(relay.url,),
                    allow_loopback=True,
                    donation_publisher=pub_kp.npub,
                    public_verifiers=v_specs,
                    scrape_enabled=False,
                ),
                start_sync_loop=False,
            )
            await cat_srv.indexer.sync_once()
            app = cat_srv.build_app()
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            cat_port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            catalog_url = f"http://127.0.0.1:{cat_port}"

            # Configure Publisher watching BOTH Base 8453 and Polygon 137!
            pub_cfg = PublisherConfig(
                state_dir=tmp_path / "pub_state",
                relays=(relay.url,),
                rpc_urls={8453: rpc_base_url, 137: rpc_poly_url},
                confirmations={8453: 0, 137: 0},
                allow_loopback=True,
                public_verifiers=v_specs,
                start_blocks={8453: 0, 137: 0},
                publish_pace_s=0.0,
            )
            publisher = DonationPublisher(
                pub_kp,
                pub_cfg,
                pacer=RelayPublishPacer(min_interval_s=0.0),
            )

            # Configure 3 Public Verifier services (each own Nostr key + own EVM key + own SQLite state!)
            sim_now = [int(time.time())]
            verifiers: list[PublicVerifierService] = []
            for idx, (v_evm_pk, _v_addr, v_kp) in enumerate(raw_vs):
                v_cfg = VerifierConfig(
                    state_dir=tmp_path / f"verifier_{idx}",
                    relays=(relay.url,),
                    rpc_urls={8453: rpc_base_url, 137: rpc_poly_url},
                    allow_loopback=True,
                    jitter_enabled=False,
                    publish_pace_s=0.0,
                    response_poll_interval_s=0.05,
                )
                verifiers.append(
                    PublicVerifierService(
                        v_kp,
                        v_evm_pk,
                        v_cfg,
                        clock=lambda: sim_now[0],
                        pacer=RelayPublishPacer(min_interval_s=0.0),
                        probe_fn=_ok_block_probe,
                    )
                )

            try:
                # =====================================================================
                # PART 1: Base 8453 USDC website donation driven by real Node donate.js
                # =====================================================================
                donor_bal_before = await _erc20_balance(rpc_base, base_usdc, donor_addr)
                node_res = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "donate",
                        "rpcUrl": rpc_base_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "pinnedVerifiers": pinned_v_addrs,
                        "npub": model_kp.npub,
                        "repo": m_body["repo"],
                        "rev": m_body["revision"],
                        "chainId": 8453,
                        "token": "USDC",
                        "amount": "10",
                        "awaitCatalog": False,
                    },
                )
                assert node_res["ok"] is True
                quote_base = node_res["quote"]
                bounty_id = quote_base["bounty_id"]
                bid32 = quote_base["bounty_id_bytes32"]
                create_tx_hash = node_res["receipt"]["tx_hash"]
                assert len(node_res["sentTxs"]) == 2  # approve + createBounty
                assert node_res["savedReceipts"][0]["bounty_id_bytes32"] == bid32
                assert await _erc20_balance(rpc_base, base_usdc, donor_addr) == (
                    donor_bal_before - 10_000_000
                )

                # Publisher reconstructs from Base 8453 logs and publishes Kind 33005 offer!
                pub_stats = await publisher.run_once(
                    now=quote_base["start_at"] + 5, reconcile_slots=False
                )
                assert pub_stats["chains"][8453]["counts"]["published"] == 1, pub_stats
                assert pub_stats["chains"][8453]["counts"].get("pending_unmatched", 0) == 0, (
                    pub_stats
                )

                # Catalog syncs from relay -> verifies per-revision donation summary & 2-of-3 badge!
                await cat_srv.indexer.sync_once()
                detail = cat_srv.indexer.get_model_detail(model_kp.pubkey_hex, m_body["repo"])
                assert detail is not None
                don = detail["donations"]
                assert don["enabled"] is True
                assert don["distinct_donors"] == 1
                assert len(don["groups"]) == 1
                assert don["groups"][0]["chain_id"] == 8453
                assert don["groups"][0]["active_pool"] == "10.00"
                assert don["verifier_badge"] == "Verified by ShardBee public verifiers (2 of 3)"
                b_detail = cat_srv.indexer.get_bounty_detail(bounty_id)
                assert b_detail is not None
                assert b_detail["escrow"]["public_verifier"] is True
                assert b_detail["escrow"]["sponsor_address"].lower() == donor_addr.lower()

                # Seeder runs `shardbee bounty serve --all --auto-enroll` -> enrolls in verified-funded donation!
                def _run_seeder_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
                    buf = io.StringIO()
                    with pytest.MonkeyPatch.context() as mp:
                        mp.setattr("sys.stdout", buf)
                        rc = cli.main(argv)
                    return rc, json.loads(buf.getvalue())

                rc_enrol, out_enrol = await asyncio.to_thread(
                    _run_seeder_cli,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--endpoint",
                        "127.0.0.1:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        f"base={rpc_base_url}",
                        "--now",
                        str(quote_base["start_at"] + 15),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_enrol == 0, out_enrol
                assert bounty_id in out_enrol["serving_bounties"], out_enrol
                assert len(daemon_enrol_calls) == 1

                # Publisher assigns Slot #0 (assign-slots-only reconciliation)
                slot_reports = await publisher.reconcile_live_slots(now=quote_base["start_at"] + 20)
                assert any(
                    r.get("bounty_id") == bounty_id and len(r.get("slots_published") or []) >= 1
                    for r in slot_reports
                ), slot_reports

                # Run real `shardbee bounty serve --all` in background while 3 verifiers challenge!
                stop_seeder = asyncio.Event()

                async def _seeder_watch_loop() -> None:
                    while not stop_seeder.is_set():
                        await asyncio.to_thread(
                            _run_seeder_cli,
                            [
                                "--home",
                                str(seeder_home),
                                "bounty",
                                "serve",
                                "--all",
                                "--now",
                                str(sim_now[0]),
                                "--relay",
                                relay.url,
                                "--allow-loopback",
                            ],
                        )
                        try:
                            await asyncio.wait_for(stop_seeder.wait(), timeout=0.08)
                        except TimeoutError:
                            pass

                sim_now[0] = quote_base["start_at"] + 30
                seeder_task = asyncio.create_task(_seeder_watch_loop())
                try:
                    # Epoch 0: ALL 3 verifiers participate (V0, V1, V2) -> THEN STOP V2 mid-run!
                    # X1: V0 runs first -> pass record only; V1 runs -> agreed 1x voucher; V2 runs -> participates & signs 1x; V0 converges -> 1x.
                    r0_v0 = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                    r0_v1 = await verifiers[1].run_once(now=sim_now[0], ignore_jitter=True)
                    r0_v2 = await verifiers[2].run_once(now=sim_now[0], ignore_jitter=True)
                    r0_v0c = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                    assert any(
                        b["bounty_id"] == bounty_id and len(b.get("passes_published") or []) == 1
                        for b in r0_v0["bounties"]
                    ), r0_v0
                    assert any(
                        b["bounty_id"] == bounty_id and len(b.get("vouchers_published") or []) == 1
                        for b in r0_v1["bounties"]
                    ), r0_v1
                    assert any(
                        b["bounty_id"] == bounty_id and len(b.get("vouchers_published") or []) == 1
                        for b in r0_v2["bounties"]
                    ), r0_v2
                    assert any(
                        b["bounty_id"] == bounty_id and len(b.get("vouchers_published") or []) == 1
                        for b in r0_v0c["bounties"]
                    ), r0_v0c
                    # V2 participated in Epoch 0 and is now STOPPED mid-run before Epoch 1!
                    verifiers[2].close()

                    # Epoch 1 with Verifier #2 STOPPED -> 2-of-3 (V0 + V1) continues issuing agreed vouchers!
                    sim_now[0] = quote_base["start_at"] + quote_base["epoch_length_s"] + 30
                    r1_v0 = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                    r1_v1 = await verifiers[1].run_once(now=sim_now[0], ignore_jitter=True)
                    r1_v0c = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                    assert any(
                        b["bounty_id"] == bounty_id and len(b.get("passes_published") or []) == 1
                        for b in r1_v0["bounties"]
                    ), r1_v0
                    assert any(
                        b["bounty_id"] == bounty_id and len(b.get("vouchers_published") or []) == 1
                        for b in r1_v1["bounties"]
                    ), r1_v1
                    assert any(
                        b["bounty_id"] == bounty_id and len(b.get("vouchers_published") or []) == 1
                        for b in r1_v0c["bounties"]
                    ), r1_v0c
                finally:
                    stop_seeder.set()
                    await seeder_task

                # Seeder runs real `shardbee bounty claim` -> on-chain USDC balance increases!
                seeder_bal_before = await _erc20_balance(rpc_base, base_usdc, seeder_evm)
                rc_claim, out_claim = await asyncio.to_thread(
                    _run_seeder_cli,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "claim",
                        bounty_id,
                        "--rpc-url",
                        rpc_base_url,
                        "--private-key-env",
                        "TEST_SEEDER_CLAIM_PK",
                        "--wait",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_claim == 0, out_claim
                seeder_bal_after = await _erc20_balance(rpc_base, base_usdc, seeder_evm)
                per_epoch_atomic = 10_000_000 // (
                    2 * 50
                )  # $10 / (2 slots * 50 epochs) = $0.10 = 100_000
                expected_claimed = 2 * per_epoch_atomic
                assert seeder_bal_after - seeder_bal_before == expected_claimed

                # Inspect reclaim via real Node donate.js BEFORE deadline -> disabled
                pre_reclaim = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "inspect_reclaim",
                        "rpcUrl": rpc_base_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "pinnedVerifiers": pinned_v_addrs,
                        "chainId": 8453,
                        "bountyIdBytes32": bid32,
                    },
                )
                assert pre_reclaim["canReclaim"] is False
                assert int(pre_reclaim["remainingAtomic"]) == 10_000_000 - expected_claimed

                # Warp Anvil 8453 strictly past claim_deadline!
                latest_blk = await rpc_base.call("eth_getBlockByNumber", ["latest", False])
                cur_ts = int(latest_blk["timestamp"], 16)
                warp_delta = max(1, int(quote_base["claim_deadline"]) + 10 - cur_ts)
                await rpc_base.call("evm_increaseTime", [warp_delta])
                await rpc_base.call("evm_mine", [])

                # Donor reclaims unspent funds via REAL Node donate.js using creation txHash recovery!
                donor_bal_pre_reclaim = await _erc20_balance(rpc_base, base_usdc, donor_addr)
                rec_res = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "reclaim",
                        "rpcUrl": rpc_base_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "pinnedVerifiers": pinned_v_addrs,
                        "chainId": 8453,
                        "txHash": create_tx_hash,
                    },
                )
                assert rec_res["ok"] is True
                assert rec_res["status"] == "reclaimed"
                assert rec_res["bountyIdBytes32"] == bid32
                assert rec_res["afterRemainingAtomic"] == "0"
                donor_bal_post_reclaim = await _erc20_balance(rpc_base, base_usdc, donor_addr)
                assert donor_bal_post_reclaim - donor_bal_pre_reclaim == (
                    10_000_000 - expected_claimed
                )

                # =====================================================================
                # PART 2: Polygon 137 USDT (MockVoidERC20) with non-zero allowance reset
                # =====================================================================
                poly_res = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "donate",
                        "rpcUrl": rpc_poly_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "pinnedVerifiers": pinned_v_addrs,
                        "npub": model_kp.npub,
                        "repo": m_body["repo"],
                        "rev": m_body["revision"],
                        "chainId": 137,
                        "token": "USDT",
                        "amount": "10",
                        "awaitCatalog": False,
                        "enforceStrictUsdtApprove": True,
                        "strictTokenAddress": poly_usdt,
                    },
                )
                assert poly_res["ok"] is True
                # MUST have executed 3 txs: approve(0) -> approve(10_000_000) -> createBounty!
                assert len(poly_res["sentTxs"]) == 3
                assert int(poly_res["sentTxs"][0]["data"][74:138], 16) == 0
                assert int(poly_res["sentTxs"][1]["data"][74:138], 16) == 10_000_000
                assert "approval_reset_pending" in poly_res["states"]
                assert "approval_pending" in poly_res["states"]

                # Publisher reconstructs Polygon 137 USDT donation and publishes Kind 33005 offer!
                pub_poly_stats = await publisher.run_once(
                    now=poly_res["quote"]["start_at"] + 5, reconcile_slots=False
                )
                assert pub_poly_stats["chains"][137]["counts"]["published"] == 1, pub_poly_stats
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    poly_evs = await rp.query(
                        [{"kinds": [KIND_BOUNTY_OFFER], "#d": [poly_res["quote"]["bounty_id"]]}]
                    )
                    assert len(poly_evs) == 1
                    poly_off = verify_bounty_offer(poly_evs[0], expected_pubkey=pub_kp.pubkey_hex)
                    assert poly_off["chain_asset"] == "polygon/usdt"

                # =====================================================================
                # PART 2b: Custom Polygon 137 USDT donation ($10, 3 seeders, 14 days)
                #          via real Node donate.js -> publisher -> catalog -> claim -> reclaim
                # =====================================================================
                custom_res = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "donate",
                        "rpcUrl": rpc_poly_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "pinnedVerifiers": pinned_v_addrs,
                        "npub": model_kp.npub,
                        "repo": m_body["repo"],
                        "rev": m_body["revision"],
                        "chainId": 137,
                        "token": "USDT",
                        "amount": "10",
                        "custom": {"slots": 3, "days": 14},
                        "awaitCatalog": False,
                        "enforceStrictUsdtApprove": True,
                        "strictTokenAddress": poly_usdt,
                    },
                )
                assert custom_res["ok"] is True
                # Part 2 consumed its allowance -> expect 2 txs: approve(10_000_000) -> createBounty
                assert len(custom_res["sentTxs"]) == 2
                custom_quote = custom_res["quote"]
                custom_bid = custom_quote["bounty_id"]
                custom_bid32 = custom_quote["bounty_id_bytes32"]

                pub_custom_stats = await publisher.run_once(
                    now=custom_quote["start_at"] + 5, reconcile_slots=False
                )
                assert pub_custom_stats["chains"][137]["counts"]["published"] == 1, pub_custom_stats
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    custom_evs = await rp.query(
                        [{"kinds": [KIND_BOUNTY_OFFER], "#d": [custom_bid]}]
                    )
                    assert len(custom_evs) == 1
                    custom_off = verify_bounty_offer(
                        custom_evs[0], expected_pubkey=pub_kp.pubkey_hex
                    )
                    assert custom_off["chain_asset"] == "polygon/usdt"
                    assert custom_off["max_slots"] == 3
                    assert custom_off["amount_per_epoch"] == "0.119047"
                    assert int(custom_off["end_at"]) - int(custom_off["start_at"]) == 28 * 43200

                await cat_srv.indexer.sync_once()
                custom_cat = cat_srv.indexer.get_bounty_detail(custom_bid)
                assert custom_cat is not None
                assert custom_cat["max_slots"] == 3
                assert custom_cat["amount_per_epoch"] == "0.119047"
                assert int(custom_cat["end_at"]) - int(custom_cat["start_at"]) == 28 * 43200

                # =====================================================================
                # PART 3: Managed CLI `bounty create` (zero local Nostr key) -> Anvil 8453
                #         -> Publisher reconstructs exact predicted bounty_id!
                # =====================================================================
                # Note: Base Anvil's timestamp was warped forward in Part 1, so set wall_now accordingly
                # via a fresh start_at or query Base latest timestamp for managed CLI!
                # Wait: managed CLI uses wall clock `time.time()`, so let's test managed CLI on Polygon 137
                # (whose Anvil clock was NOT warped!) OR warp check: Polygon 137 clock is live wall-clock!
                await escrow.submit_escrow_tx(
                    rpc_poly,
                    privkey=donor_pk,
                    expected_chain_id=137,
                    contract=poly_usdt,
                    calldata=SEL_MINT
                    + evm.encode_address(cli_donor_addr)
                    + evm.encode_uint256(50_000_000),
                    wait=True,
                    expected_runtime_code_hash=None,
                    expected_contract_address=None,
                )
                keyless_home = tmp_path / "keyless_cli_home"
                kp_paths = get_paths(keyless_home)
                kp_paths.ensure_dirs()
                assert not kp_paths.key_file.exists()  # Prove zero local Nostr key!
                with Store(kp_paths.db_path) as kst:
                    kst.upsert_manifest(ev_m, m_body, torrent_verified=True)

                rc_cli, out_cli = await asyncio.to_thread(
                    _run_seeder_cli,
                    [
                        "--home",
                        str(keyless_home),
                        "bounty",
                        "create",
                        f"{model_kp.npub}/{m_body['repo']}",
                        "--revision",
                        m_body["revision"],
                        "--budget",
                        "10",
                        "--chain",
                        "polygon",
                        "--asset",
                        "usdt",
                        "--sponsor-address",
                        cli_donor_addr,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_cli == 0, out_cli
                assert out_cli["managed"] is True
                assert not kp_paths.key_file.exists()  # Still zero local Nostr key!
                assert out_cli["publisher_npub"] == pub_kp.npub
                cli_bid = out_cli["bounty_id"]
                cli_bid32 = out_cli["bounty_id_bytes32"]

                # Submit the CLI-printed approve + createBounty calldata on Anvil 137!
                await escrow.submit_escrow_tx(
                    rpc_poly,
                    privkey=cli_donor_pk,
                    expected_chain_id=137,
                    contract=out_cli["funding"]["token"],
                    calldata=bytes.fromhex(out_cli["funding"]["approve_calldata"][2:]),
                    wait=True,
                    expected_runtime_code_hash=None,
                    expected_contract_address=None,
                )
                await escrow.submit_escrow_tx(
                    rpc_poly,
                    privkey=cli_donor_pk,
                    expected_chain_id=137,
                    contract=out_cli["funding"]["contract"],
                    calldata=bytes.fromhex(out_cli["funding"]["create_bounty_calldata"][2:]),
                    wait=True,
                    expected_runtime_code_hash=None,
                    expected_contract_address=None,
                )

                # Publisher reconstructs & publishes the EXACT managed CLI bounty_id!
                pub_cli_stats = await publisher.run_once(
                    now=int(time.time()) + 5, reconcile_slots=False
                )
                assert pub_cli_stats["chains"][137]["counts"]["published"] == 1, pub_cli_stats
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    cli_evs = await rp.query([{"kinds": [KIND_BOUNTY_OFFER], "#d": [cli_bid]}])
                    assert len(cli_evs) == 1
                    cli_off = verify_bounty_offer(cli_evs[0], expected_pubkey=pub_kp.pubkey_hex)
                    assert cli_off["bounty_id"] == cli_bid
                    assert cli_off["settlement"]["bounty_id_bytes32"] == cli_bid32
                    assert (
                        cli_off["settlement"]["sponsor_address"].lower() == cli_donor_addr.lower()
                    )

                # m10: Continue managed CLI Polygon scenario through seeder claim (V2 stopped!) + donor reclaim
                cli_start = int(cli_off["start_at"])
                rc_enr_p, out_enr_p = await asyncio.to_thread(
                    _run_seeder_cli,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "serve",
                        "--all",
                        "--auto-enroll",
                        "--endpoint",
                        "127.0.0.1:6881",
                        "--payout-address",
                        seeder_evm,
                        "--rpc-url",
                        f"polygon={rpc_poly_url}",
                        "--now",
                        str(cli_start + 15),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_enr_p == 0 and cli_bid in out_enr_p["serving_bounties"], out_enr_p
                assert custom_bid in out_enr_p["serving_bounties"], out_enr_p
                await publisher.reconcile_live_slots(now=cli_start + 20)

                stop_seeder_p = asyncio.Event()
                sim_now[0] = cli_start + 30

                async def _seeder_poly_loop() -> None:
                    while not stop_seeder_p.is_set():
                        await asyncio.to_thread(
                            _run_seeder_cli,
                            [
                                "--home",
                                str(seeder_home),
                                "bounty",
                                "serve",
                                "--all",
                                "--now",
                                str(sim_now[0]),
                                "--relay",
                                relay.url,
                                "--allow-loopback",
                            ],
                        )
                        try:
                            await asyncio.wait_for(stop_seeder_p.wait(), timeout=0.08)
                        except TimeoutError:
                            pass

                poly_task = asyncio.create_task(_seeder_poly_loop())
                try:
                    # V2 is already stopped; 2-of-3 (V0 + V1) verifies & signs agreed vouchers for managed CLI bounty!
                    rp_v0 = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                    rp_v1 = await verifiers[1].run_once(now=sim_now[0], ignore_jitter=True)
                    rp_v0c = await verifiers[0].run_once(now=sim_now[0], ignore_jitter=True)
                    assert any(
                        b["bounty_id"] == cli_bid and len(b.get("passes_published") or []) == 1
                        for b in rp_v0["bounties"]
                    ), rp_v0
                    assert any(
                        b["bounty_id"] == cli_bid and len(b.get("vouchers_published") or []) == 1
                        for b in rp_v1["bounties"]
                    ), rp_v1
                    assert any(
                        b["bounty_id"] == cli_bid and len(b.get("vouchers_published") or []) == 1
                        for b in rp_v0c["bounties"]
                    ), rp_v0c
                    assert any(
                        b["bounty_id"] == custom_bid and len(b.get("passes_published") or []) == 1
                        for b in rp_v0["bounties"]
                    ), rp_v0
                    assert any(
                        b["bounty_id"] == custom_bid and len(b.get("vouchers_published") or []) == 1
                        for b in rp_v1["bounties"]
                    ), rp_v1
                    assert any(
                        b["bounty_id"] == custom_bid and len(b.get("vouchers_published") or []) == 1
                        for b in rp_v0c["bounties"]
                    ), rp_v0c
                finally:
                    stop_seeder_p.set()
                    await poly_task

                seeder_poly_pre = await _erc20_balance(rpc_poly, poly_usdt, seeder_evm)
                rc_cl_p, out_cl_p = await asyncio.to_thread(
                    _run_seeder_cli,
                    [
                        "--home",
                        str(seeder_home),
                        "bounty",
                        "claim",
                        cli_bid,
                        "--rpc-url",
                        rpc_poly_url,
                        "--private-key-env",
                        "TEST_SEEDER_CLAIM_PK",
                        "--wait",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_cl_p == 0, out_cl_p
                assert (
                    await _erc20_balance(rpc_poly, poly_usdt, seeder_evm)
                ) - seeder_poly_pre == (per_epoch_atomic)

                # Sync vouchers into live catalog and claim custom_bid via claim.js using third-party payer (donor_addr)
                await cat_srv.indexer.sync_once()
                seeder_custom_pre = await _erc20_balance(rpc_poly, poly_usdt, seeder_evm)
                payer_custom_pre = await _erc20_balance(rpc_poly, poly_usdt, donor_addr)
                claim_res = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "claim",
                        "rpcUrl": rpc_poly_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "seeder": seeder_evm,
                        "bountyId": custom_bid,
                    },
                )
                assert claim_res["ok"] is True and claim_res["status"] == "confirmed", claim_res
                assert len(claim_res["sentTxs"]) == 1, claim_res
                assert (
                    await _erc20_balance(rpc_poly, poly_usdt, seeder_evm)
                ) - seeder_custom_pre == 119_047
                assert await _erc20_balance(rpc_poly, poly_usdt, donor_addr) == payer_custom_pre

                # Second run must return claimed and send zero transactions
                claim_res2 = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "claim",
                        "rpcUrl": rpc_poly_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "seeder": seeder_evm,
                        "bountyId": custom_bid,
                    },
                )
                assert claim_res2["ok"] is True and claim_res2["status"] == "claimed", claim_res2
                assert claim_res2["sentTxs"] == [], claim_res2

                # Warp Anvil 137 past claim_deadline and reclaim unspent funds via CLI 0x<bytes32> --chain polygon!
                poly_blk = await rpc_poly.call("eth_getBlockByNumber", ["latest", False])
                poly_delta = max(
                    1,
                    int(cli_off["settlement"]["claim_deadline"])
                    + 10
                    - int(poly_blk["timestamp"], 16),
                )
                await rpc_poly.call("evm_increaseTime", [poly_delta])
                await rpc_poly.call("evm_mine", [])
                monkeypatch.setenv("TEST_CLI_DONOR_PK", cli_donor_pk)
                cli_donor_pre = await _erc20_balance(rpc_poly, poly_usdt, cli_donor_addr)
                rc_rec_p, out_rec_p = await asyncio.to_thread(
                    _run_seeder_cli,
                    [
                        "--home",
                        str(keyless_home),
                        "bounty",
                        "reclaim",
                        cli_bid32,
                        "--chain",
                        "polygon",
                        "--rpc-url",
                        rpc_poly_url,
                        "--private-key-env",
                        "TEST_CLI_DONOR_PK",
                        "--wait",
                        "--no-relays",
                        "--allow-loopback",
                    ],
                )
                assert rc_rec_p == 0, out_rec_p
                assert (
                    await _erc20_balance(rpc_poly, poly_usdt, cli_donor_addr)
                ) - cli_donor_pre == (10_000_000 - per_epoch_atomic)

                # Reclaim unspent funds from the earlier-expiring custom Polygon donation via donate.js
                custom_donor_pre = await _erc20_balance(rpc_poly, poly_usdt, donor_addr)
                custom_rec = await asyncio.to_thread(
                    _run_node_driver,
                    {
                        "action": "reclaim",
                        "rpcUrl": rpc_poly_url,
                        "catalogUrl": catalog_url,
                        "account": donor_addr,
                        "pinnedVerifiers": pinned_v_addrs,
                        "chainId": 137,
                        "bountyIdBytes32": custom_bid32,
                    },
                )
                assert custom_rec["ok"] is True
                assert custom_rec["status"] == "reclaimed"
                assert custom_rec["bountyIdBytes32"] == custom_bid32
                assert custom_rec["afterRemainingAtomic"] == "0"
                assert (
                    await _erc20_balance(rpc_poly, poly_usdt, donor_addr)
                ) - custom_donor_pre == 9_880_953
            finally:
                for v in verifiers:
                    v.close()
                publisher.close()
                await runner.cleanup()
                cat_srv.close()
                await relay.stop()

        asyncio.run(_run_all())
    finally:
        stub_daemon.shutdown()
        stub_daemon.server_close()
        proc_base.terminate()
        proc_poly.terminate()
        proc_base.wait(timeout=10)
        proc_poly.wait(timeout=10)
