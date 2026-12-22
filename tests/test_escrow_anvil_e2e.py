"""Offline loopback Anvil E2E test for ShardBeeEscrow.sol + Python escrow stack (D8).

Always binds 127.0.0.1 with NO --fork-url. Skips cleanly if Foundry (`anvil`/`forge`) is not
installed in PATH; compiles contracts offline automatically when `forge` is available.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from shardbee import evm
from shardbee.payments import escrow

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_OUT = REPO_ROOT / "contracts" / "out"

# Standard deterministic Anvil dev accounts (chain 31337, loopback-only test keys).
ANVIL_ACCOUNTS: tuple[tuple[str, str], ...] = (
    (
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    ),
    (
        "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    ),
    (
        "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
    ),
    (
        "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    ),
    (
        "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
        "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
    ),
    (
        "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
        "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
    ),
)

SEL_MINT = evm.keccak256(b"mint(address,uint256)")[:4]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _load_artifact_bytecode(rel_path: str) -> tuple[bytes, bytes]:
    artifact = CONTRACTS_OUT / rel_path
    if not artifact.is_file():
        forge_bin = shutil.which("forge")
        if not forge_bin:
            pytest.skip(
                f"Foundry `forge` not found in PATH and compiled artifact {artifact} is missing."
            )
        proc = subprocess.run(
            [forge_bin, "build", "--offline"],
            cwd=REPO_ROOT / "contracts",
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or not artifact.is_file():
            pytest.fail(
                f"Foundry offline build failed for {artifact} (rc={proc.returncode}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )
    data = json.loads(artifact.read_text(encoding="utf-8"))
    creation_hex = data["bytecode"]["object"]
    deployed_hex = data["deployedBytecode"]["object"]
    return bytes.fromhex(creation_hex[2:]), bytes.fromhex(deployed_hex[2:])


async def _deploy_contract(
    rpc: escrow.EvmRpcClient,
    privkey: str,
    creation_code: bytes,
    *,
    chain_id: int = 31337,
) -> str:
    sender = escrow.evm_address_from_privkey(privkey)
    nonce = await rpc.eth_get_transaction_count(sender, "pending")
    raw_tx, tx_hash = escrow.sign_eip1559_tx(
        privkey=privkey,
        chain_id=chain_id,
        nonce=nonce,
        max_priority_fee_per_gas=1_000_000_000,
        max_fee_per_gas=50_000_000_000,
        gas_limit=3_000_000,
        to=None,
        value=0,
        data=creation_code,
    )
    sent = await rpc.eth_send_raw_transaction(raw_tx)
    assert sent.lower() == tx_hash.lower()
    rcpt = await rpc.wait_for_receipt(sent, timeout=15.0)
    assert int(rcpt["status"], 16) == 1
    addr = rcpt["contractAddress"]
    assert isinstance(addr, str) and addr.startswith("0x")
    return evm.normalize_evm_address(addr, require_checksum_if_mixed=False)


async def _wait_for_anvil(
    rpc: escrow.EvmRpcClient,
    proc: subprocess.Popen[bytes],
    *,
    expected_chain_id: int = 31337,
) -> None:
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
            pytest.fail(f"anvil exited prematurely with code {proc.returncode}: {out}")
        try:
            cid = await rpc.eth_chain_id()
            if cid == expected_chain_id:
                return
        except Exception:
            await asyncio.sleep(0.1)
    pytest.fail("timed out waiting for loopback anvil RPC")


def _start_anvil(*, chain_id: int = 31337) -> tuple[subprocess.Popen[bytes], str]:
    anvil_bin = shutil.which("anvil")
    if not anvil_bin:
        pytest.skip("Foundry `anvil` binary not found in PATH.")
    port = _free_port()
    proc = subprocess.Popen(
        [anvil_bin, "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(chain_id)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    return proc, f"http://127.0.0.1:{port}"


def test_escrow_full_lifecycle_on_loopback_anvil() -> None:
    """Real compiled ShardBeeEscrow.sol + Python EIP-712 2-of-3 vouchers + Python EIP-1559 TXs on Anvil."""
    escrow_creation, escrow_deployed = _load_artifact_bytecode(
        "ShardBeeEscrow.sol/ShardBeeEscrow.json"
    )
    usdc_creation, _ = _load_artifact_bytecode("MockTokens.sol/MockERC20.json")
    usdt_creation, _ = _load_artifact_bytecode("MockTokens.sol/MockVoidERC20.json")

    proc, rpc_url = _start_anvil()
    try:

        async def _run() -> None:
            rpc = escrow.EvmRpcClient(rpc_url, allow_loopback=True, timeout=15.0)
            await _wait_for_anvil(rpc, proc)

            sponsor_pk, sponsor_addr = ANVIL_ACCOUNTS[0]
            seeder_pk, seeder_addr = ANVIL_ACCOUNTS[1]
            relayer_pk, relayer_addr = ANVIL_ACCOUNTS[2]
            raw_verifiers = [ANVIL_ACCOUNTS[3], ANVIL_ACCOUNTS[4], ANVIL_ACCOUNTS[5]]
            # Sort verifiers ascending by EVM address (required by ShardBeeEscrow.sol!)
            verifiers_sorted = sorted(raw_verifiers, key=lambda pair: int(pair[1], 16))
            verifier_pks = [p for p, _ in verifiers_sorted]
            verifier_addrs = [a for _, a in verifiers_sorted]

            # 1. Deploy ShardBeeEscrow, MockERC20, and MockVoidERC20 (USDT-style)
            escrow_addr = await _deploy_contract(rpc, sponsor_pk, escrow_creation)
            usdc_addr = await _deploy_contract(rpc, sponsor_pk, usdc_creation)
            usdt_addr = await _deploy_contract(rpc, sponsor_pk, usdt_creation)

            # Check deployed runtime bytecode hash matches Foundry artifact!
            onchain_code = await rpc.eth_get_code(escrow_addr)
            assert onchain_code == escrow_deployed
            runtime_hash = evm.keccak256_hex(onchain_code)

            # 2. Verify Python EIP-712 & bountyIdOf match Solidity view functions bit-for-bit!
            salt = evm.keccak256(b"m11-anvil-e2e-salt-1")
            bid32 = evm.bounty_id_of(sponsor_addr, salt)
            sol_bid32 = escrow.decode_bytes32(
                await rpc.eth_call(escrow_addr, escrow.encode_bounty_id_of(sponsor_addr, salt))
            )
            assert bid32 == sol_bid32

            py_domain = evm.eip712_domain_separator(31337, escrow_addr)
            sol_domain = await rpc.get_domain_separator(escrow_addr)
            assert py_domain == sol_domain

            py_digest = evm.eip712_voucher_digest(
                31337, escrow_addr, bid32, seeder_addr, 300_000_000
            )
            sol_digest = await rpc.get_voucher_digest(escrow_addr, bid32, seeder_addr, 300_000_000)
            assert py_digest == sol_digest

            # 3. Mint USDC to sponsor, approve, and createBounty (2-of-3, 1000 USDC)
            deposit = 1_000_000_000  # 1,000 USDC (6 decimals)
            block = await rpc.eth_get_block_by_number("latest")
            now_ts = int(block["timestamp"], 16)
            claim_deadline = now_ts + 7 * 86400

            mint_cd = SEL_MINT + evm.encode_address(sponsor_addr) + evm.encode_uint256(deposit * 2)
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=31337,
                contract=usdc_addr,
                calldata=mint_cd,
                wait=True,
                expected_runtime_code_hash=None,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=31337,
                contract=usdc_addr,
                calldata=escrow.encode_erc20_approve(escrow_addr, deposit),
                wait=True,
                expected_runtime_code_hash=None,
            )
            create_cd = escrow.encode_create_bounty(
                salt, usdc_addr, deposit, claim_deadline, verifier_addrs, 2
            )
            create_res = await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=31337,
                contract=escrow_addr,
                calldata=create_cd,
                wait=True,
            )
            assert create_res["status"] == 1

            # 4. verify_escrow_onchain: passes on exact terms, fails on any tamper!
            onchain = await escrow.verify_escrow_onchain(
                rpc,
                expected_chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                expected_sponsor=sponsor_addr,
                expected_token=usdc_addr,
                expected_amount=deposit,
                expected_claim_deadline=claim_deadline,
                expected_verifiers=verifier_addrs,
                expected_threshold=2,
                expected_runtime_code_hash=runtime_hash,
                require_remaining=True,
            )
            assert onchain.deposited == deposit and onchain.remaining == deposit
            assert onchain.verifiers == tuple(verifier_addrs)

            with pytest.raises(escrow.EscrowVerificationError, match="deposited"):
                await escrow.verify_escrow_onchain(
                    rpc,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    bounty_id_bytes32=bid32,
                    expected_sponsor=sponsor_addr,
                    expected_token=usdc_addr,
                    expected_amount=deposit + 1,
                    expected_claim_deadline=claim_deadline,
                    expected_verifiers=verifier_addrs,
                    expected_threshold=2,
                )
            with pytest.raises(escrow.EscrowVerificationError, match="no contract code"):
                await escrow.verify_escrow_onchain(
                    rpc,
                    expected_chain_id=31337,
                    contract=relayer_addr,
                    bounty_id_bytes32=bid32,
                    expected_sponsor=sponsor_addr,
                    expected_token=usdc_addr,
                    expected_amount=deposit,
                    expected_claim_deadline=claim_deadline,
                    expected_verifiers=verifier_addrs,
                    expected_threshold=2,
                )

            # Spoofed lookalike contract returning exact matching getBounty() words MUST be rejected on runtime code hash!
            fake_payload = (
                evm.encode_address(sponsor_addr)
                + evm.encode_uint256(claim_deadline)
                + evm.encode_uint256(2)
                + evm.encode_address(usdc_addr)
                + evm.encode_uint256(deposit)
                + evm.encode_uint256(deposit)
                + evm.encode_uint256(7 * 32)
                + evm.encode_uint256(len(verifier_addrs))
                + b"".join(evm.encode_address(v) for v in verifier_addrs)
            )
            p_len = len(fake_payload).to_bytes(2, "big")
            fake_runtime = (
                b"\x61" + p_len + b"\x61\x00\x0f\x60\x00\x39\x61" + p_len + b"\x60\x00\xf3"
            ) + fake_payload
            r_len = len(fake_runtime).to_bytes(2, "big")
            fake_creation = (
                b"\x61" + r_len + b"\x61\x00\x0f\x60\x00\x39\x61" + r_len + b"\x60\x00\xf3"
            ) + fake_runtime
            fake_escrow_addr = await _deploy_contract(rpc, sponsor_pk, fake_creation)
            # Confirm the spoofed contract really returns identical getBounty() fields:
            fake_bounty = await rpc.get_bounty(fake_escrow_addr, bid32)
            assert fake_bounty.sponsor == sponsor_addr and fake_bounty.deposited == deposit
            assert fake_bounty.verifiers == tuple(verifier_addrs)
            # Both verify_escrow_onchain() and submit_escrow_tx() MUST reject it by default runtime code hash!
            with pytest.raises(escrow.EscrowVerificationError, match="runtime code hash"):
                await escrow.verify_escrow_onchain(
                    rpc,
                    expected_chain_id=31337,
                    contract=fake_escrow_addr,
                    bounty_id_bytes32=bid32,
                    expected_sponsor=sponsor_addr,
                    expected_token=usdc_addr,
                    expected_amount=deposit,
                    expected_claim_deadline=claim_deadline,
                    expected_verifiers=verifier_addrs,
                    expected_threshold=2,
                )
            with pytest.raises(escrow.EscrowVerificationError, match="runtime code hash"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=seeder_pk,
                    expected_chain_id=31337,
                    contract=fake_escrow_addr,
                    calldata=escrow.encode_reclaim(bid32),
                    wait=True,
                )

            # 5. Milestone 1: verifiers [0, 2] sign 300 USDC -> seeder claims directly via Python EIP-1559 TX
            sig0_m1 = escrow.sign_voucher(
                verifier_pks[0],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=300_000_000,
            )
            sig2_m1 = escrow.sign_voucher(
                verifier_pks[2],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=300_000_000,
            )
            assert (
                escrow.recover_voucher_signer(
                    sig0_m1,
                    chain_id=31337,
                    contract=escrow_addr,
                    bounty_id_bytes32=bid32,
                    seeder=seeder_addr,
                    cumulative_amount=300_000_000,
                )
                == verifier_addrs[0]
            )

            # Unsorted sigs must fail cleanly during eth_call simulation BEFORE broadcast
            with pytest.raises(escrow.EscrowRpcError, match="InvalidSignature"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=seeder_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=escrow.encode_claim(
                        bid32, seeder_addr, 300_000_000, [sig2_m1, sig0_m1]
                    ),
                    wait=True,
                )

            # High-s malleated sig must fail cleanly
            raw0 = bytes.fromhex(sig0_m1[2:])
            malleated0 = (
                "0x"
                + (
                    raw0[:32]
                    + (evm.SECP256K1_N - int.from_bytes(raw0[32:64], "big")).to_bytes(32, "big")
                    + bytes([28 if raw0[64] == 27 else 27])
                ).hex()
            )
            with pytest.raises(escrow.EscrowRpcError, match="InvalidSignature"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=seeder_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=escrow.encode_claim(
                        bid32, seeder_addr, 300_000_000, [malleated0, sig2_m1]
                    ),
                    wait=True,
                )

            # Valid claim #1 succeeds!
            res1 = await escrow.submit_escrow_tx(
                rpc,
                privkey=seeder_pk,
                expected_chain_id=31337,
                contract=escrow_addr,
                calldata=escrow.encode_claim(bid32, seeder_addr, 300_000_000, [sig0_m1, sig2_m1]),
                wait=True,
            )
            assert res1["status"] == 1
            assert await rpc.get_token_balance(usdc_addr, seeder_addr) == 300_000_000
            assert await rpc.get_claimed(escrow_addr, bid32, seeder_addr) == 300_000_000

            # Replay must revert with NothingToClaim()
            with pytest.raises(escrow.EscrowRpcError, match="NothingToClaim"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=seeder_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=escrow.encode_claim(
                        bid32, seeder_addr, 300_000_000, [sig0_m1, sig2_m1]
                    ),
                    wait=True,
                )

            # 6. Milestone 2: verifiers [1, 2] sign 750 USDC -> relayer submits claim, seeder receives 450 USDC delta
            sig1_m2 = escrow.sign_voucher(
                verifier_pks[1],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=750_000_000,
            )
            sig2_m2 = escrow.sign_voucher(
                verifier_pks[2],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=750_000_000,
            )
            res2 = await escrow.submit_escrow_tx(
                rpc,
                privkey=relayer_pk,
                expected_chain_id=31337,
                contract=escrow_addr,
                calldata=escrow.encode_claim(bid32, seeder_addr, 750_000_000, [sig1_m2, sig2_m2]),
                wait=True,
            )
            assert res2["status"] == 1
            assert await rpc.get_token_balance(usdc_addr, seeder_addr) == 750_000_000
            assert await rpc.get_token_balance(usdc_addr, relayer_addr) == 0
            b_mid = await rpc.get_bounty(escrow_addr, bid32)
            assert b_mid.remaining == 250_000_000

            # Over-allocation (> remaining 250 USDC) reverts strictly with InsufficientRemaining()
            sig0_over = escrow.sign_voucher(
                verifier_pks[0],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=1_100_000_000,
            )
            sig1_over = escrow.sign_voucher(
                verifier_pks[1],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=1_100_000_000,
            )
            with pytest.raises(escrow.EscrowRpcError, match="InsufficientRemaining"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=seeder_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=escrow.encode_claim(
                        bid32, seeder_addr, 1_100_000_000, [sig0_over, sig1_over]
                    ),
                    wait=True,
                )

            # Early reclaim reverts with ClaimWindowOpen()
            with pytest.raises(escrow.EscrowRpcError, match="ClaimWindowOpen"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=sponsor_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=escrow.encode_reclaim(bid32),
                    wait=True,
                )

            # 7. Warp past claimDeadline -> late claim reverts, non-sponsor reclaim reverts, sponsor reclaims 250 USDC!
            await rpc.call("evm_setNextBlockTimestamp", [claim_deadline + 10])
            await rpc.call("evm_mine", [])

            sig0_late = escrow.sign_voucher(
                verifier_pks[0],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=800_000_000,
            )
            sig1_late = escrow.sign_voucher(
                verifier_pks[1],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=bid32,
                seeder=seeder_addr,
                cumulative_amount=800_000_000,
            )
            with pytest.raises(escrow.EscrowRpcError, match="ClaimWindowClosed"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=seeder_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=escrow.encode_claim(
                        bid32, seeder_addr, 800_000_000, [sig0_late, sig1_late]
                    ),
                    wait=True,
                )

            with pytest.raises(escrow.EscrowRpcError, match="Unauthorized"):
                await escrow.submit_escrow_tx(
                    rpc,
                    privkey=relayer_pk,
                    expected_chain_id=31337,
                    contract=escrow_addr,
                    calldata=escrow.encode_reclaim(bid32),
                    wait=True,
                )

            sp_before = await rpc.get_token_balance(usdc_addr, sponsor_addr)
            rec_res = await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=31337,
                contract=escrow_addr,
                calldata=escrow.encode_reclaim(bid32),
                wait=True,
            )
            assert rec_res["status"] == 1
            assert await rpc.get_token_balance(usdc_addr, sponsor_addr) == sp_before + 250_000_000
            assert (await rpc.get_bounty(escrow_addr, bid32)).remaining == 0

            # 8. Also exercise void-return USDT (MockVoidERC20) createBounty + claim!
            usdt_salt = evm.keccak256(b"m11-anvil-void-usdt")
            usdt_bid32 = evm.bounty_id_of(sponsor_addr, usdt_salt)
            usdt_dl = claim_deadline + 86400
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=31337,
                contract=usdt_addr,
                calldata=SEL_MINT + evm.encode_address(sponsor_addr) + evm.encode_uint256(500_000),
                wait=True,
                expected_runtime_code_hash=None,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=31337,
                contract=usdt_addr,
                calldata=escrow.encode_erc20_approve(escrow_addr, 500_000),
                wait=True,
                expected_runtime_code_hash=None,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=sponsor_pk,
                expected_chain_id=31337,
                contract=escrow_addr,
                calldata=escrow.encode_create_bounty(
                    usdt_salt, usdt_addr, 500_000, usdt_dl, [verifier_addrs[0]], 1
                ),
                wait=True,
            )
            sig_usdt = escrow.sign_voucher(
                verifier_pks[0],
                chain_id=31337,
                contract=escrow_addr,
                bounty_id_bytes32=usdt_bid32,
                seeder=seeder_addr,
                cumulative_amount=500_000,
            )
            await escrow.submit_escrow_tx(
                rpc,
                privkey=seeder_pk,
                expected_chain_id=31337,
                contract=escrow_addr,
                calldata=escrow.encode_claim(usdt_bid32, seeder_addr, 500_000, [sig_usdt]),
                wait=True,
            )
            assert await rpc.get_token_balance(usdt_addr, seeder_addr) == 500_000

        asyncio.run(_run())
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
