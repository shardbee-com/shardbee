"""Unit tests for pure-stdlib shardbee.evm and zero-dep shardbee.payments.escrow (D4, D7)."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest
from aiohttp import web

from shardbee import evm, safety
from shardbee.payments import escrow


def test_evm_module_is_pure_stdlib_only() -> None:
    """Standing invariant: src/shardbee/evm.py must use pure Python stdlib ONLY."""
    evm_path = Path(__file__).resolve().parents[1] / "src" / "shardbee" / "evm.py"
    tree = ast.parse(evm_path.read_text(encoding="utf-8"), filename=str(evm_path))
    allowed = {
        "__future__",
        "dataclasses",
        "decimal",
        "re",
        "struct",
        "typing",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                assert top in allowed, f"non-stdlib import in evm.py: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            top = node.module.split(".", 1)[0]
            assert top in allowed, f"non-stdlib from-import in evm.py: {node.module}"


def test_keccak256_ethereum_vectors_and_not_nist_sha3() -> None:
    empty = evm.keccak256(b"")
    assert empty.hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert empty != hashlib.sha3_256(b"").digest()
    assert (
        evm.keccak256(b"abc").hex()
        == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    # Rate boundary lengths (135, 136, 137 bytes) exercise single-byte 0x81 and multi-block padding.
    assert evm.keccak256(b"a" * 135) != hashlib.sha3_256(b"a" * 135).digest()
    assert evm.keccak256(b"a" * 136) != hashlib.sha3_256(b"a" * 136).digest()
    assert evm.keccak256(b"a" * 137) != hashlib.sha3_256(b"a" * 137).digest()
    # Standard ERC-20 function selectors
    assert evm.keccak256(b"transfer(address,uint256)")[:4].hex() == "a9059cbb"
    assert evm.keccak256(b"transferFrom(address,address,uint256)")[:4].hex() == "23b872dd"
    assert evm.keccak256(b"balanceOf(address)")[:4].hex() == "70a08231"
    assert evm.keccak256(b"approve(address,uint256)")[:4].hex() == "095ea7b3"


def test_eip55_checksum_vectors_and_chain_registry() -> None:
    vectors = [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        evm.CREATE2_PROXY,
    ]
    for v in vectors:
        assert evm.to_checksum_address(v.lower()) == v
        assert evm.normalize_evm_address(v) == v
        assert evm.normalize_evm_address(v.lower()) == v
        assert evm.normalize_evm_address(v.upper().replace("0X", "0x")) == v
        # Corrupt one letter's case -> bad mixed-case checksum must raise
        chars = list(v)
        for i in range(2, len(chars)):
            if chars[i].isalpha():
                chars[i] = chars[i].swapcase()
                break
        corrupted = "".join(chars)
        assert corrupted != v
        with pytest.raises(ValueError, match="checksum"):
            evm.normalize_evm_address(corrupted)

    # Every canonical token address in EVM_ESCROW_CHAINS must already be valid EIP-55 checksummed!
    assert evm.MAINNET_ESCROW_CHAIN_IDS == frozenset({8453, 42161, 137})
    assert evm.TESTNET_ESCROW_CHAIN_IDS == frozenset({84532, 31337})
    for chain in evm.EVM_ESCROW_CHAINS.values():
        for tok in chain.tokens.values():
            assert evm.normalize_evm_address(tok.address) == tok.address
            assert tok.decimals == 6
    # Base has USDC only (no bridged USDT)
    assert list(evm.EVM_ESCROW_CHAINS[8453].tokens) == ["USDC"]
    assert evm.get_chain_by_slug("base", testnet=True).chain_id == 84532
    assert evm.is_testnet_chain(8453) is False
    assert evm.is_testnet_chain(84532) is True
    assert evm.is_testnet_chain(31337) is True
    assert evm.is_testnet_chain(999999) is True

    # D3: canonical default_contract set on the three deployed mainnets only
    for slug in ("base", "arbitrum", "polygon"):
        spec = evm.get_chain_by_slug(slug)
        assert spec.default_contract == evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS
    assert evm.get_chain_by_slug("base", testnet=True).default_contract is None
    assert evm.get_chain_by_slug("base-sepolia").default_contract is None
    assert evm.get_chain_by_slug("anvil").default_contract is None


def test_decimal_atomic_conversions() -> None:
    assert evm.parse_decimal_to_atomic("10", 6) == 10_000_000
    assert evm.parse_decimal_to_atomic("0.000001", 6) == 1
    assert evm.parse_decimal_to_atomic("123.450000", 6) == 123_450_000
    assert evm.format_atomic_amount(10_000_000, 6) == "10"
    assert evm.format_atomic_amount(123_450_000, 6) == "123.45"
    assert evm.format_atomic_amount(1, 6) == "0.000001"
    assert evm.format_atomic_amount(0, 6) == "0"
    with pytest.raises(ValueError):
        evm.parse_decimal_to_atomic("0.0000001", 6)
    with pytest.raises(ValueError):
        evm.parse_decimal_to_atomic("-1", 6)


def test_coincurve_address_derivation_and_voucher_sign_recover() -> None:
    # Anvil default account #0 key -> well-known address
    anvil0_pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    assert (
        escrow.evm_address_from_privkey(anvil0_pk) == "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    )

    contract = "0x1111111111111111111111111111111111111111"
    seeder = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    salt = evm.keccak256(b"test-salt")
    bid32 = evm.bounty_id_of("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", salt)

    sig = escrow.sign_voucher(
        anvil0_pk,
        chain_id=8453,
        contract=contract,
        bounty_id_bytes32=bid32,
        seeder=seeder,
        cumulative_amount=50_000_000,
    )
    assert len(sig) == 132 and sig.startswith("0x")
    recovered = escrow.recover_voucher_signer(
        sig,
        chain_id=8453,
        contract=contract,
        bounty_id_bytes32=bid32,
        seeder=seeder,
        cumulative_amount=50_000_000,
    )
    assert recovered == "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

    # High-s malleated signature MUST be rejected
    raw = bytes.fromhex(sig[2:])
    r_b, s_int, v = raw[:32], int.from_bytes(raw[32:64], "big"), raw[64]
    assert 1 <= s_int <= evm.SECP256K1_HALF_N
    assert v in (27, 28)
    high_s = (evm.SECP256K1_N - s_int).to_bytes(32, "big")
    flipped_v = 28 if v == 27 else 27
    malleated = "0x" + (r_b + high_s + bytes([flipped_v])).hex()
    with pytest.raises(ValueError, match="high-s|invalid"):
        escrow.recover_voucher_signer(
            malleated,
            chain_id=8453,
            contract=contract,
            bounty_id_bytes32=bid32,
            seeder=seeder,
            cumulative_amount=50_000_000,
        )

    # Bad v (0/1) rejected
    bad_v = "0x" + (raw[:64] + bytes([v - 27])).hex()
    with pytest.raises(ValueError):
        escrow.recover_voucher_signer(
            bad_v,
            chain_id=8453,
            contract=contract,
            bounty_id_bytes32=bid32,
            seeder=seeder,
            cumulative_amount=50_000_000,
        )

    # Different chain_id / amount recovers a different address (never matches verifier)
    wrong_chain = escrow.recover_voucher_signer(
        sig,
        chain_id=42161,
        contract=contract,
        bounty_id_bytes32=bid32,
        seeder=seeder,
        cumulative_amount=50_000_000,
    )
    assert wrong_chain != recovered


def test_verifier_keyfile_permissions_and_no_clobber(tmp_path: Path) -> None:
    pk1 = escrow.generate_evm_privkey()
    path = escrow.save_verifier_privkey(tmp_path, pk1)
    assert path == tmp_path / "verifier_evm.key"
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600
    assert escrow.load_verifier_privkey(tmp_path) == pk1

    pk2 = escrow.generate_evm_privkey()
    with pytest.raises(FileExistsError):
        escrow.save_verifier_privkey(tmp_path, pk2)
    escrow.save_verifier_privkey(tmp_path, pk2, force=True)
    assert escrow.load_verifier_privkey(tmp_path) == pk2


def test_rlp_encoding_and_abi_revert_decoding() -> None:
    assert escrow.rlp_encode(b"dog") == b"\x83dog"
    assert escrow.rlp_encode([b"cat", b"dog"]) == b"\xc8\x83cat\x83dog"
    assert escrow.rlp_encode(b"") == b"\x80"
    assert escrow.rlp_encode([]) == b"\xc0"
    assert escrow.rlp_encode(0) == b"\x80"
    assert escrow.rlp_encode(15) == b"\x0f"
    assert escrow.rlp_encode(1024) == b"\x82\x04\x00"
    long_bytes = b"a" * 56
    assert escrow.rlp_encode(long_bytes) == b"\xb8\x38" + long_bytes

    sel_insuff = "0x" + evm.keccak256(b"InsufficientRemaining()")[:4].hex()
    assert escrow.decode_revert_error(sel_insuff) == "InsufficientRemaining()"
    sel_closed = "0x" + evm.keccak256(b"ClaimWindowClosed()")[:4].hex()
    assert escrow.decode_revert_error(sel_closed) == "ClaimWindowClosed()"


def test_rpc_client_ssrf_redirects_and_size_cap() -> None:
    # Plain HTTP rejected when allow_loopback=False
    with pytest.raises(safety.SSRFError):
        escrow.EvmRpcClient("http://127.0.0.1:8545", allow_loopback=False)
    with pytest.raises(safety.SSRFError):
        escrow.EvmRpcClient("http://rpc.example.com", allow_loopback=False)

    # Private / link-local / loopback IPs rejected when allow_loopback=False
    for bad in (
        "https://10.0.0.1/rpc",
        "https://169.254.169.254/latest",
        "https://127.0.0.1:8545",
        "https://localhost:8545",
    ):
        cli = escrow.EvmRpcClient(bad, allow_loopback=False)
        with pytest.raises(safety.SSRFError):
            asyncio.run(cli.eth_chain_id())

    # Redirects and oversize bodies rejected cleanly against local test HTTP server
    async def _run() -> None:
        async def handle_redir(_req: web.Request) -> web.StreamResponse:
            raise web.HTTPFound(location="http://127.0.0.1:1/")

        async def handle_big(_req: web.Request) -> web.StreamResponse:
            return web.Response(body=b"x" * (escrow.MAX_RPC_RESPONSE_BYTES + 1024))

        app = web.Application()
        app.router.add_post("/redir", handle_redir)
        app.router.add_post("/big", handle_big)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            c_redir = escrow.EvmRpcClient(f"http://127.0.0.1:{port}/redir", allow_loopback=True)
            with pytest.raises(safety.SSRFError, match="redirect"):
                await c_redir.eth_chain_id()

            c_big = escrow.EvmRpcClient(f"http://127.0.0.1:{port}/big", allow_loopback=True)
            with pytest.raises(escrow.EscrowRpcError, match="exceeded"):
                await c_big.eth_chain_id()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_runtime_code_hash_and_eip1559_param_validation() -> None:
    artifact = (
        Path(__file__).resolve().parents[1]
        / "contracts"
        / "out"
        / "ShardBeeEscrow.sol"
        / "ShardBeeEscrow.json"
    )
    if artifact.is_file():
        art_json = json.loads(artifact.read_text(encoding="utf-8"))
        deployed = bytes.fromhex(art_json["deployedBytecode"]["object"][2:])
        assert evm.keccak256_hex(deployed) == evm.SHARDBEE_ESCROW_RUNTIME_CODE_HASH
        creation = bytes.fromhex(art_json["bytecode"]["object"][2:])
        salt = evm.keccak256(b"ShardBeeEscrow:v1")
        predicted = evm.to_checksum_address(
            "0x"
            + evm.keccak256(
                b"\xff" + evm.address_to_bytes(evm.CREATE2_PROXY) + salt + evm.keccak256(creation)
            )[12:].hex()
        )
        assert predicted == evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS

    # Non-canonical contract address MUST be rejected on public chain IDs (8453, 84532) before RPC!
    dummy_rpc = escrow.EvmRpcClient("http://127.0.0.1:1", allow_loopback=True)
    non_canonical = "0x1111111111111111111111111111111111111111"
    for pub_cid in (8453, 84532):
        with pytest.raises(escrow.EscrowVerificationError, match="non-canonical"):
            asyncio.run(
                escrow.verify_escrow_onchain(
                    dummy_rpc,
                    expected_chain_id=pub_cid,
                    contract=non_canonical,
                    bounty_id_bytes32="0x" + "aa" * 32,
                    expected_sponsor="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                    expected_token="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    expected_amount=1_000_000,
                    expected_claim_deadline=1_900_000_000,
                    expected_verifiers=["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"],
                    expected_threshold=1,
                )
            )
        with pytest.raises(escrow.EscrowVerificationError, match="non-canonical"):
            asyncio.run(
                escrow.submit_escrow_tx(
                    dummy_rpc,
                    privkey="0x" + "11" * 32,
                    expected_chain_id=pub_cid,
                    contract=non_canonical,
                    calldata=b"\x00\x01\x02\x03",
                )
            )

    pk = "0x" + "11" * 32
    to = "0xadba176999cA1cBe2931eBae70a0577d814A904B"
    with pytest.raises(ValueError, match="chain_id"):
        escrow.sign_eip1559_tx(
            privkey=pk,
            chain_id=0,
            nonce=0,
            max_priority_fee_per_gas=1,
            max_fee_per_gas=2,
            gas_limit=21000,
            to=to,
        )
    with pytest.raises(ValueError, match="gas_limit"):
        escrow.sign_eip1559_tx(
            privkey=pk,
            chain_id=8453,
            nonce=0,
            max_priority_fee_per_gas=1,
            max_fee_per_gas=2,
            gas_limit=0,
            to=to,
        )
    with pytest.raises(ValueError, match="max_priority_fee_per_gas"):
        escrow.sign_eip1559_tx(
            privkey=pk,
            chain_id=8453,
            nonce=0,
            max_priority_fee_per_gas=10,
            max_fee_per_gas=5,
            gas_limit=21000,
            to=to,
        )


def test_decimal_and_atomic_integer_bounds_exact_math() -> None:
    """PR1: _DEC_STR/_DEC_RE <= 18 int digits, _POS_INT_STR <= 78 digits, exact integer scaling."""
    from shardbee.bounty.events import _POS_INT_STR, BountyEventError, parse_decimal_amount

    # 18 integer digits + 18 fractional digits = 36 digits: exact with zero Decimal context rounding!
    max_dec = ("9" * 18) + "." + "123456789012345678"
    assert evm.parse_decimal_to_atomic(max_dec, decimals=18) == int("9" * 18 + "123456789012345678")
    assert parse_decimal_amount("9" * 18) == int("9" * 18)
    assert evm.format_atomic_amount(int("9" * 18 + "123456789012345678"), decimals=18) == max_dec

    # 19 integer digits rejected in both bounty/events.py and evm.py
    over_18 = "1" + ("0" * 18)
    with pytest.raises(ValueError):
        evm.parse_decimal_to_atomic(over_18, decimals=6)
    with pytest.raises(BountyEventError):
        parse_decimal_amount(over_18)

    # _POS_INT_STR allows up to 78 digits (uint256 max has 78 digits) and rejects 79+ before int()
    assert _POS_INT_STR.match("9" * 78) is not None
    assert _POS_INT_STR.match("1" + "0" * 78) is None


def test_deployed_contract_source_and_compiler_config_frozen() -> None:
    """D10: Deployed ShardBeeEscrow source and foundry.toml are immutable and must never change."""
    repo_root = Path(__file__).resolve().parents[1]
    pinned = {
        "contracts/src/ShardBeeEscrow.sol": (
            "9da12d47c2c0e210e67f9a215633c267bd72eedc54e702c3aeac5b032ddfbe81"
        ),
        "contracts/foundry.toml": (
            "1b0fcb340e746dc874bb9d2c48ead3164c8d0eb759161f2e60e5ee882209ab1e"
        ),
    }
    for rel_path, expected_sha256 in pinned.items():
        target = repo_root / rel_path
        assert target.is_file(), (
            f"{rel_path} is missing; ShardBeeEscrow is deployed and immutable and must never change"
        )
        actual_sha256 = hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual_sha256 == expected_sha256, (
            f"{rel_path} SHA-256 changed ({actual_sha256} != {expected_sha256}); "
            "ShardBeeEscrow is deployed at 0xadba176999cA1cBe2931eBae70a0577d814A904B on Base, "
            "Arbitrum and Polygon and must never change."
        )


def test_no_removed_offchain_provider_references_in_active_repo() -> None:
    """M14 Step 10: zero case-insensitive mentions of removed off-chain payout rail in active repo."""
    repo_root = Path(__file__).resolve().parents[1]
    needle = ("block" + "bee").encode("ascii")
    skip_dirs = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
    skip_suffixes = {
        ".pyc",
        ".pyo",
        ".sqlite3",
        ".db",
        ".woff",
        ".woff2",
        ".png",
        ".jpg",
        ".ico",
    }
    roots = (
        "src",
        "tests",
        "docs",
        "deploy",
        "README.md",
        "spec",
        "docker-compose.yml",
        "Dockerfile",
        ".github",
    )
    hits: list[str] = []
    for rel in roots:
        target = repo_root / rel
        if not target.exists():
            continue
        files = [target] if target.is_file() else sorted(target.rglob("*"))
        for fpath in files:
            if not fpath.is_file():
                continue
            if any(part in skip_dirs for part in fpath.parts):
                continue
            if fpath.suffix.lower() in skip_suffixes:
                continue
            if needle in fpath.read_bytes().lower():
                hits.append(str(fpath.relative_to(repo_root)))
    assert hits == [], f"unexpected removed off-chain provider references in: {hits}"
