"""Pure-stdlib EVM primitives for ShardBee on-chain escrow (Keccak-256, EIP-55, EIP-712, chain registry).

Standing invariant: MUST remain pure Python stdlib ONLY (zero imports of
shardbee.payments, aiohttp, coincurve, or libtorrent) so bounty/events.py and
catalog/ can import it cleanly without violating FORBIDDEN_CATALOG_MODULES.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Any

MASK64 = (1 << 64) - 1
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
CREATE2_PROXY = "0x4e59b44847b379578588920cA78FbF26c0B4956C"
SHARDBEE_ESCROW_CONTRACT_ADDRESS = "0xadba176999cA1cBe2931eBae70a0577d814A904B"
SHARDBEE_ESCROW_RUNTIME_CODE_HASH = (
    "0x4dac8d69bfa32958667c93203534576ec22f105c08b3c126cb13040cf37cab0c"
)
# Per-mainnet block at or before the ShardBeeEscrow CREATE2 deployment; log scans start here
# (override via `shardbee-donations publish --start-block <chain>=<height>`).
ESCROW_DEPLOY_BLOCKS: dict[int, int] = {
    8453: 71732926,  # Base mainnet — exact ShardBeeEscrow deploy block
    42161: 534246893,  # Arbitrum One — safe lower bound (at/before deploy, 19:30 UTC deploy day)
    137: 99220185,  # Polygon PoS — safe lower bound (at/before deploy, 19:30 UTC deploy day)
}
ESCROW_DOMAIN_NAME = "ShardBeeEscrow"
ESCROW_DOMAIN_VERSION = "1"
ESCROW_MODE_EVM_V1 = "evm_escrow_v1"
ESCROW_MAX_VERIFIERS = 7
ESCROW_MIN_GRACE_SECONDS = 3 * 86400  # 3 days (259200s)
ESCROW_DEFAULT_GRACE_DAYS = 14
ESCROW_MAX_CLAIM_WINDOW_SECONDS = 730 * 86400

PUBLIC_VERIFIER_COUNT = 3
PUBLIC_VERIFIER_THRESHOLD = 2

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}\Z")
_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}\Z")
_SIG65_RE = re.compile(r"^0x[0-9a-fA-F]{130}\Z")
_DEC_RE = re.compile(r"^(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?\Z")
_NPUB_RE = re.compile(r"^npub1[023456789acdefghjklmnpqrstuvwxyz]{58}\Z")
_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}\Z")
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def is_valid_secp256k1_xonly_hex(pk_hex: str) -> bool:
    """Return True iff pk_hex is a 64-hex x-coordinate of a valid secp256k1 point (rejects all-zero / >= p)."""
    if not isinstance(pk_hex, str) or not _HEX64_LOWER_RE.match(pk_hex):
        return False
    x = int(pk_hex, 16)
    if x <= 0 or x >= _SECP256K1_P:
        return False
    y2 = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    return pow(y2, (_SECP256K1_P - 1) // 2, _SECP256K1_P) == 1


_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

# Rotation offsets indexed by x + 5 * y
_KECCAK_RHO = (
    0,
    1,
    62,
    28,
    27,
    36,
    44,
    6,
    55,
    20,
    3,
    10,
    43,
    25,
    39,
    41,
    45,
    15,
    21,
    8,
    18,
    2,
    61,
    56,
    14,
)

# Precomputed Pi destination indices: dest = y + 5 * ((2*x + 3*y) % 5)
_KECCAK_PI = tuple(y + 5 * ((2 * x + 3 * y) % 5) for y in range(5) for x in range(5))


def _rotl64(val: int, shift: int) -> int:
    if shift == 0:
        return val
    return ((val << shift) & MASK64) | (val >> (64 - shift))


def _keccak_f1600(state: list[int]) -> None:
    rc = _KECCAK_RC
    rho = _KECCAK_RHO
    pi = _KECCAK_PI
    b = [0] * 25
    for rnd in range(24):
        # Theta
        c0 = state[0] ^ state[5] ^ state[10] ^ state[15] ^ state[20]
        c1 = state[1] ^ state[6] ^ state[11] ^ state[16] ^ state[21]
        c2 = state[2] ^ state[7] ^ state[12] ^ state[17] ^ state[22]
        c3 = state[3] ^ state[8] ^ state[13] ^ state[18] ^ state[23]
        c4 = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24]
        d0 = c4 ^ (((c1 << 1) & MASK64) | (c1 >> 63))
        d1 = c0 ^ (((c2 << 1) & MASK64) | (c2 >> 63))
        d2 = c1 ^ (((c3 << 1) & MASK64) | (c3 >> 63))
        d3 = c2 ^ (((c4 << 1) & MASK64) | (c4 >> 63))
        d4 = c3 ^ (((c0 << 1) & MASK64) | (c0 >> 63))
        for y in (0, 5, 10, 15, 20):
            state[y] ^= d0
            state[y + 1] ^= d1
            state[y + 2] ^= d2
            state[y + 3] ^= d3
            state[y + 4] ^= d4
        # Rho and Pi
        for idx in range(25):
            r = rho[idx]
            v = state[idx]
            b[pi[idx]] = v if r == 0 else (((v << r) & MASK64) | (v >> (64 - r)))
        # Chi
        for y in (0, 5, 10, 15, 20):
            b0, b1, b2, b3, b4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
            state[y] = b0 ^ ((~b1 & MASK64) & b2)
            state[y + 1] = b1 ^ ((~b2 & MASK64) & b3)
            state[y + 2] = b2 ^ ((~b3 & MASK64) & b4)
            state[y + 3] = b3 ^ ((~b4 & MASK64) & b0)
            state[y + 4] = b4 ^ ((~b0 & MASK64) & b1)
        # Iota
        state[0] ^= rc[rnd]


def keccak256(data: bytes | bytearray | memoryview) -> bytes:
    """Compute Ethereum Keccak-256 (0x01 domain padding, NOT NIST SHA3-256)."""
    raw = bytes(data)
    rate = 136
    rem = len(raw) % rate
    pad_len = rate - rem
    if pad_len == 1:
        padded = raw + b"\x81"
    else:
        padded = raw + b"\x01" + (b"\x00" * (pad_len - 2)) + b"\x80"

    state = [0] * 25
    unpack = struct.Struct("<17Q").unpack_from
    for off in range(0, len(padded), rate):
        lanes = unpack(padded, off)
        for i in range(17):
            state[i] ^= lanes[i]
        _keccak_f1600(state)
    return struct.pack("<4Q", state[0], state[1], state[2], state[3])


def keccak256_hex(data: bytes | bytearray | memoryview) -> str:
    return "0x" + keccak256(data).hex()


# Precomputed EIP-712 / CREATE2 constants (computed using keccak256 above)
CREATE2_SALT = keccak256(b"ShardBeeEscrow:v1")
CREATE2_SALT_HEX = "0x" + CREATE2_SALT.hex()
EIP712_DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
ESCROW_NAME_HASH = keccak256(ESCROW_DOMAIN_NAME.encode("ascii"))
ESCROW_VERSION_HASH = keccak256(ESCROW_DOMAIN_VERSION.encode("ascii"))
VOUCHER_TYPEHASH = keccak256(b"Voucher(bytes32 bountyId,address seeder,uint256 cumulativeAmount)")


def to_checksum_address(addr: str) -> str:
    """Convert any valid 20-byte hex EVM address to EIP-55 checksummed form."""
    if not isinstance(addr, str) or not _ADDR_RE.match(addr.strip()):
        raise ValueError(f"invalid EVM address: {addr!r}")
    body = addr.strip()[2:].lower()
    digest = keccak256(body.encode("ascii")).hex()
    out = ["0x"]
    for ch, hch in zip(body, digest[:40], strict=True):
        if "a" <= ch <= "f" and int(hch, 16) >= 8:
            out.append(ch.upper())
        else:
            out.append(ch)
    return "".join(out)


def normalize_evm_address(addr: str, *, require_checksum_if_mixed: bool = True) -> str:
    """Validate EVM address (enforcing EIP-55 on mixed-case inputs) and return checksummed form."""
    if not isinstance(addr, str):
        raise ValueError(f"invalid EVM address: {addr!r}")
    s = addr.strip()
    if not _ADDR_RE.match(s):
        raise ValueError(f"invalid EVM address: {addr!r}")
    body = s[2:]
    chk = to_checksum_address(s)
    if require_checksum_if_mixed and body != body.lower() and body != body.upper() and s != chk:
        raise ValueError(f"invalid EIP-55 checksum for address {addr!r} (expected {chk})")
    return chk


def is_valid_evm_address(addr: Any, *, require_checksum_if_mixed: bool = True) -> bool:
    if not isinstance(addr, str):
        return False
    try:
        normalize_evm_address(addr, require_checksum_if_mixed=require_checksum_if_mixed)
        return True
    except ValueError:
        return False


def is_zero_address(addr: str) -> bool:
    return normalize_evm_address(addr, require_checksum_if_mixed=False) == ZERO_ADDRESS


def address_to_bytes(addr: str) -> bytes:
    chk = normalize_evm_address(addr, require_checksum_if_mixed=False)
    return bytes.fromhex(chk[2:])


def parse_bytes32(val: bytes | str) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
        if len(raw) != 32:
            raise ValueError(f"expected 32 bytes, got {len(raw)}")
        return raw
    if not isinstance(val, str):
        raise ValueError(f"invalid bytes32: {val!r}")
    s = val.strip()
    if not _BYTES32_RE.match(s):
        raise ValueError(f"invalid bytes32 hex: {val!r}")
    return bytes.fromhex(s[2:])


def normalize_bytes32(val: bytes | str) -> str:
    return "0x" + parse_bytes32(val).hex()


def normalize_signature_hex(sig: str) -> str:
    if not isinstance(sig, str) or not _SIG65_RE.match(sig.strip()):
        raise ValueError("signature must be 65-byte 0x-prefixed hex (130 hex chars)")
    return "0x" + sig.strip()[2:].lower()


def encode_uint256(value: int) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 out of range: {value!r}")
    return value.to_bytes(32, "big")


def encode_address(addr: str) -> bytes:
    return (b"\x00" * 12) + address_to_bytes(addr)


def encode_bytes32(val: bytes | str) -> bytes:
    return parse_bytes32(val)


def bounty_id_of(sponsor: str, salt: bytes | str) -> bytes:
    """Compute keccak256(abi.encode(sponsor, salt)) matching ShardBeeEscrow.bountyIdOf."""
    return keccak256(encode_address(sponsor) + encode_bytes32(salt))


def bounty_id_of_hex(sponsor: str, salt: bytes | str) -> str:
    return "0x" + bounty_id_of(sponsor, salt).hex()


def eip712_domain_separator(chain_id: int, verifying_contract: str) -> bytes:
    """Compute dynamic EIP-712 DOMAIN_SEPARATOR matching ShardBeeEscrow.DOMAIN_SEPARATOR()."""
    if isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id <= 0:
        raise ValueError(f"invalid chain_id: {chain_id!r}")
    return keccak256(
        EIP712_DOMAIN_TYPEHASH
        + ESCROW_NAME_HASH
        + ESCROW_VERSION_HASH
        + encode_uint256(chain_id)
        + encode_address(verifying_contract)
    )


def eip712_voucher_digest(
    chain_id: int,
    verifying_contract: str,
    bounty_id_bytes32: bytes | str,
    seeder: str,
    cumulative_amount: int,
) -> bytes:
    """Compute EIP-712 voucher digest matching ShardBeeEscrow.voucherDigest()."""
    domain_sep = eip712_domain_separator(chain_id, verifying_contract)
    struct_hash = keccak256(
        VOUCHER_TYPEHASH
        + encode_bytes32(bounty_id_bytes32)
        + encode_address(seeder)
        + encode_uint256(cumulative_amount)
    )
    return keccak256(b"\x19\x01" + domain_sep + struct_hash)


def predict_create2_address(
    creation_code: bytes,
    *,
    proxy: str = CREATE2_PROXY,
    salt: bytes | str = CREATE2_SALT,
) -> str:
    """Compute deterministic CREATE2 contract address (EIP-55 checksummed)."""
    raw = keccak256(
        b"\xff" + address_to_bytes(proxy) + parse_bytes32(salt) + keccak256(creation_code)
    )
    return to_checksum_address("0x" + raw[12:].hex())


def parse_decimal_to_atomic(amount_str: str, decimals: int = 6) -> int:
    """Convert canonical plain decimal string to integer atomic units using exact integer math."""
    if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0:
        raise ValueError(f"invalid decimals: {decimals!r}")
    if not isinstance(amount_str, str) or not _DEC_RE.match(amount_str.strip()):
        raise ValueError(f"invalid decimal amount: {amount_str!r}")
    s = amount_str.strip()
    if "." in s:
        whole_s, frac_s = s.split(".", 1)
    else:
        whole_s, frac_s = s, ""
    if len(frac_s) > decimals:
        raise ValueError(f"amount {amount_str!r} exceeds {decimals} decimals")
    whole = int(whole_s)
    frac = int(frac_s.ljust(decimals, "0")) if decimals > 0 else 0
    return whole * (10**decimals) + frac


def format_atomic_amount(atomic: int, decimals: int = 6) -> str:
    """Format non-negative integer atomic units as a canonical decimal string (trimming trailing zeros)."""
    if isinstance(atomic, bool) or not isinstance(atomic, int) or atomic < 0:
        raise ValueError(f"invalid atomic amount: {atomic!r}")
    if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0:
        raise ValueError(f"invalid decimals: {decimals!r}")
    if decimals == 0:
        return str(atomic)
    whole, frac = divmod(atomic, 10**decimals)
    if frac == 0:
        return str(whole)
    return f"{whole}.{frac:0{decimals}d}".rstrip("0")


@dataclass(frozen=True)
class EvmTokenSpec:
    symbol: str
    address: str
    decimals: int
    ticker: str  # e.g. "base/usdc"


@dataclass(frozen=True)
class EvmChainSpec:
    chain_id: int
    slug: str
    name: str
    short_name: str
    testnet: bool
    native_symbol: str
    explorer_url: str | None
    tokens: dict[str, EvmTokenSpec]  # keyed by uppercase symbol ("USDC", "USDT")
    default_contract: str | None = None


EVM_ESCROW_CHAINS: dict[int, EvmChainSpec] = {
    8453: EvmChainSpec(
        chain_id=8453,
        slug="base",
        name="Base",
        short_name="Base",
        testnet=False,
        native_symbol="ETH",
        explorer_url="https://basescan.org",
        tokens={
            "USDC": EvmTokenSpec(
                symbol="USDC",
                address="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                decimals=6,
                ticker="base/usdc",
            ),
        },
        default_contract=SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    ),
    42161: EvmChainSpec(
        chain_id=42161,
        slug="arbitrum",
        name="Arbitrum One",
        short_name="Arbitrum",
        testnet=False,
        native_symbol="ETH",
        explorer_url="https://arbiscan.io",
        tokens={
            "USDC": EvmTokenSpec(
                symbol="USDC",
                address="0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
                decimals=6,
                ticker="arbitrum/usdc",
            ),
            "USDT": EvmTokenSpec(
                symbol="USDT",
                address="0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
                decimals=6,
                ticker="arbitrum/usdt",
            ),
        },
        default_contract=SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    ),
    137: EvmChainSpec(
        chain_id=137,
        slug="polygon",
        name="Polygon PoS",
        short_name="Polygon",
        testnet=False,
        native_symbol="POL",
        explorer_url="https://polygonscan.com",
        tokens={
            "USDC": EvmTokenSpec(
                symbol="USDC",
                address="0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
                decimals=6,
                ticker="polygon/usdc",
            ),
            "USDT": EvmTokenSpec(
                symbol="USDT",
                address="0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
                decimals=6,
                ticker="polygon/usdt",
            ),
        },
        default_contract=SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    ),
    84532: EvmChainSpec(
        chain_id=84532,
        slug="base-sepolia",
        name="Base Sepolia",
        short_name="Base Sepolia",
        testnet=True,
        native_symbol="ETH",
        explorer_url="https://sepolia.basescan.org",
        tokens={
            "USDC": EvmTokenSpec(
                symbol="USDC",
                address="0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                decimals=6,
                ticker="base-sepolia/usdc",
            ),
        },
    ),
    31337: EvmChainSpec(
        chain_id=31337,
        slug="anvil",
        name="Anvil Local",
        short_name="Anvil",
        testnet=True,
        native_symbol="ETH",
        explorer_url=None,
        tokens={},
    ),
}

MAINNET_ESCROW_CHAIN_IDS: frozenset[int] = frozenset(
    cid for cid, spec in EVM_ESCROW_CHAINS.items() if not spec.testnet
)
TESTNET_ESCROW_CHAIN_IDS: frozenset[int] = frozenset(
    cid for cid, spec in EVM_ESCROW_CHAINS.items() if spec.testnet
)


@dataclass(frozen=True)
class PublicVerifierSpec:
    """One ShardBee public verifier identity (EVM signer address + Nostr identity)."""

    address: str
    npub: str
    nostr_pubkey: str = ""


# Production 2-of-3 public verifiers, sorted strictly ascending by EVM address, and the
# donation publisher npub. Keep in sync with PINNED_PUBLIC_VERIFIERS in donate.js.
PUBLIC_VERIFIERS: tuple[PublicVerifierSpec, ...] = (
    PublicVerifierSpec(
        address="0x04F1eFC8c78eE34BDf682C99E23273C66A1e4F09",
        npub="npub158pvkwxnemmkzxhjphsu2uftvkrdeg7fa9xw0hgeeshutfkhjmfs5rtptd",
        nostr_pubkey="a1c2cb38d3cef7611af20de1c5712b6586dca3c9e94ce7dd19cc2fc5a6d796d3",
    ),
    PublicVerifierSpec(
        address="0x553DeE20aEa6E2540B2eF90Ea93361E73b0b2946",
        npub="npub1exj4kn3qfwd60qzukq23g7n99ca7r4k24qlyflr3a6c46rnd7j5ss8kv7n",
        nostr_pubkey="c9a55b4e204b9ba7805cb015147a652e3be1d6caa83e44fc71eeb15d0e6df4a9",
    ),
    PublicVerifierSpec(
        address="0xcF5B03dd674FE2e3B53d70Acc770C2CD17234210",
        npub="npub1n2cuw22740jvvxnx59ajfq9gtlydm5uyvng9647f6xjydldp6jlsnyt7sc",
        nostr_pubkey="9ab1c7295eabe4c61a66a17b2480a85fc8ddd38464d05d57c9d1a446fda1d4bf",
    ),
)
PUBLIC_DONATION_PUBLISHER_NPUB: str = (
    "npub1acfajs0yaa4893zg6m9ygvwa5em7s498m4sumc56gsggl5urm5kq8l5ltx"
)


def validate_public_verifier_specs(
    verifiers: list[PublicVerifierSpec] | tuple[PublicVerifierSpec, ...],
    *,
    threshold: int = PUBLIC_VERIFIER_THRESHOLD,
    require_sorted: bool = True,
) -> tuple[PublicVerifierSpec, ...]:
    """Validate a 2-of-3 ShardBee public verifier set; fail closed on placeholders or bad ordering."""
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise TypeError("public verifier threshold must be an integer")
    if threshold != PUBLIC_VERIFIER_THRESHOLD:
        raise ValueError(
            f"public verifier threshold must be {PUBLIC_VERIFIER_THRESHOLD} (got {threshold})"
        )
    if len(verifiers) != PUBLIC_VERIFIER_COUNT:
        raise ValueError(
            f"ShardBee public verifiers are not configured (expected {PUBLIC_VERIFIER_COUNT} entries, got {len(verifiers)})"
        )
    norm_list: list[PublicVerifierSpec] = []
    seen_addrs: set[int] = set()
    seen_npubs: set[str] = set()
    seen_pks: set[str] = set()
    prev_int = 0
    for item in verifiers:
        if not isinstance(item, PublicVerifierSpec):
            raise TypeError("verifier entry must be a PublicVerifierSpec")
        addr = normalize_evm_address(item.address, require_checksum_if_mixed=True)
        if is_zero_address(addr):
            raise ValueError("public verifier EVM address must not be the zero address")
        addr_int = int(addr, 16)
        if addr_int in seen_addrs:
            raise ValueError(f"duplicate public verifier EVM address: {addr}")
        if require_sorted and addr_int <= prev_int:
            raise ValueError("public verifier addresses must be strictly ascending")
        seen_addrs.add(addr_int)
        prev_int = addr_int

        npub = item.npub.strip()
        if not _NPUB_RE.match(npub):
            raise ValueError(f"invalid public verifier npub: {item.npub!r}")
        if npub in seen_npubs:
            raise ValueError(f"duplicate public verifier npub: {npub}")
        seen_npubs.add(npub)

        pk = item.nostr_pubkey.strip().lower()
        if pk:
            if not is_valid_secp256k1_xonly_hex(pk):
                raise ValueError(f"invalid public verifier nostr_pubkey: {item.nostr_pubkey!r}")
            if pk in seen_pks:
                raise ValueError(f"duplicate public verifier nostr_pubkey: {pk}")
            seen_pks.add(pk)
        norm_list.append(PublicVerifierSpec(address=addr, npub=npub, nostr_pubkey=pk))

    if not require_sorted:
        norm_list.sort(key=lambda v: int(v.address, 16))
    return tuple(norm_list)


def is_public_verifier_set(
    verifiers: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    threshold: int,
    *,
    configured: tuple[PublicVerifierSpec, ...] | None = None,
) -> bool:
    """Return True iff (verifiers, threshold) matches the configured 2-of-3 ShardBee public verifier set."""
    if threshold != PUBLIC_VERIFIER_THRESHOLD or len(verifiers) != PUBLIC_VERIFIER_COUNT:
        return False
    ref_raw = PUBLIC_VERIFIERS if configured is None else configured
    try:
        ref = validate_public_verifier_specs(ref_raw, threshold=PUBLIC_VERIFIER_THRESHOLD)
    except (ValueError, TypeError):
        return False
    for got, exp in zip(verifiers, ref, strict=True):
        if not isinstance(got, dict):
            return False
        try:
            got_addr = normalize_evm_address(str(got.get("address") or ""))
        except ValueError:
            return False
        if got_addr != exp.address:
            return False
        got_pk = str(got.get("nostr_pubkey") or "").strip().lower()
        if exp.nostr_pubkey:
            if got_pk != exp.nostr_pubkey:
                return False
        elif not _HEX64_LOWER_RE.match(got_pk):
            return False
    return True


def get_chain_spec(chain_id: int) -> EvmChainSpec | None:
    if isinstance(chain_id, bool) or not isinstance(chain_id, int):
        return None
    return EVM_ESCROW_CHAINS.get(chain_id)


def get_chain_by_slug(slug: str, *, testnet: bool = False) -> EvmChainSpec:
    s = slug.strip().lower()
    if testnet:
        if s in ("base", "base-sepolia"):
            return EVM_ESCROW_CHAINS[84532]
        if s == "anvil":
            return EVM_ESCROW_CHAINS[31337]
        raise ValueError(
            f"no configured escrow testnet for chain {slug!r} (use base --testnet or anvil)"
        )
    for spec in EVM_ESCROW_CHAINS.values():
        if spec.slug == s:
            return spec
    raise ValueError(
        f"unsupported EVM escrow chain {slug!r} (expected base, arbitrum, polygon, base-sepolia, or anvil)"
    )


def is_testnet_chain(chain_id: int) -> bool:
    spec = get_chain_spec(chain_id)
    return True if spec is None else spec.testnet


def resolve_token_spec(chain_id: int, asset_or_ticker: str) -> EvmTokenSpec | None:
    """Resolve canonical token spec by symbol ('USDC'/'USDT') or chain ticker ('base/usdc')."""
    spec = get_chain_spec(chain_id)
    if spec is None:
        return None
    raw = asset_or_ticker.strip()
    sym = raw.split("/", 1)[1].upper() if "/" in raw else raw.upper()
    return spec.tokens.get(sym)


def token_decimals_for(chain_id: int, token_address: str, chain_asset: str = "") -> int:
    """Return canonical decimals for known tokens (default 6 for USDC/USDT stablecoins)."""
    spec = get_chain_spec(chain_id)
    if spec is not None:
        try:
            norm = normalize_evm_address(token_address, require_checksum_if_mixed=False)
        except ValueError:
            norm = ""
        for tok in spec.tokens.values():
            if tok.address.lower() == norm.lower():
                return tok.decimals
        if chain_asset:
            t = resolve_token_spec(chain_id, chain_asset)
            if t is not None:
                return t.decimals
    return 6


def token_address_matches_registry(chain_id: int, chain_asset: str, token_address: str) -> bool:
    """For mainnet/testnet chains with canonical tokens, verify token_address matches the registry."""
    spec = get_chain_spec(chain_id)
    if spec is None:
        return False
    if chain_id == 31337:
        return is_valid_evm_address(token_address) and not is_zero_address(token_address)
    tok = resolve_token_spec(chain_id, chain_asset)
    if tok is None:
        return False
    return (
        tok.ticker == chain_asset.strip().lower()
        and normalize_evm_address(token_address, require_checksum_if_mixed=False).lower()
        == tok.address.lower()
    )


def resolve_token_by_address(chain_id: int, token_address: str) -> EvmTokenSpec | None:
    """Resolve canonical token spec on chain_id by contract address."""
    spec = get_chain_spec(chain_id)
    if spec is None:
        return None
    try:
        norm = normalize_evm_address(token_address, require_checksum_if_mixed=False)
    except ValueError:
        return None
    for tok in spec.tokens.values():
        if tok.address.lower() == norm.lower():
            return tok
    return None


# ---------------------------------------------------------------------------
# Pure-stdlib ABI selectors, event topics, encoders, and decoders (D7)
# ---------------------------------------------------------------------------

SEL_ERC20_APPROVE = keccak256(b"approve(address,uint256)")[:4]
SEL_ERC20_TRANSFER = keccak256(b"transfer(address,uint256)")[:4]
SEL_ERC20_TRANSFER_FROM = keccak256(b"transferFrom(address,address,uint256)")[:4]
SEL_ERC20_BALANCE_OF = keccak256(b"balanceOf(address)")[:4]
SEL_ERC20_ALLOWANCE = keccak256(b"allowance(address,address)")[:4]
SEL_ERC20_DECIMALS = keccak256(b"decimals()")[:4]

SEL_CREATE_BOUNTY = keccak256(b"createBounty(bytes32,address,uint256,uint64,address[],uint8)")[:4]
SEL_CLAIM = keccak256(b"claim(bytes32,address,uint256,bytes[])")[:4]
SEL_RECLAIM = keccak256(b"reclaim(bytes32)")[:4]
SEL_GET_BOUNTY = keccak256(b"getBounty(bytes32)")[:4]
SEL_CLAIMED = keccak256(b"claimed(bytes32,address)")[:4]
SEL_DOMAIN_SEPARATOR = keccak256(b"DOMAIN_SEPARATOR()")[:4]
SEL_VOUCHER_DIGEST = keccak256(b"voucherDigest(bytes32,address,uint256)")[:4]
SEL_BOUNTY_ID_OF = keccak256(b"bountyIdOf(address,bytes32)")[:4]

TOPIC_BOUNTY_CREATED = keccak256(
    b"BountyCreated(bytes32,address,address,uint256,uint64,uint8,address[])"
)
TOPIC_BOUNTY_CREATED_HEX = "0x" + TOPIC_BOUNTY_CREATED.hex()
TOPIC_CLAIMED = keccak256(b"Claimed(bytes32,address,uint256,uint256)")
TOPIC_RECLAIMED = keccak256(b"Reclaimed(bytes32,address,uint256)")


@dataclass(frozen=True)
class OnChainBounty:
    sponsor: str
    claim_deadline: int
    threshold: int
    token: str
    deposited: int
    remaining: int
    verifiers: tuple[str, ...]

    @property
    def exists(self) -> bool:
        return self.sponsor != ZERO_ADDRESS


@dataclass(frozen=True)
class CreateBountyCall:
    salt: str  # 0x-prefixed 64 lowercase hex
    token: str  # EIP-55 checksummed
    amount: int
    claim_deadline: int
    verifiers: tuple[str, ...]
    threshold: int


@dataclass(frozen=True)
class BountyCreatedEvent:
    bounty_id_bytes32: str  # 0x-prefixed 64 lowercase hex
    sponsor: str  # EIP-55 checksummed
    token: str  # EIP-55 checksummed
    amount: int
    claim_deadline: int
    threshold: int
    verifiers: tuple[str, ...]
    contract: str = ""
    block_number: int = 0
    block_hash: str = ""
    tx_hash: str = ""
    log_index: int = 0


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def encode_erc20_approve(spender: str, amount: int) -> bytes:
    return SEL_ERC20_APPROVE + encode_address(spender) + encode_uint256(amount)


def encode_erc20_transfer(to: str, amount: int) -> bytes:
    return SEL_ERC20_TRANSFER + encode_address(to) + encode_uint256(amount)


def encode_erc20_balance_of(account: str) -> bytes:
    return SEL_ERC20_BALANCE_OF + encode_address(account)


def encode_erc20_allowance(owner: str, spender: str) -> bytes:
    return SEL_ERC20_ALLOWANCE + encode_address(owner) + encode_address(spender)


def encode_erc20_decimals() -> bytes:
    return SEL_ERC20_DECIMALS


def encode_bounty_id_of(sponsor: str, salt: bytes | str) -> bytes:
    return SEL_BOUNTY_ID_OF + encode_address(sponsor) + encode_bytes32(salt)


def encode_domain_separator() -> bytes:
    return SEL_DOMAIN_SEPARATOR


def encode_voucher_digest(
    bounty_id_bytes32: bytes | str, seeder: str, cumulative_amount: int
) -> bytes:
    return (
        SEL_VOUCHER_DIGEST
        + encode_bytes32(bounty_id_bytes32)
        + encode_address(seeder)
        + encode_uint256(cumulative_amount)
    )


def encode_get_bounty(bounty_id_bytes32: bytes | str) -> bytes:
    return SEL_GET_BOUNTY + encode_bytes32(bounty_id_bytes32)


def encode_claimed(bounty_id_bytes32: bytes | str, seeder: str) -> bytes:
    return SEL_CLAIMED + encode_bytes32(bounty_id_bytes32) + encode_address(seeder)


def encode_reclaim(bounty_id_bytes32: bytes | str) -> bytes:
    return SEL_RECLAIM + encode_bytes32(bounty_id_bytes32)


def encode_create_bounty(
    salt: bytes | str,
    token: str,
    amount: int,
    claim_deadline: int,
    verifiers: list[str] | tuple[str, ...],
    threshold: int,
) -> bytes:
    """ABI-encode createBounty(bytes32,address,uint256,uint64,address[],uint8)."""
    if claim_deadline < 0 or claim_deadline >= (1 << 64):
        raise ValueError(f"claim_deadline out of uint64 range: {claim_deadline}")
    if threshold < 0 or threshold >= 256:
        raise ValueError(f"threshold out of uint8 range: {threshold}")
    # 6 head words = 192 bytes; verifiers dynamic array starts at offset 192 (0xc0)
    head = (
        encode_bytes32(salt)
        + encode_address(token)
        + encode_uint256(amount)
        + encode_uint256(claim_deadline)
        + encode_uint256(6 * 32)
        + encode_uint256(threshold)
    )
    tail = encode_uint256(len(verifiers)) + b"".join(encode_address(v) for v in verifiers)
    return SEL_CREATE_BOUNTY + head + tail


def encode_claim(
    bounty_id_bytes32: bytes | str,
    seeder: str,
    cumulative_amount: int,
    sigs: list[str | bytes] | tuple[str | bytes, ...],
) -> bytes:
    """ABI-encode claim(bytes32,address,uint256,bytes[])."""
    sig_bytes_list: list[bytes] = []
    for s in sigs:
        if isinstance(s, (bytes, bytearray)):
            sig_bytes_list.append(bytes(s))
        elif isinstance(s, str):
            norm = normalize_signature_hex(s)
            sig_bytes_list.append(bytes.fromhex(norm[2:]))
        else:
            raise ValueError("invalid signature item")

    head = (
        encode_bytes32(bounty_id_bytes32)
        + encode_address(seeder)
        + encode_uint256(cumulative_amount)
        + encode_uint256(4 * 32)
    )
    n = len(sig_bytes_list)
    offsets: list[bytes] = []
    elems: list[bytes] = []
    cur_off = n * 32
    for sb in sig_bytes_list:
        offsets.append(encode_uint256(cur_off))
        enc_elem = encode_uint256(len(sb)) + _pad32(sb)
        elems.append(enc_elem)
        cur_off += len(enc_elem)
    tail = encode_uint256(n) + b"".join(offsets) + b"".join(elems)
    return SEL_CLAIM + head + tail


def decode_uint256(data: bytes) -> int:
    if len(data) < 32:
        raise ValueError(f"expected >=32 bytes for uint256, got {len(data)}")
    return int.from_bytes(data[:32], "big")


def decode_bytes32(data: bytes) -> bytes:
    if len(data) < 32:
        raise ValueError(f"expected >=32 bytes for bytes32, got {len(data)}")
    return data[:32]


def _decode_address_word(word: bytes) -> str:
    if len(word) != 32:
        raise ValueError("expected 32-byte address word")
    return to_checksum_address("0x" + word[12:32].hex())


def _decode_strict_address_word(word: bytes) -> str:
    if len(word) != 32 or word[:12] != (b"\x00" * 12):
        raise ValueError("invalid ABI address word (non-zero high bytes)")
    return to_checksum_address("0x" + word[12:32].hex())


def decode_get_bounty(data: bytes) -> OnChainBounty:
    """ABI-decode getBounty(bytes32) -> (address,uint64,uint8,address,uint256,uint256,address[])."""
    if len(data) < 7 * 32:
        raise ValueError(f"truncated getBounty return data ({len(data)} bytes)")
    sponsor = _decode_address_word(data[0:32])
    claim_deadline = int.from_bytes(data[32:64], "big")
    threshold = int.from_bytes(data[64:96], "big")
    token = _decode_address_word(data[96:128])
    deposited = int.from_bytes(data[128:160], "big")
    remaining = int.from_bytes(data[160:192], "big")
    verifiers_off = int.from_bytes(data[192:224], "big")
    if verifiers_off + 32 > len(data):
        raise ValueError("invalid verifiers offset in getBounty return data")
    vlen = int.from_bytes(data[verifiers_off : verifiers_off + 32], "big")
    start = verifiers_off + 32
    if start + vlen * 32 > len(data):
        raise ValueError("truncated verifiers array in getBounty return data")
    verifiers = tuple(
        _decode_address_word(data[start + i * 32 : start + (i + 1) * 32]) for i in range(vlen)
    )
    return OnChainBounty(
        sponsor=sponsor,
        claim_deadline=claim_deadline,
        threshold=threshold,
        token=token,
        deposited=deposited,
        remaining=remaining,
        verifiers=verifiers,
    )


def _hex_to_bytes(data: bytes | str) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str):
        s = data.strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        return bytes.fromhex(s)
    raise ValueError("expected bytes or 0x-hex string")


def decode_create_bounty_calldata(data: bytes | str) -> CreateBountyCall | None:
    """Decode direct ShardBeeEscrow.createBounty(...) calldata, returning None if not a valid direct call."""
    try:
        raw = _hex_to_bytes(data)
    except ValueError:
        return None
    if len(raw) < 4 + 7 * 32 or raw[:4] != SEL_CREATE_BOUNTY:
        return None
    body = raw[4:]
    try:
        salt = "0x" + body[0:32].hex()
        token = _decode_strict_address_word(body[32:64])
        amount = int.from_bytes(body[64:96], "big")
        claim_deadline = int.from_bytes(body[96:128], "big")
        verifiers_off = int.from_bytes(body[128:160], "big")
        threshold = int.from_bytes(body[160:192], "big")
        if claim_deadline >= (1 << 64) or threshold >= 256:
            return None
        if verifiers_off < 6 * 32 or verifiers_off % 32 != 0 or verifiers_off + 32 > len(body):
            return None
        vlen = int.from_bytes(body[verifiers_off : verifiers_off + 32], "big")
        if vlen > ESCROW_MAX_VERIFIERS:
            return None
        start = verifiers_off + 32
        if start + vlen * 32 > len(body):
            return None
        verifiers = tuple(
            _decode_strict_address_word(body[start + i * 32 : start + (i + 1) * 32])
            for i in range(vlen)
        )
    except ValueError:
        return None
    return CreateBountyCall(
        salt=salt,
        token=token,
        amount=amount,
        claim_deadline=claim_deadline,
        verifiers=verifiers,
        threshold=threshold,
    )


def _parse_rpc_int(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        return int(s, 16) if s.startswith(("0x", "0X")) else int(s)
    raise ValueError(f"invalid RPC integer: {val!r}")


def decode_bounty_created_log(log: dict[str, Any]) -> BountyCreatedEvent:
    """Decode an Ethereum BountyCreated log object returned by eth_getLogs."""
    if not isinstance(log, dict):
        raise TypeError("log must be a dict")
    topics = log.get("topics")
    if not isinstance(topics, list) or len(topics) != 4:
        raise ValueError("BountyCreated log must have 4 topics")
    if normalize_bytes32(str(topics[0])) != TOPIC_BOUNTY_CREATED_HEX:
        raise ValueError(f"unexpected topic0 for BountyCreated: {topics[0]!r}")
    bounty_id_bytes32 = normalize_bytes32(str(topics[1]))
    sponsor = _decode_strict_address_word(parse_bytes32(str(topics[2])))
    token = _decode_strict_address_word(parse_bytes32(str(topics[3])))

    data = _hex_to_bytes(str(log.get("data") or "0x"))
    if len(data) < 5 * 32:
        raise ValueError(f"truncated BountyCreated log data ({len(data)} bytes)")
    amount = int.from_bytes(data[0:32], "big")
    claim_deadline = int.from_bytes(data[32:64], "big")
    threshold = int.from_bytes(data[64:96], "big")
    verifiers_off = int.from_bytes(data[96:128], "big")
    if claim_deadline >= (1 << 64) or threshold >= 256:
        raise ValueError("BountyCreated log fields out of range")
    if verifiers_off < 4 * 32 or verifiers_off % 32 != 0 or verifiers_off + 32 > len(data):
        raise ValueError("invalid verifiers offset in BountyCreated log")
    vlen = int.from_bytes(data[verifiers_off : verifiers_off + 32], "big")
    if vlen > ESCROW_MAX_VERIFIERS:
        raise ValueError(f"unexpected verifier count in BountyCreated log: {vlen}")
    start = verifiers_off + 32
    if start + vlen * 32 > len(data):
        raise ValueError("truncated verifiers array in BountyCreated log")
    verifiers = tuple(
        _decode_strict_address_word(data[start + i * 32 : start + (i + 1) * 32])
        for i in range(vlen)
    )
    contract = ""
    if log.get("address"):
        contract = normalize_evm_address(str(log["address"]), require_checksum_if_mixed=False)
    block_number = _parse_rpc_int(log["blockNumber"]) if log.get("blockNumber") is not None else 0
    block_hash = normalize_bytes32(str(log["blockHash"])) if log.get("blockHash") else ""
    tx_hash = normalize_bytes32(str(log["transactionHash"])) if log.get("transactionHash") else ""
    log_index = _parse_rpc_int(log["logIndex"]) if log.get("logIndex") is not None else 0
    return BountyCreatedEvent(
        bounty_id_bytes32=bounty_id_bytes32,
        sponsor=sponsor,
        token=token,
        amount=amount,
        claim_deadline=claim_deadline,
        threshold=threshold,
        verifiers=verifiers,
        contract=contract,
        block_number=block_number,
        block_hash=block_hash,
        tx_hash=tx_hash,
        log_index=log_index,
    )
