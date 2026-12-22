"""Zero-dep EVM escrow client: coincurve EIP-712 vouchers, ABI codec, RLP/EIP-1559 TX signing, SSRF-safe JSON-RPC.

Uses only stdlib, shardbee.evm, shardbee.safety, coincurve (21.0.0), and aiohttp.
Never imported by shardbee.catalog or shardbee.bounty.events.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp
import aiohttp.abc
import coincurve

from shardbee import evm as _evm
from shardbee import safety
from shardbee.evm import (
    SECP256K1_HALF_N,
    SECP256K1_N,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    SHARDBEE_ESCROW_RUNTIME_CODE_HASH,
    ZERO_ADDRESS,
    OnChainBounty,
    address_to_bytes,
    decode_bytes32,
    decode_get_bounty,
    decode_uint256,
    eip712_voucher_digest,
    encode_claimed,
    encode_domain_separator,
    encode_erc20_balance_of,
    encode_erc20_decimals,
    encode_get_bounty,
    encode_voucher_digest,
    keccak256,
    normalize_bytes32,
    normalize_evm_address,
    normalize_signature_hex,
    parse_bytes32,
    to_checksum_address,
)

# Re-exported from pure-stdlib shardbee.evm
SEL_ERC20_APPROVE = _evm.SEL_ERC20_APPROVE
SEL_ERC20_TRANSFER = _evm.SEL_ERC20_TRANSFER
SEL_ERC20_TRANSFER_FROM = _evm.SEL_ERC20_TRANSFER_FROM
SEL_ERC20_BALANCE_OF = _evm.SEL_ERC20_BALANCE_OF
SEL_ERC20_ALLOWANCE = _evm.SEL_ERC20_ALLOWANCE
SEL_ERC20_DECIMALS = _evm.SEL_ERC20_DECIMALS
SEL_CREATE_BOUNTY = _evm.SEL_CREATE_BOUNTY
SEL_CLAIM = _evm.SEL_CLAIM
SEL_RECLAIM = _evm.SEL_RECLAIM
SEL_GET_BOUNTY = _evm.SEL_GET_BOUNTY
SEL_CLAIMED = _evm.SEL_CLAIMED
SEL_DOMAIN_SEPARATOR = _evm.SEL_DOMAIN_SEPARATOR
SEL_VOUCHER_DIGEST = _evm.SEL_VOUCHER_DIGEST
SEL_BOUNTY_ID_OF = _evm.SEL_BOUNTY_ID_OF
TOPIC_BOUNTY_CREATED = _evm.TOPIC_BOUNTY_CREATED
TOPIC_BOUNTY_CREATED_HEX = _evm.TOPIC_BOUNTY_CREATED_HEX
BountyCreatedEvent = _evm.BountyCreatedEvent
CreateBountyCall = _evm.CreateBountyCall
_pad32 = _evm._pad32
_decode_address_word = _evm._decode_address_word
encode_address = _evm.encode_address
encode_bytes32 = _evm.encode_bytes32
encode_uint256 = _evm.encode_uint256
encode_erc20_approve = _evm.encode_erc20_approve
encode_erc20_transfer = _evm.encode_erc20_transfer
encode_erc20_allowance = _evm.encode_erc20_allowance
encode_bounty_id_of = _evm.encode_bounty_id_of
encode_reclaim = _evm.encode_reclaim
encode_create_bounty = _evm.encode_create_bounty
encode_claim = _evm.encode_claim
decode_create_bounty_calldata = _evm.decode_create_bounty_calldata
decode_bounty_created_log = _evm.decode_bounty_created_log

MAX_RPC_RESPONSE_BYTES = 1024 * 1024  # 1 MiB cap (D4)
DEFAULT_RPC_TIMEOUT_S = 15.0

_CUSTOM_ERRORS: dict[bytes, str] = {
    keccak256(f"{name}()".encode("ascii"))[:4]: f"{name}()"
    for name in (
        "Reentrant",
        "BountyExists",
        "BountyNotFound",
        "InvalidAmount",
        "InvalidToken",
        "InvalidDeadline",
        "InvalidVerifiers",
        "InvalidThreshold",
        "InvalidSeeder",
        "ClaimWindowClosed",
        "ClaimWindowOpen",
        "Unauthorized",
        "NothingToClaim",
        "NothingToReclaim",
        "InsufficientRemaining",
        "InvalidSignature",
        "FeeOnTransferUnsupported",
        "TransferFailed",
    )
}


class EscrowError(RuntimeError):
    """Base error for on-chain escrow operations."""


class EscrowRpcError(EscrowError):
    """Raised when an EVM JSON-RPC call fails, reverts, or returns invalid data."""

    def __init__(self, message: str, *, code: int | None = None, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.data = data


class EscrowVerificationError(EscrowError):
    """Raised when on-chain escrow state does not match signed offer terms."""


# ---------------------------------------------------------------------------
# Key generation, persistence (0600), and coincurve EIP-712 signing/recovery
# ---------------------------------------------------------------------------


def parse_evm_privkey(privkey: bytes | str) -> bytes:
    """Validate and return a 32-byte secp256k1 private key."""
    if isinstance(privkey, (bytes, bytearray)):
        raw = bytes(privkey)
    elif isinstance(privkey, str):
        s = privkey.strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        if len(s) != 64:
            raise ValueError("EVM private key must be 32 bytes (64 hex chars)")
        raw = bytes.fromhex(s)
    else:
        raise ValueError("invalid EVM private key type")
    if len(raw) != 32:
        raise ValueError("EVM private key must be 32 bytes")
    val = int.from_bytes(raw, "big")
    if val < 1 or val >= SECP256K1_N:
        raise ValueError("EVM private key out of secp256k1 scalar range")
    return raw


def generate_evm_privkey() -> bytes:
    while True:
        raw = secrets.token_bytes(32)
        val = int.from_bytes(raw, "big")
        if 1 <= val < SECP256K1_N:
            return raw


def evm_address_from_privkey(privkey: bytes | str) -> str:
    """Derive EIP-55 checksummed EVM address from a 32-byte secp256k1 private key."""
    raw = parse_evm_privkey(privkey)
    uncompressed = coincurve.PrivateKey(raw).public_key.format(compressed=False)
    if len(uncompressed) != 65 or uncompressed[0] != 0x04:
        raise EscrowError("unexpected secp256k1 uncompressed public key format")
    return to_checksum_address("0x" + keccak256(uncompressed[1:])[12:].hex())


def verifier_key_path(config_dir: Path) -> Path:
    return Path(config_dir) / "verifier_evm.key"


def save_verifier_privkey(config_dir: Path, privkey: bytes | str, *, force: bool = False) -> Path:
    """Persist verifier EVM private key at config_dir/verifier_evm.key with mode 0600."""
    raw = parse_evm_privkey(privkey)
    cfg = Path(config_dir)
    cfg.mkdir(parents=True, exist_ok=True)
    path = verifier_key_path(cfg)
    if path.exists() and not force:
        raise FileExistsError(
            f"verifier EVM key already exists at {path} (pass --force to overwrite)"
        )
    tmp = cfg / f".verifier_evm.key.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (raw.hex() + "\n").encode("ascii"))
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


def load_verifier_privkey(config_dir: Path) -> bytes:
    path = verifier_key_path(config_dir)
    if not path.is_file():
        raise FileNotFoundError(
            f"verifier EVM key not found at {path}; run `shardbee escrow keygen` first"
        )
    return parse_evm_privkey(path.read_text(encoding="ascii").strip())


def sign_digest_secp256k1(privkey: bytes | str, digest: bytes) -> tuple[int, int, int]:
    """Sign a 32-byte digest via coincurve.sign_recoverable(hasher=None), enforcing low-s."""
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    raw = parse_evm_privkey(privkey)
    sig65 = coincurve.PrivateKey(raw).sign_recoverable(digest, hasher=None)
    if len(sig65) != 65:
        raise EscrowError("unexpected recoverable signature length")
    r = int.from_bytes(sig65[0:32], "big")
    s = int.from_bytes(sig65[32:64], "big")
    recid = sig65[64]
    if recid not in (0, 1):
        raise EscrowError(f"unexpected recovery id {recid}")
    if s > SECP256K1_HALF_N:
        s = SECP256K1_N - s
        recid ^= 1
    if r == 0 or s == 0 or s > SECP256K1_HALF_N:
        raise EscrowError("invalid secp256k1 signature components")
    return r, s, recid


def sign_voucher(
    privkey: bytes | str,
    *,
    chain_id: int,
    contract: str,
    bounty_id_bytes32: bytes | str,
    seeder: str,
    cumulative_amount: int,
) -> str:
    """Sign an EIP-712 ShardBeeEscrow Voucher returning 0x-prefixed 65-byte low-s hex."""
    digest = eip712_voucher_digest(chain_id, contract, bounty_id_bytes32, seeder, cumulative_amount)
    r, s, recid = sign_digest_secp256k1(privkey, digest)
    v = recid + 27
    return "0x" + (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])).hex()


def recover_voucher_signer(
    signature_hex: str,
    *,
    chain_id: int,
    contract: str,
    bounty_id_bytes32: bytes | str,
    seeder: str,
    cumulative_amount: int,
) -> str:
    """Recover EIP-55 signer address from a 65-byte voucher signature, enforcing strict low-s & v in {27, 28}."""
    norm = normalize_signature_hex(signature_hex)
    sig = bytes.fromhex(norm[2:])
    r = int.from_bytes(sig[0:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    v = sig[64]
    if r == 0 or r >= SECP256K1_N or s == 0 or s > SECP256K1_HALF_N or v not in (27, 28):
        raise ValueError("invalid voucher signature (r/s/v or high-s rejected)")
    digest = eip712_voucher_digest(chain_id, contract, bounty_id_bytes32, seeder, cumulative_amount)
    rec_sig = sig[0:64] + bytes([v - 27])
    try:
        pub = coincurve.PublicKey.from_signature_and_message(rec_sig, digest, hasher=None)
    except Exception as exc:
        raise ValueError(f"ECDSA recovery failed: {exc}") from exc
    uncompressed = pub.format(compressed=False)
    if len(uncompressed) != 65 or uncompressed[0] != 0x04:
        raise ValueError("recovered invalid public key")
    addr = to_checksum_address("0x" + keccak256(uncompressed[1:])[12:].hex())
    if addr == ZERO_ADDRESS:
        raise ValueError("recovered zero address")
    return addr


# ---------------------------------------------------------------------------
# Purpose-built ABI error decoder (encoders/decoders live in shardbee.evm and are re-exported above)
# ---------------------------------------------------------------------------


def decode_revert_error(revert_data: bytes | str | None) -> str:
    """Decode ShardBeeEscrow custom errors or standard Error(string)/Panic(uint256)."""
    if not revert_data:
        return "execution reverted"
    if isinstance(revert_data, str):
        s = revert_data.strip()
        if not s.startswith(("0x", "0X")):
            return s
        try:
            raw = bytes.fromhex(s[2:])
        except ValueError:
            return s
    else:
        raw = bytes(revert_data)
    if len(raw) < 4:
        return f"execution reverted (0x{raw.hex()})"
    sel = raw[:4]
    if sel in _CUSTOM_ERRORS:
        return _CUSTOM_ERRORS[sel]
    if sel == b"\x08\xc3\x79\xa0" and len(raw) >= 68:  # Error(string)
        try:
            off = int.from_bytes(raw[4:36], "big")
            slen = int.from_bytes(raw[4 + off : 36 + off], "big")
            msg = raw[36 + off : 36 + off + slen].decode("utf-8", errors="replace")
            return f"Error({msg})"
        except Exception:
            pass
    if sel == b"\x4e\x48\x7b\x71" and len(raw) >= 36:  # Panic(uint256)
        return f"Panic(0x{int.from_bytes(raw[4:36], 'big'):x})"
    return f"revert selector 0x{sel.hex()}"


# ---------------------------------------------------------------------------
# Minimal RLP encoder & EIP-1559 (Type 0x02) direct transaction signer (~60 LOC)
# ---------------------------------------------------------------------------


def _rlp_encode_len(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([length + offset])
    bl = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([len(bl) + offset + 55]) + bl


def rlp_encode(item: Any) -> bytes:
    """Minimal canonical Ethereum RLP encoder supporting int, bytes, and list/tuple."""
    if isinstance(item, int) and not isinstance(item, bool):
        if item < 0:
            raise ValueError("RLP cannot encode negative integer")
        raw = b"" if item == 0 else item.to_bytes((item.bit_length() + 7) // 8, "big")
        return rlp_encode(raw)
    if isinstance(item, (bytes, bytearray)):
        raw = bytes(item)
        if len(raw) == 1 and raw[0] < 0x80:
            return raw
        return _rlp_encode_len(len(raw), 0x80) + raw
    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(el) for el in item)
        return _rlp_encode_len(len(payload), 0xC0) + payload
    raise TypeError(f"unsupported RLP type: {type(item).__name__}")


def sign_eip1559_tx(
    *,
    privkey: bytes | str,
    chain_id: int,
    nonce: int,
    max_priority_fee_per_gas: int,
    max_fee_per_gas: int,
    gas_limit: int,
    to: str | None,
    value: int = 0,
    data: bytes = b"",
    access_list: Sequence[Any] = (),
) -> tuple[bytes, str]:
    """Sign an EIP-1559 (Type 0x02) transaction; returns (raw_tx_bytes, tx_hash_hex)."""
    for name, val in (
        ("chain_id", chain_id),
        ("nonce", nonce),
        ("max_priority_fee_per_gas", max_priority_fee_per_gas),
        ("max_fee_per_gas", max_fee_per_gas),
        ("gas_limit", gas_limit),
        ("value", value),
    ):
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"{name} must be an integer")
    if chain_id <= 0:
        raise ValueError(f"chain_id must be positive, got {chain_id}")
    if nonce < 0:
        raise ValueError(f"nonce must be non-negative, got {nonce}")
    if gas_limit <= 0:
        raise ValueError(f"gas_limit must be positive, got {gas_limit}")
    if value < 0:
        raise ValueError(f"value must be non-negative, got {value}")
    if max_priority_fee_per_gas < 0 or max_fee_per_gas < 0:
        raise ValueError("gas fees must be non-negative")
    if max_priority_fee_per_gas > max_fee_per_gas:
        raise ValueError(
            f"max_priority_fee_per_gas ({max_priority_fee_per_gas}) exceeds max_fee_per_gas ({max_fee_per_gas})"
        )
    to_bytes = b"" if to is None else address_to_bytes(to)
    fields: list[Any] = [
        chain_id,
        nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit,
        to_bytes,
        value,
        bytes(data),
        list(access_list),
    ]
    unsigned = b"\x02" + rlp_encode(fields)
    r, s, y_parity = sign_digest_secp256k1(privkey, keccak256(unsigned))
    raw_tx = b"\x02" + rlp_encode([*fields, y_parity, r, s])
    return raw_tx, "0x" + keccak256(raw_tx).hex()


# ---------------------------------------------------------------------------
# SSRF-safe async JSON-RPC client over aiohttp (D4)
# ---------------------------------------------------------------------------


class _PinnedResolver(aiohttp.abc.AbstractResolver):
    """Resolver pinned to safety.resolve_url_ips validated addresses (prevents DNS rebinding)."""

    def __init__(self, expected_host: str, pinned_ips: list[str]) -> None:
        self._expected_host = expected_host.lower().strip("[]")
        self._pinned_ips = list(dict.fromkeys(pinned_ips))

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[aiohttp.abc.ResolveResult]:
        if host.lower().strip("[]") != self._expected_host:
            raise safety.SSRFError(f"unexpected redirect/host resolution attempt: {host!r}")
        results: list[aiohttp.abc.ResolveResult] = []
        for ip in self._pinned_ips:
            ip_family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            if family not in (socket.AF_UNSPEC, ip_family):
                continue
            results.append(
                {
                    "hostname": host,
                    "host": ip,
                    "port": port,
                    "family": ip_family,
                    "proto": 0,
                    "flags": socket.AI_NUMERICHOST,
                }
            )
        if not results:
            for ip in self._pinned_ips:
                results.append(
                    {
                        "hostname": host,
                        "host": ip,
                        "port": port,
                        "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                        "proto": 0,
                        "flags": socket.AI_NUMERICHOST,
                    }
                )
        return results

    async def close(self) -> None:
        return None


def _hex_to_int(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str) and val.startswith(("0x", "0X")):
        return int(val, 16)
    raise EscrowRpcError(f"expected hex quantity, got {val!r}")


def _hex_to_bytes(val: Any) -> bytes:
    if not isinstance(val, str) or not val.startswith(("0x", "0X")):
        raise EscrowRpcError(f"expected 0x-hex string, got {val!r}")
    body = val[2:]
    if len(body) % 2 == 1:
        body = "0" + body
    try:
        return bytes.fromhex(body)
    except ValueError as exc:
        raise EscrowRpcError(f"malformed hex string from RPC: {exc}") from exc


class EvmRpcClient:
    """SSRF-safe async EVM JSON-RPC client over aiohttp (no redirects, 15s timeout, 1 MiB cap)."""

    def __init__(
        self,
        rpc_url: str,
        *,
        timeout: float = DEFAULT_RPC_TIMEOUT_S,
        max_bytes: int = MAX_RPC_RESPONSE_BYTES,
        allow_loopback: bool = False,
        resolver: Callable[[str, int], Iterable[str]] | None = None,
    ) -> None:
        if not isinstance(rpc_url, str) or not rpc_url.strip():
            raise ValueError("rpc_url must be a non-empty URL")
        self.rpc_url = rpc_url.strip()
        p = urlsplit(self.rpc_url)
        scheme = p.scheme.lower()
        if scheme not in ("http", "https"):
            raise safety.SSRFError(f"RPC URL must use https (or loopback http): {self.rpc_url!r}")
        if scheme == "http" and not allow_loopback:
            raise safety.SSRFError(
                f"plain http RPC URL rejected unless loopback explicitly enabled: {self.rpc_url!r}"
            )
        self.timeout = float(timeout)
        self.max_bytes = int(max_bytes)
        self.allow_loopback = bool(allow_loopback)
        self._custom_resolver = resolver
        self._req_id = 0

    def _validate_and_resolve(self) -> tuple[str, list[str]]:
        p = urlsplit(self.rpc_url)
        host = p.hostname or ""
        ips = safety.resolve_url_ips(
            self.rpc_url,
            allow_loopback=self.allow_loopback,
            allowed_schemes=frozenset({"http", "https"}),
            resolver=self._custom_resolver,
        )
        if p.scheme.lower() == "http":
            # Even with allow_loopback=True, refuse plain HTTP to non-loopback IPs.
            import ipaddress

            for ip in ips:
                if not ipaddress.ip_address(ip).is_loopback:
                    raise safety.SSRFError(f"plain http RPC disallowed for non-loopback IP {ip}")
        return host, ips

    async def call(self, method: str, params: list[Any] | None = None) -> Any:
        try:
            host, ips = self._validate_and_resolve()
        except safety.DNSResolutionError as exc:
            raise EscrowRpcError(f"RPC DNS error on {method}: {exc}") from exc
        self._req_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": method,
            "params": [] if params is None else params,
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        connector = aiohttp.TCPConnector(resolver=_PinnedResolver(host, ips), force_close=True)
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        try:
            async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                async with session.post(
                    self.rpc_url,
                    data=body,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                    allow_redirects=False,
                ) as resp:
                    if resp.status in (301, 302, 303, 307, 308):
                        raise safety.SSRFError(f"RPC redirect disallowed (HTTP {resp.status})")
                    buf = bytearray()
                    async for chunk in resp.content.iter_chunked(16384):
                        buf.extend(chunk)
                        if len(buf) > self.max_bytes:
                            raise EscrowRpcError(
                                f"RPC response exceeded {self.max_bytes} byte limit"
                            )
                    if resp.status >= 400:
                        snippet = buf[:256].decode("utf-8", errors="replace")
                        raise EscrowRpcError(f"RPC HTTP {resp.status}: {snippet}")
        except (safety.SSRFError, EscrowRpcError):
            raise
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise EscrowRpcError(f"RPC transport error on {method}: {exc}") from exc

        try:
            reply = json.loads(buf.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EscrowRpcError(f"invalid JSON from RPC on {method}: {exc}") from exc
        if not isinstance(reply, dict):
            raise EscrowRpcError(f"unexpected JSON-RPC reply type on {method}")
        if "error" in reply and reply["error"] is not None:
            err = reply["error"]
            if isinstance(err, dict):
                msg = str(err.get("message") or "RPC error")
                data = err.get("data")
                decoded = decode_revert_error(data) if isinstance(data, str) else ""
                full_msg = f"{msg} ({decoded})" if decoded and decoded not in msg else msg
                raise EscrowRpcError(full_msg, code=err.get("code"), data=data)
            raise EscrowRpcError(str(err))
        if "result" not in reply:
            raise EscrowRpcError(f"missing result in JSON-RPC reply for {method}")
        return reply["result"]

    async def eth_chain_id(self) -> int:
        return _hex_to_int(await self.call("eth_chainId", []))

    async def eth_get_code(self, address: str, block: str = "latest") -> bytes:
        addr = normalize_evm_address(address, require_checksum_if_mixed=False)
        return _hex_to_bytes(await self.call("eth_getCode", [addr, block]))

    async def eth_call(
        self, to: str, data: bytes, *, sender: str | None = None, block: str = "latest"
    ) -> bytes:
        tx: dict[str, Any] = {
            "to": normalize_evm_address(to, require_checksum_if_mixed=False),
            "data": "0x" + data.hex(),
        }
        if sender is not None:
            tx["from"] = normalize_evm_address(sender, require_checksum_if_mixed=False)
        return _hex_to_bytes(await self.call("eth_call", [tx, block]))

    async def eth_get_transaction_count(self, address: str, block: str = "pending") -> int:
        addr = normalize_evm_address(address, require_checksum_if_mixed=False)
        return _hex_to_int(await self.call("eth_getTransactionCount", [addr, block]))

    async def eth_gas_price(self) -> int:
        return _hex_to_int(await self.call("eth_gasPrice", []))

    async def eth_max_priority_fee_per_gas(self) -> int:
        try:
            return _hex_to_int(await self.call("eth_maxPriorityFeePerGas", []))
        except EscrowRpcError:
            return await self.eth_gas_price()

    async def eth_get_block_by_number(self, tag: str = "latest") -> dict[str, Any]:
        res = await self.call("eth_getBlockByNumber", [tag, False])
        if not isinstance(res, dict):
            raise EscrowRpcError(f"block {tag!r} not found")
        return res

    async def eth_block_number(self) -> int:
        return _hex_to_int(await self.call("eth_blockNumber", []))

    async def eth_get_transaction_by_hash(self, tx_hash: str) -> dict[str, Any] | None:
        res = await self.call("eth_getTransactionByHash", [normalize_bytes32(tx_hash)])
        return res if isinstance(res, dict) else None

    async def eth_get_logs(
        self,
        *,
        address: str,
        topics: Sequence[str | Sequence[str] | None],
        from_block: int,
        to_block: int,
    ) -> list[dict[str, Any]]:
        if from_block < 0 or to_block < from_block:
            raise ValueError(f"invalid block range [{from_block}, {to_block}]")
        norm_addr = normalize_evm_address(address, require_checksum_if_mixed=False)
        flt = {
            "address": norm_addr,
            "topics": list(topics),
            "fromBlock": hex(from_block),
            "toBlock": hex(to_block),
        }
        res = await self.call("eth_getLogs", [flt])
        if not isinstance(res, list):
            raise EscrowRpcError("eth_getLogs did not return a list")
        return [item for item in res if isinstance(item, dict)]

    async def eth_get_logs_chunked(
        self,
        *,
        address: str,
        topics: Sequence[str | Sequence[str] | None],
        from_block: int,
        to_block: int,
        max_range: int = 2000,
        max_rate_retries: int = 4,
        base_backoff_s: float = 0.5,
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Query eth_getLogs across [from_block, to_block] with adaptive range halving and 429 backoff."""
        if from_block < 0 or to_block < from_block:
            return []
        chunk = max(1, int(max_range))
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()
        cur = from_block
        rate_retries = 0
        sleeper = sleep_fn or asyncio.sleep
        while cur <= to_block:
            end = min(to_block, cur + chunk - 1)
            try:
                batch = await self.eth_get_logs(
                    address=address,
                    topics=topics,
                    from_block=cur,
                    to_block=end,
                )
                rate_retries = 0
            except EscrowRpcError as exc:
                msg = str(exc).lower()
                is_rate_limit = exc.code in (429, -32097) or any(
                    tok in msg
                    for tok in (
                        "http 429",
                        "status 429",
                        "rate limit",
                        "too many requests",
                        "rate exceeded",
                        "throttl",
                    )
                )
                if is_rate_limit:
                    if rate_retries < max_rate_retries:
                        delay = min(10.0, float(base_backoff_s) * (2**rate_retries))
                        rate_retries += 1
                        await sleeper(delay)
                        continue
                    raise
                is_range_err = end > cur and (
                    exc.code in (-32005, -32602, -32000, -32603)
                    or any(
                        tok in msg
                        for tok in (
                            "range",
                            "more than",
                            "limit",
                            "too large",
                            "exceed",
                            "413",
                            "10000",
                        )
                    )
                )
                if is_range_err:
                    chunk = max(1, (end - cur + 1) // 2)
                    continue
                raise
            for item in batch:
                key = (
                    str(item.get("transactionHash") or "").lower(),
                    _hex_to_int(item.get("logIndex", "0x0")),
                )
                if key not in seen:
                    seen.add(key)
                    out.append(item)
            cur = end + 1
        out.sort(
            key=lambda x: (
                _hex_to_int(x.get("blockNumber", "0x0")),
                _hex_to_int(x.get("logIndex", "0x0")),
            )
        )
        return out

    async def eth_estimate_gas(self, tx: dict[str, Any]) -> int:
        return _hex_to_int(await self.call("eth_estimateGas", [tx]))

    async def eth_send_raw_transaction(self, raw_tx: bytes) -> str:
        res = await self.call("eth_sendRawTransaction", ["0x" + raw_tx.hex()])
        return normalize_bytes32(res)

    async def eth_get_transaction_receipt(self, tx_hash: str) -> dict[str, Any] | None:
        res = await self.call("eth_getTransactionReceipt", [normalize_bytes32(tx_hash)])
        return res if isinstance(res, dict) else None

    async def wait_for_receipt(
        self, tx_hash: str, *, timeout: float = 60.0, poll_interval: float = 0.25
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            rcpt = await self.eth_get_transaction_receipt(tx_hash)
            if rcpt is not None:
                return rcpt
            if time.monotonic() >= deadline:
                raise EscrowRpcError(f"timed out waiting for transaction receipt {tx_hash}")
            await asyncio.sleep(poll_interval)

    # High-level ShardBeeEscrow & ERC-20 read helpers
    async def get_bounty(self, contract: str, bounty_id_bytes32: bytes | str) -> OnChainBounty:
        raw = await self.eth_call(contract, encode_get_bounty(bounty_id_bytes32))
        return decode_get_bounty(raw)

    async def get_claimed(self, contract: str, bounty_id_bytes32: bytes | str, seeder: str) -> int:
        raw = await self.eth_call(contract, encode_claimed(bounty_id_bytes32, seeder))
        return decode_uint256(raw)

    async def get_domain_separator(self, contract: str) -> bytes:
        raw = await self.eth_call(contract, encode_domain_separator())
        return decode_bytes32(raw)

    async def get_voucher_digest(
        self,
        contract: str,
        bounty_id_bytes32: bytes | str,
        seeder: str,
        cumulative_amount: int,
    ) -> bytes:
        raw = await self.eth_call(
            contract, encode_voucher_digest(bounty_id_bytes32, seeder, cumulative_amount)
        )
        return decode_bytes32(raw)

    async def get_token_balance(self, token: str, account: str) -> int:
        raw = await self.eth_call(token, encode_erc20_balance_of(account))
        return decode_uint256(raw)

    async def get_token_decimals(self, token: str) -> int:
        raw = await self.eth_call(token, encode_erc20_decimals())
        return decode_uint256(raw)


# ---------------------------------------------------------------------------
# On-chain verification & safe direct EIP-1559 submission (D4, D5)
# ---------------------------------------------------------------------------


_DEFAULT_CANONICAL_CONTRACT: Any = object()


def _check_canonical_escrow_contract(
    norm_contract: str,
    expected_chain_id: int,
    expected_contract_address: str | None,
) -> None:
    eff_addr: str | None = (
        (SHARDBEE_ESCROW_CONTRACT_ADDRESS if expected_chain_id != 31337 else None)
        if expected_contract_address is _DEFAULT_CANONICAL_CONTRACT
        else expected_contract_address
    )
    if eff_addr is not None:
        exp_norm = normalize_evm_address(eff_addr, require_checksum_if_mixed=False)
        if norm_contract.lower() != exp_norm.lower():
            raise EscrowVerificationError(
                f"non-canonical escrow contract address for chain {expected_chain_id}: "
                f"got {norm_contract}, expected {exp_norm}"
            )


async def verify_escrow_onchain(
    rpc: EvmRpcClient,
    *,
    expected_chain_id: int,
    contract: str,
    bounty_id_bytes32: bytes | str,
    expected_sponsor: str,
    expected_token: str,
    expected_amount: int,
    expected_claim_deadline: int,
    expected_verifiers: Sequence[str],
    expected_threshold: int,
    expected_runtime_code_hash: str | None = SHARDBEE_ESCROW_RUNTIME_CODE_HASH,
    expected_contract_address: str | None = _DEFAULT_CANONICAL_CONTRACT,
    require_remaining: bool = False,
) -> OnChainBounty:
    """Verify chainId, canonical contract address, deployed bytecode hash, and exact on-chain getBounty() match."""
    norm_contract = normalize_evm_address(contract, require_checksum_if_mixed=False)
    _check_canonical_escrow_contract(norm_contract, expected_chain_id, expected_contract_address)
    norm_sponsor = normalize_evm_address(expected_sponsor, require_checksum_if_mixed=False)
    norm_token = normalize_evm_address(expected_token, require_checksum_if_mixed=False)
    norm_verifiers = tuple(
        normalize_evm_address(v, require_checksum_if_mixed=False) for v in expected_verifiers
    )
    bid32 = parse_bytes32(bounty_id_bytes32)

    actual_chain_id = await rpc.eth_chain_id()
    if actual_chain_id != expected_chain_id:
        raise EscrowVerificationError(
            f"RPC chain_id mismatch: got {actual_chain_id}, expected {expected_chain_id}"
        )

    code = await rpc.eth_get_code(norm_contract)
    if not code:
        raise EscrowVerificationError(f"no contract code deployed at {norm_contract}")
    if expected_runtime_code_hash is not None:
        actual_hash = "0x" + keccak256(code).hex()
        if actual_hash.lower() != expected_runtime_code_hash.strip().lower():
            raise EscrowVerificationError(
                f"contract runtime code hash mismatch: got {actual_hash}, expected {expected_runtime_code_hash}"
            )

    bounty = await rpc.get_bounty(norm_contract, bid32)
    if not bounty.exists:
        raise EscrowVerificationError(
            f"bounty 0x{bid32.hex()} is not funded on-chain at {norm_contract}"
        )
    if bounty.sponsor.lower() != norm_sponsor.lower():
        raise EscrowVerificationError(
            f"on-chain sponsor mismatch: got {bounty.sponsor}, expected {norm_sponsor}"
        )
    if bounty.token.lower() != norm_token.lower():
        raise EscrowVerificationError(
            f"on-chain token mismatch: got {bounty.token}, expected {norm_token}"
        )
    if bounty.deposited != expected_amount:
        raise EscrowVerificationError(
            f"on-chain deposited amount mismatch: got {bounty.deposited}, expected {expected_amount}"
        )
    if bounty.claim_deadline != expected_claim_deadline:
        raise EscrowVerificationError(
            f"on-chain claim_deadline mismatch: got {bounty.claim_deadline}, expected {expected_claim_deadline}"
        )
    if bounty.threshold != expected_threshold:
        raise EscrowVerificationError(
            f"on-chain threshold mismatch: got {bounty.threshold}, expected {expected_threshold}"
        )
    if tuple(v.lower() for v in bounty.verifiers) != tuple(v.lower() for v in norm_verifiers):
        raise EscrowVerificationError(
            f"on-chain verifiers mismatch: got {list(bounty.verifiers)}, expected {list(norm_verifiers)}"
        )
    if require_remaining and bounty.remaining <= 0:
        raise EscrowVerificationError(f"bounty 0x{bid32.hex()} has zero remaining balance on-chain")
    return bounty


_GWEI = 10**9
_WEI = 10**18


@dataclass(frozen=True)
class EscrowFeeCaps:
    """Upper bounds on gas_limit, fee-per-gas, priority fee, and total native tx fee (#34)."""

    max_gas_limit: int
    max_fee_per_gas_wei: int
    max_priority_fee_per_gas_wei: int
    max_tx_fee_wei: int


# Per-chain defaults (verified >= 3x measured claim/reclaim gas via forge test --gas-report).
DEFAULT_CHAIN_FEE_CAPS: dict[int, EscrowFeeCaps] = {
    8453: EscrowFeeCaps(1_000_000, 20 * _GWEI, 2 * _GWEI, _WEI // 100),  # Base: 0.01 ETH
    84532: EscrowFeeCaps(1_000_000, 20 * _GWEI, 2 * _GWEI, _WEI // 100),  # Base Sepolia: 0.01 ETH
    42161: EscrowFeeCaps(5_000_000, 10 * _GWEI, 2 * _GWEI, _WEI // 100),  # Arbitrum One: 0.01 ETH
    137: EscrowFeeCaps(1_000_000, 1_000 * _GWEI, 300 * _GWEI, 1 * _WEI),  # Polygon: 1 POL
    31337: EscrowFeeCaps(1_000_000, 100 * _GWEI, 10 * _GWEI, _WEI // 10),  # Anvil: 0.1 ETH
}


def resolve_escrow_fee_caps(
    chain_id: int,
    *,
    max_gas_limit: int | None = None,
    max_fee_per_gas_wei: int | None = None,
    max_priority_fee_per_gas_wei: int | None = None,
    max_tx_fee_wei: int | None = None,
) -> EscrowFeeCaps:
    base = DEFAULT_CHAIN_FEE_CAPS.get(int(chain_id), DEFAULT_CHAIN_FEE_CAPS[8453])
    caps = EscrowFeeCaps(
        max_gas_limit=base.max_gas_limit if max_gas_limit is None else int(max_gas_limit),
        max_fee_per_gas_wei=(
            base.max_fee_per_gas_wei if max_fee_per_gas_wei is None else int(max_fee_per_gas_wei)
        ),
        max_priority_fee_per_gas_wei=(
            base.max_priority_fee_per_gas_wei
            if max_priority_fee_per_gas_wei is None
            else int(max_priority_fee_per_gas_wei)
        ),
        max_tx_fee_wei=base.max_tx_fee_wei if max_tx_fee_wei is None else int(max_tx_fee_wei),
    )
    if (
        caps.max_gas_limit <= 0
        or caps.max_fee_per_gas_wei <= 0
        or caps.max_priority_fee_per_gas_wei < 0
        or caps.max_tx_fee_wei <= 0
    ):
        raise ValueError("escrow fee caps must be positive")
    return caps


async def submit_escrow_tx(
    rpc: EvmRpcClient,
    *,
    privkey: bytes | str,
    expected_chain_id: int,
    contract: str,
    calldata: bytes,
    wait: bool = False,
    timeout: float = 60.0,
    expected_runtime_code_hash: str | None = SHARDBEE_ESCROW_RUNTIME_CODE_HASH,
    expected_contract_address: str | None = _DEFAULT_CANONICAL_CONTRACT,
    max_gas_limit: int | None = None,
    max_fee_per_gas_wei: int | None = None,
    max_priority_fee_per_gas_wei: int | None = None,
    max_tx_fee_wei: int | None = None,
) -> dict[str, Any]:
    """Safely submit an EIP-1559 escrow transaction (checks chainId, canonical address, getCode, runtime hash, eth_call simulation first)."""
    raw_pk = parse_evm_privkey(privkey)
    sender = evm_address_from_privkey(raw_pk)
    norm_contract = normalize_evm_address(contract, require_checksum_if_mixed=False)
    _check_canonical_escrow_contract(norm_contract, expected_chain_id, expected_contract_address)

    actual_chain_id = await rpc.eth_chain_id()
    if actual_chain_id != expected_chain_id:
        raise EscrowVerificationError(
            f"RPC chain_id mismatch: got {actual_chain_id}, expected {expected_chain_id}"
        )
    code = await rpc.eth_get_code(norm_contract)
    if not code:
        raise EscrowVerificationError(f"no contract code deployed at {norm_contract}")
    if expected_runtime_code_hash is not None:
        actual_hash = "0x" + keccak256(code).hex()
        if actual_hash.lower() != expected_runtime_code_hash.strip().lower():
            raise EscrowVerificationError(
                f"contract runtime code hash mismatch: got {actual_hash}, expected {expected_runtime_code_hash}"
            )

    # Mandatory dry-run simulation before broadcasting!
    sim_result = await rpc.eth_call(norm_contract, calldata, sender=sender)

    nonce = await rpc.eth_get_transaction_count(sender, "pending")
    est_tx = {"from": sender, "to": norm_contract, "data": "0x" + calldata.hex()}
    gas_est = await rpc.eth_estimate_gas(est_tx)
    gas_limit = max(gas_est + max(gas_est // 5, 10_000), 21_000)

    latest = await rpc.eth_get_block_by_number("latest")
    base_fee_hex = latest.get("baseFeePerGas")
    priority_fee = await rpc.eth_max_priority_fee_per_gas()
    if base_fee_hex is not None:
        base_fee = _hex_to_int(base_fee_hex)
        max_fee = base_fee * 2 + priority_fee
    else:
        gas_price = await rpc.eth_gas_price()
        max_fee = max(gas_price, priority_fee)

    # #34: Enforce per-chain (or user-overridden) fee/gas caps BEFORE signing; NEVER silently clamp!
    caps = resolve_escrow_fee_caps(
        expected_chain_id,
        max_gas_limit=max_gas_limit,
        max_fee_per_gas_wei=max_fee_per_gas_wei,
        max_priority_fee_per_gas_wei=max_priority_fee_per_gas_wei,
        max_tx_fee_wei=max_tx_fee_wei,
    )
    if gas_limit > caps.max_gas_limit:
        raise EscrowVerificationError(
            f"RPC gas_limit {gas_limit} exceeds safety cap {caps.max_gas_limit} "
            "(pass --max-gas-limit to override)"
        )
    if priority_fee > caps.max_priority_fee_per_gas_wei:
        raise EscrowVerificationError(
            f"RPC maxPriorityFeePerGas {priority_fee} wei exceeds safety cap "
            f"{caps.max_priority_fee_per_gas_wei} wei (pass --max-priority-fee-gwei to override)"
        )
    if max_fee > caps.max_fee_per_gas_wei:
        raise EscrowVerificationError(
            f"RPC maxFeePerGas {max_fee} wei exceeds safety cap "
            f"{caps.max_fee_per_gas_wei} wei (pass --max-fee-gwei to override)"
        )
    worst_tx_fee = gas_limit * max_fee
    if worst_tx_fee > caps.max_tx_fee_wei:
        raise EscrowVerificationError(
            f"RPC worst-case tx fee {worst_tx_fee} wei exceeds safety cap "
            f"{caps.max_tx_fee_wei} wei (pass --max-tx-fee to override)"
        )

    raw_tx, tx_hash = sign_eip1559_tx(
        privkey=raw_pk,
        chain_id=expected_chain_id,
        nonce=nonce,
        max_priority_fee_per_gas=priority_fee,
        max_fee_per_gas=max_fee,
        gas_limit=gas_limit,
        to=norm_contract,
        value=0,
        data=calldata,
    )
    broadcast_hash = await rpc.eth_send_raw_transaction(raw_tx)
    if broadcast_hash.lower() != tx_hash.lower():
        raise EscrowRpcError(
            f"RPC returned mismatched tx hash {broadcast_hash} vs signed {tx_hash}"
        )

    out: dict[str, Any] = {
        "tx_hash": broadcast_hash,
        "from": sender,
        "to": norm_contract,
        "chain_id": expected_chain_id,
        "nonce": nonce,
        "gas_limit": gas_limit,
        "sim_return_hex": "0x" + sim_result.hex(),
    }
    if wait:
        rcpt = await rpc.wait_for_receipt(broadcast_hash, timeout=timeout)
        status = _hex_to_int(rcpt.get("status", "0x0"))
        out["receipt"] = rcpt
        out["status"] = status
        if status != 1:
            raise EscrowRpcError(
                f"transaction {broadcast_hash} reverted on-chain (status={status})"
            )
    return out
