"""Canonical JCS Nostr events for permissionless availability bounties (D10; minimal protocol fields only)."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from collections.abc import Callable, Sequence
from decimal import Decimal, InvalidOperation
from typing import Any

import coincurve

from shardbee.constants import (
    BOUNTY_ACCEPT_SCHEMA,
    BOUNTY_ATTESTATION_SCHEMA,
    BOUNTY_CHALLENGE_SCHEMA,
    BOUNTY_DEFAULT_DEADLINE_S,
    BOUNTY_DEFAULT_K,
    BOUNTY_OFFER_SCHEMA,
    BOUNTY_PASSES_SCHEMA,
    BOUNTY_RESPONSE_SCHEMA,
    BOUNTY_SETTLEMENT_SCHEMA,
    BOUNTY_SLOT_SCHEMA,
    BOUNTY_VOUCHER_SCHEMA,
    KIND_BOUNTY_ACCEPT,
    KIND_BOUNTY_ATTESTATION,
    KIND_BOUNTY_CHALLENGE,
    KIND_BOUNTY_OFFER,
    KIND_BOUNTY_RESPONSE,
    KIND_BOUNTY_SETTLEMENT,
    KIND_BOUNTY_SLOT,
    KIND_BOUNTY_VOUCHER,
    NOSTR_BOUNTY_TAG,
    NOSTR_HUB_TAG,
)
from shardbee.evm import (
    ESCROW_MAX_CLAIM_WINDOW_SECONDS,
    ESCROW_MAX_VERIFIERS,
    ESCROW_MIN_GRACE_SECONDS,
    ESCROW_MODE_EVM_V1,
    EVM_ESCROW_CHAINS,
    SECP256K1_HALF_N,
    SECP256K1_N,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    ZERO_ADDRESS,
    bounty_id_of_hex,
    eip712_voucher_digest,
    is_zero_address,
    keccak256,
    normalize_evm_address,
    normalize_signature_hex,
    parse_decimal_to_atomic,
    to_checksum_address,
    token_address_matches_registry,
    token_decimals_for,
)
from shardbee.manifest import ManifestError, _parse_canonical_json, jcs_bytes, jcs_canonicalize
from shardbee.nostr.event import Event, get_d_tag, sign_event, verify_event
from shardbee.nostr.keys import KeyPair

_HEX32, _HEX40, _HEX64 = (
    re.compile(r"^[0-9a-f]{32}\Z"),
    re.compile(r"^[0-9a-f]{40}\Z"),
    re.compile(r"^[0-9a-f]{64}\Z"),
)
_BYTES32_LOWER = re.compile(r"^0x[0-9a-f]{64}\Z")
_SIG65_LOWER = re.compile(r"^0x[0-9a-f]{130}\Z")
_POS_INT_STR = re.compile(r"^[1-9][0-9]{0,77}\Z")
_EVM_ADDR, _TICKER = (
    re.compile(r"^0x[0-9a-fA-F]{40}\Z"),
    re.compile(r"^([a-z0-9][a-z0-9_-]{0,15})/(usdt|usdc)\Z"),
)
_DEC_STR = re.compile(r"^(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?\Z")
_B58_MAP = {
    c: i for i, c in enumerate("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
}
_ACCEPT_KEYS = frozenset({"schema", "bounty_id", "btmh", "endpoint", "peer_id", "payout_address"})
_SETTLEMENT_EVM_V1_KEYS = frozenset(
    {
        "mode",
        "chain_id",
        "contract",
        "token",
        "sponsor_address",
        "offer_nonce",
        "salt",
        "bounty_id_bytes32",
        "verifiers",
        "threshold",
        "claim_deadline",
    }
)
_VERIFIER_ENTRY_KEYS = frozenset({"address", "nostr_pubkey"})
_PASSES_KEYS = frozenset({"schema", "bounty_id", "seeder_pubkey", "seeder", "verifier", "epochs"})
_VOUCHER_KEYS = frozenset(
    {
        "schema",
        "bounty_id",
        "bounty_id_bytes32",
        "chain_id",
        "contract",
        "token",
        "seeder_pubkey",
        "seeder",
        "cumulative_amount",
        "through_epoch",
        "verifier",
        "signature",
    }
)
_SOLANA_CHAINS = frozenset({"sol", "solana"})


class BountyEventError(ValueError):
    """Raised when a bounty Nostr event fails signature, schema, or domain validation."""


def manifest_digest(manifest_body: dict[str, Any]) -> str:
    return hashlib.sha256(jcs_bytes(manifest_body)).hexdigest()


def peer_fingerprint_for(pubkey_hex: str) -> str:
    if not _HEX64.match(pubkey_hex):
        raise BountyEventError("pubkey_hex must be 64 lowercase hex chars")
    return f"-SB01-{pubkey_hex[:14]}"


def derive_peer_id(pubkey_hex: str) -> str:
    return peer_fingerprint_for(pubkey_hex).encode("ascii").hex()


def derive_bounty_id(
    sponsor_pubkey: str,
    manifest_dig: str,
    btmh: str,
    chain_asset: str,
    start_at: int,
    salt: str = "",
) -> str:
    return hashlib.sha256(
        jcs_bytes([sponsor_pubkey, manifest_dig, btmh, chain_asset.lower(), int(start_at), salt])
    ).hexdigest()[:32]


def parse_decimal_amount(
    raw: Any, *, allow_zero: bool = False, max_decimals: int | None = None
) -> Decimal:
    if not isinstance(raw, str) or not _DEC_STR.match(raw):
        raise BountyEventError(f"amount must be a plain decimal string, got {raw!r}")
    if max_decimals is not None and "." in raw and len(raw.split(".", 1)[1]) > max_decimals:
        raise BountyEventError(f"amount {raw!r} exceeds chain precision ({max_decimals} decimals)")
    try:
        val = Decimal(raw)
    except InvalidOperation as exc:
        raise BountyEventError(f"invalid decimal amount: {raw!r}") from exc
    if val < 0 or (not allow_zero and val <= 0):
        raise BountyEventError(f"amount out of bounds: {raw!r}")
    return val


def validate_chain_asset(chain_asset: Any, *, require_configured: bool = False) -> tuple[str, str]:
    del require_configured
    if not isinstance(chain_asset, str) or not (m := _TICKER.match(chain_asset.strip().lower())):
        raise BountyEventError(f"unsupported chain/asset ticker: {chain_asset!r}")
    return m.group(1), m.group(2)


def normalize_payout_address(chain_asset: str, address: str) -> str:
    return (
        address.strip()
        if validate_chain_asset(chain_asset)[0] in _SOLANA_CHAINS
        else address.strip().lower()
    )


def validate_payout_address(chain_asset: str, address: Any) -> str:
    chain, _ = validate_chain_asset(chain_asset)
    if not isinstance(address, str) or not (addr := address.strip()):
        raise BountyEventError("payout_address must be a non-empty string")
    if chain in _SOLANA_CHAINS:
        if not (32 <= len(addr) <= 44) or any(c not in _B58_MAP for c in addr):
            raise BountyEventError(f"invalid Solana payout address: {addr!r}")
        n = 0
        for c in addr:
            n = n * 58 + _B58_MAP[c]
        if ((n.bit_length() + 7) // 8 if n else 0) + (len(addr) - len(addr.lstrip("1"))) != 32:
            raise BountyEventError(f"invalid Solana payout address: {addr!r}")
        return addr
    if not _EVM_ADDR.match(addr):
        raise BountyEventError(f"invalid EVM payout address: {addr!r}")
    return addr.lower()


def parse_endpoint(endpoint: Any) -> tuple[str, int]:
    """Parse strict IP-literal 'ip:port' or '[ipv6]:port' (no hostnames, unambiguous subnetting)."""
    if not isinstance(endpoint, str) or not endpoint:
        raise BountyEventError(f"invalid endpoint: {endpoint!r}")
    if endpoint.startswith("[") and (end := endpoint.find("]:")) >= 2:
        host, port_s = endpoint[1:end], endpoint[end + 2 :]
    elif not endpoint.startswith("[") and endpoint.count(":") == 1:
        host, port_s = endpoint.rsplit(":", 1)
    else:
        raise BountyEventError(f"invalid endpoint: {endpoint!r}")
    if not port_s.isdigit() or not (1 <= (port := int(port_s)) <= 65535):
        raise BountyEventError(f"invalid endpoint port: {endpoint!r}")
    try:
        return str(ipaddress.ip_address(host)), port
    except ValueError as exc:
        raise BountyEventError(f"endpoint host must be an IP literal: {host!r}") from exc


def subnet_prefix(ip_str: str) -> str:
    """Canonical /24 (IPv4) or /48 (IPv6) Sybil-cap subnet key (D10)."""
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(
        ipaddress.ip_network(
            f"{ip}/{24 if isinstance(ip, ipaddress.IPv4Address) else 48}", strict=False
        )
    )


def _check_int(val: Any, name: str, *, lo: int = 0, hi: int = (1 << 53) - 1) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or not (lo <= val <= hi):
        raise BountyEventError(f"invalid integer {name}: {val!r}")
    return val


def _req_str(val: Any, name: str, *, max_len: int = 128) -> str:
    if not isinstance(val, str) or not (1 <= len(val) <= max_len):
        raise BountyEventError(f"invalid {name}")
    return val


def _req_hex(val: Any, pat: re.Pattern[str], name: str, *, optional: bool = False) -> str:
    if optional and val == "":
        return ""
    if not isinstance(val, str) or not pat.match(val):
        raise BountyEventError(f"invalid {name}")
    return val


def _verify_env(
    event: Event | dict[str, Any], kind: int, schema: str, expected_pubkey: str | None = None
) -> tuple[Event, dict[str, Any]]:
    try:
        ev = event if isinstance(event, Event) else Event.from_dict(event)
        body = (
            _parse_canonical_json(ev.content)
            if (
                verify_event(ev)
                and ev.kind == kind
                and (not expected_pubkey or ev.pubkey == expected_pubkey)
            )
            else None
        )
    except (ValueError, ManifestError) as exc:
        raise BountyEventError(str(exc)) from exc
    if body is None:
        raise BountyEventError("invalid event signature, kind, or signer")
    if body.get("schema") != schema:
        raise BountyEventError(f"unexpected schema: {body.get('schema')!r}")
    return ev, body


def _sign_verify(
    kp: KeyPair,
    kind: int,
    body: dict[str, Any],
    tags: list[list[str]],
    verifier: Callable[..., dict[str, Any]],
    *,
    created_at: int | None = None,
    **vkw: Any,
) -> Event:
    ev = sign_event(kp, kind, jcs_canonicalize(body), tags, created_at=created_at)
    verifier(ev, expected_pubkey=kp.pubkey_hex, **vkw)
    return ev


def is_escrow_offer(offer: dict[str, Any]) -> bool:
    st = offer.get("settlement")
    return isinstance(st, dict) and st.get("mode") == ESCROW_MODE_EVM_V1


def get_offer_settlement(offer: dict[str, Any]) -> dict[str, Any] | None:
    st = offer.get("settlement")
    return st if isinstance(st, dict) and st.get("mode") == ESCROW_MODE_EVM_V1 else None


def validate_escrow_offer(offer: dict[str, Any]) -> dict[str, Any]:
    """D6/D7: refuse legacy off-chain offers and non-canonical contracts on public chains."""
    esc = get_offer_settlement(offer)
    if esc is None:
        raise ValueError(
            f"bounty {offer['bounty_id']} uses legacy off-chain settlement, which is no longer "
            "supported (only evm_escrow_v1 on-chain escrow bounties are supported)"
        )
    chain_id = int(esc["chain_id"])
    contract = str(esc["contract"])
    if chain_id != 31337 and contract.lower() != SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower():
        raise ValueError(
            f"bounty {offer['bounty_id']} uses non-canonical escrow contract {contract} on "
            f"chain {chain_id} (expected {SHARDBEE_ESCROW_CONTRACT_ADDRESS})"
        )
    return esc


def offer_duration_epochs(start_at: int, end_at: int, epoch_length_s: int) -> int:
    if end_at <= start_at or epoch_length_s <= 0:
        raise BountyEventError("invalid offer window or epoch_length_s")
    return max(1, ((end_at - start_at) + epoch_length_s - 1) // epoch_length_s)


def _req_canonical_evm_addr(val: Any, name: str) -> str:
    if not isinstance(val, str):
        raise BountyEventError(f"invalid EVM address for {name}")
    try:
        chk = normalize_evm_address(val, require_checksum_if_mixed=True)
    except ValueError as exc:
        raise BountyEventError(f"invalid EVM address for {name}: {exc}") from exc
    if val != chk:
        raise BountyEventError(f"{name} must use canonical EIP-55 checksum form ({chk})")
    if is_zero_address(chk):
        raise BountyEventError(f"{name} must not be the zero address")
    return chk


def _immutable_escrow_terms(body: dict[str, Any]) -> dict[str, Any]:
    try:
        st = body["settlement"]
        return {
            "schema": body["schema"],
            "manifest_digest": body["manifest_digest"],
            "manifest_event_id": body["manifest_event_id"],
            "repo": body["repo"],
            "revision": body["revision"],
            "btmh": body["btmh"],
            "chain_asset": body["chain_asset"],
            "amount_per_epoch": body["amount_per_epoch"],
            "max_slots": int(body["max_slots"]),
            "budget": body["budget"],
            "epoch_length_s": int(body["epoch_length_s"]),
            "challenge_deadline_s": int(body["challenge_deadline_s"]),
            "k_blocks": int(body["k_blocks"]),
            "start_at": int(body["start_at"]),
            "end_at": int(body["end_at"]),
            "settlement": {
                "mode": st["mode"],
                "chain_id": int(st["chain_id"]),
                "contract": st["contract"],
                "token": st["token"],
                "sponsor_address": st["sponsor_address"],
                "offer_nonce": st["offer_nonce"],
                "verifiers": st["verifiers"],
                "threshold": int(st["threshold"]),
                "claim_deadline": int(st["claim_deadline"]),
            },
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise BountyEventError(f"malformed or missing escrow offer field: {exc}") from exc


def derive_escrow_salt(sponsor_pubkey: str, immutable_terms: dict[str, Any]) -> str:
    """Derive non-circular 64-hex escrow salt bound to sponsor Nostr pubkey and immutable offer terms."""
    if not _HEX64.match(sponsor_pubkey):
        raise BountyEventError("sponsor_pubkey must be 64 lowercase hex chars")
    return hashlib.sha256(
        jcs_bytes(["shardbee.evm_escrow.v1", sponsor_pubkey, immutable_terms])
    ).hexdigest()


def _recover_voucher_signer(
    signature_hex: str,
    *,
    chain_id: int,
    contract: str,
    bounty_id_bytes32: str,
    seeder: str,
    cumulative_amount: int,
) -> str:
    norm = normalize_signature_hex(signature_hex)
    sig = bytes.fromhex(norm[2:])
    r = int.from_bytes(sig[0:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    v = sig[64]
    if r == 0 or r >= SECP256K1_N or s == 0 or s > SECP256K1_HALF_N or v not in (27, 28):
        raise BountyEventError("invalid EIP-712 signature (r/s/v or high-s rejected)")
    digest = eip712_voucher_digest(chain_id, contract, bounty_id_bytes32, seeder, cumulative_amount)
    try:
        pub = coincurve.PublicKey.from_signature_and_message(
            sig[0:64] + bytes([v - 27]), digest, hasher=None
        )
    except Exception as exc:
        raise BountyEventError(f"EIP-712 ecrecover failed: {exc}") from exc
    uncompressed = pub.format(compressed=False)
    if len(uncompressed) != 65 or uncompressed[0] != 0x04:
        raise BountyEventError("EIP-712 ecrecover returned invalid public key")
    addr = to_checksum_address("0x" + keccak256(uncompressed[1:])[12:].hex())
    if addr == ZERO_ADDRESS:
        raise BountyEventError("EIP-712 ecrecover returned zero address")
    return addr


def build_escrow_offer_draft(
    signer_pubkey: str,
    *,
    manifest_dig: str,
    btmh: str,
    revision: str,
    chain_asset: str,
    amount_per_epoch: str,
    max_slots: int,
    budget: str,
    epoch_length_s: int,
    start_at: int,
    end_at: int,
    settlement: dict[str, Any],
    challenge_deadline_s: int = BOUNTY_DEFAULT_DEADLINE_S,
    k_blocks: int = BOUNTY_DEFAULT_K,
    repo: str = "",
    manifest_event_id: str = "",
    status: str = "active",
) -> tuple[dict[str, Any], str, str]:
    """Construct and validate an unsigned evm_escrow_v1 Kind 33005 offer body, returning (body, bounty_id, norm_asset)."""
    norm_signer = _req_hex(signer_pubkey, _HEX64, "signer_pubkey")
    if not isinstance(settlement, dict):
        raise BountyEventError("settlement must be a dict")
    norm_asset = "/".join(validate_chain_asset(chain_asset, require_configured=False))
    mode = settlement.get("mode", ESCROW_MODE_EVM_V1)
    if mode != ESCROW_MODE_EVM_V1:
        raise BountyEventError(f"unsupported settlement mode: {mode!r}")
    chain_id = _check_int(settlement.get("chain_id"), "settlement.chain_id", lo=1)
    if chain_id not in EVM_ESCROW_CHAINS:
        raise BountyEventError(f"unsupported escrow chain_id: {chain_id}")
    try:
        norm_contract = normalize_evm_address(str(settlement.get("contract") or ""))
        norm_token = normalize_evm_address(str(settlement.get("token") or ""))
        norm_sponsor_addr = normalize_evm_address(str(settlement.get("sponsor_address") or ""))
    except ValueError as exc:
        raise BountyEventError(str(exc)) from exc
    raw_verifiers = settlement.get("verifiers")
    if not isinstance(raw_verifiers, list) or not (1 <= len(raw_verifiers) <= ESCROW_MAX_VERIFIERS):
        raise BountyEventError("settlement.verifiers must contain 1..7 verifier entries")
    norm_verifiers: list[dict[str, str]] = []
    for entry in raw_verifiers:
        if not isinstance(entry, dict) or set(entry.keys()) != _VERIFIER_ENTRY_KEYS:
            raise BountyEventError("each verifier must have exact keys {address, nostr_pubkey}")
        try:
            v_addr = normalize_evm_address(str(entry["address"]))
        except ValueError as exc:
            raise BountyEventError(f"invalid verifier address: {exc}") from exc
        v_npk = _req_hex(entry["nostr_pubkey"], _HEX64, "verifier.nostr_pubkey")
        norm_verifiers.append({"address": v_addr, "nostr_pubkey": v_npk})
    norm_verifiers.sort(key=lambda item: int(item["address"], 16))
    offer_nonce = (
        _req_hex(settlement["offer_nonce"], _HEX64, "settlement.offer_nonce")
        if settlement.get("offer_nonce")
        else os.urandom(32).hex()
    )
    threshold = _check_int(
        settlement.get("threshold"), "settlement.threshold", lo=1, hi=len(norm_verifiers)
    )
    claim_deadline = _check_int(settlement.get("claim_deadline"), "settlement.claim_deadline", lo=1)
    draft_st: dict[str, Any] = {
        "mode": ESCROW_MODE_EVM_V1,
        "chain_id": chain_id,
        "contract": norm_contract,
        "token": norm_token,
        "sponsor_address": norm_sponsor_addr,
        "offer_nonce": offer_nonce,
        "verifiers": norm_verifiers,
        "threshold": threshold,
        "claim_deadline": claim_deadline,
    }
    body: dict[str, Any] = {
        "schema": BOUNTY_OFFER_SCHEMA,
        "bounty_id": "",
        "manifest_digest": manifest_dig,
        "manifest_event_id": manifest_event_id,
        "repo": repo,
        "revision": revision,
        "btmh": btmh,
        "chain_asset": norm_asset,
        "amount_per_epoch": amount_per_epoch,
        "max_slots": int(max_slots),
        "budget": budget,
        "epoch_length_s": int(epoch_length_s),
        "challenge_deadline_s": int(challenge_deadline_s),
        "k_blocks": int(k_blocks),
        "start_at": int(start_at),
        "end_at": int(end_at),
        "status": status,
        "settlement": draft_st,
    }
    salt_hex = derive_escrow_salt(norm_signer, _immutable_escrow_terms(body))
    salt_0x = "0x" + salt_hex
    bid = derive_bounty_id(norm_signer, manifest_dig, btmh, norm_asset, start_at, salt=salt_hex)
    bid32 = bounty_id_of_hex(norm_sponsor_addr, salt_0x)
    body["bounty_id"] = bid
    body["settlement"] = {
        **draft_st,
        "salt": salt_0x,
        "bounty_id_bytes32": bid32,
    }
    _validate_bounty_offer_body(norm_signer, body, d_tag=bid)
    return body, bid, norm_asset


def build_bounty_offer(
    sponsor_key: KeyPair,
    *,
    manifest_dig: str,
    btmh: str,
    revision: str,
    chain_asset: str,
    amount_per_epoch: str,
    max_slots: int,
    budget: str,
    epoch_length_s: int,
    start_at: int,
    end_at: int,
    challenge_deadline_s: int = BOUNTY_DEFAULT_DEADLINE_S,
    k_blocks: int = BOUNTY_DEFAULT_K,
    repo: str = "",
    manifest_event_id: str = "",
    status: str = "active",
    settlement: dict[str, Any] | None = None,
    created_at: int | None = None,
) -> Event:
    if settlement is None:
        norm_asset = "/".join(validate_chain_asset(chain_asset, require_configured=True))
        bid = derive_bounty_id(sponsor_key.pubkey_hex, manifest_dig, btmh, norm_asset, start_at)
        body: dict[str, Any] = {
            "schema": BOUNTY_OFFER_SCHEMA,
            "bounty_id": bid,
            "manifest_digest": manifest_dig,
            "manifest_event_id": manifest_event_id,
            "repo": repo,
            "revision": revision,
            "btmh": btmh,
            "chain_asset": norm_asset,
            "amount_per_epoch": amount_per_epoch,
            "max_slots": int(max_slots),
            "budget": budget,
            "epoch_length_s": int(epoch_length_s),
            "challenge_deadline_s": int(challenge_deadline_s),
            "k_blocks": int(k_blocks),
            "start_at": int(start_at),
            "end_at": int(end_at),
            "status": status,
        }
    else:
        body, bid, norm_asset = build_escrow_offer_draft(
            sponsor_key.pubkey_hex,
            manifest_dig=manifest_dig,
            btmh=btmh,
            revision=revision,
            chain_asset=chain_asset,
            amount_per_epoch=amount_per_epoch,
            max_slots=max_slots,
            budget=budget,
            epoch_length_s=epoch_length_s,
            start_at=start_at,
            end_at=end_at,
            challenge_deadline_s=challenge_deadline_s,
            k_blocks=k_blocks,
            repo=repo,
            manifest_event_id=manifest_event_id,
            status=status,
            settlement=settlement,
        )

    return _sign_verify(
        sponsor_key,
        KIND_BOUNTY_OFFER,
        body,
        [
            ["d", bid],
            ["t", NOSTR_HUB_TAG],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bid}"],
            ["i", f"btmh:{btmh}"],
            ["x", manifest_dig],
            ["asset", norm_asset],
        ],
        verify_bounty_offer,
        created_at=created_at,
    )


def _validate_bounty_offer_body(
    signer_pubkey: str, b: dict[str, Any], *, d_tag: str | None
) -> dict[str, Any]:
    bid = _req_str(b.get("bounty_id"), "bounty_id", max_len=64)
    _req_hex(b.get("manifest_digest"), _HEX64, "manifest_digest")
    _req_hex(b.get("btmh"), _HEX64, "btmh")
    _req_hex(b.get("revision"), _HEX40, "revision")
    _req_hex(b.get("manifest_event_id", ""), _HEX64, "manifest_event_id", optional=True)
    has_settlement = "settlement" in b
    if has_settlement:
        if "manifest_event_id" not in b or not isinstance(b["manifest_event_id"], str):
            raise BountyEventError("escrow offer missing required string field: manifest_event_id")
        if "repo" not in b or not isinstance(b["repo"], str) or len(b["repo"]) > 256:
            raise BountyEventError("escrow offer missing or invalid string field: repo")
        st = b["settlement"]
        if not isinstance(st, dict) or set(st.keys()) != _SETTLEMENT_EVM_V1_KEYS:
            raise BountyEventError("settlement must be a closed evm_escrow_v1 object")
        if st.get("mode") != ESCROW_MODE_EVM_V1:
            raise BountyEventError(f"unsupported settlement mode: {st.get('mode')!r}")
        norm_asset = "/".join(validate_chain_asset(b.get("chain_asset"), require_configured=False))
        chain_id = _check_int(st.get("chain_id"), "settlement.chain_id", lo=1)
        if chain_id not in EVM_ESCROW_CHAINS:
            raise BountyEventError(f"unsupported escrow chain_id: {chain_id}")
        _req_canonical_evm_addr(st.get("contract"), "settlement.contract")
        token_addr = _req_canonical_evm_addr(st.get("token"), "settlement.token")
        sponsor_addr = _req_canonical_evm_addr(
            st.get("sponsor_address"), "settlement.sponsor_address"
        )
        if not token_address_matches_registry(chain_id, norm_asset, token_addr):
            raise BountyEventError(
                f"settlement token {token_addr} does not match canonical registry for chain {chain_id} ({norm_asset})"
            )
        dec_lim = token_decimals_for(chain_id, token_addr, norm_asset)
    else:
        validate_chain_asset(b.get("chain_asset"))
        dec_lim = 6

    budget_dec = parse_decimal_amount(b.get("budget"), max_decimals=dec_lim)
    per_epoch_dec = parse_decimal_amount(b.get("amount_per_epoch"), max_decimals=dec_lim)
    if d_tag != bid or budget_dec < per_epoch_dec:
        raise BountyEventError("invalid offer d-tag or budget < amount_per_epoch")
    max_slots = _check_int(b.get("max_slots"), "max_slots", lo=1, hi=10_000)
    epoch_length_s = _check_int(b.get("epoch_length_s"), "epoch_length_s", lo=1)
    _check_int(b.get("challenge_deadline_s"), "challenge_deadline_s", lo=1, hi=300)
    _check_int(b.get("k_blocks"), "k_blocks", lo=1, hi=16)
    end_at = _check_int(b.get("end_at"), "end_at", lo=1)
    start_at = _check_int(b.get("start_at"), "start_at", lo=0)
    if end_at <= start_at or b.get("status") not in ("active", "paused", "closed"):
        raise BountyEventError("invalid bounty time window or status")

    if not has_settlement:
        if bid != derive_bounty_id(
            signer_pubkey, b["manifest_digest"], b["btmh"], b["chain_asset"], start_at
        ):
            raise BountyEventError("bounty_id is not bound to sponsor pubkey and offer terms")
        return b

    st = b["settlement"]
    _req_hex(st.get("offer_nonce"), _HEX64, "settlement.offer_nonce")
    salt_0x = _req_hex(st.get("salt"), _BYTES32_LOWER, "settlement.salt")
    bid32 = _req_hex(st.get("bounty_id_bytes32"), _BYTES32_LOWER, "settlement.bounty_id_bytes32")
    verifiers = st.get("verifiers")
    if not isinstance(verifiers, list) or not (1 <= len(verifiers) <= ESCROW_MAX_VERIFIERS):
        raise BountyEventError("settlement.verifiers must contain 1..7 entries")
    prev_int = 0
    seen_pks: set[str] = set()
    for entry in verifiers:
        if not isinstance(entry, dict) or set(entry.keys()) != _VERIFIER_ENTRY_KEYS:
            raise BountyEventError("verifier entry must have exact keys {address, nostr_pubkey}")
        v_addr = _req_canonical_evm_addr(entry.get("address"), "verifier.address")
        v_npk = _req_hex(entry.get("nostr_pubkey"), _HEX64, "verifier.nostr_pubkey")
        v_int = int(v_addr, 16)
        if v_int <= prev_int:
            raise BountyEventError(
                "settlement.verifiers must be strictly ascending and unique by EVM address"
            )
        if v_npk in seen_pks:
            raise BountyEventError("settlement.verifiers must have unique nostr_pubkey values")
        prev_int = v_int
        seen_pks.add(v_npk)
    _check_int(st.get("threshold"), "settlement.threshold", lo=1, hi=len(verifiers))
    claim_deadline = _check_int(st.get("claim_deadline"), "settlement.claim_deadline", lo=1)
    if claim_deadline < end_at + ESCROW_MIN_GRACE_SECONDS:
        raise BountyEventError(
            f"settlement.claim_deadline must be >= end_at + {ESCROW_MIN_GRACE_SECONDS}s (3 days grace)"
        )
    if claim_deadline > start_at + ESCROW_MAX_CLAIM_WINDOW_SECONDS:
        raise BountyEventError("settlement.claim_deadline exceeds maximum 730-day escrow window")

    # Full max-exposure budget funding required for evm_escrow_v1 (D3)
    duration_epochs = offer_duration_epochs(start_at, end_at, epoch_length_s)
    required_budget = Decimal(max_slots) * Decimal(duration_epochs) * per_epoch_dec
    if budget_dec < required_budget:
        raise BountyEventError(
            f"evm_escrow_v1 requires full max-exposure budget >= {required_budget} (got {budget_dec})"
        )

    expected_salt_hex = derive_escrow_salt(signer_pubkey, _immutable_escrow_terms(b))
    if salt_0x != "0x" + expected_salt_hex:
        raise BountyEventError(
            "settlement.salt does not match sponsor pubkey and immutable offer terms"
        )
    expected_bid32 = bounty_id_of_hex(sponsor_addr, salt_0x)
    if bid32 != expected_bid32:
        raise BountyEventError(
            "settlement.bounty_id_bytes32 does not match bountyIdOf(sponsor, salt)"
        )
    if bid != derive_bounty_id(
        signer_pubkey,
        b["manifest_digest"],
        b["btmh"],
        b["chain_asset"],
        start_at,
        salt=expected_salt_hex,
    ):
        raise BountyEventError("bounty_id is not bound to escrow settlement terms")
    return b


def verify_bounty_offer(
    event: Event | dict[str, Any], *, expected_pubkey: str | None = None
) -> dict[str, Any]:
    ev, b = _verify_env(event, KIND_BOUNTY_OFFER, BOUNTY_OFFER_SCHEMA, expected_pubkey)
    return _validate_bounty_offer_body(ev.pubkey, b, d_tag=get_d_tag(ev))


def build_bounty_accept(
    seeder_key: KeyPair,
    *,
    bounty_id: str,
    sponsor_pubkey: str,
    btmh: str,
    endpoint: str,
    payout_address: str,
    chain_asset: str,
    created_at: int | None = None,
) -> Event:
    """Seeder enrollment: Nostr key, BT endpoint, bound peer_id, and payout address ONLY."""
    body = {
        "schema": BOUNTY_ACCEPT_SCHEMA,
        "bounty_id": bounty_id,
        "btmh": btmh,
        "endpoint": endpoint,
        "peer_id": derive_peer_id(seeder_key.pubkey_hex),
        "payout_address": validate_payout_address(chain_asset, payout_address),
    }
    return _sign_verify(
        seeder_key,
        KIND_BOUNTY_ACCEPT,
        body,
        [
            ["d", bounty_id],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bounty_id}"],
            ["p", sponsor_pubkey],
            ["i", f"btmh:{btmh}"],
        ],
        verify_bounty_accept,
        created_at=created_at,
        chain_asset=chain_asset,
    )


def verify_bounty_accept(
    event: Event | dict[str, Any],
    *,
    chain_asset: str | None = None,
    expected_pubkey: str | None = None,
) -> dict[str, Any]:
    ev, b = _verify_env(event, KIND_BOUNTY_ACCEPT, BOUNTY_ACCEPT_SCHEMA, expected_pubkey)
    if set(b.keys()) != _ACCEPT_KEYS:
        raise BountyEventError(
            "accept event must contain only protocol fields (unexpected extra fields)"
        )
    if get_d_tag(ev) != _req_str(b["bounty_id"], "bounty_id") or _req_hex(
        b["peer_id"], _HEX40, "peer_id"
    ) != derive_peer_id(ev.pubkey):
        raise BountyEventError(
            "invalid accept d-tag or peer_id (must equal derive_peer_id(seeder_pubkey))"
        )
    _req_hex(b["btmh"], _HEX64, "btmh")
    parse_endpoint(b["endpoint"])
    validate_payout_address(
        chain_asset, b["payout_address"]
    ) if chain_asset is not None else _req_str(
        b["payout_address"].strip() if isinstance(b["payout_address"], str) else "",
        "payout_address",
    )
    return b


def build_slot_assignment(
    sponsor_key: KeyPair,
    *,
    bounty_id: str,
    seeder_pubkey: str,
    accept_event_id: str,
    slot_index: int,
    subnet_key: str,
    status: str = "assigned",
    payout_address: str | None = None,
    created_at: int | None = None,
) -> Event:
    body: dict[str, Any] = {
        "schema": BOUNTY_SLOT_SCHEMA,
        "bounty_id": bounty_id,
        "seeder_pubkey": seeder_pubkey,
        "accept_event_id": accept_event_id,
        "slot_index": int(slot_index),
        "subnet_key": subnet_key,
        "status": status,
    }
    if payout_address is not None:
        addr = payout_address.strip()
        if addr.startswith(("0x", "0X")):
            try:
                addr = normalize_evm_address(addr, require_checksum_if_mixed=True)
            except ValueError as exc:
                raise BountyEventError(f"invalid slot payout_address: {exc}") from exc
            if is_zero_address(addr):
                raise BountyEventError("slot payout_address must not be the zero address")
        elif not addr:
            raise BountyEventError("slot payout_address must be non-empty")
        body["payout_address"] = addr
    return _sign_verify(
        sponsor_key,
        KIND_BOUNTY_SLOT,
        body,
        [
            ["d", f"{bounty_id}:{seeder_pubkey}"],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bounty_id}"],
            ["p", seeder_pubkey],
            ["e", accept_event_id],
        ],
        verify_slot_assignment,
        created_at=created_at,
    )


def verify_slot_assignment(
    event: Event | dict[str, Any],
    *,
    expected_pubkey: str | None = None,
    offer: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ev, b = _verify_env(event, KIND_BOUNTY_SLOT, BOUNTY_SLOT_SCHEMA, expected_pubkey)
    bid, spk = (
        _req_str(b.get("bounty_id"), "bounty_id"),
        _req_hex(b.get("seeder_pubkey"), _HEX64, "seeder_pubkey"),
    )
    _req_hex(b.get("accept_event_id"), _HEX64, "accept_event_id")
    _check_int(b.get("slot_index"), "slot_index")
    if (
        get_d_tag(ev) != f"{bid}:{spk}"
        or b.get("status") not in ("assigned", "revoked")
        or "/" not in _req_str(b.get("subnet_key"), "subnet_key")
    ):
        raise BountyEventError("invalid slot assignment fields or d-tag")
    if "payout_address" in b:
        pa = _req_str(b.get("payout_address"), "payout_address", max_len=128)
        if pa.startswith(("0x", "0X")) or (offer is not None and is_escrow_offer(offer)):
            _req_canonical_evm_addr(pa, "payout_address")
    elif offer is not None and is_escrow_offer(offer):
        raise BountyEventError("evm_escrow_v1 slot assignment requires pinned payout_address")
    return b


def build_challenge(
    sponsor_key: KeyPair,
    *,
    bounty_id: str,
    btmh: str,
    challenge_id: str,
    epoch: int,
    seeder_pubkey: str,
    nonce: str,
    issued_at: int,
    deadline_at: int,
    picks: list[dict[str, Any]],
    created_at: int | None = None,
) -> Event:
    body = {
        "schema": BOUNTY_CHALLENGE_SCHEMA,
        "bounty_id": bounty_id,
        "btmh": btmh,
        "challenge_id": challenge_id,
        "epoch": int(epoch),
        "seeder_pubkey": seeder_pubkey,
        "nonce": nonce,
        "issued_at": int(issued_at),
        "deadline_at": int(deadline_at),
        "picks": picks,
    }
    return _sign_verify(
        sponsor_key,
        KIND_BOUNTY_CHALLENGE,
        body,
        [
            ["d", f"{bounty_id}:{epoch}:{challenge_id}"],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bounty_id}"],
            ["p", seeder_pubkey],
            ["i", f"btmh:{btmh}"],
        ],
        verify_challenge,
        created_at=issued_at if created_at is None else created_at,
    )


def verify_challenge(
    event: Event | dict[str, Any], *, expected_pubkey: str | None = None
) -> dict[str, Any]:
    ev, b = _verify_env(event, KIND_BOUNTY_CHALLENGE, BOUNTY_CHALLENGE_SCHEMA, expected_pubkey)
    bid, cid, epoch = (
        _req_str(b.get("bounty_id"), "bounty_id"),
        _req_hex(b.get("challenge_id"), _HEX32, "challenge_id"),
        _check_int(b.get("epoch"), "epoch"),
    )
    _req_hex(b.get("btmh"), _HEX64, "btmh")
    _req_hex(b.get("seeder_pubkey"), _HEX64, "seeder_pubkey")
    _req_hex(b.get("nonce"), _HEX64, "nonce")
    if (
        get_d_tag(ev) != f"{bid}:{epoch}:{cid}"
        or _check_int(b.get("deadline_at"), "deadline_at")
        <= _check_int(b.get("issued_at"), "issued_at")
        or not isinstance(picks := b.get("picks"), list)
        or not (1 <= len(picks) <= 16)
    ):
        raise BountyEventError("invalid challenge d-tag, deadline, or picks")
    for p in picks:
        if not isinstance(p, dict):
            raise BountyEventError("invalid challenge pick")
        _req_str(p.get("file_path"), "file_path", max_len=4096)
        _check_int(p.get("piece_index"), "piece_index")
        _check_int(p.get("block_index"), "block_index")
    return b


def build_response(
    seeder_key: KeyPair,
    *,
    sponsor_pubkey: str,
    bounty_id: str,
    challenge_id: str,
    challenge_event_id: str,
    epoch: int,
    nonce: str,
    responded_at: int,
    peer_id: str,
    proofs: list[dict[str, Any]],
    created_at: int | None = None,
) -> Event:
    body = {
        "schema": BOUNTY_RESPONSE_SCHEMA,
        "bounty_id": bounty_id,
        "challenge_id": challenge_id,
        "challenge_event_id": challenge_event_id,
        "epoch": int(epoch),
        "nonce": nonce,
        "responded_at": int(responded_at),
        "peer_id": peer_id,
        "proofs": proofs,
    }
    return _sign_verify(
        seeder_key,
        KIND_BOUNTY_RESPONSE,
        body,
        [
            ["d", challenge_id],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bounty_id}"],
            ["p", sponsor_pubkey],
            ["e", challenge_event_id],
        ],
        verify_response,
        created_at=responded_at if created_at is None else created_at,
    )


def verify_response(
    event: Event | dict[str, Any], *, expected_pubkey: str | None = None
) -> dict[str, Any]:
    ev, b = _verify_env(event, KIND_BOUNTY_RESPONSE, BOUNTY_RESPONSE_SCHEMA, expected_pubkey)
    _req_str(b.get("bounty_id"), "bounty_id")
    cid = _req_hex(b.get("challenge_id"), _HEX32, "challenge_id")
    _req_hex(b.get("challenge_event_id"), _HEX64, "challenge_event_id")
    _req_hex(b.get("nonce"), _HEX64, "nonce")
    _check_int(b.get("epoch"), "epoch")
    _check_int(b.get("responded_at"), "responded_at")
    if (
        _req_hex(b.get("peer_id"), _HEX40, "peer_id") != derive_peer_id(ev.pubkey)
        or get_d_tag(ev) != cid
        or not isinstance(proofs := b.get("proofs"), list)
        or not proofs
    ):
        raise BountyEventError("invalid response peer_id, d-tag, or proofs")
    for pr in proofs:
        if (
            not isinstance(pr, dict)
            or not isinstance(pr.get("file_path"), str)
            or not isinstance(pr.get("block_b64"), str)
            or not isinstance(pr.get("siblings"), list)
            or not all(isinstance(s, str) and _HEX64.match(s) for s in pr["siblings"])
        ):
            raise BountyEventError("malformed proof entry")
        _check_int(pr.get("piece_index"), "piece_index")
        _check_int(pr.get("block_index"), "block_index")
    return b


def build_attestation(
    sponsor_key: KeyPair,
    *,
    bounty_id: str,
    epoch: int,
    seeder_pubkey: str,
    passed: bool,
    reason: str,
    evidence_digest: str,
    challenge_event_id: str,
    response_event_id: str,
    bt_probe_passed: bool,
    award_amount: str,
    chain_asset: str,
    created_at: int | None = None,
) -> Event:
    body = {
        "schema": BOUNTY_ATTESTATION_SCHEMA,
        "bounty_id": bounty_id,
        "epoch": int(epoch),
        "seeder_pubkey": seeder_pubkey,
        "passed": bool(passed),
        "reason": reason,
        "evidence_digest": evidence_digest,
        "challenge_event_id": challenge_event_id,
        "response_event_id": response_event_id,
        "bt_probe_passed": bool(bt_probe_passed),
        "award_amount": award_amount,
        "chain_asset": "/".join(validate_chain_asset(chain_asset)),
    }
    return _sign_verify(
        sponsor_key,
        KIND_BOUNTY_ATTESTATION,
        body,
        [
            ["d", f"{bounty_id}:{epoch}:{seeder_pubkey}"],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bounty_id}"],
            ["p", seeder_pubkey],
            ["e", challenge_event_id],
        ],
        verify_attestation,
        created_at=created_at,
    )


def verify_attestation(
    event: Event | dict[str, Any], *, expected_pubkey: str | None = None
) -> dict[str, Any]:
    ev, b = _verify_env(event, KIND_BOUNTY_ATTESTATION, BOUNTY_ATTESTATION_SCHEMA, expected_pubkey)
    bid, spk, epoch = (
        _req_str(b.get("bounty_id"), "bounty_id"),
        _req_hex(b.get("seeder_pubkey"), _HEX64, "seeder_pubkey"),
        _check_int(b.get("epoch"), "epoch"),
    )
    _req_hex(b.get("evidence_digest"), _HEX64, "evidence_digest")
    _req_hex(b.get("challenge_event_id"), _HEX64, "challenge_event_id")
    _req_hex(b.get("response_event_id", ""), _HEX64, "response_event_id", optional=True)
    validate_chain_asset(b.get("chain_asset"))
    if (
        get_d_tag(ev) != f"{bid}:{epoch}:{spk}"
        or not isinstance(b.get("passed"), bool)
        or not isinstance(b.get("bt_probe_passed"), bool)
        or not isinstance(b.get("reason"), str)
    ):
        raise BountyEventError("invalid attestation fields or d-tag")
    if (
        parse_decimal_amount(b.get("award_amount"), allow_zero=not b["passed"]) != 0
        and not b["passed"]
    ):
        raise BountyEventError("failed attestation must have zero award_amount")
    if b["passed"] and not b["bt_probe_passed"]:
        raise BountyEventError("passed attestation requires bt_probe_passed=True")
    return b


def build_settlement(
    sponsor_key: KeyPair,
    *,
    bounty_id: str,
    payout_id: str,
    chain_asset: str,
    txid: str,
    outputs: dict[str, str],
    request_txids: dict[str, str] | None = None,
    attestation_ids: list[str] | None = None,
    created_at: int | None = None,
) -> Event:
    body = {
        "schema": BOUNTY_SETTLEMENT_SCHEMA,
        "bounty_id": bounty_id,
        "payout_id": payout_id,
        "chain_asset": "/".join(validate_chain_asset(chain_asset)),
        "txid": txid,
        "request_txids": dict(request_txids or {}),
        "outputs": dict(outputs),
        "attestation_ids": list(attestation_ids or []),
    }
    return _sign_verify(
        sponsor_key,
        KIND_BOUNTY_SETTLEMENT,
        body,
        [
            ["d", f"{bounty_id}:{payout_id}"],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bounty_id}"],
            *([["txid", txid]] if txid else []),
        ],
        verify_settlement,
        created_at=created_at,
    )


def verify_settlement(
    event: Event | dict[str, Any], *, expected_pubkey: str | None = None
) -> dict[str, Any]:
    ev, b = _verify_env(event, KIND_BOUNTY_SETTLEMENT, BOUNTY_SETTLEMENT_SCHEMA, expected_pubkey)
    bid, pid = _req_str(b.get("bounty_id"), "bounty_id"), _req_str(b.get("payout_id"), "payout_id")
    if (
        get_d_tag(ev) != f"{bid}:{pid}"
        or not isinstance(b.get("outputs"), dict)
        or not b["outputs"]
        or not isinstance(b.get("request_txids"), dict)
    ):
        raise BountyEventError("invalid settlement fields or d-tag")
    validate_chain_asset(b.get("chain_asset"))
    for addr, amt in b["outputs"].items():
        validate_payout_address(b["chain_asset"], addr)
        parse_decimal_amount(amt)
    if not b.get("txid") and not b["request_txids"]:
        raise BountyEventError("settlement requires txid or request_txids")
    return b


def build_bounty_voucher(
    verifier_nostr_key: KeyPair,
    *,
    sponsor_pubkey: str,
    bounty_id: str,
    bounty_id_bytes32: str,
    chain_id: int,
    contract: str,
    token: str,
    seeder_pubkey: str,
    seeder: str,
    cumulative_amount: int | str,
    through_epoch: int,
    verifier: str,
    signature: str,
    created_at: int | None = None,
) -> Event:
    """Build and verify an independently addressable Kind 33013 EVM escrow cumulative voucher."""
    _req_hex(sponsor_pubkey, _HEX64, "sponsor_pubkey")
    _req_hex(seeder_pubkey, _HEX64, "seeder_pubkey")
    norm_contract = normalize_evm_address(contract, require_checksum_if_mixed=True)
    norm_token = normalize_evm_address(token, require_checksum_if_mixed=True)
    norm_seeder = normalize_evm_address(seeder, require_checksum_if_mixed=True)
    norm_verifier = normalize_evm_address(verifier, require_checksum_if_mixed=True)
    cum_str = str(cumulative_amount) if isinstance(cumulative_amount, int) else cumulative_amount
    if not isinstance(cum_str, str) or not _POS_INT_STR.match(cum_str):
        raise BountyEventError(
            f"cumulative_amount must be a canonical positive integer string: {cum_str!r}"
        )
    norm_sig = normalize_signature_hex(signature)
    norm_bid32 = bounty_id_bytes32.strip().lower()
    body = {
        "schema": BOUNTY_VOUCHER_SCHEMA,
        "bounty_id": bounty_id,
        "bounty_id_bytes32": norm_bid32,
        "chain_id": int(chain_id),
        "contract": norm_contract,
        "token": norm_token,
        "seeder_pubkey": seeder_pubkey,
        "seeder": norm_seeder,
        "cumulative_amount": cum_str,
        "through_epoch": int(through_epoch),
        "verifier": norm_verifier,
        "signature": norm_sig,
    }
    d_tag = f"voucher:{bounty_id}:{norm_seeder.lower()}:{cum_str}"
    return _sign_verify(
        verifier_nostr_key,
        KIND_BOUNTY_VOUCHER,
        body,
        [
            ["d", d_tag],
            ["t", NOSTR_BOUNTY_TAG],
            ["t", f"bounty:{bounty_id}"],
            ["p", seeder_pubkey],
            ["a", f"{KIND_BOUNTY_OFFER}:{sponsor_pubkey}:{bounty_id}"],
        ],
        verify_bounty_voucher,
        created_at=created_at,
        sponsor_pubkey=sponsor_pubkey,
    )


def _verify_33013_common(
    ev: Event,
    b: dict[str, Any],
    label: str,
    d_prefix: str,
    d_suffix: str,
    offer: dict[str, Any] | None,
    sponsor_pubkey: str | None,
) -> tuple[str, str, str, str, dict[str, Any] | None]:
    bid = _req_str(b.get("bounty_id"), "bounty_id", max_len=64)
    spk = _req_hex(b.get("seeder_pubkey"), _HEX64, "seeder_pubkey")
    seeder = _req_canonical_evm_addr(b.get("seeder"), "seeder")
    verifier = _req_canonical_evm_addr(b.get("verifier"), "verifier")
    expected_d = f"{d_prefix}:{bid}:{seeder.lower()}{d_suffix}"
    if get_d_tag(ev) != expected_d:
        raise BountyEventError(f"invalid {label} d-tag (expected {expected_d!r})")
    for k, v, msg in (
        ("t", NOSTR_BOUNTY_TAG, "shardbee-bounty tag"),
        ("t", f"bounty:{bid}", "bounty:<id> tag"),
        ("p", spk, "matching seeder p-tag"),
    ):
        if not any(len(t) >= 2 and t[0] == k and t[1] == v for t in ev.tags):
            raise BountyEventError(f"{label} missing {msg}")
    if not any(
        len(t) >= 2
        and t[0] == "a"
        and len(p := t[1].split(":", 2)) == 3
        and p[0] == str(KIND_BOUNTY_OFFER)
        and _HEX64.match(p[1])
        and p[2] == bid
        and (sponsor_pubkey is None or p[1] == sponsor_pubkey)
        for t in ev.tags
    ):
        raise BountyEventError(f"{label} missing valid 33005:<sponsor>:<bounty_id> a-tag")
    st = get_offer_settlement(offer) if offer is not None else None
    if offer is not None:
        if st is None or bid != offer.get("bounty_id"):
            raise BountyEventError(f"{label} does not match escrow bounty offer")
        if seeder.lower() == str(st.get("contract") or "").lower():
            raise BountyEventError(f"{label} seeder must not equal escrow contract")
        if not any(
            p.get("nostr_pubkey") == ev.pubkey and p.get("address") == verifier
            for p in st.get("verifiers") or ()
        ):
            raise BountyEventError(f"{label} signer not an authorized (nostr_pubkey, address) pair")
    return bid, spk, seeder, verifier, st


def verify_bounty_voucher(
    event: Event | dict[str, Any],
    *,
    expected_pubkey: str | None = None,
    offer: dict[str, Any] | None = None,
    sponsor_pubkey: str | None = None,
) -> dict[str, Any]:
    """Verify Kind 33013 voucher: outer Nostr signature, closed schema, tags, AND inner EIP-712 ecrecover."""
    ev, b = _verify_env(event, KIND_BOUNTY_VOUCHER, BOUNTY_VOUCHER_SCHEMA, expected_pubkey)
    if set(b.keys()) != _VOUCHER_KEYS:
        raise BountyEventError("voucher must contain exact shardbee.bounty.voucher.v1 fields")
    bid32 = _req_hex(b.get("bounty_id_bytes32"), _BYTES32_LOWER, "bounty_id_bytes32")
    chain_id = _check_int(b.get("chain_id"), "chain_id", lo=1)
    contract = _req_canonical_evm_addr(b.get("contract"), "contract")
    token = _req_canonical_evm_addr(b.get("token"), "token")
    cum_str = b.get("cumulative_amount")
    if not isinstance(cum_str, str) or not _POS_INT_STR.match(cum_str):
        raise BountyEventError("voucher cumulative_amount must be canonical positive base-10")
    cum_int = int(cum_str)
    if cum_int <= 0 or cum_int >= (1 << 256):
        raise BountyEventError("voucher cumulative_amount out of uint256 range")
    _check_int(b.get("through_epoch"), "through_epoch", lo=0)
    sig_hex = _req_hex(b.get("signature"), _SIG65_LOWER, "signature")
    _, _, seeder, verifier, st = _verify_33013_common(
        ev, b, "voucher", "voucher", f":{cum_str}", offer, sponsor_pubkey
    )
    if seeder.lower() == contract.lower():
        raise BountyEventError("voucher seeder must not equal escrow contract")
    recovered = _recover_voucher_signer(
        sig_hex,
        chain_id=chain_id,
        contract=contract,
        bounty_id_bytes32=bid32,
        seeder=seeder,
        cumulative_amount=cum_int,
    )
    if recovered != verifier:
        raise BountyEventError(f"voucher EIP-712 signer mismatch: {recovered} != {verifier}")
    if offer is not None and st is not None:
        if (bid32, chain_id, contract, token) != (
            st.get("bounty_id_bytes32"),
            st.get("chain_id"),
            st.get("contract"),
            st.get("token"),
        ):
            raise BountyEventError("voucher terms do not match bounty offer settlement")
        dec = token_decimals_for(chain_id, token, str(offer.get("chain_asset") or ""))
        if cum_int > (max_b := parse_decimal_to_atomic(str(offer["budget"]), dec)):
            raise BountyEventError(
                f"voucher cumulative_amount {cum_int} exceeds offer budget {max_b}"
            )
    return b


def build_bounty_passes(
    key: KeyPair,
    sponsor_pubkey: str,
    bounty_id: str,
    seeder_pubkey: str,
    seeder: str,
    verifier: str,
    epochs: Sequence[int],
    *,
    created_at: int | None = None,
) -> Event:
    """Build a signed, non-redeemable Kind 33013 per-seeder epoch pass record (X1)."""
    norm_s = normalize_evm_address(seeder, require_checksum_if_mixed=True)
    norm_v = normalize_evm_address(verifier, require_checksum_if_mixed=True)
    eps = sorted({_check_int(e, "epoch", lo=0, hi=99_999) for e in epochs})
    body = {
        "schema": BOUNTY_PASSES_SCHEMA,
        "bounty_id": bounty_id,
        "seeder_pubkey": seeder_pubkey,
        "seeder": norm_s,
        "verifier": norm_v,
        "epochs": eps,
    }
    tags = [
        ["d", f"passes:{bounty_id}:{norm_s.lower()}"],
        ["t", NOSTR_BOUNTY_TAG],
        ["t", f"bounty:{bounty_id}"],
        ["p", seeder_pubkey],
        ["a", f"{KIND_BOUNTY_OFFER}:{sponsor_pubkey}:{bounty_id}"],
    ]
    return _sign_verify(
        key,
        KIND_BOUNTY_VOUCHER,
        body,
        tags,
        verify_bounty_passes,
        created_at=created_at,
        sponsor_pubkey=sponsor_pubkey,
    )


def verify_bounty_passes(
    event: Event | dict[str, Any],
    *,
    expected_pubkey: str | None = None,
    offer: dict[str, Any] | None = None,
    sponsor_pubkey: str | None = None,
) -> dict[str, Any]:
    """Verify non-redeemable Kind 33013 per-seeder pass record (never redeemable as a voucher)."""
    ev, b = _verify_env(event, KIND_BOUNTY_VOUCHER, BOUNTY_PASSES_SCHEMA, expected_pubkey)
    if set(b.keys()) != _PASSES_KEYS:
        raise BountyEventError("passes record must contain exact shardbee.bounty.passes.v1 fields")
    raw_eps = b.get("epochs")
    if (
        not isinstance(raw_eps, list)
        or not (1 <= len(raw_eps) <= 4096)
        or not all(
            isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 99_999 for x in raw_eps
        )
        or raw_eps != sorted(set(raw_eps))
    ):
        raise BountyEventError("passes epochs must be strictly ascending unique ints in [0, 99999]")
    _verify_33013_common(ev, b, "passes record", "passes", "", offer, sponsor_pubkey)
    if offer is not None:
        max_eps = offer_duration_epochs(
            int(offer["start_at"]), int(offer["end_at"]), int(offer["epoch_length_s"])
        )
        if raw_eps[-1] >= max_eps:
            raise BountyEventError(f"passes epoch {raw_eps[-1]} exceeds offer duration ({max_eps})")
    return b


def _verify_kind_33013(event: Event | dict[str, Any]) -> dict[str, Any]:
    ev = event if isinstance(event, Event) else Event.from_dict(event)
    fn = verify_bounty_passes if get_d_tag(ev).startswith("passes:") else verify_bounty_voucher
    return fn(ev)


def select_claimable_milestone(
    vouchers: Sequence[dict[str, Any]],
    *,
    authorized_verifiers: Sequence[str],
    threshold: int,
    already_claimed: int = 0,
    max_remaining: int | None = None,
) -> dict[str, Any] | None:
    """Select the highest cumulative milestone with >= threshold distinct authorized signatures.

    Returns dict with cumulative_amount, delta, verifiers (sorted ascending by EVM address),
    signatures (in matching ascending order), and through_epoch, or None if none qualify.
    """
    if threshold <= 0:
        return None
    auth_map = {
        normalize_evm_address(v, require_checksum_if_mixed=False).lower(): normalize_evm_address(
            v, require_checksum_if_mixed=False
        )
        for v in authorized_verifiers
    }
    by_cum: dict[int, dict[str, tuple[str, int]]] = {}
    for row in vouchers:
        raw_v = str(row.get("verifier") or "")
        if not raw_v:
            continue
        v_low = raw_v.lower()
        if v_low not in auth_map:
            continue
        cum = int(row.get("cumulative") if "cumulative" in row else row["cumulative_amount"])
        if cum <= already_claimed:
            continue
        sig = str(row.get("sig") if "sig" in row else row["signature"])
        epoch = int(row.get("through_epoch") or 0)
        by_cum.setdefault(cum, {})
        if v_low not in by_cum[cum]:
            by_cum[cum][v_low] = (sig, epoch)

    for cum in sorted(by_cum.keys(), reverse=True):
        delta = cum - already_claimed
        if max_remaining is not None and delta > max_remaining:
            continue
        sigs_map = by_cum[cum]
        if len(sigs_map) < threshold:
            continue
        ordered_lows = sorted(sigs_map.keys(), key=lambda a: int(a, 16))[:threshold]
        return {
            "cumulative_amount": cum,
            "delta": delta,
            "verifiers": [auth_map[a] for a in ordered_lows],
            "signatures": [sigs_map[a][0] for a in ordered_lows],
            "through_epoch": max(sigs_map[a][1] for a in ordered_lows),
        }
    return None


_VERIFIERS = {
    KIND_BOUNTY_OFFER: verify_bounty_offer,
    KIND_BOUNTY_ACCEPT: verify_bounty_accept,
    KIND_BOUNTY_SLOT: verify_slot_assignment,
    KIND_BOUNTY_CHALLENGE: verify_challenge,
    KIND_BOUNTY_RESPONSE: verify_response,
    KIND_BOUNTY_ATTESTATION: verify_attestation,
    KIND_BOUNTY_SETTLEMENT: verify_settlement,
    KIND_BOUNTY_VOUCHER: _verify_kind_33013,
}


def verify_any_bounty_event(event: Event | dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Verify signature, JCS, schema, and domain fields for any bounty kind 33005-33011, 33013 (L7/D3)."""
    ev = event if isinstance(event, Event) else Event.from_dict(event)
    if (fn := _VERIFIERS.get(ev.kind)) is None:
        raise BountyEventError(f"unsupported bounty kind: {ev.kind}")
    body = fn(ev)
    return str(body["bounty_id"]), body
