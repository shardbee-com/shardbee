"""Versioned D11 donation recipe, eligibility checks, and deterministic offer/calldata builder.

Pure, catalog-safe module: MUST NOT import shardbee.payments, libtorrent, daemon, engine, or fetch.
Shared by the catalog prepare endpoint, managed CLI `bounty create`, and the donation publisher.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from shardbee import evm as _evm
from shardbee.bounty.events import (
    BountyEventError,
    build_bounty_offer,
    build_escrow_offer_draft,
    manifest_digest,
)
from shardbee.bounty.proof import eligible_piece_ranges
from shardbee.constants import DONATION_PUBLISHER_ENV, PUBLIC_VERIFIERS_ENV
from shardbee.dataset_policy import release_eligible
from shardbee.evm import (
    ESCROW_MODE_EVM_V1,
    MAINNET_ESCROW_CHAIN_IDS,
    PUBLIC_VERIFIER_THRESHOLD,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    PublicVerifierSpec,
    encode_create_bounty,
    encode_erc20_approve,
    encode_reclaim,
    format_atomic_amount,
    get_chain_spec,
    is_public_verifier_set,
    is_valid_secp256k1_xonly_hex,
    is_zero_address,
    normalize_evm_address,
    parse_decimal_to_atomic,
    resolve_token_spec,
    validate_public_verifier_specs,
)
from shardbee.manifest import ManifestError, is_ext_btv1_manifest, primary_torrent_entry
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair, decode_nip19, encode_npub
from shardbee.torrent.profile import TorrentMeta, parse_torrent

DONATION_RECIPE_VERSION = "v1"
DONATION_NONCE_DOMAIN = "shardbee.donation.v1"

DONATION_EPOCH_LENGTH_S = 12 * 3600  # 12 hours (43,200 s)
DONATION_CLAIM_GRACE_DAYS = 14
DONATION_CLAIM_GRACE_S = DONATION_CLAIM_GRACE_DAYS * 86400  # 1,209,600 s
DONATION_K_BLOCKS = 4
DONATION_CHALLENGE_DEADLINE_S = 30
DONATION_MIN_AMOUNT_CENTS = 500  # $5.00
DONATION_LARGE_THRESHOLD_CENTS = 50_000  # $500.00 (extra confirmation; no upper cap)

DONATION_CUSTOM_SLOTS: tuple[int, ...] = (1, 2, 3, 4, 5)
DONATION_CUSTOM_DAYS: tuple[int, ...] = (7, 14, 25, 50, 100)
# Append-only: removing a value strands donations funded with it.
DONATION_MIN_PER_CHECK_CENTS = 5
# May only go down: raising it strands funded, unpublished donations.
DONATION_MIN_PER_CHECK_CENTS_BY_CHAIN: dict[int, int] = {
    cid: DONATION_MIN_PER_CHECK_CENTS for cid in sorted(MAINNET_ESCROW_CHAIN_IDS)
}
_CUSTOM_SLOTS_BY_STR: dict[str, int] = {str(n): n for n in DONATION_CUSTOM_SLOTS}
_CUSTOM_DAYS_BY_STR: dict[str, int] = {str(n): n for n in DONATION_CUSTOM_DAYS}
_CUSTOM_SLOTS_LIST_STR = ", ".join(str(n) for n in DONATION_CUSTOM_SLOTS)
_CUSTOM_DAYS_LIST_STR = ", ".join(str(n) for n in DONATION_CUSTOM_DAYS)

_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_WHOLE_CENTS_RE = re.compile(r"^(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,2})?\Z")


class DonationRecipeError(ValueError):
    """Raised when a donation amount, release, chain/token, or recipe parameter is invalid."""


class PublicVerifierConfigError(ValueError):
    """Raised (fail-closed) when public verifiers or donation publisher are unconfigured or invalid."""


@dataclass(frozen=True)
class PublicDonationConfig:
    publisher_pubkey: str
    publisher_npub: str
    verifiers: tuple[PublicVerifierSpec, ...]
    threshold: int = PUBLIC_VERIFIER_THRESHOLD

    def offer_verifiers(self) -> list[dict[str, str]]:
        return [{"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in self.verifiers]


def parse_nostr_pubkey_or_npub(raw: str, *, label: str = "Nostr pubkey") -> tuple[str, str]:
    """Parse an npub1... or 64-hex Nostr x-only pubkey into (pubkey_hex, npub), rejecting invalid curve points."""
    if not isinstance(raw, str) or not raw.strip():
        raise PublicVerifierConfigError(f"{label} is not configured")
    s = raw.strip()
    if s.lower().startswith("npub1"):
        try:
            hrp, pk_hex = decode_nip19(s)
        except ValueError as exc:
            raise PublicVerifierConfigError(f"invalid {label} npub: {exc}") from exc
        if hrp != "npub" or not is_valid_secp256k1_xonly_hex(pk_hex):
            raise PublicVerifierConfigError(f"invalid {label} npub")
        return pk_hex, encode_npub(pk_hex)
    low = s.lower()
    if is_valid_secp256k1_xonly_hex(low):
        return low, encode_npub(low)
    raise PublicVerifierConfigError(
        f"invalid {label}: expected valid npub1... or 64-hex x-only pubkey"
    )


def parse_public_verifiers_spec(
    raw: str | Sequence[PublicVerifierSpec | dict[str, Any]],
) -> tuple[PublicVerifierSpec, ...]:
    """Parse 3 public verifier (address, npub/pubkey) pairs and delegate validation to evm.validate_public_verifier_specs."""
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            raise PublicVerifierConfigError(
                "ShardBee public verifiers are not configured; set PUBLIC_VERIFIERS in evm.py "
                f"or {PUBLIC_VERIFIERS_ENV}"
            )
        if s.startswith("["):
            try:
                parsed = json.loads(s)
            except ValueError as exc:
                raise PublicVerifierConfigError(
                    f"invalid JSON in {PUBLIC_VERIFIERS_ENV}: {exc}"
                ) from exc
            if not isinstance(parsed, list):
                raise PublicVerifierConfigError(f"{PUBLIC_VERIFIERS_ENV} JSON must be a list")
            items: list[Any] = parsed
        else:
            items = []
            for part in re.split(r"[\s,]+", s):
                if not part:
                    continue
                if ":" not in part:
                    raise PublicVerifierConfigError(
                        f"invalid verifier entry {part!r}: expected <0xAddress>:<npub|64hex>"
                    )
                addr_part, nostr_part = part.split(":", 1)
                items.append({"address": addr_part.strip(), "npub": nostr_part.strip()})
    else:
        items = list(raw)

    resolved: list[PublicVerifierSpec] = []
    for entry in items:
        if isinstance(entry, PublicVerifierSpec):
            raw_addr, raw_npub, raw_pk = entry.address, entry.npub, entry.nostr_pubkey
        elif isinstance(entry, dict):
            raw_addr = str(entry.get("address") or "").strip()
            raw_npub = str(entry.get("npub") or "").strip()
            raw_pk = str(entry.get("nostr_pubkey") or "").strip()
        else:
            raise PublicVerifierConfigError(
                "public verifier entry must be dict or PublicVerifierSpec"
            )
        if raw_npub and raw_pk:
            pk_hex, npub = parse_nostr_pubkey_or_npub(raw_npub, label="verifier npub")
            pk_from_hex, _ = parse_nostr_pubkey_or_npub(raw_pk, label="verifier nostr_pubkey")
            if pk_hex != pk_from_hex:
                raise PublicVerifierConfigError(
                    f"public verifier npub does not match nostr_pubkey for {raw_addr}"
                )
        elif raw_npub or raw_pk:
            pk_hex, npub = parse_nostr_pubkey_or_npub(raw_npub or raw_pk, label="verifier pubkey")
        else:
            raise PublicVerifierConfigError(
                f"missing npub/nostr_pubkey for public verifier {raw_addr}"
            )
        resolved.append(PublicVerifierSpec(address=raw_addr, npub=npub, nostr_pubkey=pk_hex))

    try:
        return validate_public_verifier_specs(
            resolved, threshold=PUBLIC_VERIFIER_THRESHOLD, require_sorted=False
        )
    except (ValueError, TypeError) as exc:
        raise PublicVerifierConfigError(str(exc)) from exc


def resolve_public_verifiers(
    *,
    override: str | Sequence[PublicVerifierSpec | dict[str, Any]] | None = None,
    read_env: bool = True,
) -> tuple[PublicVerifierSpec, ...]:
    """Resolve the active 2-of-3 public verifier set (override > env > evm.PUBLIC_VERIFIERS); fail closed."""
    if override is not None:
        return parse_public_verifiers_spec(override)
    if read_env:
        env_val = os.environ.get(PUBLIC_VERIFIERS_ENV, "").strip()
        if env_val:
            return parse_public_verifiers_spec(env_val)
    if not _evm.PUBLIC_VERIFIERS:
        raise PublicVerifierConfigError(
            "ShardBee public verifiers are not configured; set PUBLIC_VERIFIERS in evm.py "
            f"or {PUBLIC_VERIFIERS_ENV}"
        )
    return parse_public_verifiers_spec(_evm.PUBLIC_VERIFIERS)


def resolve_donation_publisher(
    *,
    override: str | None = None,
    read_env: bool = True,
) -> tuple[str, str]:
    """Resolve the configured donation publisher (pubkey_hex, npub); fail closed if unconfigured."""
    raw = ""
    if override is not None:
        raw = override.strip()
    elif read_env and os.environ.get(DONATION_PUBLISHER_ENV, "").strip():
        raw = os.environ.get(DONATION_PUBLISHER_ENV, "").strip()
    else:
        raw = _evm.PUBLIC_DONATION_PUBLISHER_NPUB.strip()
    if not raw:
        raise PublicVerifierConfigError(
            "ShardBee donation publisher is not configured; set PUBLIC_DONATION_PUBLISHER_NPUB "
            f"in evm.py or {DONATION_PUBLISHER_ENV}"
        )
    return parse_nostr_pubkey_or_npub(raw, label="donation publisher")


def resolve_public_donation_config(
    *,
    publisher: str | None = None,
    verifiers: str | Sequence[PublicVerifierSpec | dict[str, Any]] | None = None,
    read_env: bool = True,
) -> PublicDonationConfig:
    """Resolve and validate both the donation publisher and 2-of-3 public verifier set; fail closed."""
    pub_hex, pub_npub = resolve_donation_publisher(override=publisher, read_env=read_env)
    v_specs = resolve_public_verifiers(override=verifiers, read_env=read_env)
    return PublicDonationConfig(
        publisher_pubkey=pub_hex,
        publisher_npub=pub_npub,
        verifiers=v_specs,
        threshold=PUBLIC_VERIFIER_THRESHOLD,
    )


def matches_public_verifiers(
    verifiers: Sequence[dict[str, Any]],
    threshold: int,
    *,
    active_verifiers: tuple[PublicVerifierSpec, ...] | None = None,
    read_env: bool = True,
) -> bool:
    """Return True iff offer (verifiers, threshold) matches the active 2-of-3 public verifier set."""
    if active_verifiers is None:
        try:
            active_verifiers = resolve_public_verifiers(read_env=read_env)
        except PublicVerifierConfigError:
            return False
    return is_public_verifier_set(list(verifiers), threshold, configured=active_verifiers)


@dataclass(frozen=True)
class DonationTier:
    min_cents: int
    max_cents_exclusive: int | None
    max_slots: int
    duration_epochs: int

    @property
    def duration_days(self) -> int:
        return (self.duration_epochs * DONATION_EPOCH_LENGTH_S) // 86400


# D11 recipe table (3/3 converged):
#   $5 to < $25   : 2 slots x 50 epochs (25 days, divisor 100)
#   $25 to < $100 : 5 slots x 50 epochs (25 days, divisor 250)
#   >= $100       : 5 slots x 100 epochs (50 days, divisor 500)
DONATION_TIERS: tuple[DonationTier, ...] = (
    DonationTier(min_cents=500, max_cents_exclusive=2_500, max_slots=2, duration_epochs=50),
    DonationTier(min_cents=2_500, max_cents_exclusive=10_000, max_slots=5, duration_epochs=50),
    DonationTier(min_cents=10_000, max_cents_exclusive=None, max_slots=5, duration_epochs=100),
)


@dataclass(frozen=True)
class DonationRecipe:
    version: str
    decimals: int
    budget_cents: int
    budget_atomic: int
    budget: str
    amount_per_epoch_atomic: int
    amount_per_epoch: str
    max_slots: int
    duration_epochs: int
    epoch_length_s: int
    duration_s: int
    claim_grace_days: int
    claim_grace_s: int
    challenge_deadline_s: int
    k_blocks: int
    is_large_donation: bool


@dataclass(frozen=True)
class DonationEligibility:
    eligible: bool
    reason: str
    repo: str = ""
    revision: str = ""
    btmh: str = ""
    manifest_digest: str = ""
    manifest_event_id: str = ""
    eligible_pieces: int = 0


@dataclass(frozen=True)
class DonationQuote:
    recipe: DonationRecipe
    offer_body: dict[str, Any]
    chain_id: int
    chain_slug: str
    chain_name: str
    chain_asset: str
    contract: str
    token_symbol: str
    token_address: str
    token_decimals: int
    sponsor_address: str
    publisher_pubkey: str
    verifiers: tuple[dict[str, str], ...]
    threshold: int
    amount_atomic: int
    start_at: int
    end_at: int
    claim_deadline: int
    salt: str
    bounty_id: str
    bounty_id_bytes32: str
    approve_calldata: str
    approve_zero_calldata: str
    create_bounty_calldata: str
    reclaim_calldata: str


def select_donation_tier(budget_cents: int) -> DonationTier:
    if isinstance(budget_cents, bool) or not isinstance(budget_cents, int):
        raise DonationRecipeError("budget_cents must be an integer")
    if budget_cents < DONATION_MIN_AMOUNT_CENTS:
        raise DonationRecipeError("minimum donation is $5.00")
    for tier in DONATION_TIERS:
        if budget_cents >= tier.min_cents and (
            tier.max_cents_exclusive is None or budget_cents < tier.max_cents_exclusive
        ):
            return tier
    raise DonationRecipeError(f"no donation tier matched {budget_cents} cents")


def donation_min_per_check_cents(chain_id: int | None) -> int:
    """Return the per-seeder per-check floor in cents for chain_id (unlisted chains use the default)."""
    if chain_id is None or isinstance(chain_id, bool) or not isinstance(chain_id, int):
        return DONATION_MIN_PER_CHECK_CENTS
    return DONATION_MIN_PER_CHECK_CENTS_BY_CHAIN.get(chain_id, DONATION_MIN_PER_CHECK_CENTS)


def _validate_custom_choice_ints(slots: int | None, days: int | None) -> tuple[int, int] | None:
    if slots is None and days is None:
        return None
    if slots is None or days is None:
        raise DonationRecipeError("slots and days must be provided together")
    if isinstance(slots, bool) or not isinstance(slots, int) or slots not in DONATION_CUSTOM_SLOTS:
        raise DonationRecipeError(
            f"invalid slots parameter (expected one of {_CUSTOM_SLOTS_LIST_STR})"
        )
    if isinstance(days, bool) or not isinstance(days, int) or days not in DONATION_CUSTOM_DAYS:
        raise DonationRecipeError(
            f"invalid days parameter (expected one of {_CUSTOM_DAYS_LIST_STR})"
        )
    return slots, days


def min_custom_budget_cents(
    slots: int,
    days: int,
    *,
    min_per_check_cents: int = DONATION_MIN_PER_CHECK_CENTS,
) -> int:
    """Return the minimum donation in cents for a custom (slots, days) pair."""
    checked = _validate_custom_choice_ints(slots, days)
    assert checked is not None
    c_slots, c_days = checked
    if (
        isinstance(min_per_check_cents, bool)
        or not isinstance(min_per_check_cents, int)
        or min_per_check_cents <= 0
    ):
        raise DonationRecipeError("min_per_check_cents must be a positive integer")
    epochs = c_days * (86400 // DONATION_EPOCH_LENGTH_S)
    return max(DONATION_MIN_AMOUNT_CENTS, min_per_check_cents * c_slots * epochs)


def parse_donation_choice(slots: str | None, days: str | None) -> tuple[int, int] | None:
    """Strictly parse paired string query params (slots, days) against the fixed custom menu."""
    if slots is None and days is None:
        return None
    if slots is None or days is None:
        raise DonationRecipeError("slots and days must be provided together")
    if not isinstance(slots, str) or slots not in _CUSTOM_SLOTS_BY_STR:
        raise DonationRecipeError(
            f"invalid slots parameter (expected one of {_CUSTOM_SLOTS_LIST_STR})"
        )
    if not isinstance(days, str) or days not in _CUSTOM_DAYS_BY_STR:
        raise DonationRecipeError(
            f"invalid days parameter (expected one of {_CUSTOM_DAYS_LIST_STR})"
        )
    return _CUSTOM_SLOTS_BY_STR[slots], _CUSTOM_DAYS_BY_STR[days]


def iter_custom_donation_recipes(
    amount_atomic: int,
    *,
    decimals: int = 6,
    min_per_check_cents: int = DONATION_MIN_PER_CHECK_CENTS,
) -> Iterator[DonationRecipe]:
    """Yield valid non-default custom DonationRecipes in menu order, skipping below-floor pairs."""
    if isinstance(amount_atomic, bool) or not isinstance(amount_atomic, int):
        raise DonationRecipeError("donation atomic amount must be an integer")
    default_recipe = compute_donation_recipe(amount_atomic, decimals=decimals)
    default_pair = (default_recipe.max_slots, default_recipe.duration_s // 86400)
    for slots in DONATION_CUSTOM_SLOTS:
        for days in DONATION_CUSTOM_DAYS:
            if (slots, days) == default_pair:
                continue
            min_cents = min_custom_budget_cents(
                slots, days, min_per_check_cents=min_per_check_cents
            )
            if default_recipe.budget_cents < min_cents:
                continue
            yield compute_donation_recipe(
                amount_atomic,
                decimals=decimals,
                slots=slots,
                days=days,
                min_per_check_cents=min_per_check_cents,
            )


def compute_donation_recipe(
    amount_or_atomic: str | int,
    *,
    decimals: int = 6,
    slots: int | None = None,
    days: int | None = None,
    min_per_check_cents: int = DONATION_MIN_PER_CHECK_CENTS,
) -> DonationRecipe:
    """Compute canonical D11 donation recipe from a whole-cent decimal string or atomic uint256."""
    custom_choice = _validate_custom_choice_ints(slots, days)
    if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 2 or decimals > 18:
        raise DonationRecipeError(f"unsupported token decimals for donation recipe: {decimals!r}")
    cent_unit = 10 ** (decimals - 2)

    if isinstance(amount_or_atomic, bool):
        raise DonationRecipeError("invalid donation amount")
    if isinstance(amount_or_atomic, int):
        if amount_or_atomic <= 0 or amount_or_atomic >= (1 << 256):
            raise DonationRecipeError("donation atomic amount out of range")
        if amount_or_atomic % cent_unit != 0:
            raise DonationRecipeError("donation amount must be whole cents")
        budget_atomic = amount_or_atomic
        budget_cents = budget_atomic // cent_unit
    elif isinstance(amount_or_atomic, str):
        s = amount_or_atomic.strip()
        if not _WHOLE_CENTS_RE.match(s):
            raise DonationRecipeError(
                "donation amount must be a positive decimal with at most 2 decimal places (whole cents)"
            )
        try:
            budget_atomic = parse_decimal_to_atomic(s, decimals=decimals)
        except ValueError as exc:
            raise DonationRecipeError(str(exc)) from exc
        if budget_atomic <= 0 or budget_atomic % cent_unit != 0:
            raise DonationRecipeError("donation amount must be whole cents")
        budget_cents = budget_atomic // cent_unit
    else:
        raise DonationRecipeError("donation amount must be a decimal string or atomic int")

    tier = select_donation_tier(budget_cents)
    if custom_choice is None:
        max_slots = tier.max_slots
        duration_epochs = tier.duration_epochs
    else:
        c_slots, c_days = custom_choice
        min_cents = min_custom_budget_cents(
            c_slots, c_days, min_per_check_cents=min_per_check_cents
        )
        if budget_cents < min_cents:
            seeder_label = "seeder" if c_slots == 1 else "seeders"
            raise DonationRecipeError(
                f"{c_slots} {seeder_label} for {c_days} days needs at least "
                f"${min_cents // 100}.{min_cents % 100:02d}"
            )
        max_slots = c_slots
        duration_epochs = c_days * (86400 // DONATION_EPOCH_LENGTH_S)
    divisor = max_slots * duration_epochs
    per_epoch_atomic = budget_atomic // divisor
    if per_epoch_atomic <= 0:
        raise DonationRecipeError("donation amount too small for per-epoch rate")
    duration_s = duration_epochs * DONATION_EPOCH_LENGTH_S
    return DonationRecipe(
        version=DONATION_RECIPE_VERSION,
        decimals=decimals,
        budget_cents=budget_cents,
        budget_atomic=budget_atomic,
        budget=format_atomic_amount(budget_atomic, decimals),
        amount_per_epoch_atomic=per_epoch_atomic,
        amount_per_epoch=format_atomic_amount(per_epoch_atomic, decimals),
        max_slots=max_slots,
        duration_epochs=duration_epochs,
        epoch_length_s=DONATION_EPOCH_LENGTH_S,
        duration_s=duration_s,
        claim_grace_days=DONATION_CLAIM_GRACE_DAYS,
        claim_grace_s=DONATION_CLAIM_GRACE_S,
        challenge_deadline_s=DONATION_CHALLENGE_DEADLINE_S,
        k_blocks=DONATION_K_BLOCKS,
        is_large_donation=budget_cents >= DONATION_LARGE_THRESHOLD_CENTS,
    )


def recover_donation_window(claim_deadline: int, recipe: DonationRecipe) -> tuple[int, int]:
    """Recover (start_at, end_at) deterministically from on-chain claimDeadline and recipe (D1)."""
    if isinstance(claim_deadline, bool) or not isinstance(claim_deadline, int):
        raise DonationRecipeError("claim_deadline must be an int")
    end_at = claim_deadline - recipe.claim_grace_s
    start_at = end_at - recipe.duration_s
    if start_at < 0 or end_at <= start_at:
        raise DonationRecipeError(
            f"claim_deadline {claim_deadline} too small for recipe window ({recipe.duration_s + recipe.claim_grace_s}s)"
        )
    return start_at, end_at


def derive_donation_offer_nonce(
    manifest_event_id: str,
    *,
    version: str = DONATION_RECIPE_VERSION,
) -> str:
    """Derive deterministic 64-hex offer_nonce from versioned donation domain + manifest_event_id (D1)."""
    if not isinstance(manifest_event_id, str) or not _HEX64_RE.match(manifest_event_id):
        raise DonationRecipeError("manifest_event_id must be 64 lowercase hex chars")
    if not isinstance(version, str) or not version:
        raise DonationRecipeError("recipe version must be non-empty")
    return hashlib.sha256(
        f"{DONATION_NONCE_DOMAIN}:{version}:{manifest_event_id}".encode("ascii")
    ).hexdigest()


def extract_inline_torrent_bytes(manifest_body: dict[str, Any]) -> bytes | None:
    """Decode and hash-verify inline_b64 torrent bytes from manifest_body without any network I/O."""
    tf = manifest_body.get("torrent_file")
    if not isinstance(tf, dict):
        return None
    b64 = tf.get("inline_b64")
    if not isinstance(b64, str) or not b64:
        return None
    try:
        raw = base64.b64decode(b64.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError):
        return None
    exp_sha = tf.get("sha256")
    if isinstance(exp_sha, str) and exp_sha and hashlib.sha256(raw).hexdigest() != exp_sha.lower():
        return None
    return raw


def check_donation_eligibility(
    manifest_body: dict[str, Any],
    *,
    manifest_event_id: str = "",
    torrent_bytes: bytes | None = None,
    meta: TorrentMeta | None = None,
    k_blocks: int = DONATION_K_BLOCKS,
    manifest_pubkey: str = "",
    trusted_crawlers: Iterable[str] = frozenset(),
) -> DonationEligibility:
    """Verify a release is eligible for managed donations (hybrid BEP 52, inline/stored torrent, >= k_blocks pieces)."""
    if not isinstance(manifest_body, dict):
        return DonationEligibility(False, "manifest body must be a dict")
    if is_ext_btv1_manifest(manifest_body):
        return DonationEligibility(False, "ext-btv1 releases are not eligible for donations")
    ok_ds, reason_ds = release_eligible(
        manifest_body, manifest_pubkey, trusted_crawlers=trusted_crawlers
    )
    if not ok_ds:
        return DonationEligibility(False, reason_ds)

    repo = str(manifest_body.get("repo") or "").strip()
    revision = str(manifest_body.get("revision") or "").strip().lower()
    if not repo:
        return DonationEligibility(False, "manifest missing repo")
    if not _HEX40_RE.match(revision):
        return DonationEligibility(False, "manifest missing valid 40-hex revision")
    if not isinstance(manifest_event_id, str) or not _HEX64_RE.match(manifest_event_id):
        return DonationEligibility(
            False, "manifest_event_id must be a signed 64-hex Nostr event id"
        )

    try:
        entry = primary_torrent_entry(manifest_body)
    except (ManifestError, KeyError, TypeError, ValueError) as exc:
        return DonationEligibility(False, f"manifest has no valid primary torrent: {exc}")
    btmh = str(entry.get("btmh") or "").strip().lower()
    if not _HEX64_RE.match(btmh):
        return DonationEligibility(False, "manifest primary torrent missing 64-hex btmh")

    resolved_meta = meta
    if resolved_meta is None:
        raw_tor = torrent_bytes
        if raw_tor is None:
            raw_tor = extract_inline_torrent_bytes(manifest_body)
        else:
            tf = manifest_body.get("torrent_file")
            if (
                isinstance(tf, dict)
                and isinstance(tf.get("sha256"), str)
                and tf["sha256"]
                and hashlib.sha256(raw_tor).hexdigest() != tf["sha256"].lower()
            ):
                return DonationEligibility(
                    False, "stored torrent sha256 does not match manifest torrent_file.sha256"
                )
        if raw_tor is None:
            return DonationEligibility(
                False,
                "release has no inline or locally stored torrent metadata (HTTP/HF rebuilds are disabled for donations)",
            )
        try:
            resolved_meta = parse_torrent(raw_tor)
        except (ValueError, KeyError, TypeError) as exc:
            return DonationEligibility(False, f"invalid torrent metadata: {exc}")

    if resolved_meta.btmh.lower() != btmh:
        return DonationEligibility(False, "torrent metadata btmh does not match manifest btmh")

    _, cum = eligible_piece_ranges(resolved_meta, manifest_body)
    total_pieces = cum[-1] if cum else 0
    if total_pieces < k_blocks:
        return DonationEligibility(
            False,
            f"release has only {total_pieces} challengeable piece(s); donations require at least {k_blocks}",
            repo=repo,
            revision=revision,
            btmh=btmh,
            manifest_digest=manifest_digest(manifest_body),
            manifest_event_id=manifest_event_id,
            eligible_pieces=total_pieces,
        )

    return DonationEligibility(
        True,
        "ok",
        repo=repo,
        revision=revision,
        btmh=btmh,
        manifest_digest=manifest_digest(manifest_body),
        manifest_event_id=manifest_event_id,
        eligible_pieces=total_pieces,
    )


def build_donation_offer_draft(
    *,
    publisher_pubkey: str,
    manifest_body: dict[str, Any],
    manifest_event_id: str,
    sponsor_address: str,
    chain_id: int,
    token: str,
    amount_or_atomic: str | int,
    start_at: int,
    verifiers: Sequence[dict[str, str]],
    threshold: int,
    contract: str | None = None,
    allow_testnet: bool = False,
    torrent_bytes: bytes | None = None,
    meta: TorrentMeta | None = None,
    check_eligibility: bool = True,
    slots: int | None = None,
    days: int | None = None,
    manifest_pubkey: str = "",
    trusted_crawlers: Iterable[str] = frozenset(),
) -> DonationQuote:
    """Compute D11 recipe, deterministic unsigned Kind 33005 offer, salt, ids, and exact calldata."""
    ok_ds, reason_ds = release_eligible(
        manifest_body, manifest_pubkey, trusted_crawlers=trusted_crawlers
    )
    if not ok_ds:
        raise DonationRecipeError(reason_ds)
    spec = get_chain_spec(chain_id)
    if spec is None:
        raise DonationRecipeError(f"unsupported chain_id: {chain_id}")
    if not allow_testnet and chain_id not in MAINNET_ESCROW_CHAIN_IDS:
        raise DonationRecipeError(
            f"chain_id {chain_id} ({spec.slug}) is not a mainnet escrow chain"
        )

    tok_spec = resolve_token_spec(chain_id, token)
    if tok_spec is None:
        raise DonationRecipeError(f"unsupported token {token!r} on {spec.name} (chain {chain_id})")

    eff_contract = contract or spec.default_contract or SHARDBEE_ESCROW_CONTRACT_ADDRESS
    try:
        norm_contract = normalize_evm_address(eff_contract)
        norm_sponsor = normalize_evm_address(sponsor_address)
    except ValueError as exc:
        raise DonationRecipeError(str(exc)) from exc
    if is_zero_address(norm_contract) or is_zero_address(norm_sponsor):
        raise DonationRecipeError("contract and sponsor_address must not be the zero address")

    if isinstance(start_at, bool) or not isinstance(start_at, int) or start_at <= 0:
        raise DonationRecipeError("start_at must be a positive unix timestamp")

    if check_eligibility:
        elig = check_donation_eligibility(
            manifest_body,
            manifest_event_id=manifest_event_id,
            torrent_bytes=torrent_bytes,
            meta=meta,
            manifest_pubkey=manifest_pubkey,
            trusted_crawlers=trusted_crawlers,
        )
        if not elig.eligible:
            raise DonationRecipeError(elig.reason)
        btmh, rev, mdig, repo = elig.btmh, elig.revision, elig.manifest_digest, elig.repo
    else:
        entry = primary_torrent_entry(manifest_body)
        btmh = str(entry.get("btmh") or "").strip().lower()
        rev = str(manifest_body.get("revision") or "").strip().lower()
        mdig = manifest_digest(manifest_body)
        repo = str(manifest_body.get("repo") or "").strip()

    recipe = compute_donation_recipe(
        amount_or_atomic,
        decimals=tok_spec.decimals,
        slots=slots,
        days=days,
        min_per_check_cents=donation_min_per_check_cents(chain_id),
    )
    end_at = start_at + recipe.duration_s
    claim_deadline = end_at + recipe.claim_grace_s
    offer_nonce = derive_donation_offer_nonce(manifest_event_id, version=recipe.version)

    try:
        offer_body, bid, norm_asset = build_escrow_offer_draft(
            publisher_pubkey,
            manifest_dig=mdig,
            btmh=btmh,
            revision=rev,
            chain_asset=tok_spec.ticker,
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
                "mode": ESCROW_MODE_EVM_V1,
                "chain_id": chain_id,
                "contract": norm_contract,
                "token": tok_spec.address,
                "sponsor_address": norm_sponsor,
                "offer_nonce": offer_nonce,
                "verifiers": [dict(v) for v in verifiers],
                "threshold": threshold,
                "claim_deadline": claim_deadline,
            },
        )
    except BountyEventError as exc:
        raise DonationRecipeError(str(exc)) from exc

    st = offer_body["settlement"]
    sorted_verifiers = tuple(dict(v) for v in st["verifiers"])
    verifier_addrs = [v["address"] for v in sorted_verifiers]
    salt = str(st["salt"])
    bid32 = str(st["bounty_id_bytes32"])

    approve_cd = "0x" + encode_erc20_approve(norm_contract, recipe.budget_atomic).hex()
    approve_zero_cd = "0x" + encode_erc20_approve(norm_contract, 0).hex()
    create_cd = (
        "0x"
        + encode_create_bounty(
            salt=salt,
            token=tok_spec.address,
            amount=recipe.budget_atomic,
            claim_deadline=claim_deadline,
            verifiers=verifier_addrs,
            threshold=threshold,
        ).hex()
    )
    reclaim_cd = "0x" + encode_reclaim(bid32).hex()

    return DonationQuote(
        recipe=recipe,
        offer_body=offer_body,
        chain_id=chain_id,
        chain_slug=spec.slug,
        chain_name=spec.name,
        chain_asset=norm_asset,
        contract=norm_contract,
        token_symbol=tok_spec.symbol,
        token_address=tok_spec.address,
        token_decimals=tok_spec.decimals,
        sponsor_address=norm_sponsor,
        publisher_pubkey=publisher_pubkey,
        verifiers=sorted_verifiers,
        threshold=threshold,
        amount_atomic=recipe.budget_atomic,
        start_at=start_at,
        end_at=end_at,
        claim_deadline=claim_deadline,
        salt=salt,
        bounty_id=bid,
        bounty_id_bytes32=bid32,
        approve_calldata=approve_cd,
        approve_zero_calldata=approve_zero_cd,
        create_bounty_calldata=create_cd,
        reclaim_calldata=reclaim_cd,
    )


def build_donation_offer_event(
    publisher_key: KeyPair,
    quote: DonationQuote,
    *,
    created_at: int | None = None,
) -> Event:
    """Sign a DonationQuote with the donation publisher Nostr key, asserting exact salt/id parity."""
    if publisher_key.pubkey_hex != quote.publisher_pubkey:
        raise DonationRecipeError("publisher_key does not match quote.publisher_pubkey")
    b = quote.offer_body
    st = b["settlement"]
    ev = build_bounty_offer(
        publisher_key,
        manifest_dig=str(b["manifest_digest"]),
        btmh=str(b["btmh"]),
        revision=str(b["revision"]),
        chain_asset=str(b["chain_asset"]),
        amount_per_epoch=str(b["amount_per_epoch"]),
        max_slots=int(b["max_slots"]),
        budget=str(b["budget"]),
        epoch_length_s=int(b["epoch_length_s"]),
        start_at=int(b["start_at"]),
        end_at=int(b["end_at"]),
        challenge_deadline_s=int(b["challenge_deadline_s"]),
        k_blocks=int(b["k_blocks"]),
        repo=str(b["repo"]),
        manifest_event_id=str(b["manifest_event_id"]),
        status=str(b["status"]),
        settlement={
            "mode": st["mode"],
            "chain_id": st["chain_id"],
            "contract": st["contract"],
            "token": st["token"],
            "sponsor_address": st["sponsor_address"],
            "offer_nonce": st["offer_nonce"],
            "verifiers": [dict(v) for v in st["verifiers"]],
            "threshold": st["threshold"],
            "claim_deadline": st["claim_deadline"],
        },
        created_at=created_at,
    )
    signed_body = json.loads(ev.content)
    if (
        signed_body["bounty_id"] != quote.bounty_id
        or signed_body["settlement"]["salt"] != quote.salt
        or signed_body["settlement"]["bounty_id_bytes32"] != quote.bounty_id_bytes32
    ):
        raise DonationRecipeError("signed donation offer diverged from quote salt/id")
    return ev
