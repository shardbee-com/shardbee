"""Public catalog storage guard, hostile-Nostr bounded indexer, and sanitized read models (D1-D5)."""

from __future__ import annotations

import base64
import copy
import hashlib
import heapq
import json
import logging
import math
import os
import re
import shlex
import sqlite3
import stat
import string
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from shardbee import dataset_policy, safety
from shardbee.bounty.donate_recipe import (
    DONATION_CLAIM_GRACE_DAYS,
    DONATION_CUSTOM_DAYS,
    DONATION_CUSTOM_SLOTS,
    DONATION_EPOCH_LENGTH_S,
    DONATION_K_BLOCKS,
    DONATION_LARGE_THRESHOLD_CENTS,
    DONATION_MIN_AMOUNT_CENTS,
    DONATION_MIN_PER_CHECK_CENTS,
    DONATION_TIERS,
    DonationRecipeError,
    PublicVerifierConfigError,
    build_donation_offer_draft,
    check_donation_eligibility,
    matches_public_verifiers,
    resolve_donation_publisher,
    resolve_public_verifiers,
)
from shardbee.bounty.events import (
    BountyEventError,
    get_offer_settlement,
    manifest_digest,
    offer_duration_epochs,
    parse_decimal_amount,
    select_claimable_milestone,
    verify_attestation,
    verify_bounty_offer,
    verify_bounty_voucher,
    verify_settlement,
    verify_slot_assignment,
)
from shardbee.catalog.downloads import (
    build_magnet_uri,
    classify_model_origin,
    is_public_https_webseed,
    is_selected_hf_model,
    load_official_registry_map,
    safe_torrent_filename,
    validate_downloadable_torrent,
)
from shardbee.catalog.hf_summaries import lookup_hf_summary
from shardbee.catalog.identity import is_official_pubkey, official_pubkeys, publisher_identity
from shardbee.catalog.latest import group_latest
from shardbee.catalog.scraper import compute_swarm_status
from shardbee.constants import (
    APP_NAME,
    BOUNTY_ATTESTATION_SCHEMA,
    BOUNTY_OFFER_SCHEMA,
    BOUNTY_SETTLEMENT_SCHEMA,
    BOUNTY_SLOT_SCHEMA,
    CURATOR_REVIEW_D,
    CURATOR_TRUST_D,
    DATASET_REPO_PREFIX,
    DEFAULT_NOSTR_RELAYS,
    DEFAULT_SCRAPE_INTERVAL_S,
    DEFAULT_SCRAPE_STALE_AFTER_S,
    INLINE_TORRENT_MAX_BYTES,
    KIND_BOUNTY_ATTESTATION,
    KIND_BOUNTY_OFFER,
    KIND_BOUNTY_SETTLEMENT,
    KIND_BOUNTY_SLOT,
    KIND_BOUNTY_VOUCHER,
    KIND_CURATOR_DOC,
    KIND_MANIFEST,
    KIND_REFS,
    MANIFEST_MAX_EVENT_BYTES,
    NEW_MODEL_WINDOW_S,
    NOSTR_BOUNTY_TAG,
    NOSTR_HUB_TAG,
    PRIMARY_TRACKER_SCRAPE,
    PROFILE_EXT_BTV1,
    ROLE_EXT,
    SCHEMA_EXT_BTV1,
    TORRENT_BLOB_MAX_BYTES,
    UNSPECIFIED_LICENSE,
)
from shardbee.curator import CuratorError, merge_trust_policies, resolve_review_decisions
from shardbee.dataset_policy import dataset_row_eligible, is_dataset_repo, is_ours
from shardbee.evm import (
    ESCROW_MODE_EVM_V1,
    EVM_ESCROW_CHAINS,
    MAINNET_ESCROW_CHAIN_IDS,
    PUBLIC_VERIFIER_THRESHOLD,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    PublicVerifierSpec,
    encode_claim,
    format_atomic_amount,
    get_chain_spec,
    is_testnet_chain,
    normalize_evm_address,
    resolve_token_by_address,
)
from shardbee.index import Index
from shardbee.manifest import (
    ManifestError,
    PinConflictError,
    dataset_loading_call,
    is_ext_btv1_manifest,
    is_selected_hf_manifest,
    manifest_asset_type,
    primary_torrent_entry,
    serialized_event_bytes,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nip05 import parse_badge_claim
from shardbee.nostr.event import Event, get_d_tag
from shardbee.nostr.keys import decode_nip19, encode_npub
from shardbee.nostr.relay import RelayPool
from shardbee.relays import MAX_RELAYS as MAX_RELAYS
from shardbee.relays import validate_relay_url as validate_relay_url
from shardbee.relays import validate_relay_urls as validate_relay_urls
from shardbee.store import Store
from shardbee.summaries import is_author_byline
from shardbee.torrent.profile import parse_torrent
from shardbee.weight_variants import fits_memory_gb, fits_threshold_bytes, smallest_variant

MAX_CATALOG_RELAYS, DEFAULT_SYNC_INTERVAL_S, MAX_FUTURE_SKEW_S = MAX_RELAYS, 300, 600
CATALOG_MAX_MSG_SIZE = 262_144
CATALOG_MAX_EVENTS_PER_QUERY, CATALOG_MAX_BYTES_PER_QUERY = 100, 4_194_304
CATALOG_CYCLE_MAX_EVENTS, CATALOG_CYCLE_MAX_BYTES = 1_000, 16 * 1024 * 1024
MAX_MANIFEST_FILES, MAX_FILE_PATH_LEN, MAX_FILE_PATH_DEPTH = 4_096, 512, 16
MAX_REPO_LEN, MAX_REPO_DEPTH, MAX_REFS_ENTRIES = 200, 4, 256
MAX_ATTESTATION_REASON_INGEST_LEN, MAX_ATTESTATION_REASON_DISPLAY_LEN = 1024, 256
MAX_TRACKERS, MAX_TRACKER_LEN = 16, 256
ALLOWED_TRACKER_SCHEMES = frozenset({"udp", "http", "https", "wss"})
MAX_DB_MANIFESTS, MAX_DB_BOUNTIES, MAX_DB_BOUNTY_EVENTS = 5_000, 2_000, 50_000
MAX_MANIFESTS_PER_PUBLISHER, MAX_MANIFESTS_PER_EXEMPT_PUBLISHER = 500, 2_000
EXEMPT_MANIFEST_RESERVE = 1_500
MAX_REFS_PER_PUBLISHER, MAX_REFS_PER_EXEMPT_PUBLISHER = 500, 2_000
EXEMPT_REFS_RESERVE = 1_500
MAX_BOUNTIES_PER_SPONSOR, MAX_BOUNTY_CHILDREN_PER_SPONSOR = 50, 5_000
MAX_BOUNTIES_PER_DONATION_PUBLISHER, MAX_BOUNTY_CHILDREN_PER_DONATION_PUBLISHER = 500, 10_000
SPONSOR_BACKFILL_BATCH = 50
MAX_BOUNTY_SLOTS, MAX_BOUNTY_SETTLEMENTS, MAX_BOUNTY_ATTESTATIONS = 256, 256, 1_536
MAX_SLOT_EVENT_BYTES, MAX_ATTESTATION_EVENT_BYTES, MAX_SETTLEMENT_EVENT_BYTES = (
    4 * 1024,
    4 * 1024,
    32 * 1024,
)
MAX_SETTLEMENT_REQUEST_TXIDS = 256
MAX_BOUNTY_TIMESTAMP = 253_402_300_799
OFFER_PAGE_ROWS, OFFER_PAGE_BYTES = 64, 2 * 1024 * 1024
CHILD_PAGE_ROWS, CHILD_PAGE_BYTES = 64, 2 * 1024 * 1024
MAX_DETAIL_CACHE_ENTRIES = 128
MAX_BOUNTY_PROJ_CACHE_ENTRIES = 2_048
MAX_VOUCHER_EVENT_BYTES = 4 * 1024
MAX_ESCROW_VOUCHERS_PER_BOUNTY = 10_000
MAX_DB_ESCROW_VOUCHERS = 50_000
VOUCHER_INGEST_CHUNK = 25
_VOUCHER_STREAM_KEY = ("tag", KIND_BOUNTY_VOUCHER)
_VOUCHER_D_RE = re.compile(r"^voucher:([0-9a-f]{32}):(0x[0-9a-f]{40}):([1-9][0-9]{0,77})\Z")
_LOG = logging.getLogger(__name__)

ALLOWED_CATALOG_KINDS = frozenset(
    {
        KIND_MANIFEST,
        KIND_REFS,
        KIND_BOUNTY_OFFER,
        KIND_BOUNTY_SLOT,
        KIND_BOUNTY_ATTESTATION,
        KIND_BOUNTY_SETTLEMENT,
    }
)
_CHILD_BOUNTY_KINDS = frozenset({KIND_BOUNTY_SLOT, KIND_BOUNTY_SETTLEMENT, KIND_BOUNTY_ATTESTATION})
_HEX64_RE, _HEX40_RE, _HEX32_RE = (
    re.compile(r"^[0-9a-f]{64}\Z"),
    re.compile(r"^[0-9a-f]{40}\Z"),
    re.compile(r"^[0-9a-f]{32}\Z"),
)
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}\Z")
_BYTES32_HEX_RE = re.compile(r"^0x[0-9a-f]{64}\Z")
_EVM_TXID_RE, _BOUNTY_ID_RE = re.compile(r"^0x[0-9a-fA-F]{64}\Z"), re.compile(r"^[0-9a-f]{1,64}\Z")
_REPO_SAFE_CHAR_RE = re.compile(r"^[A-Za-z0-9._/@+-]+\Z")
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
_URL_STOP_CHARS = frozenset(" \t\r\n\"'<>()[]{}")
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_BOUNTY_CACHE_TTL_S = 60
_HOME_CACHE_TTL_S = 60.0
_B58_MAP = {
    c: i for i, c in enumerate("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
}
_DAEMON_ONLY_TABLES = (
    "seeding_entries",
    "adopted_partial",
    "bounty_enrolments",
    "aliases",
    "nip05_pins",
    "trusted_bridges",
)
LABEL_TORRENT_VERIFIED = "Torrent checked"
LABEL_SIGNATURE_VERIFIED = "Publisher signed · torrent not yet checked"
LABEL_EXT_CRAWLER_CHECKED = "Older torrent · file list checked"
LABEL_EXT_PUBLISHER_DECLARED = "Older torrent · publisher's file list"
LABEL_EXT_MAGNET_ONLY = "Older torrent · magnet only"
LABEL_SETTLEMENT = "Sponsor-signed settlement"
NEEDS_SEEDERS_MAX = 2
VALID_MODEL_SORTS = frozenset(
    {
        "added",
        "live_first",
        "newest",
        "seeders",
        "downloads",
        "size_asc",
        "size_desc",
        "needs_seeders",
    }
)
VALID_DATASET_FORMATS = frozenset({"parquet", "arrow", "json", "csv", "text", "mixed"})
VALID_DATASET_SORTS = frozenset({"newest", "seeders", "size_asc", "size_desc"})
DATASET_FORMAT_LABELS: dict[str, str] = {
    "parquet": "Parquet",
    "arrow": "Arrow",
    "json": "JSON",
    "csv": "CSV",
    "text": "Text",
    "mixed": "Mixed",
}
DATASET_ROWS_LABELS: dict[str, str] = {
    "n<1K": "Under 1K",
    "1K<n<10K": "1K\u201310K",
    "10K<n<100K": "10K\u2013100K",
    "100K<n<1M": "100K\u20131M",
    "1M<n<10M": "1M\u201310M",
    "10M<n<100M": "10M\u2013100M",
    "100M<n<1B": "100M\u20131B",
    "1B<n<10B": "1B\u201310B",
    "10B<n<100B": "10B\u2013100B",
    "100B<n<1T": "100B\u20131T",
    "n>1T": "Over 1T",
}


def strip_dataset_prefix(repo: str) -> str:
    return repo[len(DATASET_REPO_PREFIX) :] if repo.startswith(DATASET_REPO_PREFIX) else repo


def format_dataset_rows(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    s = scrub_text(raw, max_len=64)
    if not s:
        return None
    return DATASET_ROWS_LABELS.get(s, s)


def dataset_load_snippet(files: Iterable[Mapping[str, Any]]) -> str | None:
    """Return a Python datasets load_dataset snippet when >= 90% of data bytes share one supported extension."""
    call = dataset_loading_call(files)
    return f"from datasets import load_dataset\n\nds = {call}" if call else None


def _freshness_fields(raw_added_at: int, *, now_int: int) -> tuple[int, bool]:
    """Return ``(added_at_capped, is_new)`` under D1/D3 using a single server clock."""
    added_at = min(int(raw_added_at), now_int)
    return added_at, 0 <= (now_int - added_at) < NEW_MODEL_WINDOW_S


def _copy_projected_model(item: dict[str, Any]) -> dict[str, Any]:
    """Shallow-copy a projected model dict plus its optional nested source dicts."""
    out = dict(item)
    if isinstance(out.get("official_source"), dict):
        out["official_source"] = dict(out["official_source"])
    if isinstance(out.get("ext_origin"), dict):
        out["ext_origin"] = dict(out["ext_origin"])
    return out


LIVE_SMALL_RELEASE_MAX_BYTES = 1_048_576


@dataclass(frozen=True)
class CatalogConfig:
    mode: str = "live"
    host: str = "127.0.0.1"
    port: int = 8080
    db_path: str = ":memory:"
    relays: tuple[str, ...] = ()
    sync_interval_s: float = float(DEFAULT_SYNC_INTERVAL_S)
    public_url: str | None = None
    featured_pubkeys: frozenset[str] = frozenset()
    ignored_pubkeys: frozenset[str] = frozenset()
    verified_creators: tuple[tuple[str, str], ...] = ()
    trusted_crawlers: frozenset[str] = frozenset()
    curators: tuple[str, ...] = ()
    torrent_blob_dir: str | None = None
    official_registry_path: str | None = None
    scrape_enabled: bool = True
    scrape_interval_s: float = float(DEFAULT_SCRAPE_INTERVAL_S)
    scrape_external_trackers: bool = False
    primary_scrape_url: str = PRIMARY_TRACKER_SCRAPE
    scrape_stale_after_s: float = float(DEFAULT_SCRAPE_STALE_AFTER_S)
    internal_trackers: tuple[tuple[str, str], ...] = ()
    internal_tracker_networks: tuple[str, ...] = ()
    metrics_dir: str | None = None
    verify_publisher_domains: bool = False
    small_release_max_bytes: int | None = None
    allow_loopback: bool = False
    relay_timeout_s: float = 10.0
    max_msg_size: int = CATALOG_MAX_MSG_SIZE
    max_events_per_query: int = CATALOG_MAX_EVENTS_PER_QUERY
    max_bytes_per_query: int = CATALOG_MAX_BYTES_PER_QUERY
    cycle_max_events: int = CATALOG_CYCLE_MAX_EVENTS
    cycle_max_bytes: int = CATALOG_CYCLE_MAX_BYTES
    max_db_manifests: int = MAX_DB_MANIFESTS
    max_db_bounties: int = MAX_DB_BOUNTIES
    max_db_bounty_events: int = MAX_DB_BOUNTY_EVENTS
    max_manifests_per_publisher: int = MAX_MANIFESTS_PER_PUBLISHER
    max_manifests_per_exempt_publisher: int = MAX_MANIFESTS_PER_EXEMPT_PUBLISHER
    exempt_manifest_reserve: int | None = None
    max_refs_per_publisher: int = MAX_REFS_PER_PUBLISHER
    max_refs_per_exempt_publisher: int = MAX_REFS_PER_EXEMPT_PUBLISHER
    exempt_refs_reserve: int | None = None
    max_bounties_per_sponsor: int = MAX_BOUNTIES_PER_SPONSOR
    max_bounty_children_per_sponsor: int = MAX_BOUNTY_CHILDREN_PER_SPONSOR
    donation_publisher: str | None = None
    public_verifiers: tuple[PublicVerifierSpec, ...] | None = None
    max_bounties_per_donation_publisher: int = MAX_BOUNTIES_PER_DONATION_PUBLISHER
    max_bounty_children_per_donation_publisher: int = MAX_BOUNTY_CHILDREN_PER_DONATION_PUBLISHER


@dataclass
class IngestStats:
    accepted: int = 0
    rejected: int = 0
    dropped_kind: int = 0
    dropped_future: int = 0
    dropped_cap: int = 0


@dataclass
class SyncResult:
    ok_relays: int = 0
    fetched: int = 0
    bytes_received: int = 0
    truncated: bool = False
    stats: IngestStats = field(default_factory=IngestStats)
    backfill_pending: bool = False
    made_progress: bool = False
    voucher_backfill_pending: bool = False
    voucher_made_progress: bool = False


def _has_ctrl_or_space(s: str) -> bool:
    return any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def validate_public_url(raw: str | None) -> str | None:
    """Validate optional --public-url: strictly https:// origin with no path, query, fragment, or creds."""
    if not raw:
        return None
    if (
        not isinstance(raw, str)
        or len(raw) > 256
        or _has_ctrl_or_space(raw)
        or safety.is_openface_url(raw)
    ):
        raise ValueError(f"invalid --public-url: {raw!r}")
    try:
        p = urlsplit(raw)
        _ = p.port
    except ValueError as exc:
        raise ValueError(f"malformed --public-url: {raw!r}") from exc
    if (
        p.scheme.lower() != "https"
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or p.path not in ("", "/")
        or p.query
        or p.fragment
    ):
        raise ValueError(f"--public-url must be https:// origin without path/query/creds: {raw!r}")
    return f"https://{p.netloc}"


def parse_pubkey_or_npub(raw: str) -> str:
    if not isinstance(raw, str) or not (s := raw.strip()):
        raise ValueError("empty public key")
    if s.lower().startswith("npub1"):
        hrp, pk = decode_nip19(s)
        if hrp != "npub" or not _HEX64_RE.match(pk):
            raise ValueError(f"invalid npub: {raw!r}")
        return pk
    if _HEX64_RE.match(s.lower()):
        return s.lower()
    raise ValueError(f"expected npub1... or 64-hex pubkey, got {raw!r}")


def parse_verified_creator(raw: str) -> tuple[str, str]:
    """Parse '<npub_or_hex>:<Creator Label>' for official creator verification badges."""
    if not isinstance(raw, str) or ":" not in raw:
        raise ValueError(f"expected '<npub_or_hex>:<Label>', got {raw!r}")
    key_part, label_part = raw.split(":", 1)
    pk = parse_pubkey_or_npub(key_part)
    label = scrub_text(label_part.strip(), max_len=48)
    if not label:
        raise ValueError(f"empty creator label in {raw!r}")
    return pk, label


def safe_npub(pubkey_hex: str) -> str:
    try:
        return encode_npub(pubkey_hex)
    except ValueError:
        return pubkey_hex


@dataclass
class _BountySnapshot:
    items: list[dict[str, Any]]
    by_id: dict[str, dict[str, Any]]
    active_by_repo: dict[tuple[str, str], int]
    open_by_repo: dict[tuple[str, str], int]
    total_by_repo: dict[tuple[str, str], int]
    bounties_by_release: dict[tuple[str, str, str], list[dict[str, Any]]]
    open_id_by_release: dict[tuple[str, str, str], str]
    model_count: int
    active_count: int
    open_count: int
    full_count: int
    open_slots: int
    settled_count: int
    all_open_count: int
    all_full_count: int
    all_settled_count: int
    active_budgets: dict[str, str]
    settled_totals: dict[str, str]


def _parse_json_obj(raw: str) -> dict[str, Any]:
    """Safely parse JSON content into a dict, catching RecursionError on deeply nested payloads (F1)."""
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, RecursionError, ValueError, TypeError) as exc:
        raise ValueError(f"invalid JSON content: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("JSON content must be an object")
    return obj


def _strip_ctrl_bidi(text: str, *, single_line: bool) -> str:
    """Remove ASCII/C1 control chars and Unicode format/bidi/zero-width chars before scrubbing (G1)."""
    if single_line:
        return "".join(
            " " if c in "\r\n\t" else c
            for c in text
            if (c in "\r\n\t")
            or (ord(c) >= 0x20 and not (0x7F <= ord(c) <= 0x9F) and unicodedata.category(c) != "Cf")
        )
    return "".join(
        c
        for c in text
        if c == "\n"
        or (ord(c) >= 0x20 and not (0x7F <= ord(c) <= 0x9F) and unicodedata.category(c) != "Cf")
    )


def _strip_openface_linear(text: str) -> str:
    """Linear-time, length-preserving ASCII fixed-point removal of openface.co mentions/URLs (F3/G1)."""
    s = text
    for _ in range(16):
        low = s.translate(_ASCII_LOWER)
        idx = low.find("openface.co")
        if idx == -1:
            return s
        parts: list[str] = []
        pos, n = 0, len(s)
        while idx != -1:
            start = idx
            if start > pos and s[start - 1] == ".":
                while start > pos and s[start - 1] in _HOST_CHARS:
                    start -= 1
            if start >= pos + 3 and s[start - 3 : start] == "://":
                sch = start - 3
                while sch > pos and s[sch - 1] in _URL_SCHEME_CHARS:
                    sch -= 1
                if sch < start - 3:
                    start = sch
            end = idx + 11
            if end < n and s[end] == ":":
                p_end = end + 1
                while p_end < n and s[p_end].isdigit():
                    p_end += 1
                if p_end > end + 1:
                    end = p_end
            if end < n and s[end] == "/":
                while end < n and s[end] not in _URL_STOP_CHARS:
                    end += 1
            parts.append(s[pos:start])
            pos = end
            idx = low.find("openface.co", pos)
        parts.append(s[pos:])
        nxt = "".join(parts)
        if len(nxt) >= len(s):
            break
        s = nxt
    max_passes = (len(s) // 11) + 1
    for _ in range(max_passes):
        low = s.translate(_ASCII_LOWER)
        idx = low.find("openface.co")
        if idx == -1:
            return s
        parts_fb: list[str] = []
        pos = 0
        while idx != -1:
            parts_fb.append(s[pos:idx])
            pos = idx + 11
            idx = low.find("openface.co", pos)
        parts_fb.append(s[pos:])
        nxt = "".join(parts_fb)
        if len(nxt) >= len(s):
            break
        s = nxt
    return s


def contains_openface(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    cleaned = _strip_ctrl_bidi(text, single_line=True)
    return bool(safety.is_openface_url(cleaned) or "openface.co" in cleaned.translate(_ASCII_LOWER))


def validate_catalog_repo_path(repo: str) -> list[str]:
    if (
        not isinstance(repo, str)
        or not (1 <= len(repo) <= MAX_REPO_LEN)
        or not _REPO_SAFE_CHAR_RE.match(repo)
        or contains_openface(repo)
    ):
        raise ValueError(f"invalid repo path: {repo!r}")
    segs = safety.validate_rel_path(repo)
    if len(segs) > MAX_REPO_DEPTH:
        raise ValueError(f"repo depth exceeds {MAX_REPO_DEPTH}: {repo!r}")
    return segs


def scrub_text(val: Any, *, max_len: int = 256, single_line: bool = True) -> str:
    if not isinstance(val, str) or not val:
        return ""
    bounded = val[: max(max_len * 4, 2048)]
    cleaned = _strip_ctrl_bidi(bounded, single_line=single_line)
    s = _strip_openface_linear(cleaned)
    s = " ".join(s.split()) if single_line else s.strip()
    return s[:max_len].rstrip() if len(s) > max_len else s


def _trim_words(s: str, n: int) -> str:
    """Trim *s* to at most *n* chars on a word boundary and append an ellipsis if cut."""
    if len(s) <= n:
        return s
    cut = s.rfind(" ", 0, n + 1)
    if cut > 0:
        trimmed = s[:cut].rstrip(" \t\n\r.,;:!?-–—/([{\"'")
        if trimmed:
            return trimmed + "…"
    return s[:n].rstrip() + "…"


def _resolve_display_summary(
    raw_summary: Any,
    *,
    max_len: int,
    is_ext_v1: bool,
    hf_repo: Any,
    hf_commit: Any,
    selected_revision: str,
    allow_hf_snapshot_fallback: bool = True,
) -> str:
    """Resolve display summary from explicit manifest text or read-only HF snapshot fallback (D3)."""
    explicit = scrub_text(raw_summary or "", max_len=max_len)
    if is_author_byline(explicit):  # older HF imports picked up the README author line
        explicit = ""
    if explicit or is_ext_v1 or not allow_hf_snapshot_fallback:
        return explicit
    if not isinstance(hf_repo, str) or not hf_repo or contains_openface(hf_repo):
        return ""
    if not isinstance(hf_commit, str):
        return ""
    commit_l = hf_commit.strip().lower()
    rev_l = (selected_revision or "").strip().lower()
    if not commit_l or commit_l != rev_l or not _HEX40_RE.match(commit_l):
        return ""
    fallback = lookup_hf_summary(hf_repo, commit_l)
    return scrub_text(fallback, max_len=min(max_len, 240)) if fallback else ""


def sanitize_trackers(raw_trackers: Any) -> list[str]:
    if not isinstance(raw_trackers, (list, tuple)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_trackers:
        if not isinstance(item, str):
            continue
        t = item.strip()
        if not (1 <= len(t) <= MAX_TRACKER_LEN) or _has_ctrl_or_space(t) or contains_openface(t):
            continue
        try:
            p = urlsplit(t)
            _ = p.port
        except ValueError:
            continue
        if (
            p.scheme.lower() in ALLOWED_TRACKER_SCHEMES
            and p.hostname
            and p.username is None
            and p.password is None
            and t not in seen
        ):
            seen.add(t)
            out.append(t)
            if len(out) >= MAX_TRACKERS:
                break
    return out


def validate_txid(chain_asset: str, raw_txid: Any) -> tuple[str | None, str]:
    if (
        not isinstance(raw_txid, str)
        or not (s := raw_txid.strip())
        or len(s) > 128
        or _has_ctrl_or_space(s)
        or contains_openface(s)
    ):
        return None, "unrecognized"
    norm = chain_asset.strip().lower()
    family = "solana" if norm.split("/", 1)[0] in ("sol", "solana") else "evm"
    if family == "solana":
        if not (64 <= len(s) <= 88) or any(c not in _B58_MAP for c in s):
            return None, "unrecognized"
        n = 0
        for c in s:
            n = n * 58 + _B58_MAP[c]
        decoded_len = ((n.bit_length() + 7) // 8 if n else 0) + (len(s) - len(s.lstrip("1")))
        return (s, "valid") if decoded_len == 64 else (None, "unrecognized")
    return (s, "valid") if _EVM_TXID_RE.match(s) else (None, "unrecognized")


def format_decimal(val: Decimal) -> str:
    s = format(val, "f")
    if "." not in s:
        return f"{s}.00"
    whole, frac = s.split(".", 1)
    frac = frac.rstrip("0")
    return f"{whole}.{frac.ljust(2, '0')}"


def open_catalog_store(db_path: Path | str, *, mode: str = "live") -> Store:
    """Open a dedicated catalog SQLite DB and refuse daemon, corrupt, or mismatched-mode DBs (D4)."""
    if mode not in ("live", "demo"):
        raise ValueError(f"invalid catalog mode: {mode!r}")
    raw_path = str(db_path)
    if mode == "demo":
        if raw_path != ":memory:":
            raise ValueError("demo mode requires strictly :memory: SQLite storage")
        store = Store(":memory:")
        store.set_catalog_meta("mode", "demo")
        return store
    if raw_path != ":memory:":
        p = Path(raw_path)
        if p.exists() and p.stat().st_size > 0:
            try:
                conn = sqlite3.connect(str(p))
                try:
                    tables = {
                        str(r[0])
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }
                    if tables:
                        if "catalog_meta" not in tables:
                            raise ValueError(
                                f"refusing to open non-catalog database {p}: missing catalog_meta"
                            )
                        row = conn.execute(
                            "SELECT value FROM catalog_meta WHERE key='mode'"
                        ).fetchone()
                        if row is None or str(row[0]) != "live":
                            raise ValueError(
                                f"refusing to open database {p} with catalog mode={row[0] if row else None!r}"
                            )
                        for tbl in _DAEMON_ONLY_TABLES:
                            if (
                                tbl in tables
                                and int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
                                > 0
                            ):
                                raise ValueError(
                                    f"refusing to open daemon database {p} (contains {tbl} rows)"
                                )
                finally:
                    conn.close()
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"refusing to open invalid SQLite database {p}: {exc}") from exc
    store = Store(raw_path)
    existing = store.get_catalog_meta("mode")
    if existing is None:
        store.set_catalog_meta("mode", "live")
    elif existing != "live":
        store.close()
        raise ValueError(f"refusing to open catalog DB with mode={existing!r} in live mode")
    return store


def build_model_snippets(
    *,
    npub: str,
    repo: str,
    revision: str,
    hf_origin: dict[str, Any] | None,
    mode: str = "live",
    is_ext_v1: bool = False,
    is_selected_hf: bool = False,
) -> dict[str, Any]:
    """Generate proxy-accurate zero-config pull and HF_ENDPOINT snippets matching proxy/server.py:563-573 (D5/F7/M8)."""
    if is_ext_v1:
        return {
            "kind": "ext_btv1",
            "pull_supported": False,
            "pull_cmd": None,
            "pull_note": (
                "External BitTorrent v1 swarm — open the Magnet link above in any BitTorrent app, "
                f"or mirror with `{APP_NAME} seedbox`."
            ),
            "hf_endpoint_supported": False,
            "hf_repo_id": None,
            "hf_python": None,
            "hf_note": None,
            "illustrative": mode == "demo",
            "illustrative_note": "Illustrative demo command — synthetic sample in --demo mode."
            if mode == "demo"
            else None,
        }
    target = f"{npub}/{repo}"
    pull_cmd = (
        f"{APP_NAME} pull --hf-cache {shlex.quote(target)} --revision {shlex.quote(revision)}"
    )
    base = {
        "pull_supported": True,
        "pull_cmd": pull_cmd,
        "pull_note": "Uses ShardBee's built-in public relays automatically. Pass --relay only if you want a custom relay.",
        "illustrative": mode == "demo",
        "illustrative_note": "Illustrative demo command — synthetic sample in --demo mode."
        if mode == "demo"
        else None,
    }
    hf_repo = hf_origin.get("repo") if isinstance(hf_origin, dict) else None
    if is_selected_hf:
        return {
            **base,
            "kind": "bridged_selected",
            "pull_note": (
                "Selected GGUF files from Hugging Face. This command downloads all selected files "
                "in this release, including all numbered parts of split GGUF sets and selected companions."
            ),
            "hf_endpoint_supported": False,
            "hf_repo_id": None,
            "hf_python": None,
            "hf_note": (
                "Selected GGUF files mirror only the listed files from Hugging Face, not the full "
                "repository. Download all selected parts with the pull command above, or pick all "
                "numbered parts of a split GGUF set and any companion projector in your torrent app."
            ),
        }
    if isinstance(hf_repo, str) and hf_repo and not contains_openface(hf_repo):
        return {
            **base,
            "kind": "bridged",
            "hf_endpoint_supported": True,
            "hf_repo_id": hf_repo,
            "hf_python": (
                f"# Option A (recommended): load directly from the snapshot_dir printed by `{APP_NAME} pull --hf-cache`\n"
                "from transformers import AutoConfig\n"
                'cfg = AutoConfig.from_pretrained("<snapshot_dir>", local_files_only=True)\n\n'
                "# Option B: via HF_ENDPOINT (requires this publisher registered as a trusted bridge or local alias\n"
                "# in your local daemon index; otherwise unbound org/model names use hf_fallback)\n"
                f"cfg = AutoConfig.from_pretrained({hf_repo!r}, revision={revision!r})"
            ),
            "hf_note": (
                f"Bridged HF model: load from the snapshot_dir returned by `{APP_NAME} pull --hf-cache`, "
                f"or use HF_ENDPOINT with {hf_repo} once this bridge publisher is trusted in your local daemon index."
            ),
        }
    if "/" not in repo:
        return {
            **base,
            "kind": "native_single",
            "hf_endpoint_supported": True,
            "hf_repo_id": target,
            "hf_python": (
                f"# Terminal 1: {APP_NAME} daemon\n"
                f'# Terminal 2: eval "$({APP_NAME} env)"\n'
                "from transformers import AutoConfig, AutoTokenizer\n"
                f"cfg = AutoConfig.from_pretrained({target!r}, revision={revision!r})\n"
                f"tok = AutoTokenizer.from_pretrained({target!r}, revision={revision!r})"
            ),
            "hf_note": None,
        }
    return {
        **base,
        "kind": "native_multi",
        "hf_endpoint_supported": False,
        "hf_repo_id": None,
        "hf_python": None,
        "hf_note": (
            f"Multi-segment native repo names cannot be passed as 3-segment HF_ENDPOINT IDs; "
            f"pull with `{APP_NAME} pull --hf-cache ...` and load from snapshot_dir."
        ),
    }


def _prevalidate_manifest_event(ev: Event) -> tuple[str, str]:
    if len(ev.content.encode("utf-8")) > CATALOG_MAX_MSG_SIZE:
        raise ManifestError("manifest content exceeds size bound")
    body = _parse_json_obj(ev.content)
    is_ext_v1 = body.get("schema") == SCHEMA_EXT_BTV1
    if is_ext_v1:
        ev_bytes = len(
            json.dumps(ev.to_dict(), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
        if ev_bytes > MANIFEST_MAX_EVENT_BYTES:
            raise ManifestError("ext-btv1-1 manifest event exceeds 240 KiB size bound")
    repo, rev, files = body.get("repo"), body.get("revision"), body.get("files")
    if not isinstance(repo, str) or not isinstance(rev, str) or not _HEX40_RE.match(rev):
        raise ManifestError("invalid repo or revision")
    validate_catalog_repo_path(repo)
    lic = body.get("license")
    if not isinstance(lic, str) or not (1 <= len(lic) <= 512):
        raise ManifestError("license missing or exceeds length bound")
    if "parent_revision" in body and (
        not isinstance(body["parent_revision"], str) or not _HEX40_RE.match(body["parent_revision"])
    ):
        raise ManifestError("invalid parent_revision (must be 40-hex)")
    min_files = 0 if is_ext_v1 else 1
    if not isinstance(files, list) or not (min_files <= len(files) <= MAX_MANIFEST_FILES):
        raise ManifestError(
            f"manifest file count out of bounds ({min_files}..{MAX_MANIFEST_FILES})"
        )
    for f in files:
        if not isinstance(f, dict) or not isinstance(p := f.get("path"), str):
            raise ManifestError("manifest file missing string path")
        if (
            not (1 <= len(p) <= MAX_FILE_PATH_LEN)
            or p.count("/") + 1 > MAX_FILE_PATH_DEPTH
            or contains_openface(p)
        ):
            raise ManifestError(f"file path exceeds bounds or disallowed host: {p[:64]!r}")
    return repo, rev


def _prevalidate_refs_event(ev: Event) -> str:
    if len(ev.content.encode("utf-8")) > CATALOG_MAX_MSG_SIZE:
        raise ManifestError("refs content exceeds size bound")
    body = _parse_json_obj(ev.content)
    if not isinstance(repo := body.get("repo"), str):
        raise ManifestError("invalid refs body")
    validate_catalog_repo_path(repo)
    refs, tags = body.get("refs"), body.get("tags")
    if not isinstance(refs, dict) or len(refs) > MAX_REFS_ENTRIES:
        raise ManifestError("refs mapping invalid or exceeds entry cap")
    if tags is not None and (not isinstance(tags, dict) or len(tags) > MAX_REFS_ENTRIES):
        raise ManifestError("tags mapping exceeds entry cap")
    for mapping in (refs, tags or {}):
        for k, v in mapping.items():
            if (
                not isinstance(k, str)
                or not (1 <= len(k) <= 128)
                or (len(k) == 40 and all(c in "0123456789abcdefABCDEF" for c in k))
                or contains_openface(k)
                or not isinstance(v, str)
                or not _HEX40_RE.match(v)
            ):
                raise ManifestError("invalid refs/tags key or non-40-hex target")
    return repo


def _parse_stored_offer(ev: Event) -> dict[str, Any] | None:
    """Fast structural parse of an already-ingested Kind 33005 offer (no Schnorr re-verify on read, F2)."""
    if ev.kind != KIND_BOUNTY_OFFER:
        return None
    try:
        b = _parse_json_obj(ev.content)
        bid = b.get("bounty_id")
        if (
            b.get("schema") != BOUNTY_OFFER_SCHEMA
            or not isinstance(bid, str)
            or not _HEX32_RE.match(bid)
            or get_d_tag(ev) != bid
            or b.get("status") not in ("active", "paused", "closed")
            or not isinstance(b.get("btmh"), str)
            or not _HEX64_RE.match(b["btmh"])
            or not isinstance(b.get("manifest_digest"), str)
            or not _HEX64_RE.match(b["manifest_digest"])
            or not isinstance(b.get("revision"), str)
            or not _HEX40_RE.match(b["revision"])
            or not isinstance(b.get("chain_asset"), str)
        ):
            return None
        parse_decimal_amount(b.get("budget"))
        parse_decimal_amount(b.get("amount_per_epoch"))
        start_at, end_at = int(b["start_at"]), int(b["end_at"])
        if (
            int(b["max_slots"]) < 1
            or start_at < 0
            or end_at <= start_at
            or start_at > MAX_BOUNTY_TIMESTAMP
            or end_at > MAX_BOUNTY_TIMESTAMP
        ):
            return None
        if "settlement" in b:
            st = b["settlement"]
            if (
                not isinstance(st, dict)
                or st.get("mode") != ESCROW_MODE_EVM_V1
                or isinstance(st.get("chain_id"), bool)
                or not isinstance(st.get("chain_id"), int)
                or isinstance(st.get("claim_deadline"), bool)
                or not isinstance(st.get("claim_deadline"), int)
                or int(st["claim_deadline"]) > MAX_BOUNTY_TIMESTAMP
                or isinstance(st.get("threshold"), bool)
                or not isinstance(st.get("threshold"), int)
                or not isinstance(st.get("verifiers"), list)
                or not st["verifiers"]
                or not isinstance(st.get("contract"), str)
                or not _EVM_ADDR_RE.match(st["contract"])
                or not isinstance(st.get("token"), str)
                or not _EVM_ADDR_RE.match(st["token"])
                or not isinstance(st.get("bounty_id_bytes32"), str)
                or not _BYTES32_HEX_RE.match(st["bounty_id_bytes32"])
            ):
                return None
        return b
    except (BountyEventError, ValueError, TypeError, KeyError):
        return None


def _parse_stored_slot(ev: Event, *, sponsor_pk: str, bid: str) -> dict[str, Any] | None:
    if ev.kind != KIND_BOUNTY_SLOT or ev.pubkey != sponsor_pk:
        return None
    try:
        b = _parse_json_obj(ev.content)
        spk = b.get("seeder_pubkey")
        if (
            b.get("schema") != BOUNTY_SLOT_SCHEMA
            or b.get("bounty_id") != bid
            or not isinstance(spk, str)
            or not _HEX64_RE.match(spk)
            or get_d_tag(ev) != f"{bid}:{spk}"
            or b.get("status") not in ("assigned", "revoked")
            or not isinstance(b.get("subnet_key"), str)
            or "/" not in b["subnet_key"]
            or isinstance(b.get("slot_index"), bool)
            or not isinstance(b.get("slot_index"), int)
        ):
            return None
        return b
    except (ValueError, TypeError, KeyError):
        return None


def _parse_stored_attestation(
    ev: Event, *, sponsor_pk: str, bid: str, asset: str
) -> dict[str, Any] | None:
    if ev.kind != KIND_BOUNTY_ATTESTATION or ev.pubkey != sponsor_pk:
        return None
    try:
        b = _parse_json_obj(ev.content)
        spk = b.get("seeder_pubkey")
        ep = b.get("epoch")
        if (
            b.get("schema") != BOUNTY_ATTESTATION_SCHEMA
            or b.get("bounty_id") != bid
            or b.get("chain_asset") != asset
            or not isinstance(spk, str)
            or not _HEX64_RE.match(spk)
            or isinstance(ep, bool)
            or not isinstance(ep, int)
            or get_d_tag(ev) != f"{bid}:{ep}:{spk}"
            or not isinstance(b.get("passed"), bool)
            or not isinstance(b.get("bt_probe_passed"), bool)
        ):
            return None
        return b
    except (ValueError, TypeError, KeyError):
        return None


def _parse_stored_settlement(
    ev: Event, *, sponsor_pk: str, bid: str, asset: str
) -> dict[str, Any] | None:
    if ev.kind != KIND_BOUNTY_SETTLEMENT or ev.pubkey != sponsor_pk:
        return None
    try:
        b = _parse_json_obj(ev.content)
        pid = b.get("payout_id")
        if (
            b.get("schema") != BOUNTY_SETTLEMENT_SCHEMA
            or b.get("bounty_id") != bid
            or b.get("chain_asset") != asset
            or not isinstance(pid, str)
            or not pid
            or get_d_tag(ev) != f"{bid}:{pid}"
            or not isinstance(b.get("outputs"), dict)
            or not b["outputs"]
            or not isinstance(b.get("request_txids"), dict)
        ):
            return None
        return b
    except (ValueError, TypeError, KeyError):
        return None


def _sanitize_hex40_map(raw_map: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in raw_map.items():
        if isinstance(v, str) and _HEX40_RE.match(v):
            sk = scrub_text(k, max_len=128)
            if sk and not (len(sk) == 40 and all(c in "0123456789abcdefABCDEF" for c in sk)):
                out[sk] = v
    return out


def read_torrent_blob_from_dir(
    blob_dir: Path, sha64: str, *, max_bytes: int = TORRENT_BLOB_MAX_BYTES
) -> bytes | None:
    """Safely read a verified <sha64>.torrent file from a dedicated blob directory (M10 D4).

    Enforces strict 64-hex filename, non-symlink regular file via lstat + O_NOFOLLOW,
    byte cap <= max_bytes before reading, and exact SHA-256 verification.
    """
    if not isinstance(sha64, str) or not _HEX64_RE.match(sha64):
        return None
    path = blob_dir / f"{sha64}.torrent"
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or not (0 < st.st_size <= max_bytes):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None
    if not (0 < len(raw) <= max_bytes):
        return None
    if hashlib.sha256(raw).hexdigest() != sha64:
        return None
    return raw


class CatalogIndexer:
    """Bounded Nostr catalog indexer and strictly read-only public read model (D2/D3/D4)."""

    def __init__(
        self, store: Store, config: CatalogConfig, *, clock: Callable[[], float] = time.time
    ) -> None:
        self.store, self.config, self._clock = store, config, clock
        self.metrics: Any = None
        self.index = Index(store, relay_pool=None, clock=clock)
        self.last_sync_at: float | None = None
        self.relays_ok: int = 0
        self.last_sync_truncated: bool = False
        self.last_sync_stats = IngestStats()
        self._ingest_gen: int = 0
        self._cap_hit: bool = False
        self._bounty_cache_key: tuple[int, tuple[int, ...]] | None = None
        self._bounty_cache_expires_at: int = 0
        self._bounty_cache: _BountySnapshot | None = None
        self._bounty_recompute_count: int = 0
        self._bounty_proj_cache: dict[
            str,
            tuple[
                tuple[Any, ...], dict[str, Any], list[tuple[str, str, str]], dict[str, Any] | None
            ],
        ] = {}
        self._bounty_detail_cache_key: tuple[int, tuple[int, ...]] | None = None
        self._bounty_detail_cache: dict[str, tuple[int, dict[str, Any]]] = {}
        self._model_detail_cache_key: tuple[int, tuple[int, ...]] | None = None
        self._model_detail_cache: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._model_detail_raw_added_at: dict[tuple[str, str], int] = {}
        self._inline_torrent_dl_cache: dict[tuple[str, str, str, str, str], bool] = {}
        self._db_torrent_dl_cache: dict[tuple[str, str, str, str, str], bool] = {}
        self._latest_cache: (
            tuple[
                tuple[int, int],
                float,
                float,
                tuple[dict[str, Any], ...],
                dict[tuple[str, str], tuple[int, tuple[int | None, float | None, int, int]]],
                _BountySnapshot,
            ]
            | None
        ) = None
        self._overview_cache: (
            tuple[
                tuple[int, int],
                float,
                float,
                dict[str, int],
                dict[str, int],
                tuple[str, ...],
                _BountySnapshot,
            ]
            | None
        ) = None
        self._featured_home_cache: (
            tuple[
                tuple[int, int],
                float,
                float,
                dict[str, Any],
                tuple[tuple[int, tuple[int | None, float | None, int, int]], ...],
                _BountySnapshot,
            ]
            | None
        ) = None
        self._unfeatured_home_cache: (
            tuple[
                tuple[int, int],
                float,
                float,
                dict[str, Any],
                tuple[tuple[int, tuple[int | None, float | None, int, int]], ...],
                _BountySnapshot,
            ]
            | None
        ) = None
        self._needs_seeders_cache: (
            tuple[
                tuple[int, int],
                float,
                float,
                dict[str, Any],
                tuple[tuple[int, tuple[int | None, float | None, int, int]], ...],
                _BountySnapshot,
            ]
            | None
        ) = None
        self._backfill_until: dict[tuple[str, int], int] = {}
        self._backfill_stop_ids: dict[tuple[str, int], frozenset[str]] = {}
        self._stream_head_ids: dict[tuple[str, int], frozenset[str]] = {}
        self._stream_head_incomplete: set[tuple[str, int]] = set()
        self._last_sponsors: frozenset[str] = frozenset()
        self._sponsor_batch_offset: int = 0
        self._sync_cycle_idx: int = 0
        self._static_verified_creators: dict[str, str] = dict(self.config.verified_creators)
        self._static_trusted_crawlers: frozenset[str] = frozenset(self.config.trusted_crawlers)
        self._static_featured_pubkeys: frozenset[str] = frozenset(self.config.featured_pubkeys)
        self._static_ignored_pubkeys: frozenset[str] = frozenset(self.config.ignored_pubkeys)
        curators_seen: set[str] = set()
        curators_ordered: list[str] = []
        for raw_c in self.config.curators:
            pk_c = parse_pubkey_or_npub(raw_c)
            if pk_c not in curators_seen:
                curators_seen.add(pk_c)
                curators_ordered.append(pk_c)
        self._curators: tuple[str, ...] = tuple(curators_ordered)
        self._torrent_blob_dir: Path | None = (
            Path(self.config.torrent_blob_dir)
            if (self.config.torrent_blob_dir and self.config.mode != "demo")
            else None
        )
        self._blob_dir_verify_cache: dict[tuple[str, str, str, str, int, int], bool] = {}
        self._curator_trust_docs: dict[str, dict[str, Any]] = {}
        self._curator_review_docs: dict[str, dict[str, Any]] = {}
        self._dataset_offer_event_ids: frozenset[str] = frozenset()
        self._all_dataset_offer_event_ids: frozenset[str] = frozenset()
        self._pending_unignore_authors: set[str] = set()
        self._unignore_kinds_remaining: set[int] = set()
        self._verified_creators: dict[str, str] = {}
        self._publisher_domains: dict[str, str] = {}
        self._trusted_crawlers: frozenset[str] = frozenset()
        self._featured_pubkeys: frozenset[str] = frozenset()
        self._ignored_pubkeys: frozenset[str] = frozenset()
        self._trusted_external_pubkeys: frozenset[str] = frozenset()
        self._official_registry: dict[str, dict[str, str]] = load_official_registry_map(
            self.config.official_registry_path
        )
        self._official_registry_btihs: frozenset[str] = frozenset(self._official_registry)
        # Resolve optional M15 donation publisher & 2-of-3 public verifiers (fail closed when unconfigured).
        self._donation_publisher: str | None = None
        self._donation_publisher_npub: str | None = None
        if self.config.mode != "demo":
            try:
                pub_hex, pub_npub = resolve_donation_publisher(
                    override=self.config.donation_publisher,
                    read_env=True,
                )
                self._donation_publisher = pub_hex
                self._donation_publisher_npub = pub_npub
            except PublicVerifierConfigError:
                self._donation_publisher = None
                self._donation_publisher_npub = None
        self._public_verifiers: tuple[PublicVerifierSpec, ...] | None = None
        if self.config.mode != "demo":
            try:
                self._public_verifiers = resolve_public_verifiers(
                    override=self.config.public_verifiers,
                    read_env=True,
                )
            except PublicVerifierConfigError:
                self._public_verifiers = None
        self._load_persisted_curator_state()
        self._primary_head_seen: set[tuple[str, int]] = set()
        self._cold_sync_saw_events: bool = False
        self._catalog_guard_snapshot: dict[str, Any] | None = None
        raw_ready = self.store.get_catalog_meta("initial_sync_complete")
        self._initial_sync_complete: bool = raw_ready == "1"
        if not self._initial_sync_complete:
            if self.config.mode == "demo":
                self._mark_initial_sync_complete()
            elif raw_ready is None:
                if self.store.count_manifests() > 0:
                    # Pre-M13 warm DB holding models: latch ready immediately.
                    self._mark_initial_sync_complete()
                else:
                    # Cold DB: persist '0' so an interrupted first backfill cannot trigger
                    # the pre-M13 warm-DB shortcut on restart.
                    self.store.set_catalog_meta("initial_sync_complete", "0")
        self.refresh_catalog_guard()

    def _mark_initial_sync_complete(self) -> bool:
        """Persist one-way readiness latch in catalog_meta('initial_sync_complete', '1')."""
        if self._initial_sync_complete:
            return False
        self.store.set_catalog_meta("initial_sync_complete", "1")
        self._initial_sync_complete = True
        return True

    def _maybe_mark_initial_sync_complete(self) -> bool:
        if self._initial_sync_complete:
            return False
        if self._cold_sync_saw_events and self.store.count_manifests() == 0:
            return False
        marked = self._mark_initial_sync_complete()
        if marked:
            self.refresh_catalog_guard()
        return marked

    def is_ready(self) -> bool:
        return self._initial_sync_complete

    def _catalog_backfill_pending(self) -> bool:
        return any(k != _VOUCHER_STREAM_KEY for k in self._backfill_until)

    def has_backfill_pending(self) -> bool:
        return self._catalog_backfill_pending() or bool(
            self._pending_unignore_authors and self._unignore_kinds_remaining
        )

    def _load_meta_pubkey_set(self, key: str) -> set[str]:
        raw = self.store.get_catalog_meta(key)
        if not raw:
            return set()
        try:
            vals = json.loads(raw)
        except (ValueError, TypeError):
            return set()
        if not isinstance(vals, list):
            return set()
        return {str(v).lower() for v in vals if isinstance(v, str) and _HEX64_RE.match(v.lower())}

    def _save_meta_pubkey_set(self, key: str, pubkeys: Iterable[str]) -> None:
        self.store.set_catalog_meta(
            key, json.dumps(sorted({p.lower() for p in pubkeys}), separators=(",", ":"))
        )

    def _load_persisted_curator_state(self) -> None:
        prev_ignored = self._load_meta_pubkey_set("last_effective_ignored")
        pending_unignore = self._load_meta_pubkey_set("pending_unignore_authors")
        if pending_unignore:
            self._pending_unignore_authors.update(pending_unignore)
            self._unignore_kinds_remaining = {KIND_MANIFEST, KIND_REFS, KIND_BOUNTY_OFFER}
        if self._curators:
            loaded = self.store.load_curator_events(
                authors=self._curators, d_tags=[CURATOR_TRUST_D, CURATOR_REVIEW_D]
            )
            self._curator_trust_docs = {
                pk: body for (pk, slot), (_ev, body) in loaded.items() if slot == CURATOR_TRUST_D
            }
            self._curator_review_docs = {
                pk: body for (pk, slot), (_ev, body) in loaded.items() if slot == CURATOR_REVIEW_D
            }
        self._apply_effective_policy(prev_ignored=prev_ignored)

    def dataset_offer_event_ids(self) -> frozenset[str]:
        return self._dataset_offer_event_ids

    def _refresh_dataset_offer_ids(self) -> None:
        ds_only_btmhs = self.store.dataset_only_btmhs()
        ds_ids: set[str] = set()
        all_ds_ids: set[str] = set()
        for batch in self.store.catalog_iter_bounty_offers_paged(
            batch_rows=OFFER_PAGE_ROWS,
            batch_bytes=OFFER_PAGE_BYTES,
            max_total=self.config.max_db_bounties,
        ):
            for oev in batch:
                offer = _parse_stored_offer(oev)
                if offer is None:
                    continue
                btmh = str(offer.get("btmh") or "").lower()
                matched, primary_meta = self._match_offer_releases(
                    btmh=btmh,
                    revision=str(offer.get("revision") or ""),
                    want_digest=str(offer.get("manifest_digest") or ""),
                    want_event_id=str(offer.get("manifest_event_id") or ""),
                )
                is_ds_allowed = bool(
                    matched
                    and primary_meta is not None
                    and primary_meta.get("asset_type") == "dataset"
                )
                is_ds_offer = (
                    is_dataset_repo(offer.get("repo"))
                    or (len(btmh) == 64 and btmh in ds_only_btmhs)
                    or is_ds_allowed
                    or (primary_meta is not None and bool(primary_meta.get("_dataset_blocked")))
                )
                if is_ds_offer:
                    all_ds_ids.add(oev.id)
                    if not is_ds_allowed:
                        ds_ids.add(oev.id)
        self._dataset_offer_event_ids = frozenset(ds_ids)
        self._all_dataset_offer_event_ids = frozenset(all_ds_ids)

    def _refresh_dataset_visibility(self) -> int:
        rows = self.store.list_dataset_manifests_for_visibility()
        if not rows:
            return 0
        dec_cache: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
        updates: list[tuple[int, str, str, str]] = []
        for r in rows:
            pk = str(r["pubkey"])
            repo = str(r["repo"])
            rev = str(r["revision"])
            btih = str(r["btih"] or "").lower()
            digest = str(r["manifest_digest"] or "").lower()
            lic_open = bool(r["license_open"])
            cur_vis = int(r["visible"])

            if pk not in dec_cache:
                dec_cache[pk] = (
                    resolve_review_decisions(
                        self._curators, self._curator_review_docs, crawler_pubkey=pk
                    )
                    if self._curators
                    else {}
                )
            dec = dec_cache[pk].get((btih, digest))
            if dec is not None and dec.get("repo") and dec["repo"] != repo:
                dec = None

            if dec is not None and dec.get("action") == "reject":
                want_vis = 0
            elif is_ours(pk, trusted_crawlers=self._static_trusted_crawlers):
                want_vis = 1 if lic_open else 0
            else:
                want_vis = 1 if (dec is not None and dec.get("action") == "approve") else 0

            if want_vis != cur_vis:
                updates.append((want_vis, pk, repo, rev))

        if not updates:
            return 0
        changed = self.store.set_dataset_manifest_visibility(updates)
        if changed > 0:
            self._ingest_gen += 1
            self._bounty_cache = None
            self._bounty_proj_cache.clear()
            self._bounty_detail_cache.clear()
            self._model_detail_cache.clear()
            self._model_detail_raw_added_at.clear()
            self._invalidate_home_caches()
        return changed

    def _apply_effective_policy(self, *, prev_ignored: set[str] | None = None) -> None:
        old_ignored = set(self._ignored_pubkeys) if prev_ignored is None else set(prev_ignored)
        old_featured = set(self._featured_pubkeys)
        old_verified_creators = dict(self._verified_creators)
        old_trusted_ext = set(self._trusted_external_pubkeys)
        policy = merge_trust_policies(
            self._curators,
            self._curator_trust_docs,
            static_verified_creators=self._static_verified_creators,
            static_trusted_crawlers=self._static_trusted_crawlers,
            static_featured_publishers=self._static_featured_pubkeys,
            static_ignored_publishers=self._static_ignored_pubkeys,
        )
        self._verified_creators = policy.verified_creators
        self._trusted_crawlers = policy.trusted_crawlers
        self._featured_pubkeys = policy.featured_publishers
        self._ignored_pubkeys = policy.ignored_publishers
        # Keep dynamic featured_publishers strictly separate from _trusted_external_pubkeys (D3).
        self._trusted_external_pubkeys = self._trusted_crawlers | (
            self._static_featured_pubkeys - self._ignored_pubkeys
        )
        if (
            set(self._featured_pubkeys) != old_featured
            or self._verified_creators != old_verified_creators
            or set(self._trusted_external_pubkeys) != old_trusted_ext
            or set(self._ignored_pubkeys) != old_ignored
        ):
            self._ingest_gen += 1
            self._bounty_cache = None
            self._bounty_detail_cache.clear()
            self._model_detail_cache.clear()
            self._model_detail_raw_added_at.clear()
            self._invalidate_home_caches()

        if self._ignored_pubkeys:
            for ig_pk in self._ignored_pubkeys:
                self._publisher_domains.pop(ig_pk, None)
            removed = self.store.purge_publishers(self._ignored_pubkeys)
            if removed > 0:
                self._ingest_gen += 1
                self._bounty_cache = None
                self._bounty_proj_cache.clear()
                self._bounty_detail_cache.clear()
                self._model_detail_cache.clear()
                self._model_detail_raw_added_at.clear()
                self._invalidate_home_caches()

        # Any author re-ignored leaves pending un-ignore backfill.
        if self._pending_unignore_authors and self._ignored_pubkeys:
            self._pending_unignore_authors -= self._ignored_pubkeys
            if not self._pending_unignore_authors:
                self._unignore_kinds_remaining.clear()

        unignored = old_ignored - set(self._ignored_pubkeys)
        if unignored:
            self._pending_unignore_authors.update(unignored)
            self._unignore_kinds_remaining = {KIND_MANIFEST, KIND_REFS, KIND_BOUNTY_OFFER}
            for kind in (KIND_MANIFEST, KIND_REFS, KIND_BOUNTY_OFFER):
                ukey = ("unignore", kind)
                self._backfill_until.pop(ukey, None)
                self._backfill_stop_ids.pop(ukey, None)
                self._stream_head_ids.pop(ukey, None)
                self._stream_head_incomplete.discard(ukey)

        self._save_meta_pubkey_set("last_effective_ignored", self._ignored_pubkeys)
        self._save_meta_pubkey_set("pending_unignore_authors", self._pending_unignore_authors)
        self._refresh_dataset_visibility()
        self._refresh_dataset_offer_ids()
        if hasattr(self, "_initial_sync_complete"):
            self.refresh_catalog_guard()

    def ingest_curator_events(self, events: Iterable[Event], *, now: int | None = None) -> int:
        """Verify and monotonically apply Kind 33012 curator trust and review events."""
        if not self._curators:
            return 0
        ts_now = self._now_int() if now is None else int(now)
        updated_trust = 0
        updated_review = 0
        for ev in events:
            if not isinstance(ev, Event) or ev.kind != KIND_CURATOR_DOC:
                continue
            if ev.pubkey not in self._curators:
                continue
            d_tag = get_d_tag(ev)
            if d_tag not in (CURATOR_TRUST_D, CURATOR_REVIEW_D):
                continue
            try:
                stored, _d_tag, _body = self.store.upsert_curator_event(
                    ev,
                    allowed_authors=self._curators,
                    expected_d=d_tag,
                    now=ts_now,
                )
            except CuratorError:
                continue
            if stored:
                if d_tag == CURATOR_TRUST_D:
                    updated_trust += 1
                else:
                    updated_review += 1
        if updated_trust > 0 or updated_review > 0:
            loaded = self.store.load_curator_events(
                authors=self._curators, d_tags=[CURATOR_TRUST_D, CURATOR_REVIEW_D]
            )
            if updated_trust > 0:
                self._curator_trust_docs = {
                    pk: body
                    for (pk, slot), (_ev, body) in loaded.items()
                    if slot == CURATOR_TRUST_D
                }
            if updated_review > 0:
                self._curator_review_docs = {
                    pk: body
                    for (pk, slot), (_ev, body) in loaded.items()
                    if slot == CURATOR_REVIEW_D
                }
            if updated_trust > 0:
                self._apply_effective_policy()
            else:
                self._refresh_dataset_visibility()
                self._refresh_dataset_offer_ids()
        return updated_trust + updated_review

    def get_torrent_blob_by_sha(self, sha64: str) -> bytes | None:
        """Read & verify a <= 2 MiB metadata blob by exact SHA-256 from --torrent-blob-dir (M10 D4)."""
        if self._torrent_blob_dir is None or not _HEX64_RE.match(sha64):
            return None
        asset_types = self.store.get_torrent_sha_asset_types(sha64)
        if "dataset" in asset_types and "model" not in asset_types:
            rows = self.store.get_manifests_by_torrent_sha(sha64)
            allowed = next((r for r in rows if self.dataset_torrent_allowed(r)), None)
            if allowed is None:
                return None
            raw = read_torrent_blob_from_dir(
                self._torrent_blob_dir, sha64, max_bytes=TORRENT_BLOB_MAX_BYTES
            )
            if raw is None:
                return None
            try:
                return validate_downloadable_torrent(
                    raw,
                    expected_sha256=sha64,
                    expected_btih=str(allowed["btih"]),
                    expected_btmh=str(allowed["btmh"]),
                    role=str(allowed.get("role") or "own"),
                    max_bytes=TORRENT_BLOB_MAX_BYTES,
                )
            except (ValueError, safety.SafetyError):
                return None
        raw = read_torrent_blob_from_dir(
            self._torrent_blob_dir, sha64, max_bytes=TORRENT_BLOB_MAX_BYTES
        )
        if raw is None:
            return None
        try:
            meta = parse_torrent(raw)
            if "model" not in asset_types:
                has_weights = False
                for tf in meta.regular_files:
                    if safety.classify_file_role(tf.path) == "weights":
                        has_weights = True
                if not has_weights:
                    return None
            return validate_downloadable_torrent(
                raw,
                expected_sha256=sha64,
                expected_btih=meta.btih,
                expected_btmh=meta.btmh,
                role="own",
                max_bytes=TORRENT_BLOB_MAX_BYTES,
            )
        except (ValueError, safety.SafetyError):
            return None

    def _now_int(self) -> int:
        return int(self._clock())

    def _exempt_quota_pubkeys(self) -> frozenset[str]:
        """Exempt set = configured trusted crawlers U featured publishers (#9/#10)."""
        return self._trusted_crawlers | self._featured_pubkeys

    def _effective_manifest_reserve(self) -> int:
        if self.config.exempt_manifest_reserve is not None:
            return max(
                0, min(int(self.config.exempt_manifest_reserve), self.config.max_db_manifests)
            )
        return EXEMPT_MANIFEST_RESERVE if self.config.max_db_manifests >= MAX_DB_MANIFESTS else 0

    def _effective_refs_reserve(self) -> int:
        if self.config.exempt_refs_reserve is not None:
            return max(0, min(int(self.config.exempt_refs_reserve), self.config.max_db_manifests))
        return EXEMPT_REFS_RESERVE if self.config.max_db_manifests >= MAX_DB_MANIFESTS else 0

    def _manifest_quota_state(
        self,
        pubkey: str,
        repo: str,
        rev: str,
        *,
        exempt: frozenset[str],
    ) -> tuple[str, int]:
        """Return ('allow' | 'deny' | 'evict', pub_count) without mutating the store."""
        if self.store.has_manifest_key(pubkey, repo, rev):
            return "allow", 0
        is_exempt = pubkey in exempt
        pub_count = self.store.count_manifests_by_publisher(pubkey)
        pub_cap = (
            self.config.max_manifests_per_exempt_publisher
            if is_exempt
            else self.config.max_manifests_per_publisher
        )
        if pub_count >= pub_cap:
            return "deny", pub_count
        g_cap = self.config.max_db_manifests
        reserve = self._effective_manifest_reserve()
        over_global = self.store.count_manifests() >= g_cap
        over_non_exempt = not is_exempt and self.store.count_non_exempt_manifests(exempt) >= max(
            0, g_cap - reserve
        )
        if over_global or over_non_exempt:
            return "evict", pub_count
        return "allow", pub_count

    def _ref_quota_state(
        self, pubkey: str, repo: str, *, exempt: frozenset[str]
    ) -> tuple[str, int]:
        """Return ('allow' | 'deny' | 'evict', pub_count) without mutating the store."""
        if self.store.has_refs_key(pubkey, repo):
            return "allow", 0
        is_exempt = pubkey in exempt
        pub_count = self.store.count_refs_by_publisher(pubkey)
        pub_cap = (
            self.config.max_refs_per_exempt_publisher
            if is_exempt
            else self.config.max_refs_per_publisher
        )
        if pub_count >= pub_cap:
            return "deny", pub_count
        g_cap = self.config.max_db_manifests
        reserve = self._effective_refs_reserve()
        over_global = self.store.count_refs() >= g_cap
        over_non_exempt = not is_exempt and self.store.count_non_exempt_refs(exempt) >= max(
            0, g_cap - reserve
        )
        if over_global or over_non_exempt:
            return "evict", pub_count
        return "allow", pub_count

    def ingest_events(
        self,
        events: Iterable[Event],
        *,
        now: int | None = None,
        _refresh_guard: bool = True,
    ) -> IngestStats:
        stats = IngestStats()
        ts_now = self._now_int() if now is None else int(now)
        max_ts = ts_now + MAX_FUTURE_SKEW_S
        exempt = self._exempt_quota_pubkeys()
        protected_digests_box: list[frozenset[str] | None] = [None]
        manifests, refs_evs, offers, children = [], [], [], []
        for ev in events:
            if not isinstance(ev, Event):
                stats.rejected += 1
            elif ev.pubkey in self._ignored_pubkeys:
                continue
            elif ev.kind not in ALLOWED_CATALOG_KINDS:
                stats.dropped_kind += 1
            elif ev.created_at > max_ts:
                stats.dropped_future += 1
            elif ev.kind == KIND_MANIFEST:
                manifests.append(ev)
            elif ev.kind == KIND_REFS:
                refs_evs.append(ev)
            elif ev.kind == KIND_BOUNTY_OFFER:
                offers.append(ev)
            else:
                children.append(ev)

        dataset_manifest_ingested = False
        offer_ingested = False
        for ev in manifests:
            try:
                repo, rev = _prevalidate_manifest_event(ev)
                q_state, pub_count = self._manifest_quota_state(ev.pubkey, repo, rev, exempt=exempt)
                if q_state == "deny":
                    stats.dropped_cap += 1
                    continue
                blob_raw: bytes | None = None
                if self._torrent_blob_dir is not None:
                    raw_body = _parse_json_obj(ev.content)
                    if raw_body.get("schema") != SCHEMA_EXT_BTV1:
                        tf = raw_body.get("torrent_file")
                        if (
                            isinstance(tf, dict)
                            and not isinstance(tf.get("inline_b64"), str)
                            and isinstance(exp_sha := tf.get("sha256"), str)
                            and _HEX64_RE.match(exp_sha)
                        ):
                            blob_raw = read_torrent_blob_from_dir(
                                self._torrent_blob_dir,
                                exp_sha,
                                max_bytes=TORRENT_BLOB_MAX_BYTES,
                            )
                if q_state == "evict":
                    # Verify signature, schema and revision pin BEFORE evicting any stored row (#9/#10).
                    pin = self.store.get_revision_pin_details(ev.pubkey, repo, rev)
                    verify_manifest_event(
                        ev,
                        torrent_bytes=blob_raw,
                        pinned_btmh=pin[0] if pin else None,
                        pinned_is_bridged=pin[1] if pin else None,
                        pinned_release_kind=pin[2] if pin else None,
                        enforce_profile_plen=True,
                        check_torrent_sha=True,
                    )
                    if protected_digests_box[0] is None:
                        protected_digests_box[0] = self.store.live_bounty_manifest_digests(
                            now=ts_now
                        )
                    if not self.store.evict_manifest_for_fairness(
                        newcomer_count=pub_count,
                        exempt_pubkeys=exempt,
                        protected_digests=protected_digests_box[0],
                    ):
                        stats.dropped_cap += 1
                        continue
                if blob_raw is not None:
                    ing_body = self.index.ingest_manifest(
                        ev, torrent_bytes=blob_raw, store_blob=False
                    )
                else:
                    ing_body = self.index.ingest_manifest(ev)
                if manifest_asset_type(ing_body) == "dataset":
                    dataset_manifest_ingested = True
                stats.accepted += 1
            except (
                ManifestError,
                PinConflictError,
                safety.SafetyError,
                ValueError,
                TypeError,
                RecursionError,
                json.JSONDecodeError,
            ):
                stats.rejected += 1

        for ev in refs_evs:
            try:
                repo = _prevalidate_refs_event(ev)
                q_state, pub_count = self._ref_quota_state(ev.pubkey, repo, exempt=exempt)
                if q_state == "deny":
                    stats.dropped_cap += 1
                    continue
                if q_state == "evict":
                    body = verify_refs_event(ev)
                    if not self.store.evict_ref_for_fairness(
                        newcomer_count=pub_count,
                        exempt_pubkeys=exempt,
                    ):
                        stats.dropped_cap += 1
                        continue
                    self.store.upsert_refs(ev, body, synced_at=self._clock())
                else:
                    self.index.ingest_refs(ev)
                stats.accepted += 1
            except (
                ManifestError,
                safety.SafetyError,
                ValueError,
                TypeError,
                RecursionError,
                json.JSONDecodeError,
            ):
                stats.rejected += 1

        # Kind 33005 offers MUST be ingested before any child events (D3).
        for ev in offers:
            try:
                body = verify_bounty_offer(ev)
                if (
                    int(body["start_at"]) > MAX_BOUNTY_TIMESTAMP
                    or int(body["end_at"]) > MAX_BOUNTY_TIMESTAMP
                ):
                    stats.rejected += 1
                    continue
                esc_st = get_offer_settlement(body)
                if esc_st is None:
                    if self.config.mode != "demo":
                        stats.rejected += 1
                        continue
                else:
                    if int(esc_st["claim_deadline"]) > MAX_BOUNTY_TIMESTAMP:
                        stats.rejected += 1
                        continue
                    chain_id = int(esc_st["chain_id"])
                    if is_testnet_chain(chain_id) and not self.config.allow_loopback:
                        stats.rejected += 1
                        continue
                    if (
                        chain_id != 31337
                        and str(esc_st["contract"]).lower()
                        != SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
                    ):
                        stats.rejected += 1
                        continue
                bid, d_tag = str(body["bounty_id"]), get_d_tag(ev)
                if not self.store.has_bounty_event_key(KIND_BOUNTY_OFFER, ev.pubkey, d_tag):
                    if ev.pubkey not in exempt:
                        eff_offer_cap = (
                            self.config.max_bounties_per_donation_publisher
                            if (self._donation_publisher and ev.pubkey == self._donation_publisher)
                            else self.config.max_bounties_per_sponsor
                        )
                        while self.store.count_bounty_offers_by_sponsor(ev.pubkey) >= eff_offer_cap:
                            if not self.store.evict_expired_bounty_group(
                                now=ts_now,
                                exempt_pubkeys=exempt,
                                exclude_bounty_id=bid,
                                sponsor_pubkey=ev.pubkey,
                            ):
                                break
                        if self.store.count_bounty_offers_by_sponsor(ev.pubkey) >= eff_offer_cap:
                            stats.dropped_cap += 1
                            continue
                    while (
                        self.store.count_bounty_offers() >= self.config.max_db_bounties
                        or self.store.count_bounty_events() >= self.config.max_db_bounty_events
                    ):
                        if not self.store.evict_expired_bounty_group(
                            now=ts_now, exempt_pubkeys=exempt, exclude_bounty_id=bid
                        ):
                            break
                    if (
                        self.store.count_bounty_offers() >= self.config.max_db_bounties
                        or self.store.count_bounty_events() >= self.config.max_db_bounty_events
                    ):
                        stats.dropped_cap += 1
                        continue
                self.store.upsert_bounty_event(ev, bid, seen_at=float(ts_now))
                offer_ingested = True
                stats.accepted += 1
            except (BountyEventError, ValueError, TypeError, RecursionError):
                stats.rejected += 1

        child_size_caps = {
            KIND_BOUNTY_SLOT: MAX_SLOT_EVENT_BYTES,
            KIND_BOUNTY_ATTESTATION: MAX_ATTESTATION_EVENT_BYTES,
            KIND_BOUNTY_SETTLEMENT: MAX_SETTLEMENT_EVENT_BYTES,
        }
        child_kind_caps = {
            KIND_BOUNTY_SLOT: MAX_BOUNTY_SLOTS,
            KIND_BOUNTY_ATTESTATION: MAX_BOUNTY_ATTESTATIONS,
            KIND_BOUNTY_SETTLEMENT: MAX_BOUNTY_SETTLEMENTS,
        }
        coverage_marked = False
        offer_cache: dict[str, tuple[Event, dict[str, Any]] | None] = {}
        for ev in children:
            try:
                size_cap = child_size_caps.get(ev.kind)
                if size_cap is None:
                    stats.dropped_kind += 1
                    continue
                ev_size = serialized_event_bytes(ev)
                if ev_size > 524_288:
                    stats.rejected += 1
                    continue
                over_size = ev_size > size_cap
                raw_b = _parse_json_obj(ev.content)
                if not isinstance(bid := raw_b.get("bounty_id"), str):
                    stats.rejected += 1
                    continue
                if bid not in offer_cache:
                    oev = self.store.catalog_get_bounty_offer(bid)
                    try:
                        offer_cache[bid] = (oev, verify_bounty_offer(oev)) if oev else None
                    except (BountyEventError, ValueError, RecursionError):
                        offer_cache[bid] = None
                if (
                    (known := offer_cache[bid]) is None
                    or ev.pubkey != known[0].pubkey
                    or known[0].pubkey in self._ignored_pubkeys
                ):
                    stats.rejected += 1
                    continue
                offer_ev, offer_body = known
                over_limit_field = False
                if ev.kind == KIND_BOUNTY_SLOT:
                    body = verify_slot_assignment(
                        ev, expected_pubkey=offer_ev.pubkey, offer=offer_body
                    )
                    ok = body["bounty_id"] == bid
                elif ev.kind == KIND_BOUNTY_ATTESTATION:
                    body = verify_attestation(ev, expected_pubkey=offer_ev.pubkey)
                    ok = (
                        body["bounty_id"] == bid
                        and body["chain_asset"] == offer_body["chain_asset"]
                    )
                    if ok and len(body["reason"]) > MAX_ATTESTATION_REASON_INGEST_LEN:
                        over_limit_field = True
                elif ev.kind == KIND_BOUNTY_SETTLEMENT:
                    body = verify_settlement(ev, expected_pubkey=offer_ev.pubkey)
                    ok = (
                        body["bounty_id"] == bid
                        and body["chain_asset"] == offer_body["chain_asset"]
                    )
                    if ok and len(body.get("request_txids") or {}) > MAX_SETTLEMENT_REQUEST_TXIDS:
                        over_limit_field = True
                else:
                    stats.dropped_kind += 1
                    continue
                if not ok:
                    stats.rejected += 1
                    continue
                if over_size or over_limit_field:
                    # Fix Loop #14: authenticated, offer-bound over-limit child marks coverage_incomplete before discard.
                    self.store.mark_bounty_coverage_incomplete(bid, ev.kind, now=float(ts_now))
                    coverage_marked = True
                    stats.rejected += 1
                    continue
                if not self.store.has_bounty_event_key(ev.kind, ev.pubkey, get_d_tag(ev)):
                    kind_cap = child_kind_caps[ev.kind]
                    over_kind = (
                        self.store.count_bounty_children_by_kind(bid, offer_ev.pubkey, ev.kind)
                        >= kind_cap
                    )
                    over_sponsor = False
                    if offer_ev.pubkey not in exempt and not over_kind:
                        eff_child_cap = (
                            self.config.max_bounty_children_per_donation_publisher
                            if (
                                self._donation_publisher
                                and offer_ev.pubkey == self._donation_publisher
                            )
                            else self.config.max_bounty_children_per_sponsor
                        )
                        while (
                            self.store.count_bounty_children_by_sponsor(offer_ev.pubkey)
                            >= eff_child_cap
                        ):
                            if not self.store.evict_expired_bounty_group(
                                now=ts_now,
                                exempt_pubkeys=exempt,
                                exclude_bounty_id=bid,
                                sponsor_pubkey=offer_ev.pubkey,
                            ):
                                break
                            offer_cache.clear()
                        over_sponsor = (
                            self.store.count_bounty_children_by_sponsor(offer_ev.pubkey)
                            >= eff_child_cap
                        )
                    if over_kind or over_sponsor:
                        self.store.mark_bounty_coverage_incomplete(bid, ev.kind, now=float(ts_now))
                        coverage_marked = True
                        stats.dropped_cap += 1
                        continue
                    while self.store.count_bounty_events() >= self.config.max_db_bounty_events:
                        if not self.store.evict_expired_bounty_group(
                            now=ts_now, exempt_pubkeys=exempt, exclude_bounty_id=bid
                        ):
                            break
                        offer_cache.clear()
                    if self.store.count_bounty_events() >= self.config.max_db_bounty_events:
                        self.store.mark_bounty_coverage_incomplete(bid, ev.kind, now=float(ts_now))
                        coverage_marked = True
                        stats.dropped_cap += 1
                        continue
                self.store.upsert_bounty_event(ev, bid, seen_at=float(ts_now))
                stats.accepted += 1
            except (
                BountyEventError,
                json.JSONDecodeError,
                ValueError,
                TypeError,
                RecursionError,
            ):
                stats.rejected += 1

        if dataset_manifest_ingested:
            self._refresh_dataset_visibility()
        if dataset_manifest_ingested or offer_ingested:
            self._refresh_dataset_offer_ids()
        if stats.accepted > 0 or coverage_marked:
            self._ingest_gen += 1
            self._bounty_cache = None
            self._bounty_detail_cache.clear()
            self._model_detail_cache.clear()
            self._model_detail_raw_added_at.clear()
            self._invalidate_home_caches()
        if stats.dropped_cap > 0:
            self._cap_hit = True
        self.last_sync_stats = stats
        if _refresh_guard:
            self.refresh_catalog_guard(now=float(ts_now))
        return stats

    def _gc_stale_escrow_vouchers(self, ts_now: int) -> int:
        stale: list[str] = []
        for vbid in self.store.list_escrow_voucher_bounty_ids():
            oev = self.store.catalog_get_bounty_offer(vbid)
            parsed = _parse_stored_offer(oev) if oev is not None else None
            st = get_offer_settlement(parsed) if parsed is not None else None
            if oev is None or parsed is None or st is None or ts_now > int(st["claim_deadline"]):
                stale.append(vbid)
        return self.store.delete_escrow_vouchers_for_bounties(stale)

    def _load_voucher_offer(
        self, bid: str
    ) -> tuple[Event, dict[str, Any], dict[str, Any], dict[str, str], list[str], int] | None:
        oev = self.store.catalog_get_bounty_offer(bid)
        parsed = _parse_stored_offer(oev) if oev is not None else None
        st = get_offer_settlement(parsed) if parsed is not None else None
        if (
            oev is None
            or parsed is None
            or st is None
            or oev.pubkey in self._ignored_pubkeys
            or int(st["chain_id"]) not in MAINNET_ESCROW_CHAIN_IDS
            or str(st["contract"]).lower() != SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
        ):
            return None
        pk_to_v = {
            v["nostr_pubkey"].lower(): v["address"]
            for v in (st.get("verifiers") or ())
            if isinstance(v, dict)
            and isinstance(v.get("nostr_pubkey"), str)
            and isinstance(v.get("address"), str)
        }
        try:
            epochs = offer_duration_epochs(
                int(parsed["start_at"]), int(parsed["end_at"]), int(parsed["epoch_length_s"])
            )
            bounty_cap = min(
                int(parsed["max_slots"]) * epochs * len(st["verifiers"]),
                MAX_ESCROW_VOUCHERS_PER_BOUNTY,
            )
        except (BountyEventError, KeyError, TypeError, ValueError):
            return None
        return oev, parsed, st, pk_to_v, list(pk_to_v.values()), bounty_cap

    def ingest_voucher_events(
        self, events: Iterable[Event], *, now: int | None = None
    ) -> IngestStats:
        stats = IngestStats()
        ts_now = self._now_int() if now is None else int(now)
        offer_cache: dict[str, Any] = {}
        rows_cache: dict[tuple[int, str, str, str], list[dict[str, Any]]] = {}
        gc_ran = False
        for ev in events:
            try:
                if not isinstance(ev, Event):
                    stats.rejected += 1
                    continue
                if ev.kind != KIND_BOUNTY_VOUCHER:
                    stats.dropped_kind += 1
                    continue
                d_tag = get_d_tag(ev)
                if not isinstance(d_tag, str):
                    stats.rejected += 1
                    continue
                if not d_tag.startswith("voucher:"):
                    continue
                if (
                    serialized_event_bytes(ev) > MAX_VOUCHER_EVENT_BYTES
                    or (m_d := _VOUCHER_D_RE.match(d_tag)) is None
                ):
                    stats.rejected += 1
                    continue
                bid, seeder_low, cum_int = m_d.group(1), m_d.group(2), int(m_d.group(3))
                if cum_int >= (1 << 256):
                    stats.rejected += 1
                    continue
                if bid not in offer_cache:
                    offer_cache[bid] = self._load_voucher_offer(bid)
                if (entry := offer_cache[bid]) is None:
                    stats.rejected += 1
                    continue
                offer_ev, offer, esc_st, pk_to_v, auth_vs, bounty_cap = entry
                if (v_addr := pk_to_v.get(ev.pubkey.lower())) is None:
                    stats.rejected += 1
                    continue
                cid, contract, bid32, thresh = (
                    int(esc_st["chain_id"]),
                    str(esc_st["contract"]),
                    str(esc_st["bounty_id_bytes32"]),
                    int(esc_st["threshold"]),
                )
                rkey = (cid, contract.lower(), bid32.lower(), seeder_low)
                if rkey not in rows_cache:
                    rows_cache[rkey] = self.store.list_escrow_vouchers(
                        chain_id=cid, contract=contract, bounty_id_bytes32=bid32, seeder=seeder_low
                    )
                s_rows = rows_cache[rkey]
                q_ms = select_claimable_milestone(
                    s_rows, authorized_verifiers=auth_vs, threshold=thresh
                )
                if q_ms is not None and cum_int <= int(q_ms["cumulative_amount"]):
                    continue
                v_low = v_addr.lower()
                if any(
                    str(r.get("verifier") or "").lower() == v_low
                    and int(r["cumulative"]) == cum_int
                    for r in s_rows
                ):
                    continue
                if (
                    self.store.count_escrow_vouchers(
                        chain_id=cid, contract=contract, bounty_id_bytes32=bid32
                    )
                    >= bounty_cap
                ):
                    stats.dropped_cap += 1
                    continue
                if self.store.count_escrow_vouchers() >= MAX_DB_ESCROW_VOUCHERS:
                    if not gc_ran:
                        gc_ran = True
                        self._gc_stale_escrow_vouchers(ts_now)
                        rows_cache.clear()
                    if self.store.count_escrow_vouchers() >= MAX_DB_ESCROW_VOUCHERS:
                        stats.dropped_cap += 1
                        continue
                body = verify_bounty_voucher(ev, offer=offer, sponsor_pubkey=offer_ev.pubkey)
                inserted = self.store.insert_escrow_voucher(
                    chain_id=int(body["chain_id"]),
                    contract=str(body["contract"]),
                    bounty_id_bytes32=str(body["bounty_id_bytes32"]),
                    seeder=str(body["seeder"]),
                    verifier=str(body["verifier"]),
                    cumulative=str(body["cumulative_amount"]),
                    sig=str(body["signature"]),
                    event_id=ev.id,
                    seen_at=float(ts_now),
                    through_epoch=int(body["through_epoch"]),
                    bounty_id=str(body["bounty_id"]),
                    verifier_pubkey=ev.pubkey,
                )
                if inserted:
                    stats.accepted += 1
                cur_rows = rows_cache.get(rkey)
                if cur_rows is None:
                    cur_rows = self.store.list_escrow_vouchers(
                        chain_id=cid, contract=contract, bounty_id_bytes32=bid32, seeder=seeder_low
                    )
                    rows_cache[rkey] = cur_rows
                elif inserted:
                    cur_rows.append(
                        {
                            "verifier": str(body["verifier"]),
                            "cumulative": str(body["cumulative_amount"]),
                            "sig": str(body["signature"]),
                            "through_epoch": int(body["through_epoch"]),
                        }
                    )
                new_q = select_claimable_milestone(
                    cur_rows, authorized_verifiers=auth_vs, threshold=thresh
                )
                if new_q is not None:
                    q_cum = int(new_q["cumulative_amount"])
                    if (
                        self.store.delete_escrow_vouchers_below(
                            chain_id=cid,
                            contract=contract,
                            bounty_id_bytes32=bid32,
                            seeder=seeder_low,
                            cumulative=q_cum,
                        )
                        > 0
                    ):
                        rows_cache[rkey] = [r for r in cur_rows if int(r["cumulative"]) >= q_cum]
            except (BountyEventError, KeyError, TypeError, ValueError, RecursionError):
                stats.rejected += 1
        return stats

    async def sync_once(
        self,
        *,
        run_sync_work: Callable[..., Any] | None = None,
    ) -> SyncResult:
        res = SyncResult()
        if self.config.mode == "demo" or not self.config.relays:
            return res
        backfill_progressed = False
        total_charged = 0
        cycle_budget_hit = False
        unhandled_trunc = False
        curator_ran_ok = not self._curators
        manifest_stream_ok = False
        refs_stream_ok = False
        allowed = frozenset({"ws", "wss"}) if self.config.allow_loopback else frozenset({"wss"})
        rem_ev, rem_b, all_evs, max_ok = (
            self.config.cycle_max_events,
            self.config.cycle_max_bytes,
            [],
            0,
        )
        voucher_evs: list[Event] = []
        voucher_ok = 0
        voucher_progressed = False

        async with RelayPool(
            self.config.relays,
            timeout=self.config.relay_timeout_s,
            allow_loopback=self.config.allow_loopback,
            allowed_schemes=allowed,
            max_msg_size=self.config.max_msg_size,
            max_events_per_query=self.config.max_events_per_query,
            max_bytes_per_query=self.config.max_bytes_per_query,
        ) as pool:
            last_stream_primary_ok = False

            async def _run_stream(
                stream_key: tuple[str, int], base_flt: dict[str, Any]
            ) -> list[Event]:
                nonlocal rem_ev, rem_b, max_ok, last_stream_primary_ok
                nonlocal backfill_progressed, total_charged, cycle_budget_hit, unhandled_trunc
                last_stream_primary_ok = False
                if rem_ev < len(self.config.relays) or rem_b <= 0:
                    res.truncated = True
                    cycle_budget_hit = True
                    return []
                q_lim = min(self.config.max_events_per_query, rem_ev)
                flt = dict(base_flt)
                flt["limit"] = q_lim
                prev_until = self._backfill_until.get(stream_key)
                if prev_until is not None:
                    flt["until"] = prev_until
                pool.last_query_relays = ()
                items, ok_n, trunc, rx_b = await pool.query_bounded(
                    [flt],
                    max_events=q_lim,
                    max_bytes=min(self.config.max_bytes_per_query, rem_b),
                    protect_primary=True,
                )
                max_ok = max(max_ok, ok_n)
                res.bytes_received += rx_b
                rem_b = max(0, rem_b - rx_b)
                charged = max(len(items), pool.last_query_events_charged)
                total_charged += charged
                if charged > rem_ev:
                    cycle_budget_hit = True
                    res.truncated = True
                take = [ev for ev, _ in items[:rem_ev]]
                rem_ev = max(0, rem_ev - charged)
                res.fetched += len(take)

                r_stats = pool.last_query_relays
                if r_stats:
                    primary_ok = r_stats[0][0]
                    cutoff_relays = [r for r in r_stats if r[0] and (r[1] or r[2] >= q_lim)]
                    any_cutoff = bool(cutoff_relays)
                    cutoff_ts = [r[3] for r in cutoff_relays if r[3] is not None]
                else:
                    primary_ok = ok_n > 0
                    any_cutoff = primary_ok and (
                        max(charged, pool.last_query_max_relay_events) >= q_lim or trunc
                    )
                    cutoff_ts = []
                last_stream_primary_ok = primary_ok

                trunc_handled = False
                if primary_ok:
                    returned_ids = frozenset(ev.id for ev in take)
                    next_ts = (
                        max(cutoff_ts)
                        if cutoff_ts
                        else (min(ev.created_at for ev in take) if take else None)
                    )
                    if prev_until is not None:
                        backfill_progressed = True
                        stop_ids = self._backfill_stop_ids.get(stream_key, frozenset())
                        stop_hit = bool(stop_ids and (returned_ids & stop_ids)) and (
                            not cutoff_ts
                            or max(cutoff_ts)
                            <= max(ev.created_at for ev in take if ev.id in stop_ids)
                        )
                        if (not any_cutoff) or stop_hit:
                            self._backfill_until.pop(stream_key, None)
                            self._backfill_stop_ids.pop(stream_key, None)
                            trunc_handled = any_cutoff
                        elif next_ts is not None and next_ts < prev_until:
                            self._backfill_until[stream_key] = next_ts
                            trunc_handled = True
                        elif prev_until <= 0:
                            self._backfill_until.pop(stream_key, None)
                            self._backfill_stop_ids.pop(stream_key, None)
                        else:
                            self._backfill_until[stream_key] = prev_until - 1
                            trunc_handled = True
                    else:
                        self._primary_head_seen.add(stream_key)
                        prev_head = self._stream_head_ids.get(stream_key)
                        was_incomplete = stream_key in self._stream_head_incomplete
                        if any_cutoff:
                            if next_ts is not None:
                                self._stream_head_incomplete.discard(stream_key)
                                head_reached = bool(prev_head and (returned_ids & prev_head)) and (
                                    not cutoff_ts
                                    or max(cutoff_ts)
                                    <= max(ev.created_at for ev in take if ev.id in prev_head)
                                )
                                if prev_head is None or was_incomplete or not head_reached:
                                    self._backfill_until[stream_key] = next_ts
                                    self._backfill_stop_ids[stream_key] = (
                                        frozenset()
                                        if (prev_head is None or was_incomplete)
                                        else prev_head
                                    )
                                    backfill_progressed = True
                                trunc_handled = True
                            else:
                                self._stream_head_incomplete.add(stream_key)
                                unhandled_trunc = True
                                res.truncated = True
                        else:
                            self._stream_head_incomplete.add(stream_key)
                        if take:
                            self._stream_head_ids[stream_key] = returned_ids
                if trunc and not trunc_handled:
                    res.truncated = True
                return take

            # M10 D3: Sync Kind 33012 curator trust policy FIRST so effective ignore/creator/crawler
            # sets apply before any manifest/refs/bounty ingestion or un-ignore backfill.
            if self._curators:
                pool.last_query_relays = ()
                c_items, c_ok, c_trunc, c_rx = await pool.query_bounded(
                    [
                        {
                            "kinds": [KIND_CURATOR_DOC],
                            "authors": list(self._curators),
                            "#d": [CURATOR_TRUST_D, CURATOR_REVIEW_D],
                            "limit": max(32, len(self._curators) * 4),
                        }
                    ],
                    max_events=max(32, len(self._curators) * 8),
                    max_bytes=min(self.config.max_bytes_per_query, rem_b),
                )
                max_ok = max(max_ok, c_ok)
                res.bytes_received += c_rx
                rem_b = max(0, rem_b - c_rx)
                if c_trunc:
                    res.truncated = True
                c_primary_ok = (
                    pool.last_query_relays[0][0] if pool.last_query_relays else (c_ok > 0)
                )
                curator_ran_ok = c_primary_ok and not c_trunc
                if c_items:
                    if run_sync_work is not None:
                        await run_sync_work(self.ingest_curator_events, [ev for ev, _ in c_items])
                    else:
                        self.ingest_curator_events([ev for ev, _ in c_items])

            # M10 D3: Dedicated cursor-isolated author backfill for newly un-ignored publishers.
            if self._pending_unignore_authors and self._unignore_kinds_remaining:
                u_authors = sorted(self._pending_unignore_authors)
                for ukind in (KIND_MANIFEST, KIND_REFS, KIND_BOUNTY_OFFER):
                    if ukind not in self._unignore_kinds_remaining:
                        continue
                    if rem_ev < len(self.config.relays) or rem_b <= 0:
                        res.truncated = True
                        cycle_budget_hit = True
                        break
                    ukey = ("unignore", ukind)
                    u_evs = await _run_stream(ukey, {"kinds": [ukind], "authors": u_authors})
                    all_evs.extend(u_evs)
                    if last_stream_primary_ok and ukey not in self._backfill_until:
                        self._unignore_kinds_remaining.discard(ukind)
                        self._stream_head_ids.pop(ukey, None)
                        self._stream_head_incomplete.discard(ukey)
                        backfill_progressed = True
                if not self._unignore_kinds_remaining:
                    self._pending_unignore_authors.clear()
                    self._save_meta_pubkey_set("pending_unignore_authors", ())
                    self._stream_head_incomplete.add(_VOUCHER_STREAM_KEY)

            # H2: Finish Kind 33005 offer backfill before dependent child backfill.
            offer_key = ("tag", KIND_BOUNTY_OFFER)
            offer_ran = False
            was_offer_backfilling = offer_key in self._backfill_until
            if was_offer_backfilling or offer_key not in self._stream_head_ids:
                all_evs.extend(
                    await _run_stream(
                        offer_key, {"kinds": [KIND_BOUNTY_OFFER], "#t": [NOSTR_BOUNTY_TAG]}
                    )
                )
                offer_ran = True
            offer_backfilling = offer_key in self._backfill_until
            if was_offer_backfilling and not offer_backfilling:
                for kind in _CHILD_BOUNTY_KINDS:
                    self._stream_head_incomplete.add(("tag", kind))
                    self._stream_head_incomplete.add(("sponsor", kind))
                self._stream_head_incomplete.add(_VOUCHER_STREAM_KEY)

            all_sponsors = sorted(
                set(self.store.catalog_distinct_sponsors(limit=self.config.max_db_bounties))
                | {e.pubkey for e in all_evs if e.kind == KIND_BOUNTY_OFFER}
            )
            s_list: list[str] = []
            if all_sponsors:
                if len(all_sponsors) <= SPONSOR_BACKFILL_BATCH:
                    s_list = all_sponsors
                else:
                    start_i = self._sponsor_batch_offset % len(all_sponsors)
                    rotated_s = all_sponsors[start_i:] + all_sponsors[:start_i]
                    s_list = sorted(rotated_s[:SPONSOR_BACKFILL_BATCH])
                s_set = frozenset(s_list)
                if s_set - self._last_sponsors:
                    for kind in _CHILD_BOUNTY_KINDS:
                        self._stream_head_ids.pop(("sponsor", kind), None)
                self._last_sponsors = s_set

            # Separate per-kind streams; defer child streams while offer backfill is active (F5/G3/H2).
            streams: list[tuple[tuple[str, int], dict[str, Any]]] = [
                (("tag", KIND_MANIFEST), {"kinds": [KIND_MANIFEST], "#t": [NOSTR_HUB_TAG]}),
                (("tag", KIND_REFS), {"kinds": [KIND_REFS], "#t": [NOSTR_HUB_TAG]}),
            ]
            if not offer_ran:
                streams.append(
                    (offer_key, {"kinds": [KIND_BOUNTY_OFFER], "#t": [NOSTR_BOUNTY_TAG]})
                )
            if not offer_backfilling:
                for kind in (KIND_BOUNTY_SLOT, KIND_BOUNTY_SETTLEMENT, KIND_BOUNTY_ATTESTATION):
                    streams.append((("tag", kind), {"kinds": [kind], "#t": [NOSTR_BOUNTY_TAG]}))
                if s_list:
                    for kind in (KIND_BOUNTY_SLOT, KIND_BOUNTY_SETTLEMENT, KIND_BOUNTY_ATTESTATION):
                        streams.append((("sponsor", kind), {"kinds": [kind], "authors": s_list}))

            # H1: Prioritize active backfill cursors and rotate stream order across cycles.
            if streams:
                rot = self._sync_cycle_idx % len(streams)
                rotated = streams[rot:] + streams[:rot]
                ordered = [s for s in rotated if s[0] in self._backfill_until] + [
                    s for s in rotated if s[0] not in self._backfill_until
                ]
                for skey, sflt in ordered:
                    if skey[1] in _CHILD_BOUNTY_KINDS and offer_key in self._backfill_until:
                        continue
                    all_evs.extend(await _run_stream(skey, sflt))
                    if last_stream_primary_ok:
                        if skey == ("tag", KIND_MANIFEST):
                            manifest_stream_ok = True
                        elif skey == ("tag", KIND_REFS):
                            refs_stream_ok = True
            if not offer_ran and (rem_ev <= 0 or rem_b <= 0):
                if {e.pubkey for e in all_evs if e.kind == KIND_BOUNTY_OFFER} - set(s_list):
                    res.truncated = True
                    cycle_budget_hit = True
            if len(all_sponsors) > SPONSOR_BACKFILL_BATCH and not any(
                ("sponsor", k) in self._backfill_until for k in _CHILD_BOUNTY_KINDS
            ):
                self._sponsor_batch_offset = (
                    self._sponsor_batch_offset + SPONSOR_BACKFILL_BATCH
                ) % len(all_sponsors)
            self._sync_cycle_idx += 1

            if offer_key in self._primary_head_seen and offer_key not in self._backfill_until:
                saved_state = (
                    rem_ev,
                    rem_b,
                    max_ok,
                    total_charged,
                    cycle_budget_hit,
                    unhandled_trunc,
                    backfill_progressed,
                    res.truncated,
                    res.fetched,
                    res.bytes_received,
                )
                rem_ev = self.config.max_events_per_query * len(self.config.relays)
                rem_b = self.config.max_bytes_per_query
                max_ok = 0
                backfill_progressed = False
                try:
                    voucher_evs = await _run_stream(
                        _VOUCHER_STREAM_KEY,
                        {"kinds": [KIND_BOUNTY_VOUCHER], "#t": [NOSTR_BOUNTY_TAG]},
                    )
                except Exception as exc:
                    _LOG.warning("voucher stream query failed: %s", type(exc).__name__)
                finally:
                    voucher_ok = max_ok
                    voucher_progressed = backfill_progressed
                    (
                        rem_ev,
                        rem_b,
                        max_ok,
                        total_charged,
                        cycle_budget_hit,
                        unhandled_trunc,
                        backfill_progressed,
                        res.truncated,
                        res.fetched,
                        res.bytes_received,
                    ) = saved_state

        ingest_stats = (
            await run_sync_work(self.ingest_events, all_evs, _refresh_guard=False)
            if run_sync_work is not None
            else self.ingest_events(all_evs, _refresh_guard=False)
        )
        if max(res.fetched, total_charged) > 0:
            self._cold_sync_saw_events = True
        res.backfill_pending = self.has_backfill_pending()
        res.made_progress = max_ok > 0 and backfill_progressed
        res.voucher_backfill_pending = _VOUCHER_STREAM_KEY in self._backfill_until
        res.voucher_made_progress = voucher_ok > 0 and voucher_progressed
        res.ok_relays, res.stats = max_ok, ingest_stats
        self.last_sync_at, self.relays_ok, self.last_sync_truncated = (
            self._clock(),
            max_ok,
            res.truncated,
        )
        if self._initial_sync_complete:
            if run_sync_work is not None:
                await run_sync_work(self.refresh_catalog_guard)
            else:
                self.refresh_catalog_guard()
        if (
            not self._initial_sync_complete
            and curator_ran_ok
            and manifest_stream_ok
            and refs_stream_ok
            and ("tag", KIND_MANIFEST) in self._primary_head_seen
            and ("tag", KIND_REFS) in self._primary_head_seen
            and not res.backfill_pending
            and not cycle_budget_hit
            and not unhandled_trunc
        ):
            if run_sync_work is not None:
                await run_sync_work(self._maybe_mark_initial_sync_complete)
            else:
                self._maybe_mark_initial_sync_complete()
        if voucher_evs:
            try:
                for i in range(0, len(voucher_evs), VOUCHER_INGEST_CHUNK):
                    chunk = voucher_evs[i : i + VOUCHER_INGEST_CHUNK]
                    if run_sync_work is not None:
                        await run_sync_work(self.ingest_voucher_events, chunk)
                    else:
                        self.ingest_voucher_events(chunk)
            except Exception as exc:
                _LOG.warning("voucher ingest failed: %s", type(exc).__name__)
        return res

    def _match_offer_releases(
        self, *, btmh: str, revision: str, want_digest: str, want_event_id: str
    ) -> tuple[list[tuple[str, str, str]], dict[str, Any] | None]:
        """Match bounty offer strictly by indexed manifest_digest (+ manifest_event_id if set) and revision (F6/#4/#12)."""
        rows = self.store.catalog_find_manifests_for_bounty(
            btmh=btmh,
            revision=revision,
            manifest_digest=want_digest,
            event_id=want_event_id,
        )
        matched: list[tuple[str, str, str]] = []
        primary_meta: dict[str, Any] | None = None
        saw_blocked_dataset = False
        for r in rows:
            if str(r["revision"]) != revision:
                continue
            if want_event_id and str(r["event_id"]) != want_event_id:
                continue
            if str(r.get("manifest_digest") or "") != want_digest:
                continue
            row_asset = str(r.get("asset_type") or "model")
            if row_asset == "dataset":
                if int(r.get("visible") or 0) != 1 or not dataset_row_eligible(
                    "dataset",
                    r.get("license_open"),
                    r.get("pubkey"),
                    trusted_crawlers=self._static_trusted_crawlers,
                ):
                    saw_blocked_dataset = True
                    continue
            elif int(r.get("visible") if r.get("visible") is not None else 1) != 1:
                continue
            repo_str = str(r["repo"])
            key = (str(r["pubkey"]), repo_str, revision)
            if key not in matched:
                matched.append(key)
                if primary_meta is None:
                    hf_repo = r.get("hf_repo")
                    is_selected = is_selected_hf_model(
                        str(r.get("role") or "own"),
                        str(r.get("profile") or ""),
                        {"repo": hf_repo} if isinstance(hf_repo, str) and hf_repo else None,
                        {"source": r.get("ext_source")} if r.get("ext_source") else None,
                    )
                    hf_ok = (
                        False
                        if (row_asset == "dataset" or is_selected)
                        else (
                            bool(
                                isinstance(hf_repo, str)
                                and hf_repo
                                and not contains_openface(hf_repo)
                            )
                            or ("/" not in repo_str)
                        )
                    )
                    tb_val = r.get("total_bytes")
                    primary_meta = {
                        "asset_type": row_asset,
                        "total_bytes": int(tb_val) if tb_val is not None else 0,
                        "file_count": int(r.get("file_count") or 0),
                        "license": scrub_text(str(r.get("license") or ""), max_len=128)
                        or UNSPECIFIED_LICENSE,
                        "verified": bool(r["verified"]),
                        "hf_endpoint_supported": hf_ok,
                    }
        if not matched and saw_blocked_dataset:
            return [], {"_dataset_blocked": True}
        return matched, primary_meta

    def _aggregate_bounty_children(
        self,
        *,
        bid: str,
        sponsor_pk: str,
        asset: str,
        max_slots: int,
        esc_st: dict[str, Any] | None,
        rate_dec: Decimal,
        include_details: bool,
        coverage_flags: tuple[bool, bool, bool] | None = None,
    ) -> dict[str, Any]:
        """Stream bounty children in bounded pages and aggregate without retaining full histories (#1/#13)."""
        cov_slots, cov_atts, cov_sets = (
            coverage_flags if coverage_flags is not None else self.store.get_bounty_coverage(bid)
        )

        # 1. Slots (33007 — paged, capped at MAX_BOUNTY_SLOTS)
        slot_cands: list[tuple[int, int, str, dict[str, Any], Event]] = []
        revoked_slots: list[tuple[int, int]] = []
        trunc_slots = False
        for batch, has_more in self.store.catalog_iter_bounty_children_paged(
            bid,
            sponsor_pubkey=sponsor_pk,
            kind=KIND_BOUNTY_SLOT,
            max_rows=MAX_BOUNTY_SLOTS,
            batch_rows=CHILD_PAGE_ROWS,
            batch_bytes=CHILD_PAGE_BYTES,
        ):
            if has_more:
                trunc_slots = True
            for cev in batch:
                sb = _parse_stored_slot(cev, sponsor_pk=sponsor_pk, bid=bid)
                if sb is None:
                    continue
                idx = int(sb["slot_index"])
                if not (0 <= idx < max_slots):
                    continue
                if sb["status"] == "revoked":
                    revoked_slots.append((idx, int(cev.created_at)))
                    continue
                if sb["status"] != "assigned":
                    continue
                if esc_st is not None and not (
                    isinstance(sb.get("payout_address"), str)
                    and sb["payout_address"].startswith("0x")
                ):
                    continue
                slot_cands.append((idx, cev.created_at, cev.id, sb, cev))
        slot_cands.sort(key=lambda t: (t[0], t[1], t[2]))
        seen_s, seen_sub, seen_idx, seen_payout, public_slots = set(), set(), set(), set(), []
        for idx, _, _, sb, cev in slot_cands:
            spk, sub = str(sb["seeder_pubkey"]), str(sb["subnet_key"])
            payout_low = str(sb.get("payout_address") or "").lower()
            if (
                spk in seen_s
                or sub in seen_sub
                or idx in seen_idx
                or (esc_st is not None and payout_low in seen_payout)
            ):
                continue
            seen_s.add(spk)
            seen_sub.add(sub)
            seen_idx.add(idx)
            if esc_st is not None and payout_low:
                seen_payout.add(payout_low)
            public_slots.append(
                {
                    "slot_index": idx,
                    "seeder_npub": safe_npub(spk),
                    "status": "assigned",
                    "updated_at": cev.created_at,
                }
            )
            if len(public_slots) >= max_slots:
                break

        # 2. Attestations (33010 — demo legacy offers only; skipped for escrow / live mode, D6)
        att_pass, att_fail = 0, 0
        awarded_total = Decimal(0)
        trunc_atts = False
        # Min-heap of size <= 50 keyed by (created_at, epoch, seq) so we keep the 50 newest
        top_atts: list[tuple[int, int, int, str, dict[str, Any]]] = []
        att_seq = 0
        include_legacy_children = esc_st is None and self.config.mode == "demo"
        if include_legacy_children:
            for batch, has_more in self.store.catalog_iter_bounty_children_paged(
                bid,
                sponsor_pubkey=sponsor_pk,
                kind=KIND_BOUNTY_ATTESTATION,
                max_rows=MAX_BOUNTY_ATTESTATIONS,
                batch_rows=CHILD_PAGE_ROWS,
                batch_bytes=CHILD_PAGE_BYTES,
            ):
                if has_more:
                    trunc_atts = True
                for cev in batch:
                    ab = _parse_stored_attestation(cev, sponsor_pk=sponsor_pk, bid=bid, asset=asset)
                    if ab is None:
                        continue
                    if ab["passed"]:
                        att_pass += 1
                        try:
                            awarded_total += parse_decimal_amount(
                                ab.get("award_amount"), allow_zero=True
                            )
                        except BountyEventError:
                            awarded_total += rate_dec
                    else:
                        att_fail += 1
                    if include_details:
                        att_seq += 1
                        entry = (
                            cev.created_at,
                            int(ab["epoch"]),
                            -att_seq,
                            str(ab["seeder_pubkey"]),
                            ab,
                        )
                        if len(top_atts) < 50:
                            heapq.heappush(top_atts, entry)
                        elif entry[:2] > top_atts[0][:2]:
                            heapq.heapreplace(top_atts, entry)
        public_atts: list[dict[str, Any]] = []
        if include_details and top_atts:
            top_atts.sort(key=lambda t: (-t[0], -t[1], t[3]))
            public_atts = [
                {
                    "epoch": ep,
                    "seeder_npub": safe_npub(spk),
                    "passed": bool(ab["passed"]),
                    "bt_probe_passed": bool(ab["bt_probe_passed"]),
                    "award_amount": str(ab["award_amount"]),
                    "reason": scrub_text(
                        ab.get("reason", ""), max_len=MAX_ATTESTATION_REASON_DISPLAY_LEN
                    ),
                    "created_at": ts,
                }
                for ts, ep, _, spk, ab in top_atts[:50]
            ]

        # 3. Settlements (33011 — demo legacy offers only; skipped for escrow / live mode, D6)
        settled_total = Decimal(0)
        set_count = 0
        public_sets: list[dict[str, Any]] = []
        trunc_sets = False
        if include_legacy_children:
            for batch, has_more in self.store.catalog_iter_bounty_children_paged(
                bid,
                sponsor_pubkey=sponsor_pk,
                kind=KIND_BOUNTY_SETTLEMENT,
                max_rows=MAX_BOUNTY_SETTLEMENTS,
                batch_rows=CHILD_PAGE_ROWS,
                batch_bytes=CHILD_PAGE_BYTES,
            ):
                if has_more:
                    trunc_sets = True
                for cev in batch:
                    stb = _parse_stored_settlement(cev, sponsor_pk=sponsor_pk, bid=bid, asset=asset)
                    if stb is None:
                        continue
                    outputs = stb.get("outputs") or {}
                    try:
                        row_total = sum(
                            (parse_decimal_amount(a) for a in outputs.values()), Decimal(0)
                        )
                    except BountyEventError:
                        continue
                    settled_total += row_total
                    set_count += 1
                    if include_details:
                        txids: list[dict[str, Any]] = []
                        seen_tx: set[tuple[str | None, str]] = set()
                        raw_cands = ([stb["txid"]] if stb.get("txid") else []) + list(
                            (stb.get("request_txids") or {}).values()
                        )
                        for cand in raw_cands:
                            vt, vs = validate_txid(asset, cand)
                            tkey = (vt, vs)
                            if tkey not in seen_tx:
                                seen_tx.add(tkey)
                                txids.append({"txid": vt, "txid_status": vs})
                                if len(txids) >= 32:
                                    break
                        if not txids:
                            txids.append({"txid": None, "txid_status": "unrecognized"})
                        eff_tx = next(
                            (x["txid"] for x in txids if x["txid_status"] == "valid"), None
                        )
                        public_sets.append(
                            {
                                "payout_id": scrub_text(stb.get("payout_id", ""), max_len=128),
                                "chain_asset": asset,
                                "total_amount": format_decimal(row_total),
                                "output_count": len(outputs),
                                "txid": eff_tx,
                                "txid_status": "valid" if eff_tx is not None else "unrecognized",
                                "txids": txids,
                                "created_at": cev.created_at,
                                "verification_label": LABEL_SETTLEMENT,
                            }
                        )
        if include_details and public_sets:
            public_sets.sort(key=lambda s: (-s["created_at"], s["payout_id"]))

        inc_slots = cov_slots or trunc_slots
        inc_atts = cov_atts or trunc_atts
        inc_sets = cov_sets or trunc_sets
        return {
            "slots_filled": len(public_slots),
            "assigned_indices": frozenset(seen_idx),
            "revoked_slots": tuple(revoked_slots),
            "public_slots": public_slots if include_details else [],
            "att_pass": att_pass,
            "att_fail": att_fail,
            "awarded_total": awarded_total,
            "public_atts": public_atts,
            "set_count": set_count,
            "settled_total": settled_total,
            "public_sets": public_sets,
            "inc_slots": inc_slots,
            "inc_atts": inc_atts,
            "inc_sets": inc_sets,
        }

    def _project_bounty(
        self,
        offer_ev: Event,
        *,
        include_details: bool = False,
        now: int | None = None,
        proj_cache_key: tuple[Any, ...] | None = None,
        coverage_flags: tuple[bool, bool, bool] | None = None,
        revoked_edges_out: list[int] | None = None,
        dataset_only_btmhs: frozenset[str] | Callable[[], frozenset[str]] | None = None,
    ) -> tuple[dict[str, Any], list[tuple[str, str, str]]] | None:
        offer = _parse_stored_offer(offer_ev)
        if offer is None:
            return None
        esc_st = get_offer_settlement(offer)
        if esc_st is None:
            if self.config.mode != "demo":
                return None
        else:
            chain_id_chk = int(esc_st["chain_id"])
            if is_testnet_chain(chain_id_chk) and not self.config.allow_loopback:
                return None
            if (
                chain_id_chk != 31337
                and str(esc_st["contract"]).lower() != SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
            ):
                return None
        ts_now = self._now_int() if now is None else int(now)
        bid, sponsor_pk, asset = str(offer["bounty_id"]), offer_ev.pubkey, str(offer["chain_asset"])
        max_slots, start_at, end_at = (
            int(offer["max_slots"]),
            int(offer["start_at"]),
            int(offer["end_at"]),
        )
        offer_status, btmh = str(offer["status"]), str(offer["btmh"])
        revision = str(offer["revision"])
        want_digest = str(offer["manifest_digest"])
        want_event_id = str(offer.get("manifest_event_id") or "")
        raw_repo = scrub_text(offer.get("repo", ""), max_len=MAX_REPO_LEN)
        budget_dec = parse_decimal_amount(offer["budget"])
        rate_dec = parse_decimal_amount(offer["amount_per_epoch"])

        cached_entry = (
            self._bounty_proj_cache.get(bid)
            if (not include_details and proj_cache_key is not None)
            else None
        )
        if cached_entry is not None and cached_entry[0] == proj_cache_key:
            agg, matched_releases, primary_meta = cached_entry[1], cached_entry[2], cached_entry[3]
        else:
            agg = self._aggregate_bounty_children(
                bid=bid,
                sponsor_pk=sponsor_pk,
                asset=asset,
                max_slots=max_slots,
                esc_st=esc_st,
                rate_dec=rate_dec,
                include_details=include_details,
                coverage_flags=coverage_flags,
            )
            matched_releases, primary_meta = self._match_offer_releases(
                btmh=btmh, revision=revision, want_digest=want_digest, want_event_id=want_event_id
            )
            if not include_details and proj_cache_key is not None:
                if len(self._bounty_proj_cache) >= MAX_BOUNTY_PROJ_CACHE_ENTRIES:
                    self._bounty_proj_cache.pop(next(iter(self._bounty_proj_cache)), None)
                self._bounty_proj_cache[bid] = (
                    proj_cache_key,
                    agg,
                    matched_releases,
                    primary_meta,
                )

        if primary_meta is not None and primary_meta.get("_dataset_blocked"):
            return None
        is_ds_match = bool(
            matched_releases
            and primary_meta is not None
            and primary_meta.get("asset_type") == "dataset"
        )
        if is_dataset_repo(offer.get("repo")) or offer_ev.id in self._dataset_offer_event_ids:
            if not is_ds_match:
                return None
        elif not matched_releases and len(btmh) == 64:
            ds_btmhs = (
                self.store.dataset_only_btmhs()
                if dataset_only_btmhs is None
                else dataset_only_btmhs()
                if callable(dataset_only_btmhs)
                else dataset_only_btmhs
            )
            if btmh in ds_btmhs:
                return None

        slots_filled = int(agg["slots_filled"])
        assigned_indices: frozenset[int] = agg.get("assigned_indices", frozenset())
        revoked_slots_agg: tuple[tuple[int, int], ...] = agg.get("revoked_slots", ())
        epoch_len = max(1, int(offer["epoch_length_s"]))
        reserved_revoked_indices: set[int] = set()
        if ts_now >= start_at and revoked_slots_agg:
            cur_ep = (ts_now - start_at) // epoch_len
            for r_idx, r_ts in revoked_slots_agg:
                if r_idx in assigned_indices:
                    continue
                rev_ep = max(0, (r_ts - start_at) // epoch_len)
                if rev_ep >= cur_ep:
                    reserved_revoked_indices.add(r_idx)
        if revoked_edges_out is not None and revoked_slots_agg:
            for _r_idx, r_ts in revoked_slots_agg:
                rev_ep = max(0, (r_ts - start_at) // epoch_len)
                revoked_edges_out.append(start_at + (rev_ep + 1) * epoch_len)
        occupied_slots = slots_filled + len(reserved_revoked_indices)
        att_pass, att_fail = int(agg["att_pass"]), int(agg["att_fail"])
        awarded_total: Decimal = agg["awarded_total"]
        set_count = int(agg["set_count"])
        settled_total: Decimal = agg["settled_total"]
        inc_slots = bool(agg["inc_slots"])
        inc_atts = bool(agg["inc_atts"])
        inc_sets = bool(agg["inc_sets"])
        coverage_incomplete = inc_slots or inc_atts or inc_sets

        is_escrow = esc_st is not None
        financial_incomplete = (not is_escrow) and (inc_atts or inc_sets)
        slots_incomplete = inc_slots or financial_incomplete

        remaining_budget_dec = max(Decimal("0"), budget_dec - max(awarded_total, settled_total))
        exhausted = (not financial_incomplete) and (remaining_budget_dec < rate_dec)
        remaining_budget_out: str | None = (
            None if (is_escrow or financial_incomplete) else format_decimal(remaining_budget_dec)
        )

        escrow_obj: dict[str, Any] | None = None
        if esc_st is not None:
            # D6: For evm_escrow_v1, NEVER derive exhausted/settled from 33010/33011;
            # expose claimable between end_at (or early close) and claim_deadline, then closed.
            chain_id = int(esc_st["chain_id"])
            claim_deadline = int(esc_st["claim_deadline"])
            chain_spec = EVM_ESCROW_CHAINS.get(chain_id)
            contract_addr = str(esc_st["contract"])
            explorer_base = (
                chain_spec.explorer_url.rstrip("/")
                if (chain_spec is not None and chain_spec.explorer_url)
                else None
            )
            contract_explorer_url = (
                f"{explorer_base}/address/{contract_addr}" if explorer_base is not None else None
            )
            verifiers_list = esc_st["verifiers"]
            sponsor_is_verifier = any(
                str(v.get("nostr_pubkey", "")).lower() == sponsor_pk.lower()
                for v in verifiers_list
                if isinstance(v, dict)
            )
            public_verifier = (
                matches_public_verifiers(
                    verifiers_list,
                    int(esc_st["threshold"]),
                    active_verifiers=self._public_verifiers,
                    read_env=False,
                )
                if self._public_verifiers is not None
                else False
            )
            is_managed_donation = bool(
                self._donation_publisher
                and sponsor_pk.lower() == self._donation_publisher.lower()
                and public_verifier
            )
            escrow_obj = {
                "chain_name": chain_spec.name if chain_spec else f"Chain {chain_id}",
                "chain_short_name": chain_spec.short_name if chain_spec else f"Chain {chain_id}",
                "chain_id": chain_id,
                "testnet": is_testnet_chain(chain_id),
                "contract": contract_addr,
                "contract_explorer_url": contract_explorer_url,
                "token": str(esc_st["token"]),
                "sponsor_address": str(esc_st["sponsor_address"]),
                "bounty_id_bytes32": str(esc_st["bounty_id_bytes32"]),
                "quorum": f"{int(esc_st['threshold'])} of {len(verifiers_list)} verifiers",
                "threshold": int(esc_st["threshold"]),
                "verifier_count": len(verifiers_list),
                "sponsor_is_verifier": sponsor_is_verifier,
                "public_verifier": public_verifier,
                "verifier_badge": (
                    "Verified by ShardBee public verifiers (2 of 3)" if public_verifier else None
                ),
                "is_managed_donation": is_managed_donation,
                "claim_deadline": claim_deadline,
            }
            if offer_status == "active":
                if ts_now < start_at:
                    status = "scheduled"
                elif ts_now < end_at:
                    status = "full" if occupied_slots >= max_slots else "active"
                elif ts_now <= claim_deadline:
                    status = "claimable"
                else:
                    status = "closed"
            elif offer_status == "paused":
                if ts_now < end_at:
                    status = "paused"
                elif ts_now <= claim_deadline:
                    status = "claimable"
                else:
                    status = "closed"
            else:
                status = "claimable" if ts_now <= claim_deadline else "closed"
        else:
            if offer_status == "active":
                if ts_now < start_at:
                    status = "scheduled"
                elif exhausted:
                    status = "settled" if settled_total > 0 else "exhausted"
                elif ts_now < end_at:
                    status = "full" if occupied_slots >= max_slots else "active"
                else:
                    status = "settled" if set_count > 0 else "expired"
            elif offer_status == "paused" and ts_now < end_at:
                if exhausted:
                    status = "settled" if settled_total > 0 else "exhausted"
                else:
                    status = "paused"
            elif set_count > 0:
                status = "settled"
            else:
                status = "closed" if offer_status == "closed" else "expired"

        slots_remaining: int | None
        if status in ("active", "scheduled", "paused"):
            slots_remaining = None if slots_incomplete else max(0, max_slots - occupied_slots)
        else:
            slots_remaining = 0

        m_npub = safe_npub(matched_releases[0][0]) if matched_releases else None
        m_repo = matched_releases[0][1] if matched_releases else None
        item: dict[str, Any] = {
            "bounty_id": bid,
            "asset_type": "dataset" if is_ds_match else "model",
            "sponsor_pubkey": sponsor_pk,
            "sponsor_npub": safe_npub(sponsor_pk),
            "sponsor_featured": sponsor_pk in self._featured_pubkeys,
            "repo": raw_repo or (m_repo or ""),
            "model_npub": m_npub,
            "model_repo": m_repo,
            "model_total_bytes": primary_meta["total_bytes"] if primary_meta else None,
            "model_file_count": primary_meta["file_count"] if primary_meta else None,
            "model_license": primary_meta["license"] if primary_meta else None,
            "model_verified": primary_meta["verified"] if primary_meta else None,
            "model_hf_endpoint_supported": (
                primary_meta["hf_endpoint_supported"] if primary_meta else None
            ),
            "revision": revision,
            "btmh": btmh,
            "manifest_digest": want_digest,
            "chain_asset": asset,
            "amount_per_epoch": str(offer["amount_per_epoch"]),
            "budget": str(offer["budget"]),
            "remaining_budget": remaining_budget_out,
            "epoch_length_s": int(offer["epoch_length_s"]),
            "challenge_deadline_s": int(offer["challenge_deadline_s"]),
            "k_blocks": int(offer["k_blocks"]),
            "start_at": start_at,
            "end_at": end_at,
            "offer_status": offer_status,
            "status": status,
            "coverage_incomplete": coverage_incomplete,
            "max_slots": max_slots,
            "slots_filled": slots_filled,
            "slots_remaining": slots_remaining,
            "attestations_summary": {
                "total": att_pass + att_fail,
                "passed": att_pass,
                "failed": att_fail,
            },
            "settlements_summary": {
                "count": set_count,
                "total_amount": format_decimal(settled_total),
                "chain_asset": asset,
                "verification_label": LABEL_SETTLEMENT,
            },
            "settlement_mode": ESCROW_MODE_EVM_V1 if escrow_obj is not None else "offchain",
            "escrow": escrow_obj,
            "created_at": offer_ev.created_at,
            "mode": self.config.mode,
        }
        if include_details:
            enrol_cmd = (
                f"{APP_NAME} bounty enroll {shlex.quote(bid)} "
                "--endpoint <your-public-ip:6881> --payout-address <your-evm-address> --rpc-url <your-rpc-url>"
                if escrow_obj is not None
                else (
                    f"{APP_NAME} bounty enroll {shlex.quote(bid)} "
                    "--endpoint <your-public-ip:6881> --payout-address <your-payout-address>"
                )
            )
            item.update(
                {
                    "slots": agg["public_slots"],
                    "recent_attestations": agg["public_atts"][:50],
                    "settlements": agg["public_sets"],
                    "enrol_command": None if is_ds_match else enrol_cmd,
                    "serve_command": (
                        None
                        if is_ds_match
                        else f"{APP_NAME} bounty serve {shlex.quote(bid)} --watch"
                    ),
                    "claim_command": (
                        f"{APP_NAME} bounty claim {shlex.quote(bid)} --rpc-url <your-rpc-url>"
                        if (escrow_obj is not None and not is_ds_match)
                        else None
                    ),
                    "verify_funding_command": (
                        f"{APP_NAME} escrow status {shlex.quote(bid)} --rpc-url <your-rpc-url>"
                        if escrow_obj is not None
                        else None
                    ),
                    "illustrative": self.config.mode == "demo",
                    **(
                        {
                            "pull_command": (
                                f"{APP_NAME} pull {shlex.quote(f'{m_npub}/{m_repo}')} "
                                f"--revision {shlex.quote(revision)}"
                            )
                        }
                        if is_ds_match and m_npub and m_repo
                        else {}
                    ),
                }
            )
        return item, matched_releases

    def _get_bounty_snapshot(self) -> _BountySnapshot:
        """Return cached verified bounty snapshot, rebuilding only on DB change or time boundary (F2)."""
        ts_now = self._now_int()
        fp = self.store.catalog_cache_fingerprint()
        cache_key = (self._ingest_gen, fp)
        if (
            self._bounty_cache is not None
            and self._bounty_cache_key == cache_key
            and ts_now < self._bounty_cache_expires_at
        ):
            return self._bounty_cache

        items: list[dict[str, Any]] = []
        by_id: dict[str, dict[str, Any]] = {}
        active_by_repo: dict[tuple[str, str], int] = {}
        open_by_repo: dict[tuple[str, str], int] = {}
        total_by_repo: dict[tuple[str, str], int] = {}
        bounties_by_release: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        open_id_by_release: dict[tuple[str, str, str], str] = {}
        act_b: dict[str, Decimal] = {}
        set_b: dict[str, Decimal] = {}
        model_n = act_n = open_n = full_n = open_slots = set_n = 0
        all_open_n = all_full_n = all_set_n = 0
        next_exp = ts_now + _BOUNTY_CACHE_TTL_S

        child_fps = self.store.catalog_bounty_child_fingerprints()
        cov_map = self.store.get_all_bounty_coverage()
        manifest_fp = (fp[2], fp[3])
        seen_bids: set[str] = set()
        ds_only_btmhs: frozenset[str] | None = None

        def _ds_only_btmhs() -> frozenset[str]:
            nonlocal ds_only_btmhs
            if ds_only_btmhs is None:
                ds_only_btmhs = self.store.dataset_only_btmhs()
            return ds_only_btmhs

        for offer_batch in self.store.catalog_iter_bounty_offers_paged(
            batch_rows=OFFER_PAGE_ROWS,
            batch_bytes=OFFER_PAGE_BYTES,
            max_total=self.config.max_db_bounties,
        ):
            for oev in offer_batch:
                d_bid = get_d_tag(oev) or ""
                cov_flags = cov_map.get(d_bid, (False, False, False))
                proj_ckey = (
                    oev.id,
                    child_fps.get(d_bid, (0, 0)),
                    cov_flags,
                    manifest_fp,
                )
                rev_edges: list[int] = []
                proj = self._project_bounty(
                    oev,
                    include_details=False,
                    now=ts_now,
                    proj_cache_key=proj_ckey,
                    coverage_flags=cov_flags,
                    revoked_edges_out=rev_edges,
                    dataset_only_btmhs=_ds_only_btmhs,
                )
                if proj is None:
                    continue
                b, releases = proj
                seen_bids.add(b["bounty_id"])
                items.append(b)
                by_id[b["bounty_id"]] = b
                time_edges = [b["start_at"], b["end_at"], *rev_edges]
                if isinstance(esc_d := b.get("escrow"), dict) and isinstance(
                    esc_d.get("claim_deadline"), int
                ):
                    cd = int(esc_d["claim_deadline"])
                    time_edges.extend((cd, cd + 1))
                for t_edge in time_edges:
                    if ts_now < t_edge < next_exp:
                        next_exp = t_edge
                ca = b["chain_asset"]
                is_open = (
                    b["status"] == "active"
                    and isinstance(b["slots_remaining"], int)
                    and b["slots_remaining"] > 0
                    and (isinstance(b.get("escrow"), dict) or not b["coverage_incomplete"])
                )
                is_live = b["status"] in ("active", "full")
                if is_open:
                    all_open_n += 1
                elif b["status"] == "full":
                    all_full_n += 1
                if b["status"] == "settled":
                    all_set_n += 1
                if b["asset_type"] != "dataset":
                    model_n += 1
                    if is_live:
                        act_n += 1
                        act_b[ca] = act_b.get(ca, Decimal(0)) + Decimal(b["budget"])
                    if is_open:
                        open_n += 1
                        open_slots += int(b["slots_remaining"])
                    elif b["status"] == "full":
                        full_n += 1
                    if b["status"] == "settled":
                        set_n += 1
                    if (
                        self.config.mode == "demo"
                        and (sa := Decimal(b["settlements_summary"]["total_amount"])) > 0
                    ):
                        set_b[ca] = set_b.get(ca, Decimal(0)) + sa
                seen_repos: set[tuple[str, str]] = set()
                for pk, repo, rev in releases:
                    bounties_by_release.setdefault((pk, repo, rev), []).append(b)
                    if is_open:
                        open_id_by_release.setdefault((pk, repo, rev), b["bounty_id"])
                    rk = (pk, repo)
                    if rk not in seen_repos:
                        seen_repos.add(rk)
                        total_by_repo[rk] = total_by_repo.get(rk, 0) + 1
                        if is_live:
                            active_by_repo[rk] = active_by_repo.get(rk, 0) + 1
                        if is_open:
                            open_by_repo[rk] = open_by_repo.get(rk, 0) + 1

        # Evict removed bounties from per-bounty projection cache
        for stale_bid in set(self._bounty_proj_cache) - seen_bids:
            self._bounty_proj_cache.pop(stale_bid, None)

        items.sort(key=lambda b: (-b["created_at"], b["bounty_id"]))
        for rel_list in bounties_by_release.values():
            rel_list.sort(key=lambda b: (-b["created_at"], b["bounty_id"]))

        snap = _BountySnapshot(
            items=items,
            by_id=by_id,
            active_by_repo=active_by_repo,
            open_by_repo=open_by_repo,
            total_by_repo=total_by_repo,
            bounties_by_release=bounties_by_release,
            open_id_by_release=open_id_by_release,
            model_count=model_n,
            active_count=act_n,
            open_count=open_n,
            full_count=full_n,
            open_slots=open_slots,
            settled_count=set_n,
            all_open_count=all_open_n,
            all_full_count=all_full_n,
            all_settled_count=all_set_n,
            active_budgets={k: format_decimal(v) for k, v in sorted(act_b.items())},
            settled_totals={k: format_decimal(v) for k, v in sorted(set_b.items())},
        )
        self._bounty_cache = snap
        self._bounty_cache_key = cache_key
        self._bounty_cache_expires_at = next_exp
        self._bounty_recompute_count += 1
        return snap

    def _all_bounties(self, *, pubkey: str = "") -> list[dict[str, Any]]:
        items = self._get_bounty_snapshot().items
        return [b for b in items if b["sponsor_pubkey"] == pubkey] if pubkey else list(items)

    def _extract_verified_torrent(
        self, body: dict[str, Any], *, btih: str, btmh: str, role: str
    ) -> bytes | None:
        tf = body.get("torrent_file")
        if not isinstance(tf, dict):
            return None
        exp_sha = tf.get("sha256")
        if not isinstance(exp_sha, str) or not _HEX64_RE.match(exp_sha):
            return None
        raw: bytes | None = None
        if isinstance(inl := tf.get("inline_b64"), str):
            try:
                raw = base64.b64decode(inl, validate=True)
            except ValueError:
                return None
        else:
            raw = self.store.get_torrent_blob(exp_sha)
        if raw is None:
            if self._torrent_blob_dir is not None:
                raw = read_torrent_blob_from_dir(
                    self._torrent_blob_dir, exp_sha, max_bytes=TORRENT_BLOB_MAX_BYTES
                )
                if raw is None:
                    return None
                try:
                    return validate_downloadable_torrent(
                        raw,
                        expected_sha256=exp_sha,
                        expected_btih=btih,
                        expected_btmh=btmh,
                        role=role,
                        max_bytes=TORRENT_BLOB_MAX_BYTES,
                    )
                except (ValueError, safety.SafetyError):
                    return None
            return None
        try:
            return validate_downloadable_torrent(
                raw,
                expected_sha256=exp_sha,
                expected_btih=btih,
                expected_btmh=btmh,
                role=role,
                max_bytes=INLINE_TORRENT_MAX_BYTES,
            )
        except (ValueError, safety.SafetyError):
            return None

    def _has_verified_torrent_cached(
        self, body: dict[str, Any], *, btih: str, btmh: str, role: str
    ) -> bool:
        """Check torrent download availability using bounded stat-keyed caching for blob-dir reads (D4)."""
        tf = body.get("torrent_file")
        if not isinstance(tf, dict):
            return False
        exp_sha = tf.get("sha256")
        if not isinstance(exp_sha, str) or not _HEX64_RE.match(exp_sha):
            return False
        if (
            isinstance(tf.get("inline_b64"), str)
            or self.store.get_torrent_blob(exp_sha) is not None
        ):
            return self._extract_verified_torrent(body, btih=btih, btmh=btmh, role=role) is not None
        if self._torrent_blob_dir is None:
            return False
        path = self._torrent_blob_dir / f"{exp_sha}.torrent"
        try:
            st = os.lstat(path)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode) or not (0 < st.st_size <= TORRENT_BLOB_MAX_BYTES):
            return False
        ckey = (exp_sha, btih, btmh, role, st.st_mtime_ns, st.st_size)
        cached = self._blob_dir_verify_cache.get(ckey)
        if cached is not None:
            return cached
        ok = self._extract_verified_torrent(body, btih=btih, btmh=btmh, role=role) is not None
        if len(self._blob_dir_verify_cache) >= 1024:
            oldest = next(iter(self._blob_dir_verify_cache))
            self._blob_dir_verify_cache.pop(oldest, None)
        self._blob_dir_verify_cache[ckey] = ok
        return ok

    def _select_revision_row(
        self,
        pubkey: str,
        repo: str,
        *,
        rev: str | None = None,
        allow_main_fallback: bool = True,
        asset_type: str = "model",
    ) -> (
        tuple[
            dict[str, Any],
            list[dict[str, Any]],
            dict[str, str],
            dict[str, str],
            str | None,
            bool,
            str | None,
        ]
        | None
    ):
        revs = self.store.catalog_get_repo_manifests(pubkey, repo, asset_type=asset_type)
        if not revs:
            return None
        refs_tags = self.store.get_refs_and_tags(pubkey, repo)
        raw_refs, raw_tags = refs_tags if refs_tags else ({}, {})
        refs_map, tags_map = _sanitize_hex40_map(raw_refs), _sanitize_hex40_map(raw_tags)
        by_rev = {str(r["revision"]): r for r in revs}

        def _fetch_exact(target_rev: str) -> dict[str, Any] | None:
            return by_rev.get(target_rev) or self.store.catalog_get_repo_manifest_row(
                pubkey, repo, target_rev, asset_type=asset_type
            )

        if asset_type == "dataset":
            refs_map = {k: v for k, v in refs_map.items() if _fetch_exact(v) is not None}
            tags_map = {k: v for k, v in tags_map.items() if _fetch_exact(v) is not None}

        main_target = refs_map.get("main")
        main_miss, missing_target = False, None

        if rev:
            is_hex40 = bool(_HEX40_RE.match(rev))
            resolved = rev if is_hex40 else (refs_map.get(rev) or tags_map.get(rev) or rev)
            selected = _fetch_exact(resolved)
            if selected is not None and str(selected["revision"]) != resolved:
                return None
            if selected is None:
                if allow_main_fallback and rev == "main" and main_target:
                    main_miss, missing_target, selected = True, main_target, revs[0]
                else:
                    return None
        elif main_target:
            selected = _fetch_exact(main_target)
            if selected is None:
                main_miss, missing_target, selected = True, main_target, revs[0]
        else:
            selected = revs[0]

        if str(selected["revision"]) not in by_rev:
            revs = [selected, *revs]
        return selected, revs, refs_map, tags_map, main_target, main_miss, missing_target

    def get_model_torrent(
        self, pubkey: str, repo: str, *, rev: str | None = None
    ) -> tuple[bytes, str, bool, str] | None:
        """Return (verified_verbatim_torrent_bytes, safe_filename, is_exact_hex_rev, sha256) or None."""
        sel = self._select_revision_row(pubkey, repo, rev=rev, allow_main_fallback=False)
        if sel is None:
            return None
        selected = sel[0]
        raw_json = selected.get("manifest_json") or self.store.catalog_get_manifest_json(
            pubkey, repo, str(selected["revision"])
        )
        if not raw_json:
            return None
        body = json.loads(raw_json)
        primary = primary_torrent_entry(body)
        role = str(primary.get("role", "own"))
        raw = self._extract_verified_torrent(
            body, btih=str(selected["btih"]), btmh=str(selected["btmh"]), role=role
        )
        if raw is None:
            return None
        sha = str(body["torrent_file"]["sha256"]).lower()
        filename = safe_torrent_filename(repo, str(selected["revision"]))
        is_exact_hex = bool(rev and _HEX40_RE.match(rev))
        return raw, filename, is_exact_hex, sha

    def _verification_meta(
        self, *, is_ext_v1: bool, verified: bool, file_count: int, pubkey: str
    ) -> tuple[str, str]:
        if not is_ext_v1:
            return (
                ("torrent_verified", LABEL_TORRENT_VERIFIED)
                if verified
                else ("signature_verified", LABEL_SIGNATURE_VERIFIED)
            )
        if file_count == 0:
            return "ext_btv1_magnet_only", LABEL_EXT_MAGNET_ONLY
        if pubkey in self._trusted_external_pubkeys:
            return "ext_btv1_crawler_checked", LABEL_EXT_CRAWLER_CHECKED
        return "ext_btv1_publisher_declared", LABEL_EXT_PUBLISHER_DECLARED

    def _swarm_fields(
        self,
        *,
        seeders: Any,
        leechers: Any,
        completed: Any,
        checked_at: Any,
        last_ok_at: Any,
        trackers_ok: Any,
        trackers_total: Any,
        now: float | None = None,
    ) -> dict[str, Any]:
        eff_seeders = int(seeders) if seeders is not None else None
        eff_leechers = int(leechers) if leechers is not None else None
        eff_completed = int(completed) if completed is not None else None
        eff_checked = float(checked_at) if checked_at is not None else None
        eff_last_ok = float(last_ok_at) if last_ok_at is not None else None
        status = compute_swarm_status(
            seeders=eff_seeders,
            last_ok_at=eff_last_ok,
            trackers_ok=int(trackers_ok or 0),
            trackers_total=int(trackers_total or 0),
            now=self._clock() if now is None else float(now),
            stale_after_s=self.config.scrape_stale_after_s,
        )
        return {
            "seeders": eff_seeders,
            "leechers": eff_leechers,
            "completed": eff_completed,
            "swarm_checked_at": eff_checked,
            "swarm_status": status,
        }

    def _ext_source_fields(
        self, *, is_ext_v1: bool, origin: str, btih: str, ext: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if not is_ext_v1:
            return None, None
        norm_btih = btih.lower()
        official_source: dict[str, Any] | None = None
        if origin == "official_magnet" and norm_btih in self._official_registry:
            reg = self._official_registry[norm_btih]
            official_source = {
                "creator": reg["creator"],
                "source_url": reg["source_url"] or None,
            }
            return official_source, {
                "source": "official_magnet",
                "creator": reg["creator"],
                "source_url": reg["source_url"] or None,
            }
        raw_url = ext.get("source_url") if isinstance(ext.get("source_url"), str) else ""
        safe_url = raw_url.strip() if is_public_https_webseed(raw_url) else None
        return None, {"source": origin, "source_url": safe_url}

    def _has_verified_torrent_for_row(
        self, row: dict[str, Any], *, is_ext_v1: bool, btih: str, btmh: str, role: str
    ) -> bool:
        """Check torrent download availability from stored columns without parsing manifest_json (#16)."""
        if is_ext_v1:
            return False
        exp_sha = str(row.get("torrent_sha") or "")
        if not _HEX64_RE.match(exp_sha):
            return False
        has_inline = bool(row.get("has_inline_torrent"))
        event_id = str(row.get("event_id") or "")
        if has_inline:
            ckey = (event_id, exp_sha, btih, btmh, role)
            cached = self._inline_torrent_dl_cache.get(ckey)
            if cached is not None:
                return cached
            raw_json = self.store.catalog_get_manifest_json(
                str(row["pubkey"]),
                str(row["repo"]),
                str(row["revision"]),
                asset_type=str(row.get("asset_type") or "model"),
            )
            if not raw_json:
                return False
            body = json.loads(raw_json)
            ok = self._extract_verified_torrent(body, btih=btih, btmh=btmh, role=role) is not None
            if len(self._inline_torrent_dl_cache) >= 1024:
                self._inline_torrent_dl_cache.pop(next(iter(self._inline_torrent_dl_cache)), None)
            self._inline_torrent_dl_cache[ckey] = ok
            return ok
        blob_raw = self.store.get_torrent_blob(exp_sha)
        if blob_raw is not None:
            ckey_db = (event_id, exp_sha, btih, btmh, role)
            cached_db = self._db_torrent_dl_cache.get(ckey_db)
            if cached_db is not None:
                return cached_db
            try:
                validate_downloadable_torrent(
                    blob_raw,
                    expected_sha256=exp_sha,
                    expected_btih=btih,
                    expected_btmh=btmh,
                    role=role,
                    max_bytes=INLINE_TORRENT_MAX_BYTES,
                )
                ok = True
            except (ValueError, safety.SafetyError):
                ok = False
            if len(self._db_torrent_dl_cache) >= 1024:
                self._db_torrent_dl_cache.pop(next(iter(self._db_torrent_dl_cache)), None)
            self._db_torrent_dl_cache[ckey_db] = ok
            return ok
        if self._torrent_blob_dir is None:
            return False
        path = self._torrent_blob_dir / f"{exp_sha}.torrent"
        try:
            st = os.lstat(path)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode) or not (0 < st.st_size <= TORRENT_BLOB_MAX_BYTES):
            return False
        ckey_d = (exp_sha, btih, btmh, role, st.st_mtime_ns, st.st_size)
        cached_d = self._blob_dir_verify_cache.get(ckey_d)
        if cached_d is not None:
            return cached_d
        ok = (
            self._extract_verified_torrent(
                {"torrent_file": {"sha256": exp_sha}}, btih=btih, btmh=btmh, role=role
            )
            is not None
        )
        if len(self._blob_dir_verify_cache) >= 1024:
            self._blob_dir_verify_cache.pop(next(iter(self._blob_dir_verify_cache)), None)
        self._blob_dir_verify_cache[ckey_d] = ok
        return ok

    def _project_model_row(
        self, row: dict[str, Any], *, snap: _BountySnapshot, now: float | None = None
    ) -> dict[str, Any]:
        ts_now = self._clock() if now is None else float(now)
        now_int = int(ts_now)
        is_ext_v1 = str(row.get("release_kind") or "") == "ext_btv1"
        file_count = int(row.get("file_count") or 0)
        verified = False if is_ext_v1 else bool(row["verified"])
        pk, repo = str(row["pubkey"]), str(row["repo"])
        npub = safe_npub(pk)
        rk = (pk, repo)
        active_b = 0 if is_ext_v1 else snap.active_by_repo.get(rk, 0)
        refs_raw = json.loads(row["refs_json"]) if row.get("refs_json") else {}
        main_raw = refs_raw.get("main") if isinstance(refs_raw, dict) else None
        main_t = main_raw if isinstance(main_raw, str) and _HEX40_RE.match(main_raw) else None
        main_miss = bool(main_t and main_t != row["revision"])
        ext = {
            "source": str(row.get("ext_source") or ""),
            "source_url": str(row.get("ext_source_url") or ""),
        }
        role = ROLE_EXT if is_ext_v1 else str(row.get("role") or "own")
        profile = PROFILE_EXT_BTV1 if is_ext_v1 else str(row.get("profile") or "")
        raw_hf_repo = None if is_ext_v1 else row.get("hf_repo")
        hf_raw = {"repo": raw_hf_repo} if (isinstance(raw_hf_repo, str) and raw_hf_repo) else None
        hf_repo_val = (
            None if is_ext_v1 else (scrub_text(raw_hf_repo or "", max_len=MAX_REPO_LEN) or None)
        )
        btih = str(row["btih"])
        btmh_raw = str(row["btmh"] or "")
        btmh_out: str | None = None if is_ext_v1 else btmh_raw
        trusted_ext = pk in self._trusted_external_pubkeys
        origin, origin_label = classify_model_origin(
            role,
            profile,
            hf_raw,
            btih=btih,
            ext=ext,
            trusted_external=trusted_ext,
            official_registry=self._official_registry,
        )
        official_source, ext_origin = self._ext_source_fields(
            is_ext_v1=is_ext_v1, origin=origin, btih=btih, ext=ext
        )
        is_selected_hf = (not is_ext_v1) and is_selected_hf_model(role, profile, hf_raw, ext)
        hf_endpoint_supported = (
            False if (is_ext_v1 or is_selected_hf) else (bool(hf_repo_val) or ("/" not in repo))
        )
        hf_repo_id = (
            None
            if (is_ext_v1 or is_selected_hf)
            else (hf_repo_val if hf_repo_val else (f"{npub}/{repo}" if "/" not in repo else None))
        )
        has_inline = False if is_ext_v1 else bool(row.get("has_inline_torrent"))
        torrent_dl_ok = self._has_verified_torrent_for_row(
            row, is_ext_v1=is_ext_v1, btih=btih, btmh=btmh_raw, role=role
        )
        try:
            raw_trackers = json.loads(row.get("trackers_json") or "[]")
        except (ValueError, TypeError):
            raw_trackers = []
        trackers = sanitize_trackers(raw_trackers)
        ver_status, ver_label = self._verification_meta(
            is_ext_v1=is_ext_v1, verified=verified, file_count=file_count, pubkey=pk
        )
        raw_tb = row.get("total_bytes")
        total_bytes: int | None = (
            None if (is_ext_v1 and file_count == 0) else (int(raw_tb) if raw_tb is not None else 0)
        )
        swarm = self._swarm_fields(
            seeders=row.get("ss_seeders"),
            leechers=row.get("ss_leechers"),
            completed=row.get("ss_completed"),
            checked_at=row.get("ss_checked_at"),
            last_ok_at=row.get("ss_last_ok_at"),
            trackers_ok=row.get("ss_trackers_ok"),
            trackers_total=row.get("ss_trackers_total"),
            now=ts_now,
        )
        raw_mv = row.get("min_variant_bytes")
        min_variant_bytes = (
            int(raw_mv)
            if isinstance(raw_mv, int) and not isinstance(raw_mv, bool) and raw_mv > 0
            else None
        )
        raw_vc = row.get("variant_count")
        variant_count = (
            max(0, int(raw_vc)) if isinstance(raw_vc, int) and not isinstance(raw_vc, bool) else 0
        )
        raw_added = row.get("raw_added_at")
        if raw_added is None:
            raw_added = row.get("added_at")
        added_at, is_new = _freshness_fields(
            int(raw_added if raw_added is not None else row["created_at"]), now_int=now_int
        )
        ver_claim = self.verified_claim_for(pk)
        return {
            "pubkey": pk,
            "npub": npub,
            "featured": pk in self._featured_pubkeys,
            "verified_creator": self._verified_creators.get(pk),
            "publisher_official": is_official_pubkey(pk),
            "publisher_domain": ver_claim if ver_claim and "@" not in ver_claim else None,
            "publisher_nip05": ver_claim if ver_claim and "@" in ver_claim else None,
            "repo": repo,
            "revision": str(row["revision"]),
            "revisions_count": int(row.get("rev_count", 1)),
            "main_ref_missing": main_miss,
            "missing_main_target": main_t if main_miss else None,
            "btih": btih,
            "btmh": btmh_out,
            "hf_repo": hf_repo_val,
            "hf_endpoint_supported": hf_endpoint_supported,
            "hf_repo_id": hf_repo_id,
            "pull_supported": not is_ext_v1,
            "license": scrub_text(row["license"], max_len=128) or UNSPECIFIED_LICENSE,
            "role": role,
            "profile": profile,
            "origin": origin,
            "origin_label": origin_label,
            "selected_files": is_selected_hf,
            "official_source": official_source,
            "ext_origin": ext_origin,
            "has_inline_torrent": has_inline,
            "torrent_download_available": torrent_dl_ok,
            "magnet_uri": build_magnet_uri(btih, btmh_out, repo, trackers),
            "verified": verified,
            "verification_status": ver_status,
            "verification_label": ver_label,
            "file_count": file_count,
            "total_bytes": total_bytes,
            "min_variant_bytes": min_variant_bytes,
            "variant_count": variant_count,
            "fits_memory_gb": fits_memory_gb(min_variant_bytes),
            "summary": _trim_words(
                _resolve_display_summary(
                    str(row.get("summary") or ""),
                    max_len=500,
                    is_ext_v1=is_ext_v1,
                    hf_repo=raw_hf_repo,
                    hf_commit=None if is_ext_v1 else row.get("hf_commit"),
                    selected_revision=str(row["revision"]),
                    allow_hf_snapshot_fallback=not is_selected_hf,
                ),
                240,
            ),
            "has_bounty": active_b > 0,
            "active_bounty_count": active_b,
            "open_bounty_count": 0 if is_ext_v1 else snap.open_by_repo.get(rk, 0),
            "open_bounty_id": (
                None if is_ext_v1 else snap.open_id_by_release.get((pk, repo, str(row["revision"])))
            ),
            "bounty_count": 0 if is_ext_v1 else snap.total_by_repo.get(rk, 0),
            **swarm,
            "tracker_completed": row.get("tracker_completed"),
            "created_at": int(row.get("latest_created_at", row["created_at"])),
            "added_at": added_at,
            "is_new": is_new,
        }

    def _invalidate_home_caches(self) -> None:
        self._latest_cache = None
        self._overview_cache = None
        self._featured_home_cache = None
        self._unfeatured_home_cache = None
        self._needs_seeders_cache = None

    def ignored_pubkeys(self) -> frozenset[str]:
        """Return the effective set of ignored publisher pubkeys."""
        return self._ignored_pubkeys

    def verified_claim_for(self, pubkey: str) -> str | None:
        """Return the verified badge claim for *pubkey*, or None for official/ignored/unverified keys."""
        if not isinstance(pubkey, str) or not pubkey:
            return None
        pk = pubkey.lower()
        if is_official_pubkey(pk) or pk in self._ignored_pubkeys:
            return None
        return self._publisher_domains.get(pk)

    def verified_domain_for(self, pubkey: str) -> str | None:
        """Return the verified root domain for *pubkey*, or None for named/official/ignored/unverified keys."""
        claim = self.verified_claim_for(pubkey)
        if claim is None or "@" in claim:
            return None
        return claim

    def set_publisher_domains(self, mapping: Mapping[str, str]) -> bool:
        """Replace the active verified publisher claim map and invalidate caches if changed."""
        clean: dict[str, str] = {}
        for raw_pk, raw_claim in mapping.items():
            if not isinstance(raw_pk, str) or not isinstance(raw_claim, str):
                continue
            pk = raw_pk.strip().lower()
            if not pk or is_official_pubkey(pk) or pk in self._ignored_pubkeys:
                continue
            claim = parse_badge_claim(raw_claim)
            if claim is not None:
                clean[pk] = claim
        if clean == self._publisher_domains:
            return False
        self._publisher_domains = clean
        self._ingest_gen += 1
        self._model_detail_cache.clear()
        self._model_detail_raw_added_at.clear()
        self._invalidate_home_caches()
        return True

    def home_cache_key(self) -> tuple[int, int]:
        """Current generation key for homepage caches (ingest/policy gen + swarm rev)."""
        return (self._ingest_gen, self.store._swarm_rev)

    def _home_cache_expires_at(self, ts_now: float) -> float:
        return min(ts_now + _HOME_CACHE_TTL_S, float(self._bounty_cache_expires_at))

    @staticmethod
    def _row_home_meta(
        row: dict[str, Any],
    ) -> tuple[int, tuple[int | None, float | None, int, int]]:
        raw_added = row.get("raw_added_at")
        if raw_added is None:
            raw_added = row.get("added_at")
        raw_added_int = int(raw_added if raw_added is not None else row["created_at"])
        swarm_meta = (
            int(row["ss_seeders"]) if row.get("ss_seeders") is not None else None,
            float(row["ss_last_ok_at"]) if row.get("ss_last_ok_at") is not None else None,
            int(row.get("ss_trackers_ok") or 0),
            int(row.get("ss_trackers_total") or 0),
        )
        return raw_added_int, swarm_meta

    def _overlay_model_dynamic(
        self,
        item: dict[str, Any],
        *,
        raw_added: int,
        swarm_meta: tuple[int | None, float | None, int, int],
        snap: _BountySnapshot,
        ts_now: float,
        now_int: int,
    ) -> dict[str, Any]:
        out = _copy_projected_model(item)
        added_at, is_new = _freshness_fields(raw_added, now_int=now_int)
        out["added_at"] = added_at
        out["is_new"] = is_new
        seeders, last_ok_at, trackers_ok, trackers_total = swarm_meta
        out["swarm_status"] = compute_swarm_status(
            seeders=seeders,
            last_ok_at=last_ok_at,
            trackers_ok=trackers_ok,
            trackers_total=trackers_total,
            now=ts_now,
            stale_after_s=self.config.scrape_stale_after_s,
        )
        is_ext_v1 = not bool(out["pull_supported"])
        rk = (str(out["pubkey"]), str(out["repo"]))
        active_b = 0 if is_ext_v1 else snap.active_by_repo.get(rk, 0)
        out["has_bounty"] = active_b > 0
        out["active_bounty_count"] = active_b
        out["open_bounty_count"] = 0 if is_ext_v1 else snap.open_by_repo.get(rk, 0)
        out["open_bounty_id"] = (
            None
            if is_ext_v1
            else snap.open_id_by_release.get(
                (str(out["pubkey"]), str(out["repo"]), str(out["revision"]))
            )
        )
        out["bounty_count"] = 0 if is_ext_v1 else snap.total_by_repo.get(rk, 0)
        return out

    def _downloads_overview(self) -> dict[str, int | None] | None:
        if self.config.mode == "demo" or self.metrics is None:
            return None
        return self.metrics.view()

    def _model_downloads(self, pubkey: str, repo: str) -> dict[str, int | None] | None:
        if self.config.mode == "demo" or self.metrics is None:
            return None
        btihs, shas = self.store.catalog_get_repo_metric_keys(pubkey, repo)
        return self.metrics.model_totals(btihs, shas)

    def _materialize_overview(
        self,
        entry: tuple[
            tuple[int, int],
            float,
            float,
            dict[str, int],
            dict[str, int],
            tuple[str, ...],
            _BountySnapshot,
        ],
        *,
        ts_now: float,
    ) -> dict[str, Any]:
        _key, _cached_at, _expires_at, counts, overview, featured_npubs, snap = entry
        return {
            "app_name": APP_NAME,
            "mode": self.config.mode,
            **counts,
            **overview,
            "scrape_enabled": bool(self.config.mode == "live" and self.config.scrape_enabled),
            "server_time": int(ts_now),
            "bounties": snap.model_count,
            "all_bounties": len(snap.items),
            "active_bounties": snap.active_count,
            "open_bounties": snap.open_count,
            "all_open_bounties": snap.all_open_count,
            "full_bounties": snap.full_count,
            "all_full_bounties": snap.all_full_count,
            "open_slots": snap.open_slots,
            "settled_bounties": snap.settled_count,
            "all_settled_bounties": snap.all_settled_count,
            "active_budgets_by_asset": dict(snap.active_budgets),
            "settled_totals_by_asset": dict(snap.settled_totals),
            "featured_npubs": list(featured_npubs),
            "default_relays": list(DEFAULT_NOSTR_RELAYS),
            "last_sync_at": self.last_sync_at,
            "relays_ok": self.relays_ok,
            "downloads": self._downloads_overview(),
        }

    def cached_overview(self, now: float | None = None) -> dict[str, Any] | None:
        """Return cached stats payload on a valid hit without touching SQLite."""
        entry = self._overview_cache
        if entry is None:
            return None
        ts_now = float(self._clock()) if now is None else float(now)
        c_key, cached_at, expires_at, _counts, _overview, _feat_npubs, snap = entry
        if (
            c_key != self.home_cache_key()
            or not (cached_at <= ts_now < expires_at)
            or self._bounty_cache is not snap
        ):
            return None
        return self._materialize_overview(entry, ts_now=ts_now)

    def get_stats(self) -> dict[str, Any]:
        ts_now = float(self._clock())
        cached = self.cached_overview(now=ts_now)
        if cached is not None:
            return cached
        key = self.home_cache_key()
        escrow_only = self.config.mode != "demo"
        counts = self.store.catalog_stats_counts(
            escrow_only=escrow_only,
            allow_loopback=self.config.allow_loopback,
            exclude_offer_event_ids=self._all_dataset_offer_event_ids,
            small_release_max_bytes=self.config.small_release_max_bytes,
        )
        stale_edges: list[float] = []
        overview = self.store.catalog_overview_counts(
            now=ts_now,
            stale_after_s=self.config.scrape_stale_after_s,
            next_stale_out=stale_edges,
            small_release_max_bytes=self.config.small_release_max_bytes,
        )
        snap = self._get_bounty_snapshot()
        expires_at = self._home_cache_expires_at(ts_now)
        if stale_edges:
            stale_edge = math.nextafter(stale_edges[0], math.inf)
            if ts_now < stale_edge < expires_at:
                expires_at = stale_edge
        featured_npubs = tuple(sorted(safe_npub(pk) for pk in self._featured_pubkeys))
        entry = (key, ts_now, expires_at, counts, overview, featured_npubs, snap)
        self._overview_cache = entry
        return self._materialize_overview(entry, ts_now=ts_now)

    def catalog_guard_snapshot(self) -> dict[str, Any] | None:
        """Return cached aggregate /healthz.catalog_guard snapshot without running SQL."""
        snap = self._catalog_guard_snapshot
        return dict(snap) if snap is not None else None

    def refresh_catalog_guard(self, *, now: float | None = None) -> dict[str, Any] | None:
        """Recompute and cache the aggregate /healthz.catalog_guard snapshot (D4)."""
        if (
            self.config.mode == "demo"
            or not self.is_ready()
            or self.has_backfill_pending()
            or self.last_sync_truncated
            or (self.config.relays and self.last_sync_at is not None and self.relays_ok <= 0)
        ):
            self._catalog_guard_snapshot = None
            return None
        ts_now = int(float(self._clock()) if now is None else float(now))
        burst_exempt = official_pubkeys() | self._trusted_crawlers | self._featured_pubkeys
        snap = self.store.catalog_guard_stats(
            now=ts_now,
            include_blocked=bool(self.config.verify_publisher_domains),
            burst_exempt_pubkeys=burst_exempt,
            ignored_pubkeys=self._ignored_pubkeys,
        )
        self._catalog_guard_snapshot = snap
        return dict(snap)

    def get_health(self) -> dict[str, Any]:
        """Lightweight SQL-only health check (zero bounty child scans or Schnorr verification, F2)."""
        escrow_only = self.config.mode != "demo"
        counts = self.store.catalog_stats_counts(
            escrow_only=escrow_only,
            allow_loopback=self.config.allow_loopback,
            exclude_offer_event_ids=self._all_dataset_offer_event_ids,
        )
        ts_now = self._now_int()
        bounties_n = self.store.count_bounty_offers(
            escrow_only=escrow_only,
            allow_loopback=self.config.allow_loopback,
            exclude_offer_event_ids=self._all_dataset_offer_event_ids,
        )
        active_n = self.store.catalog_count_active_bounty_offers(
            ts_now,
            escrow_only=escrow_only,
            allow_loopback=self.config.allow_loopback,
            exclude_offer_event_ids=self._all_dataset_offer_event_ids,
        )
        cap_degraded = self._cap_hit or self.last_sync_stats.dropped_cap > 0
        backfill_pending = self._catalog_backfill_pending()
        relay_ok = (
            self.config.mode == "demo"
            or not self.config.relays
            or (
                self.last_sync_at is not None
                and self.relays_ok > 0
                and not self.last_sync_truncated
                and not backfill_pending
            )
        )
        return {
            "ok": True,
            "status": "ok" if (relay_ok and not cap_degraded) else "degraded",
            "mode": self.config.mode,
            "last_sync_at": self.last_sync_at,
            "relays_ok": self.relays_ok,
            "counts": {
                "models": counts["models"],
                "manifests": counts["manifests"],
                "bounties": bounties_n,
                "active_bounties": active_n,
                "publishers": counts["publishers"],
            },
            "catalog_guard": self.catalog_guard_snapshot(),
        }

    def _materialize_home_featured(
        self,
        entry: tuple[
            tuple[int, int],
            float,
            float,
            dict[str, Any],
            tuple[tuple[int, tuple[int | None, float | None, int, int]], ...],
            _BountySnapshot,
        ],
        *,
        ts_now: float,
    ) -> dict[str, Any]:
        _key, _cached_at, _expires_at, base, metas, snap = entry
        now_int = int(ts_now)
        items = [
            self._overlay_model_dynamic(
                item,
                raw_added=raw_added,
                swarm_meta=swarm_meta,
                snap=snap,
                ts_now=ts_now,
                now_int=now_int,
            )
            for item, (raw_added, swarm_meta) in zip(base["items"], metas, strict=True)
        ]
        facets = base["facets"]
        out: dict[str, Any] = {
            "items": items,
            "total": base["total"],
            "limit": base["limit"],
            "offset": base["offset"],
            "mode": base["mode"],
            "server_time": now_int,
            "facets": {
                "licenses": list(facets["licenses"]),
                "roles": list(facets["roles"]),
                "origins": list(facets["origins"]),
            },
        }
        if "needs" in base:
            out["needs"] = dict(base["needs"])
        return out

    def cached_home_featured(
        self, *, featured_only: bool = True, now: float | None = None
    ) -> dict[str, Any] | None:
        """Return cached default homepage featured/fallback payload without touching SQLite."""
        entry = self._featured_home_cache if featured_only else self._unfeatured_home_cache
        if entry is None:
            return None
        ts_now = float(self._clock()) if now is None else float(now)
        c_key, cached_at, expires_at, _base, _metas, snap = entry
        if (
            c_key != self.home_cache_key()
            or not (cached_at <= ts_now < expires_at)
            or self._bounty_cache is not snap
        ):
            return None
        return self._materialize_home_featured(entry, ts_now=ts_now)

    def cached_needs_seeders(self, *, now: float | None = None) -> dict[str, Any] | None:
        """Return cached homepage needs-seeders teaser payload without touching SQLite."""
        entry = self._needs_seeders_cache
        if entry is None:
            return None
        ts_now = float(self._clock()) if now is None else float(now)
        c_key, cached_at, expires_at, _base, _metas, snap = entry
        if (
            c_key != self.home_cache_key()
            or not (cached_at <= ts_now < expires_at)
            or self._bounty_cache is not snap
        ):
            return None
        return self._materialize_home_featured(entry, ts_now=ts_now)

    def list_models(
        self,
        *,
        q: str = "",
        role: str = "",
        origin: str = "",
        license_spdx: str = "",
        publisher_pubkey: str = "",
        has_bounty: bool | None = None,
        verified: bool | None = None,
        live: bool | None = None,
        fits_gb: int | None = None,
        max_seeders: int | None = None,
        sort: str = "live_first",
        featured_only: bool = False,
        include_small: bool = False,
        limit: int = 24,
        offset: int = 0,
    ) -> dict[str, Any]:
        ts_now = float(self._clock())
        eff_sort = sort if sort in VALID_MODEL_SORTS else "live_first"
        eff_limit = max(1, min(int(limit), 100))
        eff_offset = max(0, min(int(offset), 10_000))
        eff_small_max = None if include_small else self.config.small_release_max_bytes
        is_home_featured = (
            not q
            and not role
            and not origin
            and not license_spdx
            and not publisher_pubkey
            and has_bounty is None
            and verified is None
            and live is None
            and fits_gb is None
            and max_seeders is None
            and not include_small
            and eff_sort == "live_first"
            and eff_limit == 6
            and eff_offset == 0
        )
        is_needs_teaser = (
            not q
            and not role
            and not origin
            and not license_spdx
            and not publisher_pubkey
            and has_bounty is None
            and verified is True
            and live is None
            and fits_gb is None
            and max_seeders == NEEDS_SEEDERS_MAX
            and eff_sort == "needs_seeders"
            and not featured_only
            and not include_small
            and eff_limit == 3
            and eff_offset == 0
        )
        if is_home_featured:
            cached = self.cached_home_featured(featured_only=featured_only, now=ts_now)
            if cached is not None:
                return cached
        elif is_needs_teaser:
            cached = self.cached_needs_seeders(now=ts_now)
            if cached is not None:
                return cached
        key = self.home_cache_key()
        snap = self._get_bounty_snapshot()
        query_meta: dict[str, Any] | None = {} if is_needs_teaser else None
        dl_totals = (
            self.metrics.btih_totals()
            if eff_sort == "downloads" and self.config.mode != "demo" and self.metrics is not None
            else None
        )
        rows, total = self.store.catalog_list_models(
            q=q,
            role=role,
            origin=origin,
            license_spdx=license_spdx,
            pubkey=publisher_pubkey,
            has_bounty=has_bounty,
            verified=verified,
            live=live,
            max_variant_bytes=fits_threshold_bytes(fits_gb) if fits_gb is not None else None,
            small_release_max_bytes=eff_small_max,
            max_seeders=max_seeders,
            sort=eff_sort,
            download_totals=dl_totals,
            now=ts_now,
            stale_after_s=self.config.scrape_stale_after_s,
            featured_pubkeys=self._featured_pubkeys if featured_only else None,
            trusted_external_pubkeys=self._trusted_external_pubkeys,
            official_registry_btihs=self._official_registry_btihs,
            active_bounty_repos=frozenset(snap.active_by_repo) if has_bounty is not None else None,
            limit=eff_limit,
            offset=eff_offset,
            out_meta=query_meta,
        )
        raw_facets = self.store.catalog_model_facets(
            trusted_external_pubkeys=self._trusted_external_pubkeys,
            official_registry_btihs=self._official_registry_btihs,
            small_release_max_bytes=eff_small_max,
        )
        clean_lics = sorted(
            {scrub_text(lic, max_len=128) or UNSPECIFIED_LICENSE for lic in raw_facets["licenses"]},
            key=str.lower,
        )
        projected = [self._project_model_row(r, snap=snap, now=ts_now) for r in rows]
        result: dict[str, Any] = {
            "items": projected,
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "mode": self.config.mode,
            "server_time": int(ts_now),
            "facets": {
                "licenses": clean_lics,
                "roles": raw_facets["roles"],
                "origins": raw_facets["origins"],
            },
        }
        if max_seeders is not None:
            if total > 0:
                readings_available = True
            else:
                _, fresh_total = self.store.catalog_list_models(
                    verified=True,
                    small_release_max_bytes=eff_small_max,
                    max_seeders=1_000_000_000,
                    limit=1,
                    offset=0,
                    now=ts_now,
                    stale_after_s=self.config.scrape_stale_after_s,
                    trusted_external_pubkeys=self._trusted_external_pubkeys,
                    official_registry_btihs=self._official_registry_btihs,
                )
                readings_available = fresh_total > 0
            result["needs"] = {
                "readings_available": readings_available,
                "donations_enabled": self.donations_enabled,
                "external_trackers": bool(self.config.scrape_external_trackers),
            }
        if is_home_featured or is_needs_teaser:
            metas = tuple(self._row_home_meta(r) for r in rows)
            expires_at = self._home_cache_expires_at(ts_now)
            stale_after = float(self.config.scrape_stale_after_s)
            for _raw_added, (seeders, last_ok_at, trackers_ok, _trackers_total) in metas:
                if (
                    seeders is not None
                    and (seeders > 0 or (is_needs_teaser and seeders >= 0))
                    and trackers_ok > 0
                    and last_ok_at is not None
                ):
                    stale_edge = last_ok_at + stale_after
                    if ts_now < stale_edge < expires_at:
                        expires_at = stale_edge
            if is_needs_teaser and query_meta and query_meta.get("min_last_ok_at") is not None:
                expires_at = min(expires_at, float(query_meta["min_last_ok_at"]) + stale_after)
            entry = (key, ts_now, expires_at, result, metas, snap)
            if is_needs_teaser:
                self._needs_seeders_cache = entry
            elif featured_only:
                self._featured_home_cache = entry
            else:
                self._unfeatured_home_cache = entry
            return self._materialize_home_featured(entry, ts_now=ts_now)
        return result

    def list_feed_items(
        self,
        *,
        q: str = "",
        origin: str = "",
        max_gb: int = 25,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Project up to *limit* newly-added models eligible for the RSS feed."""
        ts_now = float(self._clock())
        eff_limit = max(1, min(int(limit), 50))
        capped = max_gb > 0
        rows, _ = self.store.catalog_list_models(
            q=q,
            role="own" if capped else "",
            origin=origin,
            verified=True if capped else None,
            max_total_bytes=(int(max_gb) * 10**9) if capped else None,
            small_release_max_bytes=self.config.small_release_max_bytes,
            sort="added",
            now=ts_now,
            stale_after_s=self.config.scrape_stale_after_s,
            trusted_external_pubkeys=self._trusted_external_pubkeys,
            official_registry_btihs=self._official_registry_btihs,
            limit=100,
            offset=0,
            want_total=False,
        )
        snap = self._get_bounty_snapshot()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = self._project_model_row(r, snap=snap, now=ts_now)
            if capped:
                if not item.get("torrent_download_available"):
                    continue
            elif not item.get("torrent_download_available") and not item.get("magnet_uri"):
                continue
            out.append(item)
            if len(out) >= eff_limit:
                break
        return out

    def _materialize_latest(
        self,
        entry: tuple[
            tuple[int, int],
            float,
            float,
            tuple[dict[str, Any], ...],
            dict[tuple[str, str], tuple[int, tuple[int | None, float | None, int, int]]],
            _BountySnapshot,
        ],
        *,
        limit: int,
        ts_now: float,
    ) -> dict[str, Any]:
        _key, _cached_at, _expires_at, items, meta_by_key, snap = entry
        now_int = int(ts_now)
        scan_limit = min(100, max(60, limit * 8))
        grouped = group_latest(items[:scan_limit], limit=limit)
        out_items: list[dict[str, Any]] = []
        for head in grouped:
            pk, repo = str(head["pubkey"]), str(head["repo"])
            raw_added, swarm_meta = meta_by_key[(pk, repo)]
            item = self._overlay_model_dynamic(
                head,
                raw_added=raw_added,
                swarm_meta=swarm_meta,
                snap=snap,
                ts_now=ts_now,
                now_int=now_int,
            )
            variants = head.get("variants") or []
            if variants:
                new_vars: list[dict[str, Any]] = []
                for v in variants:
                    v_copy = dict(v)
                    v_meta = meta_by_key.get((pk, str(v["repo"])))
                    if v_meta is not None:
                        v_added, v_new = _freshness_fields(v_meta[0], now_int=now_int)
                        v_copy["added_at"] = v_added
                        v_copy["is_new"] = v_new
                    new_vars.append(v_copy)
                item["variants"] = new_vars
            else:
                item["variants"] = []
            out_items.append(item)
        return {
            "items": out_items,
            "limit": limit,
            "mode": self.config.mode,
            "server_time": now_int,
        }

    def cached_latest(self, limit: int = 5, now: float | None = None) -> dict[str, Any] | None:
        """Return cached /api/v1/models/latest payload on a valid hit without touching SQLite."""
        entry = self._latest_cache
        if entry is None:
            return None
        ts_now = float(self._clock()) if now is None else float(now)
        c_key, cached_at, expires_at, _items, _meta, snap = entry
        if (
            c_key != self.home_cache_key()
            or not (cached_at <= ts_now < expires_at)
            or self._bounty_cache is not snap
        ):
            return None
        eff_limit = max(1, min(int(limit), 12))
        return self._materialize_latest(entry, limit=eff_limit, ts_now=ts_now)

    def list_latest_added(self, *, limit: int = 5) -> dict[str, Any]:
        """Return newest-added models grouped by quant/format family (D4/D5)."""
        eff_limit = max(1, min(int(limit), 12))
        ts_now = float(self._clock())
        cached = self.cached_latest(limit=eff_limit, now=ts_now)
        if cached is not None:
            return cached
        key = self.home_cache_key()
        snap = self._get_bounty_snapshot()
        rows, _total = self.store.catalog_list_models(
            sort="added",
            small_release_max_bytes=self.config.small_release_max_bytes,
            now=ts_now,
            stale_after_s=self.config.scrape_stale_after_s,
            trusted_external_pubkeys=self._trusted_external_pubkeys,
            official_registry_btihs=self._official_registry_btihs,
            limit=100,
            offset=0,
            want_total=False,
        )
        projected_list: list[dict[str, Any]] = []
        meta_by_key: dict[
            tuple[str, str], tuple[int, tuple[int | None, float | None, int, int]]
        ] = {}
        expires_at = self._home_cache_expires_at(ts_now)
        for r in rows:
            item = self._project_model_row(r, snap=snap, now=ts_now)
            raw_added, swarm_meta = self._row_home_meta(r)
            if ts_now < float(raw_added) < expires_at:
                expires_at = float(raw_added)
            projected_list.append(item)
            meta_by_key[(str(item["pubkey"]), str(item["repo"]))] = (raw_added, swarm_meta)
        entry = (key, ts_now, expires_at, tuple(projected_list), meta_by_key, snap)
        self._latest_cache = entry
        return self._materialize_latest(entry, limit=eff_limit, ts_now=ts_now)

    def cached_home_ssr(
        self, now: float | None = None
    ) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]] | None:
        """Return cached SSR homepage bundle on a full cache hit without touching SQLite."""
        ts_now = float(self._clock()) if now is None else float(now)
        st = self.cached_overview(now=ts_now)
        if st is None:
            return None
        lat = self.cached_latest(limit=5, now=ts_now)
        if lat is None:
            return None
        feat_res = self.cached_home_featured(featured_only=True, now=ts_now)
        if feat_res is None:
            return None
        feat = feat_res["items"]
        if not feat:
            fb_res = self.cached_home_featured(featured_only=False, now=ts_now)
            if fb_res is None:
                return None
            feat = fb_res["items"]
        if st.get("all_bounties", st.get("bounties", 0)) > 0:
            snap = self._bounty_cache
            if (
                snap is None
                or self._bounty_cache_key is None
                or self._bounty_cache_key[0] != self._ingest_gen
                or int(ts_now) >= self._bounty_cache_expires_at
            ):
                return None
            bnt = [dict(b) for b in snap.items[:4]]
        else:
            bnt = []
        return st, lat, feat, bnt

    def warm_home_caches(self) -> None:
        """Populate homepage stats, latest, and featured caches in one worker turn."""
        self.get_stats()
        self.list_latest_added(limit=5)
        feat = self.list_models(featured_only=True, sort="live_first", limit=6, offset=0)
        if not feat["items"]:
            self.list_models(featured_only=False, sort="live_first", limit=6, offset=0)
        if self.config.mode != "demo":
            self.list_models(
                verified=True,
                max_seeders=NEEDS_SEEDERS_MAX,
                sort="needs_seeders",
                limit=3,
                offset=0,
            )

    @property
    def donations_enabled(self) -> bool:
        return (
            self.config.mode != "demo"
            and self._donation_publisher is not None
            and self._public_verifiers is not None
        )

    @staticmethod
    def _donation_chains_payload() -> list[dict[str, Any]]:
        """Return canonical mainnet chain+token choices for website donations (zero RPC URLs)."""
        order = (8453, 42161, 137)
        out: list[dict[str, Any]] = []
        for cid in order:
            spec = EVM_ESCROW_CHAINS.get(cid)
            if spec is None or spec.testnet or cid not in MAINNET_ESCROW_CHAIN_IDS:
                continue
            for sym in ("USDC", "USDT"):
                tok = spec.tokens.get(sym)
                if tok is None:
                    continue
                out.append(
                    {
                        "chain_id": spec.chain_id,
                        "chain_slug": spec.slug,
                        "chain_name": spec.name,
                        "chain_short_name": spec.short_name,
                        "native_symbol": spec.native_symbol,
                        "explorer_url": spec.explorer_url,
                        "contract": spec.default_contract or SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                        "token_symbol": tok.symbol,
                        "token_address": tok.address,
                        "token_decimals": tok.decimals,
                        "chain_asset": tok.ticker,
                    }
                )
        return out

    @staticmethod
    def _donation_recipe_payload() -> dict[str, Any]:
        return {
            "min_usd": DONATION_MIN_AMOUNT_CENTS // 100,
            "large_confirm_usd": DONATION_LARGE_THRESHOLD_CENTS // 100,
            "epoch_hours": DONATION_EPOCH_LENGTH_S // 3600,
            "grace_days": DONATION_CLAIM_GRACE_DAYS,
            "k_blocks": DONATION_K_BLOCKS,
            "tiers": [
                {
                    "min_usd": t.min_cents // 100,
                    "max_usd_exclusive": (
                        None if t.max_cents_exclusive is None else t.max_cents_exclusive // 100
                    ),
                    "max_slots": t.max_slots,
                    "duration_epochs": t.duration_epochs,
                    "duration_days": t.duration_days,
                }
                for t in DONATION_TIERS
            ],
            "custom": {
                "slots": list(DONATION_CUSTOM_SLOTS),
                "days": list(DONATION_CUSTOM_DAYS),
                "min_per_check_cents": DONATION_MIN_PER_CHECK_CENTS,
            },
        }

    def _build_model_donations_summary(
        self,
        *,
        revision: str,
        bounties: list[dict[str, Any]],
        eligible: bool,
        ineligible_reason: str | None,
    ) -> dict[str, Any]:
        """Aggregate per-revision donations signed by the configured publisher, grouped by chain+token (D9)."""
        pub_pk = self._donation_publisher
        groups_map: dict[tuple[int, str], dict[str, Any]] = {}
        all_donors: set[str] = set()
        total_active_count = 0
        total_closed_count = 0

        if pub_pk:
            for b in bounties:
                esc = b.get("escrow")
                if not isinstance(esc, dict):
                    continue
                if str(b.get("sponsor_pubkey") or "").lower() != pub_pk.lower():
                    continue
                if not esc.get("is_managed_donation"):
                    continue
                cid = int(esc["chain_id"])
                ca = str(b["chain_asset"]).lower()
                gkey = (cid, ca)
                grp = groups_map.get(gkey)
                if grp is None:
                    sym = ca.split("/", 1)[1].upper() if "/" in ca else ca.upper()
                    grp = {
                        "chain_id": cid,
                        "chain_name": str(esc.get("chain_name") or f"Chain {cid}"),
                        "chain_short_name": str(esc.get("chain_short_name") or f"Chain {cid}"),
                        "chain_asset": ca,
                        "token_symbol": sym,
                        "token_address": str(esc.get("token") or ""),
                        "_total_donated": Decimal(0),
                        "_active_pool": Decimal(0),
                        "_donors": set(),
                        "_open_slots": 0,
                        "_slots_incomplete": False,
                        "funded_through": None,
                        "active_count": 0,
                        "closed_count": 0,
                    }
                    groups_map[gkey] = grp
                budget_dec = Decimal(str(b["budget"]))
                grp["_total_donated"] += budget_dec
                sp_addr = str(esc.get("sponsor_address") or "").lower()
                if sp_addr:
                    grp["_donors"].add(sp_addr)
                    all_donors.add(sp_addr)
                st = str(b.get("status") or "")
                if st in ("scheduled", "active", "full"):
                    grp["_active_pool"] += budget_dec
                    grp["active_count"] += 1
                    total_active_count += 1
                    sr = b.get("slots_remaining")
                    if b.get("coverage_incomplete") or sr is None:
                        grp["_slots_incomplete"] = True
                    else:
                        grp["_open_slots"] += max(0, int(sr))
                    end_at = int(b.get("end_at") or 0)
                    if end_at > 0 and (
                        grp["funded_through"] is None or end_at > grp["funded_through"]
                    ):
                        grp["funded_through"] = end_at
                elif st in ("claimable", "paused"):
                    grp["active_count"] += 1
                    total_active_count += 1
                else:
                    grp["closed_count"] += 1
                    total_closed_count += 1

        chain_order = {8453: 0, 42161: 1, 137: 2}
        groups_out: list[dict[str, Any]] = []
        for gkey in sorted(groups_map, key=lambda k: (chain_order.get(k[0], 99), k[0], k[1])):
            g = groups_map[gkey]
            groups_out.append(
                {
                    "chain_id": g["chain_id"],
                    "chain_name": g["chain_name"],
                    "chain_short_name": g["chain_short_name"],
                    "chain_asset": g["chain_asset"],
                    "token_symbol": g["token_symbol"],
                    "token_address": g["token_address"],
                    "total_donated": format_decimal(g["_total_donated"]),
                    "active_pool": format_decimal(g["_active_pool"]),
                    "distinct_donors": len(g["_donors"]),
                    "open_slots": None if g["_slots_incomplete"] else g["_open_slots"],
                    "funded_through": g["funded_through"],
                    "active_count": g["active_count"],
                    "closed_count": g["closed_count"],
                }
            )

        return {
            "enabled": self.donations_enabled,
            "eligible": bool(eligible),
            "ineligible_reason": None if eligible else ineligible_reason,
            "revision": revision,
            "publisher_npub": self._donation_publisher_npub if self.donations_enabled else None,
            "publisher_pubkey": self._donation_publisher if self.donations_enabled else None,
            "verifier_badge": (
                "Verified by ShardBee public verifiers (2 of 3)" if self.donations_enabled else None
            ),
            "distinct_donors": len(all_donors),
            "active_count": total_active_count,
            "closed_count": total_closed_count,
            "groups": groups_out,
            "chains": self._donation_chains_payload() if self.donations_enabled else [],
            "recipe": self._donation_recipe_payload(),
        }

    def prepare_donation(
        self,
        *,
        pubkey: str,
        repo: str,
        chain_id: int,
        token: str,
        amount: str,
        sponsor_address: str,
        rev: str | None = None,
        start_at: int | None = None,
        slots: int | None = None,
        days: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Stateless read-only donation quote & calldata builder (D7). Returns (http_status, payload)."""
        if not self.donations_enabled:
            return 503, {"error": "donations are not configured on this catalog"}
        assert self._donation_publisher is not None
        assert self._donation_publisher_npub is not None
        assert self._public_verifiers is not None

        sel = self._select_revision_row(pubkey, repo, rev=rev, allow_main_fallback=(rev is None))
        if sel is None:
            return 404, {"error": "model or revision not found"}
        selected = sel[0]
        revision = str(selected["revision"])
        manifest_event_id = str(selected.get("event_id") or "")
        raw_json = selected.get("manifest_json") or self.store.catalog_get_manifest_json(
            pubkey, repo, revision
        )
        if not raw_json:
            return 404, {"error": "manifest body not found"}
        body = json.loads(raw_json)
        if is_ext_btv1_manifest(body):
            return 400, {"error": "ext-btv1 releases are not eligible for donations"}

        primary = primary_torrent_entry(body)
        role = str(primary.get("role", "own"))
        tor_bytes = self._extract_verified_torrent(
            body, btih=str(selected["btih"]), btmh=str(selected["btmh"]), role=role
        )
        elig = check_donation_eligibility(
            body,
            manifest_event_id=manifest_event_id,
            torrent_bytes=tor_bytes,
            manifest_pubkey=pubkey,
            trusted_crawlers=self._static_trusted_crawlers,
        )
        if not elig.eligible:
            return 400, {"error": elig.reason}

        now_ts = self._now_int()
        eff_start = now_ts if start_at is None else int(start_at)
        if eff_start < now_ts - 60 or eff_start > now_ts + 300:
            return 400, {"error": "start_at outside allowed quote window"}

        try:
            quote = build_donation_offer_draft(
                publisher_pubkey=self._donation_publisher,
                manifest_body=body,
                manifest_event_id=manifest_event_id,
                sponsor_address=sponsor_address,
                chain_id=chain_id,
                token=token,
                amount_or_atomic=amount,
                start_at=eff_start,
                verifiers=[
                    {"address": v.address, "nostr_pubkey": v.nostr_pubkey}
                    for v in self._public_verifiers
                ],
                threshold=PUBLIC_VERIFIER_THRESHOLD,
                torrent_bytes=tor_bytes,
                slots=slots,
                days=days,
                manifest_pubkey=pubkey,
                trusted_crawlers=self._static_trusted_crawlers,
            )
        except DonationRecipeError as exc:
            return 400, {"error": str(exc)}

        chain_spec = EVM_ESCROW_CHAINS[chain_id]
        return 200, {
            "recipe_version": quote.recipe.version,
            "quoted_at": now_ts,
            "expires_at": now_ts + 600,
            "model": {
                "npub": safe_npub(pubkey),
                "pubkey": pubkey,
                "repo": repo,
                "revision": revision,
                "manifest_event_id": manifest_event_id,
                "manifest_digest": elig.manifest_digest,
                "btmh": elig.btmh,
            },
            "chain_id": quote.chain_id,
            "chain_slug": quote.chain_slug,
            "chain_name": quote.chain_name,
            "chain_asset": quote.chain_asset,
            "native_symbol": chain_spec.native_symbol,
            "explorer_url": chain_spec.explorer_url,
            "contract": quote.contract,
            "token_symbol": quote.token_symbol,
            "token_address": quote.token_address,
            "token_decimals": quote.token_decimals,
            "sponsor_address": quote.sponsor_address,
            "publisher_npub": self._donation_publisher_npub,
            "publisher_pubkey": self._donation_publisher,
            "verifiers": [
                {
                    "address": v.address,
                    "npub": v.npub,
                    "nostr_pubkey": v.nostr_pubkey,
                }
                for v in self._public_verifiers
            ],
            "threshold": quote.threshold,
            "amount_decimal": quote.recipe.budget,
            "amount_atomic": str(quote.amount_atomic),
            "amount_per_epoch": quote.recipe.amount_per_epoch,
            "max_slots": quote.recipe.max_slots,
            "duration_epochs": quote.recipe.duration_epochs,
            "epoch_length_s": quote.recipe.epoch_length_s,
            "claim_grace_days": quote.recipe.claim_grace_days,
            "k_blocks": quote.recipe.k_blocks,
            "challenge_deadline_s": quote.recipe.challenge_deadline_s,
            "start_at": quote.start_at,
            "end_at": quote.end_at,
            "claim_deadline": quote.claim_deadline,
            "is_large_donation": quote.recipe.is_large_donation,
            "salt": quote.salt,
            "bounty_id": quote.bounty_id,
            "bounty_id_bytes32": quote.bounty_id_bytes32,
            "transactions": {
                "approve": {
                    "to": quote.token_address,
                    "data": quote.approve_calldata,
                    "value": "0x0",
                },
                "approve_zero": {
                    "to": quote.token_address,
                    "data": quote.approve_zero_calldata,
                    "value": "0x0",
                },
                "create_bounty": {
                    "to": quote.contract,
                    "data": quote.create_bounty_calldata,
                    "value": "0x0",
                },
            },
        }

    def get_model_detail(
        self, pubkey: str, repo: str, *, rev: str | None = None
    ) -> dict[str, Any] | None:
        ts_now = float(self._clock())
        now_int = int(ts_now)
        fp = self.store.catalog_cache_fingerprint()
        m_gen_key = (self._ingest_gen, (fp[2], fp[3], fp[4], fp[5]))
        if self._model_detail_cache_key != m_gen_key:
            self._model_detail_cache.clear()
            self._model_detail_raw_added_at.clear()
            self._model_detail_cache_key = m_gen_key
        m_ckey = (pubkey, repo, rev or "")
        cached_base = self._model_detail_cache.get(m_ckey)
        if cached_base is not None:
            base = copy.deepcopy(cached_base)
            btih = str(base["btih"])
            is_ext_v1 = not bool(base["pull_supported"])
            ss = self.store.get_swarm_stats(btih)
            swarm = self._swarm_fields(
                seeders=ss.get("seeders") if ss else None,
                leechers=ss.get("leechers") if ss else None,
                completed=ss.get("completed") if ss else None,
                checked_at=ss.get("checked_at") if ss else None,
                last_ok_at=ss.get("last_ok_at") if ss else None,
                trackers_ok=ss.get("trackers_ok") if ss else 0,
                trackers_total=ss.get("trackers_total") if ss else 0,
                now=ts_now,
            )
            snap = self._get_bounty_snapshot()
            base.update(swarm)
            raw_added = self._model_detail_raw_added_at.get((pubkey, repo))
            if raw_added is None:
                raw_added = self.store.catalog_get_repo_added_at(pubkey, repo)
                if raw_added is None:
                    raw_added = int(base.get("added_at", base["created_at"]))
            added_at, is_new = _freshness_fields(raw_added, now_int=now_int)
            base["added_at"] = added_at
            base["is_new"] = is_new
            base["server_time"] = now_int
            bounties_rev = (
                []
                if is_ext_v1
                else [
                    {k: v for k, v in b.items() if k != "asset_type"}
                    for b in snap.bounties_by_release.get((pubkey, repo, str(base["revision"])), ())
                ]
            )
            base["bounties"] = bounties_rev
            prev_don = base.get("donations") or {}
            base["donations"] = self._build_model_donations_summary(
                revision=str(base["revision"]),
                bounties=bounties_rev,
                eligible=bool(prev_don.get("eligible")),
                ineligible_reason=prev_don.get("ineligible_reason"),
            )
            base["downloads"] = self._model_downloads(pubkey, repo)
            return base

        sel = self._select_revision_row(pubkey, repo, rev=rev, allow_main_fallback=True)
        if sel is None:
            return None
        selected, revs, refs_map, tags_map, main_target, main_miss, missing_target = sel

        raw_json = selected.get("manifest_json") or self.store.catalog_get_manifest_json(
            pubkey, repo, str(selected["revision"])
        )
        if not raw_json:
            return None
        body = json.loads(raw_json)
        is_ext_v1 = is_ext_btv1_manifest(body)
        primary = primary_torrent_entry(body)
        verified = False if is_ext_v1 else bool(selected["verified"])
        npub = safe_npub(pubkey)
        revision = str(selected["revision"])
        btih = str(selected["btih"])
        btmh_raw = str(selected["btmh"] or "")
        btmh_out: str | None = None if is_ext_v1 else btmh_raw
        role = ROLE_EXT if is_ext_v1 else str(primary.get("role", "own"))
        profile = PROFILE_EXT_BTV1 if is_ext_v1 else str(primary.get("profile", ""))
        files = [
            {
                "path": str(f["path"]),
                "size": int(f["size"]),
                "role": str(f.get("role", "")),
                "sha256": "" if is_ext_v1 else str(f.get("sha256", "")),
                "pieces_root": (
                    ""
                    if is_ext_v1
                    else (
                        str(f["pieces_root"])
                        if isinstance(f.get("pieces_root"), str)
                        and _HEX64_RE.match(f["pieces_root"])
                        else ""
                    )
                ),
            }
            for f in (body.get("files") or [])
        ]
        tf = (
            {}
            if is_ext_v1
            else (body.get("torrent_file") if isinstance(body.get("torrent_file"), dict) else {})
        )
        hf_raw = (
            None
            if is_ext_v1
            else (body.get("hf_origin") if isinstance(body.get("hf_origin"), dict) else None)
        )
        hf_origin = (
            {
                "repo": scrub_text(hf_raw.get("repo", ""), max_len=MAX_REPO_LEN),
                "commit": str(hf_raw.get("commit", "")),
            }
            if hf_raw and hf_raw.get("repo") and not contains_openface(str(hf_raw.get("repo")))
            else None
        )
        ext = body.get("ext") if isinstance(body.get("ext"), dict) else {}
        origin, origin_label = classify_model_origin(
            role,
            profile,
            hf_raw,
            btih=btih,
            ext=ext,
            trusted_external=(pubkey in self._trusted_external_pubkeys),
            official_registry=self._official_registry,
        )
        official_source, ext_origin = self._ext_source_fields(
            is_ext_v1=is_ext_v1, origin=origin, btih=btih, ext=ext
        )
        trackers = sanitize_trackers(body.get("trackers"))
        torrent_dl_ok = (
            False
            if is_ext_v1
            else self._has_verified_torrent_cached(body, btih=btih, btmh=btmh_raw, role=role)
        )
        encoded_repo = "/".join(quote(s, safe="") for s in repo.split("/"))
        torrent_dl_url = (
            f"/api/v1/models/{quote(npub, safe='')}/{encoded_repo}/release.torrent?rev={quote(revision, safe='')}"
            if torrent_dl_ok
            else None
        )
        is_selected_hf = is_selected_hf_manifest(body)
        snippets = build_model_snippets(
            npub=npub,
            repo=repo,
            revision=revision,
            hf_origin=hf_origin,
            mode=self.config.mode,
            is_ext_v1=is_ext_v1,
            is_selected_hf=is_selected_hf,
        )
        raw_parent = body.get("parent_revision")
        parent_rev = (
            raw_parent if isinstance(raw_parent, str) and _HEX40_RE.match(raw_parent) else None
        )
        ver_status, ver_label = self._verification_meta(
            is_ext_v1=is_ext_v1, verified=verified, file_count=len(files), pubkey=pubkey
        )
        total_bytes: int | None = (
            None if (is_ext_v1 and len(files) == 0) else sum(f["size"] for f in files)
        )
        ss = self.store.get_swarm_stats(btih)
        swarm = self._swarm_fields(
            seeders=ss.get("seeders") if ss else None,
            leechers=ss.get("leechers") if ss else None,
            completed=ss.get("completed") if ss else None,
            checked_at=ss.get("checked_at") if ss else None,
            last_ok_at=ss.get("last_ok_at") if ss else None,
            trackers_ok=ss.get("trackers_ok") if ss else 0,
            trackers_total=ss.get("trackers_total") if ss else 0,
            now=ts_now,
        )
        raw_added = self.store.catalog_get_repo_added_at(pubkey, repo)
        if raw_added is None:
            raw_added = int(selected["created_at"])
        added_at, is_new = _freshness_fields(raw_added, now_int=now_int)
        snap = self._get_bounty_snapshot()

        # #14: Build available_revisions strictly from stored columns (no per-revision manifest_json parse).
        avail_revs = []
        for r in revs:
            r_ext = str(r.get("release_kind") or "") == "ext_btv1"
            r_fcount = int(r.get("file_count") or 0)
            _, r_vlabel = self._verification_meta(
                is_ext_v1=r_ext,
                verified=False if r_ext else bool(r["verified"]),
                file_count=r_fcount,
                pubkey=pubkey,
            )
            avail_revs.append(
                {
                    "revision": str(r["revision"]),
                    "created_at": int(r["created_at"]),
                    "verified": False if r_ext else bool(r["verified"]),
                    "verification_label": r_vlabel,
                    "btih": str(r["btih"]),
                    "btmh": None if r_ext else str(r["btmh"]),
                    "is_main": bool(main_target and str(r["revision"]) == main_target),
                }
            )

        bounties_rev = (
            []
            if is_ext_v1
            else [
                {k: v for k, v in b.items() if k != "asset_type"}
                for b in snap.bounties_by_release.get((pubkey, repo, revision), ())
            ]
        )
        if is_ext_v1:
            don_eligible, don_reason = False, "ext-btv1 releases are not eligible for donations"
        else:
            don_tor = (
                self._extract_verified_torrent(body, btih=btih, btmh=btmh_raw, role=role)
                if torrent_dl_ok
                else None
            )
            elig = check_donation_eligibility(
                body,
                manifest_event_id=str(selected.get("event_id") or ""),
                torrent_bytes=don_tor,
            )
            don_eligible, don_reason = elig.eligible, (None if elig.eligible else elig.reason)
        donations_summary = self._build_model_donations_summary(
            revision=revision,
            bounties=bounties_rev,
            eligible=don_eligible,
            ineligible_reason=don_reason,
        )

        min_variant_bytes, variant_count = smallest_variant(files)
        ver_claim = self.verified_claim_for(pubkey)
        detail: dict[str, Any] = {
            "pubkey": pubkey,
            "npub": npub,
            "featured": pubkey in self._featured_pubkeys,
            "verified_creator": self._verified_creators.get(pubkey),
            "publisher_official": is_official_pubkey(pubkey),
            "publisher_domain": ver_claim if ver_claim and "@" not in ver_claim else None,
            "publisher_nip05": ver_claim if ver_claim and "@" in ver_claim else None,
            "repo": repo,
            "revision": revision,
            "created_at": int(selected["created_at"]),
            "added_at": added_at,
            "is_new": is_new,
            "server_time": now_int,
            "license": scrub_text(selected["license"], max_len=128) or UNSPECIFIED_LICENSE,
            "base_model": scrub_text(body.get("base_model", ""), max_len=200) or None,
            "parent_revision": parent_rev,
            "hf_origin": hf_origin,
            "hf_endpoint_supported": bool(snippets["hf_endpoint_supported"]),
            "hf_repo_id": snippets["hf_repo_id"],
            "pull_supported": not is_ext_v1,
            "role": role,
            "profile": profile,
            "origin": origin,
            "origin_label": origin_label,
            "selected_files": is_selected_hf,
            "official_source": official_source,
            "ext_origin": ext_origin,
            "btih": btih,
            "btmh": btmh_out,
            "manifest_event_id": str(selected.get("event_id") or ""),
            "manifest_digest": "" if is_ext_v1 else manifest_digest(body),
            "torrent_sha256": "" if is_ext_v1 else str(tf.get("sha256", "")),
            "has_inline_torrent": False if is_ext_v1 else isinstance(tf.get("inline_b64"), str),
            "torrent_download_available": torrent_dl_ok,
            "torrent_download_url": torrent_dl_url,
            "magnet_uri": build_magnet_uri(btih, btmh_out, repo, trackers),
            "verified": verified,
            "verification_status": ver_status,
            "verification_label": ver_label,
            "summary": _resolve_display_summary(
                ext.get("summary") or ext.get("description") or "",
                max_len=500,
                is_ext_v1=is_ext_v1,
                hf_repo=hf_origin.get("repo") if hf_origin is not None else None,
                hf_commit=hf_origin.get("commit") if hf_origin is not None else None,
                selected_revision=revision,
                allow_hf_snapshot_fallback=not is_selected_hf,
            ),
            "file_count": len(files),
            "total_bytes": total_bytes,
            "min_variant_bytes": min_variant_bytes,
            "variant_count": variant_count,
            "fits_memory_gb": fits_memory_gb(min_variant_bytes),
            "files": files,
            "trackers": trackers,
            "refs": refs_map,
            "tags": tags_map,
            "main_ref_missing": main_miss,
            "missing_main_target": missing_target,
            "available_revisions": avail_revs,
            "bounties": bounties_rev,
            "donations": donations_summary,
            "snippets": snippets,
            **swarm,
            "mode": self.config.mode,
        }
        if self._torrent_blob_dir is None:
            if len(self._model_detail_cache) >= MAX_DETAIL_CACHE_ENTRIES:
                self._model_detail_cache.pop(next(iter(self._model_detail_cache)), None)
            self._model_detail_cache[m_ckey] = copy.deepcopy(detail)
            self._model_detail_raw_added_at[(pubkey, repo)] = raw_added
        detail["downloads"] = self._model_downloads(pubkey, repo)
        return detail

    def get_model_og_meta(self, pubkey: str, repo: str, *, rev: str) -> dict[str, Any] | None:
        if not _HEX40_RE.match(rev):
            return None
        selected = self.store.catalog_get_repo_manifest_row(pubkey, repo, rev)
        if selected is None:
            return None
        raw_json = selected.get("manifest_json") or self.store.catalog_get_manifest_json(
            pubkey, repo, rev
        )
        if not raw_json:
            return None
        body = json.loads(raw_json)
        is_ext_v1, primary = is_ext_btv1_manifest(body), primary_torrent_entry(body)
        role = ROLE_EXT if is_ext_v1 else str(primary.get("role", "own"))
        profile = PROFILE_EXT_BTV1 if is_ext_v1 else str(primary.get("profile", ""))
        raw_files = body.get("files") or []
        files = [{"path": str(f["path"]), "role": str(f.get("role", ""))} for f in raw_files]
        hf_raw = None if is_ext_v1 else body.get("hf_origin")
        ext = body.get("ext") if isinstance(body.get("ext"), dict) else {}
        btih = str(selected["btih"])
        origin, origin_label = classify_model_origin(
            role,
            profile,
            hf_raw if isinstance(hf_raw, dict) else None,
            btih=btih,
            ext=ext,
            trusted_external=(pubkey in self._trusted_external_pubkeys),
            official_registry=self._official_registry,
        )
        official_source, _ = self._ext_source_fields(
            is_ext_v1=is_ext_v1, origin=origin, btih=btih, ext=ext
        )
        return {
            "npub": safe_npub(pubkey),
            "verified_creator": self._verified_creators.get(pubkey),
            "repo": repo,
            "revision": rev,
            "license": scrub_text(selected["license"], max_len=128) or UNSPECIFIED_LICENSE,
            "pull_supported": not is_ext_v1,
            "origin": origin,
            "origin_label": origin_label,
            "official_source": official_source,
            "file_count": len(raw_files),
            "total_bytes": None
            if (is_ext_v1 and not raw_files)
            else sum(int(f["size"]) for f in raw_files),
            "files": files,
        }

    # --- Dataset catalog queries, eligibility, and projection (MR2) ---

    def _dataset_publisher_badge(self, pubkey: str) -> dict[str, Any]:
        pk = pubkey.strip().lower() if isinstance(pubkey, str) else ""
        if pk and any(
            isinstance(k, str) and k.strip().lower() == pk
            for k in dataset_policy.OFFICIAL_PUBKEYS_HEX
        ):
            return {"label": "ShardBee (official)", "independent": False, "domain": None}
        domain = self.verified_claim_for(pk)
        if pk and any(
            isinstance(c, str) and c.strip().lower() == pk for c in self._static_trusted_crawlers
        ):
            return {"label": "Trusted crawler", "independent": False, "domain": domain}
        return {"label": "Independent publisher", "independent": True, "domain": domain}

    def dataset_torrent_allowed(
        self, row: Mapping[str, Any], *, body: Mapping[str, Any] | None = None
    ) -> bool:
        """Return True iff the dataset is visible, open-licensed, signed by our keys, with verified torrent bytes."""
        if (
            str(row.get("asset_type") or "") != "dataset"
            or int(row.get("visible") or 0) != 1
            or not bool(row.get("verified"))
            or not dataset_row_eligible(
                "dataset",
                row.get("license_open"),
                row.get("pubkey"),
                trusted_crawlers=self._static_trusted_crawlers,
            )
        ):
            return False
        btih, btmh = str(row.get("btih") or ""), str(row.get("btmh") or "")
        if body is not None:
            role = str(primary_torrent_entry(body).get("role", "own"))
            return self._has_verified_torrent_cached(dict(body), btih=btih, btmh=btmh, role=role)
        return self._has_verified_torrent_for_row(
            dict(row), is_ext_v1=False, btih=btih, btmh=btmh, role=str(row.get("role") or "own")
        )

    def is_dataset_torrent_sha(self, sha64: str) -> bool:
        """Return True when only datasets reference this torrent SHA-256."""
        if not isinstance(sha64, str) or not _HEX64_RE.match(sha64):
            return False
        asset_types = self.store.get_torrent_sha_asset_types(sha64)
        return "dataset" in asset_types and "model" not in asset_types

    def _project_dataset_row(
        self, row: dict[str, Any], *, now: float | None = None
    ) -> dict[str, Any]:
        ts_now = self._clock() if now is None else float(now)
        pk, repo = str(row["pubkey"]), str(row["repo"])
        raw_hf, raw_rows = row.get("hf_repo"), row.get("dataset_rows")
        swarm = self._swarm_fields(
            seeders=row.get("ss_seeders"),
            leechers=row.get("ss_leechers"),
            completed=row.get("ss_completed"),
            checked_at=row.get("ss_checked_at"),
            last_ok_at=row.get("ss_last_ok_at"),
            trackers_ok=row.get("ss_trackers_ok"),
            trackers_total=row.get("ss_trackers_total"),
            now=ts_now,
        )
        status = swarm["swarm_status"]
        known = status in ("live", "no_peers") and swarm["seeders"] is not None
        lic_open = bool(row.get("license_open"))
        return {
            "asset_type": "dataset",
            "npub": safe_npub(pk),
            "name": strip_dataset_prefix(repo),
            "repo": repo,
            "revision": str(row["revision"]),
            "hf_repo": scrub_text(raw_hf, max_len=MAX_REPO_LEN) or None
            if isinstance(raw_hf, str) and raw_hf
            else None,
            "format": str(row.get("dataset_format") or ""),
            "rows_declared": scrub_text(raw_rows, max_len=64) or None
            if isinstance(raw_rows, str) and raw_rows
            else None,
            "total_bytes": int(row["total_bytes"]) if row.get("total_bytes") is not None else 0,
            "file_count": int(row.get("file_count") or 0),
            "license": scrub_text(row.get("license") or "", max_len=128) or UNSPECIFIED_LICENSE,
            "license_open": lic_open,
            "supported_by_shardbee": dataset_row_eligible(
                "dataset", lic_open, pk, trusted_crawlers=self._static_trusted_crawlers
            ),
            "seeders": swarm["seeders"] if known else None,
            "seeders_known": known,
            "swarm_status": status,
            "torrent_checked": bool(row.get("verified")),
            "publisher": self._dataset_publisher_badge(pk),
            "updated_at": int(row.get("latest_created_at", row["created_at"])),
        }

    def dataset_facets(self) -> dict[str, list[str]]:
        raw = self.store.catalog_dataset_facets()
        seen: set[str] = set()
        clean_lics = [
            c
            for lic in raw["licenses"]
            if (c := scrub_text(lic, max_len=128) or UNSPECIFIED_LICENSE) not in seen
            and not seen.add(c)
        ]
        return {
            "formats": [f for f in raw["formats"] if f in VALID_DATASET_FORMATS],
            "licenses": clean_lics,
        }

    def list_datasets(
        self,
        *,
        q: str = "",
        dataset_format: str = "",
        license_filter: str = "",
        publisher_pubkey: str = "",
        sort: str = "newest",
        limit: int = 24,
        offset: int = 0,
        include_facets: bool = False,
    ) -> dict[str, Any]:
        ts_now = float(self._clock())
        q_clean = q.strip()
        if q_clean.lower().startswith(DATASET_REPO_PREFIX):
            q_clean = q_clean[len(DATASET_REPO_PREFIX) :]
        eff_fmt = dataset_format.strip().lower()
        lic_low = license_filter.strip().lower()
        lic_open = True if lic_low == "open" else (False if lic_low == "contested" else None)
        eff_limit, eff_offset = max(1, min(int(limit), 100)), max(0, min(int(offset), 10_000))
        rows, total = self.store.catalog_list_models(
            asset_type="dataset",
            q=q_clean,
            dataset_format=eff_fmt if eff_fmt in VALID_DATASET_FORMATS else "",
            license_open=lic_open,
            license_spdx="" if lic_open is not None else license_filter.strip(),
            pubkey=publisher_pubkey,
            small_release_max_bytes=None,
            sort=sort if sort in VALID_DATASET_SORTS else "newest",
            now=ts_now,
            stale_after_s=self.config.scrape_stale_after_s,
            limit=eff_limit,
            offset=eff_offset,
        )
        out: dict[str, Any] = {
            "items": [self._project_dataset_row(r, now=ts_now) for r in rows],
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "mode": self.config.mode,
            "server_time": int(ts_now),
        }
        if include_facets:
            out["facets"] = self.dataset_facets()
        return out

    def _load_dataset_body(
        self, pubkey: str, repo: str, selected: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        raw = selected.get("manifest_json") or self.store.catalog_get_manifest_json(
            pubkey, repo, str(selected["revision"]), asset_type="dataset"
        )
        return json.loads(raw) if raw else None

    def get_dataset(
        self, pubkey: str, name: str, *, rev: str | None = None
    ) -> dict[str, Any] | None:
        ts_now = float(self._clock())
        repo = f"{DATASET_REPO_PREFIX}{name}"
        sel = self._select_revision_row(
            pubkey, repo, rev=rev, allow_main_fallback=False, asset_type="dataset"
        )
        if sel is None:
            return None
        selected, revs, refs_map, tags_map, main_target, _, _ = sel
        body = self._load_dataset_body(pubkey, repo, selected)
        if body is None:
            return None
        npub, revision = safe_npub(pubkey), str(selected["revision"])
        btih, btmh = str(selected["btih"]), str(selected["btmh"] or "")
        files = [
            {
                "path": str(f["path"]),
                "size": int(f["size"]),
                "role": str(f.get("role", "")),
                "sha256": str(f.get("sha256", "")),
                "pieces_root": str(f["pieces_root"])
                if isinstance(f.get("pieces_root"), str) and _HEX64_RE.match(f["pieces_root"])
                else "",
            }
            for f in (body.get("files") or [])
        ]
        ds_meta = body.get("dataset") if isinstance(body.get("dataset"), dict) else {}
        sk = ds_meta.get("skipped") if isinstance(ds_meta.get("skipped"), dict) else {}
        ext = body.get("ext") if isinstance(body.get("ext"), dict) else {}
        trackers = sanitize_trackers(body.get("trackers"))
        base_row = {
            **selected,
            "total_bytes": sum(f["size"] for f in files),
            "file_count": len(files),
            "latest_created_at": int(selected["created_at"]),
            "role": str(primary_torrent_entry(body).get("role", "own")),
        }
        if ss := self.store.get_swarm_stats(btih):
            base_row.update(
                {
                    f"ss_{k}": ss.get(k)
                    for k in (
                        "seeders",
                        "leechers",
                        "completed",
                        "checked_at",
                        "last_ok_at",
                        "trackers_ok",
                        "trackers_total",
                    )
                }
            )
        detail = self._project_dataset_row(base_row, now=ts_now)
        encoded_name = "/".join(quote(s, safe="") for s in detail["name"].split("/"))
        torrent_url = (
            f"/api/v1/datasets/{quote(npub, safe='')}/{encoded_name}/release.torrent?rev={quote(revision, safe='')}"
            if self.dataset_torrent_allowed(base_row, body=body)
            else None
        )
        detail.update(
            {
                "btih": btih,
                "btmh": btmh,
                "files": files,
                "files_not_included": {
                    "files": max(0, int(sk.get("files") or 0)),
                    "bytes": max(0, int(sk.get("bytes") or 0)),
                },
                "magnet": build_magnet_uri(btih, btmh, repo, trackers),
                "torrent_url": torrent_url,
                "pull_command": f"{APP_NAME} pull {shlex.quote(f'{npub}/{repo}')} --revision {shlex.quote(revision)}",
                "load_snippet": dataset_load_snippet(files),
                "revisions": [
                    {
                        "revision": str(r["revision"]),
                        "created_at": int(r["created_at"]),
                        "torrent_checked": bool(r["verified"]),
                        "is_main": bool(main_target and str(r["revision"]) == main_target),
                    }
                    for r in revs
                ],
                "refs": refs_map,
                "tags": tags_map,
                "trackers": trackers,
                "summary": scrub_text(
                    ext.get("summary") or ext.get("description") or "", max_len=500
                ),
                "mode": self.config.mode,
                "server_time": int(ts_now),
            }
        )
        return detail

    def get_dataset_torrent(
        self, pubkey: str, name: str, *, rev: str | None = None
    ) -> tuple[bytes, str, str] | None:
        """Return (verified_verbatim_torrent_bytes, safe_filename, sha256) iff dataset_torrent_allowed."""
        repo = f"{DATASET_REPO_PREFIX}{name}"
        sel = self._select_revision_row(
            pubkey, repo, rev=rev, allow_main_fallback=False, asset_type="dataset"
        )
        if sel is None or (body := self._load_dataset_body(pubkey, repo, sel[0])) is None:
            return None
        selected = sel[0]
        if not self.dataset_torrent_allowed(selected, body=body):
            return None
        role = str(primary_torrent_entry(body).get("role", "own"))
        raw = self._extract_verified_torrent(
            body, btih=str(selected["btih"]), btmh=str(selected["btmh"]), role=role
        )
        if raw is None:
            return None
        return (
            raw,
            safe_torrent_filename(repo, str(selected["revision"])),
            str(body["torrent_file"]["sha256"]).lower(),
        )

    def get_dataset_og_meta(self, pubkey: str, name: str, *, rev: str) -> dict[str, Any] | None:
        if not _HEX40_RE.match(rev):
            return None
        repo = f"{DATASET_REPO_PREFIX}{name}"
        selected = self.store.catalog_get_repo_manifest_row(pubkey, repo, rev, asset_type="dataset")
        if selected is None or int(selected.get("visible") or 0) != 1:
            return None
        raw_rows = selected.get("dataset_rows")
        return {
            "asset_type": "dataset",
            "npub": safe_npub(pubkey),
            "name": strip_dataset_prefix(repo),
            "repo": repo,
            "revision": rev,
            "format": str(selected.get("dataset_format") or ""),
            "rows_declared": scrub_text(raw_rows, max_len=64) or None
            if isinstance(raw_rows, str) and raw_rows
            else None,
            "license": scrub_text(selected.get("license") or "", max_len=128)
            or UNSPECIFIED_LICENSE,
            "file_count": int(selected.get("file_count") or 0),
            "total_bytes": int(selected["total_bytes"])
            if selected.get("total_bytes") is not None
            else 0,
            "publisher": self._dataset_publisher_badge(pubkey),
        }

    def list_bounties(
        self,
        *,
        status: str = "",
        asset: str = "",
        sponsor_pubkey: str = "",
        sponsor_address: str = "",
        q: str = "",
        limit: int = 24,
        offset: int = 0,
    ) -> dict[str, Any]:
        eff_lim, eff_off = max(1, min(int(limit), 100)), max(0, min(int(offset), 10_000))
        ql, al = q.lower().strip(), asset.lower().strip()
        sa_norm = sponsor_address.strip().lower()
        filtered, act_b, set_b = [], {}, {}
        for b in self._all_bounties(pubkey=sponsor_pubkey):
            if (status and b["status"] != status) or (al and b["chain_asset"].lower() != al):
                continue
            if sa_norm:
                esc_b = b.get("escrow")
                if not isinstance(esc_b, dict) or (
                    str(esc_b.get("sponsor_address") or "").lower() != sa_norm
                ):
                    continue
            if ql and not any(
                ql in str(b[k]).lower()
                for k in ("bounty_id", "repo", "btmh", "chain_asset", "sponsor_npub")
            ):
                continue
            filtered.append(b)
            ca = b["chain_asset"]
            if b["status"] in ("active", "full"):
                act_b[ca] = act_b.get(ca, Decimal(0)) + Decimal(b["budget"])
            if (
                self.config.mode == "demo"
                and (sa := Decimal(b["settlements_summary"]["total_amount"])) > 0
            ):
                set_b[ca] = set_b.get(ca, Decimal(0)) + sa
        return {
            "items": filtered[eff_off : eff_off + eff_lim],
            "total": len(filtered),
            "limit": eff_lim,
            "offset": eff_off,
            "mode": self.config.mode,
            "totals_by_asset": {
                "active_budgets": {k: format_decimal(v) for k, v in sorted(act_b.items())},
                "settled_totals": {k: format_decimal(v) for k, v in sorted(set_b.items())},
            },
        }

    def list_seeder_claims(self, seeder_address: str) -> dict[str, Any]:
        seeder = normalize_evm_address(seeder_address, require_checksum_if_mixed=True)
        if self.config.mode == "demo":
            return {
                "mode": "demo",
                "seeder_address": seeder,
                "items": [],
                "total": 0,
                "limit": 100,
                "expired_count": 0,
                "synced_at": None,
                "vouchers_syncing": False,
            }
        ts_now = self._now_int()
        synced_at = int(self.last_sync_at) if self.last_sync_at is not None else None
        vouchers_syncing = bool(self.config.relays) and (
            _VOUCHER_STREAM_KEY not in self._primary_head_seen
            or _VOUCHER_STREAM_KEY in self._backfill_until
        )
        rows = self.store.list_escrow_vouchers_by_seeder(seeder)
        by_bid: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            bid = str(row.get("bounty_id") or "")
            if bid:
                by_bid.setdefault(bid, []).append(row)
        items: list[dict[str, Any]] = []
        expired_count = 0
        snap = self._get_bounty_snapshot() if by_bid else None
        for bid, v_rows in by_bid.items():
            assert snap is not None
            snap_item = snap.by_id.get(bid)
            if snap_item is None:
                continue
            oev = self.store.catalog_get_bounty_offer(bid)
            offer = _parse_stored_offer(oev) if oev is not None else None
            esc_st = get_offer_settlement(offer) if offer is not None else None
            if oev is None or offer is None or esc_st is None:
                continue
            chain_id = int(esc_st["chain_id"])
            contract = str(esc_st["contract"])
            bid32 = str(esc_st["bounty_id_bytes32"])
            if (
                chain_id not in MAINNET_ESCROW_CHAIN_IDS
                or contract.lower() != SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
            ):
                continue
            chain_spec = get_chain_spec(chain_id)
            tok_spec = resolve_token_by_address(chain_id, str(esc_st["token"]))
            if chain_spec is None or tok_spec is None:
                continue
            matching = [
                r
                for r in v_rows
                if int(r["chain_id"]) == chain_id
                and str(r["contract"]).lower() == contract.lower()
                and str(r["bounty_id_bytes32"]).lower() == bid32.lower()
            ]
            auth_vs = [
                str(v["address"])
                for v in (esc_st.get("verifiers") or ())
                if isinstance(v, dict) and isinstance(v.get("address"), str)
            ]
            threshold = int(esc_st["threshold"])
            ms = select_claimable_milestone(
                matching, authorized_verifiers=auth_vs, threshold=threshold
            )
            if ms is None:
                continue
            claim_deadline = int(esc_st["claim_deadline"])
            if ts_now > claim_deadline:
                expired_count += 1
                continue
            cum_int = int(ms["cumulative_amount"])
            esc_proj = snap_item.get("escrow") if isinstance(snap_item.get("escrow"), dict) else {}
            items.append(
                {
                    "bounty_id": bid,
                    "bounty_id_bytes32": bid32,
                    "repo": snap_item["repo"],
                    "model_npub": snap_item["model_npub"],
                    "status": snap_item["status"],
                    "claim_deadline": claim_deadline,
                    "chain_id": chain_id,
                    "chain_name": chain_spec.name,
                    "chain_short_name": chain_spec.short_name,
                    "explorer_url": (chain_spec.explorer_url or "").rstrip("/"),
                    "contract": normalize_evm_address(contract, require_checksum_if_mixed=False),
                    "token": tok_spec.address,
                    "token_symbol": tok_spec.symbol,
                    "token_decimals": tok_spec.decimals,
                    "threshold": threshold,
                    "verifier_count": len(auth_vs),
                    "public_verifier": bool(esc_proj.get("public_verifier", False)),
                    "milestone": {
                        "cumulative_atomic": str(cum_int),
                        "cumulative": format_atomic_amount(cum_int, tok_spec.decimals),
                        "through_epoch": int(ms["through_epoch"]),
                        "verifiers": list(ms["verifiers"]),
                        "signatures": list(ms["signatures"]),
                    },
                    "calldata": "0x" + encode_claim(bid32, seeder, cum_int, ms["signatures"]).hex(),
                }
            )
        items.sort(key=lambda it: (int(it["claim_deadline"]), str(it["bounty_id"])))
        total = len(items)
        return {
            "mode": self.config.mode,
            "seeder_address": seeder,
            "items": items[:100],
            "total": total,
            "limit": 100,
            "expired_count": expired_count,
            "synced_at": synced_at,
            "vouchers_syncing": vouchers_syncing,
        }

    def get_bounty_detail(self, bounty_id: str) -> dict[str, Any] | None:
        if not isinstance(bounty_id, str) or not _BOUNTY_ID_RE.match(bounty_id):
            return None
        ts_now = self._now_int()
        cache_key = (self._ingest_gen, self.store.catalog_cache_fingerprint())
        if self._bounty_detail_cache_key != cache_key:
            self._bounty_detail_cache.clear()
            self._bounty_detail_cache_key = cache_key
        cached = self._bounty_detail_cache.get(bounty_id)
        if cached is not None and ts_now < cached[0]:
            return copy.deepcopy(cached[1])
        oev = self.store.catalog_get_bounty_offer(bounty_id)
        if oev is None:
            return None
        rev_edges_d: list[int] = []
        proj = self._project_bounty(
            oev, include_details=True, now=ts_now, revoked_edges_out=rev_edges_d
        )
        if proj is None:
            return None
        item = proj[0]
        next_exp = ts_now + _BOUNTY_CACHE_TTL_S
        time_edges = [item["start_at"], item["end_at"], *rev_edges_d]
        if isinstance(esc_d := item.get("escrow"), dict) and isinstance(
            esc_d.get("claim_deadline"), int
        ):
            cd = int(esc_d["claim_deadline"])
            time_edges.extend((cd, cd + 1))
        for t_edge in time_edges:
            if ts_now < t_edge < next_exp:
                next_exp = t_edge
        if len(self._bounty_detail_cache) >= MAX_DETAIL_CACHE_ENTRIES:
            self._bounty_detail_cache.pop(next(iter(self._bounty_detail_cache)), None)
        self._bounty_detail_cache[bounty_id] = (next_exp, copy.deepcopy(item))
        return item

    def get_publisher(
        self, pubkey: str, *, limit: int = 24, offset: int = 0
    ) -> dict[str, Any] | None:
        if not self.store.catalog_has_publisher(
            pubkey,
            escrow_only=self.config.mode != "demo",
            allow_loopback=self.config.allow_loopback,
            exclude_offer_event_ids=self._dataset_offer_event_ids,
        ):
            return None
        m_res = self.list_models(
            publisher_pubkey=pubkey, include_small=True, limit=limit, offset=offset
        )
        d_res = self.list_datasets(publisher_pubkey=pubkey, limit=limit, offset=offset)
        _, ver_total = self.store.catalog_list_models(pubkey=pubkey, verified=True, limit=1)
        all_b = self._all_bounties(pubkey=pubkey)
        eff_lim, eff_off = max(1, min(int(limit), 100)), max(0, min(int(offset), 10_000))
        featured = pubkey in self._featured_pubkeys
        identity = publisher_identity(
            pubkey, featured=featured, verified_domain=self.verified_claim_for(pubkey)
        )
        return {
            "pubkey": pubkey,
            "npub": safe_npub(pubkey),
            "featured": featured,
            "verified_creator": self._verified_creators.get(pubkey),
            "identity": identity,
            "identity_note": identity["note"],
            "model_count": m_res["total"],
            "verified_model_count": ver_total,
            "dataset_count": d_res["total"],
            "bounty_count": len(all_b),
            "active_bounty_count": sum(1 for b in all_b if b["status"] in ("active", "full")),
            "models": m_res["items"],
            "datasets": d_res["items"],
            "bounties": all_b[eff_off : eff_off + eff_lim],
            "limit": eff_lim,
            "offset": eff_off,
            "mode": self.config.mode,
            "server_time": m_res["server_time"],
        }
