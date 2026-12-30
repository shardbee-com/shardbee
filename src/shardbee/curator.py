"""Shared Kind 33012 curator/crawler control-document codec, policy merger, SQLite cache & RMW (M10 D1/D2/D3/D8).

Strictly libtorrent-free so catalog, crawler, seedbox, and CLI can all share identical
verification, canonical JCS encoding, multi-curator merge semantics, and fail-closed
primary-relay read-modify-write logic.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sqlite3
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.constants import (
    CRAWLER_STATUS_D,
    CRAWLER_STATUS_SCHEMA,
    CURATOR_ALLOWED_D_TAGS,
    CURATOR_DOC_MAX_EVENT_BYTES,
    CURATOR_HF_IMPORTS_D,
    CURATOR_HF_IMPORTS_SCHEMA,
    CURATOR_MAX_FUTURE_SKEW_S,
    CURATOR_REVIEW_D,
    CURATOR_REVIEW_SCHEMA,
    CURATOR_TRUST_D,
    CURATOR_TRUST_SCHEMA,
    KIND_CURATOR_DOC,
    NOSTR_CONTROL_TAG,
    PRIMARY_NOSTR_RELAY,
    get_paths,
)
from shardbee.dataset_policy import is_dataset_repo
from shardbee.manifest import (
    ManifestError,
    _parse_canonical_json,
    jcs_canonicalize,
    serialized_event_bytes,
)
from shardbee.nostr.event import Event, select_winning_event, sign_event, verify_event
from shardbee.nostr.keys import KeyPair, decode_nip19, encode_npub
from shardbee.nostr.relay import RelayPool

_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_HEX40_ANY_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
_HEX64_ANY_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_HF_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+\Z")
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_REV_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}\Z")
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
_GGUF_SPLIT_RE = re.compile(r"\A(?P<base>.+)-(?P<i>\d{5})-of-(?P<m>\d{5})\Z", re.IGNORECASE)
_GGUF_SPLIT_MALFORMED_RE = re.compile(
    r"(?:\A|-)(?:\d+-of-\d+|\d{5}-of-[^/-]+|[^/-]+-of-\d{5})\Z", re.IGNORECASE
)
_PATTERN_CHARS = frozenset("*?[]{}")
_UNICODE_LINE_SEPS = frozenset("\u0085\u2028\u2029")
_MAX_SAFE_INT = (1 << 53) - 1
JCS_MAX_INT = _MAX_SAFE_INT

MAX_TRUST_LIST_ENTRIES = 256
MAX_CREATOR_LABEL_LEN = 48
MAX_REVIEW_DECISIONS = 180
MAX_HF_IMPORT_REQUESTS = 20
MAX_HF_INCLUDE_PATHS = 128
MAX_HF_INCLUDE_PATHS_JSON_BYTES = 8192
MAX_HF_FILES_FROM_BYTES = 64 * 1024
MAX_STATUS_REVIEW_ITEMS = 60
MAX_STATUS_SAMPLE_FILES = 5
MAX_STATUS_DECISIONS = 50
MAX_STATUS_HF_JOBS = 50
MAX_REPO_LEN = 160
MAX_REASON_LEN = 240
MAX_LICENSE_LEN = 64
MAX_SOURCE_LEN = 64
MAX_SOURCE_URL_LEN = 300
MAX_HF_SIZE_GB = 10_000

CURATOR_SLOT_SCHEMAS: dict[str, str] = {
    CURATOR_TRUST_D: CURATOR_TRUST_SCHEMA,
    CURATOR_REVIEW_D: CURATOR_REVIEW_SCHEMA,
    CURATOR_HF_IMPORTS_D: CURATOR_HF_IMPORTS_SCHEMA,
    CRAWLER_STATUS_D: CRAWLER_STATUS_SCHEMA,
}

VALID_REVIEW_ACTIONS: frozenset[str] = frozenset({"approve", "reject"})
VALID_DECISION_STATUSES: frozenset[str] = frozenset(
    {"pending_ack", "published", "rejected", "conflict", "stale_candidate", "failed"}
)
TERMINAL_DECISION_STATUSES: frozenset[str] = frozenset(
    {"published", "rejected", "conflict", "stale_candidate", "failed"}
)
VALID_HF_JOB_STATES: frozenset[str] = frozenset(
    {"queued", "streaming", "pending_ack", "published", "skipped", "failed", "deferred_budget"}
)

CURATOR_EVENTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS curator_events (
    pubkey TEXT NOT NULL,
    d_tag TEXT NOT NULL,
    event_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    event_json TEXT NOT NULL,
    body_json TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (pubkey, d_tag)
);
CREATE INDEX IF NOT EXISTS idx_curator_events_d_tag ON curator_events(d_tag, created_at DESC);
"""


class CuratorError(ValueError):
    """Raised when a Kind 33012 document fails schema, signature, size, or policy validation."""


class CuratorRMWError(CuratorError):
    """Raised when fail-closed primary-relay read-modify-write cannot proceed safely."""


class CuratorInitRequiredError(CuratorRMWError):
    """Raised when a curator document does not exist yet on the primary relay and --init was not passed."""


@dataclass(frozen=True)
class CuratorTrustPolicy:
    """Effective merged trust policy combining static CLI flags and dynamic Kind 33012 trust docs."""

    verified_creators: dict[str, str]
    trusted_crawlers: frozenset[str]
    featured_publishers: frozenset[str]
    ignored_publishers: frozenset[str]
    seedbox_publishers: frozenset[str]
    seedbox_pins: frozenset[str]


@dataclass(frozen=True)
class CuratorPublishResult:
    """Result of a fail-closed primary-relay read-modify-write curator update."""

    d_tag: str
    event: Event
    body: dict[str, Any]
    previous_event: Event | None
    ack_results: dict[str, tuple[bool, str]]
    readback_verified: bool
    dry_run: bool


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= _MAX_SAFE_INT


def _has_ctrl(s: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _contains_openface(s: str) -> bool:
    return "openface.co" in s.lower()


def parse_pubkey_hex(raw: str) -> str:
    """Parse an npub1... or 64-char hex pubkey into lowercase 64-hex."""
    if not isinstance(raw, str):
        raise CuratorError(f"pubkey must be a string, got {type(raw).__name__}")
    s = raw.strip()
    if not s:
        raise CuratorError("empty pubkey")
    if s.lower().startswith("npub1"):
        try:
            hrp, hex_pk = decode_nip19(s)
        except ValueError as exc:
            raise CuratorError(f"invalid npub {raw!r}: {exc}") from exc
        if hrp != "npub" or not _HEX64_RE.match(hex_pk):
            raise CuratorError(f"invalid npub {raw!r}")
        return hex_pk
    low = s.lower()
    if _HEX64_RE.match(low):
        return low
    raise CuratorError(f"invalid pubkey or npub: {raw!r}")


def add_trusted_crawler_arg(parser: Any) -> None:
    """Attach repeatable --trusted-crawler <npub|hex> flag (empty by default)."""
    parser.add_argument(
        "--trusted-crawler",
        action="append",
        default=argparse.SUPPRESS,
        metavar="NPUB_OR_HEX",
        help="Trusted crawler npub or 64-hex pubkey for dataset eligibility (repeatable)",
    )


def parse_trusted_crawlers(values: Iterable[str] | None) -> frozenset[str]:
    """Parse repeatable --trusted-crawler values into canonical lowercase 64-hex pubkeys."""
    if not values:
        return frozenset()
    return frozenset(
        parse_pubkey_hex(raw) for raw in values if isinstance(raw, str) and raw.strip()
    )


def format_npub_short(pubkey_hex: str) -> str:
    """Render lowercase 64-hex pubkey as npub1... (falling back to hex on invalid input)."""
    try:
        return encode_npub(pubkey_hex)
    except ValueError:
        return pubkey_hex


def validate_creator_label(label: Any) -> str:
    if not isinstance(label, str):
        raise CuratorError("creator label must be a string")
    cleaned = label.strip()
    if not cleaned or len(cleaned) > MAX_CREATOR_LABEL_LEN or _has_ctrl(cleaned):
        raise CuratorError(
            f"creator label must be 1..{MAX_CREATOR_LABEL_LEN} printable chars: {label!r}"
        )
    if _contains_openface(cleaned):
        raise CuratorError("creator label must not reference openface.co")
    return cleaned


def validate_curator_repo(repo: Any, *, require_org_model: bool = False) -> str:
    if not isinstance(repo, str):
        raise CuratorError("repo must be a string")
    cleaned = repo.strip()
    if not cleaned or len(cleaned) > MAX_REPO_LEN or _contains_openface(cleaned):
        raise CuratorError(f"invalid repo name: {repo!r}")
    try:
        parts = safety.validate_rel_path(cleaned)
    except safety.SafetyError as exc:
        raise CuratorError(f"unsafe repo path {repo!r}: {exc}") from exc
    if require_org_model:
        if len(parts) == 2 and parts[0] != "datasets" and all(_HF_SEG_RE.match(s) for s in parts):
            return cleaned
        if (
            len(parts) == 3
            and parts[0] == "datasets"
            and all(_HF_SEG_RE.match(s) for s in parts[1:])
        ):
            return cleaned
        raise CuratorError(f"HF repo must be <org>/<model> or datasets/<org>/<name>: {repo!r}")
    return cleaned


def validate_seedbox_pin(pin: Any) -> str:
    if not isinstance(pin, str):
        raise CuratorError("seedbox pin must be a string")
    cleaned = pin.strip()
    if not cleaned or _has_ctrl(cleaned) or _contains_openface(cleaned):
        raise CuratorError(f"invalid seedbox pin: {pin!r}")
    if _HEX40_ANY_RE.match(cleaned) or _HEX64_ANY_RE.match(cleaned):
        return cleaned.lower()
    return validate_curator_repo(cleaned, require_org_model=False)


def validate_hf_revision(rev: Any) -> str:
    if not isinstance(rev, str):
        raise CuratorError("revision must be a string")
    cleaned = rev.strip()
    if (
        not cleaned
        or not _REV_RE.match(cleaned)
        or ".." in cleaned
        or "//" in cleaned
        or cleaned.startswith(("/", "."))
        or cleaned.endswith(("/", "."))
        or _contains_openface(cleaned)
    ):
        raise CuratorError(f"invalid HF revision: {rev!r}")
    if _HEX40_ANY_RE.match(cleaned):
        return cleaned.lower()
    return cleaned


def _validate_hex64(val: Any, field: str) -> str:
    if not isinstance(val, str) or not _HEX64_RE.match(val):
        raise CuratorError(f"{field} must be 64 lowercase hex chars, got {val!r}")
    return val


def _validate_hex40(val: Any, field: str) -> str:
    if not isinstance(val, str) or not _HEX40_RE.match(val):
        raise CuratorError(f"{field} must be 40 lowercase hex chars, got {val!r}")
    return val


def _validate_pubkey_list(raw: Any, field: str, *, normalize: bool = False) -> list[str]:
    if not isinstance(raw, list):
        raise CuratorError(f"{field} must be a list")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        pk = parse_pubkey_hex(item) if normalize else _validate_hex64(item, f"{field}[]")
        if pk not in seen:
            seen.add(pk)
            out.append(pk)
    if len(out) > MAX_TRUST_LIST_ENTRIES:
        raise CuratorError(f"{field} exceeds {MAX_TRUST_LIST_ENTRIES} entries")
    if normalize:
        out.sort()
    elif len(out) != len(raw):
        raise CuratorError(f"{field} contains duplicate pubkeys")
    return out


def _validate_str_field(
    val: Any,
    field: str,
    *,
    max_len: int,
    allow_empty: bool = False,
    forbid_openface: bool = True,
) -> str:
    if not isinstance(val, str):
        raise CuratorError(f"{field} must be a string")
    if _has_ctrl(val):
        raise CuratorError(f"{field} contains disallowed control characters")
    if not allow_empty and not val.strip():
        raise CuratorError(f"{field} must be non-empty")
    if len(val) > max_len:
        raise CuratorError(f"{field} exceeds {max_len} chars")
    if forbid_openface and _contains_openface(val):
        raise CuratorError(f"{field} must not reference openface.co")
    return val


def _scrub_status_str(val: str, max_len: int) -> str:
    cleaned = "".join(" " if (ord(c) < 0x20 or ord(c) == 0x7F) else c for c in str(val)).strip()
    if _contains_openface(cleaned):
        cleaned = re.sub(r"(?i)openface\.co", "[redacted]", cleaned)
    return cleaned[:max_len]


def empty_curator_body(d_tag: str) -> dict[str, Any]:
    """Return a valid empty canonical body for one of the 4 allowed Kind 33012 slots."""
    if d_tag == CURATOR_TRUST_D:
        return {
            "schema": CURATOR_TRUST_SCHEMA,
            "verified_creators": {},
            "trusted_crawlers": [],
            "featured_publishers": [],
            "ignored_publishers": [],
            "seedbox_publishers": [],
            "seedbox_pins": [],
        }
    if d_tag == CURATOR_REVIEW_D:
        return {
            "schema": CURATOR_REVIEW_SCHEMA,
            "decisions": [],
        }
    if d_tag == CURATOR_HF_IMPORTS_D:
        return {
            "schema": CURATOR_HF_IMPORTS_SCHEMA,
            "requests": [],
        }
    if d_tag == CRAWLER_STATUS_D:
        return {
            "schema": CRAWLER_STATUS_SCHEMA,
            "updated_at": 0,
            "review": {"pending_total": 0, "items": []},
            "decisions": [],
            "hf_jobs": [],
            "hf_budget": {"day": "1970-01-01", "used_bytes": 0, "limit_bytes": 0},
        }
    raise CuratorError(f"unsupported curator slot: {d_tag!r}")


def _validate_trust_body(body: dict[str, Any], *, normalize: bool = False) -> dict[str, Any]:
    allowed_keys = {
        "schema",
        "verified_creators",
        "trusted_crawlers",
        "featured_publishers",
        "ignored_publishers",
        "seedbox_publishers",
        "seedbox_pins",
    }
    extra = set(body) - allowed_keys
    if extra:
        raise CuratorError(f"unexpected keys in trust doc: {sorted(extra)}")
    if body.get("schema") != CURATOR_TRUST_SCHEMA:
        raise CuratorError(f"expected schema {CURATOR_TRUST_SCHEMA!r}")

    raw_vc = body.get("verified_creators")
    if not isinstance(raw_vc, dict):
        raise CuratorError("verified_creators must be a JSON object")
    if len(raw_vc) > MAX_TRUST_LIST_ENTRIES:
        raise CuratorError(f"verified_creators exceeds {MAX_TRUST_LIST_ENTRIES} entries")
    vc_out: dict[str, str] = {}
    for k, v in raw_vc.items():
        pk = parse_pubkey_hex(k) if normalize else _validate_hex64(k, "verified_creators key")
        lbl = validate_creator_label(v)
        if not normalize and v != lbl:
            raise CuratorError(f"verified_creators label for {pk} has unstripped whitespace")
        vc_out[pk] = lbl
    if len(vc_out) > MAX_TRUST_LIST_ENTRIES:
        raise CuratorError(f"verified_creators exceeds {MAX_TRUST_LIST_ENTRIES} entries")

    raw_pins = body.get("seedbox_pins")
    if not isinstance(raw_pins, list):
        raise CuratorError("seedbox_pins must be a list")
    pins_out: list[str] = []
    seen_pins: set[str] = set()
    for p in raw_pins:
        norm_p = validate_seedbox_pin(p)
        if not normalize and p != norm_p:
            raise CuratorError(f"non-normalized seedbox_pins entry: {p!r}")
        pin_key = norm_p.lower()
        if pin_key not in seen_pins:
            seen_pins.add(pin_key)
            pins_out.append(norm_p)
    if len(pins_out) > MAX_TRUST_LIST_ENTRIES:
        raise CuratorError(f"seedbox_pins exceeds {MAX_TRUST_LIST_ENTRIES} entries")
    if normalize:
        pins_out.sort()
    elif len(pins_out) != len(raw_pins):
        raise CuratorError("seedbox_pins contains duplicate entries")

    return {
        "schema": CURATOR_TRUST_SCHEMA,
        "verified_creators": {k: vc_out[k] for k in sorted(vc_out)},
        "trusted_crawlers": _validate_pubkey_list(
            body.get("trusted_crawlers"), "trusted_crawlers", normalize=normalize
        ),
        "featured_publishers": _validate_pubkey_list(
            body.get("featured_publishers"), "featured_publishers", normalize=normalize
        ),
        "ignored_publishers": _validate_pubkey_list(
            body.get("ignored_publishers"), "ignored_publishers", normalize=normalize
        ),
        "seedbox_publishers": _validate_pubkey_list(
            body.get("seedbox_publishers"), "seedbox_publishers", normalize=normalize
        ),
        "seedbox_pins": pins_out,
    }


def _validate_review_decision(entry: Any, *, normalize: bool = False) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise CuratorError("review decision must be an object")
    allowed = {
        "crawler",
        "btih",
        "candidate_sha256",
        "action",
        "license",
        "repo",
        "reason",
        "decided_at",
    }
    extra = set(entry) - allowed
    if extra:
        raise CuratorError(f"unexpected keys in review decision: {sorted(extra)}")
    crawler = (
        parse_pubkey_hex(entry.get("crawler", ""))
        if normalize
        else _validate_hex64(entry.get("crawler"), "crawler")
    )
    raw_btih = entry.get("btih")
    if normalize and isinstance(raw_btih, str):
        raw_btih = raw_btih.strip().lower()
    btih = _validate_hex40(raw_btih, "btih")
    raw_csha = entry.get("candidate_sha256")
    if normalize and isinstance(raw_csha, str):
        raw_csha = raw_csha.strip().lower()
    candidate_sha256 = _validate_hex64(raw_csha, "candidate_sha256")
    action = entry.get("action")
    if not isinstance(action, str) or action not in VALID_REVIEW_ACTIONS:
        raise CuratorError(f"invalid review action: {action!r}")
    decided_at = entry.get("decided_at")
    if not _is_nonneg_int(decided_at):
        raise CuratorError(f"invalid decided_at: {decided_at!r}")

    out: dict[str, Any] = {
        "crawler": crawler,
        "btih": btih,
        "candidate_sha256": candidate_sha256,
        "action": action,
        "decided_at": int(decided_at),
    }
    if "license" in entry:
        if entry["license"] is None:
            if not normalize:
                raise CuratorError("license must be omitted rather than null")
        else:
            lic = _validate_str_field(
                entry["license"].strip()
                if normalize and isinstance(entry["license"], str)
                else entry["license"],
                "license",
                max_len=MAX_LICENSE_LEN,
            )
            out["license"] = lic
    if "repo" in entry:
        if entry["repo"] is None:
            if not normalize:
                raise CuratorError("repo must be omitted rather than null")
        else:
            norm_repo = validate_curator_repo(entry["repo"], require_org_model=False)
            if not normalize and entry["repo"] != norm_repo:
                raise CuratorError(f"non-normalized repo in review decision: {entry['repo']!r}")
            out["repo"] = norm_repo
    if "reason" in entry:
        if entry["reason"] is None:
            if not normalize:
                raise CuratorError("reason must be omitted rather than null")
        else:
            raw_reason = entry["reason"]
            if normalize and isinstance(raw_reason, str):
                raw_reason = raw_reason.strip()
                if not raw_reason:
                    raw_reason = None
            if raw_reason is not None:
                out["reason"] = _validate_str_field(
                    raw_reason, "reason", max_len=MAX_REASON_LEN, allow_empty=False
                )
    return out


def _validate_review_body(body: dict[str, Any], *, normalize: bool = False) -> dict[str, Any]:
    extra = set(body) - {"schema", "decisions"}
    if extra:
        raise CuratorError(f"unexpected keys in review doc: {sorted(extra)}")
    if body.get("schema") != CURATOR_REVIEW_SCHEMA:
        raise CuratorError(f"expected schema {CURATOR_REVIEW_SCHEMA!r}")
    raw_decs = body.get("decisions")
    if not isinstance(raw_decs, list):
        raise CuratorError("decisions must be a list")
    if len(raw_decs) > MAX_REVIEW_DECISIONS:
        raise CuratorError(f"decisions exceeds {MAX_REVIEW_DECISIONS} entries")
    out = [_validate_review_decision(item, normalize=normalize) for item in raw_decs]
    return {"schema": CURATOR_REVIEW_SCHEMA, "decisions": out}


def parse_gguf_split_path(rel_path: str) -> tuple[tuple[str, str], int, int] | None:
    """Parse a numbered GGUF split path `.../stem-NNNNN-of-MMMMM.gguf` strictly (1-based)."""
    parts = rel_path.split("/")
    name = parts[-1]
    if not name.lower().endswith(".gguf"):
        return None
    stem = name[:-5]
    m = _GGUF_SPLIT_RE.match(stem)
    if m is None:
        if _GGUF_SPLIT_MALFORMED_RE.search(stem):
            raise CuratorError(f"malformed GGUF split numbering: {rel_path!r}")
        return None
    base, idx, total = m.group("base"), int(m.group("i")), int(m.group("m"))
    if not base.strip() or total < 1 or idx < 1 or idx > total:
        raise CuratorError(f"invalid GGUF split numbering ({idx}-of-{total}): {rel_path!r}")
    return ("/".join(parts[:-1]).casefold(), base.casefold()), idx, total


def validate_hf_include_paths(raw: Any, *, normalize: bool = False) -> list[str]:
    """Strictly validate exact relative paths for selective GGUF HF imports."""
    if not isinstance(raw, list) or not (1 <= len(raw) <= MAX_HF_INCLUDE_PATHS):
        raise CuratorError(f"include_paths must be a list of 1..{MAX_HF_INCLUDE_PATHS} paths")
    out: list[str] = []
    for item in raw:
        if (
            not isinstance(item, str)
            or not item
            or item != item.strip()
            or _contains_openface(item)
            or safety.is_hidden_path(item)
            or any(c in _PATTERN_CHARS or c in _UNICODE_LINE_SEPS for c in item)
        ):
            raise CuratorError(f"invalid include_paths entry: {item!r}")
        try:
            safety.validate_rel_path(item)
            role = safety.classify_file_role(item)
        except safety.SafetyError as exc:
            raise CuratorError(f"disallowed include_paths entry {item!r}: {exc}") from exc
        if not ((role == "weights" and item.lower().endswith(".gguf")) or role in ("doc", "license")):
            raise CuratorError(
                f"selective import allows .gguf and safe document/notice paths only: {item!r}"
            )
        out.append(item)
    try:
        safety.validate_path_set(out)
    except safety.SafetyError as exc:
        raise CuratorError(f"colliding include_paths entries: {exc}") from exc

    has_model_gguf = False
    split_groups: dict[tuple[str, str], tuple[int, set[int]]] = {}
    for path in out:
        if not path.lower().endswith(".gguf"):
            continue
        if "mmproj" not in Path(path).stem.lower():
            has_model_gguf = True
        parsed = parse_gguf_split_path(path)
        if parsed is not None:
            gkey, idx, total = parsed
            prev_total, indices = split_groups.setdefault(gkey, (total, set()))
            if prev_total != total:
                raise CuratorError(f"mixed GGUF split totals ({prev_total} vs {total}) for {path!r}")
            if idx in indices:
                raise CuratorError(f"duplicate GGUF split part {idx} for {path!r}")
            indices.add(idx)
    if not has_model_gguf:
        raise CuratorError("selective import requires at least one non-projector .gguf file")
    for (_dir_k, base_k), (total, indices) in split_groups.items():
        if len(indices) != total or min(indices) != 1 or max(indices) != total:
            raise CuratorError(f"incomplete GGUF split set for {base_k!r} ({len(indices)}/{total})")

    if normalize:
        out.sort()
    elif out != sorted(out):
        raise CuratorError("include_paths must be in canonical sorted order")
    encoded = json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_HF_INCLUDE_PATHS_JSON_BYTES:
        raise CuratorError(f"include_paths exceeds {MAX_HF_INCLUDE_PATHS_JSON_BYTES} bytes")
    return out


def load_hf_include_paths_file(
    path: str | Path, *, repo: str | None = None, revision: str | None = None
) -> list[str]:
    """Read and validate a bounded local UTF-8 newline-delimited `--files-from` path list."""
    if repo is not None and is_dataset_repo(repo):
        raise CuratorError("--files-from is not supported for dataset imports")
    if revision is not None and not _HEX40_RE.match(revision):
        raise CuratorError("--files-from requires an immutable 40-hex commit revision")
    raw_path = str(path)
    file_path = Path(raw_path) if raw_path.strip() else None
    if file_path is None or not file_path.is_file():
        raise CuratorError(f"--files-from file not found: {raw_path!r}")
    with file_path.open("rb") as fh:
        raw = fh.read(MAX_HF_FILES_FROM_BYTES + 1)
    if len(raw) > MAX_HF_FILES_FROM_BYTES:
        raise CuratorError(f"--files-from exceeds {MAX_HF_FILES_FROM_BYTES} byte limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CuratorError(f"--files-from must be valid UTF-8: {exc}") from exc
    if text.startswith("\ufeff") or "\r" in text or any(c in _UNICODE_LINE_SEPS for c in text):
        raise CuratorError("--files-from must be plain UTF-8 with LF line endings")
    text = text.removesuffix("\n")
    if not text:
        raise CuratorError("--files-from file is empty")
    lines = text.split("\n")
    for idx, line in enumerate(lines, start=1):
        if not line or line != line.strip():
            raise CuratorError(f"--files-from line {idx} is empty or has surrounding whitespace")
    return validate_hf_include_paths(lines, normalize=True)


def decode_hf_job_selection(job: Mapping[str, Any]) -> tuple[int, tuple[str, ...] | None]:
    """Decode and validate persisted hf_jobs selection mode (0/1/2) and include_paths_json."""
    raw_mode = job.get("is_ondemand", 0)
    if isinstance(raw_mode, bool):
        mode = 1 if raw_mode else 0
    elif isinstance(raw_mode, int) and raw_mode in (0, 1, 2):
        mode = raw_mode
    else:
        raise CuratorError(f"invalid hf_jobs.is_ondemand value: {raw_mode!r}")
    raw_json = job.get("include_paths_json", "")
    if not isinstance(raw_json, str):
        raise CuratorError("invalid hf_jobs.include_paths_json type")
    if mode != 2:
        if raw_json != "":
            raise CuratorError("mismatched non-empty include_paths_json on non-selective job")
        return mode, None
    if not raw_json or len(raw_json.encode("utf-8")) > MAX_HF_INCLUDE_PATHS_JSON_BYTES:
        raise CuratorError("missing or oversized include_paths_json on selective job")
    try:
        parsed = json.loads(raw_json)
    except (ValueError, TypeError, RecursionError) as exc:
        raise CuratorError(f"malformed include_paths_json: {exc}") from exc
    paths = validate_hf_include_paths(parsed, normalize=False)
    if jcs_canonicalize(paths) != raw_json:
        raise CuratorError("non-canonical include_paths_json")
    repo = str(job.get("repo") or "")
    rev = str(job.get("revision") or "")
    if is_dataset_repo(repo) or not _HEX40_RE.match(rev):
        raise CuratorError("selective job requires non-dataset repo and 40-hex commit")
    return 2, tuple(paths)


def _validate_hf_import_request(entry: Any, *, normalize: bool = False) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise CuratorError("hf import request must be an object")
    allowed = {
        "crawler",
        "request_id",
        "repo",
        "revision",
        "requested_at",
        "max_size_gb",
        "include_paths",
    }
    extra = set(entry) - allowed
    if extra:
        raise CuratorError(f"unexpected keys in hf import request: {sorted(extra)}")
    crawler = (
        parse_pubkey_hex(entry.get("crawler", ""))
        if normalize
        else _validate_hex64(entry.get("crawler"), "crawler")
    )
    req_id = entry.get("request_id")
    if normalize and isinstance(req_id, str):
        req_id = req_id.strip()
    if not isinstance(req_id, str) or not _REQ_ID_RE.match(req_id):
        raise CuratorError(f"invalid request_id: {req_id!r}")
    norm_repo = validate_curator_repo(entry.get("repo"), require_org_model=True)
    if not normalize and entry.get("repo") != norm_repo:
        raise CuratorError(f"non-normalized repo: {entry.get('repo')!r}")
    norm_rev = validate_hf_revision(entry.get("revision"))
    if not normalize and entry.get("revision") != norm_rev:
        raise CuratorError(f"non-normalized revision: {entry.get('revision')!r}")
    requested_at = entry.get("requested_at")
    if not _is_nonneg_int(requested_at):
        raise CuratorError(f"invalid requested_at: {requested_at!r}")

    out: dict[str, Any] = {
        "crawler": crawler,
        "request_id": req_id,
        "repo": norm_repo,
        "revision": norm_rev,
        "requested_at": int(requested_at),
    }
    if "max_size_gb" in entry:
        if entry["max_size_gb"] is None:
            if not normalize:
                raise CuratorError("max_size_gb must be omitted rather than null")
        else:
            mgb = entry["max_size_gb"]
            if not _is_nonneg_int(mgb) or mgb < 1 or mgb > MAX_HF_SIZE_GB:
                raise CuratorError(f"max_size_gb must be 1..{MAX_HF_SIZE_GB}: {mgb!r}")
            out["max_size_gb"] = int(mgb)
    if "include_paths" in entry:
        if is_dataset_repo(norm_repo):
            raise CuratorError("include_paths is not supported for dataset import requests")
        if not _HEX40_RE.match(norm_rev):
            raise CuratorError("include_paths requires an immutable 40-hex commit revision")
        out["include_paths"] = validate_hf_include_paths(
            entry["include_paths"], normalize=normalize
        )
    return out


def _validate_hf_imports_body(body: dict[str, Any], *, normalize: bool = False) -> dict[str, Any]:
    extra = set(body) - {"schema", "requests"}
    if extra:
        raise CuratorError(f"unexpected keys in hf-imports doc: {sorted(extra)}")
    if body.get("schema") != CURATOR_HF_IMPORTS_SCHEMA:
        raise CuratorError(f"expected schema {CURATOR_HF_IMPORTS_SCHEMA!r}")
    raw_reqs = body.get("requests")
    if not isinstance(raw_reqs, list):
        raise CuratorError("requests must be a list")
    if len(raw_reqs) > MAX_HF_IMPORT_REQUESTS:
        raise CuratorError(f"requests exceeds {MAX_HF_IMPORT_REQUESTS} entries")
    seen_ids: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in raw_reqs:
        req = _validate_hf_import_request(item, normalize=normalize)
        if req["request_id"] in seen_ids:
            raise CuratorError(f"duplicate request_id: {req['request_id']!r}")
        seen_ids.add(req["request_id"])
        out.append(req)
    return {"schema": CURATOR_HF_IMPORTS_SCHEMA, "requests": out}


def _validate_crawler_status_body(body: dict[str, Any]) -> dict[str, Any]:
    allowed = {"schema", "updated_at", "review", "decisions", "hf_jobs", "hf_budget"}
    extra = set(body) - allowed
    if extra:
        raise CuratorError(f"unexpected keys in crawler status doc: {sorted(extra)}")
    if body.get("schema") != CRAWLER_STATUS_SCHEMA:
        raise CuratorError(f"expected schema {CRAWLER_STATUS_SCHEMA!r}")
    updated_at = body.get("updated_at")
    if not _is_nonneg_int(updated_at):
        raise CuratorError(f"invalid updated_at: {updated_at!r}")

    review = body.get("review")
    if not isinstance(review, dict) or set(review) != {"pending_total", "items"}:
        raise CuratorError("review must be {pending_total, items}")
    if not _is_nonneg_int(review["pending_total"]):
        raise CuratorError("review.pending_total must be a non-negative integer")
    items = review["items"]
    if not isinstance(items, list) or len(items) > MAX_STATUS_REVIEW_ITEMS:
        raise CuratorError(f"review.items must be a list of <= {MAX_STATUS_REVIEW_ITEMS} items")
    clean_items: list[dict[str, Any]] = []
    req_item_keys = {
        "btih",
        "candidate_sha256",
        "source",
        "repo",
        "reason",
        "license_hint",
        "incompatible_license",
        "bytes",
        "file_count",
        "sample_files",
        "source_url",
    }
    for it in items:
        if not isinstance(it, dict) or set(it) != req_item_keys:
            raise CuratorError("invalid review item structure")
        btih = _validate_hex40(it["btih"], "review.items[].btih")
        csha = _validate_hex64(it["candidate_sha256"], "review.items[].candidate_sha256")
        source = _validate_str_field(
            it["source"], "review.items[].source", max_len=MAX_SOURCE_LEN, allow_empty=True
        )
        repo = _validate_str_field(
            it["repo"], "review.items[].repo", max_len=MAX_REPO_LEN, allow_empty=True
        )
        reason = _validate_str_field(
            it["reason"], "review.items[].reason", max_len=MAX_REASON_LEN, allow_empty=True
        )
        lic_hint = _validate_str_field(
            it["license_hint"],
            "review.items[].license_hint",
            max_len=MAX_LICENSE_LEN,
            allow_empty=True,
        )
        if not isinstance(it["incompatible_license"], bool):
            raise CuratorError("review.items[].incompatible_license must be bool")
        if not _is_nonneg_int(it["bytes"]) or not _is_nonneg_int(it["file_count"]):
            raise CuratorError("review.items[].bytes and file_count must be non-negative ints")
        sfiles = it["sample_files"]
        if not isinstance(sfiles, list) or len(sfiles) > MAX_STATUS_SAMPLE_FILES:
            raise CuratorError(f"sample_files must be a list of <= {MAX_STATUS_SAMPLE_FILES}")
        clean_sfiles = [
            _validate_str_field(
                sf, "review.items[].sample_files[]", max_len=MAX_REPO_LEN, allow_empty=False
            )
            for sf in sfiles
        ]
        surl = _validate_str_field(
            it["source_url"],
            "review.items[].source_url",
            max_len=MAX_SOURCE_URL_LEN,
            allow_empty=True,
        )
        clean_items.append(
            {
                "btih": btih,
                "candidate_sha256": csha,
                "source": source,
                "repo": repo,
                "reason": reason,
                "license_hint": lic_hint,
                "incompatible_license": it["incompatible_license"],
                "bytes": int(it["bytes"]),
                "file_count": int(it["file_count"]),
                "sample_files": clean_sfiles,
                "source_url": surl,
            }
        )

    decisions = body.get("decisions")
    if not isinstance(decisions, list) or len(decisions) > MAX_STATUS_DECISIONS:
        raise CuratorError(f"decisions must be a list of <= {MAX_STATUS_DECISIONS}")
    dec_req = {"btih", "candidate_sha256", "action", "status", "decided_at", "updated_at"}
    dec_opt = {"curator", "reason", "repo", "license", "license_hint", "incompatible_license"}
    clean_decs: list[dict[str, Any]] = []
    for d in decisions:
        if not isinstance(d, dict) or not dec_req.issubset(d) or (set(d) - dec_req - dec_opt):
            raise CuratorError("invalid crawler status decision entry")
        if d["action"] not in VALID_REVIEW_ACTIONS:
            raise CuratorError(f"invalid status decision action: {d['action']!r}")
        if d["status"] not in VALID_DECISION_STATUSES:
            raise CuratorError(f"invalid status decision status: {d['status']!r}")
        if not _is_nonneg_int(d["decided_at"]) or not _is_nonneg_int(d["updated_at"]):
            raise CuratorError("invalid status decision timestamps")
        cd: dict[str, Any] = {
            "btih": _validate_hex40(d["btih"], "decisions[].btih"),
            "candidate_sha256": _validate_hex64(
                d["candidate_sha256"], "decisions[].candidate_sha256"
            ),
            "action": d["action"],
            "status": d["status"],
            "decided_at": int(d["decided_at"]),
            "updated_at": int(d["updated_at"]),
        }
        if "curator" in d:
            cd["curator"] = _validate_hex64(d["curator"], "decisions[].curator")
        if "reason" in d:
            cd["reason"] = _validate_str_field(
                d["reason"], "decisions[].reason", max_len=MAX_REASON_LEN, allow_empty=True
            )
        if "repo" in d:
            cd["repo"] = _validate_str_field(
                d["repo"], "decisions[].repo", max_len=MAX_REPO_LEN, allow_empty=True
            )
        if "license" in d:
            cd["license"] = _validate_str_field(
                d["license"], "decisions[].license", max_len=MAX_LICENSE_LEN, allow_empty=True
            )
        if "license_hint" in d:
            cd["license_hint"] = _validate_str_field(
                d["license_hint"],
                "decisions[].license_hint",
                max_len=MAX_LICENSE_LEN,
                allow_empty=True,
            )
        if "incompatible_license" in d:
            if not isinstance(d["incompatible_license"], bool):
                raise CuratorError("decisions[].incompatible_license must be bool")
            cd["incompatible_license"] = d["incompatible_license"]
        clean_decs.append(cd)

    hf_jobs = body.get("hf_jobs")
    if not isinstance(hf_jobs, list) or len(hf_jobs) > MAX_STATUS_HF_JOBS:
        raise CuratorError(f"hf_jobs must be a list of <= {MAX_STATUS_HF_JOBS}")
    job_req = {
        "request_id",
        "repo",
        "revision",
        "commit",
        "state",
        "bytes_done",
        "bytes_total",
        "btih",
        "btmh",
        "reason",
    }
    job_opt = {"updated_at"}
    clean_jobs: list[dict[str, Any]] = []
    for j in hf_jobs:
        if not isinstance(j, dict) or not job_req.issubset(j) or (set(j) - job_req - job_opt):
            raise CuratorError("invalid crawler status hf_job entry")
        if j["state"] not in VALID_HF_JOB_STATES:
            raise CuratorError(f"invalid hf_job state: {j['state']!r}")
        if not _is_nonneg_int(j["bytes_done"]) or not _is_nonneg_int(j["bytes_total"]):
            raise CuratorError("hf_job bytes_done/bytes_total must be non-negative ints")
        commit_s = j["commit"]
        if commit_s != "":
            _validate_hex40(commit_s, "hf_jobs[].commit")
        btih_s = j["btih"]
        if btih_s != "":
            _validate_hex40(btih_s, "hf_jobs[].btih")
        btmh_s = j["btmh"]
        if btmh_s != "":
            _validate_hex64(btmh_s, "hf_jobs[].btmh")
        cj: dict[str, Any] = {
            "request_id": _validate_str_field(
                j["request_id"], "hf_jobs[].request_id", max_len=64, allow_empty=True
            ),
            "repo": _validate_str_field(
                j["repo"], "hf_jobs[].repo", max_len=MAX_REPO_LEN, allow_empty=False
            ),
            "revision": _validate_str_field(
                j["revision"], "hf_jobs[].revision", max_len=128, allow_empty=True
            ),
            "commit": commit_s,
            "state": j["state"],
            "bytes_done": int(j["bytes_done"]),
            "bytes_total": int(j["bytes_total"]),
            "btih": btih_s,
            "btmh": btmh_s,
            "reason": _validate_str_field(
                j["reason"], "hf_jobs[].reason", max_len=MAX_REASON_LEN, allow_empty=True
            ),
        }
        if "updated_at" in j:
            if not _is_nonneg_int(j["updated_at"]):
                raise CuratorError("invalid hf_jobs[].updated_at")
            cj["updated_at"] = int(j["updated_at"])
        clean_jobs.append(cj)

    budget = body.get("hf_budget")
    if not isinstance(budget, dict) or set(budget) != {"day", "used_bytes", "limit_bytes"}:
        raise CuratorError("hf_budget must be {day, used_bytes, limit_bytes}")
    if not isinstance(budget["day"], str) or not _DAY_RE.match(budget["day"]):
        raise CuratorError(f"invalid hf_budget.day: {budget['day']!r}")
    if not _is_nonneg_int(budget["used_bytes"]) or not _is_nonneg_int(budget["limit_bytes"]):
        raise CuratorError("hf_budget used_bytes/limit_bytes must be non-negative ints")

    return {
        "schema": CRAWLER_STATUS_SCHEMA,
        "updated_at": int(updated_at),
        "review": {"pending_total": int(review["pending_total"]), "items": clean_items},
        "decisions": clean_decs,
        "hf_jobs": clean_jobs,
        "hf_budget": {
            "day": budget["day"],
            "used_bytes": int(budget["used_bytes"]),
            "limit_bytes": int(budget["limit_bytes"]),
        },
    }


def validate_curator_body(d_tag: str, body: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate a parsed JSON body against the schema for d_tag."""
    if not isinstance(body, dict):
        raise CuratorError("curator document body must be a JSON object")
    if d_tag == CURATOR_TRUST_D:
        return _validate_trust_body(body, normalize=False)
    if d_tag == CURATOR_REVIEW_D:
        return _validate_review_body(body, normalize=False)
    if d_tag == CURATOR_HF_IMPORTS_D:
        return _validate_hf_imports_body(body, normalize=False)
    if d_tag == CRAWLER_STATUS_D:
        return _validate_crawler_status_body(body)
    raise CuratorError(f"disallowed Kind 33012 d-tag: {d_tag!r}")


def _sign_curator_doc(
    keypair: KeyPair,
    d_tag: str,
    body: dict[str, Any],
    *,
    created_at: int | None = None,
) -> Event:
    if d_tag not in CURATOR_ALLOWED_D_TAGS:
        raise CuratorError(f"disallowed Kind 33012 d-tag: {d_tag!r}")
    content = jcs_canonicalize(body)
    tags = [["d", d_tag], ["t", NOSTR_CONTROL_TAG]]
    ev = sign_event(keypair, KIND_CURATOR_DOC, content, tags, created_at=created_at)
    ev_size = serialized_event_bytes(ev)
    if ev_size > CURATOR_DOC_MAX_EVENT_BYTES:
        raise CuratorError(
            f"Kind 33012 {d_tag} serialized event exceeds {CURATOR_DOC_MAX_EVENT_BYTES} byte cap "
            f"({ev_size} bytes)"
        )
    return ev


def build_curator_trust_event(
    keypair: KeyPair,
    *,
    verified_creators: Mapping[str, str] | None = None,
    trusted_crawlers: Iterable[str] = (),
    featured_publishers: Iterable[str] = (),
    ignored_publishers: Iterable[str] = (),
    seedbox_publishers: Iterable[str] = (),
    seedbox_pins: Iterable[str] = (),
    created_at: int | None = None,
) -> tuple[Event, dict[str, Any]]:
    raw_body = {
        "schema": CURATOR_TRUST_SCHEMA,
        "verified_creators": dict(verified_creators or {}),
        "trusted_crawlers": list(trusted_crawlers),
        "featured_publishers": list(featured_publishers),
        "ignored_publishers": list(ignored_publishers),
        "seedbox_publishers": list(seedbox_publishers),
        "seedbox_pins": list(seedbox_pins),
    }
    body = _validate_trust_body(raw_body, normalize=True)
    return _sign_curator_doc(keypair, CURATOR_TRUST_D, body, created_at=created_at), body


def trim_review_decisions(
    decisions: Sequence[dict[str, Any]],
    *,
    acknowledged_keys: Iterable[tuple[str, str, str]] = (),
    is_prunable: Callable[[dict[str, Any]], bool] | None = None,
    max_entries: int = MAX_REVIEW_DECISIONS,
) -> list[dict[str, Any]]:
    """Trim review decisions to <= max_entries by pruning acknowledged terminal history first.

    NEVER drops unacknowledged (pending) entries; raises CuratorError if pending entries alone
    exceed max_entries.
    """
    ack_set = {(c.lower(), b.lower(), s.lower()) for c, b, s in acknowledged_keys}
    items = [dict(d) for d in decisions]
    if len(items) <= max_entries:
        return items
    ack_indexed: list[tuple[int, int]] = []
    has_dataset_decision = False
    for idx, d in enumerate(items):
        if is_dataset_repo(d.get("repo")):
            has_dataset_decision = True
            continue
        key = (
            str(d.get("crawler", "")).lower(),
            str(d.get("btih", "")).lower(),
            str(d.get("candidate_sha256", "")).lower(),
        )
        if key in ack_set or (is_prunable is not None and is_prunable(d)):
            ack_indexed.append((int(d.get("decided_at", 0)), idx))
    # Prune oldest acknowledged decisions first.
    ack_indexed.sort(key=lambda pair: (pair[0], pair[1]))
    to_drop = len(items) - max_entries
    if len(ack_indexed) < to_drop:
        if has_dataset_decision:
            raise CuratorError(
                "The review list is full. Dataset decisions are kept and never removed automatically."
            )
        raise CuratorError(
            f"review decisions has {len(items) - len(ack_indexed)} unacknowledged pending entries "
            f"(limit {max_entries}); refusing to drop pending decisions"
        )
    drop_indices = {idx for _, idx in ack_indexed[:to_drop]}
    return [d for idx, d in enumerate(items) if idx not in drop_indices]


def build_curator_review_event(
    keypair: KeyPair,
    decisions: Sequence[dict[str, Any]],
    *,
    acknowledged_keys: Iterable[tuple[str, str, str]] = (),
    is_prunable: Callable[[dict[str, Any]], bool] | None = None,
    created_at: int | None = None,
) -> tuple[Event, dict[str, Any]]:
    norm_all = [_validate_review_decision(d, normalize=True) for d in decisions]
    trimmed = trim_review_decisions(
        norm_all,
        acknowledged_keys=acknowledged_keys,
        is_prunable=is_prunable,
        max_entries=MAX_REVIEW_DECISIONS,
    )
    ack_set = {(c.lower(), b.lower(), s.lower()) for c, b, s in acknowledged_keys}
    while True:
        body = _validate_review_body(
            {"schema": CURATOR_REVIEW_SCHEMA, "decisions": trimmed}, normalize=False
        )
        try:
            ev = _sign_curator_doc(keypair, CURATOR_REVIEW_D, body, created_at=created_at)
            return ev, body
        except CuratorError:
            # Try pruning one oldest acknowledged non-dataset decision to stay under 64 KiB cap.
            ack_candidates = [
                (int(d["decided_at"]), idx)
                for idx, d in enumerate(trimmed)
                if not is_dataset_repo(d.get("repo"))
                and (
                    (d["crawler"], d["btih"], d["candidate_sha256"]) in ack_set
                    or (is_prunable is not None and is_prunable(d))
                )
            ]
            if not ack_candidates:
                if any(is_dataset_repo(d.get("repo")) for d in trimmed):
                    raise CuratorError(
                        "The review list is full. Dataset decisions are kept and never removed automatically."
                    ) from None
                raise
            ack_candidates.sort()
            drop_idx = ack_candidates[0][1]
            trimmed = [d for idx, d in enumerate(trimmed) if idx != drop_idx]


def build_curator_hf_imports_event(
    keypair: KeyPair,
    requests: Sequence[dict[str, Any]],
    *,
    created_at: int | None = None,
) -> tuple[Event, dict[str, Any]]:
    body = _validate_hf_imports_body(
        {"schema": CURATOR_HF_IMPORTS_SCHEMA, "requests": list(requests)},
        normalize=True,
    )
    return _sign_curator_doc(keypair, CURATOR_HF_IMPORTS_D, body, created_at=created_at), body


def build_crawler_status_event(
    keypair: KeyPair,
    *,
    pending_total: int,
    review_items: Sequence[dict[str, Any]] = (),
    decisions: Sequence[dict[str, Any]] = (),
    hf_jobs: Sequence[dict[str, Any]] = (),
    hf_budget: Mapping[str, Any],
    updated_at: int | None = None,
    created_at: int | None = None,
) -> tuple[Event, dict[str, Any]]:
    """Build a bounded Kind 33012 shardbee:crawler:status snapshot guaranteed to fit < 64 KiB."""
    ts = int(time.time()) if created_at is None else int(created_at)
    upd = ts if updated_at is None else int(updated_at)

    norm_items: list[dict[str, Any]] = []
    for it in list(review_items)[:MAX_STATUS_REVIEW_ITEMS]:
        norm_items.append(
            {
                "btih": str(it["btih"]).strip().lower(),
                "candidate_sha256": str(it["candidate_sha256"]).strip().lower(),
                "source": _scrub_status_str(it.get("source", ""), MAX_SOURCE_LEN),
                "repo": _scrub_status_str(it.get("repo", ""), MAX_REPO_LEN),
                "reason": _scrub_status_str(it.get("reason", ""), MAX_REASON_LEN),
                "license_hint": _scrub_status_str(it.get("license_hint", ""), MAX_LICENSE_LEN),
                "incompatible_license": bool(it.get("incompatible_license", False)),
                "bytes": max(0, int(it.get("bytes", 0))),
                "file_count": max(0, int(it.get("file_count", 0))),
                "sample_files": [
                    _scrub_status_str(sf, MAX_REPO_LEN)
                    for sf in list(it.get("sample_files", ()))[:MAX_STATUS_SAMPLE_FILES]
                    if str(sf).strip()
                ],
                "source_url": _scrub_status_str(it.get("source_url", ""), MAX_SOURCE_URL_LEN),
            }
        )

    norm_decs: list[dict[str, Any]] = []
    for d in list(decisions)[:MAX_STATUS_DECISIONS]:
        entry: dict[str, Any] = {
            "btih": str(d["btih"]).strip().lower(),
            "candidate_sha256": str(d["candidate_sha256"]).strip().lower(),
            "action": str(d["action"]),
            "status": str(d["status"]),
            "decided_at": max(0, int(d["decided_at"])),
            "updated_at": max(0, int(d.get("updated_at", upd))),
        }
        if d.get("curator"):
            entry["curator"] = str(d["curator"]).strip().lower()
        if d.get("reason"):
            entry["reason"] = _scrub_status_str(d["reason"], MAX_REASON_LEN)
        if d.get("repo"):
            entry["repo"] = _scrub_status_str(d["repo"], MAX_REPO_LEN)
        if d.get("license"):
            entry["license"] = _scrub_status_str(d["license"], MAX_LICENSE_LEN)
        if d.get("license_hint"):
            entry["license_hint"] = _scrub_status_str(d["license_hint"], MAX_LICENSE_LEN)
        if "incompatible_license" in d:
            entry["incompatible_license"] = bool(d["incompatible_license"])
        norm_decs.append(entry)

    norm_jobs: list[dict[str, Any]] = []
    for j in list(hf_jobs)[:MAX_STATUS_HF_JOBS]:
        jentry: dict[str, Any] = {
            "request_id": _scrub_status_str(j.get("request_id", ""), 64),
            "repo": _scrub_status_str(j["repo"], MAX_REPO_LEN),
            "revision": _scrub_status_str(j.get("revision", ""), 128),
            "commit": str(j.get("commit", "") or "").strip().lower(),
            "state": str(j["state"]),
            "bytes_done": max(0, int(j.get("bytes_done", 0))),
            "bytes_total": max(0, int(j.get("bytes_total", 0))),
            "btih": str(j.get("btih", "") or "").strip().lower(),
            "btmh": str(j.get("btmh", "") or "").strip().lower(),
            "reason": _scrub_status_str(j.get("reason", ""), MAX_REASON_LEN),
        }
        if j.get("updated_at") is not None:
            jentry["updated_at"] = max(0, int(j["updated_at"]))
        norm_jobs.append(jentry)

    clean_budget = {
        "day": str(hf_budget.get("day", "1970-01-01")),
        "used_bytes": max(0, int(hf_budget.get("used_bytes", 0))),
        "limit_bytes": max(0, int(hf_budget.get("limit_bytes", 0))),
    }

    # Trim cleanly until serialized event fits strictly within 64 KiB (Round 2 Item 1):
    # (a) clear sample_files, (b) drop oldest completed non-ondemand trending jobs,
    # (c) trim oldest terminal decisions down to floor 15 (preserving all pending_ack),
    # (d) pop review items, (e) pop remaining decisions, (f) pop remaining jobs.
    samples_trimmed = False
    while True:
        body = _validate_crawler_status_body(
            {
                "schema": CRAWLER_STATUS_SCHEMA,
                "updated_at": upd,
                "review": {"pending_total": max(0, int(pending_total)), "items": norm_items},
                "decisions": norm_decs,
                "hf_jobs": norm_jobs,
                "hf_budget": clean_budget,
            }
        )
        content = jcs_canonicalize(body)
        tags = [["d", CRAWLER_STATUS_D], ["t", NOSTR_CONTROL_TAG]]
        ev = sign_event(keypair, KIND_CURATOR_DOC, content, tags, created_at=ts)
        if serialized_event_bytes(ev) <= CURATOR_DOC_MAX_EVENT_BYTES:
            return ev, body
        if not samples_trimmed and any(it["sample_files"] for it in norm_items):
            for it in norm_items:
                it["sample_files"] = []
            samples_trimmed = True
            continue
        drop_trend_idx = next(
            (
                i
                for i in range(len(norm_jobs) - 1, -1, -1)
                if not norm_jobs[i].get("request_id")
                and norm_jobs[i].get("state") not in ("queued", "streaming", "pending_ack")
            ),
            None,
        )
        if drop_trend_idx is not None:
            norm_jobs.pop(drop_trend_idx)
            continue
        drop_dec_idx = (
            next(
                (
                    i
                    for i in range(len(norm_decs) - 1, 14, -1)
                    if norm_decs[i].get("status") != "pending_ack"
                ),
                None,
            )
            if len(norm_decs) > 15
            else None
        )
        if drop_dec_idx is not None:
            norm_decs.pop(drop_dec_idx)
            continue
        if norm_items:
            norm_items.pop()
        elif norm_decs:
            norm_decs.pop()
        elif norm_jobs:
            norm_jobs.pop()
        else:
            raise CuratorError("empty crawler status document exceeds 64 KiB")


def verify_curator_event(
    event: Event | dict[str, Any],
    *,
    expected_d: str | None = None,
    allowed_authors: Iterable[str] | None = None,
    now: int | None = None,
    max_future_skew_s: int | None = CURATOR_MAX_FUTURE_SKEW_S,
) -> tuple[Event, str, dict[str, Any]]:
    """Verify signature, size cap, future skew, closed tag set, canonical JCS, and slot schema."""
    try:
        ev = event if isinstance(event, Event) else Event.from_dict(event)
    except ValueError as exc:
        raise CuratorError(f"malformed event: {exc}") from exc
    if ev.kind != KIND_CURATOR_DOC:
        raise CuratorError(f"expected kind {KIND_CURATOR_DOC}, got {ev.kind}")
    if not verify_event(ev):
        raise CuratorError("invalid NIP-01 event id or BIP-340 signature")
    ev_bytes = serialized_event_bytes(ev)
    if ev_bytes > CURATOR_DOC_MAX_EVENT_BYTES:
        raise CuratorError(
            f"Kind 33012 event exceeds {CURATOR_DOC_MAX_EVENT_BYTES} byte cap ({ev_bytes} bytes)"
        )
    if allowed_authors is not None:
        allowed_set = {parse_pubkey_hex(a) for a in allowed_authors}
        if ev.pubkey not in allowed_set:
            raise CuratorError(f"unauthorized Kind 33012 author: {ev.pubkey}")
    if max_future_skew_s is not None:
        ref_now = int(time.time()) if now is None else int(now)
        if ev.created_at > ref_now + int(max_future_skew_s):
            raise CuratorError(
                f"Kind 33012 created_at {ev.created_at} exceeds future skew limit "
                f"({ref_now + int(max_future_skew_s)})"
            )

    d_slot: str | None = None
    saw_control = False
    for t in ev.tags:
        if len(t) == 2 and t[0] == "d":
            if t[1] not in CURATOR_ALLOWED_D_TAGS:
                raise CuratorError(f"disallowed Kind 33012 d-tag: {t[1]!r}")
            if d_slot is not None:
                raise CuratorError("duplicate d-tag in Kind 33012 event")
            d_slot = t[1]
        elif len(t) == 2 and t[0] == "t" and t[1] == NOSTR_CONTROL_TAG:
            if saw_control:
                raise CuratorError("duplicate shardbee-control tag in Kind 33012 event")
            saw_control = True
        else:
            raise CuratorError(f"disallowed tag in Kind 33012 event: {list(t)!r}")
    if d_slot is None or not saw_control:
        raise CuratorError("Kind 33012 requires exact ['d', <slot>] and ['t', 'shardbee-control']")
    if expected_d is not None and d_slot != expected_d:
        raise CuratorError(f"expected d-tag {expected_d!r}, got {d_slot!r}")

    try:
        raw_body = _parse_canonical_json(ev.content)
    except ManifestError as exc:
        raise CuratorError(f"non-canonical Kind 33012 JSON: {exc}") from exc

    body = validate_curator_body(d_slot, raw_body)
    return ev, d_slot, body


def merge_trust_policies(
    curator_order: Sequence[str],
    trust_docs_by_curator: Mapping[str, Mapping[str, Any]],
    *,
    static_verified_creators: Mapping[str, str] | None = None,
    static_trusted_crawlers: Iterable[str] = (),
    static_featured_publishers: Iterable[str] = (),
    static_ignored_publishers: Iterable[str] = (),
    static_seedbox_publishers: Iterable[str] = (),
    static_seedbox_pins: Iterable[str] = (),
) -> CuratorTrustPolicy:
    """Merge static CLI flags with dynamic Kind 33012 trust docs across ordered curators (D1/D3).

    Invariants:
    - effective_ignored = static_ignored | union(dynamic_ignored from ALL curators)
    - effective grants = (static | union(dynamic)) - effective_ignored
    - verified_creators label conflicts: static label wins, then CLI --curator order
    - Every list is independent (featured_publishers never grants trusted_crawlers or seedbox_publishers)
    """
    ordered_curators: list[str] = []
    seen_c: set[str] = set()
    for raw_c in curator_order:
        pk = parse_pubkey_hex(raw_c)
        if pk not in seen_c:
            seen_c.add(pk)
            ordered_curators.append(pk)

    eff_ignored: set[str] = {parse_pubkey_hex(p) for p in static_ignored_publishers}
    creators: dict[str, str] = {}
    if static_verified_creators:
        for k, v in static_verified_creators.items():
            creators[parse_pubkey_hex(k)] = validate_creator_label(v)

    crawlers: set[str] = {parse_pubkey_hex(p) for p in static_trusted_crawlers}
    featured: set[str] = {parse_pubkey_hex(p) for p in static_featured_publishers}
    sb_pubs: set[str] = {parse_pubkey_hex(p) for p in static_seedbox_publishers}
    sb_pins_by_low: dict[str, str] = {}
    for p in static_seedbox_pins:
        norm = validate_seedbox_pin(p)
        sb_pins_by_low.setdefault(norm.lower(), norm)

    for curator_pk in ordered_curators:
        doc = trust_docs_by_curator.get(curator_pk)
        if not doc:
            continue
        for p in doc.get("ignored_publishers", ()):
            eff_ignored.add(str(p).lower())
        for k, v in (doc.get("verified_creators") or {}).items():
            pk = str(k).lower()
            if pk not in creators:
                creators[pk] = str(v)
        for p in doc.get("trusted_crawlers", ()):
            crawlers.add(str(p).lower())
        for p in doc.get("featured_publishers", ()):
            featured.add(str(p).lower())
        for p in doc.get("seedbox_publishers", ()):
            sb_pubs.add(str(p).lower())
        for p in doc.get("seedbox_pins", ()):
            ps = str(p)
            sb_pins_by_low.setdefault(ps.lower(), ps)

    # ignored_publishers from ANY curator always wins over grants.
    for ig in eff_ignored:
        creators.pop(ig, None)
    crawlers -= eff_ignored
    featured -= eff_ignored
    sb_pubs -= eff_ignored

    return CuratorTrustPolicy(
        verified_creators={k: creators[k] for k in sorted(creators)},
        trusted_crawlers=frozenset(crawlers),
        featured_publishers=frozenset(featured),
        ignored_publishers=frozenset(eff_ignored),
        seedbox_publishers=frozenset(sb_pubs),
        seedbox_pins=frozenset(sb_pins_by_low.values()),
    )


def resolve_review_decisions(
    curator_order: Sequence[str],
    review_docs_by_curator: Mapping[str, Mapping[str, Any]],
    *,
    crawler_pubkey: str,
) -> dict[tuple[str, str], dict[str, Any]]:
    """Resolve winning review decisions per (btih, candidate_sha256) for a specific crawler (D1).

    Ordering per target: newest decided_at wins; tie -> 'reject' beats 'approve'; tie -> CLI curator order.
    """
    target_crawler = parse_pubkey_hex(crawler_pubkey)
    ordered_curators = [parse_pubkey_hex(c) for c in curator_order]
    winners: dict[tuple[str, str], tuple[tuple[int, int, int], dict[str, Any]]] = {}
    for curator_idx, curator_pk in enumerate(ordered_curators):
        doc = review_docs_by_curator.get(curator_pk)
        if not doc:
            continue
        for entry in doc.get("decisions", ()):
            if str(entry.get("crawler", "")).lower() != target_crawler:
                continue
            btih = str(entry["btih"]).lower()
            csha = str(entry["candidate_sha256"]).lower()
            action = str(entry["action"])
            decided_at = int(entry["decided_at"])
            rank = (decided_at, 1 if action == "reject" else 0, -curator_idx)
            key = (btih, csha)
            enriched = {**entry, "curator": curator_pk}
            if key not in winners or rank > winners[key][0]:
                winners[key] = (rank, enriched)
    return {k: v[1] for k, v in winners.items()}


def resolve_review_decisions_by_btih(
    curator_order: Sequence[str],
    review_docs_by_curator: Mapping[str, Mapping[str, Any]],
    *,
    crawler_pubkey: str,
) -> dict[str, list[dict[str, Any]]]:
    """Return resolved decisions grouped by btih, sorted newest/winning-first."""
    by_pair = resolve_review_decisions(
        curator_order, review_docs_by_curator, crawler_pubkey=crawler_pubkey
    )
    curator_pos = {parse_pubkey_hex(c): i for i, c in enumerate(curator_order)}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for (btih, _), dec in by_pair.items():
        grouped.setdefault(btih, []).append(dec)
    for btih, items in grouped.items():
        items.sort(
            key=lambda d: (
                -int(d["decided_at"]),
                0 if d["action"] == "reject" else 1,
                curator_pos.get(str(d.get("curator", "")), 999999),
            )
        )
    return grouped


def merge_hf_import_requests(
    curator_order: Sequence[str],
    hf_docs_by_curator: Mapping[str, Mapping[str, Any]],
    *,
    crawler_pubkey: str,
) -> list[dict[str, Any]]:
    """Collect & deterministically sort on-demand HF import requests targeting crawler_pubkey."""
    target_crawler = parse_pubkey_hex(crawler_pubkey)
    ordered_curators = [parse_pubkey_hex(c) for c in curator_order]
    seen: set[tuple[str, str]] = set()
    rows: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
    for curator_idx, curator_pk in enumerate(ordered_curators):
        doc = hf_docs_by_curator.get(curator_pk)
        if not doc:
            continue
        for req in doc.get("requests", ()):
            if str(req.get("crawler", "")).lower() != target_crawler:
                continue
            rid = str(req["request_id"])
            key = (curator_pk, rid)
            if key in seen:
                continue
            seen.add(key)
            enriched = {**req, "curator": curator_pk}
            rows.append(((int(req["requested_at"]), curator_idx, rid), enriched))
    rows.sort(key=lambda item: item[0])
    return [item[1] for item in rows]


def ensure_curator_events_table(conn: sqlite3.Connection) -> None:
    """Create the durable curator_events SQLite table if absent."""
    conn.executescript(CURATOR_EVENTS_TABLE_SQL)


def upsert_curator_event(
    conn: sqlite3.Connection,
    event: Event | dict[str, Any],
    *,
    allowed_authors: Iterable[str] | None = None,
    expected_d: str | None = None,
    now: int | None = None,
    max_future_skew_s: int | None = CURATOR_MAX_FUTURE_SKEW_S,
    commit: bool = True,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify and monotonically persist a Kind 33012 event using select_winning_event()."""
    ev, d_tag, body = verify_curator_event(
        event,
        expected_d=expected_d,
        allowed_authors=allowed_authors,
        now=now,
        max_future_skew_s=max_future_skew_s,
    )
    row = conn.execute(
        "SELECT event_json FROM curator_events WHERE pubkey = ? AND d_tag = ?",
        (ev.pubkey, d_tag),
    ).fetchone()
    if row is not None:
        try:
            existing = Event.from_dict(json.loads(row[0]))
        except Exception:
            existing = None
        if existing is not None:
            if existing.id == ev.id:
                return False, d_tag, body
            if select_winning_event(existing, ev) is existing:
                return False, d_tag, body

    ts_now = float(time.time() if now is None else now)
    conn.execute(
        """
        INSERT INTO curator_events(pubkey, d_tag, event_id, created_at, event_json, body_json, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(pubkey, d_tag) DO UPDATE SET
            event_id = excluded.event_id,
            created_at = excluded.created_at,
            event_json = excluded.event_json,
            body_json = excluded.body_json,
            updated_at = excluded.updated_at
        """,
        (
            ev.pubkey,
            d_tag,
            ev.id,
            ev.created_at,
            json.dumps(ev.to_dict(), separators=(",", ":"), ensure_ascii=False),
            jcs_canonicalize(body),
            ts_now,
        ),
    )
    if commit:
        conn.commit()
    return True, d_tag, body


def load_curator_events(
    conn: sqlite3.Connection,
    *,
    authors: Iterable[str],
    d_tags: Iterable[str] | None = None,
    now: int | None = None,
    max_future_skew_s: int | None = None,
) -> dict[tuple[str, str], tuple[Event, dict[str, Any]]]:
    """Load and re-verify persisted Kind 33012 events ONLY for the configured authors."""
    author_list = sorted({parse_pubkey_hex(a) for a in authors})
    if not author_list:
        return {}
    d_list = sorted({d for d in d_tags}) if d_tags is not None else None
    placeholders_a = ",".join("?" for _ in author_list)
    params: list[Any] = list(author_list)
    sql = f"SELECT pubkey, d_tag, event_json FROM curator_events WHERE pubkey IN ({placeholders_a})"
    if d_list is not None:
        if not d_list:
            return {}
        placeholders_d = ",".join("?" for _ in d_list)
        sql += f" AND d_tag IN ({placeholders_d})"
        params.extend(d_list)
    out: dict[tuple[str, str], tuple[Event, dict[str, Any]]] = {}
    for pk, d_tag, ev_json in conn.execute(sql, params).fetchall():
        try:
            raw = json.loads(ev_json)
            ev, slot, body = verify_curator_event(
                raw,
                expected_d=str(d_tag),
                allowed_authors=(str(pk),),
                now=now,
                max_future_skew_s=max_future_skew_s,
            )
            out[(ev.pubkey, slot)] = (ev, body)
        except Exception:
            continue
    return out


def curator_cache_path(home: Path | str | None, signer_pubkey: str, d_tag: str) -> Path:
    """Return scoped local monotonic cache path for a curator's Kind 33012 slot."""
    pk = parse_pubkey_hex(signer_pubkey)
    if d_tag not in CURATOR_ALLOWED_D_TAGS:
        raise CuratorError(f"disallowed Kind 33012 d-tag: {d_tag!r}")
    safe_slot = d_tag.replace(":", "_")
    paths = get_paths(home)
    return paths.data_dir / "curator" / pk / f"{safe_slot}.json"


def load_local_curator_cache(
    home: Path | str | None, signer_pubkey: str, d_tag: str
) -> tuple[Event, dict[str, Any]] | None:
    """Load and verify the local monotonic cache event for (signer_pubkey, d_tag), if present."""
    path = curator_cache_path(home, signer_pubkey, d_tag)
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        ev, _, body = verify_curator_event(
            raw,
            expected_d=d_tag,
            allowed_authors=(signer_pubkey,),
            max_future_skew_s=None,
        )
        return ev, body
    except Exception as exc:
        raise CuratorRMWError(
            f"corrupt local curator cache {path}: {exc}; inspect before modifying"
        ) from exc


def save_local_curator_cache(home: Path | str | None, event: Event, d_tag: str) -> Path:
    """Atomically persist a verified Kind 33012 event to the local monotonic cache."""
    path = curator_cache_path(home, event.pubkey, d_tag)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    payload = json.dumps(event.to_dict(), separators=(",", ":"), ensure_ascii=False)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)
    return path


async def fetch_curator_docs(
    relays: Sequence[str],
    *,
    authors: Sequence[str],
    d_tags: Sequence[str] | None = None,
    allow_loopback: bool = False,
    timeout: float = 10.0,
    now: int | None = None,
    max_future_skew_s: int | None = CURATOR_MAX_FUTURE_SKEW_S,
) -> tuple[dict[tuple[str, str], tuple[Event, dict[str, Any]]], int, bool]:
    """Fetch & verify Kind 33012 documents from relays; returns (winning_by_key, ok_relays, truncated)."""
    norm_authors = sorted({parse_pubkey_hex(a) for a in authors})
    if not norm_authors or not relays:
        return {}, 0, False
    flt: dict[str, Any] = {
        "kinds": [KIND_CURATOR_DOC],
        "authors": norm_authors,
        "limit": max(32, len(norm_authors) * 8),
    }
    if d_tags is not None:
        for dt in d_tags:
            if dt not in CURATOR_ALLOWED_D_TAGS:
                raise CuratorError(f"disallowed Kind 33012 d-tag: {dt!r}")
        flt["#d"] = list(d_tags)
    allowed_schemes = frozenset({"ws", "wss"}) if allow_loopback else frozenset({"wss"})
    async with RelayPool(
        relays,
        timeout=timeout,
        allow_loopback=allow_loopback,
        allowed_schemes=allowed_schemes,
        max_msg_size=262_144,
        max_events_per_query=max(64, len(norm_authors) * 16),
        max_bytes_per_query=8 * 1024 * 1024,
    ) as pool:
        items, ok_relays, truncated, _ = await pool.query_bounded([flt], timeout=timeout)

    winners: dict[tuple[str, str], tuple[Event, dict[str, Any]]] = {}
    for ev, _ in items:
        try:
            ver_ev, slot, body = verify_curator_event(
                ev,
                allowed_authors=norm_authors,
                now=now,
                max_future_skew_s=max_future_skew_s,
            )
        except CuratorError:
            continue
        if d_tags is not None and slot not in d_tags:
            continue
        key = (ver_ev.pubkey, slot)
        if key not in winners or select_winning_event(winners[key][0], ver_ev) is ver_ev:
            winners[key] = (ver_ev, body)
    return winners, ok_relays, truncated


async def fetch_curator_docs_resilient(
    relays: Sequence[str],
    *,
    authors: Sequence[str],
    d_tags: Sequence[str] | None = None,
    allow_loopback: bool = False,
    timeout: float = 10.0,
    now: int | None = None,
    max_future_skew_s: int | None = CURATOR_MAX_FUTURE_SKEW_S,
) -> tuple[dict[tuple[str, str], tuple[Event, dict[str, Any]]], bool]:
    """Fetch curator docs with isolated per-relay retry on truncation/failure (#47/#48).

    Returns `(verified_winners, complete)`. When `complete` is False, callers must apply
    verified newer revocations seen, withhold new grants, and suspend auth-dependent work.
    """
    relay_list = [r for r in relays if r]
    if not relay_list or not authors:
        return {}, True
    merged, ok_relays, truncated = await fetch_curator_docs(
        relay_list,
        authors=authors,
        d_tags=d_tags,
        allow_loopback=allow_loopback,
        timeout=timeout,
        now=now,
        max_future_skew_s=max_future_skew_s,
    )
    if ok_relays > 0 and not truncated:
        return merged, True

    clean_isolated = 0
    still_truncated = 0
    for r_url in relay_list:
        iso_docs, iso_ok, iso_trunc = await fetch_curator_docs(
            [r_url],
            authors=authors,
            d_tags=d_tags,
            allow_loopback=allow_loopback,
            timeout=timeout,
            now=now,
            max_future_skew_s=max_future_skew_s,
        )
        for key, pair in iso_docs.items():
            if key not in merged or select_winning_event(merged[key][0], pair[0]) is pair[0]:
                merged[key] = pair
        if iso_trunc:
            still_truncated += 1
        elif iso_ok == 1:
            clean_isolated += 1
    complete = clean_isolated > 0 and still_truncated == 0
    return merged, complete


async def rmw_curator_document(
    keypair: KeyPair,
    d_tag: str,
    mutator: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    relays: Sequence[str] = (PRIMARY_NOSTR_RELAY,),
    primary_relay: str | None = None,
    home: Path | str | None = None,
    init: bool = False,
    dry_run: bool = False,
    allow_loopback: bool = False,
    timeout: float = 10.0,
    now: int | None = None,
    acknowledged_keys: Iterable[tuple[str, str, str]] = (),
    is_prunable: Callable[[dict[str, Any]], bool] | None = None,
) -> CuratorPublishResult:
    """Fail-closed primary-relay Read-Modify-Write for Kind 33012 curator slots (D8).

    Guarantees:
    - Complete, non-truncated read from the primary relay BEFORE any write.
    - Checks local monotonic cache to prevent silent wipe if primary relay reset or lagged.
    - Requires explicit init=True when creating a slot for the first time (absent on relay & cache).
    - Monotonic created_at = max(prev + 1, now).
    - Requires primary relay ACK AND readback confirmation that our published event won.
    - NO blind offline overwrite option.
    """
    if d_tag not in {CURATOR_TRUST_D, CURATOR_REVIEW_D, CURATOR_HF_IMPORTS_D}:
        raise CuratorRMWError(f"unsupported curator RMW slot: {d_tag!r}")
    relay_list = [r for r in relays if r]
    if not relay_list:
        raise CuratorRMWError("at least one relay URL is required")
    primary = primary_relay or relay_list[0]
    if primary not in relay_list:
        relay_list = [primary, *relay_list]

    cached = load_local_curator_cache(home, keypair.pubkey_hex, d_tag)

    # 1. Fail-closed complete read from primary relay.
    primary_docs, ok_relays, truncated = await fetch_curator_docs(
        [primary],
        authors=[keypair.pubkey_hex],
        d_tags=[d_tag],
        allow_loopback=allow_loopback,
        timeout=timeout,
        now=now,
    )
    if ok_relays != 1 or truncated:
        raise CuratorRMWError(
            f"primary relay {primary} read incomplete (ok={ok_relays}, truncated={truncated}); "
            "refusing blind overwrite"
        )
    primary_entry = primary_docs.get((keypair.pubkey_hex, d_tag))

    # 2. Enforce local monotonic cache consistency.
    if primary_entry is None:
        if cached is not None:
            raise CuratorRMWError(
                f"primary relay {primary} returned no {d_tag} event, but local monotonic cache "
                f"has event {cached[0].id[:12]} (created_at={cached[0].created_at}); refusing silent wipe"
            )
        if not init:
            raise CuratorInitRequiredError(
                f"no existing {d_tag} document found on {primary}; pass --init to create it for the first time"
            )
        prev_ev: Event | None = None
        current_body = empty_curator_body(d_tag)
    else:
        prev_ev, current_body = primary_entry
        if cached is not None:
            cached_ev = cached[0]
            if cached_ev.id != prev_ev.id and select_winning_event(prev_ev, cached_ev) is cached_ev:
                raise CuratorRMWError(
                    f"primary relay {primary} has older {d_tag} event {prev_ev.id[:12]} "
                    f"(created_at={prev_ev.created_at}) than local monotonic cache "
                    f"{cached_ev.id[:12]} (created_at={cached_ev.created_at}); refusing stale RMW"
                )

    # 2b. Compare primary against any verified newer doc seen on secondary relays (#27).
    # An unreachable secondary alone does NOT veto the RMW.
    secondaries = [r for r in relay_list if r != primary]
    if secondaries:
        sec_docs, _sec_ok, _sec_trunc = await fetch_curator_docs(
            secondaries,
            authors=[keypair.pubkey_hex],
            d_tags=[d_tag],
            allow_loopback=allow_loopback,
            timeout=timeout,
            now=now,
        )
        sec_entry = sec_docs.get((keypair.pubkey_hex, d_tag))
        if sec_entry is not None:
            sec_ev = sec_entry[0]
            if primary_entry is None:
                raise CuratorRMWError(
                    f"primary relay {primary} returned no {d_tag} event, but a secondary relay "
                    f"has verified event {sec_ev.id[:12]} (created_at={sec_ev.created_at}); "
                    "refusing stale RMW"
                )
            if (
                prev_ev is not None
                and sec_ev.id != prev_ev.id
                and select_winning_event(prev_ev, sec_ev) is sec_ev
            ):
                raise CuratorRMWError(
                    f"primary relay {primary} has older {d_tag} event {prev_ev.id[:12]} "
                    f"(created_at={prev_ev.created_at}) than secondary relay event "
                    f"{sec_ev.id[:12]} (created_at={sec_ev.created_at}); refusing stale RMW"
                )

    # 3. Apply mutation and build canonical signed event with monotonic timestamp.
    base_copy = json.loads(jcs_canonicalize(current_body))
    mutated = mutator(base_copy)
    ref_now = int(time.time()) if now is None else int(now)
    prev_ts = prev_ev.created_at if prev_ev is not None else -1
    if cached is not None:
        prev_ts = max(prev_ts, cached[0].created_at)
    next_ts = max(prev_ts + 1, ref_now) if prev_ts >= 0 else ref_now

    if d_tag == CURATOR_TRUST_D:
        new_ev, new_body = build_curator_trust_event(
            keypair,
            verified_creators=mutated.get("verified_creators"),
            trusted_crawlers=mutated.get("trusted_crawlers", ()),
            featured_publishers=mutated.get("featured_publishers", ()),
            ignored_publishers=mutated.get("ignored_publishers", ()),
            seedbox_publishers=mutated.get("seedbox_publishers", ()),
            seedbox_pins=mutated.get("seedbox_pins", ()),
            created_at=next_ts,
        )
    elif d_tag == CURATOR_REVIEW_D:
        new_ev, new_body = build_curator_review_event(
            keypair,
            mutated.get("decisions", ()),
            acknowledged_keys=acknowledged_keys,
            is_prunable=is_prunable,
            created_at=next_ts,
        )
    else:
        new_ev, new_body = build_curator_hf_imports_event(
            keypair,
            mutated.get("requests", ()),
            created_at=next_ts,
        )

    if dry_run:
        return CuratorPublishResult(
            d_tag=d_tag,
            event=new_ev,
            body=new_body,
            previous_event=prev_ev,
            ack_results={},
            readback_verified=False,
            dry_run=True,
        )

    # 4. Publish to PRIMARY relay FIRST and require primary relay ACK before fanning out (Item 11).
    allowed_schemes = frozenset({"ws", "wss"}) if allow_loopback else frozenset({"wss"})
    async with RelayPool(
        [primary],
        timeout=timeout,
        allow_loopback=allow_loopback,
        allowed_schemes=allowed_schemes,
    ) as primary_pool:
        acks = await primary_pool.publish(new_ev, timeout=timeout)

    primary_ok, primary_msg = acks.get(primary, (False, "no response"))
    if not primary_ok:
        raise CuratorRMWError(
            f"primary relay {primary} rejected {d_tag} event {new_ev.id[:12]}: {primary_msg}"
        )

    # 5. Readback confirmation on primary relay that our published event won.
    rb_docs, rb_ok, rb_trunc = await fetch_curator_docs(
        [primary],
        authors=[keypair.pubkey_hex],
        d_tags=[d_tag],
        allow_loopback=allow_loopback,
        timeout=timeout,
        now=max(ref_now, next_ts),
    )
    if rb_ok != 1 or rb_trunc:
        raise CuratorRMWError(
            f"primary relay {primary} readback failed after publish (ok={rb_ok}, truncated={rb_trunc})"
        )
    rb_entry = rb_docs.get((keypair.pubkey_hex, d_tag))
    if rb_entry is None or rb_entry[0].id != new_ev.id:
        winner_id = rb_entry[0].id[:12] if rb_entry is not None else "none"
        raise CuratorRMWError(
            f"readback confirmation failed on {primary}: expected {new_ev.id[:12]}, "
            f"relay returned {winner_id} (possible concurrent update)"
        )

    # 6. Persist verified winner to local monotonic cache, THEN fan out to secondary relays.
    save_local_curator_cache(home, new_ev, d_tag)

    secondaries = [r for r in relay_list if r != primary]
    if secondaries:
        with contextlib.suppress(Exception):
            async with RelayPool(
                secondaries,
                timeout=timeout,
                allow_loopback=allow_loopback,
                allowed_schemes=allowed_schemes,
            ) as sec_pool:
                sec_acks = await sec_pool.publish(new_ev, timeout=timeout)
                acks.update(sec_acks)

    return CuratorPublishResult(
        d_tag=d_tag,
        event=new_ev,
        body=new_body,
        previous_event=prev_ev,
        ack_results=acks,
        readback_verified=True,
        dry_run=False,
    )
