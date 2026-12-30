"""Crawler policy, safe-file gating, and candidate normalization (M9 D4/D5)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from shardbee import safety
from shardbee.catalog.downloads import is_public_https_webseed
from shardbee.constants import PRIMARY_TRACKER_ANNOUNCE
from shardbee.torrent.magnet import MAX_TRACKER_URL_LEN

_ALLOWED_TRACKER_SCHEMES = frozenset({"udp", "http", "https", "wss"})
_MAX_CRAWLER_TRACKERS = 16
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")

_SLUG_BAD_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)\s*\Z")
_SIZE_UNITS: dict[str, int] = {
    "": 1,
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "pb": 1000**5,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
    "pib": 1024**5,
}


def parse_byte_size(raw: str | int, *, allow_zero: bool = False) -> int:
    """Parse decimal SI (KB/MB/GB/TB) or binary IEC (KiB/MiB/GiB/TiB) byte sizes."""
    if isinstance(raw, bool):
        raise TypeError("byte size cannot be a boolean")
    if isinstance(raw, int):
        if raw < 0 or (raw == 0 and not allow_zero):
            raise ValueError(f"byte size must be positive: {raw}")
        return raw
    if not isinstance(raw, str):
        raise TypeError(f"byte size must be str or int, got {type(raw).__name__}")
    m = _SIZE_RE.match(raw)
    if not m:
        raise ValueError(f"invalid byte size: {raw!r} (expected e.g. '128GB', '20MiB', '400GB')")
    mult = _SIZE_UNITS.get(m.group(2).lower())
    if mult is None:
        raise ValueError(f"unsupported byte size unit: {m.group(2)!r}")
    val = int(float(m.group(1)) * mult)
    if val < 0 or (val == 0 and not allow_zero):
        raise ValueError(f"byte size must be positive: {raw!r}")
    return val


@dataclass(frozen=True)
class CrawledCandidate:
    source: str  # "official" | "academic_torrents" | "nostr"
    btih: str
    repo: str
    license: str  # normalized display license string (or "unspecified" if absent)
    files: tuple[dict[str, Any], ...]
    trackers: tuple[str, ...]
    summary: str = ""
    source_url: str | None = None
    auto_publish: bool = False
    review_reason: str = ""
    author_pubkey: str = ""
    source_event_id: str = ""
    license_hint: str = ""
    incompatible_license: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "btih": self.btih,
            "repo": self.repo,
            "license": self.license,
            "files": [dict(f) for f in self.files],
            "trackers": list(self.trackers),
            "summary": self.summary,
            "source_url": self.source_url,
            "auto_publish": self.auto_publish,
            "review_reason": self.review_reason,
            "author_pubkey": self.author_pubkey,
            "source_event_id": self.source_event_id,
            "license_hint": self.license_hint,
            "incompatible_license": self.incompatible_license,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> CrawledCandidate:
        return cls(
            source=str(d["source"]),
            btih=str(d["btih"]).lower(),
            repo=str(d["repo"]),
            license=str(d.get("license", "")),
            files=tuple(dict(f) for f in (d.get("files") or ())),
            trackers=tuple(str(t) for t in (d.get("trackers") or ())),
            summary=str(d.get("summary", "")),
            source_url=str(d["source_url"]) if d.get("source_url") else None,
            auto_publish=bool(d.get("auto_publish", False)),
            review_reason=str(d.get("review_reason", "")),
            author_pubkey=str(d.get("author_pubkey", "")),
            source_event_id=str(d.get("source_event_id", "")),
            license_hint=str(d.get("license_hint", "")),
            incompatible_license=bool(d.get("incompatible_license", False)),
        )


def sanitize_tracker_url(raw: str) -> str | None:
    s = raw.strip()
    if (
        not (1 <= len(s) <= MAX_TRACKER_URL_LEN)
        or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)
        or "#" in s
        or safety.is_openface_url(s)
        or "openface.co" in s.lower()
    ):
        return None
    try:
        p = urlsplit(s)
        _ = p.port
    except ValueError:
        return None
    if (
        p.scheme.lower() not in _ALLOWED_TRACKER_SCHEMES
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or p.fragment
    ):
        return None
    return s


def merge_crawler_trackers(*sources: Iterable[str]) -> tuple[str, ...]:
    """Build sanitized tracker tuple with PRIMARY_TRACKER_ANNOUNCE always first."""
    out: list[str] = [PRIMARY_TRACKER_ANNOUNCE]
    seen: set[str] = {PRIMARY_TRACKER_ANNOUNCE}
    for src in sources:
        for raw in src:
            if not isinstance(raw, str) or not raw.strip():
                continue
            clean = sanitize_tracker_url(raw)
            if clean and clean not in seen and len(out) < _MAX_CRAWLER_TRACKERS:
                seen.add(clean)
                out.append(clean)
    return tuple(out)


def clean_summary(raw: str | None, *, max_len: int = 500) -> str:
    if not isinstance(raw, str):
        return ""
    s = " ".join("".join(c for c in raw if ord(c) >= 0x20 and ord(c) != 0x7F).split())
    if "openface.co" in s.lower():
        return ""
    return s[:max_len].strip()


def sanitize_source_url(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or safety.is_openface_url(s) or "openface.co" in s.lower():
        return None
    return s if is_public_https_webseed(s) else None


def _safe_slug_segment(raw: str, *, max_len: int = 80) -> str | None:
    seg = _SLUG_BAD_RE.sub("-", raw.strip())[:max_len].strip(".-_")
    if not seg or seg in (".", "..") or "openface.co" in seg.lower():
        return None
    try:
        safety.validate_rel_path(seg)
    except safety.SafetyError:
        return None
    return seg


def sanitize_repo_slug(raw_title: str, *, prefix: str = "", fallback_btih: str = "") -> str:
    """Convert an arbitrary upstream title into a valid, safe ShardBee repo path (never raises)."""
    fallback_seg = f"model-{fallback_btih[:12]}" if fallback_btih else "model"
    cleaned = clean_summary(raw_title, max_len=160)
    parts = [p for p in cleaned.split("/") if p.strip()]
    out_parts: list[str] = []
    for part in parts[:2]:
        if seg := _safe_slug_segment(part, max_len=80):
            out_parts.append(seg)
        else:
            out_parts = [fallback_seg]
            break
    if not out_parts:
        out_parts = [fallback_seg]
    if prefix and (pref_seg := _safe_slug_segment(prefix, max_len=40)):
        # Untrusted titles always live under their source prefix: an "org/model" title
        # must never claim a real org's repo name under the crawler's signing key.
        name = _safe_slug_segment("-".join(out_parts), max_len=80) or fallback_seg
        out_parts = [pref_seg, name]
    repo = "/".join(out_parts)
    if len(repo) > 180:
        out_parts[-1] = _safe_slug_segment(out_parts[-1], max_len=64) or fallback_seg
        repo = "/".join(out_parts)
    try:
        safety.validate_rel_path(repo)
    except safety.SafetyError:
        pref_seg = _safe_slug_segment(prefix, max_len=40) if prefix else None
        repo = f"{pref_seg}/{fallback_seg}" if pref_seg else fallback_seg
    return repo


def has_safe_weights(files: Iterable[dict[str, Any]]) -> bool:
    """Return True iff every file passes safety.classify_file_role AND at least one is safe weights."""
    saw_weights = False
    for f in files:
        path = f.get("path")
        size = f.get("size")
        if (
            not isinstance(path, str)
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
        ):
            return False
        if path.lower().endswith(".npz") or safety.pinned_runtime_pack(path) is not None:
            return False
        try:
            safety.validate_rel_path(path)
            role = safety.classify_file_role(path, allow_pinned_packs=False)
        except safety.SafetyError:
            return False
        if f.get("role") and f["role"] != role:
            return False
        if role == "weights":
            saw_weights = True
    return saw_weights


def candidate_fingerprint(cand: CrawledCandidate) -> str:
    """Deterministic SHA-256 over published manifest inputs (enables zero-churn cycle 2)."""
    payload = {
        "btih": cand.btih.lower(),
        "repo": cand.repo,
        "license": cand.license,
        "files": [
            {"path": str(f["path"]), "size": int(f["size"]), "role": str(f["role"])}
            for f in cand.files
        ],
        "trackers": list(cand.trackers),
        "summary": cand.summary,
        "source_url": cand.source_url,
        "source": cand.source,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


def candidate_sha256(cand: CrawledCandidate | Mapping[str, Any]) -> str:
    """Deterministic 64-hex digest binding a review candidate's exact files, repo, btih & source (M10 D1/D2)."""
    c = cand if isinstance(cand, CrawledCandidate) else CrawledCandidate.from_dict(dict(cand))
    return candidate_fingerprint(c)


def is_valid_btih(raw: str) -> bool:
    return isinstance(raw, str) and bool(_HEX40_RE.match(raw.strip().lower()))
