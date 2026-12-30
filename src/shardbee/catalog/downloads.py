"""Pure-Python (libtorrent-free) Magnet URI builder, .torrent download validator, and origin classifier."""

from __future__ import annotations

import hashlib
import importlib.resources
import ipaddress
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from shardbee import safety
from shardbee.constants import (
    HF_SELECTED_EXT_SOURCE,
    INLINE_TORRENT_MAX_BYTES,
    PROFILE_EXT_BTV1,
    PROFILE_OF_CANONICAL,
    PROFILE_PF_HYBRID,
    ROLE_EXT,
)
from shardbee.torrent.profile import bdecode, parse_torrent

MAX_MAGNET_URI_LEN = 2048
MAX_MAGNET_TRACKERS = 8
MAX_MAGNET_DN_BYTES = 96
MAX_TRACKER_LEN = 256
MAX_WEBSEED_LEN = 1024

_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_SLUG_BAD_RE = re.compile(r"[^A-Za-z0-9._-]+")
_TRACKER_PRIORITY: dict[str, int] = {"udp": 0, "https": 1, "http": 2, "wss": 3}

ORIGIN_LABELS: dict[str, str] = {
    "native": "Native on ShardBee",
    "huggingface": "From Hugging Face",
    "pirateface": "From Pirate Face",
    "openface": "From OpenFace",
    "official_magnet": "Official Magnet",
    "academic_torrents": "From Academic Torrents",
    "nostr": "From Nostr",
    "magnet": "External BT v1",
}
VALID_ORIGINS = frozenset(ORIGIN_LABELS)
ACADEMIC_TORRENTS_DETAIL_PREFIX = "https://academictorrents.com/details/"


def _has_ctrl_or_space(s: str) -> bool:
    return any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _is_blocked_hostname(host: str) -> bool:
    low = host.lower().rstrip(".")
    if not low:
        return True
    if low == "openface.co" or low.endswith(".openface.co"):
        return True
    if low in ("localhost", "localhost.localdomain") or low.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(low)
    except ValueError:
        return False
    try:
        safety.check_ip_allowed(ip, allow_loopback=False)
    except safety.SSRFError:
        return True
    return False


def is_public_tracker_url(url: str, *, allow_wss: bool = True) -> bool:
    """Return True iff url is a sanitized public non-loopback non-openface.co tracker URL."""
    if not isinstance(url, str):
        return False
    s = url.strip()
    if (
        not (1 <= len(s) <= MAX_TRACKER_LEN)
        or _has_ctrl_or_space(s)
        or "#" in s
        or safety.is_openface_url(s)
        or "openface.co" in s.lower()
    ):
        return False
    try:
        p = urlsplit(s)
        _ = p.port
    except ValueError:
        return False
    scheme = p.scheme.lower()
    allowed = ("udp", "https", "http", "wss") if allow_wss else ("udp", "https", "http")
    if (
        scheme not in allowed
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or p.fragment
    ):
        return False
    return not _is_blocked_hostname(p.hostname)


def is_public_https_webseed(url: str) -> bool:
    """Return True iff url is a public non-loopback non-openface.co https:// web seed URL."""
    if not isinstance(url, str):
        return False
    s = url.strip()
    if (
        not (1 <= len(s) <= MAX_WEBSEED_LEN)
        or _has_ctrl_or_space(s)
        or "#" in s
        or safety.is_openface_url(s)
        or "openface.co" in s.lower()
    ):
        return False
    try:
        p = urlsplit(s)
        _ = p.port
    except ValueError:
        return False
    if (
        p.scheme.lower() != "https"
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or p.fragment
    ):
        return False
    return not _is_blocked_hostname(p.hostname)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore").strip()


def build_magnet_uri(
    btih: str,
    btmh: str | None,
    repo: str,
    trackers: Iterable[str] = (),
) -> str | None:
    """Build a bounded BitTorrent Magnet URI (hybrid v1+v2 when btmh is set, or pure v1 when btmh is None)."""
    if not isinstance(btih, str):
        return None
    v1 = btih.strip().lower()
    if not _HEX40_RE.match(v1):
        return None
    v2: str | None = None
    if btmh is not None:
        if not isinstance(btmh, str):
            return None
        v2 = btmh.strip().lower()
        if not _HEX64_RE.match(v2):
            return None

    clean_dn = "".join(c for c in (repo or "") if ord(c) >= 0x20 and ord(c) != 0x7F).strip()
    if "openface.co" in clean_dn.lower():
        clean_dn = ""
    dn = _truncate_utf8(clean_dn, MAX_MAGNET_DN_BYTES) or v1

    if v2 is not None:
        uri = f"magnet:?xt=urn:btih:{v1}&xt=urn:btmh:1220{v2}&dn={quote(dn, safe='')}"
    else:
        uri = f"magnet:?xt=urn:btih:{v1}&dn={quote(dn, safe='')}"

    deduped: list[str] = []
    seen: set[str] = set()
    for raw_t in trackers:
        if not isinstance(raw_t, str):
            continue
        t = raw_t.strip()
        if t in seen or not is_public_tracker_url(t, allow_wss=True):
            continue
        seen.add(t)
        deduped.append(t)

    # Prefer ShardBee's own HTTPS tracker first for fast firewall-proof peer discovery,
    # then udp/https/http before wss while preserving relative order per tier.
    def _tracker_key(u: str) -> tuple[int, int]:
        parsed = urlsplit(u)
        host = (parsed.hostname or "").lower().rstrip(".")
        is_own = 0 if host == "tracker.shardbee.com" else 1
        return (is_own, _TRACKER_PRIORITY.get(parsed.scheme.lower(), 9))

    ordered = sorted(deduped, key=_tracker_key)
    added = 0
    for tr in ordered:
        if added >= MAX_MAGNET_TRACKERS:
            break
        part = f"&tr={quote(tr, safe='')}"
        if len(uri) + len(part) > MAX_MAGNET_URI_LEN:
            continue
        uri += part
        added += 1

    if len(uri) > MAX_MAGNET_URI_LEN or not uri.isascii():
        return None
    return uri


def safe_torrent_filename(repo: str, revision: str) -> str:
    """Build a safe ASCII attachment filename `<slug>-<rev8>.torrent`."""
    slug = _SLUG_BAD_RE.sub("-", str(repo or "")).strip(".-")
    slug = re.sub(r"-{2,}", "-", slug)[:64].strip(".-") or "release"
    rev8 = re.sub(r"[^0-9a-f]", "", str(revision or "").lower())[:8] or "release"
    return f"{slug}-{rev8}.torrent"


def _decode_bencode_str(raw_val: Any, *, field: str) -> str:
    if not isinstance(raw_val, bytes):
        raise ValueError(f"torrent {field} entry must be bytes")
    try:
        return raw_val.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"torrent {field} entry is not valid UTF-8") from exc


def validate_downloadable_torrent(
    raw: bytes,
    *,
    expected_sha256: str,
    expected_btih: str,
    expected_btmh: str,
    role: str,
    max_bytes: int = INLINE_TORRENT_MAX_BYTES,
) -> bytes:
    """Verify .torrent bytes verbatim (pure-Python parse_torrent + raw bdecode wrapper checks)."""
    if not isinstance(raw, (bytes, bytearray)) or max_bytes <= 0 or not (0 < len(raw) <= max_bytes):
        cap_desc = "inline size cap" if max_bytes == INLINE_TORRENT_MAX_BYTES else "size cap"
        raise ValueError(f"torrent payload missing or exceeds {cap_desc}")
    raw_bytes = bytes(raw)
    exp_sha = str(expected_sha256 or "").lower()
    exp_v1 = str(expected_btih or "").lower()
    exp_v2 = str(expected_btmh or "").lower()
    if not (_HEX64_RE.match(exp_sha) and _HEX40_RE.match(exp_v1) and _HEX64_RE.match(exp_v2)):
        raise ValueError("invalid expected torrent digests")
    if hashlib.sha256(raw_bytes).hexdigest() != exp_sha:
        raise ValueError("torrent bytes sha256 mismatch")

    meta = parse_torrent(raw_bytes)
    if meta.btih != exp_v1 or meta.btmh != exp_v2:
        raise ValueError("torrent infohash mismatch")

    doc = bdecode(raw_bytes, max_bytes=max_bytes)
    if not isinstance(doc, dict):
        raise ValueError("torrent top-level document must be a dict")
    if b"httpseeds" in doc:
        raise ValueError("torrent contains disallowed httpseeds")
    if b"nodes" in doc:
        raise ValueError("torrent contains disallowed DHT nodes")

    if b"announce" in doc:
        ann = _decode_bencode_str(doc[b"announce"], field="announce")
        if not is_public_tracker_url(ann, allow_wss=True):
            raise ValueError(f"torrent contains disallowed announce URL: {ann!r}")

    if b"announce-list" in doc:
        alist = doc[b"announce-list"]
        if not isinstance(alist, list):
            raise ValueError("torrent announce-list must be a list")
        for tier in alist:
            if not isinstance(tier, list):
                raise ValueError("torrent announce-list tier must be a list")
            for entry in tier:
                tr = _decode_bencode_str(entry, field="announce-list")
                if not is_public_tracker_url(tr, allow_wss=True):
                    raise ValueError(f"torrent contains disallowed announce-list URL: {tr!r}")

    if b"url-list" in doc:
        if role != "own":
            raise ValueError("url-list is forbidden on non-native external swarm torrents")
        raw_ul = doc[b"url-list"]
        if isinstance(raw_ul, bytes):
            entries = [raw_ul]
        elif isinstance(raw_ul, list):
            entries = raw_ul
        else:
            raise ValueError("torrent url-list must be bytes or list of bytes")
        for item in entries:
            ws_url = _decode_bencode_str(item, field="url-list")
            if not is_public_https_webseed(ws_url):
                raise ValueError(f"torrent contains disallowed url-list web seed: {ws_url!r}")

    return raw_bytes


def load_official_registry_map(
    path: Path | str | None = None,
) -> dict[str, dict[str, str]]:
    """Load catalog-owned official_registry.json into a btih -> {btih, creator, repo, source_url} map."""
    raw_text: str | None = None
    if path is not None:
        p = Path(path)
        if p.is_file():
            raw_text = p.read_text(encoding="utf-8")
    else:
        try:
            res = importlib.resources.files("shardbee.crawler").joinpath(
                "registry", "official_registry.json"
            )
            if res.is_file():
                raw_text = res.read_text(encoding="utf-8")
        except (ModuleNotFoundError, FileNotFoundError, OSError):
            raw_text = None
    if not raw_text:
        return {}
    try:
        doc = json.loads(raw_text)
    except (json.JSONDecodeError, ValueError):
        return {}
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        return {}
    out: dict[str, dict[str, str]] = {}
    for item in entries:
        if not isinstance(item, dict):
            continue
        btih = str(item.get("btih", "")).strip().lower()
        creator = str(item.get("creator", "")).strip()
        repo = str(item.get("repo", "")).strip()
        src_url = str(item.get("source_url", "")).strip()
        if (
            not _HEX40_RE.match(btih)
            or not creator
            or "openface.co" in creator.lower()
            or "openface.co" in repo.lower()
            or safety.is_openface_url(src_url)
            or "openface.co" in src_url.lower()
        ):
            continue
        out[btih] = {
            "btih": btih,
            "creator": creator[:64],
            "repo": repo[:200],
            "source_url": src_url if is_public_https_webseed(src_url) else "",
        }
    return out


SELECTED_HF_ORIGIN_LABEL = "Selected from Hugging Face"


def is_selected_hf_model(role: str, profile: str, hf_origin: Any, ext: Any) -> bool:
    """Return True iff verified fields identify a selective HF model mirror."""
    has_hf = isinstance(hf_origin, dict) and bool(hf_origin.get("repo"))
    return (
        role == "own"
        and has_hf
        and profile == PROFILE_PF_HYBRID
        and isinstance(ext, dict)
        and ext.get("source") == HF_SELECTED_EXT_SOURCE
    )


def classify_model_origin(
    role: str,
    profile: str,
    hf_origin: Any,
    *,
    btih: str = "",
    ext: Any = None,
    trusted_external: bool = False,
    official_registry: dict[str, dict[str, str]] | None = None,
) -> tuple[str, str]:
    """Derive closed-set unspoofable (origin, origin_label) strictly from verified manifest fields."""
    if role == ROLE_EXT or profile == PROFILE_EXT_BTV1:
        norm_btih = btih.strip().lower() if isinstance(btih, str) else ""
        if trusted_external and _HEX40_RE.match(norm_btih):
            if official_registry and norm_btih in official_registry:
                creator = official_registry[norm_btih]["creator"]
                return "official_magnet", f"Official Magnet · {creator}"
            ext_d = ext if isinstance(ext, dict) else {}
            src_url = ext_d.get("source_url")
            if (
                isinstance(src_url, str)
                and src_url.strip() == f"{ACADEMIC_TORRENTS_DETAIL_PREFIX}{norm_btih}"
            ):
                return "academic_torrents", ORIGIN_LABELS["academic_torrents"]
            if ext_d.get("source") == "nostr":
                return "nostr", ORIGIN_LABELS["nostr"]
        return "magnet", ORIGIN_LABELS["magnet"]

    has_hf = isinstance(hf_origin, dict) and bool(hf_origin.get("repo"))
    if role == "of" and has_hf and profile == PROFILE_OF_CANONICAL:
        return "openface", ORIGIN_LABELS["openface"]
    if role == "pf" and has_hf and profile == PROFILE_PF_HYBRID:
        return "pirateface", ORIGIN_LABELS["pirateface"]
    if role == "own" and has_hf and profile == PROFILE_PF_HYBRID:
        if is_selected_hf_model(role, profile, hf_origin, ext):
            return "huggingface", SELECTED_HF_ORIGIN_LABEL
        return "huggingface", ORIGIN_LABELS["huggingface"]
    if role == "own" and not has_hf:
        return "native", ORIGIN_LABELS["native"]
    if role == "of" and has_hf:
        return "openface", ORIGIN_LABELS["openface"]
    if role == "pf" and has_hf:
        return "pirateface", ORIGIN_LABELS["pirateface"]
    if has_hf:
        return "huggingface", ORIGIN_LABELS["huggingface"]
    return "native", ORIGIN_LABELS["native"]
