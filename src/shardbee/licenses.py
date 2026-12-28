"""Shared stdlib-only display license normalization and extraction helpers.

Strictly stdlib + shardbee.constants only (no libtorrent, bridge, or catalog imports).
Display licenses never block models, but datasets use the open list in OPEN_DATASET_LICENSES.
"""

from __future__ import annotations

import re
import string
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from shardbee.constants import MAX_LICENSE_LEN, UNSPECIFIED_LICENSE

UNSPECIFIED_LICENSE_LABEL = "License not specified"

_UNSPECIFIED_SENTINELS: frozenset[str] = frozenset({"noassertion", "none", UNSPECIFIED_LICENSE})
_WS_CONTROL_CHARS: frozenset[str] = frozenset({"\r", "\n", "\t", "\x0b", "\x0c", "\x85"})
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
_URL_STOP_CHARS = frozenset(" \t\r\n\"'<>()[]{}")

# Display-only SPDX casing map: keeps catalog facets unified and preserves existing crawler
# candidate_fingerprints across upgrades. Unknown names are returned verbatim with original case.
_SPDX_DISPLAY_MAP: dict[str, str] = {
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache2": "Apache-2.0",
    "mit": "MIT",
    "mit license": "MIT",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "isc": "ISC",
    "mpl-2.0": "MPL-2.0",
    "cc0-1.0": "CC0-1.0",
    "cc0 1.0": "CC0-1.0",
    "cc0": "CC0-1.0",
    "public domain (cc0)": "CC0-1.0",
    "cc-by-4.0": "CC-BY-4.0",
    "cc by 4.0": "CC-BY-4.0",
    "cc-by 4.0": "CC-BY-4.0",
    "creative commons attribution 4.0": "CC-BY-4.0",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
    "cc-by-nc-4.0": "CC-BY-NC-4.0",
    "cc-by-nc-sa-4.0": "CC-BY-NC-SA-4.0",
    "cc-by-nd-4.0": "CC-BY-ND-4.0",
    "cc-by-nc-nd-4.0": "CC-BY-NC-ND-4.0",
    "unlicense": "Unlicense",
    "wtfpl": "WTFPL",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agpl-3.0-only": "AGPL-3.0-only",
    "odc-by-1.0": "ODC-By-1.0",
    "cdla-permissive-2.0": "CDLA-Permissive-2.0",
}

# Pure ambiguity guard for free-text extraction when no explicit license field is present.
# Never blocks publication; falls back to UNSPECIFIED_LICENSE on ambiguous prose.
_AMBIGUOUS_FREE_TEXT_LICENSE_RE = re.compile(
    r"\b(?:"
    r"(?:a|l)?gpl(?:v?\d(?:\.\d)?)?|"
    r"gnu (?:lesser |affero )?general public license|"
    r"cc[- ]by[- ](?:sa|nc|nd)(?:[- ]?\d(?:\.\d)?)?|"
    r"nc[- ](?:sa|nd)|"
    r"creative commons attribution[- ](?:sharealike|noncommercial|noderivatives)|"
    r"openrail(?:[- ][a-z0-9.]+)?|"
    r"llama(?:[ -]?\d(?:\.\d)?)?|"
    r"proprietary|"
    r"non-?commercial|"
    r"all rights reserved|"
    r"research[- ]only|"
    r"academic[- ]only|"
    r"community license|"
    r"custom license|"
    r"mistral[- ]non[- ]production"
    r")\b",
    re.IGNORECASE,
)

_FREE_TEXT_LICENSE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:apache[- ]2\.0|apache license(?:,? version)? 2\.0)\b", re.IGNORECASE),
        "Apache-2.0",
    ),
    (re.compile(r"\b(?:mit license|license[: ]+mit)\b", re.IGNORECASE), "MIT"),
    (re.compile(r"\b(?:bsd[- ]3[- ]clause|3[- ]clause bsd)\b", re.IGNORECASE), "BSD-3-Clause"),
    (re.compile(r"\b(?:cc0[- ]1\.0|cc0 universal)\b", re.IGNORECASE), "CC0-1.0"),
    (
        re.compile(
            r"\b(?:cc[- ]by[- ]4\.0|creative commons attribution 4\.0)\b(?!-nc)", re.IGNORECASE
        ),
        "CC-BY-4.0",
    ),
)


def _scrub_controls_and_ws(raw: str) -> str:
    """Drop Unicode Cc/Cf/Cs (controls, bidi, zero-width, surrogates) and collapse whitespace."""
    out: list[str] = []
    for c in raw:
        if c in _WS_CONTROL_CHARS:
            out.append(" ")
            continue
        if unicodedata.category(c) in ("Cc", "Cf", "Cs"):
            continue
        out.append(c)
    return " ".join("".join(out).split())


def _contains_openface(text: str) -> bool:
    return "openface.co" in text.translate(_ASCII_LOWER)


def _strip_openface_linear(text: str) -> str:
    """Linear-time, fixed-point removal of openface.co URLs/mentions for index scrubbing."""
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


def normalize_license(
    raw: Any,
    *,
    max_len: int = MAX_LICENSE_LEN,
    reject_openface: bool = False,
) -> str:
    """Normalize any display license string; never blocks (except openface.co guard when explicit)."""
    if not isinstance(raw, str):
        return UNSPECIFIED_LICENSE
    s = _scrub_controls_and_ws(raw)
    if _contains_openface(s):
        if reject_openface:
            raise ValueError("license references disallowed host")
        return UNSPECIFIED_LICENSE
    if not s:
        return UNSPECIFIED_LICENSE
    low = s.lower()
    if low in _UNSPECIFIED_SENTINELS:
        return UNSPECIFIED_LICENSE
    mapped = _SPDX_DISPLAY_MAP.get(low, s)
    if max_len > 0 and len(mapped) > max_len:
        mapped = mapped[:max_len].strip()
    return mapped or UNSPECIFIED_LICENSE


def scrub_license_for_index(raw: Any, *, max_len: int = MAX_LICENSE_LEN) -> str:
    """Scrub a stored manifest license for SQLite indexing so facets and ?license= always align."""
    if not isinstance(raw, str) or not raw:
        return UNSPECIFIED_LICENSE
    bounded = raw[: max(max_len * 4, 2048)]
    cleaned = _scrub_controls_and_ws(bounded)
    s = " ".join(_strip_openface_linear(cleaned).split())
    if max_len > 0 and len(s) > max_len:
        s = s[:max_len].rstrip()
    return s or UNSPECIFIED_LICENSE


def _clean_hf_item(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    s = _scrub_controls_and_ws(raw)
    if not s or _contains_openface(s):
        return None
    low = s.lower()
    if low in _UNSPECIFIED_SENTINELS:
        return None
    return _SPDX_DISPLAY_MAP.get(low, s)


def extract_hf_license(
    meta: Mapping[str, Any] | None = None,
    *,
    tags: Sequence[Any] | None = None,
    card_data: Mapping[str, Any] | None = None,
) -> str:
    """Extract display license from HF model metadata (cardData + license:* tags); never raises."""
    card: Any = card_data
    raw_tags: Any = tags
    if isinstance(meta, Mapping):
        if card is None:
            card = meta.get("cardData")
        if raw_tags is None:
            raw_tags = meta.get("tags")

    card_lic_name: str | None = None
    raw_vals: list[Any] = []
    if isinstance(card, Mapping):
        card_lic_name = _clean_hf_item(card.get("license_name"))
        raw_lic = card.get("license")
        if isinstance(raw_lic, str):
            raw_vals.append(raw_lic)
        elif isinstance(raw_lic, Sequence) and not isinstance(raw_lic, (bytes, bytearray)):
            raw_vals.extend(raw_lic)

    if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, (str, bytes, bytearray)):
        for tag in raw_tags:
            if isinstance(tag, str) and tag.lower().startswith("license:"):
                raw_vals.append(tag.split(":", 1)[1])

    has_meaningful_name = bool(card_lic_name and card_lic_name.lower() != "other")
    out: list[str] = []
    seen_lower: set[str] = set()

    def _add(val: str) -> None:
        key = val.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            out.append(val)

    for item in raw_vals:
        cleaned = _clean_hf_item(item)
        if cleaned is None:
            continue
        if has_meaningful_name and cleaned.lower() == "other":
            assert card_lic_name is not None
            _add(card_lic_name)
            continue
        _add(cleaned)

    if card_lic_name is not None:
        _add(card_lic_name)

    if not out:
        return UNSPECIFIED_LICENSE
    return normalize_license(", ".join(out))


def extract_display_license(
    explicit_field: str | None = None,
    free_text: str | None = None,
) -> str:
    """Extract a display license: explicit field always wins; else conservative unambiguous prose scan."""
    if isinstance(explicit_field, str) and _scrub_controls_and_ws(explicit_field):
        return normalize_license(explicit_field)
    if isinstance(free_text, str) and free_text and not _contains_openface(free_text):
        if _AMBIGUOUS_FREE_TEXT_LICENSE_RE.search(free_text):
            return UNSPECIFIED_LICENSE
        matches: set[str] = set()
        for pat, spdx in _FREE_TEXT_LICENSE_PATTERNS:
            if pat.search(free_text):
                matches.add(spdx)
        if len(matches) == 1:
            return next(iter(matches))
    return UNSPECIFIED_LICENSE


def display_license_label(raw: Any) -> str:
    """Human-facing catalog label: renders 'unspecified' (or empty) as 'License not specified'."""
    if not isinstance(raw, str):
        return UNSPECIFIED_LICENSE_LABEL
    s = raw.strip()
    if not s or s.lower() == UNSPECIFIED_LICENSE:
        return UNSPECIFIED_LICENSE_LABEL
    return s


# Fail-closed open dataset license allowlist (D5; separate from _SPDX_DISPLAY_MAP).
_DATASET_LICENSE_ALIASES: dict[str, str] = {
    "cc0-1.0": "CC0-1.0",
    "cc0": "CC0-1.0",
    "pddl-1.0": "PDDL-1.0",
    "pddl": "PDDL-1.0",
    "unlicense": "Unlicense",
    "cc-by-3.0": "CC-BY-3.0",
    "cc-by-4.0": "CC-BY-4.0",
    "cc-by-sa-3.0": "CC-BY-SA-3.0",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
    "odc-by-1.0": "ODC-By-1.0",
    "odc-by": "ODC-By-1.0",
    "odbl-1.0": "ODbL-1.0",
    "odbl": "ODbL-1.0",
    "cdla-permissive-1.0": "CDLA-Permissive-1.0",
    "cdla-permissive-2.0": "CDLA-Permissive-2.0",
    "cdla-sharing-1.0": "CDLA-Sharing-1.0",
    "apache-2.0": "Apache-2.0",
    "mit": "MIT",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "mpl-2.0": "MPL-2.0",
}

OPEN_DATASET_LICENSES: frozenset[str] = frozenset(_DATASET_LICENSE_ALIASES.values())


def is_open_dataset_license(signed: Any) -> bool:
    """Return True iff signed is a ', '-separated list whose every part is in the open dataset table."""
    if not isinstance(signed, str) or not signed.strip():
        return False
    parts = signed.split(", ")
    return bool(parts) and all(p.strip().lower() in _DATASET_LICENSE_ALIASES for p in parts)


def dataset_license_from_hf(meta: Mapping[str, Any] | None) -> tuple[str, bool]:
    """Classify HF dataset metadata into (signed_license, is_open) before any display normalization."""
    card: Any = None
    raw_tags: Any = None
    if isinstance(meta, Mapping):
        card = meta.get("cardData")
        raw_tags = meta.get("tags")

    raw_decls: list[Any] = []
    if isinstance(card, Mapping):
        raw_lic = card.get("license")
        if isinstance(raw_lic, str):
            if raw_lic.strip():
                raw_decls.append(raw_lic)
        elif isinstance(raw_lic, Sequence) and not isinstance(raw_lic, (bytes, bytearray)):
            for item in raw_lic:
                if item is None:
                    continue
                if isinstance(item, str) and not item.strip():
                    continue
                raw_decls.append(item)
        elif raw_lic is not None:
            raw_decls.append(raw_lic)

    if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, (str, bytes, bytearray)):
        for tag in raw_tags:
            if isinstance(tag, str) and tag.lower().startswith("license:"):
                val = tag.split(":", 1)[1]
                if val.strip():
                    raw_decls.append(val)

    if isinstance(card, Mapping):
        raw_name = card.get("license_name")
        if isinstance(raw_name, str):
            if raw_name.strip():
                raw_decls.append(raw_name)
        elif raw_name is not None:
            raw_decls.append(raw_name)

    open_names: list[str] = []
    seen_open: set[str] = set()
    all_open = bool(raw_decls)
    for item in raw_decls:
        if not isinstance(item, str):
            all_open = False
            break
        canon = _DATASET_LICENSE_ALIASES.get(item.strip().lower())
        if canon is None:
            all_open = False
            break
        if canon not in seen_open:
            seen_open.add(canon)
            open_names.append(canon)

    if all_open and open_names:
        signed_open = ", ".join(open_names)
        if len(signed_open) <= MAX_LICENSE_LEN:
            return signed_open, True

    display = extract_hf_license(meta)
    if is_open_dataset_license(display):
        wrapped = f"other ({display})"
        if len(wrapped) > MAX_LICENSE_LEN:
            wrapped = wrapped[:MAX_LICENSE_LEN].rstrip()
        return wrapped, False
    return display, False
