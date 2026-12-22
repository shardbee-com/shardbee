"""Pure-Python (libtorrent-free) Magnet URI parser, normalizer, and builder (M9 D2/D6)."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from shardbee import safety

MAX_PARSED_MAGNET_LEN = 8192
MAX_PARSED_TRACKERS = 32
MAX_PARSED_WEB_SEEDS = 16
MAX_TRACKER_URL_LEN = 256
_ALLOWED_TRACKER_SCHEMES = frozenset({"udp", "http", "https", "wss"})
_ALLOWED_WS_SCHEMES = frozenset({"http", "https"})
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_B32_32_RE = re.compile(r"^[A-Za-z2-7]{32}\Z")


@dataclass(frozen=True)
class ParsedMagnet:
    btih: str | None
    btmh: str | None
    display_name: str
    trackers: tuple[str, ...]
    web_seeds: tuple[str, ...]

    @property
    def has_v1(self) -> bool:
        return self.btih is not None

    @property
    def has_v2(self) -> bool:
        return self.btmh is not None

    @property
    def is_mixed(self) -> bool:
        return self.btih is not None and self.btmh is not None


def _has_ctrl_or_space(s: str) -> bool:
    return any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def normalize_btih(raw: str) -> str:
    """Normalize a 40-hex or 32-char RFC 4648 base32 BitTorrent v1 infohash to 40 lowercase hex."""
    if not isinstance(raw, str):
        raise TypeError("btih must be a string")
    s = raw.strip()
    if _HEX40_RE.match(s):
        return s.lower()
    if _B32_32_RE.match(s):
        decoded = base64.b32decode(s.upper(), casefold=False)
        if len(decoded) != 20:
            raise ValueError(f"invalid base32 btih length: {raw!r}")
        return decoded.hex()
    raise ValueError(f"invalid btih (expected 40 hex or 32 base32 chars): {raw!r}")


def _sanitize_url(raw: str, *, allowed_schemes: frozenset[str], max_len: int) -> str | None:
    s = raw.strip()
    if (
        not (1 <= len(s) <= max_len)
        or _has_ctrl_or_space(s)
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
        p.scheme.lower() not in allowed_schemes
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or p.fragment
    ):
        return None
    return s


def parse_magnet_uri(
    uri: str,
    *,
    allow_v2: bool = True,
    reject_mixed: bool = False,
) -> ParsedMagnet:
    """Parse and sanitize a BitTorrent magnet URI (supports 40-hex and 32-char base32 btih).

    Strips any `openface.co` trackers, web seeds, or display names. When `reject_mixed=True`
    or `allow_v2=False`, rejects hybrid/v2 magnets with a clear plain-English ValueError.
    """
    if not isinstance(uri, str):
        raise TypeError("magnet URI must be a string")
    s = uri.strip()
    if not s or len(s) > MAX_PARSED_MAGNET_LEN:
        raise ValueError("magnet URI is empty or exceeds maximum length")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise ValueError("magnet URI contains control characters")
    if not s.lower().startswith("magnet:?"):
        raise ValueError("magnet URI must start with 'magnet:?'")

    query = s[len("magnet:?") :]
    if not query:
        raise ValueError("magnet URI has no query parameters")

    btih: str | None = None
    btmh: str | None = None
    display_name = ""
    trackers: list[str] = []
    seen_tr: set[str] = set()
    web_seeds: list[str] = []
    seen_ws: set[str] = set()

    for key, val in parse_qsl(query, keep_blank_values=False, strict_parsing=False):
        k = key.lower()
        if k == "xt" or k.startswith("xt."):
            low = val.strip().lower()
            if low.startswith("urn:btih:"):
                norm = normalize_btih(val.strip()[len("urn:btih:") :])
                if btih is not None and btih != norm:
                    raise ValueError("magnet URI contains conflicting urn:btih values")
                btih = norm
            elif low.startswith("urn:btmh:"):
                rest = val.strip()[len("urn:btmh:") :]
                if not rest.lower().startswith("1220") or not _HEX64_RE.match(rest[4:]):
                    raise ValueError(
                        f"invalid urn:btmh multihash (expected 1220 + 64 hex): {val!r}"
                    )
                norm_v2 = rest[4:].lower()
                if btmh is not None and btmh != norm_v2:
                    raise ValueError("magnet URI contains conflicting urn:btmh values")
                btmh = norm_v2
        elif k == "dn" and not display_name:
            cleaned = "".join(c for c in val if ord(c) >= 0x20 and ord(c) != 0x7F).strip()
            if cleaned and "openface.co" not in cleaned.lower():
                display_name = cleaned[:256]
        elif k == "tr" and len(trackers) < MAX_PARSED_TRACKERS:
            tr = _sanitize_url(
                val, allowed_schemes=_ALLOWED_TRACKER_SCHEMES, max_len=MAX_TRACKER_URL_LEN
            )
            if tr and tr not in seen_tr:
                seen_tr.add(tr)
                trackers.append(tr)
        elif k == "ws" and len(web_seeds) < MAX_PARSED_WEB_SEEDS:
            ws = _sanitize_url(val, allowed_schemes=_ALLOWED_WS_SCHEMES, max_len=1024)
            if ws and ws not in seen_ws:
                seen_ws.add(ws)
                web_seeds.append(ws)

    if btih is None and btmh is None:
        raise ValueError("magnet URI missing valid xt=urn:btih: or xt=urn:btmh: infohash")
    if reject_mixed and btih is not None and btmh is not None:
        raise ValueError(
            "mixed btih+btmh hybrid magnet is not supported for ext-btv1-1 "
            "(use a pure BitTorrent v1 magnet or hybrid import)"
        )
    if not allow_v2 and btmh is not None:
        raise ValueError("BitTorrent v2 (urn:btmh) magnet is not supported for ext-btv1-1")

    return ParsedMagnet(
        btih=btih,
        btmh=btmh,
        display_name=display_name,
        trackers=tuple(trackers),
        web_seeds=tuple(web_seeds),
    )
