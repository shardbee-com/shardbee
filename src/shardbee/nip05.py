"""Shared libtorrent-free NIP-05 parsing, refusal rules, and SSRF-safe lookup helper."""

from __future__ import annotations

import contextlib
import http.client
import re
import socket
import ssl
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from shardbee import constants, net, safety

MAX_BADGE_DOMAIN_LEN = 64
MAX_BADGE_NAME_LEN = 32

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NIP05_NAME_RE = re.compile(r"^[a-z0-9._-]+\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


def _extract_host(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return host


_OF_HOST = _extract_host(constants.DEFAULT_OF_API)
_PF_HOST = _extract_host(constants.DEFAULT_PF_API)
_REFUSED_API_HOSTS: tuple[str, ...] = tuple(h for h in (_OF_HOST, _PF_HOST) if h)
DISPOSABLE_BADGE_DOMAINS: frozenset[str] = frozenset({"sslip.io", "nip.io", "lhr.life"})


@dataclass(frozen=True)
class Nip05Result:
    """Typed outcome of a single NIP-05 lookup."""

    kind: str  # "found" | "absent" | "transient"
    pubkey: str | None = None
    detail: str = ""
    error_class: str | None = None


def parse_domain(raw: str) -> str | None:
    """Validate and normalize an ASCII NIP-05 domain (<= 64 chars, >= 2 labels, letter in TLD)."""
    if not isinstance(raw, str) or not raw or not raw.isascii():
        return None
    domain = raw.lower()
    if len(domain) > MAX_BADGE_DOMAIN_LEN:
        return None
    labels = domain.split(".")
    if len(labels) < 2:
        return None
    if not all(_LABEL_RE.match(label) for label in labels):
        return None
    if not any("a" <= ch <= "z" for ch in labels[-1]):
        return None
    try:
        socket.inet_aton(domain)
    except OSError:
        pass
    else:
        return None
    return domain


def parse_address(raw: str) -> tuple[str, str] | None:
    """Parse any valid NIP-05 `name@domain` address (used by `shardbee profile`)."""
    if not isinstance(raw, str) or not raw or not raw.isascii() or "@" not in raw:
        return None
    raw_name, raw_domain = raw.split("@", 1)
    name = raw_name.lower()
    if not _NIP05_NAME_RE.match(name):
        return None
    domain = parse_domain(raw_domain)
    if domain is None:
        return None
    return name, domain


def is_disposable_badge_domain(domain: str) -> bool:
    """Return True if *domain* matches a refused temporary/disposable badge provider."""
    if not isinstance(domain, str) or not domain:
        return False
    low = domain.lower().rstrip(".")
    return any(low == host or low.endswith("." + host) for host in DISPOSABLE_BADGE_DOMAINS)


def _is_reserved_domain(low: str) -> bool:
    if constants.APP_NAME in low:
        return True
    if _OF_HOST and _OF_HOST in low:
        return True
    return any(low == host or low.endswith("." + host) for host in _REFUSED_API_HOSTS)


def is_refused_domain(domain: str) -> bool:
    """Return True if *domain* is reserved/refused for catalog domain badges."""
    if not isinstance(domain, str) or not domain:
        return False
    low = domain.lower().rstrip(".")
    return _is_reserved_domain(low) or is_disposable_badge_domain(low)


def parse_root_claim(raw: str) -> str | None:
    """Return the normalized domain for `_@domain` only, rejecting refused domains."""
    parsed = parse_address(raw)
    if parsed is None:
        return None
    name, domain = parsed
    if name != "_" or is_refused_domain(domain):
        return None
    return domain


def _is_refused_name(name: str) -> bool:
    if constants.APP_NAME in name:
        return True
    return any(host in name for host in _REFUSED_API_HOSTS)


def parse_badge_claim(raw: str, *, allow_disposable: bool = False) -> str | None:
    """Normalize a root (`example.org` / `_@example.org`) or named (`alice@example.org`) claim."""
    if not isinstance(raw, str) or not raw or not raw.isascii():
        return None
    if "@" not in raw:
        domain = parse_domain(raw)
        if domain is None or _is_reserved_domain(domain):
            return None
        if not allow_disposable and is_disposable_badge_domain(domain):
            return None
        return domain
    if raw.count("@") > 1:
        return None
    raw_name, raw_domain = raw.split("@", 1)
    name = raw_name.lower()
    if not name or len(name) > MAX_BADGE_NAME_LEN or not _NIP05_NAME_RE.match(name):
        return None
    domain = parse_domain(raw_domain)
    if domain is None or _is_reserved_domain(domain):
        return None
    if not allow_disposable and is_disposable_badge_domain(domain):
        return None
    if name == "_":
        return domain
    if _is_refused_name(name):
        return None
    return f"{name}@{domain}"


def split_badge_claim(claim: str) -> tuple[str, str]:
    """Split a badge claim into ``(name, domain)``, returning ``_`` for root claims."""
    norm = parse_badge_claim(claim)
    if norm is None:
        raise ValueError(f"invalid badge claim: {claim!r}")
    if "@" in norm:
        name, domain = norm.split("@", 1)
        return name, domain
    return "_", norm


def fetch_name(
    domain: str,
    name: str,
    *,
    timeout_s: float = 5.0,
    max_bytes: int = 65_536,
    resolver: Callable[[str, int], Iterable[str]] | None = None,
    allow_loopback: bool = False,
    base_url: str | None = None,
    source_ip: str | None = None,
) -> Nip05Result:
    """Fetch `/.well-known/nostr.json?name=...` over SSRF-pinned HTTPS without redirects.

    Never calls ``is_refused_domain`` so ``shardbee profile`` can verify ShardBee's own addresses.
    ``base_url`` exists solely for loopback tests; ``http`` is allowed only with
    ``allow_loopback=True``.
    """
    if not isinstance(name, str) or not name or not name.isascii():
        return Nip05Result("absent", None, "invalid NIP-05 name")
    norm_name = name.lower()
    if not _NIP05_NAME_RE.match(norm_name):
        return Nip05Result("absent", None, "invalid NIP-05 name")

    quoted_name = quote(norm_name, safe="")
    if base_url is not None:
        if not isinstance(base_url, str) or not base_url:
            return Nip05Result("transient", None, "invalid base_url", error_class="refused")
        p = urlsplit(base_url)
        scheme = p.scheme.lower()
        if scheme == "http" and not allow_loopback:
            return Nip05Result(
                "transient", None, "http requires allow_loopback=True", error_class="refused"
            )
        allowed_schemes = frozenset({"http", "https"}) if allow_loopback else frozenset({"https"})
        url = f"{base_url.rstrip('/')}/.well-known/nostr.json?name={quoted_name}"
    else:
        norm_domain = parse_domain(domain)
        if norm_domain is None:
            return Nip05Result("absent", None, "invalid NIP-05 domain")
        allowed_schemes = frozenset({"https"})
        url = f"https://{norm_domain}/.well-known/nostr.json?name={quoted_name}"

    eff_timeout = max(0.05, float(timeout_s))
    end_ts = time.monotonic() + eff_timeout
    try:
        with net.open_http_safe(
            "GET",
            url,
            headers={
                "User-Agent": constants.NEUTRAL_USER_AGENT,
                "Accept": "application/json",
            },
            timeout=eff_timeout,
            max_redirects=0,
            return_redirects=True,
            allow_loopback=allow_loopback,
            allowed_schemes=allowed_schemes,
            resolver=resolver,
            deadline_s=eff_timeout,
            source_ip=source_ip,
        ) as (status, _hdrs, resp, _final_url):
            if status in (404, 410):
                return Nip05Result("absent", None, f"HTTP {status}")
            if status != 200:
                return Nip05Result("transient", None, f"HTTP {status}", error_class="http_status")
            sock = getattr(resp, "_shardbee_sock", None)
            read_fn = getattr(resp, "read1", resp.read)
            buf = bytearray()
            chunk_size = min(16_384, max(1024, int(max_bytes)))
            while True:
                rem = end_ts - time.monotonic()
                if rem <= 0:
                    return Nip05Result(
                        "transient", None, "timeout reading body", error_class="remote_timeout"
                    )
                if sock is not None:
                    with contextlib.suppress(OSError):
                        sock.settimeout(max(0.001, rem))
                chunk = read_fn(chunk_size)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    return Nip05Result(
                        "transient",
                        None,
                        f"response exceeds {max_bytes} bytes",
                        error_class="bad_document",
                    )
    except net.EgressBindError as exc:
        return Nip05Result(
            "transient", None, str(exc) or type(exc).__name__, error_class="bind_failed"
        )
    except TimeoutError as exc:
        return Nip05Result(
            "transient", None, str(exc) or type(exc).__name__, error_class="remote_timeout"
        )
    except ssl.SSLError as exc:
        return Nip05Result("transient", None, str(exc) or type(exc).__name__, error_class="tls")
    except safety.DNSResolutionError as exc:
        return Nip05Result("transient", None, str(exc) or type(exc).__name__, error_class="dns")
    except safety.SafetyError as exc:
        return Nip05Result(
            "transient", None, str(exc) or type(exc).__name__, error_class="blocked_address"
        )
    except http.client.HTTPException as exc:
        return Nip05Result(
            "transient", None, str(exc) or type(exc).__name__, error_class="bad_document"
        )
    except OSError as exc:
        return Nip05Result("transient", None, str(exc) or type(exc).__name__, error_class="connect")

    try:
        doc = net.parse_json_bytes_bounded(bytes(buf))
    except ValueError as exc:
        return Nip05Result("transient", None, f"invalid JSON: {exc}", error_class="bad_document")

    if not isinstance(doc, dict) or not isinstance(doc.get("names"), dict):
        return Nip05Result("transient", None, "missing names object", error_class="bad_document")

    raw_pk = doc["names"].get(norm_name)
    if isinstance(raw_pk, str) and _HEX64_RE.match(raw_pk):
        return Nip05Result("found", raw_pk, "ok")
    return Nip05Result("absent", None, "name missing or malformed pubkey")
