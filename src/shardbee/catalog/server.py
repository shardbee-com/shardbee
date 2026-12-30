"""Public, unauthenticated, strictly read-only Catalog HTTP server & SSR shell (D2/D4/D5/D6/D8)."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import html
import importlib.resources
import json
import random
import re
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlencode, urlparse

from aiohttp import web
from aiohttp.web_log import AccessLogger

from shardbee.bounty.donate_recipe import DonationRecipeError, parse_donation_choice
from shardbee.catalog import og
from shardbee.catalog.demo import (
    demo_curators,
    demo_featured_pubkeys,
    demo_trusted_crawlers,
    seed_demo_indexer,
)
from shardbee.catalog.domains import DomainVerifier
from shardbee.catalog.downloads import VALID_ORIGINS
from shardbee.catalog.feed import render_atom, render_feed, render_json_feed
from shardbee.catalog.identity import OFFICIAL_DOMAIN, nostr_json
from shardbee.catalog.indexer import (
    DATASET_FORMAT_LABELS,
    NEEDS_SEEDERS_MAX,
    VALID_DATASET_FORMATS,
    VALID_DATASET_SORTS,
    VALID_MODEL_SORTS,
    CatalogConfig,
    CatalogIndexer,
    format_dataset_rows,
    open_catalog_store,
    parse_pubkey_or_npub,
    scrub_text,
    strip_dataset_prefix,
    validate_catalog_repo_path,
    validate_public_url,
    validate_relay_urls,
)
from shardbee.catalog.llms import render_llms_txt
from shardbee.catalog.metrics import DownloadMetrics
from shardbee.catalog.scraper import (
    TrackerScraper,
    parse_internal_networks,
    validate_internal_trackers,
)
from shardbee.constants import (
    APP_NAME,
    DATASET_REPO_PREFIX,
    DEFAULT_NOSTR_RELAYS,
    PRIMARY_NOSTR_RELAY,
    PRIMARY_TRACKER_ANNOUNCE,
    ROLE_EXT,
    UNSPECIFIED_LICENSE,
)
from shardbee.evm import (
    MAINNET_ESCROW_CHAIN_IDS,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    is_zero_address,
    normalize_evm_address,
)
from shardbee.licenses import UNSPECIFIED_LICENSE_LABEL, display_license_label
from shardbee.nostr.keys import decode_nip19
from shardbee.safety import SafetyError
from shardbee.store import Store

MAX_QUERY_STRING_LEN = 512
MAX_LIMIT = 100
DEFAULT_LIMIT = 24
MAX_OFFSET = 10_000
MAX_CLIENT_BODY_BYTES = 1024
CATALOG_WORKER_MAX_QUEUE = 32
CATALOG_BUSY_RETRY_AFTER_S = 2
_FEED_CACHE_MAX = 32
_FEED_CACHE_TTL_S = 60.0
_FEED_PATHS: dict[str, str] = {
    "rss": "/feed.xml",
    "atom": "/feed.atom",
    "json": "/feed.json",
}
_FEED_CONTENT_TYPES: dict[str, str] = {
    "rss": "application/rss+xml",
    "atom": "application/atom+xml",
    "json": "application/feed+json",
}
FAST_BACKFILL_SLEEP_S = 3.0

CATALOG_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "manifest-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

CATALOG_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CATALOG_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

_STATIC_ALLOWLIST: dict[str, tuple[str, str, str]] = {
    "tokens.css": ("shardbee.ui", "tokens.css", "text/css; charset=utf-8"),
    "catalog.css": ("shardbee.catalog", "catalog.css", "text/css; charset=utf-8"),
    "theme.js": ("shardbee.catalog", "theme.js", "application/javascript; charset=utf-8"),
    "donate.js": ("shardbee.catalog", "donate.js", "application/javascript; charset=utf-8"),
    "claim.js": ("shardbee.catalog", "claim.js", "application/javascript; charset=utf-8"),
    "catalog.js": ("shardbee.catalog", "catalog.js", "application/javascript; charset=utf-8"),
    "share-tech-mono.woff2": ("shardbee.catalog", "share-tech-mono.woff2", "font/woff2"),
    "ibm-plex-mono-400.woff2": ("shardbee.catalog", "ibm-plex-mono-400.woff2", "font/woff2"),
    "ibm-plex-mono-600.woff2": ("shardbee.catalog", "ibm-plex-mono-600.woff2", "font/woff2"),
    "ibm-plex-sans-500.woff2": ("shardbee.catalog", "ibm-plex-sans-500.woff2", "font/woff2"),
    "ibm-plex-sans-600.woff2": ("shardbee.catalog", "ibm-plex-sans-600.woff2", "font/woff2"),
    "favicon.svg": ("shardbee.catalog", "favicon.svg", "image/svg+xml"),
    "favicon.ico": ("shardbee.catalog", "favicon.ico", "image/x-icon"),
    "favicon-32x32.png": ("shardbee.catalog", "favicon-32x32.png", "image/png"),
    "favicon-192x192.png": ("shardbee.catalog", "favicon-192x192.png", "image/png"),
    "apple-touch-icon.png": ("shardbee.catalog", "apple-touch-icon.png", "image/png"),
    "og-card.png": ("shardbee.catalog", "og-card.png", "image/png"),
    "site.webmanifest": (
        "shardbee.catalog",
        "site.webmanifest",
        "application/manifest+json; charset=utf-8",
    ),
}

_VALID_ROLES = frozenset({"own", "pf", "of", ROLE_EXT})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")


class _RedactingAccessLogger(AccessLogger):
    """Emit query-free access logs without client IP or User-Agent (D7/D8)."""

    def log(self, request: web.BaseRequest, response: web.StreamResponse, time: float) -> None:
        if not self.enabled:
            return
        req_line = (
            f"{request.method} {request.path} HTTP/{request.version.major}.{request.version.minor}"
        )
        self.logger.info(
            '%s "%s" %s %s',
            self._format_t(request, response, time),
            req_line,
            response.status,
            response.body_length,
        )


_VALID_BOUNTY_STATUSES = frozenset(
    {
        "scheduled",
        "active",
        "full",
        "paused",
        "claimable",
        "settled",
        "exhausted",
        "closed",
        "expired",
    }
)


def _read_static(pkg: str, filename: str) -> bytes:
    return importlib.resources.files(pkg).joinpath("static", filename).read_bytes()


_STATIC_HASHES: dict[str, str] = {
    name: hashlib.sha256(_read_static(pkg, filename)).hexdigest()[:10]
    for name, (pkg, filename, _ctype) in _STATIC_ALLOWLIST.items()
}


def _static_url(name: str) -> str:
    return f"/static/{name}?v={_STATIC_HASHES[name]}"


def _apply_headers(
    resp: web.StreamResponse, *, cache_control: str = "no-store"
) -> web.StreamResponse:
    for k, v in CATALOG_SECURITY_HEADERS.items():
        resp.headers[k] = v
    resp.headers.setdefault("Cache-Control", cache_control)
    return resp


def _esc_line(text: Any, *, max_len: int = 240) -> str:
    return html.escape(
        scrub_text(str(text) if text is not None else "", max_len=max_len), quote=True
    )


_fmt_bytes = og.fmt_bytes


def _parse_int_param(
    query: Any, name: str, *, default: int, lo: int, hi: int
) -> tuple[int | None, str | None]:
    raw = query.get(name)
    if raw is None or raw == "":
        return default, None
    try:
        val = int(raw)
    except ValueError:
        return None, f"{name} must be an integer"
    if not (lo <= val <= hi):
        return None, f"{name} must be between {lo} and {hi}"
    return val, None


def _parse_bool_param(query: Any, name: str) -> tuple[bool | None, str | None]:
    raw = query.get(name)
    if raw is None or raw == "":
        return None, None
    low = raw.strip().lower()
    if low in ("1", "true", "yes"):
        return True, None
    if low in ("0", "false", "no"):
        return False, None
    return None, f"{name} must be true or false"


def _decode_npub_param(raw: str) -> str | None:
    if not raw or not raw.lower().startswith("npub1") or len(raw) > 96:
        return None
    try:
        hrp, pk = decode_nip19(raw)
    except ValueError:
        return None
    return pk if hrp == "npub" else None


def _canonical_url(public_url: str | None, path_segments: list[str]) -> str | None:
    if not public_url:
        return None
    if not path_segments:
        return f"{public_url}/"
    encoded = "/".join(quote(seg, safe="") for seg in path_segments)
    return f"{public_url}/{encoded}"


BRAND_NAME = "ShardBee"


def _json_ld_script(payload: dict[str, Any] | None) -> str:
    if not payload:
        return ""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    safe = raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'\n  <script type="application/ld+json">{safe}</script>'


def _render_shell(
    *,
    title: str,
    description: str,
    route: str,
    mode: str,
    canonical: str | None,
    noscript_html: str,
    public_url: str | None = None,
    json_ld: dict[str, Any] | None = None,
    og_image: tuple[str, str] | None = None,
    status: int = 200,
    domain_checks: bool = False,
) -> web.Response:
    app_esc = _esc_line(APP_NAME, max_len=64)
    brand_esc = _esc_line(BRAND_NAME, max_len=64)
    title_esc = _esc_line(title, max_len=160)
    desc_esc = _esc_line(description, max_len=280)
    route_esc = _esc_line(route, max_len=64)
    mode_esc = "demo" if mode == "demo" else "live"
    robots_content = "noindex, nofollow" if mode_esc == "demo" else "index, follow"

    og_img_path, og_img_alt_raw = og_image or (
        _static_url("og-card.png"),
        "ShardBee — Open-Weight Models Nobody Can Take Down (BitTorrent + Nostr)",
    )
    og_img_url = f"{public_url}{og_img_path}" if public_url else og_img_path
    og_img_esc = html.escape(og_img_url, quote=True)
    og_img_alt = _esc_line(og_img_alt_raw, max_len=180)

    canon_tags = ""
    if canonical:
        canon_esc = html.escape(canonical, quote=True)
        canon_tags = (
            f'\n  <link rel="canonical" href="{canon_esc}">'
            f'\n  <meta property="og:url" content="{canon_esc}">'
        )
    ld_tag = _json_ld_script(json_ld)

    status_chip = (
        '<span id="demo-banner" class="status-chip status-chip-demo" role="status">'
        '<span class="pulse-dot pulse-amber" aria-hidden="true"></span>'
        '<strong>Demo Catalog</strong><span class="chip-sep" aria-hidden="true">·</span>'
        '<span class="chip-sub">sample data</span>'
        "</span>"
        if mode_esc == "demo"
        else ""
    )

    footer_mode = (
        "Demo Catalog · sample data" if mode_esc == "demo" else "Decentralized AI Model Hub"
    )
    domain_checks_attr = ' data-domain-checks="1"' if domain_checks else ""
    feed_url = f"{public_url}/feed.xml" if (mode_esc == "live" and public_url) else None
    feed_link_tag = (
        '\n  <link rel="alternate" type="application/rss+xml" '
        'title="ShardBee: new model releases" '
        f'href="{html.escape(feed_url, quote=True)}">'
        '\n  <link rel="alternate" type="application/atom+xml" '
        'title="ShardBee: new model releases (Atom)" '
        f'href="{html.escape(f"{public_url}/feed.atom", quote=True)}">'
        '\n  <link rel="alternate" type="application/feed+json" '
        'title="ShardBee: new model releases (JSON Feed)" '
        f'href="{html.escape(f"{public_url}/feed.json", quote=True)}">'
        if feed_url
        else ""
    )
    feed_url_attr = f' data-feed-url="{html.escape(feed_url, quote=True)}"' if feed_url else ""
    footer_rss = '<a href="/feed.xml">RSS</a>' if feed_url else ""

    doc = (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta name="color-scheme" content="dark">\n'
        '  <meta name="theme-color" content="#1a1b26">\n'
        f'  <script src="{_static_url("theme.js")}"></script>\n'
        f'  <meta name="robots" content="{robots_content}">\n'
        f"  <title>{title_esc}</title>\n"
        f'  <meta name="description" content="{desc_esc}">\n'
        '  <meta property="og:type" content="website">\n'
        f'  <meta property="og:site_name" content="{brand_esc}">\n'
        f'  <meta property="og:title" content="{title_esc}">\n'
        f'  <meta property="og:description" content="{desc_esc}">'
        f"{canon_tags}\n"
        f'  <meta property="og:image" content="{og_img_esc}">\n'
        '  <meta property="og:image:type" content="image/png">\n'
        '  <meta property="og:image:width" content="1200">\n'
        '  <meta property="og:image:height" content="630">\n'
        f'  <meta property="og:image:alt" content="{og_img_alt}">\n'
        '  <meta name="twitter:card" content="summary_large_image">\n'
        f'  <meta name="twitter:title" content="{title_esc}">\n'
        f'  <meta name="twitter:description" content="{desc_esc}">\n'
        f'  <meta name="twitter:image" content="{og_img_esc}">\n'
        f'  <meta name="twitter:image:alt" content="{og_img_alt}">\n'
        '  <link rel="icon" href="/favicon.ico" sizes="32x32">\n'
        f'  <link rel="icon" type="image/svg+xml" href="{_static_url("favicon.svg")}">\n'
        f'  <link rel="icon" type="image/png" sizes="32x32" href="{_static_url("favicon-32x32.png")}">\n'
        f'  <link rel="apple-touch-icon" sizes="180x180" href="{_static_url("apple-touch-icon.png")}">\n'
        f'  <link rel="manifest" href="{_static_url("site.webmanifest")}">'
        f"{feed_link_tag}"
        f"{ld_tag}\n"
        '  <link rel="preload" href="/static/share-tech-mono.woff2" as="font" type="font/woff2" crossorigin>\n'
        '  <link rel="preload" href="/static/ibm-plex-sans-500.woff2" as="font" type="font/woff2" crossorigin>\n'
        f'  <link rel="stylesheet" href="{_static_url("tokens.css")}">\n'
        f'  <link rel="stylesheet" href="{_static_url("catalog.css")}">\n'
        "</head>\n"
        "<body>\n"
        '  <a class="skip-link" href="#catalog-main">Skip to content</a>\n'
        f'  <div id="catalog-app" data-app-name="{app_esc}" data-mode="{mode_esc}" data-route="{route_esc}" data-tracker="{html.escape(PRIMARY_TRACKER_ANNOUNCE)}"{domain_checks_attr}{feed_url_attr}>\n'
        '    <header class="topbar">\n'
        '      <div class="topbar-inner">\n'
        '        <a href="/" class="brand" data-nav="1">\n'
        '          <svg class="brand-mark" viewBox="-10 0 238 191" aria-hidden="true"><defs><linearGradient id="sbBrandG" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#65e3a4"/><stop offset="100%" stop-color="#1ca0c7"/></linearGradient></defs><path d="M108.67,49.22h35.16a3.62,3.62,0,0,0,3.22-2l2.76-5.48a3.61,3.61,0,0,0-.22-3.63L125.2,1.6a3.6,3.6,0,0,0-3-1.6H94.63a3.59,3.59,0,0,0-3,1.63L67.7,38.14a3.6,3.6,0,0,0-.2,3.6l2.77,5.5a3.61,3.61,0,0,0,3.22,2Z" fill="url(#sbBrandG)"/><path d="M70.11,138l-.17.33a3.62,3.62,0,0,0,.35,3.81l35.49,46.76a3.6,3.6,0,0,0,5.75,0L147,142.14a3.62,3.62,0,0,0,.35-3.81l-.17-.33a3.61,3.61,0,0,0-3.22-2H73.33A3.61,3.61,0,0,0,70.11,138Z" fill="url(#sbBrandG)"/><path d="M134.28,72.66l4-7.94a3.62,3.62,0,0,0-3.22-5.24H82.28a3.61,3.61,0,0,0-3.22,5.24l4,7.94a3.59,3.59,0,0,0,3.22,2h44.77A3.59,3.59,0,0,0,134.28,72.66Z" fill="#5ee09e"/><path d="M92.79,93l-2.67,5.29a1.2,1.2,0,0,0,1.08,1.74h35a1.2,1.2,0,0,0,1.08-1.74L124.56,93a1.17,1.17,0,0,1,0-1.09l2.67-5.29a1.21,1.21,0,0,0-1.08-1.75H91.2a1.21,1.21,0,0,0-1.08,1.75l2.67,5.29A1.23,1.23,0,0,1,92.79,93Z" fill="#35c79b"/><path d="M83,112.45l-4,7.94a3.61,3.61,0,0,0,3.22,5.23h52.92a3.61,3.61,0,0,0,3.23-5.23l-4-7.94a3.6,3.6,0,0,0-3.22-2H86.22A3.6,3.6,0,0,0,83,112.45Z" fill="#22a8c4"/><path d="M19.55,58.33 Q18.00,56.00 20.80,56.00 L59.20,56.00 Q62.00,56.00 63.36,58.45 L75.64,80.55 Q77.00,83.00 74.20,83.00 L38.80,83.00 Q36.00,83.00 34.45,80.67 Z" fill="#65e3a4"/><path d="M183.13,80.67 Q181.58,83.00 178.78,83.00 L143.38,83.00 Q140.58,83.00 141.94,80.55 L154.22,58.45 Q155.58,56.00 158.38,56.00 L196.78,56.00 Q199.58,56.00 198.03,58.33 Z" fill="#65e3a4"/><path d="M-2.00,94.46 Q-4.00,92.50 -2.00,90.54 L19.50,69.46 Q21.50,67.50 22.79,69.98 L33.21,90.02 Q34.50,92.50 33.21,94.98 L22.79,115.02 Q21.50,117.50 19.50,115.54 Z" fill="#3cd19d"/><path d="M198.08,115.54 Q196.08,117.50 194.79,115.02 L184.37,94.98 Q183.08,92.50 184.37,90.02 L194.79,69.98 Q196.08,67.50 198.08,69.46 L219.58,90.54 Q221.58,92.50 219.58,94.46 Z" fill="#3cd19d"/><path d="M34.45,104.33 Q36.00,102.00 38.80,102.00 L74.20,102.00 Q77.00,102.00 75.64,104.45 L63.36,126.55 Q62.00,129.00 59.20,129.00 L20.80,129.00 Q18.00,129.00 19.55,126.67 Z" fill="#21abc7"/><path d="M198.03,126.67 Q199.58,129.00 196.78,129.00 L158.38,129.00 Q155.58,129.00 154.22,126.55 L141.94,104.45 Q140.58,102.00 143.38,102.00 L178.78,102.00 Q181.58,102.00 183.13,104.33 Z" fill="#21abc7"/></svg>\n'
        f'          <span class="brand-name">{app_esc}</span>\n'
        '          <span class="beta-pill">BETA</span>\n'
        "        </a>\n"
        '        <nav class="nav-links" aria-label="Primary">\n'
        '          <a href="/" class="nav-link" data-nav="1" data-route="home">Overview</a>\n'
        '          <a href="/models" class="nav-link" data-nav="1" data-route="models">Models</a>\n'
        '          <a href="/datasets" class="nav-link" data-nav="1" data-route="datasets">Datasets</a>\n'
        '          <a href="/bounties" class="nav-link" data-nav="1" data-route="bounties">Bounties</a>\n'
        '          <a href="/claim" class="nav-link" data-nav="1" data-route="claim">Claim</a>\n'
        '          <a href="/publish" class="nav-link" data-nav="1" data-route="publish">Publish</a>\n'
        '          <a href="/interop" class="nav-link" data-nav="1" data-route="interop">Interop</a>\n'
        "        </nav>\n"
        '        <div class="topbar-right">\n'
        f"          {status_chip}\n"
        '          <button type="button" id="theme-toggle" class="theme-toggle" aria-label="Dark mode" aria-pressed="true" title="Switch light / dark theme"><svg class="theme-icon" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" focusable="false"><mask id="theme-moon-mask" maskUnits="userSpaceOnUse" x="0" y="0" width="24" height="24"><rect x="0" y="0" width="24" height="24" fill="#fff"/><circle class="theme-icon-bite" cx="31" cy="-7" r="6.5" fill="#000"/></mask><g mask="url(#theme-moon-mask)"><circle class="theme-icon-core" cx="12" cy="12" r="5" fill="currentColor"/></g><g class="theme-icon-rays" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 1.5v2.2M12 20.3v2.2M1.5 12h2.2M20.3 12h2.2M4.6 4.6l1.6 1.6M17.8 17.8l1.6 1.6M4.6 19.4l1.6-1.6M17.8 6.2l1.6-1.6"/></g></svg></button>\n'
        '          <a href="/bounties" class="btn btn-amber btn-sm topbar-cta" data-nav="1">Seed &amp; Earn →</a>\n'
        "        </div>\n"
        "      </div>\n"
        "    </header>\n"
        '    <main id="catalog-main" class="container" tabindex="-1">\n'
        f'      <noscript><div class="card noscript-card">{noscript_html}</div></noscript>\n'
        "    </main>\n"
        '    <footer class="footer">\n'
        '      <div class="footer-inner">\n'
        f"        <span><strong>{app_esc}</strong> · Open-weight models shared peer-to-peer over BitTorrent and signed on Nostr · Read-only public index</span>\n"
        '        <span class="footer-links">'
        f"<span>{footer_mode}</span>"
        f'<button type="button" id="network-toggle" class="footer-net-btn" aria-expanded="false" aria-controls="network-drawer">Network · {len(DEFAULT_NOSTR_RELAYS)} relays</button>'
        '<a href="/models" data-nav="1">Models</a>'
        '<a href="/datasets" data-nav="1">Datasets</a>'
        '<a href="/needs-seeders" data-nav="1">Needs seeders</a>'
        '<a href="/bounties" data-nav="1">Bounties</a>'
        '<a href="/claim" data-nav="1">Claim</a>'
        '<a href="/publish" data-nav="1">Publish</a>'
        '<a href="/interop" data-nav="1">Interop</a>'
        f"{footer_rss}"
        "</span>\n"
        "      </div>\n"
        '      <div id="network-drawer" class="network-drawer hidden" role="region" aria-label="Network relays"></div>\n'
        "    </footer>\n"
        '    <div id="toast" class="toast hidden" role="status" aria-live="polite"></div>\n'
        "  </div>\n"
        '  <template id="tpl-verified-check"><svg class="badge-seal" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor" opacity="0.22"/><circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M5 8.1l2 2.1 4.1-4.3" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></template>\n'
        '  <template id="tpl-verified-creator"><svg class="badge-seal" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M8 1.2l1.8 1.4 2.3-.2.8 2.1 2 1.2-.5 2.3.5 2.3-2 1.2-.8 2.1-2.3-.2L8 14.8l-1.8-1.4-2.3.2-.8-2.1-2-1.2.5-2.3-.5-2.3 2-1.2.8-2.1 2.3.2Z" fill="currentColor" opacity="0.24" stroke="currentColor" stroke-width="1.15" stroke-linejoin="round"/><path d="M5.2 8.2l1.9 1.9 3.8-4" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/></svg></template>\n'
        f'  <script src="{_static_url("donate.js")}" defer></script>\n'
        f'  <script src="{_static_url("claim.js")}" defer></script>\n'
        f'  <script src="{_static_url("catalog.js")}" defer></script>\n'
        "</body>\n"
        "</html>\n"
    )
    return web.Response(text=doc, status=status, content_type="text/html", charset="utf-8")


class _CatalogBusyError(Exception):
    """Raised when the single catalog worker wait queue is full."""


class CatalogServer:
    """Public read-only catalog HTTP server with background Nostr sync in cleanup_ctx."""

    def __init__(
        self,
        config: CatalogConfig,
        *,
        store: Store | None = None,
        clock: Callable[[], float] = time.time,
        start_sync_loop: bool = True,
        start_scrape_loop: bool | None = None,
        start_domain_loop: bool | None = None,
    ) -> None:
        if config.mode not in ("live", "demo"):
            raise ValueError(f"invalid mode: {config.mode!r}")
        if config.mode == "demo" and (
            config.db_path != ":memory:"
            or config.relays
            or config.internal_trackers
            or config.metrics_dir
        ):
            raise ValueError(
                "--demo mode cannot be combined with --db, --relay, --internal-tracker-scrape, or --metrics-dir"
            )
        validated_public_url = validate_public_url(config.public_url)
        validated_relays = (
            validate_relay_urls(config.relays, allow_loopback=config.allow_loopback)
            if config.relays
            else ()
        )
        featured = (
            config.featured_pubkeys or demo_featured_pubkeys()
            if config.mode == "demo"
            else config.featured_pubkeys
        )
        trusted_crawlers = (
            config.trusted_crawlers or demo_trusted_crawlers()
            if config.mode == "demo"
            else config.trusted_crawlers
        )
        curators = config.curators or demo_curators() if config.mode == "demo" else config.curators
        scrape_enabled = False if config.mode == "demo" else bool(config.scrape_enabled)
        validated_internal = (
            validate_internal_trackers(config.internal_trackers)
            if (scrape_enabled and config.internal_trackers)
            else ()
        )
        self.config = CatalogConfig(
            mode=config.mode,
            host=config.host,
            port=config.port,
            db_path=":memory:" if config.mode == "demo" else config.db_path,
            relays=validated_relays,
            sync_interval_s=config.sync_interval_s,
            public_url=validated_public_url,
            featured_pubkeys=featured,
            ignored_pubkeys=config.ignored_pubkeys,
            verified_creators=config.verified_creators,
            trusted_crawlers=trusted_crawlers,
            curators=curators,
            torrent_blob_dir=None if config.mode == "demo" else config.torrent_blob_dir,
            official_registry_path=config.official_registry_path,
            scrape_enabled=scrape_enabled,
            scrape_interval_s=config.scrape_interval_s,
            scrape_external_trackers=config.scrape_external_trackers,
            primary_scrape_url=config.primary_scrape_url,
            scrape_stale_after_s=config.scrape_stale_after_s,
            internal_trackers=validated_internal,
            internal_tracker_networks=config.internal_tracker_networks,
            metrics_dir=None if config.mode == "demo" else config.metrics_dir,
            verify_publisher_domains=(
                False if config.mode == "demo" else bool(config.verify_publisher_domains)
            ),
            small_release_max_bytes=(
                None if config.mode == "demo" else config.small_release_max_bytes
            ),
            allow_loopback=config.allow_loopback,
            relay_timeout_s=config.relay_timeout_s,
            max_msg_size=config.max_msg_size,
            max_events_per_query=config.max_events_per_query,
            max_bytes_per_query=config.max_bytes_per_query,
            cycle_max_events=config.cycle_max_events,
            cycle_max_bytes=config.cycle_max_bytes,
            max_db_manifests=config.max_db_manifests,
            max_db_bounties=config.max_db_bounties,
            max_db_bounty_events=config.max_db_bounty_events,
            max_manifests_per_publisher=config.max_manifests_per_publisher,
            max_manifests_per_exempt_publisher=config.max_manifests_per_exempt_publisher,
            exempt_manifest_reserve=config.exempt_manifest_reserve,
            max_refs_per_publisher=config.max_refs_per_publisher,
            max_refs_per_exempt_publisher=config.max_refs_per_exempt_publisher,
            exempt_refs_reserve=config.exempt_refs_reserve,
            max_bounties_per_sponsor=config.max_bounties_per_sponsor,
            max_bounty_children_per_sponsor=config.max_bounty_children_per_sponsor,
            donation_publisher=config.donation_publisher,
            public_verifiers=config.public_verifiers,
            max_bounties_per_donation_publisher=config.max_bounties_per_donation_publisher,
            max_bounty_children_per_donation_publisher=config.max_bounty_children_per_donation_publisher,
        )
        self._owns_store = store is None
        self._clock = clock
        self._feed_cache: OrderedDict[
            tuple[str, str, str, int, int], tuple[int, float, bytes, str]
        ] = OrderedDict()
        self.store = (
            store
            if store is not None
            else open_catalog_store(self.config.db_path, mode=self.config.mode)
        )
        self.indexer = CatalogIndexer(self.store, self.config, clock=clock)
        if self.config.mode == "live" and self.config.verify_publisher_domains:
            self.indexer.set_publisher_domains(
                self.store.verified_publisher_domains(float(clock()))
            )
        self.domain_verifier: DomainVerifier | None = (
            DomainVerifier(
                self.store,
                self.indexer,
                self.config,
                clock=clock,
                run_db=self._run_bg_work,
            )
            if self.config.mode == "live" and self.config.verify_publisher_domains
            else None
        )
        self.metrics: DownloadMetrics | None
        self._metrics_executor: ThreadPoolExecutor | None
        if self.config.mode == "live":
            self.metrics = DownloadMetrics(
                self.store,
                metrics_dir=self.config.metrics_dir,
                tracker_ids=[tid for tid, _host in self.config.internal_trackers],
                clock=clock,
            )
            self.indexer.metrics = self.metrics
            self._metrics_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="metrics")
        else:
            self.metrics = None
            self._metrics_executor = None
        self.scraper: TrackerScraper | None = (
            TrackerScraper(
                self.store,
                primary_scrape_url=self.config.primary_scrape_url,
                scrape_external_trackers=self.config.scrape_external_trackers,
                stale_after_s=self.config.scrape_stale_after_s,
                allow_loopback=self.config.allow_loopback,
                clock=clock,
                internal_trackers=self.config.internal_trackers,
                internal_allowed_networks=parse_internal_networks(
                    self.config.internal_tracker_networks
                ),
                metrics=self.metrics,
                run_metrics_io=self._run_metrics_io,
            )
            if self.config.mode == "live" and self.config.scrape_enabled
            else None
        )
        if self.config.mode == "demo":
            seed_demo_indexer(self.indexer)
        self._start_sync_loop = start_sync_loop
        self._start_scrape_loop = (
            start_sync_loop if start_scrape_loop is None else bool(start_scrape_loop)
        )
        self._start_domain_loop = (
            start_sync_loop if start_domain_loop is None else bool(start_domain_loop)
        )
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self.port: int = config.port
        self._worker: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="shardbee-catalog"
        )
        self._worker_inflight: int = 0
        self._worker_max_queue: int = CATALOG_WORKER_MAX_QUEUE
        self._og_cache = og.OgCardCache()
        self._scrape_trigger: asyncio.Event | None = None

    async def _run_work(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        worker = self._worker
        if worker is None:
            raise RuntimeError("catalog server is closed")
        if self._worker_inflight >= 1 + self._worker_max_queue:
            raise _CatalogBusyError()
        self._worker_inflight += 1
        try:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(worker, functools.partial(fn, *args, **kwargs))
        finally:
            self._worker_inflight -= 1

    async def _run_metrics_io(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        executor = self._metrics_executor
        if executor is None:
            return await asyncio.to_thread(fn, *args, **kwargs)
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(executor, functools.partial(fn, *args, **kwargs))

    def close(self) -> None:
        self._og_cache.close()
        if self.domain_verifier is not None:
            self.domain_verifier.close()
        metrics_exec = self._metrics_executor
        if metrics_exec is not None:
            self._metrics_executor = None
            metrics_exec.shutdown(wait=False)
        worker = self._worker
        if worker is not None:
            self._worker = None
            worker.shutdown(wait=True)
        if self._owns_store:
            self.store.close()
            self._owns_store = False

    def _is_json_path(self, path: str) -> bool:
        return path.startswith("/api/") or path in ("/healthz", "/readyz")

    def _error_response(self, req: web.Request, status: int, message: str) -> web.Response:
        if self._is_json_path(req.path):
            resp = web.json_response({"error": message}, status=status)
        elif req.path.startswith(("/static/", "/og/")) or req.path in (
            "/robots.txt",
            "/feed.xml",
            "/feed.atom",
            "/feed.json",
            "/llms.txt",
        ):
            resp = web.Response(text=message, status=status, content_type="text/plain")
        else:
            ns = f'<h1>{status} — {_esc_line(message)}</h1><p><a href="/">Return to catalog</a></p>'
            resp = _render_shell(
                title=f"{status} · {APP_NAME}",
                description=message,
                route="error",
                mode=self.config.mode,
                canonical=None,
                noscript_html=ns,
                status=status,
                domain_checks=self.config.verify_publisher_domains,
            )
        if status == 405:
            resp.headers["Allow"] = "GET, HEAD"
        return _apply_headers(resp, cache_control="no-store")

    def build_app(self) -> web.Application:
        @web.middleware
        async def _security_middleware(req: web.Request, handler: Any) -> web.StreamResponse:
            if req.method not in ("GET", "HEAD"):
                return self._error_response(req, 405, "method not allowed")
            if "Transfer-Encoding" in req.headers:
                resp = self._error_response(req, 400, "request body not allowed")
                resp.force_close()
                return resp
            raw_cl = req.headers.get("Content-Length")
            if raw_cl is not None:
                try:
                    cl_val = int(raw_cl)
                except ValueError:
                    resp = self._error_response(req, 400, "invalid Content-Length")
                    resp.force_close()
                    return resp
                if cl_val < 0:
                    resp = self._error_response(req, 400, "invalid Content-Length")
                    resp.force_close()
                    return resp
                if cl_val > 0:
                    resp = self._error_response(req, 400, "request body not allowed")
                    resp.force_close()
                    return resp
            if req.can_read_body:
                resp = self._error_response(req, 400, "request body not allowed")
                resp.force_close()
                return resp
            raw_qs = req.raw_path.partition("?")[2]
            if len(req.query_string) > MAX_QUERY_STRING_LEN or len(raw_qs) > MAX_QUERY_STRING_LEN:
                return self._error_response(req, 400, "query string exceeds 512 character limit")
            try:
                resp = await handler(req)
            except _CatalogBusyError:
                resp = self._error_response(req, 503, "catalog busy; retry shortly")
                resp.headers["Retry-After"] = str(CATALOG_BUSY_RETRY_AFTER_S)
                return resp
            except web.HTTPMethodNotAllowed:
                return self._error_response(req, 405, "method not allowed")
            except web.HTTPNotFound:
                return self._error_response(req, 404, "not found")
            except web.HTTPException as exc:
                return self._error_response(req, exc.status, exc.reason.lower())
            except Exception:
                return self._error_response(req, 500, "internal server error")
            default_cc = (
                "no-store"
                if req.path in ("/healthz", "/readyz", "/api/v1/donations/prepare")
                else (
                    "public, max-age=300"
                    if req.path.startswith("/static/")
                    else "public, max-age=30"
                )
            )
            resp = _apply_headers(resp, cache_control=default_cc)
            if req.path == "/.well-known/nostr.json" and resp.status == 200:
                resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
            return resp

        app = web.Application(
            middlewares=[_security_middleware], client_max_size=MAX_CLIENT_BODY_BYTES
        )

        # Static & utility routes
        app.router.add_get("/healthz", self._handle_healthz)
        app.router.add_get("/readyz", self._handle_readyz)
        app.router.add_get("/robots.txt", self._handle_robots)
        app.router.add_get("/sitemap.xml", self._handle_sitemap)
        app.router.add_get("/feed.xml", self._handle_feed)
        app.router.add_get("/feed.atom", self._handle_feed_atom)
        app.router.add_get("/feed.json", self._handle_feed_json)
        app.router.add_get("/llms.txt", self._handle_llms_txt)
        app.router.add_get("/.well-known/nostr.json", self._handle_nostr_json)
        app.router.add_get("/favicon.ico", self._handle_root_favicon)
        app.router.add_get("/apple-touch-icon.png", self._handle_root_apple_icon)
        app.router.add_get("/static/{name}", self._handle_static)
        app.router.add_get("/static/{tail:.+}", self._handle_static_404)
        app.router.add_get("/og/models/{npub}/{rev}/{tail:.+}", self._handle_model_og)
        app.router.add_get("/og/datasets/{npub}/{rev}/{tail:.+}", self._handle_dataset_og)

        # JSON API v1 routes (register /latest and /release.torrent BEFORE greedy model detail route!)
        app.router.add_get("/api/v1/stats", self._api_stats)
        app.router.add_get("/api/v1/models", self._api_models)
        app.router.add_get("/api/v1/models/latest", self._api_models_latest)
        app.router.add_get(
            "/api/v1/models/{npub}/{repo:.+}/release.torrent", self._api_model_torrent
        )
        app.router.add_get("/api/v1/models/{npub}/{repo:.+}", self._api_model_detail)
        app.router.add_get("/api/v1/datasets", self._api_datasets)
        app.router.add_get(
            "/api/v1/datasets/{npub}/{name:.+}/release.torrent", self._api_dataset_torrent
        )
        app.router.add_get("/api/v1/datasets/{npub}/{name:.+}", self._api_dataset_detail)
        app.router.add_get("/api/v1/torrents/{name}", self._api_torrent_blob)
        app.router.add_get("/api/v1/bounties", self._api_bounties)
        app.router.add_get("/api/v1/bounties/{bounty_id}", self._api_bounty_detail)
        app.router.add_get("/api/v1/donations/prepare", self._api_donations_prepare)
        app.router.add_get("/api/v1/publishers/{npub}", self._api_publisher)

        # SSR HTML routes
        app.router.add_get("/", self._html_home)
        app.router.add_get("/models", self._html_models)
        app.router.add_get("/models/{npub}/{repo:.+}", self._html_model_detail)
        app.router.add_get("/datasets", self._html_datasets)
        app.router.add_get("/datasets/{npub}/{name:.+}", self._html_dataset_detail)
        app.router.add_get("/needs-seeders", self._html_needs_seeders)
        app.router.add_get("/bounties", self._html_bounties)
        app.router.add_get("/bounties/{bounty_id}", self._html_bounty_detail)
        app.router.add_get("/claim", self._html_claim)
        app.router.add_get("/earn", self._handle_earn_redirect)
        app.router.add_get("/publish", self._html_publish)
        app.router.add_get("/publishers/{npub}", self._html_publisher)
        app.router.add_get("/interop", self._html_interop)

        if self.config.mode == "live" and self.metrics is not None:
            app.cleanup_ctx.append(self._metrics_background_ctx)
        if self._start_sync_loop and self.config.mode == "live" and self.config.relays:
            app.cleanup_ctx.append(self._sync_background_ctx)
        if self._start_scrape_loop and self.scraper is not None:
            app.cleanup_ctx.append(self._scrape_background_ctx)
        if self._start_domain_loop and self.domain_verifier is not None:
            app.cleanup_ctx.append(self._domain_background_ctx)
        return app

    async def _metrics_background_ctx(self, _app: web.Application) -> AsyncIterator[None]:
        metrics = self.metrics
        assert metrics is not None
        stop_ev = asyncio.Event()

        async def _loop() -> None:
            while not stop_ev.is_set():
                with contextlib.suppress(Exception):
                    await self._run_metrics_io(metrics.tick)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop_ev.wait(), timeout=30.0)

        task = asyncio.create_task(_loop())
        try:
            yield
        finally:
            stop_ev.set()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            if self._metrics_executor is not None:
                with contextlib.suppress(TimeoutError, Exception):
                    await asyncio.wait_for(self._run_metrics_io(metrics.tick), timeout=10.0)

    async def _scrape_background_ctx(self, _app: web.Application) -> AsyncIterator[None]:
        scraper = self.scraper
        assert scraper is not None
        trigger = asyncio.Event()
        self._scrape_trigger = trigger

        async def _loop() -> None:
            while True:
                trigger.clear()
                prev_key = self.indexer.home_cache_key()
                scrape_res = None
                with contextlib.suppress(Exception):
                    scrape_res = await scraper.scrape_once()
                if scrape_res is not None and self.indexer.home_cache_key() != prev_key:
                    with contextlib.suppress(Exception):
                        await self._run_bg_work(self.indexer.warm_home_caches)
                base = max(1.0, float(self.config.scrape_interval_s))
                jitter = random.uniform(0.0, min(30.0, base * 0.1))
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(trigger.wait(), timeout=base + jitter)

        task = asyncio.create_task(_loop())
        try:
            yield
        finally:
            self._scrape_trigger = None
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def _domain_background_ctx(self, _app: web.Application) -> AsyncIterator[None]:
        verifier = self.domain_verifier
        assert verifier is not None

        async def _loop() -> None:
            while True:
                prev_key = self.indexer.home_cache_key()
                with contextlib.suppress(Exception):
                    await verifier.tick()
                if self.indexer.home_cache_key() != prev_key:
                    with contextlib.suppress(Exception):
                        await self._run_bg_work(self.indexer.warm_home_caches)
                await asyncio.sleep(verifier.tick_interval_s)

        task = asyncio.create_task(_loop())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            verifier.close()

    async def _run_bg_work(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._worker, lambda: fn(*args, **kwargs))

    async def _sync_background_ctx(self, _app: web.Application) -> AsyncIterator[None]:
        async def _loop() -> None:
            while True:
                was_ready = self.indexer.is_ready()
                prev_key = self.indexer.home_cache_key()
                sync_res = None
                with contextlib.suppress(Exception):
                    sync_res = await self.indexer.sync_once(run_sync_work=self._run_bg_work)
                if (
                    sync_res is not None
                    and not sync_res.backfill_pending
                    and (
                        self.indexer.home_cache_key() != prev_key
                        or (not was_ready and self.indexer.is_ready())
                    )
                ):
                    with contextlib.suppress(Exception):
                        await self._run_bg_work(self.indexer.warm_home_caches)
                if not was_ready and self.indexer.is_ready() and self._scrape_trigger is not None:
                    self._scrape_trigger.set()
                base = max(1.0, float(self.config.sync_interval_s))
                if sync_res is not None and (
                    (sync_res.backfill_pending and sync_res.made_progress)
                    or (sync_res.voucher_backfill_pending and sync_res.voucher_made_progress)
                ):
                    sleep_s = min(float(FAST_BACKFILL_SLEEP_S), base)
                else:
                    jitter = random.uniform(0.0, min(30.0, base * 0.1))
                    sleep_s = base + jitter
                await asyncio.sleep(sleep_s)

        task = asyncio.create_task(_loop())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    # --- Utility & static handlers ---

    async def _handle_healthz(self, _req: web.Request) -> web.Response:
        health = self.indexer.get_health()
        health["scrape"] = (
            self.scraper.health_summary()
            if self.scraper is not None
            else {"enabled": False, "last_scrape_at": None}
        )
        health["download_metrics"] = (
            self.metrics.health()
            if self.metrics is not None
            else {
                "enabled": False,
                "internal_trackers_ok": 0,
                "internal_trackers_total": 0,
                "snapshot_dir": "disabled",
                "peer_snapshots": 0,
                "last_flush_at": None,
            }
        )
        health["domain_checks"] = (
            self.domain_verifier.health()
            if self.domain_verifier is not None
            else {
                "enabled": False,
                "egress": "disabled",
                "last_failure": None,
                "last_ok_at": None,
            }
        )
        return web.json_response(health, headers={"Cache-Control": "no-store"})

    async def _handle_readyz(self, _req: web.Request) -> web.Response:
        ready = self.indexer.is_ready()
        return web.json_response(
            {
                "ready": ready,
                "mode": self.config.mode,
                "backfill_pending": self.indexer.has_backfill_pending(),
            },
            status=200 if ready else 503,
            headers={"Cache-Control": "no-store"},
        )

    async def _handle_robots(self, _req: web.Request) -> web.Response:
        if self.config.mode == "demo":
            body = "User-agent: *\nDisallow: /\n"
        else:
            body = (
                "User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /healthz\nDisallow: /readyz\n"
            )
            if self.config.public_url:
                body += f"Sitemap: {self.config.public_url}/sitemap.xml\n"
        return web.Response(text=body, content_type="text/plain", charset="utf-8")

    async def _handle_sitemap(self, req: web.Request) -> web.Response:
        if self.config.mode == "demo" or not self.config.public_url:
            return self._error_response(req, 404, "not found")
        base = self.config.public_url
        urls: list[tuple[str, str | None]] = [
            (f"{base}/", None),
            (f"{base}/models", None),
            (f"{base}/datasets", None),
            (f"{base}/needs-seeders", None),
            (f"{base}/bounties", None),
            (f"{base}/claim", None),
            (f"{base}/publish", None),
            (f"{base}/interop", None),
        ]

        def _load_sitemap() -> tuple[
            list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]
        ]:
            ds_items: list[dict[str, Any]] = []
            for off in range(0, 500, 100):
                page = self.indexer.list_datasets(limit=100, offset=off)["items"]
                ds_items.extend(page)
                if len(page) < 100:
                    break
            return (
                self.indexer.list_models(limit=500)["items"],
                ds_items,
                self.indexer.list_bounties(limit=200)["items"],
            )

        models_items, datasets_items, bounties_items = await self._run_work(_load_sitemap)
        for m in models_items:
            segs = [quote(s, safe="") for s in m["repo"].split("/")]
            loc = f"{base}/models/{quote(m['npub'], safe='')}/{'/'.join(segs)}"
            ts = m.get("updated_at") or m.get("created_at")
            lastmod = (
                datetime.fromtimestamp(int(ts), tz=UTC).strftime("%Y-%m-%d")
                if isinstance(ts, (int, float)) and ts > 0
                else None
            )
            urls.append((loc, lastmod))
        for d in datasets_items:
            segs = [quote(s, safe="") for s in d["name"].split("/")]
            loc = f"{base}/datasets/{quote(d['npub'], safe='')}/{'/'.join(segs)}"
            ts = d.get("updated_at")
            lastmod = (
                datetime.fromtimestamp(int(ts), tz=UTC).strftime("%Y-%m-%d")
                if isinstance(ts, (int, float)) and ts > 0
                else None
            )
            urls.append((loc, lastmod))
        for b in bounties_items:
            loc = f"{base}/bounties/{quote(b['bounty_id'], safe='')}"
            ts = b.get("created_at")
            lastmod = (
                datetime.fromtimestamp(int(ts), tz=UTC).strftime("%Y-%m-%d")
                if isinstance(ts, (int, float)) and ts > 0
                else None
            )
            urls.append((loc, lastmod))
        entries = []
        for loc, lastmod in urls:
            lm = f"<lastmod>{lastmod}</lastmod>" if lastmod else ""
            entries.append(f"  <url><loc>{html.escape(loc, quote=True)}</loc>{lm}</url>")
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            + "\n".join(entries)
            + "\n</urlset>\n"
        )
        return web.Response(
            text=xml,
            content_type="application/xml",
            charset="utf-8",
            headers={"Cache-Control": "public, max-age=300"},
        )

    @staticmethod
    def _build_feed_self_url(
        public_url: str,
        fmt: str,
        *,
        q: str,
        origin: str,
        max_gb: int,
        limit: int,
    ) -> str:
        base = public_url.rstrip("/")
        path = _FEED_PATHS[fmt]
        qs_items: list[tuple[str, str]] = []
        if q:
            qs_items.append(("q", q))
        if origin:
            qs_items.append(("origin", origin))
        if max_gb != 25:
            qs_items.append(("max_gb", str(max_gb)))
        if limit != 20:
            qs_items.append(("limit", str(limit)))
        if not qs_items:
            return f"{base}{path}"
        return f"{base}{path}?{urlencode(qs_items)}"

    @staticmethod
    def _feed_response(req: web.Request, *, fmt: str, body: bytes, etag_token: str) -> web.Response:
        headers = {
            "Cache-Control": "public, max-age=60",
            "ETag": f'"{etag_token}"',
        }
        if req.headers.get("If-None-Match", "").strip() == "*":
            return web.Response(status=304, headers=headers)
        try:
            inm = req.if_none_match
        except ValueError:
            inm = None
        if inm and any(tag.value == etag_token for tag in inm):
            return web.Response(status=304, headers=headers)
        return web.Response(
            body=body,
            content_type=_FEED_CONTENT_TYPES[fmt],
            charset="utf-8",
            headers=headers,
        )

    async def _handle_feed_atom(self, req: web.Request) -> web.Response:
        return await self._handle_feed(req, fmt="atom")

    async def _handle_feed_json(self, req: web.Request) -> web.Response:
        return await self._handle_feed(req, fmt="json")

    async def _handle_feed(self, req: web.Request, *, fmt: str = "rss") -> web.Response:
        if self.config.mode == "demo" or not self.config.public_url:
            return self._error_response(req, 404, "not found")
        q = scrub_text(req.query.get("q", ""), max_len=200)
        origin = req.query.get("origin", "").strip().lower()
        if origin and origin not in VALID_ORIGINS:
            return self._error_response(req, 400, "invalid origin filter")
        max_gb, err = _parse_int_param(req.query, "max_gb", default=25, lo=0, hi=100_000)
        if err or max_gb is None:
            return self._error_response(req, 400, err or "invalid max_gb")
        limit, err = _parse_int_param(req.query, "limit", default=20, lo=1, hi=50)
        if err or limit is None:
            return self._error_response(req, 400, err or "invalid limit")

        cache_key = (fmt, q, origin, max_gb, limit)
        ingest_gen = self.indexer.home_cache_key()[0]
        now_ts = float(self._clock())
        cached = self._feed_cache.get(cache_key)
        if cached is not None:
            c_gen, c_exp, c_body, c_etag = cached
            if c_gen == ingest_gen and now_ts < c_exp:
                self._feed_cache.move_to_end(cache_key)
                return self._feed_response(req, fmt=fmt, body=c_body, etag_token=c_etag)

        items = await self._run_work(
            self.indexer.list_feed_items, q=q, origin=origin, max_gb=max_gb, limit=limit
        )
        if fmt == "rss":
            body = render_feed(public_url=self.config.public_url, items=items, max_gb=max_gb)
        else:
            self_url = self._build_feed_self_url(
                self.config.public_url, fmt, q=q, origin=origin, max_gb=max_gb, limit=limit
            )
            if fmt == "atom":
                body = render_atom(
                    public_url=self.config.public_url,
                    self_url=self_url,
                    items=items,
                    max_gb=max_gb,
                )
            else:
                body = render_json_feed(
                    public_url=self.config.public_url,
                    self_url=self_url,
                    items=items,
                    max_gb=max_gb,
                )
        etag_token = hashlib.sha256(body).hexdigest()[:32]
        self._feed_cache[cache_key] = (
            ingest_gen,
            float(self._clock()) + _FEED_CACHE_TTL_S,
            body,
            etag_token,
        )
        self._feed_cache.move_to_end(cache_key)
        while len(self._feed_cache) > _FEED_CACHE_MAX:
            self._feed_cache.popitem(last=False)
        return self._feed_response(req, fmt=fmt, body=body, etag_token=etag_token)

    async def _handle_llms_txt(self, req: web.Request) -> web.Response:
        if self.config.mode == "demo":
            return self._error_response(req, 404, "not found")
        stats = self.indexer.cached_overview()
        if stats is None:
            stats = await self._run_work(self.indexer.get_stats)
        body = render_llms_txt(
            public_url=self.config.public_url,
            stats=stats,
            external_trackers=self.config.scrape_external_trackers,
        )
        return web.Response(
            text=body,
            content_type="text/plain",
            charset="utf-8",
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def _handle_nostr_json(self, req: web.Request) -> web.Response:
        if (
            self.config.mode != "live"
            or not self.config.public_url
            or (urlparse(self.config.public_url).hostname or "").lower() != OFFICIAL_DOMAIN
        ):
            return self._error_response(req, 404, "not found")
        payload = nostr_json(req.query.get("name"))
        return web.json_response(
            payload,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "public, max-age=300",
            },
        )

    async def _handle_root_favicon(self, _req: web.Request) -> web.Response:
        return web.Response(
            body=_read_static("shardbee.catalog", "favicon.ico"),
            headers={"Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400"},
        )

    async def _handle_root_apple_icon(self, _req: web.Request) -> web.Response:
        return web.Response(
            body=_read_static("shardbee.catalog", "apple-touch-icon.png"),
            headers={"Content-Type": "image/png", "Cache-Control": "public, max-age=86400"},
        )

    async def _handle_static(self, req: web.Request) -> web.Response:
        entry = _STATIC_ALLOWLIST.get(req.match_info.get("name", ""))
        if entry is None:
            return self._error_response(req, 404, "not found")
        pkg, filename, ctype = entry
        headers = {"Content-Type": ctype}
        if filename.endswith(".woff2") or req.query.get("v"):
            headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif filename.endswith((".png", ".ico", ".svg", ".webmanifest")):
            headers["Cache-Control"] = "public, max-age=86400"
        return web.Response(body=_read_static(pkg, filename), headers=headers)

    async def _handle_static_404(self, req: web.Request) -> web.Response:
        return self._error_response(req, 404, "not found")

    async def _handle_model_og(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        rev = req.match_info.get("rev", "")
        tail = req.match_info.get("tail", "")
        if pk is None or not _HEX40_RE.match(rev) or not tail.endswith(".png"):
            return self._error_response(req, 404, "not found")
        repo = tail[:-4]
        try:
            validate_catalog_repo_path(repo)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "not found")
        meta = await self._run_work(self.indexer.get_model_og_meta, pk, repo, rev=rev)
        if meta is not None and og.available():
            fields = og.card_fields(meta)
            expected_v = og.card_version(fields)
            cache_key = f"{pk}:{meta['revision']}:{repo}:{expected_v}"
            png = await self._og_cache.get_or_render(
                cache_key, functools.partial(og.render_card, fields)
            )
            if png is not None:
                cc = (
                    "public, max-age=31536000, immutable"
                    if req.query.get("v") == expected_v
                    else "public, max-age=300"
                )
                return web.Response(
                    body=png, headers={"Content-Type": "image/png", "Cache-Control": cc}
                )
        return web.Response(
            body=og.fallback_bytes(),
            headers={"Content-Type": "image/png", "Cache-Control": "no-store"},
        )

    async def _handle_dataset_og(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        rev = req.match_info.get("rev", "")
        tail = req.match_info.get("tail", "")
        if pk is None or not _HEX40_RE.match(rev) or not tail.endswith(".png"):
            return self._error_response(req, 404, "not found")
        name = tail[:-4]
        try:
            self._validate_dataset_name(name)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "not found")
        meta = await self._run_work(self.indexer.get_dataset_og_meta, pk, name, rev=rev)
        if meta is None:
            return self._error_response(req, 404, "not found")
        if og.available():
            fields = og.card_fields(meta)
            expected_v = og.card_version(fields)
            cache_key = f"ds:{pk}:{meta['revision']}:{name}:{expected_v}"
            png = await self._og_cache.get_or_render(
                cache_key, functools.partial(og.render_card, fields)
            )
            if png is not None:
                return web.Response(
                    body=png,
                    headers={
                        "Content-Type": "image/png",
                        "Cache-Control": "public, max-age=300",
                    },
                )
        return web.Response(
            body=og.fallback_bytes(),
            headers={"Content-Type": "image/png", "Cache-Control": "no-store"},
        )

    # --- JSON API v1 handlers (strictly read-only) ---

    async def _api_stats(self, _req: web.Request) -> web.Response:
        cached = self.indexer.cached_overview()
        if cached is not None:
            return web.json_response(cached)
        return web.json_response(await self._run_work(self.indexer.get_stats))

    async def _api_models(self, req: web.Request) -> web.Response:
        q = scrub_text(req.query.get("q", ""), max_len=200)
        role = req.query.get("role", "").strip().lower()
        if role and role not in _VALID_ROLES:
            return self._error_response(req, 400, "invalid role filter")
        origin = req.query.get("origin", "").strip().lower()
        if origin and origin not in VALID_ORIGINS:
            return self._error_response(req, 400, "invalid origin filter")
        lic = scrub_text(req.query.get("license", ""), max_len=128)
        if lic.lower() == UNSPECIFIED_LICENSE_LABEL.lower():
            lic = UNSPECIFIED_LICENSE
        pub_raw = req.query.get("publisher", "").strip()
        pub_pk = ""
        if pub_raw:
            try:
                pub_pk = parse_pubkey_or_npub(pub_raw)
            except ValueError:
                return self._error_response(req, 400, "invalid publisher filter")
        has_bounty, err = _parse_bool_param(req.query, "has_bounty")
        if err:
            return self._error_response(req, 400, err)
        verified, err = _parse_bool_param(req.query, "verified")
        if err:
            return self._error_response(req, 400, err)
        featured, err = _parse_bool_param(req.query, "featured")
        if err:
            return self._error_response(req, 400, err)
        live, err = _parse_bool_param(req.query, "live")
        if err:
            return self._error_response(req, 400, err)
        include_small, err = _parse_bool_param(req.query, "include_small")
        if err:
            return self._error_response(req, 400, err)
        include_small_val = bool(include_small)
        raw_fits, err = _parse_int_param(req.query, "fits_gb", default=0, lo=1, hi=1024)
        if err or raw_fits is None:
            return self._error_response(req, 400, err or "invalid fits_gb")
        fits_gb = None if raw_fits == 0 else raw_fits
        raw_max_seeders, err = _parse_int_param(req.query, "max_seeders", default=-1, lo=0, hi=1000)
        if err or raw_max_seeders is None:
            return self._error_response(req, 400, err or "invalid max_seeders")
        max_seeders = None if raw_max_seeders == -1 else raw_max_seeders
        sort = req.query.get("sort", "live_first").strip().lower() or "live_first"
        if sort not in VALID_MODEL_SORTS:
            return self._error_response(req, 400, "invalid sort parameter")
        limit, err = _parse_int_param(req.query, "limit", default=DEFAULT_LIMIT, lo=1, hi=MAX_LIMIT)
        if err or limit is None:
            return self._error_response(req, 400, err or "invalid limit")
        offset, err = _parse_int_param(req.query, "offset", default=0, lo=0, hi=MAX_OFFSET)
        if err or offset is None:
            return self._error_response(req, 400, err or "invalid offset")
        if (
            not q
            and not role
            and not origin
            and not lic
            and not pub_pk
            and has_bounty is None
            and verified is None
            and live is None
            and fits_gb is None
            and max_seeders is None
            and not include_small_val
            and sort == "live_first"
            and limit == 6
            and offset == 0
        ):
            cached = self.indexer.cached_home_featured(featured_only=bool(featured))
            if cached is not None:
                return web.json_response(cached)
        if (
            not q
            and not role
            and not origin
            and not lic
            and not pub_pk
            and has_bounty is None
            and verified is True
            and not featured
            and live is None
            and fits_gb is None
            and max_seeders == NEEDS_SEEDERS_MAX
            and not include_small_val
            and sort == "needs_seeders"
            and limit == 3
            and offset == 0
        ):
            cached = self.indexer.cached_needs_seeders()
            if cached is not None:
                return web.json_response(cached)
        return web.json_response(
            await self._run_work(
                self.indexer.list_models,
                q=q,
                role=role,
                origin=origin,
                license_spdx=lic,
                publisher_pubkey=pub_pk,
                has_bounty=has_bounty,
                verified=verified,
                live=live,
                fits_gb=fits_gb,
                max_seeders=max_seeders,
                sort=sort,
                featured_only=bool(featured),
                include_small=include_small_val,
                limit=limit,
                offset=offset,
            )
        )

    async def _api_models_latest(self, req: web.Request) -> web.Response:
        limit, err = _parse_int_param(req.query, "limit", default=5, lo=1, hi=12)
        if err or limit is None:
            return self._error_response(req, 400, err or "invalid limit")
        cached = self.indexer.cached_latest(limit=limit)
        if cached is not None:
            return web.json_response(cached)
        return web.json_response(await self._run_work(self.indexer.list_latest_added, limit=limit))

    async def _api_model_torrent(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        repo = req.match_info.get("repo", "")
        if pk is None:
            return self._error_response(req, 404, "torrent not available")
        try:
            validate_catalog_repo_path(repo)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "torrent not available")
        rev = req.query.get("rev", "").strip() or None
        if rev is not None and len(rev) > 128:
            return self._error_response(req, 400, "invalid rev parameter")
        result = await self._run_work(self.indexer.get_model_torrent, pk, repo, rev=rev)
        if result is None:
            return self._error_response(req, 404, "torrent not available")
        raw, filename, is_exact_hex, sha = result
        if req.method == "GET" and "Range" not in req.headers and self.metrics is not None:
            self.metrics.record_torrent_get(sha)
        cc = "public, max-age=3600" if is_exact_hex else "public, max-age=30"
        return web.Response(
            body=raw,
            headers={
                "Content-Type": "application/x-bittorrent",
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": cc,
            },
        )

    async def _api_torrent_blob(self, req: web.Request) -> web.Response:
        name = req.match_info.get("name", "")
        if not name.endswith(".torrent"):
            return self._error_response(req, 404, "torrent not found")
        sha64 = name[:-8]
        if not _HEX64_RE.match(sha64):
            return self._error_response(req, 404, "torrent not found")
        raw, is_ds = await self._run_work(
            lambda: (
                self.indexer.get_torrent_blob_by_sha(sha64),
                self.indexer.is_dataset_torrent_sha(sha64),
            )
        )
        if raw is None:
            return self._error_response(req, 404, "torrent not found")
        if (
            not is_ds
            and req.method == "GET"
            and "Range" not in req.headers
            and self.metrics is not None
        ):
            self.metrics.record_torrent_get(sha64)
        cc = "public, max-age=30" if is_ds else "public, max-age=31536000, immutable"
        return web.Response(
            body=raw,
            headers={
                "Content-Type": "application/x-bittorrent",
                "Content-Disposition": f'attachment; filename="{sha64[:12]}.torrent"',
                "Cache-Control": cc,
            },
        )

    async def _api_model_detail(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        repo = req.match_info.get("repo", "")
        if pk is None:
            return self._error_response(req, 404, "model not found")
        try:
            validate_catalog_repo_path(repo)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "model not found")
        rev = req.query.get("rev", "").strip() or None
        if rev is not None and len(rev) > 128:
            return self._error_response(req, 400, "invalid rev parameter")
        detail = await self._run_work(self.indexer.get_model_detail, pk, repo, rev=rev)
        if detail is None:
            return self._error_response(req, 404, "model not found")
        return web.json_response(detail)

    @staticmethod
    def _validate_dataset_name(name: str) -> list[str]:
        segs = validate_catalog_repo_path(name)
        validate_catalog_repo_path(f"{DATASET_REPO_PREFIX}{name}")
        return segs

    async def _api_datasets(self, req: web.Request) -> web.Response:
        q = scrub_text(req.query.get("q", ""), max_len=200)
        fmt = req.query.get("format", "").strip().lower()
        if fmt and fmt not in VALID_DATASET_FORMATS:
            return self._error_response(req, 400, "invalid format filter")
        lic = scrub_text(req.query.get("license", ""), max_len=128)
        if lic.lower() == UNSPECIFIED_LICENSE_LABEL.lower():
            lic = UNSPECIFIED_LICENSE
        sort = req.query.get("sort", "newest").strip().lower() or "newest"
        if sort not in VALID_DATASET_SORTS:
            return self._error_response(req, 400, "invalid sort parameter")
        limit, err = _parse_int_param(req.query, "limit", default=DEFAULT_LIMIT, lo=1, hi=MAX_LIMIT)
        if err or limit is None:
            return self._error_response(req, 400, err or "invalid limit")
        offset, err = _parse_int_param(req.query, "offset", default=0, lo=0, hi=MAX_OFFSET)
        if err or offset is None:
            return self._error_response(req, 400, err or "invalid offset")
        return web.json_response(
            await self._run_work(
                self.indexer.list_datasets,
                q=q,
                dataset_format=fmt,
                license_filter=lic,
                sort=sort,
                limit=limit,
                offset=offset,
                include_facets=True,
            )
        )

    async def _api_dataset_torrent(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        name = req.match_info.get("name", "")
        if pk is None:
            return self._error_response(req, 404, "torrent not available")
        try:
            self._validate_dataset_name(name)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "torrent not available")
        rev = req.query.get("rev", "").strip() or None
        if rev is not None and len(rev) > 128:
            return self._error_response(req, 400, "invalid rev parameter")
        result = await self._run_work(self.indexer.get_dataset_torrent, pk, name, rev=rev)
        if result is None:
            return self._error_response(req, 404, "torrent not available")
        raw, filename, _sha = result
        return web.Response(
            body=raw,
            headers={
                "Content-Type": "application/x-bittorrent",
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "public, max-age=30",
            },
        )

    async def _api_dataset_detail(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        name = req.match_info.get("name", "")
        if pk is None:
            return self._error_response(req, 404, "dataset not found")
        try:
            self._validate_dataset_name(name)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "dataset not found")
        rev = req.query.get("rev", "").strip() or None
        if rev is not None and len(rev) > 128:
            return self._error_response(req, 400, "invalid rev parameter")
        detail = await self._run_work(self.indexer.get_dataset, pk, name, rev=rev)
        if detail is None:
            return self._error_response(req, 404, "dataset not found")
        return web.json_response(detail)

    async def _api_bounties(self, req: web.Request) -> web.Response:
        if "seeder_address" in req.query:
            vals = req.query.getall("seeder_address")
            if len(vals) != 1 or not vals[0].strip():
                return self._error_response(req, 400, "seeder_address must be given exactly once")
            if any(k != "seeder_address" for k in req.query):
                return self._error_response(
                    req, 400, "seeder_address cannot be combined with other filters"
                )
            try:
                seeder_addr = normalize_evm_address(vals[0], require_checksum_if_mixed=True)
            except ValueError:
                return self._error_response(req, 400, "invalid seeder_address")
            if (
                is_zero_address(seeder_addr)
                or seeder_addr.lower() == SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
            ):
                return self._error_response(req, 400, "seeder_address cannot receive claims")
            resp = web.json_response(
                await self._run_work(self.indexer.list_seeder_claims, seeder_addr)
            )
            resp.headers["Cache-Control"] = "no-store"
            return resp
        status = req.query.get("status", "").strip().lower()
        if status and status not in _VALID_BOUNTY_STATUSES:
            return self._error_response(req, 400, "invalid status filter")
        asset = scrub_text(req.query.get("asset", ""), max_len=32)
        q = scrub_text(req.query.get("q", ""), max_len=200)
        pub_raw = (req.query.get("publisher") or req.query.get("sponsor") or "").strip()
        pub_pk = ""
        if pub_raw:
            try:
                pub_pk = parse_pubkey_or_npub(pub_raw)
            except ValueError:
                return self._error_response(req, 400, "invalid publisher filter")
        sp_addr_raw = req.query.get("sponsor_address", "").strip()
        sp_addr = ""
        if sp_addr_raw:
            try:
                sp_addr = normalize_evm_address(sp_addr_raw, require_checksum_if_mixed=False)
            except ValueError:
                return self._error_response(req, 400, "invalid sponsor_address filter")
        limit, err = _parse_int_param(req.query, "limit", default=DEFAULT_LIMIT, lo=1, hi=MAX_LIMIT)
        if err or limit is None:
            return self._error_response(req, 400, err or "invalid limit")
        offset, err = _parse_int_param(req.query, "offset", default=0, lo=0, hi=MAX_OFFSET)
        if err or offset is None:
            return self._error_response(req, 400, err or "invalid offset")
        resp = web.json_response(
            await self._run_work(
                self.indexer.list_bounties,
                status=status,
                asset=asset,
                sponsor_pubkey=pub_pk,
                sponsor_address=sp_addr,
                q=q,
                limit=limit,
                offset=offset,
            )
        )
        if sp_addr:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    async def _api_donations_prepare(self, req: web.Request) -> web.Response:
        """Stateless read-only donation quote & calldata endpoint (D7): zero RPC, no-store."""
        npub_raw = req.query.get("npub", "").strip()
        pk = _decode_npub_param(npub_raw)
        if pk is None:
            return self._error_response(req, 400, "invalid npub parameter")
        repo = req.query.get("repo", "").strip()
        try:
            validate_catalog_repo_path(repo)
        except (ValueError, SafetyError):
            return self._error_response(req, 400, "invalid repo parameter")
        rev = req.query.get("rev", "").strip() or None
        if rev is not None and not _HEX40_RE.match(rev):
            return self._error_response(req, 400, "invalid rev parameter (expected 40-hex)")
        raw_cid = req.query.get("chain_id", "").strip()
        if not raw_cid or not raw_cid.isdigit():
            return self._error_response(req, 400, "invalid chain_id parameter")
        chain_id = int(raw_cid)
        if chain_id not in MAINNET_ESCROW_CHAIN_IDS:
            return self._error_response(req, 400, "unsupported chain_id")
        token = req.query.get("token", "").strip().upper()
        if token not in ("USDC", "USDT"):
            return self._error_response(req, 400, "invalid token parameter")
        amount = req.query.get("amount", "").strip()
        if not amount or len(amount) > 20:
            return self._error_response(req, 400, "invalid amount parameter")
        sponsor_raw = req.query.get("sponsor", "").strip()
        if not sponsor_raw or len(sponsor_raw) > 42:
            return self._error_response(req, 400, "invalid sponsor parameter")
        try:
            sponsor_addr = normalize_evm_address(sponsor_raw, require_checksum_if_mixed=False)
        except ValueError:
            return self._error_response(req, 400, "invalid sponsor EVM address")
        start_at: int | None = None
        raw_start = req.query.get("start_at", "").strip()
        if raw_start:
            if not raw_start.isdigit() or len(raw_start) > 12:
                return self._error_response(req, 400, "invalid start_at parameter")
            start_at = int(raw_start)

        slots_vals = req.query.getall("slots", [])
        days_vals = req.query.getall("days", [])
        raw_slots = None if not slots_vals else ("" if len(slots_vals) > 1 else slots_vals[0])
        raw_days = None if not days_vals else ("" if len(days_vals) > 1 else days_vals[0])
        try:
            choice = parse_donation_choice(raw_slots, raw_days)
        except DonationRecipeError as exc:
            return self._error_response(req, 400, str(exc))
        slots, days = choice if choice is not None else (None, None)

        status, payload = await self._run_work(
            self.indexer.prepare_donation,
            pubkey=pk,
            repo=repo,
            rev=rev,
            chain_id=chain_id,
            token=token,
            amount=amount,
            sponsor_address=sponsor_addr,
            start_at=start_at,
            slots=slots,
            days=days,
        )
        resp = web.json_response(payload, status=status)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    async def _api_bounty_detail(self, req: web.Request) -> web.Response:
        detail = await self._run_work(
            self.indexer.get_bounty_detail, req.match_info.get("bounty_id", "")
        )
        if detail is None:
            return self._error_response(req, 404, "bounty not found")
        return web.json_response(detail)

    async def _api_publisher(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        if pk is None:
            return self._error_response(req, 404, "publisher not found")
        limit, err = _parse_int_param(req.query, "limit", default=DEFAULT_LIMIT, lo=1, hi=MAX_LIMIT)
        if err or limit is None:
            return self._error_response(req, 400, err or "invalid limit")
        offset, err = _parse_int_param(req.query, "offset", default=0, lo=0, hi=MAX_OFFSET)
        if err or offset is None:
            return self._error_response(req, 400, err or "invalid offset")
        pub = await self._run_work(self.indexer.get_publisher, pk, limit=limit, offset=offset)
        if pub is None:
            return self._error_response(req, 404, "publisher not found")
        return web.json_response(pub)

    # --- SSR HTML handlers ---

    @staticmethod
    def _model_path(npub: str, repo: str) -> str:
        return (
            f"/models/{quote(npub, safe='')}/{'/'.join(quote(s, safe='') for s in repo.split('/'))}"
        )

    async def _html_home(self, _req: web.Request) -> web.Response:
        cached_bundle = self.indexer.cached_home_ssr()
        if cached_bundle is not None:
            stats, latest, featured, bounties = cached_bundle
        else:

            def _load_home() -> tuple[
                dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]
            ]:
                st = self.indexer.get_stats()
                lat = self.indexer.list_latest_added(limit=5)
                feat = self.indexer.list_models(featured_only=True, sort="live_first", limit=6)[
                    "items"
                ]
                if not feat:
                    feat = self.indexer.list_models(sort="live_first", limit=6)["items"]
                bnt = (
                    self.indexer.list_bounties(limit=4)["items"]
                    if st.get("all_bounties", st.get("bounties", 0)) > 0
                    else []
                )
                return st, lat, feat, bnt

            stats, latest, featured, bounties = await self._run_work(_load_home)
        latest_rows: list[str] = []
        for m in latest["items"]:
            new_pfx = "[NEW] " if m.get("is_new") else ""
            variants = m.get("variants") or []
            title_lbl = (
                str(m.get("group_base") or m["repo"]) if len(variants) > 1 else str(m["repo"])
            )
            var_html = ""
            if len(variants) > 1:
                chips = [
                    f'<a href="{self._model_path(v.get("npub") or m["npub"], v["repo"])}">'
                    f"{_esc_line(v.get('label') or v['repo'])} · {_fmt_bytes(v.get('total_bytes'))}</a>"
                    for v in variants[:4]
                ]
                if len(variants) > 4:
                    q_base = quote(str(m.get("group_base") or m["repo"]), safe="")
                    chips.append(f'<a href="/models?q={q_base}">+{len(variants) - 4}</a>')
                var_html = f" [{' · '.join(chips)}]"
            latest_rows.append(
                f'<li>{new_pfx}<a href="{self._model_path(m["npub"], m["repo"])}">'
                f"{_esc_line(title_lbl)}</a> ({_esc_line(display_license_label(m['license']))}, "
                f"{_esc_line(m['verification_label'])}, {_fmt_bytes(m['total_bytes'])}){var_html}</li>"
            )
        m_items = "".join(
            f"<li>{'[NEW] ' if m.get('is_new') else ''}"
            f'<a href="{self._model_path(m["npub"], m["repo"])}">'
            f"{_esc_line(m['repo'])}</a> ({_esc_line(display_license_label(m['license']))}, "
            f"{_esc_line(m['verification_label'])})"
            f"{(' — ' + _esc_line(m['summary'], max_len=240)) if m.get('summary') else ''}</li>"
            for m in featured
        )
        b_items = "".join(
            f'<li><a href="/bounties/{quote(b["bounty_id"], safe="")}">'
            f"{_esc_line(b['repo'] or b['bounty_id'])}</a> — "
            f"{_esc_line(b['budget'])} {_esc_line(b['chain_asset'])} ({_esc_line(b['status'])})</li>"
            for b in bounties
        )
        stat_parts: list[str] = []
        if stats["models"] > 0:
            sel_ver = int(stats.get("selected_verified_models", stats["verified_models"]))
            stat_parts.append(
                f"{stats['models']} Open-Weight models ({sel_ver} with checked torrents)"
                if sel_ver > 0
                else f"{stats['models']} Open-Weight models"
            )
            if (
                self.config.mode != "demo"
                and stats.get("scrape_enabled")
                and stats["live_models"] > 0
            ):
                stat_parts.append(f"{stats['live_models']} seeded right now")
            if stats["total_bytes"] > 0:
                files_unit = "file" if stats["total_files"] == 1 else "files"
                stat_parts.append(
                    f"{_fmt_bytes(stats['total_bytes'])} across {stats['total_files']} {files_unit}"
                )
        dl_info = stats.get("downloads") if self.config.mode != "demo" else None
        dl_a = (
            dl_info.get("tracker_completed")
            if isinstance(dl_info, dict)
            and isinstance(dl_info.get("tracker_completed"), int)
            and not isinstance(dl_info.get("tracker_completed"), bool)
            and dl_info["tracker_completed"] > 0
            else None
        )
        if dl_a is not None:
            dl_unit = "download" if dl_a == 1 else "downloads"
            stat_parts.append(
                f'<span data-metric-slot="downloads">{dl_a:,}+ completed {dl_unit} '
                "reported to ShardBee's tracker</span>"
            )
        else:
            relays_n = len(stats.get("default_relays") or DEFAULT_NOSTR_RELAYS)
            stat_parts.append(
                f'<span data-metric-slot="downloads">Open network · {relays_n} relays</span>'
            )
        bounties_section = f"<h2>Seeding Bounties</h2><ul>{b_items}</ul>" if b_items else ""
        ds_n = int(stats.get("datasets") or 0)
        ds_home_line = (
            '<p><a href="/datasets">Browse datasets →</a></p>'
            if ds_n == 0
            else (
                '<p>1 dataset · <a href="/datasets">Browse datasets →</a></p>'
                if ds_n == 1
                else f'<p>{ds_n} datasets · <a href="/datasets">Browse datasets →</a></p>'
            )
        )
        ns = (
            f"<h1>{_esc_line(APP_NAME)} — Open-Weight Models Nobody Can Take Down.</h1>"
            "<p>Download Open-Weight AI models in one click with any BitTorrent app or with "
            "Hugging Face tools — with no central gatekeeper. Each publisher signs its release information, "
            "so you can check where it came from.</p>"
            f"<p>{' · '.join(stat_parts)}.</p>"
            f"{ds_home_line}"
            f"<h2>Latest Added</h2><ul>{''.join(latest_rows) or '<li>No models indexed yet.</li>'}</ul>"
            f"<h2>Featured Open-Weight Models</h2><ul>{m_items or '<li>No models indexed yet.</li>'}</ul>"
            '<p><a href="/models">Browse all models</a> · '
            '<a href="/needs-seeders">Models that need seeders</a> · '
            '<a href="/bounties#how-to-earn">How to earn bounties</a> · '
            '<a href="/publish">Publish a model</a> · '
            '<a href="/interop#quickstart">Developer quickstart</a> · '
            '<a href="/bounties">Seeding bounties</a></p>'
            f"{bounties_section}"
        )
        home_url = _canonical_url(self.config.public_url, [])
        home_ld: dict[str, Any] = {
            "@context": "https://schema.org",
            "@type": "WebSite",
            "name": BRAND_NAME,
            "description": (
                "Decentralized open-weight AI model hub over BitTorrent and Nostr with USDT/USDC seeding bounties."
            ),
        }
        if home_url:
            home_ld["url"] = home_url
            home_ld["potentialAction"] = {
                "@type": "SearchAction",
                "target": f"{self.config.public_url}/models?q={{search_term_string}}",
                "query-input": "required name=search_term_string",
            }
        return _render_shell(
            title=f"{BRAND_NAME} — Open-Weight Models Over BitTorrent & Nostr",
            description=(
                "Download open-weight AI models in 1 click over BitTorrent, verify publisher Nostr signatures, "
                "use drop-in Hugging Face tools, and earn USDT/USDC seeding bounties."
            ),
            route="home",
            mode=self.config.mode,
            canonical=home_url,
            public_url=self.config.public_url,
            json_ld=home_ld,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_models(self, req: web.Request) -> web.Response:
        include_small, err = _parse_bool_param(req.query, "include_small")
        if err:
            return self._error_response(req, 400, err)
        res = await self._run_work(
            self.indexer.list_models, sort="added", limit=24, include_small=bool(include_small)
        )
        rows = "".join(
            f"<li>{'[NEW] ' if m.get('is_new') else ''}"
            f'<a href="{self._model_path(m["npub"], m["repo"])}">'
            f"{_esc_line(m['repo'])}</a>"
            f"{' · Selected GGUF files' if m.get('selected_files') else ''} · "
            f"{_esc_line(display_license_label(m['license']))} · "
            f"{_esc_line(m['verification_label'])} · {_fmt_bytes(m['total_bytes'])}"
            f"{(' — ' + _esc_line(m['summary'], max_len=240)) if m.get('summary') else ''}</li>"
            for m in res["items"]
        )
        ns = (
            f"<h1>Open-Weight Models ({res['total']})</h1>"
            "<p>Peer-to-peer BitTorrent model releases signed by their publishers on Nostr.</p>"
            f"<ul>{rows or '<li>No models indexed yet.</li>'}</ul>"
        )
        return _render_shell(
            title=f"Open-Weight Models — Download via BitTorrent | {BRAND_NAME}",
            description="Browse open-weight AI models shared peer-to-peer over BitTorrent and signed by their publishers on Nostr.",
            route="models",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["models"]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_needs_seeders(self, _req: web.Request) -> web.Response:
        if self.config.mode == "demo":
            ns = (
                "<h1>Models that need seeders</h1>"
                "<p>The demo catalog has no live seeder counts.</p>"
            )
        else:
            res = await self._run_work(
                self.indexer.list_models,
                verified=True,
                max_seeders=NEEDS_SEEDERS_MAX,
                sort="needs_seeders",
                limit=24,
                offset=0,
            )
            items = res.get("items") or []
            needs = res.get("needs") or {}
            on_tracker = (
                "on the trackers this catalog checks"
                if needs.get("external_trackers")
                else "on ShardBee's tracker"
            )
            on_tracker_esc = html.escape(on_tracker, quote=True)
            rows_html: list[str] = []
            for m in items:
                seeders = m.get("seeders")
                seeder_part = (
                    f" · {seeders} {'seeder' if seeders == 1 else 'seeders'} {on_tracker_esc}"
                    if isinstance(seeders, int) and not isinstance(seeders, bool)
                    else ""
                )
                rev = str(m.get("revision") or "")
                rev_q = quote(rev, safe="")
                m_path = self._model_path(m["npub"], m["repo"])
                links: list[str] = []
                if m.get("magnet_uri"):
                    links.append(
                        f'<a href="{html.escape(m["magnet_uri"], quote=True)}">Open in torrent app</a>'
                    )
                if m.get("torrent_download_available"):
                    t_segs = "/".join(quote(s, safe="") for s in str(m["repo"]).split("/"))
                    t_href = (
                        f"/api/v1/models/{quote(str(m['npub']), safe='')}/{t_segs}/release.torrent"
                        f"?rev={rev_q}"
                    )
                    links.append(f'<a href="{t_href}">.torrent</a>')
                if m.get("open_bounty_id"):
                    links.append(
                        f'<a href="/bounties/{quote(str(m["open_bounty_id"]), safe="")}">Seed &amp; earn →</a>'
                    )
                elif needs.get("donations_enabled") and m.get("torrent_download_available"):
                    links.append(f'<a href="{m_path}?rev={rev_q}#sponsor">Sponsor →</a>')
                links_html = f" · {' · '.join(links)}" if links else ""
                sel_part = " · Selected GGUF files" if m.get("selected_files") else ""
                rows_html.append(
                    f'<li><a href="{m_path}?rev={rev_q}">{_esc_line(m["repo"])}</a>{sel_part} · '
                    f"{_fmt_bytes(m.get('total_bytes'))}{seeder_part}{links_html}</li>"
                )
            if rows_html:
                intro_html = (
                    f"<p>These releases have 2 or fewer seeders {on_tracker_esc}. "
                    "Download one and keep your torrent app running to help.</p>"
                )
                body_html = f"<ul>{''.join(rows_html)}</ul>"
            elif needs.get("readings_available"):
                intro_html = ""
                body_html = (
                    f"<p>No checked release with a fresh reading has 2 or fewer seeders {on_tracker_esc}. "
                    '<a href="/models">Browse all models →</a></p>'
                )
            else:
                intro_html = ""
                body_html = (
                    "<p>Seeder counts aren&#x27;t available right now. Please check back soon.</p>"
                )
            ns = (
                "<h1>Models that need seeders</h1>"
                f"{intro_html}"
                f"{body_html}"
                "<h2>How to help</h2>"
                "<ol>"
                "<li>Open a release in your torrent app. qBittorrent, uTorrent, Transmission and Deluge all work.</li>"
                "<li>Download the whole release.</li>"
                "<li>Keep the app running with seeding turned on. It shares the files with other people.</li>"
                "</ol>"
                "<p>Like any BitTorrent download, this shows your IP address to trackers and other people sharing the files.</p>"
                "<p>Earning a bounty takes the ShardBee app and enrollment. Seeding from a torrent app alone doesn&#x27;t pay. "
                '<a href="/bounties#how-to-earn">How to earn →</a></p>'
            )
        return _render_shell(
            title=f"Models That Need Seeders — Help Keep Them Online | {BRAND_NAME}",
            description=(
                "Open-Weight models with few seeders on ShardBee's tracker. "
                "Download one and keep your torrent app running to help keep it online."
            ),
            route="needs-seeders",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["needs-seeders"]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_model_detail(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        repo = req.match_info.get("repo", "")
        if pk is None:
            return self._error_response(req, 404, "model not found")
        try:
            repo_segs = validate_catalog_repo_path(repo)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "model not found")
        rev = req.query.get("rev", "").strip() or None
        detail = await self._run_work(self.indexer.get_model_detail, pk, repo, rev=rev)
        if detail is None:
            return self._error_response(req, 404, "model not found")
        miss_note = (
            f"<p><strong>Warning:</strong> main ref target {_esc_line(detail['missing_main_target'])} "
            f"is not stored; showing available revision {_esc_line(detail['revision'])}.</p>"
            if detail["main_ref_missing"]
            else ""
        )
        trackers_html = "".join(f"<li><code>{_esc_line(t)}</code></li>" for t in detail["trackers"])
        dl_links: list[str] = []
        if self.config.mode == "demo":
            dl_links.append("<p><em>Sample data — no live swarm in demo mode.</em></p>")
        else:
            if detail.get("magnet_uri"):
                dl_links.append(
                    f'<p><a href="{html.escape(detail["magnet_uri"], quote=True)}">Open in Torrent App (Magnet)</a></p>'
                )
            if detail.get("torrent_download_url"):
                dl_links.append(
                    f'<p><a href="{html.escape(detail["torrent_download_url"], quote=True)}">Download .torrent</a></p>'
                )
            elif detail.get("magnet_uri"):
                dl_links.append(
                    "<p>Large release — open the Magnet link and your torrent app fetches the file list from peers.</p>"
                )
        if detail["verified"]:
            dl_links.append(
                "<p>The torrent matches the publisher&#x27;s signed release information.</p>"
            )
        else:
            dl_links.append(
                "<p>The publisher&#x27;s signature checks out. The torrent hasn&#x27;t been checked yet "
                "— review files in your torrent app before downloading.</p>"
            )
        if detail["role"] != "own" and detail.get("pull_supported", True):
            dl_links.append(
                "<p>External swarm may include extra files. Use ShardBee to download only the files listed in the signed release.</p>"
            )
        if detail.get("selected_files"):
            dl_links.append(
                "<p>Selected GGUF files from Hugging Face, not the full repository. "
                "Download all numbered parts of any split model and any companion projector.</p>"
            )
        summary_html = (
            f"<p>{_esc_line(detail['summary'], max_len=500)}</p>" if detail["summary"] else ""
        )
        hf_title = (
            "Download selected files with ShardBee"
            if detail.get("selected_files")
            else "Use with Hugging Face / AI tools"
        )
        hf_note_p = (
            f"<p>{_esc_line(detail['snippets']['hf_note'], max_len=400)}</p>"
            if detail.get("selected_files") and detail["snippets"].get("hf_note")
            else ""
        )
        hf_section_html = (
            f"<h2>{hf_title}</h2>"
            f"<pre>{_esc_line(detail['snippets']['pull_cmd'], max_len=400)}</pre>{hf_note_p}"
            if detail.get("pull_supported", True) and detail["snippets"].get("pull_cmd")
            else ""
        )
        btmh_html = (
            f"BitTorrent v2 hash: <code>{_esc_line(detail['btmh'])}</code> · "
            if detail.get("btmh")
            else ""
        )
        files_text = (
            f"{detail['file_count']} files ({_fmt_bytes(detail['total_bytes'])})"
            if detail["file_count"] > 0 or detail.get("pull_supported", True)
            else _fmt_bytes(detail["total_bytes"])
        )
        seeder_html = (
            f" · {detail['seeders']} seeders"
            if detail.get("swarm_status") == "live" and detail.get("seeders")
            else ""
        )
        dl_html = ""
        if self.config.mode != "demo" and isinstance(detail.get("downloads"), dict):
            dl_a = detail["downloads"].get("tracker_completed")
            if isinstance(dl_a, int) and not isinstance(dl_a, bool) and dl_a > 0:
                dl_unit = "download" if dl_a == 1 else "downloads"
                dl_html += f" · {dl_a:,}+ completed {dl_unit} reported to ShardBee's tracker"
            dl_b = detail["downloads"].get("torrent_files")
            if isinstance(dl_b, int) and not isinstance(dl_b, bool) and dl_b > 0:
                req_unit = "request" if dl_b == 1 else "requests"
                dl_html += f" · {dl_b:,} .torrent file {req_unit} served by the catalog"
        lic_label = display_license_label(detail["license"])
        donations_html = ""
        don_info = detail.get("donations")
        if isinstance(don_info, dict) and (
            don_info.get("groups") or (don_info.get("enabled") and don_info.get("eligible"))
        ):
            don_rows = []
            for grp in don_info.get("groups") or []:
                ft_ts = grp.get("funded_through")
                ft_str = (
                    f" · funded through {datetime.fromtimestamp(int(ft_ts), tz=UTC).strftime('%Y-%m-%d')}"
                    if isinstance(ft_ts, int) and ft_ts > 0
                    else ""
                )
                os_val = grp.get("open_slots")
                os_str = f" · {int(os_val)} open slots" if isinstance(os_val, int) else ""
                don_rows.append(
                    f"<li>{_esc_line(grp['chain_name'])} {_esc_line(grp['token_symbol'])}: "
                    f"total donated {_esc_line(grp['total_donated'])}, "
                    f"active pool {_esc_line(grp['active_pool'])}, "
                    f"{int(grp['distinct_donors'])} donor wallet(s){os_str}{ft_str}</li>"
                )
            don_list_html = f"<ul>{''.join(don_rows)}</ul>" if don_rows else ""
            don_cta_html = (
                "<p>Keep this open-weight model seeded: donate with a browser wallet (JavaScript required) "
                f"or run <code>{html.escape(APP_NAME, quote=True)} bounty create "
                f"{_esc_line(detail['npub'])}/{_esc_line(detail['repo'])} --budget 10 --sponsor-address 0x...</code>. "
                "Verified by ShardBee public verifiers (2 of 3).</p>"
                if don_info.get("enabled") and don_info.get("eligible")
                else ""
            )
            donations_html = f'<h2 id="sponsor">Keep this model seeded (Donations)</h2>{don_list_html}{don_cta_html}'
        new_sfx = " [NEW]" if detail.get("is_new") else ""
        pub_claim = detail.get("publisher_domain") or detail.get("publisher_nip05")
        pub_link_text = (
            f"✓ ShardBee (official) · {OFFICIAL_DOMAIN}"
            if detail.get("publisher_official")
            else (f"✓ {_esc_line(pub_claim)}" if pub_claim else _esc_line(detail["npub"]))
        )
        ns = (
            f"<h1>{_esc_line(detail['repo'])}{new_sfx}</h1>"
            f"<p><strong>{_esc_line(detail['origin_label'])}</strong> · "
            f"{_esc_line(detail['verification_label'])} · License: {_esc_line(lic_label)} · "
            f"{files_text}{seeder_html}{dl_html}</p>"
            f"{summary_html}"
            f"{miss_note}"
            "<h2>Download with any Torrent app</h2>"
            "<p>Works with qBittorrent, uTorrent, Transmission, and Deluge.</p>"
            f"{''.join(dl_links)}"
            f"{donations_html}"
            f"{hf_section_html}"
            '<details class="tech-details"><summary>Details for developers</summary>'
            f'<p>Publisher: <a href="/publishers/{quote(detail["npub"], safe="")}">{pub_link_text}</a></p>'
            f"<p>Origin declared in publisher-signed manifest ({_esc_line(detail['profile'])})</p>"
            f"<p>Revision: <code>{_esc_line(detail['revision'])}</code> · "
            f"{btmh_html}"
            f"BitTorrent v1 hash: <code>{_esc_line(detail['btih'])}</code></p>"
            f"{f'<h3>Trackers</h3><ul>{trackers_html}</ul>' if trackers_html else ''}"
            "</details>"
        )
        desc = detail["summary"] or (
            f"{detail['repo']} ({lic_label}) — {detail['verification_label']}, {files_text}."
        )
        model_canon = _canonical_url(self.config.public_url, ["models", detail["npub"], *repo_segs])
        dist: dict[str, Any] = {
            "@type": "DataDownload",
            "encodingFormat": "application/x-bittorrent",
        }
        if detail["total_bytes"] is not None:
            dist["contentSize"] = _fmt_bytes(detail["total_bytes"])
        model_ld: dict[str, Any] = {
            "@context": "https://schema.org",
            "@type": "Dataset",
            "name": detail["repo"],
            "description": desc,
            "license": lic_label,
            "distribution": dist,
        }
        if model_canon:
            model_ld["url"] = model_canon
        og_image: tuple[str, str] | None = None
        if og.available():
            fields = og.card_fields(detail)
            ver = og.card_version(fields)
            encoded_repo = "/".join(quote(s, safe="") for s in repo_segs)
            npub_q, rev_q = quote(detail["npub"], safe=""), quote(detail["revision"], safe="")
            suffix = f" on {BRAND_NAME} — {fields['size']}, {fields['license']}"
            repo_cap = max(24, 180 - len(suffix))
            alt_repo = (
                fields["repo"][: repo_cap - 1] + "…"
                if len(fields["repo"]) > repo_cap
                else fields["repo"]
            )
            og_image = (
                f"/og/models/{npub_q}/{rev_q}/{encoded_repo}.png?v={ver}",
                f"{alt_repo}{suffix}",
            )
        return _render_shell(
            title=f"{detail['repo']} ({lic_label}) — BitTorrent Download | {BRAND_NAME}",
            description=desc,
            route="model-detail",
            mode=self.config.mode,
            canonical=model_canon,
            public_url=self.config.public_url,
            json_ld=model_ld,
            og_image=og_image,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    @staticmethod
    def _dataset_path(npub: str, name: str) -> str:
        return f"/datasets/{quote(npub, safe='')}/{'/'.join(quote(s, safe='') for s in name.split('/'))}"

    async def _html_datasets(self, _req: web.Request) -> web.Response:
        res = await self._run_work(self.indexer.list_datasets, sort="newest", limit=24)
        rows = []
        for d in res["items"]:
            fmt_lbl = DATASET_FORMAT_LABELS.get(d["format"], "Mixed")
            rows_lbl = format_dataset_rows(d.get("rows_declared"))
            rows_txt = f"{rows_lbl} (declared by publisher)" if rows_lbl else "—"
            seeders_txt = str(d["seeders"]) if d.get("seeders_known") else "—"
            pub = d["publisher"]
            pub_txt = f"{pub['label']} · {pub['domain']}" if pub.get("domain") else pub["label"]
            rows.append(
                f'<li><a href="{self._dataset_path(d["npub"], d["name"])}">{_esc_line(d["name"])}</a> · '
                f"{_esc_line(fmt_lbl)} · Rows: {_esc_line(rows_txt)} · {_fmt_bytes(d['total_bytes'])} · "
                f"License: {_esc_line(display_license_label(d['license']))} · Seeders: {_esc_line(seeders_txt)} · "
                f"{_esc_line(pub_txt)}{' · Torrent checked' if d.get('torrent_checked') else ''}</li>"
            )
        ns = (
            "<h1>Datasets</h1>"
            "<p>Data for training and testing AI, shared over BitTorrent. Each release is signed by its publisher.</p>"
            + (f"<ul>{''.join(rows)}</ul>" if rows else "<p>No datasets yet.</p>")
        )
        return _render_shell(
            title=f"Datasets | {BRAND_NAME}",
            description="Browse datasets shared over BitTorrent. Each release is signed by its publisher.",
            route="datasets",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["datasets"]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_dataset_detail(self, req: web.Request) -> web.Response:
        pk, name = (
            _decode_npub_param(req.match_info.get("npub", "")),
            req.match_info.get("name", ""),
        )
        if pk is None:
            return self._error_response(req, 404, "Dataset not found")
        try:
            name_segs = self._validate_dataset_name(name)
        except (ValueError, SafetyError):
            return self._error_response(req, 404, "Dataset not found")
        rev = req.query.get("rev", "").strip() or None
        if rev is not None and len(rev) > 128:
            return self._error_response(req, 400, "invalid rev parameter")
        detail = await self._run_work(self.indexer.get_dataset, pk, name, rev=rev)
        if detail is None:
            return self._error_response(req, 404, "Dataset not found")
        fmt_lbl = DATASET_FORMAT_LABELS.get(detail["format"], "Mixed")
        size_txt, lic_label = (
            _fmt_bytes(detail["total_bytes"]),
            display_license_label(detail["license"]),
        )
        rows_lbl = format_dataset_rows(detail.get("rows_declared"))
        rows_txt = f"{rows_lbl} (declared by publisher)" if rows_lbl else "—"
        seeders_txt = str(detail["seeders"]) if detail.get("seeders_known") else "—"
        pub = detail["publisher"]
        pub_txt = f"{pub['label']} · {pub['domain']}" if pub.get("domain") else pub["label"]
        notices: list[str] = []
        if pub.get("independent"):
            notices.append(
                "<p>Published by an independent publisher. ShardBee doesn&#x27;t seed or fund this dataset.</p>"
            )
        if detail.get("swarm_status") == "no_peers":
            notices.append(
                "<p>The trackers we checked reported no seeders. Your torrent app may have trouble downloading this dataset.</p>"
            )
        sk = detail.get("files_not_included") or {}
        sk_n, sk_b = int(sk.get("files") or 0), int(sk.get("bytes") or 0)
        if sk_n > 0:
            lead = "1 file is" if sk_n == 1 else f"{sk_n} files are"
            notices.append(
                f"<p>The publisher&#x27;s signed release says {lead} not included ({_fmt_bytes(sk_b)}). "
                "ShardBee doesn&#x27;t accept some file types, empty data files, or oversized documentation and configuration files.</p>"
            )
        if self.config.mode == "demo":
            dl_html = "<p><em>Sample data — no live swarm in demo mode.</em></p>"
        else:
            dl_parts = (
                [
                    f'<p><a href="{html.escape(detail["magnet"], quote=True)}">Open magnet link</a></p>'
                ]
                if detail.get("magnet")
                else []
            )
            if detail.get("torrent_url"):
                dl_parts.append(
                    f'<p><a href="{html.escape(detail["torrent_url"], quote=True)}">Download .torrent</a></p>'
                )
            dl_html = "".join(dl_parts)
        snippet_html = (
            "<h2>Load in Python</h2><p>After downloading, use the folder that the command prints.</p>"
            f"<pre><code>{html.escape(detail['load_snippet'], quote=True)}</code></pre>"
            if detail.get("load_snippet")
            else ""
        )
        files_html = "".join(
            f"<li><code>{_esc_line(f['path'])}</code> · {_esc_line(f['role'])} · {_fmt_bytes(f['size'])}</li>"
            for f in detail.get("files") or []
        )
        revs_html = "".join(
            f"<li><code>{_esc_line(r['revision'])}</code></li>"
            for r in detail.get("revisions") or []
        )
        ns = (
            f"<h1>{_esc_line(detail['name'])}</h1>"
            f"<p>Format: {_esc_line(fmt_lbl)} · Rows: {_esc_line(rows_txt)} · Size: {_esc_line(size_txt)} · "
            f"License: {_esc_line(lic_label)} · Seeders: {_esc_line(seeders_txt)} · "
            f'Publisher: <a href="/publishers/{quote(detail["npub"], safe="")}">{_esc_line(pub_txt)}</a>'
            f"{' · Torrent checked' if detail.get('torrent_checked') else ''}</p>"
            + (
                f"<p>{_esc_line(detail['summary'], max_len=500)}</p>"
                if detail.get("summary")
                else ""
            )
            + "".join(notices)
            + dl_html
            + f"<h2>Download with ShardBee</h2><pre><code>{_esc_line(detail['pull_command'], max_len=400)}</code></pre>"
            + snippet_html
            + f"<h2>Files ({detail['file_count']})</h2><ul>{files_html}</ul>"
            + f"<h2>Revisions</h2><ul>{revs_html}</ul>"
        )
        desc = f"{detail['name']}: {fmt_lbl} dataset, {size_txt}. License: {lic_label}. Download it over BitTorrent."
        ds_canon = _canonical_url(self.config.public_url, ["datasets", detail["npub"], *name_segs])
        ds_ld: dict[str, Any] = {
            "@context": "https://schema.org",
            "@type": "Dataset",
            "name": detail["name"],
            "description": desc,
            "license": lic_label,
            "creator": {"@type": "Person", "identifier": detail["npub"]},
            "size": size_txt,
        }
        if isinstance(upd := detail.get("updated_at"), int) and 0 < upd <= 253_402_300_799:
            ds_ld["dateModified"] = datetime.fromtimestamp(upd, tz=UTC).strftime("%Y-%m-%d")
        if ds_canon:
            ds_ld["url"] = ds_canon
        if detail.get("torrent_url"):
            t_url = (
                f"{self.config.public_url}{detail['torrent_url']}"
                if self.config.public_url
                else detail["torrent_url"]
            )
            ds_ld["distribution"] = {
                "@type": "DataDownload",
                "encodingFormat": "application/x-bittorrent",
                "contentUrl": t_url,
                "contentSize": size_txt,
            }
        og_image: tuple[str, str] | None = None
        if og.available():
            fields = og.card_fields(detail)
            ver = og.card_version(fields)
            enc_name = "/".join(quote(s, safe="") for s in name_segs)
            og_image = (
                f"/og/datasets/{quote(detail['npub'], safe='')}/{quote(detail['revision'], safe='')}/{enc_name}.png?v={ver}",
                f"{fields['repo']} dataset on {BRAND_NAME} — {fields['size']}, {fields['license']}",
            )
        return _render_shell(
            title=f"{detail['name']} dataset | {BRAND_NAME}",
            description=desc,
            route="dataset-detail",
            mode=self.config.mode,
            canonical=ds_canon,
            public_url=self.config.public_url,
            json_ld=ds_ld,
            og_image=og_image,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_bounties(self, _req: web.Request) -> web.Response:
        res = await self._run_work(self.indexer.list_bounties, status="active", limit=24)
        app_esc = html.escape(APP_NAME, quote=True)
        rows = "".join(
            f'<li><a href="/bounties/{quote(b["bounty_id"], safe="")}">'
            f"{_esc_line(b['repo'] or b['bounty_id'])}</a> · {_esc_line(b['status'])} · "
            f"{_esc_line(b['budget'])} {_esc_line(b['chain_asset'])} · "
            f"{b['slots_filled']}/{b['max_slots']} slots</li>"
            for b in res["items"]
        )
        list_html = (
            f"<ul>{rows}</ul>"
            if rows
            else "<p>No open bounties right now. View all bounties to see previous offers.</p>"
        )
        ns = (
            f"<h1>Seeding Bounties ({res['total']})</h1>"
            "<p>Get paid in USDT or USDC for keeping Open-Weight models online over BitTorrent. "
            + (
                "Sponsors check availability and publish signed receipts.</p>"
                if self.config.mode == "demo"
                else "Sponsors lock USDT or USDC in a public payment contract. Seeders who keep the model online pass automatic spot checks from sponsor-chosen verifiers and can claim rewards on-chain while funds remain.</p>"
            )
            + list_html
            + '<p>Want to help without a bounty? <a href="/needs-seeders">See models that need seeders →</a></p>'
            + '<section id="how-to-earn">'
            "<h2>How to earn</h2>"
            "<ol>"
            f"<li>Install ShardBee and create your key: <code>uv tool install {app_esc} --python 3.13</code>, "
            f"<code>{app_esc} keygen</code>, and <code>{app_esc} daemon</code>.</li>"
            f"<li>Download the whole model with ShardBee and verify sharing with <code>{app_esc} status</code>.</li>"
            f"<li>Check the bounty is funded and sign up: <code>{app_esc} escrow status &lt;bounty_id&gt; --rpc-url &lt;your-rpc-url&gt;</code> "
            f"and <code>{app_esc} bounty enroll &lt;bounty_id&gt; --endpoint &lt;public-ip:6881&gt; --payout-address &lt;your-evm-address&gt; --rpc-url &lt;your-rpc-url&gt;</code>.</li>"
            f"<li>Leave the checker running to pass checks: <code>{app_esc} bounty serve &lt;bounty_id&gt; --watch</code>.</li>"
            f'<li>Claim in your browser at <a href="/claim">Claim your earnings</a>, or prepare your claim in a separate terminal: <code>{app_esc} bounty claim &lt;bounty_id&gt; --rpc-url &lt;your-rpc-url&gt;</code>.</li>'
            "<li>Submit your claim transaction before the deadline by following the command&#x27;s instructions (a network fee applies).</li>"
            "</ol>"
            "</section>"
        )
        return _render_shell(
            title=f"Seeding Bounties — Earn USDT & USDC | {BRAND_NAME}",
            description=(
                "Earn USDT or USDC for keeping Open-Weight models online. "
                + (
                    "Sponsor-funded bounties with signed receipts."
                    if self.config.mode == "demo"
                    else "Sponsors fund public payment contracts; you claim rewards yourself."
                )
            ),
            route="bounties",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["bounties"]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_claim(self, _req: web.Request) -> web.Response:
        app_esc = html.escape(APP_NAME, quote=True)
        ns = (
            "<h1>Claim your earnings</h1>"
            "<p>ShardBee prepares the claim and your wallet sends it. "
            "Payment needs enough verifier signatures and funds left in the bounty.</p>"
            "<p>This page needs JavaScript and a browser wallet. "
            "You can also prepare a claim from a terminal: "
            f"<code>{app_esc} bounty claim &lt;bounty_id&gt; --address &lt;payout-address&gt; --rpc-url &lt;your-rpc-url&gt;</code></p>"
        )
        return _render_shell(
            title=f"Claim Your Earnings — Seeding Bounties | {BRAND_NAME}",
            description=(
                "Check what you can claim from ShardBee seeding bounties and send the claim "
                "from your own wallet."
            ),
            route="claim",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["claim"]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_bounty_detail(self, req: web.Request) -> web.Response:
        detail = await self._run_work(
            self.indexer.get_bounty_detail, req.match_info.get("bounty_id", "")
        )
        if detail is None:
            return self._error_response(req, 404, "bounty not found")
        cov_note = (
            "<p><strong>Partial catalog coverage:</strong> child events exceeded catalog retention caps; "
            "open-slot and remaining-budget totals are withheld.</p>"
            if detail.get("coverage_incomplete")
            else ""
        )
        receipts_html = "".join(
            f"<li>{_esc_line(s['payout_id'])}: {_esc_line(s['total_amount'])} {_esc_line(s['chain_asset'])} "
            f"({_esc_line(s['verification_label'])}) — txid: <code>{_esc_line(s['txid'] or 'unrecognized')}</code></li>"
            for s in detail["settlements"]
        )
        escrow_info = detail.get("escrow")
        escrow_html = ""
        if isinstance(escrow_info, dict):
            exp_url = escrow_info.get("contract_explorer_url")
            exp_link_html = (
                f' (<a href="{html.escape(str(exp_url), quote=True)}" '
                'target="_blank" rel="noopener noreferrer">View on explorer</a>)'
                if isinstance(exp_url, str) and exp_url
                else ""
            )
            claim_dl_raw = escrow_info.get("claim_deadline")
            claim_dl_str = (
                datetime.fromtimestamp(int(claim_dl_raw), tz=UTC).strftime("%Y-%m-%d %H:%M UTC")
                if isinstance(claim_dl_raw, int) and claim_dl_raw > 0
                else ""
            )
            sponsor_ver_note = (
                "; includes sponsor" if escrow_info.get("sponsor_is_verifier") else ""
            )
            verifier_desc = (
                "Verified by ShardBee public verifiers (2 of 3)"
                if escrow_info.get("public_verifier")
                else f"sponsor-chosen verifiers{sponsor_ver_note}"
            )
            escrow_html = (
                "<p><strong>On-Chain Escrow (EVM)</strong> · "
                f"{_esc_line(escrow_info.get('chain_name'))} (Chain ID {int(escrow_info.get('chain_id', 0))}) · "
                f"Quorum: {_esc_line(escrow_info.get('quorum'))} "
                f"({verifier_desc})</p>"
                + (
                    f"<p>Claim deadline: <strong>{_esc_line(claim_dl_str)}</strong></p>"
                    if claim_dl_str
                    else ""
                )
                + "<p>The sponsor set up this payment contract. Use the funding-check command shown for this bounty. "
                "Confirm that the payment contract matches the offer and that funds remain before you start. "
                "Nobody can change the contract&#x27;s rules, but the token&#x27;s issuer (USDT/USDC) can still freeze funds.</p>"
                f"<p>Contract: <code>{_esc_line(escrow_info.get('contract'))}</code>{exp_link_html} · "
                f"Token: <code>{_esc_line(escrow_info.get('token'))}</code> · "
                f"Escrow ID: <code>{_esc_line(escrow_info.get('bounty_id_bytes32'))}</code></p>"
                + (
                    f"<pre>{_esc_line(detail['verify_funding_command'], max_len=400)}</pre>"
                    if detail.get("verify_funding_command")
                    else ""
                )
                + (
                    f"<pre>{_esc_line(detail['claim_command'], max_len=400)}</pre>"
                    if detail.get("claim_command") and detail.get("asset_type") != "dataset"
                    else ""
                )
            )
        is_ds = detail.get("asset_type") == "dataset"
        ds_bounty_html = ""
        if is_ds:
            ds_link = ""
            if detail.get("model_npub") and detail.get("model_repo"):
                rev_qs = (
                    f"?rev={quote(str(detail['revision']), safe='')}"
                    if detail.get("revision")
                    else ""
                )
                ds_href = (
                    self._dataset_path(
                        detail["model_npub"], strip_dataset_prefix(detail["model_repo"])
                    )
                    + rev_qs
                )
                ds_link = f'<p><a href="{ds_href}">View dataset</a></p>'
            pull_part = (
                f"<pre><code>{_esc_line(detail['pull_command'], max_len=400)}</code></pre>"
                if detail.get("pull_command")
                else ""
            )
            ds_bounty_html = (
                f"{ds_link}{pull_part}"
                "<p>Earning on datasets from your own computer isn't available yet. You can still download this dataset with the command above.</p>"
            )
        cmd_html = (
            ""
            if is_ds
            else f"<pre>{_esc_line(detail['enrol_command'], max_len=400)}</pre>"
            f"<pre>{_esc_line(detail['serve_command'], max_len=400)}</pre>"
        )
        ns = (
            f"<h1>Seeding Bounty · {_esc_line(detail['repo'] or detail['bounty_id'])}</h1>"
            f"<p>Status: {_esc_line(detail['status'])} · Reward: {_esc_line(detail['amount_per_epoch'])} per period · "
            f"Pool: {_esc_line(detail['budget'])} {_esc_line(detail['chain_asset'])} · "
            f"Slots: {detail['slots_filled']}/{detail['max_slots']}</p>"
            f"{ds_bounty_html}"
            f"{cov_note}"
            f"{escrow_html}"
            f'<p>Sponsor: <a href="/publishers/{quote(detail["sponsor_npub"], safe="")}">{_esc_line(detail["sponsor_npub"])}</a></p>'
            f"{cmd_html}"
            '<details class="tech-details"><summary>Details for developers</summary>'
            f"<p>Bounty ID: <code>{_esc_line(detail['bounty_id'])}</code> · "
            f"BitTorrent v2 hash: <code>{_esc_line(detail['btmh'])}</code></p>"
            f"{f'<h3>Paid Out (Sponsor Receipts)</h3><ul>{receipts_html}</ul>' if receipts_html else ''}"
            "</details>"
        )
        return _render_shell(
            title=f"Bounty · {detail['repo'] or detail['bounty_id'][:12]} | {BRAND_NAME}",
            description=(
                f"{detail['status']} seeding bounty for {detail['repo'] or detail['bounty_id']}: "
                f"{detail['budget']} {detail['chain_asset']} pool ({detail['slots_filled']}/{detail['max_slots']} slots filled)."
            ),
            route="bounty-detail",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["bounties", detail["bounty_id"]]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _handle_earn_redirect(self, _req: web.Request) -> web.Response:
        return web.Response(
            status=301,
            headers={
                "Location": "/bounties#how-to-earn",
                "Cache-Control": "public, max-age=3600",
            },
        )

    async def _html_publish(self, _req: web.Request) -> web.Response:
        app_esc = html.escape(APP_NAME, quote=True)
        step8_html = (
            "<li><strong>Verify your domain</strong> (Optional): "
            "<p>If you control a website, you can link its domain to your publisher ID.</p>"
            f"<p>Run {app_esc} whoami and copy the pubkey value. Then publish this file at "
            "example.org/.well-known/nostr.json over HTTPS, without redirects, with your own pubkey in it.</p>"
            '<pre><code>{"names": {"_": "your-64-character-pubkey"}}</code></pre>'
            "<p>Then sign a public profile that names your domain. Use the same key that signs your models.</p>"
            f"<pre><code>{app_esc} profile --name Example --nip05 _@example.org</code></pre>"
            "<p>If this key has never had a Nostr profile, add --new.</p>"
            "<p>ShardBee checks your domain in the background. When your public profile and your website "
            "agree, your models show ✓ example.org. This confirms the link between the domain and your "
            "publisher ID. It doesn&#x27;t tell anyone whether a model is safe or good.</p>"
            "<p>To use a named address such as alice@example.org, list the same pubkey value under "
            "alice in nostr.json. In the profile command above, use --nip05 alice@example.org. "
            "Sign with the same key you use for your models. Once the catalog confirms that the "
            "address and publisher ID match, the badge shows ✓ alice@example.org.</p></li>"
            if self.config.verify_publisher_domains
            else (
                "<li><strong>Verified publisher badge:</strong> Today the ✓ badge marks ShardBee&#x27;s own keys. "
                "Verification for other publishers through their own website (NIP-05) is coming. "
                "It will be linked to your publisher ID, the same one that signs your releases.</li>"
            )
        )
        ns = (
            "<h1>Publish an Open-Weight Model</h1>"
            "<p>Share an Open-Weight model from your computer or Hugging Face. "
            "Learn how to publish it and check whether it appears in the catalog.</p>"
            "<ol>"
            "<li><strong>Install ShardBee:</strong> ShardBee runs on your computer. "
            "You need Python 3.12 or 3.13. "
            f"<pre><code>uv tool install {app_esc} --python 3.13</code></pre></li>"
            "<li><strong>Create your publisher ID:</strong> This creates the key that signs everything you publish. "
            "Back up the key file: it <em>is</em> your publisher identity. "
            f"<pre><code>{app_esc} keygen</code></pre>"
            f"<pre><code>{app_esc} whoami</code></pre>"
            "<p>Shows your publisher ID (npub).</p></li>"
            "<li><strong>Start ShardBee (Terminal 1 — leave running):</strong> "
            "Leave it running. It shares your files with people who download them. "
            f"<pre><code>{app_esc} daemon</code></pre></li>"
            "<li><strong>Publish your model (Terminal 2):</strong> Pick one."
            "<p>From a folder on your computer:</p>"
            f"<pre><code>{app_esc} publish ./my-model --repo my-model --license Apache-2.0 "
            f"--tracker {html.escape(PRIMARY_TRACKER_ANNOUNCE)}</code></pre>"
            "<p>Replace ./my-model with your folder, my-model with your repository name and Apache-2.0 with the "
            "model&#x27;s actual license. Omit the license flag if you don&#x27;t know it. "
            "Without --tracker, ShardBee warns that peers may not find your files. "
            "ShardBee keeps its own copy of the files, so you need free disk space at least the size of the model.</p>"
            "<p>Mirror a release from Hugging Face:</p>"
            f"<pre><code>{app_esc} import hf org/model@main "
            f"--tracker {html.escape(PRIMARY_TRACKER_ANNOUNCE)}</code></pre>"
            "<p>Replace org/model with the Hugging Face repository you want to mirror. For a specific release, "
            "replace main with its 40-character commit ID. Only mirror releases you&#x27;re allowed to redistribute.</p></li>"
            "<li><strong>What gets signed:</strong> ShardBee signs a record listing every file with its size and "
            "fingerprint, the license, and the torrent. Anyone can check that the torrent matches what you signed. "
            '<details class="tech-details"><summary>Details for developers</summary>'
            "<p>Publishes a Kind 33003 manifest (tag d=repo@rev), Kind 33004 refs when applicable "
            "(explicit historical Hugging Face imports can omit refs), and a Kind 2003 NIP-35 torrent. "
            "ShardBee accepts .safetensors (including .st), .gguf and .basalt weights, and .npz files containing only numeric arrays. When publishing or importing from Hugging Face, ShardBee checks the file structure. External torrent listings can describe files whose contents ShardBee hasn't inspected. These checks don't tell you whether a model is safe or good. Executable and pickle files are excluded.</p>"
            "</details></li>"
            "<li><strong>How it shows up:</strong> ShardBee sends your signed release information to your configured "
            "servers. The catalog lists valid releases it receives automatically. Check the publication result: "
            "local_only means no server confirmed your release yet; partial means only some publication attempts "
            "were confirmed — check the acknowledgements in the output and retry. "
            '<details class="tech-details"><summary>Details for developers</summary>'
            f"<pre><code>{app_esc} relays list</code></pre>"
            "</details></li>"
            "<li><strong>Check everything works:</strong> "
            f"<pre><code>{app_esc} status</code></pre><p>Shows what your running ShardBee is sharing.</p>"
            f"<pre><code>{app_esc} doctor</code></pre><p>Checks your setup.</p></li>"
            f"{step8_html}"
            "<li><strong>Keep downloads fast:</strong> Leave ShardBee running on an always-on computer. "
            "Sponsors can also fund seeding bounties so others keep your model online too. "
            '<p><a href="/bounties">See bounties →</a> · <a href="/bounties#how-to-earn">How to earn →</a></p></li>'
            "</ol>"
        )
        return _render_shell(
            title=f"Publish an Open-Weight Model — {BRAND_NAME}",
            description=(
                "Share an Open-Weight model from your computer or Hugging Face. "
                "Learn how to publish it and check whether it appears in the catalog."
            ),
            route="publish",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["publish"]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_publisher(self, req: web.Request) -> web.Response:
        pk = _decode_npub_param(req.match_info.get("npub", ""))
        if pk is None:
            return self._error_response(req, 404, "publisher not found")
        pub = await self._run_work(self.indexer.get_publisher, pk)
        if pub is None:
            return self._error_response(req, 404, "publisher not found")
        ident = pub["identity"]
        is_official = ident.get("status") == "official"
        is_nip05 = (not is_official) and ident.get("status") == "nip05" and bool(ident.get("label"))
        badge_line = (
            f"✓ {_esc_line(ident['label'])} · {_esc_line(ident['domain'])}"
            if is_official
            else (f"✓ {_esc_line(ident['label'])}" if is_nip05 else _esc_line(ident["label"]))
        )
        m_rows = "".join(
            f'<li><a href="/models/{quote(m["npub"], safe="")}/'
            f'{"/".join(quote(s, safe="") for s in m["repo"].split("/"))}">{_esc_line(m["repo"])}</a>'
            f"{(' — ' + _esc_line(m['summary'], max_len=240)) if m.get('summary') else ''}</li>"
            for m in pub["models"]
        )
        d_rows = "".join(
            f'<li><a href="{self._dataset_path(d["npub"], d["name"])}">{_esc_line(d["name"])}</a></li>'
            for d in (pub.get("datasets") or [])
        )
        ds_cnt = int(pub.get("dataset_count") or 0)
        ds_cnt_part = (
            f" · {ds_cnt} {'dataset' if ds_cnt == 1 else 'datasets'}" if ds_cnt > 0 else ""
        )
        ds_sec = f"<h2>Datasets</h2><ul>{d_rows}</ul>" if d_rows else ""
        ns = (
            f"<h1>Publisher {_esc_line(pub['npub'])}</h1>"
            f"<p><strong>{badge_line}</strong></p>"
            f"<p>{_esc_line(pub['identity_note'])}</p>"
            f"<p>{pub['model_count']} open-weight models{ds_cnt_part} · {pub['bounty_count']} seeding bounties</p>"
            f"<ul>{m_rows}</ul>"
            f"{ds_sec}"
        )
        page_title = (
            "ShardBee (official) — Publisher"
            if is_official
            else (
                f"{ident['label']} — Publisher | {BRAND_NAME}"
                if is_nip05
                else f"Publisher {pub['npub'][:16]}... | {BRAND_NAME}"
            )
        )
        return _render_shell(
            title=page_title,
            description=f"Nostr publisher {pub['npub']} — {pub['model_count']} open-weight models and {pub['bounty_count']} seeding bounties.",
            route="publisher",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["publishers", pub["npub"]]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    async def _html_interop(self, _req: web.Request) -> web.Response:
        app_esc = html.escape(APP_NAME, quote=True)
        relay_esc = html.escape(PRIMARY_NOSTR_RELAY, quote=True)
        ns = (
            "<h1>Open Interoperability &amp; Collaboration</h1>"
            "<p>ShardBee welcomes open-weight projects, BitTorrent model hubs, and independent mirror operators "
            "to share swarms, co-publish signed releases, and earn seeding bounties together.</p>"
            "<h2>Open Protocol &amp; Shared Swarms (CC0 1.0)</h2>"
            "<p>The ShardBee manifest specification is dedicated to the public domain under CC0 1.0 Universal. "
            "Releases interoperate directly across hybrid BitTorrent v1+v2 swarm profiles: "
            "<code>shardbee-1</code> (native releases), <code>pf-hybrid-1</code> (Pirate Face / direct Hugging Face hybrid swarms), "
            "and <code>of-canonical-1</code> (OpenFace canonical hybrid swarms). "
            f"Signed release records publish automatically to <code>{relay_esc}</code> and default public relays.</p>"
            '<p>Publishing a model? <a href="/publish">See the step-by-step guide →</a></p>'
            "<h2>Honest Attribution &amp; Safe-File Policy</h2>"
            "<p>Every listed release displays a server-derived source label from its verified signed manifest: "
            "<strong>Native on ShardBee</strong>, <strong>From Hugging Face</strong>, "
            "<strong>From Pirate Face</strong>, or <strong>From OpenFace</strong>. "
            "ShardBee accepts .safetensors (including .st), .gguf and .basalt weights, and .npz files containing only numeric arrays. When publishing or importing from Hugging Face, ShardBee checks the file structure. External torrent listings can describe files whose contents ShardBee hasn't inspected. These checks don't tell you whether a model is safe or good. Executable and pickle formats are excluded.</p>"
            "<h2>Mirror &amp; Seeder Bounties</h2>"
            "<p>Any mirror operator can join open seeding bounties with a Nostr key, a reachable BitTorrent port, "
            "and a USDT/USDC payout wallet — no accounts or gatekeepers required.</p>"
            '<section id="quickstart">'
            "<h2>Developer Quickstart</h2>"
            "<p>Start your local node in Terminal 1 (relays are built in), connect Hugging Face tools in Terminal 2, "
            "and verify offline.</p>"
            f"<pre>uv tool install {app_esc} --python 3.13</pre>"
            f"<pre>{app_esc} daemon</pre>"
            f'<pre>eval "$({app_esc} env)"\n{app_esc} doctor --offline</pre>'
            "<h3>Pull a signed model</h3>"
            f"<pre>uv tool install {app_esc} --python 3.13\n"
            f"{app_esc} pull --hf-cache &lt;npub&gt;/&lt;model&gt; --revision &lt;rev&gt;</pre>"
            "<h3>Earn seeding bounties</h3>"
            f"<pre># Terminal 1\n{app_esc} keygen\n{app_esc} adopt-cache --pin\n{app_esc} daemon\n\n"
            f"# Terminal 2\n{app_esc} bounty enroll &lt;bounty_id&gt; --endpoint &lt;ip:6881&gt; "
            "--payout-address &lt;your-evm-address&gt; --rpc-url &lt;your-rpc-url&gt;\n"
            f"{app_esc} bounty serve &lt;bounty_id&gt; --watch</pre>"
            "</section>"
        )
        return _render_shell(
            title=f"Interoperability & Open Protocol | {BRAND_NAME}",
            description=(
                "Open CC0 1.0 manifest spec, shared hybrid BitTorrent v1+v2 swarm profiles, and self-serve "
                "Nostr publishing for open-weight projects, torrent hubs, and mirror operators."
            ),
            route="interop",
            mode=self.config.mode,
            canonical=_canonical_url(self.config.public_url, ["interop"]),
            public_url=self.config.public_url,
            noscript_html=ns,
            domain_checks=self.config.verify_publisher_domains,
        )

    # --- Server lifecycle ---

    async def start(self) -> CatalogServer:
        self._runner = web.AppRunner(self.build_app(), access_log_class=_RedactingAccessLogger)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, self.config.host, self.config.port)
        await self._site.start()
        self.port = self._site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        return self

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = self._site = None
        self.close()

    async def __aenter__(self) -> CatalogServer:
        return await self.start()

    async def __aexit__(self, *exc: Any) -> None:
        await self.stop()
