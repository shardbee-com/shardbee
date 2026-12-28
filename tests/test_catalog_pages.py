"""MR-2 C4 tests: publisher identity, /.well-known/nostr.json, /bounties merge, /publish & CLI parity."""

from __future__ import annotations

import asyncio
import re
import shlex
from pathlib import Path

import pytest
from aiohttp import test_utils

from shardbee.catalog import identity
from shardbee.catalog.demo import DEMO_BASE_TS, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CATALOG_CSP, CatalogServer
from shardbee.constants import DEFAULT_NOSTR_RELAYS
from shardbee.nostr.keys import decode_nip19
from tests.test_catalog_ext_ui import _make_ext_event

REPO_ROOT = Path(__file__).resolve().parents[1]

_PUBLISH_COMMANDS_AND_RELAY: tuple[tuple[str, bool], ...] = (
    ("shardbee keygen", False),
    ("shardbee whoami", False),
    ("shardbee daemon", True),
    (
        (
            "shardbee publish ./my-model --repo my-model --license Apache-2.0 "
            "--tracker https://tracker.shardbee.com/announce"
        ),
        True,
    ),
    (
        "shardbee import hf org/model@main --tracker https://tracker.shardbee.com/announce",
        True,
    ),
    ("shardbee relays list", False),
    ("shardbee status", False),
    ("shardbee doctor", True),
)


def _isolated_live_server(
    *,
    public_url: str | None = None,
    trusted_crawlers: frozenset[str] = frozenset(),
) -> CatalogServer:
    return CatalogServer(
        CatalogConfig(
            mode="live",
            db_path=":memory:",
            relays=(),
            public_url=public_url,
            scrape_enabled=False,
            trusted_crawlers=trusted_crawlers,
        ),
        start_sync_loop=False,
        start_scrape_loop=False,
    )


def test_nostr_json_live_shardbee_and_gating() -> None:
    seeder_hex = decode_nip19(identity.SEEDER_NPUB)[1].lower()
    crawler_hex = decode_nip19(identity.CRAWLER_NPUB)[1].lower()
    curator_hex = decode_nip19(identity.CURATOR_NPUB)[1].lower()

    async def _run() -> None:
        # 1. Live mode + shardbee.com serves NIP-05 nostr.json with CORS + CORP cross-origin
        srv = _isolated_live_server(public_url="https://shardbee.com")
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r = await cli.get(
                    "/.well-known/nostr.json",
                    headers={"Origin": "https://example.org"},
                )
                assert r.status == 200
                assert r.headers.get("Content-Type") == "application/json; charset=utf-8"
                assert r.headers.get("Access-Control-Allow-Origin") == "*"
                assert r.headers.get("Cross-Origin-Resource-Policy") == "cross-origin"
                assert r.headers.get("Cache-Control") == "public, max-age=300"
                assert r.headers.get("Content-Security-Policy") == CATALOG_CSP

                data = await r.json()
                assert data["names"] == {
                    "_": seeder_hex,
                    "shardbee": seeder_hex,
                    "crawler": crawler_hex,
                    "curator": curator_hex,
                }
                assert data["relays"] == {
                    seeder_hex: list(DEFAULT_NOSTR_RELAYS),
                    crawler_hex: list(DEFAULT_NOSTR_RELAYS),
                    curator_hex: list(DEFAULT_NOSTR_RELAYS),
                }
                for hex_val in data["names"].values():
                    assert re.fullmatch(r"[0-9a-f]{64}", hex_val)

                # ?name=crawler filters
                r_cr = await cli.get("/.well-known/nostr.json?name=crawler")
                assert r_cr.status == 200
                assert await r_cr.json() == {
                    "names": {"crawler": crawler_hex},
                    "relays": {crawler_hex: list(DEFAULT_NOSTR_RELAYS)},
                }

                # Unknown or whitespace-padded name returns empty 200 (never 400)
                for bad_name in ("nobody", "%20crawler%20"):
                    r_bad = await cli.get(f"/.well-known/nostr.json?name={bad_name}")
                    assert r_bad.status == 200
                    assert await r_bad.json() == {"names": {}, "relays": {}}

                # HEAD returns 200 with headers
                r_head = await cli.head("/.well-known/nostr.json")
                assert r_head.status == 200
                assert r_head.headers.get("Cross-Origin-Resource-Policy") == "cross-origin"
                assert r_head.headers.get("Content-Security-Policy") == CATALOG_CSP

                # Other routes keep same-origin CORP
                r_home = await cli.get("/")
                assert r_home.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
        finally:
            srv.close()

        # 2. Demo mode returns 404 (even if public_url is shardbee.com)
        srv_demo = CatalogServer(
            CatalogConfig(mode="demo", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                r404 = await cli.get("/.well-known/nostr.json", headers={"Host": "shardbee.com"})
                assert r404.status == 404
        finally:
            srv_demo.close()

        # 3. Live mode on another domain returns 404 (never trusts request Host header)
        srv_other = _isolated_live_server(public_url="https://example.org")
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_other.build_app())) as cli:
                r404 = await cli.get("/.well-known/nostr.json", headers={"Host": "shardbee.com"})
                assert r404.status == 404
        finally:
            srv_other.close()

    asyncio.run(_run())


def test_earn_redirect_publish_ssr_and_open_bounties_empty_state() -> None:
    async def _run() -> None:
        srv = _isolated_live_server(public_url="https://shardbee.com")
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # /earn returns 301 with Location
                r_earn = await cli.get("/earn", allow_redirects=False)
                assert r_earn.status == 301
                assert r_earn.headers.get("Location") == "/bounties#how-to-earn"

                # /publish SSR
                r_pub = await cli.get("/publish")
                assert r_pub.status == 200
                pub_html = await r_pub.text()
                assert '<link rel="canonical" href="https://shardbee.com/publish">' in pub_html
                title_m = re.search(r"<title>(.*?)</title>", pub_html, re.DOTALL)
                assert title_m is not None and "Open-Weight" in title_m.group(1)

                ns_m = re.search(r"<noscript>(.*?)</noscript>", pub_html, re.DOTALL)
                assert ns_m is not None
                ns_html = ns_m.group(1)
                assert "uv tool install shardbee --python 3.13" in ns_html
                for cmd, _ in _PUBLISH_COMMANDS_AND_RELAY:
                    assert cmd in ns_html, f"missing command in /publish noscript: {cmd}"
                assert "local_only means no server confirmed your release yet" in ns_html
                assert "partial means only some publication attempts were confirmed" in ns_html
                for code_m in re.finditer(r"<code>(.*?)</code>", ns_html, re.DOTALL):
                    assert "<" not in code_m.group(1) and "&lt;" not in code_m.group(1), (
                        f"placeholder '<' inside <code>: {code_m.group(1)}"
                    )

                # /bounties SSR empty open state keeps walkthrough visible
                b_html = await (await cli.get("/bounties")).text()
                assert (
                    "No open bounties right now. View all bounties to see previous offers."
                    in b_html
                )
                assert 'id="how-to-earn"' in b_html
        finally:
            srv.close()

    asyncio.run(_run())


def test_publish_cli_command_parity_and_relay_flags() -> None:
    from shardbee.cli import build_parser

    readme_lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    assert "uv tool install shardbee --python 3.13" in readme_lines

    parser = build_parser()
    variants: list[tuple[str, bool]] = [
        *_PUBLISH_COMMANDS_AND_RELAY,
        (
            (
                f"shardbee import hf org/model@{'a' * 40} "
                "--tracker https://tracker.shardbee.com/announce"
            ),
            True,
        ),
    ]
    for cmd, accepts_relay in variants:
        tokens = shlex.split(cmd)
        assert tokens[0] == "shardbee"
        parsed = parser.parse_args(tokens[1:])
        assert parsed is not None
        if accepts_relay:
            parsed_relay = parser.parse_args([*tokens[1:], "--relay", "wss://relay.example.org"])
            assert parsed_relay is not None


def test_publisher_identity_unit_and_seeder_npub_parity() -> None:
    from shardbee import seedbox

    assert identity.SEEDER_NPUB == seedbox.DEFAULT_OFFICIAL_SEEDER_NPUB

    seeder_hex = decode_nip19(identity.SEEDER_NPUB)[1].lower()
    crawler_hex = decode_nip19(identity.CRAWLER_NPUB)[1].lower()
    curator_hex = decode_nip19(identity.CURATOR_NPUB)[1].lower()

    id_seeder = identity.publisher_identity(seeder_hex)
    assert id_seeder["status"] == "official"
    assert id_seeder["nip05"] == "shardbee.com"
    assert "own publishing and seeding key" in id_seeder["note"]
    assert len(id_seeder["note"]) <= 240

    id_crawler = identity.publisher_identity(crawler_hex)
    assert id_crawler["status"] == "official"
    assert id_crawler["nip05"] == "crawler@shardbee.com"
    assert "mirror crawler" in id_crawler["note"]
    assert len(id_crawler["note"]) <= 240

    id_curator = identity.publisher_identity(curator_hex)
    assert id_curator["status"] == "official"
    assert id_curator["nip05"] == "curator@shardbee.com"
    assert "curator key" in id_curator["note"]
    assert len(id_curator["note"]) <= 240

    random_hex = demo_keypair("random-independent-pub").pubkey_hex
    id_indie = identity.publisher_identity(random_hex, featured=False)
    assert id_indie["status"] == "independent"
    assert id_indie["nip05"] is None
    assert "haven't confirmed who is behind it" in id_indie["note"]
    assert len(id_indie["note"]) <= 240

    id_feat = identity.publisher_identity(random_hex, featured=True)
    assert id_feat["status"] == "independent"
    assert id_feat["note"].endswith("This catalog's operator features this publisher.")
    assert len(id_feat["note"]) <= 240

    for item in (id_seeder, id_crawler, id_curator, id_indie, id_feat):
        assert item["status"] != "nip05"

    # Official keys ALWAYS ignore verified_domain
    id_seeder_dom = identity.publisher_identity(seeder_hex, verified_domain="example.org")
    assert id_seeder_dom["status"] == "official"
    assert id_seeder_dom["domain"] == "shardbee.com"
    assert id_seeder_dom["nip05"] == "shardbee.com"

    # Valid root domain produces nip05 status with note <= 240 chars (including 64-char + featured)
    id_nip05 = identity.publisher_identity(
        random_hex, featured=False, verified_domain="Example.ORG"
    )
    assert id_nip05["status"] == "nip05"
    assert id_nip05["label"] == "example.org"
    assert id_nip05["domain"] == "example.org"
    assert id_nip05["nip05"] == "_@example.org"
    assert id_nip05["note"] == (
        "example.org confirms this publisher ID belongs to it. "
        "That doesn't tell you whether the models are safe or good."
    )
    assert len(id_nip05["note"]) <= 240

    dom64 = ("a" * 52) + ".example.org"
    assert len(dom64) == 64
    id_long_feat = identity.publisher_identity(random_hex, featured=True, verified_domain=dom64)
    assert id_long_feat["status"] == "nip05"
    assert id_long_feat["domain"] == dom64
    assert id_long_feat["note"].endswith("This catalog's operator features this publisher.")
    assert len(id_long_feat["note"]) <= 240

    # Refused or invalid domains fall back to independent
    for bad_dom in ("shardbee.com", "sub.shardbee.com", "my-shardbee.org", "localhost", "1.2.3.4"):
        id_bad = identity.publisher_identity(random_hex, verified_domain=bad_dom)
        assert id_bad["status"] == "independent", (bad_dom, id_bad)
        assert id_bad["domain"] is None
        assert id_bad["nip05"] is None

    # Named claims produce status="nip05", domain=None, full address in label & nip05, exact note <= 240
    id_named = identity.publisher_identity(
        random_hex, featured=False, verified_domain="Alice@Example.ORG"
    )
    assert id_named == {
        "status": "nip05",
        "label": "alice@example.org",
        "domain": None,
        "nip05": "alice@example.org",
        "note": (
            "example.org lists this publisher ID as alice. "
            "That doesn't tell you whether the models are safe or good."
        ),
    }

    name32 = "a" * 32
    id_named_max = identity.publisher_identity(
        random_hex, featured=True, verified_domain=f"{name32}@{dom64}"
    )
    assert id_named_max["status"] == "nip05"
    assert id_named_max["label"] == f"{name32}@{dom64}"
    assert id_named_max["domain"] is None
    assert id_named_max["nip05"] == f"{name32}@{dom64}"
    assert id_named_max["note"] == (
        f"{dom64} lists this publisher ID as {name32}. "
        "That doesn't tell you whether the models are safe or good. "
        "This catalog's operator features this publisher."
    )
    assert len(id_named_max["note"]) <= 240

    # Official keys still ignore named claims
    id_seeder_named = identity.publisher_identity(seeder_hex, verified_domain="alice@example.org")
    assert id_seeder_named == id_seeder

    # Refused/overlong named claims fall back to independent
    for bad_named in (
        "shardbee@example.org",
        f"{'a' * 33}@example.org",
        "a@b@example.org",
    ):
        id_bad_n = identity.publisher_identity(random_hex, verified_domain=bad_named)
        assert id_bad_n["status"] == "independent", (bad_named, id_bad_n)
        assert id_bad_n["domain"] is None
        assert id_bad_n["nip05"] is None


def test_publisher_identity_integration_crawler_trust_and_empty_404(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kp = demo_keypair("throwaway-official-crawler")
    monkeypatch.setitem(identity._ROLE_BY_HEX, kp.pubkey_hex.lower(), "crawler")

    btih = "d" * 40
    ev_at, _ = _make_ext_event(
        kp,
        repo="academictorrents/Sample-AT-Model",
        btih=btih,
        source="academic_torrents",
        source_url=f"https://academictorrents.com/details/{btih}",
        created_at=DEMO_BASE_TS + 200,
    )

    async def _run() -> None:
        # 1. Trusted crawler + mapped official -> keeps academic_torrents origin, verified_creator is None
        srv = _isolated_live_server(
            public_url="https://shardbee.com",
            trusted_crawlers=frozenset({kp.pubkey_hex}),
        )
        try:
            assert srv.indexer.ingest_events([ev_at], now=DEMO_BASE_TS + 210).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                m_list = await (await cli.get("/api/v1/models")).json()
                assert m_list["total"] == 1
                item = m_list["items"][0]
                assert item["publisher_official"] is True
                assert item["origin"] == "academic_torrents"
                assert item["verified_creator"] is None

                pub = await (await cli.get(f"/api/v1/publishers/{kp.npub}")).json()
                assert pub["identity"]["status"] == "official"
                assert pub["identity"]["nip05"] == "crawler@shardbee.com"
                assert pub["identity_note"] == pub["identity"]["note"]

                pub_html = await (await cli.get(f"/publishers/{kp.npub}")).text()
                assert "<title>ShardBee (official) — Publisher</title>" in pub_html
                assert "ShardBee (official)" in pub_html

                det_html = await (
                    await cli.get(f"/models/{kp.npub}/academictorrents/Sample-AT-Model")
                ).text()
                assert "✓ ShardBee (official) · shardbee.com" in det_html

                # Official key with no indexed activity still returns 404
                r_empty = await cli.get(f"/api/v1/publishers/{identity.CURATOR_NPUB}")
                assert r_empty.status == 404
        finally:
            srv.close()

        # 2. Regression: same mapped official key WITHOUT trusted_crawlers collapses to origin=magnet
        srv_untrusted = _isolated_live_server(public_url="https://shardbee.com")
        try:
            assert (
                srv_untrusted.indexer.ingest_events([ev_at], now=DEMO_BASE_TS + 210).accepted == 1
            )
            async with test_utils.TestClient(
                test_utils.TestServer(srv_untrusted.build_app())
            ) as cli:
                m_list = await (await cli.get("/api/v1/models")).json()
                assert m_list["total"] == 1
                item = m_list["items"][0]
                assert item["publisher_official"] is True
                assert item["origin"] == "magnet"
                assert item["verified_creator"] is None
        finally:
            srv_untrusted.close()

    asyncio.run(_run())


def test_spa_navigation_keeps_canonical_on_current_route() -> None:
    """iOS Share uses <link rel=canonical>; SPA route changes must move it (and og:url) off the landing page."""
    js_src = (
        Path(__file__).resolve().parents[1] / "src/shardbee/catalog/static/catalog.js"
    ).read_text()
    route = js_src[js_src.index("async function renderRoute()") :]
    assert "syncCanonical(path);" in route[: route.index("try {")]
    helper = js_src[js_src.index("function syncCanonical(path)") :]
    helper = helper[: helper.index("\n  }\n")]
    assert (
        'link.setAttribute("href", href)' in helper
        and 'ogUrl.setAttribute("content", href)' in helper
    )


def test_publish_domain_checks_flag_off_vs_on_and_profile_cli_parity() -> None:
    from shardbee.cli import build_parser

    # Profile command parses with and without --relay (kept out of _PUBLISH_COMMANDS_AND_RELAY)
    profile_cmd = "shardbee profile --name Example --nip05 _@example.org"
    assert all(cmd != profile_cmd for cmd, _ in _PUBLISH_COMMANDS_AND_RELAY)
    parser = build_parser()
    tokens = shlex.split(profile_cmd)
    assert parser.parse_args(tokens[1:]) is not None
    assert parser.parse_args([*tokens[1:], "--relay", "wss://relay.example.org"]) is not None

    async def _run() -> None:
        # 1. Flag OFF (default): no data-domain-checks attribute anywhere, today's "is coming" text
        srv_off = _isolated_live_server(public_url="https://shardbee.com")
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_off.build_app())) as cli:
                for path in ("/", "/models", "/publish", "/bounties", "/interop", "/no-such-page"):
                    html_txt = await (await cli.get(path)).text()
                    assert "data-domain-checks" not in html_txt, path
                pub_off = await (await cli.get("/publish")).text()
                assert (
                    "Verification for other publishers through their own website (NIP-05) is coming."
                    in pub_off
                )
                assert profile_cmd not in pub_off
        finally:
            srv_off.close()

        # 2. Flag ON: data-domain-checks="1" on every HTML shell + new step 08 on /publish
        srv_on = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                relays=(),
                public_url="https://shardbee.com",
                scrape_enabled=False,
                verify_publisher_domains=True,
            ),
            start_sync_loop=False,
            start_scrape_loop=False,
            start_domain_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_on.build_app())) as cli:
                for path in ("/", "/models", "/publish", "/bounties", "/interop", "/no-such-page"):
                    html_txt = await (await cli.get(path)).text()
                    assert 'data-domain-checks="1"' in html_txt, path
                pub_on = await (await cli.get("/publish")).text()
                ns_m = re.search(r"<noscript>(.*?)</noscript>", pub_on, re.DOTALL)
                assert ns_m is not None
                ns_html = ns_m.group(1)
                assert "Verify your domain" in ns_html
                assert '{"names": {"_": "your-64-character-pubkey"}}' in ns_html
                assert profile_cmd in ns_html
                assert "If this key has never had a Nostr profile, add --new." in ns_html
                assert "is coming" not in ns_html
                for code_m in re.finditer(r"<code>(.*?)</code>", ns_html, re.DOTALL):
                    assert "<" not in code_m.group(1) and "&lt;" not in code_m.group(1), (
                        f"placeholder '<' inside <code>: {code_m.group(1)}"
                    )
        finally:
            srv_on.close()

    asyncio.run(_run())


def test_publish_step08_node_dom_probe_on_off_and_spa_navigation() -> None:
    import shutil
    import subprocess

    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")

    js_path = REPO_ROOT / "src" / "shardbee" / "catalog" / "static" / "catalog.js"
    probe = r"""
const fs = require("fs");
const assert = require("assert");
const vm = require("vm");

const code = fs.readFileSync(process.argv[1], "utf8");

function makeNode(tag) {
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    value: "",
    id: "",
    dataset: {},
    attrs: {},
    children: [],
    listeners: {},
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); node.className = [...this._set].join(" "); },
      remove(c) { this._set.delete(c); node.className = [...this._set].join(" "); },
      toggle(c, force) {
        if (force === undefined) {
          if (this._set.has(c)) this._set.delete(c); else this._set.add(c);
        } else if (force) this._set.add(c);
        else this._set.delete(c);
        node.className = [...this._set].join(" ");
      },
      contains(c) { return this._set.has(c); },
    },
    get firstChild() { return this.children[0] || null; },
    removeChild(ch) { const i = this.children.indexOf(ch); if (i >= 0) this.children.splice(i, 1); return ch; },
    appendChild(ch) { this.children.push(ch); return ch; },
    append(...chs) { for (const c of chs) { if (c == null) throw new TypeError("null child"); this.children.push(c); } },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "class") {
        this.className = String(v);
        this.classList._set = new Set(String(v).split(/\s+/).filter(Boolean));
      }
    },
    getAttribute(k) { return this.attrs[k] !== undefined ? this.attrs[k] : null; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    closest() { return null; },
    scrollIntoView() {},
  };
  return node;
}

function walk(n, fn) {
  if (!n || typeof n !== "object") return;
  fn(n);
  for (const ch of (n.children || [])) walk(ch, fn);
}
function findAll(root, pred) {
  const out = [];
  walk(root, (n) => { if (pred(n)) out.push(n); });
  return out;
}
function textOf(n) {
  if (!n) return "";
  if (typeof n === "string") return n;
  if (n.nodeType === 3) return n.textContent || "";
  return (n.textContent || "") + (n.children || []).map(textOf).join("");
}

function boot(initialPath, { domainChecks = false, customRelay = "" } = {}) {
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode: "live", route: initialPath === "/publish" ? "publish" : "home" };
  if (domainChecks) appEl.dataset.domainChecks = "1";
  const mainEl = makeNode("main");
  mainEl.id = "catalog-main";
  const toastEl = makeNode("div");
  const netToggle = makeNode("button");
  const netDrawer = makeNode("div");
  const navPub = makeNode("a");
  navPub.setAttribute("href", "/publish");
  navPub.setAttribute("data-nav", "1");

  const loc = { origin: "https://shardbee.example", pathname: initialPath, search: "", hash: "" };
  const doc = {
    title: "",
    body: makeNode("body"),
    createElement: makeNode,
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    getElementById(id) {
      if (id === "catalog-app") return appEl;
      if (id === "catalog-main") return mainEl;
      if (id === "toast") return toastEl;
      if (id === "network-toggle") return netToggle;
      if (id === "network-drawer") return netDrawer;
      return findAll(mainEl, (n) => n.id === id)[0] || null;
    },
    querySelectorAll(sel) {
      if (sel.includes("data-nav")) return [navPub];
      return [];
    },
    querySelector() { return null; },
  };
  const storage = { shardbee_custom_relay: customRelay || "" };
  const win = {
    location: loc,
    localStorage: {
      getItem: (k) => (storage[k] ? storage[k] : null),
      setItem: (k, v) => { storage[k] = String(v); },
      removeItem: (k) => { delete storage[k]; },
    },
    history: {
      pushState(_st, _t, path) {
        const u = new URL(path, loc.origin);
        loc.pathname = u.pathname;
        loc.search = u.search;
        loc.hash = u.hash;
      },
      replaceState() {},
    },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener() {},
  };
  const sandbox = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map,
    Math, RegExp, Error, Promise, encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout,
    navigator: {},
    document: doc,
    window: win,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        models: 0, verified_models: 0, selected_verified_models: 0, manifests: 0,
        live_models: 0, total_bytes: 0, total_files: 0, bounties: 0, open_bounties: 0,
        items: [], total: 0, default_relays: [], server_time: 1750000000,
      }),
    }),
  };
  vm.runInNewContext(code, sandbox);
  return new Promise((resolve) => setTimeout(() => resolve({ mainEl, navPub }), 50));
}

(async () => {
  // 1. Direct /publish with domainChecks OFF
  const off = await boot("/publish", { domainChecks: false });
  const txtOff = textOf(off.mainEl);
  assert(txtOff.includes("08 // Verified publisher badge"), "missing default step 08");
  assert(txtOff.includes("(NIP-05) is coming."), "missing 'is coming' copy");
  assert(!txtOff.includes("08 // Verify your domain"), "new step 08 must stay hidden when off");

  // 2. Direct /publish with domainChecks ON + custom relay appends --relay to shardbee profile
  const on = await boot("/publish", { domainChecks: true, customRelay: "wss://relay.example.org" });
  const txtOn = textOf(on.mainEl);
  assert(txtOn.includes("08 // Verify your domain"), "missing enabled step 08");
  assert(txtOn.includes("File on your website — nostr.json"), "missing nostr.json snippet title");
  assert(txtOn.includes("Terminal 2 — sign your profile"), "missing profile snippet title");
  assert(txtOn.includes('{"names": {"_": "your-64-character-pubkey"}}'), "missing nostr.json body");
  assert(
    txtOn.includes("shardbee profile --name Example --nip05 _@example.org --relay wss://relay.example.org"),
    "custom relay should be appended to shardbee profile"
  );
  assert(!txtOn.includes("(NIP-05) is coming."), "old step 08 must not render when on");

  // 3. Starting on / (another page) with domainChecks ON, then navigating to /publish via SPA link
  const nav = await boot("/", { domainChecks: true });
  const clickHandlers = nav.navPub.listeners.click || [];
  assert(clickHandlers.length >= 1, "expected click listener on nav link");
  clickHandlers[0]({ button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 50));
  const txtNav = textOf(nav.mainEl);
  assert(txtNav.includes("08 // Verify your domain"), "SPA navigation to /publish must show enabled step 08");
  assert(txtNav.includes("shardbee profile --name Example --nip05 _@example.org"), "SPA navigation missing profile snippet");
  console.log("PUBLISH_STEP08_DOM_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "PUBLISH_STEP08_DOM_OK" in proc.stdout
