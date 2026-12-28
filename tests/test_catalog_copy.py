"""MR-2 C5 tests: plain-English copy, verification vocabulary, banned terms, tagline & frozen pins."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path

import pytest
from aiohttp import test_utils

from shardbee.catalog.indexer import (
    LABEL_EXT_CRAWLER_CHECKED,
    LABEL_EXT_MAGNET_ONLY,
    LABEL_EXT_PUBLISHER_DECLARED,
    LABEL_SIGNATURE_VERIFIED,
    LABEL_TORRENT_VERIFIED,
    CatalogConfig,
)
from shardbee.catalog.server import CatalogServer

REPO_ROOT = Path(__file__).resolve().parents[1]
CATALOG_DIR = REPO_ROOT / "src" / "shardbee" / "catalog"
STATIC_DIR = CATALOG_DIR / "static"


def test_verification_vocabulary_constants() -> None:
    assert LABEL_TORRENT_VERIFIED == "Torrent checked"
    assert LABEL_SIGNATURE_VERIFIED == "Publisher signed · torrent not yet checked"
    assert LABEL_EXT_CRAWLER_CHECKED == "Older torrent · file list checked"
    assert LABEL_EXT_PUBLISHER_DECLARED == "Older torrent · publisher's file list"
    assert LABEL_EXT_MAGNET_ONLY == "Older torrent · magnet only"


def test_absent_old_copy_strings_and_banned_terms() -> None:
    targets = {
        "catalog.js": (STATIC_DIR / "catalog.js").read_text(encoding="utf-8"),
        "donate.js": (STATIC_DIR / "donate.js").read_text(encoding="utf-8"),
        "claim.js": (STATIC_DIR / "claim.js").read_text(encoding="utf-8"),
        "server.py": (CATALOG_DIR / "server.py").read_text(encoding="utf-8"),
    }
    case_sensitive_absent = (
        "Verify bytecode/funding",
        "Answer spot checks & collect EIP-712 vouchers",
        "Drop-in HF_ENDPOINT",
        "1 slot per /24 or /48 subnet",
        "1 slot per subnet",
        "Unverified Public Key",
        "Confirm createBounty",
        "open-weights",
        "Files verified",
        "Technical & verification details",
        "Technical &amp; verification details",
        "Four steps to start seeding",
        "Open models",
        "Torrent contents checked",
        "checked safe model files",
        "Full-copy BitTorrent piece checks",
        "Safe weight formats",
        "safe model formats",
    )
    for name, src in targets.items():
        for old in case_sensitive_absent:
            assert old not in src, f"stale copy {old!r} still present in {name}"
        assert "torrent-verified" not in src.lower(), (
            f"stale 'torrent-verified' still present in {name}"
        )
        assert "`" not in src, f"literal markdown backtick found in {name}"

    expected_format_text = (
        "ShardBee accepts .safetensors (including .st), .gguf and .basalt weights, and .npz files "
        "containing only numeric arrays. When publishing or importing from Hugging Face, ShardBee "
        "checks the file structure. External torrent listings can describe files whose contents "
        "ShardBee hasn't inspected. These checks don't tell you whether a model is safe or good."
    )
    assert expected_format_text in targets["catalog.js"]
    assert expected_format_text in targets["server.py"]
    assert "safetensors, GGUF & Basalt" in targets["catalog.js"]

    banned = "k" + "yc"
    all_checked = {
        **targets,
        "theme.js": (STATIC_DIR / "theme.js").read_text(encoding="utf-8"),
        "identity.py": (CATALOG_DIR / "identity.py").read_text(encoding="utf-8"),
    }
    for name, src in all_checked.items():
        low = src.lower()
        assert banned not in low, f"disallowed enrollment term in {name}"
        assert ("un" + "audited") not in low, f"disallowed word in {name}"


def test_claim_js_static_lint() -> None:
    js_src = (STATIC_DIR / "claim.js").read_text(encoding="utf-8")
    for bad in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "javascript:",
        "openface.co",
        "http://",
        "https://",
        "style:",
        ".style.",
        "styleWidth",
        "<form",
    ):
        assert bad not in js_src, f"forbidden pattern {bad!r} in claim.js"
    assert "unaudited" not in js_src.lower()
    css_src = (STATIC_DIR / "catalog.css").read_text(encoding="utf-8")
    assert (
        ".claim-host .trust-note, .claim-host .donate-status { overflow-wrap: anywhere; }"
        in css_src
    )


def test_claim_reclaim_wording_and_frozen_pins() -> None:
    catalog_js = (STATIC_DIR / "catalog.js").read_text(encoding="utf-8")
    donate_js = (STATIC_DIR / "donate.js").read_text(encoding="utf-8")
    server_py = (CATALOG_DIR / "server.py").read_text(encoding="utf-8")

    # Claim and reclaim wording
    assert "prepares your claim" in catalog_js
    assert "submit" in catalog_js.lower()
    assert "confirm the transaction" in donate_js
    assert "Use recommended settings" in donate_js

    # Frozen pins (§0.3)
    assert "05 // Claim on-chain" in catalog_js
    assert "Terminal 3 (separate terminal)" in catalog_js
    assert 'rest.startsWith("bounty claim ")' in catalog_js
    assert 'rest.startsWith("escrow status ")' in catalog_js
    assert '"slots unknown"' in catalog_js
    assert "Demo Catalog" in server_py

    # Dataset section 8 exact copy pins in catalog.js and server.py
    for exact in (
        "Data for training and testing AI, shared over BitTorrent. Each release is signed by its publisher.",
        "Published by an independent publisher. ShardBee doesn't seed or fund this dataset.",
        "The trackers we checked reported no seeders. Your torrent app may have trouble downloading this dataset.",
        "After downloading, use the folder that the command prints.",
        "Open magnet link",
        "Download .torrent",
        "Download with ShardBee",
        "Load in Python",
        "No datasets yet.",
        "No datasets match your search.",
        "Dataset not found",
        "Search datasets by name or license",
        "All formats",
        "Open licenses",
        "Other licenses",
        "Browse datasets →",
        "View dataset",
        "Earning on datasets from your own computer isn't available yet. You can still download this dataset with the command above.",
    ):
        assert exact in catalog_js, f"missing exact dataset copy in catalog.js: {exact!r}"
    assert (
        "Earning on datasets from your own computer isn't available yet. "
        "You can still download this dataset with the command above." in server_py
    )
    assert "Download the dataset with ShardBee, then keep it seeding." not in catalog_js
    assert "Download the dataset with ShardBee, then keep it seeding." not in server_py
    assert (
        "Browse datasets shared over BitTorrent. Each release is signed by its publisher."
        in server_py
    )
    assert "Download it over BitTorrent." in server_py


def test_tagline_in_noscript_html_and_rendered_spa_hero() -> None:
    # 1. Noscript home HTML
    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="demo", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                home_html = await (await cli.get("/")).text()
                assert "Nobody Can Take Down" in home_html
        finally:
            srv.close()

    asyncio.run(_run())

    # 2. Normalised rendered hero heading text via Node VM
    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")

    js_path = STATIC_DIR / "catalog.js"
    probe = r"""
const fs = require("fs");
const assert = require("assert");
const vm = require("vm");

const code = fs.readFileSync(process.argv[1], "utf8");
function makeNode(tag) {
  return {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    dataset: {},
    attrs: {},
    children: [],
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    get firstChild() { return this.children[0] || null; },
    removeChild(ch) { const i = this.children.indexOf(ch); if (i >= 0) this.children.splice(i, 1); },
    appendChild(ch) { this.children.push(ch); return ch; },
    append(...chs) { for (const c of chs) if (c != null) this.children.push(c); },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === "class") this.className = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; },
    addEventListener() {},
    scrollIntoView() {},
  };
}
function collectText(n) {
  if (!n) return "";
  if (n.nodeType === 3) return n.textContent || "";
  if (n.tagName === "BR") return " ";
  let out = n.textContent || "";
  for (const ch of (n.children || [])) out += collectText(ch);
  return out;
}
function findAll(n, pred, out = []) {
  if (!n || typeof n !== "object") return out;
  if (pred(n)) out.push(n);
  for (const ch of (n.children || [])) findAll(ch, pred, out);
  return out;
}
const appEl = makeNode("div");
appEl.dataset = { appName: "shardbee", mode: "live", route: "home" };
const mainEl = makeNode("main");
const sandbox = {
  console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map, Math, RegExp, Error, Promise,
  encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout, navigator: {},
  document: {
    body: makeNode("body"),
    createElement: makeNode,
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    getElementById(id) {
      if (id === "catalog-app") return appEl;
      if (id === "catalog-main") return mainEl;
      return null;
    },
    querySelectorAll() { return []; },
  },
  fetch: () => new Promise(() => {}),
  window: {
    location: { origin: "https://shardbee.example", pathname: "/", search: "", hash: "" },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: { pushState() {}, replaceState() {} },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener() {},
  },
};
vm.runInNewContext(code, sandbox);
const h1 = findAll(mainEl, (n) => n.tagName === "H1" && n.className === "hero-title")[0];
assert(h1, "missing hero h1");
const norm = collectText(h1).replace(/\s+/g, " ").trim();
assert(norm.includes("Nobody Can Take Down"), "tagline missing from hero h1: " + norm);
console.log("HERO_TAGLINE_OK");
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "HERO_TAGLINE_OK" in proc.stdout
