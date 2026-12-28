"""Web routes, JSON API filters/pagination, proxy-accurate snippets, --demo, and CLI tests for M6."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee.bounty.events import build_bounty_offer, manifest_digest
from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS


def _canonical_escrow_settlement(
    sponsor: Any,
    *,
    chain_id: int = 137,
    symbol: str = "USDC",
    claim_deadline: int,
) -> dict[str, Any]:
    return {
        "mode": "evm_escrow_v1",
        "chain_id": chain_id,
        "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "token": EVM_ESCROW_CHAINS[chain_id].tokens[symbol].address,
        "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "verifiers": [
            {
                "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                "nostr_pubkey": sponsor.pubkey_hex,
            }
        ],
        "threshold": 1,
        "claim_deadline": claim_deadline,
    }


from shardbee.catalog.cli import build_catalog_parser, config_from_args
from shardbee.catalog.cli import main as catalog_main
from shardbee.catalog.demo import DEMO_BASE_TS, build_demo_events, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.cli import build_parser as build_main_cli_parser
from shardbee.constants import APP_NAME, DEFAULT_NOSTR_RELAYS
from shardbee.manifest import build_refs_event
from tests.fakes.relay import FakeRelay
from tests.test_catalog_ingest import _make_manifest


def test_demo_determinism_all_routes_filters_pagination_and_robots() -> None:
    evs1 = build_demo_events()
    evs2 = build_demo_events()
    assert [e.id for e in evs1] == [e.id for e in evs2]

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # /robots.txt disallows crawling in demo mode
                rob = await cli.get("/robots.txt")
                assert rob.status == 200
                assert "Disallow: /" in await rob.text()

                # /healthz has no-store & zero relay URLs
                hz = await cli.get("/healthz")
                assert hz.status == 200
                assert hz.headers.get("Cache-Control") == "no-store"
                hz_data = await hz.json()
                assert (
                    hz_data["ok"] is True
                    and hz_data["status"] == "ok"
                    and hz_data["mode"] == "demo"
                )
                assert hz_data["counts"]["models"] == 8
                assert hz_data["counts"]["bounties"] == 4
                assert "wss://" not in json.dumps(hz_data)

                # /api/v1/stats per-token Decimal totals + public default_relays
                st = await (await cli.get("/api/v1/stats")).json()
                assert st["app_name"] == APP_NAME
                assert st["default_relays"] == list(DEFAULT_NOSTR_RELAYS)
                assert st["active_budgets_by_asset"]["polygon/usdc"] == "180.00"
                assert st["active_budgets_by_asset"]["arbitrum/usdt"] == "240.00"
                assert st["active_budgets_by_asset"]["sol/usdc"] == "90.00"
                assert st["settled_totals_by_asset"]["base/usdc"] == "30.00"

                # /api/v1/models filters & pagination
                m_all = await (await cli.get("/api/v1/models")).json()
                assert m_all["total"] == 8
                assert len(m_all["items"]) == 8

                m_of = await (await cli.get("/api/v1/models?role=of")).json()
                assert (
                    m_of["total"] == 1 and m_of["items"][0]["repo"] == "open-embed/BGE-M3-Canonical"
                )
                m_pf = await (await cli.get("/api/v1/models?role=pf")).json()
                assert m_pf["total"] == 2
                m_bounty = await (await cli.get("/api/v1/models?has_bounty=true")).json()
                assert m_bounty["total"] == 3
                m_pending = await (await cli.get("/api/v1/models?verified=false")).json()
                assert (
                    m_pending["total"] == 1 and m_pending["items"][0]["repo"] == "mini-reranker-v1"
                )
                m_q = await (await cli.get("/api/v1/models?q=gguf")).json()
                assert m_q["total"] == 1 and m_q["items"][0]["repo"] == "tiny-coder-gguf"
                m_page = await (await cli.get("/api/v1/models?limit=2&offset=2")).json()
                assert len(m_page["items"]) == 2 and m_page["limit"] == 2 and m_page["offset"] == 2

                # Validation errors on bad query params
                for bad_qs in (
                    "/api/v1/models?limit=0",
                    "/api/v1/models?limit=101",
                    "/api/v1/models?offset=-1",
                    "/api/v1/models?offset=10001",
                    "/api/v1/models?role=invalid",
                    "/api/v1/models?has_bounty=maybe",
                    "/api/v1/bounties?status=bogus",
                ):
                    r_bad = await cli.get(bad_qs)
                    assert r_bad.status == 400, bad_qs

                # /api/v1/bounties filters
                b_active = await (await cli.get("/api/v1/bounties?status=active")).json()
                assert b_active["total"] == 2
                b_full = await (await cli.get("/api/v1/bounties?status=full")).json()
                assert b_full["total"] == 1
                b_settled = await (await cli.get("/api/v1/bounties?status=settled")).json()
                assert b_settled["total"] == 1
                settled_id = b_settled["items"][0]["bounty_id"]

                # SSR HTML routes & zero openface.co anywhere
                first_m = m_all["items"][0]
                pub_labs = demo_keypair("publisher-labs").npub
                pub_indie = demo_keypair("publisher-indie").npub
                for path in (
                    "/",
                    "/models",
                    f"/models/{first_m['npub']}/{first_m['repo']}",
                    "/bounties",
                    f"/bounties/{settled_id}",
                    "/interop",
                    f"/publishers/{pub_labs}",
                    f"/publishers/{pub_indie}",
                ):
                    resp = await cli.get(path)
                    assert resp.status == 200, path
                    html_txt = await resp.text()
                    assert "Demo Catalog" in html_txt
                    assert "<noscript>" in html_txt
                    assert 'property="og:title"' in html_txt
                    assert 'name="twitter:card"' in html_txt
                    assert "openface.co" not in html_txt.lower()
                    assert "wss://<relay>" not in html_txt

                # Featured vs unfeatured publisher identity notes
                p_feat = await (await cli.get(f"/api/v1/publishers/{pub_labs}")).json()
                p_unfeat = await (await cli.get(f"/api/v1/publishers/{pub_indie}")).json()
                assert p_feat["featured"] is True
                assert p_unfeat["featured"] is False
                assert p_unfeat["identity"]["status"] == "independent"
                assert "haven't confirmed who is behind it" in p_unfeat["identity_note"]

                # Unknown publisher / bounty / invalid repo -> 404
                assert (await cli.get(f"/publishers/{demo_keypair('unknown').npub}")).status == 404
                assert (await cli.get("/bounties/deadbeef")).status == 404
                assert (await cli.get(f"/models/{pub_labs}/.git/config")).status == 404
                assert (await cli.get(f"/models/{pub_labs}/..")).status == 404
        finally:
            srv.close()

    asyncio.run(_run())


def test_models_sort_downloads_api_and_js_probe() -> None:
    """API accepts sort=downloads (200) while rejecting unknown sorts (400), and JS renders counts only in downloads sort."""
    import shutil
    import subprocess

    async def _run_api() -> None:
        cfg = CatalogConfig(mode="demo", host="127.0.0.1", port=0)
        srv = CatalogServer(cfg)
        async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
            r_ok = await cli.get("/api/v1/models?sort=downloads")
            assert r_ok.status == 200
            data = await r_ok.json()
            assert len(data["items"]) > 0
            assert all(m["tracker_completed"] is None for m in data["items"])

            r_bad = await cli.get("/api/v1/models?sort=not_a_real_sort")
            assert r_bad.status == 400
        srv.close()

    asyncio.run(_run_api())

    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    assert node is not None, "node must be available to run catalog.js probe"

    js_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    )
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
    checked: false,
    disabled: false,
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
    removeChild(ch) {
      const i = this.children.indexOf(ch);
      if (i >= 0) this.children.splice(i, 1);
      return ch;
    },
    appendChild(ch) { this.children.push(ch); return ch; },
    append(...chs) {
      for (const c of chs) {
        if (c == null) throw new TypeError("null child passed to append()");
        this.children.push(c);
      }
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "class") {
        this.className = String(v);
        this.classList._set = new Set(String(v).split(/\s+/).filter(Boolean));
      }
      if (k.startsWith("data-")) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        this.dataset[camel] = String(v);
      }
    },
    getAttribute(k) { return this.attrs[k] !== undefined ? this.attrs[k] : null; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    scrollIntoView() {},
    cloneNode() {
      const copy = makeNode(this.tagName);
      copy.className = this.className;
      copy.attrs = { ...this.attrs };
      copy.textContent = this.textContent;
      return copy;
    },
  };
  return node;
}

function walk(node, fn) {
  if (!node || typeof node !== "object") return;
  fn(node);
  for (const ch of (node.children || [])) walk(ch, fn);
}
function findAll(root, pred) {
  const out = [];
  walk(root, (n) => { if (pred(n)) out.push(n); });
  return out;
}
function textOf(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (node.nodeType === 3) return node.textContent || "";
  return (node.textContent || "") + (node.children || []).map(textOf).join("");
}

function runScenario(initialUrl, fetchMap) {
  const urlObj = new URL(initialUrl, "https://shardbee.example");
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode: "live", route: "models" };
  const mainEl = makeNode("main");
  mainEl.id = "catalog-main";
  const toastEl = makeNode("div");
  const netToggle = makeNode("button");
  const netDrawer = makeNode("div");
  const tplCheck = makeNode("template");
  const sealNode = makeNode("svg");
  sealNode.setAttribute("class", "badge-seal");
  tplCheck.content = sealNode;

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
      if (id === "tpl-verified-check") return tplCheck;
      return findAll(mainEl, (n) => n.id === id)[0] || null;
    },
    querySelectorAll() { return []; },
  };
  const sandbox = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map,
    Math, RegExp, Error, Promise, encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout,
    navigator: {},
    document: doc,
    fetch: async (path) => {
      const data = typeof fetchMap === "function" ? await fetchMap(path) : fetchMap[path];
      if (!data) return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      return { ok: true, status: 200, json: async () => data };
    },
  };
  sandbox.window = {
    location: { origin: urlObj.origin, pathname: urlObj.pathname, search: urlObj.search, hash: urlObj.hash },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: { pushState() {}, replaceState() {} },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener() {},
  };
  vm.runInNewContext(code, sandbox);
  return new Promise((resolve) => setTimeout(() => resolve({ mainEl, doc }), 50));
}

function mkModel(overrides) {
  return Object.assign({
    pubkey: "a".repeat(64),
    npub: "npub1abcdefgh1234567890wxyz",
    repo: "org/model",
    revision: "1".repeat(40),
    btih: "2".repeat(40),
    btmh: "3".repeat(64),
    origin: "native",
    origin_label: "Native on ShardBee",
    verified: true,
    verification_status: "torrent_verified",
    verification_label: "Torrent checked",
    pull_supported: true,
    license: "Apache-2.0",
    file_count: 2,
    total_bytes: 2048,
    created_at: 1750000000,
    added_at: 1750000000,
    publisher_official: false,
    publisher_domain: null,
    tracker_completed: null,
  }, overrides);
}

(async () => {
  const itemsForDownloads = () => [
    mkModel({ repo: "org/one", tracker_completed: 1 }),
    mkModel({ repo: "org/twelve", tracker_completed: 12 }),
    mkModel({ repo: "org/zero", tracker_completed: 0 }),
    mkModel({ repo: "org/unknown", tracker_completed: null }),
  ];

  // 1. sort=downloads renders option + exact singular/plural suffixes after size, hides 0 and null.
  const dlRequestedUrls = [];
  const sDl = await runScenario("/models?sort=downloads", (p) => {
    dlRequestedUrls.push(p);
    return p.startsWith("/api/v1/models")
      ? { total: 4, limit: 24, offset: 0, server_time: 1750000100, facets: { licenses: [], origins: [] }, items: itemsForDownloads() }
      : null;
  });
  assert(
    dlRequestedUrls.some((u) => {
      if (!u.startsWith("/api/v1/models?")) return false;
      return new URL(u, "https://shardbee.example").searchParams.get("sort") === "downloads";
    }),
    "expected outgoing /api/v1/models request with sort=downloads, got: " + JSON.stringify(dlRequestedUrls)
  );
  const sortOptions = findAll(sDl.mainEl, (n) => n.tagName === "OPTION");
  const dlOpt = sortOptions.find((o) => o.value === "downloads" && textOf(o) === "Most downloaded");
  assert(dlOpt, "missing Most downloaded option");
  const seedersIdx = sortOptions.findIndex((o) => o.value === "seeders");
  const dlIdx = sortOptions.findIndex((o) => o.value === "downloads");
  assert.strictEqual(dlIdx, seedersIdx + 1, "Most downloaded must appear directly after Most seeders");

  const hasClass = (n, cls) => typeof n.className === "string" && n.className.split(/\s+/).includes(cls);
  const statsNodes = findAll(sDl.mainEl, (n) => hasClass(n, "model-card-stats"));
  assert.strictEqual(statsNodes.length, 4);
  assert.strictEqual(textOf(statsNodes[0]), "Apache-2.0 · 2 files · 2.0 KiB · 1+ completed download");
  assert.strictEqual(textOf(statsNodes[1]), "Apache-2.0 · 2 files · 2.0 KiB · 12+ completed downloads");
  assert.strictEqual(textOf(statsNodes[2]), "Apache-2.0 · 2 files · 2.0 KiB");
  assert.strictEqual(textOf(statsNodes[3]), "Apache-2.0 · 2 files · 2.0 KiB");

  // 2. Every other sort hides tracker_completed even if present on items.
  for (const otherSort of ["added", "live_first", "newest", "seeders", "size_asc", "size_desc"]) {
    const sOther = await runScenario("/models?sort=" + otherSort, (p) =>
      p.startsWith("/api/v1/models")
        ? { total: 2, limit: 24, offset: 0, server_time: 1750000100, facets: { licenses: [], origins: [] }, items: [mkModel({ repo: "org/a", tracker_completed: 1 }), mkModel({ repo: "org/b", tracker_completed: 12 })] }
        : null
    );
    const otherStats = findAll(sOther.mainEl, (n) => hasClass(n, "model-card-stats"));
    assert.strictEqual(otherStats.length, 2, "sort=" + otherSort);
    for (const stNode of otherStats) {
      assert.strictEqual(textOf(stNode), "Apache-2.0 · 2 files · 2.0 KiB", "unexpected count in sort=" + otherSort);
    }
  }
  console.log("DOWNLOADS_SORT_DOM_OK");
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
    assert "DOWNLOADS_SORT_DOM_OK" in proc.stdout


def test_proxy_accurate_snippets_and_missing_main_ref_handling() -> None:
    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo"))
        try:
            pub_labs = demo_keypair("publisher-labs").npub
            pub_bridge = demo_keypair("publisher-bridge").npub
            pub_indie = demo_keypair("publisher-indie").npub
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # 1. Native single-segment: zero-config pull (no --relay placeholder) + 2-segment HF_ENDPOINT
                d_nat = await (await cli.get(f"/api/v1/models/{pub_labs}/open-weights-7b")).json()
                sn1 = d_nat["snippets"]
                assert sn1["kind"] == "native_single"
                assert f"{pub_labs}/open-weights-7b" in sn1["pull_cmd"]
                assert "--relay wss://<relay>" not in sn1["pull_cmd"]
                assert sn1["pull_note"]
                assert sn1["hf_endpoint_supported"] is True
                assert sn1["hf_repo_id"] == f"{pub_labs}/open-weights-7b"
                assert sn1["illustrative"] is True
                assert d_nat["origin"] == "native"
                assert len(d_nat["available_revisions"]) == 2

                # 2. Bridged org/model: pull <npub>/<org>/<model> + HF_ENDPOINT <org>/<model>
                d_br = await (
                    await cli.get(f"/api/v1/models/{pub_bridge}/open-llm/Hermes-3-8B-Apache")
                ).json()
                sn2 = d_br["snippets"]
                assert sn2["kind"] == "bridged"
                assert f"{pub_bridge}/open-llm/Hermes-3-8B-Apache" in sn2["pull_cmd"]
                assert "--relay wss://<relay>" not in sn2["pull_cmd"]
                assert sn2["hf_endpoint_supported"] is True
                assert sn2["hf_repo_id"] == "open-llm/Hermes-3-8B-Apache"
                assert d_br["origin"] == "pirateface"
                assert "trusted bridge" in sn2["hf_python"]
                assert "hf_fallback" in sn2["hf_python"]
                assert "snapshot_dir" in sn2["hf_python"]

                # 3. Native multi-segment: shardbee pull ONLY (NEVER 3-segment HF_ENDPOINT!)
                d_multi = await (
                    await cli.get(f"/api/v1/models/{pub_indie}/research/vision-encoder-v2")
                ).json()
                sn3 = d_multi["snippets"]
                assert sn3["kind"] == "native_multi"
                assert f"{pub_indie}/research/vision-encoder-v2" in sn3["pull_cmd"]
                assert "--relay wss://<relay>" not in sn3["pull_cmd"]
                assert sn3["hf_endpoint_supported"] is False
                assert sn3["hf_repo_id"] is None
                assert sn3["hf_python"] is None
                assert d_multi["origin"] == "native"

                # F7 + M8 R1-2/R1-3: Landing quickstart separates daemon (Terminal 1) from env (Terminal 2),
                # Hero Pull tab uses pinned publisher-qualified `pull --hf-cache ... --revision ...`, zero <relay>.
                js_txt = await (await cli.get("/static/catalog.js")).text()
                assert "Terminal 1" in js_txt and "Terminal 2" in js_txt
                assert "wss://<relay>" not in js_txt
                assert "hf download " not in js_txt
                assert "pull --hf-cache " in js_txt and "--revision " in js_txt
                assert '--tracker " +' in js_txt and "root.dataset.tracker" in js_txt
                assert "opentrackr" not in js_txt
        finally:
            srv.close()

        # 4. Missing main ref target surfaced cleanly alongside available revisions
        kp = demo_keypair("missing-main-pub")
        now = DEMO_BASE_TS + 500
        ev1, b1 = _make_manifest(kp, "dangling-main", seed="dm1", created_at=now)
        missing_rev = "f" * 40
        refs_ev = build_refs_event(kp, "dangling-main", {"main": missing_rev}, created_at=now + 10)
        srv_live = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://catalog.example"),
            start_sync_loop=False,
        )
        try:
            assert srv_live.indexer.ingest_events([ev1, refs_ev], now=now + 20).accepted == 2
            async with test_utils.TestClient(test_utils.TestServer(srv_live.build_app())) as cli:
                rob = await cli.get("/robots.txt")
                rob_txt = await rob.text()
                assert "Allow: /" in rob_txt
                assert "Sitemap: https://catalog.example/sitemap.xml" in rob_txt
                sm = await cli.get("/sitemap.xml")
                assert sm.status == 200
                sm_txt = await sm.text()
                assert "<loc>https://catalog.example/</loc>" in sm_txt
                assert "<loc>https://catalog.example/publish</loc>" in sm_txt
                assert "<loc>https://catalog.example/earn</loc>" not in sm_txt
                assert (
                    f"<loc>https://catalog.example/models/{kp.npub}/dangling-main</loc>" in sm_txt
                )
                resp = await cli.get(f"/api/v1/models/{kp.npub}/dangling-main")
                assert resp.status == 200
                data = await resp.json()
                assert data["main_ref_missing"] is True
                assert data["missing_main_target"] == missing_rev
                assert data["revision"] == b1["revision"]
                assert [r["revision"] for r in data["available_revisions"]] == [b1["revision"]]
                # HTML page surfaces missing target too
                r_html = await cli.get(f"/models/{kp.npub}/dangling-main")
                assert r_html.status == 200
                assert missing_rev in await r_html.text()
                # Explicit unknown ?rev= returns 404
                assert (
                    await cli.get(f"/api/v1/models/{kp.npub}/dangling-main?rev={'0' * 40}")
                ).status == 404
        finally:
            srv_live.close()

    asyncio.run(_run())


def test_live_background_sync_cleanup_and_healthz() -> None:
    kp = demo_keypair("live-bg-pub")
    now = DEMO_BASE_TS + 600
    m_ev, m_body = _make_manifest(kp, "live-synced-model", seed="ls1", created_at=now)
    o_ev = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(m_body),
        btmh=m_body["torrents"][0]["btmh"],
        revision=m_body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=3,
        budget="72.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 86_400,
        repo="live-synced-model",
        manifest_event_id=m_ev.id,
        status="active",
        settlement=_canonical_escrow_settlement(
            kp, chain_id=137, symbol="USDC", claim_deadline=now + 86_400 + 14 * 86_400
        ),
        created_at=now,
    )

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(m_ev)
            relay.inject_event(o_ev)
            cfg = CatalogConfig(
                mode="live",
                host="127.0.0.1",
                port=0,
                db_path=":memory:",
                relays=(relay.url,),
                sync_interval_s=300.0,
                scrape_enabled=False,
                allow_loopback=True,
            )
            async with CatalogServer(cfg, clock=lambda: float(now + 10)) as srv:
                assert srv.port > 0
                # Wait briefly for initial background sync task to complete one tick
                for _ in range(40):
                    if srv.indexer.last_sync_at is not None:
                        break
                    await asyncio.sleep(0.05)
                assert srv.indexer.last_sync_at is not None
                assert srv.indexer.relays_ok == 1
                health = srv.indexer.get_health()
                assert health["status"] == "ok" and health["counts"]["models"] == 1
                assert relay.url not in json.dumps(health)

    asyncio.run(_run())


def test_cli_parsing_demo_refusals_and_main_cli_subcommand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SHARDBEE_HOME", str(tmp_path / "sbhome"))
    p = build_catalog_parser()

    # Demo + --db or --relay refused (exit code 2)
    assert catalog_main(["--demo", "--db", str(tmp_path / "x.sqlite3")]) == 2
    assert catalog_main(["--demo", "--relay", "wss://relay.example"]) == 2
    assert catalog_main(["--relay", "ws://127.0.0.1:8080"]) == 2
    assert catalog_main(["--relay", "ws://relay.example", "--allow-loopback"]) == 2
    assert catalog_main(["--sync-interval", "5"]) == 2
    assert catalog_main(["--public-url", "http://shardbee.com"]) == 2

    # Valid live defaults use catalog.sqlite3 (never index.sqlite3)
    live_cfg = config_from_args(
        p.parse_args(
            [
                "--relay",
                "wss://relay.example",
                "--public-url",
                "https://shardbee.com",
                "--featured",
                demo_keypair("feat").npub,
            ]
        )
    )
    assert live_cfg.mode == "live"
    assert live_cfg.db_path.endswith("catalog.sqlite3")
    assert "index.sqlite3" not in live_cfg.db_path
    assert live_cfg.relays == ("wss://relay.example",)
    assert live_cfg.public_url == "https://shardbee.com"
    assert demo_keypair("feat").pubkey_hex in live_cfg.featured_pubkeys

    # Thin lazy subcommand in main CLI (`shardbee catalog serve`)
    main_args = build_main_cli_parser().parse_args(
        ["catalog", "serve", "--demo", "--port", "9090", "--public-url", "https://shardbee.com"]
    )
    assert main_args.catalog_cmd == "serve"
    assert main_args.demo is True and main_args.port == 9090
    assert config_from_args(main_args).mode == "demo"

    # Module entry point `python -m shardbee.catalog` rejects --demo + --db cleanly (exit 2)
    import os
    import subprocess
    import sys

    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src_dir}
    proc = subprocess.run(
        [sys.executable, "-m", "shardbee.catalog", "--demo", "--db", str(tmp_path / "bad.sqlite3")],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 2
    assert "--demo" in proc.stderr


def test_model_detail_exact_lookup_beyond_100_revisions() -> None:
    """F10: stored main ref and explicit ?rev= outside the newest 100 revisions resolve directly."""
    kp = demo_keypair("f10-many-revs")
    now = DEMO_BASE_TS + 9000
    evs, revs = [], []
    for i in range(102):
        ev, body = _make_manifest(kp, "many-revs", seed=f"r-{i}", created_at=now + i, inline=False)
        evs.append(ev)
        revs.append(body["revision"])
    refs_ev = build_refs_event(kp, "many-revs", {"main": revs[0]}, created_at=now + 200)

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert srv.indexer.ingest_events([*evs, refs_ev], now=now + 300).accepted == 103
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r_main = await cli.get(f"/api/v1/models/{kp.npub}/many-revs")
                assert r_main.status == 200
                d_main = await r_main.json()
                assert d_main["main_ref_missing"] is False
                assert d_main["revision"] == revs[0]
                r_old = await cli.get(f"/api/v1/models/{kp.npub}/many-revs?rev={revs[1]}")
                assert r_old.status == 200
                assert (await r_old.json())["revision"] == revs[1]
        finally:
            srv.close()

    asyncio.run(_run())


def test_bounty_target_model_link_carries_rev_and_stale_route_guard() -> None:
    """G4: bounty target model links include ?rev=<signed revision> and renderRoute ignores stale errors."""
    js_src = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    ).read_text(encoding="utf-8")
    assert "modelHref(b.model_npub, b.model_repo, b.revision)" in js_src
    assert '?rev=" + encodeURIComponent(String(rev))' in js_src
    assert "if (routeSeq !== state.routeSeq) return;" in js_src

    kp = demo_keypair("g4-old-rev")
    now = DEMO_BASE_TS + 11_000
    ev_old, body_old = _make_manifest(kp, "two-rev-model", seed="v1", created_at=now, inline=False)
    ev_new, body_new = _make_manifest(
        kp, "two-rev-model", seed="v2", created_at=now + 60, inline=False
    )
    o_ev = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(body_old),
        btmh=body_old["torrents"][0]["btmh"],
        revision=body_old["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        max_slots=2,
        budget="48.00",
        epoch_length_s=3600,
        start_at=now,
        end_at=now + 86_400,
        repo="two-rev-model",
        manifest_event_id=ev_old.id,
        status="active",
        settlement=_canonical_escrow_settlement(
            kp, chain_id=137, symbol="USDC", claim_deadline=now + 86_400 + 14 * 86_400
        ),
        created_at=now + 10,
    )
    bid = json.loads(o_ev.content)["bounty_id"]

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert srv.indexer.ingest_events([ev_old, ev_new, o_ev], now=now + 100).accepted == 3
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                b = await (await cli.get(f"/api/v1/bounties/{bid}")).json()
                assert b["revision"] == body_old["revision"]
                assert b["model_npub"] == kp.npub and b["model_repo"] == "two-rev-model"
                # Following Target Model link with ?rev=<b.revision> opens the older bounty revision!
                m = await (
                    await cli.get(
                        f"/api/v1/models/{b['model_npub']}/{b['model_repo']}?rev={b['revision']}"
                    )
                ).json()
                assert m["revision"] == body_old["revision"]
                assert body_old["revision"] in m["snippets"]["pull_cmd"]
                assert body_new["revision"] not in m["snippets"]["pull_cmd"]
        finally:
            srv.close()

    asyncio.run(_run())


def test_m7_read_models_open_counts_model_meta_serve_command_and_ssr_shell() -> None:
    """M7: stats open/full/slot counts, model open_bounty_count, bounty model meta & serve_command, Neo-CRT SSR."""
    import io

    from shardbee import safety
    from shardbee.catalog.demo import _make_json, _make_safetensors
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
    from shardbee.manifest import (
        build_manifest_event,
        derive_native_revision,
        make_torrent_file_entry,
    )
    from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length

    async def _run() -> None:
        # 1. Demo mode stats, models, publisher, bounties & SSR shell
        srv = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                st = await (await cli.get("/api/v1/stats")).json()
                assert st["open_bounties"] == 2
                assert st["full_bounties"] == 1
                assert st["open_slots"] == 8
                assert st["active_bounties"] == 3
                assert st["settled_bounties"] == 1

                models_by_repo = {
                    m["repo"]: m for m in (await (await cli.get("/api/v1/models")).json())["items"]
                }
                assert models_by_repo["open-weights-7b"]["open_bounty_count"] == 1
                assert models_by_repo["tiny-coder-gguf"]["open_bounty_count"] == 1
                assert models_by_repo["open-llm/Hermes-3-8B-Apache"]["active_bounty_count"] == 1
                assert models_by_repo["open-llm/Hermes-3-8B-Apache"]["open_bounty_count"] == 0
                assert models_by_repo["open-audio/Whisper-Turbo-Safe"]["open_bounty_count"] == 0

                pub_bridge = demo_keypair("publisher-bridge").npub
                pub_models = {
                    m["repo"]: m
                    for m in (await (await cli.get(f"/api/v1/publishers/{pub_bridge}")).json())[
                        "models"
                    ]
                }
                assert pub_models["open-llm/Hermes-3-8B-Apache"]["open_bounty_count"] == 0

                pub_labs = demo_keypair("publisher-labs").npub
                for _ in range(2):
                    m_det = await (
                        await cli.get(f"/api/v1/models/{pub_labs}/open-weights-7b")
                    ).json()
                    assert len(m_det["bounties"]) == 1
                    assert "asset_type" not in m_det["bounties"][0]

                b_items = (await (await cli.get("/api/v1/bounties")).json())["items"]
                for b in b_items:
                    assert b["asset_type"] == "model"
                    assert isinstance(b["model_total_bytes"], int) and b["model_total_bytes"] > 0
                    assert isinstance(b["model_file_count"], int) and b["model_file_count"] > 0
                    assert b["model_license"] in ("Apache-2.0", "MIT")
                    assert b["model_verified"] is True
                    assert b["model_hf_endpoint_supported"] is True

                b0_id = b_items[0]["bounty_id"]
                bd = await (await cli.get(f"/api/v1/bounties/{b0_id}")).json()
                assert bd["serve_command"] == f"{APP_NAME} bounty serve {b0_id} --watch"
                assert b0_id in bd["enrol_command"]
                assert "--relay wss://<relay>" not in bd["enrol_command"]

                home_html = await (await cli.get("/")).text()
                assert '<meta name="color-scheme" content="dark">' in home_html
                assert '<link rel="icon" href="/favicon.ico" sizes="32x32">' in home_html
                assert (
                    '<link rel="icon" type="image/svg+xml" href="/static/favicon.svg?v='
                    in home_html
                )
                assert (
                    '<link rel="apple-touch-icon" sizes="180x180" href="/static/apple-touch-icon.png?v='
                    in home_html
                )
                assert '<meta name="twitter:card" content="summary_large_image">' in home_html
                assert '<meta property="og:image" content="' in home_html
                assert '<script type="application/ld+json">' in home_html
                assert '<meta name="robots" content="noindex, nofollow">' in home_html
                assert (await cli.get("/favicon.ico")).status == 200
                assert (await cli.get("/apple-touch-icon.png")).status == 200
                assert (await cli.get("/static/og-card.png")).status == 200
                assert (await cli.get("/static/site.webmanifest")).status == 200
                assert (await cli.get("/sitemap.xml")).status == 404
                assert '<template id="tpl-swarm-art">' not in home_html
                assert 'class="brand-mark"' in home_html
                assert 'id="catalog-main" class="container" tabindex="-1"' in home_html
                assert 'href="/bounties" class="btn btn-amber btn-sm topbar-cta"' in home_html
                assert 'id="demo-banner"' in home_html
                assert "style=" not in home_html
                assert "xmlns=" not in home_html
        finally:
            srv.close()

        # 2. Live mode: native multi-segment repo sets model_hf_endpoint_supported=False & scrubs license
        kp = demo_keypair("m7-multi-seg")
        now = DEMO_BASE_TS + 20_000
        files_map = {
            "config.json": _make_json({"m7": True}),
            "model.safetensors": _make_safetensors("m7-multi"),
        }
        rel_paths = sorted(files_map)
        hashed = hash_sources_once(
            [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
            piece_length(sum(len(b) for b in files_map.values())),
            compute_sums=True,
        )
        draft = {
            "schema": MANIFEST_SCHEMA,
            "repo": "org/native-multi",
            "files": [
                {
                    "path": p,
                    "size": hashed.file_sizes[p],
                    "sha256": hashed.file_hashes[p],
                    "role": safety.classify_file_role(p),
                    "pieces_root": hashed.file_roots[p].hex(),
                }
                for p in rel_paths
            ],
            "license": "MIT https://openface.co/lic",
            "ext": {},
        }
        rev = derive_native_revision(draft)
        raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, [])
        body = {
            **draft,
            "revision": rev,
            "torrents": [
                {
                    "btih": btih,
                    "btmh": btmh,
                    "profile": PROFILE_NATIVE,
                    "role": "own",
                    "file_map": {p: p for p in rel_paths},
                }
            ],
            "torrent_file": make_torrent_file_entry(raw_t),
            "web_seeds": [],
            "trackers": [],
        }
        m_ev = build_manifest_event(kp, body, created_at=now)
        o_ev = build_bounty_offer(
            kp,
            manifest_dig=manifest_digest(body),
            btmh=btmh,
            revision=rev,
            chain_asset="arbitrum/usdt",
            amount_per_epoch="0.0025",
            max_slots=25,
            budget="10.00",
            epoch_length_s=86_400,
            start_at=now,
            end_at=now + 30 * 86_400,
            repo="org/native-multi",
            manifest_event_id=m_ev.id,
            status="active",
            settlement=_canonical_escrow_settlement(
                kp, chain_id=42161, symbol="USDT", claim_deadline=now + 44 * 86_400
            ),
            created_at=now + 5,
        )
        bid = json.loads(o_ev.content)["bounty_id"]
        srv_live = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False
        )
        try:
            assert srv_live.indexer.ingest_events([m_ev, o_ev], now=now + 10).accepted == 2
            async with test_utils.TestClient(test_utils.TestServer(srv_live.build_app())) as cli:
                bd = await (await cli.get(f"/api/v1/bounties/{bid}")).json()
                assert bd["model_hf_endpoint_supported"] is False
                assert bd["model_license"] == "MIT"
                assert "openface.co" not in json.dumps(bd).lower()
                live_html = await (await cli.get("/")).text()
                assert "Live Swarm" not in live_html
                assert 'id="demo-banner"' not in live_html
                assert "style=" not in live_html
        finally:
            srv_live.close()

    asyncio.run(_run())


def test_feed_discovery_links_order_live_vs_demo() -> None:
    """RSS, Atom, and JSON Feed discovery links appear in order in live mode and are absent in demo mode."""

    async def _run() -> None:
        srv_live = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                relays=(),
                public_url="https://shardbee.com",
                scrape_enabled=False,
            ),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_live.build_app())) as cli:
                html_live = await (await cli.get("/")).text()
                rss_link = (
                    '<link rel="alternate" type="application/rss+xml" '
                    'title="ShardBee: new model releases" href="https://shardbee.com/feed.xml">'
                )
                atom_link = (
                    '<link rel="alternate" type="application/atom+xml" '
                    'title="ShardBee: new model releases (Atom)" href="https://shardbee.com/feed.atom">'
                )
                json_link = (
                    '<link rel="alternate" type="application/feed+json" '
                    'title="ShardBee: new model releases (JSON Feed)" href="https://shardbee.com/feed.json">'
                )
                i_rss = html_live.index(rss_link)
                i_atom = html_live.index(atom_link)
                i_json = html_live.index(json_link)
                assert i_rss < i_atom < i_json
                # Footer stays RSS-only
                assert '<a href="/feed.xml">RSS</a>' in html_live
                assert 'href="/feed.atom"' not in html_live
                assert 'href="/feed.json"' not in html_live
        finally:
            srv_live.close()

        srv_demo = CatalogServer(
            CatalogConfig(mode="demo", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                html_demo = await (await cli.get("/")).text()
                assert 'type="application/rss+xml"' not in html_demo
                assert 'type="application/atom+xml"' not in html_demo
                assert 'type="application/feed+json"' not in html_demo
        finally:
            srv_demo.close()

    asyncio.run(_run())


def test_catalog_ignore_publisher_purges_and_skips_reingest(tmp_path: Path) -> None:
    from shardbee.catalog.cli import build_catalog_parser, config_from_args
    from shardbee.catalog.demo import build_demo_events
    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.store import Store

    store = Store(tmp_path / "catalog.sqlite3")
    try:
        events = build_demo_events()
        base_idx = CatalogIndexer(store, CatalogConfig(mode="live", db_path=":memory:"))
        base_idx.ingest_events(events)
        all_pubs = sorted({m["pubkey"] for m in store.catalog_list_models(limit=50)[0]})
        assert len(all_pubs) >= 2
        ignored_pk = all_pubs[0]

        parsed = config_from_args(
            build_catalog_parser().parse_args(
                ["--db", ":memory:", "--no-relays", "--ignore-publisher", ignored_pk]
            )
        )
        assert parsed.ignored_pubkeys == frozenset({ignored_pk})
        from shardbee.catalog.server import CatalogServer

        srv = CatalogServer(parsed, store=store)
        assert srv.config.ignored_pubkeys == frozenset({ignored_pk})
        assert store._conn.execute("PRAGMA temp_store").fetchone()[0] == 2

        idx = CatalogIndexer(
            store,
            CatalogConfig(mode="live", db_path=":memory:", ignored_pubkeys=frozenset({ignored_pk})),
        )
        remaining_pubs = {m["pubkey"] for m in store.catalog_list_models(limit=50)[0]}
        assert ignored_pk not in remaining_pubs
        assert len(remaining_pubs) >= 1

        # Re-ingesting events from the ignored publisher is skipped cleanly.
        ev_rows = [ev for ev in events if ev.pubkey == ignored_pk]
        assert ev_rows
        st = idx.ingest_events(ev_rows)
        assert st.accepted == 0
        assert ignored_pk not in {m["pubkey"] for m in store.catalog_list_models(limit=50)[0]}
    finally:
        store.close()


def test_m13_catalog_readyz_demo_warm_cold_partial_outage_and_unignore_backfill(
    tmp_path: Path,
) -> None:
    """M13 Step 2: /readyz latch for demo, warm DB, cold backfill, partial relay error, outage & un-ignore."""
    from shardbee.catalog.server import CATALOG_SECURITY_HEADERS
    from shardbee.curator import build_curator_trust_event
    from shardbee.nostr.keys import KeyPair

    async def _run() -> None:
        # 1) --demo mode is immediately ready (200) with no-store & security headers; POST -> 405 JSON
        srv_demo = CatalogServer(CatalogConfig(mode="demo"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                r = await cli.get("/readyz")
                assert r.status == 200
                assert r.headers.get("Cache-Control") == "no-store"
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r.headers.get(k) == v
                body = await r.json()
                assert body["ready"] is True and body["mode"] == "demo"
                r_post = await cli.post("/readyz")
                assert r_post.status == 405
                assert (await r_post.json())["error"] == "method not allowed"
        finally:
            srv_demo.close()

        # 2) Pre-M13 warm DB with models (initial_sync_complete key absent entirely) immediately latches 200
        warm_db = tmp_path / "warm.sqlite3"
        kp_warm = KeyPair.generate()
        now = DEMO_BASE_TS + 1000
        m_warm, _ = _make_manifest(kp_warm, "warm-model", seed="wm1", created_at=now)
        srv_seed = CatalogServer(
            CatalogConfig(mode="live", db_path=str(warm_db)),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv_seed.indexer.ingest_events([m_warm], now=now + 5).accepted == 1
            # Simulate a pre-M13 DB where the initial_sync_complete key did not exist yet
            srv_seed.store._conn.execute(
                "DELETE FROM catalog_meta WHERE key='initial_sync_complete'"
            )
            srv_seed.store._conn.commit()
            assert srv_seed.store.get_catalog_meta("initial_sync_complete") is None
        finally:
            srv_seed.close()

        srv_warm = CatalogServer(
            CatalogConfig(mode="live", db_path=str(warm_db)),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv_warm.store.get_catalog_meta("initial_sync_complete") == "1"
            async with test_utils.TestClient(test_utils.TestServer(srv_warm.build_app())) as cli:
                rw = await cli.get("/readyz")
                assert rw.status == 200
                assert (await rw.json())["ready"] is True
                rob_txt = await (await cli.get("/robots.txt")).text()
                assert "Disallow: /readyz" in rob_txt
        finally:
            srv_warm.close()

        # 3) Cold live DB with curator + multi-page backfill + partial failure guard + outage + un-ignore
        curator = KeyPair.generate()
        pub_a = KeyPair.generate()
        pub_b = KeyPair.generate()
        ev_trust_init, _ = build_curator_trust_event(
            curator, ignored_publishers=[pub_b.pubkey_hex], created_at=now
        )
        manifests = [
            _make_manifest(pub_a, f"cold-m-{i}", seed=f"cm{i}", created_at=now + i * 10)[0]
            for i in range(5)
        ]
        ev_ref = build_refs_event(
            pub_a,
            "cold-m-0",
            {"main": json.loads(manifests[0].content)["revision"]},
            created_at=now + 60,
        )
        ev_pub_b, _ = _make_manifest(pub_b, "later-unignored", seed="ub1", created_at=now + 5)

        cold_db = tmp_path / "cold.sqlite3"
        async with FakeRelay() as relay:
            for ev in (ev_trust_init, *manifests, ev_ref, ev_pub_b):
                relay.inject_event(ev)

            srv_cold = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(cold_db),
                    relays=(relay.url,),
                    curators=(curator.pubkey_hex,),
                    allow_loopback=True,
                    max_events_per_query=2,
                    cycle_max_events=20,
                ),
                clock=lambda: float(now + 100),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                async with test_utils.TestClient(
                    test_utils.TestServer(srv_cold.build_app())
                ) as cli:
                    # Before sync: /readyz is 503, /healthz is still 200
                    r0 = await cli.get("/readyz")
                    assert r0.status == 503
                    assert (await r0.json())["ready"] is False
                    assert (await cli.get("/healthz")).status == 200

                    # Partial relay failure: curator query ok (relays_ok==1) but manifest/refs fail -> stays 503!
                    from shardbee.nostr.relay import RelayPool

                    orig_qb = RelayPool.query_bounded
                    call_idx = [0]

                    async def _fail_after_curator(
                        self_pool: RelayPool, filters: list[dict[str, object]], **kw: object
                    ) -> tuple[list[tuple[object, str]], int, bool, int]:
                        call_idx[0] += 1
                        if call_idx[0] == 1:
                            return await orig_qb(self_pool, filters, **kw)  # type: ignore[arg-type]
                        return [], 0, False, 0

                    RelayPool.query_bounded = _fail_after_curator  # type: ignore[method-assign]
                    try:
                        res_partial = await srv_cold.indexer.sync_once()
                    finally:
                        RelayPool.query_bounded = orig_qb  # type: ignore[method-assign]
                    assert res_partial.ok_relays == 1
                    assert (await cli.get("/readyz")).status == 503
                    assert srv_cold.indexer.is_ready() is False

                    # Cycle 1 of real sync: fetches 2 of 5 manifests -> backfill pending -> still 503!
                    res1 = await srv_cold.indexer.sync_once()
                    assert res1.backfill_pending is True
                    assert res1.made_progress is True
                    assert srv_cold.store.count_manifests() == 2
                    r1 = await cli.get("/readyz")
                    assert r1.status == 503
                    assert (await r1.json())["backfill_pending"] is True
            finally:
                srv_cold.close()

            # M13-R1 Item 5a: Restarting mid-backfill with partial models MUST STAY 503 until backfill finishes!
            srv_cold2 = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(cold_db),
                    relays=(relay.url,),
                    curators=(curator.pubkey_hex,),
                    allow_loopback=True,
                    max_events_per_query=2,
                    cycle_max_events=20,
                ),
                clock=lambda: float(now + 110),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                assert srv_cold2.store.count_manifests() == 2
                assert srv_cold2.indexer.is_ready() is False
                assert srv_cold2.store.get_catalog_meta("initial_sync_complete") == "0"
                async with test_utils.TestClient(
                    test_utils.TestServer(srv_cold2.build_app())
                ) as cli:
                    assert (await cli.get("/readyz")).status == 503

                    # Drain remaining cold backfill cycles until latch trips -> /readyz becomes 200!
                    for _ in range(8):
                        if srv_cold2.indexer.is_ready():
                            break
                        await srv_cold2.indexer.sync_once()
                    assert srv_cold2.indexer.is_ready() is True
                    assert srv_cold2.store.get_catalog_meta("initial_sync_complete") == "1"
                    r_ok = await cli.get("/readyz")
                    assert r_ok.status == 200
                    assert (await r_ok.json())["ready"] is True

                    # Un-ignore pub_b -> queues un-ignore backfill -> /readyz MUST STAY 200!
                    ev_trust_unign, _ = build_curator_trust_event(
                        curator, ignored_publishers=[], created_at=now + 200
                    )
                    srv_cold2.indexer.ingest_curator_events([ev_trust_unign], now=now + 210)
                    assert srv_cold2.indexer.has_backfill_pending() is True
                    r_unign = await cli.get("/readyz")
                    assert r_unign.status == 200
                    unign_body = await r_unign.json()
                    assert unign_body["ready"] is True and unign_body["backfill_pending"] is True
            finally:
                srv_cold2.close()

        # M13-R1 Item 5b: All-rejected cycle (fetched > 0, 0 stored manifests) MUST NOT latch ready!
        from shardbee.constants import KIND_MANIFEST, NOSTR_HUB_TAG
        from shardbee.nostr.event import sign_event

        bad_manifest_ev = sign_event(
            pub_a,
            KIND_MANIFEST,
            '{"schema":"shardbee.manifest.v1","repo":"invalid"}',
            tags=[["d", "bad@1"], ["t", NOSTR_HUB_TAG]],
            created_at=now + 50,
        )
        async with FakeRelay() as bad_relay:
            bad_relay.inject_event(bad_manifest_ev)
            srv_rej = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "all_rejected.sqlite3"),
                    relays=(bad_relay.url,),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 250),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                res_rej = await srv_rej.indexer.sync_once()
                assert res_rej.ok_relays == 1
                assert res_rej.fetched == 1
                assert res_rej.stats.rejected == 1
                assert srv_rej.store.count_manifests() == 0
                assert srv_rej.indexer.is_ready() is False
                async with test_utils.TestClient(test_utils.TestServer(srv_rej.build_app())) as cli:
                    assert (await cli.get("/readyz")).status == 503
            finally:
                srv_rej.close()

        # After relay is closed (outage): reopened warm DB stays 200 even after failed sync!
        srv_outage = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=str(cold_db),
                relays=("ws://127.0.0.1:1",),
                allow_loopback=True,
            ),
            clock=lambda: float(now + 300),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            res_down = await srv_outage.indexer.sync_once()
            assert res_down.ok_relays == 0
            async with test_utils.TestClient(test_utils.TestServer(srv_outage.build_app())) as cli:
                assert (await cli.get("/readyz")).status == 200
        finally:
            srv_outage.close()

    asyncio.run(_run())


def test_m13_catalog_fast_cold_backfill_sleep_backoff_and_post_latch_scrape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M13 Step 2: ~3s sleep while backfill progresses, normal interval on error/done, immediate post-latch scrape."""
    from shardbee.catalog import server as srv_mod
    from shardbee.catalog.scraper import ScrapeCycleStats
    from shardbee.nostr.keys import KeyPair

    async def _run() -> None:
        kp = KeyPair.generate()
        now = DEMO_BASE_TS + 2000
        manifests = [
            _make_manifest(kp, f"fast-m-{i}", seed=f"fm{i}", created_at=now + i * 10)[0]
            for i in range(5)
        ]
        ev_ref = build_refs_event(
            kp,
            "fast-m-0",
            {"main": json.loads(manifests[0].content)["revision"]},
            created_at=now + 60,
        )

        real_sleep = asyncio.sleep
        recorded_sleeps: list[float] = []
        normal_sleep_ev = asyncio.Event()

        async def _spy_sleep(delay: float) -> None:
            if delay > 0.0:
                recorded_sleeps.append(float(delay))
            if delay >= 100.0:
                normal_sleep_ev.set()
                await real_sleep(60.0)
            elif delay > 0.0:
                await real_sleep(0.005)
            else:
                await real_sleep(0.0)

        monkeypatch.setattr(srv_mod.asyncio, "sleep", _spy_sleep)

        scrape_model_counts: list[int] = []
        post_latch_scraped = asyncio.Event()

        async with FakeRelay() as relay:
            for ev in (*manifests, ev_ref):
                relay.inject_event(ev)

            cfg = CatalogConfig(
                mode="live",
                host="127.0.0.1",
                port=0,
                db_path=":memory:",
                relays=(relay.url,),
                sync_interval_s=120.0,
                scrape_enabled=True,
                scrape_interval_s=300.0,
                allow_loopback=True,
                max_events_per_query=2,
                cycle_max_events=20,
            )
            srv = CatalogServer(cfg, clock=lambda: float(now + 100))
            assert srv.scraper is not None

            async def _fake_scrape_once() -> ScrapeCycleStats:
                n_models = srv.store.catalog_stats_counts()["models"]
                scrape_model_counts.append(n_models)
                if n_models == 5:
                    post_latch_scraped.set()
                return ScrapeCycleStats(swarms_total=n_models)

            srv.scraper.scrape_once = _fake_scrape_once  # type: ignore[method-assign]

            async with srv:
                await asyncio.wait_for(normal_sleep_ev.wait(), timeout=5.0)
                await asyncio.wait_for(post_latch_scraped.wait(), timeout=5.0)
                assert srv.indexer.is_ready() is True
                assert srv.store.catalog_stats_counts()["models"] == 5

        # Backfill cycles slept FAST_BACKFILL_SLEEP_S (3.0s), then reverted to >=120s once done
        assert any(abs(s - srv_mod.FAST_BACKFILL_SLEEP_S) < 1e-6 for s in recorded_sleeps)
        assert recorded_sleeps[-1] >= 120.0
        # Post-latch scrape ran promptly and saw all 5 indexed models!
        assert 5 in scrape_model_counts

        # Error / no-progress during pending backfill MUST NOT spin at 3s (uses normal >=120s backoff)
        recorded_err_sleeps: list[float] = []
        err_sleep_ev = asyncio.Event()

        async def _spy_err_sleep(delay: float) -> None:
            if delay > 0.0:
                recorded_err_sleeps.append(float(delay))
                err_sleep_ev.set()
                await real_sleep(60.0)
            else:
                await real_sleep(0.0)

        monkeypatch.setattr(srv_mod.asyncio, "sleep", _spy_err_sleep)
        srv_err = CatalogServer(
            CatalogConfig(
                mode="live",
                host="127.0.0.1",
                port=0,
                db_path=":memory:",
                relays=("ws://127.0.0.1:1",),
                sync_interval_s=120.0,
                scrape_enabled=False,
                allow_loopback=True,
            ),
            clock=lambda: float(now + 200),
            start_scrape_loop=False,
        )
        # Pre-seed pending backfill cursor to prove failed relay does NOT fast-sleep
        srv_err.indexer._backfill_until[("tag", 33003)] = now + 50
        async with srv_err:
            await asyncio.wait_for(err_sleep_ev.wait(), timeout=5.0)
        assert recorded_err_sleeps and recorded_err_sleeps[0] >= 120.0

        # M13-R1 Item 6: Failing manifest query (unchanged pending cursor) + unrelated refs event
        # MUST NOT report made_progress=True or fast-sleep!
        from shardbee.nostr.relay import RelayPool

        async with FakeRelay() as mixed_relay:
            mixed_relay.inject_event(ev_ref)
            srv_mixed = CatalogServer(
                CatalogConfig(
                    mode="live",
                    host="127.0.0.1",
                    port=0,
                    db_path=":memory:",
                    relays=(mixed_relay.url,),
                    sync_interval_s=120.0,
                    scrape_enabled=False,
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 250),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                srv_mixed.indexer._backfill_until[("tag", 33003)] = now + 50
                orig_qb = RelayPool.query_bounded

                async def _fail_manifest_only(
                    self_pool: RelayPool, filters: list[dict[str, object]], **kw: object
                ) -> tuple[list[tuple[object, str]], int, bool, int]:
                    if filters and filters[0].get("kinds") == [33003]:
                        return [], 0, False, 0
                    return await orig_qb(self_pool, filters, **kw)  # type: ignore[arg-type]

                RelayPool.query_bounded = _fail_manifest_only  # type: ignore[method-assign]
                try:
                    res_mixed = await srv_mixed.indexer.sync_once()
                finally:
                    RelayPool.query_bounded = orig_qb  # type: ignore[method-assign]
                assert res_mixed.ok_relays == 1
                assert res_mixed.fetched >= 1
                assert res_mixed.backfill_pending is True
                assert res_mixed.made_progress is False
                assert srv_mixed.indexer._backfill_until[("tag", 33003)] == now + 50
            finally:
                srv_mixed.close()

    asyncio.run(_run())


_m13_r2_cached_pool: tuple[int, object, list[object], list[object]] | None = None


def _get_m13_r2_pool() -> tuple[int, object, list[object], list[object]]:
    global _m13_r2_cached_pool
    if _m13_r2_cached_pool is None:
        from shardbee.nostr.keys import KeyPair

        kp = KeyPair.generate()
        now = DEMO_BASE_TS + 5000
        manifests = [
            _make_manifest(kp, f"mr2-m-{i:03d}", seed=f"mr2m{i}", created_at=now + i * 10)[0]
            for i in range(250)
        ]
        refs = [
            build_refs_event(
                kp,
                f"mr2-m-{i:03d}",
                {"main": json.loads(manifests[i].content)["revision"]},
                created_at=now + 10_000 + i * 10,
            )
            for i in range(160)
        ]
        _m13_r2_cached_pool = (now, kp, manifests, refs)
    return _m13_r2_cached_pool


def test_m13_r2_i1_multi_relay_different_subsets_complete_before_ready(tmp_path: Path) -> None:
    """M13-R2 I1: 2 relays with overlapping + disjoint subsets store all 250 models before /readyz 200."""
    now, _kp, manifests, _refs = _get_m13_r2_pool()

    async def _run() -> None:
        async with FakeRelay() as r1, FakeRelay() as r2:
            for ev in (*manifests[:125], *manifests[200:225]):
                r1.inject_event(ev)  # type: ignore[arg-type]
            for ev in manifests[125:250]:
                r2.inject_event(ev)  # type: ignore[arg-type]
            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "i1_subsets.sqlite3"),
                    relays=(r1.url, r2.url),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    for _ in range(12):
                        if srv.indexer.is_ready():
                            break
                        await srv.indexer.sync_once()
                        if not srv.indexer.is_ready():
                            assert (await cli.get("/readyz")).status == 503
                    assert srv.indexer.is_ready() is True
                    assert srv.store.count_manifests() == 250
                    assert (await cli.get("/readyz")).status == 200
            finally:
                srv.close()

    asyncio.run(_run())


def test_m13_r2_i3_divergent_histories_unequal_streams_reach_ready(tmp_path: Path) -> None:
    """M13-R2 I3: divergent 2-relay histories with unequal manifest/refs lengths reach /readyz 200 (no permanent 503)."""
    now, _kp, manifests, refs = _get_m13_r2_pool()

    async def _run() -> None:
        async with FakeRelay() as r1, FakeRelay() as r2:
            for ev in (*manifests[:150], *refs[:150]):
                r1.inject_event(ev)  # type: ignore[arg-type]
            for ev in (*manifests[150:201], *refs[150:160]):
                r2.inject_event(ev)  # type: ignore[arg-type]
            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "i3_divergent.sqlite3"),
                    relays=(r1.url, r2.url),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    for _ in range(12):
                        if srv.indexer.is_ready():
                            break
                        await srv.indexer.sync_once()
                    assert srv.indexer.is_ready() is True
                    assert srv.store.count_manifests() == 201
                    assert (await cli.get("/readyz")).status == 200
            finally:
                srv.close()

    asyncio.run(_run())


def test_m13_r2_i2_primary_outage_mid_backfill_and_empty_secondary_guard(tmp_path: Path) -> None:
    """M13-R2 I2+I3: primary down mid-backfill keeps cursor + normal backoff; empty secondary alone stays 503; empty primary latches 200."""
    from dataclasses import replace

    from shardbee.constants import KIND_MANIFEST

    now, _kp, manifests, _refs = _get_m13_r2_pool()

    async def _run() -> None:
        async with FakeRelay() as r_prim, FakeRelay() as r_empty:
            for ev in manifests[:175]:
                r_prim.inject_event(ev)  # type: ignore[arg-type]
            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "i2_primary_outage.sqlite3"),
                    relays=(r_prim.url, r_empty.url),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    res1 = await srv.indexer.sync_once()
                    assert res1.backfill_pending is True
                    assert srv.store.count_manifests() == 100
                    assert srv.indexer.is_ready() is False
                    saved_cursor = srv.indexer._backfill_until[("tag", KIND_MANIFEST)]

                    # Primary fails while empty secondary answers EOSE
                    srv.indexer.config = replace(
                        srv.indexer.config, relays=("ws://127.0.0.1:1", r_empty.url)
                    )
                    res_out = await srv.indexer.sync_once()
                    assert res_out.ok_relays == 1
                    assert res_out.backfill_pending is True
                    assert res_out.made_progress is False
                    assert srv.indexer._backfill_until[("tag", KIND_MANIFEST)] == saved_cursor
                    assert srv.indexer.is_ready() is False
                    assert (await cli.get("/readyz")).status == 503

                    # Primary recovers -> finishes remaining 75 models -> latches ready 200
                    srv.indexer.config = replace(
                        srv.indexer.config, relays=(r_prim.url, r_empty.url)
                    )
                    for _ in range(6):
                        if srv.indexer.is_ready():
                            break
                        await srv.indexer.sync_once()
                    assert srv.indexer.is_ready() is True
                    assert srv.store.count_manifests() == 175
                    assert (await cli.get("/readyz")).status == 200
            finally:
                srv.close()

        # Empty cold catalog: only empty secondary answering while primary is down -> stays 503
        async with FakeRelay() as r_empty_prim, FakeRelay() as r_empty_sec:
            srv_down = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "i3_primary_down_cold.sqlite3"),
                    relays=("ws://127.0.0.1:1", r_empty_sec.url),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                res_d = await srv_down.indexer.sync_once()
                assert res_d.ok_relays == 1
                assert srv_down.indexer.is_ready() is False
                async with test_utils.TestClient(
                    test_utils.TestServer(srv_down.build_app())
                ) as cli:
                    assert (await cli.get("/readyz")).status == 503
            finally:
                srv_down.close()

            # Genuinely empty primary UP -> does latch 200
            srv_empty_ok = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "i3_primary_empty_ok.sqlite3"),
                    relays=(r_empty_prim.url, r_empty_sec.url),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                res_e = await srv_empty_ok.indexer.sync_once()
                assert res_e.ok_relays == 2
                assert srv_empty_ok.indexer.is_ready() is True
                async with test_utils.TestClient(
                    test_utils.TestServer(srv_empty_ok.build_app())
                ) as cli:
                    assert (await cli.get("/readyz")).status == 200
            finally:
                srv_empty_ok.close()

    asyncio.run(_run())


def test_m13_r2_m4_multipage_all_rejected_empty_tail_stays_not_ready(tmp_path: Path) -> None:
    """M13-R2 Minor 4: multi-page all-rejected cold sync followed by an empty tail page stays /readyz 503."""
    from shardbee.constants import KIND_MANIFEST, NOSTR_HUB_TAG
    from shardbee.nostr.event import sign_event

    now, kp, _manifests, _refs = _get_m13_r2_pool()

    async def _run() -> None:
        bad_evs = [
            sign_event(
                kp,  # type: ignore[arg-type]
                KIND_MANIFEST,
                f'{{"schema":"shardbee.manifest.v1","repo":"bad-{j}"}}',
                tags=[["d", f"bad-{j}@1"], ["t", NOSTR_HUB_TAG]],
                created_at=now + 50,
            )
            for j in range(2)
        ]
        async with FakeRelay() as r_bad:
            for ev in bad_evs:
                r_bad.inject_event(ev)
            srv_mp = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "m4_multipage_reject.sqlite3"),
                    relays=(r_bad.url,),
                    allow_loopback=True,
                    max_events_per_query=2,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                r_p1 = await srv_mp.indexer.sync_once()
                assert r_p1.backfill_pending is True
                assert r_p1.stats.rejected == 2
                r_p2 = await srv_mp.indexer.sync_once()
                assert r_p2.backfill_pending is True  # stepped until=now+49
                r_tail = await srv_mp.indexer.sync_once()
                assert r_tail.fetched == 0
                assert r_tail.backfill_pending is False
                assert srv_mp.store.count_manifests() == 0
                assert srv_mp.indexer.is_ready() is False
                async with test_utils.TestClient(test_utils.TestServer(srv_mp.build_app())) as cli:
                    assert (await cli.get("/readyz")).status == 503
            finally:
                srv_mp.close()

    asyncio.run(_run())


def test_m13_polish_p1_warm_primary_only_burst_opens_backfill(tmp_path: Path) -> None:
    """M13 polish P1: warm 4-relay replica catches a primary-only burst (>25 share) despite secondary head overlap."""
    now, _kp, manifests, _refs = _get_m13_r2_pool()

    async def _run() -> None:
        async with FakeRelay() as r0, FakeRelay() as r1, FakeRelay() as r2, FakeRelay() as r3:
            for ev in manifests[:200]:
                for rel in (r0, r1, r2, r3):
                    rel.inject_event(ev)  # type: ignore[arg-type]
            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "p1_burst.sqlite3"),
                    relays=(r0.url, r1.url, r2.url, r3.url),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                for _ in range(8):
                    if srv.indexer.is_ready():
                        break
                    await srv.indexer.sync_once()
                assert srv.indexer.is_ready() is True
                assert srv.store.count_manifests() == 200

                # Burst of 35 new manifests ONLY on primary r0 (> 100 // 4 = 25 per-relay share)
                for ev in manifests[200:235]:
                    r0.inject_event(ev)  # type: ignore[arg-type]
                res_b1 = await srv.indexer.sync_once()
                assert res_b1.backfill_pending is True
                for _ in range(4):
                    if not srv.indexer.has_backfill_pending():
                        break
                    await srv.indexer.sync_once()
                assert srv.indexer.has_backfill_pending() is False
                assert srv.store.count_manifests() == 235
            finally:
                srv.close()

    asyncio.run(_run())


def test_m13_polish_p2_slow_primary_keeps_reservation_past_wait_grace(tmp_path: Path) -> None:
    """M13 polish P2: primary delayed past 0.5s wait_grace is not reclaimed early by fast secondary; all models stored."""
    from aiohttp import web

    now, _kp, manifests, _refs = _get_m13_r2_pool()
    prim_evs = manifests[:60]
    sec_evs = manifests[60:180]

    async def _run() -> None:
        async def _ws_slow_primary(req: web.Request) -> web.WebSocketResponse:
            await asyncio.sleep(0.8)
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub, flt = frame[1], frame[2]
                    if flt.get("kinds") == [33003]:
                        until = flt.get("until")
                        lim = int(flt.get("limit", 100))
                        matched = [
                            e for e in reversed(prim_evs) if until is None or e.created_at <= until
                        ]
                        for ev in matched[:lim]:
                            await ws.send_json(["EVENT", sub, ev.to_dict()])  # type: ignore[union-attr]
                    await ws.send_json(["EOSE", sub])
            return ws

        app = web.Application()
        app.router.add_get("/", _ws_slow_primary)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        prim_port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            async with FakeRelay() as r_sec:
                for ev in sec_evs:
                    r_sec.inject_event(ev)  # type: ignore[arg-type]
                srv = CatalogServer(
                    CatalogConfig(
                        mode="live",
                        db_path=str(tmp_path / "p2_slow_primary.sqlite3"),
                        relays=(f"ws://127.0.0.1:{prim_port}", r_sec.url),
                        relay_timeout_s=3.0,
                        allow_loopback=True,
                    ),
                    clock=lambda: float(now + 30_000),
                    start_sync_loop=False,
                    start_scrape_loop=False,
                )
                try:
                    for _ in range(8):
                        if srv.indexer.is_ready():
                            break
                        await srv.indexer.sync_once()
                    assert srv.indexer.is_ready() is True
                    assert srv.store.count_manifests() == 180
                    async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                        assert (await cli.get("/readyz")).status == 200
                finally:
                    srv.close()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_m13_polish_p3_p4_warm_primary_blip_no_rewalk_and_cycle_min_relays_guard(
    tmp_path: Path,
) -> None:
    """M13 polish P3+P4: warm primary blip does not trigger full re-walk; rem_ev < len(relays) aborts cleanly."""
    from dataclasses import replace

    from shardbee.constants import KIND_MANIFEST

    now, _kp, manifests, _refs = _get_m13_r2_pool()

    async def _run() -> None:
        async with FakeRelay() as r0, FakeRelay() as r1:
            for ev in manifests[:150]:
                r0.inject_event(ev)  # type: ignore[arg-type]
                r1.inject_event(ev)  # type: ignore[arg-type]
            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "p3_blip.sqlite3"),
                    relays=(r0.url, r1.url),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                for _ in range(6):
                    if srv.indexer.is_ready():
                        break
                    await srv.indexer.sync_once()
                assert srv.indexer.is_ready() is True
                assert srv.store.count_manifests() == 150
                assert srv.indexer.has_backfill_pending() is False

                # Primary fails for 1 cycle while warm
                srv.indexer.config = replace(
                    srv.indexer.config, relays=("ws://127.0.0.1:1", r1.url)
                )
                await srv.indexer.sync_once()

                # Primary recovers with zero new events -> MUST NOT open a full history backfill!
                srv.indexer.config = replace(srv.indexer.config, relays=(r0.url, r1.url))
                res_rec = await srv.indexer.sync_once()
                assert res_rec.backfill_pending is False
                assert ("tag", KIND_MANIFEST) not in srv.indexer._backfill_until
            finally:
                srv.close()

            # P4: rem_ev < len(relays) marks cycle truncated without querying/starving relays
            srv_p4 = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(tmp_path / "p4_budget.sqlite3"),
                    relays=(r0.url, r1.url),
                    cycle_max_events=1,
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 30_000),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                res_p4 = await srv_p4.indexer.sync_once()
                assert res_p4.truncated is True
                assert res_p4.fetched == 0
                assert res_p4.ok_relays == 0
                assert srv_p4.indexer.is_ready() is False
            finally:
                srv_p4.close()

    asyncio.run(_run())


def test_catalog_custom_unspecified_overlong_and_hostile_licenses(tmp_path: Path) -> None:
    """Section 3 + store scrub: MiSTRAL 5 MEOW + .nfo, unspecified -> 'License not specified', >128 facet/filter parity, and hostile markup escaping."""
    from urllib.parse import quote

    from shardbee.manifest import build_ext_v1_manifest, build_manifest_event

    kp = demo_keypair("open-license-pub")
    now = DEMO_BASE_TS + 50_000

    # 1. Mistral-shaped ext-btv1-1 release with "MiSTRAL 5 MEOW" and .nfo doc sidecar
    btih_meow = "1" * 40
    ev_meow, _ = build_ext_v1_manifest(
        kp,
        repo="mistralai/Mistral-Nano-Demo",
        btih=btih_meow,
        license_spdx="MiSTRAL 5 MEOW",
        files=[
            {"path": "model-00001-of-00004.safetensors", "size": 4096, "role": "weights"},
            {"path": "release.nfo", "size": 256, "role": "doc"},
        ],
        trackers=["https://tracker.shardbee.com/announce"],
        ext={"source": "official", "summary": "Mistral Nano open-weight release"},
        created_at=now,
    )

    # 2. Missing license -> canonical "unspecified"
    btih_unspec = "2" * 40
    ev_unspec, _ = build_ext_v1_manifest(
        kp,
        repo="org/no-license-model",
        btih=btih_unspec,
        license_spdx=None,
        files=[{"path": "model.gguf", "size": 2048, "role": "weights"}],
        trackers=["https://tracker.shardbee.com/announce"],
        created_at=now + 1,
    )

    # 3. Third-party signed manifest with >128-char license (within 512 DoS bound) + hostile markup & bidi/controls
    long_raw_lic = "Custom-Long-License-" + ("X" * 160)
    btih_long = "3" * 40
    long_body = {
        "schema": "shardbee.manifest.ext-btv1.v1",
        "repo": "org/long-license-model",
        "revision": btih_long,
        "files": [{"path": "model.gguf", "size": 1024, "role": "weights"}],
        "torrents": [{"btih": btih_long, "profile": "ext-btv1-1", "role": "ext"}],
        "trackers": ["https://tracker.shardbee.com/announce"],
        "license": long_raw_lic,
        "ext": {},
    }
    ev_long = build_manifest_event(kp, long_body, created_at=now + 2)

    btih_xss = "4" * 40
    xss_body = {
        "schema": "shardbee.manifest.ext-btv1.v1",
        "repo": "org/hostile-license-model",
        "revision": btih_xss,
        "files": [{"path": "model.gguf", "size": 1024, "role": "weights"}],
        "torrents": [{"btih": btih_xss, "profile": "ext-btv1-1", "role": "ext"}],
        "trackers": ["https://tracker.shardbee.com/announce"],
        "license": '\u202eEvil\x07"><script>alert(1)</script>',
        "ext": {},
    }
    ev_xss = build_manifest_event(kp, xss_body, created_at=now + 3)

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=str(tmp_path / "cat.sqlite3")),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            st = srv.indexer.ingest_events([ev_meow, ev_unspec, ev_long, ev_xss], now=now + 10)
            assert st.accepted == 4

            # Signed manifest JSON in SQLite keeps the original 180-char license verbatim!
            stored_long = srv.store.get_manifest(kp.pubkey_hex, "org/long-license-model", btih_long)
            assert stored_long is not None and stored_long[1]["license"] == long_raw_lic

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # List API + facets
                data = await (await cli.get("/api/v1/models")).json()
                assert data["total"] == 4
                facets_lic = data["facets"]["licenses"]
                assert "MiSTRAL 5 MEOW" in facets_lic
                assert "unspecified" in facets_lic
                expected_long_128 = long_raw_lic[:128]
                assert expected_long_128 in facets_lic

                # Filter by MiSTRAL 5 MEOW
                r_meow = await (
                    await cli.get(f"/api/v1/models?license={quote('MiSTRAL 5 MEOW')}")
                ).json()
                assert r_meow["total"] == 1
                assert r_meow["items"][0]["repo"] == "mistralai/Mistral-Nano-Demo"
                assert r_meow["items"][0]["license"] == "MiSTRAL 5 MEOW"

                # Filter by unspecified AND reverse-mapped "License not specified"
                r_unspec = await (await cli.get("/api/v1/models?license=unspecified")).json()
                assert r_unspec["total"] == 1
                assert r_unspec["items"][0]["repo"] == "org/no-license-model"
                assert r_unspec["items"][0]["license"] == "unspecified"
                r_unspec_lbl = await (
                    await cli.get(f"/api/v1/models?license={quote('License not specified')}")
                ).json()
                assert r_unspec_lbl["total"] == 1
                assert r_unspec_lbl["items"][0]["repo"] == "org/no-license-model"

                # Overlong >128-char facet option matches ?license= SQL equality cleanly!
                r_long = await (
                    await cli.get(f"/api/v1/models?license={quote(expected_long_128)}")
                ).json()
                assert r_long["total"] == 1
                assert r_long["items"][0]["repo"] == "org/long-license-model"
                assert r_long["items"][0]["license"] == expected_long_128

                # Detail API + SSR HTML
                det_meow = await (
                    await cli.get(f"/api/v1/models/{kp.npub}/mistralai/Mistral-Nano-Demo")
                ).json()
                assert det_meow["license"] == "MiSTRAL 5 MEOW"
                assert {f["path"]: f["role"] for f in det_meow["files"]}["release.nfo"] == "doc"

                html_meow = await (
                    await cli.get(f"/models/{kp.npub}/mistralai/Mistral-Nano-Demo")
                ).text()
                assert "MiSTRAL 5 MEOW" in html_meow

                html_unspec = await (
                    await cli.get(f"/models/{kp.npub}/org/no-license-model")
                ).text()
                assert "License not specified" in html_unspec

                html_models = await (await cli.get("/models")).text()
                assert "MiSTRAL 5 MEOW" in html_models
                assert "License not specified" in html_models
                assert "<script>alert(1)</script>" not in html_models

                html_xss = await (
                    await cli.get(f"/models/{kp.npub}/org/hostile-license-model")
                ).text()
                assert "<script>alert(1)</script>" not in html_xss
                assert "\u202e" not in html_xss
                assert "\x07" not in html_xss

                # Static JS / CSS hooks for display label and scoped badge wrapping
                js_src = await (await cli.get("/static/catalog.js")).text()
                assert "License not specified" in js_src
                assert "badge-license" in js_src
                css_src = await (await cli.get("/static/catalog.css")).text()
                assert ".badge-license" in css_src
                assert "overflow-wrap: anywhere" in css_src
        finally:
            srv.close()

    asyncio.run(_run())


def test_verified_domain_badges_api_ssr_and_restart(tmp_path: Path) -> None:
    """API and SSR HTML agree on verified domains (normal, long 64-char, xn--), including across restart."""
    from shardbee.catalog.indexer import open_catalog_store

    kp_norm = demo_keypair("badge-norm")
    kp_long = demo_keypair("badge-long")
    kp_idn = demo_keypair("badge-idn")
    dom_norm = "example.org"
    dom_long = ("a" * 52) + ".example.org"
    assert len(dom_long) == 64
    dom_idn = "xn--bcher-kva.example"
    db_file = tmp_path / "badge_restart.sqlite3"
    now_ts = float(DEMO_BASE_TS + 500)

    ev_n, b_n = _make_manifest(kp_norm, "org/norm-model", created_at=DEMO_BASE_TS + 10)
    ev_l, b_l = _make_manifest(kp_long, "org/long-model", created_at=DEMO_BASE_TS + 20)
    ev_i, b_i = _make_manifest(kp_idn, "org/idn-model", created_at=DEMO_BASE_TS + 30)
    refs = [
        build_refs_event(
            kp_norm, "org/norm-model", {"main": b_n["revision"]}, created_at=DEMO_BASE_TS + 11
        ),
        build_refs_event(
            kp_long, "org/long-model", {"main": b_l["revision"]}, created_at=DEMO_BASE_TS + 21
        ),
        build_refs_event(
            kp_idn, "org/idn-model", {"main": b_i["revision"]}, created_at=DEMO_BASE_TS + 31
        ),
    ]

    with open_catalog_store(db_file, mode="live") as s:
        srv0 = CatalogServer(
            CatalogConfig(mode="live", db_path=str(db_file), relays=(), scrape_enabled=False),
            store=s,
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert (
                srv0.indexer.ingest_events([ev_n, ev_l, ev_i, *refs], now=int(now_ts)).accepted == 6
            )
            for kp, dom, eid in (
                (kp_norm, dom_norm, "1" * 64),
                (kp_long, dom_long, "2" * 64),
                (kp_idn, dom_idn, "3" * 64),
            ):
                s.apply_publisher_profile(kp.pubkey_hex, eid, int(now_ts), dom, now_ts)
                s.record_domain_result(dom, "found", kp.pubkey_hex, now_ts)
        finally:
            srv0.close()

    async def _run() -> None:
        # Restarted server with --verify-publisher-domains shows stored badges on its VERY FIRST response
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=str(db_file),
                relays=(),
                public_url="https://shardbee.com",
                scrape_enabled=False,
                verify_publisher_domains=True,
            ),
            clock=lambda: now_ts + 10.0,
            start_sync_loop=False,
            start_scrape_loop=False,
            start_domain_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                m_list = await (await cli.get("/api/v1/models")).json()
                by_repo = {item["repo"]: item for item in m_list["items"]}
                assert by_repo["org/norm-model"]["publisher_domain"] == dom_norm
                assert by_repo["org/long-model"]["publisher_domain"] == dom_long
                assert by_repo["org/idn-model"]["publisher_domain"] == dom_idn

                for kp, repo, dom in (
                    (kp_norm, "org/norm-model", dom_norm),
                    (kp_long, "org/long-model", dom_long),
                    (kp_idn, "org/idn-model", dom_idn),
                ):
                    det = await (await cli.get(f"/api/v1/models/{kp.npub}/{repo}")).json()
                    assert det["publisher_domain"] == dom
                    assert det["publisher_official"] is False

                    det_html = await (await cli.get(f"/models/{kp.npub}/{repo}")).text()
                    assert f"✓ {det['publisher_domain']}" in det_html

                    pub = await (await cli.get(f"/api/v1/publishers/{kp.npub}")).json()
                    assert pub["identity"]["status"] == "nip05"
                    assert pub["identity"]["domain"] == dom
                    assert pub["identity"]["nip05"] == f"_@{dom}"

                    pub_html = await (await cli.get(f"/publishers/{kp.npub}")).text()
                    assert (
                        f"<title>{det['publisher_domain']} — Publisher | ShardBee</title>"
                        in pub_html
                    )
                    assert f"<strong>✓ {det['publisher_domain']}</strong>" in pub_html
        finally:
            srv.close()

    asyncio.run(_run())


def test_verified_domain_api_html_parity_and_scrubber_substring_refused(tmp_path: Path) -> None:
    """Major 2: domains containing the scrubbed host substring are refused so API and HTML never diverge."""
    from urllib.parse import urlsplit

    from shardbee import constants, nip05
    from shardbee.catalog.indexer import open_catalog_store

    of_host = (urlsplit(constants.DEFAULT_OF_API).hostname or "").lower()
    tricky_dom = f"my{of_host}.uk"
    assert nip05.parse_root_claim(f"_@{tricky_dom}") is None

    kp = demo_keypair("badge-scrubber-parity")
    db_file = tmp_path / "scrubber_parity.sqlite3"
    now_ts = float(DEMO_BASE_TS + 500)
    ev, body = _make_manifest(kp, "org/parity-model", created_at=DEMO_BASE_TS + 10)
    ref = build_refs_event(
        kp, "org/parity-model", {"main": body["revision"]}, created_at=DEMO_BASE_TS + 11
    )

    with open_catalog_store(db_file, mode="live") as s:
        srv0 = CatalogServer(
            CatalogConfig(mode="live", db_path=str(db_file), relays=(), scrape_enabled=False),
            store=s,
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv0.indexer.ingest_events([ev, ref], now=int(now_ts)).accepted == 2
            s.apply_publisher_profile(kp.pubkey_hex, "9" * 64, int(now_ts), tricky_dom, now_ts)
            s.record_domain_result(tricky_dom, "found", kp.pubkey_hex, now_ts)
        finally:
            srv0.close()

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=str(db_file),
                relays=(),
                public_url="https://shardbee.com",
                scrape_enabled=False,
                verify_publisher_domains=True,
            ),
            clock=lambda: now_ts + 5.0,
            start_sync_loop=False,
            start_scrape_loop=False,
            start_domain_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                det = await (await cli.get(f"/api/v1/models/{kp.npub}/org/parity-model")).json()
                assert det["publisher_domain"] is None
                det_html = await (await cli.get(f"/models/{kp.npub}/org/parity-model")).text()
                assert "✓ my.uk" not in det_html
                pub = await (await cli.get(f"/api/v1/publishers/{kp.npub}")).json()
                assert pub["identity"]["status"] == "independent"
                pub_html = await (await cli.get(f"/publishers/{kp.npub}")).text()
                assert "✓ my.uk" not in pub_html
        finally:
            srv.close()

    asyncio.run(_run())


def test_catalog_js_domain_badge_rendering_via_node_probe() -> None:
    """Node DOM probe: cards (normal, >32 chars, xn--, official), detail, publisher heading/title/breadcrumb."""
    import shutil
    import subprocess

    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")

    js_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    )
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
    checked: false,
    disabled: false,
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
    removeChild(ch) {
      const i = this.children.indexOf(ch);
      if (i >= 0) this.children.splice(i, 1);
      return ch;
    },
    appendChild(ch) { this.children.push(ch); return ch; },
    append(...chs) {
      for (const c of chs) {
        if (c == null) throw new TypeError("null child passed to append()");
        this.children.push(c);
      }
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "class") {
        this.className = String(v);
        this.classList._set = new Set(String(v).split(/\s+/).filter(Boolean));
      }
      if (k.startsWith("data-")) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        this.dataset[camel] = String(v);
      }
    },
    getAttribute(k) { return this.attrs[k] !== undefined ? this.attrs[k] : null; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    scrollIntoView() {},
    cloneNode() {
      const copy = makeNode(this.tagName);
      copy.className = this.className;
      copy.attrs = { ...this.attrs };
      copy.textContent = this.textContent;
      return copy;
    },
  };
  return node;
}

function walk(node, fn) {
  if (!node || typeof node !== "object") return;
  fn(node);
  for (const ch of (node.children || [])) walk(ch, fn);
}
function findAll(root, pred) {
  const out = [];
  walk(root, (n) => { if (pred(n)) out.push(n); });
  return out;
}
function textOf(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (node.nodeType === 3) return node.textContent || "";
  return (node.textContent || "") + (node.children || []).map(textOf).join("");
}

function runScenario(initialUrl, fetchMap) {
  const urlObj = new URL(initialUrl, "https://shardbee.example");
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode: "live", route: "models" };
  const mainEl = makeNode("main");
  mainEl.id = "catalog-main";
  const toastEl = makeNode("div");
  const netToggle = makeNode("button");
  const netDrawer = makeNode("div");
  const tplCheck = makeNode("template");
  const sealNode = makeNode("svg");
  sealNode.setAttribute("class", "badge-seal");
  tplCheck.content = sealNode;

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
      if (id === "tpl-verified-check") return tplCheck;
      return findAll(mainEl, (n) => n.id === id)[0] || null;
    },
    querySelectorAll() { return []; },
  };
  const sandbox = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map,
    Math, RegExp, Error, Promise, encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout,
    navigator: {},
    document: doc,
    fetch: async (path) => {
      const data = typeof fetchMap === "function" ? await fetchMap(path) : fetchMap[path];
      if (!data) return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      return { ok: true, status: 200, json: async () => data };
    },
  };
  sandbox.window = {
    location: { origin: urlObj.origin, pathname: urlObj.pathname, search: urlObj.search, hash: urlObj.hash },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: { pushState() {}, replaceState() {} },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener() {},
  };
  vm.runInNewContext(code, sandbox);
  return new Promise((resolve) => setTimeout(() => resolve({ mainEl, doc }), 50));
}

function mkModel(overrides) {
  return Object.assign({
    pubkey: "a".repeat(64),
    npub: "npub1abcdefgh1234567890wxyz",
    repo: "org/model",
    revision: "1".repeat(40),
    btih: "2".repeat(40),
    btmh: "3".repeat(64),
    origin: "native",
    origin_label: "Native on ShardBee",
    verified: true,
    verification_status: "torrent_verified",
    verification_label: "Torrent checked",
    pull_supported: true,
    license: "Apache-2.0",
    file_count: 1,
    total_bytes: 1024,
    created_at: 1750000000,
    added_at: 1750000000,
    publisher_official: false,
    publisher_domain: null,
    files: [{ path: "config.json", role: "config", size: 100, sha256: "4".repeat(64) }],
    trackers: [],
    refs: {},
    tags: {},
    available_revisions: [],
    bounties: [],
    snippets: { pull_command: "shardbee pull m", hf_endpoint_supported: true, hf_repo_id: "npub1/m" },
  }, overrides);
}

(async () => {
  const longDom = "a".repeat(52) + ".example.org";
  const idnDom = "xn--bcher-kva.example";

  // 1. Cards: normal domain, >32 char domain, xn-- domain, official priority
  const modelsRes = {
    total: 4, limit: 24, offset: 0, server_time: 1750000100,
    facets: { licenses: [], origins: [] },
    items: [
      mkModel({ repo: "org/normal", npub: "npub1norm11111111111111111111", publisher_domain: "example.org" }),
      mkModel({ repo: "org/long", npub: "npub1long22222222222222222222", publisher_domain: longDom }),
      mkModel({ repo: "org/idn", npub: "npub1idnn33333333333333333333", publisher_domain: idnDom }),
      mkModel({ repo: "org/official", npub: "npub1offi44444444444444444444", publisher_official: true, publisher_domain: "should-be-ignored.org" }),
    ],
  };
  const s1 = await runScenario("/models", (p) => (p.startsWith("/api/v1/models") ? modelsRes : null));
  const pubLinks = findAll(s1.mainEl, (n) => n.tagName === "A" && String(n.attrs.href || "").startsWith("/publishers/"));
  assert.strictEqual(pubLinks.length, 4);
  // Normal domain
  assert.strictEqual(textOf(pubLinks[0]), "example.org ✓");
  assert.strictEqual(pubLinks[0].className, "pub-nip05");
  // >32 char domain -> short key + full domain in title
  assert(textOf(pubLinks[1]).includes("..."), "long domain should show short key: " + textOf(pubLinks[1]));
  assert(!textOf(pubLinks[1]).includes(longDom), "long domain must not overflow card text");
  assert.strictEqual(pubLinks[1].getAttribute("title"), longDom);
  // xn-- domain (<= 32 chars)
  assert.strictEqual(textOf(pubLinks[2]), idnDom + " ✓");
  assert.strictEqual(pubLinks[2].className, "pub-nip05");
  // Official takes priority over publisher_domain
  assert.strictEqual(textOf(pubLinks[3]), "ShardBee ✓");
  assert.strictEqual(pubLinks[3].className, "pub-official");

  // 2. Model detail: ✓ example.org and official priority (plus raw npub in tech-details)
  const detNorm = mkModel({ repo: "org/normal", npub: "npub1norm11111111111111111111", publisher_domain: "example.org" });
  const s2 = await runScenario("/models/npub1norm11111111111111111111/org/normal", (p) => (p.startsWith("/api/v1/models/") ? detNorm : null));
  const detNip05Links = findAll(s2.mainEl, (n) => n.tagName === "A" && n.className === "pub-nip05");
  assert.strictEqual(detNip05Links.length, 1);
  assert.strictEqual(textOf(detNip05Links[0]), "✓ example.org");
  assert.strictEqual(detNip05Links[0].attrs.href, "/publishers/npub1norm11111111111111111111");

  const detOff = mkModel({ repo: "org/off", npub: "npub1offi44444444444444444444", publisher_official: true, publisher_domain: "ignored.org" });
  const s2b = await runScenario("/models/npub1offi44444444444444444444/org/off", (p) => (p.startsWith("/api/v1/models/") ? detOff : null));
  const detOffLinks = findAll(s2b.mainEl, (n) => n.tagName === "A" && n.className === "pub-official");
  assert.strictEqual(detOffLinks.length, 1);
  assert.strictEqual(textOf(detOffLinks[0]), "✓ ShardBee (official) · shardbee.com");
  assert.strictEqual(findAll(s2b.mainEl, (n) => n.className === "pub-nip05").length, 0);

  // 3. Publisher page: heading badge with seal, Featured separate, title, breadcrumb
  const pubResp = {
    pubkey: "a".repeat(64),
    npub: "npub1norm11111111111111111111",
    featured: true,
    identity: {
      status: "nip05",
      label: "example.org",
      domain: "example.org",
      nip05: "_@example.org",
      note: "example.org confirms this publisher ID belongs to it. That doesn't tell you whether the models are safe or good. This catalog's operator features this publisher.",
    },
    identity_note: "example.org confirms this publisher ID belongs to it.",
    model_count: 1,
    verified_model_count: 1,
    bounty_count: 0,
    active_bounty_count: 0,
    models: [detNorm],
    bounties: [],
    server_time: 1750000100,
  };
  const s3 = await runScenario("/publishers/npub1norm11111111111111111111", (p) => (p.startsWith("/api/v1/publishers/") ? pubResp : null));
  assert.strictEqual(s3.doc.title, "example.org — Publisher | ShardBee");
  const nip05Badges = findAll(s3.mainEl, (n) => n.className === "badge badge-origin badge-origin-nip05");
  assert.strictEqual(nip05Badges.length, 1);
  assert.strictEqual(textOf(nip05Badges[0]), "example.org");
  assert.strictEqual(findAll(nip05Badges[0], (n) => n.className === "badge-seal").length, 1);
  const featBadges = findAll(s3.mainEl, (n) => textOf(n) === "Featured Publisher");
  assert.strictEqual(featBadges.length, 1);
  const bc = findAll(s3.mainEl, (n) => n.tagName === "NAV" && n.className === "breadcrumb")[0];
  assert(bc && textOf(bc).includes("example.org"), "breadcrumb missing domain: " + textOf(bc));
  console.log("DOMAIN_BADGE_DOM_OK");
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
    assert "DOMAIN_BADGE_DOM_OK" in proc.stdout


def test_named_nip05_badge_api_ssr_js_and_publish_copy() -> None:
    """API, SSR HTML, JS rendering, old-JS safety guard, and publish-page paragraph for named claims."""
    import shutil
    import subprocess

    from shardbee.catalog.demo import (
        DEMO_BASE_TS,
        _make_gguf,
        _make_json,
        _pack_model,
        demo_keypair,
    )
    from shardbee.manifest import build_refs_event

    named_para = (
        "To use a named address such as alice@example.org, list the same pubkey value under "
        "alice in nostr.json. In the profile command above, use --nip05 alice@example.org. "
        "Sign with the same key you use for your models. Once the catalog confirms that the "
        "address and publisher ID match, the badge shows ✓ alice@example.org."
    )

    kp_named = demo_keypair("web-named-alice")
    kp_long = demo_keypair("web-named-long")
    claim_short = "alice@example.org"
    claim_long = f"{'a' * 20}@{'b' * 20}.example.org"
    assert len(claim_long) > 32

    async def _run_http() -> None:
        cfg = CatalogConfig(
            mode="live",
            db_path=":memory:",
            relays=(),
            public_url="https://shardbee.example",
            scrape_enabled=False,
            verify_publisher_domains=True,
        )
        srv = CatalogServer(
            cfg, start_sync_loop=False, start_scrape_loop=False, start_domain_loop=False
        )
        try:
            for kp, repo in ((kp_named, "org/alice-model"), (kp_long, "org/long-named-model")):
                ev, body = _pack_model(
                    kp,
                    repo=repo,
                    lic="Apache-2.0",
                    files_map={
                        "model.gguf": _make_gguf(repo),
                        "config.json": _make_json({"repo": repo}),
                    },
                    created_at=DEMO_BASE_TS,
                    label=repo,
                    summary=f"Summary {repo}",
                    inline=True,
                )
                ref_ev = build_refs_event(
                    kp, repo, {"main": body["revision"]}, created_at=DEMO_BASE_TS
                )
                assert srv.indexer.ingest_events([ev, ref_ev], now=DEMO_BASE_TS + 10).accepted == 2
            srv.indexer._mark_initial_sync_complete()
            assert srv.indexer.set_publisher_domains(
                {kp_named.pubkey_hex: claim_short, kp_long.pubkey_hex: claim_long}
            )

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # 1. List & Detail API: publisher_domain is None, publisher_nip05 is set.
                lst = await (await cli.get("/api/v1/models")).json()
                by_repo = {m["repo"]: m for m in lst["items"]}
                assert by_repo["org/alice-model"]["publisher_domain"] is None
                assert by_repo["org/alice-model"]["publisher_nip05"] == claim_short
                assert by_repo["org/long-named-model"]["publisher_domain"] is None
                assert by_repo["org/long-named-model"]["publisher_nip05"] == claim_long

                det = await (
                    await cli.get(f"/api/v1/models/{kp_named.npub}/org/alice-model")
                ).json()
                assert det["publisher_domain"] is None
                assert det["publisher_nip05"] == claim_short

                # 2. Detail SSR HTML shows full named address.
                det_html = await (await cli.get(f"/models/{kp_named.npub}/org/alice-model")).text()
                assert f"✓ {claim_short}" in det_html

                # 3. Publisher API & SSR HTML: domain is None (old JS safe), label & nip05 hold full address.
                pub_api = await (await cli.get(f"/api/v1/publishers/{kp_named.npub}")).json()
                ident = pub_api["identity"]
                assert ident["status"] == "nip05"
                assert ident["label"] == claim_short
                assert ident["nip05"] == claim_short
                assert ident["domain"] is None
                # Old JS check MUST be false so open tabs never show a verified bare domain.
                assert not (ident["status"] == "nip05" and bool(ident["domain"]))

                pub_html = await (await cli.get(f"/publishers/{kp_named.npub}")).text()
                assert f"<title>{claim_short} — Publisher | ShardBee</title>" in pub_html
                assert f"<strong>✓ {claim_short}</strong>" in pub_html

                # 4. Publish SSR HTML contains the exact named-address paragraph.
                publish_html = await (await cli.get("/publish")).text()
                assert named_para in publish_html
        finally:
            srv.close()

    asyncio.run(_run_http())

    # 5. Node DOM probe for cards, detail, publisher page (badge/title/breadcrumb), old-JS guard, and /publish copy.
    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    assert node is not None, "node must be available to run named NIP-05 JS probe"
    js_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    )
    probe = r"""
const fs = require("fs");
const assert = require("assert");
const vm = require("vm");

const code = fs.readFileSync(process.argv[1], "utf8");
const namedPara = process.argv[2];

function makeNode(tag) {
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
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
    removeChild(ch) {
      const i = this.children.indexOf(ch);
      if (i >= 0) this.children.splice(i, 1);
      return ch;
    },
    appendChild(ch) { this.children.push(ch); return ch; },
    append(...chs) {
      for (const c of chs) {
        if (c == null) throw new TypeError("null child passed to append()");
        this.children.push(c);
      }
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "class") {
        this.className = String(v);
        this.classList._set = new Set(String(v).split(/\s+/).filter(Boolean));
      }
      if (k.startsWith("data-")) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        this.dataset[camel] = String(v);
      }
    },
    getAttribute(k) { return this.attrs[k] !== undefined ? this.attrs[k] : null; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    scrollIntoView() {},
    cloneNode() {
      const copy = makeNode(this.tagName);
      copy.className = this.className;
      copy.attrs = { ...this.attrs };
      copy.textContent = this.textContent;
      return copy;
    },
  };
  return node;
}

function walk(node, fn) {
  if (!node || typeof node !== "object") return;
  fn(node);
  for (const ch of (node.children || [])) walk(ch, fn);
}
function findAll(root, pred) {
  const out = [];
  walk(root, (n) => { if (pred(n)) out.push(n); });
  return out;
}
function textOf(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (node.nodeType === 3) return node.textContent || "";
  return (node.textContent || "") + (node.children || []).map(textOf).join("");
}

function runScenario(initialUrl, fetchMap, { domainChecks = false } = {}) {
  const urlObj = new URL(initialUrl, "https://shardbee.example");
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode: "live", route: "models" };
  if (domainChecks) appEl.dataset.domainChecks = "1";
  const mainEl = makeNode("main");
  mainEl.id = "catalog-main";
  const toastEl = makeNode("div");
  const netToggle = makeNode("button");
  const netDrawer = makeNode("div");
  const tplCheck = makeNode("template");
  const sealNode = makeNode("svg");
  sealNode.setAttribute("class", "badge-seal");
  tplCheck.content = sealNode;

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
      if (id === "tpl-verified-check") return tplCheck;
      return findAll(mainEl, (n) => n.id === id)[0] || null;
    },
    querySelectorAll() { return []; },
  };
  const sandbox = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map,
    Math, RegExp, Error, Promise, encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout,
    navigator: {},
    document: doc,
    fetch: async (path) => {
      const data = typeof fetchMap === "function" ? await fetchMap(path) : fetchMap[path];
      if (!data) return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      return { ok: true, status: 200, json: async () => data };
    },
  };
  sandbox.window = {
    location: { origin: urlObj.origin, pathname: urlObj.pathname, search: urlObj.search, hash: urlObj.hash },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: { pushState() {}, replaceState() {} },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener() {},
  };
  vm.runInNewContext(code, sandbox);
  return new Promise((resolve) => setTimeout(() => resolve({ mainEl, doc }), 50));
}

function mkModel(overrides) {
  return Object.assign({
    pubkey: "a".repeat(64),
    npub: "npub1abcdefgh1234567890wxyz",
    repo: "org/model",
    revision: "1".repeat(40),
    btih: "2".repeat(40),
    btmh: "3".repeat(64),
    origin: "native",
    origin_label: "Native on ShardBee",
    verified: true,
    verification_status: "torrent_verified",
    verification_label: "Torrent checked",
    pull_supported: true,
    license: "Apache-2.0",
    file_count: 1,
    total_bytes: 1024,
    created_at: 1750000000,
    added_at: 1750000000,
    publisher_official: false,
    publisher_domain: null,
    publisher_nip05: null,
    files: [{ path: "config.json", role: "config", size: 100, sha256: "4".repeat(64) }],
    trackers: [],
    refs: {},
    tags: {},
    available_revisions: [],
    bounties: [],
    snippets: { pull_command: "shardbee pull m", hf_endpoint_supported: true, hf_repo_id: "npub1/m" },
  }, overrides);
}

(async () => {
  const longNamed = "a".repeat(20) + "@" + "b".repeat(20) + ".example.org";

  // 1. Cards: named address <=32 shows full address + ✓; >32 shows short key + tooltip; official takes priority.
  const modelsRes = {
    total: 3, limit: 24, offset: 0, server_time: 1750000100,
    facets: { licenses: [], origins: [] },
    items: [
      mkModel({ repo: "org/named", npub: "npub1named1111111111111111111", publisher_nip05: "alice@example.org" }),
      mkModel({ repo: "org/longnamed", npub: "npub1long22222222222222222222", publisher_nip05: longNamed }),
      mkModel({ repo: "org/off", npub: "npub1offi33333333333333333333", publisher_official: true, publisher_nip05: "alice@example.org" }),
    ],
  };
  const s1 = await runScenario("/models", (p) => (p.startsWith("/api/v1/models") ? modelsRes : null));
  const pubLinks = findAll(s1.mainEl, (n) => n.tagName === "A" && String(n.attrs.href || "").startsWith("/publishers/"));
  assert.strictEqual(pubLinks.length, 3);
  assert.strictEqual(textOf(pubLinks[0]), "alice@example.org ✓");
  assert.strictEqual(pubLinks[0].className, "pub-nip05");
  assert(textOf(pubLinks[1]).includes("..."));
  assert(!textOf(pubLinks[1]).includes(longNamed));
  assert.strictEqual(pubLinks[1].getAttribute("title"), longNamed);
  assert.strictEqual(textOf(pubLinks[2]), "ShardBee ✓");
  assert.strictEqual(pubLinks[2].className, "pub-official");

  // 2. Detail page: shows ✓ alice@example.org.
  const detNamed = mkModel({ repo: "org/named", npub: "npub1named1111111111111111111", publisher_nip05: "alice@example.org" });
  const s2 = await runScenario("/models/npub1named1111111111111111111/org/named", (p) => (p.startsWith("/api/v1/models/") ? detNamed : null));
  const detLinks = findAll(s2.mainEl, (n) => n.tagName === "A" && n.className === "pub-nip05");
  assert.strictEqual(detLinks.length, 1);
  assert.strictEqual(textOf(detLinks[0]), "✓ alice@example.org");

  // 3. Publisher page: full address in badge, title, and breadcrumb; old JS guard holds.
  const ident = {
    status: "nip05",
    label: "alice@example.org",
    domain: null,
    nip05: "alice@example.org",
    note: "example.org lists this publisher ID as alice. That doesn't tell you whether the models are safe or good.",
  };
  assert.strictEqual(ident.status === "nip05" && Boolean(ident.domain), false);
  const pubResp = {
    pubkey: "a".repeat(64),
    npub: "npub1named1111111111111111111",
    featured: false,
    identity: ident,
    identity_note: ident.note,
    model_count: 1,
    verified_model_count: 1,
    bounty_count: 0,
    active_bounty_count: 0,
    models: [detNamed],
    bounties: [],
    server_time: 1750000100,
  };
  const s3 = await runScenario("/publishers/npub1named1111111111111111111", (p) => (p.startsWith("/api/v1/publishers/") ? pubResp : null));
  assert.strictEqual(s3.doc.title, "alice@example.org — Publisher | ShardBee");
  const nip05Badges = findAll(s3.mainEl, (n) => n.className === "badge badge-origin badge-origin-nip05");
  assert.strictEqual(nip05Badges.length, 1);
  assert.strictEqual(textOf(nip05Badges[0]), "alice@example.org");
  assert.strictEqual(findAll(nip05Badges[0], (n) => n.className === "badge-seal").length, 1);
  const bc = findAll(s3.mainEl, (n) => n.tagName === "NAV" && n.className === "breadcrumb")[0];
  assert(bc && textOf(bc).includes("alice@example.org"), "breadcrumb missing named address: " + textOf(bc));

  // 4. Publish page step 08 includes the exact named-address paragraph when domainChecks=1.
  const s4 = await runScenario("/publish", () => null, { domainChecks: true });
  assert(textOf(s4.mainEl).includes(namedPara), "publish page JS missing named-address paragraph");
  console.log("NAMED_NIP05_DOM_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path), named_para],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "NAMED_NIP05_DOM_OK" in proc.stdout
