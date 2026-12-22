"""Tests for weight-variant DB migration, backfill idempotency, and fits_gb API."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee.catalog.demo import DEMO_BASE_TS, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE, PROFILE_PF_HYBRID, SCHEMA_EXT_BTV1
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    derive_native_revision,
    jcs_bytes,
    sort_manifest_files,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.store import Store
from shardbee.weight_variants import GIB, fits_memory_gb


def _make_weight_manifest(
    kp: KeyPair,
    repo: str,
    files: list[dict[str, Any]],
    *,
    created_at: int = DEMO_BASE_TS,
    hf_repo: str | None = None,
    seed: str = "a",
) -> tuple[Event, dict[str, Any]]:
    h = hashlib.sha256(f"{repo}:{seed}".encode()).hexdigest()
    file_entries = sort_manifest_files(
        [
            {
                "path": f["path"],
                "size": f["size"],
                "role": f["role"],
                "sha256": hashlib.sha256(f"{repo}:{f['path']}".encode()).hexdigest(),
                "pieces_root": hashlib.sha256(f"pr:{repo}:{f['path']}".encode()).hexdigest(),
            }
            for f in files
        ]
    )
    draft: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "license": "apache-2.0",
        "files": file_entries,
    }
    if hf_repo is not None:
        draft["hf_origin"] = {"repo": hf_repo, "commit": h[:40]}
        revision = h[:40]
        profile = PROFILE_PF_HYBRID
    else:
        revision = derive_native_revision(draft)
        profile = PROFILE_NATIVE
    body: dict[str, Any] = {
        **draft,
        "revision": revision,
        "torrents": [
            {
                "role": "own",
                "profile": profile,
                "btih": hashlib.sha256(f"btih:{repo}:{seed}".encode()).hexdigest()[:40],
                "btmh": hashlib.sha256(f"btmh:{repo}:{seed}".encode()).hexdigest(),
                "piece_length": 262_144,
                "file_map": {f["path"]: f["path"] for f in file_entries},
            }
        ],
        "torrent_file": {
            "sha256": hashlib.sha256(f"tsha:{repo}:{seed}".encode()).hexdigest(),
        },
        "trackers": [],
        "web_seeds": [],
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body


def _make_magnet_only_manifest(
    kp: KeyPair,
    repo: str,
    *,
    created_at: int = DEMO_BASE_TS,
    seed: str = "ext",
) -> tuple[Event, dict[str, Any]]:
    btih = hashlib.sha256(f"ext:{repo}:{seed}".encode()).hexdigest()[:40]
    return build_ext_v1_manifest(
        kp,
        repo=repo,
        btih=btih,
        license_spdx="mit",
        files=[],
        trackers=[],
        ext={"source": "academic_torrents"},
        created_at=created_at,
    )


def _create_pre_variant_db(db_path: Path, rows: list[tuple[Event, dict[str, Any]]]) -> None:
    """Create a populated SQLite database matching the schema right before Commit 1."""
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE manifests (
            pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL, event_id TEXT NOT NULL,
            created_at INTEGER NOT NULL, btih TEXT NOT NULL, btmh TEXT NOT NULL, hf_repo TEXT, hf_commit TEXT,
            license TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, event_json TEXT NOT NULL,
            manifest_json TEXT NOT NULL,
            manifest_digest TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'own',
            profile TEXT NOT NULL DEFAULT '',
            release_kind TEXT NOT NULL DEFAULT '',
            total_bytes INTEGER,
            file_count INTEGER NOT NULL DEFAULT 0,
            summary TEXT NOT NULL DEFAULT '',
            trackers_json TEXT NOT NULL DEFAULT '[]',
            ext_source TEXT NOT NULL DEFAULT '',
            ext_source_url TEXT NOT NULL DEFAULT '',
            torrent_sha TEXT NOT NULL DEFAULT '',
            has_inline_torrent INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (pubkey, repo, revision));
        """
    )
    for ev, body in rows:
        is_ext = body.get("schema") == SCHEMA_EXT_BTV1
        btih = body["torrents"][0]["btih"]
        btmh = "" if is_ext else body["torrents"][0]["btmh"]
        digest = hashlib.sha256(jcs_bytes(body)).hexdigest()
        conn.execute(
            "INSERT INTO manifests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                ev.pubkey,
                body["repo"],
                body["revision"],
                ev.id,
                ev.created_at,
                btih,
                btmh,
                (body.get("hf_origin") or {}).get("repo"),
                (body.get("hf_origin") or {}).get("commit"),
                body["license"],
                0 if is_ext else 1,
                json.dumps(ev.to_dict()),
                json.dumps(body),
                digest,
                "ext" if is_ext else "own",
                "ext_btv1" if is_ext else PROFILE_NATIVE,
                "ext_btv1" if is_ext else "native",
                None if is_ext else sum(f["size"] for f in body["files"]),
                len(body["files"]),
                "",
                "[]",
                (body.get("ext") or {}).get("source", ""),
                "",
                "",
                0,
            ),
        )
    conn.commit()
    conn.close()


def test_migration_backfills_once_and_handles_unknown_interrupted_and_deep_json(
    tmp_path: Path, monkeypatch: Any
) -> None:
    kp = demo_keypair("fits-mig")
    ev_known, body_known = _make_weight_manifest(
        kp,
        "org/small-gguf",
        [
            {"path": "m-Q4_K_M.gguf", "size": 3_500_000_000, "role": "weights"},
            {"path": "m-Q8_0.gguf", "size": 7_000_000_000, "role": "weights"},
        ],
    )
    ev_unknown, body_unknown = _make_magnet_only_manifest(kp, "org/magnet-only")
    db_path = tmp_path / "pre_variant.sqlite3"
    _create_pre_variant_db(db_path, [(ev_known, body_known), (ev_unknown, body_unknown)])

    # First open: adds columns and backfills both known and unknown rows
    st1 = Store(db_path)
    try:
        r_known = st1._one(
            "SELECT min_variant_bytes, variant_count FROM manifests WHERE event_id=?",
            (ev_known.id,),
        )
        r_unknown = st1._one(
            "SELECT min_variant_bytes, variant_count FROM manifests WHERE event_id=?",
            (ev_unknown.id,),
        )
        assert r_known is not None
        assert r_known["min_variant_bytes"] == 3_500_000_000
        assert r_known["variant_count"] == 2
        assert r_unknown is not None
        assert r_unknown["min_variant_bytes"] is None
        assert r_unknown["variant_count"] == 0
    finally:
        st1.close()

    # Second open: updates zero rows (including the legitimately unknown row)
    calls = 0
    orig_backfill = Store._backfill_manifest_columns

    def _spy_backfill(self: Store) -> None:
        nonlocal calls
        calls += 1
        orig_backfill(self)

    monkeypatch.setattr(Store, "_backfill_manifest_columns", _spy_backfill)
    st2 = Store(db_path)
    try:
        assert calls == 0
    finally:
        st2.close()

    # Interrupted backfill: leave one row at variant_count = -1; next open finishes it
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE manifests SET min_variant_bytes=NULL, variant_count=-1 WHERE event_id=?",
        (ev_known.id,),
    )
    conn.commit()
    conn.close()

    st3 = Store(db_path)
    try:
        assert calls == 1
        r_repaired = st3._one(
            "SELECT min_variant_bytes, variant_count FROM manifests WHERE event_id=?",
            (ev_known.id,),
        )
        assert r_repaired is not None
        assert r_repaired["min_variant_bytes"] == 3_500_000_000
        assert r_repaired["variant_count"] == 2
    finally:
        st3.close()

    # Deeply nested JSON (RecursionError) does not stop startup and marks variant_count = 0
    deep_json = "[" * 5000 + "]" * 5000
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO manifests("
        "pubkey, repo, revision, event_id, created_at, btih, btmh, license, verified, "
        "event_json, manifest_json, manifest_digest, role, profile, release_kind, variant_count"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            kp.pubkey_hex,
            "org/deep-bad",
            "1" * 40,
            "2" * 64,
            DEMO_BASE_TS,
            "3" * 40,
            "4" * 64,
            "mit",
            0,
            "{}",
            deep_json,
            "5" * 64,
            "own",
            PROFILE_NATIVE,
            "native",
            -1,
        ),
    )
    conn.commit()
    conn.close()

    calls = 0
    st4 = Store(db_path)
    try:
        assert calls == 1
        r_bad = st4._one(
            "SELECT min_variant_bytes, variant_count FROM manifests WHERE event_id=?",
            ("2" * 64,),
        )
        assert r_bad is not None
        assert r_bad["min_variant_bytes"] is None
        assert r_bad["variant_count"] == 0
    finally:
        st4.close()

    # Subsequent open no longer re-triggers backfill on the unparseable row
    calls = 0
    st5 = Store(db_path)
    try:
        assert calls == 0
    finally:
        st5.close()


def test_api_fits_gb_filter_validation_detail_and_cache_guard() -> None:
    kp = demo_keypair("fits-api")
    ev_small, _ = _make_weight_manifest(
        kp,
        "org/small-gguf",
        [
            {"path": "small-Q4_K_M.gguf", "size": 4 * GIB, "role": "weights"},
            {"path": "small-Q8_0.gguf", "size": 8 * GIB, "role": "weights"},
        ],
        created_at=DEMO_BASE_TS + 10,
        hf_repo="org/small-gguf",
        seed="small",
    )
    ev_big, _ = _make_weight_manifest(
        kp,
        "org/big-safe",
        [{"path": "model.safetensors", "size": 40 * GIB, "role": "weights"}],
        created_at=DEMO_BASE_TS + 20,
        seed="big",
    )
    ev_null, _ = _make_magnet_only_manifest(
        kp,
        "org/magnet-unknown",
        created_at=DEMO_BASE_TS + 30,
        seed="null",
    )

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert (
                srv.indexer.ingest_events(
                    [ev_small, ev_big, ev_null], now=DEMO_BASE_TS + 40
                ).accepted
                == 3
            )
            srv.indexer.warm_home_caches()
            assert srv.indexer.cached_home_featured(featured_only=False) is not None

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Absent and empty fits_gb return all 3
                r_all = await cli.get("/api/v1/models")
                assert r_all.status == 200
                all_data = await r_all.json()
                assert all_data["total"] == 3

                r_empty = await cli.get("/api/v1/models?fits_gb=")
                assert r_empty.status == 200
                assert (await r_empty.json())["total"] == 3

                # Bad values -> 400
                for bad in ("0", "-1", "1025", "abc", "8.5"):
                    rb = await cli.get(f"/api/v1/models?fits_gb={bad}")
                    assert rb.status == 400, bad

                # fits_gb=8 keeps only small-gguf (4 GiB -> ~5 GB); big (40 GiB -> 46 GB) and NULL excluded
                r_8 = await cli.get("/api/v1/models?fits_gb=8")
                assert r_8.status == 200
                d8 = await r_8.json()
                assert [m["repo"] for m in d8["items"]] == ["org/small-gguf"]
                m_small = d8["items"][0]
                assert m_small["min_variant_bytes"] == 4 * GIB
                assert m_small["variant_count"] == 2
                assert m_small["fits_memory_gb"] == fits_memory_gb(4 * GIB) == 5

                # Combines with q and origin
                r_q = await cli.get("/api/v1/models?fits_gb=8&q=small&origin=huggingface")
                assert r_q.status == 200
                assert [m["repo"] for m in (await r_q.json())["items"]] == ["org/small-gguf"]

                r_q_miss = await cli.get("/api/v1/models?fits_gb=8&origin=native")
                assert r_q_miss.status == 200
                assert (await r_q_miss.json())["items"] == []

                # fits_gb=48 includes both small and big, still excludes NULL
                r_48 = await cli.get("/api/v1/models?fits_gb=48")
                assert r_48.status == 200
                assert {m["repo"] for m in (await r_48.json())["items"]} == {
                    "org/small-gguf",
                    "org/big-safe",
                }

                # Model detail includes min_variant_bytes, variant_count, fits_memory_gb
                r_det = await cli.get(f"/api/v1/models/{kp.npub}/org/small-gguf")
                assert r_det.status == 200
                det = await r_det.json()
                assert det["min_variant_bytes"] == 4 * GIB
                assert det["variant_count"] == 2
                assert det["fits_memory_gb"] == 5

                # Homepage cache guard: ?sort=live_first&limit=6&fits_gb=8 bypasses warm home cache
                r_guard = await cli.get("/api/v1/models?sort=live_first&limit=6&fits_gb=8")
                assert r_guard.status == 200
                assert [m["repo"] for m in (await r_guard.json())["items"]] == ["org/small-gguf"]

                # And calling list_models with fits_gb=8 when cache is cold must NOT store in home cache
                srv.indexer._invalidate_home_caches()
                assert srv.indexer.cached_home_featured(featured_only=False) is None
                r_cold = await cli.get("/api/v1/models?sort=live_first&limit=6&fits_gb=8")
                assert r_cold.status == 200
                assert [m["repo"] for m in (await r_cold.json())["items"]] == ["org/small-gguf"]
                assert srv.indexer.cached_home_featured(featured_only=False) is None

                # Subsequent unfiltered home request returns all 3
                r_home = await cli.get("/api/v1/models?sort=live_first&limit=6")
                assert r_home.status == 200
                assert (await r_home.json())["total"] == 3
        finally:
            srv.close()

    asyncio.run(_run())


def test_catalog_js_gpu_filter_and_model_page_size() -> None:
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
    dispatch(ev, payload) {
      for (const fn of (this.listeners[ev] || [])) fn(payload || { preventDefault() {} });
    },
    scrollIntoView() { this._scrolled = (this._scrolled || 0) + 1; },
    cloneNode() { return makeNode(tag); },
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
  let out = "";
  walk(node, (n) => {
    if (n.nodeType === 3) out += n.textContent;
    else if (n.textContent) out += n.textContent;
  });
  return out;
}

function runScenario(initialUrl, fetchFn) {
  const urlObj = new URL(initialUrl, "https://shardbee.example");
  const historyCalls = [];
  const fetched = [];
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode: "live", route: "models" };
  const mainEl = makeNode("main");
  mainEl.id = "catalog-main";
  const toastEl = makeNode("div");
  const netToggle = makeNode("button");
  const netDrawer = makeNode("div");
  const navLinks = ["home", "models", "bounties", "publish", "interop"].map((r) => {
    const a = makeNode("a");
    a.className = "nav-link";
    a.dataset = { route: r, nav: "1" };
    a.setAttribute("href", r === "home" ? "/" : "/" + r);
    return a;
  });

  const loc = {
    origin: urlObj.origin,
    pathname: urlObj.pathname,
    search: urlObj.search,
    hash: urlObj.hash,
  };
  function setUrl(next) {
    const u = new URL(next, loc.origin);
    loc.pathname = u.pathname;
    loc.search = u.search;
    loc.hash = u.hash;
  }

  const sandbox = {
    console,
    URL,
    URLSearchParams,
    Date,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Set,
    Map,
    Math,
    RegExp,
    Error,
    Promise,
    encodeURIComponent,
    decodeURIComponent,
    setTimeout,
    clearTimeout,
    navigator: {},
    document: {
      body: makeNode("body"),
      createElement: makeNode,
      createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
      getElementById(id) {
        if (id === "catalog-app") return appEl;
        if (id === "catalog-main") return mainEl;
        if (id === "toast") return toastEl;
        if (id === "network-toggle") return netToggle;
        if (id === "network-drawer") return netDrawer;
        const found = findAll(mainEl, (n) => n.id === id);
        return found[0] || null;
      },
      querySelectorAll(sel) {
        if (sel === ".nav-link") return navLinks;
        if (sel === 'a[data-nav="1"]') return navLinks;
        return [];
      },
    },
    fetch: async (path) => {
      fetched.push(path);
      const data = await fetchFn(path);
      if (!data) return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      return { ok: true, status: 200, json: async () => data };
    },
  };
  const winListeners = {};
  sandbox.window = {
    location: loc,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: {
      pushState(_s, _t, u) { historyCalls.push(["push", u]); setUrl(u); },
      replaceState(_s, _t, u) { historyCalls.push(["replace", u]); setUrl(u); },
    },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener(ev, fn) { (winListeners[ev] = winListeners[ev] || []).push(fn); },
  };
  vm.runInNewContext(code, sandbox);
  const popstate = (u) => {
    setUrl(u);
    for (const fn of (winListeners.popstate || [])) fn();
  };
  const tick = () => new Promise((resolve) => setTimeout(resolve, 40));
  return tick().then(() => ({ mainEl, loc, historyCalls, fetched, navLinks, popstate, tick }));
}

(async () => {
  const multiModel = {
    npub: "npub1multi000000000",
    repo: "microsoft/phi-4-gguf",
    revision: "a".repeat(40),
    origin: "huggingface",
    origin_label: "From Hugging Face",
    verified: true,
    verification_status: "torrent_verified",
    verification_label: "Torrent checked",
    pull_supported: true,
    torrent_download_available: true,
    torrent_download_url: "/api/v1/models/npub1multi000000000/microsoft/phi-4-gguf/release.torrent",
    magnet_uri: "magnet:?xt=urn:btih:" + "a".repeat(40),
    total_bytes: 120000000000,
    min_variant_bytes: 3591098560,
    variant_count: 23,
    fits_memory_gb: 4,
    file_count: 24,
    license: "MIT",
    featured: false,
    is_new: false,
    added_at: 1700000000,
    created_at: 1700000000,
    open_bounty_count: 0,
    active_bounty_count: 0,
    available_revisions: [],
    files: [],
    trackers: [],
    bounties: [],
    snippets: {},
  };
  const singleModel = {
    ...multiModel,
    npub: "npub1single00000000",
    repo: "org/single-safe",
    total_bytes: 48022792280,
    min_variant_bytes: 48022792280,
    variant_count: 1,
    fits_memory_gb: 52,
    file_count: 2,
  };
  const unknownModel = {
    ...multiModel,
    npub: "npub1unk00000000000",
    repo: "org/magnet-only",
    pull_supported: false,
    total_bytes: null,
    min_variant_bytes: null,
    variant_count: 0,
    fits_memory_gb: null,
    file_count: 0,
  };

  function makeListResp(items, total) {
    return {
      items: items.map((x) => ({ ...x })),
      total: total != null ? total : items.length,
      server_time: 1700007200,
      facets: { licenses: ["MIT"], roles: ["own"], origins: ["huggingface"] },
    };
  }

  // 1) URL round trip + card text only while filtering + page-2 offset reset + bare /models reset
  const s1 = await runScenario("/models?fits_gb=8", async (p) => {
    if (p.startsWith("/api/v1/models?")) {
      return makeListResp([multiModel, singleModel], 48);
    }
    return null;
  });
  assert.ok(s1.fetched.some((u) => u.includes("fits_gb=8")));
  const gpuSel1 = findAll(s1.mainEl, (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === "GPU memory")[0];
  assert.ok(gpuSel1, "GPU memory select missing");
  assert.strictEqual(gpuSel1.value, "8");
  const txt1 = textOf(s1.mainEl);
  assert.ok(txt1.includes("Showing models whose weights fit in ~8 GB, with 15% added for overhead."));
  assert.ok(!txt1.toLowerCase().includes("runs on"));
  const cardStats1 = findAll(s1.mainEl, (n) => (n.className || "").includes("model-card-stats")).map(textOf);
  assert.ok(cardStats1[0].includes(" · smallest ~"), "multi-variant card must show smallest while filtering");
  assert.ok(!cardStats1[1].includes("smallest"), "single-variant card must not show smallest");

  // Go to page 2, then change GPU filter -> offset must reset to 0 and URL updates
  const nextBtn = findAll(s1.mainEl, (n) => n.tagName === "BUTTON" && textOf(n).includes("Next"))[0];
  assert.ok(nextBtn, "Next page button missing");
  nextBtn.dispatch("click");
  await s1.tick();
  assert.ok(s1.fetched[s1.fetched.length - 1].includes("offset=24"));

  gpuSel1.value = "24";
  gpuSel1.dispatch("change");
  await s1.tick();
  assert.strictEqual(s1.loc.search, "?fits_gb=24");
  const lastFetch = s1.fetched[s1.fetched.length - 1];
  assert.ok(lastFetch.includes("fits_gb=24") && lastFetch.includes("offset=0"), lastFetch);
  assert.ok(textOf(s1.mainEl).includes("Showing models whose weights fit in ~24 GB"));

  // Popstate restores ?fits_gb=8
  s1.popstate("/models?fits_gb=8");
  await s1.tick();
  assert.ok(textOf(s1.mainEl).includes("Showing models whose weights fit in ~8 GB"));

  // Bare /models click resets filter, removes caveat, and hides card smallest suffix
  const modelsNav = s1.navLinks.find((a) => a.dataset.route === "models");
  modelsNav.dispatch("click", { button: 0, preventDefault() {} });
  await s1.tick();
  assert.strictEqual(s1.loc.pathname + s1.loc.search, "/models");
  assert.ok(!s1.fetched[s1.fetched.length - 1].includes("fits_gb="));
  assert.ok(!textOf(s1.mainEl).includes("Showing models whose weights fit in"));
  const cardStatsBare = findAll(s1.mainEl, (n) => (n.className || "").includes("model-card-stats")).map(textOf);
  assert.ok(!cardStatsBare[0].includes("smallest"), "unfiltered card must not show smallest");

  // 2) Custom URL value of 20 adds an extra option
  const s2 = await runScenario("/models?fits_gb=20", async () => makeListResp([multiModel], 1));
  const gpuSel2 = findAll(s2.mainEl, (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === "GPU memory")[0];
  assert.strictEqual(gpuSel2.value, "20");
  assert.ok(gpuSel2.children.some((o) => o.value === "20" && textOf(o) === "Weights fit in 20 GB"));
  assert.ok(s2.fetched.some((u) => u.includes("fits_gb=20")));

  // 3) Out-of-range URL value of 9999 is ignored
  const s3 = await runScenario("/models?fits_gb=9999", async () => makeListResp([multiModel], 1));
  const gpuSel3 = findAll(s3.mainEl, (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === "GPU memory")[0];
  assert.strictEqual(gpuSel3.value, "");
  assert.ok(!s3.fetched.some((u) => u.includes("fits_gb=")));
  assert.ok(!textOf(s3.mainEl).includes("Showing models whose weights fit in"));

  // 4) Model detail page strings: multi-variant, single-variant, unknown
  const tip = "An estimate from file sizes with 15% added. Context length and your software also use memory.";
  const sdMulti = await runScenario("/models/" + multiModel.npub + "/" + multiModel.repo, async () => multiModel);
  const multiFacts = findAll(sdMulti.mainEl, (n) => n.className === "facts-row")[0];
  const lastMultiFact = multiFacts.children[multiFacts.children.length - 1];
  assert.strictEqual(lastMultiFact.getAttribute("title"), tip);
  assert.ok(textOf(lastMultiFact).startsWith("Smallest variant: ~"));
  assert.ok(textOf(lastMultiFact).endsWith(" · weights fit in ~4 GB"));
  assert.ok(textOf(sdMulti.mainEl).includes("This torrent holds several variants. Pick the files you need in your torrent app."));

  const sdSingle = await runScenario("/models/" + singleModel.npub + "/" + singleModel.repo, async () => singleModel);
  const singleFacts = findAll(sdSingle.mainEl, (n) => n.className === "facts-row")[0];
  const lastSingleFact = singleFacts.children[singleFacts.children.length - 1];
  assert.strictEqual(lastSingleFact.getAttribute("title"), tip);
  assert.strictEqual(textOf(lastSingleFact), "GPU memory: weights fit in ~52 GB");
  assert.ok(!textOf(sdSingle.mainEl).includes("This torrent holds several variants."));

  const sdUnknown = await runScenario("/models/" + unknownModel.npub + "/" + unknownModel.repo, async () => unknownModel);
  const unkTxt = textOf(sdUnknown.mainEl);
  assert.ok(!unkTxt.includes("Smallest variant:"));
  assert.ok(!unkTxt.includes("GPU memory:"));
  assert.ok(!unkTxt.includes("This torrent holds several variants."));

  console.log("GPU_UI_OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "GPU_UI_OK" in proc.stdout


def test_one_time_resize_corrects_rows_sized_by_older_code(tmp_path: Path) -> None:
    kp = demo_keypair("fits-resize")
    ev, body = _make_weight_manifest(
        kp,
        "org/basalt-packs",
        [
            {"path": "small.basalt", "size": 6_000_000_000, "role": "weights"},
            {"path": "big.basalt", "size": 12_000_000_000, "role": "weights"},
        ],
    )
    db_path = tmp_path / "old_sizes.sqlite3"
    _create_pre_variant_db(db_path, [(ev, body)])
    Store(db_path).close()

    # Simulate a catalog DB written by the previous release: summed size, user_version 0.
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE manifests SET min_variant_bytes=18000000000, variant_count=1 WHERE event_id=?",
        (ev.id,),
    )
    conn.execute("PRAGMA user_version = 0")
    conn.commit()
    conn.close()

    st = Store(db_path)
    try:
        row = st._one(
            "SELECT min_variant_bytes, variant_count FROM manifests WHERE event_id=?", (ev.id,)
        )
        assert row is not None
        assert row["min_variant_bytes"] == 6_000_000_000
        assert row["variant_count"] == 2
        assert st._one("PRAGMA user_version")[0] == 1
    finally:
        st.close()
