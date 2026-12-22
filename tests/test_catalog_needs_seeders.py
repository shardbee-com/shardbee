"""Tests for needs-seeders API, sorting, caching, SSR/demo behavior, and SPA UI."""

from __future__ import annotations

import asyncio
import hashlib
import io
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee import safety
from shardbee.bounty.events import (
    build_bounty_offer,
    build_slot_assignment,
    manifest_digest,
)
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.event import Event, get_d_tag
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length

_SPONSOR_EVM = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_VERIFIER_EVM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
_SEEDER_EVM = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"


def _make_checked_manifest(
    kp: KeyPair,
    repo: str,
    *,
    seed: str,
    created_at: int = DEMO_BASE_TS,
    inline: bool = True,
    extra_pad: int = 0,
) -> tuple[Event, dict[str, Any]]:
    files_map = {
        "config.json": _make_json({"seed": seed, "pad": "x" * extra_pad}),
        "model.safetensors": _make_safetensors(seed),
    }
    rel_paths = sorted(files_map)
    plen = piece_length(sum(len(b) for b in files_map.values()))
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        plen,
        compute_sums=True,
    )
    draft: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "license": "apache-2.0",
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
    }
    rev = derive_native_revision(draft)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, [])
    tf = make_torrent_file_entry(raw_t) if inline else {"sha256": hashlib.sha256(raw_t).hexdigest()}
    body: dict[str, Any] = {
        **draft,
        "revision": rev,
        "torrents": [
            {
                "role": "own",
                "profile": PROFILE_NATIVE,
                "btih": btih,
                "btmh": btmh,
                "piece_length": plen,
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": tf,
        "web_seeds": [],
        "trackers": [],
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body


def _escrow_settlement(sponsor: KeyPair, *, claim_deadline: int) -> dict[str, Any]:
    return {
        "mode": "evm_escrow_v1",
        "chain_id": 137,
        "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
        "sponsor_address": _SPONSOR_EVM,
        "verifiers": [{"address": _VERIFIER_EVM, "nostr_pubkey": sponsor.pubkey_hex}],
        "threshold": 1,
        "claim_deadline": claim_deadline,
    }


def test_needs_seeders_filtering_sorting_validation_and_readings_available() -> None:
    kp = demo_keypair("needs-filter")
    now = DEMO_BASE_TS + 1000
    stale_after = 3600.0

    # Checked releases: fresh 0 (partial trackers_ok=1/3), fresh 1, fresh 2, fresh 3, stale 1, unknown
    ev_z, b_z = _make_checked_manifest(kp, "org/zero-partial", seed="z", created_at=now - 50)
    ev_1a, b_1a = _make_checked_manifest(
        kp, "org/one-big", seed="1a", created_at=now - 40, extra_pad=400
    )
    ev_1b, b_1b = _make_checked_manifest(
        kp, "org/one-small", seed="1b", created_at=now - 30, extra_pad=10
    )
    ev_2, b_2 = _make_checked_manifest(kp, "org/two-seed", seed="2", created_at=now - 20)
    ev_3, b_3 = _make_checked_manifest(kp, "org/three-seed", seed="3", created_at=now - 10)
    ev_stale, b_stale = _make_checked_manifest(kp, "org/stale-one", seed="st", created_at=now - 15)
    ev_unk, _ = _make_checked_manifest(kp, "org/unknown", seed="un", created_at=now - 12)
    # Unverified (no inline torrent) with fresh 1 seeder
    ev_unver, b_unver = _make_checked_manifest(
        kp, "org/unverified", seed="uv", created_at=now - 11, inline=False
    )
    # ext-btv1 release with fresh 0 seeders
    ext_btih = hashlib.sha256(b"ext-needs-seed").hexdigest()[:40]
    ev_ext, _ = build_ext_v1_manifest(
        kp,
        repo="org/ext-zero",
        btih=ext_btih,
        license_spdx="mit",
        files=[],
        trackers=[],
        ext={"source": "academic_torrents"},
        created_at=now - 5,
    )

    clock = [float(now)]

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", scrape_stale_after_s=stale_after),
            clock=lambda: clock[0],
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            evs = [ev_z, ev_1a, ev_1b, ev_2, ev_3, ev_stale, ev_unk, ev_unver, ev_ext]
            assert srv.indexer.ingest_events(evs, now=now).accepted == len(evs)

            def _put_ss(
                btih: str,
                seeders: int,
                *,
                leechers: int = 0,
                checked_at: float = float(now - 60),
                tok: int = 1,
                ttot: int = 1,
            ) -> None:
                srv.store.upsert_swarm_stats(
                    btih=btih,
                    seeders=seeders,
                    leechers=leechers,
                    completed=0,
                    checked_at=checked_at,
                    trackers_ok=tok,
                    trackers_total=ttot,
                    scrape_status="ok" if tok == ttot else "partial",
                )

            _put_ss(b_z["torrents"][0]["btih"], 0, leechers=0, tok=1, ttot=3)
            _put_ss(b_1a["torrents"][0]["btih"], 1, leechers=5)
            _put_ss(b_1b["torrents"][0]["btih"], 1, leechers=5)
            _put_ss(b_2["torrents"][0]["btih"], 2, leechers=1)
            _put_ss(b_3["torrents"][0]["btih"], 3, leechers=9)
            _put_ss(
                b_stale["torrents"][0]["btih"],
                1,
                checked_at=float(now) - stale_after - 10.0,
            )
            _put_ss(b_unver["torrents"][0]["btih"], 1)
            _put_ss(ext_btih, 0)

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # 1) verified=true&max_seeders=2&sort=needs_seeders
                r = await cli.get("/api/v1/models?verified=true&max_seeders=2&sort=needs_seeders")
                assert r.status == 200
                data = await r.json()
                assert [m["repo"] for m in data["items"]] == [
                    "org/zero-partial",
                    "org/one-small",
                    "org/one-big",
                    "org/two-seed",
                ]
                assert data["total"] == 4
                assert data["needs"] == {
                    "readings_available": True,
                    "donations_enabled": srv.indexer.donations_enabled,
                    "external_trackers": False,
                }
                # Fresh zero with partial tracker success stays seeders == 0
                assert data["items"][0]["seeders"] == 0
                # P3 SSR: intro shown when results exist
                r_ssr_nonempty = await cli.get("/needs-seeders")
                assert r_ssr_nonempty.status == 200
                assert "These releases have 2 or fewer seeders" in await r_ssr_nonempty.text()

                # P5: teaser expires when the 4th (off-teaser) qualifying row goes stale
                _put_ss(b_2["torrents"][0]["btih"], 2, leechers=1, checked_at=float(now - 3590))
                srv.indexer.warm_home_caches()
                t_hit = srv.indexer.cached_needs_seeders(now=float(now + 9))
                assert t_hit is not None and t_hit["total"] == 4 and len(t_hit["items"]) == 3
                assert srv.indexer.cached_needs_seeders(now=float(now + 11)) is None
                _put_ss(b_2["torrents"][0]["btih"], 2, leechers=1)

                # 2) max_seeders=2 alone: freshness and ceiling apply regardless of verification
                r2 = await cli.get("/api/v1/models?max_seeders=2")
                assert r2.status == 200
                repos2 = {m["repo"] for m in (await r2.json())["items"]}
                assert repos2 == {
                    "org/zero-partial",
                    "org/one-small",
                    "org/one-big",
                    "org/two-seed",
                    "org/unverified",
                    "org/ext-zero",
                }

                # 3) sort=needs_seeders alone: includes 0, 1, 2, 3 (fresh) in deterministic order; excludes stale/unknown
                r3 = await cli.get("/api/v1/models?verified=true&sort=needs_seeders")
                assert r3.status == 200
                d3 = await r3.json()
                assert "needs" not in d3
                assert [m["repo"] for m in d3["items"]] == [
                    "org/zero-partial",
                    "org/one-small",
                    "org/one-big",
                    "org/two-seed",
                    "org/three-seed",
                ]

                # 4) absent & empty max_seeders return normal list; max_seeders=0 returns only fresh zeroes
                r_all = await cli.get("/api/v1/models")
                assert r_all.status == 200
                assert (await r_all.json())["total"] == len(evs)
                r_emp = await cli.get("/api/v1/models?max_seeders=")
                assert r_emp.status == 200
                assert (await r_emp.json())["total"] == len(evs)
                r_zero = await cli.get("/api/v1/models?verified=true&max_seeders=0")
                assert r_zero.status == 200
                assert [m["repo"] for m in (await r_zero.json())["items"]] == ["org/zero-partial"]

                for bad in ("-1", "1001", "abc"):
                    rb = await cli.get(f"/api/v1/models?max_seeders={bad}")
                    assert rb.status == 400, bad

                # 5) readings_available=True when all verified releases are healthy (>= 3 seeders)
                for b in (b_z, b_1a, b_1b, b_2):
                    _put_ss(b["torrents"][0]["btih"], 5)
                r_healthy = await cli.get(
                    "/api/v1/models?verified=true&max_seeders=2&sort=needs_seeders"
                )
                assert r_healthy.status == 200
                dh = await r_healthy.json()
                assert dh["items"] == []
                assert dh["total"] == 0
                assert dh["needs"]["readings_available"] is True
                r_ssr_healthy = await cli.get("/needs-seeders")
                assert "These releases have 2 or fewer seeders" not in await r_ssr_healthy.text()

                # 6) readings_available=False when nothing is fresh
                clock[0] = float(now) + stale_after + 500.0
                r_unavail = await cli.get(
                    "/api/v1/models?verified=true&max_seeders=2&sort=needs_seeders"
                )
                assert r_unavail.status == 200
                du = await r_unavail.json()
                assert du["items"] == []
                assert du["needs"]["readings_available"] is False
                r_ssr_unavail = await cli.get("/needs-seeders")
                assert "These releases have 2 or fewer seeders" not in await r_ssr_unavail.text()
        finally:
            srv.close()

    asyncio.run(_run())


def test_open_bounty_id_exact_revision_overlay_cache_guards_and_zero_expiry() -> None:
    kp = demo_keypair("needs-bounty-pub")
    sponsor = demo_keypair("needs-bounty-sp")
    seeder = demo_keypair("needs-bounty-sd")
    now = DEMO_BASE_TS + 2000
    stale_after = 3600.0

    # Two revisions of the same repo: rev1 older, rev2 newer (selected)
    ev_r1, b_r1 = _make_checked_manifest(kp, "org/rev-model", seed="r1", created_at=now - 200)
    ev_r2, b_r2 = _make_checked_manifest(kp, "org/rev-model", seed="r2", created_at=now - 100)
    # Second model with a bounty on its selected revision
    ev_m2, b_m2 = _make_checked_manifest(kp, "org/bounty-model", seed="m2", created_at=now - 90)
    # Third healthy model so featured vs teaser differ
    ev_m3, b_m3 = _make_checked_manifest(kp, "org/healthy-model", seed="m3", created_at=now - 80)

    # Open bounty on rev1 (NOT selected rev2)
    off_other = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(b_r1),
        btmh=b_r1["torrents"][0]["btmh"],
        revision=b_r1["revision"],
        chain_asset="polygon/usdc",
        budget="30.00",
        amount_per_epoch="1.00",
        epoch_length_s=3600,
        max_slots=1,
        start_at=now - 60,
        end_at=now + 86400,
        settlement=_escrow_settlement(sponsor, claim_deadline=now + 400_000),
        created_at=now - 50,
    )
    # Open bounty on selected revision of m2 (1 slot)
    off_exact = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(b_m2),
        btmh=b_m2["torrents"][0]["btmh"],
        revision=b_m2["revision"],
        chain_asset="polygon/usdc",
        budget="30.00",
        amount_per_epoch="1.00",
        epoch_length_s=3600,
        max_slots=1,
        start_at=now - 60,
        end_at=now + 86400,
        settlement=_escrow_settlement(sponsor, claim_deadline=now + 400_000),
        created_at=now - 40,
    )
    bid_exact = get_d_tag(off_exact)
    assert bid_exact is not None

    clock = [float(now)]

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                scrape_stale_after_s=stale_after,
                featured_pubkeys=frozenset({kp.pubkey_hex}),
            ),
            clock=lambda: clock[0],
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert (
                srv.indexer.ingest_events(
                    [ev_r1, ev_r2, ev_m2, ev_m3, off_other, off_exact], now=now
                ).accepted
                == 6
            )
            srv.store.upsert_swarm_stats(
                btih=b_r2["torrents"][0]["btih"],
                seeders=0,
                leechers=0,
                completed=0,
                checked_at=float(now - 3590),  # expires at now + 10
                trackers_ok=1,
                trackers_total=1,
                scrape_status="ok",
            )
            srv.store.upsert_swarm_stats(
                btih=b_m2["torrents"][0]["btih"],
                seeders=1,
                leechers=0,
                completed=0,
                checked_at=float(now - 10),
                trackers_ok=1,
                trackers_total=1,
                scrape_status="ok",
            )
            srv.store.upsert_swarm_stats(
                btih=b_m3["torrents"][0]["btih"],
                seeders=10,
                leechers=0,
                completed=0,
                checked_at=float(now - 10),
                trackers_ok=1,
                trackers_total=1,
                scrape_status="ok",
            )

            # Warm caches and verify open_bounty_id matches exact revision only
            srv.indexer.warm_home_caches()
            warm_teaser = srv.indexer.cached_needs_seeders()
            assert warm_teaser is not None
            by_repo = {m["repo"]: m for m in warm_teaser["items"]}
            assert by_repo["org/rev-model"]["open_bounty_id"] is None
            assert by_repo["org/bounty-model"]["open_bounty_id"] == bid_exact

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # 1) Cache shortcut guards: adding fits_gb / max_seeders skips featured; adding featured=true / fits_gb skips teaser
                r_feat_ms = await cli.get("/api/v1/models?sort=live_first&limit=6&max_seeders=2")
                assert r_feat_ms.status == 200
                assert len((await r_feat_ms.json())["items"]) == 2

                r_feat_fits = await cli.get("/api/v1/models?sort=live_first&limit=6&fits_gb=8")
                assert r_feat_fits.status == 200
                assert len((await r_feat_fits.json())["items"]) == 3

                # Teaser shortcut skipped when featured=true or fits_gb is added (block worker to prove bypass vs worker)
                gate = threading.Event()
                entered = threading.Event()
                orig_list = srv.indexer.list_models

                def _blocking_list(*a: Any, **kw: Any) -> dict[str, Any]:
                    entered.set()
                    gate.wait(timeout=5.0)
                    return orig_list(*a, **kw)

                srv.indexer.list_models = _blocking_list  # type: ignore[method-assign]
                try:
                    blocker = asyncio.create_task(cli.get("/api/v1/models?limit=24"))
                    assert await asyncio.to_thread(entered.wait, 2.0)

                    # Warm teaser answers immediately while worker is blocked!
                    r_warm = await asyncio.wait_for(
                        cli.get(
                            "/api/v1/models?max_seeders=2&verified=true&sort=needs_seeders&limit=3"
                        ),
                        timeout=2.0,
                    )
                    assert r_warm.status == 200
                    assert len((await r_warm.json())["items"]) == 2
                finally:
                    gate.set()
                    await blocker
                    srv.indexer.list_models = orig_list  # type: ignore[method-assign]

                # Adding featured=true to the teaser URL must NOT hit cached_needs_seeders
                called_list = 0

                def _spy_list(*a: Any, **kw: Any) -> dict[str, Any]:
                    nonlocal called_list
                    called_list += 1
                    return orig_list(*a, **kw)

                srv.indexer.list_models = _spy_list  # type: ignore[method-assign]
                try:
                    r_tf = await cli.get(
                        "/api/v1/models?featured=true&max_seeders=2&verified=true&sort=needs_seeders&limit=3"
                    )
                    assert r_tf.status == 200
                    assert called_list == 1
                    r_tg = await cli.get(
                        "/api/v1/models?fits_gb=8&max_seeders=2&verified=true&sort=needs_seeders&limit=3"
                    )
                    assert r_tg.status == 200
                    assert called_list == 2
                finally:
                    srv.indexer.list_models = orig_list  # type: ignore[method-assign]

                # 2) Teaser cache expires when the zero reading goes stale (at now + 10, before 60s TTL)
                assert srv.indexer.cached_needs_seeders(now=float(now + 9)) is not None
                assert srv.indexer.cached_needs_seeders(now=float(now + 11)) is None

                # 3) Filling the bounty slot clears open_bounty_id in the cached overlay
                slot = build_slot_assignment(
                    sponsor,
                    bounty_id=bid_exact,
                    seeder_pubkey=seeder.pubkey_hex,
                    accept_event_id="1" * 64,
                    slot_index=0,
                    subnet_key="203.0.113.0/24",
                    payout_address=_SEEDER_EVM,
                    status="assigned",
                    created_at=now - 4,
                )
                assert srv.indexer.ingest_events([slot], now=now).accepted == 1
                # Verify overlay directly clears open_bounty_id on a previously cached item
                new_snap = srv.indexer._get_bounty_snapshot()
                overlaid = srv.indexer._overlay_model_dynamic(
                    by_repo["org/bounty-model"],
                    raw_added=now - 90,
                    swarm_meta=(1, float(now - 10), 1, 1),
                    snap=new_snap,
                    ts_now=float(now),
                    now_int=now,
                )
                assert overlaid["open_bounty_id"] is None
                # And API reflects the cleared open_bounty_id
                r_after = await cli.get(
                    "/api/v1/models?max_seeders=2&verified=true&sort=needs_seeders&limit=3"
                )
                assert r_after.status == 200
                after_by_repo = {m["repo"]: m for m in (await r_after.json())["items"]}
                assert after_by_repo["org/bounty-model"]["open_bounty_id"] is None
        finally:
            srv.close()

    asyncio.run(_run())


def test_demo_mode_needs_seeders_is_inert() -> None:
    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="demo", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            seen_max_seeders: list[Any] = []
            orig_list = srv.indexer.list_models

            def _spy_list(*a: Any, **kw: Any) -> dict[str, Any]:
                if kw.get("max_seeders") is not None or kw.get("sort") == "needs_seeders":
                    seen_max_seeders.append(kw)
                return orig_list(*a, **kw)

            srv.indexer.list_models = _spy_list  # type: ignore[method-assign]
            srv.indexer.warm_home_caches()
            assert seen_max_seeders == []

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r = await cli.get("/needs-seeders")
                assert r.status == 200
                body = await r.text()
                assert "The demo catalog has no live seeder counts." in body
                assert seen_max_seeders == []

                r_home = await cli.get("/")
                assert r_home.status == 200
                assert seen_max_seeders == []
        finally:
            srv.close()

    asyncio.run(_run())


def test_catalog_js_needs_seeders_page_teaser_and_sponsor_hash() -> None:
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

function runScenario(initialUrl, fetchFn, opts = {}) {
  const mode = opts.mode || "live";
  const urlObj = new URL(initialUrl, "https://shardbee.example");
  const fetched = [];
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode, route: "home" };
  const mainEl = makeNode("main");
  mainEl.id = "catalog-main";
  const toastEl = makeNode("div");
  const netToggle = makeNode("button");
  const netDrawer = makeNode("div");
  const navLinks = ["home", "models", "needs-seeders", "bounties"].map((r) => {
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

  let mountCalls = 0;
  let walletCalls = 0;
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
      if (data === null || data === undefined) {
        return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      }
      return { ok: true, status: 200, json: async () => data };
    },
  };
  sandbox.window = {
    location: loc,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: {
      pushState(_s, _t, u) { setUrl(u); },
      replaceState(_s, _t, u) { setUrl(u); },
    },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener() {},
    ethereum: {
      request() { walletCalls += 1; return Promise.resolve([]); },
    },
  };
  if (opts.withDonate) {
    sandbox.window.ShardBeeDonate = {
      mountDonatePanel(host) {
        mountCalls += 1;
        host.append(makeNode("div"));
      },
      mountReclaimPanel() {},
    };
  }
  vm.runInNewContext(code, sandbox);
  const tick = (ms = 40) => new Promise((resolve) => setTimeout(resolve, ms));
  return {
    mainEl,
    loc,
    fetched,
    navLinks,
    tick,
    getMountCalls: () => mountCalls,
    getWalletCalls: () => walletCalls,
  };
}

(async () => {
  const rowBounty = {
    npub: "npub1aaa00000000000",
    repo: "org/needs-bounty",
    revision: "a".repeat(40),
    license: "MIT",
    total_bytes: 2000000000,
    seeders: 0,
    swarm_status: "partial",
    magnet_uri: "magnet:?xt=urn:btih:" + "a".repeat(40),
    torrent_download_available: true,
    open_bounty_id: "b".repeat(32),
  };
  const rowSponsor = {
    npub: "npub1bbb00000000000",
    repo: "org/needs-sponsor",
    revision: "c".repeat(40),
    license: "Apache-2.0",
    total_bytes: 3000000000,
    seeders: 1,
    swarm_status: "live",
    magnet_uri: null,
    torrent_download_available: true,
    open_bounty_id: null,
  };

  // 1) Skeleton before fetch resolves, no tracker claim during skeleton, then rows + actions
  let resolveNeeds;
  const deferred = new Promise((r) => { resolveNeeds = r; });
  const sPage = runScenario("/needs-seeders", async (p) => {
    if (p.includes("max_seeders=2")) return deferred;
    return null;
  });
  await sPage.tick(10);
  const skels = findAll(sPage.mainEl, (n) => n.className === "need-row need-skel");
  assert.strictEqual(skels.length, 6);
  const preText = textOf(sPage.mainEl);
  assert.ok(preText.includes("Checking seeder counts…"));
  assert.ok(!preText.includes("on ShardBee's tracker"));
  assert.ok(preText.includes("How to help"));
  assert.ok(preText.includes("For developers"));

  resolveNeeds({
    items: [rowBounty, rowSponsor],
    total: 2,
    needs: { readings_available: true, donations_enabled: true, external_trackers: false },
  });
  await sPage.tick();
  const pageText = textOf(sPage.mainEl);
  assert.ok(pageText.includes("These releases have 2 or fewer seeders on ShardBee's tracker."));
  assert.ok(pageText.includes("0 seeders on ShardBee's tracker"));
  assert.ok(pageText.includes("1 seeder on ShardBee's tracker"));
  const rows = findAll(sPage.mainEl, (n) => n.className === "need-row");
  assert.strictEqual(rows.length, 2);
  // Row 1: magnet + .torrent + Seed & earn -> (no Sponsor ->)
  const r1Links = findAll(rows[0], (n) => n.tagName === "A");
  assert.ok(r1Links.some((a) => textOf(a) === "Open in torrent app"));
  assert.ok(r1Links.some((a) => textOf(a) === ".torrent" && a.getAttribute("href").includes("release.torrent?rev=")));
  assert.ok(r1Links.some((a) => textOf(a) === "Seed & earn →"));
  assert.ok(!r1Links.some((a) => textOf(a) === "Sponsor →"));
  // Row 2: no magnet -> omits Open in torrent app; has .torrent + Sponsor -> #sponsor
  const r2Links = findAll(rows[1], (n) => n.tagName === "A");
  assert.ok(!r2Links.some((a) => textOf(a) === "Open in torrent app"));
  assert.ok(r2Links.some((a) => textOf(a) === ".torrent"));
  assert.ok(r2Links.some((a) => textOf(a) === "Sponsor →" && a.getAttribute("href").endsWith("#sponsor")));

  // 2) Response without `needs` or `total` still renders cleanly
  const sBare = runScenario("/needs-seeders", async () => ({ items: [rowSponsor] }));
  await sBare.tick();
  assert.ok(textOf(sBare.mainEl).includes("1 release"));
  assert.ok(!textOf(sBare.mainEl).includes("Sponsor →"));

  // 3) Empty states: healthy, unavailable, load failure (+ retry), page-drop reset, demo
  const sHealthy = runScenario("/needs-seeders", async () => ({
    items: [],
    total: 0,
    needs: { readings_available: true, donations_enabled: false, external_trackers: false },
  }));
  await sHealthy.tick();
  assert.ok(!textOf(sHealthy.mainEl).includes("These releases have 2 or fewer seeders"));
  assert.ok(textOf(sHealthy.mainEl).includes("No checked release with a fresh reading has 2 or fewer seeders on ShardBee's tracker."));
  assert.ok(textOf(sHealthy.mainEl).includes("Browse all models →"));

  const sUnavail = runScenario("/needs-seeders", async () => ({
    items: [],
    total: 0,
    needs: { readings_available: false, donations_enabled: false, external_trackers: false },
  }));
  await sUnavail.tick();
  assert.ok(!textOf(sUnavail.mainEl).includes("These releases have 2 or fewer seeders"));
  assert.ok(textOf(sUnavail.mainEl).includes("Seeder counts aren't available right now. Please check back soon."));

  let resolveRetry;
  let errTries = 0;
  const sErr = runScenario("/needs-seeders", async () => {
    errTries += 1;
    if (errTries === 1) return null;
    return new Promise((r) => { resolveRetry = r; });
  });
  await sErr.tick();
  assert.ok(!textOf(sErr.mainEl).includes("Checking seeder counts…"));
  assert.ok(!textOf(sErr.mainEl).includes("These releases have 2 or fewer seeders"));
  assert.ok(textOf(sErr.mainEl).includes("Failed to load releases that need seeders."));
  const retryBtns = findAll(sErr.mainEl, (n) => n.tagName === "BUTTON" && textOf(n) === "Retry");
  assert.strictEqual(retryBtns.length, 1);
  retryBtns[0].dispatch("click");
  await sErr.tick(10);
  assert.ok(textOf(sErr.mainEl).includes("Checking seeder counts…"));
  resolveRetry({ items: [rowSponsor], total: 1, needs: { readings_available: true } });
  await sErr.tick();
  assert.ok(textOf(sErr.mainEl).includes("These releases have 2 or fewer seeders"));

  // P4: count drops from 25 to 24 between pages -> empty page 2 resets offset to 0 and reloads once
  const page1Rows = Array.from({ length: 24 }, (_, idx) => ({ ...rowSponsor, repo: "org/m-" + idx }));
  let sawPage2 = false;
  const sDrop = runScenario("/needs-seeders", async (p) => {
    if (p.includes("offset=24")) {
      sawPage2 = true;
      return { items: [], total: 24, needs: { readings_available: true } };
    }
    return {
      items: page1Rows,
      total: sawPage2 ? 24 : 25,
      needs: { readings_available: true },
    };
  });
  await sDrop.tick();
  const nextBtn = findAll(sDrop.mainEl, (n) => n.tagName === "BUTTON" && textOf(n).includes("Next"))[0];
  assert.ok(nextBtn);
  nextBtn.dispatch("click");
  await sDrop.tick();
  assert.strictEqual(sDrop.fetched.filter((u) => u.includes("offset=0")).length, 2);
  assert.strictEqual(findAll(sDrop.mainEl, (n) => n.className === "need-row").length, 24);
  assert.ok(textOf(sDrop.mainEl).includes("24 releases"));
  assert.ok(!textOf(sDrop.mainEl).includes("No checked release"));

  // Demo mode: direct load & in-app navigation make ZERO needs-seeders requests
  const sDemo = runScenario("/", async (p) => {
    if (p === "/api/v1/stats") return { models: 1, manifests: 1, total_bytes: 100, total_files: 1, bounties: 0 };
    if (p.startsWith("/api/v1/models")) return { items: [], total: 0, server_time: 1700000000 };
    return null;
  }, { mode: "demo" });
  await sDemo.tick();
  assert.ok(!sDemo.fetched.some((u) => u.includes("max_seeders")));
  const nsNav = sDemo.navLinks.find((a) => a.dataset.route === "needs-seeders");
  nsNav.dispatch("click", { button: 0, preventDefault() {} });
  await sDemo.tick();
  assert.ok(textOf(sDemo.mainEl).includes("The demo catalog has no live seeder counts."));
  assert.ok(!sDemo.fetched.some((u) => u.includes("max_seeders")));
  assert.strictEqual(findAll(sDemo.mainEl, (n) => (n.className || "").includes("need-skel")).length, 0);

  // 4) Homepage teaser: silent collapse on empty and on 404
  const sHomeEmpty = runScenario("/", async (p) => {
    if (p === "/api/v1/stats") return { models: 1, manifests: 1, total_bytes: 100, total_files: 1, bounties: 0 };
    if (p.includes("max_seeders=2")) return { items: [], total: 0, needs: { readings_available: true } };
    if (p.startsWith("/api/v1/models")) return { items: [], total: 0, server_time: 1700000000 };
    return null;
  });
  await sHomeEmpty.tick();
  assert.ok(!textOf(sHomeEmpty.mainEl).includes("Help keep these models online."));
  assert.ok(textOf(sHomeEmpty.mainEl).includes("02 // FEATURED"));

  const sHome404 = runScenario("/", async (p) => {
    if (p === "/api/v1/stats") return { models: 1, manifests: 1, total_bytes: 100, total_files: 1, bounties: 0 };
    if (p.includes("max_seeders=2")) return null;
    if (p.startsWith("/api/v1/models")) return { items: [], total: 0, server_time: 1700000000 };
    return null;
  });
  await sHome404.tick();
  assert.ok(!textOf(sHome404.mainEl).includes("Help keep these models online."));

  // 5) #sponsor hash on model page: opens panel with zero wallet request when eligible; no throw/mount when ineligible
  const detailBase = {
    npub: "npub1bbb00000000000",
    repo: "org/needs-sponsor",
    revision: "c".repeat(40),
    origin: "native",
    origin_label: "ShardBee Native",
    verified: true,
    verification_status: "torrent_verified",
    verification_label: "Torrent checked",
    pull_supported: true,
    torrent_download_available: true,
    torrent_download_url: "/api/v1/models/npub1bbb00000000000/org/needs-sponsor/release.torrent",
    magnet_uri: "magnet:?xt=urn:btih:" + "c".repeat(40),
    total_bytes: 3000000000,
    file_count: 2,
    license: "Apache-2.0",
    created_at: 1700000000,
    available_revisions: [],
    files: [],
    trackers: [],
    bounties: [],
    snippets: {},
  };

  const sSponOk = runScenario(
    "/models/npub1bbb00000000000/org/needs-sponsor#sponsor",
    async () => ({ ...detailBase, donations: { enabled: true, eligible: true, groups: [] } }),
    { withDonate: true }
  );
  await sSponOk.tick();
  assert.strictEqual(sSponOk.getMountCalls(), 1);
  assert.strictEqual(sSponOk.getWalletCalls(), 0);
  const sponCard = findAll(sSponOk.mainEl, (n) => n.id === "sponsor")[0];
  assert.ok(sponCard && sponCard._scrolled >= 1);

  const sSponInelig = runScenario(
    "/models/npub1bbb00000000000/org/needs-sponsor#sponsor",
    async () => ({ ...detailBase, donations: { enabled: true, eligible: false, groups: [] } }),
    { withDonate: true }
  );
  await sSponInelig.tick();
  assert.strictEqual(sSponInelig.getMountCalls(), 0);
  assert.strictEqual(sSponInelig.getWalletCalls(), 0);
  const sponCard2 = findAll(sSponInelig.mainEl, (n) => n.id === "sponsor")[0];
  assert.ok(sponCard2 && sponCard2._scrolled >= 1);

  console.log("NEEDS_UI_OK");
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
    assert "NEEDS_UI_OK" in proc.stdout
