"""Focused regression tests for homepage speed caches, invalidation, equality, and off-worker hits (S4)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import threading
from typing import Any

from aiohttp import test_utils

from shardbee.catalog import indexer as idx_mod
from shardbee.catalog.demo import _make_gguf, _make_json, _pack_model, demo_keypair
from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer, open_catalog_store
from shardbee.catalog.server import CatalogServer
from shardbee.constants import NEW_MODEL_WINDOW_S
from shardbee.curator import build_curator_trust_event
from shardbee.manifest import build_manifest_event, build_refs_event
from shardbee.nostr.keys import KeyPair

_BASE_TS = 1_750_000_000


def _make_model(
    kp: KeyPair,
    repo: str,
    *,
    created_at: int,
    seed: str,
    inline: bool = True,
) -> tuple[Any, dict[str, Any], bytes, Any]:
    ev, body = _pack_model(
        kp,
        repo=repo,
        lic="Apache-2.0",
        files_map={
            "model.gguf": _make_gguf(seed),
            "config.json": _make_json({"seed": seed}),
        },
        created_at=created_at,
        label=seed,
        summary=f"Benchmark model {repo}",
        inline=True,
    )
    raw_t = base64.b64decode(body["torrent_file"]["inline_b64"])
    if not inline:
        sha = hashlib.sha256(raw_t).hexdigest()
        body = {**body, "torrent_file": {"sha256": sha, "size": len(raw_t)}}
        ev = build_manifest_event(kp, body, created_at=created_at)
    ref_ev = build_refs_event(kp, repo, {"main": body["revision"]}, created_at=created_at)
    return ev, body, raw_t, ref_ev


def test_latest_cache_hit_freshness_boundary_and_future_cap() -> None:
    """Second latest call reuses cache; is_new flips at exactly 72h on hit; future raw_added_at stays capped."""
    kp = demo_keypair("speed-cache-hit")
    base_t = _BASE_TS
    clock_now = [float(base_t + NEW_MODEL_WINDOW_S - 1)]

    # 1) Older model right at the 72h boundary + a second variant in the same family
    ev_old1, _, _, ref_old1 = _make_model(
        kp, "org/Edge-Model-GGUF-Q4_K_M", created_at=base_t, seed="edge-q4"
    )
    ev_old2, _, _, ref_old2 = _make_model(
        kp, "org/Edge-Model-GGUF-Q5_K_M", created_at=base_t, seed="edge-q5"
    )
    # 2) Newer model still inside the 72h window after +1s
    ev_mid, _, _, ref_mid = _make_model(kp, "org/Mid-Model", created_at=base_t + 600, seed="mid")
    # 3) Future-dated model (> 60s ahead of clock) whose raw_added_at must stay capped at now
    future_raw = base_t + NEW_MODEL_WINDOW_S + 7200
    ev_fut, _, _, ref_fut = _make_model(
        kp, "org/Future-Model", created_at=future_raw, seed="future"
    )

    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="live"), clock=lambda: clock_now[0])
        assert (
            idx.ingest_events(
                [ev_old1, ref_old1, ev_old2, ref_old2, ev_mid, ref_mid, ev_fut, ref_fut],
                now=future_raw + 10,
            ).accepted
            == 8
        )

        scan_calls = 0
        proj_calls = 0
        orig_list = store.catalog_list_models
        orig_proj = idx._project_model_row

        def spy_list(*a: Any, **kw: Any) -> Any:
            nonlocal scan_calls
            scan_calls += 1
            return orig_list(*a, **kw)

        def spy_proj(*a: Any, **kw: Any) -> Any:
            nonlocal proj_calls
            proj_calls += 1
            return orig_proj(*a, **kw)

        store.catalog_list_models = spy_list  # type: ignore[method-assign]
        idx._project_model_row = spy_proj  # type: ignore[method-assign]

        # Cold call populates cache (1 scan)
        r1 = idx.list_latest_added(limit=5)
        assert scan_calls == 1
        proj_after_cold = proj_calls
        assert proj_after_cold == 4
        assert r1["server_time"] == base_t + NEW_MODEL_WINDOW_S - 1

        by_base_1 = {m["group_base"]: m for m in r1["items"]}
        assert "raw_added_at" not in by_base_1["org/Future-Model"]
        assert by_base_1["org/Edge-Model"]["is_new"] is True
        assert all(v["is_new"] is True for v in by_base_1["org/Edge-Model"]["variants"])
        assert by_base_1["org/Future-Model"]["added_at"] == base_t + NEW_MODEL_WINDOW_S - 1

        # Mutate returned dicts to prove cached structures are copied before returning
        r1["items"][0]["repo"] = "mutated/repo"
        if by_base_1["org/Edge-Model"]["variants"]:
            by_base_1["org/Edge-Model"]["variants"][0]["label"] = "MUTATED"

        # Warm calls across limits 1, 5, 12 all reuse the single cached snapshot (0 extra scans/projections)
        r2 = idx.list_latest_added(limit=5)
        r_lim1 = idx.list_latest_added(limit=1)
        r_lim12 = idx.list_latest_added(limit=12)
        assert scan_calls == 1
        assert proj_calls == proj_after_cold
        assert len(r_lim1["items"]) == 1
        assert len(r_lim12["items"]) == 3
        assert r2["items"][0]["repo"] != "mutated/repo"
        by_base_2 = {m["group_base"]: m for m in r2["items"]}
        assert by_base_2["org/Edge-Model"]["variants"][0]["label"] != "MUTATED"

        # Move clock by +1s -> exact 72h boundary while still inside the 60s cache TTL!
        clock_now[0] = float(base_t + NEW_MODEL_WINDOW_S)
        r_edge = idx.list_latest_added(limit=5)
        assert scan_calls == 1, "expected cache hit across +1s clock move"
        assert proj_calls == proj_after_cold
        assert r_edge["server_time"] == base_t + NEW_MODEL_WINDOW_S

        by_base_edge = {m["group_base"]: m for m in r_edge["items"]}
        # Edge-Model head AND its variants must flip is_new -> False at exactly 72h
        assert by_base_edge["org/Edge-Model"]["added_at"] == base_t
        assert by_base_edge["org/Edge-Model"]["is_new"] is False
        assert all(v["is_new"] is False for v in by_base_edge["org/Edge-Model"]["variants"])
        # Mid-Model stays True
        assert by_base_edge["org/Mid-Model"]["is_new"] is True
        # Future-Model remains capped to the new server clock (NOT frozen at previous added_at)
        assert by_base_edge["org/Future-Model"]["added_at"] == base_t + NEW_MODEL_WINDOW_S
        assert by_base_edge["org/Future-Model"]["is_new"] is True
        assert "raw_added_at" not in by_base_edge["org/Future-Model"]
    finally:
        store.close()


def test_home_cache_invalidation_ingest_swarm_purge_and_live_fields() -> None:
    """Ingest (_ingest_gen), swarm upsert (_swarm_rev), and curator purge all invalidate homepage caches."""
    pub_a = demo_keypair("speed-pub-a")
    pub_b = demo_keypair("speed-pub-b")
    curator = demo_keypair("speed-curator")
    clock_now = [float(_BASE_TS + 1000)]

    ev_a, body_a, _, ref_a = _make_model(pub_a, "puba/Model-A", created_at=_BASE_TS, seed="pa")
    ev_b, _, _, ref_b = _make_model(pub_b, "pubb/Model-B", created_at=_BASE_TS + 10, seed="pb")

    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(
            store,
            CatalogConfig(
                mode="live",
                featured_pubkeys=frozenset({pub_a.pubkey_hex, pub_b.pubkey_hex}),
                curators=(curator.pubkey_hex,),
            ),
            clock=lambda: clock_now[0],
        )
        assert idx.ingest_events([ev_a, ref_a, ev_b, ref_b], now=int(clock_now[0])).accepted == 4

        stats_calls = 0
        orig_overview = store.catalog_overview_counts

        def spy_overview(*a: Any, **kw: Any) -> Any:
            nonlocal stats_calls
            stats_calls += 1
            return orig_overview(*a, **kw)

        store.catalog_overview_counts = spy_overview  # type: ignore[method-assign]

        # Warm all homepage caches
        st0 = idx.get_stats()
        lat0 = idx.list_latest_added(limit=5)
        feat0 = idx.list_models(featured_only=True, sort="live_first", limit=6, offset=0)
        assert stats_calls == 1
        assert st0["models"] == 2
        assert st0["live_models"] == 0
        assert {m["repo"] for m in lat0["items"]} == {"puba/Model-A", "pubb/Model-B"}
        assert {m["repo"] for m in feat0["items"]} == {"puba/Model-A", "pubb/Model-B"}

        # Live fields (last_sync_at, relays_ok) update on cache hit without recomputing SQL
        idx.last_sync_at = clock_now[0] - 5.0
        idx.relays_ok = 3
        st_hit = idx.get_stats()
        assert stats_calls == 1
        assert st_hit["last_sync_at"] == clock_now[0] - 5.0
        assert st_hit["relays_ok"] == 3

        # 1) Swarm upsert bumps store._swarm_rev -> stats, latest, and featured recompute
        rev_before = store._swarm_rev
        store.upsert_swarm_stats(
            btih=body_a["torrents"][0]["btih"],
            btmh=body_a["torrents"][0]["btmh"],
            seeders=9,
            leechers=1,
            completed=20,
            checked_at=clock_now[0] - 5.0,
            trackers_ok=1,
            trackers_total=1,
            scrape_status="live",
        )
        assert store._swarm_rev == rev_before + 1
        st1 = idx.get_stats()
        lat1 = idx.list_latest_added(limit=5)
        feat1 = idx.list_models(featured_only=True, sort="live_first", limit=6, offset=0)
        assert stats_calls == 2
        assert st1["live_models"] == 1
        by_repo_lat1 = {m["repo"]: m for m in lat1["items"]}
        assert by_repo_lat1["puba/Model-A"]["seeders"] == 9
        assert by_repo_lat1["puba/Model-A"]["swarm_status"] == "live"
        assert feat1["items"][0]["repo"] == "puba/Model-A"
        assert feat1["items"][0]["seeders"] == 9

        # 2) New ingest bumps _ingest_gen -> next call recomputes
        ev_c, _, _, ref_c = _make_model(pub_a, "puba/Model-C", created_at=_BASE_TS + 20, seed="pc")
        assert idx.ingest_events([ev_c, ref_c], now=int(clock_now[0])).accepted == 2
        st2 = idx.get_stats()
        lat2 = idx.list_latest_added(limit=5)
        assert stats_calls == 3
        assert st2["models"] == 3
        assert lat2["items"][0]["repo"] == "puba/Model-C"

        # 3) Publisher purge via curator ignore drops pub_b from all cached views
        ev_ign, _ = build_curator_trust_event(
            curator,
            ignored_publishers=[pub_b.pubkey_hex],
            created_at=int(clock_now[0]),
        )
        assert idx.ingest_curator_events([ev_ign], now=int(clock_now[0])) == 1
        st3 = idx.get_stats()
        lat3 = idx.list_latest_added(limit=5)
        feat3 = idx.list_models(featured_only=True, sort="live_first", limit=6, offset=0)
        assert stats_calls == 4
        assert st3["models"] == 2
        assert all(m["pubkey"] != pub_b.pubkey_hex for m in lat3["items"])
        assert all(m["pubkey"] != pub_b.pubkey_hex for m in feat3["items"])
    finally:
        store.close()


def test_home_cache_on_vs_off_json_equality_and_off_worker_hits() -> None:
    """Cache ON vs OFF API JSON is identical (minus server_time); warm hits run off the worker."""
    kp = demo_keypair("speed-eq-pub")
    clock_now = [float(_BASE_TS + 50_000)]

    def _strip_time(obj: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in obj.items() if k != "server_time"}

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                featured_pubkeys=frozenset({kp.pubkey_hex}),
            ),
            clock=lambda: clock_now[0],
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            evs: list[Any] = []
            # 16 models including a multi-quant family to exercise limits 1, 5, 12 and featured 6
            for i in range(16):
                repo = f"org/Fam-GGUF-Q{(i % 3) + 3}_K_M" if i < 3 else f"org/Model-{i:02d}"
                ev, body, _, ref_ev = _make_model(
                    kp, repo, created_at=_BASE_TS + i * 120, seed=f"eq-{i}"
                )
                evs.extend([ev, ref_ev])
                if i % 2 == 0:
                    srv.store.upsert_swarm_stats(
                        btih=body["torrents"][0]["btih"],
                        btmh=body["torrents"][0]["btmh"],
                        seeders=i + 1,
                        leechers=0,
                        completed=5,
                        checked_at=clock_now[0] - 30.0,
                        trackers_ok=1,
                        trackers_total=1,
                        scrape_status="live",
                    )
            assert srv.indexer.ingest_events(evs, now=int(clock_now[0])).accepted == len(evs)

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                endpoints = (
                    "/api/v1/models/latest?limit=1",
                    "/api/v1/models/latest?limit=5",
                    "/api/v1/models/latest?limit=12",
                    "/api/v1/stats",
                    "/api/v1/models?featured=true&sort=live_first&limit=6",
                    "/api/v1/models?sort=live_first&limit=6",
                )

                # Cache OFF (invalidate before every call)
                uncached: dict[str, dict[str, Any]] = {}
                for path in endpoints:
                    srv.indexer._invalidate_home_caches()
                    r = await cli.get(path)
                    assert r.status == 200
                    if path.startswith("/api/v1/models/latest"):
                        assert r.headers.get("Cache-Control") == "public, max-age=30"
                    uncached[path] = await r.json()

                # Warm caches and compare every endpoint ON vs OFF
                srv.indexer.warm_home_caches()
                # Also warm unfeatured fallback
                srv.indexer.list_models(featured_only=False, sort="live_first", limit=6, offset=0)

                for path in endpoints:
                    r = await cli.get(path)
                    assert r.status == 200
                    if path.startswith("/api/v1/models/latest"):
                        assert r.headers.get("Cache-Control") == "public, max-age=30"
                    warm_body = await r.json()
                    assert _strip_time(warm_body) == _strip_time(uncached[path]), path

                # Prove warm hits serve OFF the worker thread (zero queueing while worker is blocked!)
                gate = threading.Event()
                entered = threading.Event()
                orig_list = srv.indexer.list_models

                def _blocking_list(*a: Any, **kw: Any) -> dict[str, Any]:
                    entered.set()
                    gate.wait(timeout=5.0)
                    return orig_list(*a, **kw)

                srv.indexer.list_models = _blocking_list  # type: ignore[method-assign]
                try:
                    # Occupy the single worker thread with an uncached limit=24 query
                    blocker = asyncio.create_task(cli.get("/api/v1/models?limit=24"))
                    assert await asyncio.to_thread(entered.wait, 2.0)

                    # All warm homepage endpoints + SSR "/" must complete WITHOUT waiting for gate!
                    r_st, r_lat, r_feat, r_home = await asyncio.wait_for(
                        asyncio.gather(
                            cli.get("/api/v1/stats"),
                            cli.get("/api/v1/models/latest?limit=5"),
                            cli.get("/api/v1/models?featured=true&sort=live_first&limit=6"),
                            cli.get("/"),
                        ),
                        timeout=2.0,
                    )
                    assert r_st.status == 200
                    assert r_lat.status == 200
                    assert r_feat.status == 200
                    assert r_home.status == 200
                    assert "org/Model-15" in await r_home.text()
                finally:
                    gate.set()
                    srv.indexer.list_models = orig_list  # type: ignore[method-assign]
                resp_blk = await blocker
                assert resp_blk.status == 200
        finally:
            srv.close()

    asyncio.run(_run())


def test_db_blob_torrent_validation_memoised() -> None:
    """DB-stored torrent blob validation is memoised by immutable content identity across cache misses."""
    kp = demo_keypair("speed-db-blob")
    ev, body, raw_t, ref_ev = _make_model(
        kp, "org/DB-Blob-Model", created_at=_BASE_TS, seed="db-blob", inline=False
    )
    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="live"), clock=lambda: float(_BASE_TS + 100))
        store.put_torrent_blob(raw_t, body["torrents"][0]["btmh"])
        assert idx.ingest_events([ev, ref_ev], now=_BASE_TS + 100).accepted == 2

        val_calls = 0
        orig_val = idx_mod.validate_downloadable_torrent

        def spy_val(*a: Any, **kw: Any) -> Any:
            nonlocal val_calls
            val_calls += 1
            return orig_val(*a, **kw)

        idx_mod.validate_downloadable_torrent = spy_val
        try:
            r1 = idx.list_models(limit=24)
            assert r1["items"][0]["torrent_download_available"] is True
            assert val_calls == 1

            # Second uncached list_models call hits _db_torrent_dl_cache instead of re-bdecoding
            r2 = idx.list_models(limit=24)
            assert r2["items"][0]["torrent_download_available"] is True
            assert val_calls == 1
        finally:
            idx_mod.validate_downloadable_torrent = orig_val
    finally:
        store.close()


def test_overview_cache_expires_at_swarm_stale_boundary() -> None:
    """Overview cache expires at the earliest live swarm's stale boundary instead of lagging 60s."""
    kp = demo_keypair("speed-stale-edge")
    stale_after = 3600.0
    checked_at = float(_BASE_TS)
    clock_now = [checked_at + stale_after - 1.0]

    ev, body, _, ref_ev = _make_model(kp, "org/Stale-Edge", created_at=_BASE_TS, seed="stale-edge")
    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(
            store,
            CatalogConfig(mode="live", scrape_stale_after_s=stale_after),
            clock=lambda: clock_now[0],
        )
        assert idx.ingest_events([ev, ref_ev], now=int(clock_now[0])).accepted == 2
        store.upsert_swarm_stats(
            btih=body["torrents"][0]["btih"],
            btmh=body["torrents"][0]["btmh"],
            seeders=4,
            leechers=0,
            completed=1,
            checked_at=checked_at,
            trackers_ok=1,
            trackers_total=1,
            scrape_status="live",
        )

        # 1s before stale boundary: both stats and latest agree it is live
        assert idx.get_stats()["live_models"] == 1
        assert idx.list_latest_added(limit=5)["items"][0]["swarm_status"] == "live"

        # Advance 2s (1s past stale boundary, well inside the 60s cache TTL): overview expires & agrees
        clock_now[0] += 2.0
        assert idx.get_stats()["live_models"] == 0
        assert idx.list_latest_added(limit=5)["items"][0]["swarm_status"] == "stale"
    finally:
        store.close()


def test_publisher_domain_change_refreshes_home_and_cached_model_detail() -> None:
    """Changing verified publisher domains invalidates home caches and cached model detail immediately."""
    kp = demo_keypair("speed-domain-cache")
    ev, _, _, ref_ev = _make_model(kp, "org/Domain-Cache-Model", created_at=_BASE_TS, seed="dom-c")
    store = open_catalog_store(":memory:", mode="live")
    try:
        idx = CatalogIndexer(store, CatalogConfig(mode="live"), clock=lambda: float(_BASE_TS + 10))
        assert idx.ingest_events([ev, ref_ev], now=_BASE_TS + 10).accepted == 2

        # Warm home caches and model detail cache while unverified
        m_home_0 = idx.list_models(limit=24, featured_only=False)
        assert m_home_0["items"][0]["publisher_domain"] is None
        latest_0 = idx.list_latest_added(limit=5)
        assert latest_0["items"][0]["publisher_domain"] is None
        det_0 = idx.get_model_detail(kp.pubkey_hex, "org/Domain-Cache-Model")
        assert det_0 is not None and det_0["publisher_domain"] is None
        assert len(idx._model_detail_cache) == 1
        gen_before = idx._ingest_gen

        # Setting the domain bumps _ingest_gen and refreshes home + detail immediately
        assert idx.set_publisher_domains({kp.pubkey_hex: "example.org"}) is True
        assert idx._ingest_gen == gen_before + 1
        assert idx._model_detail_cache == {}

        m_home_1 = idx.list_models(limit=24, featured_only=False)
        assert m_home_1["items"][0]["publisher_domain"] == "example.org"
        latest_1 = idx.list_latest_added(limit=5)
        assert latest_1["items"][0]["publisher_domain"] == "example.org"
        det_1 = idx.get_model_detail(kp.pubkey_hex, "org/Domain-Cache-Model")
        assert det_1 is not None and det_1["publisher_domain"] == "example.org"

        # No-op set does NOT bump _ingest_gen
        gen_mid = idx._ingest_gen
        assert idx.set_publisher_domains({kp.pubkey_hex: "example.org"}) is False
        assert idx._ingest_gen == gen_mid

        # Clearing the domain refreshes cached detail & home back to None
        assert idx.set_publisher_domains({}) is True
        det_2 = idx.get_model_detail(kp.pubkey_hex, "org/Domain-Cache-Model")
        assert det_2 is not None and det_2["publisher_domain"] is None
        assert (
            idx.list_models(limit=24, featured_only=False)["items"][0]["publisher_domain"] is None
        )
    finally:
        store.close()
