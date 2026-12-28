"""M9 Step 5 tests: ext-btv1-1 catalog ingestion, unspoofable attribution, sorting, live filter & UI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from aiohttp import test_utils

from shardbee.catalog.cli import build_catalog_parser, config_from_args
from shardbee.catalog.demo import DEMO_BASE_TS, demo_keypair
from shardbee.catalog.indexer import (
    LABEL_EXT_CRAWLER_CHECKED,
    LABEL_EXT_MAGNET_ONLY,
    LABEL_EXT_PUBLISHER_DECLARED,
    CatalogConfig,
)
from shardbee.catalog.server import CatalogServer
from shardbee.manifest import build_ext_v1_manifest
from tests.test_catalog_ingest import _make_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_ext_event(
    kp,
    *,
    repo: str,
    btih: str,
    files: list[dict[str, object]] | None = None,
    license_spdx: str = "Apache-2.0",
    source: str | None = None,
    source_url: str | None = None,
    summary: str | None = None,
    created_at: int = DEMO_BASE_TS + 100,
):
    ext: dict[str, object] = {}
    if source:
        ext["source"] = source
    if source_url:
        ext["source_url"] = source_url
    if summary:
        ext["summary"] = summary
    return build_ext_v1_manifest(
        kp,
        repo=repo,
        btih=btih,
        license_spdx=license_spdx,
        files=files or [],
        trackers=["https://tracker.shardbee.com/announce"],
        ext=ext or None,
        created_at=created_at,
    )


def test_ext_btv1_unspoofable_attribution_and_sql_filter_parity(tmp_path: Path) -> None:
    crawler_kp = demo_keypair("m9-trusted-crawler")
    untrusted_kp = demo_keypair("m9-untrusted-pub")
    btih_official = "1" * 40
    btih_academic = "2" * 40
    btih_nostr = "3" * 40
    btih_spoof_official = "1" * 40  # Same btih as official registry, signed by untrusted key!
    btih_spoof_academic = "4" * 40
    btih_spoof_nostr = "5" * 40

    reg_path = tmp_path / "official_registry.json"
    reg_path.write_text(
        json.dumps(
            {
                "version": 1,
                "entries": [
                    {
                        "btih": btih_official,
                        "creator": "Mistral AI",
                        "repo": "mistralai/Mistral-Small-3-Instruct",
                        "license": "Apache-2.0",
                        "source_url": "https://mistral.ai/news/mistral-small-3/",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    sample_files = [
        {"path": "config.json", "size": 512, "role": "config"},
        {"path": "model.safetensors", "size": 2_000_000, "role": "weights"},
    ]

    # Trusted crawler publishes: official magnet (magnet-only), academic torrents (files checked), nostr (files checked)
    ev_t_official, _ = _make_ext_event(
        crawler_kp,
        repo="mistralai/Mistral-Small-3-Instruct",
        btih=btih_official,
        files=[],
        source="official",
        source_url="https://mistral.ai/news/mistral-small-3/",
        summary="Official Mistral magnet drop",
        created_at=DEMO_BASE_TS + 100,
    )
    ev_t_academic, _ = _make_ext_event(
        crawler_kp,
        repo="deepseek-ai/DeepSeek-R1-Safe",
        btih=btih_academic,
        files=sample_files,
        source="academic_torrents",
        source_url=f"https://academictorrents.com/details/{btih_academic}",
        created_at=DEMO_BASE_TS + 110,
    )
    ev_t_nostr, _ = _make_ext_event(
        crawler_kp,
        repo="community/Nostr-Weights-GGUF",
        btih=btih_nostr,
        files=[{"path": "model.gguf", "size": 2_500_000, "role": "weights"}],
        source="nostr",
        created_at=DEMO_BASE_TS + 120,
    )

    # Untrusted publisher tries to spoof all three!
    ev_u_official, _ = _make_ext_event(
        untrusted_kp,
        repo="spoof/Fake-Mistral",
        btih=btih_spoof_official,
        files=sample_files,
        source="official",
        source_url="https://mistral.ai/news/mistral-small-3/",
        created_at=DEMO_BASE_TS + 130,
    )
    ev_u_academic, _ = _make_ext_event(
        untrusted_kp,
        repo="spoof/Fake-Academic",
        btih=btih_spoof_academic,
        files=[],
        source="academic_torrents",
        source_url=f"https://academictorrents.com/details/{btih_spoof_academic}",
        created_at=DEMO_BASE_TS + 140,
    )
    ev_u_nostr, _ = _make_ext_event(
        untrusted_kp,
        repo="spoof/Fake-Nostr",
        btih=btih_spoof_nostr,
        files=sample_files,
        source="nostr",
        created_at=DEMO_BASE_TS + 150,
    )

    cfg = config_from_args(
        build_catalog_parser().parse_args(
            [
                "--db",
                ":memory:",
                "--no-relays",
                "--no-scrape",
                "--trusted-crawler",
                crawler_kp.npub,
                "--official-registry",
                str(reg_path),
            ]
        )
    )

    async def _run() -> None:
        srv = CatalogServer(cfg, start_sync_loop=False, clock=lambda: float(DEMO_BASE_TS + 200))
        try:
            st = srv.indexer.ingest_events(
                [
                    ev_t_official,
                    ev_t_academic,
                    ev_t_nostr,
                    ev_u_official,
                    ev_u_academic,
                    ev_u_nostr,
                ],
                now=DEMO_BASE_TS + 200,
            )
            assert st.accepted == 6
            assert st.rejected == 0

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                all_res = await (await cli.get("/api/v1/models?limit=20")).json()
                assert all_res["total"] == 6
                by_repo = {m["repo"]: m for m in all_res["items"]}

                # Trusted official magnet
                m_off = by_repo["mistralai/Mistral-Small-3-Instruct"]
                assert m_off["origin"] == "official_magnet"
                assert m_off["origin_label"] == "Official Magnet · Mistral AI"
                assert m_off["official_source"]["creator"] == "Mistral AI"
                assert m_off["verified"] is False
                assert m_off["verified_creator"] is None
                assert m_off["pull_supported"] is False
                assert m_off["btmh"] is None
                assert m_off["total_bytes"] is None
                assert m_off["file_count"] == 0
                assert m_off["verification_label"] == LABEL_EXT_MAGNET_ONLY

                # Trusted academic torrents (with checked files)
                m_ac = by_repo["deepseek-ai/DeepSeek-R1-Safe"]
                assert m_ac["origin"] == "academic_torrents"
                assert m_ac["origin_label"] == "From Academic Torrents"
                assert m_ac["verified"] is False
                assert m_ac["pull_supported"] is False
                assert m_ac["total_bytes"] == 2_000_512
                assert m_ac["verification_label"] == LABEL_EXT_CRAWLER_CHECKED

                # Trusted nostr
                m_ns = by_repo["community/Nostr-Weights-GGUF"]
                assert m_ns["origin"] == "nostr"
                assert m_ns["origin_label"] == "From Nostr"
                assert m_ns["verification_label"] == LABEL_EXT_CRAWLER_CHECKED

                # Untrusted spoofs MUST all collapse to origin="magnet" + honest publisher-declared/magnet-only labels
                for spoof_repo, exp_label in (
                    ("spoof/Fake-Mistral", LABEL_EXT_PUBLISHER_DECLARED),
                    ("spoof/Fake-Academic", LABEL_EXT_MAGNET_ONLY),
                    ("spoof/Fake-Nostr", LABEL_EXT_PUBLISHER_DECLARED),
                ):
                    ms = by_repo[spoof_repo]
                    assert ms["origin"] == "magnet", spoof_repo
                    assert ms["origin_label"] == "External BT v1", spoof_repo
                    assert ms["official_source"] is None, spoof_repo
                    assert ms["verification_label"] == exp_label, spoof_repo
                    assert ms["verified"] is False

                # SQL origin filter parity with projected origins & facets
                assert set(all_res["facets"]["origins"]) == {
                    "official_magnet",
                    "academic_torrents",
                    "nostr",
                    "magnet",
                }
                for orig, exp_repos in (
                    ("official_magnet", {"mistralai/Mistral-Small-3-Instruct"}),
                    ("academic_torrents", {"deepseek-ai/DeepSeek-R1-Safe"}),
                    ("nostr", {"community/Nostr-Weights-GGUF"}),
                    ("magnet", {"spoof/Fake-Mistral", "spoof/Fake-Academic", "spoof/Fake-Nostr"}),
                ):
                    r = await (await cli.get(f"/api/v1/models?origin={orig}")).json()
                    assert {m["repo"] for m in r["items"]} == exp_repos, orig
                    assert r["total"] == len(exp_repos), orig

                # Role=ext filter works too
                r_ext = await (await cli.get("/api/v1/models?role=ext")).json()
                assert r_ext["total"] == 6

                # SSR & Detail JSON for magnet-only ext-btv1-1
                det = await (
                    await cli.get(
                        f"/api/v1/models/{crawler_kp.npub}/mistralai/Mistral-Small-3-Instruct"
                    )
                ).json()
                assert det["btmh"] is None
                assert det["pull_supported"] is False
                assert det["total_bytes"] is None
                assert det["bounties"] == []
                assert det["snippets"]["kind"] == "ext_btv1"
                assert det["snippets"]["pull_cmd"] is None
                assert det["magnet_uri"].startswith(f"magnet:?xt=urn:btih:{btih_official}")
                assert "urn:btmh:" not in det["magnet_uri"]

                r_html = await cli.get(
                    f"/models/{crawler_kp.npub}/mistralai/Mistral-Small-3-Instruct"
                )
                assert r_html.status == 200
                html_txt = await r_html.text()
                assert "Size unknown" in html_txt
                assert "Use with Hugging Face / AI tools" not in html_txt
                assert "Use ShardBee CLI" not in html_txt
                assert "BitTorrent v2 hash" not in html_txt
                assert '"contentSize"' not in html_txt
                assert "Official Magnet · Mistral AI" in html_txt
        finally:
            srv.close()

    asyncio.run(_run())


def test_sorting_live_filter_and_demo_live_first_degradation() -> None:
    pub_kp = demo_keypair("m9-sort-pub")
    crawler_kp = demo_keypair("m9-sort-crawler")
    now = DEMO_BASE_TS + 500

    # 1. Hybrid model (older, high seeders, medium size)
    ev_h1, b_h1 = _make_manifest(pub_kp, "alpha-hybrid", seed="s1", created_at=now - 30)
    btih_h1 = b_h1["torrents"][0]["btih"]

    # 2. Ext model with files (newest, 0 seeders, large size)
    btih_e1 = "a" * 40
    ev_e1, _ = _make_ext_event(
        crawler_kp,
        repo="beta-ext-big",
        btih=btih_e1,
        files=[{"path": "weights.safetensors", "size": 500_000, "role": "weights"}],
        created_at=now - 10,
    )

    # 3. Ext model magnet-only (middle age, 2 seeders, NULL size)
    btih_e2 = "b" * 40
    ev_e2, _ = _make_ext_event(
        crawler_kp,
        repo="gamma-ext-magnet",
        btih=btih_e2,
        files=[],
        created_at=now - 20,
    )

    # 4. Hybrid model (oldest, stale seeders, small size)
    ev_h2, b_h2 = _make_manifest(pub_kp, "delta-stale", seed="s2", created_at=now - 40)
    btih_h2 = b_h2["torrents"][0]["btih"]

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", scrape_stale_after_s=3600),
            start_sync_loop=False,
            clock=lambda: float(now),
        )
        try:
            assert srv.indexer.ingest_events([ev_h1, ev_e1, ev_e2, ev_h2], now=now).accepted == 4

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Before any scrape: live_first MUST degrade identically to newest!
                r_lf_pre = await (await cli.get("/api/v1/models?sort=live_first")).json()
                r_new_pre = await (await cli.get("/api/v1/models?sort=newest")).json()
                assert [m["repo"] for m in r_lf_pre["items"]] == [
                    m["repo"] for m in r_new_pre["items"]
                ]
                assert [m["repo"] for m in r_lf_pre["items"]] == [
                    "beta-ext-big",
                    "gamma-ext-magnet",
                    "alpha-hybrid",
                    "delta-stale",
                ]
                assert all(m["swarm_status"] == "unknown" for m in r_lf_pre["items"])

                # Populate swarm_stats:
                # alpha-hybrid: 7 live seeders
                # gamma-ext-magnet: 2 live seeders
                # beta-ext-big: 0 seeders (no_peers)
                # delta-stale: 10 seeders but stale (last_ok_at older than 3600s)
                srv.store.upsert_swarm_stats(
                    btih=btih_h1,
                    seeders=7,
                    leechers=1,
                    completed=50,
                    checked_at=float(now - 10),
                    trackers_ok=1,
                    trackers_total=1,
                    scrape_status="live",
                )
                srv.store.upsert_swarm_stats(
                    btih=btih_e2,
                    seeders=2,
                    leechers=0,
                    completed=10,
                    checked_at=float(now - 5),
                    trackers_ok=1,
                    trackers_total=1,
                    scrape_status="live",
                )
                srv.store.upsert_swarm_stats(
                    btih=btih_e1,
                    seeders=0,
                    leechers=0,
                    completed=0,
                    checked_at=float(now - 5),
                    trackers_ok=1,
                    trackers_total=1,
                    scrape_status="no_peers",
                )
                # First record successful old scrape, then failed recent scrape -> stale with preserved count 10
                srv.store.upsert_swarm_stats(
                    btih=btih_h2,
                    seeders=10,
                    leechers=0,
                    completed=20,
                    checked_at=float(now - 7200),
                    trackers_ok=1,
                    trackers_total=1,
                    scrape_status="live",
                )
                srv.store.upsert_swarm_stats(
                    btih=btih_h2,
                    seeders=None,
                    leechers=None,
                    completed=None,
                    checked_at=float(now - 5),
                    trackers_ok=0,
                    trackers_total=1,
                    scrape_status="stale",
                    last_error="timeout",
                )

                # sort=live_first: live seeders (alpha-hybrid=7, gamma-ext-magnet=2) BEFORE non-live/stale (beta-ext-big, delta-stale)
                r_lf = await (await cli.get("/api/v1/models?sort=live_first")).json()
                assert [m["repo"] for m in r_lf["items"]] == [
                    "alpha-hybrid",
                    "gamma-ext-magnet",
                    "beta-ext-big",
                    "delta-stale",
                ]
                status_by_repo = {m["repo"]: m["swarm_status"] for m in r_lf["items"]}
                assert status_by_repo == {
                    "alpha-hybrid": "live",
                    "gamma-ext-magnet": "live",
                    "beta-ext-big": "no_peers",
                    "delta-stale": "stale",
                }

                # live=true returns only live (fresh + seeders > 0), NOT stale or 0-seeder!
                r_live = await (await cli.get("/api/v1/models?live=true")).json()
                assert r_live["total"] == 2
                assert [m["repo"] for m in r_live["items"]] == [
                    "alpha-hybrid",
                    "gamma-ext-magnet",
                ]

                # live=false returns non-live (no_peers + stale)
                r_dead = await (await cli.get("/api/v1/models?live=false")).json()
                assert r_dead["total"] == 2
                assert {m["repo"] for m in r_dead["items"]} == {"beta-ext-big", "delta-stale"}

                # sort=seeders orders by raw seeder count descending
                r_s = await (await cli.get("/api/v1/models?sort=seeders")).json()
                assert [m["repo"] for m in r_s["items"]] == [
                    "delta-stale",
                    "alpha-hybrid",
                    "gamma-ext-magnet",
                    "beta-ext-big",
                ]

                # sort=size_desc and sort=size_asc BOTH place NULL size (gamma-ext-magnet) LAST!
                r_desc = await (await cli.get("/api/v1/models?sort=size_desc")).json()
                assert r_desc["items"][0]["repo"] == "beta-ext-big"
                assert r_desc["items"][-1]["repo"] == "gamma-ext-magnet"
                assert r_desc["items"][-1]["total_bytes"] is None

                r_asc = await (await cli.get("/api/v1/models?sort=size_asc")).json()
                assert r_asc["items"][-1]["repo"] == "gamma-ext-magnet"
                assert r_asc["items"][0]["total_bytes"] is not None

                # Invalid sort returns 400
                assert (await cli.get("/api/v1/models?sort=bogus")).status == 400

                # SSR shows live seeder count on model detail page
                r_det_html = await cli.get(f"/models/{crawler_kp.npub}/gamma-ext-magnet")
                assert r_det_html.status == 200
                det_txt = await r_det_html.text()
                assert "2 seeders" in det_txt
                assert "Size unknown" in det_txt
        finally:
            srv.close()

    asyncio.run(_run())


def test_catalog_js_and_css_m9_ui_invariants() -> None:
    js_src = (REPO_ROOT / "src" / "shardbee" / "catalog" / "static" / "catalog.js").read_text(
        encoding="utf-8"
    )
    css_src = (REPO_ROOT / "src" / "shardbee" / "catalog" / "static" / "catalog.css").read_text(
        encoding="utf-8"
    )
    # Hero topModel filters to pull_supported !== false and falls back to verified=true
    assert "pull_supported !== false" in js_src
    assert "/api/v1/models?verified=true&limit=1" in js_src
    # Size unknown handling for null total_bytes
    assert "Size unknown" in js_src
    # Live seeders badge + sort + live filter wired
    assert "renderSeederBadge" in js_src
    assert "live_first" in js_src
    assert '"Live seeders only"' in js_src
    # Origin badge classes styled in CSS
    for cls in (
        ".badge-origin-official",
        ".badge-origin-academic",
        ".badge-origin-nostr",
        ".badge-origin-magnet",
        ".badge-muted",
        ".badge-swarm-unknown",
    ):
        assert cls in css_src


def test_store_sql_trim_origin_parity_and_aggregate_size_overflow_guard() -> None:
    import pytest

    from shardbee.store import Store

    kp = demo_keypair("m9-trim-overflow")
    btih = "c" * 40
    # Padded source_url matches SQL trim() identically to Python classify_model_origin
    ev_pad, body_pad = _make_ext_event(
        kp,
        repo="org/trimmed-at",
        btih=btih,
        source="academic_torrents",
        source_url=f"  https://academictorrents.com/details/{btih}  ",
    )
    with Store(":memory:") as st:
        st.upsert_manifest(ev_pad, body_pad, torrent_verified=False)
        rows, total = st.catalog_list_models(
            origin="academic_torrents",
            trusted_external_pubkeys=frozenset({kp.pubkey_hex}),
        )
        assert total == 1 and rows[0]["repo"] == "org/trimmed-at"

        # Aggregate file size exceeding 2**62 (513 files of max JCS int 2**53-1) rejected before SQLite SUM overflow
        ev_big, body_big = _make_ext_event(
            kp,
            repo="org/too-big",
            btih="d" * 40,
            files=[
                {"path": f"shard-{i:04d}.safetensors", "size": (1 << 53) - 1, "role": "weights"}
                for i in range(513)
            ],
        )
        with pytest.raises(ValueError, match="64-bit SQLite limit"):
            st.upsert_manifest(ev_big, body_big, torrent_verified=False)

    # Round 2 #7: partial swarm_status badge has explicit external-tracker tooltip
    js_src = (
        Path(__file__).resolve().parents[1] / "src/shardbee/catalog/static/catalog.js"
    ).read_text(encoding="utf-8")
    assert 'status === "partial"' in js_src
    assert "Primary tracker reported 0; external trackers not scraped" in js_src
