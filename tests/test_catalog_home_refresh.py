"""MR-1 homepage refresh tests: BETA pill, NEW 72h, added sort, Latest Added, /earn, Tokyo palette."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee.catalog import og
from shardbee.catalog.demo import DEMO_BASE_TS, demo_keypair
from shardbee.catalog.indexer import VALID_MODEL_SORTS, CatalogConfig
from shardbee.catalog.latest import group_latest, variant_base
from shardbee.catalog.server import CATALOG_SECURITY_HEADERS, CatalogServer
from shardbee.constants import NEW_MODEL_WINDOW_S
from shardbee.manifest import build_refs_event
from tests.test_catalog_downloads import _build_custom_torrent_and_manifest
from tests.test_catalog_origin import _contrast_ratio
from tests.test_catalog_web import _make_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]
ASSETS_DIR = REPO_ROOT / "tests" / "fixtures" / "home_refresh"


def _css_block_tokens(css_fragment: str) -> dict[str, str]:
    tokens: dict[str, str] = {}
    for m in re.finditer(r"(--crt-[a-z0-9-]+)\s*:\s*([^;]+);", css_fragment):
        tokens[m.group(1)] = m.group(2).strip().lower()
    return tokens


def test_new_model_window_single_definition() -> None:
    assert NEW_MODEL_WINDOW_S == 72 * 3600 == 259_200
    defs: list[str] = []
    for path in sorted((REPO_ROOT / "src").rglob("*.py")):
        txt = path.read_text(encoding="utf-8")
        if re.search(r"^\s*NEW_MODEL_WINDOW_S\s*=", txt, re.MULTILINE):
            defs.append(str(path.relative_to(REPO_ROOT)))
    assert defs == ["src/shardbee/constants.py"]
    assert "added" in VALID_MODEL_SORTS


def test_latest_grouping_against_live_models_snapshot() -> None:
    raw = json.loads((ASSETS_DIR / "home-live-models.json").read_text(encoding="utf-8"))
    items: list[dict[str, Any]] = raw["items"] if isinstance(raw, dict) else raw

    # Distinct model families must remain distinct
    assert variant_base("mistralai/Ministral-3-14B-Instruct-2512") != variant_base(
        "mistralai/Ministral-3-14B-Reasoning-2512"
    )
    assert variant_base("mistralai/Ministral-3-8B-Instruct-2512-BF16") != variant_base(
        "mistralai/Ministral-3-14B-Instruct-2512"
    )
    assert variant_base("GGUF") == "GGUF"
    assert variant_base("org/GGUF") == "org/GGUF"

    # Sort newest first and group top 5
    by_added = sorted(items, key=lambda x: (-int(x["created_at"]), x["pubkey"], x["repo"]))
    grouped = group_latest(by_added[:60], limit=5)
    assert len(grouped) == 5

    # Row 1: SpectraMind stays separate
    assert grouped[0]["repo"] == "academictorrents/SpectraMind-Q---Qwen4-35B-A3B-GGUF-UD-IQ3_S"
    assert grouped[0]["variants"] == []

    # Row 2: 3 ZBA quants collapse into one row with 3 size chips
    zba = grouped[1]
    assert zba["group_base"] == "academictorrents/ZBA-Large-Zero-Boundary-Algebra---Qwen4-35B-A3B"
    assert len(zba["variants"]) == 3
    assert [v["label"] for v in zba["variants"]] == ["Q3_K_XL", "Q4_K_M", "Q5_K_M"]
    assert all(isinstance(v["total_bytes"], int) and v["total_bytes"] > 0 for v in zba["variants"])

    # Rows 3-5: NVIDIA, NemoChonk, Gemma
    assert grouped[2]["repo"] == "nvidia/NVIDIA-Nemotron-3.5-Decision-8B-NVFP4"
    assert grouped[3]["repo"] == "mistralai/NemoChonk-Nano-95B-A7B-Preview"
    assert grouped[4]["repo"] == "ego-ai/Gemma-4-31B-Persona-Voice-GGUF"

    # Different publishers with identical repo names must NEVER merge
    cross_pub = [
        {"pubkey": "a" * 64, "npub": "npub1aaa", "repo": "org/Model-7B-Q4_K_M", "total_bytes": 100},
        {"pubkey": "b" * 64, "npub": "npub1bbb", "repo": "org/Model-7B-Q5_K_M", "total_bytes": 200},
    ]
    g_cross = group_latest(cross_pub, limit=5)
    assert len(g_cross) == 2
    assert all(row["variants"] == [] for row in g_cross)

    # Variants appearing AFTER the 5th group in the scan are still collected
    tail_scan = [
        {"pubkey": "a" * 64, "npub": "npub1a", "repo": "org/Fam0-Q4_K_M", "total_bytes": 10},
        {"pubkey": "a" * 64, "npub": "npub1a", "repo": "org/Fam1", "total_bytes": 20},
        {"pubkey": "a" * 64, "npub": "npub1a", "repo": "org/Fam2", "total_bytes": 30},
        {"pubkey": "a" * 64, "npub": "npub1a", "repo": "org/Fam3", "total_bytes": 40},
        {"pubkey": "a" * 64, "npub": "npub1a", "repo": "org/Fam4", "total_bytes": 50},
        {"pubkey": "a" * 64, "npub": "npub1a", "repo": "org/Fam5", "total_bytes": 60},
        {"pubkey": "a" * 64, "npub": "npub1a", "repo": "org/Fam0-Q5_K_M", "total_bytes": 70},
    ]
    g_tail = group_latest(tail_scan, limit=5)
    assert len(g_tail) == 5
    assert [v["label"] for v in g_tail[0]["variants"]] == ["Q4_K_M", "Q5_K_M"]


def test_added_sort_new_badge_window_detail_cache_and_ssr_agreement() -> None:
    kp = demo_keypair("home-refresh-pub")
    base_t = DEMO_BASE_TS + 100_000
    clock_now = [float(base_t + 1_000)]

    # Model A: first revision at base_t (torrent-verified), re-published newer revision at base_t + 900 (unverified)
    ev_a1, _ = _make_manifest(kp, "org/Alpha-7B", seed="a1", created_at=base_t)
    ev_a2, _, _ = _build_custom_torrent_and_manifest(
        kp, repo="org/Alpha-7B", created_at=base_t + 900, inline=False
    )
    # Model B: single revision added at base_t + 500 (newer added_at than Alpha, older latest_created_at)
    ev_b, _ = _make_manifest(kp, "org/Beta-7B", seed="b1", created_at=base_t + 500)
    # Model C: future-dated (+300s within 600s skew) -> added_at must cap at clock_now
    ev_c, _ = _make_manifest(kp, "org/Future-7B", seed="c1", created_at=int(clock_now[0]) + 300)
    # ZBA 3-quant family at base_t + 600..602
    ev_z1, _ = _make_manifest(
        kp, "org/ZBA-Model-GGUF-UD-Q3_K_XL", seed="z1", created_at=base_t + 602
    )
    ev_z2, _ = _make_manifest(
        kp, "org/ZBA-Model-GGUF-UD-Q4_K_M", seed="z2", created_at=base_t + 601
    )
    ev_z3, _ = _make_manifest(
        kp, "org/ZBA-Model-GGUF-UD-Q5_K_M", seed="z3", created_at=base_t + 600
    )
    # Pin main on Alpha to ev_a2 so selected revision is the newer one
    refs_a = build_refs_event(
        kp, "org/Alpha-7B", {"main": json.loads(ev_a2.content)["revision"]}, created_at=base_t + 901
    )

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: clock_now[0],
            start_sync_loop=False,
        )
        try:
            ing = srv.indexer.ingest_events(
                [ev_a1, ev_a2, refs_a, ev_b, ev_c, ev_z1, ev_z2, ev_z3],
                now=int(clock_now[0]),
            )
            assert ing.accepted == 8

            # Mark Beta live in swarm_stats to verify default API sort stays live_first
            beta_btih = json.loads(ev_b.content)["torrents"][0]["btih"]
            srv.store.upsert_swarm_stats(
                btih=beta_btih,
                seeders=5,
                leechers=1,
                completed=10,
                checked_at=clock_now[0],
                trackers_ok=1,
                trackers_total=1,
                scrape_status="ok",
            )

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # 1. Default API sort stays live_first (Beta has live seeders -> first)
                res_default = await (await cli.get("/api/v1/models")).json()
                assert res_default["items"][0]["repo"] == "org/Beta-7B"
                assert res_default["server_time"] == int(clock_now[0])

                # 2. sort=added orders by MIN(created_at), so Alpha (first rev at base_t) does NOT jump!
                res_added = await (await cli.get("/api/v1/models?sort=added")).json()
                added_repos = [m["repo"] for m in res_added["items"]]
                assert added_repos[0] == "org/Future-7B"
                assert res_added["items"][0]["added_at"] == int(clock_now[0])
                assert res_added["items"][0]["is_new"] is True
                assert added_repos.index("org/Beta-7B") < added_repos.index("org/Alpha-7B")

                # 3. sort=newest keeps latest_created_at DESC (Alpha jumps ahead of Beta & ZBA)
                res_newest = await (await cli.get("/api/v1/models?sort=newest")).json()
                newest_repos = [m["repo"] for m in res_newest["items"]]
                assert newest_repos.index("org/Alpha-7B") < newest_repos.index("org/Beta-7B")

                # 4. Invalid sort still returns 400
                assert (await cli.get("/api/v1/models?sort=invalid_sort")).status == 400

                # 5. /api/v1/models/latest collapses 3 ZBA quants into 1 row with variants
                r_lat = await cli.get("/api/v1/models/latest")
                assert r_lat.status == 200
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_lat.headers.get(k) == v
                assert r_lat.headers.get("Cache-Control") == "public, max-age=30"
                lat = await r_lat.json()
                assert lat["server_time"] == int(clock_now[0])
                assert len(lat["items"]) == 4  # Future, ZBA (3->1), Beta, Alpha
                zba_row = lat["items"][1]
                assert zba_row["group_base"] == "org/ZBA-Model"
                assert [v["label"] for v in zba_row["variants"]] == ["Q3_K_XL", "Q4_K_M", "Q5_K_M"]

                # Limit bounds enforced on /api/v1/models/latest
                assert (await cli.get("/api/v1/models/latest?limit=0")).status == 400
                assert (await cli.get("/api/v1/models/latest?limit=13")).status == 400
                assert (await cli.get("/api/v1/models/latest?limit=abc")).status == 400
                lat2 = await (await cli.get("/api/v1/models/latest?limit=2")).json()
                assert len(lat2["items"]) == 2

                # 6. Stats include overview counts; /healthz stays lightweight (no overview fields)
                st = await (await cli.get("/api/v1/stats")).json()
                assert st["models"] == 6
                assert st["verified_models"] == 6
                assert st["selected_verified_models"] == 5
                assert st["live_models"] == 1
                assert st["total_bytes"] > 0
                assert st["total_files"] > 0
                assert st["known_size_models"] == 6
                assert st["scrape_enabled"] is True
                assert st["server_time"] == int(clock_now[0])
                assert (await (await cli.get("/api/v1/models?verified=true")).json())["total"] == 5
                hz = await (await cli.get("/healthz")).json()
                assert "selected_verified_models" not in hz["counts"]
                assert "live_models" not in hz["counts"]
                assert "total_bytes" not in hz["counts"]
                assert srv.store.catalog_stats_counts()["models"] == 6
                assert srv.store.catalog_stats_counts()["verified_models"] == 6

                # 7. Exact 72h NEW window boundary + detail cache recomputation on cache hit!
                # Alpha's earliest revision is base_t (even though ev_a2 was at base_t + 900)
                clock_now[0] = float(base_t + NEW_MODEL_WINDOW_S - 1)
                det_before = await (await cli.get(f"/api/v1/models/{kp.npub}/org/Alpha-7B")).json()
                assert det_before["added_at"] == base_t
                assert det_before["is_new"] is True
                assert det_before["server_time"] == base_t + NEW_MODEL_WINDOW_S - 1
                assert (kp.pubkey_hex, "org/Alpha-7B", "") in srv.indexer._model_detail_cache

                # SSR shows [NEW] while inside window and matches API Latest Added items
                home_html_new = await (await cli.get("/")).text()
                assert "[NEW]" in home_html_new
                assert "0 with checked torrents" not in home_html_new
                assert "org/ZBA-Model" in home_html_new
                assert "Q3_K_XL" in home_html_new
                assert 'data-metric-slot="downloads"' in home_html_new
                det_html_new = await (await cli.get(f"/models/{kp.npub}/org/Alpha-7B")).text()
                assert "[NEW]" in det_html_new

                # Advance clock by 1 second -> exactly NEW_MODEL_WINDOW_S -> detail cache MUST flip to False!
                clock_now[0] = float(base_t + NEW_MODEL_WINDOW_S)
                det_at_edge = await (await cli.get(f"/api/v1/models/{kp.npub}/org/Alpha-7B")).json()
                assert det_at_edge["added_at"] == base_t
                assert det_at_edge["is_new"] is False
                assert det_at_edge["server_time"] == base_t + NEW_MODEL_WINDOW_S

                # List item for Alpha also flips to False, while Beta (+500s) is still True
                list_at_edge = await (await cli.get("/api/v1/models?sort=added")).json()
                by_repo = {m["repo"]: m for m in list_at_edge["items"]}
                assert by_repo["org/Alpha-7B"]["is_new"] is False
                assert by_repo["org/Beta-7B"]["is_new"] is True

                # Detail SSR drops [NEW] once expired
                det_html_old = await (await cli.get(f"/models/{kp.npub}/org/Alpha-7B")).text()
                assert "[NEW]" not in det_html_old

                # /models SSR uses sort="added" (Future-7B first, Alpha-7B last)
                models_html = await (await cli.get("/models")).text()
                assert models_html.index("org/Future-7B") < models_html.index("org/Alpha-7B")
        finally:
            srv.close()

    asyncio.run(_run())


def test_beta_pill_earn_route_interop_quickstart_sitemap_and_copy_rules() -> None:
    disallowed_terms = (
        "k" + "yc",
        "un" + "audited",
        "open" + "ai",
        "open " + "ai",
    )

    async def _run() -> None:
        # Demo mode: BETA pill on all routes + 404, /api/v1/models/latest works, no beta in <title>/og
        srv_demo = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                lat_demo = await (await cli.get("/api/v1/models/latest")).json()
                assert len(lat_demo["items"]) == 5
                assert "server_time" in lat_demo

                # /earn permanently redirects to /bounties#how-to-earn
                r_earn = await cli.get("/earn", allow_redirects=False)
                assert r_earn.status == 301
                assert r_earn.headers.get("Location") == "/bounties#how-to-earn"

                first_m = lat_demo["items"][0]
                for path, expected_status in (
                    ("/", 200),
                    ("/models", 200),
                    (f"/models/{first_m['npub']}/{first_m['repo']}", 200),
                    ("/bounties", 200),
                    ("/publish", 200),
                    ("/interop", 200),
                    ("/does-not-exist-404", 404),
                ):
                    resp = await cli.get(path)
                    assert resp.status == expected_status, path
                    body = await resp.text()
                    # BETA pill inside .brand
                    brand_m = re.search(
                        r'<a href="/" class="brand"[^>]*>(.*?)</a>', body, re.DOTALL
                    )
                    assert brand_m is not None, path
                    assert '<span class="beta-pill">BETA</span>' in brand_m.group(1), path
                    # No "beta" in <title> or og/twitter meta tags
                    title_m = re.search(r"<title>(.*?)</title>", body, re.DOTALL | re.IGNORECASE)
                    assert title_m is not None and "beta" not in title_m.group(1).lower(), path
                    for meta_m in re.finditer(
                        r'<meta\s+(?:property|name)="(?:og:|twitter:|description)[^"]*"\s+content="([^"]*)"',
                        body,
                        re.IGNORECASE,
                    ):
                        assert "beta" not in meta_m.group(1).lower(), (path, meta_m.group(0))
                    # Theme color updated to Tokyo bg
                    assert '<meta name="theme-color" content="#1a1b26">' in body
                    # Single bounties page + /publish in nav/footer; no legacy /earn or /#how-to-earn
                    assert 'href="/publish"' in body
                    assert 'href="/bounties"' in body
                    assert 'href="/earn"' not in body
                    assert 'href="/#how-to-earn"' not in body
                    # No forbidden copy terms
                    low = body.lower()
                    for term in disallowed_terms:
                        assert term not in low, (path, term)

                # /bounties canonical, OG tags, and noscript walkthrough
                bounties_html = await (await cli.get("/bounties")).text()
                assert (
                    '<link rel="canonical" href="https://shardbee.com/bounties">' in bounties_html
                )
                assert (
                    '<meta property="og:url" content="https://shardbee.com/bounties">'
                    in bounties_html
                )
                assert 'id="how-to-earn"' in bounties_html
                assert (
                    "<ol>" in bounties_html
                    and "bounty enroll" in bounties_html
                    and "bounty claim" in bounties_html
                )

                # Home noscript does not duplicate "with checked torrents"
                home_demo = await (await cli.get("/")).text()
                assert home_demo.count("with checked torrents") == 1

                # /interop contains #quickstart noscript commands and pull/earn examples
                interop_html = await (await cli.get("/interop")).text()
                assert 'id="quickstart"' in interop_html
                assert "Developer Quickstart" in interop_html
                assert "doctor --offline" in interop_html
                assert "pull --hf-cache" in interop_html
                assert "bounty enroll" in interop_html
        finally:
            srv_demo.close()

        # Live mode: /sitemap.xml includes /earn; 0 verified omits "0 torrent-verified"
        kp = demo_keypair("sitemap-earn-pub")
        ev, _, _ = _build_custom_torrent_and_manifest(
            kp, repo="org/sitemap-model", created_at=DEMO_BASE_TS + 10, inline=False
        )
        srv_live = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            start_sync_loop=False,
        )
        try:
            assert srv_live.indexer.ingest_events([ev], now=DEMO_BASE_TS + 20).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv_live.build_app())) as cli:
                sm = await cli.get("/sitemap.xml")
                assert sm.status == 200
                sm_txt = await sm.text()
                assert "<loc>https://shardbee.com/publish</loc>" in sm_txt
                assert "<loc>https://shardbee.com/earn</loc>" not in sm_txt
                home_unver = await (await cli.get("/")).text()
                assert "0 with checked torrents" not in home_unver
        finally:
            srv_live.close()

    asyncio.run(_run())


def test_tokyo_palette_light_mirror_native_decoupled_and_manifest() -> None:
    static_dir = REPO_ROOT / "src" / "shardbee" / "catalog" / "static"
    css = (static_dir / "catalog.css").read_text(encoding="utf-8")
    js = (static_dir / "catalog.js").read_text(encoding="utf-8")
    manifest = json.loads((static_dir / "site.webmanifest").read_text(encoding="utf-8"))

    assert manifest["background_color"] == "#1a1b26"
    assert manifest["theme_color"] == "#1a1b26"

    # Extract main :root block and @media (prefers-color-scheme: light) block
    root_m = re.search(r":root\s*\{(.*?)\n\}", css, re.DOTALL)
    light_m = re.search(
        r'@media\s*\(prefers-color-scheme:\s*light\)\s*\{\s*:root:not\(\[data-theme="dark"\]\)\s*\{(.*?)\n\s*\}\s*\}',
        css,
        re.DOTALL,
    )
    assert root_m is not None and light_m is not None
    dark_tokens = _css_block_tokens(root_m.group(1))
    light_tokens = _css_block_tokens(light_m.group(1))

    expected_dark_hex = {
        "--crt-bg": "#1a1b26",
        "--crt-bg-elev": "#1f2335",
        "--crt-surface": "#24283b",
        "--crt-surface-2": "#292e42",
        "--crt-surface-hover": "#2f3549",
        "--crt-green": "#73daca",
        "--crt-green-hi": "#9eeadf",
        "--crt-green-dim": "#2f7d73",
        "--crt-btn-ink": "#16161e",
        "--crt-amber": "#e0af68",
        "--crt-amber-hi": "#ecc48d",
        "--crt-amber-dim": "#9a7440",
        "--crt-ink": "#c0caf5",
        "--crt-ink-2": "#a9b1d6",
        "--crt-ink-muted": "#959dc7",
        "--crt-link": "#7aa2f7",
    }
    expected_light_hex = {
        "--crt-bg": "#e1e2e7",
        "--crt-bg-elev": "#ebecf0",
        "--crt-surface": "#f3f4f7",
        "--crt-surface-2": "#e7e8ee",
        "--crt-surface-hover": "#d9dbe4",
        "--crt-green": "#0b625a",
        "--crt-green-hi": "#084f49",
        "--crt-green-dim": "#4f9a90",
        "--crt-btn-ink": "#ffffff",
        "--crt-amber": "#744e0e",
        "--crt-amber-hi": "#613f08",
        "--crt-amber-dim": "#a07c45",
        "--crt-ink": "#262a44",
        "--crt-ink-2": "#3b4261",
        "--crt-ink-muted": "#4f5880",
        "--crt-link": "#2b52ad",
        "--crt-red": "#b3243c",
    }
    for tok, val in expected_dark_hex.items():
        assert dark_tokens.get(tok) == val, f"dark {tok}: {dark_tokens.get(tok)}"
    for tok, val in expected_light_hex.items():
        assert light_tokens.get(tok) == val, f"light {tok}: {light_tokens.get(tok)}"

    # --crt-link must pass WCAG AA (>= 4.5:1) on all 5 Tokyo surfaces
    surfaces = [
        dark_tokens["--crt-bg"],
        dark_tokens["--crt-bg-elev"],
        dark_tokens["--crt-surface"],
        dark_tokens["--crt-surface-2"],
        dark_tokens["--crt-surface-hover"],
    ]
    for s in surfaces:
        assert _contrast_ratio(dark_tokens["--crt-link"], s) >= 4.5

    # .badge-origin-native pinned to emerald tokens (never var(--crt-green*))
    assert dark_tokens.get("--crt-o-native-ink") == "#7ddba6"
    assert dark_tokens.get("--crt-o-native-seal") == "#58c98a"
    native_m = re.search(r"\.badge-origin-native\s*\{([^}]*)\}", css, re.DOTALL)
    native_seal_m = re.search(r"\.badge-origin-native\s+\.badge-seal\s*\{([^}]*)\}", css, re.DOTALL)
    assert native_m is not None and native_seal_m is not None
    assert "var(--crt-green" not in native_m.group(1)
    assert "var(--crt-o-native-ink)" in native_m.group(1)
    assert "var(--crt-green" not in native_seal_m.group(1)
    assert "var(--crt-o-native-seal)" in native_seal_m.group(1)

    # .badge-new uses no --crt-green, Share Tech Mono, >= 12px
    new_m = re.search(r"\.badge-new\s*\{([^}]*)\}", css, re.DOTALL)
    assert new_m is not None
    assert "--crt-green" not in new_m.group(1)
    assert "var(--crt-display)" in new_m.group(1)
    fs_new = re.search(r"font-size:\s*(\d+)px", new_m.group(1))
    assert fs_new is not None and int(fs_new.group(1)) >= 12

    # .beta-pill uses amber tokens, Share Tech Mono, >= 12px
    beta_m = re.search(r"\.beta-pill\s*\{([^}]*)\}", css, re.DOTALL)
    assert beta_m is not None
    assert "--crt-amber-line" in beta_m.group(1)
    assert "--crt-amber-glow" in beta_m.group(1)
    assert "--crt-amber-hi" in beta_m.group(1)
    assert "var(--crt-display)" in beta_m.group(1)
    fs_beta = re.search(r"font-size:\s*(\d+)px", beta_m.group(1))
    assert fs_beta is not None and int(fs_beta.group(1)) >= 12

    # No mock hacks, leftover warm-charcoal hexes, or dead CSS rules
    assert "body::after" not in css
    assert "a:not(.btn)" not in css
    assert ".hero-term::after" in css
    assert "#141a17" not in css
    assert "#101613" not in css
    assert ".crt-cursor" not in css
    assert ".compat-strip" not in css
    assert ".inline-code" not in css
    assert re.search(
        r"\.model-card-title::after\s*\{[^}]*inset:\s*0;",
        css,
        re.DOTALL,
    )
    assert re.search(
        r"\.model-card\s*\{[^}]*position:\s*relative;",
        css,
        re.DOTALL,
    )
    for m_rule in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
        sel, body = m_rule.group(1), m_rule.group(2)
        if ".badges-row" in sel:
            assert "z-index" not in body, f".badges-row must not set z-index: {sel}"
    assert re.search(r"\.interop-term-wrap\s*\{[^}]*margin:\s*18px 0 28px;", css, re.DOTALL)
    assert re.search(r"\.hero\s+\.hero-actions\s*\{[^}]*justify-content:\s*center;", css, re.DOTALL)
    assert re.search(
        r"@media\s*\(max-width:\s*1180px\)\s*\{.*?\.nav-links\s*\{[^}]*grid-row:\s*2;.*?\.topbar-right\s*\{[^}]*grid-column:\s*2;[^}]*grid-row:\s*1;",
        css,
        re.DOTALL,
    )
    assert re.search(r"\.noscript-card\s*\{[^}]*overflow-wrap:\s*anywhere;", css, re.DOTALL)
    assert re.search(
        r"\.noscript-card\s+pre\s*\{[^}]*white-space:\s*pre-wrap;[^}]*overflow-wrap:\s*anywhere;",
        css,
        re.DOTALL,
    )

    # Tokyo OG social card palette & LAYOUT_VERSION=2 with pinned Native emerald
    assert og.LAYOUT_VERSION == 2
    assert og.BG == (26, 27, 38)
    assert og.BADGE["native"][:2] == ((125, 219, 166), (88, 201, 138))

    # JS copy & sort checks
    assert 'sort: "added"' in js
    assert '"Latest added"' in js
    assert '"Recently updated"' in js
    assert 'data-metric-slot": "downloads"' in js
    assert "<form" not in js.lower()
    low_js = js.lower()
    for term in ("k" + "yc", "un" + "audited", "open" + "ai", "open " + "ai"):
        assert term not in low_js, f"forbidden copy {term!r} in catalog.js"


def test_catalog_js_spa_home_models_url_params_and_legacy_redirects() -> None:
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

function runScenario(initialUrl, fetchMap) {
  const urlObj = new URL(initialUrl, "https://shardbee.example");
  const historyCalls = [];
  const fetched = [];
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode: "live", route: "home" };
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
      const data = typeof fetchMap === "function" ? await fetchMap(path) : fetchMap[path];
      if (!data) return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      return { ok: true, status: 200, json: async () => data };
    },
  };
  const winListeners = {};
  const scrollCalls = [];
  sandbox.window = {
    location: loc,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: {
      pushState(_s, _t, u) { historyCalls.push(["push", u]); setUrl(u); },
      replaceState(_s, _t, u) { historyCalls.push(["replace", u]); setUrl(u); },
    },
    matchMedia: () => ({ matches: false }),
    scrollTo(x, y) { scrollCalls.push([x, y]); },
    addEventListener(ev, fn) { (winListeners[ev] = winListeners[ev] || []).push(fn); },
  };
  vm.runInNewContext(code, sandbox);
  const popstate = (u) => {
    setUrl(u);
    for (const fn of (winListeners.popstate || [])) fn();
  };
  return new Promise((resolve) => setTimeout(() => resolve({ mainEl, loc, historyCalls, fetched, navLinks, popstate, scrollCalls, doc: sandbox.document }), 40));
}

(async () => {
  const nowTs = 1797620000;
  const zbaVariants = [1, 2, 3, 4, 5, 6].map((i) => ({
    repo: "academictorrents/ZBA-GGUF-Q" + i + "_K_M",
    npub: "npub1pub",
    label: "Q" + i + "_K_M",
    total_bytes: i * 1024 * 1024 * 1024,
  }));
  const sampleModel = {
    pubkey: "a".repeat(64),
    npub: "npub1pub",
    repo: "academictorrents/ZBA-GGUF-Q1_K_M",
    group_base: "academictorrents/ZBA",
    variants: zbaVariants,
    revision: "1".repeat(40),
    origin: "academic_torrents",
    origin_label: "From Academic Torrents",
    verified: true,
    verification_label: "Torrent checked",
    pull_supported: true,
    license: "Apache-2.0",
    file_count: 1,
    total_bytes: 1024 * 1024 * 1024,
    swarm_status: "live",
    seeders: 2,
    added_at: nowTs - 7200,
    created_at: nowTs - 7200,
    is_new: true,
    featured: false,
  };

  // 1. Homepage: 4 stat tiles with downloads slot, 4 chips + "+2", no <form>, Enter search -> /models?q=Qwen
  const home = await runScenario("/", (p) => {
    if (p === "/api/v1/stats") return {
      models: 46, verified_models: 31, selected_verified_models: 0, manifests: 1, live_models: 41,
      total_bytes: 4095090525981, total_files: 1270, scrape_enabled: true,
      bounties: 0, open_bounties: 0, default_relays: ["wss://r1", "wss://r2", "wss://r3", "wss://r4"],
    };
    if (p.startsWith("/api/v1/models/latest")) return { items: [sampleModel], server_time: nowTs };
    if (p.startsWith("/api/v1/models?featured=true")) return { items: [], server_time: nowTs };
    if (p.startsWith("/api/v1/models?sort=live_first")) return { items: [sampleModel], server_time: nowTs };
    if (p.startsWith("/api/v1/models?")) return { items: [sampleModel], total: 1, server_time: nowTs, facets: { licenses: ["Apache-2.0"] } };
    return null;
  });
  assert.strictEqual(findAll(home.mainEl, (n) => n.tagName === "FORM").length, 0);
  assert.strictEqual(findAll(home.mainEl, (n) => n.attrs && n.attrs["data-metric-slot"] === "downloads").length, 1);
  const kpiSubs = findAll(home.mainEl, (n) => (n.className || "").includes("kpi-sub")).map((n) => n.textContent);
  assert.strictEqual(kpiSubs[0], "1 revision");
  assert(!kpiSubs.some((t) => t.includes("0 with checked torrents")));
  assert.strictEqual(home.fetched.some((p) => p.startsWith("/api/v1/bounties")), false);
  // Featured fallback triggered when featured=true was empty
  assert.strictEqual(home.fetched.includes("/api/v1/models?sort=live_first&limit=6"), true);
  // 4 chips + "+2" overflow link to /models?q=academictorrents%2FZBA
  const chips = findAll(home.mainEl, (n) => (n.className || "").includes("latest-chip"));
  assert.strictEqual(chips.length, 5);
  assert.strictEqual(chips[4].textContent, "+2");
  assert.strictEqual(chips[4].attrs.href, "/models?q=academictorrents%2FZBA");
  // Hero search Enter navigates to /models?q=Qwen
  const searchInput = findAll(home.mainEl, (n) => n.className === "hero-search-input")[0];
  assert(searchInput);
  searchInput.value = "Qwen";
  searchInput.dispatch("keydown", { key: "Enter", preventDefault() {} });
  await new Promise((r) => setTimeout(r, 30));
  assert.strictEqual(home.loc.pathname, "/models");
  assert.strictEqual(home.loc.search, "?q=Qwen");
  assert(home.fetched.some((p) => p.includes("/api/v1/models?") && p.includes("q=Qwen") && p.includes("sort=added")));

  // 1b. When tile 2 falls back to Torrent-verified, tile 1 omits the duplicate verified count
  const homeFb = await runScenario("/", (p) => {
    if (p === "/api/v1/stats") return {
      models: 46, verified_models: 31, selected_verified_models: 31, manifests: 48, live_models: 0,
      total_bytes: 1000, total_files: 10, scrape_enabled: true, bounties: 0, open_bounties: 0,
    };
    if (p.startsWith("/api/v1/models/latest")) return { items: [sampleModel], server_time: nowTs };
    if (p.startsWith("/api/v1/models?")) return { items: [sampleModel], server_time: nowTs };
    return null;
  });
  const fbLabels = findAll(homeFb.mainEl, (n) => (n.className || "").includes("kpi-label")).map((n) => n.textContent);
  const fbSubs = findAll(homeFb.mainEl, (n) => (n.className || "").includes("kpi-sub")).map((n) => n.textContent);
  assert.strictEqual(fbLabels[1], "Torrents checked");
  assert.strictEqual(fbSubs[0], "48 revisions");
  assert(!fbSubs[0].includes("with checked torrents"));

  // 2. Models page URL params: whitelisted q, origin, sort, live=true; unknown values ignored; uncheck live omits param
  const models = await runScenario("/models?q=Mistral&origin=huggingface&sort=size_asc&live=true&evil=1", (p) => {
    if (p.startsWith("/api/v1/models?")) return { items: [sampleModel], total: 1, server_time: nowTs, facets: { licenses: [] } };
    return null;
  });
  const firstModelsCall = models.fetched.find((p) => p.startsWith("/api/v1/models?"));
  assert(firstModelsCall.includes("q=Mistral"));
  assert(firstModelsCall.includes("origin=huggingface"));
  assert(firstModelsCall.includes("sort=size_asc"));
  assert(firstModelsCall.includes("live=true"));
  const liveChk = findAll(models.mainEl, (n) => n.tagName === "INPUT" && n.attrs && n.attrs.type === "checkbox")[0];
  assert.strictEqual(liveChk.checked, true);
  liveChk.checked = false;
  liveChk.dispatch("change");
  await new Promise((r) => setTimeout(r, 30));
  const afterUncheck = models.fetched[models.fetched.length - 1];
  assert(!afterUncheck.includes("live="), "unchecked live must omit param, got: " + afterUncheck);
  assert(!models.loc.search.includes("live="));

  // Unknown sort/origin ignored -> falls back to sort=added
  const badParams = await runScenario("/models?sort=bogus&origin=bogus&live=false", (p) => {
    if (p.startsWith("/api/v1/models?")) return { items: [], total: 0, server_time: nowTs, facets: { licenses: [] } };
    return null;
  });
  assert(badParams.fetched[0].includes("sort=added"));
  assert(!badParams.fetched[0].includes("origin="));
  assert(!badParams.fetched[0].includes("live="));

  // 2b. Back to /models preserves offset, license, verified, and bounty filters; hero search resets them
  const backModels = await runScenario("/models", (p) => {
    if (p === "/api/v1/stats") return { models: 40, verified_models: 10, selected_verified_models: 10, manifests: 40, live_models: 5, total_bytes: 1000, total_files: 2, scrape_enabled: true, bounties: 0, open_bounties: 0 };
    if (p.startsWith("/api/v1/models/latest")) return { items: [sampleModel], server_time: nowTs };
    if (p.startsWith("/api/v1/models/npub1pub/")) return Object.assign({ available_revisions: [], snippets: {} }, sampleModel);
    if (p.startsWith("/api/v1/models?")) return { items: [sampleModel], total: 40, server_time: nowTs, facets: { licenses: ["Apache-2.0"] } };
    return null;
  });
  const sels = findAll(backModels.mainEl, (n) => n.tagName === "SELECT");
  const licSel = sels.find((s) => s.attrs["aria-label"] === "License");
  const verSel = sels.find((s) => s.attrs["aria-label"] === "Verification");
  const chks = findAll(backModels.mainEl, (n) => n.tagName === "INPUT" && n.attrs && n.attrs.type === "checkbox");
  licSel.value = "Apache-2.0"; licSel.dispatch("change");
  verSel.value = "true"; verSel.dispatch("change");
  chks[1].checked = true; chks[1].dispatch("change");
  await new Promise((r) => setTimeout(r, 25));
  const nextBtn = findAll(backModels.mainEl, (n) => n.tagName === "BUTTON" && n.textContent === "Next →")[0];
  nextBtn.dispatch("click");
  await new Promise((r) => setTimeout(r, 25));
  const cardLink = findAll(backModels.mainEl, (n) => n.tagName === "A" && n.attrs.href && n.attrs.href.startsWith("/models/npub1pub/"))[0];
  cardLink.dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 25));
  assert(backModels.loc.pathname.startsWith("/models/npub1pub/"));
  backModels.popstate("/models");
  await new Promise((r) => setTimeout(r, 25));
  const afterBack = backModels.fetched[backModels.fetched.length - 1];
  assert(afterBack.includes("offset=24") && afterBack.includes("license=Apache-2.0") && afterBack.includes("verified=true") && afterBack.includes("has_bounty=true"), "Back lost filters: " + afterBack);
  // Explicit link click to bare /models (via Home -> Browse All Models) resets filters & offset
  backModels.navLinks[0].dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 30));
  const browseAll = findAll(backModels.mainEl, (n) => n.tagName === "A" && n.attrs.href === "/models")[0];
  browseAll.dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 25));
  const afterBrowse = backModels.fetched[backModels.fetched.length - 1];
  assert(afterBrowse.includes("offset=0") && !afterBrowse.includes("license=") && !afterBrowse.includes("verified=") && !afterBrowse.includes("has_bounty="), "Browse All kept stale filters: " + afterBrowse);
  // Clicking header Models while already on filtered /models resets too
  const verSel2 = findAll(backModels.mainEl, (n) => n.tagName === "SELECT").find((s) => s.attrs["aria-label"] === "Verification");
  verSel2.value = "true"; verSel2.dispatch("change");
  await new Promise((r) => setTimeout(r, 25));
  backModels.navLinks[1].dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 25));
  const afterHeaderModels = backModels.fetched[backModels.fetched.length - 1];
  assert(afterHeaderModels.includes("offset=0") && !afterHeaderModels.includes("verified="), "Header Models kept stale filters: " + afterHeaderModels);
  backModels.navLinks[0].dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 30));
  const hs = findAll(backModels.mainEl, (n) => n.className === "hero-search-input")[0];
  hs.value = "Qwen"; hs.dispatch("keydown", { key: "Enter", preventDefault() {} });
  await new Promise((r) => setTimeout(r, 25));
  const afterHero = backModels.fetched[backModels.fetched.length - 1];
  assert(afterHero.includes("q=Qwen") && afterHero.includes("offset=0") && !afterHero.includes("license=") && !afterHero.includes("verified=") && !afterHero.includes("has_bounty="), "Hero search kept stale filters: " + afterHero);

  // 3. Clicking Bounties renders one how-to-earn; slow home fetch cannot overwrite Bounties;
  //    /#how-to-earn and /earn redirect with replaceState to /bounties#how-to-earn
  let releaseLatest;
  const slowHome = await runScenario("/", (p) => {
    if (p === "/api/v1/stats") return { models: 1, verified_models: 0, selected_verified_models: 0, manifests: 1, live_models: 0, total_bytes: 100, total_files: 1, scrape_enabled: true, bounties: 0, open_bounties: 0 };
    if (p.startsWith("/api/v1/models/latest")) return new Promise((res) => { releaseLatest = () => res({ items: [sampleModel], server_time: nowTs }); });
    if (p.startsWith("/api/v1/models?")) return { items: [sampleModel], server_time: nowTs };
    if (p.startsWith("/api/v1/bounties?")) return { items: [], total: 0, totals_by_asset: {} };
    return null;
  });
  slowHome.navLinks.find((a) => a.dataset.route === "bounties").dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(findAll(slowHome.mainEl, (n) => n.id === "how-to-earn").length, 1);
  releaseLatest();
  await new Promise((r) => setTimeout(r, 25));
  assert.strictEqual(findAll(slowHome.mainEl, (n) => n.id === "how-to-earn").length, 1);

  const bountiesMock = (p) => {
    if (p === "/api/v1/stats") return { models: 1, bounties: 0, open_bounties: 0 };
    if (p.startsWith("/api/v1/bounties?")) return { items: [], total: 0, totals_by_asset: {} };
    return null;
  };
  const earnRedir = await runScenario("/#how-to-earn", bountiesMock);
  assert.strictEqual(earnRedir.loc.pathname, "/bounties");
  assert.strictEqual(earnRedir.loc.hash, "#how-to-earn");
  assert(earnRedir.historyCalls.some(([op, u]) => op === "replace" && u === "/bounties#how-to-earn"));
  assert.strictEqual(findAll(earnRedir.mainEl, (n) => n.id === "how-to-earn").length, 1);

  const earnPathRedir = await runScenario("/earn", bountiesMock);
  assert.strictEqual(earnPathRedir.loc.pathname, "/bounties");
  assert.strictEqual(earnPathRedir.loc.hash, "#how-to-earn");
  assert(earnPathRedir.historyCalls.some(([op, u]) => op === "replace" && u === "/bounties#how-to-earn"));
  assert.strictEqual(earnPathRedir.fetched.filter((p) => p.startsWith("/api/v1/bounties")).length, 1);
  const earnTarget = findAll(earnPathRedir.mainEl, (n) => n.id === "how-to-earn")[0];
  assert(earnTarget && earnTarget._scrolled >= 1, "expected #how-to-earn to be scrolled into view");
  assert.strictEqual(earnPathRedir.scrollCalls.length, 0);

  // 3b. Pending model-detail fetch cannot overwrite /publish after navigating away
  let releaseModelDetail;
  const pubRace = await runScenario("/models/npub1pub/academictorrents/ZBA-GGUF-Q1_K_M", (p) => {
    if (p.startsWith("/api/v1/models/npub1pub/")) {
      return new Promise((res) => {
        releaseModelDetail = () => res(Object.assign({ available_revisions: [], snippets: {} }, sampleModel));
      });
    }
    return null;
  });
  pubRace.navLinks.find((a) => a.dataset.route === "publish").dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 15));
  releaseModelDetail();
  await new Promise((r) => setTimeout(r, 25));
  assert(findAll(pubRace.mainEl, (n) => n.tagName === "H1" && n.textContent.includes("Publish")).length === 1);

  // 4. Legacy /#quickstart redirects with replaceState to /interop#quickstart
  const qsRedir = await runScenario("/#quickstart", (p) => {
    if (p.startsWith("/api/v1/models")) return { items: [sampleModel], server_time: nowTs };
    if (p.startsWith("/api/v1/bounties")) return { items: [] };
    return null;
  });
  assert.strictEqual(qsRedir.loc.pathname, "/interop");
  assert.strictEqual(qsRedir.loc.hash, "#quickstart");
  assert(qsRedir.historyCalls.some(([op, u]) => op === "replace" && u === "/interop#quickstart"));
  assert.strictEqual(findAll(qsRedir.mainEl, (n) => n.id === "quickstart").length, 1);
  assert.strictEqual(findAll(qsRedir.mainEl, (n) => n.className === "hero-term").length, 1);

  // 5. Homepage skeletons mount synchronously before any fetch resolves; search input preserved;
  //    a single failed section shows inline Retry while other sections hydrate cleanly
  let resStats, resLatest, resFeat;
  let latestAttempts = 0;
  const skelHome = await runScenario("/", (p) => {
    if (p === "/api/v1/stats") return new Promise((res) => { resStats = res; });
    if (p.startsWith("/api/v1/models/latest")) {
      latestAttempts += 1;
      if (latestAttempts === 1) return new Promise((res) => { resLatest = res; });
      return { items: [sampleModel], server_time: nowTs };
    }
    if (p.startsWith("/api/v1/models?featured=true")) return new Promise((res) => { resFeat = res; });
    return null;
  });
  // Before ANY fetch resolves: real hero, skeletons, aria-busy, and static sections are mounted
  assert.strictEqual(skelHome.scrollCalls.length, 1);
  const scrollsBeforeSettle = skelHome.scrollCalls.length;
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-cell")).length, 4);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-row")).length, 5);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-card")).length, 6);
  // Skeletons must NEVER reuse positional test classes or data-metric-slot
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("kpi-label")).length, 0);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("kpi-sub")).length, 0);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("latest-chip")).length, 0);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => n.attrs && n.attrs["data-metric-slot"]).length, 0);
  // Regions are aria-busy="true" and skeleton nodes are aria-hidden="true"
  assert(findAll(skelHome.mainEl, (n) => n.attrs && n.attrs["aria-busy"] === "true").length >= 3);
  assert(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-row") && n.attrs && n.attrs["aria-hidden"] === "true").length === 5);
  // Static pillars & 3 teasers (including Publish) render immediately; no permanent empty bounties panel
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("pillar-card")).length, 3);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("teaser-card")).length, 3);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => n.tagName === "A" && n.attrs && n.attrs.href === "/publish").length, 1);
  const liveStatus = findAll(skelHome.mainEl, (n) => (n.className || "").includes("sr-only"))[0];
  assert(liveStatus && liveStatus.textContent.includes("Loading"));
  // Type into the mounted hero search input BEFORE stats resolves
  const skelSearch = findAll(skelHome.mainEl, (n) => n.className === "hero-search-input")[0];
  assert(skelSearch);
  skelSearch.value = "DeepSeek";

  // Settle stats + featured cleanly while latest fails (404 via null)
  resStats({
    models: 46, verified_models: 31, selected_verified_models: 31, manifests: 48, live_models: 41,
    total_bytes: 4095090525981, total_files: 1270, scrape_enabled: true,
    bounties: 0, open_bounties: 0, default_relays: ["wss://r1", "wss://r2", "wss://r3", "wss://r4"],
  });
  resFeat({ items: [sampleModel], server_time: nowTs });
  resLatest(null);
  await new Promise((r) => setTimeout(r, 25));

  // Search input preserved user text and updated placeholder with count
  assert.strictEqual(skelSearch.value, "DeepSeek");
  assert(skelSearch.attrs.placeholder.includes("46 models"));
  // Stats and Featured hydrated; Latest shows inline error + Retry button
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-cell")).length, 0);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-card")).length, 0);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-row")).length, 0);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => n.attrs && n.attrs["data-metric-slot"] === "downloads").length, 1);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("model-card-title")).length, 1);
  const retryBtn = findAll(skelHome.mainEl, (n) => n.tagName === "BUTTON" && n.textContent === "Retry")[0];
  assert(retryBtn, "expected Retry button on failed latest section");
  assert.strictEqual(liveStatus.textContent, "");

  // Clicking Retry reloads latest and hydrates the real row; scroll is never reset after delayed sections resolve
  retryBtn.dispatch("click", { preventDefault() {} });
  await new Promise((r) => setTimeout(r, 25));
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("skel-error")).length, 0);
  assert.strictEqual(findAll(skelHome.mainEl, (n) => (n.className || "").includes("latest-name")).length, 1);
  assert.strictEqual(skelHome.scrollCalls.length, scrollsBeforeSettle);

  // Featured card structure: stretched title link with org / name, slash-less repo safe, no Download → in card
  const slashlessModel = Object.assign({}, sampleModel, { repo: "standalone-model", group_base: null, variants: [] });
  const cardsCheck = await runScenario("/models", (p) => {
    if (p.startsWith("/api/v1/models?")) {
      return { items: [sampleModel, slashlessModel], total: 2, server_time: nowTs, facets: { licenses: [] } };
    }
    return null;
  });
  const modelCards = findAll(cardsCheck.mainEl, (n) => (n.className || "").split(/\s+/).includes("model-card"));
  assert.strictEqual(modelCards.length, 2);
  const titleLinks0 = findAll(modelCards[0], (n) => n.tagName === "A" && (n.className || "").includes("model-card-title"));
  assert.strictEqual(titleLinks0.length, 1);
  assert.strictEqual(findAll(titleLinks0[0], (n) => n.className === "model-card-org")[0].textContent, "academictorrents");
  assert.strictEqual(findAll(titleLinks0[0], (n) => n.className === "sr-only")[0].textContent, " / ");
  assert.strictEqual(findAll(titleLinks0[0], (n) => n.className === "model-card-name")[0].textContent, "ZBA-GGUF-Q1_K_M");
  assert.strictEqual(findAll(modelCards[0], (n) => n.textContent === "Download →").length, 0);
  // M6: card title exposes verification explanation via title and aria-describedby sr-only span
  const descId0 = titleLinks0[0].attrs["aria-describedby"];
  assert(descId0 && titleLinks0[0].attrs.title.includes("signed release information"));
  assert.strictEqual(findAll(modelCards[0], (n) => n.id === descId0 && n.className === "sr-only").length, 1);

  // M3: /bounties search with 0 matches shows filter message (not "No open bounties right now")
  const bEmptySearch = await runScenario("/bounties", (p) => {
    if (p === "/api/v1/stats") return { models: 1, bounties: 2, open_bounties: 2 };
    if (p.startsWith("/api/v1/bounties?")) return { items: [], total: 0, totals_by_asset: {} };
    return null;
  });
  const bq = findAll(bEmptySearch.mainEl, (n) => n.tagName === "INPUT" && n.attrs && n.attrs.type === "search")[0];
  bq.value = "nomatch-xyz"; bq.dispatch("input");
  await new Promise((r) => setTimeout(r, 260));
  const bTexts = findAll(bEmptySearch.mainEl, (n) => n.tagName === "P").map((n) => n.textContent).join(" ");
  assert(bTexts.includes("No bounties matched the selected filters."));
  assert(!bTexts.includes("No open bounties right now."));

  // M4: document.title updates when navigating away from /publish and on Back
  assert.strictEqual(pubRace.doc.title, "Publish an Open-Weight Model — ShardBee");
  pubRace.navLinks.find((a) => a.dataset.route === "models").dispatch("click", { button: 0, preventDefault() {} });
  await new Promise((r) => setTimeout(r, 20));
  assert(pubRace.doc.title.includes("Open-Weight Models"));
  pubRace.popstate("/publish");
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(pubRace.doc.title, "Publish an Open-Weight Model — ShardBee");
  const titleLinks1 = findAll(modelCards[1], (n) => n.tagName === "A" && (n.className || "").includes("model-card-title"));
  assert.strictEqual(titleLinks1.length, 1);
  assert.strictEqual(findAll(titleLinks1[0], (n) => n.className === "model-card-org").length, 0);
  assert.strictEqual(findAll(titleLinks1[0], (n) => n.className === "model-card-name")[0].textContent, "standalone-model");
  assert.strictEqual(findAll(modelCards[1], (n) => n.textContent === "Download →").length, 0);

  console.log("SPA_OK");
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
    assert "SPA_OK" in proc.stdout
