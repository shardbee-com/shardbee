"""M8 Step 2-4 tests: unspoofable origin pills, origin filtering, /interop route, and WCAG palette contrast."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

from aiohttp import test_utils

from shardbee.catalog.demo import DEMO_BASE_TS, demo_keypair
from shardbee.catalog.downloads import classify_model_origin
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CATALOG_SECURITY_HEADERS, CatalogServer
from shardbee.constants import PROFILE_NATIVE, PROFILE_OF_CANONICAL, PROFILE_PF_HYBRID
from shardbee.manifest import build_manifest_event
from tests.test_catalog_downloads import _build_custom_torrent_and_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _contrast_ratio(c1: str, c2: str) -> float:
    l1, l2 = _relative_luminance(c1), _relative_luminance(c2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def test_classify_model_origin_closed_set_and_unspoofable() -> None:
    assert classify_model_origin("own", PROFILE_NATIVE, None) == ("native", "Native on ShardBee")
    assert classify_model_origin(
        "own", PROFILE_PF_HYBRID, {"repo": "org/m", "commit": "a" * 40}
    ) == ("huggingface", "From Hugging Face")
    assert classify_model_origin(
        "pf", PROFILE_PF_HYBRID, {"repo": "org/m", "commit": "a" * 40}
    ) == ("pirateface", "From Pirate Face")
    assert classify_model_origin(
        "of", PROFILE_OF_CANONICAL, {"repo": "org/m", "commit": "a" * 40}
    ) == ("openface", "From OpenFace")

    # Verify arbitrary ext fields cannot spoof origin in live catalog projections
    kp = demo_keypair("spoof-origin-pub")
    _, body, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="org/hf-own-import",
        role="own",
        hf_origin={"repo": "org/hf-own-import", "commit": "1" * 40},
        created_at=DEMO_BASE_TS + 10,
    )
    body["ext"] = {"origin": "native", "origin_label": "Native on ShardBee", "source": "fake"}
    ev_spoof = build_manifest_event(kp, body, created_at=DEMO_BASE_TS + 10)

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert srv.indexer.ingest_events([ev_spoof], now=DEMO_BASE_TS + 20).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                det = await (await cli.get(f"/api/v1/models/{kp.npub}/org/hf-own-import")).json()
                assert det["origin"] == "huggingface"
                assert det["origin_label"] == "From Hugging Face"
                # Must NOT match origin=native
                m_nat = await (await cli.get("/api/v1/models?origin=native")).json()
                assert m_nat["total"] == 0
                m_hf = await (await cli.get("/api/v1/models?origin=huggingface")).json()
                assert m_hf["total"] == 1
        finally:
            srv.close()

    asyncio.run(_run())


def test_demo_all_four_origins_filter_pagination_and_interop_ssr() -> None:
    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                m_all = await (await cli.get("/api/v1/models")).json()
                assert m_all["total"] == 8
                assert set(m_all["facets"]["origins"]) == {
                    "native",
                    "huggingface",
                    "pirateface",
                    "openface",
                }
                expected_counts = {"native": 4, "huggingface": 1, "pirateface": 2, "openface": 1}
                for orig, exp_n in expected_counts.items():
                    res = await (await cli.get(f"/api/v1/models?origin={orig}")).json()
                    assert res["total"] == exp_n, orig
                    assert len(res["items"]) == exp_n
                    assert all(item["origin"] == orig for item in res["items"])
                # Pagination applies AFTER origin filter
                res_page = await (
                    await cli.get("/api/v1/models?origin=native&limit=2&offset=1")
                ).json()
                assert res_page["total"] == 4 and len(res_page["items"]) == 2
                # Invalid origin returns 400
                assert (await cli.get("/api/v1/models?origin=bogus")).status == 400
                # Backward-compatible role filter still works
                res_role_of = await (await cli.get("/api/v1/models?role=of")).json()
                assert (
                    res_role_of["total"] == 1
                    and res_role_of["items"][0]["origin_label"] == "From OpenFace"
                )

                # /interop SSR shell, canonical URL, OG tags, zero openface.co URLs, nav/footer links
                r_int = await cli.get("/interop")
                assert r_int.status == 200
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_int.headers.get(k) == v
                txt = await r_int.text()
                assert '<link rel="canonical" href="https://shardbee.com/interop">' in txt
                assert '<meta property="og:url" content="https://shardbee.com/interop">' in txt
                assert "CC0 1.0" in txt
                assert "shardbee-1" in txt and "pf-hybrid-1" in txt and "of-canonical-1" in txt
                assert "wss://relay.shardbee.com" in txt
                assert "Native on ShardBee" in txt
                assert "From Hugging Face" in txt
                assert "From Pirate Face" in txt
                assert "From OpenFace" in txt
                assert "openface.co" not in txt.lower()
                assert "style=" not in txt
                assert 'href="/interop"' in txt

                # Model detail SSR collapses technical details in native <details>
                first_m = m_all["items"][0]
                r_det = await cli.get(f"/models/{first_m['npub']}/{first_m['repo']}")
                assert r_det.status == 200
                det_html = await r_det.text()
                assert "<details" in det_html
                assert "Details for developers" in det_html
                assert "wss://<relay>" not in det_html
        finally:
            srv.close()

    asyncio.run(_run())


def test_m8_palette_wcag_aa_contrast_and_comfort_ceiling() -> None:
    """Verify every M8 ink/muted token meets >= 4.5:1 WCAG AA across all surfaces and <= 15:1 comfort ceiling."""
    css = (REPO_ROOT / "src" / "shardbee" / "catalog" / "static" / "catalog.css").read_text(
        encoding="utf-8"
    )
    tokens: dict[str, str] = {}
    for m in re.finditer(r"(--crt-[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;", css):
        tokens.setdefault(m.group(1), m.group(2).lower())

    surfaces = [
        tokens["--crt-bg"],
        tokens["--crt-bg-elev"],
        tokens["--crt-surface"],
        tokens["--crt-surface-2"],
        tokens["--crt-surface-hover"],
    ]
    text_tokens = [
        "--crt-ink",
        "--crt-ink-2",
        "--crt-ink-muted",
        "--crt-green",
        "--crt-green-hi",
        "--crt-amber",
        "--crt-amber-hi",
    ]
    for s in surfaces:
        for t in text_tokens:
            ratio = _contrast_ratio(tokens[t], s)
            assert ratio >= 4.5, f"{t} ({tokens[t]}) on {s} failed WCAG AA: {ratio:.2f}:1"

    # Error red must pass >= 4.5:1 on card/badge surfaces
    for s in surfaces[:4]:
        assert _contrast_ratio(tokens["--crt-red"], s) >= 4.5

    # Comfort ceiling <= 15:1 for primary prose on primary background
    prose_ratio = _contrast_ratio(tokens["--crt-ink"], tokens["--crt-bg"])
    assert 10.0 <= prose_ratio <= 15.0, f"prose contrast {prose_ratio:.2f}:1 outside comfort band"

    # Primary CTA button contrast >= 7:1 (AAA)
    assert _contrast_ratio(tokens["--crt-btn-ink"], tokens["--crt-green"]) >= 7.0
    assert _contrast_ratio(tokens["--crt-btn-ink"], tokens["--crt-green-hi"]) >= 7.0
    assert _contrast_ratio(tokens["--crt-btn-ink"], tokens["--crt-amber"]) >= 7.0

    # Full-page scanlines removed from body::after and scoped strictly to .hero-term
    assert "body::after" not in css
    assert ".hero-term::after" in css
    assert "font-size: 16px;" in css
    assert "line-height: 1.65;" in css


def test_verified_creator_cli_and_no_live_swarm_chip() -> None:
    from shardbee.catalog.cli import build_catalog_parser, config_from_args
    from shardbee.catalog.demo import build_demo_events
    from shardbee.catalog.server import CatalogServer, _render_shell
    from shardbee.store import Store

    live_html = (
        _render_shell(
            title="ShardBee",
            description="desc",
            route="home",
            mode="live",
            canonical=None,
            noscript_html="",
        ).text
        or ""
    )
    assert "Live Swarm" not in live_html
    assert "Read-Only" not in live_html
    assert "tpl-verified-check" in live_html
    assert "tpl-verified-creator" in live_html

    demo_html = (
        _render_shell(
            title="ShardBee",
            description="desc",
            route="home",
            mode="demo",
            canonical=None,
            noscript_html="",
        ).text
        or ""
    )
    assert "Demo Catalog" in demo_html

    store = Store(":memory:")
    try:
        events = build_demo_events()
        pk = events[0].pubkey
        cfg = config_from_args(
            build_catalog_parser().parse_args(
                ["--db", ":memory:", "--no-relays", "--verified-creator", f"{pk}:Mistral AI"]
            )
        )
        srv = CatalogServer(cfg, store=store)
        srv.indexer.ingest_events(events)
        models = srv.indexer.list_models(limit=20, include_small=True)["items"]
        mine = [m for m in models if m["pubkey"] == pk]
        assert mine and all(m["verified_creator"] == "Mistral AI" for m in mine)
    finally:
        store.close()
