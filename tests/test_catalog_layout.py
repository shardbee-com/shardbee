"""MR-2 C3 tests: layout fixes T1-T4 (walkthrough balance, code wrapping, model cards, word trim)."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

from aiohttp import test_utils

from shardbee.catalog.demo import DEMO_BASE_TS, demo_keypair
from shardbee.catalog.indexer import CatalogConfig, _trim_words
from shardbee.catalog.server import CatalogServer
from shardbee.manifest import build_manifest_event
from tests.test_catalog_downloads import _build_custom_torrent_and_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "shardbee" / "catalog" / "static"


def test_layout_css_and_js_rules_t1_to_t4() -> None:
    css = (STATIC_DIR / "catalog.css").read_text(encoding="utf-8")
    js = (STATIC_DIR / "catalog.js").read_text(encoding="utf-8")

    # T1 & T4: odd last step spans full width; guide-strip & skel-foot-cta removed
    assert re.search(
        r"\.earn-grid\s*>\s*\.earn-step:last-child:nth-child\(odd\)\s*\{[^}]*grid-column:\s*1\s*/\s*-1;",
        css,
        re.DOTALL,
    )
    assert "guide-strip" not in css
    assert "guide-strip" not in js
    assert "skel-foot-cta" not in css
    assert "skel-foot-cta" not in js

    # T4: separate "Before you start" info section replaces earn-summary/earn-box
    assert ".earn-info" in css
    assert ".earn-info-grid" in css
    assert ".earn-summary" not in css
    assert ".earn-box" not in css
    assert '"Before you start"' in js

    # T2 & M7: wrap long commands in .code-block pre and .teaser-cmd
    pre_m = re.search(r"\.code-block\s+pre\s*\{([^}]*)\}", css, re.DOTALL)
    assert pre_m is not None
    assert "pre-wrap" in pre_m.group(1)
    assert "overflow-wrap: anywhere" in pre_m.group(1)
    teaser_cmd_m = re.search(r"\.teaser-cmd\s*\{([^}]*)\}", css, re.DOTALL)
    assert teaser_cmd_m is not None
    assert "pre-wrap" in teaser_cmd_m.group(1)
    assert "overflow-wrap: anywhere" in teaser_cmd_m.group(1)

    # M8: mobile nav stays single-row with no visible scrollbar at <=640px
    mob_blocks = "\n".join(
        re.findall(r"@media\s*\(max-width:\s*640px\)\s*\{(.*?)\n\}", css, re.DOTALL)
    )
    assert "flex-wrap: nowrap" in mob_blocks
    assert "scrollbar-width: none" in mob_blocks

    # T3: model card title 2-line clamp, description 3-line clamp, stretched link, no Download →
    name_m = re.search(r"\.model-card-name\s*\{([^}]*)\}", css, re.DOTALL)
    assert name_m is not None and "-webkit-line-clamp: 2" in name_m.group(1)
    desc_m = re.search(r"\.model-card-desc\s*\{([^}]*)\}", css, re.DOTALL)
    assert desc_m is not None and "-webkit-line-clamp: 3" in desc_m.group(1)
    assert re.search(
        r"\.model-card:not\(\.skel-card\):hover\s*\{[^}]*cursor:\s*pointer;",
        css,
        re.DOTALL,
    )
    start = js.index("function renderModelCard(m, serverTime)")
    end = js.index("function renderLatestRow(")
    card_src = js[start:end]
    assert "Download →" not in card_src


def test_trim_words_unit_cases() -> None:
    # Short string unchanged
    assert _trim_words("Short summary.", 240) == "Short summary."
    # Exact length unchanged
    exact = "a" * 240
    assert _trim_words(exact, 240) == exact
    # Mid-word cut snaps back to word boundary, strips trailing punctuation, adds ellipsis
    s = "Alpha beta gamma, delta epsilon zeta"
    assert _trim_words(s, 20) == "Alpha beta gamma…"
    # Cut exactly on a space boundary keeps whole word before space
    assert _trim_words("hello world extra", 11) == "hello world…"
    # No-space string hard-cuts at n and appends ellipsis
    nospace = "x" * 300
    trimmed = _trim_words(nospace, 240)
    assert trimmed == ("x" * 240) + "…"
    assert len(trimmed) == 241


def test_api_models_summary_word_trimmed_to_241() -> None:
    kp = demo_keypair("trim-summary-pub")
    long_summary = " ".join(f"word{i:03d}" for i in range(60))  # 479 chars
    assert len(long_summary) > 300
    _, body, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="org/long-summary-model",
        hf_origin={"repo": "org/long-summary-model", "commit": "a" * 40},
        created_at=DEMO_BASE_TS + 100,
    )
    body["ext"] = {"summary": long_summary}
    ev = build_manifest_event(kp, body, created_at=DEMO_BASE_TS + 100)

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert srv.indexer.ingest_events([ev], now=DEMO_BASE_TS + 110).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                res = await (await cli.get("/api/v1/models")).json()
                assert res["total"] == 1
                summary = res["items"][0]["summary"]
                assert len(summary) <= 241
                assert summary.endswith("…")
                # Must end on a complete word token (not mid-word like "word03")
                last_word = summary[:-1].split()[-1]
                assert last_word in long_summary.split()

                # Detail endpoint keeps full summary up to 500 chars
                det = await (
                    await cli.get(f"/api/v1/models/{kp.npub}/org/long-summary-model")
                ).json()
                assert det["summary"] == long_summary
        finally:
            srv.close()

    asyncio.run(_run())
