"""Tests for per-model og:image social cards (O1-O4, D1-D12)."""

from __future__ import annotations

import asyncio
import importlib.resources
import io
import os
import re
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog import og
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CATALOG_SECURITY_HEADERS, CatalogServer
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.manifest import (
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length

REPO_ROOT = Path(__file__).resolve().parents[1]
_OG_IMG_RE = re.compile(r'<meta property="og:image" content="([^"]+)">')
_TW_IMG_RE = re.compile(r'<meta name="twitter:image" content="([^"]+)">')
_OG_ALT_RE = re.compile(r'<meta property="og:image:alt" content="([^"]+)">')
_TW_ALT_RE = re.compile(r'<meta name="twitter:image:alt" content="([^"]+)">')
_OG_URL_RE = re.compile(r'<meta property="og:url" content="([^"]+)">')
_STATIC_OG_BYTES = (
    importlib.resources.files("shardbee.catalog").joinpath("static", "og-card.png").read_bytes()
)


def _make_native_event(
    kp: Any, *, repo: str, lic: str, seed: str, extra_bytes: int = 0, created_at: int
) -> tuple[Any, str]:
    files_map = {
        "config.json": _make_json({"seed": seed, "pad": "x" * extra_bytes}),
        "model.safetensors": _make_safetensors(seed),
    }
    rel_paths = sorted(files_map)
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        piece_length(sum(len(b) for b in files_map.values())),
        compute_sums=True,
    )
    draft = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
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
        "license": lic,
        "ext": {},
    }
    rev = derive_native_revision(draft)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, [])
    body = {
        **draft,
        "revision": rev,
        "torrents": [
            {
                "role": "own",
                "profile": PROFILE_NATIVE,
                "btih": btih,
                "btmh": btmh,
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": make_torrent_file_entry(raw_t),
        "web_seeds": [],
        "trackers": [],
    }
    return build_manifest_event(kp, body, created_at=created_at), rev


def test_packaging_deps_og_extra_and_dockerfile_pin() -> None:
    """D10/D11/O1: exact 3 runtime deps, og extra == pillow>=13,<14, matching Dockerfile pin."""
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    assert proj["dependencies"] == [
        "libtorrent>=2.1,<2.2",
        "aiohttp>=3.14.5,<4",
        "coincurve>=21.0.0,<22",
    ]
    assert proj["optional-dependencies"]["og"] == ["pillow>=13,<14"]

    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert '"pillow>=13,<14"' in dockerfile
    assert "--no-deps /tmp/wheels/*.whl" in dockerfile
    assert "libtorrent>=" not in dockerfile
    assert (REPO_ROOT / "src" / "shardbee" / "catalog" / "static" / "og-mark.png").is_file()


def test_card_fields_badge_creator_format_hostile_and_version_invariance() -> None:
    """D3/D7/D12: originBadge parity, creator precedence, format rule, scrubbing, and version key."""
    npub = "npub1lmv20uabcdef0123456789abcdef0123456789abcdef0123456sqm2pxt"
    base = {
        "repo": "org/demo-model",
        "npub": npub,
        "origin": "huggingface",
        "origin_label": "Hugging Face",
        "verified_creator": None,
        "official_source": None,
        "total_bytes": 59 * 1024**3,
        "file_count": 8,
        "pull_supported": True,
        "files": [
            {"path": "config.json", "role": "config"},
            {"path": "weights/part-01.safetensors", "role": "weights"},
            {"path": "weights/part-02.safetensors", "role": "weights"},
        ],
        "license": "MiSTRAL 5 MEOW",
    }
    f_hf = og.card_fields(base)
    assert f_hf == {
        "repo": "org/demo-model",
        "badge": "Hugging Face",
        "badge_kind": "huggingface",
        "by": f"{npub[:12]}…{npub[-6:]}",
        "size": "59.0 GiB",
        "files": "8",
        "fmt": "SAFETENSORS",
        "license": "MiSTRAL 5 MEOW",
    }

    # Precedence: verified_creator wins over official_magnet and reserves space for " · Official"
    f_vc = og.card_fields(
        {
            **base,
            "origin": "official_magnet",
            "verified_creator": "A" * 60,
            "official_source": {"creator": "Other"},
        }
    )
    assert f_vc["badge_kind"] == "creator"
    assert f_vc["badge"].endswith(" · Official")
    assert len(f_vc["badge"]) <= 48
    assert f_vc["by"] == "A" * 60

    # All origin badges + magnet-only release
    expected_origins = [
        ("official_magnet", "Official Magnet · Mistral AI", "official"),
        ("native", "ShardBee Native", "native"),
        ("huggingface", "Hugging Face", "huggingface"),
        ("pirateface", "Pirate Face", "pirateface"),
        ("openface", "OpenFace", "openface"),
        ("academic_torrents", "Academic Torrents", "academic"),
        ("nostr", "Nostr", "nostr"),
        ("magnet", "External BT v1", "magnet"),
    ]
    for origin, exp_badge, exp_kind in expected_origins:
        src = {
            **base,
            "origin": origin,
            "origin_label": exp_badge if origin == "official_magnet" else "",
            "official_source": {"creator": "Mistral AI"} if origin == "official_magnet" else None,
        }
        got = og.card_fields(src)
        assert (got["badge"], got["badge_kind"]) == (exp_badge, exp_kind)

    f_mag = og.card_fields(
        {
            **base,
            "origin": "official_magnet",
            "origin_label": "Official Magnet · Mistral AI",
            "official_source": {"creator": "Mistral AI"},
            "pull_supported": False,
            "file_count": 0,
            "total_bytes": None,
            "files": [],
            "license": "unspecified",
        }
    )
    assert f_mag["by"] == "Mistral AI"
    assert f_mag["size"] == "Size unknown"
    assert f_mag["files"] == "Magnet only"
    assert f_mag["fmt"] == ""
    assert f_mag["license"] == "License not specified"

    # Format: GGUF / Basalt unanimous (with .npz ignored as config) vs mixed omitted
    assert (
        og.card_fields({**base, "files": [{"path": "m.gguf", "role": "weights"}]})["fmt"] == "GGUF"
    )
    assert (
        og.card_fields({**base, "files": [{"path": "m.basalt", "role": "weights"}]})["fmt"]
        == "BASALT"
    )
    assert (
        og.card_fields(
            {
                **base,
                "files": [
                    {"path": "m.basalt", "role": "weights"},
                    {"path": "edit.npz", "role": "config"},
                ],
            }
        )["fmt"]
        == "BASALT"
    )
    assert (
        og.card_fields(
            {
                **base,
                "files": [
                    {"path": "m.basalt", "role": "weights"},
                    {"path": "b.gguf", "role": "weights"},
                ],
            }
        )["fmt"]
        == ""
    )
    assert (
        og.card_fields(
            {
                **base,
                "files": [
                    {"path": "a.safetensors", "role": "weights"},
                    {"path": "b.gguf", "role": "weights"},
                ],
            }
        )["fmt"]
        == ""
    )
    # D3: .st (case-insensitive, mixed with .safetensors, and role fallback) maps to SAFETENSORS.
    for st_files, exp_fmt in (
        ([{"path": "weights/part-01.st", "role": "weights"}], "SAFETENSORS"),
        ([{"path": "weights/PART-01.ST", "role": "weights"}], "SAFETENSORS"),
        (
            [
                {"path": "a.safetensors", "role": "weights"},
                {"path": "b.st", "role": "weights"},
            ],
            "SAFETENSORS",
        ),
        ([{"path": "weights/part-01.st"}], "SAFETENSORS"),
        ([{"path": "a.st", "role": "weights"}, {"path": "b.gguf", "role": "weights"}], ""),
    ):
        assert og.card_fields({**base, "files": st_files})["fmt"] == exp_fmt

    # Hostile text: NFC, keep combining marks, strip control/bidi/openface.co, cap lengths
    f_hostile = og.card_fields(
        {
            **base,
            "repo": "e\u0301\u202e\x00https://openface.co/x " + ("R" * 400),
            "verified_creator": "Cafe\u0301\u200b\x07 " + ("C" * 100),
            "license": "a\u0304\u0301\u202e\n" + ("L" * 200),
        }
    )
    assert "\u202e" not in f_hostile["repo"] and "\x00" not in f_hostile["repo"]
    assert "openface.co" not in f_hostile["repo"].lower()
    assert f_hostile["repo"].startswith("é")
    assert len(f_hostile["repo"]) <= 200
    assert f_hostile["by"].startswith("Café") and len(f_hostile["by"]) <= 64
    assert "\u0301" in f_hostile["license"] and "\u202e" not in f_hostile["license"]
    assert len(f_hostile["license"]) <= 96

    # Version key sensitivity: field changes change v; live seeder/bounty changes do not
    v0 = og.card_version(f_hf)
    assert re.fullmatch(r"[0-9a-f]{12}", v0)
    assert og.card_version(og.card_fields({**base, "seeders": 999, "bounties": [1, 2]})) == v0
    for mut in (
        {"repo": "org/other"},
        {"origin": "native"},
        {"verified_creator": "Mistral AI"},
        {"total_bytes": 10 * 1024**3},
        {"file_count": 9},
        {"files": [{"path": "m.gguf", "role": "weights"}]},
        {"license": "Apache-2.0"},
    ):
        assert og.card_version(og.card_fields({**base, **mut})) != v0, mut


def test_demo_route_parity_head_stale_and_404s(monkeypatch: pytest.MonkeyPatch) -> None:
    """D1/D3/D9/D10: route/HTML v parity for every demo model, HEAD, stale v, non-model pages, 404s."""
    if not og.available():
        monkeypatch.setattr(og, "available", lambda: True)
        monkeypatch.setattr(
            og,
            "render_card",
            lambda fields: b"\x89PNG\r\n\x1a\n" + fields["repo"].encode("utf-8"),
        )

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                assert (await cli.get("/static/og-mark.png")).status == 404

                models = (await (await cli.get("/api/v1/models?limit=50")).json())["items"]
                assert len(models) >= 6

                first_url = ""
                for m in models:
                    segs = "/".join(quote(s, safe="") for s in m["repo"].split("/"))
                    page = await cli.get(
                        f"/models/{m['npub']}/{segs}",
                        headers={"Host": "evil.example", "X-Forwarded-Host": "phish.example"},
                    )
                    assert page.status == 200
                    html_body = await page.text()
                    assert "evil.example" not in html_body and "phish.example" not in html_body

                    og_m = _OG_IMG_RE.search(html_body)
                    tw_m = _TW_IMG_RE.search(html_body)
                    alt_m = _OG_ALT_RE.search(html_body)
                    tw_alt_m = _TW_ALT_RE.search(html_body)
                    assert og_m and tw_m and alt_m and tw_alt_m
                    assert og_m.group(1) == tw_m.group(1)
                    assert alt_m.group(1) == tw_alt_m.group(1)
                    assert m["repo"] in alt_m.group(1)

                    prefix = "https://shardbee.com"
                    assert og_m.group(1).startswith(prefix + "/og/models/")
                    rel_url = og_m.group(1)[len(prefix) :]
                    if not first_url:
                        first_url = rel_url

                    meta = srv.indexer.get_model_og_meta(m["pubkey"], m["repo"], rev=m["revision"])
                    assert meta is not None
                    exp_v = og.card_version(og.card_fields(meta))
                    assert rel_url.endswith(f".png?v={exp_v}"), (rel_url, exp_v)
                    assert f"/{m['revision']}/" in rel_url

                # HEAD works with immutable cache header and empty body
                r_head = await cli.head(first_url)
                assert r_head.status == 200
                assert r_head.headers["Content-Type"] == "image/png"
                assert r_head.headers["Cache-Control"] == "public, max-age=31536000, immutable"
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_head.headers.get(k) == v
                assert await r_head.read() == b""

                # Stale/missing v -> 200 with current card and max-age=300
                bare_url = first_url.split("?", 1)[0]
                exact_bytes = await (await cli.get(first_url)).read()
                for stale_url in (bare_url, f"{bare_url}?v=000000000000", f"{bare_url}?utm=1"):
                    r_stale = await cli.get(stale_url)
                    assert r_stale.status == 200
                    assert r_stale.headers["Cache-Control"] == "public, max-age=300"
                    assert await r_stale.read() == exact_bytes

                # Non-model pages keep static og-card.png
                b0 = (await (await cli.get("/api/v1/bounties")).json())["items"][0]
                for non_model_path in (
                    "/",
                    "/models",
                    "/bounties",
                    f"/bounties/{b0['bounty_id']}",
                    "/publish",
                    f"/publishers/{models[0]['npub']}",
                    "/interop",
                ):
                    r_pg = await cli.get(non_model_path)
                    assert r_pg.status == 200
                    m_og = _OG_IMG_RE.search(await r_pg.text())
                    assert m_og and "/static/og-card.png?v=" in m_og.group(1), non_model_path

                # Malformed requests -> 404 text/plain no-store (G2: only 40-hex rev accepted)
                npub0, rev0 = models[0]["npub"], models[0]["revision"]
                for bad_path in (
                    f"/og/models/notanpub/{rev0}/org/repo.png",
                    f"/og/models/{npub0}/main/{models[0]['repo']}.png",
                    f"/og/models/{npub0}/{'a' * 39}/{models[0]['repo']}.png",
                    f"/og/models/{npub0}/{'A' * 40}/{models[0]['repo']}.png",
                    f"/og/models/{npub0}/{'a' * 129}/org/repo.png",
                    f"/og/models/{npub0}/{rev0}/{models[0]['repo']}",
                    f"/og/models/{npub0}/{rev0}/.png",
                    f"/og/models/{npub0}/{rev0}/../etc/passwd.png",
                    "/og/nonexistent",
                ):
                    r_404 = await cli.get(bad_path)
                    assert r_404.status == 404, bad_path
                    assert r_404.content_type == "text/plain"
                    assert r_404.headers["Cache-Control"] == "no-store"
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert r_404.headers.get(k) == v

                r_405 = await cli.post(first_url)
                assert r_405.status == 405
                assert r_405.content_type == "text/plain"
                assert r_405.headers["Allow"] == "GET, HEAD"
                assert r_405.headers["Cache-Control"] == "no-store"
        finally:
            srv.close()

    asyncio.run(_run())


def test_real_render_demo_cards_png_dimensions_and_size() -> None:
    """D6/D10: every demo model renders a real 1200x630 RGB PNG under 300 KB and not blank."""
    pil_image = pytest.importorskip("PIL.Image")

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                models = (await (await cli.get("/api/v1/models?limit=50")).json())["items"]
                assert len(models) >= 6
                for m in models:
                    segs = "/".join(quote(s, safe="") for s in m["repo"].split("/"))
                    html_body = await (await cli.get(f"/models/{m['npub']}/{segs}")).text()
                    rel_url = _OG_IMG_RE.search(html_body).group(1)  # type: ignore[union-attr]
                    r_img = await cli.get(rel_url)
                    assert r_img.status == 200
                    assert r_img.headers["Content-Type"] == "image/png"
                    assert r_img.headers["Cache-Control"] == "public, max-age=31536000, immutable"
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert r_img.headers.get(k) == v
                    raw = await r_img.read()
                    assert raw.startswith(b"\x89PNG\r\n\x1a\n")
                    assert 10_000 < len(raw) < 300_000
                    im = pil_image.open(io.BytesIO(raw))
                    assert im.size == (1200, 630)
                    assert im.mode == "RGB"
                    assert any(lo < hi for lo, hi in im.getextrema())
        finally:
            srv.close()

    asyncio.run(_run())


def test_two_releases_different_licenses_seeder_invariance_and_no_detail_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D2/D3/D8/D10: historical ?rev= gets its own card/URL; seeders don't change v; no full detail build."""
    pytest.importorskip("PIL")
    kp = demo_keypair("og-two-revs")
    ev1, rev1 = _make_native_event(
        kp, repo="org/dual-rev", lic="MIT", seed="r1", extra_bytes=10, created_at=DEMO_BASE_TS
    )
    ev2, rev2 = _make_native_event(
        kp,
        repo="org/dual-rev",
        lic="Apache-2.0",
        seed="r2",
        extra_bytes=4096,
        created_at=DEMO_BASE_TS + 100,
    )
    assert rev1 != rev2

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                public_url="https://shardbee.com",
                torrent_blob_dir=str(tmp_path),
            ),
            start_sync_loop=False,
        )
        try:
            assert srv.indexer.ingest_events([ev1, ev2], now=DEMO_BASE_TS + 200).accepted == 2
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # robots.txt in live mode allows /og/
                robots = await (await cli.get("/robots.txt")).text()
                assert "Disallow: /og/" not in robots

                h1 = await (await cli.get(f"/models/{kp.npub}/org/dual-rev?rev={rev1}")).text()
                h2 = await (await cli.get(f"/models/{kp.npub}/org/dual-rev?rev={rev2}")).text()
                u1 = _OG_IMG_RE.search(h1).group(1)  # type: ignore[union-attr]
                u2 = _OG_IMG_RE.search(h2).group(1)  # type: ignore[union-attr]
                assert u1 != u2
                assert f"/{rev1}/" in u1 and f"/{rev2}/" in u2
                assert _OG_URL_RE.search(h1).group(1) == _OG_URL_RE.search(h2).group(1)  # type: ignore[union-attr]
                assert "MIT" in _OG_ALT_RE.search(h1).group(1)  # type: ignore[union-attr]
                assert "Apache-2.0" in _OG_ALT_RE.search(h2).group(1)  # type: ignore[union-attr]

                # Live seeder update must NOT change v or image URL
                det2 = srv.indexer.get_model_detail(kp.pubkey_hex, "org/dual-rev", rev=rev2)
                assert det2 is not None
                srv.store.upsert_swarm_stats(
                    btih=det2["btih"],
                    seeders=42,
                    leechers=7,
                    completed=100,
                    checked_at=DEMO_BASE_TS + 300,
                    trackers_ok=1,
                    trackers_total=1,
                    scrape_status="ok",
                )
                h2_after = await (
                    await cli.get(f"/models/{kp.npub}/org/dual-rev?rev={rev2}")
                ).text()
                assert _OG_IMG_RE.search(h2_after).group(1) == u2  # type: ignore[union-attr]

                # Image route uses lightweight projection (never calls get_model_detail)
                def _forbid_detail(*_a: Any, **_kw: Any) -> Any:
                    raise AssertionError("OG route must not call get_model_detail")

                monkeypatch.setattr(srv.indexer, "get_model_detail", _forbid_detail)
                prefix = "https://shardbee.com"
                r1 = await cli.get(u1[len(prefix) :])
                r2 = await cli.get(u2[len(prefix) :])
                assert r1.status == 200 and r2.status == 200
                b1, b2 = await r1.read(), await r2.read()
                assert b1 != b2
        finally:
            srv.close()

    asyncio.run(_run())


def test_replica_lag_fallback_and_long_repo_alt(monkeypatch: pytest.MonkeyPatch) -> None:
    """G1/G2/G6: well-formed unindexed release serves static fallback no-store; 200-char repo preserves size/license alt."""
    if not og.available():
        monkeypatch.setattr(og, "available", lambda: True)
    kp = demo_keypair("og-lag-long")
    long_repo = "org/" + ("a" * 196)
    assert len(long_repo) == 200
    ev, _rev = _make_native_event(
        kp, repo=long_repo, lic="Apache-2.0", seed="long-alt", created_at=DEMO_BASE_TS
    )

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert srv.indexer.ingest_events([ev], now=DEMO_BASE_TS + 10).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # G6: 200-char repo truncates repo portion so size + license remain in alt
                page = await cli.get(f"/models/{kp.npub}/{long_repo}")
                assert page.status == 200
                body = await page.text()
                alt = _OG_ALT_RE.search(body).group(1)  # type: ignore[union-attr]
                tw_alt = _TW_ALT_RE.search(body).group(1)  # type: ignore[union-attr]
                assert alt == tw_alt
                assert "Apache-2.0" in alt and " B, " in alt

                # G1: well-formed unindexed release -> 200 static fallback no-store, no render, not cached
                def _forbid_render(*_a: Any, **_kw: Any) -> bytes:
                    raise AssertionError("unindexed release must not invoke render_card")

                monkeypatch.setattr(og, "render_card", _forbid_render)
                for lag_path in (
                    f"/og/models/{kp.npub}/{'0' * 40}/{long_repo}.png?v=deadbeef1234",
                    f"/og/models/{kp.npub}/{'f' * 40}/org/not-yet-indexed.png",
                ):
                    r_lag = await cli.get(lag_path)
                    assert r_lag.status == 200, lag_path
                    assert r_lag.headers["Content-Type"] == "image/png"
                    assert r_lag.headers["Cache-Control"] == "no-store"
                    assert await r_lag.read() == _STATIC_OG_BYTES
                assert not srv._og_cache._lru

                # G2: get_model_og_meta rejects non-40-hex rev directly
                assert srv.indexer.get_model_og_meta(kp.pubkey_hex, long_repo, rev="main") is None
        finally:
            srv.close()

    asyncio.run(_run())


def test_hostile_names_render_fast_and_bounded() -> None:
    """D10/D12: hostile inputs (long unbroken tokens, control/bidi, Zalgo, CJK/emoji) render < 2s."""
    pil_image = pytest.importorskip("PIL.Image")
    cases = [
        og.card_fields(
            {
                "repo": "org/" + ("W" * 300),
                "origin": "official_magnet",
                "origin_label": "Official Magnet · " + ("B" * 200),
                "official_source": {"creator": "C" * 200},
                "total_bytes": 9999 * 1024**4,
                "file_count": 99999,
                "files": [{"path": "model.safetensors", "role": "weights"}],
                "license": "Custom-License-" + ("X" * 500),
            }
        ),
        og.card_fields(
            {
                "repo": "中文/모델🚀-\u202e\x00" + ("e\u0301" * 120),
                "origin": "unknown-kind",
                "verified_creator": "Z" + ("\u0301" * 80),
                "total_bytes": 1024**4,
                "file_count": 123456,
                "files": [{"path": "model.safetensors", "role": "weights"}],
                "license": "MIT " + ("日本語🚀" * 40),
            }
        ),
        {"repo": "", "badge": "", "by": "", "size": "", "files": "", "fmt": "", "license": ""},
    ]
    for case in cases:
        t0 = time.monotonic()
        raw = og.render_card(case)
        dt = time.monotonic() - t0
        assert dt < 2.0, f"hostile render took {dt:.3f}s"
        assert len(raw) < 300_000
        im = pil_image.open(io.BytesIO(raw))
        assert im.size == (1200, 630) and im.mode == "RGB"


def test_single_flight_pending_cap_error_fallback_and_lru(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """D4/D5/D10: single-flight = 1 render, cancel shielding, cap -> static no-store, error fallback, LRU."""

    async def _run() -> None:
        # 1) Unit test LRU eviction & cancellation shielding
        cache = og.OgCardCache(max_bytes=200, max_pending=4)
        try:
            b1 = await cache.get_or_render("k1", lambda: b"1" * 90)
            b2 = await cache.get_or_render("k2", lambda: b"2" * 90)
            assert b1 == b"1" * 90 and b2 == b"2" * 90
            # Touch k1 so k2 is LRU, then insert k3 -> k2 evicted
            assert await cache.get_or_render("k1", lambda: b"X" * 90) == b"1" * 90
            assert await cache.get_or_render("k3", lambda: b"3" * 90) == b"3" * 90
            assert "k1" in cache._lru and "k3" in cache._lru and "k2" not in cache._lru
            assert cache._size == 180

            # Cancellation shielding: cancelling waiter 1 does not cancel waiter 2
            started, gate = threading.Event(), threading.Event()
            calls = 0

            def _slow() -> bytes:
                nonlocal calls
                calls += 1
                started.set()
                gate.wait(timeout=3.0)
                return b"S" * 50

            w1 = asyncio.create_task(cache.get_or_render("shield", _slow))
            await asyncio.to_thread(started.wait, 2.0)
            w2 = asyncio.create_task(cache.get_or_render("shield", _slow))
            await asyncio.sleep(0.02)
            w1.cancel()
            with pytest.raises(asyncio.CancelledError):
                await w1
            gate.set()
            assert await w2 == b"S" * 50
            assert calls == 1
            assert "shield" not in cache._inflight
        finally:
            cache.close()

        # 2) HTTP-level single-flight, cap=4 static fallback, and render error fallback
        monkeypatch.setattr(og, "available", lambda: True)
        srv = CatalogServer(CatalogConfig(mode="demo"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                models = (await (await cli.get("/api/v1/models?limit=10")).json())["items"]
                assert len(models) >= 6

                def _url(m: dict[str, Any]) -> str:
                    segs = "/".join(quote(s, safe="") for s in m["repo"].split("/"))
                    meta = srv.indexer.get_model_og_meta(m["pubkey"], m["repo"], rev=m["revision"])
                    assert meta is not None
                    v = og.card_version(og.card_fields(meta))
                    return f"/og/models/{m['npub']}/{m['revision']}/{segs}.png?v={v}"

                # Concurrent identical requests -> exactly 1 render
                gate1, entered1 = threading.Event(), threading.Event()
                render_count = 0

                def _fake_render(fields: dict[str, Any]) -> bytes:
                    nonlocal render_count
                    render_count += 1
                    entered1.set()
                    gate1.wait(timeout=3.0)
                    return b"\x89PNG\r\n\x1a\n" + fields["repo"].encode("utf-8")

                monkeypatch.setattr(og, "render_card", _fake_render)
                u0 = _url(models[0])
                t_a = asyncio.create_task(cli.get(u0))
                await asyncio.to_thread(entered1.wait, 2.0)
                others = [asyncio.create_task(cli.get(u0)) for _ in range(5)]
                await asyncio.sleep(0.03)
                gate1.set()
                resps = await asyncio.gather(t_a, *others)
                assert all(r.status == 200 for r in resps)
                assert render_count == 1

                # Repeat GET + stale v GET hit LRU -> still 1 render total
                assert (await cli.get(u0)).status == 200
                assert (await cli.get(u0.split("?", 1)[0] + "?v=stale")).status == 200
                assert render_count == 1

                # Over pending cap (4 distinct pending): 5th gets static bytes + no-store, not cached
                gate_cap, entered_cap = threading.Event(), threading.Event()

                def _block_render(fields: dict[str, Any]) -> bytes:
                    entered_cap.set()
                    gate_cap.wait(timeout=3.0)
                    return b"\x89PNG\r\n\x1a\n" + fields["repo"].encode("utf-8")

                monkeypatch.setattr(og, "render_card", _block_render)
                u1, u2, u3, u4, u5 = (_url(models[i]) for i in range(1, 6))
                t1 = asyncio.create_task(cli.get(u1))
                await asyncio.to_thread(entered_cap.wait, 2.0)
                t2 = asyncio.create_task(cli.get(u2))
                t3 = asyncio.create_task(cli.get(u3))
                t4 = asyncio.create_task(cli.get(u4))
                # Wait until all 4 are registered in _inflight
                for _ in range(50):
                    if len(srv._og_cache._inflight) == 4:
                        break
                    await asyncio.sleep(0.01)
                assert len(srv._og_cache._inflight) == 4

                r_over = await cli.get(u5)
                assert r_over.status == 200
                assert r_over.headers["Content-Type"] == "image/png"
                assert r_over.headers["Cache-Control"] == "no-store"
                assert await r_over.read() == _STATIC_OG_BYTES
                assert not any(models[5]["repo"] in k for k in srv._og_cache._lru)

                gate_cap.set()
                done = await asyncio.gather(t1, t2, t3, t4)
                assert all(r.status == 200 for r in done)

                # Now u5 renders cleanly (fallback bytes were never cached)
                r5 = await cli.get(u5)
                assert r5.status == 200
                assert r5.headers["Cache-Control"] == "public, max-age=31536000, immutable"
                assert await r5.read() != _STATIC_OG_BYTES

                # Render error -> static bytes + no-store, never cached
                def _boom(_fields: dict[str, Any]) -> bytes:
                    raise RuntimeError("freetype error")

                monkeypatch.setattr(og, "render_card", _boom)
                u_err = _url(models[6]) if len(models) > 6 else u5
                srv._og_cache._lru.clear()
                srv._og_cache._size = 0
                r_err = await cli.get(u_err)
                assert r_err.status == 200
                assert r_err.headers["Cache-Control"] == "no-store"
                assert await r_err.read() == _STATIC_OG_BYTES
                assert not srv._og_cache._lru
        finally:
            srv.close()

    asyncio.run(_run())


def test_without_pillow_fallback_in_process_and_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """O1/D10: without Pillow, HTML keeps static og-card.png and /og/ route serves static bytes."""
    monkeypatch.setattr(og, "Image", None)
    assert og.available() is False

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                m = (await (await cli.get("/api/v1/models")).json())["items"][0]
                segs = "/".join(quote(s, safe="") for s in m["repo"].split("/"))
                page = await cli.get(f"/models/{m['npub']}/{segs}")
                assert page.status == 200
                html_body = await page.text()
                og_m = _OG_IMG_RE.search(html_body)
                assert og_m and og_m.group(1).startswith(
                    "https://shardbee.com/static/og-card.png?v="
                )

                # Valid /og/ route returns static bytes with no-store; malformed input still 404s
                r_ok = await cli.get(f"/og/models/{m['npub']}/{m['revision']}/{segs}.png")
                assert r_ok.status == 200
                assert r_ok.headers["Content-Type"] == "image/png"
                assert r_ok.headers["Cache-Control"] == "no-store"
                assert await r_ok.read() == _STATIC_OG_BYTES

                r_bad = await cli.get(f"/og/models/{m['npub']}/main/{segs}.png")
                assert r_bad.status == 404
                assert r_bad.content_type == "text/plain"
        finally:
            srv.close()

    asyncio.run(_run())

    # Subprocess with PIL and libtorrent completely blocked
    code = """
import asyncio, re, sys
sys.modules["PIL"] = None
sys.modules["libtorrent"] = None
from aiohttp import test_utils
from shardbee.catalog import og
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer, _read_static

assert og.available() is False

async def run():
    srv = CatalogServer(CatalogConfig(mode="demo"))
    try:
        async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
            m = (await (await cli.get("/api/v1/models")).json())["items"][0]
            page = await (await cli.get(f"/models/{m['npub']}/{m['repo']}")).text()
            assert "/static/og-card.png?v=" in page
            assert "/og/models/" not in page
            r = await cli.get(f"/og/models/{m['npub']}/{m['revision']}/{m['repo']}.png")
            assert r.status == 200
            assert await r.read() == _read_static("shardbee.catalog", "og-card.png")
    finally:
        srv.close()

asyncio.run(run())
print("NO_PIL_SUBPROCESS_OK")
"""
    env = dict(os.environ)
    src_dir = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "NO_PIL_SUBPROCESS_OK" in proc.stdout
