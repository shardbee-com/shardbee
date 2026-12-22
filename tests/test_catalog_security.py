"""Security, libtorrent-free boundary, header parity, XSS/SSR, and isolation tests for M6 Catalog."""

from __future__ import annotations

import ast
import importlib.resources
import io
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from aiohttp import test_utils, web

from shardbee import bridge, safety
from shardbee.bridge import openface as bridge_openface
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.indexer import (
    CatalogConfig,
    open_catalog_store,
    sanitize_trackers,
    scrub_text,
    validate_public_url,
    validate_relay_url,
)
from shardbee.catalog.server import CATALOG_CSP, CATALOG_SECURITY_HEADERS, CatalogServer
from shardbee.constants import MANIFEST_SCHEMA, OF_REUSE_DEFAULT, PROFILE_NATIVE
from shardbee.manifest import (
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.store import Store
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length
from shardbee.ui.server import UI_CSP, UI_SECURITY_HEADERS

FORBIDDEN_CATALOG_MODULES = frozenset(
    {
        "libtorrent",
        "shardbee.daemon",
        "shardbee.engine",
        "shardbee.doctor",
        "shardbee.adopt",
        "shardbee.publish",
        "shardbee.pull",
        "shardbee.fetch",
        "shardbee.payments",
        "shardbee.proxy",
        "shardbee.bridge",
        "shardbee.ui.server",
        "shardbee.ui.ledger_view",
    }
)


def test_pyproject_zero_new_deps_and_catalog_packaging() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert data["build-system"]["requires"] == ["setuptools>=77"]
    proj = data["project"]
    deps = proj["dependencies"]
    assert deps == ["libtorrent>=2.1,<2.2", "aiohttp>=3.14.5,<4", "coincurve>=21.0.0,<22"]
    assert proj["requires-python"] == ">=3.12,<3.14"
    assert proj["license"] == "Apache-2.0"
    assert proj["license-files"] == ["LICENSE", "NOTICE", "LICENSES/*"]
    assert "Operating System :: POSIX :: Linux" in proj["classifiers"]
    assert proj["urls"]["Homepage"] == "https://shardbee.com"
    assert proj["urls"]["Source"] == "https://github.com/shardbee-com/shardbee"
    assert proj["scripts"]["shardbee-catalog"] == "shardbee.catalog.cli:main"
    assert proj["scripts"]["shardbee-crawler"] == "shardbee.crawler.cli:main"
    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert pkg_data["shardbee.ui"] == ["static/*"]
    assert pkg_data["shardbee.catalog"] == ["static/*"]
    assert pkg_data["shardbee.crawler"] == ["registry/*.json"]
    assert OF_REUSE_DEFAULT is False


def test_is_openface_url_relocation_and_reexports() -> None:
    assert safety.is_openface_url is bridge_openface.is_openface_url
    assert safety.is_openface_url is bridge.is_openface_url
    assert safety.is_openface_url("https://openface.co/api/v1/repos")
    assert safety.is_openface_url("HTTPS://SUB.API.OPENFACE.CO./tracker")
    assert safety.is_openface_url("wss://tracker.openface.co/announce")
    assert not safety.is_openface_url("https://notopenface.co/announce")
    assert not safety.is_openface_url("https://tracker.shardbee.example/announce")


def test_static_import_boundary_of_catalog_package() -> None:
    src_pkg = Path(__file__).resolve().parents[1] / "src" / "shardbee"
    py_files = (
        sorted((src_pkg / "catalog").rglob("*.py"))
        + sorted((src_pkg / "crawler").rglob("*.py"))
        + [src_pkg / "relays.py", src_pkg / "curator.py"]
    )
    assert py_files
    assert any("crawler" in pf.parts for pf in py_files)
    for pf in py_files:
        tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for bad in FORBIDDEN_CATALOG_MODULES:
                        assert alias.name != bad and not alias.name.startswith(bad + "."), (
                            f"{pf.name} imports forbidden module {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                for bad in FORBIDDEN_CATALOG_MODULES:
                    assert node.module != bad and not node.module.startswith(bad + "."), (
                        f"{pf.name} imports from forbidden module {node.module}"
                    )


def test_subprocess_zero_libtorrent_import_of_crawler_package(tmp_path: Path) -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    code = f"""
import sys
from pathlib import Path
sys.modules["libtorrent"] = None
import shardbee.crawler
import shardbee.crawler.cli
import shardbee.crawler.hfstream
import shardbee.crawler.policy
import shardbee.crawler.publisher
import shardbee.crawler.registry
import shardbee.crawler.state
import shardbee.crawler.sources.official
import shardbee.crawler.sources.academictorrents
import shardbee.crawler.sources.hf_trending
import shardbee.crawler.sources.nostr35
import shardbee.curator

entries = shardbee.crawler.registry.load_official_registry()
assert len(entries) >= 1
rc = shardbee.crawler.cli.main(["keygen", "--state-dir", {str(tmp_path)!r}])
assert rc == 0
assert sys.modules.get("libtorrent") is None
forbidden = [
    "shardbee.daemon", "shardbee.engine", "shardbee.doctor", "shardbee.adopt",
    "shardbee.publish", "shardbee.pull", "shardbee.fetch", "shardbee.payments",
    "shardbee.proxy", "shardbee.bridge", "shardbee.ui.server", "shardbee.ui.ledger_view",
]
leaked = [m for m in forbidden if m in sys.modules]
assert not leaked, f"forbidden modules loaded: {{leaked}}"
print("CRAWLER_SUBPROCESS_OK")
"""
    env = dict(os.environ)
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
    assert "CRAWLER_SUBPROCESS_OK" in proc.stdout


def test_subprocess_zero_libtorrent_import_and_demo_render() -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    code = """
import asyncio, json, sys
sys.modules["libtorrent"] = None
from aiohttp import test_utils
import shardbee.catalog
import shardbee.catalog.cli
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer

forbidden = [
    "shardbee.daemon", "shardbee.engine", "shardbee.doctor", "shardbee.adopt",
    "shardbee.publish", "shardbee.pull", "shardbee.fetch", "shardbee.payments",
    "shardbee.proxy", "shardbee.bridge", "shardbee.ui.server", "shardbee.ui.ledger_view",
]

async def run():
    srv = CatalogServer(CatalogConfig(mode="demo"))
    app = srv.build_app()
    async with test_utils.TestClient(test_utils.TestServer(app)) as cli:
        r1 = await cli.get("/")
        assert r1.status == 200
        body = await r1.text()
        assert "Demo Catalog" in body
        r2 = await cli.get("/api/v1/models")
        assert r2.status == 200
        data = await r2.json()
        assert data["total"] >= 6
    srv.close()

asyncio.run(run())
assert sys.modules.get("libtorrent") is None
leaked = [m for m in forbidden if m in sys.modules]
assert not leaked, f"forbidden modules loaded: {leaked}"
print("SUBPROCESS_OK")
"""
    env = dict(os.environ)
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
    assert "SUBPROCESS_OK" in proc.stdout


def test_csp_headers_and_tokens_css_equal_to_m5() -> None:
    expected_csp = UI_CSP.replace(
        "style-src 'self';", "style-src 'self'; font-src 'self';"
    ).replace("connect-src 'self';", "connect-src 'self'; manifest-src 'self';")
    assert CATALOG_CSP == expected_csp
    assert CATALOG_SECURITY_HEADERS == {
        **UI_SECURITY_HEADERS,
        "Content-Security-Policy": expected_csp,
    }

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                resp = await cli.get("/static/tokens.css")
                assert resp.status == 200
                body = await resp.read()
                m5_bytes = (
                    importlib.resources.files("shardbee.ui")
                    .joinpath("static", "tokens.css")
                    .read_bytes()
                )
                assert body == m5_bytes

                for font_name in (
                    "share-tech-mono.woff2",
                    "ibm-plex-mono-400.woff2",
                    "ibm-plex-mono-600.woff2",
                    "ibm-plex-sans-500.woff2",
                    "ibm-plex-sans-600.woff2",
                ):
                    f_resp = await cli.get(f"/static/{font_name}")
                    assert f_resp.status == 200, font_name
                    assert f_resp.headers.get("Content-Type") == "font/woff2"
                    assert "immutable" in (f_resp.headers.get("Cache-Control") or "")
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert f_resp.headers.get(k) == v, (font_name, k)
                    raw = await f_resp.read()
                    assert raw[:4] == b"wOF2", font_name

                for bad_font in (
                    "/static/unlisted.woff2",
                    "/static/../share-tech-mono.woff2",
                    "/static/sub/share-tech-mono.woff2",
                ):
                    r_bad = await cli.get(bad_font)
                    assert r_bad.status == 404, bad_font
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert r_bad.headers.get(k) == v, (bad_font, k)
        finally:
            srv.close()

    import asyncio

    asyncio.run(_run())


def test_security_headers_on_every_response_including_errors_and_head() -> None:
    import asyncio

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo"))
        app = srv.build_app()

        async def _boom(_req: web.Request) -> web.Response:
            raise RuntimeError("secret-internal-trace")

        app.router.add_get("/api/v1/_test_boom", _boom)
        app.router.add_get("/_test_boom_html", _boom)

        try:
            async with test_utils.TestClient(test_utils.TestServer(app)) as cli:
                demo_models = (await (await cli.get("/api/v1/models")).json())["items"]
                dl_m = next(m for m in demo_models if m["torrent_download_available"])
                dl_path = f"/api/v1/models/{dl_m['npub']}/{dl_m['repo']}/release.torrent"
                checks = [
                    ("GET", "/", 200),
                    ("HEAD", "/", 200),
                    ("GET", "/interop", 200),
                    ("HEAD", "/interop", 200),
                    ("GET", "/api/v1/models", 200),
                    ("HEAD", "/api/v1/models", 200),
                    ("GET", dl_path, 200),
                    ("HEAD", dl_path, 200),
                    ("GET", "/healthz", 200),
                    ("HEAD", "/healthz", 200),
                    ("GET", "/static/catalog.css", 200),
                    ("GET", "/static/donate.js", 200),
                    ("GET", "/static/catalog.js", 200),
                    ("GET", "/static/../server.py", 404),
                    ("GET", "/static/sub/file.js", 404),
                    ("GET", "/does-not-exist", 404),
                    ("GET", "/api/v1/models/badnpub/repo", 404),
                    ("POST", "/api/v1/models", 405),
                    ("PUT", "/", 405),
                    ("DELETE", "/models", 405),
                    ("PATCH", "/healthz", 405),
                    ("OPTIONS", "/api/v1/stats", 405),
                    ("GET", "/api/v1/models?q=" + ("a" * 520), 400),
                    ("GET", "/api/v1/_test_boom", 500),
                    ("GET", "/_test_boom_html", 500),
                ]
                for method, path, exp_status in checks:
                    resp = await cli.request(method, path)
                    assert resp.status == exp_status, (method, path, resp.status)
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert resp.headers.get(k) == v, (method, path, k)
                    if exp_status == 405:
                        assert resp.headers.get("Allow") == "GET, HEAD"
                    if exp_status == 500:
                        txt = await resp.text()
                        assert "secret-internal-trace" not in txt
                # #15: Any GET/HEAD with a body (Content-Length > 0) rejected immediately with 400 + close
                r_big = await cli.get("/api/v1/models", data=b"x" * 2048)
                assert r_big.status == 400
                assert (r_big.headers.get("Connection") or "").lower() == "close"
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_big.headers.get(k) == v

                r_small = await cli.head("/api/v1/models", headers={"Content-Length": "16"})
                assert r_small.status == 400
                assert (r_small.headers.get("Connection") or "").lower() == "close"

                # Chunked GET body rejected with 400 + close + full security headers (F10/#15)
                async def _chunk_gen() -> object:
                    yield b"x" * 1024
                    yield b"y" * 1024

                r_chunk = await cli.get("/api/v1/models", data=_chunk_gen())
                assert r_chunk.status == 400
                assert (r_chunk.headers.get("Connection") or "").lower() == "close"
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_chunk.headers.get(k) == v
        finally:
            srv.close()

    asyncio.run(_run())


def test_untrusted_host_ignored_and_public_url_canonical_validation() -> None:
    import asyncio

    assert validate_public_url("https://shardbee.com/") == "https://shardbee.com"
    assert validate_public_url("https://shardbee.com:8443") == "https://shardbee.com:8443"
    assert validate_public_url(None) is None
    for bad in (
        "http://shardbee.com",
        "https://shardbee.com/subpath",
        "https://shardbee.com?q=1",
        "https://shardbee.com#frag",
        "https://user:pass@shardbee.com",
        "https://openface.co",
        "https://api.openface.co",
    ):
        with pytest.raises(ValueError):
            validate_public_url(bad)

    async def _run() -> None:
        # Without --public-url: untrusted Host / X-Forwarded-Host must never enter canonical/OG tags.
        srv1 = CatalogServer(CatalogConfig(mode="demo", public_url=None))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv1.build_app())) as cli:
                resp = await cli.get(
                    "/",
                    headers={"Host": "evil.attacker.example", "X-Forwarded-Host": "phish.example"},
                )
                assert resp.status == 200
                body = await resp.text()
                assert "evil.attacker.example" not in body
                assert "phish.example" not in body
                assert 'rel="canonical"' not in body
                assert 'property="og:url"' not in body
        finally:
            srv1.close()

        # With --public-url: canonical & og:url derive strictly from --public-url.
        srv2 = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv2.build_app())) as cli:
                resp = await cli.get(
                    "/models",
                    headers={"Host": "evil.attacker.example", "X-Forwarded-Host": "phish.example"},
                )
                assert resp.status == 200
                body = await resp.text()
                assert "evil.attacker.example" not in body
                assert "phish.example" not in body
                assert '<link rel="canonical" href="https://shardbee.com/models">' in body
                assert '<meta property="og:url" content="https://shardbee.com/models">' in body
        finally:
            srv2.close()

    asyncio.run(_run())


def test_xss_ssr_escaping_openface_scrubbing_and_tracker_sanitization() -> None:
    import asyncio

    raw_trackers = [
        "https://tracker.ok.example/announce",
        "udp://tracker.ok.example:6969/announce",
        "https://openface.co/announce",
        "wss://sub.openface.co/ws",
        "https://user:pass@tracker.ok.example/announce",
        "javascript:alert(1)",
        "ftp://tracker.ok.example/announce",
        "https://tracker.ok.example/" + ("a" * 260),
        *(f"https://t{i}.example/announce" for i in range(25)),
    ]
    clean = sanitize_trackers(raw_trackers)
    assert len(clean) == 16
    assert "https://tracker.ok.example/announce" in clean
    assert "udp://tracker.ok.example:6969/announce" in clean
    assert all("openface.co" not in t.lower() for t in clean)
    assert all("user:pass" not in t and not t.startswith(("javascript:", "ftp:")) for t in clean)

    kp = demo_keypair("xss-test-pub")
    files_map = {
        "config.json": _make_json({"ok": True}),
        "model.safetensors": _make_safetensors("xss-test"),
    }
    rel_paths = sorted(files_map)
    plen = piece_length(sum(len(b) for b in files_map.values()))
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        plen,
        compute_sums=True,
    )
    draft = {
        "schema": MANIFEST_SCHEMA,
        "repo": "xss-safe-model",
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
        "license": 'MIT"><script>alert(1)</script>\nhttps://openface.co/lic',
        "ext": {
            "summary": 'Hello "><img src=x onerror=alert(1)> https://api.openface.co/foo\nline2'
        },
    }
    rev = derive_native_revision(draft)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, raw_trackers[:4])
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
        "web_seeds": ["https://openface.co/ws/1"],
        "trackers": raw_trackers[:6],
    }
    ev = build_manifest_event(kp, body, created_at=DEMO_BASE_TS)

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            st = srv.indexer.ingest_events([ev])
            assert st.accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r_html = await cli.get(f"/models/{kp.npub}/xss-safe-model")
                assert r_html.status == 200
                html_txt = await r_html.text()
                assert "<script>alert(1)</script>" not in html_txt
                assert "<img src=x" not in html_txt
                assert "openface.co" not in html_txt.lower()
                assert 'href="https://tracker.ok.example/announce"' not in html_txt
                assert "<code>https://tracker.ok.example/announce</code>" in html_txt

                r_json = await cli.get(f"/api/v1/models/{kp.npub}/xss-safe-model")
                assert r_json.status == 200
                raw_json = await r_json.text()
                assert "openface.co" not in raw_json.lower()
                assert "inline_b64" not in raw_json
                assert "event_json" not in raw_json

                # F3: facets.licenses must also scrub openface.co!
                r_list = await cli.get("/api/v1/models")
                assert r_list.status == 200
                assert "openface.co" not in (await r_list.text()).lower()
        finally:
            srv.close()

    asyncio.run(_run())


def test_linear_openface_scrub_and_closed_projection_leaks() -> None:
    import asyncio
    import time

    # F3: linear-time scrubber on adversarial non-matching input & fixed-point nested bypass
    t0 = time.perf_counter()
    res_long = scrub_text("a." * 5000, max_len=240)
    assert (time.perf_counter() - t0) < 0.05
    assert len(res_long) == 240
    nested = scrub_text("prefix https://openopenface.coface.co/bypass suffix")
    assert "openface.co" not in nested.lower()
    assert "prefix" in nested and "suffix" in nested

    # F3: non-hex refs/tags/missing_main_target/parent_revision/pieces_root cannot leak openface.co
    kp = demo_keypair("f3-leak-pub")
    files_map = {
        "config.json": _make_json({"ok": True}),
        "model.safetensors": _make_safetensors("f3"),
    }
    rel_paths = sorted(files_map)
    plen = piece_length(sum(len(b) for b in files_map.values()))
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        plen,
        compute_sums=True,
    )
    commit = "a" * 40
    raw_t, _, btih, btmh = finalize_hybrid_torrent("leak-m", hashed, [])
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/leak-m",
        "revision": commit,
        "parent_revision": "https://openface.co/parent",
        "files": [
            {
                "path": p,
                "size": hashed.file_sizes[p],
                "sha256": hashed.file_hashes[p],
                "role": safety.classify_file_role(p),
                "pieces_root": "https://openface.co/pr"
                if p == "config.json"
                else hashed.file_roots[p].hex(),
            }
            for p in rel_paths
        ],
        "license": "MIT https://api.openface.co/lic",
        "hf_origin": {"repo": "org/leak-m", "commit": commit},
        "ext": {},
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": "pf-hybrid-1",
                "role": "pf",
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": {"sha256": make_torrent_file_entry(raw_t)["sha256"], "urls": []},
        "web_seeds": [],
        "trackers": [],
    }
    ev = build_manifest_event(kp, body, created_at=DEMO_BASE_TS)

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            # Ingest rejects invalid parent_revision at gate
            assert srv.indexer.ingest_events([ev]).rejected == 1
            # Even if hostile rows already exist in SQLite, projections scrub/strip them cleanly!
            srv.store.upsert_manifest(ev, body, torrent_verified=False)
            from shardbee.manifest import build_refs_event

            bad_refs = build_refs_event(
                kp,
                "org/leak-m",
                {"main": "https://openface.co/main"},
                tags_map={"v1": "https://sub.openface.co/tag"},
                created_at=DEMO_BASE_TS + 1,
            )
            assert srv.indexer.ingest_events([bad_refs]).rejected == 1
            srv.store.upsert_refs(
                bad_refs,
                {
                    "repo": "org/leak-m",
                    "refs": {"main": "https://openface.co/main"},
                    "tags": {"v1": "https://sub.openface.co/tag"},
                },
            )
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r1 = await cli.get("/api/v1/models")
                assert "openface.co" not in (await r1.text()).lower()
                r2 = await cli.get(f"/api/v1/models/{kp.npub}/org/leak-m")
                assert r2.status == 200
                txt2 = await r2.text()
                assert "openface.co" not in txt2.lower()
                d = await r2.json()
                assert d["parent_revision"] is None
                assert d["refs"] == {} and d["tags"] == {}
                by_p = {f["path"]: f["pieces_root"] for f in d["files"]}
                assert by_p["config.json"] == ""
                assert len(by_p["model.safetensors"]) == 64
        finally:
            srv.close()

    asyncio.run(_run())


def test_static_js_and_css_lint() -> None:
    static_dir = Path(__file__).resolve().parents[1] / "src" / "shardbee" / "catalog" / "static"
    css_src = (static_dir / "catalog.css").read_text(encoding="utf-8")
    for js_name in ("catalog.js", "donate.js"):
        js_src = (static_dir / js_name).read_text(encoding="utf-8")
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
        ):
            assert bad not in js_src, f"forbidden pattern {bad!r} in {js_name}"
        assert "unaudited" not in js_src.lower(), (
            f"website copy must never say unaudited ({js_name})"
        )
    for bad in ("openface.co", "http://", "https://", "@import"):
        assert bad not in css_src, f"forbidden pattern {bad!r} in catalog.css"
    assert ".slots-bar" in css_src
    assert "@font-face" in css_src
    assert "/static/share-tech-mono.woff2" in css_src
    assert "/static/ibm-plex-mono-400.woff2" in css_src
    assert "/static/ibm-plex-mono-600.woff2" in css_src
    assert "/static/ibm-plex-sans-500.woff2" in css_src
    assert "/static/ibm-plex-sans-600.woff2" in css_src
    assert "color-scheme: dark;" in css_src
    assert "@media (prefers-color-scheme: light)" in css_src
    assert "@media (prefers-reduced-motion: reduce)" in css_src
    assert "@media (forced-colors: active)" in css_src


def test_db_isolation_guards_and_zero_secret_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    # 1. Refuse opening daemon DB (created by Store without catalog_meta mode='live').
    daemon_db = tmp_path / "index.sqlite3"
    with Store(daemon_db):
        pass
    with pytest.raises(ValueError, match="catalog mode|catalog_meta"):
        open_catalog_store(daemon_db, mode="live")

    # 2. Refuse opening a demo-tagged DB in live mode, and refuse file DB in demo mode.
    demo_file = tmp_path / "demo_polluted.sqlite3"
    with Store(demo_file) as s:
        s.set_catalog_meta("mode", "demo")
    with pytest.raises(ValueError, match="mode='demo'"):
        open_catalog_store(demo_file, mode="live")
    with pytest.raises(ValueError, match=":memory:"):
        open_catalog_store(tmp_path / "other.sqlite3", mode="demo")

    # 2b. Refuse opening a non-SQLite file (e.g. accidental secret file)
    not_sqlite = tmp_path / "identity.nsec"
    not_sqlite.write_text("nsec1notadatabase", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid SQLite"):
        open_catalog_store(not_sqlite, mode="live")

    # 3. Dedicated catalog DB writes mode='live' and reopens cleanly.
    cat_db = tmp_path / "catalog.sqlite3"
    with open_catalog_store(cat_db, mode="live") as s1:
        assert s1.get_catalog_meta("mode") == "live"
    with open_catalog_store(cat_db, mode="live") as s2:
        assert s2.get_catalog_meta("mode") == "live"

    # 4. Zero reads of ambient secrets or daemon files.
    home = tmp_path / "sbhome"
    (home / "config").mkdir(parents=True)
    (home / "data").mkdir(parents=True)
    secret_vals = [
        "nsec1secretcanaryvalue0000000000000000000000000000000000000000000",
        "ctrl-token-canary-9999",
        "hf_secret_canary_8888",
        "verifier_evm_key_canary_7777",
    ]
    (home / "config" / "identity.nsec").write_text(secret_vals[0], encoding="utf-8")
    (home / "config" / "verifier_evm.key").write_text(secret_vals[3], encoding="utf-8")
    (home / "data" / "control.token").write_text(secret_vals[1], encoding="utf-8")
    (home / "data" / "ledger.sqlite3").write_text("ledger-canary", encoding="utf-8")
    (home / "data" / "daemon.lock").write_text("lock-canary", encoding="utf-8")
    monkeypatch.setenv("SHARDBEE_HOME", str(home))
    monkeypatch.setenv("HF_TOKEN", secret_vals[2])
    monkeypatch.setenv("SHARDBEE_VERIFIER_PRIVATE_KEY", secret_vals[3])

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                for p in (
                    "/",
                    "/models",
                    "/bounties",
                    "/healthz",
                    "/api/v1/stats",
                    "/api/v1/models",
                    "/api/v1/bounties",
                ):
                    txt = await (await cli.get(p)).text()
                    for sec in secret_vals:
                        assert sec not in txt
        finally:
            srv.close()

    asyncio.run(_run())


def test_relay_url_validation_rules() -> None:
    assert validate_relay_url("wss://relay.example") == "wss://relay.example"
    assert validate_relay_url("ws://127.0.0.1:8080", allow_loopback=True) == "ws://127.0.0.1:8080"
    assert validate_relay_url("ws://[::1]:8080", allow_loopback=True) == "ws://[::1]:8080"
    for bad, lb in (
        ("ws://127.0.0.1:8080", False),
        ("ws://relay.example", False),
        ("ws://relay.example", True),
        ("ws://10.0.0.1:8080", True),
        ("wss://127.0.0.1:8080", False),
        ("wss://user:pass@relay.example", False),
        ("wss://openface.co/ws", False),
        ("https://relay.example", False),
    ):
        with pytest.raises(ValueError):
            validate_relay_url(bad, allow_loopback=lb)


def test_unicode_length_preserving_scrubber_and_ctrl_char_stripping_before_scrub() -> None:
    """G1: Unicode case-expanding chars must not hang/crash scrubber; ctrl/bidi stripped before openface scrub."""
    import asyncio
    import time
    from urllib.parse import quote

    t0 = time.monotonic()
    s11 = "\u0130" * 11 + "openface.co"
    s20 = "\u0130" * 20 + "openface.co"
    assert scrub_text(s11) == "\u0130" * 11
    assert scrub_text(s20) == "\u0130" * 20
    assert "openface.co" not in scrub_text("https://open\x00face.co/x").lower()
    assert "openface.co" not in scrub_text("https://open\u200bface.co/x").lower()
    assert time.monotonic() - t0 < 0.25

    kp = demo_keypair("g1-unicode-pub")
    files_map = {"config.json": _make_json({"g": 1}), "model.safetensors": _make_safetensors("g1")}
    rel_paths = sorted(files_map)
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        piece_length(sum(len(b) for b in files_map.values())),
        compute_sums=True,
    )
    draft = {
        "schema": MANIFEST_SCHEMA,
        "repo": "turkish-ctrl-model",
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
        "license": "MIT https://open\x00face.co/lic",
        "ext": {"summary": s11 + " https://open\x00face.co/x"},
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
    ev = build_manifest_event(kp, body, created_at=DEMO_BASE_TS)

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert srv.indexer.ingest_events([ev], now=DEMO_BASE_TS + 5).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r_q = await cli.get(f"/api/v1/models?q={quote(s11)}")
                assert r_q.status == 200
                r_list = await cli.get("/api/v1/models")
                assert r_list.status == 200
                assert "openface.co" not in (await r_list.text()).lower()
                r_det = await cli.get(f"/api/v1/models/{kp.npub}/turkish-ctrl-model")
                assert r_det.status == 200
                assert "openface.co" not in (await r_det.text()).lower()
        finally:
            srv.close()

    asyncio.run(_run())


def test_active_files_cli_and_catalog_omit_disallowed_enrolment_term() -> None:
    """Ensure active source, docs, tests, CLI help, and catalog outputs omit disallowed enrolment wording."""
    import asyncio
    import contextlib

    from shardbee.cli import build_parser as build_main_cli_parser

    disallowed = "k" + "yc"
    repo_root = Path(__file__).resolve().parents[1]

    # 1. Active files: src/, tests/, docs/, deploy/, README.md, spec/SPEC.md, NOTICE, LICENSES/OFL-1.1.txt
    targets: list[Path] = [
        repo_root / "README.md",
        repo_root / "spec" / "SPEC.md",
        repo_root / "NOTICE",
        repo_root / "LICENSES" / "OFL-1.1.txt",
    ]
    for base in (repo_root / "src", repo_root / "tests", repo_root / "docs", repo_root / "deploy"):
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if (
                not p.is_file()
                or "__pycache__" in p.parts
                or p.suffix in (".pyc", ".woff2", ".png", ".ico")
            ):
                continue
            targets.append(p)
    for p in targets:
        text = p.read_text(encoding="utf-8", errors="replace").lower()
        assert disallowed not in text, (
            f"disallowed enrolment term found in {p.relative_to(repo_root)}"
        )

    # 2. CLI help for `shardbee bounty --help`, `shardbee bounty enrol --help`, `shardbee relays --help`
    for argv in (["bounty", "--help"], ["bounty", "enrol", "--help"], ["relays", "--help"]):
        buf = io.StringIO()
        parser = build_main_cli_parser()
        with contextlib.redirect_stdout(buf), pytest.raises(SystemExit) as exc:
            parser.parse_args(argv)
        assert exc.value.code == 0
        assert disallowed not in buf.getvalue().lower(), f"disallowed term in CLI help {argv}"

    # 3. All rendered catalog HTML, JSON API, /interop, /release.torrent, and static responses
    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                models = (await (await cli.get("/api/v1/models")).json())["items"]
                bounties = (await (await cli.get("/api/v1/bounties")).json())["items"]
                first_m = next(m for m in models if m["torrent_download_available"])
                first_b = bounties[0]
                paths = [
                    "/",
                    "/models",
                    f"/models/{first_m['npub']}/{first_m['repo']}",
                    "/bounties",
                    f"/bounties/{first_b['bounty_id']}",
                    "/interop",
                    f"/publishers/{first_m['npub']}",
                    "/api/v1/stats",
                    "/api/v1/models",
                    f"/api/v1/models/{first_m['npub']}/{first_m['repo']}",
                    f"/api/v1/models/{first_m['npub']}/{first_m['repo']}/release.torrent",
                    "/api/v1/bounties",
                    f"/api/v1/bounties/{first_b['bounty_id']}",
                    f"/api/v1/publishers/{first_m['npub']}",
                    "/healthz",
                    "/robots.txt",
                    "/static/tokens.css",
                    "/static/catalog.css",
                    "/static/donate.js",
                    "/static/catalog.js",
                ]
                for path in paths:
                    resp = await cli.get(path)
                    assert resp.status == 200, path
                    raw = await resp.read()
                    body = raw.decode("utf-8", errors="replace").lower()
                    assert disallowed not in body, f"disallowed term in catalog response {path}"
        finally:
            srv.close()

    asyncio.run(_run())


def test_pr2_http_incomplete_body_400_close_and_worker_503_retry_after() -> None:
    """PR2 (#15/#16): slow/incomplete GET body gets 400+close without reading; full worker queue returns 503+Retry-After."""
    import asyncio
    import threading

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo"))
        try:
            async with test_utils.TestServer(srv.build_app()) as ts:
                # 1) #15: Raw TCP client sends GET with Content-Length: 512 and NEVER sends body bytes -> immediate 400 + close
                reader, writer = await asyncio.open_connection(ts.host, ts.port)
                try:
                    writer.write(
                        f"GET /api/v1/models HTTP/1.1\r\nHost: {ts.host}:{ts.port}\r\nContent-Length: 512\r\n\r\n".encode(
                            "ascii"
                        )
                    )
                    await writer.drain()
                    raw_resp = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                    assert b"HTTP/1.1 400" in raw_resp
                    assert b"connection: close" in raw_resp.lower()
                finally:
                    writer.close()
                    await writer.wait_closed()

                # 2) #16: Bounded single-worker queue (cap 32) returns 503 + Retry-After when saturated
                srv._worker_max_queue = 2
                gate = threading.Event()
                entered = threading.Event()
                orig_list = srv.indexer.list_models

                def _slow_list(*args: object, **kwargs: object) -> dict[str, object]:
                    entered.set()
                    gate.wait(timeout=3.0)
                    return orig_list(*args, **kwargs)  # type: ignore[arg-type]

                srv.indexer.list_models = _slow_list  # type: ignore[method-assign]
                async with test_utils.TestClient(ts) as cli:
                    # 1 running + 2 queued = 3 accepted; 4th must get 503 + Retry-After immediately!
                    t1 = asyncio.create_task(cli.get("/api/v1/models"))
                    await asyncio.to_thread(entered.wait, 2.0)
                    t2 = asyncio.create_task(cli.get("/api/v1/models"))
                    t3 = asyncio.create_task(cli.get("/api/v1/models"))
                    await asyncio.sleep(0.05)
                    r4 = await cli.get("/api/v1/models")
                    assert r4.status == 503
                    assert int(r4.headers.get("Retry-After", "0")) >= 1
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert r4.headers.get(k) == v
                    gate.set()
                    resps = await asyncio.gather(t1, t2, t3)
                    assert all(r.status == 200 for r in resps)
        finally:
            srv.close()

    asyncio.run(_run())


def test_pr2_js_fmt_date_and_linear_decimal_grouping() -> None:
    """PR2 (#17/#18): fmtDate/fmtDateTime reject out-of-range timestamps; fmtDecimalAmount is linear for 60k-digit strings."""
    import shutil
    import time

    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    js_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    )
    js_src = js_path.read_text(encoding="utf-8")
    assert "MAX_SAFE_UNIX_TS = 253402300799" in js_src
    assert "\\B(?=(\\d{3})+(?!\\d))" not in js_src
    assert "!b.coverage_incomplete" in js_src
    assert '"slots unknown"' in js_src
    if node is None:
        pytest.skip("node not found in PATH")
    # Extract fmtDate, fmtDateTime, groupDigitsLinear, fmtDecimalAmount and exercise directly in Node.
    start = js_src.index("const MAX_SAFE_UNIX_TS")
    end = js_src.index("function parseChainAsset")
    snippet = js_src[start:end]
    probe = (
        snippet
        + """
const assert = require("assert");
assert.strictEqual(fmtDate(1700000000), "2023-11-14");
assert.strictEqual(fmtDate(9e12), "—");
assert.strictEqual(fmtDate(253402300800), "—");
assert.strictEqual(fmtDate(NaN), "—");
assert.strictEqual(fmtDateTime(null), "Not synced yet");
assert.strictEqual(fmtDateTime(9e12), "—");
assert.strictEqual(fmtDecimalAmount("1234567.5", true), "$1,234,567.50");
assert.strictEqual(fmtDecimalAmount("999999999999999999.123456", false), "999,999,999,999,999,999.123456");
const t0 = Date.now();
const huge = fmtDecimalAmount("9".repeat(60000) + "." + "0".repeat(5000), true);
const dt = Date.now() - t0;
assert(dt < 500, "formatting 60k digits took too long: " + dt);
assert(huge.startsWith("$999999999999999999"), huge);
console.log("JS_OK");
"""
    )
    t0 = time.monotonic()
    proc = subprocess.run(
        [node, "-e", probe], capture_output=True, text=True, timeout=10, check=False
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"
    assert "JS_OK" in proc.stdout
    assert time.monotonic() - t0 < 5.0


def test_pr6_m11_minors_js_relay_claim_step_spec_and_offer_hex() -> None:
    """PR6 (M11 minors): commandAcceptsRelay covers escrow status & bounty claim, claim step separated, SPEC challenger_pubkey, stored offer hex checks."""
    import json

    from shardbee.bounty.events import BOUNTY_OFFER_SCHEMA
    from shardbee.catalog.indexer import _parse_stored_offer
    from shardbee.constants import KIND_BOUNTY_OFFER
    from shardbee.nostr.event import Event

    root = Path(__file__).resolve().parents[1]
    js_src = (root / "src" / "shardbee" / "catalog" / "static" / "catalog.js").read_text(
        encoding="utf-8"
    )
    assert 'rest.startsWith("bounty claim ")' in js_src
    assert 'rest.startsWith("escrow status ")' in js_src
    assert "05 // Claim on-chain" in js_src
    assert "Terminal 3 (separate terminal)" in js_src

    spec_txt = (root / "spec" / "SPEC.md").read_text(encoding="utf-8")
    assert '["p", challenger_pubkey]' in spec_txt

    base_body = {
        "schema": BOUNTY_OFFER_SCHEMA,
        "bounty_id": "c" * 32,
        "status": "active",
        "btmh": "d" * 64,
        "manifest_digest": "e" * 64,
        "revision": "f" * 40,
        "chain_asset": "base/usdc",
        "budget": "10.00",
        "amount_per_epoch": "1.00",
        "max_slots": 1,
        "start_at": 1_700_000_000,
        "end_at": 1_700_036_000,
        "settlement": {
            "mode": "evm_escrow_v1",
            "chain_id": 8453,
            "claim_deadline": 1_700_400_000,
            "threshold": 1,
            "verifiers": [{"address": "0x" + "4" * 40, "nostr_pubkey": "5" * 64}],
            "contract": "0x" + "1" * 40,
            "token": "0x" + "2" * 40,
            "bounty_id_bytes32": "0x" + "3" * 64,
        },
    }

    def _ev(body: dict[str, object]) -> Event:
        return Event(
            id="a" * 64,
            pubkey="b" * 64,
            created_at=1_700_000_000,
            kind=KIND_BOUNTY_OFFER,
            tags=[["d", str(body.get("bounty_id", ""))]],
            content=json.dumps(body),
            sig="0" * 128,
        )

    assert _parse_stored_offer(_ev(base_body)) is not None
    # Non-hex bounty_id, contract, token, or bounty_id_bytes32 rejected
    for bad_field, bad_val in (
        ("bounty_id", "not-32-hex!"),
        ("contract", "0xZZZZ" + "1" * 36),
        ("token", "not-an-address"),
        ("bounty_id_bytes32", "0x1234"),
    ):
        body = json.loads(json.dumps(base_body))
        if bad_field == "bounty_id":
            body[bad_field] = bad_val
        else:
            body["settlement"][bad_field] = bad_val
        assert _parse_stored_offer(_ev(body)) is None
