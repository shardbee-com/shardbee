"""Tests for /llms.txt rendering, CLI parity, host/copy guards, and off-worker caching."""

from __future__ import annotations

import asyncio
import io
import re
import shlex
import threading
from typing import Any
from urllib.parse import urlparse

from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.llms import render_llms_txt
from shardbee.catalog.server import CatalogServer
from shardbee.cli import build_parser
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.manifest import (
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length


def _make_manifest(kp: KeyPair, repo: str, *, seed: str = "llms") -> tuple[Event, dict[str, Any]]:
    files_map = {
        "config.json": _make_json({"seed": seed}),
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
        "torrent_file": make_torrent_file_entry(raw_t),
        "web_seeds": [],
        "trackers": [],
    }
    return build_manifest_event(kp, body, created_at=DEMO_BASE_TS), body


def test_llms_txt_structure_cli_parity_hosts_and_copy_guards() -> None:
    stats_full = {
        "models": 12,
        "selected_verified_models": 10,
        "scrape_enabled": True,
        "live_models": 8,
        "total_bytes": 5 * 1024**3,
        "open_bounties": 2,
    }
    txt = render_llms_txt(
        public_url="https://shardbee.com",
        stats=stats_full,
        external_trackers=False,
    )

    # Starts with one H1, then a blockquote
    non_empty = [ln for ln in txt.splitlines() if ln.strip()]
    assert non_empty[0] == "# ShardBee"
    assert non_empty[1].startswith("> ")
    assert sum(1 for ln in txt.splitlines() if ln.startswith("# ")) == 1

    # Human-readable size and live counts
    assert "- Models: 12" in txt
    assert "- Models with checked torrents: 10" in txt
    assert "- Models seeded right now on ShardBee's tracker: 8" in txt
    assert "- Total indexed size: 5.0 GiB" in txt
    assert "- Open seeding bounties: 2" in txt
    assert "## Feed" in txt
    assert (
        "- [New releases (Atom)](https://shardbee.com/feed.atom): same items and parameters as the RSS feed"
        in txt
    )
    assert (
        "- [New releases (JSON Feed)](https://shardbee.com/feed.json): same items and parameters as the RSS feed"
        in txt
    )
    assert "## Optional" in txt
    assert "[Sitemap](https://shardbee.com/sitemap.xml)" in txt

    # Every 4-space indented shardbee command parses with build_parser()
    parser = build_parser()
    cmd_lines: list[str] = []
    for raw_ln in txt.splitlines():
        if not raw_ln.startswith("    "):
            continue
        cmd = raw_ln.strip()
        m_eval = re.fullmatch(r'eval "\$\((.+)\)"', cmd)
        if m_eval:
            cmd = m_eval.group(1)
        if cmd.startswith("shardbee "):
            cmd_lines.append(cmd)
            tokens = shlex.split(cmd)
            assert tokens[0] == "shardbee"
            assert parser.parse_args(tokens[1:]) is not None, cmd
    assert len(cmd_lines) >= 6

    # keygen comes before publish and import
    keygen_idx = next(i for i, c in enumerate(cmd_lines) if c.startswith("shardbee keygen"))
    publish_idx = next(i for i, c in enumerate(cmd_lines) if c.startswith("shardbee publish"))
    import_idx = next(i for i, c in enumerate(cmd_lines) if c.startswith("shardbee import"))
    assert keygen_idx < publish_idx
    assert keygen_idx < import_idx

    # Only ShardBee hosts appear in URLs
    urls = re.findall(r"(?:https?|wss?)://[^\s)>]+", txt)
    assert urls
    for u in urls:
        host = (urlparse(u).hostname or "").lower()
        assert host == "shardbee.com" or host.endswith(".shardbee.com"), u

    # Copy guards: no banned terms, no bounty enrollment command, no obsolete single-l spelling
    low = txt.lower()
    assert ("k" + "yc") not in low
    assert "runs on" not in low
    assert "files verified" not in low
    assert "torrent-verified" not in low
    assert "bounty enroll" not in low
    assert "bounty enrol" not in low
    assert re.search(r"\benrol(?:s|ed|ing|ment|ments)?\b", low) is None
    assert "enrollment" in low

    # Without public_url: relative links, no Feed or Optional/Sitemap sections; zero total_bytes and scrape off omit lines
    txt_rel = render_llms_txt(
        public_url=None,
        stats={
            "models": 0,
            "selected_verified_models": 0,
            "scrape_enabled": False,
            "live_models": 3,
            "total_bytes": 0,
            "open_bounties": 0,
        },
        external_trackers=False,
    )
    assert "[Models](/models)" in txt_rel
    assert "## Feed" not in txt_rel
    assert "/feed.xml" not in txt_rel
    assert "/feed.atom" not in txt_rel
    assert "/feed.json" not in txt_rel
    assert "## Optional" not in txt_rel
    assert "/sitemap.xml" not in txt_rel
    assert "Total indexed size:" not in txt_rel
    assert "Models seeded right now" not in txt_rel

    # External trackers wording applies to both seeded-right-now and needs-seeders lines
    txt_ext = render_llms_txt(
        public_url="https://shardbee.com",
        stats=stats_full,
        external_trackers=True,
    )
    assert "- Models seeded right now on the trackers this catalog checks: 8" in txt_ext
    assert "releases with 2 or fewer seeders on the trackers this catalog checks" in txt_ext


def test_llms_txt_http_demo_404_and_warm_off_worker_bypass() -> None:
    kp = demo_keypair("llms-http")
    ev, body = _make_manifest(kp, "org/llms-model")

    async def _run() -> None:
        # Demo mode -> 404 plain text
        srv_demo = CatalogServer(
            CatalogConfig(mode="demo", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                r = await cli.get("/llms.txt")
                assert r.status == 404
                assert r.content_type == "text/plain"
        finally:
            srv_demo.close()

        # Live mode: warm overview cache bypasses blocked worker
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: float(DEMO_BASE_TS + 100),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv.indexer.ingest_events([ev], now=DEMO_BASE_TS + 100).accepted == 1
            srv.store.upsert_swarm_stats(
                btih=body["torrents"][0]["btih"],
                seeders=2,
                leechers=0,
                completed=0,
                checked_at=float(DEMO_BASE_TS + 90),
                trackers_ok=1,
                trackers_total=1,
                scrape_status="ok",
            )
            srv.indexer.warm_home_caches()
            assert srv.indexer.cached_overview() is not None

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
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

                    r_warm = await asyncio.wait_for(cli.get("/llms.txt"), timeout=2.0)
                    assert r_warm.status == 200
                    assert r_warm.headers["Content-Type"] == "text/plain; charset=utf-8"
                    assert r_warm.headers["Cache-Control"] == "public, max-age=300"
                    txt = await r_warm.text()
                    assert txt.startswith("# ShardBee\n")
                    assert "- Models: 1" in txt
                    assert "- Models seeded right now on ShardBee's tracker: 1" in txt
                finally:
                    gate.set()
                    await blocker
                    srv.indexer.list_models = orig_list  # type: ignore[method-assign]
        finally:
            srv.close()

    asyncio.run(_run())
