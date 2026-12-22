"""Tests for the RSS 2.0 feed endpoint, filtering, XML escaping, caching, and autodiscovery."""

from __future__ import annotations

import asyncio
import hashlib
import io
import threading
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import unquote

from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.feed import render_feed
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.constants import (
    MANIFEST_SCHEMA,
    PRIMARY_TRACKER_ANNOUNCE,
    PROFILE_NATIVE,
    PROFILE_PF_HYBRID,
)
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    hash_sources_once,
    piece_length,
    profile_torrent_name,
)


def _make_feed_manifest(
    kp: KeyPair,
    repo: str,
    *,
    seed: str,
    created_at: int = DEMO_BASE_TS,
    inline: bool = True,
    hf_repo: str | None = None,
    summary: str | None = None,
    license_spdx: str = "apache-2.0",
    trackers: list[str] | None = None,
) -> tuple[Event, dict[str, Any]]:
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
        "license": license_spdx,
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
    if summary is not None:
        draft["ext"] = {"summary": summary}
    if hf_repo is not None:
        h = hashlib.sha256(f"hf:{repo}:{seed}".encode()).hexdigest()[:40]
        draft["hf_origin"] = {"repo": hf_repo, "commit": h}
        rev = h
        profile = PROFILE_PF_HYBRID
        t_name = profile_torrent_name(profile, repo=hf_repo, revision=rev)
    else:
        rev = derive_native_revision(draft)
        profile = PROFILE_NATIVE
        t_name = profile_torrent_name(profile, repo=repo, revision=rev)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(t_name, hashed, list(trackers or []))
    tf = make_torrent_file_entry(raw_t) if inline else {"sha256": hashlib.sha256(raw_t).hexdigest()}
    body: dict[str, Any] = {
        **draft,
        "revision": rev,
        "torrents": [
            {
                "role": "own",
                "profile": profile,
                "btih": btih,
                "btmh": btmh,
                "piece_length": plen,
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": tf,
        "web_seeds": [],
        "trackers": list(trackers or []),
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body


def test_feed_filtering_exclusions_boundary_origin_and_magnet_tracker_order() -> None:
    kp = demo_keypair("feed-main")
    now = DEMO_BASE_TS + 5000

    # 1) Checked native release with stored inline torrent (exact 25e9 boundary simulated below)
    ev_ok, b_ok = _make_feed_manifest(
        kp,
        "org/exact-25gb",
        seed="ok25",
        created_at=now - 100,
        summary="Clean checked model.",
    )
    # 2) Checked HF release with stored inline torrent (origin=huggingface)
    ev_hf, _ = _make_feed_manifest(
        kp,
        "org/hf-model",
        seed="hf1",
        created_at=now - 90,
        hf_repo="org/hf-model",
    )
    # 3) Over 25e9 bytes (25_000_000_001)
    ev_over, _ = _make_feed_manifest(kp, "org/over-25gb", seed="ov", created_at=now - 80)
    # 4) Signature-only (unverified, no stored torrent)
    ev_sig, _ = _make_feed_manifest(
        kp,
        "org/sig-only",
        seed="sig",
        created_at=now - 70,
        inline=False,
        trackers=["https://other.tracker.example/announce", PRIMARY_TRACKER_ANNOUNCE],
    )
    # 5) Verified in DB but role='pf' (must be excluded when capped!)
    ev_pf, _ = _make_feed_manifest(kp, "org/pf-reuse", seed="pf", created_at=now - 60)
    # 6) Verified in DB but no stored torrent (has_inline_torrent=0 and no blob)
    ev_nostore, _ = _make_feed_manifest(
        kp, "org/no-stored-torrent", seed="nst", created_at=now - 50, inline=False
    )
    # 7) ext-btv1 magnet-only (unknown size, academic_torrents origin) with ShardBee tracker listed second
    ext_btih = hashlib.sha256(b"feed-ext-magnet").hexdigest()[:40]
    ev_ext, _ = build_ext_v1_manifest(
        kp,
        repo="org/ext-magnet",
        btih=ext_btih,
        license_spdx="mit",
        files=[],
        trackers=["udp://other.tracker.example:6969/announce", PRIMARY_TRACKER_ANNOUNCE],
        ext={
            "source": "academic_torrents",
            "source_url": f"https://academictorrents.com/details/{ext_btih}",
        },
        created_at=now - 40,
    )

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                public_url="https://shardbee.com",
                trusted_crawlers=frozenset({kp.pubkey_hex}),
            ),
            clock=lambda: float(now),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            all_evs = [ev_ok, ev_hf, ev_over, ev_sig, ev_pf, ev_nostore, ev_ext]
            assert srv.indexer.ingest_events(all_evs, now=now).accepted == len(all_evs)

            # Set exact size boundary (25e9 vs 25e9 + 1), pf role, and verified-without-torrent cases directly in SQLite
            with srv.store._lock, srv.store._conn:
                srv.store._conn.execute(
                    "UPDATE manifests SET total_bytes=? WHERE event_id=?",
                    (25_000_000_000, ev_ok.id),
                )
                srv.store._conn.execute(
                    "UPDATE manifests SET total_bytes=? WHERE event_id=?",
                    (25_000_000_001, ev_over.id),
                )
                srv.store._conn.execute(
                    "UPDATE manifests SET role='pf' WHERE event_id=?",
                    (ev_pf.id,),
                )
                srv.store._conn.execute(
                    "UPDATE manifests SET verified=1 WHERE event_id=?",
                    (ev_nostore.id,),
                )

            # Add fresh seeder stats to prove NO seeder count ever appears in the feed XML
            srv.store.upsert_swarm_stats(
                btih=b_ok["torrents"][0]["btih"],
                seeders=42,
                leechers=7,
                completed=99,
                checked_at=float(now - 5),
                trackers_ok=1,
                trackers_total=1,
                scrape_status="ok",
            )

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Default capped feed (max_gb=25): includes exact 25e9 and hf-model; excludes over-25gb, sig-only, pf, no-stored-torrent, ext-btv1
                r = await cli.get("/feed.xml")
                assert r.status == 200
                assert r.headers["Content-Type"] == "application/rss+xml; charset=utf-8"
                assert r.headers["Cache-Control"] == "public, max-age=60"
                xml_bytes = await r.read()
                xml_text = xml_bytes.decode("utf-8")
                assert "lastBuildDate" not in xml_text
                assert "seeder" not in xml_text.lower()

                root = ET.fromstring(xml_bytes)
                assert root.tag == "rss"
                chan = root.find("channel")
                assert chan is not None
                assert chan.find("lastBuildDate") is None
                items = chan.findall("item")
                titles = [it.findtext("title") or "" for it in items]
                assert len(items) == 2
                assert any(t.startswith("org/exact-25gb [") for t in titles)
                assert any(t.startswith("org/hf-model [") for t in titles)
                for it in items:
                    encs = it.findall("enclosure")
                    assert len(encs) == 1
                    assert encs[0].attrib["type"] == "application/x-bittorrent"
                    assert encs[0].attrib["length"] == "0"
                    assert "/release.torrent?rev=" in encs[0].attrib["url"]
                    guid = it.find("guid")
                    assert guid is not None and guid.attrib.get("isPermaLink") == "false"

                # Missing summary leaves no trailing space/text on org/hf-model
                hf_item = next(
                    it for it in items if (it.findtext("title") or "").startswith("org/hf-model")
                )
                hf_desc = hf_item.findtext("description") or ""
                assert hf_desc.endswith("files."), repr(hf_desc)

                # Capped feed with origin=huggingface keeps only hf-model
                r_hf = await cli.get("/feed.xml?origin=huggingface")
                assert r_hf.status == 200
                hf_root = ET.fromstring(await r_hf.read())
                hf_items = hf_root.findall("./channel/item")
                assert len(hf_items) == 1
                assert (hf_items[0].findtext("title") or "").startswith("org/hf-model")

                # Uncapped feed (max_gb=0): includes all 7 (magnet enclosures for sig-only/ext-btv1/no-stored-torrent, .torrent when stored)
                r_un = await cli.get("/feed.xml?max_gb=0")
                assert r_un.status == 200
                un_root = ET.fromstring(await r_un.read())
                un_items = un_root.findall("./channel/item")
                assert len(un_items) == 7

                # Magnet-only ext-btv1 with origin=academic_torrents is nonempty and lists ShardBee tracker FIRST
                r_ext = await cli.get("/feed.xml?max_gb=0&origin=academic_torrents")
                assert r_ext.status == 200
                ext_root = ET.fromstring(await r_ext.read())
                ext_items = ext_root.findall("./channel/item")
                assert len(ext_items) == 1
                ext_enc = ext_items[0].find("enclosure")
                assert ext_enc is not None
                mag = ext_enc.attrib["url"]
                assert mag.startswith("magnet:?")
                assert ext_enc.attrib["type"] == "application/x-bittorrent"
                trs = [
                    unquote(part.split("=", 1)[1])
                    for part in mag.split("&")
                    if part.startswith("tr=")
                ]
                assert trs[0] == PRIMARY_TRACKER_ANNOUNCE
                assert "Magnet only." in (ext_items[0].findtext("description") or "")
                assert "This torrent may include extra files; review them before opening." in (
                    ext_items[0].findtext("description") or ""
                )

                # pf role in uncapped feed carries the extra-files warning
                pf_item = next(
                    it for it in un_items if (it.findtext("title") or "").startswith("org/pf-reuse")
                )
                assert "This torrent may include extra files; review them before opening." in (
                    pf_item.findtext("description") or ""
                )

                # Distinct revisions produce distinct, stable GUIDs
                ev_ok_r2, b_ok_r2 = _make_feed_manifest(
                    kp, "org/exact-25gb", seed="ok25-r2", created_at=now - 10
                )
                assert srv.indexer.ingest_events([ev_ok_r2], now=now).accepted == 1
                r_r2 = await cli.get("/feed.xml")
                r2_items = ET.fromstring(await r_r2.read()).findall("./channel/item")
                guid_r1 = next(
                    it.findtext("guid")
                    for it in items
                    if (it.findtext("title") or "").startswith("org/exact-25gb")
                )
                guid_r2 = next(
                    it.findtext("guid")
                    for it in r2_items
                    if (it.findtext("title") or "").startswith("org/exact-25gb")
                )
                assert guid_r1 != guid_r2
                assert guid_r2 == f"shardbee:{kp.pubkey_hex}:org/exact-25gb:{b_ok_r2['revision']}"
        finally:
            srv.close()

    asyncio.run(_run())


def test_feed_xml_escaping_percent_encoding_errors_demo_cache_and_autodiscovery() -> None:
    # 1) Direct XML escaping, control-char stripping, and path-segment percent encoding
    raw_xml = render_feed(
        public_url="https://shardbee.com",
        items=[
            {
                "pubkey": "a" * 64,
                "npub": "npub1test0000000000",
                "repo": "org/model+v1 2&3",
                "revision": "b" * 40,
                "total_bytes": 1_500_000,
                "file_count": 2,
                "pull_supported": True,
                "torrent_download_available": True,
                "magnet_uri": "magnet:?xt=urn:btih:" + "b" * 40,
                "verification_label": "Torrent checked",
                "license": 'MIT & <script>"bad"</script>\x00\x0b',
                "summary": "Safe <tag> & \"quotes\" 'apos' \x00\x0c summary",
                "role": "own",
                "added_at": DEMO_BASE_TS,
            }
        ],
        max_gb=25,
    )
    root = ET.fromstring(raw_xml)
    it = root.find("./channel/item")
    assert it is not None
    assert it.findtext("link") == (
        "https://shardbee.com/models/npub1test0000000000/org/model%2Bv1%202%263?rev=" + "b" * 40
    )
    enc = it.find("enclosure")
    assert enc is not None
    assert enc.attrib["url"] == (
        "https://shardbee.com/api/v1/models/npub1test0000000000/org/model%2Bv1%202%263/release.torrent?rev="
        + "b" * 40
    )
    desc = it.findtext("description") or ""
    assert "<script>" in desc and '"quotes"' in desc and "\x00" not in desc and "\x0b" not in desc

    # 2) HTTP validation, demo/no-public-url 404, warm off-worker hit, TTL/ingest invalidation, 32-entry cap, autodiscovery
    kp = demo_keypair("feed-cache")
    now = [float(DEMO_BASE_TS + 8000)]
    ev1, _ = _make_feed_manifest(kp, "org/cache-m1", seed="cm1", created_at=int(now[0]) - 20)

    async def _run() -> None:
        # Demo mode -> 404 + no alternate link / data-feed-url / footer RSS
        srv_demo = CatalogServer(
            CatalogConfig(mode="demo", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                rf = await cli.get("/feed.xml")
                assert rf.status == 404
                assert rf.content_type == "text/plain"
                home_html = await (await cli.get("/")).text()
                assert 'type="application/rss+xml"' not in home_html
                assert "data-feed-url=" not in home_html
                assert '<a href="/feed.xml">RSS</a>' not in home_html
        finally:
            srv_demo.close()

        # Live without public_url -> 404 + no alternate link / data-feed-url / footer RSS
        srv_nopub = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url=None),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_nopub.build_app())) as cli:
                rf = await cli.get("/feed.xml")
                assert rf.status == 404
                assert rf.content_type == "text/plain"
                home_html = await (await cli.get("/")).text()
                assert 'type="application/rss+xml"' not in home_html
                assert "data-feed-url=" not in home_html
                assert '<a href="/feed.xml">RSS</a>' not in home_html
        finally:
            srv_nopub.close()

        # Live with public_url
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: now[0],
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv.indexer.ingest_events([ev1], now=int(now[0])).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Autodiscovery + data-feed-url + plain footer RSS link (no data-nav)
                home_html = await (await cli.get("/")).text()
                assert (
                    '<link rel="alternate" type="application/rss+xml" '
                    'title="ShardBee: new model releases" href="https://shardbee.com/feed.xml">'
                    in home_html
                )
                assert 'data-feed-url="https://shardbee.com/feed.xml"' in home_html
                assert '<a href="/feed.xml">RSS</a>' in home_html

                # 400s are plain text
                for bad_qs in (
                    "origin=invalid",
                    "max_gb=-1",
                    "max_gb=100001",
                    "limit=0",
                    "limit=51",
                    "limit=abc",
                ):
                    rb = await cli.get(f"/feed.xml?{bad_qs}")
                    assert rb.status == 400, bad_qs
                    assert rb.content_type == "text/plain", bad_qs

                # Warm cache entry, then block the worker thread and verify warm hit completes immediately
                r1 = await cli.get("/feed.xml")
                assert r1.status == 200
                body1 = await r1.read()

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

                    r_warm = await asyncio.wait_for(cli.get("/feed.xml"), timeout=2.0)
                    assert r_warm.status == 200
                    assert await r_warm.read() == body1
                finally:
                    gate.set()
                    await blocker
                    srv.indexer.list_models = orig_list  # type: ignore[method-assign]

                # 60 s expiry invalidates cache
                feed_calls = 0
                orig_feed = srv.indexer.list_feed_items

                def _spy_feed(*a: Any, **kw: Any) -> list[dict[str, Any]]:
                    nonlocal feed_calls
                    feed_calls += 1
                    return orig_feed(*a, **kw)

                srv.indexer.list_feed_items = _spy_feed  # type: ignore[method-assign]
                try:
                    now[0] += 30.0
                    assert (await cli.get("/feed.xml")).status == 200
                    assert feed_calls == 0

                    now[0] += 31.0
                    assert (await cli.get("/feed.xml")).status == 200
                    assert feed_calls == 1

                    # New ingest invalidates immediately
                    ev2, _ = _make_feed_manifest(
                        kp, "org/cache-m2", seed="cm2", created_at=int(now[0]) - 5
                    )
                    assert srv.indexer.ingest_events([ev2], now=int(now[0])).accepted == 1
                    r_new = await cli.get("/feed.xml")
                    assert r_new.status == 200
                    assert feed_calls == 2
                    assert b"org/cache-m2" in await r_new.read()
                finally:
                    srv.indexer.list_feed_items = orig_feed  # type: ignore[method-assign]

                # LRU cap never exceeds 32 entries
                for i in range(40):
                    ri = await cli.get(f"/feed.xml?q=item{i}")
                    assert ri.status == 200
                assert len(srv._feed_cache) == 32

                # Feed requested while worker queue is full -> plain-text 503 with Retry-After
                srv._worker_max_queue = 0
                gate2 = threading.Event()
                entered2 = threading.Event()
                orig_list2 = srv.indexer.list_models

                def _block2(*a: Any, **kw: Any) -> dict[str, Any]:
                    entered2.set()
                    gate2.wait(timeout=5.0)
                    return orig_list2(*a, **kw)

                srv.indexer.list_models = _block2  # type: ignore[method-assign]
                try:
                    blk = asyncio.create_task(cli.get("/api/v1/models?limit=24"))
                    assert await asyncio.to_thread(entered2.wait, 2.0)
                    r503 = await cli.get("/feed.xml?q=uncached-503-miss")
                    assert r503.status == 503
                    assert r503.content_type == "text/plain"
                    assert int(r503.headers.get("Retry-After", "0")) >= 1
                finally:
                    gate2.set()
                    await blk
                    srv.indexer.list_models = orig_list2  # type: ignore[method-assign]
        finally:
            srv.close()

    asyncio.run(_run())
