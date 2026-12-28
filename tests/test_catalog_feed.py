"""Tests for the RSS 2.0 feed endpoint, filtering, XML escaping, caching, and autodiscovery."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import threading
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import unquote

from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.feed import render_atom, render_feed, render_json_feed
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


_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_ATOM_NS = "http://www.w3.org/2005/Atom"


def _atom_tag(local: str) -> str:
    return f"{{{_ATOM_NS}}}{local}"


def test_rss_bytes_unchanged() -> None:
    """Compare render_feed output byte-for-byte against the pre-refactor golden document."""
    items = [
        {
            "pubkey": "a" * 64,
            "npub": "npub1feedgold00000000",
            "repo": "org/model-a",
            "revision": "1" * 40,
            "total_bytes": 1_500_000,
            "file_count": 1,
            "pull_supported": True,
            "torrent_download_available": True,
            "magnet_uri": "magnet:?xt=urn:btih:" + "1" * 40,
            "verification_label": "Torrent checked",
            "license": "apache-2.0",
            "summary": 'Fast & <small> "alpha" model.',
            "role": "own",
            "added_at": 1735689600,
        },
        {
            "pubkey": "b" * 64,
            "npub": "npub1feedgold11111111",
            "repo": "org/ext-b",
            "revision": "2" * 40,
            "total_bytes": None,
            "file_count": 0,
            "pull_supported": False,
            "torrent_download_available": False,
            "magnet_uri": (
                "magnet:?xt=urn:btih:"
                + "2" * 40
                + "&tr=https%3A%2F%2Ftracker.shardbee.com%2Fannounce"
            ),
            "verification_label": "Older torrent · magnet only",
            "license": "mit",
            "summary": "",
            "role": "ext",
            "added_at": 1735686000,
        },
        {
            "pubkey": "c" * 64,
            "npub": "npub1feedgold22222222",
            "repo": "org/no-url",
            "revision": "3" * 40,
            "total_bytes": 100,
            "file_count": 1,
            "pull_supported": True,
            "torrent_download_available": False,
            "magnet_uri": "",
            "verification_label": "Torrent checked",
            "license": "mit",
            "summary": "Skipped because no download URL.",
            "role": "own",
            "added_at": 1735682400,
        },
    ]
    expected = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<rss version="2.0">\n'
        b"  <channel>\n"
        b"    <title>ShardBee: new Open-Weight model releases</title>\n"
        b"    <link>https://shardbee.com/models</link>\n"
        b"    <description>New Open-Weight models on ShardBee. Only torrent-checked releases up to 25 GB each. Change the limit with max_gb; max_gb=0 removes it.</description>\n"
        b"    <language>en</language>\n"
        b"    <item>\n"
        b"      <title>org/model-a [1.4 MiB]</title>\n"
        b"      <link>https://shardbee.com/models/npub1feedgold00000000/org/model-a?rev=1111111111111111111111111111111111111111</link>\n"
        b'      <guid isPermaLink="false">shardbee:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:org/model-a:1111111111111111111111111111111111111111</guid>\n'
        b"      <pubDate>Wed, 01 Jan 2025 00:00:00 GMT</pubDate>\n"
        b'      <description>Torrent checked \xc2\xb7 apache-2.0 \xc2\xb7 1 file. Fast &amp; &lt;small&gt; "alpha" model.</description>\n'
        b'      <enclosure url="https://shardbee.com/api/v1/models/npub1feedgold00000000/org/model-a/release.torrent?rev=1111111111111111111111111111111111111111" length="0" type="application/x-bittorrent"/>\n'
        b"    </item>\n"
        b"    <item>\n"
        b"      <title>org/ext-b [Size unknown]</title>\n"
        b"      <link>https://shardbee.com/models/npub1feedgold11111111/org/ext-b?rev=2222222222222222222222222222222222222222</link>\n"
        b'      <guid isPermaLink="false">shardbee:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:org/ext-b:2222222222222222222222222222222222222222</guid>\n'
        b"      <pubDate>Tue, 31 Dec 2024 23:00:00 GMT</pubDate>\n"
        b"      <description>Older torrent \xc2\xb7 magnet only \xc2\xb7 mit \xc2\xb7 Magnet only. This torrent may include extra files; review them before opening.</description>\n"
        b'      <enclosure url="magnet:?xt=urn:btih:2222222222222222222222222222222222222222&amp;tr=https%3A%2F%2Ftracker.shardbee.com%2Fannounce" length="0" type="application/x-bittorrent"/>\n'
        b"    </item>\n"
        b"  </channel>\n"
        b"</rss>\n"
    )
    assert render_feed(public_url="https://shardbee.com", items=items, max_gb=25) == expected


def test_atom_is_valid() -> None:
    # 1. Empty feed
    empty_bytes = render_atom(
        public_url="https://shardbee.com",
        self_url="https://shardbee.com/feed.atom",
        items=[],
        max_gb=25,
    )
    empty_root = ET.fromstring(empty_bytes)
    assert empty_root.tag == _atom_tag("feed")
    assert empty_root.attrib.get("{http://www.w3.org/XML/1998/namespace}lang") == "en"
    assert empty_root.findtext(_atom_tag("id")) == "https://shardbee.com/feed.atom"
    assert empty_root.findtext(_atom_tag("title")) == "ShardBee: new Open-Weight model releases"
    assert empty_root.findtext(_atom_tag("subtitle"))
    assert empty_root.findtext(_atom_tag("updated")) == "1970-01-01T00:00:00Z"
    author = empty_root.find(_atom_tag("author"))
    assert author is not None and author.findtext(_atom_tag("name")) == "ShardBee"
    links = empty_root.findall(_atom_tag("link"))
    assert any(
        ln.attrib.get("rel") == "self" and ln.attrib.get("href") == "https://shardbee.com/feed.atom"
        for ln in links
    )
    assert any(
        ln.attrib.get("rel") == "alternate"
        and ln.attrib.get("href") == "https://shardbee.com/models"
        for ln in links
    )
    assert empty_root.findall(_atom_tag("entry")) == []

    # 2. Populated feed with special chars, control chars, and skipped no-URL item
    items = [
        {
            "pubkey": "a" * 64,
            "npub": "npub1atom00000000000",
            "repo": "org/model+v1 2&3",
            "revision": "1" * 40,
            "total_bytes": 2048,
            "file_count": 2,
            "pull_supported": True,
            "torrent_download_available": True,
            "magnet_uri": "",
            "verification_label": "Torrent checked",
            "license": 'MIT & <tag>"x"</tag>\x00\x0b',
            "summary": "Safe <script> & \"quotes\" 'apos' \x00\x0c",
            "role": "own",
            "added_at": 1735689600,
        },
        {
            "pubkey": "b" * 64,
            "npub": "npub1atom11111111111",
            "repo": "org/older-model",
            "revision": "2" * 40,
            "total_bytes": 4096,
            "file_count": 1,
            "pull_supported": True,
            "torrent_download_available": True,
            "magnet_uri": "",
            "verification_label": "Torrent checked",
            "license": "apache-2.0",
            "summary": "",
            "role": "own",
            "added_at": 1735686000,
        },
        {
            "pubkey": "c" * 64,
            "npub": "npub1atom22222222222",
            "repo": "org/no-dl",
            "revision": "3" * 40,
            "total_bytes": 100,
            "file_count": 1,
            "pull_supported": True,
            "torrent_download_available": False,
            "magnet_uri": "",
            "verification_label": "Torrent checked",
            "license": "mit",
            "summary": "",
            "role": "own",
            "added_at": 1735699999,
        },
    ]
    pop_bytes = render_atom(
        public_url="https://shardbee.com",
        self_url="https://shardbee.com/feed.atom?q=a%26b",
        items=items,
        max_gb=25,
    )
    pop_root = ET.fromstring(pop_bytes)
    assert pop_root.tag == _atom_tag("feed")
    # Feed updated is newest included item (the skipped no-dl item must not drive feed updated)
    assert pop_root.findtext(_atom_tag("updated")) == "2025-01-01T00:00:00Z"
    assert _RFC3339_UTC_RE.match(pop_root.findtext(_atom_tag("updated")) or "")
    entries = pop_root.findall(_atom_tag("entry"))
    assert len(entries) == 2

    e0 = entries[0]
    exp_link0 = (
        "https://shardbee.com/models/npub1atom00000000000/org/model%2Bv1%202%263?rev=" + "1" * 40
    )
    exp_enc0 = (
        "https://shardbee.com/api/v1/models/npub1atom00000000000/org/model%2Bv1%202%263/"
        "release.torrent?rev=" + "1" * 40
    )
    assert e0.findtext(_atom_tag("id")) == exp_link0
    assert e0.findtext(_atom_tag("title")) == "org/model+v1 2&3 [2.0 KiB]"
    pub0 = e0.findtext(_atom_tag("published")) or ""
    upd0 = e0.findtext(_atom_tag("updated")) or ""
    assert pub0 == upd0 == "2025-01-01T00:00:00Z"
    assert _RFC3339_UTC_RE.match(pub0)
    sum0 = e0.find(_atom_tag("summary"))
    assert sum0 is not None and sum0.attrib.get("type") == "text"
    assert "<script>" in (sum0.text or "") and "\x00" not in (sum0.text or "")
    e0_links = e0.findall(_atom_tag("link"))
    assert any(
        ln.attrib.get("rel") == "alternate" and ln.attrib.get("href") == exp_link0
        for ln in e0_links
    )
    assert any(
        ln.attrib.get("rel") == "enclosure"
        and ln.attrib.get("type") == "application/x-bittorrent"
        and ln.attrib.get("href") == exp_enc0
        for ln in e0_links
    )


def test_json_feed_is_valid() -> None:
    items = [
        {
            "pubkey": "a" * 64,
            "npub": "npub1json00000000000",
            "repo": "org/json-model",
            "revision": "1" * 40,
            "total_bytes": 1024,
            "file_count": 1,
            "pull_supported": True,
            "torrent_download_available": True,
            "magnet_uri": "",
            "verification_label": "Torrent checked",
            "license": "apache-2.0",
            "summary": "Unicode summary — café",
            "role": "own",
            "added_at": 1735689600,
        }
    ]
    raw = render_json_feed(
        public_url="https://shardbee.com",
        self_url="https://shardbee.com/feed.json",
        items=items,
        max_gb=25,
    )
    assert "café" in raw.decode("utf-8")  # ensure_ascii=False
    doc = json.loads(raw.decode("utf-8"))
    assert doc["version"] == "https://jsonfeed.org/version/1.1"
    assert doc["title"] == "ShardBee: new Open-Weight model releases"
    assert doc["home_page_url"] == "https://shardbee.com/models"
    assert doc["feed_url"] == "https://shardbee.com/feed.json"
    assert isinstance(doc["description"], str) and doc["description"]
    assert doc["language"] == "en"
    assert doc["authors"] == [{"name": "ShardBee"}]
    assert isinstance(doc["items"], list) and len(doc["items"]) == 1
    it = doc["items"][0]
    assert it["id"] == f"shardbee:{'a' * 64}:org/json-model:{'1' * 40}"
    assert (
        it["url"]
        == f"https://shardbee.com/models/npub1json00000000000/org/json-model?rev={'1' * 40}"
    )
    assert it["title"] == "org/json-model [1.0 KiB]"
    assert isinstance(it["content_text"], str) and "café" in it["content_text"]
    assert it["date_published"] == "2025-01-01T00:00:00Z"
    assert _RFC3339_UTC_RE.match(it["date_published"])
    assert it["attachments"] == [
        {
            "url": f"https://shardbee.com/api/v1/models/npub1json00000000000/org/json-model/release.torrent?rev={'1' * 40}",
            "mime_type": "application/x-bittorrent",
        }
    ]


def _extract_feed_tuples(fmt: str, body: bytes) -> list[tuple[str, str, str]]:
    """Return [(title, link, download_url), ...] from RSS, Atom, or JSON Feed."""
    if fmt == "rss":
        root = ET.fromstring(body)
        return [
            (
                it.findtext("title") or "",
                it.findtext("link") or "",
                (it.find("enclosure").attrib["url"] if it.find("enclosure") is not None else ""),
            )
            for it in root.findall("./channel/item")
        ]
    if fmt == "atom":
        root = ET.fromstring(body)
        out: list[tuple[str, str, str]] = []
        for entry in root.findall(_atom_tag("entry")):
            alt = next(
                (
                    ln.attrib.get("href", "")
                    for ln in entry.findall(_atom_tag("link"))
                    if ln.attrib.get("rel") == "alternate"
                ),
                "",
            )
            enc = next(
                (
                    ln.attrib.get("href", "")
                    for ln in entry.findall(_atom_tag("link"))
                    if ln.attrib.get("rel") == "enclosure"
                ),
                "",
            )
            out.append((entry.findtext(_atom_tag("title")) or "", alt, enc))
        return out
    doc = json.loads(body.decode("utf-8"))
    return [(it["title"], it["url"], it["attachments"][0]["url"]) for it in doc["items"]]


def test_all_feeds_have_same_items() -> None:
    kp = demo_keypair("feed-parity")
    now = DEMO_BASE_TS + 6000
    ev1, _ = _make_feed_manifest(
        kp, "org/llama-mini", seed="p1", created_at=now - 100, summary="Compact model."
    )
    ev2, _ = _make_feed_manifest(
        kp, "org/mistral-mini", seed="p2", created_at=now - 80, hf_repo="org/mistral-mini"
    )
    ev3, _ = _make_feed_manifest(kp, "org/llama-huge", seed="p3", created_at=now - 60, inline=False)

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: float(now),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv.indexer.ingest_events([ev1, ev2, ev3], now=now).accepted == 3
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                for qs in ("", "?max_gb=0", "?q=llama&max_gb=0"):
                    rss_b = await (await cli.get(f"/feed.xml{qs}")).read()
                    atom_b = await (await cli.get(f"/feed.atom{qs}")).read()
                    json_b = await (await cli.get(f"/feed.json{qs}")).read()
                    t_rss = _extract_feed_tuples("rss", rss_b)
                    t_atom = _extract_feed_tuples("atom", atom_b)
                    t_json = _extract_feed_tuples("json", json_b)
                    assert len(t_rss) > 0, qs
                    assert t_atom == t_rss, qs
                    assert t_json == t_rss, qs
        finally:
            srv.close()

    asyncio.run(_run())


def test_feed_self_urls_ignore_host_header() -> None:
    kp = demo_keypair("feed-host")
    now = DEMO_BASE_TS + 7000
    ev, _ = _make_feed_manifest(kp, "org/host-test", seed="ht1", created_at=now - 10)

    async def _run() -> None:
        for idx_i, host_hdr in enumerate(("evil-one.example", "evil-two.example:9999")):
            srv = CatalogServer(
                CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
                clock=lambda: float(now),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                assert srv.indexer.ingest_events([ev], now=now).accepted == 1
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    # Default params on cold cache
                    r_a = await cli.get("/feed.atom", headers={"Host": host_hdr})
                    assert r_a.status == 200
                    a_root = ET.fromstring(await r_a.read())
                    assert a_root.findtext(_atom_tag("id")) == "https://shardbee.com/feed.atom"
                    self_ln = next(
                        ln.attrib["href"]
                        for ln in a_root.findall(_atom_tag("link"))
                        if ln.attrib.get("rel") == "self"
                    )
                    assert self_ln == "https://shardbee.com/feed.atom"

                    r_j = await cli.get("/feed.json", headers={"Host": host_hdr})
                    assert r_j.status == 200
                    j_doc = json.loads((await r_j.read()).decode("utf-8"))
                    assert j_doc["feed_url"] == "https://shardbee.com/feed.json"

                    # Non-default encoded params on cold cache (default limit=20 omitted)
                    qs = "?q=a+b%26c&origin=native&max_gb=0&limit=20"
                    exp_qs = "q=a+b%26c&origin=native&max_gb=0"
                    r_a2 = await cli.get(f"/feed.atom{qs}", headers={"Host": host_hdr})
                    assert r_a2.status == 200
                    a2_root = ET.fromstring(await r_a2.read())
                    exp_atom_self = f"https://shardbee.com/feed.atom?{exp_qs}"
                    assert a2_root.findtext(_atom_tag("id")) == exp_atom_self
                    self_ln2 = next(
                        ln.attrib["href"]
                        for ln in a2_root.findall(_atom_tag("link"))
                        if ln.attrib.get("rel") == "self"
                    )
                    assert self_ln2 == exp_atom_self

                    r_j2 = await cli.get(f"/feed.json{qs}", headers={"Host": host_hdr})
                    assert r_j2.status == 200
                    j2_doc = json.loads((await r_j2.read()).decode("utf-8"))
                    assert j2_doc["feed_url"] == f"https://shardbee.com/feed.json?{exp_qs}"
                    assert host_hdr not in json.dumps(j2_doc)
                    assert idx_i in (0, 1)
            finally:
                srv.close()

    asyncio.run(_run())


def test_feed_etag_and_304() -> None:
    kp = demo_keypair("feed-etag")
    now = [float(DEMO_BASE_TS + 9000)]
    ev1, _ = _make_feed_manifest(kp, "org/etag-m1", seed="et1", created_at=int(now[0]) - 20)

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: now[0],
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv.indexer.ingest_events([ev1], now=int(now[0])).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                formats = [
                    ("/feed.xml", "application/rss+xml; charset=utf-8"),
                    ("/feed.atom", "application/atom+xml; charset=utf-8"),
                    ("/feed.json", "application/feed+json; charset=utf-8"),
                ]
                prev_etags: dict[str, tuple[str, bytes]] = {}
                for path, exp_ct in formats:
                    # Cold GET -> 200 with strong ETag, no Last-Modified
                    r_cold = await cli.get(path)
                    assert r_cold.status == 200, path
                    assert r_cold.headers["Content-Type"] == exp_ct, path
                    assert r_cold.headers["Cache-Control"] == "public, max-age=60"
                    assert "Last-Modified" not in r_cold.headers
                    body1 = await r_cold.read()
                    etag = r_cold.headers.get("ETag", "")
                    exp_token = hashlib.sha256(body1).hexdigest()[:32]
                    assert etag == f'"{exp_token}"', (path, etag)
                    prev_etags[path] = (etag, body1)

                    # Warm GET -> identical 200 and ETag
                    r_warm = await cli.get(path)
                    assert r_warm.status == 200
                    assert r_warm.headers["ETag"] == etag
                    assert "Last-Modified" not in r_warm.headers
                    assert await r_warm.read() == body1

                    # Warm matching strong ETag -> 304 empty body, ETag + Cache-Control, no Last-Modified
                    r_304 = await cli.get(path, headers={"If-None-Match": etag})
                    assert r_304.status == 304, path
                    assert await r_304.read() == b""
                    assert r_304.headers["ETag"] == etag
                    assert r_304.headers["Cache-Control"] == "public, max-age=60"
                    assert "Last-Modified" not in r_304.headers

                    # Matching weak ETag -> 304
                    r_weak = await cli.get(path, headers={"If-None-Match": f"W/{etag}"})
                    assert r_weak.status == 304, path
                    assert await r_weak.read() == b""

                    # Unquoted wildcard -> 304; quoted "*" and W/"*" are ordinary non-matching tags -> 200
                    r_star = await cli.get(path, headers={"If-None-Match": "*"})
                    assert r_star.status == 304, path
                    assert await r_star.read() == b""

                    for quoted_star in ('"*"', 'W/"*"'):
                        r_qstar = await cli.get(path, headers={"If-None-Match": quoted_star})
                        assert r_qstar.status == 200, (path, quoted_star)
                        assert await r_qstar.read() == body1

                    # Comma-separated tag lists with spaces and W/ prefixes -> 304
                    for list_hdr in (
                        f'"0000000000000000", {etag}',
                        f'"0000000000000000", W/{etag}',
                        f'W/"0000000000000000" ,  {etag}',
                    ):
                        r_list = await cli.get(path, headers={"If-None-Match": list_hdr})
                        assert r_list.status == 304, (path, list_hdr)
                        assert await r_list.read() == b""

                    # Stale ETag -> 200
                    r_stale = await cli.get(path, headers={"If-None-Match": '"0000000000000000"'})
                    assert r_stale.status == 200, path
                    assert await r_stale.read() == body1

                    # Malformed If-None-Match -> 200
                    for bad_inm in ("unquoted-garbage", '""', "W/bad"):
                        r_bad = await cli.get(path, headers={"If-None-Match": bad_inm})
                        assert r_bad.status == 200, (path, bad_inm)
                        assert await r_bad.read() == body1

                    # HEAD without & with matching ETag
                    r_head = await cli.head(path)
                    assert r_head.status == 200, path
                    assert r_head.headers["ETag"] == etag
                    assert "Last-Modified" not in r_head.headers
                    assert await r_head.read() == b""

                    r_head_304 = await cli.head(path, headers={"If-None-Match": etag})
                    assert r_head_304.status == 304, path
                    assert r_head_304.headers["ETag"] == etag
                    assert await r_head_304.read() == b""

                    # Cold request with matching ETag (clear cache first) -> 304
                    srv._feed_cache.clear()
                    r_cold_304 = await cli.get(path, headers={"If-None-Match": etag})
                    assert r_cold_304.status == 304, path
                    assert await r_cold_304.read() == b""
                    assert r_cold_304.headers["ETag"] == etag

                # Ingest a new release -> previous ETag returns 200 with new body and new ETag
                ev2, _ = _make_feed_manifest(
                    kp, "org/etag-m2", seed="et2", created_at=int(now[0]) - 5
                )
                assert srv.indexer.ingest_events([ev2], now=int(now[0])).accepted == 1
                for path, _exp_ct in formats:
                    old_etag, old_body = prev_etags[path]
                    r_upd = await cli.get(path, headers={"If-None-Match": old_etag})
                    assert r_upd.status == 200, path
                    assert "Last-Modified" not in r_upd.headers
                    new_body = await r_upd.read()
                    new_etag = r_upd.headers["ETag"]
                    assert new_body != old_body
                    assert new_etag != old_etag
                    assert b"org/etag-m2" in new_body
                    assert new_etag == f'"{hashlib.sha256(new_body).hexdigest()[:32]}"'
        finally:
            srv.close()

    asyncio.run(_run())


def test_feed_formats_do_not_share_cache_entries_and_errors() -> None:
    kp = demo_keypair("feed-cache-sep")
    now = DEMO_BASE_TS + 10_000
    ev, _ = _make_feed_manifest(kp, "org/sep-model", seed="sep1", created_at=now - 10)

    async def _run() -> None:
        # 1. Demo mode and missing public_url -> plain-text 404 on all three feeds
        for mode, pub_url in (("demo", "https://shardbee.com"), ("live", None)):
            srv_off = CatalogServer(
                CatalogConfig(mode=mode, db_path=":memory:", public_url=pub_url),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                async with test_utils.TestClient(test_utils.TestServer(srv_off.build_app())) as cli:
                    for path in ("/feed.xml", "/feed.atom", "/feed.json"):
                        r404 = await cli.get(path)
                        assert r404.status == 404, (mode, pub_url, path)
                        assert r404.content_type == "text/plain", (mode, pub_url, path)
            finally:
                srv_off.close()

        # 2. Live mode: formats do not collide in cache, bad params give plain-text 400, LRU cap stays 32
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: float(now),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv.indexer.ingest_events([ev], now=now).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                specs = [
                    ("/feed.xml", "application/rss+xml; charset=utf-8", "rss"),
                    ("/feed.atom", "application/atom+xml; charset=utf-8", "atom"),
                    ("/feed.json", "application/feed+json; charset=utf-8", "json"),
                ]
                first_pass: dict[str, tuple[bytes, str]] = {}
                for path, exp_ct, kind in specs:
                    r = await cli.get(path)
                    assert r.status == 200
                    assert r.headers["Content-Type"] == exp_ct
                    body = await r.read()
                    etag = r.headers["ETag"]
                    if kind == "rss":
                        assert ET.fromstring(body).tag == "rss"
                    elif kind == "atom":
                        assert ET.fromstring(body).tag == _atom_tag("feed")
                    else:
                        assert json.loads(body)["version"] == "https://jsonfeed.org/version/1.1"
                    first_pass[path] = (body, etag)

                assert len({et for _, et in first_pass.values()}) == 3

                # Reverse order: every warm hit matches its own format, content-type, body, and ETag
                for path, exp_ct, _kind in reversed(specs):
                    r = await cli.get(path)
                    assert r.status == 200
                    assert r.headers["Content-Type"] == exp_ct
                    assert await r.read() == first_pass[path][0]
                    assert r.headers["ETag"] == first_pass[path][1]

                # Bad parameters give plain-text 400 on all three
                for path, _ct, _kind in specs:
                    for bad_qs in ("origin=invalid", "max_gb=-1", "limit=0", "limit=51"):
                        rb = await cli.get(f"{path}?{bad_qs}")
                        assert rb.status == 400, (path, bad_qs)
                        assert rb.content_type == "text/plain", (path, bad_qs)

                # Mixed formats over 32 entries still cap the shared cache at 32
                for i in range(15):
                    for path, _ct, _kind in specs:
                        ri = await cli.get(f"{path}?q=mix{i}")
                        assert ri.status == 200
                assert len(srv._feed_cache) == 32
        finally:
            srv.close()

    asyncio.run(_run())
