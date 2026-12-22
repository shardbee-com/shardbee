"""M9 Step 4 tests: libtorrent-free BEP 48 tracker scraper, batching, SSRF blocks, and swarm_stats."""

from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog.cli import build_catalog_parser, config_from_args
from shardbee.catalog.demo import DEMO_BASE_TS, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.scraper import (
    TrackerScraper,
    announce_to_scrape_url,
    compute_swarm_status,
    fetch_scrape_batch,
)
from shardbee.catalog.server import CatalogServer
from shardbee.constants import DEFAULT_SCRAPE_MAX_BYTES
from shardbee.index import Index
from shardbee.manifest import build_ext_v1_manifest
from shardbee.store import Store
from tests.fakes.tracker import FakeTracker
from tests.test_catalog_downloads import _build_custom_torrent_and_manifest


def test_announce_to_scrape_url_and_swarm_status_logic() -> None:
    assert (
        announce_to_scrape_url("https://tracker.shardbee.com/announce")
        == "https://tracker.shardbee.com/scrape"
    )
    assert (
        announce_to_scrape_url("https://academictorrents.com/announce.php")
        == "https://academictorrents.com/scrape.php"
    )
    assert announce_to_scrape_url("http://127.0.0.1:8080/scrape") == "http://127.0.0.1:8080/scrape"
    for bad in (
        "udp://tracker.opentrackr.org:1337/announce",
        "wss://tracker.example/ws",
        "https://openface.co/announce",
        "https://tracker.openface.co/announce",
        "https://user:pass@tracker.example/announce",
        "https://tracker.example/notannounce",
        "https://tracker.example/announce#frag",
    ):
        assert announce_to_scrape_url(bad) is None

    assert (
        compute_swarm_status(
            seeders=None, last_ok_at=None, trackers_ok=0, trackers_total=1, now=100
        )
        == "unknown"
    )
    assert (
        compute_swarm_status(seeders=3, last_ok_at=100.0, trackers_ok=1, trackers_total=2, now=120)
        == "live"
    )
    assert (
        compute_swarm_status(seeders=0, last_ok_at=100.0, trackers_ok=1, trackers_total=1, now=120)
        == "no_peers"
    )
    assert (
        compute_swarm_status(seeders=0, last_ok_at=100.0, trackers_ok=1, trackers_total=2, now=120)
        == "partial"
    )
    assert (
        compute_swarm_status(seeders=2, last_ok_at=100.0, trackers_ok=0, trackers_total=1, now=120)
        == "stale"
    )
    assert (
        compute_swarm_status(
            seeders=2,
            last_ok_at=100.0,
            trackers_ok=1,
            trackers_total=1,
            now=4000,
            stale_after_s=3600,
        )
        == "stale"
    )


def test_scraper_batching_max_dedup_torrust_omission_and_primary_ip_isolation() -> None:
    kp = demo_keypair("scrape-test")
    now = [10_000.0]

    with FakeTracker(omit_peerless=True) as primary_tr, FakeTracker(omit_peerless=True) as ext_tr:
        with Store(":memory:") as st:
            idx = Index(st)
            # 1. Hybrid release with ONLY primary tracker (v1 has 1 seeder, v2 trunc has 4 seeders -> max = 4!)
            ev_hyb, body_hyb, _ = _build_custom_torrent_and_manifest(
                kp,
                repo="hybrid-model",
                created_at=DEMO_BASE_TS,
                trackers=[primary_tr.announce_url],
            )
            idx.ingest_manifest(ev_hyb)
            hyb_btih = body_hyb["torrents"][0]["btih"]
            hyb_btmh = body_hyb["torrents"][0]["btmh"]
            primary_tr.set_scrape_counts(
                bytes.fromhex(hyb_btih), complete=1, incomplete=2, downloaded=5
            )
            primary_tr.set_scrape_counts(
                bytes.fromhex(hyb_btmh[:40]), complete=4, incomplete=1, downloaded=12
            )

            # 2. External v1 model with primary + ext tracker (omitted on primary -> 0, 7 on ext!)
            ext_btih = "1" * 40
            ev_ext, _ = build_ext_v1_manifest(
                kp,
                repo="org/ext-model",
                btih=ext_btih,
                license_spdx="Apache-2.0",
                trackers=[primary_tr.announce_url, ext_tr.announce_url],
                created_at=DEMO_BASE_TS + 1,
            )
            idx.ingest_manifest(ev_ext)
            ext_tr.set_scrape_counts(
                bytes.fromhex(ext_btih), complete=7, incomplete=3, downloaded=99
            )

            # 3. 25 more swarms on primary tracker to prove <= 20 batch splitting and Torrust omission = 0
            peerless_btihs: list[str] = []
            for i in range(25):
                bh = f"{i + 100:040x}"
                peerless_btihs.append(bh)
                ev_p, _ = build_ext_v1_manifest(
                    kp,
                    repo=f"org/batch-{i}",
                    btih=bh,
                    license_spdx="MIT",
                    trackers=[primary_tr.announce_url],
                    created_at=DEMO_BASE_TS + 10 + i,
                )
                idx.ingest_manifest(ev_p)

            # Default mode: scrape_external_trackers=False -> ext_tr MUST receive ZERO requests!
            scraper = TrackerScraper(
                st,
                primary_scrape_url=primary_tr.scrape_url,
                scrape_external_trackers=False,
                allow_loopback=True,
                clock=lambda: now[0],
            )
            stats = asyncio.run(scraper.scrape_once())
            assert stats.swarms_total == 27
            assert stats.swarms_updated == 27
            assert stats.swarms_live == 1
            assert stats.trackers_ok == 1
            assert ext_tr.scrapes == []
            # 28 distinct 20B hashes (2 for hybrid + 1 ext + 25 peerless) -> 2 batches of <= 20!
            assert len(primary_tr.scrapes) == 2
            assert all(len(batch) <= 20 for batch in primary_tr.scrapes)

            # Hybrid aggregated via max() across v1 & v2 keys
            row_hyb = st.get_swarm_stats(hyb_btih)
            assert row_hyb is not None
            assert row_hyb["seeders"] == 4
            assert row_hyb["leechers"] == 2
            assert row_hyb["completed"] == 12
            assert row_hyb["scrape_status"] == "live"

            # Peerless swarm with ONLY primary tracker -> honest "no_peers" (0 seeders)
            row_p0 = st.get_swarm_stats(peerless_btihs[0])
            assert row_p0 is not None
            assert row_p0["seeders"] == 0
            assert row_p0["scrape_status"] == "no_peers"

            # External swarm with unscraped ext_tr -> honest "partial" (never falsely says no_peers!)
            row_ext = st.get_swarm_stats(ext_btih)
            assert row_ext is not None
            assert row_ext["seeders"] == 0
            assert row_ext["scrape_status"] == "partial"

            # Now enable scrape_external_trackers=True -> ext_tr is queried and max() updates to 7!
            scraper_ext = TrackerScraper(
                st,
                primary_scrape_url=primary_tr.scrape_url,
                scrape_external_trackers=True,
                allow_loopback=True,
                clock=lambda: now[0] + 60.0,
            )
            stats2 = asyncio.run(scraper_ext.scrape_once())
            assert stats2.swarms_live == 2
            assert len(ext_tr.scrapes) == 1
            row_ext2 = st.get_swarm_stats(ext_btih)
            assert row_ext2 is not None
            assert row_ext2["seeders"] == 7
            assert row_ext2["leechers"] == 3
            assert row_ext2["completed"] == 99
            assert row_ext2["scrape_status"] == "live"

        # Stop primary tracker -> next scrape preserves last-known values with stale status & backs off!
        primary_tr.stop()
        with Store(":memory:") as st_stale:
            idx2 = Index(st_stale)
            idx2.ingest_manifest(ev_hyb)
            # Seed a previous known-good row
            st_stale.upsert_swarm_stats(
                btih=hyb_btih,
                btmh=hyb_btmh,
                seeders=4,
                leechers=2,
                completed=12,
                checked_at=10_000.0,
                trackers_ok=1,
                trackers_total=1,
                scrape_status="live",
            )
            scraper_down = TrackerScraper(
                st_stale,
                primary_scrape_url=primary_tr.scrape_url,
                allow_loopback=True,
                backoff_base_s=60.0,
                clock=lambda: now[0],
            )
            now[0] = 10_100.0
            res_down = asyncio.run(scraper_down.scrape_once())
            assert res_down.trackers_failed == 1
            preserved = st_stale.get_swarm_stats(hyb_btih)
            assert preserved is not None
            assert preserved["seeders"] == 4
            assert preserved["scrape_status"] == "stale"
            assert preserved["last_ok_at"] == 10_000.0
            # Immediate retry hits backoff without opening a socket
            now[0] = 10_110.0
            assert scraper_down._is_backed_off(primary_tr.scrape_url, now[0]) is True


def test_scraper_ssrf_blocks_redirects_private_ips_and_oversized_body() -> None:
    ih = bytes.fromhex("a" * 40)

    # 1. Private IP, loopback (when allow_loopback=False), and openface.co blocked
    for bad_url in (
        "http://10.0.0.1/scrape",
        "http://169.254.169.254/scrape",
        "http://127.0.0.1:6969/scrape",
        "https://tracker.openface.co/scrape",
    ):
        with pytest.raises(safety.SSRFError):
            fetch_scrape_batch(bad_url, [ih], allow_loopback=False)

    # 2. HTTP 302 redirect and > 256 KiB response blocked cleanly
    class _HostileHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/redir"):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/scrape")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = b"d5:filesd" + (b"x" * (DEFAULT_SCRAPE_MAX_BYTES + 1024))
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HostileHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(safety.SSRFError, match="redirect"):
            fetch_scrape_batch(f"http://127.0.0.1:{port}/redir", [ih], allow_loopback=True)
        with pytest.raises(ValueError, match="byte cap"):
            fetch_scrape_batch(f"http://127.0.0.1:{port}/huge", [ih], allow_loopback=True)
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


def test_catalog_server_scrape_lifecycle_cli_flags_and_healthz() -> None:
    # CLI flags: --no-scrape, --scrape-interval, --scrape-external-trackers, demo disables scrape
    parser = build_catalog_parser()
    cfg_def = config_from_args(parser.parse_args(["--db", ":memory:", "--no-relays"]))
    assert cfg_def.scrape_enabled is True
    assert cfg_def.scrape_interval_s == 300.0
    assert cfg_def.scrape_external_trackers is False

    cfg_no = config_from_args(
        parser.parse_args(
            ["--db", ":memory:", "--no-relays", "--no-scrape", "--scrape-external-trackers"]
        )
    )
    assert cfg_no.scrape_enabled is False
    assert cfg_no.scrape_external_trackers is True

    cfg_demo = config_from_args(parser.parse_args(["--demo"]))
    assert cfg_demo.scrape_enabled is False

    with pytest.raises(ValueError, match="scrape-interval"):
        config_from_args(
            parser.parse_args(["--db", ":memory:", "--no-relays", "--scrape-interval", "5"])
        )

    # Live CatalogServer runs background scrape task in cleanup_ctx & surfaces /healthz.scrape
    kp = demo_keypair("srv-scrape")

    async def _run() -> None:
        with FakeTracker(omit_peerless=True) as tr:
            btih = "9" * 40
            tr.set_scrape_counts(bytes.fromhex(btih), complete=3, incomplete=1, downloaded=10)
            ev, _ = build_ext_v1_manifest(
                kp,
                repo="mistralai/Mistral-Scrape-Test",
                btih=btih,
                license_spdx="Apache-2.0",
                trackers=[tr.announce_url],
                created_at=DEMO_BASE_TS,
            )
            cfg = CatalogConfig(
                mode="live",
                db_path=":memory:",
                scrape_enabled=True,
                scrape_interval_s=30.0,
                primary_scrape_url=tr.scrape_url,
                allow_loopback=True,
            )
            srv = CatalogServer(cfg, start_sync_loop=False, start_scrape_loop=True)
            try:
                srv.store.upsert_manifest(
                    ev, __import__("json").loads(ev.content), torrent_verified=False
                )
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    for _ in range(50):
                        if srv.scraper and srv.scraper.last_scrape_at is not None:
                            break
                        await asyncio.sleep(0.05)
                    hz = await (await cli.get("/healthz")).json()
                    assert hz["scrape"]["enabled"] is True
                    assert hz["scrape"]["swarms_live"] == 1
                    assert tr.scrape_url not in str(hz)
            finally:
                srv.close()

    asyncio.run(_run())


def test_scraper_catches_http_exception_without_crashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Round 2 #7: http.client.HTTPException is caught per tracker and triggers backoff."""
    import http.client

    from shardbee.catalog import scraper as scraper_mod

    kp = demo_keypair("http-exc-scrape")
    btih = "8" * 40
    ev, body = build_ext_v1_manifest(
        kp, repo="org/http-exc", btih=btih, license_spdx="MIT", created_at=DEMO_BASE_TS
    )

    def _boom(*_a: object, **_kw: object) -> dict[bytes, object]:
        raise http.client.BadStatusLine("garbage")

    monkeypatch.setattr(scraper_mod, "fetch_scrape_batch", _boom)
    with Store(":memory:") as st:
        st.upsert_manifest(ev, body, torrent_verified=False)
        sc = TrackerScraper(
            st,
            primary_scrape_url="http://127.0.0.1:6969/scrape",
            allow_loopback=True,
            clock=lambda: 10_000.0,
        )
        stats = asyncio.run(sc.scrape_once())
        assert stats.trackers_failed == 1
        assert sc._is_backed_off("http://127.0.0.1:6969/scrape", 10_010.0) is True
