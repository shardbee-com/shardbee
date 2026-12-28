"""Offline unit & integration tests for ShardBee download metrics (MR-2)."""

from __future__ import annotations

import asyncio
import errno
import hashlib
import io
import ipaddress
import json
import os
import shutil
import sqlite3
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog import metrics as metrics_mod
from shardbee.catalog import scraper as scraper_mod
from shardbee.catalog.cli import build_catalog_parser, config_from_args
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.metrics import (
    SNAPSHOT_SCHEMA,
    SNAPSHOT_VERSION,
    DownloadMetrics,
    parse_snapshot_bytes,
)
from shardbee.catalog.scraper import (
    RFC1918_NETWORKS,
    TrackerScraper,
    fetch_internal_scrape_batch,
    parse_internal_networks,
    parse_scrape_downloaded_strict,
    strict_downloaded_from_doc,
)
from shardbee.catalog.server import CatalogServer
from shardbee.constants import (
    DEFAULT_SCRAPE_MAX_BYTES,
    INTERNAL_SCRAPE_XFF,
    INTERNAL_TRACKER_SCRAPE_PATH,
    INTERNAL_TRACKER_SCRAPE_PORT,
    MANIFEST_SCHEMA,
    NEUTRAL_USER_AGENT,
    PROFILE_NATIVE,
)
from shardbee.manifest import (
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.store import Store
from shardbee.torrent.profile import (
    bencode,
    finalize_hybrid_torrent,
    hash_sources_once,
    piece_length,
)
from tests.fakes.tracker import FakeTracker


def test_strict_downloaded_parser_semantics() -> None:
    ih_ok = bytes.fromhex("11" * 20)
    ih_zero = bytes.fromhex("22" * 20)
    ih_neg = bytes.fromhex("33" * 20)
    ih_missing_dl = bytes.fromhex("44" * 20)
    ih_omitted = bytes.fromhex("55" * 20)
    ih_bad_entry = bytes.fromhex("66" * 20)
    ih_bool = bytes.fromhex("77" * 20)

    raw = bencode(
        {
            b"files": {
                ih_ok: {b"complete": 2, b"incomplete": 1, b"downloaded": 17},
                ih_zero: {b"complete": 0, b"incomplete": 0, b"downloaded": 0},
                ih_neg: {b"complete": 1, b"incomplete": 0, b"downloaded": -3},
                ih_missing_dl: {b"complete": 4, b"incomplete": 2},
                ih_bad_entry: b"not-a-dict",
            }
        }
    )
    res = parse_scrape_downloaded_strict(
        raw, [ih_ok, ih_zero, ih_neg, ih_missing_dl, ih_omitted, ih_bad_entry]
    )
    assert res == {ih_ok: 17, ih_zero: 0}
    assert ih_neg not in res
    assert ih_missing_dl not in res
    assert ih_omitted not in res
    assert ih_bad_entry not in res

    # Direct decoded doc tests bool rejection (bencode has no bool type).
    doc_bool = {
        b"files": {
            ih_ok: {b"downloaded": 5},
            ih_bool: {b"downloaded": True},
            ih_zero: {b"downloaded": False},
        }
    }
    res_bool = strict_downloaded_from_doc(doc_bool, [ih_ok, ih_bool, ih_zero])
    assert res_bool == {ih_ok: 5}
    assert ih_bool not in res_bool
    assert ih_zero not in res_bool

    # Bencoded failure reason raises ValueError; malformed top-level/files raises TypeError.
    with pytest.raises(ValueError, match="tracker scrape failure"):
        parse_scrape_downloaded_strict(bencode({b"failure reason": b"overloaded"}), [ih_ok])
    with pytest.raises(TypeError, match="bencoded dict"):
        strict_downloaded_from_doc([1, 2], [ih_ok])
    with pytest.raises(TypeError, match="missing 'files' dict"):
        parse_scrape_downloaded_strict(bencode({b"other": 1}), [ih_ok])


def test_fetch_internal_scrape_batch_xff_allowlist_ssrf_redirects_and_cap() -> None:
    assert INTERNAL_TRACKER_SCRAPE_PORT == 6969
    assert INTERNAL_TRACKER_SCRAPE_PATH == "/scrape"
    assert INTERNAL_SCRAPE_XFF == "192.0.2.1"
    assert len(RFC1918_NETWORKS) == 3

    ih_present = bytes.fromhex("aa" * 20)
    ih_absent = bytes.fromhex("bb" * 20)
    lb_net = (ipaddress.ip_network("127.0.0.0/8"),)

    def _lb_resolver(_host: str, _port: int) -> list[str]:
        return ["127.0.0.1"]

    with FakeTracker(omit_peerless=True) as tracker:
        tracker.set_scrape_counts(ih_present, complete=3, incomplete=1, downloaded=9)

        got = fetch_internal_scrape_batch(
            "tracker_primary",
            [ih_present, ih_absent],
            allowed_hosts=("tracker_primary",),
            port=tracker.port,
            resolver=_lb_resolver,
            allowed_networks=lb_net,
        )
        assert got == {ih_present: 9}
        assert ih_absent not in got
        assert len(tracker.scrape_headers) == 1
        hdrs = tracker.scrape_headers[0]
        assert hdrs.get("x-forwarded-for") == "192.0.2.1"
        assert hdrs.get("user-agent") == NEUTRAL_USER_AGENT
        assert hdrs.get("accept-encoding") == "identity"
        assert hdrs.get("connection") == "close"

        # Host not in allowed_hosts raises SSRFError
        with pytest.raises(safety.SSRFError, match="allow-listed"):
            fetch_internal_scrape_batch(
                "other_tracker",
                [ih_present],
                allowed_hosts=("tracker_primary",),
                port=tracker.port,
                resolver=_lb_resolver,
                allowed_networks=lb_net,
            )

        # IP literals rejected even if listed in allowed_hosts
        for ip_host in ("10.0.0.1", "127.0.0.1", "::1", "[::1]", "127.1", "2130706433"):
            with pytest.raises(safety.SSRFError):
                fetch_internal_scrape_batch(
                    ip_host,
                    [ih_present],
                    allowed_hosts=(ip_host,),
                    port=tracker.port,
                    resolver=_lb_resolver,
                    allowed_networks=lb_net,
                )

        # Default RFC1918 networks reject 127.x, 169.254.x, public IPs, and mixed sets
        for bad_ips in (
            ["127.0.0.1"],
            ["169.254.169.254"],
            ["1.1.1.1"],
            ["::1"],
            ["10.0.0.5", "169.254.169.254"],
        ):
            with pytest.raises(safety.SSRFError, match="allowed networks"):
                fetch_internal_scrape_batch(
                    "tracker_primary",
                    [ih_present],
                    allowed_hosts=("tracker_primary",),
                    port=tracker.port,
                    resolver=lambda _h, _p, ips=bad_ips: ips,
                )

    # 302 redirect and oversized body rejected without following redirects
    mode = ["redir"]

    class _HostileHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if mode[0] == "redir":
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
        with pytest.raises(OSError, match="HTTP 302"):
            fetch_internal_scrape_batch(
                "tracker_primary",
                [ih_present],
                allowed_hosts=("tracker_primary",),
                port=port,
                resolver=_lb_resolver,
                allowed_networks=lb_net,
            )
        mode[0] = "huge"
        with pytest.raises(ValueError, match="byte cap"):
            fetch_internal_scrape_batch(
                "tracker_primary",
                [ih_present],
                allowed_hosts=("tracker_primary",),
                port=port,
                resolver=_lb_resolver,
                allowed_networks=lb_net,
            )
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


def test_store_download_metrics_tables_upserts_and_uncapped_model_keys(tmp_path: Path) -> None:
    # 1. Fresh DB creates dl_tracker_state and dl_torrent_gets; existing DB gets them additively.
    db_path = tmp_path / "existing.sqlite3"
    with Store(db_path) as st0:
        st0.set_catalog_meta("mode", "live")
        with st0._lock, st0._conn:
            st0._conn.execute("DROP TABLE dl_tracker_state")
            st0._conn.execute("DROP TABLE dl_torrent_gets")

    with sqlite3.connect(db_path) as raw_conn:
        tbls_before = {
            r[0] for r in raw_conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert "dl_tracker_state" not in tbls_before
        assert "dl_torrent_gets" not in tbls_before

    with Store(db_path) as st:
        assert st.get_catalog_meta("mode") == "live"
        with st._lock:
            tbls_after = {
                r[0] for r in st._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
        assert "dl_tracker_state" in tbls_after
        assert "dl_torrent_gets" in tbls_after

        # 2. Tracker state upsert + reload
        btih1 = "1" * 40
        st.dl_upsert_tracker_state([("primary", btih1, "v1", 10, 4, 100.0)])
        assert st.dl_load_tracker_state() == {("primary", btih1, "v1"): (10, 4)}
        st.dl_upsert_tracker_state([("primary", btih1, "v1", 14, 2, 200.0)])
        assert st.dl_load_tracker_state() == {("primary", btih1, "v1"): (14, 2)}

        # 3. MAX upsert for dl_torrent_gets is idempotent and monotonic
        sha1 = "a" * 64
        st.dl_flush_torrent_gets([(sha1, 5, 100.0)])
        assert st.dl_load_torrent_gets() == {sha1: 5}
        st.dl_flush_torrent_gets([(sha1, 3, 200.0)])
        assert st.dl_load_torrent_gets() == {sha1: 5}
        st.dl_flush_torrent_gets([(sha1, 5, 300.0)])
        assert st.dl_load_torrent_gets() == {sha1: 5}
        st.dl_flush_torrent_gets([(sha1, 9, 400.0)])
        assert st.dl_load_torrent_gets() == {sha1: 9}

    # 4. catalog_get_repo_metric_keys is uncapped (> 100 revisions) and deduplicates btih/sha independently
    with Store(":memory:") as st_mem:
        pk = "b" * 64
        repo = "org/many-revs"
        with st_mem._lock, st_mem._conn:
            for i in range(125):
                rev = f"{i:040x}"
                btih = f"{i + 1:040x}"
                tsha = f"{i + 1:064x}"
                st_mem._conn.execute(
                    "INSERT INTO manifests"
                    "(pubkey, repo, revision, event_id, created_at, btih, btmh, license, "
                    "event_json, manifest_json, torrent_sha) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (pk, repo, rev, f"{i:064x}", 1000 + i, btih, "", "MIT", "{}", "{}", tsha),
                )
        # catalog_get_repo_manifests defaults to limit=100, while metric keys returns all 125
        assert len(st_mem.catalog_get_repo_manifests(pk, repo)) == 100
        btihs, shas = st_mem.catalog_get_repo_metric_keys(pk, repo)
        assert len(btihs) == 125
        assert len(shas) == 125

        # Deduplication: same btih + different sha, same btih + same sha, and empty sha + valid btih
        repo_dedup = "org/dedup"
        btih_shared = "c" * 40
        btih_empty_sha = "d" * 40
        sha_a = "1" * 64
        sha_b = "2" * 64
        rows = [
            ("r1", btih_shared.upper(), sha_a.upper()),
            ("r2", btih_shared, sha_b),
            ("r3", btih_shared, sha_a),
            ("r4", btih_empty_sha, ""),
        ]
        with st_mem._lock, st_mem._conn:
            for idx, (rev, bt, sh) in enumerate(rows):
                st_mem._conn.execute(
                    "INSERT INTO manifests"
                    "(pubkey, repo, revision, event_id, created_at, btih, btmh, license, "
                    "event_json, manifest_json, torrent_sha) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        pk,
                        repo_dedup,
                        rev,
                        f"{idx + 900:064x}",
                        2000 + idx,
                        bt,
                        "",
                        "MIT",
                        "{}",
                        "{}",
                        sh,
                    ),
                )
        d_btihs, d_shas = st_mem.catalog_get_repo_metric_keys(pk, repo_dedup)
        assert d_btihs == frozenset({btih_shared, btih_empty_sha})
        assert d_shas == frozenset({sha_a, sha_b})


def test_download_metrics_rule1_sequence_and_no_reading() -> None:
    btih = "1" * 40
    with Store(":memory:") as st:
        m = DownloadMetrics(st, tracker_ids=("primary",), clock=lambda: 1_700_000_000.0)
        assert m.ready() is True
        assert m.view() == {"tracker_completed": None, "torrent_files": 0, "since": 1_700_000_000}

        expected = [5, 9, 9, 12, 12, 13, 16]
        got: list[int | None] = []
        for obs in (5, 9, 0, 3, 3, 1, 4):
            pre = m.snapshot_tracker_pairs("primary")
            m.apply_tracker_readings("primary", pre, {(btih, "v1"): obs})
            got.append(m.view()["tracker_completed"])
        assert got == expected

        # 12 -> no reading -> 12 stays 12 (never banks on omitted/empty readings)
        btih2 = "2" * 40
        pre = m.snapshot_tracker_pairs("primary")
        m.apply_tracker_readings("primary", pre, {(btih2, "v1"): 12})
        assert m.model_totals([btih2], [])["tracker_completed"] == 12
        pre = m.snapshot_tracker_pairs("primary")
        m.apply_tracker_readings("primary", pre, {})
        assert m.model_totals([btih2], [])["tracker_completed"] == 12
        pre = m.snapshot_tracker_pairs("primary")
        m.apply_tracker_readings("primary", pre, {(btih2, "v1"): 12})
        assert m.model_totals([btih2], [])["tracker_completed"] == 12


def test_download_metrics_worked_example_rows_1_to_9(tmp_path: Path) -> None:
    mdir = tmp_path / "metrics"
    mdir.mkdir()
    btih = "a" * 40
    with Store(":memory:") as s1, Store(":memory:") as s2:
        r1 = DownloadMetrics(
            s1, metrics_dir=mdir, tracker_ids=("primary",), clock=lambda: 1_700_000_100.0
        )
        r2 = DownloadMetrics(
            s2, metrics_dir=mdir, tracker_ids=("primary",), clock=lambda: 1_700_000_200.0
        )
        r1.tick()
        r2.tick()

        def scrape(m: DownloadMetrics, obs: int) -> None:
            pre = m.snapshot_tracker_pairs("primary")
            m.apply_tracker_readings("primary", pre, {(btih, "v1"): obs})

        # Row 1: both scrape 10 -> (0,10) / (0,10) -> 10 / 10
        scrape(r1, 10)
        scrape(r2, 10)
        assert r1.snapshot_tracker_pairs("primary")[(btih, "v1")] == (0, 10)
        assert r2.snapshot_tracker_pairs("primary")[(btih, "v1")] == (0, 10)
        assert (r1.view()["tracker_completed"], r2.view()["tracker_completed"]) == (10, 10)

        # Row 2: +1 completion; only R1 scrapes 11, publishes before step 4; tracker restarts
        scrape(r1, 11)
        r1.tick()
        assert r1.snapshot_tracker_pairs("primary")[(btih, "v1")] == (0, 11)
        assert r2.snapshot_tracker_pairs("primary")[(btih, "v1")] == (0, 10)
        assert (r1.view()["tracker_completed"], r2.view()["tracker_completed"]) == (11, 10)

        # Row 3: R2 scrapes 0 before reading R1's file -> banks 10 -> (10,0)
        scrape(r2, 0)
        assert r2.snapshot_tracker_pairs("primary")[(btih, "v1")] == (10, 0)
        assert (r1.view()["tracker_completed"], r2.view()["tracker_completed"]) == (11, 10)

        # Row 4: R2 reconciles -> (0,11) > (10,0) -> adopts (0,11)
        r2.reconcile()
        assert r2.snapshot_tracker_pairs("primary")[(btih, "v1")] == (0, 11)
        assert (r1.view()["tracker_completed"], r2.view()["tracker_completed"]) == (11, 11)

        # Row 5: +2 completions; both scrape 2 (2 < 11 -> bank 11) -> (11,2) / (11,2) -> 13 / 13
        scrape(r1, 2)
        scrape(r2, 2)
        assert r1.snapshot_tracker_pairs("primary")[(btih, "v1")] == (11, 2)
        assert r2.snapshot_tracker_pairs("primary")[(btih, "v1")] == (11, 2)
        assert (r1.view()["tracker_completed"], r2.view()["tracker_completed"]) == (13, 13)

        # Row 6: Twin-only reset: R1 offline; tracker restarts; R2 scrapes 1 -> banks 2 -> (13,1)
        scrape(r2, 1)
        assert r2.snapshot_tracker_pairs("primary")[(btih, "v1")] == (13, 1)
        assert r2.view()["tracker_completed"] == 14

        # Row 7: +4 completions; R2 scrapes 5 -> (13,5) -> 18, publishes before step 8
        scrape(r2, 5)
        r2.tick()
        assert r2.snapshot_tracker_pairs("primary")[(btih, "v1")] == (13, 5)
        assert r2.view()["tracker_completed"] == 18

        # Row 8: R1 back; reconcile before its first scrape -> adopts (13,5) -> 18 / 18
        r1.reconcile()
        assert r1.snapshot_tracker_pairs("primary")[(btih, "v1")] == (13, 5)
        assert (r1.view()["tracker_completed"], r2.view()["tracker_completed"]) == (18, 18)

        # Row 9: R1 scrapes 5 (>=5, no bank) -> (13,5) / (13,5) -> 18 / 18
        scrape(r1, 5)
        assert r1.snapshot_tracker_pairs("primary")[(btih, "v1")] == (13, 5)
        assert (r1.view()["tracker_completed"], r2.view()["tracker_completed"]) == (18, 18)
        # Earliest since propagated across both replicas
        assert r1.view()["since"] == 1_700_000_100
        assert r2.view()["since"] == 1_700_000_100


def test_download_metrics_ordering_guard_and_hybrid_aggregation(tmp_path: Path) -> None:
    mdir = tmp_path / "metrics"
    mdir.mkdir()
    btih = "b" * 40

    with Store(":memory:") as s1, Store(":memory:") as s2:
        r1 = DownloadMetrics(
            s1, metrics_dir=mdir, tracker_ids=("primary", "standby"), clock=lambda: 1000.0
        )
        r2 = DownloadMetrics(
            s2, metrics_dir=mdir, tracker_ids=("primary", "standby"), clock=lambda: 1000.0
        )
        r1.tick()
        r2.tick()

        # Ordering guard: R1 captures pre=(0,10), R2 publishes (0,11), R1 reconciles to (0,11),
        # then R1 applies stale reading 10 -> stays (0,11), NOT (11,10).
        r1.apply_tracker_readings("primary", {}, {(btih, "v1"): 10})
        pre_r1 = r1.snapshot_tracker_pairs("primary")
        assert pre_r1[(btih, "v1")] == (0, 10)

        r2.apply_tracker_readings("primary", {}, {(btih, "v1"): 11})
        r2.tick()
        r1.reconcile()
        assert r1.snapshot_tracker_pairs("primary")[(btih, "v1")] == (0, 11)

        r1.apply_tracker_readings("primary", pre_r1, {(btih, "v1"): 10})
        assert r1.snapshot_tracker_pairs("primary")[(btih, "v1")] == (0, 11)
        assert r1.view()["tracker_completed"] == 11

        # Hybrid: v1 and v2 each +1 gives +1; primary v1=10 + standby v2=3 = 13
        btih_h = "c" * 40
        r1.apply_tracker_readings("primary", {}, {(btih_h, "v1"): 10, (btih_h, "v2"): 10})
        assert r1.model_totals([btih_h], [])["tracker_completed"] == 10
        pre_p = r1.snapshot_tracker_pairs("primary")
        r1.apply_tracker_readings("primary", pre_p, {(btih_h, "v1"): 11, (btih_h, "v2"): 11})
        assert r1.model_totals([btih_h], [])["tracker_completed"] == 11
        # Reset test on a fresh btih: primary v1=10 + standby v2=3 = 13
        btih_h2 = "d" * 40
        r1.apply_tracker_readings("primary", {}, {(btih_h2, "v1"): 10})
        r1.apply_tracker_readings("standby", {}, {(btih_h2, "v2"): 3})
        assert r1.model_totals([btih_h2], [])["tracker_completed"] == 13


def test_download_metrics_b_summing_rebuilt_replica_and_outages(tmp_path: Path) -> None:
    mdir = tmp_path / "metrics"
    sha1 = "1" * 64
    sha2 = "2" * 64
    btih = "e" * 40

    # Startup with missing/unavailable metrics dir gives null view until recovery
    with Store(":memory:") as s1, Store(":memory:") as s2:
        r1 = DownloadMetrics(s1, metrics_dir=mdir, tracker_ids=("primary",), clock=lambda: 5000.0)
        assert r1.ready() is False
        assert r1.view() == {"tracker_completed": None, "torrent_files": None, "since": None}
        assert r1.health()["snapshot_dir"] == "unavailable"
        r1.tick()
        assert r1.ready() is False
        assert r1.view() == {"tracker_completed": None, "torrent_files": None, "since": None}

        # Create dir + a retired-id peer file -> recovery makes view available
        mdir.mkdir()
        retired_id = "deadbeef01234567"
        (mdir / f"replica-{retired_id}.json").write_text(
            json.dumps(
                {
                    "schema": SNAPSHOT_SCHEMA,
                    "version": SNAPSHOT_VERSION,
                    "replica_id": retired_id,
                    "since": 4000,
                    "written_at": 4500,
                    "a": {"primary": {btih: {"v1": [2, 3]}}},
                    "b": {sha1: 7},
                }
            ),
            encoding="utf-8",
        )
        r1.tick()
        assert r1.ready() is True
        assert r1.health()["snapshot_dir"] == "ok"
        assert r1.view() == {"tracker_completed": 5, "torrent_files": 7, "since": 4000}

        # Live peer R2 records GETs and publishes; R1 sums own + peer + retired,
        # and a new GET on R1 is visible immediately without a tick.
        r2 = DownloadMetrics(s2, metrics_dir=mdir, tracker_ids=("primary",), clock=lambda: 5100.0)
        r2.tick()
        r2.record_torrent_get(sha1)
        r2.record_torrent_get(sha2)
        r2.tick()

        r1.reconcile()
        assert r1.view()["torrent_files"] == 9
        r1.record_torrent_get(sha1)
        # Visible immediately without tick()
        assert r1.view()["torrent_files"] == 10
        assert r1.model_totals([btih], [sha1]) == {
            "tracker_completed": 5,
            "torrent_files": 9,
            "since": 4000,
        }
        r1.tick()

        # Rebuilt replica (fresh DB -> new replica_id, same metrics dir) matches twin after initial tick
        with Store(":memory:") as s_rebuilt:
            r3 = DownloadMetrics(
                s_rebuilt, metrics_dir=mdir, tracker_ids=("primary",), clock=lambda: 5200.0
            )
            assert r3.replica_id not in (r1.replica_id, r2.replica_id, retired_id)
            r3.tick()
            assert r3.view() == r1.view()
            assert r3.view() == {"tracker_completed": 5, "torrent_files": 10, "since": 4000}

        # Later outage (dir removed) keeps last good view instead of nulling it
        backup = tmp_path / "metrics_backup"
        mdir.rename(backup)
        r1.tick()
        assert r1.ready() is True
        assert r1.health()["snapshot_dir"] == "unavailable"
        assert r1.view() == {"tracker_completed": 5, "torrent_files": 10, "since": 4000}
        backup.rename(mdir)
        r1.tick()
        assert r1.health()["snapshot_dir"] == "ok"


def test_download_metrics_hostile_snapshots_unwritable_dir_capacity_and_empty_guard(
    tmp_path: Path,
) -> None:
    mdir = tmp_path / "metrics"
    mdir.mkdir()
    peer_id = "0123456789abcdef"
    peer_path = mdir / f"replica-{peer_id}.json"
    btih = "f" * 40
    sha = "9" * 64

    good_snap = json.dumps(
        {
            "schema": SNAPSHOT_SCHEMA,
            "version": SNAPSHOT_VERSION,
            "replica_id": peer_id,
            "since": 3000,
            "written_at": 3005,
            "a": {"primary": {btih: {"v1": [4, 2]}}},
            "b": {sha: 11},
        }
    )
    peer_path.write_text(good_snap, encoding="utf-8")
    # Dotfile and non-matching files are ignored
    (mdir / ".hidden.json").write_text("{corrupt", encoding="utf-8")
    (mdir / "notes.txt").write_text("ignore", encoding="utf-8")

    with Store(":memory:") as st:
        m = DownloadMetrics(
            st,
            metrics_dir=mdir,
            tracker_ids=("primary",),
            clock=lambda: 3100.0,
            max_snapshot_bytes=4096,
        )
        m.tick()
        assert m.view() == {"tracker_completed": 6, "torrent_files": 11, "since": 3000}

        # 1. Corrupt peer file keeps last good parse
        peer_path.write_text("{not-json", encoding="utf-8")
        m.reconcile()
        assert m.view() == {"tracker_completed": 6, "torrent_files": 11, "since": 3000}

        # 2. Oversized peer file keeps last good parse
        peer_path.write_bytes(b"{" + b" " * 5000 + b"}")
        m.reconcile()
        assert m.view() == {"tracker_completed": 6, "torrent_files": 11, "since": 3000}

        # 3. Wrong replica_id inside file keeps last good parse
        peer_path.write_text(
            json.dumps(
                {
                    "schema": SNAPSHOT_SCHEMA,
                    "version": SNAPSHOT_VERSION,
                    "replica_id": "fedcba9876543210",
                    "since": 100,
                    "written_at": 200,
                    "a": {},
                    "b": {sha: 999},
                }
            ),
            encoding="utf-8",
        )
        m.reconcile()
        assert m.view() == {"tracker_completed": 6, "torrent_files": 11, "since": 3000}

        # 4. Symlinked peer file rejected via O_NOFOLLOW; last good parse kept
        target = tmp_path / "outside.json"
        target.write_text(
            json.dumps(
                {
                    "schema": SNAPSHOT_SCHEMA,
                    "version": SNAPSHOT_VERSION,
                    "replica_id": peer_id,
                    "since": 100,
                    "written_at": 200,
                    "a": {},
                    "b": {sha: 777},
                }
            ),
            encoding="utf-8",
        )
        peer_path.unlink()
        os.symlink(target, peer_path)
        m.reconcile()
        assert m.view() == {"tracker_completed": 6, "torrent_files": 11, "since": 3000}

        # 5. Unwritable dir does not raise and health shows unavailable
        if os.geteuid() != 0:
            mdir.chmod(0o555)
            try:
                m.record_torrent_get(sha)
                m.tick()
                assert m.health()["snapshot_dir"] == "unavailable"
            finally:
                mdir.chmod(0o755)
            m.tick()
            assert m.health()["snapshot_dir"] == "ok"

    # 6. Capacity: new keys dropped, existing keys updated, health="capacity", written file validates
    cap_dir = tmp_path / "cap_metrics"
    cap_dir.mkdir()
    with Store(":memory:") as st_cap:
        mc = DownloadMetrics(
            st_cap,
            metrics_dir=cap_dir,
            tracker_ids=("primary",),
            clock=lambda: 6000.0,
            max_btihs_per_tracker=2,
            max_shas=2,
        )
        mc.tick()
        b1, b2, b3 = "1" * 40, "2" * 40, "3" * 40
        s1_hex, s2_hex, s3_hex = "a" * 64, "b" * 64, "c" * 64
        mc.apply_tracker_readings("primary", {}, {(b1, "v1"): 2, (b2, "v1"): 3, (b3, "v1"): 99})
        mc.record_torrent_get(s1_hex)
        mc.record_torrent_get(s2_hex)
        mc.record_torrent_get(s3_hex)
        mc.record_torrent_get(s1_hex)  # existing key still increments
        mc.tick()

        assert mc.health()["snapshot_dir"] == "capacity"
        assert mc.view()["tracker_completed"] == 5  # b3 dropped
        assert mc.view()["torrent_files"] == 3  # s3 dropped, s1 incremented to 2 + s2=1
        written = (cap_dir / f"replica-{mc.replica_id}.json").read_bytes()
        parsed = parse_snapshot_bytes(written, mc.replica_id, max_btihs_per_tracker=2, max_shas=2)
        assert parsed is not None
        assert set(parsed.b.keys()) == {s1_hex, s2_hex}
        assert parsed.b[s1_hex] == 2

    # 7. Own file is never overwritten with empty state; startup own B = max(sqlite, own file)
    own_dir = tmp_path / "own_guard"
    own_dir.mkdir()
    fixed_rid = "1122334455667788"
    own_file = own_dir / f"replica-{fixed_rid}.json"
    # Case 7a: corrupt own file + empty DB -> tick() refuses to overwrite with empty state
    corrupt_bytes = b'{"partial": true'
    own_file.write_bytes(corrupt_bytes)
    with Store(":memory:") as st_empty:
        st_empty.set_catalog_meta("dl_metrics_replica_id", fixed_rid)
        me = DownloadMetrics(
            st_empty, metrics_dir=own_dir, tracker_ids=("primary",), clock=lambda: 7000.0
        )
        me.tick()
        assert own_file.read_bytes() == corrupt_bytes

    # Case 7b: valid own file has higher B than SQLite -> startup merges max(sqlite, own file)
    own_file.write_text(
        json.dumps(
            {
                "schema": SNAPSHOT_SCHEMA,
                "version": SNAPSHOT_VERSION,
                "replica_id": fixed_rid,
                "since": 6500,
                "written_at": 6600,
                "a": {"primary": {btih: {"v1": [1, 4]}}},
                "b": {sha: 15},
            }
        ),
        encoding="utf-8",
    )
    with Store(":memory:") as st_lag:
        st_lag.set_catalog_meta("dl_metrics_replica_id", fixed_rid)
        st_lag.dl_flush_torrent_gets([(sha, 4, 6500.0)])
        ml = DownloadMetrics(
            st_lag, metrics_dir=own_dir, tracker_ids=("primary",), clock=lambda: 7000.0
        )
        ml.tick()
        assert ml.view() == {"tracker_completed": 5, "torrent_files": 15, "since": 6500}
        assert st_lag.dl_load_torrent_gets() == {sha: 15}


def _make_live_model_event(
    kp: Any, repo: str, *, seed: str = "m1", created_at: int = DEMO_BASE_TS
) -> tuple[Any, dict[str, Any], bytes]:
    files_map = {
        "config.json": _make_json({"seed": seed}),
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
        "license": "Apache-2.0",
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
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body, raw_t


def test_cli_internal_tracker_scrape_and_metrics_dir_validation() -> None:
    parser = build_catalog_parser()

    cfg = config_from_args(
        parser.parse_args(
            [
                "--db",
                ":memory:",
                "--no-relays",
                "--internal-tracker-scrape",
                "primary=tracker_one",
                "--internal-tracker-scrape",
                "standby=tracker_two.internal",
                "--metrics-dir",
                "/tmp/sb-metrics-test",
            ]
        )
    )
    assert cfg.internal_trackers == (
        ("primary", "tracker_one"),
        ("standby", "tracker_two.internal"),
    )
    assert cfg.metrics_dir == "/tmp/sb-metrics-test"

    # --no-scrape ignores --internal-tracker-scrape
    cfg_noscrape = config_from_args(
        parser.parse_args(
            [
                "--db",
                ":memory:",
                "--no-relays",
                "--no-scrape",
                "--internal-tracker-scrape",
                "primary=tracker_one",
            ]
        )
    )
    assert cfg_noscrape.scrape_enabled is False
    assert cfg_noscrape.internal_trackers == ()

    # Reject bad syntax, bad ID/HOST, IP literals, duplicates, >4, and --demo combos
    bad_argvs = [
        ["--demo", "--internal-tracker-scrape", "primary=tracker_one"],
        ["--demo", "--metrics-dir", "/tmp/m"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", "missing_eq"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", "BAD_ID=tracker_one"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", f"{'a' * 33}=tracker_one"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", "p=-badhost"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", "p=tracker:6969"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", "p=10.0.0.1"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", "p=127.0.0.1"],
        ["--db", ":memory:", "--no-relays", "--internal-tracker-scrape", "p=127.1"],
        [
            "--db",
            ":memory:",
            "--no-relays",
            "--internal-tracker-scrape",
            "dup=host_a",
            "--internal-tracker-scrape",
            "dup=host_b",
        ],
        [
            "--db",
            ":memory:",
            "--no-relays",
            "--internal-tracker-scrape",
            "a=same_host",
            "--internal-tracker-scrape",
            "b=same_host",
        ],
        [
            "--db",
            ":memory:",
            "--no-relays",
            "--internal-tracker-scrape",
            "t1=h1",
            "--internal-tracker-scrape",
            "t2=h2",
            "--internal-tracker-scrape",
            "t3=h3",
            "--internal-tracker-scrape",
            "t4=h4",
            "--internal-tracker-scrape",
            "t5=h5",
        ],
    ]
    for argv in bad_argvs:
        with pytest.raises(ValueError):
            config_from_args(parser.parse_args(argv))


def test_torrent_routes_counting_flush_restart_demo_and_close(tmp_path: Path) -> None:
    kp = demo_keypair("metrics-routes-pub")
    ev, body, raw_t = _make_live_model_event(kp, "org/route-model", seed="routes")
    sha = body["torrent_file"]["sha256"]
    rev = body["revision"]

    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()
    _ev_b, _body_b, blob_bytes = _make_live_model_event(kp, "org/blob-model", seed="blob-only")
    blob_sha = hashlib.sha256(blob_bytes).hexdigest()
    (blob_dir / f"{blob_sha}.torrent").write_bytes(blob_bytes)

    db_path = tmp_path / "catalog.sqlite3"
    mdir = tmp_path / "metrics"
    mdir.mkdir()

    # Demo has no metrics object and no executor
    demo_srv = CatalogServer(CatalogConfig(mode="demo"))
    try:
        assert demo_srv.metrics is None
        assert demo_srv.indexer.metrics is None
        assert demo_srv._metrics_executor is None
    finally:
        demo_srv.close()

    async def _run() -> None:
        cfg = CatalogConfig(
            mode="live",
            db_path=str(db_path),
            torrent_blob_dir=str(blob_dir),
            metrics_dir=str(mdir),
            scrape_enabled=False,
        )
        srv = CatalogServer(
            cfg,
            clock=lambda: float(DEMO_BASE_TS + 10),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        assert srv.metrics is not None
        assert srv.indexer.metrics is srv.metrics
        assert srv._metrics_executor is not None
        assert srv.indexer.ingest_events([ev], now=DEMO_BASE_TS + 10).accepted == 1

        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # GET 200 on both routes counts +1 each; bytes & Cache-Control unchanged
                r1 = await cli.get(
                    f"/api/v1/models/{kp.npub}/org/route-model/release.torrent?rev={rev}"
                )
                assert r1.status == 200
                assert await r1.read() == raw_t
                assert r1.headers["Cache-Control"] == "public, max-age=3600"

                r2 = await cli.get(f"/api/v1/torrents/{blob_sha}.torrent")
                assert r2.status == 200
                assert await r2.read() == blob_bytes
                assert r2.headers["Cache-Control"] == "public, max-age=31536000, immutable"

                # HEAD, Range, 404, and bad names count 0
                assert (
                    await cli.head(
                        f"/api/v1/models/{kp.npub}/org/route-model/release.torrent?rev={rev}"
                    )
                ).status == 200
                assert (await cli.head(f"/api/v1/torrents/{blob_sha}.torrent")).status == 200
                assert (
                    await cli.get(
                        f"/api/v1/models/{kp.npub}/org/route-model/release.torrent?rev={rev}",
                        headers={"Range": "bytes=0-10"},
                    )
                ).status == 200
                assert (
                    await cli.get(
                        f"/api/v1/torrents/{blob_sha}.torrent",
                        headers={"Range": "bytes=0-"},
                    )
                ).status == 200
                assert (
                    await cli.get(f"/api/v1/models/{kp.npub}/org/no-such-model/release.torrent")
                ).status == 404
                assert (await cli.get(f"/api/v1/torrents/{'0' * 64}.torrent")).status == 404
                assert (await cli.get("/api/v1/torrents/not-a-sha.torrent")).status == 404
                assert (await cli.get("/api/v1/torrents/bad.txt")).status == 404

                for _ in range(100):
                    if srv.metrics.ready():
                        break
                    await asyncio.sleep(0.01)
                assert srv.metrics.view()["torrent_files"] == 2
                assert srv.metrics.model_totals([], [sha])["torrent_files"] == 1
                assert srv.metrics.model_totals([], [blob_sha])["torrent_files"] == 1
        finally:
            srv.close()
        assert srv._metrics_executor is None

        # Restart with same DB + metrics dir keeps flushed totals
        srv2 = CatalogServer(
            cfg,
            clock=lambda: float(DEMO_BASE_TS + 20),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv2.metrics is not None
            async with test_utils.TestClient(test_utils.TestServer(srv2.build_app())) as _cli2:
                for _ in range(100):
                    if srv2.metrics.ready():
                        break
                    await asyncio.sleep(0.01)
                assert srv2.metrics.view()["torrent_files"] == 2
                assert srv2.metrics.model_totals([], [sha])["torrent_files"] == 1
                assert srv2.metrics.model_totals([], [blob_sha])["torrent_files"] == 1
        finally:
            srv2.close()
            assert srv2._metrics_executor is None

    asyncio.run(_run())


def test_scraper_internal_pass_batch_error_backoff_and_status(tmp_path: Path) -> None:
    # Two swarms + batch_size=1 so a single tracker takes 2 batches.
    kp = demo_keypair("metrics-scrape-pub")
    ev1, body1, _ = _make_live_model_event(kp, "org/scrape-a", seed="sa")
    ev2, body2, _ = _make_live_model_event(kp, "org/scrape-b", seed="sb")
    btih1 = body1["torrents"][0]["btih"]
    btih2 = body2["torrents"][0]["btih"]
    ih1 = bytes.fromhex(btih1)
    ih2 = bytes.fromhex(btih2)

    lb_net = (ipaddress.ip_network("127.0.0.0/8"),)

    # Custom HTTP tracker server that fails the 2nd batch for host "flaky" and succeeds for "good"
    calls_by_host: dict[str, int] = {"good": 0, "flaky": 0}
    lock = threading.Lock()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            host_hdr = (self.headers.get("Host") or "").split(":", 1)[0]
            with lock:
                calls_by_host[host_hdr] = calls_by_host.get(host_hdr, 0) + 1
                call_n = calls_by_host[host_hdr]
            if host_hdr == "flaky" and call_n >= 2:
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            files = {
                ih1: {b"complete": 1, b"incomplete": 0, b"downloaded": 4},
                ih2: {b"complete": 1, b"incomplete": 0, b"downloaded": 7},
            }
            payload = bencode({b"files": files})
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv_http = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv_http.server_address[1]
    thread = threading.Thread(target=srv_http.serve_forever, daemon=True)
    thread.start()

    try:
        with Store(":memory:") as st:
            from shardbee.catalog.indexer import CatalogIndexer

            idx = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: float(DEMO_BASE_TS))
            assert idx.ingest_events([ev1, ev2], now=DEMO_BASE_TS).accepted == 2

            now = [10_000.0]
            metrics = DownloadMetrics(st, tracker_ids=("primary", "standby"), clock=lambda: now[0])
            scraper = TrackerScraper(
                st,
                primary_scrape_url="",
                batch_size=1,
                backoff_base_s=60.0,
                resolver=lambda _h, _p: ["127.0.0.1"],
                clock=lambda: now[0],
                internal_trackers=(("primary", "good"), ("standby", "flaky")),
                metrics=metrics,
                internal_scrape_port=port,
                internal_allowed_networks=lb_net,
            )

            asyncio.run(scraper.scrape_once())

            # "good" succeeded all batches; "flaky" succeeded batch 1, failed batch 2 and stopped
            assert metrics.health()["internal_trackers_ok"] == 1
            assert metrics.health()["internal_trackers_total"] == 2
            assert scraper._is_backed_off("internal:standby", now[0] + 1.0) is True
            assert scraper._is_backed_off("internal:primary", now[0] + 1.0) is False
            # Completed batch 1 from flaky was STILL applied; total includes good (4+7=11) + flaky's batch 1
            assert (
                calls_by_host["flaky"] == 2
            )  # stopped after 2nd batch failed (did not run batches 3,4)
            assert metrics.view()["tracker_completed"] is not None
            assert metrics.view()["tracker_completed"] > 11

            # Next cycle while standby is backed off does NOT call flaky again
            now[0] += 10.0
            prev_flaky_calls = calls_by_host["flaky"]
            asyncio.run(scraper.scrape_once())
            assert calls_by_host["flaky"] == prev_flaky_calls
            assert metrics.health()["internal_trackers_ok"] == 1
    finally:
        srv_http.shutdown()
        srv_http.server_close()
        thread.join(timeout=2.0)


def test_api_ssr_cache_hit_miss_warm_path_and_healthz_privacy(tmp_path: Path) -> None:
    kp = demo_keypair("metrics-api-pub")
    ev1, body1, _ = _make_live_model_event(
        kp, "org/multi-rev", seed="rev1", created_at=DEMO_BASE_TS
    )
    ev2, body2, _ = _make_live_model_event(
        kp, "org/multi-rev", seed="rev2", created_at=DEMO_BASE_TS + 100
    )
    ev_other, body_other, _ = _make_live_model_event(
        kp, "org/other-model", seed="other", created_at=DEMO_BASE_TS + 200
    )
    btih1 = body1["torrents"][0]["btih"]
    btih2 = body2["torrents"][0]["btih"]
    sha1 = body1["torrent_file"]["sha256"]
    sha2 = body2["torrent_file"]["sha256"]
    btih_other = body_other["torrents"][0]["btih"]
    sha_other = body_other["torrent_file"]["sha256"]

    async def _run() -> None:
        # 1. Demo mode: downloads is null everywhere; fallback SSR copy shown
        srv_demo = CatalogServer(CatalogConfig(mode="demo"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                st_demo = await (await cli.get("/api/v1/stats")).json()
                assert st_demo["downloads"] is None
                models_demo = (await (await cli.get("/api/v1/models")).json())["items"]
                m0 = models_demo[0]
                det_demo = await (await cli.get(f"/api/v1/models/{m0['npub']}/{m0['repo']}")).json()
                assert det_demo["downloads"] is None
                home_demo = await (await cli.get("/")).text()
                assert 'data-metric-slot="downloads">Open network · ' in home_demo
                assert "reported to ShardBee's tracker" not in home_demo
        finally:
            srv_demo.close()

        # 2. Shared-dir mode before initial refresh (dir missing -> all three fields null)
        missing_dir = tmp_path / "missing_metrics"
        srv_unavail = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                metrics_dir=str(missing_dir),
                internal_trackers=(("primary", "internal_tracker_one"),),
                scrape_enabled=True,
            ),
            clock=lambda: float(DEMO_BASE_TS + 500),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            assert srv_unavail.indexer.ingest_events([ev1], now=DEMO_BASE_TS + 500).accepted == 1
            async with test_utils.TestClient(test_utils.TestServer(srv_unavail.build_app())) as cli:
                st_u = await (await cli.get("/api/v1/stats")).json()
                assert st_u["downloads"] == {
                    "tracker_completed": None,
                    "torrent_files": None,
                    "since": None,
                }
                det_u = await (await cli.get(f"/api/v1/models/{kp.npub}/org/multi-rev")).json()
                assert det_u["downloads"] == {
                    "tracker_completed": None,
                    "torrent_files": None,
                    "since": None,
                }
                home_u = await (await cli.get("/")).text()
                assert 'data-metric-slot="downloads">Open network · ' in home_u
        finally:
            srv_unavail.close()

        # 3. Live mode: null vs int, multi-revision summing, cache hit & miss, SSR singular/plural,
        # warm /api/v1/stats off-worker, and /healthz privacy.
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                internal_trackers=(("primary", "secret_internal_host"),),
                scrape_enabled=True,
            ),
            clock=lambda: float(DEMO_BASE_TS + 600),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        assert srv.metrics is not None
        assert srv.indexer.ingest_events([ev1, ev2, ev_other], now=DEMO_BASE_TS + 600).accepted == 3
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Initially no A state -> tracker_completed is None, torrent_files is 0
                st0 = await (await cli.get("/api/v1/stats")).json()
                assert st0["downloads"] == {
                    "tracker_completed": None,
                    "torrent_files": 0,
                    "since": DEMO_BASE_TS + 600,
                }
                home0 = await (await cli.get("/")).text()
                assert 'data-metric-slot="downloads">Open network · ' in home0

                # A == 0 falls back on homepage & omitted on model SSR
                srv.metrics.apply_tracker_readings("primary", {}, {(btih1, "v1"): 0})
                st_zero = await (await cli.get("/api/v1/stats")).json()
                assert st_zero["downloads"]["tracker_completed"] == 0
                home_zero = await (await cli.get("/")).text()
                assert 'data-metric-slot="downloads">Open network · ' in home_zero
                det_html_zero = await (await cli.get(f"/models/{kp.npub}/org/multi-rev")).text()
                assert "reported to ShardBee's tracker" not in det_html_zero
                assert ".torrent file" not in det_html_zero

                # Singular A == 1 and B == 1 on multi-rev; other-model has no A state -> null
                srv.metrics.apply_tracker_readings(
                    "primary", srv.metrics.snapshot_tracker_pairs("primary"), {(btih1, "v1"): 1}
                )
                srv.metrics.record_torrent_get(sha1)

                # Cache miss populates _model_detail_cache WITHOUT storing downloads inside it
                det_miss = await (await cli.get(f"/api/v1/models/{kp.npub}/org/multi-rev")).json()
                assert det_miss["downloads"] == {
                    "tracker_completed": 1,
                    "torrent_files": 1,
                    "since": DEMO_BASE_TS + 600,
                }
                cache_key_before = srv.indexer._model_detail_cache_key
                cached_entry = srv.indexer._model_detail_cache[(kp.pubkey_hex, "org/multi-rev", "")]
                assert "downloads" not in cached_entry

                home_1 = await (await cli.get("/")).text()
                assert (
                    '<span data-metric-slot="downloads">1+ completed download '
                    "reported to ShardBee's tracker</span>"
                ) in home_1
                det_html_1 = await (await cli.get(f"/models/{kp.npub}/org/multi-rev")).text()
                assert " · 1+ completed download reported to ShardBee's tracker" in det_html_1
                assert " · 1 .torrent file request served by the catalog" in det_html_1

                # Other model has no btih in A state -> tracker_completed is None, torrent_files is 0
                det_other = await (
                    await cli.get(f"/api/v1/models/{kp.npub}/org/other-model")
                ).json()
                assert det_other["downloads"] == {
                    "tracker_completed": None,
                    "torrent_files": 0,
                    "since": DEMO_BASE_TS + 600,
                }

                # Mutate counters across BOTH revisions without touching cache generation -> cache HIT updates!
                srv.metrics.apply_tracker_readings(
                    "primary",
                    srv.metrics.snapshot_tracker_pairs("primary"),
                    {(btih1, "v1"): 1000, (btih2, "v1"): 234, (btih_other, "v1"): 5},
                )
                srv.metrics.record_torrent_get(sha2)
                srv.metrics.record_torrent_get(sha_other)

                det_hit = await (await cli.get(f"/api/v1/models/{kp.npub}/org/multi-rev")).json()
                assert srv.indexer._model_detail_cache_key == cache_key_before
                assert det_hit["downloads"] == {
                    "tracker_completed": 1234,
                    "torrent_files": 2,
                    "since": DEMO_BASE_TS + 600,
                }
                home_many = await (await cli.get("/")).text()
                assert (
                    '<span data-metric-slot="downloads">1,239+ completed downloads '
                    "reported to ShardBee's tracker</span>"
                ) in home_many
                det_html_many = await (await cli.get(f"/models/{kp.npub}/org/multi-rev")).text()
                assert (
                    " · 1,234+ completed downloads reported to ShardBee's tracker" in det_html_many
                )
                assert " · 2 .torrent file requests served by the catalog" in det_html_many

                # Warm /api/v1/stats and "/" SSR serve off-worker while worker thread is blocked
                srv.indexer.warm_home_caches()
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

                    # Increment B while worker is blocked; warm /api/v1/stats reads live memory!
                    srv.metrics.record_torrent_get(sha1)
                    r_st, r_home = await asyncio.wait_for(
                        asyncio.gather(cli.get("/api/v1/stats"), cli.get("/")),
                        timeout=2.0,
                    )
                    assert r_st.status == 200
                    assert r_home.status == 200
                    st_warm = await r_st.json()
                    assert st_warm["downloads"]["tracker_completed"] == 1239
                    assert st_warm["downloads"]["torrent_files"] == 4
                    assert "1,239+ completed downloads" in await r_home.text()
                finally:
                    gate.set()
                    srv.indexer.list_models = orig_list  # type: ignore[method-assign]
                assert (await blocker).status == 200

                # /healthz download_metrics has exact schema and zero totals, hostnames, replica ids, or hashes
                srv.metrics.record_internal_status(1, 1)
                hz = await (await cli.get("/healthz")).json()
                dm = hz["download_metrics"]
                assert set(dm.keys()) == {
                    "enabled",
                    "internal_trackers_ok",
                    "internal_trackers_total",
                    "snapshot_dir",
                    "peer_snapshots",
                    "last_flush_at",
                }
                assert dm["enabled"] is True
                assert dm["internal_trackers_ok"] == 1
                assert dm["internal_trackers_total"] == 1
                assert dm["snapshot_dir"] == "disabled"
                dm_raw = json.dumps(dm)
                for forbidden in (
                    "secret_internal_host",
                    srv.metrics.replica_id,
                    btih1,
                    sha1,
                    "1239",
                    "1234",
                ):
                    assert forbidden not in dm_raw
        finally:
            srv.close()

    asyncio.run(_run())


def test_catalog_js_download_metrics_tile_facts_and_swarm_summary() -> None:
    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")

    js_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    )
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
    scrollIntoView() {},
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
function textOf(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (node.nodeType === 3) return node.textContent || "";
  return (node.textContent || "") + (node.children || []).map(textOf).join("");
}

function runScenario(initialUrl, fetchMap, mode = "live") {
  const urlObj = new URL(initialUrl, "https://shardbee.example");
  const appEl = makeNode("div");
  appEl.id = "catalog-app";
  appEl.dataset = { appName: "shardbee", mode, route: "home" };
  const mainEl = makeNode("main");
  mainEl.id = "catalog-main";
  const toastEl = makeNode("div");
  const netToggle = makeNode("button");
  const netDrawer = makeNode("div");

  const loc = {
    origin: urlObj.origin,
    pathname: urlObj.pathname,
    search: urlObj.search,
    hash: urlObj.hash,
  };
  const sandbox = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map,
    Math, RegExp, Error, Promise, encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout,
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
        return findAll(mainEl, (n) => n.id === id)[0] || null;
      },
      querySelectorAll() { return []; },
    },
    fetch: async (path) => {
      const data = typeof fetchMap === "function" ? await fetchMap(path) : fetchMap[path];
      if (!data) return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      return { ok: true, status: 200, json: async () => data };
    },
  };
  sandbox.window = {
    location: loc,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    history: { pushState() {}, replaceState() {} },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    addEventListener() {},
  };
  vm.runInNewContext(code, sandbox);
  return new Promise((resolve) => setTimeout(() => resolve({ mainEl }), 40));
}

function baseStats(downloads, includeKey = true) {
  const st = {
    models: 10, verified_models: 8, selected_verified_models: 8, manifests: 12, live_models: 6,
    total_bytes: 1024 * 1024, total_files: 4, scrape_enabled: true,
    bounties: 0, open_bounties: 0, default_relays: ["wss://r1", "wss://r2", "wss://r3", "wss://r4"],
  };
  if (includeKey) st.downloads = downloads;
  return st;
}

function baseModel(downloads) {
  return {
    pubkey: "a".repeat(64),
    npub: "npub1pub",
    repo: "org/test-model",
    revision: "1".repeat(40),
    btih: "2".repeat(40),
    btmh: "3".repeat(64),
    origin: "native",
    origin_label: "Native on ShardBee",
    verified: true,
    verification_status: "torrent_verified",
    verification_label: "Torrent checked",
    pull_supported: true,
    license: "Apache-2.0",
    file_count: 2,
    total_bytes: 4096,
    files: [{ path: "config.json", role: "config", size: 100, sha256: "4".repeat(64) }],
    trackers: [],
    refs: {},
    tags: {},
    available_revisions: [],
    bounties: [],
    donations: null,
    snippets: { pull_cmd: "shardbee pull ...", hf_endpoint_supported: false, hf_repo_id: null },
    swarm_status: "live",
    seeders: 3,
    leechers: 2,
    completed: 999,
    created_at: 1750000000,
    added_at: 1750000000,
    is_new: false,
    featured: false,
    mode: "live",
    downloads,
  };
}

(async () => {
  // 1. Tile 4: A > 0 (comma-grouped), A == 0, A == null, downloads absent, and demo fallback
  const tile4Of = async (st, mode = "live") => {
    const res = await runScenario("/", (p) => {
      if (p === "/api/v1/stats") return st;
      if (p.startsWith("/api/v1/models")) return { items: [], server_time: 1750000000 };
      return null;
    }, mode);
    const slot = findAll(res.mainEl, (n) => n.attrs && n.attrs["data-metric-slot"] === "downloads")[0];
    assert(slot, "data-metric-slot=downloads must exist");
    return slot.children.map((c) => c.textContent);
  };

  assert.deepStrictEqual(
    await tile4Of(baseStats({ tracker_completed: 12345, torrent_files: 99, since: 1700000000 })),
    ["Completed downloads", "12,345+", "reported to ShardBee's tracker"]
  );
  assert.deepStrictEqual(
    await tile4Of(baseStats({ tracker_completed: 0, torrent_files: 50, since: 1700000000 })),
    ["Open network", "4 relays", "HF · Official Magnets · Academic"]
  );
  assert.deepStrictEqual(
    await tile4Of(baseStats({ tracker_completed: null, torrent_files: 50, since: 1700000000 })),
    ["Open network", "4 relays", "HF · Official Magnets · Academic"]
  );
  assert.deepStrictEqual(
    await tile4Of(baseStats(null, false)),
    ["Open network", "4 relays", "HF · Official Magnets · Academic"]
  );
  assert.deepStrictEqual(
    await tile4Of(baseStats({ tracker_completed: 500, torrent_files: 50, since: 1700000000 }), "demo"),
    ["Open network", "4 relays", "HF · Official Magnets · Academic"]
  );

  // 2. Model page facts strip & swarm summary: singular, plural, zero/null omission
  const renderDetail = async (downloads, mode = "live") => {
    const m = baseModel(downloads);
    m.mode = mode;
    const res = await runScenario("/models/npub1pub/org/test-model", (p) => {
      if (p.startsWith("/api/v1/models/")) return m;
      return null;
    }, mode);
    const factsRow = findAll(res.mainEl, (n) => n.className === "facts-row")[0];
    const facts = factsRow.children.map((ch) => ({ text: textOf(ch), title: ch.attrs.title || "" }));
    const allText = textOf(res.mainEl);
    return { facts, allText };
  };

  // Singular B == 1 and A == 1 -> raw m.completed (999) replaced by durable 1+
  const d1 = await renderDetail({ tracker_completed: 1, torrent_files: 1, since: 1700000000 });
  const dlFact1 = d1.facts.find((f) => f.text.startsWith("Downloads: "));
  const tfFact1 = d1.facts.find((f) => f.text.startsWith(".torrent files: "));
  assert(dlFact1);
  assert.strictEqual(dlFact1.text, "Downloads: 1+ completed, reported to ShardBee's tracker");
  assert.strictEqual(dlFact1.title, "Completed downloads reported to ShardBee's tracker across retained revisions.");
  assert(tfFact1);
  assert.strictEqual(tfFact1.text, ".torrent files: 1 request served by the catalog");
  assert.strictEqual(tfFact1.title, "Catalog requests for .torrent files. Cached copies and range requests aren't counted.");
  assert(d1.allText.includes("3 seeders · 2 leechers · 1+ completed (live)"), d1.allText);
  assert(!d1.allText.includes("999 completed"));

  // Plural A == 1200, B == 42
  const dMany = await renderDetail({ tracker_completed: 1200, torrent_files: 42, since: 1700000000 });
  assert.strictEqual(
    dMany.facts.find((f) => f.text.startsWith("Downloads: ")).text,
    "Downloads: 1,200+ completed, reported to ShardBee's tracker"
  );
  assert.strictEqual(
    dMany.facts.find((f) => f.text.startsWith(".torrent files: ")).text,
    ".torrent files: 42 requests served by the catalog"
  );
  assert(dMany.allText.includes("3 seeders · 2 leechers · 1,200+ completed (live)"));

  // Zero A == 0, B == 0 -> facts omitted, swarm summary shows durable 0+ completed
  const dZero = await renderDetail({ tracker_completed: 0, torrent_files: 0, since: 1700000000 });
  assert(!dZero.facts.some((f) => f.text.startsWith("Downloads: ")));
  assert(!dZero.facts.some((f) => f.text.startsWith(".torrent files: ")));
  assert(dZero.allText.includes("3 seeders · 2 leechers · 0+ completed (live)"));

  // Null tracker_completed -> facts omitted, swarm summary omits completed fragment entirely
  const dNull = await renderDetail({ tracker_completed: null, torrent_files: 0, since: 1700000000 });
  assert(!dNull.facts.some((f) => f.text.startsWith("Downloads: ")));
  assert(dNull.allText.includes("3 seeders · 2 leechers (live)"));
  assert(!dNull.allText.includes("completed (live)"));

  console.log("SPA_METRICS_OK");
})();
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "SPA_METRICS_OK" in proc.stdout


def test_stalled_metrics_tick_does_not_block_server_startup_or_readyz(tmp_path: Path) -> None:
    kp = demo_keypair("metrics-stall-start-pub")
    ev, _body, _raw = _make_live_model_event(kp, "org/stall-start", seed="stall-start")
    mdir = tmp_path / "metrics"
    mdir.mkdir()
    entered = threading.Event()
    release = threading.Event()

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                host="127.0.0.1",
                port=0,
                db_path=":memory:",
                metrics_dir=str(mdir),
                scrape_enabled=False,
            ),
            clock=lambda: float(DEMO_BASE_TS + 100),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        assert srv.metrics is not None
        assert srv.indexer.ingest_events([ev], now=DEMO_BASE_TS + 100).accepted == 1
        srv.indexer._mark_initial_sync_complete()
        orig_tick = srv.metrics.tick

        def _blocking_tick() -> None:
            entered.set()
            release.wait(timeout=5.0)
            orig_tick()

        srv.metrics.tick = _blocking_tick  # type: ignore[method-assign]
        try:
            await asyncio.wait_for(srv.start(), timeout=2.0)
            assert await asyncio.to_thread(entered.wait, 2.0)
            async with aiohttp.ClientSession() as sess:
                async with sess.get(f"http://127.0.0.1:{srv.port}/readyz") as r_rz:
                    assert r_rz.status == 200
                    assert (await r_rz.json())["ready"] is True
                async with sess.get(f"http://127.0.0.1:{srv.port}/api/v1/stats") as r_st:
                    assert r_st.status == 200
                    assert (await r_st.json())["downloads"] == {
                        "tracker_completed": None,
                        "torrent_files": None,
                        "since": None,
                    }
            release.set()
            for _ in range(100):
                if srv.metrics.ready():
                    break
                await asyncio.sleep(0.01)
            assert srv.metrics.ready() is True
            assert srv.metrics.view()["torrent_files"] == 0
        finally:
            release.set()
            await srv.stop()

    asyncio.run(_run())


def test_stalled_internal_metrics_call_does_not_freeze_public_scrape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scraper_mod, "INTERNAL_SCRAPE_PASS_TIMEOUT_S", 0.05, raising=False)
    kp = demo_keypair("metrics-stall-scrape-pub")
    ev, body, _raw = _make_live_model_event(kp, "org/stall-scrape", seed="stall-scrape")
    btih = body["torrents"][0]["btih"]
    entered = threading.Event()
    release = threading.Event()

    with FakeTracker(omit_peerless=True) as pub_tr, Store(":memory:") as st:
        from shardbee.catalog.indexer import CatalogIndexer

        pub_tr.set_scrape_counts(bytes.fromhex(btih), complete=3, incomplete=1, downloaded=5)
        idx = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: float(DEMO_BASE_TS))
        assert idx.ingest_events([ev], now=DEMO_BASE_TS).accepted == 1

        metrics = DownloadMetrics(st, tracker_ids=("primary",), clock=lambda: 10_000.0)
        metrics.record_internal_status(1, 1)

        def _blocking_reconcile() -> bool:
            entered.set()
            release.wait(timeout=5.0)
            return True

        metrics.reconcile = _blocking_reconcile  # type: ignore[method-assign]
        scraper = TrackerScraper(
            st,
            primary_scrape_url=pub_tr.scrape_url,
            allow_loopback=True,
            clock=lambda: 10_000.0,
            internal_trackers=(("primary", "internal_one"),),
            metrics=metrics,
        )

        async def _run() -> None:
            try:
                stats = await asyncio.wait_for(scraper.scrape_once(), timeout=0.5)
                assert entered.is_set()
                assert stats.swarms_live == 1
                assert scraper.last_scrape_at == 10_000.0
                assert scraper.last_stats.swarms_live == 1
                saved = st.get_swarm_stats(btih)
                assert saved is not None and saved["seeders"] == 3
                assert metrics.health()["internal_trackers_ok"] == 0
                assert metrics.health()["internal_trackers_total"] == 1
            finally:
                release.set()

        asyncio.run(_run())


def test_transient_own_snapshot_oserror_retries_without_overwriting_higher_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mdir = tmp_path / "metrics"
    mdir.mkdir()
    rid = "aabbccdd11223344"
    btih = "e" * 40
    sha = "7" * 64
    own_file = mdir / f"replica-{rid}.json"
    own_file.write_text(
        json.dumps(
            {
                "schema": SNAPSHOT_SCHEMA,
                "version": SNAPSHOT_VERSION,
                "replica_id": rid,
                "since": 8000,
                "written_at": 8100,
                "a": {"primary": {btih: {"v1": [3, 7]}}},
                "b": {sha: 15},
            }
        ),
        encoding="utf-8",
    )

    real_open = metrics_mod.os.open
    fail_once = [True]

    def _flaky_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if Path(path) == own_file and fail_once[0]:
            fail_once[0] = False
            raise OSError(errno.EIO, "transient Gluster read error")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(metrics_mod.os, "open", _flaky_open)

    with Store(":memory:") as st:
        st.set_catalog_meta("dl_metrics_replica_id", rid)
        st.dl_upsert_tracker_state([("primary", btih, "v1", 0, 2, 8000.0)])
        st.dl_flush_torrent_gets([(sha, 4, 8000.0)])

        m = DownloadMetrics(st, metrics_dir=mdir, tracker_ids=("primary",), clock=lambda: 8200.0)
        # First tick hits transient OSError on own file: must stay not-ready, unavailable, and not overwrite 15 with 4.
        m.tick()
        assert m.ready() is False
        assert m.view() == {"tracker_completed": None, "torrent_files": None, "since": None}
        assert m.health()["snapshot_dir"] == "unavailable"
        on_disk = parse_snapshot_bytes(own_file.read_bytes(), rid)
        assert on_disk is not None
        assert on_disk.b[sha] == 15
        assert on_disk.a[("primary", btih, "v1")] == (3, 7)
        assert m._own_file_merged is False

        # Next tick retries cleanly and merges max(4, 15)=15 and maxpair((0,2),(3,7))=(3,7).
        m.tick()
        assert m.ready() is True
        assert m.health()["snapshot_dir"] == "ok"
        assert m._own_file_merged is True
        assert m.view() == {"tracker_completed": 10, "torrent_files": 15, "since": 8000}
        assert st.dl_load_torrent_gets() == {sha: 15}


def test_internal_tracker_network_allows_configured_overlay_subnet(monkeypatch) -> None:
    """A network outside RFC1918 (doc range stands in): the configured CIDR must admit it."""
    assert parse_internal_networks(()) == RFC1918_NETWORKS
    for bad in ("0.0.0.0/0", "127.0.0.0/8", "169.254.0.0/16"):
        with pytest.raises(ValueError):
            parse_internal_networks([bad])
    cfg = config_from_args(
        build_catalog_parser().parse_args(
            ["--db", ":memory:", "--no-relays", "--internal-tracker-network", "198.51.100.0/24"]
        )
    )
    assert cfg.internal_tracker_networks == ("198.51.100.0/24",)
    overlay = parse_internal_networks(cfg.internal_tracker_networks)
    with pytest.raises(safety.SSRFError):
        fetch_internal_scrape_batch(
            "shardbee_tracker",
            [b"\x00" * 20],
            allowed_hosts={"shardbee_tracker"},
            resolver=lambda _h, _p: ["198.51.100.121"],
        )

    def _no_connect(*_a, **_k):
        raise OSError("stub: connect reached")

    monkeypatch.setattr(scraper_mod.net, "_PinnedHTTPConnection", _no_connect)
    with pytest.raises(OSError, match="stub: connect reached"):
        fetch_internal_scrape_batch(
            "shardbee_tracker",
            [b"\x00" * 20],
            allowed_hosts={"shardbee_tracker"},
            resolver=lambda _h, _p: ["198.51.100.121"],
            allowed_networks=overlay,
        )


def _make_live_model_event_ex(
    kp: Any,
    repo: str,
    *,
    seed: str = "m1",
    created_at: int = DEMO_BASE_TS,
    license_spdx: str = "Apache-2.0",
    reuse_torrent: tuple[bytes, str, str] | None = None,
) -> tuple[Any, dict[str, Any], bytes]:
    files_map = {
        "config.json": _make_json({"seed": seed}),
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
        "license": license_spdx,
    }
    rev = derive_native_revision(draft)
    if reuse_torrent is not None:
        raw_t, btih, btmh = reuse_torrent
    else:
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
        "torrent_file": (
            {"sha256": hashlib.sha256(raw_t).hexdigest(), "urls": []}
            if reuse_torrent is not None
            else make_torrent_file_entry(raw_t)
        ),
        "web_seeds": [],
        "trackers": [],
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body, raw_t


def test_downloads_sort_matches_model_totals() -> None:
    from shardbee.catalog.indexer import CatalogIndexer

    kp = demo_keypair("dl-sort-match-pub")
    # Model A: 3 revisions — two share the same btih (duplicate across revisions) + one distinct btih.
    ev_a1, body_a1, raw_a1 = _make_live_model_event_ex(
        kp, "org/model-multi", seed="a1", created_at=DEMO_BASE_TS + 10, license_spdx="Apache-2.0"
    )
    btih_a1 = body_a1["torrents"][0]["btih"]
    btmh_a1 = body_a1["torrents"][0]["btmh"]
    ev_a2, body_a2, _ = _make_live_model_event_ex(
        kp,
        "org/model-multi",
        seed="a1",
        created_at=DEMO_BASE_TS + 20,
        license_spdx="MIT",
        reuse_torrent=(raw_a1, btih_a1, btmh_a1),
    )
    assert body_a2["revision"] != body_a1["revision"]
    assert body_a2["torrents"][0]["btih"] == btih_a1
    ev_a3, body_a3, _ = _make_live_model_event_ex(
        kp, "org/model-multi", seed="a3", created_at=DEMO_BASE_TS + 30
    )
    btih_a3 = body_a3["torrents"][0]["btih"]
    assert btih_a3 != btih_a1

    # Model B: single btih with overlapping hybrid v1/v2 observations across two trackers.
    ev_b, body_b, _ = _make_live_model_event_ex(
        kp, "org/model-hybrid", seed="b1", created_at=DEMO_BASE_TS + 40
    )
    btih_b = body_b["torrents"][0]["btih"]

    # Model C: known zero.
    ev_c, body_c, _ = _make_live_model_event_ex(
        kp, "org/model-zero", seed="c1", created_at=DEMO_BASE_TS + 50
    )
    btih_c = body_c["torrents"][0]["btih"]

    # Model D: unknown count (no btih in metrics).
    ev_d, _body_d, _ = _make_live_model_event_ex(
        kp, "org/model-unknown", seed="d1", created_at=DEMO_BASE_TS + 60
    )

    with Store(":memory:") as st:
        idx = CatalogIndexer(
            st, CatalogConfig(mode="live"), clock=lambda: float(DEMO_BASE_TS + 100)
        )
        metrics = DownloadMetrics(
            st,
            tracker_ids=("primary", "standby"),
            clock=lambda: float(DEMO_BASE_TS + 100),
        )
        idx.metrics = metrics
        assert (
            idx.ingest_events(
                [ev_a1, ev_a2, ev_a3, ev_b, ev_c, ev_d], now=DEMO_BASE_TS + 100
            ).accepted
            == 6
        )

        # Apply observations:
        # btih_a1: primary v1=7, v2=5 -> max=7; standby v1=3 -> total 10 (must NOT double count across rev a1/a2)
        # btih_a3: primary v1=4 -> total 4; Model A expected = 14
        # btih_b: primary v1=6, v2=9 -> max=9; standby v1=2, v2=8 -> max=8; Model B expected = 17
        # btih_c: primary v1=0 -> Model C expected = 0
        metrics.apply_tracker_readings(
            "primary",
            {},
            {
                (btih_a1, "v1"): 7,
                (btih_a1, "v2"): 5,
                (btih_a3, "v1"): 4,
                (btih_b, "v1"): 6,
                (btih_b, "v2"): 9,
                (btih_c, "v1"): 0,
            },
        )
        metrics.apply_tracker_readings(
            "standby",
            {},
            {
                (btih_a1, "v1"): 3,
                (btih_b, "v1"): 2,
                (btih_b, "v2"): 8,
            },
        )

        listing = idx.list_models(sort="downloads", limit=24)
        by_repo = {item["repo"]: item for item in listing["items"]}
        assert set(by_repo) == {
            "org/model-multi",
            "org/model-hybrid",
            "org/model-zero",
            "org/model-unknown",
        }
        assert by_repo["org/model-multi"]["tracker_completed"] == 14
        assert by_repo["org/model-hybrid"]["tracker_completed"] == 17
        assert by_repo["org/model-zero"]["tracker_completed"] == 0
        assert by_repo["org/model-unknown"]["tracker_completed"] is None

        for item in listing["items"]:
            btihs, shas = st.catalog_get_repo_metric_keys(item["pubkey"], item["repo"])
            expected = metrics.model_totals(btihs, shas)["tracker_completed"]
            assert item["tracker_completed"] == expected


def test_downloads_sort_order_and_paging() -> None:
    from shardbee.catalog.indexer import CatalogIndexer

    kp = demo_keypair("dl-sort-order-pub")
    now_ts = DEMO_BASE_TS + 200
    specs = [
        ("org/top", "s1", DEMO_BASE_TS + 10, "Apache-2.0", 25, False, 0),
        ("org/tie-live-hi", "s2", DEMO_BASE_TS + 11, "MIT", 10, True, 8),
        ("org/tie-live-lo", "s3", DEMO_BASE_TS + 12, "MIT", 10, True, 2),
        ("org/tie-offline-new", "s4", DEMO_BASE_TS + 50, "Apache-2.0", 10, False, 0),
        ("org/zero-live", "s5", DEMO_BASE_TS + 13, "Apache-2.0", 0, True, 5),
        ("org/unknown-live", "s6", DEMO_BASE_TS + 14, "MIT", None, True, 3),
        ("org/zero-offline-new", "s7", DEMO_BASE_TS + 40, "Apache-2.0", 0, False, 0),
        ("org/unknown-offline-old", "s8", DEMO_BASE_TS + 5, "Apache-2.0", None, False, 0),
    ]
    events = []
    btih_by_repo: dict[str, str] = {}
    for repo, seed, ts, lic, _dl, _live, _seeders in specs:
        ev, body, _ = _make_live_model_event_ex(
            kp, repo, seed=seed, created_at=ts, license_spdx=lic
        )
        events.append(ev)
        btih_by_repo[repo] = body["torrents"][0]["btih"]

    with Store(":memory:") as st:
        idx = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: float(now_ts))
        metrics = DownloadMetrics(st, tracker_ids=("primary",), clock=lambda: float(now_ts))
        idx.metrics = metrics
        assert idx.ingest_events(events, now=now_ts).accepted == len(events)

        readings: dict[tuple[str, str], int] = {}
        for repo, _seed, _ts, _lic, dl, is_live, seeders in specs:
            btih = btih_by_repo[repo]
            if dl is not None:
                readings[(btih, "v1")] = dl
            if is_live:
                st.upsert_swarm_stats(
                    btih=btih,
                    seeders=seeders,
                    leechers=0,
                    completed=0,
                    trackers_ok=1,
                    trackers_total=1,
                    checked_at=float(now_ts),
                    scrape_status="ok",
                )
        metrics.apply_tracker_readings("primary", {}, readings)

        expected_order = [
            "org/top",
            "org/tie-live-hi",
            "org/tie-live-lo",
            "org/tie-offline-new",
            "org/zero-live",
            "org/unknown-live",
            "org/zero-offline-new",
            "org/unknown-offline-old",
        ]
        full = idx.list_models(sort="downloads", limit=24, offset=0)
        assert full["total"] == len(specs)
        assert [m["repo"] for m in full["items"]] == expected_order

        # Total matches live_first total.
        lf = idx.list_models(sort="live_first", limit=24, offset=0)
        assert full["total"] == lf["total"]

        # Paging across pages 1..3 reproduces the exact global order.
        p1 = idx.list_models(sort="downloads", limit=3, offset=0)
        p2 = idx.list_models(sort="downloads", limit=3, offset=3)
        p3 = idx.list_models(sort="downloads", limit=3, offset=6)
        assert p1["total"] == p2["total"] == p3["total"] == len(specs)
        assert [m["repo"] for m in (p1["items"] + p2["items"] + p3["items"])] == expected_order

        # Filters still work with sort=downloads.
        mit_only = idx.list_models(sort="downloads", license_spdx="MIT", limit=24)
        assert mit_only["total"] == 3
        assert [m["repo"] for m in mit_only["items"]] == [
            "org/tie-live-hi",
            "org/tie-live-lo",
            "org/unknown-live",
        ]
        live_only = idx.list_models(sort="downloads", live=True, limit=24)
        assert live_only["total"] == 4
        assert [m["repo"] for m in live_only["items"]] == [
            "org/tie-live-hi",
            "org/tie-live-lo",
            "org/zero-live",
            "org/unknown-live",
        ]


def test_downloads_sort_falls_back_when_unavailable(tmp_path: Path) -> None:
    from shardbee.catalog.indexer import CatalogIndexer

    kp = demo_keypair("dl-sort-fallback-pub")
    now_ts = DEMO_BASE_TS + 300
    ev1, body1, _ = _make_live_model_event_ex(
        kp, "org/older-live", seed="f1", created_at=DEMO_BASE_TS + 10
    )
    ev2, body2, _ = _make_live_model_event_ex(
        kp, "org/newer-offline", seed="f2", created_at=DEMO_BASE_TS + 50
    )
    btih1 = body1["torrents"][0]["btih"]
    btih2 = body2["torrents"][0]["btih"]

    # 1. No trackers configured -> btih_totals() is None -> live_first order with null counts.
    with Store(":memory:") as st:
        idx = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: float(now_ts))
        idx.metrics = DownloadMetrics(st, tracker_ids=(), clock=lambda: float(now_ts))
        assert idx.metrics.btih_totals() is None
        assert idx.ingest_events([ev1, ev2], now=now_ts).accepted == 2
        st.upsert_swarm_stats(
            btih=btih1,
            seeders=4,
            leechers=0,
            completed=0,
            trackers_ok=1,
            trackers_total=1,
            checked_at=float(now_ts),
            scrape_status="ok",
        )
        lf = idx.list_models(sort="live_first", limit=24)
        dl = idx.list_models(sort="downloads", limit=24)
        assert (
            [m["repo"] for m in dl["items"]]
            == [m["repo"] for m in lf["items"]]
            == [
                "org/older-live",
                "org/newer-offline",
            ]
        )
        assert all(m["tracker_completed"] is None for m in dl["items"])

        # 2. Metrics not ready (shared metrics dir before first tick) -> falls back to live_first with null counts.
        mdir = tmp_path / "unready_metrics"
        mdir.mkdir()
        unready = DownloadMetrics(
            st, metrics_dir=mdir, tracker_ids=("primary",), clock=lambda: float(now_ts)
        )
        unready.apply_tracker_readings("primary", {}, {(btih2, "v1"): 99})
        assert unready.ready() is False
        assert unready.btih_totals() is None
        idx.metrics = unready
        dl_unready = idx.list_models(sort="downloads", limit=24)
        assert [m["repo"] for m in dl_unready["items"]] == [m["repo"] for m in lf["items"]]
        assert all(m["tracker_completed"] is None for m in dl_unready["items"])

    # 3. Demo mode -> live_first order with null counts even if metrics object were attached.
    from shardbee.catalog.demo import seed_demo_indexer

    with Store(":memory:") as st_demo:
        idx_demo = CatalogIndexer(st_demo, CatalogConfig(mode="demo"))
        seed_demo_indexer(idx_demo)
        lf_demo = idx_demo.list_models(sort="live_first", limit=24)
        demo_metrics = DownloadMetrics(
            st_demo, tracker_ids=("primary",), clock=lambda: float(now_ts)
        )
        demo_metrics.apply_tracker_readings(
            "primary", {}, {(lf_demo["items"][-1]["btih"], "v1"): 999}
        )
        idx_demo.metrics = demo_metrics
        dl_demo = idx_demo.list_models(sort="downloads", limit=24)
        assert [m["repo"] for m in dl_demo["items"]] == [m["repo"] for m in lf_demo["items"]]
        assert len(dl_demo["items"]) > 0
        assert all(m["tracker_completed"] is None for m in dl_demo["items"])


def test_tracker_completed_null_in_other_sorts() -> None:
    from shardbee.catalog.indexer import VALID_MODEL_SORTS, CatalogIndexer

    kp = demo_keypair("dl-sort-null-pub")
    now_ts = DEMO_BASE_TS + 400
    ev, body, _ = _make_live_model_event_ex(
        kp, "org/counted", seed="n1", created_at=DEMO_BASE_TS + 10
    )
    btih = body["torrents"][0]["btih"]

    with Store(":memory:") as st:
        idx = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: float(now_ts))
        metrics = DownloadMetrics(st, tracker_ids=("primary",), clock=lambda: float(now_ts))
        idx.metrics = metrics
        assert idx.ingest_events([ev], now=now_ts).accepted == 1
        st.upsert_swarm_stats(
            btih=btih,
            seeders=1,
            leechers=0,
            completed=0,
            trackers_ok=1,
            trackers_total=1,
            checked_at=float(now_ts),
            scrape_status="ok",
        )
        metrics.apply_tracker_readings("primary", {}, {(btih, "v1"): 42})

        # Sanity: downloads sort returns 42.
        dl = idx.list_models(sort="downloads", limit=10)
        assert dl["items"][0]["tracker_completed"] == 42

        # Every other sort returns tracker_completed=None.
        for other_sort in sorted(VALID_MODEL_SORTS - {"downloads"}):
            res = idx.list_models(sort=other_sort, limit=10)
            assert len(res["items"]) == 1
            assert res["items"][0]["tracker_completed"] is None, f"sort={other_sort}"

        # Homepage query (limit=6, offset=0, sort=live_first) and latest_added return tracker_completed=None.
        home = idx.list_models(sort="live_first", limit=6, offset=0)
        assert len(home["items"]) == 1
        assert home["items"][0]["tracker_completed"] is None
        latest = idx.list_latest_added(limit=6)
        assert len(latest["items"]) == 1
        assert latest["items"][0]["tracker_completed"] is None
