"""Step 11 tests: daemon lockfile, token-protected loopback control API, seeding caps, LRU, pins, --no-seed, first-run notice."""

from __future__ import annotations

import asyncio
import io
import json
import stat
from collections import namedtuple
from pathlib import Path
from typing import Any

import pytest

from shardbee.constants import MANIFEST_SCHEMA, PROFILE_PF_HYBRID, get_paths
from shardbee.daemon import ControlClient, Daemon, DaemonAlreadyRunningError, DaemonConfig
from shardbee.manifest import build_native_release, make_torrent_file_entry
from shardbee.net import open_http_safe
from shardbee.nostr import KeyPair
from shardbee.seeding import SeedingConfig, SeedingManager
from shardbee.torrent.profile import build_profile_torrent

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])


def _make_native_model(root: Path, kp: KeyPair, repo: str, size: int = 1024):
    d = root / repo
    d.mkdir(parents=True, exist_ok=True)
    (d / "config.json").write_bytes(b'{"p":"' + b"x" * max(1, size - 10) + b'"}')
    return build_native_release(kp, d, repo=repo, license_spdx="Apache-2.0", plen=32768)


@pytest.mark.timeout(30)
def test_daemon_lockfile_token_auth_notice_and_noseed(tmp_path: Path) -> None:
    paths = get_paths(tmp_path / "home")
    notice_buf = io.StringIO()

    # H7: production BT listen default is non-loopback while proxy/control stay loopback-only!
    default_cfg = DaemonConfig(paths=paths)
    assert default_cfg.bt_listen_interfaces == "0.0.0.0:6881,[::]:6881"
    assert default_cfg.proxy_host == "127.0.0.1" and default_cfg.control_host == "127.0.0.1"

    # Reject non-loopback bind hosts immediately!
    with pytest.raises(ValueError, match="loopback"):
        Daemon(DaemonConfig(paths=paths, control_host="0.0.0.0"))
    with pytest.raises(ValueError, match="loopback"):
        Daemon(DaemonConfig(paths=paths, proxy_host="0.0.0.0"))

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            seeding=SeedingConfig(
                max_upload_bps=1_500_000,
                max_storage_bytes=10_000_000,
                max_active_torrents=5,
                min_free_bytes=1024,
            ),
            notice_stream=notice_buf,
        )
        async with Daemon(cfg) as d:
            # 1. First-run IP visibility notice emitted once!
            assert d.notice_emitted is True
            assert "IP address" in notice_buf.getvalue()
            assert "--no-seed" in notice_buf.getvalue()
            assert paths.notice_file.is_file()

            # 2. Token file mode is strictly 0600!
            mode = stat.S_IMODE(paths.token_file.stat().st_mode)
            assert mode == 0o600

            # 3. Second daemon on same home fails with DaemonAlreadyRunningError without harming token/lock!
            with pytest.raises(DaemonAlreadyRunningError):
                await Daemon(cfg).start()
            assert paths.token_file.is_file()

            # 4. Control API rejects unauthenticated, bad-token, and foreign-Host requests!
            def _raw_ctrl(headers: dict[str, str]) -> int:
                with open_http_safe(
                    "GET",
                    f"{d.control_url}/v1/status",
                    headers=headers,
                    max_redirects=0,
                    allow_loopback=True,
                ) as (st, _, resp, _):
                    resp.read()
                    return st

            assert await asyncio.to_thread(_raw_ctrl, {}) == 401
            assert (
                await asyncio.to_thread(_raw_ctrl, {"Authorization": "Bearer wrong-token"}) == 401
            )
            assert (
                await asyncio.to_thread(
                    _raw_ctrl,
                    {"Authorization": f"Bearer {d.control_token}", "Host": "evil.example:7879"},
                )
                == 403
            )

            # 5. Authenticated ControlClient works via lockfile + token file!
            client = ControlClient.from_paths(paths)
            _, st = await asyncio.to_thread(client.call, "GET", "/v1/status")
            assert st["seed_enabled"] is True
            assert st["caps"]["max_upload_bps"] == 1_500_000
            assert st["proxy_url"] == d.proxy_url
            assert d.engine._session.get_settings()["upload_rate_limit"] == 1_500_000

            # 6. Daemon's ensure_torrent wires WebSeedShim.seed_url_for_manifest (identity pf gets shim seed, renamed pf gets NONE)!
            commit = "c" * 40
            d_id = tmp_path / "pf_id"
            d_id.mkdir()
            (d_id / "config.json").write_bytes(b'{"id":1}')
            b_id = build_profile_torrent(PROFILE_PF_HYBRID, d_id, [], repo="org/m-id", plen=32768)
            body_id = {
                "schema": MANIFEST_SCHEMA,
                "repo": "org/m-id",
                "revision": commit,
                "files": [
                    {
                        "path": "config.json",
                        "size": b_id.file_sizes["config.json"],
                        "sha256": b_id.file_hashes["config.json"],
                        "pieces_root": b_id.file_roots["config.json"],
                        "role": "config",
                    }
                ],
                "torrents": [
                    {
                        "btih": b_id.btih,
                        "btmh": b_id.btmh,
                        "profile": PROFILE_PF_HYBRID,
                        "role": "pf",
                        "file_map": {"config.json": "config.json"},
                    }
                ],
                "torrent_file": make_torrent_file_entry(b_id.raw),
                "web_seeds": [],
                "trackers": [],
                "license": "MIT",
                "hf_origin": {
                    "repo": "org/m-id",
                    "commit": commit,
                    "upstream_digest_alg": "sha256",
                },
                "ext": {},
            }
            d_ren = tmp_path / "pf_ren"
            d_ren.mkdir()
            (d_ren / "config-alt.json").write_bytes(b'{"ren":1}')
            b_ren = build_profile_torrent(
                PROFILE_PF_HYBRID, d_ren, [], repo="org/m-ren", plen=32768
            )
            body_ren = {
                "schema": MANIFEST_SCHEMA,
                "repo": "org/m-ren",
                "revision": commit,
                "files": [
                    {
                        "path": "config.json",
                        "size": b_ren.file_sizes["config-alt.json"],
                        "sha256": b_ren.file_hashes["config-alt.json"],
                        "pieces_root": b_ren.file_roots["config-alt.json"],
                        "role": "config",
                    }
                ],
                "torrents": [
                    {
                        "btih": b_ren.btih,
                        "btmh": b_ren.btmh,
                        "profile": PROFILE_PF_HYBRID,
                        "role": "pf",
                        "file_map": {"config.json": "config-alt.json"},
                    }
                ],
                "torrent_file": make_torrent_file_entry(b_ren.raw),
                "web_seeds": [],
                "trackers": [],
                "license": "MIT",
                "hf_origin": {
                    "repo": "org/m-ren",
                    "commit": commit,
                    "upstream_digest_alg": "sha256",
                },
                "ext": {},
            }
            k_id, _, _ = await d.ensure_torrent(
                "a" * 64, "org/m-id", body_id, torrent_bytes=b_id.raw
            )
            k_ren, _, _ = await d.ensure_torrent(
                "a" * 64, "org/m-ren", body_ren, torrent_bytes=b_ren.raw
            )
            assert d.engine.get_url_seeds(k_id) == [d.shim.seed_url("org", "m-id", commit)]
            assert d.engine.get_url_seeds(k_ren) == []

            # Shutdown endpoint sets shutdown_event!
            await asyncio.to_thread(client.call, "POST", "/v1/shutdown")
            assert d.shutdown_event.is_set()

        # 7. Second startup does NOT emit the first-run notice again, and --no-seed disables libtorrent unchoking!
        notice_buf2 = io.StringIO()
        cfg2 = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            seeding=SeedingConfig(seed_enabled=False),
            notice_stream=notice_buf2,
        )
        async with Daemon(cfg2) as d2:
            assert d2.notice_emitted is False
            assert notice_buf2.getvalue() == ""
            lt_st = d2.engine._session.get_settings()
            assert lt_st["unchoke_slots_limit"] == 0
            assert lt_st["seeding_outgoing_connections"] is False

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_seeding_lru_storage_active_minfree_and_pins(tmp_path: Path) -> None:
    """D8: verify LRU eviction on storage cap, active torrent cap, min-free disk cap, and pinned preservation."""
    paths = get_paths(tmp_path / "lru_home")
    kp = KeyPair.generate()
    fake_now = [1000.0]
    fake_free = [50_000]  # plenty initially

    def _clock() -> float:
        fake_now[0] += 10.0
        return fake_now[0]

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
            seeding=SeedingConfig(
                max_storage_bytes=2500, max_active_torrents=3, min_free_bytes=10_000
            ),
            disk_usage=lambda _p: _DiskUsage(100_000, 50_000, fake_free[0]),
        )
        async with Daemon(cfg) as d:
            d.seeding._clock = _clock
            ev1, b1, t1 = _make_native_model(tmp_path / "src", kp, "m1", size=1000)
            ev2, b2, t2 = _make_native_model(tmp_path / "src", kp, "m2", size=1000)
            ev3, b3, t3 = _make_native_model(tmp_path / "src", kp, "m3", size=1000)
            ev4, b4, t4 = _make_native_model(tmp_path / "src", kp, "m4", size=500)
            for ev, raw in ((ev1, t1.raw), (ev2, t2.raw), (ev3, t3.raw), (ev4, t4.raw)):
                d.index.ingest_manifest(ev, torrent_bytes=raw, enforce_profile_plen=False)

            # Add m1 (pinned!), then m2 (unpinned). Total = 2000 <= 2500.
            k1, _, _ = await d.ensure_torrent(
                kp.pubkey_hex, "m1", b1, torrent_bytes=t1.raw, pin=True
            )
            k2, _, _ = await d.ensure_torrent(
                kp.pubkey_hex, "m2", b2, torrent_bytes=t2.raw, pin=False
            )
            assert d.engine.has_torrent(k1) and d.engine.has_torrent(k2)

            # Add m3 (1000 bytes -> total 3000 > 2500): m1 is oldest BUT PINNED -> m2 MUST be evicted instead!
            k3, _, _ = await d.ensure_torrent(
                kp.pubkey_hex, "m3", b3, torrent_bytes=t3.raw, pin=False
            )
            assert d.engine.has_torrent(k1), "pinned torrent must never be evicted"
            assert not d.engine.has_torrent(k2), (
                "oldest unpinned torrent must be evicted by storage cap"
            )
            assert d.engine.has_torrent(k3)

            # Touch m3, add m4 (500 bytes -> total 2500 <= 2500, active=3 <= 3), then drop free disk below min_free_bytes!
            d.seeding.touch(k3)
            k4, _, _ = await d.ensure_torrent(
                kp.pubkey_hex, "m4", b4, torrent_bytes=t4.raw, pin=False
            )
            assert (
                d.engine.has_torrent(k1) and d.engine.has_torrent(k3) and d.engine.has_torrent(k4)
            )

            # Control API pin/unpin works, and enforce() respects pins and caps!
            client = ControlClient.from_paths(paths)
            assert (await asyncio.to_thread(client.call, "POST", f"/v1/torrents/{k3}/pin"))[
                0
            ] == 200
            fake_free[0] = 5_000  # below min_free_bytes=10_000!
            assert d.seeding.enforce(d.engine) == [k4]
            assert (
                d.engine.has_torrent(k1)
                and d.engine.has_torrent(k3)
                and not d.engine.has_torrent(k4)
            )

            # Unpin m3 and tighten max_active_torrents=1 -> m3 gets evicted, m1 (pinned) stays!
            assert (await asyncio.to_thread(client.call, "DELETE", f"/v1/torrents/{k3}/pin"))[
                0
            ] == 200
            d.seeding.config.max_active_torrents = 1
            fake_free[0] = 50_000
            assert d.seeding.enforce(d.engine) == [k3]
            assert d.engine.has_torrent(k1) and not d.engine.has_torrent(k3)

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_h1_no_self_eviction_active_read_lease_and_507_capacity(tmp_path: Path) -> None:
    """H1: oversized model streams fine without self-eviction; active lease survives concurrent enforce; 507 on low free space."""
    import struct
    from shardbee.manifest import build_refs_event

    paths = get_paths(tmp_path / "h1_home")
    kp = KeyPair.generate()
    fake_free = [500_000]

    # Build a 40 KiB model (with a small 30-byte config.json) under a 10 KiB max_storage_bytes cap!
    m1_dir = tmp_path / "big_m"
    m1_dir.mkdir()
    cfg1 = b'{"model_type":"bert","h1":1}\n'
    (m1_dir / "config.json").write_bytes(cfg1)
    t_bytes = b"\x01" * 40_000
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(t_bytes)], "data_offsets": [0, len(t_bytes)]}}
    ).encode()
    (m1_dir / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + t_bytes)
    ev1, b1, t1 = build_native_release(kp, m1_dir, repo="big-model", license_spdx="MIT", plen=32768)
    ev2, b2, t2 = _make_native_model(tmp_path / "m2", kp, "other-model", size=5000)

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
            seeding=SeedingConfig(
                max_storage_bytes=10_000, max_active_torrents=1, min_free_bytes=50_000
            ),
            disk_usage=lambda _p: _DiskUsage(1_000_000, 500_000, fake_free[0]),
        )
        async with Daemon(cfg) as d:
            for ev, body, built in ((ev1, b1, t1), (ev2, b2, t2)):
                d.index.ingest_manifest(ev, torrent_bytes=built.raw, enforce_profile_plen=False)
                d.index.ingest_refs(build_refs_event(kp, body["repo"], {"main": body["revision"]}))
                d.store.put_torrent_blob(built.raw, built.btmh)

            # Stage big-model's files in its expected torrent save path so it's ready to serve when admitted.
            dest1 = paths.torrents_dir / t1.btmh / t1.name
            dest1.mkdir(parents=True)
            for fn in ("config.json", "model.safetensors"):
                (dest1 / fn).write_bytes((m1_dir / fn).read_bytes())

            # 1. T1: HEAD prewarm on over-cap file (40 KB > 10 KB cap) does NOT evict before GET; GET streams with 200 OK!
            def _req(method: str, url: str) -> tuple[int, bytes]:
                with open_http_safe(
                    method, url, max_redirects=0, return_redirects=True, allow_loopback=True
                ) as (st, _, resp, _):
                    return st, resp.read()

            st_h, _ = await asyncio.to_thread(
                _req, "HEAD", f"{d.proxy_url}/{kp.npub}/big-model/resolve/main/model.safetensors"
            )
            assert st_h == 307
            await asyncio.sleep(0.15)
            assert d.engine.has_torrent(t1.btmh), "HEAD prewarm must not evict before GET arrives"
            st1, got1 = await asyncio.to_thread(
                _req,
                "GET",
                f"{d.proxy_url}/{kp.npub}/big-model/resolve/{b1['revision']}/config.json",
            )
            assert st1 == 200 and got1 == cfg1

            # 2. Active-read lease protects big-model while other-model is admitted (and releases to evict after)!
            # Re-stage big-model (it was evicted on lease release since > cap), hold lease during admission of other-model.
            dest1.mkdir(parents=True, exist_ok=True)
            for fn in ("config.json", "model.safetensors"):
                (dest1 / fn).write_bytes((m1_dir / fn).read_bytes())
            with d.seeding.lease(t1.btmh, d.engine):
                k1, _, _ = await d.ensure_torrent(
                    kp.pubkey_hex, "big-model", b1, torrent_bytes=t1.raw
                )
                assert d.engine.has_torrent(k1)
                k2, _, _ = await d.ensure_torrent(
                    kp.pubkey_hex, "other-model", b2, torrent_bytes=t2.raw
                )
                assert d.engine.has_torrent(k1), (
                    "leased torrent must survive concurrent admission enforce()"
                )
                assert d.engine.has_torrent(k2)
            # After lease releases, enforce() evicts the oversized unpinned torrent cleanly!
            assert not d.engine.has_torrent(t1.btmh)

            # 3. Needed bytes > (free - min_free_bytes) returns HTTP 507 BEFORE adding torrent!
            fake_free[0] = (
                51_000  # only 1,000 B above min_free_bytes=50_000; un-staged big-model needs >40,000 B!
            )
            st507, body507 = await asyncio.to_thread(
                _req,
                "GET",
                f"{d.proxy_url}/{kp.npub}/big-model/resolve/{b1['revision']}/model.safetensors",
            )
            assert st507 == 507 and b"insufficient free space" in body507
            assert not d.engine.has_torrent(t1.btmh)

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_h3_ondemand_proxy_read_downloads_only_requested_file(tmp_path: Path) -> None:
    """H3: proxy GET of config.json leaves model.safetensors at priority 0 with 0 bytes downloaded."""
    import struct
    from shardbee.publish import keygen, publish_dir
    from tests.fakes.relay import FakeRelay
    from tests.fakes.tracker import FakeTracker

    src = tmp_path / "h3_src"
    src.mkdir()
    cfg_bytes = b'{"h3":true}\n'
    (src / "config.json").write_bytes(cfg_bytes)
    tbytes = bytes((i * 19) % 256 for i in range(100_000))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tbytes)], "data_offsets": [0, len(tbytes)]}}
    ).encode()
    (src / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + tbytes)

    pa, pb = get_paths(tmp_path / "h3_a"), get_paths(tmp_path / "h3_b")
    kp = keygen(pa)

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            async with FakeRelay() as relay:
                ca = DaemonConfig(
                    paths=pa,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                cb = DaemonConfig(
                    paths=pb,
                    proxy_port=0,
                    control_port=0,
                    bt_listen_interfaces="127.0.0.1:0",
                    hf_upstream="http://127.0.0.1:9",
                    allow_hf_fallback=False,
                    allow_loopback=True,
                    relays=(relay.url,),
                    emit_notice=False,
                )
                async with Daemon(ca) as da:
                    pub = await publish_dir(
                        src,
                        repo="h3-m",
                        license_spdx="MIT",
                        paths=pa,
                        keypair=kp,
                        relays=[relay.url],
                        trackers=[tracker.announce_url],
                        daemon=da,
                        allow_loopback=True,
                    )

                    def _get(url: str) -> tuple[int, bytes]:
                        with open_http_safe("GET", url, max_redirects=2, allow_loopback=True) as (
                            st,
                            _,
                            resp,
                            _,
                        ):
                            return st, resp.read()

                    async with Daemon(cb) as db:
                        st, got = await asyncio.to_thread(
                            _get,
                            f"{db.proxy_url}/{kp.npub}/h3-m/resolve/{pub.revision}/config.json",
                        )
                        assert st == 200 and got == cfg_bytes
                        await asyncio.sleep(0.3)
                        meta = db._meta_cache[pub.btmh]
                        prios = db.engine.get_file_priorities(pub.btmh)
                        prog = db.engine.file_progress(pub.btmh)
                        by_p = {
                            f.path: (prios[i], prog[i])
                            for i, f in enumerate(meta.files)
                            if not f.is_pad
                        }
                        assert by_p["config.json"][0] > 0
                        assert by_p["model.safetensors"] == (0, 0)

                    # J3: restart (both clean with .resume and crash without .resume) while seeder A is live MUST preserve [4, 0] priorities!
                    for drop_resume in (False, True):
                        if drop_resume:
                            (pb.resume_dir / f"{pub.btmh}.resume").unlink(missing_ok=True)
                        async with Daemon(cb) as db2:
                            await asyncio.sleep(0.4)
                            meta2 = db2._meta_cache[pub.btmh]
                            p2, g2 = (
                                db2.engine.get_file_priorities(pub.btmh),
                                db2.engine.file_progress(pub.btmh),
                            )
                            by_p2 = {
                                f.path: (p2[i], g2[i])
                                for i, f in enumerate(meta2.files)
                                if not f.is_pad
                            }
                            assert by_p2["config.json"][0] == 4
                            assert by_p2["model.safetensors"] == (0, 0)
                            if drop_resume:
                                # J6: full-release pull on live partial handle promotes all safe files & completes cleanly!
                                from shardbee.pull import pull_to_hf_cache

                                res_p = await pull_to_hf_cache(
                                    f"{kp.npub}/h3-m",
                                    hf_cache_dir=tmp_path / "j6_hf",
                                    daemon=db2,
                                    allow_loopback=True,
                                )
                                assert set(res_p.files_written) == {
                                    "config.json",
                                    "model.safetensors",
                                }
                                assert (res_p.snapshot_dir / "model.safetensors").read_bytes() == (
                                    src / "model.safetensors"
                                ).read_bytes()

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_h5_noseed_uploads_zero_bytes_to_leecher(tmp_path: Path) -> None:
    """H5+J1: under --no-seed, proxy downloads cleanly from a seeder, then pauses and uploads 0 bytes to a leecher."""
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_refs_event
    from tests.fakes.tracker import FakeTracker

    paths = get_paths(tmp_path / "h5_home")
    kp = KeyPair.generate()
    src_dir = tmp_path / "h5_src" / "noseed-m"
    src_dir.mkdir(parents=True)
    expected = b'{"p":"' + b"x" * 127_990 + b'"}'
    vocab = b"tok\n" * 32_000
    (src_dir / "config.json").write_bytes(expected)
    (src_dir / "vocab.txt").write_bytes(vocab)

    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            ev, body, built = build_native_release(
                kp,
                src_dir,
                repo="noseed-m",
                license_spdx="Apache-2.0",
                trackers=[tracker.announce_url],
                plen=32768,
            )
            seed_root = tmp_path / "h5_seed"
            (seed_root / built.name).mkdir(parents=True)
            (seed_root / built.name / "config.json").write_bytes(expected)
            (seed_root / built.name / "vocab.txt").write_bytes(vocab)

            cfg = DaemonConfig(
                paths=paths,
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream="http://127.0.0.1:9",
                allow_loopback=True,
                enforce_profile_plen=False,
                emit_notice=False,
                seeding=SeedingConfig(seed_enabled=False),
            )
            async with Daemon(cfg) as d:
                d.proxy.config.read_timeout = 6.0
                d.index.ingest_manifest(ev, torrent_bytes=built.raw, enforce_profile_plen=False)
                d.index.ingest_refs(build_refs_event(kp, "noseed-m", {"main": body["revision"]}))

                # J1: download through the proxy from a live seeder under --no-seed (NO pre-copy)!
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as seeder:
                    ks = seeder.add_torrent(built.raw, seed_root)
                    await seeder.wait_complete(ks, timeout=10.0)

                    def _get(url: str) -> tuple[int, bytes]:
                        with open_http_safe(
                            "GET", url, timeout=8.0, max_redirects=2, allow_loopback=True
                        ) as (st, _, resp, _):
                            return st, resp.read()

                    st, got = await asyncio.to_thread(
                        _get,
                        f"{d.proxy_url}/{kp.npub}/noseed-m/resolve/{body['revision']}/config.json",
                    )
                    assert st == 200 and got == expected

                # Seeder has stopped; completed unpinned torrent on --no-seed daemon MUST upload 0 bytes to a leecher!
                await asyncio.sleep(0.2)
                leech_dir = tmp_path / "h5_leech"
                leech_dir.mkdir()
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as leech:
                    kl = leech.add_torrent(built.raw, leech_dir)
                    leech.connect_peer(kl, "127.0.0.1", d.engine.listen_port)
                    await asyncio.sleep(1.5)
                    assert leech.status(kl).total_done == 0

                # Local read_range on the paused handle still works!
                assert (
                    await d.engine.read_range(built.btmh, "config.json", 0, 64, timeout=5.0)
                    == expected[:64]
                )

                # V1: an INCOMPLETE handle (config.json verified, vocab.txt missing) under --no-seed MUST upload 0 bytes!
                await d.ensure_torrent(
                    kp.pubkey_hex, "noseed-m", body, default_priority=4, requested_file="vocab.txt"
                )
                await asyncio.sleep(0.2)
                st_inc = d.engine.status(built.btmh)
                assert not st_inc.is_finished and st_inc.total_done >= len(expected)
                leech_inc_dir = tmp_path / "v1_leech_incomplete"
                leech_inc_dir.mkdir()
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as leech_inc:
                    kl_inc = leech_inc.add_torrent(built.raw, leech_inc_dir)
                    leech_inc.connect_peer(kl_inc, "127.0.0.1", d.engine.listen_port)
                    await asyncio.sleep(1.5)
                    assert leech_inc.status(kl_inc).total_done == 0

                # K4: a pinned publication MUST also pause and upload 0 bytes under --no-seed (including after restart)!
                from shardbee.publish import publish_dir

                pub = await publish_dir(
                    src_dir,
                    repo="pinned-noseed",
                    license_spdx="Apache-2.0",
                    paths=paths,
                    keypair=kp,
                    daemon=d,
                    allow_loopback=True,
                )

            # Restart --no-seed daemon so pinned publication is restored -> leecher MUST STILL get 0 bytes!
            async with Daemon(cfg) as d2:
                await asyncio.sleep(0.3)
                assert d2.store.get_seeding_entry(pub.btmh)["pinned"] == 1  # type: ignore[index]
                leech2_dir = tmp_path / "h5_leech_pinned"
                leech2_dir.mkdir()
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as leech2:
                    kl2 = leech2.add_torrent(pub.torrent_bytes, leech2_dir)
                    leech2.connect_peer(kl2, "127.0.0.1", d2.engine.listen_port)
                    await asyncio.sleep(1.5)
                    assert leech2.status(kl2).total_done == 0
                assert d2.engine._session.get_settings()["allowed_fast_set_size"] == 0

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_h10_live_handle_verifies_each_distinct_manifest(tmp_path: Path) -> None:
    """H10: reusing a live infohash must still verify each distinct signed manifest and file_map."""
    import hashlib
    from shardbee.manifest import ManifestError, build_manifest_event

    paths = get_paths(tmp_path / "h10_home")
    kp = KeyPair.generate()
    src = tmp_path / "h10_src"
    src.mkdir()
    (src / "config.json").write_bytes(b'{"h10":1}\n')
    built = build_profile_torrent(PROFILE_PF_HYBRID, src, [], repo="org/honest-m", plen=32768)
    commit = "a" * 40
    t_sha = hashlib.sha256(built.raw).hexdigest()
    b1 = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/honest-m",
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": built.file_sizes["config.json"],
                "sha256": built.file_hashes["config.json"],
                "pieces_root": built.file_roots["config.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"config.json": "config.json"},
            }
        ],
        "torrent_file": {"sha256": t_sha, "urls": []},
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/honest-m", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev1 = build_manifest_event(kp, b1, created_at=100)
    # Distinct signed manifest sharing the live btmh, with no inline_b64 and a forged file_map!
    bad_body = json.loads(ev1.content)
    bad_body["repo"] = "evil/forged-m"
    bad_body["hf_origin"]["repo"] = "evil/forged-m"
    bad_body["torrents"][0]["file_map"] = {"config.json": "missing-in-torrent.json"}
    bad_ev = build_manifest_event(kp, bad_body, created_at=101)

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(cfg) as d:
            d.index.ingest_manifest(ev1, torrent_bytes=built.raw, enforce_profile_plen=False)
            d.index.ingest_manifest(bad_ev, enforce_profile_plen=False)
            k1, _, _ = await d.ensure_torrent(
                kp.pubkey_hex, "org/honest-m", b1, torrent_bytes=built.raw
            )
            assert d.engine.has_torrent(k1)
            with pytest.raises(ManifestError):
                await d.ensure_torrent(kp.pubkey_hex, "evil/forged-m", bad_body)

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_j5_webseed_shim_secret_and_registered_paths_and_bridge_auth_scoping(
    tmp_path: Path,
) -> None:
    """J5: daemon webseed shim requires per-daemon secret & registered manifest paths; bridge _hf_hdrs scopes token to official HF."""
    from shardbee.bridge.hf import _hf_hdrs
    from tests.fakes.hf import FakeHF

    assert "Authorization" not in _hf_hdrs("http://127.0.0.1:9999", "hf_tok")(
        "http://127.0.0.1:9999/api/models/a/b"
    )
    assert (
        _hf_hdrs("https://huggingface.co", "hf_tok")("https://huggingface.co/api/models/a/b")[
            "Authorization"
        ]
        == "Bearer hf_tok"
    )
    assert "Authorization" not in _hf_hdrs("https://huggingface.co", "hf_tok")(
        "https://cdn.example/blob"
    )

    commit = "5" * 40
    cfg_bytes = b'{"j5":true}\n'
    paths = get_paths(tmp_path / "j5_home")
    src = tmp_path / "j5_src"
    src.mkdir()
    (src / "config.json").write_bytes(cfg_bytes)
    built = build_profile_torrent(PROFILE_PF_HYBRID, src, [], repo="org/pub-m", plen=32768)
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/pub-m",
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": len(cfg_bytes),
                "sha256": built.file_hashes["config.json"],
                "pieces_root": built.file_roots["config.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {"config.json": "config.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/pub-m", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }

    async def _run() -> None:
        with FakeHF() as fake_hf:
            fake_hf.configure_repo("org/pub-m", default_commit=commit, license_name="mit")
            fake_hf.add_file("org/pub-m", commit, "config.json", cfg_bytes)
            fake_hf.configure_repo("priv/secret-m", default_commit=commit, license_name="mit")
            fake_hf.add_file("priv/secret-m", commit, "config.json", b'{"private":1}\n')
            cfg = DaemonConfig(
                paths=paths,
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream=fake_hf.base_url,
                allow_loopback=True,
                enforce_profile_plen=False,
                emit_notice=False,
            )
            async with Daemon(cfg) as d:
                await d.ensure_torrent("a" * 64, "org/pub-m", body, torrent_bytes=built.raw)
                assert d.shim._secret and f"/{d.shim._secret}/ws/" in d.shim.seed_url(
                    "org", "pub-m", commit
                )

                def _get(url: str) -> int:
                    with open_http_safe("GET", url, max_redirects=0, allow_loopback=True) as (
                        st,
                        _,
                        resp,
                        _,
                    ):
                        resp.read()
                        return st

                # Unauthenticated /ws/ and wrong secret MUST be rejected with 403!
                assert (
                    await asyncio.to_thread(
                        _get,
                        f"http://127.0.0.1:{d.shim.port}/ws/org/pub-m/{commit}/pub-m/config.json",
                    )
                    == 403
                )
                assert (
                    await asyncio.to_thread(
                        _get,
                        f"http://127.0.0.1:{d.shim.port}/badsecret/ws/org/pub-m/{commit}/pub-m/config.json",
                    )
                    == 403
                )
                # Even with the secret, an unregistered private repo path MUST be rejected with 403!
                assert (
                    await asyncio.to_thread(
                        _get, f"{d.shim.seed_url('priv', 'secret-m', commit)}secret-m/config.json"
                    )
                    == 403
                )
                # Registered manifest file with valid secret succeeds (200)!
                assert (
                    await asyncio.to_thread(
                        _get, f"{d.shim.seed_url('org', 'pub-m', commit)}pub-m/config.json"
                    )
                    == 200
                )

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_j10_rebuild_capacity_check_and_parallel_download_reservations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """J10: (a) HTTP rebuild checks full size -> 507 and charges retained bytes to LRU; (b) parallel admissions deduct outstanding bytes."""
    import hashlib, struct
    import shardbee.daemon as daemon_mod
    from shardbee.manifest import build_manifest_event, build_refs_event
    from shardbee.seeding import InsufficientCapacityError
    from tests.fakes.hf import FakeHF

    orig_fetch = daemon_mod.fetch_torrent_metadata
    monkeypatch.setattr(
        daemon_mod,
        "fetch_torrent_metadata",
        lambda *a, **kw: orig_fetch(*a, bep9_timeout=0.1, **kw),
    )

    kp = KeyPair.generate()
    commit = "a" * 40
    cfg_b = b"{}"
    t1 = bytes((i * 7) % 256 for i in range(50_000))
    t2 = bytes((i * 11) % 256 for i in range(50_000))
    mk_st = lambda tb: (
        struct.pack(
            "<Q",
            len(
                h := json.dumps(
                    {"w": {"dtype": "U8", "shape": [len(tb)], "data_offsets": [0, len(tb)]}}
                ).encode()
            ),
        )
        + h
        + tb
    )
    st1, st2 = mk_st(t1), mk_st(t2)
    src = tmp_path / "j10_src"
    src.mkdir()
    for fn, raw in (("config.json", cfg_b), ("a.safetensors", st1), ("b.safetensors", st2)):
        (src / fn).write_bytes(raw)
    built = build_profile_torrent(PROFILE_PF_HYBRID, src, [], repo="org/j10-m")
    total_sz = len(cfg_b) + len(st1) + len(st2)
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/j10-m",
        "revision": commit,
        "files": [
            {
                "path": "a.safetensors",
                "size": len(st1),
                "sha256": hashlib.sha256(st1).hexdigest(),
                "pieces_root": built.file_roots["a.safetensors"],
                "role": "weights",
            },
            {
                "path": "b.safetensors",
                "size": len(st2),
                "sha256": hashlib.sha256(st2).hexdigest(),
                "pieces_root": built.file_roots["b.safetensors"],
                "role": "weights",
            },
            {
                "path": "config.json",
                "size": len(cfg_b),
                "sha256": hashlib.sha256(cfg_b).hexdigest(),
                "pieces_root": built.file_roots["config.json"],
                "role": "config",
            },
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {
                    "a.safetensors": "a.safetensors",
                    "b.safetensors": "b.safetensors",
                    "config.json": "config.json",
                },
            }
        ],
        "torrent_file": {"sha256": hashlib.sha256(built.raw).hexdigest(), "urls": []},
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/j10-m", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body, created_at=100)

    async def _run() -> None:
        fake_free = [51_000]  # 1,000 B allocatable above min_free=50,000
        with FakeHF() as fake_hf:
            fake_hf.configure_repo("org/j10-m", default_commit=commit, license_name="mit")
            for fn, raw in (("config.json", cfg_b), ("a.safetensors", st1), ("b.safetensors", st2)):
                fake_hf.add_file("org/j10-m", commit, fn, raw)
            cfg = DaemonConfig(
                paths=get_paths(tmp_path / "j10_a"),
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream=fake_hf.base_url,
                allow_loopback=True,
                enforce_profile_plen=False,
                emit_notice=False,
                seeding=SeedingConfig(max_storage_bytes=500_000, min_free_bytes=50_000),
                disk_usage=lambda _p: _DiskUsage(1_000_000, 500_000, fake_free[0]),
            )
            async with Daemon(cfg) as d:
                d.index.ingest_manifest(ev, enforce_profile_plen=False)
                d.index.ingest_refs(build_refs_event(kp, "org/j10-m", {"main": commit}))
                d.store.set_alias("org/j10-m", kp.pubkey_hex, "org/j10-m")

                # J10(a): zero-peer HTTP rebuild needs full total_sz > 1,000 B -> 507 BEFORE fetching a single byte!
                def _get(url: str) -> int:
                    with open_http_safe("GET", url, max_redirects=0, allow_loopback=True) as (
                        st,
                        _,
                        resp,
                        _,
                    ):
                        resp.read()
                        return st

                assert (
                    await asyncio.to_thread(
                        _get, f"{d.proxy_url}/org/j10-m/resolve/{commit}/config.json"
                    )
                    == 507
                )
                assert fake_hf.hf_requests == []
                # With space for full rebuild -> succeeds AND charges ALL retained files (total_sz) to LRU!
                fake_free[0] = 50_000 + total_sz + 10_000
                assert (
                    await asyncio.to_thread(
                        _get, f"{d.proxy_url}/org/j10-m/resolve/{commit}/config.json"
                    )
                    == 200
                )
                assert d.store.get_seeding_entry(built.btmh)["size_bytes"] == total_sz  # type: ignore[index]
                # K7: promoting one shard (and later restarting) MUST keep the full retained total_sz charge!
                assert (
                    await asyncio.to_thread(
                        _get, f"{d.proxy_url}/org/j10-m/resolve/{commit}/a.safetensors"
                    )
                    == 200
                )
                assert d.store.get_seeding_entry(built.btmh)["size_bytes"] == total_sz  # type: ignore[index]
            async with Daemon(cfg) as d_re:
                assert d_re.store.get_seeding_entry(built.btmh)["size_bytes"] == total_sz  # type: ignore[index]

        # J10(b): parallel admissions with 75,000 B allocatable -> first 50 KB file admitted, second 50 KB file rejected (507)!
        fake_free2 = [125_000]  # 75,000 B above min_free=50,000
        cfg2 = DaemonConfig(
            paths=get_paths(tmp_path / "j10_b"),
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
            seeding=SeedingConfig(max_storage_bytes=500_000, min_free_bytes=50_000),
            disk_usage=lambda _p: _DiskUsage(1_000_000, 500_000, fake_free2[0]),
        )
        async with Daemon(cfg2) as d2:
            d2.index.ingest_manifest(ev, torrent_bytes=built.raw, enforce_profile_plen=False)
            await d2.ensure_torrent(
                kp.pubkey_hex,
                "org/j10-m",
                body,
                torrent_bytes=built.raw,
                default_priority=0,
                requested_file="a.safetensors",
            )
            assert d2.store.get_seeding_entry(built.btmh)["size_bytes"] == len(st1)  # type: ignore[index]
            # M2 follow-up #3: stale/lagging get_file_priorities() during checking_files MUST NOT corrupt accounting or bypass capacity checks!
            orig_get_prios = d2.engine.get_file_priorities
            d2.engine.get_file_priorities = lambda _k: [4] * len(d2._meta_cache[built.btmh].files)  # type: ignore[method-assign]
            try:
                with pytest.raises(InsufficientCapacityError):
                    await d2.ensure_torrent(
                        kp.pubkey_hex,
                        "org/j10-m",
                        body,
                        default_priority=0,
                        requested_file="b.safetensors",
                    )
                assert d2.store.get_seeding_entry(built.btmh)["size_bytes"] == len(st1)  # type: ignore[index]
            finally:
                d2.engine.get_file_priorities = orig_get_prios  # type: ignore[method-assign]
            with pytest.raises(InsufficientCapacityError):
                await d2.ensure_torrent(
                    kp.pubkey_hex,
                    "org/j10-m",
                    body,
                    default_priority=0,
                    requested_file="b.safetensors",
                )
            # K8: control POST /pin on a partial handle refuses with 507 if full release can't fit; promotes all safe files when space fits!
            cc = ControlClient.from_paths(cfg2.paths)
            st_no, _ = await asyncio.to_thread(
                cc.call, "POST", f"/v1/torrents/{built.btmh}/pin", check=False
            )
            assert st_no == 507 and d2.store.get_seeding_entry(built.btmh)["pinned"] == 0  # type: ignore[index]
            assert 0 in d2.engine.get_file_priorities(built.btmh)
            fake_free2[0] = 500_000
            st_ok, _ = await asyncio.to_thread(
                cc.call, "POST", f"/v1/torrents/{built.btmh}/pin", check=False
            )
            assert st_ok == 200 and d2.store.get_seeding_entry(built.btmh)["pinned"] == 1  # type: ignore[index]
            meta_j, p_j = d2._meta_cache[built.btmh], d2.engine.get_file_priorities(built.btmh)
            assert all(p_j[i] == 4 for i, f in enumerate(meta_j.files) if not f.is_pad)

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_k9_eviction_awaits_deletion_before_final_free_check_and_sweeps_stale(
    tmp_path: Path,
) -> None:
    """K9: admission awaits background eviction rmtree before rechecking free space (no spurious 507); start sweeps .evict-*."""
    kp = KeyPair.generate()
    paths = get_paths(tmp_path / "k9_home")
    stale = paths.torrents_dir / ".evict-leftover-deadbeef"
    stale.mkdir(parents=True)
    (stale / "old.bin").write_bytes(b"z" * 1000)

    ev1, b1, t1 = _make_native_model(tmp_path / "k9_src", kp, "victim", size=8_000)
    ev2, b2, t2 = _make_native_model(tmp_path / "k9_src", kp, "incoming", size=7_000)

    def _real_du(p: Path) -> _DiskUsage:
        used = sum(f.stat().st_size for f in p.rglob("*") if f.is_file()) if p.exists() else 0
        total = 20_000  # with 8,000 B victim on disk -> 12,000 B free; min_free=10,000 -> incoming 7,000 B fits ONLY after victim rmtree finishes!
        return _DiskUsage(total, used, max(0, total - used))

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=paths,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
            seeding=SeedingConfig(max_storage_bytes=50_000, min_free_bytes=10_000),
            disk_usage=_real_du,
        )
        async with Daemon(cfg) as d:
            for ev, raw in ((ev1, t1.raw), (ev2, t2.raw)):
                d.index.ingest_manifest(ev, torrent_bytes=raw, enforce_profile_plen=False)
            # Pre-stage victim's 8,000 B payload inside torrents_dir so disk_usage sees ~12,000 B free!
            v_root = paths.torrents_dir / t1.btmh
            (v_root / t1.name).mkdir(parents=True)
            (v_root / t1.name / "config.json").write_bytes(
                (tmp_path / "k9_src" / "victim" / "config.json").read_bytes()
            )
            k1, _, _ = await d.ensure_torrent(
                kp.pubkey_hex, "victim", b1, torrent_bytes=t1.raw, save_path=v_root, pin=False
            )
            assert _real_du(paths.torrents_dir).free < 13_000
            # Admitting 7,000 B incoming MUST evict victim, await rmtree so free rises to 20,000 B, and SUCCEED (no spurious 507)!
            k2, _, _ = await d.ensure_torrent(
                kp.pubkey_hex, "incoming", b2, torrent_bytes=t2.raw, pin=False
            )
            assert d.engine.has_torrent(k2) and not d.engine.has_torrent(k1)
            assert not stale.exists() and not list(paths.torrents_dir.glob(".evict-*"))

    asyncio.run(_run())
