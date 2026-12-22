"""Step 7 tests: 3-client loopback TCP swarm via FakeTracker, async read_range, priorities, resume data, BEP 9."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from shardbee.constants import PROFILE_NATIVE
from shardbee.engine import Engine, LibtorrentEngine, SessionConfig
from shardbee.torrent.profile import build_profile_torrent, parse_torrent
from tests.fakes.tracker import FakeTracker


def _build_fixture(root: Path, tracker_url: str) -> tuple[bytes, str, bytes, bytes]:
    rev = "a" * 40
    model_dir = root / rev
    model_dir.mkdir(parents=True, exist_ok=True)
    weights = bytes((i * 31 + 7) % 256 for i in range(90_000))  # spans 3 pieces at plen=32768
    config = b'{"model_type":"swarm","layers":4}\n' * 1200  # ~40.8 KiB
    (model_dir / "weights.safetensors").write_bytes(weights)
    (model_dir / "config.json").write_bytes(config)
    built = build_profile_torrent(
        PROFILE_NATIVE, model_dir, [tracker_url], revision=rev, plen=32768
    )
    return built.raw, built.btmh, weights, config


@pytest.mark.timeout(45)
def test_three_client_loopback_swarm_read_range_priorities_and_resume(tmp_path: Path) -> None:
    async def _run() -> None:
        seed_root = tmp_path / "seeder"
        peer_b_root = tmp_path / "peer_b"
        peer_c_root = tmp_path / "peer_c"
        peer_b_root.mkdir()
        peer_c_root.mkdir()

        with FakeTracker(interval=1) as tracker:
            raw_torrent, btmh, weights, config = _build_fixture(seed_root, tracker.announce_url)

            with (
                LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as seeder,
                LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as peer_b,
                LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as peer_c,
            ):
                assert isinstance(seeder, Engine)
                k_seed = seeder.add_torrent(raw_torrent, seed_root)
                await seeder.wait_complete(k_seed, timeout=15.0)
                assert seeder.status(k_seed).is_seeding

                # Peer B joins via FakeTracker ONLY (no manual connect_peer!) and streams mid-file across pieces.
                k_b = peer_b.add_torrent(raw_torrent, peer_b_root)
                mid_slice = await peer_b.read_range(
                    k_b, "weights.safetensors", 20_000, 50_000, timeout=20.0
                )
                assert mid_slice == weights[20_000:70_000]
                await peer_b.wait_complete(k_b, timeout=20.0)
                assert peer_b.status(k_b).is_seeding

                # Peer C sets priority 0 for config.json and downloads only weights.safetensors (F2).
                meta = parse_torrent(raw_torrent)
                prios = [
                    0 if f.path == "config.json" else (0 if f.is_pad else 4) for f in meta.files
                ]
                k_c = peer_c.add_torrent(raw_torrent, peer_c_root, file_priorities=prios)
                assert peer_c.get_file_priorities(k_c)[0] == 0
                await peer_c.wait_complete(k_c, timeout=20.0)
                assert peer_c.status(k_c).is_finished
                assert not (peer_c_root / meta.name / "config.json").exists()
                with pytest.raises(PermissionError):
                    await peer_c.read_range(k_c, "config.json", 0, 16, timeout=5.0)
                got_w = await peer_c.read_range(
                    k_c, "weights.safetensors", 0, len(weights), timeout=20.0
                )
                assert got_w == weights
                assert peer_c.get_file_priorities(k_c)[0] == 0

                # Tracker saw announces from all three clients on loopback.
                ports_seen = {a["port"] for a in tracker.announces}
                assert {seeder.listen_port, peer_b.listen_port, peer_c.listen_port}.issubset(
                    ports_seen
                )

                # Save resume data from peer B and reload in a brand-new engine -> immediately seeding!
                resume_blob = await peer_b.save_resume_data(k_b, timeout=10.0)
                assert len(resume_blob) > 0

            with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as resumed:
                k_r = resumed.add_torrent(raw_torrent, peer_b_root, resume_data=resume_blob)
                await resumed.wait_complete(k_r, timeout=10.0)
                assert resumed.status(k_r).is_seeding
                assert (
                    await resumed.read_range(k_r, "config.json", 0, 64, timeout=10.0) == config[:64]
                )

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_bep9_magnet_metadata_exchange(tmp_path: Path) -> None:
    async def _run() -> None:
        seed_root = tmp_path / "seed"
        dl_root = tmp_path / "dl"
        dl_root.mkdir()

        with FakeTracker(interval=1) as tracker:
            raw_torrent, btmh, _, _ = _build_fixture(seed_root, tracker.announce_url)
            meta = parse_torrent(raw_torrent)
            magnet = f"magnet:?xt=urn:btih:{meta.btih}&xt=urn:btmh:1220{meta.btmh}"

            with (
                LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as seeder,
                LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as leecher,
            ):
                k_seed = seeder.add_torrent(raw_torrent, seed_root)
                await seeder.wait_complete(k_seed, timeout=15.0)

                k_dl = leecher.add_magnet(magnet, dl_root, trackers=[tracker.announce_url])
                leecher.connect_peer(k_dl, "127.0.0.1", seeder.listen_port)
                fetched_raw = await leecher.wait_metadata(k_dl, timeout=20.0)
                fetched_meta = parse_torrent(fetched_raw)
                assert fetched_meta.btih == meta.btih
                assert fetched_meta.btmh == meta.btmh
                assert fetched_meta.name == meta.name

    asyncio.run(_run())


def test_engine_default_settings_and_ssrf_url_filtering(tmp_path: Path) -> None:
    """F5 + F18: verify real libtorrent session settings and dropping of private-IP trackers/web seeds."""
    from shardbee import safety

    rev = "b" * 40
    m_dir = tmp_path / rev
    m_dir.mkdir()
    (m_dir / "config.json").write_bytes(b'{"ok":true}')
    built = build_profile_torrent(
        PROFILE_NATIVE,
        m_dir,
        ["http://10.0.0.1/announce", "http://127.0.0.1:9999/announce"],
        revision=rev,
        plen=32768,
        web_seeds=["http://169.254.169.254/latest/"],
    )

    shim_prefix = "http://127.0.0.1:18080/ws/"
    cfg = SessionConfig(allowed_url_prefixes=(shim_prefix,))
    with LibtorrentEngine(cfg) as eng:
        st = eng._session.get_settings()
        for flag in (
            "enable_dht",
            "enable_lsd",
            "enable_upnp",
            "enable_natpmp",
            "enable_outgoing_utp",
            "enable_incoming_utp",
        ):
            assert st[flag] is False, f"{flag} must be False"
        assert st["ssrf_mitigation"] is True

        # Private-IP and malformed (bad port) URLs are dropped; unresolvable DNS tracker & shim prefix are kept (F5/G14).
        k = eng.add_torrent(
            built.raw,
            tmp_path,
            trackers=["http://unresolvable.invalid/announce", "http://x:99999/announce"],
            url_seeds=[f"{shim_prefix}org/rev/", "http://10.0.0.2/seed/", "http://x:99999/seed/"],
        )
        h = eng._get_handle(k)
        assert [t["url"] for t in h.trackers()] == ["http://unresolvable.invalid/announce"]
        assert h.url_seeds() == [f"{shim_prefix}org/rev/"]
        with pytest.raises(safety.SSRFError):
            eng.add_url_seed(k, "http://169.254.169.254/")
        with pytest.raises(safety.SSRFError):
            eng.add_url_seed(k, "http://x:99999/")

        # Q2: repeat add_magnet on an existing permanent handle returns fast without re-running tracker DNS.
        import socket

        orig_gai, dns_calls = socket.getaddrinfo, []

        def _spy_gai(h, p, *a, **kw):
            dns_calls.append(h)
            return orig_gai(h, p, *a, **kw)

        socket.getaddrinfo = _spy_gai
        try:
            mag = f"magnet:?xt=urn:btih:{built.btih}&xt=urn:btmh:1220{built.btmh}"
            assert eng.add_magnet(mag, tmp_path, trackers=["http://repeat-q2.test/a"]) == k
            assert dns_calls == []
        finally:
            socket.getaddrinfo = orig_gai


@pytest.mark.timeout(15)
def test_engine_waiter_cleanup_and_remove_torrent_settles(tmp_path: Path) -> None:
    """F14: timeout cleans up waiters, remove_torrent fails pending waiters, invalid handle alert doesn't crash."""

    async def _run() -> None:
        magnet = f"magnet:?xt=urn:btih:{'1' * 40}&xt=urn:btmh:1220{'2' * 64}"
        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
            k = eng.add_magnet(magnet, tmp_path, metadata_only=True)
            with pytest.raises(TimeoutError):
                await eng.wait_metadata(k, timeout=0.05)
            assert k not in eng._meta_w  # waiter cleaned up on timeout

            # Pending waiter fails immediately when remove_torrent is called.
            pending = asyncio.create_task(eng.wait_metadata(k, timeout=10.0))
            await asyncio.sleep(0.05)
            eng.remove_torrent(k)
            with pytest.raises(KeyError):
                await pending
            assert k not in eng._meta_w

            # Alert loop survives an invalid-handle alert without dying.
            class _FakeInvalidAlert:
                handle = type("_H", (), {"is_valid": lambda self: False})()

            eng._dispatch(_FakeInvalidAlert())
            assert eng._thread is not None and eng._thread.is_alive()

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_p3_slow_dns_does_not_stall_read_range_and_p7_exact_path_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P3 + P7: slow tracker DNS runs off-loop and off-lock without stalling read_range; exact relative path wins over root-qualified."""
    import socket
    import threading
    import time
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_PF_HYBRID
    from shardbee.fetch import FetchError, fetch_torrent_metadata

    src = tmp_path / "src"
    (src / "model").mkdir(parents=True)
    outer, inner = b'{"outer":1}', b'{"inner":2}'
    (src / "config.json").write_bytes(outer)
    (src / "model" / "config.json").write_bytes(inner)
    built = build_profile_torrent(PROFILE_PF_HYBRID, src, [], repo="org/model", plen=32768)

    seed_root = tmp_path / "seed"
    (seed_root / "model" / "model").mkdir(parents=True)
    (seed_root / "model" / "config.json").write_bytes(outer)
    (seed_root / "model" / "model" / "config.json").write_bytes(inner)

    dns_entered = threading.Event()
    orig_getaddrinfo = socket.getaddrinfo

    def _slow_dns(host, port, *args, **kwargs):
        if host == "slow-tracker.test":
            dns_entered.set()
            time.sleep(0.45)
            raise OSError("slow NXDOMAIN")
        return orig_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _slow_dns)

    async def _run() -> None:
        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
            k_seed = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k_seed, timeout=15.0)

            # P7: torrent named 'model' with both 'config.json' and 'model/config.json' resolves exact relative path first!
            assert await eng.read_range(k_seed, "model/config.json", 0, len(inner)) == inner
            assert await eng.read_range(k_seed, "config.json", 0, len(outer)) == outer

            # P3: slow tracker DNS during BEP 9 lookup must NOT block event loop or engine._lock!
            dummy_body = {
                "schema": MANIFEST_SCHEMA,
                "repo": "other",
                "revision": "c" * 40,
                "files": [],
                "torrents": [
                    {
                        "btih": "1" * 40,
                        "btmh": "2" * 64,
                        "profile": PROFILE_NATIVE,
                        "role": "own",
                        "file_map": {},
                    }
                ],
                "torrent_file": {"sha256": "0" * 64, "urls": []},
                "trackers": ["http://slow-tracker.test/announce"],
                "web_seeds": [],
            }
            t_start = time.monotonic()
            lookup = asyncio.create_task(
                fetch_torrent_metadata(dummy_body, engine=eng, bep9_timeout=0.05)
            )
            # Yield briefly so the lookup thread enters _slow_dns (or stalls immediately if called synchronously!).
            for _ in range(25):
                if dns_entered.is_set():
                    break
                await asyncio.sleep(0.01)
            got = await eng.read_range(k_seed, "config.json", 0, len(outer), timeout=5.0)
            elapsed = time.monotonic() - t_start
            assert got == outer
            assert elapsed < 0.30, f"read_range stalled by slow tracker DNS ({elapsed:.3f}s)"
            with pytest.raises(FetchError):
                await lookup

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_pr7_engine_url_caps_prefix_priority_dedup_and_off_loop_dns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR7 (#28): cap 32 trackers / 16 webseeds, allowed_url_prefixes first, dedup (host, port), off-loop DNS, keep unresolved DNS fallback."""
    import socket
    import threading
    import time
    from typing import Any

    from shardbee.constants import get_paths
    from shardbee.daemon import Daemon, DaemonConfig
    from shardbee.engine import MAX_ENGINE_TRACKERS, MAX_ENGINE_WEBSEEDS
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair

    kp = KeyPair.generate()
    src = tmp_path / "m28"
    src.mkdir()
    (src / "config.json").write_bytes(b'{"ok":28}\n')
    _, _, built = build_native_release(kp, src, repo="m28", license_spdx="MIT", plen=32768)

    dns_hosts: list[str] = []

    def _fake_gai(host: str, port: Any, *a: Any, **kw: Any) -> Any:
        dns_hosts.append(str(host))
        raise socket.gaierror(-2, "unresolvable test host")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_gai)

    shim_prefix = "http://127.0.0.1:18080/ws/"
    cfg = SessionConfig(allowed_url_prefixes=(shim_prefix,))
    # 50 trackers (incl. duplicate host:port paths) and 25 webseeds with shim_prefix LAST!
    many_trackers = [f"http://tr-{i % 40}.invalid:6969/ann/{i}" for i in range(50)]
    many_seeds = [f"http://ws-{i % 20}.invalid:80/s/{i}" for i in range(25)] + [
        f"{shim_prefix}org/rev/"
    ]
    with LibtorrentEngine(cfg) as eng:
        k = eng.add_torrent(
            built.raw, tmp_path / "dl", trackers=many_trackers, url_seeds=many_seeds
        )
        h = eng._get_handle(k)
        got_tr = [t["url"] for t in h.trackers()]
        got_ws = list(h.url_seeds())
        assert len(got_tr) == MAX_ENGINE_TRACKERS == 32
        assert len(got_ws) == MAX_ENGINE_WEBSEEDS == 16
        assert got_ws[0] == f"{shim_prefix}org/rev/"  # allowed_url_prefixes preserved FIRST!
        # Dedup (scheme, host, port): each distinct tracker/webseed host resolved at most once, capped!
        assert len(dns_hosts) == len(set(dns_hosts))
        assert len(dns_hosts) <= MAX_ENGINE_TRACKERS + MAX_ENGINE_WEBSEEDS

        # Fix Loop #15: http twin of a udp tracker on the same host:port MUST survive dedup!
        twin_tr = eng._filter_urls(
            [
                "udp://twin.invalid:1337/announce",
                "http://twin.invalid:1337/announce",
                "http://twin.invalid:1337/other-path",
            ],
            schemes=frozenset({"http", "https", "udp"}),
            max_urls=MAX_ENGINE_TRACKERS,
        )
        assert twin_tr == [
            "udp://twin.invalid:1337/announce",
            "http://twin.invalid:1337/announce",
        ]

    # Off-loop DNS verification in Daemon.ensure_torrent: slow DNS must NOT stall concurrent event loop ticks!
    entered = threading.Event()

    def _slow_gai(host: str, port: Any, *a: Any, **kw: Any) -> Any:
        entered.set()
        time.sleep(0.25)
        raise socket.gaierror(-2, "slow test dns")

    monkeypatch.setattr(socket, "getaddrinfo", _slow_gai)

    async def _check_daemon_off_loop() -> None:
        ev_s, body_s, built_s = build_native_release(
            kp,
            src,
            repo="m28-slow",
            license_spdx="MIT",
            trackers=["http://slow-daemon-tr.invalid/announce"],
            plen=32768,
        )
        dcfg = DaemonConfig(
            paths=get_paths(tmp_path / "d28"),
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(dcfg) as d:
            ticks_during = 0
            done = asyncio.Event()

            async def _ticker() -> None:
                nonlocal ticks_during
                while not done.is_set():
                    await asyncio.sleep(0.02)
                    if entered.is_set() and not done.is_set():
                        ticks_during += 1

            t_task = asyncio.create_task(_ticker())
            await d.ensure_torrent(
                kp.pubkey_hex,
                "m28-slow",
                body_s,
                manifest_ev=ev_s,
                torrent_bytes=built_s.raw,
                default_priority=0,
            )
            # Fix Loop #24: assert ticker progressed BEFORE awaiting t_task (proves off-loop DNS!)
            assert entered.is_set() and ticks_during >= 3
            done.set()
            await t_task

    asyncio.run(_check_daemon_off_loop())
