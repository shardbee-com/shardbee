"""Step 9 tests: one test per metadata cascade path (local, inline, HTTP/Blossom, BEP 9, HTTP verify & rebuild)."""

from __future__ import annotations

import asyncio
import copy
import json
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.fetch import FetchError, fetch_torrent_metadata
from shardbee.manifest import build_native_release
from shardbee.nostr import KeyPair
from shardbee.store import Store
from shardbee.torrent.profile import parse_torrent
from tests.fakes.tracker import FakeTracker


class _StaticServer:
    """Tiny loopback HTTP server serving an in-memory map of path -> bytes."""

    def __init__(self, routes: dict[str, bytes]) -> None:
        self.routes = routes
        self.hits: list[str] = []
        self._srv: ThreadingHTTPServer | None = None
        self._thr: threading.Thread | None = None
        self.port = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> _StaticServer:
        routes, hits = self.routes, self.hits

        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                self.close_connection = True
                hits.append(self.path)
                data = routes.get(self.path)
                if data is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        class _S(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._srv = _S(("127.0.0.1", 0), _H)
        self.port = self._srv.server_address[1]
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thr.start()
        return self

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._thr is not None:
            self._thr.join(timeout=2.0)

    def __enter__(self) -> _StaticServer:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


def _make_release(
    root: Path, *, trackers: list[str] | None = None, web_seeds: list[str] | None = None
):
    kp = KeyPair.generate()
    m_dir = root / "model"
    m_dir.mkdir(parents=True, exist_ok=True)
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    st = struct.pack("<Q", len(hdr)) + hdr + b"\x01" * 16
    (m_dir / "model.safetensors").write_bytes(st)
    (m_dir / "config.json").write_bytes(b'{"model_type":"cascade"}\n')
    ev, body, built = build_native_release(
        kp,
        m_dir,
        repo="cascade-1b",
        license_spdx="Apache-2.0",
        trackers=trackers or [],
        web_seeds=web_seeds or [],
    )
    return ev, body, built, m_dir


def test_path1_local_file_and_store(tmp_path: Path) -> None:
    _, body, built, _ = _make_release(tmp_path)
    body_no_inline = copy.deepcopy(body)
    body_no_inline["torrent_file"].pop("inline_b64", None)

    corrupt = tmp_path / "corrupt.torrent"
    corrupt.write_bytes(b"corrupt")
    unreadable = tmp_path / "unreadable.torrent"
    unreadable.write_bytes(built.raw)
    unreadable.chmod(0o000)
    good = tmp_path / "good.torrent"
    good.write_bytes(built.raw)

    try:
        # P6: unreadable local file (PermissionError/OSError) does NOT abort the cascade.
        res = asyncio.run(
            fetch_torrent_metadata(body_no_inline, local_paths=[unreadable, corrupt, good])
        )
        assert res.source == "local" and res.torrent_bytes == built.raw
        # Unreadable local file also cleanly falls through to inline!
        res_inl = asyncio.run(fetch_torrent_metadata(body, local_paths=[unreadable]))
        assert res_inl.source == "inline" and res_inl.torrent_bytes == built.raw
    finally:
        unreadable.chmod(0o644)

    # Also resolves from SQLite blob store!
    with Store(":memory:") as store:
        store.put_torrent_blob(built.raw, built.btmh)
        res2 = asyncio.run(fetch_torrent_metadata(body_no_inline, store=store))
        assert res2.source == "local" and res2.torrent_bytes == built.raw


def test_path2_inline_base64(tmp_path: Path) -> None:
    _, body, built, _ = _make_release(tmp_path)
    assert "inline_b64" in body["torrent_file"]
    with Store(":memory:") as store:
        res = asyncio.run(fetch_torrent_metadata(body, store=store))
        assert res.source == "inline" and res.torrent_bytes == built.raw
        # Cached into store on success
        assert store.get_torrent_blob(body["torrent_file"]["sha256"]) == built.raw


def test_path3_blossom_http_url_with_corrupt_fallback(tmp_path: Path) -> None:
    _, body, built, _ = _make_release(tmp_path)
    body_http = copy.deepcopy(body)
    body_http["torrent_file"].pop("inline_b64", None)

    with _StaticServer({"/bad.torrent": b"tampered", "/good.torrent": built.raw}) as srv:
        body_http["torrent_file"]["urls"] = [
            "http://169.254.169.254/ssrf.torrent",  # SSRF blocked, skips to next
            f"{srv.base_url}/bad.torrent",  # sha256 mismatch, skips to next
            f"{srv.base_url}/good.torrent",  # succeeds!
        ]
        res = asyncio.run(fetch_torrent_metadata(body_http, allow_loopback=True))
        assert res.source == "http" and res.torrent_bytes == built.raw


@pytest.mark.timeout(30)
def test_path4_bep9_metadata_exchange(tmp_path: Path) -> None:
    async def _run() -> None:
        with FakeTracker(interval=1) as tracker:
            _, body, built, m_dir = _make_release(tmp_path, trackers=[tracker.announce_url])
            # Stage files under <seed_root>/<revision>/ for libtorrent seeding.
            seed_root = tmp_path / "seed"
            rev_dir = seed_root / built.name
            rev_dir.mkdir(parents=True)
            for f in m_dir.iterdir():
                (rev_dir / f.name).write_bytes(f.read_bytes())

            body_bep9 = copy.deepcopy(body)
            body_bep9["torrent_file"].pop("inline_b64", None)
            body_bep9["torrent_file"]["urls"] = []

            with (
                LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as seeder,
                LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as fetcher,
            ):
                k_s = seeder.add_torrent(built.raw, seed_root)
                await seeder.wait_complete(k_s, timeout=15.0)

                res = await fetch_torrent_metadata(
                    body_bep9,
                    engine=fetcher,
                    bep9_peers=[("127.0.0.1", seeder.listen_port)],
                    bep9_timeout=15.0,
                )
                assert res.source == "bep9" and res.exact_torrent is False
                meta = parse_torrent(res.torrent_bytes)
                assert meta.btmh == built.btmh and meta.btih == built.btih

                # F9: BEP 9 lookup against an engine ALREADY seeding the torrent leaves it seeding!
                res_live = await fetch_torrent_metadata(body_bep9, engine=seeder, bep9_timeout=5.0)
                assert res_live.source == "bep9"
                assert seeder.has_torrent(k_s) and seeder.status(k_s).is_seeding

                # G2: a >32 KiB release (no inline_b64) fetched via BEP 9 gets verified and pinned cleanly!
                from shardbee.index import Index

                kp_big = KeyPair.generate()
                big_dir = tmp_path / "big_bep9"
                big_dir.mkdir()
                for i in range(260):
                    (big_dir / f"cfg_{i:03d}.json").write_bytes(f'{{"i":{i}}}'.encode())
                big_ev, big_body, big_built = build_native_release(
                    kp_big, big_dir, repo="big-bep9", license_spdx="MIT", created_at=100
                )
                assert len(big_built.raw) > 32768 and "inline_b64" not in big_body["torrent_file"]
                big_seed = tmp_path / "big_seed"
                big_rev_dir = big_seed / big_built.name
                big_rev_dir.mkdir(parents=True)
                for f in big_dir.iterdir():
                    (big_rev_dir / f.name).write_bytes(f.read_bytes())
                k_big = seeder.add_torrent(big_built.raw, big_seed)
                await seeder.wait_complete(k_big, timeout=15.0)
                with Store(":memory:") as store:
                    idx = Index(store)
                    idx.ingest_manifest(big_ev)
                    assert (
                        store.get_revision_pin(kp_big.pubkey_hex, "big-bep9", big_body["revision"])
                        is None
                    )
                    res_big = await fetch_torrent_metadata(
                        big_body,
                        engine=fetcher,
                        bep9_peers=[("127.0.0.1", seeder.listen_port)],
                        bep9_timeout=15.0,
                    )
                    assert res_big.source == "bep9" and res_big.exact_torrent is False
                    idx.verify_and_pin_manifest(
                        kp_big.pubkey_hex,
                        "big-bep9",
                        big_body["revision"],
                        res_big.torrent_bytes,
                        check_torrent_sha=res_big.exact_torrent,
                    )
                    assert (
                        store.get_revision_pin(kp_big.pubkey_hex, "big-bep9", big_body["revision"])
                        == big_built.btmh
                    )

    asyncio.run(_run())


def test_path5_direct_http_verify_and_deterministic_rebuild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1: streaming rebuild larger than chunk_size (verified via chunk spy) + failed rebuild leaves no output."""
    import http.client

    kp = KeyPair.generate()
    m_dir = tmp_path / "large_model"
    m_dir.mkdir()
    # 160 KiB safetensors file (10x our 16 KiB test chunk_size)
    tensor_bytes = bytes((i * 17) % 256 for i in range(160 * 1024))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tensor_bytes)], "data_offsets": [0, len(tensor_bytes)]}}
    ).encode()
    st = struct.pack("<Q", len(hdr)) + hdr + tensor_bytes
    (m_dir / "model.safetensors").write_bytes(st)
    (m_dir / "config.json").write_bytes(b'{"model_type":"cascade"}\n')
    _, body, built = build_native_release(kp, m_dir, repo="cascade-1b", license_spdx="Apache-2.0")

    rev = body["revision"]
    routes = {f"/models/{rev}/{f.name}": f.read_bytes() for f in m_dir.iterdir()}

    body_rebuild = copy.deepcopy(body)
    body_rebuild["torrent_file"].pop("inline_b64", None)
    body_rebuild["torrent_file"]["urls"] = []

    read_sizes: list[int] = []
    orig_read = http.client.HTTPResponse.read

    def _spy_read(self, amt=None):
        chunk = orig_read(self, amt)
        if chunk:
            read_sizes.append(len(chunk))
        return chunk

    monkeypatch.setattr(http.client.HTTPResponse, "read", _spy_read)

    with _StaticServer(routes) as srv:
        body_rebuild["web_seeds"] = [f"{srv.base_url}/models/"]
        rebuild_out = tmp_path / "rebuilt"
        res = asyncio.run(
            fetch_torrent_metadata(
                body_rebuild, rebuild_dir=rebuild_out, allow_loopback=True, chunk_size=16384
            )
        )
        assert res.source == "http_rebuild"
        assert res.rebuilt is True
        assert res.rebuilt_dir == rebuild_out / rev
        assert (
            max(read_sizes) <= 16384 and len(read_sizes) >= 10
        )  # proved streaming in <=chunk_size chunks!
        rebuilt_meta = parse_torrent(res.torrent_bytes)
        assert rebuilt_meta.btih == built.btih
        assert rebuilt_meta.btmh == built.btmh

    # Tampered HTTP payload (same byte length!) fails rebuild AND leaves ZERO partial files/dirs!
    bad_routes = dict(routes)
    bad_routes[f"/models/{rev}/config.json"] = b'{"model_type":"TAMPER!"}\n'
    bad_out = tmp_path / "bad_out"
    with _StaticServer(bad_routes) as bad_srv:
        body_rebuild["web_seeds"] = [f"{bad_srv.base_url}/models/"]
        with pytest.raises(FetchError) as exc_info:
            asyncio.run(
                fetch_torrent_metadata(
                    body_rebuild, rebuild_dir=bad_out, allow_loopback=True, chunk_size=16384
                )
            )
        assert "sha256 mismatch" in exc_info.value.attempts["http_rebuild"]
        assert list(bad_out.iterdir()) == []  # staging cleaned up, zero partial output!

    # G5: retrying a rebuild preserves files added to the verified destination (e.g. .shardbee bundle) & bad rev rejected.
    marker = rebuild_out / rev / ".shardbee" / "marker.txt"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("keep-me", encoding="utf-8")
    with _StaticServer(routes) as retry_srv:
        body_rebuild["web_seeds"] = [f"{retry_srv.base_url}/models/"]
        res_retry = asyncio.run(
            fetch_torrent_metadata(
                body_rebuild, rebuild_dir=rebuild_out, allow_loopback=True, chunk_size=16384
            )
        )
        assert res_retry.rebuilt_dir == rebuild_out / rev
        assert marker.read_text(encoding="utf-8") == "keep-me"
        assert retry_srv.hits == []  # verified destination reused without re-downloading!

    bad_rev = copy.deepcopy(body_rebuild)
    bad_rev["revision"] = ".."
    with pytest.raises(FetchError) as bad_rev_exc:
        asyncio.run(
            fetch_torrent_metadata(
                bad_rev,
                rebuild_dir=rebuild_out,
                web_seed_bases=["http://127.0.0.1:9/"],
                allow_loopback=True,
            )
        )
    assert "invalid revision" in bad_rev_exc.value.attempts["http_rebuild"]

    # Q3: OSError creating BEP 9 TemporaryDirectory does NOT abort the cascade; stage 5 still succeeds!
    import tempfile

    monkeypatch.setattr(
        tempfile, "TemporaryDirectory", lambda **_kw: (_ for _ in ()).throw(OSError("no tmp space"))
    )
    with (
        _StaticServer(routes) as q3_srv,
        LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng,
    ):
        body_rebuild["web_seeds"] = [f"{q3_srv.base_url}/models/"]
        res_q3 = asyncio.run(
            fetch_torrent_metadata(
                body_rebuild,
                engine=eng,
                rebuild_dir=tmp_path / "q3_out",
                allow_loopback=True,
                chunk_size=16384,
            )
        )
        assert (
            res_q3.source == "http_rebuild"
            and parse_torrent(res_q3.torrent_bytes).btmh == built.btmh
        )


@pytest.mark.timeout(20)
def test_g4_lookup_handle_adopted_by_add_torrent_survives_timeout(tmp_path: Path) -> None:
    """G4 + P8: adopting an in-flight BEP 9 lookup handle settles its metadata waiter so lookup succeeds AND torrent remains."""

    async def _run() -> None:
        _, body, built, _ = _make_release(tmp_path)
        body_bep9 = copy.deepcopy(body)
        body_bep9["torrent_file"].pop("inline_b64", None)
        body_bep9["torrent_file"]["urls"] = []

        save_dir = tmp_path / "adopted"
        save_dir.mkdir()
        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
            lookup = asyncio.create_task(
                fetch_torrent_metadata(body_bep9, engine=eng, bep9_timeout=1.0)
            )
            for _ in range(100):
                if eng.has_torrent(built.btmh) and built.btmh in eng._meta_w:
                    break
                await asyncio.sleep(0.01)
            assert eng.has_torrent(built.btmh) and built.btmh in eng._meta_w

            # Normal caller adopts the same key while the lookup is waiting on _meta_w.
            key = eng.add_torrent(built.raw, save_dir)
            assert key == built.btmh

            # P8: adoption settles the lookup's metadata waiter so lookup SUCCEEDS instead of timing out!
            res = await lookup
            assert res.source == "bep9" and res.exact_torrent is False
            assert parse_torrent(res.torrent_bytes).btmh == built.btmh

            # G4: after lookup cleanup runs, the adopted torrent MUST remain with payload enabled!
            assert eng.has_torrent(key) is True
            assert eng.status(key).has_metadata is True
            assert any(p > 0 for p in eng.get_file_priorities(key))

    asyncio.run(_run())


def test_p1_pf_entry_skips_stage5_with_zero_http(tmp_path: Path) -> None:
    """P1: stage 5 HTTP rebuild runs only for 'own' entries; 'pf' entries skip stage 5 with zero HTTP requests."""
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_PF_HYBRID
    from shardbee.manifest import make_torrent_file_entry
    from shardbee.torrent.profile import build_profile_torrent

    commit = "f" * 40
    pf_dir = tmp_path / "pf_src"
    pf_dir.mkdir()
    cfg_bytes = b'{"model_type":"pf"}\n'
    (pf_dir / "config.json").write_bytes(cfg_bytes)
    (pf_dir / "pytorch_model.bin").write_bytes(b"excluded-pickle")
    built = build_profile_torrent(PROFILE_PF_HYBRID, pf_dir, [], repo="org/pf-m")

    pf_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/pf-m",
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
        "torrent_file": {"sha256": make_torrent_file_entry(built.raw)["sha256"], "urls": []},
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": "org/pf-m", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }

    with _StaticServer(
        {"/ws/pf-m/config.json": cfg_bytes, f"/org/pf-m/resolve/{commit}/config.json": cfg_bytes}
    ) as zero_srv:
        with pytest.raises(FetchError) as exc_info:
            asyncio.run(
                fetch_torrent_metadata(
                    pf_body,
                    web_seed_bases=[f"{zero_srv.base_url}/ws/"],
                    hf_base=zero_srv.base_url,
                    rebuild_dir=tmp_path / "pf_out",
                    allow_loopback=True,
                )
            )
        assert "only supported for 'own'" in exc_info.value.attempts["http_rebuild"]
        assert zero_srv.hits == []


@pytest.mark.timeout(20)
def test_q1_cancelled_lookups_during_slow_dns_leak_zero_temp_handles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Q1: 8 concurrent fetches cancelled during slow tracker DNS leave 0 temporary handles; stopped engine refuses registration."""
    import socket
    import time
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE

    orig_gai = socket.getaddrinfo
    dns_done = 0

    def _slow_dns(host, port, *args, **kwargs):
        nonlocal dns_done
        if host.endswith(".slow-q1.test"):
            try:
                time.sleep(0.25)
                raise OSError("slow NXDOMAIN")
            finally:
                dns_done += 1
        return orig_gai(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _slow_dns)

    def _dummy_body(i: int) -> dict[str, Any]:
        return {
            "schema": MANIFEST_SCHEMA,
            "repo": f"q1-{i}",
            "revision": f"{i:040x}",
            "files": [],
            "torrents": [
                {
                    "btih": f"{i + 1:02x}" * 20,
                    "btmh": f"{i + 1:02x}" * 32,
                    "profile": PROFILE_NATIVE,
                    "role": "own",
                    "file_map": {},
                }
            ],
            "torrent_file": {"sha256": "0" * 64, "urls": []},
            "trackers": [f"http://t{i}.slow-q1.test/announce"],
            "web_seeds": [],
        }

    async def _run() -> None:
        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
            tasks = [
                asyncio.create_task(
                    asyncio.wait_for(
                        fetch_torrent_metadata(_dummy_body(i), engine=eng, bep9_timeout=5.0),
                        timeout=0.05,
                    )
                )
                for i in range(8)
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            assert all(isinstance(r, TimeoutError) for r in results)
            # Wait until all 8 worker threads have exited DNS (already 8 when Q1 awaits shielded acq_task!).
            for _ in range(100):
                if dns_done >= 8:
                    break
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.05)
            assert eng._temp_handles == {}
            assert eng._handles == {}

        # Also verify acquire_metadata_handle refuses registration if engine stops during DNS!
        eng2 = LibtorrentEngine(SessionConfig(allow_loopback_urls=True))
        eng2.start()
        t = asyncio.create_task(
            asyncio.to_thread(
                eng2.acquire_metadata_handle,
                f"magnet:?xt=urn:btih:{'a' * 40}&xt=urn:btmh:1220{'b' * 64}",
                tmp_path,
                trackers=["http://stop.slow-q1.test/a"],
            )
        )
        await asyncio.sleep(0.05)
        eng2.stop()
        with pytest.raises(RuntimeError, match="stopped"):
            await t
        assert eng2._handles == {} and eng2._temp_handles == {}

    asyncio.run(_run())


@pytest.mark.timeout(15)
def test_m1_followup_bep9_shielded_acq_exception_preserves_cancel_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M1 follow-up 1: exception from shielded acq_task during finally must not skip tmp cleanup or replace CancelledError."""
    import tempfile
    import time
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE

    created_dirs: list[Path] = []
    orig_td = tempfile.TemporaryDirectory

    class _TrackedTD(orig_td):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            created_dirs.append(Path(self.name))

    monkeypatch.setattr(tempfile, "TemporaryDirectory", _TrackedTD)

    class _FailingEngine:
        def acquire_metadata_handle(
            self, magnet_uri: str, save_path: Path | str, *, trackers: list[str] | None = None
        ):
            time.sleep(0.15)
            raise RuntimeError("engine stopped mid-acquire")

        def release_metadata_handle(self, key: str, token: str | None) -> None:
            pass

    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "f1-cancel",
        "revision": "a" * 40,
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
        "trackers": [],
        "web_seeds": [],
    }

    async def _run() -> None:
        task = asyncio.create_task(
            fetch_torrent_metadata(body, engine=_FailingEngine(), bep9_timeout=5.0)
        )  # type: ignore[arg-type]
        await asyncio.sleep(0.03)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(created_dirs) == 1
        assert not created_dirs[0].exists()

    asyncio.run(_run())
