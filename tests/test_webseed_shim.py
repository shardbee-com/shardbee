"""Step 8 tests: loopback BEP 19 webseed shim, redirect cache, expiry 403 refresh, host-scoped HF_TOKEN, SSRF, zero-peer download."""

from __future__ import annotations

import asyncio
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from shardbee.constants import PROFILE_PF_HYBRID
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.torrent.profile import build_profile_torrent
from shardbee.webseed_shim import WebSeedShim
from tests.fakes.hf import FakeHF


def _fetch(
    url: str, *, range_hdr: str | None = None, host_hdr: str | None = None
) -> tuple[int, bytes]:
    hdrs = {}
    if range_hdr:
        hdrs["Range"] = range_hdr
    if host_hdr:
        hdrs["Host"] = host_hdr
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


@pytest.mark.timeout(30)
def test_zero_peer_webseed_download_via_shim_and_token_scoping(tmp_path: Path) -> None:
    org, model = "acme", "tiny-model"
    repo = f"{org}/{model}"
    commit = "c" * 40
    weights = bytes((i * 19 + 3) % 256 for i in range(95_000))  # 3 pieces at plen=32768
    cfg = b'{"model_type":"tiny","vocab_size":128}\n'
    sub_doc = b"# Subdir README\n" * 200

    src_dir = tmp_path / "src"
    (src_dir / "docs").mkdir(parents=True)
    (src_dir / "model.safetensors").write_bytes(weights)
    (src_dir / "config.json").write_bytes(cfg)
    (src_dir / "docs/README.md").write_bytes(sub_doc)

    # Build a pf-hybrid-1 torrent (info.name == "tiny-model") with NO trackers and NO peers!
    built = build_profile_torrent(PROFILE_PF_HYBRID, src_dir, [], repo=repo, plen=32768)

    dl_dir = tmp_path / "dl"
    dl_dir.mkdir()

    async def _run() -> None:
        with FakeHF(redirect_code=307, token_ttl=60.0) as fake_hf:
            fake_hf.add_file(repo, commit, "model.safetensors", weights)
            fake_hf.add_file(repo, commit, "config.json", cfg)
            fake_hf.add_file(repo, commit, "docs/README.md", sub_doc)

            with WebSeedShim(
                hf_base=fake_hf.base_url,
                hf_token="hf_secret_token_123",
                allow_loopback=True,
            ) as shim:
                ws_url = shim.seed_url(org, model, commit)

                # Zero-peer libtorrent download completes solely via BEP 19 webseed shim!
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as engine:
                    key = engine.add_torrent(built.raw, dl_dir, url_seeds=[ws_url])
                    await engine.wait_complete(key, timeout=25.0)
                    assert engine.status(key).is_seeding
                    assert (dl_dir / model / "model.safetensors").read_bytes() == weights
                    assert (dl_dir / model / "config.json").read_bytes() == cfg
                    assert (dl_dir / model / "docs/README.md").read_bytes() == sub_doc

                # Verify HF_TOKEN was sent to HF origin AND NEVER leaked to the CDN!
                assert len(fake_hf.hf_requests) >= 3
                assert len(fake_hf.cdn_requests) >= 3
                assert all(
                    r["headers"].get("authorization") == "Bearer hf_secret_token_123"
                    for r in fake_hf.hf_requests
                )
                assert all("authorization" not in r["headers"] for r in fake_hf.cdn_requests)

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_redirect_cache_expiry_403_refresh_and_ssrf_blocking() -> None:
    org, model = "org", "m"
    repo = f"{org}/{model}"
    commit = "d" * 40
    payload = bytes(range(256)) * 40  # 10,240 bytes

    with FakeHF(redirect_code=302, token_ttl=60.0) as fake_hf:
        fake_hf.add_file(repo, commit, "weights.safetensors", payload)
        fake_hf.set_redirect_override(
            repo, commit, "ssrf.json", "http://169.254.169.254/latest/meta-data/"
        )

        with WebSeedShim(hf_base=fake_hf.base_url, hf_token="tok_xyz", allow_loopback=True) as shim:
            base = shim.seed_url(org, model, commit)

            # 1st Range request -> cache miss (1 HF resolve + 1 CDN fetch)
            code1, b1 = _fetch(f"{base}{model}/weights.safetensors", range_hdr="bytes=0-1023")
            assert code1 == 206 and b1 == payload[:1024]
            assert len(fake_hf.hf_requests) == 1
            assert shim.cache_misses == 1 and shim.cache_hits == 0

            # 2nd Range request -> cache HIT (still only 1 HF resolve!)
            code2, b2 = _fetch(f"{base}{model}/weights.safetensors", range_hdr="bytes=1024-2047")
            assert code2 == 206 and b2 == payload[1024:2048]
            assert len(fake_hf.hf_requests) == 1
            assert shim.cache_hits == 1

            # Expire signed CDN tokens -> CDN returns 403 -> shim transparently refreshes from HF!
            fake_hf.expire_all_tokens()
            code3, b3 = _fetch(f"{base}{model}/weights.safetensors", range_hdr="bytes=2048-3071")
            assert code3 == 206 and b3 == payload[2048:3072]
            assert len(fake_hf.hf_requests) == 2
            assert shim.expiry_refreshes == 1

            # SSRF redirect to cloud metadata IP is BLOCKED (returns 502, never leaks token)
            code_ssrf, _ = _fetch(f"{base}{model}/ssrf.json")
            assert code_ssrf == 502

            # Path traversal / .pad / blocked ext / foreign Host / .. in org rejected (F5 + F13)!
            assert _fetch(f"{base}{model}/.pad/1-4096")[0] == 403
            assert _fetch(f"{base}{model}/evil.bin")[0] == 403
            assert (
                _fetch(f"{base}{model}/weights.safetensors", host_hdr="evil.example:80")[0] == 403
            )
            assert (
                _fetch(
                    f"http://127.0.0.1:{shim.port}/ws/%2e%2e/{model}/{commit}/{model}/weights.safetensors"
                )[0]
                == 400
            )
            assert all("authorization" not in r["headers"] for r in fake_hf.cdn_requests)

            # P4: open-ended (bytes=N-) and suffix (bytes=-N) HTTP ranges validate Content-Range and return 206!
            c_open, b_open = _fetch(f"{base}{model}/weights.safetensors", range_hdr="bytes=10000-")
            assert c_open == 206 and b_open == payload[10000:]
            c_suf, b_suf = _fetch(f"{base}{model}/weights.safetensors", range_hdr="bytes=-128")
            assert c_suf == 206 and b_suf == payload[-128:]

            # P2: HF web seed attached for identity-mapped pf (and bridged own), omitted for renamed pf and native.
            id_pf = {
                "hf_origin": {"repo": repo, "commit": commit},
                "torrents": [
                    {"role": "pf", "file_map": {"weights.safetensors": "weights.safetensors"}}
                ],
            }
            ren_pf = {
                "hf_origin": {"repo": repo, "commit": commit},
                "torrents": [{"role": "pf", "file_map": {"config.json": "config-v1.json"}}],
            }
            assert shim.seed_url_for_manifest(id_pf) == base
            assert shim.seed_url_for_manifest(ren_pf) is None
            assert (
                shim.seed_url_for_manifest({"torrents": [{"role": "own", "file_map": {}}]}) is None
            )

            # Q4: HTTP Expires header fallback honored after max-age (not silently replaced by default_ttl).
            from email.utils import formatdate
            from shardbee.webseed_shim import _extract_expiry

            now = 1_700_000_000.0
            exp_hdr = formatdate(now + 42.0, usegmt=True)
            assert (
                _extract_expiry("https://cdn.example/f", {"expires": exp_hdr}, 300.0, now)
                == now + 41.0
            )
            assert (
                _extract_expiry(
                    "https://cdn.example/f",
                    {"cache-control": "max-age=20", "expires": exp_hdr},
                    300.0,
                    now,
                )
                == now + 18.0
            )

            # F13: cached CDN network error evicts cache and retries once via HF origin (or returns 502)
            with shim._lock:
                for v in shim._cache.values():
                    v.url = "http://127.0.0.1:9/dead-cdn"
            code4, b4 = _fetch(f"{base}{model}/weights.safetensors", range_hdr="bytes=0-127")
            assert code4 == 206 and b4 == payload[:128]
            assert len(fake_hf.hf_requests) == 4
            assert shim.expiry_refreshes == 2


@pytest.mark.timeout(15)
def test_net_multi_ip_fallback_no_redirect_body_read_and_shim_integrity() -> None:
    """G1 + G15: multi-IP fallback [::1, 127.0.0.1], unread redirect body, single resolve/hop, 206 Content-Range & mid-body abort."""
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from shardbee.net import read_http_safe

    sent_redir_bytes = 0

    class _H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:
            return

        def do_GET(self) -> None:
            nonlocal sent_redir_bytes
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "/ok")
                self.send_header("Content-Length", str(50 * 1024 * 1024))
                self.end_headers()
                chunk = b"X" * 65536
                try:
                    for _ in range(200):
                        self.wfile.write(chunk)
                        sent_redir_bytes += len(chunk)
                except OSError:
                    pass
            elif self.path == "/ok":
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"OK")
            elif self.path.endswith("/bad206.json"):
                self.send_response(206)
                self.send_header("Content-Range", "bytes 50-59/100")
                self.send_header("Content-Length", "10")
                self.end_headers()
                self.wfile.write(b"0123456789")
            elif self.path.endswith("/broken.json"):
                # Valid 200 chunked headers, 70 KiB chunk (>64 KiB read size), then corrupt chunk size -> HTTPException mid-body!
                self.wfile.write(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n11000\r\n"
                    + b"H" * 0x11000
                    + b"\r\nZZZZ\r\n"
                )
                self.wfile.flush()
                self.close_connection = True
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    class _S(ThreadingHTTPServer):
        daemon_threads = allow_reuse_address = True

    srv = _S(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # G1: resolver returns [::1, 127.0.0.1] on IPv4-only server -> falls back to 127.0.0.1, doesn't read 50 MiB redir body, resolves once/hop.
        resolve_calls = 0

        def _res(h: str, p: int) -> list[str]:
            nonlocal resolve_calls
            resolve_calls += 1
            return ["::1", "127.0.0.1"]

        body = read_http_safe(f"http://dual.test:{port}/redir", allow_loopback=True, resolver=_res)
        assert body == b"OK"
        assert resolve_calls == 2
        assert sent_redir_bytes < 5 * 1024 * 1024

        # G15 + P4: upstream 206 with mismatched Content-Range -> 502 (closed, open-ended, suffix); mid-body abort -> 1 response!
        commit = "c" * 40
        with WebSeedShim(hf_base=f"http://127.0.0.1:{port}", allow_loopback=True) as shim:
            base = shim.seed_url("org", "m", commit)
            for rng in ("bytes=0-9", "bytes=50-", "bytes=-10"):
                assert _fetch(f"{base}m/bad206.json", range_hdr=rng)[0] == 502

            # Test both cached-CDN path and origin path: mid-body upstream HTTPException must NOT retry or emit a second HTTP response!
            from shardbee.webseed_shim import _CachedRedirect
            import time as _time

            with shim._lock:
                shim._cache[("org", "m", commit, "broken.json")] = _CachedRedirect(
                    f"http://127.0.0.1:{port}/broken.json", _time.time() + 60.0
                )
            for _ in range(2):  # 1st hits cached-CDN path; 2nd hits origin path (or cache again)
                raw_resp = bytearray()
                with socket.create_connection(("127.0.0.1", shim.port), timeout=5.0) as s:
                    s.sendall(
                        (
                            f"GET /ws/org/m/{commit}/m/broken.json HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{shim.port}\r\nConnection: close\r\n\r\n"
                        ).encode()
                    )
                    while chunk := s.recv(4096):
                        raw_resp.extend(chunk)
                assert raw_resp.startswith(b"HTTP/1.1 200")
                assert b"HHHH" in raw_resp
                assert raw_resp.count(b"HTTP/1.") == 1  # NO second response written after headers!
                with shim._lock:
                    shim._cache.clear()
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)


@pytest.mark.timeout(20)
def test_m1_followup_manifest_add_path_seeds_and_priorities_reaching_engine(tmp_path: Path) -> None:
    """M1 follow-up 3: verify exact url_seeds and priority-0 exclusion reaching LibtorrentEngine via add_manifest_torrent."""
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
    from shardbee.engine import add_manifest_torrent
    from shardbee.manifest import build_native_release, make_torrent_file_entry
    from shardbee.nostr import KeyPair

    commit = "e" * 40
    kp = KeyPair.generate()

    # 1. Native model: no HF shim seed, only manifest's own web_seeds.
    nat_dir = tmp_path / "nat"
    nat_dir.mkdir()
    (nat_dir / "config.json").write_bytes(b'{"native":true}')
    _, nat_body, nat_built = build_native_release(
        kp,
        nat_dir,
        repo="native-1",
        license_spdx="MIT",
        web_seeds=["http://127.0.0.1:9999/native/"],
        plen=32768,
    )

    # 2. Bridged own model: gets HF shim seed.
    own_dir = tmp_path / "own"
    own_dir.mkdir()
    (own_dir / "config.json").write_bytes(b'{"own":true}')
    own_built = build_profile_torrent(PROFILE_PF_HYBRID, own_dir, [], repo="org/own-m", plen=32768)
    own_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/own-m",
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": own_built.file_sizes["config.json"],
                "sha256": own_built.file_hashes["config.json"],
                "pieces_root": own_built.file_roots["config.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": own_built.btih,
                "btmh": own_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {"config.json": "config.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(own_built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/own-m", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }

    # 3. Identity-mapped pf torrent (with an unsafe .bin file AND a foreign PF url-list): gets ONLY HF shim seed + priority 0 on .bin.
    pf_id_dir = tmp_path / "pf_id"
    pf_id_dir.mkdir()
    (pf_id_dir / "config.json").write_bytes(b'{"pf_id":true}')
    (pf_id_dir / "pytorch_model.bin").write_bytes(b"unsafe-pickle-bytes")
    pf_id_built = build_profile_torrent(
        PROFILE_PF_HYBRID,
        pf_id_dir,
        [],
        repo="org/pf-id",
        plen=32768,
        web_seeds=["http://127.0.0.1:9999/pirateface/ws/"],
    )
    pf_id_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/pf-id",
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": pf_id_built.file_sizes["config.json"],
                "sha256": pf_id_built.file_hashes["config.json"],
                "pieces_root": pf_id_built.file_roots["config.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": pf_id_built.btih,
                "btmh": pf_id_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"config.json": "config.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(pf_id_built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/pf-id", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }

    # 4. Renamed pf torrent: NEVER gets an HF shim seed or untrusted url-list!
    pf_ren_dir = tmp_path / "pf_ren"
    pf_ren_dir.mkdir()
    (pf_ren_dir / "config-v1.json").write_bytes(b'{"pf_ren":true}')
    pf_ren_built = build_profile_torrent(
        PROFILE_PF_HYBRID,
        pf_ren_dir,
        [],
        repo="org/pf-ren",
        plen=32768,
        web_seeds=["http://127.0.0.1:9999/pirateface/ws/"],
    )
    pf_ren_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/pf-ren",
        "revision": commit,
        "files": [
            {
                "path": "config.json",
                "size": pf_ren_built.file_sizes["config-v1.json"],
                "sha256": pf_ren_built.file_hashes["config-v1.json"],
                "pieces_root": pf_ren_built.file_roots["config-v1.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": pf_ren_built.btih,
                "btmh": pf_ren_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"config.json": "config-v1.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(pf_ren_built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/pf-ren", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }

    with WebSeedShim(hf_base="http://127.0.0.1:9", allow_loopback=True) as shim:
        with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as eng:
            k_nat = add_manifest_torrent(eng, nat_body, nat_built.raw, tmp_path / "dl1", shim=shim)
            k_own = add_manifest_torrent(eng, own_body, own_built.raw, tmp_path / "dl2", shim=shim)
            k_id = add_manifest_torrent(
                eng, pf_id_body, pf_id_built.raw, tmp_path / "dl3", shim=shim
            )
            k_ren = add_manifest_torrent(
                eng, pf_ren_body, pf_ren_built.raw, tmp_path / "dl4", shim=shim
            )

            assert eng.get_url_seeds(k_nat) == ["http://127.0.0.1:9999/native/"]
            assert eng.get_url_seeds(k_own) == [shim.seed_url("org", "own-m", commit)]
            assert eng.get_url_seeds(k_id) == [shim.seed_url("org", "pf-id", commit)]
            assert eng.get_url_seeds(k_ren) == []

            # Verify unsafe pytorch_model.bin got priority 0 on pf_id!
            from shardbee.torrent.profile import parse_torrent

            pf_meta = parse_torrent(pf_id_built.raw)
            prios = eng.get_file_priorities(k_id)
            by_path = {f.path: prios[i] for i, f in enumerate(pf_meta.files) if not f.is_pad}
            assert by_path == {"config.json": 4, "pytorch_model.bin": 0}


@pytest.mark.timeout(30)
def test_zero_peer_shim_download_openface_at_name_and_meta_name_gate(tmp_path: Path) -> None:
    """M4 step 4: zero-peer shim download works with '@' in info.name and gates torrent name."""
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_OF_CANONICAL
    from shardbee.engine import add_manifest_torrent
    from shardbee.manifest import make_torrent_file_entry
    from shardbee.torrent.of_canonical import build_of_torrent

    org, model = "acme", "tiny-of"
    repo = f"{org}/{model}"
    commit = "0123456789abcdef0123456789abcdef01234567"
    weights = bytes((i * 17 + 5) % 256 for i in range(80_000))
    cfg = b'{"model_type":"tiny","of":true}\n'
    unsafe = b"\x80\x04\x95" + b"PICKLE" * 500

    src_dir = tmp_path / "of_src"
    src_dir.mkdir()
    (src_dir / "config.json").write_bytes(cfg)
    (src_dir / "model.safetensors").write_bytes(weights)
    (src_dir / "pytorch_model.bin").write_bytes(unsafe)

    built = build_of_torrent(
        src_dir,
        [],
        repo=repo,
        revision=commit,
        plen=32768,
        web_seeds=["https://openface.co/ws/model/acme/tiny-of/"],
    )
    assert built.name == "acme--tiny-of@0123456789ab"
    assert "@" in built.name

    safe_paths = ("config.json", "model.safetensors")
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
        "files": [
            {
                "path": p,
                "size": built.file_sizes[p],
                "sha256": built.file_hashes[p],
                "pieces_root": built.file_roots[p],
                "role": "weights" if p.endswith(".safetensors") else "config",
            }
            for p in safe_paths
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_OF_CANONICAL,
                "role": "of",
                "file_map": {p: p for p in safe_paths},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }

    dl_dir = tmp_path / "dl"
    dl_dir.mkdir()

    async def _run() -> None:
        with FakeHF(redirect_code=307, token_ttl=60.0) as fake_hf:
            fake_hf.add_file(repo, commit, "config.json", cfg)
            fake_hf.add_file(repo, commit, "model.safetensors", weights)
            fake_hf.add_file(repo, commit, "pytorch_model.bin", unsafe)

            with WebSeedShim(
                hf_base=fake_hf.base_url,
                allow_loopback=True,
                restrict_registered=True,
            ) as shim:
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=True)) as engine:
                    key = add_manifest_torrent(engine, body, built.raw, dl_dir, shim=shim)
                    ws_url = shim.seed_url(org, model, commit)
                    assert engine.get_url_seeds(key) == [ws_url]
                    await engine.wait_complete(key, timeout=25.0)
                    st = engine.status(key)
                    assert st.is_finished and st.total_done == st.total_wanted == len(cfg) + len(
                        weights
                    )
                    assert (dl_dir / built.name / "config.json").read_bytes() == cfg
                    assert (dl_dir / built.name / "model.safetensors").read_bytes() == weights
                    assert not (dl_dir / built.name / "pytorch_model.bin").exists()

                # Direct shim check: registered @-name (literal and %40) succeeds; wrong torrent name is 403!
                assert _fetch(f"{ws_url}{built.name}/config.json")[0] == 200
                enc_name = built.name.replace("@", "%40")
                assert _fetch(f"{ws_url}{enc_name}/config.json")[0] == 200
                assert _fetch(f"{ws_url}wrong-name/config.json")[0] == 403
                assert _fetch(f"{ws_url}{built.name}/pytorch_model.bin")[0] == 403
                assert all(
                    "pytorch_model.bin" not in r["path"]
                    for r in fake_hf.hf_requests + fake_hf.cdn_requests
                )

    asyncio.run(_run())
