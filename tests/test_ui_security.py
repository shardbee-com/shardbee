"""Security tests for Milestone 5 Local Daemon Web UI (D1-D3)."""

from __future__ import annotations

import asyncio
import json
import tomllib
from pathlib import Path

import aiohttp
import pytest
from aiohttp import test_utils

from shardbee import net
from shardbee.constants import ShardBeePaths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.proxy.server import HFProxyServer, ProxyConfig
from shardbee.seeding import SeedingConfig


def _paths(tmp_path: Path, name: str = "home") -> ShardBeePaths:
    base = tmp_path / name
    return ShardBeePaths(data_dir=base / "data", config_dir=base / "config")


def test_pyproject_packaging_and_zero_new_deps() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    deps = data["project"]["dependencies"]
    assert len(deps) == 3
    assert any(d.startswith("libtorrent") for d in deps)
    assert any(d.startswith("aiohttp") for d in deps)
    assert any(d.startswith("coincurve") for d in deps)
    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert pkg_data["shardbee.ui"] == ["static/*"]


def test_host_header_loopback_and_exact_port() -> None:
    assert net.host_header_is_loopback("127.0.0.1:7879", expected_port=7879)
    assert net.host_header_is_loopback("localhost:7879", expected_port=7879)
    assert net.host_header_is_loopback("LOCALHOST:7879", expected_port=7879)
    assert net.host_header_is_loopback("[::1]:7879", expected_port=7879)
    assert net.host_header_is_loopback("127.0.0.2:7879", expected_port=7879)
    assert net.host_header_is_loopback("127.0.0.1", expected_port=80)
    assert net.host_header_is_loopback("[::1]", expected_port=80)
    assert net.host_header_is_loopback("127.0.0.1:7879")

    bad_cases = [
        (None, 7879),
        ("", 7879),
        ("evil.example:7879", 7879),
        ("127.0.0.1:7878", 7879),
        ("127.0.0.1", 7879),
        ("localhost", 7879),
        ("[::1]", 7879),
        ("[::1]:7878", 7879),
        ("127.0.0.1:abc", 7879),
        ("[::1]:abc", 7879),
        ("127.0.0.1:07879", 7879),
        ("127.0.0.1:0", 0),
        ("127.0.0.1:65536", None),
        ("[::1]evil.com", None),
        ("[127.0.0.1]:7879", 7879),
        ("[localhost]:7879", 7879),
        ("::1", None),
        ("::1:7879", 7879),
        ("127.0.0.1:7879, 127.0.0.1:7879", 7879),
        (" 127.0.0.1:7879", 7879),
        ("127.0.0.1:7879 ", 7879),
        ("127.0.0.1:7879\r\nX-Inject: 1", 7879),
        ("user@127.0.0.1:7879", 7879),
        ("127.0.0.1:7879", 0),
    ]
    for raw, port in bad_cases:
        assert not net.host_header_is_loopback(raw, expected_port=port), (raw, port)

    assert net.host_headers_are_loopback(["127.0.0.1:7879"], expected_port=7879)
    assert not net.host_headers_are_loopback([], expected_port=7879)
    assert not net.host_headers_are_loopback(
        ["127.0.0.1:7879", "127.0.0.1:7879"], expected_port=7879
    )
    assert not net.host_headers_are_loopback(
        ["127.0.0.1:7879", "evil.example:7879"], expected_port=7879
    )


def test_format_host_port_and_ipv6_urls(tmp_path: Path) -> None:
    assert net.format_host_port("127.0.0.1", 7879) == "127.0.0.1:7879"
    assert net.format_host_port("localhost", 7879) == "localhost:7879"
    assert net.format_host_port("::1", 7879) == "[::1]:7879"
    assert net.format_host_port("[::1]", 7879) == "[::1]:7879"

    cfg = DaemonConfig(
        paths=_paths(tmp_path, "ipv6"),
        proxy_host="::1",
        proxy_port=0,
        control_host="::1",
        control_port=0,
        emit_notice=False,
    )
    assert cfg.ui_enabled is True
    d = Daemon(cfg)
    try:
        d.control_port = 7879
        assert d.control_url == "http://[::1]:7879"
        p = HFProxyServer(
            store=d.store,
            index=d.index,
            resolver=d.resolver,
            engine=None,  # type: ignore[arg-type]
            ensure_torrent=d.ensure_torrent,
            config=ProxyConfig(host="::1", port=0),
        )
        p.port = 7878
        assert p.base_url == "http://[::1]:7878"
    finally:
        d.store.close()


@pytest.mark.timeout(30)
def test_daemon_lock_records_ui_enabled_and_host_port_guard(tmp_path: Path) -> None:
    async def _run() -> None:
        paths = _paths(tmp_path, "lock")
        cfg = DaemonConfig(
            paths=paths,
            proxy_host="127.0.0.1",
            proxy_port=0,
            control_host="127.0.0.1",
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            allow_hf_fallback=False,
            emit_notice=False,
            seeding=SeedingConfig(seed_enabled=False),
            ui_enabled=False,
        )
        async with Daemon(cfg) as d:
            lock_data = json.loads(paths.lock_file.read_text(encoding="utf-8"))
            assert lock_data["ui_enabled"] is False
            assert lock_data["control_url"] == d.control_url

            # Mismatched Host port must be rejected with 403 even with valid Bearer token.
            wrong_port = d.control_port + 1 if d.control_port < 65535 else d.control_port - 1
            async with aiohttp.ClientSession() as sess:
                async with sess.get(
                    f"{d.control_url}/v1/status",
                    headers={
                        "Authorization": f"Bearer {d.control_token}",
                        "Host": f"127.0.0.1:{wrong_port}",
                    },
                ) as resp:
                    assert resp.status == 403
                async with sess.get(
                    f"{d.control_url}/v1/status",
                    headers={"Authorization": f"Bearer {d.control_token}"},
                ) as resp:
                    assert resp.status == 200

            # Duplicate Host header over raw socket must be rejected (400 or 403, never 200).
            reader, writer = await asyncio.open_connection("127.0.0.1", d.control_port)
            try:
                raw_req = (
                    f"GET /v1/status HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{d.control_port}\r\n"
                    f"Host: evil.example:{d.control_port}\r\n"
                    f"Authorization: Bearer {d.control_token}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(raw_req)
                await writer.drain()
                line = await reader.readline()
                assert b" 403 " in line or b" 400 " in line
            finally:
                writer.close()
                await writer.wait_closed()

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_control_app_sockname_fallback_when_control_port_zero(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = DaemonConfig(
            paths=_paths(tmp_path, "sockname"),
            proxy_host="127.0.0.1",
            proxy_port=0,
            control_host="127.0.0.1",
            control_port=0,
            emit_notice=False,
        )
        d = Daemon(cfg)
        d.control_token = "tok-test-sockname"
        assert d.control_port == 0
        try:
            async with test_utils.TestClient(
                test_utils.TestServer(d._build_control_app())
            ) as client:
                wrong_port = client.port + 1 if client.port < 65535 else client.port - 1
                resp_bad = await client.get(
                    "/v1/torrents",
                    headers={
                        "Authorization": f"Bearer {d.control_token}",
                        "Host": f"127.0.0.1:{wrong_port}",
                    },
                )
                assert resp_bad.status == 403
                resp_ok = await client.get(
                    "/v1/torrents",
                    headers={"Authorization": f"Bearer {d.control_token}"},
                )
                assert resp_ok.status == 200
        finally:
            d.store.close()

    asyncio.run(_run())


def test_ui_session_store_nonce_single_use_ttl_and_bounds() -> None:
    from shardbee.ui.server import (
        MAX_PENDING_NONCES,
        MAX_SESSIONS,
        NONCE_TTL_S,
        SESSION_IDLE_TTL_S,
        UISessionStore,
    )

    now = [1000.0]
    store = UISessionStore(clock=lambda: now[0])

    # Single-use nonce + stored hashed (raw nonce not present in internal state).
    n1, ttl = store.mint_nonce()
    assert ttl == int(NONCE_TTL_S)
    assert "." in n1
    nid1, sec1 = n1.split(".", 1)
    assert len(bytes.fromhex(sec1)) == 32  # 256-bit secret
    assert sec1 not in repr(store._nonces)

    # Wrong secret for nid1 MUST delete nid1 immediately so retry with real n1 fails!
    assert store.exchange_nonce(f"{nid1}.{'0' * 64}") is None
    assert store.exchange_nonce(n1) is None

    # Valid nonce succeeds once, replay fails.
    n2, _ = store.mint_nonce()
    tok = store.exchange_nonce(n2)
    assert tok is not None and len(bytes.fromhex(tok)) == 32
    assert store.exchange_nonce(n2) is None
    assert store.validate_session(tok) is True

    # Nonce 60 s TTL expiry.
    n_exp, _ = store.mint_nonce()
    now[0] += NONCE_TTL_S + 0.1
    assert store.exchange_nonce(n_exp) is None

    # Idle TTL (12 h) refreshed on activity; absolute TTL (24 h) caps even with activity.
    n3, _ = store.mint_nonce()
    tok3 = store.exchange_nonce(n3)
    assert tok3 is not None
    now[0] += SESSION_IDLE_TTL_S - 60.0
    assert store.validate_session(tok3) is True  # refreshes idle timer
    now[0] += SESSION_IDLE_TTL_S - 60.0
    assert store.validate_session(tok3) is True  # still under 24 h abs TTL
    now[0] += 300.0  # crosses 24 h abs TTL
    assert store.validate_session(tok3) is False

    # Idle expiry without activity.
    n4, _ = store.mint_nonce()
    tok4 = store.exchange_nonce(n4)
    assert tok4 is not None
    now[0] += SESSION_IDLE_TTL_S + 1.0
    assert store.validate_session(tok4) is False

    # Bounded max 16 pending nonces.
    nonces = [store.mint_nonce()[0] for _ in range(MAX_PENDING_NONCES + 4)]
    assert len(store._nonces) == MAX_PENDING_NONCES
    # Earliest evicted, latest still valid.
    assert store.exchange_nonce(nonces[0]) is None
    assert store.exchange_nonce(nonces[-1]) is not None

    # Bounded max 16 sessions + logout revocation.
    tokens = []
    for _ in range(MAX_SESSIONS + 3):
        nx, _ = store.mint_nonce()
        tx = store.exchange_nonce(nx)
        assert tx is not None
        tokens.append(tx)
    assert len(store._sessions) == MAX_SESSIONS
    assert store.validate_session(tokens[0]) is False
    assert store.validate_session(tokens[-1]) is True
    assert store.revoke_session(tokens[-1]) is True
    assert store.validate_session(tokens[-1]) is False


@pytest.mark.timeout(45)
def test_ui_security_headers_auth_isolation_cors_origin_and_secret_crawl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from shardbee.nostr.keys import KeyPair, encode_nsec
    from shardbee.ui.server import SESSION_HEADER, UI_CSP

    async def _run() -> None:
        paths = _paths(tmp_path, "sec")
        kp = KeyPair.generate()
        nsec = encode_nsec(kp.seckey.hex())
        paths.config_dir.mkdir(parents=True, exist_ok=True)
        paths.key_file.write_text(nsec + "\n", encoding="utf-8")
        fake_hf_tok = "hf_TestSecretToken1234567890"
        monkeypatch.setenv("HF_TOKEN", fake_hf_tok)

        cfg = DaemonConfig(
            paths=paths,
            proxy_host="127.0.0.1",
            proxy_port=0,
            control_host="127.0.0.1",
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
            hf_token=fake_hf_tok,
            seeding=SeedingConfig(seed_enabled=False),
            ui_enabled=True,
        )
        async with Daemon(cfg) as d:
            origin = d.control_url
            async with aiohttp.ClientSession() as sess:
                # 1. /v1/ui/bootstrap requires Bearer; rejects unauth & UI session.
                async with sess.post(f"{origin}/v1/ui/bootstrap") as r:
                    assert r.status == 401
                async with sess.post(
                    f"{origin}/v1/ui/bootstrap",
                    headers={"Authorization": f"Bearer {d.control_token}"},
                ) as r:
                    assert r.status == 200
                    assert r.headers.get("Cache-Control") == "no-store"
                    boot = await r.json()
                    assert boot["url"] == f"{origin}/ui/#n={boot['nonce']}"
                    assert d.control_token not in json.dumps(boot)

                # 2. Unauthenticated /ui/api/* -> 401; Bearer token MUST NOT authenticate /ui/api/*!
                async with sess.get(f"{origin}/ui/api/overview") as r:
                    assert r.status == 401
                    assert r.headers.get("Cache-Control") == "no-store"
                    assert r.headers.get("Content-Security-Policy") == UI_CSP
                    assert r.headers.get("X-Content-Type-Options") == "nosniff"
                    assert r.headers.get("X-Frame-Options") == "DENY"
                    assert r.headers.get("Referrer-Policy") == "no-referrer"
                    assert r.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
                    assert r.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
                    assert not any(k.lower().startswith("access-control-") for k in r.headers)
                async with sess.get(
                    f"{origin}/ui/api/overview",
                    headers={"Authorization": f"Bearer {d.control_token}"},
                ) as r:
                    assert r.status == 401

                # 3. POST /ui/api/session enforces Origin, Sec-Fetch-Site, Content-Type: application/json!
                # Missing Origin -> 403
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={"Content-Type": "application/json"},
                    data=json.dumps({"nonce": boot["nonce"]}),
                ) as r:
                    assert r.status == 403
                # Bad Origin -> 403
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={"Content-Type": "application/json", "Origin": "http://evil.example"},
                    data=json.dumps({"nonce": boot["nonce"]}),
                ) as r:
                    assert r.status == 403
                # Cross-site Sec-Fetch-Site -> 403
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={
                        "Content-Type": "application/json",
                        "Origin": origin,
                        "Sec-Fetch-Site": "cross-site",
                    },
                    data=json.dumps({"nonce": boot["nonce"]}),
                ) as r:
                    assert r.status == 403
                # Non-JSON Content-Type -> 415
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={
                        "Content-Type": "text/plain",
                        "Origin": origin,
                        "Sec-Fetch-Site": "same-origin",
                    },
                    data=json.dumps({"nonce": boot["nonce"]}),
                ) as r:
                    assert r.status == 415

                # Valid exchange succeeds, sets NO cookies, and consumes nonce single-use!
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={
                        "Content-Type": "application/json",
                        "Origin": origin,
                        "Sec-Fetch-Site": "same-origin",
                    },
                    data=json.dumps({"nonce": boot["nonce"]}),
                ) as r:
                    assert r.status == 200
                    assert "Set-Cookie" not in r.headers
                    assert r.headers.get("Cache-Control") == "no-store"
                    sdata = await r.json()
                    session_tok = sdata["token"]
                # Replay fails -> 401
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={"Content-Type": "application/json", "Origin": origin},
                    data=json.dumps({"nonce": boot["nonce"]}),
                ) as r:
                    assert r.status == 401

                # 4. UI session MUST NOT reach /v1/* endpoints!
                for method, path in (
                    ("GET", "/v1/status"),
                    ("POST", "/v1/shutdown"),
                    ("POST", "/v1/ui/bootstrap"),
                    ("POST", "/v1/bounties/enrol"),
                ):
                    async with sess.request(
                        method, f"{origin}{path}", headers={SESSION_HEADER: session_tok}
                    ) as r:
                        assert r.status == 401

                # 5. GET with bad Origin or cross-site Sec-Fetch-Site -> 403
                async with sess.get(
                    f"{origin}/ui/api/overview",
                    headers={SESSION_HEADER: session_tok, "Origin": "http://evil.example"},
                ) as r:
                    assert r.status == 403
                async with sess.get(
                    f"{origin}/ui/api/overview",
                    headers={SESSION_HEADER: session_tok, "Sec-Fetch-Site": "cross-site"},
                ) as r:
                    assert r.status == 403

                # 6. Static allowlist & traversal checks + security headers on HTML/CSS/JS.
                async with sess.get(f"{origin}/ui/") as r:
                    assert r.status == 200
                    assert r.headers.get("Content-Security-Policy") == UI_CSP
                    assert r.headers.get("X-Frame-Options") == "DENY"
                    body_html = await r.text()
                    assert "{{APP_NAME}}" not in body_html
                    assert "shardbee" in body_html.lower()
                for asset in ("tokens.css", "app.css", "app.js"):
                    async with sess.get(f"{origin}/ui/static/{asset}") as r:
                        assert r.status == 200
                        assert r.headers.get("Content-Security-Policy") == UI_CSP
                for bad_path in (
                    "/ui/static/index.html",
                    "/ui/static/../server.py",
                    "/ui/static/%2e%2e/server.py",
                    "/ui/static/nope.js",
                    "/ui/static/a/b.js",
                ):
                    async with sess.get(f"{origin}{bad_path}") as r:
                        assert r.status == 404
                        assert r.headers.get("X-Content-Type-Options") == "nosniff"

                # 7. Secret crawl across all read UI APIs.
                secrets_to_hide = [
                    nsec,
                    d.control_token,
                    fake_hf_tok,
                    d.shim._secret,
                    str(paths.torrents_dir),
                    str(paths.adopted_dir),
                ]
                for ep in (
                    "/ui/api/overview",
                    "/ui/api/torrents",
                    "/ui/api/models",
                    "/ui/api/bounties",
                    "/ui/api/adopt/default",
                ):
                    async with sess.get(
                        f"{origin}{ep}", headers={SESSION_HEADER: session_tok}
                    ) as r:
                        assert r.status == 200
                        assert r.headers.get("Cache-Control") == "no-store"
                        assert not any(k.lower().startswith("access-control-") for k in r.headers)
                        txt = await r.text()
                        for s in secrets_to_hide:
                            assert s not in txt, f"leaked secret on {ep}"

                # 8. Logout invalidates session.
                async with sess.delete(
                    f"{origin}/ui/api/session",
                    headers={SESSION_HEADER: session_tok, "Origin": origin},
                ) as r:
                    assert r.status == 200
                async with sess.get(
                    f"{origin}/ui/api/overview", headers={SESSION_HEADER: session_tok}
                ) as r:
                    assert r.status == 401

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_ui_disabled_returns_404_for_ui_and_bootstrap(tmp_path: Path) -> None:
    async def _run() -> None:
        paths = _paths(tmp_path, "disabled")
        cfg = DaemonConfig(
            paths=paths,
            proxy_host="127.0.0.1",
            proxy_port=0,
            control_host="127.0.0.1",
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            allow_hf_fallback=False,
            emit_notice=False,
            seeding=SeedingConfig(seed_enabled=False),
            ui_enabled=False,
        )
        async with Daemon(cfg) as d, aiohttp.ClientSession() as sess:
            async with sess.post(
                f"{d.control_url}/v1/ui/bootstrap",
                headers={"Authorization": f"Bearer {d.control_token}"},
            ) as r:
                assert r.status == 404
            async with sess.get(f"{d.control_url}/ui/") as r:
                assert r.status == 404
            async with sess.get(f"{d.control_url}/ui/api/overview") as r:
                assert r.status == 404

    asyncio.run(_run())


def test_static_frontend_assets_xss_no_cdn_no_manual_token_and_tokens_reuse() -> None:
    import importlib.resources
    import re
    import shutil
    import subprocess

    static_root = importlib.resources.files("shardbee.ui").joinpath("static")
    assets = {
        name: static_root.joinpath(name).read_text(encoding="utf-8")
        for name in ("index.html", "tokens.css", "app.css", "app.js")
    }

    # 1. Static security lint: zero innerHTML/outerHTML/eval/inline handlers/external URLs/manual control_token.
    forbidden_patterns = [
        r"\binnerHTML\b",
        r"\bouterHTML\b",
        r"\binsertAdjacentHTML\b",
        r"\bdocument\.write\b",
        r"\beval\s*\(",
        r"\bnew\s+Function\b",
        r"https?://",
        r"\bcontrol_token\b",
        r"payouts\s+approve",
    ]
    inline_handler_re = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
    for name, content in assets.items():
        for pat in forbidden_patterns:
            assert not re.search(pat, content, re.IGNORECASE), f"forbidden {pat!r} found in {name}"
        if name == "index.html":
            assert not inline_handler_re.search(content), f"inline event handler in {name}"
            assert "{{APP_NAME}}" in content
            assert "<dialog" in content

    # 2. Portable M6 design tokens in tokens.css (dark-first + light prefers-color-scheme).
    tokens = assets["tokens.css"]
    for tok in ("--sb-bg", "--sb-surface", "--sb-amber", "--sb-text", "--sb-font-mono"):
        assert tok in tokens, f"missing token {tok} in tokens.css"
    assert "prefers-color-scheme: light" in tokens

    # 3. app.js security & UX contracts: replaceState, sessionStorage, X-ShardBee-Session, visibilitychange, 5 views.
    js = assets["app.js"]
    for req_sym in (
        "replaceState",
        "sessionStorage",
        "X-ShardBee-Session",
        "/ui/api/session",
        "/ui/api/overview",
        "/ui/api/torrents",
        "/ui/api/adopt",
        "/ui/api/models",
        "/ui/api/bounties",
        "visibilitychange",
        "hashchange",
        "swarms-table",
        "models-table",
        "Upload cap: Unlimited",
        "offerDisplayStatus",
        "closeRemoveDialog",
        "skipped_unsafe",
        "HF_ENDPOINT",
        "HF_HUB_DOWNLOAD_TIMEOUT",
        "llama.cpp",
        "vLLM",
        "transformers",
        "textContent",
    ):
        assert req_sym in js, f"missing {req_sym!r} in app.js"
    assert "localStorage" not in js
    assert "document.cookie" not in js

    # 4. Verify JS syntax via node --check when available.
    if node := shutil.which("node"):
        js_path = Path(__file__).resolve().parents[1] / "src/shardbee/ui/static/app.js"
        res = subprocess.run(
            [node, "--check", str(js_path)], check=False, capture_output=True, text=True
        )
        assert res.returncode == 0, res.stderr


@pytest.mark.timeout(30)
def test_ipv6_loopback_end_to_end_ui_round_trip(tmp_path: Path) -> None:
    from shardbee.daemon import ControlClient
    from shardbee.ui.server import SESSION_HEADER

    async def _run() -> None:
        paths = _paths(tmp_path, "ipv6_rt")
        cfg = DaemonConfig(
            paths=paths,
            proxy_host="::1",
            proxy_port=0,
            control_host="::1",
            control_port=0,
            bt_listen_interfaces="[::1]:0",
            allow_hf_fallback=False,
            emit_notice=False,
            seeding=SeedingConfig(seed_enabled=False),
            ui_enabled=True,
        )
        async with Daemon(cfg) as d:
            assert d.control_url == f"http://[::1]:{d.control_port}"
            assert d.proxy_url == f"http://[::1]:{d.proxy.port}"

            cc = ControlClient.from_paths(paths)
            st, boot = await asyncio.to_thread(cc.call, "POST", "/v1/ui/bootstrap")
            assert st == 200
            assert boot["url"] == f"http://[::1]:{d.control_port}/ui/#n={boot['nonce']}"

            origin = d.control_url
            async with aiohttp.ClientSession() as sess:
                # Wrong port on IPv6 Host -> 403.
                wrong_port = d.control_port + 1 if d.control_port < 65535 else d.control_port - 1
                async with sess.get(
                    f"{origin}/ui/",
                    headers={"Host": f"[::1]:{wrong_port}"},
                ) as r:
                    assert r.status == 403

                # Exchange nonce over IPv6 with exact bracketed Origin.
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={"Content-Type": "application/json", "Origin": origin},
                    data=json.dumps({"nonce": boot["nonce"]}),
                ) as r:
                    assert r.status == 200
                    tok = (await r.json())["token"]

                # Wrong Origin on GET -> 403.
                async with sess.get(
                    f"{origin}/ui/api/overview",
                    headers={SESSION_HEADER: tok, "Origin": "http://127.0.0.1:7879"},
                ) as r:
                    assert r.status == 403

                async with sess.get(
                    f"{origin}/ui/api/overview",
                    headers={SESSION_HEADER: tok},
                ) as r:
                    assert r.status == 200
                    ov = await r.json()
                    assert ov["proxy_url"] == d.proxy_url

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_offline_stealth_invariants_unchanged_after_ui_use(tmp_path: Path) -> None:
    from shardbee.constants import OF_REUSE_DEFAULT
    from shardbee.engine import default_peer_fingerprint
    from shardbee.ui.server import SESSION_HEADER

    assert OF_REUSE_DEFAULT is False

    async def _run() -> None:
        paths = _paths(tmp_path, "stealth")
        cfg = DaemonConfig(
            paths=paths,
            proxy_host="127.0.0.1",
            proxy_port=0,
            control_host="127.0.0.1",
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            allow_hf_fallback=False,
            emit_notice=False,
            seeding=SeedingConfig(seed_enabled=False),
            ui_enabled=True,
        )
        async with Daemon(cfg) as d:
            expected_fp = default_peer_fingerprint()
            assert d.engine._session.get_settings()["peer_fingerprint"] == expected_fp  # type: ignore[union-attr]
            origin = d.control_url
            async with aiohttp.ClientSession() as sess:
                async with sess.post(
                    f"{origin}/v1/ui/bootstrap",
                    headers={"Authorization": f"Bearer {d.control_token}"},
                ) as r:
                    nonce = (await r.json())["nonce"]
                async with sess.post(
                    f"{origin}/ui/api/session",
                    headers={"Content-Type": "application/json", "Origin": origin},
                    data=json.dumps({"nonce": nonce}),
                ) as r:
                    tok = (await r.json())["token"]
                for ep in (
                    "/ui/api/overview",
                    "/ui/api/torrents",
                    "/ui/api/models",
                    "/ui/api/bounties",
                ):
                    async with sess.get(f"{origin}{ep}", headers={SESSION_HEADER: tok}) as r:
                        assert r.status == 200
            assert d.engine._session.get_settings()["peer_fingerprint"] == expected_fp  # type: ignore[union-attr]

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_hf_proxy_allows_remapped_loopback_port_and_rejects_duplicate_host(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = DaemonConfig(
            paths=_paths(tmp_path, "proxy_port"),
            proxy_host="127.0.0.1",
            proxy_port=0,
            control_host="127.0.0.1",
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            allow_hf_fallback=False,
            emit_notice=False,
            seeding=SeedingConfig(seed_enabled=False),
        )
        async with Daemon(cfg) as d, aiohttp.ClientSession() as sess:
            remap_port = d.proxy.port + 1 if d.proxy.port < 65535 else d.proxy.port - 1
            async with sess.get(
                f"{d.proxy_url}/api/models/org/nonexistent",
                headers={"Host": f"127.0.0.1:{d.proxy.port}"},
            ) as r:
                assert r.status == 404  # Exact loopback listener port passes Host guard!
            async with sess.get(
                f"{d.proxy_url}/api/models/org/nonexistent",
                headers={"Host": f"127.0.0.1:{remap_port}"},
            ) as r:
                assert r.status == 403  # PR7 (#36): mismatched port rejected!
            async with sess.get(
                f"{d.proxy_url}/api/models/org/nonexistent",
                headers={"Host": f"evil.example:{remap_port}"},
            ) as r:
                assert r.status == 403

            reader, writer = await asyncio.open_connection("127.0.0.1", d.proxy.port)
            try:
                raw_req = (
                    f"GET /api/models/org/nonexistent HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{d.proxy.port}\r\n"
                    f"Host: 127.0.0.1:{remap_port}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(raw_req)
                await writer.drain()
                line = await reader.readline()
                assert b" 403 " in line or b" 400 " in line
            finally:
                writer.close()
                await writer.wait_closed()

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_ui_api_redacted_json_500_and_bodyless_delete_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from shardbee.ui.server import SESSION_HEADER, UI_CSP

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=_paths(tmp_path, "api_500_del"),
            proxy_host="127.0.0.1",
            proxy_port=0,
            control_host="127.0.0.1",
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            allow_hf_fallback=False,
            emit_notice=False,
            seeding=SeedingConfig(seed_enabled=False),
            ui_enabled=True,
        )
        async with Daemon(cfg) as d, aiohttp.ClientSession() as sess:
            origin = d.control_url
            async with sess.post(
                f"{origin}/v1/ui/bootstrap",
                headers={"Authorization": f"Bearer {d.control_token}"},
            ) as r:
                nonce = (await r.json())["nonce"]
            async with sess.post(
                f"{origin}/ui/api/session",
                headers={"Content-Type": "application/json", "Origin": origin},
                data=json.dumps({"nonce": nonce}),
            ) as r:
                tok = (await r.json())["token"]

            hdrs_del = {
                SESSION_HEADER: tok,
                "Origin": origin,
                "Content-Type": "application/json",
            }
            big_body = json.dumps({"pad": "x" * 20000})
            btmh_zero = "0" * 64

            # Bodyless DELETE endpoints reject oversized (413) and non-empty (400) bodies without mutating state!
            for url in (f"{origin}/ui/api/session", f"{origin}/ui/api/torrents/{btmh_zero}/pin"):
                async with sess.delete(url, headers=hdrs_del, data=big_body) as r:
                    assert r.status == 413
                async with sess.delete(url, headers=hdrs_del, data='{"extra":1}') as r:
                    assert r.status == 400

            # Session must still be active after rejected logout attempts.
            async with sess.get(f"{origin}/ui/api/overview", headers={SESSION_HEADER: tok}) as r:
                assert r.status == 200

            # Unexpected internal exception returns redacted JSON 500 with full security headers & no-store.
            def _boom(_q: str = "", *, limit: int = 100) -> list[object]:
                raise RuntimeError(f'boom {d.control_token} api_key="secret_leak_999"')

            monkeypatch.setattr(d, "_models_search", _boom)
            async with sess.get(f"{origin}/ui/api/models", headers={SESSION_HEADER: tok}) as r:
                assert r.status == 500
                assert r.headers.get("Content-Security-Policy") == UI_CSP
                assert r.headers.get("X-Content-Type-Options") == "nosniff"
                assert r.headers.get("Cache-Control") == "no-store"
                assert not any(k.lower().startswith("access-control-") for k in r.headers)
                err_data = await r.json()
                assert "internal server error" in err_data["error"]
                assert d.control_token not in err_data["error"]
                assert "secret_leak_999" not in err_data["error"]

    asyncio.run(_run())
