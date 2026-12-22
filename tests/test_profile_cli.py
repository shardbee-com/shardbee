"""Commit 2 tests: `shardbee profile` CLI, merge/timestamp rules, fail-closed reads, and NIP-05 check."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any, Self

import aiohttp
import pytest
from aiohttp import web

from shardbee import cli as main_cli
from shardbee import nip05, profile
from shardbee.constants import DEFAULT_NOSTR_RELAYS, PRIMARY_NOSTR_RELAY
from shardbee.nostr.event import Event, sign_event, verify_event
from shardbee.nostr.keys import KeyPair, encode_nsec
from tests.fakes.relay import FakeRelay

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_key(path: Path, kp: KeyPair) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(encode_nsec(kp.seckey.hex()) + "\n", encoding="utf-8")
    return path


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_with_args(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    clock: Any = None,
    nip05_fetcher: Any = None,
) -> int:
    parser = profile.build_profile_parser()
    args = parser.parse_args(argv)
    kw: dict[str, Any] = {}
    if env is not None:
        kw["env"] = env
    if clock is not None:
        kw["clock"] = clock
    if nip05_fetcher is not None:
        kw["nip05_fetcher"] = nip05_fetcher
    return profile.run_profile(args, **kw)


class _OversizedFrameRelay:
    """Loopback WebSocket relay that triggers RelayPool truncation (> 256 KiB frame)."""

    def __init__(self) -> None:
        self._runner: web.AppRunner | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}"

    async def _handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type != aiohttp.WSMsgType.TEXT:
                continue
            frame = json.loads(msg.data)
            if isinstance(frame, list) and frame and frame[0] == "REQ":
                sub_id = str(frame[1])
                big = "x" * (profile.PROFILE_MAX_MSG_SIZE + 4096)
                await ws.send_str(json.dumps(["NOTICE", sub_id, big]))
                await ws.send_json(["EOSE", sub_id])
        return ws

    async def __aenter__(self) -> Self:
        app = web.Application()
        app.router.add_get("/", self._handle_ws)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        sockets = site._server.sockets  # type: ignore[union-attr]
        self.port = sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._runner is not None:
            await self._runner.cleanup()


def test_update_preserves_unknown_fields_and_tags_even_with_new(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    kp = KeyPair.generate()
    key_file = _write_key(tmp_path / "id.nsec", kp)
    nsec_str = encode_nsec(kp.seckey.hex())

    existing_content = json.dumps(
        {
            "name": "Old Name",
            "about": "Keep my bio",
            "lud16": "alice@lightning.example",
            "custom_nested": {"a": 1, "b": ["x"]},
        }
    )
    existing_tags = [["r", "https://example.org"], ["t", "ml"]]
    existing_ev = sign_event(kp, 0, existing_content, existing_tags, created_at=1_750_000_100)

    async def _run() -> list[Event]:
        async with FakeRelay() as r1, FakeRelay() as r2:
            r1.inject_event(existing_ev)
            # Same-timestamp and later-timestamp test: clock is behind existing_ev.created_at
            rc = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--new",
                        "--name",
                        "New Name",
                        "--website",
                        "https://example.org",
                        "--relay",
                        r1.url,
                        "--relay",
                        r2.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
                clock=lambda: 1_750_000_050.0,
            )
            assert rc == 0
            # Also verify updating at the EXACT same timestamp as the current profile increments created_at
            rc2 = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--picture",
                        "https://example.org/avatar.png",
                        "--relay",
                        r1.url,
                        "--relay",
                        r2.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
                clock=lambda: 1_750_000_101.0,
            )
            assert rc2 == 0
            return r1.all_events() + r2.all_events()

    events = asyncio.run(_run())
    captured = capsys.readouterr()
    assert nsec_str not in captured.out and nsec_str not in captured.err
    assert kp.seckey.hex() not in captured.out and kp.seckey.hex() not in captured.err
    assert profile.PRIMARY_RELAY_SKIP_MSG in captured.err

    # Two JSON outputs printed (first update + same-timestamp update)
    decoder = json.JSONDecoder()
    first_doc, idx = decoder.raw_decode(captured.out.lstrip())
    data, _ = decoder.raw_decode(
        captured.out.lstrip(),
        idx + len(captured.out.lstrip()[idx:]) - len(captured.out.lstrip()[idx:].lstrip()),
    )
    assert first_doc["profile"]["name"] == "New Name"
    assert data["npub"] == kp.npub
    assert data["complete"] is True
    assert data["dry_run"] is False
    assert data["current"]["name"] == "New Name"
    assert data["profile"] == {
        "name": "New Name",
        "about": "Keep my bio",
        "lud16": "alice@lightning.example",
        "custom_nested": {"a": 1, "b": ["x"]},
        "website": "https://example.org",
        "picture": "https://example.org/avatar.png",
    }
    assert data["event_id"]
    assert all(v["ok"] is True for v in data["relay_results"].values())

    # Both relays now hold the new winning event with created_at = 1_750_000_102 and preserved tags
    assert len(events) == 2
    for ev in events:
        assert verify_event(ev)
        assert ev.id == data["event_id"]
        assert ev.created_at == 1_750_000_102
        assert [list(t) for t in ev.tags] == existing_tags


def test_step4_table_and_partial_outage_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    kp = KeyPair.generate()
    key_file = _write_key(tmp_path / "id.nsec", kp)
    down_url = f"ws://127.0.0.1:{_unused_loopback_port()}"

    async def _run() -> None:
        async with FakeRelay() as r_live:
            # 1. All relays answered, no profile, without --new -> stop
            rc_no_new = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--name",
                        "First",
                        "--relay",
                        r_live.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
            )
            assert rc_no_new == 1
            err = capsys.readouterr().err
            assert "No profile found for this key" in err
            assert "--new" in err
            assert r_live.all_events() == []

            # 2. Partial outage: empty relay + down relay + --new -> MUST NOT publish
            rc_empty_down = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--new",
                        "--name",
                        "First",
                        "--relay",
                        r_live.url,
                        "--relay",
                        down_url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
            )
            assert rc_empty_down == 1
            err = capsys.readouterr().err
            assert down_url in err
            assert "nothing was published" in err
            assert r_live.all_events() == []

            # 3. All relays answered, no profile, WITH --new -> publishes
            rc_new = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--new",
                        "--name",
                        "First",
                        "--relay",
                        r_live.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
                clock=lambda: 1_750_000_200.0,
            )
            assert rc_new == 0
            out_new = json.loads(capsys.readouterr().out)
            assert out_new["current"] is None
            assert out_new["profile"] == {"name": "First"}
            assert len(r_live.all_events()) == 1

            # 4. Partial outage: older profile on live relay + another relay down -> MUST NOT publish
            rc_old_down = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--name",
                        "OverwriteAttempt",
                        "--relay",
                        r_live.url,
                        "--relay",
                        down_url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
            )
            assert rc_old_down == 1
            err = capsys.readouterr().err
            assert down_url in err
            assert json.loads(r_live.all_events()[0].content) == {"name": "First"}

            # 5. Incomplete --dry-run prints preview with complete=false and relay names, exits 1
            rc_dry_inc = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--dry-run",
                        "--about",
                        "Preview bio",
                        "--relay",
                        r_live.url,
                        "--relay",
                        down_url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
            )
            assert rc_dry_inc == 1
            c_dry = capsys.readouterr()
            preview = json.loads(c_dry.out)
            assert preview["complete"] is False
            assert preview["dry_run"] is True
            assert down_url in preview["failed_relays"]
            assert preview["profile"] == {"name": "First", "about": "Preview bio"}
            assert json.loads(r_live.all_events()[0].content) == {"name": "First"}

            # 6. Complete --dry-run exits 0 and publishes nothing
            rc_dry_ok = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--dry-run",
                        "--about",
                        "Preview bio",
                        "--relay",
                        r_live.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
            )
            assert rc_dry_ok == 0
            preview_ok = json.loads(capsys.readouterr().out)
            assert preview_ok["complete"] is True
            assert preview_ok["dry_run"] is True
            assert "event_id" not in preview_ok
            assert json.loads(r_live.all_events()[0].content) == {"name": "First"}

            # 7. Newest profile isn't a JSON object (including deeply nested RecursionError) -> stops
            for idx_bad, raw_bad in enumerate(("not valid json", "[" * 60_000)):
                bad_ev = sign_event(kp, 0, raw_bad, [], created_at=1_750_000_300 + idx_bad)
                r_live.inject_event(bad_ev)
                rc_bad_json = await profile._run_profile_async(
                    profile.build_profile_parser().parse_args(
                        [
                            "--key-file",
                            str(key_file),
                            "--name",
                            "Fix",
                            "--relay",
                            r_live.url,
                            "--allow-loopback",
                        ]
                    ),
                    env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
                )
                assert rc_bad_json == 1
                assert "can't be read as JSON" in capsys.readouterr().err
                assert r_live.all_events()[0].id == bad_ev.id

    asyncio.run(_run())


def test_truncated_read_does_not_publish(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    kp = KeyPair.generate()
    key_file = _write_key(tmp_path / "id.nsec", kp)

    async def _run() -> None:
        async with FakeRelay() as r_good, _OversizedFrameRelay() as r_trunc:
            rc = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--new",
                        "--name",
                        "TruncTest",
                        "--relay",
                        r_good.url,
                        "--relay",
                        r_trunc.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
            )
            assert rc == 1
            err = capsys.readouterr().err
            assert r_trunc.url in err
            assert "nothing was published" in err
            assert r_good.all_events() == []

    asyncio.run(_run())


def test_expect_mismatch_makes_no_connection_and_missing_key_not_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Missing key file is never created
    missing_dir = tmp_path / "nonexistent"
    missing_key = missing_dir / "identity.nsec"
    rc_miss = _run_with_args(
        [
            "--key-file",
            str(missing_key),
            "--name",
            "Alice",
            "--relay",
            "ws://127.0.0.1:9",
            "--allow-loopback",
        ],
        env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
    )
    assert rc_miss == 1
    assert f"No key found at {missing_key}." in capsys.readouterr().err
    assert not missing_key.exists()
    assert not missing_dir.exists()

    # 2. Wrong --expect exits 2 before ANY RelayPool or network call
    kp_actual = KeyPair.generate()
    kp_other = KeyPair.generate()
    key_file = _write_key(tmp_path / "actual.nsec", kp_actual)

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("network must not be touched on --expect mismatch")

    monkeypatch.setattr(profile, "RelayPool", _boom)
    monkeypatch.setattr(profile.nip05, "fetch_name", _boom)

    rc_exp = _run_with_args(
        [
            "--key-file",
            str(key_file),
            "--expect",
            kp_other.npub,
            "--name",
            "Alice",
            "--nip05",
            "_@example.org",
            "--relay",
            "ws://127.0.0.1:9",
            "--allow-loopback",
        ],
        env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
    )
    assert rc_exp == 2
    err = capsys.readouterr().err
    assert f"This key is {kp_actual.npub}, not the one you expected. Nothing was published." in err


def test_nip05_official_addresses_clear_nip05_and_error_handling(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    kp = KeyPair.generate()
    key_file = _write_key(tmp_path / "id.nsec", kp)

    async def _run() -> None:
        async with FakeRelay() as relay:
            # All three official ShardBee addresses pass with mocked HTTPS check
            for idx, addr in enumerate(
                ("_@shardbee.com", "crawler@shardbee.com", "curator@shardbee.com")
            ):
                want_name, want_dom = addr.split("@", 1)
                seen: list[tuple[str, str]] = []

                def _ok_fetch(
                    dom: str, name: str, sink: list[tuple[str, str]] = seen
                ) -> nip05.Nip05Result:
                    sink.append((dom, name))
                    return nip05.Nip05Result("found", kp.pubkey_hex, "ok")

                rc = await profile._run_profile_async(
                    profile.build_profile_parser().parse_args(
                        [
                            "--key-file",
                            str(key_file),
                            "--new",
                            "--nip05",
                            addr,
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ]
                    ),
                    env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
                    clock=lambda i=idx: float(1_750_001_000 + i),
                    nip05_fetcher=_ok_fetch,
                )
                assert rc == 0, addr
                assert seen == [(want_dom, want_name)]
                doc = json.loads(capsys.readouterr().out)
                assert doc["profile"]["nip05"] == addr
                assert doc["nip05_check"]["matched"] is True

            # Absent or mismatched key stops without publishing
            prev_id = relay.all_events()[0].id
            for res in (
                nip05.Nip05Result("absent", None, "HTTP 404"),
                nip05.Nip05Result("found", KeyPair.generate().pubkey_hex, "ok"),
            ):
                rc_bad = await profile._run_profile_async(
                    profile.build_profile_parser().parse_args(
                        [
                            "--key-file",
                            str(key_file),
                            "--nip05",
                            "_@example.org",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ]
                    ),
                    env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
                    nip05_fetcher=lambda _d, _n, r=res: r,
                )
                assert rc_bad == 1
                assert "example.org doesn't list this key yet" in capsys.readouterr().err
                assert relay.all_events()[0].id == prev_id

            # Transient lookup warns and continues
            rc_tr = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--nip05",
                        "_@example.org",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
                nip05_fetcher=lambda _d, _n: nip05.Nip05Result("transient", None, "timeout"),
            )
            assert rc_tr == 0
            cap_tr = capsys.readouterr()
            assert "Warning:" in cap_tr.err
            assert json.loads(cap_tr.out)["profile"]["nip05"] == "_@example.org"

            # --clear-nip05 removes nip05 cleanly
            rc_clr = await profile._run_profile_async(
                profile.build_profile_parser().parse_args(
                    [
                        "--key-file",
                        str(key_file),
                        "--clear-nip05",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ]
                ),
                env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"},
            )
            assert rc_clr == 0
            doc_clr = json.loads(capsys.readouterr().out)
            assert "nip05" not in doc_clr["profile"]
            assert "nip05" not in json.loads(relay.all_events()[0].content)

    asyncio.run(_run())


def test_home_before_and_after_profile_and_relay_filtering_and_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    kp = KeyPair.generate()
    home_dir = tmp_path / "custom-home"
    _write_key(home_dir / "config" / "identity.nsec", kp)

    # Check default relay resolution adds --relay and excludes PRIMARY_NOSTR_RELAY (with or without :443)
    resolved = profile._resolve_profile_relays(
        [PRIMARY_NOSTR_RELAY, f"{PRIMARY_NOSTR_RELAY}:443", "wss://relay.example.org"],
        allow_loopback=False,
        env={},
    )
    assert PRIMARY_NOSTR_RELAY not in resolved
    assert f"{PRIMARY_NOSTR_RELAY}:443" not in resolved
    for pub_r in DEFAULT_NOSTR_RELAYS:
        if pub_r != PRIMARY_NOSTR_RELAY:
            assert pub_r in resolved
    assert "wss://relay.example.org" in resolved

    # Verify --home works BEFORE and AFTER `profile` in main CLI parser
    p_main = main_cli.build_parser()
    a_before = p_main.parse_args(["--home", str(home_dir), "profile", "--name", "A"])
    assert a_before.home == str(home_dir)
    a_after = p_main.parse_args(["profile", "--home", str(home_dir), "--name", "A"])
    assert a_after.home == str(home_dir)

    async def _run() -> None:
        async with FakeRelay() as r_ok, FakeRelay(reject_kinds={0}) as r_rej:
            # 1. --home before `profile` via main CLI + primary relay skipped
            args_b = p_main.parse_args(
                [
                    "--home",
                    str(home_dir),
                    "profile",
                    "--dry-run",
                    "--new",
                    "--name",
                    "HomeBefore",
                    "--relay",
                    PRIMARY_NOSTR_RELAY,
                    "--relay",
                    r_ok.url,
                    "--allow-loopback",
                ]
            )
            rc_b = await profile._run_profile_async(args_b, env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"})
            assert rc_b == 0
            cap_b = capsys.readouterr()
            assert profile.PRIMARY_RELAY_SKIP_MSG in cap_b.err
            doc_b = json.loads(cap_b.out)
            assert doc_b["npub"] == kp.npub
            assert doc_b["relays"] == [r_ok.url]

            # 2. --home after `profile` via standalone parser
            args_a = profile.build_profile_parser().parse_args(
                [
                    "--home",
                    str(home_dir),
                    "--dry-run",
                    "--new",
                    "--name",
                    "HomeAfter",
                    "--relay",
                    r_ok.url,
                    "--allow-loopback",
                ]
            )
            rc_a = await profile._run_profile_async(args_a, env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"})
            assert rc_a == 0
            assert json.loads(capsys.readouterr().out)["npub"] == kp.npub

            # 3. No relay accepts -> exit code 1 with message
            args_rej = profile.build_profile_parser().parse_args(
                [
                    "--home",
                    str(home_dir),
                    "--new",
                    "--name",
                    "Rejected",
                    "--relay",
                    r_rej.url,
                    "--allow-loopback",
                ]
            )
            rc_rej = await profile._run_profile_async(
                args_rej, env={"SHARDBEE_NO_DEFAULT_RELAYS": "1"}
            )
            assert rc_rej == 1
            cap_rej = capsys.readouterr()
            assert "No relay accepted the profile." in cap_rej.err
            doc_rej = json.loads(cap_rej.out)
            assert doc_rej["relay_results"][r_rej.url]["ok"] is False

    asyncio.run(_run())


def test_python_m_shardbee_profile_runs_without_libtorrent(tmp_path: Path) -> None:
    # Block libtorrent via a sitecustomize/shim wrapper in a subprocess, plus test --home in python -m
    kp = KeyPair.generate()
    home_dir = tmp_path / "mod-home"
    _write_key(home_dir / "config" / "identity.nsec", kp)
    shim_dir = tmp_path / "shim"
    shim_dir.mkdir()
    (shim_dir / "libtorrent.py").write_text(
        "raise ImportError('libtorrent blocked for test')\n", encoding="utf-8"
    )
    env = {
        "HOME": str(tmp_path / "empty_home"),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": f"{shim_dir}{os.pathsep}{REPO_ROOT / 'src'}",
        "SHARDBEE_NO_DEFAULT_RELAYS": "1",
    }
    (tmp_path / "empty_home").mkdir()

    proc_help = subprocess.run(
        [sys.executable, "-m", "shardbee.profile", "--help"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc_help.returncode == 0, f"stdout={proc_help.stdout}\nstderr={proc_help.stderr}"
    assert "--nip05" in proc_help.stdout and "--home" in proc_help.stdout

    # Verify --home works via `python -m shardbee.profile` (fails cleanly on --expect mismatch, proving key loaded)
    other = KeyPair.generate()
    proc_home = subprocess.run(
        [
            sys.executable,
            "-m",
            "shardbee.profile",
            "--home",
            str(home_dir),
            "--expect",
            other.npub,
            "--name",
            "CheckHome",
            "--relay",
            "ws://127.0.0.1:9",
            "--allow-loopback",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc_home.returncode == 2
    assert kp.npub in proc_home.stderr


def test_profile_option_validation(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    key_file = _write_key(tmp_path / "id.nsec", kp)
    base = ["--key-file", str(key_file), "--relay", "ws://127.0.0.1:9", "--allow-loopback"]
    env = {"SHARDBEE_NO_DEFAULT_RELAYS": "1"}

    # No fields -> exit 2
    assert _run_with_args(base, env=env) == 2
    # Over-length --name / --about -> exit 2
    assert _run_with_args([*base, "--name", "a" * 65], env=env) == 2
    assert _run_with_args([*base, "--about", "a" * 501], env=env) == 2
    # Non-https --website / --picture -> exit 2
    assert _run_with_args([*base, "--website", "http://example.org"], env=env) == 2
    assert _run_with_args([*base, "--picture", "http://example.org/p.png"], env=env) == 2
    # Invalid --nip05 -> exit 2
    assert _run_with_args([*base, "--nip05", "not-an-address"], env=env) == 2
    # No relays with SHARDBEE_NO_DEFAULT_RELAYS=1 -> exit 2
    assert _run_with_args(["--key-file", str(key_file), "--name", "A"], env=env) == 2
    # Empty --key-file "" must be rejected rather than falling back to default key in --home
    home_with_key = tmp_path / "default-home"
    _write_key(home_with_key / "config" / "identity.nsec", kp)
    assert (
        _run_with_args(
            [
                "--home",
                str(home_with_key),
                "--key-file",
                "",
                "--name",
                "EmptyKey",
                "--relay",
                "ws://127.0.0.1:9",
                "--allow-loopback",
            ],
            env=env,
        )
        == 2
    )
    # --nip05 + --clear-nip05 mutually exclusive
    with pytest.raises(SystemExit) as exc_info:
        profile.build_profile_parser().parse_args(
            [*base, "--nip05", "_@example.org", "--clear-nip05"]
        )
    assert exc_info.value.code == 2
