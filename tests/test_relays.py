"""M8 Step 1 tests: default relay pool, precedence resolver, relays CLI, strict ACK, doctor warn, publish ACKs."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from aiohttp import web

from shardbee.catalog.cli import build_catalog_parser, config_from_args
from shardbee.catalog.indexer import CatalogConfig
from shardbee.cli import _sync_bounty, build_parser
from shardbee.cli import main as cli_main
from shardbee.constants import (
    DEFAULT_NOSTR_RELAYS,
    KIND_BOUNTY_SETTLEMENT,
    PRIMARY_NOSTR_RELAY,
    get_paths,
)
from shardbee.doctor import run_doctor
from shardbee.nostr.event import sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.relays import (
    ENV_NO_DEFAULT_RELAYS,
    ENV_RELAYS,
    MAX_RELAYS,
    load_relays_config,
    resolve_relays,
    save_relays_config,
    validate_relay_url,
    validate_relay_urls,
)
from shardbee.store import Store
from tests.fakes.relay import FakeRelay


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_mini_model(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text('{"model_type":"bert"}\n', encoding="utf-8")
    raw = b"\x00" * 64
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(raw)], "data_offsets": [0, len(raw)]}}
    ).encode()
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + raw)
    return root


def test_relay_url_validation_and_limits() -> None:
    assert validate_relay_url(PRIMARY_NOSTR_RELAY) == PRIMARY_NOSTR_RELAY
    assert validate_relay_urls([PRIMARY_NOSTR_RELAY, PRIMARY_NOSTR_RELAY]) == (PRIMARY_NOSTR_RELAY,)
    assert validate_relay_url("ws://127.0.0.1:7777", allow_loopback=True) == "ws://127.0.0.1:7777"
    assert validate_relay_url("ws://[::1]:7777", allow_loopback=True) == "ws://[::1]:7777"

    for bad, lb in (
        ("wss://relay.example#frag", False),
        ("wss://relay.example#", False),
        ("wss://user:pass@relay.example", False),
        ("wss://openface.co/ws", False),
        ("wss://sub.openface.co", False),
        ("ws://127.0.0.1:7777", False),
        ("ws://relay.example", True),
        ("wss://10.0.0.1:7777", True),
        ("wss://localhost:7777", False),
        ("wss://localhost.:7777", False),
        ("wss://sub.localhost.:7777", False),
        ("https://relay.example", False),
        ("", False),
    ):
        with pytest.raises(ValueError):
            validate_relay_url(bad, allow_loopback=lb)

    with pytest.raises(ValueError, match="too many relays"):
        validate_relay_urls([f"wss://r{i}.example" for i in range(MAX_RELAYS + 1)])


def test_resolve_relays_full_precedence(tmp_path: Path) -> None:
    paths = get_paths(tmp_path / "home")

    # 6. Built-in defaults when nothing else is configured
    r_def = resolve_relays(paths=paths, env={})
    assert r_def.source == "default"
    assert r_def.relays == DEFAULT_NOSTR_RELAYS
    assert r_def.relays[0] == PRIMARY_NOSTR_RELAY

    # 5. Config file overrides defaults; empty list stays empty
    save_relays_config(paths, ["wss://cfg.example"])
    r_cfg = resolve_relays(paths=paths, env={})
    assert r_cfg.source == "config" and r_cfg.relays == ("wss://cfg.example",)

    save_relays_config(paths, [])
    r_cfg_empty = resolve_relays(paths=paths, env={})
    assert r_cfg_empty.source == "config" and r_cfg_empty.relays == ()

    # Invalid config file raises actionable ValueError
    paths.relays_file.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="relays reset"):
        resolve_relays(paths=paths, env={})
    paths.relays_file.write_text(json.dumps({"relays": ["http://bad.example"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="relays reset"):
        load_relays_config(paths)
    save_relays_config(paths, ["wss://cfg.example"])

    # 4. SHARDBEE_RELAYS overrides config file; empty string stays empty
    r_env = resolve_relays(
        paths=paths, env={ENV_RELAYS: "wss://env1.example, wss://env2.example, wss://env1.example"}
    )
    assert r_env.source == "env"
    assert r_env.relays == ("wss://env1.example", "wss://env2.example")

    r_env_empty = resolve_relays(paths=paths, env={ENV_RELAYS: ""})
    assert r_env_empty.source == "env" and r_env_empty.relays == ()

    # 3. SHARDBEE_NO_DEFAULT_RELAYS=1 takes precedence over SHARDBEE_RELAYS & config
    r_no_def = resolve_relays(
        paths=paths,
        env={ENV_NO_DEFAULT_RELAYS: "1", ENV_RELAYS: "wss://env1.example"},
    )
    assert r_no_def.source == "env_disabled" and r_no_def.relays == ()

    # 2. Explicit --relay replaces everything (including SHARDBEE_NO_DEFAULT_RELAYS=1)
    r_cli = resolve_relays(
        cli_relays=["wss://explicit.example"],
        paths=paths,
        env={ENV_NO_DEFAULT_RELAYS: "1"},
    )
    assert r_cli.source == "cli" and r_cli.relays == ("wss://explicit.example",)

    # 1. --no-relays or offline disables relays; --no-relays + --relay raises ValueError
    r_dis = resolve_relays(no_relays=True, paths=paths, env={ENV_RELAYS: "wss://env1.example"})
    assert r_dis.source == "disabled" and r_dis.relays == ()

    r_off = resolve_relays(cli_relays=["wss://explicit.example"], offline=True, paths=paths, env={})
    assert r_off.source == "offline" and r_off.relays == ()

    with pytest.raises(ValueError, match="--no-relays"):
        resolve_relays(cli_relays=["wss://explicit.example"], no_relays=True, paths=paths, env={})


def test_relays_cli_subcommands_zero_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(ENV_NO_DEFAULT_RELAYS, raising=False)
    monkeypatch.delenv(ENV_RELAYS, raising=False)
    home = str(tmp_path / "rel_home")

    # Default list
    assert cli_main(["--home", home, "relays", "list", "--json"]) == 0
    d0 = json.loads(capsys.readouterr().out)
    assert d0["source"] == "default"
    assert tuple(d0["relays"]) == DEFAULT_NOSTR_RELAYS

    # First `add` seeds from DEFAULT_NOSTR_RELAYS before appending
    assert cli_main(["--home", home, "relays", "add", "wss://custom.example", "--json"]) == 0
    d1 = json.loads(capsys.readouterr().out)
    assert d1["source"] == "config"
    assert tuple(d1["relays"]) == (*DEFAULT_NOSTR_RELAYS, "wss://custom.example")

    # `remove` drops the target relay
    assert cli_main(["--home", home, "relays", "remove", "wss://custom.example", "--json"]) == 0
    d2 = json.loads(capsys.readouterr().out)
    assert tuple(d2["relays"]) == DEFAULT_NOSTR_RELAYS

    # Removing missing relay returns 1
    assert cli_main(["--home", home, "relays", "remove", "wss://not-there.example"]) == 1
    capsys.readouterr()

    # `set` replaces list cleanly
    assert (
        cli_main(
            [
                "--home",
                home,
                "relays",
                "set",
                "wss://one.example",
                "wss://two.example",
                "--json",
            ]
        )
        == 0
    )
    d3 = json.loads(capsys.readouterr().out)
    assert d3["relays"] == ["wss://one.example", "wss://two.example"]

    # Invalid URL rejected with exit code 2
    assert cli_main(["--home", home, "relays", "add", "wss://openface.co/ws"]) == 2
    capsys.readouterr()

    # `reset` restores defaults even if file was corrupted
    get_paths(home).relays_file.write_text("CORRUPT", encoding="utf-8")
    assert cli_main(["--home", home, "relays", "reset", "--json"]) == 0
    d4 = json.loads(capsys.readouterr().out)
    assert d4["source"] == "default" and d4["reset"] is True
    assert not get_paths(home).relays_file.exists()

    # Argparse enforces mutual exclusion between --relay and --no-relays
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["doctor", "--relay", "wss://r.example", "--no-relays"])
    assert exc.value.code == 2


def test_doctor_warns_on_partial_relay_outage_and_fails_when_zero_respond(tmp_path: Path) -> None:
    async def _run() -> None:
        paths = get_paths(tmp_path / "doc")
        dead1 = f"ws://127.0.0.1:{_unused_port()}"
        dead2 = f"ws://127.0.0.1:{_unused_port()}"
        async with FakeRelay() as live:
            rep_partial = await run_doctor(
                paths=paths, relays=[live.url, dead1], allow_loopback=True
            )
            assert rep_partial.ok is True
            by_name = {c.name: c.status for c in rep_partial.checks}
            assert by_name[f"relay:{live.url}"] == "ok"
            assert by_name[f"relay:{dead1}"] == "warn"

            rep_none = await run_doctor(paths=paths, relays=[dead1, dead2], allow_loopback=True)
            assert rep_none.ok is False
            by_none = {c.name: c.status for c in rep_none.checks}
            assert by_none[f"relay:{dead1}"] == "fail"
            assert by_none[f"relay:{dead2}"] == "fail"

    asyncio.run(_run())


def test_nostr_relay_strict_boolean_ok_ack() -> None:
    """nostr/relay.py:153 must require strict boolean True (not truthy string 'false' or int 1)."""

    async def _run() -> None:
        responses = ["false", 1, True]
        idx = 0

        async def _ws_handler(req: web.Request) -> web.WebSocketResponse:
            nonlocal idx
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                if msg.type == web.WSMsgType.TEXT:
                    frame = json.loads(msg.data)
                    if frame[0] == "EVENT":
                        val = responses[idx]
                        idx += 1
                        await ws.send_json(["OK", frame[1]["id"], val, "msg"])
            return ws

        app = web.Application()
        app.router.add_get("/", _ws_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        url = f"ws://127.0.0.1:{port}/"
        try:
            kp = KeyPair.generate()
            ev = sign_event(kp, 1, "test", [["t", "shardbee"]], created_at=100)
            async with RelayPool([url], allow_loopback=True) as pool:
                r_str = await pool.publish(ev)
                assert r_str[url][0] is False
                r_int = await pool.publish(ev)
                assert r_int[url][0] is False
                r_bool = await pool.publish(ev)
                assert r_bool[url][0] is True
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_bounty_primary_relay_completeness_rule_on_default_pool() -> None:
    """When required_complete_relays={primary}, an incomplete public relay must not block, while incomplete primary holds."""

    async def _run() -> None:
        dead_pub = f"ws://127.0.0.1:{_unused_port()}"
        async with FakeRelay() as primary:
            with Store(":memory:") as st:
                # Primary completes, secondary is down -> succeeds when required_complete_relays={primary.url}
                await _sync_bounty(
                    st,
                    [primary.url, dead_pub],
                    [KIND_BOUNTY_SETTLEMENT],
                    allow_loopback=True,
                    require_complete=True,
                    required_complete_relays=frozenset({primary.url}),
                )
                # Primary is down, secondary completes -> MUST raise RuntimeError!
                with pytest.raises(RuntimeError, match="relay history incomplete"):
                    await _sync_bounty(
                        st,
                        [dead_pub, primary.url],
                        [KIND_BOUNTY_SETTLEMENT],
                        allow_loopback=True,
                        require_complete=True,
                        required_complete_relays=frozenset({dead_pub}),
                    )

    asyncio.run(_run())


def test_publish_cli_reports_relay_acks_and_publication_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = str(tmp_path / "pub_ack_home")
    src = _make_mini_model(tmp_path / "pub_src")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()

    # 1. --no-relays -> local_only
    assert (
        cli_main(
            [
                "--home",
                home,
                "publish",
                str(src),
                "--repo",
                "m-local",
                "--license",
                "MIT",
                "--no-relays",
            ]
        )
        == 0
    )
    out_loc = json.loads(capsys.readouterr().out)
    assert out_loc["publication_status"] == "local_only"
    assert out_loc["relays_configured"] == 0

    # 2. Live relay + dead relay -> partial; live relay only -> published
    async def _run() -> None:
        dead = f"ws://127.0.0.1:{_unused_port()}"
        async with FakeRelay() as relay:
            rc_part = await asyncio.to_thread(
                cli_main,
                [
                    "--home",
                    home,
                    "publish",
                    str(src),
                    "--repo",
                    "m-partial",
                    "--license",
                    "MIT",
                    "--relay",
                    relay.url,
                    "--relay",
                    dead,
                    "--allow-loopback",
                ],
            )
            assert rc_part == 0
            out_part = json.loads(capsys.readouterr().out)
            assert out_part["publication_status"] == "partial"
            assert out_part["relay_acks"]["manifest"]["accepted"] == 1
            assert out_part["relay_acks"]["manifest"]["rejected"] == 1
            assert out_part["relay_acks"]["refs"]["accepted"] == 1

            rc_pub = await asyncio.to_thread(
                cli_main,
                [
                    "--home",
                    home,
                    "publish",
                    str(src),
                    "--repo",
                    "m-pub",
                    "--license",
                    "MIT",
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert rc_pub == 0
            out_pub = json.loads(capsys.readouterr().out)
            assert out_pub["publication_status"] == "published"
            assert out_pub["relay_acks"]["manifest"]["accepted"] == 1
            assert out_pub["relay_acks"]["manifest"]["rejected"] == 0
            assert out_pub["relay_acks"]["refs"]["accepted"] == 1

    asyncio.run(_run())


def test_catalog_cli_default_relays_and_libtorrent_free_relays_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert CatalogConfig().relays == ()
    monkeypatch.setenv("SHARDBEE_HOME", str(tmp_path / "cat_home"))
    monkeypatch.delenv(ENV_NO_DEFAULT_RELAYS, raising=False)
    monkeypatch.delenv(ENV_RELAYS, raising=False)

    p = build_catalog_parser()
    cfg_live = config_from_args(p.parse_args([]))
    assert cfg_live.relays == DEFAULT_NOSTR_RELAYS

    cfg_none = config_from_args(p.parse_args(["--no-relays"]))
    assert cfg_none.relays == ()

    cfg_demo = config_from_args(p.parse_args(["--demo"]))
    assert cfg_demo.relays == ()

    with pytest.raises(SystemExit) as exc:
        p.parse_args(["--relay", "wss://r.example", "--no-relays"])
    assert exc.value.code == 2

    # Subprocess verifies shardbee.relays imports cleanly with libtorrent blocked
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src_dir}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            'import sys; sys.modules["libtorrent"] = None; import shardbee.relays; '
            'assert shardbee.relays.validate_relay_url("wss://relay.shardbee.com"); '
            'assert sys.modules["libtorrent"] is None; print("OK")',
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0 and "OK" in proc.stdout, proc.stderr


def test_catalog_cli_live_mode_honors_relays_json_and_demo_bypasses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "cat_cfg_home"
    monkeypatch.setenv("SHARDBEE_HOME", str(home))
    monkeypatch.delenv(ENV_NO_DEFAULT_RELAYS, raising=False)
    monkeypatch.delenv(ENV_RELAYS, raising=False)
    paths = get_paths(home)
    p = build_catalog_parser()

    # Saved custom relays.json overrides public defaults in live mode
    save_relays_config(paths, ["wss://saved.example"])
    assert config_from_args(p.parse_args([])).relays == ("wss://saved.example",)

    # Empty relays.json stays empty (never silently falls back to public defaults)
    save_relays_config(paths, [])
    assert config_from_args(p.parse_args([])).relays == ()

    # --demo bypasses relays.json completely even if relays.json is corrupt
    paths.relays_file.write_text("{corrupt", encoding="utf-8")
    assert config_from_args(p.parse_args(["--demo"])).relays == ()


def test_shared_budget_reclaims_idle_primary_unless_protected() -> None:
    """Only catalog queries protect relay 0's share; other callers still reclaim an idle primary."""
    from shardbee.nostr.relay import _SharedQueryBudget

    async def third_event(protect: bool) -> tuple[bool, bool]:
        b = _SharedQueryBudget(4, None, n_relays=2, protect_primary=protect)
        for i in range(2):
            assert await b.try_charge_valid(1, ("k", str(i)), 10, wait_grace=0.01) == (True, False)
        return await b.try_charge_valid(1, ("k", "x"), 10, wait_grace=0.01)

    assert asyncio.run(third_event(False)) == (True, False)
    assert asyncio.run(third_event(True)) == (False, False)
