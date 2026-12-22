"""CLI tests for `shardbee ui` and `shardbee daemon --no-ui` (D1, D2, D9)."""

from __future__ import annotations

import asyncio
import json
import webbrowser
from pathlib import Path

import aiohttp
import pytest

from shardbee.cli import build_parser, main
from shardbee.constants import ShardBeePaths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.seeding import SeedingConfig
from shardbee.ui.server import SESSION_HEADER


def _home_paths(tmp_path: Path, name: str) -> tuple[Path, ShardBeePaths]:
    home = tmp_path / name
    return home, ShardBeePaths(data_dir=home / "data", config_dir=home / "config")


def test_cli_parser_home_precedence_and_daemon_no_ui() -> None:
    p = build_parser()
    a_root = p.parse_args(["--home", "/tmp/root-home", "ui", "--no-open"])
    assert a_root.home == "/tmp/root-home"
    assert a_root.no_open is True

    a_sub = p.parse_args(["ui", "--home", "/tmp/sub-home", "--no-open"])
    assert a_sub.home == "/tmp/sub-home"
    assert a_sub.no_open is True

    a_default = p.parse_args(["ui"])
    assert a_default.home is None
    assert a_default.no_open is False

    a_daemon_default = p.parse_args(["daemon"])
    assert a_daemon_default.no_ui is False

    a_daemon_no_ui = p.parse_args(["daemon", "--no-ui"])
    assert a_daemon_no_ui.no_ui is True


@pytest.mark.timeout(45)
def test_cli_ui_bootstrap_root_and_subcommand_home_browser_open_and_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    opened_urls: list[str] = []
    monkeypatch.setattr(webbrowser, "open", lambda url: opened_urls.append(url) or True)

    # 1. Stopped daemon returns exit code 1 cleanly.
    stopped_home, _ = _home_paths(tmp_path, "stopped")
    rc_stop = main(["ui", "--no-open", "--home", str(stopped_home)])
    assert rc_stop == 1
    assert "daemon" in capsys.readouterr().err.lower()

    async def _run() -> None:
        # 2. Running daemon with UI enabled: both root --home and subcommand --home work!
        home_ok, paths_ok = _home_paths(tmp_path, "running_ui")
        cfg_ok = DaemonConfig(
            paths=paths_ok,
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
        async with Daemon(cfg_ok) as d:
            # Root --home + --no-open prints fragment nonce URL and never control_token or opens browser.
            rc1 = await asyncio.to_thread(main, ["--home", str(home_ok), "ui", "--no-open"])
            assert rc1 == 0
            out1 = capsys.readouterr().out.strip()
            assert out1.startswith(f"{d.control_url}/ui/#n=")
            assert d.control_token not in out1
            assert opened_urls == []

            # Exchange the printed fragment nonce to prove end-to-end session login works.
            nonce = out1.split("#n=", 1)[1]
            async with aiohttp.ClientSession() as sess:
                async with sess.post(
                    f"{d.control_url}/ui/api/session",
                    headers={"Content-Type": "application/json", "Origin": d.control_url},
                    data=json.dumps({"nonce": nonce}),
                ) as r:
                    assert r.status == 200
                    tok = (await r.json())["token"]
                async with sess.get(
                    f"{d.control_url}/ui/api/overview", headers={SESSION_HEADER: tok}
                ) as r:
                    assert r.status == 200

            # Subcommand --home without --no-open launches webbrowser.open(url).
            rc2 = await asyncio.to_thread(main, ["ui", "--home", str(home_ok)])
            assert rc2 == 0
            out2 = capsys.readouterr().out.strip()
            assert out2.startswith(f"{d.control_url}/ui/#n=")
            assert d.control_token not in out2
            assert opened_urls == [out2]

        # 3. Running daemon with --no-ui exits cleanly with code 1.
        home_off, paths_off = _home_paths(tmp_path, "no_ui")
        cfg_off = DaemonConfig(
            paths=paths_off,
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
        async with Daemon(cfg_off):
            rc3 = await asyncio.to_thread(main, ["ui", "--no-open", "--home", str(home_off)])
            assert rc3 == 1
            err3 = capsys.readouterr().err.lower()
            assert "disabled" in err3 or "no-ui" in err3

    asyncio.run(_run())
