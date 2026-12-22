"""Step 1 checks: isolation guard and libtorrent capability verification."""

from __future__ import annotations

import os
import socket
import sys
import time
from pathlib import Path

import libtorrent as lt
import pytest
import pytest_socket

from shardbee import APP_NAME, __version__
from shardbee.cli import build_parser
from shardbee.constants import (
    INLINE_TORRENT_MAX_BYTES,
    KIND_MANIFEST,
    KIND_NIP35_TORRENT,
    KIND_REFS,
    PROFILE_NATIVE,
    PROFILE_PF_HYBRID,
)


def test_constants_and_cli_skeleton() -> None:
    assert APP_NAME == "shardbee"
    assert __version__
    assert KIND_MANIFEST == 33003
    assert KIND_REFS == 33004
    assert KIND_NIP35_TORRENT == 2003
    assert PROFILE_PF_HYBRID == "pf-hybrid-1"
    assert PROFILE_NATIVE == "shardbee-1"
    assert INLINE_TORRENT_MAX_BYTES == 32768
    parser = build_parser()
    assert parser.prog == APP_NAME


def test_isolation_environment() -> None:
    assert os.environ.get("HF_HUB_DISABLE_TELEMETRY") == "1"
    hf_home = Path(os.environ["HF_HOME"])
    assert hf_home.exists()
    assert "pytest" in str(hf_home) or "tmp" in str(hf_home)
    assert not os.environ.get("SENTRY_DSN")
    sentry_sdk = sys.modules.get("sentry_sdk")
    assert sentry_sdk is None or not sentry_sdk.is_initialized()


def test_non_loopback_sockets_blocked() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(pytest_socket.SocketConnectBlockedError):
            s.connect(("1.1.1.1", 80))
    finally:
        s.close()


@pytest.mark.timeout(30)
def test_libtorrent_capabilities_on_loopback(tmp_path: Path) -> None:
    data_dir = tmp_path / "payload"
    data_dir.mkdir()
    sample = data_dir / "weights.bin"
    payload = bytes(range(256)) * 200  # 51,200 bytes
    sample.write_bytes(payload)

    ct = lt.create_torrent(lt.list_files(str(data_dir)), piece_size=16384)
    lt.set_piece_hashes(ct, str(tmp_path))
    ti = lt.torrent_info(lt.bencode(ct.generate()))

    settings = {
        "listen_interfaces": "127.0.0.1:0",
        "enable_dht": False,
        "enable_lsd": False,
        "enable_upnp": False,
        "enable_natpmp": False,
        "enable_outgoing_utp": False,
        "enable_incoming_utp": False,
        "ssrf_mitigation": False,
        "alert_mask": lt.alert_category.storage
        | lt.alert_category.status
        | lt.alert_category.piece_progress,
    }
    ses = lt.session(settings)
    atp = lt.add_torrent_params()
    atp.ti = ti
    atp.save_path = str(tmp_path)
    handle = ses.add_torrent(atp)

    # Verify required API methods exist and work on libtorrent 2.1.x.
    handle.add_url_seed("http://127.0.0.1:9/seed/")
    handle.prioritize_files([4] * ti.num_files())
    assert list(handle.get_file_priorities()) == [4] * ti.num_files()

    deadline = time.monotonic() + 10.0
    while not handle.status().is_seeding:
        assert time.monotonic() < deadline, "seeding check timed out"
        time.sleep(0.05)

    # Test set_piece_deadline + read_piece on piece 0.
    handle.set_piece_deadline(0, 0, lt.deadline_flags_t.alert_when_available)
    handle.read_piece(0)

    piece_data = None
    deadline = time.monotonic() + 10.0
    while piece_data is None and time.monotonic() < deadline:
        ses.wait_for_alert(100)
        for alert in ses.pop_alerts():
            if isinstance(alert, lt.read_piece_alert) and alert.piece == 0:
                piece_data = bytes(alert.buffer)
                break

    assert piece_data == payload[:16384]
