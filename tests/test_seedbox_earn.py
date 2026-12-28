"""Tests for `shardbee seedbox --earn`: validation, key custody, eligibility, handshake, no-leaks."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import stat
import sys
import time
from pathlib import Path
from typing import Any, Self

import pytest

from shardbee import cli, evm
from shardbee.bounty import derive_peer_id, manifest_digest, probe_bt_block
from shardbee.bounty.donate_recipe import (
    build_donation_offer_draft,
    build_donation_offer_event,
    parse_public_verifiers_spec,
)
from shardbee.constants import (
    MANIFEST_SCHEMA,
    PROFILE_PF_HYBRID,
    PUBLIC_VERIFIERS_ENV,
    ShardBeePaths,
)
from shardbee.donations.common import WorkerLock
from shardbee.engine import TorrentStatus, default_peer_fingerprint
from shardbee.manifest import build_ext_v1_manifest, build_manifest_event
from shardbee.nostr.keys import KeyPair, encode_nsec
from shardbee.seedbox import Seedbox, SeedboxConfig, parse_byte_size
from shardbee.seedbox_earn import SeedboxEarner, SeedboxEarnError
from shardbee.torrent.profile import build_from, from_folder, parse_torrent, piece_length
from tests.fakes.relay import FakeRelay
from tests.test_bounty_serve_all import _make_seeded_release
from tests.test_escrow_anvil_e2e import ANVIL_ACCOUNTS
from tests.test_seedbox import (
    _make_hybrid_release,
    _make_v1_torrent_and_files,
    _stage_hybrid_files,
)

_LOOPBACK = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
_VALID_PAYOUT = ANVIL_ACCOUNTS[4][1]


def _configure_donation_env(monkeypatch: pytest.MonkeyPatch) -> KeyPair:
    pub_kp = KeyPair.from_hex("11" * 32)
    raw_vs = sorted(
        [
            (ANVIL_ACCOUNTS[1][1], KeyPair.from_hex("21" * 32)),
            (ANVIL_ACCOUNTS[2][1], KeyPair.from_hex("22" * 32)),
            (ANVIL_ACCOUNTS[3][1], KeyPair.from_hex("23" * 32)),
        ],
        key=lambda item: int(item[0], 16),
    )
    specs = parse_public_verifiers_spec([{"address": addr, "npub": kp.npub} for addr, kp in raw_vs])
    monkeypatch.setenv(
        PUBLIC_VERIFIERS_ENV,
        json.dumps([{"address": v.address, "npub": v.npub} for v in specs]),
    )
    monkeypatch.setenv("SHARDBEE_DONATION_PUBLISHER", pub_kp.npub)
    return pub_kp


def _clear_rpc_and_forbidden(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SHARDBEE_RPC_BASE",
        "SHARDBEE_RPC_ARBITRUM",
        "SHARDBEE_RPC_POLYGON",
        "SHARDBEE_FORBIDDEN_BT_IPS",
        "SHARDBEE_BT_OUTGOING",
    ):
        monkeypatch.delenv(var, raising=False)


def _base_cli_args(hdd: Path, ssd: Path) -> list[str]:
    return [
        "seedbox",
        "--max-disk",
        "10MB",
        "--min-free",
        "0",
        "--data-dir",
        str(hdd),
        "--state-dir",
        str(ssd),
        "--no-dht",
        "--no-scrape",
        "--no-hf-webseed",
        "--bt-listen",
        "0.0.0.0:6881",
        "--relay",
        "wss://relay.example.invalid",
    ]


def test_section9_configuration_errors_touch_no_state_and_build_no_seedbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_rpc_and_forbidden(monkeypatch)
    _configure_donation_env(monkeypatch)
    monkeypatch.setenv("SHARDBEE_RPC_BASE", "https://rpc.example.invalid/base")

    seedbox_built: list[bool] = []

    def _forbid_seedbox(*_a: Any, **_kw: Any) -> Any:
        seedbox_built.append(True)
        raise AssertionError("Seedbox must not be constructed on earn validation error")

    monkeypatch.setattr(cli, "Seedbox", _forbid_seedbox)

    def _run_case(
        name: str,
        extra: list[str],
        expected_err: str,
        *,
        env: dict[str, str | None] | None = None,
        strip_relay: bool = False,
        unconfigure_verifiers: bool = False,
    ) -> None:
        with monkeypatch.context() as mp:
            if env:
                for k, v in env.items():
                    if v is None:
                        mp.delenv(k, raising=False)
                    else:
                        mp.setenv(k, v)
            if unconfigure_verifiers:
                mp.delenv(PUBLIC_VERIFIERS_ENV, raising=False)
                mp.delenv("SHARDBEE_DONATION_PUBLISHER", raising=False)
                mp.setattr(evm, "PUBLIC_VERIFIERS", ())
                mp.setattr(evm, "PUBLIC_DONATION_PUBLISHER_NPUB", "")
            hdd = tmp_path / f"hdd_{name}"
            ssd = tmp_path / f"ssd_{name}"
            hdd.mkdir()
            argv = _base_cli_args(hdd, ssd)
            if strip_relay:
                argv = [x for x in argv if x not in ("--relay", "wss://relay.example.invalid")]
                argv.append("--no-relays")
            rc = cli.main(argv + extra)
            cap = capsys.readouterr()
            assert rc == 1, f"{name}: expected rc=1, got {rc} err={cap.err!r}"
            assert cap.err.strip() == expected_err, f"{name}: {cap.err!r} != {expected_err!r}"
            assert cap.out == ""
            assert not (ssd / "earn").exists(), f"{name}: earn/ must not be created"
            assert not seedbox_built

    valid_tail = ["--earn", "--endpoint", "8.8.8.8:6881", "--payout-address", _VALID_PAYOUT]

    # 1. Earning flag without --earn
    for idx, flag_args in enumerate(
        (
            ["--endpoint", "8.8.8.8:6881"],
            ["--payout-address", _VALID_PAYOUT],
            ["--max-bounties", "5"],
        )
    ):
        _run_case(
            f"no_earn_{idx}",
            flag_args,
            "error: --endpoint, --payout-address and --max-bounties require --earn",
        )

    # 2. --earn with --once
    _run_case("once", valid_tail + ["--once"], "error: --earn cannot be used with --once")

    # 3. --earn with --allow-primary-ip
    _run_case(
        "allow_primary",
        valid_tail + ["--allow-primary-ip"],
        "error: --earn cannot be used with --allow-primary-ip",
    )

    # 4. --max-bounties < 1
    _run_case("max_0", valid_tail + ["--max-bounties", "0"], "error: --max-bounties must be >= 1")
    _run_case(
        "max_neg", valid_tail + ["--max-bounties", "-3"], "error: --max-bounties must be >= 1"
    )

    # 5. Payout missing
    _run_case(
        "no_payout",
        ["--earn", "--endpoint", "8.8.8.8:6881"],
        "error: --earn requires --payout-address <0x...>",
    )

    # 6. Payout malformed or bad checksum
    bad_chk = _VALID_PAYOUT[:-1] + (
        _VALID_PAYOUT[-1].lower() if _VALID_PAYOUT[-1].isupper() else _VALID_PAYOUT[-1].upper()
    )
    if bad_chk == _VALID_PAYOUT:
        bad_chk = "0xAbCdEf0123456789012345678901234567890123"
    for tag, val in (("malformed", "not-an-address"), ("bad_chk", bad_chk)):
        _run_case(
            f"payout_{tag}",
            ["--earn", "--endpoint", "8.8.8.8:6881", "--payout-address", val],
            "error: invalid --payout-address: expected a 0x EVM address with a valid checksum",
        )

    # 7. Payout zero
    _run_case(
        "payout_zero",
        ["--earn", "--endpoint", "8.8.8.8:6881", "--payout-address", evm.ZERO_ADDRESS],
        "error: --payout-address must not be the zero address",
    )

    # 8. Payout is escrow contract
    _run_case(
        "payout_escrow",
        [
            "--earn",
            "--endpoint",
            "8.8.8.8:6881",
            "--payout-address",
            evm.SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        ],
        "error: --payout-address must not be the escrow contract",
    )

    # 9. Endpoint missing
    _run_case(
        "no_ep",
        ["--earn", "--payout-address", _VALID_PAYOUT],
        "error: --earn requires --endpoint <ip:port>",
    )

    # 10. Endpoint malformed or hostname
    for tag, ep in (
        ("host", "seedbox.example.com:6881"),
        ("noport", "8.8.8.8"),
        ("port0", "8.8.8.8:0"),
        ("portbig", "8.8.8.8:70000"),
    ):
        _run_case(
            f"ep_{tag}",
            ["--earn", "--endpoint", ep, "--payout-address", _VALID_PAYOUT],
            "error: invalid --endpoint: expected <public-ipv4>:<port>",
        )

    # 11. Endpoint IPv6
    v6_ep = f"[{ipaddress.IPv6Address(1)}]:6881"
    _run_case(
        "ep_v6",
        ["--earn", "--endpoint", v6_ep, "--payout-address", _VALID_PAYOUT],
        "error: --endpoint must be IPv4; verifiers do not probe IPv6",
    )

    # 12. Endpoint not public (RFC 5737 doc IP, unspecified, loopback without --allow-loopback)
    for tag, ep in (
        ("doc", "192.0.2.10:6881"),
        ("unspec", "0.0.0.0:6881"),
        ("lb", f"{_LOOPBACK}:6881"),
    ):
        _run_case(
            f"ep_nonpub_{tag}",
            ["--earn", "--endpoint", ep, "--payout-address", _VALID_PAYOUT],
            "error: --endpoint must be a public IP address",
        )

    # 13. Endpoint is forbidden primary IP (both CLI flag and env var)
    _run_case(
        "ep_forbid_cli",
        valid_tail + ["--forbid-bt-ip", "8.8.8.8"],
        "error: --endpoint is a forbidden primary IP",
    )
    _run_case(
        "ep_forbid_env",
        valid_tail,
        "error: --endpoint is a forbidden primary IP",
        env={"SHARDBEE_FORBIDDEN_BT_IPS": "8.8.8.8"},
    )

    # 14. No RPC env
    _run_case(
        "no_rpc",
        valid_tail,
        "error: --earn requires SHARDBEE_RPC_BASE, SHARDBEE_RPC_ARBITRUM "
        "or SHARDBEE_RPC_POLYGON in the environment",
        env={"SHARDBEE_RPC_BASE": None},
    )

    # 15. Invalid RPC URLs (must never leak URL)
    bad_rpcs = [
        ("malformed", "SHARDBEE_RPC_BASE", "not-a-url"),
        ("nohost", "SHARDBEE_RPC_BASE", "https:///path"),
        ("badport", "SHARDBEE_RPC_BASE", "https://rpc.example.invalid:99999"),
        ("port0", "SHARDBEE_RPC_BASE", "https://rpc.example.invalid:0"),
        ("emptyport", "SHARDBEE_RPC_BASE", "https://rpc.example.invalid:/v1"),
        ("creds", "SHARDBEE_RPC_BASE", "https://user:secret@rpc.example.invalid"),
        ("http", "SHARDBEE_RPC_BASE", "http://rpc.example.invalid"),
        ("wss", "SHARDBEE_RPC_BASE", "wss://rpc.example.invalid"),
        ("nonpub_ip", "SHARDBEE_RPC_ARBITRUM", "https://192.0.2.10/rpc"),
        ("lb_no_flag", "SHARDBEE_RPC_POLYGON", f"http://{_LOOPBACK}:8545"),
        ("placeholder", "SHARDBEE_RPC_BASE", "https://<your-base-rpc>"),
        ("bad_label", "SHARDBEE_RPC_BASE", "https://bad_host.example.invalid/v1"),
    ]
    for tag, env_name, bad_val in bad_rpcs:
        _run_case(
            f"rpc_{tag}",
            valid_tail,
            f"error: invalid RPC URL in {env_name}",
            env={env_name: bad_val},
        )

    # 16. No relays
    _run_case(
        "no_relays",
        valid_tail,
        "error: --earn requires at least one relay",
        strip_relay=True,
    )

    # 17. Unresolved donation publisher / public verifiers
    _run_case(
        "no_verifiers",
        valid_tail,
        "error: --earn requires a configured donation publisher and public verifiers",
        unconfigure_verifiers=True,
    )


def test_section9_lock_key_custody_modes_and_recovery_from_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_rpc_and_forbidden(monkeypatch)
    _configure_donation_env(monkeypatch)
    monkeypatch.setenv("SHARDBEE_RPC_BASE", f"http://{_LOOPBACK}:8545")

    seedbox_built: list[bool] = []
    monkeypatch.setattr(cli, "Seedbox", lambda *_a, **_kw: seedbox_built.append(True))

    def _make_ns(*, bt_listen: str = f"{_LOOPBACK}:6881", port: int = 6881) -> argparse.Namespace:
        return argparse.Namespace(
            earn=True,
            once=False,
            allow_primary_ip=False,
            max_bounties=None,
            payout_address=_VALID_PAYOUT,
            endpoint=f"{_LOOPBACK}:{port}",
            allow_loopback=True,
            forbid_bt_ip=[],
            bt_listen=bt_listen,
        )

    relays = (f"ws://{_LOOPBACK}:18080",)

    # 1. Fresh creation, permissions, port-mismatch warning, and reuse across restart
    ssd_ok = tmp_path / "ssd_ok"
    earner1 = SeedboxEarner.open(
        _make_ns(bt_listen=f"{_LOOPBACK}:7000", port=6881), relays=relays, state_dir=ssd_ok
    )
    cap1 = capsys.readouterr()
    assert "warning: --endpoint port does not match --bt-listen; make sure it is forwarded" in (
        cap1.err
    )
    assert f"earn: enabled npub={earner1.npub} peer_id={earner1.peer_id}" in cap1.err
    assert "nsec1" not in cap1.err and "nsec1" not in cap1.out

    earn_dir = ssd_ok / "earn"
    key_file = earn_dir / "identity.nsec"
    db_file = earn_dir / "index.sqlite3"
    lock_file = earn_dir / ".lock"
    assert stat.S_IMODE(os.lstat(earn_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(db_file).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(lock_file).st_mode) == 0o600
    key_hash_1 = hashlib.sha256(key_file.read_bytes()).digest()
    db_stat_1 = db_file.stat()

    # 2. Lock held fails closed without touching key or DB; also via CLI
    hdd_lock = tmp_path / "hdd_lock"
    hdd_lock.mkdir()
    rc_lock = cli.main(
        [
            "seedbox",
            "--max-disk",
            "10MB",
            "--min-free",
            "0",
            "--data-dir",
            str(hdd_lock),
            "--state-dir",
            str(ssd_ok),
            "--no-dht",
            "--no-scrape",
            "--no-hf-webseed",
            "--bt-listen",
            f"{_LOOPBACK}:6881",
            "--relay",
            relays[0],
            "--allow-loopback",
            "--earn",
            "--endpoint",
            f"{_LOOPBACK}:6881",
            "--payout-address",
            _VALID_PAYOUT,
        ]
    )
    assert rc_lock == 1
    assert capsys.readouterr().err.strip() == (
        "error: another process is using the earning state directory"
    )
    assert hashlib.sha256(key_file.read_bytes()).digest() == key_hash_1
    assert db_file.stat().st_ino == db_stat_1.st_ino
    assert not seedbox_built

    # Close and reopen: exact same identity reused, no port-mismatch warning when port matches
    earner1.close()
    earner1.close()  # Idempotent close
    earner2 = SeedboxEarner.open(_make_ns(), relays=relays, state_dir=ssd_ok)
    cap2 = capsys.readouterr()
    assert "warning:" not in cap2.err
    assert earner2.npub == earner1.npub
    assert earner2.peer_id == earner1.peer_id
    assert hashlib.sha256(key_file.read_bytes()).digest() == key_hash_1
    earner2.close()

    # 3. Every unsafe key state fails closed, preserves files, and releases lock afterwards
    def _assert_key_error(case_dir: Path, expected_msg: str, *, check_key: bytes | None) -> None:
        db_p = case_dir / "earn" / "index.sqlite3"
        db_existed = db_p.exists()
        db_before = db_p.read_bytes() if db_existed else None
        with pytest.raises(SeedboxEarnError) as ei:
            SeedboxEarner.open(_make_ns(), relays=relays, state_dir=case_dir)
        assert str(ei.value) == expected_msg
        if db_existed:
            assert db_p.read_bytes() == db_before
        else:
            assert not db_p.exists()
        if check_key is not None:
            kp_p = case_dir / "earn" / "identity.nsec"
            assert kp_p.read_bytes() == check_key
        # Lock MUST be acquirable again after any key error!
        with WorkerLock(case_dir / "earn" / ".lock"):
            pass

    unsafe_msg = "error: earning key is invalid or has unsafe permissions; refusing to replace it"

    def _fresh_nsec_bytes() -> bytes:
        return (encode_nsec(KeyPair.generate().seckey.hex()) + "\n").encode("ascii")

    # 3a. Symlink to valid key
    d_sym = tmp_path / "k_sym"
    (d_sym / "earn").mkdir(parents=True)
    real_k = tmp_path / "real.nsec"
    real_k.write_bytes(_fresh_nsec_bytes())
    os.chmod(real_k, 0o600)
    (d_sym / "earn" / "identity.nsec").symlink_to(real_k)
    _assert_key_error(d_sym, unsafe_msg, check_key=None)
    assert (d_sym / "earn" / "identity.nsec").is_symlink()

    # 3b. Dangling symlink
    d_dsym = tmp_path / "k_dsym"
    (d_dsym / "earn").mkdir(parents=True)
    (d_dsym / "earn" / "identity.nsec").symlink_to(tmp_path / "missing_target")
    _assert_key_error(d_dsym, unsafe_msg, check_key=None)
    assert (d_dsym / "earn" / "identity.nsec").is_symlink()

    # 3c. Directory instead of file
    d_dir = tmp_path / "k_dir"
    (d_dir / "earn" / "identity.nsec").mkdir(parents=True)
    _assert_key_error(d_dir, unsafe_msg, check_key=None)
    assert (d_dir / "earn" / "identity.nsec").is_dir()

    # 3d. World/group readable permissions (0644, 0640, 0604)
    for mode in (0o644, 0o640, 0o604):
        d_perm = tmp_path / f"k_perm_{mode:o}"
        (d_perm / "earn").mkdir(parents=True)
        kp_p = d_perm / "earn" / "identity.nsec"
        fixture_key = _fresh_nsec_bytes()
        kp_p.write_bytes(fixture_key)
        os.chmod(kp_p, mode)
        _assert_key_error(d_perm, unsafe_msg, check_key=fixture_key)

    # 3e. Wrong owner
    d_own = tmp_path / "k_own"
    (d_own / "earn").mkdir(parents=True)
    kp_own = d_own / "earn" / "identity.nsec"
    own_key = _fresh_nsec_bytes()
    kp_own.write_bytes(own_key)
    os.chmod(kp_own, 0o600)
    with monkeypatch.context() as mp:
        mp.setattr(os, "getuid", lambda: os.geteuid() + 1)
        _assert_key_error(d_own, unsafe_msg, check_key=own_key)

    # 3f. Unreadable (0000)
    if os.geteuid() != 0:
        d_unr = tmp_path / "k_unr"
        (d_unr / "earn").mkdir(parents=True)
        kp_unr = d_unr / "earn" / "identity.nsec"
        unr_key = _fresh_nsec_bytes()
        kp_unr.write_bytes(unr_key)
        os.chmod(kp_unr, 0o000)
        try:
            _assert_key_error(d_unr, unsafe_msg, check_key=None)
        finally:
            os.chmod(kp_unr, 0o600)
        assert kp_unr.read_bytes() == unr_key

    # 3g. Corrupt/empty content
    for tag, content in (("empty", b""), ("corrupt", b"not-a-valid-key\n")):
        d_bad = tmp_path / f"k_{tag}"
        (d_bad / "earn").mkdir(parents=True)
        kp_bad = d_bad / "earn" / "identity.nsec"
        kp_bad.write_bytes(content)
        os.chmod(kp_bad, 0o600)
        _assert_key_error(d_bad, unsafe_msg, check_key=content)

    # 4. Key missing beside existing index.sqlite3
    d_miss = tmp_path / "k_miss"
    (d_miss / "earn").mkdir(parents=True)
    (d_miss / "earn" / "index.sqlite3").write_bytes(b"existing-db-sentinel")
    _assert_key_error(
        d_miss,
        "error: earning key is missing but earning state exists; refusing to create a new key",
        check_key=None,
    )
    assert not (d_miss / "earn" / "identity.nsec").exists()


def test_without_earn_no_import_no_earn_dir_and_identical_status_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_rpc_and_forbidden(monkeypatch)
    sys.modules.pop("shardbee.seedbox_earn", None)

    hdd = tmp_path / "hdd"
    ssd = tmp_path / "ssd"
    hdd.mkdir()

    # Invalid earning flag without --earn MUST NOT import shardbee.seedbox_earn
    rc_bad = cli.main(
        [
            "seedbox",
            "--max-disk",
            "10MB",
            "--min-free",
            "0",
            "--data-dir",
            str(hdd),
            "--state-dir",
            str(ssd),
            "--no-relays",
            "--no-dht",
            "--bt-listen",
            f"{_LOOPBACK}:0",
            "--allow-loopback",
            "--endpoint",
            "8.8.8.8:6881",
        ]
    )
    assert rc_bad == 1
    assert "shardbee.seedbox_earn" not in sys.modules
    assert not (ssd / "earn").exists()
    capsys.readouterr()

    # Normal --once run without --earn: still no import, no earn/, identical status keys
    rc_ok = cli.main(
        [
            "seedbox",
            "--max-disk",
            "10MB",
            "--min-free",
            "0",
            "--data-dir",
            str(hdd),
            "--state-dir",
            str(ssd),
            "--no-relays",
            "--no-dht",
            "--bt-listen",
            f"{_LOOPBACK}:0",
            "--allow-loopback",
            "--once",
        ]
    )
    assert rc_ok == 0
    out = json.loads(capsys.readouterr().out)
    assert "shardbee.seedbox_earn" not in sys.modules
    assert not (ssd / "earn").exists()
    assert "earn" not in out["status"]


def test_loopback_handshake_peer_id_with_and_without_earn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_rpc_and_forbidden(monkeypatch)
    _configure_donation_env(monkeypatch)
    monkeypatch.setenv("SHARDBEE_RPC_BASE", f"http://{_LOOPBACK}:8545")

    kp_pub = KeyPair.generate()
    files = {"config.json": b'{"ok":true}\n' * 8, "w.safetensors": b"W" * 32_768}
    ev, body, raw_t, rev, _btih, btmh = _make_hybrid_release(
        kp_pub, "org/hs-test", files, trackers=[]
    )
    meta = parse_torrent(raw_t)
    lt_pfx = default_peer_fingerprint().encode("ascii")[:8]

    async def _run() -> None:
        # 1. Without --earn: stock libtorrent peer ID
        hdd1, ssd1 = tmp_path / "hdd1", tmp_path / "ssd1"
        hdd1.mkdir()
        _stage_hybrid_files(hdd1 / f"btmh-{btmh}", rev, files)
        cfg1 = SeedboxConfig(
            data_dir=hdd1,
            state_dir=ssd1,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp_pub.pubkey_hex,),
            bt_listen=f"{_LOOPBACK}:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg1,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({_LOOPBACK}),
        ) as sb1:
            assert sb1.engine is not None
            assert sb1.ingest_manifest_events([ev]) == 1
            await sb1.reconcile_once()
            await sb1.engine.wait_complete(btmh, timeout=15.0)
            pr_stock = await probe_bt_block(
                endpoint=f"{_LOOPBACK}:{sb1.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                timeout=5.0,
                allow_loopback=True,
            )
            assert pr_stock.ok
            raw_pid = bytes.fromhex(pr_stock.peer_id)
            assert raw_pid.startswith(lt_pfx) and not raw_pid.startswith(b"-SB")

        # 2. With --earn: -SB01- peer ID derived from earn key
        hdd2, ssd2 = tmp_path / "hdd2", tmp_path / "ssd2"
        hdd2.mkdir()
        _stage_hybrid_files(hdd2 / f"btmh-{btmh}", rev, files)
        ns = argparse.Namespace(
            earn=True,
            once=False,
            allow_primary_ip=False,
            max_bounties=25,
            payout_address=_VALID_PAYOUT,
            endpoint=f"{_LOOPBACK}:6881",
            allow_loopback=True,
            forbid_bt_ip=[],
            bt_listen=f"{_LOOPBACK}:6881",
        )
        earner = SeedboxEarner.open(ns, relays=(f"ws://{_LOOPBACK}:18080",), state_dir=ssd2)
        try:
            cfg2 = SeedboxConfig(
                data_dir=hdd2,
                state_dir=ssd2,
                max_disk_bytes=parse_byte_size("10MB"),
                min_free_bytes=0,
                relays=(),
                publishers=(kp_pub.pubkey_hex,),
                bt_listen=f"{_LOOPBACK}:0",
                enable_dht=False,
                allow_loopback=True,
                include_primary_tracker=False,
                peer_fingerprint=earner.peer_fingerprint,
            )
            async with Seedbox(
                cfg2,
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({_LOOPBACK}),
                is_enrolled=earner.is_enrolled,
            ) as sb2:
                assert sb2.engine is not None
                assert sb2.ingest_manifest_events([ev]) == 1
                await sb2.reconcile_once()
                await sb2.engine.wait_complete(btmh, timeout=15.0)
                pr_earn = await probe_bt_block(
                    endpoint=f"{_LOOPBACK}:{sb2.engine.listen_port}",
                    meta=meta,
                    manifest_body=body,
                    file_path="config.json",
                    block_index=0,
                    expected_peer_id=earner.peer_id,
                    timeout=5.0,
                    allow_loopback=True,
                )
                assert pr_earn.ok
                assert bytes.fromhex(pr_earn.peer_id).startswith(b"-SB01-")
                assert pr_earn.peer_id == derive_peer_id(earner.pubkey_hex)
        finally:
            earner.close()

    asyncio.run(_run())


def test_eligibility_priority0_unsafe_file_and_recovery_recheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_rpc_and_forbidden(monkeypatch)
    _configure_donation_env(monkeypatch)
    monkeypatch.setenv("SHARDBEE_RPC_BASE", f"http://{_LOOPBACK}:8545")

    kp_pub = KeyPair.generate()
    kp_cur = KeyPair.generate()
    from shardbee.curator import build_curator_trust_event

    ev_trust, _ = build_curator_trust_event(
        kp_cur, seedbox_publishers=[kp_pub.pubkey_hex], created_at=1_760_000_000
    )
    ev_revoke, _ = build_curator_trust_event(
        kp_cur,
        seedbox_publishers=[],
        ignored_publishers=[kp_pub.pubkey_hex],
        created_at=1_760_000_100,
    )

    # 1. Standard complete hybrid release
    h_files = {"config.json": b'{"a":1}\n' * 16, "weights.safetensors": b"A" * 32_768}
    ev_h, body_h, _raw_h, rev_h, _btih_h, btmh_h = _make_hybrid_release(
        kp_pub, "org/elig-hybrid", h_files, trackers=[]
    )
    dig_h = manifest_digest(body_h)

    # 2. Pirate Face hybrid release with a priority-0 unsafe file (is_finished=True, is_seeding=False)
    pf_src = tmp_path / "pf_src"
    pf_src.mkdir()
    (pf_src / "config.json").write_text('{"model_type":"tiny"}\n', encoding="utf-8")
    (pf_src / "README.md").write_text("# PF\n" * 20, encoding="utf-8")
    (pf_src / "pytorch_model.bin").write_bytes(b"UNSAFE_PICKLE" * 5000)
    pf_total = sum(
        (pf_src / n).stat().st_size for n in ("config.json", "README.md", "pytorch_model.bin")
    )
    pf_raw, pf_btih, pf_btmh = build_from(
        "tiny",
        from_folder(pf_src, [["config.json"], ["README.md"], ["pytorch_model.bin"]]),
        [],
        plen=piece_length(pf_total),
    )
    pf_meta = parse_torrent(pf_raw)
    pf_commit = "c" * 40
    pf_files_meta = []
    for rel, role in (("README.md", "doc"), ("config.json", "config")):
        data = (pf_src / rel).read_bytes()
        tf = pf_meta.file_by_path(rel)
        assert tf is not None
        pf_files_meta.append(
            {
                "path": rel,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "pieces_root": tf.pieces_root.hex(),
                "role": role,
            }
        )
    pf_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/tiny",
        "revision": pf_commit,
        "files": pf_files_meta,
        "torrents": [
            {
                "btih": pf_btih,
                "btmh": pf_btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"README.md": "README.md", "config.json": "config.json"},
            }
        ],
        "torrent_file": {"sha256": hashlib.sha256(pf_raw).hexdigest(), "urls": []},
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/tiny", "commit": pf_commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev_pf = build_manifest_event(kp_pub, pf_body, created_at=1_760_000_010)
    dig_pf = manifest_digest(pf_body)

    # 3. Pure v1 release (must NEVER be eligible)
    v1_src = tmp_path / "v1_src"
    v1_files = {"config.json": b'{"v1":true}\n', "model.gguf": b"V" * 32_768}
    raw_v1, btih_v1 = _make_v1_torrent_and_files(
        v1_src, "v1-only", v1_files, announce=f"http://{_LOOPBACK}:1/announce"
    )
    ev_v1, _ = build_ext_v1_manifest(
        kp_pub, repo="org/v1-only", btih=btih_v1, license_spdx="MIT", files=[], trackers=[]
    )

    hdd, ssd = tmp_path / "hdd", tmp_path / "ssd"
    hdd.mkdir()
    _stage_hybrid_files(hdd / f"btmh-{btmh_h}", rev_h, h_files)
    # Stage ONLY safe files for PF (no pytorch_model.bin -> priority 0!)
    pf_save = hdd / f"btmh-{pf_btmh}" / pf_meta.name
    pf_save.mkdir(parents=True)
    for rel in ("README.md", "config.json"):
        (pf_save / rel).write_bytes((pf_src / rel).read_bytes())
    _stage_hybrid_files(hdd / f"btih-{btih_v1}", "v1-only", v1_files)
    (ssd / "metadata").mkdir(parents=True)
    (ssd / "metadata" / f"{pf_btmh}.torrent").write_bytes(pf_raw)
    (ssd / "metadata" / f"{btih_v1}.torrent").write_bytes(raw_v1)

    ns = argparse.Namespace(
        earn=True,
        once=False,
        allow_primary_ip=False,
        max_bounties=25,
        payout_address=_VALID_PAYOUT,
        endpoint=f"{_LOOPBACK}:6881",
        allow_loopback=True,
        forbid_bt_ip=[],
        bt_listen=f"{_LOOPBACK}:6881",
    )
    earner = SeedboxEarner.open(ns, relays=(f"ws://{_LOOPBACK}:18080",), state_dir=ssd)

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd,
            state_dir=ssd,
            max_disk_bytes=parse_byte_size("50MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(),
            curators=(kp_cur.pubkey_hex,),
            bt_listen=f"{_LOOPBACK}:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            peer_fingerprint=earner.peer_fingerprint,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({_LOOPBACK}),
            is_enrolled=earner.is_enrolled,
        ) as sb:
            assert sb.store is not None and sb.engine is not None
            earner._sb = sb
            assert sb.ingest_curator_events([ev_trust], now=1_760_000_020) == 1
            assert sb.ingest_manifest_events([ev_h, ev_pf, ev_v1]) == 3
            await sb.reconcile_once()
            await sb.engine.wait_complete(btmh_h, timeout=15.0)
            await sb.engine.wait_complete(pf_btmh, timeout=15.0)
            await sb.engine.wait_complete(btih_v1, timeout=15.0)

            # Before save_all_resume_data(): completed_at is None -> partial / not eligible!
            assert earner.list_eligible_btmhs() == set()
            assert not earner.is_still_eligible(btmh_h)

            await sb.save_all_resume_data()
            # PF torrent has is_finished=True, is_seeding=False (unsafe file priority 0)!
            pf_st = sb.engine.status(pf_btmh)
            assert pf_st.is_finished is True and pf_st.is_seeding is False
            assert not (pf_save / "pytorch_model.bin").exists()

            # Both complete hybrid releases pass; v1-only is excluded!
            assert earner.list_eligible_btmhs() == {btmh_h, pf_btmh}

            offer_h = {"btmh": btmh_h, "manifest_digest": dig_h, "end_at": int(time.time()) + 3600}
            offer_pf = {
                "btmh": pf_btmh,
                "manifest_digest": dig_pf,
                "end_at": int(time.time()) + 3600,
            }
            b1, m1, d1 = await earner.resolve_release(offer_h, require_pieces=True)
            assert m1.btmh == btmh_h and d1 == (hdd / f"btmh-{btmh_h}").resolve()
            assert b1["repo"] == "org/elig-hybrid"

            b_pf, m_pf, _d_pf = await earner.resolve_release(offer_pf, require_pieces=True)
            assert m_pf.btmh == pf_btmh and b_pf["repo"] == "org/tiny"

            # Approve enrollment and verify is_enrolled + withdraw
            ok, msg = earner.approve_enrollment("bid-1", offer_h, earner.pubkey_hex)
            assert ok and msg == ""
            assert earner.is_enrolled(btmh_h)
            assert earner.status()["active_enrollments"] == 1

            # Digest mismatch fails
            with pytest.raises(ValueError, match="matching manifest not found"):
                await earner.resolve_release(
                    {"btmh": btmh_h, "manifest_digest": "0" * 64}, require_pieces=True
                )

            # Deeply nested JSON in discovered_manifests does not crash (RecursionError caught)
            deep = "[" * 2000 + "]" * 2000
            with sb.store._lock, sb.store._conn:
                sb.store._conn.execute(
                    "UPDATE discovered_manifests SET manifest_json=? WHERE swarm_key=?",
                    (deep, pf_btmh),
                )
            with pytest.raises(ValueError, match="matching manifest not found"):
                await earner.resolve_release(
                    {"btmh": pf_btmh, "manifest_digest": "f" * 64}, require_pieces=True
                )

            # Paused torrent fails new enrollment
            real_status = sb.engine.status
            with monkeypatch.context() as mp:
                mp.setattr(
                    sb.engine,
                    "status",
                    lambda k: (
                        TorrentStatus(
                            k,
                            "",
                            k,
                            "seeding",
                            1.0,
                            True,
                            True,
                            True,
                            0,
                            1,
                            1,
                            0,
                            0,
                            is_paused=True,
                        )
                        if k == btmh_h
                        else real_status(k)
                    ),
                )
                assert btmh_h not in earner.list_eligible_btmhs()
                with pytest.raises(ValueError, match="not eligible"):
                    await earner.resolve_release(offer_h, require_pieces=True)

            # Rechecking torrent:
            # - fails new enrollment (list_eligible_btmhs & resolve_release(require_pieces=True))
            # - PASSES recovery registration (is_still_eligible & resolve_release(require_pieces=False))
            # - a second bounty on that SAME already-enrolled release STILL fails require_pieces=True!
            with monkeypatch.context() as mp:
                mp.setattr(
                    sb.engine,
                    "status",
                    lambda k: (
                        TorrentStatus(
                            k,
                            "",
                            k,
                            "checking_files",
                            0.2,
                            False,
                            False,
                            True,
                            0,
                            0,
                            1,
                            0,
                            0,
                            is_paused=False,
                        )
                        if k == btmh_h
                        else real_status(k)
                    ),
                )
                assert btmh_h not in earner.list_eligible_btmhs()
                assert earner.is_enrolled(btmh_h)
                assert earner.is_still_eligible(btmh_h)
                rec_b, rec_m, _ = await earner.resolve_release(offer_h, require_pieces=False)
                assert rec_m.btmh == btmh_h and rec_b["repo"] == "org/elig-hybrid"
                with pytest.raises(ValueError, match="not eligible"):
                    await earner.resolve_release(offer_h, require_pieces=True)

            # Unselected file (priority 0 on a manifest file) fails require_pieces=True
            with monkeypatch.context() as mp:
                mp.setattr(sb.engine, "get_file_priorities", lambda _k: [0] * 10)
                with pytest.raises(ValueError, match="not selected"):
                    await earner.resolve_release(offer_h, require_pieces=True)

            # Missing piece fails require_pieces=True
            real_get_handle = sb.engine._get_handle

            class _NoPieceHandle:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner

                def have_piece(self, _p: int) -> bool:
                    return False

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._inner, name)

            with monkeypatch.context() as mp:
                mp.setattr(sb.engine, "_get_handle", lambda k: _NoPieceHandle(real_get_handle(k)))
                with pytest.raises(ValueError, match="missing verified pieces"):
                    await earner.resolve_release(offer_h, require_pieces=True)

            # Live enrollment still resolves after discovered_manifests is overwritten (republish)
            with sb.store._lock, sb.store._conn:
                sb.store._conn.execute(
                    "DELETE FROM discovered_manifests WHERE swarm_key=?", (btmh_h,)
                )
            b_cached, m_cached, _ = await earner.resolve_release(offer_h, require_pieces=False)
            assert m_cached.btmh == btmh_h and b_cached["repo"] == "org/elig-hybrid"

            # Curator sync incomplete blocks new enrollments only; existing stay eligible
            sb._curator_sync_incomplete = True
            assert earner.list_eligible_btmhs() == set()
            assert earner.is_still_eligible(btmh_h)
            sb._curator_sync_incomplete = False

            # Revoked publisher fails both new and existing
            assert sb.ingest_curator_events([ev_revoke], now=1_760_000_200) == 1
            assert btmh_h not in earner.list_eligible_btmhs()
            assert not earner.is_still_eligible(btmh_h)

            # Withdraw ends protection
            earner.withdraw("bid-1")
            assert not earner.is_enrolled(btmh_h)
            assert earner.status()["active_enrollments"] == 0

    try:
        asyncio.run(_run())
    finally:
        earner.close()


def test_no_leaks_status_schema_and_journal_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_rpc_and_forbidden(monkeypatch)
    _configure_donation_env(monkeypatch)
    canary_rpc = "http://secret-rpc-canary.example.invalid/api-key-999"
    canary_exc = "CANARY-EXCEPTION-TEXT-DO-NOT-PRINT"

    # 1. Invalid RPC URL with canary MUST NOT leak into stderr
    monkeypatch.setenv("SHARDBEE_RPC_BASE", canary_rpc)
    ns_bad = argparse.Namespace(
        earn=True,
        once=False,
        allow_primary_ip=False,
        max_bounties=5,
        payout_address=_VALID_PAYOUT,
        endpoint="8.8.8.8:6881",
        allow_loopback=False,
        forbid_bt_ip=[],
        bt_listen="0.0.0.0:6881",
    )
    with pytest.raises(SeedboxEarnError) as ei:
        SeedboxEarner.open(
            ns_bad, relays=("wss://relay.example.invalid",), state_dir=tmp_path / "x"
        )
    assert canary_rpc not in str(ei.value)
    assert str(ei.value) == "error: invalid RPC URL in SHARDBEE_RPC_BASE"

    # 2. Progress reporting, status keys, dedup, and supervisor exception isolation
    monkeypatch.setenv("SHARDBEE_RPC_BASE", f"http://{_LOOPBACK}:8545")
    ssd = tmp_path / "ssd_log"
    ns_ok = argparse.Namespace(
        earn=True,
        once=False,
        allow_primary_ip=False,
        max_bounties=5,
        payout_address=_VALID_PAYOUT,
        endpoint=f"{_LOOPBACK}:6881",
        allow_loopback=True,
        forbid_bt_ip=[],
        bt_listen=f"{_LOOPBACK}:6881",
    )
    earner = SeedboxEarner.open(ns_ok, relays=(f"ws://{_LOOPBACK}:18080",), state_dir=ssd)
    try:
        key_secret = (ssd / "earn" / "identity.nsec").read_text(encoding="utf-8").strip()
        capsys.readouterr()

        # Skipped with colon containing canary RPC URL + dedup
        earner._on_progress(
            "skipped",
            {"bounty_id": "b1", "reason": f"funding check failed: {canary_rpc} {canary_exc}"},
        )
        earner._on_progress(
            "skipped",
            {"bounty_id": "b1", "reason": f"funding check failed: different tail {canary_rpc}"},
        )
        earner._on_progress(
            "skipped",
            {"bounty_id": "b1", "reason": f"coverage check failed: {canary_exc}"},
        )
        earner._on_progress("enrolled", {"bounty_id": "b1", "chain_id": 8453, "acked": True})
        earner._on_progress("answered", {"bounty_id": "b1", "challenge_id": "ch1"})

        # Error dedup: same class prints once; new class prints again
        earner._on_progress("error", {"error_class": "TimeoutError"})
        earner._on_progress("error", {"error_class": "TimeoutError"})
        earner._on_progress("error", {"error_class": "OSError"})

        # Supervisor catches exception with canary text and restarts after delay
        calls = [0]

        async def _boom(*_a: Any, **_kw: Any) -> int:
            calls[0] += 1
            if calls[0] == 1:
                raise RuntimeError(f"{canary_exc} {canary_rpc}")
            sb_fake.shutdown_event.set()
            return 0

        class _FakeSb:
            shutdown_event = asyncio.Event()

        sb_fake = _FakeSb()
        earner._restart_delay_s = 0.02
        monkeypatch.setattr(cli, "_serve_all_bounties", _boom)

        async def _run_sup() -> None:
            async with earner.running(sb_fake):  # type: ignore[arg-type]
                await asyncio.wait_for(sb_fake.shutdown_event.wait(), timeout=2.0)

        asyncio.run(_run_sup())
        assert calls[0] == 2

        cap = capsys.readouterr()
        st = earner.status()
        assert set(st.keys()) == {
            "enabled",
            "npub",
            "peer_id",
            "endpoint",
            "payout_address",
            "active_enrollments",
            "challenges_answered",
            "last_error_class",
            "last_skip_reason",
        }
        assert st["enabled"] is True
        assert st["challenges_answered"] == 1
        assert st["last_error_class"] == "RuntimeError"
        assert st["last_skip_reason"] == "coverage check failed"

        # Journal lines & dedup verified
        err_lines = cap.err.splitlines()
        assert err_lines.count("earn: skipped bounty=b1 reason=funding check failed") == 1
        assert err_lines.count("earn: skipped bounty=b1 reason=coverage check failed") == 1
        assert "earn: enrolled bounty=b1 chain=8453 relay_ack=yes" in err_lines
        assert "earn: answered bounty=b1 challenge=ch1" in err_lines
        assert err_lines.count("earn: error class=TimeoutError; seeding continues") == 1
        assert err_lines.count("earn: error class=OSError; seeding continues") == 1
        assert err_lines.count("earn: error class=RuntimeError; seeding continues") == 1

        # Zero leaks of canary RPC URL, canary exception text, or secret key anywhere!
        blob = cap.out + cap.err + json.dumps(st)
        assert canary_rpc not in blob
        assert canary_exc not in blob
        assert key_secret not in blob
        assert "nsec1" not in blob
    finally:
        earner.close()

    # 3. _cmd_seedbox with --earn --json attaches "earn" without mutating status_snapshot()
    hdd_cli, ssd_cli = tmp_path / "hdd_cli_earn", tmp_path / "ssd_cli_earn"
    hdd_cli.mkdir()
    raw_snap = {"swarms": [], "active_swarms": 0}
    seen_fp: list[str] = []

    class _OneShotSeedbox:
        def __init__(self, cfg: SeedboxConfig, **kw: Any) -> None:
            self.shutdown_event = kw.get("shutdown_event") or asyncio.Event()
            seen_fp.append(cfg.peer_fingerprint)
            assert kw.get("is_enrolled") is not None

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *_e: object) -> None:
            return None

        async def poll_once(self) -> dict[str, int]:
            self.shutdown_event.set()
            return {"synced": 0, "admitted": 0}

        def status_snapshot(self) -> dict[str, Any]:
            return dict(raw_snap)

    async def _noop_watch(*_a: Any, **_kw: Any) -> int:
        await asyncio.sleep(60.0)
        return 0

    with monkeypatch.context() as mp:
        mp.setattr(cli, "Seedbox", _OneShotSeedbox)
        mp.setattr(cli, "_serve_all_bounties", _noop_watch)
        rc = cli.main(
            [
                "seedbox",
                "--max-disk",
                "10MB",
                "--min-free",
                "0",
                "--data-dir",
                str(hdd_cli),
                "--state-dir",
                str(ssd_cli),
                "--no-dht",
                "--no-scrape",
                "--no-hf-webseed",
                "--bt-listen",
                f"{_LOOPBACK}:6881",
                "--relay",
                f"ws://{_LOOPBACK}:18080",
                "--allow-loopback",
                "--json",
                "--earn",
                "--endpoint",
                f"{_LOOPBACK}:6881",
                "--payout-address",
                _VALID_PAYOUT,
            ]
        )
    assert rc == 0
    cap_cli = capsys.readouterr()
    assert seen_fp and seen_fp[0].startswith("-SB01-")
    assert "earn" not in raw_snap
    lines_out = [ln for ln in cap_cli.out.splitlines() if ln.strip()]
    first_json = json.loads(lines_out[0])
    assert set(first_json["status"]["earn"].keys()) == {
        "enabled",
        "npub",
        "peer_id",
        "endpoint",
        "payout_address",
        "active_enrollments",
        "challenges_answered",
        "last_error_class",
        "last_skip_reason",
    }
    assert "nsec1" not in cap_cli.out and "nsec1" not in cap_cli.err
    # Lock was released by finally: earner.close()
    with WorkerLock(ssd_cli / "earn" / ".lock"):
        pass


def test_recovery_failure_reserves_capacity_reports_error_and_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """E1 + E2: persisted enrollment reserves --max-bounties 1 against competing offers and retries."""
    _clear_rpc_and_forbidden(monkeypatch)
    pub_kp = _configure_donation_env(monkeypatch)
    monkeypatch.setenv("SHARDBEE_RPC_BASE", f"http://{_LOOPBACK}:8545")
    offer_vs = [
        {"address": v.address, "nostr_pubkey": v.nostr_pubkey}
        for v in parse_public_verifiers_spec(json.loads(os.environ[PUBLIC_VERIFIERS_ENV]))
    ]
    rel_kp, now_s = KeyPair.from_hex("61" * 32), int(time.time())
    releases, offers = {}, []
    for idx, tag in enumerate(("r1", "r2")):
        d, ev, b, _, m = _make_seeded_release(
            tmp_path / "m", rel_kp, repo=f"org/{tag}", seed_tag=tag
        )
        releases[m.btmh] = (b, m, d)
        q = build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=b,
            manifest_event_id=ev.id,
            sponsor_address=ANVIL_ACCOUNTS[0][1],
            chain_id=8453,
            token="USDC",
            amount_or_atomic="10.00",
            start_at=now_s - 10 + idx,
            verifiers=offer_vs,
            threshold=2,
        )
        offers.append((q, build_donation_offer_event(pub_kp, q, created_at=now_s - 10 + idx)))
    (q1, ev_off1), (_, ev_off2) = offers

    async def _funded(*_a: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(cli, "_verify_offer_funded_onchain", _funded)
    monkeypatch.setattr(cli, "_SERVE_REGISTER_BACKOFF_S", 0.1)
    earner = SeedboxEarner.open(
        argparse.Namespace(
            earn=True,
            once=False,
            allow_primary_ip=False,
            max_bounties=1,
            payout_address=_VALID_PAYOUT,
            endpoint=f"{_LOOPBACK}:6881",
            allow_loopback=True,
            forbid_bt_ip=[],
            bt_listen=f"{_LOOPBACK}:6881",
        ),
        relays=(f"ws://{_LOOPBACK}:18080",),
        state_dir=tmp_path / "ssd_rec",
    )
    fail_resolve, fail_cov, real_cov = [False], [False], cli.verify_full_safe_coverage

    async def _resolve(offer: dict[str, Any], *, require_pieces: bool = False) -> Any:
        if not require_pieces and fail_resolve[0]:
            fail_resolve[0] = False
            raise RuntimeError("transient resolve failure")
        return releases[str(offer["btmh"])]

    def _approve(bid: str, offer: dict[str, Any], pk: str) -> tuple[bool, str]:
        earner.store.upsert_bounty_enrolment(
            bid, str(offer["btmh"]), pk, int(offer["end_at"]), False
        )
        return True, ""

    def _cov(*args: Any, **kwargs: Any) -> Any:
        if fail_cov[0]:
            fail_cov[0] = False
            raise OSError("transient read failure")
        return real_cov(*args, **kwargs)

    monkeypatch.setattr(earner, "list_eligible_btmhs", lambda: set(releases))
    monkeypatch.setattr(earner, "is_still_eligible", lambda btmh: btmh in releases)
    monkeypatch.setattr(earner, "resolve_release", _resolve)
    monkeypatch.setattr(earner, "approve_enrollment", _approve)
    monkeypatch.setattr(cli, "verify_full_safe_coverage", _cov)
    paths = ShardBeePaths(data_dir=earner.earn_dir, config_dir=earner.earn_dir)
    base_ns = {
        "now": None,
        "data_dir": None,
        "auto_enrol": True,
        "enrol_interval": 1.0,
        "max_bounties": 1,
        "endpoint": earner.endpoint,
        "payout_address": earner.payout_address,
        "rpc_url": None,
        "any_sponsor": False,
        "trusted_sponsor": None,
        "sponsor": None,
    }

    async def _run() -> None:
        async with FakeRelay() as relay:
            relay.inject_event(ev_off1)
            rc1 = await cli._serve_all_bounties(
                argparse.Namespace(watch=False, max_seconds=0, poll_interval=0.05, **base_ns),
                earner.store,
                paths,
                [relay.url],
                True,
                backend=earner,
                progress=earner._on_progress,
                emit_json=True,
            )
            assert rc1 == 0 and json.loads(capsys.readouterr().out)["serving_bounties"] == [
                q1.bounty_id
            ]

            relay.inject_event(ev_off2)
            fail_resolve[0] = fail_cov[0] = True
            rc2 = await cli._serve_all_bounties(
                argparse.Namespace(watch=True, max_seconds=2.4, poll_interval=0.05, **base_ns),
                earner.store,
                paths,
                [relay.url],
                True,
                backend=earner,
                progress=earner._on_progress,
                emit_json=True,
            )
            cap2 = capsys.readouterr()
            out2 = json.loads(cap2.out)
            assert (
                rc2 == 0 and out2["enrolled"] == [] and out2["serving_bounties"] == [q1.bounty_id]
            )
            assert earner.status()["active_enrollments"] == 1
            assert earner.status()["last_error_class"] == "OSError"
            assert "earn: error class=RuntimeError; seeding continues" in cap2.err
            assert "earn: error class=OSError; seeding continues" in cap2.err

    try:
        asyncio.run(_run())
    finally:
        earner.close()


def test_recovery_summary_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_rpc_and_forbidden(monkeypatch)
    _configure_donation_env(monkeypatch)
    monkeypatch.setenv("SHARDBEE_RPC_BASE", f"http://{_LOOPBACK}:8545")
    earner = SeedboxEarner.open(
        argparse.Namespace(
            earn=True,
            once=False,
            allow_primary_ip=False,
            max_bounties=5,
            payout_address=_VALID_PAYOUT,
            endpoint=f"{_LOOPBACK}:6881",
            allow_loopback=True,
            forbid_bt_ip=[],
            bt_listen=f"{_LOOPBACK}:6881",
        ),
        relays=(f"ws://{_LOOPBACK}:18080",),
        state_dir=tmp_path / "ssd_rec_line",
    )
    try:
        capsys.readouterr()
        earner._on_progress(
            "recovery",
            {
                "registered": 4,
                "cached": 3,
                "waiting": 1,
                "failed": 0,
                "cache_write_errors": 2,
                "bounty_id": "secret-bid",
                "path": "/var/secret/path",
                "key_material": "secret-key-canary",
            },
        )
        err = capsys.readouterr().err
        assert (
            err
            == "earn: recovery scan done registered=4 cached=3 waiting=1 failed=0 cache_write_errors=2\n"
        )
    finally:
        earner.close()
