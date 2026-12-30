"""M9 Step 8 tests: standalone keyless seedbox (hybrid + pure BT v1), fastresume, quota & eviction."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
from pathlib import Path

import pytest

from shardbee import safety
from shardbee.cli import main as cli_main
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr.keys import KeyPair
from shardbee.seedbox import (
    PrimaryIPGuardError,
    Seedbox,
    SeedboxConfig,
    SeedboxMountError,
    check_primary_ip_guard,
    parse_byte_size,
)
from shardbee.torrent.profile import (
    bencode,
    finalize_hybrid_torrent,
    hash_sources_once,
    piece_length,
)
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_hybrid_release(
    kp: KeyPair,
    repo: str,
    files_map: dict[str, bytes],
    *,
    trackers: list[str],
    created_at: int = 1_750_000_000,
    inline_torrent: bool = True,
):
    rel_paths = sorted(files_map)
    plen = piece_length(sum(len(b) for b in files_map.values()))
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        plen,
        compute_sums=True,
    )
    draft = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "files": [
            {
                "path": p,
                "size": hashed.file_sizes[p],
                "sha256": hashed.file_hashes[p],
                "role": safety.classify_file_role(p),
                "pieces_root": hashed.file_roots[p].hex(),
            }
            for p in rel_paths
        ],
        "license": "Apache-2.0",
        "ext": {},
    }
    rev = derive_native_revision(draft)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, trackers)
    tf_entry = make_torrent_file_entry(raw_t)
    if not inline_torrent:
        tf_entry = {"sha256": tf_entry["sha256"], "urls": []}
    body = {
        **draft,
        "revision": rev,
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": PROFILE_NATIVE,
                "role": "own",
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": tf_entry,
        "web_seeds": [],
        "trackers": trackers,
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body, raw_t, rev, btih, btmh


def _make_v1_torrent_and_files(
    root: Path,
    name: str,
    files_map: dict[str, bytes],
    *,
    announce: str,
    piece_len: int = 16384,
) -> tuple[bytes, str]:
    t_dir = root / name
    t_dir.mkdir(parents=True, exist_ok=True)
    file_list = []
    stream = bytearray()
    for rel, data in files_map.items():
        fpath = t_dir / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(data)
        file_list.append(
            {b"length": len(data), b"path": [p.encode("utf-8") for p in rel.split("/")]}
        )
        stream.extend(data)
    pieces = bytearray()
    for off in range(0, len(stream), piece_len):
        pieces.extend(hashlib.sha1(stream[off : off + piece_len]).digest())
    info = {
        b"name": name.encode("utf-8"),
        b"piece length": piece_len,
        b"pieces": bytes(pieces),
        b"files": file_list,
    }
    info_bytes = bencode(info)
    btih = hashlib.sha1(info_bytes).hexdigest()
    raw = bencode({b"announce": announce.encode("utf-8"), b"info": info})
    return raw, btih


def _stage_hybrid_files(root: Path, name: str, files_map: dict[str, bytes]) -> None:
    t_dir = root / name
    t_dir.mkdir(parents=True, exist_ok=True)
    for rel, data in files_map.items():
        fp = t_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(data)


def test_parse_byte_size_tb_vs_tib_and_guards(tmp_path: Path) -> None:
    assert parse_byte_size("2TB") == 2_000_000_000_000
    assert parse_byte_size("2TiB") == 2 * (1024**4)
    assert parse_byte_size("1.5GB") == 1_500_000_000
    assert parse_byte_size("512MiB") == 512 * (1024**2)
    assert parse_byte_size("1024") == 1024
    assert parse_byte_size("0", allow_zero=True) == 0

    for bad in ("", "0", "-5GB", "2XB", "abc"):
        with pytest.raises(ValueError):
            parse_byte_size(bad)

    # Primary IP guard blocks explicit forbidden IPs and unbound sessions on forbidden hosts
    _forbidden = frozenset({"198.51.100.10", "203.0.113.10"})
    with pytest.raises(PrimaryIPGuardError):
        check_primary_ip_guard(
            bt_listen="198.51.100.10:6881",
            bt_outgoing="",
            bt_announce_ip="",
            forbidden_ips=_forbidden,
            local_ips=frozenset({"127.0.0.1"}),
        )
    with pytest.raises(PrimaryIPGuardError):
        check_primary_ip_guard(
            bt_listen="0.0.0.0:6881",
            bt_outgoing="",
            bt_announce_ip="",
            forbidden_ips=_forbidden,
            local_ips=frozenset({"127.0.0.1", "203.0.113.10"}),
        )
    # Pinned to dedicated failover IP passes even when host owns primary IP
    check_primary_ip_guard(
        bt_listen="198.51.100.20:6881",
        bt_outgoing="198.51.100.20",
        bt_announce_ip="198.51.100.20",
        forbidden_ips=_forbidden,
        local_ips=frozenset({"127.0.0.1", "198.51.100.10", "198.51.100.20"}),
    )
    # Explicit override passes
    check_primary_ip_guard(
        bt_listen="198.51.100.10:6881",
        bt_outgoing="",
        bt_announce_ip="",
        allow_primary_ip=True,
        forbidden_ips=_forbidden,
        local_ips=frozenset({"198.51.100.10"}),
    )

    # Missing --data-dir mount refuses to start and does NOT auto-create the directory!
    missing_hdd = tmp_path / "unmounted-hdd"
    ssd_state = tmp_path / "ssd-state"
    sb = Seedbox(
        SeedboxConfig(
            data_dir=missing_hdd,
            state_dir=ssd_state,
            max_disk_bytes=parse_byte_size("100MB"),
            relays=(),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
        ),
        local_ips_fn=lambda: frozenset({"127.0.0.1"}),
    )
    with pytest.raises(SeedboxMountError, match="does not exist or is not mounted"):
        sb.start()
    assert not missing_hdd.exists()


def test_seedbox_keyless_hybrid_and_v1_loopback_seeding_and_fastresume(tmp_path: Path) -> None:
    trusted_kp = KeyPair.generate()
    untrusted_kp = KeyPair.generate()

    src_hybrid_dir = tmp_path / "src_hybrid"
    src_v1_dir = tmp_path / "src_v1"
    ssd_dir = tmp_path / "ssd_state"
    hdd_dir = tmp_path / "hdd_data"
    hdd_dir.mkdir()

    hybrid_files = {
        "config.json": b'{"model":"hybrid-seedbox-test"}\n',
        "weights.safetensors": b"H" * 32_768,
    }
    v1_files = {
        "config.json": b'{"model":"v1-seedbox-test"}\n',
        "model.gguf": b"V" * 32_768,
    }

    async def _run(tracker: FakeTracker) -> None:
        async with FakeRelay() as relay:
            # 1. Build & publish hybrid release + pure BT v1 magnet-only release + untrusted release
            ev_h, _b_h, raw_h, rev_h, _btih_h, btmh_h = _make_hybrid_release(
                trusted_kp, "org/hybrid-model", hybrid_files, trackers=[tracker.announce_url]
            )
            _stage_hybrid_files(src_hybrid_dir, rev_h, hybrid_files)

            raw_v1, btih_v1 = _make_v1_torrent_and_files(
                src_v1_dir, "v1-safe-model", v1_files, announce=tracker.announce_url
            )
            ev_v1, _ = build_ext_v1_manifest(
                trusted_kp,
                repo="org/v1-safe-model",
                btih=btih_v1,
                license_spdx="MIT",
                files=[],  # Magnet-only: seedbox MUST fetch metadata first!
                trackers=[tracker.announce_url],
                created_at=1_750_000_010,
            )
            ev_untrusted, _ = build_ext_v1_manifest(
                untrusted_kp,
                repo="evil/untrusted-model",
                btih="9" * 40,
                license_spdx="MIT",
                files=[],
                trackers=[tracker.announce_url],
                created_at=1_750_000_020,
            )
            relay.inject_event(ev_h)
            relay.inject_event(ev_v1)
            relay.inject_event(ev_untrusted)
            initial_relay_count = len(relay.all_events())

            # 2. Run source seeder engine serving BOTH hybrid and pure v1 on loopback
            src_eng = LibtorrentEngine(
                SessionConfig(
                    listen_interfaces="127.0.0.1:0",
                    enable_dht=False,
                    ssrf_mitigation=False,
                    allow_loopback_urls=True,
                )
            )
            src_eng.start()
            try:
                k_src_h = src_eng.add_torrent(
                    raw_h, src_hybrid_dir, trackers=[tracker.announce_url]
                )
                k_src_v1 = src_eng.add_v1_torrent(
                    raw_v1, src_v1_dir, expected_btih=btih_v1, trackers=[tracker.announce_url]
                )
                await src_eng.wait_complete(k_src_h, timeout=15.0)
                await src_eng.wait_complete(k_src_v1, timeout=15.0)
                src_port = src_eng.listen_port

                cfg = SeedboxConfig(
                    data_dir=hdd_dir,
                    state_dir=ssd_dir,
                    max_disk_bytes=parse_byte_size("10MB"),
                    min_free_bytes=0,
                    relays=(relay.url,),
                    publishers=(trusted_kp.pubkey_hex,),
                    official_publishers=frozenset({trusted_kp.pubkey_hex}),
                    bt_listen="127.0.0.1:0",
                    enable_dht=False,
                    allow_loopback=True,
                    include_primary_tracker=False,
                    extra_trackers=(tracker.announce_url,),
                    metadata_timeout_s=15.0,
                )
                hints = {btmh_h: ("127.0.0.1", src_port), btih_v1: ("127.0.0.1", src_port)}

                async with Seedbox(
                    cfg,
                    disk_free_fn=lambda _p: 100 * 1024 * 1024,
                    local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                    peer_hints=hints,
                ) as sb:
                    res = await sb.poll_once()
                    assert res["synced"] == 2  # Untrusted publisher ignored!
                    assert res["admitted"] == 2
                    assert sb.engine is not None
                    await sb.engine.wait_complete(btmh_h, timeout=20.0)
                    await sb.engine.wait_complete(btih_v1, timeout=20.0)

                    st = sb.status_snapshot()
                    assert {s["swarm_key"] for s in st["swarms"]} == {btmh_h, btih_v1}
                    assert all(s["is_finished"] for s in st["swarms"])

                    # Strictly keyless: ZERO identity.nsec files & ZERO relay EVENT publishes!
                    assert not list(tmp_path.rglob("identity.nsec"))
                    assert len(relay.all_events()) == initial_relay_count

                    # Clean SSD vs HDD separation verified!
                    assert (ssd_dir / "seedbox.sqlite3").is_file()
                    assert (ssd_dir / "metadata" / f"{btmh_h}.torrent").is_file()
                    assert (ssd_dir / "metadata" / f"{btih_v1}.torrent").is_file()
                    assert not list(ssd_dir.rglob("*.safetensors"))
                    assert not list(ssd_dir.rglob("*.gguf"))

                    assert (hdd_dir / f"btmh-{btmh_h}").is_dir()
                    assert (hdd_dir / f"btih-{btih_v1}").is_dir()
                    assert not list(hdd_dir.rglob("*.sqlite3"))
                    assert not list(hdd_dir.rglob("*.fastresume"))
            finally:
                # Shut down source seeder completely before testing restart fastresume!
                src_eng.stop()

            # Fastresume files were saved on Seedbox exit
            assert (ssd_dir / "resume" / f"{btmh_h}.fastresume").is_file()
            assert (ssd_dir / "resume" / f"{btih_v1}.fastresume").is_file()

            # 3. Restart Seedbox with ZERO peers and NO relays -> resumes BOTH swarms immediately!
            cfg_restart = SeedboxConfig(
                data_dir=hdd_dir,
                state_dir=ssd_dir,
                max_disk_bytes=parse_byte_size("10MB"),
                min_free_bytes=0,
                relays=(),
                publishers=(trusted_kp.pubkey_hex,),
                bt_listen="127.0.0.1:0",
                enable_dht=False,
                allow_loopback=True,
                include_primary_tracker=False,
            )
            async with Seedbox(
                cfg_restart,
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
            ) as sb2:
                assert sb2.engine is not None
                await sb2.engine.wait_complete(btmh_h, timeout=15.0)
                await sb2.engine.wait_complete(btih_v1, timeout=15.0)
                st2 = sb2.status_snapshot()
                assert len(st2["swarms"]) == 2
                assert all(s["is_finished"] for s in st2["swarms"])

    with FakeTracker() as tracker:
        asyncio.run(_run(tracker))


def test_seedbox_quota_reservation_pinned_protection_hysteresis_and_unsafe_rejection(
    tmp_path: Path,
) -> None:
    pub_kp = KeyPair.generate()
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()

    # Three 64 KiB hybrid releases; max_disk = 140 KiB -> fits at most 2 swarms simultaneously!
    ev1, _, _, _, _, btmh1 = _make_hybrid_release(
        pub_kp, "org/model-pinned", {"m1.safetensors": b"1" * 65_536}, trackers=[]
    )
    ev2, _, _, _, _, btmh2 = _make_hybrid_release(
        pub_kp, "org/model-evictable", {"m2.safetensors": b"2" * 65_536}, trackers=[]
    )
    ev3, _, _, _, _, btmh3 = _make_hybrid_release(
        pub_kp, "org/model-highprio", {"m3.safetensors": b"3" * 65_536}, trackers=[]
    )

    now = [1_750_000_000.0]
    # Lookup seeder count by btih: model-evictable has 50 seeders (low priority), model-highprio has 0 (high priority!)
    btih1 = json.loads(ev1.content)["torrents"][0]["btih"]
    btih2 = json.loads(ev2.content)["torrents"][0]["btih"]
    btih3 = json.loads(ev3.content)["torrents"][0]["btih"]
    seeders_map = {btih1: 100, btih2: 50, btih3: 0}

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=140_000,
            min_free_bytes=0,
            relays=(),
            publishers=(pub_kp.pubkey_hex,),
            official_publishers=frozenset({pub_kp.pubkey_hex}),
            pins=frozenset({btmh1}),  # Pin model 1 -> NEVER evicted!
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            evict_hysteresis_s=86_400.0,
        )
        async with Seedbox(
            cfg,
            clock=lambda: now[0],
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
            seeders_lookup=lambda _bs: seeders_map,
        ) as sb:
            # Admit ev1 (pinned) + ev2 (unpinned) first
            assert sb.ingest_manifest_events([ev1, ev2]) == 2
            r1 = await sb.reconcile_once()
            assert r1["admitted"] == 2
            assert r1["reserved_bytes"] == 2 * 65_536
            assert (hdd_dir / f"btmh-{btmh2}").is_dir()

            # Discover higher-priority ev3 only 1 hour later -> 24h hysteresis blocks eviction!
            assert sb.ingest_manifest_events([ev3]) == 1
            now[0] += 3600.0
            r2 = await sb.reconcile_once()
            assert r2["admitted"] == 0
            assert r2["evicted"] == 0
            assert sb.store is not None
            assert sb.store.get_swarm(btmh2) is not None
            assert sb.store.get_swarm(btmh3) is None

            # Advance past 24h hysteresis -> ev2 is evicted & physically deleted, ev1 stays pinned, ev3 admitted!
            now[0] += 86_400.0
            r3 = await sb.reconcile_once()
            assert r3["evicted"] == 1
            assert r3["admitted"] == 1
            assert not (hdd_dir / f"btmh-{btmh2}").exists()  # Physically deleted!
            assert sb.store.get_swarm(btmh1) is not None  # Pinned survivor!
            assert sb.store.get_swarm(btmh2) is None
            assert sb.store.get_swarm(btmh3) is not None
            assert sb.store.total_reserved_bytes() == 2 * 65_536

        # Unsafe pure BT v1 (.pth pickle) torrent rejected at metadata gate BEFORE allocating HDD dir!
        src_unsafe = tmp_path / "src_unsafe"
        hdd2 = tmp_path / "hdd2"
        ssd2 = tmp_path / "ssd2"
        hdd2.mkdir()
        raw_bad, btih_bad = _make_v1_torrent_and_files(
            src_unsafe,
            "mistral-legacy-pth",
            {"consolidated.00.pth": b"PK\x03\x04pickle" * 100},
            announce="http://127.0.0.1:1/announce",
        )
        ev_bad, _ = build_ext_v1_manifest(
            pub_kp,
            repo="mistralai/legacy-pth",
            btih=btih_bad,
            license_spdx="Apache-2.0",
            files=[],
            trackers=[],
            created_at=1_750_000_050,
        )
        # Seed unsafe .torrent bytes in metadata cache to verify metadata gate rejects before HDD allocation
        (ssd2 / "metadata").mkdir(parents=True)
        (ssd2 / "metadata" / f"{btih_bad}.torrent").write_bytes(raw_bad)
        cfg2 = SeedboxConfig(
            data_dir=hdd2,
            state_dir=ssd2,
            max_disk_bytes=10 * 1024 * 1024,
            min_free_bytes=0,
            relays=(),
            publishers=(pub_kp.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg2,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb_bad:
            assert sb_bad.ingest_manifest_events([ev_bad]) == 1
            rb = await sb_bad.reconcile_once()
            assert rb["admitted"] == 0
            assert rb["skipped"] == 1
            assert list(hdd2.iterdir()) == []  # ZERO weight directory allocated on HDD!

    asyncio.run(_run())


def test_seedbox_cli_once_and_deploy_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hdd = tmp_path / "hdd"
    ssd = tmp_path / "ssd"
    hdd.mkdir()
    rc = cli_main(
        [
            "seedbox",
            "--max-disk",
            "1GB",
            "--min-free",
            "0",
            "--data-dir",
            str(hdd),
            "--state-dir",
            str(ssd),
            "--no-relays",
            "--no-dht",
            "--bt-listen",
            "127.0.0.1:0",
            "--allow-loopback",
            "--allow-primary-ip",
            "--once",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"]["max_disk_bytes"] == 1_000_000_000
    assert out["status"]["data_dir"] == str(hdd)
    assert out["status"]["state_dir"] == str(ssd)
    assert not list(tmp_path.rglob("identity.nsec"))

    svc = (REPO_ROOT / "deploy" / "seedbox" / "shardbee-seedbox.service").read_text(
        encoding="utf-8"
    )
    assert "RequiresMountsFor=" in svc
    assert "KillSignal=SIGINT" in svc
    assert "shardbee seedbox" in svc
    assert "EnvironmentFile=-/etc/shardbee/seedbox.env" in svc

    doc = (REPO_ROOT / "docs" / "seedbox.md").read_text(encoding="utf-8")
    assert "--max-disk" in doc and "TiB" in doc and "TB" in doc
    assert "10001:10001" in doc and "--require-mount" in doc
    assert "SHARDBEE_FORBIDDEN_BT_IPS" in doc and "--forbid-bt-ip" in doc


def test_seedbox_non_inline_hybrid_bep9_admission(tmp_path: Path) -> None:
    """Finding #1: hybrid release without inline_b64 is admitted via BEP 9 (check_torrent_sha=False)."""
    kp = KeyPair.generate()
    src_dir = tmp_path / "src"
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()
    files_map = {"config.json": b'{"bep9":true}\n', "model.safetensors": b"M" * 32_768}

    async def _run(tracker: FakeTracker) -> None:
        ev, _body, raw_t, rev, _btih, btmh = _make_hybrid_release(
            kp,
            "org/non-inline-hybrid",
            files_map,
            trackers=[tracker.announce_url],
            inline_torrent=False,
        )
        _stage_hybrid_files(src_dir, rev, files_map)
        src_eng = LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                enable_dht=False,
                ssrf_mitigation=False,
                allow_loopback_urls=True,
            )
        )
        src_eng.start()
        try:
            k_src = src_eng.add_torrent(raw_t, src_dir, trackers=[tracker.announce_url])
            await src_eng.wait_complete(k_src, timeout=15.0)
            cfg = SeedboxConfig(
                data_dir=hdd_dir,
                state_dir=ssd_dir,
                max_disk_bytes=parse_byte_size("10MB"),
                min_free_bytes=0,
                relays=(),
                publishers=(kp.pubkey_hex,),
                bt_listen="127.0.0.1:0",
                enable_dht=False,
                allow_loopback=True,
                include_primary_tracker=False,
                extra_trackers=(tracker.announce_url,),
                metadata_timeout_s=15.0,
            )
            async with Seedbox(
                cfg,
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                peer_hints={btmh: ("127.0.0.1", src_eng.listen_port)},
            ) as sb:
                assert sb.ingest_manifest_events([ev]) == 1
                res = await sb.poll_once()
                assert res["admitted"] == 1
                assert sb.engine is not None
                await sb.engine.wait_complete(btmh, timeout=20.0)
                assert (ssd_dir / "resume" / f"{btmh}.fastresume").is_file()
        finally:
            src_eng.stop()

    with FakeTracker() as tracker:
        asyncio.run(_run(tracker))


def test_seedbox_out_of_root_save_dir_refused_on_restore_and_delete(tmp_path: Path) -> None:
    """Finding #3: tampered out-of-root save_path in seedbox.sqlite3 is refused on restore & delete."""
    from shardbee.seedbox import SeedboxStore

    kp = KeyPair.generate()
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    victim_dir = tmp_path / "victim_outside"
    hdd_dir.mkdir()
    victim_dir.mkdir()
    sentinel = victim_dir / "keep.txt"
    sentinel.write_text("precious", encoding="utf-8")

    _ev_act, body_act, raw_act, _, btih_act, btmh_act = _make_hybrid_release(
        kp, "org/tamper-active", {"a.safetensors": b"A" * 16_384}, trackers=[]
    )
    _ev_evict, body_evict, _, _, btih_evict, btmh_evict = _make_hybrid_release(
        kp, "org/tamper-evict", {"b.safetensors": b"B" * 16_384}, trackers=[]
    )
    (ssd_dir / "metadata").mkdir(parents=True)
    (ssd_dir / "metadata" / f"{btmh_act}.torrent").write_bytes(raw_act)
    with SeedboxStore(ssd_dir / "seedbox.sqlite3") as st:
        st.upsert_swarm(
            swarm_key=btmh_act,
            release_kind="hybrid",
            btih=btih_act,
            btmh=btmh_act,
            pubkey=kp.pubkey_hex,
            repo="org/tamper-active",
            revision=body_act["revision"],
            save_path=str(victim_dir),
            total_wanted=16_384,
            pinned=False,
            official=False,
            seeders=None,
            state="active",
            admitted_at=1_750_000_000.0,
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_act,
        )
        st.upsert_swarm(
            swarm_key=btmh_evict,
            release_kind="hybrid",
            btih=btih_evict,
            btmh=btmh_evict,
            pubkey=kp.pubkey_hex,
            repo="org/tamper-evict",
            revision=body_evict["revision"],
            save_path=str(victim_dir),
            total_wanted=16_384,
            pinned=False,
            official=False,
            seeders=None,
            state="evicting",
            admitted_at=1_750_000_000.0,
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_evict,
        )

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            # Out-of-root active row refused on restore, and out-of-root evicting row NOT deleted!
            assert not sb.engine.has_torrent(btmh_act)
            assert sentinel.is_file()
            with pytest.raises(SeedboxMountError, match="out-of-root"):
                await sb._evict_swarm_and_wait_physical_delete(sb.store.get_swarm(btmh_act))
            assert sentinel.is_file()

    asyncio.run(_run())


def test_seedbox_restore_auth_quota_corrupt_fastresume_and_bad_tokenizer(tmp_path: Path) -> None:
    """Finding #4: revoked publisher, tightened max_disk, corrupt fastresume, and bad tokenizer.model.v3."""
    from shardbee.seedbox import SeedboxStore

    kp_ok = KeyPair.generate()
    kp_revoked = KeyPair.generate()
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()

    # 1. Revoked publisher + tightened quota + corrupt fastresume recovery
    _ev_rev, body_rev, raw_rev, _, btih_rev, btmh_rev = _make_hybrid_release(
        kp_revoked, "org/revoked", {"r.safetensors": b"R" * 32_768}, trackers=[]
    )
    _ev_ok, body_ok, raw_ok, rev_ok, btih_ok, btmh_ok = _make_hybrid_release(
        kp_ok, "org/corrupt-res", {"o.safetensors": b"O" * 32_768}, trackers=[]
    )
    _ev_big, body_big, raw_big, _, btih_big, btmh_big = _make_hybrid_release(
        kp_ok, "org/too-big-inc", {"b.safetensors": b"B" * 65_536}, trackers=[]
    )

    (ssd_dir / "metadata").mkdir(parents=True)
    (ssd_dir / "resume").mkdir(parents=True)
    (ssd_dir / "metadata" / f"{btmh_rev}.torrent").write_bytes(raw_rev)
    (ssd_dir / "metadata" / f"{btmh_ok}.torrent").write_bytes(raw_ok)
    (ssd_dir / "metadata" / f"{btmh_big}.torrent").write_bytes(raw_big)
    # Write garbage corrupt fastresume for btmh_ok!
    (ssd_dir / "resume" / f"{btmh_ok}.fastresume").write_bytes(b"not-valid-bencode!!!")
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_ok}", rev_ok, {"o.safetensors": b"O" * 32_768})

    with SeedboxStore(ssd_dir / "seedbox.sqlite3") as st:
        for k, bth, btm, pk, repo, bdy, wanted in (
            (btmh_rev, btih_rev, btmh_rev, kp_revoked.pubkey_hex, "org/revoked", body_rev, 32_768),
            (btmh_ok, btih_ok, btmh_ok, kp_ok.pubkey_hex, "org/corrupt-res", body_ok, 32_768),
            (btmh_big, btih_big, btmh_big, kp_ok.pubkey_hex, "org/too-big-inc", body_big, 65_536),
        ):
            st.upsert_swarm(
                swarm_key=k,
                release_kind="hybrid",
                btih=bth,
                btmh=btm,
                pubkey=pk,
                repo=repo,
                revision=bdy["revision"],
                save_path=str(hdd_dir / f"btmh-{k}"),
                total_wanted=wanted,
                pinned=False,
                official=False,
                seeders=None,
                state="active",
                admitted_at=1_750_000_000.0,
                updated_at=1_750_000_000.0,
                trackers=[],
                body=bdy,
            )

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=50_000,  # Fits btmh_ok (32 KiB) ONLY, blocks incomplete btmh_big (64 KiB)!
            min_free_bytes=0,
            relays=(),
            publishers=(kp_ok.pubkey_hex,),  # kp_revoked removed!
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            assert not sb.engine.has_torrent(btmh_rev)  # Revoked publisher NOT resumed
            assert sb.engine.has_torrent(btmh_ok)  # Corrupt fastresume recovered via metadata!
            assert not sb.engine.has_torrent(
                btmh_big
            )  # Tightened max_disk blocked incomplete restore!
            await sb.engine.wait_complete(btmh_ok, timeout=15.0)

        # 2. Invalid tokenizer.model.v3 payload (ZIP/pickle magic) stopped & marked broken after completion
        ssd2, hdd2 = tmp_path / "ssd_tok", tmp_path / "hdd_tok"
        hdd2.mkdir()
        bad_tok_files = {
            "weights.safetensors": b"W" * 16_384,
            "tokenizer.model.v3": b"PK\x03\x04not-a-protobuf-pickle",
        }
        ev_tok, _body_tok, raw_tok, rev_tok, _btih_tok, btmh_tok = _make_hybrid_release(
            kp_ok, "org/bad-tok", bad_tok_files, trackers=[]
        )
        _stage_hybrid_files(hdd2 / f"btmh-{btmh_tok}", rev_tok, bad_tok_files)
        (ssd2 / "metadata").mkdir(parents=True)
        (ssd2 / "metadata" / f"{btmh_tok}.torrent").write_bytes(raw_tok)
        cfg2 = SeedboxConfig(
            data_dir=hdd2,
            state_dir=ssd2,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp_ok.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg2,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb2:
            assert sb2.ingest_manifest_events([ev_tok]) == 1
            await sb2.reconcile_once()
            assert sb2.engine is not None and sb2.store is not None
            await sb2.engine.wait_complete(btmh_tok, timeout=15.0)
            await sb2.save_all_resume_data()
            assert not sb2.engine.has_torrent(btmh_tok)
            row_tok = sb2.store.get_swarm(btmh_tok)
            assert row_tok is not None and row_tok["state"] == "broken"
            assert sb2.store.total_reserved_bytes() == int(row_tok["total_wanted"])

    asyncio.run(_run())


def test_seedbox_periodic_fastresume_backoff_and_interruptible_shutdown(tmp_path: Path) -> None:
    """Finding #5: poll_once saves fastresume, failed magnets back off, shutdown interrupts wait_metadata."""
    import time

    kp = KeyPair.generate()
    ssd_dir = tmp_path / "ssd"
    hdd_dir = tmp_path / "hdd"
    hdd_dir.mkdir()
    now = [1_750_000_000.0]

    # Dead magnet with no peers (metadata fetch will time out)
    dead_btih = "d" * 40
    ev_dead, _ = build_ext_v1_manifest(
        kp, repo="org/dead-magnet", btih=dead_btih, license_spdx="MIT", files=[], trackers=[]
    )
    ev_live, _, _, _rev_live, _, btmh_live = _make_hybrid_release(
        kp, "org/live-inline", {"w.safetensors": b"L" * 16_384}, trackers=[]
    )

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            metadata_timeout_s=0.15,
            metadata_backoff_s=900.0,
        )
        async with Seedbox(
            cfg,
            clock=lambda: now[0],
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.ingest_manifest_events([ev_live, ev_dead]) == 2
            res1 = await sb.poll_once()
            assert res1["admitted"] == 1 and res1["saved_resume"] == 1
            assert (ssd_dir / "resume" / f"{btmh_live}.fastresume").is_file()

            # Dead magnet recorded last_meta_fail_at -> second poll skips it immediately (zero timeout wait)!
            assert sb.store is not None
            disc = {r["swarm_key"]: r for r in sb.store.list_discovered()}
            assert disc[dead_btih]["last_meta_fail_at"] is not None
            t0 = time.monotonic()
            res2 = await sb.reconcile_once()
            assert res2["skipped"] == 1
            assert (time.monotonic() - t0) < 0.1

        # Interruptible shutdown cuts short a long 30s metadata wait cleanly (< 1s)!
        cfg_long = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=tmp_path / "ssd_shut",
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            metadata_timeout_s=30.0,
        )
        async with Seedbox(
            cfg_long,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb_shut:
            assert sb_shut.ingest_manifest_events([ev_dead]) == 1

            async def _trigger_stop() -> None:
                await asyncio.sleep(0.1)
                sb_shut.shutdown_event.set()

            t0 = time.monotonic()
            stop_t = asyncio.create_task(_trigger_stop())
            await sb_shut.reconcile_once()
            await stop_t
            assert (time.monotonic() - t0) < 2.0

    asyncio.run(_run())


def test_seedbox_round2_restore_quota_and_revoked_eviction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 2 #1: incomplete min_free restore, completed-first tightened max_disk cleanup, revoked eviction protection & runtime error isolation."""
    import shutil

    from shardbee.seedbox import SeedboxStore

    kp_ok = KeyPair.generate()
    kp_rev = KeyPair.generate()

    # (a) Incomplete swarm restores cleanly even when disk_free < wanted + min_free (already-admitted),
    # and _pending_unwritten_bytes skips unloaded swarms.
    ssd_a, hdd_a = tmp_path / "ssd_a", tmp_path / "hdd_a"
    hdd_a.mkdir()
    _, body_inc, raw_inc, _, btih_inc, btmh_inc = _make_hybrid_release(
        kp_ok, "org/inc-low-free", {"a.safetensors": b"A" * 32_768}, trackers=[]
    )
    _, body_rev_a, raw_rev_a, _, btih_rev_a, btmh_rev_a = _make_hybrid_release(
        kp_rev, "org/rev-unloaded", {"r.safetensors": b"R" * 32_768}, trackers=[]
    )
    (ssd_a / "metadata").mkdir(parents=True)
    (ssd_a / "metadata" / f"{btmh_inc}.torrent").write_bytes(raw_inc)
    (ssd_a / "metadata" / f"{btmh_rev_a}.torrent").write_bytes(raw_rev_a)
    with SeedboxStore(ssd_a / "seedbox.sqlite3") as st:
        st.upsert_swarm(
            swarm_key=btmh_inc,
            release_kind="hybrid",
            btih=btih_inc,
            btmh=btmh_inc,
            pubkey=kp_ok.pubkey_hex,
            repo="org/inc-low-free",
            revision=body_inc["revision"],
            save_path=str(hdd_a / f"btmh-{btmh_inc}"),
            total_wanted=32_768,
            pinned=False,
            official=False,
            seeders=None,
            state="active",
            admitted_at=1_750_000_000.0,
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_inc,
        )
        st.upsert_swarm(
            swarm_key=btmh_rev_a,
            release_kind="hybrid",
            btih=btih_rev_a,
            btmh=btmh_rev_a,
            pubkey=kp_rev.pubkey_hex,
            repo="org/rev-unloaded",
            revision=body_rev_a["revision"],
            save_path=str(hdd_a / f"btmh-{btmh_rev_a}"),
            total_wanted=32_768,
            pinned=False,
            official=False,
            seeders=None,
            state="active",
            admitted_at=1_750_000_000.0,
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_rev_a,
        )

    async def _run_a() -> None:
        cfg_a = SeedboxConfig(
            data_dir=hdd_a,
            state_dir=ssd_a,
            max_disk_bytes=100_000,
            min_free_bytes=90_000,
            relays=(),
            publishers=(kp_ok.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        # disk_free (50_000) < wanted (32_768) + min_free (90_000) -> MUST still restore incomplete!
        async with Seedbox(
            cfg_a,
            disk_free_fn=lambda _p: 50_000,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None
            assert sb.engine.has_torrent(btmh_inc)
            assert not sb.engine.has_torrent(btmh_rev_a)
            # Unloaded btmh_rev_a is NOT counted in _pending_unwritten_bytes!
            assert sb._pending_unwritten_bytes() <= 32_768

    asyncio.run(_run_a())

    # (b) Tightened --max-disk counts completed swarms FIRST regardless of admitted_at order,
    # and cleans up over-quota incomplete rows (no stranded unloaded active row).
    ssd_b, hdd_b = tmp_path / "ssd_b", tmp_path / "hdd_b"
    hdd_b.mkdir()
    _, body_early_inc, raw_early_inc, _, btih_ei, btmh_ei = _make_hybrid_release(
        kp_ok, "org/early-inc", {"e.safetensors": b"E" * 32_768}, trackers=[]
    )
    _, body_late_done, raw_late_done, rev_ld, btih_ld, btmh_ld = _make_hybrid_release(
        kp_ok, "org/late-done", {"d.safetensors": b"D" * 32_768}, trackers=[]
    )
    (ssd_b / "metadata").mkdir(parents=True)
    (ssd_b / "metadata" / f"{btmh_ei}.torrent").write_bytes(raw_early_inc)
    (ssd_b / "metadata" / f"{btmh_ld}.torrent").write_bytes(raw_late_done)
    early_dir = hdd_b / f"btmh-{btmh_ei}"
    early_dir.mkdir()
    (early_dir / "partial.bin").write_bytes(b"partial")
    _stage_hybrid_files(hdd_b / f"btmh-{btmh_ld}", rev_ld, {"d.safetensors": b"D" * 32_768})
    with SeedboxStore(ssd_b / "seedbox.sqlite3") as st:
        st.upsert_swarm(
            swarm_key=btmh_ei,
            release_kind="hybrid",
            btih=btih_ei,
            btmh=btmh_ei,
            pubkey=kp_ok.pubkey_hex,
            repo="org/early-inc",
            revision=body_early_inc["revision"],
            save_path=str(early_dir),
            total_wanted=32_768,
            pinned=False,
            official=False,
            seeders=None,
            state="active",
            admitted_at=1_750_000_000.0,  # Earlier admitted_at!
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_early_inc,
        )
        st.upsert_swarm(
            swarm_key=btmh_ld,
            release_kind="hybrid",
            btih=btih_ld,
            btmh=btmh_ld,
            pubkey=kp_ok.pubkey_hex,
            repo="org/late-done",
            revision=body_late_done["revision"],
            save_path=str(hdd_b / f"btmh-{btmh_ld}"),
            total_wanted=32_768,
            pinned=False,
            official=False,
            seeders=None,
            state="active",
            admitted_at=1_750_001_000.0,  # Later admitted_at, but completed!
            updated_at=1_750_001_000.0,
            trackers=[],
            body=body_late_done,
        )
        st.mark_swarm_completed(btmh_ld, completed_at=1_750_001_500.0)

    async def _run_b() -> None:
        cfg_b = SeedboxConfig(
            data_dir=hdd_b,
            state_dir=ssd_b,
            max_disk_bytes=40_000,  # Fits ONLY 1 of the two 32 KiB swarms
            min_free_bytes=0,
            relays=(),
            publishers=(kp_ok.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg_b,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            assert sb.engine.has_torrent(btmh_ld)  # Completed swarm restored FIRST!
            assert not sb.engine.has_torrent(btmh_ei)
            assert sb.store.get_swarm(btmh_ei) is None  # Cleanly deleted, NOT stranded active!
            assert not early_dir.exists()

    asyncio.run(_run_b())

    # (c) Revoked publisher is NEVER selected by eviction (startup or runtime) even under disk pressure,
    # and runtime eviction OSError is isolated cleanly without crashing poll_once().
    ssd_c, hdd_c = tmp_path / "ssd_c", tmp_path / "hdd_c"
    hdd_c.mkdir()
    _, body_rev_act, raw_rev_act, _, btih_ra, btmh_ra = _make_hybrid_release(
        kp_rev, "org/rev-keep-act", {"ra.safetensors": b"R" * 32_768}, trackers=[]
    )
    _, body_rev_ev, _, _, btih_re, btmh_re = _make_hybrid_release(
        kp_rev, "org/rev-keep-ev", {"re.safetensors": b"E" * 16_384}, trackers=[]
    )
    ev_new_hi, _, _, _, _, btmh_hi = _make_hybrid_release(
        kp_ok, "org/hi-prio", {"h.safetensors": b"H" * 32_768}, trackers=[]
    )
    _, body_ok_old, raw_ok_old, _, btih_oo, btmh_oo = _make_hybrid_release(
        kp_ok, "org/ok-old-evict", {"o.safetensors": b"O" * 32_768}, trackers=[]
    )
    (ssd_c / "metadata").mkdir(parents=True)
    (ssd_c / "metadata" / f"{btmh_ra}.torrent").write_bytes(raw_rev_act)
    (ssd_c / "metadata" / f"{btmh_oo}.torrent").write_bytes(raw_ok_old)
    rev_act_dir = hdd_c / f"btmh-{btmh_ra}"
    rev_ev_dir = hdd_c / f"btmh-{btmh_re}"
    ok_old_dir = hdd_c / f"btmh-{btmh_oo}"
    for d in (rev_act_dir, rev_ev_dir, ok_old_dir):
        d.mkdir()
        (d / "payload.bin").write_bytes(b"keep")
    with SeedboxStore(ssd_c / "seedbox.sqlite3") as st:
        st.upsert_swarm(
            swarm_key=btmh_ra,
            release_kind="hybrid",
            btih=btih_ra,
            btmh=btmh_ra,
            pubkey=kp_rev.pubkey_hex,
            repo="org/rev-keep-act",
            revision=body_rev_act["revision"],
            save_path=str(rev_act_dir),
            total_wanted=32_768,
            pinned=False,
            official=False,
            seeders=99,
            state="active",
            admitted_at=1_700_000_000.0,
            updated_at=1_700_000_000.0,
            trackers=[],
            body=body_rev_act,
        )
        st.upsert_swarm(
            swarm_key=btmh_re,
            release_kind="hybrid",
            btih=btih_re,
            btmh=btmh_re,
            pubkey=kp_rev.pubkey_hex,
            repo="org/rev-keep-ev",
            revision=body_rev_ev["revision"],
            save_path=str(rev_ev_dir),
            total_wanted=16_384,
            pinned=False,
            official=False,
            seeders=99,
            state="evicting",
            admitted_at=1_700_000_000.0,
            updated_at=1_700_000_000.0,
            trackers=[],
            body=body_rev_ev,
        )
        st.upsert_swarm(
            swarm_key=btmh_oo,
            release_kind="hybrid",
            btih=btih_oo,
            btmh=btmh_oo,
            pubkey=kp_ok.pubkey_hex,
            repo="org/ok-old-evict",
            revision=body_ok_old["revision"],
            save_path=str(ok_old_dir),
            total_wanted=32_768,
            pinned=False,
            official=False,
            seeders=50,
            state="active",
            admitted_at=1_700_000_000.0,
            updated_at=1_700_000_000.0,
            trackers=[],
            body=body_ok_old,
        )
        st.mark_swarm_completed(btmh_oo, completed_at=1_700_000_100.0)

    async def _run_c() -> None:
        cfg_c = SeedboxConfig(
            data_dir=hdd_c,
            state_dir=ssd_c,
            max_disk_bytes=82_000,  # Already full with rev_act + rev_ev + ok_old
            min_free_bytes=0,
            relays=(),
            publishers=(kp_ok.pubkey_hex,),
            official_publishers=frozenset({kp_ok.pubkey_hex}),
            pins=frozenset({btmh_hi}),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            evict_hysteresis_s=60.0,
        )
        async with Seedbox(
            cfg_c,
            clock=lambda: 1_750_000_000.0,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.store is not None
            # Startup crash-eviction MUST NOT delete revoked publisher's evicting dir!
            assert (rev_ev_dir / "payload.bin").is_file()
            assert sb.store.get_swarm(btmh_re) is not None
            # Simulate OSError when deleting ok_old_dir -> poll_once MUST NOT crash, keeps evicting state!
            orig_rmtree = shutil.rmtree

            def _boom_rmtree(path: object, *args: object, **kwargs: object) -> None:
                if Path(str(path)).resolve() == ok_old_dir.resolve():
                    raise OSError("simulated EIO during rmtree")
                orig_rmtree(path, *args, **kwargs)  # type: ignore[arg-type]

            monkeypatch.setattr(shutil, "rmtree", _boom_rmtree)
            assert sb.ingest_manifest_events([ev_new_hi]) == 1
            res = await sb.poll_once()
            assert res["admitted"] == 0 and res["skipped"] == 1
            # Revoked publisher active dir is STILL untouched and active (never chosen for eviction)!
            assert (rev_act_dir / "payload.bin").is_file()
            row_ra = sb.store.get_swarm(btmh_ra)
            assert row_ra is not None and row_ra["state"] == "active"
            row_oo = sb.store.get_swarm(btmh_oo)
            assert row_oo is not None and row_oo["state"] == "evicting"

    asyncio.run(_run_c())


def test_seedbox_round2_starvation_enriched_ext_and_cancel(tmp_path: Path) -> None:
    """Round 2 #2: dead magnets don't starve never-attempted candidates, mismatched enriched ext-btv1 rejected, CancelledError re-raised."""
    kp = KeyPair.generate()
    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()
    now = [1_750_000_000.0]

    # 2 dead magnets with higher seeders priority (seeders=0) vs 1 live never-attempted (seeders=5)
    dead1_btih = "1" * 40
    dead2_btih = "2" * 40
    ev_d1, _ = build_ext_v1_manifest(
        kp, repo="org/dead-1", btih=dead1_btih, license_spdx="MIT", files=[], trackers=[]
    )
    ev_d2, _ = build_ext_v1_manifest(
        kp, repo="org/dead-2", btih=dead2_btih, license_spdx="MIT", files=[], trackers=[]
    )
    live_src_dir = tmp_path / "live_src"
    live_raw, live_btih = _make_v1_torrent_and_files(
        live_src_dir,
        "live-v1",
        {"w.safetensors": b"L" * 16_384},
        announce="",
    )
    ev_live, _ = build_ext_v1_manifest(
        kp,
        repo="org/live-v1",
        btih=live_btih,
        license_spdx="MIT",
        files=[{"path": "w.safetensors", "size": 16_384, "role": "weights"}],
        trackers=[],
    )
    # Enriched ext-btv1 manifest whose declared files DO NOT match the actual v1 .torrent bytes!
    bad_raw, bad_btih = _make_v1_torrent_and_files(
        tmp_path / "bad_src",
        "real-name",
        {"actual.safetensors": b"Z" * 16_384},
        announce="",
    )
    ev_mismatch, _ = build_ext_v1_manifest(
        kp,
        repo="org/mismatch-v1",
        btih=bad_btih,
        license_spdx="MIT",
        files=[{"path": "claimed.safetensors", "size": 16_384, "role": "weights"}],
        trackers=[],
    )

    async def _run() -> None:
        src_eng = LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                enable_dht=False,
                enable_lsd=False,
                enable_upnp=False,
                enable_natpmp=False,
                enable_utp=False,
                ssrf_mitigation=False,
                allow_loopback_urls=True,
            )
        )
        src_eng.start()
        try:
            src_eng.add_v1_torrent(
                live_raw, live_src_dir, expected_btih=live_btih, trackers=[], require_all_safe=True
            )
            await src_eng.wait_complete(live_btih, timeout=15.0)
            cfg = SeedboxConfig(
                data_dir=hdd_dir,
                state_dir=ssd_dir,
                max_disk_bytes=parse_byte_size("10MB"),
                min_free_bytes=0,
                relays=(),
                publishers=(kp.pubkey_hex,),
                official_publishers=frozenset({kp.pubkey_hex}),
                bt_listen="127.0.0.1:0",
                enable_dht=False,
                allow_loopback=True,
                include_primary_tracker=False,
                metadata_timeout_s=0.15,
                metadata_backoff_s=10.0,
                max_meta_attempts_per_poll=1,
            )
            seeders_map = {dead1_btih: 0, dead2_btih: 0, live_btih: 5}
            async with Seedbox(
                cfg,
                clock=lambda: now[0],
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                seeders_lookup=lambda _ihs: seeders_map,
                peer_hints={live_btih: ("127.0.0.1", src_eng.listen_port)},
            ) as sb:
                assert sb.store is not None and sb.engine is not None
                assert sb.ingest_manifest_events([ev_d1, ev_d2, ev_live]) == 3

                # Poll 1: attempts dead1 (seeders=0), fails and records last_meta_fail_at
                await sb.reconcile_once()
                # Advance clock PAST metadata_backoff_s so dead1 is eligible again!
                now[0] += 100.0
                # Poll 2: never-attempted dead2 MUST be tried ahead of dead1 retry!
                await sb.reconcile_once()
                disc2 = {r["swarm_key"]: r for r in sb.store.list_discovered()}
                assert disc2[dead2_btih]["last_meta_fail_at"] is not None

                # Advance clock PAST backoff again -> never-attempted live_btih MUST fetch via BEP 9 ahead of dead1/dead2!
                now[0] += 100.0
                sb.config = SeedboxConfig(
                    **{**cfg.__dict__, "metadata_timeout_s": 10.0},
                )
                res3 = await sb.reconcile_once()
                assert res3["admitted"] == 1
                assert sb.store.get_swarm(live_btih) is not None

                # Enriched ext-btv1 file-list mismatch rejected even when btih matches!
                assert sb.ingest_manifest_events([ev_mismatch]) == 1
                (ssd_dir / "metadata" / f"{bad_btih}.torrent").write_bytes(bad_raw)
                disc_m = {r["swarm_key"]: r for r in sb.store.list_discovered()}[bad_btih]
                assert await sb._fetch_and_validate_metadata(disc_m) is None

                # _wait_metadata_interruptible re-raises CancelledError cleanly!
                mkey, tok = sb.engine.acquire_metadata_handle(
                    f"magnet:?xt=urn:btih:{dead1_btih}", sb.metadata_tmp_dir, trackers=[]
                )
                try:
                    t = asyncio.create_task(sb._wait_metadata_interruptible(mkey))
                    await asyncio.sleep(0.02)
                    t.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await t
                finally:
                    sb.engine.release_metadata_handle(mkey, tok)
        finally:
            src_eng.stop()

    asyncio.run(_run())


def test_seedbox_round2_mixed_case_tokenizer_and_fail_closed(tmp_path: Path) -> None:
    """Round 2 #3: mixed-case Tokenizer.Model.v3 invalid protobuf stopped & missing expected tokenizer fails closed."""
    kp = KeyPair.generate()
    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()

    # 1. Mixed-case Tokenizer.Model.v3 with ZIP/pickle payload
    bad_files = {
        "weights.safetensors": b"W" * 16_384,
        "Tokenizer.Model.v3": b"PK\x03\x04mixed-case-evil",
    }
    ev_mc, _, raw_mc, rev_mc, _, btmh_mc = _make_hybrid_release(
        kp, "org/mixed-tok", bad_files, trackers=[]
    )
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_mc}", rev_mc, bad_files)

    # 2. Missing expected tokenizer file on disk fails closed
    valid_proto = b"\x0a\x04test"  # Minimal valid protobuf wire bytes
    ev_miss, _, raw_miss, rev_miss, _, btmh_miss = _make_hybrid_release(
        kp,
        "org/missing-tok",
        {"weights.safetensors": b"M" * 16_384, "tokenizer.model": valid_proto},
        trackers=[],
    )
    _stage_hybrid_files(
        hdd_dir / f"btmh-{btmh_miss}",
        rev_miss,
        {"weights.safetensors": b"M" * 16_384, "tokenizer.model": valid_proto},
    )

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            assert sb.ingest_manifest_events([ev_mc, ev_miss]) == 2
            await sb.reconcile_once()
            await sb.engine.wait_complete(btmh_mc, timeout=15.0)
            await sb.engine.wait_complete(btmh_miss, timeout=15.0)

            # Delete tokenizer.model on disk before completion validation -> MUST fail closed!
            tok_on_disk = hdd_dir / f"btmh-{btmh_miss}" / rev_miss / "tokenizer.model"
            tok_on_disk.unlink()

            await sb.save_all_resume_data()
            assert not sb.engine.has_torrent(btmh_mc)
            assert not sb.engine.has_torrent(btmh_miss)
            assert sb.store.get_swarm(btmh_mc)["state"] == "broken"
            assert sb.store.get_swarm(btmh_miss)["state"] == "broken"

    asyncio.run(_run())


def test_seedbox_round2_tracker_break_and_relay_pagination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 2 #7: tracker lookup breaks on first failure / respects shutdown_event; relay sync preserves same-second boundary."""
    from shardbee import seedbox as sb_mod
    from shardbee.seedbox import make_primary_tracker_seeders_lookup

    calls: list[int] = []

    def _boom_scrape(*_args: object, **_kwargs: object) -> dict[bytes, object]:
        calls.append(1)
        raise OSError("tracker offline")

    monkeypatch.setattr(sb_mod, "fetch_scrape_batch", _boom_scrape)
    btihs = [f"{i:040x}" for i in range(120)]  # > 1 batch (batch size 50 -> 3 batches)
    lookup = make_primary_tracker_seeders_lookup(allow_loopback=True)
    assert lookup(btihs) == {}
    assert len(calls) == 1  # Broke immediately on first batch failure!

    # Respects already-set shutdown_event (0 calls)
    stop_ev = asyncio.Event()
    stop_ev.set()
    lookup_stop = make_primary_tracker_seeders_lookup(allow_loopback=True, shutdown_event=stop_ev)
    assert lookup_stop(btihs) == {}
    assert len(calls) == 1

    # sync_relays_once continues when _trunc=True and steps until=min_ts without skipping same-second events
    kp = KeyPair.generate()
    ev1, _ = build_ext_v1_manifest(
        kp, repo="org/p1", btih="a" * 40, license_spdx="MIT", created_at=1_750_000_100
    )
    ev2, _ = build_ext_v1_manifest(
        kp, repo="org/p2", btih="b" * 40, license_spdx="MIT", created_at=1_750_000_100
    )
    seen_untils: list[int | None] = []

    class _StubPool:
        def __init__(self, *_a: object, **_kw: object) -> None:
            self.n = 0

        async def __aenter__(self) -> _StubPool:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

        async def query_bounded(self, filters: list[dict[str, object]]) -> tuple[object, ...]:
            seen_untils.append(filters[0].get("until"))  # type: ignore[arg-type]
            self.n += 1
            if self.n == 1:
                return [(ev1, 1.0)], 1, True, 100  # Truncated page (<500 items, _trunc=True!)
            if self.n == 2:
                return [(ev1, 1.0), (ev2, 1.0)], 1, False, 200
            return [], 1, False, 0

    monkeypatch.setattr(sb_mod, "RelayPool", _StubPool)

    async def _run_sync() -> None:
        hdd = tmp_path / "hdd_sync"
        hdd.mkdir()
        cfg = SeedboxConfig(
            data_dir=hdd,
            state_dir=tmp_path / "ssd_sync",
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=("ws://127.0.0.1:9999",),
            publishers=(kp.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert await sb.sync_relays_once() == 2
            assert seen_untils == [None, 1_750_000_100]

    asyncio.run(_run_sync())


def test_seedbox_round3_pinned_incomplete_preserved_broken_quota_and_cache_no_rewrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 3: pinned incomplete swarm never deleted on tightened --max-disk; broken on-disk counts toward quota; cached .torrent not rewritten."""
    from shardbee import seedbox as sb_mod
    from shardbee.seedbox import SeedboxStore

    kp = KeyPair.generate()
    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()
    ev_pin, body_pin, raw_pin, _, btih_pin, btmh_pin = _make_hybrid_release(
        kp, "org/pinned-inc", {"p.safetensors": b"P" * 100_000}, trackers=[]
    )
    (ssd_dir / "metadata").mkdir(parents=True)
    (ssd_dir / "resume").mkdir(parents=True)
    (ssd_dir / "metadata" / f"{btmh_pin}.torrent").write_bytes(raw_pin)
    pin_dir = hdd_dir / f"btmh-{btmh_pin}"
    pin_dir.mkdir()
    (pin_dir / "partial.bin").write_bytes(b"keep-pinned")
    pin_res = ssd_dir / "resume" / f"{btmh_pin}.fastresume"
    pin_res.write_bytes(b"resume-bytes")

    with SeedboxStore(ssd_dir / "seedbox.sqlite3") as st:
        st.upsert_swarm(
            swarm_key=btmh_pin,
            release_kind="hybrid",
            btih=btih_pin,
            btmh=btmh_pin,
            pubkey=kp.pubkey_hex,
            repo="org/pinned-inc",
            revision=body_pin["revision"],
            save_path=str(pin_dir),
            total_wanted=100_000,
            pinned=True,
            official=False,
            seeders=None,
            state="active",
            admitted_at=1_750_000_000.0,
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_pin,
        )

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=parse_byte_size("90KB"),  # Tighter than 100 KB pinned incomplete swarm!
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            pins=frozenset({btmh_pin}),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            # Pinned incomplete swarm left unloaded, NEVER deleted (dir, fastresume, DB row preserved!)
            assert not sb.engine.has_torrent(btmh_pin)
            assert (pin_dir / "partial.bin").is_file()
            assert pin_res.is_file()
            assert sb.store.get_swarm(btmh_pin) is not None
            assert sb.store.total_reserved_bytes() == 100_000

            # Cached metadata read from disk does NOT rewrite meta_path via _atomic_write_bytes!
            assert sb.ingest_manifest_events([ev_pin]) == 1
            writes: list[Path] = []
            orig_write = sb_mod._atomic_write_bytes

            def _track_write(path: Path, data: bytes) -> None:
                writes.append(path)
                orig_write(path, data)

            monkeypatch.setattr(sb_mod, "_atomic_write_bytes", _track_write)
            disc_row = {r["swarm_key"]: r for r in sb.store.list_discovered()}[btmh_pin]
            fetched = await sb._fetch_and_validate_metadata(disc_row)
            assert fetched is not None
            assert writes == []

    asyncio.run(_run())


@pytest.mark.timeout(45)
def test_seedbox_m10_zero_peer_hf_webseed_exact_url_and_restart_url_renewal(
    tmp_path: Path,
) -> None:
    """M10 Step 5 (D7): exact SHA-256 torrent_file.urls fetch (0 BEP-9), ssrf_mitigation=True WebSeedShim zero-peer download, & restart shim URL renewal."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from shardbee.constants import PROFILE_PF_HYBRID
    from shardbee.curator import build_curator_trust_event
    from shardbee.torrent.profile import build_profile_torrent
    from tests.fakes.hf import FakeHF

    kp_cur = KeyPair.generate()
    kp_pub = KeyPair.generate()

    org, model = "acme", "hf-zero-peer"
    repo = f"{org}/{model}"
    commit = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    weights = bytes((i * 29 + 7) % 256 for i in range(96_000))
    cfg_bytes = b'{"model_type":"llama","vocab_size":128}\n'
    doc_bytes = b"# Zero-Peer HF Model\n" * 64

    src_dir = tmp_path / "src"
    (src_dir / "docs").mkdir(parents=True)
    (src_dir / "model.safetensors").write_bytes(weights)
    (src_dir / "config.json").write_bytes(cfg_bytes)
    (src_dir / "docs/README.md").write_bytes(doc_bytes)

    built = build_profile_torrent(PROFILE_PF_HYBRID, src_dir, [], repo=repo)
    raw_sha = hashlib.sha256(built.raw).hexdigest()

    # Local loopback HTTP server serving the exact .torrent blob (+ a corrupted bad-SHA URL first)
    url_hits: list[str] = []

    class _MetaHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            url_hits.append(self.path)
            if self.path == "/bad.torrent":
                self.send_response(200)
                self.send_header("Content-Length", "9")
                self.end_headers()
                self.wfile.write(b"corrupted")
                return
            if self.path == f"/api/v1/torrents/{raw_sha}.torrent":
                self.send_response(200)
                self.send_header("Content-Type", "application/x-bittorrent")
                self.send_header("Content-Length", str(len(built.raw)))
                self.end_headers()
                self.wfile.write(built.raw)
                return
            self.send_response(404)
            self.end_headers()

    meta_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MetaHandler)
    meta_port = int(meta_srv.server_address[1])
    meta_thread = threading.Thread(target=meta_srv.serve_forever, daemon=True)
    meta_thread.start()

    safe_paths = ("config.json", "docs/README.md", "model.safetensors")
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
                "role": safety.classify_file_role(p),
            }
            for p in safe_paths
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {p: p for p in safe_paths},
            }
        ],
        # No inline_b64! Force exact SHA-256 URL fetch (bad URL falls through to valid URL)
        "torrent_file": {
            "sha256": raw_sha,
            "urls": [
                f"http://127.0.0.1:{meta_port}/bad.torrent",
                f"http://127.0.0.1:{meta_port}/api/v1/torrents/{raw_sha}.torrent",
            ],
        },
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev_manifest = build_manifest_event(kp_pub, body, created_at=1_750_000_100)
    ev_trust, _ = build_curator_trust_event(
        kp_cur,
        seedbox_publishers=[kp_pub.pubkey_hex],
        seedbox_pins=[built.btmh],
        created_at=1_750_000_050,
    )

    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()

    async def _run() -> None:
        with FakeHF(redirect_code=307, token_ttl=60.0) as fake_hf:
            fake_hf.add_file(repo, commit, "model.safetensors", weights)
            fake_hf.add_file(repo, commit, "config.json", cfg_bytes)
            fake_hf.add_file(repo, commit, "docs/README.md", doc_bytes)

            async with FakeRelay() as relay:
                relay.inject_event(ev_trust)
                relay.inject_event(ev_manifest)

                cfg = SeedboxConfig(
                    data_dir=hdd_dir,
                    state_dir=ssd_dir,
                    max_disk_bytes=parse_byte_size("10MB"),
                    min_free_bytes=0,
                    relays=(relay.url,),
                    publishers=(),
                    curators=(kp_cur.pubkey_hex,),
                    enable_hf_webseed=True,
                    hf_upstream=fake_hf.base_url,
                    bt_listen="127.0.0.1:0",
                    enable_dht=False,
                    allow_loopback=True,
                    include_primary_tracker=False,
                    # #42 + Fix Loop #22: each HTTP URL attempt counts toward meta_attempts (2 URLs, 0 BEP-9 used)
                    max_meta_attempts_per_poll=2,
                )
                async with Seedbox(
                    cfg,
                    clock=lambda: 1_750_000_200.0,
                    disk_free_fn=lambda _p: 100 * 1024 * 1024,
                    local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                ) as sb:
                    assert sb.engine is not None and sb.shim is not None and sb.store is not None
                    assert sb.engine.config.ssrf_mitigation is True
                    assert sb.engine.config.allowed_url_prefixes == (sb.shim.url_prefix,)

                    res = await sb.poll_once()
                    assert res["synced"] == 1
                    assert res["admitted"] == 1
                    assert sb._last_fetch_used_bep9 is False
                    assert url_hits == [
                        "/bad.torrent",
                        f"/api/v1/torrents/{raw_sha}.torrent",
                    ]

                    first_ws_urls = sb.engine.get_url_seeds(built.btmh)
                    expected_first_url = sb.shim.seed_url(org, model, commit)
                    assert first_ws_urls == [expected_first_url]

                    await sb.engine.wait_complete(built.btmh, timeout=25.0)
                    assert await sb.save_all_resume_data() >= 1
                    row = sb.store.get_swarm(built.btmh)
                    assert row is not None and row["completed_at"] is not None
                    assert bool(row["pinned"]) is True

                    save_root = hdd_dir / f"btmh-{built.btmh}" / built.name
                    assert (save_root / "model.safetensors").read_bytes() == weights
                    assert (save_root / "config.json").read_bytes() == cfg_bytes
                    assert (save_root / "docs/README.md").read_bytes() == doc_bytes
                    assert (ssd_dir / "resume" / f"{built.btmh}.fastresume").is_file()

                # Restart with a fresh Seedbox + fresh WebSeedShim (new port & secret):
                # fastresume restore MUST replace the stale first shim URL with the new shim URL!
                async with Seedbox(
                    cfg,
                    clock=lambda: 1_750_000_300.0,
                    disk_free_fn=lambda _p: 100 * 1024 * 1024,
                    local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                ) as sb2:
                    assert sb2.engine is not None and sb2.shim is not None
                    assert sb2.engine.has_torrent(built.btmh)
                    second_ws_urls = sb2.engine.get_url_seeds(built.btmh)
                    expected_second_url = sb2.shim.seed_url(org, model, commit)
                    assert second_ws_urls == [expected_second_url]
                    assert expected_second_url != expected_first_url
                    await sb2.engine.wait_complete(built.btmh, timeout=15.0)
                    assert sb2.engine.status(built.btmh).is_finished

    try:
        asyncio.run(_run())
    finally:
        meta_srv.shutdown()
        meta_srv.server_close()


@pytest.mark.timeout(30)
def test_seedbox_m10_empty_trusted_fail_closed_live_revocation_readmission_and_dynamic_unpin(
    tmp_path: Path,
) -> None:
    """M10 Step 5 (D7): empty-trusted fail-closed, live paused_revoked + quota + re-admission, dynamic unpin."""
    from shardbee.curator import build_curator_trust_event

    kp_cur = KeyPair.generate()
    kp_pub = KeyPair.generate()
    kp_other = KeyPair.generate()

    ev_a, _, _, rev_a, _, btmh_a = _make_hybrid_release(
        kp_pub, "org/model-a", {"a.safetensors": b"A" * 40_000}, trackers=[]
    )
    ev_b, _, _, rev_b, _, btmh_b = _make_hybrid_release(
        kp_pub, "org/model-b", {"b.safetensors": b"B" * 40_000}, trackers=[]
    )
    ev_other, _, _, _, _, _ = _make_hybrid_release(
        kp_other, "org/untrusted", {"u.safetensors": b"U" * 16_384}, trackers=[]
    )

    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_a}", rev_a, {"a.safetensors": b"A" * 40_000})
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_b}", rev_b, {"b.safetensors": b"B" * 40_000})

    now_box = [1_750_000_000.0]

    async def _run() -> None:
        async with FakeRelay() as relay:
            # Initial curator policy: trust kp_pub and pin btmh_a
            ev_t1, _ = build_curator_trust_event(
                kp_cur,
                seedbox_publishers=[kp_pub.pubkey_hex],
                seedbox_pins=[btmh_a],
                created_at=1_750_000_010,
            )
            relay.inject_event(ev_t1)
            relay.inject_event(ev_a)
            relay.inject_event(ev_other)

            cfg = SeedboxConfig(
                data_dir=hdd_dir,
                state_dir=ssd_dir,
                max_disk_bytes=50_000,  # Fits ONE 40 KB swarm at a time
                min_free_bytes=0,
                relays=(relay.url,),
                publishers=(),
                curators=(kp_cur.pubkey_hex,),
                enable_hf_webseed=False,
                bt_listen="127.0.0.1:0",
                enable_dht=False,
                allow_loopback=True,
                include_primary_tracker=False,
                evict_hysteresis_s=60.0,
            )
            async with Seedbox(
                cfg,
                clock=lambda: now_box[0],
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
            ) as sb:
                assert sb.engine is not None and sb.store is not None
                res1 = await sb.poll_once()
                assert res1["synced"] == 1  # ev_other rejected!
                assert res1["admitted"] == 1
                assert sb.engine.has_torrent(btmh_a)
                row_a = sb.store.get_swarm(btmh_a)
                assert row_a is not None and bool(row_a["pinned"]) is True
                assert sb.store.total_reserved_bytes() == 40_000

                # 1) Live curator revocation removes the LAST trusted publisher -> empty effective_publishers!
                # MUST fail closed (NOT allow all), unload btmh_a with delete_files=False,
                # mark paused_revoked, and keep its 40_000 bytes in total_reserved_bytes()!
                ev_t2, _ = build_curator_trust_event(
                    kp_cur,
                    seedbox_publishers=[],
                    seedbox_pins=[btmh_a],
                    created_at=1_750_000_020,
                )
                relay.inject_event(ev_t2)
                now_box[0] = 1_750_000_025.0
                await sb.poll_once()

                assert sb._enforce_allowlist is True
                assert sb._effective_publishers == frozenset()
                assert sb.ingest_manifest_events([ev_other]) == 0
                assert not sb.engine.has_torrent(btmh_a)
                assert (hdd_dir / f"btmh-{btmh_a}" / rev_a / "a.safetensors").is_file()
                row_a2 = sb.store.get_swarm(btmh_a)
                assert row_a2 is not None and row_a2["state"] == "paused_revoked"
                assert sb.store.total_reserved_bytes() == 40_000

                # 2) Live re-admission when curator re-trusts kp_pub (still pinned)
                ev_t3, _ = build_curator_trust_event(
                    kp_cur,
                    seedbox_publishers=[kp_pub.pubkey_hex],
                    seedbox_pins=[btmh_a],
                    created_at=1_750_000_030,
                )
                relay.inject_event(ev_t3)
                now_box[0] = 1_750_000_035.0
                await sb.poll_once()
                assert sb.engine.has_torrent(btmh_a)
                row_a3 = sb.store.get_swarm(btmh_a)
                assert row_a3 is not None and row_a3["state"] == "active"

                # 3) Dynamic unpin: curator removes btmh_a from pins and pins btmh_b.
                # Past evict_hysteresis_s, btmh_a MUST have pinned recomputed to False and be evicted!
                relay.inject_event(ev_b)
                ev_t4, _ = build_curator_trust_event(
                    kp_cur,
                    seedbox_publishers=[kp_pub.pubkey_hex],
                    seedbox_pins=[btmh_b],
                    created_at=1_750_000_040,
                )
                relay.inject_event(ev_t4)
                now_box[0] = 1_750_000_200.0  # > 60s hysteresis past admitted_at
                res4 = await sb.poll_once()
                assert res4["evicted"] == 1
                assert res4["admitted"] == 1
                assert sb.store.get_swarm(btmh_a) is None
                assert not (hdd_dir / f"btmh-{btmh_a}").exists()
                assert sb.engine.has_torrent(btmh_b)
                row_b = sb.store.get_swarm(btmh_b)
                assert row_b is not None and bool(row_b["pinned"]) is True

        # 4) Ignoring the ONLY static publisher via curator also fails closed (never allows all)!
        ssd_i, hdd_i = tmp_path / "ssd_ign", tmp_path / "hdd_ign"
        hdd_i.mkdir()
        cfg_ign = SeedboxConfig(
            data_dir=hdd_i,
            state_dir=ssd_i,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp_pub.pubkey_hex,),
            curators=(kp_cur.pubkey_hex,),
            enable_hf_webseed=False,
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        ev_ign, _ = build_curator_trust_event(
            kp_cur,
            ignored_publishers=[kp_pub.pubkey_hex],
            created_at=1_750_000_050,
        )
        async with Seedbox(
            cfg_ign,
            clock=lambda: 1_750_000_060.0,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb_i:
            assert sb_i.ingest_curator_events([ev_ign]) == 1
            assert sb_i._effective_publishers == frozenset()
            assert sb_i.ingest_manifest_events([ev_a, ev_other]) == 0

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_seedbox_m10_startup_curator_refresh_before_eviction_offline_cache_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M10 Step 5 (D7): startup bounded curator refresh runs BEFORE crash-eviction; offline retains cache; CLI flags."""
    from shardbee import cli as cli_mod
    from shardbee.curator import build_curator_trust_event
    from shardbee.seedbox import SeedboxStore

    kp_cur = KeyPair.generate()
    kp_pub = KeyPair.generate()

    _, body_ev, _, _, btih_ev, btmh_ev = _make_hybrid_release(
        kp_pub, "org/evicting-revoked", {"e.safetensors": b"E" * 16_384}, trackers=[]
    )
    ev_t1, _ = build_curator_trust_event(
        kp_cur,
        seedbox_publishers=[kp_pub.pubkey_hex],
        created_at=1_750_000_010,
    )
    ev_t2_revoke, _ = build_curator_trust_event(
        kp_cur,
        seedbox_publishers=[],
        ignored_publishers=[kp_pub.pubkey_hex],
        created_at=1_750_000_020,
    )

    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()
    ev_dir = hdd_dir / f"btmh-{btmh_ev}"
    ev_dir.mkdir()
    (ev_dir / "payload.bin").write_bytes(b"preserve-on-revoke")

    # Pre-populate SQLite with cached curator trusting kp_pub AND an interrupted evicting swarm
    with SeedboxStore(ssd_dir / "seedbox.sqlite3") as st:
        st.upsert_curator_event(ev_t1, allowed_authors=[kp_cur.pubkey_hex], now=1_750_000_015)
        st.upsert_swarm(
            swarm_key=btmh_ev,
            release_kind="hybrid",
            btih=btih_ev,
            btmh=btmh_ev,
            pubkey=kp_pub.pubkey_hex,
            repo="org/evicting-revoked",
            revision=body_ev["revision"],
            save_path=str(ev_dir),
            total_wanted=16_384,
            pinned=False,
            official=False,
            seeders=1,
            state="evicting",
            admitted_at=1_750_000_000.0,
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_ev,
        )

    async def _run() -> None:
        async with FakeRelay() as relay:
            # Live relay has newer revocation! Startup refresh MUST fetch it BEFORE crash-eviction!
            relay.inject_event(ev_t2_revoke)
            cfg = SeedboxConfig(
                data_dir=hdd_dir,
                state_dir=ssd_dir,
                max_disk_bytes=parse_byte_size("10MB"),
                min_free_bytes=0,
                relays=(relay.url,),
                publishers=(),
                curators=(kp_cur.pubkey_hex,),
                enable_hf_webseed=False,
                bt_listen="127.0.0.1:0",
                enable_dht=False,
                allow_loopback=True,
                include_primary_tracker=False,
            )
            async with Seedbox(
                cfg,
                clock=lambda: 1_750_000_030.0,
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
            ) as sb:
                assert sb.store is not None
                # Revocation fetched BEFORE crash-eviction -> directory & row preserved!
                assert (ev_dir / "payload.bin").is_file()
                assert sb.store.get_swarm(btmh_ev) is not None
                assert sb._effective_publishers == frozenset()
                assert kp_pub.pubkey_hex in sb._effective_ignored

        # Offline restart (no relay reachable) retains the persisted curator_events cache!
        cfg_offline = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(),
            curators=(kp_cur.pubkey_hex,),
            enable_hf_webseed=False,
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg_offline,
            clock=lambda: 1_750_000_040.0,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb_off:
            assert sb_off._effective_publishers == frozenset()
            assert kp_pub.pubkey_hex in sb_off._effective_ignored
            assert (ev_dir / "payload.bin").is_file()

    asyncio.run(_run())

    # CLI flags: --curator (repeatable) and --no-hf-webseed wired cleanly to SeedboxConfig
    captured_cfg: list[SeedboxConfig] = []

    class _FakeSeedbox:
        def __init__(self, cfg: SeedboxConfig, **_kwargs: object) -> None:
            captured_cfg.append(cfg)
            self.shutdown_event = asyncio.Event()

        async def __aenter__(self) -> _FakeSeedbox:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def poll_once(self) -> dict[str, int]:
            return {"synced": 0, "admitted": 0}

        def status_snapshot(self) -> dict[str, object]:
            return {"swarms": []}

    monkeypatch.setattr(cli_mod, "Seedbox", _FakeSeedbox)
    rc = cli_main(
        [
            "seedbox",
            "--data-dir",
            str(hdd_dir),
            "--state-dir",
            str(ssd_dir),
            "--max-disk",
            "10GB",
            "--curator",
            kp_cur.npub,
            "--no-hf-webseed",
            "--no-relays",
            "--once",
        ]
    )
    assert rc == 0
    assert len(captured_cfg) == 1
    assert captured_cfg[0].curators == (kp_cur.pubkey_hex,)
    assert captured_cfg[0].enable_hf_webseed is False


@pytest.mark.timeout(30)
def test_m10_r1_paused_revoked_min_free_guard_dynamic_official_eviction_and_readmitted_metric(
    tmp_path: Path,
) -> None:
    """Round 1 Item 11: incomplete paused_revoked respects --min-free; eviction uses dynamic official; reconcile returns readmitted."""
    from shardbee.curator import build_curator_trust_event

    kp_cur = KeyPair.generate()
    kp_a = KeyPair.generate()
    kp_b = KeyPair.generate()

    ev_a, _, _, rev_a, _, btmh_a = _make_hybrid_release(
        kp_a, "org/dyn-off-a", {"a.safetensors": b"A" * 40_000}, trackers=[]
    )
    ev_b, _, _, rev_b, _, btmh_b = _make_hybrid_release(
        kp_b, "org/dyn-off-b", {"b.safetensors": b"B" * 40_000}, trackers=[]
    )

    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_b}", rev_b, {"b.safetensors": b"B" * 40_000})

    now_box = [1_750_000_000.0]
    free_box = [100 * 1024 * 1024]

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=50_000,  # Fits ONE 40 KB swarm
            min_free_bytes=50_000,
            relays=(),
            publishers=(),
            official_publishers=frozenset(),
            curators=(kp_cur.pubkey_hex,),
            enable_hf_webseed=False,
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            evict_hysteresis_s=60.0,
        )
        async with Seedbox(
            cfg,
            clock=lambda: now_box[0],
            disk_free_fn=lambda _p: free_box[0],
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            # Trust kp_a as verified creator (official) and admit incomplete btmh_a (not staged on disk)
            ev_t1, _ = build_curator_trust_event(
                kp_cur,
                verified_creators={kp_a.pubkey_hex: "Creator A"},
                seedbox_publishers=[kp_a.pubkey_hex],
                created_at=1_750_000_005,
            )
            assert sb.ingest_curator_events([ev_t1]) == 1
            assert sb.ingest_manifest_events([ev_a]) == 1
            r1 = await sb.reconcile_once()
            assert r1["admitted"] == 1 and r1["readmitted"] == 0

            # Revoke kp_a -> btmh_a becomes incomplete paused_revoked
            ev_t2, _ = build_curator_trust_event(
                kp_cur, seedbox_publishers=[], created_at=1_750_000_010
            )
            assert sb.ingest_curator_events([ev_t2]) == 1
            await sb.reconcile_once()
            assert sb.store.get_swarm(btmh_a)["state"] == "paused_revoked"

            # Re-trust kp_a while disk_free < min_free + total_wanted -> incomplete paused_revoked MUST NOT re-admit!
            free_box[0] = 60_000  # 60_000 - 40_000 = 20_000 < min_free (50_000)
            ev_t3, _ = build_curator_trust_event(
                kp_cur,
                seedbox_publishers=[kp_a.pubkey_hex, kp_b.pubkey_hex],
                verified_creators={
                    kp_b.pubkey_hex: "Creator B"
                },  # kp_a NO LONGER official; kp_b IS official!
                created_at=1_750_000_020,
            )
            assert sb.ingest_curator_events([ev_t3]) == 1
            r_low = await sb.reconcile_once()
            assert r_low["readmitted"] == 0
            assert sb.store.get_swarm(btmh_a)["state"] == "paused_revoked"

            # Free space recovers -> btmh_a re-admits (readmitted == 1)!
            free_box[0] = 100 * 1024 * 1024
            r_ok = await sb.reconcile_once()
            assert r_ok["readmitted"] == 1
            assert sb.store.get_swarm(btmh_a)["state"] == "active"

            # Past hysteresis, kp_b (now dynamically official) evicts kp_a (whose DB row still had official=1,
            # proving eviction uses dynamic _effective_official_publishers instead of stale DB official!)
            assert sb.ingest_manifest_events([ev_b]) == 1
            now_box[0] = 1_750_000_200.0
            r_ev = await sb.reconcile_once()
            assert r_ev["evicted"] == 1 and r_ev["admitted"] == 1
            assert sb.store.get_swarm(btmh_a) is None
            assert sb.store.get_swarm(btmh_b) is not None

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_m10_r2_startup_leaves_incomplete_reauthorized_paused_revoked_for_min_free_check(
    tmp_path: Path,
) -> None:
    """Round 2 Item 4: startup auto-restores completed reauthorized paused_revoked, leaves incomplete paused_revoked for guarded reconcile_once()."""
    from shardbee.curator import build_curator_trust_event
    from shardbee.seedbox import SeedboxStore

    kp_cur = KeyPair.generate()
    kp_pub = KeyPair.generate()

    _, body_done, raw_done, rev_done, btih_done, btmh_done = _make_hybrid_release(
        kp_pub, "org/r2-done", {"d.safetensors": b"D" * 32_768}, trackers=[]
    )
    _, body_inc, raw_inc, _, btih_inc, btmh_inc = _make_hybrid_release(
        kp_pub, "org/r2-inc", {"i.safetensors": b"I" * 40_000}, trackers=[]
    )

    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()
    (ssd_dir / "metadata").mkdir(parents=True)
    (ssd_dir / "metadata" / f"{btmh_done}.torrent").write_bytes(raw_done)
    (ssd_dir / "metadata" / f"{btmh_inc}.torrent").write_bytes(raw_inc)
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_done}", rev_done, {"d.safetensors": b"D" * 32_768})
    (hdd_dir / f"btmh-{btmh_inc}").mkdir()

    ev_reauth, _ = build_curator_trust_event(
        kp_cur, seedbox_publishers=[kp_pub.pubkey_hex], created_at=1_750_000_010
    )
    with SeedboxStore(ssd_dir / "seedbox.sqlite3") as st:
        st.upsert_curator_event(ev_reauth, allowed_authors=[kp_cur.pubkey_hex], now=1_750_000_015)
        st.upsert_swarm(
            swarm_key=btmh_done,
            release_kind="hybrid",
            btih=btih_done,
            btmh=btmh_done,
            pubkey=kp_pub.pubkey_hex,
            repo="org/r2-done",
            revision=body_done["revision"],
            save_path=str(hdd_dir / f"btmh-{btmh_done}"),
            total_wanted=32_768,
            pinned=False,
            official=False,
            seeders=1,
            state="paused_revoked",
            admitted_at=1_750_000_000.0,
            updated_at=1_750_000_000.0,
            trackers=[],
            body=body_done,
        )
        st.mark_swarm_completed(btmh_done, completed_at=1_750_000_005.0)
        st.upsert_swarm(
            swarm_key=btmh_inc,
            release_kind="hybrid",
            btih=btih_inc,
            btmh=btmh_inc,
            pubkey=kp_pub.pubkey_hex,
            repo="org/r2-inc",
            revision=body_inc["revision"],
            save_path=str(hdd_dir / f"btmh-{btmh_inc}"),
            total_wanted=40_000,
            pinned=False,
            official=False,
            seeders=1,
            state="paused_revoked",
            admitted_at=1_750_000_001.0,
            updated_at=1_750_000_001.0,
            trackers=[],
            body=body_inc,
        )

    free_box = [60_000]  # 60_000 - 40_000 = 20_000 < min_free (50_000)!

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=1_000_000,
            min_free_bytes=50_000,
            relays=(),
            publishers=(),
            curators=(kp_cur.pubkey_hex,),
            enable_hf_webseed=False,
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg,
            clock=lambda: 1_750_000_020.0,
            disk_free_fn=lambda _p: free_box[0],
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            # Completed swarm auto-restored on startup; incomplete swarm stayed paused_revoked!
            assert sb.engine.has_torrent(btmh_done)
            assert sb.store.get_swarm(btmh_done)["state"] == "active"
            assert not sb.engine.has_torrent(btmh_inc)
            assert sb.store.get_swarm(btmh_inc)["state"] == "paused_revoked"

            # Reconcile under low disk_free still refuses incomplete re-admission
            r1 = await sb.reconcile_once()
            assert r1["readmitted"] == 0 and not sb.engine.has_torrent(btmh_inc)

            # Once disk_free recovers, reconcile_once() re-admits incomplete swarm cleanly!
            free_box[0] = 100 * 1024 * 1024
            r2 = await sb.reconcile_once()
            assert r2["readmitted"] == 1 and sb.engine.has_torrent(btmh_inc)

    asyncio.run(_run())


def test_pr5_seedbox_defensive_trackers_http_deadline_meta_attempts_and_curator_fail_closed(
    tmp_path: Path,
) -> None:
    """PR5 (#41/#42/#47/#48): defensive trackers & per-event isolation, HTTP wall-clock deadline + meta_attempts, fail-closed curator retry."""
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from aiohttp import web

    from shardbee import net
    from shardbee.curator import build_curator_trust_event
    from shardbee.seedbox import _sanitize_seedbox_trackers

    # #41: non-iterable / bare-string tracker sources never raise TypeError
    assert _sanitize_seedbox_trackers(
        12345,
        None,
        "https://ignored-bare-str.example.com/a",
        ["https://ok.example.com/announce"],
        include_primary=False,
    ) == ["https://ok.example.com/announce"]

    # #42: read_http_safe enforces wall-clock deadline against slow-drip response
    stop_drip = threading.Event()

    class _SlowDripHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", "10000")
            self.end_headers()
            for _ in range(100):
                if stop_drip.is_set():
                    break
                try:
                    self.wfile.write(b"x")
                    self.wfile.flush()
                except OSError:
                    break
                time.sleep(0.08)

        def log_message(self, *_args: object) -> None:
            return

    drip_srv = HTTPServer(("127.0.0.1", 0), _SlowDripHandler)
    drip_t = threading.Thread(target=drip_srv.serve_forever, daemon=True)
    drip_t.start()
    try:
        t0 = time.monotonic()
        with pytest.raises((TimeoutError, OSError)):
            net.read_http_safe(
                f"http://127.0.0.1:{drip_srv.server_address[1]}/slow",
                timeout=5.0,
                deadline_s=0.35,
                allow_loopback=True,
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 2.0
    finally:
        stop_drip.set()
        drip_srv.shutdown()
        drip_srv.server_close()

    # #47/#48: Seedbox with 1 truncating relay + 1 honest relay carrying newer revocation + new grant:
    # - isolated per-relay retry applies verified newer revocation (pauses pub_a with delete_files=False)
    # - withholds new grant (pub_b NOT authorized)
    # - suspends new manifest discovery & admissions while completeness unavailable!
    cur_kp = KeyPair.generate()
    pub_a = KeyPair.generate()
    pub_b = KeyPair.generate()
    now = 1_760_200_000
    ev_t1, _ = build_curator_trust_event(
        cur_kp, seedbox_publishers=[pub_a.pubkey_hex], created_at=now
    )
    ev_t2, _ = build_curator_trust_event(
        cur_kp,
        seedbox_publishers=[pub_b.pubkey_hex],
        ignored_publishers=[pub_a.pubkey_hex],
        created_at=now + 50,
    )
    ev_m_a, _, _, rev_a, _, btmh_a = _make_hybrid_release(
        pub_a, "org/revoked-a", {"model.safetensors": b"A" * 16_384}, trackers=[]
    )
    ev_m_b, _, _, _, _, btmh_b = _make_hybrid_release(
        pub_b, "org/withheld-b", {"model.safetensors": b"B" * 16_384}, trackers=[]
    )

    async def _run() -> None:
        async def _ws_trunc(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    for _ in range(270):
                        await ws.send_str("{bad")
                    await ws.send_json(["EOSE", frame[1]])
            return ws

        app = web.Application()
        app.router.add_get("/trunc", _ws_trunc)
        app_r = web.AppRunner(app)
        await app_r.setup()
        site = web.TCPSite(app_r, "127.0.0.1", 0)
        await site.start()
        trunc_url = f"ws://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/trunc"  # type: ignore[union-attr]

        try:
            async with FakeRelay() as honest_relay:
                honest_relay.inject_event(ev_t1)
                honest_relay.inject_event(ev_m_a)
                honest_relay.inject_event(ev_m_b)

                hdd = tmp_path / "hdd_pr5"
                ssd = tmp_path / "ssd_pr5"
                hdd.mkdir()
                _stage_hybrid_files(
                    hdd / f"btmh-{btmh_a}", rev_a, {"model.safetensors": b"A" * 16_384}
                )

                # Phase 1: honest relay only -> pub_a admitted & active
                cfg = SeedboxConfig(
                    data_dir=hdd,
                    state_dir=ssd,
                    max_disk_bytes=parse_byte_size("10MB"),
                    min_free_bytes=0,
                    relays=(honest_relay.url,),
                    publishers=(),
                    curators=(cur_kp.pubkey_hex,),
                    enable_hf_webseed=False,
                    bt_listen="127.0.0.1:0",
                    enable_dht=False,
                    allow_loopback=True,
                    include_primary_tracker=False,
                )
                async with Seedbox(
                    cfg,
                    clock=lambda: float(now + 100),
                    disk_free_fn=lambda _p: 100 * 1024 * 1024,
                    local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                ) as sb:
                    assert sb.store is not None and sb.engine is not None
                    await sb.poll_once()
                    assert sb.store.get_swarm(btmh_a)["state"] == "active"

                    # Phase 2: curator publishes revocation of pub_a + new grant for pub_b on honest_relay,
                    # while trunc_url also appears in relays -> completeness unavailable!
                    honest_relay.inject_event(ev_t2)
                    sb.config = SeedboxConfig(
                        **{**cfg.__dict__, "relays": (trunc_url, honest_relay.url)}
                    )
                    res2 = await sb.poll_once()
                    assert sb._curator_sync_incomplete is True
                    # Verified newer revocation of pub_a applied (paused_revoked, files NOT deleted!)
                    assert sb.store.get_swarm(btmh_a)["state"] == "paused_revoked"
                    assert not sb.engine.has_torrent(btmh_a)
                    assert (hdd / f"btmh-{btmh_a}" / rev_a / "model.safetensors").is_file()
                    # New grant for pub_b WITHHELD & new admissions suspended!
                    assert pub_b.pubkey_hex not in sb._effective_publishers
                    assert sb.store.get_swarm(btmh_b) is None
                    assert res2["admitted"] == 0 and res2["synced"] == 0
        finally:
            await app_r.cleanup()

    asyncio.run(_run())


def test_pr8_forbidden_bt_ips_env_cli_validation_and_daemon_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """PR8 + Fix Loop #19: FORBIDDEN_PRIMARY_BT_IPS defaults empty, warns on wildcard bind, validates & guards seedbox/daemon."""
    import logging

    from shardbee.cli import build_parser
    from shardbee.constants import FORBIDDEN_BT_IPS_ENV, FORBIDDEN_PRIMARY_BT_IPS, get_paths
    from shardbee.daemon import Daemon, DaemonConfig
    from shardbee.seedbox import parse_forbidden_bt_ips

    assert FORBIDDEN_PRIMARY_BT_IPS == frozenset()
    monkeypatch.delenv(FORBIDDEN_BT_IPS_ENV, raising=False)
    with caplog.at_level(logging.WARNING, logger="shardbee.seedbox"):
        check_primary_ip_guard(bt_listen="0.0.0.0:6881", bt_outgoing="", bt_announce_ip="")
    assert any("SHARDBEE_FORBIDDEN_BT_IPS is empty" in r.message for r in caplog.records)
    assert parse_forbidden_bt_ips(
        ["198.51.100.10, 203.0.113.10\t2001:db8::0001"], read_env=False
    ) == frozenset({"198.51.100.10", "203.0.113.10", "2001:db8::1"})
    assert parse_forbidden_bt_ips(
        env_value="198.51.100.10,203.0.113.10", read_env=False
    ) == frozenset({"198.51.100.10", "203.0.113.10"})
    with pytest.raises(ValueError, match="invalid forbidden BitTorrent IP"):
        parse_forbidden_bt_ips(["198.51.100.10,not-an-ip"], read_env=False)

    # Env var feeds check_primary_ip_guard when explicit forbidden_ips is omitted
    monkeypatch.setenv(FORBIDDEN_BT_IPS_ENV, "198.51.100.10 203.0.113.10")
    with pytest.raises(PrimaryIPGuardError):
        check_primary_ip_guard(
            bt_listen="198.51.100.10:6881",
            bt_outgoing="",
            bt_announce_ip="",
            local_ips=frozenset({"127.0.0.1"}),
        )

    # CLI exposes repeatable --forbid-bt-ip on both daemon and seedbox
    parser = build_parser()
    ns_d = parser.parse_args(
        ["daemon", "--forbid-bt-ip", "198.51.100.10", "--forbid-bt-ip", "203.0.113.10"]
    )
    assert ns_d.forbid_bt_ip == ["198.51.100.10", "203.0.113.10"]
    ns_s = parser.parse_args(
        [
            "seedbox",
            "--data-dir",
            str(tmp_path),
            "--max-disk",
            "10MB",
            "--forbid-bt-ip",
            "198.51.100.10",
            "--forbid-bt-ip",
            "203.0.113.10",
        ]
    )
    assert ns_s.forbid_bt_ip == ["198.51.100.10", "203.0.113.10"]

    # Daemon.start() enforces forbidden_bt_ips (explicit + env) before binding or touching lockfile
    async def _check_daemon() -> None:
        monkeypatch.delenv(FORBIDDEN_BT_IPS_ENV, raising=False)
        d_explicit = Daemon(
            DaemonConfig(
                paths=get_paths(tmp_path / "d1"),
                bt_listen_interfaces="198.51.100.10:6881",
                forbidden_bt_ips=("198.51.100.10",),
                allow_loopback=True,
                emit_notice=False,
            )
        )
        try:
            with pytest.raises(PrimaryIPGuardError):
                await d_explicit.start()
        finally:
            d_explicit.store.close()

        monkeypatch.setenv(FORBIDDEN_BT_IPS_ENV, "203.0.113.10")
        d_env = Daemon(
            DaemonConfig(
                paths=get_paths(tmp_path / "d2"),
                bt_listen_interfaces="203.0.113.10:6881",
                allow_loopback=True,
                emit_notice=False,
            )
        )
        try:
            with pytest.raises(PrimaryIPGuardError):
                await d_env.start()
        finally:
            d_env.store.close()

    asyncio.run(_check_daemon())


def test_r1_http_header_deadline_and_per_url_meta_attempts(tmp_path: Path) -> None:
    """Fix Loop #22: read_http_safe bounds trickling headers; seedbox counts each HTTP URL attempt."""
    import socket
    import threading
    import time

    from shardbee import net

    # 1) Trickling HTTP header server: sends 1 header line every 0.08s; deadline_s=0.35 aborts promptly
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _trickle_headers() -> None:
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.settimeout(0.5)
                try:
                    conn.recv(1024)
                except OSError:
                    pass
                conn.sendall(b"HTTP/1.1 200 OK\r\n")
                for i in range(40):
                    if stop.is_set():
                        break
                    time.sleep(0.08)
                    conn.sendall(f"X-Pad-{i}: v\r\n".encode())
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=_trickle_headers, daemon=True)
    t.start()
    try:
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            net.read_http_safe(
                f"http://127.0.0.1:{port}/slow.torrent",
                timeout=2.0,
                deadline_s=0.35,
                allow_loopback=True,
            )
        assert time.monotonic() - t0 < 1.5
    finally:
        stop.set()
        srv.close()
        t.join(timeout=2.0)

    # 2) Seedbox counts every HTTP URL attempt toward max_meta_attempts_per_poll
    hdd, ssd = tmp_path / "hdd22", tmp_path / "ssd22"
    hdd.mkdir()
    sb = Seedbox(
        SeedboxConfig(
            data_dir=hdd,
            state_dir=ssd,
            max_disk_bytes=parse_byte_size("10MB"),
            relays=(),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            max_meta_attempts_per_poll=2,
        ),
        local_ips_fn=lambda: frozenset({"127.0.0.1"}),
    )
    sb._last_fetch_http_attempts = 0
    urls = [f"http://127.0.0.1:1/dead-{i}.torrent" for i in range(4)]
    res = sb._fetch_exact_torrent_from_urls(urls, "a" * 64, max_attempts=2)
    assert res is None
    assert sb._last_fetch_http_attempts == 2


def test_r1_seedbox_startup_incomplete_curator_keeps_paused_and_defers_deletes(
    tmp_path: Path,
) -> None:
    """Fix Loop #9: startup with truncated/failed curator refresh pauses curator-dependent swarms, defers deletes, keeps static active."""
    from aiohttp import web

    from shardbee.curator import build_curator_trust_event

    cur_kp, dyn_pub, static_pub = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    now = 1_765_100_000
    hdd, ssd = tmp_path / "hdd_r1_9", tmp_path / "ssd_r1_9"
    hdd.mkdir()

    ev_dyn, _, raw_dyn, rev_dyn, _, btmh_dyn = _make_hybrid_release(
        dyn_pub,
        "org/dyn-model",
        {"model.safetensors": b"D" * 16_384},
        trackers=["http://127.0.0.1:9/announce"],
        created_at=now,
    )
    ev_sta, _, raw_sta, rev_sta, _, btmh_sta = _make_hybrid_release(
        static_pub,
        "org/static-model",
        {"model.safetensors": b"S" * 16_384},
        trackers=["http://127.0.0.1:9/announce"],
        created_at=now,
    )
    ev_evict, _, raw_evict, rev_evict, _, btmh_evict = _make_hybrid_release(
        dyn_pub,
        "org/evicting-model",
        {"model.safetensors": b"E" * 16_384},
        trackers=["http://127.0.0.1:9/announce"],
        created_at=now,
    )

    def _seed_files(save_dir: Path, rev: str, data: bytes) -> None:
        (save_dir / rev).mkdir(parents=True, exist_ok=True)
        (save_dir / rev / "model.safetensors").write_bytes(data)

    ev_trust_init, _ = build_curator_trust_event(
        cur_kp, seedbox_publishers=[dyn_pub.pubkey_hex], created_at=now
    )

    async def _run() -> None:
        async def _ws_trunc(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    for _ in range(300):
                        await ws.send_str("{bad-json")
                    await ws.send_json(["EOSE", sub])
            return ws

        app = web.Application()
        app.router.add_get("/trunc", _ws_trunc)
        app_r = web.AppRunner(app)
        await app_r.setup()
        site = web.TCPSite(app_r, "127.0.0.1", 0)
        await site.start()
        trunc_url = f"ws://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/trunc"  # type: ignore[union-attr]
        try:
            # Phase 1: pre-populate SSD state with cached curator grant + active dyn, active static, and crash-evicting dir
            cfg_init = SeedboxConfig(
                data_dir=hdd,
                state_dir=ssd,
                max_disk_bytes=parse_byte_size("10MB"),
                min_free_bytes=0,
                relays=(),
                publishers=(static_pub.pubkey_hex,),
                curators=(cur_kp.pubkey_hex,),
                enable_hf_webseed=False,
                bt_listen="127.0.0.1:0",
                enable_dht=False,
                allow_loopback=True,
                include_primary_tracker=False,
            )
            async with Seedbox(
                cfg_init,
                clock=lambda: float(now + 10),
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
            ) as sb0:
                assert sb0.store is not None
                sb0.ingest_curator_events([ev_trust_init])
                assert sb0.ingest_manifest_events([ev_dyn, ev_sta, ev_evict]) == 3
                for sk, raw, rev, data in (
                    (btmh_dyn, raw_dyn, rev_dyn, b"D" * 16_384),
                    (btmh_sta, raw_sta, rev_sta, b"S" * 16_384),
                    (btmh_evict, raw_evict, rev_evict, b"E" * 16_384),
                ):
                    _seed_files(hdd / f"btmh-{sk}", rev, data)
                    sb0._metadata_path(sk).write_bytes(raw)
                res0 = await sb0.reconcile_once()
                assert res0["admitted"] == 3
                sb0.store.mark_swarm_completed(btmh_dyn, completed_at=float(now + 10))
                sb0.store.mark_swarm_completed(btmh_sta, completed_at=float(now + 10))
                sb0.store.set_swarm_state(btmh_evict, "evicting", updated_at=float(now + 10))

            # Phase 2: restart against ONLY the truncated curator relay -> incomplete startup refresh!
            cfg_restart = SeedboxConfig(
                **{**cfg_init.__dict__, "relays": (trunc_url,), "curator_startup_timeout_s": 1.0}
            )
            async with Seedbox(
                cfg_restart,
                clock=lambda: float(now + 50),
                disk_free_fn=lambda _p: 100 * 1024 * 1024,
                local_ips_fn=lambda: frozenset({"127.0.0.1"}),
            ) as sb1:
                assert sb1._curator_sync_incomplete is True
                assert sb1.engine is not None and sb1.store is not None
                # Curator-dependent swarm MUST remain paused (NOT loaded in engine) and files preserved!
                assert not sb1.engine.has_torrent(btmh_dyn)
                assert sb1.store.get_swarm(btmh_dyn)["state"] == "paused_revoked"
                assert (hdd / f"btmh-{btmh_dyn}" / rev_dyn / "model.safetensors").is_file()
                # Interrupted eviction MUST be deferred (directory NOT deleted on incomplete startup)!
                assert (hdd / f"btmh-{btmh_evict}" / rev_evict / "model.safetensors").is_file()
                assert sb1.store.get_swarm(btmh_evict)["state"] == "evicting"
                # Static publisher's swarm IS unaffected and resumed normally!
                assert sb1.engine.has_torrent(btmh_sta)
                assert sb1.store.get_swarm(btmh_sta)["state"] == "active"
        finally:
            await app_r.cleanup()

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_r2_seedbox_bep9_skipped_on_exhausted_attempts_or_deadline_and_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix Loop 2 (K): BEP-9 skipped after HTTP exhausts remaining attempts or poll deadline, and bounded by remaining poll time."""
    import time as _time

    from shardbee import net as net_mod

    kp = KeyPair.generate()
    ev, body, _raw, _rev, btih, btmh = _make_hybrid_release(
        kp,
        "org/r2-k-bep9",
        {"m.safetensors": b"K" * 16_384},
        trackers=[],
    )
    body["torrent_file"] = {
        "sha256": "a" * 64,
        "urls": ["https://127.0.0.1:1/a.torrent", "https://127.0.0.1:1/b.torrent"],
    }
    row = {
        "swarm_key": btmh,
        "release_kind": "hybrid",
        "btih": btih,
        "btmh": btmh,
        "repo": "org/r2-k-bep9",
        "manifest_json": json.dumps(body),
        "event_json": json.dumps(ev.to_dict()),
        "trackers_json": "[]",
    }
    ssd, hdd = tmp_path / "ssd_k", tmp_path / "hdd_k"
    hdd.mkdir()
    cfg = SeedboxConfig(
        data_dir=hdd,
        state_dir=ssd,
        publishers=(kp.pubkey_hex,),
        relays=(),
        max_disk_bytes=50 * 1024 * 1024,
        min_free_bytes=1024,
        metadata_timeout_s=60.0,
        allow_loopback=True,
        enable_dht=False,
        include_primary_tracker=False,
    )
    bep9_timeouts: list[float] = []

    class _FakeEng:
        def acquire_metadata_handle(self, *_a: object, **_kw: object) -> tuple[str, object]:
            return "mk", object()

        def release_metadata_handle(self, *_a: object, **_kw: object) -> None:
            return None

        async def wait_metadata(self, _k: str, *, timeout: float) -> bytes:
            bep9_timeouts.append(timeout)
            raise TimeoutError("bep9 timed out")

    def _fail_http(*_a: object, **_kw: object) -> bytes:
        raise OSError("http down")

    monkeypatch.setattr(net_mod, "read_http_safe", _fail_http)

    async def _run() -> None:
        sb = Seedbox(cfg)
        sb.engine = _FakeEng()  # type: ignore[assignment]
        sb.metadata_tmp_dir.mkdir(parents=True, exist_ok=True)
        # 1) 2 failing HTTP URLs exhaust remaining_meta_attempts=2 -> BEP-9 MUST NOT start
        res1 = await sb._fetch_and_validate_metadata(
            row,
            allow_bep9=True,
            allow_http=True,
            poll_deadline=_time.monotonic() + 10.0,
            remaining_meta_attempts=2,
        )
        assert res1 is None
        assert sb._last_fetch_http_attempts == 2 and sb._last_fetch_used_bep9 is False
        assert bep9_timeouts == []

        # 2) Expired poll_deadline -> BEP-9 MUST NOT start
        res2 = await sb._fetch_and_validate_metadata(
            row,
            allow_bep9=True,
            allow_http=True,
            poll_deadline=_time.monotonic() - 0.01,
            remaining_meta_attempts=4,
        )
        assert res2 is None
        assert sb._last_fetch_used_bep9 is False and bep9_timeouts == []

        # 2b) Fix Loop 3 (P2): < 5s of poll budget remaining -> BEP-9 MUST NOT start
        res2b = await sb._fetch_and_validate_metadata(
            {
                **row,
                "manifest_json": json.dumps({k: v for k, v in body.items() if k != "torrent_file"}),
            },
            allow_bep9=True,
            allow_http=True,
            poll_deadline=_time.monotonic() + 2.0,
            remaining_meta_attempts=4,
        )
        assert res2b is None
        assert sb._last_fetch_http_attempts == 0 and sb._last_fetch_used_bep9 is False
        assert bep9_timeouts == []

        # 3) 1 HTTP URL fails with attempts left & 6.0s remaining poll_deadline -> BEP-9 timeout bounded (<< 60s)
        row_one = {
            **row,
            "manifest_json": json.dumps(
                {
                    **body,
                    "torrent_file": {"sha256": "a" * 64, "urls": ["https://127.0.0.1:1/a.torrent"]},
                }
            ),
        }
        res3 = await sb._fetch_and_validate_metadata(
            row_one,
            allow_bep9=True,
            allow_http=True,
            poll_deadline=_time.monotonic() + 6.0,
            remaining_meta_attempts=4,
        )
        assert res3 is None
        assert sb._last_fetch_used_bep9 is True
        assert len(bep9_timeouts) == 1 and bep9_timeouts[0] <= 6.1

        # 4) Fix Loop 3 (P2): reconcile_once does NOT record_meta_failure when no fetch was attempted (< 5s poll budget)
        ev_ni, *_r, btmh_ni = _make_hybrid_release(
            kp,
            "org/r2-k-noinline",
            {"n.safetensors": b"N" * 16_384},
            trackers=[],
            inline_torrent=False,
        )
        cfg_short = SeedboxConfig(**{**cfg.__dict__, "max_meta_poll_s": 2.0})
        async with Seedbox(
            cfg_short,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb_short:
            assert sb_short.store is not None
            assert sb_short.ingest_manifest_events([ev_ni]) == 1
            await sb_short.reconcile_once()
            assert sb_short.store.get_swarm(btmh_ni) is None
            disc = {r["swarm_key"]: r for r in sb_short.store.list_discovered()}
            assert disc[btmh_ni]["last_meta_fail_at"] is None

    asyncio.run(_run())


def _make_seedbox_basalt(total_size: int = 2 * 1024 * 1024 + 4096) -> bytes:
    import struct

    buf = bytearray(total_size)
    struct.pack_into(
        "<8sIIQBB6s32s",
        buf,
        0,
        b"BASALTMF",
        2,
        1,
        total_size,
        0,
        0,
        b"\x00" * 6,
        b"\x00" * 32,
    )
    struct.pack_into(
        "<64sQQ32sB15s",
        buf,
        64,
        b"meta".ljust(64, b"\x00"),
        safety.BASALT_SECTION_ALIGN,
        4096,
        b"\x00" * 32,
        0,
        b"\x00" * 15,
    )
    return bytes(buf)


def _make_seedbox_npz(*, bad: bool = False) -> bytes:
    import pickle
    import struct
    import zipfile

    if bad:
        hdr = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + pickle.dumps({"bad": 1})
    else:
        hdr = b"{'descr': '<f4', 'fortran_order': False, 'shape': (4,), }\n"
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + b"\x00" * 16
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("a.npy", npy)
    return buf.getvalue()


def _make_seedbox_v1_torrent(
    name: str, files_map: dict[str, bytes], *, piece_len: int = 16384
) -> tuple[bytes, str]:
    flist = []
    stream = bytearray()
    for rel, data in files_map.items():
        flist.append({b"length": len(data), b"path": [p.encode("utf-8") for p in rel.split("/")]})
        stream.extend(data)
    pieces = b"".join(
        hashlib.sha1(stream[off : off + piece_len]).digest()
        for off in range(0, len(stream), piece_len)
    )
    info = {
        b"name": name.encode("utf-8"),
        b"piece length": piece_len,
        b"pieces": pieces,
        b"files": flist,
    }
    btih = hashlib.sha1(bencode(info)).hexdigest()
    return bencode({b"announce": b"https://tracker.example/announce", b"info": info}), btih


def test_seedbox_validates_basalt_npz_mapped_hybrid_and_ext_v1_gitattributes(
    tmp_path: Path,
) -> None:
    """Bad .npz/.basalt -> broken for hybrid, mapped hybrid, and ext-v1; valid target v1 with .gitattributes admitted."""
    from shardbee.constants import PROFILE_PF_HYBRID
    from shardbee.engine import manifest_file_priorities
    from shardbee.torrent.profile import parse_torrent

    kp = KeyPair.generate()
    ssd_dir, hdd_dir = tmp_path / "ssd", tmp_path / "hdd"
    hdd_dir.mkdir()

    good_basalt = _make_seedbox_basalt()
    bad_basalt = b"NOT_BASALT" + b"\x00" * 70_000
    good_npz = _make_seedbox_npz(bad=False)
    bad_npz = _make_seedbox_npz(bad=True)

    # 1. Hybrid bad .npz and bad .basalt
    ev_h_bad_npz, _, _, rev_h1, _, btmh_h_bad_npz = _make_hybrid_release(
        kp, "org/h-bad-npz", {"model.basalt": good_basalt, "edit.npz": bad_npz}, trackers=[]
    )
    _stage_hybrid_files(
        hdd_dir / f"btmh-{btmh_h_bad_npz}",
        rev_h1,
        {"model.basalt": good_basalt, "edit.npz": bad_npz},
    )

    ev_h_bad_basalt, _, _, rev_h2, _, btmh_h_bad_basalt = _make_hybrid_release(
        kp, "org/h-bad-basalt", {"model.basalt": bad_basalt}, trackers=[]
    )
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_h_bad_basalt}", rev_h2, {"model.basalt": bad_basalt})

    # 2. Mapped external hybrid release: manifest lists edit.npz -> torrent stores payload.dat with bad content!
    mapped_tor_files = {"model.basalt": good_basalt, "payload.dat": bad_npz}
    plen_m = piece_length(sum(len(v) for v in mapped_tor_files.values()))
    hashed_m = hash_sources_once(
        [
            (p.split("/"), lambda b=mapped_tor_files[p]: io.BytesIO(b))
            for p in sorted(mapped_tor_files)
        ],
        plen_m,
        compute_sums=True,
    )
    raw_mapped, _, btih_mapped, btmh_mapped = finalize_hybrid_torrent("mapped-model", hashed_m, [])
    commit_mapped = "a" * 40
    body_mapped = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/mapped-model",
        "revision": commit_mapped,
        "files": [
            {
                "path": "edit.npz",
                "size": hashed_m.file_sizes["payload.dat"],
                "sha256": hashed_m.file_hashes["payload.dat"],
                "role": "config",
                "pieces_root": hashed_m.file_roots["payload.dat"].hex(),
            },
            {
                "path": "model.basalt",
                "size": hashed_m.file_sizes["model.basalt"],
                "sha256": hashed_m.file_hashes["model.basalt"],
                "role": "weights",
                "pieces_root": hashed_m.file_roots["model.basalt"].hex(),
            },
        ],
        "torrents": [
            {
                "btih": btih_mapped,
                "btmh": btmh_mapped,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"edit.npz": "payload.dat", "model.basalt": "model.basalt"},
            }
        ],
        "torrent_file": make_torrent_file_entry(raw_mapped),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {
            "repo": "org/mapped-model",
            "commit": commit_mapped,
            "upstream_digest_alg": "sha256",
        },
        "ext": {},
    }
    ev_mapped = build_manifest_event(kp, body_mapped, created_at=1_750_000_000)
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_mapped}", "mapped-model", mapped_tor_files)

    # 3. External v1: bad .npz, bad .basalt, AND valid target-shaped v1 with .gitattributes!
    v1_bad_npz_files = {"model.basalt": good_basalt, "edit.npz": bad_npz}
    raw_v1_bad_npz, btih_v1_bad_npz = _make_seedbox_v1_torrent("v1-bad-npz", v1_bad_npz_files)
    ev_v1_bad_npz, _ = build_ext_v1_manifest(
        kp,
        repo="org/v1-bad-npz",
        btih=btih_v1_bad_npz,
        license_spdx="MIT",
        files=[
            {"path": "edit.npz", "size": len(bad_npz), "role": "config"},
            {"path": "model.basalt", "size": len(good_basalt), "role": "weights"},
        ],
        created_at=1_750_000_000,
    )
    _stage_hybrid_files(hdd_dir / f"btih-{btih_v1_bad_npz}", "v1-bad-npz", v1_bad_npz_files)

    v1_bad_basalt_files = {"model.basalt": bad_basalt}
    raw_v1_bad_basalt, btih_v1_bad_basalt = _make_seedbox_v1_torrent(
        "v1-bad-basalt", v1_bad_basalt_files
    )
    ev_v1_bad_basalt, _ = build_ext_v1_manifest(
        kp,
        repo="org/v1-bad-basalt",
        btih=btih_v1_bad_basalt,
        license_spdx="MIT",
        files=[{"path": "model.basalt", "size": len(bad_basalt), "role": "weights"}],
        created_at=1_750_000_000,
    )
    _stage_hybrid_files(
        hdd_dir / f"btih-{btih_v1_bad_basalt}", "v1-bad-basalt", v1_bad_basalt_files
    )

    v1_target_files = {
        ".gitattributes": b"*.basalt filter=lfs\n",
        "LICENSE": b"MIT\n",
        "NOTICE": b"Notice\n",
        "README.md": b"# Target\n",
        "abliteration-edit.npz": good_npz,
        "model.basalt": good_basalt,
        "model.st": b"\x36\x00\x00\x00\x00\x00\x00\x00"
        + b'{"w":{"dtype":"U8","shape":[8],"data_offsets":[0,8]}} '
        + b"\x01" * 8,
    }
    raw_v1_ok, btih_v1_ok = _make_seedbox_v1_torrent("v1-target-ok", v1_target_files)
    ev_v1_ok, _ = build_ext_v1_manifest(
        kp,
        repo="aesoteric/v1-target-ok",
        btih=btih_v1_ok,
        license_spdx="MIT",
        files=[
            {
                "path": ".gitattributes",
                "size": len(v1_target_files[".gitattributes"]),
                "role": "doc",
            },
            {"path": "LICENSE", "size": len(v1_target_files["LICENSE"]), "role": "license"},
            {"path": "NOTICE", "size": len(v1_target_files["NOTICE"]), "role": "license"},
            {"path": "README.md", "size": len(v1_target_files["README.md"]), "role": "doc"},
            {"path": "abliteration-edit.npz", "size": len(good_npz), "role": "config"},
            {"path": "model.basalt", "size": len(good_basalt), "role": "weights"},
            {"path": "model.st", "size": len(v1_target_files["model.st"]), "role": "weights"},
        ],
        created_at=1_750_000_000,
    )
    _stage_hybrid_files(hdd_dir / f"btih-{btih_v1_ok}", "v1-target-ok", v1_target_files)

    # 4. Hybrid mapped .st release (with unlisted unsafe sibling set to priority 0) admitted and completes!
    st_ok = v1_target_files["model.st"]
    st_tor = {"weights.dat": st_ok, "evil.pkl": b"unsafe"}
    h_st = hash_sources_once(
        [(p.split("/"), lambda b=st_tor[p]: io.BytesIO(b)) for p in sorted(st_tor)],
        piece_length(sum(len(v) for v in st_tor.values())),
        compute_sums=True,
    )
    raw_st, _, btih_st, btmh_st = finalize_hybrid_torrent("mapped-st", h_st, [])
    body_st = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/mapped-st",
        "revision": "b" * 40,
        "files": [
            {
                "path": "weights/model.st",
                "size": len(st_ok),
                "sha256": h_st.file_hashes["weights.dat"],
                "role": "weights",
                "pieces_root": h_st.file_roots["weights.dat"].hex(),
            }
        ],
        "torrents": [
            {
                "btih": btih_st,
                "btmh": btmh_st,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"weights/model.st": "weights.dat"},
            }
        ],
        "torrent_file": make_torrent_file_entry(raw_st),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/mapped-st", "commit": "b" * 40, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    t_st = parse_torrent(raw_st)
    assert {
        f.path: p
        for f, p in zip(t_st.files, manifest_file_priorities(t_st, body_st), strict=True)
        if not f.is_pad
    } == {"evil.pkl": 0, "weights.dat": 4}
    ev_st_ok = build_manifest_event(kp, body_st, created_at=1_750_000_000)
    _stage_hybrid_files(hdd_dir / f"btmh-{btmh_st}", "mapped-st", st_tor)

    # Pre-seed v1 metadata files into ssd_dir/metadata/ so reconcile admits them without BEP-9 peers
    meta_dir = ssd_dir / "metadata"
    meta_dir.mkdir(parents=True, exist_ok=True)
    (meta_dir / f"{btih_v1_bad_npz}.torrent").write_bytes(raw_v1_bad_npz)
    (meta_dir / f"{btih_v1_bad_basalt}.torrent").write_bytes(raw_v1_bad_basalt)
    (meta_dir / f"{btih_v1_ok}.torrent").write_bytes(raw_v1_ok)

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd_dir,
            state_dir=ssd_dir,
            max_disk_bytes=parse_byte_size("50MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            max_concurrent_admissions=10,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 500 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            ingested = sb.ingest_manifest_events(
                [
                    ev_h_bad_npz,
                    ev_h_bad_basalt,
                    ev_mapped,
                    ev_v1_bad_npz,
                    ev_v1_bad_basalt,
                    ev_v1_ok,
                    ev_st_ok,
                ]
            )
            assert ingested == 7
            await sb.reconcile_once()

            all_keys = [
                btmh_h_bad_npz,
                btmh_h_bad_basalt,
                btmh_mapped,
                btih_v1_bad_npz,
                btih_v1_bad_basalt,
                btih_v1_ok,
                btmh_st,
            ]
            for k in all_keys:
                assert sb.store.get_swarm(k) is not None, f"expected {k} to be admitted"
                if sb.engine.has_torrent(k):
                    await sb.engine.wait_complete(k, timeout=15.0)

            await sb.save_all_resume_data()

            # All 5 invalid swarms MUST be stopped and marked broken (never completed)!
            for bad_k in (
                btmh_h_bad_npz,
                btmh_h_bad_basalt,
                btmh_mapped,
                btih_v1_bad_npz,
                btih_v1_bad_basalt,
            ):
                assert not sb.engine.has_torrent(bad_k), f"expected {bad_k} to be removed"
                row = sb.store.get_swarm(bad_k)
                assert row is not None and row["state"] == "broken", (bad_k, row)
                assert row["completed_at"] is None

            # Valid target-shaped v1 (.basalt + .st) and mapped hybrid .st stay admitted and complete!
            for ok_k in (btih_v1_ok, btmh_st):
                assert sb.engine.has_torrent(ok_k)
                ok_row = sb.store.get_swarm(ok_k)
                assert ok_row is not None and ok_row["state"] != "broken"
                assert ok_row["completed_at"] is not None

    asyncio.run(_run())


def test_seedbox_peer_fingerprint_default_and_custom(tmp_path: Path) -> None:
    import ipaddress
    import socket

    from shardbee.engine import default_peer_fingerprint

    loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
    custom_fp = "-SB01-0123456789abcd"

    async def _run() -> None:
        hdd1, ssd1 = tmp_path / "hdd1", tmp_path / "ssd1"
        hdd1.mkdir()
        cfg_default = SeedboxConfig(
            data_dir=hdd1,
            state_dir=ssd1,
            max_disk_bytes=parse_byte_size("1MB"),
            min_free_bytes=0,
            relays=(),
            bt_listen=f"{loopback}:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg_default,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({loopback}),
        ) as sb_default:
            assert sb_default.engine is not None
            settings = sb_default.engine._require_session().get_settings()
            assert settings["peer_fingerprint"] == default_peer_fingerprint()

        hdd2, ssd2 = tmp_path / "hdd2", tmp_path / "ssd2"
        hdd2.mkdir()
        cfg_custom = SeedboxConfig(
            data_dir=hdd2,
            state_dir=ssd2,
            max_disk_bytes=parse_byte_size("1MB"),
            min_free_bytes=0,
            relays=(),
            bt_listen=f"{loopback}:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            peer_fingerprint=custom_fp,
        )
        async with Seedbox(
            cfg_custom,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({loopback}),
        ) as sb_custom:
            assert sb_custom.engine is not None
            settings = sb_custom.engine._require_session().get_settings()
            assert settings["peer_fingerprint"] == custom_fp

    asyncio.run(_run())


def test_seedbox_enrollment_eviction_protection_race_and_revocation(tmp_path: Path) -> None:
    import ipaddress
    import socket

    from shardbee.curator import build_curator_trust_event

    loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
    kp_cur = KeyPair.generate()
    kp_pub = KeyPair.generate()

    ev1, _, _, _, btih1, btmh1 = _make_hybrid_release(
        kp_pub, "org/model-enrolled-1", {"m1.safetensors": b"1" * 65_536}, trackers=[]
    )
    ev2, _, _, _, btih2, btmh2 = _make_hybrid_release(
        kp_pub, "org/model-enrolled-2", {"m2.safetensors": b"2" * 65_536}, trackers=[]
    )
    ev3, _, _, _, btih3, btmh3 = _make_hybrid_release(
        kp_pub, "org/model-challenger", {"m3.safetensors": b"3" * 65_536}, trackers=[]
    )
    seeders_map = {btih1: 100, btih2: 50, btih3: 0}

    ev_trust, _ = build_curator_trust_event(
        kp_cur,
        seedbox_publishers=[kp_pub.pubkey_hex],
        created_at=1_750_000_005,
    )
    ev_revoke, _ = build_curator_trust_event(
        kp_cur,
        seedbox_publishers=[],
        ignored_publishers=[kp_pub.pubkey_hex],
        created_at=1_750_100_000,
    )

    now = [1_750_000_010.0]
    enrolled: set[str] = {btmh1, btmh2}
    enroll_after_select: set[str] = set()
    select_seen: set[str] = set()

    def _is_enrolled(btmh: str) -> bool:
        if btmh in enroll_after_select:
            if btmh not in select_seen:
                select_seen.add(btmh)
                return False
            return True
        return btmh in enrolled

    hdd, ssd = tmp_path / "hdd", tmp_path / "ssd"
    hdd.mkdir()

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd,
            state_dir=ssd,
            max_disk_bytes=140_000,
            min_free_bytes=0,
            relays=(),
            publishers=(),
            official_publishers=frozenset({kp_pub.pubkey_hex}),
            curators=(kp_cur.pubkey_hex,),
            bt_listen=f"{loopback}:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            evict_hysteresis_s=86_400.0,
        )
        async with Seedbox(
            cfg,
            clock=lambda: now[0],
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({loopback}),
            seeders_lookup=lambda _bs: seeders_map,
            is_enrolled=_is_enrolled,
        ) as sb:
            assert sb.store is not None and sb.engine is not None
            assert sb.ingest_curator_events([ev_trust], now=int(now[0])) == 1
            assert sb.ingest_manifest_events([ev1, ev2]) == 2
            r1 = await sb.reconcile_once()
            assert r1["admitted"] == 2

            # Enrollment never mutates swarms.pinned
            row1 = sb.store.get_swarm(btmh1)
            row2 = sb.store.get_swarm(btmh2)
            assert row1 is not None and not bool(row1["pinned"])
            assert row2 is not None and not bool(row2["pinned"])

            # Discover higher-priority ev3 and advance past hysteresis; both enrolled swarms survive
            assert sb.ingest_manifest_events([ev3]) == 1
            now[0] += 90_000.0
            r2 = await sb.reconcile_once()
            assert r2["evicted"] == 0
            assert r2["admitted"] == 0
            assert sb.store.get_swarm(btmh1) is not None
            assert sb.store.get_swarm(btmh2) is not None
            assert sb.store.get_swarm(btmh3) is None

            # Race: btmh2 is not enrolled during victim selection, then enrolled right before eviction
            enrolled.discard(btmh2)
            enroll_after_select.add(btmh2)
            r3 = await sb.reconcile_once()
            assert r3["evicted"] == 0
            assert r3["admitted"] == 0
            assert btmh2 in select_seen
            row2_after_race = sb.store.get_swarm(btmh2)
            assert row2_after_race is not None and row2_after_race["state"] == "active"
            assert (hdd / f"btmh-{btmh2}").is_dir()

            # Once enrollment ends, btmh2 is evicted and ev3 is admitted; enrolled btmh1 still survives
            enroll_after_select.discard(btmh2)
            r4 = await sb.reconcile_once()
            assert r4["evicted"] == 1
            assert r4["admitted"] == 1
            assert sb.store.get_swarm(btmh2) is None
            assert not (hdd / f"btmh-{btmh2}").exists()
            assert sb.store.get_swarm(btmh1) is not None
            assert sb.store.get_swarm(btmh3) is not None
            assert not bool(sb.store.get_swarm(btmh1)["pinned"])

            # Curator revocation still stops an enrolled swarm (btmh1)
            now[0] += 10_000.0
            assert sb.ingest_curator_events([ev_revoke], now=int(now[0])) == 1
            r5 = await sb.reconcile_once()
            assert r5["admitted"] == 0
            assert not sb.engine.has_torrent(btmh1)
            row1_rev = sb.store.get_swarm(btmh1)
            assert row1_rev is not None and row1_rev["state"] == "paused_revoked"

    asyncio.run(_run())


def _seed_store_row(
    st: object,
    *,
    key: str,
    btih: str,
    btmh: str,
    pubkey: str,
    repo: str,
    body: dict[str, object],
    save_path: Path,
    wanted: int,
    state: str = "active",
    admitted_at: float = 1_750_000_000.0,
) -> None:
    st.upsert_swarm(  # type: ignore[attr-defined]
        swarm_key=key,
        release_kind="hybrid",
        btih=btih,
        btmh=btmh,
        pubkey=pubkey,
        repo=repo,
        revision=str(body["revision"]),
        save_path=str(save_path),
        total_wanted=wanted,
        pinned=False,
        official=False,
        seeders=None,
        state=state,
        admitted_at=admitted_at,
        updated_at=admitted_at,
        trackers=[],
        body=body,
    )


@pytest.mark.timeout(45)
def test_oversized_resume_is_removed_unread_and_rechecked_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import logging
    import os
    import libtorrent as lt
    from shardbee.engine import _ih_key
    from shardbee.seedbox import SeedboxStore

    kp = KeyPair.generate()
    ssd, hdd = tmp_path / "ssd", tmp_path / "hdd"
    hdd.mkdir()
    payload = {"w.safetensors": bytes((i * 19) % 256 for i in range(65_536))}
    _, body, raw, rev, btih, btmh = _make_hybrid_release(kp, "org/huge-res", payload, trackers=[])
    (ssd / "metadata").mkdir(parents=True)
    (ssd / "resume").mkdir(parents=True)
    (ssd / "metadata" / f"{btmh}.torrent").write_bytes(raw)
    _stage_hybrid_files(hdd / f"btmh-{btmh}", rev, payload)
    res_path = ssd / "resume" / f"{btmh}.fastresume"
    res_path.write_bytes(b"")
    os.truncate(res_path, 536_870_912)
    with SeedboxStore(ssd / "seedbox.sqlite3") as st:
        _seed_store_row(
            st,
            key=btmh,
            btih=btih,
            btmh=btmh,
            pubkey=kp.pubkey_hex,
            repo="org/huge-res",
            body=body,
            save_path=hdd / f"btmh-{btmh}",
            wanted=65_536,
        )

    cfg = SeedboxConfig(
        data_dir=hdd,
        state_dir=ssd,
        max_disk_bytes=parse_byte_size("10MB"),
        min_free_bytes=0,
        relays=(),
        publishers=(kp.pubkey_hex,),
        bt_listen="127.0.0.1:0",
        enable_dht=False,
        allow_loopback=True,
        include_primary_tracker=False,
    )

    async def _run() -> None:
        orig_read_bytes, orig_open = Path.read_bytes, Path.open

        def _guard_read(self: Path) -> bytes:
            if self == res_path:
                pytest.fail("oversized resume must never be read")
            return orig_read_bytes(self)

        def _guard_open(self: Path, *a: object, **kw: object):
            if self == res_path:
                pytest.fail("oversized resume must never be opened")
            return orig_open(self, *a, **kw)  # type: ignore[arg-type]

        monkeypatch.setattr(Path, "read_bytes", _guard_read)
        monkeypatch.setattr(Path, "open", _guard_open)
        caplog.set_level(logging.WARNING, logger="shardbee.seedbox")

        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and not res_path.exists()
            over_logs = [
                r.getMessage()
                for r in caplog.records
                if "over libtorrent's limit" in r.getMessage()
            ]
            assert (
                len(over_logs) == 1
                and "removed, rechecking once; new saves are compact" in over_logs[0]
            )
            await sb.engine.wait_complete(btmh, timeout=15.0)
            assert sb.engine.status(btmh).is_seeding
            monkeypatch.undo()
            assert await sb.save_all_resume_data() == 1
            assert res_path.is_file() and res_path.stat().st_size < 65_536

        states: list[int] = []
        orig_start = LibtorrentEngine.start

        def _spy_start(self: LibtorrentEngine) -> None:
            orig_start(self)
            orig_dispatch = self._dispatch

            def _spy_dispatch(alert: object) -> None:
                if isinstance(alert, lt.state_changed_alert) and alert.handle.is_valid():
                    if _ih_key(alert.handle.info_hashes()) == btmh:
                        states.extend((int(alert.prev_state), int(alert.state)))
                orig_dispatch(alert)

            self._dispatch = _spy_dispatch  # type: ignore[method-assign]

        monkeypatch.setattr(LibtorrentEngine, "start", _spy_start)
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb2:
            assert sb2.engine is not None
            await sb2.engine.wait_complete(btmh, timeout=15.0)
            assert sb2.engine.status(btmh).is_seeding
        assert states and int(lt.torrent_status.states.checking_files) not in states

    asyncio.run(_run())


@pytest.mark.timeout(90)
@pytest.mark.parametrize("site", ["startup", "paused"])
@pytest.mark.parametrize("mode", ["garbage", "empty", "read_error", "failed_quarantine"])
def test_bad_resume_recovers_at_both_sites(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    site: str,
    mode: str,
) -> None:
    import logging
    import os
    from shardbee.curator import build_curator_trust_event
    from shardbee.seedbox import SeedboxStore

    kp_cur, kp_pub = KeyPair.generate(), KeyPair.generate()
    ssd, hdd = tmp_path / "ssd", tmp_path / "hdd"
    hdd.mkdir()
    _, body_a, raw_a, rev_a, btih_a, btmh_a = _make_hybrid_release(
        kp_pub, "org/bad-a", {"a.safetensors": b"A" * 32_768}, trackers=[]
    )
    _, body_b, raw_b, rev_b, btih_b, btmh_b = _make_hybrid_release(
        kp_pub, "org/good-b", {"b.safetensors": b"B" * 32_768}, trackers=[]
    )
    (ssd / "metadata").mkdir(parents=True)
    (ssd / "resume").mkdir(parents=True)
    (ssd / "metadata" / f"{btmh_a}.torrent").write_bytes(raw_a)
    (ssd / "metadata" / f"{btmh_b}.torrent").write_bytes(raw_b)
    _stage_hybrid_files(hdd / f"btmh-{btmh_a}", rev_a, {"a.safetensors": b"A" * 32_768})
    _stage_hybrid_files(hdd / f"btmh-{btmh_b}", rev_b, {"b.safetensors": b"B" * 32_768})

    bad_res = ssd / "resume" / f"{btmh_a}.fastresume"
    bad_copy = ssd / "resume" / f"{btmh_a}.fastresume.bad"
    bad_res.write_bytes(b"" if mode == "empty" else b"corrupt-resume-data!!!")

    init_state = "active" if site == "startup" else "paused_revoked"
    with SeedboxStore(ssd / "seedbox.sqlite3") as st:
        _seed_store_row(
            st,
            key=btmh_a,
            btih=btih_a,
            btmh=btmh_a,
            pubkey=kp_pub.pubkey_hex,
            repo="org/bad-a",
            body=body_a,
            save_path=hdd / f"btmh-{btmh_a}",
            wanted=32_768,
            state=init_state,
            admitted_at=1_750_000_000.0,
        )
        _seed_store_row(
            st,
            key=btmh_b,
            btih=btih_b,
            btmh=btmh_b,
            pubkey=kp_pub.pubkey_hex,
            repo="org/good-b",
            body=body_b,
            save_path=hdd / f"btmh-{btmh_b}",
            wanted=32_768,
            state=init_state,
            admitted_at=1_750_000_010.0,
        )

    orig_read_bytes, orig_replace = Path.read_bytes, os.replace
    if mode == "read_error":

        def _fail_read(self: Path) -> bytes:
            if self == bad_res:
                raise PermissionError("denied")
            return orig_read_bytes(self)

        monkeypatch.setattr(Path, "read_bytes", _fail_read)
    elif mode == "failed_quarantine":

        def _fail_replace(src: object, dst: object) -> None:
            if Path(str(src)) == bad_res:
                raise OSError("read-only")
            orig_replace(src, dst)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "replace", _fail_replace)

    caplog.set_level(logging.WARNING, logger="shardbee.seedbox")

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd,
            state_dir=ssd,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp_pub.pubkey_hex,) if site == "startup" else (),
            curators=() if site == "startup" else (kp_cur.pubkey_hex,),
            enable_hf_webseed=False,
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.store is not None
            if site == "paused":
                ev_t, _ = build_curator_trust_event(
                    kp_cur, seedbox_publishers=[kp_pub.pubkey_hex], created_at=1_750_000_020
                )
                assert sb.ingest_curator_events([ev_t]) == 1
                res = await sb.reconcile_once()
                assert res["readmitted"] == 2
            assert sb.engine.has_torrent(btmh_a) and sb.engine.has_torrent(btmh_b)
            await sb.engine.wait_complete(btmh_a, timeout=15.0)
            await sb.engine.wait_complete(btmh_b, timeout=15.0)

        msgs = [r.getMessage() for r in caplog.records if btmh_a in r.getMessage()]
        assert len(msgs) == 1
        if mode == "failed_quarantine":
            assert "could not keep a copy (OSError), rechecking from metadata" in msgs[0]
            assert not bad_copy.exists()
        else:
            assert "kept as .bad, rechecking from metadata" in msgs[0]
            assert bad_copy.is_file()
            if mode == "empty":
                assert "(0 bytes, empty file)" in msgs[0]
            elif mode == "read_error":
                assert "PermissionError)" in msgs[0]

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_eviction_removes_bad_resume(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    ssd, hdd = tmp_path / "ssd", tmp_path / "hdd"
    hdd.mkdir()
    ev_a, _, _, rev_a, _, btmh_a = _make_hybrid_release(
        kp, "org/evict-a", {"a.safetensors": b"A" * 40_000}, trackers=[]
    )
    ev_b, _, _, rev_b, _, btmh_b = _make_hybrid_release(
        kp, "org/evict-b", {"b.safetensors": b"B" * 40_000}, trackers=[]
    )
    _stage_hybrid_files(hdd / f"btmh-{btmh_a}", rev_a, {"a.safetensors": b"A" * 40_000})
    _stage_hybrid_files(hdd / f"btmh-{btmh_b}", rev_b, {"b.safetensors": b"B" * 40_000})
    now = [1_750_000_000.0]

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd,
            state_dir=ssd,
            max_disk_bytes=50_000,
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            pins=(btmh_b,),
            enable_hf_webseed=False,
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
            evict_hysteresis_s=60.0,
        )
        async with Seedbox(
            cfg,
            clock=lambda: now[0],
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.ingest_manifest_events([ev_a]) == 1
            assert (await sb.reconcile_once())["admitted"] == 1
            res_ok = ssd / "resume" / f"{btmh_a}.fastresume"
            res_bad = ssd / "resume" / f"{btmh_a}.fastresume.bad"
            res_ok.write_bytes(b"ok")
            res_bad.write_bytes(b"bad")
            now[0] += 120.0
            assert sb.ingest_manifest_events([ev_b]) == 1
            r2 = await sb.reconcile_once()
            assert r2["evicted"] == 1 and r2["admitted"] == 1
            assert not res_ok.exists() and not res_bad.exists()

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_failed_resume_save_logs_and_keeps_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    kp = KeyPair.generate()
    ssd, hdd = tmp_path / "ssd", tmp_path / "hdd"
    hdd.mkdir()
    ev_a, _, _, rev_a, _, btmh_a = _make_hybrid_release(
        kp, "org/save-a", {"a.safetensors": b"A" * 32_768}, trackers=[]
    )
    ev_b, _, _, rev_b, _, btmh_b = _make_hybrid_release(
        kp, "org/save-b", {"b.safetensors": b"B" * 32_768}, trackers=[]
    )
    _stage_hybrid_files(hdd / f"btmh-{btmh_a}", rev_a, {"a.safetensors": b"A" * 32_768})
    _stage_hybrid_files(hdd / f"btmh-{btmh_b}", rev_b, {"b.safetensors": b"B" * 32_768})

    async def _run() -> None:
        cfg = SeedboxConfig(
            data_dir=hdd,
            state_dir=ssd,
            max_disk_bytes=parse_byte_size("10MB"),
            min_free_bytes=0,
            relays=(),
            publishers=(kp.pubkey_hex,),
            enable_hf_webseed=False,
            bt_listen="127.0.0.1:0",
            enable_dht=False,
            allow_loopback=True,
            include_primary_tracker=False,
        )
        caplog.set_level(logging.WARNING, logger="shardbee.seedbox")
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None
            assert sb.ingest_manifest_events([ev_a, ev_b]) == 2
            assert (await sb.reconcile_once())["admitted"] == 2
            await sb.engine.wait_complete(btmh_a, timeout=15.0)
            await sb.engine.wait_complete(btmh_b, timeout=15.0)
            res_a = ssd / "resume" / f"{btmh_a}.fastresume"
            res_b = ssd / "resume" / f"{btmh_b}.fastresume"
            res_a.write_bytes(b"previous-resume-a")
            orig_save = sb.engine.save_resume_data

            async def _flaky_save(key: str, *, timeout: float = 10.0) -> bytes:
                if key == btmh_a:
                    raise OSError("disk full")
                return await orig_save(key, timeout=timeout)

            monkeypatch.setattr(sb.engine, "save_resume_data", _flaky_save)
            assert await sb.save_all_resume_data() == 1
            assert res_a.read_bytes() == b"previous-resume-a"
            assert res_b.is_file() and len(res_b.read_bytes()) > 0
            assert any(
                f"could not save fastresume for {btmh_a} (OSError); keeping the previous file"
                in r.getMessage()
                for r in caplog.records
            )

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_save_all_resume_data_skips_checking_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    kp = KeyPair.generate()
    ssd, hdd = tmp_path / "ssd", tmp_path / "hdd"
    hdd.mkdir()
    ev_a, _, _, rev_a, _, btmh_a = _make_hybrid_release(
        kp, "org/chk-a", {"a.safetensors": b"A" * 32_768}, trackers=[]
    )
    _stage_hybrid_files(hdd / f"btmh-{btmh_a}", rev_a, {"a.safetensors": b"A" * 32_768})
    cfg = SeedboxConfig(
        data_dir=hdd,
        state_dir=ssd,
        max_disk_bytes=parse_byte_size("10MB"),
        min_free_bytes=0,
        relays=(),
        publishers=(kp.pubkey_hex,),
        enable_hf_webseed=False,
        bt_listen="127.0.0.1:0",
        enable_dht=False,
        allow_loopback=True,
        include_primary_tracker=False,
    )

    async def _run() -> None:
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.engine is not None and sb.ingest_manifest_events([ev_a]) == 1
            assert (await sb.reconcile_once())["admitted"] == 1
            await sb.engine.wait_complete(btmh_a, timeout=15.0)
            res = ssd / "resume" / f"{btmh_a}.fastresume"
            orig_st, override = sb.engine.status, [None]
            monkeypatch.setattr(
                sb.engine,
                "status",
                lambda k: (
                    replace(orig_st(k), state=override[0], is_finished=False)
                    if override[0]
                    else orig_st(k)
                ),
            )
            for chk_state in ("checking_files", "queued_for_checking", "checking_resume_data"):
                override[0] = chk_state
                res.write_bytes(b"existing-resume")
                assert (
                    await sb.save_all_resume_data() == 0 and res.read_bytes() == b"existing-resume"
                )
                res.unlink()
                assert await sb.save_all_resume_data() == 0 and not res.exists()
            override[0] = None
            assert await sb.save_all_resume_data() == 1 and res.is_file() and res.stat().st_size > 0

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_startup_restore_safety_error_does_not_quarantine_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from shardbee.seedbox import SeedboxStore

    kp = KeyPair.generate()
    ssd, hdd = tmp_path / "ssd", tmp_path / "hdd"
    hdd.mkdir()
    _, body, raw, _, btih, btmh = _make_hybrid_release(
        kp, "org/safe-err", {"a.safetensors": b"A" * 32_768}, trackers=[]
    )
    (ssd / "metadata").mkdir(parents=True)
    (ssd / "resume").mkdir(parents=True)
    (ssd / "metadata" / f"{btmh}.torrent").write_bytes(raw)
    res_path = ssd / "resume" / f"{btmh}.fastresume"
    res_path.write_bytes(b"healthy-resume")
    with SeedboxStore(ssd / "seedbox.sqlite3") as st:
        _seed_store_row(
            st,
            key=btmh,
            btih=btih,
            btmh=btmh,
            pubkey=kp.pubkey_hex,
            repo="org/safe-err",
            body=body,
            save_path=hdd / f"btmh-{btmh}",
            wanted=32_768,
        )
    monkeypatch.setattr(
        Seedbox,
        "_add_swarm_to_engine",
        lambda *_a, **_kw: (_ for _ in ()).throw(safety.SafetyError("policy")),
    )
    cfg = SeedboxConfig(
        data_dir=hdd,
        state_dir=ssd,
        max_disk_bytes=parse_byte_size("10MB"),
        min_free_bytes=0,
        relays=(),
        publishers=(kp.pubkey_hex,),
        enable_hf_webseed=False,
        bt_listen="127.0.0.1:0",
        enable_dht=False,
        allow_loopback=True,
        include_primary_tracker=False,
    )

    async def _run() -> None:
        async with Seedbox(
            cfg,
            disk_free_fn=lambda _p: 100 * 1024 * 1024,
            local_ips_fn=lambda: frozenset({"127.0.0.1"}),
        ) as sb:
            assert sb.store is not None and sb.store.get_swarm(btmh)["state"] == "broken"
            assert res_path.read_bytes() == b"healthy-resume"
            assert not (ssd / "resume" / f"{btmh}.fastresume.bad").exists()

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_seedbox_completed_pinned_runtime_pack_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D2/D3: seedbox validates completed pinned runtime packs via validate_open_file; tampered pack marked broken."""
    import hashlib
    import io

    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
    from shardbee.manifest import derive_native_revision, make_torrent_file_entry
    from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once, piece_length

    pack, good_bytes = "models/ar.tzf.gz", b"\x1f\x8b\x08\x00" + bytes((i * 13) % 256 for i in range(32_768))
    bad_bytes, good_sha = good_bytes[:-1] + bytes([good_bytes[-1] ^ 0xFF]), hashlib.sha256(good_bytes).hexdigest()
    monkeypatch.setattr(safety, "PINNED_RUNTIME_PACKS", {pack: (len(good_bytes), good_sha)})
    kp, ssd, hdd = KeyPair.generate(), tmp_path / "ssd", tmp_path / "hdd"
    hdd.mkdir()

    def _build_pack(repo: str, disk_bytes: bytes) -> tuple[object, str, str]:
        h = hash_sources_once([(pack.split("/"), lambda: io.BytesIO(disk_bytes))], piece_length(len(disk_bytes)), compute_sums=True)
        draft = {"schema": MANIFEST_SCHEMA, "repo": repo, "license": "MIT", "ext": {}, "files": [{"path": pack, "size": len(good_bytes), "sha256": good_sha, "role": "weights", "pieces_root": h.file_roots[pack].hex()}]}
        rev = derive_native_revision(draft)
        raw, _, btih, btmh = finalize_hybrid_torrent(rev, h, [])
        body = {**draft, "revision": rev, "torrents": [{"btih": btih, "btmh": btmh, "profile": PROFILE_NATIVE, "role": "own", "file_map": {pack: pack}}], "torrent_file": make_torrent_file_entry(raw), "web_seeds": [], "trackers": []}
        return build_manifest_event(kp, body, created_at=1_750_000_000), rev, btmh

    ev_ok, rev_ok, btmh_ok = _build_pack("org/pack-ok", good_bytes)
    ev_bad, rev_bad, btmh_bad = _build_pack("org/pack-bad", bad_bytes)
    _stage_hybrid_files(hdd / f"btmh-{btmh_ok}", rev_ok, {pack: good_bytes})
    _stage_hybrid_files(hdd / f"btmh-{btmh_bad}", rev_bad, {pack: bad_bytes})

    async def _run() -> None:
        cfg = SeedboxConfig(data_dir=hdd, state_dir=ssd, max_disk_bytes=parse_byte_size("50MB"), min_free_bytes=0, relays=(), publishers=(kp.pubkey_hex,), bt_listen="127.0.0.1:0", enable_dht=False, allow_loopback=True, include_primary_tracker=False, max_concurrent_admissions=4)
        async with Seedbox(cfg, disk_free_fn=lambda _p: 500 * 1024 * 1024, local_ips_fn=lambda: frozenset({"127.0.0.1"})) as sb:
            assert sb.engine is not None and sb.store is not None and sb.ingest_manifest_events([ev_ok, ev_bad]) == 2
            await sb.reconcile_once()
            for k in (btmh_ok, btmh_bad):
                await sb.engine.wait_complete(k, timeout=15.0)
            await sb.save_all_resume_data()
            assert sb.engine.has_torrent(btmh_ok) and sb.store.get_swarm(btmh_ok)["completed_at"] is not None
            bad_row = sb.store.get_swarm(btmh_bad)
            assert not sb.engine.has_torrent(btmh_bad) and bad_row is not None and bad_row["state"] == "broken" and bad_row["completed_at"] is None

    asyncio.run(_run())
