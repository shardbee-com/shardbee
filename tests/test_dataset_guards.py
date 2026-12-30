"""MR1 Commit 5 & 6 tests: O3 seedbox, daemon, curate pin, and funding guards (G3-G31)."""

from __future__ import annotations

import asyncio
import json
import shutil
import time
import types
from pathlib import Path
from typing import Any

import pytest

import shardbee.dataset_policy as dp
from shardbee.bounty.events import manifest_digest
from shardbee.cli import (
    _load_manifest_and_meta,
    _offer_eligible_in_store,
)
from shardbee.cli import build_parser as build_cli_parser
from shardbee.cli import main as cli_main
from shardbee.constants import get_paths
from shardbee.curator import build_curator_trust_event
from shardbee.daemon import ControlClient, Daemon, DaemonConfig
from shardbee.donations.cli import _build_parser as build_donations_parser
from shardbee.index import Index
from shardbee.manifest import build_manifest_event
from shardbee.nostr import Event, KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.publish import keygen
from shardbee.seedbox import (
    Seedbox,
    SeedboxConfig,
    SeedboxError,
    SeedboxStore,
    compute_priority_key,
)
from shardbee.seedbox_earn import SeedboxEarner
from shardbee.store import Store
from shardbee.torrent.profile import parse_torrent
from tests.fakes.relay import FakeRelay
from tests.test_dataset_store import _make_dataset_release, _make_model_release


def _three_dataset_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Build the 3 canonical O3 dataset releases: contested+ours, MIT+independent, MIT+ours."""
    our_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({our_kp.pubkey_hex}))

    c_ev, c_body, c_raw, c_refs = _make_dataset_release(
        our_kp,
        tmp_path / "ds_our_contested",
        repo="datasets/our/contested",
        license_str="mitnc-1.0",
        files={"data/000.parquet": b"PAR1" + b"contested_bytes_1234" + b"PAR1"},
    )
    i_ev, i_body, i_raw, i_refs = _make_dataset_release(
        ind_kp,
        tmp_path / "ds_ind_mit",
        repo="datasets/ind/mit",
        license_str="MIT",
        files={"data/000.parquet": b"PAR1" + b"ind_mit_bytes_123456" + b"PAR1"},
    )
    o_ev, o_body, o_raw, o_refs = _make_dataset_release(
        our_kp,
        tmp_path / "ds_our_mit",
        repo="datasets/our/mit",
        license_str="MIT",
        files={"data/000.parquet": b"PAR1" + b"our_mit_bytes_123456" + b"PAR1"},
    )
    return {
        "our_kp": our_kp,
        "ind_kp": ind_kp,
        "our_contested": (c_ev, c_body, c_raw, c_refs),
        "ind_mit": (i_ev, i_body, i_raw, i_refs),
        "our_mit": (o_ev, o_body, o_raw, o_refs),
    }


def _seedbox_cfg(
    tmp_path: Path,
    *,
    publishers: tuple[str, ...],
    max_disk_bytes: int = 100 * 1024 * 1024,
    min_free_bytes: int = 0,
    pins: frozenset[str] = frozenset(),
    curators: tuple[str, ...] = (),
    trusted_crawlers: frozenset[str] = frozenset(),
    evict_hysteresis_s: float = 0.0,
) -> SeedboxConfig:
    data_dir = tmp_path / "hdd"
    state_dir = tmp_path / "ssd"
    data_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    return SeedboxConfig(
        data_dir=data_dir,
        state_dir=state_dir,
        max_disk_bytes=max_disk_bytes,
        min_free_bytes=min_free_bytes,
        relays=(),
        publishers=publishers,
        official_publishers=frozenset(publishers),
        curators=curators,
        pins=pins,
        trusted_crawlers=trusted_crawlers,
        enable_hf_webseed=False,
        bt_listen="127.0.0.1:0",
        enable_dht=False,
        allow_loopback=True,
        allow_primary_ip=True,
        include_primary_tracker=False,
        evict_hysteresis_s=evict_hysteresis_s,
        max_concurrent_admissions=10,
    )


def _persist_swarm_directly(
    sb: Seedbox,
    ev: Event,
    body: dict[str, Any],
    raw_t: bytes,
    *,
    state: str = "active",
    completed_at: float | None = None,
    admitted_at: float = 1000.0,
    total_wanted: int | None = None,
    src_dir: Path | None = None,
) -> str:
    assert sb.store is not None
    primary = body["torrents"][0]
    btih, btmh = primary["btih"], primary["btmh"]
    save_dir = sb._swarm_save_dir("hybrid", btmh)
    save_dir.mkdir(parents=True, exist_ok=True)
    if src_dir is not None:
        meta = parse_torrent(raw_t)
        target_root = save_dir / meta.name
        if target_root.exists():
            shutil.rmtree(target_root)
        shutil.copytree(src_dir, target_root)
    sb._metadata_path(btmh).write_bytes(raw_t)
    wanted = (
        total_wanted if total_wanted is not None else sum(int(f["size"]) for f in body["files"])
    )
    sb.store.upsert_discovered(
        swarm_key=btmh,
        release_kind="hybrid",
        btih=btih,
        btmh=btmh,
        ev=ev,
        body=body,
        estimated_bytes=wanted,
        trackers=[],
    )
    sb.store.upsert_swarm(
        swarm_key=btmh,
        release_kind="hybrid",
        btih=btih,
        btmh=btmh,
        pubkey=ev.pubkey,
        repo=body["repo"],
        revision=body["revision"],
        save_path=str(save_dir),
        total_wanted=wanted,
        pinned=False,
        official=False,
        seeders=1,
        state=state,
        admitted_at=admitted_at,
        updated_at=admitted_at,
        trackers=[],
        body=body,
    )
    if completed_at is not None:
        sb.store.mark_swarm_completed(btmh, completed_at=completed_at)
    return btmh


def test_trusted_crawler_flag_wired_on_all_cli_surfaces() -> None:
    pk = KeyPair.generate().npub
    cli_p = build_cli_parser()
    for argv in (
        ["daemon", "--trusted-crawler", pk],
        ["seedbox", "--max-disk", "1GB", "--data-dir", "/tmp", "--trusted-crawler", pk],
        ["publish", "/tmp", "--repo", "m", "--trusted-crawler", pk],
        ["import", "hf", "org/m", "--trusted-crawler", pk],
        ["bounty", "list", "--trusted-crawler", pk],
        ["bounty", "publish", "bid", "--trusted-crawler", pk],
        [
            "bounty",
            "enroll",
            "bid",
            "--endpoint",
            "192.0.2.1:6881",
            "--payout-address",
            "0x" + "11" * 20,
            "--trusted-crawler",
            pk,
        ],
        ["bounty", "serve", "bid", "--trusted-crawler", pk],
        ["bounty", "verify", "bid", "--trusted-crawler", pk],
        ["curate", "pin", "add", "org/m", "--trusted-crawler", pk],
    ):
        ns = cli_p.parse_args(argv)
        assert ns.trusted_crawler == [pk]

    don_p = build_donations_parser()
    for sub in ("publish", "verify"):
        ns = don_p.parse_args([sub, "--state-dir", "/tmp", "--trusted-crawler", pk])
        assert ns.trusted_crawler == [pk]


# --- G3: Curator pins and import-hf --pin ---


def test_curate_pin_refuses_ineligible_dataset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cur_home = tmp_path / "cur_home"
    paths = get_paths(cur_home)
    paths.ensure_dirs()
    keygen(paths)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                for key in ("our_contested", "ind_mit", "our_mit"):
                    await pool.publish(cases[key][0])

            # 1. import-hf --pin on dataset is always refused
            rc_imp = await asyncio.to_thread(
                cli_main,
                [
                    "curate",
                    "import-hf",
                    "datasets/our/mit",
                    "--pin",
                    "--init",
                    "--home",
                    str(cur_home),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert rc_imp != 0
            assert "datasets can't be pinned while importing" in capsys.readouterr().err

            # 2. Contested+ours and MIT+independent refused by repo, btih, and btmh
            for key in ("our_contested", "ind_mit"):
                _ev, body, _raw, _refs = cases[key]
                p0 = body["torrents"][0]
                for target in (body["repo"], p0["btih"], p0["btmh"]):
                    rc = await asyncio.to_thread(
                        cli_main,
                        [
                            "curate",
                            "pin",
                            "add",
                            target,
                            "--init",
                            "--home",
                            str(cur_home),
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    assert rc != 0
                    assert "this dataset can't be pinned:" in capsys.readouterr().err

            # 3. MIT+ours succeeds by repo, btih, and btmh
            _ev_o, body_o, _raw_o, _refs_o = cases["our_mit"]
            p0_o = body_o["torrents"][0]
            for idx_t, target in enumerate((body_o["repo"], p0_o["btih"], p0_o["btmh"])):
                argv = [
                    "curate",
                    "pin",
                    "add",
                    target,
                    "--home",
                    str(cur_home),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ]
                if idx_t == 0:
                    argv.append("--init")
                rc = await asyncio.to_thread(cli_main, argv)
                assert rc == 0, capsys.readouterr().err
                capsys.readouterr()

    asyncio.run(_run())


# --- G4: Seedbox ingest, before storing ---


def test_seedbox_ingest_ignores_ineligible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cfg = _seedbox_cfg(
        tmp_path, publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex)
    )
    sb = Seedbox(cfg)
    sb.store = SeedboxStore(sb.db_path)
    try:
        accepted = sb.ingest_manifest_events(
            [cases["our_contested"][0], cases["ind_mit"][0], cases["our_mit"][0]]
        )
        assert accepted == 1
        disc = sb.store.list_discovered()
        assert len(disc) == 1
        assert disc[0]["repo"] == cases["our_mit"][1]["repo"]
    finally:
        sb.store.close()


# --- G5: Pin matching ---


def test_pin_never_grants_eligibility(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    all_pins: set[str] = set()
    for key in ("our_contested", "ind_mit", "our_mit"):
        b = cases[key][1]
        p0 = b["torrents"][0]
        all_pins.update((b["repo"], p0["btih"], p0["btmh"]))
    cfg = _seedbox_cfg(
        tmp_path,
        publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex),
        pins=frozenset(all_pins),
    )
    sb = Seedbox(cfg)

    for key, exp in (("our_contested", False), ("ind_mit", False), ("our_mit", True)):
        ev, body, _raw, _refs = cases[key]
        p0 = body["torrents"][0]
        assert (
            sb._is_pinned(
                swarm_key=p0["btmh"],
                btih=p0["btih"],
                btmh=p0["btmh"],
                repo=body["repo"],
                body=body,
                pubkey=ev.pubkey,
            )
            is exp
        )


# --- G6: Startup restore, including completed paused swarms ---


def test_restore_skips_persisted_ineligible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cfg = _seedbox_cfg(
        tmp_path, publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex)
    )
    # Pre-seed DB directly with all 3 datasets: contested+ours active, ind_mit completed+paused_revoked, our_mit active
    sb_pre = Seedbox(cfg)
    sb_pre.metadata_dir.mkdir(parents=True, exist_ok=True)
    sb_pre.store = SeedboxStore(sb_pre.db_path)
    k_c = _persist_swarm_directly(sb_pre, *cases["our_contested"][:3], state="active")
    k_i = _persist_swarm_directly(
        sb_pre, *cases["ind_mit"][:3], state="paused_revoked", completed_at=1000.0
    )
    k_o = _persist_swarm_directly(sb_pre, *cases["our_mit"][:3], state="active")
    sb_pre.store.close()

    sb = Seedbox(cfg)
    sb.start()
    try:
        assert sb.engine is not None and sb.store is not None
        assert not sb.engine.has_torrent(k_c)
        assert not sb.engine.has_torrent(k_i)
        assert sb.engine.has_torrent(k_o)
        assert sb.store.get_swarm(k_c)["state"] == "paused_revoked"
        assert sb.store.get_swarm(k_i)["state"] == "paused_revoked"
        assert sb.store.get_swarm(k_o)["state"] == "active"
    finally:
        sb._cleanup_sync()


# --- G7: Live revocation (even with no curator configured) ---


def test_active_ineligible_is_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    # Start with ind_kp temporarily in trusted_crawlers so ind_mit is active, then drop trusted_crawlers!
    cfg = _seedbox_cfg(
        tmp_path,
        publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex),
        curators=(),
        trusted_crawlers=frozenset({cases["ind_kp"].pubkey_hex}),
    )
    sb = Seedbox(cfg)
    sb.start()
    try:
        assert sb.store is not None and sb.engine is not None
        k_i = _persist_swarm_directly(sb, *cases["ind_mit"][:3], state="active")
        k_o = _persist_swarm_directly(sb, *cases["our_mit"][:3], state="active")
        # Add both to engine while ind_kp is trusted
        sb._add_swarm_to_engine(
            release_kind="hybrid",
            swarm_key=k_i,
            btih=cases["ind_mit"][1]["torrents"][0]["btih"],
            torrent_bytes=cases["ind_mit"][2],
            body=cases["ind_mit"][1],
            save_dir=sb._swarm_save_dir("hybrid", k_i),
            trackers=[],
            resume_data=None,
            signer_pubkey=cases["ind_kp"].pubkey_hex,
        )
        sb._add_swarm_to_engine(
            release_kind="hybrid",
            swarm_key=k_o,
            btih=cases["our_mit"][1]["torrents"][0]["btih"],
            torrent_bytes=cases["our_mit"][2],
            body=cases["our_mit"][1],
            save_dir=sb._swarm_save_dir("hybrid", k_o),
            trackers=[],
            resume_data=None,
            signer_pubkey=cases["our_kp"].pubkey_hex,
        )
        # Also force-persist contested+ours as active in DB (simulating tampering / policy tighten)
        k_c = _persist_swarm_directly(sb, *cases["our_contested"][:3], state="active")

        # Now remove ind_kp from trusted_crawlers and run live revocation with NO curator configured
        sb._trusted_crawlers = frozenset()
        revoked = sb._enforce_live_revocations()
        assert revoked == 2
        assert not sb.engine.has_torrent(k_i)
        assert sb.engine.has_torrent(k_o)
        assert sb.store.get_swarm(k_c)["state"] == "paused_revoked"
        assert sb.store.get_swarm(k_i)["state"] == "paused_revoked"
        assert sb.store.get_swarm(k_o)["state"] == "active"
    finally:
        sb._cleanup_sync()


# --- G8: Paused swarm readmission ---


def test_paused_ineligible_not_readmitted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cfg = _seedbox_cfg(
        tmp_path, publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex)
    )
    sb = Seedbox(cfg)
    sb.start()
    try:
        assert sb.store is not None and sb.engine is not None
        k_c = _persist_swarm_directly(sb, *cases["our_contested"][:3], state="paused_revoked")
        k_i = _persist_swarm_directly(sb, *cases["ind_mit"][:3], state="paused_revoked")
        k_o = _persist_swarm_directly(sb, *cases["our_mit"][:3], state="paused_revoked")

        res = asyncio.run(sb.reconcile_once())
        assert res["readmitted"] == 1
        assert not sb.engine.has_torrent(k_c)
        assert not sb.engine.has_torrent(k_i)
        assert sb.engine.has_torrent(k_o)
        assert sb.store.get_swarm(k_o)["state"] == "active"
    finally:
        sb._cleanup_sync()


# --- G9: Candidate selection and metadata fetch ---


def test_no_metadata_fetch_for_ineligible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cfg = _seedbox_cfg(
        tmp_path, publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex)
    )
    sb = Seedbox(cfg)
    sb.start()
    try:
        assert sb.store is not None and sb.engine is not None
        # Force all 3 into discovered_manifests directly (bypassing G4)
        for key in ("our_contested", "ind_mit", "our_mit"):
            ev, body, _raw, _refs = cases[key]
            p0 = body["torrents"][0]
            sb.store.upsert_discovered(
                swarm_key=p0["btmh"],
                release_kind="hybrid",
                btih=p0["btih"],
                btmh=p0["btmh"],
                ev=ev,
                body=body,
                estimated_bytes=sum(int(f["size"]) for f in body["files"]),
                trackers=[],
            )
        fetched_keys: list[str] = []
        orig_fetch = sb._fetch_and_validate_metadata

        async def _spy_fetch(row: dict[str, Any], **kw: Any) -> Any:
            fetched_keys.append(str(row["swarm_key"]))
            return await orig_fetch(row, **kw)

        monkeypatch.setattr(sb, "_fetch_and_validate_metadata", _spy_fetch)
        res = asyncio.run(sb.reconcile_once())
        our_mit_key = cases["our_mit"][1]["torrents"][0]["btmh"]
        assert res["admitted"] == 1
        assert fetched_keys == [our_mit_key]

        # Direct call to _fetch_and_validate_metadata for ineligible rows returns None immediately
        for key in ("our_contested", "ind_mit"):
            ev, body, _raw, _refs = cases[key]
            p0 = body["torrents"][0]
            row = {
                "swarm_key": p0["btmh"],
                "release_kind": "hybrid",
                "btih": p0["btih"],
                "btmh": p0["btmh"],
                "repo": body["repo"],
                "manifest_json": json.dumps(body),
                "event_json": json.dumps(ev.to_dict()),
                "trackers_json": "[]",
            }
            assert asyncio.run(orig_fetch(row, allow_bep9=False, allow_http=False)) is None
    finally:
        sb._cleanup_sync()


# --- G10: Priority ---


def test_unpinned_dataset_ranks_below_all_models() -> None:
    model_off = compute_priority_key(
        pinned=False,
        official=True,
        seeders=100,
        size_bytes=10**12,
        swarm_key="zzz",
        is_dataset=False,
    )
    model_comm = compute_priority_key(
        pinned=False,
        official=False,
        seeders=100,
        size_bytes=10**12,
        swarm_key="zzz",
        is_dataset=False,
    )
    dataset_off = compute_priority_key(
        pinned=False, official=True, seeders=0, size_bytes=1, swarm_key="000", is_dataset=True
    )
    assert len(dataset_off) == 5
    assert model_off < model_comm < dataset_off


def test_model_can_evict_active_official_dataset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    our_kp = cases["our_kp"]
    m_ev, m_body, m_raw, _ = _make_model_release(our_kp, tmp_path / "model", repo="our/tiny-model")
    m_size = sum(int(f["size"]) for f in m_body["files"])
    ds_ev, ds_body, ds_raw, _ = cases["our_mit"]
    ds_size = sum(int(f["size"]) for f in ds_body["files"])

    # Tight quota: fits either one, NOT both
    max_disk = max(m_size, ds_size) + 10
    cfg = _seedbox_cfg(
        tmp_path,
        publishers=(our_kp.pubkey_hex,),
        max_disk_bytes=max_disk,
        evict_hysteresis_s=0.0,
    )
    sb = Seedbox(cfg, disk_free_fn=lambda _p: 10 * 1024 * 1024)
    sb.start()
    try:
        assert sb.store is not None and sb.engine is not None
        k_ds = _persist_swarm_directly(sb, ds_ev, ds_body, ds_raw, state="active", admitted_at=1.0)
        sb.ingest_manifest_events([m_ev])
        res = asyncio.run(sb.reconcile_once())
        assert res["evicted"] == 1
        assert res["admitted"] == 1
        assert sb.store.get_swarm(k_ds) is None
        assert sb.store.get_swarm(m_body["torrents"][0]["btmh"]) is not None
    finally:
        sb._cleanup_sync()


# --- G11: Eviction (dataset never evicts model, pinned or not) ---


@pytest.mark.parametrize("pin_dataset", [False, True])
def test_dataset_never_evicts_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pin_dataset: bool
) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    our_kp = cases["our_kp"]
    m_ev, m_body, m_raw, _ = _make_model_release(our_kp, tmp_path / "model", repo="our/tiny-model")
    m_size = sum(int(f["size"]) for f in m_body["files"])
    ds_ev, ds_body, ds_raw, _ = cases["our_mit"]
    ds_size = sum(int(f["size"]) for f in ds_body["files"])

    max_disk = max(m_size, ds_size) + 10
    pins = frozenset({ds_body["repo"]}) if pin_dataset else frozenset()
    cfg = _seedbox_cfg(
        tmp_path,
        publishers=(our_kp.pubkey_hex,),
        max_disk_bytes=max_disk,
        pins=pins,
        evict_hysteresis_s=0.0,
    )
    sb = Seedbox(cfg, disk_free_fn=lambda _p: 10 * 1024 * 1024)
    sb.start()
    try:
        assert sb.store is not None
        k_m = _persist_swarm_directly(sb, m_ev, m_body, m_raw, state="active", admitted_at=1.0)
        sb.ingest_manifest_events([ds_ev])
        res = asyncio.run(sb.reconcile_once())
        assert res["evicted"] == 0
        assert res["admitted"] == 0
        assert sb.store.get_swarm(k_m) is not None
        assert sb.store.get_swarm(ds_body["torrents"][0]["btmh"]) is None
    finally:
        sb._cleanup_sync()


# --- G12: Final engine add refuses ineligible or unsigned ---


def test_engine_add_refuses_ineligible_or_unsigned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cfg = _seedbox_cfg(
        tmp_path, publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex)
    )
    sb = Seedbox(cfg)
    sb.start()
    try:
        assert sb.engine is not None
        # Unsigned (empty signer_pubkey) refused even for MIT dataset
        ev_o, body_o, raw_o, _ = cases["our_mit"]
        p0_o = body_o["torrents"][0]
        with pytest.raises(SeedboxError, match="ineligible dataset"):
            sb._add_swarm_to_engine(
                release_kind="hybrid",
                swarm_key=p0_o["btmh"],
                btih=p0_o["btih"],
                torrent_bytes=raw_o,
                body=body_o,
                save_dir=sb._swarm_save_dir("hybrid", p0_o["btmh"]),
                trackers=[],
                resume_data=None,
                signer_pubkey="",
            )
        # Contested+ours and MIT+ind refused
        for key in ("our_contested", "ind_mit"):
            ev, body, raw, _ = cases[key]
            p0 = body["torrents"][0]
            with pytest.raises(SeedboxError, match="ineligible dataset"):
                sb._add_swarm_to_engine(
                    release_kind="hybrid",
                    swarm_key=p0["btmh"],
                    btih=p0["btih"],
                    torrent_bytes=raw,
                    body=body,
                    save_dir=sb._swarm_save_dir("hybrid", p0["btmh"]),
                    trackers=[],
                    resume_data=None,
                    signer_pubkey=ev.pubkey,
                )
        # MIT+ours succeeds
        added_key = sb._add_swarm_to_engine(
            release_kind="hybrid",
            swarm_key=p0_o["btmh"],
            btih=p0_o["btih"],
            torrent_bytes=raw_o,
            body=body_o,
            save_dir=sb._swarm_save_dir("hybrid", p0_o["btmh"]),
            trackers=[],
            resume_data=None,
            signer_pubkey=ev_o.pubkey,
        )
        assert added_key == p0_o["btmh"]
    finally:
        sb._cleanup_sync()


# --- G13: Verified creator is NOT our key ---


def test_verified_creator_is_not_our_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cur_kp = KeyPair.generate()
    vc_kp = cases["ind_kp"]
    trust_ev, _ = build_curator_trust_event(
        cur_kp,
        verified_creators={vc_kp.pubkey_hex: "Verified Lab"},
        seedbox_publishers=[vc_kp.pubkey_hex, cases["our_kp"].pubkey_hex],
        created_at=1790000100,
    )
    cfg = _seedbox_cfg(
        tmp_path,
        publishers=(),
        curators=(cur_kp.pubkey_hex,),
    )
    sb = Seedbox(cfg)
    sb.store = SeedboxStore(sb.db_path)
    try:
        sb.ingest_curator_events([trust_ev], now=1790000200)
        assert vc_kp.pubkey_hex in sb._effective_official_publishers
        assert vc_kp.pubkey_hex in sb._effective_publishers
        # Verified creator's MIT dataset is STILL refused!
        assert sb.ingest_manifest_events([cases["ind_mit"][0]]) == 0
        # Official key's MIT dataset IS accepted!
        assert sb.ingest_manifest_events([cases["our_mit"][0]]) == 1
    finally:
        sb.store.close()


# --- G14: Paid enrollment on seedboxes ---


def test_earn_refuses_ineligible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    cfg = _seedbox_cfg(
        tmp_path, publishers=(cases["our_kp"].pubkey_hex, cases["ind_kp"].pubkey_hex)
    )
    monkeypatch.setenv("SHARDBEE_RPC_BASE", "http://127.0.0.1:8545")
    sb = Seedbox(cfg)
    earn_args = types.SimpleNamespace(
        endpoint="127.0.0.1:6881",
        payout_address="0x" + ("44" * 20),
        max_bounties=5,
        forbid_bt_ip=[],
        allow_primary_ip=False,
        allow_loopback=True,
        rpc_url=[],
    )
    earner = SeedboxEarner.open(earn_args, relays=("ws://127.0.0.1:9999",), state_dir=cfg.state_dir)
    sb.start()
    earner._sb = sb
    try:
        assert sb.store is not None and sb.engine is not None
        now_s = float(time.time())
        k_c = _persist_swarm_directly(
            sb,
            *cases["our_contested"][:3],
            state="active",
            completed_at=now_s,
            src_dir=tmp_path / "ds_our_contested",
        )
        k_i = _persist_swarm_directly(
            sb,
            *cases["ind_mit"][:3],
            state="active",
            completed_at=now_s,
            src_dir=tmp_path / "ds_ind_mit",
        )
        k_o = _persist_swarm_directly(
            sb,
            *cases["our_mit"][:3],
            state="active",
            completed_at=now_s,
            src_dir=tmp_path / "ds_our_mit",
        )
        # Load our_mit into engine (with complete files on disk)
        sb._add_swarm_to_engine(
            release_kind="hybrid",
            swarm_key=k_o,
            btih=cases["our_mit"][1]["torrents"][0]["btih"],
            torrent_bytes=cases["our_mit"][2],
            body=cases["our_mit"][1],
            save_dir=sb._swarm_save_dir("hybrid", k_o),
            trackers=[],
            resume_data=None,
            signer_pubkey=cases["our_kp"].pubkey_hex,
        )
        # Stub engine status as finished for all 3 keys to prove G14 guards reject ineligible ones even if loaded
        fake_st = types.SimpleNamespace(is_finished=True, is_paused=False, state="seeding")
        monkeypatch.setattr(sb.engine, "has_torrent", lambda k: k in {k_c, k_i, k_o})
        monkeypatch.setattr(sb.engine, "status", lambda k: fake_st)

        assert earner.list_eligible_btmhs() == {k_o}
        assert not earner.is_still_eligible(k_c)
        assert not earner.is_still_eligible(k_i)
        assert earner.is_still_eligible(k_o)

        for key_name, btmh in (("our_contested", k_c), ("ind_mit", k_i)):
            body = cases[key_name][1]
            offer = {
                "btmh": btmh,
                "manifest_digest": manifest_digest(body),
                "repo": body["repo"],
                "end_at": int(time.time()) + 3600,
            }
            assert earner._find_manifest_event(sb, btmh, offer["manifest_digest"]) is None
            with pytest.raises(ValueError):
                asyncio.run(earner.resolve_release(offer, require_pieces=False))
            ok, _msg = earner.approve_enrollment(f"bid-{key_name}", offer, earner.pubkey_hex)
            assert ok is False

        # Eligible MIT+ours passes _find_manifest_event, resolve_release, and approve_enrollment
        body_o = cases["our_mit"][1]
        offer_o = {
            "btmh": k_o,
            "manifest_digest": manifest_digest(body_o),
            "repo": body_o["repo"],
            "end_at": int(time.time()) + 3600,
        }
        assert earner._find_manifest_event(sb, k_o, offer_o["manifest_digest"]) is not None
        got_b, _, _ = asyncio.run(earner.resolve_release(offer_o, require_pieces=False))
        assert got_b["repo"] == body_o["repo"]
        ok_o, msg_o = earner.approve_enrollment("bid-our-mit", offer_o, earner.pubkey_hex)
        assert ok_o is True and msg_o == ""
    finally:
        earner.close()
        sb._cleanup_sync()


# --- G15: Daemon bounty enrollment ---


def test_daemon_enroll_refuses_ineligible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_dataset_cases(tmp_path, monkeypatch)
    d_paths = get_paths(tmp_path / "daemon_home")
    cfg = DaemonConfig(
        paths=d_paths,
        proxy_port=0,
        control_port=0,
        bt_listen_interfaces="127.0.0.1:0",
        allow_loopback=True,
        allow_primary_ip=True,
        emit_notice=False,
        ui_enabled=False,
        enable_dht=False,
    )

    async def _run() -> None:
        async with Daemon(cfg) as daemon:
            client = ControlClient(f"http://127.0.0.1:{daemon.control_port}", daemon.control_token)
            for key_name, dir_name, expect_ok in (
                ("our_contested", "ds_our_contested", False),
                ("ind_mit", "ds_ind_mit", False),
                ("our_mit", "ds_our_mit", True),
            ):
                ev, body, raw_t, _ = cases[key_name]
                btmh = body["torrents"][0]["btmh"]
                meta = parse_torrent(raw_t)
                save_dir = tmp_path / f"seed_{key_name}"
                shutil.copytree(tmp_path / dir_name, save_dir / meta.name)

                daemon.index.ingest_manifest(ev, torrent_bytes=raw_t)
                t_sha = daemon.store.put_torrent_blob(raw_t, btmh)
                daemon.store.upsert_seeding_entry(
                    btmh=btmh,
                    pubkey=ev.pubkey,
                    repo=body["repo"],
                    revision=body["revision"],
                    save_path=str(save_dir),
                    size_bytes=sum(int(f["size"]) for f in body["files"]),
                    pinned=True,
                    read_only=False,
                    torrent_sha=t_sha,
                )
                daemon._meta_cache[btmh] = meta
                daemon.engine.add_torrent(
                    raw_t,
                    save_dir,
                    file_priorities=[4] * len(meta.files),
                    ignore_torrent_url_seeds=True,
                )
                # Wait briefly for libtorrent to finish local file check
                for _ in range(40):
                    st = daemon.engine.status(btmh)
                    if st.is_finished and not st.is_paused:
                        break
                    await asyncio.sleep(0.05)

                status_code, resp = await asyncio.to_thread(
                    client.call,
                    "POST",
                    "/v1/bounties/enrol",
                    {
                        "btmh": btmh,
                        "pubkey": ev.pubkey,
                        "bounty_id": f"b-{key_name}",
                        "end_at": int(time.time()) + 3600,
                    },
                    check=False,
                )
                if expect_ok:
                    assert status_code == 200 and resp.get("ok") is True, (status_code, resp)
                else:
                    assert status_code == 409 and resp.get("ok") is False, (status_code, resp)
                    assert "dataset" in str(resp.get("error", "")).lower()

    asyncio.run(_run())


# =============================================================================
# Commit 6: Funding guards (G16-G31)
# =============================================================================


def _three_challengeable_dataset_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> dict[str, Any]:
    """Build 3 O3 dataset releases each with >= 4 distinct BEP 52 pieces (>= DONATION_K_BLOCKS=4)."""
    our_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({our_kp.pubkey_hex}))

    def _parts(tag: bytes) -> dict[str, bytes]:
        return {
            f"data/{i:03d}.parquet": b"PAR1" + (tag * 8) + f"{i:04d}".encode() + b"PAR1"
            for i in range(4)
        }

    c_ev, c_body, c_raw, c_refs = _make_dataset_release(
        our_kp,
        tmp_path / "f_our_contested",
        repo="datasets/our/contested",
        license_str="mitnc-1.0",
        files=_parts(b"c"),
    )
    i_ev, i_body, i_raw, i_refs = _make_dataset_release(
        ind_kp,
        tmp_path / "f_ind_mit",
        repo="datasets/ind/mit",
        license_str="MIT",
        files=_parts(b"i"),
    )
    o_ev, o_body, o_raw, o_refs = _make_dataset_release(
        our_kp,
        tmp_path / "f_our_mit",
        repo="datasets/our/mit",
        license_str="MIT",
        files=_parts(b"o"),
    )
    return {
        "our_kp": our_kp,
        "ind_kp": ind_kp,
        "our_contested": (c_ev, c_body, c_raw, c_refs),
        "ind_mit": (i_ev, i_body, i_raw, i_refs),
        "our_mit": (o_ev, o_body, o_raw, o_refs),
    }


def _make_verifiers_list() -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for idx in range(1, 4):
        kp = KeyPair.generate()
        out.append({"address": "0x" + (f"{idx:02x}" * 20), "nostr_pubkey": kp.pubkey_hex})
    return out


# --- G16: Donation eligibility ---


def test_eligibility_requires_signer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee.bounty.donate_recipe import check_donation_eligibility

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)

    # Missing signer fails even for MIT
    o_ev, o_body, o_raw, _ = cases["our_mit"]
    elig_no_signer = check_donation_eligibility(
        o_body, manifest_event_id=o_ev.id, torrent_bytes=o_raw
    )
    assert elig_no_signer.eligible is False

    # Contested+ours fails
    c_ev, c_body, c_raw, _ = cases["our_contested"]
    assert (
        check_donation_eligibility(
            c_body, manifest_event_id=c_ev.id, torrent_bytes=c_raw, manifest_pubkey=c_ev.pubkey
        ).eligible
        is False
    )

    # MIT+ind fails
    i_ev, i_body, i_raw, _ = cases["ind_mit"]
    assert (
        check_donation_eligibility(
            i_body, manifest_event_id=i_ev.id, torrent_bytes=i_raw, manifest_pubkey=i_ev.pubkey
        ).eligible
        is False
    )

    # MIT+ours passes
    assert (
        check_donation_eligibility(
            o_body, manifest_event_id=o_ev.id, torrent_bytes=o_raw, manifest_pubkey=o_ev.pubkey
        ).eligible
        is True
    )


# --- G17: Offer draft, including check_eligibility=False ---


def test_draft_refuses_even_without_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee.bounty.donate_recipe import DonationRecipeError, build_donation_offer_draft

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    pub_kp = KeyPair.generate()
    verifiers = _make_verifiers_list()
    sponsor = "0x" + ("22" * 20)

    for key in ("our_contested", "ind_mit"):
        ev, body, raw_t, _ = cases[key]
        for chk in (True, False):
            with pytest.raises(DonationRecipeError):
                build_donation_offer_draft(
                    publisher_pubkey=pub_kp.pubkey_hex,
                    manifest_body=body,
                    manifest_event_id=ev.id,
                    sponsor_address=sponsor,
                    chain_id=8453,
                    token="usdc",
                    amount_or_atomic="10.00",
                    start_at=1790000100,
                    verifiers=verifiers,
                    threshold=2,
                    torrent_bytes=raw_t,
                    check_eligibility=chk,
                    manifest_pubkey=ev.pubkey,
                )

    # MIT+ours succeeds with check_eligibility=True and False; missing signer fails even when False
    o_ev, o_body, o_raw, _ = cases["our_mit"]
    with pytest.raises(DonationRecipeError):
        build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=o_body,
            manifest_event_id=o_ev.id,
            sponsor_address=sponsor,
            chain_id=8453,
            token="usdc",
            amount_or_atomic="10.00",
            start_at=1790000100,
            verifiers=verifiers,
            threshold=2,
            torrent_bytes=o_raw,
            check_eligibility=False,
            manifest_pubkey="",
        )
    q = build_donation_offer_draft(
        publisher_pubkey=pub_kp.pubkey_hex,
        manifest_body=o_body,
        manifest_event_id=o_ev.id,
        sponsor_address=sponsor,
        chain_id=8453,
        token="usdc",
        amount_or_atomic="10.00",
        start_at=1790000100,
        verifiers=verifiers,
        threshold=2,
        torrent_bytes=o_raw,
        check_eligibility=False,
        manifest_pubkey=o_ev.pubkey,
    )
    assert q.offer_body["repo"] == o_body["repo"]


# --- G18, G19, G20: Donation publisher ---


def _make_donation_publisher(
    tmp_path: Path, pub_kp: KeyPair, *, trusted_crawlers: frozenset[str] = frozenset()
) -> Any:
    from shardbee.donations.publisher import DonationPublisher, PublisherConfig
    from shardbee.evm import PublicVerifierSpec

    pvs = tuple(
        PublicVerifierSpec(
            address="0x" + (f"{i:02x}" * 20),
            npub=(kp := KeyPair.generate()).npub,
            nostr_pubkey=kp.pubkey_hex,
        )
        for i in range(1, 4)
    )
    cfg = PublisherConfig(
        state_dir=tmp_path / "don_pub_state",
        relays=(),
        rpc_urls={8453: "http://127.0.0.1:8545"},
        confirmations={8453: 1},
        start_blocks={8453: 0},
        public_verifiers=pvs,
        allow_loopback=True,
        trusted_crawlers=trusted_crawlers,
    )
    return DonationPublisher(pub_kp, cfg)


def test_candidate_not_registered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    pub_kp = KeyPair.generate()
    with _make_donation_publisher(tmp_path, pub_kp) as pub:
        assert pub.register_manifest_event(cases["our_contested"][0]) is False
        assert pub.register_manifest_event(cases["ind_mit"][0]) is False
        assert pub.register_manifest_event(cases["our_mit"][0]) is True
        assert pub.state.count_candidates() == 1


def test_cached_candidate_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee.bounty.donate_recipe import (
        build_donation_offer_draft,
        compute_donation_recipe,
        donation_min_per_check_cents,
    )
    from shardbee.evm import BountyCreatedEvent, resolve_token_spec

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    pub_kp = KeyPair.generate()
    sponsor = "0x" + ("22" * 20)
    tok = resolve_token_spec(8453, "usdc")
    assert tok is not None
    recipe = compute_donation_recipe(
        "10.00", decimals=tok.decimals, min_per_check_cents=donation_min_per_check_cents(8453)
    )
    start_at = 1790000100
    end_at = start_at + recipe.duration_s
    claim_deadline = end_at + recipe.claim_grace_s

    # Register ind_mit while ind_kp IS trusted, then reopen publisher WITHOUT ind_kp in trusted_crawlers!
    with _make_donation_publisher(
        tmp_path, pub_kp, trusted_crawlers=frozenset({cases["ind_kp"].pubkey_hex})
    ) as pub1:
        assert pub1.register_manifest_event(cases["ind_mit"][0]) is True
        assert pub1.register_manifest_event(cases["our_mit"][0]) is True
        vers = pub1._offer_verifiers
        q_ind = build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=cases["ind_mit"][1],
            manifest_event_id=cases["ind_mit"][0].id,
            sponsor_address=sponsor,
            chain_id=8453,
            token="usdc",
            amount_or_atomic="10.00",
            start_at=start_at,
            verifiers=vers,
            threshold=2,
            torrent_bytes=cases["ind_mit"][2],
            manifest_pubkey=cases["ind_kp"].pubkey_hex,
            trusted_crawlers=frozenset({cases["ind_kp"].pubkey_hex}),
        )
        q_our = build_donation_offer_draft(
            publisher_pubkey=pub_kp.pubkey_hex,
            manifest_body=cases["our_mit"][1],
            manifest_event_id=cases["our_mit"][0].id,
            sponsor_address=sponsor,
            chain_id=8453,
            token="usdc",
            amount_or_atomic="10.00",
            start_at=start_at,
            verifiers=vers,
            threshold=2,
            torrent_bytes=cases["our_mit"][2],
            manifest_pubkey=cases["our_kp"].pubkey_hex,
        )

    # Reopen with NO trusted_crawlers: cached ind_mit candidate MUST be refused; our_mit matches!
    with _make_donation_publisher(tmp_path, pub_kp, trusted_crawlers=frozenset()) as pub2:
        pub2._offer_verifiers = vers
        ev_log_ind = BountyCreatedEvent(
            bounty_id_bytes32=q_ind.bounty_id_bytes32,
            sponsor=sponsor,
            token=tok.address,
            amount=10_000_000,
            claim_deadline=claim_deadline,
            threshold=2,
            verifiers=tuple(v["address"] for v in vers),
            block_number=10,
            tx_hash="0x" + ("aa" * 32),
            log_index=0,
        )
        assert (
            pub2._match_candidates(
                chain_id=8453,
                ev_log=ev_log_ind,
                token_symbol=tok.symbol,
                token_address=tok.address,
                token_ticker=tok.ticker,
                recipe=recipe,
                start_at=start_at,
                end_at=end_at,
                tx_salt=q_ind.salt,
            )
            == []
        )
        ev_log_our = BountyCreatedEvent(
            bounty_id_bytes32=q_our.bounty_id_bytes32,
            sponsor=sponsor,
            token=tok.address,
            amount=10_000_000,
            claim_deadline=claim_deadline,
            threshold=2,
            verifiers=tuple(v["address"] for v in vers),
            block_number=11,
            tx_hash="0x" + ("bb" * 32),
            log_index=0,
        )
        matched_our = pub2._match_candidates(
            chain_id=8453,
            ev_log=ev_log_our,
            token_symbol=tok.symbol,
            token_address=tok.address,
            token_ticker=tok.ticker,
            recipe=recipe,
            start_at=start_at,
            end_at=end_at,
            tx_salt=q_our.salt,
        )
        assert len(matched_our) == 1


def test_saved_offer_not_published(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    pub_kp = KeyPair.generate()
    with _make_donation_publisher(tmp_path, pub_kp) as pub:
        # Offer for contested+ours, MIT+ind (with snapshots) and missing-manifest dataset all fail _offer_dataset_eligible
        for key in ("our_contested", "ind_mit"):
            ev, body, _raw, _ = cases[key]
            off_ev = _make_escrow_offer(pub_kp, body, ev, salt_seed=f"pub-{key}")
            off_b = json.loads(off_ev.content)
            # Without local manifest -> refused
            assert pub._offer_dataset_eligible(off_b) is False
            # Even with local manifest -> refused
            pub.store.save_bounty_manifest(off_b["manifest_digest"], off_b["btmh"], ev, body)
            assert pub._offer_dataset_eligible(off_b) is False

            # Persist AND mark published in processed_offers so reconcile_live_slots actually inspects it
            b32 = off_b["settlement"]["bounty_id_bytes32"]
            pub.state.record_processed(
                chain_id=8453,
                contract=pub._contract,
                bounty_id_bytes32=b32,
                bounty_id=off_b["bounty_id"],
                offer_event=off_ev,
                start_at=off_b["start_at"],
                end_at=off_b["end_at"],
                claim_deadline=off_b["settlement"]["claim_deadline"],
                created_at=off_b["start_at"],
            )
            pub.state.mark_published(8453, pub._contract, b32, published_at=off_b["start_at"])

        # MIT+ours with local manifest passes _offer_dataset_eligible and IS reconciled as a live slot
        o_ev, o_body, _o_raw, _ = cases["our_mit"]
        off_o = _make_escrow_offer(pub_kp, o_body, o_ev, salt_seed="pub-our-mit")
        off_ob = json.loads(off_o.content)
        assert pub._offer_dataset_eligible(off_ob) is False  # no manifest yet -> fail closed
        pub.store.save_bounty_manifest(off_ob["manifest_digest"], off_ob["btmh"], o_ev, o_body)
        assert pub._offer_dataset_eligible(off_ob) is True
        o_b32 = off_ob["settlement"]["bounty_id_bytes32"]
        pub.state.record_processed(
            chain_id=8453,
            contract=pub._contract,
            bounty_id_bytes32=o_b32,
            bounty_id=off_ob["bounty_id"],
            offer_event=off_o,
            start_at=off_ob["start_at"],
            end_at=off_ob["end_at"],
            claim_deadline=off_ob["settlement"]["claim_deadline"],
            created_at=off_ob["start_at"],
        )
        pub.state.mark_published(8453, pub._contract, o_b32, published_at=off_ob["start_at"])

        assert len(pub.state.list_live_for_slots(now=1790000400)) == 3
        reports = asyncio.run(pub.reconcile_live_slots(now=1790000400))
        assert [r["bounty_id"] for r in reports] == [off_ob["bounty_id"]]


# --- G21, G22, G23: Public verifier ---


def _make_verifier_service(
    tmp_path: Path,
    v_kp: KeyPair,
    *,
    relays: tuple[str, ...] = (),
    trusted_crawlers: frozenset[str] = frozenset(),
) -> Any:
    from shardbee.donations.verifier import PublicVerifierService, VerifierConfig

    evm_priv = "0x" + ("77" * 32)
    cfg = VerifierConfig(
        state_dir=tmp_path / "ver_state",
        relays=relays,
        rpc_urls={8453: "http://127.0.0.1:8545"},
        allow_loopback=True,
        trusted_crawlers=trusted_crawlers,
    )
    return PublicVerifierService(v_kp, evm_priv, cfg)


def _offer_listing_verifier(
    sponsor_kp: KeyPair,
    v_svc: Any,
    body: dict[str, Any],
    m_ev: Event | None,
    *,
    start_at: int = 1790000100,
    end_at: int = 1790000100 + 3600 * 5,
) -> Event:
    from shardbee.bounty.events import build_bounty_offer
    from shardbee.evm import ESCROW_MODE_EVM_V1, SHARDBEE_ESCROW_CONTRACT_ADDRESS

    primary = body["torrents"][0]
    settlement = {
        "mode": ESCROW_MODE_EVM_V1,
        "chain_id": 8453,
        "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "token": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "sponsor_address": "0x" + ("22" * 20),
        "verifiers": [{"address": v_svc.evm_address, "nostr_pubkey": v_svc.nostr_key.pubkey_hex}],
        "threshold": 1,
        "claim_deadline": end_at + 86400 * 14,
    }
    return build_bounty_offer(
        sponsor_kp,
        manifest_dig=manifest_digest(body),
        btmh=primary["btmh"],
        repo=body["repo"],
        revision=body["revision"],
        manifest_event_id=m_ev.id if m_ev is not None else "",
        budget="10.00",
        amount_per_epoch="1.00",
        chain_asset="base/usdc",
        max_slots=2,
        epoch_length_s=3600,
        start_at=start_at,
        end_at=end_at,
        settlement=settlement,
        created_at=start_at,
    )


def test_verifier_ignores_ineligible_offer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    v_kp = KeyPair.generate()
    sponsor_kp = KeyPair.generate()

    async def _run() -> None:
        async with FakeRelay() as relay:
            with _make_verifier_service(tmp_path, v_kp, relays=(relay.url,)) as svc:
                offers = {
                    k: _offer_listing_verifier(sponsor_kp, svc, cases[k][1], cases[k][0])
                    for k in ("our_contested", "ind_mit", "our_mit")
                }
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    for k in ("our_contested", "ind_mit", "our_mit"):
                        await pool.publish(cases[k][0])
                        await pool.publish(offers[k])
                disc = await svc.discover_offers(now=1790000200)
                assert disc == 1
                tracked = svc.state.list_open_offers(now=1790000200)
                assert len(tracked) == 1
                assert tracked[0]["bounty_id"] == json.loads(offers["our_mit"].content)["bounty_id"]

    asyncio.run(_run())


def test_verifier_manifest_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    v_kp = KeyPair.generate()
    sponsor_kp = KeyPair.generate()
    with _make_verifier_service(tmp_path, v_kp) as svc:
        for key, expect_loaded in (("our_contested", False), ("ind_mit", False), ("our_mit", True)):
            ev, body, _raw, _ = cases[key]
            off_ev = _offer_listing_verifier(sponsor_kp, svc, body, ev)
            off = json.loads(off_ev.content)
            svc.store.save_bounty_manifest(off["manifest_digest"], off["btmh"], ev, body)
            loaded = asyncio.run(svc._ensure_manifest_and_meta(off))
            assert (loaded is not None) is expect_loaded


def test_grace_and_scheduled_paths_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    v_kp = KeyPair.generate()
    sponsor_kp = KeyPair.generate()
    start_at = 1790000100
    end_at = start_at + 3600 * 5

    with _make_verifier_service(tmp_path, v_kp) as svc:
        for key in ("our_contested", "ind_mit"):
            ev, body, _raw, _ = cases[key]
            off_ev = _offer_listing_verifier(
                sponsor_kp, svc, body, ev, start_at=start_at, end_at=end_at
            )
            off = json.loads(off_ev.content)
            svc.store.save_bounty_manifest(off["manifest_digest"], off["btmh"], ev, body)
            row = {
                "bounty_id": off["bounty_id"],
                "claim_deadline": off["settlement"]["claim_deadline"],
                "offer_json": json.dumps(off_ev.to_dict()),
                "funded_verified_at": start_at,
                "remaining_atomic": "10000000",
            }
            # Grace branch (now >= end_at) refused before reconcile/flush
            res_grace = asyncio.run(
                svc._verify_one_bounty(row, now_override=end_at + 60, pool=None)
            )
            assert res_grace["phase"] == "ineligible_dataset"
            # Scheduled/active branch refused before funding/jitter/challenges
            res_sched = asyncio.run(
                svc._verify_one_bounty(row, now_override=start_at + 10, pool=None)
            )
            assert res_sched["phase"] == "ineligible_dataset"


def test_verifier_spoofed_repo_fails_closed_no_voucher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.bounty.events import build_bounty_offer, build_bounty_passes
    from shardbee.cli import _offer_eligible_in_store
    from shardbee.constants import KIND_BOUNTY_VOUCHER
    from shardbee.evm import (
        ESCROW_MODE_EVM_V1,
        SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        to_checksum_address,
    )
    from shardbee.store import Store
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    c_ev, c_body, _, _ = cases["our_contested"]
    m_ev, m_body, _, _ = _make_model_release(
        cases["our_kp"], tmp_path / "m_ctrl", repo="acme/eligible-model"
    )
    v1_kp, v2_kp, v3_kp = KeyPair.generate(), KeyPair.generate(), KeyPair.generate()
    sponsor_kp, seeder_kp = KeyPair.generate(), KeyPair.generate()
    v2_evm = to_checksum_address("0x" + ("88" * 20))
    v3_evm = to_checksum_address("0x" + ("99" * 20))
    seeder_evm = to_checksum_address("0x" + ("44" * 20))
    start_at = 1790000100
    end_at = start_at + 3600 * 5

    def _offer_2of3(
        svc: Any,
        *,
        mdig: str,
        btmh: str,
        repo: str,
        revision: str,
        manifest_event_id: str,
        salt_tag: str,
    ) -> Event:
        settlement = {
            "mode": ESCROW_MODE_EVM_V1,
            "chain_id": 8453,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "sponsor_address": "0x" + ("22" * 20),
            "salt": "0x" + (salt_tag * 32)[:64],
            "verifiers": [
                {"address": svc.evm_address, "nostr_pubkey": svc.nostr_key.pubkey_hex},
                {"address": v2_evm, "nostr_pubkey": v2_kp.pubkey_hex},
                {"address": v3_evm, "nostr_pubkey": v3_kp.pubkey_hex},
            ],
            "threshold": 2,
            "claim_deadline": end_at + 86400 * 14,
        }
        return build_bounty_offer(
            sponsor_kp,
            manifest_dig=mdig,
            btmh=btmh,
            repo=repo,
            revision=revision,
            manifest_event_id=manifest_event_id,
            budget="10.00",
            amount_per_epoch="1.00",
            chain_asset="base/usdc",
            max_slots=2,
            epoch_length_s=3600,
            start_at=start_at,
            end_at=end_at,
            settlement=settlement,
            created_at=start_at,
        )

    async def _run() -> tuple[Event, Event]:
        async with FakeRelay() as relay:
            with _make_verifier_service(tmp_path, v1_kp, relays=(relay.url,)) as svc:
                # 1. Spoofed non-datasets/ repo pointing to contested dataset manifest
                spoof_ev = _offer_2of3(
                    svc,
                    mdig=manifest_digest(c_body),
                    btmh=c_body["torrents"][0]["btmh"],
                    repo="innocent/model",
                    revision=c_body["revision"],
                    manifest_event_id=c_ev.id,
                    salt_tag="aa",
                )
                spoof_off = json.loads(spoof_ev.content)
                # 2. Non-datasets/ offer whose manifest is completely missing from relay/store
                ghost_ev = _offer_2of3(
                    svc,
                    mdig="1" * 64,
                    btmh="2" * 64,
                    repo="ghost/model",
                    revision="a" * 40,
                    manifest_event_id="3" * 64,
                    salt_tag="bb",
                )
                ghost_off = json.loads(ghost_ev.content)
                # 3. Positive control: eligible model offer (NOT pre-cached in svc.store)
                model_ev = _offer_2of3(
                    svc,
                    mdig=manifest_digest(m_body),
                    btmh=m_body["torrents"][0]["btmh"],
                    repo=m_body["repo"],
                    revision=m_body["revision"],
                    manifest_event_id=m_ev.id,
                    salt_tag="cc",
                )
                model_off = json.loads(model_ev.content)

                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(c_ev)
                    await pool.publish(m_ev)
                    for o_ev, o_b in (
                        (spoof_ev, spoof_off),
                        (ghost_ev, ghost_off),
                        (model_ev, model_off),
                    ):
                        await pool.publish(o_ev)
                        for pkp, pevm in ((v2_kp, v2_evm), (v3_kp, v3_evm)):
                            await pool.publish(
                                build_bounty_passes(
                                    pkp,
                                    sponsor_kp.pubkey_hex,
                                    o_b["bounty_id"],
                                    seeder_kp.pubkey_hex,
                                    seeder_evm,
                                    pevm,
                                    [0],
                                    created_at=start_at + 100,
                                )
                            )

                    # discover_offers admits ONLY the eligible model and caches its manifest
                    assert await svc.discover_offers(pool=pool, now=start_at + 200) == 1
                    tracked = svc.state.list_open_offers(now=start_at + 200)
                    assert [r["bounty_id"] for r in tracked] == [model_off["bounty_id"]]
                    assert svc.store.get_bounty_manifest(manifest_digest(m_body)) is not None
                    assert svc.store.get_bounty_manifest(manifest_digest(c_body)) is None
                    assert await svc._check_offer_manifest_eligible(
                        {**model_off, "btmh": "f" * 64}, pool=pool
                    ) == (False, "manifest mismatch")

                    # Even if spoofed/missing offers exist in state, grace_flush & scheduled sign ZERO vouchers
                    for bad_ev, bad_off in ((spoof_ev, spoof_off), (ghost_ev, ghost_off)):
                        bad_row = {
                            "bounty_id": bad_off["bounty_id"],
                            "claim_deadline": bad_off["settlement"]["claim_deadline"],
                            "offer_json": json.dumps(bad_ev.to_dict()),
                            "funded_verified_at": start_at,
                            "remaining_atomic": "10000000",
                        }
                        res_g = await svc._verify_one_bounty(
                            bad_row, now_override=end_at + 60, pool=pool
                        )
                        assert res_g["phase"] == "ineligible_dataset"
                        assert not res_g.get("vouchers_issued")
                        res_s = await svc._verify_one_bounty(
                            bad_row, now_override=start_at + 10, pool=pool
                        )
                        assert res_s["phase"] == "ineligible_dataset"
                        assert not res_s.get("vouchers_issued")

                    # Positive control: eligible model DOES issue and publish a voucher via grace_flush
                    m_row = {
                        "bounty_id": model_off["bounty_id"],
                        "claim_deadline": model_off["settlement"]["claim_deadline"],
                        "offer_json": json.dumps(model_ev.to_dict()),
                        "funded_verified_at": start_at,
                        "remaining_atomic": "10000000",
                    }
                    res_m = await svc._verify_one_bounty(m_row, now_override=end_at + 60, pool=pool)
                    assert res_m["phase"] == "grace_flush"
                    assert len(res_m["vouchers_issued"]) == 1
                    assert len(res_m["vouchers_published"]) == 1

                # Confirm zero vouchers exist on relay for spoofed or ghost offers
                v_evs = [
                    e
                    for e in relay.all_events()
                    if e.kind == KIND_BOUNTY_VOUCHER and e.pubkey == v1_kp.pubkey_hex
                ]
                assert len(v_evs) == 1
                assert json.loads(v_evs[0].content)["bounty_id"] == model_off["bounty_id"]
                return spoof_ev, model_ev

    spoof_ev_out, model_ev_out = asyncio.run(_run())

    # cli.py _offer_eligible_in_store + bounty publish fail closed when manifest is missing (even non-datasets/ repo)
    p_home = tmp_path / "pub_fail_closed"
    p_paths = get_paths(p_home)
    p_paths.ensure_dirs()
    pub_kp = keygen(p_paths)
    spoof_local = _make_escrow_offer(
        pub_kp,
        {**c_body, "repo": "innocent/model"},
        c_ev,
        salt_seed="cli-spoof",
    )
    spoof_local_b = json.loads(spoof_local.content)
    with Store(p_paths.db_path) as st:
        st.upsert_bounty_event(spoof_local, spoof_local_b["bounty_id"])
        ok_missing, rsn_missing = _offer_eligible_in_store(st, spoof_local_b)
        assert ok_missing is False and "manifest not found" in rsn_missing
        st.save_bounty_manifest(
            manifest_digest(m_body), m_body["torrents"][0]["btmh"], m_ev, m_body
        )
        assert _offer_eligible_in_store(st, json.loads(model_ev_out.content))[0] is True

    rc_pub = cli_main(
        [
            "--home",
            str(p_home),
            "bounty",
            "publish",
            spoof_local_b["bounty_id"],
            "--relay",
            "ws://127.0.0.1:9999",
            "--allow-loopback",
            "--rpc-url",
            "http://127.0.0.1:8545",
        ]
    )
    assert rc_pub != 0
    assert "manifest not found" in capsys.readouterr().err.lower()


# --- G24: Bounty create (direct and managed) ---


def test_bounty_create_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.index import Index
    from shardbee.store import Store

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    b_home = tmp_path / "b_home"
    b_paths = get_paths(b_home)
    b_paths.ensure_dirs()
    keygen(b_paths)

    with Store(b_paths.db_path) as st:
        idx = Index(st)
        for key in ("our_contested", "ind_mit", "our_mit"):
            idx.ingest_manifest(cases[key][0], torrent_bytes=cases[key][2])
            idx.ingest_refs(cases[key][3])

    sponsor_addr = "0x" + ("22" * 20)
    # Contested+ours and MIT+ind refused in BOTH direct (--self-managed) AND managed modes
    for key in ("our_contested", "ind_mit"):
        ev, body, _raw, _ = cases[key]
        kp_pub = cases["our_kp"] if key == "our_contested" else cases["ind_kp"]
        target = f"{kp_pub.npub}/{body['repo']}"
        for extra in (
            [
                "--self-managed",
                "--verifier",
                "self",
                "--amount",
                "1.00",
                "--max-slots",
                "1",
                "--epoch-length",
                "3600",
                "--duration-epochs",
                "10",
            ],
            [],
        ):
            with pytest.raises(ValueError, match="dataset"):
                cli_main(
                    [
                        "--home",
                        str(b_home),
                        "bounty",
                        "create",
                        target,
                        "--revision",
                        body["revision"],
                        "--budget",
                        "10.00",
                        "--sponsor-address",
                        sponsor_addr,
                        "--no-relays",
                        *extra,
                    ]
                )

    # MIT+ours succeeds in direct (--self-managed) mode
    o_ev, o_body, _o_raw, _ = cases["our_mit"]
    rc_ok = cli_main(
        [
            "--home",
            str(b_home),
            "bounty",
            "create",
            f"{cases['our_kp'].npub}/{o_body['repo']}",
            "--revision",
            o_body["revision"],
            "--budget",
            "10.00",
            "--amount",
            "1.00",
            "--max-slots",
            "1",
            "--epoch-length",
            "3600",
            "--duration-epochs",
            "10",
            "--sponsor-address",
            sponsor_addr,
            "--self-managed",
            "--verifier",
            "self",
            "--no-relays",
        ]
    )
    assert rc_ok == 0, capsys.readouterr().err


# --- G25: Saved offer/accept retry & bounty list ---


def test_offer_retry_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.store import Store
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    b_home = tmp_path / "retry_home"
    b_paths = get_paths(b_home)
    b_paths.ensure_dirs()
    kp = keygen(b_paths)

    with Store(b_paths.db_path) as st:
        bids: dict[str, str] = {}
        for key in ("our_contested", "ind_mit"):
            ev, body, _raw, _ = cases[key]
            off_ev = _make_escrow_offer(kp, body, ev, salt_seed=f"retry-{key}")
            bid = json.loads(off_ev.content)["bounty_id"]
            st.upsert_bounty_event(off_ev, bid)
            st.save_bounty_manifest(
                json.loads(off_ev.content)["manifest_digest"],
                json.loads(off_ev.content)["btmh"],
                ev,
                body,
            )
            bids[key] = bid

    for key, bid in bids.items():
        rc = cli_main(
            [
                "--home",
                str(b_home),
                "bounty",
                "publish",
                bid,
                "--relay",
                "ws://127.0.0.1:9999",
                "--allow-loopback",
                "--rpc-url",
                "http://127.0.0.1:8545",
            ]
        )
        assert rc != 0
        assert "dataset" in capsys.readouterr().err.lower()


def test_bounty_list_skips_ineligible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.store import Store
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    b_home = tmp_path / "list_home"
    b_paths = get_paths(b_home)
    b_paths.ensure_dirs()
    sponsor_kp = KeyPair.generate()

    with Store(b_paths.db_path) as st:
        our_bid = ""
        for key in ("our_contested", "ind_mit", "our_mit"):
            ev, body, _raw, _ = cases[key]
            off_ev = _make_escrow_offer(sponsor_kp, body, ev, salt_seed=f"list-{key}")
            off_b = json.loads(off_ev.content)
            st.upsert_bounty_event(off_ev, off_b["bounty_id"])
            st.save_bounty_manifest(off_b["manifest_digest"], off_b["btmh"], ev, body)
            if key == "our_mit":
                our_bid = off_b["bounty_id"]

    rc = cli_main(["--home", str(b_home), "bounty", "list", "--no-relays"])
    assert rc == 0
    items = json.loads(capsys.readouterr().out)
    assert [it["bounty_id"] for it in items] == [our_bid]


# --- G26: Manual enroll and serve ---


def test_enroll_and_serve_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.cli import _load_manifest_and_meta
    from shardbee.store import Store
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    b_home = tmp_path / "enrol_home"
    b_paths = get_paths(b_home)
    b_paths.ensure_dirs()
    keygen(b_paths)
    sponsor_kp = KeyPair.generate()

    with Store(b_paths.db_path) as st:
        offers: dict[str, tuple[str, dict[str, Any]]] = {}
        for key in ("our_contested", "ind_mit", "our_mit"):
            ev, body, _raw, _ = cases[key]
            off_ev = _make_escrow_offer(sponsor_kp, body, ev, salt_seed=f"enrol-{key}")
            off_b = json.loads(off_ev.content)
            st.upsert_bounty_event(off_ev, off_b["bounty_id"])
            st.save_bounty_manifest(off_b["manifest_digest"], off_b["btmh"], ev, body)
            offers[key] = (off_b["bounty_id"], off_b)

        # _load_manifest_and_meta (shared by serve, verify, serve-all) refuses contested+ours & MIT+ind, allows MIT+ours
        for key in ("our_contested", "ind_mit"):
            with pytest.raises(ValueError, match="dataset"):
                asyncio.run(_load_manifest_and_meta(st, offers[key][1], paths=b_paths))
        got_b, _got_m = asyncio.run(
            _load_manifest_and_meta(st, offers["our_mit"][1], paths=b_paths)
        )
        assert got_b["repo"] == cases["our_mit"][1]["repo"]

    # CLI bounty enroll refuses contested+ours & MIT+ind
    for key in ("our_contested", "ind_mit"):
        rc = cli_main(
            [
                "--home",
                str(b_home),
                "bounty",
                "enroll",
                offers[key][0],
                "--endpoint",
                "127.0.0.1:6881",
                "--payout-address",
                "0x" + ("44" * 20),
                "--no-relays",
            ]
        )
        assert rc != 0
        assert "dataset" in capsys.readouterr().err.lower()


# --- G27: Auto-enroll, serve-all and restore ---


def test_serve_all_skips_ineligible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse

    import shardbee.cli as cli_mod
    from shardbee.cli import _offer_eligible_in_store, _serve_all_bounties
    from shardbee.store import Store
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    sponsor_kp = KeyPair.generate()
    home = tmp_path / "serve_all_home"
    paths = get_paths(home)
    paths.ensure_dirs()
    keygen(paths)
    now_s = 1790000400

    with Store(paths.db_path) as st:
        bids: dict[str, str] = {}
        for key, exp in (("our_contested", False), ("ind_mit", False), ("our_mit", True)):
            ev, body, _raw, _ = cases[key]
            off_ev = _make_escrow_offer(sponsor_kp, body, ev, salt_seed=f"sa-{key}")
            off_b = json.loads(off_ev.content)
            bids[key] = off_b["bounty_id"]
            assert _offer_eligible_in_store(st, off_b)[0] is False
            st.upsert_bounty_event(off_ev, off_b["bounty_id"])
            st.save_bounty_manifest(off_b["manifest_digest"], off_b["btmh"], ev, body)
            assert _offer_eligible_in_store(st, off_b)[0] is exp
            st.upsert_seeding_entry(
                btmh=off_b["btmh"],
                pubkey=ev.pubkey,
                repo=body["repo"],
                revision=body["revision"],
                save_path=str(tmp_path / f"f_{key}"),
                size_bytes=sum(int(f["size"]) for f in body["files"]),
                pinned=True,
                read_only=False,
                torrent_sha="0" * 64,
            )

        checked_bids: list[str] = []

        async def _spy_funded(offer: dict[str, Any], *_args: Any, **_kw: Any) -> None:
            checked_bids.append(str(offer["bounty_id"]))
            raise ValueError("stop_after_gate")

        monkeypatch.setattr(cli_mod, "_verify_offer_funded_onchain", _spy_funded)
        ns = argparse.Namespace(
            watch=False,
            max_seconds=0,
            poll_interval=1.0,
            now=now_s,
            data_dir=None,
            auto_enrol=True,
            enrol_interval=60.0,
            max_bounties=5,
            endpoint="192.0.2.1:6881",
            payout_address="0x" + ("44" * 20),
            rpc_url=["8453=http://127.0.0.1:8545"],
            any_sponsor=True,
            trusted_sponsor=None,
            sponsor=None,
            trusted_crawler=None,
        )
        rc = asyncio.run(_serve_all_bounties(ns, st, paths, (), True, emit_json=False))
        assert rc == 0
        assert checked_bids == [bids["our_mit"]]

    # SeedboxEarner._supervise forwards trusted_crawler=sorted(sb._trusted_crawlers) in its Namespace
    extra_crawler = KeyPair.generate().pubkey_hex
    cfg = _seedbox_cfg(
        tmp_path / "sup_sb",
        publishers=(cases["our_kp"].pubkey_hex,),
        trusted_crawlers=frozenset({extra_crawler}),
    )
    monkeypatch.setenv("SHARDBEE_RPC_BASE", "http://127.0.0.1:8545")
    sb = Seedbox(cfg)
    earn_args = types.SimpleNamespace(
        endpoint="127.0.0.1:6881",
        payout_address="0x" + ("44" * 20),
        max_bounties=5,
        forbid_bt_ip=[],
        allow_primary_ip=False,
        allow_loopback=True,
        rpc_url=[],
    )
    earner = SeedboxEarner.open(earn_args, relays=("ws://127.0.0.1:9999",), state_dir=cfg.state_dir)
    captured_ns: dict[str, Any] = {}

    async def _fake_serve(a: Any, *_args: Any, **_kw: Any) -> int:
        captured_ns["trusted_crawler"] = a.trusted_crawler
        sb.shutdown_event.set()
        return 0

    monkeypatch.setattr(cli_mod, "_serve_all_bounties", _fake_serve)
    try:
        asyncio.run(earner._supervise(sb))
    finally:
        earner.close()
    assert captured_ns["trusted_crawler"] == [extra_crawler]


# --- G28: Manual verifier and slot assignment ---


def test_manual_verifier_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from shardbee.store import Store
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    b_home = tmp_path / "mver_home"
    b_paths = get_paths(b_home)
    b_paths.ensure_dirs()
    sp_kp = keygen(b_paths)

    with Store(b_paths.db_path) as st:
        bids: dict[str, str] = {}
        for key in ("our_contested", "ind_mit"):
            ev, body, _raw, _ = cases[key]
            off_ev = _make_escrow_offer(sp_kp, body, ev, salt_seed=f"mv-{key}")
            off_b = json.loads(off_ev.content)
            st.upsert_bounty_event(off_ev, off_b["bounty_id"])
            st.save_bounty_manifest(off_b["manifest_digest"], off_b["btmh"], ev, body)
            bids[key] = off_b["bounty_id"]

    for key, bid in bids.items():
        with pytest.raises(ValueError, match="dataset"):
            cli_main(
                [
                    "--home",
                    str(b_home),
                    "bounty",
                    "verify",
                    bid,
                    "--assign-slots-only",
                    "--no-relays",
                ]
            )


# --- G29: Catalog donation quote and bounty projection ---


def test_prepare_is_404_for_datasets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.curator import build_curator_review_event
    from shardbee.evm import PublicVerifierSpec
    from shardbee.store import Store

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    cur_kp = KeyPair.generate()
    pub_kp = KeyPair.generate()
    pvs = ",".join(
        f"0x{i:02x}" + (f"{i:02x}" * 19) + f":{KeyPair.generate().npub}" for i in range(1, 4)
    )
    now_ts = 1790001000.0

    with Store(tmp_path / "cat_prep.sqlite3") as st:
        cfg = CatalogConfig(
            mode="live",
            curators=(cur_kp.pubkey_hex,),
            donation_publisher=pub_kp.pubkey_hex,
            public_verifiers=pvs,
        )
        cat = CatalogIndexer(st, cfg, clock=lambda: now_ts)
        # Approve ind_mit so it is visible too
        i_ev, i_body, _, _ = cases["ind_mit"]
        rev_ev, _ = build_curator_review_event(
            cur_kp,
            [
                {
                    "crawler": i_ev.pubkey,
                    "btih": i_body["torrents"][0]["btih"],
                    "candidate_sha256": manifest_digest(i_body),
                    "repo": i_body["repo"],
                    "action": "approve",
                    "decided_at": 1790000500,
                }
            ],
            created_at=1790000500,
        )
        cat.ingest_events([cases[k][0] for k in ("our_contested", "ind_mit", "our_mit")])
        cat.ingest_curator_events([rev_ev], now=int(now_ts))

        # In MR1, ALL THREE dataset cases return 404 from prepare_donation!
        for key in ("our_contested", "ind_mit", "our_mit"):
            ev, body, _, _ = cases[key]
            status_code, _payload = cat.prepare_donation(
                pubkey=ev.pubkey,
                repo=body["repo"],
                chain_id=8453,
                token="usdc",
                amount="10.00",
                sponsor_address="0x" + ("22" * 20),
                rev=body["revision"],
            )
            assert status_code == 404


def test_dataset_offer_not_projected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.store import Store
    from tests.test_dataset_store import _make_escrow_offer

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    sponsor_kp = KeyPair.generate()
    now_ts = 1790001000.0
    with Store(tmp_path / "cat_proj.sqlite3") as st:
        cat = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: now_ts)
        cat.ingest_events([cases[k][0] for k in ("our_contested", "ind_mit", "our_mit")])
        for key in ("our_contested", "ind_mit", "our_mit"):
            ev, body, _, _ = cases[key]
            off_ev = _make_escrow_offer(sponsor_kp, body, ev, salt_seed=f"proj-{key}")
            cat.ingest_events([off_ev])
            proj = cat._project_bounty(off_ev)
            if key == "our_mit":
                assert proj is not None
                assert proj[0]["asset_type"] == "dataset"
            else:
                assert proj is None
        assert cat.list_bounties()["total"] == 1
        assert cat.list_bounties()["items"][0]["repo"] == cases["our_mit"][1]["repo"]


# --- G30: Proof of data files (file handling only -> all 3 accepted) ---


def test_proof_accepts_dataset_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee.bounty.proof import (
        pick_challenge_blocks,
        prove_block_from_disk,
        verify_full_safe_coverage,
    )

    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    for key, dirname in (
        ("our_contested", "f_our_contested"),
        ("ind_mit", "f_ind_mit"),
        ("our_mit", "f_our_mit"),
    ):
        _ev, body, raw_t, _ = cases[key]
        meta = parse_torrent(raw_t)
        data_dir = tmp_path / dirname
        picks = pick_challenge_blocks(meta, body, nonce="n1", k=4)
        assert len(picks) == 4
        proof = prove_block_from_disk(
            data_dir, meta, body, picks[0]["file_path"], picks[0]["block_index"]
        )
        assert proof["file_path"].endswith(".parquet")
        inv = verify_full_safe_coverage(data_dir, meta, body)
        assert "data/000.parquet" in inv


# --- G31: Digest .torrent download (in MR1 all 3 refused, incl. approved ind MIT with inline metadata) ---


def test_dataset_blob_digest_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.curator import build_curator_review_event
    from shardbee.store import Store

    our_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({our_kp.pubkey_hex}))
    cur_kp = KeyPair.generate()
    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()
    now_ts = 1790001000.0
    pub_tr = ["https://tracker.shardbee.com/announce"]

    c_ev, c_body, c_raw, _ = _make_dataset_release(
        our_kp,
        tmp_path / "b_c",
        repo="datasets/our/contested",
        license_str="mitnc-1.0",
        files={"data/000.parquet": b"PAR1contested_blob_1234PAR1"},
        trackers=pub_tr,
    )
    i_ev, i_body, i_raw, _ = _make_dataset_release(
        ind_kp,
        tmp_path / "b_i",
        repo="datasets/ind/mit",
        license_str="MIT",
        files={"data/000.parquet": b"PAR1ind_mit_blob_123456PAR1"},
        trackers=pub_tr,
    )
    o_ev, o_body, o_raw, _ = _make_dataset_release(
        our_kp,
        tmp_path / "b_o",
        repo="datasets/our/mit",
        license_str="MIT",
        files={"data/000.parquet": b"PAR1our_mit_blob_123456PAR1"},
        trackers=pub_tr,
    )
    m_ev, _m_body, m_raw, _ = _make_model_release(
        our_kp, tmp_path / "b_m", repo="our/control-model", trackers=pub_tr
    )
    assert "inline_b64" in i_body["torrent_file"]

    shas: dict[str, str] = {}
    for key, raw_t in (
        ("our_contested", c_raw),
        ("ind_mit", i_raw),
        ("our_mit", o_raw),
        ("model", m_raw),
    ):
        sha = hashlib.sha256(raw_t).hexdigest()
        (blob_dir / f"{sha}.torrent").write_bytes(raw_t)
        shas[key] = sha

    with Store(tmp_path / "cat_blob.sqlite3") as st:
        cfg = CatalogConfig(
            mode="live", curators=(cur_kp.pubkey_hex,), torrent_blob_dir=str(blob_dir)
        )
        cat = CatalogIndexer(st, cfg, clock=lambda: now_ts)
        rev_ev, _ = build_curator_review_event(
            cur_kp,
            [
                {
                    "crawler": i_ev.pubkey,
                    "btih": i_body["torrents"][0]["btih"],
                    "candidate_sha256": manifest_digest(i_body),
                    "repo": i_body["repo"],
                    "action": "approve",
                    "decided_at": 1790000500,
                }
            ],
            created_at=1790000500,
        )
        cat.ingest_events([c_ev, i_ev, o_ev, m_ev])
        cat.ingest_curator_events([rev_ev], now=int(now_ts))
        # Control model and eligible visible dataset blobs ARE served; contested and approved independent MIT return None (G31 / MR2)
        assert cat.get_torrent_blob_by_sha(shas["model"]) == m_raw
        assert cat.get_torrent_blob_by_sha(shas["our_mit"]) == o_raw
        vis = {r["repo"] for r in st.catalog_list_models(asset_type="dataset")[0]}
        assert i_body["repo"] in vis
        for key in ("our_contested", "ind_mit"):
            assert cat.get_torrent_blob_by_sha(shas[key]) is None


def test_pre_ingestion_blob_serves_model_refuses_dataset(tmp_path: Path) -> None:
    import hashlib

    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.store import Store

    kp = KeyPair.generate()
    blob_dir = tmp_path / "pre_blobs"
    blob_dir.mkdir()
    pub_tr = ["https://tracker.shardbee.com/announce"]

    _, _, m_raw, _ = _make_model_release(kp, tmp_path / "pre_m", repo="acme/pre-m", trackers=pub_tr)
    _, _, ds_pq_raw, _ = _make_dataset_release(
        kp,
        tmp_path / "pre_ds_pq",
        repo="datasets/acme/pre-pq",
        files={"data/000.parquet": b"PAR1pre_ingest_parquet_1234PAR1"},
        trackers=pub_tr,
    )
    _, _, ds_txt_raw, _ = _make_dataset_release(
        kp,
        tmp_path / "pre_ds_txt",
        repo="datasets/acme/pre-txt",
        files={"data/000.txt": b"plain text dataset sample\n", "README.md": b"# Dataset\n"},
        trackers=pub_tr,
    )

    m_sha = hashlib.sha256(m_raw).hexdigest()
    pq_sha = hashlib.sha256(ds_pq_raw).hexdigest()
    txt_sha = hashlib.sha256(ds_txt_raw).hexdigest()
    for sha, raw in ((m_sha, m_raw), (pq_sha, ds_pq_raw), (txt_sha, ds_txt_raw)):
        (blob_dir / f"{sha}.torrent").write_bytes(raw)

    # Empty store: none of the manifests have been ingested yet
    with Store(tmp_path / "empty_cat.sqlite3") as st:
        cat = CatalogIndexer(st, CatalogConfig(mode="live", torrent_blob_dir=str(blob_dir)))
        assert cat.get_torrent_blob_by_sha(m_sha) == m_raw
        assert cat.get_torrent_blob_by_sha(pq_sha) is None
        assert cat.get_torrent_blob_by_sha(txt_sha) is None


# --- Signer-aware manifest matching regressions ---


def _snap_pubkey(store: Store, mdig: str) -> str | None:
    snap = store.get_bounty_manifest(mdig)
    return snap[0].pubkey if snap is not None else None


def test_manifest_signer_newer_copy_skipped_for_genuine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    o_ev, o_body, _, _ = cases["our_mit"]
    copy_ev = build_manifest_event(cases["ind_kp"], o_body, created_at=o_ev.created_at + 100)
    mdig, our_pk = manifest_digest(o_body), cases["our_kp"].pubkey_hex
    v_kp, sponsor_kp = KeyPair.generate(), KeyPair.generate()

    async def _run() -> None:
        async with FakeRelay() as relay:
            with _make_verifier_service(tmp_path / "v1", v_kp, relays=(relay.url,)) as svc:
                off_ev = _offer_listing_verifier(sponsor_kp, svc, o_body, o_ev)
                off = json.loads(off_ev.content)
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    for ev in (o_ev, copy_ev, off_ev):
                        await pool.publish(ev)
                    assert await svc.discover_offers(pool=pool, now=1790000200) == 1
                    assert [r["bounty_id"] for r in svc.state.list_open_offers(now=1790000200)] == [
                        off["bounty_id"]
                    ]
                    assert _snap_pubkey(svc.store, mdig) == our_pk
                    with _make_verifier_service(tmp_path / "v2", v_kp, relays=(relay.url,)) as s2:
                        assert await s2._check_offer_manifest_eligible(off, pool=pool) == (
                            True,
                            "ok",
                        )
                    with _make_verifier_service(tmp_path / "v3", v_kp, relays=(relay.url,)) as s3:
                        loaded = await s3._ensure_manifest_and_meta(off, pool=pool)
                        assert loaded is not None and loaded[0]["repo"] == o_body["repo"]
                        assert _snap_pubkey(s3.store, mdig) == our_pk

            p_loc = get_paths(tmp_path / "cli_loc")
            p_loc.ensure_dirs()
            with Store(p_loc.db_path) as st_loc:
                idx = Index(st_loc)
                idx.ingest_manifest(o_ev)
                idx.ingest_manifest(copy_ev)
                assert _offer_eligible_in_store(st_loc, off) == (True, "ok")
                got_b, _ = await _load_manifest_and_meta(st_loc, off, paths=p_loc)
                assert got_b["repo"] == o_body["repo"] and _snap_pubkey(st_loc, mdig) == our_pk

            p_rel = get_paths(tmp_path / "cli_rel")
            p_rel.ensure_dirs()
            with Store(p_rel.db_path) as st_rel:
                got_r, _ = await _load_manifest_and_meta(
                    st_rel, off, paths=p_rel, relays=[relay.url], allow_loopback=True
                )
                assert got_r["repo"] == o_body["repo"] and _snap_pubkey(st_rel, mdig) == our_pk

    asyncio.run(_run())


def test_manifest_signer_ineligible_only_refused_and_not_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    o_ev, o_body, _, _ = cases["our_mit"]
    copy_ev = build_manifest_event(cases["ind_kp"], o_body, created_at=o_ev.created_at + 100)
    mdig = manifest_digest(o_body)
    v_kp, sponsor_kp = KeyPair.generate(), KeyPair.generate()

    async def _run() -> None:
        async with FakeRelay() as relay:
            with _make_verifier_service(tmp_path / "v_bad", v_kp, relays=(relay.url,)) as svc:
                off_ev = _offer_listing_verifier(sponsor_kp, svc, o_body, copy_ev)
                off = json.loads(off_ev.content)
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(copy_ev)
                    await pool.publish(off_ev)
                    assert await svc.discover_offers(pool=pool, now=1790000200) == 0
                    ok, rsn = await svc._check_offer_manifest_eligible(off, pool=pool)
                    assert ok is False and "dataset" in rsn.lower()
                    assert await svc._ensure_manifest_and_meta(off, pool=pool) is None
                    assert svc.store.get_bounty_manifest(mdig) is None

            p_cli = get_paths(tmp_path / "cli_bad")
            p_cli.ensure_dirs()
            with Store(p_cli.db_path) as st:
                with pytest.raises(ValueError, match="dataset"):
                    await _load_manifest_and_meta(
                        st, off, paths=p_cli, relays=[relay.url], allow_loopback=True
                    )
                assert st.get_bounty_manifest(mdig) is None
                assert _offer_eligible_in_store(st, off)[0] is False

    asyncio.run(_run())


def test_manifest_signer_poisoned_snapshot_healed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    o_ev, o_body, _, _ = cases["our_mit"]
    copy_ev = build_manifest_event(cases["ind_kp"], o_body, created_at=o_ev.created_at + 100)
    mdig, btmh = manifest_digest(o_body), o_body["torrents"][0]["btmh"]
    our_pk = cases["our_kp"].pubkey_hex
    v_kp, sponsor_kp = KeyPair.generate(), KeyPair.generate()

    async def _run() -> None:
        async with FakeRelay() as relay:
            with _make_verifier_service(tmp_path / "v_h1", v_kp, relays=(relay.url,)) as svc1:
                off_ev = _offer_listing_verifier(sponsor_kp, svc1, o_body, o_ev)
                off = json.loads(off_ev.content)
                svc1.store.save_bounty_manifest(mdig, btmh, copy_ev, o_body)
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(o_ev)
                    await pool.publish(copy_ev)
                    assert await svc1._check_offer_manifest_eligible(off, pool=pool) == (True, "ok")
                    assert _snap_pubkey(svc1.store, mdig) == our_pk
                    with _make_verifier_service(tmp_path / "v_h2", v_kp, relays=(relay.url,)) as s2:
                        s2.store.save_bounty_manifest(mdig, btmh, copy_ev, o_body)
                        loaded = await s2._ensure_manifest_and_meta(off, pool=pool)
                        assert loaded is not None and loaded[0]["repo"] == o_body["repo"]
                        assert _snap_pubkey(s2.store, mdig) == our_pk

            p_loc = get_paths(tmp_path / "cli_h_loc")
            p_loc.ensure_dirs()
            with Store(p_loc.db_path) as st_loc:
                st_loc.save_bounty_manifest(mdig, btmh, copy_ev, o_body)
                Index(st_loc).ingest_manifest(o_ev)
                assert _offer_eligible_in_store(st_loc, off) == (True, "ok")
                got_l, _ = await _load_manifest_and_meta(st_loc, off, paths=p_loc)
                assert got_l["repo"] == o_body["repo"] and _snap_pubkey(st_loc, mdig) == our_pk

            p_rel = get_paths(tmp_path / "cli_h_rel")
            p_rel.ensure_dirs()
            with Store(p_rel.db_path) as st_rel:
                st_rel.save_bounty_manifest(mdig, btmh, copy_ev, o_body)
                got_r, _ = await _load_manifest_and_meta(
                    st_rel, off, paths=p_rel, relays=[relay.url], allow_loopback=True
                )
                assert got_r["repo"] == o_body["repo"] and _snap_pubkey(st_rel, mdig) == our_pk

    asyncio.run(_run())


def test_manifest_signer_survives_eleven_copies_without_event_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = _three_challengeable_dataset_cases(tmp_path, monkeypatch)
    o_ev, o_body, _, _ = cases["our_mit"]
    mdig, our_pk = manifest_digest(o_body), cases["our_kp"].pubkey_hex
    copies = [
        build_manifest_event(KeyPair.generate(), o_body, created_at=o_ev.created_at + 10 + i)
        for i in range(11)
    ]
    v_kp, sponsor_kp = KeyPair.generate(), KeyPair.generate()

    async def _run() -> None:
        async with FakeRelay(max_events_per_req=10) as relay:
            with _make_verifier_service(tmp_path / "v_11", v_kp, relays=(relay.url,)) as svc:
                off_ev = _offer_listing_verifier(sponsor_kp, svc, o_body, None)
                off = json.loads(off_ev.content)
                assert off["manifest_event_id"] == ""
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    for ev in (o_ev, *copies, off_ev):
                        await pool.publish(ev)
                    assert await svc.discover_offers(pool=pool, now=1790000200) == 1
                    assert _snap_pubkey(svc.store, mdig) == our_pk
                    with _make_verifier_service(tmp_path / "v_11b", v_kp, relays=(relay.url,)) as s:
                        loaded = await s._ensure_manifest_and_meta(off, pool=pool)
                        assert loaded is not None and loaded[0]["repo"] == o_body["repo"]

            p_cli = get_paths(tmp_path / "cli_11")
            p_cli.ensure_dirs()
            with Store(p_cli.db_path) as st:
                got_b, _ = await _load_manifest_and_meta(
                    st, off, paths=p_cli, relays=[relay.url], allow_loopback=True
                )
                assert got_b["repo"] == o_body["repo"] and _snap_pubkey(st, mdig) == our_pk

            monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset())
            tc = frozenset({our_pk.upper()})
            with _make_verifier_service(
                tmp_path / "v_11_tc", v_kp, relays=(relay.url,), trusted_crawlers=tc
            ) as svc_tc:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    assert await svc_tc._check_offer_manifest_eligible(off, pool=pool) == (
                        True,
                        "ok",
                    )
            p_tc = get_paths(tmp_path / "cli_11_tc")
            p_tc.ensure_dirs()
            with Store(p_tc.db_path) as st_tc:
                got_tc, _ = await _load_manifest_and_meta(
                    st_tc,
                    off,
                    paths=p_tc,
                    relays=[relay.url],
                    allow_loopback=True,
                    trusted_crawlers=tc,
                )
                assert got_tc["repo"] == o_body["repo"]

    asyncio.run(_run())
