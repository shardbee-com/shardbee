"""Commit 7 tests: dataset import, native publish, crawler streaming, G1/G2 guards, and rollback."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from shardbee.bridge import hf as bridge_hf
from shardbee.bridge.hf import import_hf
from shardbee.bridge.licence import LicenseError
from shardbee.cli import main as cli_main
from shardbee.constants import (
    CURATOR_HF_IMPORTS_D,
    DATASET_MANIFEST_SCHEMA,
    DATASET_REFS_SCHEMA,
    DEFAULT_HF_DAILY_BUDGET,
    DEFAULT_HF_MAX_DATASET_BYTES,
    MANIFEST_MAX_EVENT_BYTES,
    MANIFEST_SCHEMA,
    REFS_SCHEMA,
    get_paths,
)
from shardbee.crawler.cli import CrawlerConfig, CrawlerRunner, main as crawler_main
from shardbee.crawler.hfstream import (
    HFFilePlan,
    HFRepoPlan,
    HFSkippedError,
    HFStreamResult,
    inspect_hf_repo,
    stream_build_hf_torrent,
)
from shardbee.crawler.sources.academictorrents import (
    AcademicTorrentsItem,
    evaluate_academictorrents_torrent,
)
from shardbee.crawler.sources.hf_trending import fetch_hf_trending_candidates
from shardbee.crawler.sources.nostr35 import parse_nip35_event
from shardbee.curator import (
    CuratorError,
    build_curator_hf_imports_event,
    fetch_curator_docs,
    validate_curator_repo,
)
from shardbee.manifest import (
    DatasetPolicyError,
    ManifestError,
    build_native_release,
    estimate_dataset_event_bytes,
    jcs_canonicalize,
    serialized_event_bytes,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.publish import keygen, publish_dir
from shardbee.store import open_store
from shardbee.torrent.profile import (
    StreamingFileSource,
    bencode,
    build_profile_torrent_from_sources,
)
from tests.fakes.hf import FakeHF
from tests.fakes.relay import FakeRelay

_COMMIT_A = "a" * 40
_COMMIT_B = "b" * 40


def _valid_parquet(tag: bytes = b"000", body_len: int = 32) -> bytes:
    return b"PAR1" + tag + (b"x" * body_len) + b"PAR1"


def _valid_safetensors() -> bytes:
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode("utf-8")
    return len(hdr).to_bytes(8, "little") + hdr + (b"\x00" * 4)


def _write_keypair(paths: Any, kp: KeyPair) -> None:
    from shardbee.daemon import write_secret_file
    from shardbee.nostr.keys import encode_nsec

    paths.ensure_dirs()
    write_secret_file(paths.key_file, encode_nsec(kp.seckey.hex()) + "\n")


def test_342_file_shape_open_license_accepted(tmp_path: Path) -> None:
    """342-file dataset with an open license fits under 240 KiB, has no file_map, and uses dataset refs."""

    async def _run() -> None:
        with FakeHF() as fake:
            async with FakeRelay() as relay:
                fake.configure_dataset(
                    "org/ds-342",
                    default_commit=_COMMIT_A,
                    license_name="odc-by",
                    extra_tags=["license:odc-by", "size_categories:1B<n<10B"],
                )
                fake.add_dataset_file(
                    "org/ds-342",
                    _COMMIT_A,
                    "README.md",
                    b"# Open Dataset\nA clean open dataset.\n",
                )
                fake.add_dataset_file("org/ds-342", _COMMIT_A, "LICENSE", b"ODC-By-1.0\n")
                for i in range(342):
                    fake.add_dataset_file(
                        "org/ds-342",
                        _COMMIT_A,
                        f"data/train-{i:05d}-of-00342.parquet",
                        _valid_parquet(f"{i:03d}".encode("ascii"), 16),
                    )

                cfg = CrawlerConfig(
                    state_dir=tmp_path / "crawler",
                    relays=(relay.url,),
                    allow_loopback=True,
                    hf_endpoint=fake.base_url,
                    torrent_blob_dir=tmp_path / "blobs",
                    pace_s=0.0,
                )
                runner = CrawlerRunner(cfg)
                try:
                    job = {
                        "job_id": "ondemand:test:342",
                        "request_id": "req342",
                        "curator": "1" * 64,
                        "repo": "datasets/org/ds-342",
                        "revision": "main",
                        "is_ondemand": True,
                        "max_size_bytes": DEFAULT_HF_MAX_DATASET_BYTES,
                    }
                    res = await runner.process_one_hf_job(job)
                finally:
                    runner.close()

                assert res["state"] == "published", res
                evs = relay.all_events()
                m_evs = [ev for ev in evs if ev.kind == 33003]
                r_evs = [ev for ev in evs if ev.kind == 33004]
                n35_evs = [ev for ev in evs if ev.kind == 2003]
                assert len(m_evs) == 1
                assert len(r_evs) == 1
                assert not n35_evs
                assert serialized_event_bytes(m_evs[0]) <= MANIFEST_MAX_EVENT_BYTES

                body = verify_manifest_event(m_evs[0])
                assert body["schema"] == DATASET_MANIFEST_SCHEMA
                assert body["repo"] == "datasets/org/ds-342"
                assert body["license"] == "ODC-By-1.0"
                assert body["hf_origin"]["repo"] == "org/ds-342"
                assert body["hf_origin"]["repo_type"] == "dataset"
                assert body["dataset"] == {
                    "size_category": "1B<n<10B",
                    "skipped": {"files": 0, "bytes": 0},
                }
                assert "file_map" not in body["torrents"][0]
                assert len(body["files"]) == 344

                r_body = verify_refs_event(r_evs[0])
                assert r_body["schema"] == DATASET_REFS_SCHEMA
                assert r_body["repo"] == "datasets/org/ds-342"
                assert r_body["refs"]["main"] == _COMMIT_A

    asyncio.run(_run())


def test_crawler_refuses_contested_before_any_file_request(tmp_path: Path) -> None:
    """G1: 342-file shape with other/mitnc-1.0 is refused with zero file requests and nothing signed."""

    async def _run() -> None:
        with FakeHF() as fake:
            async with FakeRelay() as relay:
                fake.configure_dataset(
                    "org/ds-contested",
                    default_commit=_COMMIT_A,
                    card_data={"license": "other", "license_name": "mitnc-1.0"},
                    extra_tags=["license:other"],
                )
                for i in range(342):
                    fake.add_dataset_file(
                        "org/ds-contested",
                        _COMMIT_A,
                        f"data/train-{i:05d}-of-00342.parquet",
                        _valid_parquet(f"{i:03d}".encode("ascii"), 16),
                    )

                with pytest.raises(HFSkippedError) as ei:
                    inspect_hf_repo(
                        "datasets/org/ds-contested",
                        repo_type="dataset",
                        hf_endpoint=fake.base_url,
                        max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                        allow_loopback=True,
                    )
                assert ei.value.reason == "contested_license"
                assert (
                    str(ei.value)
                    == "datasets/org/ds-contested has a license that isn't on ShardBee's open list "
                    "(mitnc-1.0); only an independent publisher can publish it"
                )

                fake.hf_requests.clear()
                fake.cdn_requests.clear()
                cfg = CrawlerConfig(
                    state_dir=tmp_path / "crawler",
                    relays=(relay.url,),
                    allow_loopback=True,
                    hf_endpoint=fake.base_url,
                    torrent_blob_dir=tmp_path / "blobs",
                    pace_s=0.0,
                )
                runner = CrawlerRunner(cfg)
                try:
                    job = {
                        "job_id": "ondemand:test:contested",
                        "request_id": "reqcon",
                        "curator": "1" * 64,
                        "repo": "datasets/org/ds-contested",
                        "revision": "main",
                        "is_ondemand": True,
                        "max_size_bytes": DEFAULT_HF_MAX_DATASET_BYTES,
                    }
                    res = await runner.process_one_hf_job(job)
                finally:
                    runner.close()

                assert res["state"] == "skipped"
                assert res["reason"] == "contested_license"
                assert not [r for r in fake.hf_requests if "/resolve/" in r["path"]]
                assert not fake.cdn_requests
                assert not relay.all_events()

    asyncio.run(_run())


def test_republish_refuses_contested(tmp_path: Path) -> None:
    """G1: cached release, direct publish_hf_hybrid_release, refs update, and retry_pending_acks all refuse contested."""

    async def _run() -> None:
        with FakeHF() as fake:
            async with FakeRelay() as relay:
                # Upstream now claims MIT so inspect_hf_repo passes and hits the existing_rel branch.
                fake.configure_dataset(
                    "org/ds-cached", default_commit=_COMMIT_A, license_name="mit"
                )
                data = _valid_parquet(b"cached", 32)
                fake.add_dataset_file("org/ds-cached", _COMMIT_A, "data/0.parquet", data)

                cfg = CrawlerConfig(
                    state_dir=tmp_path / "crawler",
                    relays=(relay.url,),
                    allow_loopback=True,
                    hf_endpoint=fake.base_url,
                    torrent_blob_dir=tmp_path / "blobs",
                    pace_s=0.0,
                )
                runner = CrawlerRunner(cfg)
                try:
                    built = build_profile_torrent_from_sources(
                        "pf-hybrid-1",
                        [
                            StreamingFileSource(
                                "data/0.parquet", len(data), lambda d=data: iter([d])
                            )
                        ],
                        [],
                        repo="org/ds-cached",
                    )
                    bad_plan = HFRepoPlan(
                        repo="datasets/org/ds-cached",
                        revision="main",
                        commit=_COMMIT_A,
                        license="mitnc-1.0",
                        files=(HFFilePlan("data/0.parquet", len(data), "data"),),
                        total_bytes=len(data),
                        weights_set_sha256="0" * 64,
                        repo_type="dataset",
                        upstream_repo="org/ds-cached",
                    )
                    # 1. Direct publish_hf_hybrid_release refuses contested
                    with pytest.raises(HFSkippedError) as ei_pub:
                        await runner.publisher.publish_hf_hybrid_release(
                            HFStreamResult(bad_plan, built, len(data))
                        )
                    assert ei_pub.value.reason == "contested_license"

                    # Inject a contested stored HF release into state to test cached/refs/retry paths.
                    contested_body = {
                        "schema": DATASET_MANIFEST_SCHEMA,
                        "repo": "datasets/org/ds-cached",
                        "revision": _COMMIT_A,
                        "files": [
                            {
                                "path": "data/0.parquet",
                                "size": len(data),
                                "sha256": built.file_hashes["data/0.parquet"],
                                "role": "data",
                                "pieces_root": built.file_roots["data/0.parquet"],
                            }
                        ],
                        "torrents": [
                            {
                                "btih": built.btih,
                                "btmh": built.btmh,
                                "profile": "pf-hybrid-1",
                                "role": "own",
                            }
                        ],
                        "torrent_file": {"sha256": "0" * 64, "urls": []},
                        "web_seeds": [],
                        "trackers": [],
                        "license": "mitnc-1.0",
                        "hf_origin": {
                            "repo": "org/ds-cached",
                            "repo_type": "dataset",
                            "commit": _COMMIT_A,
                            "upstream_digest_alg": "sha256",
                        },
                        "dataset": {"skipped": {"files": 0, "bytes": 0}},
                        "ext": {"source": "hf_stream"},
                    }
                    m_ev = sign_event(
                        runner.keypair,
                        33003,
                        jcs_canonicalize(contested_body),
                        [["d", "x"]],
                        created_at=10,
                    )
                    r_ev = sign_event(
                        runner.keypair,
                        33004,
                        jcs_canonicalize(
                            {
                                "schema": DATASET_REFS_SCHEMA,
                                "repo": "datasets/org/ds-cached",
                                "refs": {"main": _COMMIT_A},
                                "ext": {},
                            }
                        ),
                        [["d", "datasets/org/ds-cached"]],
                        created_at=10,
                    )
                    runner.state.save_hf_release(
                        repo="datasets/org/ds-cached",
                        commit_sha=_COMMIT_A,
                        weights_set_sha256="0" * 64,
                        btih=built.btih,
                        btmh=built.btmh,
                        torrent_sha256="0" * 64,
                        total_bytes=len(data),
                        manifest_ev=m_ev,
                        refs_ev=r_ev,
                        is_historical_pin=False,
                        now=10.0,
                    )

                    # 2. publish_hf_refs_update refuses contested
                    with pytest.raises(HFSkippedError) as ei_ref:
                        await runner.publisher.publish_hf_refs_update(
                            "datasets/org/ds-cached", _COMMIT_A
                        )
                    assert ei_ref.value.reason == "contested_license"

                    # 3. retry_pending_acks refuses to republish contested stored release
                    retried = await runner.publisher.retry_pending_acks(retry_cooldown_s=0.0)
                    assert not retried
                    assert not relay.all_events()

                    # 4. process_one_hf_job hitting existing_rel branch refuses contested
                    job = {
                        "job_id": "ondemand:test:cached",
                        "request_id": "reqcached",
                        "curator": "1" * 64,
                        "repo": "datasets/org/ds-cached",
                        "revision": "main",
                        "is_ondemand": True,
                        "max_size_bytes": DEFAULT_HF_MAX_DATASET_BYTES,
                    }
                    res = await runner.process_one_hf_job(job)
                    assert res["state"] == "skipped"
                    assert res["reason"] == "contested_license"
                    assert not relay.all_events()
                finally:
                    runner.close()

    asyncio.run(_run())


def test_large_dataset_requests_308gb_and_450gb_survive_queue_restart_and_inspection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """308.6 GB and 450 GB survive curator sync, queue persistence, restart and inspection; 100 GB cap & model caps hold."""
    curator_kp = KeyPair.generate()

    async def _run() -> None:
        with FakeHF() as fake:
            async with FakeRelay() as relay:
                # 308.6 GB dataset
                fake.configure_dataset("org/ds-308", default_commit=_COMMIT_A, license_name="mit")
                fake.add_dataset_file(
                    "org/ds-308",
                    _COMMIT_A,
                    "data/0.parquet",
                    _valid_parquet(),
                    virtual_size=308_600_000_000,
                )
                # 450 GB dataset
                fake.configure_dataset(
                    "org/ds-450", default_commit=_COMMIT_A, license_name="apache-2.0"
                )
                fake.add_dataset_file(
                    "org/ds-450",
                    _COMMIT_A,
                    "data/0.parquet",
                    _valid_parquet(),
                    virtual_size=450_000_000_000,
                )
                # 150 GB dataset with a 100 GB request cap -> refused at 100 GB
                fake.configure_dataset("org/ds-150", default_commit=_COMMIT_A, license_name="mit")
                fake.add_dataset_file(
                    "org/ds-150",
                    _COMMIT_A,
                    "data/0.parquet",
                    _valid_parquet(),
                    virtual_size=150_000_000_000,
                )

                cfg = CrawlerConfig(
                    state_dir=tmp_path / "crawler",
                    relays=(relay.url,),
                    allow_loopback=True,
                    curators=(curator_kp.pubkey_hex,),
                    hf_endpoint=fake.base_url,
                    pace_s=0.0,
                )
                r1 = CrawlerRunner(cfg)
                crawler_pk = r1.keypair.pubkey_hex
                try:
                    imp_ev, _ = build_curator_hf_imports_event(
                        curator_kp,
                        [
                            {
                                "crawler": crawler_pk,
                                "request_id": "req308",
                                "repo": "datasets/org/ds-308",
                                "revision": "main",
                                "requested_at": 1000,
                            },
                            {
                                "crawler": crawler_pk,
                                "request_id": "req450",
                                "repo": "datasets/org/ds-450",
                                "revision": "main",
                                "requested_at": 1001,
                            },
                            {
                                "crawler": crawler_pk,
                                "request_id": "req100",
                                "repo": "datasets/org/ds-150",
                                "revision": "main",
                                "requested_at": 1002,
                                "max_size_gb": 100,
                            },
                            {
                                "crawler": crawler_pk,
                                "request_id": "reqmod",
                                "repo": "org/model-210",
                                "revision": "main",
                                "requested_at": 1003,
                            },
                        ],
                        created_at=1005,
                    )
                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        await pool.publish(imp_ev)
                    stats = await r1.sync_curator_controls()
                    assert stats["hf_requests_queued"] == 4
                finally:
                    r1.close()

                # Simulate restart with a fresh CrawlerRunner against the same state_dir.
                r2 = CrawlerRunner(cfg)
                try:
                    j308 = r2.state.get_hf_job(f"ondemand:{curator_kp.pubkey_hex}:req308")
                    j450 = r2.state.get_hf_job(f"ondemand:{curator_kp.pubkey_hex}:req450")
                    j100 = r2.state.get_hf_job(f"ondemand:{curator_kp.pubkey_hex}:req100")
                    jmod = r2.state.get_hf_job(f"ondemand:{curator_kp.pubkey_hex}:reqmod")
                    assert j308 is not None and j308["max_size_bytes"] == 500_000_000_000
                    assert j450 is not None and j450["max_size_bytes"] == 500_000_000_000
                    assert j100 is not None and j100["max_size_bytes"] == 100_000_000_000
                    assert jmod is not None and jmod["max_size_bytes"] == 200_000_000_000
                    assert r2.config.hf_max_model_bytes == 128_000_000_000
                    assert r2.config.hf_ondemand_max_model_bytes == 200_000_000_000
                    assert r2.config.hf_daily_budget_bytes == 600_000_000_000
                    assert DEFAULT_HF_DAILY_BUDGET == "600GB"

                    p308 = inspect_hf_repo(
                        j308["repo"],
                        repo_type="dataset",
                        hf_endpoint=fake.base_url,
                        max_model_bytes=j308["max_size_bytes"],
                        allow_loopback=True,
                    )
                    assert p308.total_bytes == 308_600_000_000
                    p450 = inspect_hf_repo(
                        j450["repo"],
                        repo_type="dataset",
                        hf_endpoint=fake.base_url,
                        max_model_bytes=j450["max_size_bytes"],
                        allow_loopback=True,
                    )
                    assert p450.total_bytes == 450_000_000_000

                    res100 = await r2.process_one_hf_job(j100)
                    assert res100["state"] == "skipped"
                    assert res100["reason"] == "exceeds_max_dataset_size"
                finally:
                    r2.close()

    asyncio.run(_run())

    # --hf-max-dataset-size > 500GB refused with exact Section 8 message
    rc = crawler_main(
        [
            "run",
            "--state-dir",
            str(tmp_path / "c2"),
            "--no-relays",
            "--hf-max-dataset-size",
            "600GB",
        ]
    )
    assert rc == 1
    assert "--hf-max-dataset-size can't be more than 500GB" in capsys.readouterr().err


def test_section_8_refusals_and_fineweb_size_and_budget_charge(tmp_path: Path) -> None:
    """Every refusal in Section 8 matches exact reason & text; FineWeb cap & bad-file budget accounting work."""
    with FakeHF() as fake:
        # private, disabled, gated="auto"
        for name, kw, rsn, msg_tail in (
            ("priv", {"private": True}, "private_repo", "is private"),
            ("dis", {"disabled": True}, "disabled_repo", "is disabled"),
            ("gate", {"gated": "auto"}, "gated_repo", "is gated"),
        ):
            fake.configure_dataset(
                f"org/{name}", default_commit=_COMMIT_A, license_name="mit", **kw
            )
            fake.add_dataset_file(f"org/{name}", _COMMIT_A, "data/0.parquet", _valid_parquet())
            with pytest.raises(HFSkippedError) as ei:
                inspect_hf_repo(
                    f"datasets/org/{name}",
                    repo_type="dataset",
                    hf_endpoint=fake.base_url,
                    max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                    allow_loopback=True,
                )
            assert ei.value.reason == rsn
            assert str(ei.value) == f"datasets/org/{name} {msg_tail}"

            # Also check local import_hf produces exact message
            paths = get_paths(tmp_path / f"h_{name}")
            kp = keygen(paths)
            with pytest.raises(LicenseError, match=f"^datasets/org/{name} {msg_tail}$"):
                asyncio.run(
                    import_hf(
                        f"org/{name}",
                        dataset=True,
                        paths=paths,
                        keypair=kp,
                        hf_base=fake.base_url,
                        allow_loopback=True,
                        stage_into_daemon=False,
                        notify_daemon=False,
                    )
                )

        # FineWeb-shaped listing over 500 GB (including dotfiles) refused with ZERO file requests
        fake.configure_dataset("org/fineweb", default_commit=_COMMIT_A, license_name="odc-by")
        for i in range(6):
            fake.add_dataset_file(
                "org/fineweb",
                _COMMIT_A,
                f"data/part-{i:03d}.parquet",
                _valid_parquet(),
                virtual_size=90_000_000_000,
            )
        fake.hf_requests.clear()
        with pytest.raises(HFSkippedError) as ei_fw:
            inspect_hf_repo(
                "datasets/org/fineweb",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
        assert ei_fw.value.reason == "exceeds_max_dataset_size"
        assert (
            str(ei_fw.value)
            == f"datasets/org/fineweb total size 540000000000 exceeds the {DEFAULT_HF_MAX_DATASET_BYTES}-byte dataset cap"
        )
        assert not [r for r in fake.hf_requests if "/resolve/" in r["path"]]

        # Dotfile pushes total over 500 GB before filtering
        fake.configure_dataset("org/dotbig", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file(
            "org/dotbig", _COMMIT_A, ".hidden-cache.bin", b"x", virtual_size=400_000_000_000
        )
        fake.add_dataset_file(
            "org/dotbig",
            _COMMIT_A,
            "data/0.parquet",
            _valid_parquet(),
            virtual_size=200_000_000_000,
        )
        with pytest.raises(HFSkippedError) as ei_dot:
            inspect_hf_repo(
                "datasets/org/dotbig",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
        assert ei_dot.value.reason == "exceeds_max_dataset_size"

        # .zip-only repo -> unsupported_files (no data)
        fake.configure_dataset("org/ziponly", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file("org/ziponly", _COMMIT_A, "archive.zip", b"PK\x03\x04dummy")
        with pytest.raises(HFSkippedError) as ei_zip:
            inspect_hf_repo(
                "datasets/org/ziponly",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
        assert ei_zip.value.reason == "unsupported_files"
        assert str(ei_zip.value) == "datasets/org/ziponly has no supported data files"

        # Below 90% coverage -> unsupported_files (coverage)
        fake.configure_dataset("org/lowcov", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file(
            "org/lowcov", _COMMIT_A, "data/0.parquet", _valid_parquet(b"a", 72)
        )  # 81 B
        fake.add_dataset_file("org/lowcov", _COMMIT_A, "extra.zip", b"Z" * 19)  # 19 B -> 81%
        with pytest.raises(HFSkippedError) as ei_cov:
            inspect_hf_repo(
                "datasets/org/lowcov",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
        assert ei_cov.value.reason == "unsupported_files"
        assert (
            str(ei_cov.value)
            == "datasets/org/lowcov: supported files cover only 81% of its data; at least 90% is required"
        )

        # Missing file size
        fake.configure_dataset("org/nosize", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file(
            "org/nosize", _COMMIT_A, "data/0.parquet", _valid_parquet(), omit_size=True
        )
        with pytest.raises(HFSkippedError) as ei_msz:
            inspect_hf_repo(
                "datasets/org/nosize",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
        assert ei_msz.value.reason == "missing_file_size"

        # Bad dataset file mid-stream -> invalid_dataset_file AND bytes already used stay charged!
        fake.configure_dataset("org/badfile", default_commit=_COMMIT_A, license_name="mit")
        good_bytes = _valid_parquet(b"ok", 1000)
        bad_bytes = b"NOTPARQUET_BAD_MAGIC_BYTES!!"
        fake.add_dataset_file("org/badfile", _COMMIT_A, "data/00.parquet", good_bytes)
        fake.add_dataset_file("org/badfile", _COMMIT_A, "data/01.parquet", bad_bytes)
        plan_bad = inspect_hf_repo(
            "datasets/org/badfile",
            repo_type="dataset",
            hf_endpoint=fake.base_url,
            max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
            allow_loopback=True,
        )
        charged = [0]

        def _add_budget(delta: int) -> int:
            charged[0] += delta
            return charged[0]

        with pytest.raises(HFSkippedError) as ei_inv:
            stream_build_hf_torrent(
                plan_bad,
                hf_endpoint=fake.base_url,
                allow_loopback=True,
                budget_used_fn=lambda: charged[0],
                budget_add_fn=_add_budget,
                rate_bps=0,
            )
        assert ei_inv.value.reason == "invalid_dataset_file"
        assert str(ei_inv.value).startswith(
            "datasets/org/badfile/data/01.parquet doesn't match its file type:"
        )
        assert charged[0] >= len(good_bytes)


def test_long_paths_drop_optional_fields_first_then_too_many_files(tmp_path: Path) -> None:
    """Optional inline_b64 and automatic summary are dropped before refusing with too_many_files."""
    seg = "p" * 80
    # 1. Choose file count where WITH inline_b64 (> 240 KiB) fails, WITHOUT inline_b64 fits!
    sample_files = [(f"data/{seg}/{i:04d}.parquet", 24, "data") for i in range(680)]
    with_inl = estimate_dataset_event_bytes(
        "datasets/org/long-fit",
        sample_files,
        license_spdx="MIT",
        upstream_repo="org/long-fit",
        revision=_COMMIT_A,
        include_inline_torrent=True,
        include_summary=True,
    )
    no_inl = estimate_dataset_event_bytes(
        "datasets/org/long-fit",
        sample_files,
        license_spdx="MIT",
        upstream_repo="org/long-fit",
        revision=_COMMIT_A,
        include_inline_torrent=False,
        include_summary=True,
    )
    assert with_inl > MANIFEST_MAX_EVENT_BYTES
    assert no_inl <= MANIFEST_MAX_EVENT_BYTES

    with FakeHF() as fake:
        # 2. Too many files even without inline_b64 and summary -> refused before any file request!
        fake.configure_dataset("org/too-many", default_commit=_COMMIT_A, license_name="mit")
        for i in range(950):
            fake.add_dataset_file(
                "org/too-many",
                _COMMIT_A,
                f"data/{seg}/{i:04d}.parquet",
                _valid_parquet(f"{i:04d}".encode("ascii"), 8),
            )
        fake.hf_requests.clear()
        with pytest.raises(HFSkippedError) as ei:
            inspect_hf_repo(
                "datasets/org/too-many",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
        assert ei.value.reason == "too_many_files"
        assert "has too many files: its signed listing would be" in str(ei.value)
        assert not [r for r in fake.hf_requests if "/resolve/" in r["path"]]

        # 3. Real end-to-end publish where inline_b64 MUST be dropped so final signed event <= 240 KiB
        # Build a directory where native publish fits without inline_b64 (and verify inline_b64 is absent).
        # Find exact count so raw .torrent <= 32 KiB? Actually for 680 files raw torrent may be > 32 KiB anyway;
        # test fit_dataset_manifest_event dropping inline_b64 and auto summary directly via crawler publish!
        fake.configure_dataset("org/drop-opt", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file(
            "org/drop-opt", _COMMIT_A, "README.md", b"# Title\n" + (b"word " * 80)
        )
        # Use 120 files with long paths (~220 bytes each? No, let's check exact size to hit 240 KiB with inline)
        long_dir = "a" * 100 + "/" + "b" * 100 + "/" + "c" * 100
        # Each file entry ~520 bytes -> 430 files ~223 KiB without inline, ~267 KiB with inline!
        # Wait: let's build ~760 files? Even simpler: verify fit_dataset_manifest_event with a small synthetic torrent
        # AND real crawler stream on 100 files? Let's use 420 files of 16 bytes with 300-char paths!
        # Wait: validate_rel_path allows <= 255 per segment and <= 1024 total path!
        # 420 files * ~520 bytes = 218 KiB (< 240 KiB), torrent raw ~28 KiB (< 32 KiB -> inline_b64 = ~38 KiB -> 256 KiB > 240 KiB)!
        fake.configure_dataset("org/drop-inline", default_commit=_COMMIT_A, license_name="mit")
        p_bytes = _valid_parquet(b"x", 4)
        for i in range(420):
            fake.add_dataset_file(
                "org/drop-inline", _COMMIT_A, f"{long_dir}/f{i:04d}.parquet", p_bytes
            )
        plan_drop = inspect_hf_repo(
            "datasets/org/drop-inline",
            repo_type="dataset",
            hf_endpoint=fake.base_url,
            max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
            allow_loopback=True,
        )
        stream_res = stream_build_hf_torrent(
            plan_drop, hf_endpoint=fake.base_url, allow_loopback=True, rate_bps=0
        )
        cfg = CrawlerConfig(
            state_dir=tmp_path / "crawler_drop",
            relays=(),
            allow_loopback=True,
            hf_endpoint=fake.base_url,
            torrent_blob_dir=tmp_path / "blobs_drop",
            pace_s=0.0,
        )
        runner = CrawlerRunner(cfg)
        try:
            pub_res = asyncio.run(runner.publisher.publish_hf_hybrid_release(stream_res))
            rel = runner.state.get_hf_release("datasets/org/drop-inline", _COMMIT_A)
            assert rel is not None
            ev = Event.from_dict(json.loads(rel["manifest_event_json"]))
            assert serialized_event_bytes(ev) <= MANIFEST_MAX_EVENT_BYTES
            body = verify_manifest_event(ev)
            assert "inline_b64" not in body["torrent_file"]
            assert pub_res["repo"] == "datasets/org/drop-inline"
        finally:
            runner.close()

        # 4. Verify fit_dataset_manifest_event drops inline_b64 first, then auto summary second
        from shardbee.manifest import build_manifest_event, fit_dataset_manifest_event

        kp_fit = KeyPair.generate()
        pad_path = "d/" + ("z" * 180)
        fit_files: list[dict[str, Any]] = []
        fit_body: dict[str, Any] = {
            "schema": DATASET_MANIFEST_SCHEMA,
            "repo": "datasets/org/fit-sum",
            "revision": _COMMIT_A,
            "files": fit_files,
            "torrents": [
                {"btih": "0" * 40, "btmh": "0" * 64, "profile": "pf-hybrid-1", "role": "own"}
            ],
            "torrent_file": {"sha256": "0" * 64, "urls": [], "inline_b64": "AAAA" * 2000},
            "web_seeds": [],
            "trackers": [],
            "license": "MIT",
            "hf_origin": {
                "repo": "org/fit-sum",
                "repo_type": "dataset",
                "commit": _COMMIT_A,
                "upstream_digest_alg": "sha256",
            },
            "dataset": {"skipped": {"files": 0, "bytes": 0}},
            "ext": {"source": "hf_stream", "summary": "S" * 240},
        }
        while True:
            b_no_inl = {**fit_body, "torrent_file": {"sha256": "0" * 64, "urls": []}}
            b_no_sum = {**b_no_inl, "ext": {"source": "hf_stream"}}
            s_without = serialized_event_bytes(
                build_manifest_event(kp_fit, b_no_sum, created_at=10)
            )
            if s_without + 420 > MANIFEST_MAX_EVENT_BYTES:
                break
            fit_files.append(
                {
                    "path": f"{pad_path}/{len(fit_files):04d}.parquet",
                    "size": 16,
                    "sha256": "0" * 64,
                    "role": "data",
                    "pieces_root": "0" * 64,
                }
            )
        rem = MANIFEST_MAX_EVENT_BYTES - serialized_event_bytes(
            build_manifest_event(
                kp_fit,
                {
                    **fit_body,
                    "torrent_file": {"sha256": "0" * 64, "urls": []},
                    "ext": {"source": "hf_stream"},
                },
                created_at=10,
            )
        )
        # Add one more entry leaving ~100 bytes headroom without summary, so 240-byte summary pushes it over!
        pad_len = max(1, rem - 280)
        fit_files.append(
            {
                "path": f"d/{'q' * pad_len}.parquet",
                "size": 16,
                "sha256": "0" * 64,
                "role": "data",
                "pieces_root": "0" * 64,
            }
        )
        ev_fit = fit_dataset_manifest_event(kp_fit, fit_body, created_at=10, drop_auto_summary=True)
        assert serialized_event_bytes(ev_fit) <= MANIFEST_MAX_EVENT_BYTES
        assert "inline_b64" not in fit_body["torrent_file"]
        assert "summary" not in fit_body["ext"]


def test_skipped_counts_and_identical_selection_across_all_three_paths(tmp_path: Path) -> None:
    """Crawler, local import hf --dataset, and native publish --dataset select identical files and never stage skipped files."""
    files_spec: dict[str, bytes] = {
        ".gitattributes": b"*.parquet filter=lfs\n",
        ".hidden/secret.txt": b"dotfile ignored\n",
        "README.md": b"# Sample Dataset\nClean data.\n",
        "LICENSE": b"MIT License\n",
        "data/00.parquet": _valid_parquet(b"00", 500),
        "data/01.jsonl": b'{"a":1}\n{"a":2}\n' * 30,
        "data/empty.jsonl": b"",  # skipped (empty data file)
        "extras/blob.zip": b"PK\x03\x04skip",  # skipped (unsupported, <10% of total)
        "scripts/prep.py": b"print(1)\n",  # skipped (unsupported)
    }
    expected_selected = ["LICENSE", "README.md", "data/00.parquet", "data/01.jsonl"]
    expected_skipped_files = 3
    expected_skipped_bytes = len(files_spec["extras/blob.zip"]) + len(files_spec["scripts/prep.py"])

    with FakeHF() as fake:
        fake.configure_dataset("org/same-ds", default_commit=_COMMIT_A, license_name="mit")
        for rel, content in files_spec.items():
            fake.add_dataset_file("org/same-ds", _COMMIT_A, rel, content)

        # 1. Crawler
        cfg = CrawlerConfig(
            state_dir=tmp_path / "c_same",
            relays=(),
            allow_loopback=True,
            hf_endpoint=fake.base_url,
            torrent_blob_dir=tmp_path / "c_blobs",
            pace_s=0.0,
        )
        runner = CrawlerRunner(cfg)
        try:
            plan = inspect_hf_repo(
                "datasets/org/same-ds",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
            sr = stream_build_hf_torrent(
                plan, hf_endpoint=fake.base_url, allow_loopback=True, rate_bps=0
            )
            asyncio.run(runner.publisher.publish_hf_hybrid_release(sr))
            rel_row = runner.state.get_hf_release("datasets/org/same-ds", _COMMIT_A)
            assert rel_row is not None
            crawler_m = verify_manifest_event(
                Event.from_dict(json.loads(rel_row["manifest_event_json"]))
            )
            crawler_r = verify_refs_event(Event.from_dict(json.loads(rel_row["refs_event_json"])))
        finally:
            runner.close()

        # 2. Local import hf --dataset
        paths_imp = get_paths(tmp_path / "h_imp")
        kp_imp = keygen(paths_imp)
        imp_res = asyncio.run(
            import_hf(
                "org/same-ds",
                dataset=True,
                paths=paths_imp,
                keypair=kp_imp,
                hf_base=fake.base_url,
                allow_loopback=True,
                notify_daemon=False,
            )
        )
        imp_m = verify_manifest_event(imp_res.manifest_event, torrent_bytes=imp_res.torrent_bytes)
        assert imp_res.refs_event is not None
        imp_r = verify_refs_event(imp_res.refs_event)
        assert imp_res.nip35_event is None
        with open_store(paths_imp.db_path) as st:
            assert st.get_alias("org/same-ds") is None
            assert st.get_alias("datasets/org/same-ds") is None

    # 3. Native publish --dataset
    src_dir = tmp_path / "native_src"
    for rel, content in files_spec.items():
        fp = src_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(content)
    paths_pub = get_paths(tmp_path / "h_pub")
    kp_pub = keygen(paths_pub)
    pub_res = asyncio.run(
        publish_dir(
            src_dir,
            repo="org/same-ds",  # missing datasets/ prefix -> added automatically
            license_spdx="MIT",
            paths=paths_pub,
            keypair=kp_pub,
            dataset=True,
            notify_daemon=False,
        )
    )
    pub_m = verify_manifest_event(pub_res.manifest_event, torrent_bytes=pub_res.torrent_bytes)
    pub_r = verify_refs_event(pub_res.refs_event)
    assert pub_res.nip35_event is None
    assert pub_res.repo == "datasets/org/same-ds"

    # Skipped files MUST NEVER be staged in rev_dir
    rev_dir = pub_res.seed_root / pub_res.revision
    assert not (rev_dir / "extras" / "blob.zip").exists()
    assert not (rev_dir / "scripts" / "prep.py").exists()
    assert not (rev_dir / "data" / "empty.jsonl").exists()
    assert (rev_dir / "data" / "00.parquet").is_file()

    # All three paths select the exact same files, roles, and skipped counts, and emit DATASET_REFS_SCHEMA
    for m_body, r_body in ((crawler_m, crawler_r), (imp_m, imp_r), (pub_m, pub_r)):
        assert [f["path"] for f in m_body["files"]] == expected_selected
        assert m_body["dataset"]["skipped"] == {
            "files": expected_skipped_files,
            "bytes": expected_skipped_bytes,
        }
        assert "file_map" not in m_body["torrents"][0]
        assert r_body["schema"] == DATASET_REFS_SCHEMA
        assert r_body["repo"] == "datasets/org/same-ds"


def test_our_key_cannot_publish_contested(tmp_path: Path) -> None:
    """G2: our key cannot publish/import contested datasets; independent keys can; MIT allowed for all."""
    our_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    src_dir = tmp_path / "ds_dir"
    (src_dir / "data").mkdir(parents=True)
    (src_dir / "data" / "0.parquet").write_bytes(_valid_parquet())

    # Native publish_dir:
    # 1. Contested + our key (via trusted_crawlers) -> REFUSED
    p_our = get_paths(tmp_path / "h_our")
    _write_keypair(p_our, our_kp)
    with pytest.raises(ValueError, match="only an independent publisher can publish it"):
        asyncio.run(
            publish_dir(
                src_dir,
                repo="org/ds-con",
                license_spdx="GPL-3.0",
                paths=p_our,
                keypair=our_kp,
                dataset=True,
                trusted_crawlers={our_kp.pubkey_hex},
                notify_daemon=False,
            )
        )

    # 2. MIT + our key -> ALLOWED
    res_our_mit = asyncio.run(
        publish_dir(
            src_dir,
            repo="org/ds-mit",
            license_spdx="MIT",
            paths=p_our,
            keypair=our_kp,
            dataset=True,
            trusted_crawlers={our_kp.pubkey_hex},
            notify_daemon=False,
        )
    )
    assert res_our_mit.repo == "datasets/org/ds-mit"

    # 3. Contested + independent key -> ALLOWED
    p_ind = get_paths(tmp_path / "h_ind")
    _write_keypair(p_ind, ind_kp)
    res_ind_con = asyncio.run(
        publish_dir(
            src_dir,
            repo="org/ds-con",
            license_spdx="GPL-3.0",
            paths=p_ind,
            keypair=ind_kp,
            dataset=True,
            trusted_crawlers={our_kp.pubkey_hex},
            notify_daemon=False,
        )
    )
    assert res_ind_con.repo == "datasets/org/ds-con"

    # 4. MIT + independent key -> ALLOWED
    res_ind_mit = asyncio.run(
        publish_dir(
            src_dir,
            repo="org/ds-mit",
            license_spdx="MIT",
            paths=p_ind,
            keypair=ind_kp,
            dataset=True,
            trusted_crawlers={our_kp.pubkey_hex},
            notify_daemon=False,
        )
    )
    assert res_ind_mit.repo == "datasets/org/ds-mit"

    # Model publish refuses datasets/ prefix; dataset API refuses nonempty base_model
    with pytest.raises(ManifestError, match='model names can\'t start with "datasets/"'):
        asyncio.run(
            publish_dir(
                src_dir,
                repo="datasets/org/bad",
                license_spdx="MIT",
                paths=p_ind,
                keypair=ind_kp,
                dataset=False,
                notify_daemon=False,
            )
        )
    with pytest.raises(ValueError, match="base_model doesn't apply to datasets"):
        asyncio.run(
            publish_dir(
                src_dir,
                repo="org/ds-bm",
                license_spdx="MIT",
                base_model="org/base",
                paths=p_ind,
                keypair=ind_kp,
                dataset=True,
                notify_daemon=False,
            )
        )
    with pytest.raises(ValueError, match="base_model doesn't apply to datasets"):
        build_native_release(
            ind_kp,
            src_dir,
            "datasets/org/ds-bm",
            "MIT",
            base_model="org/base",
            asset_type="dataset",
        )

    # Local import_hf:
    with FakeHF() as fake:
        fake.configure_dataset("org/hf-con", default_commit=_COMMIT_A, license_name="gpl-3.0")
        fake.add_dataset_file("org/hf-con", _COMMIT_A, "data/0.parquet", _valid_parquet())
        fake.configure_dataset("org/hf-mit", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file("org/hf-mit", _COMMIT_A, "data/0.parquet", _valid_parquet())

        # Contested + our key -> refused with ZERO file requests
        fake.hf_requests.clear()
        with pytest.raises(LicenseError, match="only an independent publisher can publish it"):
            asyncio.run(
                import_hf(
                    "org/hf-con",
                    dataset=True,
                    paths=p_our,
                    keypair=our_kp,
                    hf_base=fake.base_url,
                    allow_loopback=True,
                    trusted_crawlers={our_kp.pubkey_hex},
                    notify_daemon=False,
                )
            )
        assert not [r for r in fake.hf_requests if "/resolve/" in r["path"]]

        # Contested + independent key -> allowed
        r_ind = asyncio.run(
            import_hf(
                "org/hf-con",
                dataset=True,
                paths=p_ind,
                keypair=ind_kp,
                hf_base=fake.base_url,
                allow_loopback=True,
                trusted_crawlers={our_kp.pubkey_hex},
                notify_daemon=False,
            )
        )
        assert r_ind.hf_repo == "datasets/org/hf-con"

        # MIT + our key -> allowed
        r_our = asyncio.run(
            import_hf(
                "org/hf-mit",
                dataset=True,
                paths=p_our,
                keypair=our_kp,
                hf_base=fake.base_url,
                allow_loopback=True,
                trusted_crawlers={our_kp.pubkey_hex},
                notify_daemon=False,
            )
        )
        assert r_our.hf_repo == "datasets/org/hf-mit"

        # Model import refuses datasets/ prefix
        with pytest.raises(ValueError, match='model names can\'t start with "datasets/"'):
            asyncio.run(
                import_hf(
                    "datasets/org/hf-mit",
                    dataset=False,
                    paths=p_ind,
                    keypair=ind_kp,
                    hf_base=fake.base_url,
                    allow_loopback=True,
                    notify_daemon=False,
                )
            )


def test_hf_token_never_sent_for_dataset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """HF token is sent for models on official origins, but NEVER sent for datasets."""
    monkeypatch.setattr(bridge_hf, "is_official_hf_origin", lambda _url: True)
    with FakeHF() as fake:
        fake.configure_repo("org/same", default_commit=_COMMIT_A, license_name="mit")
        fake.add_file("org/same", _COMMIT_A, "model.safetensors", _valid_safetensors())
        fake.configure_dataset("org/same", default_commit=_COMMIT_B, license_name="mit")
        fake.add_dataset_file("org/same", _COMMIT_B, "data/0.parquet", _valid_parquet())

        # Model sends Authorization header
        p_mod = get_paths(tmp_path / "h_mod")
        kp = keygen(p_mod)
        fake.hf_requests.clear()
        asyncio.run(
            import_hf(
                "org/same",
                paths=p_mod,
                keypair=kp,
                hf_base=fake.base_url,
                hf_token="hf_secret_tok",
                allow_loopback=True,
                notify_daemon=False,
            )
        )
        assert any(
            r["headers"].get("authorization") == "Bearer hf_secret_tok" for r in fake.hf_requests
        )

        # Dataset NEVER sends Authorization header (neither to HF nor to CDN)
        p_ds = get_paths(tmp_path / "h_ds")
        kp2 = keygen(p_ds)
        fake.hf_requests.clear()
        fake.cdn_requests.clear()
        asyncio.run(
            import_hf(
                "org/same",
                dataset=True,
                paths=p_ds,
                keypair=kp2,
                hf_base=fake.base_url,
                hf_token="hf_secret_tok",
                allow_loopback=True,
                notify_daemon=False,
            )
        )
        assert fake.hf_requests
        assert all("authorization" not in r["headers"] for r in fake.hf_requests)
        assert all("authorization" not in r["headers"] for r in fake.cdn_requests)


def test_non_ondemand_sources_never_enqueue_datasets(tmp_path: Path) -> None:
    """Trending, Academic Torrents, OpenFace, and NIP-35 never enqueue or accept a dataset."""
    # 1. HF Trending only polls /api/models and rejects 3-segment datasets/<org>/<name>
    with FakeHF() as fake:
        fake.configure_dataset("org/trend-ds", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file("org/trend-ds", _COMMIT_A, "data/0.parquet", _valid_parquet())
        # FakeHF doesn't serve /api/models list -> test validator rejects datasets/ prefix
        with pytest.raises(HFSkippedError):
            inspect_hf_repo(
                "datasets/org/trend-ds",
                repo_type="model",
                hf_endpoint=fake.base_url,
                max_model_bytes=10_000_000,
                allow_loopback=True,
            )

    # 2. Academic Torrents rejects parquet-only dataset torrent (no safe model weights)
    info = {
        b"name": b"open-dataset",
        b"piece length": 16384,
        b"pieces": b"\x00" * 20,
        b"files": [{b"length": 64, b"path": [b"data", b"0.parquet"]}],
    }
    raw_t = bencode({b"info": info})
    import hashlib

    btih = hashlib.sha1(bencode(info)).hexdigest()
    item = AcademicTorrentsItem(btih, "LLM dataset parquet", "Dataset", "parquet", "MIT", "")
    assert evaluate_academictorrents_torrent(item, raw_t) is None

    # 3. NIP-35 rejects parquet-only dataset event
    kp = KeyPair.generate()
    ev = sign_event(
        kp,
        2003,
        "dataset",
        [["title", "datasets/org/ds"], ["x", btih], ["file", "data/0.parquet", "64"]],
        created_at=1000,
    )
    assert (
        parse_nip35_event(ev, own_pubkey="1" * 64, trusted_authors=frozenset({kp.pubkey_hex}))
        is None
    )

    # 4. import_hf --dataset never calls PF or OF even if URLs are passed
    with FakeHF() as fake:
        fake.configure_dataset("org/no-of", default_commit=_COMMIT_A, license_name="mit")
        fake.add_dataset_file("org/no-of", _COMMIT_A, "data/0.parquet", _valid_parquet())
        paths = get_paths(tmp_path / "h_noof")
        kp_local = keygen(paths)
        res = asyncio.run(
            import_hf(
                "org/no-of",
                dataset=True,
                paths=paths,
                keypair=kp_local,
                hf_base=fake.base_url,
                pf_base="http://127.0.0.1:1",
                of_base="http://127.0.0.1:1",
                allow_loopback=True,
                notify_daemon=False,
            )
        )
        assert res.role == "own"


def test_clear_dataset_imports_preserves_model_requests_byte_identical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """clear-dataset-imports removes datasets/ requests, supports --dry-run, and keeps model requests byte-identical."""
    # validate_curator_repo accepts datasets/<org>/<name> and rejects 2-segment datasets/<x>
    assert validate_curator_repo("datasets/org/ds", require_org_model=True) == "datasets/org/ds"
    assert validate_curator_repo("org/model", require_org_model=True) == "org/model"
    with pytest.raises(CuratorError):
        validate_curator_repo("datasets/only-two", require_org_model=True)

    home = tmp_path / "curator_home"
    paths = get_paths(home)
    kp = keygen(paths)
    crawler_pk = KeyPair.generate().pubkey_hex
    model_reqs = [
        {
            "crawler": crawler_pk,
            "request_id": "mreq0001",
            "repo": "org/model-one",
            "revision": "main",
            "requested_at": 1700000001,
            "max_size_gb": 120,
        },
        {
            "crawler": crawler_pk,
            "request_id": "mreq0002",
            "repo": "org/model-two",
            "revision": _COMMIT_A,
            "requested_at": 1700000002,
        },
    ]
    ds_reqs = [
        {
            "crawler": crawler_pk,
            "request_id": "dreq0001",
            "repo": "datasets/org/ds-one",
            "revision": "main",
            "requested_at": 1700000003,
        },
        {
            "crawler": crawler_pk,
            "request_id": "dreq0002",
            "repo": "datasets/org/ds-two",
            "revision": _COMMIT_B,
            "requested_at": 1700000004,
            "max_size_gb": 450,
        },
    ]

    async def _run() -> None:
        async with FakeRelay() as relay:
            ev0, _ = build_curator_hf_imports_event(
                kp, [model_reqs[0], ds_reqs[0], model_reqs[1], ds_reqs[1]], created_at=1700000010
            )
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(ev0)

            # Dry run leaves relay untouched
            rc_dry = await asyncio.to_thread(
                cli_main,
                [
                    "curate",
                    "clear-dataset-imports",
                    "--home",
                    str(home),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--dry-run",
                    "--json",
                ],
            )
            assert rc_dry == 0
            dry_out = json.loads(capsys.readouterr().out)
            assert dry_out["removed_count"] == 2
            assert dry_out["remaining_count"] == 2
            docs_dry, _, _ = await fetch_curator_docs(
                [relay.url],
                authors=[kp.pubkey_hex],
                d_tags=[CURATOR_HF_IMPORTS_D],
                allow_loopback=True,
            )
            assert len(docs_dry[(kp.pubkey_hex, CURATOR_HF_IMPORTS_D)][1]["requests"]) == 4

            # Live clear removes datasets/ and keeps model requests byte-identical
            rc = await asyncio.to_thread(
                cli_main,
                [
                    "curate",
                    "clear-dataset-imports",
                    "--home",
                    str(home),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                    "--json",
                ],
            )
            assert rc == 0
            out = json.loads(capsys.readouterr().out)
            assert out["removed_count"] == 2
            assert out["remaining_count"] == 2
            docs_after, _, _ = await fetch_curator_docs(
                [relay.url],
                authors=[kp.pubkey_hex],
                d_tags=[CURATOR_HF_IMPORTS_D],
                allow_loopback=True,
            )
            after_reqs = docs_after[(kp.pubkey_hex, CURATOR_HF_IMPORTS_D)][1]["requests"]
            assert jcs_canonicalize(after_reqs) == jcs_canonicalize(model_reqs)

    asyncio.run(_run())


def test_model_import_body_unchanged(tmp_path: Path) -> None:
    """A model import produces the exact same manifest/refs/NIP-35 shape even when a dataset shares its org/name."""
    with FakeHF() as fake:
        fake.configure_repo("org/shared", default_commit=_COMMIT_A, license_name="apache-2.0")
        fake.add_file("org/shared", _COMMIT_A, "model.safetensors", _valid_safetensors())
        fake.add_file("org/shared", _COMMIT_A, "config.json", b'{"arch":"test"}\n')
        fake.configure_dataset("org/shared", default_commit=_COMMIT_B, license_name="mit")
        fake.add_dataset_file("org/shared", _COMMIT_B, "data/0.parquet", _valid_parquet())

        paths = get_paths(tmp_path / "h_mod")
        kp = keygen(paths)
        res = asyncio.run(
            import_hf(
                "org/shared",
                paths=paths,
                keypair=kp,
                hf_base=fake.base_url,
                allow_loopback=True,
                notify_daemon=False,
            )
        )
        body = verify_manifest_event(res.manifest_event, torrent_bytes=res.torrent_bytes)
        assert body["schema"] == MANIFEST_SCHEMA
        assert body["repo"] == "org/shared"
        assert body["revision"] == _COMMIT_A
        assert "dataset" not in body
        assert "repo_type" not in body["hf_origin"]
        assert body["torrents"][0]["file_map"] == {
            "config.json": "config.json",
            "model.safetensors": "model.safetensors",
        }
        assert res.refs_event is not None
        r_body = verify_refs_event(res.refs_event)
        assert r_body["schema"] == REFS_SCHEMA
        assert res.nip35_event is not None
        assert res.nip35_event.kind == 2003


def test_truncated_parquet_and_arrow_skipped_as_invalid_dataset_file() -> None:
    with FakeHF() as fake:
        for name, rel, payload in (
            ("trunc-pq", "data/0.parquet", b"PAR1xx"),
            ("trunc-arrow", "data/0.arrow", b"ARROW1"),
        ):
            fake.configure_dataset(f"org/{name}", default_commit=_COMMIT_A, license_name="mit")
            fake.add_dataset_file(f"org/{name}", _COMMIT_A, rel, payload)
            plan = inspect_hf_repo(
                f"datasets/org/{name}",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
            with pytest.raises(HFSkippedError) as ei:
                stream_build_hf_torrent(
                    plan, hf_endpoint=fake.base_url, allow_loopback=True, rate_bps=0
                )
            assert ei.value.reason == "invalid_dataset_file"


def test_too_many_siblings_skipped_as_too_many_files(monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee.crawler import hfstream

    monkeypatch.setattr(hfstream, "MAX_HF_SIBLINGS", 3)
    with FakeHF() as fake:
        fake.configure_dataset("org/many-sibs", default_commit=_COMMIT_A, license_name="mit")
        for i in range(5):
            fake.add_dataset_file(
                "org/many-sibs", _COMMIT_A, f"data/{i:03d}.parquet", _valid_parquet()
            )
        with pytest.raises(HFSkippedError) as ei:
            inspect_hf_repo(
                "datasets/org/many-sibs",
                repo_type="dataset",
                hf_endpoint=fake.base_url,
                max_model_bytes=DEFAULT_HF_MAX_DATASET_BYTES,
                allow_loopback=True,
            )
        assert ei.value.reason == "too_many_files"
