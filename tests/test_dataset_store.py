"""MR1 Commit 4 tests: storage schema migration, model-only query isolation, stats/scraper/download isolation."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import struct
from pathlib import Path
from typing import Any

import pytest

from shardbee.bounty.events import build_bounty_offer, manifest_digest
from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
from shardbee.catalog.scraper import TrackerScraper
from shardbee.constants import (
    DATASET_MANIFEST_SCHEMA,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
    PROFILE_PF_HYBRID,
)
from shardbee.curator import build_curator_review_event
from shardbee.evm import ESCROW_MODE_EVM_V1, SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.index import Index
from shardbee.manifest import (
    build_manifest_event,
    build_native_release,
    build_refs_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.nostr import Event, KeyPair
from shardbee.safety import classify_dataset_file_role
from shardbee.store import Store
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    from_folder,
    hash_sources_once,
    piece_length,
    profile_torrent_name,
    torrent_order,
)


def _make_model_release(
    kp: KeyPair,
    root: Path,
    *,
    repo: str = "acme/tiny-model",
    created_at: int = 1790000100,
    trackers: list[str] | None = None,
) -> tuple[Event, dict[str, Any], bytes, Event]:
    root.mkdir(parents=True, exist_ok=True)
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + b"\x00" * 16)
    (root / "config.json").write_bytes(b'{"model_type":"tiny"}\n')
    eff_trackers = ["http://127.0.0.1:6969/announce"] if trackers is None else list(trackers)
    ev, body, built = build_native_release(
        kp,
        root,
        repo=repo,
        license_spdx="Apache-2.0",
        trackers=eff_trackers,
        created_at=created_at,
    )
    refs_ev = build_refs_event(kp, repo, {"main": body["revision"]}, created_at=created_at)
    return ev, body, built.raw, refs_ev


def _make_dataset_release(
    kp: KeyPair,
    root: Path,
    *,
    repo: str = "datasets/acme/corpus",
    license_str: str = "ODC-By-1.0",
    bridged: bool = False,
    hf_repo: str = "acme/corpus",
    commit: str = "a" * 40,
    files: dict[str, bytes] | None = None,
    size_category: str | None = "1K<n<10K",
    created_at: int = 1790000200,
    inline: bool = True,
    trackers: list[str] | None = None,
) -> tuple[Event, dict[str, Any], bytes, Event]:
    root.mkdir(parents=True, exist_ok=True)
    payloads = files or {
        "data/000.parquet": b"PAR1" + (b"0123456789abcdef" * 4) + b"PAR1",
        "coverage.csv": b"a\n1\n",
        "README.md": b"# Dataset\n",
    }
    for rel, content in payloads.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    rels = sorted(payloads, key=lambda s: torrent_order(s.split("/")))
    plen = piece_length(sum(len(payloads[p]) for p in rels))
    hashed = hash_sources_once(
        from_folder(root, [p.split("/") for p in rels]), plen, compute_sums=True
    )
    entries = [
        {
            "path": p,
            "size": hashed.file_sizes[p],
            "sha256": hashed.file_hashes[p],
            "role": classify_dataset_file_role(p),
            **({"pieces_root": hashed.file_roots[p].hex()} if hashed.file_sizes[p] > 0 else {}),
        }
        for p in rels
    ]
    ds_meta: dict[str, Any] = {"skipped": {"files": 0, "bytes": 0}}
    if size_category is not None:
        ds_meta["size_category"] = size_category
    draft: dict[str, Any] = {
        "schema": DATASET_MANIFEST_SCHEMA,
        "repo": repo,
        "files": entries,
        "license": license_str,
        "dataset": ds_meta,
        "ext": {"source": "hf_stream" if bridged else "native"},
    }
    if bridged:
        draft["hf_origin"] = {
            "repo": hf_repo,
            "repo_type": "dataset",
            "commit": commit,
            "upstream_digest_alg": "sha256",
        }
        rev = commit
        profile = PROFILE_PF_HYBRID
        t_name = profile_torrent_name(profile, repo=hf_repo, revision=rev)
    else:
        rev = derive_native_revision(draft)
        profile = PROFILE_NATIVE
        t_name = profile_torrent_name(profile, repo=repo, revision=rev)
    eff_trackers = ["http://127.0.0.1:6969/announce"] if trackers is None else list(trackers)
    raw, _, btih, btmh = finalize_hybrid_torrent(t_name, hashed, eff_trackers, web_seeds=[])
    tf = make_torrent_file_entry(raw, [])
    if not inline:
        tf.pop("inline_b64", None)
    body = {
        **draft,
        "revision": rev,
        "torrents": [{"btih": btih, "btmh": btmh, "profile": profile, "role": "own"}],
        "torrent_file": tf,
        "web_seeds": [],
        "trackers": eff_trackers,
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    refs_ev = build_refs_event(kp, repo, {"main": rev}, asset_type="dataset", created_at=created_at)
    return ev, body, raw, refs_ev


def _make_escrow_offer(
    sponsor_kp: KeyPair,
    body: dict[str, Any],
    manifest_ev: Event,
    *,
    salt_seed: str = "ds-bounty-1",
    created_at: int = 1790000300,
) -> Event:
    from shardbee.evm import bounty_id_of_hex

    primary = body["torrents"][0]
    salt = "0x" + hashlib.sha256(salt_seed.encode()).hexdigest()
    sponsor_addr = "0x" + ("22" * 20)
    token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    verifiers = [{"address": "0x" + ("33" * 20), "nostr_pubkey": sponsor_kp.pubkey_hex}]
    claim_deadline = created_at + 86400 * 10
    escrow_bid = bounty_id_of_hex(sponsor_addr, salt)
    settlement = {
        "mode": ESCROW_MODE_EVM_V1,
        "chain_id": 8453,
        "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "token": token,
        "escrow_bounty_id": escrow_bid,
        "salt": salt,
        "sponsor_address": sponsor_addr,
        "verifiers": verifiers,
        "threshold": 1,
        "claim_deadline": claim_deadline,
    }
    return build_bounty_offer(
        sponsor_kp,
        manifest_dig=manifest_digest(body),
        btmh=primary["btmh"],
        repo=body["repo"],
        revision=body["revision"],
        manifest_event_id=manifest_ev.id,
        budget="10.00",
        amount_per_epoch="1.00",
        chain_asset="base/usdc",
        max_slots=2,
        epoch_length_s=3600,
        start_at=created_at,
        end_at=created_at + 3600 * 5,
        settlement=settlement,
        created_at=created_at,
    )


def test_model_only_queries_identical_with_visible_dataset(tmp_path: Path) -> None:
    model_kp = KeyPair.generate()
    ds_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    now_ts = 1790001000.0

    m_ev, m_body, m_raw, m_refs = _make_model_release(model_kp, tmp_path / "m")
    ds_ev, ds_body, ds_raw, ds_refs = _make_dataset_release(
        ds_kp,
        tmp_path / "ds",
        repo="datasets/acme/tiny-model",
        bridged=True,
        hf_repo="acme/tiny-model",
    )
    review_ev, _ = build_curator_review_event(
        cur_kp,
        [
            {
                "crawler": ds_kp.pubkey_hex,
                "btih": ds_body["torrents"][0]["btih"],
                "candidate_sha256": manifest_digest(ds_body),
                "repo": ds_body["repo"],
                "action": "approve",
                "decided_at": 1790000500,
            }
        ],
        created_at=1790000500,
    )

    store_a = Store(tmp_path / "a.sqlite3")
    store_b = Store(tmp_path / "b.sqlite3")
    cfg = CatalogConfig(mode="live", curators=(cur_kp.pubkey_hex,))
    cat_a = CatalogIndexer(store_a, cfg, clock=lambda: now_ts)
    cat_b = CatalogIndexer(store_b, cfg, clock=lambda: now_ts)

    for st in (store_a, store_b):
        st.add_trusted_bridge(model_kp.pubkey_hex, "bridge")
        st.add_trusted_bridge(ds_kp.pubkey_hex, "ds-bridge")

    cat_a.ingest_events([m_ev, m_refs])
    cat_b.ingest_events([m_ev, m_refs, ds_ev, ds_refs])
    cat_b.ingest_curator_events([review_ev], now=int(now_ts))

    # Confirm dataset IS visible in store_b
    ds_rows, ds_total = store_b.catalog_list_models(asset_type="dataset")
    assert ds_total == 1 and ds_rows[0]["repo"] == ds_body["repo"]
    assert ds_rows[0]["dataset_format"] == "parquet"
    assert ds_rows[0]["dataset_rows"] == "1K<n<10K"
    assert ds_rows[0]["license_open"] == 1

    # Every models-only query returns identical results across store_a and store_b
    assert store_a.list_manifests_by_hf_or_repo() == store_b.list_manifests_by_hf_or_repo()
    assert len(store_b.list_manifests_by_hf_or_repo(asset_type=None)) == 2
    assert store_a.find_bridged_by_hf("acme/tiny-model") == store_b.find_bridged_by_hf(
        "acme/tiny-model"
    )
    assert store_a.search_manifests("acme") == store_b.search_manifests("acme")
    assert store_a.search_manifests_detailed("acme") == store_b.search_manifests_detailed("acme")
    assert Index(store_a).search("acme") == Index(store_b).search("acme")
    assert Index(store_a).search_detailed("acme") == Index(store_b).search_detailed("acme")
    st_a = store_a.catalog_stats_counts()
    st_b = store_b.catalog_stats_counts()
    assert st_a["datasets"] == 0 and st_b["datasets"] == 1
    assert {k: v for k, v in st_a.items() if k != "datasets"} == {
        k: v for k, v in st_b.items() if k != "datasets"
    }
    assert store_a.catalog_overview_counts(now=now_ts) == store_b.catalog_overview_counts(
        now=now_ts
    )
    assert store_a.catalog_list_models(now=now_ts) == store_b.catalog_list_models(now=now_ts)
    assert store_a.catalog_model_facets() == store_b.catalog_model_facets()
    assert store_a.catalog_get_repo_manifests(
        model_kp.pubkey_hex, m_body["repo"]
    ) == store_b.catalog_get_repo_manifests(model_kp.pubkey_hex, m_body["repo"])
    assert store_b.catalog_get_repo_manifests(ds_kp.pubkey_hex, ds_body["repo"]) == []
    assert store_b.catalog_get_repo_added_at(ds_kp.pubkey_hex, ds_body["repo"]) is None
    assert (
        store_b.catalog_get_repo_manifest_row(
            ds_kp.pubkey_hex, ds_body["repo"], ds_body["revision"]
        )
        is None
    )
    assert store_b.catalog_find_models_by_btmh(ds_body["torrents"][0]["btmh"]) == []
    assert store_b.catalog_has_publisher(ds_kp.pubkey_hex) is True
    assert store_b.catalog_get_repo_metric_keys(ds_kp.pubkey_hex, ds_body["repo"]) == (
        frozenset(),
        frozenset(),
    )
    store_a.close()
    store_b.close()


def test_stats_publishers_downloads_and_sponsor_isolation(tmp_path: Path) -> None:
    model_kp = KeyPair.generate()
    ds_kp = KeyPair.generate()
    ds_rej_kp = KeyPair.generate()
    sponsor_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    now_ts = 1790001000.0

    m_ev, m_body, _, m_refs = _make_model_release(model_kp, tmp_path / "m")
    ds1_ev, ds1_body, _, ds1_refs = _make_dataset_release(
        ds_kp, tmp_path / "ds1", repo="datasets/acme/vis"
    )
    ds2_ev, ds2_body, _, ds2_refs = _make_dataset_release(
        ds_rej_kp, tmp_path / "ds2", repo="datasets/acme/rej"
    )
    ds_offer = _make_escrow_offer(sponsor_kp, ds1_body, ds1_ev, salt_seed="ds-bounty-1")
    ds_bid = json.loads(ds_offer.content)["bounty_id"]
    review_ev, _ = build_curator_review_event(
        cur_kp,
        [
            {
                "crawler": ds_kp.pubkey_hex,
                "btih": ds1_body["torrents"][0]["btih"],
                "candidate_sha256": manifest_digest(ds1_body),
                "repo": ds1_body["repo"],
                "action": "approve",
                "decided_at": 1790000500,
            },
            {
                "crawler": ds_rej_kp.pubkey_hex,
                "btih": ds2_body["torrents"][0]["btih"],
                "candidate_sha256": manifest_digest(ds2_body),
                "repo": ds2_body["repo"],
                "action": "reject",
                "decided_at": 1790000500,
            },
        ],
        created_at=1790000500,
    )

    store_base = Store(tmp_path / "base.sqlite3")
    store_full = Store(tmp_path / "full.sqlite3")
    cfg = CatalogConfig(mode="live", curators=(cur_kp.pubkey_hex,))
    cat_base = CatalogIndexer(store_base, cfg, clock=lambda: now_ts)
    cat_full = CatalogIndexer(store_full, cfg, clock=lambda: now_ts)

    cat_base.ingest_events([m_ev, m_refs])
    cat_full.ingest_events([m_ev, m_refs, ds1_ev, ds1_refs, ds2_ev, ds2_refs, ds_offer])
    cat_full.ingest_curator_events([review_ev], now=int(now_ts))

    # Model stats and overview identical (only datasets count increases by 1)
    s_base = cat_base.get_stats()
    s_full = cat_full.get_stats()
    assert s_base["datasets"] == 0 and s_full["datasets"] == 1
    assert {k: v for k, v in s_base.items() if k != "datasets"} == {
        k: v for k, v in s_full.items() if k != "datasets"
    }
    assert cat_base.list_bounties()["total"] == 0
    assert cat_full.list_bounties()["total"] == 0
    assert cat_full.get_bounty_detail(ds_bid) is None
    assert cat_full.get_health()["counts"]["bounties"] == 0
    assert cat_full.get_health()["counts"]["active_bounties"] == 0

    # Sponsor whose ONLY offer is for a dataset gets NO publisher record and is excluded from distinct publishers
    assert cat_full.get_publisher(sponsor_kp.pubkey_hex) is None
    assert sponsor_kp.pubkey_hex not in store_full.catalog_distinct_publishers(
        exclude_offer_event_ids=cat_full.dataset_offer_event_ids()
    )
    # Visible dataset publisher IS in distinct_publishers (for NIP-05 polling) while rejected is not
    pubs = store_full.catalog_distinct_publishers(
        exclude_offer_event_ids=cat_full.dataset_offer_event_ids()
    )
    assert ds_kp.pubkey_hex in pubs
    assert ds_rej_kp.pubkey_hex not in pubs

    # Scraper: visible dataset swarm IS in list_swarms_for_scrape with has_model=False,
    # rejected dataset swarm is NOT, and internal download accounting receives ONLY models!
    swarms = store_full.list_swarms_for_scrape()
    by_btih = {s["btih"]: s for s in swarms}
    m_btih = m_body["torrents"][0]["btih"]
    ds1_btih = ds1_body["torrents"][0]["btih"]
    ds2_btih = ds2_body["torrents"][0]["btih"]
    assert by_btih[m_btih]["has_model"] is True
    assert by_btih[ds1_btih]["has_model"] is False
    assert ds2_btih not in by_btih

    scraped_internal_btihs: list[str] = []

    class _FakeMetrics:
        def ready(self) -> bool:
            return True

    scraper = TrackerScraper(
        store_full,
        primary_scrape_url="",
        internal_trackers=[("t1", "tracker-local")],
        metrics=_FakeMetrics(),  # type: ignore[arg-type]
        allow_loopback=True,
        clock=lambda: now_ts,
    )

    async def _capture_internal(plan: list[Any], _now: float) -> None:
        scraped_internal_btihs.extend(entry[0] for entry in plan)

    scraper._scrape_internal_trackers = _capture_internal  # type: ignore[method-assign]
    asyncio.run(scraper.scrape_once())
    assert scraped_internal_btihs == [m_btih]

    store_base.close()
    store_full.close()


def test_existing_model_only_db_migrates_safely(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    m_ev, m_body, _, _ = _make_model_release(kp, tmp_path / "m")
    db_path = tmp_path / "legacy.sqlite3"

    # Build a Store, insert a model, then recreate manifests table WITHOUT the 5 new dataset columns
    st = Store(db_path)
    Index(st).ingest_manifest(m_ev)
    st.close()

    conn = sqlite3.connect(str(db_path))
    cols = [
        r[1]
        for r in conn.execute("PRAGMA table_info(manifests)").fetchall()
        if r[1] not in {"asset_type", "visible", "license_open", "dataset_format", "dataset_rows"}
    ]
    col_list = ", ".join(cols)
    conn.execute(f"CREATE TABLE manifests_old AS SELECT {col_list} FROM manifests")
    conn.execute("DROP TABLE manifests")
    conn.execute("ALTER TABLE manifests_old RENAME TO manifests")
    conn.commit()
    conn.close()

    # Re-open with Store to trigger migration
    st2 = Store(db_path)
    row = st2._conn.execute(
        "SELECT asset_type, visible, license_open, dataset_format, dataset_rows FROM manifests"
    ).fetchone()
    assert dict(row) == {
        "asset_type": "model",
        "visible": 1,
        "license_open": 0,
        "dataset_format": "",
        "dataset_rows": "",
    }
    rows, total = st2.catalog_list_models()
    assert total == 1 and rows[0]["repo"] == m_body["repo"]
    st2.close()


def test_healthz_bounty_counts_exclude_dataset_offers(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    sponsor_kp = KeyPair.generate()
    now_ts = 1790001000.0
    m_ev, m_body, _, m_refs = _make_model_release(kp, tmp_path / "hm")
    ds_ev, ds_body, _, ds_refs = _make_dataset_release(kp, tmp_path / "hds")
    ds_offer = _make_escrow_offer(sponsor_kp, ds_body, ds_ev, salt_seed="hz-ds")
    m_offer = _make_escrow_offer(sponsor_kp, m_body, m_ev, salt_seed="hz-m")

    with Store(tmp_path / "hz.sqlite3") as st:
        cat = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: now_ts)
        cat.ingest_events([m_ev, m_refs, ds_ev, ds_refs])
        cat.ingest_events([ds_offer])
        h_ds = cat.get_health()["counts"]
        assert h_ds["bounties"] == 0 and h_ds["active_bounties"] == 0
        assert cat.get_publisher(sponsor_kp.pubkey_hex) is None
        cat.ingest_events([m_offer])
        h_both = cat.get_health()["counts"]
        assert h_both["bounties"] == 1 and h_both["active_bounties"] == 1


def test_datasets_isolated_from_catalog_guard_and_small_release_filter(tmp_path: Path) -> None:
    model_kp, ds_kp, sponsor_kp, cur_kp = (
        KeyPair.generate(),
        KeyPair.generate(),
        KeyPair.generate(),
        KeyPair.generate(),
    )
    now_ts = 1790001000.0
    m_ev, m_body, _, m_refs = _make_model_release(
        model_kp, tmp_path / "gm", repo="acme/m-large", created_at=1790000800
    )
    ds_vis_ev, ds_vis_body, _, ds_vis_refs = _make_dataset_release(
        ds_kp,
        tmp_path / "gds1",
        repo="datasets/acme/ds-vis",
        license_str="ODC-By-1.0",
        files={"data/000.parquet": b"PAR1" + (b"x" * 2048) + b"PAR1"},
        created_at=1790000900,
    )
    ds_hid_ev, ds_hid_body, _, ds_hid_refs = _make_dataset_release(
        ds_kp,
        tmp_path / "gds2",
        repo="datasets/acme/ds-hid",
        license_str="CC0-1.0",
        files={"data/000.parquet": b"PAR1" + (b"y" * 2048) + b"PAR1"},
        created_at=1790000910,
    )
    ds_offer = _make_escrow_offer(sponsor_kp, ds_vis_body, ds_vis_ev, salt_seed="guard-ds-off")
    rev_ev, _ = build_curator_review_event(
        cur_kp,
        [
            {
                "crawler": ds_kp.pubkey_hex,
                "btih": ds_vis_body["torrents"][0]["btih"],
                "candidate_sha256": manifest_digest(ds_vis_body),
                "repo": ds_vis_body["repo"],
                "action": "approve",
                "decided_at": 1790000950,
            }
        ],
        created_at=1790000950,
    )

    cfg = CatalogConfig(mode="live", curators=(cur_kp.pubkey_hex,), small_release_max_bytes=50)
    with Store(tmp_path / "ga.sqlite3") as st_a, Store(tmp_path / "gb.sqlite3") as st_b:
        st_a.set_catalog_meta("initial_sync_complete", "1")
        st_b.set_catalog_meta("initial_sync_complete", "1")
        cat_a = CatalogIndexer(st_a, cfg, clock=lambda: now_ts)
        cat_b = CatalogIndexer(st_b, cfg, clock=lambda: now_ts)
        cat_a.ingest_events([m_ev, m_refs], now=int(now_ts))
        cat_b.ingest_events(
            [m_ev, m_refs, ds_vis_ev, ds_vis_refs, ds_hid_ev, ds_hid_refs], now=int(now_ts)
        )
        cat_b.ingest_curator_events([rev_ev], now=int(now_ts))
        cat_b.ingest_events([ds_offer], now=int(now_ts))

        assert st_b.catalog_list_models(asset_type="dataset")[1] == 1
        sa = cat_a.get_stats()
        sb = cat_b.get_stats()
        assert sa["datasets"] == 0 and sb["datasets"] == 1
        assert {k: v for k, v in sa.items() if k != "datasets"} == {
            k: v for k, v in sb.items() if k != "datasets"
        }
        assert cat_a.get_health() == cat_b.get_health()
        assert st_a.catalog_model_facets(small_release_max_bytes=50) == st_b.catalog_model_facets(
            small_release_max_bytes=50
        )
        assert st_a.catalog_model_facets() == st_b.catalog_model_facets()
        g_a = cat_a.catalog_guard_snapshot()
        g_b = cat_b.catalog_guard_snapshot()
        assert g_a is not None and g_a == g_b
        assert g_b["new_repos_1h"] == 1 and g_b["max_repos_per_publisher_1h"] == 1
