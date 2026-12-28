"""MR1 Commit 4 tests: curator approval/rejection, visibility rules, cache invalidation, pruning, CLI, and rollback rebuild."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import shardbee.dataset_policy as dp
from shardbee.bounty.events import manifest_digest
from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
from shardbee.cli import main as cli_main
from shardbee.constants import CURATOR_REVIEW_D, CURATOR_TRUST_D, KIND_MANIFEST
from shardbee.crawler.cli import CrawlerConfig, CrawlerRunner
from shardbee.curator import (
    MAX_REVIEW_DECISIONS,
    CuratorError,
    build_curator_review_event,
    build_curator_trust_event,
    trim_review_decisions,
    verify_curator_event,
)
from shardbee.manifest import build_manifest_event, build_refs_event
from shardbee.nostr import Event, KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.publish import keygen
from shardbee.store import Store
from tests.fakes.relay import FakeRelay
from tests.test_dataset_store import _make_dataset_release, _make_escrow_offer


def test_visibility_lifecycle_ties_resign_revisions_and_refs_tags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cur_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    our_kp = KeyPair.generate()
    static_crawler_kp = KeyPair.generate()
    doc_crawler_kp = KeyPair.generate()
    now_ts = 1790002000.0

    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({our_kp.pubkey_hex}))

    store = Store(tmp_path / "cat.sqlite3")
    cfg = CatalogConfig(
        mode="live",
        curators=(cur_kp.pubkey_hex,),
        trusted_crawlers=(static_crawler_kp.pubkey_hex,),
    )
    cat = CatalogIndexer(store, cfg, clock=lambda: now_ts)

    # 1. Independent dataset: hidden by default
    ev1, body1, _, _ = _make_dataset_release(
        ind_kp, tmp_path / "d1", repo="datasets/ind/alpha", license_str="MIT", created_at=1790000100
    )
    ev2, body2, _, _ = _make_dataset_release(
        ind_kp,
        tmp_path / "d2",
        repo="datasets/ind/alpha",
        license_str="MIT",
        files={"data/000.parquet": b"PAR1" + b"rev2payload12345" + b"PAR1"},
        created_at=1790000200,
    )
    refs_both = build_refs_event(
        ind_kp,
        "datasets/ind/alpha",
        {"main": body2["revision"], "v1": body1["revision"]},
        tags_map={"latest": body2["revision"], "old": body1["revision"]},
        asset_type="dataset",
        created_at=1790000200,
    )
    cat.ingest_events([ev1, ev2, refs_both])
    assert store.catalog_list_models(asset_type="dataset")[1] == 0
    assert (
        cat._select_revision_row(
            ind_kp.pubkey_hex, "datasets/ind/alpha", rev=body1["revision"], asset_type="dataset"
        )
        is None
    )

    # 2. Approve rev1 only -> rev1 visible, rev2 hidden; refs/tags MUST NOT expose rev2!
    dec1 = {
        "crawler": ind_kp.pubkey_hex,
        "btih": body1["torrents"][0]["btih"],
        "candidate_sha256": manifest_digest(body1),
        "repo": body1["repo"],
        "action": "approve",
        "decided_at": 1790000300,
    }
    rev_ev1, _ = build_curator_review_event(cur_kp, [dec1], created_at=1790000300)
    # Approval entry validates against the unmodified review schema
    _, d_slot, parsed_body = verify_curator_event(
        rev_ev1, expected_d=CURATOR_REVIEW_D, now=int(now_ts)
    )
    assert d_slot == CURATOR_REVIEW_D and len(parsed_body["decisions"]) == 1

    cat.ingest_curator_events([rev_ev1], now=int(now_ts))
    rows, total = store.catalog_list_models(asset_type="dataset")
    assert total == 1 and rows[0]["revision"] == body1["revision"]
    # Catalog list row strips hidden rev2 from refs_json/tags_json, and catalog_get_manifest_json enforces visibility & asset_type
    assert json.loads(rows[0]["refs_json"]) == {"v1": body1["revision"]}
    assert json.loads(rows[0]["tags_json"]) == {"old": body1["revision"]}
    assert body2["revision"] not in rows[0]["refs_json"]
    assert body2["revision"] not in rows[0]["tags_json"]
    assert (
        store.catalog_get_manifest_json(
            ind_kp.pubkey_hex, "datasets/ind/alpha", body2["revision"], asset_type="dataset"
        )
        is None
    )
    assert (
        store.catalog_get_manifest_json(ind_kp.pubkey_hex, "datasets/ind/alpha", body1["revision"])
        is None
    )
    assert (
        store.catalog_get_manifest_json(
            ind_kp.pubkey_hex, "datasets/ind/alpha", body1["revision"], asset_type="dataset"
        )
        is not None
    )
    # Explicit pulls by exact id keep the unrestricted Store.get_manifest lookup
    assert (
        store.get_manifest(ind_kp.pubkey_hex, "datasets/ind/alpha", body2["revision"]) is not None
    )

    # Exact lookup of hidden rev2 returns nothing
    assert (
        cat._select_revision_row(
            ind_kp.pubkey_hex, "datasets/ind/alpha", rev=body2["revision"], asset_type="dataset"
        )
        is None
    )
    # Default lookup selects visible rev1 and drops hidden rev2 from BOTH refs_map and tags_map
    sel = cat._select_revision_row(ind_kp.pubkey_hex, "datasets/ind/alpha", asset_type="dataset")
    assert sel is not None
    selected, revs, refs_map, tags_map, main_target, main_miss, missing_target = sel
    assert selected["revision"] == body1["revision"]
    assert [r["revision"] for r in revs] == [body1["revision"]]
    assert body2["revision"] not in refs_map.values()
    assert body2["revision"] not in tags_map.values()
    assert refs_map == {"v1": body1["revision"]}
    assert tags_map == {"old": body1["revision"]}
    assert main_target is None and main_miss is False and missing_target is None

    # 3. Re-signing the same body preserves approval!
    ev1_resigned = build_manifest_event(ind_kp, body1, created_at=1790000350)
    assert ev1_resigned.id != ev1.id
    cat.ingest_events([ev1_resigned])
    assert store.catalog_list_models(asset_type="dataset")[1] == 1

    # 4. Same-second tie: reject beats approve
    dec1_reject_tie = {**dec1, "action": "reject", "decided_at": 1790000300}
    rev_ev_tie, _ = build_curator_review_event(
        cur_kp, [dec1, dec1_reject_tie], created_at=1790000400
    )
    cat.ingest_curator_events([rev_ev_tie], now=int(now_ts))
    assert store.catalog_list_models(asset_type="dataset")[1] == 0

    # 5. Re-approve with newer decided_at -> visible again; warm caches, then reject -> caches drop it
    dec1_reapp = {**dec1, "action": "approve", "decided_at": 1790000500}
    rev_ev_reapp, _ = build_curator_review_event(cur_kp, [dec1_reapp], created_at=1790000500)
    cat.ingest_curator_events([rev_ev_reapp], now=int(now_ts))
    assert store.catalog_list_models(asset_type="dataset")[1] == 1

    # Warm all caches (home stats, list, detail, bounty snapshot)
    _ = cat.get_stats()
    _ = cat.list_models()
    _ = cat.list_bounties()
    gen_before = cat._ingest_gen

    dec1_rej2 = {**dec1, "action": "reject", "decided_at": 1790000600}
    rev_ev_rej2, _ = build_curator_review_event(cur_kp, [dec1_rej2], created_at=1790000600)
    cat.ingest_curator_events([rev_ev_rej2], now=int(now_ts))
    assert cat._ingest_gen > gen_before
    assert cat._bounty_proj_cache == {}
    assert store.catalog_list_models(asset_type="dataset")[1] == 0
    assert (
        cat._select_revision_row(ind_kp.pubkey_hex, "datasets/ind/alpha", asset_type="dataset")
        is None
    )

    # 6. Contested dataset signed by one of OUR keys stays hidden even when approved!
    ev_our_c, body_our_c, _, _ = _make_dataset_release(
        our_kp,
        tmp_path / "our_c",
        repo="datasets/our/contested",
        license_str="mitnc-1.0",
        created_at=1790000650,
    )
    cat.ingest_events([ev_our_c])
    dec_our_c = {
        "crawler": our_kp.pubkey_hex,
        "btih": body_our_c["torrents"][0]["btih"],
        "candidate_sha256": manifest_digest(body_our_c),
        "repo": body_our_c["repo"],
        "action": "approve",
        "decided_at": 1790000700,
    }
    rev_our_c, _ = build_curator_review_event(cur_kp, [dec_our_c], created_at=1790000700)
    cat.ingest_curator_events([rev_our_c], now=int(now_ts))
    assert (
        store.catalog_get_repo_manifests(
            our_kp.pubkey_hex, body_our_c["repo"], asset_type="dataset"
        )
        == []
    )

    # 7. Open dataset from a static configured crawler is visible; from a curator-doc-only crawler is NOT!
    trust_ev, _ = build_curator_trust_event(
        cur_kp,
        trusted_crawlers=[doc_crawler_kp.pubkey_hex],
        created_at=1790000750,
    )
    cat.ingest_curator_events([trust_ev], now=int(now_ts))
    assert doc_crawler_kp.pubkey_hex in cat._trusted_crawlers
    assert doc_crawler_kp.pubkey_hex not in cat._static_trusted_crawlers

    ev_sc, body_sc, _, _ = _make_dataset_release(
        static_crawler_kp,
        tmp_path / "sc",
        repo="datasets/sc/open",
        license_str="MIT",
        created_at=1790000800,
    )
    ev_dc, body_dc, _, _ = _make_dataset_release(
        doc_crawler_kp,
        tmp_path / "dc",
        repo="datasets/dc/open",
        license_str="MIT",
        created_at=1790000800,
    )
    cat.ingest_events([ev_sc, ev_dc])
    vis_repos = {r["repo"] for r in store.catalog_list_models(asset_type="dataset")[0]}
    assert body_sc["repo"] in vis_repos
    assert body_dc["repo"] not in vis_repos

    # R2: curator reject hides even our static crawler's open dataset!
    dec_sc_rej = {
        "crawler": static_crawler_kp.pubkey_hex,
        "btih": body_sc["torrents"][0]["btih"],
        "candidate_sha256": manifest_digest(body_sc),
        "repo": body_sc["repo"],
        "action": "reject",
        "decided_at": 1790000850,
    }
    rev_sc_rej, _ = build_curator_review_event(cur_kp, [dec_sc_rej], created_at=1790000850)
    cat.ingest_curator_events([rev_sc_rej], now=int(now_ts))
    vis_repos_after = {r["repo"] for r in store.catalog_list_models(asset_type="dataset")[0]}
    assert body_sc["repo"] not in vis_repos_after
    store.close()


def test_pruning_never_drops_dataset_decisions() -> None:
    cur_kp = KeyPair.generate()
    pub = KeyPair.generate().pubkey_hex

    def _dec(i: int, *, dataset: bool, reason: str = "") -> dict[str, Any]:
        btih = f"{i:040x}"
        csha = hashlib.sha256(f"{i}-{dataset}".encode()).hexdigest()
        d: dict[str, Any] = {
            "crawler": pub,
            "btih": btih,
            "candidate_sha256": csha,
            "repo": f"datasets/org/d{i}" if dataset else f"org/m{i}",
            "action": "approve",
            "decided_at": 1790000000 + i,
        }
        if reason:
            d["reason"] = reason
        return d

    # 1. Count-based pruning: dataset entry is oldest and even marked acknowledged, yet never dropped
    ds_entry = _dec(0, dataset=True)
    model_entries = [_dec(i, dataset=False) for i in range(1, MAX_REVIEW_DECISIONS + 5)]
    ack_all = {(d["crawler"], d["btih"], d["candidate_sha256"]) for d in [ds_entry, *model_entries]}
    kept = trim_review_decisions([ds_entry, *model_entries], acknowledged_keys=ack_all)
    assert len(kept) == MAX_REVIEW_DECISIONS
    assert any(d["repo"] == ds_entry["repo"] for d in kept)

    # All dataset entries over MAX_REVIEW_DECISIONS -> fails with exact message
    too_many_ds = [_dec(i, dataset=True) for i in range(MAX_REVIEW_DECISIONS + 1)]
    ack_ds = {(d["crawler"], d["btih"], d["candidate_sha256"]) for d in too_many_ds}
    with pytest.raises(CuratorError, match="The review list is full. Dataset decisions are kept"):
        trim_review_decisions(too_many_ds, acknowledged_keys=ack_ds)

    # 2. Byte-cap pruning loop in build_curator_review_event: drops model entries, keeps dataset entries
    long_reason = "r" * 240
    ds_big = _dec(0, dataset=True, reason=long_reason)
    # ~150 entries with 240-byte reasons exceed 64 KiB
    model_bigs = [_dec(i, dataset=False, reason=long_reason) for i in range(1, 160)]
    ack_big = {(d["crawler"], d["btih"], d["candidate_sha256"]) for d in [ds_big, *model_bigs]}
    ev, body = build_curator_review_event(
        cur_kp, [ds_big, *model_bigs], acknowledged_keys=ack_big, created_at=1790001000
    )
    assert any(d["repo"] == ds_big["repo"] for d in body["decisions"])
    assert len(body["decisions"]) < 160

    # If only dataset entries exceed 64 KiB, fails cleanly without dropping any
    all_ds_big = [_dec(i, dataset=True, reason=long_reason) for i in range(160)]
    ack_all_ds = {(d["crawler"], d["btih"], d["candidate_sha256"]) for d in all_ds_big}
    with pytest.raises(CuratorError, match="The review list is full. Dataset decisions are kept"):
        build_curator_review_event(
            cur_kp, all_ds_big, acknowledged_keys=ack_all_ds, created_at=1790001000
        )


def test_crawler_ignores_dataset_review_entries(tmp_path: Path) -> None:
    cur_kp = KeyPair.generate()

    async def _run() -> None:
        async with FakeRelay() as relay:
            cfg = CrawlerConfig(
                state_dir=tmp_path / "crawler",
                relays=(relay.url,),
                curators=(cur_kp.pubkey_hex,),
                allow_loopback=True,
            )
            runner = CrawlerRunner(cfg)
            ds_dec = {
                "crawler": runner.keypair.pubkey_hex,
                "btih": "a" * 40,
                "candidate_sha256": "b" * 64,
                "repo": "datasets/org/sample",
                "action": "approve",
                "decided_at": int(runner._clock()),
            }
            rev_ev, _ = build_curator_review_event(
                cur_kp, [ds_dec], created_at=int(runner._clock())
            )
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(rev_ev)
            stats = await runner.sync_curator_controls()
            assert stats["decisions_applied"] == 0
            assert runner.state.list_curator_decisions() == []
            runner.state.close()

    asyncio.run(_run())


def test_cli_approve_reject_dataset_and_rollback_rebuild(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cur_home = tmp_path / "cur_home"
    from shardbee.constants import get_paths

    paths = get_paths(cur_home)
    paths.ensure_dirs()
    cur_kp = keygen(paths)
    ind_kp = KeyPair.generate()
    our_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({our_kp.pubkey_hex}))

    ds_ev, ds_body, ds_raw, ds_refs = _make_dataset_release(
        ind_kp,
        tmp_path / "ind_ds",
        repo="datasets/ind/beta",
        license_str="mitnc-1.0",
        trackers=["https://tracker.shardbee.com/announce"],
    )
    our_ev, our_body, _, our_refs = _make_dataset_release(
        our_kp, tmp_path / "our_ds", repo="datasets/our/open", license_str="ODC-By-1.0"
    )

    async def _seed_relay(relay: FakeRelay) -> None:
        async with RelayPool([relay.url], allow_loopback=True) as pool:
            for ev in (ds_ev, ds_refs, our_ev, our_refs):
                await pool.publish(ev)

    async def _run() -> None:
        async with FakeRelay() as relay:
            await _seed_relay(relay)

            # Summary is printed BEFORE rmw_curator_document (even when missing --init aborts before signing)
            for subcmd in ("approve-dataset", "reject-dataset"):
                rc_no_init = await asyncio.to_thread(
                    cli_main,
                    [
                        "curate",
                        subcmd,
                        f"{ind_kp.npub}/{ds_body['repo']}",
                        "--revision",
                        ds_body["revision"],
                        "--home",
                        str(cur_home),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc_no_init != 0
                pre_cap = capsys.readouterr()
                assert f"Publisher: {ind_kp.npub}" in pre_cap.out
                assert f"Repo:      {ds_body['repo']}" in pre_cap.out
                assert "mitnc-1.0" in pre_cap.out and "contested" in pre_cap.out
                assert "Size:" in pre_cap.out
                assert f"Digest:    {manifest_digest(ds_body)}" in pre_cap.out

            # --dry-run and --json keep clean output and do not publish
            rc_dry = await asyncio.to_thread(
                cli_main,
                [
                    "curate",
                    "approve-dataset",
                    f"{ind_kp.npub}/{ds_body['repo']}",
                    "--revision",
                    ds_body["revision"],
                    "--init",
                    "--dry-run",
                    "--json",
                    "--home",
                    str(cur_home),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert rc_dry == 0
            dry_json = json.loads(capsys.readouterr().out)
            assert dry_json["dry_run"] is True and dry_json["action"] == "approve"

            # Approve via CLI
            rc = await asyncio.to_thread(
                cli_main,
                [
                    "curate",
                    "approve-dataset",
                    f"{ind_kp.npub}/{ds_body['repo']}",
                    "--revision",
                    ds_body["revision"],
                    "--init",
                    "--home",
                    str(cur_home),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert rc == 0
            out = capsys.readouterr().out
            assert ds_body["repo"] in out
            assert "mitnc-1.0" in out and "contested" in out
            assert manifest_digest(ds_body) in out

            # Catalog syncs from fake relay and shows both approved ind dataset + our open dataset
            db1 = tmp_path / "cat1.sqlite3"
            blob_dir = tmp_path / "blobs"
            blob_dir.mkdir()
            ds_sha = hashlib.sha256(ds_raw).hexdigest()
            (blob_dir / f"{ds_sha}.torrent").write_bytes(ds_raw)

            cfg = CatalogConfig(
                mode="live",
                relays=(relay.url,),
                curators=(cur_kp.pubkey_hex,),
                torrent_blob_dir=str(blob_dir),
                allow_loopback=True,
            )
            st1 = Store(db1)
            cat1 = CatalogIndexer(st1, cfg)
            await cat1.sync_once()
            vis1 = {
                (r["pubkey"], r["repo"], r["revision"])
                for r in st1.catalog_list_models(asset_type="dataset")[0]
            }
            assert vis1 == {
                (ind_kp.pubkey_hex, ds_body["repo"], ds_body["revision"]),
                (our_kp.pubkey_hex, our_body["repo"], our_body["revision"]),
            }
            # R6 / G31: digest .torrent route returns None for datasets even when blob exists on disk
            assert cat1.get_torrent_blob_by_sha(ds_sha) is None
            st1.close()

            # Rollback rebuild path: delete catalog DB, ingest same events from relay -> identical visible set
            for suffix in ("", "-wal", "-shm", "-journal"):
                p = Path(f"{db1}{suffix}")
                if p.exists():
                    p.unlink()
            st2 = Store(db1)
            cat2 = CatalogIndexer(st2, cfg)
            await cat2.sync_once()
            vis2 = {
                (r["pubkey"], r["repo"], r["revision"])
                for r in st2.catalog_list_models(asset_type="dataset")[0]
            }
            assert vis2 == vis1

            # Reject via CLI replaces the earlier decision and hides the dataset
            rc2 = await asyncio.to_thread(
                cli_main,
                [
                    "curate",
                    "reject-dataset",
                    f"{ind_kp.npub}/{ds_body['repo']}",
                    "--revision",
                    ds_body["revision"],
                    "--home",
                    str(cur_home),
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert rc2 == 0
            await cat2.sync_once()
            vis3 = {
                (r["pubkey"], r["repo"], r["revision"])
                for r in st2.catalog_list_models(asset_type="dataset")[0]
            }
            assert vis3 == {(our_kp.pubkey_hex, our_body["repo"], our_body["revision"])}
            st2.close()

    asyncio.run(_run())
