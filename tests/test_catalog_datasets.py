"""MR2 tests: dataset catalog queries, eligibility/projection, API, SSR/OG/sitemap/llms/demo, and browser app."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from shardbee import dataset_policy as dp
from shardbee.bounty.events import manifest_digest
from shardbee.catalog.indexer import (
    CatalogConfig,
    CatalogIndexer,
    dataset_load_snippet,
)
from shardbee.constants import DATASET_MANIFEST_SCHEMA, PROFILE_NATIVE, PROFILE_PF_HYBRID
from shardbee.curator import build_curator_review_event
from shardbee.manifest import (
    build_manifest_event,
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
from tests.test_dataset_store import _make_escrow_offer, _make_model_release

_PUB_TRACKERS = ["https://tracker.shardbee.com/announce"]


def _make_ds(
    kp: KeyPair,
    root: Path,
    *,
    repo: str = "datasets/acme/corpus",
    license_str: str = "ODC-By-1.0",
    bridged: bool = False,
    hf_repo: str | None = None,
    commit: str = "a" * 40,
    files: dict[str, bytes] | None = None,
    size_category: str | None = "1B<n<10B",
    skipped: dict[str, int] | None = None,
    summary: str = "",
    created_at: int = 1_790_000_200,
    inline: bool = True,
    refs_map: dict[str, str] | None = None,
    tags_map: dict[str, str] | None = None,
    trackers: list[str] | None = None,
) -> tuple[Event, dict[str, Any], bytes, Event]:
    root.mkdir(parents=True, exist_ok=True)
    payloads = files or {
        "data/000.parquet": b"PAR1" + (b"0123456789abcdef" * 8) + b"PAR1",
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
    ds_meta: dict[str, Any] = {"skipped": skipped or {"files": 0, "bytes": 0}}
    if size_category is not None:
        ds_meta["size_category"] = size_category
    ext_obj: dict[str, Any] = {"source": "hf_stream" if bridged else "native"}
    if summary:
        ext_obj["summary"] = summary
    draft: dict[str, Any] = {
        "schema": DATASET_MANIFEST_SCHEMA,
        "repo": repo,
        "files": entries,
        "license": license_str,
        "dataset": ds_meta,
        "ext": ext_obj,
    }
    if bridged:
        eff_hf = hf_repo or repo.removeprefix("datasets/")
        draft["hf_origin"] = {
            "repo": eff_hf,
            "repo_type": "dataset",
            "commit": commit,
            "upstream_digest_alg": "sha256",
        }
        rev = commit
        profile = PROFILE_PF_HYBRID
        t_name = profile_torrent_name(profile, repo=eff_hf, revision=rev)
    else:
        rev = derive_native_revision(draft)
        profile = PROFILE_NATIVE
        t_name = profile_torrent_name(profile, repo=repo, revision=rev)
    eff_tr = list(_PUB_TRACKERS) if trackers is None else list(trackers)
    raw, _, btih, btmh = finalize_hybrid_torrent(t_name, hashed, eff_tr, web_seeds=[])
    tf = make_torrent_file_entry(raw, [])
    if not inline:
        tf.pop("inline_b64", None)
    body: dict[str, Any] = {
        **draft,
        "revision": rev,
        "torrents": [{"btih": btih, "btmh": btmh, "profile": profile, "role": "own"}],
        "torrent_file": tf,
        "web_seeds": [],
        "trackers": eff_tr,
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    refs_ev = build_refs_event(
        kp,
        repo,
        refs_map if refs_map is not None else {"main": rev},
        tags_map=tags_map,
        asset_type="dataset",
        created_at=created_at,
    )
    return ev, body, raw, refs_ev


def _approve_decision(
    ev: Event, body: dict[str, Any], *, action: str = "approve", decided_at: int = 1_790_000_500
) -> dict[str, Any]:
    return {
        "crawler": ev.pubkey,
        "btih": body["torrents"][0]["btih"],
        "candidate_sha256": manifest_digest(body),
        "repo": body["repo"],
        "action": action,
        "decided_at": decided_at,
    }


# --- Commit 1: catalog queries, eligibility, badges, hidden revisions, bounties, publishers ---


def test_list_filters_sorting_paging_stats_and_dataset_only_publisher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    off_kp = KeyPair.generate()
    crawler_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    model_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0

    m_ev, _, _, m_refs = _make_model_release(
        model_kp, tmp_path / "m", repo="acme/model-1", created_at=1_790_000_100
    )
    d1_ev, d1_body, _, d1_refs = _make_ds(
        off_kp,
        tmp_path / "d1",
        repo="datasets/acme/parquet-big",
        license_str="ODC-By-1.0",
        bridged=True,
        commit="1" * 40,
        files={"data/000.parquet": b"PAR1" + (b"a" * 4000) + b"PAR1"},
        size_category="1B<n<10B",
        created_at=1_790_000_200,
    )
    d2_ev, d2_body, _, d2_refs = _make_ds(
        crawler_kp,
        tmp_path / "d2",
        repo="datasets/native-csv-small",
        license_str="MIT",
        files={"data/train.csv": b"a,b\n1,2\n"},
        size_category="n<1K",
        created_at=1_790_000_300,
    )
    d3_ev, d3_body, _, d3_refs = _make_ds(
        ind_kp,
        tmp_path / "d3",
        repo="datasets/indie/contested-json",
        license_str="CC-BY-NC-4.0",
        files={"data/items.jsonl": b'{"x":1}\n' * 80},
        size_category=None,
        created_at=1_790_000_400,
    )
    d4_ev, d4_body, _, d4_refs = _make_ds(
        off_kp,
        tmp_path / "d4",
        repo="datasets/acme/stale-many-seeders",
        license_str="MIT",
        files={"data/items.parquet": b"PAR1" + (b"z" * 200) + b"PAR1"},
        size_category="n<1K",
        created_at=1_790_000_450,
    )
    rev_ev, _ = build_curator_review_event(
        cur_kp, [_approve_decision(d3_ev, d3_body)], created_at=1_790_000_500
    )

    with Store(tmp_path / "cat.sqlite3") as st:
        cfg = CatalogConfig(
            mode="live",
            trusted_crawlers=frozenset({crawler_kp.pubkey_hex}),
            curators=(cur_kp.pubkey_hex,),
            small_release_max_bytes=1_048_576,  # datasets must NOT be hidden by small_release_max_bytes
        )
        cat = CatalogIndexer(st, cfg, clock=lambda: now_ts)
        cat.ingest_events(
            [m_ev, m_refs, d1_ev, d1_refs, d2_ev, d2_refs, d3_ev, d3_refs, d4_ev, d4_refs]
        )
        cat.ingest_curator_events([rev_ev], now=int(now_ts))

        # Populate swarm stats: d1 live (7), d2 no_peers (0), d3 partial (unknown), d4 stale (99 -> unknown)
        st.upsert_swarm_stats(
            btih=d1_body["torrents"][0]["btih"],
            seeders=7,
            leechers=1,
            completed=20,
            checked_at=now_ts - 60,
            trackers_ok=1,
            trackers_total=1,
            scrape_status="ok",
        )
        st.upsert_swarm_stats(
            btih=d2_body["torrents"][0]["btih"],
            seeders=0,
            leechers=0,
            completed=0,
            checked_at=now_ts - 60,
            trackers_ok=1,
            trackers_total=1,
            scrape_status="ok",
        )
        st.upsert_swarm_stats(
            btih=d3_body["torrents"][0]["btih"],
            seeders=0,
            leechers=0,
            completed=0,
            checked_at=now_ts - 60,
            trackers_ok=1,
            trackers_total=2,
            scrape_status="partial",
        )
        st.upsert_swarm_stats(
            btih=d4_body["torrents"][0]["btih"],
            seeders=99,
            leechers=0,
            completed=0,
            checked_at=now_ts - 7200,
            trackers_ok=1,
            trackers_total=1,
            scrape_status="ok",
        )

        # Stats: datasets == 4, model stats keep their meaning
        stats = cat.get_stats()
        assert stats["datasets"] == 4
        assert stats["models"] == 0  # tiny model is <= 1 MiB, filtered by small_release_max_bytes
        assert st.catalog_stats_counts()["models"] == 1
        assert st.catalog_stats_counts()["datasets"] == 4

        # List all (default sort newest, facets omitted unless include_facets=True)
        no_facets = cat.list_datasets()
        assert "facets" not in no_facets
        all_res = cat.list_datasets(include_facets=True)
        assert all_res["total"] == 4
        assert [i["name"] for i in all_res["items"]] == [
            "acme/stale-many-seeders",
            "indie/contested-json",
            "native-csv-small",
            "acme/parquet-big",
        ]
        assert all_res["facets"]["formats"] == ["csv", "json", "parquet"]
        assert set(all_res["facets"]["licenses"]) == {"ODC-By-1.0", "MIT", "CC-BY-NC-4.0"}

        # Verify item fields (seeders_known, rows_declared, hf_repo, single slug)
        by_name = {i["name"]: i for i in all_res["items"]}
        assert by_name["acme/parquet-big"]["seeders"] == 7
        assert by_name["acme/parquet-big"]["seeders_known"] is True
        assert by_name["acme/parquet-big"]["swarm_status"] == "live"
        assert by_name["acme/parquet-big"]["hf_repo"] == "acme/parquet-big"
        assert by_name["acme/parquet-big"]["rows_declared"] == "1B<n<10B"
        assert by_name["acme/parquet-big"]["supported_by_shardbee"] is True

        assert by_name["native-csv-small"]["hf_repo"] is None
        assert by_name["native-csv-small"]["repo"] == "datasets/native-csv-small"
        assert by_name["native-csv-small"]["seeders"] == 0
        assert by_name["native-csv-small"]["seeders_known"] is True
        assert by_name["native-csv-small"]["swarm_status"] == "no_peers"

        assert by_name["indie/contested-json"]["rows_declared"] is None
        assert by_name["indie/contested-json"]["seeders"] is None
        assert by_name["indie/contested-json"]["seeders_known"] is False
        assert by_name["indie/contested-json"]["swarm_status"] == "partial"
        assert by_name["indie/contested-json"]["license_open"] is False
        assert by_name["indie/contested-json"]["supported_by_shardbee"] is False
        assert by_name["acme/stale-many-seeders"]["seeders"] is None
        assert by_name["acme/stale-many-seeders"]["seeders_known"] is False

        # Filters: format, license (open, contested, exact), q (including leading datasets/ strip)
        assert {i["name"] for i in cat.list_datasets(dataset_format="parquet")["items"]} == {
            "acme/parquet-big",
            "acme/stale-many-seeders",
        }
        assert len(cat.list_datasets(license_filter="open")["items"]) == 3
        assert [i["name"] for i in cat.list_datasets(license_filter="contested")["items"]] == [
            "indie/contested-json"
        ]
        assert {i["name"] for i in cat.list_datasets(license_filter="MIT")["items"]} == {
            "native-csv-small",
            "acme/stale-many-seeders",
        }
        assert [i["name"] for i in cat.list_datasets(q="native-csv")["items"]] == [
            "native-csv-small"
        ]
        assert [i["name"] for i in cat.list_datasets(q="datasets/acme/parquet-big")["items"]] == [
            "acme/parquet-big"
        ]
        assert [i["name"] for i in cat.list_datasets(q="DATASETS/native-csv-small")["items"]] == [
            "native-csv-small"
        ]
        # Searching bare "datasets" should not falsely match every dataset via prefix
        assert cat.list_datasets(q="datasets")["total"] == 0

        # Sorting: seeders orders fresh live (7) then fresh no_peers (0), with stale (99) & partial LAST
        assert [i["name"] for i in cat.list_datasets(sort="seeders")["items"]] == [
            "acme/parquet-big",
            "native-csv-small",
            "acme/stale-many-seeders",
            "indie/contested-json",
        ]
        assert [i["name"] for i in cat.list_datasets(sort="size_asc")["items"]] == [
            "native-csv-small",
            "acme/stale-many-seeders",
            "indie/contested-json",
            "acme/parquet-big",
        ]
        assert [i["name"] for i in cat.list_datasets(sort="size_desc")["items"]] == [
            "acme/parquet-big",
            "indie/contested-json",
            "acme/stale-many-seeders",
            "native-csv-small",
        ]
        p1 = cat.list_datasets(limit=2, offset=0)
        p2 = cat.list_datasets(limit=2, offset=2)
        assert p1["total"] == 4 and len(p1["items"]) == 2
        assert p2["total"] == 4 and len(p2["items"]) == 2

        # Publisher with ONLY datasets
        assert st.catalog_has_publisher(ind_kp.pubkey_hex) is True
        pub = cat.get_publisher(ind_kp.pubkey_hex)
        assert pub is not None
        assert pub["model_count"] == 0
        assert pub["models"] == []
        assert pub["dataset_count"] == 1
        assert pub["datasets"][0]["name"] == "indie/contested-json"


def test_hidden_revision_hash_never_exposed(tmp_path: Path) -> None:
    """S9: unapproved or rejected newer revision never leaks into detail, refs, tags, or revisions."""
    ind_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    now_ts = 1_790_002_000.0

    v1_ev, v1_body, _, _ = _make_ds(
        ind_kp,
        tmp_path / "v1",
        repo="datasets/org/evolving",
        license_str="MIT",
        bridged=True,
        commit="1" * 40,
        files={"data/000.parquet": b"PAR1version_one_payloadPAR1"},
        created_at=1_790_000_100,
    )
    v2_ev, v2_body, _, _ = _make_ds(
        ind_kp,
        tmp_path / "v2",
        repo="datasets/org/evolving",
        license_str="MIT",
        bridged=True,
        commit="2" * 40,
        files={"data/000.parquet": b"PAR1version_two_payloadPAR1"},
        created_at=1_790_000_200,
    )
    # Refs point main and tag v2 at unapproved v2, tag v1 at approved v1
    refs_ev = build_refs_event(
        ind_kp,
        "datasets/org/evolving",
        {"main": v2_body["revision"], "stable": v1_body["revision"]},
        tags_map={"v1": v1_body["revision"], "v2": v2_body["revision"]},
        asset_type="dataset",
        created_at=1_790_000_250,
    )
    rev_ev, _ = build_curator_review_event(
        cur_kp, [_approve_decision(v1_ev, v1_body)], created_at=1_790_000_300
    )

    with Store(tmp_path / "s9.sqlite3") as st:
        cat = CatalogIndexer(
            st, CatalogConfig(mode="live", curators=(cur_kp.pubkey_hex,)), clock=lambda: now_ts
        )
        cat.ingest_events([v1_ev, v2_ev, refs_ev])
        cat.ingest_curator_events([rev_ev], now=int(now_ts))

        det = cat.get_dataset(ind_kp.pubkey_hex, "org/evolving")
        assert det is not None
        assert det["revision"] == v1_body["revision"]
        assert det["refs"] == {"stable": v1_body["revision"]}
        assert det["tags"] == {"v1": v1_body["revision"]}
        assert [r["revision"] for r in det["revisions"]] == [v1_body["revision"]]
        assert v2_body["revision"] not in json.dumps(det)

        # Direct lookup of hidden revision or hidden ref/tag returns None
        assert cat.get_dataset(ind_kp.pubkey_hex, "org/evolving", rev=v2_body["revision"]) is None
        assert cat.get_dataset(ind_kp.pubkey_hex, "org/evolving", rev="main") is None
        assert cat.get_dataset(ind_kp.pubkey_hex, "org/evolving", rev="v2") is None
        assert cat.get_dataset(ind_kp.pubkey_hex, "org/evolving", rev="v1") is not None

        # Rejecting v1 removes the dataset completely
        rej_ev, _ = build_curator_review_event(
            cur_kp,
            [_approve_decision(v1_ev, v1_body, action="reject", decided_at=1_790_000_600)],
            created_at=1_790_000_600,
        )
        cat.ingest_curator_events([rej_ev], now=int(now_ts))
        assert cat.get_dataset(ind_kp.pubkey_hex, "org/evolving") is None
        assert cat.list_datasets()["total"] == 0


def test_ineligible_hidden_or_rejected_offer_absent_and_unmatched_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S4 & S5: ineligible, hidden, rejected, and unmatched dataset offers are absent from list & detail even after cache warm."""
    off_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    sp_ok = KeyPair.generate()
    sp_bad = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0

    elig_ev, elig_body, _, elig_refs = _make_ds(
        off_kp,
        tmp_path / "elig",
        repo="datasets/our/open-ds",
        license_str="Apache-2.0",
        created_at=1_790_000_100,
    )
    cont_ev, cont_body, _, cont_refs = _make_ds(
        off_kp,
        tmp_path / "cont",
        repo="datasets/our/contested-ds",
        license_str="CC-BY-NC-4.0",
        created_at=1_790_000_110,
    )
    ind_ev, ind_body, _, ind_refs = _make_ds(
        ind_kp,
        tmp_path / "ind",
        repo="datasets/ind/mit-ds",
        license_str="MIT",
        created_at=1_790_000_120,
    )
    unmatched_ev, unmatched_body, _, _ = _make_ds(
        off_kp,
        tmp_path / "unmatched",
        repo="datasets/our/never-ingested",
        license_str="MIT",
        created_at=1_790_000_130,
    )

    off_elig = _make_escrow_offer(sp_ok, elig_body, elig_ev, salt_seed="s4-elig")
    off_cont = _make_escrow_offer(sp_bad, cont_body, cont_ev, salt_seed="s4-cont")
    off_ind = _make_escrow_offer(sp_bad, ind_body, ind_ev, salt_seed="s4-ind")
    off_unmatched = _make_escrow_offer(sp_bad, unmatched_body, unmatched_ev, salt_seed="s5-unm")

    bid_elig = json.loads(off_elig.content)["bounty_id"]
    bid_cont = json.loads(off_cont.content)["bounty_id"]
    bid_ind = json.loads(off_ind.content)["bounty_id"]
    bid_unm = json.loads(off_unmatched.content)["bounty_id"]

    # Approve ind_mit so it IS visible, yet still ineligible
    rev_app, _ = build_curator_review_event(
        cur_kp, [_approve_decision(ind_ev, ind_body)], created_at=1_790_000_200
    )

    with Store(tmp_path / "s4.sqlite3") as st:
        cat = CatalogIndexer(
            st, CatalogConfig(mode="live", curators=(cur_kp.pubkey_hex,)), clock=lambda: now_ts
        )
        cat.ingest_events(
            [
                elig_ev,
                elig_refs,
                cont_ev,
                cont_refs,
                ind_ev,
                ind_refs,
                off_elig,
                off_cont,
                off_ind,
                off_unmatched,
            ]
        )
        cat.ingest_curator_events([rev_app], now=int(now_ts))

        # Warm every cache
        cat.warm_home_caches()
        _ = cat.list_bounties()
        det_elig = cat.get_bounty_detail(bid_elig)
        assert det_elig is not None
        assert det_elig["asset_type"] == "dataset"
        assert det_elig["model_repo"] == "datasets/our/open-ds"
        assert det_elig["enrol_command"] is None
        assert det_elig["serve_command"] is None
        assert det_elig["claim_command"] is None
        assert (
            det_elig["pull_command"]
            == f"shardbee pull {off_kp.npub}/datasets/our/open-ds --revision {elig_body['revision']}"
        )

        # Ineligible, contested, and unmatched offers absent from list, detail, and publisher
        assert [b["bounty_id"] for b in cat.list_bounties()["items"]] == [bid_elig]
        for bad_bid in (bid_cont, bid_ind, bid_unm):
            assert cat.get_bounty_detail(bad_bid) is None
        assert cat.get_publisher(sp_bad.pubkey_hex) is None
        pub_ok = cat.get_publisher(sp_ok.pubkey_hex)
        assert pub_ok is not None and pub_ok["bounty_count"] == 1

        # Now curator REJECTS elig_ev -> offer must vanish from BOTH list and detail despite warm caches!
        rev_rej, _ = build_curator_review_event(
            cur_kp,
            [_approve_decision(elig_ev, elig_body, action="reject", decided_at=1_790_000_700)],
            created_at=1_790_000_700,
        )
        cat.ingest_curator_events([rev_rej], now=int(now_ts))
        assert cat.list_bounties()["total"] == 0
        assert cat.get_bounty_detail(bid_elig) is None
        assert cat.get_publisher(sp_ok.pubkey_hex) is None


def test_independent_never_official_publisher_badges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S6 (indexer layer): official, trusted crawler, independent, verified-creator, and verified-domain labels."""
    off_kp = KeyPair.generate()
    crawler_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    vc_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0

    d_off, b_off, _, _ = _make_ds(off_kp, tmp_path / "off", repo="datasets/o/d1", license_str="MIT")
    d_cr, b_cr, _, _ = _make_ds(
        crawler_kp, tmp_path / "cr", repo="datasets/c/d2", license_str="MIT"
    )
    d_ind, b_ind, _, _ = _make_ds(ind_kp, tmp_path / "ind", repo="datasets/i/d3", license_str="MIT")
    d_vc, b_vc, _, _ = _make_ds(vc_kp, tmp_path / "vc", repo="datasets/v/d4", license_str="MIT")

    rev_ev, _ = build_curator_review_event(
        cur_kp,
        [_approve_decision(d_ind, b_ind), _approve_decision(d_vc, b_vc)],
        created_at=1_790_000_400,
    )

    with Store(tmp_path / "badges.sqlite3") as st:
        cfg = CatalogConfig(
            mode="live",
            trusted_crawlers=frozenset({crawler_kp.pubkey_hex}),
            verified_creators=((vc_kp.pubkey_hex, "BigLab AI"),),
            featured_pubkeys=frozenset({ind_kp.pubkey_hex, vc_kp.pubkey_hex}),
            curators=(cur_kp.pubkey_hex,),
        )
        cat = CatalogIndexer(st, cfg, clock=lambda: now_ts)
        cat.set_publisher_domains({vc_kp.pubkey_hex: "biglab.example"})
        cat.ingest_events([d_off, d_cr, d_ind, d_vc])
        cat.ingest_curator_events([rev_ev], now=int(now_ts))

        items = {i["name"]: i for i in cat.list_datasets()["items"]}
        assert items["o/d1"]["publisher"] == {
            "label": "ShardBee (official)",
            "independent": False,
            "domain": None,
        }
        assert items["c/d2"]["publisher"] == {
            "label": "Trusted crawler",
            "independent": False,
            "domain": None,
        }
        assert items["i/d3"]["publisher"] == {
            "label": "Independent publisher",
            "independent": True,
            "domain": None,
        }
        assert items["v/d4"]["publisher"] == {
            "label": "Independent publisher",
            "independent": True,
            "domain": "biglab.example",
        }
        # Independent datasets omit verified_creator and featured
        for name in ("i/d3", "v/d4"):
            assert "verified_creator" not in items[name]
            assert "featured" not in items[name]
            det = cat.get_dataset(
                ind_kp.pubkey_hex if name == "i/d3" else vc_kp.pubkey_hex,
                name,
            )
            assert det is not None
            assert "verified_creator" not in det and "featured" not in det
            assert det["publisher"]["label"] == "Independent publisher"
            assert det["torrent_url"] is None


def test_dataset_torrent_allowed_and_load_snippets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    off_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0
    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()

    d_elig, b_elig, r_elig, _ = _make_ds(
        off_kp,
        tmp_path / "elig",
        repo="datasets/our/big-open",
        license_str="CC0-1.0",
        inline=False,
    )
    d_unver, b_unver, _, _ = _make_ds(
        off_kp,
        tmp_path / "unver",
        repo="datasets/our/unverified",
        license_str="CC0-1.0",
        inline=False,
    )
    d_ind_mit, b_ind_mit, r_ind_mit, _ = _make_ds(
        ind_kp,
        tmp_path / "ind_mit",
        repo="datasets/ind/mit-inline",
        license_str="MIT",
        inline=True,
    )
    sha_elig = hashlib.sha256(r_elig).hexdigest()
    sha_ind = hashlib.sha256(r_ind_mit).hexdigest()
    (blob_dir / f"{sha_elig}.torrent").write_bytes(r_elig)
    (blob_dir / f"{sha_ind}.torrent").write_bytes(r_ind_mit)

    rev_ev, _ = build_curator_review_event(
        cur_kp, [_approve_decision(d_ind_mit, b_ind_mit)], created_at=1_790_000_400
    )

    with Store(tmp_path / "tor.sqlite3") as st:
        cat = CatalogIndexer(
            st,
            CatalogConfig(
                mode="live", curators=(cur_kp.pubkey_hex,), torrent_blob_dir=str(blob_dir)
            ),
            clock=lambda: now_ts,
        )
        cat.ingest_events([d_elig, d_unver, d_ind_mit])
        cat.ingest_curator_events([rev_ev], now=int(now_ts))

        assert cat.is_dataset_torrent_sha(sha_elig) is True
        assert cat.get_dataset_torrent(off_kp.pubkey_hex, "our/big-open") is not None
        assert cat.get_torrent_blob_by_sha(sha_elig) == r_elig
        det_elig = cat.get_dataset(off_kp.pubkey_hex, "our/big-open")
        assert det_elig is not None and det_elig["torrent_url"] is not None

        # Unverified eligible dataset has no .torrent
        assert cat.get_dataset_torrent(off_kp.pubkey_hex, "our/unverified") is None
        det_unver = cat.get_dataset(off_kp.pubkey_hex, "our/unverified")
        assert det_unver is not None and det_unver["torrent_url"] is None

        # Approved independent MIT with inline metadata has no .torrent anywhere
        assert cat.get_dataset_torrent(ind_kp.pubkey_hex, "ind/mit-inline") is None
        assert cat.get_torrent_blob_by_sha(sha_ind) is None
        det_ind = cat.get_dataset(ind_kp.pubkey_hex, "ind/mit-inline")
        assert det_ind is not None and det_ind["torrent_url"] is None and det_ind["magnet"]

    # Load snippet matrix (parquet, jsonl, csv, tsv, arrow, text -> None, mixed -> None)
    assert 'load_dataset("parquet", data_files="SNAPSHOT_FOLDER/**/*.parquet")' in (
        dataset_load_snippet([{"path": "a.parquet", "role": "data", "size": 100}]) or ""
    )
    assert 'load_dataset("json", data_files="SNAPSHOT_FOLDER/**/*.jsonl")' in (
        dataset_load_snippet([{"path": "a.jsonl", "role": "data", "size": 100}]) or ""
    )
    assert 'load_dataset("csv", data_files="SNAPSHOT_FOLDER/**/*.csv")' in (
        dataset_load_snippet([{"path": "a.csv", "role": "data", "size": 100}]) or ""
    )
    assert 'load_dataset("csv", data_files="SNAPSHOT_FOLDER/**/*.tsv", sep="\\t")' in (
        dataset_load_snippet([{"path": "a.tsv", "role": "data", "size": 100}]) or ""
    )
    assert 'load_dataset("arrow", data_files="SNAPSHOT_FOLDER/**/*.arrow")' in (
        dataset_load_snippet([{"path": "a.arrow", "role": "data", "size": 100}]) or ""
    )
    assert (
        dataset_load_snippet(
            [
                {"path": "data/a.json", "role": "data", "size": 10_000},
                {"path": "dataset_infos.json", "role": "config", "size": 200},
            ]
        )
        is None
    )
    assert 'load_dataset("json", data_files="SNAPSHOT_FOLDER/**/*.jsonl")' in (
        dataset_load_snippet(
            [
                {"path": "data/a.jsonl", "role": "data", "size": 10_000},
                {"path": "dataset_infos.json", "role": "config", "size": 200},
            ]
        )
        or ""
    )
    assert dataset_load_snippet([{"path": "a.txt", "role": "data", "size": 100}]) is None
    assert (
        dataset_load_snippet(
            [
                {"path": "a.parquet", "role": "data", "size": 50},
                {"path": "b.csv", "role": "data", "size": 50},
            ]
        )
        is None
    )


# --- Commit 2: dataset HTTP API, release/digest .torrent routes, metrics isolation, donations fetch ---


def test_api_shapes_wrong_section_404_and_model_responses_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    from aiohttp import test_utils

    from shardbee.catalog.server import CatalogServer

    off_kp = KeyPair.generate()
    model_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0

    m_ev, m_body, _, m_refs = _make_model_release(
        model_kp, tmp_path / "m", repo="acme/shared", created_at=1_790_000_100
    )
    d1_ev, d1_body, _, d1_refs = _make_ds(
        off_kp,
        tmp_path / "d1",
        repo="datasets/acme/shared",
        license_str="ODC-By-1.0",
        bridged=True,
        commit="a" * 40,
        files={
            "data/000.parquet": b"PAR1" + (b"0123456789abcdef" * 3000) + b"PAR1",
            "README.md": b"# Dataset\n",
        },
        skipped={"files": 2, "bytes": 4096},
        summary="Open parquet dataset.",
        created_at=1_790_000_200,
    )
    d2_ev, d2_body, _, d2_refs = _make_ds(
        off_kp,
        tmp_path / "d2",
        repo="datasets/single-slug",
        license_str="MIT",
        created_at=1_790_000_300,
    )

    async def _run() -> None:
        srv_only_m = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:"),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        srv_both = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:"),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            srv_only_m.indexer.ingest_events([m_ev, m_refs], now=int(now_ts))
            srv_both.indexer.ingest_events(
                [m_ev, m_refs, d1_ev, d1_refs, d2_ev, d2_refs], now=int(now_ts)
            )
            async with (
                test_utils.TestClient(test_utils.TestServer(srv_only_m.build_app())) as cli_m,
                test_utils.TestClient(test_utils.TestServer(srv_both.build_app())) as cli_b,
            ):
                # Model API responses identical with datasets present
                assert (
                    await (await cli_m.get("/api/v1/models")).json()
                    == await (await cli_b.get("/api/v1/models")).json()
                )
                assert (
                    await (await cli_m.get(f"/api/v1/models/{model_kp.npub}/acme/shared")).json()
                    == await (await cli_b.get(f"/api/v1/models/{model_kp.npub}/acme/shared")).json()
                )

                # List datasets (API includes facets)
                r_list = await cli_b.get("/api/v1/datasets")
                assert r_list.status == 200
                data = await r_list.json()
                assert data["total"] == 2
                assert "facets" in data
                assert {i["name"] for i in data["items"]} == {"acme/shared", "single-slug"}
                assert all(i["asset_type"] == "dataset" for i in data["items"])

                # Detail for <org>/<name> and single slug (no unused bounties key)
                r_d1 = await cli_b.get(f"/api/v1/datasets/{off_kp.npub}/acme/shared")
                assert r_d1.status == 200
                det1 = await r_d1.json()
                assert "bounties" not in det1
                assert det1["name"] == "acme/shared"
                assert det1["repo"] == "datasets/acme/shared"
                assert det1["files_not_included"] == {"files": 2, "bytes": 4096}
                assert det1["magnet"].startswith("magnet:?")
                assert det1["torrent_url"].startswith(
                    f"/api/v1/datasets/{off_kp.npub}/acme/shared/release.torrent?rev="
                )
                assert det1["pull_command"] == (
                    f"shardbee pull {off_kp.npub}/datasets/acme/shared --revision {d1_body['revision']}"
                )
                assert 'load_dataset("parquet"' in det1["load_snippet"]
                assert det1["summary"] == "Open parquet dataset."

                r_d2 = await cli_b.get(f"/api/v1/datasets/{off_kp.npub}/single-slug")
                assert r_d2.status == 200
                det2 = await r_d2.json()
                assert det2["name"] == "single-slug" and det2["hf_repo"] is None

                # HEAD works on list & detail
                assert (await cli_b.head("/api/v1/datasets")).status == 200
                assert (
                    await cli_b.head(f"/api/v1/datasets/{off_kp.npub}/single-slug")
                ).status == 200

                # Wrong section 404 both ways
                r_wrong1 = await cli_b.get(f"/api/v1/datasets/{model_kp.npub}/acme/shared")
                assert r_wrong1.status == 404
                assert (await r_wrong1.json())["error"] == "dataset not found"

                r_wrong2 = await cli_b.get(f"/api/v1/models/{off_kp.npub}/datasets/acme/shared")
                assert r_wrong2.status == 404
                assert (await r_wrong2.json())["error"] == "model not found"

                # Invalid parameters -> 400
                assert (await cli_b.get("/api/v1/datasets?format=bogus")).status == 400
                assert (await cli_b.get("/api/v1/datasets?sort=bogus")).status == 400
                r_rev = await cli_b.get(
                    f"/api/v1/datasets/{off_kp.npub}/single-slug?rev={'a' * 129}"
                )
                assert r_rev.status == 400
                assert (await r_rev.json())["error"] == "invalid rev parameter"
                r_trev = await cli_b.get(
                    f"/api/v1/datasets/{off_kp.npub}/single-slug/release.torrent?rev={'a' * 129}"
                )
                assert r_trev.status == 400
                assert (await r_trev.json())["error"] == "invalid rev parameter"
        finally:
            srv_only_m.close()
            srv_both.close()

    asyncio.run(_run())


def test_release_and_digest_torrent_only_for_eligible_and_no_download_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S1, S2, S3, S8: release.torrent, /api/v1/torrents/{sha}.torrent, download totals, and fetch_catalog_torrent_bytes."""
    import asyncio

    from aiohttp import test_utils

    from shardbee.catalog.server import CatalogServer
    from shardbee.donations.common import fetch_catalog_torrent_bytes

    off_kp = KeyPair.generate()
    ind_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0
    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()

    m_ev, m_body, m_raw, m_refs = _make_model_release(
        off_kp, tmp_path / "m", repo="our/m1", created_at=1_790_000_100, trackers=_PUB_TRACKERS
    )
    elig_ev, elig_body, elig_raw, elig_refs = _make_ds(
        off_kp,
        tmp_path / "elig",
        repo="datasets/our/elig-big",
        license_str="Apache-2.0",
        inline=False,
        created_at=1_790_000_150,
    )
    cont_ev, cont_body, cont_raw, cont_refs = _make_ds(
        off_kp,
        tmp_path / "cont",
        repo="datasets/our/contested",
        license_str="CC-BY-NC-4.0",
        created_at=1_790_000_160,
    )
    hid_ev, hid_body, hid_raw, hid_refs = _make_ds(
        ind_kp,
        tmp_path / "hid",
        repo="datasets/ind/hidden",
        license_str="MIT",
        created_at=1_790_000_170,
    )
    ind_mit_ev, ind_mit_body, ind_mit_raw, ind_mit_refs = _make_ds(
        ind_kp,
        tmp_path / "ind_mit",
        repo="datasets/ind/mit-approved",
        license_str="MIT",
        inline=True,
        created_at=1_790_000_180,
    )
    assert "inline_b64" in ind_mit_body["torrent_file"]

    shas = {}
    for key, raw in (
        ("model", m_raw),
        ("elig", elig_raw),
        ("cont", cont_raw),
        ("hid", hid_raw),
        ("ind_mit", ind_mit_raw),
    ):
        sha = hashlib.sha256(raw).hexdigest()
        (blob_dir / f"{sha}.torrent").write_bytes(raw)
        shas[key] = sha

    rev_ev, _ = build_curator_review_event(
        cur_kp, [_approve_decision(ind_mit_ev, ind_mit_body)], created_at=1_790_000_400
    )

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                curators=(cur_kp.pubkey_hex,),
                torrent_blob_dir=str(blob_dir),
            ),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            srv.indexer.ingest_events(
                [
                    m_ev,
                    m_refs,
                    elig_ev,
                    elig_refs,
                    cont_ev,
                    cont_refs,
                    hid_ev,
                    hid_refs,
                    ind_mit_ev,
                    ind_mit_refs,
                ],
                now=int(now_ts),
            )
            srv.indexer.ingest_curator_events([rev_ev], now=int(now_ts))

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Eligible dataset release.torrent (GET & HEAD, with and without rev)
                for suffix in ("", f"?rev={elig_body['revision']}"):
                    url = f"/api/v1/datasets/{off_kp.npub}/our/elig-big/release.torrent{suffix}"
                    rg = await cli.get(url)
                    assert rg.status == 200
                    assert rg.headers["Content-Type"] == "application/x-bittorrent"
                    assert rg.headers["Cache-Control"] == "public, max-age=30"
                    assert await rg.read() == elig_raw
                    rh = await cli.head(url)
                    assert rh.status == 200
                    assert rh.headers["Cache-Control"] == "public, max-age=30"

                # Eligible dataset digest route: 200 + max-age=30 (NOT immutable!)
                rd = await cli.get(f"/api/v1/torrents/{shas['elig']}.torrent")
                assert rd.status == 200
                assert rd.headers["Cache-Control"] == "public, max-age=30"
                assert await rd.read() == elig_raw
                assert (await cli.head(f"/api/v1/torrents/{shas['elig']}.torrent")).status == 200

                # Contested, hidden, and approved independent MIT with inline metadata -> 404 everywhere
                for pk_obj, name, rev_h, key in (
                    (off_kp, "our/contested", cont_body["revision"], "cont"),
                    (ind_kp, "ind/hidden", hid_body["revision"], "hid"),
                    (ind_kp, "ind/mit-approved", ind_mit_body["revision"], "ind_mit"),
                ):
                    for suffix in ("", f"?rev={rev_h}"):
                        u = f"/api/v1/datasets/{pk_obj.npub}/{name}/release.torrent{suffix}"
                        r1 = await cli.get(u)
                        assert r1.status == 404, (key, suffix)
                        assert (await r1.json())["error"] == "torrent not available"
                        assert (await cli.head(u)).status == 404
                    r_dig = await cli.get(f"/api/v1/torrents/{shas[key]}.torrent")
                    assert r_dig.status == 404, key
                    assert (await r_dig.json())["error"] == "torrent not found"
                    assert (await cli.head(f"/api/v1/torrents/{shas[key]}.torrent")).status == 404

                # Approved independent MIT detail has magnet only, no torrent_url (S3)
                det_ind = await (
                    await cli.get(f"/api/v1/datasets/{ind_kp.npub}/ind/mit-approved")
                ).json()
                assert det_ind["magnet"].startswith("magnet:?")
                assert det_ind["torrent_url"] is None

                # Model download totals unchanged after dataset downloads
                st_before = await (await cli.get("/api/v1/stats")).json()
                assert st_before["downloads"]["torrent_files"] == 0

                # Control model digest route still immutable and increments torrent_files
                rm = await cli.get(f"/api/v1/torrents/{shas['model']}.torrent")
                assert rm.status == 200
                assert rm.headers["Cache-Control"] == "public, max-age=31536000, immutable"
                st_after = await (await cli.get("/api/v1/stats")).json()
                assert st_after["downloads"]["torrent_files"] == 1

                # S8: fetch_catalog_torrent_bytes uses dataset route for eligible non-inline dataset
                base_url = f"http://127.0.0.1:{cli.server.port}"
                fetched = await fetch_catalog_torrent_bytes(
                    base_url,
                    pubkey_hex=off_kp.pubkey_hex,
                    repo=elig_body["repo"],
                    revision=elig_body["revision"],
                    expected_sha256=shas["elig"],
                    allow_loopback=True,
                )
                assert fetched == elig_raw
                # Independent MIT dataset returns None via fetch_catalog_torrent_bytes
                fetched_ind = await fetch_catalog_torrent_bytes(
                    base_url,
                    pubkey_hex=ind_kp.pubkey_hex,
                    repo=ind_mit_body["repo"],
                    revision=ind_mit_body["revision"],
                    expected_sha256=shas["ind_mit"],
                    allow_loopback=True,
                )
                assert fetched_ind is None
                # Model path still works
                fetched_m = await fetch_catalog_torrent_bytes(
                    base_url,
                    pubkey_hex=off_kp.pubkey_hex,
                    repo=m_body["repo"],
                    revision=m_body["revision"],
                    expected_sha256=shas["model"],
                    allow_loopback=True,
                )
                assert fetched_m == m_raw
        finally:
            srv.close()

    asyncio.run(_run())


# --- Commit 3: SSR HTML, OG images, sitemap, llms.txt, JSON-LD, feeds unchanged, demo mode ---


def test_ssr_pages_notices_jsonld_og_sitemap_llms_feeds_and_demo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S3, S6, S7 + Commit 3: SSR titles/canonical/notices/JSON-LD, OG labels, sitemap, llms.txt, feeds unchanged, demo."""
    import asyncio
    import re

    from aiohttp import test_utils

    from shardbee.catalog import og
    from shardbee.catalog.server import CatalogServer

    off_kp = KeyPair.generate()
    crawler_kp = KeyPair.generate()
    ind_vc_kp = KeyPair.generate()
    cur_kp = KeyPair.generate()
    model_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0

    m_ev, _, _, m_refs = _make_model_release(
        model_kp,
        tmp_path / "m",
        repo="acme/m1",
        created_at=1_790_000_100,
        trackers=_PUB_TRACKERS,
    )
    # Eligible Parquet dataset with 1 skipped file & no_peers
    d_elig_ev, d_elig_body, _, d_elig_refs = _make_ds(
        crawler_kp,
        tmp_path / "elig",
        repo="datasets/acme/web-parquet",
        license_str="ODC-By-1.0",
        bridged=True,
        commit="a" * 40,
        files={
            "data/000.parquet": b"PAR1" + (b"0123456789abcdef" * 2000) + b"PAR1",
            "README.md": b"# Web Parquet\n",
        },
        size_category="1B<n<10B",
        skipped={"files": 1, "bytes": 512},
        created_at=1_790_000_200,
    )
    # Independent MIT dataset from a verified creator with a verified domain, 3 skipped files, Text format (no snippet!)
    d_ind_ev, d_ind_body, _, d_ind_refs = _make_ds(
        ind_vc_kp,
        tmp_path / "ind",
        repo="datasets/plain-text-ds",
        license_str="MIT",
        files={
            "data/corpus.txt": b"hello world\n" * 4000,
            "README.md": b"# Plain text\n",
        },
        size_category="10K<n<100K",
        skipped={"files": 3, "bytes": 2048},
        created_at=1_790_000_300,
    )
    # Unapproved hidden dataset (must stay absent everywhere!)
    d_hid_ev, d_hid_body, _, d_hid_refs = _make_ds(
        ind_vc_kp,
        tmp_path / "hid",
        repo="datasets/secret/unapproved",
        license_str="MIT",
        created_at=1_790_000_350,
    )
    rev_ev, _ = build_curator_review_event(
        cur_kp, [_approve_decision(d_ind_ev, d_ind_body)], created_at=1_790_000_400
    )

    ld_re = re.compile(r'<script type="application/ld\+json">(.*?)</script>', re.DOTALL)

    async def _run() -> None:
        # 1. Empty catalog -> "No datasets yet." + "Browse datasets →"
        srv_empty = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_empty.build_app())) as cli:
                h_empty = await (await cli.get("/")).text()
                assert '<a href="/datasets">Browse datasets →</a>' in h_empty
                assert "0 datasets" not in h_empty
                ds_empty = await (await cli.get("/datasets")).text()
                assert "<title>Datasets | ShardBee</title>" in ds_empty
                assert '<link rel="canonical" href="https://shardbee.com/datasets">' in ds_empty
                assert "No datasets yet." in ds_empty
                assert (
                    "Data for training and testing AI, shared over BitTorrent. Each release is signed by its publisher."
                    in ds_empty
                )
        finally:
            srv_empty.close()

        # 2. Live catalog comparing models-only vs models+datasets (feeds, sitemap, HTML, JSON-LD, OG, llms)
        srv_m = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        srv_b = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                public_url="https://shardbee.com",
                trusted_crawlers=frozenset({crawler_kp.pubkey_hex}),
                verified_creators=((ind_vc_kp.pubkey_hex, "VerifiedLab"),),
                featured_pubkeys=frozenset({ind_vc_kp.pubkey_hex}),
                curators=(cur_kp.pubkey_hex,),
            ),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            srv_m.indexer.ingest_events([m_ev, m_refs], now=int(now_ts))
            srv_b.indexer.set_publisher_domains({ind_vc_kp.pubkey_hex: "verifiedlab.example"})
            srv_b.indexer.ingest_events(
                [m_ev, m_refs, d_elig_ev, d_elig_refs, d_ind_ev, d_ind_refs, d_hid_ev, d_hid_refs],
                now=int(now_ts),
            )
            srv_b.indexer.ingest_curator_events([rev_ev], now=int(now_ts))
            # d_elig: fresh no_peers; d_ind: stale (must NOT show no-seeders notice!)
            srv_b.store.upsert_swarm_stats(
                btih=d_elig_body["torrents"][0]["btih"],
                seeders=0,
                leechers=0,
                completed=0,
                checked_at=now_ts - 60,
                trackers_ok=1,
                trackers_total=1,
                scrape_status="ok",
            )
            srv_b.store.upsert_swarm_stats(
                btih=d_ind_body["torrents"][0]["btih"],
                seeders=0,
                leechers=0,
                completed=0,
                checked_at=now_ts - 7200,
                trackers_ok=0,
                trackers_total=1,
                scrape_status="error",
            )

            async with (
                test_utils.TestClient(test_utils.TestServer(srv_m.build_app())) as cli_m,
                test_utils.TestClient(test_utils.TestServer(srv_b.build_app())) as cli_b,
            ):
                # Feeds stay models-only and byte-identical
                for feed_path in ("/feed.xml", "/feed.atom", "/feed.json"):
                    assert (
                        await (await cli_m.get(feed_path)).read()
                        == await (await cli_b.get(feed_path)).read()
                    ), feed_path

                # Nav has Datasets after Models
                home_html = await (await cli_b.get("/")).text()
                assert home_html.index('data-route="models"') < home_html.index(
                    'data-route="datasets"'
                )
                assert "2 datasets · " in home_html and 'href="/datasets"' in home_html

                # Eligible detail HTML + JSON-LD (includes .torrent, singular skipped notice, no_peers notice, python snippet)
                r_elig = await cli_b.get(f"/datasets/{crawler_kp.npub}/acme/web-parquet")
                assert r_elig.status == 200
                h_elig = await r_elig.text()
                assert "<title>acme/web-parquet dataset | ShardBee</title>" in h_elig
                assert (
                    f'<link rel="canonical" href="https://shardbee.com/datasets/{crawler_kp.npub}/acme/web-parquet">'
                    in h_elig
                )
                assert "Trusted crawler" in h_elig
                assert "Torrent checked" in h_elig
                assert "1B–10B (declared by publisher)" in h_elig
                assert "Open magnet link" in h_elig
                assert "Download .torrent" in h_elig
                assert "Download with ShardBee" in h_elig
                assert "Load in Python" in h_elig
                assert "After downloading, use the folder that the command prints." in h_elig
                assert (
                    "The trackers we checked reported no seeders. Your torrent app may have trouble downloading this dataset."
                    in h_elig
                )
                assert "says 1 file is not included (512 B)." in h_elig
                assert "Donate" not in h_elig
                assert "independent publisher" not in h_elig.lower()
                ld_elig = json.loads(ld_re.search(h_elig).group(1))  # type: ignore[union-attr]
                assert ld_elig["@type"] == "Dataset"
                assert ld_elig["name"] == "acme/web-parquet"
                assert ld_elig["creator"]["identifier"] == crawler_kp.npub
                assert (
                    ld_elig["distribution"]["encodingFormat"] == "application/x-bittorrent"
                    and "/api/v1/datasets/" in ld_elig["distribution"]["contentUrl"]
                )

                # Independent MIT detail HTML + JSON-LD (S3, S6, S7: magnet only, NO .torrent, NO Official, plural skipped, NO no_peers for stale, NO snippet for Text)
                r_ind = await cli_b.get(f"/datasets/{ind_vc_kp.npub}/plain-text-ds")
                assert r_ind.status == 200
                h_ind = await r_ind.text()
                assert "<title>plain-text-ds dataset | ShardBee</title>" in h_ind
                assert "Independent publisher" in h_ind
                assert "verifiedlab.example" in h_ind
                assert "Official" not in h_ind
                assert "VerifiedLab" not in h_ind
                assert "ShardBee doesn&#x27;t seed or fund this dataset." in h_ind
                assert "Open magnet link" in h_ind
                assert "Download .torrent" not in h_ind
                assert "release.torrent" not in h_ind
                assert "The trackers we checked reported no seeders" not in h_ind
                assert "Seeders: —" in h_ind
                assert "says 3 files are not included (2.0 KiB)." in h_ind
                assert "Load in Python" not in h_ind
                assert "Donate" not in h_ind
                ld_ind = json.loads(ld_re.search(h_ind).group(1))  # type: ignore[union-attr]
                assert ld_ind["@type"] == "Dataset"
                assert "distribution" not in ld_ind

                # Unapproved dataset 404 on HTML and OG; wrong-section SSR 404 both ways
                r_hid = await cli_b.get(f"/datasets/{ind_vc_kp.npub}/secret/unapproved")
                assert r_hid.status == 404
                assert "Dataset not found" in await r_hid.text()
                assert (await cli_b.get(f"/datasets/{model_kp.npub}/acme/m1")).status == 404
                assert (
                    await cli_b.get(f"/models/{crawler_kp.npub}/datasets/acme/web-parquet")
                ).status == 404
                assert (
                    await cli_b.get(
                        f"/og/datasets/{ind_vc_kp.npub}/{d_hid_body['revision']}/secret/unapproved.png"
                    )
                ).status == 404

                # SSR publisher page uses singular "1 dataset"
                pub_html = await (await cli_b.get(f"/publishers/{crawler_kp.npub}")).text()
                assert " · 1 dataset" in pub_html
                assert "1 datasets" not in pub_html

                # OG fields & image (S6: independent verified creator NEVER shows Official; check real PNG dims)
                import struct

                meta_ind = srv_b.indexer.get_dataset_og_meta(
                    ind_vc_kp.pubkey_hex, "plain-text-ds", rev=d_ind_body["revision"]
                )
                assert meta_ind is not None
                fields_ind = og.card_fields(
                    {**meta_ind, "verified_creator": "VerifiedLab", "featured": True}
                )
                assert fields_ind["badge"] == "Independent publisher"
                assert "official" not in fields_ind["badge"].lower()
                assert fields_ind["fmt"] == "Text"
                assert fields_ind["rows"] == "10K–100K"
                r_og = await cli_b.get(
                    f"/og/datasets/{crawler_kp.npub}/{d_elig_body['revision']}/acme/web-parquet.png"
                )
                assert r_og.status == 200
                assert r_og.headers["Content-Type"] == "image/png"
                og_png = await r_og.read()
                assert og_png.startswith(b"\x89PNG\r\n\x1a\n")
                w, h = struct.unpack(">II", og_png[16:24])
                if og.available():
                    assert r_og.headers["Cache-Control"] == "public, max-age=300"
                    assert (w, h) == (og.W, og.H)
                    assert og_png != og.fallback_bytes()
                else:
                    assert og_png == og.fallback_bytes()

                # Sitemap: includes /datasets and both visible datasets, omits unapproved
                sm = await (await cli_b.get("/sitemap.xml")).text()
                assert "<loc>https://shardbee.com/datasets</loc>" in sm
                assert f"/datasets/{crawler_kp.npub}/acme/web-parquet</loc>" in sm
                assert f"/datasets/{ind_vc_kp.npub}/plain-text-ds</loc>" in sm
                assert "secret/unapproved" not in sm

                # llms.txt: exact section 8.8
                llms = await (await cli_b.get("/llms.txt")).text()
                assert "## Datasets\n" in llms
                assert (
                    "Datasets are listed separately from models at /datasets and /api/v1/datasets."
                    in llms
                )
                assert "Row counts are ranges declared by the publisher." in llms
                assert (
                    "ShardBee does not seed or fund datasets from independent publishers." in llms
                )
        finally:
            srv_m.close()
            srv_b.close()

        # 3. Demo mode: >= 6 models, 2 datasets (1 eligible + 1 independent contested via curator approval)
        srv_demo = CatalogServer(
            CatalogConfig(mode="demo", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv_demo.build_app())) as cli:
                m_res = await (await cli.get("/api/v1/models")).json()
                assert m_res["total"] >= 6
                d_res = await (await cli.get("/api/v1/datasets")).json()
                assert d_res["total"] == 2
                by_n = {i["name"]: i for i in d_res["items"]}
                elig = by_n["open-data/web-code-sample"]
                ind = by_n["community/dialogue-archive"]
                assert elig["supported_by_shardbee"] is True and elig["license_open"] is True
                assert elig["publisher"]["label"] == "Trusted crawler"
                assert ind["supported_by_shardbee"] is False and ind["license_open"] is False
                assert ind["publisher"]["label"] == "Independent publisher"
                assert ind["publisher"]["independent"] is True
                # Eligible demo dataset has .torrent; independent contested has magnet only
                det_e = await (
                    await cli.get(f"/api/v1/datasets/{elig['npub']}/{elig['name']}")
                ).json()
                det_i = await (
                    await cli.get(f"/api/v1/datasets/{ind['npub']}/{ind['name']}")
                ).json()
                assert det_e["torrent_url"] is not None
                assert det_i["torrent_url"] is None and det_i["magnet"].startswith("magnet:?")
                assert (await cli.get("/datasets")).status == 200
                assert (await cli.get(f"/datasets/{elig['npub']}/{elig['name']}")).status == 200
                assert (await cli.get(f"/datasets/{ind['npub']}/{ind['name']}")).status == 200
        finally:
            srv_demo.close()

    asyncio.run(_run())


def test_sitemap_pages_past_100_datasets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sitemap pages list_datasets by 100 up to 500."""
    import asyncio

    from aiohttp import test_utils

    from shardbee.catalog.server import CatalogServer

    off_kp = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    ev, body, _, _ = _make_ds(
        off_kp, tmp_path / "base", repo="datasets/org/item-000", license_str="MIT"
    )

    async def _run() -> None:
        srv = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            srv.indexer.ingest_events([ev])
            # Clone 105 visible dataset rows in SQLite to exercise the 100-per-page loop
            with srv.store._lock, srv.store._conn:
                row = srv.store._conn.execute("SELECT * FROM manifests LIMIT 1").fetchone()
                cols = list(row.keys())
                ph = ",".join("?" for _ in cols)
                for i in range(1, 105):
                    vals = dict(row)
                    vals["repo"] = f"datasets/org/item-{i:03d}"
                    vals["event_id"] = f"{i:064x}"
                    srv.store._conn.execute(
                        f"INSERT INTO manifests({','.join(cols)}) VALUES({ph})",
                        tuple(vals[c] for c in cols),
                    )
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                sm = await (await cli.get("/sitemap.xml")).text()
                assert f"/datasets/{off_kp.npub}/org/item-000</loc>" in sm
                assert f"/datasets/{off_kp.npub}/org/item-104</loc>" in sm
        finally:
            srv.close()

    asyncio.run(_run())


# --- Commit 4: browser SPA rendering, canonical sync, exact copy, dataset bounties, no donate control ---


def test_spa_datasets_routes_copy_canonical_notices_bounties_and_publisher() -> None:
    """S3, S6, S7 + Commit 4: Node VM execution of catalog.js across /datasets, detail, home, publisher, and dataset bounty."""
    import shutil
    import subprocess

    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")

    js_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "shardbee"
        / "catalog"
        / "static"
        / "catalog.js"
    )
    probe = r"""
const fs = require("fs");
const assert = require("assert");
const vm = require("vm");

const code = fs.readFileSync(process.argv[1], "utf8");
function makeNode(tag) {
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    id: "",
    value: "",
    disabled: false,
    dataset: {},
    attrs: {},
    children: [],
    listeners: {},
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); node.className = [...this._set].join(" "); },
      remove(c) { this._set.delete(c); node.className = [...this._set].join(" "); },
      toggle(c, on) { if (on) this._set.add(c); else this._set.delete(c); node.className = [...this._set].join(" "); },
      contains(c) { return this._set.has(c); },
    },
    get firstChild() { return this.children[0] || null; },
    removeChild(ch) { const i = this.children.indexOf(ch); if (i >= 0) this.children.splice(i, 1); },
    appendChild(ch) { this.children.push(ch); return ch; },
    append(...chs) { for (const c of chs) if (c != null) this.children.push(typeof c === "string" ? { nodeType: 3, textContent: c } : c); },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === "class") this.className = String(v); if (k === "href") this.href = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    scrollIntoView() {},
    cloneNode() { return makeNode(tag); },
  };
  return node;
}
function collectText(n) {
  if (!n) return "";
  if (n.nodeType === 3) return n.textContent || "";
  let out = n.textContent || "";
  for (const ch of (n.children || [])) out += " " + collectText(ch);
  return out;
}
function findAll(n, pred, out = []) {
  if (!n || typeof n !== "object") return out;
  if (pred(n)) out.push(n);
  for (const ch of (n.children || [])) findAll(ch, pred, out);
  return out;
}

function runRoute(initialUrl, fetchFn) {
  const u = new URL(initialUrl, "https://shardbee.com");
  const loc = { origin: u.origin, pathname: u.pathname, search: u.search, hash: u.hash };
  const appEl = makeNode("div");
  appEl.dataset = { appName: "shardbee", mode: "live", route: "home" };
  const mainEl = makeNode("main");
  const canonEl = makeNode("link");
  canonEl.href = "https://shardbee.com/";
  canonEl.attrs.href = "https://shardbee.com/";
  const ogUrlEl = makeNode("meta");
  ogUrlEl.attrs.content = "https://shardbee.com/";
  const navLinks = ["home", "models", "datasets", "bounties", "publish", "interop"].map((r) => {
    const a = makeNode("a");
    a.className = "nav-link";
    a.dataset = { route: r, nav: "1" };
    a.setAttribute("href", r === "home" ? "/" : "/" + r);
    return a;
  });
  const sandbox = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map, Math, RegExp, Error, Promise,
    encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout, navigator: {},
    document: {
      title: "",
      body: makeNode("body"),
      createElement: makeNode,
      createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
      getElementById(id) {
        if (id === "catalog-app") return appEl;
        if (id === "catalog-main") return mainEl;
        return null;
      },
      querySelector(sel) {
        if (sel === 'link[rel="canonical"]') return canonEl;
        if (sel === 'meta[property="og:url"]') return ogUrlEl;
        return null;
      },
      querySelectorAll(sel) { return sel === ".nav-link" || sel === 'a[data-nav="1"]' ? navLinks : []; },
    },
    fetch: async (path) => {
      const res = await fetchFn(path);
      if (!res) return { ok: false, status: 404, json: async () => ({ error: "dataset not found" }) };
      return { ok: true, status: 200, json: async () => res };
    },
    window: {
      location: loc,
      ShardBeeDonate: { mountDonatePanel() { throw new Error("donate panel must never mount on datasets"); }, mountReclaimPanel() {}, PINNED_CHAINS: {} },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      history: {
        pushState(_s, _t, next) { const nu = new URL(next, loc.origin); loc.pathname = nu.pathname; loc.search = nu.search; loc.hash = nu.hash; },
        replaceState(_s, _t, next) { const nu = new URL(next, loc.origin); loc.pathname = nu.pathname; loc.search = nu.search; loc.hash = nu.hash; },
      },
      matchMedia: () => ({ matches: false }),
      scrollTo() {},
      addEventListener() {},
    },
  };
  vm.runInNewContext(code, sandbox);
  return new Promise((r) => setTimeout(() => r({ mainEl, doc: sandbox.document, canonEl, ogUrlEl, navLinks }), 40));
}

(async () => {
  const eligDs = {
    asset_type: "dataset", npub: "npub1crawler", name: "acme/corpus", repo: "datasets/acme/corpus",
    revision: "a".repeat(40), hf_repo: "acme/corpus", format: "parquet", rows_declared: "1B<n<10B",
    total_bytes: 10485760, file_count: 2, license: "ODC-By-1.0", license_open: true,
    supported_by_shardbee: true, seeders: 0, seeders_known: true, swarm_status: "no_peers",
    torrent_checked: true, publisher: { label: "Trusted crawler", independent: false, domain: null },
    updated_at: 1790000000, files: [{ path: "data/000.parquet", size: 10485000, role: "data" }, { path: "README.md", size: 760, role: "doc" }],
    files_not_included: { files: 1, bytes: 512 }, magnet: "magnet:?xt=urn:btih:abc",
    torrent_url: "/api/v1/datasets/npub1crawler/acme/corpus/release.torrent?rev=" + "a".repeat(40),
    pull_command: "shardbee pull npub1crawler/datasets/acme/corpus --revision " + "a".repeat(40),
    load_snippet: 'from datasets import load_dataset\n\nds = load_dataset("parquet", data_files="SNAPSHOT_FOLDER/**/*.parquet")',
    revisions: [{ revision: "a".repeat(40), created_at: 1790000000, torrent_checked: true, is_main: true }],
    refs: { main: "a".repeat(40) }, tags: {}, trackers: [], summary: "", mode: "live",
  };
  const indDs = {
    ...eligDs, npub: "npub1indie", name: "single-slug", repo: "datasets/single-slug",
    format: "text", rows_declared: null, license: "MIT", supported_by_shardbee: false,
    seeders: null, seeders_known: false, swarm_status: "stale", torrent_checked: false,
    publisher: { label: "Independent publisher", independent: true, domain: "indie.example" },
    files_not_included: { files: 3, bytes: 2048 }, torrent_url: null, load_snippet: null,
  };

  // 1. /datasets empty state + canonical + nav active
  const dsEmpty = await runRoute("/datasets", () => ({ items: [], total: 0, limit: 24, offset: 0, facets: { formats: [], licenses: [] } }));
  assert.strictEqual(dsEmpty.doc.title, "Datasets | ShardBee");
  assert.strictEqual(dsEmpty.canonEl.attrs.href, "https://shardbee.com/datasets");
  assert.strictEqual(dsEmpty.ogUrlEl.attrs.content, "https://shardbee.com/datasets");
  assert(dsEmpty.navLinks.find((n) => n.dataset.route === "datasets").classList.contains("active"));
  assert(collectText(dsEmpty.mainEl).includes("No datasets yet."));

  // 2. /datasets with filtered empty state -> "No datasets match your search."
  const dsNoRes = await runRoute("/datasets?q=nothing", () => ({ items: [], total: 0, limit: 24, offset: 0, facets: { formats: [], licenses: [] } }));
  assert(collectText(dsNoRes.mainEl).includes("No datasets match your search."));

  // 3. Eligible detail page (S7: no Donate button; exact notices & buttons & canonical)
  const detElig = await runRoute("/datasets/npub1crawler/acme/corpus", () => eligDs);
  assert.strictEqual(detElig.doc.title, "acme/corpus dataset | ShardBee");
  assert.strictEqual(detElig.canonEl.attrs.href, "https://shardbee.com/datasets/npub1crawler/acme/corpus");
  assert.strictEqual(detElig.ogUrlEl.attrs.content, "https://shardbee.com/datasets/npub1crawler/acme/corpus");
  const eligTxt = collectText(detElig.mainEl);
  assert(eligTxt.includes("1B–10B (declared by publisher)"));
  assert(eligTxt.includes("Trusted crawler"));
  assert(eligTxt.includes("Torrent checked"));
  assert(eligTxt.includes("Open magnet link"));
  assert(eligTxt.includes("Download .torrent"));
  assert(eligTxt.includes("Download with ShardBee"));
  assert(eligTxt.includes("Load in Python"));
  assert(eligTxt.includes("After downloading, use the folder that the command prints."));
  assert(eligTxt.includes("Files (2)"));
  assert(eligTxt.includes("Revisions"));
  assert(eligTxt.includes("The trackers we checked reported no seeders. Your torrent app may have trouble downloading this dataset."));
  assert(eligTxt.includes("The publisher's signed release says 1 file is not included (512 B)."));
  assert(!eligTxt.includes("Donate"));

  // 4. Independent MIT single-slug detail (S3, S6, S7: magnet only, no .torrent, no Official, no no_peers for stale, no snippet for text)
  const detInd = await runRoute("/datasets/npub1indie/single-slug", () => indDs);
  const indTxt = collectText(detInd.mainEl);
  assert(indTxt.includes("Independent publisher"));
  assert(indTxt.includes("indie.example"));
  assert(!indTxt.includes("Official"));
  assert(indTxt.includes("Published by an independent publisher. ShardBee doesn't seed or fund this dataset."));
  assert(indTxt.includes("The publisher's signed release says 3 files are not included (2.0 KiB)."));
  assert(indTxt.includes("Open magnet link"));
  assert(!indTxt.includes("Download .torrent"));
  assert(!indTxt.includes("The trackers we checked reported no seeders"));
  assert(!indTxt.includes("Load in Python"));
  assert(!indTxt.includes("Donate"));

  // 5. Homepage datasets line: 0, 1, N
  for (const [n, expected] of [[0, "Browse datasets →"], [1, "1 dataset · Browse datasets →"], [4, "4 datasets · Browse datasets →"]]) {
    const h = await runRoute("/", (p) => {
      if (p === "/api/v1/stats") return { models: 1, manifests: 1, datasets: n, bounties: 0, open_bounties: 0 };
      return { items: [], total: 0, server_time: 1790000000 };
    });
    const txt = collectText(h.mainEl).replace(/\s+/g, " ");
    assert(txt.includes(expected), "missing home line for n=" + n + ": " + expected);
    if (n === 0) assert(!txt.includes("0 datasets"));
  }

  // 6. Dataset bounty page: honest plain line, bounty facts visible, ?rev= link, NO enroll/serve/adopt-cache walkthrough;
  // also verify datasets/datasets/corpus strips reserved prefix only once, and mixed tables use "Release" & "Pick a release to seed."
  const dsBounty = {
    bounty_id: "b".repeat(32), asset_type: "dataset", status: "active", repo: "datasets/datasets/corpus",
    model_npub: "npub1crawler", model_repo: "datasets/datasets/corpus", model_total_bytes: 10485760,
    model_file_count: 2, model_license: "ODC-By-1.0", revision: "a".repeat(40), btmh: "c".repeat(64),
    manifest_digest: "d".repeat(64), sponsor_npub: "npub1sponsor", chain_asset: "base/usdc",
    amount_per_epoch: "1.00", budget: "10.00", epoch_length_s: 3600, challenge_deadline_s: 5,
    start_at: 1790000000, end_at: 1790036000, max_slots: 2, slots_filled: 0, slots_remaining: 2,
    coverage_incomplete: false, settlement_mode: "evm_escrow_v1",
    escrow: { chain_name: "Base", chain_short_name: "Base", chain_id: 8453, contract: "0x" + "1".repeat(40), token: "0x" + "2".repeat(40), bounty_id_bytes32: "0x" + "3".repeat(64), quorum: "2 of 3 verifiers", claim_deadline: 1790400000 },
    slots: [], recent_attestations: [], settlements: [],
    attestations_summary: { total: 0, passed: 0, failed: 0 },
    settlements_summary: { count: 0, total_amount: "0.00", chain_asset: "base/usdc", verification_label: "" },
    enrol_command: null,
    serve_command: null,
    claim_command: "shardbee bounty claim " + "b".repeat(32) + " --rpc-url <rpc>",
    pull_command: "shardbee pull npub1crawler/datasets/datasets/corpus --revision " + "a".repeat(40),
  };
  const bPage = await runRoute("/bounties/" + "b".repeat(32), () => dsBounty);
  const bTxt = collectText(bPage.mainEl);
  assert(bTxt.includes("View dataset"));
  assert(bTxt.includes("Earning on datasets from your own computer isn't available yet. You can still download this dataset with the command above."));
  assert(bTxt.includes("shardbee pull npub1crawler/datasets/datasets/corpus --revision " + "a".repeat(40)));
  assert(bTxt.includes("TOTAL BOUNTY POOL") && bTxt.includes("OPEN SLOTS") && bTxt.includes("Claim Deadline"));
  assert(!bTxt.includes("Download the dataset with ShardBee, then keep it seeding."));
  assert(!bTxt.includes("How to earn this bounty"));
  assert(!bTxt.includes("bounty enroll"));
  assert(!bTxt.includes("bounty serve"));
  assert(!bTxt.includes("bounty claim"));
  assert(!bTxt.includes("adopt-cache"));
  assert(!bTxt.includes("--hf-cache"));
  assert(!bTxt.includes("HF_ENDPOINT"));
  const expectedDsHref = "/datasets/npub1crawler/datasets/corpus?rev=" + "a".repeat(40);
  const dsLinks = findAll(bPage.mainEl, (n) => n.tagName === "A" && n.attrs.href === expectedDsHref);
  assert(dsLinks.length >= 2, "expected single-stripped dataset links with ?rev= on dataset bounty page");

  // 6b. Detail route for datasets/datasets/corpus preserves org "datasets" in API path
  let seenApiPath = null;
  await runRoute("/datasets/npub1crawler/datasets/corpus", (p) => {
    seenApiPath = p;
    return { ...eligDs, name: "datasets/corpus", repo: "datasets/datasets/corpus" };
  });
  assert.strictEqual(seenApiPath, "/api/v1/datasets/npub1crawler/datasets/corpus");

  // 6c. Mixed bounty tables use "Release" heading, tab counts use mixed all_* stats (matching 1 model + 1 dataset),
  // homepage mounts on all_bounties even when model bounties == 0, and claimable dataset bounty rows show "Inspect →"
  const modelBounty = {
    ...dsBounty, bounty_id: "m".repeat(32), asset_type: "model", repo: "acme/model-1",
    model_repo: "acme/model-1",
    enrol_command: "shardbee bounty enroll " + "m".repeat(32) + " --endpoint <ip:6881> --payout-address <addr> --rpc-url <rpc>",
    serve_command: "shardbee bounty serve " + "m".repeat(32) + " --watch",
  };
  const mixedStats = {
    models: 1, manifests: 1, datasets: 1,
    bounties: 1, open_bounties: 1, full_bounties: 0, settled_bounties: 0,
    all_bounties: 2, all_open_bounties: 2, all_full_bounties: 0, all_settled_bounties: 0,
  };
  const tabLabels = (root) => findAll(root, (n) => n.className === "seg-tab").map((n) => collectText(n).replace(/\s+/g, " ").trim());
  const homeWithB = await runRoute("/", (p) => {
    if (p === "/api/v1/stats") return mixedStats;
    if (p.startsWith("/api/v1/bounties")) return { items: [dsBounty, modelBounty], total: 2 };
    return { items: [], total: 0, server_time: 1790000000 };
  });
  const homeBTxt = collectText(homeWithB.mainEl);
  assert(homeBTxt.includes("Pick a release to seed."));
  assert(!homeBTxt.includes("Pick a model to seed."));
  const homeThs = findAll(homeWithB.mainEl, (n) => n.tagName === "TH").map((n) => n.textContent);
  assert(homeThs.includes("Release") && !homeThs.includes("Model"));
  assert(homeBTxt.includes("Dataset") && homeBTxt.includes("Inspect →"));
  assert.deepStrictEqual(tabLabels(homeWithB.mainEl), ["All 2", "Open 2", "Full 0", "Paid out 0"]);

  const homeDsOnlyB = await runRoute("/", (p) => {
    if (p === "/api/v1/stats") return { models: 1, manifests: 1, datasets: 1, bounties: 0, open_bounties: 0, all_bounties: 1, all_open_bounties: 1, all_full_bounties: 0, all_settled_bounties: 0 };
    if (p.startsWith("/api/v1/bounties")) return { items: [dsBounty], total: 1 };
    return { items: [], total: 0, server_time: 1790000000 };
  });
  assert.deepStrictEqual(tabLabels(homeDsOnlyB.mainEl), ["All 1", "Open 1", "Full 0", "Paid out 0"]);

  const claimableDsBounty = { ...dsBounty, status: "claimable" };
  const bListPage = await runRoute("/bounties", (p) => {
    if (p === "/api/v1/stats") return { ...mixedStats, all_open_bounties: 1 };
    return { items: [claimableDsBounty, modelBounty], total: 2, totals_by_asset: {} };
  });
  const bListThs = findAll(bListPage.mainEl, (n) => n.tagName === "TH").map((n) => n.textContent);
  assert(bListThs.includes("Release") && !bListThs.includes("Model"));
  assert.deepStrictEqual(tabLabels(bListPage.mainEl), ["All 2", "Open 1", "Full 0", "Paid out 0"]);
  const bListTxt = collectText(bListPage.mainEl);
  assert(bListTxt.includes("Inspect →") && !bListTxt.includes("Claim →"));

  // 6d. /interop "Earn bounties" filters out dataset bounties: dataset-only -> <bounty_id>; mixed -> model bounty
  const clickEarn = (root) => {
    const btn = findAll(root, (n) => n.tagName === "BUTTON" && collectText(n).includes("Earn bounties"))[0];
    assert(btn, "missing Earn bounties tab on /interop");
    btn.listeners.click[0]();
  };
  const interopDsOnly = await runRoute("/interop", (p) => (p.startsWith("/api/v1/bounties") ? { items: [dsBounty], total: 1 } : { items: [], total: 0 }));
  clickEarn(interopDsOnly.mainEl);
  const iDsTxt = collectText(interopDsOnly.mainEl);
  assert(iDsTxt.includes("<bounty_id>") && !iDsTxt.includes("b".repeat(14)));

  const interopMixed = await runRoute("/interop", (p) => (p.startsWith("/api/v1/bounties") ? { items: [dsBounty, modelBounty], total: 2 } : { items: [], total: 0 }));
  clickEarn(interopMixed.mainEl);
  const iMixTxt = collectText(interopMixed.mainEl);
  assert(iMixTxt.includes("m".repeat(14)) && !iMixTxt.includes("b".repeat(14)));

  // 7. Publisher with ONLY datasets shows empty Models area + Published Datasets + Release heading on bounties
  const pubPage = await runRoute("/publishers/npub1indie", () => ({
    npub: "npub1indie", identity: { status: "independent", label: "Independent publisher", note: "note" },
    model_count: 0, verified_model_count: 0, dataset_count: 1, bounty_count: 1, active_bounty_count: 1,
    models: [], datasets: [indDs], bounties: [dsBounty], server_time: 1790000000,
  }));
  const pTxt = collectText(pubPage.mainEl);
  assert(pTxt.includes("No models published by this key."));
  assert(pTxt.includes("Published Datasets"));
  assert(pTxt.includes("single-slug"));
  const pubThs = findAll(pubPage.mainEl, (n) => n.tagName === "TH").map((n) => n.textContent);
  assert(pubThs.includes("Release") && !pubThs.includes("Model"));

  console.log("SPA_DATASETS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "SPA_DATASETS_OK" in proc.stdout


def test_eligible_dataset_bounty_leaves_model_stats_unchanged_and_ssr_bounty_honest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression for review items 1, 2, 6, 8: model stats stay identical with eligible dataset+bounty; SSR bounty honest + ?rev= + single prefix strip."""
    import asyncio

    from aiohttp import test_utils

    from shardbee.catalog.server import CatalogServer

    off_kp = KeyPair.generate()
    model_kp = KeyPair.generate()
    sp_m = KeyPair.generate()
    sp_ds = KeyPair.generate()
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    now_ts = 1_790_002_000.0

    m_ev, m_body, _, m_refs = _make_model_release(
        model_kp, tmp_path / "m", repo="acme/model-1", created_at=1_790_000_100
    )
    m_off = _make_escrow_offer(sp_m, m_body, m_ev, salt_seed="model-bounty-1")
    d_ev, d_body, _, d_refs = _make_ds(
        off_kp,
        tmp_path / "d",
        repo="datasets/datasets/corpus",
        license_str="ODC-By-1.0",
        created_at=1_790_000_200,
    )
    d_off = _make_escrow_offer(sp_ds, d_body, d_ev, salt_seed="dataset-bounty-1")
    ds_bid = json.loads(d_off.content)["bounty_id"]

    async def _run() -> None:
        srv_base = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        srv_ds = CatalogServer(
            CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            srv_base.indexer.ingest_events([m_ev, m_refs, m_off], now=int(now_ts))
            srv_ds.indexer.ingest_events(
                [m_ev, m_refs, m_off, d_ev, d_refs, d_off], now=int(now_ts)
            )
            s_base = srv_base.indexer.get_stats()
            s_ds = srv_ds.indexer.get_stats()
            assert s_base["datasets"] == 0 and s_ds["datasets"] == 1
            assert s_base["bounties"] == 1 and s_ds["bounties"] == 1
            assert s_base["open_bounties"] == 1 and s_ds["open_bounties"] == 1
            assert s_base["all_bounties"] == 1 and s_ds["all_bounties"] == 2
            assert s_base["all_open_bounties"] == 1 and s_ds["all_open_bounties"] == 2
            assert s_base["all_full_bounties"] == 0 and s_ds["all_full_bounties"] == 0
            assert s_base["all_settled_bounties"] == 0 and s_ds["all_settled_bounties"] == 0
            additive_keys = {
                "datasets",
                "all_bounties",
                "all_open_bounties",
                "all_full_bounties",
                "all_settled_bounties",
            }
            assert {k: v for k, v in s_base.items() if k not in additive_keys} == {
                k: v for k, v in s_ds.items() if k not in additive_keys
            }
            assert srv_base.indexer.get_health()["counts"] == srv_ds.indexer.get_health()["counts"]

            # Dataset-only bounty catalog: model bounties == 0, all_bounties == 1, SSR home (cold & warm) shows bounty
            srv_ds_only = CatalogServer(
                CatalogConfig(mode="live", db_path=":memory:", public_url="https://shardbee.com"),
                clock=lambda: now_ts,
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                srv_ds_only.indexer.ingest_events(
                    [m_ev, m_refs, d_ev, d_refs, d_off], now=int(now_ts)
                )
                st_only = srv_ds_only.indexer.get_stats()
                assert st_only["bounties"] == 0 and st_only["all_bounties"] == 1
                assert st_only["open_bounties"] == 0 and st_only["all_open_bounties"] == 1
                async with test_utils.TestClient(
                    test_utils.TestServer(srv_ds_only.build_app())
                ) as cli_only:
                    assert f"/bounties/{ds_bid}" in await (await cli_only.get("/")).text()
                    srv_ds_only.indexer.warm_home_caches()
                    assert f"/bounties/{ds_bid}" in await (await cli_only.get("/")).text()
            finally:
                srv_ds_only.close()

            async with test_utils.TestClient(test_utils.TestServer(srv_ds.build_app())) as cli:
                # Eligible dataset bounty still appears in /api/v1/bounties and /api/v1/bounties/{id}
                b_list = await (await cli.get("/api/v1/bounties")).json()
                assert b_list["total"] == 2
                assert any(
                    b["bounty_id"] == ds_bid and b["asset_type"] == "dataset"
                    for b in b_list["items"]
                )

                # SSR dataset bounty page: bounty facts + ?rev= + single-stripped link + exact honest line, no enroll/serve/claim
                r_b = await cli.get(f"/bounties/{ds_bid}")
                assert r_b.status == 200
                b_html = await r_b.text()
                expected_href = f"/datasets/{off_kp.npub}/datasets/corpus?rev={d_body['revision']}"
                assert f'<a href="{expected_href}">View dataset</a>' in b_html
                assert (
                    "Earning on datasets from your own computer isn't available yet. "
                    "You can still download this dataset with the command above." in b_html
                )
                assert f"shardbee pull {off_kp.npub}/datasets/datasets/corpus" in b_html
                assert "Claim deadline:" in b_html
                assert "Slots:" in b_html
                assert "Pool:" in b_html
                assert "bounty enroll" not in b_html
                assert "bounty serve" not in b_html
                assert "bounty claim" not in b_html
                assert "Download the dataset with ShardBee, then keep it seeding." not in b_html

                # SSR dataset list & detail preserve single-stripped org "datasets"
                ds_list_html = await (await cli.get("/datasets")).text()
                assert (
                    f'<a href="/datasets/{off_kp.npub}/datasets/corpus">datasets/corpus</a>'
                    in ds_list_html
                )
                assert (await cli.get(f"/datasets/{off_kp.npub}/datasets/corpus")).status == 200
        finally:
            srv_base.close()
            srv_ds.close()

    asyncio.run(_run())


def test_bounty_snapshot_reuses_dataset_only_btmhs_across_unmatched_offers(tmp_path: Path) -> None:
    ds_kp, sponsor_kp, now_ts = KeyPair.generate(), KeyPair.generate(), 1_790_002_000.0
    ds_ev, ds_body, _, _ = _make_ds(ds_kp, tmp_path / "ds", inline=False)
    t0 = ds_body["torrents"][0]
    offers = [
        _make_escrow_offer(
            sponsor_kp,
            {
                **ds_body,
                "repo": f"nobody/unmatched-{i}",
                "revision": f"{i + 1:040x}",
                "torrents": [{**t0, "btmh": f"{i + 100:064x}"}],
            },
            ds_ev,
            salt_seed=f"unmatched-{i}",
        )
        for i in range(4)
    ]
    with Store(tmp_path / "snap.sqlite3") as st:
        cat = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: now_ts)
        assert cat.ingest_events(offers, now=int(now_ts)).accepted == 4
        calls, orig = 0, st.dataset_only_btmhs

        def _counted() -> frozenset[str]:
            nonlocal calls
            calls += 1
            return orig()

        st.dataset_only_btmhs = _counted  # type: ignore[method-assign]
        cat._bounty_cache = None
        assert len(cat._get_bounty_snapshot().items) == 4
        assert calls <= 1
        calls = 0
        cat._bounty_cache = None
        assert len(cat._bounty_proj_cache) == 4
        assert len(cat._get_bounty_snapshot().items) == 4
        assert calls <= 1


def test_bounty_snapshot_omits_offer_pointing_at_hidden_dataset(tmp_path: Path) -> None:
    ds_kp, sponsor_kp, now_ts = KeyPair.generate(), KeyPair.generate(), 1_790_002_000.0
    ds_ev, ds_body, _, _ = _make_ds(ds_kp, tmp_path / "hid", repo="datasets/ind/hidden-ds")
    t0 = ds_body["torrents"][0]
    hid_offer = _make_escrow_offer(
        sponsor_kp,
        {**ds_body, "repo": "nobody/spoofed-model", "revision": "f" * 40, "torrents": [t0]},
        ds_ev,
        salt_seed="hid-ds-btmh",
    )
    hid_bid = json.loads(hid_offer.content)["bounty_id"]
    other_offers = [
        _make_escrow_offer(
            sponsor_kp,
            {
                **ds_body,
                "repo": f"nobody/other-{i}",
                "revision": f"{i + 1:040x}",
                "torrents": [{**t0, "btmh": f"{i + 200:064x}"}],
            },
            ds_ev,
            salt_seed=f"other-{i}",
        )
        for i in range(2)
    ]
    with Store(tmp_path / "hid_bounty.sqlite3") as st:
        cat = CatalogIndexer(st, CatalogConfig(mode="live"), clock=lambda: now_ts)
        assert cat.ingest_events([ds_ev, hid_offer, *other_offers], now=int(now_ts)).accepted == 4
        assert hid_bid not in cat._get_bounty_snapshot().by_id
        cat._dataset_offer_event_ids = frozenset()
        calls, orig = 0, st.dataset_only_btmhs

        def _counted() -> frozenset[str]:
            nonlocal calls
            calls += 1
            return orig()

        st.dataset_only_btmhs = _counted  # type: ignore[method-assign]
        cat._bounty_cache = None
        snap = cat._get_bounty_snapshot()
        assert hid_bid not in snap.by_id
        assert len(snap.items) == 2
        assert calls == 1
        assert cat.get_bounty_detail(hid_bid) is None


def test_get_manifests_by_torrent_sha_filters_hidden_and_omits_manifest_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    off_kp, now_ts = KeyPair.generate(), 1_790_002_000.0
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({off_kp.pubkey_hex}))
    blob_dir = tmp_path / "blobs"
    blob_dir.mkdir()
    d_elig, b_elig, r_elig, _ = _make_ds(
        off_kp,
        tmp_path / "elig",
        repo="datasets/our/shared-sha",
        license_str="CC0-1.0",
        inline=False,
    )
    sha_elig = hashlib.sha256(r_elig).hexdigest()
    (blob_dir / f"{sha_elig}.torrent").write_bytes(r_elig)
    hidden_evs = [
        build_manifest_event(KeyPair.generate(), b_elig, created_at=1_790_000_200)
        for _ in range(25)
    ]
    with Store(tmp_path / "shared_sha.sqlite3") as st:
        cat = CatalogIndexer(
            st, CatalogConfig(mode="live", torrent_blob_dir=str(blob_dir)), clock=lambda: now_ts
        )
        assert cat.ingest_events(hidden_evs, now=int(now_ts)).accepted == 25
        assert cat.ingest_events([d_elig], now=int(now_ts)).accepted == 1
        assert cat.get_torrent_blob_by_sha(sha_elig) == r_elig
        rows = st.get_manifests_by_torrent_sha(sha_elig)
        assert len(rows) == 1
        assert rows[0]["pubkey"] == off_kp.pubkey_hex
        assert rows[0]["repo"] == "datasets/our/shared-sha"
        assert "manifest_json" not in rows[0]
        assert st.get_manifests_by_torrent_sha(sha_elig.upper()) == rows


def test_torrent_sha_queries_use_index_plan(tmp_path: Path) -> None:
    sha = "ab" * 32
    with Store(tmp_path / "plan.sqlite3") as st:
        captured: list[str] = []
        st._conn.set_trace_callback(captured.append)
        try:
            st.get_torrent_sha_asset_types(sha)
            st.get_manifests_by_torrent_sha(sha)
        finally:
            st._conn.set_trace_callback(None)
        assert len(captured) == 2
        for sql in captured:
            plan = " | ".join(
                str(r[3]) for r in st._conn.execute("EXPLAIN QUERY PLAN " + sql).fetchall()
            )
            assert "SEARCH" in plan
            assert "idx_manifests_torrent_sha" in plan
            assert "SCAN" not in plan
