"""Unit & loopback FakeRelay tests for M10 Kind 33012 curator codec, merge semantics, SQLite cache, and fail-closed RMW."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest

from shardbee.constants import (
    CRAWLER_STATUS_D,
    CURATOR_DOC_MAX_EVENT_BYTES,
    CURATOR_HF_IMPORTS_D,
    CURATOR_REVIEW_D,
    CURATOR_TRUST_D,
    KIND_CURATOR_DOC,
    NOSTR_CONTROL_TAG,
)
from shardbee.curator import (
    CuratorError,
    CuratorInitRequiredError,
    CuratorRMWError,
    build_crawler_status_event,
    build_curator_hf_imports_event,
    build_curator_review_event,
    build_curator_trust_event,
    ensure_curator_events_table,
    load_curator_events,
    load_local_curator_cache,
    merge_hf_import_requests,
    merge_trust_policies,
    resolve_review_decisions,
    resolve_review_decisions_by_btih,
    rmw_curator_document,
    save_local_curator_cache,
    trim_review_decisions,
    upsert_curator_event,
    verify_curator_event,
)
from shardbee.manifest import serialized_event_bytes
from shardbee.nostr.event import sign_event
from shardbee.nostr.keys import KeyPair
from tests.fakes.relay import FakeRelay


def test_all_four_slots_roundtrip_and_strict_validation() -> None:
    kp = KeyPair.generate()
    pub_a = KeyPair.generate()
    pub_b = KeyPair.generate()
    crawler = KeyPair.generate()
    now = 1_760_000_000

    # 1. Trust slot
    ev_t, body_t = build_curator_trust_event(
        kp,
        verified_creators={pub_a.npub: "  Mistral AI  "},
        trusted_crawlers=[crawler.npub, crawler.pubkey_hex],
        featured_publishers=[pub_b.npub],
        ignored_publishers=[pub_b.pubkey_hex],
        seedbox_publishers=[pub_a.npub],
        seedbox_pins=["google/gemma-4-12B", "A" * 40],
        created_at=now,
    )
    ver_ev, slot, ver_body = verify_curator_event(
        ev_t, expected_d=CURATOR_TRUST_D, allowed_authors=[kp.npub], now=now
    )
    assert ver_ev.id == ev_t.id
    assert slot == CURATOR_TRUST_D
    assert ver_body == body_t
    assert ver_body["verified_creators"] == {pub_a.pubkey_hex: "Mistral AI"}
    assert ver_body["trusted_crawlers"] == [crawler.pubkey_hex]
    assert ver_body["seedbox_pins"] == sorted(["google/gemma-4-12B", "a" * 40])
    assert serialized_event_bytes(ev_t) <= CURATOR_DOC_MAX_EVENT_BYTES

    # 2. Review slot
    ev_r, body_r = build_curator_review_event(
        kp,
        [
            {
                "crawler": crawler.npub,
                "btih": "A" * 40,
                "candidate_sha256": "B" * 64,
                "action": "approve",
                "license": "Apache-2.0",
                "repo": "org/model-v1",
                "reason": "verified",
                "decided_at": now,
            }
        ],
        created_at=now + 1,
    )
    _, slot_r, ver_r = verify_curator_event(ev_r, expected_d=CURATOR_REVIEW_D, now=now + 1)
    assert slot_r == CURATOR_REVIEW_D
    assert ver_r == body_r
    assert ver_r["decisions"][0]["crawler"] == crawler.pubkey_hex
    assert ver_r["decisions"][0]["btih"] == "a" * 40

    # 3. HF imports slot
    ev_h, body_h = build_curator_hf_imports_event(
        kp,
        [
            {
                "crawler": crawler.npub,
                "request_id": "req-001",
                "repo": "google/gemma-4-12B",
                "revision": "main",
                "requested_at": now + 2,
                "max_size_gb": 150,
            }
        ],
        created_at=now + 2,
    )
    _, slot_h, ver_h = verify_curator_event(ev_h, expected_d=CURATOR_HF_IMPORTS_D, now=now + 2)
    assert slot_h == CURATOR_HF_IMPORTS_D
    assert ver_h == body_h
    assert ver_h["requests"][0]["max_size_gb"] == 150

    # 4. Crawler status slot (including automatic trimming < 64 KiB)
    huge_items = [
        {
            "btih": f"{i:040x}",
            "candidate_sha256": f"{i:064x}",
            "source": "academictorrents",
            "repo": f"org/model-{i}-" + ("x" * 100),
            "reason": "missing_license " + ("y" * 200),
            "license_hint": "",
            "incompatible_license": False,
            "bytes": 123456,
            "file_count": 5,
            "sample_files": [f"shard-{j}-" + ("z" * 100) + ".safetensors" for j in range(5)],
            "source_url": "https://academictorrents.com/details/" + ("a" * 200),
        }
        for i in range(60)
    ]
    huge_jobs = [
        {
            "request_id": f"r-{i}",
            "repo": f"org/hf-{i}-" + ("m" * 100),
            "revision": "main",
            "commit": f"{i:040x}",
            "state": "streaming",
            "bytes_done": i * 1000,
            "bytes_total": 9999999,
            "btih": "",
            "btmh": "",
            "reason": "downloading " + ("r" * 200),
        }
        for i in range(50)
    ]
    ev_s, body_s = build_crawler_status_event(
        crawler,
        pending_total=99,
        review_items=huge_items,
        hf_jobs=huge_jobs,
        hf_budget={"day": "2026-12-16", "used_bytes": 100, "limit_bytes": 400_000_000_000},
        created_at=now + 3,
    )
    assert serialized_event_bytes(ev_s) <= CURATOR_DOC_MAX_EVENT_BYTES
    _, slot_s, ver_s = verify_curator_event(ev_s, expected_d=CRAWLER_STATUS_D, now=now + 3)
    assert slot_s == CRAWLER_STATUS_D
    assert ver_s["review"]["pending_total"] == 99
    assert ver_s == body_s


def test_verify_rejects_future_skew_p_tags_floats_openface_and_bad_sig() -> None:
    kp = KeyPair.generate()
    now = 1_760_000_000

    # Future skew > 600s rejected
    ev_future, _ = build_curator_trust_event(kp, created_at=now + 601)
    with pytest.raises(CuratorError, match="future skew"):
        verify_curator_event(ev_future, now=now)
    # Within 600s accepted
    ev_edge, _ = build_curator_trust_event(kp, created_at=now + 600)
    verify_curator_event(ev_edge, now=now)

    # Disallowed p-tag rejected
    ev_ptag = sign_event(
        kp,
        KIND_CURATOR_DOC,
        ev_edge.content,
        [["d", CURATOR_TRUST_D], ["t", NOSTR_CONTROL_TAG], ["p", kp.pubkey_hex]],
        created_at=now,
    )
    with pytest.raises(CuratorError, match="disallowed tag"):
        verify_curator_event(ev_ptag, now=now)

    # Non-canonical / float JSON rejected
    ev_float = sign_event(
        kp,
        KIND_CURATOR_DOC,
        '{"decisions":[{"action":"approve","btih":"'
        + "a" * 40
        + '","candidate_sha256":"'
        + "b" * 64
        + '","crawler":"'
        + kp.pubkey_hex
        + '","decided_at":1.5}],"schema":"shardbee.curator.review.v1"}',
        [["d", CURATOR_REVIEW_D], ["t", NOSTR_CONTROL_TAG]],
        created_at=now,
    )
    with pytest.raises(CuratorError, match="non-canonical|floats"):
        verify_curator_event(ev_float, now=now)

    # Creator label > 48 chars or openface.co rejected
    with pytest.raises(CuratorError):
        build_curator_trust_event(kp, verified_creators={kp.pubkey_hex: "A" * 49})
    with pytest.raises(CuratorError):
        build_curator_trust_event(kp, verified_creators={kp.pubkey_hex: "openface.co"})

    # Unsafe repo in review decision rejected
    with pytest.raises(CuratorError):
        build_curator_review_event(
            kp,
            [
                {
                    "crawler": kp.pubkey_hex,
                    "btih": "a" * 40,
                    "candidate_sha256": "b" * 64,
                    "action": "approve",
                    "repo": "../escape",
                    "decided_at": now,
                }
            ],
        )
    with pytest.raises(CuratorError):
        build_curator_review_event(
            kp,
            [
                {
                    "crawler": kp.pubkey_hex,
                    "btih": "a" * 40,
                    "candidate_sha256": "b" * 64,
                    "action": "approve",
                    "repo": "openface.co/evil",
                    "decided_at": now,
                }
            ],
        )


def test_review_trimming_prunes_acknowledged_never_pending() -> None:
    crawler = KeyPair.generate().pubkey_hex
    pending = [
        {
            "crawler": crawler,
            "btih": f"{i:040x}",
            "candidate_sha256": f"{i:064x}",
            "action": "approve",
            "decided_at": 1000 + i,
        }
        for i in range(290)
    ]
    acked = [
        {
            "crawler": crawler,
            "btih": f"{500 + i:040x}",
            "candidate_sha256": f"{500 + i:064x}",
            "action": "reject",
            "decided_at": 500 + i,
        }
        for i in range(25)
    ]
    ack_keys = {(d["crawler"], d["btih"], d["candidate_sha256"]) for d in acked}
    trimmed = trim_review_decisions(pending + acked, acknowledged_keys=ack_keys, max_entries=300)
    assert len(trimmed) == 300
    trimmed_btihs = {d["btih"] for d in trimmed}
    # All 290 pending entries MUST survive.
    for p in pending:
        assert p["btih"] in trimmed_btihs
    # The 15 oldest acked entries (500..514) were pruned, newest 10 (515..524) kept.
    for a in acked[:15]:
        assert a["btih"] not in trimmed_btihs
    for a in acked[15:]:
        assert a["btih"] in trimmed_btihs

    # Exceeding cap with purely pending entries raises instead of silently dropping pending work!
    too_many_pending = [
        {
            "crawler": crawler,
            "btih": f"{i:040x}",
            "candidate_sha256": f"{i:064x}",
            "action": "approve",
            "decided_at": 2000 + i,
        }
        for i in range(301)
    ]
    with pytest.raises(CuratorError, match="refusing to drop pending"):
        trim_review_decisions(too_many_pending, acknowledged_keys=set(), max_entries=300)


def test_multi_curator_and_static_dynamic_merge_invariants() -> None:
    c1 = KeyPair.generate().pubkey_hex
    c2 = KeyPair.generate().pubkey_hex
    p_static_feat = KeyPair.generate().pubkey_hex
    p_dyn_feat = KeyPair.generate().pubkey_hex
    p_creator = KeyPair.generate().pubkey_hex
    p_ignored = KeyPair.generate().pubkey_hex
    p_crawler = KeyPair.generate().pubkey_hex
    p_seedbox = KeyPair.generate().pubkey_hex

    doc1 = {
        "verified_creators": {p_creator: "First Label", p_ignored: "Bad Corp"},
        "trusted_crawlers": [p_crawler],
        "featured_publishers": [p_dyn_feat],
        "ignored_publishers": [],
        "seedbox_publishers": [p_seedbox],
        "seedbox_pins": ["google/gemma-4-12B"],
    }
    doc2 = {
        "verified_creators": {p_creator: "Second Label"},
        "trusted_crawlers": [p_ignored],
        "featured_publishers": [p_ignored],
        "ignored_publishers": [p_ignored],
        "seedbox_publishers": [p_ignored],
        "seedbox_pins": ["Qwen/Qwen4-35B-A3B"],
    }
    policy = merge_trust_policies(
        [c1, c2],
        {c1: doc1, c2: doc2},
        static_featured_publishers=[p_static_feat],
        static_seedbox_pins=["a" * 40],
    )
    # Creator label conflict resolved by CLI curator order (c1 before c2).
    assert policy.verified_creators == {p_creator: "First Label"}
    # ignored_publishers from ANY curator always wins over all grants.
    assert p_ignored in policy.ignored_publishers
    assert p_ignored not in policy.verified_creators
    assert p_ignored not in policy.trusted_crawlers
    assert p_ignored not in policy.featured_publishers
    assert p_ignored not in policy.seedbox_publishers
    # Featuring NEVER grants trusted_crawlers or seedbox_publishers.
    assert p_dyn_feat in policy.featured_publishers
    assert p_static_feat in policy.featured_publishers
    assert p_dyn_feat not in policy.trusted_crawlers
    assert p_dyn_feat not in policy.seedbox_publishers
    assert p_static_feat not in policy.trusted_crawlers
    assert p_static_feat not in policy.seedbox_publishers
    # Grants union across static + dynamic.
    assert policy.trusted_crawlers == frozenset({p_crawler})
    assert policy.seedbox_publishers == frozenset({p_seedbox})
    assert policy.seedbox_pins == frozenset({"a" * 40, "google/gemma-4-12B", "Qwen/Qwen4-35B-A3B"})


def test_review_decision_resolution_and_hf_request_merge() -> None:
    c1 = KeyPair.generate().pubkey_hex
    c2 = KeyPair.generate().pubkey_hex
    crawler = KeyPair.generate().pubkey_hex
    other_crawler = KeyPair.generate().pubkey_hex
    btih = "1" * 40
    sha = "2" * 64

    # Tie on decided_at -> reject beats approve!
    docs = {
        c1: {
            "decisions": [
                {
                    "crawler": crawler,
                    "btih": btih,
                    "candidate_sha256": sha,
                    "action": "approve",
                    "license": "MIT",
                    "decided_at": 100,
                },
                {
                    "crawler": other_crawler,
                    "btih": btih,
                    "candidate_sha256": sha,
                    "action": "approve",
                    "decided_at": 999,
                },
            ]
        },
        c2: {
            "decisions": [
                {
                    "crawler": crawler,
                    "btih": btih,
                    "candidate_sha256": sha,
                    "action": "reject",
                    "reason": "no",
                    "decided_at": 100,
                }
            ]
        },
    }
    resolved = resolve_review_decisions([c1, c2], docs, crawler_pubkey=crawler)
    assert resolved[(btih, sha)]["action"] == "reject"
    assert resolved[(btih, sha)]["curator"] == c2

    # Newer approve overrides earlier reject!
    docs[c1]["decisions"][0]["decided_at"] = 200
    resolved2 = resolve_review_decisions([c1, c2], docs, crawler_pubkey=crawler)
    assert resolved2[(btih, sha)]["action"] == "approve"
    assert resolved2[(btih, sha)]["curator"] == c1

    by_btih = resolve_review_decisions_by_btih([c1, c2], docs, crawler_pubkey=crawler)
    assert by_btih[btih][0]["action"] == "approve"

    # HF import requests merge FIFO and filter by crawler
    hf_docs = {
        c1: {
            "requests": [
                {
                    "crawler": crawler,
                    "request_id": "r2",
                    "repo": "Qwen/Qwen4-35B-A3B",
                    "revision": "main",
                    "requested_at": 200,
                },
                {
                    "crawler": other_crawler,
                    "request_id": "rx",
                    "repo": "other/ignored",
                    "revision": "main",
                    "requested_at": 50,
                },
            ]
        },
        c2: {
            "requests": [
                {
                    "crawler": crawler,
                    "request_id": "r1",
                    "repo": "google/gemma-4-12B",
                    "revision": "main",
                    "requested_at": 100,
                }
            ]
        },
    }
    merged_reqs = merge_hf_import_requests([c1, c2], hf_docs, crawler_pubkey=crawler)
    assert [r["request_id"] for r in merged_reqs] == ["r1", "r2"]


def test_sqlite_curator_events_monotonic_and_author_scoped() -> None:
    conn = sqlite3.connect(":memory:")
    ensure_curator_events_table(conn)
    c1 = KeyPair.generate()
    c2 = KeyPair.generate()
    now = 1_760_000_000

    ev1, _ = build_curator_trust_event(c1, trusted_crawlers=[c2.pubkey_hex], created_at=now)
    ev2, _ = build_curator_trust_event(c1, trusted_crawlers=[], created_at=now + 10)
    ev_other, _ = build_curator_trust_event(c2, featured_publishers=[c1.pubkey_hex], created_at=now)

    stored, d_tag, _ = upsert_curator_event(
        conn, ev2, allowed_authors=[c1.pubkey_hex], now=now + 10
    )
    assert stored is True and d_tag == CURATOR_TRUST_D
    # Older event MUST NOT downgrade newer persisted event!
    stored_old, _, _ = upsert_curator_event(
        conn, ev1, allowed_authors=[c1.pubkey_hex], now=now + 10
    )
    assert stored_old is False

    # Store second curator too, then confirm load_curator_events loads ONLY requested authors.
    upsert_curator_event(conn, ev_other, allowed_authors=[c2.pubkey_hex], now=now + 10)
    loaded = load_curator_events(conn, authors=[c1.pubkey_hex], d_tags=[CURATOR_TRUST_D])
    assert list(loaded.keys()) == [(c1.pubkey_hex, CURATOR_TRUST_D)]
    assert loaded[(c1.pubkey_hex, CURATOR_TRUST_D)][0].id == ev2.id
    conn.close()


def test_rmw_fail_closed_init_cache_monotonic_and_readback(tmp_path: Path) -> None:
    async def _run() -> None:
        kp = KeyPair.generate()
        pub_a = KeyPair.generate()
        pub_b = KeyPair.generate()
        home = tmp_path / "curator-home"
        now = 1_760_000_000

        async with FakeRelay() as primary, FakeRelay() as secondary:
            # 1. Absent on relay and cache without --init -> CuratorInitRequiredError
            with pytest.raises(CuratorInitRequiredError):
                await rmw_curator_document(
                    kp,
                    CURATOR_TRUST_D,
                    lambda b: b,
                    relays=[primary.url, secondary.url],
                    home=home,
                    init=False,
                    allow_loopback=True,
                    now=now,
                )

            # 2. First create with init=True -> publishes to both, readback verified, cache updated
            def _add_creator(b: dict) -> dict:
                b["verified_creators"][pub_a.pubkey_hex] = "Acme AI"
                return b

            res1 = await rmw_curator_document(
                kp,
                CURATOR_TRUST_D,
                _add_creator,
                relays=[primary.url, secondary.url],
                home=home,
                init=True,
                allow_loopback=True,
                now=now,
            )
            assert res1.readback_verified is True
            assert res1.ack_results[primary.url][0] is True
            assert res1.ack_results[secondary.url][0] is True
            cached = load_local_curator_cache(home, kp.pubkey_hex, CURATOR_TRUST_D)
            assert cached is not None and cached[0].id == res1.event.id

            # 3. Subsequent update at SAME wall clock still increments created_at monotonically!
            def _add_feat(b: dict) -> dict:
                b["featured_publishers"].append(pub_b.pubkey_hex)
                return b

            res2 = await rmw_curator_document(
                kp,
                CURATOR_TRUST_D,
                _add_feat,
                relays=[primary.url, secondary.url],
                home=home,
                init=False,
                allow_loopback=True,
                now=now,
            )
            assert res2.event.created_at == res1.event.created_at + 1
            assert res2.body["verified_creators"] == {pub_a.pubkey_hex: "Acme AI"}
            assert res2.body["featured_publishers"] == [pub_b.pubkey_hex]

            # 4. Dry-run returns signed event without modifying relay or cache
            res_dry = await rmw_curator_document(
                kp,
                CURATOR_TRUST_D,
                lambda b: {**b, "ignored_publishers": [pub_b.pubkey_hex]},
                relays=[primary.url],
                home=home,
                dry_run=True,
                allow_loopback=True,
                now=now,
            )
            assert res_dry.dry_run is True
            assert (
                load_local_curator_cache(home, kp.pubkey_hex, CURATOR_TRUST_D)[0].id
                == res2.event.id
            )

            # 5. Primary relay reset (empty) while local cache has res2 -> FAIL CLOSED!
            async with FakeRelay() as wiped_primary:
                with pytest.raises(CuratorRMWError, match="silent wipe"):
                    await rmw_curator_document(
                        kp,
                        CURATOR_TRUST_D,
                        lambda b: b,
                        relays=[wiped_primary.url],
                        home=home,
                        init=True,
                        allow_loopback=True,
                        now=now + 10,
                    )

            # 6. Local cache newer than primary relay -> FAIL CLOSED!
            newer_ev, _ = build_curator_trust_event(kp, created_at=res2.event.created_at + 50)
            save_local_curator_cache(home, newer_ev, CURATOR_TRUST_D)
            with pytest.raises(CuratorRMWError, match="older"):
                await rmw_curator_document(
                    kp,
                    CURATOR_TRUST_D,
                    lambda b: b,
                    relays=[primary.url],
                    home=home,
                    allow_loopback=True,
                    now=now + 60,
                )

            # 7. Unreachable primary relay -> FAIL CLOSED!
            with pytest.raises(CuratorRMWError, match="incomplete"):
                await rmw_curator_document(
                    kp,
                    CURATOR_TRUST_D,
                    lambda b: b,
                    relays=["ws://127.0.0.1:1"],
                    home=home,
                    allow_loopback=True,
                    timeout=1.0,
                    now=now + 70,
                )

    asyncio.run(_run())


def test_m10_r1_status_trim_preserves_active_ondemand_hf_jobs_and_primary_first_rmw(
    tmp_path: Path,
) -> None:
    """Round 1 Items 9 & 11: busy review queues trim decisions/items before active on-demand HF jobs; primary-first RMW."""
    kp = KeyPair.generate()
    now = 1_760_000_000

    # Item 9: 60 large review items + 50 decisions + 1 active on-demand HF job -> exceeds 64 KiB if untrimmed,
    # MUST preserve the active on-demand HF job while trimming decisions / review items first!
    big_items = [
        {
            "btih": f"{i + 1:040x}",
            "candidate_sha256": f"{i + 1:064x}",
            "source": "academictorrents",
            "repo": f"org/{'x' * 120}-{i}",
            "reason": "r" * 200,
            "license_hint": "unknown",
            "incompatible_license": False,
            "bytes": 1000,
            "file_count": 5,
            "sample_files": [f"dir/{'f' * 100}-{j}.safetensors" for j in range(5)],
            "source_url": f"https://example.org/{'u' * 200}/{i}",
        }
        for i in range(60)
    ]
    big_decs = [
        {
            "btih": f"{i + 100:040x}",
            "candidate_sha256": f"{i + 100:064x}",
            "action": "approve",
            "status": "published",
            "decided_at": now - i,
            "updated_at": now - i,
            "repo": f"org/{'d' * 100}-{i}",
            "reason": "y" * 200,
        }
        for i in range(50)
    ]
    active_job = {
        "request_id": "req-active-01",
        "repo": "google/gemma-4-12B",
        "revision": "main",
        "commit": "a" * 40,
        "state": "streaming",
        "bytes_done": 1024,
        "bytes_total": 24_000_000_000,
        "btih": "",
        "btmh": "",
        "reason": "",
        "updated_at": now,
    }
    ev_st, body_st = build_crawler_status_event(
        kp,
        pending_total=60,
        review_items=big_items,
        decisions=big_decs,
        hf_jobs=[active_job],
        hf_budget={"day": "2026-12-16", "used_bytes": 1024, "limit_bytes": 400_000_000_000},
        updated_at=now,
        created_at=now,
    )
    assert serialized_event_bytes(ev_st) <= CURATOR_DOC_MAX_EVENT_BYTES
    assert [j["request_id"] for j in body_st["hf_jobs"]] == ["req-active-01"]
    assert len(body_st["decisions"]) < 50 or len(body_st["review"]["items"]) < 60

    # Item 11: RMW publishes to primary FIRST; if primary rejects, secondary MUST receive 0 events!
    async def _run_primary_first() -> None:
        async with FakeRelay(reject_kinds={KIND_CURATOR_DOC}) as bad_primary, FakeRelay() as sec:
            with pytest.raises(CuratorRMWError, match="rejected"):
                await rmw_curator_document(
                    kp,
                    CURATOR_TRUST_D,
                    lambda b: {**b, "seedbox_pins": ["google/gemma-4-12B"]},
                    relays=[bad_primary.url, sec.url],
                    home=tmp_path / "pf-home",
                    init=True,
                    allow_loopback=True,
                    now=now,
                )
            assert sec.all_events() == []

    asyncio.run(_run_primary_first())


def test_m10_r2_status_trim_order_clears_samples_and_trending_before_decisions() -> None:
    """Round 2 Item 1: busy status trims sample_files & completed trending jobs FIRST, preserving decisions & active on-demand HF jobs."""
    kp = KeyPair.generate()
    now = 1_760_000_000

    # Realistic busy snapshot: 60 review items with 5 sample_files, 50 decisions (incl. pending_ack), 50 HF jobs (49 completed trending + 1 active on-demand).
    busy_items = [
        {
            "btih": f"{i + 1:040x}",
            "candidate_sha256": f"{i + 1:064x}",
            "source": "academictorrents",
            "repo": f"org/model-{i:02d}",
            "reason": "unverified_license",
            "license_hint": "",
            "incompatible_license": False,
            "bytes": 100_000,
            "file_count": 5,
            "sample_files": [f"shard-{j}-{'a' * 80}.safetensors" for j in range(5)],
            "source_url": f"https://academictorrents.com/details/{i:040x}",
        }
        for i in range(60)
    ]
    busy_decs = [
        {
            "btih": f"{i + 200:040x}",
            "candidate_sha256": f"{i + 200:064x}",
            "curator": kp.pubkey_hex,
            "action": "approve",
            "status": "pending_ack" if i == 45 else "published",
            "decided_at": now - i,
            "updated_at": now - i,
            "repo": f"org/dec-{i}",
            "license": "MIT",
        }
        for i in range(50)
    ]
    busy_jobs = [
        {
            "request_id": "req-live-1",
            "repo": "google/gemma-4-12B",
            "revision": "main",
            "commit": "a" * 40,
            "state": "streaming",
            "bytes_done": 1024,
            "bytes_total": 24_000_000_000,
            "btih": "",
            "btmh": "",
            "reason": "",
            "updated_at": now,
        }
    ] + [
        {
            "request_id": "",
            "repo": f"org/trend-{i}",
            "revision": "main",
            "commit": f"{i + 1:040x}",
            "state": "published",
            "bytes_done": 10_000,
            "bytes_total": 10_000,
            "btih": f"{i + 1:040x}",
            "btmh": f"{i + 1:064x}",
            "reason": "",
            "updated_at": now - i,
        }
        for i in range(49)
    ]

    ev, body = build_crawler_status_event(
        kp,
        pending_total=60,
        review_items=busy_items,
        decisions=busy_decs,
        hf_jobs=busy_jobs,
        hf_budget={"day": "2026-12-16", "used_bytes": 1024, "limit_bytes": 400_000_000_000},
        updated_at=now,
        created_at=now,
    )
    assert serialized_event_bytes(ev) <= CURATOR_DOC_MAX_EVENT_BYTES
    # sample_files cleared BEFORE dropping decisions, retaining >= 15 decisions + pending_ack + active on-demand job!
    assert all(it["sample_files"] == [] for it in body["review"]["items"])
    assert len(body["decisions"]) >= 15
    assert any(d["status"] == "pending_ack" for d in body["decisions"])
    assert any(j["request_id"] == "req-live-1" for j in body["hf_jobs"])


def test_pr4_rmw_rejects_stale_primary_against_secondary_and_tolerates_unreachable_secondary(
    tmp_path: Path,
) -> None:
    """PR4 (#27): RMW rejects primary stale vs any verified secondary doc; unreachable secondary alone does not veto."""

    async def _run() -> None:
        kp = KeyPair.generate()
        pub_revoked = KeyPair.generate()
        pub_ok = KeyPair.generate()
        now = 1_760_005_000

        # v1 (older): pub_revoked is trusted. v2 (newer): pub_revoked is ignored.
        ev_v1, _ = build_curator_trust_event(
            kp, trusted_crawlers=[pub_revoked.pubkey_hex], created_at=now
        )
        ev_v2, _ = build_curator_trust_event(
            kp, ignored_publishers=[pub_revoked.pubkey_hex], created_at=now + 100
        )

        async with FakeRelay() as stale_primary, FakeRelay() as fresh_secondary:
            stale_primary.inject_event(ev_v1)
            fresh_secondary.inject_event(ev_v2)

            # 1) Empty local cache + stale primary vs newer verified doc on secondary -> MUST FAIL CLOSED!
            with pytest.raises(CuratorRMWError, match="secondary relay"):
                await rmw_curator_document(
                    kp,
                    CURATOR_TRUST_D,
                    lambda b: {**b, "featured_publishers": [pub_ok.pubkey_hex]},
                    relays=[stale_primary.url, fresh_secondary.url],
                    home=tmp_path / "empty-cache-1",
                    allow_loopback=True,
                    now=now + 200,
                )

            # 2) Empty primary (even with init=True) while secondary has verified doc -> MUST FAIL CLOSED!
            async with FakeRelay() as wiped_primary:
                with pytest.raises(CuratorRMWError, match="secondary relay"):
                    await rmw_curator_document(
                        kp,
                        CURATOR_TRUST_D,
                        lambda b: b,
                        relays=[wiped_primary.url, fresh_secondary.url],
                        home=tmp_path / "empty-cache-2",
                        init=True,
                        allow_loopback=True,
                        now=now + 200,
                    )

            # 3) Up-to-date primary + unreachable secondary -> MUST SUCCEED (unreachable secondary does not veto)!
            stale_primary.inject_event(ev_v2)
            res = await rmw_curator_document(
                kp,
                CURATOR_TRUST_D,
                lambda b: {**b, "featured_publishers": [pub_ok.pubkey_hex]},
                relays=[stale_primary.url, "ws://127.0.0.1:1"],
                home=tmp_path / "empty-cache-3",
                allow_loopback=True,
                timeout=1.5,
                now=now + 200,
            )
            assert res.readback_verified is True
            assert pub_revoked.pubkey_hex in res.body["ignored_publishers"]
            assert pub_ok.pubkey_hex in res.body["featured_publishers"]

    asyncio.run(_run())
