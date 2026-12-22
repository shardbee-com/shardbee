"""M10 Step 3 tests: Catalog dynamic Kind 33012 curator sync, un-ignore backfill, and read-only blob dir serving."""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
from pathlib import Path
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee import safety
from shardbee.bounty.events import build_bounty_offer, manifest_digest
from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.catalog.cli import build_catalog_parser, config_from_args
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CATALOG_SECURITY_HEADERS, CatalogServer
from shardbee.constants import (
    INLINE_TORRENT_MAX_BYTES,
    MANIFEST_SCHEMA,
    PROFILE_PF_HYBRID,
    TORRENT_BLOB_MAX_BYTES,
)
from shardbee.curator import build_curator_trust_event
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    build_refs_event,
    make_torrent_file_entry,
)
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.torrent.profile import (
    bdecode,
    bencode,
    finalize_hybrid_torrent,
    hash_sources_once,
    piece_length,
)
from tests.fakes.relay import FakeRelay


def _make_large_hf_manifest(
    kp: KeyPair,
    *,
    repo: str = "google/gemma-4-12B",
    commit: str | None = None,
    created_at: int = DEMO_BASE_TS,
    extra_comment_bytes: int = 0,
    trackers: list[str] | None = None,
) -> tuple[Any, dict[str, Any], bytes, str]:
    """Create a > 32 KiB hybrid pf-hybrid-1 .torrent (many small files) + signed manifest without inline_b64."""
    rev = commit or ("a" * 40)
    # Create enough files so the bencoded .torrent exceeds 32 KiB naturally while staying < 2 MiB.
    files_map: dict[str, bytes] = {
        "config.json": _make_json({"repo": repo}),
        "model.safetensors": _make_safetensors(f"big-{repo}"),
    }
    for i in range(280):
        files_map[f"shards/layer-{i:04d}-weights-block-data.txt"] = f"layer-{i}-data\n".encode()
    rel_paths = sorted(files_map)
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        piece_length(sum(len(b) for b in files_map.values())),
        compute_sums=True,
    )
    raw_t, _, btih, btmh = finalize_hybrid_torrent(
        repo.split("/")[-1],
        hashed,
        list(trackers or ["https://tracker.shardbee.com/announce"]),
    )
    if extra_comment_bytes > 0:
        doc = bdecode(raw_t)
        doc[b"comment"] = b"C" * extra_comment_bytes
        raw_t = bencode(doc)
    assert len(raw_t) > INLINE_TORRENT_MAX_BYTES
    sha64 = hashlib.sha256(raw_t).hexdigest()
    tf = make_torrent_file_entry(
        raw_t, urls=[f"https://shardbee.com/api/v1/torrents/{sha64}.torrent"]
    )
    assert "inline_b64" not in tf
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": rev,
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
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": tf,
        "web_seeds": [],
        "trackers": list(trackers or ["https://tracker.shardbee.com/announce"]),
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": rev, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body, raw_t, sha64


def _make_small_manifest(
    kp: KeyPair, *, repo: str, commit: str, created_at: int
) -> tuple[Any, dict[str, Any]]:
    files_map = {
        "config.json": _make_json({"repo": repo}),
        "model.safetensors": _make_safetensors(f"small-{repo}-{commit}"),
    }
    rel_paths = sorted(files_map)
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        piece_length(sum(len(b) for b in files_map.values())),
        compute_sums=True,
    )
    raw_t, _, btih, btmh = finalize_hybrid_torrent(
        repo.split("/")[-1], hashed, ["https://tracker.shardbee.com/announce"]
    )
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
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
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": make_torrent_file_entry(raw_t),
        "web_seeds": [],
        "trackers": ["https://tracker.shardbee.com/announce"],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    return build_manifest_event(kp, body, created_at=created_at), body


def test_catalog_curator_sync_badges_featured_isolation_ignore_and_unignore_backfill(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        c1 = KeyPair.generate()
        c2 = KeyPair.generate()
        creator_kp = KeyPair.generate()
        crawler_kp = KeyPair.generate()
        dyn_feat_kp = KeyPair.generate()
        now = 1_760_000_000

        async with FakeRelay() as relay:
            # Publish content from creator_kp (manifest + refs + bounty), crawler_kp (ext-btv1),
            # and dyn_feat_kp (ext-btv1 to verify dynamic featured != trusted_external).
            ev_m, body_m = _make_small_manifest(
                creator_kp, repo="acme/model-one", commit="1" * 40, created_at=now - 50
            )
            ev_r = build_refs_event(
                creator_kp, "acme/model-one", {"main": "1" * 40}, created_at=now - 49
            )
            ev_b = build_bounty_offer(
                creator_kp,
                manifest_dig=manifest_digest(body_m),
                manifest_event_id=ev_m.id,
                repo="acme/model-one",
                revision="1" * 40,
                btmh=body_m["torrents"][0]["btmh"],
                chain_asset="polygon/usdc",
                amount_per_epoch="5.00",
                max_slots=2,
                budget="250.00",
                epoch_length_s=3600,
                start_at=now - 100,
                end_at=now + 86400,
                settlement={
                    "mode": "evm_escrow_v1",
                    "chain_id": 137,
                    "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
                    "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
                    "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                    "verifiers": [
                        {
                            "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                            "nostr_pubkey": creator_kp.pubkey_hex,
                        }
                    ],
                    "threshold": 1,
                    "claim_deadline": now + 86400 + 14 * 86400,
                },
                created_at=now - 48,
            )
            btih_crawler = "2" * 40
            ev_ext_c, _ = build_ext_v1_manifest(
                crawler_kp,
                repo="org/at-model",
                btih=btih_crawler,
                license_spdx="Apache-2.0",
                files=[{"path": "weights.safetensors", "size": 1000, "role": "weights"}],
                trackers=["https://tracker.shardbee.com/announce"],
                ext={
                    "source": "academictorrents",
                    "source_url": f"https://academictorrents.com/details/{btih_crawler}",
                },
                created_at=now - 47,
            )
            btih_feat = "3" * 40
            ev_ext_f, _ = build_ext_v1_manifest(
                dyn_feat_kp,
                repo="org/feat-ext",
                btih=btih_feat,
                license_spdx="MIT",
                files=[{"path": "weights.safetensors", "size": 1000, "role": "weights"}],
                trackers=["https://tracker.shardbee.com/announce"],
                ext={
                    "source": "academictorrents",
                    "source_url": f"https://academictorrents.com/details/{btih_feat}",
                },
                created_at=now - 46,
            )
            # Curators publish initial trust docs: c1 & c2 both label creator_kp (c1 wins by CLI order).
            ev_c1, _ = build_curator_trust_event(
                c1,
                verified_creators={creator_kp.pubkey_hex: "Acme Official"},
                trusted_crawlers=[crawler_kp.pubkey_hex],
                featured_publishers=[dyn_feat_kp.pubkey_hex],
                created_at=now - 10,
            )
            ev_c2, _ = build_curator_trust_event(
                c2,
                verified_creators={creator_kp.pubkey_hex: "Secondary Label"},
                created_at=now - 9,
            )
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                for ev in (ev_m, ev_r, ev_b, ev_ext_c, ev_ext_f, ev_c1, ev_c2):
                    await pool.publish(ev)

            db_path = tmp_path / "catalog.sqlite3"
            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(db_path),
                    relays=(relay.url,),
                    curators=(c1.pubkey_hex, c2.pubkey_hex),
                    allow_loopback=True,
                ),
                clock=lambda: float(now),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                await srv.indexer.sync_once()

                # 1. Verified creator label resolved by CLI curator order (c1 before c2).
                d_creator = srv.indexer.get_model_detail(creator_kp.pubkey_hex, "acme/model-one")
                assert d_creator is not None
                assert d_creator["verified_creator"] == "Acme Official"
                assert len(srv.indexer.list_bounties()["items"]) == 1

                # 2. Trusted crawler gets crawler-checked + academic_torrents badge.
                d_crawler = srv.indexer.get_model_detail(crawler_kp.pubkey_hex, "org/at-model")
                assert d_crawler is not None
                assert d_crawler["origin"] == "academic_torrents"
                assert d_crawler["verification_status"] == "ext_btv1_crawler_checked"

                # 3. Dynamic featured publisher gets featured=True, NEVER trusted_external!
                d_feat = srv.indexer.get_model_detail(dyn_feat_kp.pubkey_hex, "org/feat-ext")
                assert d_feat is not None
                assert d_feat["featured"] is True
                assert d_feat["origin"] == "magnet"
                assert d_feat["verification_status"] == "ext_btv1_publisher_declared"

                # 4. Curator c2 ignores creator_kp -> purges manifests, refs, bounties, and clears _bounty_cache!
                ev_c2_ign, _ = build_curator_trust_event(
                    c2,
                    verified_creators={creator_kp.pubkey_hex: "Secondary Label"},
                    ignored_publishers=[creator_kp.pubkey_hex],
                    created_at=now,
                )
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(ev_c2_ign)
                await srv.indexer.sync_once()
                assert srv.indexer.get_model_detail(creator_kp.pubkey_hex, "acme/model-one") is None
                assert srv.indexer.list_bounties()["items"] == []

                # 5. Curator c2 un-ignores creator_kp -> dedicated ("unignore", kind) backfill restores
                #    manifests, refs, and bounties even though main stream heads already passed!
                ev_c2_unign, _ = build_curator_trust_event(
                    c2,
                    verified_creators={creator_kp.pubkey_hex: "Secondary Label"},
                    ignored_publishers=[],
                    created_at=now + 5,
                )
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(ev_c2_unign)
                await srv.indexer.sync_once()
                restored = srv.indexer.get_model_detail(creator_kp.pubkey_hex, "acme/model-one")
                assert restored is not None
                assert restored["verified_creator"] == "Acme Official"
                assert restored["refs"].get("main") == "1" * 40
                assert len(srv.indexer.list_bounties()["items"]) == 1
            finally:
                srv.close()

            # 6. Restart during relay outage: persisted curator policy reloads ONLY for configured curators!
            srv_offline = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(db_path),
                    relays=(),
                    curators=(c1.pubkey_hex,),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 20),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                d_cached = srv_offline.indexer.get_model_detail(
                    creator_kp.pubkey_hex, "acme/model-one"
                )
                assert d_cached is not None
                assert d_cached["verified_creator"] == "Acme Official"
                # Changing configured curators to a fresh key loads ZERO events from c1!
            finally:
                srv_offline.close()

            other_c = KeyPair.generate()
            srv_other = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=str(db_path),
                    relays=(),
                    curators=(other_c.pubkey_hex,),
                    allow_loopback=True,
                ),
                clock=lambda: float(now + 25),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                d_other = srv_other.indexer.get_model_detail(
                    creator_kp.pubkey_hex, "acme/model-one"
                )
                assert d_other is not None
                assert d_other["verified_creator"] is None
            finally:
                srv_other.close()

    asyncio.run(_run())


def test_catalog_unignore_backfill_continues_across_truncated_cycles() -> None:
    async def _run() -> None:
        curator = KeyPair.generate()
        pub = KeyPair.generate()
        now = 1_760_000_000

        async with FakeRelay() as relay:
            # Publish 5 manifests from pub so a small max_events_per_query=2 forces multi-cycle pagination!
            evs = []
            for i in range(5):
                ev, _ = _make_small_manifest(
                    pub,
                    repo=f"org/m{i}",
                    commit=f"{i + 1:040x}",
                    created_at=now - 100 + i * 10,
                )
                evs.append(ev)
            ev_ign, _ = build_curator_trust_event(
                curator, ignored_publishers=[pub.pubkey_hex], created_at=now - 10
            )
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                for ev in (*evs, ev_ign):
                    await pool.publish(ev)

            srv = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=":memory:",
                    relays=(relay.url,),
                    curators=(curator.pubkey_hex,),
                    allow_loopback=True,
                    max_events_per_query=2,
                    cycle_max_events=2,
                ),
                clock=lambda: float(now),
                start_sync_loop=False,
                start_scrape_loop=False,
            )
            try:
                await srv.indexer.sync_once()
                assert srv.indexer.list_models()["total"] == 0

                # Un-ignore pub and run multiple bounded sync cycles until backfill completes.
                ev_unign, _ = build_curator_trust_event(
                    curator, ignored_publishers=[], created_at=now
                )
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(ev_unign)

                for _ in range(10):
                    await srv.indexer.sync_once()
                    if not srv.indexer._pending_unignore_authors:
                        break
                assert srv.indexer.list_models()["total"] == 5
                assert not srv.indexer._pending_unignore_authors
            finally:
                srv.close()

    asyncio.run(_run())


def test_torrent_blob_dir_verification_caching_and_http_endpoint(tmp_path: Path) -> None:
    async def _run() -> None:
        kp = KeyPair.generate()
        blob_dir = tmp_path / "torrents"
        blob_dir.mkdir()

        ev, body, raw_t, sha64 = _make_large_hf_manifest(kp, repo="google/gemma-4-12B")
        blob_path = blob_dir / f"{sha64}.torrent"
        blob_path.write_bytes(raw_t)

        # Create adversarial files in blob_dir: symlink, corrupt sha, > 2 MiB, and bad httpseeds wrapper.
        sym_sha = "1" * 64
        os.symlink(blob_path, blob_dir / f"{sym_sha}.torrent")
        bad_sha = "2" * 64
        (blob_dir / f"{bad_sha}.torrent").write_bytes(raw_t)  # wrong filename sha
        huge_bytes = b"0" * (TORRENT_BLOB_MAX_BYTES + 10)
        huge_sha = hashlib.sha256(huge_bytes).hexdigest()
        (blob_dir / f"{huge_sha}.torrent").write_bytes(huge_bytes)

        bad_wrap_doc = bdecode(raw_t)
        bad_wrap_doc[b"httpseeds"] = [b"https://evil.example/seed"]
        bad_wrap_raw = bencode(bad_wrap_doc)
        bad_wrap_sha = hashlib.sha256(bad_wrap_raw).hexdigest()
        (blob_dir / f"{bad_wrap_sha}.torrent").write_bytes(bad_wrap_raw)

        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                torrent_blob_dir=str(blob_dir),
            ),
            start_sync_loop=False,
            start_scrape_loop=False,
        )
        try:
            st = srv.indexer.ingest_events([ev], now=DEMO_BASE_TS + 10)
            assert st.accepted == 1
            # Verified=1 on manifest WITHOUT duplicating the >32 KiB blob in SQLite torrent_blobs!
            assert srv.store.get_torrent_blob(sha64) is None

            detail = srv.indexer.get_model_detail(kp.pubkey_hex, "google/gemma-4-12B")
            assert detail is not None
            assert detail["verified"] is True
            assert detail["torrent_download_available"] is True

            # Bounded stat-keyed cache prevents re-hashing on repeated list_models() calls.
            listed1 = srv.indexer.list_models()
            assert listed1["total"] == 1
            assert listed1["items"][0]["torrent_download_available"] is True
            assert len(srv.indexer._blob_dir_verify_cache) == 1
            listed2 = srv.indexer.list_models()
            assert listed2["items"][0]["torrent_download_available"] is True

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # 1. /release.torrent works for > 32 KiB blob-dir torrent
                r_rel = await cli.get(
                    f"/api/v1/models/{kp.npub}/google/gemma-4-12B/release.torrent"
                )
                assert r_rel.status == 200
                assert await r_rel.read() == raw_t

                # 2. GET & HEAD /api/v1/torrents/{sha64}.torrent
                r_get = await cli.get(f"/api/v1/torrents/{sha64}.torrent")
                assert r_get.status == 200
                assert r_get.headers["Content-Type"] == "application/x-bittorrent"
                assert r_get.headers["Cache-Control"] == "public, max-age=31536000, immutable"
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_get.headers.get(k) == v
                assert await r_get.read() == raw_t

                r_head = await cli.head(f"/api/v1/torrents/{sha64}.torrent")
                assert r_head.status == 200
                assert r_head.headers["Cache-Control"] == "public, max-age=31536000, immutable"

                # 3. Reject invalid names, traversal, uppercase hex, symlink, sha mismatch, >2 MiB, bad wrapper
                for bad_path in (
                    f"/api/v1/torrents/{sha64.upper()}.torrent",
                    "/api/v1/torrents/not-a-sha.torrent",
                    f"/api/v1/torrents/{sha64}.txt",
                    f"/api/v1/torrents/../{sha64}.torrent",
                    f"/api/v1/torrents/{sym_sha}.torrent",
                    f"/api/v1/torrents/{bad_sha}.torrent",
                    f"/api/v1/torrents/{huge_sha}.torrent",
                    f"/api/v1/torrents/{bad_wrap_sha}.torrent",
                ):
                    rb = await cli.get(bad_path)
                    assert rb.status == 404, bad_path
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert rb.headers.get(k) == v
        finally:
            srv.close()

    asyncio.run(_run())


def test_catalog_cli_curator_and_torrent_blob_dir_flags(tmp_path: Path) -> None:
    c1 = KeyPair.generate()
    c2 = KeyPair.generate()
    parser = build_catalog_parser()
    args = parser.parse_args(
        [
            "--db",
            str(tmp_path / "cat.sqlite3"),
            "--no-relays",
            "--curator",
            c1.npub,
            "--curator",
            c2.pubkey_hex,
            "--curator",
            c1.pubkey_hex,  # duplicate should preserve CLI order
            "--torrent-blob-dir",
            str(tmp_path / "torrents"),
        ]
    )
    cfg = config_from_args(args)
    assert cfg.curators == (c1.pubkey_hex, c2.pubkey_hex)
    assert cfg.torrent_blob_dir == str(tmp_path / "torrents")

    # --demo + --torrent-blob-dir rejected
    with pytest.raises(ValueError, match="torrent-blob-dir"):
        config_from_args(parser.parse_args(["--demo", "--torrent-blob-dir", str(tmp_path)]))


def test_m10_r1_dynamic_featured_sponsor_and_bounty_cache_invalidation(tmp_path: Path) -> None:
    """Round 1 Item 11: bounty sponsor_featured reflects dynamic curator featured_publishers & invalidates _bounty_cache."""
    from shardbee.bounty import build_bounty_offer, manifest_digest

    curator = KeyPair.generate()
    sponsor = KeyPair.generate()
    now = 1_760_000_000

    ev_m, body_m = _make_small_manifest(
        sponsor, repo="org/bounty-m", commit="a" * 40, created_at=now
    )
    ev_offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body_m),
        manifest_event_id=ev_m.id,
        repo="org/bounty-m",
        revision="a" * 40,
        btmh=body_m["torrents"][0]["btmh"],
        chain_asset="polygon/usdc",
        amount_per_epoch="1.00",
        budget="10.00",
        max_slots=2,
        epoch_length_s=3600,
        start_at=now - 60,
        end_at=now + 7200,
        settlement={
            "mode": "evm_escrow_v1",
            "chain_id": 137,
            "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
            "token": EVM_ESCROW_CHAINS[137].tokens["USDC"].address,
            "sponsor_address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            "verifiers": [
                {
                    "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                    "nostr_pubkey": sponsor.pubkey_hex,
                }
            ],
            "threshold": 1,
            "claim_deadline": now + 7200 + 14 * 86400,
        },
        created_at=now,
    )

    srv = CatalogServer(
        CatalogConfig(
            mode="live",
            db_path=str(tmp_path / "bcat.sqlite3"),
            relays=(),
            curators=(curator.pubkey_hex,),
            allow_loopback=True,
        ),
        clock=lambda: float(now + 10),
        start_sync_loop=False,
        start_scrape_loop=False,
    )
    try:
        srv.indexer.ingest_events([ev_m, ev_offer])
        b1 = srv.indexer.list_bounties()
        assert len(b1["items"]) == 1
        assert b1["items"][0]["sponsor_featured"] is False
        assert srv.indexer._bounty_cache is not None

        # Dynamically feature sponsor via curator -> _bounty_cache invalidated & sponsor_featured flips True!
        ev_feat, _ = build_curator_trust_event(
            curator, featured_publishers=[sponsor.pubkey_hex], created_at=now + 20
        )
        assert srv.indexer.ingest_curator_events([ev_feat], now=now + 20) == 1
        assert srv.indexer._bounty_cache is None
        b2 = srv.indexer.list_bounties()
        assert b2["items"][0]["sponsor_featured"] is True
    finally:
        srv.close()
