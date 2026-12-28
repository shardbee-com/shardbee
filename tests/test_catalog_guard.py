"""Vertical TDD tests for catalog guard D1-D5."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from aiohttp import test_utils

from shardbee import constants, egress, nip05
from shardbee.bounty.events import build_bounty_offer, manifest_digest
from shardbee.catalog import cli as catalog_cli
from shardbee.catalog import domains as domains_mod
from shardbee.catalog import identity
from shardbee.catalog.demo import _make_gguf, _make_json, _pack_model, demo_keypair
from shardbee.catalog.domains import DomainVerifier
from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer, open_catalog_store
from shardbee.catalog.server import CatalogServer
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
from shardbee.curator import build_curator_trust_event
from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_manifest_event,
    build_refs_event,
    derive_native_revision,
    sort_manifest_files,
)
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair, decode_nip19
from tests.fakes.relay import FakeRelay

_T = 1_750_000_000
_CUT = 1_048_576


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _seed(idx: CatalogIndexer, kp: KeyPair, repo: str, *, ts: int = _T - 100) -> dict[str, Any]:
    files = {"model.gguf": _make_gguf(repo), "config.json": _make_json({"r": repo})}
    ev, body = _pack_model(
        kp,
        repo=repo,
        lic="Apache-2.0",
        files_map=files,
        created_at=ts,
        label=repo,
        summary=repo,
        inline=True,
    )
    ref = build_refs_event(kp, repo, {"main": body["revision"]}, created_at=ts)
    assert idx.ingest_events([ev, ref], now=max(ts, _T) + 10).accepted == 2
    idx._mark_initial_sync_complete()
    return body


def _sized(
    kp: KeyPair, repo: str, size: int, *, ts: int = _T, lic: str = "Apache-2.0", seed: str = "s"
) -> tuple[Event, dict[str, Any]]:
    f: dict[str, Any] = {
        "path": "model.safetensors",
        "size": size,
        "role": "weights",
        "sha256": _h(f"{repo}:{seed}:{size}"),
    }
    if size > 0:
        f["pieces_root"] = _h(f"pr:{repo}:{seed}:{size}")
    draft = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "license": lic,
        "files": sort_manifest_files([f]),
    }
    rev = derive_native_revision(draft)
    tor = {
        "role": "own",
        "profile": PROFILE_NATIVE,
        "btih": _h(f"b1:{repo}:{seed}")[:40],
        "btmh": _h(f"b2:{repo}:{seed}"),
        "piece_length": 262_144,
        "file_map": {"model.safetensors": "model.safetensors"},
    }
    body = {
        **draft,
        "revision": rev,
        "torrents": [tor],
        "torrent_file": {"sha256": _h(f"t:{repo}:{seed}")},
        "trackers": [],
        "web_seeds": [],
    }
    return build_manifest_event(kp, body, created_at=ts), body


def _srv(cfg: CatalogConfig, now: float) -> CatalogServer:
    return CatalogServer(cfg, clock=lambda: now, start_sync_loop=False, start_scrape_loop=False)


def _swarm(srv: CatalogServer, btih: str, now: float) -> None:
    srv.store.upsert_swarm_stats(
        btih=btih,
        seeders=1,
        leechers=0,
        completed=5,
        checked_at=now - 5,
        trackers_ok=1,
        trackers_total=1,
        scrape_status="ok",
    )


def _offer(kp: KeyPair, ev: Event, body: dict[str, Any]) -> tuple[Event, str]:
    st = {
        "chain_id": 8453,
        "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "token": EVM_ESCROW_CHAINS[8453].tokens["USDC"].address,
        "sponsor_address": "0x" + "11" * 20,
        "verifiers": [{"address": "0x" + "22" * 20, "nostr_pubkey": kp.pubkey_hex}],
        "threshold": 1,
        "claim_deadline": _T + 86400 + 259200,
        "offer_nonce": "aa" * 32,
    }
    bo = build_bounty_offer(
        kp,
        manifest_dig=manifest_digest(body),
        btmh=body["torrents"][0]["btmh"],
        revision=body["revision"],
        chain_asset="base/usdc",
        amount_per_epoch="1",
        max_slots=2,
        budget="48",
        epoch_length_s=3600,
        start_at=_T,
        end_at=_T + 86400,
        repo=body["repo"],
        manifest_event_id=ev.id,
        settlement=st,
        created_at=_T + 15,
    )
    return bo, json.loads(bo.content)["bounty_id"]


def test_d1_disposable_domains_matching_egress_retention_reopen_and_starvation(
    tmp_path: Path,
) -> None:
    assert isinstance(nip05.DISPOSABLE_BADGE_DOMAINS, frozenset)
    assert nip05.DISPOSABLE_BADGE_DOMAINS == frozenset({"sslip.io", "nip.io", "lhr.life"})
    refused = (
        "sslip.io",
        "SSLIP.IO",
        "192-0-2-1.sslip.io",
        "a.b.sslip.io",
        "nip.io",
        "192.0.2.1.nip.io",
        "lhr.life",
        "demo.LHR.LIFE",
    )
    for dom in refused:
        assert nip05.is_refused_domain(dom) is True
        assert nip05.parse_root_claim(f"_@{dom}") is None
        assert nip05.parse_badge_claim(dom) is None and nip05.parse_badge_claim(f"_@{dom}") is None
        assert nip05.parse_badge_claim(f"alice@{dom}") is None
        assert nip05.parse_address(f"alice@{dom}") == ("alice", dom.lower())
    allowed = (
        "notsslip.io",
        "mysslip.io",
        "sslip.io.example.org",
        "catnip.io",
        "mynip.io",
        "nip.io.example.org",
        "mylhr.life",
        "lhr.life.example.org",
        "sslip.org",
    )
    for dom in allowed:
        assert nip05.is_refused_domain(dom) is False
        assert nip05.parse_badge_claim(dom) == dom and nip05.parse_badge_claim(f"_@{dom}") == dom
        assert nip05.parse_badge_claim(f"alice@{dom}") == f"alice@{dom}"
    for u in ("sslip.io", "nip.io", "lhr.life"):
        assert nip05.parse_badge_claim(f"{u}@example.org") == f"{u}@example.org"
    assert (
        nip05.is_refused_domain("shardbee.com")
        and nip05.parse_badge_claim("shardbee@example.org") is None
    )
    kp0 = demo_keypair("d1-id")
    assert (
        identity.publisher_identity(kp0.pubkey_hex, verified_domain="192-0-2-1.sslip.io")["status"]
        == "independent"
    )
    seeder = decode_nip19(identity.SEEDER_NPUB)[1].lower()
    assert (
        identity.publisher_identity(seeder, verified_domain="example.org")["status"] == "official"
    )

    ext = domains_mod._extract_profile_claim
    assert ext('{"nip05":"_@Foo.SSLIP.IO"}') == "foo.sslip.io"
    assert ext('{"nip05":"Alice@192.0.2.1.NIP.IO"}') == "alice@192.0.2.1.nip.io"
    assert ext('{"nip05":"_@app.lhr.life"}') == "app.lhr.life"
    bad_vals = (
        "_@shardbee.com",
        "_@shardbee.sslip.io",
        "shardbee@a.sslip.io",
        "_@openface.co",
        "bare.sslip.io",
        "a" * 33 + "@a.sslip.io",
    )
    assert all(ext(json.dumps({"nip05": v})) == "" for v in bad_vals)
    assert (
        ext("[" * 60_000) == "" and ext('{"nip05":"_@a.sslip.io","p":"' + "x" * 70_000 + '"}') == ""
    )

    kp_d, kp_n, kp_b, kp_ok = (demo_keypair(s) for s in ("d1-d", "d1-n", "d1-b", "d1-ok"))
    db_file, now, fetched = tmp_path / "d1.sqlite3", [float(_T)], []
    res_map = {"good.example": kp_ok.pubkey_hex, "replaced.example": kp_d.pubkey_hex}

    def _fetch(c: str) -> nip05.Nip05Result:
        fetched.append(c)
        return (
            nip05.Nip05Result("found", res_map[c], "ok")
            if c in res_map
            else nip05.Nip05Result("absent", None, "404")
        )

    async def _run() -> None:
        # Egress helper rejects disposable claims before fetch
        eg_called: list[str] = []
        with tempfile.TemporaryDirectory(prefix="d1-") as td:
            sock = Path(td) / "e.sock"
            async with egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock,
                fetcher=lambda c: (eg_called.append(c), nip05.Nip05Result("absent"))[1],
                bind_check=lambda _ip: True,
            ):
                for bad in ("192-0-2-1.sslip.io", "alice@192.0.2.1.nip.io", "demo.lhr.life"):
                    r = await egress.check(bad, socket_path=sock)
                    assert r.kind == "transient" and r.error_class == "refused"
        assert eg_called == []

        async with FakeRelay() as relay:
            store = open_catalog_store(db_file, mode="live")
            cfg = CatalogConfig(
                mode="live",
                db_path=str(db_file),
                relays=(relay.url,),
                allow_loopback=True,
                verify_publisher_domains=True,
            )
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            for kp, nm in ((kp_d, "o/d"), (kp_n, "o/n"), (kp_b, "o/b"), (kp_ok, "o/ok")):
                _seed(idx, kp, nm)
            ev_old = sign_event(kp_d, 0, '{"nip05":"_@192-0-2-5.sslip.io"}', created_at=_T)
            relay.inject_event(ev_old)
            relay.inject_event(
                sign_event(kp_n, 0, '{"nip05":"Bob@192.0.2.6.nip.io"}', created_at=_T)
            )
            relay.inject_event(sign_event(kp_b, 0, "[" * 60_000, created_at=_T))
            relay.inject_event(sign_event(kp_ok, 0, '{"nip05":"_@good.example"}', created_at=_T))
            v = DomainVerifier(store, idx, cfg, clock=lambda: now[0], fetcher=_fetch)
            try:
                await v.tick()
                assert (
                    fetched == ["good.example"]
                    and idx.verified_claim_for(kp_ok.pubkey_hex) == "good.example"
                )
                assert (
                    idx.verified_claim_for(kp_d.pubkey_hex) is None
                    and idx.verified_claim_for(kp_n.pubkey_hex) is None
                )
                rows = dict(
                    store._conn.execute("SELECT pubkey, claim FROM publisher_domains").fetchall()
                )
                assert (
                    rows[kp_d.pubkey_hex] == "192-0-2-5.sslip.io"
                    and rows[kp_n.pubkey_hex] == "bob@192.0.2.6.nip.io"
                )
                now[0] += domains_mod.PROFILE_POLL_S + 10
                relay.inject_event(
                    sign_event(kp_d, 0, '{"nip05":"_@replaced.example"}', created_at=_T + 100)
                )
                await v.tick()
                assert idx.verified_claim_for(kp_d.pubkey_hex) == "replaced.example"
                assert (
                    store.apply_publisher_profile(
                        kp_d.pubkey_hex, ev_old.id, ev_old.created_at, "192-0-2-5.sslip.io", now[0]
                    )
                    is False
                )
                for i in range(30):
                    dom = (f"s{i}.sslip.io", f"n{i}.nip.io", f"u{i}@t{i}.lhr.life")[i % 3]
                    store.apply_publisher_profile(
                        f"{i + 1:064x}", f"{i + 1:064x}", _T - 500 + i, dom, float(_T - 500 + i)
                    )
                store.apply_publisher_profile("f" * 64, "e" * 64, _T, "legit.example", now[0])
                assert store.due_publisher_domains(now[0], limit=20) == ["legit.example"]
                store._conn.execute(
                    "UPDATE publisher_domains SET last_ok_at=? WHERE pubkey=?",
                    (now[0], kp_n.pubkey_hex),
                )
                store._conn.commit()
                assert kp_n.pubkey_hex not in store.verified_publisher_domains(now[0])
            finally:
                v.close()
                store.close()
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=str(db_file),
                relays=(),
                scrape_enabled=False,
                verify_publisher_domains=True,
            ),
            clock=lambda: now[0],
            start_sync_loop=False,
            start_scrape_loop=False,
            start_domain_loop=False,
        )
        try:
            assert srv.indexer.verified_claim_for(kp_n.pubkey_hex) is None
            assert srv.indexer.verified_claim_for(kp_ok.pubkey_hex) == "good.example"
            assert srv.indexer.verified_claim_for(kp_d.pubkey_hex) == "replaced.example"
        finally:
            srv.close()

    asyncio.run(_run())


def test_d2_small_release_cutoff_boundaries_revisions_surfaces_and_cli_wiring() -> None:
    kp, kp_ign, cur = demo_keypair("d2-p"), demo_keypair("d2-i"), demo_keypair("d2-c")
    now_ts = float(_T + 200)
    p = catalog_cli.build_catalog_parser()
    assert "--small" not in p.format_help() and "--min-bytes" not in p.format_help()
    argv = [
        "--db",
        ":memory:",
        "--no-relays",
        "--no-scrape",
        "--public-url",
        "https://shardbee.com",
        "--featured",
        kp.npub,
        "--curator",
        cur.npub,
    ]
    cfg_cli = catalog_cli.config_from_args(p.parse_args(argv))
    assert cfg_cli.small_release_max_bytes == _CUT
    assert catalog_cli.config_from_args(p.parse_args(["--demo"])).small_release_max_bytes is None
    assert CatalogConfig(mode="live").small_release_max_bytes is None

    ev0, b0 = _sized(kp, "org/sz-0", 0, ts=_T + 1, lic="SmallOnly-0")
    ev1, _ = _sized(kp, "org/sz-1", 1, ts=_T + 2)
    evc, _ = _sized(kp, "org/sz-cut", _CUT, ts=_T + 3)
    evp, bp = _sized(kp, "org/sz-pass", _CUT + 1, ts=_T + 4, lic="Visible-Lic")
    ev_en, _ = build_ext_v1_manifest(
        kp,
        repo="org/ext-null",
        btih="1" * 40,
        license_spdx="MIT",
        files=[],
        trackers=[],
        created_at=_T + 5,
    )
    ev_ez, b_ez = build_ext_v1_manifest(
        kp,
        repo="org/ext-zero",
        btih="2" * 40,
        license_spdx="MIT",
        files=[],
        trackers=[],
        created_at=_T + 6,
    )
    ev_rb, _ = _sized(kp, "org/rev-shrink", _CUT + 500, ts=_T + 7, seed="old")
    ev_rs, _ = _sized(kp, "org/rev-shrink", 512, ts=_T + 8, seed="new")
    ev_go, _ = _sized(kp, "org/rev-grow", 512, ts=_T - 500, seed="old")
    ev_gn, _ = _sized(kp, "org/rev-grow", _CUT + 999, ts=_T + 9, seed="new")
    ev_is, b_is = _pack_model(
        kp,
        repo="org/inl-small",
        lic="MIT",
        files_map={"model.gguf": _make_gguf("s"), "config.json": _make_json({"a": 1})},
        created_at=_T + 10,
        label="s",
        summary="tiny",
        inline=True,
    )
    ev_ig, _ = _sized(kp_ign, "org/ign-big", _CUT + 5000, ts=_T + 11)
    ev_cur, _ = build_curator_trust_event(
        cur, ignored_publishers=[kp_ign.pubkey_hex], created_at=_T + 12
    )
    ev_bo, bo_id = _offer(kp, ev_is, b_is)
    evs = [ev0, ev1, evc, evp, ev_en, ev_ez, ev_rb, ev_rs, ev_go, ev_gn, ev_is, ev_ig, ev_bo]

    async def _run() -> None:
        srv = _srv(cfg_cli, now_ts)
        try:
            assert srv.config.small_release_max_bytes == _CUT
            assert srv.indexer.ingest_curator_events([ev_cur], now=int(now_ts)) == 1
            assert srv.indexer.ingest_events(evs, now=int(now_ts)).accepted == len(evs) - 1
            srv.store._conn.execute(
                "UPDATE manifests SET total_bytes=0 WHERE pubkey=? AND repo=? AND revision=?",
                (kp.pubkey_hex, "org/ext-zero", b_ez["revision"]),
            )
            srv.store._conn.execute(
                "UPDATE manifests SET verified=1 WHERE pubkey=? AND repo=?",
                (kp.pubkey_hex, "org/sz-pass"),
            )
            srv.store._conn.commit()
            _swarm(srv, b_is["torrents"][0]["btih"], now_ts)
            _swarm(srv, bp["torrents"][0]["btih"], now_ts)
            vis = {"org/sz-pass", "org/ext-null", "org/ext-zero", "org/rev-grow"}
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                res = await (await cli.get("/api/v1/models?limit=50")).json()
                assert res["total"] == 4 and {m["repo"] for m in res["items"]} == vis
                assert (
                    "SmallOnly-0" not in res["facets"]["licenses"]
                    and "Visible-Lic" in res["facets"]["licenses"]
                )
                by_r = {m["repo"]: m for m in res["items"]}
                assert (
                    by_r["org/rev-grow"]["added_at"] == _T - 500
                    and by_r["org/rev-grow"]["revisions_count"] == 2
                )
                assert (
                    by_r["org/sz-pass"]["total_bytes"] == _CUT + 1
                    and by_r["org/ext-zero"]["total_bytes"] is None
                )
                assert (await (await cli.get("/api/v1/models?has_bounty=true")).json())[
                    "total"
                ] == 0
                assert (await (await cli.get("/api/v1/bounties")).json())["items"][0][
                    "bounty_id"
                ] == bo_id
                assert (await cli.get(f"/api/v1/bounties/{bo_id}")).status == 200
                p1 = await (await cli.get("/api/v1/models?sort=downloads&limit=2&offset=0")).json()
                p2 = await (await cli.get("/api/v1/models?sort=downloads&limit=2&offset=2")).json()
                assert (
                    p1["total"] == 4
                    and p2["total"] == 4
                    and {m["repo"] for m in p1["items"] + p2["items"]} == vis
                )
                st = await (await cli.get("/api/v1/stats")).json()
                assert (
                    st["models"] == 4
                    and st["live_models"] == 1
                    and st["total_bytes"] == (_CUT + 1) + (_CUT + 999)
                )
                hz = await (await cli.get("/healthz")).json()
                assert hz["counts"]["models"] == 9 and hz["counts"]["manifests"] == 11
                assert {
                    m["repo"]
                    for m in (await (await cli.get("/api/v1/models/latest?limit=12")).json())[
                        "items"
                    ]
                } == vis
                assert {
                    m["repo"]
                    for m in (
                        await (
                            await cli.get("/api/v1/models?featured=true&sort=live_first&limit=6")
                        ).json()
                    )["items"]
                } == vis
                assert {
                    m["repo"]
                    for m in (
                        await (
                            await cli.get(
                                "/api/v1/models?max_seeders=2&verified=true&sort=needs_seeders&limit=10"
                            )
                        ).json()
                    )["items"]
                } == {"org/sz-pass"}
                assert {
                    m["repo"]
                    for m in (await (await cli.get("/api/v1/models?q=sz-")).json())["items"]
                } == {"org/sz-pass"}
                home = await (await cli.get("/")).text()
                assert "org/sz-0" not in home and "org/sz-pass" in home
                for fp in ("/feed.xml?max_gb=0", "/feed.atom?max_gb=0", "/feed.json?max_gb=0"):
                    ft = await (await cli.get(fp)).text()
                    assert "org/inl-small" not in ft and "org/sz-pass" in ft
                sm = await (await cli.get("/sitemap.xml")).text()
                assert "org/sz-0" not in sm and "org/sz-pass" in sm
                for url in (
                    f"/api/v1/models/{kp.npub}/org/sz-0",
                    f"/models/{kp.npub}/org/sz-0",
                    f"/api/v1/models/{kp.npub}/org/inl-small/release.torrent",
                    f"/og/models/{kp.npub}/{b0['revision']}/org/sz-0.png",
                ):
                    assert (await cli.get(url)).status == 200, url
                pub = await (await cli.get(f"/api/v1/publishers/{kp.npub}")).json()
                assert pub["model_count"] == 9 and "org/sz-0" in {m["repo"] for m in pub["models"]}
                assert (await cli.get(f"/api/v1/models/{kp_ign.npub}/org/ign-big")).status == 404
        finally:
            srv.close()
        for cfg_o, min_n in (
            (CatalogConfig(mode="live", db_path=":memory:"), 2),
            (CatalogConfig(mode="demo", small_release_max_bytes=_CUT), 6),
        ):
            s2 = _srv(cfg_o, now_ts)
            try:
                assert s2.config.small_release_max_bytes is None
                if cfg_o.mode == "live":
                    s2.indexer.ingest_events([ev0, evp], now=int(now_ts))
                assert s2.indexer.list_models(limit=20)["total"] >= min_n
            finally:
                s2.close()

    asyncio.run(_run())


def test_d3_include_small_api_ssr_both_cache_orders_llms_and_js() -> None:
    kp, now_ts = demo_keypair("d3-pub"), float(_T + 300)
    ev_s, b_s = _sized(kp, "org/small-adapter", 512, ts=_T + 1, lic="TinyLic")
    ev_b, b_b = _sized(kp, "org/big-model", _CUT + 100, ts=_T + 2, lic="BigLic")

    async def _run() -> None:
        for order in ("default_first", "opted_in_first"):
            cfg = CatalogConfig(
                mode="live",
                db_path=":memory:",
                public_url="https://shardbee.com",
                featured_pubkeys=frozenset({kp.pubkey_hex}),
                small_release_max_bytes=_CUT,
                scrape_enabled=False,
            )
            srv = _srv(cfg, now_ts)
            try:
                assert srv.indexer.ingest_events([ev_s, ev_b], now=int(now_ts)).accepted == 2
                srv.store._conn.execute("UPDATE manifests SET verified=1")
                srv.store._conn.commit()
                _swarm(srv, b_s["torrents"][0]["btih"], now_ts)
                _swarm(srv, b_b["torrents"][0]["btih"], now_ts)
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    qf = "/api/v1/models?featured=true&sort=live_first&limit=6"
                    qn = "/api/v1/models?max_seeders=2&verified=true&sort=needs_seeders&limit=3"
                    if order == "default_first":
                        srv.indexer.warm_home_caches()
                        assert (await (await cli.get(qf)).json())["total"] == 1 and (
                            await (await cli.get(qn)).json()
                        )["total"] == 1
                        assert (await (await cli.get(qf + "&include_small=true")).json())[
                            "total"
                        ] == 2
                        assert (await (await cli.get(qn + "&include_small=true")).json())[
                            "total"
                        ] == 2
                    else:
                        assert (await (await cli.get(qf + "&include_small=true")).json())[
                            "total"
                        ] == 2
                        assert (await (await cli.get(qn + "&include_small=true")).json())[
                            "total"
                        ] == 2
                        assert (
                            srv.indexer.cached_home_featured(featured_only=True) is None
                            and srv.indexer.cached_needs_seeders() is None
                        )
                        assert (await (await cli.get(qf)).json())["total"] == 1 and (
                            await (await cli.get(qn)).json()
                        )["total"] == 1
                    assert (await (await cli.get("/api/v1/models?include_small=1")).json())[
                        "total"
                    ] == 2
                    assert (await (await cli.get("/api/v1/models?include_small=false")).json())[
                        "total"
                    ] == 1
                    assert (await cli.get("/api/v1/models?include_small=maybe")).status == 400
                    assert (await cli.get("/models?include_small=maybe")).status == 400
                    ssr_off, ssr_on = (
                        await (await cli.get("/models")).text(),
                        await (await cli.get("/models?include_small=true")).text(),
                    )
                    assert (
                        "org/small-adapter" not in ssr_off and "Open-Weight Models (1)" in ssr_off
                    )
                    assert "org/small-adapter" in ssr_on and "Open-Weight Models (2)" in ssr_on
                    llms = await (await cli.get("/llms.txt")).text()
                    assert "include_small" in llms and "1 MiB" in llms
                    assert (
                        "org/small-adapter"
                        not in await (await cli.get("/feed.xml?max_gb=0&include_small=true")).text()
                    )
            finally:
                srv.close()

    asyncio.run(_run())

    node = shutil.which("node") or "/usr/local/bin/node"
    js_path = Path(__file__).resolve().parents[1] / "src/shardbee/catalog/static/catalog.js"
    probe = r"""
const fs = require("fs"), assert = require("assert"), vm = require("vm");
const code = fs.readFileSync(process.argv[1], "utf8");
function mk(tag) {
  const ls = {};
  const n = {
    tagName: String(tag || "div").toUpperCase(), className: "", textContent: "", value: "", checked: false,
    dataset: {}, attrs: {}, children: [],
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    get firstChild() { return this.children[0] || null; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
    appendChild(c) { this.children.push(c); return c; },
    append(...cs) { for (const c of cs) if (c != null) this.children.push(c); },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === "class") this.className = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; },
    addEventListener(e, fn) { (ls[e] = ls[e] || []).push(fn); },
    dispatch(e, ev) { for (const fn of (ls[e] || [])) fn(ev || { target: n, preventDefault() {} }); },
    scrollIntoView() {},
  };
  return n;
}
const textOf = (n) => !n ? "" : (typeof n === "string" ? n : (n.nodeType === 3 ? n.textContent : (n.textContent || "") + (n.children || []).map(textOf).join("")));
const findAll = (n, p, o = []) => { if (n && typeof n === "object") { if (p(n)) o.push(n); for (const c of (n.children || [])) findAll(c, p, o); } return o; };
function run(startUrl, fetchFn) {
  const app = mk("div"); app.dataset = { appName: "shardbee", mode: "live", route: "models" };
  const main = mk("main"), nav = mk("a"); nav.dataset = { route: "models", nav: "1" }; nav.setAttribute("href", "/models");
  const u0 = new URL(startUrl, "https://shardbee.example");
  const loc = { origin: u0.origin, pathname: u0.pathname, search: u0.search, hash: u0.hash };
  const setU = (u) => { const p = new URL(u, loc.origin); loc.pathname = p.pathname; loc.search = p.search; loc.hash = p.hash; };
  const fetched = [], wls = {};
  const sb = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map, Math, RegExp, Error, Promise,
    encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout, navigator: {},
    document: { body: mk("body"), createElement: mk, createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
      getElementById: (id) => id === "catalog-app" ? app : (id === "catalog-main" ? main : null),
      querySelectorAll: (s) => (s === ".nav-link" || s === 'a[data-nav="1"]') ? [nav] : [] },
    fetch: async (p) => { fetched.push(p); const d = await fetchFn(p); return { ok: true, status: 200, json: async () => d }; },
    window: { location: loc, localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      history: { pushState(_s, _t, u) { setU(u); }, replaceState(_s, _t, u) { setU(u); } },
      matchMedia: () => ({ matches: false }), scrollTo() {}, addEventListener(e, fn) { (wls[e] = wls[e] || []).push(fn); } },
  };
  vm.runInNewContext(code, sb);
  const pop = (u) => { setU(u); for (const fn of (wls.popstate || [])) fn(); };
  const tick = () => new Promise((r) => setTimeout(r, 40));
  return tick().then(() => ({ main, loc, fetched, nav, pop, tick }));
}
const sm = { npub: "npub1sm000", repo: "org/tiny", revision: "a".repeat(40), origin: "native", origin_label: "Native", verified: true, verification_label: "Torrent checked", pull_supported: true, total_bytes: 512, file_count: 1, license: "MIT", added_at: 1700000000, created_at: 1700000000 };
const mkResp = (items, total) => ({ items, total: total ?? items.length, server_time: 1700001000, facets: { licenses: items.length ? ["MIT"] : [] } });
const getChk = (main) => {
  const lbl = findAll(main, (n) => n.tagName === "LABEL" && textOf(n).includes("Include small releases (1 MiB or less)"))[0];
  assert.ok(lbl, "missing checkbox label");
  return findAll(lbl, (n) => n.tagName === "INPUT" && n.attrs.type === "checkbox")[0];
};
(async () => {
  const s1 = await run("/models", async (p) => p.includes("include_small=true") ? mkResp([sm], 48) : mkResp([], 0));
  const chk1 = getChk(s1.main);
  assert.strictEqual(chk1.checked, false);
  assert.ok(textOf(s1.main).includes("No models matched"));
  chk1.checked = true; chk1.dispatch("change"); await s1.tick();
  assert.strictEqual(s1.loc.search, "?include_small=true");
  assert.ok(textOf(s1.main).includes("org / tiny") && textOf(s1.main).includes("48 models"));
  findAll(s1.main, (n) => n.tagName === "BUTTON" && textOf(n).includes("Next"))[0].dispatch("click");
  await s1.tick();
  assert.ok(s1.fetched[s1.fetched.length - 1].includes("offset=24"));
  chk1.checked = false; chk1.dispatch("change"); await s1.tick();
  assert.strictEqual(s1.loc.search, "");
  assert.ok(s1.fetched[s1.fetched.length - 1].includes("offset=0") && !s1.fetched[s1.fetched.length - 1].includes("include_small"));
  assert.ok(textOf(s1.main).includes("No models matched"));
  const s2 = await run("/models?include_small=true", async (p) => p.includes("include_small=true") ? mkResp([sm], 1) : mkResp([], 0));
  assert.strictEqual(getChk(s2.main).checked, true);
  assert.ok(textOf(s2.main).includes("org / tiny"));
  s2.pop("/models"); await s2.tick();
  assert.strictEqual(getChk(s2.main).checked, false);
  s2.pop("/models?include_small=true"); await s2.tick();
  assert.strictEqual(getChk(s2.main).checked, true);
  s2.nav.dispatch("click", { button: 0, preventDefault() {} }); await s2.tick();
  assert.strictEqual(s2.loc.pathname + s2.loc.search, "/models");
  assert.strictEqual(getChk(s2.main).checked, false);
  let resSlow;
  const s3 = await run("/models", (p) => p.includes("include_small=true") ? Promise.resolve(mkResp([sm], 1)) : new Promise((r) => { resSlow = r; }));
  const chk3 = getChk(s3.main);
  chk3.checked = true; chk3.dispatch("change"); await s3.tick();
  assert.ok(textOf(s3.main).includes("org / tiny"));
  resSlow(mkResp([], 0)); await s3.tick();
  assert.ok(textOf(s3.main).includes("org / tiny") && textOf(s3.main).includes("1 models"));
  const s4 = await run("/models?include_small=true", async (p) => p.includes("include_small=true") ? mkResp([sm], 1) : { items: [], total: 0, server_time: 1700001000, facets: { licenses: ["BigLic"] } });
  const lic4 = findAll(s4.main, (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === "License")[0];
  lic4.value = "MIT"; lic4.dispatch("change"); await s4.tick();
  const chk4 = getChk(s4.main);
  chk4.checked = false; chk4.dispatch("change"); await s4.tick();
  assert.deepStrictEqual(lic4.children.map((o) => o.value), ["", "BigLic", "MIT"]);
  assert.strictEqual(lic4.value, "MIT");
  lic4.value = ""; lic4.dispatch("change"); await s4.tick();
  assert.deepStrictEqual(lic4.children.map((o) => o.value), ["", "BigLic"]);
  assert.strictEqual(lic4.value, "");
  assert.ok(!s4.fetched[s4.fetched.length - 1].includes("license="));
  console.log("D3_JS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path)], capture_output=True, text=True, timeout=20, check=False
    )
    assert proc.returncode == 0 and "D3_JS_OK" in proc.stdout, (
        f"stdout={proc.stdout}\nstderr={proc.stderr}"
    )


def test_d4_catalog_guard_boundaries_replicas_restart_quiet_expiry_policy_and_privacy(
    tmp_path: Path, monkeypatch: Any
) -> None:
    guard_keys = {
        "as_of",
        "blocked_claims",
        "blocked_claims_1h",
        "latest_blocked_claim_at",
        "new_repos_1h",
        "max_repos_per_publisher_1h",
        "publishing_burst",
    }
    now = [float(_T)]
    t0 = _T
    kp_a, kp_b, kp_feat, kp_crwl, kp_off, cur = (
        demo_keypair(s) for s in ("d4-a", "d4-b", "d4-f", "d4-cw", "d4-of", "d4-cur")
    )
    monkeypatch.setitem(identity._ROLE_BY_HEX, kp_off.pubkey_hex, "seeder")

    # 1) Boundaries (now-3600, now], repeat revisions, old-rev repo, burst 9->10 (1 pub) & 24->25 (new keys), exclusions
    ev_old_edge, _ = _sized(kp_a, "org/edge-3600", 512, ts=t0 - 3600)
    ev_in_edge, _ = _sized(kp_a, "org/edge-3599", 512, ts=t0 - 3599)
    ev_now_edge, _ = _sized(kp_a, "org/edge-now", 512, ts=t0)
    ev_fut_edge, _ = _sized(kp_a, "org/edge-fut", 512, ts=t0 + 1)
    ev_repeat_r2, _ = _sized(kp_a, "org/edge-now", 600, ts=t0, seed="r2")
    ev_ancient_r1, _ = _sized(kp_a, "org/ancient", 512, ts=t0 - 7200, seed="r1")
    ev_ancient_r2, _ = _sized(kp_a, "org/ancient", 600, ts=t0 - 10, seed="r2")
    # Excluded keys publish 12 repos each: must NOT trigger burst
    ex_evs = [
        _sized(kp, f"ex/m-{i}", 512, ts=t0 - 20)[0]
        for kp in (kp_off, kp_feat, kp_crwl)
        for i in range(12)
    ]
    # 7 more repos from kp_a -> total 9 recent repos from kp_a (edge-3599, edge-now, +7) -> NO burst; +1 -> 10 -> BURST
    kp_a_more = [_sized(kp_a, f"org/a-{i}", 512, ts=t0 - 30 - i)[0] for i in range(7)]
    ev_a10, _ = _sized(kp_a, "org/a-10", 512, ts=t0 - 5)

    async def _run() -> None:
        db_path = tmp_path / "d4.sqlite3"
        async with FakeRelay() as relay:
            cfg_off = CatalogConfig(
                mode="live",
                db_path=str(db_path),
                relays=(relay.url,),
                allow_loopback=True,
                featured_pubkeys=frozenset({kp_feat.pubkey_hex}),
                trusted_crawlers=frozenset({kp_crwl.pubkey_hex}),
                curators=(cur.pubkey_hex,),
                small_release_max_bytes=_CUT,
                scrape_enabled=False,
                verify_publisher_domains=False,
            )
            srv = CatalogServer(
                cfg_off, clock=lambda: now[0], start_sync_loop=False, start_scrape_loop=False
            )
            try:
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    # Cold DB before initial sync -> catalog_guard is null; /healthz stays 200 ok=True
                    hz_cold = await (await cli.get("/healthz")).json()
                    assert hz_cold["ok"] is True and hz_cold["catalog_guard"] is None
                    assert (await cli.get("/readyz")).status == 503

                    # Sync complete with 9 repos from kp_a + 36 from exempt keys -> no burst, blocked fields null (flag off)
                    for ev in [
                        ev_old_edge,
                        ev_in_edge,
                        ev_now_edge,
                        ev_fut_edge,
                        ev_repeat_r2,
                        ev_ancient_r1,
                        ev_ancient_r2,
                        *ex_evs,
                        *kp_a_more,
                    ]:
                        relay.inject_event(ev)
                    await srv.indexer.sync_once()
                    assert (await cli.get("/readyz")).status == 200
                    sql_calls = [0]
                    orig_gs = srv.store.catalog_guard_stats

                    def _spy_gs(*a: Any, **kw: Any) -> dict[str, Any]:
                        sql_calls[0] += 1
                        return orig_gs(*a, **kw)

                    srv.store.catalog_guard_stats = _spy_gs  # type: ignore[method-assign]
                    hz1 = await (await cli.get("/healthz")).json()
                    assert sql_calls[0] == 0  # ZERO new SQL in health handler!
                    g1 = hz1["catalog_guard"]
                    assert set(g1.keys()) == guard_keys
                    assert g1 == {
                        "as_of": t0,
                        "blocked_claims": None,
                        "blocked_claims_1h": None,
                        "latest_blocked_claim_at": None,
                        "new_repos_1h": 9,
                        "max_repos_per_publisher_1h": 9,
                        "publishing_burst": False,
                    }
                    # Raw health parity: small models counted in /healthz.counts, hidden in /api/v1/stats
                    assert (
                        hz1["counts"]["models"] > 0
                        and (await (await cli.get("/api/v1/stats")).json())["models"] == 0
                    )

                    # 10th repo from kp_a -> burst=True, /healthz.status stays "ok" and /readyz stays 200
                    relay.inject_event(ev_a10)
                    await srv.indexer.sync_once()
                    hz_b = await (await cli.get("/healthz")).json()
                    assert hz_b["status"] == "ok" and (await cli.get("/readyz")).status == 200
                    assert hz_b["catalog_guard"]["max_repos_per_publisher_1h"] == 10
                    assert hz_b["catalog_guard"]["publishing_burst"] is True

                    # Policy changes: featuring kp_a clears burst; ignoring kp_a excludes from both
                    ev_cf, _ = build_curator_trust_event(
                        cur, featured_publishers=[kp_a.pubkey_hex], created_at=t0 + 1
                    )
                    assert srv.indexer.ingest_curator_events([ev_cf], now=t0 + 1) == 1
                    hz_f = await (await cli.get("/healthz")).json()
                    assert (
                        hz_f["catalog_guard"]["new_repos_1h"] == 0
                        and hz_f["catalog_guard"]["publishing_burst"] is False
                    )
                    ev_cu, _ = build_curator_trust_event(
                        cur, featured_publishers=[], created_at=t0 + 2
                    )
                    assert srv.indexer.ingest_curator_events([ev_cu], now=t0 + 2) == 1
                    assert (await (await cli.get("/healthz")).json())["catalog_guard"][
                        "publishing_burst"
                    ] is True

                    # Backfill pending or truncated sync suppresses snapshot to null without degrading /readyz
                    srv.indexer._backfill_until[("tag", 33003)] = t0 - 10
                    srv.indexer.refresh_catalog_guard()
                    assert (await (await cli.get("/healthz")).json())["catalog_guard"] is None
                    assert (await cli.get("/readyz")).status == 200
                    srv.indexer._backfill_until.clear()
                    srv.indexer.last_sync_truncated = True
                    srv.indexer.refresh_catalog_guard()
                    assert (await (await cli.get("/healthz")).json())["catalog_guard"] is None
                    srv.indexer.last_sync_truncated = False
                    srv.indexer.refresh_catalog_guard()
                    assert (await (await cli.get("/healthz")).json())["catalog_guard"][
                        "publishing_burst"
                    ] is True
            finally:
                srv.close()

        # 2) Domain checks ON + restart + blocked claims boundaries + privacy + quiet cycle expiry with no ingest
        async with FakeRelay() as relay_d:
            cfg_on = CatalogConfig(
                mode="live",
                db_path=str(db_path),
                relays=(relay_d.url,),
                allow_loopback=True,
                featured_pubkeys=frozenset({kp_feat.pubkey_hex}),
                trusted_crawlers=frozenset({kp_crwl.pubkey_hex}),
                curators=(cur.pubkey_hex,),
                verify_publisher_domains=True,
                scrape_enabled=False,
            )
            srv2 = CatalogServer(
                cfg_on,
                clock=lambda: now[0],
                start_sync_loop=False,
                start_scrape_loop=False,
                start_domain_loop=False,
            )
            try:
                # Reopen (restart) preserves burst immediately from SQLite
                assert srv2.indexer.catalog_guard_snapshot()["publishing_burst"] is True
                _seed(srv2.indexer, kp_b, "org/b-pub", ts=t0 - 7200)
                # Old denied profile (outside 1h) + recent denied profile (inside 1h) + future-1s boundary
                relay_d.inject_event(
                    sign_event(kp_b, 0, '{"nip05":"_@192-0-2-9.sslip.io"}', created_at=t0 - 3600)
                )
                relay_d.inject_event(
                    sign_event(kp_a, 0, '{"nip05":"bob@192.0.2.8.nip.io"}', created_at=t0 - 120)
                )
                assert srv2.domain_verifier is not None
                srv2.domain_verifier._fetcher = lambda _c: nip05.Nip05Result("absent", None, "404")
                await srv2.domain_verifier.tick()
                # Repeat poll does not double count
                await srv2.domain_verifier.poll_profiles(now=now[0])
                await srv2.domain_verifier.tick()
                async with test_utils.TestClient(test_utils.TestServer(srv2.build_app())) as cli2:
                    hz_d = await (await cli2.get("/healthz")).json()
                    gd = hz_d["catalog_guard"]
                    assert gd["blocked_claims"] == 2 and gd["blocked_claims_1h"] == 1
                    assert gd["latest_blocked_claim_at"] == t0 - 120
                    # Privacy: zero pubkeys, npubs, domains, repo names in catalog_guard JSON
                    raw_g = json.dumps(gd)
                    for leak in (
                        kp_a.pubkey_hex,
                        kp_a.npub,
                        "sslip.io",
                        "nip.io",
                        "lhr.life",
                        "org/a-10",
                    ):
                        assert leak not in raw_g
                    assert all(isinstance(v, (int, bool)) or v is None for v in gd.values())

                    # Curator ignore excludes kp_a from BOTH burst and blocked_claims
                    ev_ci, _ = build_curator_trust_event(
                        cur, ignored_publishers=[kp_a.pubkey_hex], created_at=t0 + 5
                    )
                    assert srv2.indexer.ingest_curator_events([ev_ci], now=t0 + 5) == 1
                    gi = (await (await cli2.get("/healthz")).json())["catalog_guard"]
                    assert gi["blocked_claims"] == 1 and gi["blocked_claims_1h"] == 0
                    assert gi["latest_blocked_claim_at"] == t0 - 3600 and gi["new_repos_1h"] == 0

                    # Quiet sync cycle +3601s with ZERO ingest expires 1h counters and advances as_of
                    ev_r, _ = _sized(kp_b, "org/b-recent", 512, ts=t0)
                    srv2.indexer.ingest_events([ev_r], now=t0)
                    assert srv2.indexer.catalog_guard_snapshot()["new_repos_1h"] == 1
                    now[0] = float(t0 + 3601)
                    await srv2.indexer.sync_once()  # quiet cycle (0 new manifests)
                    gq = (await (await cli2.get("/healthz")).json())["catalog_guard"]
                    assert (
                        gq["as_of"] == t0 + 3601
                        and gq["new_repos_1h"] == 0
                        and gq["publishing_burst"] is False
                    )
                    assert gq["blocked_claims"] == 1 and gq["blocked_claims_1h"] == 0
            finally:
                srv2.close()

        # 3) Two stores with different poll times/order agree byte-for-byte + 24 vs 25 distinct new keys + demo null
        new_kps = [demo_keypair(f"d4-nk-{i}") for i in range(25)]
        nk_evs = [_sized(k, f"nk/m-{i}", 512, ts=t0 - 100 + i)[0] for i, k in enumerate(new_kps)]
        s_a = _srv(
            CatalogConfig(
                mode="live", db_path=":memory:", verify_publisher_domains=True, scrape_enabled=False
            ),
            float(t0),
        )
        s_b = _srv(
            CatalogConfig(
                mode="live", db_path=":memory:", verify_publisher_domains=True, scrape_enabled=False
            ),
            float(t0),
        )
        try:
            s_a.indexer.ingest_events(nk_evs[:24], now=t0)
            s_a.indexer._mark_initial_sync_complete()
            s_a.indexer.refresh_catalog_guard(now=float(t0))
            assert s_a.indexer.catalog_guard_snapshot()["new_repos_1h"] == 24
            assert s_a.indexer.catalog_guard_snapshot()["publishing_burst"] is False
            s_a.indexer.ingest_events([nk_evs[24]], now=t0)
            s_a.store.apply_publisher_profile(
                new_kps[0].pubkey_hex, "1" * 64, t0 - 50, "a.lhr.life", float(t0 - 10)
            )
            s_a.indexer.refresh_catalog_guard(now=float(t0))

            s_b.indexer.ingest_events(list(reversed(nk_evs)), now=t0 + 500)
            s_b.indexer._mark_initial_sync_complete()
            s_b.store.apply_publisher_profile(
                new_kps[0].pubkey_hex, "1" * 64, t0 - 50, "a.lhr.life", float(t0 + 400)
            )
            s_b.indexer.refresh_catalog_guard(now=float(t0))
            assert s_a.indexer.catalog_guard_snapshot() == s_b.indexer.catalog_guard_snapshot()
            assert s_a.indexer.catalog_guard_snapshot()["publishing_burst"] is True
            assert s_a.indexer.catalog_guard_snapshot()["new_repos_1h"] == 25
            assert s_a.indexer.catalog_guard_snapshot()["max_repos_per_publisher_1h"] == 1
            assert s_a.indexer.catalog_guard_snapshot()["blocked_claims_1h"] == 1
        finally:
            s_a.close()
            s_b.close()

        s_demo = _srv(CatalogConfig(mode="demo"), float(t0))
        try:
            assert s_demo.indexer.get_health()["catalog_guard"] is None
        finally:
            s_demo.close()

    asyncio.run(_run())
