"""Commit 3 tests: publisher_domains storage, DomainVerifier, overlay block, restart & CLI flag."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Self

import aiohttp
import pytest
from aiohttp import web

from shardbee import cli as main_cli
from shardbee import constants, egress, net, nip05
from shardbee.catalog import cli as catalog_cli
from shardbee.catalog import identity
from shardbee.catalog.demo import _make_gguf, _make_json, _pack_model, demo_keypair
from shardbee.catalog.domains import (
    FETCH_CONCURRENCY,
    FETCH_TIMEOUT_S,
    GRACE_S,
    PROFILE_POLL_S,
    RECHECK_S,
    RETRY_FAST_FOR_S,
    RETRY_S,
    DomainVerifier,
)
from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer, open_catalog_store
from shardbee.catalog.server import CatalogServer
from shardbee.constants import PRIMARY_NOSTR_RELAY
from shardbee.manifest import build_refs_event
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair, decode_nip19
from tests.fakes.relay import FakeRelay

REPO_ROOT = Path(__file__).resolve().parents[1]
_BASE_TS = 1_750_000_000


def _seed_publisher(idx: CatalogIndexer, kp: KeyPair, repo: str, *, created_at: int) -> None:
    ev, body = _pack_model(
        kp,
        repo=repo,
        lic="Apache-2.0",
        files_map={
            "model.gguf": _make_gguf(repo),
            "config.json": _make_json({"repo": repo}),
        },
        created_at=created_at,
        label=repo,
        summary=f"Test model {repo}",
        inline=True,
    )
    ref_ev = build_refs_event(kp, repo, {"main": body["revision"]}, created_at=created_at)
    res = idx.ingest_events([ev, ref_ev], now=created_at + 10)
    assert res.accepted == 2
    idx._mark_initial_sync_complete()


class _IgnoreUntilRelay:
    """Loopback relay that ignores the `until` filter and returns ALL stored events for authors."""

    def __init__(self, events: list[Event]) -> None:
        self._events = list(events)
        self._runner: web.AppRunner | None = None
        self.port: int = 0
        self.req_count: int = 0

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}"

    async def _handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type != aiohttp.WSMsgType.TEXT:
                continue
            frame = json.loads(msg.data)
            if isinstance(frame, list) and frame and frame[0] == "REQ":
                self.req_count += 1
                sub_id = str(frame[1])
                for ev in self._events:
                    await ws.send_json(["EVENT", sub_id, ev.to_dict()])
                await ws.send_json(["EOSE", sub_id])
        return ws

    async def __aenter__(self) -> Self:
        app = web.Application()
        app.router.add_get("/", self._handle_ws)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        sockets = site._server.sockets  # type: ignore[union-attr]
        self.port = sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._runner is not None:
            await self._runner.cleanup()


class _TruncatingRelay:
    """Loopback relay that sends an oversized frame to force RelayPool truncation."""

    def __init__(self, events: list[Event]) -> None:
        self._events = list(events)
        self._runner: web.AppRunner | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}"

    async def _handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type != aiohttp.WSMsgType.TEXT:
                continue
            frame = json.loads(msg.data)
            if isinstance(frame, list) and frame and frame[0] == "REQ":
                sub_id = str(frame[1])
                for ev in self._events:
                    await ws.send_json(["EVENT", sub_id, ev.to_dict()])
                await ws.send_str(json.dumps(["NOTICE", sub_id, "x" * (300 * 1024)]))
                await ws.send_json(["EOSE", sub_id])
        return ws

    async def __aenter__(self) -> Self:
        app = web.Application()
        app.router.add_get("/", self._handle_ws)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        sockets = site._server.sockets  # type: ignore[union-attr]
        self.port = sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._runner is not None:
            await self._runner.cleanup()


def test_claim_badge_recheck_removal_key_change_and_24h_expiry() -> None:
    kp1 = demo_keypair("dom-lifecycle-1")
    kp2 = demo_keypair("dom-lifecycle-2")
    now = [float(_BASE_TS)]

    fetch_map: dict[str, nip05.Nip05Result] = {
        "example.org": nip05.Nip05Result("found", kp1.pubkey_hex, "ok")
    }
    fetch_calls: list[str] = []

    def _fake_fetch(domain: str) -> nip05.Nip05Result:
        fetch_calls.append(domain)
        return fetch_map.get(domain, nip05.Nip05Result("absent", None, "HTTP 404"))

    async def _run() -> None:
        async with FakeRelay() as relay:
            store = open_catalog_store(":memory:", mode="live")
            cfg = CatalogConfig(
                mode="live",
                relays=(relay.url,),
                allow_loopback=True,
                verify_publisher_domains=True,
            )
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            _seed_publisher(idx, kp1, "org/model-1", created_at=_BASE_TS - 100)
            _seed_publisher(idx, kp2, "org/model-2", created_at=_BASE_TS - 100)

            verifier = DomainVerifier(store, idx, cfg, clock=lambda: now[0], fetcher=_fake_fetch)
            try:
                # 1. Both keys claim example.org -> ONE fetch settles both; only kp1 earns badge
                relay.inject_event(
                    sign_event(kp1, 0, json.dumps({"nip05": "_@example.org"}), created_at=_BASE_TS)
                )
                relay.inject_event(
                    sign_event(kp2, 0, json.dumps({"nip05": "_@example.org"}), created_at=_BASE_TS)
                )
                await verifier.tick()
                assert fetch_calls == ["example.org"]
                assert idx.verified_domain_for(kp1.pubkey_hex) == "example.org"
                assert idx.verified_domain_for(kp2.pubkey_hex) is None

                # 2. Before 12h (at +6h): no recheck for kp1, kp2 retries hourly
                now[0] += RETRY_S
                fetch_calls.clear()
                await verifier.tick()
                assert fetch_calls == ["example.org"]  # due because of kp2 hourly retry
                assert idx.verified_domain_for(kp1.pubkey_hex) == "example.org"

                # Remove kp2 from the catalog so we can test kp1's exact 12h recheck and 24h transient grace cleanly
                store.purge_publishers([kp2.pubkey_hex])
                now[0] = float(_BASE_TS + RETRY_S + 100)
                fetch_calls.clear()
                await verifier.tick()
                assert fetch_calls == []  # kp1 not due yet (next_check at _BASE_TS + RETRY_S + 12h)

                # 3. At +12h after last_ok_at: recheck fires; transient error keeps badge inside 24h
                last_ok = float(_BASE_TS + RETRY_S)
                now[0] = last_ok + RECHECK_S
                fetch_map["example.org"] = nip05.Nip05Result("transient", None, "HTTP 503")
                await verifier.tick()
                assert fetch_calls == ["example.org"]
                assert idx.verified_domain_for(kp1.pubkey_hex) == "example.org"

                # 4. At +23h59m: badge still alive within 24h grace
                now[0] = last_ok + GRACE_S - 60
                await verifier.refresh_verified()
                assert idx.verified_domain_for(kp1.pubkey_hex) == "example.org"

                # 5. At +24h: badge expires on tick!
                now[0] = last_ok + GRACE_S
                await verifier.tick()
                assert idx.verified_domain_for(kp1.pubkey_hex) is None

                # 6. Site recovers -> badge returns; then key changes on site -> badge removed at once
                now[0] += RECHECK_S
                fetch_map["example.org"] = nip05.Nip05Result("found", kp1.pubkey_hex, "ok")
                await verifier.tick()
                assert idx.verified_domain_for(kp1.pubkey_hex) == "example.org"

                now[0] += RECHECK_S
                fetch_map["example.org"] = nip05.Nip05Result("found", kp2.pubkey_hex, "ok")
                await verifier.tick()
                assert idx.verified_domain_for(kp1.pubkey_hex) is None

                # 7. Site restores kp1 -> verified; then publisher removes nip05 in newer profile
                now[0] += RETRY_S
                fetch_map["example.org"] = nip05.Nip05Result("found", kp1.pubkey_hex, "ok")
                await verifier.tick()
                assert idx.verified_domain_for(kp1.pubkey_hex) == "example.org"

                rem_ts = int(now[0]) + 10
                now[0] = float(rem_ts + PROFILE_POLL_S)
                relay.inject_event(
                    sign_event(kp1, 0, json.dumps({"name": "NoDomain"}), created_at=rem_ts)
                )
                await verifier.tick()
                assert idx.verified_domain_for(kp1.pubkey_hex) is None

                # 8. Older profile CANNOT restore removed claim
                older_ev = sign_event(
                    kp1, 0, json.dumps({"nip05": "_@example.org"}), created_at=rem_ts - 5
                )
                assert (
                    store.apply_publisher_profile(
                        kp1.pubkey_hex, older_ev.id, older_ev.created_at, "example.org", now[0]
                    )
                    is False
                )
                assert store.due_publisher_domains(now[0] + 100_000, 20) == []
            finally:
                verifier.close()
                store.close()

    asyncio.run(_run())


def test_retry_schedule_hourly_to_12hourly_and_mid_fetch_claim_change() -> None:
    kp = demo_keypair("dom-retry")
    store = open_catalog_store(":memory:", mode="live")
    try:
        t0 = float(_BASE_TS)
        assert store.apply_publisher_profile(kp.pubkey_hex, "a" * 64, _BASE_TS, "retry.example", t0)

        # Fresh unverified claim -> hourly retries while < 24h old
        store.record_domain_result("retry.example", "absent", None, t0)
        assert store.due_publisher_domains(t0 + RETRY_S - 1, 10) == []
        assert store.due_publisher_domains(t0 + RETRY_S, 10) == ["retry.example"]

        # Once claim is >= 24h old and never verified -> 12h retry
        t_old = t0 + RETRY_FAST_FOR_S
        store.record_domain_result("retry.example", "absent", None, t_old)
        assert store.due_publisher_domains(t_old + RETRY_S, 10) == []
        assert store.due_publisher_domains(t_old + RECHECK_S - 1, 10) == []
        assert store.due_publisher_domains(t_old + RECHECK_S, 10) == ["retry.example"]

        # Verify at t_ok, then transient failure past 24h expiry -> badge expired, still retries hourly
        t_ok = t_old + RECHECK_S
        store.record_domain_result("retry.example", "found", kp.pubkey_hex, t_ok)
        assert store.verified_publisher_domains(t_ok) == {kp.pubkey_hex: "retry.example"}

        t_exp = t_ok + GRACE_S + 10
        store.record_domain_result("retry.example", "transient", None, t_exp)
        assert store.verified_publisher_domains(t_exp) == {}
        assert store.due_publisher_domains(t_exp + RETRY_S, 10) == ["retry.example"]

        # Then absent -> resets claim_since so hourly for 24h, then 12h
        t_lost = t_ok + 5 * 86_400
        store.record_domain_result("retry.example", "absent", None, t_lost)
        assert store.verified_publisher_domains(t_lost) == {}
        assert store.due_publisher_domains(t_lost + RETRY_S, 10) == ["retry.example"]

        # After 24h past t_lost -> drops back to 12h retry
        t_after24 = t_lost + RETRY_FAST_FOR_S
        store.record_domain_result("retry.example", "absent", None, t_after24)
        assert store.due_publisher_domains(t_after24 + RETRY_S, 10) == []
        assert store.due_publisher_domains(t_after24 + RECHECK_S, 10) == ["retry.example"]

        # Mid-fetch claim change: result for old domain MUST NOT touch row with new claim
        t_chg = t_after24 + 100
        assert store.apply_publisher_profile(
            kp.pubkey_hex, "b" * 64, _BASE_TS + 10, "new.example", t_chg
        )
        updated = store.record_domain_result("retry.example", "found", kp.pubkey_hex, t_chg + 5)
        assert updated == 0
        assert store.verified_publisher_domains(t_chg + 5) == {}
        assert store.due_publisher_domains(t_chg + 5, 10) == ["new.example"]
    finally:
        store.close()


def test_future_dated_profile_and_truncated_or_empty_read() -> None:
    kp = demo_keypair("dom-future-trunc")
    now = [float(_BASE_TS)]

    valid_ev = sign_event(kp, 0, json.dumps({"nip05": "_@valid.example"}), created_at=_BASE_TS - 10)
    future_ev = sign_event(
        kp, 0, json.dumps({"nip05": "_@evil-future.example"}), created_at=_BASE_TS + 3600
    )
    newer_ev = sign_event(
        kp, 0, json.dumps({"nip05": "_@should-not-apply.example"}), created_at=_BASE_TS
    )

    async def _run() -> None:
        # 1. Relay ignores `until` and returns future_ev + valid_ev -> RelayPool drops future_ev, keeps valid_ev
        async with _IgnoreUntilRelay([future_ev, valid_ev]) as r_fut:
            store = open_catalog_store(":memory:", mode="live")
            cfg = CatalogConfig(
                mode="live",
                relays=(r_fut.url,),
                allow_loopback=True,
                verify_publisher_domains=True,
            )
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            _seed_publisher(idx, kp, "org/fut", created_at=_BASE_TS - 100)
            v = DomainVerifier(store, idx, cfg, clock=lambda: now[0])
            try:
                await v.poll_profiles(now=now[0])
                assert store.due_publisher_domains(now[0], 10) == ["valid.example"]
            finally:
                v.close()

            # 2. Truncated profile read keeps stored row untouched
            async with _TruncatingRelay([newer_ev]) as r_trunc:
                cfg_t = CatalogConfig(
                    mode="live",
                    relays=(r_trunc.url,),
                    allow_loopback=True,
                    verify_publisher_domains=True,
                )
                vt = DomainVerifier(store, idx, cfg_t, clock=lambda: now[0])
                try:
                    await vt.poll_profiles(now=now[0] + PROFILE_POLL_S)
                    assert store.due_publisher_domains(now[0] + PROFILE_POLL_S, 10) == [
                        "valid.example"
                    ]
                finally:
                    vt.close()

            # 3. Empty profile read keeps stored row untouched
            async with FakeRelay() as r_empty:
                cfg_e = CatalogConfig(
                    mode="live",
                    relays=(r_empty.url,),
                    allow_loopback=True,
                    verify_publisher_domains=True,
                )
                ve = DomainVerifier(store, idx, cfg_e, clock=lambda: now[0])
                try:
                    await ve.poll_profiles(now=now[0] + 2 * PROFILE_POLL_S)
                    assert store.due_publisher_domains(now[0] + 2 * PROFILE_POLL_S, 10) == [
                        "valid.example"
                    ]
                finally:
                    ve.close()
            store.close()

    asyncio.run(_run())


def test_blocked_lookup_timeout_keeps_slot_and_discards_late_result() -> None:
    assert egress.RPC_DEADLINE_S == 6.0
    assert egress.REMOTE_BUDGET_S == 4.5
    assert FETCH_TIMEOUT_S > egress.RPC_DEADLINE_S
    kp = demo_keypair("dom-blocked")
    now = [float(_BASE_TS)]
    release = threading.Event()
    started = threading.Event()
    call_count = [0]

    def _blocking_fetch(domain: str) -> nip05.Nip05Result:
        call_count[0] += 1
        started.set()
        release.wait(timeout=5.0)
        return nip05.Nip05Result("found", kp.pubkey_hex, "late-ok")

    async def _run() -> None:
        store = open_catalog_store(":memory:", mode="live")
        cfg = CatalogConfig(mode="live", verify_publisher_domains=True)
        idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
        _seed_publisher(idx, kp, "org/blocked", created_at=_BASE_TS - 10)
        store.apply_publisher_profile(kp.pubkey_hex, "a" * 64, _BASE_TS, "stuck.example", now[0])

        v = DomainVerifier(
            store, idx, cfg, clock=lambda: now[0], fetcher=_blocking_fetch, fetch_timeout_s=0.15
        )
        try:
            await v.check_due_domains(now=now[0])
            assert started.is_set()
            assert call_count[0] == 1
            assert "stuck.example" in v.inflight_domains
            assert v.active_slots == 1
            assert store.verified_publisher_domains(now[0]) == {}

            # Even if due again later, an in-flight domain MUST NOT be fetched twice
            now[0] += RETRY_S + 10
            await v.check_due_domains(now=now[0])
            assert call_count[0] == 1

            # Release the stuck thread: slot clears, late "found" result is discarded!
            release.set()
            for _ in range(50):
                if v.active_slots == 0:
                    break
                await asyncio.sleep(0.02)
            assert v.active_slots == 0
            assert "stuck.example" not in v.inflight_domains
            assert store.verified_publisher_domains(now[0]) == {}
        finally:
            release.set()
            v.close()
            store.close()

    asyncio.run(_run())


def test_official_ignored_and_refused_domains_never_fetch() -> None:
    kp_ok = demo_keypair("dom-normal")
    kp_ign = demo_keypair("dom-ignored")
    kp_off = demo_keypair("dom-official-fake")
    seeder_hex = decode_nip19(identity.SEEDER_NPUB)[1].lower()
    now = [float(_BASE_TS)]
    fetched: list[str] = []

    def _spy_fetch(domain: str) -> nip05.Nip05Result:
        fetched.append(domain)
        return nip05.Nip05Result("found", kp_ok.pubkey_hex, "ok")

    async def _run() -> None:
        async with FakeRelay() as relay:
            store = open_catalog_store(":memory:", mode="live")
            cfg = CatalogConfig(
                mode="live",
                relays=(PRIMARY_NOSTR_RELAY, f"{PRIMARY_NOSTR_RELAY}:443", relay.url),
                ignored_pubkeys=frozenset({kp_ign.pubkey_hex}),
                allow_loopback=True,
                verify_publisher_domains=True,
            )
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            _seed_publisher(idx, kp_ok, "org/refused-claim", created_at=_BASE_TS - 100)
            # Claim refused shardbee domain -> parse_root_claim drops it -> no fetch
            relay.inject_event(
                sign_event(
                    kp_ok, 0, json.dumps({"nip05": "_@my-shardbee.example"}), created_at=_BASE_TS
                )
            )
            relay.inject_event(
                sign_event(
                    kp_ign, 0, json.dumps({"nip05": "_@ignored.example"}), created_at=_BASE_TS
                )
            )
            # Official key cannot get a publisher_domain even if forced
            store.apply_publisher_profile(seeder_hex, "c" * 64, _BASE_TS, "example.org", now[0])
            store.record_domain_result("example.org", "found", seeder_hex, now[0])

            v = DomainVerifier(store, idx, cfg, clock=lambda: now[0], fetcher=_spy_fetch)
            try:
                assert PRIMARY_NOSTR_RELAY not in v._poll_relays()
                assert f"{PRIMARY_NOSTR_RELAY}:443" not in v._poll_relays()
                await v.tick()
                assert fetched == []
                assert idx.verified_domain_for(kp_ok.pubkey_hex) is None
                assert idx.verified_domain_for(kp_ign.pubkey_hex) is None
                assert idx.verified_domain_for(seeder_hex) is None
                assert idx.verified_domain_for(kp_off.pubkey_hex) is None
            finally:
                v.close()
                store.close()

    asyncio.run(_run())


def test_flag_off_vs_on_restart_close_reopen_and_purge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kp = demo_keypair("dom-restart")
    db_file = tmp_path / "catalog.sqlite3"
    now = [float(_BASE_TS)]

    # Seed DB file with a verified row in publisher_domains
    with open_catalog_store(db_file, mode="live") as s:
        idx0 = CatalogIndexer(s, CatalogConfig(mode="live"), clock=lambda: now[0])
        _seed_publisher(idx0, kp, "org/restart-model", created_at=_BASE_TS - 100)
        assert s.apply_publisher_profile(kp.pubkey_hex, "d" * 64, _BASE_TS, "example.org", now[0])
        assert s.record_domain_result("example.org", "found", kp.pubkey_hex, now[0]) == 1

    # Reopen through open_catalog_store (must succeed; nip05_pins stays empty)
    with open_catalog_store(db_file, mode="live") as s_reopen:
        assert s_reopen.verified_publisher_domains(now[0]) == {kp.pubkey_hex: "example.org"}

    # 1. Flag OFF: no relay/fetch calls, no verifier, no badge even with verified row in DB
    def _no_fetch(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("fetch_name must not run when verify_publisher_domains is False")

    monkeypatch.setattr(nip05, "fetch_name", _no_fetch)
    srv_off = CatalogServer(
        CatalogConfig(
            mode="live",
            db_path=str(db_file),
            relays=(),
            scrape_enabled=False,
            verify_publisher_domains=False,
        ),
        clock=lambda: now[0],
        start_sync_loop=False,
        start_scrape_loop=False,
    )
    try:
        assert srv_off.domain_verifier is None
        assert srv_off.indexer.verified_domain_for(kp.pubkey_hex) is None
    finally:
        srv_off.close()

    # 2. Flag ON: restarted server loads stored badge at startup, and close() works without starting loop
    srv_on = CatalogServer(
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
        assert srv_on.domain_verifier is not None
        assert srv_on.indexer.verified_domain_for(kp.pubkey_hex) == "example.org"
    finally:
        srv_on.close()
        assert srv_on.domain_verifier is not None and srv_on.domain_verifier._executor is None

    # 3. purge_publishers removes row from publisher_domains
    with open_catalog_store(db_file, mode="live") as s_purge:
        s_purge.purge_publishers([kp.pubkey_hex])
        assert s_purge.verified_publisher_domains(now[0]) == {}


def test_cli_flag_reaches_server_from_both_parsers_and_refuses_demo(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_flag.sqlite3"

    # 1. Standalone catalog parser (`shardbee-catalog`)
    p_cat = catalog_cli.build_catalog_parser()
    help_text = " ".join(p_cat.format_help().split())
    assert "python -m shardbee.egress serve" in help_text
    args_off = p_cat.parse_args(["--db", str(db_file), "--no-relays"])
    cfg_off = catalog_cli.config_from_args(args_off)
    assert cfg_off.verify_publisher_domains is False

    args_on = p_cat.parse_args(["--db", str(db_file), "--no-relays", "--verify-publisher-domains"])
    cfg_on = catalog_cli.config_from_args(args_on)
    assert cfg_on.verify_publisher_domains is True
    srv1 = CatalogServer(cfg_on, start_sync_loop=False, start_scrape_loop=False)
    try:
        assert srv1.config.verify_publisher_domains is True
        assert srv1.domain_verifier is not None
    finally:
        srv1.close()

    # 2. Main CLI (`shardbee catalog serve`)
    p_main = main_cli.build_parser()
    args_main = p_main.parse_args(
        ["catalog", "serve", "--db", str(db_file), "--no-relays", "--verify-publisher-domains"]
    )
    cfg_main = catalog_cli.config_from_args(args_main)
    assert cfg_main.verify_publisher_domains is True
    srv2 = CatalogServer(cfg_main, start_sync_loop=False, start_scrape_loop=False)
    try:
        assert srv2.config.verify_publisher_domains is True
        assert srv2.domain_verifier is not None
    finally:
        srv2.close()

    # 3. Demo conflict refused in CLI and forced False in CatalogServer
    args_demo = p_cat.parse_args(["--demo", "--verify-publisher-domains"])
    with pytest.raises(
        ValueError, match="--demo cannot be combined with --verify-publisher-domains"
    ):
        catalog_cli.config_from_args(args_demo)

    srv_demo = CatalogServer(
        CatalogConfig(mode="demo", verify_publisher_domains=True),
        start_sync_loop=False,
        start_scrape_loop=False,
    )
    try:
        assert srv_demo.config.verify_publisher_domains is False
        assert srv_demo.domain_verifier is None
    finally:
        srv_demo.close()


def test_domains_module_imports_without_libtorrent(tmp_path: Path) -> None:
    env = {
        "HOME": str(tmp_path),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(REPO_ROOT / "src"),
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.modules['libtorrent'] = None; "
                "import shardbee.egress as eg; "
                "import shardbee.catalog.domains as d; "
                "assert d.FETCH_CONCURRENCY == 4 and eg.RPC_DEADLINE_S == 6.0 "
                "and eg.REMOTE_BUDGET_S == 4.5 and d.FETCH_TIMEOUT_S > eg.RPC_DEADLINE_S; "
                "print('OK')"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "OK" in proc.stdout
    assert FETCH_CONCURRENCY == 4


def test_hostile_nested_profile_does_not_stall_verifier_or_badge_removal(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Major 1: deeply nested kind-0 profile (60k '[') or poll error never stalls checks/expiry."""
    kp_x = demo_keypair("dom-hostile-x")
    kp_y = demo_keypair("dom-victim-y")
    now = [float(_BASE_TS)]
    fetch_state = {"res": nip05.Nip05Result("found", kp_y.pubkey_hex, "ok")}

    async def _run() -> None:
        async with FakeRelay() as relay:
            store = open_catalog_store(":memory:", mode="live")
            cfg = CatalogConfig(
                mode="live",
                relays=(relay.url,),
                allow_loopback=True,
                verify_publisher_domains=True,
            )
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            _seed_publisher(idx, kp_x, "org/hostile-x", created_at=_BASE_TS - 100)
            _seed_publisher(idx, kp_y, "org/victim-y", created_at=_BASE_TS - 100)

            relay.inject_event(sign_event(kp_x, 0, "[" * 60_000, created_at=_BASE_TS))
            relay.inject_event(
                sign_event(kp_y, 0, json.dumps({"nip05": "_@example.org"}), created_at=_BASE_TS)
            )
            v = DomainVerifier(
                store, idx, cfg, clock=lambda: now[0], fetcher=lambda _d: fetch_state["res"]
            )
            try:
                await v.tick()
                assert idx.verified_domain_for(kp_y.pubkey_hex) == "example.org"

                # Y's domain starts returning 404; after next recheck tick Y's badge MUST be removed
                fetch_state["res"] = nip05.Nip05Result("absent", None, "HTTP 404")
                now[0] += RECHECK_S
                await v.tick()
                assert idx.verified_domain_for(kp_y.pubkey_hex) is None

                # Even if poll_profiles itself raises unexpectedly, tick() logs class name & runs refresh
                fetch_state["res"] = nip05.Nip05Result("found", kp_y.pubkey_hex, "ok")
                now[0] += RETRY_S
                await v.tick()
                assert idx.verified_domain_for(kp_y.pubkey_hex) == "example.org"

                async def _boom(*_a: Any, **_kw: Any) -> int:
                    raise RuntimeError("secret-detail-must-not-log")

                v.poll_profiles = _boom  # type: ignore[method-assign]
                fetch_state["res"] = nip05.Nip05Result("transient", None, "HTTP 503")
                now[0] += GRACE_S
                with caplog.at_level("WARNING", logger="shardbee.catalog.domains"):
                    await v.tick()
                assert idx.verified_domain_for(kp_y.pubkey_hex) is None
                assert any(
                    "RuntimeError" in rec.message
                    and "secret-detail-must-not-log" not in rec.message
                    for rec in caplog.records
                )
            finally:
                v.close()
                store.close()

    asyncio.run(_run())


def test_background_domain_loop_verifies_badge_and_shuts_down_cleanly() -> None:
    """Minor 9: real _domain_background_ctx runs when flag is on, updates badge, and shuts down cleanly."""
    from aiohttp import test_utils

    kp = demo_keypair("dom-bg-loop")
    now_ts = float(_BASE_TS)

    async def _run() -> None:
        # 1. Flag ON: loop starts, checks claimed domain, badge appears on API, shutdown closes executor
        srv_on = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                relays=(),
                scrape_enabled=False,
                verify_publisher_domains=True,
            ),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
            start_domain_loop=True,
        )
        try:
            _seed_publisher(srv_on.indexer, kp, "org/bg-loop-model", created_at=_BASE_TS - 10)
            srv_on.store.apply_publisher_profile(
                kp.pubkey_hex, "e" * 64, _BASE_TS, "example.org", now_ts
            )
            assert srv_on.domain_verifier is not None
            srv_on.domain_verifier._fetcher = lambda _d: nip05.Nip05Result(
                "found", kp.pubkey_hex, "ok"
            )
            srv_on.domain_verifier.tick_interval_s = 0.05

            app_on = srv_on.build_app()
            assert srv_on._domain_background_ctx in app_on.cleanup_ctx
            async with test_utils.TestClient(test_utils.TestServer(app_on)) as cli:
                dom = None
                for _ in range(40):
                    data = await (await cli.get("/api/v1/models")).json()
                    dom = data["items"][0]["publisher_domain"]
                    if dom == "example.org":
                        break
                    await asyncio.sleep(0.05)
                assert dom == "example.org"
            assert srv_on.domain_verifier._executor is None
        finally:
            srv_on.close()

        # 2. Flag OFF: no verifier created and no domain background loop registered
        srv_off = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                relays=(),
                scrape_enabled=False,
                verify_publisher_domains=False,
            ),
            clock=lambda: now_ts,
            start_sync_loop=False,
            start_scrape_loop=False,
            start_domain_loop=True,
        )
        try:
            app_off = srv_off.build_app()
            assert srv_off.domain_verifier is None
            assert srv_off._domain_background_ctx not in app_off.cleanup_ctx
        finally:
            srv_off.close()

    asyncio.run(_run())


@contextlib.contextmanager
def _short_sock(name: str = "eg.sock") -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="sbcd-") as td:
        yield Path(td) / name


def _row_times(store: Any, pubkey: str) -> tuple[float, float]:
    row = store._conn.execute(
        "SELECT last_ok_at, next_check_at FROM publisher_domains WHERE pubkey=?",
        (pubkey.lower(),),
    ).fetchone()
    assert row is not None
    return float(row["last_ok_at"]), float(row["next_check_at"])


def test_no_direct_fetch_fallback_with_missing_socket_including_allow_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_fetch(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("nip05.fetch_name must never be called by catalog")

    def _forbid_connect(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("net._connect_pinned must never be called by catalog")

    monkeypatch.setattr(nip05, "fetch_name", _forbid_fetch)
    monkeypatch.setattr(net, "_connect_pinned", _forbid_connect)

    # Also verify statically that no module under src/shardbee/catalog/ calls nip05.fetch_name
    catalog_dir = REPO_ROOT / "src" / "shardbee" / "catalog"
    for py_file in sorted(catalog_dir.rglob("*.py")):
        src_text = py_file.read_text(encoding="utf-8")
        assert "fetch_name" not in src_text, py_file

    kp = demo_keypair("dom-no-direct")
    now = float(_BASE_TS)

    async def _run() -> None:
        with _short_sock("missing.sock") as missing_sock:
            for allow_lb in (False, True):
                store = open_catalog_store(":memory:", mode="live")
                cfg = CatalogConfig(
                    mode="live",
                    relays=(),
                    allow_loopback=allow_lb,
                    verify_publisher_domains=True,
                )
                idx = CatalogIndexer(store, cfg, clock=lambda: now)
                _seed_publisher(idx, kp, "org/no-direct", created_at=_BASE_TS - 10)
                store.apply_publisher_profile(kp.pubkey_hex, "a" * 64, _BASE_TS, "example.org", now)
                v = DomainVerifier(
                    store, idx, cfg, clock=lambda: now, egress_socket=str(missing_sock)
                )
                try:
                    await v.tick()
                    assert v.health()["egress"] == "failed"
                    assert v.health()["last_failure"] == "unreachable"
                    assert store.due_publisher_domains(now, 10) == ["example.org"]
                    assert await v.check_due_domains(now=now) == 0
                    assert store.due_publisher_domains(now, 10) == ["example.org"]
                    with pytest.raises(egress.EgressUnavailable) as ei:
                        await asyncio.to_thread(v._fetch_one, "example.org")
                    assert ei.value.error_class == "unreachable"
                finally:
                    v.close()
                    store.close()

    asyncio.run(_run())


def test_egress_failure_classes_and_backstop_leave_domain_due_and_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kp = demo_keypair("dom-egress-classes")
    now = [float(_BASE_TS)]

    async def _run() -> None:
        # 1. Each of the 5 egress-path classes preserves next_check_at & last_ok_at and keeps domain due
        for cls in sorted(egress.EGRESS_FAILURE_CLASSES):
            store = open_catalog_store(":memory:", mode="live")
            cfg = CatalogConfig(mode="live", relays=(), verify_publisher_domains=True)
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            _seed_publisher(idx, kp, "org/eg-cls", created_at=_BASE_TS - 10)
            store.apply_publisher_profile(kp.pubkey_hex, "a" * 64, _BASE_TS, "example.org", now[0])
            store.record_domain_result("example.org", "found", kp.pubkey_hex, now[0])
            last_ok_before, next_check_before = _row_times(store, kp.pubkey_hex)
            check_ts = next_check_before + 10.0

            def _raise_cls(_dom: str, _c: str = cls) -> nip05.Nip05Result:
                raise egress.EgressUnavailable(_c)

            v = DomainVerifier(store, idx, cfg, clock=lambda ts=check_ts: ts, fetcher=_raise_cls)
            try:
                checked = await v.check_due_domains(now=check_ts)
                assert checked == 0, cls
                assert _row_times(store, kp.pubkey_hex) == (last_ok_before, next_check_before), cls
                assert store.due_publisher_domains(check_ts, 10) == ["example.org"], cls
                h = v.health()
                assert h["egress"] == "failed" and h["last_failure"] == cls, (cls, h)
                if cls in ("unreachable", "busy", "bind_failed"):
                    assert "example.org" not in v._last_fetch_at, cls
                else:
                    assert "example.org" in v._last_fetch_at, cls
            finally:
                v.close()
                store.close()

        # 2. Outer backstop TimeoutError on the helper path (fetcher is None) -> class timeout, unchanged
        release = threading.Event()
        started = threading.Event()

        def _stuck_blocking(_dom: str, **_kw: Any) -> nip05.Nip05Result:
            started.set()
            release.wait(timeout=5.0)
            return nip05.Nip05Result("found", kp.pubkey_hex, "late")

        monkeypatch.setattr(egress, "check_blocking", _stuck_blocking)

        store = open_catalog_store(":memory:", mode="live")
        cfg = CatalogConfig(mode="live", relays=(), verify_publisher_domains=True)
        idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
        _seed_publisher(idx, kp, "org/backstop", created_at=_BASE_TS - 10)
        store.apply_publisher_profile(kp.pubkey_hex, "b" * 64, _BASE_TS, "stuck-eg.example", now[0])
        before = _row_times(store, kp.pubkey_hex)

        v = DomainVerifier(store, idx, cfg, clock=lambda: now[0], fetch_timeout_s=0.15)
        try:
            checked = await v.check_due_domains(now=now[0])
            assert started.is_set()
            assert checked == 0
            assert _row_times(store, kp.pubkey_hex) == before
            assert store.due_publisher_domains(now[0], 10) == ["stuck-eg.example"]
            assert v.health()["egress"] == "failed"
            assert v.health()["last_failure"] == "timeout"
            assert "stuck-eg.example" in v._last_fetch_at
            assert v.active_slots == 1
            release.set()
            for _ in range(50):
                if v.active_slots == 0:
                    break
                await asyncio.sleep(0.02)
            assert v.active_slots == 0
        finally:
            release.set()
            v.close()
            store.close()

    asyncio.run(_run())


def test_mid_tick_failure_recovery_outage_expiry_and_remote_retry() -> None:
    kp1 = demo_keypair("dom-mid-1")
    kp2 = demo_keypair("dom-mid-2")
    kp3 = demo_keypair("dom-mid-3")
    kp4 = demo_keypair("dom-mid-4")
    kp5 = demo_keypair("dom-mid-5")
    kp6 = demo_keypair("dom-mid-6")
    now = [float(_BASE_TS)]

    async def _run() -> None:
        with _short_sock() as sock_path:
            # 1. Mid-tick failure turns egress ok -> failed, clears remaining candidates, next good ping -> ok
            seen_domains: list[str] = []
            mode = {"fail_bind": False, "outcome": "ok"}

            def _srv_fetch(dom: str) -> nip05.Nip05Result:
                seen_domains.append(dom)
                if mode["fail_bind"]:
                    return nip05.Nip05Result(
                        "transient", None, "cannot bind", error_class="bind_failed"
                    )
                if mode["outcome"] == "tls":
                    return nip05.Nip05Result("transient", None, "bad cert", error_class="tls")
                if dom == "a1.example":
                    return nip05.Nip05Result("found", kp1.pubkey_hex, "ok")
                return nip05.Nip05Result("absent", None, "HTTP 404")

            store = open_catalog_store(":memory:", mode="live")
            cfg = CatalogConfig(mode="live", relays=(), verify_publisher_domains=True)
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            for kp, dom in (
                (kp1, "a1.example"),
                (kp2, "a2.example"),
                (kp3, "a3.example"),
                (kp4, "a4.example"),
                (kp5, "a5.example"),
                (kp6, "a6.example"),
            ):
                _seed_publisher(idx, kp, f"org/{dom}", created_at=_BASE_TS - 100)
                store.apply_publisher_profile(kp.pubkey_hex, "a" * 64, _BASE_TS, dom, now[0])

            v = DomainVerifier(store, idx, cfg, clock=lambda: now[0], egress_socket=str(sock_path))
            try:
                async with egress.EgressServer(
                    source_ip=constants.DEFAULT_PROXY_HOST,
                    socket_path=sock_path,
                    fetcher=_srv_fetch,
                ):
                    # Ping OK, then bind_failed during check_due_domains -> egress flips ok -> failed
                    mode["fail_bind"] = True
                    await v.tick()
                    assert v.health()["egress"] == "failed"
                    assert v.health()["last_failure"] == "bind_failed"
                    assert v.health()["last_ok_at"] == int(now[0])
                    # Remaining candidates beyond the initial concurrent batch were cleared
                    assert len(seen_domains) <= FETCH_CONCURRENCY

                    # Helper recovers on next tick -> egress flips back to ok, last_failure stays, domains checked!
                    now[0] += 10.0
                    mode["fail_bind"] = False
                    seen_domains.clear()
                    await v.tick()
                    assert v.health()["egress"] == "ok"
                    assert v.health()["last_failure"] == "bind_failed"
                    assert v.health()["last_ok_at"] == int(now[0])
                    assert idx.verified_domain_for(kp1.pubkey_hex) == "a1.example"
                    verified_at = now[0]

                    # Remote failure class still schedules normal retry and keeps egress == "ok"
                    mode["outcome"] = "tls"
                    now[0] = verified_at + RECHECK_S
                    await v.tick()
                    assert v.health()["egress"] == "ok"
                    assert v.health()["last_failure"] == "bind_failed"
                    _lok, nxt = _row_times(store, kp1.pubkey_hex)
                    assert nxt == now[0] + RETRY_S
                    assert idx.verified_domain_for(kp1.pubkey_hex) == "a1.example"

                # 2. Helper is now DOWN: badge survives inside 24h, then expires at 24h!
                now[0] = verified_at + GRACE_S - 60
                await v.tick()
                assert v.health()["egress"] == "failed"
                assert v.health()["last_failure"] == "unreachable"
                assert idx.verified_domain_for(kp1.pubkey_hex) == "a1.example"

                now[0] = verified_at + GRACE_S
                await v.tick()
                assert idx.verified_domain_for(kp1.pubkey_hex) is None

                # 3. Helper returns: next tick checks the domain and restores the badge!
                now[0] += RETRY_S
                mode["outcome"] = "ok"
                async with egress.EgressServer(
                    source_ip=constants.DEFAULT_PROXY_HOST,
                    socket_path=sock_path,
                    fetcher=_srv_fetch,
                ):
                    await v.tick()
                    assert v.health()["egress"] == "ok"
                    assert idx.verified_domain_for(kp1.pubkey_hex) == "a1.example"
            finally:
                v.close()
                store.close()

    asyncio.run(_run())


def test_ping_runs_before_indexer_ready_and_one_bad_domain_does_not_stop_others(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    kp1 = demo_keypair("dom-not-ready-1")
    kp2 = demo_keypair("dom-not-ready-2")
    now = [float(_BASE_TS)]

    async def _run() -> None:
        with _short_sock() as sock_path:
            # 1. While indexer is NOT ready: ping runs, profile poll and domain checks do NOT run
            async with FakeRelay() as relay:
                store = open_catalog_store(":memory:", mode="live")
                cfg = CatalogConfig(
                    mode="live",
                    relays=(relay.url,),
                    allow_loopback=True,
                    verify_publisher_domains=True,
                )
                idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
                assert idx.is_ready() is False

                poll_called = False
                check_called = False

                v = DomainVerifier(
                    store, idx, cfg, clock=lambda: now[0], egress_socket=str(sock_path)
                )

                async def _spy_poll(*_a: Any, **_kw: Any) -> int:
                    nonlocal poll_called
                    poll_called = True
                    return 0

                async def _spy_check(*_a: Any, **_kw: Any) -> int:
                    nonlocal check_called
                    check_called = True
                    return 0

                v.poll_profiles = _spy_poll  # type: ignore[method-assign]
                v.check_due_domains = _spy_check  # type: ignore[method-assign]
                try:
                    async with egress.EgressServer(
                        source_ip=constants.DEFAULT_PROXY_HOST,
                        socket_path=sock_path,
                    ):
                        await v.tick()
                    assert v.health()["egress"] == "ok"
                    assert v.health()["last_ok_at"] == int(now[0])
                    assert poll_called is False
                    assert check_called is False

                    # Unexpected ping error logs ONLY class name and marks unreachable
                    async def _boom_ping(*_a: Any, **_kw: Any) -> None:
                        raise RuntimeError("SECRET-PING-TEXT")

                    monkeypatch.setattr(egress, "ping", _boom_ping)
                    with caplog.at_level("WARNING", logger="shardbee.catalog.domains"):
                        await v.tick()
                    assert v.health()["egress"] == "failed"
                    assert v.health()["last_failure"] == "unreachable"
                    assert any(
                        "RuntimeError" in r.getMessage()
                        and "SECRET-PING-TEXT" not in r.getMessage()
                        for r in caplog.records
                    )
                finally:
                    v.close()
                    store.close()

        # 2. One bad domain raising an unexpected exception does not stop other due domains
        store2 = open_catalog_store(":memory:", mode="live")
        cfg2 = CatalogConfig(mode="live", relays=(), verify_publisher_domains=True)
        idx2 = CatalogIndexer(store2, cfg2, clock=lambda: now[0])
        _seed_publisher(idx2, kp1, "org/bad-dom", created_at=_BASE_TS - 100)
        _seed_publisher(idx2, kp2, "org/good-dom", created_at=_BASE_TS - 100)
        store2.apply_publisher_profile(kp1.pubkey_hex, "a" * 64, _BASE_TS, "bad.example", now[0])
        store2.apply_publisher_profile(kp2.pubkey_hex, "b" * 64, _BASE_TS, "good.example", now[0])

        def _mixed_fetch(dom: str) -> nip05.Nip05Result:
            if dom == "bad.example":
                raise KeyError("unexpected-domain-bug")
            return nip05.Nip05Result("found", kp2.pubkey_hex, "ok")

        v2 = DomainVerifier(store2, idx2, cfg2, clock=lambda: now[0], fetcher=_mixed_fetch)
        try:
            checked = await v2.check_due_domains(now=now[0])
            assert checked == 2
            await v2.refresh_verified(now=now[0])
            assert idx2.verified_domain_for(kp1.pubkey_hex) is None
            assert idx2.verified_domain_for(kp2.pubkey_hex) == "good.example"
        finally:
            v2.close()
            store2.close()

    asyncio.run(_run())


def test_healthz_domain_checks_states_privacy_readyz_and_off_inert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aiohttp import test_utils

    now = [float(_BASE_TS)]
    expected_keys = {"enabled", "egress", "last_failure", "last_ok_at"}

    async def _run() -> None:
        # 1. Demo mode and live mode with flag OFF: disabled shape, zero ping / socket calls
        ping_calls = [0]
        orig_ping = egress.ping

        async def _spy_ping(*a: Any, **kw: Any) -> None:
            ping_calls[0] += 1
            return await orig_ping(*a, **kw)

        monkeypatch.setattr(egress, "ping", _spy_ping)

        for cfg in (
            CatalogConfig(mode="demo"),
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                relays=(),
                scrape_enabled=False,
                verify_publisher_domains=False,
            ),
        ):
            srv = CatalogServer(
                cfg,
                clock=lambda: now[0],
                start_sync_loop=False,
                start_scrape_loop=False,
                start_domain_loop=True,
            )
            try:
                async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                    hz = await (await cli.get("/healthz")).json()
                    dc = hz["domain_checks"]
                    assert set(dc.keys()) == expected_keys
                    assert dc == {
                        "enabled": False,
                        "egress": "disabled",
                        "last_failure": None,
                        "last_ok_at": None,
                    }
            finally:
                srv.close()
        assert ping_calls[0] == 0

        # 2. Live mode with flag ON: unknown -> ok -> failed; /healthz never pings; /readyz & status unchanged
        kp = demo_keypair("dom-hz")
        with _short_sock("secret-sock-name.sock") as sock_path:
            srv_on = CatalogServer(
                CatalogConfig(
                    mode="live",
                    db_path=":memory:",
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
                _seed_publisher(srv_on.indexer, kp, "org/hz-model", created_at=_BASE_TS - 10)
                assert srv_on.domain_verifier is not None
                srv_on.domain_verifier._egress_socket = str(sock_path)

                async with test_utils.TestClient(test_utils.TestServer(srv_on.build_app())) as cli:
                    # Unknown state before first ping
                    hz0 = await (await cli.get("/healthz")).json()
                    assert set(hz0["domain_checks"].keys()) == expected_keys
                    assert hz0["domain_checks"] == {
                        "enabled": True,
                        "egress": "unknown",
                        "last_failure": None,
                        "last_ok_at": None,
                    }
                    assert ping_calls[0] == 0  # /healthz never contacts helper
                    status_before = hz0["status"]
                    rz_before = await cli.get("/readyz")
                    rz_status_before = rz_before.status
                    rz_body_before = await rz_before.json()

                    # Helper up -> ok
                    async with egress.EgressServer(
                        source_ip=constants.DEFAULT_PROXY_HOST,
                        socket_path=sock_path,
                    ):
                        await srv_on.domain_verifier.tick()
                    hz1 = await (await cli.get("/healthz")).json()
                    assert hz1["domain_checks"] == {
                        "enabled": True,
                        "egress": "ok",
                        "last_failure": None,
                        "last_ok_at": int(now[0]),
                    }
                    assert ping_calls[0] == 1  # /healthz did not trigger another ping

                    # Helper down -> failed, /readyz and top-level status unchanged, zero leaks
                    await srv_on.domain_verifier.tick()
                    hz2 = await (await cli.get("/healthz")).json()
                    assert hz2["domain_checks"] == {
                        "enabled": True,
                        "egress": "failed",
                        "last_failure": "unreachable",
                        "last_ok_at": int(now[0]),
                    }
                    assert hz2["status"] == status_before
                    rz_after = await cli.get("/readyz")
                    assert rz_after.status == rz_status_before
                    assert await rz_after.json() == rz_body_before
                    assert ping_calls[0] == 2

                    raw_hz = json.dumps(hz2)
                    for leak in (
                        "secret-sock-name.sock",
                        str(sock_path),
                        constants.DEFAULT_PROXY_HOST,
                    ):
                        assert leak not in raw_hz
            finally:
                srv_on.close()

    asyncio.run(_run())


def test_named_claim_lifecycle_rate_limit_old_helper_bare_profile_and_replay() -> None:
    kp_a = demo_keypair("named-alice")
    kp_b = demo_keypair("named-bob")
    kp_r = demo_keypair("named-root")
    kp_other = demo_keypair("named-other")
    kp_bare = demo_keypair("named-bare")
    kp_nest = demo_keypair("named-nested")
    kp_next = demo_keypair("named-after-nested")

    # 1. Named claim gets a badge, survives transient within 24h, loses it at once on key mismatch.
    now = [float(_BASE_TS)]
    fetch_map: dict[str, nip05.Nip05Result] = {
        "alice@example.org": nip05.Nip05Result("found", kp_a.pubkey_hex, "ok"),
    }

    async def _run_lifecycle() -> None:
        async with FakeRelay() as relay:
            store = open_catalog_store(":memory:", mode="live")
            cfg = CatalogConfig(
                mode="live",
                relays=(relay.url,),
                allow_loopback=True,
                verify_publisher_domains=True,
            )
            idx = CatalogIndexer(store, cfg, clock=lambda: now[0])
            _seed_publisher(idx, kp_a, "org/alice-model", created_at=_BASE_TS - 100)
            _seed_publisher(idx, kp_bare, "org/bare-model", created_at=_BASE_TS - 100)
            _seed_publisher(idx, kp_nest, "org/nest-model", created_at=_BASE_TS - 100)
            _seed_publisher(idx, kp_next, "org/next-model", created_at=_BASE_TS - 100)

            relay.inject_event(
                sign_event(kp_a, 0, json.dumps({"nip05": "Alice@Example.ORG"}), created_at=_BASE_TS)
            )
            # Signed profile with a bare domain gives no claim.
            relay.inject_event(
                sign_event(kp_bare, 0, json.dumps({"nip05": "bare.example"}), created_at=_BASE_TS)
            )
            # Deeply nested JSON profile gives no claim, and next profile is still processed.
            deep = "[" * 5000 + "]" * 5000
            relay.inject_event(sign_event(kp_nest, 0, deep, created_at=_BASE_TS))
            relay.inject_event(
                sign_event(
                    kp_next, 0, json.dumps({"nip05": "carol@other.example"}), created_at=_BASE_TS
                )
            )
            fetch_map["carol@other.example"] = nip05.Nip05Result("found", kp_next.pubkey_hex, "ok")

            fetched: list[str] = []

            def _fetch(claim: str) -> nip05.Nip05Result:
                fetched.append(claim)
                return fetch_map.get(claim, nip05.Nip05Result("absent", None, "absent"))

            v = DomainVerifier(store, idx, cfg, clock=lambda: now[0], fetcher=_fetch)
            try:
                await v.tick()
                assert idx.verified_claim_for(kp_a.pubkey_hex) == "alice@example.org"
                assert idx.verified_domain_for(kp_a.pubkey_hex) is None
                assert idx.verified_claim_for(kp_bare.pubkey_hex) is None
                assert idx.verified_claim_for(kp_nest.pubkey_hex) is None
                assert idx.verified_claim_for(kp_next.pubkey_hex) == "carol@other.example"
                assert "bare.example" not in fetched

                # Transient failure within 24h grace keeps the badge.
                now[0] += RECHECK_S + 10
                fetch_map["alice@example.org"] = nip05.Nip05Result(
                    "transient", None, "http_status", error_class="http_status"
                )
                await v.tick()
                assert idx.verified_claim_for(kp_a.pubkey_hex) == "alice@example.org"

                # Key mismatch removes the badge immediately.
                now[0] += RETRY_S + 10
                fetch_map["alice@example.org"] = nip05.Nip05Result("found", kp_b.pubkey_hex, "ok")
                await v.tick()
                assert idx.verified_claim_for(kp_a.pubkey_hex) is None
            finally:
                v.close()
                store.close()

    asyncio.run(_run_lifecycle())

    # 2. Three claims on one bare domain: one fetch per tick, >= 60s apart, all checked eventually.
    async def _run_rate_limit() -> None:
        t = [float(_BASE_TS)]
        store = open_catalog_store(":memory:", mode="live")
        cfg = CatalogConfig(mode="live", relays=(), verify_publisher_domains=True)
        idx = CatalogIndexer(store, cfg, clock=lambda: t[0])
        _seed_publisher(idx, kp_a, "org/m1", created_at=_BASE_TS - 100)
        _seed_publisher(idx, kp_b, "org/m2", created_at=_BASE_TS - 100)
        _seed_publisher(idx, kp_r, "org/m3", created_at=_BASE_TS - 100)

        store.apply_publisher_profile(
            kp_a.pubkey_hex, "1" * 64, _BASE_TS, "alice@example.org", t[0]
        )
        store.apply_publisher_profile(
            kp_b.pubkey_hex, "2" * 64, _BASE_TS, "bob@example.org", t[0] + 1
        )
        store.apply_publisher_profile(kp_r.pubkey_hex, "3" * 64, _BASE_TS, "example.org", t[0] + 2)

        by_claim = {
            "alice@example.org": kp_a.pubkey_hex,
            "bob@example.org": kp_b.pubkey_hex,
            "example.org": kp_r.pubkey_hex,
        }
        seen_ticks: list[tuple[float, str]] = []

        def _fetch(claim: str) -> nip05.Nip05Result:
            seen_ticks.append((t[0], claim))
            return nip05.Nip05Result("found", by_claim[claim], "ok")

        v = DomainVerifier(store, idx, cfg, clock=lambda: t[0], fetcher=_fetch)
        try:
            # At t0 + 10 all three are due, but only the oldest due (alice@example.org) runs.
            t[0] += 10
            assert await v.check_due_domains(now=t[0]) == 1
            assert [c for _, c in seen_ticks] == ["alice@example.org"]

            # 30s later (< 60s) -> rate-limited on bare domain example.org.
            t[0] += 30
            assert await v.check_due_domains(now=t[0]) == 0
            assert len(seen_ticks) == 1

            # 30s more (60s total since first fetch) -> second claim checked.
            t[0] += 30
            assert await v.check_due_domains(now=t[0]) == 1
            assert [c for _, c in seen_ticks] == ["alice@example.org", "bob@example.org"]

            # 60s more -> third claim checked.
            t[0] += 60
            assert await v.check_due_domains(now=t[0]) == 1
            assert [c for _, c in seen_ticks] == [
                "alice@example.org",
                "bob@example.org",
                "example.org",
            ]
            assert seen_ticks[1][0] - seen_ticks[0][0] >= 60.0
            assert seen_ticks[2][0] - seen_ticks[1][0] >= 60.0

            verified = await v.refresh_verified(now=t[0])
            assert verified == {
                kp_a.pubkey_hex: "alice@example.org",
                kp_b.pubkey_hex: "bob@example.org",
                kp_r.pubkey_hex: "example.org",
            }
        finally:
            v.close()
            store.close()

    asyncio.run(_run_rate_limit())

    # 3. Old helper refuses named claim while root check on a DIFFERENT bare domain succeeds in same tick.
    async def _run_old_helper_mix() -> None:
        t = [float(_BASE_TS)]
        store = open_catalog_store(":memory:", mode="live")
        cfg = CatalogConfig(mode="live", relays=(), verify_publisher_domains=True)
        idx = CatalogIndexer(store, cfg, clock=lambda: t[0])
        _seed_publisher(idx, kp_a, "org/named-mix", created_at=_BASE_TS - 100)
        _seed_publisher(idx, kp_other, "org/root-mix", created_at=_BASE_TS - 100)

        store.apply_publisher_profile(
            kp_a.pubkey_hex, "4" * 64, _BASE_TS, "alice@one.example", t[0]
        )
        store.apply_publisher_profile(
            kp_other.pubkey_hex, "5" * 64, _BASE_TS, "two.example", t[0] + 1
        )

        # Simulate an old egress helper that refuses anything containing '@'.
        def _old_helper_fetcher(claim: str) -> nip05.Nip05Result:
            if "@" in claim:
                return nip05.Nip05Result("transient", None, "refused", error_class="refused")
            if claim == "two.example":
                return nip05.Nip05Result("found", kp_other.pubkey_hex, "ok")
            return nip05.Nip05Result("absent", None, "absent")

        with tempfile.TemporaryDirectory(prefix="sb-mix-") as td:
            sock_path = Path(td) / "eg.sock"
            async with egress.EgressServer(
                source_ip=constants.DEFAULT_PROXY_HOST,
                socket_path=sock_path,
                fetcher=_old_helper_fetcher,
                bind_check=lambda _ip: True,
            ):
                v = DomainVerifier(
                    store, idx, cfg, clock=lambda: t[0], egress_socket=str(sock_path)
                )
                try:
                    t[0] += 5
                    await v.tick()
                    assert idx.verified_claim_for(kp_a.pubkey_hex) is None
                    assert idx.verified_domain_for(kp_other.pubkey_hex) == "two.example"
                    assert v.health()["egress"] == "ok"
                finally:
                    v.close()
        store.close()

    asyncio.run(_run_old_helper_mix())

    # 4. Replaying identical event fills empty stored claim with a named claim, and respects all guards.
    with open_catalog_store(":memory:", mode="live") as store:
        t0 = float(_BASE_TS)
        ev_id = "f" * 64
        # Initial old-version pass stored empty claim for event (ev_id, _BASE_TS).
        assert store.apply_publisher_profile(kp_a.pubkey_hex, ev_id, _BASE_TS, "", t0) is True
        assert store.due_publisher_domains(t0 + 100, 10) == []

        # Replaying identical event with a root claim CANNOT fill empty claim.
        assert (
            store.apply_publisher_profile(kp_a.pubkey_hex, ev_id, _BASE_TS, "example.org", t0 + 10)
            is False
        )
        assert store.due_publisher_domains(t0 + 100, 10) == []

        # Replaying identical event with a named claim DOES fill empty claim and schedules immediately.
        assert (
            store.apply_publisher_profile(
                kp_a.pubkey_hex, ev_id, _BASE_TS, "alice@example.org", t0 + 20
            )
            is True
        )
        assert store.due_publisher_domains(t0 + 20, 10) == ["alice@example.org"]

        # Replaying identical event CANNOT overwrite a non-empty claim.
        assert (
            store.apply_publisher_profile(
                kp_a.pubkey_hex, ev_id, _BASE_TS, "other@example.org", t0 + 30
            )
            is False
        )
        assert store.due_publisher_domains(t0 + 30, 10) == ["alice@example.org"]

        # Newer profile removes the address -> stored claim is "" at _BASE_TS + 50.
        ev_remove = "e" * 64
        assert (
            store.apply_publisher_profile(kp_a.pubkey_hex, ev_remove, _BASE_TS + 50, "", t0 + 40)
            is True
        )
        assert store.due_publisher_domains(t0 + 100, 10) == []

        # Replaying the older named event CANNOT undo the newer removal.
        assert (
            store.apply_publisher_profile(
                kp_a.pubkey_hex, ev_id, _BASE_TS, "alice@example.org", t0 + 50
            )
            is False
        )
        assert store.due_publisher_domains(t0 + 100, 10) == []


def test_many_due_named_claims_on_one_domain_do_not_starve_other_domains() -> None:
    """Regression: >88 due named claims on one bare domain must not delay a second domain past tick 1."""
    kp_other = demo_keypair("starve-other")
    t0 = float(_BASE_TS)

    async def _run() -> None:
        store = open_catalog_store(":memory:", mode="live")
        cfg = CatalogConfig(mode="live", relays=(), verify_publisher_domains=True)
        idx = CatalogIndexer(store, cfg, clock=lambda: t0 + 200)
        try:
            for i in range(100):
                pk_hex = f"{i + 1:064x}"
                store.apply_publisher_profile(
                    pk_hex, f"{i + 1:064x}", _BASE_TS, f"u{i:03d}@flood.example", t0 + i
                )
            store.apply_publisher_profile(
                kp_other.pubkey_hex, "a" * 64, _BASE_TS, "second.example", t0 + 150
            )

            fetched: list[str] = []

            def _fetch(claim: str) -> nip05.Nip05Result:
                fetched.append(claim)
                if claim == "second.example":
                    return nip05.Nip05Result("found", kp_other.pubkey_hex, "ok")
                return nip05.Nip05Result("absent", None, "absent")

            v = DomainVerifier(store, idx, cfg, clock=lambda: t0 + 200, fetcher=_fetch)
            try:
                checked = await v.check_due_domains(now=t0 + 200)
                assert checked == 2
                assert set(fetched) == {"u000@flood.example", "second.example"}
            finally:
                v.close()
        finally:
            store.close()

    asyncio.run(_run())
