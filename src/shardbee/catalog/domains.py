"""Background NIP-05 publisher domain verifier for the public catalog (libtorrent-free)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from collections import deque
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

from shardbee import egress, relays, safety
from shardbee.catalog.identity import is_official_pubkey
from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
from shardbee.constants import (
    DOMAIN_GRACE_S,
    DOMAIN_RECHECK_S,
    DOMAIN_RETRY_FAST_FOR_S,
    DOMAIN_RETRY_S,
)
from shardbee.nip05 import Nip05Result, parse_address, parse_badge_claim, split_badge_claim
from shardbee.nostr.relay import RelayPool
from shardbee.store import Store

_LOG = logging.getLogger(__name__)

TICK_S = 60
PROFILE_POLL_S = 900
AUTHOR_BATCH = 30
MAX_CHECKS_PER_TICK = 20
FETCH_CONCURRENCY = 4
FETCH_TIMEOUT_S = egress.RPC_DEADLINE_S + 1.0
DOMAIN_MIN_INTERVAL_S = 60
RECHECK_S = DOMAIN_RECHECK_S
GRACE_S = DOMAIN_GRACE_S
RETRY_S = DOMAIN_RETRY_S
RETRY_FAST_FOR_S = DOMAIN_RETRY_FAST_FOR_S

_FUTURE_SKEW_S = 600
_MAX_PROFILE_CONTENT_CHARS = 65_536
_CLEAR_RATE_ON_EGRESS_CLASSES: frozenset[str] = frozenset({"unreachable", "busy", "bind_failed"})


def _extract_profile_claim(content: str) -> str:
    if not isinstance(content, str) or len(content) > _MAX_PROFILE_CONTENT_CHARS:
        return ""
    try:
        doc = json.loads(content)
    except (ValueError, TypeError, RecursionError):
        return ""
    if not isinstance(doc, dict):
        return ""
    raw_nip05 = doc.get("nip05")
    if not isinstance(raw_nip05, str):
        return ""
    if parse_address(raw_nip05) is None:
        return ""
    return parse_badge_claim(raw_nip05, allow_disposable=True) or ""


def _claim_bare_domain(claim: str) -> str:
    try:
        _, bare_dom = split_badge_claim(claim)
        return bare_dom
    except ValueError:
        return claim.rsplit("@", 1)[-1]


class DomainVerifier:
    """Polls kind-0 profiles for known publishers and verifies NIP-05 claims via the egress helper."""

    def __init__(
        self,
        store: Store,
        indexer: CatalogIndexer,
        config: CatalogConfig,
        *,
        clock: Callable[[], float] = time.time,
        run_db: Callable[..., Any] | None = None,
        fetcher: Callable[[str], Nip05Result] | None = None,
        egress_socket: str = egress.SOCKET_PATH,
        fetch_timeout_s: float = FETCH_TIMEOUT_S,
        tick_interval_s: float = float(TICK_S),
    ) -> None:
        self.store = store
        self.indexer = indexer
        self.config = config
        self._clock = clock
        self._run_db_cb = run_db
        self._fetch_timeout_s = max(0.05, float(fetch_timeout_s))
        self.tick_interval_s = max(0.05, float(tick_interval_s))
        self._egress_socket = str(egress_socket)
        self._fetcher = fetcher
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=FETCH_CONCURRENCY, thread_name_prefix="shardbee-domains"
        )
        self._lock = threading.Lock()
        self._closed = False
        self._inflight_domains: set[str] = set()
        self._active_slots: int = 0
        self._last_fetch_at: dict[str, float] = {}
        self._last_profile_poll_at: float | None = None
        self._egress_state: str = "unknown"
        self._egress_last_failure: str | None = None
        self._egress_last_ok_at: int | None = None

    def _record_egress_ok(self, now: float) -> None:
        with self._lock:
            self._egress_state = "ok"
            self._egress_last_ok_at = int(now)

    def _record_egress_failure(self, error_class: str) -> None:
        clean = error_class if error_class in egress.EGRESS_FAILURE_CLASSES else "unreachable"
        with self._lock:
            self._egress_state = "failed"
            self._egress_last_failure = clean

    def health(self) -> dict[str, Any]:
        """Return privacy-safe /healthz summary with egress-path failure classes only."""
        with self._lock:
            return {
                "enabled": True,
                "egress": self._egress_state,
                "last_failure": self._egress_last_failure,
                "last_ok_at": self._egress_last_ok_at,
            }

    @property
    def inflight_domains(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._inflight_domains)

    @property
    def active_slots(self) -> int:
        with self._lock:
            return self._active_slots

    def close(self) -> None:
        """Idempotently shut down the verifier's dedicated fetch thread pool."""
        with self._lock:
            self._closed = True
            executor = self._executor
            self._executor = None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

    async def _run_db(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if self._run_db_cb is not None:
            return await self._run_db_cb(fn, *args, **kwargs)
        return fn(*args, **kwargs)

    def _poll_relays(self) -> tuple[str, ...]:
        return tuple(r for r in self.config.relays if not relays.is_primary_relay(r))

    def _fetch_one(self, domain: str) -> Nip05Result:
        if self._fetcher is not None:
            return self._fetcher(domain)
        return egress.check_blocking(domain, socket_path=self._egress_socket)

    async def poll_profiles(self, *, now: float | None = None) -> int:
        """Poll kind-0 profiles for known non-official, non-ignored publishers in batches of 30."""
        ts_now = float(self._clock()) if now is None else float(now)
        all_pubs: list[str] = await self._run_db(
            self.store.catalog_distinct_publishers,
            exclude_offer_event_ids=self.indexer.dataset_offer_event_ids(),
        )
        ignored = self.indexer.ignored_pubkeys()
        eligible = [pk for pk in all_pubs if not is_official_pubkey(pk) and pk not in ignored]
        await self._run_db(self.store.prune_publisher_domains, eligible)

        poll_relays = self._poll_relays()
        if not poll_relays or not eligible:
            self._last_profile_poll_at = ts_now
            return 0

        allowed_schemes = (
            frozenset({"ws", "wss"}) if self.config.allow_loopback else frozenset({"wss"})
        )
        applied = 0
        until_ts = int(ts_now) + _FUTURE_SKEW_S
        async with RelayPool(
            poll_relays,
            timeout=self.config.relay_timeout_s,
            allow_loopback=self.config.allow_loopback,
            allowed_schemes=allowed_schemes,
            max_msg_size=self.config.max_msg_size,
            max_events_per_query=self.config.max_events_per_query,
            max_bytes_per_query=self.config.max_bytes_per_query,
        ) as pool:
            for idx in range(0, len(eligible), AUTHOR_BATCH):
                batch = eligible[idx : idx + AUTHOR_BATCH]
                batch_set = set(batch)
                flt: dict[str, Any] = {
                    "kinds": [0],
                    "authors": batch,
                    "until": until_ts,
                }
                items, _ok_n, truncated, _rx_b = await pool.query_bounded([flt], verify=True)
                if truncated or not items:
                    continue
                for ev, _seen_at in items:
                    if ev.kind != 0 or ev.pubkey not in batch_set:
                        continue
                    claim = _extract_profile_claim(ev.content)
                    changed = await self._run_db(
                        self.store.apply_publisher_profile,
                        ev.pubkey,
                        ev.id,
                        ev.created_at,
                        claim,
                        ts_now,
                    )
                    if changed:
                        applied += 1
        self._last_profile_poll_at = ts_now
        return applied

    def _try_acquire_slot(self, domain: str) -> ThreadPoolExecutor | None:
        with self._lock:
            if (
                self._closed
                or self._executor is None
                or self._active_slots >= FETCH_CONCURRENCY
                or domain in self._inflight_domains
            ):
                return None
            self._active_slots += 1
            self._inflight_domains.add(domain)
            return self._executor

    def _release_slot(self, domain: str) -> None:
        with self._lock:
            self._inflight_domains.discard(domain)
            self._active_slots = max(0, self._active_slots - 1)

    def _prune_rate_map(self, now: float) -> None:
        if len(self._last_fetch_at) <= 1024:
            return
        cutoff = now - float(DOMAIN_MIN_INTERVAL_S)
        self._last_fetch_at = {d: ts for d, ts in self._last_fetch_at.items() if ts > cutoff}

    async def check_due_domains(self, *, now: float | None = None) -> int:
        """Check up to MAX_CHECKS_PER_TICK due claims with bounded concurrency and timeout."""
        ts_now = float(self._clock()) if now is None else float(now)
        self._prune_rate_map(ts_now)

        raw_due: list[str] = await self._run_db(
            self.store.due_publisher_domains, ts_now, MAX_CHECKS_PER_TICK + FETCH_CONCURRENCY + 64
        )
        candidates: deque[tuple[str, str]] = deque()
        seen_bare: set[str] = set()
        with self._lock:
            inflight_snap = set(self._inflight_domains)
        for claim in raw_due:
            if parse_badge_claim(claim) is None:
                continue
            bare_dom = _claim_bare_domain(claim)
            if bare_dom in seen_bare or bare_dom in inflight_snap:
                continue
            last_ts = self._last_fetch_at.get(bare_dom)
            if last_ts is not None and (ts_now - last_ts) < float(DOMAIN_MIN_INTERVAL_S):
                continue
            seen_bare.add(bare_dom)
            candidates.append((claim, bare_dom))
            if len(candidates) >= MAX_CHECKS_PER_TICK:
                break

        if not candidates:
            return 0

        checked = 0
        in_tick_tasks: set[asyncio.Task[None]] = set()
        loop = asyncio.get_running_loop()

        def _worker(claim: str, bare_dom: str) -> Nip05Result:
            try:
                return self._fetch_one(claim)
            finally:
                self._release_slot(bare_dom)

        async def _run_domain(claim: str, bare_dom: str, executor: ThreadPoolExecutor) -> None:
            nonlocal checked
            done_fut: asyncio.Future[Nip05Result] = loop.create_future()
            try:
                cf: Future[Nip05Result] = executor.submit(_worker, claim, bare_dom)
            except RuntimeError:
                self._release_slot(bare_dom)
                return

            def _on_done(fut: Future[Nip05Result]) -> None:
                if done_fut.done() or loop.is_closed():
                    with contextlib.suppress(BaseException):
                        fut.exception()
                    return
                if fut.cancelled():
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(
                            lambda: (
                                (not done_fut.done())
                                and done_fut.set_result(Nip05Result("transient", None, "cancelled"))
                            )
                        )
                    return
                exc = fut.exception()
                if exc is not None:
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(
                            lambda e=exc: (not done_fut.done()) and done_fut.set_exception(e)
                        )
                else:
                    result = fut.result()
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(
                            lambda r=result: (not done_fut.done()) and done_fut.set_result(r)
                        )

            cf.add_done_callback(_on_done)
            egress_err_cls: str | None = None
            try:
                res = await asyncio.wait_for(done_fut, timeout=self._fetch_timeout_s)
            except egress.EgressUnavailable as exc:
                egress_err_cls = exc.error_class
            except TimeoutError:
                if self._fetcher is None:
                    egress_err_cls = "timeout"
                else:
                    res = Nip05Result("transient", None, "timeout")
            except (OSError, ValueError, RuntimeError, safety.SafetyError) as exc:
                res = Nip05Result("transient", None, str(exc) or type(exc).__name__)
            except Exception as exc:  # noqa: BLE001
                _LOG.warning("domain check failed unexpectedly: %s", type(exc).__name__)
                res = Nip05Result("transient", None, type(exc).__name__)

            if egress_err_cls is not None:
                self._record_egress_failure(egress_err_cls)
                candidates.clear()
                if egress_err_cls in _CLEAR_RATE_ON_EGRESS_CLASSES:
                    self._last_fetch_at.pop(bare_dom, None)
                return

            await self._run_db(
                self.store.record_domain_result,
                claim,
                res.kind,
                res.pubkey,
                float(self._clock()),
            )
            checked += 1

        try:
            while candidates or in_tick_tasks:
                while candidates:
                    next_claim, next_bare = candidates[0]
                    executor = self._try_acquire_slot(next_bare)
                    if executor is None:
                        break
                    candidates.popleft()
                    self._last_fetch_at[next_bare] = float(self._clock())
                    task = asyncio.create_task(_run_domain(next_claim, next_bare, executor))
                    in_tick_tasks.add(task)
                if not in_tick_tasks:
                    # All remaining slots are held by timed-out background threads or closed.
                    break
                done, in_tick_tasks = await asyncio.wait(
                    in_tick_tasks, return_when=asyncio.FIRST_COMPLETED
                )
                for finished in done:
                    with contextlib.suppress(Exception):
                        finished.result()
        finally:
            for t in in_tick_tasks:
                t.cancel()
            if in_tick_tasks:
                await asyncio.gather(*in_tick_tasks, return_exceptions=True)

        return checked

    async def refresh_verified(self, *, now: float | None = None) -> dict[str, str]:
        """Load active verified domains from SQLite and update the indexer snapshot."""
        ts_now = float(self._clock()) if now is None else float(now)
        verified: dict[str, str] = await self._run_db(self.store.verified_publisher_domains, ts_now)
        await self._run_db(self.indexer.set_publisher_domains, verified)
        return verified

    async def _ping_helper(self) -> bool:
        """Ping the local egress helper and update health state; never raises."""
        try:
            await egress.ping(socket_path=self._egress_socket)
        except egress.EgressUnavailable as exc:
            self._record_egress_failure(exc.error_class)
            return False
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("egress helper ping failed: %s", type(exc).__name__)
            self._record_egress_failure("unreachable")
            return False
        self._record_egress_ok(float(self._clock()))
        return True

    async def tick(self) -> dict[str, str]:
        """Run one verifier tick: helper ping, optional profile poll, due checks, and cache sync."""
        egress_ok = True
        if self._fetcher is None:
            egress_ok = await self._ping_helper()

        ts_now = float(self._clock())
        if self.indexer.is_ready():
            should_poll = self._last_profile_poll_at is None or (
                ts_now - self._last_profile_poll_at
            ) >= float(PROFILE_POLL_S)
            if should_poll:
                try:
                    await self.poll_profiles(now=ts_now)
                except Exception as exc:  # noqa: BLE001
                    _LOG.warning("publisher profile poll failed: %s", type(exc).__name__)
            if egress_ok:
                await self.check_due_domains(now=float(self._clock()))
        verified = await self.refresh_verified(now=float(self._clock()))
        await self._run_db(self.indexer.refresh_catalog_guard, now=float(self._clock()))
        return verified
