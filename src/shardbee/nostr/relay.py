"""Async multi-relay NIP-01 client with concurrent publish, query, verification, and dedupe."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import time
from collections.abc import Iterable
from typing import Any

import aiohttp

from shardbee.nostr.event import (
    Event,
    compute_event_id,
    get_d_tag,
    is_addressable_kind,
    is_replaceable_kind,
    select_winning_event,
    verify_event,
)
from shardbee.safety import SSRFError, validate_url

_WS_SCHEMES = frozenset({"ws", "wss"})
MAX_MALFORMED_FRAMES_PER_RELAY = 256
MAX_MALFORMED_BYTES_PER_RELAY = 256 * 1024


def _event_matches_filter(ev: Event, flt: dict[str, Any]) -> bool:
    """NIP-01 per-event filter match used before charging shared query budgets (#33)."""
    ids = flt.get("ids")
    if isinstance(ids, (list, tuple, set, frozenset)) and not any(
        isinstance(x, str) and ev.id.startswith(x) for x in ids
    ):
        return False
    authors = flt.get("authors")
    if isinstance(authors, (list, tuple, set, frozenset)) and not any(
        isinstance(x, str) and ev.pubkey.startswith(x) for x in authors
    ):
        return False
    kinds = flt.get("kinds")
    if isinstance(kinds, (list, tuple, set, frozenset)) and ev.kind not in kinds:
        return False
    since = flt.get("since")
    if since is not None and not isinstance(since, bool) and ev.created_at < int(since):
        return False
    until = flt.get("until")
    if until is not None and not isinstance(until, bool) and ev.created_at > int(until):
        return False
    for key, vals in flt.items():
        if (
            key.startswith("#")
            and len(key) >= 2
            and isinstance(vals, (list, tuple, set, frozenset))
        ):
            tag_name = key[1:]
            ev_vals = {t[1] for t in ev.tags if len(t) >= 2 and t[0] == tag_name}
            if not ev_vals.intersection(vals):
                return False
    return True


def _event_matches_filters(ev: Event, filters: list[dict[str, Any]]) -> bool:
    return (not filters) or any(_event_matches_filter(ev, flt) for flt in filters)


class _SharedQueryBudget:
    """Fair per-relay reserved + shared-release event/byte budget across concurrent readers (#33)."""

    __slots__ = (
        "max_events",
        "max_bytes",
        "share_b",
        "res_ev",
        "free_ev",
        "res_b",
        "free_b",
        "delivered",
        "active",
        "waiting",
        "cond",
        "used_events",
        "used_bytes",
        "seen_keys",
        "truncated",
        "protect_primary",
    )

    def __init__(
        self,
        max_events: int | None,
        max_bytes: int | None,
        n_relays: int = 1,
        *,
        protect_primary: bool = False,
    ) -> None:
        n = max(1, int(n_relays))
        # Catalog only: relay 0's reservation is never reclaimed early, so a slow primary still runs its REQ.
        self.protect_primary = protect_primary
        self.max_events = max_events
        self.max_bytes = max_bytes
        if max_events is not None:
            share_e = max_events // n
            self.res_ev = [share_e] * n
            self.free_ev = max_events - share_e * n
        else:
            self.res_ev = [0] * n
            self.free_ev = 0
        if max_bytes is not None:
            share_b = max_bytes // n
            self.share_b = share_b
            self.res_b = [share_b] * n
            self.free_b = max_bytes - share_b * n
        else:
            self.share_b = 0
            self.res_b = [0] * n
            self.free_b = 0
        self.delivered = [0] * n
        self.active: set[int] = set(range(n))
        self.waiting: set[int] = set()
        self.cond = asyncio.Condition()
        self.used_events = 0
        self.used_bytes = 0
        self.seen_keys: set[tuple[str, str]] = set()
        self.truncated = False

    def has_seen(self, key: tuple[str, str]) -> bool:
        return key in self.seen_keys

    def globally_exhausted(self) -> bool:
        ev_out = (
            self.max_events is not None
            and (sum(self.res_ev[r] for r in self.active) + self.free_ev) <= 0
        )
        b_out = (
            self.max_bytes is not None
            and (sum(self.res_b[r] for r in self.active) + self.free_b) <= 0
        )
        return ev_out or b_out

    async def try_charge_valid(
        self, rid: int, key: tuple[str, str], msg_bytes: int, *, wait_grace: float = 0.5
    ) -> tuple[bool, bool]:
        """Charge a verified, filter-matched event; returns (allowed, is_duplicate)."""
        deadline = time.monotonic() + max(0.01, float(wait_grace))
        async with self.cond:
            if key in self.seen_keys:
                return True, True
            need_ev = 1 if self.max_events is not None else 0
            need_b = msg_bytes if self.max_bytes is not None else 0
            while True:
                avail_ev = (self.res_ev[rid] + self.free_ev) if self.max_events is not None else 1
                avail_b = (
                    (self.res_b[rid] + self.free_b) if self.max_bytes is not None else msg_bytes
                )
                tot_ev = (
                    (sum(self.res_ev[r] for r in self.active) + self.free_ev)
                    if self.max_events is not None
                    else 1
                )
                tot_b = (
                    (sum(self.res_b[r] for r in self.active) + self.free_b)
                    if self.max_bytes is not None
                    else msg_bytes
                )
                if avail_ev >= need_ev and avail_b >= need_b:
                    if self.max_events is not None:
                        take_e = min(self.res_ev[rid], need_ev)
                        self.res_ev[rid] -= take_e
                        self.free_ev -= need_ev - take_e
                    if self.max_bytes is not None:
                        take_b = min(self.res_b[rid], need_b)
                        self.res_b[rid] -= take_b
                        self.free_b -= need_b - take_b
                    self.used_events += 1
                    self.used_bytes += msg_bytes
                    self.delivered[rid] += 1
                    self.seen_keys.add(key)
                    return True, False
                if (
                    self.max_bytes is not None
                    and self.delivered[rid] == 0
                    and need_b > self.share_b
                    and avail_ev >= need_ev
                    and tot_b >= need_b
                ):
                    if self.max_events is not None:
                        take_e = min(self.res_ev[rid], need_ev)
                        self.res_ev[rid] -= take_e
                        self.free_ev -= need_ev - take_e
                    rem_b = need_b
                    take_own = min(self.res_b[rid], rem_b)
                    self.res_b[rid] -= take_own
                    rem_b -= take_own
                    take_free = min(self.free_b, rem_b)
                    self.free_b -= take_free
                    rem_b -= take_free
                    for o in sorted(
                        (r for r in self.active if r != rid and self.res_b[r] > 0),
                        key=lambda r: -self.res_b[r],
                    ):
                        if rem_b <= 0:
                            break
                        borrow = min(self.res_b[o], rem_b)
                        self.res_b[o] -= borrow
                        rem_b -= borrow
                    self.used_events += 1
                    self.used_bytes += msg_bytes
                    self.delivered[rid] += 1
                    self.seen_keys.add(key)
                    self.cond.notify_all()
                    return True, False
                other_running = self.active - self.waiting - {rid}
                if tot_ev < need_ev or tot_b < need_b or not other_running:
                    self.truncated = True
                    self.cond.notify_all()
                    return False, False
                rem = deadline - time.monotonic()
                if rem <= 0:
                    reclaimed = 0
                    for o in list(self.active):
                        if o == rid or (self.protect_primary and o == 0) or self.delivered[o] > 0:
                            continue
                        if self.max_events is not None and self.res_ev[o] > 0:
                            self.free_ev += self.res_ev[o]
                            reclaimed += self.res_ev[o]
                            self.res_ev[o] = 0
                        if self.max_bytes is not None and self.res_b[o] > 0:
                            self.free_b += self.res_b[o]
                            reclaimed += self.res_b[o]
                            self.res_b[o] = 0
                    if reclaimed > 0:
                        self.cond.notify_all()
                        continue
                    self.truncated = True
                    self.cond.notify_all()
                    return False, False
                self.waiting.add(rid)
                try:
                    if not (self.active - self.waiting):
                        self.truncated = True
                        self.cond.notify_all()
                        return False, False
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(self.cond.wait(), timeout=rem)
                finally:
                    self.waiting.discard(rid)
                if key in self.seen_keys:
                    return True, True

    async def release(self, rid: int) -> None:
        """Release a finished relay's unused reservation back to the shared pool."""
        async with self.cond:
            if rid in self.active:
                self.active.discard(rid)
                self.waiting.discard(rid)
                if self.max_events is not None:
                    self.free_ev += self.res_ev[rid]
                    self.res_ev[rid] = 0
                if self.max_bytes is not None:
                    self.free_b += self.res_b[rid]
                    self.res_b[rid] = 0
                self.cond.notify_all()


def _make_session(timeout: float) -> aiohttp.ClientSession:
    tc = aiohttp.TraceConfig()

    async def _block_redirect(*_args: Any) -> None:
        raise SSRFError("WebSocket redirects are forbidden")

    tc.on_request_redirect.append(_block_redirect)
    return aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout), trace_configs=[tc])


class RelayPool:
    """Thin multi-relay NIP-01 client over aiohttp WebSockets."""

    def __init__(
        self,
        urls: Iterable[str],
        *,
        timeout: float = 10.0,
        allow_loopback: bool = False,
        allowed_schemes: frozenset[str] | None = None,
        max_msg_size: int | None = None,
        max_events_per_query: int | None = None,
        max_bytes_per_query: int | None = None,
    ) -> None:
        self.urls = list(urls)
        self.timeout = timeout
        self._allow_loopback = allow_loopback
        self._allowed_schemes = (
            _WS_SCHEMES
            if allowed_schemes is None
            else frozenset(s.lower() for s in allowed_schemes)
        )
        if max_msg_size is not None and max_msg_size <= 0:
            raise ValueError("max_msg_size must be positive")
        if max_events_per_query is not None and max_events_per_query <= 0:
            raise ValueError("max_events_per_query must be positive")
        if max_bytes_per_query is not None and max_bytes_per_query <= 0:
            raise ValueError("max_bytes_per_query must be positive")
        self._max_msg_size = max_msg_size
        self._max_events_per_query = max_events_per_query
        self._max_bytes_per_query = max_bytes_per_query
        self.last_query_truncated: bool = False
        self.last_query_bytes: int = 0
        self.last_query_events_charged: int = 0
        self.last_query_max_relay_events: int = 0
        self.last_query_relays: tuple[tuple[bool, bool, int, int | None], ...] = ()
        self._session: aiohttp.ClientSession | None = None

    def _ws_connect_kwargs(self) -> dict[str, Any]:
        return {"max_msg_size": self._max_msg_size} if self._max_msg_size is not None else {}

    async def __aenter__(self) -> RelayPool:
        self._session = _make_session(self.timeout)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def _publish_one(
        self, session: aiohttp.ClientSession, url: str, event: Event, timeout: float
    ) -> tuple[bool, str]:
        try:
            async with asyncio.timeout(timeout):
                await asyncio.to_thread(
                    validate_url,
                    url,
                    allow_loopback=self._allow_loopback,
                    allowed_schemes=self._allowed_schemes,
                )
                async with session.ws_connect(url, **self._ws_connect_kwargs()) as ws:
                    await ws.send_json(["EVENT", event.to_dict()])
                    async for msg in ws:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            frame = json.loads(msg.data)
                            if (
                                isinstance(frame, list)
                                and len(frame) >= 4
                                and frame[0] == "OK"
                                and frame[1] == event.id
                            ):
                                return (frame[2] is True), str(frame[3])
                        elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                            break
            return False, "connection closed without OK"
        except Exception as exc:
            return False, str(exc)

    async def _run_all(self, fn: Any, timeout: float | None) -> list[Any]:
        eff, owns = self.timeout if timeout is None else timeout, self._session is None
        session = self._session or _make_session(eff)
        try:
            return list(await asyncio.gather(*(fn(session, u, eff) for u in self.urls)))
        finally:
            if owns:
                await session.close()

    async def _run_all_indexed(self, fn: Any, timeout: float | None) -> list[Any]:
        eff, owns = self.timeout if timeout is None else timeout, self._session is None
        session = self._session or _make_session(eff)
        try:
            return list(
                await asyncio.gather(*(fn(i, session, u, eff) for i, u in enumerate(self.urls)))
            )
        finally:
            if owns:
                await session.close()

    async def publish(
        self, event: Event, *, timeout: float | None = None
    ) -> dict[str, tuple[bool, str]]:
        if not verify_event(event):
            raise ValueError("refusing to publish event with invalid signature")
        return dict(
            zip(
                self.urls,
                await self._run_all(lambda s, u, t: self._publish_one(s, u, event, t), timeout),
                strict=True,
            )
        )

    async def _query_one(
        self,
        rid: int,
        session: aiohttp.ClientSession,
        url: str,
        filters: list[dict[str, Any]],
        timeout: float,
        *,
        budget: _SharedQueryBudget,
        verify: bool = True,
    ) -> tuple[bool, list[tuple[Event, float]], bool, int, int, int | None]:
        sub_id = secrets.token_hex(8)
        out: list[tuple[Event, float]] = []
        ok, truncated, rx_bytes, raw_events = False, False, 0, 0
        oldest_ts: int | None = None
        junk_frames, junk_bytes = 0, 0
        relay_seen_keys: set[tuple[str, str]] = set()
        req_sent = False

        def _note_ts(ts: int) -> None:
            nonlocal oldest_ts
            if oldest_ts is None or ts < oldest_ts:
                oldest_ts = ts

        def _charge_junk(n_bytes: int) -> bool:
            nonlocal junk_frames, junk_bytes
            junk_frames += 1
            junk_bytes += n_bytes
            return (
                junk_frames <= MAX_MALFORMED_FRAMES_PER_RELAY
                and junk_bytes <= MAX_MALFORMED_BYTES_PER_RELAY
            )

        blocked_on_budget = False
        try:
            async with asyncio.timeout(timeout):
                await asyncio.to_thread(
                    validate_url,
                    url,
                    allow_loopback=self._allow_loopback,
                    allowed_schemes=self._allowed_schemes,
                )
                async with session.ws_connect(url, **self._ws_connect_kwargs()) as ws:
                    if budget.globally_exhausted():
                        budget.truncated = True
                        # REQ was never sent -> ok MUST remain False (#33).
                        return False, out, True, 0, 0, None
                    await ws.send_json(["REQ", sub_id, *filters])
                    req_sent = True
                    async for msg in ws:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            raw_text = msg.data
                            msg_bytes = len(raw_text.encode("utf-8", errors="replace"))
                            if self._max_msg_size is not None and msg_bytes > self._max_msg_size:
                                truncated = True
                                with contextlib.suppress(Exception):
                                    await ws.send_json(["CLOSE", sub_id])
                                break
                            arrived_at = time.time()
                            try:
                                frame = json.loads(raw_text)
                            except (json.JSONDecodeError, RecursionError):
                                if not _charge_junk(msg_bytes):
                                    truncated = True
                                    with contextlib.suppress(Exception):
                                        await ws.send_json(["CLOSE", sub_id])
                                    break
                                continue
                            if not (
                                isinstance(frame, list) and len(frame) >= 2 and frame[1] == sub_id
                            ):
                                if not _charge_junk(msg_bytes):
                                    truncated = True
                                    with contextlib.suppress(Exception):
                                        await ws.send_json(["CLOSE", sub_id])
                                    break
                                continue
                            if frame[0] == "EVENT" and len(frame) >= 3:
                                raw_events += 1
                                raw_ev = frame[2]
                                parsed_ev: Event | None = None
                                if isinstance(raw_ev, dict):
                                    try:
                                        cand = Event.from_dict(raw_ev)
                                        if (
                                            _event_matches_filters(cand, filters)
                                            and compute_event_id(
                                                cand.pubkey,
                                                cand.created_at,
                                                cand.kind,
                                                cand.tags,
                                                cand.content,
                                            )
                                            == cand.id
                                        ):
                                            parsed_ev = cand
                                    except (ValueError, TypeError, UnicodeEncodeError):
                                        parsed_ev = None
                                if parsed_ev is None:
                                    if not _charge_junk(msg_bytes):
                                        truncated = True
                                        with contextlib.suppress(Exception):
                                            await ws.send_json(["CLOSE", sub_id])
                                        break
                                    continue
                                dedup_key = (parsed_ev.id, parsed_ev.sig)
                                if dedup_key in relay_seen_keys:
                                    if not _charge_junk(msg_bytes):
                                        truncated = True
                                        with contextlib.suppress(Exception):
                                            await ws.send_json(["CLOSE", sub_id])
                                        break
                                    continue
                                relay_seen_keys.add(dedup_key)
                                if budget.has_seen(dedup_key):
                                    _note_ts(parsed_ev.created_at)
                                    continue
                                if verify and not verify_event(parsed_ev):
                                    if not _charge_junk(msg_bytes):
                                        truncated = True
                                        with contextlib.suppress(Exception):
                                            await ws.send_json(["CLOSE", sub_id])
                                        break
                                    continue
                                blocked_on_budget = True
                                allowed, is_dup = await budget.try_charge_valid(
                                    rid,
                                    dedup_key,
                                    msg_bytes,
                                    wait_grace=min(0.5, float(timeout) * 0.25),
                                )
                                blocked_on_budget = False
                                if is_dup:
                                    _note_ts(parsed_ev.created_at)
                                    continue
                                if not allowed:
                                    ok = req_sent and (bool(out) or oldest_ts is not None)
                                    truncated = True
                                    with contextlib.suppress(Exception):
                                        await ws.send_json(["CLOSE", sub_id])
                                    break
                                rx_bytes += msg_bytes
                                _note_ts(parsed_ev.created_at)
                                out.append((parsed_ev, arrived_at))
                            elif frame[0] == "EOSE":
                                ok = True
                                await ws.send_json(["CLOSE", sub_id])
                                break
                            elif frame[0] == "CLOSED":
                                break
                            else:
                                if not _charge_junk(msg_bytes):
                                    truncated = True
                                    with contextlib.suppress(Exception):
                                        await ws.send_json(["CLOSE", sub_id])
                                    break
                        elif msg.type == aiohttp.WSMsgType.BINARY:
                            if not _charge_junk(len(msg.data)):
                                truncated = True
                                with contextlib.suppress(Exception):
                                    await ws.send_json(["CLOSE", sub_id])
                                break
                        elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                            if msg.type == aiohttp.WSMsgType.ERROR:
                                exc = (
                                    msg.data
                                    if isinstance(msg.data, BaseException)
                                    else ws.exception()
                                )
                                if ws.close_code == aiohttp.WSCloseCode.MESSAGE_TOO_BIG or (
                                    isinstance(exc, aiohttp.WebSocketError)
                                    and getattr(exc, "code", None)
                                    == aiohttp.WSCloseCode.MESSAGE_TOO_BIG
                                ):
                                    truncated = True
                            break
        except TimeoutError:
            if blocked_on_budget:
                truncated = True
                ok = req_sent and (bool(out) or oldest_ts is not None)
        except Exception:
            pass
        finally:
            await budget.release(rid)
        return ok, out, truncated, rx_bytes, raw_events, oldest_ts

    async def query_bounded(
        self,
        filters: list[dict[str, Any]],
        *,
        timeout: float | None = None,
        verify: bool = True,
        max_events: int | None = None,
        max_bytes: int | None = None,
        protect_primary: bool = False,
    ) -> tuple[list[tuple[Event, float]], int, bool, int]:
        """Query all relays under fair shared event/byte budgets; returns (events, ok_relays, truncated, total_bytes)."""
        ev_cap = self._max_events_per_query if max_events is None else max_events
        byte_cap = self._max_bytes_per_query if max_bytes is None else max_bytes
        budget = _SharedQueryBudget(
            ev_cap, byte_cap, n_relays=len(self.urls), protect_primary=protect_primary
        )
        results = await self._run_all_indexed(
            lambda rid, s, u, t: self._query_one(
                rid, s, u, filters, t, budget=budget, verify=verify
            ),
            timeout,
        )
        ok_relays = sum(1 for ok, _, _, _, _, _ in results if ok)
        any_truncated = budget.truncated or any(trunc for _, _, trunc, _, _, _ in results)
        total_bytes = sum(nb for _, _, _, nb, _, _ in results)
        self.last_query_truncated = any_truncated
        self.last_query_bytes = total_bytes
        self.last_query_events_charged = budget.used_events
        self.last_query_max_relay_events = max((rc for _, _, _, _, rc, _ in results), default=0)
        self.last_query_relays = tuple(
            (ok, trunc, rc, oldest) for ok, _, trunc, _, rc, oldest in results
        )

        by_id: dict[str, tuple[Event, float]] = {}
        for _, batch, _, _, _, _ in results:
            for ev, seen_at in batch:
                if ev.id not in by_id or seen_at < by_id[ev.id][1]:
                    by_id[ev.id] = (ev, seen_at)

        regular, addr, repl = [], {}, {}
        for ev, seen_at in by_id.values():
            if is_addressable_kind(ev.kind):
                k = (ev.kind, ev.pubkey, get_d_tag(ev))
                if k not in addr or select_winning_event(addr[k][0], ev) is ev:
                    addr[k] = (ev, seen_at)
            elif is_replaceable_kind(ev.kind):
                k2 = (ev.kind, ev.pubkey)
                if k2 not in repl or select_winning_event(repl[k2][0], ev) is ev:
                    repl[k2] = (ev, seen_at)
            else:
                regular.append((ev, seen_at))
        merged = regular + list(addr.values()) + list(repl.values())
        merged.sort(key=lambda item: (-item[0].created_at, item[0].id))
        return merged, ok_relays, any_truncated, total_bytes

    async def query_detailed(
        self, filters: list[dict[str, Any]], *, timeout: float | None = None, verify: bool = True
    ) -> tuple[list[tuple[Event, float]], int]:
        merged, ok_relays, _, _ = await self.query_bounded(filters, timeout=timeout, verify=verify)
        return merged, ok_relays

    async def query(
        self, filters: list[dict[str, Any]], *, timeout: float | None = None, verify: bool = True
    ) -> list[Event]:
        items, _ = await self.query_detailed(filters, timeout=timeout, verify=verify)
        return [ev for ev, _ in items]

    async def query_paginated(
        self,
        base_filter: dict[str, Any],
        *,
        limit: int = 200,
        max_pages: int = 20,
        timeout: float | None = None,
        verify: bool = True,
        backfill_cursors: dict[str, Any] | None = None,
    ) -> list[Event]:
        """Paginate each relay independently with its own `until` cursor and merge/dedupe (P2, R2, R3)."""
        eff_limit = max(1, int(limit))
        eff_pages = max(1, int(max_pages))
        eff_timeout = self.timeout if timeout is None else timeout

        async def _paginate_one(
            rid: int, session: aiohttp.ClientSession, url: str, t: float
        ) -> list[Event]:
            raw_cur = backfill_cursors.get(url) if backfill_cursors is not None else None
            if isinstance(raw_cur, tuple):
                resume_until: int | None = int(raw_cur[0])
                prev_head_ts: int | None = None if raw_cur[1] is None else int(raw_cur[1])
            elif raw_cur is not None:
                resume_until, prev_head_ts = int(raw_cur), None
            else:
                resume_until, prev_head_ts = None, None

            # R3: guard max_pages == 1 so a saved backfill cursor never moves backwards.
            in_backfill = resume_until is not None and eff_pages == 1
            until: int | None = resume_until if in_backfill else None
            cycle_head_ts: int | None = None
            seen_ids: set[str] = set()
            collected: list[Event] = []
            finished = False
            for _ in range(eff_pages):
                flt = {**base_filter, "limit": eff_limit}
                if until is not None:
                    flt["until"] = until
                ev_cap = (
                    max(self._max_events_per_query, eff_limit)
                    if self._max_events_per_query is not None
                    else eff_limit
                )
                budget = _SharedQueryBudget(ev_cap, self._max_bytes_per_query, n_relays=1)
                ok, batch, trunc, _, raw_cnt, oldest_ts = await self._query_one(
                    rid, session, url, [flt], t, budget=budget, verify=verify
                )
                if not ok:
                    break
                if cycle_head_ts is None and until is None and batch:
                    cycle_head_ts = max(ev.created_at for ev, _ in batch)
                new_evs = [ev for ev, _ in batch if ev.id not in seen_ids]
                for ev in new_evs:
                    seen_ids.add(ev.id)
                    collected.append(ev)

                # R2: compute min_ts/next_until before checking `not new_evs`, stepping down by 1 on a same-timestamp wall.
                min_ts = (
                    oldest_ts
                    if oldest_ts is not None
                    else (min(ev.created_at for ev, _ in batch) if batch else None)
                )
                if min_ts is None:
                    if not in_backfill and resume_until is not None:
                        in_backfill = True
                        until = resume_until
                        continue
                    finished = True
                    break
                next_until = min_ts if (until is None or min_ts < until) else until - 1

                if not in_backfill and resume_until is not None:
                    # R3: walk from head until reaching prev_head_ts before jumping to resume_until.
                    reached_prev = prev_head_ts is None or min_ts <= prev_head_ts
                    if reached_prev or (raw_cnt < eff_limit and not trunc):
                        in_backfill = True
                        if raw_cnt < eff_limit and not trunc and min_ts <= resume_until:
                            finished = True
                            break
                        next_jump = min(next_until, resume_until)
                        if next_jump < 0:
                            finished = True
                            break
                        until = next_jump
                        continue
                    if next_until < 0:
                        in_backfill = True
                        until = resume_until
                        continue
                    until = next_until
                    continue

                if raw_cnt < eff_limit and not trunc:
                    finished = True
                    break
                if next_until < 0:
                    finished = True
                    break
                until = next_until

            if backfill_cursors is not None:
                if finished:
                    backfill_cursors.pop(url, None)
                elif resume_until is not None and not in_backfill:
                    backfill_cursors[url] = (resume_until, prev_head_ts)
                elif until is not None:
                    saved_head = cycle_head_ts if cycle_head_ts is not None else prev_head_ts
                    saved_until = min(until, resume_until) if resume_until is not None else until
                    backfill_cursors[url] = (saved_until, saved_head)
            return collected

        per_relay = await self._run_all_indexed(_paginate_one, eff_timeout)
        by_id: dict[str, Event] = {}
        for batch in per_relay:
            for ev in batch:
                by_id.setdefault(ev.id, ev)
        return sorted(by_id.values(), key=lambda ev: (-ev.created_at, ev.id))
