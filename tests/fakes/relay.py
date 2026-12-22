"""Protocol-faithful NIP-01 fake Nostr relay on loopback (127.0.0.1:0).

Supports REQ, EVENT, OK, EOSE, CLOSE, NIP-01 filter matching, live push to open
subscriptions, and NIP-01 addressable/replaceable replacement (newest created_at,
tie-break to lowest id).
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import aiohttp
from aiohttp import web

from shardbee.nostr.event import (
    Event,
    get_d_tag,
    is_addressable_kind,
    is_replaceable_kind,
    select_winning_event,
    verify_event,
)


def _matches_filter(ev: Event, flt: dict[str, Any]) -> bool:
    if "ids" in flt and ev.id not in flt["ids"]:
        return False
    if "authors" in flt and ev.pubkey not in flt["authors"]:
        return False
    if "kinds" in flt and ev.kind not in flt["kinds"]:
        return False
    if "since" in flt and ev.created_at < int(flt["since"]):
        return False
    if "until" in flt and ev.created_at > int(flt["until"]):
        return False
    for key, vals in flt.items():
        if key.startswith("#") and len(key) == 2:
            tag_name = key[1]
            ev_vals = {t[1] for t in ev.tags if len(t) >= 2 and t[0] == tag_name}
            if not ev_vals.intersection(vals):
                return False
    return True


class FakeRelay:
    """In-memory NIP-01 relay served over WebSocket on 127.0.0.1:0."""

    def __init__(
        self,
        *,
        reject_kinds: set[int] | None = None,
        verify_signatures: bool = True,
        publish_delays: dict[int, float] | None = None,
        eose_delay: float = 0.0,
        max_events_per_req: int | None = None,
    ) -> None:
        self.reject_kinds = reject_kinds or set()
        self.verify_signatures = verify_signatures
        self.publish_delays = publish_delays or {}
        self.eose_delay = eose_delay
        self.max_events_per_req = max_events_per_req
        self._regular: dict[str, Event] = {}
        self._replaceable: dict[tuple[int, str], Event] = {}
        self._addressable: dict[tuple[int, str, str], Event] = {}
        self._ephemeral_seen: dict[str, None] = {}
        self._subs: dict[tuple[web.WebSocketResponse, str], list[dict[str, Any]]] = {}
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}"

    def all_events(self) -> list[Event]:
        evs = (
            list(self._regular.values())
            + list(self._replaceable.values())
            + list(self._addressable.values())
        )
        evs.sort(key=lambda e: (-e.created_at, e.id))
        return evs

    def inject_event(self, ev: Event) -> None:
        """Directly store an event (e.g., to seed a relay with a bad or pre-existing event)."""
        self._store(ev)

    def _store(self, ev: Event) -> tuple[bool, str]:
        if (
            20000 <= ev.kind < 30000
        ):  # NIP-01 ephemeral events are not stored; dedupe id for live push (G18)
            if ev.id in self._ephemeral_seen:
                return True, "duplicate: already seen ephemeral event"
            self._ephemeral_seen[ev.id] = None
            if len(self._ephemeral_seen) > 4096:
                self._ephemeral_seen.pop(next(iter(self._ephemeral_seen)))
            return True, ""
        if is_addressable_kind(ev.kind):
            key_a = (ev.kind, ev.pubkey, get_d_tag(ev))
            existing = self._addressable.get(key_a)
            if existing is not None:
                if existing.id == ev.id:
                    return True, "duplicate: already have this event"
                winner = select_winning_event(existing, ev)
                self._addressable[key_a] = winner
                if winner.id != ev.id:
                    return True, "duplicate: superseded by newer or lower-id event"
            else:
                self._addressable[key_a] = ev
            return True, ""
        if is_replaceable_kind(ev.kind):
            key_r = (ev.kind, ev.pubkey)
            existing = self._replaceable.get(key_r)
            if existing is not None:
                if existing.id == ev.id:
                    return True, "duplicate: already have this event"
                winner = select_winning_event(existing, ev)
                self._replaceable[key_r] = winner
                if winner.id != ev.id:
                    return True, "duplicate: superseded"
            else:
                self._replaceable[key_r] = ev
            return True, ""
        if ev.id in self._regular:
            return True, "duplicate: already have this event"
        self._regular[ev.id] = ev
        return True, ""

    async def _handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        try:
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                try:
                    frame = json.loads(msg.data)
                except json.JSONDecodeError:
                    await ws.send_json(["NOTICE", "invalid JSON"])
                    continue
                if not isinstance(frame, list) or len(frame) < 2:
                    await ws.send_json(["NOTICE", "invalid message"])
                    continue
                kind = frame[0]
                if kind == "EVENT" and len(frame) >= 2:
                    raw = frame[1]
                    eid = raw.get("id", "") if isinstance(raw, dict) else ""
                    try:
                        ev = Event.from_dict(raw)
                    except ValueError as exc:
                        await ws.send_json(["OK", eid, False, f"invalid: {exc}"])
                        continue
                    if ev.kind in self.reject_kinds:
                        await ws.send_json(["OK", ev.id, False, "blocked: kind rejected"])
                        continue
                    if self.verify_signatures and not verify_event(ev):
                        await ws.send_json(["OK", ev.id, False, "invalid: bad signature or id"])
                        continue
                    if (dly := self.publish_delays.get(ev.kind, 0.0)) > 0:
                        await asyncio.sleep(dly)
                    ok, reason = self._store(ev)
                    await ws.send_json(["OK", ev.id, ok, reason])
                    if ok and not reason.startswith("duplicate:"):
                        await self._broadcast(ev)
                elif kind == "REQ" and len(frame) >= 3:
                    sub_id = str(frame[1])
                    filters = [f for f in frame[2:] if isinstance(f, dict)]
                    self._subs[(ws, sub_id)] = filters
                    seen: set[str] = set()
                    for flt in filters:
                        limit = flt.get("limit")
                        matched = [ev for ev in self.all_events() if _matches_filter(ev, flt)]
                        eff_limit = limit if isinstance(limit, int) and limit >= 0 else None
                        if self.max_events_per_req is not None:
                            eff_limit = (
                                min(eff_limit, self.max_events_per_req)
                                if eff_limit is not None
                                else self.max_events_per_req
                            )
                        if eff_limit is not None:
                            matched = matched[:eff_limit]
                        for ev in matched:
                            if ev.id not in seen:
                                seen.add(ev.id)
                                await ws.send_json(["EVENT", sub_id, ev.to_dict()])
                    if self.eose_delay > 0:
                        await asyncio.sleep(self.eose_delay)
                    await ws.send_json(["EOSE", sub_id])
                elif kind == "CLOSE" and len(frame) >= 2:
                    self._subs.pop((ws, str(frame[1])), None)
        finally:
            for key in [k for k in self._subs if k[0] is ws]:
                self._subs.pop(key, None)
        return ws

    async def _broadcast(self, ev: Event) -> None:
        for (ws, sub_id), filters in list(self._subs.items()):
            if ws.closed:
                continue
            if any(_matches_filter(ev, flt) for flt in filters):
                try:
                    await ws.send_json(["EVENT", sub_id, ev.to_dict()])
                except Exception:
                    pass

    async def start(self) -> FakeRelay:
        app = web.Application()
        app.router.add_get("/", self._handle_ws)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await self._site.start()
        sockets = self._site._server.sockets  # type: ignore[union-attr]
        self.port = sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self._site = None

    async def __aenter__(self) -> FakeRelay:
        return await self.start()

    async def __aexit__(self, *exc: Any) -> None:
        await self.stop()
