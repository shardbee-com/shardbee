"""NIP-01 Nostr event construction, serialization, signing, verification, and replacement rules."""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any

from shardbee.nostr.keys import KeyPair, schnorr_verify

_HEX64, _HEX128 = re.compile(r"^[0-9a-f]{64}\Z"), re.compile(r"^[0-9a-f]{128}\Z")
_MAX_SAFE_INT = (1 << 53) - 1


@dataclass(frozen=True)
class Event:
    id: str
    pubkey: str
    created_at: int
    kind: int
    tags: tuple[tuple[str, ...], ...]
    content: str
    sig: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "pubkey": self.pubkey,
            "created_at": self.created_at,
            "kind": self.kind,
            "tags": [list(t) for t in self.tags],
            "content": self.content,
            "sig": self.sig,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Event:
        if not isinstance(raw, dict):
            raise ValueError("event must be a JSON object")
        try:
            eid, pk, ts, kind, tags, content, sig = (
                raw["id"],
                raw["pubkey"],
                raw["created_at"],
                raw["kind"],
                raw["tags"],
                raw["content"],
                raw["sig"],
            )
        except KeyError as exc:
            raise ValueError(f"missing event field: {exc}") from exc
        if (
            not all(isinstance(s, str) for s in (eid, pk, content, sig))
            or not isinstance(ts, int)
            or isinstance(ts, bool)
            or not (0 <= ts <= _MAX_SAFE_INT)
            or not isinstance(kind, int)
            or isinstance(kind, bool)
            or not (0 <= kind <= 65535)
            or not isinstance(tags, (list, tuple))
            or not all(
                isinstance(t, (list, tuple)) and all(isinstance(x, str) for x in t) for t in tags
            )
        ):
            raise ValueError("invalid event field types or range")
        return cls(eid, pk, ts, kind, tuple(tuple(t) for t in tags), content, sig)


def compute_event_id(
    pubkey: str,
    created_at: int,
    kind: int,
    tags: list[list[str]] | tuple[tuple[str, ...], ...],
    content: str,
) -> str:
    return hashlib.sha256(
        json.dumps(
            [0, pubkey, created_at, kind, [list(t) for t in tags], content],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()


def sign_event(
    keypair: KeyPair,
    kind: int,
    content: str,
    tags: list[list[str]] | None = None,
    *,
    created_at: int | None = None,
    aux_rand: bytes | None = None,
) -> Event:
    ts, tag_t = (
        (int(time.time()) if created_at is None else int(created_at)),
        tuple(tuple(t) for t in (tags or [])),
    )
    eid = compute_event_id(keypair.pubkey_hex, ts, kind, tag_t, content)
    return Event(
        eid,
        keypair.pubkey_hex,
        ts,
        kind,
        tag_t,
        content,
        keypair.sign(bytes.fromhex(eid), aux_rand=aux_rand).hex(),
    )


def verify_event(event: Event | dict[str, Any]) -> bool:
    try:
        ev = event if isinstance(event, Event) else Event.from_dict(event)
        if (
            not (_HEX64.match(ev.id) and _HEX64.match(ev.pubkey) and _HEX128.match(ev.sig))
            or not (0 <= ev.kind <= 65535)
            or not (0 <= ev.created_at <= _MAX_SAFE_INT)
        ):
            return False
        if compute_event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content) != ev.id:
            return False
    except (ValueError, UnicodeEncodeError):
        return False
    return schnorr_verify(bytes.fromhex(ev.pubkey), bytes.fromhex(ev.id), bytes.fromhex(ev.sig))


def is_replaceable_kind(kind: int) -> bool:
    return kind in (0, 3) or 10000 <= kind < 20000


def is_addressable_kind(kind: int) -> bool:
    return 30000 <= kind < 40000


def get_d_tag(event: Event) -> str:
    return next((t[1] for t in event.tags if len(t) >= 2 and t[0] == "d"), "")


def select_winning_event(existing: Event, candidate: Event) -> Event:
    return (
        candidate
        if (
            candidate.created_at > existing.created_at
            or (candidate.created_at == existing.created_at and candidate.id < existing.id)
        )
        else existing
    )
