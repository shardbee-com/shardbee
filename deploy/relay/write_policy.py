#!/usr/bin/env python3
"""Stdlib-only strfry write-policy plugin for wss://relay.shardbee.com (M8 D1).

Enforces:
- Strict ShardBee kind allowlist (NO Kind 5 deletion, preserving sponsor payout audit trails).
- Per-kind serialized JSON event byte caps (keeping catalog-ingested events <= 240 KiB,
  inside CATALOG_MAX_MSG_SIZE = 262_144, while allowing <= 480 KiB Kind 33009 proof responses).
- Required ShardBee discovery tags, non-empty addressable `d` tags, and Kind 30000 alias-set rules.
- Bounded in-memory token buckets per pubkey (60/min, burst 20) and per IP (180/min, burst 40).
- Fail-closed admission on any malformed input or parse error.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

# Allowed ShardBee Nostr kinds (explicitly excludes Kind 5 deletion).
KIND_MANIFEST = 33003
KIND_REFS = 33004
KIND_BOUNTY_OFFER = 33005
KIND_BOUNTY_ACCEPT = 33006
KIND_BOUNTY_SLOT = 33007
KIND_BOUNTY_CHALLENGE = 33008
KIND_BOUNTY_RESPONSE = 33009
KIND_BOUNTY_ATTESTATION = 33010
KIND_BOUNTY_SETTLEMENT = 33011
KIND_CURATOR_DOC = 33012
KIND_BOUNTY_VOUCHER = 33013
KIND_NIP35_TORRENT = 2003
KIND_FOLLOW_SET = 30000

CURATOR_SLOT_SCHEMAS: dict[str, str] = {
    "shardbee:curator:trust": "shardbee.curator.trust.v1",
    "shardbee:curator:review": "shardbee.curator.review.v1",
    "shardbee:curator:hf-imports": "shardbee.curator.hf_imports.v1",
    "shardbee:crawler:status": "shardbee.crawler.status.v1",
}
CURATOR_ALLOWED_D_TAGS = frozenset(CURATOR_SLOT_SCHEMAS)

ALLOWED_KINDS = frozenset(
    {
        KIND_MANIFEST,
        KIND_REFS,
        KIND_BOUNTY_OFFER,
        KIND_BOUNTY_ACCEPT,
        KIND_BOUNTY_SLOT,
        KIND_BOUNTY_CHALLENGE,
        KIND_BOUNTY_RESPONSE,
        KIND_BOUNTY_ATTESTATION,
        KIND_BOUNTY_SETTLEMENT,
        KIND_CURATOR_DOC,
        KIND_BOUNTY_VOUCHER,
        KIND_NIP35_TORRENT,
        KIND_FOLLOW_SET,
    }
)

ADDRESSABLE_KINDS = frozenset(
    {
        KIND_MANIFEST,
        KIND_REFS,
        KIND_BOUNTY_OFFER,
        KIND_BOUNTY_ACCEPT,
        KIND_BOUNTY_SLOT,
        KIND_BOUNTY_CHALLENGE,
        KIND_BOUNTY_RESPONSE,
        KIND_BOUNTY_ATTESTATION,
        KIND_BOUNTY_SETTLEMENT,
        KIND_CURATOR_DOC,
        KIND_BOUNTY_VOUCHER,
        KIND_FOLLOW_SET,
    }
)

HUB_TAG_KINDS = frozenset({KIND_MANIFEST, KIND_REFS, KIND_NIP35_TORRENT})
BOUNTY_TAG_KINDS = frozenset(
    {
        KIND_BOUNTY_OFFER,
        KIND_BOUNTY_ACCEPT,
        KIND_BOUNTY_SLOT,
        KIND_BOUNTY_CHALLENGE,
        KIND_BOUNTY_RESPONSE,
        KIND_BOUNTY_ATTESTATION,
        KIND_BOUNTY_SETTLEMENT,
        KIND_BOUNTY_VOUCHER,
    }
)

# Serialized normalized JSON event byte caps.
CAP_240_KIB = 240 * 1024
CAP_480_KIB = 480 * 1024
CAP_64_KIB = 64 * 1024

KIND_BYTE_CAPS: dict[int, int] = {
    KIND_MANIFEST: CAP_240_KIB,
    KIND_NIP35_TORRENT: CAP_240_KIB,
    KIND_BOUNTY_ATTESTATION: CAP_240_KIB,
    KIND_BOUNTY_SETTLEMENT: CAP_240_KIB,
    KIND_BOUNTY_RESPONSE: CAP_480_KIB,
    KIND_REFS: CAP_64_KIB,
    KIND_BOUNTY_OFFER: CAP_64_KIB,
    KIND_BOUNTY_ACCEPT: CAP_64_KIB,
    KIND_BOUNTY_SLOT: CAP_64_KIB,
    KIND_BOUNTY_CHALLENGE: CAP_64_KIB,
    KIND_CURATOR_DOC: CAP_64_KIB,
    KIND_BOUNTY_VOUCHER: CAP_64_KIB,
    KIND_FOLLOW_SET: CAP_64_KIB,
}

# Rate limits: 60/min (burst 20) per pubkey; 180/min (burst 40) per IPv4 or IPv6 /64.
PUBKEY_RATE_PER_S = 60.0 / 60.0
PUBKEY_BURST = 20.0
IP_RATE_PER_S = 180.0 / 60.0
IP_BURST = 40.0
# Byte rate limits (#6): 2 MiB/min per pubkey; 4 MiB/min (burst 2 MiB) per IP; 20 MiB/min (burst 8 MiB) global.
MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024
PUBKEY_BYTES_PER_S = (2 * MIB) / 60.0
PUBKEY_BYTES_BURST = float(2 * MIB)
IP_BYTES_PER_S = (4 * MIB) / 60.0
IP_BYTES_BURST = float(2 * MIB)
GLOBAL_BYTES_PER_S = (20 * MIB) / 60.0
GLOBAL_BYTES_BURST = float(8 * MIB)
# Storage admission guard (#6): refuse writes when DB > 16 GiB or filesystem free < 2 GiB (cached <= 30 s).
DEFAULT_DB_DIR = "/app/strfry-db"
DEFAULT_MAX_DB_BYTES = 16 * GIB
DEFAULT_MIN_FREE_BYTES = 2 * GIB
DEFAULT_DISK_CHECK_TTL_S = 30.0
MAX_DISK_CHECK_TTL_S = 30.0
MAX_BUCKETS = 10_000
BUCKET_IDLE_EXPIRY_S = 600.0

# Local replication sources reported by strfry (unreachable from public IP4/IP6 clients).
REPLICATION_SOURCE_TYPES = frozenset({"Sync", "Stream", "Import"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


@dataclass
class _TokenBucket:
    tokens: float
    last_ts: float


class BoundedTokenBuckets:
    """Memory-bounded in-memory token bucket map with idle expiry and oldest-key eviction."""

    def __init__(
        self,
        *,
        rate_per_s: float,
        burst: float,
        max_keys: int = MAX_BUCKETS,
        idle_expiry_s: float = BUCKET_IDLE_EXPIRY_S,
    ) -> None:
        self.rate_per_s = float(rate_per_s)
        self.burst = float(burst)
        self.max_keys = max(1, int(max_keys))
        self.idle_expiry_s = float(idle_expiry_s)
        self._buckets: dict[str, _TokenBucket] = {}
        self._ops = 0

    def _sweep(self, now: float) -> None:
        cutoff = now - self.idle_expiry_s
        stale = [k for k, b in self._buckets.items() if b.last_ts < cutoff]
        for k in stale:
            self._buckets.pop(k, None)
        while len(self._buckets) >= self.max_keys:
            oldest = next(iter(self._buckets))
            self._buckets.pop(oldest, None)

    def _available(self, key: str, now: float) -> float:
        bucket = self._buckets.get(key)
        if bucket is None:
            return self.burst
        elapsed = max(0.0, now - bucket.last_ts)
        return min(self.burst, bucket.tokens + elapsed * self.rate_per_s)

    def can_consume(self, key: str, now: float, cost: float = 1.0) -> bool:
        return self._available(key, now) >= float(cost)

    def consume(self, key: str, now: float, cost: float = 1.0) -> bool:
        eff_cost = float(cost)
        self._ops += 1
        if self._ops % 256 == 0 or len(self._buckets) >= self.max_keys:
            self._sweep(now)
        bucket = self._buckets.pop(key, None)
        if bucket is None:
            tokens = self.burst
        else:
            elapsed = max(0.0, now - bucket.last_ts)
            tokens = min(self.burst, bucket.tokens + elapsed * self.rate_per_s)
        if tokens < eff_cost:
            self._buckets[key] = _TokenBucket(tokens=tokens, last_ts=now)
            return False
        self._buckets[key] = _TokenBucket(tokens=tokens - eff_cost, last_ts=now)
        return True

    def __len__(self) -> int:
        return len(self._buckets)


def normalize_source_ip(source_type: Any, source_info: Any) -> str | None:
    """Extract normalized bucket key from strfry sourceType/sourceInfo (IPv4 exact, IPv6 /64, IPv4-mapped unwrapped; #45)."""
    if source_type not in ("IP4", "IP6") or not isinstance(source_info, str):
        return None
    raw = source_info.strip()
    if not raw:
        return None
    host = raw
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif source_type == "IP4" and ":" in host and host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    if "%" in host:
        host = host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return "invalid-ip"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(0, val)


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
    except ValueError:
        return default
    return val if val > 0 else default


def _measure_db_and_free(db_dir: str, *, explicit: bool) -> tuple[int, int] | None:
    """Return (db_bytes, free_bytes) for db_dir, or None to skip when default container dir is absent."""
    if not os.path.isdir(db_dir):
        if explicit:
            raise OSError(f"relay DB directory not found: {db_dir}")
        return None
    db_bytes = 0
    with os.scandir(db_dir) as it:
        for entry in it:
            if entry.is_file(follow_symlinks=False):
                st_f = entry.stat(follow_symlinks=False)
                blocks = getattr(st_f, "st_blocks", None)
                db_bytes += int(blocks) * 512 if blocks is not None else int(st_f.st_size)
    st = os.statvfs(db_dir)
    free_bytes = int(st.f_bavail) * int(st.f_frsize)
    return db_bytes, free_bytes


def _has_tag_value(tags: list[list[str]], name: str, value: str) -> bool:
    return any(len(t) >= 2 and t[0] == name and t[1] == value for t in tags)


def _has_nonempty_d_tag(tags: list[list[str]]) -> bool:
    return any(len(t) >= 2 and t[0] == "d" and bool(t[1].strip()) for t in tags)


def _validate_follow_set_tags(tags: list[list[str]], content: str) -> str | None:
    """Allow ShardBee alias/follow entries or empty replacement list; reject general social lists."""
    saw_entry = False
    for t in tags:
        if not t:
            return "blocked: empty tag in kind 30000"
        key = t[0]
        if key == "d":
            continue
        if key == "t" and len(t) >= 2 and t[1] == "shardbee":
            continue
        if key == "alias":
            if len(t) < 4 or not t[1].strip() or not _HEX64_RE.match(t[2]) or not t[3].strip():
                return "blocked: invalid ShardBee alias tag in kind 30000"
            saw_entry = True
            continue
        if key == "a":
            if len(t) < 4 or not t[3].strip():
                return "blocked: invalid ShardBee a-tag in kind 30000"
            parts = t[1].split(":", 2)
            if (
                len(parts) != 3
                or parts[0] != str(KIND_REFS)
                or not _HEX64_RE.match(parts[1])
                or not parts[2].strip()
            ):
                return "blocked: kind 30000 a-tag must target 33004:<pubkey>:<repo>"
            saw_entry = True
            continue
        return f"blocked: unrelated kind 30000 tag {key!r} (only ShardBee alias sets allowed)"
    if not saw_entry and content.strip():
        return "blocked: empty kind 30000 replacement list must not carry unrelated content"
    return None


def _validate_curator_doc(tags: list[list[str]], content: str) -> str | None:
    """Enforce closed 4-slot namespace, exact tag allowlist (no p-tags), and matching JSON schema."""
    d_slot: str | None = None
    saw_control_tag = False
    for t in tags:
        if not t:
            return "blocked: empty tag in kind 33012"
        if t[0] == "d":
            if len(t) != 2 or t[1] not in CURATOR_ALLOWED_D_TAGS:
                return "blocked: kind 33012 d tag must be in closed 4-slot allowlist"
            if d_slot is not None:
                return "blocked: duplicate d tag in kind 33012"
            d_slot = t[1]
            continue
        if t[0] == "t":
            if len(t) != 2 or t[1] != "shardbee-control":
                return "blocked: kind 33012 only allows ['t', 'shardbee-control']"
            if saw_control_tag:
                return "blocked: duplicate control tag in kind 33012"
            saw_control_tag = True
            continue
        return f"blocked: disallowed tag {t[0]!r} in kind 33012 (only d and shardbee-control t allowed)"
    if d_slot is None:
        return "blocked: kind 33012 requires an allowed d tag"
    if not saw_control_tag:
        return "blocked: kind 33012 requires ['t', 'shardbee-control'] tag"
    try:
        body = json.loads(content)
    except Exception:
        return "blocked: kind 33012 content must be valid JSON"
    if not isinstance(body, dict):
        return "blocked: kind 33012 content must be a JSON object"
    expected_schema = CURATOR_SLOT_SCHEMAS[d_slot]
    if body.get("schema") != expected_schema:
        return f"blocked: kind 33012 schema mismatch for {d_slot!r} (expected {expected_schema!r})"
    return None


def serialized_event_bytes(event: dict[str, Any]) -> int:
    """Measure normalized serialized JSON event byte length."""
    return len(json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


class WritePolicy:
    """Stateful ShardBee strfry write-policy evaluator."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        pubkey_rate_per_s: float = PUBKEY_RATE_PER_S,
        pubkey_burst: float = PUBKEY_BURST,
        ip_rate_per_s: float = IP_RATE_PER_S,
        ip_burst: float = IP_BURST,
        pubkey_bytes_per_s: float = PUBKEY_BYTES_PER_S,
        pubkey_bytes_burst: float = PUBKEY_BYTES_BURST,
        ip_bytes_per_s: float = IP_BYTES_PER_S,
        ip_bytes_burst: float = IP_BYTES_BURST,
        global_bytes_per_s: float = GLOBAL_BYTES_PER_S,
        global_bytes_burst: float = GLOBAL_BYTES_BURST,
        max_buckets: int = MAX_BUCKETS,
        idle_expiry_s: float = BUCKET_IDLE_EXPIRY_S,
        db_dir: str | None = None,
        max_db_bytes: int | None = None,
        min_free_bytes: int | None = None,
        disk_check_ttl_s: float | None = None,
        storage_probe: Callable[[], tuple[int, int] | None] | None = None,
    ) -> None:
        self._clock = clock
        self.pubkey_buckets = BoundedTokenBuckets(
            rate_per_s=pubkey_rate_per_s,
            burst=pubkey_burst,
            max_keys=max_buckets,
            idle_expiry_s=idle_expiry_s,
        )
        self.ip_buckets = BoundedTokenBuckets(
            rate_per_s=ip_rate_per_s,
            burst=ip_burst,
            max_keys=max_buckets,
            idle_expiry_s=idle_expiry_s,
        )
        self.pubkey_byte_buckets = BoundedTokenBuckets(
            rate_per_s=pubkey_bytes_per_s,
            burst=pubkey_bytes_burst,
            max_keys=max_buckets,
            idle_expiry_s=idle_expiry_s,
        )
        self.ip_byte_buckets = BoundedTokenBuckets(
            rate_per_s=ip_bytes_per_s,
            burst=ip_bytes_burst,
            max_keys=max_buckets,
            idle_expiry_s=idle_expiry_s,
        )
        self.global_byte_buckets = BoundedTokenBuckets(
            rate_per_s=global_bytes_per_s,
            burst=global_bytes_burst,
            max_keys=2,
            idle_expiry_s=idle_expiry_s,
        )
        env_db_dir = os.environ.get("SHARDBEE_RELAY_DB_DIR")
        self._db_dir_explicit = db_dir is not None or bool(env_db_dir and env_db_dir.strip())
        self._db_dir = (
            db_dir
            if db_dir is not None
            else (env_db_dir.strip() if env_db_dir and env_db_dir.strip() else DEFAULT_DB_DIR)
        )
        self.max_db_bytes = (
            int(max_db_bytes)
            if max_db_bytes is not None
            else _env_int("SHARDBEE_RELAY_MAX_DB_BYTES", DEFAULT_MAX_DB_BYTES)
        )
        self.min_free_bytes = (
            int(min_free_bytes)
            if min_free_bytes is not None
            else _env_int("SHARDBEE_RELAY_MIN_FREE_BYTES", DEFAULT_MIN_FREE_BYTES)
        )
        raw_ttl = (
            float(disk_check_ttl_s)
            if disk_check_ttl_s is not None
            else _env_float("SHARDBEE_RELAY_DISK_CHECK_TTL_S", DEFAULT_DISK_CHECK_TTL_S)
        )
        self.disk_check_ttl_s = max(0.001, min(raw_ttl, MAX_DISK_CHECK_TTL_S))
        self._storage_probe = storage_probe
        self._disk_cached_at: float | None = None
        self._disk_cached_db_err: str | None = None
        self._disk_cached_floor_err: str | None = None

    def _check_storage_capacity(self, now: float, *, skip_max_db_cap: bool = False) -> str | None:
        if self._disk_cached_at is None or (now - self._disk_cached_at) >= self.disk_check_ttl_s:
            db_err: str | None = None
            floor_err: str | None = None
            try:
                res = (
                    self._storage_probe()
                    if self._storage_probe is not None
                    else _measure_db_and_free(self._db_dir, explicit=self._db_dir_explicit)
                )
                if res is not None:
                    db_bytes, free_bytes = int(res[0]), int(res[1])
                    if db_bytes > self.max_db_bytes:
                        db_err = "blocked: relay storage DB size cap exceeded"
                    if free_bytes < self.min_free_bytes:
                        floor_err = "blocked: relay filesystem free space below reserve"
            except (OSError, ValueError, TypeError):
                floor_err = "blocked: relay storage health check failed"
            self._disk_cached_at = now
            self._disk_cached_db_err = db_err
            self._disk_cached_floor_err = floor_err
        if not skip_max_db_cap and self._disk_cached_db_err is not None:
            return self._disk_cached_db_err
        return self._disk_cached_floor_err

    def evaluate(self, req: Any) -> dict[str, Any]:
        """Evaluate a strfry plugin request dict and return an accept/reject response dict."""
        ev_id = ""
        try:
            if not isinstance(req, dict):
                return {"id": "", "action": "reject", "msg": "blocked: malformed policy request"}
            event = req.get("event")
            if not isinstance(event, dict):
                return {"id": "", "action": "reject", "msg": "blocked: missing event object"}
            raw_id = event.get("id")
            if isinstance(raw_id, str):
                ev_id = raw_id
            if req.get("type") != "new":
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": "blocked: unsupported policy request type",
                }
            if not isinstance(raw_id, str) or not _HEX64_RE.match(raw_id):
                return {"id": ev_id, "action": "reject", "msg": "blocked: invalid event id"}
            pubkey = event.get("pubkey")
            if not isinstance(pubkey, str) or not _HEX64_RE.match(pubkey):
                return {"id": ev_id, "action": "reject", "msg": "blocked: invalid pubkey"}
            kind = event.get("kind")
            if isinstance(kind, bool) or not isinstance(kind, int):
                return {"id": ev_id, "action": "reject", "msg": "blocked: invalid event kind"}
            if kind not in ALLOWED_KINDS:
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": f"blocked: kind {kind} is not accepted on ShardBee relay",
                }
            content = event.get("content")
            if not isinstance(content, str):
                return {"id": ev_id, "action": "reject", "msg": "blocked: invalid event content"}
            tags = event.get("tags")
            if not isinstance(tags, list) or not all(
                isinstance(t, list) and all(isinstance(x, str) for x in t) for t in tags
            ):
                return {"id": ev_id, "action": "reject", "msg": "blocked: invalid event tags"}

            byte_cap = KIND_BYTE_CAPS[kind]
            ev_bytes = serialized_event_bytes(event)
            if ev_bytes > byte_cap:
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": f"blocked: kind {kind} exceeds {byte_cap} byte limit ({ev_bytes} bytes)",
                }

            if kind in ADDRESSABLE_KINDS and not _has_nonempty_d_tag(tags):
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": f"blocked: kind {kind} requires a non-empty d tag",
                }
            if kind in HUB_TAG_KINDS and not _has_tag_value(tags, "t", "shardbee"):
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": f"blocked: kind {kind} requires ['t', 'shardbee'] tag",
                }
            if kind in BOUNTY_TAG_KINDS and not _has_tag_value(tags, "t", "shardbee-bounty"):
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": f"blocked: kind {kind} requires ['t', 'shardbee-bounty'] tag",
                }
            if kind == KIND_FOLLOW_SET:
                err = _validate_follow_set_tags(tags, content)
                if err is not None:
                    return {"id": ev_id, "action": "reject", "msg": err}
            if kind == KIND_CURATOR_DOC:
                err = _validate_curator_doc(tags, content)
                if err is not None:
                    return {"id": ev_id, "action": "reject", "msg": err}

            source_type = req.get("sourceType")
            is_replication = (
                isinstance(source_type, str) and source_type in REPLICATION_SOURCE_TYPES
            )
            now = float(self._clock())
            storage_err = self._check_storage_capacity(now, skip_max_db_cap=is_replication)
            if storage_err is not None:
                return {"id": ev_id, "action": "reject", "msg": storage_err}
            if is_replication:
                return {"id": ev_id, "action": "accept"}
            ip = normalize_source_ip(source_type, req.get("sourceInfo"))
            if ip is not None:
                if not self.ip_buckets.can_consume(ip, now):
                    return {
                        "id": ev_id,
                        "action": "reject",
                        "msg": "rate-limited: too many events from IP",
                    }
                if not self.ip_byte_buckets.can_consume(ip, now, cost=float(ev_bytes)):
                    return {
                        "id": ev_id,
                        "action": "reject",
                        "msg": "rate-limited: byte quota exceeded for IP",
                    }
            if not self.pubkey_buckets.can_consume(pubkey, now):
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": "rate-limited: too many events from pubkey",
                }
            if not self.pubkey_byte_buckets.can_consume(pubkey, now, cost=float(ev_bytes)):
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": "rate-limited: byte quota exceeded for pubkey",
                }
            if not self.global_byte_buckets.can_consume("global", now, cost=float(ev_bytes)):
                return {
                    "id": ev_id,
                    "action": "reject",
                    "msg": "rate-limited: global relay byte quota exceeded",
                }
            if ip is not None:
                self.ip_buckets.consume(ip, now)
                self.ip_byte_buckets.consume(ip, now, cost=float(ev_bytes))
            self.pubkey_buckets.consume(pubkey, now)
            self.pubkey_byte_buckets.consume(pubkey, now, cost=float(ev_bytes))
            self.global_byte_buckets.consume("global", now, cost=float(ev_bytes))
            return {"id": ev_id, "action": "accept"}
        except Exception:
            return {"id": ev_id, "action": "reject", "msg": "blocked: write policy error"}

    def evaluate_line(self, raw_line: str) -> dict[str, Any]:
        """Parse one JSONL line and evaluate fail-closed."""
        try:
            req = json.loads(raw_line)
        except Exception:
            return {"id": "", "action": "reject", "msg": "blocked: malformed JSON input"}
        return self.evaluate(req)


def main() -> int:
    policy = WritePolicy()
    for line in sys.stdin:
        if not line.strip():
            continue
        resp = policy.evaluate_line(line)
        print(json.dumps(resp, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
