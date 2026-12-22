"""Thread-safe SQLite store for manifests, refs/tags, first-sight pins, TOFU pins, aliases, and blobs (F6/F7/F8/F10)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sqlite3
import threading
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee.constants import (
    CURATOR_MAX_FUTURE_SKEW_S,
    DOMAIN_GRACE_S,
    DOMAIN_RECHECK_S,
    DOMAIN_RETRY_FAST_FOR_S,
    DOMAIN_RETRY_S,
    PROFILE_EXT_BTV1,
    ROLE_EXT,
)
from shardbee.curator import (
    CURATOR_EVENTS_TABLE_SQL,
    load_curator_events as _load_curator_events,
    upsert_curator_event as _upsert_curator_event,
)
from shardbee.evm import (
    ESCROW_MODE_EVM_V1,
    MAINNET_ESCROW_CHAIN_IDS,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    normalize_bytes32,
    normalize_evm_address,
    normalize_signature_hex,
)
from shardbee.licenses import scrub_license_for_index
from shardbee.manifest import (
    PinConflictError,
    jcs_bytes,
    manifest_release_kind,
    primary_torrent_entry,
)
from shardbee.nostr.event import Event
from shardbee.weight_variants import smallest_variant

_SCHEMA_SQL = (
    """
CREATE TABLE IF NOT EXISTS manifests (
    pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL, event_id TEXT NOT NULL,
    created_at INTEGER NOT NULL, btih TEXT NOT NULL, btmh TEXT NOT NULL, hf_repo TEXT, hf_commit TEXT,
    license TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, event_json TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    manifest_digest TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'own',
    profile TEXT NOT NULL DEFAULT '',
    release_kind TEXT NOT NULL DEFAULT '',
    total_bytes INTEGER,
    file_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    trackers_json TEXT NOT NULL DEFAULT '[]',
    ext_source TEXT NOT NULL DEFAULT '',
    ext_source_url TEXT NOT NULL DEFAULT '',
    torrent_sha TEXT NOT NULL DEFAULT '',
    has_inline_torrent INTEGER NOT NULL DEFAULT 0,
    min_variant_bytes INTEGER,
    variant_count INTEGER NOT NULL DEFAULT -1,
    PRIMARY KEY (pubkey, repo, revision));
CREATE INDEX IF NOT EXISTS idx_manifests_hf_repo ON manifests(hf_repo);
CREATE INDEX IF NOT EXISTS idx_manifests_hf_repo_lower ON manifests(lower(hf_repo));
CREATE INDEX IF NOT EXISTS idx_manifests_created ON manifests(created_at DESC, event_id ASC);
CREATE INDEX IF NOT EXISTS idx_manifests_btih ON manifests(btih);
CREATE INDEX IF NOT EXISTS idx_manifests_btmh ON manifests(btmh);
CREATE TABLE IF NOT EXISTS refs (
    pubkey TEXT NOT NULL, repo TEXT NOT NULL, event_id TEXT NOT NULL, created_at INTEGER NOT NULL,
    refs_json TEXT NOT NULL, tags_json TEXT NOT NULL DEFAULT '{}', event_json TEXT NOT NULL,
    synced_at REAL NOT NULL DEFAULT 0, PRIMARY KEY (pubkey, repo));
CREATE TABLE IF NOT EXISTS revision_pins (
    pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL, btmh TEXT NOT NULL,
    is_bridged INTEGER NOT NULL DEFAULT 0, event_id TEXT NOT NULL, pinned_at INTEGER NOT NULL,
    release_kind TEXT NOT NULL DEFAULT '', PRIMARY KEY (pubkey, repo, revision));
CREATE TABLE IF NOT EXISTS nip05_pins (identifier TEXT PRIMARY KEY, pubkey TEXT NOT NULL, pinned_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS aliases (alias TEXT PRIMARY KEY, pubkey TEXT NOT NULL, repo TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS nip51_events (list_owner TEXT NOT NULL, d_tag TEXT NOT NULL, event_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (list_owner, d_tag));
CREATE TABLE IF NOT EXISTS nip51_aliases (
    list_owner TEXT NOT NULL, d_tag TEXT NOT NULL, alias TEXT NOT NULL, target_pubkey TEXT NOT NULL,
    target_repo TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (list_owner, d_tag, alias));
CREATE INDEX IF NOT EXISTS idx_nip51_alias ON nip51_aliases(alias);
CREATE TABLE IF NOT EXISTS trusted_bridges (pubkey TEXT PRIMARY KEY, label TEXT NOT NULL, added_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS torrent_blobs (sha256 TEXT PRIMARY KEY, btmh TEXT NOT NULL, raw BLOB NOT NULL, stored_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS verified_files (
    pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL, rel_path TEXT NOT NULL,
    sha256 TEXT NOT NULL, btmh TEXT NOT NULL, verified_at REAL NOT NULL,
    PRIMARY KEY (pubkey, repo, revision, rel_path));
CREATE TABLE IF NOT EXISTS failed_files (
    btmh TEXT NOT NULL, path TEXT NOT NULL, expected_sha256 TEXT NOT NULL,
    failed_at REAL NOT NULL, PRIMARY KEY (btmh, path, expected_sha256));
CREATE TABLE IF NOT EXISTS seeding_entries (
    btmh TEXT PRIMARY KEY, pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL,
    save_path TEXT NOT NULL, size_bytes INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0,
    read_only INTEGER NOT NULL DEFAULT 0, last_accessed REAL NOT NULL, torrent_sha TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS adopted_partial (
    btmh TEXT PRIMARY KEY, pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL,
    manifest_event_id TEXT NOT NULL, torrent_sha TEXT NOT NULL, repo_cache_dir TEXT NOT NULL,
    snapshot_dir TEXT NOT NULL, selected_paths_json TEXT NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS bounty_events (
    kind INTEGER NOT NULL, pubkey TEXT NOT NULL, d_tag TEXT NOT NULL, bounty_id TEXT NOT NULL,
    event_id TEXT NOT NULL, created_at INTEGER NOT NULL, event_json TEXT NOT NULL,
    PRIMARY KEY (kind, pubkey, d_tag));
CREATE INDEX IF NOT EXISTS idx_bounty_events_bounty ON bounty_events(bounty_id, kind);
CREATE INDEX IF NOT EXISTS idx_bounty_events_dtag ON bounty_events(bounty_id, kind, d_tag);
CREATE INDEX IF NOT EXISTS idx_bounty_events_lookup ON bounty_events(bounty_id, pubkey, kind, created_at DESC, event_id ASC);
CREATE TABLE IF NOT EXISTS bounty_event_seen (event_id TEXT PRIMARY KEY, first_seen_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS bounty_challenge_delivery (event_id TEXT PRIMARY KEY, delivered INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS bounty_enrolments (
    bounty_id TEXT PRIMARY KEY, btmh TEXT NOT NULL, pubkey TEXT NOT NULL,
    end_at INTEGER NOT NULL, prev_pinned INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS bounty_manifests (
    manifest_digest TEXT PRIMARY KEY, btmh TEXT NOT NULL,
    event_json TEXT NOT NULL, manifest_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS escrow_vouchers (
    chain_id INTEGER NOT NULL,
    contract TEXT NOT NULL,
    bounty_id_bytes32 TEXT NOT NULL,
    seeder TEXT NOT NULL,
    verifier TEXT NOT NULL,
    cumulative TEXT NOT NULL,
    sig TEXT NOT NULL,
    event_id TEXT NOT NULL,
    seen_at REAL NOT NULL,
    through_epoch INTEGER NOT NULL DEFAULT 0,
    bounty_id TEXT NOT NULL DEFAULT '',
    verifier_pubkey TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (chain_id, contract, bounty_id_bytes32, seeder, verifier, cumulative));
CREATE INDEX IF NOT EXISTS idx_escrow_vouchers_lookup
    ON escrow_vouchers(chain_id, contract, bounty_id_bytes32, seeder);
CREATE TABLE IF NOT EXISTS catalog_meta (
    key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS bounty_coverage (
    bounty_id TEXT PRIMARY KEY,
    incomplete_slots INTEGER NOT NULL DEFAULT 0,
    incomplete_attestations INTEGER NOT NULL DEFAULT 0,
    incomplete_settlements INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS swarm_stats (
    btih TEXT PRIMARY KEY,
    btmh TEXT NOT NULL DEFAULT '',
    seeders INTEGER,
    leechers INTEGER,
    completed INTEGER,
    checked_at REAL,
    last_ok_at REAL,
    trackers_ok INTEGER NOT NULL DEFAULT 0,
    trackers_total INTEGER NOT NULL DEFAULT 0,
    scrape_status TEXT NOT NULL DEFAULT 'unknown',
    last_error TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_swarm_stats_seeders ON swarm_stats(seeders DESC);
CREATE TABLE IF NOT EXISTS dl_tracker_state (
    tracker_id TEXT NOT NULL, btih TEXT NOT NULL, kind TEXT NOT NULL,
    banked INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (tracker_id, btih, kind));
CREATE TABLE IF NOT EXISTS dl_torrent_gets (
    sha256 TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS publisher_domains (
    pubkey TEXT PRIMARY KEY,
    profile_event_id TEXT NOT NULL,
    profile_created_at INTEGER NOT NULL,
    claim TEXT NOT NULL DEFAULT '',
    claim_since REAL NOT NULL DEFAULT 0,
    last_ok_at REAL NOT NULL DEFAULT 0,
    next_check_at REAL NOT NULL DEFAULT 0);
"""
    + CURATOR_EVENTS_TABLE_SQL
)


class TofuMismatchError(ValueError):
    """Raised when a NIP-05 identifier resolves to a different pubkey than its TOFU pin."""


class MalformedPartialSelectionError(ValueError):
    """Raised when a persisted adopted_partial row is corrupt, stale, or inconsistent."""


@dataclass(frozen=True)
class AdoptedPartialSelection:
    btmh: str
    pubkey: str
    repo: str
    revision: str
    manifest_event_id: str
    torrent_sha: str
    repo_cache_dir: str
    snapshot_dir: str
    selected_paths: tuple[str, ...]
    updated_at: float = 0.0


def derive_selection_totals(
    body: dict[str, Any], selected_manifest_paths: set[str] | None
) -> dict[str, Any]:
    """Derive verified/total file and byte counts strictly from manifest metadata and selected manifest paths."""
    files = body.get("files") or []
    total_files, total_bytes = len(files), sum(int(mf["size"]) for mf in files)
    sel = (
        files
        if selected_manifest_paths is None
        else [mf for mf in files if mf["path"] in selected_manifest_paths]
    )
    return {
        "partial": selected_manifest_paths is not None and len(sel) < total_files,
        "verified_files": len(sel),
        "total_files": total_files,
        "verified_bytes": sum(int(mf["size"]) for mf in sel),
        "total_bytes": total_bytes,
    }


def parse_adopted_partial(
    row: dict[str, Any], *, manifest_ev: Event, body: dict[str, Any], torrent_sha: str
) -> AdoptedPartialSelection:
    """Strictly validate a persisted adopted_partial row against signed metadata; never widen on error."""
    btmh = primary_torrent_entry(body)["btmh"]
    if not torrent_sha or (
        row.get("btmh"),
        row.get("pubkey"),
        row.get("repo"),
        row.get("revision"),
        row.get("manifest_event_id"),
        row.get("torrent_sha"),
    ) != (btmh, manifest_ev.pubkey, body["repo"], body["revision"], manifest_ev.id, torrent_sha):
        raise MalformedPartialSelectionError("stale or mismatched adopted_partial metadata")
    repo_cache_dir, snapshot_dir = row.get("repo_cache_dir"), row.get("snapshot_dir")
    if not (
        isinstance(repo_cache_dir, str)
        and repo_cache_dir
        and isinstance(snapshot_dir, str)
        and snapshot_dir
    ):
        raise MalformedPartialSelectionError("missing adopted_partial snapshot provenance")
    raw_sel = row.get("selected_paths_json")
    try:
        parsed = json.loads(raw_sel) if isinstance(raw_sel, str) else None
    except json.JSONDecodeError as exc:
        raise MalformedPartialSelectionError("corrupt selected_paths_json") from exc
    if (
        not isinstance(parsed, list)
        or not parsed
        or not all(isinstance(p, str) and p for p in parsed)
    ):
        raise MalformedPartialSelectionError("selected_paths must be a non-empty list of strings")
    if parsed != sorted(set(parsed)):
        raise MalformedPartialSelectionError("selected_paths must be strictly sorted and unique")
    manifest_sizes = {mf["path"]: int(mf["size"]) for mf in body.get("files") or []}
    if any(p not in manifest_sizes for p in parsed):
        raise MalformedPartialSelectionError("selected_paths contains non-manifest path")
    if len(parsed) >= len(manifest_sizes):
        raise MalformedPartialSelectionError("partial selection must be a strict manifest subset")
    if sum(manifest_sizes[p] for p in parsed) <= 0:
        raise MalformedPartialSelectionError("partial selection has zero verified bytes")
    return AdoptedPartialSelection(
        btmh=btmh,
        pubkey=manifest_ev.pubkey,
        repo=body["repo"],
        revision=body["revision"],
        manifest_event_id=manifest_ev.id,
        torrent_sha=torrent_sha,
        repo_cache_dir=repo_cache_dir,
        snapshot_dir=snapshot_dir,
        selected_paths=tuple(parsed),
        updated_at=float(row.get("updated_at") or 0.0),
    )


def _is_stale(cur: sqlite3.Row | None, created_at: int, event_id: str) -> bool:
    return cur is not None and (
        created_at < cur["created_at"]
        or (created_at == cur["created_at"] and event_id >= cur["event_id"])
    )


_MANIFEST_EXTRA_COLS: tuple[tuple[str, str], ...] = (
    ("manifest_digest", "TEXT NOT NULL DEFAULT ''"),
    ("role", "TEXT NOT NULL DEFAULT 'own'"),
    ("profile", "TEXT NOT NULL DEFAULT ''"),
    ("release_kind", "TEXT NOT NULL DEFAULT ''"),
    ("total_bytes", "INTEGER"),
    ("file_count", "INTEGER NOT NULL DEFAULT 0"),
    ("summary", "TEXT NOT NULL DEFAULT ''"),
    ("trackers_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("ext_source", "TEXT NOT NULL DEFAULT ''"),
    ("ext_source_url", "TEXT NOT NULL DEFAULT ''"),
    ("torrent_sha", "TEXT NOT NULL DEFAULT ''"),
    ("has_inline_torrent", "INTEGER NOT NULL DEFAULT 0"),
    ("min_variant_bytes", "INTEGER"),
    ("variant_count", "INTEGER NOT NULL DEFAULT -1"),
)

MAX_STORED_MANIFEST_TRACKERS = 64
MAX_SCRAPE_TRACKERS_PER_SWARM = 32
_STORE_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_STORE_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


def _extract_manifest_columns(body: dict[str, Any]) -> dict[str, Any]:
    release_kind = manifest_release_kind(body)
    is_ext_v1 = release_kind == "ext_btv1"
    try:
        primary = primary_torrent_entry(body)
    except (ValueError, TypeError, KeyError):
        primary = {}
    role = ROLE_EXT if is_ext_v1 else str(primary.get("role", "own"))
    profile = PROFILE_EXT_BTV1 if is_ext_v1 else str(primary.get("profile", ""))
    files = body.get("files") if isinstance(body.get("files"), list) else []
    file_count = len(files)
    if is_ext_v1 and file_count == 0:
        total_bytes: int | None = None
    else:
        total_bytes = sum(
            int(f["size"])
            for f in files
            if isinstance(f, dict)
            and isinstance(f.get("size"), int)
            and not isinstance(f.get("size"), bool)
        )
    ext = body.get("ext") if isinstance(body.get("ext"), dict) else {}
    raw_sum = ext.get("summary") or ext.get("description") or ""
    summary = raw_sum[:600] if isinstance(raw_sum, str) else ""
    raw_src = ext.get("source")
    ext_source = raw_src[:64] if isinstance(raw_src, str) else ""
    raw_src_url = ext.get("source_url")
    ext_source_url = raw_src_url.strip()[:512] if isinstance(raw_src_url, str) else ""
    raw_tr = body.get("trackers") if isinstance(body.get("trackers"), list) else []
    clean_tr: list[str] = []
    seen_tr: set[str] = set()
    for u in raw_tr:
        if not isinstance(u, str):
            continue
        s = u.strip()
        if not s or len(s) > 1024 or s in seen_tr:
            continue
        seen_tr.add(s)
        clean_tr.append(s)
        if len(clean_tr) >= MAX_STORED_MANIFEST_TRACKERS:
            break
    tf = (
        {}
        if is_ext_v1
        else (body.get("torrent_file") if isinstance(body.get("torrent_file"), dict) else {})
    )
    raw_tsha = tf.get("sha256")
    torrent_sha = raw_tsha if isinstance(raw_tsha, str) and len(raw_tsha) == 64 else ""
    has_inline_torrent = 1 if (not is_ext_v1 and isinstance(tf.get("inline_b64"), str)) else 0
    min_variant_bytes, variant_count = smallest_variant(files)
    try:
        digest = hashlib.sha256(jcs_bytes(body)).hexdigest()
    except (ValueError, TypeError):
        digest = ""
    return {
        "manifest_digest": digest,
        "role": role,
        "profile": profile,
        "release_kind": release_kind,
        "total_bytes": total_bytes,
        "file_count": file_count,
        "summary": summary,
        "trackers_json": json.dumps(clean_tr, separators=(",", ":")),
        "ext_source": ext_source,
        "ext_source_url": ext_source_url,
        "torrent_sha": torrent_sha,
        "has_inline_torrent": has_inline_torrent,
        "min_variant_bytes": min_variant_bytes,
        "variant_count": variant_count,
    }


class Store:
    """Thread-safe explicit-path SQLite store (never reads ambient DB env vars)."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self.db_path, self._lock = str(db_path), threading.RLock()
        self._swarm_rev: int = 0
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA temp_store=MEMORY")
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA_SQL)
        self._migrate_schema()
        self._conn.commit()

    def _migrate_schema(self) -> None:
        cols = {
            str(r["name"])
            for r in self._conn.execute("PRAGMA table_info(revision_pins)").fetchall()
        }
        if "release_kind" not in cols:
            self._conn.execute(
                "ALTER TABLE revision_pins ADD COLUMN release_kind TEXT NOT NULL DEFAULT ''"
            )
            self._conn.execute(
                "UPDATE revision_pins SET release_kind = "
                "CASE WHEN is_bridged != 0 THEN 'bridged' "
                "WHEN btmh = '' THEN 'ext_btv1' ELSE 'native' END "
                "WHERE release_kind = ''"
            )
        m_cols = {
            str(r["name"]) for r in self._conn.execute("PRAGMA table_info(manifests)").fetchall()
        }
        added_manifest_col = False
        for col_name, col_def in _MANIFEST_EXTRA_COLS:
            if col_name not in m_cols:
                self._conn.execute(f"ALTER TABLE manifests ADD COLUMN {col_name} {col_def}")
                added_manifest_col = True
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_manifests_digest ON manifests(manifest_digest)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_manifests_torrent_sha ON manifests(torrent_sha)"
        )
        if int(self._conn.execute("PRAGMA user_version").fetchone()[0]) < 1:
            # One-time: re-size rows computed before basalt grouping and zero-indexed shards.
            self._conn.execute(
                "UPDATE manifests SET variant_count = -1 "
                "WHERE manifest_json LIKE '%.basalt%' OR manifest_json LIKE '%-00000-of-%'"
            )
            self._conn.execute("PRAGMA user_version = 1")
        if (
            added_manifest_col
            or self._conn.execute(
                "SELECT 1 FROM manifests WHERE manifest_digest = '' OR variant_count < 0 LIMIT 1"
            ).fetchone()
        ):
            self._backfill_manifest_columns()

    def _backfill_manifest_columns(self) -> None:
        cur = self._conn.execute(
            "SELECT rowid, manifest_json FROM manifests "
            "WHERE manifest_digest = '' OR release_kind = '' OR variant_count < 0"
        )
        while True:
            batch = cur.fetchmany(128)
            if not batch:
                break
            updates: list[tuple[Any, ...]] = []
            unparseable: list[tuple[int]] = []
            for row in batch:
                try:
                    body = json.loads(row["manifest_json"])
                    if not isinstance(body, dict):
                        unparseable.append((int(row["rowid"]),))
                        continue
                    mc = _extract_manifest_columns(body)
                except (ValueError, TypeError, RecursionError):
                    unparseable.append((int(row["rowid"]),))
                    continue
                updates.append(
                    (
                        mc["manifest_digest"],
                        mc["role"],
                        mc["profile"],
                        mc["release_kind"],
                        mc["total_bytes"],
                        mc["file_count"],
                        mc["summary"],
                        mc["trackers_json"],
                        mc["ext_source"],
                        mc["ext_source_url"],
                        mc["torrent_sha"],
                        mc["has_inline_torrent"],
                        mc["min_variant_bytes"],
                        mc["variant_count"],
                        int(row["rowid"]),
                    )
                )
            if updates:
                self._conn.executemany(
                    "UPDATE manifests SET "
                    "manifest_digest=?, role=?, profile=?, release_kind=?, total_bytes=?, "
                    "file_count=?, summary=?, trackers_json=?, ext_source=?, ext_source_url=?, "
                    "torrent_sha=?, has_inline_torrent=?, min_variant_bytes=?, variant_count=? "
                    "WHERE rowid=?",
                    updates,
                )
            if unparseable:
                self._conn.executemany(
                    "UPDATE manifests SET variant_count=0 WHERE rowid=?",
                    unparseable,
                )

    def _gc_torrent_blob_locked(self, sha256_hex: str) -> int:
        """Delete a torrent_blobs row iff no manifest, seeding entry, or partial adoption references it (#11)."""
        if not sha256_hex or len(sha256_hex) != 64:
            return 0
        if (
            self._conn.execute(
                "SELECT 1 FROM manifests WHERE torrent_sha=? LIMIT 1", (sha256_hex,)
            ).fetchone()
            is not None
            or self._conn.execute(
                "SELECT 1 FROM seeding_entries WHERE torrent_sha=? LIMIT 1", (sha256_hex,)
            ).fetchone()
            is not None
            or self._conn.execute(
                "SELECT 1 FROM adopted_partial WHERE torrent_sha=? LIMIT 1", (sha256_hex,)
            ).fetchone()
            is not None
            or self._conn.execute(
                "SELECT 1 FROM bounty_manifests bm JOIN torrent_blobs tb ON tb.btmh = bm.btmh "
                "WHERE tb.sha256=? LIMIT 1",
                (sha256_hex,),
            ).fetchone()
            is not None
        ):
            return 0
        cur = self._conn.execute("DELETE FROM torrent_blobs WHERE sha256=?", (sha256_hex,))
        return int(cur.rowcount or 0)

    def purge_publishers(self, pubkeys: Iterable[str]) -> int:
        """Delete catalog rows (including auxiliary blobs and seen records) authored by ignored/retired publishers (#11)."""
        pks = sorted({p.strip().lower() for p in pubkeys if isinstance(p, str) and p.strip()})
        if not pks:
            return 0
        ph = ",".join("?" for _ in pks)
        removed = 0
        with self._lock, self._conn:
            cand_shas = [
                str(r[0])
                for r in self._conn.execute(
                    f"SELECT DISTINCT torrent_sha FROM manifests WHERE pubkey IN ({ph}) AND length(torrent_sha)=64",
                    pks,
                ).fetchall()
            ]
            self._conn.execute(
                "DELETE FROM bounty_event_seen WHERE event_id IN ("
                f"SELECT event_id FROM bounty_events WHERE pubkey IN ({ph})"
                ")",
                pks,
            )
            self._conn.execute(
                "DELETE FROM bounty_challenge_delivery WHERE event_id IN ("
                f"SELECT event_id FROM bounty_events WHERE pubkey IN ({ph})"
                ")",
                pks,
            )
            self._conn.execute(
                "DELETE FROM bounty_coverage WHERE bounty_id IN ("
                f"SELECT DISTINCT bounty_id FROM bounty_events WHERE pubkey IN ({ph})"
                ")",
                pks,
            )
            for tbl in ("manifests", "refs", "revision_pins", "bounty_events", "publisher_domains"):
                cur = self._conn.execute(f"DELETE FROM {tbl} WHERE pubkey IN ({ph})", pks)
                removed += int(cur.rowcount or 0)
            for sha in cand_shas:
                self._gc_torrent_blob_locked(sha)
        return removed

    def upsert_curator_event(
        self,
        event: Event,
        *,
        allowed_authors: Iterable[str] | None = None,
        expected_d: str | None = None,
        now: int | None = None,
        max_future_skew_s: int | None = CURATOR_MAX_FUTURE_SKEW_S,
    ) -> tuple[bool, str, dict[str, Any]]:
        """Verify and monotonically persist a Kind 33012 curator control event."""
        with self._lock, self._conn:
            return _upsert_curator_event(
                self._conn,
                event,
                allowed_authors=allowed_authors,
                expected_d=expected_d,
                now=now,
                max_future_skew_s=max_future_skew_s,
                commit=False,
            )

    def load_curator_events(
        self,
        *,
        authors: Iterable[str],
        d_tags: Iterable[str] | None = None,
    ) -> dict[tuple[str, str], tuple[Event, dict[str, Any]]]:
        """Load verified persisted Kind 33012 events strictly for the configured authors."""
        with self._lock:
            return _load_curator_events(self._conn, authors=authors, d_tags=d_tags)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def _col(self, sql: str, params: tuple[Any, ...] = ()) -> set[Any]:
        with self._lock:
            return {r[0] for r in self._conn.execute(sql, params)}

    def _pairs(self, sql: str) -> set[tuple[str, str]]:
        with self._lock:
            return {(r[0], r[1]) for r in self._conn.execute(sql)}

    def _exec(self, sql: str, params: tuple[Any, ...]) -> None:
        with self._lock, self._conn:
            self._conn.execute(sql, params)

    @staticmethod
    def _effective_pin_kind(btmh: str, is_bridged: bool, release_kind: str = "") -> str:
        if release_kind in ("native", "bridged", "ext_btv1"):
            return release_kind
        if is_bridged:
            return "bridged"
        return "ext_btv1" if btmh == "" else "native"

    def get_revision_pin_details(
        self, pubkey: str, repo: str, revision: str
    ) -> tuple[str, bool, str] | None:
        r = self._one(
            "SELECT btmh, is_bridged, release_kind FROM revision_pins WHERE pubkey=? AND repo=? AND revision=?",
            (pubkey, repo, revision),
        )
        if r is None:
            return None
        btmh = str(r["btmh"])
        is_br = bool(r["is_bridged"])
        kind = self._effective_pin_kind(btmh, is_br, str(r["release_kind"] or ""))
        return btmh, is_br, kind

    def get_revision_pin_info(
        self, pubkey: str, repo: str, revision: str
    ) -> tuple[str, bool] | None:
        details = self.get_revision_pin_details(pubkey, repo, revision)
        return (details[0], details[1]) if details else None

    def get_revision_pin(self, pubkey: str, repo: str, revision: str) -> str | None:
        return info[0] if (info := self.get_revision_pin_info(pubkey, repo, revision)) else None

    def _check_and_pin(
        self,
        pk: str,
        repo: str,
        rev: str,
        btmh: str,
        is_bridged: bool,
        eid: str,
        *,
        commit_pin: bool,
        release_kind: str = "",
    ) -> None:
        eff_kind = self._effective_pin_kind(btmh, is_bridged, release_kind)
        row = self._conn.execute(
            "SELECT btmh, is_bridged, release_kind FROM revision_pins WHERE pubkey=? AND repo=? AND revision=?",
            (pk, repo, rev),
        ).fetchone()
        if row is not None:
            row_btmh = str(row["btmh"])
            row_br = bool(row["is_bridged"])
            row_kind = self._effective_pin_kind(row_btmh, row_br, str(row["release_kind"] or ""))
            if row_btmh != btmh or row_br != is_bridged or row_kind != eff_kind:
                raise PinConflictError(f"pin violation for ({pk[:8]}, {repo}@{rev})")
            return
        if commit_pin:
            self._conn.execute(
                "INSERT INTO revision_pins"
                "(pubkey, repo, revision, btmh, is_bridged, event_id, pinned_at, release_kind) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (pk, repo, rev, btmh, int(is_bridged), eid, int(time.time()), eff_kind),
            )

    def pin_revision(
        self,
        pubkey: str,
        repo: str,
        revision: str,
        btmh: str,
        event_id: str,
        *,
        is_bridged: bool = False,
        release_kind: str = "",
    ) -> None:
        with self._lock, self._conn:
            self._check_and_pin(
                pubkey,
                repo,
                revision,
                btmh,
                is_bridged,
                event_id,
                commit_pin=True,
                release_kind=release_kind,
            )

    def would_accept_manifest(
        self, ev: Event, body: dict[str, Any], *, torrent_verified: bool = True
    ) -> bool:
        cur = self._one(
            "SELECT event_id, created_at, verified FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
            (ev.pubkey, body["repo"], body["revision"]),
        )
        if cur is None or cur["event_id"] == ev.id:
            return True
        if cur["verified"] and not torrent_verified:
            return False
        return not _is_stale(cur, ev.created_at, ev.id)

    def upsert_manifest(
        self,
        ev: Event,
        body: dict[str, Any],
        *,
        torrent_verified: bool = True,
        exact_torrent_bytes: bytes | None = None,
    ) -> bool:
        repo, rev, primary, hf = (
            body["repo"],
            body["revision"],
            primary_torrent_entry(body),
            body.get("hf_origin") or {},
        )
        release_kind = manifest_release_kind(body)
        is_ext_v1 = release_kind == "ext_btv1"
        mc = _extract_manifest_columns(body)
        if mc["total_bytes"] is not None and mc["total_bytes"] > (1 << 62):
            raise ValueError("aggregate manifest file size exceeds 64-bit SQLite limit")
        btmh = "" if is_ext_v1 else str(primary.get("btmh", ""))
        eff_verified = False if is_ext_v1 else bool(torrent_verified)
        with self._lock, self._conn:
            # G3: check staleness against stored winner BEFORE creating any revision pin!
            cur = self._conn.execute(
                "SELECT event_id, created_at, verified, manifest_json, torrent_sha "
                "FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
                (ev.pubkey, repo, rev),
            ).fetchone()
            if cur is not None:
                if cur["verified"] and not eff_verified:
                    return False
                if not (
                    cur["event_id"] == ev.id and not cur["verified"] and eff_verified
                ) and _is_stale(cur, ev.created_at, ev.id):
                    return False
            self._check_and_pin(
                ev.pubkey,
                repo,
                rev,
                btmh,
                body.get("hf_origin") is not None,
                ev.id,
                commit_pin=(eff_verified or is_ext_v1),
                release_kind=release_kind,
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO manifests"
                "(pubkey, repo, revision, event_id, created_at, btih, btmh, hf_repo, hf_commit, "
                "license, verified, event_json, manifest_json, "
                "manifest_digest, role, profile, release_kind, total_bytes, file_count, "
                "summary, trackers_json, ext_source, ext_source_url, torrent_sha, has_inline_torrent, "
                "min_variant_bytes, variant_count) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    ev.pubkey,
                    repo,
                    rev,
                    ev.id,
                    ev.created_at,
                    primary["btih"],
                    btmh,
                    hf.get("repo"),
                    hf.get("commit"),
                    scrub_license_for_index(body["license"]),
                    int(eff_verified),
                    json.dumps(ev.to_dict()),
                    json.dumps(body),
                    mc["manifest_digest"],
                    mc["role"],
                    mc["profile"],
                    mc["release_kind"],
                    mc["total_bytes"],
                    mc["file_count"],
                    mc["summary"],
                    mc["trackers_json"],
                    mc["ext_source"],
                    mc["ext_source_url"],
                    mc["torrent_sha"],
                    mc["has_inline_torrent"],
                    mc["min_variant_bytes"],
                    mc["variant_count"],
                ),
            )
            old_blob_sha = ""
            if cur is not None and cur["event_id"] != ev.id:
                old_blob_sha = str(cur["torrent_sha"] or "")
                if not old_blob_sha:
                    try:
                        ob = json.loads(cur["manifest_json"])
                        raw_os = (ob.get("torrent_file") or {}).get("sha256")
                        if isinstance(raw_os, str) and len(raw_os) == 64:
                            old_blob_sha = raw_os
                    except (ValueError, TypeError):
                        old_blob_sha = ""
            if (
                eff_verified
                and btmh
                and cur is not None
                and cur["verified"]
                and cur["event_id"] != ev.id
            ):
                old_body = json.loads(cur["manifest_json"])
                old_p = primary_torrent_entry(old_body)
                new_sha = (body.get("torrent_file") or {}).get("sha256")
                old_sha = (old_body.get("torrent_file") or {}).get("sha256")
                has_exact = (
                    exact_torrent_bytes is not None
                    and isinstance(new_sha, str)
                    and hashlib.sha256(exact_torrent_bytes).hexdigest() == new_sha
                )
                if (
                    isinstance(new_sha, str)
                    and len(new_sha) == 64
                    and isinstance(old_sha, str)
                    and old_sha
                    and btmh == old_p.get("btmh", "")
                    and primary["btih"] == old_p["btih"]
                    and (primary.get("file_map") or {}) == (old_p.get("file_map") or {})
                    and body.get("files") == old_body.get("files")
                    and (
                        has_exact
                        or self._conn.execute(
                            "SELECT 1 FROM torrent_blobs WHERE sha256=?", (new_sha,)
                        ).fetchone()
                        is not None
                    )
                ):
                    if has_exact and exact_torrent_bytes is not None:
                        self._conn.execute(
                            "INSERT OR IGNORE INTO torrent_blobs VALUES(?,?,?,?)",
                            (new_sha, btmh, exact_torrent_bytes, int(time.time())),
                        )
                    self._conn.execute(
                        "UPDATE seeding_entries SET torrent_sha=? WHERE btmh=? AND pubkey=? AND repo=? AND revision=? AND torrent_sha=?",
                        (new_sha, btmh, ev.pubkey, repo, rev, old_sha),
                    )
                    self._conn.execute(
                        "UPDATE adopted_partial SET manifest_event_id=?, torrent_sha=? WHERE btmh=? AND pubkey=? AND repo=? AND revision=? AND manifest_event_id=? AND torrent_sha=?",
                        (
                            ev.id,
                            new_sha,
                            btmh,
                            ev.pubkey,
                            repo,
                            rev,
                            cur["event_id"],
                            old_sha,
                        ),
                    )
            if old_blob_sha and old_blob_sha != mc["torrent_sha"]:
                self._gc_torrent_blob_locked(old_blob_sha)
            return True

    def is_manifest_verified(self, pubkey: str, repo: str, revision: str) -> bool:
        r = self._one(
            "SELECT verified FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
            (pubkey, repo, revision),
        )
        return bool(r and r["verified"])

    def get_manifest(
        self, pubkey: str, repo: str, revision: str
    ) -> tuple[Event, dict[str, Any]] | None:
        r = self._one(
            "SELECT event_json, manifest_json FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
            (pubkey, repo, revision),
        )
        return (
            (Event.from_dict(json.loads(r["event_json"])), json.loads(r["manifest_json"]))
            if r
            else None
        )

    def upsert_refs(
        self, ev: Event, body: dict[str, Any], *, synced_at: float | None = None
    ) -> bool:
        repo, ts = body["repo"], (time.time() if synced_at is None else float(synced_at))
        with self._lock, self._conn:
            if _is_stale(
                self._conn.execute(
                    "SELECT event_id, created_at FROM refs WHERE pubkey=? AND repo=?",
                    (ev.pubkey, repo),
                ).fetchone(),
                ev.created_at,
                ev.id,
            ):
                return False
            self._conn.execute(
                "INSERT OR REPLACE INTO refs VALUES(?,?,?,?,?,?,?,?)",
                (
                    ev.pubkey,
                    repo,
                    ev.id,
                    ev.created_at,
                    json.dumps(body["refs"]),
                    json.dumps(body.get("tags") or {}),
                    json.dumps(ev.to_dict()),
                    ts,
                ),
            )
            return True

    def touch_refs_sync(self, pubkey: str, repo: str, synced_at: float) -> None:
        self._exec(
            "UPDATE refs SET synced_at=? WHERE pubkey=? AND repo=?",
            (float(synced_at), pubkey, repo),
        )

    def get_refs_synced_at(self, pubkey: str, repo: str) -> float | None:
        r = self._one("SELECT synced_at FROM refs WHERE pubkey=? AND repo=?", (pubkey, repo))
        return float(r["synced_at"]) if r is not None else None

    def get_refs(self, pubkey: str, repo: str) -> dict[str, str] | None:
        return (
            json.loads(r["refs_json"])
            if (
                r := self._one(
                    "SELECT refs_json FROM refs WHERE pubkey=? AND repo=?", (pubkey, repo)
                )
            )
            else None
        )

    def get_refs_and_tags(
        self, pubkey: str, repo: str
    ) -> tuple[dict[str, str], dict[str, str]] | None:
        r = self._one(
            "SELECT refs_json, tags_json FROM refs WHERE pubkey=? AND repo=?", (pubkey, repo)
        )
        return (json.loads(r["refs_json"]), json.loads(r["tags_json"])) if r else None

    def has_repo(self, pubkey: str, repo: str) -> bool:
        return (
            self._one("SELECT 1 FROM manifests WHERE pubkey=? AND repo=? LIMIT 1", (pubkey, repo))
            is not None
            or self._one("SELECT 1 FROM refs WHERE pubkey=? AND repo=? LIMIT 1", (pubkey, repo))
            is not None
        )

    def list_manifests_by_hf_or_repo(self) -> list[tuple[Event, dict[str, Any]]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_json, manifest_json FROM manifests ORDER BY created_at DESC"
            ).fetchall()
        return [
            (Event.from_dict(json.loads(r["event_json"])), json.loads(r["manifest_json"]))
            for r in rows
        ]

    def mark_file_verified(
        self, pubkey: str, repo: str, revision: str, rel_path: str, sha256: str, btmh: str
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO verified_files VALUES(?,?,?,?,?,?,?)",
                (pubkey, repo, revision, rel_path, sha256, btmh, time.time()),
            )
            self._conn.execute(
                "DELETE FROM failed_files WHERE btmh=? AND path=? AND expected_sha256=?",
                (btmh, rel_path, sha256),
            )

    def is_file_verified(
        self, pubkey: str, repo: str, revision: str, rel_path: str, sha256: str
    ) -> bool:
        return (
            self._one(
                "SELECT 1 FROM verified_files WHERE pubkey=? AND repo=? AND revision=? AND rel_path=? AND sha256=?",
                (pubkey, repo, revision, rel_path, sha256),
            )
            is not None
        )

    def mark_manifest_files_verified(
        self,
        pubkey: str,
        repo: str,
        revision: str,
        body: dict[str, Any],
        btmh: str,
        *,
        selected: set[str] | None = None,
    ) -> None:
        for mf in body.get("files") or []:
            if selected is None or mf["path"] in selected:
                self.mark_file_verified(pubkey, repo, revision, mf["path"], mf["sha256"], btmh)

    def clear_verified_files_for_btmh(self, btmh: str) -> None:
        self._exec("DELETE FROM verified_files WHERE btmh=?", (btmh,))

    def clear_failed_files_for_btmh(self, btmh: str) -> None:
        self._exec("DELETE FROM failed_files WHERE btmh=?", (btmh,))

    def has_failed_files(self, btmh: str) -> bool:
        return self._one("SELECT 1 FROM failed_files WHERE btmh=? LIMIT 1", (btmh,)) is not None

    def mark_file_failed(self, btmh: str, path: str, expected_sha256: str) -> None:
        self._exec(
            "INSERT OR REPLACE INTO failed_files VALUES(?,?,?,?)",
            (btmh, path, expected_sha256, time.time()),
        )

    def is_file_failed(self, btmh: str, path: str, expected_sha256: str) -> bool:
        return (
            self._one(
                "SELECT 1 FROM failed_files WHERE btmh=? AND path=? AND expected_sha256=?",
                (btmh, path, expected_sha256),
            )
            is not None
        )

    def list_failed_file_keys(self, btmh: str) -> set[tuple[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT path, expected_sha256 FROM failed_files WHERE btmh=?", (btmh,)
            ).fetchall()
        return {(str(r["path"]), str(r["expected_sha256"])) for r in rows}

    def list_verified_file_keys(
        self, pubkey: str, repo: str, revision: str
    ) -> set[tuple[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT rel_path, sha256 FROM verified_files WHERE pubkey=? AND repo=? AND revision=?",
                (pubkey, repo, revision),
            ).fetchall()
        return {(str(r["rel_path"]), str(r["sha256"])) for r in rows}

    def upsert_seeding_entry(
        self,
        btmh: str,
        pubkey: str,
        repo: str,
        revision: str,
        save_path: str,
        size_bytes: int,
        *,
        pinned: bool = False,
        read_only: bool = False,
        last_accessed: float | None = None,
        torrent_sha: str = "",
        partial: AdoptedPartialSelection | None = None,
    ) -> None:
        ts = time.time() if last_accessed is None else float(last_accessed)
        sorted_paths: list[str] | None = None
        if partial is not None:
            if not read_only:
                raise ValueError("adopted_partial requires read_only=True")
            if (
                (partial.btmh, partial.pubkey, partial.repo, partial.revision)
                != (btmh, pubkey, repo, revision)
                or not all(
                    (
                        partial.manifest_event_id,
                        partial.torrent_sha,
                        partial.repo_cache_dir,
                        partial.snapshot_dir,
                        partial.selected_paths,
                    )
                )
                or not all(isinstance(p, str) and p for p in partial.selected_paths)
            ):
                raise ValueError("invalid adopted_partial selection payload")
            sorted_paths = sorted(set(partial.selected_paths))
        with self._lock, self._conn:
            cur = self._conn.execute(
                "SELECT pinned FROM seeding_entries WHERE btmh=?", (btmh,)
            ).fetchone()
            eff_pinned = int(pinned or (cur is not None and bool(cur["pinned"])))
            self._conn.execute(
                "INSERT OR REPLACE INTO seeding_entries VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    btmh,
                    pubkey,
                    repo,
                    revision,
                    save_path,
                    int(size_bytes),
                    eff_pinned,
                    int(read_only),
                    ts,
                    torrent_sha,
                ),
            )
            if read_only and partial is not None and sorted_paths is not None:
                self._conn.execute(
                    "INSERT OR REPLACE INTO adopted_partial VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        btmh,
                        pubkey,
                        repo,
                        revision,
                        partial.manifest_event_id,
                        partial.torrent_sha,
                        partial.repo_cache_dir,
                        partial.snapshot_dir,
                        json.dumps(sorted_paths),
                        ts,
                    ),
                )
            else:
                self._conn.execute("DELETE FROM adopted_partial WHERE btmh=?", (btmh,))

    def update_seeding_size(
        self, btmh: str, size_bytes: int, *, last_accessed: float | None = None
    ) -> None:
        self._exec(
            "UPDATE seeding_entries SET size_bytes=?, last_accessed=? WHERE btmh=?",
            (int(size_bytes), time.time() if last_accessed is None else float(last_accessed), btmh),
        )

    def update_seeding_torrent_sha(self, btmh: str, torrent_sha: str) -> None:
        self._exec("UPDATE seeding_entries SET torrent_sha=? WHERE btmh=?", (torrent_sha, btmh))

    def set_seeding_pin(self, btmh: str, pinned: bool) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE seeding_entries SET pinned=? WHERE btmh=?", (int(pinned), btmh)
            )
            return cur.rowcount > 0

    def touch_seeding_entry(self, btmh: str, accessed_at: float | None = None) -> None:
        self._exec(
            "UPDATE seeding_entries SET last_accessed=? WHERE btmh=?",
            (time.time() if accessed_at is None else float(accessed_at), btmh),
        )

    def delete_seeding_entry(self, btmh: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM seeding_entries WHERE btmh=?", (btmh,))
            self._conn.execute("DELETE FROM adopted_partial WHERE btmh=?", (btmh,))

    def has_adopted_partial(self, btmh: str) -> bool:
        return self._one("SELECT 1 FROM adopted_partial WHERE btmh=?", (btmh,)) is not None

    def get_adopted_partial_raw(self, btmh: str) -> dict[str, Any] | None:
        r = self._one("SELECT * FROM adopted_partial WHERE btmh=?", (btmh,))
        return dict(r) if r else None

    def list_adopted_partials_raw(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM adopted_partial").fetchall()
        return {str(r["btmh"]): dict(r) for r in rows}

    def get_seeding_entry(self, btmh: str) -> dict[str, Any] | None:
        r = self._one("SELECT * FROM seeding_entries WHERE btmh=?", (btmh,))
        return dict(r) if r else None

    def list_seeding_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM seeding_entries ORDER BY last_accessed ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def resolve_ref_target(self, pubkey: str, repo: str, ref_name: str) -> str | None:
        r = self._one(
            "SELECT refs_json, tags_json FROM refs WHERE pubkey=? AND repo=?", (pubkey, repo)
        )
        return (
            (json.loads(r["refs_json"]).get(ref_name) or json.loads(r["tags_json"]).get(ref_name))
            if r
            else None
        )

    def pin_or_check_nip05(self, identifier: str, pubkey: str) -> None:
        ident = identifier.lower()
        with self._lock, self._conn:
            r = self._conn.execute(
                "SELECT pubkey FROM nip05_pins WHERE identifier=?", (ident,)
            ).fetchone()
            if r is not None:
                if r["pubkey"] != pubkey:
                    raise TofuMismatchError(
                        f"NIP-05 TOFU mismatch for {ident}: got {pubkey}, pinned {r['pubkey']}"
                    )
                return
            self._conn.execute(
                "INSERT INTO nip05_pins VALUES(?,?,?)", (ident, pubkey, int(time.time()))
            )

    def get_nip05_pin(self, identifier: str) -> str | None:
        return (
            str(r["pubkey"])
            if (
                r := self._one(
                    "SELECT pubkey FROM nip05_pins WHERE identifier=?", (identifier.lower(),)
                )
            )
            else None
        )

    def all_nip05_pubkeys(self) -> set[str]:
        return self._col("SELECT DISTINCT pubkey FROM nip05_pins")

    def set_alias(self, alias: str, pubkey: str, repo: str) -> None:
        self._exec(
            "INSERT OR REPLACE INTO aliases VALUES(?,?,?,?)",
            (alias, pubkey, repo, int(time.time())),
        )

    def get_alias(self, alias: str) -> tuple[str, str] | None:
        return (
            (r["pubkey"], r["repo"])
            if (r := self._one("SELECT pubkey, repo FROM aliases WHERE alias=?", (alias,)))
            else None
        )

    def alias_targets(self) -> set[tuple[str, str]]:
        return self._pairs("SELECT pubkey, repo FROM aliases")

    def replace_nip51_list(
        self,
        owner: str,
        d_tag: str,
        event_id: str,
        created_at: int,
        entries: list[tuple[str, str, str]],
    ) -> bool:
        with self._lock, self._conn:
            if _is_stale(
                self._conn.execute(
                    "SELECT event_id, created_at FROM nip51_events WHERE list_owner=? AND d_tag=?",
                    (owner, d_tag),
                ).fetchone(),
                created_at,
                event_id,
            ):
                return False
            self._conn.execute(
                "INSERT OR REPLACE INTO nip51_events VALUES(?,?,?,?)",
                (owner, d_tag, event_id, created_at),
            )
            self._conn.execute(
                "DELETE FROM nip51_aliases WHERE list_owner=? AND d_tag=?", (owner, d_tag)
            )
            self._conn.executemany(
                "INSERT OR REPLACE INTO nip51_aliases VALUES(?,?,?,?,?,?)",
                [(owner, d_tag, a, pk, repo, created_at) for a, pk, repo in entries],
            )
            return True

    def get_nip51_alias(self, alias: str) -> tuple[str, str] | None:
        r = self._one(
            "SELECT target_pubkey, target_repo FROM nip51_aliases WHERE alias=? ORDER BY created_at DESC LIMIT 1",
            (alias,),
        )
        return (r["target_pubkey"], r["target_repo"]) if r else None

    def nip51_targets(self) -> set[tuple[str, str]]:
        return self._pairs("SELECT target_pubkey, target_repo FROM nip51_aliases")

    def add_trusted_bridge(self, pubkey: str, label: str = "") -> None:
        self._exec(
            "INSERT OR REPLACE INTO trusted_bridges VALUES(?,?,?)",
            (pubkey, label, int(time.time())),
        )

    def trusted_bridge_pubkeys(self) -> set[str]:
        return self._col("SELECT pubkey FROM trusted_bridges")

    def find_bridged_by_hf(self, hf_repo: str) -> dict[str, Any] | None:
        r = self._one(
            "SELECT m.pubkey, m.repo, m.revision, m.btmh, m.hf_repo FROM manifests m "
            "INNER JOIN trusted_bridges tb ON tb.pubkey = m.pubkey "
            "WHERE lower(m.hf_repo) = lower(?) "
            "ORDER BY (m.hf_repo = ?) DESC, m.created_at DESC LIMIT 1",
            (hf_repo, hf_repo),
        )
        return dict(r) if r else None

    def put_torrent_blob(self, raw: bytes, btmh: str) -> str:
        sha = hashlib.sha256(raw).hexdigest()
        self._exec(
            "INSERT OR REPLACE INTO torrent_blobs VALUES(?,?,?,?)",
            (sha, btmh, raw, int(time.time())),
        )
        return sha

    def get_torrent_blob(self, sha256_hex: str) -> bytes | None:
        return (
            bytes(r["raw"])
            if (r := self._one("SELECT raw FROM torrent_blobs WHERE sha256=?", (sha256_hex,)))
            else None
        )

    def search_manifests(self, query: str) -> list[dict[str, Any]]:
        like = (
            "%" + query.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        )
        with self._lock:
            rows = self._conn.execute(
                "SELECT pubkey, repo, revision, btih, btmh, hf_repo, license, created_at FROM manifests WHERE lower(repo) LIKE ? ESCAPE '\\' OR lower(COALESCE(hf_repo, '')) LIKE ? ESCAPE '\\' OR lower(license) LIKE ? ESCAPE '\\' ORDER BY created_at DESC",
                (like, like, like),
            ).fetchall()
        return [dict(r) for r in rows]

    def search_manifests_detailed(self, query: str) -> list[dict[str, Any]]:
        like = (
            "%" + query.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        )
        with self._lock:
            rows = self._conn.execute(
                "SELECT pubkey, repo, revision, btih, btmh, hf_repo, license, verified, created_at, manifest_json "
                "FROM manifests "
                "WHERE lower(repo) LIKE ? ESCAPE '\\' "
                "OR lower(COALESCE(hf_repo, '')) LIKE ? ESCAPE '\\' "
                "OR lower(license) LIKE ? ESCAPE '\\' "
                "ORDER BY created_at DESC",
                (like, like, like),
            ).fetchall()
        return [dict(r) for r in rows]

    def upsert_bounty_event(
        self,
        ev: Event,
        bounty_id: str,
        *,
        seen_at: float | None = None,
        challenge_delivered: bool | None = None,
    ) -> bool:
        d_tag = next((t[1] for t in ev.tags if len(t) >= 2 and t[0] == "d"), "")
        ts_seen = time.time() if seen_at is None else float(seen_at)
        with self._lock, self._conn:
            cur = self._conn.execute(
                "SELECT event_id, created_at FROM bounty_events WHERE kind=? AND pubkey=? AND d_tag=?",
                (ev.kind, ev.pubkey, d_tag),
            ).fetchone()
            if _is_stale(cur, ev.created_at, ev.id):
                if cur is not None and cur["event_id"] == ev.id:
                    self._conn.execute(
                        "INSERT INTO bounty_event_seen VALUES(?,?) ON CONFLICT(event_id) DO UPDATE SET first_seen_at=MIN(first_seen_at, excluded.first_seen_at)",
                        (ev.id, ts_seen),
                    )
                    if challenge_delivered is True:
                        self._conn.execute(
                            "INSERT INTO bounty_challenge_delivery VALUES(?,1) ON CONFLICT(event_id) DO UPDATE SET delivered=1",
                            (ev.id,),
                        )
                return False
            self._conn.execute(
                "INSERT OR REPLACE INTO bounty_events VALUES(?,?,?,?,?,?,?)",
                (
                    ev.kind,
                    ev.pubkey,
                    d_tag,
                    bounty_id,
                    ev.id,
                    ev.created_at,
                    json.dumps(ev.to_dict()),
                ),
            )
            self._conn.execute(
                "INSERT INTO bounty_event_seen VALUES(?,?) ON CONFLICT(event_id) DO UPDATE SET first_seen_at=MIN(first_seen_at, excluded.first_seen_at)",
                (ev.id, ts_seen),
            )
            if cur is not None and cur["event_id"] != ev.id:
                self._conn.execute(
                    "DELETE FROM bounty_event_seen WHERE event_id=?", (cur["event_id"],)
                )
            if challenge_delivered is not None:
                self._conn.execute(
                    "INSERT INTO bounty_challenge_delivery VALUES(?,?) ON CONFLICT(event_id) DO UPDATE SET delivered=MAX(delivered, excluded.delivered)",
                    (ev.id, int(challenge_delivered)),
                )
            return True

    def get_event_first_seen(self, event_id: str) -> float | None:
        r = self._one("SELECT first_seen_at FROM bounty_event_seen WHERE event_id=?", (event_id,))
        return float(r["first_seen_at"]) if r is not None else None

    def set_challenge_delivered(self, event_id: str, delivered: bool) -> None:
        self._exec(
            "INSERT OR REPLACE INTO bounty_challenge_delivery VALUES(?,?)",
            (event_id, int(delivered)),
        )

    def is_challenge_delivered(self, event_id: str) -> bool | None:
        r = self._one(
            "SELECT delivered FROM bounty_challenge_delivery WHERE event_id=?", (event_id,)
        )
        return bool(r["delivered"]) if r is not None else None

    def save_bounty_manifest(self, digest: str, btmh: str, ev: Event, body: dict[str, Any]) -> None:
        self._exec(
            "INSERT OR IGNORE INTO bounty_manifests VALUES(?,?,?,?)",
            (digest, btmh, json.dumps(ev.to_dict()), json.dumps(body)),
        )

    def get_bounty_manifest(self, digest: str) -> tuple[Event, dict[str, Any]] | None:
        if (
            r := self._one(
                "SELECT event_json, manifest_json FROM bounty_manifests WHERE manifest_digest=?",
                (digest,),
            )
        ) is None:
            return None
        return Event.from_dict(json.loads(r["event_json"])), json.loads(r["manifest_json"])

    def upsert_bounty_enrolment(
        self, bounty_id: str, btmh: str, pubkey: str, end_at: int, prev_pinned: bool
    ) -> None:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "SELECT prev_pinned FROM bounty_enrolments WHERE btmh=? LIMIT 1", (btmh,)
            ).fetchone()
            keep_prev = int(cur["prev_pinned"]) if cur is not None else int(prev_pinned)
            self._conn.execute(
                "INSERT OR REPLACE INTO bounty_enrolments VALUES(?,?,?,?,?)",
                (bounty_id, btmh, pubkey, int(end_at), keep_prev),
            )

    def active_bounty_enrolments(self, now: int) -> list[dict[str, Any]]:
        with self._lock:
            return [
                dict(r)
                for r in self._conn.execute(
                    "SELECT * FROM bounty_enrolments WHERE end_at>? ORDER BY end_at ASC",
                    (int(now),),
                )
            ]

    def has_active_bounty(self, btmh: str, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else int(now)
        return (
            self._one(
                "SELECT 1 FROM bounty_enrolments WHERE btmh=? AND end_at>? LIMIT 1", (btmh, ts)
            )
            is not None
        )

    def expire_bounty_enrolments(self, now: int) -> tuple[list[str], list[dict[str, Any]]]:
        with self._lock, self._conn:
            expired = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT * FROM bounty_enrolments WHERE end_at<=?", (int(now),)
                )
            ]
            self._conn.execute("DELETE FROM bounty_enrolments WHERE end_at<=?", (int(now),))
            active = [
                dict(r)
                for r in self._conn.execute("SELECT * FROM bounty_enrolments ORDER BY end_at ASC")
            ]
        active_btmhs = {r["btmh"] for r in active}
        unpin = sorted(
            {r["btmh"] for r in expired if not r["prev_pinned"] and r["btmh"] not in active_btmhs}
        )
        return unpin, active

    def list_bounty_events(
        self,
        *,
        bounty_id: str | None = None,
        kind: int | None = None,
        d_tags: Iterable[str] | None = None,
    ) -> list[Event]:
        clauses: list[str] = []
        params: list[Any] = []
        if bounty_id is not None:
            clauses.append("bounty_id=?")
            params.append(bounty_id)
        if kind is not None:
            clauses.append("kind=?")
            params.append(kind)
        if d_tags is not None:
            uniq = sorted(set(d_tags))
            if not uniq:
                return []
            out: list[Event] = []
            with self._lock:
                for i in range(0, len(uniq), 500):
                    chunk = uniq[i : i + 500]
                    c_clauses = [*clauses, f"d_tag IN ({','.join('?' * len(chunk))})"]
                    rows = self._conn.execute(
                        f"SELECT event_json FROM bounty_events WHERE {' AND '.join(c_clauses)} "
                        f"ORDER BY created_at DESC, event_id ASC",
                        (*params, *chunk),
                    ).fetchall()
                    out.extend(Event.from_dict(json.loads(r["event_json"])) for r in rows)
            if len(uniq) > 500:
                out.sort(key=lambda e: (-e.created_at, e.id))
            return out
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT event_json FROM bounty_events{where} ORDER BY created_at DESC, event_id ASC",
                tuple(params),
            ).fetchall()
        return [Event.from_dict(json.loads(r["event_json"])) for r in rows]

    def insert_escrow_voucher(
        self,
        *,
        chain_id: int,
        contract: str,
        bounty_id_bytes32: str,
        seeder: str,
        verifier: str,
        cumulative: int | str,
        sig: str,
        event_id: str,
        seen_at: float | None = None,
        through_epoch: int = 0,
        bounty_id: str = "",
        verifier_pubkey: str = "",
    ) -> bool:
        """Insert-only cache for verified Kind 33013 EVM escrow vouchers (never overwrites existing)."""
        norm_contract = normalize_evm_address(contract, require_checksum_if_mixed=False)
        norm_bid32 = normalize_bytes32(bounty_id_bytes32)
        norm_seeder = normalize_evm_address(seeder, require_checksum_if_mixed=False)
        norm_verifier = normalize_evm_address(verifier, require_checksum_if_mixed=False)
        norm_sig = normalize_signature_hex(sig)
        cum_str = str(int(cumulative))
        if int(cum_str) <= 0:
            raise ValueError("voucher cumulative amount must be positive")
        ts = time.time() if seen_at is None else float(seen_at)
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO escrow_vouchers("
                "chain_id, contract, bounty_id_bytes32, seeder, verifier, cumulative, "
                "sig, event_id, seen_at, through_epoch, bounty_id, verifier_pubkey"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    int(chain_id),
                    norm_contract,
                    norm_bid32,
                    norm_seeder,
                    norm_verifier,
                    cum_str,
                    norm_sig,
                    event_id,
                    ts,
                    int(through_epoch),
                    bounty_id,
                    verifier_pubkey,
                ),
            )
            return cur.rowcount > 0

    def list_escrow_vouchers(
        self,
        *,
        chain_id: int,
        contract: str,
        bounty_id_bytes32: str,
        seeder: str | None = None,
    ) -> list[dict[str, Any]]:
        norm_contract = normalize_evm_address(contract, require_checksum_if_mixed=False)
        norm_bid32 = normalize_bytes32(bounty_id_bytes32)
        clauses = ["chain_id=?", "contract=?", "bounty_id_bytes32=?"]
        params: list[Any] = [int(chain_id), norm_contract, norm_bid32]
        if seeder is not None:
            clauses.append("seeder=?")
            params.append(normalize_evm_address(seeder, require_checksum_if_mixed=False))
        with self._lock:
            rows = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM escrow_vouchers WHERE {' AND '.join(clauses)}",
                    tuple(params),
                ).fetchall()
            ]
        rows.sort(key=lambda r: (-int(r["cumulative"]), int(r["verifier"], 16)))
        return rows

    # --- Public catalog metadata, storage cap checks & bounded read-only SQL helpers (M6) ---

    def get_catalog_meta(self, key: str) -> str | None:
        r = self._one("SELECT value FROM catalog_meta WHERE key=?", (key,))
        return str(r["value"]) if r is not None else None

    def set_catalog_meta(self, key: str, value: str) -> None:
        self._exec("INSERT OR REPLACE INTO catalog_meta VALUES(?,?)", (key, value))

    def has_manifest_key(self, pubkey: str, repo: str, revision: str) -> bool:
        return (
            self._one(
                "SELECT 1 FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
                (pubkey, repo, revision),
            )
            is not None
        )

    def count_manifests(self) -> int:
        r = self._one("SELECT COUNT(*) AS n FROM manifests")
        return int(r["n"]) if r is not None else 0

    def count_manifests_by_publisher(self, pubkey: str) -> int:
        r = self._one("SELECT COUNT(*) AS n FROM manifests WHERE pubkey=?", (pubkey,))
        return int(r["n"]) if r is not None else 0

    def count_non_exempt_manifests(self, exempt_pubkeys: frozenset[str]) -> int:
        if not exempt_pubkeys:
            return self.count_manifests()
        ex = sorted(exempt_pubkeys)
        ph = ",".join("?" for _ in ex)
        r = self._one(f"SELECT COUNT(*) AS n FROM manifests WHERE pubkey NOT IN ({ph})", tuple(ex))
        return int(r["n"]) if r is not None else 0

    def has_refs_key(self, pubkey: str, repo: str) -> bool:
        return self._one("SELECT 1 FROM refs WHERE pubkey=? AND repo=?", (pubkey, repo)) is not None

    def count_refs(self) -> int:
        r = self._one("SELECT COUNT(*) AS n FROM refs")
        return int(r["n"]) if r is not None else 0

    def count_refs_by_publisher(self, pubkey: str) -> int:
        r = self._one("SELECT COUNT(*) AS n FROM refs WHERE pubkey=?", (pubkey,))
        return int(r["n"]) if r is not None else 0

    def count_non_exempt_refs(self, exempt_pubkeys: frozenset[str]) -> int:
        if not exempt_pubkeys:
            return self.count_refs()
        ex = sorted(exempt_pubkeys)
        ph = ",".join("?" for _ in ex)
        r = self._one(f"SELECT COUNT(*) AS n FROM refs WHERE pubkey NOT IN ({ph})", tuple(ex))
        return int(r["n"]) if r is not None else 0

    def has_bounty_event_key(self, kind: int, pubkey: str, d_tag: str) -> bool:
        return (
            self._one(
                "SELECT 1 FROM bounty_events WHERE kind=? AND pubkey=? AND d_tag=?",
                (int(kind), pubkey, d_tag),
            )
            is not None
        )

    @staticmethod
    def _escrow_offer_sql_filter(
        *, escrow_only: bool, allow_loopback: bool
    ) -> tuple[str, list[Any]]:
        if not escrow_only:
            return "", []
        clauses = [
            "json_extract(json_extract(event_json, '$.content'), '$.settlement.mode') = ?",
            (
                "(CAST(json_extract(json_extract(event_json, '$.content'), '$.settlement.chain_id') AS INTEGER) = 31337 "
                "OR LOWER(json_extract(json_extract(event_json, '$.content'), '$.settlement.contract')) = LOWER(?))"
            ),
        ]
        params: list[Any] = [ESCROW_MODE_EVM_V1, SHARDBEE_ESCROW_CONTRACT_ADDRESS]
        if not allow_loopback:
            cids = sorted(MAINNET_ESCROW_CHAIN_IDS)
            ph = ",".join("?" for _ in cids)
            clauses.append(
                f"CAST(json_extract(json_extract(event_json, '$.content'), '$.settlement.chain_id') AS INTEGER) IN ({ph})"
            )
            params.extend(cids)
        return " AND " + " AND ".join(clauses), params

    def count_bounty_offers(self, *, escrow_only: bool = False, allow_loopback: bool = True) -> int:
        extra_sql, params = self._escrow_offer_sql_filter(
            escrow_only=escrow_only, allow_loopback=allow_loopback
        )
        r = self._one(
            f"SELECT COUNT(*) AS n FROM bounty_events WHERE kind=33005{extra_sql}", params
        )
        return int(r["n"]) if r is not None else 0

    def count_bounty_offers_by_sponsor(self, pubkey: str) -> int:
        r = self._one(
            "SELECT COUNT(*) AS n FROM bounty_events WHERE kind=33005 AND pubkey=?", (pubkey,)
        )
        return int(r["n"]) if r is not None else 0

    def count_bounty_children_by_sponsor(self, pubkey: str) -> int:
        r = self._one(
            "SELECT COUNT(*) AS n FROM bounty_events WHERE kind!=33005 AND pubkey=?", (pubkey,)
        )
        return int(r["n"]) if r is not None else 0

    def live_bounty_manifest_digests(self, *, now: int) -> frozenset[str]:
        """Return manifest digests referenced by live (non-expired, non-closed) bounty offers."""
        digests: set[str] = set()
        for batch in self.catalog_iter_bounty_offers_paged(max_total=5000):
            for oev in batch:
                try:
                    b = json.loads(oev.content)
                except (ValueError, TypeError):
                    continue
                if not isinstance(b, dict):
                    continue
                if not self._offer_is_expired_or_closed(b, now=now):
                    dig = b.get("manifest_digest")
                    if isinstance(dig, str) and len(dig) == 64:
                        digests.add(dig)
        return frozenset(digests)

    @staticmethod
    def _offer_is_expired_or_closed(body: dict[str, Any], *, now: int) -> bool:
        st = body.get("settlement")
        if isinstance(st, dict) and st.get("mode") == "evm_escrow_v1":
            cd = st.get("claim_deadline")
            return isinstance(cd, int) and not isinstance(cd, bool) and now > cd
        end_at = body.get("end_at")
        status = body.get("status")
        if status == "closed":
            return True
        return isinstance(end_at, int) and not isinstance(end_at, bool) and now >= end_at

    def evict_expired_bounty_group(
        self,
        *,
        now: int,
        exempt_pubkeys: frozenset[str],
        exclude_bounty_id: str = "",
        sponsor_pubkey: str | None = None,
    ) -> bool:
        """Evict one expired/closed bounty group (offer + children + coverage + seen), never live evidence (#9/#10)."""
        candidates: list[tuple[int, int, int, int, str, str]] = []
        sponsor_counts: dict[str, int] = {}
        if sponsor_pubkey is None:
            with self._lock:
                for r in self._conn.execute(
                    "SELECT pubkey, COUNT(*) AS n FROM bounty_events GROUP BY pubkey"
                ).fetchall():
                    sponsor_counts[str(r["pubkey"])] = int(r["n"])
        for batch in self.catalog_iter_bounty_offers_paged(
            pubkey=sponsor_pubkey or "", max_total=5000
        ):
            for oev in batch:
                if sponsor_pubkey is not None and oev.pubkey != sponsor_pubkey:
                    continue
                try:
                    b = json.loads(oev.content)
                except (ValueError, TypeError):
                    continue
                if not isinstance(b, dict):
                    continue
                bid = str(b.get("bounty_id") or "")
                if not bid or bid == exclude_bounty_id:
                    continue
                if not self._offer_is_expired_or_closed(b, now=now):
                    continue
                is_exempt = 1 if oev.pubkey in exempt_pubkeys else 0
                end_ts = int(b.get("end_at") or oev.created_at)
                candidates.append(
                    (
                        is_exempt,
                        -sponsor_counts.get(oev.pubkey, 0),
                        end_ts,
                        oev.created_at,
                        bid,
                        oev.pubkey,
                    )
                )
        if not candidates:
            return False
        candidates.sort()
        _, _, _, _, victim_bid, victim_pk = candidates[0]
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM bounty_event_seen WHERE event_id IN ("
                "SELECT event_id FROM bounty_events WHERE bounty_id=? AND pubkey=?"
                ")",
                (victim_bid, victim_pk),
            )
            self._conn.execute(
                "DELETE FROM bounty_challenge_delivery WHERE event_id IN ("
                "SELECT event_id FROM bounty_events WHERE bounty_id=? AND pubkey=?"
                ")",
                (victim_bid, victim_pk),
            )
            self._conn.execute("DELETE FROM bounty_coverage WHERE bounty_id=?", (victim_bid,))
            cur = self._conn.execute(
                "DELETE FROM bounty_events WHERE bounty_id=? AND pubkey=?",
                (victim_bid, victim_pk),
            )
            return int(cur.rowcount or 0) > 0

    def evict_manifest_for_fairness(
        self,
        *,
        newcomer_count: int,
        exempt_pubkeys: frozenset[str],
        protected_digests: frozenset[str] = frozenset(),
    ) -> bool:
        """Evict oldest non-head, non-live-bounty manifest of largest non-exempt publisher holding > newcomer_count.

        Never deletes revision_pins or current repo heads (#9/#10).
        """
        ex = sorted(exempt_pubkeys)
        with self._lock, self._conn:
            if ex:
                ph = ",".join("?" for _ in ex)
                victims = self._conn.execute(
                    f"SELECT pubkey, COUNT(*) AS cnt FROM manifests "
                    f"WHERE pubkey NOT IN ({ph}) "
                    f"GROUP BY pubkey HAVING COUNT(*) > ? "
                    f"ORDER BY cnt DESC, pubkey ASC",
                    (*ex, int(newcomer_count)),
                ).fetchall()
            else:
                victims = self._conn.execute(
                    "SELECT pubkey, COUNT(*) AS cnt FROM manifests "
                    "GROUP BY pubkey HAVING COUNT(*) > ? "
                    "ORDER BY cnt DESC, pubkey ASC",
                    (int(newcomer_count),),
                ).fetchall()
            for v in victims:
                vpk = str(v["pubkey"])
                rows = self._conn.execute(
                    "WITH ranked AS ("
                    "SELECT m.repo, m.revision, m.created_at, m.event_id, m.manifest_digest, m.torrent_sha, "
                    "CASE WHEN json_extract(r.refs_json, '$.main') = m.revision THEN 1 ELSE 0 END AS is_main, "
                    "ROW_NUMBER() OVER (PARTITION BY m.pubkey, m.repo "
                    "ORDER BY CASE WHEN json_extract(r.refs_json, '$.main') = m.revision THEN 0 ELSE 1 END, "
                    "m.created_at DESC, m.event_id ASC) AS rn "
                    "FROM manifests m "
                    "LEFT JOIN refs r ON r.pubkey = m.pubkey AND r.repo = m.repo "
                    "WHERE m.pubkey = ?"
                    ") "
                    "SELECT repo, revision, manifest_digest, torrent_sha "
                    "FROM ranked WHERE rn > 1 AND is_main = 0 "
                    "ORDER BY created_at ASC, event_id DESC",
                    (vpk,),
                ).fetchall()
                for cand in rows:
                    dig = str(cand["manifest_digest"] or "")
                    if dig and dig in protected_digests:
                        continue
                    self._conn.execute(
                        "DELETE FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
                        (vpk, str(cand["repo"]), str(cand["revision"])),
                    )
                    old_sha = str(cand["torrent_sha"] or "")
                    if old_sha:
                        self._gc_torrent_blob_locked(old_sha)
                    return True
        return False

    def evict_ref_for_fairness(
        self,
        *,
        newcomer_count: int,
        exempt_pubkeys: frozenset[str],
    ) -> bool:
        """Evict oldest orphan ref (no live manifest head) of largest non-exempt publisher holding > newcomer_count (#9/#10)."""
        ex = sorted(exempt_pubkeys)
        with self._lock, self._conn:
            if ex:
                ph = ",".join("?" for _ in ex)
                victims = self._conn.execute(
                    f"SELECT pubkey, COUNT(*) AS cnt FROM refs "
                    f"WHERE pubkey NOT IN ({ph}) "
                    f"GROUP BY pubkey HAVING COUNT(*) > ? "
                    f"ORDER BY cnt DESC, pubkey ASC",
                    (*ex, int(newcomer_count)),
                ).fetchall()
            else:
                victims = self._conn.execute(
                    "SELECT pubkey, COUNT(*) AS cnt FROM refs "
                    "GROUP BY pubkey HAVING COUNT(*) > ? "
                    "ORDER BY cnt DESC, pubkey ASC",
                    (int(newcomer_count),),
                ).fetchall()
            for v in victims:
                vpk = str(v["pubkey"])
                cand = self._conn.execute(
                    "SELECT r.repo FROM refs r "
                    "WHERE r.pubkey = ? "
                    "AND NOT EXISTS (SELECT 1 FROM manifests m WHERE m.pubkey = r.pubkey AND m.repo = r.repo) "
                    "ORDER BY r.created_at ASC, r.event_id DESC LIMIT 1",
                    (vpk,),
                ).fetchone()
                if cand is not None:
                    self._conn.execute(
                        "DELETE FROM refs WHERE pubkey=? AND repo=?",
                        (vpk, str(cand["repo"])),
                    )
                    return True
        return False

    def catalog_count_active_bounty_offers(
        self, now: int, *, escrow_only: bool = False, allow_loopback: bool = True
    ) -> int:
        """Lightweight SQL count of currently live Kind 33005 offers (zero child scans, zero Schnorr)."""
        extra_sql, extra_params = self._escrow_offer_sql_filter(
            escrow_only=escrow_only, allow_loopback=allow_loopback
        )
        r = self._one(
            "SELECT COUNT(*) AS n FROM bounty_events "
            "WHERE kind=33005 "
            "AND json_extract(json_extract(event_json, '$.content'), '$.status') = 'active' "
            "AND CAST(json_extract(json_extract(event_json, '$.content'), '$.start_at') AS INTEGER) <= ? "
            f"AND CAST(json_extract(json_extract(event_json, '$.content'), '$.end_at') AS INTEGER) > ?{extra_sql}",
            (int(now), int(now), *extra_params),
        )
        return int(r["n"]) if r is not None else 0

    def count_bounty_events(self) -> int:
        r = self._one("SELECT COUNT(*) AS n FROM bounty_events")
        return int(r["n"]) if r is not None else 0

    def count_bounty_children_by_kind(self, bounty_id: str, sponsor_pubkey: str, kind: int) -> int:
        r = self._one(
            "SELECT COUNT(*) AS n FROM bounty_events WHERE bounty_id=? AND pubkey=? AND kind=?",
            (bounty_id, sponsor_pubkey, int(kind)),
        )
        return int(r["n"]) if r is not None else 0

    def mark_bounty_coverage_incomplete(
        self, bounty_id: str, kind: int, *, now: float | None = None
    ) -> None:
        ts = time.time() if now is None else float(now)
        col = {
            33007: "incomplete_slots",
            33010: "incomplete_attestations",
            33011: "incomplete_settlements",
        }.get(int(kind))
        if col is None:
            return
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO bounty_coverage"
                "(bounty_id, incomplete_slots, incomplete_attestations, incomplete_settlements, updated_at) "
                "VALUES(?, 0, 0, 0, ?) "
                "ON CONFLICT(bounty_id) DO NOTHING",
                (bounty_id, ts),
            )
            self._conn.execute(
                f"UPDATE bounty_coverage SET {col}=1, updated_at=? WHERE bounty_id=?",
                (ts, bounty_id),
            )

    def get_bounty_coverage(self, bounty_id: str) -> tuple[bool, bool, bool]:
        r = self._one(
            "SELECT incomplete_slots, incomplete_attestations, incomplete_settlements "
            "FROM bounty_coverage WHERE bounty_id=?",
            (bounty_id,),
        )
        if r is None:
            return False, False, False
        return (
            bool(r["incomplete_slots"]),
            bool(r["incomplete_attestations"]),
            bool(r["incomplete_settlements"]),
        )

    def get_all_bounty_coverage(self) -> dict[str, tuple[bool, bool, bool]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT bounty_id, incomplete_slots, incomplete_attestations, incomplete_settlements "
                "FROM bounty_coverage"
            ).fetchall()
        return {
            str(r["bounty_id"]): (
                bool(r["incomplete_slots"]),
                bool(r["incomplete_attestations"]),
                bool(r["incomplete_settlements"]),
            )
            for r in rows
        }

    def catalog_bounty_child_fingerprints(self) -> dict[str, tuple[int, int]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT bounty_id, COUNT(*) AS n, COALESCE(MAX(rowid), 0) AS mx "
                "FROM bounty_events WHERE kind != 33005 GROUP BY bounty_id"
            ).fetchall()
        return {str(r["bounty_id"]): (int(r["n"]), int(r["mx"])) for r in rows}

    def catalog_cache_fingerprint(self) -> tuple[int, ...]:
        """Lightweight O(1) change fingerprint for catalog cache invalidation."""
        with self._lock:
            b = self._conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM bounty_events"
            ).fetchone()
            m = self._conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM manifests"
            ).fetchone()
            rf = self._conn.execute("SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM refs").fetchone()
            bc = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(incomplete_slots + incomplete_attestations + incomplete_settlements), 0) "
                "FROM bounty_coverage"
            ).fetchone()
        return (
            int(b[0]),
            int(b[1]),
            int(m[0]),
            int(m[1]),
            int(rf[0]),
            int(rf[1]),
            int(bc[0]),
            int(bc[1]),
        )

    def catalog_stats_counts(
        self, *, escrow_only: bool = False, allow_loopback: bool = True
    ) -> dict[str, int]:
        extra_sql, extra_params = self._escrow_offer_sql_filter(
            escrow_only=escrow_only, allow_loopback=allow_loopback
        )
        with self._lock:
            models_n = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM (SELECT DISTINCT pubkey, repo FROM manifests)"
                ).fetchone()[0]
            )
            manifests_n = int(self._conn.execute("SELECT COUNT(*) FROM manifests").fetchone()[0])
            verified_models_n = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM (SELECT DISTINCT pubkey, repo FROM manifests WHERE verified=1)"
                ).fetchone()[0]
            )
            publishers_n = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM ("
                    "SELECT pubkey FROM manifests "
                    "UNION "
                    f"SELECT pubkey FROM bounty_events WHERE kind=33005{extra_sql}"
                    ")",
                    extra_params,
                ).fetchone()[0]
            )
        return {
            "models": models_n,
            "manifests": manifests_n,
            "verified_models": verified_models_n,
            "publishers": publishers_n,
        }

    def catalog_overview_counts(
        self,
        *,
        now: float | None = None,
        stale_after_s: float = 3600.0,
        next_stale_out: list[float] | None = None,
    ) -> dict[str, int]:
        """Compute homepage overview aggregates over selected (rn=1) model revisions (D8)."""
        ts_now = time.time() if now is None else float(now)
        live_cutoff = ts_now - float(stale_after_s)
        sql = (
            "WITH ranked AS ("
            "SELECT m.total_bytes, m.file_count, m.release_kind, m.verified, "
            "ss.last_ok_at AS ss_last_ok_at, "
            "CASE WHEN ss.seeders > 0 AND ss.trackers_ok > 0 "
            "AND ss.last_ok_at IS NOT NULL AND ss.last_ok_at >= ? THEN 1 ELSE 0 END AS is_live, "
            "ROW_NUMBER() OVER (PARTITION BY m.pubkey, m.repo "
            "ORDER BY CASE WHEN json_extract(r.refs_json, '$.main') = m.revision THEN 0 ELSE 1 END, "
            "m.created_at DESC, m.event_id ASC) AS rn "
            "FROM manifests m "
            "LEFT JOIN refs r ON r.pubkey = m.pubkey AND r.repo = m.repo "
            "LEFT JOIN swarm_stats ss ON ss.btih = lower(m.btih)"
            ") SELECT total_bytes, file_count, release_kind, verified, is_live, ss_last_ok_at "
            "FROM ranked WHERE rn = 1"
        )
        with self._lock:
            rows = self._conn.execute(sql, (live_cutoff,)).fetchall()
        live_models = 0
        selected_verified_models = 0
        total_bytes = 0
        total_files = 0
        known_size_models = 0
        earliest_stale: float | None = None
        for r in rows:
            if r["is_live"]:
                live_models += 1
                if next_stale_out is not None and r["ss_last_ok_at"] is not None:
                    stale_at = float(r["ss_last_ok_at"]) + float(stale_after_s)
                    if earliest_stale is None or stale_at < earliest_stale:
                        earliest_stale = stale_at
            if r["verified"] and str(r["release_kind"] or "") != "ext_btv1":
                selected_verified_models += 1
            fc = max(0, int(r["file_count"] or 0))
            total_files += fc
            is_ext_empty = str(r["release_kind"] or "") == "ext_btv1" and fc == 0
            tb = r["total_bytes"]
            if tb is not None and not is_ext_empty:
                total_bytes += max(0, int(tb))
                known_size_models += 1
        if next_stale_out is not None and earliest_stale is not None:
            next_stale_out.append(earliest_stale)
        return {
            "live_models": live_models,
            "selected_verified_models": selected_verified_models,
            "total_bytes": total_bytes,
            "total_files": total_files,
            "known_size_models": known_size_models,
        }

    @staticmethod
    def _origin_sql_case(
        role_col: str,
        pubkey_col: str,
        btih_col: str,
        hf_repo_col: str,
        ext_source_col: str,
        ext_source_url_col: str,
        *,
        trusted_external_pubkeys: frozenset[str] | None,
        official_registry_btihs: frozenset[str] | None,
    ) -> tuple[str, list[Any]]:
        params: list[Any] = []
        trusted_list = sorted(trusted_external_pubkeys or ())
        reg_list = sorted(official_registry_btihs or ())
        if trusted_list:
            t_ph = ",".join("?" for _ in trusted_list)
            is_trusted_sql = f"{pubkey_col} IN ({t_ph})"
        else:
            is_trusted_sql = "0"

        ext_branches: list[str] = []
        if trusted_list and reg_list:
            r_ph = ",".join("?" for _ in reg_list)
            ext_branches.append(
                f"WHEN {is_trusted_sql} AND lower({btih_col}) IN ({r_ph}) THEN 'official_magnet'"
            )
            params.extend(trusted_list)
            params.extend(reg_list)
        if trusted_list:
            ext_branches.append(
                f"WHEN {is_trusted_sql} AND trim({ext_source_url_col}) = "
                f"('https://academictorrents.com/details/' || lower({btih_col})) "
                "THEN 'academic_torrents'"
            )
            params.extend(trusted_list)
            ext_branches.append(
                f"WHEN {is_trusted_sql} AND {ext_source_col} = 'nostr' THEN 'nostr'"
            )
            params.extend(trusted_list)
        ext_case = (
            f"CASE {' '.join(ext_branches)} ELSE 'magnet' END" if ext_branches else "'magnet'"
        )
        expr = (
            "CASE "
            f"WHEN ({role_col}) = 'ext' THEN {ext_case} "
            f"WHEN ({role_col}) = 'of' AND COALESCE({hf_repo_col}, '') != '' THEN 'openface' "
            f"WHEN ({role_col}) = 'pf' AND COALESCE({hf_repo_col}, '') != '' THEN 'pirateface' "
            f"WHEN ({role_col}) = 'own' AND COALESCE({hf_repo_col}, '') != '' THEN 'huggingface' "
            "ELSE 'native' END"
        )
        return expr, params

    def catalog_list_models(
        self,
        *,
        q: str = "",
        role: str = "",
        origin: str = "",
        license_spdx: str = "",
        pubkey: str = "",
        has_bounty: bool | None = None,
        verified: bool | None = None,
        live: bool | None = None,
        max_variant_bytes: int | None = None,
        max_total_bytes: int | None = None,
        max_seeders: int | None = None,
        sort: str = "live_first",
        now: float | None = None,
        stale_after_s: float = 3600.0,
        featured_pubkeys: frozenset[str] | None = None,
        trusted_external_pubkeys: frozenset[str] | None = None,
        official_registry_btihs: frozenset[str] | None = None,
        active_bounty_btmhs: frozenset[str] | None = None,
        active_bounty_repos: frozenset[tuple[str, str]] | None = None,
        limit: int = 24,
        offset: int = 0,
        want_total: bool = True,
        out_meta: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        eff_limit = max(1, min(int(limit), 100))
        eff_offset = max(0, min(int(offset), 10_000))
        ts_now = time.time() if now is None else float(now)
        now_int = int(ts_now)
        live_cutoff = ts_now - float(stale_after_s)
        origin_expr, origin_params = self._origin_sql_case(
            "role",
            "pubkey",
            "btih",
            "hf_repo",
            "ext_source",
            "ext_source_url",
            trusted_external_pubkeys=trusted_external_pubkeys,
            official_registry_btihs=official_registry_btihs,
        )
        # D1: added_at is the earliest retained signed manifest per (pubkey, repo), capped at now.
        # Known limitation: re-signing the same (pubkey, repo, revision) replaces the stored row.
        cte = (
            "WITH ranked AS ("
            "SELECT m.pubkey, m.repo, m.revision, m.event_id, m.created_at, m.btih, m.btmh, "
            "m.hf_repo, m.hf_commit, m.license, m.verified, m.role, m.profile, m.release_kind, "
            "m.total_bytes, m.file_count, m.summary, m.trackers_json, "
            "m.ext_source, m.ext_source_url, m.torrent_sha, m.has_inline_torrent, "
            "m.min_variant_bytes, m.variant_count, "
            "r.refs_json, r.tags_json, "
            "ss.seeders AS ss_seeders, ss.leechers AS ss_leechers, ss.completed AS ss_completed, "
            "ss.checked_at AS ss_checked_at, ss.last_ok_at AS ss_last_ok_at, "
            "ss.trackers_ok AS ss_trackers_ok, ss.trackers_total AS ss_trackers_total, "
            "CASE WHEN ss.seeders > 0 AND ss.trackers_ok > 0 "
            "AND ss.last_ok_at IS NOT NULL AND ss.last_ok_at >= ? THEN 1 ELSE 0 END AS is_live, "
            "COUNT(*) OVER (PARTITION BY m.pubkey, m.repo) AS rev_count, "
            "MAX(m.created_at) OVER (PARTITION BY m.pubkey, m.repo) AS latest_created_at, "
            "MIN(m.created_at) OVER (PARTITION BY m.pubkey, m.repo) AS raw_added_at, "
            "ROW_NUMBER() OVER (PARTITION BY m.pubkey, m.repo "
            "ORDER BY CASE WHEN json_extract(r.refs_json, '$.main') = m.revision THEN 0 ELSE 1 END, "
            "m.created_at DESC, m.event_id ASC) AS rn "
            "FROM manifests m "
            "LEFT JOIN refs r ON r.pubkey = m.pubkey AND r.repo = m.repo "
            "LEFT JOIN swarm_stats ss ON ss.btih = lower(m.btih)"
            "), models AS ("
            f"SELECT *, CASE WHEN raw_added_at > ? THEN ? ELSE raw_added_at END AS added_at, "
            f"{origin_expr} AS origin "
            "FROM ranked WHERE rn = 1)"
        )
        clauses: list[str] = []
        params: list[Any] = [live_cutoff, now_int, now_int, *origin_params]
        if q:
            like = (
                "%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            )
            clauses.append(
                "(lower(repo) LIKE ? ESCAPE '\\' OR lower(COALESCE(hf_repo, '')) LIKE ? ESCAPE '\\' OR lower(license) LIKE ? ESCAPE '\\')"
            )
            params.extend((like, like, like))
        if role:
            clauses.append("role = ?")
            params.append(role)
        if origin:
            clauses.append("origin = ?")
            params.append(origin)
        if license_spdx:
            clauses.append("lower(license) = lower(?)")
            params.append(license_spdx)
        if pubkey:
            clauses.append("pubkey = ?")
            params.append(pubkey)
        if verified is not None:
            clauses.append("verified = ?")
            params.append(1 if verified else 0)
        if live is not None:
            clauses.append("is_live = ?")
            params.append(1 if live else 0)
        if max_variant_bytes is not None:
            clauses.append(
                "min_variant_bytes IS NOT NULL AND min_variant_bytes > 0 AND min_variant_bytes <= ?"
            )
            params.append(int(max_variant_bytes))
        if max_total_bytes is not None:
            clauses.append("total_bytes IS NOT NULL AND total_bytes > 0 AND total_bytes <= ?")
            params.append(int(max_total_bytes))
        if max_seeders is not None or sort == "needs_seeders":
            clauses.append(
                "ss_seeders IS NOT NULL AND ss_trackers_ok > 0 "
                "AND ss_last_ok_at IS NOT NULL AND ss_last_ok_at >= ?"
            )
            params.append(live_cutoff)
        if max_seeders is not None:
            clauses.append("ss_seeders <= ?")
            params.append(int(max_seeders))
        if featured_pubkeys is not None:
            if not featured_pubkeys:
                return [], 0
            f_sorted = sorted(featured_pubkeys)
            ph = ",".join("?" for _ in f_sorted)
            clauses.append(f"pubkey IN ({ph})")
            params.extend(f_sorted)
        if has_bounty is not None:
            if active_bounty_repos is not None:
                repos_list = sorted(active_bounty_repos)
                if not repos_list:
                    if has_bounty:
                        return [], 0
                else:
                    ph = ",".join("(?,?)" for _ in repos_list)
                    subq = f"(models.pubkey, models.repo) IN (VALUES {ph})"
                    clauses.append(subq if has_bounty else f"NOT ({subq})")
                    for pk_r, rp_r in repos_list:
                        params.extend((pk_r, rp_r))
            else:
                btmhs = sorted(b for b in (active_bounty_btmhs or ()) if len(b) == 64)
                if not btmhs:
                    if has_bounty:
                        return [], 0
                else:
                    ph = ",".join("?" for _ in btmhs)
                    subq = (
                        "EXISTS (SELECT 1 FROM manifests m2 "
                        "WHERE m2.pubkey = models.pubkey AND m2.repo = models.repo "
                        f"AND length(m2.btmh) = 64 AND m2.btmh IN ({ph}))"
                    )
                    clauses.append(subq if has_bounty else f"NOT {subq}")
                    params.extend(btmhs)

        order_map = {
            "added": "added_at DESC, latest_created_at DESC, pubkey ASC, repo ASC",
            "live_first": (
                "is_live DESC, "
                "CASE WHEN is_live = 1 THEN COALESCE(ss_seeders, 0) ELSE -1 END DESC, "
                "latest_created_at DESC, pubkey ASC, repo ASC"
            ),
            "newest": "latest_created_at DESC, pubkey ASC, repo ASC",
            "seeders": (
                "CASE WHEN ss_seeders IS NULL THEN 1 ELSE 0 END ASC, "
                "COALESCE(ss_seeders, -1) DESC, latest_created_at DESC, pubkey ASC, repo ASC"
            ),
            "size_asc": (
                "CASE WHEN total_bytes IS NULL THEN 1 ELSE 0 END ASC, "
                "total_bytes ASC, latest_created_at DESC, pubkey ASC, repo ASC"
            ),
            "size_desc": (
                "CASE WHEN total_bytes IS NULL THEN 1 ELSE 0 END ASC, "
                "total_bytes DESC, latest_created_at DESC, pubkey ASC, repo ASC"
            ),
            "needs_seeders": (
                "ss_seeders ASC, COALESCE(ss_leechers, 0) DESC, "
                "CASE WHEN total_bytes IS NULL THEN 1 ELSE 0 END ASC, "
                "total_bytes ASC, pubkey ASC, repo ASC"
            ),
        }
        order_sql = order_map.get(sort, order_map["live_first"])
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            if want_total:
                if out_meta is not None:
                    cnt_row = self._conn.execute(
                        f"{cte} SELECT COUNT(*), MIN(ss_last_ok_at) FROM models{where}",
                        tuple(params),
                    ).fetchone()
                    total = int(cnt_row[0])
                    out_meta["min_last_ok_at"] = (
                        float(cnt_row[1]) if cnt_row[1] is not None else None
                    )
                else:
                    total = int(
                        self._conn.execute(
                            f"{cte} SELECT COUNT(*) FROM models{where}", tuple(params)
                        ).fetchone()[0]
                    )
            else:
                total = 0
            rows = self._conn.execute(
                f"{cte} SELECT pubkey, repo, revision, event_id, created_at, latest_created_at, added_at, raw_added_at, "
                f"btih, btmh, hf_repo, hf_commit, license, verified, role, profile, release_kind, "
                f"rev_count, total_bytes, file_count, summary, trackers_json, "
                f"ext_source, ext_source_url, torrent_sha, has_inline_torrent, "
                f"min_variant_bytes, variant_count, "
                f"refs_json, tags_json, "
                f"ss_seeders, ss_leechers, ss_completed, ss_checked_at, ss_last_ok_at, "
                f"ss_trackers_ok, ss_trackers_total "
                f"FROM models{where} "
                f"ORDER BY {order_sql} "
                f"LIMIT ? OFFSET ?",
                (*params, eff_limit, eff_offset),
            ).fetchall()
        return [dict(r) for r in rows], total

    def catalog_model_facets(
        self,
        *,
        trusted_external_pubkeys: frozenset[str] | None = None,
        official_registry_btihs: frozenset[str] | None = None,
    ) -> dict[str, list[str]]:
        origin_expr, origin_params = self._origin_sql_case(
            "role",
            "pubkey",
            "btih",
            "hf_repo",
            "ext_source",
            "ext_source_url",
            trusted_external_pubkeys=trusted_external_pubkeys,
            official_registry_btihs=official_registry_btihs,
        )
        with self._lock:
            lics = [
                str(r[0])
                for r in self._conn.execute(
                    "SELECT DISTINCT license FROM manifests ORDER BY lower(license) ASC LIMIT 200"
                ).fetchall()
            ]
            roles = [
                str(r[0])
                for r in self._conn.execute(
                    "SELECT DISTINCT role FROM manifests ORDER BY role ASC LIMIT 16"
                ).fetchall()
            ]
            origins = [
                str(r[0])
                for r in self._conn.execute(
                    f"SELECT DISTINCT {origin_expr} AS origin "
                    f"FROM manifests ORDER BY origin ASC LIMIT 16",
                    tuple(origin_params),
                ).fetchall()
            ]
        return {"licenses": lics, "roles": roles, "origins": origins}

    def catalog_get_repo_manifests(
        self, pubkey: str, repo: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        eff_limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._conn.execute(
                "SELECT pubkey, repo, revision, event_id, created_at, btih, btmh, "
                "hf_repo, hf_commit, license, verified, role, release_kind, file_count, total_bytes "
                "FROM manifests WHERE pubkey=? AND repo=? "
                "ORDER BY created_at DESC, event_id ASC LIMIT ?",
                (pubkey, repo, eff_limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def catalog_get_repo_added_at(self, pubkey: str, repo: str) -> int | None:
        """Return earliest retained manifest created_at across all revisions of (pubkey, repo)."""
        r = self._one(
            "SELECT MIN(created_at) AS added_at FROM manifests WHERE pubkey=? AND repo=?",
            (pubkey, repo),
        )
        if r is None or r["added_at"] is None:
            return None
        return int(r["added_at"])

    def catalog_get_manifest_json(self, pubkey: str, repo: str, revision: str) -> str | None:
        r = self._one(
            "SELECT manifest_json FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
            (pubkey, repo, revision),
        )
        return str(r["manifest_json"]) if r is not None else None

    def catalog_get_repo_manifest_row(
        self, pubkey: str, repo: str, revision: str
    ) -> dict[str, Any] | None:
        r = self._one(
            "SELECT pubkey, repo, revision, event_id, created_at, btih, btmh, "
            "hf_repo, hf_commit, license, verified, role, release_kind, file_count, total_bytes, "
            "manifest_json "
            "FROM manifests WHERE pubkey=? AND repo=? AND revision=?",
            (pubkey, repo, revision),
        )
        return dict(r) if r is not None else None

    def catalog_find_manifests_for_bounty(
        self,
        *,
        btmh: str,
        revision: str = "",
        manifest_digest: str = "",
        event_id: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(btmh, str) or len(btmh) != 64:
            return []
        eff_limit = max(1, min(int(limit), 200))
        clauses, params = ["length(btmh) = 64", "btmh=?"], [btmh]
        if manifest_digest:
            clauses.append("manifest_digest=?")
            params.append(manifest_digest)
        if revision:
            clauses.append("revision=?")
            params.append(revision)
        if event_id:
            clauses.append("event_id=?")
            params.append(event_id)
        where = " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                "SELECT pubkey, repo, revision, event_id, verified, created_at, "
                "hf_repo, license, total_bytes, file_count, manifest_digest "
                f"FROM manifests WHERE {where} "
                "ORDER BY verified DESC, created_at DESC, pubkey ASC, repo ASC "
                "LIMIT ?",
                (*params, eff_limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def catalog_find_models_by_btmh(self, btmh: str, *, limit: int = 20) -> list[dict[str, Any]]:
        if not isinstance(btmh, str) or len(btmh) != 64:
            return []
        eff_limit = max(1, min(int(limit), 100))
        with self._lock:
            rows = self._conn.execute(
                "SELECT pubkey, repo, revision, verified, created_at "
                "FROM manifests WHERE length(btmh) = 64 AND btmh=? "
                "ORDER BY verified DESC, created_at DESC, pubkey ASC, repo ASC LIMIT ?",
                (btmh, eff_limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def catalog_list_repo_btmhs(self, pubkey: str, repo: str) -> set[str]:
        return self._col(
            "SELECT DISTINCT btmh FROM manifests WHERE pubkey=? AND repo=? AND length(btmh) = 64",
            (pubkey, repo),
        )

    def catalog_list_bounty_offers(
        self, *, pubkey: str = "", limit: int = 2000, offset: int = 0
    ) -> list[Event]:
        eff_limit = max(1, min(int(limit), 2000))
        eff_offset = max(0, min(int(offset), 10_000))
        clauses, params = ["kind=33005"], []
        if pubkey:
            clauses.append("pubkey=?")
            params.append(pubkey)
        where = " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT event_json FROM bounty_events WHERE {where} "
                f"ORDER BY created_at DESC, event_id ASC LIMIT ? OFFSET ?",
                (*params, eff_limit, eff_offset),
            ).fetchall()
        return [Event.from_dict(json.loads(r["event_json"])) for r in rows]

    def catalog_get_bounty_offer(self, bounty_id: str) -> Event | None:
        r = self._one(
            "SELECT event_json FROM bounty_events WHERE kind=33005 AND bounty_id=? "
            "ORDER BY created_at DESC, event_id ASC LIMIT 1",
            (bounty_id,),
        )
        return Event.from_dict(json.loads(r["event_json"])) if r is not None else None

    def catalog_iter_bounty_offers_paged(
        self,
        *,
        pubkey: str = "",
        batch_rows: int = 64,
        batch_bytes: int = 2 * 1024 * 1024,
        max_total: int = 2000,
    ) -> Iterator[list[Event]]:
        """Yield Kind 33005 offers in bounded batches (<= batch_rows and <= batch_bytes)."""
        eff_rows = max(1, min(int(batch_rows), 64))
        eff_bytes = max(65_536, int(batch_bytes))
        clauses, params = ["kind=33005"], []
        if pubkey:
            clauses.append("pubkey=?")
            params.append(pubkey)
        where = " AND ".join(clauses)
        offset = 0
        yielded = 0
        while yielded < max_total:
            take = min(eff_rows, max_total - yielded)
            with self._lock:
                rows = self._conn.execute(
                    f"SELECT event_json FROM bounty_events WHERE {where} "
                    f"ORDER BY created_at DESC, event_id ASC LIMIT ? OFFSET ?",
                    (*params, take, offset),
                ).fetchall()
            if not rows:
                break
            offset += len(rows)
            batch: list[Event] = []
            acc_bytes = 0
            for r in rows:
                raw = str(r["event_json"])
                raw_len = len(raw.encode("utf-8"))
                if batch and acc_bytes + raw_len > eff_bytes:
                    yield batch
                    batch = []
                    acc_bytes = 0
                batch.append(Event.from_dict(json.loads(raw)))
                acc_bytes += raw_len
                yielded += 1
            if batch:
                yield batch
            if len(rows) < take:
                break

    def catalog_list_bounty_children_page(
        self,
        bounty_id: str,
        *,
        sponsor_pubkey: str,
        kind: int,
        limit: int = 64,
        offset: int = 0,
    ) -> list[Event]:
        eff_limit = max(1, min(int(limit), 256))
        eff_offset = max(0, int(offset))
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_json FROM bounty_events "
                "WHERE bounty_id=? AND pubkey=? AND kind=? "
                "ORDER BY created_at DESC, event_id ASC LIMIT ? OFFSET ?",
                (bounty_id, sponsor_pubkey, int(kind), eff_limit, eff_offset),
            ).fetchall()
        return [Event.from_dict(json.loads(r["event_json"])) for r in rows]

    def catalog_iter_bounty_children_paged(
        self,
        bounty_id: str,
        *,
        sponsor_pubkey: str,
        kind: int,
        max_rows: int,
        batch_rows: int = 64,
        batch_bytes: int = 2 * 1024 * 1024,
    ) -> Iterator[tuple[list[Event], bool]]:
        """Yield (batch, truncated_at_max) for a single bounty child kind without full-table decode."""
        eff_rows = max(1, min(int(batch_rows), 64))
        eff_bytes = max(65_536, int(batch_bytes))
        seen = 0
        offset = 0
        while seen < max_rows:
            # Fetch 1 extra row on the last page to detect overflow beyond max_rows.
            rem = max_rows - seen
            take = min(eff_rows, rem)
            probe = take + (1 if rem <= eff_rows else 0)
            with self._lock:
                rows = self._conn.execute(
                    "SELECT event_json FROM bounty_events "
                    "WHERE bounty_id=? AND pubkey=? AND kind=? "
                    "ORDER BY created_at DESC, event_id ASC LIMIT ? OFFSET ?",
                    (bounty_id, sponsor_pubkey, int(kind), probe, offset),
                ).fetchall()
            if not rows:
                break
            has_more = len(rows) > take
            use_rows = rows[:take]
            offset += len(use_rows)
            batch: list[Event] = []
            acc_bytes = 0
            for idx, r in enumerate(use_rows):
                raw = str(r["event_json"])
                raw_len = len(raw.encode("utf-8"))
                if batch and acc_bytes + raw_len > eff_bytes:
                    yield batch, False
                    batch = []
                    acc_bytes = 0
                batch.append(Event.from_dict(json.loads(raw)))
                acc_bytes += raw_len
                seen += 1
                if idx == len(use_rows) - 1:
                    yield batch, has_more
                    batch = []
            if has_more or len(use_rows) < take:
                break

    def catalog_list_bounty_children(
        self,
        bounty_id: str,
        *,
        sponsor_pubkey: str,
        kinds: tuple[int, ...] = (33007, 33010, 33011),
        limit: int = 5000,
    ) -> list[Event]:
        if not kinds:
            return []
        eff_limit = max(1, min(int(limit), 50_000))
        ph = ",".join("?" for _ in kinds)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT event_json FROM bounty_events "
                f"WHERE bounty_id=? AND pubkey=? AND kind IN ({ph}) "
                f"ORDER BY created_at DESC, event_id ASC LIMIT ?",
                (bounty_id, sponsor_pubkey, *(int(k) for k in kinds), eff_limit),
            ).fetchall()
        return [Event.from_dict(json.loads(r["event_json"])) for r in rows]

    def catalog_distinct_sponsors(self, *, limit: int = 2000) -> list[str]:
        eff_limit = max(1, min(int(limit), 5000))
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT pubkey FROM bounty_events WHERE kind=33005 ORDER BY pubkey ASC LIMIT ?",
                (eff_limit,),
            ).fetchall()
        return [str(r[0]) for r in rows]

    def catalog_has_publisher(
        self, pubkey: str, *, escrow_only: bool = False, allow_loopback: bool = True
    ) -> bool:
        if self._one("SELECT 1 FROM manifests WHERE pubkey=? LIMIT 1", (pubkey,)) is not None:
            return True
        extra_sql, extra_params = self._escrow_offer_sql_filter(
            escrow_only=escrow_only, allow_loopback=allow_loopback
        )
        return (
            self._one(
                f"SELECT 1 FROM bounty_events WHERE kind=33005 AND pubkey=?{extra_sql} LIMIT 1",
                (pubkey, *extra_params),
            )
            is not None
        )

    # --- Tracker scraper swarm_stats helpers (M9 D7) ---

    def list_swarms_for_scrape(
        self, *, max_trackers_per_swarm: int = MAX_SCRAPE_TRACKERS_PER_SWARM
    ) -> list[dict[str, Any]]:
        """Return unique swarms keyed by btih with optional 64-hex btmh and bounded merged trackers."""
        swarms: dict[str, dict[str, Any]] = {}
        seen_tr: dict[str, set[str]] = {}
        cap = max(1, int(max_trackers_per_swarm))
        with self._lock:
            cur = self._conn.execute(
                "SELECT btih, btmh, trackers_json FROM manifests "
                "ORDER BY btih ASC, verified DESC, created_at ASC"
            )
            while True:
                batch = cur.fetchmany(256)
                if not batch:
                    break
                for r in batch:
                    btih = str(r["btih"] or "").strip().lower()
                    if len(btih) != 40:
                        continue
                    btmh = str(r["btmh"] or "").strip().lower()
                    if len(btmh) != 64:
                        btmh = ""
                    entry = swarms.setdefault(btih, {"btih": btih, "btmh": btmh, "trackers": []})
                    if btmh and not entry["btmh"]:
                        entry["btmh"] = btmh
                    tr_list = entry["trackers"]
                    if len(tr_list) >= cap:
                        continue
                    tr_seen = seen_tr.setdefault(btih, set())
                    try:
                        raw_tr = json.loads(r["trackers_json"] or "[]")
                    except (ValueError, TypeError):
                        raw_tr = None
                    if isinstance(raw_tr, list):
                        for u in raw_tr:
                            if not isinstance(u, str):
                                continue
                            s = u.strip()
                            if not s or len(s) > 256 or s in tr_seen:
                                continue
                            tr_seen.add(s)
                            tr_list.append(s)
                            if len(tr_list) >= cap:
                                break
        return list(swarms.values())

    def upsert_swarm_stats(
        self,
        *,
        btih: str,
        btmh: str = "",
        seeders: int | None,
        leechers: int | None,
        completed: int | None,
        checked_at: float,
        trackers_ok: int,
        trackers_total: int,
        scrape_status: str,
        last_error: str = "",
    ) -> None:
        """Persist tracker scrape counts; preserves last-known values when trackers_ok == 0."""
        norm_btih = btih.strip().lower()
        norm_btmh = btmh.strip().lower() if len(btmh.strip()) == 64 else ""
        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    "SELECT seeders, leechers, completed, last_ok_at FROM swarm_stats WHERE btih=?",
                    (norm_btih,),
                ).fetchone()
                if trackers_ok > 0:
                    eff_seeders = int(seeders) if seeders is not None else 0
                    eff_leechers = int(leechers) if leechers is not None else 0
                    eff_completed = int(completed) if completed is not None else 0
                    eff_last_ok: float | None = float(checked_at)
                elif cur is not None and cur["last_ok_at"] is not None:
                    eff_seeders = cur["seeders"]
                    eff_leechers = cur["leechers"]
                    eff_completed = cur["completed"]
                    eff_last_ok = float(cur["last_ok_at"])
                else:
                    eff_seeders = None
                    eff_leechers = None
                    eff_completed = None
                    eff_last_ok = None
                self._conn.execute(
                    "INSERT OR REPLACE INTO swarm_stats"
                    "(btih, btmh, seeders, leechers, completed, checked_at, last_ok_at, "
                    "trackers_ok, trackers_total, scrape_status, last_error) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        norm_btih,
                        norm_btmh,
                        eff_seeders,
                        eff_leechers,
                        eff_completed,
                        float(checked_at),
                        eff_last_ok,
                        int(trackers_ok),
                        int(trackers_total),
                        str(scrape_status),
                        str(last_error)[:256],
                    ),
                )
            self._swarm_rev += 1

    def get_swarm_stats(self, btih: str) -> dict[str, Any] | None:
        r = self._one("SELECT * FROM swarm_stats WHERE btih=?", (btih.strip().lower(),))
        return dict(r) if r is not None else None

    def get_swarm_stats_map(self, btihs: Iterable[str]) -> dict[str, dict[str, Any]]:
        keys = sorted(
            {b.strip().lower() for b in btihs if isinstance(b, str) and len(b.strip()) == 40}
        )
        if not keys:
            return {}
        ph = ",".join("?" for _ in keys)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM swarm_stats WHERE btih IN ({ph})", tuple(keys)
            ).fetchall()
        return {str(r["btih"]): dict(r) for r in rows}

    def count_live_swarms(self, *, now: float, stale_after_s: float = 3600.0) -> int:
        cutoff = float(now) - float(stale_after_s)
        r = self._one(
            "SELECT COUNT(*) AS n FROM swarm_stats "
            "WHERE seeders > 0 AND trackers_ok > 0 AND last_ok_at IS NOT NULL AND last_ok_at >= ?",
            (cutoff,),
        )
        return int(r["n"]) if r is not None else 0

    # --- Download metrics persistence & model metric key queries (MR-2) ---

    def dl_load_tracker_state(self) -> dict[tuple[str, str, str], tuple[int, int]]:
        """Load persisted durable tracker download state keyed by (tracker_id, btih, kind)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT tracker_id, btih, kind, banked, last_seen FROM dl_tracker_state"
            ).fetchall()
        return {
            (str(r["tracker_id"]), str(r["btih"]), str(r["kind"])): (
                int(r["banked"]),
                int(r["last_seen"]),
            )
            for r in rows
        }

    def dl_upsert_tracker_state(
        self, rows: Iterable[tuple[str, str, str, int, int, float]]
    ) -> None:
        """Persist updated (tracker_id, btih, kind, banked, last_seen, updated_at) rows."""
        batch = [
            (str(tid), str(btih), str(kind), int(banked), int(last_seen), float(updated_at))
            for tid, btih, kind, banked, last_seen, updated_at in rows
        ]
        if not batch:
            return
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT INTO dl_tracker_state"
                "(tracker_id, btih, kind, banked, last_seen, updated_at) "
                "VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(tracker_id, btih, kind) DO UPDATE SET "
                "banked = excluded.banked, "
                "last_seen = excluded.last_seen, "
                "updated_at = excluded.updated_at",
                batch,
            )

    def dl_load_torrent_gets(self) -> dict[str, int]:
        """Load this replica's persisted .torrent GET totals keyed by sha256."""
        with self._lock:
            rows = self._conn.execute("SELECT sha256, n FROM dl_torrent_gets").fetchall()
        return {str(r["sha256"]): int(r["n"]) for r in rows}

    def dl_flush_torrent_gets(self, rows: Iterable[tuple[str, int, float]]) -> None:
        """Idempotently flush this replica's absolute .torrent GET totals via MAX upsert."""
        batch = [(str(sha), int(n), float(updated_at)) for sha, n, updated_at in rows]
        if not batch:
            return
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT INTO dl_torrent_gets(sha256, n, updated_at) VALUES(?,?,?) "
                "ON CONFLICT(sha256) DO UPDATE SET "
                "n = MAX(n, excluded.n), "
                "updated_at = CASE WHEN excluded.n > n THEN excluded.updated_at ELSE updated_at END",
                batch,
            )

    def catalog_get_repo_metric_keys(
        self, pubkey: str, repo: str
    ) -> tuple[frozenset[str], frozenset[str]]:
        """Return uncapped distinct (btihs_40hex, torrent_shas_64hex) across all retained revisions."""
        btihs: set[str] = set()
        shas: set[str] = set()
        with self._lock:
            rows = self._conn.execute(
                "SELECT lower(btih), lower(torrent_sha) FROM manifests WHERE pubkey=? AND repo=?",
                (pubkey, repo),
            ).fetchall()
        for r in rows:
            raw_btih = r[0]
            if isinstance(raw_btih, str) and _STORE_HEX40_RE.match(raw_btih):
                btihs.add(raw_btih)
            raw_sha = r[1]
            if isinstance(raw_sha, str) and _STORE_HEX64_RE.match(raw_sha):
                shas.add(raw_sha)
        return frozenset(btihs), frozenset(shas)

    def catalog_distinct_publishers(self) -> list[str]:
        """Return sorted distinct publisher pubkeys from manifests and Kind 33005 bounty sponsors."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT pubkey FROM manifests "
                "UNION "
                "SELECT pubkey FROM bounty_events WHERE kind=33005 "
                "ORDER BY pubkey ASC"
            ).fetchall()
        return [str(r[0]) for r in rows]

    def apply_publisher_profile(
        self, pubkey: str, event_id: str, created_at: int, claim: str, now: float
    ) -> bool:
        """Persist a publisher's newest kind-0 domain claim monotonically (stores empty claims too)."""
        pk = pubkey.strip().lower()
        eid = event_id.strip().lower()
        ts = int(created_at)
        cl = (claim or "").strip().lower()
        ts_now = float(now)
        with self._lock, self._conn:
            cur = self._conn.execute(
                "SELECT profile_event_id, profile_created_at, claim "
                "FROM publisher_domains WHERE pubkey=?",
                (pk,),
            ).fetchone()
            if cur is not None:
                cur_ts = int(cur["profile_created_at"])
                cur_eid = str(cur["profile_event_id"])
                if ts < cur_ts or (ts == cur_ts and eid >= cur_eid):
                    return False
                if cl != str(cur["claim"]):
                    self._conn.execute(
                        "UPDATE publisher_domains "
                        "SET profile_event_id=?, profile_created_at=?, claim=?, "
                        "claim_since=?, last_ok_at=0, next_check_at=? "
                        "WHERE pubkey=?",
                        (eid, ts, cl, ts_now, ts_now, pk),
                    )
                else:
                    self._conn.execute(
                        "UPDATE publisher_domains "
                        "SET profile_event_id=?, profile_created_at=? "
                        "WHERE pubkey=?",
                        (eid, ts, pk),
                    )
                return True
            self._conn.execute(
                "INSERT INTO publisher_domains"
                "(pubkey, profile_event_id, profile_created_at, claim, claim_since, last_ok_at, next_check_at) "
                "VALUES(?,?,?,?,?,0,?)",
                (pk, eid, ts, cl, ts_now, ts_now),
            )
            return True

    def due_publisher_domains(self, now: float, limit: int = 20) -> list[str]:
        """Return distinct non-empty claimed domains whose check is due, oldest first."""
        eff_lim = max(1, int(limit))
        with self._lock:
            rows = self._conn.execute(
                "SELECT claim, MIN(next_check_at) AS due_at "
                "FROM publisher_domains "
                "WHERE claim != '' AND next_check_at <= ? "
                "GROUP BY claim "
                "ORDER BY due_at ASC, claim ASC "
                "LIMIT ?",
                (float(now), eff_lim),
            ).fetchall()
        return [str(r["claim"]) for r in rows]

    def record_domain_result(self, domain: str, kind: str, pubkey: str | None, now: float) -> int:
        """Apply a NIP-05 fetch result to every row currently claiming *domain*."""
        dom = domain.strip().lower()
        found_pk = pubkey.strip().lower() if isinstance(pubkey, str) and pubkey else None
        ts_now = float(now)
        recheck_s = float(DOMAIN_RECHECK_S)
        retry_s = float(DOMAIN_RETRY_S)
        retry_fast_for_s = float(DOMAIN_RETRY_FAST_FOR_S)
        updated = 0
        with self._lock, self._conn:
            rows = self._conn.execute(
                "SELECT pubkey, claim_since, last_ok_at FROM publisher_domains WHERE claim=?",
                (dom,),
            ).fetchall()
            for row in rows:
                row_pk = str(row["pubkey"])
                claim_since = float(row["claim_since"])
                last_ok_at = float(row["last_ok_at"])
                if kind == "found" and found_pk == row_pk:
                    new_claim_since = claim_since
                    new_last_ok_at = ts_now
                    new_next_check = ts_now + recheck_s
                elif kind == "transient":
                    new_claim_since = claim_since
                    new_last_ok_at = last_ok_at
                    fast = last_ok_at > 0.0 or (ts_now - claim_since) < retry_fast_for_s
                    new_next_check = ts_now + (retry_s if fast else recheck_s)
                else:
                    # "absent" or "found" with a different key: remove badge immediately.
                    had_verified = last_ok_at > 0.0
                    new_last_ok_at = 0.0
                    new_claim_since = ts_now if had_verified else claim_since
                    fast = had_verified or (ts_now - new_claim_since) < retry_fast_for_s
                    new_next_check = ts_now + (retry_s if fast else recheck_s)
                self._conn.execute(
                    "UPDATE publisher_domains "
                    "SET claim_since=?, last_ok_at=?, next_check_at=? "
                    "WHERE pubkey=? AND claim=?",
                    (new_claim_since, new_last_ok_at, new_next_check, row_pk, dom),
                )
                updated += 1
        return updated

    def verified_publisher_domains(self, now: float) -> dict[str, str]:
        """Return `{pubkey: domain}` for claims with `last_ok_at > 0` within the 24h grace window."""
        ts_now = float(now)
        with self._lock:
            rows = self._conn.execute(
                "SELECT pubkey, claim FROM publisher_domains "
                "WHERE claim != '' AND last_ok_at > 0 AND last_ok_at + ? > ?",
                (float(DOMAIN_GRACE_S), ts_now),
            ).fetchall()
        return {str(r["pubkey"]): str(r["claim"]) for r in rows}

    def prune_publisher_domains(self, keep: Iterable[str]) -> int:
        """Delete `publisher_domains` rows for keys not in *keep*."""
        keep_set = {p.strip().lower() for p in keep if isinstance(p, str) and p.strip()}
        removed = 0
        with self._lock, self._conn:
            if not keep_set:
                cur = self._conn.execute("DELETE FROM publisher_domains")
                return int(cur.rowcount or 0)
            existing = [
                str(r[0])
                for r in self._conn.execute("SELECT pubkey FROM publisher_domains").fetchall()
            ]
            drop = [pk for pk in existing if pk not in keep_set]
            for i in range(0, len(drop), 500):
                chunk = drop[i : i + 500]
                ph = ",".join("?" for _ in chunk)
                cur = self._conn.execute(
                    f"DELETE FROM publisher_domains WHERE pubkey IN ({ph})", chunk
                )
                removed += int(cur.rowcount or 0)
        return removed


@contextlib.contextmanager
def open_store(
    db_path: Path | str, *, daemon: Any = None, store: Store | None = None
) -> Iterator[Store]:
    """Yield daemon.store, an explicit store, or a temporary Store(db_path) closed on exit."""
    if daemon is not None:
        yield daemon.store
    elif store is not None:
        yield store
    else:
        with Store(db_path) as s:
            yield s
