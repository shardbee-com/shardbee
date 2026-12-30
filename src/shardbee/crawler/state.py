"""Libtorrent-free SQLite state, keypair storage, relay ACK tracking, review queue, and heartbeat (M9 D5)."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import secrets
import socket
import sqlite3
import threading
import time
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from shardbee.constants import CURATOR_MAX_FUTURE_SKEW_S
from shardbee.crawler.policy import CrawledCandidate, candidate_sha256
from shardbee.curator import (
    CURATOR_EVENTS_TABLE_SQL,
    JCS_MAX_INT,
    load_curator_events as _load_curator_events,
    upsert_curator_event as _upsert_curator_event,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair, encode_nsec

_SCHEMA_SQL = (
    """
CREATE TABLE IF NOT EXISTS crawler_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS published_models (
    btih TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    manifest_event_id TEXT NOT NULL,
    manifest_event_json TEXT NOT NULL,
    refs_event_id TEXT NOT NULL,
    refs_event_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_published_models_source ON published_models(source);

CREATE TABLE IF NOT EXISTS relay_acks (
    event_id TEXT NOT NULL,
    relay_url TEXT NOT NULL,
    acked INTEGER NOT NULL,
    message TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (event_id, relay_url)
);

CREATE TABLE IF NOT EXISTS review_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    btih TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    repo TEXT NOT NULL,
    reason TEXT NOT NULL,
    candidate_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_review_queue_status ON review_queue(status, id);

CREATE TABLE IF NOT EXISTS nostr_author_quota (
    author_pubkey TEXT NOT NULL,
    day_bucket TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (author_pubkey, day_bucket)
);

CREATE TABLE IF NOT EXISTS inspected_btihs (
    btih TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    outcome TEXT NOT NULL,
    checked_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inspected_btihs_source ON inspected_btihs(source, outcome);

CREATE TABLE IF NOT EXISTS curator_decisions (
    btih TEXT NOT NULL,
    candidate_sha256 TEXT NOT NULL,
    curator TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    repo TEXT NOT NULL DEFAULT '',
    license TEXT NOT NULL DEFAULT '',
    license_hint TEXT NOT NULL DEFAULT '',
    incompatible_license INTEGER NOT NULL DEFAULT 0,
    manifest_event_id TEXT NOT NULL DEFAULT '',
    refs_event_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (btih, candidate_sha256)
);
CREATE INDEX IF NOT EXISTS idx_curator_decisions_upd ON curator_decisions(updated_at DESC, decided_at DESC);

CREATE TABLE IF NOT EXISTS hf_jobs (
    job_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL DEFAULT '',
    curator TEXT NOT NULL DEFAULT '',
    repo TEXT NOT NULL,
    revision TEXT NOT NULL,
    commit_sha TEXT NOT NULL DEFAULT '',
    is_ondemand INTEGER NOT NULL DEFAULT 0,
    include_paths_json TEXT NOT NULL DEFAULT '',
    max_size_bytes INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,
    bytes_done INTEGER NOT NULL DEFAULT 0,
    bytes_total INTEGER NOT NULL DEFAULT 0,
    btih TEXT NOT NULL DEFAULT '',
    btmh TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    requested_at INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hf_jobs_state ON hf_jobs(state, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_hf_jobs_req ON hf_jobs(curator, request_id);

CREATE TABLE IF NOT EXISTS hf_releases (
    repo TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    weights_set_sha256 TEXT NOT NULL,
    btih TEXT NOT NULL,
    btmh TEXT NOT NULL,
    torrent_sha256 TEXT NOT NULL,
    total_bytes INTEGER NOT NULL,
    manifest_event_id TEXT NOT NULL,
    manifest_event_json TEXT NOT NULL,
    refs_event_id TEXT NOT NULL DEFAULT '',
    refs_event_json TEXT NOT NULL DEFAULT '',
    is_historical_pin INTEGER NOT NULL DEFAULT 0,
    published_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (repo, commit_sha)
);
CREATE INDEX IF NOT EXISTS idx_hf_releases_weights ON hf_releases(weights_set_sha256, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_hf_releases_repo ON hf_releases(repo, published_at DESC);

CREATE TABLE IF NOT EXISTS hf_daily_budget (
    day TEXT PRIMARY KEY,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);
"""
    + CURATOR_EVENTS_TABLE_SQL
)


class CrawlerLockError(RuntimeError):
    """Raised when the exclusive crawler state lock is held by another process."""


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write: os.write returned 0 bytes")
        written += n


def atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    """Atomically write bytes via O_EXCL random temp file, write-all loop, fsync, and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp: Path | None = None
    fd: int | None = None
    for _ in range(16):
        cand = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
        try:
            fd = os.open(str(cand), flags, mode)
            tmp = cand
            break
        except FileExistsError:
            continue
    if fd is None or tmp is None:
        raise OSError(f"failed to allocate unique temp file for {path}")
    try:
        try:
            os.fchmod(fd, mode)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def _atomic_write_text(path: Path, content: str, *, mode: int) -> None:
    atomic_write_bytes(path, content.encode("utf-8"), mode=mode)


def crawler_key_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "crawler.nsec"


def crawler_db_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "crawler.sqlite3"


def crawler_heartbeat_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "heartbeat"


def crawler_lock_path(state_dir: Path | str) -> Path:
    return Path(state_dir) / "crawler.lock"


def crawler_task_identity() -> str:
    """Return stable per-task identity (Swarm hostname or explicit SHARDBEE_TASK_ID)."""
    raw = os.environ.get("SHARDBEE_TASK_ID", "").strip()
    return raw if raw else socket.gethostname()


class CrawlerLock:
    """Process-lifetime POSIX fcntl.lockf(LOCK_EX | LOCK_NB) fence on <state_dir>/crawler.lock.

    Never unlinks the lock file, never opens a second fd to it in the owning process,
    and never steals based on timestamps.
    """

    def __init__(self, state_dir: Path | str, *, create_dir: bool = True) -> None:
        self.state_dir = Path(state_dir)
        self.lock_path = crawler_lock_path(self.state_dir)
        self._create_dir = bool(create_dir)
        self._fd: int | None = None
        self._acquired = False

    def _open_fd(self) -> int:
        if self._fd is not None:
            return self._fd
        if self._create_dir:
            self.state_dir.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.lock_path), flags, 0o600)
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        self._fd = fd
        return fd

    def try_acquire(self) -> bool:
        if self._acquired:
            return True
        fd = self._open_fd()
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return False
            raise
        self._acquired = True
        return True

    def acquire_or_wait(
        self,
        *,
        poll_interval_s: float = 5.0,
        stop_event: threading.Event | None = None,
        on_contended: Any = None,
    ) -> bool:
        """Poll for exclusive lock acquisition until acquired or stop_event fires."""
        interval = max(0.05, float(poll_interval_s))
        logged = False
        while True:
            if self.try_acquire():
                return True
            if not logged and on_contended is not None:
                on_contended(self.lock_path)
                logged = True
            if stop_event is not None:
                if stop_event.wait(timeout=interval):
                    self.release()
                    return False
            else:
                time.sleep(interval)

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        self._acquired = False
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

    def __enter__(self) -> Self:
        if not self.try_acquire():
            self.release()
            raise CrawlerLockError(
                f"crawler state lock {self.lock_path} is held by another process"
            )
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


def ensure_crawler_keypair(
    state_dir: Path | str, *, force: bool = False
) -> tuple[KeyPair, Path, bool]:
    """Load or generate a libtorrent-free Nostr crawler keypair (0600) inside state_dir."""
    kp_path = crawler_key_path(state_dir)
    if kp_path.is_file() and not force:
        kp = KeyPair.from_nsec(kp_path.read_text(encoding="utf-8").strip())
        return kp, kp_path, False
    kp = KeyPair.generate()
    _atomic_write_text(kp_path, encode_nsec(kp.seckey.hex()) + "\n", mode=0o600)
    return kp, kp_path, True


def load_crawler_keypair(state_dir: Path | str) -> tuple[KeyPair, Path]:
    kp_path = crawler_key_path(state_dir)
    if not kp_path.is_file():
        raise FileNotFoundError(
            f"no crawler identity key at {kp_path}; run 'shardbee-crawler keygen' first"
        )
    return KeyPair.from_nsec(kp_path.read_text(encoding="utf-8").strip()), kp_path


def write_heartbeat(state_dir: Path | str, payload: dict[str, Any]) -> Path:
    hb = crawler_heartbeat_path(state_dir)
    _atomic_write_text(hb, json.dumps(payload, indent=2) + "\n", mode=0o644)
    return hb


def read_heartbeat(state_dir: Path | str) -> dict[str, Any] | None:
    hb = crawler_heartbeat_path(state_dir)
    if not hb.is_file():
        return None
    try:
        doc = json.loads(hb.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def utc_day_bucket(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(time.time() if ts is None else float(ts), tz=UTC)
    return dt.strftime("%Y-%m-%d")


def candidate_trust_rank(source: str, reason: str = "", *, auto_publish: bool = False) -> int:
    """Trust precedence for review/dedup scoping (#20/#26): official(3) > AT/trusted-nostr(2) > untrusted(1)."""
    if source == "official":
        return 3
    if source == "academic_torrents":
        return 2
    if source == "nostr":
        return 2 if (auto_publish or reason != "untrusted_nostr_author") else 1
    return 1


class CrawlerState:
    """SQLite state store for shardbee-crawler (local WAL or shared-state DELETE/FULL)."""

    def __init__(self, db_path: Path | str, *, shared_state: bool = False) -> None:
        self.db_path = str(db_path)
        self.shared_state = bool(shared_state)
        if self.db_path != ":memory:" and not self.shared_state:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        try:
            with self._lock:
                self._conn.execute("PRAGMA temp_store=MEMORY")
                if self.db_path != ":memory:":
                    if self.shared_state:
                        self._conn.execute("PRAGMA busy_timeout=5000")
                        jm_row = self._conn.execute("PRAGMA journal_mode=DELETE").fetchone()
                        actual_jm = str(jm_row[0]).strip().lower() if jm_row is not None else ""
                        if actual_jm != "delete":
                            raise RuntimeError(
                                f"shared-state mode requires SQLite journal_mode=DELETE, got {actual_jm!r}"
                            )
                        self._conn.execute("PRAGMA synchronous=FULL")
                    else:
                        self._conn.execute("PRAGMA journal_mode=WAL")
                        self._conn.execute("PRAGMA synchronous=NORMAL")
                self._conn.executescript(_SCHEMA_SQL)
                dec_cols = {
                    str(r["name"])
                    for r in self._conn.execute("PRAGMA table_info(curator_decisions)").fetchall()
                }
                if "license_hint" not in dec_cols:
                    self._conn.execute(
                        "ALTER TABLE curator_decisions ADD COLUMN license_hint TEXT NOT NULL DEFAULT ''"
                    )
                if "incompatible_license" not in dec_cols:
                    self._conn.execute(
                        "ALTER TABLE curator_decisions ADD COLUMN incompatible_license INTEGER NOT NULL DEFAULT 0"
                    )
                hf_job_cols = {
                    str(r["name"])
                    for r in self._conn.execute("PRAGMA table_info(hf_jobs)").fetchall()
                }
                if "include_paths_json" not in hf_job_cols:
                    self._conn.execute(
                        "ALTER TABLE hf_jobs ADD COLUMN include_paths_json TEXT NOT NULL DEFAULT ''"
                    )
                self._conn.commit()
        except BaseException:
            self._conn.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM crawler_meta WHERE key=?", (key,)
            ).fetchone()
        return str(row["value"]) if row is not None else None

    def set_meta(self, key: str, value: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO crawler_meta(key, value) VALUES(?, ?)",
                (key, str(value)),
            )

    def get_published(self, btih: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM published_models WHERE btih=?",
                (btih.strip().lower(),),
            ).fetchone()
        return dict(row) if row is not None else None

    def repo_taken_by_other(self, repo: str, btih: str) -> bool:
        """True if `repo` is already published for a different torrent or as an HF release."""
        key = repo.strip().lower()
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM published_models WHERE lower(repo)=? AND btih<>? "
                "UNION ALL SELECT 1 FROM hf_releases WHERE lower(repo)=? LIMIT 1",
                (key, btih.strip().lower(), key),
            ).fetchone()
        return row is not None

    def list_published(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM published_models ORDER BY updated_at ASC, btih ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_published_btihs(self) -> set[str]:
        """Key-only query returning published btihs without loading manifest JSON into RAM (D5)."""
        with self._lock:
            rows = self._conn.execute("SELECT btih FROM published_models").fetchall()
        return {str(r["btih"]).lower() for r in rows}

    def list_review_btihs(
        self,
        *,
        source: str | None = None,
        min_trust: int = 1,
        statuses: tuple[str, ...] | None = None,
    ) -> set[str]:
        """Key-only query returning review_queue btihs scoped by source, status, and trust rank (#20/#26)."""
        clauses: list[str] = []
        params: list[Any] = []
        if source is not None:
            clauses.append("source=?")
            params.append(source)
        if statuses:
            ph = ",".join("?" for _ in statuses)
            clauses.append(f"status IN ({ph})")
            params.extend(statuses)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT btih, source, reason FROM review_queue{where}", params
            ).fetchall()
        out: set[str] = set()
        for r in rows:
            if candidate_trust_rank(str(r["source"]), str(r["reason"] or "")) >= int(min_trust):
                out.add(str(r["btih"]).lower())
        return out

    def list_published_for_retry(
        self,
        relays: Sequence[str],
        *,
        limit: int = 20,
        now: float,
        retry_cooldown_s: float = 3600.0,
    ) -> list[dict[str, Any]]:
        """SQL-bounded query selecting at most `limit` published models needing ACK retry (D5)."""
        relay_list = [r for r in relays if r]
        if not relay_list or limit <= 0:
            return []
        cutoff = float(now) - max(0.0, float(retry_cooldown_s))
        # Select models where either manifest_event_id or refs_event_id is missing an ACK on any relay
        # (and not permanently blocked/restricted or inside cooldown).
        clauses: list[str] = []
        params: list[Any] = []
        for col in ("manifest_event_id", "refs_event_id"):
            for rurl in relay_list:
                clauses.append(
                    f"NOT EXISTS (SELECT 1 FROM relay_acks ra WHERE ra.event_id = pm.{col} "
                    f"AND ra.relay_url = ? AND ("
                    f"ra.acked = 1 "
                    f"OR lower(trim(ra.message)) LIKE 'blocked:%' "
                    f"OR lower(trim(ra.message)) LIKE 'restricted:%' "
                    f"OR (? > 0 AND ra.updated_at > ?)"
                    f"))"
                )
                params.extend([rurl, float(retry_cooldown_s), cutoff])
        where = " OR ".join(clauses)
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM published_models pm WHERE ({where}) "
                "ORDER BY pm.updated_at ASC, pm.btih ASC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def record_inspected(self, btih: str, *, source: str, outcome: str, checked_at: float) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO inspected_btihs(btih, source, outcome, checked_at) "
                "VALUES(?,?,?,?)",
                (btih.strip().lower(), source, outcome, float(checked_at)),
            )

    def list_inspected_btihs(
        self,
        *,
        source: str | None = None,
        now: float | None = None,
        transient_ttl_s: float = 3600.0,
    ) -> set[str]:
        """Return permanently rejected btihs plus transient failures still inside TTL."""
        ts = time.time() if now is None else float(now)
        cutoff = ts - max(0.0, float(transient_ttl_s))
        with self._lock:
            if source is None:
                rows = self._conn.execute(
                    "SELECT btih FROM inspected_btihs "
                    "WHERE outcome = 'rejected' OR (outcome = 'transient_error' AND checked_at >= ?)",
                    (cutoff,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT btih FROM inspected_btihs "
                    "WHERE source = ? AND (outcome = 'rejected' OR (outcome = 'transient_error' AND checked_at >= ?))",
                    (source, cutoff),
                ).fetchall()
        return {str(r["btih"]).lower() for r in rows}

    def save_published(
        self,
        *,
        btih: str,
        repo: str,
        fingerprint: str,
        source: str,
        manifest_ev: Event,
        refs_ev: Event,
        updated_at: float,
        clear_pending_review: bool = True,
    ) -> None:
        btih_norm = btih.strip().lower()
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO published_models"
                "(btih, repo, fingerprint, source, manifest_event_id, manifest_event_json, "
                "refs_event_id, refs_event_json, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    btih_norm,
                    repo,
                    fingerprint,
                    source,
                    manifest_ev.id,
                    json.dumps(manifest_ev.to_dict()),
                    refs_ev.id,
                    json.dumps(refs_ev.to_dict()),
                    float(updated_at),
                ),
            )
            if clear_pending_review:
                self._conn.execute(
                    "DELETE FROM review_queue WHERE btih=? AND status='pending'",
                    (btih_norm,),
                )

    def count_published(self, *, source: str | None = None) -> int:
        with self._lock:
            if source is None:
                row = self._conn.execute("SELECT COUNT(*) AS n FROM published_models").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM published_models WHERE source=?", (source,)
                ).fetchone()
        return int(row["n"]) if row is not None else 0

    def get_acked_relays(self, event_id: str) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT relay_url FROM relay_acks WHERE event_id=? AND acked=1",
                (event_id,),
            ).fetchall()
        return {str(r["relay_url"]) for r in rows}

    def get_relay_ack_records(self, event_id: str) -> dict[str, tuple[bool, str, float]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT relay_url, acked, message, updated_at FROM relay_acks WHERE event_id=?",
                (event_id,),
            ).fetchall()
        return {
            str(r["relay_url"]): (
                bool(r["acked"]),
                str(r["message"] or ""),
                float(r["updated_at"]),
            )
            for r in rows
        }

    def record_relay_acks(
        self,
        event_id: str,
        results: dict[str, tuple[bool, str]],
        *,
        updated_at: float,
    ) -> None:
        with self._lock, self._conn:
            for relay_url, (ok, msg) in results.items():
                self._conn.execute(
                    "INSERT INTO relay_acks(event_id, relay_url, acked, message, updated_at) "
                    "VALUES(?,?,?,?,?) "
                    "ON CONFLICT(event_id, relay_url) DO UPDATE SET "
                    "acked=MAX(acked, excluded.acked), message=excluded.message, "
                    "updated_at=excluded.updated_at",
                    (event_id, relay_url, int(bool(ok)), str(msg)[:256], float(updated_at)),
                )

    def enqueue_review(self, cand: CrawledCandidate, *, now: float) -> tuple[int, bool]:
        """Insert or update a pending review item; skips if already published/approved/rejected.

        Returns `(review_id, inserted_or_pending)`.
        """
        btih = cand.btih.lower()
        total_b = 0
        for f in cand.files:
            fsize = f.get("size", 0)
            if (
                isinstance(fsize, bool)
                or not isinstance(fsize, int)
                or fsize < 0
                or fsize > JCS_MAX_INT
            ):
                return 0, False
            total_b += fsize
            if total_b > JCS_MAX_INT:
                return 0, False
        with self._lock, self._conn:
            if self._conn.execute(
                "SELECT 1 FROM published_models WHERE btih=?", (btih,)
            ).fetchone():
                return 0, False
            cur = self._conn.execute(
                "SELECT id, status, source, reason, candidate_json FROM review_queue WHERE btih=?",
                (btih,),
            ).fetchone()
            cand_dict = cand.to_dict()
            cand_json = json.dumps(cand_dict, sort_keys=True)
            if cur is not None:
                cur_status = str(cur["status"])
                old_rank = candidate_trust_rank(str(cur["source"]), str(cur["reason"] or ""))
                new_rank = candidate_trust_rank(
                    cand.source, cand.review_reason, auto_publish=cand.auto_publish
                )
                try:
                    old_sha = candidate_sha256(json.loads(str(cur["candidate_json"])))
                except (ValueError, TypeError):
                    old_sha = ""
                new_sha = candidate_sha256(cand_dict)
                if cur_status != "pending":
                    # Never carry an approval/rejection to different candidate bytes (#20/#26):
                    # a strictly higher-trust candidate with distinct bytes supersedes as pending.
                    if new_rank > old_rank and new_sha != old_sha:
                        self._conn.execute(
                            "UPDATE review_queue SET source=?, repo=?, reason=?, candidate_json=?, "
                            "status='pending', updated_at=? WHERE id=?",
                            (
                                cand.source,
                                cand.repo,
                                cand.review_reason,
                                cand_json,
                                float(now),
                                int(cur["id"]),
                            ),
                        )
                        return int(cur["id"]), True
                    return int(cur["id"]), False
                if new_rank < old_rank:
                    return int(cur["id"]), False
                if new_rank == old_rank and str(cur["source"]) != cand.source:
                    return int(cur["id"]), False
                self._conn.execute(
                    "UPDATE review_queue SET source=?, repo=?, reason=?, candidate_json=?, updated_at=? "
                    "WHERE id=?",
                    (
                        cand.source,
                        cand.repo,
                        cand.review_reason,
                        cand_json,
                        float(now),
                        int(cur["id"]),
                    ),
                )
                return int(cur["id"]), True
            cursor = self._conn.execute(
                "INSERT INTO review_queue(btih, source, repo, reason, candidate_json, status, created_at, updated_at) "
                "VALUES(?,?,?,?,?,'pending',?,?)",
                (
                    btih,
                    cand.source,
                    cand.repo,
                    cand.review_reason,
                    cand_json,
                    float(now),
                    float(now),
                ),
            )
            return int(cursor.lastrowid or 0), True

    def list_review_queue(
        self,
        *,
        status: str = "pending",
        reasons: Sequence[str] | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status != "all":
            clauses.append("status=?")
            params.append(status)
        if reasons:
            rlist = list(reasons)
            clauses.append(f"reason IN ({','.join('?' for _ in rlist)})")
            params.extend(rlist)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM review_queue{where} ORDER BY id ASC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["candidate"] = json.loads(d.pop("candidate_json"))
            out.append(d)
        return out

    def get_review_item(self, review_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM review_queue WHERE id=?", (int(review_id),)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["candidate"] = json.loads(d.pop("candidate_json"))
        return d

    def get_review_item_by_btih(self, btih: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM review_queue WHERE btih=?", (btih.strip().lower(),)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["candidate"] = json.loads(d.pop("candidate_json"))
        return d

    def set_review_status(self, review_id: int, status: str, *, now: float) -> bool:
        if status not in ("pending", "approved", "rejected"):
            raise ValueError(f"invalid review status: {status!r}")
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE review_queue SET status=?, updated_at=? WHERE id=?",
                (status, float(now), int(review_id)),
            )
            return cur.rowcount > 0

    def count_review(
        self,
        *,
        status: str = "pending",
        source: str | None = None,
        min_trust: int | None = None,
        max_trust: int | None = None,
    ) -> int:
        with self._lock:
            if min_trust is None and max_trust is None:
                if source is None:
                    row = self._conn.execute(
                        "SELECT COUNT(*) AS n FROM review_queue WHERE status=?", (status,)
                    ).fetchone()
                else:
                    row = self._conn.execute(
                        "SELECT COUNT(*) AS n FROM review_queue WHERE status=? AND source=?",
                        (status, source),
                    ).fetchone()
                return int(row["n"]) if row is not None else 0
            if source is None:
                rows = self._conn.execute(
                    "SELECT source, reason FROM review_queue WHERE status=?", (status,)
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT source, reason FROM review_queue WHERE status=? AND source=?",
                    (status, source),
                ).fetchall()
        cnt = 0
        for r in rows:
            rank = candidate_trust_rank(str(r["source"]), str(r["reason"] or ""))
            if min_trust is not None and rank < int(min_trust):
                continue
            if max_trust is not None and rank > int(max_trust):
                continue
            cnt += 1
        return cnt

    def get_nostr_author_day_count(self, author_pubkey: str, *, day_bucket: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT count FROM nostr_author_quota WHERE author_pubkey=? AND day_bucket=?",
                (author_pubkey.lower(), day_bucket),
            ).fetchone()
        return int(row["count"]) if row is not None else 0

    def increment_nostr_author_day_count(self, author_pubkey: str, *, day_bucket: str) -> int:
        pk = author_pubkey.lower()
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO nostr_author_quota(author_pubkey, day_bucket, count) VALUES(?,?,1) "
                "ON CONFLICT(author_pubkey, day_bucket) DO UPDATE SET count = count + 1",
                (pk, day_bucket),
            )
            row = self._conn.execute(
                "SELECT count FROM nostr_author_quota WHERE author_pubkey=? AND day_bucket=?",
                (pk, day_bucket),
            ).fetchone()
        return int(row["count"]) if row is not None else 1

    # --- M10 Curator Events, Remote Review Decisions, HF Jobs, Releases & Daily Budget ---

    def upsert_curator_event(
        self,
        event: Event,
        *,
        allowed_authors: Iterable[str] | None = None,
        expected_d: str | None = None,
        now: int | None = None,
        max_future_skew_s: int | None = CURATOR_MAX_FUTURE_SKEW_S,
    ) -> tuple[bool, str, dict[str, Any]]:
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
        with self._lock:
            return _load_curator_events(self._conn, authors=authors, d_tags=d_tags)

    def upsert_curator_decision(
        self,
        *,
        btih: str,
        candidate_sha256: str,
        curator: str,
        action: str,
        status: str,
        decided_at: int,
        updated_at: int,
        reason: str = "",
        repo: str = "",
        license_spdx: str = "",
        license_hint: str = "",
        incompatible_license: bool = False,
        manifest_event_id: str = "",
        refs_event_id: str = "",
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO curator_decisions("
                "btih, candidate_sha256, curator, action, status, decided_at, updated_at, "
                "reason, repo, license, license_hint, incompatible_license, manifest_event_id, refs_event_id) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(btih, candidate_sha256) DO UPDATE SET "
                "curator=excluded.curator, action=excluded.action, status=excluded.status, "
                "decided_at=excluded.decided_at, updated_at=excluded.updated_at, "
                "reason=excluded.reason, repo=excluded.repo, license=excluded.license, "
                "license_hint=CASE WHEN excluded.license_hint != '' THEN excluded.license_hint ELSE curator_decisions.license_hint END, "
                "incompatible_license=CASE WHEN excluded.incompatible_license != 0 THEN excluded.incompatible_license ELSE curator_decisions.incompatible_license END, "
                "manifest_event_id=CASE WHEN excluded.manifest_event_id != '' THEN excluded.manifest_event_id ELSE curator_decisions.manifest_event_id END, "
                "refs_event_id=CASE WHEN excluded.refs_event_id != '' THEN excluded.refs_event_id ELSE curator_decisions.refs_event_id END",
                (
                    btih.strip().lower(),
                    candidate_sha256.strip().lower(),
                    curator.strip().lower(),
                    action,
                    status,
                    int(decided_at),
                    int(updated_at),
                    str(reason)[:240],
                    str(repo)[:160],
                    str(license_spdx)[:64],
                    str(license_hint)[:64],
                    int(bool(incompatible_license)),
                    str(manifest_event_id),
                    str(refs_event_id),
                ),
            )

    def get_curator_decision(self, btih: str, candidate_sha256: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM curator_decisions WHERE btih=? AND candidate_sha256=?",
                (btih.strip().lower(), candidate_sha256.strip().lower()),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_curator_decisions(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM curator_decisions ORDER BY updated_at DESC, decided_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_hf_budget_used(self, day: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT used_bytes FROM hf_daily_budget WHERE day=?", (day,)
            ).fetchone()
        return int(row["used_bytes"]) if row is not None else 0

    def add_hf_budget_bytes(self, day: str, delta_bytes: int, *, now: float) -> int:
        delta = max(0, int(delta_bytes))
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO hf_daily_budget(day, used_bytes, updated_at) VALUES(?, ?, ?) "
                "ON CONFLICT(day) DO UPDATE SET used_bytes = used_bytes + excluded.used_bytes, "
                "updated_at = excluded.updated_at",
                (day, delta, float(now)),
            )
            row = self._conn.execute(
                "SELECT used_bytes FROM hf_daily_budget WHERE day=?", (day,)
            ).fetchone()
        return int(row["used_bytes"]) if row is not None else delta

    def upsert_hf_job(
        self,
        *,
        job_id: str,
        repo: str,
        revision: str,
        state: str,
        now: float,
        request_id: str = "",
        curator: str = "",
        commit_sha: str = "",
        is_ondemand: int | bool = False,
        include_paths_json: str = "",
        max_size_bytes: int = 0,
        bytes_done: int = 0,
        bytes_total: int = 0,
        btih: str = "",
        btmh: str = "",
        reason: str = "",
        requested_at: int = 0,
    ) -> None:
        ondemand_mode = (1 if is_ondemand else 0) if isinstance(is_ondemand, bool) else int(is_ondemand)
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO hf_jobs("
                "job_id, request_id, curator, repo, revision, commit_sha, is_ondemand, "
                "include_paths_json, max_size_bytes, state, bytes_done, bytes_total, btih, btmh, "
                "reason, requested_at, created_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(job_id) DO UPDATE SET "
                "commit_sha=CASE WHEN excluded.commit_sha != '' THEN excluded.commit_sha ELSE hf_jobs.commit_sha END, "
                "state=excluded.state, "
                "bytes_done=excluded.bytes_done, "
                "bytes_total=CASE WHEN excluded.bytes_total > 0 THEN excluded.bytes_total ELSE hf_jobs.bytes_total END, "
                "btih=CASE WHEN excluded.btih != '' THEN excluded.btih ELSE hf_jobs.btih END, "
                "btmh=CASE WHEN excluded.btmh != '' THEN excluded.btmh ELSE hf_jobs.btmh END, "
                "reason=excluded.reason, "
                "updated_at=excluded.updated_at",
                (
                    job_id,
                    request_id,
                    curator.lower(),
                    repo,
                    revision,
                    commit_sha.lower(),
                    ondemand_mode,
                    str(include_paths_json),
                    max(0, int(max_size_bytes)),
                    state,
                    max(0, int(bytes_done)),
                    max(0, int(bytes_total)),
                    btih.lower(),
                    btmh.lower(),
                    str(reason)[:240],
                    int(requested_at),
                    float(now),
                    float(now),
                ),
            )

    def get_hf_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM hf_jobs WHERE job_id=?", (job_id,)).fetchone()
        return dict(row) if row is not None else None

    def get_hf_job_by_request(self, curator: str, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hf_jobs WHERE curator=? AND request_id=?",
                (curator.lower(), request_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_hf_jobs(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM hf_jobs ORDER BY updated_at DESC, job_id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def reset_interrupted_hf_jobs(self, *, now: float) -> int:
        """Reset any persisted 'streaming' HF jobs back to 'queued' on process restart (Item 3)."""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE hf_jobs SET state='queued', reason='interrupted_restart', updated_at=? "
                "WHERE state='streaming'",
                (float(now),),
            )
        return int(cur.rowcount or 0)

    def list_pending_ondemand_hf_jobs(
        self, curators: Sequence[str], *, limit: int = 50
    ) -> list[dict[str, Any]]:
        """SQL-filtered FIFO query of queued/deferred on-demand HF jobs for active curators only (Item 3)."""
        norm_c = sorted({c.strip().lower() for c in curators if c and c.strip()})
        if not norm_c:
            return []
        ph = ",".join("?" for _ in norm_c)
        params: list[Any] = [*norm_c, max(1, int(limit))]
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM hf_jobs "
                f"WHERE is_ondemand IN (1, 2) AND state IN ('queued', 'deferred_budget') "
                f"AND curator IN ({ph}) "
                f"ORDER BY requested_at ASC, job_id ASC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def list_pending_ack_hf_jobs(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM hf_jobs WHERE state='pending_ack' ORDER BY updated_at ASC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def has_hf_release(self, repo: str, commit_sha: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM hf_releases WHERE repo=? AND commit_sha=?",
                (repo, commit_sha.lower()),
            ).fetchone()
        return row is not None

    def get_hf_release(self, repo: str, commit_sha: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hf_releases WHERE repo=? AND commit_sha=?",
                (repo, commit_sha.lower()),
            ).fetchone()
        return dict(row) if row is not None else None

    def latest_hf_release_for_repo(self, repo: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hf_releases WHERE repo=? ORDER BY published_at DESC, rowid DESC LIMIT 1",
                (repo,),
            ).fetchone()
        return dict(row) if row is not None else None

    def latest_hf_release_with_refs(self, repo: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hf_releases WHERE repo=? AND refs_event_json != '' "
                "ORDER BY published_at DESC, rowid DESC LIMIT 1",
                (repo,),
            ).fetchone()
        return dict(row) if row is not None else None

    def has_recent_hf_weights_set(
        self, weights_set_sha256: str, *, now: float, cooldown_s: float = 7.0 * 86400.0
    ) -> bool:
        cutoff = float(now) - max(0.0, float(cooldown_s))
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM hf_releases WHERE weights_set_sha256=? AND published_at >= ? LIMIT 1",
                (weights_set_sha256.lower(), cutoff),
            ).fetchone()
        return row is not None

    def save_hf_release(
        self,
        *,
        repo: str,
        commit_sha: str,
        weights_set_sha256: str,
        btih: str,
        btmh: str,
        torrent_sha256: str,
        total_bytes: int,
        manifest_ev: Event,
        refs_ev: Event | None,
        is_historical_pin: bool,
        now: float,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO hf_releases("
                "repo, commit_sha, weights_set_sha256, btih, btmh, torrent_sha256, total_bytes, "
                "manifest_event_id, manifest_event_json, refs_event_id, refs_event_json, "
                "is_historical_pin, published_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    repo,
                    commit_sha.lower(),
                    weights_set_sha256.lower(),
                    btih.lower(),
                    btmh.lower(),
                    torrent_sha256.lower(),
                    int(total_bytes),
                    manifest_ev.id,
                    json.dumps(manifest_ev.to_dict()),
                    refs_ev.id if refs_ev is not None else "",
                    json.dumps(refs_ev.to_dict()) if refs_ev is not None else "",
                    int(bool(is_historical_pin)),
                    float(now),
                    float(now),
                ),
            )

    def count_hf_releases(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM hf_releases").fetchone()
        return int(row["n"]) if row is not None else 0

    def list_hf_releases_for_retry(
        self,
        relays: Sequence[str],
        *,
        limit: int = 20,
        now: float,
        retry_cooldown_s: float = 3600.0,
    ) -> list[dict[str, Any]]:
        """SQL-bounded query selecting at most `limit` HF hybrid releases needing ACK retry."""
        relay_list = [r for r in relays if r]
        if not relay_list or limit <= 0:
            return []
        cutoff = float(now) - max(0.0, float(retry_cooldown_s))
        clauses: list[str] = []
        params: list[Any] = []
        for rurl in relay_list:
            clauses.append(
                "NOT EXISTS (SELECT 1 FROM relay_acks ra WHERE ra.event_id = hr.manifest_event_id "
                "AND ra.relay_url = ? AND ("
                "ra.acked = 1 "
                "OR lower(trim(ra.message)) LIKE 'blocked:%' "
                "OR lower(trim(ra.message)) LIKE 'restricted:%' "
                "OR (? > 0 AND ra.updated_at > ?)"
                "))"
            )
            params.extend([rurl, float(retry_cooldown_s), cutoff])
            clauses.append(
                "(hr.refs_event_id != '' AND NOT EXISTS ("
                "SELECT 1 FROM relay_acks ra WHERE ra.event_id = hr.refs_event_id "
                "AND ra.relay_url = ? AND ("
                "ra.acked = 1 "
                "OR lower(trim(ra.message)) LIKE 'blocked:%' "
                "OR lower(trim(ra.message)) LIKE 'restricted:%' "
                "OR (? > 0 AND ra.updated_at > ?)"
                ")))"
            )
            params.extend([rurl, float(retry_cooldown_s), cutoff])
        where = " OR ".join(clauses)
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM hf_releases hr WHERE ({where}) "
                "ORDER BY hr.updated_at ASC, hr.repo ASC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]
