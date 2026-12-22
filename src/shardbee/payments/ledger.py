"""SQLite payment ledger for on-chain EVM escrow accounting, voucher outbox, and slot state."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from shardbee.evm import ESCROW_MODE_EVM_V1, normalize_bytes32, normalize_evm_address

_LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS escrow_bounties (bounty_id TEXT PRIMARY KEY, settlement_mode TEXT NOT NULL DEFAULT 'evm_escrow_v1', chain_id INTEGER NOT NULL, contract TEXT NOT NULL, token TEXT NOT NULL, bounty_id_bytes32 TEXT NOT NULL, sponsor_pubkey TEXT NOT NULL, claim_deadline INTEGER NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS escrow_awards (award_id TEXT PRIMARY KEY, bounty_id TEXT NOT NULL, epoch INTEGER NOT NULL, seeder_pubkey TEXT NOT NULL, seeder_evm TEXT NOT NULL, amount_atomic TEXT NOT NULL, cumulative_atomic TEXT NOT NULL, voucher_event_id TEXT NOT NULL, voucher_json TEXT NOT NULL, created_at REAL NOT NULL, UNIQUE (bounty_id, epoch, seeder_pubkey));
CREATE INDEX IF NOT EXISTS idx_escrow_awards_seeder ON escrow_awards(bounty_id, seeder_evm);
CREATE TABLE IF NOT EXISTS escrow_verdicts (bounty_id TEXT NOT NULL, epoch INTEGER NOT NULL, seeder_pubkey TEXT NOT NULL, passed INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT '', voucher_event_id TEXT NOT NULL DEFAULT '', voucher_json TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, PRIMARY KEY (bounty_id, epoch, seeder_pubkey));
CREATE TABLE IF NOT EXISTS escrow_passes (bounty_id TEXT NOT NULL, epoch INTEGER NOT NULL, seeder_pubkey TEXT NOT NULL, seeder_evm TEXT NOT NULL, created_at REAL NOT NULL, PRIMARY KEY (bounty_id, epoch, seeder_pubkey));
CREATE TABLE IF NOT EXISTS escrow_voucher_outbox (event_id TEXT PRIMARY KEY, bounty_id TEXT NOT NULL, seeder_evm TEXT NOT NULL, cumulative_atomic TEXT NOT NULL, event_json TEXT NOT NULL, published INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_escrow_outbox_pending ON escrow_voucher_outbox(published, created_at ASC);
CREATE TABLE IF NOT EXISTS bounty_slots (bounty_id TEXT NOT NULL, epoch INTEGER NOT NULL, seeder_pubkey TEXT NOT NULL, slot_index INTEGER NOT NULL, subnet_key TEXT NOT NULL, endpoint TEXT NOT NULL, peer_id TEXT NOT NULL, payout_address TEXT NOT NULL, accept_event_id TEXT NOT NULL, slot_event_json TEXT NOT NULL, slot_published INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'assigned', slot_event_id TEXT NOT NULL DEFAULT '', PRIMARY KEY (bounty_id, epoch, seeder_pubkey), UNIQUE (bounty_id, epoch, subnet_key), UNIQUE (bounty_id, epoch, slot_index));
CREATE TABLE IF NOT EXISTS bounty_slot_misses (bounty_id TEXT NOT NULL, seeder_pubkey TEXT NOT NULL, accept_event_id TEXT NOT NULL, epoch INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT '', recorded_at REAL NOT NULL, PRIMARY KEY (bounty_id, seeder_pubkey, accept_event_id, epoch));
"""


class PaymentLedger:
    """Thread-safe explicit-path SQLite ledger persisting escrow awards, voucher outbox, and slot state."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self.db_path, self._lock, self._flock_depth = str(db_path), threading.RLock(), 0
        if self.db_path != ":memory:":
            p = Path(self.db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            os.close(os.open(p, os.O_RDWR | os.O_CREAT, 0o600))
            os.chmod(p, 0o600)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000")
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
            for sfx in ("-wal", "-shm"):
                with contextlib.suppress(OSError):
                    os.chmod(f"{self.db_path}{sfx}", 0o600)
        self._conn.executescript(_LEDGER_SCHEMA)
        with self._write_tx():
            have = {r[1] for r in self._conn.execute("PRAGMA table_info(bounty_slots)").fetchall()}
            for col, decl in (
                ("slot_published", "INTEGER NOT NULL DEFAULT 0"),
                ("status", "TEXT NOT NULL DEFAULT 'assigned'"),
                ("slot_event_id", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col not in have:
                    self._conn.execute(f"ALTER TABLE bounty_slots ADD COLUMN {col} {decl}")

    @contextlib.contextmanager
    def _write_tx(self) -> Iterator[None]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    @contextlib.contextmanager
    def advisory_lock(self) -> Iterator[None]:
        """Cross-process exclusive advisory lock (`<ledger>.lock`) around batch & reconcile (L1)."""
        with self._lock:
            if self.db_path == ":memory:" or self._flock_depth > 0:
                self._flock_depth += 1
                try:
                    yield
                finally:
                    self._flock_depth -= 1
                return
            lp = Path(f"{self.db_path}.lock")
            lp.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(lp, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self._flock_depth += 1
                try:
                    yield
                finally:
                    self._flock_depth -= 1
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> PaymentLedger:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def _wexec(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._write_tx():
            return self._conn.execute(sql, params).rowcount

    def claim_bounty_slot(
        self,
        *,
        bounty_id: str,
        epoch: int,
        seeder_pubkey: str,
        subnet_key: str,
        max_slots: int,
        endpoint: str,
        peer_id: str,
        payout_address: str,
        accept_event_id: str,
        sign_slot: Any,
        preferred_index: int | None = None,
        reject_duplicate_payout_address: bool = False,
        slot_published: bool = False,
        require_exact_index: bool = False,
    ) -> tuple[int, str]:
        """Atomically allocate/update a durable per-epoch slot enforcing /24|/48 subnet cap & max_slots (L3/#53)."""
        ep_i = int(epoch)
        if require_exact_index and (
            preferred_index is None or not (0 <= int(preferred_index) < int(max_slots))
        ):
            raise ValueError(
                f"invalid required slot_index {preferred_index!r} for max_slots={max_slots}"
            )
        with self._write_tx():
            holder = self._conn.execute(
                "SELECT seeder_pubkey FROM bounty_slots WHERE bounty_id=? AND epoch=? AND subnet_key=?",
                (bounty_id, ep_i, subnet_key),
            ).fetchone()
            if holder is not None and holder["seeder_pubkey"] != seeder_pubkey:
                raise ValueError(
                    f"subnet {subnet_key} already holds a paid slot (1 slot per /24 or /48)"
                )
            if reject_duplicate_payout_address and payout_address:
                dup = self._conn.execute(
                    "SELECT seeder_pubkey FROM bounty_slots WHERE bounty_id=? AND lower(payout_address)=lower(?) AND seeder_pubkey!=? LIMIT 1",
                    (bounty_id, payout_address, seeder_pubkey),
                ).fetchone()
                if dup is not None:
                    raise ValueError(
                        f"payout_address {payout_address} is already assigned to another seeder on escrow bounty {bounty_id}"
                    )
            existing = self._conn.execute(
                "SELECT slot_index, subnet_key, endpoint, peer_id, payout_address, accept_event_id, "
                "slot_event_json, slot_published, status, slot_event_id "
                "FROM bounty_slots WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                (bounty_id, ep_i, seeder_pubkey),
            ).fetchone()
            if existing is not None:
                idx = int(existing["slot_index"])
                if str(existing["status"] or "assigned") == "revoked":
                    raise ValueError(
                        f"seeder {seeder_pubkey[:12]} slot was already revoked in epoch {ep_i}"
                    )
                if (
                    require_exact_index
                    and preferred_index is not None
                    and idx != int(preferred_index)
                ):
                    raise ValueError(
                        f"slot_index conflict for {seeder_pubkey[:12]}: existing={idx} vs signed={preferred_index}"
                    )
                unchanged = (
                    existing["subnet_key"] == subnet_key
                    and existing["endpoint"] == endpoint
                    and existing["peer_id"] == peer_id
                    and existing["payout_address"] == payout_address
                    and existing["accept_event_id"] == accept_event_id
                )
                if unchanged and existing["slot_event_json"]:
                    s_json = str(existing["slot_event_json"])
                    if slot_published and not int(existing["slot_published"]):
                        self._conn.execute(
                            "UPDATE bounty_slots SET slot_published=1 WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                            (bounty_id, ep_i, seeder_pubkey),
                        )
                    return idx, s_json
                signed_ev = sign_slot(idx)
                s_json = json.dumps(signed_ev.to_dict())
                self._conn.execute(
                    "UPDATE bounty_slots SET subnet_key=?, endpoint=?, peer_id=?, payout_address=?, "
                    "accept_event_id=?, slot_event_json=?, slot_published=?, status='assigned', slot_event_id=? "
                    "WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                    (
                        subnet_key,
                        endpoint,
                        peer_id,
                        payout_address,
                        accept_event_id,
                        s_json,
                        int(slot_published),
                        signed_ev.id,
                        bounty_id,
                        ep_i,
                        seeder_pubkey,
                    ),
                )
                return idx, s_json

            used = {
                int(r["slot_index"])
                for r in self._conn.execute(
                    "SELECT slot_index FROM bounty_slots WHERE bounty_id=? AND epoch=?",
                    (bounty_id, ep_i),
                )
            }
            if len(used) >= int(max_slots):
                raise ValueError(f"all {max_slots} bounty slots are full")
            if require_exact_index:
                assert preferred_index is not None
                if int(preferred_index) in used:
                    raise ValueError(
                        f"signed slot_index {preferred_index} is already occupied in epoch {ep_i}"
                    )
                idx = int(preferred_index)
            else:
                idx = (
                    preferred_index
                    if (
                        preferred_index is not None
                        and 0 <= preferred_index < max_slots
                        and preferred_index not in used
                    )
                    else next(i for i in range(max_slots) if i not in used)
                )
            prev_pub = self._conn.execute(
                "SELECT slot_event_json, slot_published, slot_event_id FROM bounty_slots "
                "WHERE bounty_id=? AND seeder_pubkey=? AND slot_index=? AND subnet_key=? "
                "AND endpoint=? AND peer_id=? AND payout_address=? AND accept_event_id=? "
                "AND status='assigned' "
                "ORDER BY slot_published DESC, epoch DESC LIMIT 1",
                (
                    bounty_id,
                    seeder_pubkey,
                    idx,
                    subnet_key,
                    endpoint,
                    peer_id,
                    payout_address,
                    accept_event_id,
                ),
            ).fetchone()
            if prev_pub is not None and prev_pub["slot_event_json"]:
                s_json = str(prev_pub["slot_event_json"])
                eff_ev_id = str(prev_pub["slot_event_id"] or "") or str(
                    json.loads(s_json).get("id") or ""
                )
                eff_pub = int(bool(slot_published) or bool(prev_pub["slot_published"]))
            else:
                signed_ev = sign_slot(idx)
                s_json = json.dumps(signed_ev.to_dict())
                eff_ev_id = signed_ev.id
                eff_pub = int(slot_published)
            self._conn.execute(
                "INSERT INTO bounty_slots("
                "bounty_id, epoch, seeder_pubkey, slot_index, subnet_key, endpoint, peer_id, "
                "payout_address, accept_event_id, slot_event_json, slot_published, status, slot_event_id"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,'assigned',?)",
                (
                    bounty_id,
                    ep_i,
                    seeder_pubkey,
                    idx,
                    subnet_key,
                    endpoint,
                    peer_id,
                    payout_address,
                    accept_event_id,
                    s_json,
                    eff_pub,
                    eff_ev_id,
                ),
            )
            return idx, s_json

    def pinned_escrow_payout_address(self, bounty_id: str, seeder_pubkey: str) -> str | None:
        """Return durable pinned EVM payout_address for a seeder across all epochs/statuses."""
        rows = self._rows(
            "SELECT payout_address FROM bounty_slots "
            "WHERE bounty_id=? AND seeder_pubkey=? AND payout_address!='' "
            "ORDER BY epoch ASC, rowid ASC LIMIT 1",
            (bounty_id, seeder_pubkey),
        )
        return str(rows[0]["payout_address"]) if rows else None

    def revoke_bounty_slot(
        self,
        *,
        bounty_id: str,
        epoch: int,
        seeder_pubkey: str,
        slot_index: int,
        subnet_key: str,
        endpoint: str,
        peer_id: str,
        payout_address: str,
        accept_event_id: str,
        slot_event: Any,
        slot_published: bool = False,
    ) -> None:
        """Persist a signed Kind 33007 status='revoked' event while keeping paid-epoch subnet & payout pins (#8/#35)."""
        ep_i = int(epoch)
        s_json = json.dumps(slot_event.to_dict())
        ev_id = str(slot_event.id)
        with self._write_tx():
            cur = self._conn.execute(
                "SELECT 1 FROM bounty_slots WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                (bounty_id, ep_i, seeder_pubkey),
            ).fetchone()
            if cur is not None:
                self._conn.execute(
                    "UPDATE bounty_slots SET status='revoked', accept_event_id=?, slot_event_json=?, "
                    "slot_event_id=?, slot_published=? "
                    "WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                    (
                        accept_event_id,
                        s_json,
                        ev_id,
                        int(slot_published),
                        bounty_id,
                        ep_i,
                        seeder_pubkey,
                    ),
                )
            else:
                self._conn.execute(
                    "INSERT INTO bounty_slots("
                    "bounty_id, epoch, seeder_pubkey, slot_index, subnet_key, endpoint, peer_id, "
                    "payout_address, accept_event_id, slot_event_json, slot_published, status, slot_event_id"
                    ") VALUES(?,?,?,?,?,?,?,?,?,?,?,'revoked',?)",
                    (
                        bounty_id,
                        ep_i,
                        seeder_pubkey,
                        int(slot_index),
                        subnet_key,
                        endpoint,
                        peer_id,
                        payout_address,
                        accept_event_id,
                        s_json,
                        int(slot_published),
                        ev_id,
                    ),
                )

    def list_revoked_accept_ids(self, bounty_id: str, seeder_pubkey: str) -> set[str]:
        rows = self._rows(
            "SELECT accept_event_id FROM bounty_slots "
            "WHERE bounty_id=? AND seeder_pubkey=? AND status='revoked'",
            (bounty_id, seeder_pubkey),
        )
        return {str(r["accept_event_id"]) for r in rows if r["accept_event_id"]}

    def latest_revoked_epoch(self, bounty_id: str, seeder_pubkey: str) -> int | None:
        rows = self._rows(
            "SELECT MAX(epoch) AS ep FROM bounty_slots "
            "WHERE bounty_id=? AND seeder_pubkey=? AND status='revoked'",
            (bounty_id, seeder_pubkey),
        )
        return int(rows[0]["ep"]) if (rows and rows[0]["ep"] is not None) else None

    def record_slot_miss(
        self,
        *,
        bounty_id: str,
        seeder_pubkey: str,
        accept_event_id: str,
        epoch: int,
        reason: str,
        recorded_at: float | None = None,
    ) -> int:
        """Record one completed unsuccessful challenge opportunity and return total active-assignment misses."""
        ts = time.time() if recorded_at is None else float(recorded_at)
        with self._write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO bounty_slot_misses"
                "(bounty_id, seeder_pubkey, accept_event_id, epoch, reason, recorded_at) "
                "VALUES(?,?,?,?,?,?)",
                (bounty_id, seeder_pubkey, accept_event_id, int(epoch), str(reason)[:128], ts),
            )
            r = self._conn.execute(
                "SELECT COUNT(DISTINCT epoch) AS n FROM bounty_slot_misses "
                "WHERE bounty_id=? AND seeder_pubkey=?",
                (bounty_id, seeder_pubkey),
            ).fetchone()
            return int(r["n"]) if r is not None else 0

    def clear_slot_misses(
        self,
        *,
        bounty_id: str,
        seeder_pubkey: str,
        accept_event_id: str | None = None,
        through_epoch: int | None = None,
    ) -> None:
        del accept_event_id  # Keyed by (bounty_id, seeder_pubkey) for active assignment
        if through_epoch is None:
            self._wexec(
                "DELETE FROM bounty_slot_misses WHERE bounty_id=? AND seeder_pubkey=?",
                (bounty_id, seeder_pubkey),
            )
        else:
            self._wexec(
                "DELETE FROM bounty_slot_misses WHERE bounty_id=? AND seeder_pubkey=? AND epoch<=?",
                (bounty_id, seeder_pubkey, int(through_epoch)),
            )

    def count_slot_misses(
        self, *, bounty_id: str, seeder_pubkey: str, accept_event_id: str | None = None
    ) -> int:
        del accept_event_id  # Preserved across accept re-signing/endpoint updates
        rows = self._rows(
            "SELECT COUNT(DISTINCT epoch) AS n FROM bounty_slot_misses "
            "WHERE bounty_id=? AND seeder_pubkey=?",
            (bounty_id, seeder_pubkey),
        )
        return int(rows[0]["n"]) if rows else 0

    def list_unpublished_bounty_slots(self, bounty_id: str) -> list[dict[str, Any]]:
        """Return latest sponsor-signed Kind 33007 slot (assignment or revocation) per seeder if unpublished."""
        rows = self._rows(
            "SELECT * FROM bounty_slots WHERE bounty_id=? ORDER BY epoch DESC, rowid DESC",
            (bounty_id,),
        )
        seen: set[str] = set()
        out: list[dict[str, Any]] = []
        for r in rows:
            spk = str(r["seeder_pubkey"])
            if spk in seen:
                continue
            seen.add(spk)
            if not int(r["slot_published"]):
                out.append(dict(r))
        out.sort(key=lambda item: int(item["slot_index"]))
        return out

    def mark_bounty_slot_published(
        self, bounty_id: str, seeder_pubkey: str, *, event_id: str | None = None
    ) -> None:
        """Mark slot row published; binds strictly to event_id when supplied so retries never ack newer revocations."""
        if event_id:
            self._wexec(
                "UPDATE bounty_slots SET slot_published=1 "
                "WHERE bounty_id=? AND seeder_pubkey=? "
                "AND (slot_event_id=? OR json_extract(slot_event_json, '$.id')=?)",
                (bounty_id, seeder_pubkey, event_id, event_id),
            )
        else:
            self._wexec(
                "UPDATE bounty_slots SET slot_published=1 WHERE bounty_id=? AND seeder_pubkey=?",
                (bounty_id, seeder_pubkey),
            )

    def list_bounty_slots(self, bounty_id: str, epoch: int) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self._rows(
                "SELECT * FROM bounty_slots WHERE bounty_id=? AND epoch=? ORDER BY slot_index ASC",
                (bounty_id, int(epoch)),
            )
        ]

    def latest_bounty_slot(self, bounty_id: str, seeder_pubkey: str) -> dict[str, Any] | None:
        return (
            dict(rs[0])
            if (
                rs := self._rows(
                    "SELECT * FROM bounty_slots WHERE bounty_id=? AND seeder_pubkey=? ORDER BY epoch DESC LIMIT 1",
                    (bounty_id, seeder_pubkey),
                )
            )
            else None
        )

    # -----------------------------------------------------------------------
    # On-chain EVM escrow accounting & durable Kind 33013 voucher outbox (D3, D5)
    # -----------------------------------------------------------------------

    def _is_escrow_bounty_unlocked(self, bounty_id: str) -> bool:
        return (
            self._conn.execute(
                "SELECT 1 FROM escrow_bounties WHERE bounty_id=? LIMIT 1", (bounty_id,)
            ).fetchone()
            is not None
        )

    def is_escrow_bounty(self, bounty_id: str) -> bool:
        with self._lock:
            return self._is_escrow_bounty_unlocked(bounty_id)

    def register_escrow_bounty(
        self,
        bounty_id: str,
        *,
        chain_id: int,
        contract: str,
        token: str,
        bounty_id_bytes32: str,
        sponsor_pubkey: str,
        claim_deadline: int,
        settlement_mode: str = ESCROW_MODE_EVM_V1,
    ) -> None:
        with self._write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO escrow_bounties("
                "bounty_id, settlement_mode, chain_id, contract, token, "
                "bounty_id_bytes32, sponsor_pubkey, claim_deadline, created_at"
                ") VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    bounty_id,
                    settlement_mode,
                    int(chain_id),
                    normalize_evm_address(contract, require_checksum_if_mixed=False),
                    normalize_evm_address(token, require_checksum_if_mixed=False),
                    normalize_bytes32(bounty_id_bytes32),
                    sponsor_pubkey,
                    int(claim_deadline),
                    time.time(),
                ),
            )

    def escrow_bounty_spent_atomic(self, bounty_id: str) -> int:
        with self._lock:
            return sum(
                int(r["amount_atomic"])
                for r in self._conn.execute(
                    "SELECT amount_atomic FROM escrow_awards WHERE bounty_id=?", (bounty_id,)
                )
            )

    def escrow_seeder_cumulative_atomic(self, bounty_id: str, seeder_evm: str) -> int:
        norm = normalize_evm_address(seeder_evm, require_checksum_if_mixed=False)
        with self._lock:
            rows = self._conn.execute(
                "SELECT cumulative_atomic FROM escrow_awards WHERE bounty_id=? AND lower(seeder_evm)=lower(?)",
                (bounty_id, norm),
            ).fetchall()
            return max((int(r["cumulative_atomic"]) for r in rows), default=0)

    def commit_escrow_passing_award(
        self,
        *,
        bounty_id: str,
        epoch: int,
        seeder_pubkey: str,
        seeder_evm: str,
        amount_atomic: int = 0,
        budget_atomic: int,
        sign_voucher_event: Any,
        target_cumulative_atomic: int | None = None,
    ) -> tuple[str, str | None, str, int]:
        """Atomically persist monotonic cumulative escrow award + enqueue Kind 33013 voucher in outbox."""
        if target_cumulative_atomic is None and amount_atomic <= 0:
            raise ValueError("escrow award amount_atomic must be positive")
        if target_cumulative_atomic is not None and int(target_cumulative_atomic) <= 0:
            raise ValueError("target_cumulative_atomic must be positive")
        norm_seeder, ep_i = (
            normalize_evm_address(seeder_evm, require_checksum_if_mixed=False),
            int(epoch),
        )
        with self._write_tx():
            if target_cumulative_atomic is None:
                prev_v = self._conn.execute(
                    "SELECT passed, voucher_json FROM escrow_verdicts WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                    (bounty_id, ep_i, seeder_pubkey),
                ).fetchone()
                if prev_v is not None:
                    prev_a = self._conn.execute(
                        "SELECT award_id, cumulative_atomic, voucher_json FROM escrow_awards WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                        (bounty_id, ep_i, seeder_pubkey),
                    ).fetchone()
                    if prev_a is not None:
                        return (
                            "duplicate",
                            str(prev_a["award_id"]),
                            str(prev_a["voucher_json"]),
                            int(prev_a["cumulative_atomic"]),
                        )
                    return "duplicate", None, str(prev_v["voucher_json"]), 0

            prev_cum = self._seeder_prev_cum_unlocked(bounty_id, norm_seeder)
            new_cum = (
                prev_cum + amount_atomic
                if target_cumulative_atomic is None
                else int(target_cumulative_atomic)
            )
            delta = new_cum - prev_cum
            if delta <= 0:
                return "noop", None, "", prev_cum
            if self._bounty_spent_unlocked(bounty_id) + delta > budget_atomic:
                return (
                    "budget_exhausted",
                    None,
                    "",
                    prev_cum if target_cumulative_atomic is not None else 0,
                )
            voucher_ev = sign_voucher_event(new_cum)
            v_json, now = json.dumps(voucher_ev.to_dict()), time.time()
            rec = (
                bounty_id,
                ep_i,
                seeder_pubkey,
                norm_seeder,
                delta,
                new_cum,
                voucher_ev.id,
                v_json,
                now,
            )
            aid = self._upsert_escrow_award_unlocked(rec, 0)
            if target_cumulative_atomic is None:
                self._conn.execute(
                    "INSERT INTO escrow_verdicts VALUES(?,?,?,1,'ok',?,?,?)",
                    (bounty_id, ep_i, seeder_pubkey, voucher_ev.id, v_json, now),
                )
            return "ok", aid, v_json, new_cum

    def _bounty_spent_unlocked(self, bid: str) -> int:
        q = "SELECT amount_atomic FROM escrow_awards WHERE bounty_id=?"
        return sum(int(r[0]) for r in self._conn.execute(q, (bid,)))

    def _seeder_prev_cum_unlocked(self, bid: str, norm_seeder: str) -> int:
        q = "SELECT cumulative_atomic FROM escrow_awards WHERE bounty_id=? AND lower(seeder_evm)=lower(?)"
        return max((int(r[0]) for r in self._conn.execute(q, (bid, norm_seeder))), default=0)

    def _upsert_escrow_award_unlocked(self, rec: tuple[Any, ...], published: int) -> str:
        bid, ep, spk, seeder_evm, delta, cum, vid, v_json, ts = rec
        row = self._conn.execute(
            "SELECT award_id, amount_atomic FROM escrow_awards WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
            (bid, ep, spk),
        ).fetchone()
        if row is not None:
            aid = str(row["award_id"])
            self._conn.execute(
                "UPDATE escrow_awards SET amount_atomic=?, cumulative_atomic=?, voucher_event_id=?, voucher_json=?, created_at=? WHERE award_id=?",
                (str(int(row["amount_atomic"]) + delta), str(cum), vid, v_json, ts, aid),
            )
        else:
            aid = secrets.token_hex(16)
            self._conn.execute(
                "INSERT INTO escrow_awards VALUES(?,?,?,?,?,?,?,?,?,?)",
                (aid, bid, ep, spk, seeder_evm, str(delta), str(cum), vid, v_json, ts),
            )
        self._conn.execute(
            "INSERT OR IGNORE INTO escrow_voucher_outbox VALUES(?,?,?,?,?,?,0,'',?,?)",
            (vid, bid, seeder_evm, str(cum), v_json, published, ts, ts),
        )
        return aid

    def record_escrow_pass(
        self,
        bid: str,
        epoch: int,
        spk: str,
        seeder_evm: str,
        *,
        created_at: float | None = None,
        hydrated: bool = False,
    ) -> str:
        """Persist or idempotently hydrate a local per-epoch pass verdict (X1)."""
        norm_s = normalize_evm_address(seeder_evm, require_checksum_if_mixed=False)
        ep_i, ts = int(epoch), float(created_at) if created_at is not None else time.time()
        with self._write_tx():
            q = "SELECT 1 FROM escrow_verdicts WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?"
            if not hydrated and self._conn.execute(q, (bid, ep_i, spk)).fetchone():
                return "duplicate"
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO escrow_passes VALUES(?,?,?,?,?)",
                (bid, ep_i, spk, norm_s, ts),
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO escrow_verdicts VALUES(?,?,?,1,?,'','',?)",
                (bid, ep_i, spk, "hydrated" if hydrated else "ok", ts),
            )
            return "ok" if cur.rowcount > 0 else "duplicate"

    def list_escrow_passes(self, bounty_id: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM escrow_passes WHERE bounty_id=? ORDER BY epoch ASC, seeder_pubkey ASC"
        return [dict(r) for r in self._rows(q, (bounty_id,))]

    def commit_escrow_failing_verdict(
        self, *, bounty_id: str, epoch: int, seeder_pubkey: str, reason: str
    ) -> str:
        ep_i = int(epoch)
        with self._write_tx():
            prev = self._conn.execute(
                "SELECT passed FROM escrow_verdicts WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                (bounty_id, ep_i, seeder_pubkey),
            ).fetchone()
            if prev is not None:
                return "duplicate"
            self._conn.execute(
                "INSERT INTO escrow_verdicts("
                "bounty_id, epoch, seeder_pubkey, passed, reason, voucher_event_id, voucher_json, created_at"
                ") VALUES(?,?,?,0,?,'','',?)",
                (bounty_id, ep_i, seeder_pubkey, reason, time.time()),
            )
            return "ok"

    def list_escrow_awards(self, bounty_id: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self._rows(
                "SELECT * FROM escrow_awards WHERE bounty_id=? ORDER BY epoch ASC, created_at ASC",
                (bounty_id,),
            )
        ]

    def list_escrow_verdicts(self, bounty_id: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self._rows(
                "SELECT * FROM escrow_verdicts WHERE bounty_id=? ORDER BY epoch ASC", (bounty_id,)
            )
        ]

    def list_unpublished_vouchers(self, bounty_id: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM escrow_voucher_outbox WHERE published=0" + (
            " AND bounty_id=?" if bounty_id else ""
        )
        params = (bounty_id,) if bounty_id else ()
        return [dict(r) for r in self._rows(sql + " ORDER BY created_at ASC", params)]

    def mark_voucher_published(self, event_id: str) -> None:
        self._wexec(
            "UPDATE escrow_voucher_outbox SET published=1, last_error='', updated_at=? WHERE event_id=?",
            (time.time(), event_id),
        )

    def import_escrow_voucher(
        self,
        *,
        bounty_id: str,
        epoch: int,
        seeder_pubkey: str,
        seeder_evm: str,
        cumulative_atomic: int,
        voucher_event_id: str,
        voucher_json: str,
        created_at: float | None = None,
        allow_existing_verdict: bool = False,
    ) -> bool:
        """Idempotently hydrate a verifier's own verified relay-synced Kind 33013 voucher into SQLite."""
        ep_i = int(epoch)
        cum_i = int(cumulative_atomic)
        if ep_i < 0 or cum_i <= 0:
            raise ValueError("invalid escrow voucher epoch or cumulative_atomic")
        norm_seeder = normalize_evm_address(seeder_evm, require_checksum_if_mixed=False)
        ts = float(created_at) if created_at is not None else time.time()
        with self._write_tx():
            if (
                not allow_existing_verdict
                and self._conn.execute(
                    "SELECT 1 FROM escrow_verdicts WHERE bounty_id=? AND epoch=? AND seeder_pubkey=?",
                    (bounty_id, ep_i, seeder_pubkey),
                ).fetchone()
                is not None
            ):
                return False
            if (
                self._conn.execute(
                    "SELECT 1 FROM escrow_awards WHERE bounty_id=? AND voucher_event_id=?",
                    (bounty_id, voucher_event_id),
                ).fetchone()
                is not None
            ):
                return False
            delta = cum_i - self._seeder_prev_cum_unlocked(bounty_id, norm_seeder)
            if delta <= 0:
                return False
            self._upsert_escrow_award_unlocked(
                (
                    bounty_id,
                    ep_i,
                    seeder_pubkey,
                    norm_seeder,
                    delta,
                    cum_i,
                    voucher_event_id,
                    voucher_json,
                    ts,
                ),
                1,
            )
            if not allow_existing_verdict:
                self._conn.execute(
                    "INSERT OR IGNORE INTO escrow_verdicts VALUES(?,?,?,1,'hydrated',?,?,?)",
                    (bounty_id, ep_i, seeder_pubkey, voucher_event_id, voucher_json, ts),
                )
            return True

    def record_voucher_publish_failure(self, event_id: str, error: str) -> None:
        self._wexec(
            "UPDATE escrow_voucher_outbox SET attempts=attempts+1, last_error=?, updated_at=? WHERE event_id=?",
            (error[:256], time.time(), event_id),
        )
