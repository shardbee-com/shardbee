"""M15 Step 4: Managed donation publisher service (`shardbee-donations publish`).

Responsibilities (D1, D4, D10):
- Holds ONLY its Nostr signing key (no EVM private key).
- Watches canonical ShardBeeEscrow `BountyCreated` logs on configured chains with durable cursors,
  block hashes, confirmation depth, adaptive log chunking, and reorg rewind.
- Reconstructs deterministic D11 donation offers via direct-calldata salt fast path + candidate
  manifest scan fallback (supports EOAs, Safe, ERC-4337), retaining older revisions.
- Verifies on-chain state with `verify_escrow_onchain`, signs Kind 33005, persists exact event,
  and retries publication until relay ACK (never publishing after `end_at`).
- Manages slots (Kind 33007) for live published bounties via M14's assign-slots-only path every
  ~30 min under the Step 0 fail-closed BT egress guard.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from shardbee.bounty.awards import BountyCoordinator
from shardbee.bounty.donate_recipe import (
    DonationQuote,
    DonationRecipeError,
    build_donation_offer_draft,
    build_donation_offer_event,
    check_donation_eligibility,
    compute_donation_recipe,
    derive_donation_offer_nonce,
    donation_min_per_check_cents,
    iter_custom_donation_recipes,
    recover_donation_window,
    resolve_public_verifiers,
)
from shardbee.bounty.events import (
    BOUNTY_OFFER_SCHEMA,
    ESCROW_MODE_EVM_V1,
    BountyEventError,
    derive_escrow_salt,
    get_offer_settlement,
    verify_bounty_offer,
    verify_slot_assignment,
)
from shardbee.bounty.probe import ProbeEgressError, parse_probe_egress_config
from shardbee.cli import (
    _enrol_reachable_accepts,
    _pub_bounty,
    _reconcile_assign_only_escrow_slots,
    _sync_bounty,
    _verified_bounty,
)
from shardbee.constants import (
    KIND_BOUNTY_ACCEPT,
    KIND_BOUNTY_CHALLENGE,
    KIND_BOUNTY_SLOT,
    KIND_BOUNTY_VOUCHER,
    KIND_MANIFEST,
    NOSTR_HUB_TAG,
)
from shardbee.dataset_policy import is_dataset_repo, release_eligible
from shardbee.donations.common import (
    DEFAULT_CHAIN_CONFIRMATIONS,
    DEFAULT_PUBLISH_PACE_S,
    RelayPublishPacer,
    WorkerLock,
    resolve_torrent_meta_safe,
    write_worker_heartbeat,
)
from shardbee.evm import (
    ESCROW_DEPLOY_BLOCKS,
    PUBLIC_VERIFIER_THRESHOLD,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    SHARDBEE_ESCROW_RUNTIME_CODE_HASH,
    TOPIC_BOUNTY_CREATED_HEX,
    BountyCreatedEvent,
    PublicVerifierSpec,
    bounty_id_of_hex,
    decode_bounty_created_log,
    decode_create_bounty_calldata,
    normalize_bytes32,
    normalize_evm_address,
    resolve_token_by_address,
)
from shardbee.manifest import ManifestError, is_ext_btv1_manifest, verify_manifest_event
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.payments.escrow import (
    EscrowError,
    EscrowRpcError,
    EvmRpcClient,
    verify_escrow_onchain,
)
from shardbee.payments.ledger import PaymentLedger
from shardbee.safety import DNSResolutionError
from shardbee.store import Store

_LOG = logging.getLogger("shardbee.donations.publisher")

DEFAULT_POLL_INTERVAL_S = 15.0
DEFAULT_SLOT_INTERVAL_S = 1800.0  # 30 minutes (D4)
DEFAULT_RESYNC_COOLDOWN_S = 60.0
DEFAULT_MAX_PENDING_UNMATCHED = 500
DEFAULT_LOG_CHUNK_SIZE = 2000
DEFAULT_MAX_CHUNKS_PER_POLL = 10
DEFAULT_REORG_REWIND_BLOCKS = 16


@dataclass(frozen=True)
class PublisherConfig:
    state_dir: Path
    relays: tuple[str, ...]
    rpc_urls: dict[int, str]
    confirmations: dict[int, int]
    start_blocks: dict[int, int]
    public_verifiers: tuple[PublicVerifierSpec, ...] | None = None
    torrent_blob_dir: Path | None = None
    contract_address: str = SHARDBEE_ESCROW_CONTRACT_ADDRESS
    expected_runtime_code_hash: str | None = SHARDBEE_ESCROW_RUNTIME_CODE_HASH
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S
    slot_interval_s: float = DEFAULT_SLOT_INTERVAL_S
    resync_cooldown_s: float = DEFAULT_RESYNC_COOLDOWN_S
    max_pending_unmatched: int = DEFAULT_MAX_PENDING_UNMATCHED
    log_chunk_size: int = DEFAULT_LOG_CHUNK_SIZE
    max_chunks_per_poll: int = DEFAULT_MAX_CHUNKS_PER_POLL
    reorg_rewind_blocks: int = DEFAULT_REORG_REWIND_BLOCKS
    publish_pace_s: float = DEFAULT_PUBLISH_PACE_S
    require_bt_outgoing: bool = False
    allow_loopback: bool = False
    trusted_crawlers: frozenset[str] = frozenset()


class PublisherState:
    """Durable local SQLite state (WAL, 0600) for cursors, candidates, offers, and pending logs."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        with contextlib.suppress(OSError):
            os.chmod(self.db_path, 0o600)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS chain_cursors (
                chain_id INTEGER PRIMARY KEY,
                last_block INTEGER NOT NULL,
                last_block_hash TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS block_hashes (
                chain_id INTEGER NOT NULL,
                block_number INTEGER NOT NULL,
                block_hash TEXT NOT NULL,
                PRIMARY KEY (chain_id, block_number)
            );
            CREATE TABLE IF NOT EXISTS candidate_manifests (
                event_id TEXT PRIMARY KEY,
                repo TEXT NOT NULL,
                revision TEXT NOT NULL,
                btmh TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,
                event_json TEXT NOT NULL,
                seen_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS processed_bounties (
                chain_id INTEGER NOT NULL,
                contract TEXT NOT NULL,
                bounty_id_bytes32 TEXT NOT NULL,
                bounty_id TEXT NOT NULL,
                offer_json TEXT NOT NULL,
                start_at INTEGER NOT NULL,
                end_at INTEGER NOT NULL,
                claim_deadline INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                published_at INTEGER,
                PRIMARY KEY (chain_id, contract, bounty_id_bytes32)
            );
            CREATE TABLE IF NOT EXISTS pending_unmatched (
                chain_id INTEGER NOT NULL,
                contract TEXT NOT NULL,
                bounty_id_bytes32 TEXT NOT NULL,
                log_json TEXT NOT NULL,
                tx_salt TEXT NOT NULL DEFAULT '',
                first_seen INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (chain_id, contract, bounty_id_bytes32)
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def get_cursor(self, chain_id: int) -> tuple[int, str] | None:
        row = self.conn.execute(
            "SELECT last_block, last_block_hash FROM chain_cursors WHERE chain_id = ?",
            (int(chain_id),),
        ).fetchone()
        if row is None:
            return None
        return int(row["last_block"]), str(row["last_block_hash"])

    def set_cursor(self, chain_id: int, block_number: int, block_hash: str, *, now: int) -> None:
        norm_hash = normalize_bytes32(block_hash)
        self.conn.execute(
            """
            INSERT INTO chain_cursors(chain_id, last_block, last_block_hash, updated_at)
            VALUES(?, ?, ?, ?)
            ON CONFLICT(chain_id) DO UPDATE SET
                last_block=excluded.last_block,
                last_block_hash=excluded.last_block_hash,
                updated_at=excluded.updated_at
            """,
            (int(chain_id), int(block_number), norm_hash, int(now)),
        )
        self.conn.execute(
            """
            INSERT INTO block_hashes(chain_id, block_number, block_hash)
            VALUES(?, ?, ?)
            ON CONFLICT(chain_id, block_number) DO UPDATE SET block_hash=excluded.block_hash
            """,
            (int(chain_id), int(block_number), norm_hash),
        )
        # Keep bounded block-hash history for reorg rewind.
        self.conn.execute(
            """
            DELETE FROM block_hashes
            WHERE chain_id = ? AND block_number < ?
            """,
            (int(chain_id), max(0, int(block_number) - 512)),
        )
        self.conn.commit()

    def get_known_block_hashes(self, chain_id: int) -> list[tuple[int, str]]:
        rows = self.conn.execute(
            "SELECT block_number, block_hash FROM block_hashes WHERE chain_id = ? ORDER BY block_number DESC",
            (int(chain_id),),
        ).fetchall()
        return [(int(r["block_number"]), str(r["block_hash"])) for r in rows]

    def upsert_candidate(
        self,
        *,
        event: Event,
        repo: str,
        revision: str,
        btmh: str,
        manifest_digest: str,
        seen_at: int,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO candidate_manifests(
                event_id, repo, revision, btmh, manifest_digest, event_json, seen_at
            )
            VALUES(?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET seen_at=excluded.seen_at
            """,
            (
                event.id,
                repo,
                revision,
                btmh,
                manifest_digest,
                json.dumps(event.to_dict(), separators=(",", ":")),
                int(seen_at),
            ),
        )
        self.conn.commit()

    def iter_candidate_keys(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT event_id, repo, revision, btmh, manifest_digest
            FROM candidate_manifests
            ORDER BY seen_at DESC, event_id ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def count_candidates(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) AS n FROM candidate_manifests").fetchone()
        return int(row["n"]) if row is not None else 0

    def get_candidate(self, event_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            """
            SELECT event_id, repo, revision, btmh, manifest_digest, event_json
            FROM candidate_manifests
            WHERE event_id = ?
            """,
            (event_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def has_processed(self, chain_id: int, contract: str, bounty_id_bytes32: str) -> bool:
        row = self.conn.execute(
            """
            SELECT 1 FROM processed_bounties
            WHERE chain_id = ? AND contract = ? AND bounty_id_bytes32 = ?
            """,
            (int(chain_id), contract, bounty_id_bytes32.lower()),
        ).fetchone()
        return row is not None

    def record_processed(
        self,
        *,
        chain_id: int,
        contract: str,
        bounty_id_bytes32: str,
        bounty_id: str,
        offer_event: Event,
        start_at: int,
        end_at: int,
        claim_deadline: int,
        created_at: int,
    ) -> None:
        self.conn.execute(
            """
            INSERT OR IGNORE INTO processed_bounties(
                chain_id, contract, bounty_id_bytes32, bounty_id,
                offer_json, start_at, end_at, claim_deadline, created_at
            )
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(chain_id),
                contract,
                bounty_id_bytes32.lower(),
                bounty_id,
                json.dumps(offer_event.to_dict(), separators=(",", ":")),
                int(start_at),
                int(end_at),
                int(claim_deadline),
                int(created_at),
            ),
        )
        self.conn.commit()

    def mark_published(
        self, chain_id: int, contract: str, bounty_id_bytes32: str, *, published_at: int
    ) -> None:
        self.conn.execute(
            """
            UPDATE processed_bounties
            SET published_at = ?
            WHERE chain_id = ? AND contract = ? AND bounty_id_bytes32 = ?
            """,
            (int(published_at), int(chain_id), contract, bounty_id_bytes32.lower()),
        )
        self.conn.commit()

    def list_unpublished(self, *, now: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM processed_bounties
            WHERE published_at IS NULL AND end_at > ?
            ORDER BY created_at ASC
            """,
            (int(now),),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_live_for_slots(self, *, now: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM processed_bounties
            WHERE published_at IS NOT NULL AND start_at <= ? AND end_at > ?
            ORDER BY start_at ASC
            """,
            (int(now), int(now)),
        ).fetchall()
        return [dict(r) for r in rows]

    def count_live_published(self, *, now: int) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM processed_bounties WHERE published_at IS NOT NULL AND claim_deadline > ?",
            (int(now),),
        ).fetchone()
        return int(row["n"]) if row is not None else 0

    def upsert_pending_unmatched(
        self,
        *,
        chain_id: int,
        contract: str,
        bounty_id_bytes32: str,
        log_dict: dict[str, Any],
        tx_salt: str,
        now: int,
        expires_at: int,
        max_rows: int,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO pending_unmatched(
                chain_id, contract, bounty_id_bytes32, log_json, tx_salt,
                first_seen, expires_at
            )
            VALUES(?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(chain_id, contract, bounty_id_bytes32) DO UPDATE SET
                tx_salt=CASE WHEN pending_unmatched.tx_salt = '' THEN excluded.tx_salt ELSE pending_unmatched.tx_salt END
            """,
            (
                int(chain_id),
                contract,
                bounty_id_bytes32.lower(),
                json.dumps(log_dict, separators=(",", ":")),
                tx_salt,
                int(now),
                int(expires_at),
            ),
        )
        # Prune expired and enforce strict table bound.
        self.conn.execute("DELETE FROM pending_unmatched WHERE expires_at <= ?", (int(now),))
        row = self.conn.execute("SELECT COUNT(*) AS n FROM pending_unmatched").fetchone()
        count = int(row["n"]) if row is not None else 0
        if count > max_rows:
            excess = count - max_rows
            self.conn.execute(
                """
                DELETE FROM pending_unmatched
                WHERE rowid IN (
                    SELECT rowid FROM pending_unmatched ORDER BY first_seen ASC LIMIT ?
                )
                """,
                (excess,),
            )
        self.conn.commit()

    def remove_pending_unmatched(
        self, chain_id: int, contract: str, bounty_id_bytes32: str
    ) -> None:
        self.conn.execute(
            """
            DELETE FROM pending_unmatched
            WHERE chain_id = ? AND contract = ? AND bounty_id_bytes32 = ?
            """,
            (int(chain_id), contract, bounty_id_bytes32.lower()),
        )
        self.conn.commit()

    def list_pending_unmatched(self, *, chain_id: int, now: int) -> list[dict[str, Any]]:
        self.conn.execute("DELETE FROM pending_unmatched WHERE expires_at <= ?", (int(now),))
        self.conn.commit()
        rows = self.conn.execute(
            """
            SELECT * FROM pending_unmatched
            WHERE chain_id = ? AND expires_at > ?
            ORDER BY first_seen ASC
            """,
            (int(chain_id), int(now)),
        ).fetchall()
        return [dict(r) for r in rows]


class DonationPublisher:
    """Managed donation publisher service (Nostr key only; no EVM key)."""

    def __init__(
        self,
        publisher_key: KeyPair,
        config: PublisherConfig,
        *,
        rpc_factory: Callable[[int, str], EvmRpcClient] | None = None,
        clock: Callable[[], int] | None = None,
        pacer: RelayPublishPacer | None = None,
    ) -> None:
        # Fail-closed startup egress check (D4 / Step 0).
        parse_probe_egress_config(
            require_outgoing=config.require_bt_outgoing,
            verify_bind=True,
        )
        self.publisher_key = publisher_key
        self.config = config
        self.public_verifiers = resolve_public_verifiers(override=config.public_verifiers)
        self._offer_verifiers = [
            {"address": v.address, "nostr_pubkey": v.nostr_pubkey} for v in self.public_verifiers
        ]
        self._expected_verifier_addrs = tuple(v.address.lower() for v in self.public_verifiers)
        self._contract = normalize_evm_address(
            config.contract_address, require_checksum_if_mixed=False
        )
        self._clock = clock or (lambda: int(time.time()))
        self._rpc_factory = rpc_factory or (
            lambda _cid, url: EvmRpcClient(url, allow_loopback=config.allow_loopback)
        )
        self._pacer = pacer or RelayPublishPacer(config.publish_pace_s)
        self._last_manifest_sync = 0
        self._last_slot_reconcile = 0
        self._chain_rr_idx = 0
        self._manifest_backfill: dict[str, Any] = {}
        self._custom_scan_misses: dict[tuple[int, str], int] = {}

        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        self._lock = WorkerLock(self.config.state_dir / "publisher.lock")
        self._lock.acquire()
        self.state = PublisherState(self.config.state_dir / "publisher.sqlite3")
        self.store = Store(self.config.state_dir / "publisher_store.sqlite3")
        self.ledger = PaymentLedger(self.config.state_dir / "publisher_ledger.sqlite3")
        write_worker_heartbeat(self.config.state_dir)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.ledger.close()
        with contextlib.suppress(Exception):
            self.store.close()
        with contextlib.suppress(Exception):
            self.state.close()
        self._lock.release()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def register_manifest_event(
        self,
        ev: Event,
        *,
        torrent_bytes: bytes | None = None,
        now: int | None = None,
    ) -> bool:
        """Verify and ingest a candidate manifest event if donation-eligible."""
        try:
            body = verify_manifest_event(ev)
        except ManifestError:
            return False
        if is_ext_btv1_manifest(body):
            return False
        ok_ds, _ = release_eligible(body, ev.pubkey, trusted_crawlers=self.config.trusted_crawlers)
        if not ok_ds:
            return False
        resolved = resolve_torrent_meta_safe(
            body,
            store=self.store,
            torrent_blob_dir=self.config.torrent_blob_dir,
            fallback_bytes=torrent_bytes,
        )
        if resolved is None:
            return False
        meta, raw_t = resolved
        elig = check_donation_eligibility(
            body,
            manifest_event_id=ev.id,
            meta=meta,
            manifest_pubkey=ev.pubkey,
            trusted_crawlers=self.config.trusted_crawlers,
        )
        if not elig.eligible:
            return False
        ts = self._clock() if now is None else int(now)
        self.state.upsert_candidate(
            event=ev,
            repo=elig.repo,
            revision=elig.revision,
            btmh=elig.btmh,
            manifest_digest=elig.manifest_digest,
            seen_at=ts,
        )
        self.store.put_torrent_blob(raw_t, elig.btmh)
        return True

    async def sync_candidate_manifests(
        self,
        *,
        force: bool = False,
        pool: RelayPool | None = None,
        now: int | None = None,
    ) -> int:
        """Sync all donation-eligible manifests from configured relays (retaining older revisions)."""
        cur_now = self._clock() if now is None else int(now)
        if not force and (cur_now - self._last_manifest_sync) < self.config.resync_cooldown_s:
            return 0
        if not self.config.relays:
            self._last_manifest_sync = cur_now
            return 0

        added = 0
        async with contextlib.AsyncExitStack() as stack:
            rp = pool
            if rp is None:
                rp = await stack.enter_async_context(
                    RelayPool(
                        list(self.config.relays),
                        timeout=5.0,
                        allow_loopback=self.config.allow_loopback,
                    )
                )
            events = await rp.query_paginated(
                {"kinds": [KIND_MANIFEST], "#t": [NOSTR_HUB_TAG]},
                limit=200,
                max_pages=20,
                backfill_cursors=self._manifest_backfill,
            )
            for ev in events:
                if self.register_manifest_event(ev, now=cur_now):
                    added += 1
        self._last_manifest_sync = cur_now
        return added

    def _match_candidates(
        self,
        *,
        chain_id: int,
        ev_log: BountyCreatedEvent,
        token_symbol: str,
        token_address: str,
        token_ticker: str,
        recipe: Any,
        start_at: int,
        end_at: int,
        tx_salt: str = "",
        custom: tuple[int, int] | None = None,
    ) -> list[tuple[dict[str, Any], Event, dict[str, Any], DonationQuote]]:
        """Match candidates using lightweight salt/bountyIdOf comparison before building full quote."""
        matches: list[tuple[dict[str, Any], Event, dict[str, Any], DonationQuote]] = []
        target_bid32 = ev_log.bounty_id_bytes32.lower()
        target_salt = tx_salt.lower() if tx_salt else ""
        norm_sponsor = normalize_evm_address(ev_log.sponsor)
        base_settlement: dict[str, Any] = {
            "mode": ESCROW_MODE_EVM_V1,
            "chain_id": int(chain_id),
            "contract": self._contract,
            "token": token_address,
            "sponsor_address": norm_sponsor,
            "verifiers": self._offer_verifiers,
            "threshold": PUBLIC_VERIFIER_THRESHOLD,
            "claim_deadline": int(ev_log.claim_deadline),
        }
        base_terms: dict[str, Any] = {
            "schema": BOUNTY_OFFER_SCHEMA,
            "chain_asset": token_ticker,
            "amount_per_epoch": recipe.amount_per_epoch,
            "max_slots": int(recipe.max_slots),
            "budget": recipe.budget,
            "epoch_length_s": int(recipe.epoch_length_s),
            "challenge_deadline_s": int(recipe.challenge_deadline_s),
            "k_blocks": int(recipe.k_blocks),
            "start_at": int(start_at),
            "end_at": int(end_at),
        }
        for row in self.state.iter_candidate_keys():
            ev_id = str(row["event_id"])
            try:
                offer_nonce = derive_donation_offer_nonce(ev_id, version=recipe.version)
                terms = {
                    **base_terms,
                    "manifest_digest": str(row["manifest_digest"]),
                    "manifest_event_id": ev_id,
                    "repo": str(row["repo"]),
                    "revision": str(row["revision"]),
                    "btmh": str(row["btmh"]),
                    "settlement": {**base_settlement, "offer_nonce": offer_nonce},
                }
                salt_0x = "0x" + derive_escrow_salt(self.publisher_key.pubkey_hex, terms)
            except (DonationRecipeError, BountyEventError, ValueError, KeyError):
                continue
            if target_salt and salt_0x.lower() != target_salt:
                continue
            if bounty_id_of_hex(norm_sponsor, salt_0x).lower() != target_bid32:
                continue

            full_row = self.state.get_candidate(ev_id)
            if full_row is None:
                continue
            try:
                m_ev = Event.from_dict(json.loads(str(full_row["event_json"])))
                m_body = json.loads(m_ev.content)
                ok_ds, _ = release_eligible(
                    m_body, m_ev.pubkey, trusted_crawlers=self.config.trusted_crawlers
                )
                if not ok_ds:
                    continue
                quote = build_donation_offer_draft(
                    publisher_pubkey=self.publisher_key.pubkey_hex,
                    manifest_body=m_body,
                    manifest_event_id=m_ev.id,
                    sponsor_address=ev_log.sponsor,
                    chain_id=chain_id,
                    token=token_symbol,
                    amount_or_atomic=ev_log.amount,
                    start_at=start_at,
                    verifiers=self._offer_verifiers,
                    threshold=PUBLIC_VERIFIER_THRESHOLD,
                    contract=self._contract,
                    check_eligibility=False,
                    slots=custom[0] if custom is not None else None,
                    days=custom[1] if custom is not None else None,
                    manifest_pubkey=m_ev.pubkey,
                    trusted_crawlers=self.config.trusted_crawlers,
                )
            except (DonationRecipeError, BountyEventError, ValueError, KeyError):
                continue
            if quote.bounty_id_bytes32.lower() == target_bid32:
                matches.append((full_row, m_ev, m_body, quote))
        return matches

    def _match_donation(
        self,
        *,
        chain_id: int,
        ev_log: BountyCreatedEvent,
        tok: Any,
        recipe: Any,
        start_at: int,
        end_at: int,
        tx_salt: str,
    ) -> list[tuple[dict[str, Any], Event, dict[str, Any], DonationQuote]]:
        common: dict[str, Any] = {
            "chain_id": chain_id,
            "ev_log": ev_log,
            "token_symbol": tok.symbol,
            "token_address": tok.address,
            "token_ticker": tok.ticker,
            "tx_salt": tx_salt,
        }

        # Phase 1: default tier. Same cost and result as today.
        matches = self._match_candidates(**common, recipe=recipe, start_at=start_at, end_at=end_at)
        if matches:
            return matches

        # Phase 2: the rest of the menu, once per candidate count.
        key = (chain_id, ev_log.bounty_id_bytes32.lower())
        n = self.state.count_candidates()
        if self._custom_scan_misses.get(key) == n:
            return []
        for custom in iter_custom_donation_recipes(
            ev_log.amount,
            decimals=tok.decimals,
            min_per_check_cents=donation_min_per_check_cents(chain_id),
        ):
            try:
                c_start, c_end = recover_donation_window(ev_log.claim_deadline, custom)
            except DonationRecipeError:
                continue
            matches = self._match_candidates(
                **common,
                recipe=custom,
                start_at=c_start,
                end_at=c_end,
                custom=(custom.max_slots, custom.duration_s // 86400),
            )
            if matches:
                self._custom_scan_misses.pop(key, None)
                return matches
        if len(self._custom_scan_misses) >= self.config.max_pending_unmatched:
            self._custom_scan_misses.clear()
        self._custom_scan_misses[key] = n
        return []

    async def _publish_offer_event(
        self,
        *,
        chain_id: int,
        contract: str,
        bounty_id_bytes32: str,
        offer_ev: Event,
        now: int,
        pool: RelayPool | None = None,
    ) -> bool:
        if not self.config.relays:
            return False
        await self._pacer.wait_turn()
        try:
            acked = await _pub_bounty(
                list(self.config.relays),
                [offer_ev],
                allow_loopback=self.config.allow_loopback,
                pool=pool,
                timeout=5.0,
            )
        except Exception as exc:  # noqa: BLE001
            _LOG.warning(
                "offer publish failed for chain=%s bounty=%s: %s",
                chain_id,
                bounty_id_bytes32,
                exc,
            )
            return False
        if acked.get(offer_ev.id):
            self.state.mark_published(chain_id, contract, bounty_id_bytes32, published_at=now)
            return True
        _LOG.warning(
            "offer publish got no relay ack for chain=%s bounty=%s",
            chain_id,
            bounty_id_bytes32,
        )
        return False

    async def _process_log(
        self,
        chain_id: int,
        rpc: EvmRpcClient,
        raw_log: dict[str, Any],
        *,
        now: int,
        pool: RelayPool | None = None,
        allow_resync: bool = True,
        cached_tx_salt: str = "",
    ) -> str:
        """Process one confirmed BountyCreated log. Returns status label."""
        try:
            ev_log = decode_bounty_created_log(raw_log)
        except (ValueError, TypeError) as exc:
            _LOG.warning("skipping malformed BountyCreated log on chain %s: %s", chain_id, exc)
            return "malformed"

        contract = ev_log.contract or self._contract
        if contract.lower() != self._contract.lower():
            return "ignored_contract"
        if self.state.has_processed(chain_id, self._contract, ev_log.bounty_id_bytes32):
            self.state.remove_pending_unmatched(chain_id, self._contract, ev_log.bounty_id_bytes32)
            return "duplicate"
        if (
            ev_log.threshold != PUBLIC_VERIFIER_THRESHOLD
            or tuple(v.lower() for v in ev_log.verifiers) != self._expected_verifier_addrs
        ):
            return "ignored_verifiers"

        tok = resolve_token_by_address(chain_id, ev_log.token)
        if tok is None:
            return "ignored_token"
        try:
            recipe = compute_donation_recipe(ev_log.amount, decimals=tok.decimals)
            start_at, end_at = recover_donation_window(ev_log.claim_deadline, recipe)
        except DonationRecipeError:
            return "ignored_recipe"

        # Late publication allowed while window is open; NEVER after end_at (D1).
        if now >= end_at:
            self.state.remove_pending_unmatched(chain_id, self._contract, ev_log.bounty_id_bytes32)
            return "expired_window"

        # Fast path: read salt from direct createBounty tx calldata when available.
        tx_salt = cached_tx_salt
        if not tx_salt and ev_log.tx_hash:
            with contextlib.suppress(EscrowError, ValueError):
                tx = await rpc.eth_get_transaction_by_hash(ev_log.tx_hash)
                if tx is not None:
                    tx_to = str(tx.get("to") or "")
                    if tx_to.lower() == self._contract.lower():
                        decoded = decode_create_bounty_calldata(str(tx.get("input") or ""))
                        if (
                            decoded is not None
                            and bounty_id_of_hex(ev_log.sponsor, decoded.salt).lower()
                            == ev_log.bounty_id_bytes32.lower()
                        ):
                            tx_salt = decoded.salt

        matches = self._match_donation(
            chain_id=chain_id,
            ev_log=ev_log,
            tok=tok,
            recipe=recipe,
            start_at=start_at,
            end_at=end_at,
            tx_salt=tx_salt,
        )
        if not matches and allow_resync:
            added = await self.sync_candidate_manifests(force=False, pool=pool, now=now)
            if added > 0:
                matches = self._match_donation(
                    chain_id=chain_id,
                    ev_log=ev_log,
                    tok=tok,
                    recipe=recipe,
                    start_at=start_at,
                    end_at=end_at,
                    tx_salt=tx_salt,
                )

        if len(matches) == 0:
            self.state.upsert_pending_unmatched(
                chain_id=chain_id,
                contract=self._contract,
                bounty_id_bytes32=ev_log.bounty_id_bytes32,
                log_dict=raw_log,
                tx_salt=tx_salt,
                now=now,
                expires_at=end_at,
                max_rows=self.config.max_pending_unmatched,
            )
            return "pending_unmatched"

        if len(matches) > 1:
            _LOG.error(
                "ambiguous match (%d candidates) for chain=%s bounty=%s; refusing to publish",
                len(matches),
                chain_id,
                ev_log.bounty_id_bytes32,
            )
            return "ambiguous"

        _cand_row, m_ev, m_body, quote = matches[0]
        try:
            await verify_escrow_onchain(
                rpc,
                expected_chain_id=chain_id,
                contract=self._contract,
                bounty_id_bytes32=quote.bounty_id_bytes32,
                expected_sponsor=ev_log.sponsor,
                expected_token=tok.address,
                expected_amount=ev_log.amount,
                expected_claim_deadline=ev_log.claim_deadline,
                expected_verifiers=[v.address for v in self.public_verifiers],
                expected_threshold=PUBLIC_VERIFIER_THRESHOLD,
                expected_runtime_code_hash=self.config.expected_runtime_code_hash,
                require_remaining=False,
            )
        except (EscrowRpcError, DNSResolutionError) as exc:
            _LOG.warning(
                "transient RPC error verifying chain=%s bounty=%s (will retry): %s",
                chain_id,
                quote.bounty_id_bytes32,
                exc,
            )
            self.state.upsert_pending_unmatched(
                chain_id=chain_id,
                contract=self._contract,
                bounty_id_bytes32=ev_log.bounty_id_bytes32,
                log_dict=raw_log,
                tx_salt=tx_salt,
                now=now,
                expires_at=end_at,
                max_rows=self.config.max_pending_unmatched,
            )
            return "rpc_retry"
        except (EscrowError, ValueError) as exc:
            _LOG.warning(
                "verify_escrow_onchain failed for chain=%s bounty=%s: %s",
                chain_id,
                quote.bounty_id_bytes32,
                exc,
            )
            self.state.remove_pending_unmatched(chain_id, self._contract, ev_log.bounty_id_bytes32)
            return "verify_failed"

        ok_ds, _ = release_eligible(
            m_body, m_ev.pubkey, trusted_crawlers=self.config.trusted_crawlers
        )
        if not ok_ds:
            self.state.remove_pending_unmatched(chain_id, self._contract, ev_log.bounty_id_bytes32)
            return "ineligible_dataset"

        offer_ts = now
        offer_ev = build_donation_offer_event(self.publisher_key, quote, created_at=offer_ts)
        verify_bounty_offer(offer_ev, expected_pubkey=self.publisher_key.pubkey_hex)

        self.state.record_processed(
            chain_id=chain_id,
            contract=self._contract,
            bounty_id_bytes32=quote.bounty_id_bytes32,
            bounty_id=quote.bounty_id,
            offer_event=offer_ev,
            start_at=quote.start_at,
            end_at=quote.end_at,
            claim_deadline=ev_log.claim_deadline,
            created_at=offer_ts,
        )
        self.state.remove_pending_unmatched(chain_id, self._contract, ev_log.bounty_id_bytes32)
        self.store.save_bounty_manifest(
            quote.offer_body["manifest_digest"],
            quote.offer_body["btmh"],
            m_ev,
            m_body,
            replace=True,
        )
        self.store.upsert_bounty_event(offer_ev, quote.bounty_id)

        ok = await self._publish_offer_event(
            chain_id=chain_id,
            contract=self._contract,
            bounty_id_bytes32=quote.bounty_id_bytes32,
            offer_ev=offer_ev,
            now=now,
            pool=pool,
        )
        return "published" if ok else "queued_retry"

    async def _resolve_scan_start(
        self,
        chain_id: int,
        rpc: EvmRpcClient,
        *,
        safe_head: int,
    ) -> tuple[int, bool]:
        """Resolve starting block for poll, handling reorg rewind when cursor block hash changed."""
        default_start = int(
            self.config.start_blocks.get(chain_id, ESCROW_DEPLOY_BLOCKS.get(chain_id, 0))
        )
        cur = self.state.get_cursor(chain_id)
        if cur is None:
            return max(0, default_start), False
        last_block, last_hash = cur
        if last_block > safe_head:
            # Chain head moved backwards (reorg deeper than safe_head).
            rewind = max(default_start, safe_head - self.config.reorg_rewind_blocks)
            _LOG.warning(
                "chain %s safe_head %d < cursor %d; rewinding to block %d",
                chain_id,
                safe_head,
                last_block,
                rewind,
            )
            return rewind, True
        blk = await rpc.eth_get_block_by_number(hex(last_block))
        actual_hash = normalize_bytes32(str(blk.get("hash") or ""))
        if actual_hash == last_hash:
            return last_block + 1, False

        # Reorg detected: walk stored history to find common ancestor, else rewind fixed depth.
        _LOG.warning(
            "reorg detected on chain %s at block %d (stored=%s actual=%s)",
            chain_id,
            last_block,
            last_hash,
            actual_hash,
        )
        for hist_num, hist_hash in self.state.get_known_block_hashes(chain_id):
            if hist_num >= last_block or hist_num > safe_head:
                continue
            with contextlib.suppress(EscrowError, ValueError):
                hblk = await rpc.eth_get_block_by_number(hex(hist_num))
                if normalize_bytes32(str(hblk.get("hash") or "")) == hist_hash:
                    return hist_num + 1, True
        rewind = max(default_start, last_block - self.config.reorg_rewind_blocks)
        return rewind, True

    async def poll_chain(
        self,
        chain_id: int,
        *,
        now: int | None = None,
        pool: RelayPool | None = None,
    ) -> dict[str, Any]:
        """Poll one chain up to head - confirmations, process logs, retry pending & unpublished."""
        cur_now = self._clock() if now is None else int(now)
        rpc_url = self.config.rpc_urls.get(chain_id)
        if not rpc_url:
            raise ValueError(f"no RPC URL configured for chain {chain_id}")
        rpc = self._rpc_factory(chain_id, rpc_url)
        actual_cid = await rpc.eth_chain_id()
        if actual_cid != chain_id:
            raise ValueError(f"RPC chain_id mismatch: expected {chain_id}, got {actual_cid}")

        confirmations = int(
            self.config.confirmations.get(chain_id, DEFAULT_CHAIN_CONFIRMATIONS.get(chain_id, 10))
        )
        head = await rpc.eth_block_number()
        safe_head = head - confirmations
        counts: dict[str, int] = {}
        rewound = False

        caught_up = True
        scanned_to: int | None = None
        just_queued: set[str] = set()
        if safe_head >= 0:
            from_block, rewound = await self._resolve_scan_start(chain_id, rpc, safe_head=safe_head)
            if from_block <= safe_head:
                chunk_size = max(1, int(self.config.log_chunk_size))
                max_chunks = max(1, int(self.config.max_chunks_per_poll))
                cur_block = from_block
                chunks_done = 0
                while cur_block <= safe_head and chunks_done < max_chunks:
                    chunk_end = min(safe_head, cur_block + chunk_size - 1)
                    # Read safe chunk block hash BEFORE eth_getLogs so cursor hash & logs stay consistent.
                    chunk_blk = await rpc.eth_get_block_by_number(hex(chunk_end))
                    chunk_hash = normalize_bytes32(str(chunk_blk.get("hash") or ""))
                    logs = await rpc.eth_get_logs_chunked(
                        address=self._contract,
                        topics=[TOPIC_BOUNTY_CREATED_HEX],
                        from_block=cur_block,
                        to_block=chunk_end,
                        max_range=chunk_size,
                    )
                    for raw_log in logs:
                        status = await self._process_log(
                            chain_id, rpc, raw_log, now=cur_now, pool=pool
                        )
                        counts[status] = counts.get(status, 0) + 1
                        if status in ("pending_unmatched", "rpc_retry"):
                            topics = raw_log.get("topics") or []
                            if len(topics) >= 2:
                                just_queued.add(str(topics[1]).lower())
                    self.state.set_cursor(chain_id, chunk_end, chunk_hash, now=cur_now)
                    write_worker_heartbeat(self.config.state_dir)
                    scanned_to = chunk_end
                    cur_block = chunk_end + 1
                    chunks_done += 1
                caught_up = cur_block > safe_head
            elif self.state.get_cursor(chain_id) is not None:
                safe_blk = await rpc.eth_get_block_by_number(hex(safe_head))
                safe_hash = normalize_bytes32(str(safe_blk.get("hash") or ""))
                self.state.set_cursor(chain_id, safe_head, safe_hash, now=cur_now)
                scanned_to = safe_head

        # Retry pending unmatched / transient-RPC logs (skipping rows queued during this poll).
        pending_rows = [
            prow
            for prow in self.state.list_pending_unmatched(chain_id=chain_id, now=cur_now)
            if str(prow["bounty_id_bytes32"]).lower() not in just_queued
        ]
        if pending_rows:
            await self.sync_candidate_manifests(force=False, pool=pool, now=cur_now)
            for prow in pending_rows:
                raw_log = json.loads(str(prow["log_json"]))
                status = await self._process_log(
                    chain_id,
                    rpc,
                    raw_log,
                    now=cur_now,
                    pool=pool,
                    allow_resync=False,
                    cached_tx_salt=str(prow["tx_salt"] or ""),
                )
                counts[f"pending_{status}"] = counts.get(f"pending_{status}", 0) + 1

        # Retry unpublished persisted offers while window is open.
        retried_ok = 0
        for urow in self.state.list_unpublished(now=cur_now):
            if int(urow["chain_id"]) != chain_id:
                continue
            offer_ev = Event.from_dict(json.loads(str(urow["offer_json"])))
            try:
                u_offer = verify_bounty_offer(
                    offer_ev, expected_pubkey=self.publisher_key.pubkey_hex
                )
            except BountyEventError:
                continue
            if not self._offer_dataset_eligible(u_offer):
                continue
            if await self._publish_offer_event(
                chain_id=chain_id,
                contract=str(urow["contract"]),
                bounty_id_bytes32=str(urow["bounty_id_bytes32"]),
                offer_ev=offer_ev,
                now=cur_now,
                pool=pool,
            ):
                retried_ok += 1
        if retried_ok:
            counts["retried_published"] = retried_ok

        return {
            "chain_id": chain_id,
            "head": head,
            "safe_head": safe_head,
            "scanned_to": scanned_to,
            "caught_up": caught_up,
            "rewound": rewound,
            "counts": counts,
            "live_published": self.state.count_live_published(now=cur_now),
        }

    def _offer_dataset_eligible(self, offer: dict[str, Any]) -> bool:
        snap = self.store.get_bounty_manifest(str(offer.get("manifest_digest") or ""))
        if snap is not None:
            m_ev, m_body = snap
            ok, _ = release_eligible(
                m_body, m_ev.pubkey, trusted_crawlers=self.config.trusted_crawlers
            )
            return ok
        return not is_dataset_repo(offer.get("repo"))

    async def reconcile_live_slots(
        self,
        *,
        now: int | None = None,
        pool: RelayPool | None = None,
    ) -> list[dict[str, Any]]:
        """Run assign-slots-only reconciliation for all live managed bounties (D4)."""
        cur_now = self._clock() if now is None else int(now)
        live_rows = self.state.list_live_for_slots(now=cur_now)
        if not live_rows:
            self._last_slot_reconcile = cur_now
            return []

        reports: list[dict[str, Any]] = []
        async with contextlib.AsyncExitStack() as stack:
            rp = pool
            if rp is None and self.config.relays:
                rp = await stack.enter_async_context(
                    RelayPool(
                        list(self.config.relays),
                        timeout=5.0,
                        allow_loopback=self.config.allow_loopback,
                    )
                )
            for row in live_rows:
                bid = str(row["bounty_id"])
                offer_ev = Event.from_dict(json.loads(str(row["offer_json"])))
                offer = verify_bounty_offer(offer_ev, expected_pubkey=self.publisher_key.pubkey_hex)
                esc = get_offer_settlement(offer)
                if esc is None:
                    continue
                self.store.upsert_bounty_event(offer_ev, bid)
                snap = self.store.get_bounty_manifest(str(offer["manifest_digest"]))
                if snap is None:
                    _LOG.warning("missing manifest snapshot for live bounty %s", bid)
                    continue
                m_ev, m_body = snap
                ok_ds, _ = release_eligible(
                    m_body, m_ev.pubkey, trusted_crawlers=self.config.trusted_crawlers
                )
                if not ok_ds:
                    continue
                resolved = resolve_torrent_meta_safe(
                    m_body,
                    store=self.store,
                    torrent_blob_dir=self.config.torrent_blob_dir,
                )
                if resolved is None:
                    _LOG.warning("missing local torrent meta for live bounty %s", bid)
                    continue
                meta, _raw_t = resolved

                sync_st: dict[str, Any] = {}
                synced_slot_ids: set[str] = set()
                if self.config.relays:
                    synced_evs = await _sync_bounty(
                        self.store,
                        list(self.config.relays),
                        [
                            KIND_BOUNTY_ACCEPT,
                            KIND_BOUNTY_SLOT,
                            KIND_BOUNTY_CHALLENGE,
                            KIND_BOUNTY_VOUCHER,
                        ],
                        bounty_id=bid,
                        allow_loopback=self.config.allow_loopback,
                        page=True,
                        status_out=sync_st,
                        pool=rp,
                        timeout=5.0,
                    )
                    synced_slot_ids = {ev.id for ev in synced_evs if ev.kind == KIND_BOUNTY_SLOT}

                coord = BountyCoordinator(
                    self.publisher_key,
                    offer_ev,
                    meta=meta,
                    manifest_body=m_body,
                    allow_loopback=self.config.allow_loopback,
                    ledger=self.ledger,
                    signer_key=self.publisher_key,
                    sponsor_pubkey=self.publisher_key.pubkey_hex,
                    verifier_evm_privkey=None,  # Publisher NEVER holds an EVM key.
                )
                epoch = coord.epoch_for_time(cur_now)
                acc_events_all = list(
                    reversed(self.store.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_ACCEPT))
                )
                acc_by_id = {e.id: e for e in acc_events_all}
                acc_by_pk = {e.pubkey: e for e in acc_events_all}
                for slot_ev, sl_d in _verified_bounty(
                    self.store,
                    KIND_BOUNTY_SLOT,
                    lambda e, expected_pubkey=None, _offer=offer: verify_slot_assignment(
                        e, expected_pubkey=expected_pubkey, offer=_offer
                    ),
                    bounty_id=bid,
                    expected_pk=self.publisher_key.pubkey_hex,
                ):
                    with contextlib.suppress(Exception):
                        coord.restore_slot(
                            slot_ev,
                            acc_by_id.get(sl_d["accept_event_id"])
                            or acc_by_pk.get(sl_d["seeder_pubkey"]),
                            epoch=epoch,
                            slot_published=slot_ev.id in synced_slot_ids,
                        )

                try:
                    newly_enrolled = await _enrol_reachable_accepts(
                        self.store,
                        self.ledger,
                        coord,
                        acc_events_all,
                        offer=offer,
                        epoch=epoch,
                        allow_loopback=self.config.allow_loopback,
                    )
                    clean_sync = (not self.config.relays) or (
                        sync_st.get("complete_relays", 0) > 0
                        and not sync_st.get("truncated", False)
                    )
                    revoked: list[str] = []
                    if clean_sync:
                        revoked = await _reconcile_assign_only_escrow_slots(
                            self.store,
                            self.ledger,
                            coord,
                            offer=offer,
                            esc=esc,
                            epoch=epoch,
                            now=cur_now,
                            allow_loopback=self.config.allow_loopback,
                            skip_spks=newly_enrolled,
                        )
                except ProbeEgressError as exc:
                    _LOG.critical(
                        "BT egress violation during slot reconciliation; pausing pass without recording misses: %s",
                        exc,
                    )
                    reports.append({"bounty_id": bid, "egress_error": str(exc)})
                    break

                # Flush unpublished Kind 33007 slot events under relay pacing.
                published_slots: list[str] = []
                pending_slots: list[str] = []
                for unpub in self.ledger.list_unpublished_bounty_slots(bid):
                    raw_sl = unpub.get("slot_event_json")
                    if not raw_sl:
                        continue
                    ev_sl = Event.from_dict(json.loads(str(raw_sl)))
                    self.store.upsert_bounty_event(ev_sl, bid)
                    if self.config.relays:
                        await self._pacer.wait_turn()
                        ack_m = await _pub_bounty(
                            list(self.config.relays),
                            [ev_sl],
                            allow_loopback=self.config.allow_loopback,
                            pool=rp,
                            timeout=5.0,
                        )
                        if ack_m.get(ev_sl.id):
                            self.ledger.mark_bounty_slot_published(
                                bid, str(unpub["seeder_pubkey"]), event_id=ev_sl.id
                            )
                            published_slots.append(ev_sl.id)
                        else:
                            pending_slots.append(ev_sl.id)
                    else:
                        pending_slots.append(ev_sl.id)

                reports.append(
                    {
                        "bounty_id": bid,
                        "epoch": epoch,
                        "slots": len(coord.slots),
                        "newly_enrolled": sorted(newly_enrolled),
                        "slots_revoked": revoked,
                        "slots_published": published_slots,
                        "slots_pending": pending_slots,
                    }
                )
        self._last_slot_reconcile = cur_now
        return reports

    async def run_once(
        self,
        *,
        now: int | None = None,
        reconcile_slots: bool = True,
        force_manifest_sync: bool = False,
    ) -> dict[str, Any]:
        """Run one complete publisher cycle: manifest sync, chain polls, optional slot reconciliation."""
        cur_now = self._clock() if now is None else int(now)
        async with contextlib.AsyncExitStack() as stack:
            rp = (
                await stack.enter_async_context(
                    RelayPool(
                        list(self.config.relays),
                        timeout=5.0,
                        allow_loopback=self.config.allow_loopback,
                    )
                )
                if self.config.relays
                else None
            )
            manifests_added = await self.sync_candidate_manifests(
                force=force_manifest_sync or self._last_manifest_sync == 0,
                pool=rp,
                now=cur_now,
            )
            chain_results: dict[int, Any] = {}
            chain_ids = sorted(self.config.rpc_urls)
            if chain_ids:
                rot = self._chain_rr_idx % len(chain_ids)
                ordered_cids = chain_ids[rot:] + chain_ids[:rot]
                self._chain_rr_idx = (rot + 1) % len(chain_ids)
            else:
                ordered_cids = []
            for cid in ordered_cids:
                try:
                    chain_results[cid] = await self.poll_chain(cid, now=cur_now, pool=rp)
                except Exception as exc:  # noqa: BLE001
                    _LOG.error("chain %s poll error: %s", cid, exc)
                    chain_results[cid] = {"error": str(exc)}
                write_worker_heartbeat(self.config.state_dir)
            slot_reports: list[dict[str, Any]] = []
            if reconcile_slots:
                slot_reports = await self.reconcile_live_slots(now=cur_now, pool=rp)
        write_worker_heartbeat(self.config.state_dir)
        return {
            "manifests_added": manifests_added,
            "chains": chain_results,
            "slots": slot_reports,
        }

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            cur_now = self._clock()
            due_slots = (cur_now - self._last_slot_reconcile) >= self.config.slot_interval_s
            try:
                await self.run_once(now=cur_now, reconcile_slots=due_slots)
            except Exception as exc:  # noqa: BLE001
                _LOG.exception("publisher cycle failed: %s", exc)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=max(0.5, self.config.poll_interval_s))
