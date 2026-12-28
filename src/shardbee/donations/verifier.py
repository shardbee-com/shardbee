"""M15 Step 5: Public verifier service (`shardbee-donations verify`).

Responsibilities (D2, D4):
- Each verifier runs with its own Nostr keypair and its own EVM verifier key (`verifier_evm.key`).
- Discovers all canonical Kind 33005 escrow offers listing its (EVM address, Nostr pubkey) pair.
- Verifies on-chain funding (`verify_escrow_onchain` with `require_remaining=True`) BEFORE any work.
- Schedules randomized per-epoch challenges with bounded concurrency under the Step 0 BT egress guard.
- Signs cumulative milestone-keyed Kind 33013 vouchers via M14's `BountyCoordinator` + `PaymentLedger`.
- Flushes unpublished vouchers throughout active window AND 14-day claim grace, paced below the
  relay's 60 events/min per-pubkey limit.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import secrets
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path
from typing import Any, Self

from shardbee.bounty.awards import BountyCoordinator, SlotError
from shardbee.bounty.donate_recipe import (
    PublicVerifierConfigError,
    resolve_donation_publisher,
)
from shardbee.bounty.events import (
    BountyEventError,
    build_bounty_passes,
    build_bounty_voucher,
    get_d_tag,
    get_offer_settlement,
    is_escrow_offer,
    manifest_digest,
    verify_bounty_offer,
    verify_bounty_passes,
    verify_bounty_voucher,
    verify_response,
    verify_slot_assignment,
)
from shardbee.bounty.probe import (
    ProbeEgressError,
    endpoint_egress_compatible,
    fetch_v2_piece_layers,
    manifest_piece_layer_files,
    parse_probe_egress_config,
)
from shardbee.bounty.proof import eligible_piece_ranges
from shardbee.cli import _pub_bounty, _sync_bounty, _verified_bounty
from shardbee.constants import (
    KIND_BOUNTY_ACCEPT,
    KIND_BOUNTY_OFFER,
    KIND_BOUNTY_RESPONSE,
    KIND_BOUNTY_SLOT,
    KIND_BOUNTY_VOUCHER,
    KIND_MANIFEST,
    NOSTR_BOUNTY_TAG,
)
from shardbee.dataset_policy import release_eligible
from shardbee.donations.common import (
    DEFAULT_PUBLISH_PACE_S,
    RelayPublishPacer,
    WorkerLock,
    fetch_catalog_torrent_bytes,
    resolve_torrent_meta_safe,
    validate_catalog_base_url,
    write_worker_heartbeat,
)
from shardbee.evm import (
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    SHARDBEE_ESCROW_RUNTIME_CODE_HASH,
    parse_decimal_to_atomic,
    token_decimals_for,
)
from shardbee.manifest import (
    ManifestError,
    is_ext_btv1_manifest,
    primary_torrent_entry,
    verify_manifest_event,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.payments.escrow import (
    EscrowError,
    EvmRpcClient,
    evm_address_from_privkey,
    parse_evm_privkey,
    sign_voucher,
    verify_escrow_onchain,
)
from shardbee.payments.ledger import PaymentLedger
from shardbee.store import Store

_LOG = logging.getLogger("shardbee.donations.verifier")

DEFAULT_VERIFIER_POLL_S = 30.0
DEFAULT_VERIFIER_CONCURRENCY = 4
DEFAULT_MIN_EPOCH_LENGTH_S = 3600
DEFAULT_MAX_SLOTS_ADMISSION = 10
DEFAULT_MIN_BUDGET_USD = Decimal(5)
_RNG = secrets.SystemRandom()


@dataclass(frozen=True)
class VerifierConfig:
    state_dir: Path
    relays: tuple[str, ...]
    rpc_urls: dict[int, str]
    torrent_blob_dir: Path | None = None
    catalog_url: str | None = None
    contract_address: str = SHARDBEE_ESCROW_CONTRACT_ADDRESS
    expected_runtime_code_hash: str | None = SHARDBEE_ESCROW_RUNTIME_CODE_HASH
    poll_interval_s: float = DEFAULT_VERIFIER_POLL_S
    max_concurrency: int = DEFAULT_VERIFIER_CONCURRENCY
    publish_pace_s: float = DEFAULT_PUBLISH_PACE_S
    jitter_enabled: bool = True
    min_epoch_length_s: int = DEFAULT_MIN_EPOCH_LENGTH_S
    max_slots_limit: int = DEFAULT_MAX_SLOTS_ADMISSION
    min_budget_usd: Decimal = DEFAULT_MIN_BUDGET_USD
    funding_cache_ttl_s: int = 300
    response_poll_interval_s: float = 0.25
    require_bt_outgoing: bool = False
    allow_loopback: bool = False
    trusted_crawlers: frozenset[str] = frozenset()


class VerifierState:
    """Durable SQLite state (0600, WAL) for discovered offers, funding cache, and epoch schedules."""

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
            CREATE TABLE IF NOT EXISTS tracked_offers (
                bounty_id TEXT PRIMARY KEY,
                claim_deadline INTEGER NOT NULL,
                offer_json TEXT NOT NULL,
                funded_verified_at INTEGER NOT NULL DEFAULT 0,
                remaining_atomic TEXT NOT NULL DEFAULT '0'
            );
            CREATE TABLE IF NOT EXISTS epoch_schedules (
                bounty_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                scheduled_at INTEGER NOT NULL,
                completed_at INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bounty_id, epoch)
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def upsert_offer(
        self,
        *,
        bounty_id: str,
        claim_deadline: int,
        offer_event: Event,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO tracked_offers(bounty_id, claim_deadline, offer_json)
            VALUES(?, ?, ?)
            ON CONFLICT(bounty_id) DO UPDATE SET
                offer_json=excluded.offer_json,
                claim_deadline=excluded.claim_deadline
            """,
            (
                bounty_id,
                int(claim_deadline),
                json.dumps(offer_event.to_dict(), separators=(",", ":")),
            ),
        )
        self.conn.commit()

    def mark_funded(self, bounty_id: str, *, remaining_atomic: int, verified_at: int) -> None:
        self.conn.execute(
            """
            UPDATE tracked_offers
            SET funded_verified_at = ?, remaining_atomic = ?
            WHERE bounty_id = ?
            """,
            (int(verified_at), str(remaining_atomic), bounty_id),
        )
        self.conn.commit()

    def mark_funding_error(self, bounty_id: str) -> None:
        self.conn.execute(
            """
            UPDATE tracked_offers
            SET remaining_atomic = '0'
            WHERE bounty_id = ?
            """,
            (bounty_id,),
        )
        self.conn.commit()

    def list_open_offers(self, *, now: int) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM tracked_offers
            WHERE claim_deadline > ?
            ORDER BY claim_deadline ASC, bounty_id ASC
            """,
            (int(now),),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_or_create_schedule(
        self, bounty_id: str, epoch: int, *, scheduled_at: int
    ) -> tuple[int, int]:
        row = self.conn.execute(
            "SELECT scheduled_at, completed_at FROM epoch_schedules WHERE bounty_id = ? AND epoch = ?",
            (bounty_id, int(epoch)),
        ).fetchone()
        if row is not None:
            return int(row["scheduled_at"]), int(row["completed_at"])
        self.conn.execute(
            "INSERT INTO epoch_schedules(bounty_id, epoch, scheduled_at, completed_at) VALUES(?, ?, ?, 0)",
            (bounty_id, int(epoch), int(scheduled_at)),
        )
        self.conn.commit()
        return int(scheduled_at), 0

    def mark_epoch_completed(self, bounty_id: str, epoch: int, *, completed_at: int) -> None:
        self.conn.execute(
            "UPDATE epoch_schedules SET completed_at = ? WHERE bounty_id = ? AND epoch = ?",
            (int(completed_at), bounty_id, int(epoch)),
        )
        self.conn.commit()


class PublicVerifierService:
    """One independent verifier in the 2-of-3 ShardBee public verifier quorum."""

    def __init__(
        self,
        nostr_key: KeyPair,
        evm_privkey: bytes | str,
        config: VerifierConfig,
        *,
        rpc_factory: Callable[[int, str], EvmRpcClient] | None = None,
        clock: Callable[[], int] | None = None,
        pacer: RelayPublishPacer | None = None,
        probe_fn: Any = None,
    ) -> None:
        # Fail-closed startup egress check (D4 / Step 0).
        parse_probe_egress_config(
            require_outgoing=config.require_bt_outgoing,
            verify_bind=True,
        )
        self.nostr_key = nostr_key
        self.evm_privkey = parse_evm_privkey(evm_privkey)
        self.evm_address = evm_address_from_privkey(self.evm_privkey)
        self.config = config
        self._clock = clock or (lambda: int(time.time()))
        self._rpc_factory = rpc_factory or (
            lambda _cid, url: EvmRpcClient(url, allow_loopback=config.allow_loopback)
        )
        self._pacer = pacer or RelayPublishPacer(config.publish_pace_s)
        self._probe_fn = probe_fn
        self._catalog_url = (
            validate_catalog_base_url(config.catalog_url, allow_loopback=config.allow_loopback)
            if config.catalog_url
            else None
        )
        try:
            self._preferred_publisher_pk: str | None = resolve_donation_publisher()[0]
        except PublicVerifierConfigError:
            self._preferred_publisher_pk = None
        self._funding_backoff: dict[str, tuple[int, int]] = {}
        self._offer_backfill: dict[str, Any] = {}
        self._hydrated_33013: set[str] = set()
        self._last_33013_sync: dict[str, int] = {}
        self._full_33013_phase: dict[str, tuple[str, int]] = {}
        self._seen_33013_ids: set[str] = set()
        self._passers_cache: dict[str, dict[tuple[str, str], dict[int, set[str]]]] = {}
        self._seeder_evms_cache: dict[str, dict[tuple[str, str], str]] = {}
        self._relay_own_passes: dict[str, dict[tuple[str, str], tuple[set[int], int]]] = {}

        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        self._lock = WorkerLock(self.config.state_dir / "verifier.lock")
        self._lock.acquire()
        self.state = VerifierState(self.config.state_dir / "verifier_state.sqlite3")
        self.store = Store(self.config.state_dir / "verifier_store.sqlite3")
        self.ledger = PaymentLedger(self.config.state_dir / "verifier_ledger.sqlite3")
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

    def _offer_lists_me(self, offer: dict[str, Any]) -> bool:
        esc = get_offer_settlement(offer)
        if esc is None:
            return False
        for entry in esc["verifiers"]:
            if (
                str(entry["address"]).lower() == self.evm_address.lower()
                and str(entry["nostr_pubkey"]).lower() == self.nostr_key.pubkey_hex.lower()
            ):
                return True
        return False

    def _offer_passes_admission(self, offer: dict[str, Any]) -> tuple[bool, str]:
        esc = get_offer_settlement(offer)
        if esc is None:
            return False, "not_escrow"
        chain_id = int(esc["chain_id"])
        if chain_id not in self.config.rpc_urls:
            return False, f"no_rpc_for_chain:{chain_id}"
        if str(esc["contract"]).lower() != self.config.contract_address.lower():
            return False, "non_canonical_contract"
        if int(offer["epoch_length_s"]) < self.config.min_epoch_length_s:
            return False, "epoch_too_short"
        if int(offer["max_slots"]) > self.config.max_slots_limit:
            return False, "too_many_slots"
        if Decimal(str(offer["budget"])) < self.config.min_budget_usd:
            return False, "budget_below_minimum"
        return True, "ok"

    async def _check_offer_manifest_eligible(
        self,
        offer: dict[str, Any],
        *,
        pool: RelayPool | None = None,
    ) -> tuple[bool, str]:
        mdig = str(offer.get("manifest_digest") or "")
        btmh = str(offer.get("btmh") or "")
        snap = self.store.get_bounty_manifest(mdig) if mdig else None
        m_ev: Event | None = snap[0] if snap is not None else None
        m_body: dict[str, Any] | None = snap[1] if snap is not None else None
        from_relay = False
        if m_body is None and pool is not None and mdig:
            filters: list[dict[str, Any]] = []
            m_ev_id = str(offer.get("manifest_event_id") or "")
            if m_ev_id:
                filters.append({"ids": [m_ev_id], "kinds": [KIND_MANIFEST], "limit": 1})
            if btmh:
                filters.append({"kinds": [KIND_MANIFEST], "#i": [f"btmh:{btmh}"], "limit": 10})
            if filters:
                for ev in await pool.query(filters):
                    try:
                        cand = verify_manifest_event(ev)
                    except ManifestError:
                        continue
                    if is_ext_btv1_manifest(cand):
                        continue
                    if manifest_digest(cand) == mdig:
                        m_ev, m_body, from_relay = ev, cand, True
                        break
        if m_body is None or m_ev is None:
            return False, "manifest not found"
        if primary_torrent_entry(m_body).get("btmh", "") != btmh:
            return False, "manifest mismatch"
        ok, reason = release_eligible(
            m_body, m_ev.pubkey, trusted_crawlers=self.config.trusted_crawlers
        )
        if ok and from_relay:
            self.store.save_bounty_manifest(mdig, btmh, m_ev, m_body)
        return ok, reason

    async def discover_offers(
        self,
        *,
        pool: RelayPool | None = None,
        now: int | None = None,
    ) -> int:
        """Query relays for all Kind 33005 offers naming this verifier and record eligible ones."""
        cur_now = self._clock() if now is None else int(now)
        if not self.config.relays:
            return 0
        discovered = 0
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
            newest_by_key: dict[tuple[str, str], tuple[Event, dict[str, Any]]] = {}
            events = await rp.query_paginated(
                {"kinds": [KIND_BOUNTY_OFFER], "#t": [NOSTR_BOUNTY_TAG]},
                limit=200,
                max_pages=20,
                backfill_cursors=self._offer_backfill,
            )
            for ev in events:
                try:
                    offer = verify_bounty_offer(ev)
                except BountyEventError:
                    continue
                if not is_escrow_offer(offer) or not self._offer_lists_me(offer):
                    continue
                key = (ev.pubkey, str(offer["bounty_id"]))
                prev = newest_by_key.get(key)
                if prev is None or (ev.created_at, ev.id) > (prev[0].created_at, prev[0].id):
                    newest_by_key[key] = (ev, offer)

            for ev, offer in newest_by_key.values():
                esc = get_offer_settlement(offer)
                assert esc is not None
                if int(esc["claim_deadline"]) <= cur_now:
                    continue
                ok, reason = self._offer_passes_admission(offer)
                if not ok:
                    _LOG.debug(
                        "skipping offer %s on admission check: %s", offer["bounty_id"], reason
                    )
                    continue
                ok_ds, reason_ds = await self._check_offer_manifest_eligible(offer, pool=rp)
                if not ok_ds:
                    _LOG.debug(
                        "skipping ineligible dataset offer %s: %s", offer["bounty_id"], reason_ds
                    )
                    continue
                self.store.upsert_bounty_event(ev, str(offer["bounty_id"]))
                self.state.upsert_offer(
                    bounty_id=str(offer["bounty_id"]),
                    claim_deadline=int(esc["claim_deadline"]),
                    offer_event=ev,
                )
                discovered += 1
        return discovered

    async def _ensure_manifest_and_meta(
        self,
        offer: dict[str, Any],
        *,
        pool: RelayPool | None = None,
    ) -> tuple[dict[str, Any], Any] | None:
        """Load manifest & verified TorrentMeta (local/inline, or optional sha256-pinned catalog HTTPS fetch)."""
        mdig = str(offer["manifest_digest"])
        btmh = str(offer["btmh"])
        snap = self.store.get_bounty_manifest(mdig)
        m_ev: Event | None = snap[0] if snap is not None else None
        m_body: dict[str, Any] | None = snap[1] if snap is not None else None

        if m_body is None and pool is not None:
            filters: list[dict[str, Any]] = []
            m_ev_id = str(offer.get("manifest_event_id") or "")
            if m_ev_id:
                filters.append({"ids": [m_ev_id], "kinds": [KIND_MANIFEST], "limit": 1})
            filters.append({"kinds": [KIND_MANIFEST], "#i": [f"btmh:{btmh}"], "limit": 10})
            for ev in await pool.query(filters):
                try:
                    cand = verify_manifest_event(ev)
                except ManifestError:
                    continue
                if is_ext_btv1_manifest(cand):
                    continue
                if manifest_digest(cand) == mdig:
                    ok_ds, _ = release_eligible(
                        cand, ev.pubkey, trusted_crawlers=self.config.trusted_crawlers
                    )
                    if not ok_ds:
                        return None
                    self.store.save_bounty_manifest(mdig, btmh, ev, cand)
                    m_ev = ev
                    m_body = cand
                    break

        if m_body is None or m_ev is None:
            return None
        ok_ds, _ = release_eligible(
            m_body, m_ev.pubkey, trusted_crawlers=self.config.trusted_crawlers
        )
        if not ok_ds:
            return None
        resolved = resolve_torrent_meta_safe(
            m_body,
            store=self.store,
            torrent_blob_dir=self.config.torrent_blob_dir,
        )
        if resolved is None and self._catalog_url and m_ev is not None:
            tf = m_body.get("torrent_file")
            exp_sha = str(tf.get("sha256") or "").strip().lower() if isinstance(tf, dict) else ""
            raw_http = await fetch_catalog_torrent_bytes(
                self._catalog_url,
                pubkey_hex=m_ev.pubkey,
                repo=str(m_body.get("repo") or ""),
                revision=str(m_body.get("revision") or ""),
                expected_sha256=exp_sha,
                allow_loopback=self.config.allow_loopback,
            )
            if raw_http is not None:
                resolved = resolve_torrent_meta_safe(m_body, fallback_bytes=raw_http)
        if resolved is None:
            return None
        meta, raw_t = resolved
        self.store.put_torrent_blob(raw_t, btmh)
        _, cum = eligible_piece_ranges(meta, m_body)
        total_pieces = cum[-1] if cum else 0
        if total_pieces < int(offer["k_blocks"]):
            return None
        return m_body, meta

    async def _verify_offer_funded(
        self,
        row: dict[str, Any],
        offer: dict[str, Any],
        *,
        now: int,
        require_remaining: bool = True,
    ) -> bool:
        """Mandatory on-chain funding verification before any verifier challenge/probe work."""
        esc = get_offer_settlement(offer)
        assert esc is not None
        bid = str(offer["bounty_id"])
        chain_id = int(esc["chain_id"])
        cached_at = int(row.get("funded_verified_at") or 0)
        cached_rem = int(str(row.get("remaining_atomic") or "0"))
        if (
            cached_at > 0
            and (not require_remaining or cached_rem > 0)
            and (now - cached_at) < self.config.funding_cache_ttl_s
        ):
            return True

        bf = self._funding_backoff.get(bid)
        if bf is not None and now < bf[1]:
            return False

        rpc_url = self.config.rpc_urls.get(chain_id)
        if not rpc_url:
            return False
        rpc = self._rpc_factory(chain_id, rpc_url)
        decimals = token_decimals_for(chain_id, str(esc["token"]), str(offer["chain_asset"]))
        expected_amount = parse_decimal_to_atomic(str(offer["budget"]), decimals)
        try:
            onchain = await verify_escrow_onchain(
                rpc,
                expected_chain_id=chain_id,
                contract=str(esc["contract"]),
                bounty_id_bytes32=str(esc["bounty_id_bytes32"]),
                expected_sponsor=str(esc["sponsor_address"]),
                expected_token=str(esc["token"]),
                expected_amount=expected_amount,
                expected_claim_deadline=int(esc["claim_deadline"]),
                expected_verifiers=[str(v["address"]) for v in esc["verifiers"]],
                expected_threshold=int(esc["threshold"]),
                expected_runtime_code_hash=self.config.expected_runtime_code_hash,
                require_remaining=require_remaining,
            )
        except (EscrowError, ValueError) as exc:
            fails = (bf[0] + 1) if bf is not None else 1
            delay = min(3600, 30 * (2 ** min(fails - 1, 7)))
            self._funding_backoff[bid] = (fails, now + delay)
            self.state.mark_funding_error(bid)
            _LOG.warning("bounty %s failed on-chain funding check: %s", bid, exc)
            return False
        self._funding_backoff.pop(bid, None)
        self.state.mark_funded(bid, remaining_atomic=onchain.remaining, verified_at=now)
        return True

    async def flush_voucher_outbox(
        self,
        *,
        bounty_id: str | None = None,
        pool: RelayPool | None = None,
    ) -> tuple[list[str], list[str]]:
        """Flush unpublished Kind 33013 vouchers through the rate pacer (active AND claim grace)."""
        rows = self.ledger.list_unpublished_vouchers(bounty_id=bounty_id)
        if not rows:
            return [], []
        if not self.config.relays:
            return [], [str(r["event_id"]) for r in rows]

        published: list[str] = []
        pending: list[str] = []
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
            for row in rows:
                ev_id = str(row["event_id"])
                bid = str(row["bounty_id"])
                try:
                    ev_v = Event.from_dict(json.loads(str(row["event_json"])))
                except (ValueError, KeyError, TypeError) as exc:
                    self.ledger.record_voucher_publish_failure(ev_id, str(exc))
                    pending.append(ev_id)
                    continue
                self.store.upsert_bounty_event(ev_v, bid)
                await self._pacer.wait_turn()
                try:
                    acked = await _pub_bounty(
                        list(self.config.relays),
                        [ev_v],
                        allow_loopback=self.config.allow_loopback,
                        pool=rp,
                        timeout=5.0,
                    )
                except Exception as exc:  # noqa: BLE001
                    self.ledger.record_voucher_publish_failure(ev_id, str(exc))
                    pending.append(ev_id)
                    continue
                if acked.get(ev_id):
                    self.ledger.mark_voucher_published(ev_id)
                    published.append(ev_id)
                else:
                    self.ledger.record_voucher_publish_failure(ev_id, "no relay ack")
                    pending.append(ev_id)
        return published, pending

    def _now(self, override: int | None) -> int:
        return self._clock() if override is None else int(override)

    async def _sync_and_hydrate_33013(
        self, offer: dict[str, Any], sponsor_pk: str, *, now: int, pool: RelayPool | None
    ) -> tuple[Any, Any, Any, bool]:
        """Hydrate Kind 33013 history once, then incrementally sync with clock-clamped cursor and periodic full resync (P1, q4, q5, R1)."""
        bid, esc = str(offer["bounty_id"]), get_offer_settlement(offer)
        assert esc is not None
        vpks = sorted({str(v["nostr_pubkey"]) for v in esc.get("verifiers") or ()})
        first_sync = bid not in self._hydrated_33013
        phase_key = (
            ("grace", 0)
            if now >= int(offer["end_at"])
            else ("epoch", max(0, (now - int(offer["start_at"])) // int(offer["epoch_length_s"])))
        )
        need_full = first_sync or self._full_33013_phase.get(bid) != phase_key
        sync_st: dict[str, Any] = {}
        synced_evs: list[Event] = []
        if self.config.relays and vpks:
            flt: dict[str, Any] = {"authors": vpks}
            if not need_full and (last_ts := self._last_33013_sync.get(bid, 0)) > 0:
                flt["since"] = max(0, last_ts - 900)
            synced_evs = await _sync_bounty(
                self.store,
                list(self.config.relays),
                [KIND_BOUNTY_VOUCHER],
                bounty_id=bid,
                extra_filter=flt,
                allow_loopback=self.config.allow_loopback,
                page=True,
                status_out=sync_st,
                pool=pool,
                timeout=5.0,
            )
        n_relays = len(self.config.relays)
        ok_relays = int(sync_st.get("ok_relays", 0))
        sync_ok = (n_relays == 0) or ok_relays > 0
        all_clean = (n_relays == 0) or (
            ok_relays == n_relays and not bool(sync_st.get("truncated", False))
        )
        relay_own = self._relay_own_passes.setdefault(bid, {})
        passers = self._passers_cache.setdefault(bid, {})
        seeder_evms = self._seeder_evms_cache.setdefault(bid, {})
        events_to_scan = (
            self.store.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER)
            if (first_sync or not self.config.relays)
            else synced_evs
        )
        own_v: list[tuple[Event, dict[str, Any]]] = []
        my_pk = self.nostr_key.pubkey_hex
        max_ts = min(self._last_33013_sync.get(bid, 0), now)
        for ev_v in events_to_scan:
            ts_v = int(ev_v.created_at)
            max_ts = max(max_ts, min(ts_v, now))
            if ev_v.id in self._seen_33013_ids:
                continue
            if get_d_tag(ev_v).startswith("passes:"):
                with contextlib.suppress(BountyEventError):
                    pb = verify_bounty_passes(ev_v, offer=offer, sponsor_pubkey=sponsor_pk)
                    spk_p, sevm_p = str(pb["seeder_pubkey"]), str(pb["seeder"])
                    key, eps = (spk_p, sevm_p.lower()), {int(e) for e in pb["epochs"]}
                    seeder_evms[key] = sevm_p
                    for ep in eps:
                        passers.setdefault(key, {}).setdefault(ep, set()).add(ev_v.pubkey)
                    if ev_v.pubkey == my_pk:
                        p_eps, p_ts = relay_own.get(key, (set(), 0))
                        relay_own[key] = (p_eps | eps, max(p_ts, ts_v))
                        for ep in sorted(eps):
                            self.ledger.record_escrow_pass(
                                bid, ep, spk_p, sevm_p, created_at=ts_v, hydrated=True
                            )
                    self._seen_33013_ids.add(ev_v.id)
            elif ev_v.pubkey == my_pk:
                with contextlib.suppress(BountyEventError):
                    vb = verify_bounty_voucher(
                        ev_v, expected_pubkey=my_pk, offer=offer, sponsor_pubkey=sponsor_pk
                    )
                    own_v.append((ev_v, vb))
                    self._seen_33013_ids.add(ev_v.id)
        own_v.sort(
            key=lambda p: (
                int(p[1]["cumulative_amount"]),
                int(p[1]["through_epoch"]),
                int(p[0].created_at),
                p[0].id,
            )
        )
        for ev_v, vb in own_v:
            self.ledger.import_escrow_voucher(
                bounty_id=bid,
                epoch=int(vb["through_epoch"]),
                seeder_pubkey=str(vb["seeder_pubkey"]),
                seeder_evm=str(vb["seeder"]),
                cumulative_atomic=int(vb["cumulative_amount"]),
                voucher_event_id=ev_v.id,
                voucher_json=json.dumps(ev_v.to_dict()),
                created_at=int(ev_v.created_at),
                allow_existing_verdict=True,
            )
        if sync_ok:
            self._hydrated_33013.add(bid)
        if all_clean:
            self._full_33013_phase[bid] = phase_key
            if max_ts > 0:
                self._last_33013_sync[bid] = max_ts
        return relay_own, passers, seeder_evms, (bid in self._hydrated_33013)

    async def _reconcile_and_flush(
        self,
        offer: dict[str, Any],
        sponsor_pk: str,
        phase: str,
        synced: Any,
        now: int,
        pool: RelayPool | None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Publish own passes and sign cumulative vouchers for every >=threshold agreed epoch (P1)."""
        bid, esc = str(offer["bounty_id"]), get_offer_settlement(offer)
        assert esc is not None
        issued, passes_pub = list(extra.pop("vouchers_issued", ())), []
        threshold = int(esc["threshold"])
        if threshold >= 2 and synced is not None:
            relay_own, passers, seeder_evms, hydrated_ok = synced
            st = {k: esc[k] for k in ("chain_id", "contract", "bounty_id_bytes32")}
            v_base = dict(
                sponsor_pubkey=sponsor_pk,
                bounty_id=bid,
                token=str(esc["token"]),
                verifier=self.evm_address,
                **st,
            )
            dec = token_decimals_for(
                int(st["chain_id"]), v_base["token"], str(offer["chain_asset"])
            )
            per_ep = parse_decimal_to_atomic(str(offer["amount_per_epoch"]), dec)
            budget = parse_decimal_to_atomic(str(offer["budget"]), dec)
            my_pk = self.nostr_key.pubkey_hex
            local_passes: dict[tuple[str, str], set[int]] = {}
            for p in self.ledger.list_escrow_passes(bid):
                spk, sevm = str(p["seeder_pubkey"]), str(p["seeder_evm"])
                key = (spk, sevm.lower())
                seeder_evms[key] = sevm
                ep_i = int(p["epoch"])
                local_passes.setdefault(key, set()).add(ep_i)
                passers.setdefault(key, {}).setdefault(ep_i, set()).add(my_pk)
            all_keys = sorted(set(local_passes) | set(passers))
            for key in all_keys:
                sevm = seeder_evms.get(key)
                if not sevm:
                    continue
                spk = key[0]
                my_eps = local_passes.get(key, set())
                rel_eps, rel_ts = relay_own.get(key, (set(), 0))
                if hydrated_ok and my_eps and not my_eps.issubset(rel_eps):
                    ts_p = max(now, rel_ts + 1) if rel_ts else now
                    p_ev = build_bounty_passes(
                        self.nostr_key,
                        sponsor_pk,
                        bid,
                        spk,
                        sevm,
                        self.evm_address,
                        sorted(my_eps),
                        created_at=ts_p,
                    )
                    acked = True
                    if self.config.relays:
                        await self._pacer.wait_turn()
                        res = await _pub_bounty(
                            list(self.config.relays),
                            [p_ev],
                            allow_loopback=self.config.allow_loopback,
                            pool=pool,
                            timeout=5.0,
                        )
                        acked = bool(res.get(p_ev.id))
                    if acked:
                        self.store.upsert_bounty_event(p_ev, bid)
                        self._seen_33013_ids.add(p_ev.id)
                        relay_own[key] = (rel_eps | my_eps, max(rel_ts, ts_p))
                        passes_pub.append(p_ev.id)
                ep_map = passers.get(key, {})
                # P1: every epoch passed by >=threshold distinct authorized verifiers carries forward.
                agreed = sorted(ep for ep, pks in ep_map.items() if len(pks) >= threshold)
                if not agreed:
                    continue

                def _sign(cum: int, _s: str = spk, _e: str = sevm, _ep: int = agreed[-1]) -> Event:
                    sig = sign_voucher(self.evm_privkey, seeder=_e, cumulative_amount=cum, **st)
                    return build_bounty_voucher(
                        self.nostr_key,
                        seeder_pubkey=_s,
                        seeder=_e,
                        cumulative_amount=cum,
                        through_epoch=_ep,
                        signature=sig,
                        created_at=now,
                        **v_base,
                    )

                outcome, _, v_json, _ = self.ledger.commit_escrow_passing_award(
                    bounty_id=bid,
                    epoch=agreed[-1],
                    seeder_pubkey=spk,
                    seeder_evm=sevm,
                    budget_atomic=budget,
                    sign_voucher_event=_sign,
                    target_cumulative_atomic=len(agreed) * per_ep,
                )
                if outcome == "ok" and v_json:
                    v_ev = Event.from_dict(json.loads(v_json))
                    self.store.upsert_bounty_event(v_ev, bid)
                    self._seen_33013_ids.add(v_ev.id)
                    issued.append(v_ev.id)
        pub_ids, pend_ids = await self.flush_voucher_outbox(bounty_id=bid, pool=pool)
        return {
            "bounty_id": bid,
            "phase": phase,
            "passes_published": passes_pub,
            "vouchers_issued": issued,
            "vouchers_published": pub_ids,
            "vouchers_pending": pend_ids,
            **extra,
        }

    async def _verify_one_bounty(
        self,
        row: dict[str, Any],
        *,
        now_override: int | None,
        pool: RelayPool | None,
        ignore_jitter: bool = False,
    ) -> dict[str, Any]:
        now = self._now(now_override)
        bid = str(row["bounty_id"])
        offer_ev = Event.from_dict(json.loads(str(row["offer_json"])))
        offer = verify_bounty_offer(offer_ev)
        sponsor_pk = offer_ev.pubkey
        esc = get_offer_settlement(offer)
        assert esc is not None
        require_epoch_agreement = int(esc["threshold"]) >= 2

        ok_ds, reason_ds = await self._check_offer_manifest_eligible(offer, pool=pool)
        if not ok_ds:
            return {"bounty_id": bid, "phase": "ineligible_dataset", "reason": reason_ds}

        # During claim grace (end_at <= now < claim_deadline), check funding/backoff before relay sync (q8).
        if now >= int(offer["end_at"]):
            synced_g = None
            if require_epoch_agreement and now < int(esc["claim_deadline"]):
                funded_ok = int(
                    row.get("funded_verified_at") or 0
                ) > 0 or await self._verify_offer_funded(
                    row, offer, now=now, require_remaining=False
                )
                if funded_ok:
                    synced_g = await self._sync_and_hydrate_33013(
                        offer, sponsor_pk, now=now, pool=pool
                    )
            return await self._reconcile_and_flush(
                offer, sponsor_pk, "grace_flush", synced_g, now, pool
            )
        if now < int(offer["start_at"]) or offer["status"] != "active":
            return {"bounty_id": bid, "phase": "inactive"}

        # Mandatory funding check BEFORE any challenge/probe work!
        if not await self._verify_offer_funded(row, offer, now=now):
            return {"bounty_id": bid, "phase": "unfunded"}

        epoch = max(0, (now - int(offer["start_at"])) // int(offer["epoch_length_s"]))

        # Randomized per-epoch challenge timing (D2) — check BEFORE accept/slot/manifest work (q4).
        if self.config.jitter_enabled and not ignore_jitter:
            ep_start = int(offer["start_at"]) + epoch * int(offer["epoch_length_s"])
            ep_end = min(int(offer["end_at"]), ep_start + int(offer["epoch_length_s"]))
            dl_s = int(offer["challenge_deadline_s"])
            latest_start = max(ep_start, ep_end - 2 * dl_s - 60)
            span = max(0, latest_start - ep_start)
            rand_at = ep_start + (_RNG.randrange(span + 1) if span > 0 else 0)
            sched_at, completed_at = self.state.get_or_create_schedule(
                bid, epoch, scheduled_at=rand_at
            )
            if completed_at > 0 or now < sched_at:
                synced_skip = (
                    await self._sync_and_hydrate_33013(offer, sponsor_pk, now=now, pool=pool)
                    if require_epoch_agreement
                    else None
                )
                extra_s = (
                    {"epoch": epoch}
                    if completed_at > 0
                    else {"epoch": epoch, "scheduled_at": sched_at}
                )
                return await self._reconcile_and_flush(
                    offer,
                    sponsor_pk,
                    "epoch_done" if completed_at > 0 else "scheduled",
                    synced_skip,
                    self._now(now_override),
                    pool,
                    **extra_s,
                )

        loaded = await self._ensure_manifest_and_meta(offer, pool=pool)
        if loaded is None:
            return {"bounty_id": bid, "phase": "missing_manifest_or_meta"}
        m_body, meta = loaded

        if self.config.relays:
            await _sync_bounty(
                self.store,
                list(self.config.relays),
                [KIND_BOUNTY_ACCEPT, KIND_BOUNTY_SLOT],
                bounty_id=bid,
                allow_loopback=self.config.allow_loopback,
                page=True,
                pool=pool,
                timeout=5.0,
            )
        synced_33013 = await self._sync_and_hydrate_33013(offer, sponsor_pk, now=now, pool=pool)

        coord = BountyCoordinator(
            self.nostr_key,
            offer_ev,
            meta=meta,
            manifest_body=m_body,
            allow_loopback=self.config.allow_loopback,
            ledger=self.ledger,
            signer_key=self.nostr_key,
            sponsor_pubkey=sponsor_pk,
            verifier_evm_privkey=self.evm_privkey,
            probe_fn=self._probe_fn,
            defer_voucher_for_epoch_agreement=require_epoch_agreement,
        )
        epoch = coord.epoch_for_time(now)

        async def _finish(phase: str, **extra: Any) -> dict[str, Any]:
            t = self._now(now_override)
            return await self._reconcile_and_flush(
                offer, sponsor_pk, phase, synced_33013, t, pool, epoch=epoch, **extra
            )

        # Restore sponsor-signed active slots.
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
            expected_pk=sponsor_pk,
        ):
            with contextlib.suppress(Exception):
                coord.restore_slot(
                    slot_ev,
                    acc_by_id.get(sl_d["accept_event_id"]) or acc_by_pk.get(sl_d["seeder_pubkey"]),
                    epoch=epoch,
                    slot_published=True,
                )

        if not coord.slots:
            return await _finish("no_slots")

        # Fetch missing BEP 52 piece layers if needed (under Step 0 egress guard; skip unconfigured IP families per q7).
        egress_cfg = parse_probe_egress_config()
        req_layer_files = manifest_piece_layer_files(meta, m_body)
        if any(tf.pieces_root not in meta.piece_layers for tf in req_layer_files):
            for sl_h in coord.slots.values():
                if not sl_h.endpoint or not endpoint_egress_compatible(sl_h.endpoint, egress_cfg):
                    continue
                layers = await fetch_v2_piece_layers(
                    sl_h.endpoint,
                    meta,
                    manifest_body=m_body,
                    allow_loopback=self.config.allow_loopback,
                )
                if layers:
                    meta = replace(meta, piece_layers={**meta.piece_layers, **layers})
                    coord.meta = meta
                    if all(tf.pieces_root in meta.piece_layers for tf in req_layer_files):
                        break

        # Issue challenges to unattested slots for current epoch using fresh clock AFTER pacing (M2, q7).
        pending_challenges: list[tuple[Event, str]] = []
        egress_skipped: list[str] = []
        for spk in list(coord.slots):
            if (epoch, spk) in coord.attested_epochs:
                continue
            sl_h = coord.slots[spk]
            if sl_h.endpoint and not endpoint_egress_compatible(sl_h.endpoint, egress_cfg):
                egress_skipped.append(spk)
                continue
            if self.config.relays:
                await self._pacer.wait_turn()
            ch_now = self._now(now_override)
            if ch_now >= int(offer["end_at"]) or coord.epoch_for_time(ch_now) != epoch:
                _LOG.info("epoch rolled over before issuing challenge for %s/%s", bid, spk[:12])
                break
            try:
                ch_ev = coord.issue_challenge(spk, epoch=epoch, now=ch_now)
            except (SlotError, BountyEventError) as exc:
                _LOG.debug("skipping challenge for %s/%s: %s", bid, spk[:12], exc)
                continue
            self.store.upsert_bounty_event(ch_ev, bid, challenge_delivered=False)
            if self.config.relays:
                acked = await _pub_bounty(
                    list(self.config.relays),
                    [ch_ev],
                    allow_loopback=self.config.allow_loopback,
                    pool=pool,
                    timeout=5.0,
                )
                delivered = bool(acked.get(ch_ev.id))
                self.store.set_challenge_delivered(ch_ev.id, delivered)
                if not delivered:
                    continue
            else:
                self.store.set_challenge_delivered(ch_ev.id, True)
            pending_challenges.append((ch_ev, spk))

        # Wait for seeder responses up to challenge_deadline_s, using each response's first-seen time (M2, q2).
        responses_by_ch: dict[str, tuple[Event, float]] = {}
        if pending_challenges and self.config.relays:
            ch_map = {c.id: spk for c, spk in pending_challenges}
            wait_limit = time.monotonic() + float(offer["challenge_deadline_s"]) + 1.0
            while len(responses_by_ch) < len(ch_map) and time.monotonic() < wait_limit:
                evs_r = await _sync_bounty(
                    self.store,
                    list(self.config.relays),
                    [KIND_BOUNTY_RESPONSE],
                    bounty_id=bid,
                    allow_loopback=self.config.allow_loopback,
                    extra_filter={
                        "#p": [self.nostr_key.pubkey_hex],
                        "#e": sorted(ch_map),
                        "authors": sorted(set(ch_map.values())),
                    },
                    expected_response_seeders=ch_map,
                    pool=pool,
                    timeout=3.0,
                )
                seen_now = float(self._now(now_override))
                for ev_r in evs_r:
                    with contextlib.suppress(BountyEventError):
                        rd = verify_response(ev_r)
                        cid_e = str(rd["challenge_event_id"])
                        if (
                            cid_e in ch_map
                            and ev_r.pubkey == ch_map[cid_e]
                            and cid_e not in responses_by_ch
                        ):
                            first_seen = (
                                self.store.get_event_first_seen(ev_r.id)
                                if now_override is None
                                else None
                            )
                            responses_by_ch[cid_e] = (
                                ev_r,
                                seen_now if first_seen is None else float(first_seen),
                            )
                if len(responses_by_ch) >= len(ch_map):
                    break
                await asyncio.sleep(min(self.config.response_poll_interval_s, 0.5))
        elif pending_challenges:
            # Offline/local-store tests: inspect already-stored responses.
            seen_now = float(self._now(now_override))
            for ev_r, rd in _verified_bounty(
                self.store, KIND_BOUNTY_RESPONSE, verify_response, bounty_id=bid
            ):
                cid_e = str(rd["challenge_event_id"])
                if cid_e not in responses_by_ch:
                    first_seen = (
                        self.store.get_event_first_seen(ev_r.id) if now_override is None else None
                    )
                    responses_by_ch[cid_e] = (
                        ev_r,
                        seen_now if first_seen is None else float(first_seen),
                    )

        # Evaluate responses using verifier's own first-seen receipt clock (NEVER seeder's created_at).
        vouchers_issued: list[str] = []
        failed_reasons: dict[str, str] = {}
        for ch_ev, spk in pending_challenges:
            pair = responses_by_ch.get(ch_ev.id)
            resp_ev = pair[0] if pair is not None else None
            eval_ts = float(self._now(now_override)) if pair is None else pair[1]
            try:
                v_ev = await coord.evaluate_response(
                    ch_ev,
                    resp_ev,
                    current_epoch=epoch,
                    received_at=eval_ts,
                )
            except ProbeEgressError as exc:
                if str(exc) in ("bt_egress_ipv6_unconfigured", "bt_egress_ipv4_unconfigured"):
                    egress_skipped.append(spk)
                    continue
                raise
            if v_ev is not None:
                self.store.upsert_bounty_event(v_ev, bid)
                vouchers_issued.append(v_ev.id)
            elif coord.last_eval_reason and coord.last_eval_reason != "ok":
                failed_reasons[spk] = coord.last_eval_reason

        if (pending_challenges or egress_skipped) and all(
            (epoch, spk) in coord.attested_epochs or spk in failed_reasons or spk in egress_skipped
            for _, spk in pending_challenges
        ):
            self.state.mark_epoch_completed(bid, epoch, completed_at=self._now(now_override))

        return await _finish(
            "verified",
            vouchers_issued=vouchers_issued,
            challenged=len(pending_challenges),
            egress_skipped=egress_skipped,
            failed_reasons=failed_reasons,
        )

    async def run_once(
        self,
        *,
        now: int | None = None,
        ignore_jitter: bool = False,
    ) -> dict[str, Any]:
        """Discover offers, verify funding, run bounded concurrent epoch checks, flush outbox."""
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
            discovered = await self.discover_offers(pool=rp, now=cur_now)
            open_rows = self.state.list_open_offers(now=cur_now)
            if self._preferred_publisher_pk:
                pref_pk = self._preferred_publisher_pk

                def _row_priority(r: dict[str, Any]) -> int:
                    try:
                        return 0 if json.loads(str(r["offer_json"])).get("pubkey") == pref_pk else 1
                    except ValueError:
                        return 1

                open_rows.sort(key=_row_priority)
            sem = asyncio.Semaphore(max(1, int(self.config.max_concurrency)))

            async def _bounded_one(row: dict[str, Any]) -> dict[str, Any]:
                async with sem:
                    try:
                        res = await self._verify_one_bounty(
                            row, now_override=now, pool=rp, ignore_jitter=ignore_jitter
                        )
                    except ProbeEgressError as exc:
                        _LOG.critical(
                            "BT egress violation while verifying %s; aborting without miss: %s",
                            row["bounty_id"],
                            exc,
                        )
                        res = {"bounty_id": row["bounty_id"], "egress_error": str(exc)}
                    except Exception as exc:  # noqa: BLE001
                        _LOG.error("error verifying bounty %s: %s", row["bounty_id"], exc)
                        res = {"bounty_id": row["bounty_id"], "error": str(exc)}
                    write_worker_heartbeat(self.config.state_dir)
                    return res

            results = list(await asyncio.gather(*(_bounded_one(r) for r in open_rows)))
        write_worker_heartbeat(self.config.state_dir)
        return {
            "verifier_address": self.evm_address,
            "verifier_npub": self.nostr_key.npub,
            "discovered": discovered,
            "bounties": results,
        }

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            try:
                await self.run_once()
            except Exception as exc:  # noqa: BLE001
                _LOG.exception("verifier cycle failed: %s", exc)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=max(1.0, self.config.poll_interval_s))
