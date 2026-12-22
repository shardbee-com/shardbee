"""Sponsor/verifier bounty coordinator: slot assignment (/24 & /48 Sybil cap), epoch verification, and escrow vouchers (D10)."""

from __future__ import annotations

import contextlib
import json
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from shardbee import safety
from shardbee.bounty.events import (
    BountyEventError,
    build_bounty_voucher,
    build_challenge,
    build_slot_assignment,
    get_offer_settlement,
    manifest_digest,
    parse_decimal_amount,
    parse_endpoint,
    subnet_prefix,
    verify_bounty_accept,
    verify_bounty_offer,
    verify_challenge,
    verify_slot_assignment,
)
from shardbee.bounty.probe import ProbeResult, probe_bt_block
from shardbee.bounty.proof import ProofError, pick_challenge_blocks, verify_proof_response
from shardbee.evm import (
    is_zero_address,
    normalize_evm_address,
    parse_decimal_to_atomic,
    token_decimals_for,
)
from shardbee.manifest import primary_torrent_entry
from shardbee.nostr.event import Event, get_d_tag
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.profile import TorrentMeta

ProbeFn = Callable[..., Awaitable[ProbeResult]]


class SlotError(ValueError):
    """Raised when a seeder enrollment violates slot capacity, subnet Sybil caps, or bounty bounds."""


@dataclass(frozen=True)
class EnrolledSlot:
    slot_index: int
    seeder_pubkey: str
    accept_event_id: str
    endpoint: str
    peer_id: str
    payout_address: str
    subnet_key: str
    slot_event: Event


class BountyCoordinator:
    """Sponsor/verifier coordinator for one bounty: enforces slots, /24 or /48 caps, replays, deadlines, BT probes, and budget."""

    def __init__(
        self,
        sponsor_key: KeyPair,
        offer_event: Event,
        *,
        meta: TorrentMeta,
        manifest_body: dict[str, Any],
        allow_loopback: bool = False,
        probe_fn: ProbeFn | None = None,
        ledger: Any | None = None,
        signer_key: KeyPair | None = None,
        sponsor_pubkey: str | None = None,
        verifier_evm_privkey: bytes | str | None = None,
        defer_voucher_for_epoch_agreement: bool = False,
    ) -> None:
        if ledger is None:
            from shardbee.payments.ledger import PaymentLedger

            ledger = PaymentLedger(":memory:")
        self.signer_key = signer_key if signer_key is not None else sponsor_key
        self.sponsor_key = sponsor_key
        self.defer_voucher_for_epoch_agreement = bool(defer_voucher_for_epoch_agreement)
        self.offer_event, self.ledger = offer_event, ledger
        eff_sponsor_pk = (
            sponsor_pubkey
            if sponsor_pubkey is not None
            else (offer_event.pubkey if signer_key is not None else sponsor_key.pubkey_hex)
        )
        self.offer = verify_bounty_offer(offer_event, expected_pubkey=eff_sponsor_pk)
        self.sponsor_pubkey = offer_event.pubkey
        self.is_sponsor = self.signer_key.pubkey_hex == self.sponsor_pubkey
        if (
            self.offer["btmh"] != meta.btmh
            or self.offer["btmh"] != primary_torrent_entry(manifest_body).get("btmh", "")
            or self.offer["manifest_digest"] != manifest_digest(manifest_body)
        ):
            raise BountyEventError(
                "bounty offer btmh or manifest_digest does not match manifest/torrent"
            )
        self.meta, self.manifest_body, self.allow_loopback, self._probe = (
            meta,
            manifest_body,
            allow_loopback,
            (probe_fn or probe_bt_block),
        )
        self.amount_per_epoch, self.budget = (
            parse_decimal_amount(self.offer["amount_per_epoch"]),
            parse_decimal_amount(self.offer["budget"]),
        )
        self.settlement = get_offer_settlement(self.offer)
        if self.settlement is None:
            raise BountyEventError(
                f"bounty {self.bounty_id} uses legacy off-chain settlement, which is no longer "
                "supported (only evm_escrow_v1 on-chain escrow bounties are supported)"
            )
        self.is_escrow = True
        self.spent_atomic = 0
        self.last_eval_reason: str = ""

        st = self.settlement
        self.token_decimals = token_decimals_for(
            int(st["chain_id"]), str(st["token"]), str(self.offer["chain_asset"])
        )
        self.amount_per_epoch_atomic = parse_decimal_to_atomic(
            str(self.offer["amount_per_epoch"]), self.token_decimals
        )
        self.budget_atomic = parse_decimal_to_atomic(str(self.offer["budget"]), self.token_decimals)
        peer = next(
            (v for v in st["verifiers"] if v["nostr_pubkey"] == self.signer_key.pubkey_hex),
            None,
        )
        self.is_authorized_verifier = peer is not None
        self.verifier_evm_address: str | None = str(peer["address"]) if peer is not None else None
        self._verifier_evm_privkey: bytes | None = None
        if verifier_evm_privkey is not None:
            from shardbee.payments.escrow import evm_address_from_privkey, parse_evm_privkey

            raw_evm_pk = parse_evm_privkey(verifier_evm_privkey)
            derived_addr = evm_address_from_privkey(raw_evm_pk)
            if not self.is_authorized_verifier or derived_addr != self.verifier_evm_address:
                raise BountyEventError(
                    f"verifier EVM key ({derived_addr}) does not match offer verifier entry "
                    f"for Nostr pubkey {self.signer_key.pubkey_hex[:12]} ({self.verifier_evm_address})"
                )
            self._verifier_evm_privkey = raw_evm_pk
        self.ledger.register_escrow_bounty(
            self.bounty_id,
            chain_id=int(st["chain_id"]),
            contract=str(st["contract"]),
            token=str(st["token"]),
            bounty_id_bytes32=str(st["bounty_id_bytes32"]),
            sponsor_pubkey=self.sponsor_pubkey,
            claim_deadline=int(st["claim_deadline"]),
        )

        self.slots: dict[str, EnrolledSlot] = {}
        self._slot_indices: dict[int, str] = {}
        self._subnets: dict[str, str] = {}
        self._payout_addrs: dict[str, str] = {}
        self._revoked_accepts: dict[str, set[str]] = {}
        self._revoked_ts: dict[str, int] = {}
        self.seen_challenges: set[str] = set()
        self.attested_epochs: set[tuple[int, str]] = set()
        self.attested_events: dict[tuple[int, str], Event] = {}
        self.refresh_escrow_state()

    def refresh_escrow_state(self) -> None:
        """Reload escrow verdict/spend tracking from the durable SQLite ledger (e.g., after relay hydration)."""
        if not self.is_escrow:
            return
        for row in self.ledger.list_escrow_verdicts(self.bounty_id):
            k = (int(row["epoch"]), str(row["seeder_pubkey"]))
            self.attested_epochs.add(k)
            if row.get("voucher_json"):
                self.attested_events.setdefault(k, Event.from_dict(json.loads(row["voucher_json"])))
        self.spent_atomic = self.ledger.escrow_bounty_spent_atomic(self.bounty_id)
        self.spent_budget = Decimal(self.spent_atomic) / (Decimal(10) ** self.token_decimals)
        self._last_att_ts = max(
            (int(e.created_at) for e in self.attested_events.values()), default=0
        )

    @property
    def bounty_id(self) -> str:
        return str(self.offer["bounty_id"])

    @property
    def remaining_budget(self) -> Decimal:
        return self.budget - self.spent_budget

    def valid_epoch(self, epoch: int) -> int:
        max_ep = (int(self.offer["end_at"]) - int(self.offer["start_at"]) - 1) // int(
            self.offer["epoch_length_s"]
        )
        if not (0 <= int(epoch) <= max_ep):
            raise BountyEventError(f"epoch {epoch} outside bounty window [0, {max_ep}]")
        return int(epoch)

    def epoch_for_time(self, ts: int) -> int:
        s_at, e_at = int(self.offer["start_at"]), int(self.offer["end_at"])
        if not (s_at <= ts < e_at):
            raise BountyEventError(f"timestamp {ts} outside bounty window [{s_at}, {e_at})")
        return (ts - s_at) // int(self.offer["epoch_length_s"])

    def restore_slot(
        self,
        slot_ev: Event,
        accept_ev: Event | None = None,
        *,
        epoch: int = 0,
        slot_published: bool = False,
    ) -> EnrolledSlot | None:
        """Restore a sponsor-signed assigned Slot strictly after durable exact-index allocation (#53/#8/#35)."""
        sl = verify_slot_assignment(
            slot_ev,
            expected_pubkey=self.sponsor_pubkey,
            offer=self.offer if self.is_escrow else None,
        )
        spk, idx, sub = sl["seeder_pubkey"], int(sl["slot_index"]), sl["subnet_key"]
        if sl["bounty_id"] != self.bounty_id:
            return None
        if sl["status"] == "revoked":
            self._revoked_accepts.setdefault(spk, set()).add(str(sl["accept_event_id"]))
            self._revoked_ts[spk] = max(self._revoked_ts.get(spk, -1), int(slot_ev.created_at))
            return None
        max_s = int(self.offer["max_slots"])
        if (
            sl["status"] != "assigned"
            or spk in self.slots
            or sub in self._subnets
            or not (0 <= idx < max_s)
            or (idx in self._slot_indices and self._slot_indices[idx] != spk)
            or len(self.slots) >= max_s
        ):
            return None
        pinned_addr = str(sl.get("payout_address") or "")
        if self.is_escrow:
            if not pinned_addr:
                return None
            if (
                holder := self._payout_addrs.get(pinned_addr.lower())
            ) is not None and holder != spk:
                return None
            dur_pin = self.ledger.pinned_escrow_payout_address(self.bounty_id, spk)
            if dur_pin and dur_pin.lower() != pinned_addr.lower():
                return None
        ep, pid, addr, acc_id = "", "", pinned_addr, sl["accept_event_id"]
        has_local_pin = False
        if (snap := self.ledger.latest_bounty_slot(self.bounty_id, spk)) is not None and snap[
            "subnet_key"
        ] == sub:
            if (
                self.is_escrow
                and snap["payout_address"]
                and snap["payout_address"].lower() != pinned_addr.lower()
            ):
                return None
            ep, pid, acc_id = (
                snap["endpoint"],
                snap["peer_id"],
                snap["accept_event_id"],
            )
            has_local_pin = bool(ep)
            if not self.is_escrow:
                addr = snap["payout_address"]
        if accept_ev is not None and (not ep or accept_ev.id == sl["accept_event_id"]):
            acc_parsed: dict[str, Any] | None = None
            with contextlib.suppress(BountyEventError, safety.SSRFError):
                acc_parsed = verify_bounty_accept(
                    accept_ev, chain_asset=self.offer["chain_asset"], expected_pubkey=spk
                )
            if acc_parsed is not None:
                if (
                    self.is_escrow
                    and (not has_local_pin or accept_ev.id == sl["accept_event_id"])
                    and acc_parsed["payout_address"].lower() != pinned_addr.lower()
                ):
                    return None
                with contextlib.suppress(BountyEventError, safety.SSRFError):
                    ip, _ = parse_endpoint(acc_parsed["endpoint"])
                    safety.check_ip_allowed(ip, allow_loopback=self.allow_loopback)
                    if (
                        acc_parsed["bounty_id"] == self.bounty_id
                        and acc_parsed["btmh"] == self.meta.btmh
                        and subnet_prefix(ip) == sub
                    ):
                        ep, pid, acc_id = (
                            acc_parsed["endpoint"],
                            acc_parsed["peer_id"],
                            accept_ev.id,
                        )
                        # For evm_escrow_v1, NEVER overwrite sponsor-pinned 33007 payout_address from a newer 33006 Accept!
                        if not self.is_escrow:
                            addr = acc_parsed["payout_address"]
        # Never restore an uncorroborated 33007 without an accept or durable snapshot endpoint (#53 / Fix Loop #21).
        if not ep:
            return None
        # #53: Perform strict exact-index durable allocation BEFORE any in-memory mutation!
        if ep:
            try:
                alloc_idx, _ = self.ledger.claim_bounty_slot(
                    bounty_id=self.bounty_id,
                    epoch=epoch,
                    seeder_pubkey=spk,
                    subnet_key=sub,
                    max_slots=max_s,
                    endpoint=ep,
                    peer_id=pid,
                    payout_address=addr,
                    accept_event_id=acc_id,
                    sign_slot=lambda _i: slot_ev,
                    preferred_index=idx,
                    reject_duplicate_payout_address=self.is_escrow,
                    slot_published=slot_published,
                    require_exact_index=True,
                )
            except ValueError:
                return None
            if alloc_idx != idx:
                return None
        enrolled = EnrolledSlot(idx, spk, acc_id, ep, pid, addr, sub, slot_ev)
        self.slots[spk], self._subnets[sub], self._slot_indices[idx] = enrolled, spk, spk
        if self.is_escrow and addr:
            self._payout_addrs[addr.lower()] = spk
        return enrolled

    def enrol_seeder(
        self, accept_ev: Event, *, epoch: int = 0, created_at: int | None = None
    ) -> EnrolledSlot:
        """Validate Accept, enforce 1 slot per /24 or /48 subnet & max_slots, and sign Slot event (sponsor-only)."""
        if not self.is_sponsor:
            raise SlotError("only the bounty sponsor may assign Kind 33007 slots")
        if self.offer["status"] != "active":
            raise SlotError(f"bounty {self.bounty_id} is not active")
        try:
            acc = verify_bounty_accept(accept_ev, chain_asset=self.offer["chain_asset"])
            ip, _ = parse_endpoint(acc["endpoint"])
            safety.check_ip_allowed(ip, allow_loopback=self.allow_loopback)
        except (BountyEventError, safety.SSRFError) as exc:
            raise SlotError(f"disallowed seeder accept or IP: {exc}") from exc
        if acc["bounty_id"] != self.bounty_id or acc["btmh"] != self.meta.btmh:
            raise SlotError("accept event targets a different bounty or torrent")
        sub, spk, max_s, existing = (
            subnet_prefix(ip),
            accept_ev.pubkey,
            int(self.offer["max_slots"]),
            self.slots.get(accept_ev.pubkey),
        )
        # #8/#35: Same revoked accept cannot re-enroll; a newer accept is needed.
        rev_ids = self._revoked_accepts.get(spk, set()) | self.ledger.list_revoked_accept_ids(
            self.bounty_id, spk
        )
        if accept_ev.id in rev_ids:
            raise SlotError(
                "accept event was revoked; publish a newer Kind 33006 accept to re-enroll"
            )
        if (holder := self._subnets.get(sub)) is not None and holder != spk:
            raise SlotError(f"subnet {sub} already holds a paid slot (1 slot per /24 or /48)")

        eff_payout_addr = acc["payout_address"]
        slot_pin_addr: str | None = None
        if self.is_escrow:
            try:
                eff_payout_addr = normalize_evm_address(
                    acc["payout_address"], require_checksum_if_mixed=False
                )
            except ValueError as exc:
                raise SlotError(f"invalid EVM payout_address for escrow bounty: {exc}") from exc
            if is_zero_address(eff_payout_addr):
                raise SlotError("escrow payout_address must not be the zero address")
            if (
                self.settlement is not None
                and eff_payout_addr.lower() == str(self.settlement["contract"]).lower()
            ):
                raise SlotError("escrow payout_address must not equal the escrow contract")
            # Enforce immutable pinned payout_address against BOTH live assignment and durable pin!
            pinned_live = existing.payout_address if (existing and existing.payout_address) else ""
            pinned_dur = self.ledger.pinned_escrow_payout_address(self.bounty_id, spk) or ""
            pinned_existing = pinned_live or pinned_dur
            if pinned_existing and pinned_existing.lower() != eff_payout_addr.lower():
                raise SlotError("cannot change pinned payout_address on an existing escrow slot")
            if pinned_existing:
                eff_payout_addr = pinned_existing
            if (
                addr_holder := self._payout_addrs.get(eff_payout_addr.lower())
            ) is not None and addr_holder != spk:
                raise SlotError(
                    f"payout_address {eff_payout_addr} is already assigned to another seeder on escrow bounty {self.bounty_id}"
                )
            slot_pin_addr = eff_payout_addr

        sign_fn = lambda i: build_slot_assignment(
            self.signer_key,
            bounty_id=self.bounty_id,
            seeder_pubkey=spk,
            accept_event_id=accept_ev.id,
            slot_index=i,
            subnet_key=sub,
            payout_address=slot_pin_addr,
            created_at=(
                max(
                    int(time.time()) if created_at is None else int(created_at),
                    (self._revoked_ts.get(spk, -1) + 1),
                    (existing.slot_event.created_at + 1 if existing is not None else 0),
                )
            ),
        )
        try:
            slot_idx, s_json = self.ledger.claim_bounty_slot(
                bounty_id=self.bounty_id,
                epoch=epoch,
                seeder_pubkey=spk,
                subnet_key=sub,
                max_slots=max_s,
                endpoint=acc["endpoint"],
                peer_id=acc["peer_id"],
                payout_address=eff_payout_addr,
                accept_event_id=accept_ev.id,
                sign_slot=sign_fn,
                reject_duplicate_payout_address=self.is_escrow,
            )
        except ValueError as exc:
            raise SlotError(str(exc)) from exc
        slot_ev = Event.from_dict(json.loads(s_json))
        if existing is None:
            # Genuinely new assignment (initial or post-revocation) starts with a clean miss counter.
            self.ledger.clear_slot_misses(
                bounty_id=self.bounty_id, seeder_pubkey=spk, accept_event_id=accept_ev.id
            )
        if existing is not None and existing.subnet_key != sub:
            self._subnets.pop(existing.subnet_key, None)
        enrolled = EnrolledSlot(
            slot_idx,
            spk,
            accept_ev.id,
            acc["endpoint"],
            acc["peer_id"],
            eff_payout_addr,
            sub,
            slot_ev,
        )
        self.slots[spk], self._subnets[sub], self._slot_indices[slot_idx] = enrolled, spk, spk
        if self.is_escrow:
            self._payout_addrs[eff_payout_addr.lower()] = spk
        return enrolled

    def revoke_slot(
        self,
        seeder_pubkey: str,
        *,
        epoch: int,
        created_at: int | None = None,
        reason: str = "unresponsive",
    ) -> Event:
        """Sponsor-only: sign a newer Kind 33007 status='revoked' releasing capacity from next epoch (#8/#35)."""
        if not self.is_sponsor:
            raise SlotError("only the bounty sponsor may revoke Kind 33007 slots")
        slot = self.slots.get(seeder_pubkey)
        if slot is None:
            raise SlotError(f"seeder {seeder_pubkey[:12]} does not hold an active slot")
        ts_now = int(time.time()) if created_at is None else int(created_at)
        rev_ts = max(ts_now, int(slot.slot_event.created_at) + 1)
        rev_ev = build_slot_assignment(
            self.signer_key,
            bounty_id=self.bounty_id,
            seeder_pubkey=seeder_pubkey,
            accept_event_id=slot.accept_event_id,
            slot_index=slot.slot_index,
            subnet_key=slot.subnet_key,
            status="revoked",
            payout_address=(slot.payout_address if self.is_escrow else None),
            created_at=rev_ts,
        )
        self.ledger.revoke_bounty_slot(
            bounty_id=self.bounty_id,
            epoch=epoch,
            seeder_pubkey=seeder_pubkey,
            slot_index=slot.slot_index,
            subnet_key=slot.subnet_key,
            endpoint=slot.endpoint,
            peer_id=slot.peer_id,
            payout_address=slot.payout_address,
            accept_event_id=slot.accept_event_id,
            slot_event=rev_ev,
            slot_published=False,
        )
        self._revoked_accepts.setdefault(seeder_pubkey, set()).add(slot.accept_event_id)
        self._revoked_ts[seeder_pubkey] = max(self._revoked_ts.get(seeder_pubkey, -1), rev_ts)
        self.slots.pop(seeder_pubkey, None)
        if self._slot_indices.get(slot.slot_index) == seeder_pubkey:
            self._slot_indices.pop(slot.slot_index, None)
        # Keep self._subnets[slot.subnet_key] reserved for current epoch; reusable from next epoch.
        return rev_ev

    def issue_challenge(
        self,
        seeder_pubkey: str,
        *,
        epoch: int | None = None,
        now: int | None = None,
        nonce: str | None = None,
    ) -> Event:
        """Issue a signed random k-block non-pad challenge to an enrolled seeder for the current epoch."""
        if self.is_escrow and not self.is_authorized_verifier:
            raise SlotError("signer is not an authorized verifier for this escrow bounty")
        if self.offer["status"] != "active":
            raise SlotError(f"bounty {self.bounty_id} is {self.offer['status']}")
        if (slot := self.slots.get(seeder_pubkey)) is None or not slot.endpoint:
            raise SlotError(f"seeder {seeder_pubkey[:12]} does not hold an active claimed endpoint")
        ts = int(time.time()) if now is None else int(now)
        eff_epoch = self.epoch_for_time(ts)
        if epoch is not None and int(epoch) != eff_epoch:
            raise BountyEventError(f"epoch {epoch} does not match epoch_of({ts})={eff_epoch}")
        if (eff_epoch, seeder_pubkey) in self.attested_epochs:
            raise SlotError(f"epoch {eff_epoch} already attested for seeder {seeder_pubkey[:12]}")
        if self.is_escrow:
            if self.spent_atomic + self.amount_per_epoch_atomic > self.budget_atomic:
                raise SlotError("bounty budget exhausted")
        elif self.remaining_budget < self.amount_per_epoch:
            raise SlotError("bounty budget exhausted")
        n_hex = nonce or secrets.token_hex(32)
        picks = pick_challenge_blocks(
            self.meta, self.manifest_body, nonce=n_hex, k=int(self.offer["k_blocks"])
        )
        return build_challenge(
            self.signer_key,
            bounty_id=self.bounty_id,
            btmh=self.meta.btmh,
            challenge_id=secrets.token_hex(16),
            epoch=eff_epoch,
            seeder_pubkey=seeder_pubkey,
            nonce=n_hex,
            issued_at=ts,
            deadline_at=ts + int(self.offer["challenge_deadline_s"]),
            picks=picks,
            created_at=ts,
        )

    async def evaluate_response(
        self,
        challenge_ev: Event,
        response_ev: Event | None,
        *,
        current_epoch: int,
        received_at: int | float | None = None,
        probe_pick_index: int = 0,
        response_sync_clean: bool = True,
    ) -> Event | None:
        """Verify proof + run direct BT retrieval probe, atomically commit verdict/award, and return Attestation or Kind 33013 Voucher."""
        ts_exact = time.time() if received_at is None else float(received_at)
        ts = int(ts_exact)
        # #54 + Fix Loop #21: Authenticate challenge & check bounty/epoch/torrent context BEFORE any verdict branch!
        ch_ver = verify_challenge(challenge_ev, expected_pubkey=self.signer_key.pubkey_hex)
        if ch_ver["bounty_id"] != self.bounty_id:
            raise BountyEventError(
                f"challenge bounty_id {ch_ver['bounty_id']!r} does not match {self.bounty_id!r}"
            )
        if int(ch_ver["epoch"]) != int(current_epoch):
            raise BountyEventError(
                f"challenge epoch {ch_ver['epoch']} does not match current_epoch {current_epoch}"
            )
        if ch_ver["btmh"] != self.meta.btmh:
            raise BountyEventError(
                f"challenge btmh {ch_ver['btmh']!r} does not match {self.meta.btmh!r}"
            )
        ch_id_tag = get_d_tag(challenge_ev)
        seeder_pk = str(ch_ver["seeder_pubkey"])
        ek = (current_epoch, seeder_pk)
        if ek in self.attested_epochs:
            if (prev_ev := self.attested_events.get(ek)) is not None:
                return prev_ev
            if self.is_escrow:
                return None
        slot, passed, reason = self.slots.get(seeder_pk), False, "ok"
        budget_ok = self.spent_atomic + self.amount_per_epoch_atomic <= self.budget_atomic
        if slot is None or not slot.endpoint:
            reason = "unassigned_slot"
        elif ek in self.attested_epochs:
            reason = "replay"
        elif not budget_ok:
            reason = "budget_exhausted"
        elif response_ev is None:
            reason = "too_slow"
        else:
            try:
                verified = verify_proof_response(
                    challenge_ev,
                    response_ev,
                    sponsor_pubkey=self.signer_key.pubkey_hex,
                    seeder_pubkey=seeder_pk,
                    meta=self.meta,
                    manifest_body=self.manifest_body,
                    current_epoch=current_epoch,
                    received_at=ts_exact,
                    expected_k=int(self.offer["k_blocks"]),
                    expected_peer_id=slot.peer_id,
                    seen_challenges=self.seen_challenges,
                    expected_bounty_id=self.bounty_id,
                )
            except ProofError as exc:
                reason = exc.code
            else:
                pick, expected_blk = verified[probe_pick_index % len(verified)]
                probe = await self._probe(
                    endpoint=slot.endpoint,
                    meta=self.meta,
                    manifest_body=self.manifest_body,
                    file_path=pick["file_path"],
                    block_index=pick["block_index"],
                    expected_block=expected_blk,
                    expected_peer_id=slot.peer_id,
                    timeout=max(float(self.offer["challenge_deadline_s"]), 45.0),
                    allow_loopback=self.allow_loopback,
                )
                passed, reason = (True, "ok") if probe.ok else (False, probe.reason)

        self.last_eval_reason = reason

        assert self.settlement is not None
        if not self.is_authorized_verifier or self._verifier_evm_privkey is None:
            raise BountyEventError(
                "evaluating an evm_escrow_v1 bounty requires an authorized verifier Nostr key and matching verifier_evm.key"
            )
        if passed and slot is not None:
            seeder_evm = normalize_evm_address(slot.payout_address)
            if self.defer_voucher_for_epoch_agreement:
                outcome, v_json = (
                    self.ledger.record_escrow_pass(
                        self.bounty_id, current_epoch, seeder_pk, seeder_evm, created_at=ts_exact
                    ),
                    "",
                )
            else:
                from shardbee.payments.escrow import sign_voucher

                st = self.settlement

                def _sign_voucher_ev(cum_atomic: int) -> Event:
                    assert self._verifier_evm_privkey is not None and self.verifier_evm_address
                    sig_hex = sign_voucher(
                        self._verifier_evm_privkey,
                        chain_id=int(st["chain_id"]),
                        contract=str(st["contract"]),
                        bounty_id_bytes32=str(st["bounty_id_bytes32"]),
                        seeder=seeder_evm,
                        cumulative_amount=cum_atomic,
                    )
                    v_ts = (
                        min(max(ts, self._last_att_ts + 1), ts + 60)
                        if 0 < self._last_att_ts <= ts + 60
                        else ts
                    )
                    self._last_att_ts = (
                        max(self._last_att_ts, v_ts) if self._last_att_ts <= ts + 60 else v_ts
                    )
                    return build_bounty_voucher(
                        self.signer_key,
                        sponsor_pubkey=self.sponsor_pubkey,
                        bounty_id=self.bounty_id,
                        bounty_id_bytes32=str(st["bounty_id_bytes32"]),
                        chain_id=int(st["chain_id"]),
                        contract=str(st["contract"]),
                        token=str(st["token"]),
                        seeder_pubkey=seeder_pk,
                        seeder=seeder_evm,
                        cumulative_amount=cum_atomic,
                        through_epoch=current_epoch,
                        verifier=self.verifier_evm_address,
                        signature=sig_hex,
                        created_at=v_ts,
                    )

                outcome, _, v_json, _ = self.ledger.commit_escrow_passing_award(
                    bounty_id=self.bounty_id,
                    epoch=current_epoch,
                    seeder_pubkey=seeder_pk,
                    seeder_evm=seeder_evm,
                    amount_atomic=self.amount_per_epoch_atomic,
                    budget_atomic=self.budget_atomic,
                    sign_voucher_event=_sign_voucher_ev,
                )
            if outcome == "ok":
                v_ev = Event.from_dict(json.loads(v_json)) if v_json else None
                self.ledger.clear_slot_misses(
                    bounty_id=self.bounty_id,
                    seeder_pubkey=seeder_pk,
                    accept_event_id=slot.accept_event_id,
                )
                if len(parts := ch_id_tag.split(":")) == 3:
                    self.seen_challenges.add(parts[2])
                with contextlib.suppress(BountyEventError):
                    self.seen_challenges.add(
                        verify_challenge(challenge_ev, expected_pubkey=self.signer_key.pubkey_hex)[
                            "nonce"
                        ]
                    )
                self.attested_epochs.add(ek)
                if v_ev is not None:
                    self.attested_events[ek] = v_ev
                    self.spent_atomic = self.ledger.escrow_bounty_spent_atomic(self.bounty_id)
                    self.spent_budget = Decimal(self.spent_atomic) / (
                        Decimal(10) ** self.token_decimals
                    )
                return v_ev
            if outcome == "duplicate":
                self.attested_epochs.add(ek)
                if v_json:
                    prev_v = Event.from_dict(json.loads(v_json))
                    self.attested_events[ek] = prev_v
                    return prev_v
                return self.attested_events.get(ek)
            reason = "budget_exhausted"
            self.last_eval_reason = reason

        if seeder_pk:
            self.ledger.commit_escrow_failing_verdict(
                bounty_id=self.bounty_id,
                epoch=current_epoch,
                seeder_pubkey=seeder_pk,
                reason=reason,
            )
            self.attested_epochs.add(ek)
            if (
                slot is not None
                and reason not in ("unassigned_slot", "budget_exhausted", "replay", "stale_epoch")
                and int(ch_ver["issued_at"]) >= int(self.offer["start_at"])
                and (
                    (response_ev is not None and reason != "too_slow")
                    or (response_sync_clean and ts_exact > int(ch_ver["deadline_at"]))
                )
            ):
                self.ledger.record_slot_miss(
                    bounty_id=self.bounty_id,
                    seeder_pubkey=seeder_pk,
                    accept_event_id=slot.accept_event_id,
                    epoch=current_epoch,
                    reason=reason,
                    recorded_at=ts_exact,
                )
        return None
