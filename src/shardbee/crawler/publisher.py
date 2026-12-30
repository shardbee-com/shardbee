"""Idempotent, ACK-aware, rate-paced ext-btv1-1 event publisher for shardbee-crawler (M9 D5)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.constants import (
    DATASET_MANIFEST_SCHEMA,
    DEFAULT_CRAWLER_PUBLISH_PACE_S,
    DEFAULT_TORRENT_BLOB_BASE_URL,
    HF_SELECTED_EXT_SOURCE,
    INLINE_TORRENT_MAX_BYTES,
    MANIFEST_MAX_EVENT_BYTES,
    MANIFEST_SCHEMA,
    PROFILE_PF_HYBRID,
    TORRENT_BLOB_MAX_BYTES,
)
from shardbee.crawler.hfstream import HFSelectionConflictError, HFSkippedError, HFStreamResult
from shardbee.crawler.policy import (
    CrawledCandidate,
    candidate_fingerprint,
    candidate_sha256,
    merge_crawler_trackers,
)
from shardbee.crawler.state import CrawlerState, atomic_write_bytes, utc_day_bucket
from shardbee.curator import (
    JCS_MAX_INT,
    MAX_LICENSE_LEN as CURATOR_MAX_LICENSE_LEN,
    CuratorError,
    build_crawler_status_event,
    decode_hf_job_selection,
)
from shardbee.dataset_policy import release_eligible
from shardbee.licenses import normalize_license
from shardbee.manifest import (
    DatasetPolicyError,
    build_ext_v1_manifest,
    build_manifest_event,
    build_refs_event,
    fit_dataset_manifest_event,
    hf_release_matches_selection,
    jcs_canonicalize,
    make_torrent_file_entry,
    manifest_asset_type,
    serialized_event_bytes,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool


@dataclass
class PublishCycleSummary:
    published_new: int = 0
    retried_acks: int = 0
    unchanged: int = 0
    queued_review: int = 0
    skipped: int = 0
    events_sent: int = 0
    errors: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "published_new": self.published_new,
            "retried_acks": self.retried_acks,
            "unchanged": self.unchanged,
            "queued_review": self.queued_review,
            "skipped": self.skipped,
            "events_sent": self.events_sent,
            "errors": self.errors,
        }


class CrawlerPublisher:
    """Signs and publishes ext-btv1-1 Kind 33003 + Kind 33004 events with persistent per-relay ACKs.

    Never emits Kind 2003 NIP-35 mirrors for crawled items, never re-publishes already-ACKed
    events on subsequent cycles, and paces publishes at <= 1 model per `pace_s`.
    """

    def __init__(
        self,
        keypair: KeyPair,
        state: CrawlerState,
        *,
        relays: Iterable[str] = (),
        allow_loopback: bool = False,
        pace_s: float = DEFAULT_CRAWLER_PUBLISH_PACE_S,
        torrent_blob_dir: Path | str | None = None,
        torrent_blob_base_url: str = DEFAULT_TORRENT_BLOB_BASE_URL,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.keypair = keypair
        self.state = state
        self.relays = tuple(dict.fromkeys(r.strip() for r in relays if r and r.strip()))
        self.allow_loopback = allow_loopback
        self.pace_s = max(0.0, float(pace_s))
        self.torrent_blob_dir = Path(torrent_blob_dir) if torrent_blob_dir else None
        self.torrent_blob_base_url = (torrent_blob_base_url or "").rstrip("/")
        self._clock = clock
        self._last_publish_ts: float | None = None

    async def _pace_if_needed(self) -> None:
        if self.pace_s <= 0.0 or self._last_publish_ts is None:
            return
        elapsed = self._clock() - self._last_publish_ts
        if elapsed < self.pace_s:
            await asyncio.sleep(self.pace_s - elapsed)

    async def _publish_to_missing_relays(
        self,
        ev: Event,
        *,
        now: float,
        target_relays: list[str] | None = None,
    ) -> tuple[int, dict[str, tuple[bool, str]]]:
        if not self.relays:
            return 0, {}
        if target_relays is None:
            acked = self.state.get_acked_relays(ev.id)
            missing = [r for r in self.relays if r not in acked]
        else:
            missing = list(target_relays)
        if not missing:
            return 0, {}
        async with RelayPool(missing, allow_loopback=self.allow_loopback) as pool:
            res = await pool.publish(ev)
        self.state.record_relay_acks(ev.id, res, updated_at=now)
        return len(missing), res

    def _eligible_retry_relays(
        self, event_id: str, *, now: float, retry_cooldown_s: float
    ) -> list[str]:
        records = self.state.get_relay_ack_records(event_id)
        eligible: list[str] = []
        for r in self.relays:
            rec = records.get(r)
            if rec is None:
                eligible.append(r)
                continue
            acked, msg, updated_at = rec
            if acked:
                continue
            low = msg.strip().lower()
            if low.startswith(("blocked:", "restricted:")):
                continue
            if retry_cooldown_s > 0.0 and (now - updated_at) < retry_cooldown_s:
                continue
            eligible.append(r)
        return eligible

    def _build_signed_pair(self, cand: CrawledCandidate, *, ts: int) -> tuple[Event, Event]:
        lic = normalize_license(cand.license)
        ext: dict[str, Any] = {"source": cand.source}
        if cand.summary:
            ext["summary"] = cand.summary
        if cand.source_url:
            ext["source_url"] = cand.source_url
        manifest_ev, _body = build_ext_v1_manifest(
            self.keypair,
            repo=cand.repo,
            btih=cand.btih,
            license_spdx=lic,
            files=[dict(f) for f in cand.files],
            trackers=list(cand.trackers),
            ext=ext,
            created_at=ts,
        )
        verify_manifest_event(manifest_ev)
        refs_ev = build_refs_event(
            self.keypair,
            cand.repo,
            {"main": cand.btih},
            created_at=ts,
        )
        verify_refs_event(refs_ev)
        return manifest_ev, refs_ev

    async def process_candidate(
        self,
        cand: CrawledCandidate,
        *,
        summary: PublishCycleSummary | None = None,
        retry_pending: bool = True,
        clear_pending_review: bool = True,
    ) -> str:
        """Process one candidate: enqueue for review, skip unchanged, retry missing ACKs, or publish."""
        now = float(self._clock())
        if not cand.auto_publish:
            _rid, queued = self.state.enqueue_review(cand, now=now)
            if summary is not None:
                if queued:
                    summary.queued_review += 1
                else:
                    summary.skipped += 1
            return "queued" if queued else "skipped"

        eff_cand_lic = normalize_license(cand.license)
        if eff_cand_lic != cand.license:
            cand = replace(cand, license=eff_cand_lic)

        fp = candidate_fingerprint(cand)
        existing = self.state.get_published(cand.btih)
        if existing is not None and str(existing["fingerprint"]) == fp:
            if not retry_pending:
                if summary is not None:
                    summary.unchanged += 1
                return "unchanged"
            manifest_ev = Event.from_dict(json.loads(existing["manifest_event_json"]))
            refs_ev = Event.from_dict(json.loads(existing["refs_event_json"]))
            acked_m = self.state.get_acked_relays(manifest_ev.id)
            acked_r = self.state.get_acked_relays(refs_ev.id)
            need_m = [r for r in self.relays if r not in acked_m]
            need_r = [r for r in self.relays if r not in acked_r]
            if not need_m and not need_r:
                if summary is not None:
                    summary.unchanged += 1
                return "unchanged"
            await self._pace_if_needed()
            sent = 0
            if need_m:
                n_m, _ = await self._publish_to_missing_relays(
                    manifest_ev, now=now, target_relays=need_m
                )
                sent += n_m
            if need_r:
                n_r, _ = await self._publish_to_missing_relays(
                    refs_ev, now=now, target_relays=need_r
                )
                sent += n_r
            self._last_publish_ts = float(self._clock())
            if summary is not None:
                summary.retried_acks += 1
                summary.events_sent += sent
            return "retried"

        ts = int(now)
        if cand.source != "official" and self.state.repo_taken_by_other(cand.repo, cand.btih):
            # Never let an untrusted source repoint a repo name another torrent already owns.
            cand = replace(
                cand, auto_publish=False, review_reason="repo name already used by another torrent"
            )
            _rid, queued = self.state.enqueue_review(cand, now=now)
            if summary is not None:
                if queued:
                    summary.queued_review += 1
                else:
                    summary.skipped += 1
            return "queued" if queued else "skipped"
        if existing is not None:
            prev_m = Event.from_dict(json.loads(existing["manifest_event_json"]))
            prev_r = Event.from_dict(json.loads(existing["refs_event_json"]))
            ts = max(ts, prev_m.created_at + 1, prev_r.created_at + 1)

        manifest_ev, refs_ev = self._build_signed_pair(cand, ts=ts)
        self.state.save_published(
            btih=cand.btih,
            repo=cand.repo,
            fingerprint=fp,
            source=cand.source,
            manifest_ev=manifest_ev,
            refs_ev=refs_ev,
            updated_at=now,
            clear_pending_review=clear_pending_review,
        )

        sent = 0
        if self.relays:
            await self._pace_if_needed()
            n_m, _ = await self._publish_to_missing_relays(manifest_ev, now=now)
            n_r, _ = await self._publish_to_missing_relays(refs_ev, now=now)
            sent = n_m + n_r
            self._last_publish_ts = float(self._clock())

        if summary is not None:
            summary.published_new += 1
            summary.events_sent += sent
        return "published"

    def _primary_relay_acked(self, *event_ids: str) -> bool:
        if not self.relays:
            return True
        primary = self.relays[0]
        for eid in event_ids:
            if not eid:
                continue
            if primary not in self.state.get_acked_relays(eid):
                return False
        return True

    @staticmethod
    def _is_permanent_relay_rejection(msg: str) -> bool:
        return msg.strip().lower().startswith(("blocked:", "invalid:", "restricted:", "pow:"))

    def _primary_permanent_rejection(self, *event_ids: str) -> str:
        if not self.relays:
            return ""
        primary = self.relays[0]
        for eid in event_ids:
            if not eid:
                continue
            rec = self.state.get_relay_ack_records(eid).get(primary)
            if rec is not None and not rec[0] and self._is_permanent_relay_rejection(rec[1]):
                return rec[1]
        return ""

    def refresh_pending_hf_job_acks(self) -> int:
        """Promote pending_ack HF jobs to published on primary ACK or failed on permanent rejection (Items 2 & 6)."""
        updated = 0
        now = float(self._clock())
        for job in self.state.list_pending_ack_hf_jobs(limit=100):
            rel = self.state.get_hf_release(str(job["repo"]), str(job.get("commit_sha") or ""))
            if rel is None:
                continue
            ondemand_mode = int(job.get("is_ondemand") or 0)
            rel_body = json.loads(
                Event.from_dict(json.loads(str(rel["manifest_event_json"]))).content
            )
            try:
                ondemand_mode, selected_paths = decode_hf_job_selection(job)
                sel_ok = hf_release_matches_selection(rel_body, selected_paths=selected_paths)
            except CuratorError as exc:
                sel_ok, new_state, new_reason = False, "failed", f"invalid_selection_intent: {exc}"
            else:
                new_state, new_reason = ("failed", "selection_conflict") if not sel_ok else ("", "")
            m_id = str(rel["manifest_event_id"])
            r_id = str(rel.get("refs_event_id") or "")
            if sel_ok:
                if m_id and self._primary_relay_acked(m_id, r_id):
                    new_state, new_reason = "published", ""
                elif perm_msg := self._primary_permanent_rejection(m_id, r_id):
                    new_state, new_reason = "failed", perm_msg
                else:
                    continue
            self.state.upsert_hf_job(
                job_id=str(job["job_id"]),
                request_id=str(job.get("request_id", "")),
                curator=str(job.get("curator", "")),
                repo=str(job["repo"]),
                revision=str(job.get("revision", "")),
                commit_sha=str(job.get("commit_sha", "")),
                is_ondemand=ondemand_mode,
                max_size_bytes=int(job.get("max_size_bytes", 0)),
                state=new_state,
                bytes_done=int(job.get("bytes_total", 0)),
                bytes_total=int(job.get("bytes_total", 0)),
                btih="" if not sel_ok else str(rel["btih"]),
                btmh="" if not sel_ok else str(rel["btmh"]),
                reason=new_reason,
                requested_at=int(job.get("requested_at", 0)),
                now=now,
            )
            updated += 1
        return updated

    def refresh_pending_decision_acks(self) -> int:
        """Promote curator_decisions from pending_ack -> published once primary relay ACKs arrive."""
        promoted = 0
        now_i = int(self._clock())
        for dec in self.state.list_curator_decisions(limit=50):
            if dec["status"] != "pending_ack":
                continue
            m_id = str(dec.get("manifest_event_id") or "")
            r_id = str(dec.get("refs_event_id") or "")
            if m_id and self._primary_relay_acked(m_id, r_id):
                self.state.upsert_curator_decision(
                    btih=str(dec["btih"]),
                    candidate_sha256=str(dec["candidate_sha256"]),
                    curator=str(dec.get("curator", "")),
                    action=str(dec["action"]),
                    status="published",
                    decided_at=int(dec["decided_at"]),
                    updated_at=now_i,
                    reason=str(dec.get("reason", "")),
                    repo=str(dec.get("repo", "")),
                    license_spdx=str(dec.get("license", "")),
                    manifest_event_id=m_id,
                    refs_event_id=r_id,
                )
                promoted += 1
        return promoted

    async def retry_pending_acks(
        self,
        *,
        max_models: int = 20,
        retry_cooldown_s: float = 3600.0,
        summary: PublishCycleSummary | None = None,
    ) -> set[str]:
        """SQL-bounded retry of stored published ext & HF events to eligible un-ACKed relays."""
        if not self.relays or max_models <= 0:
            return set()
        retried_btihs: set[str] = set()
        now = float(self._clock())
        rows = self.state.list_published_for_retry(
            self.relays, limit=max_models, now=now, retry_cooldown_s=retry_cooldown_s
        )
        for row in rows:
            if len(retried_btihs) >= max_models:
                break
            try:
                now = float(self._clock())
                btih = str(row["btih"]).lower()
                manifest_ev = Event.from_dict(json.loads(str(row["manifest_event_json"])))
                if not release_eligible(
                    json.loads(manifest_ev.content),
                    manifest_ev.pubkey,
                    trusted_crawlers=(self.keypair.pubkey_hex,),
                )[0]:
                    continue
                refs_ev = Event.from_dict(json.loads(str(row["refs_event_json"])))
                need_m = self._eligible_retry_relays(
                    manifest_ev.id, now=now, retry_cooldown_s=retry_cooldown_s
                )
                need_r = self._eligible_retry_relays(
                    refs_ev.id, now=now, retry_cooldown_s=retry_cooldown_s
                )
                if not need_m and not need_r:
                    continue
                await self._pace_if_needed()
                sent = 0
                if need_m:
                    n_m, _ = await self._publish_to_missing_relays(
                        manifest_ev, now=now, target_relays=need_m
                    )
                    sent += n_m
                if need_r:
                    n_r, _ = await self._publish_to_missing_relays(
                        refs_ev, now=now, target_relays=need_r
                    )
                    sent += n_r
                self._last_publish_ts = float(self._clock())
                retried_btihs.add(btih)
                if summary is not None:
                    summary.retried_acks += 1
                    summary.events_sent += sent
            except Exception:  # noqa: BLE001 - isolate per-row retry errors
                if summary is not None:
                    summary.errors += 1

        # Also retry un-ACKed HF hybrid releases within remaining budget.
        rem = max_models - len(retried_btihs)
        if rem > 0:
            hf_rows = self.state.list_hf_releases_for_retry(
                self.relays, limit=rem, now=float(self._clock()), retry_cooldown_s=retry_cooldown_s
            )
            for hrow in hf_rows:
                if len(retried_btihs) >= max_models:
                    break
                try:
                    now = float(self._clock())
                    manifest_ev = Event.from_dict(json.loads(str(hrow["manifest_event_json"])))
                    if not release_eligible(
                        json.loads(manifest_ev.content),
                        manifest_ev.pubkey,
                        trusted_crawlers=(self.keypair.pubkey_hex,),
                    )[0]:
                        continue
                    refs_raw = str(hrow.get("refs_event_json") or "")
                    refs_ev = Event.from_dict(json.loads(refs_raw)) if refs_raw else None
                    need_m = self._eligible_retry_relays(
                        manifest_ev.id, now=now, retry_cooldown_s=retry_cooldown_s
                    )
                    need_r = (
                        self._eligible_retry_relays(
                            refs_ev.id, now=now, retry_cooldown_s=retry_cooldown_s
                        )
                        if refs_ev is not None
                        else []
                    )
                    if not need_m and not need_r:
                        continue
                    await self._pace_if_needed()
                    sent = 0
                    if need_m:
                        n_m, _ = await self._publish_to_missing_relays(
                            manifest_ev, now=now, target_relays=need_m
                        )
                        sent += n_m
                    if need_r and refs_ev is not None:
                        n_r, _ = await self._publish_to_missing_relays(
                            refs_ev, now=now, target_relays=need_r
                        )
                        sent += n_r
                    self._last_publish_ts = float(self._clock())
                    retried_btihs.add(str(hrow["btih"]).lower())
                    if summary is not None:
                        summary.retried_acks += 1
                        summary.events_sent += sent
                except Exception:  # noqa: BLE001
                    if summary is not None:
                        summary.errors += 1

        self.refresh_pending_decision_acks()
        self.refresh_pending_hf_job_acks()
        return retried_btihs

    async def process_batch(self, candidates: Iterable[CrawledCandidate]) -> PublishCycleSummary:
        summary = PublishCycleSummary()
        for cand in candidates:
            try:
                await self.process_candidate(cand, summary=summary)
            except (ValueError, TypeError, OSError):
                summary.errors += 1
        return summary

    async def approve_review_item(
        self,
        review_id: int,
        *,
        license_spdx: str | None = None,
        repo_override: str | None = None,
        allow_override_rejected: bool = False,
    ) -> dict[str, Any]:
        """Approve a queued review item and publish it with optional license/repo overrides."""
        item = self.state.get_review_item(review_id)
        if item is None:
            raise KeyError(f"review item {review_id} not found")
        if item["status"] == "rejected" and not allow_override_rejected:
            raise ValueError(f"review item {review_id} was already rejected")
        cand = CrawledCandidate.from_dict(item["candidate"])
        has_override = isinstance(license_spdx, str) and bool(license_spdx.strip())
        raw_lic = license_spdx if has_override else (cand.license or cand.license_hint)
        eff_lic = normalize_license(raw_lic, reject_openface=has_override)
        eff_repo = cand.repo
        if repo_override is not None and repo_override.strip():
            clean_repo = repo_override.strip()
            if "openface.co" in clean_repo.lower() or len(clean_repo) > 160:
                raise ValueError(f"invalid repo override: {repo_override!r}")
            safety.validate_rel_path(clean_repo)
            eff_repo = clean_repo
        approved_cand = replace(
            cand,
            repo=eff_repo,
            license=eff_lic,
            auto_publish=True,
            review_reason="",
        )
        if approved_cand.source != "official" and self.state.repo_taken_by_other(
            approved_cand.repo, approved_cand.btih
        ):
            raise ValueError(
                f"repo {approved_cand.repo!r} is already used by another torrent; "
                "approve with a different repo"
            )
        summary = PublishCycleSummary()
        action = await self.process_candidate(
            approved_cand, summary=summary, clear_pending_review=False
        )
        self.state.set_review_status(review_id, "approved", now=float(self._clock()))
        pub_row = self.state.get_published(approved_cand.btih)
        m_id = str(pub_row["manifest_event_id"]) if pub_row else ""
        r_id = str(pub_row["refs_event_id"]) if pub_row else ""
        primary_acked = self._primary_relay_acked(m_id, r_id) if m_id else False
        return {
            "review_id": review_id,
            "btih": approved_cand.btih,
            "repo": approved_cand.repo,
            "license": eff_lic,
            "action": action,
            "events_sent": summary.events_sent,
            "manifest_event_id": m_id,
            "refs_event_id": r_id,
            "primary_acked": primary_acked,
        }

    def _write_torrent_blob_atomic(self, raw_torrent: bytes) -> tuple[str, Path | None]:
        """Atomically persist <= 2 MiB .torrent metadata blob BEFORE Kind 33003 publication (M10 D4)."""
        if not (0 < len(raw_torrent) <= TORRENT_BLOB_MAX_BYTES):
            raise ValueError(
                f".torrent metadata length {len(raw_torrent)} exceeds {TORRENT_BLOB_MAX_BYTES} byte cap"
            )
        sha64 = hashlib.sha256(raw_torrent).hexdigest()
        if self.torrent_blob_dir is None:
            if len(raw_torrent) > INLINE_TORRENT_MAX_BYTES:
                raise ValueError(
                    "torrent exceeds 32 KiB inline cap and --torrent-blob-dir is not configured"
                )
            return sha64, None
        self.torrent_blob_dir.mkdir(parents=True, exist_ok=True)
        dest = self.torrent_blob_dir / f"{sha64}.torrent"
        if dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == sha64:
            return sha64, dest
        atomic_write_bytes(dest, raw_torrent, mode=0o644)
        return sha64, dest

    async def publish_hf_hybrid_release(
        self,
        result: HFStreamResult,
        *,
        trackers: Sequence[str] = (),
        is_historical_pin: bool = False,
    ) -> dict[str, Any]:
        """Write .torrent metadata blob atomically, then sign & publish pf-hybrid-1 Kind 33003/33004 (D4/D5/D6)."""
        plan = result.plan
        built = result.built
        now = float(self._clock())
        ts = int(now)

        # 1. Pre-compute blob URL, build & validate Kind 33003 size (<= 240 KiB) BEFORE writing blob/DB (Item 2)!
        sha64 = hashlib.sha256(built.raw).hexdigest()
        will_write_blob = self.torrent_blob_dir is not None
        urls: list[str] = []
        if will_write_blob and self.torrent_blob_base_url:
            urls = [f"{self.torrent_blob_base_url}/{sha64}.torrent"]

        tf = make_torrent_file_entry(built.raw, urls=urls)
        eff_trackers = list(merge_crawler_trackers(trackers))
        files_entries: list[dict[str, Any]] = []
        for fp in plan.files:
            entry: dict[str, Any] = {
                "path": fp.path,
                "size": built.file_sizes[fp.path],
                "sha256": built.file_hashes[fp.path],
                "role": fp.role,
            }
            if built.file_sizes[fp.path] > 0:
                entry["pieces_root"] = built.file_roots[fp.path]
            files_entries.append(entry)

        selected_paths = plan.include_paths or None
        ext_meta: dict[str, Any] = {
            "source": HF_SELECTED_EXT_SOURCE if selected_paths is not None else "hf_stream"
        }
        clean_summary = (plan.summary or "").strip()
        if clean_summary:
            ext_meta["summary"] = clean_summary

        is_ds = plan.repo_type == "dataset"
        t_entry: dict[str, Any] = {
            "btih": built.btih,
            "btmh": built.btmh,
            "profile": PROFILE_PF_HYBRID,
            "role": "own",
        }
        if not is_ds:
            t_entry["file_map"] = {fp.path: fp.path for fp in plan.files}
        hf_origin: dict[str, Any] = {
            "repo": plan.upstream_repo or plan.repo if is_ds else plan.repo,
            "commit": plan.commit,
            "upstream_digest_alg": "sha256",
        }
        if is_ds:
            hf_origin["repo_type"] = "dataset"
        body: dict[str, Any] = {
            "schema": DATASET_MANIFEST_SCHEMA if is_ds else MANIFEST_SCHEMA,
            "repo": plan.repo,
            "revision": plan.commit,
            "files": files_entries,
            "torrents": [t_entry],
            "torrent_file": tf,
            "web_seeds": [],
            "trackers": eff_trackers,
            "license": plan.license,
            "hf_origin": hf_origin,
            "ext": ext_meta,
        }
        if is_ds:
            ds_obj: dict[str, Any] = {
                "skipped": {"files": plan.skipped_files, "bytes": plan.skipped_bytes}
            }
            if plan.size_category:
                ds_obj["size_category"] = plan.size_category
            body["dataset"] = ds_obj
            if not release_eligible(
                body, self.keypair.pubkey_hex, trusted_crawlers=(self.keypair.pubkey_hex,)
            )[0]:
                raise HFSkippedError(
                    "contested_license",
                    f"{plan.repo} has a license that isn't on ShardBee's open list ({plan.license}); "
                    "only an independent publisher can publish it",
                )
        existing_rel = self.state.get_hf_release(plan.repo, plan.commit)
        if existing_rel is not None:
            prev_m = Event.from_dict(json.loads(str(existing_rel["manifest_event_json"])))
            if not hf_release_matches_selection(
                json.loads(prev_m.content), selected_paths=selected_paths
            ):
                raise HFSelectionConflictError("selection_conflict")
            ts = max(ts, prev_m.created_at + 1)

        if is_ds:
            try:
                manifest_ev = fit_dataset_manifest_event(
                    self.keypair, body, created_at=ts, drop_auto_summary=result.summary_from_readme
                )
            except DatasetPolicyError as exc:
                raise HFSkippedError(exc.reason, str(exc)) from exc
        else:
            manifest_ev = build_manifest_event(self.keypair, body, created_at=ts)
            if (
                serialized_event_bytes(manifest_ev) > MANIFEST_MAX_EVENT_BYTES
                and result.summary_from_readme
                and "summary" in body["ext"]
            ):
                body["ext"].pop("summary", None)
                manifest_ev = build_manifest_event(self.keypair, body, created_at=ts)
            if serialized_event_bytes(manifest_ev) > MANIFEST_MAX_EVENT_BYTES:
                raise HFSkippedError(
                    "manifest_too_large",
                    f"serialized manifest for {plan.repo}@{plan.commit} exceeds {MANIFEST_MAX_EVENT_BYTES} bytes",
                )
        verify_manifest_event(manifest_ev, torrent_bytes=built.raw)

        # 2. Atomically write verified .torrent blob BEFORE saving/publishing Kind 33003!
        sha64, blob_path = self._write_torrent_blob_atomic(built.raw)

        # D6: Explicit @<old-sha> historical imports MUST NEVER overwrite a newer refs.main!
        latest_repo_rel = self.state.latest_hf_release_for_repo(plan.repo)
        skip_refs = (
            is_historical_pin
            and latest_repo_rel is not None
            and str(latest_repo_rel["commit_sha"]).lower() != plan.commit.lower()
        )
        refs_ev: Event | None = None
        if not skip_refs:
            refs_ts = ts
            # Item 11: query latest release WITH refs_event_json != '' so historical pins don't hide prev_r!
            latest_refs_rel = self.state.latest_hf_release_with_refs(plan.repo)
            if latest_refs_rel is not None and latest_refs_rel.get("refs_event_json"):
                prev_r = Event.from_dict(json.loads(str(latest_refs_rel["refs_event_json"])))
                refs_ts = max(refs_ts, prev_r.created_at + 1)
            refs_ev = build_refs_event(
                self.keypair,
                plan.repo,
                {"main": plan.commit},
                created_at=refs_ts,
                asset_type="dataset" if is_ds else "model",
            )
            verify_refs_event(refs_ev)

        self.state.save_hf_release(
            repo=plan.repo,
            commit_sha=plan.commit,
            weights_set_sha256=plan.weights_set_sha256,
            btih=built.btih,
            btmh=built.btmh,
            torrent_sha256=sha64,
            total_bytes=plan.total_bytes,
            manifest_ev=manifest_ev,
            refs_ev=refs_ev,
            is_historical_pin=is_historical_pin,
            now=now,
        )

        sent = 0
        permanent_reject = False
        reject_reason = ""
        if self.relays:
            primary = self.relays[0]
            await self._pace_if_needed()
            n_m, acks_m = await self._publish_to_missing_relays(manifest_ev, now=now)
            sent += n_m
            pm_ok, pm_msg = acks_m.get(primary, (True, ""))
            if not pm_ok and self._is_permanent_relay_rejection(pm_msg):
                permanent_reject = True
                reject_reason = pm_msg
            if refs_ev is not None:
                n_r, acks_r = await self._publish_to_missing_relays(refs_ev, now=now)
                sent += n_r
                pr_ok, pr_msg = acks_r.get(primary, (True, ""))
                if (
                    not pr_ok
                    and self._is_permanent_relay_rejection(pr_msg)
                    and not permanent_reject
                ):
                    permanent_reject = True
                    reject_reason = pr_msg
            self._last_publish_ts = float(self._clock())

        primary_acked = self._primary_relay_acked(
            manifest_ev.id, refs_ev.id if refs_ev is not None else ""
        )

        return {
            "repo": plan.repo,
            "commit": plan.commit,
            "btih": built.btih,
            "btmh": built.btmh,
            "torrent_sha256": sha64,
            "blob_path": str(blob_path) if blob_path else None,
            "manifest_event_id": manifest_ev.id,
            "refs_event_id": refs_ev.id if refs_ev else "",
            "refs_updated": refs_ev is not None,
            "events_sent": sent,
            "primary_acked": primary_acked,
            "permanent_reject": permanent_reject,
            "reject_reason": reject_reason,
        }

    async def publish_hf_refs_update(
        self, repo: str, commit_sha: str, *, selected_paths: Sequence[str] | None = None
    ) -> dict[str, Any]:
        """Publish a monotonic Kind 33004 refs.main update for an already-stored HF release without re-streaming (Round 2 Item 5)."""
        rel = self.state.get_hf_release(repo, commit_sha)
        if rel is None:
            raise KeyError(f"HF release not found: {repo}@{commit_sha}")
        manifest_ev = Event.from_dict(json.loads(str(rel["manifest_event_json"])))
        m_body = json.loads(manifest_ev.content)
        if not hf_release_matches_selection(m_body, selected_paths=selected_paths):
            raise HFSelectionConflictError("selection_conflict")
        ok_el, rsn_el = release_eligible(
            m_body, manifest_ev.pubkey, trusted_crawlers=(self.keypair.pubkey_hex,)
        )
        if not ok_el:
            raise HFSkippedError("contested_license", f"{repo} is not eligible: {rsn_el}")
        now = float(self._clock())
        refs_ts = int(now)
        latest_refs_rel = self.state.latest_hf_release_with_refs(repo)
        if latest_refs_rel is not None and latest_refs_rel.get("refs_event_json"):
            prev_r = Event.from_dict(json.loads(str(latest_refs_rel["refs_event_json"])))
            refs_ts = max(refs_ts, prev_r.created_at + 1)
        refs_ev = build_refs_event(
            self.keypair,
            repo,
            {"main": commit_sha.lower()},
            created_at=refs_ts,
            asset_type=manifest_asset_type(m_body),
        )
        verify_refs_event(refs_ev)
        self.state.save_hf_release(
            repo=repo,
            commit_sha=commit_sha,
            weights_set_sha256=str(rel["weights_set_sha256"]),
            btih=str(rel["btih"]),
            btmh=str(rel["btmh"]),
            torrent_sha256=str(rel["torrent_sha256"]),
            total_bytes=int(rel["total_bytes"]),
            manifest_ev=manifest_ev,
            refs_ev=refs_ev,
            is_historical_pin=False,
            now=now,
        )
        sent = 0
        permanent_reject = False
        reject_reason = ""
        if self.relays:
            primary = self.relays[0]
            await self._pace_if_needed()
            n_r, acks_r = await self._publish_to_missing_relays(refs_ev, now=now)
            sent += n_r
            pr_ok, pr_msg = acks_r.get(primary, (True, ""))
            if not pr_ok and self._is_permanent_relay_rejection(pr_msg):
                permanent_reject, reject_reason = True, pr_msg
            self._last_publish_ts = float(self._clock())
        primary_acked = self._primary_relay_acked(manifest_ev.id, refs_ev.id)
        return {
            "repo": repo,
            "commit": commit_sha,
            "btih": str(rel["btih"]),
            "btmh": str(rel["btmh"]),
            "manifest_event_id": manifest_ev.id,
            "refs_event_id": refs_ev.id,
            "refs_updated": True,
            "events_sent": sent,
            "primary_acked": primary_acked,
            "permanent_reject": permanent_reject,
            "reject_reason": reject_reason,
        }

    async def publish_crawler_status(
        self,
        *,
        daily_budget_limit: int,
        min_interval_s: float = 0.0,
        force: bool = False,
    ) -> dict[str, Any]:
        """Publish bounded Kind 33012 shardbee:crawler:status when content changed or ACKs are missing (D2)."""
        self.refresh_pending_decision_acks()
        self.refresh_pending_hf_job_acks()
        now = float(self._clock())
        now_i = int(now)

        pending_total = self.state.count_review(status="pending")
        pending_rows = self.state.list_review_queue(status="pending", limit=60)
        review_items: list[dict[str, Any]] = []
        for row in pending_rows:
            try:
                cand_dict = row["candidate"]
                if not isinstance(cand_dict, dict):
                    continue
                btih_s = str(row["btih"]).strip().lower()
                if len(btih_s) != 40 or not all(c in "0123456789abcdef" for c in btih_s):
                    continue
                files = cand_dict.get("files") or ()
                total_b = 0
                bad_size = False
                for f in files:
                    sz = f.get("size", 0) if isinstance(f, dict) else -1
                    if (
                        isinstance(sz, bool)
                        or not isinstance(sz, int)
                        or sz < 0
                        or sz > JCS_MAX_INT
                    ):
                        bad_size = True
                        break
                    total_b += sz
                    if total_b > JCS_MAX_INT:
                        bad_size = True
                        break
                if bad_size:
                    continue
                csha = candidate_sha256(cand_dict)
                sample = [
                    str(f["path"]) for f in files[:5] if isinstance(f, dict) and f.get("path")
                ]
                raw_hint = str(cand_dict.get("license_hint", "") or "")
                clean_hint = (
                    normalize_license(raw_hint, max_len=CURATOR_MAX_LICENSE_LEN)
                    if raw_hint.strip()
                    else ""
                )
                review_items.append(
                    {
                        "btih": btih_s,
                        "candidate_sha256": csha,
                        "source": str(row["source"]),
                        "repo": str(row["repo"]),
                        "reason": str(row["reason"]),
                        "license_hint": clean_hint,
                        "incompatible_license": False,
                        "bytes": total_b,
                        "file_count": len(files),
                        "sample_files": sample,
                        "source_url": str(cand_dict.get("source_url") or ""),
                    }
                )
            except Exception:  # noqa: BLE001 - isolate corrupt persisted review row (Item 8)
                continue

        dec_rows = self.state.list_curator_decisions(limit=50)
        decisions: list[dict[str, Any]] = []
        for d in dec_rows:
            entry: dict[str, Any] = {
                "btih": str(d["btih"]).lower(),
                "candidate_sha256": str(d["candidate_sha256"]).lower(),
                "action": str(d["action"]),
                "status": str(d["status"]),
                "decided_at": int(d["decided_at"]),
                "updated_at": int(d["updated_at"]),
            }
            if d.get("curator"):
                entry["curator"] = str(d["curator"]).lower()
            if d.get("reason"):
                entry["reason"] = str(d["reason"])
            if d.get("repo"):
                entry["repo"] = str(d["repo"])
            if d.get("license"):
                entry["license"] = str(d["license"])
            if d.get("license_hint"):
                entry["license_hint"] = str(d["license_hint"])
            if d.get("incompatible_license") or d.get("status") == "rejected":
                entry["incompatible_license"] = bool(d.get("incompatible_license", False))
            decisions.append(entry)

        job_rows = self.state.list_hf_jobs(limit=50)
        hf_jobs: list[dict[str, Any]] = []
        for j in job_rows:
            hf_jobs.append(
                {
                    "request_id": str(j.get("request_id", "")),
                    "repo": str(j["repo"]),
                    "revision": str(j.get("revision", "")),
                    "commit": str(j.get("commit_sha", "")),
                    "state": str(j["state"]),
                    "bytes_done": int(j.get("bytes_done", 0)),
                    "bytes_total": int(j.get("bytes_total", 0)),
                    "btih": str(j.get("btih", "")),
                    "btmh": str(j.get("btmh", "")),
                    "reason": str(j.get("reason", "")),
                    "updated_at": int(float(j.get("updated_at", 0))),
                }
            )

        day = utc_day_bucket(now)
        hf_budget = {
            "day": day,
            "used_bytes": self.state.get_hf_budget_used(day),
            "limit_bytes": max(0, int(daily_budget_limit)),
        }

        content_sig = hashlib.sha256(
            jcs_canonicalize(
                {
                    "pending_total": pending_total,
                    "review_items": review_items,
                    "decisions": decisions,
                    "hf_jobs": hf_jobs,
                    "hf_budget": hf_budget,
                }
            ).encode("utf-8")
        ).hexdigest()

        last_hash = self.state.get_meta("crawler_status_hash")
        last_ev_id = self.state.get_meta("crawler_status_event_id") or ""
        last_pub_raw = self.state.get_meta("crawler_status_published_at")
        last_pub_at = float(last_pub_raw) if last_pub_raw else 0.0
        last_ts_raw = self.state.get_meta("crawler_status_created_at")
        prev_created_at = int(last_ts_raw) if last_ts_raw and last_ts_raw.isdigit() else -1

        missing_relays = (
            [r for r in self.relays if r not in self.state.get_acked_relays(last_ev_id)]
            if (self.relays and last_ev_id)
            else list(self.relays)
        )
        changed = content_sig != last_hash

        if not force and not changed and not missing_relays:
            return {"published": False, "reason": "unchanged", "event_id": last_ev_id}
        if (
            not force
            and min_interval_s > 0.0
            and last_pub_at > 0.0
            and (now - last_pub_at) < min_interval_s
        ):
            return {"published": False, "reason": "throttled", "event_id": last_ev_id}

        if not changed and last_ev_id and missing_relays:
            raw_ev_json = self.state.get_meta("crawler_status_event_json")
            if raw_ev_json:
                existing_ev = Event.from_dict(json.loads(raw_ev_json))
                sent, res = await self._publish_to_missing_relays(
                    existing_ev, now=now, target_relays=missing_relays
                )
                self.state.set_meta("crawler_status_published_at", str(now))
                return {"published": sent > 0, "event_id": existing_ev.id, "acks": res}

        next_ts = max(prev_created_at + 1, now_i) if prev_created_at >= 0 else now_i
        ev, body = build_crawler_status_event(
            self.keypair,
            pending_total=pending_total,
            review_items=review_items,
            decisions=decisions,
            hf_jobs=hf_jobs,
            hf_budget=hf_budget,
            updated_at=next_ts,
            created_at=next_ts,
        )
        res: dict[str, tuple[bool, str]] = {}
        sent = 0
        if self.relays:
            sent, res = await self._publish_to_missing_relays(ev, now=now)
        self.state.set_meta("crawler_status_hash", content_sig)
        self.state.set_meta("crawler_status_event_id", ev.id)
        self.state.set_meta("crawler_status_created_at", str(ev.created_at))
        self.state.set_meta("crawler_status_published_at", str(now))
        self.state.set_meta(
            "crawler_status_event_json",
            json.dumps(ev.to_dict(), separators=(",", ":"), ensure_ascii=False),
        )
        return {
            "published": True,
            "event_id": ev.id,
            "events_sent": sent,
            "acks": res,
            "body": body,
        }
