"""CLI and periodic runner for the libtorrent-free `shardbee-crawler` service (M9 D5)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import signal
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from shardbee import __version__, safety
from shardbee.constants import (
    CURATOR_HF_IMPORTS_D,
    CURATOR_REVIEW_D,
    CURATOR_TRUST_D,
    DEFAULT_CRAWLER_AT_DB_INTERVAL_S,
    DEFAULT_CRAWLER_AT_RSS_INTERVAL_S,
    DEFAULT_CRAWLER_HF_INTERVAL_S,
    DEFAULT_CRAWLER_NOSTR_INTERVAL_S,
    DEFAULT_CRAWLER_PUBLISH_PACE_S,
    DEFAULT_CRAWLER_STATE_DIR,
    DEFAULT_HF_DAILY_BUDGET,
    DEFAULT_HF_ENDPOINT,
    DEFAULT_HF_MAX_DATASET_BYTES,
    DEFAULT_HF_MAX_DATASET_SIZE,
    DEFAULT_HF_MAX_MODEL_SIZE,
    DEFAULT_HF_MIN_DOWNLOADS,
    DEFAULT_HF_ONDEMAND_MAX_MODEL_SIZE,
    DEFAULT_HF_RATE,
    DEFAULT_NOSTR_RELAYS,
    DEFAULT_TORRENT_BLOB_BASE_URL,
)
from shardbee.crawler.hfstream import (
    HFBudgetExhaustedError,
    HFSkippedError,
    HFStreamCancelledError,
    HFStreamError,
    inspect_hf_repo,
    stream_build_hf_torrent,
)
from shardbee.crawler.policy import (
    CrawledCandidate,
    candidate_fingerprint,
    candidate_sha256,
    has_safe_weights,
    parse_byte_size,
)
from shardbee.crawler.publisher import CrawlerPublisher, PublishCycleSummary
from shardbee.crawler.sources.academictorrents import (
    DEFAULT_AT_BASE_URL,
    DEFAULT_AT_DB_URL,
    DEFAULT_AT_FETCH_INTERVAL_S,
    DEFAULT_AT_RSS_URL,
    crawl_academictorrents_feed,
)
from shardbee.crawler.sources.hf_trending import fetch_hf_trending_candidates
from shardbee.crawler.sources.nostr35 import crawl_nostr35
from shardbee.crawler.sources.official import collect_official_candidates
from shardbee.crawler.state import (
    CrawlerLock,
    CrawlerLockError,
    CrawlerState,
    crawler_db_path,
    crawler_key_path,
    crawler_task_identity,
    ensure_crawler_keypair,
    load_crawler_keypair,
    read_heartbeat,
    utc_day_bucket,
    write_heartbeat,
)
from shardbee.curator import (
    CuratorError,
    decode_hf_job_selection,
    fetch_curator_docs_resilient,
    merge_hf_import_requests,
    merge_trust_policies,
    resolve_review_decisions,
    resolve_review_decisions_by_btih,
    validate_hf_include_paths,
)
from shardbee.dataset_policy import is_dataset_repo, release_eligible
from shardbee.licenses import normalize_license
from shardbee.manifest import hf_release_matches_selection, jcs_canonicalize
from shardbee.nostr.event import Event, select_winning_event
from shardbee.nostr.keys import decode_nip19
from shardbee.relays import validate_relay_urls

DEFAULT_CRAWLER_CYCLE_INTERVAL_S = 300
DEFAULT_HEALTHCHECK_MAX_AGE_S = 1800
DEFAULT_HF_HEARTBEAT_INTERVAL_S = 60.0
DEFAULT_STATUS_STREAM_THROTTLE_S = 300.0
DEFAULT_LOCK_POLL_INTERVAL_S = 5.0


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


_LEGACY_LICENSE_REVIEW_REASONS: tuple[str, ...] = ("unverified_license", "incompatible_license")
_PENDING_LICENSE_RELEASE_LIMIT = 20


def _resolve_shared_state(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "shared_state", False)) or _env_truthy(
        "SHARDBEE_CRAWLER_SHARED_STATE"
    )


def _resolve_lock_poll_interval_s() -> float:
    raw = os.environ.get("SHARDBEE_CRAWLER_LOCK_POLL_S", "").strip()
    if not raw:
        return DEFAULT_LOCK_POLL_INTERVAL_S
    try:
        return max(0.05, float(raw))
    except ValueError:
        return DEFAULT_LOCK_POLL_INTERVAL_S


def _parse_pubkey_or_npub(raw: str) -> str:
    s = raw.strip()
    if s.startswith("npub1"):
        hrp, hex_pk = decode_nip19(s)
        if hrp != "npub" or len(hex_pk) != 64:
            raise ValueError(f"invalid npub: {raw!r}")
        return hex_pk.lower()
    low = s.lower()
    if len(low) == 64 and all(c in "0123456789abcdef" for c in low):
        return low
    raise ValueError(f"invalid pubkey or npub: {raw!r}")


@dataclass(frozen=True)
class CrawlerConfig:
    state_dir: Path = Path(DEFAULT_CRAWLER_STATE_DIR)
    relays: tuple[str, ...] = DEFAULT_NOSTR_RELAYS
    allow_loopback: bool = False
    official_registry_path: Path | None = None
    enable_official: bool = True
    enable_academic_torrents: bool = True
    enable_nostr35: bool = True
    trusted_nostr_authors: frozenset[str] = frozenset()
    at_rss_url: str = DEFAULT_AT_RSS_URL
    at_db_url: str = DEFAULT_AT_DB_URL
    at_torrent_url_template: str = f"{DEFAULT_AT_BASE_URL}/download/{{btih}}.torrent"
    at_rss_interval_s: float = float(DEFAULT_CRAWLER_AT_RSS_INTERVAL_S)
    at_db_interval_s: float = float(DEFAULT_CRAWLER_AT_DB_INTERVAL_S)
    at_fetch_interval_s: float = float(DEFAULT_AT_FETCH_INTERVAL_S)
    at_max_candidates: int = 50
    at_fail_backoff_s: float = 1800.0
    nostr_interval_s: float = float(DEFAULT_CRAWLER_NOSTR_INTERVAL_S)
    pace_s: float = float(DEFAULT_CRAWLER_PUBLISH_PACE_S)
    cycle_interval_s: float = float(DEFAULT_CRAWLER_CYCLE_INTERVAL_S)
    retry_max_models: int = 20
    retry_cooldown_s: float = 3600.0
    curators: tuple[str, ...] = ()
    torrent_blob_dir: Path | None = None
    torrent_blob_base_url: str = DEFAULT_TORRENT_BLOB_BASE_URL
    enable_hf_trending: bool = False
    hf_endpoint: str = DEFAULT_HF_ENDPOINT
    hf_interval_s: float = float(DEFAULT_CRAWLER_HF_INTERVAL_S)
    hf_min_downloads: int = DEFAULT_HF_MIN_DOWNLOADS
    hf_max_model_bytes: int = parse_byte_size(DEFAULT_HF_MAX_MODEL_SIZE)
    hf_ondemand_max_model_bytes: int = parse_byte_size(DEFAULT_HF_ONDEMAND_MAX_MODEL_SIZE)
    hf_max_dataset_bytes: int = DEFAULT_HF_MAX_DATASET_BYTES
    hf_rate_bps: int = parse_byte_size(DEFAULT_HF_RATE)
    hf_daily_budget_bytes: int = parse_byte_size(DEFAULT_HF_DAILY_BUDGET)
    hf_max_trending_per_cycle: int = 2
    hf_max_ondemand_per_cycle: int = 2
    hf_heartbeat_interval_s: float = DEFAULT_HF_HEARTBEAT_INTERVAL_S
    status_stream_throttle_s: float = DEFAULT_STATUS_STREAM_THROTTLE_S
    shared_state: bool = False
    require_existing_key: bool = False


class CrawlerRunner:
    """Periodic orchestrator for official registry, Academic Torrents, and Nostr NIP-35 sources."""

    def __init__(
        self,
        config: CrawlerConfig,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self._clock = clock
        self._task_id = crawler_task_identity()
        key_path = crawler_key_path(self.config.state_dir)
        db_path = crawler_db_path(self.config.state_dir)
        if self.config.shared_state:
            if not self.config.state_dir.is_dir():
                raise FileNotFoundError(
                    f"crawler state directory missing in shared-state mode: {self.config.state_dir}"
                )
            if not key_path.is_file():
                raise FileNotFoundError(
                    f"crawler identity key missing in shared-state mode: {key_path} "
                    "(refusing to mint a new identity)"
                )
            if not db_path.is_file():
                raise FileNotFoundError(
                    f"crawler state DB missing in shared-state mode: {db_path} "
                    "(refusing to initialize empty DB)"
                )
            self.keypair, self.key_path = load_crawler_keypair(self.config.state_dir)
            self.key_created = False
        elif self.config.require_existing_key:
            self.keypair, self.key_path = load_crawler_keypair(self.config.state_dir)
            self.key_created = False
        else:
            self.config.state_dir.mkdir(parents=True, exist_ok=True)
            self.keypair, self.key_path, self.key_created = ensure_crawler_keypair(
                self.config.state_dir
            )
        self.state = CrawlerState(db_path, shared_state=self.config.shared_state)
        self.publisher = CrawlerPublisher(
            self.keypair,
            self.state,
            relays=self.config.relays,
            allow_loopback=self.config.allow_loopback,
            pace_s=self.config.pace_s,
            torrent_blob_dir=self.config.torrent_blob_dir,
            torrent_blob_base_url=self.config.torrent_blob_base_url,
            clock=clock,
        )
        self._stop_event = threading.Event()
        self._hf_streaming_active = False
        self._initial_sync_event: asyncio.Event | None = None
        self._effective_ignored: frozenset[str] = frozenset()
        self._curator_sync_incomplete = False
        self.state.reset_interrupted_hf_jobs(now=float(self._clock()))
        self._refresh_effective_ignored()

    def _refresh_effective_ignored(self) -> frozenset[str]:
        if not self.config.curators:
            self._effective_ignored = frozenset()
            return self._effective_ignored
        loaded = self.state.load_curator_events(
            authors=self.config.curators, d_tags=[CURATOR_TRUST_D]
        )
        trust_docs = {
            pk: body for (pk, slot), (_ev, body) in loaded.items() if slot == CURATOR_TRUST_D
        }
        self._effective_ignored = merge_trust_policies(
            self.config.curators, trust_docs
        ).ignored_publishers
        return self._effective_ignored

    def request_stop(self) -> None:
        self._stop_event.set()

    def close(self) -> None:
        self._stop_event.set()
        self.state.close()

    def _known_btihs(
        self, *, now: float, source: str | None = None, min_trust: int = 1
    ) -> set[str]:
        known = self.state.list_inspected_btihs(source=source, now=now)
        known.update(
            self.state.list_review_btihs(
                source=(source if min_trust >= 2 else None),
                min_trust=min_trust,
            )
        )
        known.update(self.state.list_published_btihs())
        return known

    def _due(self, meta_key: str, interval_s: float, *, now: float) -> bool:
        raw = self.state.get_meta(meta_key)
        if raw is not None:
            try:
                if (now - float(raw)) < max(0.0, float(interval_s)):
                    return False
            except ValueError:
                pass
        fail_raw = self.state.get_meta(f"{meta_key}_fail_at")
        if fail_raw is not None:
            try:
                backoff = min(max(0.0, float(interval_s)), max(0.0, self.config.at_fail_backoff_s))
                if (now - float(fail_raw)) < backoff:
                    return False
            except ValueError:
                pass
        return True

    def write_status_heartbeat(
        self,
        *,
        status: str = "ok",
        cycle: PublishCycleSummary | None = None,
        source_errors: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ts": float(self._clock()),
            "status": status,
            "task_id": self._task_id,
            "pid": os.getpid(),
            "npub": self.keypair.npub,
            "published_total": self.state.count_published(),
            "hf_releases_total": self.state.count_hf_releases(),
            "pending_review": self.state.count_review(status="pending"),
            "hf_streaming": self._hf_streaming_active,
            "cycle": (cycle or PublishCycleSummary()).to_dict(),
            "source_errors": dict(source_errors or {}),
            "ok": True,
        }
        write_heartbeat(self.config.state_dir, payload)
        return payload

    async def sync_curator_controls(self) -> dict[str, int]:
        """Fetch Kind 33012 curator docs, apply remote review decisions, and queue on-demand HF jobs."""
        stats = {"curator_events_updated": 0, "decisions_applied": 0, "hf_requests_queued": 0}
        if not self.config.curators:
            return stats
        now = float(self._clock())
        now_i = int(now)

        fetched: dict[tuple[str, str], tuple[Event, dict[str, Any]]] = {}
        curator_complete = True
        if self.config.relays:
            fetched, curator_complete = await fetch_curator_docs_resilient(
                self.config.relays,
                authors=self.config.curators,
                d_tags=[CURATOR_TRUST_D, CURATOR_REVIEW_D, CURATOR_HF_IMPORTS_D],
                allow_loopback=self.config.allow_loopback,
                now=now_i,
            )
            if curator_complete:
                for _key, (ev, _body) in fetched.items():
                    try:
                        stored, _, _ = self.state.upsert_curator_event(
                            ev,
                            allowed_authors=self.config.curators,
                            now=now_i,
                        )
                        if stored:
                            stats["curator_events_updated"] += 1
                    except CuratorError:
                        continue

        self._curator_sync_incomplete = not curator_complete
        loaded = self.state.load_curator_events(
            authors=self.config.curators,
            d_tags=[CURATOR_TRUST_D, CURATOR_REVIEW_D, CURATOR_HF_IMPORTS_D],
        )
        trust_docs = {
            pk: body for (pk, slot), (_ev, body) in loaded.items() if slot == CURATOR_TRUST_D
        }
        eff_ignored = set(merge_trust_policies(self.config.curators, trust_docs).ignored_publishers)
        review_docs = {
            pk: body for (pk, slot), (_ev, body) in loaded.items() if slot == CURATOR_REVIEW_D
        }
        hf_docs = {
            pk: body for (pk, slot), (_ev, body) in loaded.items() if slot == CURATOR_HF_IMPORTS_D
        }
        if not curator_complete:
            # #47/#48: apply verified newer revocations seen while withholding new grants!
            for (pk, slot), (ev, body) in fetched.items():
                persisted = loaded.get((pk, slot))
                if persisted is not None and select_winning_event(persisted[0], ev) is not ev:
                    continue
                if slot == CURATOR_TRUST_D:
                    raw_ign = body.get("ignored_publishers")
                    if isinstance(raw_ign, list):
                        eff_ignored.update(
                            str(p).strip().lower() for p in raw_ign if isinstance(p, str)
                        )
                elif slot == CURATOR_REVIEW_D:
                    # Only propagate newer reject decisions; withhold approvals during incomplete sync.
                    raw_decs = body.get("decisions")
                    if isinstance(raw_decs, list):
                        reject_only = [
                            d
                            for d in raw_decs
                            if isinstance(d, dict) and d.get("action") == "reject"
                        ]
                        if reject_only:
                            review_docs[pk] = {**body, "decisions": reject_only}
        self._effective_ignored = frozenset(eff_ignored)

        def _record_if_changed(
            *,
            btih_v: str,
            csha_v: str,
            curator_v: str,
            action_v: str,
            status_v: str,
            decided_at_v: int,
            reason_v: str = "",
            repo_v: str = "",
            license_v: str = "",
            license_hint_v: str = "",
            incompatible_license_v: bool = False,
            m_id_v: str = "",
            r_id_v: str = "",
        ) -> bool:
            prev = self.state.get_curator_decision(btih_v, csha_v)
            if prev is not None:
                if int(decided_at_v) < int(prev["decided_at"]):
                    return False
                if (
                    int(prev["decided_at"]) == int(decided_at_v)
                    and str(prev["action"]) == action_v
                    and str(prev["status"]) == status_v
                ):
                    return False
            self.state.upsert_curator_decision(
                btih=btih_v,
                candidate_sha256=csha_v,
                curator=curator_v,
                action=action_v,
                status=status_v,
                decided_at=int(decided_at_v),
                updated_at=now_i,
                reason=reason_v,
                repo=repo_v,
                license_spdx=license_v,
                license_hint=license_hint_v,
                incompatible_license=incompatible_license_v,
                manifest_event_id=m_id_v,
                refs_event_id=r_id_v,
            )
            return True

        # 1. Apply remote review decisions targeting this crawler pubkey (D1/D2).
        # Ignore dataset decisions; they are for catalog visibility, not crawler review queue.
        model_review_docs = {
            cur_pk: {
                **doc,
                "decisions": [
                    d for d in (doc.get("decisions") or ()) if not is_dataset_repo(d.get("repo"))
                ],
            }
            for cur_pk, doc in review_docs.items()
        }
        by_btih = resolve_review_decisions_by_btih(
            self.config.curators, model_review_docs, crawler_pubkey=self.keypair.pubkey_hex
        )
        by_pair = resolve_review_decisions(
            self.config.curators, model_review_docs, crawler_pubkey=self.keypair.pubkey_hex
        )
        for btih, dec_list in by_btih.items():
            newest_dec = dec_list[0]
            published_row = self.state.get_published(btih)
            if published_row is not None:
                # Published approvals are terminal: a later reject logs 'conflict' and NEVER unpublishes.
                if newest_dec["action"] == "reject":
                    if _record_if_changed(
                        btih_v=btih,
                        csha_v=str(newest_dec["candidate_sha256"]),
                        curator_v=str(newest_dec.get("curator", "")),
                        action_v="reject",
                        status_v="conflict",
                        decided_at_v=int(newest_dec["decided_at"]),
                        reason_v="already published; terminal approval cannot be revoked",
                        repo_v=str(published_row["repo"]),
                    ):
                        stats["decisions_applied"] += 1
                else:
                    m_id = str(published_row["manifest_event_id"])
                    r_id = str(published_row["refs_event_id"])
                    st_val = (
                        "published"
                        if self.publisher._primary_relay_acked(m_id, r_id)
                        else "pending_ack"
                    )
                    if _record_if_changed(
                        btih_v=btih,
                        csha_v=str(newest_dec["candidate_sha256"]),
                        curator_v=str(newest_dec.get("curator", "")),
                        action_v="approve",
                        status_v=st_val,
                        decided_at_v=int(newest_dec["decided_at"]),
                        reason_v="",
                        repo_v=str(published_row["repo"]),
                        license_v=str(newest_dec.get("license", "")),
                        m_id_v=m_id,
                        r_id_v=r_id,
                    ):
                        stats["decisions_applied"] += 1
                continue

            item = self.state.get_review_item_by_btih(btih)
            if item is None:
                _record_if_changed(
                    btih_v=btih,
                    csha_v=str(newest_dec["candidate_sha256"]),
                    curator_v=str(newest_dec.get("curator", "")),
                    action_v=str(newest_dec["action"]),
                    status_v="stale_candidate",
                    decided_at_v=int(newest_dec["decided_at"]),
                    reason_v="btih not found in review queue",
                )
                continue

            cur_sha = candidate_sha256(item["candidate"])
            win = by_pair.get((btih, cur_sha))
            if win is None:
                _record_if_changed(
                    btih_v=btih,
                    csha_v=str(newest_dec["candidate_sha256"]),
                    curator_v=str(newest_dec.get("curator", "")),
                    action_v=str(newest_dec["action"]),
                    status_v="stale_candidate",
                    decided_at_v=int(newest_dec["decided_at"]),
                    reason_v="candidate_sha256 mismatch with current queued candidate",
                    repo_v=str(item["repo"]),
                )
                continue

            prev_rec = self.state.get_curator_decision(btih, cur_sha)
            win_ts = int(win["decided_at"])
            if prev_rec is not None:
                prev_ts = int(prev_rec["decided_at"])
                if win_ts < prev_ts:
                    continue  # Never allow an older decision to overwrite a newer persisted decision (Item 6).
                if (
                    str(prev_rec["status"]) == "rejected"
                    and win["action"] == "approve"
                    and win_ts <= prev_ts
                ):
                    continue  # Strictly newer decided_at required to override a persisted rejection (Item 6).
                if (
                    prev_ts == win_ts
                    and str(prev_rec["action"]) == str(win["action"])
                    and str(prev_rec["status"]) in ("published", "rejected", "failed")
                ):
                    continue

            cand_dict = item["candidate"] if isinstance(item.get("candidate"), dict) else {}
            cand_lic_hint = str(cand_dict.get("license_hint", ""))
            cand_incompat = bool(cand_dict.get("incompatible_license", False))

            if win["action"] == "reject":
                self.state.set_review_status(int(item["id"]), "rejected", now=now)
                if _record_if_changed(
                    btih_v=btih,
                    csha_v=cur_sha,
                    curator_v=str(win.get("curator", "")),
                    action_v="reject",
                    status_v="rejected",
                    decided_at_v=win_ts,
                    reason_v=str(win.get("reason", "")),
                    repo_v=str(item["repo"]),
                    license_hint_v=cand_lic_hint,
                    incompatible_license_v=cand_incompat,
                ):
                    stats["decisions_applied"] += 1
            else:
                if self._curator_sync_incomplete:
                    continue  # Withhold approvals while curator completeness is unavailable (#47/#48).
                author_pk = str(cand_dict.get("author_pubkey") or "").strip().lower()
                if author_pk and author_pk in self._effective_ignored:
                    if _record_if_changed(
                        btih_v=btih,
                        csha_v=cur_sha,
                        curator_v=str(win.get("curator", "")),
                        action_v="approve",
                        status_v="failed",
                        decided_at_v=win_ts,
                        reason_v="author pubkey is in ignored_publishers",
                        repo_v=str(item["repo"]),
                        license_v=str(win.get("license", "")),
                        license_hint_v=cand_lic_hint,
                        incompatible_license_v=cand_incompat,
                    ):
                        stats["decisions_applied"] += 1
                    continue
                try:
                    app_res = await self.publisher.approve_review_item(
                        int(item["id"]),
                        license_spdx=win.get("license"),
                        repo_override=win.get("repo"),
                        allow_override_rejected=True,
                    )
                    st_val = "published" if app_res["primary_acked"] else "pending_ack"
                    if _record_if_changed(
                        btih_v=btih,
                        csha_v=cur_sha,
                        curator_v=str(win.get("curator", "")),
                        action_v="approve",
                        status_v=st_val,
                        decided_at_v=win_ts,
                        reason_v=str(win.get("reason", "")),
                        repo_v=str(app_res["repo"]),
                        license_v=str(app_res["license"]),
                        m_id_v=str(app_res.get("manifest_event_id", "")),
                        r_id_v=str(app_res.get("refs_event_id", "")),
                    ):
                        stats["decisions_applied"] += 1
                except (ValueError, KeyError, safety.SafetyError, OSError) as exc:
                    if _record_if_changed(
                        btih_v=btih,
                        csha_v=cur_sha,
                        curator_v=str(win.get("curator", "")),
                        action_v="approve",
                        status_v="failed",
                        decided_at_v=win_ts,
                        reason_v=str(exc),
                        repo_v=str(item["repo"]),
                        license_v=str(win.get("license", "")),
                        license_hint_v=cand_lic_hint,
                        incompatible_license_v=cand_incompat,
                    ):
                        stats["decisions_applied"] += 1

        # 2. Enqueue matching on-demand HF import requests (D6); withhold when curator sync incomplete (#47/#48).
        hf_reqs = (
            []
            if self._curator_sync_incomplete
            else merge_hf_import_requests(
                self.config.curators, hf_docs, crawler_pubkey=self.keypair.pubkey_hex
            )
        )
        for req in hf_reqs:
            job_id = f"ondemand:{req['curator']}:{req['request_id']}"
            existing_job = self.state.get_hf_job(job_id)
            if existing_job is not None:
                continue
            req_repo = str(req["repo"])
            max_b = (
                min(self.config.hf_max_dataset_bytes, DEFAULT_HF_MAX_DATASET_BYTES)
                if is_dataset_repo(req_repo)
                else self.config.hf_ondemand_max_model_bytes
            )
            if req.get("max_size_gb"):
                max_b = min(int(req["max_size_gb"]) * 1000**3, max_b)
            inc_json = ""
            ondemand_mode = 1
            if "include_paths" in req:
                try:
                    inc_paths = validate_hf_include_paths(req["include_paths"], normalize=False)
                except CuratorError:
                    continue
                inc_json = jcs_canonicalize(inc_paths)
                ondemand_mode = 2
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=str(req["request_id"]),
                curator=str(req["curator"]),
                repo=req_repo,
                revision=str(req["revision"]),
                is_ondemand=ondemand_mode,
                include_paths_json=inc_json,
                max_size_bytes=max_b,
                state="queued",
                requested_at=int(req["requested_at"]),
                now=now,
            )
            stats["hf_requests_queued"] += 1

        return stats

    async def process_one_hf_job(self, job: dict[str, Any]) -> dict[str, Any]:
        """Inspect and stream one HF model in bounded RAM via asyncio.to_thread with 60s heartbeats (D5/D6)."""
        job_id = str(job["job_id"])
        repo = str(job["repo"])
        revision = str(job["revision"] or "main")
        req_id = str(job.get("request_id") or "")
        curator_pk = str(job.get("curator") or "")
        def _fail_job(reason: str, *, commit_sha: str = "", mode: int = 0) -> dict[str, Any]:
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=repo,
                revision=revision,
                commit_sha=commit_sha,
                is_ondemand=mode,
                max_size_bytes=int(job.get("max_size_bytes") or 0),
                state="failed",
                reason=reason,
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "failed", "reason": reason}

        try:
            is_ondemand, selected_paths = decode_hf_job_selection(job)
        except CuratorError as exc:
            return _fail_job(f"invalid_selection_intent: {exc}")
        is_ds = is_dataset_repo(repo)
        ceiling = (
            min(self.config.hf_max_dataset_bytes, DEFAULT_HF_MAX_DATASET_BYTES)
            if is_ds
            else (
                self.config.hf_ondemand_max_model_bytes
                if is_ondemand
                else self.config.hf_max_model_bytes
            )
        )
        req_cap = int(job.get("max_size_bytes") or 0)
        eff_max_bytes = min(req_cap, ceiling) if req_cap > 0 else ceiling
        now = float(self._clock())

        try:
            plan = await asyncio.to_thread(
                inspect_hf_repo,
                repo,
                revision=revision,
                repo_type="dataset" if is_ds else "model",
                hf_endpoint=self.config.hf_endpoint,
                max_model_bytes=eff_max_bytes,
                allow_loopback=self.config.allow_loopback,
                include_paths=selected_paths,
            )
        except HFSkippedError as exc:
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=repo,
                revision=revision,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="skipped",
                reason=exc.reason,
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "skipped", "reason": exc.reason}
        except Exception as exc:  # noqa: BLE001
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=repo,
                revision=revision,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="failed",
                reason=str(exc),
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "failed", "reason": str(exc)}

        # Already published exact (repo, commit)? Only treat as published if primary relay ACKed (Item 2)!
        # If an ordinary `main` import hits a previously pinned commit whose refs.main is stale, update refs without re-streaming (Round 2 Item 5)!
        existing_rel = self.state.get_hf_release(plan.repo, plan.commit)
        if existing_rel is not None:
            ex_m_ev = Event.from_dict(json.loads(str(existing_rel["manifest_event_json"])))
            ex_m_body = json.loads(ex_m_ev.content)
            if not hf_release_matches_selection(ex_m_body, selected_paths=selected_paths):
                return _fail_job("selection_conflict", commit_sha=plan.commit, mode=is_ondemand)
            if not release_eligible(
                ex_m_body,
                ex_m_ev.pubkey,
                trusted_crawlers=(self.keypair.pubkey_hex,),
            )[0]:
                self.state.upsert_hf_job(
                    job_id=job_id,
                    request_id=req_id,
                    curator=curator_pk,
                    repo=plan.repo,
                    revision=revision,
                    commit_sha=plan.commit,
                    is_ondemand=is_ondemand,
                    max_size_bytes=eff_max_bytes,
                    state="skipped",
                    reason="contested_license",
                    now=float(self._clock()),
                )
                return {"job_id": job_id, "state": "skipped", "reason": "contested_license"}
            m_id = str(existing_rel["manifest_event_id"])
            r_id = str(existing_rel.get("refs_event_id") or "")
            if self.publisher._primary_relay_acked(m_id, r_id):
                if revision.strip().lower() == "main":
                    latest_refs = self.state.latest_hf_release_with_refs(plan.repo)
                    refs_up_to_date = (
                        latest_refs is not None
                        and str(latest_refs["commit_sha"]).lower() == plan.commit.lower()
                        and self.publisher._primary_relay_acked(
                            str(latest_refs.get("refs_event_id") or "")
                        )
                    )
                    if not refs_up_to_date:
                        ref_res = await self.publisher.publish_hf_refs_update(
                            plan.repo, plan.commit, selected_paths=selected_paths
                        )
                        if ref_res["primary_acked"]:
                            st_ref, rs_ref = "published", ""
                        elif ref_res["permanent_reject"]:
                            st_ref, rs_ref = "failed", str(ref_res["reject_reason"])
                        else:
                            st_ref, rs_ref = "pending_ack", "awaiting_primary_relay_ack"
                        self.state.upsert_hf_job(
                            job_id=job_id,
                            request_id=req_id,
                            curator=curator_pk,
                            repo=plan.repo,
                            revision=revision,
                            commit_sha=plan.commit,
                            is_ondemand=is_ondemand,
                            max_size_bytes=eff_max_bytes,
                            state=st_ref,
                            bytes_done=int(existing_rel["total_bytes"]),
                            bytes_total=int(existing_rel["total_bytes"]),
                            btih=str(existing_rel["btih"]),
                            btmh=str(existing_rel["btmh"]),
                            reason=rs_ref,
                            now=float(self._clock()),
                        )
                        return {"job_id": job_id, "state": st_ref, "reason": rs_ref, **ref_res}
                if is_ondemand:
                    self.state.upsert_hf_job(
                        job_id=job_id,
                        request_id=req_id,
                        curator=curator_pk,
                        repo=plan.repo,
                        revision=revision,
                        commit_sha=plan.commit,
                        is_ondemand=is_ondemand,
                        max_size_bytes=eff_max_bytes,
                        state="published",
                        bytes_done=int(existing_rel["total_bytes"]),
                        bytes_total=int(existing_rel["total_bytes"]),
                        btih=str(existing_rel["btih"]),
                        btmh=str(existing_rel["btmh"]),
                        reason="already_published",
                        now=float(self._clock()),
                    )
                return {"job_id": job_id, "state": "published", "reason": "already_published"}
            # Primary relay has NOT ACKed stored release yet: retry publishing stored events rather than claiming already_published!
            perm_rej = False
            rej_msg = ""
            if self.config.relays:
                primary = self.config.relays[0]
                m_ev = Event.from_dict(json.loads(str(existing_rel["manifest_event_json"])))
                r_raw = str(existing_rel.get("refs_event_json") or "")
                r_ev = Event.from_dict(json.loads(r_raw)) if r_raw else None
                _, acks_m = await self.publisher._publish_to_missing_relays(m_ev, now=now)
                pm_ok, pm_msg = acks_m.get(primary, (True, ""))
                if not pm_ok and self.publisher._is_permanent_relay_rejection(pm_msg):
                    perm_rej, rej_msg = True, pm_msg
                if r_ev is not None:
                    _, acks_r = await self.publisher._publish_to_missing_relays(r_ev, now=now)
                    pr_ok, pr_msg = acks_r.get(primary, (True, ""))
                    if (
                        not pr_ok
                        and self.publisher._is_permanent_relay_rejection(pr_msg)
                        and not perm_rej
                    ):
                        perm_rej, rej_msg = True, pr_msg
            if self.publisher._primary_relay_acked(m_id, r_id):
                st_ex, rs_ex = "published", ""
            elif perm_rej:
                st_ex, rs_ex = "failed", rej_msg
            else:
                st_ex, rs_ex = "pending_ack", "awaiting_primary_relay_ack"
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state=st_ex,
                bytes_done=int(existing_rel["total_bytes"]),
                bytes_total=int(existing_rel["total_bytes"]),
                btih=str(existing_rel["btih"]),
                btmh=str(existing_rel["btmh"]),
                reason=rs_ex,
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": st_ex, "reason": rs_ex}

        # Trending 7d LFS weights-set dedup cooldown.
        if not is_ondemand and self.state.has_recent_hf_weights_set(
            plan.weights_set_sha256, now=now, cooldown_s=7.0 * 86400.0
        ):
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=False,
                max_size_bytes=eff_max_bytes,
                state="skipped",
                bytes_total=plan.total_bytes,
                reason="duplicate_weights_7d_cooldown",
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "skipped", "reason": "duplicate_weights_7d_cooldown"}

        # Pre-check shared hard daily budget before transferring bytes (Item 3).
        if (
            self.config.hf_daily_budget_bytes > 0
            and plan.transfer_bytes > self.config.hf_daily_budget_bytes
        ):
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="skipped",
                bytes_total=plan.total_bytes,
                reason="exceeds_daily_budget",
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "skipped", "reason": "exceeds_daily_budget"}
        day = utc_day_bucket(now)
        used = self.state.get_hf_budget_used(day)
        if (
            self.config.hf_daily_budget_bytes > 0
            and used + plan.transfer_bytes > self.config.hf_daily_budget_bytes
        ):
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="deferred_budget",
                bytes_total=plan.transfer_bytes,
                reason="daily_budget_exceeded",
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "deferred_budget", "reason": "daily_budget_exceeded"}

        self.state.upsert_hf_job(
            job_id=job_id,
            request_id=req_id,
            curator=curator_pk,
            repo=plan.repo,
            revision=revision,
            commit_sha=plan.commit,
            is_ondemand=is_ondemand,
            max_size_bytes=eff_max_bytes,
            state="streaming",
            bytes_done=0,
            bytes_total=plan.total_bytes,
            reason="",
            now=float(self._clock()),
        )

        def _budget_used() -> int:
            return self.state.get_hf_budget_used(utc_day_bucket(self._clock()))

        def _budget_add(delta: int) -> int:
            ts_b = float(self._clock())
            return self.state.add_hf_budget_bytes(utc_day_bucket(ts_b), delta, now=ts_b)

        def _on_progress(done: int, total: int) -> None:
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="streaming",
                bytes_done=done,
                bytes_total=total,
                now=float(self._clock()),
            )

        hb_done = asyncio.Event()

        async def _stream_heartbeat_loop() -> None:
            interval = max(0.05, float(self.config.hf_heartbeat_interval_s))
            while not hb_done.is_set():
                self.write_status_heartbeat(status="streaming_hf")
                if self.config.curators and self.config.relays:
                    with contextlib.suppress(Exception):
                        await self.publisher.publish_crawler_status(
                            daily_budget_limit=self.config.hf_daily_budget_bytes,
                            min_interval_s=self.config.status_stream_throttle_s,
                        )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(hb_done.wait(), timeout=interval)

        self._hf_streaming_active = True
        hb_task = asyncio.create_task(_stream_heartbeat_loop())
        try:
            stream_res = await asyncio.to_thread(
                stream_build_hf_torrent,
                plan,
                hf_endpoint=self.config.hf_endpoint,
                rate_bps=self.config.hf_rate_bps,
                daily_budget_bytes=self.config.hf_daily_budget_bytes,
                budget_used_fn=_budget_used,
                budget_add_fn=_budget_add,
                on_progress=_on_progress,
                stop_event=self._stop_event,
                allow_loopback=self.config.allow_loopback,
            )
            plan = stream_res.plan
            is_historical_pin = is_ondemand and (revision.strip().lower() != "main")
            pub_res = await self.publisher.publish_hf_hybrid_release(
                stream_res, is_historical_pin=is_historical_pin
            )
            if pub_res.get("primary_acked", True):
                final_state, final_reason = "published", ""
            elif pub_res.get("permanent_reject"):
                final_state = "failed"
                final_reason = str(pub_res.get("reject_reason") or "relay_rejected")
            else:
                final_state, final_reason = "pending_ack", "awaiting_primary_relay_ack"
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state=final_state,
                bytes_done=plan.total_bytes,
                bytes_total=plan.total_bytes,
                btih=str(pub_res["btih"]),
                btmh=str(pub_res["btmh"]),
                reason=final_reason,
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": final_state, "reason": final_reason, **pub_res}
        except HFBudgetExhaustedError as exc:
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="deferred_budget",
                bytes_total=plan.transfer_bytes,
                reason=str(exc),
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "deferred_budget", "reason": str(exc)}
        except HFStreamCancelledError:
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="queued",
                bytes_total=plan.total_bytes,
                reason="interrupted_shutdown",
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "queued", "reason": "interrupted_shutdown"}
        except HFSkippedError as exc:
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="skipped",
                bytes_total=plan.total_bytes,
                reason=exc.reason,
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "skipped", "reason": exc.reason}
        except (HFStreamError, safety.SafetyError, OSError, ValueError) as exc:
            self.state.upsert_hf_job(
                job_id=job_id,
                request_id=req_id,
                curator=curator_pk,
                repo=plan.repo,
                revision=revision,
                commit_sha=plan.commit,
                is_ondemand=is_ondemand,
                max_size_bytes=eff_max_bytes,
                state="failed",
                bytes_total=plan.total_bytes,
                reason=str(exc),
                now=float(self._clock()),
            )
            return {"job_id": job_id, "state": "failed", "reason": str(exc)}
        finally:
            hb_done.set()
            with contextlib.suppress(Exception):
                await hb_task
            self._hf_streaming_active = False

    def _is_deferred_for_today(self, job: dict[str, Any], *, today: str, used_today: int) -> bool:
        if job.get("state") != "deferred_budget" or self.config.hf_daily_budget_bytes <= 0:
            return False
        job_total = int(job.get("bytes_total") or 0)
        if job_total <= 0:
            return False
        job_day = utc_day_bucket(float(job.get("updated_at") or 0.0))
        return job_day == today and (used_today + job_total > self.config.hf_daily_budget_bytes)

    def _has_eligible_ondemand_hf_job(self, *, now: float) -> bool:
        if not self.config.curators:
            return False
        today = utc_day_bucket(now)
        used_today = self.state.get_hf_budget_used(today)
        for job in self.state.list_pending_ondemand_hf_jobs(self.config.curators, limit=100):
            if not self._is_deferred_for_today(job, today=today, used_today=used_today):
                return True
        return False

    async def run_hf_cycle(self) -> dict[str, Any]:
        """Run on-demand HF imports ahead of trending HF models under the shared daily byte ceiling (D5/D6)."""
        now = float(self._clock())
        summary: dict[str, Any] = {"ondemand_processed": 0, "trending_processed": 0, "results": []}
        if self._stop_event.is_set():
            return summary

        # 1. Process eligible queued / budget-deferred on-demand curator requests first (SQL-filtered FIFO, Round 2 Item 3).
        max_ondemand = max(0, int(self.config.hf_max_ondemand_per_cycle))
        pending_ondemand = self.state.list_pending_ondemand_hf_jobs(self.config.curators, limit=100)
        today = utc_day_bucket(now)
        used_today = self.state.get_hf_budget_used(today)
        ondemand_done = 0
        for job in pending_ondemand:
            if ondemand_done >= max_ondemand or self._stop_event.is_set():
                break
            if self._is_deferred_for_today(job, today=today, used_today=used_today):
                continue  # Skip already-deferred today jobs silently without spamming HF or status!
            res = await self.process_one_hf_job(job)
            summary["results"].append(res)
            today = utc_day_bucket(self._clock())
            used_today = self.state.get_hf_budget_used(today)
            if self.config.curators and self.config.relays:
                with contextlib.suppress(Exception):
                    await self.publisher.publish_crawler_status(
                        daily_budget_limit=self.config.hf_daily_budget_bytes
                    )
            if res.get("state") == "deferred_budget":
                continue  # Allow smaller eligible on-demand requests to proceed.
            ondemand_done += 1
            summary["ondemand_processed"] += 1

        # 2. Poll HF trending (every 6h) and stream up to hf_max_trending_per_cycle new models (Round 2 Item 3).
        if (
            self.config.enable_hf_trending
            and not self._stop_event.is_set()
            and self._due("hf_trending_last_at", self.config.hf_interval_s, now=now)
        ):
            preempted_by_ondemand = False
            try:
                trending = await asyncio.to_thread(
                    fetch_hf_trending_candidates,
                    hf_endpoint=self.config.hf_endpoint,
                    min_downloads=self.config.hf_min_downloads,
                    allow_loopback=self.config.allow_loopback,
                )
                streamed = 0
                for cand in trending:
                    if (
                        streamed >= self.config.hf_max_trending_per_cycle
                        or self._stop_event.is_set()
                    ):
                        break
                    if self._has_eligible_ondemand_hf_job(now=float(self._clock())):
                        preempted_by_ondemand = True
                        break
                    # Skip repos already completed/skipped in this daily slot, but resume interrupted 'queued' ones!
                    job_id = f"trending:{utc_day_bucket(self._clock())}:{cand.repo}"
                    existing_job = self.state.get_hf_job(job_id)
                    if existing_job is not None and existing_job.get("state") != "queued":
                        continue
                    job = {
                        "job_id": job_id,
                        "request_id": "",
                        "curator": "",
                        "repo": cand.repo,
                        "revision": "main",
                        "is_ondemand": False,
                        "max_size_bytes": self.config.hf_max_model_bytes,
                    }
                    res = await self.process_one_hf_job(job)
                    summary["results"].append(res)
                    if (
                        res.get("state") in ("published", "pending_ack")
                        and res.get("reason") != "already_published"
                    ):
                        streamed += 1
                        summary["trending_processed"] += 1
                    elif res.get("state") == "deferred_budget":
                        continue
                if not preempted_by_ondemand:
                    self.state.set_meta("hf_trending_last_at", str(float(self._clock())))
            except Exception as exc:  # noqa: BLE001
                self.state.set_meta("hf_trending_last_at_fail_at", str(float(self._clock())))
                summary["trending_error"] = str(exc)
            if self.config.curators and self.config.relays:
                with contextlib.suppress(Exception):
                    await self.publisher.publish_crawler_status(
                        daily_budget_limit=self.config.hf_daily_budget_bytes
                    )

        return summary

    async def _process_safely(
        self, cand: Any, *, summary: PublishCycleSummary, retry_pending: bool = True
    ) -> bool:
        try:
            await self.publisher.process_candidate(
                cand, summary=summary, retry_pending=retry_pending
            )
        except Exception:  # noqa: BLE001 - isolate single-candidate failures
            summary.errors += 1
            return False
        return True

    async def _release_pending_license_reviews(
        self, *, summary: PublishCycleSummary, limit: int = _PENDING_LICENSE_RELEASE_LIMIT
    ) -> int:
        """Bounded pass releasing legacy pending license-only review items that still pass trust & safety."""
        if self._curator_sync_incomplete or limit <= 0:
            return 0
        eff_trusted = self.config.trusted_nostr_authors - self._effective_ignored
        rows = self.state.list_review_queue(
            status="pending", reasons=_LEGACY_LICENSE_REVIEW_REASONS
        )
        released = 0
        for row in rows:
            if released >= limit:
                break
            try:
                cand = CrawledCandidate.from_dict(row["candidate"])
            except (KeyError, TypeError, ValueError):
                continue
            if cand.source == "academic_torrents":
                pass
            elif cand.source == "nostr":
                author_pk = cand.author_pubkey.strip().lower()
                if (
                    not author_pk
                    or author_pk == self.keypair.pubkey_hex
                    or author_pk not in eff_trusted
                ):
                    continue
            else:
                continue
            if not has_safe_weights(cand.files):
                continue
            try:
                safety.validate_path_set([str(f["path"]) for f in cand.files])
            except (KeyError, safety.SafetyError):
                continue
            promoted = replace(
                cand,
                license=normalize_license(cand.license or cand.license_hint),
                auto_publish=True,
                review_reason="",
                incompatible_license=False,
            )
            if await self._process_safely(promoted, summary=summary):
                released += 1
        return released

    async def run_cycle(self) -> dict[str, Any]:
        """Execute one full crawl+publish cycle, retry pending relay ACKs, and refresh heartbeat."""
        now = float(self._clock())
        total_summary = PublishCycleSummary()
        source_errors: dict[str, str] = {}

        # 0a. Sync Kind 33012 curator controls (remote review approvals & on-demand HF requests) first!
        if self.config.curators:
            try:
                await self.sync_curator_controls()
            except Exception as exc:  # noqa: BLE001 - isolate transient relay failure
                self._curator_sync_incomplete = True
                source_errors["curator_controls"] = str(exc)
            finally:
                if self._initial_sync_event is not None:
                    self._initial_sync_event.set()
        elif self._initial_sync_event is not None:
            self._initial_sync_event.set()

        # 0b. Bounded retry of pending relay ACKs across ALL previously published models
        retried_btihs: set[str] = set()
        try:
            retried_btihs = await self.publisher.retry_pending_acks(
                max_models=self.config.retry_max_models,
                retry_cooldown_s=self.config.retry_cooldown_s,
                summary=total_summary,
            )
        except Exception as exc:  # noqa: BLE001 - never abort cycle on transient relay error
            source_errors["retry_acks"] = str(exc)
        self.write_status_heartbeat(
            status="running", cycle=total_summary, source_errors=source_errors
        )

        # 0c. Bounded release of legacy pending license-only review items (after curator sync)
        try:
            await self._release_pending_license_reviews(summary=total_summary)
        except Exception as exc:  # noqa: BLE001 - isolate legacy release failure
            source_errors["pending_license_release"] = str(exc)

        # 1. Official registry (always checked; skip re-retrying ACKs already governed by Step 0)
        if self.config.enable_official:
            try:
                off_cands = collect_official_candidates(self.config.official_registry_path)
                for cand in off_cands:
                    if cand.btih in retried_btihs:
                        existing = self.state.get_published(cand.btih)
                        if existing is not None and str(
                            existing["fingerprint"]
                        ) == candidate_fingerprint(cand):
                            continue
                    await self._process_safely(cand, summary=total_summary, retry_pending=False)
            except Exception as exc:  # noqa: BLE001 - isolate source error
                source_errors["official"] = str(exc)
        self.write_status_heartbeat(
            status="running", cycle=total_summary, source_errors=source_errors
        )

        # 2. Academic Torrents RSS (6h) + Database XML (24h)
        if self.config.enable_academic_torrents:
            known = self._known_btihs(now=now, source="academic_torrents", min_trust=2)
            feed_rejected = [0]

            def _on_at_inspected(btih: str, outcome: str) -> None:
                self.state.record_inspected(
                    btih,
                    source="academic_torrents",
                    outcome=outcome,
                    checked_at=float(self._clock()),
                )
                known.add(btih)
                feed_rejected[0] += 1

            for meta_key, url, interval_s in (
                ("at_rss_last_at", self.config.at_rss_url, self.config.at_rss_interval_s),
                ("at_db_last_at", self.config.at_db_url, self.config.at_db_interval_s),
            ):
                if not url or not self._due(meta_key, interval_s, now=now):
                    continue
                feed_rejected[0] = 0
                try:
                    at_cands = await crawl_academictorrents_feed(
                        url,
                        torrent_url_template=self.config.at_torrent_url_template,
                        known_btihs=known,
                        on_inspected=_on_at_inspected,
                        max_candidates=self.config.at_max_candidates,
                        fetch_interval_s=self.config.at_fetch_interval_s,
                        allow_loopback=self.config.allow_loopback,
                    )
                    for cand in at_cands:
                        known.add(cand.btih)
                        await self._process_safely(cand, summary=total_summary)
                    if (len(at_cands) + feed_rejected[0]) < self.config.at_max_candidates:
                        self.state.set_meta(meta_key, str(float(self._clock())))
                except Exception as exc:  # noqa: BLE001 - isolate feed failure with backoff
                    self.state.set_meta(f"{meta_key}_fail_at", str(float(self._clock())))
                    source_errors[meta_key] = str(exc)
                self.write_status_heartbeat(
                    status="running", cycle=total_summary, source_errors=source_errors
                )

        # 3. Bounded Nostr NIP-35 (kind 2003) with separate trusted/untrusted lanes & cursors (#20/#21/#24/#25/#26)
        if (
            self.config.enable_nostr35
            and self.config.relays
            and self._due("nostr_last_at", self.config.nostr_interval_s, now=now)
        ):
            try:
                known_untrusted = self._known_btihs(now=now, source="nostr", min_trust=1)
                known_trusted = self._known_btihs(now=now, source="nostr", min_trust=2)
                raw_since = self.state.get_meta("nostr_since_ts")
                since = int(raw_since) if raw_since and raw_since.isdigit() else None
                raw_tsince = self.state.get_meta("nostr_trusted_since_ts")
                trusted_since = int(raw_tsince) if raw_tsince and raw_tsince.isdigit() else None
                eff_trusted_authors = (
                    frozenset()
                    if self._curator_sync_incomplete
                    else (self.config.trusted_nostr_authors - self._effective_ignored)
                )
                query_start = float(self._clock())
                nostr_stats: dict[str, int] = {}
                n_cands = await crawl_nostr35(
                    relays=self.config.relays,
                    own_pubkey=self.keypair.pubkey_hex,
                    state=self.state,
                    trusted_authors=eff_trusted_authors,
                    ignored_authors=self._effective_ignored,
                    known_btihs=known_untrusted,
                    trusted_known_btihs=known_trusted,
                    since=since,
                    trusted_since=trusted_since,
                    allow_loopback=self.config.allow_loopback,
                    clock=self._clock,
                    stats_out=nostr_stats,
                )
                for cand in n_cands:
                    await self._process_safely(cand, summary=total_summary)
                if nostr_stats.get("ok_relays", 1) == 0:
                    self.state.set_meta("nostr_last_at_fail_at", str(float(self._clock())))
                    source_errors["nostr35"] = "all relays failed"
                else:
                    self.state.set_meta("nostr_last_at", str(float(self._clock())))
                    if nostr_stats.get("untrusted_ok_relays", 0) > 0:
                        self.state.set_meta("nostr_since_ts", str(max(0, int(query_start) - 60)))
                    if (
                        eff_trusted_authors
                        and nostr_stats.get("trusted_ok_relays", 0) > 0
                        and nostr_stats.get("trusted_truncated", 1) == 0
                    ):
                        self.state.set_meta(
                            "nostr_trusted_since_ts", str(max(0, int(query_start) - 60))
                        )
            except Exception as exc:  # noqa: BLE001 - isolate source error
                self.state.set_meta("nostr_last_at_fail_at", str(float(self._clock())))
                source_errors["nostr35"] = str(exc)

        # 4. Publish Kind 33012 shardbee:crawler:status snapshot when changed or ACKs missing.
        if self.config.curators and self.config.relays:
            try:
                await self.publisher.publish_crawler_status(
                    daily_budget_limit=self.config.hf_daily_budget_bytes,
                    min_interval_s=(
                        self.config.status_stream_throttle_s if self._hf_streaming_active else 0.0
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                source_errors["crawler_status"] = str(exc)

        return self.write_status_heartbeat(
            status="ok", cycle=total_summary, source_errors=source_errors
        )


def _resolve_relays_arg(args: argparse.Namespace) -> tuple[str, ...]:
    if getattr(args, "no_relays", False):
        return ()
    cli_relays = getattr(args, "relay", None)
    raw = cli_relays if cli_relays else DEFAULT_NOSTR_RELAYS
    return validate_relay_urls(raw, allow_loopback=bool(getattr(args, "allow_loopback", False)))


def _acquire_admin_lock(state_dir: Path, *, shared_state: bool) -> CrawlerLock:
    if shared_state and not state_dir.is_dir():
        raise FileNotFoundError(
            f"crawler state directory missing in shared-state mode: {state_dir}"
        )
    lock = CrawlerLock(state_dir, create_dir=not shared_state)
    if not lock.try_acquire():
        lock.release()
        raise CrawlerLockError(
            f"crawler state lock {lock.lock_path} is held by another process; "
            "stop the crawler daemon or use remote 'shardbee curate' controls"
        )
    return lock


def _require_shared_state_files(state_dir: Path) -> None:
    key_path = crawler_key_path(state_dir)
    db_path = crawler_db_path(state_dir)
    if not key_path.is_file():
        raise FileNotFoundError(
            f"crawler identity key missing in shared-state mode: {key_path} "
            "(refusing to open partial/unmounted state)"
        )
    if not db_path.is_file():
        raise FileNotFoundError(
            f"crawler state DB missing in shared-state mode: {db_path} "
            "(refusing to open partial/unmounted state)"
        )


def _cmd_keygen(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    shared_state = _resolve_shared_state(args)
    if shared_state:
        print(
            "error: 'keygen' is refused in shared-state mode "
            "(never mint or overwrite crawler.nsec on a shared volume)",
            file=sys.stderr,
        )
        return 1
    try:
        lock = _acquire_admin_lock(state_dir, shared_state=False)
    except (CrawlerLockError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        kp, path, created = ensure_crawler_keypair(state_dir, force=bool(args.force))
    finally:
        lock.release()
    print(f"CRAWLER_NPUB={kp.npub}")
    print(f"key:     {path}")
    print(f"created: {created}")
    return 0


def _cmd_whoami(args: argparse.Namespace) -> int:
    kp, path = load_crawler_keypair(Path(args.state_dir))
    print(f"CRAWLER_NPUB={kp.npub}")
    print(f"pubkey: {kp.pubkey_hex}")
    print(f"key:    {path}")
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    shared_state = _resolve_shared_state(args)
    try:
        lock = _acquire_admin_lock(state_dir, shared_state=shared_state)
    except (CrawlerLockError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        if shared_state:
            _require_shared_state_files(state_dir)
        with CrawlerState(crawler_db_path(state_dir), shared_state=shared_state) as st:
            items = st.list_review_queue(status=args.status)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.release()
    if args.json:
        print(json.dumps(items, indent=2))
        return 0
    if not items:
        print(f"No review queue items ({args.status}).")
        return 0
    for it in items:
        cand = it["candidate"]
        fcount = len(cand.get("files") or ())
        print(
            f"#{it['id']} [{it['status']}] {it['source']} | {it['repo']} | "
            f"btih={it['btih']} | files={fcount} | reason={it['reason']}"
        )
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    shared_state = _resolve_shared_state(args)
    try:
        lock = _acquire_admin_lock(state_dir, shared_state=shared_state)
    except (CrawlerLockError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        if shared_state:
            _require_shared_state_files(state_dir)
        kp, _ = load_crawler_keypair(state_dir)
        relays = _resolve_relays_arg(args)
        with CrawlerState(crawler_db_path(state_dir), shared_state=shared_state) as st:
            pub = CrawlerPublisher(
                kp,
                st,
                relays=relays,
                allow_loopback=bool(args.allow_loopback),
                pace_s=0.0,
            )
            res = asyncio.run(
                pub.approve_review_item(
                    args.review_id,
                    license_spdx=args.license,
                    repo_override=args.repo,
                )
            )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.release()
    print(json.dumps(res, indent=2))
    return 0


def _cmd_reject(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    shared_state = _resolve_shared_state(args)
    try:
        lock = _acquire_admin_lock(state_dir, shared_state=shared_state)
    except (CrawlerLockError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        if shared_state:
            _require_shared_state_files(state_dir)
        with CrawlerState(crawler_db_path(state_dir), shared_state=shared_state) as st:
            ok = st.set_review_status(args.review_id, "rejected", now=time.time())
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.release()
    if not ok:
        print(f"error: review item {args.review_id} not found", file=sys.stderr)
        return 1
    print(json.dumps({"review_id": args.review_id, "status": "rejected"}, indent=2))
    return 0


def _cmd_healthcheck(args: argparse.Namespace) -> int:
    hb = read_heartbeat(Path(args.state_dir))
    if hb is None or not isinstance(hb.get("ts"), (int, float)):
        print("unhealthy: missing crawler heartbeat", file=sys.stderr)
        return 1
    expected_task_id = crawler_task_identity()
    hb_task_id = hb.get("task_id")
    if not isinstance(hb_task_id, str) or hb_task_id != expected_task_id:
        print(
            f"unhealthy: heartbeat task_id {hb_task_id!r} != {expected_task_id!r}",
            file=sys.stderr,
        )
        return 1
    age = time.time() - float(hb["ts"])
    if age > float(args.max_age):
        print(f"unhealthy: heartbeat stale ({age:.0f}s > {args.max_age}s)", file=sys.stderr)
        return 1
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    relays = _resolve_relays_arg(args)
    trusted = frozenset(_parse_pubkey_or_npub(x) for x in (args.trusted_nostr_author or ()))
    curators_seen: set[str] = set()
    curators_ordered: list[str] = []
    for raw_c in getattr(args, "curator", None) or ():
        pk_c = _parse_pubkey_or_npub(raw_c)
        if pk_c not in curators_seen:
            curators_seen.add(pk_c)
            curators_ordered.append(pk_c)
    blob_dir = Path(args.torrent_blob_dir) if getattr(args, "torrent_blob_dir", None) else None
    disable_hf = bool(getattr(args, "disable_hf_trending", False))
    explicit_hf = bool(getattr(args, "enable_hf_trending", False))
    enable_hf_trending = (explicit_hf or blob_dir is not None) and not disable_hf

    shared_state = _resolve_shared_state(args)
    require_existing_key = shared_state or bool(getattr(args, "require_existing_key", False))

    hf_max_dataset_bytes = parse_byte_size(args.hf_max_dataset_size)
    if hf_max_dataset_bytes > DEFAULT_HF_MAX_DATASET_BYTES:
        print("error: --hf-max-dataset-size can't be more than 500GB", file=sys.stderr)
        return 1

    cfg = CrawlerConfig(
        state_dir=Path(args.state_dir),
        relays=relays,
        allow_loopback=bool(args.allow_loopback),
        official_registry_path=Path(args.official_registry) if args.official_registry else None,
        enable_official=not bool(args.disable_official),
        enable_academic_torrents=not bool(args.disable_academic_torrents),
        enable_nostr35=not bool(args.disable_nostr35),
        trusted_nostr_authors=trusted,
        at_rss_url=args.at_rss_url,
        at_db_url=args.at_db_url,
        at_torrent_url_template=args.at_torrent_url_template,
        at_rss_interval_s=float(args.at_rss_interval),
        at_db_interval_s=float(args.at_db_interval),
        at_fetch_interval_s=float(args.at_fetch_interval),
        nostr_interval_s=float(args.nostr_interval),
        pace_s=float(args.pace_seconds),
        cycle_interval_s=float(args.cycle_interval),
        curators=tuple(curators_ordered),
        torrent_blob_dir=blob_dir,
        torrent_blob_base_url=str(args.torrent_blob_base_url),
        enable_hf_trending=enable_hf_trending,
        hf_endpoint=str(args.hf_endpoint),
        hf_interval_s=float(args.hf_interval),
        hf_min_downloads=int(args.hf_min_downloads),
        hf_max_model_bytes=parse_byte_size(args.hf_max_model_size),
        hf_ondemand_max_model_bytes=parse_byte_size(args.hf_ondemand_max_model_size),
        hf_max_dataset_bytes=hf_max_dataset_bytes,
        hf_rate_bps=parse_byte_size(args.hf_rate, allow_zero=True),
        hf_daily_budget_bytes=parse_byte_size(args.hf_daily_budget),
        hf_max_trending_per_cycle=int(args.hf_max_trending_per_cycle),
        hf_max_ondemand_per_cycle=int(args.hf_max_ondemand_per_cycle),
        shared_state=shared_state,
        require_existing_key=require_existing_key,
    )

    if cfg.shared_state and not cfg.state_dir.is_dir():
        print(
            f"error: crawler state directory missing in shared-state mode: {cfg.state_dir}",
            file=sys.stderr,
        )
        return 1

    # Process-lifetime POSIX lockf acquired BEFORE CrawlerRunner opens crawler.nsec or SQLite.
    lock = CrawlerLock(cfg.state_dir, create_dir=not cfg.shared_state)
    wait_stop = threading.Event()
    prev_handlers: dict[int, Any] = {}

    def _on_wait_signal(_signum: int, _frame: Any) -> None:
        wait_stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(ValueError, OSError):
            prev_handlers[sig] = signal.signal(sig, _on_wait_signal)
    try:
        acquired = lock.acquire_or_wait(
            poll_interval_s=_resolve_lock_poll_interval_s(),
            stop_event=wait_stop,
            on_contended=lambda lp: print(
                f"crawler lock {lp} held by another process; waiting...",
                file=sys.stderr,
                flush=True,
            ),
        )
    finally:
        for sig, prev in prev_handlers.items():
            with contextlib.suppress(ValueError, OSError):
                signal.signal(sig, prev)
    if not acquired:
        return 0

    async def _serve() -> dict[str, Any]:
        runner = CrawlerRunner(cfg)
        try:
            print(f"CRAWLER_NPUB={runner.keypair.npub}", flush=True)
            runner.write_status_heartbeat(status="starting")
            if args.once:
                res = await runner.run_cycle()
                if cfg.enable_hf_trending or cfg.curators:
                    res["hf"] = await runner.run_hf_cycle()
                return res
            stop_ev = asyncio.Event()
            loop = asyncio.get_running_loop()

            def _on_stop() -> None:
                runner.request_stop()
                stop_ev.set()

            for sig in (signal.SIGINT, signal.SIGTERM):
                with contextlib.suppress(NotImplementedError):
                    loop.add_signal_handler(sig, _on_stop)

            initial_sync_ev = asyncio.Event()
            runner._initial_sync_event = initial_sync_ev

            async def _hf_worker_loop() -> None:
                # Wait for initial sync_curator_controls() before enabling trending downloads (Round 2 Item 3).
                if cfg.curators and not initial_sync_ev.is_set() and not stop_ev.is_set():
                    t_sync = asyncio.create_task(initial_sync_ev.wait())
                    t_stop = asyncio.create_task(stop_ev.wait())
                    _done, pending = await asyncio.wait(
                        {t_sync, t_stop}, return_when=asyncio.FIRST_COMPLETED
                    )
                    for p in pending:
                        p.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await p
                while not stop_ev.is_set():
                    with contextlib.suppress(Exception):
                        await runner.run_hf_cycle()
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(
                            stop_ev.wait(), timeout=min(max(1.0, cfg.cycle_interval_s), 60.0)
                        )

            hf_task: asyncio.Task[None] | None = (
                asyncio.create_task(_hf_worker_loop())
                if (cfg.enable_hf_trending or cfg.curators)
                else None
            )
            last_res: dict[str, Any] = {}
            try:
                while not stop_ev.is_set():
                    last_res = await runner.run_cycle()
                    if args.json:
                        print(json.dumps(last_res), flush=True)
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(
                            stop_ev.wait(), timeout=max(1.0, cfg.cycle_interval_s)
                        )
            finally:
                runner.request_stop()
                if hf_task is not None:
                    with contextlib.suppress(asyncio.CancelledError):
                        await hf_task
            return last_res
        finally:
            runner.close()

    try:
        res = asyncio.run(_serve())
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.release()
    if args.once and args.json:
        print(json.dumps(res, indent=2))
    return 0


def build_crawler_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--state-dir",
        default=DEFAULT_CRAWLER_STATE_DIR,
        help="Persistent state directory for crawler.nsec, crawler.sqlite3, and heartbeat",
    )
    common.add_argument(
        "--shared-state",
        action="store_true",
        help="Shared filesystem mode (SQLite DELETE+FULL+busy_timeout, require existing key & DB; also SHARDBEE_CRAWLER_SHARED_STATE=1)",
    )

    net = argparse.ArgumentParser(add_help=False)
    net_g = net.add_mutually_exclusive_group()
    net_g.add_argument("--relay", action="append", help="Nostr relay URL (repeatable)")
    net_g.add_argument("--no-relays", action="store_true", help="Disable relay publishing/querying")
    net.add_argument("--allow-loopback", action="store_true", help="Allow loopback ws:// / http://")

    p = argparse.ArgumentParser(
        prog="shardbee-crawler",
        description="Libtorrent-free automated external swarm crawler for ShardBee",
    )
    p.add_argument("--version", action="version", version=f"shardbee-crawler {__version__}")
    sub = p.add_subparsers(dest="cmd")

    pk = sub.add_parser("keygen", parents=[common], help="Generate crawler Nostr keypair (0600)")
    pk.add_argument("--force", action="store_true")
    pk.set_defaults(func=_cmd_keygen)

    pw = sub.add_parser("whoami", parents=[common], help="Print active crawler CRAWLER_NPUB")
    pw.set_defaults(func=_cmd_whoami)

    prun = sub.add_parser(
        "run", parents=[common, net], help="Run periodic crawler daemon or --once"
    )
    prun.add_argument("--once", action="store_true", help="Run a single crawl cycle and exit")
    prun.add_argument("--json", action="store_true", help="Print JSON cycle summaries")
    prun.add_argument("--official-registry", default=None, help="Path to official_registry.json")
    prun.add_argument("--disable-official", action="store_true")
    prun.add_argument("--disable-academic-torrents", action="store_true")
    prun.add_argument("--disable-nostr35", action="store_true")
    prun.add_argument(
        "--trusted-nostr-author",
        action="append",
        help="Trusted NIP-35 author npub/hex eligible for auto-publish (repeatable)",
    )
    prun.add_argument("--at-rss-url", default=DEFAULT_AT_RSS_URL)
    prun.add_argument("--at-db-url", default=DEFAULT_AT_DB_URL)
    prun.add_argument(
        "--at-torrent-url-template", default=f"{DEFAULT_AT_BASE_URL}/download/{{btih}}.torrent"
    )
    prun.add_argument(
        "--at-rss-interval", type=float, default=float(DEFAULT_CRAWLER_AT_RSS_INTERVAL_S)
    )
    prun.add_argument(
        "--at-db-interval", type=float, default=float(DEFAULT_CRAWLER_AT_DB_INTERVAL_S)
    )
    prun.add_argument("--at-fetch-interval", type=float, default=float(DEFAULT_AT_FETCH_INTERVAL_S))
    prun.add_argument(
        "--nostr-interval", type=float, default=float(DEFAULT_CRAWLER_NOSTR_INTERVAL_S)
    )
    prun.add_argument("--pace-seconds", type=float, default=float(DEFAULT_CRAWLER_PUBLISH_PACE_S))
    prun.add_argument(
        "--cycle-interval", type=float, default=float(DEFAULT_CRAWLER_CYCLE_INTERVAL_S)
    )
    prun.add_argument(
        "--curator",
        action="append",
        help="Trusted curator npub/hex for remote review approvals & on-demand HF imports (repeatable)",
    )
    prun.add_argument(
        "--torrent-blob-dir",
        default=None,
        help="Directory where crawler writes verified <= 2 MiB <sha256>.torrent metadata blobs",
    )
    prun.add_argument(
        "--torrent-blob-base-url",
        default=DEFAULT_TORRENT_BLOB_BASE_URL,
        help="Public HTTPS base URL serving <sha256>.torrent metadata blobs",
    )
    prun.add_argument(
        "--enable-hf-trending",
        action="store_true",
        help="Enable zero-disk RAM-streaming Hugging Face trending indexer",
    )
    prun.add_argument(
        "--disable-hf-trending",
        action="store_true",
        help="Disable HF trending indexer even when --torrent-blob-dir is configured",
    )
    prun.add_argument("--hf-endpoint", default=DEFAULT_HF_ENDPOINT)
    prun.add_argument("--hf-interval", type=float, default=float(DEFAULT_CRAWLER_HF_INTERVAL_S))
    prun.add_argument("--hf-min-downloads", type=int, default=DEFAULT_HF_MIN_DOWNLOADS)
    prun.add_argument("--hf-max-model-size", default=DEFAULT_HF_MAX_MODEL_SIZE)
    prun.add_argument("--hf-ondemand-max-model-size", default=DEFAULT_HF_ONDEMAND_MAX_MODEL_SIZE)
    prun.add_argument("--hf-max-dataset-size", default=DEFAULT_HF_MAX_DATASET_SIZE)
    prun.add_argument("--hf-rate", default=DEFAULT_HF_RATE)
    prun.add_argument("--hf-daily-budget", default=DEFAULT_HF_DAILY_BUDGET)
    prun.add_argument("--hf-max-trending-per-cycle", type=int, default=2)
    prun.add_argument("--hf-max-ondemand-per-cycle", type=int, default=2)
    prun.add_argument(
        "--require-existing-key",
        action="store_true",
        help="Fail closed if crawler.nsec is missing instead of generating a new identity",
    )
    prun.set_defaults(func=_cmd_run)

    prev = sub.add_parser("review", parents=[common], help="List local review queue items")
    prev.add_argument(
        "--status", choices=("pending", "approved", "rejected", "all"), default="pending"
    )
    prev.add_argument("--json", action="store_true")
    prev.set_defaults(func=_cmd_review)

    papp = sub.add_parser(
        "approve", parents=[common, net], help="Approve and publish a review queue item"
    )
    papp.add_argument("review_id", type=int)
    papp.add_argument(
        "--license", default=None, help="Optional license override (display string or SPDX id)"
    )
    papp.add_argument("--repo", default=None, help="Override destination repo slug (org/model)")
    papp.set_defaults(func=_cmd_approve)

    prej = sub.add_parser("reject", parents=[common], help="Reject a review queue item")
    prej.add_argument("review_id", type=int)
    prej.set_defaults(func=_cmd_reject)

    phc = sub.add_parser(
        "healthcheck", parents=[common], help="Check heartbeat freshness for Docker healthchecks"
    )
    phc.add_argument("--max-age", type=float, default=float(DEFAULT_HEALTHCHECK_MAX_AGE_S))
    phc.set_defaults(func=_cmd_healthcheck)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    known_cmds = {"keygen", "whoami", "run", "review", "approve", "reject", "healthcheck"}
    if raw and raw[0] not in known_cmds and raw[0] not in ("-h", "--help", "--version"):
        raw = ["run", *raw]
    parser = build_crawler_parser()
    args = parser.parse_args(raw)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
