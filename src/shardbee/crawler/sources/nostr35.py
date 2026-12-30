"""Bounded Nostr NIP-35 (kind 2003) AI model torrent crawler with anti-echo & strict caps (M9 D5)."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from typing import Any

from shardbee import safety
from shardbee.constants import KIND_MANIFEST, KIND_NIP35_TORRENT
from shardbee.crawler.policy import (
    CrawledCandidate,
    clean_summary,
    has_safe_weights,
    is_valid_btih,
    merge_crawler_trackers,
    sanitize_repo_slug,
)
from shardbee.crawler.state import CrawlerState, utc_day_bucket
from shardbee.curator import JCS_MAX_INT, MAX_LICENSE_LEN as CURATOR_MAX_LICENSE_LEN
from shardbee.licenses import extract_display_license
from shardbee.nostr.event import Event, verify_event
from shardbee.nostr.relay import RelayPool
from shardbee.torrent.profile import torrent_order

MAX_NOSTR35_PER_AUTHOR_DAY = 10
MAX_NOSTR35_PER_CYCLE = 50
MAX_NOSTR35_TOTAL = 2000
MAX_NOSTR35_UNTRUSTED_PENDING = 500
MAX_NOSTR35_QUERY_LIMIT = 200
MAX_NOSTR35_TRUSTED_PAGES = 4
MAX_NOSTR35_FUTURE_SKEW_S = 600
MAX_NOSTR35_MSG_BYTES = 262_144
MAX_NOSTR35_QUERY_BYTES = 4 * 1024 * 1024
MAX_NOSTR35_FILES_PER_EVENT = 2048


def parse_nip35_event(
    ev: Event,
    *,
    own_pubkey: str,
    trusted_authors: frozenset[str] = frozenset(),
    ignored_authors: frozenset[str] = frozenset(),
    now: int | None = None,
    max_future_skew_s: int = MAX_NOSTR35_FUTURE_SKEW_S,
) -> CrawledCandidate | None:
    """Strictly validate one NIP-35 (kind 2003) event into a CrawledCandidate or return None.

    Enforces:
    - Schnorr signature validity, kind == 2003, and created_at <= now + 600 (#21)
    - Anti-echo: skips own_pubkey and any event carrying `#a` pointing to `33003:` manifests
    - Excludes ignored_authors from ingestion and trust grants
    - Pure BT v1 (`x` tag = 40-hex btih, no `i=btmh:` hybrid tag)
    - Strict safe `file` tags: EVERY file tag must pass safety.classify_file_role and >=1 weights file
    - Auto-publish for trusted_authors (any license); untrusted authors go to review queue
    """
    if ev.kind != KIND_NIP35_TORRENT or not verify_event(ev):
        return None
    if now is not None and ev.created_at > int(now) + int(max_future_skew_s):
        return None
    if ev.pubkey == own_pubkey.lower() or ev.pubkey in ignored_authors:
        return None
    if "openface.co" in (ev.content or "").lower():
        return None

    btih: str | None = None
    title = ""
    license_tag = ""
    raw_trackers: list[str] = []
    files: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    manifest_prefix = f"{KIND_MANIFEST}:"

    for tag in ev.tags:
        if not tag or len(tag) < 2:
            continue
        tname = tag[0]
        tval = tag[1]
        if tname == "a" and tval.startswith(manifest_prefix):
            return None  # Anti-echo: ShardBee Kind 33003 mirror
        if tname == "i" and tval.lower().startswith("btmh:"):
            return None  # Skip hybrid/v2 mirrors (indexed via Kind 33003 directly)
        if tname == "x":
            norm = tval.strip().lower()
            if not is_valid_btih(norm):
                return None
            if btih is not None and btih != norm:
                return None
            btih = norm
        elif tname == "title" and not title:
            if "openface.co" in tval.lower():
                return None
            title = tval.strip()
        elif tname == "license" and not license_tag:
            license_tag = tval.strip()
        elif tname == "tracker":
            raw_trackers.append(tval)
        elif tname == "file":
            if len(tag) < 3 or len(files) >= MAX_NOSTR35_FILES_PER_EVENT:
                return None
            rel_path = tag[1].strip()
            if "openface.co" in rel_path.lower() or rel_path in seen_paths:
                return None
            try:
                fsize = int(tag[2].strip())
            except ValueError:
                return None
            if fsize < 0 or fsize > JCS_MAX_INT:
                return None
            try:
                safety.validate_rel_path(rel_path)
                role = safety.classify_file_role(rel_path, allow_pinned_packs=False)
            except safety.SafetyError:
                return None
            seen_paths.add(rel_path)
            files.append({"path": rel_path, "size": fsize, "role": role})

    if btih is None or not files:
        return None
    if sum(int(f["size"]) for f in files) > JCS_MAX_INT:
        return None
    try:
        safety.validate_path_set([str(f["path"]) for f in files])
    except safety.SafetyError:
        return None
    if not has_safe_weights(files):
        return None
    files.sort(key=lambda item: torrent_order(item["path"].split("/")))

    repo = sanitize_repo_slug(title or f"nostr-{btih[:12]}", prefix="nostr", fallback_btih=btih)
    summary = clean_summary(ev.content or title, max_len=500)
    lic = extract_display_license(license_tag, f"{title}\n{ev.content}")
    trackers = merge_crawler_trackers(raw_trackers)

    is_trusted = ev.pubkey in trusted_authors and ev.pubkey not in ignored_authors
    if is_trusted:
        return CrawledCandidate(
            source="nostr",
            btih=btih,
            repo=repo,
            license=lic,
            files=tuple(files),
            trackers=trackers,
            summary=summary,
            source_url=None,
            auto_publish=True,
            review_reason="",
            author_pubkey=ev.pubkey,
            source_event_id=ev.id,
            incompatible_license=False,
        )
    return CrawledCandidate(
        source="nostr",
        btih=btih,
        repo=repo,
        license=lic,
        files=tuple(files),
        trackers=trackers,
        summary=summary,
        source_url=None,
        auto_publish=False,
        review_reason="untrusted_nostr_author",
        author_pubkey=ev.pubkey,
        source_event_id=ev.id,
        license_hint=lic[:CURATOR_MAX_LICENSE_LEN].strip(),
        incompatible_license=False,
    )


async def crawl_nostr35(
    *,
    relays: Iterable[str],
    own_pubkey: str,
    state: CrawlerState,
    trusted_authors: frozenset[str] = frozenset(),
    ignored_authors: frozenset[str] = frozenset(),
    known_btihs: set[str] | frozenset[str] = frozenset(),
    trusted_known_btihs: set[str] | frozenset[str] | None = None,
    since: int | None = None,
    trusted_since: int | None = None,
    max_per_author_day: int = MAX_NOSTR35_PER_AUTHOR_DAY,
    max_per_cycle: int = MAX_NOSTR35_PER_CYCLE,
    max_total: int = MAX_NOSTR35_TOTAL,
    max_untrusted_pending: int = MAX_NOSTR35_UNTRUSTED_PENDING,
    query_limit: int = MAX_NOSTR35_QUERY_LIMIT,
    max_trusted_pages: int = MAX_NOSTR35_TRUSTED_PAGES,
    allow_loopback: bool = False,
    clock: Callable[[], float] = time.time,
    stats_out: dict[str, int] | None = None,
) -> list[CrawledCandidate]:
    """Query relays for bounded NIP-35 (kind 2003) torrents with separate trusted/untrusted lanes (#21/#24/#25)."""
    relay_list = [r.strip() for r in relays if r and r.strip()]
    if not relay_list:
        return []

    now_f = float(clock())
    now_i = int(now_f)
    day_bucket = utc_day_bucket(now_f)
    eff_limit = max(1, min(int(query_limit), MAX_NOSTR35_QUERY_LIMIT))
    eff_pages = max(1, min(int(max_trusted_pages), MAX_NOSTR35_TRUSTED_PAGES))

    norm_own = own_pubkey.lower()
    norm_ignored = frozenset(a.lower() for a in ignored_authors)
    eff_trusted = frozenset(
        a.lower()
        for a in trusted_authors
        if a.lower() != norm_own and a.lower() not in norm_ignored
    )
    eff_trusted_known = known_btihs if trusted_known_btihs is None else trusted_known_btihs

    # Separate budgets (#24): untrusted pending items NEVER consume the trusted lane's budget.
    trusted_existing = state.count_published(source="nostr") + state.count_review(
        status="pending", source="nostr", min_trust=2
    )
    trusted_remaining = max(0, int(max_total) - trusted_existing)
    trusted_budget = min(int(max_per_cycle), trusted_remaining)

    untrusted_existing = state.count_review(status="pending", source="nostr", max_trust=1)
    untrusted_cap = min(int(max_total), max(0, int(max_untrusted_pending)))
    untrusted_remaining = max(0, untrusted_cap - untrusted_existing)
    untrusted_budget = min(int(max_per_cycle), untrusted_remaining)

    candidates: list[CrawledCandidate] = []
    seen_btihs: set[str] = set()
    trusted_ok = 0
    trusted_incomplete = False
    untrusted_ok = 0
    untrusted_truncated = False

    async with RelayPool(
        relay_list,
        timeout=15.0,
        allow_loopback=allow_loopback,
        max_msg_size=MAX_NOSTR35_MSG_BYTES,
        max_events_per_query=eff_limit,
        max_bytes_per_query=MAX_NOSTR35_QUERY_BYTES,
    ) as pool:
        # 1. Trusted lane FIRST: dedicated authors=-filtered query with own cursor & until paging <= 4 pages (#21/#24/#25).
        if eff_trusted and trusted_budget > 0:
            trusted_events: list[Event] = []
            seen_ev_ids: set[str] = set()
            until: int | None = now_i + MAX_NOSTR35_FUTURE_SKEW_S
            eff_tsince = trusted_since
            last_page_trunc = False
            for _page in range(eff_pages):
                flt_t: dict[str, Any] = {
                    "kinds": [KIND_NIP35_TORRENT],
                    "authors": sorted(eff_trusted),
                    "limit": eff_limit,
                }
                if eff_tsince is not None and eff_tsince > 0:
                    flt_t["since"] = int(eff_tsince)
                if until is not None:
                    flt_t["until"] = int(until)
                rows_t, ok_t, trunc_t, _rx_t = await pool.query_bounded([flt_t])
                trusted_ok = max(trusted_ok, int(ok_t))
                if ok_t == 0:
                    trusted_incomplete = True
                    break
                page_evs = [ev for ev, _arr in rows_t]
                new_this_page = 0
                min_ts: int | None = None
                for ev in page_evs:
                    if min_ts is None or ev.created_at < min_ts:
                        min_ts = ev.created_at
                    if ev.id not in seen_ev_ids:
                        seen_ev_ids.add(ev.id)
                        trusted_events.append(ev)
                        new_this_page += 1
                if trunc_t:
                    trusted_incomplete = True
                page_hit_cap = bool(trunc_t) or len(page_evs) >= eff_limit
                last_page_trunc = page_hit_cap
                if not page_hit_cap:
                    break
                if new_this_page == 0 or min_ts is None or min_ts <= 0:
                    trusted_incomplete = True
                    break
                until = min_ts - 1 if (until is not None and min_ts >= until) else min_ts
            if last_page_trunc:
                trusted_incomplete = True

            trusted_taken = 0
            for ev in trusted_events:
                try:
                    cand = parse_nip35_event(
                        ev,
                        own_pubkey=norm_own,
                        trusted_authors=eff_trusted,
                        ignored_authors=norm_ignored,
                        now=now_i,
                    )
                except Exception:  # noqa: BLE001, S112 - isolate hostile per-event failure
                    continue
                if cand is None or cand.btih in eff_trusted_known or cand.btih in seen_btihs:
                    continue
                if (
                    state.get_nostr_author_day_count(ev.pubkey, day_bucket=day_bucket)
                    >= max_per_author_day
                ):
                    trusted_incomplete = True
                    continue
                if trusted_taken >= trusted_budget:
                    trusted_incomplete = True
                    break
                seen_btihs.add(cand.btih)
                state.increment_nostr_author_day_count(ev.pubkey, day_bucket=day_bucket)
                candidates.append(cand)
                trusted_taken += 1

        # 2. Untrusted lane SECOND: best-effort with its own caps; trusted btihs already reserved in seen_btihs.
        if untrusted_budget > 0:
            flt_u: dict[str, Any] = {
                "kinds": [KIND_NIP35_TORRENT],
                "until": now_i + MAX_NOSTR35_FUTURE_SKEW_S,
                "limit": eff_limit,
            }
            if since is not None and since > 0:
                flt_u["since"] = int(since)
            rows_u, ok_u, trunc_u, _rx_u = await pool.query_bounded([flt_u])
            untrusted_ok = int(ok_u)
            untrusted_truncated = bool(trunc_u)
            untrusted_taken = 0
            for ev, _arr in rows_u:
                if untrusted_taken >= untrusted_budget:
                    break
                if ev.pubkey in eff_trusted:
                    continue
                try:
                    cand = parse_nip35_event(
                        ev,
                        own_pubkey=norm_own,
                        trusted_authors=eff_trusted,
                        ignored_authors=norm_ignored,
                        now=now_i,
                    )
                except Exception:  # noqa: BLE001, S112 - isolate hostile per-event failure
                    continue
                if cand is None or cand.btih in known_btihs or cand.btih in seen_btihs:
                    continue
                if (
                    state.get_nostr_author_day_count(ev.pubkey, day_bucket=day_bucket)
                    >= max_per_author_day
                ):
                    continue
                seen_btihs.add(cand.btih)
                state.increment_nostr_author_day_count(ev.pubkey, day_bucket=day_bucket)
                candidates.append(cand)
                untrusted_taken += 1

    if stats_out is not None:
        stats_out["ok_relays"] = max(trusted_ok, untrusted_ok)
        stats_out["trusted_ok_relays"] = trusted_ok
        stats_out["trusted_truncated"] = int(trusted_incomplete)
        stats_out["untrusted_ok_relays"] = untrusted_ok
        stats_out["untrusted_truncated"] = int(untrusted_truncated)
    return candidates
