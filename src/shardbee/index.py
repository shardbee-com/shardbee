"""Nostr index ingestion, pin-after-torrent verification, ref/tag resolution, and trust-marked search."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from shardbee import safety
from shardbee.constants import KIND_FOLLOW_SET, KIND_MANIFEST, KIND_REFS
from shardbee.manifest import (
    ManifestError,
    PinConflictError,
    UnsupportedReleaseKindError,
    is_ext_btv1_manifest,
    primary_torrent_entry,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nostr.event import Event, get_d_tag, verify_event
from shardbee.nostr.relay import RelayPool
from shardbee.store import Store

_TRUST_RANK = {"local_alias": 0, "nip51": 1, "tofu": 2, "trusted_bridge": 3, "untrusted": 4}
_HEX40, _HEX64 = re.compile(r"^[0-9a-f]{40}\Z"), re.compile(r"^[0-9a-f]{64}\Z")
REF_CACHE_TTL = 60.0


@dataclass(frozen=True)
class SearchResult:
    pubkey: str
    repo: str
    revision: str
    btih: str
    btmh: str
    license: str
    hf_repo: str | None
    trust: str
    created_at: int


class Index:
    """Verified Nostr manifest/refs/NIP-51 index backed by SQLite Store."""

    def __init__(
        self,
        store: Store,
        relay_pool: RelayPool | None = None,
        *,
        ref_ttl: float = REF_CACHE_TTL,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.store, self.relay_pool, self.ref_ttl, self._clock = store, relay_pool, ref_ttl, clock

    def ingest_manifest(
        self,
        event: Event,
        *,
        torrent_bytes: bytes | None = None,
        enforce_profile_plen: bool = True,
        check_torrent_sha: bool = True,
        raise_if_deferred: bool = False,
        store_blob: bool = True,
    ) -> dict[str, Any]:
        d_tag = get_d_tag(event)
        pin = (
            self.store.get_revision_pin_details(event.pubkey, *d_tag.rsplit("@", 1))
            if "@" in d_tag
            else None
        )

        def _ver(tb: bytes | None, chk: bool) -> dict[str, Any]:
            return verify_manifest_event(
                event,
                torrent_bytes=tb,
                pinned_btmh=pin[0] if pin else None,
                pinned_is_bridged=pin[1] if pin else None,
                pinned_release_kind=pin[2] if pin else None,
                enforce_profile_plen=enforce_profile_plen,
                check_torrent_sha=chk,
            )

        body = _ver(torrent_bytes, check_torrent_sha)
        if is_ext_btv1_manifest(body):
            self.store.upsert_manifest(
                event,
                body,
                torrent_verified=False,
                exact_torrent_bytes=None,
            )
            return body
        exact_raw: bytes | None = (
            torrent_bytes if (torrent_bytes is not None and check_torrent_sha) else None
        )
        if torrent_bytes is None:
            tf = body["torrent_file"]
            if isinstance(inl := tf.get("inline_b64"), str):
                exact_raw = base64.b64decode(inl, validate=True)
            elif (
                isinstance(exp_sha := tf.get("sha256"), str)
                and len(exp_sha) == 64
                and (local_raw := self.store.get_torrent_blob(exp_sha)) is not None
            ):
                body, exact_raw = _ver(local_raw, True), local_raw
        verified = exact_raw is not None or torrent_bytes is not None
        accepted = self.store.upsert_manifest(
            event,
            body,
            torrent_verified=verified,
            exact_torrent_bytes=(exact_raw if store_blob else None),
        )
        if (
            raise_if_deferred
            and not accepted
            and not verified
            and (cur := self.store.get_manifest(event.pubkey, body["repo"], body["revision"]))
            is not None
            and cur[0].id != event.id
            and self.store.would_accept_manifest(event, body, torrent_verified=True)
        ):
            raise ManifestError(
                f"deferred manifest update for {body['repo']}@{body['revision']}: exact torrent blob unavailable locally"
            )
        return body

    def verify_and_pin_manifest(
        self,
        pubkey: str,
        repo: str,
        revision: str,
        torrent_bytes: bytes,
        *,
        enforce_profile_plen: bool = True,
        check_torrent_sha: bool = True,
    ) -> dict[str, Any]:
        if (found := self.store.get_manifest(pubkey, repo, revision)) is None:
            raise ManifestError(f"pending manifest not found: {pubkey[:8]}/{repo}@{revision}")
        return self.ingest_manifest(
            found[0],
            torrent_bytes=torrent_bytes,
            enforce_profile_plen=enforce_profile_plen,
            check_torrent_sha=check_torrent_sha,
        )

    def ingest_refs(self, event: Event) -> dict[str, Any]:
        body = verify_refs_event(event)
        self.store.upsert_refs(event, body, synced_at=self._clock())
        return body

    def ingest_nip51(self, event: Event, *, trusted_owners: set[str]) -> int:
        if (
            not verify_event(event)
            or event.kind != KIND_FOLLOW_SET
            or event.pubkey not in trusted_owners
        ):
            raise ManifestError("invalid or untrusted NIP-51 list event")
        entries: list[tuple[str, str, str]] = []
        for t in event.tags:
            if len(t) >= 4 and t[0] == "alias":
                alias, pk, repo = t[1], t[2], t[3]
            elif (
                len(t) >= 4
                and t[0] == "a"
                and t[3]
                and len(parts := t[1].split(":", 2)) == 3
                and parts[0] == str(KIND_REFS)
            ):
                alias, pk, repo = t[3], parts[1], parts[2]
            else:
                continue
            if not _HEX64.match(pk):
                raise ManifestError(f"invalid NIP-51 target pubkey: {pk!r}")
            entries.append((alias, pk, repo))
        return (
            len(entries)
            if self.store.replace_nip51_list(
                event.pubkey, get_d_tag(event), event.id, event.created_at, entries
            )
            else 0
        )

    async def sync_repo(self, pubkey: str, repo: str) -> tuple[int, list[str]]:
        if self.relay_pool is None:
            return 0, []
        events = await self.relay_pool.query(
            [
                {"kinds": [KIND_REFS], "authors": [pubkey], "#d": [repo]},
                {"kinds": [KIND_MANIFEST], "authors": [pubkey], "#t": [f"repo:{repo}"]},
            ]
        )
        count, errors = 0, []
        for ev in events:
            if ev.pubkey != pubkey:
                continue
            try:
                if ev.kind == KIND_REFS:
                    self.ingest_refs(ev)
                else:
                    self.ingest_manifest(ev, raise_if_deferred=True)
                count += 1
            except (ManifestError, PinConflictError, safety.SafetyError) as exc:
                errors.append(str(exc))
        if events:
            self.store.touch_refs_sync(pubkey, repo, self._clock())
        return count, errors

    async def resolve_revision(
        self, pubkey: str, repo: str, ref_or_rev: str = "main", *, allow_ext_btv1: bool = False
    ) -> tuple[Event, dict[str, Any]]:
        def _guard(pair: tuple[Event, dict[str, Any]]) -> tuple[Event, dict[str, Any]]:
            if not allow_ext_btv1 and is_ext_btv1_manifest(pair[1]):
                raise UnsupportedReleaseKindError(
                    f"release {repo}@{pair[1]['revision']} is an external BitTorrent v1 swarm "
                    "(ext-btv1-1) without BEP 52 Merkle verification; download it via its magnet "
                    "link or `shardbee seedbox` instead of pull, HF proxy, or bounties"
                )
            return pair

        is_hex40 = bool(_HEX40.match(ref_or_rev))
        if found := self.store.get_manifest(pubkey, repo, ref_or_rev):
            if is_hex40 and found[1].get("revision") != ref_or_rev:
                raise ManifestError(
                    f"manifest revision mismatch: expected {ref_or_rev}, got {found[1].get('revision')!r}"
                )
            return _guard(found)
        if is_hex40:
            target = ref_or_rev
        else:
            if self.relay_pool is not None:
                synced_at = self.store.get_refs_synced_at(pubkey, repo)
                if (
                    synced_at is None
                    or (self._clock() - synced_at) >= self.ref_ttl
                    or self.store.resolve_ref_target(pubkey, repo, ref_or_rev) is None
                ):
                    await self.sync_repo(pubkey, repo)
            target = self.store.resolve_ref_target(pubkey, repo, ref_or_rev) or ref_or_rev
        found = self.store.get_manifest(pubkey, repo, target)
        if found is None and self.relay_pool is not None:
            for ev in await self.relay_pool.query(
                [{"kinds": [KIND_MANIFEST], "authors": [pubkey], "#d": [f"{repo}@{target}"]}]
            ):
                if ev.pubkey == pubkey:
                    try:
                        self.ingest_manifest(ev)
                    except (ManifestError, PinConflictError, safety.SafetyError):
                        pass
            found = self.store.get_manifest(pubkey, repo, target)
        if found is None:
            raise ManifestError(f"manifest not found for {pubkey[:8]}/{repo}@{ref_or_rev}")
        if found[1].get("revision") != target:
            raise ManifestError(
                f"manifest revision mismatch: expected {target}, got {found[1].get('revision')!r}"
            )
        return _guard(found)

    def _trust_sets(
        self,
    ) -> tuple[set[tuple[str, str]], set[tuple[str, str]], set[str], set[str]]:
        return (
            self.store.alias_targets(),
            self.store.nip51_targets(),
            self.store.all_nip05_pubkeys(),
            self.store.trusted_bridge_pubkeys(),
        )

    @staticmethod
    def _classify_trust(
        pubkey: str,
        repo: str,
        hf_repo: str | None,
        aliases: set[tuple[str, str]],
        nip51: set[tuple[str, str]],
        tofu: set[str],
        bridges: set[str],
    ) -> str:
        if (pubkey, repo) in aliases:
            return "local_alias"
        if (pubkey, repo) in nip51:
            return "nip51"
        if pubkey in tofu:
            return "tofu"
        if pubkey in bridges and hf_repo:
            return "trusted_bridge"
        return "untrusted"

    def search(self, query: str) -> list[SearchResult]:
        aliases, nip51, tofu, bridges = self._trust_sets()
        results = [
            SearchResult(
                r["pubkey"],
                r["repo"],
                r["revision"],
                r["btih"],
                r["btmh"],
                r["license"],
                r["hf_repo"],
                self._classify_trust(
                    r["pubkey"], r["repo"], r["hf_repo"], aliases, nip51, tofu, bridges
                ),
                r["created_at"],
            )
            for r in self.store.search_manifests(query)
        ]
        results.sort(key=lambda x: (_TRUST_RANK[x.trust], -x.created_at))
        return results

    def search_detailed(self, query: str = "", *, limit: int = 100) -> list[dict[str, Any]]:
        """Local-only search ranked by trust then -created_at BEFORE applying limit."""
        aliases, nip51, tofu, bridges = self._trust_sets()
        ranked: list[tuple[tuple[int, int], dict[str, Any]]] = []
        for r in self.store.search_manifests_detailed(query):
            trust = self._classify_trust(
                r["pubkey"], r["repo"], r["hf_repo"], aliases, nip51, tofu, bridges
            )
            role, file_count, total_bytes = "own", 0, 0
            try:
                body = json.loads(r["manifest_json"])
                files = body.get("files") or []
                file_count = len(files)
                total_bytes = sum(int(mf["size"]) for mf in files)
                role = str(primary_torrent_entry(body).get("role", "own"))
            except (ValueError, KeyError, TypeError, ManifestError):
                pass
            item = {
                "pubkey": r["pubkey"],
                "repo": r["repo"],
                "revision": r["revision"],
                "btih": r["btih"],
                "btmh": r["btmh"],
                "hf_repo": r["hf_repo"],
                "license": r["license"],
                "trust": trust,
                "verified": bool(r["verified"]),
                "role": role,
                "file_count": file_count,
                "total_bytes": total_bytes,
                "created_at": int(r["created_at"]),
            }
            ranked.append(((_TRUST_RANK[trust], -item["created_at"]), item))
        ranked.sort(key=lambda pair: pair[0])
        eff_limit = max(1, min(int(limit), 200))
        return [item for _, item in ranked[:eff_limit]]
