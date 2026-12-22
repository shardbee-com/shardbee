"""Pure-Python (libtorrent-free) external BT v1 magnet importer (`shardbee import magnet`, M9 D6)."""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from shardbee import safety
from shardbee.catalog.downloads import build_magnet_uri, is_public_https_webseed
from shardbee.constants import (
    PRIMARY_TRACKER_ANNOUNCE,
    PROFILE_EXT_BTV1,
    ROLE_EXT,
    ShardBeePaths,
    get_paths,
)
from shardbee.index import Index
from shardbee.licenses import normalize_license
from shardbee.manifest import (
    build_ext_v1_manifest,
    build_refs_event,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.store import Store, open_store
from shardbee.torrent.magnet import (
    MAX_TRACKER_URL_LEN,
    ParsedMagnet,
    parse_magnet_uri,
)
from shardbee.torrent.v1 import DEFAULT_V1_TORRENT_MAX_BYTES, parse_v1_torrent

_ALLOWED_TRACKER_SCHEMES = frozenset({"udp", "http", "https", "wss"})
_MAX_IMPORT_TRACKERS = 16


@dataclass(frozen=True)
class ImportMagnetResult:
    repo: str
    revision: str
    btih: str
    license: str
    role: str
    profile: str
    pubkey: str
    npub: str
    files: tuple[dict[str, Any], ...]
    total_bytes: int | None
    trackers: tuple[str, ...]
    magnet_uri: str
    manifest_event: Event
    refs_event: Event
    relay_results: dict[str, dict[str, tuple[bool, str]]]
    warnings: tuple[str, ...]
    dry_run: bool
    registry_entry: dict[str, Any]


def _sanitize_tracker(raw: str) -> str | None:
    s = raw.strip()
    if (
        not (1 <= len(s) <= MAX_TRACKER_URL_LEN)
        or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)
        or "#" in s
        or safety.is_openface_url(s)
        or "openface.co" in s.lower()
    ):
        return None
    try:
        p = urlsplit(s)
        _ = p.port
    except ValueError:
        return None
    if (
        p.scheme.lower() not in _ALLOWED_TRACKER_SCHEMES
        or not p.hostname
        or p.username is not None
        or p.password is not None
        or p.fragment
    ):
        return None
    return s


def _merge_trackers(*sources: Iterable[str]) -> tuple[tuple[str, ...], bool]:
    """Merge trackers with PRIMARY_TRACKER_ANNOUNCE first; returns (trackers, had_stripped)."""
    out: list[str] = [PRIMARY_TRACKER_ANNOUNCE]
    seen: set[str] = {PRIMARY_TRACKER_ANNOUNCE}
    had_stripped = False
    for src in sources:
        for raw in src:
            if not isinstance(raw, str) or not raw.strip():
                continue
            clean = _sanitize_tracker(raw)
            if clean is None:
                had_stripped = True
                continue
            if clean not in seen and len(out) < _MAX_IMPORT_TRACKERS:
                seen.add(clean)
                out.append(clean)
    return tuple(out), had_stripped


def _clean_text_field(raw: str | None, *, field: str, max_len: int) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise TypeError(f"{field} must be a string")
    cleaned = "".join(c for c in raw if ord(c) >= 0x20 and ord(c) != 0x7F).strip()
    if not cleaned:
        return None
    if "openface.co" in cleaned.lower():
        raise ValueError(f"{field} references disallowed host")
    if len(cleaned) > max_len:
        raise ValueError(f"{field} exceeds maximum length ({max_len})")
    return cleaned


def _load_local_keypair(paths: ShardBeePaths, *, dry_run: bool) -> KeyPair:
    if paths.key_file.is_file():
        return KeyPair.from_nsec(paths.key_file.read_text(encoding="utf-8").strip())
    if dry_run:
        return KeyPair.generate()
    raise FileNotFoundError(f"no identity key at {paths.key_file}; run 'shardbee keygen' first")


def _read_bounded_torrent_file(torrent_path: Path) -> bytes:
    if not torrent_path.is_file():
        raise FileNotFoundError(f"torrent file not found: {torrent_path}")
    size = torrent_path.stat().st_size
    if size <= 0 or size > DEFAULT_V1_TORRENT_MAX_BYTES:
        raise ValueError(
            f"torrent file size {size} out of bounds (1..{DEFAULT_V1_TORRENT_MAX_BYTES} bytes)"
        )
    return torrent_path.read_bytes()


def build_registry_entry(
    *,
    btih: str,
    repo: str,
    license_spdx: str,
    trackers: Iterable[str],
    creator: str | None = None,
    source_url: str | None = None,
    summary: str | None = None,
    files: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Build a clean declarative entry suitable for official_registry.json."""
    eff_creator = creator or (repo.split("/", 1)[0] if "/" in repo else repo)
    entry: dict[str, Any] = {
        "btih": btih,
        "creator": eff_creator,
        "repo": repo,
        "license": license_spdx,
        "trackers": list(trackers),
    }
    if source_url:
        entry["source_url"] = source_url
    if summary:
        entry["summary"] = summary
    file_list = [dict(f) for f in files]
    if file_list:
        entry["files"] = file_list
    return entry


async def import_magnet(
    uri: str,
    *,
    repo: str,
    license_spdx: str | None = None,
    paths: ShardBeePaths | None = None,
    keypair: KeyPair | None = None,
    torrent_file: Path | str | None = None,
    summary: str | None = None,
    source_url: str | None = None,
    creator: str | None = None,
    source: str | None = None,
    ref: str = "main",
    trackers: Iterable[str] = (),
    relays: Iterable[str] = (),
    store: Store | None = None,
    allow_loopback: bool = False,
    dry_run: bool = False,
    created_at: int | None = None,
) -> ImportMagnetResult:
    """Parse a pure BT v1 magnet, optionally verify a .torrent, sign & publish ext-btv1-1 events.

    Never opens a libtorrent session and never emits Kind 2003 NIP-35 events.
    """
    if (
        not isinstance(repo, str)
        or not repo.strip()
        or len(repo) > 200
        or "openface.co" in repo.lower()
    ):
        raise ValueError(f"invalid repo name: {repo!r}")
    safety.validate_rel_path(repo)
    if license_spdx is not None and not isinstance(license_spdx, str):
        raise TypeError("license must be a string")
    canon_license = normalize_license(license_spdx, reject_openface=True)
    clean_summary = _clean_text_field(summary, field="summary", max_len=500)
    clean_creator = _clean_text_field(creator, field="creator", max_len=64)
    clean_source = _clean_text_field(source, field="source", max_len=64)
    clean_source_url: str | None = None
    if source_url is not None and source_url.strip():
        su = source_url.strip()
        if safety.is_openface_url(su) or "openface.co" in su.lower():
            raise ValueError("source_url references disallowed host")
        if not is_public_https_webseed(su):
            raise ValueError("source_url must be a public https:// URL")
        clean_source_url = su

    parsed: ParsedMagnet = parse_magnet_uri(uri, allow_v2=False, reject_mixed=True)
    if parsed.btih is None:
        raise ValueError("magnet URI missing valid urn:btih infohash")
    btih = parsed.btih

    warnings: list[str] = []
    if "openface.co" in uri.lower():
        warnings.append("stripped disallowed tracker or parameter from magnet URI")

    files: list[dict[str, Any]] = []
    torrent_trackers: tuple[str, ...] = ()
    if torrent_file is not None:
        raw_t = _read_bounded_torrent_file(Path(torrent_file))
        v1_meta = parse_v1_torrent(
            raw_t,
            expected_btih=btih,
            require_all_safe=True,
            max_bytes=DEFAULT_V1_TORRENT_MAX_BYTES,
        )
        files = v1_meta.manifest_files()
        torrent_trackers = v1_meta.trackers
        if any(f["path"] == ".gitattributes" for f in files):
            warnings.append("this torrent includes .gitattributes; it will be listed as a document")
        if any(str(f["path"]).lower().endswith(".npz") for f in files):
            warnings.append(
                "This torrent lists an NPZ file. Its contents cannot be checked from torrent metadata. "
                "ShardBee seedboxes check the file when the download completes."
            )

    merged_trackers, had_stripped = _merge_trackers(trackers, torrent_trackers, parsed.trackers)
    if had_stripped:
        warnings.append("stripped one or more invalid or disallowed tracker URLs")

    ext: dict[str, Any] = {}
    if clean_summary:
        ext["summary"] = clean_summary
    if clean_source_url:
        ext["source_url"] = clean_source_url
    if clean_source:
        ext["source"] = clean_source

    p = paths or get_paths()
    kp = keypair or _load_local_keypair(p, dry_run=dry_run)
    ts = int(time.time()) if created_at is None else int(created_at)

    manifest_ev, _body = build_ext_v1_manifest(
        kp,
        repo=repo,
        btih=btih,
        license_spdx=canon_license,
        files=files,
        trackers=list(merged_trackers),
        ext=ext or None,
        created_at=ts,
    )
    verify_manifest_event(manifest_ev)

    refs_map: dict[str, str] = {}
    tags_map: dict[str, str] = {}
    if not dry_run:
        if store is None:
            p.ensure_dirs()
        with open_store(p.db_path, store=store) as eff_store:
            rt = eff_store.get_refs_and_tags(kp.pubkey_hex, repo)
            if rt is not None:
                refs_map, tags_map = dict(rt[0]), dict(rt[1])
    refs_map[ref] = btih
    refs_ev = build_refs_event(kp, repo, refs_map, tags_map=tags_map or None, created_at=ts)
    verify_refs_event(refs_ev)

    relay_results: dict[str, dict[str, tuple[bool, str]]] = {}
    if not dry_run:
        with open_store(p.db_path, store=store) as eff_store:
            idx = Index(eff_store)
            idx.ingest_manifest(manifest_ev)
            idx.ingest_refs(refs_ev)
        if relay_list := list(relays):
            async with RelayPool(relay_list, allow_loopback=allow_loopback) as pool:
                relay_results["manifest"] = await pool.publish(manifest_ev)
                relay_results["refs"] = await pool.publish(refs_ev)

    total_bytes: int | None = sum(int(f["size"]) for f in files) if files else None
    reg_entry = build_registry_entry(
        btih=btih,
        repo=repo,
        license_spdx=canon_license,
        trackers=merged_trackers,
        creator=clean_creator,
        source_url=clean_source_url,
        summary=clean_summary,
        files=files,
    )
    return ImportMagnetResult(
        repo=repo,
        revision=btih,
        btih=btih,
        license=canon_license,
        role=ROLE_EXT,
        profile=PROFILE_EXT_BTV1,
        pubkey=kp.pubkey_hex,
        npub=kp.npub,
        files=tuple(files),
        total_bytes=total_bytes,
        trackers=merged_trackers,
        magnet_uri=build_magnet_uri(btih, None, repo, merged_trackers),
        manifest_event=manifest_ev,
        refs_event=refs_ev,
        relay_results=relay_results,
        warnings=tuple(warnings),
        dry_run=dry_run,
        registry_entry=reg_entry,
    )
