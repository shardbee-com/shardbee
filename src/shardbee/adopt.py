"""Adopt existing HF cache snapshots (full or opt-in --partial) after cryptographic recheck, read-only (D1-D4)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import secrets
import shutil
import stat
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.constants import ShardBeePaths, get_paths
from shardbee.daemon import (
    ControlClient,
    Daemon,
    DaemonAlreadyRunningError,
    acquire_daemon_locks,
    release_locks,
)
from shardbee.manifest import (
    ManifestError,
    PinConflictError,
    primary_torrent_entry,
    verify_manifest_event,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import encode_npub
from shardbee.pull import _atomic_symlink, default_hf_cache_dir
from shardbee.seeding import SeedingManager, SwapBusyError
from shardbee.store import (
    AdoptedPartialSelection,
    MalformedPartialSelectionError,
    Store,
    derive_selection_totals,
    open_store,
    parse_adopted_partial,
)
from shardbee.torrent.profile import TorrentMeta, file_has_v1_pad, parse_torrent, recheck_file

_MAX_SYMLINK_HOPS = 40
_CHECKING_STATES = frozenset({"checking_files", "checking_resume_data", "queued_for_checking"})


class SnapshotIntegrityError(ValueError):
    """Raised when a present snapshot file fails content/integrity verification."""

    def __init__(self, message: str, *, failed_path: str, failed_blob: Path | None = None) -> None:
        super().__init__(message)
        self.failed_path = failed_path
        self.failed_blob = failed_blob


class EmptySnapshotError(ValueError):
    """Raised when a partial snapshot scan finds zero verified bytes."""


@dataclass(frozen=True)
class VerifiedCandidate:
    ev: Event
    body: dict[str, Any]
    raw_t: bytes
    t_sha: str
    meta: TorrentMeta
    tor_map: dict[str, Path]
    verified_paths: tuple[str, ...]
    repo_cache_dir: Path
    snap_dir: Path


@dataclass(frozen=True)
class AdoptedSnapshot:
    repo_id: str
    pubkey: str
    repo: str
    commit: str
    btmh: str
    view_dir: Path
    partial: bool = False
    verified_files: int = 0
    total_files: int = 0
    verified_bytes: int = 0
    total_bytes: int = 0
    registered: bool = True
    serving: bool = False

    def to_dict(self, *, full: bool = False) -> dict[str, Any]:
        out = {**asdict(self), "view_dir": str(self.view_dir)}
        if not full:
            for k in ("pubkey", "repo", "view_dir"):
                out.pop(k, None)
        return out

    @classmethod
    def from_dict(cls, x: dict[str, Any]) -> AdoptedSnapshot:
        kw = {k: x[k] for k in cls.__dataclass_fields__ if k in x}
        kw["view_dir"] = Path(str(kw["view_dir"]))
        return cls(**kw)


def require_view_under(adopted_dir: Path, view_dir: Path) -> Path:
    """Verify view_dir resolves strictly beneath adopted_dir and return its resolved Path."""
    adopted_r = adopted_dir.resolve()
    try:
        view_r = view_dir.resolve(strict=True)
    except OSError as exc:
        raise safety.SafetyError(f"RO view missing or unreadable: {view_dir}") from exc
    if view_r == adopted_r or not view_r.is_relative_to(adopted_r):
        raise safety.SafetyError(f"RO view escapes adopted_dir: {view_dir}")
    return view_r


def resolve_view_link(
    view_dir: Path,
    torrent_name: str,
    tor_rel: str,
    rel: str,
    *,
    repo_root: Path,
    allow_missing: bool = False,
) -> Path | None:
    """Validate an RO view symlink and resolve its target strictly within repo_root."""
    link_p = view_dir / torrent_name / tor_rel
    if not link_p.is_symlink():
        if allow_missing and not link_p.exists():
            return None
        raise ValueError(f"expected symlink in RO view for {rel!r}")
    target = os.readlink(link_p)
    if not target or "\x00" in target:
        raise ValueError(f"invalid view symlink for {rel!r}")
    tp = Path(target)
    if not os.path.isabs(target) or not tp.is_relative_to(repo_root):
        raise ValueError(f"RO view symlink escapes repo cache for {rel!r}")
    return resolve_contained_path(
        repo_root,
        repo_root,
        list(tp.relative_to(repo_root).parts),
        rel,
        allow_missing=allow_missing,
    )


@dataclass(frozen=True)
class AdoptReport:
    adopted: tuple[AdoptedSnapshot, ...]
    rejected: dict[str, str]


def _check_missing_tail_contained(
    repo_root: Path, parent: Path, remaining: list[str], rel_path: str
) -> None:
    depth = len(parent.relative_to(repo_root).parts) + 1
    for seg in remaining:
        if seg in ("", "."):
            continue
        if seg == "..":
            depth -= 1
            if depth < 0:
                raise safety.SafetyError(f"snapshot symlink escapes HF repo cache: {rel_path}")
        else:
            depth += 1


def resolve_contained_path(
    repo_cache_dir: Path,
    base_dir: Path,
    parts: list[str],
    rel_path: str,
    *,
    allow_missing: bool = False,
    expect_dir: bool = False,
) -> Path | None:
    """Resolve parts under base_dir checking every parent and symlink hop stays inside repo_cache_dir."""
    repo_root = repo_cache_dir.resolve(strict=True)
    cur = base_dir.resolve(strict=True)
    if not cur.is_relative_to(repo_root):
        raise safety.SafetyError(f"snapshot path escapes HF repo cache: {rel_path}")
    raw_repo = Path(os.path.abspath(repo_cache_dir))
    queue, hops = list(parts), 0
    while queue:
        seg = queue.pop(0)
        if seg in ("", "."):
            continue
        if seg == "..":
            if cur == repo_root:
                raise safety.SafetyError(f"snapshot symlink escapes HF repo cache: {rel_path}")
            cur = cur.parent
            continue
        nxt = cur / seg
        try:
            st = os.lstat(nxt)
        except FileNotFoundError as exc:
            _check_missing_tail_contained(repo_root, cur, queue, rel_path)
            if allow_missing:
                return None
            raise FileNotFoundError(f"missing snapshot file: {rel_path}") from exc
        except NotADirectoryError as exc:
            raise safety.SafetyError(f"non-directory parent in snapshot: {rel_path}") from exc
        except OSError as exc:
            raise safety.SafetyError(f"unreadable snapshot path {rel_path}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > _MAX_SYMLINK_HOPS:
                raise safety.SafetyError(f"symlink loop in snapshot: {rel_path}")
            target = os.readlink(nxt)
            if not target or "\x00" in target:
                raise safety.SafetyError(f"invalid symlink target in snapshot: {rel_path}")
            if os.path.isabs(target):
                tp = Path(target)
                if tp.is_relative_to(repo_root):
                    cur = repo_root
                    queue = list(tp.relative_to(repo_root).parts) + queue
                elif tp.is_relative_to(raw_repo):
                    cur = repo_root
                    queue = list(tp.relative_to(raw_repo).parts) + queue
                else:
                    raise safety.SafetyError(f"snapshot symlink escapes HF repo cache: {rel_path}")
            else:
                queue = list(Path(target).parts) + queue
            continue

        if queue and not stat.S_ISDIR(st.st_mode):
            raise safety.SafetyError(f"non-directory parent in snapshot: {rel_path}")
        cur = nxt

    st_final = os.lstat(cur)
    if expect_dir and not stat.S_ISDIR(st_final.st_mode):
        raise safety.SafetyError(f"snapshot directory is not a directory: {rel_path}")
    if not expect_dir and not stat.S_ISREG(st_final.st_mode):
        raise safety.SafetyError(f"snapshot target is not a regular file: {rel_path}")
    resolved = cur.resolve(strict=True)
    if not resolved.is_relative_to(repo_root):
        raise safety.SafetyError(f"snapshot symlink escapes HF repo cache: {rel_path}")
    st_resolved = os.lstat(resolved)
    if expect_dir and not stat.S_ISDIR(st_resolved.st_mode):
        raise safety.SafetyError(f"resolved snapshot directory is not a directory: {rel_path}")
    if not expect_dir and not stat.S_ISREG(st_resolved.st_mode):
        raise safety.SafetyError(f"resolved snapshot target is not a regular file: {rel_path}")
    return resolved


def _check_independent_piece_boundaries(meta: TorrentMeta, verified_tor_paths: set[str]) -> None:
    """Ensure every verified non-empty file is piece-aligned and shares zero pieces with any other file."""
    plen = meta.piece_length
    ranges: list[tuple[int, int, str]] = []
    for tf in meta.regular_files:
        if tf.length <= 0:
            continue
        p0 = tf.piece_offset // plen
        p1 = (tf.piece_offset + tf.length - 1) // plen
        if tf.path in verified_tor_paths and tf.piece_offset % plen != 0:
            raise ValueError(f"file does not start on piece boundary: {tf.path!r}")
        ranges.append((p0, p1, tf.path))
    ranges.sort()
    for i in range(len(ranges) - 1):
        p0, p1, name_a = ranges[i]
        q0, _, name_b = ranges[i + 1]
        if p1 >= q0 and (name_a in verified_tor_paths or name_b in verified_tor_paths):
            raise ValueError(f"files share piece boundary: {name_a!r} and {name_b!r}")


def _verify_snapshot_sync(
    repo_cache_dir: Path,
    snap_dir: Path,
    ev: Event,
    body: dict[str, Any],
    torrent_bytes: bytes,
    *,
    pin_info: tuple[str, bool],
    partial: bool,
    enforce_profile_plen: bool,
) -> tuple[TorrentMeta, dict[str, Path], tuple[str, ...]]:
    """Verify signed manifest + exact torrent and classify/recheck snapshot files off the event loop."""
    verify_manifest_event(
        ev,
        torrent_bytes=torrent_bytes,
        pinned_btmh=pin_info[0],
        pinned_is_bridged=pin_info[1],
        enforce_profile_plen=enforce_profile_plen,
        check_torrent_sha=True,
    )
    rel_snap = list(snap_dir.relative_to(repo_cache_dir).parts)
    snap_resolved = resolve_contained_path(
        repo_cache_dir, repo_cache_dir, rel_snap, snap_dir.name, expect_dir=True
    )
    assert snap_resolved is not None

    meta, entry = parse_torrent(torrent_bytes), primary_torrent_entry(body)
    fmap = entry.get("file_map") if isinstance(entry.get("file_map"), dict) else {}
    plen = meta.piece_length
    tor_map: dict[str, Path] = {}
    verified_manifest_paths: list[str] = []

    for mf in body["files"]:
        rel, exp_sz, exp_sha = mf["path"], int(mf["size"]), mf["sha256"]
        tor_rel = fmap.get(rel, rel)
        tf = meta.file_by_path(tor_rel)
        if tf is None or tf.length != exp_sz:
            raise ValueError(f"torrent entry mismatch for {rel!r}")
        blob_file = resolve_contained_path(
            repo_cache_dir,
            snap_resolved,
            safety.validate_rel_path(rel),
            rel,
            allow_missing=partial,
        )
        if blob_file is None:
            continue

        def _bad(msg: str) -> SnapshotIntegrityError:
            return SnapshotIntegrityError(msg, failed_path=rel, failed_blob=blob_file)

        try:
            fd = os.open(
                blob_file,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            )
            try:
                st_open = os.fstat(fd)
                if not stat.S_ISREG(st_open.st_mode):
                    raise safety.SafetyError(f"snapshot target is not a regular file: {rel}")
                safety.validate_open_fd(rel, fd)
                size, sha, root, layer, v1_bytes = recheck_file(
                    blob_file,
                    plen,
                    compute_v1=True,
                    padded_v1=file_has_v1_pad(meta, tf),
                    fd=fd,
                )
                st_after = os.fstat(fd)
                st_path = os.lstat(blob_file)
                if (
                    not stat.S_ISREG(st_path.st_mode)
                    or (st_after.st_dev, st_after.st_ino, st_after.st_size)
                    != (st_open.st_dev, st_open.st_ino, st_open.st_size)
                    or (st_path.st_dev, st_path.st_ino) != (st_open.st_dev, st_open.st_ino)
                ):
                    raise safety.SafetyError(f"snapshot blob changed during verification: {rel}")
            finally:
                os.close(fd)
        except (safety.SafetyError, OSError) as exc:
            raise _bad(str(exc)) from exc
        if size != exp_sz or sha != exp_sha:
            raise _bad(f"recheck size/sha256 mismatch for {rel!r}")
        if size > 0:
            if (
                root != tf.pieces_root
                or (mf.get("pieces_root") and root.hex() != mf["pieces_root"])
                or (size > plen and meta.piece_layers.get(tf.pieces_root) != layer)
            ):
                raise _bad(f"recheck v2 pieces_root/layer mismatch for {rel!r}")
            p0 = tf.piece_offset // plen
            if meta.v1_pieces[p0 * 20 : p0 * 20 + len(v1_bytes)] != v1_bytes:
                raise _bad(f"recheck v1 piece hash mismatch for {rel!r}")
        tor_map[tor_rel] = blob_file
        verified_manifest_paths.append(rel)

    if not verified_manifest_paths:
        raise EmptySnapshotError("partial snapshot has zero verified bytes")
    sorted_paths = tuple(sorted(verified_manifest_paths))
    totals = derive_selection_totals(body, set(sorted_paths))
    if totals["partial"] and totals["verified_bytes"] <= 0:
        raise EmptySnapshotError("partial snapshot has zero verified bytes")
    _check_independent_piece_boundaries(meta, set(tor_map))
    return meta, tor_map, sorted_paths


def build_private_view(
    adopted_dir: Path, btmh: str, torrent_name: str, tor_map: dict[str, Path]
) -> Path:
    """Create a fresh 0o700 sibling view under adopted_dir linking only verified resolved blobs."""
    adopted_dir.mkdir(parents=True, exist_ok=True)
    view_root = adopted_dir / f"{btmh}-{secrets.token_hex(6)}"
    os.mkdir(view_root, 0o700)
    try:
        for tor_rel, blob_path in tor_map.items():
            _atomic_symlink(str(blob_path), view_root / torrent_name / tor_rel)
    except BaseException:
        shutil.rmtree(view_root, ignore_errors=True)
        raise
    return view_root


def _load_exact_local_torrent(store: Store, body: dict[str, Any]) -> tuple[bytes, str] | None:
    tf_meta = body.get("torrent_file") or {}
    exp_sha = tf_meta.get("sha256")
    if not isinstance(exp_sha, str) or len(exp_sha) != 64:
        return None
    raw_t = store.get_torrent_blob(exp_sha)
    if raw_t is None and isinstance(inl := tf_meta.get("inline_b64"), str):
        raw_t = base64.b64decode(inl, validate=True)
    if raw_t is None or hashlib.sha256(raw_t).hexdigest() != exp_sha:
        return None
    return raw_t, exp_sha


@contextlib.contextmanager
def _acquire_owner_lock(paths: ShardBeePaths) -> Iterator[None]:
    """Acquire exclusive offline ownership coordinated with daemon startup/shutdown."""
    owner_fp, lock_fp = acquire_daemon_locks(paths, create_lock_file=False)
    try:
        yield
    finally:
        release_locks(lock_fp, owner_fp)


def _ro_view_healthy(
    adopted_dir: Path,
    save_path: Path,
    meta: TorrentMeta,
    body: dict[str, Any],
    expected_paths: set[str],
    live_status: Any | None,
) -> bool:
    try:
        require_view_under(adopted_dir, save_path)
        if not Daemon.files_complete(save_path, meta, body, selected=expected_paths):
            return False
    except (safety.SafetyError, OSError):
        return False
    if live_status is not None and getattr(live_status, "state", "") in _CHECKING_STATES:
        raise SwapBusyError("incumbent read-only view is still checking; retry adopt-cache later")
    exp_bytes = int(derive_selection_totals(body, expected_paths)["verified_bytes"])
    return live_status is None or (live_status.is_finished and live_status.total_done >= exp_bytes)


def _view_targets_match(save_path: Path, torrent_name: str, tor_map: dict[str, Path]) -> bool:
    for tor_rel, blob_path in tor_map.items():
        try:
            if (save_path / torrent_name / tor_rel).resolve(strict=True) != blob_path:
                return False
        except OSError:
            return False
    return True


def evaluate_adopt_incumbent(
    store: Store,
    adopted_dir: Path,
    cand: VerifiedCandidate,
    *,
    is_partial: bool,
    existing: dict[str, Any] | None,
    live_status: Any | None,
    is_leased: bool,
    now: int,
    require_live: bool = False,
) -> str:
    """Enforce D4 admission policy: protect managed/leased/paid/active/fuller incumbents; allow idempotent/upgrade/repair."""
    btmh = primary_torrent_entry(cand.body)["btmh"]
    if is_leased:
        raise ValueError("cannot adopt while release holds an active lease")
    if (existing is not None or is_partial) and store.has_active_bounty(btmh, now):
        raise ValueError("cannot displace an active paid bounty source")
    if existing is None:
        if live_status is not None:
            raise ValueError("cannot displace an active unmanaged handle")
        return "replace"
    if not existing["read_only"]:
        if not is_partial and Daemon.files_complete(
            Path(existing["save_path"]), cand.meta, cand.body
        ):
            return "skip"
        if is_partial:
            raise ValueError("cannot displace managed entry with partial adoption")
        if live_status is not None and not live_status.is_paused and not live_status.is_finished:
            raise ValueError("cannot displace an active managed download")
        return "replace"

    raw_p = store.get_adopted_partial_raw(btmh)
    inc_paths: set[str]
    try:
        inc_paths = (
            {mf["path"] for mf in cand.body["files"]}
            if raw_p is None
            else set(
                parse_adopted_partial(
                    raw_p,
                    manifest_ev=cand.ev,
                    body=cand.body,
                    torrent_sha=str(existing.get("torrent_sha") or ""),
                ).selected_paths
            )
        )
        inc_healthy = _ro_view_healthy(
            adopted_dir, Path(existing["save_path"]), cand.meta, cand.body, inc_paths, live_status
        )
    except MalformedPartialSelectionError:
        inc_paths, inc_healthy = set(), False

    verified_set = set(cand.verified_paths)
    if not inc_healthy or (require_live and live_status is None) or store.has_failed_files(btmh):
        return "replace"
    if verified_set == inc_paths:
        return (
            "idempotent"
            if _view_targets_match(Path(existing["save_path"]), cand.meta.name, cand.tor_map)
            else "replace"
        )
    if verified_set > inc_paths:
        return "replace"
    raise ValueError("refusing to downgrade or drop files from healthy adopted selection")


async def _adopt_via_control_rpc(
    paths: ShardBeePaths, cache_root: Path, *, pin: bool, partial: bool
) -> AdoptReport:
    norm_cache = os.path.abspath(os.path.expanduser(str(cache_root)))
    _, data = await asyncio.to_thread(
        ControlClient.from_paths(paths).call,
        "POST",
        "/v1/adopt",
        {"hf_cache_dir": norm_cache, "pin": pin, "partial": partial},
        check=True,
        timeout=None,
    )
    items = tuple(AdoptedSnapshot.from_dict(x) for x in (data.get("adopted") or []))
    return AdoptReport(items, dict(data.get("rejected") or {}))


async def adopt_hf_cache(
    hf_cache_dir: Path | str | None = None,
    *,
    paths: ShardBeePaths | None = None,
    daemon: Daemon | None = None,
    store: Store | None = None,
    pin: bool = False,
    partial: bool = False,
    notify_daemon: bool = True,
    enforce_profile_plen: bool | None = None,
) -> AdoptReport:
    """Scan an HF cache, cryptographically recheck verified snapshots read-only, and enroll for seeding."""
    p = paths or (daemon.paths if daemon is not None else get_paths())
    p.ensure_dirs()
    cache_root = (
        Path(os.path.abspath(os.path.expanduser(str(hf_cache_dir))))
        if hf_cache_dir is not None
        else default_hf_cache_dir()
    )
    eff_enforce_plen = (
        daemon.config.enforce_profile_plen
        if (enforce_profile_plen is None and daemon is not None)
        else (True if enforce_profile_plen is None else enforce_profile_plen)
    )

    with contextlib.ExitStack() as lock_stack:
        if daemon is None:
            try:
                lock_stack.enter_context(_acquire_owner_lock(p))
            except DaemonAlreadyRunningError:
                if notify_daemon and p.lock_file.is_file() and p.token_file.is_file():
                    return await _adopt_via_control_rpc(p, cache_root, pin=pin, partial=partial)
                raise
        return await _scan_and_adopt(
            cache_root,
            p=p,
            daemon=daemon,
            store=store,
            pin=pin,
            partial=partial,
            enforce_profile_plen=eff_enforce_plen,
        )


def _is_incumbent_ro_manifest(
    existing: dict[str, Any] | None,
    ev: Event,
    body: dict[str, Any],
    *,
    torrent_sha: str = "",
) -> bool:
    """Return True iff the failing manifest belongs to the active RO incumbent itself (#7)."""
    if existing is None or not existing["read_only"]:
        return False
    if (existing["pubkey"], existing["repo"], existing["revision"]) != (
        ev.pubkey,
        body["repo"],
        body["revision"],
    ):
        return False
    inc_sha = str(existing.get("torrent_sha") or "")
    return not (inc_sha and torrent_sha and inc_sha != torrent_sha)


def _matches_active_ro_source(
    existing: dict[str, Any] | None,
    ev: Event,
    meta: TorrentMeta,
    body: dict[str, Any],
    failed_path: str,
    failed_blob: Path | None,
    *,
    torrent_sha: str = "",
) -> bool:
    if not _is_incumbent_ro_manifest(existing, ev, body, torrent_sha=torrent_sha):
        return False
    assert existing is not None
    if failed_blob is None:
        return False
    fmap = primary_torrent_entry(body).get("file_map") or {}
    link_p = Path(existing["save_path"]) / meta.name / fmap.get(failed_path, failed_path)
    if not link_p.is_symlink():
        return False
    try:
        return Path(os.readlink(link_p)) == failed_blob
    except OSError:
        return False


def _active_ro_empty_for_source(
    eff_store: Store,
    existing: dict[str, Any] | None,
    ev: Event,
    body: dict[str, Any],
    meta: TorrentMeta,
    repo_cache_dir: Path,
    snap_dir: Path,
    *,
    torrent_sha: str = "",
) -> bool:
    if not _is_incumbent_ro_manifest(existing, ev, body, torrent_sha=torrent_sha):
        return False
    assert existing is not None
    fmap = primary_torrent_entry(body).get("file_map") or {}
    by_sz = {mf["path"]: int(mf["size"]) for mf in body.get("files") or []}
    repo_r, snap_r, view_p = (
        repo_cache_dir.resolve(strict=True),
        snap_dir.resolve(strict=True),
        Path(existing["save_path"]),
    )
    raw_p = eff_store.get_adopted_partial_raw(existing["btmh"])
    if raw_p is not None:
        try:
            parsed = parse_adopted_partial(
                raw_p, manifest_ev=ev, body=body, torrent_sha=str(existing.get("torrent_sha") or "")
            )
        except MalformedPartialSelectionError:
            return False
        if (
            Path(parsed.repo_cache_dir).resolve(strict=False) != repo_r
            or Path(parsed.snapshot_dir).resolve(strict=False) != snap_r
        ):
            return False
        check_paths, matched_src = parsed.selected_paths, True
    else:
        check_paths, matched_src = tuple(by_sz), False
    for rel in check_paths:
        lp = view_p / meta.name / fmap.get(rel, rel)
        if by_sz.get(rel, 0) > 0 and lp.is_file():
            return False
        if not matched_src and lp.is_symlink():
            with contextlib.suppress(OSError):
                matched_src = Path(os.readlink(lp)).is_relative_to(repo_r)
    return matched_src


async def _withdraw_ro_adopt(
    eff_store: Store,
    p: ShardBeePaths,
    daemon: Daemon | None,
    btmh: str,
    existing_ro: dict[str, Any],
) -> None:
    if daemon is not None:
        await daemon.withdraw_corrupt_ro(btmh, expected_save_path=existing_ro["save_path"])
    else:
        eff_store.delete_seeding_entry(btmh)
        eff_store.clear_verified_files_for_btmh(btmh)
        eff_store.clear_failed_files_for_btmh(btmh)
        await _retire_offline_entry(eff_store, p, existing_ro)


async def _retire_offline_entry(store: Store, paths: ShardBeePaths, entry: dict[str, Any]) -> None:
    sm = SeedingManager(store, paths)
    (
        sm.safe_remove_view(Path(entry["save_path"]))
        if entry["read_only"]
        else sm._safe_remove_managed_dir(entry)
    )
    await sm.wait_evictions()


async def _scan_and_adopt(
    cache_root: Path,
    *,
    p: ShardBeePaths,
    daemon: Daemon | None,
    store: Store | None,
    pin: bool,
    partial: bool,
    enforce_profile_plen: bool,
) -> AdoptReport:
    adopted: list[AdoptedSnapshot] = []
    rejected: dict[str, str] = {}
    with open_store(p.db_path, daemon=daemon, store=store) as eff_store:
        if not cache_root.is_dir():
            return AdoptReport((), {})

        by_key: dict[tuple[str, str], tuple[Event, str, str, dict[str, Any], str]] = {}
        for ev, body in eff_store.list_manifests_by_hf_or_repo():
            rev, pk, repo = body["revision"], ev.pubkey, body["repo"]
            for k_repo in (
                repo,
                f"{encode_npub(pk)}/{repo}",
                *(
                    [hf["repo"]]
                    if isinstance(hf := body.get("hf_origin"), dict)
                    and isinstance(hf.get("repo"), str)
                    else []
                ),
            ):
                k = (f"models--{k_repo.replace('/', '--')}", rev)
                if k not in by_key or (
                    eff_store.is_manifest_verified(pk, repo, rev)
                    and not eff_store.is_manifest_verified(by_key[k][1], by_key[k][2], rev)
                ):
                    by_key[k] = (ev, pk, repo, body, k_repo)

        for repo_cache_dir in sorted(cache_root.iterdir()):
            if not repo_cache_dir.is_dir() or not repo_cache_dir.name.startswith("models--"):
                continue
            snaps_root = repo_cache_dir / "snapshots"
            if not snaps_root.is_dir():
                continue
            for snap_dir in sorted(snaps_root.iterdir()):
                if (
                    not snap_dir.is_dir()
                    or (match := by_key.get((repo_cache_dir.name, snap_dir.name))) is None
                ):
                    continue
                ev, pk, repo, body, repo_id = match
                commit, btmh = snap_dir.name, primary_torrent_entry(body)["btmh"]
                cand_key = f"{repo_id}@{commit}"

                pin_info = eff_store.get_revision_pin_info(pk, repo, commit)
                if not eff_store.is_manifest_verified(pk, repo, commit) or pin_info is None:
                    rejected[cand_key] = (
                        "manifest is not locally verified (pending index entries alone do not suffice)"
                    )
                    continue
                loaded = _load_exact_local_torrent(eff_store, body)
                if loaded is None:
                    rejected[cand_key] = "missing verified exact .torrent metadata in store"
                    continue
                raw_t, t_sha = loaded
                try:
                    meta, tor_map, verified_paths = await asyncio.to_thread(
                        _verify_snapshot_sync,
                        repo_cache_dir,
                        snap_dir,
                        ev,
                        body,
                        raw_t,
                        pin_info=pin_info,
                        partial=partial,
                        enforce_profile_plen=enforce_profile_plen,
                    )
                except (SnapshotIntegrityError, EmptySnapshotError) as exc:
                    rejected[cand_key] = str(exc)
                    existing_ro = eff_store.get_seeding_entry(btmh)
                    should_withdraw = False
                    if existing_ro is not None and existing_ro["read_only"]:
                        if _is_incumbent_ro_manifest(existing_ro, ev, body, torrent_sha=t_sha):
                            should_withdraw = (
                                _matches_active_ro_source(
                                    existing_ro,
                                    ev,
                                    parse_torrent(raw_t),
                                    body,
                                    exc.failed_path,
                                    exc.failed_blob,
                                    torrent_sha=t_sha,
                                )
                                if isinstance(exc, SnapshotIntegrityError)
                                else (
                                    partial
                                    and _active_ro_empty_for_source(
                                        eff_store,
                                        existing_ro,
                                        ev,
                                        body,
                                        parse_torrent(raw_t),
                                        repo_cache_dir,
                                        snap_dir,
                                        torrent_sha=t_sha,
                                    )
                                )
                            )
                        elif existing_ro["revision"] == commit:
                            # #7: Failing manifest belongs to another publisher; independently recheck incumbent's OWN manifest!
                            inc_pk, inc_repo, inc_rev = (
                                existing_ro["pubkey"],
                                existing_ro["repo"],
                                existing_ro["revision"],
                            )
                            inc_found = eff_store.get_manifest(inc_pk, inc_repo, inc_rev)
                            inc_pin = eff_store.get_revision_pin_info(inc_pk, inc_repo, inc_rev)
                            inc_loaded = (
                                _load_exact_local_torrent(eff_store, inc_found[1])
                                if inc_found is not None
                                else None
                            )
                            if (
                                inc_found is not None
                                and inc_pin is not None
                                and inc_loaded is not None
                                and eff_store.is_manifest_verified(inc_pk, inc_repo, inc_rev)
                            ):
                                inc_ev, inc_body = inc_found
                                inc_raw, inc_sha = inc_loaded
                                try:
                                    await asyncio.to_thread(
                                        _verify_snapshot_sync,
                                        repo_cache_dir,
                                        snap_dir,
                                        inc_ev,
                                        inc_body,
                                        inc_raw,
                                        pin_info=inc_pin,
                                        partial=partial,
                                        enforce_profile_plen=enforce_profile_plen,
                                    )
                                except SnapshotIntegrityError as inc_exc:
                                    should_withdraw = _matches_active_ro_source(
                                        existing_ro,
                                        inc_ev,
                                        parse_torrent(inc_raw),
                                        inc_body,
                                        inc_exc.failed_path,
                                        inc_exc.failed_blob,
                                        torrent_sha=inc_sha,
                                    )
                                except EmptySnapshotError:
                                    should_withdraw = partial and _active_ro_empty_for_source(
                                        eff_store,
                                        existing_ro,
                                        inc_ev,
                                        inc_body,
                                        parse_torrent(inc_raw),
                                        repo_cache_dir,
                                        snap_dir,
                                        torrent_sha=inc_sha,
                                    )
                                except (
                                    ManifestError,
                                    PinConflictError,
                                    safety.SafetyError,
                                    OSError,
                                    ValueError,
                                ):
                                    should_withdraw = False
                    if should_withdraw and existing_ro is not None:
                        await _withdraw_ro_adopt(eff_store, p, daemon, btmh, existing_ro)
                    continue
                except Exception as exc:
                    rejected[cand_key] = str(exc)
                    continue

                cand = VerifiedCandidate(
                    ev, body, raw_t, t_sha, meta, tor_map, verified_paths, repo_cache_dir, snap_dir
                )
                totals = derive_selection_totals(body, set(verified_paths))
                try:
                    status, view_root, serving = (
                        await daemon.admit_adopted(cand, pin=pin)
                        if daemon is not None
                        else await _admit_offline(eff_store, p, cand, pin=pin)
                    )
                except Exception as exc:
                    rejected[cand_key] = str(exc)
                    continue
                if status == "skip":
                    continue
                adopted.append(
                    AdoptedSnapshot(
                        repo_id, pk, repo, commit, btmh, view_root, **totals, serving=serving
                    )
                )
        if daemon is not None and adopted:
            final_adopted: list[AdoptedSnapshot] = []
            for item in adopted:
                se_now = eff_store.get_seeding_entry(item.btmh)
                reg = se_now is not None and os.path.abspath(
                    se_now["save_path"]
                ) == os.path.abspath(item.view_dir)
                st_now = (
                    daemon.engine.status(item.btmh)
                    if (reg and daemon.engine.has_torrent(item.btmh))
                    else None
                )
                srv = bool(
                    st_now is not None
                    and daemon.config.seeding.seed_enabled
                    and not st_now.is_paused
                    and st_now.is_finished
                )
                final_adopted.append(replace(item, registered=reg, serving=srv))
            return AdoptReport(tuple(final_adopted), rejected)
        return AdoptReport(tuple(adopted), rejected)


async def prepare_adopt_admission(
    store: Store,
    paths: ShardBeePaths,
    cand: VerifiedCandidate,
    *,
    live_status: Any | None = None,
    is_leased: bool = False,
    require_live: bool = False,
) -> tuple[str, dict[str, Any] | None, Path, AdoptedPartialSelection | None, dict[str, Any]]:
    """Shared incumbent evaluation, private view construction, and partial-selection assembly for live and offline adoption."""
    btmh = primary_torrent_entry(cand.body)["btmh"]
    totals = derive_selection_totals(cand.body, set(cand.verified_paths))
    is_partial = bool(totals["partial"])
    existing = store.get_seeding_entry(btmh)
    decision = evaluate_adopt_incumbent(
        store,
        paths.adopted_dir,
        cand,
        is_partial=is_partial,
        existing=existing,
        live_status=live_status,
        is_leased=is_leased,
        now=int(time.time()),
        require_live=require_live,
    )
    if decision != "replace":
        view = Path(existing["save_path"]) if (decision == "idempotent" and existing) else Path()
        return decision, existing, view, None, totals
    new_view = await asyncio.to_thread(
        build_private_view, paths.adopted_dir, btmh, cand.meta.name, cand.tor_map
    )
    partial_sel = (
        AdoptedPartialSelection(
            btmh=btmh,
            pubkey=cand.ev.pubkey,
            repo=cand.body["repo"],
            revision=cand.body["revision"],
            manifest_event_id=cand.ev.id,
            torrent_sha=cand.t_sha,
            repo_cache_dir=str(cand.repo_cache_dir.resolve(strict=True)),
            snapshot_dir=str(cand.snap_dir.resolve(strict=True)),
            selected_paths=cand.verified_paths,
        )
        if is_partial
        else None
    )
    return "replace", existing, new_view, partial_sel, totals


async def _admit_offline(
    eff_store: Store, paths: ShardBeePaths, cand: VerifiedCandidate, *, pin: bool
) -> tuple[str, Path, bool]:
    btmh, pk, repo, commit = (
        primary_torrent_entry(cand.body)["btmh"],
        cand.ev.pubkey,
        cand.body["repo"],
        cand.body["revision"],
    )
    decision, existing, view, partial_sel, totals = await prepare_adopt_admission(
        eff_store, paths, cand
    )
    if decision == "skip":
        return "skip", Path(), False
    if decision == "idempotent":
        if pin:
            eff_store.set_seeding_pin(btmh, True)
        eff_store.touch_seeding_entry(btmh)
        return "adopted", view, False
    eff_pin = pin or (partial_sel is None and eff_store.has_active_bounty(btmh))
    eff_store.put_torrent_blob(cand.raw_t, btmh)
    eff_store.upsert_seeding_entry(
        btmh,
        pk,
        repo,
        commit,
        str(view),
        int(totals["verified_bytes"]),
        pinned=eff_pin,
        read_only=True,
        torrent_sha=cand.t_sha,
        partial=partial_sel,
    )
    eff_store.mark_manifest_files_verified(
        pk, repo, commit, cand.body, btmh, selected=set(cand.verified_paths)
    )
    if existing is not None:
        await _retire_offline_entry(eff_store, paths, existing)
    return "adopted", view, False
