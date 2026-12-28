"""Native model publishing: keygen (0600 nsec), whoami, publish <dir>, and shared release persistence (D3/D4/D8)."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import shutil
import stat
import sys
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.constants import (
    BUNDLE_DIRNAME,
    DATASET_REFS_SCHEMA,
    DATASET_REPO_PREFIX,
    DEFAULT_HF_MAX_DATASET_BYTES,
    REFS_SCHEMA,
    ShardBeePaths,
    get_paths,
)
from shardbee.daemon import (
    ControlClient,
    Daemon,
    acquire_daemon_locks,
    release_locks,
    write_secret_file,
)
from shardbee.dataset_policy import is_ours
from shardbee.index import Index
from shardbee.licenses import is_open_dataset_license, normalize_license
from shardbee.manifest import (
    ManifestError,
    build_native_release,
    build_nip35_event,
    build_refs_event,
    export_bundle,
    manifest_asset_type,
    plan_dataset_event_budget,
    primary_torrent_entry,
    select_dataset_files,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair, encode_nsec
from shardbee.nostr.relay import RelayPool
from shardbee.seeding import SwapBusyError
from shardbee.store import Store, open_store

_LOG = logging.getLogger(__name__)
_NO_SEED_WARN = (
    "warning: daemon is running with --no-seed; release is retained locally but will not upload"
)


def keygen(paths: ShardBeePaths | None = None, *, force: bool = False) -> KeyPair:
    """Generate a new Nostr identity and store its nsec in config_dir/identity.nsec with mode 0600."""
    p = paths or get_paths()
    if p.key_file.exists() and not force:
        raise FileExistsError(f"key already exists at {p.key_file}; pass force=True to overwrite")
    kp = KeyPair.generate()
    write_secret_file(p.key_file, encode_nsec(kp.seckey.hex()) + "\n")
    return kp


def load_keypair(paths: ShardBeePaths | None = None) -> KeyPair:
    p = paths or get_paths()
    if not p.key_file.is_file():
        raise FileNotFoundError(f"no identity key at {p.key_file}; run 'shardbee keygen' first")
    return KeyPair.from_nsec(p.key_file.read_text(encoding="utf-8").strip())


def whoami(paths: ShardBeePaths | None = None) -> dict[str, str]:
    p = paths or get_paths()
    kp = load_keypair(p)
    return {"npub": kp.npub, "pubkey": kp.pubkey_hex, "key_file": str(p.key_file)}


@dataclass(frozen=True)
class PublishResult:
    repo: str
    revision: str
    pubkey: str
    npub: str
    btih: str
    btmh: str
    manifest_event: Event
    refs_event: Event
    nip35_event: Event | None
    torrent_bytes: bytes
    seed_root: Path
    bundle_dir: Path
    relay_results: dict[str, dict[str, tuple[bool, str]]]
    skipped_hidden: tuple[str, ...] = ()


def summarize_relay_results(
    relays: Sequence[str],
    relay_results: dict[str, dict[str, tuple[bool, str]]],
) -> dict[str, Any]:
    """Summarize per-event relay ACK counts and publication_status (published/partial/local_only)."""
    relay_list = list(relays)
    events_summary: dict[str, dict[str, Any]] = {}
    total_accepted = 0
    total_rejected = 0
    for label, res_map in relay_results.items():
        acc = sum(1 for ok, _ in res_map.values() if ok is True)
        rej = sum(1 for ok, _ in res_map.values() if ok is not True)
        total_accepted += acc
        total_rejected += rej
        events_summary[label] = {
            "accepted": acc,
            "rejected": rej,
            "relays": {
                url: {"ok": ok is True, "message": str(msg)} for url, (ok, msg) in res_map.items()
            },
        }
    if not relay_list or not relay_results or total_accepted == 0:
        status = "local_only"
    elif total_rejected == 0:
        status = "published"
    else:
        status = "partial"
    return {
        "publication_status": status,
        "relays_configured": len(relay_list),
        "relay_acks": events_summary,
    }


async def persist_and_seed_release(
    *,
    paths: ShardBeePaths,
    pubkey: str,
    repo: str,
    body: dict[str, Any],
    torrent_bytes: bytes,
    manifest_ev: Event | None = None,
    refs_ev: Event | None = None,
    nip35_ev: Event | None = None,
    save_path: Path | None = None,
    pin: bool = True,
    read_only: bool = False,
    relays: Iterable[str] = (),
    daemon: Daemon | None = None,
    store: Store | None = None,
    enforce_profile_plen: bool = True,
    allow_loopback: bool = False,
    notify_daemon: bool = True,
    wait_complete: bool = False,
    bind_local_alias: str | None = None,
) -> dict[str, dict[str, tuple[bool, str]]]:
    """Shared lifecycle: validate events, hand off to daemon or locked offline store, commit metadata, and publish."""
    btmh = primary_torrent_entry(body)["btmh"]
    norm_save = (
        Path(os.path.abspath(os.path.expanduser(str(save_path)))) if save_path is not None else None
    )
    if manifest_ev is not None:
        with open_store(paths.db_path, daemon=daemon, store=store) as chk_s:
            pin_info = chk_s.get_revision_pin_info(manifest_ev.pubkey, repo, body["revision"])
        verify_manifest_event(
            manifest_ev,
            torrent_bytes=torrent_bytes,
            pinned_btmh=pin_info[0] if pin_info else None,
            pinned_is_bridged=pin_info[1] if pin_info else None,
            enforce_profile_plen=enforce_profile_plen,
        )
    if refs_ev is not None:
        refs_body = verify_refs_event(refs_ev)
        exp_refs_schema = (
            DATASET_REFS_SCHEMA if manifest_asset_type(body) == "dataset" else REFS_SCHEMA
        )
        if refs_body.get("schema") != exp_refs_schema or refs_body.get("repo") != repo:
            raise ManifestError("refs event schema or repo mismatch against manifest")

    def _commit_metadata(eff_store: Store, *, skip_manifest: bool = False) -> str:
        idx = daemon.index if daemon is not None else Index(eff_store)
        if manifest_ev is not None and not skip_manifest:
            idx.ingest_manifest(
                manifest_ev, torrent_bytes=torrent_bytes, enforce_profile_plen=enforce_profile_plen
            )
        if refs_ev is not None:
            idx.ingest_refs(refs_ev)
        t_sha = "" if skip_manifest else eff_store.put_torrent_blob(torrent_bytes, btmh)
        if (
            bind_local_alias
            and eff_store.get_alias(bind_local_alias) is None
            and eff_store.get_nip51_alias(bind_local_alias) is None
        ):
            eff_store.set_alias(bind_local_alias, pubkey, repo)
        return t_sha

    async def _persist_seeding_offline() -> None:
        assert norm_save is not None
        owner_fp, lock_fp = acquire_daemon_locks(paths, create_lock_file=False)
        try:
            total_sz = sum(int(mf["size"]) for mf in body.get("files") or [])
            sm = None
            old_view: Path | None = None
            with open_store(paths.db_path, daemon=daemon, store=store) as s2:
                old = s2.get_seeding_entry(btmh)
                need_replace_off = old is not None and (
                    bool(old["read_only"]) != bool(read_only)
                    or os.path.abspath(norm_save) != os.path.abspath(old["save_path"])
                )
                if need_replace_off and s2.has_active_bounty(btmh):
                    raise SwapBusyError("cannot displace an active paid bounty source")
                if manifest_ev is not None and not s2.would_accept_manifest(
                    manifest_ev, body, torrent_verified=True
                ):
                    raise ManifestError("stale manifest event loses to stored manifest")
                t_sha = _commit_metadata(s2)
                s2.upsert_seeding_entry(
                    btmh,
                    pubkey,
                    repo,
                    body["revision"],
                    str(norm_save),
                    total_sz,
                    pinned=pin,
                    read_only=read_only,
                    torrent_sha=t_sha,
                )
                if old is not None and old["read_only"] and not read_only:
                    from shardbee.seeding import SeedingManager

                    old_view = Path(old["save_path"])
                    sm = SeedingManager(s2, paths)
            if sm is not None and old_view is not None:
                sm.safe_remove_view(old_view)
                await sm.wait_evictions()
        finally:
            release_locks(lock_fp, owner_fp)

    if norm_save is None:
        with open_store(paths.db_path, daemon=daemon, store=store) as eff_store:
            _commit_metadata(eff_store)
    elif daemon is not None:
        key, _, _ = await daemon.ensure_torrent(
            pubkey,
            repo,
            body,
            manifest_ev=manifest_ev,
            torrent_bytes=torrent_bytes,
            save_path=norm_save,
            pin=pin,
            read_only=read_only,
        )
        _commit_metadata(daemon.store, skip_manifest=(manifest_ev is not None))
        if wait_complete:
            await daemon.engine.wait_complete_with_progress(key, stall_timeout=30.0)
        if not daemon.config.seeding.seed_enabled:
            print(_NO_SEED_WARN, file=sys.stderr)
    elif notify_daemon and paths.lock_file.is_file() and paths.token_file.is_file():
        rpc_resp: dict[str, Any] | None = None
        try:
            _, rpc_resp = ControlClient.from_paths(paths).call(
                "POST",
                "/v1/torrents/add",
                {
                    "pubkey": pubkey,
                    "repo": repo,
                    "manifest": body,
                    **({"manifest_ev": manifest_ev.to_dict()} if manifest_ev is not None else {}),
                    "torrent_b64": base64.b64encode(torrent_bytes).decode("ascii"),
                    "save_path": str(norm_save),
                    "pin": pin,
                    "read_only": read_only,
                },
                timeout=None,
            )
        except (OSError, ValueError) as exc:
            _LOG.warning(
                "failed to notify running daemon for %s@%s: %s", repo, body["revision"], exc
            )
            await _persist_seeding_offline()
        if rpc_resp is not None:
            with open_store(paths.db_path, daemon=daemon, store=store) as eff_store:
                _commit_metadata(eff_store, skip_manifest=(manifest_ev is not None))
            if rpc_resp.get("seed_enabled") is False:
                print(_NO_SEED_WARN, file=sys.stderr)
    else:
        await _persist_seeding_offline()

    relay_results: dict[str, dict[str, tuple[bool, str]]] = {}
    if relay_list := list(relays):
        async with RelayPool(relay_list, allow_loopback=allow_loopback) as pool:
            for label, ev in (("manifest", manifest_ev), ("refs", refs_ev), ("nip35", nip35_ev)):
                if ev is not None:
                    relay_results[label] = await pool.publish(ev)
    return relay_results


def _dir_matches_manifest(rev_dir: Path, body: dict[str, Any]) -> bool:
    """Return True iff rev_dir already holds every manifest regular file with identical size and sha256."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for mf in body.get("files") or []:
        rel = str(mf["path"])
        try:
            safety.validate_local_file(rev_dir, rel)
            fd = os.open(rev_dir / rel, flags)
        except (safety.SafetyError, OSError):
            return False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size != int(mf["size"]):
                return False
            h = hashlib.sha256()
            with os.fdopen(os.dup(fd), "rb") as fp:
                while chunk := fp.read(65536):
                    h.update(chunk)
            if h.hexdigest() != mf["sha256"]:
                return False
        except OSError:
            return False
        finally:
            os.close(fd)
    return True


async def publish_dir(
    directory: Path | str,
    *,
    repo: str,
    license_spdx: str | None = None,
    paths: ShardBeePaths | None = None,
    keypair: KeyPair | None = None,
    ref: str = "main",
    tags: dict[str, str] | None = None,
    parent_revision: str | None = None,
    base_model: str | None = None,
    relays: Iterable[str] = (),
    trackers: Iterable[str] = (),
    web_seeds: Iterable[str] = (),
    torrent_urls: Iterable[str] = (),
    ext: dict[str, Any] | None = None,
    plen: int | None = None,
    daemon: Daemon | None = None,
    store: Store | None = None,
    allow_loopback: bool = False,
    notify_daemon: bool = True,
    bundle_out: Path | str | None = None,
    created_at: int | None = None,
    dataset: bool = False,
    size_category: str | None = None,
    trusted_crawlers: Iterable[str] = (),
) -> PublishResult:
    """Stage-first publish: copy regular files with O_NOFOLLOW+fstat into 0o700 staging, build, promote atomically (#30/#38)."""
    p = paths or (daemon.paths if daemon is not None else get_paths())
    p.ensure_dirs()
    kp, src_dir = keypair or load_keypair(p), Path(directory)

    if dataset:
        if base_model:
            raise ValueError("base_model doesn't apply to datasets")
        norm_repo = repo if repo.startswith(DATASET_REPO_PREFIX) else f"{DATASET_REPO_PREFIX}{repo}"
        if len(safety.validate_rel_path(norm_repo)) not in (2, 3):
            raise ManifestError(
                f"dataset repo must be datasets/<slug> or datasets/<org>/<name>: {norm_repo!r}"
            )
        eff_lic = normalize_license(license_spdx, reject_openface=True)
        if isinstance(license_spdx, str) and license_spdx.strip():
            eff_lic = license_spdx.strip()
        if not is_open_dataset_license(eff_lic) and is_ours(
            kp.pubkey_hex, trusted_crawlers=trusted_crawlers
        ):
            raise ValueError(
                f"{norm_repo} has a license that isn't on ShardBee's open list ({eff_lic}); "
                "only an independent publisher can publish it"
            )
    else:
        if isinstance(repo, str) and repo.startswith(DATASET_REPO_PREFIX):
            raise ManifestError(
                'model names can\'t start with "datasets/"; use --dataset to publish a dataset'
            )
        norm_repo = repo

    silent_top = frozenset({".pad", BUNDLE_DIRNAME, ".git"})
    rel_paths: list[str] = []
    skipped_hidden: list[str] = []
    all_entries: list[tuple[str, int]] = []
    for d, dirnames, names in src_dir.walk(follow_symlinks=False):
        is_top = d == src_dir
        rel_dir = "" if is_top else "/".join(d.relative_to(src_dir).parts)
        in_hidden = bool(rel_dir) and safety.is_hidden_path(rel_dir)
        keep_dirs: list[str] = []
        for dn in dirnames:
            rel_d = f"{rel_dir}/{dn}" if rel_dir else dn
            if safety.is_hidden_path(rel_d):
                if not in_hidden and not (is_top and dn in silent_top):
                    skipped_hidden.append(f"{rel_d}/")
                if dataset:
                    keep_dirs.append(dn)
            else:
                keep_dirs.append(dn)
        dirnames[:] = keep_dirs
        for f in names:
            rel_f = f"{rel_dir}/{f}" if rel_dir else f
            if safety.is_hidden_path(rel_f):
                if not in_hidden and not (is_top and f in silent_top):
                    skipped_hidden.append(rel_f)
                if dataset:
                    st = os.lstat(src_dir / rel_f)
                    all_entries.append((rel_f, st.st_size if stat.S_ISREG(st.st_mode) else 0))
                continue
            if dataset:
                st = os.lstat(src_dir / rel_f)
                all_entries.append((rel_f, st.st_size if stat.S_ISREG(st.st_mode) else 0))
            else:
                rel_paths.append(rel_f)
    skipped_hidden.sort()
    ds_sel = None
    if dataset:
        ds_sel = select_dataset_files(
            norm_repo, all_entries, max_bytes=DEFAULT_HF_MAX_DATASET_BYTES
        )
        plan_dataset_event_budget(
            norm_repo,
            ds_sel.selected,
            license_spdx=eff_lic,
            skipped_files=ds_sel.skipped_files,
            skipped_bytes=ds_sel.skipped_bytes,
            size_category=size_category,
            parent_revision=parent_revision,
            trackers=list(trackers),
            web_seeds=list(web_seeds),
            torrent_urls=list(torrent_urls),
            ext=ext,
            include_summary=False,
        )
        rel_paths = [rp for rp, _, _ in ds_sel.selected]
        for rel in rel_paths:
            safety.validate_local_file(src_dir, rel)
    else:
        safety.validate_path_set(rel_paths)
        for rel in rel_paths:
            safety.classify_file_role(rel)
            safety.validate_local_file(src_dir, rel)

    stage_dir = Path(tempfile.mkdtemp(dir=p.torrents_dir, prefix=".publish-stage-"))
    os.chmod(stage_dir, 0o700)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        for rel in rel_paths:
            try:
                fd = os.open(src_dir / rel, flags)
            except OSError as exc:
                raise safety.SafetyError(f"symlink or unreadable file rejected: {rel}") from exc
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise safety.SafetyError(f"not a regular file: {rel}")
                dst = stage_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                with os.fdopen(os.dup(fd), "rb") as src_f, dst.open("wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f, length=65536)
            finally:
                os.close(fd)

        manifest_ev, body, built = build_native_release(
            kp,
            stage_dir,
            repo=norm_repo,
            license_spdx=license_spdx,
            paths=rel_paths if dataset else None,
            parent_revision=parent_revision,
            base_model=base_model,
            web_seeds=list(web_seeds),
            trackers=list(trackers),
            torrent_urls=list(torrent_urls),
            ext=ext,
            plen=plen,
            created_at=created_at,
            asset_type="dataset" if dataset else "model",
            skipped_files=ds_sel.skipped_files if ds_sel is not None else 0,
            skipped_bytes=ds_sel.skipped_bytes if ds_sel is not None else 0,
            size_category=size_category,
        )
        rev = body["revision"]
        seed_root = p.torrents_dir / built.btmh
        seed_root.mkdir(parents=True, exist_ok=True)
        rev_dir = seed_root / built.name
        if rev_dir.exists():
            if not _dir_matches_manifest(rev_dir, body):
                stale_dir = seed_root / f".stale-{os.getpid()}-{id(stage_dir)}"
                shutil.rmtree(stale_dir, ignore_errors=True)
                os.rename(rev_dir, stale_dir)
                try:
                    os.rename(stage_dir, rev_dir)
                except BaseException:
                    os.rename(stale_dir, rev_dir)
                    raise
                os.chmod(rev_dir, 0o755)
                shutil.rmtree(stale_dir, ignore_errors=True)
        else:
            os.rename(stage_dir, rev_dir)
            os.chmod(rev_dir, 0o755)
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)

    bdir = Path(bundle_out) if bundle_out is not None else rev_dir
    export_bundle(bdir, manifest_ev, built.raw)

    with open_store(p.db_path, daemon=daemon, store=store) as eff_store:
        rt = eff_store.get_refs_and_tags(kp.pubkey_hex, norm_repo)
    refs_map, tags_map = (dict(rt[0]), dict(rt[1])) if rt else ({}, {})
    refs_map[ref] = rev
    if tags:
        tags_map.update(tags)
    refs_ev = build_refs_event(
        kp,
        norm_repo,
        refs_map,
        tags_map=tags_map or None,
        created_at=created_at,
        asset_type="dataset" if dataset else "model",
    )
    nip35_ev = None if dataset else build_nip35_event(kp, body, created_at=created_at)

    relay_results = await persist_and_seed_release(
        paths=p,
        pubkey=kp.pubkey_hex,
        repo=norm_repo,
        body=body,
        torrent_bytes=built.raw,
        manifest_ev=manifest_ev,
        refs_ev=refs_ev,
        nip35_ev=nip35_ev,
        save_path=seed_root,
        pin=True,
        relays=relays,
        daemon=daemon,
        store=store,
        enforce_profile_plen=(plen is None),
        allow_loopback=allow_loopback,
        notify_daemon=notify_daemon,
        wait_complete=True,
    )
    return PublishResult(
        norm_repo,
        rev,
        kp.pubkey_hex,
        kp.npub,
        built.btih,
        built.btmh,
        manifest_ev,
        refs_ev,
        nip35_ev,
        built.raw,
        seed_root,
        bdir,
        relay_results,
        skipped_hidden=tuple(skipped_hidden),
    )
