"""Direct pull into Hugging Face's local cache layout (D6: pull --hf-cache for >50 GB models / Ollama / offline)."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.constants import APP_NAME, DEFAULT_HF_ENDPOINT, ShardBeePaths, get_paths
from shardbee.daemon import Daemon
from shardbee.engine import LibtorrentEngine, SessionConfig, add_manifest_torrent
from shardbee.fetch import fetch_torrent_metadata
from shardbee.index import Index
from shardbee.manifest import (
    classify_manifest_path,
    dataset_loading_call,
    is_ext_btv1_manifest,
    manifest_asset_type,
    primary_torrent_entry,
)
from shardbee.names import NameResolver
from shardbee.net import is_official_hf_origin
from shardbee.nostr.relay import RelayPool
from shardbee.store import Store, open_store
from shardbee.torrent.profile import parse_torrent
from shardbee.webseed_shim import WebSeedShim

_HEX40 = re.compile(r"^[0-9a-f]{40}\Z")


def default_hf_cache_dir() -> Path:
    default_home = os.path.join(os.path.expanduser("~"), ".cache")
    hf_home = os.path.expandvars(
        os.path.expanduser(
            os.getenv(
                "HF_HOME", os.path.join(os.getenv("XDG_CACHE_HOME", default_home), "huggingface")
            )
        )
    )
    legacy = os.getenv("HUGGINGFACE_HUB_CACHE", os.path.join(hf_home, "hub"))
    return Path(os.path.expandvars(os.path.expanduser(os.getenv("HF_HUB_CACHE", legacy))))


def hf_repo_cache_dir(hf_cache_dir: Path, repo_id: str, *, asset_type: str = "model") -> Path:
    if asset_type == "dataset":
        parts = [s for s in repo_id.strip("/").split("/") if s]
        if parts and parts[0] == "datasets":
            parts = parts[1:]
        elif len(parts) >= 2 and parts[1] == "datasets":
            parts = [parts[0], *parts[2:]]
        return hf_cache_dir / f"datasets--{'--'.join(parts)}"
    return hf_cache_dir / f"models--{repo_id.replace('/', '--')}"


def dataset_loading_hint(body: Mapping[str, Any], snapshot_dir: Path | str) -> str | None:
    """Return the Hugging Face datasets loading hint when one extension holds >= 90% of data bytes."""
    if manifest_asset_type(body) != "dataset":
        return None
    return dataset_loading_call(body.get("files") or (), snapshot_dir)


def dataset_skipped_line(skipped_files: int, skipped_bytes: int) -> str | None:
    """Format the declared skipped-files line for dataset pulls when count > 0."""
    if skipped_files <= 0:
        return None
    val = float(max(0, int(skipped_bytes)))
    size_s = f"{int(val)} B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1000.0 or unit == "TB":
            size_s = f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
            break
        val /= 1000.0
    noun = "1 file" if skipped_files == 1 else f"{skipped_files} files"
    return f"{noun} not included ({size_s}), as declared by the publisher."


@dataclass(frozen=True)
class PullResult:
    repo_id: str
    commit: str
    btmh: str
    snapshot_dir: Path
    files_written: tuple[str, ...]
    asset_type: str = "model"
    skipped_files: int = 0
    skipped_bytes: int = 0
    loading_hint: str | None = None


def _write_blob_atomic(
    blobs_dir: Path, sha256: str, src_path: Path, expected_size: int, *, move_src: bool = False
) -> Path:
    blobs_dir.mkdir(parents=True, exist_ok=True)
    blob_path = blobs_dir / sha256
    if blob_path.is_file() and blob_path.stat().st_size == expected_size:
        with blob_path.open("rb") as fp:
            if hashlib.file_digest(fp, "sha256").hexdigest() == sha256:
                return blob_path
    if move_src:
        with src_path.open("rb") as inp:
            if (
                src_path.stat().st_size != expected_size
                or hashlib.file_digest(inp, "sha256").hexdigest() != sha256
            ):
                raise ValueError(
                    f"pulled file integrity mismatch: expected size={expected_size} sha256={sha256}"
                )
        os.chmod(src_path, src_path.stat().st_mode & 0o644)
        try:
            os.replace(src_path, blob_path)
            return blob_path
        except OSError:
            pass
    tmp_path = blobs_dir / f".{sha256[:12]}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    h, total = hashlib.sha256(), 0
    try:
        with src_path.open("rb") as inp:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "wb") as out:
                while chunk := inp.read(65536):
                    h.update(chunk)
                    out.write(chunk)
                    total += len(chunk)
        if total != expected_size or h.hexdigest() != sha256:
            from shardbee.adopt import SnapshotIntegrityError

            raise SnapshotIntegrityError(
                f"pulled file integrity mismatch: expected size={expected_size} sha256={sha256}",
                failed_path=src_path.name,
                failed_blob=src_path,
            )
        os.replace(tmp_path, blob_path)
        return blob_path
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _atomic_symlink(target: str, link_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.parent / f".{link_path.name}.tmp.{os.getpid()}"
    tmp_link.unlink(missing_ok=True)
    os.symlink(target, tmp_link)
    try:
        os.replace(tmp_link, link_path)
    except BaseException:
        tmp_link.unlink(missing_ok=True)
        raise


async def pull_to_hf_cache(
    model_name: str,
    *,
    revision: str = "main",
    hf_cache_dir: Path | str | None = None,
    paths: ShardBeePaths | None = None,
    daemon: Daemon | None = None,
    store: Store | None = None,
    relays: Iterable[str] = (),
    hf_upstream: str = DEFAULT_HF_ENDPOINT,
    hf_token: str | None = None,
    peers: Iterable[tuple[str, int]] = (),
    stall_timeout: float = 120.0,
    allow_loopback: bool = False,
    enforce_profile_plen: bool = True,
) -> PullResult:
    """Resolve, download, verify every file, and populate HF cache layout (blobs/, snapshots/<commit>/, refs/<ref>)."""
    safety.validate_rel_path(revision)
    p = paths or (daemon.paths if daemon is not None else get_paths())
    p.ensure_dirs()
    cache_root = Path(hf_cache_dir) if hf_cache_dir is not None else default_hf_cache_dir()

    pool: RelayPool | None = None
    with open_store(p.db_path, daemon=daemon, store=store) as eff_store:
        try:
            if daemon is not None:
                idx, resolver = daemon.index, daemon.resolver
            else:
                if relay_list := list(relays):
                    pool = RelayPool(relay_list, allow_loopback=allow_loopback)
                    await pool.__aenter__()
                idx = Index(eff_store, pool)
                resolver = NameResolver(
                    eff_store, allow_hf_fallback=False, allow_loopback=allow_loopback
                )

            resolved = resolver.resolve(model_name)
            if resolved.pubkey is None:
                raise ValueError(f"{model_name!r} is not bound to a ShardBee publisher")
            _, body = await idx.resolve_revision(resolved.pubkey, resolved.repo, revision)
            if is_ext_btv1_manifest(body):
                raise ValueError(
                    "cannot pull external BitTorrent v1 (ext-btv1-1) release into Hugging Face "
                    "cache (no BEP 52 Merkle verification); use its magnet link instead"
                )
            commit, entry = body["revision"], primary_torrent_entry(body)
            asset_type = manifest_asset_type(body)
            btmh = entry["btmh"]
            fmap = entry.get("file_map") if isinstance(entry.get("file_map"), dict) else {}

            if daemon is not None:
                with daemon.seeding.lease(btmh, daemon.engine):
                    promoted = await daemon.promote_partial_ro_for_pull(
                        resolved.pubkey, resolved.repo, body, caller_leases=1
                    )
                    if promoted is not None:
                        key, meta, _ = promoted
                    else:
                        key, meta, _ = await daemon.ensure_torrent(
                            resolved.pubkey, resolved.repo, body
                        )
                    for ip, port in peers:
                        daemon.engine.connect_peer(key, ip, port)
                    await daemon.engine.wait_complete_with_progress(
                        key, stall_timeout=stall_timeout
                    )
                    save_entry = eff_store.get_seeding_entry(key)
                    is_ro = bool(save_entry and save_entry["read_only"])
                    base_dir = (
                        Path(save_entry["save_path"]) / meta.name
                        if save_entry
                        else (p.torrents_dir / key / meta.name)
                    )
                    try:
                        written = _write_hf_cache(
                            cache_root,
                            model_name,
                            revision,
                            commit,
                            body,
                            fmap,
                            base_dir,
                            allow_ro_links=is_ro,
                            adopted_dir=p.adopted_dir if is_ro else None,
                        )
                    except ValueError as exc:
                        from shardbee.adopt import SnapshotIntegrityError

                        if (
                            is_ro
                            and save_entry is not None
                            and isinstance(exc, SnapshotIntegrityError)
                        ):
                            await daemon.withdraw_corrupt_ro(
                                key, expected_save_path=save_entry["save_path"]
                            )
                        raise
            else:
                raw_tok = hf_token if hf_token is not None else os.environ.get("HF_TOKEN")
                with tempfile.TemporaryDirectory(
                    dir=p.data_dir, prefix=f"{APP_NAME}-pull-"
                ) as stage_str:
                    stage_dir = Path(stage_str)
                    with WebSeedShim(
                        hf_base=hf_upstream,
                        hf_token=(
                            raw_tok
                            if (asset_type != "dataset" and is_official_hf_origin(hf_upstream))
                            else None
                        ),
                        allow_loopback=allow_loopback,
                        secret=secrets.token_hex(16),
                        restrict_registered=True,
                    ) as shim:
                        with LibtorrentEngine(
                            SessionConfig(
                                allow_loopback_urls=allow_loopback,
                                allowed_url_prefixes=(shim.url_prefix,),
                            )
                        ) as eng:
                            res = await fetch_torrent_metadata(
                                body,
                                store=eff_store,
                                engine=eng,
                                rebuild_dir=stage_dir / "_rebuilt",
                                hf_base=hf_upstream if body.get("hf_origin") else None,
                                allow_loopback=allow_loopback,
                                enforce_profile_plen=enforce_profile_plen,
                            )
                            idx.verify_and_pin_manifest(
                                resolved.pubkey,
                                resolved.repo,
                                commit,
                                res.torrent_bytes,
                                enforce_profile_plen=enforce_profile_plen,
                                check_torrent_sha=res.exact_torrent,
                            )
                            meta = parse_torrent(res.torrent_bytes)
                            dest = (
                                res.rebuilt_dir.parent
                                if (res.rebuilt and res.rebuilt_dir)
                                else (stage_dir / btmh)
                            )
                            dest.mkdir(parents=True, exist_ok=True)
                            key = add_manifest_torrent(
                                eng, body, res.torrent_bytes, dest, shim=shim, torrent_entry=entry
                            )
                            for ip, port in peers:
                                eng.connect_peer(key, ip, port)
                            await eng.wait_complete_with_progress(key, stall_timeout=stall_timeout)
                    written = _write_hf_cache(
                        cache_root,
                        model_name,
                        revision,
                        commit,
                        body,
                        fmap,
                        dest / meta.name,
                        move_src=True,
                    )

            eff_store.mark_manifest_files_verified(
                resolved.pubkey, resolved.repo, commit, body, btmh
            )
            snap_dir = (
                hf_repo_cache_dir(cache_root, model_name, asset_type=asset_type)
                / "snapshots"
                / commit
            )
            ds_sk = (body.get("dataset") or {}).get("skipped") if asset_type == "dataset" else None
            sk_files = int(ds_sk.get("files", 0)) if isinstance(ds_sk, Mapping) else 0
            sk_bytes = int(ds_sk.get("bytes", 0)) if isinstance(ds_sk, Mapping) else 0
            return PullResult(
                model_name,
                commit,
                btmh,
                snap_dir,
                tuple(written),
                asset_type=asset_type,
                skipped_files=sk_files,
                skipped_bytes=sk_bytes,
                loading_hint=dataset_loading_hint(body, snap_dir),
            )
        finally:
            if pool is not None:
                await pool.close()


def _resolve_ro_view_file(adopted_dir: Path, src_model_dir: Path, tor_rel: str) -> Path:
    """Resolve a symlinked file inside an adopted RO view strictly to a readable regular file."""
    from shardbee.adopt import require_view_under

    require_view_under(adopted_dir, src_model_dir.parent)
    candidate = src_model_dir.joinpath(*safety.validate_rel_path(tor_rel))
    if not candidate.exists():
        raise FileNotFoundError(f"missing RO view file: {tor_rel}")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_file() or not os.access(resolved, os.R_OK):
        raise safety.SafetyError(f"RO view target is not a readable regular file: {tor_rel}")
    return resolved


def _write_hf_cache(
    cache_root: Path,
    repo_id: str,
    revision: str,
    commit: str,
    body: dict[str, Any],
    file_map: dict[str, str],
    src_model_dir: Path,
    *,
    move_src: bool = False,
    allow_ro_links: bool = False,
    adopted_dir: Path | None = None,
) -> list[str]:
    asset_type = manifest_asset_type(body)
    repo_dir = hf_repo_cache_dir(cache_root, repo_id, asset_type=asset_type)
    blobs_dir, snap_dir, refs_dir = (
        repo_dir / "blobs",
        repo_dir / "snapshots" / commit,
        repo_dir / "refs",
    )
    blobs_dir.mkdir(parents=True, exist_ok=True)
    snap_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for mf in body["files"]:
        rel, tor_rel = mf["path"], file_map.get(mf["path"], mf["path"])
        classify_manifest_path(body, rel)
        if allow_ro_links and adopted_dir is not None:
            from shardbee.adopt import SnapshotIntegrityError

            try:
                src_file = _resolve_ro_view_file(adopted_dir, src_model_dir, tor_rel)
                safety.validate_open_file(rel, src_file, asset_type=asset_type)
            except (FileNotFoundError, safety.SafetyError) as exc:
                raise SnapshotIntegrityError(str(exc), failed_path=rel) from exc
        else:
            src_file = safety.validate_local_file(src_model_dir, tor_rel)
            safety.validate_open_file(rel, src_file, asset_type=asset_type)
        blob_path = _write_blob_atomic(
            blobs_dir,
            mf["sha256"],
            src_file,
            int(mf["size"]),
            move_src=(move_src and not allow_ro_links),
        )
        snap_file = snap_dir / rel
        _atomic_symlink(os.path.relpath(blob_path, snap_file.parent), snap_file)
        written.append(rel)
    if not _HEX40.match(revision):
        ref_file = refs_dir.joinpath(*safety.validate_rel_path(revision))
        ref_file.parent.mkdir(parents=True, exist_ok=True)
        ref_file.write_text(commit, encoding="utf-8")
    return written
