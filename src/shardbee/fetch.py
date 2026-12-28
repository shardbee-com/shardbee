"""Zero-peer metadata cascade: local -> inline -> Blossom/HTTP -> BEP 9 -> streaming HTTP verify & rebuild (D7/F1/F5/F9)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import inspect
import os
import re
import shutil
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from shardbee import safety
from shardbee.constants import APP_NAME, INLINE_TORRENT_MAX_BYTES
from shardbee.engine import Engine
from shardbee.manifest import (
    is_ext_btv1_manifest,
    is_external,
    manifest_asset_type,
    primary_torrent_entry,
    verify_torrent_against_manifest,
)
from shardbee.net import open_http_safe, read_http_safe
from shardbee.store import Store
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    from_folder,
    hash_sources_once,
    piece_length,
    profile_torrent_name,
)

_MAX_TORRENT_BYTES, _DEFAULT_CHUNK, _MAX_CHUNK = 16 * 1024 * 1024, 256 * 1024, 1024 * 1024
_HEX40 = re.compile(r"^[0-9a-f]{40}\Z")


class FetchError(RuntimeError):
    def __init__(self, message: str, attempts: dict[str, str]) -> None:
        super().__init__(message)
        self.attempts = attempts


@dataclass(frozen=True)
class FetchResult:
    torrent_bytes: bytes
    source: str
    exact_torrent: bool = True
    rebuilt: bool = False
    rebuilt_dir: Path | None = None


def _verify_candidate(
    body: dict[str, Any], raw: bytes, *, check_sha: bool, enforce_plen: bool
) -> None:
    expected_sha = (body.get("torrent_file") or {}).get("sha256")
    if check_sha and (
        not isinstance(expected_sha, str)
        or len(expected_sha) != 64
        or hashlib.sha256(raw).hexdigest() != expected_sha
    ):
        raise ValueError("torrent_file sha256 missing or mismatch")
    verify_torrent_against_manifest(
        body, raw, enforce_profile_plen=enforce_plen, require_piece_layers=check_sha
    )


def _stream_file_verified(
    url: str,
    dest: Path,
    expected_size: int,
    expected_sha256: str,
    *,
    timeout: float,
    allow_loopback: bool,
    resolver: Callable[[str, int], Iterable[str]] | None,
    chunk_size: int,
) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    h, total = hashlib.sha256(), 0
    with open_http_safe(
        "GET",
        url,
        timeout=timeout,
        max_redirects=5,
        allow_loopback=allow_loopback,
        resolver=resolver,
    ) as (status, _, resp, final_url):
        if status != 200:
            raise OSError(f"HTTP {status} for {final_url}")
        with dest.open("wb") as fp:
            while chunk := resp.read(chunk_size):
                total += len(chunk)
                if total > expected_size:
                    raise ValueError(f"size mismatch (exceeded {expected_size} bytes)")
                h.update(chunk)
                fp.write(chunk)
    if total != expected_size or h.hexdigest() != expected_sha256:
        raise ValueError("size mismatch" if total != expected_size else "sha256 mismatch")


def _build_verified_from_dir(
    root_dir: Path,
    body: dict[str, Any],
    t_name: str,
    rel_paths: list[str],
    *,
    enforce_plen: bool,
) -> bytes:
    """Validate manifest files in root_dir, rebuild hybrid torrent, and verify btmh/btih (G5/P1/P11)."""
    asset_type = manifest_asset_type(body)
    for rel in rel_paths:
        safety.validate_file_on_disk(root_dir, rel, asset_type=asset_type)
    eff_plen = piece_length(sum(int(mf["size"]) for mf in body["files"]))
    hashed = hash_sources_once(
        from_folder(root_dir, [p.split("/") for p in rel_paths]), eff_plen, compute_sums=True
    )
    for mf in body["files"]:
        p = mf["path"]
        if hashed.file_sizes[p] != int(mf["size"]) or hashed.file_hashes[p] != mf["sha256"]:
            raise ValueError(f"file size/sha256 mismatch on disk: {p!r}")
    raw, _, _, _ = finalize_hybrid_torrent(
        t_name,
        hashed,
        list(body.get("trackers") or []),
        web_seeds=list(body.get("web_seeds") or []),
    )
    verify_torrent_against_manifest(
        body, raw, enforce_profile_plen=enforce_plen, require_piece_layers=True
    )
    return raw


def _rebuild_from_http(
    body: dict[str, Any],
    *,
    web_seed_bases: list[str],
    hf_base: str | None,
    rebuild_dir: Path,
    timeout: float,
    allow_loopback: bool,
    resolver: Callable[[str, int], Iterable[str]] | None,
    enforce_plen: bool,
    chunk_size: int,
) -> tuple[bytes, Path]:
    entry, hf, rev = primary_torrent_entry(body), body.get("hf_origin"), body.get("revision")
    if is_external(entry):
        raise ValueError(
            f"stage 5 HTTP rebuild is only supported for 'own' entries (got {entry.get('role')!r})"
        )
    if not isinstance(rev, str) or not _HEX40.match(rev):
        raise ValueError(f"invalid revision id: {rev!r}")
    profile, hf_repo = entry["profile"], (hf["repo"] if isinstance(hf, dict) else body["repo"])
    t_name = profile_torrent_name(profile, repo=hf_repo, revision=rev)
    if len(safety.validate_rel_path(t_name)) != 1:
        raise ValueError(f"invalid torrent model-name component: {t_name!r}")
    rel_paths = safety.validate_path_set(mf["path"] for mf in body["files"])

    final_target = (rebuild_dir / rev) if t_name == rev else (rebuild_dir / rev / t_name)
    if final_target.exists():
        # G5: reuse an already-verified destination untouched (may hold an exported .shardbee bundle).
        try:
            return _build_verified_from_dir(
                final_target, body, t_name, rel_paths, enforce_plen=enforce_plen
            ), final_target
        except Exception as exc:
            raise ValueError(
                f"existing rebuild destination conflicts with manifest: {exc}"
            ) from exc

    rebuild_dir.mkdir(parents=True, exist_ok=True)
    stage_parent = Path(tempfile.mkdtemp(dir=rebuild_dir, prefix=f".{APP_NAME}-stage-"))
    stage_root = stage_parent / t_name
    stage_root.mkdir()
    eff_chunk = max(1, min(chunk_size, _MAX_CHUNK))
    try:
        for mf in body["files"]:
            rel = mf["path"]
            enc = "/".join(quote(seg, safe="") for seg in rel.split("/"))
            urls = [f"{b.rstrip('/')}/{quote(t_name, safe='')}/{enc}" for b in web_seed_bases]
            if (
                hf_base
                and isinstance(hf, dict)
                and isinstance(hf.get("repo"), str)
                and hf.get("commit") == rev
                and len(safety.validate_rel_path(hf["repo"])) == 2
            ):
                ds_prefix = "datasets/" if manifest_asset_type(body) == "dataset" else ""
                urls.append(f"{hf_base.rstrip('/')}/{ds_prefix}{hf['repo']}/resolve/{rev}/{enc}")
            if not urls:
                raise ValueError("no HTTP/webseed base URLs available for rebuild")
            dest, ok, last_err = stage_root / rel, False, None
            for u in urls:
                try:
                    _stream_file_verified(
                        u,
                        dest,
                        int(mf["size"]),
                        mf["sha256"],
                        timeout=timeout,
                        allow_loopback=allow_loopback,
                        resolver=resolver,
                        chunk_size=eff_chunk,
                    )
                    ok = True
                    break
                except Exception as exc:
                    dest.unlink(missing_ok=True)
                    last_err = exc
            if not ok:
                raise ValueError(f"failed to fetch verified file {rel}: {last_err}")

        raw = _build_verified_from_dir(
            stage_root, body, t_name, rel_paths, enforce_plen=enforce_plen
        )
        final_target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.rename(
                stage_root, final_target
            )  # G5: atomic same-filesystem publish; never rmtree final_target.
        except OSError:
            if not final_target.exists():
                raise
            raw = _build_verified_from_dir(
                final_target, body, t_name, rel_paths, enforce_plen=enforce_plen
            )
        return raw, final_target
    finally:
        shutil.rmtree(stage_parent, ignore_errors=True)


async def fetch_torrent_metadata(
    manifest_body: dict[str, Any],
    *,
    local_paths: Iterable[Path | str] = (),
    store: Store | None = None,
    engine: Engine | None = None,
    bep9_peers: Iterable[tuple[str, int]] = (),
    bep9_save_dir: Path | None = None,
    rebuild_dir: Path | None = None,
    web_seed_bases: Iterable[str] | None = None,
    hf_base: str | None = None,
    timeout: float = 15.0,
    bep9_timeout: float = 15.0,
    allow_loopback: bool = False,
    enforce_profile_plen: bool = True,
    resolver: Callable[[str, int], Iterable[str]] | None = None,
    chunk_size: int = _DEFAULT_CHUNK,
    before_rebuild: Callable[[int], None] | None = None,
) -> FetchResult:
    """Resolve verified .torrent metadata via the 5-step D7 cascade (all blocking HTTP/rebuild off event loop).

    Production callers must pass an explicit ``rebuild_dir`` on persistent storage; omitting it falls back to ``mkdtemp()`` for tests only.
    """
    attempts: dict[str, str] = {}
    if is_ext_btv1_manifest(manifest_body):
        raise ValueError(
            "external BitTorrent v1 (ext-btv1-1) releases do not support hybrid BEP 52 metadata fetch"
        )
    tf_meta, primary = manifest_body.get("torrent_file") or {}, primary_torrent_entry(manifest_body)
    expected_sha = tf_meta.get("sha256", "")

    local_items: list[tuple[str, Path | bytes]] = [(str(Path(lp)), Path(lp)) for lp in local_paths]
    if (
        store is not None
        and expected_sha
        and (blob := store.get_torrent_blob(expected_sha)) is not None
    ):
        local_items.append(("store", blob))
    tried_local = False
    for label, item in local_items:
        try:
            if isinstance(item, Path):
                if not item.is_file():
                    continue
                with item.open("rb") as fp:
                    raw = fp.read(_MAX_TORRENT_BYTES + 1)
                if len(raw) > _MAX_TORRENT_BYTES:
                    raise ValueError("local .torrent exceeds size limit")
            else:
                raw = item
            tried_local = True
            _verify_candidate(manifest_body, raw, check_sha=True, enforce_plen=enforce_profile_plen)
            return FetchResult(raw, "local")
        except Exception as exc:
            tried_local = True
            attempts[f"local:{label}"] = str(exc)
    if not tried_local:
        attempts["local"] = "no local candidate"

    if isinstance(inline_b64 := tf_meta.get("inline_b64"), str):
        try:
            raw = base64.b64decode(inline_b64, validate=True)
            if len(raw) > INLINE_TORRENT_MAX_BYTES:
                raise ValueError("inline .torrent exceeds 32 KiB limit")
            _verify_candidate(manifest_body, raw, check_sha=True, enforce_plen=enforce_profile_plen)
            if store is not None:
                store.put_torrent_blob(raw, primary["btmh"])
            return FetchResult(raw, "inline")
        except Exception as exc:
            attempts["inline"] = str(exc)
    else:
        attempts["inline"] = "not present"

    urls = list(tf_meta.get("urls") or [])
    for url in urls:
        try:
            raw = await asyncio.to_thread(
                read_http_safe,
                url,
                timeout=timeout,
                max_bytes=_MAX_TORRENT_BYTES,
                allow_loopback=allow_loopback,
                resolver=resolver,
            )
            _verify_candidate(manifest_body, raw, check_sha=True, enforce_plen=enforce_profile_plen)
            if store is not None:
                store.put_torrent_blob(raw, primary["btmh"])
            return FetchResult(raw, "http")
        except Exception as exc:
            attempts[f"http:{url}"] = str(exc)
    if not urls:
        attempts["http"] = "no URLs"

    if engine is not None:
        tmp_obj, key, tok, acq_task = None, None, None, None
        try:
            if bep9_save_dir is None:
                tmp_obj = tempfile.TemporaryDirectory(prefix=f"{APP_NAME}-bep9-")
                save_p = Path(tmp_obj.name)
            else:
                save_p = bep9_save_dir
            magnet = f"magnet:?xt=urn:btih:{primary['btih']}&xt=urn:btmh:1220{primary['btmh']}"
            acq_task = asyncio.create_task(
                asyncio.to_thread(
                    engine.acquire_metadata_handle,
                    magnet,
                    save_p,
                    trackers=list(manifest_body.get("trackers") or []),
                )
            )
            key, tok = await asyncio.shield(acq_task)
            for ip, port in bep9_peers:
                engine.connect_peer(key, ip, port)
            raw = await engine.wait_metadata(key, timeout=bep9_timeout)
            _verify_candidate(
                manifest_body, raw, check_sha=False, enforce_plen=enforce_profile_plen
            )
            return FetchResult(raw, "bep9", exact_torrent=False)
        except Exception as exc:
            attempts["bep9"] = str(exc)
        finally:
            if key is None and acq_task is not None:
                while not acq_task.done():
                    try:
                        await asyncio.shield(acq_task)
                    except asyncio.CancelledError:
                        continue
                    except Exception:
                        break
                if not acq_task.cancelled() and acq_task.exception() is None:
                    key, tok = acq_task.result()
            if key is not None:
                with contextlib.suppress(Exception):
                    engine.release_metadata_handle(key, tok)
            if tmp_obj is not None:
                with contextlib.suppress(Exception):
                    tmp_obj.cleanup()
    else:
        attempts["bep9"] = "no engine provided"

    bases = (
        list(web_seed_bases)
        if web_seed_bases is not None
        else list(manifest_body.get("web_seeds") or [])
    )
    if bases or (hf_base and manifest_body.get("hf_origin")):
        if before_rebuild is not None:
            res_cb = before_rebuild(sum(int(mf["size"]) for mf in manifest_body.get("files") or []))
            if inspect.isawaitable(res_cb):
                await res_cb
        try:
            tdir = rebuild_dir or Path(tempfile.mkdtemp(prefix=f"{APP_NAME}-rebuild-"))
            raw, out_root = await asyncio.to_thread(
                _rebuild_from_http,
                manifest_body,
                web_seed_bases=bases,
                hf_base=hf_base,
                rebuild_dir=tdir,
                timeout=timeout,
                allow_loopback=allow_loopback,
                resolver=resolver,
                enforce_plen=enforce_profile_plen,
                chunk_size=chunk_size,
            )
            if store is not None:
                store.put_torrent_blob(raw, primary["btmh"])
            return FetchResult(
                raw, "http_rebuild", exact_torrent=False, rebuilt=True, rebuilt_dir=out_root
            )
        except Exception as exc:
            attempts["http_rebuild"] = str(exc)
    else:
        attempts["http_rebuild"] = "no web_seeds or hf_base"

    raise FetchError(f"all metadata sources failed: {attempts}", attempts)
