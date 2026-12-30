"""HF bridge import: pin commit, access gate, pin/PF/OF reuse, or pf-hybrid-1 build."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from shardbee import safety
from shardbee.bridge.licence import LicenseError, check_hf_dataset_license, check_hf_license
from shardbee.bridge.openface import (
    OpenFaceClient,
    OpenFaceError,
    OpenFaceOrderConflictError,
    is_openface_url,
    verify_of_torrent_for_files,
)
from shardbee.bridge.pirateface import (
    PirateFaceClient,
    PirateFaceError,
    VerifiedPFTorrent,
    verify_pf_torrent_for_files,
)
from shardbee.bridge.verify import (
    VerifiedExternalTorrent,
    sanitize_torrent_wrapper,
    verify_external_torrent,
)
from shardbee.constants import (
    APP_NAME,
    DATASET_MANIFEST_SCHEMA,
    DATASET_REPO_PREFIX,
    DEFAULT_HF_ENDPOINT,
    DEFAULT_HF_MAX_DATASET_BYTES,
    HF_SINGLE_FILE_WARN_BYTES,
    MANIFEST_MAX_EVENT_BYTES,
    MANIFEST_SCHEMA,
    MAX_HF_NPZ_FILES,
    PROFILE_OF_CANONICAL,
    PROFILE_PF_HYBRID,
    ShardBeePaths,
    get_paths,
)
from shardbee.daemon import Daemon
from shardbee.dataset_policy import is_ours
from shardbee.manifest import (
    DatasetPolicyError,
    PinConflictError,
    build_manifest_event,
    build_nip35_event,
    build_refs_event,
    extract_hf_size_category,
    fit_dataset_manifest_event,
    make_torrent_file_entry,
    parse_hf_dataset_siblings,
    plan_dataset_event_budget,
    primary_torrent_entry,
    select_dataset_files,
    serialized_event_bytes,
    verify_manifest_event,
)
from shardbee.net import (
    is_official_hf_origin,
    open_http_safe,
    parse_json_bytes_bounded,
    read_http_safe,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.publish import load_keypair, persist_and_seed_release
from shardbee.store import Store, open_store
from shardbee.summaries import (
    README_SUMMARY_MAX_BYTES,
    extract_readme_summary,
    is_root_readme_path,
)
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    from_folder,
    hash_sources_once,
    piece_length,
    profile_torrent_name,
    torrent_order,
)
from shardbee.webseed_shim import _origin_key

_HEX40 = re.compile(r"^[0-9a-fA-F]{40}\Z")


def parse_hf_spec(spec: str) -> tuple[str, str]:
    raw = spec.strip()
    repo, rev = raw.rsplit("@", 1) if "@" in raw else (raw, "main")
    if len(safety.validate_rel_path(repo)) != 2 or not rev:
        raise ValueError(f"invalid HF repo spec (expected org/model[@rev]): {spec!r}")
    return repo, rev


def _hf_hdrs(hf_base: str, hf_token: str | None) -> Any:
    origin, send_tok = _origin_key(hf_base), bool(hf_token and is_official_hf_origin(hf_base))
    return lambda u: {
        "Accept-Encoding": "identity",
        **(
            {"Authorization": f"Bearer {hf_token}"} if send_tok and _origin_key(u) == origin else {}
        ),
    }


MAX_HF_META_BYTES = 8 * 1024 * 1024
MAX_HF_META_SIBLINGS = 20_000


def _fetch_hf_meta(
    hf_base: str,
    repo: str,
    rev: str,
    *,
    repo_type: str = "model",
    hf_token: str | None,
    timeout: float,
    allow_loopback: bool,
) -> dict[str, Any]:
    api_seg = "datasets" if repo_type == "dataset" else "models"
    url = f"{hf_base.rstrip('/')}/api/{api_seg}/{repo}/revision/{quote(rev, safe='')}?blobs=true"
    raw = read_http_safe(
        url,
        header_factory=_hf_hdrs(hf_base, hf_token),
        timeout=timeout,
        max_redirects=3,
        max_bytes=MAX_HF_META_BYTES,
        allow_loopback=allow_loopback,
    )
    data = parse_json_bytes_bounded(raw)
    if not isinstance(data, dict) or not isinstance(data.get("sha"), str):
        raise ValueError(f"malformed HF metadata for {repo}@{rev}")
    raw_siblings = data.get("siblings")
    if isinstance(raw_siblings, list) and len(raw_siblings) > MAX_HF_META_SIBLINGS:
        raise ValueError(
            f"HF metadata for {repo}@{rev} has too many siblings ({len(raw_siblings)} > {MAX_HF_META_SIBLINGS})"
        )
    return data


def _download_hf_file(
    hf_base: str,
    repo: str,
    commit: str,
    rel: str,
    dest: Path,
    *,
    repo_type: str = "model",
    exp_sha256: str | None,
    exp_blob_sha1: str | None,
    expected_size: int | None = None,
    hf_token: str | None,
    timeout: float,
    allow_loopback: bool,
) -> tuple[int, str]:
    enc = "/".join(quote(s, safe="") for s in rel.split("/"))
    prefix = "datasets/" if repo_type == "dataset" else ""
    url = f"{hf_base.rstrip('/')}/{prefix}{repo}/resolve/{commit}/{enc}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    h256, total = hashlib.sha256(), 0
    with open_http_safe(
        "GET",
        url,
        header_factory=_hf_hdrs(hf_base, hf_token),
        timeout=timeout,
        max_redirects=5,
        allow_loopback=allow_loopback,
    ) as (st, _, resp, _):
        if st != 200:
            raise OSError(f"HF file download HTTP {st} for {repo}@{commit}/{rel}")
        with dest.open("wb") as fp:
            while chunk := resp.read(65536):
                total += len(chunk)
                if expected_size is not None and total > expected_size:
                    raise ValueError(f"HF upstream size exceeded {expected_size} for {rel!r}")
                h256.update(chunk)
                fp.write(chunk)
    if expected_size is not None and total != expected_size:
        raise ValueError(f"HF upstream size mismatch for {rel!r}")
    digest = h256.hexdigest()
    if exp_sha256 and digest != exp_sha256.lower():
        raise ValueError(f"HF upstream sha256 mismatch for {rel!r}")
    if not exp_sha256 and exp_blob_sha1:
        hg = hashlib.sha1(b"blob %d\x00" % total)
        with dest.open("rb") as fp:
            while chunk := fp.read(65536):
                hg.update(chunk)
        if hg.hexdigest() != exp_blob_sha1.lower():
            raise ValueError(f"HF upstream git blob sha1 mismatch for {rel!r}")
    return total, digest


@dataclass(frozen=True)
class ImportResult:
    hf_repo: str
    commit: str
    license: str
    role: str
    btih: str
    btmh: str
    manifest_event: Event
    refs_event: Event | None
    nip35_event: Event | None
    torrent_bytes: bytes
    file_map: dict[str, str]
    skipped_unsafe: tuple[str, ...]
    warnings: tuple[str, ...]
    relay_results: dict[str, dict[str, tuple[bool, str]]]
    profile: str = PROFILE_PF_HYBRID


def _find_verified_pf(
    pf: PirateFaceClient,
    hf_repo: str,
    stage: Path,
    safe_files: dict[str, tuple[int, str]],
    *,
    enforce_plen: bool,
) -> VerifiedPFTorrent | None:
    cands: list[tuple[str, list[str]]] = []
    seen: set[str] = set()

    def _collect(listing: dict[str, Any] | None, rid: str | None = None) -> None:
        if not isinstance(listing, dict):
            return
        top_trs = [str(t) for t in (listing.get("trackers") or [])]
        for item in listing.get("quants") or [listing]:
            if not isinstance(item, dict):
                continue
            if (
                not isinstance(tp := item.get("torrent"), str)
                and rid
                and isinstance(q := item.get("quant"), str)
            ):
                with contextlib.suppress(Exception):
                    _collect(pf.lookup_repo(rid, quant=q))
                continue
            if isinstance(tp, str) and tp not in seen:
                seen.add(tp)
                cands.append((tp, [str(t) for t in (item.get("trackers") or top_trs)]))

    with contextlib.suppress(Exception):
        by_sha = pf.rows_by_sha256([sha for _, sha in safe_files.values()])
        hits: dict[str, int] = {}
        for rows in by_sha.values():
            for row in rows:
                rid = str(row["repoId"])
                hits[rid] = hits.get(rid, 0) + 1
        for rid, _ in sorted(hits.items(), key=lambda kv: (-kv[1], kv[0])):
            _collect(pf.lookup_repo(rid), rid)
    with contextlib.suppress(Exception):
        _collect(pf.lookup_repo(hf_repo), hf_repo)
    for tp, trs in cands:
        try:
            if raw := pf.download_torrent(tp):
                return verify_pf_torrent_for_files(
                    hf_repo,
                    raw,
                    stage,
                    safe_files,
                    enforce_profile_plen=enforce_plen,
                    extra_trackers=trs,
                )
        except (PirateFaceError, ValueError, safety.SafetyError, OSError):
            continue
    return None


def _find_verified_of(
    of: OpenFaceClient,
    hf_repo: str,
    commit: str,
    stage: Path,
    safe_files: dict[str, tuple[int, str]],
    *,
    enforce_plen: bool,
    strict: bool,
) -> tuple[VerifiedExternalTorrent | None, str | None, str | None]:
    try:
        entry = of.lookup_repo(hf_repo)
    except (OpenFaceError, ValueError, safety.SafetyError, OSError) as exc:
        if strict:
            raise OpenFaceError(f"OpenFace lookup failed for {hf_repo}: {exc}") from exc
        return None, None, None
    if entry is None:
        if strict:
            raise OpenFaceError(f"OpenFace has no verified model torrent for {hf_repo}")
        return None, None, None
    if entry.revision != commit.lower():
        msg = (
            f"OpenFace has {entry.repo_id}@{entry.revision} (requested {commit}); "
            f"to reuse its swarm run: shardbee import hf {entry.repo_id}@{entry.revision}"
        )
        print(msg, file=sys.stderr)
        if strict:
            raise OpenFaceError(msg)
        return None, None, msg
    try:
        raw = of.download_torrent(entry.infohash_v2)
    except (OpenFaceError, ValueError, safety.SafetyError, OSError) as exc:
        if strict:
            raise OpenFaceError(
                f"OpenFace torrent download failed for {hf_repo}@{commit}: {exc}"
            ) from exc
        return None, None, None
    if raw is None:
        if strict:
            raise OpenFaceError(f"OpenFace torrent blob missing for {hf_repo}@{commit}")
        return None, None, None
    try:
        verified = verify_of_torrent_for_files(
            entry.repo_id,
            commit,
            raw,
            stage,
            safe_files,
            entry=entry,
            enforce_profile_plen=enforce_plen,
        )
        of.cache_verified_torrent(verified.meta.btmh, raw)
        return verified, entry.repo_id, None
    except OpenFaceOrderConflictError as exc:
        if strict:
            raise
        return None, None, f"OpenFace torrent for {hf_repo}@{commit} rejected by order gate: {exc}"
    except (OpenFaceError, ValueError, safety.SafetyError, OSError) as exc:
        if strict:
            raise OpenFaceError(str(exc)) from exc
        return None, None, None


def _load_existing_pin(
    paths: ShardBeePaths,
    pubkey: str,
    hf_repo: str,
    commit: str,
    *,
    daemon: Daemon | None,
    store: Store | None,
) -> tuple[str, dict[str, Any] | None, bytes | None] | None:
    with open_store(paths.db_path, daemon=daemon, store=store) as eff_store:
        pin = eff_store.get_revision_pin_info(pubkey, hf_repo, commit)
        if pin is None:
            return None
        found = eff_store.get_manifest(pubkey, hf_repo, commit)
        body = found[1] if found is not None else None
        raw: bytes | None = None
        if body is not None:
            tf = body.get("torrent_file") or {}
            raw = eff_store.get_torrent_blob(tf["sha256"]) if tf.get("sha256") else None
            if raw is None and isinstance(inl := tf.get("inline_b64"), str):
                raw = base64.b64decode(inl, validate=True)
        return pin[0], body, raw


def _extract_staged_readme_summary(stage_tmp: Path, rel_paths: list[str]) -> str:
    """Read at most 64 KiB from an already-validated staged root README.md and extract summary."""
    readme_rel = next((r for r in rel_paths if is_root_readme_path(r)), None)
    if readme_rel is None:
        return ""
    try:
        resolved = safety.validate_local_file(stage_tmp, readme_rel)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(resolved, flags)
        try:
            with os.fdopen(fd, "rb") as fp:
                fd = -1
                raw = fp.read(README_SUMMARY_MAX_BYTES)
        finally:
            if fd >= 0:
                os.close(fd)
        return extract_readme_summary(raw)
    except (OSError, safety.SafetyError):
        return ""


async def import_hf(
    spec: str,
    *,
    paths: ShardBeePaths | None = None,
    keypair: KeyPair | None = None,
    hf_base: str = DEFAULT_HF_ENDPOINT,
    hf_token: str | None = None,
    pf_base: str | None = None,
    of_base: str | None = None,
    prefer: str | None = None,
    trackers: Iterable[str] = (),
    relays: Iterable[str] = (),
    daemon: Daemon | None = None,
    store: Store | None = None,
    timeout: float = 30.0,
    allow_loopback: bool = False,
    enforce_profile_plen: bool = True,
    plen: int | None = None,
    stage_into_daemon: bool = True,
    notify_daemon: bool = True,
    created_at: int | None = None,
    dataset: bool = False,
    trusted_crawlers: Iterable[str] = (),
) -> ImportResult:
    """Import an HF model or dataset revision: pin commit -> access gate -> reuse or own -> sign."""
    if prefer not in (None, "pf", "of"):
        raise ValueError(f"invalid prefer value {prefer!r}; expected 'pf' or 'of'")
    if dataset and prefer is not None:
        raise ValueError("--prefer cannot be used with --dataset")
    if prefer == "pf" and not pf_base:
        raise PirateFaceError("--prefer pf requires a Pirate Face API URL")
    if prefer == "of" and not of_base:
        raise OpenFaceError("--prefer of requires an OpenFace API URL")

    raw_spec = spec.strip()
    if not dataset and raw_spec.startswith(DATASET_REPO_PREFIX):
        raise ValueError(
            'model names can\'t start with "datasets/"; use --dataset to publish a dataset'
        )
    if dataset and raw_spec.startswith(DATASET_REPO_PREFIX):
        raw_spec = raw_spec[len(DATASET_REPO_PREFIX) :]

    p = paths or (daemon.paths if daemon is not None else get_paths())
    p.ensure_dirs()
    kp = keypair or load_keypair(p)
    hf_repo, rev_in = parse_hf_spec(raw_spec)
    manifest_repo = f"{DATASET_REPO_PREFIX}{hf_repo}" if dataset else hf_repo
    repo_type = "dataset" if dataset else "model"
    eff_hf_token = None if dataset else hf_token

    meta = await asyncio.to_thread(
        _fetch_hf_meta,
        hf_base,
        hf_repo,
        rev_in,
        repo_type=repo_type,
        hf_token=eff_hf_token,
        timeout=timeout,
        allow_loopback=allow_loopback,
    )
    commit = meta["sha"]
    ds_sel = None
    ds_size_cat: str | None = None
    safe_sibs: list[dict[str, Any]] = []
    skipped_unsafe: list[str] = []
    warnings: list[str] = []
    sib_sizes: dict[str, int] = {}
    if dataset:
        license_spdx, is_open_lic = check_hf_dataset_license(meta, repo=manifest_repo)
        if not is_open_lic and is_ours(kp.pubkey_hex, trusted_crawlers=trusted_crawlers):
            raise LicenseError(
                f"{manifest_repo} has a license that isn't on ShardBee's open list ({license_spdx}); "
                "only an independent publisher can publish it"
            )
        all_entries, sib_by_path = parse_hf_dataset_siblings(manifest_repo, meta.get("siblings"))
        ds_sel = select_dataset_files(
            manifest_repo, all_entries, max_bytes=DEFAULT_HF_MAX_DATASET_BYTES
        )
        ds_size_cat = extract_hf_size_category(meta)
        plan_dataset_event_budget(
            manifest_repo,
            ds_sel.selected,
            license_spdx=license_spdx,
            skipped_files=ds_sel.skipped_files,
            skipped_bytes=ds_sel.skipped_bytes,
            size_category=ds_size_cat,
            upstream_repo=hf_repo,
            revision=commit,
            trackers=[t for t in dict.fromkeys(trackers) if not is_openface_url(t)],
        )
        for rf, sz, _ in ds_sel.selected:
            sib_sizes[rf] = sz
            safe_sibs.append(sib_by_path[rf])
        existing = _load_existing_pin(
            p, kp.pubkey_hex, manifest_repo, commit, daemon=daemon, store=store
        )
    else:
        license_spdx = check_hf_license(meta)
        for s in meta.get("siblings") or []:
            rf = s.get("rfilename")
            if not isinstance(rf, str) or any(seg.startswith(".") for seg in rf.split("/")):
                continue
            try:
                safety.classify_file_role(rf)
            except safety.SafetyError:
                skipped_unsafe.append(rf)
                continue
            lfs = s.get("lfs") if isinstance(s.get("lfs"), dict) else None
            raw_size = lfs.get("size") if lfs is not None else None
            if raw_size is None:
                raw_size = s.get("size")
            size_int = (
                raw_size
                if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0
                else None
            )
            if (
                rf.lower().endswith(".npz")
                and size_int is not None
                and (size_int == 0 or size_int > safety.MAX_NPZ_BYTES)
            ):
                skipped_unsafe.append(rf)
                continue
            if size_int is not None:
                sib_sizes[rf] = size_int
            safe_sibs.append(s)
        if not safe_sibs:
            raise ValueError(f"{hf_repo}@{commit}: no safe allow-listed files to import")
        safe_sibs.sort(key=lambda s: torrent_order(s["rfilename"].split("/")))
        capped_sibs = []
        npz_count = 0
        for s in safe_sibs:
            rf = s["rfilename"]
            if rf.lower().endswith(".npz"):
                npz_count += 1
                if npz_count > MAX_HF_NPZ_FILES:
                    skipped_unsafe.append(rf)
                    continue
            capped_sibs.append(s)
        safe_sibs = capped_sibs

        existing = _load_existing_pin(p, kp.pubkey_hex, hf_repo, commit, daemon=daemon, store=store)
        if existing is not None and isinstance(existing[1], dict):
            pinned_paths = {
                str(f["path"])
                for f in (existing[1].get("files") or ())
                if isinstance(f, dict) and isinstance(f.get("path"), str)
            }
            kept_for_pin = []
            for s in safe_sibs:
                rf = s["rfilename"]
                if (
                    rf.lower().endswith((".npz", ".basalt", ".st"))
                    or safety.pinned_runtime_pack(rf) is not None
                ) and rf not in pinned_paths:
                    skipped_unsafe.append(rf)
                    continue
                kept_for_pin.append(s)
            safe_sibs = kept_for_pin
        for s in safe_sibs:
            lfs = s.get("lfs") if isinstance(s.get("lfs"), dict) else None
            safety.verify_pinned_pack_lfs_metadata(s["rfilename"], lfs)

    if not safe_sibs:
        raise ValueError(f"{hf_repo}@{commit}: no safe allow-listed files to import")
    safety.validate_path_set([s["rfilename"] for s in safe_sibs])
    for s in safe_sibs:
        rf = s["rfilename"]
        if sib_sizes.get(rf, 0) > HF_SINGLE_FILE_WARN_BYTES:
            msg = (
                f"{rf} is larger than 50 GB; this import can't resume, "
                "so a dropped connection means starting again"
            )
            warnings.append(msg)
            print(msg, file=sys.stderr)

    stage_tmp = Path(tempfile.mkdtemp(dir=p.data_dir, prefix=f"{APP_NAME}-import-"))
    try:
        retained: list[dict[str, Any]] = []
        safe_files: dict[str, tuple[int, str]] = {}
        roles: dict[str, str] = {}
        has_lfs = False
        for s in safe_sibs:
            rel, lfs = s["rfilename"], (s.get("lfs") if isinstance(s.get("lfs"), dict) else None)
            exp_sha = (lfs.get("sha256") or lfs.get("oid")) if lfs else None
            pin = None if dataset else safety.pinned_runtime_pack(rel)
            downloaded = await asyncio.to_thread(
                _download_hf_file,
                hf_base,
                hf_repo,
                commit,
                rel,
                stage_tmp / rel,
                repo_type=repo_type,
                exp_sha256=exp_sha,
                exp_blob_sha1=s.get("blobId") if isinstance(s.get("blobId"), str) else None,
                expected_size=(pin[0] if pin is not None else None),
                hf_token=eff_hf_token,
                timeout=timeout,
                allow_loopback=allow_loopback,
            )
            if dataset:
                try:
                    role = safety.validate_file_on_disk(stage_tmp, rel, asset_type="dataset")
                except safety.SafetyError as exc:
                    raise DatasetPolicyError(
                        "invalid_dataset_file",
                        f"{manifest_repo}/{rel} doesn't match its file type: {exc}",
                    ) from exc
            elif rel.lower().endswith(".npz"):
                try:
                    role = safety.validate_file_on_disk(stage_tmp, rel)
                except safety.SafetyError:
                    (stage_tmp / rel).unlink(missing_ok=True)
                    skipped_unsafe.append(rel)
                    continue
            else:
                role = safety.validate_file_on_disk(stage_tmp, rel)
            retained.append(s)
            safe_files[rel] = downloaded
            roles[rel] = role
            has_lfs = has_lfs or bool(exp_sha)

        safe_sibs = retained
        if not safe_sibs:
            raise ValueError(f"{hf_repo}@{commit}: no safe allow-listed files to import")
        rel_paths = [s["rfilename"] for s in safe_sibs]
        selected: (
            tuple[str, str, bytes, str, str, dict[str, str], dict[str, str], str, list[str], str]
            | None
        ) = None

        # 1. Existing revision pin takes precedence over PF / OpenFace / own.
        if existing is not None:
            pinned_btmh, pinned_body, pinned_raw = existing
            p_entry = primary_torrent_entry(pinned_body) if pinned_body is not None else None
            p_role = p_entry["role"] if p_entry is not None else None
            p_profile = p_entry["profile"] if p_entry is not None else None
            if prefer is not None and p_role is not None and p_role != prefer:
                raise PinConflictError(
                    f"{hf_repo}@{commit} is already pinned with role={p_role!r} "
                    f"(btmh={pinned_btmh}), conflicting with --prefer {prefer}"
                )
            p_origin_repo = (
                (pinned_body.get("hf_origin") or {}).get("repo")
                if isinstance(pinned_body, dict)
                else None
            ) or hf_repo
            of_rec: OpenFaceClient | None = None
            if pinned_raw is None:
                if p_role == "of" and of_base:
                    of_rec = OpenFaceClient(
                        of_base,
                        timeout=timeout,
                        allow_loopback=allow_loopback,
                        cache_dir=p.data_dir / "cache" / "openface",
                    )
                    with contextlib.suppress(
                        OpenFaceError, ValueError, safety.SafetyError, OSError
                    ):
                        pinned_raw = await asyncio.to_thread(of_rec.download_torrent, pinned_btmh)
                elif p_role == "pf" and pf_base:
                    vpf_rec = await asyncio.to_thread(
                        _find_verified_pf,
                        PirateFaceClient(pf_base, timeout=timeout, allow_loopback=allow_loopback),
                        hf_repo,
                        stage_tmp,
                        safe_files,
                        enforce_plen=enforce_profile_plen,
                    )
                    if vpf_rec is not None and vpf_rec.meta.btmh == pinned_btmh:
                        pinned_raw = vpf_rec.raw
                elif p_role == "own" and p_profile == PROFILE_PF_HYBRID:
                    eff_plen = (
                        piece_length(sum(sz for sz, _ in safe_files.values()))
                        if plen is None
                        else plen
                    )
                    hashed_rec = hash_sources_once(
                        from_folder(stage_tmp, [r.split("/") for r in rel_paths]),
                        eff_plen,
                        compute_sums=True,
                    )
                    rec_raw, _, _, rec_btmh = finalize_hybrid_torrent(
                        profile_torrent_name(PROFILE_PF_HYBRID, repo=p_origin_repo),
                        hashed_rec,
                        [],
                    )
                    if rec_btmh == pinned_btmh:
                        pinned_raw = rec_raw
            if pinned_raw is None or p_role is None or p_profile is None:
                raise PinConflictError(
                    f"{hf_repo}@{commit} is already pinned to {pinned_btmh} "
                    f"(role={p_role!r}), but exact .torrent metadata could not be recovered"
                )
            v_pin = verify_external_torrent(
                p_profile,
                p_origin_repo,
                pinned_raw,
                stage_tmp,
                safe_files,
                commit=commit,
                expected_btmh=pinned_btmh,
                require_identity_map=(p_role in ("of", "own")),
                enforce_profile_plen=(enforce_profile_plen and plen is None),
                extra_trackers=list((pinned_body or {}).get("trackers") or []),
                error_cls=PinConflictError,
            )
            if of_rec is not None:
                of_rec.cache_verified_torrent(v_pin.meta.btmh, pinned_raw)
            pin_trackers = list(dict.fromkeys([*v_pin.trackers, *trackers]))
            selected = (
                p_role,
                p_profile,
                v_pin.raw,
                v_pin.meta.btih,
                v_pin.meta.btmh,
                dict(v_pin.file_map),
                dict(v_pin.file_roots),
                v_pin.meta.name,
                pin_trackers,
                p_origin_repo,
            )

        # 2. Pirate Face (default order before OF, or forced via --prefer pf).
        if not dataset and selected is None and prefer in (None, "pf") and pf_base:
            vpf = await asyncio.to_thread(
                _find_verified_pf,
                PirateFaceClient(pf_base, timeout=timeout, allow_loopback=allow_loopback),
                hf_repo,
                stage_tmp,
                safe_files,
                enforce_plen=enforce_profile_plen,
            )
            if vpf is not None:
                selected = (
                    "pf",
                    PROFILE_PF_HYBRID,
                    vpf.raw,
                    vpf.meta.btih,
                    vpf.meta.btmh,
                    dict(vpf.file_map),
                    dict(vpf.file_roots),
                    vpf.meta.name,
                    list(dict.fromkeys([*vpf.trackers, *trackers])),
                    hf_repo,
                )
            elif prefer == "pf":
                raise PirateFaceError(
                    f"no verified Pirate Face torrent found for {hf_repo}@{commit}"
                )

        # 3. OpenFace (after PF in default order, or forced via --prefer of).
        if not dataset and selected is None and prefer in (None, "of") and of_base:
            of_client = OpenFaceClient(
                of_base,
                timeout=timeout,
                allow_loopback=allow_loopback,
                cache_dir=p.data_dir / "cache" / "openface",
            )
            vof, of_origin_repo, of_warn = await asyncio.to_thread(
                _find_verified_of,
                of_client,
                hf_repo,
                commit,
                stage_tmp,
                safe_files,
                enforce_plen=enforce_profile_plen,
                strict=(prefer == "of"),
            )
            if of_warn:
                warnings.append(of_warn)
            if vof is not None:
                selected = (
                    "of",
                    PROFILE_OF_CANONICAL,
                    vof.raw,
                    vof.meta.btih,
                    vof.meta.btmh,
                    dict(vof.file_map),
                    dict(vof.file_roots),
                    vof.meta.name,
                    list(dict.fromkeys([*vof.trackers, *trackers])),
                    of_origin_repo or hf_repo,
                )

        # 4. Fallback: build our own deterministic pf-hybrid-1 torrent.
        if selected is None:
            eff_plen = (
                piece_length(sum(sz for sz, _ in safe_files.values())) if plen is None else plen
            )
            hashed = hash_sources_once(
                from_folder(stage_tmp, [r.split("/") for r in rel_paths]),
                eff_plen,
                compute_sums=True,
            )
            t_name_own = profile_torrent_name(PROFILE_PF_HYBRID, repo=hf_repo)
            own_trackers = [t for t in dict.fromkeys(trackers) if not is_openface_url(t)]
            own_raw, _, own_btih, own_btmh = finalize_hybrid_torrent(
                t_name_own, hashed, own_trackers
            )
            selected = (
                "own",
                PROFILE_PF_HYBRID,
                own_raw,
                own_btih,
                own_btmh,
                {r: r for r in rel_paths},
                {r: hashed.file_roots[r].hex() for r in rel_paths if safe_files[r][0] > 0},
                t_name_own,
                own_trackers,
                hf_repo,
            )

        (
            role,
            profile,
            torrent_bytes,
            btih,
            btmh,
            file_map,
            file_roots,
            t_name,
            eff_trackers,
            origin_repo,
        ) = selected
        # D10/GG2/HH1: allow-list top-level torrent wrapper keys and filter openface.co trackers.
        eff_trackers = [t for t in dict.fromkeys(eff_trackers) if not is_openface_url(t)]
        torrent_bytes = sanitize_torrent_wrapper(
            torrent_bytes, trackers=eff_trackers if role == "own" else ()
        )

        body_ext: dict[str, Any] = {}
        if (
            existing is not None
            and isinstance(existing[1], dict)
            and isinstance(pinned_ext := existing[1].get("ext"), dict)
        ):
            for k in ("summary", "description"):
                if isinstance(pinned_ext.get(k), str) and pinned_ext[k].strip():
                    body_ext[k] = pinned_ext[k]
                    break

        auto_summary_added = False
        if existing is None and role == "own":
            extracted_summary = _extract_staged_readme_summary(stage_tmp, rel_paths)
            if extracted_summary:
                body_ext["summary"] = extracted_summary
                auto_summary_added = True

        t_entry: dict[str, Any] = {
            "btih": btih,
            "btmh": btmh,
            "profile": profile,
            "role": role,
        }
        if not dataset:
            t_entry["file_map"] = file_map
        hf_origin_obj: dict[str, Any] = {
            "repo": origin_repo,
            "commit": commit,
            "upstream_digest_alg": "sha256" if has_lfs else "git-sha1",
        }
        if dataset:
            hf_origin_obj["repo_type"] = "dataset"
        body: dict[str, Any] = {
            "schema": DATASET_MANIFEST_SCHEMA if dataset else MANIFEST_SCHEMA,
            "repo": manifest_repo,
            "revision": commit,
            "files": [
                {
                    "path": r,
                    "size": safe_files[r][0],
                    "sha256": safe_files[r][1],
                    "role": roles[r],
                    **(
                        {"pieces_root": file_roots[r]}
                        if safe_files[r][0] > 0 and r in file_roots
                        else {}
                    ),
                }
                for r in rel_paths
            ],
            "torrents": [t_entry],
            "torrent_file": make_torrent_file_entry(torrent_bytes),
            "web_seeds": [],
            "trackers": eff_trackers,
            "license": license_spdx,
            "hf_origin": hf_origin_obj,
            "ext": body_ext,
        }
        if dataset and ds_sel is not None:
            ds_obj: dict[str, Any] = {
                "skipped": {"files": ds_sel.skipped_files, "bytes": ds_sel.skipped_bytes}
            }
            if ds_size_cat:
                ds_obj["size_category"] = ds_size_cat
            body["dataset"] = ds_obj
        enforce_plen_eff = enforce_profile_plen and plen is None
        if dataset:
            manifest_ev = fit_dataset_manifest_event(
                kp, body, created_at=created_at, drop_auto_summary=auto_summary_added
            )
        else:
            manifest_ev = build_manifest_event(kp, body, created_at=created_at)
            if (
                auto_summary_added
                and serialized_event_bytes(manifest_ev) > MANIFEST_MAX_EVENT_BYTES
            ):
                body["ext"].pop("summary", None)
                manifest_ev = build_manifest_event(kp, body, created_at=created_at)
        verify_manifest_event(
            manifest_ev, torrent_bytes=torrent_bytes, enforce_profile_plen=enforce_plen_eff
        )
        # Verify no conflicting revision pin exists before moving staged files into torrents_dir.
        with open_store(p.db_path, daemon=daemon, store=store) as chk_store:
            pin_now = chk_store.get_revision_pin_info(kp.pubkey_hex, manifest_repo, commit)
            if pin_now is not None and (pin_now[0] != btmh or not pin_now[1]):
                raise PinConflictError(
                    f"{manifest_repo}@{commit} is already pinned to {pin_now[0]} (cannot stage {btmh})"
                )
            existing_rt = chk_store.get_refs_and_tags(kp.pubkey_hex, manifest_repo)

        existing_refs, existing_tags = (
            (dict(existing_rt[0]), dict(existing_rt[1])) if existing_rt else ({}, {})
        )
        is_explicit_commit = bool(_HEX40.match(rev_in))
        refs_ev: Event | None
        if is_explicit_commit:
            # Never auto-publish `main` for an explicit historical commit or when remote head is unknown (#23).
            upstream_main_sha: str | None = None
            if "main" not in existing_refs:
                with contextlib.suppress(Exception):
                    main_meta = await asyncio.to_thread(
                        _fetch_hf_meta,
                        hf_base,
                        hf_repo,
                        "main",
                        repo_type=repo_type,
                        hf_token=eff_hf_token,
                        timeout=timeout,
                        allow_loopback=allow_loopback,
                    )
                    upstream_main_sha = str(main_meta.get("sha") or "") or None
            if "main" in existing_refs or upstream_main_sha != commit:
                refs_ev = None
            else:
                existing_refs["main"] = commit
                refs_ev = build_refs_event(
                    kp,
                    manifest_repo,
                    existing_refs,
                    tags_map=existing_tags or None,
                    created_at=created_at,
                    asset_type=repo_type,
                )
        else:
            ref_key = "main" if rev_in == "main" else rev_in
            existing_refs[ref_key] = commit
            refs_ev = build_refs_event(
                kp,
                manifest_repo,
                existing_refs,
                tags_map=existing_tags or None,
                created_at=created_at,
                asset_type=repo_type,
            )
        nip35_ev = None if dataset else build_nip35_event(kp, body, created_at=created_at)

        seed_root: Path | None = None
        if stage_into_daemon:
            seed_root = p.torrents_dir / btmh
            for hf_rel, tor_rel in file_map.items():
                dst = seed_root / t_name / tor_rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                os.replace(stage_tmp / hf_rel, dst)

        relay_results = await persist_and_seed_release(
            paths=p,
            pubkey=kp.pubkey_hex,
            repo=manifest_repo,
            body=body,
            torrent_bytes=torrent_bytes,
            manifest_ev=manifest_ev,
            refs_ev=refs_ev,
            nip35_ev=nip35_ev,
            save_path=seed_root,
            pin=True,
            relays=relays,
            daemon=daemon,
            store=store,
            enforce_profile_plen=enforce_plen_eff,
            allow_loopback=allow_loopback,
            notify_daemon=notify_daemon,
            bind_local_alias=None if dataset else hf_repo,
        )
        return ImportResult(
            manifest_repo,
            commit,
            license_spdx,
            role,
            btih,
            btmh,
            manifest_ev,
            refs_ev,
            nip35_ev,
            torrent_bytes,
            file_map,
            tuple(skipped_unsafe),
            tuple(warnings),
            relay_results,
            profile=profile,
        )
    finally:
        shutil.rmtree(stage_tmp, ignore_errors=True)
