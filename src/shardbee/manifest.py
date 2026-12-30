"""RFC 8785 integer-only JCS, signed Kind A/B/2003 manifests, verification, and offline bundles (D3/D4/F3/F8/F12)."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.constants import (
    BUNDLE_DIRNAME,
    BUNDLE_MANIFEST_FILE,
    BUNDLE_TORRENT_FILE,
    DATASET_MANIFEST_SCHEMA,
    DATASET_REFS_SCHEMA,
    DATASET_REPO_PREFIX,
    DEFAULT_HF_MAX_DATASET_BYTES,
    HF_SELECTED_EXT_SOURCE,
    INLINE_TORRENT_MAX_BYTES,
    KIND_MANIFEST,
    KIND_NIP35_TORRENT,
    KIND_REFS,
    MANIFEST_MAX_EVENT_BYTES,
    MANIFEST_SCHEMA,
    NOSTR_HUB_TAG,
    PROFILE_EXT_BTV1,
    PROFILE_NATIVE,
    PROFILE_OF_CANONICAL,
    PROFILE_PF_HYBRID,
    REFS_SCHEMA,
    ROLE_EXT,
    SCHEMA_EXT_BTV1,
)
from shardbee.licenses import normalize_license
from shardbee.nostr.event import Event, get_d_tag, sign_event, verify_event
from shardbee.nostr.keys import KeyPair
from shardbee.summaries import SUMMARY_MAX_CHARS
from shardbee.torrent.of_canonical import check_of_layout
from shardbee.torrent.profile import (
    BuiltTorrent,
    TorrentMeta,
    finalize_hybrid_torrent,
    from_folder,
    hash_sources_once,
    parse_torrent,
    piece_length,
    profile_piece_length,
    profile_torrent_name,
    torrent_order,
)

_HEX40, _HEX64, _HF_SEG = (
    re.compile(r"^[0-9a-f]{40}\Z"),
    re.compile(r"^[0-9a-f]{64}\Z"),
    re.compile(r"^[A-Za-z0-9._-]+\Z"),
)
_MAX_SAFE_INT, _MAX_JSON_DEPTH = (1 << 53) - 1, 32
MAX_MANIFEST_TRACKERS = 64
MAX_MANIFEST_WEB_SEEDS = 32
MAX_MANIFEST_TORRENT_URLS = 16
MAX_MANIFEST_URL_LEN = 1024
REVISION_ALLOWLIST_BY_SCHEMA: dict[str, tuple[str, ...]] = {
    MANIFEST_SCHEMA: (
        "schema",
        "repo",
        "parent_revision",
        "files",
        "license",
        "base_model",
        "hf_origin",
        "ext",
    ),
    DATASET_MANIFEST_SCHEMA: (
        "schema",
        "repo",
        "parent_revision",
        "files",
        "license",
        "hf_origin",
        "dataset",
        "ext",
    ),
}
DATASET_SIZE_CATEGORIES: frozenset[str] = frozenset(
    {
        "n<1K",
        "1K<n<10K",
        "10K<n<100K",
        "100K<n<1M",
        "1M<n<10M",
        "10M<n<100M",
        "100M<n<1B",
        "1B<n<10B",
        "10B<n<100B",
        "100B<n<1T",
        "n>1T",
    }
)
MAX_DATASET_SKIPPED_FILES = 20_000


class ManifestError(ValueError):
    """Raised when a manifest, refs event, or offline bundle fails verification."""


class PinConflictError(ManifestError):
    """Raised when a replacement Kind A event attempts to change a pinned revision, btmh, or release type."""


class UnsupportedReleaseKindError(ManifestError):
    """Raised when a hybrid-only operation (pull, HF proxy, bounty) is invoked on an ext-btv1-1 release."""


class DatasetPolicyError(ManifestError):
    """Raised when a dataset fails size, file-policy, coverage, validation, or event-size gates."""

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason


@dataclass(frozen=True)
class DatasetFileSelection:
    selected: tuple[tuple[str, int, str], ...]
    included_bytes: int
    skipped_files: int
    skipped_bytes: int
    total_all_bytes: int


def select_dataset_files(
    repo: str, entries: Sequence[tuple[str, int]], *, max_bytes: int = DEFAULT_HF_MAX_DATASET_BYTES
) -> DatasetFileSelection:
    """Shared dataset file selector for crawler, local HF import, and native publish."""
    cap = (
        min(int(max_bytes), DEFAULT_HF_MAX_DATASET_BYTES)
        if max_bytes > 0
        else DEFAULT_HF_MAX_DATASET_BYTES
    )
    total_all = sum(int(sz) for _, sz in entries)
    if total_all > cap:
        raise DatasetPolicyError(
            "exceeds_max_dataset_size",
            f"{repo} total size {total_all} exceeds the {cap}-byte dataset cap",
        )
    selected: list[tuple[str, int, str]] = []
    seen: set[str] = set()
    sk_files = sk_bytes = 0
    for path, raw_sz in entries:
        sz = int(raw_sz)
        if safety.is_hidden_path(path) or path in seen:
            continue
        seen.add(path)
        try:
            role = (
                None if _contains_openface_text(path) else safety.classify_dataset_file_role(path)
            )
        except safety.SafetyError:
            role = None
        max_sz = safety.dataset_file_max_bytes(path, role) if role is not None else None
        if role is None or (role == "data" and sz == 0) or (max_sz is not None and sz > max_sz):
            sk_files += 1
            sk_bytes += sz
            continue
        selected.append((path, sz, role))
    if sk_files > MAX_DATASET_SKIPPED_FILES:
        raise DatasetPolicyError(
            "too_many_files", f"{repo} has too many skipped files ({sk_files})"
        )
    if not any(r == "data" for _, _, r in selected):
        raise DatasetPolicyError("unsupported_files", f"{repo} has no supported data files")
    included = sum(sz for _, sz, _ in selected)
    non_dot = included + sk_bytes
    if included * 10 < non_dot * 9:
        pct = (included * 100) // non_dot
        raise DatasetPolicyError(
            "unsupported_files",
            f"{repo}: supported files cover only {pct}% of its data; at least 90% is required",
        )
    safety.validate_path_set([p for p, _, _ in selected])
    selected.sort(key=lambda item: torrent_order(item[0].split("/")))
    return DatasetFileSelection(tuple(selected), included, sk_files, sk_bytes, total_all)


def parse_hf_dataset_siblings(
    repo: str, raw_siblings: Any
) -> tuple[list[tuple[str, int]], dict[str, dict[str, Any]]]:
    """Extract (rfilename, size) pairs and raw sibling lookup from an HF ?blobs=true listing."""
    if not isinstance(raw_siblings, list) or not raw_siblings:
        raise DatasetPolicyError("unsupported_files", f"{repo} has no supported data files")
    all_entries: list[tuple[str, int]] = []
    sib_by_path: dict[str, dict[str, Any]] = {}
    for item in raw_siblings:
        if (
            not isinstance(item, dict)
            or not isinstance(rfn := item.get("rfilename"), str)
            or not rfn
        ):
            continue
        lfs = item.get("lfs") if isinstance(item.get("lfs"), dict) else None
        raw_size = lfs.get("size") if lfs is not None else None
        if raw_size is None:
            raw_size = item.get("size")
        if isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0:
            raise DatasetPolicyError(
                "missing_file_size",
                f"{repo}/{rfn} missing integer byte size in ?blobs=true response",
            )
        all_entries.append((rfn, int(raw_size)))
        sib_by_path.setdefault(rfn, item)
    return all_entries, sib_by_path


def extract_hf_size_category(meta: Mapping[str, Any] | None) -> str | None:
    """Extract canonical HF size_categories bucket when present and allowlisted."""
    if not isinstance(meta, Mapping):
        return None
    for t in meta.get("tags") or () if isinstance(meta.get("tags"), list) else ():
        if isinstance(t, str) and t.startswith("size_categories:"):
            cand = t.split(":", 1)[1].strip()
            if cand in DATASET_SIZE_CATEGORIES:
                return cand
    card = meta.get("cardData")
    sc = card.get("size_categories") if isinstance(card, Mapping) else None
    vals = (
        [sc] if isinstance(sc, str) else (list(sc) if isinstance(sc, list) and len(sc) == 1 else [])
    )
    for v in vals:
        if isinstance(v, str) and v.strip() in DATASET_SIZE_CATEGORIES:
            return v.strip()
    return None


def estimate_dataset_event_bytes(
    repo: str,
    files: Sequence[tuple[str, int, str]],
    *,
    license_spdx: str,
    skipped_files: int = 0,
    skipped_bytes: int = 0,
    size_category: str | None = None,
    upstream_repo: str | None = None,
    revision: str = "0" * 40,
    parent_revision: str | None = None,
    trackers: Sequence[str] = (),
    web_seeds: Sequence[str] = (),
    torrent_urls: Sequence[str] = (),
    ext: Mapping[str, Any] | None = None,
    include_inline_torrent: bool = True,
    include_summary: bool = True,
) -> int:
    """Build a complete placeholder Kind 33003 dataset event and return its serialized UTF-8 bytes."""
    h64, h40 = "0" * 64, "0" * 40
    tf: dict[str, Any] = {"sha256": h64, "urls": list(torrent_urls)}
    if include_inline_torrent:
        tf["inline_b64"] = "A" * (((INLINE_TORRENT_MAX_BYTES + 2) // 3) * 4)
    ext_p = dict(ext or {})
    if include_summary and len(str(ext_p.get("summary") or "")) < SUMMARY_MAX_CHARS:
        ext_p["summary"] = "s" * SUMMARY_MAX_CHARS
    ds_obj: dict[str, Any] = {"skipped": {"files": int(skipped_files), "bytes": int(skipped_bytes)}}
    if size_category:
        ds_obj["size_category"] = size_category
    body: dict[str, Any] = {
        "schema": DATASET_MANIFEST_SCHEMA,
        "repo": repo,
        "revision": revision,
        "files": [
            {
                "path": p,
                "size": int(sz),
                "sha256": h64,
                "role": r,
                **({"pieces_root": h64} if sz > 0 else {}),
            }
            for p, sz, r in files
        ],
        "torrents": [
            {
                "btih": h40,
                "btmh": h64,
                "profile": PROFILE_PF_HYBRID if upstream_repo else PROFILE_NATIVE,
                "role": "own",
            }
        ],
        "torrent_file": tf,
        "web_seeds": list(web_seeds),
        "trackers": list(trackers),
        "license": license_spdx,
        "dataset": ds_obj,
        "ext": ext_p,
    }
    if parent_revision is not None:
        body["parent_revision"] = parent_revision
    tags = [
        ["d", f"{repo}@{revision}"],
        ["t", NOSTR_HUB_TAG],
        ["t", f"repo:{repo}"],
        ["rev", revision],
        ["license", license_spdx],
        ["x", h40],
        ["i", f"btmh:{h64}"],
    ]
    if upstream_repo:
        body["hf_origin"] = {
            "repo": upstream_repo,
            "repo_type": "dataset",
            "commit": revision,
            "upstream_digest_alg": "git-sha1",
        }
        tags.extend((["hf", upstream_repo, revision], ["t", f"hf:{upstream_repo}"]))
    ev = {
        "id": h64,
        "pubkey": h64,
        "created_at": 1_790_000_000,
        "kind": KIND_MANIFEST,
        "tags": tags,
        "content": jcs_canonicalize(body),
        "sig": "0" * 128,
    }
    return len(json.dumps(ev, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def plan_dataset_event_budget(
    repo: str, files: Sequence[tuple[str, int, str]], *, include_summary: bool = True, **kwargs: Any
) -> tuple[bool, bool]:
    """Pre-transfer size gate: drop inline torrent, then auto summary, else refuse with too_many_files."""
    attempts = (
        [(True, True), (False, True), (False, False)]
        if include_summary
        else [(True, False), (False, False)]
    )
    last_n = 0
    for inc_inl, inc_sum in attempts:
        last_n = estimate_dataset_event_bytes(
            repo, files, include_inline_torrent=inc_inl, include_summary=inc_sum, **kwargs
        )
        if last_n <= MANIFEST_MAX_EVENT_BYTES:
            return inc_inl, inc_sum
    raise DatasetPolicyError(
        "too_many_files",
        f"{repo} has too many files: its signed listing would be {last_n} bytes, over the {MANIFEST_MAX_EVENT_BYTES}-byte limit",
    )


def fit_dataset_manifest_event(
    keypair: KeyPair,
    body: dict[str, Any],
    *,
    created_at: int | None = None,
    drop_auto_summary: bool = False,
) -> Event:
    """Sign dataset Kind 33003, dropping inline_b64 then auto summary if over 240 KiB, else refuse."""
    ev = build_manifest_event(keypair, body, created_at=created_at)
    if serialized_event_bytes(ev) > MANIFEST_MAX_EVENT_BYTES and "inline_b64" in body.get(
        "torrent_file", {}
    ):
        body["torrent_file"].pop("inline_b64", None)
        ev = build_manifest_event(keypair, body, created_at=created_at)
    if (
        serialized_event_bytes(ev) > MANIFEST_MAX_EVENT_BYTES
        and drop_auto_summary
        and isinstance(body.get("ext"), dict)
        and "summary" in body["ext"]
    ):
        body["ext"].pop("summary", None)
        ev = build_manifest_event(keypair, body, created_at=created_at)
    if (ev_n := serialized_event_bytes(ev)) > MANIFEST_MAX_EVENT_BYTES:
        raise DatasetPolicyError(
            "too_many_files",
            f"{body['repo']} has too many files: its signed listing would be {ev_n} bytes, over the {MANIFEST_MAX_EVENT_BYTES}-byte limit",
        )
    return ev


def is_ext_btv1_manifest(body: dict[str, Any]) -> bool:
    """Return True iff body is an external BitTorrent v1 (ext-btv1-1) manifest."""
    return isinstance(body, dict) and body.get("schema") == SCHEMA_EXT_BTV1


def manifest_asset_type(body: Mapping[str, Any] | None) -> str:
    """Return 'dataset' iff schema is DATASET_MANIFEST_SCHEMA, else 'model' (D1)."""
    if isinstance(body, Mapping) and body.get("schema") == DATASET_MANIFEST_SCHEMA:
        return "dataset"
    return "model"


_DS_LOAD_FMT: dict[str, tuple[str, str]] = {
    ".parquet": ("parquet", ""),
    ".jsonl": ("json", ""),
    ".ndjson": ("json", ""),
    ".json": ("json", ""),
    ".csv": ("csv", ""),
    ".tsv": ("csv", ', sep="\\t"'),
    ".arrow": ("arrow", ""),
}


def dataset_loading_call(
    files: Iterable[Mapping[str, Any]], folder: str | Path = "SNAPSHOT_FOLDER"
) -> str | None:
    """Return a load_dataset(...) call when >= 90% of data bytes share one uncollided extension."""
    ext_bytes: dict[str, int] = {}
    non_data_exts: set[str] = set()
    for mf in files:
        if isinstance(mf, Mapping):
            ext = Path(str(mf.get("path", "")).lower()).suffix
            if mf.get("role") == "data":
                ext_bytes[ext] = ext_bytes.get(ext, 0) + max(0, int(mf.get("size") or 0))
            elif ext:
                non_data_exts.add(ext)
    total = sum(ext_bytes.values())
    if total <= 0:
        return None
    top_ext, top_b = max(ext_bytes.items(), key=lambda kv: kv[1])
    if top_b * 10 < total * 9 or top_ext in non_data_exts or top_ext not in _DS_LOAD_FMT:
        return None
    fmt, extra = _DS_LOAD_FMT[top_ext]
    return f'load_dataset("{fmt}", data_files="{folder}/**/*{top_ext}"{extra})'


def classify_manifest_path(body: Mapping[str, Any] | None, path: str) -> str:
    """Classify a file path according to the manifest's schema-selected asset type."""
    if manifest_asset_type(body) == "dataset":
        return safety.classify_dataset_file_role(path)
    if isinstance(body, dict) and is_ext_btv1_manifest(body):
        return safety.classify_ext_v1_file_role(path)
    return safety.classify_file_role(path)


def manifest_release_kind(body: dict[str, Any]) -> str:
    """Return closed-set release kind: 'ext_btv1', 'bridged', or 'native'."""
    if is_ext_btv1_manifest(body):
        return "ext_btv1"
    if body.get("hf_origin") is not None:
        return "bridged"
    return "native"


def is_selected_hf_manifest(body: Mapping[str, Any] | None) -> bool:
    """Return True iff *body* is a signed selective HF model manifest."""
    if not isinstance(body, Mapping) or manifest_asset_type(body) != "model" or is_ext_btv1_manifest(body):
        return False
    hf, ext = body.get("hf_origin"), body.get("ext")
    if not (isinstance(hf, Mapping) and hf.get("repo") and isinstance(ext, Mapping)):
        return False
    if ext.get("source") != HF_SELECTED_EXT_SOURCE:
        return False
    torrents = body.get("torrents")
    if not isinstance(torrents, list) or not torrents or not isinstance(torrents[0], Mapping):
        return False
    return torrents[0].get("role") == "own" and torrents[0].get("profile") == PROFILE_PF_HYBRID


def hf_release_matches_selection(
    manifest_body: Mapping[str, Any], *, selected_paths: Sequence[str] | None
) -> bool:
    """Compare selected mode and exact path set against a stored signed manifest."""
    stored_selected = is_selected_hf_manifest(manifest_body)
    want_selected = selected_paths is not None
    if stored_selected != want_selected:
        return False
    if not want_selected:
        return True
    raw_files = manifest_body.get("files")
    if not isinstance(raw_files, list):
        return False
    stored_paths = sorted(
        str(f["path"]) for f in raw_files if isinstance(f, Mapping) and isinstance(f.get("path"), str)
    )
    return len(stored_paths) == len(raw_files) and stored_paths == sorted(selected_paths)


def serialized_event_bytes(ev: Event) -> int:
    """Return compact UTF-8 serialized JSON byte length matching relay write_policy.py."""
    return len(json.dumps(ev.to_dict(), separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _jcs_str(s: str) -> str:
    if any(0xD800 <= ord(c) <= 0xDFFF for c in s):
        raise ValueError("lone surrogate in JCS string")
    return json.dumps(s, ensure_ascii=False)


def jcs_canonicalize(obj: Any, *, _depth: int = 0) -> str:
    """RFC 8785 integer-only JCS (integers within +-(2^53-1), no floats, bounded nesting depth)."""
    if _depth > _MAX_JSON_DEPTH:
        raise ValueError("JSON nesting depth limit exceeded")
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        if abs(obj) > _MAX_SAFE_INT:
            raise ValueError(f"integer outside IEEE-754 safe range: {obj}")
        return str(obj)
    if isinstance(obj, float):
        raise TypeError("floats are forbidden in canonical manifest JSON")
    if isinstance(obj, str):
        return _jcs_str(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(x, _depth=_depth + 1) for x in obj) + "]"
    if isinstance(obj, dict):
        if not all(isinstance(k, str) for k in obj.keys()):
            raise TypeError("JCS object keys must be strings")
        return (
            "{"
            + ",".join(
                f"{_jcs_str(k)}:{jcs_canonicalize(obj[k], _depth=_depth + 1)}"
                for k in sorted(obj, key=lambda s: s.encode("utf-16-be"))
            )
            + "}"
        )
    raise TypeError(f"unsupported JCS type: {type(obj).__name__}")


def jcs_bytes(obj: Any) -> bytes:
    return jcs_canonicalize(obj).encode("utf-8")


def _parse_canonical_json(raw: str) -> dict[str, Any]:
    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ManifestError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        body = json.loads(raw, object_pairs_hook=_no_dupes)
        if not isinstance(body, dict) or raw != jcs_canonicalize(body):
            raise ManifestError("event content is not canonical RFC 8785 JCS")
        return body
    except ManifestError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError, RecursionError) as exc:
        raise ManifestError(f"invalid canonical JSON: {exc}") from exc


def sort_manifest_files(files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(files, key=lambda f: torrent_order(f["path"].split("/")))


def derive_native_revision(body: dict[str, Any]) -> str:
    allow = REVISION_ALLOWLIST_BY_SCHEMA.get(body.get("schema"))  # type: ignore[arg-type]
    if allow is None:
        raise ManifestError(f"unsupported manifest schema: {body.get('schema')!r}")
    if any(k in body and body[k] is None for k in allow):
        raise ManifestError(
            "JSON null is forbidden for revision allow-list fields; omit absent fields"
        )
    proj = {
        k: (sort_manifest_files(body["files"]) if k == "files" else body[k])
        for k in allow
        if k in body
    }
    return hashlib.sha256(jcs_bytes(proj)).hexdigest()[:40]


def make_torrent_file_entry(torrent_bytes: bytes, urls: list[str] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "sha256": hashlib.sha256(torrent_bytes).hexdigest(),
        "urls": list(urls or []),
    }
    if len(torrent_bytes) <= INLINE_TORRENT_MAX_BYTES:
        entry["inline_b64"] = base64.b64encode(torrent_bytes).decode("ascii")
    return entry


def build_manifest_event(
    keypair: KeyPair,
    body: dict[str, Any],
    *,
    created_at: int | None = None,
    aux_rand: bytes | None = None,
) -> Event:
    repo, rev = body["repo"], body["revision"]
    is_ext_v1 = is_ext_btv1_manifest(body)
    tags = [
        ["d", f"{repo}@{rev}"],
        ["t", NOSTR_HUB_TAG],
        ["t", f"repo:{repo}"],
        ["rev", rev],
        ["license", body["license"]],
    ]
    for t in body.get("torrents", []):
        tags.append(["x", t["btih"]])
        if not is_ext_v1 and t.get("btmh"):
            tags.append(["i", f"btmh:{t['btmh']}"])
    if not is_ext_v1 and isinstance(hf := body.get("hf_origin"), dict) and hf.get("repo"):
        tags.extend((["hf", hf["repo"], hf.get("commit", rev)], ["t", f"hf:{hf['repo']}"]))
    return sign_event(
        keypair,
        KIND_MANIFEST,
        jcs_canonicalize(body),
        tags,
        created_at=created_at,
        aux_rand=aux_rand,
    )


def _contains_openface_text(val: str) -> bool:
    return safety.is_openface_url(val) or "openface.co" in val.lower()


def _validate_str_list(raw: Any, field: str, *, max_items: int, max_len: int) -> list[str]:
    if not isinstance(raw, list):
        raise ManifestError(f"{field} must be a list of strings")
    if len(raw) > max_items:
        raise ManifestError(f"{field} exceeds maximum of {max_items} entries")
    for item in raw:
        if not isinstance(item, str) or len(item) > max_len:
            raise ManifestError(f"{field} entries must be strings of at most {max_len} chars")
    return raw


def build_ext_v1_manifest(
    keypair: KeyPair,
    *,
    repo: str,
    btih: str,
    license_spdx: str | None = None,
    files: list[dict[str, Any]] | None = None,
    trackers: list[str] | None = None,
    ext: dict[str, Any] | None = None,
    created_at: int | None = None,
    aux_rand: bytes | None = None,
) -> tuple[Event, dict[str, Any]]:
    """Build, validate, and sign a Kind 33003 external BitTorrent v1 (ext-btv1-1) manifest."""
    if not isinstance(repo, str) or not repo or _contains_openface_text(repo):
        raise ManifestError(f"invalid repo for ext-btv1-1 manifest: {repo!r}")
    if repo.startswith(DATASET_REPO_PREFIX):
        raise ManifestError(
            'model names can\'t start with "datasets/"; use --dataset to publish a dataset'
        )
    safety.validate_rel_path(repo)
    norm_btih = btih.strip().lower() if isinstance(btih, str) else ""
    if not _HEX40.match(norm_btih):
        raise ManifestError(f"invalid 40-hex btih: {btih!r}")
    if license_spdx is not None and not isinstance(license_spdx, str):
        raise ManifestError("license must be a string for ext-btv1-1 manifest")
    try:
        eff_license = normalize_license(license_spdx, reject_openface=True)
    except ValueError as exc:
        raise ManifestError(str(exc)) from exc

    clean_files: list[dict[str, Any]] = []
    if files:
        raw_paths: list[str] = []
        for f in files:
            if not isinstance(f, dict) or not isinstance(p := f.get("path"), str):
                raise ManifestError("ext-btv1-1 file entry must have string path")
            if "sha256" in f or "pieces_root" in f:
                raise ManifestError(
                    "ext-btv1-1 file entries must not include sha256 or pieces_root"
                )
            sz = f.get("size")
            if isinstance(sz, bool) or not isinstance(sz, int) or sz < 0:
                raise ManifestError(f"invalid file size for {p!r}")
            role = safety.classify_ext_v1_file_role(p)
            if f.get("role") is not None and f.get("role") != role:
                raise ManifestError(f"role mismatch for {p!r}: {f.get('role')!r} != {role!r}")
            raw_paths.append(p)
            clean_files.append({"path": p, "size": sz, "role": role})
        safety.validate_path_set(raw_paths)
        clean_files = sort_manifest_files(clean_files)

    clean_trackers: list[str] = []
    seen_tr: set[str] = set()
    for tr in trackers or ():
        if not isinstance(tr, str):
            raise ManifestError("tracker entry must be a string")
        t = tr.strip()
        if not t or _contains_openface_text(t):
            continue
        if t not in seen_tr:
            seen_tr.add(t)
            clean_trackers.append(t)

    ext_dict = dict(ext or {})
    for k, v in ext_dict.items():
        if isinstance(v, str) and _contains_openface_text(v):
            raise ManifestError(f"disallowed host in ext.{k}")

    body: dict[str, Any] = {
        "schema": SCHEMA_EXT_BTV1,
        "repo": repo,
        "revision": norm_btih,
        "files": clean_files,
        "torrents": [
            {
                "btih": norm_btih,
                "profile": PROFILE_EXT_BTV1,
                "role": ROLE_EXT,
            }
        ],
        "trackers": clean_trackers,
        "license": eff_license,
        "ext": ext_dict,
    }
    ev = build_manifest_event(keypair, body, created_at=created_at, aux_rand=aux_rand)
    ev_size = serialized_event_bytes(ev)
    if ev_size > MANIFEST_MAX_EVENT_BYTES:
        raise ManifestError(
            f"serialized ext-btv1-1 manifest exceeds {MANIFEST_MAX_EVENT_BYTES} byte cap ({ev_size} bytes)"
        )
    verify_manifest_event(ev, expected_pubkey=keypair.pubkey_hex)
    return ev, body


def build_native_release(
    keypair: KeyPair,
    root: Path | str,
    repo: str,
    license_spdx: str | None = None,
    *,
    paths: list[str] | None = None,
    parent_revision: str | None = None,
    base_model: str | None = None,
    web_seeds: list[str] | None = None,
    trackers: list[str] | None = None,
    torrent_urls: list[str] | None = None,
    ext: dict[str, Any] | None = None,
    plen: int | None = None,
    created_at: int | None = None,
    asset_type: str = "model",
    skipped_files: int = 0,
    skipped_bytes: int = 0,
    size_category: str | None = None,
) -> tuple[Event, dict[str, Any], BuiltTorrent]:
    """One-pass safety validate, hash, allow-list revision derive, torrent finalize, and Kind A sign (F16)."""
    if asset_type not in ("model", "dataset"):
        raise ManifestError(f"unsupported asset_type: {asset_type!r}")
    is_ds = asset_type == "dataset"
    if is_ds:
        if base_model:
            raise ValueError("base_model doesn't apply to datasets")
        segs = safety.validate_rel_path(repo)
        if not repo.startswith(DATASET_REPO_PREFIX) or len(segs) not in (2, 3):
            raise ManifestError(
                f"dataset repo must be datasets/<slug> or datasets/<org>/<name>: {repo!r}"
            )
    elif isinstance(repo, str) and repo.startswith(DATASET_REPO_PREFIX):
        raise ManifestError(
            'model names can\'t start with "datasets/"; use --dataset to publish a dataset'
        )
    if license_spdx is not None and not isinstance(license_spdx, str):
        raise ManifestError("license must be a string for native release")
    try:
        eff_license = normalize_license(license_spdx, reject_openface=True)
    except ValueError as exc:
        raise ManifestError(str(exc)) from exc
    if license_spdx is not None and license_spdx.strip():
        eff_license = license_spdx.strip()  # signed as typed: keeps native revisions stable
    root_p = Path(root)
    if paths is not None:
        raw_paths = paths
    else:
        raw_paths = []
        for d, dirnames, names in root_p.walk(follow_symlinks=False):
            is_top = d == root_p
            rel_dir = "" if is_top else "/".join(d.relative_to(root_p).parts)
            dirnames[:] = [
                dn
                for dn in dirnames
                if not safety.is_hidden_path(f"{rel_dir}/{dn}" if rel_dir else dn)
            ]
            for f in names:
                rel_f = f"{rel_dir}/{f}" if rel_dir else f
                if safety.is_hidden_path(rel_f):
                    continue
                raw_paths.append(rel_f)
    rel_paths = sorted(
        raw_paths,
        key=lambda p: torrent_order(p.split("/")),
    )
    safety.validate_path_set(rel_paths)
    if is_ds:
        roles: dict[str, str] = {}
        for p in rel_paths:
            try:
                roles[p] = safety.validate_file_on_disk(root_p, p, asset_type="dataset")
            except safety.SafetyError as exc:
                raise DatasetPolicyError(
                    "invalid_dataset_file", f"{repo}/{p} doesn't match its file type: {exc}"
                ) from exc
    else:
        roles = {p: safety.validate_file_on_disk(root_p, p) for p in rel_paths}
    eff_plen = (
        piece_length(sum((root_p / p).stat().st_size for p in rel_paths)) if plen is None else plen
    )
    hashed = hash_sources_once(
        from_folder(root_p, [p.split("/") for p in rel_paths]), eff_plen, compute_sums=True
    )
    file_entries = [
        {
            "path": p,
            "size": hashed.file_sizes[p],
            "sha256": hashed.file_hashes[p],
            "role": roles[p],
            **({"pieces_root": hashed.file_roots[p].hex()} if hashed.file_sizes[p] > 0 else {}),
        }
        for p in rel_paths
    ]
    draft: dict[str, Any] = {
        "schema": DATASET_MANIFEST_SCHEMA if is_ds else MANIFEST_SCHEMA,
        "repo": repo,
        "files": file_entries,
        "license": eff_license,
        "ext": dict(ext or {}),
    }
    if is_ds:
        ds_meta: dict[str, Any] = {"skipped": {"files": skipped_files, "bytes": skipped_bytes}}
        if size_category:
            ds_meta["size_category"] = size_category
        draft["dataset"] = ds_meta
    if parent_revision is not None:
        draft["parent_revision"] = parent_revision
    if base_model is not None and not is_ds:
        draft["base_model"] = base_model
    revision = derive_native_revision(draft)
    raw, info_bytes, btih, btmh = finalize_hybrid_torrent(
        revision, hashed, list(trackers or []), web_seeds=web_seeds
    )
    built = BuiltTorrent(
        raw,
        info_bytes,
        btih,
        btmh,
        PROFILE_NATIVE,
        revision,
        eff_plen,
        hashed.file_hashes,
        {k: v.hex() for k, v in hashed.file_roots.items()},
        hashed.file_sizes,
    )
    t_entry: dict[str, Any] = {
        "btih": btih,
        "btmh": btmh,
        "profile": PROFILE_NATIVE,
        "role": "own",
    }
    if not is_ds:
        t_entry["file_map"] = {p: p for p in rel_paths}
    body = {
        **draft,
        "revision": revision,
        "torrents": [t_entry],
        "torrent_file": make_torrent_file_entry(raw, torrent_urls),
        "web_seeds": list(web_seeds or []),
        "trackers": list(trackers or []),
    }
    if is_ds:
        ev = fit_dataset_manifest_event(keypair, body, created_at=created_at)
        verify_manifest_event(ev, torrent_bytes=raw, enforce_profile_plen=(plen is None))
        return ev, body, built
    return build_manifest_event(keypair, body, created_at=created_at), body, built


def build_refs_event(
    keypair: KeyPair,
    repo: str,
    refs: dict[str, str],
    *,
    tags_map: dict[str, str] | None = None,
    ext: dict[str, Any] | None = None,
    created_at: int | None = None,
    asset_type: str = "model",
) -> Event:
    if asset_type not in ("model", "dataset"):
        raise ManifestError(f"unsupported refs asset_type: {asset_type!r}")
    if asset_type == "dataset":
        segs = safety.validate_rel_path(repo)
        if not repo.startswith(DATASET_REPO_PREFIX) or len(segs) not in (2, 3):
            raise ManifestError(
                f"dataset refs repo must be datasets/<slug> or datasets/<org>/<name>: {repo!r}"
            )
        schema = DATASET_REFS_SCHEMA
    else:
        if isinstance(repo, str) and repo.startswith(DATASET_REPO_PREFIX):
            raise ManifestError(
                'model names can\'t start with "datasets/"; use --dataset to publish a dataset'
            )
        schema = REFS_SCHEMA
    body: dict[str, Any] = {
        "schema": schema,
        "repo": repo,
        "refs": dict(refs),
        "ext": dict(ext or {}),
        **({"tags": dict(tags_map)} if tags_map else {}),
    }
    tags = [["d", repo], ["t", NOSTR_HUB_TAG]] + (
        [["a", f"{KIND_MANIFEST}:{keypair.pubkey_hex}:{repo}@{refs['main']}"]]
        if "main" in refs
        else []
    )
    return sign_event(keypair, KIND_REFS, jcs_canonicalize(body), tags, created_at=created_at)


def verify_refs_event(
    event: Event | dict[str, Any], *, expected_pubkey: str | None = None
) -> dict[str, Any]:
    ev = event if isinstance(event, Event) else Event.from_dict(event)
    if (
        not verify_event(ev)
        or ev.kind != KIND_REFS
        or (expected_pubkey and ev.pubkey != expected_pubkey)
    ):
        raise ManifestError("invalid refs event signature, kind, or signer")
    body = _parse_canonical_json(ev.content)
    schema, repo = body.get("schema"), body.get("repo")
    if (
        schema not in (REFS_SCHEMA, DATASET_REFS_SCHEMA)
        or not isinstance(repo, str)
        or not repo
        or get_d_tag(ev) != repo
    ):
        raise ManifestError("invalid refs schema or d-tag")
    if schema == DATASET_REFS_SCHEMA:
        try:
            segs = safety.validate_rel_path(repo)
        except safety.SafetyError as exc:
            raise ManifestError(f"invalid dataset refs repo: {exc}") from exc
        if not repo.startswith(DATASET_REPO_PREFIX) or len(segs) not in (2, 3):
            raise ManifestError(
                f"dataset refs repo must be datasets/<slug> or datasets/<org>/<name>: {repo!r}"
            )
    elif repo.startswith(DATASET_REPO_PREFIX):
        raise ManifestError('model refs cannot use reserved "datasets/" prefix')
    for field, req in (("refs", True), ("tags", False)):
        val = body.get(field)
        if val is None:
            if req:
                raise ManifestError(f"missing {field}")
        elif not isinstance(val, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in val.items()
        ):
            raise ManifestError(f"invalid {field} mapping")
        elif any(len(k) == 40 and all(c in "0123456789abcdefABCDEF" for c in k) for k in val):
            raise ManifestError(f"{field} key must not be a 40-hex revision")
    return body


def build_nip35_event(
    keypair: KeyPair, manifest_body: dict[str, Any], *, created_at: int | None = None
) -> Event:
    if is_ext_btv1_manifest(manifest_body):
        raise ManifestError("NIP-35 mirror events are not emitted for ext-btv1-1 manifests")
    if manifest_asset_type(manifest_body) == "dataset":
        raise ManifestError("NIP-35 mirror events are not emitted for dataset manifests")
    t0, repo, rev = manifest_body["torrents"][0], manifest_body["repo"], manifest_body["revision"]
    tags = [
        ["title", f"{repo}@{rev}"],
        ["x", t0["btih"]],
        ["i", f"btmh:{t0['btmh']}"],
        ["a", f"{KIND_MANIFEST}:{keypair.pubkey_hex}:{repo}@{rev}"],
        ["t", NOSTR_HUB_TAG],
        *(["file", f["path"], str(f["size"])] for f in manifest_body["files"]),
        *(["tracker", tr] for tr in manifest_body.get("trackers", [])),
    ]
    return sign_event(
        keypair,
        KIND_NIP35_TORRENT,
        f"{repo}@{rev} ({manifest_body['license']})",
        tags,
        created_at=created_at,
    )


VALID_TORRENT_ROLES = frozenset({"own", "pf", "of", ROLE_EXT})
_HYBRID_TORRENT_ROLES = frozenset({"own", "pf", "of"})


def is_external(entry: dict[str, Any]) -> bool:
    """Return True for external-swarm torrent entries (`role != 'own'`, i.e. 'pf' or 'of') (D2)."""
    return entry.get("role") != "own"


def _check_profile_role_origin(profile: Any, role: Any, *, is_bridged: bool) -> None:
    if not is_bridged:
        ok = profile == PROFILE_NATIVE and role == "own"
    else:
        ok = (profile == PROFILE_PF_HYBRID and role in ("own", "pf")) or (
            profile == PROFILE_OF_CANONICAL and role == "of"
        )
    if not ok:
        raise ManifestError(f"incompatible profile {profile!r} / role {role!r} for release type")


def primary_torrent_entry(body: dict[str, Any]) -> dict[str, Any]:
    torrents = body.get("torrents")
    if (
        not isinstance(torrents, list)
        or not torrents
        or not all(isinstance(t, dict) for t in torrents)
    ):
        raise ManifestError("manifest missing torrents list")
    return next((t for t in torrents if t.get("role") == "own"), torrents[0])


def check_exact_padding(meta: TorrentMeta, *, profile: str = PROFILE_PF_HYBRID) -> None:
    """Enforce exact BEP 47 padding sequence and canonical file order for the given profile (G16/D1)."""
    if profile == PROFILE_OF_CANONICAL:
        try:
            check_of_layout(meta)
        except ValueError as exc:
            raise ManifestError(str(exc)) from exc
        return
    if profile not in (PROFILE_PF_HYBRID, PROFILE_NATIVE):
        raise ManifestError(f"unknown torrent profile: {profile!r}")
    reg, plen = meta.regular_files, meta.piece_length
    if [f.path for f in reg] != sorted(
        (f.path for f in reg), key=lambda p: torrent_order(p.split("/"))
    ):
        raise ManifestError("torrent files not sorted in canonical bytewise order")
    padded, exp_layout, pad_i = len(reg) > 1, [], 0
    for tf in reg:
        exp_layout.append((tf.path, tf.length, False))
        if (pad := -tf.length % plen) and padded:
            pad_i += 1
            exp_layout.append((f".pad/{pad_i}-{pad}", pad, True))
    if [(f.path, f.length, f.is_pad) for f in meta.files] != exp_layout:
        raise ManifestError("malformed BEP 47 padding layout in torrent")


def verify_torrent_against_manifest(
    body: dict[str, Any],
    torrent_bytes: bytes,
    *,
    torrent_entry: dict[str, Any] | None = None,
    enforce_profile_plen: bool = True,
    require_piece_layers: bool = False,
) -> None:
    """Verify profile/role/origin, info.name, piece length, layout/padding/alignment, then infohashes (F3/F8/G16)."""
    try:
        entry, meta, m_files = (
            torrent_entry or primary_torrent_entry(body),
            parse_torrent(torrent_bytes),
            body["files"],
        )
        if not meta.is_hybrid:
            raise ManifestError("torrent must include hybrid v1 fields (files + pieces)")
        profile, role, hf = entry["profile"], entry["role"], body.get("hf_origin")
        _check_profile_role_origin(profile, role, is_bridged=(hf is not None))
        expected_name = profile_torrent_name(
            profile,
            repo=(hf["repo"] if isinstance(hf, dict) else body["repo"]),
            revision=body["revision"],
        )
        if meta.name != expected_name:
            raise ManifestError(f"torrent info.name {meta.name!r} != expected {expected_name!r}")

        reg, plen = meta.regular_files, meta.piece_length
        exp_plen = profile_piece_length(profile, sum(f.length for f in reg))
        if enforce_profile_plen and plen != exp_plen:
            raise ManifestError(f"piece length {plen} != profile rule {exp_plen}")
        check_exact_padding(meta, profile=profile)
        if require_piece_layers and any(
            f.length > plen and f.pieces_root not in meta.piece_layers for f in reg
        ):
            raise ManifestError("exact .torrent missing required v2 piece layers")

        if not is_external(entry):
            if len(reg) != len(m_files) or any(
                tf.path != mf["path"]
                or tf.length != mf["size"]
                or tf.pieces_root.hex() != mf.get("pieces_root", "")
                for tf, mf in zip(reg, m_files, strict=True)
            ):
                raise ManifestError("own torrent files/sizes/pieces_root differ from manifest")
        else:
            safety.validate_path_set([f.path for f in reg])
            fmap = entry.get("file_map")
            if not isinstance(fmap, dict) or set(fmap) != {mf["path"] for mf in m_files}:
                raise ManifestError("external file_map keys must match manifest files")
            if role == "of" and any(k != v for k, v in fmap.items()):
                raise ManifestError("of file_map must be an identity mapping")
            seen_targets: set[str] = set()
            for mf in m_files:
                target = fmap[mf["path"]]
                tf = meta.file_by_path(target) if isinstance(target, str) else None
                proot = mf.get("pieces_root")
                if tf is None or tf.length != mf["size"] or target in seen_targets:
                    raise ManifestError(f"mapped torrent file mismatch: {mf['path']!r}")
                seen_targets.add(target)
                if (
                    mf["size"] > 0
                    and (
                        not isinstance(proot, str)
                        or not _HEX64.match(proot)
                        or tf.pieces_root.hex() != proot
                    )
                ) or (mf["size"] == 0 and proot):
                    raise ManifestError(f"mapped torrent pieces_root mismatch: {mf['path']!r}")

        if meta.btmh != entry["btmh"] or meta.btih != entry["btih"]:
            raise ManifestError("torrent infohash mismatch against manifest")
    except ManifestError:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, safety.SafetyError) as exc:
        raise ManifestError(f"torrent verification failed: {exc}") from exc


def _verify_ext_btv1_manifest(
    ev: Event,
    body: dict[str, Any],
    *,
    torrent_bytes: bytes | None = None,
    expected_parent: str | None = None,
    pinned_btmh: str | None = None,
    pinned_is_bridged: bool | None = None,
    pinned_release_kind: str | None = None,
) -> dict[str, Any]:
    if serialized_event_bytes(ev) > MANIFEST_MAX_EVENT_BYTES:
        raise ManifestError(
            f"serialized ext-btv1-1 manifest exceeds {MANIFEST_MAX_EVENT_BYTES} byte limit"
        )
    for forbidden in ("hf_origin", "web_seeds", "torrent_file"):
        if forbidden in body:
            raise ManifestError(f"{forbidden} is forbidden in {SCHEMA_EXT_BTV1}")
    repo, rev, lic, files = (
        body.get("repo"),
        body.get("revision"),
        body.get("license"),
        body.get("files"),
    )
    if (
        not isinstance(repo, str)
        or not repo
        or _contains_openface_text(repo)
        or not isinstance(rev, str)
        or not _HEX40.match(rev)
        or get_d_tag(ev) != f"{repo}@{rev}"
    ):
        raise ManifestError("invalid repo, revision, or d-tag")
    if repo.startswith(DATASET_REPO_PREFIX):
        raise ManifestError('model manifests cannot use reserved "datasets/" prefix')
    safety.validate_rel_path(repo)
    if not isinstance(lic, str) or not lic.strip() or not isinstance(files, list):
        raise ManifestError("missing license or invalid files list")
    if expected_parent is not None and body.get("parent_revision") != expected_parent:
        raise ManifestError("parent_revision mismatch")

    if any(len(t) >= 2 and t[0] == "i" and t[1].lower().startswith("btmh:") for t in ev.tags):
        raise ManifestError("btmh i-tag is forbidden on ext-btv1-1 manifest")
    if not any(len(t) >= 2 and t[0] == "x" and t[1] == rev for t in ev.tags):
        raise ManifestError("ext-btv1-1 manifest missing required x=btih tag")

    if pinned_release_kind is not None and pinned_release_kind != "ext_btv1":
        raise PinConflictError(
            f"replacement manifest cannot change release kind from {pinned_release_kind!r} to 'ext_btv1'"
        )
    if pinned_is_bridged:
        raise PinConflictError("replacement ext-btv1-1 manifest cannot replace a bridged release")
    if pinned_btmh is not None and pinned_btmh != "":
        raise PinConflictError(
            "replacement ext-btv1-1 manifest cannot replace a pinned hybrid btmh"
        )

    if files:
        if not all(isinstance(f, dict) and isinstance(f.get("path"), str) for f in files):
            raise ManifestError("manifest files must be objects with string paths")
        paths = [f["path"] for f in files]
        safety.validate_path_set(paths)
        if paths != [f["path"] for f in sort_manifest_files(files)]:
            raise ManifestError("manifest files not sorted in D2 bytewise component order")
        for f in files:
            if "sha256" in f or "pieces_root" in f:
                raise ManifestError(
                    f"sha256 and pieces_root are forbidden on ext-btv1-1 file {f['path']!r}"
                )
            if f.get("role") != safety.classify_ext_v1_file_role(f["path"]):
                raise ManifestError(f"role mismatch for {f['path']!r}")
            sz = f.get("size")
            if isinstance(sz, bool) or not isinstance(sz, int) or sz < 0:
                raise ManifestError(f"invalid size for {f['path']!r}")

    primary = primary_torrent_entry(body)
    for t in body["torrents"]:
        if "btmh" in t:
            raise ManifestError("btmh is forbidden in ext-btv1-1 torrent entries")
        if (
            not isinstance(t.get("btih"), str)
            or not _HEX40.match(t["btih"])
            or t.get("profile") != PROFILE_EXT_BTV1
            or t.get("role") != ROLE_EXT
        ):
            raise ManifestError("invalid ext-btv1-1 torrent entry")
    if primary["btih"] != rev:
        raise ManifestError("ext-btv1-1 revision must equal primary btih")

    if "trackers" in body:
        raw_trackers = _validate_str_list(
            body["trackers"],
            "ext-btv1-1 trackers",
            max_items=MAX_MANIFEST_TRACKERS,
            max_len=MAX_MANIFEST_URL_LEN,
        )
        if any(_contains_openface_text(u) for u in raw_trackers):
            raise ManifestError("openface.co URLs are forbidden in trackers")

    ext_val = body.get("ext")
    if ext_val is not None:
        if not isinstance(ext_val, dict):
            raise ManifestError("ext must be a JSON object")
        for k, v in ext_val.items():
            if isinstance(v, str) and _contains_openface_text(v):
                raise ManifestError(f"openface.co URLs are forbidden in ext.{k}")

    if torrent_bytes is not None:
        from shardbee.torrent.v1 import parse_v1_torrent

        meta = parse_v1_torrent(torrent_bytes, expected_btih=rev, require_all_safe=True)
        if files and meta.manifest_files() != [
            {"path": f["path"], "size": f["size"], "role": f["role"]} for f in files
        ]:
            raise ManifestError("v1 torrent files differ from ext-btv1-1 manifest files")

    return body


def verify_manifest_event(
    event: Event | dict[str, Any],
    *,
    torrent_bytes: bytes | None = None,
    files_dir: Path | str | None = None,
    expected_pubkey: str | None = None,
    expected_parent: str | None = None,
    pinned_btmh: str | None = None,
    pinned_is_bridged: bool | None = None,
    pinned_release_kind: str | None = None,
    enforce_profile_plen: bool = True,
    check_torrent_sha: bool = True,
) -> dict[str, Any]:
    """Verify Kind A manifest: signature -> allow-list revision -> safety -> pin -> torrent -> bytes."""
    try:
        ev = event if isinstance(event, Event) else Event.from_dict(event)
        if (
            not verify_event(ev)
            or ev.kind != KIND_MANIFEST
            or (expected_pubkey and ev.pubkey != expected_pubkey)
        ):
            raise ManifestError("invalid manifest signature, kind, or signer")
        body = _parse_canonical_json(ev.content)
        if body.get("schema") == SCHEMA_EXT_BTV1:
            if files_dir is not None:
                raise ManifestError(
                    "ext-btv1-1 manifests do not support local files_dir verification"
                )
            return _verify_ext_btv1_manifest(
                ev,
                body,
                torrent_bytes=torrent_bytes,
                expected_parent=expected_parent,
                pinned_btmh=pinned_btmh,
                pinned_is_bridged=pinned_is_bridged,
                pinned_release_kind=pinned_release_kind,
            )
        if body.get("schema") not in REVISION_ALLOWLIST_BY_SCHEMA:
            raise ManifestError("unsupported manifest schema")
        if any(k in body and body[k] is None for k in REVISION_ALLOWLIST_BY_SCHEMA[body["schema"]]):
            raise ManifestError(
                "JSON null is forbidden for revision allow-list fields; omit absent fields"
            )
        repo, rev, lic, files = (
            body.get("repo"),
            body.get("revision"),
            body.get("license"),
            body.get("files"),
        )
        if (
            not isinstance(repo, str)
            or not repo
            or not isinstance(rev, str)
            or not _HEX40.match(rev)
            or get_d_tag(ev) != f"{repo}@{rev}"
        ):
            raise ManifestError("invalid repo, revision, or d-tag")
        is_dataset = manifest_asset_type(body) == "dataset"
        if is_dataset:
            if serialized_event_bytes(ev) > MANIFEST_MAX_EVENT_BYTES:
                raise ManifestError(
                    f"serialized dataset manifest exceeds {MANIFEST_MAX_EVENT_BYTES} byte limit"
                )
            repo_segs = safety.validate_rel_path(repo)
            if not repo.startswith(DATASET_REPO_PREFIX) or len(repo_segs) not in (2, 3):
                raise ManifestError(
                    f"dataset repo must be datasets/<slug> or datasets/<org>/<name>: {repo!r}"
                )
            if "base_model" in body:
                raise ManifestError("base_model doesn't apply to datasets")
        elif repo.startswith(DATASET_REPO_PREFIX):
            raise ManifestError('model manifests cannot use reserved "datasets/" prefix')
        if not isinstance(lic, str) or not lic or not isinstance(files, list) or not files:
            raise ManifestError("missing license or files")
        if expected_parent is not None and body.get("parent_revision") != expected_parent:
            raise ManifestError("parent_revision mismatch")
        if not all(isinstance(f, dict) and isinstance(f.get("path"), str) for f in files):
            raise ManifestError("manifest files must be objects with string paths")

        paths = [f["path"] for f in files]
        safety.validate_path_set(paths)
        if paths != [f["path"] for f in sort_manifest_files(files)]:
            raise ManifestError("manifest files not sorted in D2 bytewise component order")

        hf = body.get("hf_origin")
        is_bridged = hf is not None
        release_kind = "bridged" if is_bridged else "native"
        if pinned_release_kind is not None and pinned_release_kind != release_kind:
            raise PinConflictError(
                f"replacement manifest cannot change release kind from {pinned_release_kind!r} to {release_kind!r}"
            )
        if pinned_is_bridged is not None and is_bridged != pinned_is_bridged:
            raise PinConflictError("replacement manifest cannot change native/bridged release type")
        has_data_file = False
        included_bytes = 0
        for f in files:
            expected_role = classify_manifest_path(body, f["path"])
            if f.get("role") != expected_role:
                raise ManifestError(f"role mismatch for {f['path']!r}")
            sz, sha, proot = f.get("size"), f.get("sha256"), f.get("pieces_root")
            if (
                not isinstance(sz, int)
                or isinstance(sz, bool)
                or sz < 0
                or not isinstance(sha, str)
                or not _HEX64.match(sha)
            ):
                raise ManifestError(f"invalid size or sha256 for {f['path']!r}")
            if (
                not is_dataset
                and (pin := safety.pinned_runtime_pack(f["path"])) is not None
                and (pin[0] <= 0 or (sz, sha) != pin)
            ):
                raise ManifestError(f"pinned runtime pack size/sha256 mismatch for {f['path']!r}")
            if not is_bridged and (
                (sz > 0 and (not isinstance(proot, str) or not _HEX64.match(proot)))
                or (sz == 0 and proot)
            ):
                raise ManifestError(f"invalid pieces_root for native file {f['path']!r}")
            if is_dataset:
                if expected_role == "data":
                    if sz <= 0:
                        raise ManifestError(f"dataset data file cannot be empty: {f['path']!r}")
                    has_data_file = True
                else:
                    max_sz = safety.dataset_file_max_bytes(f["path"], expected_role)
                    if max_sz is not None and sz > max_sz:
                        raise ManifestError(
                            f"dataset {expected_role} file exceeds {max_sz}-byte limit: {f['path']!r}"
                        )
                included_bytes += sz

        if is_dataset:
            if not has_data_file:
                raise ManifestError("dataset manifest must include at least one data file")
            ds_meta = body.get("dataset")
            if not isinstance(ds_meta, dict):
                raise ManifestError("dataset manifest requires 'dataset' metadata object")
            unknown_ds = set(ds_meta) - {"size_category", "skipped"}
            if unknown_ds or "skipped" not in ds_meta:
                raise ManifestError(
                    "dataset object must contain 'skipped' and only optional 'size_category'"
                )
            if "size_category" in ds_meta:
                sc = ds_meta["size_category"]
                if not isinstance(sc, str) or sc not in DATASET_SIZE_CATEGORIES:
                    raise ManifestError(f"invalid dataset.size_category: {sc!r}")
            skipped = ds_meta["skipped"]
            if not isinstance(skipped, dict) or set(skipped) != {"files", "bytes"}:
                raise ManifestError("dataset.skipped must have exact keys 'files' and 'bytes'")
            sk_files, sk_bytes = skipped["files"], skipped["bytes"]
            if (
                isinstance(sk_files, bool)
                or not isinstance(sk_files, int)
                or not (0 <= sk_files <= MAX_DATASET_SKIPPED_FILES)
            ):
                raise ManifestError(
                    f"dataset.skipped.files must be an integer in 0..{MAX_DATASET_SKIPPED_FILES}"
                )
            if (
                isinstance(sk_bytes, bool)
                or not isinstance(sk_bytes, int)
                or not (0 <= sk_bytes <= _MAX_SAFE_INT)
            ):
                raise ManifestError(
                    f"dataset.skipped.bytes must be an integer in 0..{_MAX_SAFE_INT}"
                )
            total_ds_bytes = included_bytes + sk_bytes
            if total_ds_bytes > DEFAULT_HF_MAX_DATASET_BYTES:
                raise ManifestError(
                    f"{repo} total size {total_ds_bytes} exceeds the {DEFAULT_HF_MAX_DATASET_BYTES}-byte dataset cap"
                )
            if included_bytes * 10 < total_ds_bytes * 9:
                raise ManifestError(f"{repo}: supported files cover less than 90% of its data")

        if is_bridged:
            if (
                not isinstance(hf, dict)
                or hf.get("commit") != rev
                or not isinstance(hf.get("repo"), str)
            ):
                raise ManifestError(
                    "bridged manifest requires hf_origin with repo and commit == revision"
                )
            hf_segs = safety.validate_rel_path(hf["repo"])
            if len(hf_segs) != 2 or not all(_HF_SEG.match(s) for s in hf_segs):
                raise ManifestError(f"invalid hf_origin.repo (must be org/model): {hf['repo']!r}")
            if is_dataset:
                if (
                    len(repo_segs) != 3
                    or hf.get("repo_type") != "dataset"
                    or repo != f"{DATASET_REPO_PREFIX}{hf['repo']}"
                ):
                    raise ManifestError(
                        "bridged dataset manifest requires 3-segment repo matching datasets/<hf_origin.repo> and hf_origin.repo_type == 'dataset'"
                    )
        elif rev != derive_native_revision(body):
            raise ManifestError("native revision mismatch against allow-list")

        primary = primary_torrent_entry(body)
        for t in body["torrents"]:
            if not (
                _HEX40.match(str(t.get("btih", "")))
                and _HEX64.match(str(t.get("btmh", "")))
                and t.get("role") in _HYBRID_TORRENT_ROLES
            ):
                raise ManifestError("invalid torrent entry")
            if is_dataset:
                if t.get("role") != "own":
                    raise ManifestError("dataset manifests only allow torrent role 'own'")
                if "file_map" in t:
                    raise ManifestError("file_map is forbidden in dataset manifests")
            _check_profile_role_origin(t.get("profile"), t.get("role"), is_bridged=is_bridged)
        if pinned_btmh is not None and primary["btmh"] != pinned_btmh:
            raise PinConflictError(
                f"replacement manifest changed btmh: {primary['btmh']} != pinned {pinned_btmh}"
            )

        if "trackers" in body:
            _validate_str_list(
                body["trackers"],
                "trackers",
                max_items=MAX_MANIFEST_TRACKERS,
                max_len=MAX_MANIFEST_URL_LEN,
            )
        if "web_seeds" in body:
            _validate_str_list(
                body["web_seeds"],
                "web_seeds",
                max_items=MAX_MANIFEST_WEB_SEEDS,
                max_len=MAX_MANIFEST_URL_LEN,
            )

        tf_meta = body.get("torrent_file")
        if (
            not isinstance(tf_meta, dict)
            or not isinstance(tf_meta.get("sha256"), str)
            or not _HEX64.match(tf_meta["sha256"])
        ):
            raise ManifestError("manifest missing valid 64-hex torrent_file.sha256")
        if "urls" in tf_meta:
            _validate_str_list(
                tf_meta["urls"],
                "torrent_file.urls",
                max_items=MAX_MANIFEST_TORRENT_URLS,
                max_len=MAX_MANIFEST_URL_LEN,
            )
        raw_t = torrent_bytes
        if raw_t is None and "inline_b64" in tf_meta:
            if not isinstance(tf_meta["inline_b64"], str):
                raise ManifestError("inline_b64 must be a string")
            raw_t = base64.b64decode(tf_meta["inline_b64"], validate=True)
            if len(raw_t) > INLINE_TORRENT_MAX_BYTES:
                raise ManifestError("inline .torrent exceeds 32 KiB limit")
        if raw_t is not None:
            is_exact = check_torrent_sha or torrent_bytes is None
            if is_exact and hashlib.sha256(raw_t).hexdigest() != tf_meta["sha256"]:
                raise ManifestError("torrent_file sha256 mismatch")
            verify_torrent_against_manifest(
                body,
                raw_t,
                enforce_profile_plen=enforce_profile_plen,
                require_piece_layers=is_exact,
            )

        if files_dir is not None:
            root_p = Path(files_dir)
            eff_plen = (
                parse_torrent(raw_t).piece_length
                if raw_t is not None
                else profile_piece_length(primary["profile"], sum(f["size"] for f in files))
            )
            asset_type = manifest_asset_type(body)
            for f in files:
                safety.validate_file_on_disk(root_p, f["path"], asset_type=asset_type)
            hashed = hash_sources_once(
                from_folder(root_p, [f["path"].split("/") for f in files]),
                eff_plen,
                compute_sums=True,
            )
            for f in files:
                p = f["path"]
                if (
                    hashed.file_sizes[p] != f["size"]
                    or hashed.file_hashes[p] != f["sha256"]
                    or (f.get("pieces_root") and hashed.file_roots[p].hex() != f["pieces_root"])
                ):
                    raise ManifestError(f"disk file size/pieces_root/sha256 mismatch: {p!r}")
        return body
    except ManifestError:
        raise
    except (safety.SafetyError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ManifestError(f"malformed manifest: {exc}") from exc


def export_bundle(
    out_dir: Path | str, manifest_event: Event, torrent_bytes: bytes
) -> tuple[Path, Path]:
    bdir = Path(out_dir) / BUNDLE_DIRNAME
    bdir.mkdir(parents=True, exist_ok=True)
    m_path, t_path = bdir / BUNDLE_MANIFEST_FILE, bdir / BUNDLE_TORRENT_FILE
    m_path.write_text(
        json.dumps(manifest_event.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    t_path.write_bytes(torrent_bytes)
    return m_path, t_path


def verify_bundle(
    bundle_dir: Path | str,
    *,
    expected_pubkey: str | None = None,
    check_files: bool = True,
    enforce_profile_plen: bool = True,
) -> tuple[Event, dict[str, Any], bytes]:
    root, bdir = Path(bundle_dir), Path(bundle_dir) / BUNDLE_DIRNAME
    ev = Event.from_dict(json.loads((bdir / BUNDLE_MANIFEST_FILE).read_text(encoding="utf-8")))
    tb = (bdir / BUNDLE_TORRENT_FILE).read_bytes()
    return (
        ev,
        verify_manifest_event(
            ev,
            torrent_bytes=tb,
            files_dir=root if check_files else None,
            expected_pubkey=expected_pubkey,
            enforce_profile_plen=enforce_profile_plen,
        ),
        tb,
    )
