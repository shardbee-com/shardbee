"""Zero-disk RAM-streaming Hugging Face inspector & deterministic pf-hybrid-1 torrent builder (M10 D4/D5).

Strictly pure Python (hashlib/stdlib) with ZERO libtorrent and ZERO shardbee.bridge imports.
Enforces HTTPS-only + huggingface.co/hf.co/*.hf.co per-hop redirect allowlist, Range 206 resume
with strict Content-Range verification, token-bucket pacing, hard daily byte budget accounting,
and bounded-RAM in-flight safetensors/gguf/basalt/npz/protobuf/text validation.
"""

from __future__ import annotations

import codecs
import hashlib
import http.client
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from shardbee import net, safety
from shardbee.constants import (
    DATASET_REPO_PREFIX,
    DEFAULT_HF_ENDPOINT,
    DEFAULT_HF_MAX_DATASET_BYTES,
    DEFAULT_TORRENT_BLOB_BASE_URL,
    MAX_HF_NPZ_FILES,
    NEUTRAL_USER_AGENT,
    PROFILE_PF_HYBRID,
    TORRENT_BLOB_MAX_BYTES,
)
from shardbee.crawler.policy import merge_crawler_trackers
from shardbee.curator import (
    CuratorError,
    parse_gguf_split_path,
    validate_hf_include_paths,
)
from shardbee.licenses import dataset_license_from_hf, extract_hf_license
from shardbee.manifest import (
    DatasetPolicyError,
    extract_hf_size_category,
    parse_hf_dataset_siblings,
    plan_dataset_event_budget,
    select_dataset_files,
)
from shardbee.summaries import (
    README_SUMMARY_MAX_BYTES,
    extract_readme_summary,
    is_root_readme_path,
)
from shardbee.torrent.profile import (
    BuiltTorrent,
    StreamingFileSource,
    build_profile_torrent_from_sources,
    torrent_order,
)

_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_HF_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+\Z")
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+)\Z", re.IGNORECASE)
_JSON_STR_RUN = re.compile(r'[^"\\\x00-\x1f]+')
_JSON_WS_RUN = re.compile(r"[ \t\r\n]+")
_JSON_NUM_RUN = re.compile(r"[0-9eE.+\-]+")
_JSON_NUM_RE = re.compile(r"^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?\Z")
_STREAMING_JSON_THRESHOLD_BYTES = 2 * 1024 * 1024
_MAX_JSON_DEPTH = 512

DEFAULT_HF_STREAM_CHUNK_BYTES = 65_536
DEFAULT_HF_MAX_RETRIES = 5
DEFAULT_HF_META_MAX_BYTES = 8 * 1024 * 1024
MAX_HF_SIBLINGS = 20_000
HF_RANGE_WINDOW_BYTES = 8 * 1024**3
HF_BUDGET_FLUSH_BYTES = 32 * 1024 * 1024
HF_PROGRESS_FLUSH_BYTES = 32 * 1024 * 1024
HF_FLUSH_INTERVAL_S = 5.0

_LOG = logging.getLogger(__name__)


class HFStreamError(RuntimeError):
    """Base error during HF metadata fetch, validation, or RAM streaming."""


class HFSkippedError(HFStreamError):
    """Raised when an HF model cleanly fails access/size/safety gating (gated, private, size, no safe weights)."""

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason


class HFBudgetExhaustedError(HFStreamError):
    """Raised when streaming would exceed the shared hard daily HF byte budget."""


class HFStreamCancelledError(HFStreamError):
    """Raised when a stop signal interrupts an in-flight HF stream cleanly."""


class HFSelectionConflictError(HFStreamError):
    """Raised when a request conflicts with an existing release's selection mode or path set."""


@dataclass(frozen=True)
class HFFilePlan:
    path: str
    size: int
    role: str
    expected_sha256: str | None = None
    expected_git_sha1: str | None = None


@dataclass(frozen=True)
class HFRepoPlan:
    repo: str
    revision: str
    commit: str
    license: str
    files: tuple[HFFilePlan, ...]
    total_bytes: int
    weights_set_sha256: str
    downloads: int = 0
    summary: str = ""
    skipped_unsafe: tuple[str, ...] = ()
    repo_type: str = "model"
    upstream_repo: str = ""
    size_category: str | None = None
    skipped_files: int = 0
    skipped_bytes: int = 0
    include_paths: tuple[str, ...] = ()

    @property
    def transfer_bytes(self) -> int:
        return self.total_bytes + sum(f.size for f in self.files if f.path.lower().endswith(".npz"))


@dataclass(frozen=True)
class HFStreamResult:
    plan: HFRepoPlan
    built: BuiltTorrent
    transferred_bytes: int
    summary_from_readme: bool = False


def hf_allowed_schemes(allow_loopback: bool) -> frozenset[str]:
    return frozenset({"http", "https"}) if allow_loopback else frozenset({"https"})


def is_allowed_hf_host(host: str, *, allow_loopback: bool = False) -> bool:
    """Allow strictly huggingface.co, hf.co, and *.hf.co (plus literal loopback when allow_loopback=True)."""
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if h == "openface.co" or h.endswith(".openface.co"):
        return False
    if allow_loopback and net.is_loopback_host(h):
        return True
    return h in ("huggingface.co", "hf.co") or h.endswith(".hf.co")


def make_hf_header_factory(
    *,
    allow_loopback: bool = False,
    extra_headers: Mapping[str, str] | None = None,
) -> Callable[[str], dict[str, str]]:
    """Return a per-hop header_factory enforcing HTTPS-only + HF host allowlist on every redirect hop."""
    allowed_schemes = hf_allowed_schemes(allow_loopback)

    def _factory(hop_url: str) -> dict[str, str]:
        if safety.is_openface_url(hop_url) or "openface.co" in hop_url.lower():
            raise safety.SSRFError(f"disallowed openface redirect target: {hop_url!r}")
        p = urlsplit(hop_url)
        scheme = p.scheme.lower()
        if scheme not in allowed_schemes:
            raise safety.SSRFError(
                f"HF transport blocked disallowed scheme {scheme!r} on hop {hop_url!r}"
            )
        host = p.hostname or ""
        if not is_allowed_hf_host(host, allow_loopback=allow_loopback):
            raise safety.SSRFError(
                f"HF transport blocked disallowed redirect host {host!r} on hop {hop_url!r}"
            )
        hdrs = {"User-Agent": NEUTRAL_USER_AGENT}
        if extra_headers:
            hdrs.update(extra_headers)
        return hdrs

    return _factory


def validate_hf_repo_id(repo: str) -> tuple[str, str]:
    if not isinstance(repo, str) or "/" not in repo or "openface.co" in repo.lower():
        raise HFSkippedError("invalid_repo", f"invalid HF repo id: {repo!r}")
    parts = repo.strip().split("/")
    if len(parts) != 2 or not all(_HF_SEG_RE.match(s) for s in parts):
        raise HFSkippedError("invalid_repo", f"HF repo must be <org>/<model>: {repo!r}")
    try:
        safety.validate_rel_path(f"{parts[0]}/{parts[1]}")
    except safety.SafetyError as exc:
        raise HFSkippedError("invalid_repo", str(exc)) from exc
    return parts[0], parts[1]


def _is_dotfile_path(rel_path: str) -> bool:
    return any(seg.startswith(".") for seg in rel_path.split("/"))


def compute_weights_set_sha256(files: Sequence[HFFilePlan]) -> str:
    """Deterministic SHA-256 over the safe weight files' sizes & upstream digests (for 7d trending dedup)."""
    entries = sorted(
        (
            f.path,
            f.size,
            f.expected_sha256 or f.expected_git_sha1 or "",
        )
        for f in files
        if f.role == "weights"
    )
    raw = json.dumps(entries, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


_GGUF_MALFORMED_BASE_RE = re.compile(r"\A(?P<base>.+)-[^/-]+-of-[^/-]+\Z", re.IGNORECASE)


def _select_exact_siblings(
    norm_repo: str, raw_siblings: Sequence[Any], want_paths: tuple[str, ...]
) -> list[dict[str, Any]]:
    want_set = set(want_paths)
    split_groups = {
        parsed[0]: parsed[2]
        for path in want_paths
        if (parsed := parse_gguf_split_path(path)) is not None
    }
    matched: dict[str, dict[str, Any]] = {}
    for item in raw_siblings:
        rfn = item.get("rfilename") if isinstance(item, dict) else None
        if not isinstance(rfn, str) or not rfn:
            continue
        if "/" not in rfn and rfn.lower() in ("license", "readme.md") and rfn not in want_set:
            raise HFSkippedError(
                "missing_required_root_doc", f"{norm_repo} requires explicit selection of root {rfn}"
            )
        if rfn in want_set:
            if rfn in matched:
                raise HFSkippedError("duplicate_upstream_sibling", f"duplicate sibling {rfn}")
            matched[rfn] = item
        if split_groups and rfn.lower().endswith(".gguf"):
            try:
                up = parse_gguf_split_path(rfn)
            except CuratorError:
                parts = rfn.split("/")
                m_bad = _GGUF_MALFORMED_BASE_RE.match(parts[-1][:-5])
                if (
                    m_bad is not None
                    and ("/".join(parts[:-1]).casefold(), m_bad.group("base").casefold())
                    in split_groups
                ):
                    raise HFSkippedError(
                        "conflicting_gguf_split_group", f"{norm_repo}/{rfn} conflicts with split set"
                    ) from None
            else:
                if (
                    up is not None
                    and up[0] in split_groups
                    and (up[2] != split_groups[up[0]] or rfn not in want_set)
                ):
                    raise HFSkippedError(
                        "conflicting_gguf_split_group", f"{norm_repo}/{rfn} conflicts with split set"
                    )
    missing = [p for p in want_paths if p not in matched]
    if missing:
        raise HFSkippedError("missing_selected_paths", f"{norm_repo} missing {', '.join(missing[:5])}")
    return [matched[p] for p in want_paths]


def inspect_hf_repo(
    repo: str,
    *,
    revision: str = "main",
    repo_type: str = "model",
    hf_endpoint: str = DEFAULT_HF_ENDPOINT,
    max_model_bytes: int,
    allow_loopback: bool = False,
    timeout: float = 20.0,
    resolver: Callable[[str, int], Any] | None = None,
    include_paths: Sequence[str] | None = None,
) -> HFRepoPlan:
    """Fetch pinned HF commit metadata (?blobs=true), enforce access & safe-file policy, return HFRepoPlan."""
    if repo_type not in ("model", "dataset"):
        raise HFSkippedError("invalid_repo", f"unsupported HF repo_type: {repo_type!r}")
    is_ds = repo_type == "dataset"
    raw_repo = repo.strip() if isinstance(repo, str) else ""
    if is_ds:
        bare = (
            raw_repo[len(DATASET_REPO_PREFIX) :]
            if raw_repo.startswith(DATASET_REPO_PREFIX)
            else raw_repo
        )
        org, model = validate_hf_repo_id(bare)
        upstream_repo = f"{org}/{model}"
        norm_repo = f"{DATASET_REPO_PREFIX}{upstream_repo}"
    else:
        if raw_repo.startswith(DATASET_REPO_PREFIX):
            raise HFSkippedError(
                "invalid_repo",
                'model names can\'t start with "datasets/"; use --dataset to publish a dataset',
            )
        org, model = validate_hf_repo_id(repo)
        upstream_repo = norm_repo = f"{org}/{model}"
    rev_clean = (revision or "main").strip()
    if (
        not rev_clean
        or ".." in rev_clean
        or rev_clean.startswith("/")
        or rev_clean.endswith("/")
        or "openface.co" in rev_clean.lower()
    ):
        raise HFSkippedError("invalid_revision", f"invalid HF revision: {revision!r}")

    want_paths: tuple[str, ...] | None = None
    if include_paths is not None:
        if is_ds:
            raise HFSkippedError(
                "selective_dataset_unsupported", "selective import is not supported for datasets"
            )
        if not _HEX40_RE.match(rev_clean):
            raise HFSkippedError(
                "selective_requires_commit",
                f"selective import requires a 40-hex commit revision, got {revision!r}",
            )
        try:
            want_paths = tuple(validate_hf_include_paths(list(include_paths), normalize=False))
        except CuratorError as exc:
            raise HFSkippedError("invalid_include_paths", str(exc)) from exc

    base = hf_endpoint.rstrip("/")
    api_seg = "datasets" if is_ds else "models"
    if rev_clean == "main":
        api_url = f"{base}/api/{api_seg}/{quote(org, safe='')}/{quote(model, safe='')}?blobs=true"
    else:
        api_url = (
            f"{base}/api/{api_seg}/{quote(org, safe='')}/{quote(model, safe='')}"
            f"/revision/{quote(rev_clean, safe='')}?blobs=true"
        )

    raw = net.read_http_safe(
        api_url,
        header_factory=make_hf_header_factory(allow_loopback=allow_loopback),
        timeout=timeout,
        max_redirects=5,
        max_bytes=DEFAULT_HF_META_MAX_BYTES,
        allow_loopback=allow_loopback,
        allowed_schemes=hf_allowed_schemes(allow_loopback),
        resolver=resolver,
    )
    try:
        doc = net.parse_json_bytes_bounded(raw)
    except ValueError as exc:
        raise HFStreamError(f"invalid HF model JSON for {norm_repo}: {exc}") from exc
    if not isinstance(doc, dict):
        raise HFStreamError(f"HF model JSON must be an object for {norm_repo}")

    if doc.get("private"):
        raise HFSkippedError("private_repo", f"{norm_repo} is private")
    if doc.get("disabled"):
        raise HFSkippedError("disabled_repo", f"{norm_repo} is disabled")
    if doc.get("gated"):
        raise HFSkippedError("gated_repo", f"{norm_repo} is gated")

    commit = str(doc.get("sha") or "").strip().lower()
    if not _HEX40_RE.match(commit):
        raise HFSkippedError("missing_commit_sha", f"{norm_repo} missing valid 40-hex commit sha")
    if want_paths is not None:
        if commit != rev_clean:
            raise HFSkippedError(
                "commit_mismatch", f"{norm_repo} returned commit {commit} != requested {rev_clean}"
            )
        doc_id = doc.get("id")
        if isinstance(doc_id, str) and doc_id.strip() and doc_id.strip() != norm_repo:
            raise HFSkippedError(
                "repo_mismatch", f"HF metadata id {doc_id!r} != requested {norm_repo!r}"
            )

    if is_ds:
        lic, is_open = dataset_license_from_hf(doc)
        if not is_open:
            raise HFSkippedError(
                "contested_license",
                f"{norm_repo} has a license that isn't on ShardBee's open list ({lic}); "
                "only an independent publisher can publish it",
            )
        raw_siblings = doc.get("siblings")
        if isinstance(raw_siblings, list) and len(raw_siblings) > MAX_HF_SIBLINGS:
            raise HFSkippedError(
                "too_many_files",
                f"{norm_repo} has too many siblings ({len(raw_siblings)} > {MAX_HF_SIBLINGS})",
            )
        ds_cap = (
            min(max_model_bytes, DEFAULT_HF_MAX_DATASET_BYTES)
            if max_model_bytes > 0
            else DEFAULT_HF_MAX_DATASET_BYTES
        )
        try:
            all_entries, sib_by_path = parse_hf_dataset_siblings(norm_repo, raw_siblings)
            sel = select_dataset_files(norm_repo, all_entries, max_bytes=ds_cap)
        except DatasetPolicyError as exc:
            raise HFSkippedError(exc.reason, str(exc)) from exc
        except safety.SafetyError as exc:
            raise HFSkippedError("path_collision", str(exc)) from exc
        ds_files: list[HFFilePlan] = []
        for rfn, sz, role in sel.selected:
            item = sib_by_path[rfn]
            lfs = item.get("lfs") if isinstance(item.get("lfs"), dict) else None
            exp_sha256: str | None = None
            exp_git_sha1: str | None = None
            if lfs is not None:
                cand_sha = str(lfs.get("sha256") or lfs.get("oid") or "").strip().lower()
                if not _HEX64_RE.match(cand_sha):
                    raise HFSkippedError(
                        "missing_lfs_sha256", f"{norm_repo}/{rfn} LFS entry missing 64-hex sha256"
                    )
                exp_sha256 = cand_sha
            else:
                cand_git = str(item.get("blobId") or "").strip().lower()
                if not _HEX40_RE.match(cand_git):
                    raise HFSkippedError(
                        "missing_git_blob_sha1",
                        f"{norm_repo}/{rfn} non-LFS entry missing valid 40-hex blobId",
                    )
                exp_git_sha1 = cand_git
            ds_files.append(HFFilePlan(rfn, sz, role, exp_sha256, exp_git_sha1))
        size_cat = extract_hf_size_category(doc)
        try:
            plan_dataset_event_budget(
                norm_repo,
                sel.selected,
                license_spdx=lic,
                skipped_files=sel.skipped_files,
                skipped_bytes=sel.skipped_bytes,
                size_category=size_cat,
                upstream_repo=upstream_repo,
                revision=commit,
                trackers=merge_crawler_trackers(()),
                torrent_urls=[f"{DEFAULT_TORRENT_BLOB_BASE_URL}/{'0' * 64}.torrent"],
                ext={"source": "hf_stream"},
            )
        except DatasetPolicyError as exc:
            raise HFSkippedError(exc.reason, str(exc)) from exc
        downloads = doc.get("downloads")
        dl_int = (
            int(downloads) if isinstance(downloads, int) and not isinstance(downloads, bool) else 0
        )
        return HFRepoPlan(
            repo=norm_repo,
            revision=rev_clean,
            commit=commit,
            license=lic,
            files=tuple(ds_files),
            total_bytes=sel.included_bytes,
            weights_set_sha256=compute_weights_set_sha256(ds_files),
            downloads=max(0, dl_int),
            repo_type="dataset",
            upstream_repo=upstream_repo,
            size_category=size_cat,
            skipped_files=sel.skipped_files,
            skipped_bytes=sel.skipped_bytes,
        )

    lic = extract_hf_license(
        tags=doc.get("tags") if isinstance(doc.get("tags"), list) else (),
        card_data=doc.get("cardData") if isinstance(doc.get("cardData"), dict) else None,
    )

    raw_siblings = doc.get("siblings")
    if not isinstance(raw_siblings, list) or not raw_siblings:
        raise HFSkippedError("no_files", f"{norm_repo} has no siblings")
    if len(raw_siblings) > MAX_HF_SIBLINGS:
        raise HFStreamError(
            f"{norm_repo} has too many siblings ({len(raw_siblings)} > {MAX_HF_SIBLINGS})"
        )

    siblings_to_inspect = (
        _select_exact_siblings(norm_repo, raw_siblings, want_paths)
        if want_paths is not None
        else raw_siblings
    )
    selected: list[HFFilePlan] = []
    skipped_unsafe: list[str] = []
    seen_paths: set[str] = set()
    for item in siblings_to_inspect:
        if not isinstance(item, dict):
            continue
        rfn = item.get("rfilename")
        if not isinstance(rfn, str) or not rfn or _is_dotfile_path(rfn):
            continue
        if "openface.co" in rfn.lower():
            continue
        try:
            safety.validate_rel_path(rfn)
            role = safety.classify_file_role(rfn)
        except safety.SafetyError:
            # Drop pickles, dotfiles, executables, archives, and non-allowlisted files cleanly.
            continue
        if rfn in seen_paths:
            continue

        lfs = item.get("lfs") if isinstance(item.get("lfs"), dict) else None
        try:
            pinned_lfs = safety.verify_pinned_pack_lfs_metadata(rfn, lfs)
        except safety.SafetyError as exc:
            raise HFSkippedError("pinned_pack_mismatch", f"{norm_repo}/{exc}") from exc
        if pinned_lfs is not None:
            seen_paths.add(rfn)
            selected.append(
                HFFilePlan(path=rfn, size=pinned_lfs[0], role=role, expected_sha256=pinned_lfs[1])
            )
            continue
        raw_size = lfs.get("size") if lfs is not None else None
        if raw_size is None:
            raw_size = item.get("size")
        if isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0:
            raise HFSkippedError(
                "missing_file_size",
                f"{norm_repo}/{rfn} missing integer byte size in ?blobs=true response",
            )

        if rfn.lower().endswith(".npz") and (raw_size == 0 or raw_size > safety.MAX_NPZ_BYTES):
            seen_paths.add(rfn)
            skipped_unsafe.append(rfn)
            continue

        exp_sha256: str | None = None
        exp_git_sha1: str | None = None
        if lfs is not None:
            cand_sha = str(lfs.get("sha256") or lfs.get("oid") or "").strip().lower()
            if not _HEX64_RE.match(cand_sha):
                raise HFSkippedError(
                    "missing_lfs_sha256",
                    f"{norm_repo}/{rfn} LFS entry missing 64-hex sha256",
                )
            exp_sha256 = cand_sha
        else:
            cand_git = str(item.get("blobId") or "").strip().lower()
            if not _HEX40_RE.match(cand_git):
                raise HFSkippedError(
                    "missing_git_blob_sha1",
                    f"{norm_repo}/{rfn} non-LFS entry missing valid 40-hex blobId",
                )
            exp_git_sha1 = cand_git

        # Enforce bounded-RAM file size ceilings for non-weight files BEFORE downloading.
        if role != "weights" and raw_size > safety.MAX_PROTOBUF_MODEL_BYTES:
            raise HFSkippedError(
                "oversized_metadata_file",
                f"{norm_repo}/{rfn} ({raw_size} bytes) exceeds 32 MiB safe metadata cap",
            )

        seen_paths.add(rfn)
        selected.append(
            HFFilePlan(
                path=rfn,
                size=int(raw_size),
                role=role,
                expected_sha256=exp_sha256,
                expected_git_sha1=exp_git_sha1,
            )
        )

    if not selected:
        raise HFSkippedError("no_safe_files", f"{norm_repo} has zero safe allowlisted files")
    if want_paths is not None and len(selected) != len(want_paths):
        raise HFSkippedError("missing_selected_paths", f"{norm_repo} failed to resolve all paths")
    try:
        safety.validate_path_set([f.path for f in selected])
    except safety.SafetyError as exc:
        raise HFSkippedError("path_collision", str(exc)) from exc
    if not any(f.role == "weights" for f in selected):
        raise HFSkippedError(
            "no_safe_weights",
            f"{norm_repo} has no .safetensors, .st, .gguf or .basalt weight files",
        )

    selected.sort(key=lambda f: torrent_order(f.path.split("/")))
    kept: list[HFFilePlan] = []
    npz_count = 0
    for f in selected:
        if f.path.lower().endswith(".npz"):
            npz_count += 1
            if npz_count > MAX_HF_NPZ_FILES:
                skipped_unsafe.append(f.path)
                continue
        kept.append(f)
    selected = kept
    total_bytes = sum(f.size for f in selected)
    if total_bytes <= 0:
        raise HFSkippedError("empty_repo", f"{norm_repo} total size is 0")
    if total_bytes > max_model_bytes:
        raise HFSkippedError(
            "exceeds_max_model_size",
            f"{norm_repo} total size {total_bytes} exceeds cap {max_model_bytes}",
        )

    downloads = doc.get("downloads")
    dl_int = int(downloads) if isinstance(downloads, int) and not isinstance(downloads, bool) else 0
    return HFRepoPlan(
        repo=norm_repo,
        revision=rev_clean,
        commit=commit,
        license=lic,
        files=tuple(selected),
        total_bytes=total_bytes,
        weights_set_sha256=compute_weights_set_sha256(selected),
        downloads=max(0, dl_int),
        skipped_unsafe=tuple(skipped_unsafe),
        include_paths=want_paths or (),
    )


class _RatePacer:
    """Token-bucket pacer with cooperative stop_event checks for clean SIGINT abort."""

    def __init__(
        self,
        rate_bps: int,
        *,
        stop_event: threading.Event | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate_bps = max(0, int(rate_bps))
        self._stop = stop_event
        self._clock = clock
        self._tokens = float(max(self.rate_bps, DEFAULT_HF_STREAM_CHUNK_BYTES))
        self._burst = float(max(self.rate_bps, DEFAULT_HF_STREAM_CHUNK_BYTES))
        self._last = float(self._clock())

    def consume(self, nbytes: int) -> None:
        if self._stop is not None and self._stop.is_set():
            raise HFStreamCancelledError("HF stream cancelled")
        if self.rate_bps <= 0 or nbytes <= 0:
            return
        remaining = float(nbytes)
        while remaining > 0.0:
            now = float(self._clock())
            elapsed = max(0.0, now - self._last)
            self._last = now
            self._tokens = min(self._burst, self._tokens + elapsed * self.rate_bps)
            if self._tokens >= remaining:
                self._tokens -= remaining
                return
            if self._tokens > 0.0:
                remaining -= self._tokens
                self._tokens = 0.0
            need_s = min(remaining, self._burst) / float(self.rate_bps)
            wait_s = min(max(need_s, 0.005), 0.25)
            if self._stop is not None:
                if self._stop.wait(wait_s):
                    raise HFStreamCancelledError("HF stream cancelled")
            else:
                time.sleep(wait_s)


def _parse_content_range(header_val: str | None) -> tuple[int, int, int] | None:
    if not isinstance(header_val, str):
        return None
    m = _CONTENT_RANGE_RE.match(header_val.strip())
    if not m:
        return None
    start, end, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if start > end or end >= total:
        return None
    return start, end, total


def _iter_resumable_hf_file(
    url: str,
    *,
    expected_size: int,
    allow_loopback: bool,
    timeout: float,
    pacer: _RatePacer,
    charge_budget: Callable[[int], None],
    on_chunk_bytes: Callable[[int], None],
    stop_event: threading.Event | None = None,
    max_retries: int = DEFAULT_HF_MAX_RETRIES,
    chunk_size: int = DEFAULT_HF_STREAM_CHUNK_BYTES,
    window_bytes: int = HF_RANGE_WINDOW_BYTES,
    resolver: Callable[[str, int], Any] | None = None,
) -> Iterator[bytes]:
    """Stream one HF file with HTTP Range 206 resume & strict Content-Range verification."""
    if expected_size == 0:
        # Validate server serves the 0-byte file cleanly with retry on transient 429/5xx.
        attempt = 0
        while True:
            if stop_event is not None and stop_event.is_set():
                raise HFStreamCancelledError("HF stream cancelled")
            try:
                with net.open_http_safe(
                    "GET",
                    url,
                    header_factory=make_hf_header_factory(allow_loopback=allow_loopback),
                    timeout=timeout,
                    max_redirects=5,
                    allow_loopback=allow_loopback,
                    allowed_schemes=hf_allowed_schemes(allow_loopback),
                    resolver=resolver,
                ) as (status, _hdrs, resp, final_url):
                    if status in (429, 500, 502, 503, 504):
                        raise OSError(f"transient HTTP {status} for empty file {final_url}")
                    if status != 200:
                        raise HFStreamError(f"HTTP {status} for empty file {final_url}")
                    extra = resp.read(1)
                    if extra:
                        raise HFStreamError(f"empty file {final_url} returned non-empty body")
                return
            except (HFStreamCancelledError, safety.SSRFError, HFStreamError):
                raise
            except (OSError, http.client.HTTPException) as exc:
                attempt += 1
                if attempt > max_retries:
                    raise HFStreamError(
                        f"failed streaming empty file {url} after {max_retries} retries: {exc}"
                    ) from exc
                backoff = min(0.1 * (2 ** (attempt - 1)), 2.0)
                if stop_event is not None:
                    if stop_event.wait(backoff):
                        raise HFStreamCancelledError("HF stream cancelled")
                else:
                    time.sleep(backoff)

    use_windows = window_bytes > 0 and expected_size > window_bytes
    window_start = 0
    offset = 0
    attempt = 0
    while offset < expected_size:
        if stop_event is not None and stop_event.is_set():
            raise HFStreamCancelledError("HF stream cancelled")
        if use_windows:
            window_end = min(window_start + window_bytes, expected_size) - 1
            window_limit = window_end + 1
            extra_hdrs = {"Range": f"bytes={offset}-{window_end}"}
        else:
            window_end = expected_size - 1
            window_limit = expected_size
            extra_hdrs = {"Range": f"bytes={offset}-"} if offset > 0 else {}
        try:
            with net.open_http_safe(
                "GET",
                url,
                header_factory=make_hf_header_factory(
                    allow_loopback=allow_loopback, extra_headers=extra_hdrs
                ),
                timeout=timeout,
                max_redirects=5,
                allow_loopback=allow_loopback,
                allowed_schemes=hf_allowed_schemes(allow_loopback),
                resolver=resolver,
            ) as (status, hdrs, resp, final_url):
                if status in (429, 500, 502, 503, 504):
                    raise OSError(f"transient HTTP {status} streaming {final_url}")
                if use_windows:
                    if status != 206:
                        raise HFStreamError(
                            f"windowed Range request for {final_url} at {offset}-{window_end} "
                            f"returned HTTP {status} (required HTTP 206)"
                        )
                    cr = _parse_content_range(hdrs.get("content-range"))
                    if cr != (offset, window_end, expected_size):
                        raise HFStreamError(
                            f"windowed Range Content-Range mismatch for {final_url}: "
                            f"got {hdrs.get('content-range')!r}, "
                            f"expected bytes {offset}-{window_end}/{expected_size}"
                        )
                elif offset > 0:
                    # D5: Resumed requests MUST return HTTP 206 + exact matching Content-Range!
                    if status != 206:
                        raise HFStreamError(
                            f"resumed Range request for {final_url} at offset {offset} returned "
                            f"HTTP {status} (required HTTP 206)"
                        )
                    cr = _parse_content_range(hdrs.get("content-range"))
                    if cr is None or cr[0] != offset or cr[2] != expected_size:
                        raise HFStreamError(
                            f"resumed Range Content-Range mismatch for {final_url}: "
                            f"got {hdrs.get('content-range')!r}, expected bytes {offset}-*/{expected_size}"
                        )
                else:
                    if status == 206:
                        cr = _parse_content_range(hdrs.get("content-range"))
                        if cr is None or cr[0] != 0 or cr[2] != expected_size:
                            raise HFStreamError(
                                f"initial HTTP 206 Content-Range mismatch for {final_url}: "
                                f"{hdrs.get('content-range')!r}"
                            )
                    elif status == 200:
                        cl = hdrs.get("content-length")
                        if cl is not None:
                            try:
                                if int(cl.strip()) != expected_size:
                                    raise HFStreamError(
                                        f"Content-Length mismatch for {final_url}: "
                                        f"{cl} != {expected_size}"
                                    )
                            except ValueError as exc:
                                raise HFStreamError(
                                    f"invalid Content-Length {cl!r} for {final_url}"
                                ) from exc
                    else:
                        raise HFStreamError(f"HTTP {status} streaming {final_url}")

                while offset < window_limit:
                    if stop_event is not None and stop_event.is_set():
                        raise HFStreamCancelledError("HF stream cancelled")
                    want = min(chunk_size, window_limit - offset)
                    chunk = resp.read(want)
                    if not chunk:
                        break
                    n = len(chunk)
                    charge_budget(n)
                    pacer.consume(n)
                    offset += n
                    on_chunk_bytes(n)
                    yield chunk

                if offset == window_limit:
                    if use_windows:
                        window_start = window_limit
                        attempt = 0
                    if offset == expected_size:
                        return
                    continue
                raise OSError(
                    f"premature EOF streaming {final_url} at {offset}/{window_limit} bytes"
                )
        except (
            HFStreamCancelledError,
            HFBudgetExhaustedError,
            safety.SSRFError,
            HFStreamError,
        ):
            raise
        except (OSError, http.client.HTTPException) as exc:
            attempt += 1
            if attempt > max_retries:
                raise HFStreamError(
                    f"failed streaming {url} after {max_retries} retries at {offset}/{expected_size}: {exc}"
                ) from exc
            backoff = min(0.1 * (2 ** (attempt - 1)), 2.0)
            if stop_event is not None:
                if stop_event.wait(backoff):
                    raise HFStreamCancelledError("HF stream cancelled")
            else:
                time.sleep(backoff)


class _StreamingJSONValidator:
    """RFC 8259 streaming JSON validator using O(depth + chunk) RAM (no Python AST allocation)."""

    def __init__(self, rel_path: str) -> None:
        self._path = rel_path
        self._stack: list[str] = []
        self._expect = "val"
        self._in_str = False
        self._str_esc = False
        self._str_u_rem = 0
        self._lit_rem = ""
        self._num_buf = ""

    def _err(self, msg: str) -> safety.SafetyError:
        return safety.SafetyError(f"{self._path}: invalid UTF-8 or JSON: {msg}")

    def _finish_value(self) -> None:
        if self._expect in ("key", "key_or_obj_end"):
            self._expect = "colon"
        else:
            self._expect = "after"

    def feed(self, text: str) -> None:
        i, n = 0, len(text)
        while i < n:
            if self._in_str:
                if self._str_u_rem > 0:
                    if text[i] not in "0123456789abcdefABCDEF":
                        raise self._err("invalid unicode escape")
                    self._str_u_rem -= 1
                    i += 1
                    continue
                if self._str_esc:
                    ch = text[i]
                    if ch not in '"\\/bfnrtu':
                        raise self._err(f"invalid escape \\{ch}")
                    if ch == "u":
                        self._str_u_rem = 4
                    self._str_esc = False
                    i += 1
                    continue
                m = _JSON_STR_RUN.match(text, i)
                if m is not None:
                    i = m.end()
                    continue
                ch = text[i]
                if ch == '"':
                    self._in_str = False
                    i += 1
                    self._finish_value()
                elif ch == "\\":
                    self._str_esc = True
                    i += 1
                else:
                    raise self._err("unescaped control character in string")
                continue

            if self._lit_rem:
                if text[i] != self._lit_rem[0]:
                    raise self._err("invalid JSON literal")
                self._lit_rem = self._lit_rem[1:]
                i += 1
                if not self._lit_rem:
                    self._finish_value()
                continue

            if self._num_buf:
                m = _JSON_NUM_RUN.match(text, i)
                if m is not None:
                    self._num_buf += m.group(0)
                    if len(self._num_buf) > 1024:
                        raise self._err("overlong JSON number")
                    i = m.end()
                    continue
                if not _JSON_NUM_RE.match(self._num_buf):
                    raise self._err(f"invalid JSON number {self._num_buf!r}")
                self._num_buf = ""
                self._finish_value()
                continue

            m = _JSON_WS_RUN.match(text, i)
            if m is not None:
                i = m.end()
                if i >= n:
                    break
            ch = text[i]
            exp = self._expect
            if exp in ("key_or_obj_end", "key"):
                if ch == "}" and exp == "key_or_obj_end":
                    self._stack.pop()
                    self._expect = "after"
                elif ch == '"':
                    self._in_str = True
                else:
                    raise self._err(f"expected object key, got {ch!r}")
                i += 1
            elif exp == "colon":
                if ch != ":":
                    raise self._err(f"expected ':', got {ch!r}")
                self._expect = "val"
                i += 1
            elif exp == "after":
                if not self._stack:
                    raise self._err("trailing content after JSON value")
                top = self._stack[-1]
                if ch == ",":
                    self._expect = "key" if top == "{" else "val"
                elif (ch == "}" and top == "{") or (ch == "]" and top == "["):
                    self._stack.pop()
                    self._expect = "after"
                else:
                    raise self._err(f"unexpected {ch!r} after JSON value")
                i += 1
            else:
                if ch == "]" and exp == "val_or_arr_end":
                    self._stack.pop()
                    self._expect = "after"
                elif ch == "{":
                    if len(self._stack) >= _MAX_JSON_DEPTH:
                        raise self._err("JSON nesting too deep")
                    self._stack.append("{")
                    self._expect = "key_or_obj_end"
                elif ch == "[":
                    if len(self._stack) >= _MAX_JSON_DEPTH:
                        raise self._err("JSON nesting too deep")
                    self._stack.append("[")
                    self._expect = "val_or_arr_end"
                elif ch == '"':
                    self._in_str = True
                elif ch == "t":
                    self._lit_rem = "rue"
                elif ch == "f":
                    self._lit_rem = "alse"
                elif ch == "n":
                    self._lit_rem = "ull"
                elif ch in "-0123456789":
                    self._num_buf = ch
                else:
                    raise self._err(f"unexpected token {ch!r}")
                i += 1

    def finish(self) -> None:
        if self._num_buf:
            if not _JSON_NUM_RE.match(self._num_buf):
                raise self._err(f"invalid JSON number {self._num_buf!r}")
            self._num_buf = ""
            self._finish_value()
        if self._in_str or self._lit_rem or self._stack or self._expect != "after":
            raise self._err("incomplete JSON payload")


def _iter_validated_file_stream(fplan: HFFilePlan, raw_iter: Iterator[bytes]) -> Iterator[bytes]:
    """Perform bounded-RAM in-flight header/protobuf/text validation and release buffers immediately."""
    rel_path = fplan.path
    size = fplan.size
    lower_name = Path(rel_path).name.lower()
    suffix = Path(rel_path.lower()).suffix

    if (pin := safety.pinned_runtime_pack(rel_path)) is not None:
        if pin[0] <= 0 or size != pin[0] or fplan.expected_sha256 != pin[1] or fplan.expected_git_sha1 is not None:
            raise safety.SafetyError(f"{rel_path}: pinned runtime pack metadata mismatch")
        yield from raw_iter
        return

    if suffix in safety.SAFETENSORS_EXTENSIONS:
        hdr_buf = bytearray()
        needed: int | None = None
        validated = False
        for chunk in raw_iter:
            if not validated:
                if needed is None:
                    hdr_buf.extend(chunk)
                    if len(hdr_buf) >= 8:
                        needed = safety.safetensors_header_needed_bytes(hdr_buf[:8])
                        if needed > size:
                            raise safety.SafetyError(
                                f"{rel_path}: safetensors header ({needed}) exceeds file size ({size})"
                            )
                        if len(hdr_buf) > needed:
                            del hdr_buf[needed:]
                else:
                    rem = needed - len(hdr_buf)
                    if rem > 0:
                        hdr_buf.extend(chunk[:rem])
                if needed is not None and len(hdr_buf) >= needed:
                    safety.validate_safetensors_header(hdr_buf, size)
                    validated = True
                    hdr_buf.clear()  # Release transient header buffer immediately!
            yield chunk
        if not validated:
            safety.validate_safetensors_header(hdr_buf, size)
            hdr_buf.clear()
        return

    if suffix == ".gguf":
        hdr_buf = bytearray()
        validated = False
        for chunk in raw_iter:
            if not validated:
                rem = 24 - len(hdr_buf)
                if rem > 0:
                    hdr_buf.extend(chunk[:rem])
                if len(hdr_buf) >= 24:
                    safety.validate_gguf_header(hdr_buf, size)
                    validated = True
                    hdr_buf.clear()
            yield chunk
        if not validated:
            safety.validate_gguf_header(hdr_buf, size)
            hdr_buf.clear()
        return

    if suffix == ".basalt":
        hdr_buf = bytearray()
        validated = False
        for chunk in raw_iter:
            if not validated:
                rem = safety.BASALT_HEADER_BYTES - len(hdr_buf)
                if rem > 0:
                    hdr_buf.extend(chunk[:rem])
                if len(hdr_buf) >= safety.BASALT_HEADER_BYTES:
                    safety.validate_basalt_header(hdr_buf, size, rel_path)
                    validated = True
                    hdr_buf.clear()
            yield chunk
        if not validated:
            safety.validate_basalt_header(hdr_buf, size, rel_path)
            hdr_buf.clear()
        return

    if suffix == ".npz":
        if size > safety.MAX_NPZ_BYTES:
            raise safety.SafetyError(f"{rel_path}: NPZ exceeds {safety.MAX_NPZ_BYTES} bytes")
        buf = bytearray()
        try:
            for chunk in raw_iter:
                buf.extend(chunk)
                if len(buf) > safety.MAX_NPZ_BYTES:
                    raise safety.SafetyError(
                        f"{rel_path}: NPZ exceeded {safety.MAX_NPZ_BYTES} bytes"
                    )
                yield chunk
            if len(buf) != size:
                raise safety.SafetyError(
                    f"{rel_path}: incomplete NPZ stream ({len(buf)} of {size} bytes)"
                )
            safety.validate_npz(buf)
        finally:
            buf.clear()
        return

    if lower_name in safety.ALLOWED_PROTOBUF_NAMES:
        if size > safety.MAX_PROTOBUF_MODEL_BYTES:
            raise safety.SafetyError(f"{rel_path}: protobuf exceeds 32 MiB")
        buf = bytearray()
        for chunk in raw_iter:
            buf.extend(chunk)
            if len(buf) > safety.MAX_PROTOBUF_MODEL_BYTES:
                raise safety.SafetyError(f"{rel_path}: protobuf exceeded 32 MiB")
            yield chunk
        try:
            # Pass bytearray directly (avoid doubling transient RAM with bytes(buf)).
            safety.validate_protobuf_model(buf)  # type: ignore[arg-type]
        finally:
            buf.clear()
        return

    # Text/config/doc/license/tokenizer text files (<= 32 MiB transient cap).
    if size > safety.MAX_PROTOBUF_MODEL_BYTES:
        raise safety.SafetyError(f"{rel_path}: text file exceeds 32 MiB cap")
    if suffix != ".json" or size > _STREAMING_JSON_THRESHOLD_BYTES:
        # Stream-validate non-JSON text AND large JSON (> 2 MiB, e.g. tokenizer.json) in O(chunk) RAM!
        dec = codecs.getincrementaldecoder("utf-8")("strict")
        json_val = _StreamingJSONValidator(rel_path) if suffix == ".json" else None
        prefix = bytearray()
        checked_prefix = False
        total_seen = 0
        for chunk in raw_iter:
            total_seen += len(chunk)
            if total_seen > safety.MAX_PROTOBUF_MODEL_BYTES:
                raise safety.SafetyError(f"{rel_path}: text file exceeded 32 MiB cap")
            if b"\x00" in chunk:
                raise safety.SafetyError(f"{rel_path}: disallowed content in text file")
            if not checked_prefix:
                rem = 4 - len(prefix)
                if rem > 0:
                    prefix.extend(chunk[:rem])
                if len(prefix) >= 4:
                    if safety.looks_like_zip(prefix) or prefix.startswith(b"#!"):  # type: ignore[arg-type]
                        raise safety.SafetyError(f"{rel_path}: disallowed content in text file")
                    checked_prefix = True
                    prefix.clear()
            try:
                decoded = dec.decode(chunk, final=False)
            except UnicodeDecodeError as exc:
                raise safety.SafetyError(f"{rel_path}: invalid UTF-8 or JSON: {exc}") from exc
            if json_val is not None and decoded:
                json_val.feed(decoded)
            yield chunk
        if not checked_prefix and (
            safety.looks_like_zip(prefix) or prefix.startswith(b"#!")  # type: ignore[arg-type]
        ):
            raise safety.SafetyError(f"{rel_path}: disallowed content in text file")
        try:
            tail = dec.decode(b"", final=True)
        except UnicodeDecodeError as exc:
            raise safety.SafetyError(f"{rel_path}: invalid UTF-8 or JSON: {exc}") from exc
        if json_val is not None:
            if tail:
                json_val.feed(tail)
            json_val.finish()
        return

    buf = bytearray()
    checked_prefix = False
    for chunk in raw_iter:
        buf.extend(chunk)
        if len(buf) > safety.MAX_PROTOBUF_MODEL_BYTES:
            raise safety.SafetyError(f"{rel_path}: text file exceeded 32 MiB cap")
        if not checked_prefix and len(buf) >= 4:
            if safety.looks_like_zip(buf) or buf.startswith(b"#!") or b"\x00" in buf:  # type: ignore[arg-type]
                raise safety.SafetyError(f"{rel_path}: disallowed content in text file")
            checked_prefix = True
        yield chunk
    try:
        if safety.looks_like_zip(buf) or buf.startswith(b"#!") or b"\x00" in buf:  # type: ignore[arg-type]
            raise safety.SafetyError(f"{rel_path}: disallowed content in text file")
        text = buf.decode("utf-8")
        buf.clear()
        json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise safety.SafetyError(f"{rel_path}: invalid UTF-8 or JSON: {exc}") from exc
    finally:
        buf.clear()


def _iter_validated_dataset_stream(
    repo: str, fplan: HFFilePlan, raw_iter: Iterator[bytes]
) -> Iterator[bytes]:
    try:
        checker = safety.DatasetFileChecker(fplan.path, fplan.size)
        for chunk in raw_iter:
            checker.feed(chunk)
            yield chunk
        checker.finish()
    except safety.SafetyError as exc:
        raise HFSkippedError(
            "invalid_dataset_file",
            f"{repo}/{fplan.path} doesn't match its file type: {exc}",
        ) from exc


def stream_build_hf_torrent(
    plan: HFRepoPlan,
    *,
    hf_endpoint: str = DEFAULT_HF_ENDPOINT,
    trackers: Sequence[str] = (),
    rate_bps: int = 20 * 1024 * 1024,
    daily_budget_bytes: int = 600_000_000_000,
    budget_used_fn: Callable[[], int] | None = None,
    budget_add_fn: Callable[[int], int] | None = None,
    on_progress: Callable[[int, int], None] | None = None,
    stop_event: threading.Event | None = None,
    allow_loopback: bool = False,
    timeout: float = 30.0,
    max_retries: int = DEFAULT_HF_MAX_RETRIES,
    chunk_size: int = DEFAULT_HF_STREAM_CHUNK_BYTES,
    window_bytes: int = HF_RANGE_WINDOW_BYTES,
    resolver: Callable[[str, int], Any] | None = None,
    budget_flush_bytes: int = HF_BUDGET_FLUSH_BYTES,
    progress_flush_bytes: int = HF_PROGRESS_FLUSH_BYTES,
    flush_interval_s: float = HF_FLUSH_INTERVAL_S,
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> HFStreamResult:
    """Stream all safe files of `plan` in bounded RAM with 0 disk weight bytes and build pf-hybrid-1 torrent."""
    upstream = plan.upstream_repo or plan.repo
    org, model = validate_hf_repo_id(upstream)
    base = hf_endpoint.rstrip("/")
    eff_trackers = list(merge_crawler_trackers(trackers))

    # Pre-check shared hard daily ceiling before transferring bytes.
    initial_used = budget_used_fn() if budget_used_fn is not None else 0
    if daily_budget_bytes > 0 and initial_used + plan.transfer_bytes > daily_budget_bytes:
        raise HFBudgetExhaustedError(
            f"daily HF budget exhausted ({initial_used} + {plan.transfer_bytes} > {daily_budget_bytes})"
        )

    pacer = _RatePacer(rate_bps, stop_event=stop_event)
    transferred = 0
    budget_flushed_pending = 0
    bytes_done = 0
    last_progress_at = 0
    eff_budget_flush_bytes = max(1, int(budget_flush_bytes))
    eff_progress_flush_bytes = max(1, int(progress_flush_bytes))
    eff_flush_interval_s = max(0.0, float(flush_interval_s))
    last_budget_flush_ts = float(monotonic_clock())
    last_progress_ts = last_budget_flush_ts

    def _flush_budget(force: bool = False) -> None:
        nonlocal budget_flushed_pending, last_budget_flush_ts
        if budget_flushed_pending <= 0:
            return
        now_m = float(monotonic_clock())
        if not force and (
            budget_flushed_pending < eff_budget_flush_bytes
            or (now_m - last_budget_flush_ts) < eff_flush_interval_s
        ):
            return
        delta = budget_flushed_pending
        budget_flushed_pending = 0
        last_budget_flush_ts = now_m
        if budget_add_fn is not None:
            new_total = budget_add_fn(delta)
            if daily_budget_bytes > 0 and new_total > daily_budget_bytes:
                raise HFBudgetExhaustedError(
                    f"daily HF budget exceeded mid-stream ({new_total} > {daily_budget_bytes})"
                )

    def _charge_budget(n: int) -> None:
        nonlocal transferred, budget_flushed_pending
        transferred += n
        budget_flushed_pending += n
        if daily_budget_bytes > 0 and (initial_used + transferred) > daily_budget_bytes:
            _flush_budget(force=True)
            raise HFBudgetExhaustedError(
                f"daily HF budget exceeded ({initial_used + transferred} > {daily_budget_bytes})"
            )
        _flush_budget(force=False)

    def _on_chunk_bytes(n: int) -> None:
        nonlocal bytes_done, last_progress_at, last_progress_ts
        bytes_done += n
        if on_progress is None:
            return
        is_complete = bytes_done == plan.total_bytes
        now_m = float(monotonic_clock())
        if is_complete or (
            bytes_done - last_progress_at >= eff_progress_flush_bytes
            and (now_m - last_progress_ts) >= eff_flush_interval_s
        ):
            last_progress_at = bytes_done
            last_progress_ts = now_m
            on_progress(bytes_done, plan.total_bytes)

    def _file_url(rel_path: str) -> str:
        encoded_path = "/".join(quote(seg, safe="") for seg in rel_path.split("/"))
        prefix = "datasets/" if plan.repo_type == "dataset" else ""
        return (
            f"{base}/{prefix}{quote(org, safe='')}/{quote(model, safe='')}"
            f"/resolve/{quote(plan.commit, safe='')}/{encoded_path}"
        )

    need_readme_summary = not bool((plan.summary or "").strip())
    readme_prefix: bytearray | None = None

    def _make_source(fplan: HFFilePlan) -> StreamingFileSource:
        file_url = _file_url(fplan.path)
        capture_readme = need_readme_summary and is_root_readme_path(fplan.path)

        def _open() -> Iterator[bytes]:
            raw_it = _iter_resumable_hf_file(
                file_url,
                expected_size=fplan.size,
                allow_loopback=allow_loopback,
                timeout=timeout,
                pacer=pacer,
                charge_budget=_charge_budget,
                on_chunk_bytes=_on_chunk_bytes,
                stop_event=stop_event,
                max_retries=max_retries,
                chunk_size=chunk_size,
                window_bytes=window_bytes,
                resolver=resolver,
            )
            validated_it = (
                _iter_validated_dataset_stream(plan.repo, fplan, raw_it)
                if plan.repo_type == "dataset"
                else _iter_validated_file_stream(fplan, raw_it)
            )
            if not capture_readme:
                return validated_it
            buf = bytearray()

            def _tap_readme() -> Iterator[bytes]:
                nonlocal readme_prefix
                readme_prefix = buf
                for chunk in validated_it:
                    if len(buf) < README_SUMMARY_MAX_BYTES:
                        rem = README_SUMMARY_MAX_BYTES - len(buf)
                        buf.extend(chunk[:rem])
                    yield chunk

            return _tap_readme()

        return StreamingFileSource(
            path=fplan.path,
            size=fplan.size,
            open_stream=_open,
            expected_sha256=fplan.expected_sha256,
            expected_git_sha1=fplan.expected_git_sha1,
        )

    try:
        dropped_npz: list[str] = []
        for fplan in plan.files:
            if plan.repo_type == "dataset" or not fplan.path.lower().endswith(".npz"):
                continue
            npz_buf = bytearray()
            try:
                for chunk in _iter_resumable_hf_file(
                    _file_url(fplan.path),
                    expected_size=fplan.size,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                    pacer=pacer,
                    charge_budget=_charge_budget,
                    on_chunk_bytes=lambda _n: None,
                    stop_event=stop_event,
                    max_retries=max_retries,
                    chunk_size=chunk_size,
                    window_bytes=window_bytes,
                    resolver=resolver,
                ):
                    npz_buf.extend(chunk)
                    if len(npz_buf) > safety.MAX_NPZ_BYTES:
                        raise HFStreamError(
                            f"{fplan.path}: NPZ exceeded {safety.MAX_NPZ_BYTES} bytes during pre-check"
                        )
                if fplan.expected_sha256 is not None:
                    got_sha = hashlib.sha256(npz_buf).hexdigest()
                    if got_sha != fplan.expected_sha256:
                        raise HFStreamError(
                            f"upstream SHA-256 mismatch for {fplan.path}: "
                            f"expected {fplan.expected_sha256}, got {got_sha}"
                        )
                elif fplan.expected_git_sha1 is not None:
                    h_git = hashlib.sha1(f"blob {len(npz_buf)}\x00".encode("ascii"))
                    h_git.update(npz_buf)
                    got_git = h_git.hexdigest()
                    if got_git != fplan.expected_git_sha1:
                        raise HFStreamError(
                            f"upstream Git blob SHA-1 mismatch for {fplan.path}: "
                            f"expected {fplan.expected_git_sha1}, got {got_git}"
                        )
                try:
                    safety.validate_npz(npz_buf)
                except safety.SafetyError:
                    dropped_npz.append(fplan.path)
            finally:
                npz_buf.clear()

        if dropped_npz:
            dropped_set = set(dropped_npz)
            retained = tuple(fp for fp in plan.files if fp.path not in dropped_set)
            plan = replace(
                plan,
                files=retained,
                total_bytes=sum(fp.size for fp in retained),
                skipped_unsafe=(*plan.skipped_unsafe, *dropped_npz),
            )
        if plan.skipped_unsafe:
            _LOG.warning(
                "dropped .npz file(s) from %s: %s",
                plan.repo,
                ", ".join(plan.skipped_unsafe),
            )

        sources = [_make_source(fp) for fp in plan.files]
        built = build_profile_torrent_from_sources(
            PROFILE_PF_HYBRID,
            sources,
            eff_trackers,
            repo=upstream,
            web_seeds=[],  # Explicit M10 D5 scope: keep web_seeds=[] on pf-hybrid-1 manifests.
        )
    finally:
        _flush_budget(force=True)

    if len(built.raw) > TORRENT_BLOB_MAX_BYTES:
        raise HFSkippedError(
            "torrent_metadata_too_large",
            f"{plan.repo} .torrent metadata ({len(built.raw)} bytes) exceeds 2 MiB cap",
        )
    eff_plan = plan
    summary_from_readme = False
    if need_readme_summary and readme_prefix:
        try:
            extracted = extract_readme_summary(bytes(readme_prefix))
        finally:
            readme_prefix.clear()
        if extracted:
            eff_plan = replace(plan, summary=extracted)
            summary_from_readme = True
    return HFStreamResult(
        plan=eff_plan,
        built=built,
        transferred_bytes=transferred,
        summary_from_readme=summary_from_readme,
    )
