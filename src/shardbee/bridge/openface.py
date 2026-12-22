"""OpenFace GET-only, SSRF-safe, cached API client and strict offline torrent verifier (D3/D4/D8/D10)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from shardbee import safety
from shardbee.bridge.verify import VerifiedExternalTorrent, verify_external_torrent
from shardbee.constants import (
    DEFAULT_OF_API,
    NEUTRAL_USER_AGENT,
    PROFILE_OF_CANONICAL,
    UNSPECIFIED_LICENSE,
)
from shardbee.net import open_http_safe
from shardbee.safety import is_openface_url
from shardbee.torrent.profile import parse_torrent

MAX_OF_JSON_BYTES = 4 * 1024 * 1024
MAX_OF_TORRENT_BYTES = 16 * 1024 * 1024
DEFAULT_OF_CACHE_TTL_S = 300.0

_HEX40 = re.compile(r"^[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_MAX_AGE_RE = re.compile(r"max-age=(\d+)", re.I | re.A)


class OpenFaceError(RuntimeError):
    """Raised when OpenFace API returns an error/invalid payload or candidate verification fails."""


class OpenFaceOrderConflictError(OpenFaceError):
    """Raised when an OpenFace torrent fails the pure-Python whole-path vs per-segment order gate."""


@dataclass(frozen=True)
class OpenFaceRepoEntry:
    repo_id: str
    repo_type: str
    revision: str
    infohash_v1: str
    infohash_v2: str
    piece_length: int
    total_size_bytes: int
    license: str
    security_status: str
    has_pickle_files: bool
    seeder_count: int
    tracker_seeders: int
    health: str
    has_torrent_blob: bool
    trackers: tuple[str, ...]
    files: tuple[dict[str, Any], ...]


def _extract_error_msg(raw: bytes) -> str:
    try:
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
            return parsed["error"]
    except Exception:
        pass
    return raw[:200].decode("utf-8", errors="replace").strip()


def _ttl_from_headers(headers: dict[str, str], default_ttl: float) -> float:
    cc = headers.get("cache-control", "")
    if "no-store" in cc.lower():
        return 0.0
    if m := _MAX_AGE_RE.search(cc):
        return max(0.0, float(int(m.group(1))))
    return max(0.0, default_ttl)


def _nonneg_int(d: dict[str, Any], key: str) -> int | None:
    if key not in d:
        return 0
    val = d[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return None
    return val


def parse_openface_entry(raw: Any) -> OpenFaceRepoEntry | None:
    """Parse one OpenFace catalog Entry; return None for placeholders, datasets, subsets, or parts (D3/D11)."""
    if not isinstance(raw, dict):
        return None
    if raw.get("has_torrent_blob") is not True:
        return None
    m = raw.get("manifest")
    if not isinstance(m, dict):
        return None
    if m.get("repo_type") != "model":
        return None
    if m.get("subset") or m.get("include_prefixes") or m.get("part_index") or m.get("part_total"):
        return None
    repo_id = m.get("repo_id")
    rev = m.get("revision")
    v1 = m.get("infohash_v1")
    v2 = m.get("infohash_v2")
    files = m.get("files")
    if (
        not isinstance(repo_id, str)
        or not isinstance(rev, str)
        or not _HEX40.match(rev.lower())
        or not isinstance(v1, str)
        or not _HEX40.match(v1.lower())
        or not isinstance(v2, str)
        or not _HEX64.match(v2.lower())
        or not isinstance(files, list)
        or not files
    ):
        return None
    for f in files:
        if (
            not isinstance(f, dict)
            or not isinstance(f.get("path"), str)
            or not f["path"]
            or "size_bytes" not in f
            or _nonneg_int(f, "size_bytes") is None
            or ("sha256" in f and not isinstance(f["sha256"], str))
        ):
            return None
    try:
        segs = safety.validate_rel_path(repo_id)
    except safety.SafetyError:
        return None
    if len(segs) != 2:
        return None
    plen = _nonneg_int(m, "piece_length")
    total_sz = _nonneg_int(m, "total_size_bytes")
    seeders = _nonneg_int(raw, "seeder_count")
    t_seeders = _nonneg_int(raw, "tracker_seeders")
    if plen is None or total_sz is None or seeders is None or t_seeders is None:
        return None
    sec = m.get("security") if isinstance(m.get("security"), dict) else {}
    raw_lic = m.get("license")
    health, sec_st = raw.get("health", ""), sec.get("status", "unknown")
    if not (isinstance(health, str) and isinstance(sec_st, str)):
        return None
    if raw_lic is None:
        lic = UNSPECIFIED_LICENSE
    elif isinstance(raw_lic, str):
        lic = raw_lic.strip() or UNSPECIFIED_LICENSE
    else:
        return None
    raw_trackers = m.get("trackers") if isinstance(m.get("trackers"), list) else []
    trackers = tuple(str(t) for t in raw_trackers if isinstance(t, str) and not is_openface_url(t))
    return OpenFaceRepoEntry(
        repo_id=repo_id,
        repo_type="model",
        revision=rev.lower(),
        infohash_v1=v1.lower(),
        infohash_v2=v2.lower(),
        piece_length=plen,
        total_size_bytes=total_sz,
        license=lic,
        security_status=sec_st or "unknown",
        has_pickle_files=bool(sec.get("has_pickle_files", False)),
        seeder_count=seeders,
        tracker_seeders=t_seeders,
        health=health,
        has_torrent_blob=True,
        trackers=trackers,
        files=tuple(files),
    )


class OpenFaceClient:
    """Stealth GET-only, no-redirect, SSRF-safe, cached client for OpenFace public APIs (D3/D8/D10)."""

    def __init__(
        self,
        base_url: str = DEFAULT_OF_API,
        *,
        timeout: float = 15.0,
        allow_loopback: bool = False,
        cache_dir: Path | str | None = None,
        cache_ttl: float = DEFAULT_OF_CACHE_TTL_S,
        user_agent: str = NEUTRAL_USER_AGENT,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.allow_loopback = allow_loopback
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.cache_ttl = cache_ttl
        self.user_agent = user_agent
        self._mem_cache: dict[str, tuple[float, int, bytes]] = {}

    def _cache_file(self, url: str) -> Path | None:
        if self.cache_dir is None:
            return None
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{key}.cache"

    def _read_cache(self, url: str, *, immutable: bool = False) -> tuple[int, bytes] | None:
        now = time.time()
        if (hit := self._mem_cache.get(url)) is not None:
            exp, st, raw = hit
            if immutable or exp > now:
                return st, raw
            self._mem_cache.pop(url, None)
        cf = self._cache_file(url)
        if cf is not None and cf.is_file():
            with contextlib.suppress(OSError, ValueError, TypeError, json.JSONDecodeError):
                raw_disk = cf.read_bytes()
                nl = raw_disk.find(b"\n")
                if nl > 0:
                    meta = json.loads(raw_disk[:nl].decode("utf-8"))
                    exp = float(meta.get("expires_at", 0.0))
                    st = int(meta.get("status", 0))
                    payload = raw_disk[nl + 1 :]
                    if immutable or exp > now:
                        self._mem_cache[url] = (exp, st, payload)
                        return st, payload
        return None

    def _write_cache(self, url: str, status: int, raw: bytes, ttl: float) -> None:
        if ttl <= 0:
            return
        exp = time.time() + ttl
        self._mem_cache[url] = (exp, status, raw)
        cf = self._cache_file(url)
        if cf is not None:
            with contextlib.suppress(OSError):
                cf.parent.mkdir(parents=True, exist_ok=True)
                hdr = json.dumps({"expires_at": exp, "status": status}).encode("utf-8") + b"\n"
                tmp = cf.with_suffix(".tmp")
                tmp.write_bytes(hdr + raw)
                tmp.replace(cf)

    def _torrent_cache_key(self, ih: str) -> str:
        return f"v2/{urljoin(self.base_url + '/', f'api/v1/torrents/{ih}.torrent')}"

    def _get(
        self,
        path: str,
        *,
        accept: str,
        max_bytes: int,
        immutable: bool = False,
        cache_404: bool = False,
        cache_key: str | None = None,
    ) -> tuple[int, bytes]:
        if path.startswith("/ws/") or "/ws/" in urlsplit(path).path:
            raise OpenFaceError("refusing to contact OpenFace /ws/ endpoint (D10)")
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        ck = cache_key or url
        if (cached := self._read_cache(ck, immutable=immutable)) is not None:
            return cached
        hdrs = {
            "User-Agent": self.user_agent,
            "Accept": accept,
        }
        with open_http_safe(
            "GET",
            url,
            headers=hdrs,
            timeout=self.timeout,
            max_redirects=0,
            allow_loopback=self.allow_loopback,
        ) as (status, resp_hdrs, resp, _):
            buf = bytearray()
            while chunk := resp.read(65536):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise OpenFaceError(f"OpenFace response exceeds {max_bytes} byte limit")
            raw = bytes(buf)
        if status == 200 or (cache_404 and status == 404):
            ttl = 86400.0 * 365 if immutable else _ttl_from_headers(resp_hdrs, self.cache_ttl)
            if not immutable:
                self._write_cache(ck, status, raw, ttl)
        return status, raw

    def lookup_repo(self, repo_id: str) -> OpenFaceRepoEntry | None:
        """Fetch ONE GET /api/v1/repos/model/<org>/<repo> and parse if eligible (D3/D11)."""
        segs = safety.validate_rel_path(repo_id)
        if len(segs) != 2:
            raise OpenFaceError(f"invalid HF model repo_id (expected org/model): {repo_id!r}")
        org, model = quote(segs[0], safe=""), quote(segs[1], safe="")
        status, raw = self._get(
            f"/api/v1/repos/model/{org}/{model}",
            accept="application/json",
            max_bytes=MAX_OF_JSON_BYTES,
            cache_404=True,
        )
        if status == 404:
            return None
        if status != 200:
            raise OpenFaceError(
                f"GET /api/v1/repos/model/{repo_id} failed (HTTP {status}): {_extract_error_msg(raw)}"
            )
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpenFaceError(f"malformed OpenFace JSON for {repo_id}: {exc}") from exc
        entry = parse_openface_entry(parsed)
        if entry is None or entry.repo_id.lower() != repo_id.lower():
            return None
        return entry

    def download_torrent(self, infohash_v2: str) -> bytes | None:
        """Fetch GET /api/v1/torrents/<infohash_v2>.torrent (16 MiB cap; cached only after verify)."""
        ih = infohash_v2.lower().strip()
        if not _HEX64.match(ih):
            raise OpenFaceError(f"invalid infohash_v2: {infohash_v2!r}")
        path = f"/api/v1/torrents/{ih}.torrent"
        status, raw = self._get(
            path,
            accept="application/x-bittorrent, */*",
            max_bytes=MAX_OF_TORRENT_BYTES,
            immutable=True,
            cache_key=self._torrent_cache_key(ih),
        )
        if status == 404:
            return None
        if status != 200:
            raise OpenFaceError(
                f"GET /api/v1/torrents/{ih}.torrent failed (HTTP {status}): {_extract_error_msg(raw)}"
            )
        return raw

    def cache_verified_torrent(self, infohash_v2: str, raw: bytes) -> None:
        """Persist a verified .torrent into the immutable cache after hash + piece-layer checks."""
        ih = infohash_v2.lower().strip()
        if not _HEX64.match(ih):
            return
        with contextlib.suppress(ValueError):
            meta = parse_torrent(raw)
            plen = meta.piece_length
            if meta.btmh == ih and all(
                f.length <= plen
                or (
                    f.pieces_root in meta.piece_layers
                    and len(meta.piece_layers[f.pieces_root]) == -(-f.length // plen) * 32
                )
                for f in meta.regular_files
            ):
                self._write_cache(self._torrent_cache_key(ih), 200, raw, 86400.0 * 365)

    def fetch_endangered(self, *, limit: int = 50) -> list[OpenFaceRepoEntry]:
        """One cached read-only GET /api/v1/swarm/endangered?verified=true&limit=N (models only, D8)."""
        eff_limit = max(1, min(500, int(limit)))
        status, raw = self._get(
            f"/api/v1/swarm/endangered?verified=true&limit={eff_limit}",
            accept="application/json",
            max_bytes=MAX_OF_JSON_BYTES,
        )
        if status != 200:
            raise OpenFaceError(
                f"GET /api/v1/swarm/endangered failed (HTTP {status}): {_extract_error_msg(raw)}"
            )
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpenFaceError(f"malformed endangered response: {exc}") from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("items"), list):
            raise OpenFaceError("invalid endangered response shape")
        out: list[OpenFaceRepoEntry] = []
        for item in parsed["items"]:
            if (entry := parse_openface_entry(item)) is not None:
                out.append(entry)
        return out


def verify_of_torrent_for_files(
    hf_repo: str,
    commit: str,
    torrent_bytes: bytes,
    staged_dir: Path,
    safe_files: dict[str, tuple[int, str]],
    *,
    entry: OpenFaceRepoEntry | None = None,
    enforce_profile_plen: bool = True,
    extra_trackers: list[str] | None = None,
) -> VerifiedExternalTorrent:
    """Strictly verify a candidate OpenFace .torrent against staged verified HF files (D3/D4/D5/D10)."""
    if entry is not None:
        if entry.repo_id.lower() != hf_repo.lower():
            raise OpenFaceError(
                f"OpenFace repo mismatch: catalog has {entry.repo_id!r}, requested {hf_repo!r}"
            )
        if entry.revision != commit.lower():
            raise OpenFaceError(
                f"OpenFace revision mismatch for {hf_repo}: catalog has {entry.revision}, requested {commit}"
            )
        by_path = {
            str(f.get("path")): f
            for f in entry.files
            if isinstance(f, dict) and isinstance(f.get("path"), str)
        }
        for hf_path, (exp_sz, exp_sha) in safe_files.items():
            mf = by_path.get(hf_path)
            if mf is None:
                raise OpenFaceError(f"OpenFace catalog manifest missing {hf_path!r}")
            sz, sha_val = mf.get("size_bytes"), mf.get("sha256")
            if (
                isinstance(sz, bool)
                or not isinstance(sz, int)
                or sz != exp_sz
                or not isinstance(sha_val, str)
                or sha_val.lower() != exp_sha
            ):
                raise OpenFaceError(f"OpenFace catalog digest/size mismatch for {hf_path!r}")

    repo_for_name = entry.repo_id if entry is not None else hf_repo
    verified = verify_external_torrent(
        PROFILE_OF_CANONICAL,
        repo_for_name,
        torrent_bytes,
        staged_dir,
        safe_files,
        commit=commit,
        expected_btih=entry.infohash_v1 if entry is not None else None,
        expected_btmh=entry.infohash_v2 if entry is not None else None,
        require_identity_map=True,
        enforce_profile_plen=enforce_profile_plen,
        extra_trackers=[
            *(entry.trackers if entry is not None else ()),
            *(extra_trackers or ()),
        ],
        error_cls=OpenFaceError,
        order_conflict_cls=OpenFaceOrderConflictError,
    )
    # D10: never leak openface.co URLs into manifests.
    clean_trackers = tuple(t for t in verified.trackers if not is_openface_url(t))
    return replace(verified, trackers=clean_trackers)
