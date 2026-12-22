"""Pirate Face API client and strict offline verification of candidate PF torrents (D11)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin

from shardbee.bridge.verify import VerifiedExternalTorrent, verify_external_torrent
from shardbee.constants import DEFAULT_PF_API, PROFILE_PF_HYBRID
from shardbee.net import open_http_safe

MAX_PF_TORRENT_BYTES = 4 * 1024 * 1024
MAX_SHA256_BATCH = 100


class PirateFaceError(RuntimeError):
    """Raised when Pirate Face API returns an unreadable or invalid response."""


VerifiedPFTorrent = VerifiedExternalTorrent


class PirateFaceClient:
    """Quiet, no-redirect SSRF-safe client for Pirate Face's public lookup API (D11)."""

    def __init__(
        self, base_url: str = DEFAULT_PF_API, *, timeout: float = 15.0, allow_loopback: bool = False
    ) -> None:
        self.base_url, self.timeout, self.allow_loopback = (
            base_url.rstrip("/"),
            timeout,
            allow_loopback,
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str | None = None,
        max_bytes: int = MAX_PF_TORRENT_BYTES,
    ) -> tuple[int, bytes]:
        url = (
            path
            if path.startswith(("http://", "https://"))
            else urljoin(self.base_url + "/", path.lstrip("/"))
        )
        hdrs = {
            "Accept": "application/json",
            **({"Content-Type": content_type} if content_type else {}),
        }
        with open_http_safe(
            method,
            url,
            headers=hdrs,
            body=body,
            timeout=self.timeout,
            max_redirects=0,
            allow_loopback=self.allow_loopback,
        ) as (status, _, resp, _):
            buf = bytearray()
            while chunk := resp.read(65536):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise PirateFaceError(f"PF response exceeds {max_bytes} byte limit")
            return status, bytes(buf)

    def rows_by_sha256(self, digests: list[str]) -> dict[str, list[dict[str, Any]]]:
        """POST /api/files/by-sha256 in batches of <=100 digests, matching Pirate Face's real API contract."""
        clean, out = sorted({d.lower() for d in digests if d}), {}
        for i in range(0, len(clean), MAX_SHA256_BATCH):
            batch = clean[i : i + MAX_SHA256_BATCH]
            status, raw = self._request(
                "POST",
                "/api/files/by-sha256",
                body=json.dumps({"hashes": batch}).encode("utf-8"),
                content_type="application/json",
            )
            if status != 200 or not isinstance(parsed := json.loads(raw.decode("utf-8")), dict):
                raise PirateFaceError(f"POST /api/files/by-sha256 failed (HTTP {status})")
            for d in batch:
                if not isinstance(rows := parsed.get(d), list):
                    raise PirateFaceError(f"missing/invalid row list for {d}")
                out[d] = [
                    r for r in rows if isinstance(r, dict) and r.get("repoId") and r.get("path")
                ]
        return out

    def lookup_repo(self, repo_id: str, *, quant: str | None = None) -> dict[str, Any] | None:
        status, raw = self._request(
            "GET",
            f"/api/torrents?{urlencode({'repo': repo_id, **({'quant': quant} if quant else {})})}",
        )
        if status in (404, 401, 403):
            return None
        if status != 200:
            raise PirateFaceError(f"GET /api/torrents failed: HTTP {status}")
        return data if isinstance(data := json.loads(raw.decode("utf-8")), dict) else None

    def download_torrent(self, path: str) -> bytes | None:
        status, raw = self._request("GET", path, max_bytes=MAX_PF_TORRENT_BYTES)
        return raw if status == 200 else None


def verify_pf_torrent_for_files(
    hf_repo: str,
    torrent_bytes: bytes,
    staged_dir: Path,
    safe_files: dict[str, tuple[int, str]],
    *,
    enforce_profile_plen: bool = True,
    extra_trackers: list[str] | None = None,
) -> VerifiedPFTorrent:
    """Strictly verify a candidate PF .torrent against staged verified HF files (D11)."""
    return verify_external_torrent(
        PROFILE_PF_HYBRID,
        hf_repo,
        torrent_bytes,
        staged_dir,
        safe_files,
        require_identity_map=False,
        enforce_profile_plen=enforce_profile_plen,
        extra_trackers=extra_trackers,
        error_cls=PirateFaceError,
    )
