"""Pure-Python trending Hugging Face model poller for zero-disk streaming crawler (M10 D5).

Strictly libtorrent-free and zero shardbee.bridge imports.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from shardbee import net
from shardbee.constants import DEFAULT_HF_ENDPOINT, DEFAULT_HF_MIN_DOWNLOADS
from shardbee.crawler.hfstream import (
    HFStreamError,
    extract_hf_license,
    hf_allowed_schemes,
    make_hf_header_factory,
    validate_hf_repo_id,
)

DEFAULT_HF_TRENDING_LIMIT = 50
MAX_HF_TRENDING_JSON_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class HFTrendingCandidate:
    repo: str
    license: str
    downloads: int


def fetch_hf_trending_candidates(
    *,
    hf_endpoint: str = DEFAULT_HF_ENDPOINT,
    limit: int = DEFAULT_HF_TRENDING_LIMIT,
    min_downloads: int = DEFAULT_HF_MIN_DOWNLOADS,
    allow_loopback: bool = False,
    timeout: float = 20.0,
    resolver: Callable[[str, int], Any] | None = None,
) -> list[HFTrendingCandidate]:
    """Poll /api/models?sort=trendingScore&direction=-1&limit=50 for accessible repos."""
    eff_limit = max(1, min(int(limit), 100))
    url = f"{hf_endpoint.rstrip('/')}/api/models?sort=trendingScore&direction=-1&limit={eff_limit}"
    raw = net.read_http_safe(
        url,
        header_factory=make_hf_header_factory(allow_loopback=allow_loopback),
        timeout=timeout,
        max_redirects=5,
        max_bytes=MAX_HF_TRENDING_JSON_BYTES,
        allow_loopback=allow_loopback,
        allowed_schemes=hf_allowed_schemes(allow_loopback),
        resolver=resolver,
    )
    try:
        items = net.parse_json_bytes_bounded(raw)
    except ValueError as exc:
        raise HFStreamError(f"invalid HF trending JSON: {exc}") from exc
    if not isinstance(items, list):
        raise HFStreamError("HF trending response must be a JSON array")

    out: list[HFTrendingCandidate] = []
    seen: set[str] = set()
    for entry in items:
        if not isinstance(entry, dict):
            continue
        if entry.get("private") or entry.get("gated") or entry.get("disabled"):
            continue
        raw_id = entry.get("id") or entry.get("modelId")
        if not isinstance(raw_id, str):
            continue
        try:
            org, model = validate_hf_repo_id(raw_id)
        except HFStreamError:
            continue
        repo = f"{org}/{model}"
        if repo in seen:
            continue
        raw_dl = entry.get("downloads", 0)
        if isinstance(raw_dl, bool) or not isinstance(raw_dl, int) or raw_dl < int(min_downloads):
            continue
        lic = extract_hf_license(
            tags=entry.get("tags") if isinstance(entry.get("tags"), list) else (),
            card_data=entry.get("cardData") if isinstance(entry.get("cardData"), dict) else None,
        )
        seen.add(repo)
        out.append(HFTrendingCandidate(repo=repo, license=lic, downloads=raw_dl))
    return out
