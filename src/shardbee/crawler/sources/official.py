"""Official creator-published BitTorrent v1 magnet registry source (M9 D4/D5)."""

from __future__ import annotations

import logging
from pathlib import Path

from shardbee.crawler.policy import CrawledCandidate
from shardbee.crawler.registry import load_official_registry

_LOG = logging.getLogger(__name__)


def collect_official_candidates(
    registry_path: Path | str | None = None,
) -> list[CrawledCandidate]:
    """Load verified official_registry.json entries as auto-publish CrawledCandidates."""
    entries = load_official_registry(registry_path)
    out: list[CrawledCandidate] = []
    for e in entries:
        if any(str(f.get("path", "")).lower().endswith(".npz") for f in e.files):
            _LOG.warning("skipping official registry entry %s: contains .npz file", e.repo)
            continue
        out.append(
            CrawledCandidate(
                source="official",
                btih=e.btih,
                repo=e.repo,
                license=e.license,
                files=e.files,
                trackers=e.trackers,
                summary=e.summary,
                source_url=e.source_url,
                auto_publish=True,
                review_reason="",
            )
        )
    return out
