"""Loader and strict validator for official_registry.json (M9 D4/D5)."""

from __future__ import annotations

import importlib.resources
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.crawler.policy import (
    clean_summary,
    is_valid_btih,
    merge_crawler_trackers,
    sanitize_source_url,
)
from shardbee.licenses import normalize_license


@dataclass(frozen=True)
class OfficialRegistryEntry:
    btih: str
    creator: str
    repo: str
    license: str
    source_url: str | None
    summary: str
    trackers: tuple[str, ...]
    files: tuple[dict[str, Any], ...] = ()


def load_official_registry(path: Path | str | None = None) -> tuple[OfficialRegistryEntry, ...]:
    """Load and strictly validate official_registry.json (from file path or bundled package data)."""
    if path is not None:
        raw_text = Path(path).read_text(encoding="utf-8")
    else:
        res = importlib.resources.files("shardbee.crawler").joinpath(
            "registry", "official_registry.json"
        )
        raw_text = res.read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
        raise TypeError("official_registry.json must be a JSON object with an 'entries' list")

    entries: list[OfficialRegistryEntry] = []
    seen_btihs: set[str] = set()
    for idx, item in enumerate(doc["entries"]):
        if not isinstance(item, dict):
            raise TypeError(f"official_registry entry[{idx}] must be an object")
        btih = str(item.get("btih", "")).strip().lower()
        if not is_valid_btih(btih):
            raise ValueError(f"official_registry entry[{idx}] has invalid btih: {btih!r}")
        if btih in seen_btihs:
            raise ValueError(f"official_registry duplicate btih: {btih}")
        creator = clean_summary(item.get("creator"), max_len=64)
        if not creator:
            raise ValueError(f"official_registry entry[{idx}] missing valid creator")
        repo = str(item.get("repo", "")).strip()
        if not repo or len(repo) > 200 or "openface.co" in repo.lower():
            raise ValueError(f"official_registry entry[{idx}] has invalid repo: {repo!r}")
        safety.validate_rel_path(repo)
        raw_lic = item.get("license")
        if raw_lic is not None and not isinstance(raw_lic, str):
            raise TypeError(f"official_registry entry[{idx}] license must be a string")
        lic = normalize_license(raw_lic, reject_openface=True)
        raw_url = item.get("source_url")
        if raw_url is not None and str(raw_url).strip():
            src_url = sanitize_source_url(str(raw_url))
            if src_url is None:
                raise ValueError(f"official_registry entry[{idx}] has disallowed source_url")
        else:
            src_url = None
        summary = clean_summary(item.get("summary"), max_len=500)
        raw_trackers = item.get("trackers", [])
        if raw_trackers is None:
            raw_trackers = []
        if not isinstance(raw_trackers, list):
            raise TypeError(f"official_registry entry[{idx}] trackers must be a list")
        trackers = merge_crawler_trackers(raw_trackers)
        raw_files = item.get("files", [])
        if raw_files is None:
            raw_files = []
        if not isinstance(raw_files, list):
            raise TypeError(f"official_registry entry[{idx}] files must be a list")
        files: list[dict[str, Any]] = []
        for fi in raw_files:
            if not isinstance(fi, dict):
                raise TypeError(f"official_registry entry[{idx}] file entry must be an object")
            fpath = str(fi.get("path", ""))
            fsize = fi.get("size")
            if isinstance(fsize, bool) or not isinstance(fsize, int) or fsize < 0:
                raise ValueError(f"official_registry entry[{idx}] invalid file size for {fpath!r}")
            safety.validate_rel_path(fpath)
            role = safety.classify_ext_v1_file_role(fpath)
            files.append({"path": fpath, "size": fsize, "role": role})
        seen_btihs.add(btih)
        entries.append(
            OfficialRegistryEntry(
                btih=btih,
                creator=creator,
                repo=repo,
                license=lic,
                source_url=src_url,
                summary=summary,
                trackers=trackers,
                files=tuple(files),
            )
        )
    return tuple(entries)
