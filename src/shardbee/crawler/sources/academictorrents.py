"""Academic Torrents RSS/database XML crawler with XXE-proof expat parser & v1 .torrent gate (M9 D5)."""

from __future__ import annotations

import asyncio
import http.client
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from xml.parsers import expat

from shardbee import safety
from shardbee.crawler.policy import (
    CrawledCandidate,
    clean_summary,
    has_safe_weights,
    is_valid_btih,
    merge_crawler_trackers,
    sanitize_repo_slug,
)
from shardbee.licenses import extract_display_license
from shardbee.net import open_http_safe
from shardbee.torrent.v1 import DEFAULT_V1_TORRENT_MAX_BYTES, parse_v1_torrent

DEFAULT_AT_BASE_URL = "https://academictorrents.com"
DEFAULT_AT_RSS_URL = f"{DEFAULT_AT_BASE_URL}/rss.xml"
DEFAULT_AT_DB_URL = f"{DEFAULT_AT_BASE_URL}/database.xml"
ACADEMIC_TORRENTS_DETAIL_PREFIX = "https://academictorrents.com/details/"
MAX_AT_XML_BYTES = 64 * 1024 * 1024  # 64 MiB cap
MAX_AT_XML_DEPTH = 32
MAX_AT_FIELD_CHARS = 16_384
MAX_AT_TORRENT_BYTES = DEFAULT_V1_TORRENT_MAX_BYTES  # 4 MiB cap
DEFAULT_AT_FETCH_INTERVAL_S = 1.0  # <= 1 req/s

_AI_MODEL_RE = re.compile(
    r"(?:"
    r"\b(?:safetensors|gguf|llm|llms|vlm|mistral|mixtral|llama|qwen|deepseek|gemma|"
    r"phi-[1-4]|whisper|flux|stable[- ]?diffusion|falcon|starcoder|codellama|codestral|"
    r"bert|roberta|bge-|e5-|nomic|jina|olmo|smollm|internlm|yi-\d|vicuna|hermes|"
    r"weights|checkpoint|checkpoints|pretrained|fine-?tuned|instruct|quantized|lora)\b"
    r"|\b\d+(?:\.\d+)?[bBmM]\b"
    r")",
    re.IGNORECASE,
)


class XMLSecurityError(ValueError):
    """Raised when XML input contains forbidden <!DOCTYPE> or <!ENTITY> declarations."""


@dataclass(frozen=True)
class AcademicTorrentsItem:
    btih: str
    title: str
    category: str
    description: str
    license_raw: str
    link: str


def is_ai_model_candidate(item: AcademicTorrentsItem) -> bool:
    """Return True iff an Academic Torrents XML item is a Dataset matching AI model heuristics."""
    if item.category.strip().lower() != "dataset":
        return False
    haystack = f"{item.title}\n{item.description}"
    if "openface.co" in haystack.lower():
        return False
    return bool(_AI_MODEL_RE.search(haystack))


def parse_academictorrents_xml(
    raw_xml: bytes, *, max_bytes: int = MAX_AT_XML_BYTES
) -> list[AcademicTorrentsItem]:
    """Parse Academic Torrents rss.xml or database.xml with expat, strictly forbidding DOCTYPE/ENTITY."""
    if not isinstance(raw_xml, (bytes, bytearray)):
        raise TypeError("XML input must be bytes")
    if len(raw_xml) > max_bytes:
        raise ValueError(f"XML payload exceeds maximum size ({max_bytes} bytes)")

    items: list[AcademicTorrentsItem] = []
    in_item = False
    cur_tag: str | None = None
    cur_fields: dict[str, list[str]] = {}
    cur_lens: dict[str, int] = {}
    depth = 0
    _WANTED = frozenset({"title", "category", "infohash", "description", "license", "link"})

    def _forbid_doctype(*_args: Any) -> None:
        raise XMLSecurityError("XML <!DOCTYPE> declarations are strictly forbidden")

    def _forbid_entity(*_args: Any) -> None:
        raise XMLSecurityError("XML <!ENTITY> declarations are strictly forbidden")

    def _forbid_external(*_args: Any) -> int:
        raise XMLSecurityError("XML external entities are strictly forbidden")

    def _start(name: str, _attrs: dict[str, str]) -> None:
        nonlocal in_item, cur_tag, cur_fields, cur_lens, depth
        depth += 1
        if depth > MAX_AT_XML_DEPTH:
            raise XMLSecurityError(f"XML nesting depth exceeded {MAX_AT_XML_DEPTH}")
        low = name.lower().rsplit(":", 1)[-1]
        if low == "item":
            in_item = True
            cur_tag = None
            cur_fields = {}
            cur_lens = {}
        elif in_item and low in _WANTED:
            cur_tag = low
            cur_fields.setdefault(low, [])
            cur_lens.setdefault(low, 0)

    def _end(name: str) -> None:
        nonlocal in_item, cur_tag, cur_fields, cur_lens, depth
        depth = max(0, depth - 1)
        low = name.lower().rsplit(":", 1)[-1]
        if low == "item" and in_item:
            btih = "".join(cur_fields.get("infohash", ())).strip().lower()
            title = "".join(cur_fields.get("title", ())).strip()
            category = "".join(cur_fields.get("category", ())).strip()
            desc = "".join(cur_fields.get("description", ())).strip()
            lic = "".join(cur_fields.get("license", ())).strip()
            link = "".join(cur_fields.get("link", ())).strip()
            if is_valid_btih(btih) and title:
                items.append(
                    AcademicTorrentsItem(
                        btih=btih,
                        title=title,
                        category=category,
                        description=desc,
                        license_raw=lic,
                        link=link,
                    )
                )
            in_item = False
            cur_tag = None
            cur_fields = {}
            cur_lens = {}
        elif in_item and low == cur_tag:
            cur_tag = None

    def _char(data: str) -> None:
        if in_item and cur_tag is not None:
            used = cur_lens[cur_tag]
            rem = MAX_AT_FIELD_CHARS - used
            if rem > 0 and data:
                piece = data[:rem]
                cur_fields[cur_tag].append(piece)
                cur_lens[cur_tag] = used + len(piece)

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _forbid_doctype
    parser.EntityDeclHandler = _forbid_entity
    parser.UnparsedEntityDeclHandler = _forbid_entity
    parser.ExternalEntityRefHandler = _forbid_external
    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.CharacterDataHandler = _char
    try:
        parser.Parse(bytes(raw_xml), True)
    except XMLSecurityError:
        raise
    except expat.ExpatError as exc:
        raise ValueError(f"malformed Academic Torrents XML: {exc}") from exc
    return items


async def _fetch_bounded_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout: float = 30.0,
    allow_loopback: bool = False,
) -> bytes:
    if safety.is_openface_url(url) or "openface.co" in url.lower():
        raise ValueError("refusing disallowed URL")
    if not allow_loopback and not url.lower().startswith("https://"):
        raise ValueError("Academic Torrents fetches require https://")

    def _sync_fetch() -> bytes:
        with open_http_safe(
            "GET",
            url,
            timeout=timeout,
            allow_loopback=allow_loopback,
            max_redirects=0,
        ) as (status, _hdrs, resp, _final_url):
            if status != 200:
                raise OSError(f"HTTP {status} fetching {url}")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65_536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"response from {url} exceeded {max_bytes} bytes")
                chunks.append(chunk)
            return b"".join(chunks)

    return await asyncio.to_thread(_sync_fetch)


def evaluate_academictorrents_torrent(
    item: AcademicTorrentsItem, torrent_bytes: bytes
) -> CrawledCandidate | None:
    """Inspect downloaded .torrent bytes; return CrawledCandidate if 100% safe weights, else None."""
    try:
        meta = parse_v1_torrent(
            torrent_bytes,
            expected_btih=item.btih,
            require_all_safe=True,
            max_bytes=MAX_AT_TORRENT_BYTES,
        )
        manifest_files = meta.manifest_files()
    except (ValueError, TypeError, safety.SafetyError):
        return None
    if not has_safe_weights(manifest_files):
        return None

    repo = sanitize_repo_slug(item.title, prefix="academictorrents", fallback_btih=item.btih)
    summary = clean_summary(item.description or item.title, max_len=500)
    lic = extract_display_license(item.license_raw, f"{item.title}\n{item.description}")
    trackers = merge_crawler_trackers(meta.trackers)
    canonical_url = f"{ACADEMIC_TORRENTS_DETAIL_PREFIX}{item.btih}"

    return CrawledCandidate(
        source="academic_torrents",
        btih=item.btih,
        repo=repo,
        license=lic,
        files=tuple(manifest_files),
        trackers=trackers,
        summary=summary,
        source_url=canonical_url,
        auto_publish=True,
        review_reason="",
        incompatible_license=False,
    )


async def crawl_academictorrents_feed(
    feed_url: str,
    *,
    torrent_url_template: str = f"{DEFAULT_AT_BASE_URL}/download/{{btih}}.torrent",
    known_btihs: set[str] | frozenset[str] = frozenset(),
    on_inspected: Callable[[str, str], None] | None = None,
    max_candidates: int = 50,
    fetch_interval_s: float = DEFAULT_AT_FETCH_INTERVAL_S,
    timeout: float = 30.0,
    allow_loopback: bool = False,
    clock: Callable[[], float] = time.monotonic,
) -> list[CrawledCandidate]:
    """Fetch an Academic Torrents XML feed, inspect candidate .torrents at <=1 req/s, return safe hits."""
    raw_xml = await _fetch_bounded_bytes(
        feed_url,
        max_bytes=MAX_AT_XML_BYTES,
        timeout=timeout,
        allow_loopback=allow_loopback,
    )
    items = parse_academictorrents_xml(raw_xml, max_bytes=MAX_AT_XML_BYTES)

    candidates: list[CrawledCandidate] = []
    seen_btihs: set[str] = set()
    last_fetch: float | None = None
    fetched_count = 0

    for item in items:
        if fetched_count >= max_candidates:
            break
        if item.btih in known_btihs or item.btih in seen_btihs:
            continue
        if not is_ai_model_candidate(item):
            continue
        seen_btihs.add(item.btih)

        if last_fetch is not None and fetch_interval_s > 0.0:
            gap = clock() - last_fetch
            if gap < fetch_interval_s:
                await asyncio.sleep(fetch_interval_s - gap)
        t_url = torrent_url_template.format(btih=item.btih)
        fetched_count += 1
        last_fetch = clock()
        try:
            raw_torrent = await _fetch_bounded_bytes(
                t_url,
                max_bytes=MAX_AT_TORRENT_BYTES,
                timeout=timeout,
                allow_loopback=allow_loopback,
            )
        except (
            OSError,
            http.client.HTTPException,
            safety.DNSResolutionError,
            safety.SSRFError,
        ):
            if on_inspected is not None:
                on_inspected(item.btih, "transient_error")
            continue
        except ValueError:
            if on_inspected is not None:
                on_inspected(item.btih, "rejected")
            continue

        try:
            cand = evaluate_academictorrents_torrent(item, raw_torrent)
        except Exception:  # noqa: BLE001 - isolate hostile per-item failure
            cand = None
        if cand is not None:
            candidates.append(cand)
        elif on_inspected is not None:
            on_inspected(item.btih, "rejected")
    return candidates
