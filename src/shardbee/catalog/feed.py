"""RSS 2.0, Atom 1.0, and JSON Feed 1.1 renderers for new Open-Weight model releases."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any
from urllib.parse import quote
from xml.sax.saxutils import escape, quoteattr

from shardbee.catalog import og
from shardbee.catalog.indexer import scrub_text
from shardbee.licenses import display_license_label

_FEED_TITLE = "ShardBee: new Open-Weight model releases"
_ATOM_NS = "http://www.w3.org/2005/Atom"
_JSON_FEED_VERSION = "https://jsonfeed.org/version/1.1"
_TORRENT_MIME = "application/x-bittorrent"


@dataclass(frozen=True)
class _FeedItem:
    title: str
    link: str
    guid: str
    timestamp: int
    description: str
    download_url: str


def _xml_safe(text: str) -> str:
    """Drop characters forbidden by XML 1.0."""
    return "".join(
        ch
        for ch in text
        if (
            ch in ("\t", "\n", "\r")
            or (0x20 <= ord(ch) <= 0xD7FF)
            or (0xE000 <= ord(ch) <= 0xFFFD)
            or (0x10000 <= ord(ch) <= 0x10FFFF)
        )
    )


def _clean(val: Any, *, max_len: int = 500) -> str:
    raw = str(val) if val is not None else ""
    return _xml_safe(scrub_text(raw, max_len=max_len))


def _encode_path_segments(repo: str) -> str:
    return "/".join(quote(seg, safe="") for seg in repo.split("/"))


def _epoch_int(ts: Any) -> int:
    try:
        return max(0, int(ts))
    except (TypeError, ValueError):
        return 0


def _format_pub_date(ts: Any) -> str:
    return format_datetime(datetime.fromtimestamp(_epoch_int(ts), tz=UTC), usegmt=True)


def _format_rfc3339(ts: Any) -> str:
    return datetime.fromtimestamp(_epoch_int(ts), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _feed_description(max_gb: int) -> str:
    if max_gb > 0:
        return (
            f"New Open-Weight models on ShardBee. Only torrent-checked releases up to "
            f"{int(max_gb)} GB each. Change the limit with max_gb; max_gb=0 removes it."
        )
    return (
        "New Open-Weight models on ShardBee, with no upper size limit. Live feeds still "
        "exclude known sizes of 1 MiB or less, while including unknown or unchecked sizes. "
        "Review each one before downloading."
    )


def _build_feed_items(*, base: str, items: Iterable[dict[str, Any]]) -> list[_FeedItem]:
    built: list[_FeedItem] = []
    for item in items:
        pubkey = _clean(item.get("pubkey") or "", max_len=128)
        npub = _clean(item.get("npub") or "", max_len=128)
        repo = _clean(item.get("repo") or "", max_len=256)
        rev = _clean(item.get("revision") or "", max_len=128)
        npub_q = quote(npub, safe="")
        repo_q = _encode_path_segments(repo)
        rev_q = quote(rev, safe="")

        if item.get("torrent_download_available"):
            enc_url = f"{base}/api/v1/models/{npub_q}/{repo_q}/release.torrent?rev={rev_q}"
        else:
            enc_url = _xml_safe(str(item.get("magnet_uri") or ""))
        if not enc_url:
            continue

        size_str = og.fmt_bytes(item.get("total_bytes"))
        sel_part = " · Selected GGUF files" if item.get("selected_files") else ""
        title_str = f"{repo} [{size_str}]{sel_part}"
        item_link = f"{base}/models/{npub_q}/{repo_q}?rev={rev_q}"
        guid_str = f"shardbee:{pubkey}:{repo}:{rev}"
        ts = _epoch_int(item.get("added_at") or item.get("created_at") or 0)

        ver_label = _clean(item.get("verification_label") or "", max_len=128)
        lic_label = _clean(display_license_label(item.get("license")), max_len=128)
        file_count = max(0, int(item.get("file_count") or 0))
        is_magnet_only = item.get("pull_supported") is False and file_count == 0
        if is_magnet_only:
            files_part = "Magnet only"
        elif file_count == 1:
            files_part = "1 file"
        else:
            files_part = f"{file_count} files"
        desc = f"{ver_label} · {lic_label} · {files_part}{sel_part}."
        summary = _clean(item.get("summary") or "", max_len=300).strip()
        if summary:
            desc = f"{desc} {summary}"
        if item.get("role") != "own":
            desc = f"{desc} This torrent may include extra files; review them before opening."

        built.append(
            _FeedItem(
                title=title_str,
                link=item_link,
                guid=guid_str,
                timestamp=ts,
                description=desc,
                download_url=enc_url,
            )
        )
    return built


def render_feed(*, public_url: str, items: Iterable[dict[str, Any]], max_gb: int) -> bytes:
    """Render an RSS 2.0 XML document for *items* under *public_url*."""
    base = _xml_safe(public_url.rstrip("/"))
    chan_desc = _feed_description(max_gb)

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0">',
        "  <channel>",
        f"    <title>{escape(_FEED_TITLE)}</title>",
        f"    <link>{escape(base + '/models')}</link>",
        f"    <description>{escape(chan_desc)}</description>",
        "    <language>en</language>",
    ]

    for entry in _build_feed_items(base=base, items=items):
        lines.extend(
            (
                "    <item>",
                f"      <title>{escape(entry.title)}</title>",
                f"      <link>{escape(entry.link)}</link>",
                f'      <guid isPermaLink="false">{escape(entry.guid)}</guid>',
                f"      <pubDate>{escape(_format_pub_date(entry.timestamp))}</pubDate>",
                f"      <description>{escape(entry.description)}</description>",
                f'      <enclosure url={quoteattr(entry.download_url)} length="0" type="{_TORRENT_MIME}"/>',
                "    </item>",
            )
        )

    lines.extend(("  </channel>", "</rss>", ""))
    return "\n".join(lines).encode("utf-8")


def render_atom(
    *,
    public_url: str,
    self_url: str,
    items: Iterable[dict[str, Any]],
    max_gb: int,
) -> bytes:
    """Render an Atom 1.0 XML document for *items* under *public_url*."""
    base = _xml_safe(public_url.rstrip("/"))
    clean_self = _xml_safe(self_url)
    chan_desc = _feed_description(max_gb)
    entries = _build_feed_items(base=base, items=items)
    feed_updated = _format_rfc3339(max((e.timestamp for e in entries), default=0))
    alt_href = f"{base}/models"

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<feed xmlns="{_ATOM_NS}" xml:lang="en">',
        f"  <id>{escape(clean_self)}</id>",
        f"  <title>{escape(_FEED_TITLE)}</title>",
        f"  <subtitle>{escape(chan_desc)}</subtitle>",
        f"  <updated>{escape(feed_updated)}</updated>",
        f'  <link rel="alternate" type="text/html" href={quoteattr(alt_href)}/>',
        f'  <link rel="self" type="application/atom+xml" href={quoteattr(clean_self)}/>',
        "  <author><name>ShardBee</name></author>",
    ]

    for entry in entries:
        ts_str = _format_rfc3339(entry.timestamp)
        lines.extend(
            (
                "  <entry>",
                f"    <id>{escape(entry.link)}</id>",
                f"    <title>{escape(entry.title)}</title>",
                f'    <link rel="alternate" type="text/html" href={quoteattr(entry.link)}/>',
                f'    <link rel="enclosure" type="{_TORRENT_MIME}" href={quoteattr(entry.download_url)}/>',
                f"    <published>{escape(ts_str)}</published>",
                f"    <updated>{escape(ts_str)}</updated>",
                f'    <summary type="text">{escape(entry.description)}</summary>',
                "  </entry>",
            )
        )

    lines.extend(("</feed>", ""))
    return "\n".join(lines).encode("utf-8")


def render_json_feed(
    *,
    public_url: str,
    self_url: str,
    items: Iterable[dict[str, Any]],
    max_gb: int,
) -> bytes:
    """Render a JSON Feed 1.1 document for *items* under *public_url*."""
    base = _xml_safe(public_url.rstrip("/"))
    clean_self = _xml_safe(self_url)
    entries = _build_feed_items(base=base, items=items)
    doc: dict[str, Any] = {
        "version": _JSON_FEED_VERSION,
        "title": _FEED_TITLE,
        "home_page_url": f"{base}/models",
        "feed_url": clean_self,
        "description": _feed_description(max_gb),
        "language": "en",
        "authors": [{"name": "ShardBee"}],
        "items": [
            {
                "id": entry.guid,
                "url": entry.link,
                "title": entry.title,
                "content_text": entry.description,
                "date_published": _format_rfc3339(entry.timestamp),
                "attachments": [
                    {
                        "url": entry.download_url,
                        "mime_type": _TORRENT_MIME,
                    }
                ],
            }
            for entry in entries
        ],
    }
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")
