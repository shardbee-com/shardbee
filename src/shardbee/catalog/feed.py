"""RSS 2.0 feed renderer for new Open-Weight model releases."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any
from urllib.parse import quote
from xml.sax.saxutils import escape, quoteattr

from shardbee.catalog import og
from shardbee.catalog.indexer import scrub_text
from shardbee.licenses import display_license_label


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


def _format_pub_date(ts: Any) -> str:
    try:
        epoch = max(0, int(ts))
    except (TypeError, ValueError):
        epoch = 0
    return format_datetime(datetime.fromtimestamp(epoch, tz=UTC), usegmt=True)


def render_feed(*, public_url: str, items: Iterable[dict[str, Any]], max_gb: int) -> bytes:
    """Render an RSS 2.0 XML document for *items* under *public_url*."""
    base = _xml_safe(public_url.rstrip("/"))
    if max_gb > 0:
        chan_desc = (
            f"New Open-Weight models on ShardBee. Only torrent-checked releases up to "
            f"{int(max_gb)} GB each. Change the limit with max_gb; max_gb=0 removes it."
        )
    else:
        chan_desc = (
            "New Open-Weight models on ShardBee, with no size limit. Includes releases "
            "with unknown or unchecked sizes. Review each one before downloading."
        )

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0">',
        "  <channel>",
        "    <title>ShardBee: new Open-Weight model releases</title>",
        f"    <link>{escape(base + '/models')}</link>",
        f"    <description>{escape(chan_desc)}</description>",
        "    <language>en</language>",
    ]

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
        title_str = f"{repo} [{size_str}]"
        item_link = f"{base}/models/{npub_q}/{repo_q}?rev={rev_q}"
        guid_str = f"shardbee:{pubkey}:{repo}:{rev}"
        pub_date = _format_pub_date(item.get("added_at") or item.get("created_at") or 0)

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
        desc = f"{ver_label} · {lic_label} · {files_part}."
        summary = _clean(item.get("summary") or "", max_len=300).strip()
        if summary:
            desc = f"{desc} {summary}"
        if item.get("role") != "own":
            desc = f"{desc} This torrent may include extra files; review them before opening."

        lines.extend(
            (
                "    <item>",
                f"      <title>{escape(title_str)}</title>",
                f"      <link>{escape(item_link)}</link>",
                f'      <guid isPermaLink="false">{escape(guid_str)}</guid>',
                f"      <pubDate>{escape(pub_date)}</pubDate>",
                f"      <description>{escape(desc)}</description>",
                f'      <enclosure url={quoteattr(enc_url)} length="0" type="application/x-bittorrent"/>',
                "    </item>",
            )
        )

    lines.extend(("  </channel>", "</rss>", ""))
    return "\n".join(lines).encode("utf-8")
