"""Pure homepage Latest Added variant-family grouping (D4; zero I/O)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

_TRAILING_QUANT_TAG_RE = re.compile(
    r"[-_.](?P<tag>"
    r"gguf|ud|"
    r"iq\d+_[a-z0-9]{1,8}|"
    r"q\d+_k(?:_[a-z0-9]{1,8})?|"
    r"q\d+_0|"
    r"bf16|fp16|fp8|nvfp4|mxfp4|awq|gptq|exl2|mlx"
    r")\Z",
    re.IGNORECASE,
)


def split_variant_tags(repo: str) -> tuple[str, tuple[str, ...]]:
    """Strip recognized trailing quant/format tags from a repo name.

    Returns ``(base_name, stripped_tags_in_original_order)``. Never strips down
    to an empty string or a bare namespace ending in ``/``.
    """
    cur = str(repo or "").strip()
    tags_rev: list[str] = []
    while True:
        m = _TRAILING_QUANT_TAG_RE.search(cur)
        if m is None:
            break
        head = cur[: m.start()]
        if not head or head.endswith("/"):
            break
        tags_rev.append(m.group("tag"))
        cur = head
    tags_rev.reverse()
    return cur, tuple(tags_rev)


def variant_base(repo: str) -> str:
    """Return the family base name for a repo after stripping trailing quant/format tags."""
    base, _ = split_variant_tags(repo)
    return base


def _variant_labels(tag_tuples: Sequence[tuple[str, ...]]) -> list[str]:
    """Derive concise per-variant chip labels by removing shared leading format tags."""
    if not tag_tuples:
        return []
    common_len = 0
    min_len = min(len(t) for t in tag_tuples)
    while common_len < min_len:
        tok0 = tag_tuples[0][common_len].lower()
        if all(t[common_len].lower() == tok0 for t in tag_tuples):
            common_len += 1
        else:
            break
    labels: list[str] = []
    for tags in tag_tuples:
        rem = tags[common_len:] if len(tags) > common_len else tags
        labels.append("-".join(rem) if rem else "Base")
    return labels


def group_latest(items: Sequence[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    """Group newest-added model items by ``(pubkey, variant_base(repo))``.

    Scans all supplied ``items`` (already ordered by ``added_at DESC``) so
    variants appearing later in the scan are still attached to the first
    ``limit`` groups. Never merges items from different publishers.
    """
    eff_limit = max(0, int(limit))
    if eff_limit == 0:
        return []

    ordered_keys: list[tuple[str, str]] = []
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for item in items:
        pubkey = str(item.get("pubkey") or "")
        repo = str(item.get("repo") or "")
        base, tags = split_variant_tags(repo)
        key = (pubkey, base.lower())
        existing = groups.get(key)
        if existing is not None:
            existing["members"].append((item, tags))
        elif len(ordered_keys) < eff_limit:
            ordered_keys.append(key)
            groups[key] = {"base": base, "members": [(item, tags)]}

    out: list[dict[str, Any]] = []
    for key in ordered_keys:
        entry = groups[key]
        base = str(entry["base"])
        members: list[tuple[dict[str, Any], tuple[str, ...]]] = entry["members"]
        head = dict(members[0][0])
        head["group_base"] = base
        if len(members) > 1:
            labels = _variant_labels([tags for _, tags in members])
            head["variants"] = [
                {
                    "repo": m["repo"],
                    "npub": m.get("npub", ""),
                    "label": lbl,
                    "total_bytes": m.get("total_bytes"),
                    "file_count": m.get("file_count", 0),
                    "added_at": m.get("added_at"),
                    "is_new": bool(m.get("is_new", False)),
                }
                for (m, _), lbl in zip(members, labels, strict=True)
            ]
        else:
            head["variants"] = []
        out.append(head)
    return out
