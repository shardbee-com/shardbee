"""Smallest-variant weight size estimation and GPU memory fit helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from shardbee.safety import SAFETENSORS_EXTENSIONS

GIB = 1024**3

_SHARD_RE = re.compile(r"\A(?P<base>.+)-(?P<i>\d{5})-of-(?P<n>\d{5})\Z", re.IGNORECASE)
_BASALT_PART_RE = re.compile(r"\A(?P<base>.+)-\d{2}\Z")
_TAG_RE = re.compile(
    r"(?:\A|[-_.])(?P<tag>(?:UD[-_.])?"
    r"(?:[IT]?Q\d{1,2}(?:_(?:\d|K|NL|X{0,2}[SML]))*|BF16|FP?(?:16|32)|MXFP4(?:_MOE)?))\Z",
    re.IGNORECASE,
)

_Entry = tuple[tuple[str, ...], str, int]
_ShardKey = tuple[tuple[str, ...], str, int]


def fits_threshold_bytes(gb: int) -> int:
    """Maximum weight bytes whose estimated memory footprint (+15%) fits in *gb* GiB."""
    return gb * GIB * 100 // 115


def fits_memory_gb(n: int | None) -> int | None:
    """Estimated GiB needed for *n* bytes of weights (+15%, rounded up), or None if unknown."""
    if n is None or isinstance(n, bool) or n <= 0:
        return None
    return -(-(n * 115) // (100 * GIB))


def _shards_complete(shards: dict[_ShardKey, set[int]]) -> bool:
    for (_, _, total), indices in shards.items():
        if total < 1:
            return False
        one_based = len(indices) == total and min(indices) == 1 and max(indices) == total
        zero_based = len(indices) == total + 1 and min(indices) == 0 and max(indices) == total
        if not (one_based or zero_based):
            return False
    return True


def _split_shard(folders: tuple[str, ...], stem: str) -> tuple[str, _ShardKey | None, int]:
    m = _SHARD_RE.match(stem)
    if not m:
        return stem, None, 0
    base = m.group("base")
    idx = int(m.group("i"))
    total = int(m.group("n"))
    dir_key = tuple(d.lower() for d in folders)
    return base, (dir_key, base.lower(), total), idx


def _parse_gguf_variant(
    folders: tuple[str, ...], stem: str
) -> tuple[tuple[tuple[str, ...], str], str, _ShardKey | None, int]:
    work_stem, shard_key, shard_idx = _split_shard(folders, stem)
    tm = _TAG_RE.search(work_stem)
    if tm:
        stem_tag = tm.group("tag").lower()
        stripped_stem = work_stem[: tm.start()]
    else:
        stem_tag = ""
        stripped_stem = work_stem
    rem_folders: list[str] = []
    folder_tag = ""
    for folder in folders:
        fm = _TAG_RE.search(folder)
        if fm:
            folder_tag = fm.group("tag").lower()
        else:
            rem_folders.append(folder.lower())
    tag = stem_tag or folder_tag
    base = (tuple(rem_folders), stripped_stem.lower())
    return base, tag, shard_key, shard_idx


def _gguf_smallest(entries: list[_Entry]) -> tuple[int, int] | None:
    non_mmproj: list[_Entry] = []
    mmproj: list[_Entry] = []
    for folders, stem, size in entries:
        low_stem = stem.lower()
        if "imatrix" in low_stem:
            continue
        if "mmproj" in low_stem:
            mmproj.append((folders, stem, size))
        else:
            non_mmproj.append((folders, stem, size))
    if not non_mmproj:
        return None

    bases: dict[tuple[tuple[str, ...], str], dict[str, tuple[int, dict[_ShardKey, set[int]]]]] = {}
    for folders, stem, size in non_mmproj:
        base, tag, shard_key, shard_idx = _parse_gguf_variant(folders, stem)
        variants = bases.setdefault(base, {})
        prev_size, prev_shards = variants.get(tag, (0, {}))
        if shard_key is not None:
            prev_shards.setdefault(shard_key, set()).add(shard_idx)
        variants[tag] = (prev_size + size, prev_shards)

    total_bytes = 0
    max_variants = 0
    for variants in bases.values():
        usable_sizes = [
            v_size for v_size, v_shards in variants.values() if _shards_complete(v_shards)
        ]
        if not usable_sizes:
            return None
        total_bytes += min(usable_sizes)
        max_variants = max(max_variants, len(usable_sizes))

    if mmproj:
        mm_variants: dict[
            tuple[tuple[tuple[str, ...], str], str], tuple[int, dict[_ShardKey, set[int]]]
        ] = {}
        for folders, stem, size in mmproj:
            base, tag, shard_key, shard_idx = _parse_gguf_variant(folders, stem)
            key = (base, tag)
            prev_size, prev_shards = mm_variants.get(key, (0, {}))
            if shard_key is not None:
                prev_shards.setdefault(shard_key, set()).add(shard_idx)
            mm_variants[key] = (prev_size + size, prev_shards)
        usable_mm = [
            v_size for v_size, v_shards in mm_variants.values() if _shards_complete(v_shards)
        ]
        if not usable_mm:
            return None
        total_bytes += min(usable_mm)

    return total_bytes, max_variants


def _sum_group(entries: list[_Entry]) -> tuple[bool, int]:
    total = 0
    shards: dict[_ShardKey, set[int]] = {}
    for folders, stem, size in entries:
        _, shard_key, shard_idx = _split_shard(folders, stem)
        if shard_key is not None:
            shards.setdefault(shard_key, set()).add(shard_idx)
        total += size
    return _shards_complete(shards), total


def _safetensors_smallest(entries: list[_Entry]) -> tuple[int, int] | None:
    by_dir: dict[tuple[str, ...], dict[str, list[_Entry]]] = {}
    kept = False
    for folders, stem, size in entries:
        low_stem = stem.lower()
        if low_stem.startswith("adapter_model"):
            continue
        kept = True
        dir_key = tuple(d.lower() for d in folders)
        groups = by_dir.setdefault(dir_key, {"consolidated": [], "model": [], "other": []})
        if low_stem.startswith("consolidated"):
            groups["consolidated"].append((folders, stem, size))
        elif low_stem == "model" or low_stem.startswith("model-"):
            groups["model"].append((folders, stem, size))
        else:
            groups["other"].append((folders, stem, size))
    if not kept:
        return None

    total_bytes = 0
    has_alternatives = False
    for groups in by_dir.values():
        cons_entries = groups["consolidated"]
        model_entries = groups["model"]
        other_entries = groups["other"]
        other_ok, other_bytes = _sum_group(other_entries)
        if not other_ok:
            return None
        dir_bytes = other_bytes
        if cons_entries and model_entries:
            cons_ok, cons_bytes = _sum_group(cons_entries)
            model_ok, model_bytes = _sum_group(model_entries)
            if cons_ok and model_ok:
                dir_bytes += min(cons_bytes, model_bytes)
                has_alternatives = True
            elif cons_ok:
                dir_bytes += cons_bytes
            elif model_ok:
                dir_bytes += model_bytes
            else:
                return None
        elif cons_entries:
            cons_ok, cons_bytes = _sum_group(cons_entries)
            if not cons_ok:
                return None
            dir_bytes += cons_bytes
        elif model_entries:
            model_ok, model_bytes = _sum_group(model_entries)
            if not model_ok:
                return None
            dir_bytes += model_bytes
        total_bytes += dir_bytes

    return total_bytes, 2 if has_alternatives else 1


def _basalt_smallest(entries: list[_Entry]) -> tuple[int, int] | None:
    if not entries:
        return None
    groups: dict[tuple[tuple[str, ...], str], list[_Entry]] = {}
    for folders, stem, size in entries:
        work_stem, shard_key, _ = _split_shard(folders, stem)
        if shard_key is None and (pm := _BASALT_PART_RE.match(work_stem)):
            work_stem = pm.group("base")
        key = (tuple(d.lower() for d in folders), work_stem.lower())
        groups.setdefault(key, []).append((folders, stem, size))
    usable = [res[1] for grp in groups.values() if (res := _sum_group(grp))[0]]
    if not usable:
        return None
    return min(usable), len(usable)


def smallest_variant(files: Iterable[Any] | None) -> tuple[int | None, int]:
    """Return ``(smallest_bytes_or_None, variant_count)`` for manifest weight files."""
    if files is None or isinstance(files, (str, bytes, dict)):
        return None, 0
    try:
        it = iter(files)
    except TypeError:
        return None, 0

    gguf: list[_Entry] = []
    safetensors: list[_Entry] = []
    basalt: list[_Entry] = []

    for item in it:
        if not isinstance(item, dict):
            continue
        if item.get("role") != "weights":
            continue
        path = item.get("path")
        size = item.get("size")
        if (
            not isinstance(path, str)
            or not path
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
        ):
            continue
        parts = [p for p in path.replace("\\", "/").split("/") if p and p != "."]
        if not parts:
            continue
        filename = parts[-1]
        stem, dot, ext = filename.rpartition(".")
        if not dot or not stem:
            continue
        ext_low = ext.lower()
        folders = tuple(parts[:-1])
        if ext_low == "gguf":
            gguf.append((folders, stem, size))
        elif f".{ext_low}" in SAFETENSORS_EXTENSIONS:
            safetensors.append((folders, stem, size))
        elif ext_low == "basalt":
            basalt.append((folders, stem, size))

    candidates: list[tuple[int, int]] = []
    for res in (_gguf_smallest(gguf), _safetensors_smallest(safetensors), _basalt_smallest(basalt)):
        if res is not None:
            candidates.append(res)
    if not candidates:
        return None, 0
    return min(sz for sz, _ in candidates), sum(cnt for _, cnt in candidates)
