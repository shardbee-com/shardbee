"""Per-model 1200x630 og:image social card fields, renderer, and bounded LRU cache."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import importlib.resources
import io
import json
import unicodedata
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from shardbee.catalog.downloads import SELECTED_HF_ORIGIN_LABEL
from shardbee.catalog.indexer import (
    DATASET_FORMAT_LABELS,
    MAX_REPO_LEN,
    format_dataset_rows,
    scrub_text,
)
from shardbee.licenses import display_license_label
from shardbee.safety import SAFETENSORS_EXTENSIONS

try:
    from PIL import Image, ImageDraw, ImageFilter, ImageFont
except ImportError:
    Image = ImageDraw = ImageFilter = ImageFont = None  # type: ignore[assignment]

LAYOUT_VERSION, W, H = 2, 1200, 630
OG_CACHE_MAX_BYTES, OG_MAX_PENDING = 16 * 1024 * 1024, 4
BG, STRIP = (26, 27, 38), (31, 35, 53)
INK, INK2, MUTED = (192, 202, 245), (169, 177, 214), (149, 157, 199)
GREEN_HI, GREEN, GREEN_DIM = (158, 234, 223), (115, 218, 202), (47, 125, 115)
NATIVE_HI, NATIVE = (125, 219, 166), (88, 201, 138)
AMBER_HI, LINE = (236, 196, 141), (169, 177, 214)
_FIELD_KEYS = ("repo", "badge", "badge_kind", "by", "size", "files", "fmt", "license")
BADGE = {
    "official": ((255, 227, 148), (242, 193, 78), 0.16, 0.50),
    "creator": ((255, 227, 148), (242, 193, 78), 0.20, 0.62),
    "native": (NATIVE_HI, NATIVE, 0.15, 0.44),
    "huggingface": ((207, 216, 211), (168, 184, 175), 0.13, 0.36),
    "pirateface": ((244, 182, 171), (229, 115, 96), 0.15, 0.42),
    "openface": ((159, 211, 255), (74, 163, 255), 0.16, 0.44),
    "academic": ((158, 231, 222), (56, 198, 182), 0.14, 0.40),
    "nostr": ((215, 199, 239), (176, 146, 224), 0.14, 0.40),
    "magnet": (INK2, LINE, 0.10, 0.30),
    "crawler": (NATIVE_HI, NATIVE, 0.15, 0.44),
    "independent": (INK2, LINE, 0.10, 0.30),
}
_ORIGIN_BADGE = {
    "academic_torrents": ("Academic Torrents", "academic"),
    "nostr": ("Nostr", "nostr"),
    "magnet": ("External BT v1", "magnet"),
    "native": ("ShardBee Native", "native"),
    "huggingface": ("Hugging Face", "huggingface"),
    "pirateface": ("Pirate Face", "pirateface"),
    "openface": ("OpenFace", "openface"),
}


def available() -> bool:
    return all(m is not None for m in (Image, ImageDraw, ImageFilter, ImageFont))


def fmt_bytes(n: int | None) -> str:
    if n is None:
        return "Size unknown"
    val = float(max(0, int(n)))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024 or unit == "TiB":
            return f"{round(val)} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{int(n)} B"


def _clean(val: Any, cap: int) -> str:
    if val is None:
        return ""
    raw = str(val)[: max(cap * 4, 2048)]
    nfc = unicodedata.normalize("NFC", "".join(c for c in raw if unicodedata.category(c) != "Cs"))
    return scrub_text(nfc, max_len=cap)


def _weight_format(files: Any) -> str:
    exts: set[str] = set()
    for f in files if isinstance(files, (list, tuple)) else ():
        if not isinstance(f, dict):
            continue
        low, role = str(f.get("path") or "").lower(), str(f.get("role") or "")
        if role != "weights" and (
            role or not low.endswith((*SAFETENSORS_EXTENSIONS, ".gguf", ".basalt"))
        ):
            continue
        if low.endswith(SAFETENSORS_EXTENSIONS):
            exts.add("SAFETENSORS")
        elif low.endswith(".gguf"):
            exts.add("GGUF")
        elif low.endswith(".basalt"):
            exts.add("BASALT")
        else:
            return ""
    return next(iter(exts)) if len(exts) == 1 else ""


def card_fields(src: dict[str, Any]) -> dict[str, str]:
    if src.get("asset_type") == "dataset":
        pub = src.get("publisher") if isinstance(src.get("publisher"), dict) else {}
        ind = bool(pub.get("independent", True))
        raw_lbl = _clean(pub.get("label"), 48)
        if not ind and raw_lbl == "ShardBee (official)":
            badge, kind = "ShardBee (official)", "official"
        elif not ind and raw_lbl == "Trusted crawler":
            badge, kind = "Trusted crawler", "crawler"
        else:
            badge, kind = "Independent publisher", "independent"
        dom = _clean(pub.get("domain"), 64)
        npub = _clean(src.get("npub"), 96)
        by = dom or (f"{npub[:12]}…{npub[-6:]}" if len(npub) > 21 else npub)
        fmt_lbl = DATASET_FORMAT_LABELS.get(str(src.get("format") or "").strip().lower(), "")
        rows_lbl = format_dataset_rows(src.get("rows_declared")) or ""
        return {
            "repo": _clean(src.get("name") or src.get("repo"), MAX_REPO_LEN) or "unknown",
            "badge": badge,
            "badge_kind": kind,
            "by": by,
            "size": fmt_bytes(src.get("total_bytes")),
            "files": str(max(0, int(src.get("file_count") or 0))),
            "fmt": fmt_lbl,
            "rows": rows_lbl,
            "license": display_license_label(_clean(src.get("license"), 96)),
        }
    vc = _clean(src.get("verified_creator"), 64)
    off = src.get("official_source")
    off_creator = _clean(off.get("creator") if isinstance(off, dict) else "", 64)
    origin = str(src.get("origin") or "")
    if vc:
        badge, kind = f"{_clean(vc, 37)} · Official", "creator"
    elif origin == "official_magnet":
        lbl = _clean(src.get("origin_label"), 48) or (
            f"Official Magnet · {off_creator[:30].rstrip()}" if off_creator else "Official Magnet"
        )
        badge, kind = lbl, "official"
    elif origin == "huggingface" and src.get("origin_label") == SELECTED_HF_ORIGIN_LABEL:
        badge, kind = SELECTED_HF_ORIGIN_LABEL, "huggingface"
    else:
        badge, kind = _ORIGIN_BADGE.get(origin, ("ShardBee Native", "native"))
    npub = _clean(src.get("npub"), 96)
    by = vc or off_creator or (f"{npub[:12]}…{npub[-6:]}" if len(npub) > 21 else npub)
    file_count = max(0, int(src.get("file_count") or 0))
    total_bytes = src.get("total_bytes")
    magnet_only = file_count == 0 and (
        not bool(src.get("pull_supported", True)) or total_bytes is None
    )
    return {
        "repo": _clean(src.get("repo"), MAX_REPO_LEN) or "unknown",
        "badge": badge,
        "badge_kind": kind,
        "by": by,
        "size": fmt_bytes(None if magnet_only else total_bytes),
        "files": "Magnet only" if magnet_only else str(file_count),
        "fmt": _weight_format(src.get("files")),
        "license": display_license_label(_clean(src.get("license"), 96)),
    }


@functools.lru_cache(maxsize=16)
def _asset(name: str) -> bytes:
    return importlib.resources.files("shardbee.catalog").joinpath("static", name).read_bytes()


def fallback_bytes() -> bytes:
    return _asset("og-card.png")


@functools.lru_cache(maxsize=1)
def _mark_sha256() -> str:
    return hashlib.sha256(_asset("og-mark.png")).hexdigest()


def card_version(fields: dict[str, Any]) -> str:
    payload = [LAYOUT_VERSION, _mark_sha256(), *(fields.get(k, "") for k in _FIELD_KEYS)]
    if "rows" in fields:
        payload.append(fields.get("rows", ""))
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


@functools.lru_cache(maxsize=16)
def _font(name: str, size: int) -> Any:
    return ImageFont.truetype(io.BytesIO(_asset(f"{name}.woff2")), size)


@functools.lru_cache(maxsize=1)
def _canvas_assets() -> tuple[Any, Any]:
    sw, sh = W // 4, H // 4
    base, m = Image.new("RGB", (sw, sh), BG), Image.new("L", (sw, sh), 0)
    ImageDraw.Draw(m).ellipse(
        [420 / 4 - 130, 220 / 4 - 50, 420 / 4 + 130, 220 / 4 + 50], fill=int(255 * 0.34)
    )
    m = m.filter(ImageFilter.GaussianBlur(40))
    bg = Image.composite(Image.new("RGB", (sw, sh), (44, 72, 92)), base, m).resize(
        (W, H), Image.BICUBIC
    )
    mark = Image.open(io.BytesIO(_asset("og-mark.png"))).convert("RGBA")
    if bbox := mark.getbbox():
        mark = mark.crop(bbox)
    mark = mark.resize((max(1, round(mark.width * 50 / max(1, mark.height))), 50), Image.LANCZOS)
    return bg, mark


def _fit_prefix(d: Any, text: str, f: Any, maxw: float, *, suffix: str = "", lo: int = 0) -> int:
    hi = len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        s = text[:mid].rstrip() + suffix if suffix else text[:mid]
        if d.textlength(s, font=f) <= maxw:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _ellip(d: Any, text: str, f: Any, maxw: float) -> str:
    maxw = max(0.0, maxw)
    if d.textlength(text, font=f) <= maxw:
        return text
    return text[: _fit_prefix(d, text, f, maxw, suffix="…")].rstrip() + "…"


def _wrap2(d: Any, text: str, f: Any, maxw: float) -> tuple[list[str], bool]:
    if d.textlength(text, font=f) <= maxw:
        return [text], False
    cut = _fit_prefix(d, text, f, maxw, lo=1)
    brk = max((text.rfind(c, 0, cut) for c in "/-_. "), default=-1)
    if brk >= cut * 0.4:
        cut = brk + 1
    first, rest = text[:cut].rstrip(), text[cut:].lstrip()
    if not rest:
        return [_ellip(d, first, f, maxw)], True
    second = _ellip(d, rest, f, maxw)
    return [first, second], second != rest


def render_card(fields: dict[str, Any]) -> bytes:
    if not available():
        raise RuntimeError("Pillow is not available")
    repo = str(fields.get("repo") or "") or "unknown"
    badge, by = str(fields.get("badge") or "").upper(), str(fields.get("by") or "")
    size, fmt = str(fields.get("size") or ""), str(fields.get("fmt") or "").upper()
    files, lic = str(fields.get("files") or ""), str(fields.get("license") or "")

    bg, mark = _canvas_assets()
    im = bg.copy()
    d = ImageDraw.Draw(im)
    x0, strip_y, maxw = 72, 452, W - 144

    nf, lines = _font("ibm-plex-sans-600", 60), [repo]
    for s in (76, 68, 60):
        f = _font("ibm-plex-sans-600", s)
        if d.textlength(repo, font=f) <= maxw:
            nf, lines = f, [repo]
            break
    else:
        for s in (76, 68, 60):
            nf = _font("ibm-plex-sans-600", s)
            lines, cut = _wrap2(d, repo, nf, maxw)
            if not cut:
                break

    lh = round(nf.size * 1.14)
    bf, byf = _font("ibm-plex-mono-600", 22), _font("ibm-plex-sans-500", 30)
    badge_t = _ellip(d, badge, bf, maxw - 40) if badge else ""
    by_t = _ellip(d, "by " + by, byf, maxw) if by else ""
    block = (74 if badge_t else 0) + len(lines) * lh + (48 if by_t else 0)
    y = max(104.0, (strip_y - block) / 2 + 24)

    tf = _font("share-tech-mono", 30)
    bx = W - x0 - d.textlength("shardbee.com", font=tf) - mark.width - 14
    im.paste(mark, (int(bx), 36), mark)
    d.text((bx + mark.width + 14, 61), "shardbee.com", font=tf, fill=GREEN_HI, anchor="lm")

    if badge_t:
        t, c, fa, ba = BADGE.get(str(fields.get("badge_kind") or ""), BADGE["native"])
        fill = tuple(round(b + (ch - b) * fa) for ch, b in zip(c, BG))
        out = tuple(round(b + (ch - b) * ba) for ch, b in zip(c, BG))
        bw = d.textlength(badge_t, font=bf) + 36
        d.rounded_rectangle([x0, y, x0 + bw, y + 44], radius=8, fill=fill, outline=out, width=2)
        d.text((x0 + 18, y + 22), badge_t, font=bf, fill=t, anchor="lm")
        y += 74
    for ln in lines:
        d.text((x0 - 3, y + lh / 2), ln, font=nf, fill=INK, anchor="lm")
        y += lh
    if by_t:
        d.text((x0, y + 29), by_t, font=byf, fill=INK2, anchor="lm")

    d.rectangle([0, strip_y, W, H], fill=STRIP)
    d.line([(0, strip_y), (W, strip_y)], fill=GREEN_DIM, width=2)
    lx, colgap = W - x0, 60
    lf = _font("share-tech-mono", 21)
    vf_mono, vf_sans = _font("ibm-plex-mono-600", 30), _font("ibm-plex-sans-600", 30)
    cols_raw = (
        (
            ("SIZE", size, GREEN_HI),
            ("FORMAT", fmt, INK),
            ("ROWS", str(fields.get("rows") or ""), INK)
            if fields.get("rows")
            else ("FILES", files, INK),
        )
        if "rows" in fields
        else (("SIZE", size, GREEN_HI), ("FILES", files, INK), ("FORMAT", fmt, INK))
    )
    cols = [(lab, val, col, vf_mono) for lab, val, col in cols_raw if val]

    def _strip_x(cs: list[tuple[str, str, tuple[int, int, int], Any]]) -> float:
        return x0 + sum(
            max(d.textlength(lab, font=lf), d.textlength(val, font=f)) + colgap
            for lab, val, _, f in cs
        )

    x = _strip_x(cols)
    if (lx - 48) - x < 160 and fmt:
        cols = [col for col in cols if col[0] != "FORMAT"]
        x = _strip_x(cols)
    avail = (lx - 48) - x
    if lic and (lic_w := min(max(avail, 40.0), max(0.0, lx - x))) > 0:
        cols.append(("LICENSE", _ellip(d, lic, vf_sans, lic_w), AMBER_HI, vf_sans))
    mid, x = strip_y + (H - strip_y) / 2, float(x0)
    for lab, val, col, vf in cols:
        d.text((x, mid - 24), lab, font=lf, fill=MUTED, anchor="lm")
        d.text((x, mid + 18), val, font=vf, fill=col, anchor="lm")
        x += max(d.textlength(lab, font=lf), d.textlength(val, font=vf)) + colgap

    buf = io.BytesIO()
    im.save(buf, "PNG", compress_level=6)
    return buf.getvalue()


class OgCardCache:
    """Byte-capped in-memory LRU with single-flight coalescing and dedicated 1-thread executor."""

    def __init__(
        self, *, max_bytes: int = OG_CACHE_MAX_BYTES, max_pending: int = OG_MAX_PENDING
    ) -> None:
        self._max_bytes, self._max_pending = max_bytes, max_pending
        self._lru: OrderedDict[str, bytes] = OrderedDict()
        self._size = 0
        self._inflight: dict[str, asyncio.Task[bytes | None]] = {}
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="shardbee-og"
        )

    def _put(self, key: str, data: bytes) -> None:
        size = len(data)
        if size > self._max_bytes:
            return
        if (old := self._lru.pop(key, None)) is not None:
            self._size -= len(old)
        while self._lru and self._size + size > self._max_bytes:
            self._size -= len(self._lru.popitem(last=False)[1])
        self._lru[key] = data
        self._size += size

    async def get_or_render(self, key: str, render_fn: Callable[[], bytes]) -> bytes | None:
        if (cached := self._lru.get(key)) is not None:
            self._lru.move_to_end(key)
            return cached
        task = self._inflight.get(key)
        if task is None:
            executor = self._executor
            if executor is None or len(self._inflight) >= self._max_pending:
                return None
            loop = asyncio.get_running_loop()

            async def _produce() -> bytes | None:
                try:
                    data = await loop.run_in_executor(executor, render_fn)
                except Exception:  # noqa: BLE001
                    return None
                else:
                    if data:
                        self._put(key, data)
                    return data or None
                finally:
                    self._inflight.pop(key, None)

            task = loop.create_task(_produce())
            self._inflight[key] = task
        return await asyncio.shield(task)

    def close(self) -> None:
        if (ex := self._executor) is not None:
            self._executor = None
            ex.shutdown(wait=True, cancel_futures=True)
