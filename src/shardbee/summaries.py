"""Pure-stdlib README summary extraction for Hugging Face model releases (D1).

Strictly stdlib + shardbee.licenses (which is stdlib + shardbee.constants only).
No libtorrent, bridge, crawler, catalog, model calls, or external network requests.
"""

from __future__ import annotations

import html
import re
import unicodedata

from shardbee.licenses import _strip_openface_linear

README_SUMMARY_MAX_BYTES = 64 * 1024
SUMMARY_MAX_CHARS = 240

_MAX_LINK_DEPTH = 16
_RAW_TEXT_HTML_BLOCKS: frozenset[str] = frozenset({"style", "script"})
_SKIP_HTML_BLOCKS: frozenset[str] = frozenset(
    {
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "table",
        "pre",
        "svg",
        "video",
        "picture",
        "blockquote",
        "sub",
    }
)
_BLOCK_BREAK_HTML_TAGS: frozenset[str] = frozenset(
    {
        "div",
        "p",
        "br",
        "hr",
        "li",
        "ul",
        "ol",
        "tr",
        "td",
        "th",
        "section",
        "article",
        "header",
        "footer",
        "details",
        "summary",
    }
)
_VOID_MEDIA_HTML_TAGS: frozenset[str] = frozenset({"img", "source", "track", "input"})

_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "author",
        "authors",
        "base model",
        "blog",
        "checkpoint",
        "citation",
        "code",
        "contact",
        "context length",
        "date",
        "dates",
        "demo",
        "developed by",
        "developer",
        "developers",
        "disclaimer",
        "docs",
        "documentation",
        "funded by",
        "funding",
        "github",
        "harness & cli",
        "homepage",
        "knowledge cutoff",
        "language",
        "languages",
        "licence",
        "license",
        "method",
        "model developer",
        "model developers",
        "model release date",
        "model size",
        "model type",
        "note",
        "paper",
        "parameters",
        "pipeline",
        "project page",
        "recommended sampling",
        "release date",
        "released",
        "repo",
        "repository",
        "scale",
        "shared by",
        "status",
        "technical report",
        "training data",
        "update",
        "version",
        "warning",
        "website",
        "weights format",
    }
)

_ABBREV_BEFORE_DOT: frozenset[str] = frozenset(
    {
        "al",
        "approx",
        "dr",
        "e.g",
        "eg",
        "etc",
        "fig",
        "i.e",
        "ie",
        "incl",
        "mr",
        "mrs",
        "ms",
        "no",
        "prof",
        "st",
        "vs",
    }
)

_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")
_SETEXT_UNDERLINE_RE = re.compile(r"^[ ]{0,3}(?:={2,}|-{2,})[ \t]*\Z")
_HR_RE = re.compile(
    r"^[ ]{0,3}(?:\*[ \t]*){3,}\Z|^[ ]{0,3}(?:-[ \t]*){3,}\Z|^[ ]{0,3}(?:_[ \t]*){3,}\Z"
)
_TABLE_SEP_RE = re.compile(
    r"^[ ]{0,3}\|?[ \t]*:?-{2,}:?[ \t]*(?:\|[ \t]*:?-{2,}:?[ \t]*)+\|?[ \t]*\Z"
)
_LIST_ITEM_RE = re.compile(r"^[ ]{0,3}(?:[-*+][ \t]+|\d{1,4}[.)][ \t]+)")
_LINK_REF_DEF_RE = re.compile(r"^[ ]{0,3}\[[^\]\n]{1,200}\]:[ \t]*\S")
_URL_RE = re.compile(r"(?:https?://|ftp://|mailto:|www\.)[^\s<>()\[\]\"']+", re.IGNORECASE)
_CJK_CHAR_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
_SENTENCE_END_CHARS = ".!?。！？"
_SENTENCE_CLOSE_CHARS = "\"')]}”’」』）】"
_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")


def is_root_readme_path(rel_path: str) -> bool:
    """Return True strictly for a root README.md path (case-insensitive, no directory prefix)."""
    return isinstance(rel_path, str) and "/" not in rel_path and rel_path.lower() == "readme.md"


_ASCII_CTRL_TRANS: dict[int, str | None] = {
    **{c: None for c in range(0x20) if c not in (0x09, 0x0A, 0x0B, 0x0C, 0x0D)},
    0x09: " ",
    0x0B: " ",
    0x0C: " ",
    0x0D: " ",
    0x7F: None,
}
_BRACKET_TOKEN_RE = re.compile(r"\\.|[\[\]()]")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")


def _strip_controls_keep_newlines(text: str) -> str:
    """Drop ASCII/C1 controls and Unicode format/bidi/surrogate chars while keeping newlines."""
    s = text.translate(_ASCII_CTRL_TRANS)
    if _NON_ASCII_RE.search(s) is None:
        return s
    out: list[str] = []
    for ch in s:
        if ord(ch) < 0x80:
            out.append(ch)
        elif ch == "\x85":
            out.append(" ")
        elif unicodedata.category(ch) not in ("Cc", "Cf", "Cs"):
            out.append(ch)
    return "".join(out)


def _strip_yaml_frontmatter(text: str) -> str:
    lines = text.split("\n")
    idx = 0
    while idx < len(lines) and not lines[idx].strip():
        idx += 1
    if idx >= len(lines) or lines[idx].strip() != "---":
        return text
    for end in range(idx + 1, len(lines)):
        marker = lines[end].strip()
        if marker in ("---", "..."):
            return "\n".join(lines[end + 1 :])
    # Unclosed frontmatter within the bounded prefix contains no verified body prose.
    return ""


def _strip_fenced_code(text: str) -> str:
    """Drop fenced code blocks before HTML scanning, leaving blank lines to break paragraphs."""
    out: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in text.split("\n"):
        if fence_char:
            close_m = _FENCE_OPEN_RE.match(line)
            if (
                close_m
                and close_m.group(1)[0] == fence_char
                and len(close_m.group(1)) >= fence_len
                and not line[close_m.end() :].strip()
            ):
                fence_char = ""
                fence_len = 0
            continue
        open_m = _FENCE_OPEN_RE.match(line)
        if open_m:
            fence_char = open_m.group(1)[0]
            fence_len = len(open_m.group(1))
            out.append("")
            continue
        out.append(line)
    return "\n".join(out)


def _strip_html_comments(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        end = text.find("-->", start + 4)
        if end == -1:
            break
        pos = end + 3
    return "".join(out)


def _parse_html_tag_name(text: str, lt_pos: int, gt_pos: int) -> tuple[bool, str, bool]:
    """Return (is_closing, tag_name_lower, is_self_closing) for text[lt_pos:gt_pos+1]."""
    inner = text[lt_pos + 1 : gt_pos]
    if not inner or inner[0].isspace():
        return False, "", False
    inner = inner.rstrip()
    is_closing = inner.startswith("/")
    if is_closing:
        inner = inner[1:]
        if not inner or inner[0].isspace():
            return False, "", False
    is_self_closing = inner.endswith("/")
    end_name = 0
    while end_name < len(inner) and (inner[end_name].isalnum() or inner[end_name] in ("-", "_")):
        end_name += 1
    if end_name == 0 or (
        end_name < len(inner) and not (inner[end_name].isspace() or inner[end_name] == "/")
    ):
        return False, "", False
    return is_closing, inner[:end_name].lower(), is_self_closing


def _preprocess_html_blocks(text: str) -> str:
    """Linear-time HTML block filter: drops non-prose blocks and breaks lines on block tags."""
    out: list[str] = []
    pos = 0
    n = len(text)
    skip_tag: str | None = None
    skip_depth = 0

    while pos < n:
        lt = text.find("<", pos)
        if lt == -1:
            if skip_tag is None:
                out.append(text[pos:])
            break
        if skip_tag is None and lt > pos:
            out.append(text[pos:lt])

        # Find closing '>' linearly without rescanning across another '<' unless inside quotes.
        gt = lt + 1
        quote_ch = ""
        found_gt = False
        limit = min(n, lt + 8192)
        while gt < limit:
            ch = text[gt]
            if quote_ch:
                if ch == quote_ch:
                    quote_ch = ""
            else:
                if ch in ('"', "'"):
                    quote_ch = ch
                elif ch == ">":
                    found_gt = True
                    break
                elif ch == "<":
                    break
            gt += 1

        if not found_gt:
            if skip_tag is None:
                out.append(text[lt])
            pos = lt + 1
            continue

        is_closing, tag_name, is_self_closing = _parse_html_tag_name(text, lt, gt)
        if not tag_name or not tag_name[0].isalpha():
            # Preserve autolinks or math comparisons like `<500ms` when outside skip blocks.
            if skip_tag is None:
                raw_frag = text[lt : gt + 1]
                if not raw_frag.lower().startswith(("<http://", "<https://", "<mailto:")):
                    out.append(raw_frag)
            pos = gt + 1
            continue

        if skip_tag is not None:
            if tag_name == skip_tag:
                if is_closing:
                    skip_depth -= 1
                    if skip_depth <= 0:
                        skip_tag = None
                        skip_depth = 0
                        out.append("\n\n")
                elif not is_self_closing and skip_tag not in _RAW_TEXT_HTML_BLOCKS:
                    skip_depth += 1
            pos = gt + 1
            continue

        if not is_closing and (tag_name in _RAW_TEXT_HTML_BLOCKS or tag_name in _SKIP_HTML_BLOCKS):
            if not is_self_closing:
                skip_tag = tag_name
                skip_depth = 1
            out.append("\n\n")
            pos = gt + 1
            continue

        if tag_name in _VOID_MEDIA_HTML_TAGS:
            out.append(" ")
            pos = gt + 1
            continue

        if tag_name in _BLOCK_BREAK_HTML_TAGS:
            if tag_name == "br":
                line_start = text.rfind("\n", 0, lt) + 1
                if text[line_start:lt].lstrip().startswith("|"):
                    out.append(" ")
                    pos = gt + 1
                    continue
            out.append("\n")
            pos = gt + 1
            continue

        # Keep anchor tags temporarily so link-only line filtering can inspect them; drop other inline tags.
        if tag_name == "a":
            out.append(text[lt : gt + 1])
        pos = gt + 1

    return "".join(out)


def _strip_html_tags(
    text: str, *, only_anchor: bool = False, drop_anchor_body: bool = False
) -> str:
    """Linear-time HTML tag stripper (all tags, <a> tags only, or <a>...</a> spans)."""
    out: list[str] = []
    pos = 0
    n = len(text)
    in_a = False
    while pos < n:
        lt = text.find("<", pos)
        if lt == -1:
            if not in_a:
                out.append(text[pos:])
            break
        if not in_a:
            out.append(text[pos:lt])
        if lt + 1 >= n or not (text[lt + 1].isalpha() or text[lt + 1] == "/"):
            if not in_a:
                out.append("<")
            pos = lt + 1
            continue
        gt = text.find(">", lt + 1, min(n, lt + 4096))
        if gt == -1 or text.find("<", lt + 1, gt) != -1:
            if not in_a:
                out.append("<")
            pos = lt + 1
            continue
        is_closing, tag_name, is_self = _parse_html_tag_name(text, lt, gt)
        matched = (tag_name == "a") if only_anchor else bool(tag_name and tag_name[0].isalpha())
        if matched:
            if drop_anchor_body and tag_name == "a":
                if not is_closing and not is_self:
                    in_a = True
                elif is_closing:
                    in_a = False
        elif not in_a:
            out.append(text[lt : gt + 1])
        pos = gt + 1
    return "".join(out)


def _strip_urls(text: str) -> str:
    """Remove URLs while preserving trailing sentence/clause punctuation."""

    def _repl(m: re.Match[str]) -> str:
        raw_url = m.group(0)
        trimmed = raw_url.rstrip(".,;:!?")
        return " " + raw_url[len(trimmed) :]

    return _URL_RE.sub(_repl, text)


def _build_bracket_matches(text: str) -> tuple[dict[int, int], dict[int, int]]:
    """Single O(n) pass mapping every matched '[' -> ']' and '(' -> ')' (ignoring escaped chars)."""
    sq_stack: list[int] = []
    pa_stack: list[int] = []
    sq_match: dict[int, int] = {}
    pa_match: dict[int, int] = {}
    for m in _BRACKET_TOKEN_RE.finditer(text):
        tok = m.group(0)
        idx = m.start()
        if len(tok) == 2:
            continue
        if tok == "[":
            sq_stack.append(idx)
        elif tok == "]":
            if sq_stack:
                sq_match[sq_stack.pop()] = idx
        elif tok == "(":
            pa_stack.append(idx)
        elif tok == ")" and pa_stack:
            pa_match[pa_stack.pop()] = idx
    return sq_match, pa_match


def _transform_markdown_links(text: str, *, drop_link_labels: bool = False) -> str:
    """Strict O(n) markdown image removal and link unwrapping (zero quadratic rescans)."""
    has_inline = "](" in text and ")" in text
    has_ref = "][" in text
    if not (has_inline or has_ref):
        return text
    sq_match, pa_match = _build_bracket_matches(text)
    if not sq_match or (not pa_match and not has_ref):
        return text

    def _render(lo: int, hi: int, depth: int = 0) -> str:
        if depth >= _MAX_LINK_DEPTH:
            return text[lo:hi]
        out: list[str] = []
        pos = lo
        while pos < hi:
            ch = text[pos]
            if ch == "\\" and pos + 1 < hi:
                out.append(text[pos : pos + 2])
                pos += 2
                continue
            is_img = ch == "!" and pos + 1 < hi and text[pos + 1] == "["
            if is_img or ch == "[":
                br_start = pos + 1 if is_img else pos
                br_end = sq_match.get(br_start, -1)
                if br_end != -1 and br_end < hi and br_end + 1 < hi:
                    nxt = text[br_end + 1]
                    end_pos = -1
                    if nxt == "(":
                        end_pos = pa_match.get(br_end + 1, -1)
                    elif nxt == "[":
                        end_pos = sq_match.get(br_end + 1, -1)
                    if end_pos != -1 and end_pos < hi:
                        if not is_img and not drop_link_labels:
                            label = _render(br_start + 1, br_end, depth + 1).strip()
                            if label and not _URL_RE.fullmatch(label):
                                out.append(label)
                        pos = end_pos + 1
                        continue
                out.append(ch)
                pos += 1
                continue
            out.append(ch)
            pos += 1
        return "".join(out)

    return _render(0, len(text))


def _is_link_only_line(raw_line: str) -> bool:
    """Return True if removing markdown/HTML links, images, and URLs leaves no real words."""
    no_links = _strip_html_tags(raw_line, only_anchor=True, drop_anchor_body=True)
    no_links = _transform_markdown_links(no_links, drop_link_labels=True)
    no_links = _URL_RE.sub(" ", no_links)
    no_links = html.unescape(no_links)
    return not any(ch.isalpha() for ch in no_links)


def _strip_markdown_formatting(text: str) -> str:
    """Remove noisy markdown emphasis, code backticks, and backslash escapes safely."""
    if "\\" in text:
        out_chars: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            if text[i] == "\\" and i + 1 < n and text[i + 1] in r"\`*_{}[]()#+-.!~|":
                out_chars.append(text[i + 1])
                i += 2
            else:
                out_chars.append(text[i])
                i += 1
        s = "".join(out_chars)
    else:
        s = text

    # Drop backticks, double-asterisks, double-underscores, and strikethrough tildes.
    s = s.replace("`", "").replace("**", "").replace("__", "").replace("~~", "")
    if "*" not in s and "_" not in s:
        return s

    # Strip emphasis single '*' and boundary '_' without touching underscores inside identifiers (e.g. Q4_K).
    m = len(s)
    cleaned: list[str] = []
    for idx, ch in enumerate(s):
        if ch in ("*", "_"):
            prev_alnum = idx > 0 and s[idx - 1].isalnum()
            next_alnum = idx + 1 < m and s[idx + 1].isalnum()
            if prev_alnum and next_alnum:
                cleaned.append(ch)
            continue
        cleaned.append(ch)
    return "".join(cleaned)


def _clean_plain_text(raw: str) -> str:
    s = _strip_html_tags(raw, only_anchor=True)
    s = _transform_markdown_links(s, drop_link_labels=False)
    s = _strip_urls(s)
    s = html.unescape(s)
    s = _strip_html_tags(s)
    s = _strip_markdown_formatting(s)
    s = _strip_controls_keep_newlines(s)
    s = _strip_openface_linear(s)
    # Normalize whitespace before removing empty brackets/parens left behind after URL removal.
    s = " ".join(s.split())
    s = re.sub(r"\([ ,;:\-]{0,5}\)", " ", s)
    s = re.sub(r"\[[ ,;:\-]{0,5}\]", " ", s)
    s = " ".join(s.split())
    # Clean stray space before punctuation caused by stripped URLs/tags.
    s = re.sub(r" ([,.;:!?])", r"\1", s)
    return s.strip()


def _is_metadata_key_line(raw_line: str) -> bool:
    if ":" not in raw_line[:256]:
        return False
    plain = _clean_plain_text(raw_line[:512])
    if not plain:
        return True
    colon = plain.find(":")
    if colon == -1 or colon > 48:
        return False
    key = " ".join(plain[:colon].lower().split())
    if key in _METADATA_KEYS:
        return True
    # Catch short bold-prefixed metadata keys (`**Some Label:** short value`) with no sentence structure.
    stripped = raw_line.strip()
    if stripped.startswith("**") and ":" in stripped[:52]:
        close_bold = stripped.find("**", 2, 52)
        if close_bold != -1:
            label_part = stripped[2:close_bold].strip().rstrip(":").strip()
            after_bold = stripped[close_bold + 2 :].lstrip()
            has_colon = stripped[2:close_bold].rstrip().endswith(":") or after_bold.startswith(":")
            rest = plain[colon + 1 :].strip()
            if (
                has_colon
                and 1 <= len(label_part.split()) <= 4
                and len(rest) <= 48
                and len(raw_line) <= 256
            ):
                return True
    return False


_BYLINE_MARKS_RE = re.compile(r"[0-9*†‡§¹²³⁴⁵⁶⁷⁸⁹⁰]+")
_BYLINE_SPLIT_RE = re.compile(r"\s*,\s*|\s+(?:and|&)\s+")
_NAME_PARTICLES = frozenset(
    {"de", "da", "di", "del", "der", "van", "von", "la", "le", "bin", "al", "dos", "du"}
)


def is_author_byline(plain: str) -> bool:
    """True for a bare author list such as "Ada Lovelace, Alan Turing and Grace Hopper" (not a description)."""
    s = _BYLINE_MARKS_RE.sub("", plain).strip().rstrip(".")
    if not s or any(ch in s for ch in "!?:;()[]"):
        return False
    parts = [p for p in _BYLINE_SPLIT_RE.split(s) if p]
    if len(parts) < 2:
        return False
    for part in parts:
        words = part.split()
        if not 2 <= len(words) <= 4:
            return False
        if not all(w[0].isupper() or w.lower() in _NAME_PARTICLES for w in words):
            return False
    return True


def _is_useful_paragraph(plain: str) -> bool:
    words = [w for w in plain.split() if any(ch.isalpha() for ch in w)]
    has_enough_text = (len(plain) >= 20 and len(words) >= 4) or (
        len(plain) >= 12 and len(_CJK_CHAR_RE.findall(plain)) >= 10
    )
    if not has_enough_text:
        return False
    low = plain.lower()
    if low.startswith(
        (
            "for more details",
            "more details please refer",
            "please refer to",
            "to be aware of our future",
            "learn more in our",
            "see our ",
            "read the full ",
            "read more ",
        )
    ):
        return False
    if is_author_byline(plain):
        return False
    # Reject pipe- or middle-dot-separated navigation bars / spec strips without a sentence.
    for sep in (" | ", " · ", " • "):
        if plain.count(sep) >= 2:
            parts = plain.split(sep)
            if sum(len(p) for p in parts) / len(parts) < 28:
                return False
    colon = plain.find(":")
    return not (0 < colon <= 40 and " ".join(plain[:colon].lower().split()) in _METADATA_KEYS)


def _is_sentence_boundary(text: str, punct_idx: int) -> bool:
    ch = text[punct_idx]
    if ch not in _SENTENCE_END_CHARS:
        return False
    n = len(text)
    end = punct_idx + 1
    while end < n and text[end] in _SENTENCE_CLOSE_CHARS:
        end += 1
    if ch in "。！？":
        return True
    if end < n and not text[end].isspace():
        # Dot inside decimals, versions, domains, or filenames (e.g. 1.5, v1.1, llama.cpp).
        return False
    if ch == ".":
        # Check preceding token for abbreviations or single-letter initials.
        tok_start = punct_idx
        while tok_start > 0 and not text[tok_start - 1].isspace():
            tok_start -= 1
        token = text[tok_start:punct_idx].lstrip("\"'([{“‘").lower()
        if token in _ABBREV_BEFORE_DOT:
            return False
        if len(token) == 1 and token.isalpha():
            return False
    # If more text follows, verify the next non-space token plausibly starts a new sentence.
    nxt = end
    while nxt < n and text[nxt].isspace():
        nxt += 1
    return not (nxt < n and text[nxt].islower())


def _truncate_word_boundary(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    budget = max_len - 1
    cut = text[: budget + 1]
    ws = cut.rfind(" ")
    if ws > 0:
        prefix = cut[:ws].rstrip(" ,;:-—–([{/")
    else:
        prefix = text[:budget].rstrip(" ,;:-—–([{/")
    if not prefix:
        prefix = text[:budget]
    return prefix + "…"


def _select_summary_text(plain: str, max_len: int) -> str:
    n = len(plain)
    for i in range(min(n, max_len)):
        if plain[i] in _SENTENCE_END_CHARS and _is_sentence_boundary(plain, i):
            end = i + 1
            while end < n and plain[end] in _SENTENCE_CLOSE_CHARS:
                end += 1
            if end > max_len:
                break
            candidate = plain[:end].strip()
            if _is_useful_paragraph(candidate) and not candidate.endswith(":"):
                return candidate
    return _truncate_word_boundary(plain, max_len)


def _is_inline_link_continuation(line: str, stripped: str, buf: list[str], next_line: str) -> bool:
    """True only for a single wrapped inline link continuing prose (not nav/title links)."""
    if not buf or stripped.startswith(("![", "[![")):
        return False
    if any(sep in line for sep in (" | ", " · ", " • ")):
        return False
    if line.count("](") + line.count("][") + line.lower().count("<a") > 1:
        return False
    if next_line.strip() and _is_link_only_line(next_line):
        return False
    prev = buf[-1]
    if len(buf) == 1 and prev.startswith("**") and prev.endswith("**") and prev.count("**") == 2:
        return False
    return len(" ".join(buf).split()) >= 4


def _iter_candidate_paragraphs(text: str) -> list[str]:
    lines = text.split("\n")
    paragraphs: list[str] = []
    buf: list[str] = []
    in_table = False
    in_list = False

    def _flush() -> None:
        if buf:
            paragraphs.append(" ".join(buf))
            buf.clear()

    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        stripped = line.strip()

        if not stripped:
            _flush()
            in_table = False
            in_list = False
            idx += 1
            continue

        # Indented continuation of a skipped list item.
        if in_list and line.startswith(("  ", "\t")):
            idx += 1
            continue
        in_list = False

        # Setext heading: current line followed immediately by === or --- underline.
        if (
            idx + 1 < total
            and _SETEXT_UNDERLINE_RE.match(lines[idx + 1])
            and not stripped.startswith((">", "|", "#"))
        ):
            _flush()
            in_table = False
            idx += 2
            continue

        # Markdown table start or continuation.
        if stripped.startswith("|") or (
            "|" in stripped and idx + 1 < total and _TABLE_SEP_RE.match(lines[idx + 1])
        ):
            _flush()
            in_table = True
            idx += 1
            continue
        if in_table:
            if "|" in stripped or _TABLE_SEP_RE.match(line):
                idx += 1
                continue
            in_table = False

        # Headings, horizontal rules, blockquotes, lists, link ref defs, indented code blocks.
        if (
            _ATX_HEADING_RE.match(line)
            or _HR_RE.match(line)
            or stripped.startswith(">")
            or _LINK_REF_DEF_RE.match(line)
            or (not buf and line.startswith(("    ", "\t")))
        ):
            _flush()
            idx += 1
            continue

        if _LIST_ITEM_RE.match(line):
            _flush()
            in_list = True
            idx += 1
            continue

        # Standalone link/badge/nav lines and metadata key-value lines; keep single wrapped links in prose.
        next_line = lines[idx + 1] if idx + 1 < total else ""
        if _is_metadata_key_line(line) or (
            _is_link_only_line(line)
            and not _is_inline_link_continuation(line, stripped, buf, next_line)
        ):
            _flush()
            idx += 1
            continue

        buf.append(stripped)
        idx += 1

    _flush()
    return paragraphs


def _extract_readme_summary_inner(
    raw: bytes | str,
    *,
    max_len: int,
    max_bytes: int,
) -> str:
    if max_len <= 0 or max_bytes <= 0:
        return ""
    if isinstance(raw, (bytes, bytearray, memoryview)):
        bounded = bytes(raw[:max_bytes])
        text = bounded.decode("utf-8", errors="ignore")
    elif isinstance(raw, str):
        text = (
            raw[:max_bytes]
            .encode("utf-8", errors="ignore")[:max_bytes]
            .decode("utf-8", errors="ignore")
        )
    else:
        return ""

    if not text:
        return ""
    text = text.removeprefix("\ufeff")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _strip_controls_keep_newlines(text)
    text = _strip_yaml_frontmatter(text)
    if not text.strip():
        return ""
    text = _strip_fenced_code(text)
    text = _strip_html_comments(text)
    text = _preprocess_html_blocks(text)

    for para in _iter_candidate_paragraphs(text):
        plain = _clean_plain_text(para)
        if not _is_useful_paragraph(plain):
            continue
        selected = _select_summary_text(plain, max_len)
        if selected and not selected.endswith(":") and _is_useful_paragraph(selected):
            return selected
    return ""


def extract_readme_summary(
    raw: bytes | str,
    *,
    max_len: int = SUMMARY_MAX_CHARS,
    max_bytes: int = README_SUMMARY_MAX_BYTES,
) -> str:
    """Extract a short plain-text summary (<= max_len chars) from the first max_bytes of a README."""
    try:
        return _extract_readme_summary_inner(raw, max_len=max_len, max_bytes=max_bytes)
    except (RecursionError, ValueError, TypeError, LookupError, UnicodeError, IndexError, re.error):
        return ""
