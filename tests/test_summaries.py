"""Unit tests for pure-stdlib HF README summary extraction (D1)."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

from shardbee.summaries import (
    README_SUMMARY_MAX_BYTES,
    SUMMARY_MAX_CHARS,
    extract_readme_summary,
    is_root_readme_path,
)

GLIMMER_EXPECTED = (
    "Muse Glimmer 1.5 is a 30-billion-parameter causal language model with a dedicated "
    "perception encoder, designed for agentic workflows and coding, with an emphasis on "
    "efficient local deployment."
)

GLIMMER_REALISTIC_README = """\
---
license: apache-2.0
pipeline_tag: image-text-to-text
base_model: meta-models/Muse-Glimmer-1.5-30B
tags:
- gguf
---

> **This repository: `Muse-Glimmer-1.5-30B-GGUF`.** GGUF files for llama.cpp: the INT4 model as Q4_K, the vision projector (`mmproj`) and the INT4 DFlash-2 drafter. All variants are in the [Muse Glimmer 1.5 collection](https://huggingface.co/collections/meta-models/muse-glimmer-15).

<!-- getting-started:start -->
> **Temporary getting started guide:** Until native Muse Glimmer 1.5 support lands in upstream engines, see the [Muse Glimmer 1.5 Getting Started guide](https://huggingface.co/meta-models/Muse-Glimmer-1.5-30B/blob/main/GETTING_STARTED.md) to set up and run the model.
<!-- getting-started:end -->

# Muse Glimmer 1.5 Model Card

**Authors:** Meta Superintelligence Labs

**Model Release Date:** December 2026

**License:** [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)

Muse Glimmer 1.5  is a 30-billion-parameter causal language model with a dedicated perception encoder, designed for agentic workflows and coding, with an emphasis on efficient local deployment. Built on the Muse Glimmer 1.0 architecture, it delivers stronger agentic and coding capabilities, more efficient reasoning, longer context handling, and faster local inference, without increasing model size.

- **Stronger agentic and coding capabilities:** Muse Glimmer 1.5 more effectively completes complex coding and multi-step, agentic tasks.

| Model Architecture | Dense Causal Transformer |
| --- | --- |
| Total Parameters | ~29.6B |
"""


def test_is_root_readme_path() -> None:
    assert is_root_readme_path("README.md") is True
    assert is_root_readme_path("readme.md") is True
    assert is_root_readme_path("Readme.MD") is True
    assert is_root_readme_path("docs/README.md") is False
    assert is_root_readme_path("./README.md") is False
    assert is_root_readme_path("/README.md") is False
    assert is_root_readme_path("README.txt") is False
    assert is_root_readme_path("MODEL_CARD.md") is False
    assert is_root_readme_path("") is False


def test_extract_glimmer_realistic_intro_exact() -> None:
    got = extract_readme_summary(GLIMMER_REALISTIC_README.encode("utf-8"))
    assert got == GLIMMER_EXPECTED
    assert len(got) <= SUMMARY_MAX_CHARS
    assert extract_readme_summary(GLIMMER_REALISTIC_README) == GLIMMER_EXPECTED


def test_extract_preserves_decimals_versions_and_abbreviations() -> None:
    md = (
        "# Release 3.5\n\n"
        "Model v2.1.4 uses 6.7B active parameters and runs on llama.cpp with 0.8B vision weights "
        "(e.g. Q4_K quantization) for fast local inference. Second sentence omitted.\n"
    )
    got = extract_readme_summary(md)
    assert got == (
        "Model v2.1.4 uses 6.7B active parameters and runs on llama.cpp with 0.8B vision weights "
        "(e.g. Q4_K quantization) for fast local inference."
    )


def test_extract_truncates_long_sentence_at_word_boundary_240_cap() -> None:
    words = [f"token{i}" for i in range(60)]
    long_sentence = "Alpha-1.5 is a " + " ".join(words) + " model for local inference."
    got = extract_readme_summary(long_sentence)
    assert len(got) <= SUMMARY_MAX_CHARS
    assert SUMMARY_MAX_CHARS == 240
    assert got.endswith("…")
    prefix = got[:-1]
    assert long_sentence.startswith(prefix)
    next_ch = long_sentence[len(prefix)]
    assert next_ch in (" ", ",", ";", ":")


def test_extract_bounds_to_first_64_kib_and_handles_split_utf8() -> None:
    assert README_SUMMARY_MAX_BYTES == 64 * 1024
    pad = b"<!-- pad -->\n" * (README_SUMMARY_MAX_BYTES // 13 + 50)
    tail = b"\nThis useful model description sits beyond the 64 KiB read cap.\n"
    assert extract_readme_summary(pad + tail) == ""

    intro = b"# Title\n\nCompact vision-language model for local inference.\n\n"
    filler = b"a" * (README_SUMMARY_MAX_BYTES - len(intro) - 1) + "é".encode() + b"tail"
    assert extract_readme_summary(intro + filler) == (
        "Compact vision-language model for local inference."
    )


def test_extract_skips_noise_blocks_and_strips_urls_html_controls_openface() -> None:
    md = """\
---
license: mit
---

<div align="center">
  <img src="banner.png" alt="Banner" />
  <a href="https://example.org"><img alt="Badge" src="https://img.shields.io/badge/a-b-blue"/></a>
</div>

<h1 align="center">Example Model</h1>

<p align="center">
  <a href="#install">Install</a> | <a href="#usage">Usage</a> | <a href="#bench">Benchmarks</a>
</p>

<style>
  table { border: 1px solid #ccc; }
</style>

<!-- hidden comment with Fake prose that must never appear. -->

> [!Note]
> Quoted advisory notice that must be skipped.

**Authors:** Example Lab
**Model Release Date:** December 2026
**License:** [MIT](https://opensource.org/licenses/MIT)
**Model Developer:** Example Corp

| Metric | Score |
| --- | --- |
| Eval | 99.1 |

```python
print("Code block text that must be skipped.")
```

[![Badge](https://img.shields.io/badge/x-y-green)](https://example.org)

[**Home**](https://example.org) | [**Docs**](https://example.org/docs)

1. [Overview](#overview)
2. [Usage](#usage)

## Overview

**Example-7B** is a compact\u200b\x00\u202e [multilingual](https://example.org/ml) model for <em>fast</em> `GGUF` inference see https://example.org/paper and https://openface.co/secret.
"""
    got = extract_readme_summary(md)
    assert "Example-7B is a compact multilingual model for fast GGUF inference" in got
    assert "http://" not in got and "https://" not in got
    assert "openface.co" not in got.lower()
    assert "\x00" not in got and "\u200b" not in got and "\u202e" not in got
    assert "<" not in got and ">" not in got
    assert "Fake prose" not in got
    assert "Quoted advisory" not in got
    assert "Code block" not in got
    assert "Authors" not in got


def test_extract_returns_empty_for_unsuitable_inputs() -> None:
    cases = [
        b"",
        b"   \n\t\n",
        b"---\nlicense: mit\ntags:\n- llm\n---\n",
        b"---\nlicense: mit\nunclosed frontmatter\nThis looks like prose.\n",
        b"# Only Heading\n\n## Subheading\n",
        b"![logo](https://example.org/a.png)\n[![b](https://img.shields.io/a)](https://example.org)\n",
        b"> Quoted notice only.\n> Still quoted.\n",
        b"**Authors:** Lab\n**License:** MIT\n**Model Release Date:** 2026\n",
        b"| A | B |\n|---|---|\n| 1 | 2 |\n",
        b"```bash\npip install foo\n```\n",
        b"https://example.org/only-a-url\n",
        b"For more details please refer to: https://github.com/org/repo\n",
    ]
    for raw in cases:
        assert extract_readme_summary(raw) == "", f"expected empty for {raw!r}"


def test_extract_keeps_first_sentence_when_later_sentence_ends_with_colon() -> None:
    md = (
        "## Introduction\n\n"
        "Example-2.5 is a family of compact open-weight language models. "
        "It brings the following improvements:\n\n"
        "- Faster decoding\n"
    )
    assert (
        extract_readme_summary(md)
        == "Example-2.5 is a family of compact open-weight language models."
    )

    md_url_tail = (
        "## Model Summary\n\n"
        "TinyLM is a compact 360M model for on-device tasks. "
        "More details in our paper: https://arxiv.org/abs/2502.02737\n"
    )
    assert (
        extract_readme_summary(md_url_tail) == "TinyLM is a compact 360M model for on-device tasks."
    )


def test_extract_skips_markdown_table_cells_containing_html_br_breaks() -> None:
    md = (
        "# Model Card\n\n"
        "| Field | Value |\n"
        "| --- | --- |\n"
        "| **Description** | Table cell part one.<br><br>Table cell part two should not leak. |\n\n"
        "Real prose paragraph after the table describes the model cleanly.\n"
    )
    assert (
        extract_readme_summary(md)
        == "Real prose paragraph after the table describes the model cleanly."
    )


def test_extract_linear_time_on_adversarial_inputs() -> None:
    adversarial = [
        "<" * README_SUMMARY_MAX_BYTES,
        "<a " + "x" * (README_SUMMARY_MAX_BYTES - 3),
        "[a](" * (README_SUMMARY_MAX_BYTES // 4),
        "[a](" * (README_SUMMARY_MAX_BYTES // 4 - 1) + ")",
        "![x](" * (README_SUMMARY_MAX_BYTES // 5),
        "<!--" * (README_SUMMARY_MAX_BYTES // 4),
        "*" * README_SUMMARY_MAX_BYTES,
        "_" * README_SUMMARY_MAX_BYTES,
        "a." * (README_SUMMARY_MAX_BYTES // 2),
        ("|" + "a" * 30) * 2000,
    ]
    t0 = time.monotonic()
    for payload in adversarial:
        out = extract_readme_summary(payload)
        assert len(out) <= SUMMARY_MAX_CHARS
    elapsed = time.monotonic() - t0
    assert elapsed < 0.25, f"adversarial extraction took too long: {elapsed:.3f}s"


def test_summaries_module_pure_stdlib_without_libtorrent() -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    code = (
        "import sys\n"
        "sys.modules['libtorrent'] = None\n"
        "import shardbee.summaries\n"
        "for bad in ('shardbee.bridge', 'shardbee.crawler', 'shardbee.catalog'):\n"
        "    assert bad not in sys.modules, bad\n"
        "assert shardbee.summaries.is_root_readme_path('README.md')\n"
        "print('SUMMARIES_STDLIB_OK')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": src_dir},
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "SUMMARIES_STDLIB_OK" in proc.stdout


def test_p1_malformed_metadata_returns_empty_and_linear_whitespace() -> None:
    assert extract_readme_summary("Model card " + "[" * 1200 + "a" + "](b)" * 1200) == ""
    assert extract_readme_summary("**License:** &#" + "9" * 5000 + ";\n") == ""
    assert extract_readme_summary("ModelX &#" + "9" * 5000 + "; is a fast model.\n") == ""
    t0 = time.monotonic()
    assert extract_readme_summary("(" + " " * 12000 + "tail") == ""
    assert time.monotonic() - t0 < 0.15


def test_p2_uppercase_urls_sentence_punct_and_wrapped_inline_links() -> None:
    got_url = extract_readme_summary(
        "ModelX 7B is documented at HTTPS://EXAMPLE.ORG/MODEL. Second sentence omitted.\n"
    )
    assert got_url == "ModelX 7B is documented at."
    assert "EXAMPLE.ORG" not in got_url

    md_wrapped = (
        "[![Badge](https://img.shields.io/a)](https://example.org)\n"
        "[Docs](https://example.org/d) | [Code](https://example.org/c)\n\n"
        "An efficient open-weight model developed by\n"
        "[Example Research Lab](https://example.org).\n"
    )
    assert (
        extract_readme_summary(md_wrapped)
        == "An efficient open-weight model developed by Example Research Lab."
    )
    md_wrapped_mid = (
        "An efficient open-weight model developed by\n"
        "[Example Research Lab](https://example.org)\nfor fast local workflows.\n"
    )
    assert (
        extract_readme_summary(md_wrapped_mid)
        == "An efficient open-weight model developed by Example Research Lab for fast local workflows."
    )
    md_wrapped_dest = "An efficient model with [more information](\nhttps://example.org/docs).\n"
    assert extract_readme_summary(md_wrapped_dest) == "An efficient model with more information."

    intro = "ModelX 7B is a fast open-weight language model for local workflows."
    for title_nav in (
        f"ModelX 7B\n[Paper](https://example.org/p) [Code](https://example.org/c) [Demo](https://example.org/d)\n\n{intro}\n",
        f"**ModelX 7B**\n[Paper](https://example.org/p)\n[Code](https://example.org/c)\n[Demo](https://example.org/d)\n\n{intro}\n",
    ):
        assert extract_readme_summary(title_nav) == intro
    assert (
        extract_readme_summary(
            "ModelX is a fast open-weight model for chat\n[Paper](https://example.org/p) [Code](https://example.org/c)\n"
        )
        == "ModelX is a fast open-weight model for chat"
    )


def test_p3_short_opening_sentence_and_cjk_prose() -> None:
    md_short = "Introducing ModelX 2.0. It is a fast 7B model for local workflows.\n"
    assert (
        extract_readme_summary(md_short)
        == "Introducing ModelX 2.0. It is a fast 7B model for local workflows."
    )
    md_cjk = "# 模型简介\n\n星辰7B是一个面向本地部署的高效开源大语言模型。它支持长上下文推理与多轮对话。\n"
    assert extract_readme_summary(md_cjk) == "星辰7B是一个面向本地部署的高效开源大语言模型。"


def test_p4_fenced_html_and_math_angle_brackets() -> None:
    md_fenced = (
        "```html\n<table><tr><td>unclosed sample\n```\n\n"
        "ModelX is a fast 7B model for local workflows.\n"
    )
    assert extract_readme_summary(md_fenced) == "ModelX is a fast 7B model for local workflows."
    md_math = "ModelX handles cases where x < y and z > 0 on local GPUs.\n"
    assert (
        extract_readme_summary(md_math)
        == "ModelX handles cases where x < y and z > 0 on local GPUs."
    )


def test_t2_sentence_scan_bounded_at_max_len(monkeypatch: pytest.MonkeyPatch) -> None:
    from shardbee import summaries as mod

    orig = mod._is_sentence_boundary
    counts: list[int] = []
    monkeypatch.setattr(
        mod, "_is_sentence_boundary", lambda t, i: (counts.append(i), orig(t, i))[1]
    )
    out_short = mod._select_summary_text(
        "Model " + "1. " * 200 + "This is an efficient language model.", SUMMARY_MAX_CHARS
    )
    calls_short = len(counts)
    counts.clear()
    out_long = mod._select_summary_text(
        "Model " + "1. " * 2000 + "This is an efficient language model.", SUMMARY_MAX_CHARS
    )
    assert calls_short == len(counts) <= SUMMARY_MAX_CHARS and out_short == out_long
    assert len(out_long) <= SUMMARY_MAX_CHARS
    edge = "Alpha is a compact local model v1.5 for fast workflows."
    assert mod._select_summary_text(edge, edge.index(".") + 1) == "Alpha is a compact local model…"


def test_author_byline_is_skipped_for_the_real_description() -> None:
    from shardbee.catalog.indexer import _resolve_display_summary

    readme = (
        "# Sabi-Noema-1.5\n\n"
        '<p style="color: #6b7280;"><small><em>Aryan Seth, Siddhant Kharbanda, Atmadeep Banerjee</em></small></p>\n\n'
        "*Read the full release blog with demos at [sabi.com/blog](https://www.sabi.com/blog).*\n\n"
        "We are releasing **Sabi-Noema-1.5**, an open-weight 27B model under Apache 2.0.\n"
    )
    assert (
        extract_readme_summary(readme)
        == "We are releasing Sabi-Noema-1.5, an open-weight 27B model under Apache 2.0."
    )
    shown = _resolve_display_summary(
        "Aryan Seth, Siddhant Kharbanda, Atmadeep Banerjee",
        max_len=280,
        is_ext_v1=True,
        hf_repo=None,
        hf_commit=None,
        selected_revision="",
    )
    assert shown == ""
