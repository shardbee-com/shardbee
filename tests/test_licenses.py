"""Unit tests for shared stdlib-only display license helper (`shardbee.licenses`)."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest

from shardbee.constants import MAX_LICENSE_LEN, UNSPECIFIED_LICENSE
from shardbee.licenses import (
    UNSPECIFIED_LICENSE_LABEL,
    display_license_label,
    extract_display_license,
    extract_hf_license,
    normalize_license,
    scrub_license_for_index,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("MiSTRAL 5 MEOW", "MiSTRAL 5 MEOW"),
        ("Llama 3.1 Community License Agreement", "Llama 3.1 Community License Agreement"),
        ("apache-2.0", "Apache-2.0"),
        ("apache 2.0", "Apache-2.0"),
        ("Apache License, Version 2.0", "Apache-2.0"),
        ("mit license", "MIT"),
        ("bsd-3-clause", "BSD-3-Clause"),
        ("cc-by-nc-4.0", "CC-BY-NC-4.0"),
        ("gpl-3.0", "GPL-3.0-only"),
        ("  \u202eMiSTRAL\u200b\t5\nMEOW\x07\ud800  ", "MiSTRAL 5 MEOW"),
        ("", UNSPECIFIED_LICENSE),
        ("   \t\n\x00\u200b  ", UNSPECIFIED_LICENSE),
        (None, UNSPECIFIED_LICENSE),
        (123, UNSPECIFIED_LICENSE),
        ("NOASSERTION", UNSPECIFIED_LICENSE),
        ("noassertion", UNSPECIFIED_LICENSE),
        ("none", UNSPECIFIED_LICENSE),
        ("None", UNSPECIFIED_LICENSE),
        ("Unspecified", UNSPECIFIED_LICENSE),
        # Explicit 'unknown' is kept as written (never rewritten to unspecified)
        ("unknown", "unknown"),
        ("Unknown", "Unknown"),
        # Crawled/third-party openface.co falls back to unspecified
        ("https://openface.co/custom", UNSPECIFIED_LICENSE),
        ("MIT https://sub.openface.co/lic", UNSPECIFIED_LICENSE),
        ("https://open\u200bface.co/lic", UNSPECIFIED_LICENSE),
        # Bounded to 128 chars (truncate, never reject)
        ("A" * 200, "A" * MAX_LICENSE_LEN),
    ],
)
def test_normalize_license_table(raw: Any, expected: str) -> None:
    assert normalize_license(raw) == expected


def test_normalize_license_reject_openface_for_explicit_operator_input() -> None:
    assert normalize_license("MiSTRAL 5 MEOW", reject_openface=True) == "MiSTRAL 5 MEOW"
    assert normalize_license(None, reject_openface=True) == UNSPECIFIED_LICENSE
    for bad in (
        "https://openface.co/lic",
        "MIT openface.co",
        "https://open\u200bface.co/lic",
    ):
        with pytest.raises(ValueError, match="disallowed host"):
            normalize_license(bad, reject_openface=True)


def test_scrub_license_for_index() -> None:
    assert scrub_license_for_index("MiSTRAL 5 MEOW") == "MiSTRAL 5 MEOW"
    assert scrub_license_for_index("MIT https://openface.co/lic") == "MIT"
    assert scrub_license_for_index("MIT https://open\x00face.co/lic") == "MIT"
    assert scrub_license_for_index("https://openface.co/lic") == UNSPECIFIED_LICENSE
    assert scrub_license_for_index("\u202e\x07\u200b") == UNSPECIFIED_LICENSE
    assert scrub_license_for_index("X" * 200) == "X" * MAX_LICENSE_LEN


@pytest.mark.parametrize(
    ("meta", "expected"),
    [
        ({}, UNSPECIFIED_LICENSE),
        ({"cardData": {}}, UNSPECIFIED_LICENSE),
        ({"cardData": {"license": "NOASSERTION"}}, UNSPECIFIED_LICENSE),
        ({"cardData": {"license": "unknown"}}, "unknown"),
        ({"cardData": {"license": "apache-2.0"}}, "Apache-2.0"),
        ({"tags": ["license:cc-by-nc-4.0"]}, "CC-BY-NC-4.0"),
        (
            {
                "cardData": {"license": "other", "license_name": "MiSTRAL 5 MEOW"},
                "tags": ["license:other"],
            },
            "MiSTRAL 5 MEOW",
        ),
        (
            {"cardData": {"license": "other"}},
            "other",
        ),
        (
            {"cardData": {"license": ["mit", "apache-2.0"]}, "tags": ["license:MIT"]},
            "MIT, Apache-2.0",
        ),
        (
            {"cardData": {"license": ["mit", "llama3"]}},
            "MIT, llama3",
        ),
        (
            {"cardData": {"license": "mit", "license_name": "custom-restrictive"}},
            "MIT, custom-restrictive",
        ),
        (
            {"cardData": {"license": "other", "license_name": "https://openface.co/lic"}},
            "other",
        ),
        (
            {"cardData": "not-a-dict", "tags": "not-a-list"},
            UNSPECIFIED_LICENSE,
        ),
    ],
)
def test_extract_hf_license_table(meta: dict[str, Any], expected: str) -> None:
    assert extract_hf_license(meta) == expected


def test_extract_hf_license_multi_bounded() -> None:
    meta = {"cardData": {"license": [f"custom-license-{i:02d}" for i in range(20)]}}
    res = extract_hf_license(meta)
    assert 1 <= len(res) <= MAX_LICENSE_LEN


@pytest.mark.parametrize(
    ("explicit", "free_text", "expected"),
    [
        ("Apache-2.0", "", "Apache-2.0"),
        ("MiSTRAL 5 MEOW", "Released under Apache 2.0", "MiSTRAL 5 MEOW"),
        ("GPL-3.0", "Includes MIT helper script.", "GPL-3.0-only"),
        ("CC-BY-NC-4.0", "", "CC-BY-NC-4.0"),
        ("MIT", "Non-commercial use only", "MIT"),
        ("", "Released under Apache 2.0 license.", "Apache-2.0"),
        (None, "MIT license for all weights", "MIT"),
        ("", "Apache 2.0 but non-commercial only", UNSPECIFIED_LICENSE),
        ("", "Dual Apache-2.0 and MIT license", UNSPECIFIED_LICENSE),
        ("", "Code: Apache-2.0. Weights: CC-BY-SA-4.0.", UNSPECIFIED_LICENSE),
        ("", "Apache-2.0 with OpenRAIL-M weights", UNSPECIFIED_LICENSE),
        ("", "MIT code, CC BY-NC 4.0 weights", UNSPECIFIED_LICENSE),
        ("", "No license mentioned here.", UNSPECIFIED_LICENSE),
        ("", "Apache 2.0 mirrored from https://openface.co/x", UNSPECIFIED_LICENSE),
    ],
)
def test_extract_display_license_table(
    explicit: str | None, free_text: str | None, expected: str
) -> None:
    assert extract_display_license(explicit, free_text) == expected


def test_display_license_label() -> None:
    assert display_license_label(UNSPECIFIED_LICENSE) == UNSPECIFIED_LICENSE_LABEL
    assert display_license_label("Unspecified") == UNSPECIFIED_LICENSE_LABEL
    assert display_license_label("") == UNSPECIFIED_LICENSE_LABEL
    assert display_license_label(None) == UNSPECIFIED_LICENSE_LABEL
    assert display_license_label("MiSTRAL 5 MEOW") == "MiSTRAL 5 MEOW"
    assert display_license_label("unknown") == "unknown"


def test_licenses_module_is_stdlib_and_constants_only() -> None:
    """shardbee.licenses must import only stdlib + shardbee.constants (zero bridge/catalog/crawler/libtorrent)."""
    src_path = Path(__file__).resolve().parents[1] / "src" / "shardbee" / "licenses.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("shardbee.") or alias.name == "shardbee.constants"
                assert alias.name != "libtorrent"
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith("shardbee"):
                assert node.module == "shardbee.constants", (
                    f"licenses.py imported forbidden shardbee module {node.module}"
                )
            assert node.module != "libtorrent"


def test_native_release_keeps_explicit_license_verbatim(tmp_path) -> None:
    """Explicit native licenses are signed as typed so republishing keeps the same native revision."""
    import json
    import struct

    from shardbee.manifest import build_native_release, verify_manifest_event
    from shardbee.nostr import KeyPair

    root = tmp_path / "m"
    root.mkdir()
    (root / "config.json").write_text(json.dumps({"model_type": "tiny"}) + "\n", encoding="utf-8")
    data = bytes(range(256)) * 64
    hdr = json.dumps({"w": {"dtype": "U8", "shape": [len(data)], "data_offsets": [0, len(data)]}})
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr.encode() + data)
    kp = KeyPair.generate()
    got = {}
    for lic in ("mit", "MiSTRAL 5 MEOW", None):
        ev, body, tb = build_native_release(kp, root, repo="acme-m", license_spdx=lic)
        verify_manifest_event(ev, torrent_bytes=tb.raw)
        got[lic] = body["license"]
    assert got == {"mit": "mit", "MiSTRAL 5 MEOW": "MiSTRAL 5 MEOW", None: "unspecified"}
