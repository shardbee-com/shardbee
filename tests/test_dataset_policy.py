"""MR1 Commit 2 tests: dataset open-license allowlist, HF license classification, and eligibility policy."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

import shardbee.dataset_policy as dp
from shardbee.catalog import identity
from shardbee.constants import DATASET_MANIFEST_SCHEMA, MANIFEST_SCHEMA
from shardbee.dataset_policy import (
    DATASET_REPO_PREFIX,
    OFFICIAL_PUBKEYS_HEX,
    dataset_row_eligible,
    is_dataset_body,
    is_dataset_repo,
    is_ours,
    release_eligible,
)
from shardbee.licenses import (
    OPEN_DATASET_LICENSES,
    _DATASET_LICENSE_ALIASES,
    dataset_license_from_hf,
    is_open_dataset_license,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("cc0-1.0", "CC0-1.0"),
        ("cc0", "CC0-1.0"),
        ("pddl-1.0", "PDDL-1.0"),
        ("pddl", "PDDL-1.0"),
        ("unlicense", "Unlicense"),
        ("cc-by-3.0", "CC-BY-3.0"),
        ("cc-by-4.0", "CC-BY-4.0"),
        ("cc-by-sa-3.0", "CC-BY-SA-3.0"),
        ("cc-by-sa-4.0", "CC-BY-SA-4.0"),
        ("odc-by-1.0", "ODC-By-1.0"),
        ("odc-by", "ODC-By-1.0"),
        ("odbl-1.0", "ODbL-1.0"),
        ("odbl", "ODbL-1.0"),
        ("cdla-permissive-1.0", "CDLA-Permissive-1.0"),
        ("cdla-permissive-2.0", "CDLA-Permissive-2.0"),
        ("cdla-sharing-1.0", "CDLA-Sharing-1.0"),
        ("apache-2.0", "Apache-2.0"),
        ("mit", "MIT"),
        ("bsd-2-clause", "BSD-2-Clause"),
        ("bsd-3-clause", "BSD-3-Clause"),
        ("isc", "ISC"),
        ("mpl-2.0", "MPL-2.0"),
    ],
)
def test_all_open_dataset_license_aliases(raw: str, expected: str) -> None:
    assert _DATASET_LICENSE_ALIASES[raw] == expected
    assert expected in OPEN_DATASET_LICENSES
    assert is_open_dataset_license(expected)
    assert is_open_dataset_license(raw)
    assert is_open_dataset_license(f"  {raw.upper()}  ")
    signed, is_open = dataset_license_from_hf({"cardData": {"license": raw}})
    assert signed == expected
    assert is_open is True


def test_section_9_hf_license_table() -> None:
    # odc-by -> ODC-By-1.0, open
    assert dataset_license_from_hf({"cardData": {"license": "odc-by"}}) == ("ODC-By-1.0", True)

    # mit in both card and tag -> MIT, open (dedup)
    assert dataset_license_from_hf({"cardData": {"license": "mit"}, "tags": ["license:mit"]}) == (
        "MIT",
        True,
    )

    # mit and cc-by-4.0 -> MIT, CC-BY-4.0, open (first-seen order)
    assert dataset_license_from_hf(
        {
            "cardData": {"license": ["mit", "cc-by-4.0"]},
            "tags": ["license:cc-by-4.0", "license:mit"],
        }
    ) == ("MIT, CC-BY-4.0", True)
    assert is_open_dataset_license("MIT, CC-BY-4.0")

    # other, name mitnc-1.0 -> mitnc-1.0, contested
    assert dataset_license_from_hf(
        {"cardData": {"license": "other", "license_name": "mitnc-1.0"}, "tags": ["license:other"]}
    ) == ("mitnc-1.0", False)

    # other, name MIT -> other (MIT), contested
    signed, is_open = dataset_license_from_hf(
        {"cardData": {"license": "other", "license_name": "MIT"}, "tags": ["license:other"]}
    )
    assert (signed, is_open) == ("other (MIT)", False)
    assert not is_open_dataset_license(signed)

    # mit and other -> contested; wrapped if display text would read as open
    signed_mo, open_mo = dataset_license_from_hf({"cardData": {"license": ["mit", "other"]}})
    assert open_mo is False
    assert not is_open_dataset_license(signed_mo)

    signed_mo2, open_mo2 = dataset_license_from_hf(
        {"cardData": {"license": ["mit", "other"], "license_name": "apache-2.0"}}
    )
    assert open_mo2 is False
    assert signed_mo2 == "other (MIT, Apache-2.0)"
    assert not is_open_dataset_license(signed_mo2)

    # missing -> unspecified, contested
    assert dataset_license_from_hf({}) == ("unspecified", False)
    assert dataset_license_from_hf(None) == ("unspecified", False)

    # NC and ND -> contested (PROVISIONAL P2)
    for nc_nd in ("cc-by-nc-4.0", "cc-by-nd-4.0", "cc-by-nc-sa-4.0", "cc-by-nc-nd-4.0"):
        signed, is_open = dataset_license_from_hf({"cardData": {"license": nc_nd}})
        assert is_open is False
        assert not is_open_dataset_license(signed)

    # gpl-3.0, wtfpl, bare cc, cc-by-2.0 -> contested
    for non_open in ("gpl-3.0", "wtfpl", "cc", "cc-by-2.0"):
        signed, is_open = dataset_license_from_hf({"cardData": {"license": non_open}})
        assert is_open is False
        assert not is_open_dataset_license(signed)

    # MIT OR Apache-2.0 typed as one value -> as typed, contested
    assert dataset_license_from_hf({"cardData": {"license": "MIT OR Apache-2.0"}}) == (
        "MIT OR Apache-2.0",
        False,
    )
    assert not is_open_dataset_license("MIT OR Apache-2.0")

    # Edge cases for is_open_dataset_license
    for bad in ("", "   ", None, "MIT, ", "MIT,Apache-2.0", "MIT, other", "unspecified"):
        assert not is_open_dataset_license(bad)


def test_official_pubkeys_match_catalog_identity() -> None:
    assert OFFICIAL_PUBKEYS_HEX == set(identity._ROLE_BY_HEX)
    assert len(OFFICIAL_PUBKEYS_HEX) == 3
    assert DATASET_REPO_PREFIX == "datasets/"


def test_dataset_policy_ast_imports_and_isolated_subprocess() -> None:
    policy_path = Path(dp.__file__)
    tree = ast.parse(policy_path.read_text(encoding="utf-8"))
    allowed_top = set(sys.stdlib_module_names) | {"shardbee"}
    allowed_shardbee = {"shardbee.constants", "shardbee.licenses"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                assert top in allowed_top, f"unexpected import {alias.name}"
                if top == "shardbee":
                    assert alias.name in allowed_shardbee
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            top = node.module.split(".", 1)[0]
            assert top in allowed_top, f"unexpected from-import {node.module}"
            if top == "shardbee":
                assert node.module in allowed_shardbee, f"disallowed shardbee import {node.module}"

    code = (
        "import sys\n"
        "for mod in ('libtorrent', 'aiohttp', 'coincurve'):\n"
        "    sys.modules[mod] = None\n"
        "import shardbee.dataset_policy as dp\n"
        "assert len(dp.OFFICIAL_PUBKEYS_HEX) == 3\n"
        "assert 'shardbee.catalog' not in sys.modules\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(dp.__file__).resolve().parents[1])
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_four_signers_and_release_vs_row_parity(monkeypatch: pytest.MonkeyPatch) -> None:
    official_pk = next(iter(OFFICIAL_PUBKEYS_HEX))
    crawler_pk = "1" * 64
    independent_pk = "2" * 64
    verified_creator_pk = "3" * 64  # verified creators are never our keys

    trusted = frozenset({crawler_pk})

    assert is_ours(official_pk, trusted_crawlers=trusted) is True
    assert is_ours(crawler_pk, trusted_crawlers=trusted) is True
    assert is_ours(crawler_pk, trusted_crawlers=frozenset()) is False
    assert is_ours(independent_pk, trusted_crawlers=trusted) is False
    assert is_ours(verified_creator_pk, trusted_crawlers=trusted) is False
    assert is_ours("", trusted_crawlers=trusted) is False
    assert is_ours(None, trusted_crawlers=trusted) is False
    assert is_ours("not-hex", trusted_crawlers=trusted) is False

    # Monkeypatching OFFICIAL_PUBKEYS_HEX is observed at call time
    custom_official = "4" * 64
    assert is_ours(custom_official) is False
    monkeypatch.setattr(dp, "OFFICIAL_PUBKEYS_HEX", frozenset({custom_official}))
    assert is_ours(custom_official) is True
    assert is_ours(official_pk) is False
    monkeypatch.undo()

    # Helper checks
    assert is_dataset_repo("datasets/org/name") is True
    assert is_dataset_repo("org/name") is False
    assert is_dataset_body({"schema": DATASET_MANIFEST_SCHEMA}) is True
    assert is_dataset_body({"schema": MANIFEST_SCHEMA}) is False

    # Full parity matrix across release_eligible and dataset_row_eligible
    signers = [official_pk, crawler_pk, independent_pk, verified_creator_pk, "", None]
    cases = [
        ("model", MANIFEST_SCHEMA, "MIT", True),
        ("model", MANIFEST_SCHEMA, "mitnc-1.0", False),
        ("dataset", DATASET_MANIFEST_SCHEMA, "MIT", True),
        ("dataset", DATASET_MANIFEST_SCHEMA, "ODC-By-1.0", True),
        ("dataset", DATASET_MANIFEST_SCHEMA, "mitnc-1.0", False),
        ("dataset", DATASET_MANIFEST_SCHEMA, "unspecified", False),
        ("dataset", DATASET_MANIFEST_SCHEMA, "other (MIT)", False),
    ]
    for asset_type, schema, lic, lic_open in cases:
        body = {"schema": schema, "license": lic}
        for signer in signers:
            ok_body, reason = release_eligible(body, signer, trusted_crawlers=trusted)
            ok_row = dataset_row_eligible(asset_type, lic_open, signer, trusted_crawlers=trusted)
            assert ok_body is ok_row
            if ok_body:
                assert reason == "ok"
            else:
                assert reason in (dp.INELIGIBLE_LICENSE_REASON, dp.INELIGIBLE_SIGNER_REASON)
