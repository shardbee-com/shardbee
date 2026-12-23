#!/usr/bin/env python3
"""Verify built ShardBee sdist and wheel archives before release."""

from __future__ import annotations

import configparser
import email
import sys
import tarfile
import zipfile
from pathlib import Path

EXPECTED_RUNTIME_DEPS: dict[str, frozenset[str]] = {
    "libtorrent": frozenset({">=2.1", "<2.2"}),
    "aiohttp": frozenset({">=3.14.5", "<4"}),
    "coincurve": frozenset({">=21.0.0", "<22"}),
}

EXPECTED_REQUIRES_PYTHON: frozenset[str] = frozenset({">=3.12", "<3.14"})

EXPECTED_ENTRY_POINTS: dict[str, str] = {
    "shardbee": "shardbee.cli:main",
    "shardbee-catalog": "shardbee.catalog.cli:main",
    "shardbee-crawler": "shardbee.crawler.cli:main",
    "shardbee-donations": "shardbee.donations.cli:main",
}

REQUIRED_WHEEL_FILES: tuple[str, ...] = (
    "shardbee/ui/static/index.html",
    "shardbee/ui/static/app.js",
    "shardbee/ui/static/app.css",
    "shardbee/catalog/static/catalog.js",
    "shardbee/catalog/static/catalog.css",
    "shardbee/catalog/static/theme.js",
    "shardbee/catalog/static/site.webmanifest",
    "shardbee/crawler/registry/official_registry.json",
)

REQUIRED_LICENSE_FILES: tuple[str, ...] = (
    "LICENSE",
    "NOTICE",
    "LICENSES/OFL-1.1.txt",
)

REQUIRED_SDIST_FILES: tuple[str, ...] = (
    "README.md",
    "LICENSE",
    "NOTICE",
    "LICENSES/OFL-1.1.txt",
    "pyproject.toml",
    "MANIFEST.in",
    "Dockerfile",
    "spec/SPEC.md",
    "contracts/foundry.toml",
    "contracts/src/ShardBeeEscrow.sol",
    "deploy/relay/Dockerfile",
    "deploy/relay/strfry.conf",
    "deploy/relay/write_policy.py",
    "deploy/seedbox/shardbee-seedbox.service",
    "docs/escrow.md",
    "docs/curation.md",
    "docs/seedbox.md",
    "docs/catalog-deploy.md",
    "tools/check_dist.py",
    "tests/vectors/openface_canonical_v1.json",
    "tests/vendor/LICENSE",
)

ALLOWED_SDIST_TOP_FILES: frozenset[str] = frozenset(
    {
        "Dockerfile",
        "LICENSE",
        "MANIFEST.in",
        "NOTICE",
        "PKG-INFO",
        "README.md",
        "pyproject.toml",
        "setup.cfg",
    }
)

ALLOWED_PUBLIC_DOCS: frozenset[str] = frozenset(
    {
        "docs/escrow.md",
        "docs/curation.md",
        "docs/seedbox.md",
        "docs/catalog-deploy.md",
    }
)


def _is_disallowed_member(rel: str) -> str | None:
    parts = Path(rel).parts
    if not parts:
        return None
    if "__pycache__" in parts or rel.endswith((".pyc", ".pyo", ".sqlite3", ".db")):
        return f"build/runtime artifact in archive: {rel}"
    if any(p.startswith(".") for p in parts):
        return f"unexpected hidden path in archive: {rel}"
    if parts[0] == "tests" and any(
        p.startswith(("test_private_", "test_deploy_")) for p in parts[1:]
    ):
        return f"private deployment test in archive: {rel}"
    if parts[0] == "tools" and rel != "tools/check_dist.py":
        return f"unexpected tool script in archive: {rel}"
    if parts[0] == "docs" and rel not in ALLOWED_PUBLIC_DOCS:
        return f"unexpected doc file in archive: {rel}"
    if parts[0] == "deploy" and not (
        rel.startswith("deploy/relay/")
        or rel
        in (
            "deploy/seedbox/shardbee-seedbox.service",
            "deploy/donations/shardbee-verifier.service",
            "deploy/donations/shardbee-verifier.env.example",
        )
    ):
        return f"unexpected deploy path in archive: {rel}"
    if parts[0] == "contracts" and not (
        rel == "contracts/foundry.toml"
        or rel.startswith(("contracts/src/", "contracts/script/", "contracts/test/"))
    ):
        return f"unexpected contracts path in archive: {rel}"
    if len(parts) == 1 and rel not in ALLOWED_SDIST_TOP_FILES and not rel.endswith(".egg-info"):
        return f"unexpected top-level file in sdist: {rel}"
    if (
        len(parts) > 1
        and parts[0]
        not in {
            "LICENSES",
            "contracts",
            "deploy",
            "docs",
            "spec",
            "src",
            "tests",
            "tools",
        }
        and not parts[0].endswith(".egg-info")
    ):
        return f"unexpected top-level directory in sdist: {rel}"
    return None


def _split_spec(spec: str) -> frozenset[str]:
    return frozenset(p.strip() for p in spec.split(",") if p.strip())


def _parse_req(req: str) -> tuple[str, frozenset[str]]:
    compact = req.replace(" ", "")
    for i, ch in enumerate(compact):
        if ch in "<>=!~":
            return compact[:i].lower(), _split_spec(compact[i:])
    return compact.lower(), frozenset()


def _check_metadata(raw_meta: str, label: str, errors: list[str]) -> None:
    msg = email.message_from_string(raw_meta)
    name = (msg.get("Name") or "").strip()
    if name != "shardbee":
        errors.append(f"{label}: expected Name 'shardbee', got {name!r}")
    req_py = (msg.get("Requires-Python") or "").strip()
    if _split_spec(req_py) != EXPECTED_REQUIRES_PYTHON:
        errors.append(f"{label}: expected Requires-Python '>=3.12,<3.14', got {req_py!r}")
    lic_expr = (msg.get("License-Expression") or msg.get("License") or "").strip()
    if lic_expr != "Apache-2.0":
        errors.append(f"{label}: expected Apache-2.0 license metadata, got {lic_expr!r}")
    classifiers = [c.strip() for c in msg.get_all("Classifier", [])]
    if "Operating System :: POSIX :: Linux" not in classifiers:
        errors.append(f"{label}: missing Linux classifier")
    reqs = [r.strip() for r in msg.get_all("Requires-Dist", [])]
    runtime_reqs = dict(_parse_req(r) for r in reqs if ";" not in r)
    if runtime_reqs != EXPECTED_RUNTIME_DEPS:
        errors.append(
            f"{label}: runtime Requires-Dist mismatch: got {runtime_reqs}, "
            f"expected {EXPECTED_RUNTIME_DEPS}"
        )


def check_wheel(path: Path) -> list[str]:
    errors: list[str] = []
    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        for name in sorted(names):
            parts = Path(name).parts
            if "__pycache__" in parts or name.endswith((".pyc", ".pyo", ".sqlite3", ".db")):
                errors.append(f"{path.name}: build/runtime artifact in wheel: {name}")
            if not (parts[0] == "shardbee" or parts[0].endswith(".dist-info")):
                errors.append(f"{path.name}: unexpected top-level path in wheel: {name}")

        for req in REQUIRED_WHEEL_FILES:
            if req not in names:
                errors.append(f"{path.name}: missing required wheel asset {req}")

        dist_infos = sorted(
            {Path(n).parts[0] for n in names if Path(n).parts[0].endswith(".dist-info")}
        )
        if len(dist_infos) != 1:
            errors.append(f"{path.name}: expected 1 .dist-info dir, found {dist_infos}")
            return errors
        di = dist_infos[0]

        for lic in REQUIRED_LICENSE_FILES:
            candidates = (f"{di}/licenses/{lic}", f"{di}/{lic}")
            if not any(c in names for c in candidates):
                errors.append(f"{path.name}: missing license/notice file {lic} in {di}")

        meta_member = f"{di}/METADATA"
        if meta_member not in names:
            errors.append(f"{path.name}: missing {meta_member}")
        else:
            _check_metadata(zf.read(meta_member).decode("utf-8"), path.name, errors)

        ep_member = f"{di}/entry_points.txt"
        if ep_member not in names:
            errors.append(f"{path.name}: missing {ep_member}")
        else:
            cp = configparser.ConfigParser()
            cp.read_string(zf.read(ep_member).decode("utf-8"))
            scripts = dict(cp["console_scripts"]) if cp.has_section("console_scripts") else {}
            if scripts != EXPECTED_ENTRY_POINTS:
                errors.append(
                    f"{path.name}: console_scripts mismatch: got {scripts}, "
                    f"expected {EXPECTED_ENTRY_POINTS}"
                )
    return errors


def check_sdist(path: Path) -> list[str]:
    errors: list[str] = []
    with tarfile.open(path, "r:gz") as tf:
        rels: set[str] = set()
        pkg_info_raw: str | None = None
        for member in tf.getmembers():
            if not member.isfile():
                continue
            parts = Path(member.name).parts
            if len(parts) < 2:
                errors.append(f"{path.name}: unexpected root-level member {member.name}")
                continue
            rel = "/".join(parts[1:])
            rels.add(rel)
            err = _is_disallowed_member(rel)
            if err:
                errors.append(f"{path.name}: {err}")
            if rel == "PKG-INFO":
                f = tf.extractfile(member)
                if f is not None:
                    pkg_info_raw = f.read().decode("utf-8")

        for req in REQUIRED_SDIST_FILES:
            if req not in rels:
                errors.append(f"{path.name}: missing required sdist file {req}")
        if pkg_info_raw is None:
            errors.append(f"{path.name}: missing PKG-INFO")
        else:
            _check_metadata(pkg_info_raw, path.name, errors)
    return errors


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: check_dist.py <archive.whl|archive.tar.gz> [...]", file=sys.stderr)
        return 2

    errors: list[str] = []
    seen_sdist = False
    seen_wheel = False
    for raw in args:
        p = Path(raw)
        if not p.is_file():
            errors.append(f"file not found: {p}")
            continue
        if p.name.endswith(".whl"):
            seen_wheel = True
            errors.extend(check_wheel(p))
        elif p.name.endswith(".tar.gz"):
            seen_sdist = True
            errors.extend(check_sdist(p))
        else:
            errors.append(f"unsupported archive type: {p.name}")

    if not seen_sdist:
        errors.append("no sdist (.tar.gz) provided")
    if not seen_wheel:
        errors.append("no wheel (.whl) provided")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"check_dist OK ({len(args)} archives verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
