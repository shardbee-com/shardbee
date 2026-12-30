"""Stdlib-only dataset eligibility and key-ownership policy (D5, D6, O3).

Imports strictly stdlib, shardbee.constants, and shardbee.licenses — never catalog,
coincurve, libtorrent, or aiohttp.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from shardbee.constants import DATASET_MANIFEST_SCHEMA, DATASET_REPO_PREFIX
from shardbee.licenses import is_open_dataset_license

# Precomputed 64-hex public keys matching shardbee.catalog.identity.{SEEDER,CRAWLER,CURATOR}_NPUB.
# Read by name at call time so tests can monkeypatch OFFICIAL_PUBKEYS_HEX.
OFFICIAL_PUBKEYS_HEX: frozenset[str] = frozenset(
    {
        "71be6d10fddd5d006880e410d65612245e3fc7e8fea7c5d35df160b2e4f7f986",
        "fed8a7f08b35215392222f0e25148a4f4c3b19a7393f72e33fe18501ae1d0a4f",
        "a2568521da5e68686ae7a5a65252d95e2965f340218b6c3b7f2b821a45e219d3",
    }
)

_HEX_CHARS = frozenset("0123456789abcdef")

INELIGIBLE_LICENSE_REASON = "dataset license isn't on ShardBee's open list"
INELIGIBLE_SIGNER_REASON = "dataset isn't signed by a ShardBee key or a configured trusted crawler"


def _norm_hex64(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip().lower()
    if len(s) != 64 or any(c not in _HEX_CHARS for c in s):
        return None
    return s


def is_dataset_body(body: Any) -> bool:
    """Return True iff body carries the dataset manifest schema (D1)."""
    return isinstance(body, Mapping) and body.get("schema") == DATASET_MANIFEST_SCHEMA


def is_dataset_repo(repo: Any) -> bool:
    """Return True iff repo starts with the reserved 'datasets/' prefix."""
    return isinstance(repo, str) and repo.startswith(DATASET_REPO_PREFIX)


def is_ours(signer_hex: Any, *, trusted_crawlers: Iterable[str] = frozenset()) -> bool:
    """Return True iff signer_hex is an official ShardBee key or a configured trusted crawler."""
    pk = _norm_hex64(signer_hex)
    if pk is None:
        return False
    if any(isinstance(k, str) and k.strip().lower() == pk for k in OFFICIAL_PUBKEYS_HEX):
        return True
    if trusted_crawlers:
        return any(isinstance(c, str) and c.strip().lower() == pk for c in trusted_crawlers)
    return False


def eligible_signer_pubkeys(*, trusted_crawlers: Iterable[str] = frozenset()) -> list[str]:
    """Return sorted normalized 64-hex official ShardBee and trusted-crawler pubkeys."""
    out: set[str] = set()
    for src in (OFFICIAL_PUBKEYS_HEX, trusted_crawlers):
        for key in src:
            if (pk := _norm_hex64(key)) is not None:
                out.add(pk)
    return sorted(out)


def release_eligible(
    body: Any,
    signer_hex: Any,
    *,
    trusted_crawlers: Iterable[str] = frozenset(),
) -> tuple[bool, str]:
    """Return (eligible, reason) for seeding/funding. Models are always eligible."""
    if not is_dataset_body(body):
        return True, "ok"
    if not is_open_dataset_license(body.get("license")):
        return False, INELIGIBLE_LICENSE_REASON
    if not is_ours(signer_hex, trusted_crawlers=trusted_crawlers):
        return False, INELIGIBLE_SIGNER_REASON
    return True, "ok"


def dataset_row_eligible(
    asset_type: Any,
    license_open: Any,
    signer_hex: Any,
    *,
    trusted_crawlers: Iterable[str] = frozenset(),
) -> bool:
    """Column-level eligibility check matching release_eligible for queries without manifest JSON."""
    if asset_type == "model":
        return True
    if asset_type != "dataset":
        return False
    return bool(license_open) and is_ours(signer_hex, trusted_crawlers=trusted_crawlers)
