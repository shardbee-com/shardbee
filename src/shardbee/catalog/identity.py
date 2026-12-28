"""Pure publisher identity classification and NIP-05 nostr.json payload builder (T7).

Strictly read-only and network-free. Never imports shardbee.seedbox or shardbee.engine.
"""

from __future__ import annotations

from typing import Any

from shardbee.constants import DEFAULT_CRAWLER_NPUB, DEFAULT_NOSTR_RELAYS
from shardbee.nip05 import parse_badge_claim, split_badge_claim
from shardbee.nostr.keys import decode_nip19

OFFICIAL_DOMAIN = "shardbee.com"
SEEDER_NPUB = "npub1wxlx6y8am4wsq6yqusgdv4sjy30rl3lgl6nut56a79st9e8hlxrqa652wl"
CRAWLER_NPUB = DEFAULT_CRAWLER_NPUB
CURATOR_NPUB = "npub15ftg2gw6te5xs6h85kn9y5ketc5ktu6qyx9kcwml9wpp530zr8fszgvc3r"

OFFICIAL_NAMES: tuple[tuple[str, str], ...] = (
    ("_", SEEDER_NPUB),
    ("shardbee", SEEDER_NPUB),
    ("crawler", CRAWLER_NPUB),
    ("curator", CURATOR_NPUB),
)


def _hex(npub: str) -> str:
    hrp, pubkey_hex = decode_nip19(npub)
    if hrp != "npub":
        raise ValueError("official key must be an npub")
    return pubkey_hex.lower()


_ROLE_BY_HEX: dict[str, str] = {
    _hex(SEEDER_NPUB): "seeder",
    _hex(CRAWLER_NPUB): "crawler",
    _hex(CURATOR_NPUB): "curator",
}

_OFFICIAL_NOTES: dict[str, tuple[str, str]] = {
    "seeder": (
        OFFICIAL_DOMAIN,
        (
            "This is ShardBee's own publishing and seeding key. "
            "You can check this key in shardbee.com's public key list."
        ),
    ),
    "crawler": (
        f"crawler@{OFFICIAL_DOMAIN}",
        (
            "This is ShardBee's mirror crawler. It publishes signed records for models found on "
            "Hugging Face and Academic Torrents. Each model shows its original source. "
            "You can check this key in shardbee.com's public key list."
        ),
    ),
    "curator": (
        f"curator@{OFFICIAL_DOMAIN}",
        (
            "This is ShardBee's curator key. It signs the list of publishers this catalog trusts "
            "and features. You can check this key in shardbee.com's public key list."
        ),
    ),
}

_INDEPENDENT_NOTE = (
    "Anyone can publish on ShardBee. Every release here is signed with this publisher ID, "
    "so they come from the same source. We haven't confirmed who is behind it."
)
_FEATURED_SUFFIX = " This catalog's operator features this publisher."


def is_official_pubkey(pubkey_hex: str) -> bool:
    """Return True if *pubkey_hex* is one of ShardBee's official keys."""
    if not isinstance(pubkey_hex, str) or not pubkey_hex:
        return False
    return pubkey_hex.lower() in _ROLE_BY_HEX


def official_pubkeys() -> frozenset[str]:
    """Return the current set of official ShardBee pubkeys."""
    return frozenset(_ROLE_BY_HEX)


def publisher_identity(
    pubkey_hex: str, *, featured: bool = False, verified_domain: str | None = None
) -> dict[str, Any]:
    """Return the structured identity descriptor for *pubkey_hex*.

    Reads ``_ROLE_BY_HEX`` at call time so tests can monkeypatch official keys.
    Official keys always take priority over ``verified_domain``. Valid root or named
    NIP-05 claims produce status ``"nip05"`` with a note bounded to at most 240 characters.
    """
    role = _ROLE_BY_HEX.get(pubkey_hex.lower()) if isinstance(pubkey_hex, str) else None
    if role is not None and role in _OFFICIAL_NOTES:
        nip05, note = _OFFICIAL_NOTES[role]
        return {
            "status": "official",
            "label": "ShardBee (official)",
            "domain": OFFICIAL_DOMAIN,
            "nip05": nip05,
            "note": note,
        }
    if isinstance(verified_domain, str) and verified_domain:
        claim = parse_badge_claim(verified_domain)
        if claim is not None:
            name, dom = split_badge_claim(claim)
            if name == "_":
                note = (
                    f"{dom} confirms this publisher ID belongs to it. "
                    "That doesn't tell you whether the models are safe or good."
                    + (_FEATURED_SUFFIX if featured else "")
                )
                return {
                    "status": "nip05",
                    "label": dom,
                    "domain": dom,
                    "nip05": f"_@{dom}",
                    "note": note,
                }
            note = (
                f"{dom} lists this publisher ID as {name}. "
                "That doesn't tell you whether the models are safe or good."
                + (_FEATURED_SUFFIX if featured else "")
            )
            return {
                "status": "nip05",
                "label": claim,
                "domain": None,
                "nip05": claim,
                "note": note,
            }
    note = _INDEPENDENT_NOTE + (_FEATURED_SUFFIX if featured else "")
    return {
        "status": "independent",
        "label": "Independent publisher",
        "domain": None,
        "nip05": None,
        "note": note,
    }


def nostr_json(name: str | None = None) -> dict[str, dict[str, Any]]:
    """Build the NIP-05 ``/.well-known/nostr.json`` payload for official ShardBee keys."""
    all_names = {entry: _hex(npub) for entry, npub in OFFICIAL_NAMES}
    if name is not None:
        key = name.lower()
        pk = all_names.get(key)
        if pk is None:
            return {"names": {}, "relays": {}}
        return {"names": {key: pk}, "relays": {pk: list(DEFAULT_NOSTR_RELAYS)}}
    relays: dict[str, list[str]] = {}
    for pk in all_names.values():
        relays.setdefault(pk, list(DEFAULT_NOSTR_RELAYS))
    return {"names": all_names, "relays": relays}
