"""Libtorrent-free CLI for signing and publishing a Nostr kind-0 profile (`shardbee profile`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from shardbee import nip05, relays, safety
from shardbee.constants import (
    APP_NAME,
    DEFAULT_NOSTR_RELAYS,
    get_paths,
)
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair, decode_nip19
from shardbee.nostr.relay import RelayPool

PROFILE_NAME_MAX_LEN = 64
PROFILE_ABOUT_MAX_LEN = 500
PROFILE_URL_MAX_LEN = 512
PROFILE_QUERY_TIMEOUT_S = 10.0
PROFILE_MAX_MSG_SIZE = 262_144
PROFILE_MAX_EVENTS = 100
PROFILE_MAX_BYTES = 4_194_304
PRIMARY_RELAY_SKIP_MSG = "relay.shardbee.com doesn't store profiles, so it isn't used here."


def _validate_https_url(raw: str, flag: str) -> str:
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > PROFILE_URL_MAX_LEN
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)
    ):
        raise ValueError(f"{flag} must be a valid https:// URL")
    try:
        p = urlsplit(raw)
        _ = p.port
    except ValueError as exc:
        raise ValueError(f"{flag} must be a valid https:// URL") from exc
    if (
        p.scheme.lower() != "https"
        or not p.hostname
        or p.username is not None
        or p.password is not None
    ):
        raise ValueError(f"{flag} must use https:// with a valid host")
    if safety.is_openface_url(raw):
        raise ValueError(f"{flag} uses a disallowed host")
    return raw


def _resolve_profile_relays(
    cli_relays: Sequence[str] | None,
    *,
    allow_loopback: bool,
    env: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    eff_env = os.environ if env is None else env
    no_defaults = relays._env_flag_true(eff_env.get(relays.ENV_NO_DEFAULT_RELAYS))
    base: list[str] = (
        [] if no_defaults else [r for r in DEFAULT_NOSTR_RELAYS if not relays.is_primary_relay(r)]
    )
    extra = [u for u in (cli_relays or ()) if not relays.is_primary_relay(u)]
    candidates = [*base, *extra]
    if not candidates:
        raise ValueError("no relays selected (pass --relay when SHARDBEE_NO_DEFAULT_RELAYS is set)")
    return relays.validate_relay_urls(candidates, allow_loopback=allow_loopback)


def add_profile_args(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Attach `shardbee profile` arguments to an argparse parser."""
    parser.add_argument(
        "--name",
        default=None,
        help=f"Display name (at most {PROFILE_NAME_MAX_LEN} characters)",
    )
    parser.add_argument(
        "--about",
        default=None,
        help=f"Short profile description (at most {PROFILE_ABOUT_MAX_LEN} characters)",
    )
    n05 = parser.add_mutually_exclusive_group()
    n05.add_argument(
        "--nip05",
        default=None,
        metavar="NAME@DOMAIN",
        help="NIP-05 address to advertise (e.g. _@example.org or crawler@shardbee.com)",
    )
    n05.add_argument(
        "--clear-nip05",
        action="store_true",
        help="Remove the nip05 field from the profile",
    )
    parser.add_argument("--website", default=None, help="Profile website (https:// only)")
    parser.add_argument("--picture", default=None, help="Profile picture URL (https:// only)")
    parser.add_argument(
        "--key-file",
        default=None,
        metavar="PATH",
        help="Use this nsec key file instead of the default identity",
    )
    parser.add_argument(
        "--expect",
        default=None,
        metavar="NPUB",
        help="Stop before any network use if the key does not match this npub",
    )
    parser.add_argument(
        "--new",
        action="store_true",
        help="Allow creating a first profile when all relays answer with none",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show the merged profile JSON without signing or publishing",
    )
    parser.add_argument(
        "--relay",
        action="append",
        default=None,
        metavar="URL",
        help="Add a Nostr relay URL to the public defaults (repeatable)",
    )
    parser.add_argument(
        "--home",
        default=argparse.SUPPRESS,
        metavar="PATH",
        help="ShardBee home directory (works before or after `profile`)",
    )
    parser.add_argument(
        "--allow-loopback",
        action="store_true",
        help="Allow loopback ws:// relays and loopback HTTPS NIP-05 targets (testing only)",
    )
    return parser


def build_profile_parser(prog: str | None = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=prog or f"{APP_NAME} profile",
        description="Sign and publish a public Nostr kind-0 profile (libtorrent-free)",
    )
    return add_profile_args(p)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


async def _run_profile_async(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str] | None = None,
    clock: Callable[[], float] = time.time,
    nip05_fetcher: Callable[[str, str], nip05.Nip05Result] | None = None,
) -> int:
    # Step 1: check options.
    name: str | None = getattr(args, "name", None)
    about: str | None = getattr(args, "about", None)
    raw_nip05: str | None = getattr(args, "nip05", None)
    clear_nip05: bool = bool(getattr(args, "clear_nip05", False))
    website: str | None = getattr(args, "website", None)
    picture: str | None = getattr(args, "picture", None)
    key_file_arg: str | None = getattr(args, "key_file", None)
    expect_arg: str | None = getattr(args, "expect", None)
    allow_new: bool = bool(getattr(args, "new", False))
    dry_run: bool = bool(getattr(args, "dry_run", False))
    allow_loopback: bool = bool(getattr(args, "allow_loopback", False))
    cli_relays: Sequence[str] | None = getattr(args, "relay", None)

    if raw_nip05 is not None and clear_nip05:
        _err("error: --nip05 cannot be combined with --clear-nip05")
        return 2

    if (
        name is None
        and about is None
        and raw_nip05 is None
        and not clear_nip05
        and website is None
        and picture is None
    ):
        _err("error: at least one profile field to change is required")
        return 2

    if name is not None and (
        len(name) > PROFILE_NAME_MAX_LEN or "\x00" in name or "\n" in name or "\r" in name
    ):
        _err(f"error: --name must be at most {PROFILE_NAME_MAX_LEN} single-line characters")
        return 2
    if about is not None and (len(about) > PROFILE_ABOUT_MAX_LEN or "\x00" in about):
        _err(f"error: --about must be at most {PROFILE_ABOUT_MAX_LEN} characters")
        return 2

    parsed_nip05: tuple[str, str] | None = None
    if raw_nip05 is not None:
        parsed_nip05 = nip05.parse_address(raw_nip05)
        if parsed_nip05 is None:
            _err(f"error: invalid --nip05 address: {raw_nip05!r}")
            return 2

    try:
        if website is not None:
            website = _validate_https_url(website, "--website")
        if picture is not None:
            picture = _validate_https_url(picture, "--picture")
    except ValueError as exc:
        _err(f"error: {exc}")
        return 2

    expected_pubkey_hex: str | None = None
    if expect_arg is not None:
        try:
            hrp, expected_pubkey_hex = decode_nip19(expect_arg.strip())
        except ValueError as exc:
            _err(f"error: invalid --expect npub: {exc}")
            return 2
        if hrp != "npub":
            _err("error: --expect must be an npub")
            return 2

    if key_file_arg is not None and not key_file_arg.strip():
        _err("error: --key-file must not be empty")
        return 2

    try:
        selected_relays = _resolve_profile_relays(
            cli_relays, allow_loopback=allow_loopback, env=env
        )
    except ValueError as exc:
        _err(f"error: {exc}")
        return 2

    # Step 2: load the key (never create one).
    home_arg = getattr(args, "home", None)
    key_path = Path(key_file_arg) if key_file_arg is not None else get_paths(home_arg).key_file
    if not key_path.is_file():
        _err(f"No key found at {key_path}.")
        return 1
    try:
        raw_nsec = key_path.read_text(encoding="utf-8").strip()
        kp = KeyPair.from_nsec(raw_nsec)
    except (OSError, UnicodeDecodeError, ValueError):
        _err(f"error: could not read valid nsec key from {key_path}.")
        return 1

    # Step 3: verify --expect BEFORE any network use.
    if expected_pubkey_hex is not None and kp.pubkey_hex != expected_pubkey_hex:
        _err(f"This key is {kp.npub}, not the one you expected. Nothing was published.")
        return 2

    _err(PRIMARY_RELAY_SKIP_MSG)

    # Step 4: read the current profile from EVERY selected relay with explicit bounds.
    allowed_schemes = frozenset({"ws", "wss"}) if allow_loopback else frozenset({"wss"})
    async with RelayPool(
        selected_relays,
        timeout=PROFILE_QUERY_TIMEOUT_S,
        allow_loopback=allow_loopback,
        allowed_schemes=allowed_schemes,
        max_msg_size=PROFILE_MAX_MSG_SIZE,
        max_events_per_query=PROFILE_MAX_EVENTS,
        max_bytes_per_query=PROFILE_MAX_BYTES,
    ) as pool:
        items, _ok_relays, truncated, _total_bytes = await pool.query_bounded(
            [{"kinds": [0], "authors": [kp.pubkey_hex], "limit": 5}],
            verify=True,
        )
        failed_relays: list[str] = []
        if len(pool.last_query_relays) == len(pool.urls):
            for url, (ok, trunc, _rc, _oldest) in zip(
                pool.urls, pool.last_query_relays, strict=True
            ):
                if not ok or trunc:
                    failed_relays.append(url)
        else:
            failed_relays = list(pool.urls)
        if truncated and not failed_relays:
            failed_relays = list(pool.urls)
        complete = (not failed_relays) and (not truncated)

        if not complete:
            _err(
                f"Couldn't read your current profile from {', '.join(failed_relays)}, "
                "so nothing was published. Try again later."
            )
            if not dry_run:
                return 1

        current_ev: Event | None = items[0][0] if items else None
        current_profile: dict[str, Any] | None = None
        if current_ev is None:
            if complete and not allow_new:
                _err(
                    "No profile found for this key. If you have one on another relay, "
                    "add --relay. If this is your first profile, add --new."
                )
                return 1
        else:
            try:
                parsed_cur = json.loads(current_ev.content)
            except (ValueError, TypeError, RecursionError):
                parsed_cur = None
            if not isinstance(parsed_cur, dict):
                _err("Your current profile can't be read as JSON, so nothing was published.")
                return 1
            current_profile = parsed_cur

        # Step 5: merge requested fields, preserving all unknown fields and existing tags.
        merged: dict[str, Any] = dict(current_profile) if current_profile is not None else {}
        if name is not None:
            merged["name"] = name
        if about is not None:
            merged["about"] = about
        if parsed_nip05 is not None:
            merged["nip05"] = f"{parsed_nip05[0]}@{parsed_nip05[1]}"
        if clear_nip05:
            merged.pop("nip05", None)
        if website is not None:
            merged["website"] = website
        if picture is not None:
            merged["picture"] = picture
        existing_tags: list[list[str]] = (
            [list(t) for t in current_ev.tags] if current_ev is not None else []
        )

        # Step 6: monotonic created_at so updates always win.
        now_ts = int(clock())
        created_at = now_ts if current_ev is None else max(now_ts, current_ev.created_at + 1)

        # Step 7: verify --nip05 with fetch_name (never parse_root_claim / is_refused_domain).
        nip05_check_out: dict[str, Any] | None = None
        if parsed_nip05 is not None:
            n05_name, n05_domain = parsed_nip05
            if nip05_fetcher is not None:
                res = await asyncio.to_thread(nip05_fetcher, n05_domain, n05_name)
            else:
                res = await asyncio.to_thread(
                    nip05.fetch_name,
                    n05_domain,
                    n05_name,
                    allow_loopback=allow_loopback,
                )
            matched = res.kind == "found" and res.pubkey == kp.pubkey_hex
            nip05_check_out = {
                "address": f"{n05_name}@{n05_domain}",
                "kind": res.kind,
                "matched": matched,
                "detail": res.detail,
            }
            if res.kind == "absent" or (res.kind == "found" and not matched):
                _err(
                    f"{n05_domain} doesn't list this key yet. Update nostr.json first. "
                    "Nothing was published."
                )
                return 1
            if res.kind == "transient":
                _err(
                    f"Warning: couldn't check {n05_name}@{n05_domain} right now "
                    f"({res.detail}); continuing."
                )

        # Step 8: --dry-run preview (exits 0 if complete, 1 if incomplete read).
        if dry_run:
            preview: dict[str, Any] = {
                "npub": kp.npub,
                "complete": complete,
                "current": current_profile,
                "profile": merged,
                "nip05_check": nip05_check_out,
                "relays": list(selected_relays),
                "dry_run": True,
            }
            if not complete:
                preview["failed_relays"] = failed_relays
            print(json.dumps(preview, indent=2, ensure_ascii=False))
            return 0 if complete else 1

        # Step 9: sign and publish to every selected relay.
        content = json.dumps(merged, ensure_ascii=False, separators=(",", ":"))
        ev = sign_event(kp, 0, content, existing_tags, created_at=created_at)
        pub_results = await pool.publish(ev)

    relay_results_out = {url: {"ok": ok, "message": msg} for url, (ok, msg) in pub_results.items()}
    accepted = any(ok for ok, _ in pub_results.values())
    result_doc: dict[str, Any] = {
        "npub": kp.npub,
        "complete": True,
        "current": current_profile,
        "profile": merged,
        "nip05_check": nip05_check_out,
        "relays": list(selected_relays),
        "dry_run": False,
        "event_id": ev.id,
        "relay_results": relay_results_out,
    }
    print(json.dumps(result_doc, indent=2, ensure_ascii=False))
    if not accepted:
        _err("No relay accepted the profile.")
        return 1
    return 0


def run_profile(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str] | None = None,
    clock: Callable[[], float] = time.time,
    nip05_fetcher: Callable[[str, str], nip05.Nip05Result] | None = None,
) -> int:
    """Synchronous entry point for `shardbee profile`."""
    return asyncio.run(_run_profile_async(args, env=env, clock=clock, nip05_fetcher=nip05_fetcher))


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_profile_parser()
    args = parser.parse_args(argv)
    return run_profile(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
