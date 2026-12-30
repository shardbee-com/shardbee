"""Unified ShardBee CLI: daemon, env, doctor, keygen/whoami, publish, import hf, pull, adopt-cache, pin/unpin, search, bounty, escrow."""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import ipaddress
import json
import os
import random
import secrets
import shlex
import signal
import sqlite3
import sys
import time
import webbrowser
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from shardbee import __version__, safety
from shardbee import constants as _constants
from shardbee.adopt import adopt_hf_cache
from shardbee.bounty import (
    BountyCoordinator,
    BountyEventError,
    ProofError,
    SlotError,
    answer_challenge,
    build_bounty_accept,
    build_bounty_offer,
    derive_peer_id,
    fetch_v2_piece_layers,
    get_offer_settlement,
    is_escrow_offer,
    manifest_digest,
    manifest_piece_layer_files,
    parse_endpoint,
    select_claimable_milestone,
    subnet_prefix,
    verify_any_bounty_event,
    verify_bounty_accept,
    verify_bounty_offer,
    verify_bounty_voucher,
    verify_challenge,
    verify_full_safe_coverage,
    verify_response,
    verify_slot_assignment,
)
from shardbee.bounty import validate_escrow_offer as _validate_escrow_offer
from shardbee.bounty.donate_recipe import (
    DonationRecipeError,
    PublicVerifierConfigError,
    build_donation_offer_draft,
    check_donation_eligibility,
    extract_inline_torrent_bytes,
    matches_public_verifiers,
    resolve_donation_publisher,
    resolve_public_donation_config,
    resolve_public_verifiers,
)
from shardbee.bounty.probe import (
    ENROL_PROBE_MAX_CANDIDATES,
    endpoint_egress_compatible,
    parse_probe_egress_config,
    probe_accept_candidates,
    probe_bt_reachable,
)
from shardbee.bounty.proof import inventory_is_current
from shardbee.bridge import OpenFaceClient, import_hf
from shardbee.constants import (
    APP_NAME,
    BOUNTY_DEFAULT_DEADLINE_S,
    BOUNTY_DEFAULT_K,
    CRAWLER_STATUS_D,
    CURATOR_HF_IMPORTS_D,
    CURATOR_REVIEW_D,
    CURATOR_TRUST_D,
    DEFAULT_BT_LISTEN_INTERFACES,
    DEFAULT_CATALOG_URL,
    DEFAULT_CONTROL_PORT,
    DEFAULT_CRAWLER_NPUB,
    DEFAULT_HF_ENDPOINT,
    DEFAULT_HF_TIMEOUT,
    DEFAULT_MAX_ACTIVE_TORRENTS,
    DEFAULT_MAX_STORAGE_BYTES,
    DEFAULT_MAX_UPLOAD_BPS,
    DEFAULT_MIN_FREE_BYTES,
    DEFAULT_NOSTR_RELAYS,
    DEFAULT_OF_API,
    DEFAULT_PF_API,
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    KIND_BOUNTY_ACCEPT,
    KIND_BOUNTY_CHALLENGE,
    KIND_BOUNTY_OFFER,
    KIND_BOUNTY_RESPONSE,
    KIND_BOUNTY_SLOT,
    KIND_BOUNTY_VOUCHER,
    KIND_MANIFEST,
    NOSTR_BOUNTY_TAG,
    PRIMARY_TRACKER_ANNOUNCE,
    RELAY_HISTORY_MAX_PAGES,
    RELAY_HISTORY_PAGE_LIMIT,
    ShardBeePaths,
    get_paths,
)
from shardbee.curator import (
    MAX_HF_IMPORT_REQUESTS,
    MAX_HF_SIZE_GB,
    MAX_STATUS_DECISIONS,
    TERMINAL_DECISION_STATUSES,
    CuratorError,
    CuratorInitRequiredError,
    CuratorPublishResult,
    CuratorRMWError,
    add_trusted_crawler_arg,
    curator_cache_path,
    fetch_curator_docs,
    format_npub_short,
    load_hf_include_paths_file,
    load_local_curator_cache,
    parse_pubkey_hex,
    parse_trusted_crawlers,
    rmw_curator_document,
    validate_creator_label,
    validate_curator_repo,
    validate_hf_revision,
    validate_seedbox_pin,
)
from shardbee.curator import MAX_LICENSE_LEN as CURATOR_MAX_LICENSE_LEN
from shardbee.daemon import ControlClient, Daemon, DaemonConfig
from shardbee.dataset_policy import (
    eligible_signer_pubkeys,
    is_dataset_body,
    is_dataset_repo,
    release_eligible,
)
from shardbee.doctor import run_doctor
from shardbee.evm import (
    ESCROW_DEFAULT_GRACE_DAYS,
    ESCROW_MAX_CLAIM_WINDOW_SECONDS,
    ESCROW_MODE_EVM_V1,
    SHARDBEE_ESCROW_CONTRACT_ADDRESS,
    SHARDBEE_ESCROW_RUNTIME_CODE_HASH,
    format_atomic_amount,
    get_chain_by_slug,
    get_chain_spec,
    is_zero_address,
    keccak256,
    normalize_evm_address,
    parse_decimal_to_atomic,
    resolve_token_spec,
    token_decimals_for,
)
from shardbee.fetch import fetch_torrent_metadata
from shardbee.importer_magnet import import_magnet
from shardbee.index import Index
from shardbee.licenses import is_open_dataset_license, normalize_license
from shardbee.manifest import (
    ManifestError,
    is_ext_btv1_manifest,
    manifest_asset_type,
    primary_torrent_entry,
    verify_manifest_event,
)
from shardbee.names import NameResolver
from shardbee.nostr.event import Event, get_d_tag, select_winning_event
from shardbee.nostr.keys import decode_nip19
from shardbee.nostr.relay import RelayPool
from shardbee.payments import PaymentLedger
from shardbee.payments import escrow as _escrow
from shardbee.profile import add_profile_args, run_profile
from shardbee.publish import (
    keygen,
    load_keypair,
    publish_dir,
    summarize_relay_results,
    whoami,
)
from shardbee.pull import dataset_skipped_line, pull_to_hf_cache
from shardbee.relays import (
    ResolvedRelays,
    load_relays_config,
    reset_relays_config,
    resolve_relays,
    save_relays_config,
    validate_relay_url,
)
from shardbee.seedbox import (
    DEFAULT_OFFICIAL_SEEDER_NPUB,
    DEFAULT_SEEDBOX_MIN_FREE,
    Seedbox,
    SeedboxConfig,
    make_primary_tracker_seeders_lookup,
    parse_byte_size,
    parse_pubkey_or_npub,
)
from shardbee.seedbox_status import build_report, publish_status, render_table
from shardbee.seeding import SeedingConfig
from shardbee.store import Store
from shardbee.torrent.profile import parse_torrent

if TYPE_CHECKING:
    from shardbee.seedbox_earn import EarnBackend


def _jprint(obj: Any) -> int:
    print(json.dumps(obj, indent=2))
    return 0


def _resolve_cli_relays(
    a: argparse.Namespace, paths: ShardBeePaths, *, offline: bool = False
) -> ResolvedRelays:
    return resolve_relays(
        cli_relays=getattr(a, "relay", None),
        no_relays=bool(getattr(a, "no_relays", False)),
        offline=offline,
        allow_loopback=bool(getattr(a, "allow_loopback", False)),
        paths=paths,
    )


def _warn_publish_relays(summary: dict[str, Any]) -> None:
    if summary.get("relays_configured", 0) <= 0:
        return
    status = summary.get("publication_status")
    acks = summary.get("relay_acks") or {}
    if status == "local_only":
        print(
            "warning: release saved locally only — 0 relays acknowledged publication",
            file=sys.stderr,
        )
    elif any(
        isinstance(acks.get(k), dict) and int(acks[k].get("accepted", 0)) == 0
        for k in ("manifest", "refs")
        if k in acks
    ):
        print(
            "warning: partial publication — manifest or refs received 0 relay ACKs",
            file=sys.stderr,
        )


def _cmd_relays(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    action = getattr(a, "relays_cmd", None) or "list"
    as_json = bool(getattr(a, "json", False))
    lb = bool(getattr(a, "allow_loopback", False))
    try:
        if action == "list":
            res = resolve_relays(allow_loopback=lb, paths=p)
            if as_json:
                return _jprint(
                    {
                        "relays": list(res.relays),
                        "source": res.source,
                        "config_file": str(p.relays_file),
                        "config_exists": p.relays_file.exists(),
                        "defaults": list(DEFAULT_NOSTR_RELAYS),
                    }
                )
            print(f"source: {res.source}")
            print(f"config: {p.relays_file}")
            if res.relays:
                for url in res.relays:
                    print(f"  {url}")
            else:
                print("  (none)")
            return 0
        if action == "add":
            url = validate_relay_url(a.url, allow_loopback=lb)
            current = (
                list(load_relays_config(p, allow_loopback=lb))
                if p.relays_file.exists()
                else list(DEFAULT_NOSTR_RELAYS)
            )
            updated = save_relays_config(p, [*current, url], allow_loopback=lb)
            if as_json:
                return _jprint(
                    {"relays": list(updated), "source": "config", "config_file": str(p.relays_file)}
                )
            print(f"saved {len(updated)} relay(s) to {p.relays_file}")
            for u in updated:
                print(f"  {u}")
            return 0
        if action == "remove":
            target = a.url.strip()
            current = (
                list(load_relays_config(p, allow_loopback=lb))
                if p.relays_file.exists()
                else list(DEFAULT_NOSTR_RELAYS)
            )
            if target not in current:
                print(f"error: relay not configured: {target}", file=sys.stderr)
                return 1
            updated = save_relays_config(p, [u for u in current if u != target], allow_loopback=lb)
            if as_json:
                return _jprint(
                    {"relays": list(updated), "source": "config", "config_file": str(p.relays_file)}
                )
            print(f"saved {len(updated)} relay(s) to {p.relays_file}")
            for u in updated:
                print(f"  {u}")
            return 0
        if action == "set":
            updated = save_relays_config(p, a.urls, allow_loopback=lb)
            if as_json:
                return _jprint(
                    {"relays": list(updated), "source": "config", "config_file": str(p.relays_file)}
                )
            print(f"saved {len(updated)} relay(s) to {p.relays_file}")
            for u in updated:
                print(f"  {u}")
            return 0
        if action == "reset":
            existed = reset_relays_config(p)
            if as_json:
                return _jprint(
                    {
                        "relays": list(DEFAULT_NOSTR_RELAYS),
                        "source": "default",
                        "reset": existed,
                        "config_file": str(p.relays_file),
                    }
                )
            print(f"reset relay config ({p.relays_file}) to built-in defaults:")
            for u in DEFAULT_NOSTR_RELAYS:
                print(f"  {u}")
            return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


def _cmd_env(a: argparse.Namespace) -> int:
    h = f"[{a.host}]" if ":" in a.host and not a.host.startswith("[") else a.host
    tail = (
        f"export HF_HUB_CACHE={shlex.quote(a.hf_cache)}"
        if a.hf_cache
        else f"# Tip: set a separate HF_HUB_CACHE (e.g. {shlex.quote(str(get_paths(a.home).data_dir / 'hf-cache'))}) to avoid alias overlap"
    )
    print(
        f"export HF_ENDPOINT=http://{h}:{a.port}\nexport HF_HUB_DOWNLOAD_TIMEOUT={DEFAULT_HF_TIMEOUT}\n{tail}"
    )
    return 0


def _cmd_doctor(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    relays = _resolve_cli_relays(a, p, offline=a.offline).relays
    rep = asyncio.run(
        run_doctor(
            paths=p,
            host=a.host,
            port=a.port,
            control_port=a.control_port,
            relays=relays,
            offline=a.offline,
            allow_loopback=a.allow_loopback,
        )
    )
    print(json.dumps(rep.to_dict(), indent=2) if a.json else rep.format_text())
    return 0 if rep.ok else 1


def _cmd_keygen(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    print(f"npub: {keygen(p, force=a.force).npub}\nkey:  {p.key_file}")
    return 0


def _cmd_whoami(a: argparse.Namespace) -> int:
    i = whoami(get_paths(a.home))
    print(f"npub:   {i['npub']}\npubkey: {i['pubkey']}\nkey:    {i['key_file']}")
    return 0


def _cmd_seedbox(a: argparse.Namespace) -> int:
    missing = [
        flag
        for flag, val in (("--max-disk", a.max_disk), ("--data-dir", a.data_dir))
        if val is None
    ]
    if missing:
        print(
            f"shardbee seedbox: error: the following arguments are required: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 2
    earn_enabled = bool(getattr(a, "earn", False))
    if not earn_enabled and (
        getattr(a, "endpoint", None) is not None
        or getattr(a, "payout_address", None) is not None
        or getattr(a, "max_bounties", None) is not None
    ):
        print(
            "error: --endpoint, --payout-address and --max-bounties require --earn",
            file=sys.stderr,
        )
        return 1
    p = get_paths(a.home)
    relays = _resolve_cli_relays(a, p).relays
    curators = tuple(dict.fromkeys(parse_pubkey_or_npub(x) for x in (a.curator or ())))
    if a.publisher:
        pubs_raw = list(a.publisher)
    elif curators:
        pubs_raw = []
    else:
        pubs_raw = [DEFAULT_OFFICIAL_SEEDER_NPUB]
    pubs = tuple(dict.fromkeys(parse_pubkey_or_npub(x) for x in pubs_raw))
    off_raw = a.official_publisher if a.official_publisher else [DEFAULT_OFFICIAL_SEEDER_NPUB]
    off_pubs = frozenset(parse_pubkey_or_npub(x) for x in off_raw)
    state_dir = Path(a.state_dir) if a.state_dir else (p.data_dir / "seedbox")

    earner: Any | None = None
    if earn_enabled:
        from shardbee.seedbox_earn import SeedboxEarner, SeedboxEarnError

        try:
            earner = SeedboxEarner.open(a, relays=relays, state_dir=state_dir)
        except SeedboxEarnError as exc:
            print(str(exc), file=sys.stderr, flush=True)
            return 1

    try:
        cfg = SeedboxConfig(
            data_dir=Path(a.data_dir),
            state_dir=state_dir,
            max_disk_bytes=parse_byte_size(a.max_disk),
            min_free_bytes=parse_byte_size(a.min_free, allow_zero=True),
            relays=relays,
            publishers=pubs,
            official_publishers=off_pubs,
            curators=curators,
            pins=frozenset(a.pin or ()),
            trusted_crawlers=parse_trusted_crawlers(getattr(a, "trusted_crawler", None)),
            enable_hf_webseed=not bool(getattr(a, "no_hf_webseed", False)),
            bt_listen=a.bt_listen,
            bt_outgoing=a.bt_outgoing or "",
            bt_announce_ip=a.bt_announce_ip or "",
            max_upload_bps=int(a.max_upload_bps),
            enable_dht=not bool(a.no_dht),
            allow_loopback=bool(a.allow_loopback),
            allow_primary_ip=bool(a.allow_primary_ip),
            forbidden_bt_ips=tuple(a.forbid_bt_ip or ()),
            require_mount=bool(a.require_mount),
            extra_trackers=tuple(a.tracker or ()),
            poll_interval_s=float(a.poll_interval),
            evict_hysteresis_s=float(a.evict_hysteresis),
            **({"peer_fingerprint": earner.peer_fingerprint} if earner is not None else {}),
        )

        def _snapshot(sb: Seedbox) -> dict[str, Any]:
            snap = sb.status_snapshot()
            return {**snap, "earn": earner.status()} if earner is not None else snap

        async def _run() -> dict[str, Any]:
            stop_ev = asyncio.Event()
            seeders_lookup = (
                None
                if (bool(getattr(a, "no_relays", False)) or bool(getattr(a, "no_scrape", False)))
                else make_primary_tracker_seeders_lookup(
                    allow_loopback=bool(a.allow_loopback),
                    shutdown_event=stop_ev,
                )
            )
            async with (
                Seedbox(
                    cfg,
                    seeders_lookup=seeders_lookup,
                    shutdown_event=stop_ev,
                    is_enrolled=earner.is_enrolled if earner is not None else None,
                ) as sb,
                earner.running(sb) if earner is not None else contextlib.nullcontext(),
                publish_status(sb, cfg.state_dir, cfg.status_interval_s)
                if not a.once
                else contextlib.nullcontext(),
            ):
                for sig in (signal.SIGINT, signal.SIGTERM):
                    with contextlib.suppress(NotImplementedError):
                        asyncio.get_running_loop().add_signal_handler(sig, sb.shutdown_event.set)
                if a.once:
                    cycle = await sb.poll_once()
                    return {"cycle": cycle, "status": _snapshot(sb)}
                last: dict[str, Any] = {}
                while not sb.shutdown_event.is_set():
                    try:
                        cycle = await sb.poll_once()
                        last = {"cycle": cycle, "status": _snapshot(sb)}
                        if a.json:
                            print(json.dumps(last), flush=True)
                    except Exception as exc:  # noqa: BLE001 - isolate single-poll error in daemon loop (#41)
                        print(
                            f"seedbox poll error (continuing): {exc}",
                            file=sys.stderr,
                            flush=True,
                        )
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(
                            sb.shutdown_event.wait(), timeout=max(1.0, cfg.poll_interval_s)
                        )
                return last

        res = asyncio.run(_run())
    finally:
        if earner is not None:
            earner.close()
    if a.once or a.json:
        return _jprint(res)
    return 0


def _cmd_seedbox_status(a: argparse.Namespace) -> int:
    if a.max_disk is not None or a.data_dir is not None:
        print("error: --max-disk and --data-dir can't be used with status", file=sys.stderr)
        return 2
    report = build_report(state_dir=a.state_dir, home=a.home, status_filter=a.status_filter)
    if a.json:
        print(json.dumps(report, indent=2))
    elif report["health"] == "error":
        print(f"error: {report['message']}", file=sys.stderr)
    else:
        print(render_table(report))
    return 0 if report["health"] == "running" else 1


def _cmd_daemon(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    relays = _resolve_cli_relays(a, p).relays
    cfg = DaemonConfig(
        paths=p,
        proxy_host=a.host,
        proxy_port=a.port,
        control_port=a.control_port,
        bt_listen_interfaces=a.bt_listen,
        bt_outgoing_interfaces=getattr(a, "bt_outgoing", "") or "",
        bt_announce_ip=getattr(a, "bt_announce_ip", "") or "",
        forbidden_bt_ips=tuple(getattr(a, "forbid_bt_ip", None) or ()),
        allow_primary_ip=bool(getattr(a, "allow_primary_ip", False)),
        hf_upstream=a.hf_upstream,
        allow_hf_fallback=not a.no_hf_fallback,
        allow_loopback=a.allow_loopback,
        relays=relays,
        seeding=SeedingConfig(
            max_upload_bps=a.max_upload_bps,
            max_storage_bytes=int(a.max_storage_gb * (1024**3)),
            max_active_torrents=a.max_active,
            min_free_bytes=int(a.min_free_gb * (1024**3)),
            seed_enabled=not a.no_seed,
        ),
        ui_enabled=not a.no_ui,
        enable_dht=bool(getattr(a, "enable_dht", False)),
        trusted_crawlers=parse_trusted_crawlers(getattr(a, "trusted_crawler", None)),
    )

    async def _run() -> None:
        async with Daemon(cfg) as d:
            for sig in (signal.SIGINT, signal.SIGTERM):
                with contextlib.suppress(NotImplementedError):
                    asyncio.get_running_loop().add_signal_handler(sig, d.shutdown_event.set)
            print(f"{APP_NAME} proxy listening on {d.proxy_url}", flush=True)
            await d.shutdown_event.wait()

    asyncio.run(_run())
    return 0


def _with_primary_tracker(extra: Iterable[str] | None) -> tuple[str, ...]:
    """ShardBee's own tracker first (the catalog only counts seeders there), then any --tracker extras."""
    return tuple(dict.fromkeys((PRIMARY_TRACKER_ANNOUNCE, *(extra or ()))))


def _cmd_publish(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    relays = _resolve_cli_relays(a, p).relays
    tc_set = parse_trusted_crawlers(getattr(a, "trusted_crawler", None))
    r = asyncio.run(
        publish_dir(
            a.directory,
            repo=a.repo,
            license_spdx=a.license,
            paths=p,
            ref=a.ref,
            relays=relays,
            trackers=_with_primary_tracker(a.tracker),
            web_seeds=a.web_seed or (),
            allow_loopback=a.allow_loopback,
            dataset=bool(getattr(a, "dataset", False)),
            trusted_crawlers=tc_set,
        )
    )
    rel_summary = summarize_relay_results(relays, r.relay_results)
    _warn_publish_relays(rel_summary)
    if r.skipped_hidden:
        print(f"skipped hidden files: {', '.join(r.skipped_hidden)}", file=sys.stderr)
    return _jprint(
        {
            "repo": f"{r.npub}/{r.repo}",
            "revision": r.revision,
            "btih": r.btih,
            "btmh": r.btmh,
            "bundle": str(r.bundle_dir),
            "skipped_hidden": list(r.skipped_hidden),
            **rel_summary,
        }
    )


def _cmd_import_hf(a: argparse.Namespace) -> int:
    is_ds = bool(getattr(a, "dataset", False))
    if a.prefer == "pf" and a.no_pf:
        raise ValueError("--prefer pf conflicts with --no-pf")
    if a.prefer == "of" and a.no_of:
        raise ValueError("--prefer of conflicts with --no-of")
    p = get_paths(a.home)
    relays = _resolve_cli_relays(a, p).relays
    tc_set = parse_trusted_crawlers(getattr(a, "trusted_crawler", None))
    pf_base = None if (is_ds or a.no_pf) else a.pf_api
    if is_ds or a.no_of:
        of_base = None
    elif a.of_api is not None:
        of_base = a.of_api
    elif a.prefer == "of" or _constants.OF_REUSE_DEFAULT:
        of_base = DEFAULT_OF_API
    else:
        of_base = None
    r = asyncio.run(
        import_hf(
            a.spec,
            paths=p,
            hf_base=a.hf_base,
            pf_base=pf_base,
            of_base=of_base,
            prefer=a.prefer,
            trackers=_with_primary_tracker(a.tracker),
            relays=relays,
            allow_loopback=a.allow_loopback,
            dataset=is_ds,
            trusted_crawlers=tc_set,
        )
    )
    rel_summary = summarize_relay_results(relays, r.relay_results)
    _warn_publish_relays(rel_summary)
    return _jprint(
        {
            "hf_repo": r.hf_repo,
            "commit": r.commit,
            "license": r.license,
            "role": r.role,
            "profile": r.profile,
            "btih": r.btih,
            "btmh": r.btmh,
            "skipped_unsafe": list(r.skipped_unsafe),
            "warnings": list(r.warnings),
            **rel_summary,
        }
    )


def _cmd_import_magnet(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    relays = () if a.dry_run else _resolve_cli_relays(a, p).relays
    r = asyncio.run(
        import_magnet(
            a.uri,
            repo=a.repo,
            license_spdx=a.license,
            paths=p,
            torrent_file=a.torrent,
            summary=a.summary,
            source_url=a.source_url,
            creator=a.creator,
            ref=a.ref,
            trackers=a.tracker or (),
            relays=relays,
            allow_loopback=a.allow_loopback,
            dry_run=a.dry_run,
        )
    )
    out: dict[str, Any] = {
        "repo": f"{r.npub}/{r.repo}",
        "revision": r.revision,
        "btih": r.btih,
        "license": r.license,
        "role": r.role,
        "profile": r.profile,
        "file_count": len(r.files),
        "total_bytes": r.total_bytes,
        "trackers": list(r.trackers),
        "magnet_uri": r.magnet_uri,
        "dry_run": r.dry_run,
        "warnings": list(r.warnings),
    }
    if not r.dry_run:
        rel_summary = summarize_relay_results(relays, r.relay_results)
        _warn_publish_relays(rel_summary)
        out.update(rel_summary)
    if a.emit_registry_entry:
        out["registry_entry"] = r.registry_entry
    return _jprint(out)


def _cmd_pull(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    relays = _resolve_cli_relays(a, p).relays
    r = asyncio.run(
        pull_to_hf_cache(
            a.model,
            revision=a.revision,
            hf_cache_dir=a.hf_cache_dir,
            paths=p,
            relays=relays,
            hf_upstream=a.hf_upstream,
            allow_loopback=a.allow_loopback,
        )
    )
    if r.asset_type == "dataset":
        print(str(r.snapshot_dir))
        if sk_line := dataset_skipped_line(r.skipped_files, r.skipped_bytes):
            print(sk_line)
        if r.loading_hint:
            print(r.loading_hint)
        return 0
    return _jprint(
        {
            "repo_id": r.repo_id,
            "commit": r.commit,
            "btmh": r.btmh,
            "snapshot_dir": str(r.snapshot_dir),
            "files": list(r.files_written),
        }
    )


def _cmd_adopt(a: argparse.Namespace) -> int:
    rep = asyncio.run(
        adopt_hf_cache(a.hf_cache, paths=get_paths(a.home), pin=a.pin, partial=a.partial)
    )
    return _jprint({"adopted": [x.to_dict() for x in rep.adopted], "rejected": rep.rejected})


def _cmd_ui(a: argparse.Namespace) -> int:
    paths = get_paths(getattr(a, "home", None))
    if not paths.lock_file.is_file() or not paths.token_file.is_file():
        print(
            f"error: {APP_NAME} daemon is not running (start it with `{APP_NAME} daemon`)",
            file=sys.stderr,
        )
        return 1
    try:
        lock_data = json.loads(paths.lock_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: failed to read daemon lockfile: {exc}", file=sys.stderr)
        return 1
    if lock_data.get("ui_enabled") is False:
        print(
            "error: local Web UI is disabled on the running daemon (--no-ui)",
            file=sys.stderr,
        )
        return 1
    try:
        client = ControlClient.from_paths(paths)
        status, data = client.call("POST", "/v1/ui/bootstrap", check=False)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: failed to reach {APP_NAME} daemon: {exc}", file=sys.stderr)
        return 1
    if status == 404:
        print(
            "error: local Web UI is disabled on the running daemon (--no-ui)",
            file=sys.stderr,
        )
        return 1
    url = data.get("url") if isinstance(data, dict) else None
    if status != 200 or not isinstance(url, str) or not url:
        print(f"error: UI bootstrap failed (HTTP {status})", file=sys.stderr)
        return 1
    print(url)
    if not a.no_open:
        with contextlib.suppress(Exception):
            webbrowser.open(url)
    return 0


def _cmd_ctrl(a: argparse.Namespace) -> int:
    c = ControlClient.from_paths(get_paths(a.home))
    if a.cmd == "status":
        return _jprint(c.call("GET", "/v1/status")[1])
    st, data = c.call(
        "POST" if a.cmd == "pin" else "DELETE", f"/v1/torrents/{a.btmh}/pin", check=False
    )
    if st == 200 and a.cmd == "pin" and data.get("seed_enabled") is False:
        print(
            "warning: daemon is running with --no-seed; pinned release is retained locally but will not upload",
            file=sys.stderr,
        )
    elif st != 200 and data.get("error"):
        print(f"error: {data['error']}", file=sys.stderr)
    return 0 if st == 200 else 1


def _cmd_search(a: argparse.Namespace) -> int:
    with Store(get_paths(a.home).db_path) as st:
        return _jprint(
            [
                {
                    "pubkey": r.pubkey,
                    "repo": r.repo,
                    "revision": r.revision,
                    "btih": r.btih,
                    "btmh": r.btmh,
                    "license": r.license,
                    "hf_repo": r.hf_repo,
                    "trust": r.trust,
                }
                for r in Index(st).search(a.query)
            ]
        )


async def _pub_bounty(
    relays: Sequence[str],
    events: Sequence[Event],
    *,
    allow_loopback: bool,
    pool: RelayPool | None = None,
    timeout: float | None = None,
) -> dict[str, bool]:
    """Publish bounty events; an event counts as acked ONLY when >=1 relay returns OK true (N7)."""
    acked = {ev.id: False for ev in events}
    if relays and events:
        async with contextlib.AsyncExitStack() as stack:
            p = (
                pool
                if pool is not None
                else await stack.enter_async_context(
                    RelayPool(relays, allow_loopback=allow_loopback)
                )
            )
            for ev in events:
                acked[ev.id] = any(ok for ok, _ in (await p.publish(ev, timeout=timeout)).values())
    return acked


def _safe_relay_label(url: str) -> str:
    """Return scheme://host[:port] with credentials, path, query, and fragment stripped."""
    p = urlsplit(url)
    if not p.scheme or not p.hostname:
        return "<relay>"
    try:
        port = p.port
    except ValueError:
        return "<relay>"
    host = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
    return f"{p.scheme}://{host}" + (f":{port}" if port is not None else "")


async def _sync_bounty(
    store: Store,
    relays: Sequence[str],
    kinds: list[int],
    *,
    bounty_id: str | None = None,
    bounty_ids: Sequence[str] | None = None,
    allow_loopback: bool = False,
    extra_filter: dict[str, Any] | None = None,
    pool: RelayPool | None = None,
    require_relay: bool = False,
    require_complete: bool = False,
    required_complete_relays: frozenset[str] | None = None,
    page: bool = False,
    stop_at: int | None = None,
    timeout: float | None = None,
    use_bounty_tag: bool = True,
    max_pages: int | None = None,
    expected_response_seeders: dict[str, str] | None = None,
    max_total_bytes: int | None = None,
    status_out: dict[str, Any] | None = None,
) -> list[Event]:
    if not relays:
        if status_out is not None:
            status_out.update(
                {
                    "ok_relays": 0,
                    "complete_relays": 0,
                    "truncated": False,
                    "completed_at": time.time(),
                }
            )
        return []
    b_tags = (
        (
            [f"bounty:{bounty_id}"]
            if bounty_id
            else ([f"bounty:{b}" for b in dict.fromkeys(bounty_ids) if b] if bounty_ids else [])
        )
        if use_bounty_tag
        else []
    )
    base_flt: dict[str, Any] = {
        "kinds": kinds,
        "#t": b_tags or [NOSTR_BOUNTY_TAG],
        **(extra_filter or {}),
    }
    limit = RELAY_HISTORY_PAGE_LIMIT
    page_cap = RELAY_HISTORY_MAX_PAGES if max_pages is None else max_pages
    need_paging = page or require_complete or stop_at is not None
    req_kinds = set(kinds)
    req_authors = set((extra_filter or {}).get("authors") or ())
    req_p = set((extra_filter or {}).get("#p") or ())
    req_e = set((extra_filter or {}).get("#e") or ())
    req_bounty_ids = (
        {bounty_id}
        if bounty_id is not None
        else ({b for b in bounty_ids if b} if bounty_ids else set())
    )
    resp_seeder_map: dict[str, str] | None = expected_response_seeders
    if resp_seeder_map is None and KIND_BOUNTY_RESPONSE in req_kinds:
        resp_seeder_map = {}
        for ch_ev_l in store.list_bounty_events(bounty_id=bounty_id, kind=KIND_BOUNTY_CHALLENGE):
            with contextlib.suppress(BountyEventError, ValueError):
                ch_d_l = verify_challenge(ch_ev_l)
                if not req_bounty_ids or ch_d_l["bounty_id"] in req_bounty_ids:
                    resp_seeder_map[ch_ev_l.id] = str(ch_d_l["seeder_pubkey"])

    def _matching(raw_items: list[tuple[Event, float]]) -> list[tuple[Event, float]]:
        out_m: list[tuple[Event, float]] = []
        for ev, seen_at in raw_items:
            if ev.kind not in req_kinds or (req_authors and ev.pubkey not in req_authors):
                continue
            if req_p and not any(len(t) >= 2 and t[0] == "p" and t[1] in req_p for t in ev.tags):
                continue
            with contextlib.suppress(BountyEventError, ValueError):
                bid_m, body_m = verify_any_bounty_event(ev)
                if req_bounty_ids and bid_m not in req_bounty_ids:
                    continue
                if ev.kind == KIND_BOUNTY_RESPONSE:
                    resp_cid = str(body_m.get("challenge_event_id") or "")
                    if req_e and resp_cid not in req_e:
                        continue
                    if resp_seeder_map is not None and resp_seeder_map.get(resp_cid) != ev.pubkey:
                        continue
                out_m.append((ev, seen_at))
        return out_m

    per_page_bytes = 16 * 1024 * 1024
    shared_used = [0]

    async def _fetch_one(url: str) -> tuple[list[tuple[Event, float]], bool, bool, bool, bool]:
        collected: dict[str, tuple[Event, float]] = {}
        seen_raw_ids: set[str] = set()
        seen_at_ts: dict[int, set[str]] = {}
        got_eose, saw_event, until = False, False, None
        min_new_len: int | None = None
        async with contextlib.AsyncExitStack() as stack:
            rp = (
                pool
                if (pool is not None and len(relays) == 1)
                else await stack.enter_async_context(
                    RelayPool(
                        [url],
                        timeout=10.0 if timeout is None else timeout,
                        allow_loopback=allow_loopback,
                        max_msg_size=524_288,
                        max_events_per_query=max(limit, 500),
                        max_bytes_per_query=(
                            per_page_bytes
                            if max_total_bytes is None
                            else min(per_page_bytes, max_total_bytes)
                        ),
                    )
                )
            )
            for _ in range(page_cap if need_paging else 1):
                page_budget = (
                    per_page_bytes
                    if max_total_bytes is None
                    else (max_total_bytes - shared_used[0])
                )
                if page_budget <= 0:
                    return list(collected.values()), got_eose, saw_event, False, True
                flt = dict(base_flt)
                if need_paging:
                    flt["limit"] = limit
                if until is not None:
                    flt["until"] = until
                if hasattr(rp, "query_bounded"):
                    items, ok_r, page_trunc, page_rx = await rp.query_bounded(
                        [flt], timeout=timeout, max_bytes=page_budget
                    )
                else:
                    items, ok_r = await rp.query_detailed([flt], timeout=timeout)
                    page_trunc, page_rx = False, 0
                if max_total_bytes is not None:
                    shared_used[0] += page_rx
                    if shared_used[0] > max_total_bytes:
                        return (
                            list(collected.values()),
                            got_eose or (ok_r > 0),
                            saw_event,
                            False,
                            True,
                        )
                matched = _matching(items)
                if matched:
                    saw_event = True
                if ok_r == 0 or page_trunc:
                    for ev, seen_at in matched:
                        if ev.id not in collected or seen_at < collected[ev.id][1]:
                            collected[ev.id] = (ev, seen_at)
                    return (
                        list(collected.values()),
                        got_eose or (ok_r > 0),
                        saw_event,
                        False,
                        bool(page_trunc),
                    )
                got_eose = True
                if not need_paging:
                    for ev, seen_at in matched:
                        if ev.id not in collected or seen_at < collected[ev.id][1]:
                            collected[ev.id] = (ev, seen_at)
                    return list(collected.values()), True, saw_event, True, False
                if not items:
                    return list(collected.values()), True, saw_event, True, False
                new_cnt = 0
                page_ids: set[str] = set()
                matched_map = {ev.id: (ev, seen_at) for ev, seen_at in matched}
                for ev, seen_at in items:
                    page_ids.add(ev.id)
                    seen_at_ts.setdefault(ev.created_at, set()).add(ev.id)
                    if ev.id not in seen_raw_ids:
                        seen_raw_ids.add(ev.id)
                        new_cnt += 1
                    if ev.id in matched_map:
                        m_ev, m_seen = matched_map[ev.id]
                        if m_ev.id not in collected or m_seen < collected[m_ev.id][1]:
                            collected[m_ev.id] = (m_ev, m_seen)
                if new_cnt > 0:
                    min_new_len = (
                        len(items) if min_new_len is None else min(min_new_len, len(items))
                    )
                oldest = min(ev.created_at for ev, _ in items)
                if new_cnt == 0:
                    if not seen_at_ts.get(oldest, set()).issubset(page_ids):
                        return list(collected.values()), True, saw_event, False, True
                    eff_cap = limit if min_new_len is None else min(limit, min_new_len)
                    if len(items) >= eff_cap:
                        if len(items) >= limit:
                            return list(collected.values()), True, saw_event, False, True
                        # Probe keeps exact #t + authors filter across sponsor bounty kinds; per-kind caps under identical tag+author are accepted residual risk (README wallet-funding guard).
                        probe_flt = dict(base_flt)
                        probe_flt["kinds"] = sorted(
                            set(base_flt.get("kinds") or ())
                            | {
                                KIND_BOUNTY_OFFER,
                                KIND_BOUNTY_SLOT,
                                KIND_BOUNTY_CHALLENGE,
                                KIND_BOUNTY_VOUCHER,
                            }
                        )
                        if "authors" not in probe_flt:
                            probe_flt["authors"] = [items[0][0].pubkey]
                        probe_flt["limit"] = len(items) + 1
                        rem_p = (
                            per_page_bytes
                            if max_total_bytes is None
                            else (max_total_bytes - shared_used[0])
                        )
                        if rem_p <= 0:
                            return list(collected.values()), True, saw_event, False, True
                        if hasattr(rp, "query_bounded"):
                            cap_items, ok_c, trunc_c, rx_c = await rp.query_bounded(
                                [probe_flt], timeout=timeout, max_bytes=rem_p
                            )
                        else:
                            cap_items, ok_c = await rp.query_detailed([probe_flt], timeout=timeout)
                            trunc_c, rx_c = False, 0
                        if max_total_bytes is not None:
                            shared_used[0] += rx_c
                            if shared_used[0] > max_total_bytes:
                                trunc_c = True
                        if ok_c == 0 or trunc_c or len(cap_items) < len(items) + 1:
                            return list(collected.values()), True, saw_event, False, True
                    if stop_at is not None and oldest <= stop_at:
                        return list(collected.values()), True, saw_event, True, False
                    until = oldest - 1
                    continue
                if stop_at is not None and oldest < stop_at:
                    return list(collected.values()), True, saw_event, True, False
                until = oldest
        return list(collected.values()), got_eose, saw_event, False, True

    results = await asyncio.gather(*(_fetch_one(u) for u in relays))
    merged: dict[str, tuple[Event, float]] = {}
    for batch, _, _, _, _ in results:
        for ev, seen_at in batch:
            if ev.id not in merged or seen_at < merged[ev.id][1]:
                merged[ev.id] = (ev, seen_at)
    added: list[Event] = []
    for ev, seen_at in merged.values():
        if ev.kind not in req_kinds or (req_authors and ev.pubkey not in req_authors):
            continue
        with contextlib.suppress(BountyEventError, ValueError):
            bid, body_s = verify_any_bounty_event(ev)
            if ev.kind == KIND_BOUNTY_RESPONSE:
                resp_cid_s = str(body_s.get("challenge_event_id") or "")
                if req_e and resp_cid_s not in req_e:
                    continue
                if resp_seeder_map is not None and resp_seeder_map.get(resp_cid_s) != ev.pubkey:
                    continue
            if (not req_bounty_ids or bid in req_bounty_ids) and store.upsert_bounty_event(
                ev,
                bid,
                seen_at=seen_at,
                challenge_delivered=True if ev.kind == KIND_BOUNTY_CHALLENGE else None,
            ):
                added.append(ev)
    ok_relays = sum(1 for _, ok_e, _, _, _ in results if ok_e)
    any_trunc = any(tr for _, _, _, _, tr in results)
    comp_pairs = (
        [(u, r) for u, r in zip(relays, results, strict=True) if u in required_complete_relays]
        if required_complete_relays is not None
        else list(zip(relays, results, strict=True))
    )
    complete_relays = sum(1 for _, (_, _, _, comp, _) in comp_pairs if comp)
    if status_out is not None:
        status_out.update(
            {
                "ok_relays": ok_relays,
                "complete_relays": complete_relays,
                "truncated": any_trunc,
                "completed_at": time.time(),
            }
        )
    if require_relay and ok_relays == 0:
        raise RuntimeError("no configured relay responded with EOSE")
    if require_complete and (
        complete_relays == 0
        or any((ok_e or saw_ev) and not comp for _, (_, ok_e, saw_ev, comp, _) in comp_pairs)
    ):
        bad = [
            _safe_relay_label(u)
            for u, (_, ok_e, saw_ev, comp, _) in comp_pairs
            if not comp and (ok_e or saw_ev or complete_relays == 0)
        ]
        bid_hint = bounty_id or (
            bounty_ids[0] if bounty_ids and len(bounty_ids) == 1 else "<bounty_id>"
        )
        raise RuntimeError(
            f"relay history incomplete: reached page cap ({page_cap}) or relay error "
            f"(affected: {', '.join(bad) or 'unknown'}; if a sparse relay has only 1 event, "
            f"retry a locally saved matching signed offer on the sponsor machine using your "
            f"original configured relay URL via "
            f"`shardbee bounty publish {bid_hint} --event-id <offer-id> --relay <url>` then reconcile)"
        )
    return added


def _verified_bounty(
    store: Store,
    kind: int,
    verifier: Callable[..., dict[str, Any]],
    *,
    bounty_id: str | None = None,
    expected_pk: str | None = None,
    d_tags: Iterable[str] | None = None,
) -> list[tuple[Event, dict[str, Any]]]:
    out: list[tuple[Event, dict[str, Any]]] = []
    for e in store.list_bounty_events(bounty_id=bounty_id, kind=kind, d_tags=d_tags):
        with contextlib.suppress(BountyEventError):
            out.append((e, verifier(e, expected_pubkey=expected_pk)))
    return out


def _manifest_relay_filters(
    btmh: str,
    *,
    manifest_event_id: str = "",
    trusted_crawlers: Iterable[str] = frozenset(),
) -> list[dict[str, Any]]:
    filters: list[dict[str, Any]] = []
    if manifest_event_id:
        filters.append({"ids": [manifest_event_id], "kinds": [KIND_MANIFEST], "limit": 1})
    if btmh:
        if authors := eligible_signer_pubkeys(trusted_crawlers=trusted_crawlers):
            filters.append(
                {
                    "kinds": [KIND_MANIFEST],
                    "#i": [f"btmh:{btmh}"],
                    "authors": authors,
                    "limit": 10,
                }
            )
        filters.append({"kinds": [KIND_MANIFEST], "#i": [f"btmh:{btmh}"], "limit": 10})
    return filters


def _offer_eligible_in_store(
    store: Store,
    offer: dict[str, Any],
    *,
    trusted_crawlers: frozenset[str] = frozenset(),
    require_manifest: bool = True,
) -> tuple[bool, str]:
    btmh = str(offer.get("btmh") or "")
    want_dig = str(offer.get("manifest_digest") or "")
    bad_reason: str | None = None

    def _matches_eligible(ev: Event, body: dict[str, Any]) -> bool:
        nonlocal bad_reason
        if (
            is_ext_btv1_manifest(body)
            or primary_torrent_entry(body).get("btmh", "") != btmh
            or manifest_digest(body) != want_dig
        ):
            return False
        ok, reason = release_eligible(body, ev.pubkey, trusted_crawlers=trusted_crawlers)
        if not ok:
            bad_reason = bad_reason or reason
            return False
        return True

    if (
        want_dig
        and (snap := store.get_bounty_manifest(want_dig)) is not None
        and _matches_eligible(*snap)
    ):
        return True, "ok"
    if btmh and want_dig:
        for ev, body in store.list_manifests_by_hf_or_repo(asset_type=None):
            if _matches_eligible(ev, body):
                return True, "ok"
    if bad_reason is not None:
        return False, bad_reason
    if require_manifest or is_dataset_repo(offer.get("repo")):
        return False, "manifest not found locally"
    return True, "ok"


async def _load_manifest_and_meta(
    store: Store,
    offer: dict[str, Any],
    *,
    paths: ShardBeePaths,
    relays: Sequence[str] = (),
    allow_loopback: bool = False,
    trusted_crawlers: frozenset[str] = frozenset(),
) -> tuple[dict[str, Any], Any]:
    """Resolve the offer's exact manifest (snapshotted by digest), fetch via daemon BEP9/HTTP if absent, and ALWAYS verify (L14/N8/S7)."""
    btmh, want_dig = offer["btmh"], offer["manifest_digest"]
    bad_reason: str | None = None
    replace_snap = False

    def _matches_eligible(ev: Event, body: dict[str, Any]) -> bool:
        nonlocal bad_reason
        if (
            is_ext_btv1_manifest(body)
            or primary_torrent_entry(body).get("btmh", "") != btmh
            or manifest_digest(body) != want_dig
        ):
            return False
        ok, reason = release_eligible(body, ev.pubkey, trusted_crawlers=trusted_crawlers)
        if not ok:
            bad_reason = bad_reason or reason
            return False
        return True

    def _find_local() -> tuple[Event, dict[str, Any]] | None:
        nonlocal replace_snap
        if (snap := store.get_bounty_manifest(want_dig)) is not None:
            if _matches_eligible(*snap):
                return snap
            replace_snap = True
        for ev, body in store.list_manifests_by_hf_or_repo(asset_type=None):
            if _matches_eligible(ev, body):
                return ev, body
        return None

    found = _find_local()
    if found is None and relays:
        filters = _manifest_relay_filters(
            btmh,
            manifest_event_id=str(offer.get("manifest_event_id") or ""),
            trusted_crawlers=trusted_crawlers,
        )
        if filters:
            async with RelayPool(relays, allow_loopback=allow_loopback) as pool:
                for ev in await pool.query(filters):
                    with contextlib.suppress(Exception):
                        b_in = verify_manifest_event(ev, enforce_profile_plen=not allow_loopback)
                        if _matches_eligible(ev, b_in):
                            found = (ev, b_in)
                            break
    if found is None:
        if bad_reason is not None:
            raise ValueError(bad_reason)
        raise ValueError(f"verified manifest not found for btmh {btmh} (digest {want_dig[:12]})")
    ev_m, body = found
    tf = body.get("torrent_file") or {}
    raw: bytes | None = None
    exact = True
    if tf.get("sha256") and (b_ex := store.get_torrent_blob(tf["sha256"])) is not None:
        raw = b_ex
    elif (
        (se := store.get_seeding_entry(btmh)) is not None
        and se.get("torrent_sha")
        and (b_se := store.get_torrent_blob(se["torrent_sha"])) is not None
    ):
        raw, exact = b_se, (se["torrent_sha"] == tf.get("sha256"))
    elif isinstance(tf.get("inline_b64"), str):
        raw = base64.b64decode(tf["inline_b64"], validate=True)
    if raw is None:
        if paths.lock_file.is_file() and paths.token_file.is_file():
            try:
                _, d_res = await asyncio.to_thread(
                    lambda: ControlClient.from_paths(paths).call(
                        "POST",
                        "/v1/torrents/add",
                        {
                            "pubkey": ev_m.pubkey,
                            "repo": body["repo"],
                            "manifest": body,
                            "default_priority": 0,
                        },
                        timeout=35.0,
                    )
                )
                if (
                    d_res.get("torrent_sha")
                    and (b_d := store.get_torrent_blob(d_res["torrent_sha"])) is not None
                ):
                    raw, exact = b_d, (d_res["torrent_sha"] == tf.get("sha256"))
            except OSError:
                pass
        if raw is None:
            res = await fetch_torrent_metadata(
                body,
                store=store,
                rebuild_dir=paths.torrents_dir / "_rebuilt" / btmh,
                allow_loopback=allow_loopback,
                enforce_profile_plen=not allow_loopback,
            )
            store.put_torrent_blob(res.torrent_bytes, btmh)
            raw, exact = res.torrent_bytes, res.exact_torrent
    # N8+S7: unconditionally verify the offer's snapshotted manifest+torrent on BOTH cache hits and fresh fetches!
    Index(store).ingest_manifest(
        ev_m,
        torrent_bytes=raw,
        enforce_profile_plen=not allow_loopback,
        check_torrent_sha=exact,
    )
    store.save_bounty_manifest(want_dig, btmh, ev_m, body, replace=replace_snap)
    return body, parse_torrent(raw)


def _parse_sponsor_pk(raw: str | None) -> str | None:
    return (
        (decode_nip19(raw)[1] if raw.lower().startswith("npub1") else raw.lower()) if raw else None
    )


def _is_supported_escrow_offer(offer: dict[str, Any]) -> bool:
    try:
        _validate_escrow_offer(offer)
        return True
    except ValueError:
        return False


def _require_offer(
    store: Store, bounty_id: str, expected_pk: str | None = None
) -> tuple[Event, dict[str, Any]]:
    if items := _verified_bounty(
        store, KIND_BOUNTY_OFFER, verify_bounty_offer, bounty_id=bounty_id, expected_pk=expected_pk
    ):
        ev, offer = items[0]
        _validate_escrow_offer(offer)
        return ev, offer
    raise ValueError(f"valid bounty offer not found: {bounty_id}")


def _pub_report(
    relays: Sequence[str], acked: dict[str, bool], ev_id: str, bounty_id: str
) -> tuple[str, int]:
    if not relays:
        return "local_only", 0
    if acked.get(ev_id):
        return "published", 0
    print(
        f"warning: saved locally (event_id={ev_id}) but pending publication (no relay ACK); "
        f"retry with: shardbee bounty publish {bounty_id} --relay <url>",
        file=sys.stderr,
    )
    return "pending_publication", 1


def _parse_verifier_arg(raw: str, default_nostr_pubkey: str) -> dict[str, str]:
    s = raw.strip()
    if ":" in s:
        addr_part, npk_part = s.split(":", 1)
        npk = _parse_sponsor_pk(npk_part.strip())
        if not npk:
            raise ValueError(f"invalid verifier Nostr pubkey in {raw!r}")
        addr = normalize_evm_address(addr_part.strip(), require_checksum_if_mixed=True)
    else:
        addr = normalize_evm_address(s, require_checksum_if_mixed=True)
        npk = default_nostr_pubkey
        with contextlib.suppress(PublicVerifierConfigError):
            for pv in resolve_public_verifiers():
                if pv.address.lower() == addr.lower():
                    npk = pv.nostr_pubkey
                    break
    return {
        "address": addr,
        "nostr_pubkey": npk,
    }


def _escrow_funding_instructions(offer: dict[str, Any]) -> dict[str, Any]:
    st = get_offer_settlement(offer)
    assert st is not None
    chain_id = int(st["chain_id"])
    spec = get_chain_spec(chain_id)
    decimals = token_decimals_for(chain_id, str(st["token"]), str(offer["chain_asset"]))
    amount_atomic = parse_decimal_to_atomic(str(offer["budget"]), decimals)
    approve_cd = "0x" + _escrow.encode_erc20_approve(str(st["contract"]), amount_atomic).hex()
    verifiers = [str(v["address"]) for v in st["verifiers"]]
    create_cd = (
        "0x"
        + _escrow.encode_create_bounty(
            str(st["salt"]),
            str(st["token"]),
            amount_atomic,
            int(st["claim_deadline"]),
            verifiers,
            int(st["threshold"]),
        ).hex()
    )
    v_arg = "[" + ",".join(verifiers) + "]"
    cast_approve = (
        f"cast send {st['token']} 'approve(address,uint256)' {st['contract']} {amount_atomic}"
        " --rpc-url <RPC_URL>"
    )
    cast_create = (
        f"cast send {st['contract']} "
        "'createBounty(bytes32,address,uint256,uint64,address[],uint8)' "
        f"{st['salt']} {st['token']} {amount_atomic} {st['claim_deadline']} '{v_arg}' {st['threshold']}"
        " --rpc-url <RPC_URL>"
    )
    explorer = (
        f"{spec.explorer_url}/address/{st['contract']}#writeContract"
        if (spec and spec.explorer_url)
        else None
    )
    return {
        "chain_id": chain_id,
        "chain_name": spec.name if spec else str(chain_id),
        "contract": st["contract"],
        "token": st["token"],
        "sponsor_address": st["sponsor_address"],
        "salt": st["salt"],
        "bounty_id_bytes32": st["bounty_id_bytes32"],
        "amount_decimal": offer["budget"],
        "amount_atomic": str(amount_atomic),
        "claim_deadline": int(st["claim_deadline"]),
        "verifiers": verifiers,
        "threshold": int(st["threshold"]),
        "approve_calldata": approve_cd,
        "create_bounty_calldata": create_cd,
        "cast_approve": cast_approve,
        "cast_create_bounty": cast_create,
        "explorer_write_contract_url": explorer,
    }


async def _verify_offer_funded_onchain(
    offer: dict[str, Any],
    rpc_url: str,
    *,
    allow_loopback: bool,
    require_remaining: bool = False,
) -> _escrow.OnChainBounty:
    st = get_offer_settlement(offer)
    if st is None:
        raise ValueError("bounty offer does not use evm_escrow_v1 settlement")
    chain_id = int(st["chain_id"])
    decimals = token_decimals_for(chain_id, str(st["token"]), str(offer["chain_asset"]))
    expected_amount = parse_decimal_to_atomic(str(offer["budget"]), decimals)
    rpc = _escrow.EvmRpcClient(rpc_url, allow_loopback=allow_loopback)
    return await _escrow.verify_escrow_onchain(
        rpc,
        expected_chain_id=chain_id,
        contract=str(st["contract"]),
        bounty_id_bytes32=str(st["bounty_id_bytes32"]),
        expected_sponsor=str(st["sponsor_address"]),
        expected_token=str(st["token"]),
        expected_amount=expected_amount,
        expected_claim_deadline=int(st["claim_deadline"]),
        expected_verifiers=[str(v["address"]) for v in st["verifiers"]],
        expected_threshold=int(st["threshold"]),
        require_remaining=require_remaining,
    )


async def _flush_unpublished_vouchers(
    st: Store,
    led: PaymentLedger,
    relays: Sequence[str],
    *,
    allow_loopback: bool,
    bounty_id: str | None = None,
    timeout: float = 2.5,
    pace_after: int = 10,
    pace_s: float = 1.1,
) -> tuple[list[str], list[str]]:
    """Publish pending Kind 33013 vouchers from durable outbox with pacing for write_policy 20-burst."""
    pending_rows = led.list_unpublished_vouchers(bounty_id)
    published_ids: list[str] = []
    still_pending: list[str] = []
    if not pending_rows:
        return published_ids, still_pending
    if not relays:
        for row in pending_rows:
            with contextlib.suppress(Exception):
                ev = Event.from_dict(json.loads(row["event_json"]))
                st.upsert_bounty_event(ev, str(row["bounty_id"]))
            still_pending.append(str(row["event_id"]))
        return published_ids, still_pending
    async with RelayPool(relays, timeout=timeout, allow_loopback=allow_loopback) as rp:
        for idx, row in enumerate(pending_rows):
            if idx >= pace_after and pace_s > 0:
                await asyncio.sleep(pace_s)
            ev_id = str(row["event_id"])
            try:
                ev = Event.from_dict(json.loads(row["event_json"]))
                st.upsert_bounty_event(ev, str(row["bounty_id"]))
                res = await rp.publish(ev, timeout=timeout)
                if any(ok for ok, _ in res.values()):
                    led.mark_voucher_published(ev_id)
                    published_ids.append(ev_id)
                else:
                    msg = "; ".join(f"{u}: {m}" for u, (_, m) in res.items()) or "no relay ack"
                    led.record_voucher_publish_failure(ev_id, msg)
                    still_pending.append(ev_id)
            except Exception as exc:
                led.record_voucher_publish_failure(ev_id, str(exc))
                still_pending.append(ev_id)
    return published_ids, still_pending


def _parse_escrow_fee_overrides(a: argparse.Namespace) -> dict[str, int | None]:
    """Parse optional CLI overrides for escrow EIP-1559 fee/gas safety caps (#34)."""
    max_gas = getattr(a, "max_gas_limit", None)
    max_fee_gwei = getattr(a, "max_fee_gwei", None)
    max_prio_gwei = getattr(a, "max_priority_fee_gwei", None)
    max_tx_fee = getattr(a, "max_tx_fee", None)
    return {
        "max_gas_limit": int(max_gas) if max_gas is not None else None,
        "max_fee_per_gas_wei": (
            parse_decimal_to_atomic(str(max_fee_gwei), 9) if max_fee_gwei is not None else None
        ),
        "max_priority_fee_per_gas_wei": (
            parse_decimal_to_atomic(str(max_prio_gwei), 9) if max_prio_gwei is not None else None
        ),
        "max_tx_fee_wei": (
            parse_decimal_to_atomic(str(max_tx_fee), 18) if max_tx_fee is not None else None
        ),
    }


async def _flush_unpublished_slots(
    st: Store,
    led: PaymentLedger,
    relays: Sequence[str],
    *,
    bounty_id: str,
    allow_loopback: bool,
    timeout: float = 2.5,
) -> tuple[list[str], list[str], list[str]]:
    """Publish latest unpublished Kind 33007 slot events (assign/revoke), binding ACKs to event_id."""
    out_slots_by_spk: dict[str, Event] = {}
    for unpub_row in led.list_unpublished_bounty_slots(bounty_id):
        if unpub_row.get("slot_event_json"):
            with contextlib.suppress(Exception):
                ev_sl = Event.from_dict(json.loads(str(unpub_row["slot_event_json"])))
                st.upsert_bounty_event(ev_sl, bounty_id)
                out_slots_by_spk[str(unpub_row["seeder_pubkey"])] = ev_sl
    out_slot_pairs = list(out_slots_by_spk.items())
    out_slot_ids = [ev_sl.id for _, ev_sl in out_slot_pairs]
    slots_published: list[str] = []
    slots_pending: list[str] = []
    if out_slot_pairs:
        if relays:
            async with RelayPool(relays, timeout=timeout, allow_loopback=allow_loopback) as sl_pool:
                for idx_s, (spk_s, ev_sl) in enumerate(out_slot_pairs):
                    if idx_s >= 10:
                        await asyncio.sleep(1.1)
                    ack_m = await _pub_bounty(
                        relays,
                        [ev_sl],
                        allow_loopback=allow_loopback,
                        pool=sl_pool,
                        timeout=timeout,
                    )
                    if ack_m.get(ev_sl.id):
                        led.mark_bounty_slot_published(bounty_id, spk_s, event_id=ev_sl.id)
                        slots_published.append(ev_sl.id)
                    else:
                        slots_pending.append(ev_sl.id)
        else:
            slots_pending = list(out_slot_ids)
    return out_slot_ids, slots_published, slots_pending


_ENROL_SHUFFLER = secrets.SystemRandom()


async def _enrol_reachable_accepts(
    st: Store,
    led: PaymentLedger,
    coord: BountyCoordinator,
    acc_events_all: Sequence[Event],
    *,
    offer: dict[str, Any],
    epoch: int,
    allow_loopback: bool,
) -> set[str]:
    """Validate prospective accepts, dedupe per seeder/subnet, shuffle, probe, and enroll (#8/#35)."""
    egress_cfg = parse_probe_egress_config()
    latest_by_spk: dict[str, tuple[Event, dict[str, Any], str]] = {}
    for acc_ev in acc_events_all:
        try:
            acc = verify_bounty_accept(acc_ev, chain_asset=offer["chain_asset"])
            ip, _ = parse_endpoint(acc["endpoint"])
            safety.check_ip_allowed(ip, allow_loopback=allow_loopback)
            addr_obj = ipaddress.ip_address(ip)
            if (
                addr_obj.version == 6
                and egress_cfg.ipv6 is None
                and (
                    not addr_obj.is_loopback or egress_cfg.ipv4 is not None or egress_cfg.forbidden
                )
            ):
                raise ValueError("bt_egress_ipv6_unconfigured")
            if addr_obj.version == 4 and egress_cfg.ipv4 is None and egress_cfg.ipv6 is not None:
                raise ValueError("bt_egress_ipv4_unconfigured")
        except (BountyEventError, safety.SSRFError, ValueError) as exc:
            print(
                f"warning: skipping invalid accept {acc_ev.id[:12]} ({acc_ev.pubkey[:12]}): {exc}",
                file=sys.stderr,
            )
            continue
        if acc["bounty_id"] != coord.bounty_id or acc["btmh"] != coord.meta.btmh:
            continue
        spk = acc_ev.pubkey
        prev = latest_by_spk.get(spk)
        if prev is None or (acc_ev.created_at, acc_ev.id) > (prev[0].created_at, prev[0].id):
            latest_by_spk[spk] = (acc_ev, acc, subnet_prefix(ip))

    prospective_updates: list[tuple[Event, str, str]] = []
    prospective_new: list[tuple[Event, str, str, str]] = []
    direct_enrol: list[Event] = []
    max_s = int(offer["max_slots"])
    for spk, (acc_ev, acc, sub) in latest_by_spk.items():
        existing = coord.slots.get(spk)
        if existing is not None:
            if existing.accept_event_id == acc_ev.id and existing.endpoint == acc["endpoint"]:
                continue
            if coord.is_escrow:
                pinned = (
                    existing.payout_address
                    or led.pinned_escrow_payout_address(coord.bounty_id, spk)
                    or ""
                )
                try:
                    cand_addr = normalize_evm_address(
                        acc["payout_address"], require_checksum_if_mixed=False
                    )
                except ValueError:
                    cand_addr = ""
                if pinned and cand_addr and pinned.lower() != cand_addr.lower():
                    direct_enrol.append(acc_ev)
                    continue
            prospective_updates.append((acc_ev, acc["endpoint"], acc["peer_id"]))
            continue
        rev_ids = coord._revoked_accepts.get(spk, set()) | led.list_revoked_accept_ids(
            coord.bounty_id, spk
        )
        if acc_ev.id in rev_ids:
            continue
        if coord.is_escrow:
            pinned_dur = led.pinned_escrow_payout_address(coord.bounty_id, spk) or ""
            if pinned_dur:
                try:
                    cand_addr = normalize_evm_address(
                        acc["payout_address"], require_checksum_if_mixed=False
                    )
                except ValueError:
                    cand_addr = ""
                if cand_addr and pinned_dur.lower() != cand_addr.lower():
                    direct_enrol.append(acc_ev)
                    continue
        if (holder := coord._subnets.get(sub)) is not None and holder != spk:
            continue
        if len(coord.slots) >= max_s:
            continue
        prospective_new.append((acc_ev, acc["endpoint"], acc["peer_id"], sub))

    # Fix Loop #2: shuffle before subnet dedupe & 16-candidate probe cap so dead accepts cannot starve live seeders.
    _ENROL_SHUFFLER.shuffle(prospective_new)
    seen_subs: set[str] = set()
    prospective: list[tuple[Event, str, str]] = list(prospective_updates)
    for acc_ev, ep, pid, sub in prospective_new:
        if sub in seen_subs:
            continue
        seen_subs.add(sub)
        prospective.append((acc_ev, ep, pid))
    _ENROL_SHUFFLER.shuffle(prospective)

    newly_enrolled: set[str] = set()
    for acc_ev in direct_enrol:
        try:
            sl = coord.enrol_seeder(acc_ev, epoch=epoch)
            st.upsert_bounty_event(sl.slot_event, coord.bounty_id)
            newly_enrolled.add(sl.seeder_pubkey)
        except (SlotError, BountyEventError, ValueError) as exc:
            print(
                f"warning: failed to enroll seeder {acc_ev.pubkey[:12]}: {exc}",
                file=sys.stderr,
            )

    probed = await probe_accept_candidates(
        prospective,
        btmh=coord.meta.btmh,
        allow_loopback=allow_loopback,
        probe_fn=probe_bt_reachable,
    )
    for acc_ev, pr in probed:
        if not pr.ok:
            print(
                f"warning: skipping unreachable accept {acc_ev.id[:12]} ({acc_ev.pubkey[:12]}): {pr.reason}",
                file=sys.stderr,
            )
            continue
        try:
            sl = coord.enrol_seeder(acc_ev, epoch=epoch)
            st.upsert_bounty_event(sl.slot_event, coord.bounty_id)
            newly_enrolled.add(sl.seeder_pubkey)
        except (SlotError, BountyEventError, ValueError) as exc:
            print(
                f"warning: failed to enroll seeder {acc_ev.pubkey[:12]}: {exc}",
                file=sys.stderr,
            )
    return newly_enrolled


def _revoke_missed_slots(
    st: Store,
    led: PaymentLedger,
    coord: BountyCoordinator,
    *,
    epoch: int,
    created_at: int,
) -> list[str]:
    """Revoke active slots that accumulated >= 2 real completed unsuccessful opportunities (#8/#35)."""
    if not coord.is_sponsor:
        return []
    revoked_ids: list[str] = []
    for spk, slot in list(coord.slots.items()):
        misses = led.count_slot_misses(
            bounty_id=coord.bounty_id,
            seeder_pubkey=spk,
            accept_event_id=slot.accept_event_id,
        )
        if misses >= 2:
            try:
                rev_ev = coord.revoke_slot(spk, epoch=epoch, created_at=created_at)
                st.upsert_bounty_event(rev_ev, coord.bounty_id)
                revoked_ids.append(rev_ev.id)
            except (SlotError, BountyEventError, ValueError) as exc:
                print(
                    f"warning: failed to revoke slot for {spk[:12]}: {exc}",
                    file=sys.stderr,
                )
    return revoked_ids


async def _reconcile_assign_only_escrow_slots(
    st: Store,
    led: PaymentLedger,
    coord: BountyCoordinator,
    *,
    offer: dict[str, Any],
    esc: dict[str, Any],
    epoch: int,
    now: int,
    allow_loopback: bool,
    skip_spks: set[str],
) -> list[str]:
    """Assignment-only escrow sponsor reconciliation: signed verifier progress + failed direct probes only (#8/#35)."""
    if not coord.is_sponsor or offer["status"] != "active":
        return []
    if not (int(offer["start_at"]) <= now < int(offer["end_at"])):
        return []
    if epoch != coord.epoch_for_time(now):
        return []
    verifier_pks = {str(v["nostr_pubkey"]) for v in esc["verifiers"]}
    if not verifier_pks or not coord.slots:
        return []
    min_ep = max(0, epoch - 1)

    max_voucher_ep: dict[str, int] = {}
    for ev_v in st.list_bounty_events(bounty_id=coord.bounty_id, kind=KIND_BOUNTY_VOUCHER):
        if ev_v.pubkey not in verifier_pks:
            continue
        try:
            vb = verify_bounty_voucher(
                ev_v,
                expected_pubkey=ev_v.pubkey,
                offer=offer,
                sponsor_pubkey=coord.sponsor_pubkey,
            )
        except BountyEventError:
            continue
        spk_v = str(vb["seeder_pubkey"])
        max_voucher_ep[spk_v] = max(max_voucher_ep.get(spk_v, -1), int(vb["through_epoch"]))

    latest_elapsed_ep: dict[str, int] = {}
    for ev_c in st.list_bounty_events(bounty_id=coord.bounty_id, kind=KIND_BOUNTY_CHALLENGE):
        if ev_c.pubkey not in verifier_pks:
            continue
        try:
            cd = verify_challenge(ev_c, expected_pubkey=ev_c.pubkey)
        except BountyEventError:
            continue
        ch_ep = int(cd["epoch"])
        if (
            cd["bounty_id"] == coord.bounty_id
            and min_ep <= ch_ep <= epoch
            and int(cd["issued_at"]) >= int(offer["start_at"])
            and int(cd["deadline_at"]) < now
        ):
            spk_c = str(cd["seeder_pubkey"])
            latest_elapsed_ep[spk_c] = max(latest_elapsed_ep.get(spk_c, -1), ch_ep)

    egress_cfg = parse_probe_egress_config()
    to_probe: list[tuple[str, str, str]] = []
    to_probe_opp_ep: dict[str, int] = {}
    canary_candidates: list[tuple[int, str, str, str]] = []
    for spk, slot in list(coord.slots.items()):
        rev_ep = led.latest_revoked_epoch(coord.bounty_id, spk)
        v_ep = max_voucher_ep.get(spk, -1)
        if rev_ep is not None and v_ep <= rev_ep:
            v_ep = -1
        c_ep = latest_elapsed_ep.get(spk, -1)
        if rev_ep is not None and c_ep <= rev_ep:
            c_ep = -1
        if v_ep >= 0:
            led.clear_slot_misses(
                bounty_id=coord.bounty_id,
                seeder_pubkey=spk,
                accept_event_id=slot.accept_event_id,
                through_epoch=v_ep,
            )
        if v_ep >= max(min_ep, c_ep):
            if slot.endpoint and endpoint_egress_compatible(slot.endpoint, egress_cfg):
                canary_candidates.append((v_ep, spk, slot.endpoint, slot.peer_id))
            continue
        if (
            spk in skip_spks
            or not slot.endpoint
            or not endpoint_egress_compatible(slot.endpoint, egress_cfg)
        ):
            continue
        if c_ep >= min_ep:
            to_probe.append((spk, slot.endpoint, slot.peer_id))
            to_probe_opp_ep[spk] = c_ep

    if not to_probe:
        return []
    canary: tuple[str, str, str] | None = None
    if canary_candidates:
        best_v = max(v for v, *_ in canary_candidates)
        top_c = [(s, ep, pid) for v, s, ep, pid in canary_candidates if v == best_v]
        canary = _ENROL_SHUFFLER.choice(top_c)
    _ENROL_SHUFFLER.shuffle(to_probe)
    cap = max(1, ENROL_PROBE_MAX_CANDIDATES - (1 if canary is not None else 0))
    probe_batch = to_probe[:cap] + ([canary] if canary is not None else [])
    probed = await probe_accept_candidates(
        probe_batch,
        btmh=coord.meta.btmh,
        allow_loopback=allow_loopback,
        probe_fn=probe_bt_reachable,
    )
    # Accepted 0.1.0 trade-off: with a single probed seeder and no canary, a failed probe still
    # records a miss (two independent signals agree: no verifier voucher + failed direct BT probe).
    if not probed or (
        (canary is not None or len(probed) >= 2) and all(not pr.ok for _, pr in probed)
    ):
        return []
    for spk, pr in probed:
        slot = coord.slots.get(spk)
        if slot is None:
            continue
        if pr.ok:
            led.clear_slot_misses(bounty_id=coord.bounty_id, seeder_pubkey=spk)
            continue
        opp_ep = to_probe_opp_ep.get(spk)
        if opp_ep is None:
            continue
        led.record_slot_miss(
            bounty_id=coord.bounty_id,
            seeder_pubkey=spk,
            accept_event_id=slot.accept_event_id,
            epoch=opp_ep,
            reason=f"assign_only_probe:{pr.reason}",
            recorded_at=float(now),
        )
    return _revoke_missed_slots(st, led, coord, epoch=epoch, created_at=now)


async def _sync_and_cache_vouchers(
    st: Store,
    relays: Sequence[str],
    off_ev: Event,
    offer: dict[str, Any],
    *,
    allow_loopback: bool,
    seeder_pubkey: str | None = None,
    timeout: float = 2.5,
) -> int:
    """Sync Kind 33013 vouchers from relays, verify outer Nostr + inner EIP-712, and cache insert-only."""
    esc = get_offer_settlement(offer)
    if esc is None:
        return 0
    bid = str(offer["bounty_id"])
    authors = [str(v["nostr_pubkey"]) for v in esc["verifiers"]]
    extra: dict[str, Any] = {"authors": authors}
    if seeder_pubkey:
        extra["#p"] = [seeder_pubkey]
    if relays:
        await _sync_bounty(
            st,
            relays,
            [KIND_BOUNTY_VOUCHER],
            bounty_id=bid,
            extra_filter=extra,
            allow_loopback=allow_loopback,
            page=True,
            timeout=timeout,
        )
    added = 0
    for ev in st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER):
        try:
            vb = verify_bounty_voucher(ev, offer=offer, sponsor_pubkey=off_ev.pubkey)
        except BountyEventError:
            continue
        if st.insert_escrow_voucher(
            chain_id=int(vb["chain_id"]),
            contract=str(vb["contract"]),
            bounty_id_bytes32=str(vb["bounty_id_bytes32"]),
            seeder=str(vb["seeder"]),
            verifier=str(vb["verifier"]),
            cumulative=str(vb["cumulative_amount"]),
            sig=str(vb["signature"]),
            event_id=ev.id,
            through_epoch=int(vb["through_epoch"]),
            bounty_id=bid,
            verifier_pubkey=ev.pubkey,
        ):
            added += 1
    return added


def _resolve_seeder_evm_address(
    st: Store,
    *,
    bounty_id: str,
    sponsor_pubkey: str,
    offer: dict[str, Any],
    seeder_pubkey: str | None,
    explicit_address: str | None,
) -> str:
    if explicit_address:
        return normalize_evm_address(explicit_address, require_checksum_if_mixed=True)
    if seeder_pubkey:
        for _, sl in _verified_bounty(
            st,
            KIND_BOUNTY_SLOT,
            lambda e, expected_pubkey=None: verify_slot_assignment(
                e, expected_pubkey=expected_pubkey, offer=offer
            ),
            bounty_id=bounty_id,
            expected_pk=sponsor_pubkey,
        ):
            if sl.get("seeder_pubkey") == seeder_pubkey and sl.get("payout_address"):
                return normalize_evm_address(
                    str(sl["payout_address"]), require_checksum_if_mixed=False
                )
        for _, acc in _verified_bounty(
            st,
            KIND_BOUNTY_ACCEPT,
            lambda e, expected_pubkey=None: verify_bounty_accept(
                e, chain_asset=offer["chain_asset"], expected_pubkey=expected_pubkey
            ),
            bounty_id=bounty_id,
            expected_pk=seeder_pubkey,
        ):
            if acc.get("payout_address"):
                return normalize_evm_address(
                    str(acc["payout_address"]), require_checksum_if_mixed=False
                )
    raise ValueError("seeder EVM address required (pass --address 0x... or enroll first)")


def _cmd_escrow(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    p.ensure_dirs()
    if a.escrow_cmd == "keygen":
        pk = _escrow.generate_evm_privkey()
        try:
            kpath = _escrow.save_verifier_privkey(p.config_dir, pk, force=bool(a.force))
        except FileExistsError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        out: dict[str, Any] = {
            "address": _escrow.evm_address_from_privkey(pk),
            "key_path": str(kpath),
        }
        with contextlib.suppress(Exception):
            nkp = load_keypair(p)
            out["nostr_pubkey"] = nkp.pubkey_hex
            out["nostr_npub"] = nkp.npub
        return _jprint(out)

    if a.escrow_cmd == "address":
        try:
            pk = _escrow.load_verifier_privkey(p.config_dir)
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        out = {
            "address": _escrow.evm_address_from_privkey(pk),
            "key_path": str(_escrow.verifier_key_path(p.config_dir)),
        }
        with contextlib.suppress(Exception):
            nkp = load_keypair(p)
            out["nostr_pubkey"] = nkp.pubkey_hex
            out["nostr_npub"] = nkp.npub
        return _jprint(out)

    if a.escrow_cmd == "status":
        lb = bool(getattr(a, "allow_loopback", False))
        relays = _resolve_cli_relays(a, p).relays

        async def _run_status() -> int:
            with Store(p.db_path) as st:
                sp_pk = _parse_sponsor_pk(getattr(a, "sponsor", None))
                off_flt: dict[str, Any] = {"#d": [a.bounty_id]}
                if sp_pk:
                    off_flt["authors"] = [sp_pk]
                await _sync_bounty(
                    st,
                    relays,
                    [KIND_BOUNTY_OFFER],
                    bounty_id=a.bounty_id,
                    extra_filter=off_flt,
                    allow_loopback=lb,
                    use_bounty_tag=False,
                )
                off_ev, offer = _require_offer(st, a.bounty_id, sp_pk)
                esc = get_offer_settlement(offer)
                if esc is None:
                    print(
                        f"error: bounty {a.bounty_id} is not an evm_escrow_v1 offer",
                        file=sys.stderr,
                    )
                    return 1
                chain_id = int(esc["chain_id"])
                decimals = token_decimals_for(
                    chain_id, str(esc["token"]), str(offer["chain_asset"])
                )
                try:
                    rpc = _escrow.EvmRpcClient(a.rpc_url, allow_loopback=lb)
                except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                    print(f"error: invalid RPC URL: {exc}", file=sys.stderr)
                    return 1
                actual_chain: int | None = None
                code = b""
                canonical_contract = (chain_id == 31337) or (
                    str(esc["contract"]).lower() == SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
                )
                bytecode_verified = False
                onchain: _escrow.OnChainBounty | None = None
                terms_match = False
                mismatch_error = ""
                try:
                    actual_chain = await rpc.eth_chain_id()
                    code = await rpc.eth_get_code(str(esc["contract"]))
                    bytecode_verified = bool(code) and (
                        ("0x" + keccak256(code).hex()) == SHARDBEE_ESCROW_RUNTIME_CODE_HASH
                    )
                except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                    mismatch_error = str(exc)

                if not mismatch_error:
                    try:
                        onchain = await _verify_offer_funded_onchain(
                            offer, a.rpc_url, allow_loopback=lb
                        )
                        terms_match = True
                    except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                        mismatch_error = str(exc)
                        if actual_chain == chain_id and canonical_contract and bytecode_verified:
                            with contextlib.suppress(
                                safety.SSRFError, _escrow.EscrowError, ValueError
                            ):
                                onchain = await rpc.get_bounty(
                                    str(esc["contract"]), str(esc["bounty_id_bytes32"])
                                )

                verified_contract = canonical_contract and bytecode_verified
                res: dict[str, Any] = {
                    "bounty_id": offer["bounty_id"],
                    "sponsor_pubkey": off_ev.pubkey,
                    "chain_id": chain_id,
                    "rpc_chain_id": actual_chain,
                    "contract": esc["contract"],
                    "canonical_contract": canonical_contract,
                    "contract_deployed": bool(code),
                    "bytecode_verified": bytecode_verified,
                    "token": esc["token"],
                    "bounty_id_bytes32": esc["bounty_id_bytes32"],
                    "funded": bool(verified_contract and onchain and onchain.exists),
                    "terms_match": terms_match,
                    "mismatch_error": mismatch_error,
                    "expected_budget_decimal": offer["budget"],
                    "expected_budget_atomic": str(
                        parse_decimal_to_atomic(str(offer["budget"]), decimals)
                    ),
                }
                if verified_contract and onchain and onchain.exists:
                    res.update(
                        {
                            "onchain_sponsor": onchain.sponsor,
                            "onchain_token": onchain.token,
                            "deposited_atomic": str(onchain.deposited),
                            "deposited_decimal": format_atomic_amount(onchain.deposited, decimals),
                            "remaining_atomic": str(onchain.remaining),
                            "remaining_decimal": format_atomic_amount(onchain.remaining, decimals),
                            "claim_deadline": onchain.claim_deadline,
                            "threshold": onchain.threshold,
                            "verifiers": list(onchain.verifiers),
                        }
                    )
                if a.seeder:
                    try:
                        s_evm = normalize_evm_address(a.seeder, require_checksum_if_mixed=True)
                    except ValueError as exc:
                        print(f"error: invalid --seeder EVM address: {exc}", file=sys.stderr)
                        return 1
                    claimed_amt: int | None = None
                    if actual_chain == chain_id and verified_contract:
                        with contextlib.suppress(_escrow.EscrowError, ValueError):
                            claimed_amt = await rpc.get_claimed(
                                str(esc["contract"]), str(esc["bounty_id_bytes32"]), s_evm
                            )
                    res["seeder"] = s_evm
                    res["seeder_claimed_atomic"] = (
                        str(claimed_amt) if claimed_amt is not None else None
                    )
                    res["seeder_claimed_decimal"] = (
                        format_atomic_amount(claimed_amt, decimals)
                        if claimed_amt is not None
                        else None
                    )
                _jprint(res)
                return 0 if terms_match else 1

        return asyncio.run(_run_status())
    return 1


_SERVE_REGISTER_BACKOFF_S = 900.0


async def _serve_all_bounties(
    a: argparse.Namespace,
    st: Store,
    p: ShardBeePaths,
    relays: Sequence[str],
    lb: bool,
    *,
    backend: EarnBackend | None = None,
    background_enroll: bool = False,
    progress: Callable[[str, dict[str, Any]], None] | None = None,
    emit_json: bool = True,
) -> int:
    """D8: single-process shared-RelayPool multi-bounty seeder helper with optional --auto-enroll."""
    from shardbee.donations.common import parse_chain_rpc_map

    kp = load_keypair(p)
    max_bounties = int(getattr(a, "max_bounties", 25))
    if max_bounties < 1:
        print("error: --max-bounties must be >= 1", file=sys.stderr)
        return 1
    auto_enrol = bool(getattr(a, "auto_enrol", False))
    any_sponsor = bool(getattr(a, "any_sponsor", False))
    enrol_interval = max(1.0, float(getattr(a, "enrol_interval", 60.0)))

    trusted_sponsors: set[str] = set()
    for raw_sp in list(getattr(a, "trusted_sponsor", None) or []):
        sp = _parse_sponsor_pk(raw_sp)
        if sp:
            trusted_sponsors.add(sp)
    if (single_sp := _parse_sponsor_pk(getattr(a, "sponsor", None))) is not None:
        trusted_sponsors.add(single_sp)

    try:
        public_verifiers = resolve_public_verifiers()
    except PublicVerifierConfigError:
        public_verifiers = None
    try:
        donation_publisher_pk, _ = resolve_donation_publisher()
    except PublicVerifierConfigError:
        donation_publisher_pk = None

    payout_addr: str | None = None
    endpoint_arg: str | None = getattr(a, "endpoint", None)
    rpc_map: dict[int, str] = {}
    if auto_enrol:
        if not endpoint_arg:
            print("error: --auto-enroll requires --endpoint <ip:port>", file=sys.stderr)
            return 1
        raw_payout = getattr(a, "payout_address", None)
        if not raw_payout:
            print("error: --auto-enroll requires --payout-address <0x...>", file=sys.stderr)
            return 1
        try:
            payout_addr = normalize_evm_address(raw_payout, require_checksum_if_mixed=True)
        except ValueError as exc:
            print(f"error: invalid EVM --payout-address: {exc}", file=sys.stderr)
            return 1
        if is_zero_address(payout_addr):
            print("error: --payout-address must not be the zero address", file=sys.stderr)
            return 1
        try:
            rpc_map = parse_chain_rpc_map(list(getattr(a, "rpc_url", None) or []), read_env=True)
        except ValueError as exc:
            print(f"error: invalid --rpc-url: {exc}", file=sys.stderr)
            return 1
        if not rpc_map:
            print(
                "error: --auto-enroll requires at least one --rpc-url <chain>=<url> "
                "(or SHARDBEE_RPC_BASE/ARBITRUM/POLYGON env) for mandatory on-chain funding verification",
                file=sys.stderr,
            )
            return 1
        if (
            not any_sponsor
            and not trusted_sponsors
            and (public_verifiers is None or donation_publisher_pk is None)
        ):
            print(
                "error: --auto-enroll requires configured donation publisher and public verifiers, "
                "--trusted-sponsor, or --any-sponsor",
                file=sys.stderr,
            )
            return 1

    def _offer_trusted(off_ev: Event, offer: dict[str, Any]) -> bool:
        if any_sponsor:
            return True
        if trusted_sponsors:
            return off_ev.pubkey in trusted_sponsors
        return bool(
            donation_publisher_pk is not None
            and off_ev.pubkey == donation_publisher_pk
            and public_verifiers is not None
            and (esc_t := get_offer_settlement(offer)) is not None
            and matches_public_verifiers(
                esc_t["verifiers"],
                int(esc_t["threshold"]),
                active_verifiers=public_verifiers,
            )
        )

    served: dict[str, dict[str, Any]] = {}
    delivered: set[str] = set()
    answered: list[dict[str, str]] = []
    enrolled_out: list[dict[str, Any]] = []
    skipped_out: list[dict[str, str]] = []
    perm_rejected_offers: set[str] = set()
    retry_after: dict[str, tuple[int, float]] = {}
    revoked_bids: set[str] = set()
    dropped_bids: set[str] = set()
    register_retry_after: dict[str, float] = {}
    pending_accepts: dict[str, Event] = {}
    acked_accept_ids: set[str] = set()
    verified_ch_cache: dict[str, tuple[Event, dict[str, Any]] | None] = {}
    cached_bids: set[str] = set()
    cache_write_errors = 0
    last_recovery_counts: dict[str, int] | None = None
    cache_errs = (sqlite3.Error, OSError, ValueError, TypeError, OverflowError)
    soft: tuple[type[Exception], ...] = () if backend is None else (Exception,)

    def _cached_rows(
        offer: dict[str, Any],
    ) -> dict[str, tuple[str, tuple[str, int, int, int, int, int]]]:
        try:
            return st.get_bounty_verified_files(str(offer["btmh"]), str(offer["manifest_digest"]))
        except cache_errs:
            return {}

    def _cached_inventory(
        rows: dict[str, tuple[str, tuple[str, int, int, int, int, int]]],
        body: dict[str, Any],
    ) -> dict[str, tuple[str, int, int, int, int, int]]:
        out: dict[str, tuple[str, int, int, int, int, int]] = {}
        for mf in body.get("files") or []:
            rel, sha = mf.get("path"), mf.get("sha256")
            if isinstance(rel, str) and isinstance(sha, str) and (row := rows.get(rel)) is not None:
                if row[0] == sha:
                    out[rel] = row[1]
        return out

    async def _verify_with_cache(
        offer: dict[str, Any],
        body: dict[str, Any],
        meta: Any,
        data_dir: Path | str,
        inv: dict[str, tuple[str, int, int, int, int, int]] | None = None,
    ) -> tuple[dict[str, tuple[str, int, int, int, int, int]], bool]:
        nonlocal cache_write_errors
        work_inv = _cached_inventory(_cached_rows(offer), body) if inv is None else dict(inv)
        before = dict(work_inv)
        verified = await asyncio.to_thread(
            verify_full_safe_coverage,
            data_dir,
            meta,
            body,
            allow_symlinks=True,
            check_sha256=True,
            inventory=work_inv,
        )
        full_hit = bool(verified) and verified == before
        if not full_hit:
            sha_by_path = {
                str(mf["path"]): str(mf["sha256"])
                for mf in (body.get("files") or [])
                if isinstance(mf.get("path"), str) and isinstance(mf.get("sha256"), str)
            }
            to_save = {
                rel: (sha_by_path[rel], sig) for rel, sig in verified.items() if rel in sha_by_path
            }
            try:
                st.replace_bounty_verified_files(
                    str(offer["btmh"]), str(offer["manifest_digest"]), to_save
                )
            except cache_errs:
                cache_write_errors += 1
        return verified, full_hit

    def _skip(bid: str, reason: str) -> None:
        skipped_out.append({"bounty_id": bid, "reason": reason})
        if progress is not None:
            progress("skipped", {"bounty_id": bid, "reason": reason})

    def _record_transient_retry(bid: str, now_t: float) -> None:
        fails = (retry_after[bid][0] + 1) if bid in retry_after else 1
        delay = min(1800.0, 30.0 * (2 ** min(fails - 1, 6)))
        retry_after[bid] = (fails, now_t + delay)

    def _latest_slot_for_me(
        bid: str, sponsor_pk: str, offer: dict[str, Any]
    ) -> dict[str, Any] | None:
        best: tuple[int, str, dict[str, Any]] | None = None
        for sl_ev, sl_d in _verified_bounty(
            st,
            KIND_BOUNTY_SLOT,
            lambda e, expected_pubkey=None, off=offer: verify_slot_assignment(
                e, expected_pubkey=expected_pubkey, offer=off
            ),
            bounty_id=bid,
            expected_pk=sponsor_pk,
        ):
            if sl_d.get("seeder_pubkey") != kp.pubkey_hex:
                continue
            cand = (sl_ev.created_at, sl_ev.id, sl_d)
            if best is None or (cand[0], cand[1]) > (best[0], best[1]):
                best = cand
        return best[2] if best is not None else None

    def _evict_stale_served(now_t: float) -> None:
        for bid, entry in list(served.items()):
            offer = entry["offer"]
            if int(offer["end_at"]) + int(offer.get("challenge_deadline_s", 30)) + 60 < now_t:
                served.pop(bid, None)
                pending_accepts.pop(bid, None)
                continue
            if not a.data_dir and st.has_adopted_partial(offer["btmh"]):
                dropped_bids.add(bid)
                served.pop(bid, None)
                pending_accepts.pop(bid, None)
                continue
            latest_sl = _latest_slot_for_me(bid, entry["off_ev"].pubkey, offer)
            if latest_sl is not None and latest_sl.get("status") == "revoked":
                revoked_bids.add(bid)
                served.pop(bid, None)
                pending_accepts.pop(bid, None)
                if backend is not None:
                    backend.withdraw(bid)

    def _bounty_tag(ev: Event) -> str | None:
        for tag in ev.tags:
            if (
                len(tag) >= 2
                and tag[0] == "t"
                and isinstance(tag[1], str)
                and tag[1].startswith("bounty:")
            ):
                return tag[1][7:]
        if ev.kind == KIND_BOUNTY_ACCEPT:
            return get_d_tag(ev) or None
        return None

    def _cur_now() -> float:
        return time.time() if a.now is None else float(a.now)

    tc_set = parse_trusted_crawlers(getattr(a, "trusted_crawler", None))

    async def _register_served(
        bid: str,
        off_ev: Event,
        offer: dict[str, Any],
        *,
        inv_override: Any = None,
        allow_existing: bool = False,
        warm_only: bool = False,
    ) -> bool | None:
        if bid in served or (not allow_existing and len(served) >= max_bounties):
            return bid in served
        cur_t = _cur_now()
        if int(offer["end_at"]) + int(offer.get("challenge_deadline_s", 30)) + 60 < cur_t:
            return False
        if not a.data_dir and st.has_adopted_partial(offer["btmh"]):
            dropped_bids.add(bid)
            return False
        latest_sl = _latest_slot_for_me(bid, off_ev.pubkey, offer)
        if latest_sl is not None and latest_sl.get("status") == "revoked":
            revoked_bids.add(bid)
            if backend is not None:
                backend.withdraw(bid)
            return False
        local_accepts = _verified_bounty(
            st,
            KIND_BOUNTY_ACCEPT,
            lambda e, expected_pubkey=None, ca=offer["chain_asset"]: verify_bounty_accept(
                e, chain_asset=ca, expected_pubkey=expected_pubkey
            ),
            bounty_id=bid,
            expected_pk=kp.pubkey_hex,
        )
        if is_escrow_offer(offer) and not local_accepts:
            return False
        cached_rows: dict[str, tuple[str, tuple[str, int, int, int, int, int]]] | None = None
        if warm_only and inv_override is None:
            cached_rows = _cached_rows(offer)
            if not cached_rows:
                return None
        if backend is not None:
            try:
                body, meta, data_dir = await backend.resolve_release(offer, require_pieces=False)
            except (ValueError, RuntimeError, OSError, *soft) as exc:
                if progress is not None:
                    progress("error", {"error_class": type(exc).__name__})
                return False
        else:
            try:
                body, meta = await _load_manifest_and_meta(
                    st, offer, paths=p, relays=relays, allow_loopback=lb, trusted_crawlers=tc_set
                )
            except (ValueError, RuntimeError, OSError):
                return False
            se = st.get_seeding_entry(offer["btmh"])
            data_dir = (
                Path(a.data_dir)
                if a.data_dir
                else (Path(se["save_path"]) if se else p.torrents_dir / offer["btmh"])
            )
        warm_inv: dict[str, tuple[str, int, int, int, int, int]] | None = None
        if warm_only and inv_override is None:
            assert cached_rows is not None
            warm_inv = _cached_inventory(cached_rows, body)
            if not warm_inv or not await asyncio.to_thread(
                inventory_is_current, data_dir, meta, body, warm_inv
            ):
                return None
        full_hit = False
        try:
            if inv_override is not None:
                inv = dict(inv_override)
            else:
                inv, full_hit = await _verify_with_cache(offer, body, meta, data_dir, inv=warm_inv)
        except (ProofError, OSError, *soft) as exc:
            if backend is not None and progress is not None:
                progress("error", {"error_class": type(exc).__name__})
            return False

        allowed_challengers = {off_ev.pubkey}
        if (esc_s := get_offer_settlement(offer)) is not None:
            allowed_challengers.update(str(v["nostr_pubkey"]) for v in esc_s["verifiers"])
        local_acc_by_id = {e.id: d for e, d in local_accepts}
        latest_acc_ev = local_accepts[0][0] if local_accepts else None
        fallback_payout = str(local_accepts[0][1]["payout_address"]) if local_accepts else ""
        pending_resps = {
            d["challenge_event_id"]: e
            for e, d in _verified_bounty(
                st,
                KIND_BOUNTY_RESPONSE,
                verify_response,
                bounty_id=bid,
                expected_pk=kp.pubkey_hex,
            )
        }
        served[bid] = {
            "off_ev": off_ev,
            "offer": offer,
            "body": body,
            "meta": meta,
            "data_dir": data_dir,
            "inv": inv,
            "allowed_challengers": allowed_challengers,
            "local_acc_by_id": local_acc_by_id,
            "latest_acc_ev": latest_acc_ev,
            "fallback_payout": fallback_payout,
            "pending_resps": pending_resps,
        }
        if allow_existing and inv_override is None and full_hit:
            cached_bids.add(bid)
        register_retry_after.pop(bid, None)
        return True

    def _persisted_active_bids(now_s: int) -> set[str]:
        active = {
            str(r["bounty_id"])
            for r in st.active_bounty_enrolments(now_s)
            if str(r.get("pubkey") or "") == kp.pubkey_hex
            and (a.data_dir or not st.has_adopted_partial(str(r.get("btmh") or "")))
        }
        for acc_ev in st.list_bounty_events(kind=KIND_BOUNTY_ACCEPT):
            if acc_ev.pubkey != kp.pubkey_hex or not (bid_tag := _bounty_tag(acc_ev)):
                continue
            if bid_tag in active or bid_tag in revoked_bids or bid_tag in dropped_bids:
                continue
            offers = _verified_bounty(
                st, KIND_BOUNTY_OFFER, verify_bounty_offer, bounty_id=bid_tag, expected_pk=single_sp
            )
            if not offers:
                continue
            off_ev, offer = offers[0]
            if (
                not _is_supported_escrow_offer(offer)
                or offer.get("status") != "active"
                or int(offer["end_at"]) <= now_s
                or (not a.data_dir and st.has_adopted_partial(offer["btmh"]))
                or (
                    not backend.is_still_eligible(str(offer["btmh"]))
                    if backend is not None
                    else not _offer_eligible_in_store(
                        st, offer, trusted_crawlers=tc_set, require_manifest=False
                    )[0]
                )
            ):
                continue
            latest_sl = _latest_slot_for_me(bid_tag, off_ev.pubkey, offer)
            if latest_sl is not None and latest_sl.get("status") == "revoked":
                continue
            active.add(bid_tag)
        return active - revoked_bids - dropped_bids

    async def _load_existing_enrolled() -> None:
        nonlocal last_recovery_counts
        now_s = int(_cur_now())
        waiting = 0
        failed = 0
        deferred: list[tuple[str, Event, dict[str, Any]]] = []
        my_accept_bids: set[str] = set()
        for acc_ev in st.list_bounty_events(kind=KIND_BOUNTY_ACCEPT):
            if acc_ev.pubkey == kp.pubkey_hex and (bid_tag := _bounty_tag(acc_ev)):
                my_accept_bids.add(bid_tag)
        for bid in sorted(my_accept_bids):
            if bid in served or bid in revoked_bids or bid in dropped_bids:
                continue
            offers = _verified_bounty(
                st, KIND_BOUNTY_OFFER, verify_bounty_offer, bounty_id=bid, expected_pk=single_sp
            )
            if not offers:
                continue
            off_ev, offer = offers[0]
            if not _is_supported_escrow_offer(offer):
                continue
            if offer.get("status") != "active":
                continue
            if int(offer["end_at"]) + int(offer.get("challenge_deadline_s", 30)) + 60 < now_s:
                continue
            if time.monotonic() < register_retry_after.get(bid, 0.0):
                failed += 1
                continue
            if backend is not None and not backend.is_still_eligible(str(offer["btmh"])):
                waiting += 1
                continue
            if (
                backend is None
                and not _offer_eligible_in_store(
                    st, offer, trusted_crawlers=tc_set, require_manifest=False
                )[0]
            ):
                continue
            res = await _register_served(bid, off_ev, offer, allow_existing=True, warm_only=True)
            if res is None:
                deferred.append((bid, off_ev, offer))
            elif res is False and bid not in revoked_bids and bid not in dropped_bids:
                register_retry_after[bid] = time.monotonic() + _SERVE_REGISTER_BACKOFF_S
                failed += 1
        for bid, off_ev, offer in deferred:
            if bid in served or bid in revoked_bids or bid in dropped_bids:
                continue
            if int(offer["end_at"]) + int(offer.get("challenge_deadline_s", 30)) + 60 < int(
                _cur_now()
            ):
                continue
            if backend is not None and not backend.is_still_eligible(str(offer["btmh"])):
                waiting += 1
                continue
            if (
                backend is None
                and not _offer_eligible_in_store(
                    st, offer, trusted_crawlers=tc_set, require_manifest=False
                )[0]
            ):
                continue
            res = await _register_served(bid, off_ev, offer, allow_existing=True, warm_only=False)
            if res is False and bid not in revoked_bids and bid not in dropped_bids:
                register_retry_after[bid] = time.monotonic() + _SERVE_REGISTER_BACKOFF_S
                failed += 1
        if backend is not None:
            ready = sum(
                1
                for entry in served.values()
                if backend.is_still_eligible(str(entry["offer"]["btmh"]))
            )
            waiting += len(served) - ready
        else:
            ready = len(served)
        counts = {
            "registered": ready,
            "cached": len(cached_bids),
            "waiting": waiting,
            "failed": failed,
            "cache_write_errors": cache_write_errors,
        }
        if progress is not None and counts != last_recovery_counts:
            last_recovery_counts = dict(counts)
            progress("recovery", dict(counts))

    async def _retry_unacked_accepts(rp: RelayPool | None) -> None:
        if rp is None:
            return
        for bid, acc_ev in list(pending_accepts.items()):
            if bid not in served or acc_ev.id in acked_accept_ids:
                pending_accepts.pop(bid, None)
                continue
            acked = await _pub_bounty(relays, [acc_ev], allow_loopback=lb, pool=rp)
            if acked.get(acc_ev.id):
                acked_accept_ids.add(acc_ev.id)
                pending_accepts.pop(bid, None)

    async def _run_auto_enrol(rp: RelayPool | None) -> None:
        assert payout_addr is not None and endpoint_arg is not None
        now_t = _cur_now()
        now_s = int(now_t)
        _evict_stale_served(now_t)
        # Retry registration of any live persisted accepts absent from `served` (e.g. after transient coverage failure).
        await _load_existing_enrolled()
        # Re-publish any live persisted accepts missing from relay using the EXACT same signed event.
        if rp is not None and served:
            relay_accs = await rp.query(
                [{"kinds": [KIND_BOUNTY_ACCEPT], "authors": [kp.pubkey_hex]}]
            )
            relay_acc_ids = {e.id for e in relay_accs}
            acked_accept_ids.update(relay_acc_ids)
            for bid, entry in list(served.items()):
                lat_ev = entry.get("latest_acc_ev")
                if lat_ev is not None and lat_ev.id not in acked_accept_ids:
                    pending_accepts.setdefault(bid, lat_ev)
            await _retry_unacked_accepts(rp)

        if backend is not None:
            seeded_btmhs = backend.list_eligible_btmhs()
        else:
            seeding_entries = st.list_seeding_entries()
            seeded_btmhs = {
                str(e["btmh"])
                for e in seeding_entries
                if e.get("btmh") and not st.has_adopted_partial(str(e["btmh"]))
            }
        if not seeded_btmhs:
            return

        latest_offers: dict[tuple[str, str], tuple[int, str, Event, dict[str, Any]]] = {}

        def _consider(ev: Event) -> None:
            try:
                ob = verify_bounty_offer(ev)
            except (BountyEventError, ValueError):
                return
            if not _is_supported_escrow_offer(ob):
                return
            key = (ev.pubkey, str(ob["bounty_id"]))
            cur = latest_offers.get(key)
            if (
                cur is None
                or ev.created_at > cur[0]
                or (ev.created_at == cur[0] and ev.id < cur[1])
            ):
                latest_offers[key] = (ev.created_at, ev.id, ev, ob)

        for ev in st.list_bounty_events(kind=KIND_BOUNTY_OFFER):
            _consider(ev)
        if rp is not None:
            enrol_flt: dict[str, Any] = {"kinds": [KIND_BOUNTY_OFFER], "#t": [NOSTR_BOUNTY_TAG]}
            if not any_sponsor:
                enrol_authors = (
                    sorted(trusted_sponsors)
                    if trusted_sponsors
                    else ([donation_publisher_pk] if donation_publisher_pk else [])
                )
                if enrol_authors:
                    enrol_flt["authors"] = enrol_authors
            for ev in await rp.query_paginated(enrol_flt, limit=200, max_pages=20):
                _consider(ev)

        already_accepted: set[str] = set(served.keys())
        for acc_ev in st.list_bounty_events(kind=KIND_BOUNTY_ACCEPT):
            if acc_ev.pubkey == kp.pubkey_hex and (bid_tag := _bounty_tag(acc_ev)):
                already_accepted.add(bid_tag)

        active_bids = set(served.keys()) | _persisted_active_bids(now_s)
        candidates = sorted(
            latest_offers.values(),
            key=lambda x: (-x[0], x[1]),
        )
        for _ts, _eid, off_ev, offer in candidates:
            # Reserve capacity for live served and persisted active enrollments (M4).
            if len(active_bids) >= max_bounties:
                break
            bid = str(offer["bounty_id"])
            if (
                bid in already_accepted
                or bid in perm_rejected_offers
                or bid in revoked_bids
                or bid in dropped_bids
            ):
                continue
            if (ra := retry_after.get(bid)) is not None and now_t < ra[1]:
                continue
            if offer.get("status") != "active" or int(offer["end_at"]) <= now_s:
                continue
            if str(offer["btmh"]) not in seeded_btmhs:
                continue
            if not _offer_trusted(off_ev, offer):
                continue
            if backend is None:
                ok_ds, reason_ds = _offer_eligible_in_store(
                    st, offer, trusted_crawlers=tc_set, require_manifest=False
                )
                if not ok_ds:
                    _skip(bid, reason_ds)
                    perm_rejected_offers.add(bid)
                    continue
            esc = get_offer_settlement(offer)
            if esc is None:
                continue
            if payout_addr.lower() == str(esc["contract"]).lower():
                _skip(bid, "payout_address equals contract")
                perm_rejected_offers.add(bid)
                continue
            chain_id = int(esc["chain_id"])
            rpc_url = rpc_map.get(chain_id)
            if not rpc_url:
                _skip(bid, f"no rpc_url configured for chain {chain_id}")
                perm_rejected_offers.add(bid)
                continue
            try:
                await _verify_offer_funded_onchain(
                    offer, rpc_url, allow_loopback=lb, require_remaining=True
                )
            except (safety.SSRFError, _escrow.EscrowError, ValueError, *soft) as exc:
                _skip(bid, f"funding check failed: {exc}")
                _record_transient_retry(bid, now_t)
                continue
            try:
                if backend is not None:
                    body, meta, data_dir = await backend.resolve_release(offer, require_pieces=True)
                else:
                    body, meta = await _load_manifest_and_meta(
                        st,
                        offer,
                        paths=p,
                        relays=relays,
                        allow_loopback=lb,
                        trusted_crawlers=tc_set,
                    )
                    se = st.get_seeding_entry(offer["btmh"])
                    data_dir = (
                        Path(a.data_dir)
                        if a.data_dir
                        else (Path(se["save_path"]) if se else p.torrents_dir / offer["btmh"])
                    )
                verified_inv, _ = await _verify_with_cache(offer, body, meta, data_dir)
            except (ProofError, ValueError, RuntimeError, OSError, *soft) as exc:
                _skip(bid, f"coverage check failed: {exc}")
                _record_transient_retry(bid, now_t)
                continue
            try:
                acc_ev = build_bounty_accept(
                    kp,
                    bounty_id=bid,
                    sponsor_pubkey=off_ev.pubkey,
                    btmh=offer["btmh"],
                    endpoint=endpoint_arg,
                    payout_address=payout_addr,
                    chain_asset=offer["chain_asset"],
                )
            except (BountyEventError, ValueError, *soft) as exc:
                _skip(bid, f"invalid accept: {exc}")
                perm_rejected_offers.add(bid)
                continue

            st.upsert_bounty_event(off_ev, bid)
            try:
                if backend is not None:
                    ok_enrol, enrol_reason = backend.approve_enrollment(bid, offer, kp.pubkey_hex)
                    st_c, data_c = (200, {}) if ok_enrol else (409, {"error": enrol_reason})
                else:
                    st_c, data_c = await asyncio.to_thread(
                        ControlClient.from_paths(p).call,
                        "POST",
                        "/v1/bounties/enrol",
                        {
                            "bounty_id": bid,
                            "btmh": offer["btmh"],
                            "pubkey": kp.pubkey_hex,
                            "end_at": int(offer["end_at"]),
                        },
                        check=False,
                        timeout=None,
                    )
            except (OSError, *soft) as exc:
                if backend is not None:
                    _skip(bid, "enrollment check failed")
                else:
                    _skip(bid, f"daemon unavailable: {exc}")
                _record_transient_retry(bid, now_t)
                continue
            if st_c != 200:
                _skip(bid, str(data_c.get("error", "daemon refused enrollment")))
                _record_transient_retry(bid, now_t)
                continue

            retry_after.pop(bid, None)
            st.upsert_bounty_event(acc_ev, bid)
            acked = await _pub_bounty(relays, [acc_ev], allow_loopback=lb, pool=rp)
            is_acked = bool(acked.get(acc_ev.id))
            if is_acked:
                acked_accept_ids.add(acc_ev.id)
            else:
                pending_accepts[bid] = acc_ev
            already_accepted.add(bid)
            active_bids.add(bid)
            enrolled_out.append(
                {
                    "bounty_id": bid,
                    "event_id": acc_ev.id,
                    "chain_id": chain_id,
                    "acked": is_acked,
                }
            )
            if progress is not None:
                progress("enrolled", {"bounty_id": bid, "chain_id": chain_id, "acked": is_acked})
            await _register_served(bid, off_ev, offer, inv_override=verified_inv)

    deadline_m = time.monotonic() + a.max_seconds if a.max_seconds > 0 else float("inf")
    last_enrol_scan = -1e18
    scan_task: asyncio.Task[None] | None = None

    async def _cancel_scan() -> None:
        if scan_task is not None:
            scan_task.cancel()
            await asyncio.gather(scan_task, return_exceptions=True)

    async with contextlib.AsyncExitStack() as stack:
        rp = (
            await stack.enter_async_context(
                RelayPool(
                    relays,
                    timeout=2.0,
                    allow_loopback=lb,
                    max_msg_size=524_288,
                    max_events_per_query=500,
                    max_bytes_per_query=16 * 1024 * 1024,
                )
            )
            if relays
            else None
        )
        stack.push_async_callback(_cancel_scan)
        while True:
            _evict_stale_served(_cur_now())
            await _retry_unacked_accepts(rp)
            if background_enroll:
                if scan_task is not None and scan_task.done():
                    exc = None if scan_task.cancelled() else scan_task.exception()
                    if exc is not None and progress is not None:
                        progress("error", {"error_class": type(exc).__name__})
                    scan_task = None
                    last_enrol_scan = time.monotonic()
                if scan_task is None and time.monotonic() - last_enrol_scan >= enrol_interval:
                    scan_task = asyncio.create_task(
                        _run_auto_enrol(rp) if auto_enrol else _load_existing_enrolled()
                    )
            else:
                now_mono = time.monotonic()
                if now_mono - last_enrol_scan >= enrol_interval:
                    if auto_enrol:
                        await _run_auto_enrol(rp)
                    else:
                        await _load_existing_enrolled()
                    last_enrol_scan = time.monotonic()

            if served and rp is not None:
                rem = deadline_m - time.monotonic()
                if deadline_m < float("inf"):
                    rp.timeout = min(2.0, max(0.2, rem))
                sponsor_pks = sorted({entry["off_ev"].pubkey for entry in served.values()})
                all_challengers = sorted(
                    {pk for entry in served.values() for pk in entry["allowed_challengers"]}
                )
                # 1. Batched slot payout-address binding check across all served bounties
                if sponsor_pks:
                    slot_evs = await rp.query(
                        [
                            {
                                "kinds": [KIND_BOUNTY_SLOT],
                                "authors": sponsor_pks,
                                "#p": [kp.pubkey_hex],
                            }
                        ]
                    )
                    for sev in slot_evs:
                        s_bid = _bounty_tag(sev)
                        if s_bid in served and sev.pubkey == served[s_bid]["off_ev"].pubkey:
                            st.upsert_bounty_event(sev, s_bid)
                for bid in list(served):
                    entry = served[bid]
                    if not is_escrow_offer(entry["offer"]):
                        continue
                    sl_d = _latest_slot_for_me(bid, entry["off_ev"].pubkey, entry["offer"])
                    if sl_d is None:
                        continue
                    if sl_d.get("status") == "revoked":
                        revoked_bids.add(bid)
                        dropped_bids.add(bid)
                        served.pop(bid, None)
                        pending_accepts.pop(bid, None)
                        if backend is not None:
                            backend.withdraw(bid)
                        continue
                    exp_addr = str(
                        entry["local_acc_by_id"]
                        .get(sl_d["accept_event_id"], {})
                        .get("payout_address")
                        or entry["fallback_payout"]
                    )
                    slot_addr = str(sl_d.get("payout_address") or "")
                    if slot_addr.lower() != exp_addr.lower():
                        if backend is not None:
                            if progress is not None:
                                progress("error", {"error_class": SlotError.__name__})
                        else:
                            print(
                                f"warning: dropping bounty {bid}: slot payout_address ({slot_addr}) "
                                f"does not match enrolled payout_address ({exp_addr})",
                                file=sys.stderr,
                            )
                        dropped_bids.add(bid)
                        served.pop(bid, None)
                        pending_accepts.pop(bid, None)
                        if backend is not None:
                            backend.withdraw(bid)

                # 2. Batched challenge sync across ALL served bounties on the SAME shared RelayPool
                if served and all_challengers:
                    ch_evs = await rp.query(
                        [
                            {
                                "kinds": [KIND_BOUNTY_CHALLENGE],
                                "authors": all_challengers,
                                "#p": [kp.pubkey_hex],
                            }
                        ]
                    )
                    for chev in ch_evs:
                        c_bid = _bounty_tag(chev)
                        if c_bid in served and chev.pubkey in served[c_bid]["allowed_challengers"]:
                            st.upsert_bounty_event(chev, c_bid)

            cur_t = _cur_now()
            for bid, entry in list(served.items()):
                offer = entry["offer"]
                if not a.data_dir and st.has_adopted_partial(offer["btmh"]):
                    dropped_bids.add(bid)
                    served.pop(bid, None)
                    continue
                if backend is not None and not backend.is_still_eligible(str(offer["btmh"])):
                    continue
                for raw_ch_ev in st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_CHALLENGE):
                    if (
                        raw_ch_ev.pubkey not in entry["allowed_challengers"]
                        or raw_ch_ev.id in delivered
                    ):
                        continue
                    if raw_ch_ev.id not in verified_ch_cache:
                        try:
                            verified_ch_cache[raw_ch_ev.id] = (
                                raw_ch_ev,
                                verify_challenge(raw_ch_ev, expected_pubkey=raw_ch_ev.pubkey),
                            )
                        except BountyEventError:
                            verified_ch_cache[raw_ch_ev.id] = None
                    cached_ch = verified_ch_cache[raw_ch_ev.id]
                    if cached_ch is None:
                        continue
                    ch_ev, ch = cached_ch
                    if ch["seeder_pubkey"] != kp.pubkey_hex or cur_t > ch["deadline_at"] + 30:
                        continue
                    try:
                        pending_resps = entry["pending_resps"]
                        if (resp_ev := pending_resps.get(ch_ev.id)) is not None:
                            await asyncio.to_thread(
                                verify_full_safe_coverage,
                                entry["data_dir"],
                                entry["meta"],
                                entry["body"],
                                allow_symlinks=True,
                                check_sha256=True,
                                inventory=entry["inv"],
                            )
                        else:
                            resp_ev = await asyncio.to_thread(
                                answer_challenge,
                                kp,
                                ch_ev,
                                sponsor_pubkey=ch_ev.pubkey,
                                meta=entry["meta"],
                                manifest_body=entry["body"],
                                data_dir=entry["data_dir"],
                                peer_id=derive_peer_id(kp.pubkey_hex),
                                now=int(cur_t),
                                verified_inventory=entry["inv"],
                                expected_k=int(offer["k_blocks"]),
                            )
                            st.upsert_bounty_event(resp_ev, bid)
                            pending_resps[ch_ev.id] = resp_ev
                    except (ProofError, *soft) as exc:
                        if backend is not None:
                            if progress is not None:
                                progress("error", {"error_class": type(exc).__name__})
                        else:
                            print(
                                f"warning: skipping challenge {ch['challenge_id']} for {bid}: {exc}",
                                file=sys.stderr,
                            )
                        entry["pending_resps"].pop(ch_ev.id, None)
                        delivered.add(ch_ev.id)
                        continue
                    pub_to = (
                        min(2.0, max(0.2, deadline_m - time.monotonic()))
                        if deadline_m < float("inf")
                        else 2.0
                    )
                    acked = await _pub_bounty(
                        relays, [resp_ev], allow_loopback=lb, pool=rp, timeout=pub_to
                    )
                    if acked.get(resp_ev.id) and ch_ev.id not in delivered:
                        delivered.add(ch_ev.id)
                        entry["pending_resps"].pop(ch_ev.id, None)
                        answered.append(
                            {
                                "bounty_id": bid,
                                "challenge_id": ch["challenge_id"],
                                "response_event_id": resp_ev.id,
                            }
                        )
                        if progress is not None:
                            progress(
                                "answered",
                                {"bounty_id": bid, "challenge_id": ch["challenge_id"]},
                            )

            if not a.watch or time.monotonic() >= deadline_m:
                break
            await asyncio.sleep(min(a.poll_interval, max(0.02, deadline_m - time.monotonic())))

    if not emit_json:
        return 0
    return _jprint(
        {
            "mode": "all",
            "auto_enrol": auto_enrol,
            "serving_bounties": sorted(served.keys()),
            "enrolled": enrolled_out,
            "skipped": skipped_out,
            "answered": answered,
        }
    )


def _cmd_bounty(a: argparse.Namespace) -> int:
    p = get_paths(a.home)
    lb = bool(getattr(a, "allow_loopback", False))
    relays = _resolve_cli_relays(a, p).relays
    tc_set = parse_trusted_crawlers(getattr(a, "trusted_crawler", None))
    p.ensure_dirs()

    async def _run() -> int:
        with Store(p.db_path) as st:
            if a.bounty_cmd == "create":
                res = NameResolver(st, allow_hf_fallback=False, allow_loopback=lb).resolve(a.model)
                assert res.pubkey is not None
                async with contextlib.AsyncExitStack() as stack:
                    pool = (
                        await stack.enter_async_context(RelayPool(relays, allow_loopback=lb))
                        if relays
                        else None
                    )
                    ev_m, body = await Index(st, pool).resolve_revision(
                        res.pubkey, res.repo, a.revision
                    )
                ok_ds, reason_ds = release_eligible(body, ev_m.pubkey, trusted_crawlers=tc_set)
                if not ok_ds:
                    raise ValueError(reason_ds)
                if is_ext_btv1_manifest(body) or not (
                    m_btmh := primary_torrent_entry(body).get("btmh", "")
                ):
                    raise ValueError(
                        "bounties require BEP 52 hybrid v2 manifests and are not supported for ext-btv1-1 swarms"
                    )
                sponsor_addr = normalize_evm_address(
                    a.sponsor_address, require_checksum_if_mixed=True
                )
                if is_zero_address(sponsor_addr):
                    raise ValueError("--sponsor-address must not be the zero address")

                raw_asset = str(a.asset or "usdc").strip().lower()
                if not raw_asset:
                    raise ValueError("--asset must not be empty")
                if "/" in raw_asset:
                    asset_prefix, sym = (part.strip() for part in raw_asset.split("/", 1))
                    if not asset_prefix or not sym:
                        raise ValueError(f"invalid --asset {a.asset!r}")
                    try:
                        prefix_spec = get_chain_by_slug(asset_prefix, testnet=bool(a.testnet))
                    except ValueError as exc:
                        if asset_prefix in ("base", "arbitrum", "polygon", "base-sepolia", "anvil"):
                            raise ValueError(str(exc)) from exc
                        raise ValueError(
                            f"asset {a.asset!r} ({asset_prefix}/*) is not supported by on-chain "
                            "escrow (supported chains: base, arbitrum, polygon, anvil)"
                        ) from exc
                    if a.chain is not None:
                        explicit_spec = get_chain_by_slug(a.chain, testnet=bool(a.testnet))
                        if explicit_spec.chain_id != prefix_spec.chain_id:
                            raise ValueError(
                                f"conflicting --chain {a.chain!r} and --asset prefix "
                                f"{asset_prefix!r}"
                            )
                        chain_spec = explicit_spec
                    else:
                        chain_spec = prefix_spec
                else:
                    sym = raw_asset
                    chain_slug = a.chain if a.chain is not None else "base"
                    chain_spec = get_chain_by_slug(chain_slug, testnet=bool(a.testnet))

                eff_asset = f"{chain_spec.slug}/{sym}"
                tok_spec = resolve_token_spec(chain_spec.chain_id, sym)
                if a.token:
                    if chain_spec.chain_id != 31337:
                        raise ValueError(
                            f"--token is only supported on anvil (chain 31337); "
                            f"{chain_spec.name} uses canonical token addresses"
                        )
                    token_addr = normalize_evm_address(a.token, require_checksum_if_mixed=True)
                elif tok_spec is not None:
                    token_addr = tok_spec.address
                else:
                    raise ValueError(
                        f"token {sym.upper()} is not configured for {chain_spec.name} "
                        f"(chain {chain_spec.chain_id}); pass --token for anvil or use a canonical token"
                    )

                contract_addr_raw = a.contract or chain_spec.default_contract
                if not contract_addr_raw:
                    raise ValueError(
                        f"--contract 0x... is required for {chain_spec.name} "
                        f"(chain {chain_spec.chain_id})"
                    )
                contract_addr = normalize_evm_address(
                    contract_addr_raw, require_checksum_if_mixed=True
                )
                if (
                    chain_spec.chain_id != 31337
                    and contract_addr.lower() != SHARDBEE_ESCROW_CONTRACT_ADDRESS.lower()
                ):
                    raise ValueError(
                        f"non-canonical --contract {contract_addr} for {chain_spec.name} "
                        f"(chain {chain_spec.chain_id}); must equal canonical "
                        f"{SHARDBEE_ESCROW_CONTRACT_ADDRESS}"
                    )

                raw_verifiers = list(a.verifier or [])
                is_self_managed = bool(getattr(a, "self_managed", False)) or bool(raw_verifiers)
                wall_now = int(time.time())

                if not is_self_managed:
                    # Managed recipe bounty (D3): no local Nostr key, no local save, no sponsor cron.
                    custom_flags = [
                        flag
                        for flag, val in (
                            ("--amount", a.amount),
                            ("--max-slots", a.max_slots),
                            ("--epoch-length", a.epoch_length),
                            ("--duration-epochs", a.duration_epochs),
                            ("--start-at", a.start_at),
                            ("--k-blocks", a.k_blocks),
                            ("--deadline", a.deadline),
                            ("--claim-grace-days", a.claim_grace_days),
                            ("--threshold", a.threshold),
                        )
                        if val is not None
                    ]
                    if custom_flags:
                        raise ValueError(
                            f"custom-economics flag(s) {', '.join(custom_flags)} are not allowed "
                            "in managed mode; omit them to use the managed recipe, or pass "
                            "--self-managed or --verifier ..."
                        )
                    if chain_spec.testnet:
                        raise ValueError(
                            f"managed bounties require a canonical mainnet chain "
                            f"(base, arbitrum, polygon); got {chain_spec.name} — pass "
                            "--self-managed or --verifier ... for testnets/anvil"
                        )
                    stored_tor: bytes | None = extract_inline_torrent_bytes(body)
                    if stored_tor is None:
                        tf = body.get("torrent_file")
                        exp_sha = (
                            str(tf.get("sha256") or "").strip().lower()
                            if isinstance(tf, dict) and isinstance(tf.get("sha256"), str)
                            else ""
                        )
                        if len(exp_sha) != 64 or not all(c in "0123456789abcdef" for c in exp_sha):
                            raise ValueError(
                                "non-inline release is missing a valid torrent_file.sha256; "
                                "managed publisher cannot reconstruct this offer — pass "
                                "--self-managed or --verifier ..."
                            )
                        cat_url = str(
                            getattr(a, "catalog_url", None)
                            or os.environ.get("SHARDBEE_CATALOG_URL")
                            or DEFAULT_CATALOG_URL
                        ).strip()
                        from shardbee.donations.common import fetch_catalog_torrent_bytes

                        try:
                            fetched_tor = await fetch_catalog_torrent_bytes(
                                cat_url,
                                pubkey_hex=ev_m.pubkey,
                                repo=str(body.get("repo") or ""),
                                revision=str(body.get("revision") or ""),
                                expected_sha256=exp_sha,
                                allow_loopback=lb,
                            )
                        except (ValueError, safety.SSRFError, OSError) as exc:
                            raise ValueError(
                                f"non-inline release torrent could not be verified from catalog "
                                f"({cat_url}): {exc} — managed publisher cannot reconstruct this "
                                "offer; pass --self-managed or --verifier ..."
                            ) from exc
                        if fetched_tor is None:
                            raise ValueError(
                                f"non-inline release torrent (sha256={exp_sha}) is not available "
                                f"from catalog ({cat_url}); managed publisher cannot reconstruct "
                                "this offer — pass --self-managed or --verifier ..."
                            )
                        stored_tor = fetched_tor
                    elig = check_donation_eligibility(
                        body,
                        manifest_event_id=ev_m.id,
                        torrent_bytes=stored_tor,
                        manifest_pubkey=ev_m.pubkey,
                        trusted_crawlers=tc_set,
                    )
                    if not elig.eligible:
                        raise ValueError(
                            f"release is not eligible for managed bounties: {elig.reason}"
                        )
                    try:
                        pub_cfg = resolve_public_donation_config()
                    except PublicVerifierConfigError as exc:
                        raise ValueError(str(exc)) from exc
                    try:
                        quote = build_donation_offer_draft(
                            publisher_pubkey=pub_cfg.publisher_pubkey,
                            manifest_body=body,
                            manifest_event_id=ev_m.id,
                            sponsor_address=sponsor_addr,
                            chain_id=chain_spec.chain_id,
                            token=sym,
                            amount_or_atomic=str(a.budget),
                            start_at=wall_now,
                            verifiers=pub_cfg.offer_verifiers(),
                            threshold=pub_cfg.threshold,
                            contract=contract_addr,
                            torrent_bytes=stored_tor,
                            manifest_pubkey=ev_m.pubkey,
                            trusted_crawlers=tc_set,
                        )
                    except DonationRecipeError as exc:
                        raise ValueError(str(exc)) from exc

                    funding = _escrow_funding_instructions(quote.offer_body)
                    funding["approve_zero_calldata"] = quote.approve_zero_calldata
                    reclaim_cmd = (
                        f"shardbee bounty reclaim {quote.bounty_id_bytes32} "
                        f"--chain {quote.chain_slug} --rpc-url <RPC_URL>"
                    )
                    cast_reclaim = (
                        f"cast send {quote.contract} 'reclaim(bytes32)' "
                        f"{quote.bounty_id_bytes32} --rpc-url <RPC_URL>"
                    )
                    funding_wallet_warning = (
                        f"Fund createBounty() from --sponsor-address {sponsor_addr} "
                        "(on-chain bounty_id is bountyIdOf(msg.sender, salt); only this wallet "
                        "can reclaim unspent funds after claim_deadline)."
                    )
                    print(f"note: {funding_wallet_warning}", file=sys.stderr)
                    if quote.recipe.is_large_donation:
                        print(
                            f"note: this is a large donation (${quote.recipe.budget}) and "
                            "ShardBee is in beta.",
                            file=sys.stderr,
                        )
                    print(
                        f"note: managed bounty (2-of-3 ShardBee public verifiers; publisher "
                        f"{pub_cfg.publisher_npub}). Nothing saved or published locally — fund "
                        "on-chain and walk away.",
                        file=sys.stderr,
                    )
                    managed_out: dict[str, Any] = {
                        **quote.offer_body,
                        "managed": True,
                        "publication_status": "managed_unfunded",
                        "publisher_npub": pub_cfg.publisher_npub,
                        "publisher_pubkey": pub_cfg.publisher_pubkey,
                        "public_verifiers": [
                            {
                                "address": v.address,
                                "npub": v.npub,
                                "nostr_pubkey": v.nostr_pubkey,
                            }
                            for v in pub_cfg.verifiers
                        ],
                        "bounty_id_bytes32": quote.bounty_id_bytes32,
                        "salt": quote.salt,
                        "recipe": {
                            "version": quote.recipe.version,
                            "budget": quote.recipe.budget,
                            "amount_per_epoch": quote.recipe.amount_per_epoch,
                            "max_slots": quote.recipe.max_slots,
                            "duration_epochs": quote.recipe.duration_epochs,
                            "epoch_length_s": quote.recipe.epoch_length_s,
                            "claim_grace_days": quote.recipe.claim_grace_days,
                            "k_blocks": quote.recipe.k_blocks,
                            "challenge_deadline_s": quote.recipe.challenge_deadline_s,
                            "is_large_donation": quote.recipe.is_large_donation,
                        },
                        "funding_wallet_warning": funding_wallet_warning,
                        "funding": funding,
                        "reclaim_command": reclaim_cmd,
                        "reclaim_calldata": quote.reclaim_calldata,
                        "cast_reclaim": cast_reclaim,
                        "next_step": (
                            f"Submit approve + createBounty from {sponsor_addr}. "
                            "ShardBee's publisher will detect the confirmed transaction, "
                            "publish the offer, and manage slots automatically."
                        ),
                    }
                    _jprint(managed_out)
                    return 0

                # Self-managed mode (--self-managed or --verifier ...)
                kp = load_keypair(p)
                if a.amount is None:
                    raise ValueError("--amount is required when using --self-managed or --verifier")
                eff_max_slots = 10 if a.max_slots is None else int(a.max_slots)
                eff_epoch_length = 3600 if a.epoch_length is None else int(a.epoch_length)
                eff_duration_epochs = 24 if a.duration_epochs is None else int(a.duration_epochs)
                eff_deadline = BOUNTY_DEFAULT_DEADLINE_S if a.deadline is None else int(a.deadline)
                eff_k_blocks = BOUNTY_DEFAULT_K if a.k_blocks is None else int(a.k_blocks)
                grace_days = (
                    ESCROW_DEFAULT_GRACE_DAYS
                    if a.claim_grace_days is None
                    else int(a.claim_grace_days)
                )
                threshold = 1 if a.threshold is None else int(a.threshold)

                start_at = wall_now if a.start_at is None else int(a.start_at)
                last_ts = max(
                    (
                        e.created_at
                        for e in st.list_bounty_events(kind=KIND_BOUNTY_OFFER)
                        if e.pubkey == kp.pubkey_hex and e.created_at <= wall_now + 60
                    ),
                    default=0,
                )
                offer_ts = min(max(wall_now, last_ts + 1), wall_now + 60)
                m_dig = manifest_digest(body)
                end_at = start_at + eff_duration_epochs * eff_epoch_length

                if grace_days < 3:
                    raise ValueError("--claim-grace-days must be >= 3")
                claim_deadline = end_at + grace_days * 86400
                if claim_deadline > wall_now + ESCROW_MAX_CLAIM_WINDOW_SECONDS:
                    raise ValueError(
                        f"claim_deadline ({claim_deadline}) exceeds maximum escrow claim window "
                        f"({ESCROW_MAX_CLAIM_WINDOW_SECONDS}s from now)"
                    )

                if threshold < 1:
                    raise ValueError("--threshold must be >= 1")
                if eff_max_slots < 1 or eff_duration_epochs < 1 or eff_epoch_length < 1:
                    raise ValueError(
                        "--max-slots, --duration-epochs, and --epoch-length must be >= 1"
                    )
                dec_lim = token_decimals_for(chain_spec.chain_id, token_addr, eff_asset)
                budget_atomic = parse_decimal_to_atomic(str(a.budget), dec_lim)
                per_epoch_atomic = parse_decimal_to_atomic(str(a.amount), dec_lim)
                req_atomic = eff_max_slots * eff_duration_epochs * per_epoch_atomic
                if budget_atomic < req_atomic:
                    raise ValueError(
                        "evm_escrow_v1 requires full max-exposure budget >= "
                        f"{format_atomic_amount(req_atomic, dec_lim)} "
                        f"(got {format_atomic_amount(budget_atomic, dec_lim)})"
                    )

                use_self_verifier = not raw_verifiers or any(
                    v.strip().lower() == "self" for v in raw_verifiers
                )
                if use_self_verifier and len(raw_verifiers) > 1:
                    raise ValueError(
                        "--verifier self cannot be combined with additional --verifier flags"
                    )

                default_verifier_used = False
                verifier_key_generated = False
                v_key_path: Path | None = None
                verifier_addr: str | None = None
                pending_new_v_pk: bytes | None = None
                if not use_self_verifier:
                    bare_count = sum(1 for v in raw_verifiers if ":" not in v.strip())
                    if bare_count > 1:
                        raise ValueError(
                            "multiple bare --verifier 0x... arguments all bind to the sponsor "
                            "npub; pass distinct 0x...:<npub> bindings for each verifier"
                        )
                    verifiers_cfg = [_parse_verifier_arg(v, kp.pubkey_hex) for v in raw_verifiers]
                    if len({v["nostr_pubkey"] for v in verifiers_cfg}) != len(verifiers_cfg):
                        raise ValueError(
                            "duplicate verifier Nostr pubkey; pass distinct 0x...:<npub> bindings "
                            "for each verifier"
                        )
                else:
                    if threshold > 1:
                        raise ValueError(
                            "--threshold > 1 requires explicit --verifier 0x...[:<npub>] flags "
                            "(self-verifier is 1-of-1)"
                        )
                    v_key_path = _escrow.verifier_key_path(p.config_dir)
                    if os.path.lexists(v_key_path):
                        if not v_key_path.is_file():
                            raise ValueError(
                                f"existing verifier EVM key path {v_key_path} is not a regular "
                                "file; refusing to overwrite"
                            )
                        v_pk = _escrow.load_verifier_privkey(p.config_dir)
                        verifier_key_generated = False
                    else:
                        v_pk = _escrow.generate_evm_privkey()
                        pending_new_v_pk = v_pk
                        verifier_key_generated = True
                    verifier_addr = _escrow.evm_address_from_privkey(v_pk)
                    verifiers_cfg = [{"address": verifier_addr, "nostr_pubkey": kp.pubkey_hex}]
                    default_verifier_used = True

                offer_ev = build_bounty_offer(
                    kp,
                    manifest_dig=m_dig,
                    btmh=m_btmh,
                    revision=body["revision"],
                    chain_asset=eff_asset,
                    amount_per_epoch=a.amount,
                    max_slots=eff_max_slots,
                    budget=a.budget,
                    epoch_length_s=eff_epoch_length,
                    challenge_deadline_s=eff_deadline,
                    k_blocks=eff_k_blocks,
                    start_at=start_at,
                    end_at=end_at,
                    repo=body["repo"],
                    manifest_event_id=ev_m.id,
                    settlement={
                        "mode": ESCROW_MODE_EVM_V1,
                        "chain_id": chain_spec.chain_id,
                        "contract": contract_addr,
                        "token": token_addr,
                        "sponsor_address": sponsor_addr,
                        "verifiers": verifiers_cfg,
                        "threshold": threshold,
                        "claim_deadline": claim_deadline,
                    },
                    created_at=offer_ts,
                )
                offer = verify_bounty_offer(offer_ev)
                if pending_new_v_pk is not None:
                    v_key_path = _escrow.save_verifier_privkey(
                        p.config_dir, pending_new_v_pk, force=False
                    )
                st.save_bounty_manifest(m_dig, m_btmh, ev_m, body)
                st.upsert_bounty_event(offer_ev, offer["bounty_id"])
                funding = _escrow_funding_instructions(offer)
                funding_wallet_warning = (
                    f"Fund createBounty() from --sponsor-address {sponsor_addr} "
                    "(on-chain bounty_id is bountyIdOf(msg.sender, salt); funding from a "
                    "different wallet will fail `shardbee bounty publish` verification)."
                )
                verifier_reminder: str | None = None
                print(f"note: {funding_wallet_warning}", file=sys.stderr)
                if default_verifier_used and verifier_addr is not None and v_key_path is not None:
                    verifier_reminder = (
                        f"Self-managed 1-of-1 verifier enabled ({verifier_addr}, key: "
                        f"{v_key_path}). Run `shardbee bounty verify {offer['bounty_id']}` "
                        "every epoch (e.g. via cron) to issue 33013 vouchers; copy "
                        f"{v_key_path} if verify runs elsewhere; never run "
                        "`shardbee escrow keygen --force` while a bounty is live."
                    )
                    key_action = "generated" if verifier_key_generated else "loaded"
                    print(
                        f"note: default_verifier_used=true "
                        f"verifier_key_generated={str(verifier_key_generated).lower()} "
                        f"verifier_address={verifier_addr} verifier_key_path={v_key_path} "
                        f"({key_action})",
                        file=sys.stderr,
                    )
                    print(f"note: {verifier_reminder}", file=sys.stderr)
                create_out: dict[str, Any] = {
                    **offer,
                    "managed": False,
                    "event_id": offer_ev.id,
                    "publication_status": "saved_locally_unfunded",
                    "default_verifier_used": default_verifier_used,
                    "verifier_key_generated": verifier_key_generated,
                    "verifier_key_path": str(v_key_path) if v_key_path is not None else None,
                    "verifier_address": verifier_addr,
                    "funding_wallet_warning": funding_wallet_warning,
                    "funding": funding,
                    "next_step": (
                        f"Fund on-chain from {sponsor_addr}, then publish: "
                        f"shardbee bounty publish {offer['bounty_id']} --rpc-url <RPC_URL>"
                    ),
                }
                if verifier_reminder is not None:
                    create_out["verifier_reminder"] = verifier_reminder
                _jprint(create_out)
                return 0

            if a.bounty_cmd == "publish":
                kp = load_keypair(p)
                if not relays:
                    print("error: --relay required to retry bounty publication", file=sys.stderr)
                    return 1
                evs = [
                    e
                    for k in (KIND_BOUNTY_OFFER, KIND_BOUNTY_ACCEPT)
                    for e in st.list_bounty_events(bounty_id=a.bounty_id, kind=k)
                    if e.pubkey == kp.pubkey_hex and (not a.event_id or e.id == a.event_id)
                ]
                if not evs:
                    print(
                        f"error: no locally saved offer/accept events found for {a.bounty_id}",
                        file=sys.stderr,
                    )
                    return 1
                # D5/D6/D7: refuse legacy/non-canonical offers and ALWAYS verify on-chain escrow funding!
                for ev_cand in evs:
                    if ev_cand.kind == KIND_BOUNTY_OFFER:
                        off_b = verify_bounty_offer(ev_cand, expected_pubkey=kp.pubkey_hex)
                        _validate_escrow_offer(off_b)
                        ok_ds, reason_ds = _offer_eligible_in_store(
                            st, off_b, trusted_crawlers=tc_set
                        )
                        if not ok_ds:
                            print(f"error: {reason_ds}", file=sys.stderr)
                            return 1
                        rpc_url = getattr(a, "rpc_url", None)
                        if not rpc_url:
                            print(
                                "error: --rpc-url is required to verify on-chain escrow funding "
                                "before publishing",
                                file=sys.stderr,
                            )
                            return 1
                        try:
                            await _verify_offer_funded_onchain(off_b, rpc_url, allow_loopback=lb)
                        except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                            print(
                                f"error: on-chain escrow funding check failed: {exc}",
                                file=sys.stderr,
                            )
                            return 1
                    elif ev_cand.kind == KIND_BOUNTY_ACCEPT:
                        _, acc_off = _require_offer(st, a.bounty_id)
                        ok_ds, reason_ds = _offer_eligible_in_store(
                            st, acc_off, trusted_crawlers=tc_set
                        )
                        if not ok_ds:
                            print(f"error: {reason_ds}", file=sys.stderr)
                            return 1
                acked = await _pub_bounty(relays, evs, allow_loopback=lb)
                pub_ids = [e.id for e in evs if acked.get(e.id)]
                pend_ids = [e.id for e in evs if not acked.get(e.id)]
                _jprint({"bounty_id": a.bounty_id, "published": pub_ids, "pending": pend_ids})
                return 0 if not pend_ids else 1

            if a.bounty_cmd == "list":
                await _sync_bounty(st, relays, [KIND_BOUNTY_OFFER], allow_loopback=lb)
                return _jprint(
                    [
                        body
                        for _, body in _verified_bounty(st, KIND_BOUNTY_OFFER, verify_bounty_offer)
                        if _is_supported_escrow_offer(body)
                        and _offer_eligible_in_store(
                            st, body, trusted_crawlers=tc_set, require_manifest=False
                        )[0]
                    ]
                )

            if a.bounty_cmd == "suggest":
                of_client = OpenFaceClient(
                    a.of_api,
                    allow_loopback=lb,
                    cache_dir=p.data_dir / "cache" / "openface",
                )
                entries = await asyncio.to_thread(of_client.fetch_endangered, limit=a.limit)
                by_btmh: dict[str, str] = {}
                by_hf: dict[tuple[str, str], str] = {}
                for _, mbody in st.list_manifests_by_hf_or_repo():
                    if is_ext_btv1_manifest(mbody):
                        continue
                    m_btmh = primary_torrent_entry(mbody).get("btmh", "")
                    if len(m_btmh) != 64:
                        continue
                    by_btmh.setdefault(m_btmh, m_btmh)
                    if isinstance(hf := mbody.get("hf_origin"), dict) and isinstance(
                        hf.get("repo"), str
                    ):
                        by_hf.setdefault(
                            (hf["repo"].lower(), str(hf.get("commit", "")).lower()), m_btmh
                        )
                latest_offers: dict[tuple[str, str], tuple[int, str, dict[str, Any]]] = {}

                def _merge_offer(ev: Any, ob: dict[str, Any]) -> None:
                    if not _is_supported_escrow_offer(ob):
                        return
                    key = (ev.pubkey, ob["bounty_id"])
                    cur = latest_offers.get(key)
                    if (
                        cur is None
                        or ev.created_at > cur[0]
                        or (ev.created_at == cur[0] and ev.id < cur[1])
                    ):
                        latest_offers[key] = (ev.created_at, ev.id, ob)

                for ev, ob in _verified_bounty(st, KIND_BOUNTY_OFFER, verify_bounty_offer):
                    _merge_offer(ev, ob)
                if relays:
                    async with RelayPool(relays, timeout=5.0, allow_loopback=lb) as rp:
                        for ev in await rp.query(
                            [{"kinds": [KIND_BOUNTY_OFFER], "#t": [NOSTR_BOUNTY_TAG]}]
                        ):
                            with contextlib.suppress(BountyEventError, ValueError):
                                _merge_offer(ev, verify_bounty_offer(ev))
                now_s = int(time.time())
                active_by_btmh: dict[str, list[str]] = {}
                for _, _, ob in latest_offers.values():
                    if ob.get("status") == "active" and int(ob.get("end_at", 0)) > now_s:
                        bids = active_by_btmh.setdefault(ob["btmh"], [])
                        if ob["bounty_id"] not in bids:
                            bids.append(ob["bounty_id"])
                out_items = []
                for e in entries:
                    loc_btmh = by_btmh.get(e.infohash_v2) or by_hf.get(
                        (e.repo_id.lower(), e.revision.lower())
                    )
                    bids = list(active_by_btmh.get(e.infohash_v2, ()))
                    out_items.append(
                        {
                            "repo_id": e.repo_id,
                            "revision": e.revision,
                            "btmh": e.infohash_v2,
                            "btih": e.infohash_v1,
                            "total_size_bytes": e.total_size_bytes,
                            "seeder_count": e.seeder_count,
                            "tracker_seeders": e.tracker_seeders,
                            "health": e.health,
                            "security_status": e.security_status,
                            "license_hint": e.license,
                            "local_manifest": loc_btmh is not None,
                            "local_manifest_btmh": loc_btmh,
                            "active_bounties": bids,
                            "has_active_bounty": bool(bids),
                        }
                    )
                return _jprint(out_items)

            if a.bounty_cmd in ("enroll", "enrol"):
                kp = load_keypair(p)
                await _sync_bounty(
                    st,
                    relays,
                    [KIND_BOUNTY_OFFER],
                    bounty_id=a.bounty_id,
                    extra_filter={"#d": [a.bounty_id]},
                    allow_loopback=lb,
                    use_bounty_tag=False,
                )
                off_ev, offer = _require_offer(
                    st, a.bounty_id, _parse_sponsor_pk(getattr(a, "sponsor", None))
                )
                ok_ds, reason_ds = _offer_eligible_in_store(
                    st, offer, trusted_crawlers=tc_set, require_manifest=False
                )
                if not ok_ds:
                    print(f"error: {reason_ds}", file=sys.stderr)
                    return 1
                payout_addr_arg = a.payout_address
                if (esc_e := get_offer_settlement(offer)) is not None:
                    try:
                        payout_addr_arg = normalize_evm_address(
                            a.payout_address, require_checksum_if_mixed=True
                        )
                    except ValueError as exc:
                        print(f"error: invalid EVM payout_address: {exc}", file=sys.stderr)
                        return 1
                    if is_zero_address(payout_addr_arg):
                        print(
                            "error: escrow payout_address must not be the zero address",
                            file=sys.stderr,
                        )
                        return 1
                    if payout_addr_arg.lower() == str(esc_e["contract"]).lower():
                        print(
                            "error: escrow payout_address must not equal the escrow contract address",
                            file=sys.stderr,
                        )
                        return 1
                # N9: validate Accept (endpoint, payout_address) and offer term BEFORE mutating daemon pin or peer_id!
                acc_ev = build_bounty_accept(
                    kp,
                    bounty_id=offer["bounty_id"],
                    sponsor_pubkey=off_ev.pubkey,
                    btmh=offer["btmh"],
                    endpoint=a.endpoint,
                    payout_address=payout_addr_arg,
                    chain_asset=offer["chain_asset"],
                )
                if offer["status"] != "active" or int(offer["end_at"]) <= int(time.time()):
                    print("error: bounty offer is not active or has already ended", file=sys.stderr)
                    return 1
                escrow_verified = False
                if is_escrow_offer(offer):
                    rpc_url = getattr(a, "rpc_url", None)
                    if rpc_url:
                        try:
                            await _verify_offer_funded_onchain(
                                offer, rpc_url, allow_loopback=lb, require_remaining=True
                            )
                            escrow_verified = True
                        except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                            print(
                                f"error: on-chain escrow verification failed before enrollment: {exc}",
                                file=sys.stderr,
                            )
                            return 1
                    else:
                        print(
                            "warning: enrolling in evm_escrow_v1 bounty without --rpc-url on-chain funding check; "
                            f"verify funding with: shardbee escrow status {offer['bounty_id']} --rpc-url <RPC_URL>",
                            file=sys.stderr,
                        )
                    # Pin verified immutable escrow offer terms locally!
                    st.upsert_bounty_event(off_ev, offer["bounty_id"])
                try:
                    st_c, data_c = ControlClient.from_paths(p).call(
                        "POST",
                        "/v1/bounties/enrol",
                        {
                            "bounty_id": offer["bounty_id"],
                            "btmh": offer["btmh"],
                            "pubkey": kp.pubkey_hex,
                            "end_at": int(offer["end_at"]),
                        },
                        check=False,
                        timeout=None,
                    )
                except OSError as exc:
                    print(
                        f"error: running ShardBee daemon required for bounty enrollment ({exc})",
                        file=sys.stderr,
                    )
                    return 1
                if st_c != 200:
                    print(
                        f"error: {data_c.get('error', 'bounty enrollment refused by daemon')}",
                        file=sys.stderr,
                    )
                    return 1
                st.upsert_bounty_event(acc_ev, offer["bounty_id"])
                acked = await _pub_bounty(relays, [acc_ev], allow_loopback=lb)
                pub_st, rc = _pub_report(relays, acked, acc_ev.id, offer["bounty_id"])
                enrol_out: dict[str, Any] = {
                    "event_id": acc_ev.id,
                    "pinned": True,
                    "publication_status": pub_st,
                    **verify_bounty_accept(acc_ev, chain_asset=offer["chain_asset"]),
                }
                if is_escrow_offer(offer):
                    enrol_out["escrow_verified_onchain"] = escrow_verified
                _jprint(enrol_out)
                return rc

            if a.bounty_cmd == "serve":
                if getattr(a, "serve_all", False):
                    if a.bounty_id:
                        print(
                            "error: cannot specify both bounty_id and --all",
                            file=sys.stderr,
                        )
                        return 1
                    return await _serve_all_bounties(a, st, p, relays, lb)
                if getattr(a, "auto_enrol", False):
                    print("error: --auto-enroll requires --all", file=sys.stderr)
                    return 1
                if not a.bounty_id:
                    print("error: provide a bounty_id or pass --all", file=sys.stderr)
                    return 1
                kp = load_keypair(p)
                sp_pk = _parse_sponsor_pk(getattr(a, "sponsor", None))
                if relays and not _verified_bounty(
                    st,
                    KIND_BOUNTY_OFFER,
                    verify_bounty_offer,
                    bounty_id=a.bounty_id,
                    expected_pk=sp_pk,
                ):
                    async with RelayPool(relays, timeout=2.0, allow_loopback=lb) as opool:
                        await _sync_bounty(
                            st,
                            relays,
                            [KIND_BOUNTY_OFFER],
                            bounty_id=a.bounty_id,
                            extra_filter={"#d": [a.bounty_id]},
                            allow_loopback=lb,
                            pool=opool,
                            use_bounty_tag=False,
                        )
                off_ev, offer = _require_offer(st, a.bounty_id, sp_pk)

                serve_t = min(2.0, max(0.5, float(offer["challenge_deadline_s"]) / 2.0))

                async def _check_escrow_slot_binding(
                    r_list: Sequence[str], *, pool: RelayPool | None = None
                ) -> str | None:
                    if not is_escrow_offer(offer):
                        return None
                    local_accepts = _verified_bounty(
                        st,
                        KIND_BOUNTY_ACCEPT,
                        lambda e, expected_pubkey=None: verify_bounty_accept(
                            e, chain_asset=offer["chain_asset"], expected_pubkey=expected_pubkey
                        ),
                        bounty_id=a.bounty_id,
                        expected_pk=kp.pubkey_hex,
                    )
                    if not local_accepts and r_list:
                        await _sync_bounty(
                            st,
                            r_list,
                            [KIND_BOUNTY_ACCEPT],
                            bounty_id=a.bounty_id,
                            extra_filter={"authors": [kp.pubkey_hex]},
                            allow_loopback=lb,
                            use_bounty_tag=True,
                            timeout=serve_t,
                            pool=pool,
                        )
                        local_accepts = _verified_bounty(
                            st,
                            KIND_BOUNTY_ACCEPT,
                            lambda e, expected_pubkey=None: verify_bounty_accept(
                                e,
                                chain_asset=offer["chain_asset"],
                                expected_pubkey=expected_pubkey,
                            ),
                            bounty_id=a.bounty_id,
                            expected_pk=kp.pubkey_hex,
                        )
                    if not local_accepts:
                        return (
                            f"error: no enrolled Kind 33006 accept found for this seeder on "
                            f"escrow bounty {a.bounty_id}; enroll before serving"
                        )
                    if r_list:
                        await _sync_bounty(
                            st,
                            r_list,
                            [KIND_BOUNTY_SLOT],
                            bounty_id=a.bounty_id,
                            extra_filter={"authors": [off_ev.pubkey], "#p": [kp.pubkey_hex]},
                            allow_loopback=lb,
                            page=True,
                            use_bounty_tag=True,
                            timeout=serve_t,
                            pool=pool,
                        )
                    local_acc_by_id = {e.id: d for e, d in local_accepts}
                    fallback_payout = str(local_accepts[0][1]["payout_address"])
                    for _, sl_d in _verified_bounty(
                        st,
                        KIND_BOUNTY_SLOT,
                        lambda e, expected_pubkey=None: verify_slot_assignment(
                            e, expected_pubkey=expected_pubkey, offer=offer
                        ),
                        bounty_id=a.bounty_id,
                        expected_pk=off_ev.pubkey,
                    ):
                        if sl_d.get("seeder_pubkey") != kp.pubkey_hex:
                            continue
                        expected_addr = str(
                            local_acc_by_id.get(sl_d["accept_event_id"], {}).get("payout_address")
                            or fallback_payout
                        )
                        slot_addr = str(sl_d.get("payout_address") or "")
                        if slot_addr.lower() != expected_addr.lower():
                            return (
                                f"error: sponsor slot payout_address ({slot_addr}) does not match "
                                f"enrolled payout_address ({expected_addr}); refusing to serve"
                            )
                    return None

                if (bind_err := await _check_escrow_slot_binding(relays)) is not None:
                    print(bind_err, file=sys.stderr)
                    return 1
                body, meta = await _load_manifest_and_meta(
                    st, offer, paths=p, relays=relays, allow_loopback=lb, trusted_crawlers=tc_set
                )
                se = st.get_seeding_entry(offer["btmh"])
                if not a.data_dir and st.has_adopted_partial(offer["btmh"]):
                    print(
                        "error: partial adopted releases are not eligible for bounty serve; full safe manifest coverage is required",
                        file=sys.stderr,
                    )
                    return 1
                data_dir = (
                    Path(a.data_dir)
                    if a.data_dir
                    else (Path(se["save_path"]) if se else p.torrents_dir / offer["btmh"])
                )

                def _check_cov(inv_arg: Any = None) -> Any:
                    return asyncio.to_thread(
                        verify_full_safe_coverage,
                        data_dir,
                        meta,
                        body,
                        allow_symlinks=True,
                        check_sha256=True,
                        inventory=inv_arg,
                    )

                try:
                    verified_inv = await _check_cov()
                except ProofError as exc:
                    print(
                        f"error: full safe manifest coverage required to serve bounty {a.bounty_id}: {exc}",
                        file=sys.stderr,
                    )
                    return 1
                pending_resps = {
                    d["challenge_event_id"]: e
                    for e, d in _verified_bounty(
                        st,
                        KIND_BOUNTY_RESPONSE,
                        verify_response,
                        bounty_id=a.bounty_id,
                        expected_pk=kp.pubkey_hex,
                    )
                }
                delivered: set[str] = set()
                answered: list[dict[str, str]] = []
                deadline_m = time.monotonic() + a.max_seconds if a.max_seconds > 0 else float("inf")

                allowed_challengers = {off_ev.pubkey}
                if (esc_s := get_offer_settlement(offer)) is not None:
                    allowed_challengers.update(str(v["nostr_pubkey"]) for v in esc_s["verifiers"])
                allowed_challengers_list = sorted(allowed_challengers)
                verified_ch_cache: dict[str, tuple[Event, dict[str, Any]] | None] = {}
                serve_abort_errors: list[str] = []

                async def _serve_one(u: str | None) -> None:
                    inv = dict(verified_inv)
                    async with contextlib.AsyncExitStack() as stack:
                        rp = (
                            await stack.enter_async_context(
                                RelayPool(
                                    [u],
                                    timeout=serve_t,
                                    allow_loopback=lb,
                                    max_msg_size=524_288,
                                    max_events_per_query=500,
                                    max_bytes_per_query=16 * 1024 * 1024,
                                )
                            )
                            if u is not None
                            else None
                        )
                        r_list = [u] if u is not None else ()
                        while True:
                            rem = deadline_m - time.monotonic()
                            if rp is not None and deadline_m < float("inf"):
                                rp.timeout = min(serve_t, max(0.2, rem))
                            if is_escrow_offer(offer):
                                if (
                                    loop_err := await _check_escrow_slot_binding(r_list, pool=rp)
                                ) is not None:
                                    serve_abort_errors.append(loop_err)
                                    print(loop_err, file=sys.stderr)
                                    break
                            await _sync_bounty(
                                st,
                                r_list,
                                [KIND_BOUNTY_CHALLENGE],
                                bounty_id=a.bounty_id,
                                allow_loopback=lb,
                                extra_filter={
                                    "#p": [kp.pubkey_hex],
                                    "authors": allowed_challengers_list,
                                },
                                pool=rp,
                            )
                            cur_t = time.time() if a.now is None else float(a.now)
                            for raw_ch_ev in st.list_bounty_events(
                                bounty_id=a.bounty_id, kind=KIND_BOUNTY_CHALLENGE
                            ):
                                if (
                                    raw_ch_ev.pubkey not in allowed_challengers
                                    or raw_ch_ev.id in delivered
                                ):
                                    continue
                                if raw_ch_ev.id not in verified_ch_cache:
                                    try:
                                        verified_ch_cache[raw_ch_ev.id] = (
                                            raw_ch_ev,
                                            verify_challenge(
                                                raw_ch_ev, expected_pubkey=raw_ch_ev.pubkey
                                            ),
                                        )
                                    except BountyEventError:
                                        verified_ch_cache[raw_ch_ev.id] = None
                                cached_ch = verified_ch_cache[raw_ch_ev.id]
                                if cached_ch is None:
                                    continue
                                ch_ev, ch = cached_ch
                                if (
                                    ch["seeder_pubkey"] != kp.pubkey_hex
                                    or cur_t > ch["deadline_at"] + 30
                                ):
                                    continue
                                if not a.data_dir and st.has_adopted_partial(offer["btmh"]):
                                    delivered.add(ch_ev.id)
                                    continue
                                try:
                                    if (resp_ev := pending_resps.get(ch_ev.id)) is not None:
                                        await _check_cov(inv)
                                    else:
                                        resp_ev = await asyncio.to_thread(
                                            answer_challenge,
                                            kp,
                                            ch_ev,
                                            sponsor_pubkey=ch_ev.pubkey,
                                            meta=meta,
                                            manifest_body=body,
                                            data_dir=data_dir,
                                            peer_id=derive_peer_id(kp.pubkey_hex),
                                            now=int(cur_t),
                                            verified_inventory=inv,
                                            expected_k=int(offer["k_blocks"]),
                                        )
                                        st.upsert_bounty_event(resp_ev, a.bounty_id)
                                        pending_resps[ch_ev.id] = resp_ev
                                except ProofError as exc:
                                    print(
                                        f"warning: skipping challenge {ch['challenge_id']}: {exc}",
                                        file=sys.stderr,
                                    )
                                    pending_resps.pop(ch_ev.id, None)
                                    delivered.add(ch_ev.id)
                                    continue
                                pub_to = (
                                    min(serve_t, max(0.2, deadline_m - time.monotonic()))
                                    if deadline_m < float("inf")
                                    else serve_t
                                )
                                acked = await _pub_bounty(
                                    r_list, [resp_ev], allow_loopback=lb, pool=rp, timeout=pub_to
                                )
                                if acked.get(resp_ev.id) and ch_ev.id not in delivered:
                                    delivered.add(ch_ev.id)
                                    pending_resps.pop(ch_ev.id, None)
                                    answered.append(
                                        {
                                            "challenge_id": ch["challenge_id"],
                                            "response_event_id": resp_ev.id,
                                        }
                                    )
                            if not a.watch or time.monotonic() >= deadline_m:
                                break
                            await asyncio.sleep(
                                min(a.poll_interval, max(0.02, deadline_m - time.monotonic()))
                            )

                await asyncio.gather(*(_serve_one(u) for u in (relays or (None,))))
                if serve_abort_errors:
                    return 1
                return _jprint({"bounty_id": a.bounty_id, "answered": answered})

            if a.bounty_cmd == "verify":
                kp, run_start = load_keypair(p), time.time()
                sponsor_pk = _parse_sponsor_pk(getattr(a, "sponsor", None)) or kp.pubkey_hex
                local_off = _verified_bounty(
                    st,
                    KIND_BOUNTY_OFFER,
                    verify_bounty_offer,
                    bounty_id=a.bounty_id,
                    expected_pk=sponsor_pk,
                )
                if local_off:
                    off_ev, offer = local_off[0]
                    _validate_escrow_offer(offer)
                    sync_tasks = [
                        _sync_bounty(
                            st,
                            relays,
                            [KIND_BOUNTY_OFFER],
                            bounty_id=a.bounty_id,
                            extra_filter={"authors": [sponsor_pk], "#d": [a.bounty_id]},
                            allow_loopback=lb,
                            timeout=2.5,
                            use_bounty_tag=False,
                        )
                    ]
                else:
                    await _sync_bounty(
                        st,
                        relays,
                        [KIND_BOUNTY_OFFER],
                        bounty_id=a.bounty_id,
                        extra_filter={"authors": [sponsor_pk], "#d": [a.bounty_id]},
                        allow_loopback=lb,
                        timeout=2.5,
                        use_bounty_tag=False,
                    )
                    off_ev, offer = _require_offer(st, a.bounty_id, sponsor_pk)
                    sync_tasks = []

                if is_escrow_offer(offer):
                    esc_sync_st: dict[str, Any] = {}
                    try:
                        sync_results = await asyncio.gather(
                            *sync_tasks,
                            _sync_bounty(
                                st,
                                relays,
                                [
                                    KIND_BOUNTY_ACCEPT,
                                    KIND_BOUNTY_SLOT,
                                    KIND_BOUNTY_CHALLENGE,
                                    KIND_BOUNTY_VOUCHER,
                                ],
                                bounty_id=a.bounty_id,
                                allow_loopback=lb,
                                page=True,
                                status_out=esc_sync_st,
                                timeout=2.5,
                            ),
                            _sync_bounty(
                                st,
                                relays,
                                [KIND_BOUNTY_VOUCHER],
                                bounty_id=a.bounty_id,
                                extra_filter={"authors": [kp.pubkey_hex]},
                                allow_loopback=lb,
                                page=True,
                                timeout=2.5,
                            ),
                        )
                    except RuntimeError as exc:
                        print(f"Hold: {exc}", file=sys.stderr)
                        return 1
                    synced_slot_ids = {
                        ev_s.id
                        for batch_evs in sync_results
                        if isinstance(batch_evs, list)
                        for ev_s in batch_evs
                        if ev_s.kind == KIND_BOUNTY_SLOT
                    }
                    off_ev, offer = _require_offer(st, a.bounty_id, sponsor_pk)
                    esc = get_offer_settlement(offer)
                    assert esc is not None
                    is_sponsor = kp.pubkey_hex == sponsor_pk
                    is_verifier = any(
                        str(v["nostr_pubkey"]) == kp.pubkey_hex for v in esc["verifiers"]
                    )
                    if getattr(a, "assign_slots_only", False) and not is_sponsor:
                        print(
                            f"error: --assign-slots-only requires the bounty sponsor key (got {kp.npub})",
                            file=sys.stderr,
                        )
                        return 1
                    assign_only = bool(getattr(a, "assign_slots_only", False)) or (
                        is_sponsor and not is_verifier
                    )
                    if not assign_only and not is_verifier:
                        print(
                            f"error: key {kp.npub} is not an authorized verifier for escrow bounty {a.bounty_id}",
                            file=sys.stderr,
                        )
                        return 1
                    verifier_evm_pk = (
                        None if assign_only else _escrow.load_verifier_privkey(p.config_dir)
                    )
                    body, meta = await _load_manifest_and_meta(
                        st,
                        offer,
                        paths=p,
                        relays=relays,
                        allow_loopback=lb,
                        trusted_crawlers=tc_set,
                    )
                    now = int(time.time()) if a.now is None else int(a.now)
                    with PaymentLedger(p.ledger_path) as led:
                        coord = BountyCoordinator(
                            kp,
                            off_ev,
                            meta=meta,
                            manifest_body=body,
                            allow_loopback=lb,
                            ledger=led,
                            signer_key=kp,
                            sponsor_pubkey=sponsor_pk,
                            verifier_evm_privkey=verifier_evm_pk,
                        )
                        if is_verifier and not assign_only:
                            own_vouchers: list[
                                tuple[int, int, int, str, Event, dict[str, Any]]
                            ] = []
                            for ev_v in st.list_bounty_events(
                                bounty_id=a.bounty_id, kind=KIND_BOUNTY_VOUCHER
                            ):
                                if ev_v.pubkey != kp.pubkey_hex:
                                    continue
                                try:
                                    vb = verify_bounty_voucher(
                                        ev_v,
                                        expected_pubkey=kp.pubkey_hex,
                                        offer=offer,
                                        sponsor_pubkey=sponsor_pk,
                                    )
                                except BountyEventError:
                                    continue
                                own_vouchers.append(
                                    (
                                        int(vb["cumulative_amount"]),
                                        int(vb["through_epoch"]),
                                        int(ev_v.created_at),
                                        ev_v.id,
                                        ev_v,
                                        vb,
                                    )
                                )
                            own_vouchers.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
                            hydrated_any = False
                            for cum_i, ep_i, _, _, ev_v, vb in own_vouchers:
                                if led.import_escrow_voucher(
                                    bounty_id=a.bounty_id,
                                    epoch=ep_i,
                                    seeder_pubkey=str(vb["seeder_pubkey"]),
                                    seeder_evm=str(vb["seeder"]),
                                    cumulative_atomic=cum_i,
                                    voucher_event_id=ev_v.id,
                                    voucher_json=json.dumps(ev_v.to_dict()),
                                    created_at=float(ev_v.created_at),
                                ):
                                    hydrated_any = True
                            if hydrated_any:
                                coord.refresh_escrow_state()
                        epoch = (
                            coord.epoch_for_time(now)
                            if a.epoch is None
                            else coord.valid_epoch(int(a.epoch))
                        )
                        acc_events_all = list(
                            reversed(
                                st.list_bounty_events(
                                    bounty_id=a.bounty_id, kind=KIND_BOUNTY_ACCEPT
                                )
                            )
                        )
                        acc_by_id = {e.id: e for e in acc_events_all}
                        acc_by_pk = {e.pubkey: e for e in acc_events_all}
                        for slot_ev, sl_d in _verified_bounty(
                            st,
                            KIND_BOUNTY_SLOT,
                            lambda e, expected_pubkey=None: verify_slot_assignment(
                                e, expected_pubkey=expected_pubkey, offer=offer
                            ),
                            bounty_id=a.bounty_id,
                            expected_pk=sponsor_pk,
                        ):
                            with contextlib.suppress(Exception):
                                coord.restore_slot(
                                    slot_ev,
                                    acc_by_id.get(sl_d["accept_event_id"])
                                    or acc_by_pk.get(sl_d["seeder_pubkey"]),
                                    epoch=epoch,
                                    slot_published=(
                                        (not is_sponsor) or (slot_ev.id in synced_slot_ids)
                                    ),
                                )
                        newly_enrolled_spks: set[str] = set()
                        slots_revoked: list[str] = []
                        if is_sponsor:
                            newly_enrolled_spks = await _enrol_reachable_accepts(
                                st,
                                led,
                                coord,
                                acc_events_all,
                                offer=offer,
                                epoch=epoch,
                                allow_loopback=lb,
                            )
                            esc_sync_clean = (not relays) or (
                                esc_sync_st.get("complete_relays", 0) > 0
                                and not esc_sync_st.get("truncated", False)
                            )
                            if assign_only and esc_sync_clean:
                                slots_revoked = await _reconcile_assign_only_escrow_slots(
                                    st,
                                    led,
                                    coord,
                                    offer=offer,
                                    esc=esc,
                                    epoch=epoch,
                                    now=now,
                                    allow_loopback=lb,
                                    skip_spks=newly_enrolled_spks,
                                )
                        out_slot_ids: list[str] = []
                        slots_published: list[str] = []
                        slots_pending: list[str] = []
                        if is_sponsor:
                            (
                                out_slot_ids,
                                slots_published,
                                slots_pending,
                            ) = await _flush_unpublished_slots(
                                st, led, relays, bounty_id=a.bounty_id, allow_loopback=lb
                            )
                        if relays and slots_pending:
                            print(
                                f"error: failed to get relay acknowledgement for {len(slots_pending)} "
                                f"slot assignment(s): {', '.join(slots_pending)}",
                                file=sys.stderr,
                            )
                        if assign_only:
                            _jprint(
                                {
                                    "bounty_id": a.bounty_id,
                                    "mode": ESCROW_MODE_EVM_V1,
                                    "assign_slots_only": True,
                                    "epoch": epoch,
                                    "slots": len(coord.slots),
                                    "slot_events": out_slot_ids,
                                    "slots_published": slots_published,
                                    "slots_pending": slots_pending,
                                    "slots_revoked": slots_revoked,
                                }
                            )
                            return 1 if (relays and slots_pending) else 0
                        if relays and slots_pending:
                            return 1
                        req_layer_files = manifest_piece_layer_files(meta, body)
                        if any(tf.pieces_root not in meta.piece_layers for tf in req_layer_files):
                            for sl_h in coord.slots.values():
                                if sl_h.endpoint and (
                                    layers := await fetch_v2_piece_layers(
                                        sl_h.endpoint, meta, manifest_body=body, allow_loopback=lb
                                    )
                                ):
                                    meta = replace(
                                        meta, piece_layers={**meta.piece_layers, **layers}
                                    )
                                    coord.meta = meta
                                    if all(
                                        tf.pieces_root in meta.piece_layers
                                        for tf in req_layer_files
                                    ):
                                        break
                        issued, evaluated_vouchers, answered_pairs, expected_pairs = (
                            [],
                            [],
                            set(),
                            set(),
                        )
                        issued_this_run: set[str] = set()
                        clean_resp_sync_ts: float | None = None
                        if not a.evaluate_only:
                            stop_rx, rx_tasks = asyncio.Event(), []
                            watch_map_esc: dict[str, str] = {}
                            rx_poll = min(
                                1.0, max(0.25, float(offer["challenge_deadline_s"]) / 4.0)
                            )

                            async def _rx_escrow_relay(u: str) -> None:
                                nonlocal clean_resp_sync_ts
                                rx_t = max(2.0, min(5.0, float(offer["challenge_deadline_s"])))
                                async with RelayPool(
                                    [u],
                                    timeout=rx_t,
                                    allow_loopback=lb,
                                    max_msg_size=524_288,
                                    max_events_per_query=500,
                                    max_bytes_per_query=16 * 1024 * 1024,
                                ) as rp:
                                    while not stop_rx.is_set():
                                        if watch_map_esc:
                                            ch_map = dict(watch_map_esc)
                                            rx_st: dict[str, Any] = {}
                                            for ev_r in await _sync_bounty(
                                                st,
                                                [u],
                                                [KIND_BOUNTY_RESPONSE],
                                                bounty_id=a.bounty_id,
                                                allow_loopback=lb,
                                                extra_filter={
                                                    "#p": [kp.pubkey_hex],
                                                    "#e": sorted(ch_map),
                                                    "authors": sorted(set(ch_map.values())),
                                                },
                                                expected_response_seeders=ch_map,
                                                max_total_bytes=16 * 1024 * 1024,
                                                status_out=rx_st,
                                                pool=rp,
                                            ):
                                                with contextlib.suppress(BountyEventError):
                                                    answered_pairs.add(
                                                        (
                                                            verify_response(ev_r)[
                                                                "challenge_event_id"
                                                            ],
                                                            ev_r.pubkey,
                                                        )
                                                    )
                                            if rx_st.get("ok_relays", 0) > 0 and not rx_st.get(
                                                "truncated", False
                                            ):
                                                sync_t = (
                                                    float(a.now)
                                                    if a.now is not None
                                                    else float(
                                                        rx_st.get("completed_at", time.time())
                                                    )
                                                )
                                                clean_resp_sync_ts = max(
                                                    clean_resp_sync_ts or 0.0, sync_t
                                                )
                                        with contextlib.suppress(TimeoutError):
                                            await asyncio.wait_for(stop_rx.wait(), timeout=rx_poll)

                            try:
                                max_deadline = 0.0
                                if offer["status"] == "active" and int(
                                    offer["start_at"]
                                ) <= now < int(offer["end_at"]):
                                    cur_ep = coord.epoch_for_time(now)
                                    if epoch != cur_ep:
                                        if a.issue_only:
                                            raise BountyEventError(
                                                f"epoch {epoch} does not match current epoch {cur_ep}"
                                            )
                                    else:
                                        existing_chs: dict[str, tuple[Event, int, str]] = {}
                                        for ce, cd in reversed(
                                            _verified_bounty(
                                                st,
                                                KIND_BOUNTY_CHALLENGE,
                                                verify_challenge,
                                                bounty_id=a.bounty_id,
                                                expected_pk=kp.pubkey_hex,
                                            )
                                        ):
                                            if (
                                                cd["epoch"] == epoch
                                                and st.is_challenge_delivered(ce.id) is True
                                            ):
                                                existing_chs.setdefault(
                                                    cd["seeder_pubkey"],
                                                    (
                                                        ce,
                                                        int(cd["deadline_at"]),
                                                        str(cd["challenge_id"]),
                                                    ),
                                                )
                                        if existing_chs:
                                            for re_ev, rd in _verified_bounty(
                                                st,
                                                KIND_BOUNTY_RESPONSE,
                                                verify_response,
                                                bounty_id=a.bounty_id,
                                                d_tags={cid for _, _, cid in existing_chs.values()},
                                            ):
                                                answered_pairs.add(
                                                    (rd["challenge_event_id"], re_ev.pubkey)
                                                )
                                        need_new_spks: list[str] = []
                                        for spk in list(coord.slots):
                                            if (epoch, spk) in coord.attested_epochs:
                                                continue
                                            if (prev := existing_chs.get(spk)) is not None:
                                                prev_ch, prev_dl, _ = prev
                                                issued.append(prev_ch.id)
                                                if a.now is not None or prev_dl >= run_start:
                                                    expected_pairs.add((prev_ch.id, spk))
                                                    watch_map_esc[prev_ch.id] = spk
                                                    max_deadline = max(max_deadline, float(prev_dl))
                                            else:
                                                need_new_spks.append(spk)
                                        if relays and not a.issue_only and expected_pairs:
                                            rx_tasks = [
                                                asyncio.create_task(_rx_escrow_relay(u))
                                                for u in relays
                                            ]
                                        if need_new_spks:
                                            raw_jitter = (
                                                (0.0 if a.now is not None else 0.1)
                                                if a.jitter_s is None
                                                else max(0.0, float(a.jitter_s))
                                            )
                                            ep_end = min(
                                                int(offer["end_at"]),
                                                int(offer["start_at"])
                                                + (epoch + 1) * int(offer["epoch_length_s"]),
                                            )
                                            dl_s = float(offer["challenge_deadline_s"])
                                            disp_margin = min(5.0, max(0.5, dl_s * 0.5))
                                            cur_t = time.time() if a.now is None else float(a.now)
                                            jitter = min(
                                                raw_jitter,
                                                max(
                                                    0.0, float(ep_end) - cur_t - disp_margin - dl_s
                                                ),
                                            )
                                            if jitter > 0:
                                                await asyncio.sleep(random.uniform(0.0, jitter))
                                            if relays and not a.issue_only and not rx_tasks:
                                                rx_tasks = [
                                                    asyncio.create_task(_rx_escrow_relay(u))
                                                    for u in relays
                                                ]
                                        new_chs: list[tuple[Event, str, int]] = []
                                        for spk in need_new_spks:
                                            ch_now = (
                                                int(time.time()) if a.now is None else int(a.now)
                                            )
                                            with contextlib.suppress(SlotError, BountyEventError):
                                                ch_ev = coord.issue_challenge(
                                                    spk, epoch=epoch, now=ch_now
                                                )
                                                st.upsert_bounty_event(
                                                    ch_ev, a.bounty_id, challenge_delivered=False
                                                )
                                                watch_map_esc[ch_ev.id] = spk
                                                new_chs.append(
                                                    (
                                                        ch_ev,
                                                        spk,
                                                        ch_now + int(offer["challenge_deadline_s"]),
                                                    )
                                                )
                                        if new_chs:
                                            if relays:
                                                pub_t = min(
                                                    5.0,
                                                    max(
                                                        0.5,
                                                        float(offer["challenge_deadline_s"]) * 0.5,
                                                    ),
                                                )
                                                async with RelayPool(
                                                    relays, timeout=pub_t, allow_loopback=lb
                                                ) as ch_pool:
                                                    pub_res = await asyncio.gather(
                                                        *(
                                                            ch_pool.publish(c, timeout=pub_t)
                                                            for c, _, _ in new_chs
                                                        )
                                                    )
                                                for (c, spk, dl), res_m in zip(
                                                    new_chs, pub_res, strict=True
                                                ):
                                                    ok_del = any(ok for ok, _ in res_m.values())
                                                    st.set_challenge_delivered(c.id, ok_del)
                                                    if ok_del:
                                                        issued.append(c.id)
                                                        issued_this_run.add(c.id)
                                                        expected_pairs.add((c.id, spk))
                                                        max_deadline = max(max_deadline, float(dl))
                                                    else:
                                                        watch_map_esc.pop(c.id, None)
                                            else:
                                                for c, _, _ in new_chs:
                                                    st.set_challenge_delivered(c.id, False)
                                                    watch_map_esc.pop(c.id, None)
                                if a.issue_only:
                                    return _jprint(
                                        {
                                            "bounty_id": a.bounty_id,
                                            "mode": ESCROW_MODE_EVM_V1,
                                            "epoch": epoch,
                                            "slots": len(coord.slots),
                                            "challenges_issued": issued,
                                        }
                                    )
                                wait_s = (
                                    float(offer["challenge_deadline_s"])
                                    if a.wait_s is None
                                    else float(a.wait_s)
                                )
                                if a.wait_s is None and a.now is None and max_deadline > 0:
                                    wait_s = max(wait_s, max_deadline - time.time())
                                if wait_s > 0 and expected_pairs:
                                    end_m = time.monotonic() + wait_s
                                    while time.monotonic() < end_m and not expected_pairs.issubset(
                                        answered_pairs
                                    ):
                                        await asyncio.sleep(
                                            min(0.1, max(0.02, end_m - time.monotonic()))
                                        )
                            finally:
                                stop_rx.set()
                                if rx_tasks:
                                    await asyncio.gather(*rx_tasks, return_exceptions=True)

                        eval_chs_esc = list(
                            reversed(
                                _verified_bounty(
                                    st,
                                    KIND_BOUNTY_CHALLENGE,
                                    verify_challenge,
                                    bounty_id=a.bounty_id,
                                    expected_pk=kp.pubkey_hex,
                                )
                            )
                        )
                        eval_ch_seeders_esc = {
                            ce.id: str(cd["seeder_pubkey"])
                            for ce, cd in eval_chs_esc
                            if cd["epoch"] == epoch
                            and (epoch, cd["seeder_pubkey"]) not in coord.attested_epochs
                            and st.is_challenge_delivered(ce.id) is True
                        }
                        if relays and eval_ch_seeders_esc:
                            fin_rx_esc: dict[str, Any] = {}
                            await _sync_bounty(
                                st,
                                relays,
                                [KIND_BOUNTY_RESPONSE],
                                bounty_id=a.bounty_id,
                                allow_loopback=lb,
                                extra_filter={
                                    "#p": [kp.pubkey_hex],
                                    "#e": sorted(eval_ch_seeders_esc),
                                    "authors": sorted(set(eval_ch_seeders_esc.values())),
                                },
                                expected_response_seeders=eval_ch_seeders_esc,
                                max_total_bytes=16 * 1024 * 1024,
                                status_out=fin_rx_esc,
                                timeout=2.5,
                            )
                            if fin_rx_esc.get("ok_relays", 0) > 0 and not fin_rx_esc.get(
                                "truncated", False
                            ):
                                sync_t_fin = (
                                    float(a.now)
                                    if a.now is not None
                                    else float(fin_rx_esc.get("completed_at", time.time()))
                                )
                                clean_resp_sync_ts = max(clean_resp_sync_ts or 0.0, sync_t_fin)

                        resps: dict[tuple[str, str], Event] = {}
                        eval_cids_esc = {
                            str(cd["challenge_id"])
                            for ce, cd in eval_chs_esc
                            if ce.id in eval_ch_seeders_esc
                        }
                        if eval_cids_esc:
                            for e, r_d in _verified_bounty(
                                st,
                                KIND_BOUNTY_RESPONSE,
                                verify_response,
                                bounty_id=a.bounty_id,
                                d_tags=eval_cids_esc,
                            ):
                                resps.setdefault((r_d["challenge_event_id"], e.pubkey), e)
                        eval_now = time.time() if a.now is None else float(a.now)
                        for ch_ev, ch in eval_chs_esc:
                            if (
                                ch["epoch"] != epoch
                                or (epoch, ch["seeder_pubkey"]) in coord.attested_epochs
                                or st.is_challenge_delivered(ch_ev.id) is not True
                            ):
                                continue
                            resp_ev = resps.get((ch_ev.id, ch["seeder_pubkey"]))
                            first_seen = (
                                st.get_event_first_seen(resp_ev.id) if resp_ev is not None else None
                            )
                            if (
                                a.now is None
                                and ch_ev.id not in issued_this_run
                                and ch["deadline_at"] < run_start
                                and (first_seen is None or first_seen > ch["deadline_at"])
                            ):
                                continue
                            if resp_ev is None and eval_now <= ch["deadline_at"]:
                                continue
                            rx_at = (
                                (first_seen or eval_now)
                                if (resp_ev is not None and a.now is None)
                                else eval_now
                            )
                            resp_clean = (not relays) or (
                                clean_resp_sync_ts is not None
                                and clean_resp_sync_ts > ch["deadline_at"]
                            )
                            v_ev = await coord.evaluate_response(
                                ch_ev,
                                resp_ev,
                                current_epoch=epoch,
                                received_at=rx_at,
                                response_sync_clean=resp_clean,
                            )
                            if v_ev is not None:
                                st.upsert_bounty_event(v_ev, a.bounty_id)
                                evaluated_vouchers.append(
                                    verify_bounty_voucher(
                                        v_ev, offer=offer, sponsor_pubkey=sponsor_pk
                                    )
                                )
                        if is_sponsor:
                            post_revoked = _revoke_missed_slots(
                                st, led, coord, epoch=epoch, created_at=int(eval_now)
                            )
                            if post_revoked:
                                slots_revoked.extend(post_revoked)
                                await _flush_unpublished_slots(
                                    st, led, relays, bounty_id=a.bounty_id, allow_loopback=lb
                                )
                        pub_vids, pend_vids = await _flush_unpublished_vouchers(
                            st, led, relays, allow_loopback=lb, bounty_id=a.bounty_id
                        )
                    return _jprint(
                        {
                            "bounty_id": a.bounty_id,
                            "mode": ESCROW_MODE_EVM_V1,
                            "epoch": epoch,
                            "slots": len(coord.slots),
                            "vouchers": evaluated_vouchers,
                            "vouchers_published": pub_vids,
                            "vouchers_pending": pend_vids,
                            "slots_revoked": slots_revoked,
                        }
                    )

            if a.bounty_cmd == "vouchers":
                sp_pk = _parse_sponsor_pk(getattr(a, "sponsor", None))
                off_flt: dict[str, Any] = {"#d": [a.bounty_id]}
                if sp_pk:
                    off_flt["authors"] = [sp_pk]
                await _sync_bounty(
                    st,
                    relays,
                    [KIND_BOUNTY_OFFER],
                    bounty_id=a.bounty_id,
                    extra_filter=off_flt,
                    allow_loopback=lb,
                    use_bounty_tag=False,
                )
                off_ev, offer = _require_offer(st, a.bounty_id, sp_pk)
                esc = get_offer_settlement(offer)
                if esc is None:
                    print(
                        f"error: bounty {a.bounty_id} is not an evm_escrow_v1 offer",
                        file=sys.stderr,
                    )
                    return 1
                if relays:
                    await _sync_bounty(
                        st,
                        relays,
                        [KIND_BOUNTY_SLOT],
                        bounty_id=a.bounty_id,
                        extra_filter={"authors": [off_ev.pubkey]},
                        allow_loopback=lb,
                        page=True,
                        use_bounty_tag=True,
                    )
                await _sync_and_cache_vouchers(st, relays, off_ev, offer, allow_loopback=lb)
                seeder_evm: str | None = None
                if getattr(a, "address", None):
                    try:
                        seeder_evm = normalize_evm_address(
                            a.address, require_checksum_if_mixed=True
                        )
                    except ValueError as exc:
                        print(f"error: invalid --address: {exc}", file=sys.stderr)
                        return 1
                else:
                    with contextlib.suppress(Exception):
                        seeder_evm = _resolve_seeder_evm_address(
                            st,
                            bounty_id=a.bounty_id,
                            sponsor_pubkey=off_ev.pubkey,
                            offer=offer,
                            seeder_pubkey=load_keypair(p).pubkey_hex,
                            explicit_address=None,
                        )
                cached = st.list_escrow_vouchers(
                    chain_id=int(esc["chain_id"]),
                    contract=str(esc["contract"]),
                    bounty_id_bytes32=str(esc["bounty_id_bytes32"]),
                    seeder=seeder_evm,
                )
                auth_addrs = [str(v["address"]) for v in esc["verifiers"]]
                best = (
                    select_claimable_milestone(
                        cached, authorized_verifiers=auth_addrs, threshold=int(esc["threshold"])
                    )
                    if seeder_evm
                    else None
                )
                return _jprint(
                    {
                        "bounty_id": offer["bounty_id"],
                        "bounty_id_bytes32": esc["bounty_id_bytes32"],
                        "chain_id": int(esc["chain_id"]),
                        "contract": esc["contract"],
                        "seeder": seeder_evm,
                        "threshold": int(esc["threshold"]),
                        "cached_vouchers": cached,
                        "claimable": best,
                    }
                )

            if a.bounty_cmd == "claim":
                sp_pk = _parse_sponsor_pk(getattr(a, "sponsor", None))
                off_flt = {"#d": [a.bounty_id]}
                if sp_pk:
                    off_flt["authors"] = [sp_pk]
                await _sync_bounty(
                    st,
                    relays,
                    [KIND_BOUNTY_OFFER],
                    bounty_id=a.bounty_id,
                    extra_filter=off_flt,
                    allow_loopback=lb,
                    use_bounty_tag=False,
                )
                off_ev, offer = _require_offer(st, a.bounty_id, sp_pk)
                esc = get_offer_settlement(offer)
                if esc is None:
                    print(
                        f"error: bounty {a.bounty_id} is not an evm_escrow_v1 offer",
                        file=sys.stderr,
                    )
                    return 1
                if relays:
                    await _sync_bounty(
                        st,
                        relays,
                        [KIND_BOUNTY_SLOT],
                        bounty_id=a.bounty_id,
                        extra_filter={"authors": [off_ev.pubkey]},
                        allow_loopback=lb,
                        page=True,
                        use_bounty_tag=True,
                    )
                local_pk: str | None = None
                with contextlib.suppress(Exception):
                    local_pk = load_keypair(p).pubkey_hex
                try:
                    seeder_evm = _resolve_seeder_evm_address(
                        st,
                        bounty_id=a.bounty_id,
                        sponsor_pubkey=off_ev.pubkey,
                        offer=offer,
                        seeder_pubkey=local_pk,
                        explicit_address=getattr(a, "address", None),
                    )
                except ValueError as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return 1
                await _sync_and_cache_vouchers(st, relays, off_ev, offer, allow_loopback=lb)
                cached = st.list_escrow_vouchers(
                    chain_id=int(esc["chain_id"]),
                    contract=str(esc["contract"]),
                    bounty_id_bytes32=str(esc["bounty_id_bytes32"]),
                    seeder=seeder_evm,
                )
                chain_id = int(esc["chain_id"])
                decimals = token_decimals_for(
                    chain_id, str(esc["token"]), str(offer["chain_asset"])
                )
                already_claimed = 0
                max_remaining: int | None = None
                rpc: _escrow.EvmRpcClient | None = None
                if getattr(a, "rpc_url", None):
                    try:
                        rpc = _escrow.EvmRpcClient(a.rpc_url, allow_loopback=lb)
                        onchain = await _verify_offer_funded_onchain(
                            offer, a.rpc_url, allow_loopback=lb, require_remaining=False
                        )
                        latest_blk = await rpc.eth_get_block_by_number("latest")
                        blk_ts = int(str(latest_blk["timestamp"]), 16)
                        if blk_ts > onchain.claim_deadline:
                            print(
                                f"error: escrow claim deadline has passed "
                                f"(block timestamp {blk_ts} > claim_deadline {onchain.claim_deadline})",
                                file=sys.stderr,
                            )
                            return 1
                        already_claimed = await rpc.get_claimed(
                            str(esc["contract"]), str(esc["bounty_id_bytes32"]), seeder_evm
                        )
                    except (safety.SSRFError, _escrow.EscrowError, ValueError, KeyError) as exc:
                        print(
                            f"error: on-chain escrow verification failed: {exc}",
                            file=sys.stderr,
                        )
                        return 1
                    max_remaining = onchain.remaining
                auth_addrs = [str(v["address"]) for v in esc["verifiers"]]
                best = select_claimable_milestone(
                    cached,
                    authorized_verifiers=auth_addrs,
                    threshold=int(esc["threshold"]),
                    already_claimed=already_claimed,
                    max_remaining=max_remaining,
                )
                if best is None:
                    print(
                        f"error: no claimable quorum milestone found for {seeder_evm} "
                        f"(threshold={esc['threshold']}, already_claimed={already_claimed})",
                        file=sys.stderr,
                    )
                    return 1
                cum_amt = int(best["cumulative_amount"])
                delta_amt = int(best["delta"])
                sigs = list(best["signatures"])
                calldata = _escrow.encode_claim(
                    str(esc["bounty_id_bytes32"]), seeder_evm, cum_amt, sigs
                )
                spec = get_chain_spec(chain_id)
                sigs_arg = "[" + ",".join(sigs) + "]"
                cast_cmd = (
                    f"cast send {esc['contract']} "
                    "'claim(bytes32,address,uint256,bytes[])' "
                    f"{esc['bounty_id_bytes32']} {seeder_evm} {cum_amt} '{sigs_arg}' "
                    "--rpc-url <RPC_URL>"
                )
                out_claim: dict[str, Any] = {
                    "bounty_id": offer["bounty_id"],
                    "bounty_id_bytes32": esc["bounty_id_bytes32"],
                    "chain_id": chain_id,
                    "contract": esc["contract"],
                    "seeder": seeder_evm,
                    "already_claimed_atomic": str(already_claimed) if rpc is not None else None,
                    "cumulative_amount_atomic": str(cum_amt),
                    "cumulative_amount_decimal": format_atomic_amount(cum_amt, decimals),
                    "claimable_delta_atomic": str(delta_amt) if rpc is not None else None,
                    "claimable_delta_decimal": (
                        format_atomic_amount(delta_amt, decimals) if rpc is not None else None
                    ),
                    "verifiers": best["verifiers"],
                    "signatures": sigs,
                    "calldata": "0x" + calldata.hex(),
                    "cast_send": cast_cmd,
                    "explorer_write_contract_url": (
                        f"{spec.explorer_url}/address/{esc['contract']}#writeContract"
                        if (spec and spec.explorer_url)
                        else None
                    ),
                }
                pk_env = getattr(a, "private_key_env", None)
                if pk_env:
                    if rpc is None:
                        print(
                            "error: --rpc-url is required with --private-key-env to submit claim TX",
                            file=sys.stderr,
                        )
                        return 1
                    raw_pk = os.environ.get(pk_env, "").strip()
                    if not raw_pk:
                        print(
                            f"error: environment variable {pk_env} is empty or unset",
                            file=sys.stderr,
                        )
                        return 1
                    try:
                        fee_overrides = _parse_escrow_fee_overrides(a)
                        tx_res = await _escrow.submit_escrow_tx(
                            rpc,
                            privkey=raw_pk,
                            expected_chain_id=chain_id,
                            contract=str(esc["contract"]),
                            calldata=calldata,
                            wait=bool(getattr(a, "wait", False)),
                            **fee_overrides,
                        )
                    except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                        print(f"error: escrow claim transaction failed: {exc}", file=sys.stderr)
                        return 1
                    out_claim["action"] = "submitted_transaction"
                    out_claim["status_message"] = "submitted transaction"
                    out_claim["tx"] = tx_res
                else:
                    out_claim["action"] = "prepared_calldata"
                    out_claim["status_message"] = (
                        "prepared calldata (not submitted on-chain; run cast_send or pass "
                        "--rpc-url --private-key-env to submit)"
                    )
                    print(
                        "note: prepared calldata only (no transaction submitted on-chain)",
                        file=sys.stderr,
                    )
                return _jprint(out_claim)

            if a.bounty_cmd == "reclaim":
                raw_bid = str(a.bounty_id or "").strip()
                # Direct offer-independent reclaim by 0x-prefixed bytes32 on-chain ID.
                if raw_bid.startswith(("0x", "0X")) and len(raw_bid) == 66:
                    bid32 = _escrow.normalize_bytes32(raw_bid)
                    chain_arg = getattr(a, "chain", None)
                    if not chain_arg:
                        print(
                            "error: --chain (base, arbitrum, polygon, anvil) is required when "
                            "reclaiming directly by 0x bytes32 bounty ID",
                            file=sys.stderr,
                        )
                        return 1
                    chain_spec = get_chain_by_slug(
                        chain_arg, testnet=bool(getattr(a, "testnet", False))
                    )
                    contract_raw = getattr(a, "contract", None) or chain_spec.default_contract
                    if not contract_raw:
                        print(
                            f"error: --contract is required for {chain_spec.name}",
                            file=sys.stderr,
                        )
                        return 1
                    contract_addr = normalize_evm_address(
                        contract_raw, require_checksum_if_mixed=True
                    )
                    calldata = _escrow.encode_reclaim(bid32)
                    out_rec: dict[str, Any] = {
                        "bounty_id": None,
                        "bounty_id_bytes32": bid32,
                        "chain_id": chain_spec.chain_id,
                        "contract": contract_addr,
                        "sponsor_address": None,
                        "claim_deadline": None,
                        "calldata": "0x" + calldata.hex(),
                        "cast_send": (
                            f"cast send {contract_addr} 'reclaim(bytes32)' "
                            f"{bid32} --rpc-url <RPC_URL>"
                        ),
                        "explorer_write_contract_url": (
                            f"{chain_spec.explorer_url}/address/{contract_addr}#writeContract"
                            if chain_spec.explorer_url
                            else None
                        ),
                    }
                    rpc = None
                    if getattr(a, "rpc_url", None):
                        try:
                            rpc = _escrow.EvmRpcClient(a.rpc_url, allow_loopback=lb)
                            onchain = await rpc.get_bounty(contract_addr, bid32)
                            if not onchain.exists:
                                raise ValueError(f"escrow bounty {bid32} not found on-chain")
                            decimals = token_decimals_for(chain_spec.chain_id, onchain.token)
                        except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                            print(
                                f"error: on-chain escrow lookup failed: {exc}",
                                file=sys.stderr,
                            )
                            return 1
                        out_rec["sponsor_address"] = onchain.sponsor
                        out_rec["claim_deadline"] = onchain.claim_deadline
                        out_rec["onchain_remaining_atomic"] = str(onchain.remaining)
                        out_rec["onchain_remaining_decimal"] = format_atomic_amount(
                            onchain.remaining, decimals
                        )
                    pk_env = getattr(a, "private_key_env", None)
                    if pk_env:
                        if rpc is None:
                            print(
                                "error: --rpc-url is required with --private-key-env to submit reclaim TX",
                                file=sys.stderr,
                            )
                            return 1
                        raw_pk = os.environ.get(pk_env, "").strip()
                        if not raw_pk:
                            print(
                                f"error: environment variable {pk_env} is empty or unset",
                                file=sys.stderr,
                            )
                            return 1
                        try:
                            fee_overrides = _parse_escrow_fee_overrides(a)
                            tx_res = await _escrow.submit_escrow_tx(
                                rpc,
                                privkey=raw_pk,
                                expected_chain_id=chain_spec.chain_id,
                                contract=contract_addr,
                                calldata=calldata,
                                wait=bool(getattr(a, "wait", False)),
                                **fee_overrides,
                            )
                        except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                            print(
                                f"error: escrow reclaim transaction failed: {exc}",
                                file=sys.stderr,
                            )
                            return 1
                        out_rec["action"] = "submitted_transaction"
                        out_rec["status_message"] = "submitted transaction"
                        out_rec["tx"] = tx_res
                    else:
                        out_rec["action"] = "prepared_calldata"
                        out_rec["status_message"] = (
                            "prepared calldata (not submitted on-chain; run cast_send or pass "
                            "--rpc-url --private-key-env to submit)"
                        )
                        print(
                            "note: prepared calldata only (no transaction submitted on-chain)",
                            file=sys.stderr,
                        )
                    return _jprint(out_rec)

                explicit_sp_pk = _parse_sponsor_pk(getattr(a, "sponsor", None))
                off_flt = {"#d": [a.bounty_id]}
                if explicit_sp_pk:
                    off_flt["authors"] = [explicit_sp_pk]
                await _sync_bounty(
                    st,
                    relays,
                    [KIND_BOUNTY_OFFER],
                    bounty_id=a.bounty_id,
                    extra_filter=off_flt,
                    allow_loopback=lb,
                    use_bounty_tag=False,
                )
                if explicit_sp_pk is not None:
                    off_ev, offer = _require_offer(st, a.bounty_id, explicit_sp_pk)
                else:
                    local_sp_pk: str | None = None
                    with contextlib.suppress(Exception):
                        local_sp_pk = load_keypair(p).pubkey_hex
                    try:
                        off_ev, offer = _require_offer(st, a.bounty_id, local_sp_pk)
                    except ValueError:
                        if local_sp_pk is not None:
                            off_ev, offer = _require_offer(st, a.bounty_id, None)
                        else:
                            raise
                esc = get_offer_settlement(offer)
                if esc is None:
                    print(
                        f"error: bounty {a.bounty_id} is not an evm_escrow_v1 offer",
                        file=sys.stderr,
                    )
                    return 1
                chain_id = int(esc["chain_id"])
                decimals = token_decimals_for(
                    chain_id, str(esc["token"]), str(offer["chain_asset"])
                )
                calldata = _escrow.encode_reclaim(str(esc["bounty_id_bytes32"]))
                spec = get_chain_spec(chain_id)
                out_rec: dict[str, Any] = {
                    "bounty_id": offer["bounty_id"],
                    "bounty_id_bytes32": esc["bounty_id_bytes32"],
                    "chain_id": chain_id,
                    "contract": esc["contract"],
                    "sponsor_address": esc["sponsor_address"],
                    "claim_deadline": int(esc["claim_deadline"]),
                    "calldata": "0x" + calldata.hex(),
                    "cast_send": (
                        f"cast send {esc['contract']} 'reclaim(bytes32)' "
                        f"{esc['bounty_id_bytes32']} --rpc-url <RPC_URL>"
                    ),
                    "explorer_write_contract_url": (
                        f"{spec.explorer_url}/address/{esc['contract']}#writeContract"
                        if (spec and spec.explorer_url)
                        else None
                    ),
                }
                rpc = None
                if getattr(a, "rpc_url", None):
                    try:
                        rpc = _escrow.EvmRpcClient(a.rpc_url, allow_loopback=lb)
                        onchain = await _verify_offer_funded_onchain(
                            offer, a.rpc_url, allow_loopback=lb, require_remaining=False
                        )
                    except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                        print(
                            f"error: on-chain escrow verification failed: {exc}",
                            file=sys.stderr,
                        )
                        return 1
                    out_rec["onchain_remaining_atomic"] = str(onchain.remaining)
                    out_rec["onchain_remaining_decimal"] = format_atomic_amount(
                        onchain.remaining, decimals
                    )
                pk_env = getattr(a, "private_key_env", None)
                if pk_env:
                    if rpc is None:
                        print(
                            "error: --rpc-url is required with --private-key-env to submit reclaim TX",
                            file=sys.stderr,
                        )
                        return 1
                    raw_pk = os.environ.get(pk_env, "").strip()
                    if not raw_pk:
                        print(
                            f"error: environment variable {pk_env} is empty or unset",
                            file=sys.stderr,
                        )
                        return 1
                    try:
                        fee_overrides = _parse_escrow_fee_overrides(a)
                        tx_res = await _escrow.submit_escrow_tx(
                            rpc,
                            privkey=raw_pk,
                            expected_chain_id=chain_id,
                            contract=str(esc["contract"]),
                            calldata=calldata,
                            wait=bool(getattr(a, "wait", False)),
                            **fee_overrides,
                        )
                    except (safety.SSRFError, _escrow.EscrowError, ValueError) as exc:
                        print(f"error: escrow reclaim transaction failed: {exc}", file=sys.stderr)
                        return 1
                    out_rec["action"] = "submitted_transaction"
                    out_rec["status_message"] = "submitted transaction"
                    out_rec["tx"] = tx_res
                else:
                    out_rec["action"] = "prepared_calldata"
                    out_rec["status_message"] = (
                        "prepared calldata (not submitted on-chain; run cast_send or pass "
                        "--rpc-url --private-key-env to submit)"
                    )
                    print(
                        "note: prepared calldata only (no transaction submitted on-chain)",
                        file=sys.stderr,
                    )
                return _jprint(out_rec)

            if a.bounty_cmd == "status":
                sp_pk = _parse_sponsor_pk(getattr(a, "sponsor", None))
                off_flt: dict[str, Any] = {"#d": [a.bounty_id]}
                if sp_pk:
                    off_flt["authors"] = [sp_pk]
                await _sync_bounty(
                    st,
                    relays,
                    [KIND_BOUNTY_OFFER],
                    bounty_id=a.bounty_id,
                    extra_filter=off_flt,
                    allow_loopback=lb,
                    use_bounty_tag=False,
                )
                off_ev, offer = _require_offer(st, a.bounty_id, sp_pk)
                await _sync_bounty(
                    st,
                    relays,
                    [KIND_BOUNTY_SLOT],
                    bounty_id=a.bounty_id,
                    extra_filter={"authors": [off_ev.pubkey]},
                    allow_loopback=lb,
                    page=True,
                    use_bounty_tag=True,
                )
                return _jprint(
                    {
                        "offer": offer,
                        "slots": [
                            d
                            for _, d in _verified_bounty(
                                st,
                                KIND_BOUNTY_SLOT,
                                lambda e, expected_pubkey=None: verify_slot_assignment(
                                    e,
                                    expected_pubkey=expected_pubkey,
                                    offer=offer,
                                ),
                                bounty_id=a.bounty_id,
                                expected_pk=off_ev.pubkey,
                            )
                        ],
                    }
                )
        return 1

    return asyncio.run(_run())


def build_parser() -> argparse.ArgumentParser:
    net = argparse.ArgumentParser(add_help=False)
    net_rel = net.add_mutually_exclusive_group()
    net_rel.add_argument("--relay", action="append")
    net_rel.add_argument("--no-relays", action="store_true")
    net.add_argument("--allow-loopback", action="store_true")
    hp = argparse.ArgumentParser(add_help=False)
    hp.add_argument("--host", default=DEFAULT_PROXY_HOST)
    hp.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT)
    cp = argparse.ArgumentParser(add_help=False)
    cp.add_argument("--control-port", type=int, default=DEFAULT_CONTROL_PORT)
    p = argparse.ArgumentParser(
        prog=APP_NAME, description=f"{APP_NAME} decentralized open ML model hub CLI"
    )
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    p.add_argument("--home", default=None)
    sub = p.add_subparsers(dest="cmd")

    pe = sub.add_parser("env", parents=[hp], help="Print HF_ENDPOINT environment exports")
    pe.add_argument("--hf-cache", default=None)
    pe.set_defaults(func=_cmd_env)
    pdoc = sub.add_parser(
        "doctor",
        parents=[net, hp, cp],
        help="Check libtorrent, Python, daemon, dirs, relays, and HF_ENDPOINT",
    )
    pdoc.add_argument("--offline", action="store_true")
    pdoc.add_argument("--json", action="store_true")
    pdoc.set_defaults(func=_cmd_doctor)
    pk = sub.add_parser("keygen", help="Generate a Nostr identity key (mode 0600)")
    pk.add_argument("--force", action="store_true")
    pk.set_defaults(func=_cmd_keygen)
    sub.add_parser("whoami", help="Show active Nostr npub/pubkey").set_defaults(func=_cmd_whoami)
    pprof = sub.add_parser("profile", help="Sign and publish a public Nostr kind-0 profile")
    add_profile_args(pprof)
    pprof.set_defaults(func=run_profile)

    prel = sub.add_parser("relays", help="Manage default and configured Nostr relays")
    prel.add_argument("--json", action="store_true")
    prel.add_argument("--allow-loopback", action="store_true")
    prel.set_defaults(func=_cmd_relays, relays_cmd="list")
    prel_sub = prel.add_subparsers(dest="relays_cmd")
    prel_list = prel_sub.add_parser("list", help="List active Nostr relays and source")
    prel_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    prel_list.add_argument("--allow-loopback", action="store_true", default=argparse.SUPPRESS)
    prel_list.set_defaults(func=_cmd_relays)
    prel_add = prel_sub.add_parser(
        "add", help="Add a relay URL (seeds from defaults on first edit)"
    )
    prel_add.add_argument("url")
    prel_add.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    prel_add.add_argument("--allow-loopback", action="store_true", default=argparse.SUPPRESS)
    prel_add.set_defaults(func=_cmd_relays)
    prel_rm = prel_sub.add_parser("remove", help="Remove a configured relay URL")
    prel_rm.add_argument("url")
    prel_rm.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    prel_rm.add_argument("--allow-loopback", action="store_true", default=argparse.SUPPRESS)
    prel_rm.set_defaults(func=_cmd_relays)
    prel_set = prel_sub.add_parser("set", help="Replace configured relay list with explicit URLs")
    prel_set.add_argument("urls", nargs="+")
    prel_set.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    prel_set.add_argument("--allow-loopback", action="store_true", default=argparse.SUPPRESS)
    prel_set.set_defaults(func=_cmd_relays)
    prel_rst = prel_sub.add_parser(
        "reset", help="Reset relay config file back to built-in defaults"
    )
    prel_rst.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    prel_rst.set_defaults(func=_cmd_relays)

    pd = sub.add_parser(
        "daemon", parents=[net, hp, cp], help="Run the ShardBee daemon and HF proxy"
    )
    pd.add_argument("--bt-listen", default=DEFAULT_BT_LISTEN_INTERFACES)
    pd.add_argument(
        "--bt-outgoing",
        default="",
        help="Bind outbound BitTorrent/tracker sockets to this IP/interface",
    )
    pd.add_argument(
        "--bt-announce-ip", default="", help="Explicit IP to advertise to BitTorrent trackers"
    )
    pd.add_argument(
        "--forbid-bt-ip",
        action="append",
        default=[],
        help="Refuse BitTorrent binding/outbound traffic on this IP (repeatable; also SHARDBEE_FORBIDDEN_BT_IPS)",
    )
    pd.add_argument(
        "--allow-primary-ip",
        action="store_true",
        help="Override refusal on forbidden BitTorrent IPs",
    )
    pd.add_argument("--no-seed", action="store_true")
    pd.add_argument("--max-upload-bps", type=int, default=DEFAULT_MAX_UPLOAD_BPS)
    pd.add_argument("--max-storage-gb", type=float, default=DEFAULT_MAX_STORAGE_BYTES / (1024**3))
    pd.add_argument("--max-active", type=int, default=DEFAULT_MAX_ACTIVE_TORRENTS)
    pd.add_argument("--min-free-gb", type=float, default=DEFAULT_MIN_FREE_BYTES / (1024**3))
    pd.add_argument("--hf-upstream", default=DEFAULT_HF_ENDPOINT)
    pd.add_argument("--no-hf-fallback", action="store_true")
    pd.add_argument("--no-ui", action="store_true", help="Disable the local daemon Web UI")
    pd.add_argument(
        "--enable-dht", action="store_true", help="Enable BitTorrent DHT for public peer discovery"
    )
    add_trusted_crawler_arg(pd)
    pd.set_defaults(func=_cmd_daemon)

    psb = sub.add_parser(
        "seedbox",
        parents=[net],
        help="Run standalone keyless multi-TB BitTorrent seedbox (hybrid v1+v2 + safe ext-btv1-1)",
    )
    psb.add_argument(
        "--max-disk",
        default=None,
        help="Logical disk quota (e.g. 2TB, 2TiB, 500GB, 500GiB) (required to run the seedbox)",
    )
    psb.add_argument(
        "--data-dir",
        default=None,
        help="Existing HDD directory for weight payloads (refuses to run if unmounted/missing) (required to run the seedbox)",
    )
    psb.add_argument(
        "--state-dir",
        default=None,
        help="SSD directory for seedbox.sqlite3, fastresume, metadata, and lock",
    )
    psb.add_argument(
        "--min-free",
        default=DEFAULT_SEEDBOX_MIN_FREE,
        help="Minimum free space headroom on --data-dir (default: 20GB)",
    )
    psb.add_argument(
        "--publisher",
        action="append",
        help="Trusted publisher npub/hex for read-only manifest sync (repeatable)",
    )
    psb.add_argument(
        "--official-publisher",
        action="append",
        help="Official/featured publisher npub/hex priority tier (repeatable)",
    )
    psb.add_argument(
        "--pin",
        action="append",
        help="Pin a release by btih, btmh, or repo (never evicted; repeatable)",
    )
    psb.add_argument(
        "--curator",
        action="append",
        help="Trusted curator npub/hex for dynamic Kind 33012 seedbox publishers & pins (repeatable)",
    )
    psb.add_argument(
        "--no-hf-webseed",
        action="store_true",
        help="Disable loopback WebSeedShim HF bootstrap for zero-peer bridged hybrid models",
    )
    psb.add_argument("--bt-listen", default=DEFAULT_BT_LISTEN_INTERFACES)
    psb.add_argument("--bt-outgoing", default="")
    psb.add_argument("--bt-announce-ip", default="")
    psb.add_argument("--max-upload-bps", type=int, default=0)
    psb.add_argument("--no-dht", action="store_true", help="Disable BitTorrent DHT")
    psb.add_argument("--tracker", action="append", help="Extra tracker announce URL (repeatable)")
    psb.add_argument("--poll-interval", type=float, default=300.0)
    psb.add_argument("--evict-hysteresis", type=float, default=86400.0)
    psb.add_argument(
        "--forbid-bt-ip",
        action="append",
        default=[],
        help="Refuse BitTorrent binding/outbound traffic on this IP (repeatable; also SHARDBEE_FORBIDDEN_BT_IPS)",
    )
    psb.add_argument(
        "--allow-primary-ip",
        action="store_true",
        help="Override refusal on forbidden primary failover-isolated IPs",
    )
    psb.add_argument(
        "--require-mount",
        action="store_true",
        help="Refuse to start or download unless --data-dir is an active OS mountpoint",
    )
    psb.add_argument(
        "--no-scrape",
        action="store_true",
        help="Skip primary-tracker /scrape lookup for fewest-seeders ranking",
    )
    psb.add_argument("--once", action="store_true", help="Run one sync+reconcile cycle and exit")
    psb.add_argument("--json", action="store_true", help="Print JSON cycle output")
    psb.add_argument(
        "--earn",
        action="store_true",
        help="Enable opt-in paid seeding bounties (beta)",
    )
    psb.add_argument(
        "--endpoint",
        default=None,
        help="Public IPv4 <ip:port> verifiers connect to (requires --earn)",
    )
    psb.add_argument(
        "--payout-address",
        default=None,
        help="EVM address that receives bounty payouts (requires --earn)",
    )
    psb.add_argument(
        "--max-bounties",
        type=int,
        default=None,
        help="Active bounty enrollment limit (default: 25; requires --earn)",
    )
    add_trusted_crawler_arg(psb)
    psb.set_defaults(func=_cmd_seedbox)
    psb_sub = psb.add_subparsers(dest="seedbox_cmd")
    psb_st = psb_sub.add_parser(
        "status",
        help="Show download and seeding progress of the running seedbox",
    )
    psb_st.add_argument("status_filter", nargs="?", default=None, metavar="FILTER")
    psb_st.add_argument("--state-dir", default=argparse.SUPPRESS)
    psb_st.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    psb_st.set_defaults(func=_cmd_seedbox_status)

    pui = sub.add_parser("ui", help="Open the local daemon Web UI")
    pui.add_argument(
        "--no-open",
        action="store_true",
        help="Print the one-time login URL without opening a browser",
    )
    pui.add_argument("--home", default=argparse.SUPPRESS)
    pui.set_defaults(func=_cmd_ui)

    pp = sub.add_parser("publish", parents=[net], help="Publish a local model directory")
    pp.add_argument("directory")
    pp.add_argument("--repo", required=True)
    pp.add_argument(
        "--license", default=None, help="License name or SPDX identifier (default: unspecified)"
    )
    pp.add_argument("--ref", default="main")
    pp.add_argument(
        "--tracker",
        action="append",
        help="Extra tracker announce URL (repeatable; ShardBee's tracker is always included)",
    )
    pp.add_argument("--web-seed", action="append")
    pp.add_argument("--dataset", action="store_true", help="Publish directory as a dataset")
    add_trusted_crawler_arg(pp)
    pp.set_defaults(func=_cmd_publish)
    pimp = sub.add_parser("import", help="Import models").add_subparsers(
        dest="import_src", required=True
    )
    pi = pimp.add_parser("hf", parents=[net], help="Import an HF model or dataset revision")
    pi.add_argument("spec")
    pi.add_argument("--dataset", action="store_true", help="Import an HF dataset revision")
    pi.add_argument("--hf-base", default=DEFAULT_HF_ENDPOINT)
    pi.add_argument("--pf-api", default=DEFAULT_PF_API)
    pi.add_argument("--no-pf", action="store_true")
    pi.add_argument("--of-api", default=None)
    pi.add_argument("--no-of", action="store_true")
    pi.add_argument("--prefer", choices=("pf", "of"), default=None)
    add_trusted_crawler_arg(pi)
    pi.add_argument(
        "--tracker",
        action="append",
        help="Extra tracker announce URL (repeatable; ShardBee's tracker is always included)",
    )
    pi.set_defaults(func=_cmd_import_hf)

    pim = pimp.add_parser(
        "magnet",
        parents=[net],
        help="Import an external BitTorrent v1 magnet as an ext-btv1-1 manifest",
    )
    pim.add_argument("uri", help="Pure BitTorrent v1 magnet URI (40-hex or 32-char base32 btih)")
    pim.add_argument(
        "--repo", required=True, help="Model repo name (e.g. mistralai/Mistral-Small-3)"
    )
    pim.add_argument(
        "--license", default=None, help="License name or SPDX identifier (default: unspecified)"
    )
    pim.add_argument(
        "--torrent",
        default=None,
        help="Optional local BT v1 .torrent file for safe-file inspection",
    )
    pim.add_argument("--summary", default=None, help="Short release summary")
    pim.add_argument("--source-url", default=None, help="Public HTTPS release announcement URL")
    pim.add_argument("--creator", default=None, help="Creator name for --emit-registry-entry")
    pim.add_argument("--ref", default="main", help="Branch ref to update (default: main)")
    pim.add_argument("--tracker", action="append", help="Additional tracker URL (repeatable)")
    pim.add_argument(
        "--emit-registry-entry",
        action="store_true",
        help="Include a clean official_registry.json entry in the JSON output",
    )
    pim.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and build without writing to local store or publishing to relays",
    )
    pim.set_defaults(func=_cmd_import_magnet)
    pl = sub.add_parser("pull", parents=[net], help="Pull a model directly into the HF cache")
    pl.add_argument("model")
    pl.add_argument("--revision", default="main")
    pl.add_argument("--hf-cache", action="store_true")
    pl.add_argument("--hf-cache-dir", default=None)
    pl.add_argument("--hf-upstream", default=DEFAULT_HF_ENDPOINT)
    pl.set_defaults(func=_cmd_pull)
    pa = sub.add_parser(
        "adopt-cache", help="Adopt verified HF cache snapshots for seeding (read-only)"
    )
    pa.add_argument("--hf-cache", default=None)
    pa.add_argument("--pin", action="store_true")
    pa.add_argument("--partial", action="store_true")
    pa.set_defaults(func=_cmd_adopt)
    ps = sub.add_parser("search", help="Search locally indexed models with trust markings")
    ps.add_argument("query")
    ps.set_defaults(func=_cmd_search)
    sub.add_parser("status", help="Show running daemon status").set_defaults(func=_cmd_ctrl)
    for cname in ("pin", "unpin"):
        pc = sub.add_parser(cname, help=f"{cname.capitalize()} a torrent by btmh")
        pc.add_argument("btmh")
        pc.set_defaults(func=_cmd_ctrl)

    pesc = sub.add_parser(
        "escrow", help="On-chain EVM escrow verifier key and funding status commands"
    ).add_subparsers(dest="escrow_cmd", required=True)
    pesc_kg = pesc.add_parser(
        "keygen", help="Generate a dedicated EVM verifier key (mode 0600, separate from Nostr key)"
    )
    pesc_kg.add_argument("--force", action="store_true", help="Overwrite existing verifier_evm.key")
    pesc_kg.set_defaults(func=_cmd_escrow)
    pesc.add_parser(
        "address", help="Show the EIP-55 EVM address of the configured verifier_evm.key"
    ).set_defaults(func=_cmd_escrow)
    pesc_st = pesc.add_parser(
        "status",
        parents=[net],
        help="Verify on-chain ShardBeeEscrow funding and state against a signed bounty offer",
    )
    pesc_st.add_argument("bounty_id")
    pesc_st.add_argument("--rpc-url", required=True, help="EVM JSON-RPC endpoint URL")
    pesc_st.add_argument("--sponsor", default=None, help="Sponsor npub/hex (optional filter)")
    pesc_st.add_argument(
        "--seeder", default=None, help="Optional seeder EVM address to check claimed()"
    )
    pesc_st.set_defaults(func=_cmd_escrow)

    pb = sub.add_parser(
        "bounty", help="Availability bounty sponsor and seeder commands"
    ).add_subparsers(dest="bounty_cmd", required=True)
    pbc = pb.add_parser(
        "create",
        parents=[net],
        help="Sponsor: prepare a managed donation bounty (default 2-of-3 public verifiers) or create a self-managed evm_escrow_v1 offer",
    )
    pbc.add_argument("model")
    pbc.add_argument("--revision", default="main")
    pbc.add_argument("--asset", default="usdc")
    pbc.add_argument(
        "--amount",
        default=None,
        help="Per-epoch reward per slot (self-managed mode only; managed mode derives this from --budget)",
    )
    pbc.add_argument("--budget", required=True)
    pbc.add_argument("--max-slots", type=int, default=None)
    pbc.add_argument("--epoch-length", type=int, default=None)
    pbc.add_argument("--deadline", type=int, default=None)
    pbc.add_argument("--k-blocks", type=int, default=None)
    pbc.add_argument("--duration-epochs", type=int, default=None)
    pbc.add_argument("--start-at", type=int, default=None)
    pbc.add_argument(
        "--chain",
        choices=("base", "arbitrum", "polygon", "anvil"),
        default=None,
        help="Target EVM chain (default: base, or inferred from <chain>/<token> in --asset)",
    )
    pbc.add_argument(
        "--testnet", action="store_true", help="Use testnet for --chain (e.g. Base Sepolia)"
    )
    pbc.add_argument(
        "--sponsor-address",
        required=True,
        help="Sponsor EVM address that will call createBounty()",
    )
    pbc.add_argument(
        "--self-managed",
        action="store_true",
        help="Sign the offer locally and run bounty verify each epoch (M14 self-managed flow)",
    )
    pbc.add_argument(
        "--verifier",
        action="append",
        help="Authorized verifier 0x...[:<npub_or_hex>] or 'self' for local 1-of-1 self-verifier (repeatable, 1..7; omit for managed 2-of-3 public verifiers)",
    )
    pbc.add_argument(
        "--threshold",
        type=int,
        default=None,
        help="M-of-N EIP-712 verifier quorum threshold (self-managed mode; default 1)",
    )
    pbc.add_argument(
        "--claim-grace-days",
        type=int,
        default=None,
        help="Claim window days after end_at (self-managed mode; min 3, default 14)",
    )
    pbc.add_argument(
        "--contract",
        default=None,
        help="Deployed ShardBeeEscrow contract address (optional canonical default on Base/Arbitrum/Polygon; required on Base Sepolia/anvil)",
    )
    pbc.add_argument(
        "--token",
        default=None,
        help="ERC-20 token address (anvil only; Base/Arbitrum/Polygon/Base Sepolia use canonical tokens)",
    )
    pbc.add_argument(
        "--catalog-url",
        default=None,
        help="Catalog HTTPS base URL used in managed mode to confirm non-inline .torrent availability (also SHARDBEE_CATALOG_URL)",
    )
    add_trusted_crawler_arg(pbc)
    pbc.set_defaults(func=_cmd_bounty)
    pbl = pb.add_parser("list", parents=[net], help="List known bounty offers")
    add_trusted_crawler_arg(pbl)
    pbl.set_defaults(func=_cmd_bounty)
    pbsug = pb.add_parser(
        "suggest",
        parents=[net],
        help="Read-only: list endangered verified OpenFace models annotated with local manifest/bounty status",
    )
    pbsug.add_argument("--limit", type=int, default=20)
    pbsug.add_argument("--of-api", default=DEFAULT_OF_API)
    pbsug.set_defaults(func=_cmd_bounty)
    pbp = pb.add_parser(
        "publish",
        parents=[net],
        help="Publish locally saved signed offer/accept events to relays (verifies on-chain funding for escrow)",
    )
    pbp.add_argument("bounty_id")
    pbp.add_argument("--event-id", default=None)
    pbp.add_argument(
        "--rpc-url",
        default=None,
        help="EVM JSON-RPC URL to verify on-chain funding before publishing",
    )
    add_trusted_crawler_arg(pbp)
    pbp.set_defaults(func=_cmd_bounty)
    pbe = pb.add_parser(
        "enroll",
        aliases=["enrol"],
        parents=[net],
        help="Seeder: enroll with Nostr key, endpoint, and payout address",
    )
    pbe.add_argument("bounty_id")
    pbe.add_argument("--endpoint", required=True)
    pbe.add_argument("--payout-address", required=True)
    pbe.add_argument("--sponsor", default=None)
    pbe.add_argument(
        "--rpc-url",
        default=None,
        help="Optional EVM JSON-RPC URL to verify on-chain escrow funding before enrolling",
    )
    add_trusted_crawler_arg(pbe)
    pbe.set_defaults(func=_cmd_bounty)
    pbs = pb.add_parser(
        "serve",
        parents=[net],
        help="Seeder: answer pending bounty challenges from local files (single bounty or --all [--auto-enroll])",
    )
    pbs.add_argument("bounty_id", nargs="?", default=None)
    pbs.add_argument(
        "--all",
        dest="serve_all",
        action="store_true",
        help="Serve all enrolled bounties over a single shared relay pool",
    )
    pbs.add_argument(
        "--auto-enroll",
        "--auto-enrol",
        dest="auto_enrol",
        action="store_true",
        help="With --all: automatically enroll in verified-funded bounties for locally seeded models",
    )
    pbs.add_argument(
        "--endpoint",
        default=None,
        help="Seeder reachable BitTorrent ip:port (required with --auto-enroll)",
    )
    pbs.add_argument(
        "--payout-address",
        default=None,
        help="Seeder EVM payout address (required with --auto-enroll)",
    )
    pbs.add_argument(
        "--rpc-url",
        action="append",
        default=[],
        help="Per-chain EVM JSON-RPC URL as <chain>=<url> (repeatable; used for mandatory funding checks with --auto-enroll)",
    )
    pbs.add_argument(
        "--trusted-sponsor",
        action="append",
        default=[],
        help="Sponsor/publisher npub or 64-hex pubkey to auto-enroll from (repeatable)",
    )
    pbs.add_argument(
        "--any-sponsor",
        action="store_true",
        help="With --auto-enroll: allow verified-funded escrow bounties from any sponsor",
    )
    pbs.add_argument(
        "--max-bounties",
        type=int,
        default=25,
        help="Operator limit on simultaneous active enrolled bounties with --all (default: 25)",
    )
    pbs.add_argument(
        "--enroll-interval",
        "--enrol-interval",
        dest="enrol_interval",
        type=float,
        default=60.0,
        help="Seconds between auto-enroll offer scans in --watch mode (default: 60)",
    )
    pbs.add_argument("--data-dir", default=None)
    pbs.add_argument("--now", type=int, default=None)
    pbs.add_argument("--sponsor", default=None)
    pbs.add_argument("--watch", action="store_true")
    pbs.add_argument("--poll-interval", type=float, default=2.0)
    pbs.add_argument("--max-seconds", type=float, default=0.0)
    add_trusted_crawler_arg(pbs)
    pbs.set_defaults(func=_cmd_bounty)
    pbv = pb.add_parser(
        "verify",
        parents=[net],
        help="Sponsor/Verifier: assign slots, issue challenges, verify proofs + BT probe, record awards or vouchers",
    )
    pbv.add_argument("bounty_id")
    pbv.add_argument(
        "--sponsor",
        default=None,
        help="Sponsor npub/hex (required when verifying as a non-sponsor escrow verifier)",
    )
    pbv.add_argument(
        "--assign-slots-only",
        action="store_true",
        help="Sponsor-only: assign and publish 33007 slots without running verifier challenges",
    )
    pbv.add_argument("--epoch", type=int, default=None)
    pbv.add_argument("--now", type=int, default=None)
    pbv.add_argument("--wait-s", type=float, default=None)
    pbv.add_argument("--jitter-s", type=float, default=None)
    pbv.add_argument("--issue-only", action="store_true")
    pbv.add_argument("--evaluate-only", action="store_true")
    add_trusted_crawler_arg(pbv)
    pbv.set_defaults(func=_cmd_bounty)
    pbvo = pb.add_parser(
        "vouchers",
        parents=[net],
        help="Seeder: sync, verify, and list cached Kind 33013 EVM escrow vouchers",
    )
    pbvo.add_argument("bounty_id")
    pbvo.add_argument("--address", default=None, help="Seeder EVM address filter")
    pbvo.add_argument("--sponsor", default=None, help="Sponsor npub/hex")
    pbvo.set_defaults(func=_cmd_bounty)
    pbcl = pb.add_parser(
        "claim",
        parents=[net],
        help="Seeder: build claim calldata/cast command or submit EIP-1559 claim TX to ShardBeeEscrow",
    )
    pbcl.add_argument("bounty_id")
    pbcl.add_argument("--address", default=None, help="Seeder EVM address")
    pbcl.add_argument("--sponsor", default=None, help="Sponsor npub/hex")
    pbcl.add_argument(
        "--rpc-url",
        default=None,
        help="EVM JSON-RPC URL to inspect claimed()/remaining or submit TX",
    )
    pbcl.add_argument(
        "--private-key-env",
        default=None,
        help="Env var holding EVM private key for direct EIP-1559 submission",
    )
    pbcl.add_argument(
        "--wait", action="store_true", help="Wait for transaction receipt after direct submission"
    )
    pbcl.add_argument(
        "--max-gas-limit",
        type=int,
        default=None,
        help="Override per-chain max gas limit safety cap for direct submission",
    )
    pbcl.add_argument(
        "--max-fee-gwei",
        default=None,
        help="Override per-chain maxFeePerGas safety cap in gwei",
    )
    pbcl.add_argument(
        "--max-priority-fee-gwei",
        default=None,
        help="Override per-chain maxPriorityFeePerGas safety cap in gwei",
    )
    pbcl.add_argument(
        "--max-tx-fee",
        default=None,
        help="Override per-chain worst-case native tx fee cap (ETH/POL decimal)",
    )
    pbcl.set_defaults(func=_cmd_bounty)
    pbrc = pb.add_parser(
        "reclaim",
        parents=[net],
        help="Sponsor: build reclaim calldata/cast command or submit EIP-1559 reclaim TX after claim_deadline",
    )
    pbrc.add_argument("bounty_id")
    pbrc.add_argument("--sponsor", default=None, help="Sponsor npub/hex")
    pbrc.add_argument(
        "--chain",
        choices=("base", "arbitrum", "polygon", "anvil"),
        default=None,
        help="Target EVM chain when reclaiming directly by 0x bytes32 bounty ID",
    )
    pbrc.add_argument("--testnet", action="store_true", help="Use testnet for --chain")
    pbrc.add_argument("--contract", default=None, help="Contract override for direct 0x reclaim")
    pbrc.add_argument("--rpc-url", default=None, help="EVM JSON-RPC URL")
    pbrc.add_argument(
        "--private-key-env",
        default=None,
        help="Env var holding sponsor EVM private key for direct EIP-1559 submission",
    )
    pbrc.add_argument(
        "--wait", action="store_true", help="Wait for transaction receipt after direct submission"
    )
    pbrc.add_argument(
        "--max-gas-limit",
        type=int,
        default=None,
        help="Override per-chain max gas limit safety cap for direct submission",
    )
    pbrc.add_argument(
        "--max-fee-gwei",
        default=None,
        help="Override per-chain maxFeePerGas safety cap in gwei",
    )
    pbrc.add_argument(
        "--max-priority-fee-gwei",
        default=None,
        help="Override per-chain maxPriorityFeePerGas safety cap in gwei",
    )
    pbrc.add_argument(
        "--max-tx-fee",
        default=None,
        help="Override per-chain worst-case native tx fee cap (ETH/POL decimal)",
    )
    pbrc.set_defaults(func=_cmd_bounty)
    pbst = pb.add_parser("status", parents=[net], help="Show bounty offer and assigned slots")
    pbst.add_argument("bounty_id")
    pbst.add_argument("--sponsor", default=None)
    pbst.set_defaults(func=_cmd_bounty)

    from shardbee.catalog.cli import add_catalog_args

    pcat = sub.add_parser("catalog", help="Public read-only web catalog commands").add_subparsers(
        dest="catalog_cmd", required=True
    )
    pcats = pcat.add_parser("serve", help="Run the public read-only catalog server")
    add_catalog_args(pcats)
    pcats.set_defaults(func=_cmd_catalog_serve)

    cur_leaf = argparse.ArgumentParser(add_help=False)
    cur_leaf.add_argument("--home", default=argparse.SUPPRESS)
    cur_leaf.add_argument("--relay", action="append", default=argparse.SUPPRESS)
    cur_leaf.add_argument("--allow-loopback", action="store_true", default=argparse.SUPPRESS)
    cur_leaf.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS)
    cur_leaf.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    cur_leaf.add_argument("--init", action="store_true", default=argparse.SUPPRESS)
    cur_leaf.add_argument("--timeout", type=float, default=argparse.SUPPRESS)

    pcur = sub.add_parser(
        "curate",
        help="Sign and manage Kind 33012 curator trust, review, and HF import control docs",
    )
    pcur.add_argument("--home", default=argparse.SUPPRESS)
    pcur.add_argument("--relay", action="append", default=None)
    pcur.add_argument("--allow-loopback", action="store_true")
    pcur.add_argument("--dry-run", action="store_true")
    pcur.add_argument("--json", action="store_true")
    pcur.add_argument("--init", action="store_true")
    pcur.add_argument("--timeout", type=float, default=10.0)
    pcur_sub = pcur.add_subparsers(dest="curate_cmd", required=True)

    pcur_who = pcur_sub.add_parser(
        "whoami", parents=[cur_leaf], help="Show active curator signer npub, relays, and cache path"
    )
    pcur_who.set_defaults(func=_cmd_curate)

    pcur_show = pcur_sub.add_parser(
        "show", parents=[cur_leaf], help="Fetch and display signed Kind 33012 curator documents"
    )
    pcur_show.add_argument(
        "--curator", default=None, help="Curator npub/hex to inspect (default: active signer)"
    )
    pcur_show.set_defaults(func=_cmd_curate)

    pcur_creator = pcur_sub.add_parser(
        "creator", parents=[cur_leaf], help="Manage verified creators (★ <Name> · Official)"
    )
    pcur_creator_sub = pcur_creator.add_subparsers(dest="curate_op", required=True)
    pcur_cr_add = pcur_creator_sub.add_parser(
        "add", parents=[cur_leaf], help="Grant verified creator badge"
    )
    pcur_cr_add.add_argument("pubkey", help="Creator npub or 64-hex pubkey")
    pcur_cr_add.add_argument("name", help="Verified display name (<= 48 chars)")
    pcur_cr_add.set_defaults(func=_cmd_curate)
    pcur_cr_rm = pcur_creator_sub.add_parser(
        "rm", parents=[cur_leaf], help="Revoke verified creator badge"
    )
    pcur_cr_rm.add_argument("pubkey", help="Creator npub or 64-hex pubkey")
    pcur_cr_rm.set_defaults(func=_cmd_curate)

    for grp_name, grp_help in (
        ("crawler", "Manage trusted crawler pubkeys"),
        ("feature", "Manage featured publisher pubkeys (independent of crawler/seedbox trust)"),
        ("ignore", "Manage ignored publisher pubkeys (overrides all grants)"),
        ("seedbox-publisher", "Manage trusted seedbox publisher pubkeys"),
    ):
        pg = pcur_sub.add_parser(grp_name, parents=[cur_leaf], help=grp_help)
        pg_sub = pg.add_subparsers(dest="curate_op", required=True)
        pg_add = pg_sub.add_parser("add", parents=[cur_leaf], help=f"Add pubkey to {grp_name}")
        pg_add.add_argument("pubkey", help="Target npub or 64-hex pubkey")
        pg_add.set_defaults(func=_cmd_curate)
        pg_rm = pg_sub.add_parser("rm", parents=[cur_leaf], help=f"Remove pubkey from {grp_name}")
        pg_rm.add_argument("pubkey", help="Target npub or 64-hex pubkey")
        pg_rm.set_defaults(func=_cmd_curate)

    pcur_pin = pcur_sub.add_parser(
        "pin", parents=[cur_leaf], help="Manage dynamic seedbox pins (btih, btmh, or org/repo)"
    )
    pcur_pin_sub = pcur_pin.add_subparsers(dest="curate_op", required=True)
    pcur_pin_add = pcur_pin_sub.add_parser("add", parents=[cur_leaf], help="Add seedbox pin")
    pcur_pin_add.add_argument("target", help="btih (40-hex), btmh (64-hex), or repo path")
    add_trusted_crawler_arg(pcur_pin_add)
    pcur_pin_add.set_defaults(func=_cmd_curate)
    pcur_pin_rm = pcur_pin_sub.add_parser("rm", parents=[cur_leaf], help="Remove seedbox pin")
    pcur_pin_rm.add_argument("target", help="btih (40-hex), btmh (64-hex), or repo path")
    pcur_pin_rm.set_defaults(func=_cmd_curate)

    pcur_rev = pcur_sub.add_parser(
        "review", parents=[cur_leaf], help="Inspect crawler pending review queue via Nostr"
    )
    pcur_rev.add_argument(
        "--crawler", default=None, help="Target crawler npub/hex (default: trusted crawler)"
    )
    pcur_rev.set_defaults(func=_cmd_curate)

    pcur_app = pcur_sub.add_parser(
        "approve", parents=[cur_leaf], help="Remotely approve a pending review item via Kind 33012"
    )
    pcur_app.add_argument("btih", help="40-hex BTIH or unique hex prefix (>= 4 chars)")
    pcur_app.add_argument(
        "--license",
        default=None,
        help="Optional license override (display string or SPDX identifier)",
    )
    pcur_app.add_argument("--crawler", default=None, help="Target crawler npub/hex")
    pcur_app.add_argument("--repo", default=None, help="Optional normalized repo override")
    pcur_app.add_argument("--reason", default=None, help="Optional short audit note")
    pcur_app.add_argument(
        "--force",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    pcur_app.set_defaults(func=_cmd_curate)

    pcur_rej = pcur_sub.add_parser(
        "reject", parents=[cur_leaf], help="Remotely reject a pending review item via Kind 33012"
    )
    pcur_rej.add_argument("btih", help="40-hex BTIH or unique hex prefix (>= 4 chars)")
    pcur_rej.add_argument("--crawler", default=None, help="Target crawler npub/hex")
    pcur_rej.add_argument("--reason", default=None, help="Optional rejection reason")
    pcur_rej.set_defaults(func=_cmd_curate)

    for ds_cmd, ds_help in (
        ("approve-dataset", "Approve a dataset revision for catalog listing via Kind 33012"),
        ("reject-dataset", "Reject/hide a dataset revision from catalog listing via Kind 33012"),
    ):
        pcur_ds = pcur_sub.add_parser(ds_cmd, parents=[cur_leaf], help=ds_help)
        pcur_ds.add_argument("target", help="Dataset target: <npub>/datasets/<org>/<name>")
        pcur_ds.add_argument("--revision", required=True, help="40-hex dataset revision")
        pcur_ds.add_argument("--reason", default=None, help="Optional short audit note")
        pcur_ds.set_defaults(func=_cmd_curate)

    pcur_ihf = pcur_sub.add_parser(
        "import-hf",
        parents=[cur_leaf],
        help="Request an on-demand zero-disk Hugging Face streaming import via Kind 33012",
    )
    pcur_ihf.add_argument("spec", help="Hugging Face model spec: <org>/<repo>[@<revision>]")
    pcur_ihf.add_argument("--crawler", default=None, help="Target crawler npub/hex")
    pcur_ihf.add_argument(
        "--pin", action="store_true", help="Also pin <org>/<repo> in shardbee:curator:trust"
    )
    pcur_ihf.add_argument(
        "--max-size", type=int, default=None, help="Optional per-request size cap in GB"
    )
    pcur_ihf.add_argument(
        "--files-from",
        default=None,
        help="Path to UTF-8 newline-delimited list of exact relative files for selective GGUF import (requires @<40-hex>)",
    )
    pcur_ihf.add_argument(
        "--wait",
        action="store_true",
        help="Poll shardbee:crawler:status until the import reaches a terminal state",
    )
    pcur_ihf.add_argument(
        "--wait-timeout",
        type=float,
        default=600.0,
        help="Max seconds to wait with --wait (default: 600)",
    )
    pcur_ihf.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Seconds between status polls with --wait (default: 2.0)",
    )
    pcur_ihf.set_defaults(func=_cmd_curate)

    pcur_cds = pcur_sub.add_parser(
        "clear-dataset-imports",
        parents=[cur_leaf],
        help="Remove dataset requests from shardbee:curator:hf-imports while keeping model requests",
    )
    pcur_cds.set_defaults(func=_cmd_curate)

    pcur_csi = pcur_sub.add_parser(
        "clear-selective-imports",
        parents=[cur_leaf],
        help="Remove selective requests from shardbee:curator:hf-imports while keeping other requests",
    )
    pcur_csi.set_defaults(func=_cmd_curate)

    pcur_st = pcur_sub.add_parser(
        "status", parents=[cur_leaf], help="Show crawler review, decision, HF job & budget status"
    )
    pcur_st.add_argument("--crawler", default=None, help="Target crawler npub/hex")
    pcur_st.set_defaults(func=_cmd_curate)
    return p


def _format_bytes_human(num_bytes: int) -> str:
    val = float(max(0, int(num_bytes)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1000.0 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1000.0
    return f"{val:.1f} TB"


def _curate_err(
    msg: str, *, as_json: bool, code: int = 1, extra: dict[str, Any] | None = None
) -> int:
    if as_json:
        payload: dict[str, Any] = {"ok": False, "error": msg}
        if extra:
            payload.update(extra)
        print(json.dumps(payload, indent=2))
    else:
        print(f"error: {msg}", file=sys.stderr)
    return code


def _curate_publish_dict(res: CuratorPublishResult) -> dict[str, Any]:
    return {
        "d_tag": res.d_tag,
        "event_id": res.event.id,
        "pubkey": res.event.pubkey,
        "npub": format_npub_short(res.event.pubkey),
        "created_at": res.event.created_at,
        "previous_event_id": res.previous_event.id if res.previous_event is not None else None,
        "dry_run": res.dry_run,
        "readback_verified": res.readback_verified,
        "ack_results": {
            url: {"ok": ok, "message": msg} for url, (ok, msg) in res.ack_results.items()
        },
        "body": res.body,
    }


async def _curate_resolve_crawler(
    explicit_crawler: str | None,
    *,
    relays: Sequence[str],
    signer_pubkey: str,
    home: Path | str | None,
    allow_loopback: bool,
    timeout: float,
) -> str:
    if explicit_crawler is not None and explicit_crawler.strip():
        return parse_pubkey_hex(explicit_crawler)
    if relays:
        with contextlib.suppress(Exception):
            docs, _ok, _trunc = await fetch_curator_docs(
                relays,
                authors=[signer_pubkey],
                d_tags=[CURATOR_TRUST_D],
                allow_loopback=allow_loopback,
                timeout=timeout,
            )
            entry = docs.get((signer_pubkey, CURATOR_TRUST_D))
            if entry is not None:
                crawlers = entry[1].get("trusted_crawlers") or ()
                if crawlers:
                    return str(crawlers[0])
    with contextlib.suppress(CuratorError):
        cached = load_local_curator_cache(home, signer_pubkey, CURATOR_TRUST_D)
        if cached is not None:
            crawlers = cached[1].get("trusted_crawlers") or ()
            if crawlers:
                return str(crawlers[0])
    return parse_pubkey_hex(DEFAULT_CRAWLER_NPUB)


def _curate_match_review_target(
    prefix_raw: str,
    status_body: dict[str, Any],
    *,
    allow_rejected_override: bool = False,
) -> dict[str, Any]:
    prefix = prefix_raw.strip().lower()
    if len(prefix) < 4 or not all(c in "0123456789abcdef" for c in prefix) or len(prefix) > 40:
        raise CuratorError(f"btih prefix must be 4..40 lowercase hex chars, got {prefix_raw!r}")
    items = list((status_body.get("review") or {}).get("items") or ())
    matches = [it for it in items if str(it.get("btih", "")).lower().startswith(prefix)]
    if len(matches) == 1:
        return dict(matches[0])
    if len(matches) > 1:
        choices = ", ".join(f"{m['btih'][:12]} ({m.get('repo', '')})" for m in matches[:6])
        raise CuratorError(
            f"ambiguous btih prefix {prefix_raw!r} matched {len(matches)} pending items: {choices}"
        )
    if allow_rejected_override:
        rej_matches: dict[tuple[str, str], dict[str, Any]] = {}
        for dec in status_body.get("decisions") or ():
            btih = str(dec.get("btih", "")).lower()
            if dec.get("status") == "rejected" and btih.startswith(prefix):
                csha = str(dec.get("candidate_sha256", "")).lower()
                rej_matches[(btih, csha)] = {
                    "btih": btih,
                    "candidate_sha256": csha,
                    "repo": str(dec.get("repo", "")),
                    "reason": str(dec.get("reason", "")),
                    "license_hint": str(dec.get("license_hint") or dec.get("license") or ""),
                    "incompatible_license": bool(dec.get("incompatible_license", False)),
                }
        if len(rej_matches) == 1:
            return next(iter(rej_matches.values()))
        if len(rej_matches) > 1:
            choices = ", ".join(btih[:12] for btih, _ in sorted(rej_matches)[:6])
            raise CuratorError(
                f"ambiguous btih prefix {prefix_raw!r} matched {len(rej_matches)} rejected items: {choices}"
            )
    raise CuratorError(f"no pending review item matching btih prefix {prefix_raw!r}")


def _curate_parse_hf_spec(spec: str) -> tuple[str, str]:
    raw = spec.strip()
    if not raw:
        raise CuratorError("HF model spec must be <org>/<repo>[@<revision>]")
    if "@" in raw:
        repo_part, rev_part = raw.split("@", 1)
    else:
        repo_part, rev_part = raw, "main"
    repo = validate_curator_repo(repo_part, require_org_model=True)
    revision = validate_hf_revision(rev_part)
    return repo, revision


def _cmd_curate(a: argparse.Namespace) -> int:
    as_json = bool(getattr(a, "json", False))
    dry_run = bool(getattr(a, "dry_run", False))
    init_doc = bool(getattr(a, "init", False))
    allow_loopback = bool(getattr(a, "allow_loopback", False))
    timeout = max(1.0, float(getattr(a, "timeout", 10.0)))
    home_opt = getattr(a, "home", None)
    paths = get_paths(home_opt)
    resolved = _resolve_cli_relays(a, paths)
    relays = resolved.relays
    cmd = str(getattr(a, "curate_cmd", ""))

    try:
        if cmd == "whoami":
            kp = load_keypair(paths)
            out = {
                "ok": True,
                "npub": kp.npub,
                "pubkey": kp.pubkey_hex,
                "home": str(paths.data_dir),
                "relays": list(relays),
                "cache_dir": str(
                    curator_cache_path(home_opt, kp.pubkey_hex, CURATOR_TRUST_D).parent
                ),
            }
            if as_json:
                return _jprint(out)
            print(f"npub:   {out['npub']}")
            print(f"pubkey: {out['pubkey']}")
            print(f"home:   {out['home']}")
            print(f"relays: {', '.join(relays) if relays else '(none)'}")
            return 0

        if cmd == "show":
            target_raw = getattr(a, "curator", None)
            if target_raw:
                target_pk = parse_pubkey_hex(target_raw)
            else:
                target_pk = load_keypair(paths).pubkey_hex
            slots = [CURATOR_TRUST_D, CURATOR_REVIEW_D, CURATOR_HF_IMPORTS_D]
            docs, ok_relays, truncated = asyncio.run(
                fetch_curator_docs(
                    relays,
                    authors=[target_pk],
                    d_tags=slots,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )
            payload: dict[str, Any] = {
                "ok": True,
                "curator": target_pk,
                "npub": format_npub_short(target_pk),
                "relays": list(relays),
                "ok_relays": ok_relays,
                "truncated": truncated,
                "documents": {},
            }
            for slot in slots:
                entry = docs.get((target_pk, slot))
                if entry is not None:
                    ev, body = entry
                    payload["documents"][slot] = {
                        "event_id": ev.id,
                        "created_at": ev.created_at,
                        "body": body,
                    }
                else:
                    payload["documents"][slot] = None
            if as_json:
                return _jprint(payload)
            print(f"Curator: {payload['npub']} ({target_pk})")
            print(f"Relays answered: {ok_relays}/{len(relays)}")
            for slot in slots:
                doc = payload["documents"][slot]
                if doc is None:
                    print(f"\n[{slot}] (not published)")
                else:
                    print(f"\n[{slot}] event={doc['event_id'][:12]} created_at={doc['created_at']}")
                    print(json.dumps(doc["body"], indent=2))
            return 0

        if cmd in {
            "creator",
            "crawler",
            "feature",
            "ignore",
            "seedbox-publisher",
            "pin",
        }:
            kp = load_keypair(paths)
            op = str(getattr(a, "curate_op", ""))
            changed_box = [False]

            if cmd == "creator":
                target_pk = parse_pubkey_hex(a.pubkey)
                label = validate_creator_label(a.name) if op == "add" else ""

                def _mutate_trust(body: dict[str, Any]) -> dict[str, Any]:
                    vc = dict(body.get("verified_creators") or {})
                    if op == "add":
                        changed_box[0] = vc.get(target_pk) != label
                        vc[target_pk] = label
                    else:
                        changed_box[0] = target_pk in vc
                        vc.pop(target_pk, None)
                    body["verified_creators"] = vc
                    return body
            elif cmd == "pin":
                pin_val = validate_seedbox_pin(a.target)
                if op == "add":
                    tc_set = parse_trusted_crawlers(getattr(a, "trusted_crawler", None))
                    low_pin = pin_val.lower()
                    is_hex40 = len(low_pin) == 40 and all(c in "0123456789abcdef" for c in low_pin)
                    is_hex64 = len(low_pin) == 64 and all(c in "0123456789abcdef" for c in low_pin)
                    if is_dataset_repo(pin_val) or is_hex40 or is_hex64:

                        async def _collect_pin_manifests() -> list[tuple[Event, dict[str, Any]]]:
                            def _pin_matches(b: dict[str, Any]) -> bool:
                                p0 = primary_torrent_entry(b)
                                return (
                                    (is_dataset_repo(pin_val) and b.get("repo") == pin_val)
                                    or (is_hex40 and str(p0.get("btih", "")).lower() == low_pin)
                                    or (is_hex64 and str(p0.get("btmh", "")).lower() == low_pin)
                                )

                            found_evs: dict[str, tuple[Event, dict[str, Any]]] = {}
                            if paths.db_path.is_file():
                                with open_store(paths.db_path) as st_p:
                                    for ev_s, b_s in st_p.list_manifests_by_hf_or_repo(
                                        asset_type=None
                                    ):
                                        if _pin_matches(b_s):
                                            found_evs[ev_s.id] = (ev_s, b_s)
                            if relays:
                                flt: dict[str, Any] = {"kinds": [KIND_MANIFEST]}
                                if is_dataset_repo(pin_val):
                                    flt["#t"] = [f"repo:{pin_val}"]
                                elif is_hex40:
                                    flt["#x"] = [low_pin]
                                else:
                                    flt["#i"] = [f"btmh:{low_pin}"]
                                async with RelayPool(
                                    relays, timeout=timeout, allow_loopback=allow_loopback
                                ) as pool:
                                    for ev_r in await pool.query([flt]):
                                        if ev_r.id in found_evs:
                                            continue
                                        try:
                                            b_r = verify_manifest_event(ev_r)
                                        except (ManifestError, safety.SafetyError, ValueError):
                                            continue
                                        if _pin_matches(b_r):
                                            found_evs[ev_r.id] = (ev_r, b_r)
                            return list(found_evs.values())

                        matched = asyncio.run(_collect_pin_manifests())
                        ds_matches = [(ev_m, b_m) for ev_m, b_m in matched if is_dataset_body(b_m)]
                        model_matches = [
                            (ev_m, b_m) for ev_m, b_m in matched if not is_dataset_body(b_m)
                        ]
                        if is_dataset_repo(pin_val) or (ds_matches and not model_matches):
                            eligible_found = False
                            last_reason = "no eligible dataset release found"
                            for ev_m, b_m in ds_matches:
                                ok_e, rsn_e = release_eligible(
                                    b_m, ev_m.pubkey, trusted_crawlers=tc_set
                                )
                                if ok_e:
                                    eligible_found = True
                                    break
                                last_reason = rsn_e
                            if not eligible_found:
                                return _curate_err(
                                    f"this dataset can't be pinned: {last_reason}",
                                    as_json=as_json,
                                )

                def _mutate_trust(body: dict[str, Any]) -> dict[str, Any]:
                    cur_pins = list(body.get("seedbox_pins") or ())
                    low = pin_val.lower()
                    if op == "add":
                        if not any(p.lower() == low for p in cur_pins):
                            cur_pins.append(pin_val)
                            changed_box[0] = True
                    else:
                        new_pins = [p for p in cur_pins if p.lower() != low]
                        changed_box[0] = len(new_pins) != len(cur_pins)
                        cur_pins = new_pins
                    body["seedbox_pins"] = cur_pins
                    return body
            else:
                field_map = {
                    "crawler": "trusted_crawlers",
                    "feature": "featured_publishers",
                    "ignore": "ignored_publishers",
                    "seedbox-publisher": "seedbox_publishers",
                }
                field = field_map[cmd]
                target_pk = parse_pubkey_hex(a.pubkey)

                def _mutate_trust(body: dict[str, Any]) -> dict[str, Any]:
                    cur_list = list(body.get(field) or ())
                    if op == "add":
                        if target_pk not in cur_list:
                            cur_list.append(target_pk)
                            changed_box[0] = True
                    else:
                        if target_pk in cur_list:
                            cur_list = [x for x in cur_list if x != target_pk]
                            changed_box[0] = True
                    body[field] = cur_list
                    return body

            res = asyncio.run(
                rmw_curator_document(
                    kp,
                    CURATOR_TRUST_D,
                    _mutate_trust,
                    relays=relays,
                    home=home_opt,
                    init=init_doc,
                    dry_run=dry_run,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )
            out = {"ok": True, "changed": changed_box[0], **_curate_publish_dict(res)}
            if as_json:
                return _jprint(out)
            prefix = "[dry-run] " if dry_run else ""
            print(
                f"{prefix}updated {res.d_tag} (event={res.event.id[:12]}, "
                f"created_at={res.event.created_at}, readback={'ok' if res.readback_verified else 'skipped'})"
            )
            return 0

        if cmd == "status":
            signer_pk = None
            with contextlib.suppress(FileNotFoundError):
                signer_pk = load_keypair(paths).pubkey_hex
            crawler_pk = (
                parse_pubkey_hex(a.crawler)
                if getattr(a, "crawler", None)
                else asyncio.run(
                    _curate_resolve_crawler(
                        None,
                        relays=relays,
                        signer_pubkey=signer_pk or parse_pubkey_hex(DEFAULT_CRAWLER_NPUB),
                        home=home_opt,
                        allow_loopback=allow_loopback,
                        timeout=timeout,
                    )
                )
            )
            docs, ok_relays, truncated = asyncio.run(
                fetch_curator_docs(
                    relays,
                    authors=[crawler_pk],
                    d_tags=[CRAWLER_STATUS_D],
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )
            entry = docs.get((crawler_pk, CRAWLER_STATUS_D))
            if entry is None:
                return _curate_err(
                    f"no {CRAWLER_STATUS_D} status snapshot found for crawler {format_npub_short(crawler_pk)}",
                    as_json=as_json,
                )
            ev, body = entry
            out = {
                "ok": True,
                "crawler": crawler_pk,
                "crawler_npub": format_npub_short(crawler_pk),
                "event_id": ev.id,
                "created_at": ev.created_at,
                "ok_relays": ok_relays,
                "truncated": truncated,
                "status": body,
            }
            if as_json:
                return _jprint(out)
            budget = body["hf_budget"]
            print(
                f"Crawler: {out['crawler_npub']} (event={ev.id[:12]}, updated_at={body['updated_at']})"
            )
            print(
                f"Pending review: {body['review']['pending_total']} "
                f"(shown: {len(body['review']['items'])})"
            )
            print(
                f"HF budget ({budget['day']}): "
                f"{_format_bytes_human(budget['used_bytes'])} / "
                f"{_format_bytes_human(budget['limit_bytes'])}"
            )
            if body["decisions"]:
                print(f"\nRecent decisions ({len(body['decisions'])}):")
                for d in body["decisions"][:10]:
                    print(
                        f"  {d['btih'][:12]}  {d['action']:<7}  {d['status']:<15}  "
                        f"{d.get('repo', '')}  {d.get('reason', '')}".rstrip()
                    )
            if body["hf_jobs"]:
                print(f"\nHF streaming jobs ({len(body['hf_jobs'])}):")
                for j in body["hf_jobs"][:10]:
                    rid = j["request_id"] or "(trending)"
                    print(
                        f"  {rid:<16}  {j['state']:<15}  {j['repo']}@{j['revision'] or '-'}  "
                        f"{_format_bytes_human(j['bytes_done'])}/{_format_bytes_human(j['bytes_total'])}  "
                        f"{j.get('reason', '')}".rstrip()
                    )
            return 0

        if cmd == "review":
            signer_pk = None
            with contextlib.suppress(FileNotFoundError):
                signer_pk = load_keypair(paths).pubkey_hex
            crawler_pk = asyncio.run(
                _curate_resolve_crawler(
                    getattr(a, "crawler", None),
                    relays=relays,
                    signer_pubkey=signer_pk or parse_pubkey_hex(DEFAULT_CRAWLER_NPUB),
                    home=home_opt,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )

            async def _fetch_review_view() -> tuple[
                tuple[Event, dict[str, Any]] | None,
                tuple[Event, dict[str, Any]] | None,
            ]:
                st_docs, _ok, _tr = await fetch_curator_docs(
                    relays,
                    authors=[crawler_pk],
                    d_tags=[CRAWLER_STATUS_D],
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
                rev_entry: tuple[Event, dict[str, Any]] | None = None
                if signer_pk is not None:
                    rev_docs, _ok2, _tr2 = await fetch_curator_docs(
                        relays,
                        authors=[signer_pk],
                        d_tags=[CURATOR_REVIEW_D],
                        allow_loopback=allow_loopback,
                        timeout=timeout,
                    )
                    rev_entry = rev_docs.get((signer_pk, CURATOR_REVIEW_D))
                    if rev_entry is None:
                        with contextlib.suppress(CuratorError):
                            rev_entry = load_local_curator_cache(
                                home_opt, signer_pk, CURATOR_REVIEW_D
                            )
                return st_docs.get((crawler_pk, CRAWLER_STATUS_D)), rev_entry

            st_entry, rev_entry = asyncio.run(_fetch_review_view())
            if st_entry is None:
                return _curate_err(
                    f"no {CRAWLER_STATUS_D} status snapshot found for crawler {format_npub_short(crawler_pk)}",
                    as_json=as_json,
                )
            st_ev, st_body = st_entry
            curator_dec_map: dict[tuple[str, str], dict[str, Any]] = {}
            if rev_entry is not None:
                for d in rev_entry[1].get("decisions") or ():
                    if str(d.get("crawler", "")).lower() == crawler_pk:
                        k = (
                            str(d["btih"]).lower(),
                            str(d["candidate_sha256"]).lower(),
                        )
                        prev = curator_dec_map.get(k)
                        if prev is None or int(d["decided_at"]) >= int(prev["decided_at"]):
                            curator_dec_map[k] = dict(d)
            crawler_dec_map: dict[tuple[str, str], dict[str, Any]] = {}
            for d in st_body.get("decisions") or ():
                k = (str(d["btih"]).lower(), str(d["candidate_sha256"]).lower())
                crawler_dec_map.setdefault(k, dict(d))

            enriched_items: list[dict[str, Any]] = []
            for it in st_body["review"]["items"]:
                k = (str(it["btih"]).lower(), str(it["candidate_sha256"]).lower())
                enriched_items.append(
                    {
                        **it,
                        "curator_decision": curator_dec_map.get(k),
                        "crawler_decision": crawler_dec_map.get(k),
                    }
                )
            out = {
                "ok": True,
                "crawler": crawler_pk,
                "crawler_npub": format_npub_short(crawler_pk),
                "status_event_id": st_ev.id,
                "updated_at": st_body["updated_at"],
                "pending_total": st_body["review"]["pending_total"],
                "items": enriched_items,
            }
            if as_json:
                return _jprint(out)
            print(
                f"Review queue for {out['crawler_npub']}: "
                f"{out['pending_total']} pending (showing {len(enriched_items)})"
            )
            if not enriched_items:
                print("  (empty)")
            for it in enriched_items:
                cdec = it["curator_decision"]
                sdec = it["crawler_decision"]
                ov = ""
                if sdec is not None:
                    ov = f"  crawler={sdec['status']}"
                elif cdec is not None:
                    ov = f"  curator={cdec['action']}(pending)"
                print(
                    f"  {it['btih'][:12]}  {it['repo'] or '(unnamed)'}  "
                    f"src={it['source']}  size={_format_bytes_human(it['bytes'])}  "
                    f"files={it['file_count']}  lic={it['license_hint'] or '-'}{ov}"
                )
                if it["reason"]:
                    print(f"    reason: {it['reason']}")
                if it["source_url"]:
                    print(f"    url:    {it['source_url']}")
            return 0

        if cmd in ("approve", "reject"):
            kp = load_keypair(paths)
            crawler_pk = asyncio.run(
                _curate_resolve_crawler(
                    getattr(a, "crawler", None),
                    relays=relays,
                    signer_pubkey=kp.pubkey_hex,
                    home=home_opt,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )
            st_docs, _ok, _tr = asyncio.run(
                fetch_curator_docs(
                    relays,
                    authors=[crawler_pk],
                    d_tags=[CRAWLER_STATUS_D],
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )
            st_entry = st_docs.get((crawler_pk, CRAWLER_STATUS_D))
            if st_entry is None:
                return _curate_err(
                    f"cannot {cmd}: no {CRAWLER_STATUS_D} snapshot found for crawler "
                    f"{format_npub_short(crawler_pk)}",
                    as_json=as_json,
                )
            _st_ev, st_body = st_entry
            target = _curate_match_review_target(
                a.btih,
                st_body,
                allow_rejected_override=(cmd == "approve"),
            )

            eff_lic: str | None = None
            eff_repo: str | None = None
            if cmd == "approve":
                raw_lic = getattr(a, "license", None)
                if raw_lic is not None and str(raw_lic).strip():
                    try:
                        eff_lic = normalize_license(
                            raw_lic,
                            max_len=CURATOR_MAX_LICENSE_LEN,
                            reject_openface=True,
                        )
                    except ValueError as exc:
                        return _curate_err(str(exc), as_json=as_json)
                if getattr(a, "repo", None):
                    eff_repo = validate_curator_repo(a.repo, require_org_model=False)

            reason_str = (getattr(a, "reason", None) or "").strip() or None
            status_decs = list(st_body.get("decisions") or ())
            status_rev = st_body.get("review") or {}
            status_items = list(status_rev.get("items") or ())
            ack_keys: set[tuple[str, str, str]] = {
                (
                    crawler_pk,
                    str(d["btih"]).lower(),
                    str(d["candidate_sha256"]).lower(),
                )
                for d in status_decs
                if d.get("status") in TERMINAL_DECISION_STATUSES
            }
            active_review_pairs = {
                (str(it["btih"]).lower(), str(it["candidate_sha256"]).lower())
                for it in status_items
            }
            pending_ack_pairs = {
                (str(d["btih"]).lower(), str(d["candidate_sha256"]).lower())
                for d in status_decs
                if d.get("status") == "pending_ack"
            }
            all_pending_visible = int(status_rev.get("pending_total", 0)) == len(status_items)
            full_dec_window = len(status_decs) >= MAX_STATUS_DECISIONS
            oldest_dec_ts = min((int(d.get("decided_at", 0)) for d in status_decs), default=0)
            my_newest_dec_ts = max(
                (
                    int(d.get("decided_at", 0))
                    for d in status_decs
                    if str(d.get("curator", "")).lower() == kp.pubkey_hex
                ),
                default=0,
            )
            target_key = (crawler_pk, target["btih"], target["candidate_sha256"])

            def _is_prunable_decision(d: dict[str, Any]) -> bool:
                d_cr = str(d.get("crawler", "")).lower()
                d_pair = (
                    str(d.get("btih", "")).lower(),
                    str(d.get("candidate_sha256", "")).lower(),
                )
                if (d_cr, d_pair[0], d_pair[1]) == target_key or d_cr != crawler_pk:
                    return False
                if d_pair in active_review_pairs or d_pair in pending_ack_pairs:
                    return False
                d_ts = int(d.get("decided_at", 0))
                return (
                    all_pending_visible
                    or (full_dec_window and d_ts < oldest_dec_ts)
                    or (my_newest_dec_ts > 0 and d_ts < my_newest_dec_ts)
                )

            def _mutate_review(body: dict[str, Any]) -> dict[str, Any]:
                decs = list(body.get("decisions") or ())
                prev_ts = 0
                kept: list[dict[str, Any]] = []
                for d in decs:
                    k = (
                        str(d.get("crawler", "")).lower(),
                        str(d.get("btih", "")).lower(),
                        str(d.get("candidate_sha256", "")).lower(),
                    )
                    if k == target_key:
                        prev_ts = max(prev_ts, int(d.get("decided_at", 0)))
                    else:
                        kept.append(d)
                decided_at = max(prev_ts + 1, int(time.time())) if prev_ts > 0 else int(time.time())
                new_dec: dict[str, Any] = {
                    "crawler": crawler_pk,
                    "btih": target["btih"],
                    "candidate_sha256": target["candidate_sha256"],
                    "action": cmd,
                    "decided_at": decided_at,
                }
                if eff_lic is not None:
                    new_dec["license"] = eff_lic
                if eff_repo is not None:
                    new_dec["repo"] = eff_repo
                if reason_str is not None:
                    new_dec["reason"] = reason_str
                kept.append(new_dec)
                body["decisions"] = kept
                return body

            res = asyncio.run(
                rmw_curator_document(
                    kp,
                    CURATOR_REVIEW_D,
                    _mutate_review,
                    relays=relays,
                    home=home_opt,
                    init=init_doc,
                    dry_run=dry_run,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                    acknowledged_keys=ack_keys,
                    is_prunable=_is_prunable_decision,
                )
            )
            out = {
                "ok": True,
                "action": cmd,
                "crawler": crawler_pk,
                "btih": target["btih"],
                "candidate_sha256": target["candidate_sha256"],
                "license": eff_lic,
                "repo": eff_repo or target.get("repo", ""),
                **_curate_publish_dict(res),
            }
            if as_json:
                return _jprint(out)
            prefix = "[dry-run] " if dry_run else ""
            print(
                f"{prefix}{cmd} {target['btih'][:12]} (candidate={target['candidate_sha256'][:12]}) "
                f"-> event={res.event.id[:12]}"
            )
            return 0

        if cmd in ("approve-dataset", "reject-dataset"):
            kp = load_keypair(paths)
            raw_target = str(getattr(a, "target", "")).strip()
            if "/" not in raw_target:
                return _curate_err(
                    "dataset target must be <npub>/datasets/<org>/<name>", as_json=as_json
                )
            pub_part, repo = raw_target.split("/", 1)
            pub_hex = parse_pubkey_hex(pub_part)
            if not is_dataset_repo(repo):
                return _curate_err(
                    "dataset target repo must start with 'datasets/'", as_json=as_json
                )
            segs = safety.validate_rel_path(repo)
            if len(segs) not in (2, 3):
                return _curate_err(
                    "dataset target repo must be datasets/<slug> or datasets/<org>/<name>",
                    as_json=as_json,
                )
            rev = str(getattr(a, "revision", "")).strip().lower()
            if len(rev) != 40 or any(c not in "0123456789abcdef" for c in rev):
                return _curate_err("--revision must be a 40-hex revision", as_json=as_json)

            async def _fetch_ds_manifest() -> tuple[Event, dict[str, Any]]:
                async with RelayPool(
                    relays, timeout=timeout, allow_loopback=allow_loopback
                ) as pool:
                    evs = await pool.query(
                        [
                            {
                                "kinds": [KIND_MANIFEST],
                                "authors": [pub_hex],
                                "#d": [f"{repo}@{rev}"],
                            }
                        ]
                    )
                winner: tuple[Event, dict[str, Any]] | None = None
                for ev in evs:
                    if ev.pubkey != pub_hex:
                        continue
                    try:
                        body = verify_manifest_event(ev, expected_pubkey=pub_hex)
                    except (ManifestError, safety.SafetyError, ValueError):
                        continue
                    if (
                        manifest_asset_type(body) != "dataset"
                        or body.get("repo") != repo
                        or body.get("revision") != rev
                    ):
                        continue
                    if winner is None or select_winning_event(winner[0], ev) is ev:
                        winner = (ev, body)
                if winner is None:
                    raise CuratorError(
                        f"verified dataset manifest not found on relays for {pub_part}/{repo}@{rev}"
                    )
                return winner

            _m_ev, m_body = asyncio.run(_fetch_ds_manifest())
            btih = str(primary_torrent_entry(m_body)["btih"]).lower()
            digest = manifest_digest(m_body)
            lic = str(m_body.get("license") or "")
            lic_open = is_open_dataset_license(lic)
            total_bytes = sum(int(f["size"]) for f in (m_body.get("files") or ()))
            file_count = len(m_body.get("files") or ())
            action = "approve" if cmd == "approve-dataset" else "reject"
            reason_str = (getattr(a, "reason", None) or "").strip() or None
            target_key = (pub_hex, btih, digest)

            def _mutate_ds_review(body: dict[str, Any]) -> dict[str, Any]:
                decs = list(body.get("decisions") or ())
                prev_ts = 0
                kept: list[dict[str, Any]] = []
                for d in decs:
                    k = (
                        str(d.get("crawler", "")).lower(),
                        str(d.get("btih", "")).lower(),
                        str(d.get("candidate_sha256", "")).lower(),
                    )
                    if k == target_key:
                        prev_ts = max(prev_ts, int(d.get("decided_at", 0)))
                    else:
                        kept.append(d)
                decided_at = max(prev_ts + 1, int(time.time())) if prev_ts > 0 else int(time.time())
                new_dec: dict[str, Any] = {
                    "crawler": pub_hex,
                    "btih": btih,
                    "candidate_sha256": digest,
                    "repo": repo,
                    "action": action,
                    "decided_at": decided_at,
                }
                if reason_str is not None:
                    new_dec["reason"] = reason_str
                kept.append(new_dec)
                body["decisions"] = kept
                return body

            pub_npub = format_npub_short(pub_hex)
            lic_status = "open" if lic_open else "contested"
            if not as_json:
                print(f"Publisher: {pub_npub} ({pub_hex})")
                print(f"Repo:      {repo}@{rev}")
                print(f"License:   {lic} ({lic_status})")
                print(f"Size:      {total_bytes} bytes ({file_count} files)")
                print(f"Digest:    {digest}")

            res = asyncio.run(
                rmw_curator_document(
                    kp,
                    CURATOR_REVIEW_D,
                    _mutate_ds_review,
                    relays=relays,
                    home=home_opt,
                    init=init_doc,
                    dry_run=dry_run,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )
            out = {
                "ok": True,
                "action": action,
                "publisher": pub_hex,
                "publisher_npub": pub_npub,
                "repo": repo,
                "revision": rev,
                "license": lic,
                "license_status": lic_status,
                "total_bytes": total_bytes,
                "file_count": file_count,
                "btih": btih,
                "manifest_digest": digest,
                **_curate_publish_dict(res),
            }
            if as_json:
                return _jprint(out)
            prefix = "[dry-run] " if dry_run else ""
            print(f"{prefix}{action}-dataset -> event={res.event.id[:12]}")
            return 0

        if cmd in {"clear-dataset-imports", "clear-selective-imports"}:
            kp = load_keypair(paths)
            is_selective_clear = cmd == "clear-selective-imports"
            removed_box: list[dict[str, Any]] = []

            def _mutate_clear_imports(body: dict[str, Any]) -> dict[str, Any]:
                kept: list[dict[str, Any]] = []
                for r in list(body.get("requests") or ()):
                    match = (
                        bool(r.get("include_paths"))
                        if is_selective_clear
                        else is_dataset_repo(str(r.get("repo", "")))
                    )
                    if match:
                        removed_box.append(dict(r))
                    else:
                        kept.append(r)
                body["requests"] = kept
                return body

            res = asyncio.run(
                rmw_curator_document(
                    kp,
                    CURATOR_HF_IMPORTS_D,
                    _mutate_clear_imports,
                    relays=relays,
                    home=home_opt,
                    init=init_doc,
                    dry_run=dry_run,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )
            out = {
                "ok": True,
                "removed_count": len(removed_box),
                "removed": removed_box,
                "remaining_count": len(res.body.get("requests") or ()),
                **_curate_publish_dict(res),
            }
            if as_json:
                return _jprint(out)
            prefix = "[dry-run] " if dry_run else ""
            rm_kind, kept_kind = (
                ("selective", "other") if is_selective_clear else ("dataset", "model")
            )
            print(
                f"{prefix}removed {len(removed_box)} {rm_kind} import request(s), "
                f"kept {out['remaining_count']} {kept_kind} request(s) -> event={res.event.id[:12]}"
            )
            return 0

        if cmd == "import-hf":
            kp = load_keypair(paths)
            want_pin = bool(getattr(a, "pin", False))
            if want_pin and is_dataset_repo(str(getattr(a, "spec", "")).strip()):
                return _curate_err(
                    "datasets can't be pinned while importing; pin it after it is published",
                    as_json=as_json,
                )
            repo, revision = _curate_parse_hf_spec(a.spec)
            raw_files_from = getattr(a, "files_from", None)
            include_paths = (
                load_hf_include_paths_file(raw_files_from, repo=repo, revision=revision)
                if raw_files_from is not None
                else None
            )
            max_size_gb: int | None = None
            if getattr(a, "max_size", None) is not None:
                max_size_gb = int(a.max_size)
                if max_size_gb < 1 or max_size_gb > MAX_HF_SIZE_GB:
                    return _curate_err(
                        f"--max-size must be an integer between 1 and {MAX_HF_SIZE_GB} GB",
                        as_json=as_json,
                    )
            crawler_pk = asyncio.run(
                _curate_resolve_crawler(
                    getattr(a, "crawler", None),
                    relays=relays,
                    signer_pubkey=kp.pubkey_hex,
                    home=home_opt,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )

            # Best-effort fetch of crawler status so we can prune completed/terminal requests first if full.
            terminal_rids: set[str] = set()
            proven_terminal: set[tuple[str, str, str]] = set()
            with contextlib.suppress(Exception):
                st_docs, _ok, _tr = asyncio.run(
                    fetch_curator_docs(
                        relays,
                        authors=[crawler_pk],
                        d_tags=[CRAWLER_STATUS_D],
                        allow_loopback=allow_loopback,
                        timeout=timeout,
                    )
                )
                st_entry = st_docs.get((crawler_pk, CRAWLER_STATUS_D))
                if st_entry is not None:
                    for j in st_entry[1].get("hf_jobs") or ():
                        if j.get("request_id") and j.get("state") in {
                            "published",
                            "skipped",
                            "failed",
                        }:
                            rid_s = str(j["request_id"])
                            terminal_rids.add(rid_s)
                            proven_terminal.add(
                                (rid_s, str(j.get("repo", "")), str(j.get("revision", "")))
                            )

            request_id = secrets.token_hex(8)
            now_ts = int(time.time())

            def _mutate_hf_imports(body: dict[str, Any]) -> dict[str, Any]:
                reqs = list(body.get("requests") or ())
                if len(reqs) >= MAX_HF_IMPORT_REQUESTS and include_paths is not None:
                    need = len(reqs) - MAX_HF_IMPORT_REQUESTS + 1
                    rotatable = [
                        (int(r.get("requested_at", 0)), str(r.get("request_id", "")), idx)
                        for idx, r in enumerate(reqs)
                        if str(r.get("crawler", "")).lower() == crawler_pk.lower()
                        and (
                            str(r.get("request_id", "")),
                            str(r.get("repo", "")),
                            str(r.get("revision", "")),
                        )
                        in proven_terminal
                    ]
                    if len(rotatable) < need:
                        raise CuratorError(
                            f"{CURATOR_HF_IMPORTS_D} is at capacity ({len(reqs)}/{MAX_HF_IMPORT_REQUESTS}) "
                            "with no proven terminal request for the target crawler"
                        )
                    rotatable.sort()
                    drop_idxs = {idx for _, _, idx in rotatable[:need]}
                    reqs = [r for idx, r in enumerate(reqs) if idx not in drop_idxs]
                elif len(reqs) >= MAX_HF_IMPORT_REQUESTS:
                    # Prune oldest terminal requests first, then oldest overall to make room.
                    non_term = [
                        r for r in reqs if str(r.get("request_id", "")) not in terminal_rids
                    ]
                    term = [r for r in reqs if str(r.get("request_id", "")) in terminal_rids]
                    term.sort(key=lambda r: int(r.get("requested_at", 0)))
                    while len(non_term) + len(term) >= MAX_HF_IMPORT_REQUESTS and term:
                        term.pop(0)
                    reqs = non_term + term
                    if len(reqs) >= MAX_HF_IMPORT_REQUESTS:
                        reqs.sort(key=lambda r: int(r.get("requested_at", 0)))
                        reqs = reqs[-(MAX_HF_IMPORT_REQUESTS - 1) :]
                entry: dict[str, Any] = {
                    "crawler": crawler_pk,
                    "request_id": request_id,
                    "repo": repo,
                    "revision": revision,
                    "requested_at": now_ts,
                }
                if max_size_gb is not None:
                    entry["max_size_gb"] = max_size_gb
                if include_paths is not None:
                    entry["include_paths"] = include_paths
                reqs.append(entry)
                body["requests"] = reqs
                return body

            hf_res = asyncio.run(
                rmw_curator_document(
                    kp,
                    CURATOR_HF_IMPORTS_D,
                    _mutate_hf_imports,
                    relays=relays,
                    home=home_opt,
                    init=init_doc,
                    dry_run=dry_run,
                    allow_loopback=allow_loopback,
                    timeout=timeout,
                )
            )

            pin_res: CuratorPublishResult | None = None
            want_pin = bool(getattr(a, "pin", False))
            if want_pin:

                def _mutate_pin(body: dict[str, Any]) -> dict[str, Any]:
                    cur_pins = list(body.get("seedbox_pins") or ())
                    if not any(p.lower() == repo.lower() for p in cur_pins):
                        cur_pins.append(repo)
                    body["seedbox_pins"] = cur_pins
                    return body

                try:
                    pin_res = asyncio.run(
                        rmw_curator_document(
                            kp,
                            CURATOR_TRUST_D,
                            _mutate_pin,
                            relays=relays,
                            home=home_opt,
                            init=init_doc,
                            dry_run=dry_run,
                            allow_loopback=allow_loopback,
                            timeout=timeout,
                        )
                    )
                except CuratorError as pin_exc:
                    partial_payload: dict[str, Any] = {
                        "ok": False,
                        "partial_success": True,
                        "hf_imports_published": not dry_run,
                        "trust_pin_published": False,
                        "request_id": request_id,
                        "repo": repo,
                        "revision": revision,
                        "crawler": crawler_pk,
                        "hf_imports": _curate_publish_dict(hf_res),
                        "trust_pin_error": str(pin_exc),
                        "retry_hint": f"shardbee curate pin add {repo}",
                    }
                    if as_json:
                        print(json.dumps(partial_payload, indent=2))
                    else:
                        print(
                            f"partial success: published {CURATOR_HF_IMPORTS_D} "
                            f"(request_id={request_id}, event={hf_res.event.id[:12]}), "
                            f"but updating {CURATOR_TRUST_D} pin failed: {pin_exc}\n"
                            f"Retry pinning with: shardbee curate pin add {repo}",
                            file=sys.stderr,
                        )
                    return 2

            wait_job: dict[str, Any] | None = None
            wait_timed_out = False
            if bool(getattr(a, "wait", False)) and not dry_run:
                wait_timeout = max(1.0, float(getattr(a, "wait_timeout", 600.0)))
                poll_interval = max(0.05, float(getattr(a, "poll_interval", 2.0)))

                async def _wait_for_job() -> tuple[dict[str, Any] | None, bool]:
                    deadline = time.monotonic() + wait_timeout
                    while True:
                        st_docs, _ok, _tr = await fetch_curator_docs(
                            relays,
                            authors=[crawler_pk],
                            d_tags=[CRAWLER_STATUS_D],
                            allow_loopback=allow_loopback,
                            timeout=min(timeout, max(1.0, deadline - time.monotonic())),
                        )
                        st_entry = st_docs.get((crawler_pk, CRAWLER_STATUS_D))
                        if st_entry is not None:
                            for j in st_entry[1].get("hf_jobs") or ():
                                if str(j.get("request_id", "")) == request_id:
                                    if j.get("state") in {
                                        "published",
                                        "skipped",
                                        "failed",
                                        "deferred_budget",
                                    }:
                                        return dict(j), False
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            return None, True
                        await asyncio.sleep(min(poll_interval, rem))

                wait_job, wait_timed_out = asyncio.run(_wait_for_job())

            job_failed = wait_timed_out or (
                wait_job is not None
                and (
                    wait_job.get("state") in {"failed", "deferred_budget"}
                    or (
                        wait_job.get("state") == "skipped"
                        and wait_job.get("reason") != "already_published"
                    )
                )
            )
            out = {
                "ok": not job_failed,
                "partial_success": False,
                "request_id": request_id,
                "crawler": crawler_pk,
                "repo": repo,
                "revision": revision,
                "max_size_gb": max_size_gb,
                "hf_imports": _curate_publish_dict(hf_res),
                "trust_pin": _curate_publish_dict(pin_res) if pin_res is not None else None,
                "job": wait_job,
                "wait_timed_out": wait_timed_out,
            }
            if as_json:
                print(json.dumps(out, indent=2))
                return 1 if job_failed else 0
            prefix = "[dry-run] " if dry_run else ""
            print(
                f"{prefix}queued HF import {repo}@{revision} "
                f"(request_id={request_id}, event={hf_res.event.id[:12]})"
            )
            if pin_res is not None:
                print(f"{prefix}pinned {repo} in {CURATOR_TRUST_D} (event={pin_res.event.id[:12]})")
            if wait_timed_out:
                print(
                    f"timed out waiting for request_id={request_id} on crawler status",
                    file=sys.stderr,
                )
                return 1
            if wait_job is not None:
                print(
                    f"job {request_id}: state={wait_job['state']} "
                    f"btih={wait_job.get('btih') or '-'} btmh={wait_job.get('btmh') or '-'} "
                    f"reason={wait_job.get('reason') or '-'}"
                )
                return 1 if job_failed else 0
            return 0

        return _curate_err(f"unknown curate subcommand: {cmd!r}", as_json=as_json)
    except CuratorInitRequiredError as exc:
        return _curate_err(str(exc), as_json=as_json, code=2)
    except (CuratorRMWError, CuratorError, ValueError, FileNotFoundError) as exc:
        return _curate_err(str(exc), as_json=as_json, code=1)


def _cmd_catalog_serve(a: argparse.Namespace) -> int:
    from shardbee.catalog.cli import run_catalog_args

    return run_catalog_args(a)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args)) if hasattr(args, "func") else (parser.print_help() or 0)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
