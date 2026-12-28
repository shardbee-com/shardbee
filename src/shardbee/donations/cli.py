"""CLI entrypoint for `shardbee-donations` (`publish` and `verify` services)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any

from shardbee.bounty.donate_recipe import parse_public_verifiers_spec
from shardbee.constants import get_paths
from shardbee.curator import add_trusted_crawler_arg, parse_trusted_crawlers
from shardbee.donations.common import (
    DEFAULT_CHAIN_CONFIRMATIONS,
    DEFAULT_PUBLISH_PACE_S,
    load_evm_privkey_from_path,
    load_nostr_key_from_path,
    parse_chain_int_map,
    parse_chain_rpc_map,
)
from shardbee.donations.publisher import (
    DEFAULT_LOG_CHUNK_SIZE,
    DEFAULT_POLL_INTERVAL_S,
    DEFAULT_REORG_REWIND_BLOCKS,
    DEFAULT_SLOT_INTERVAL_S,
    DonationPublisher,
    PublisherConfig,
)
from shardbee.donations.verifier import (
    DEFAULT_MIN_BUDGET_USD,
    DEFAULT_MIN_EPOCH_LENGTH_S,
    DEFAULT_VERIFIER_CONCURRENCY,
    DEFAULT_VERIFIER_POLL_S,
    PublicVerifierService,
    VerifierConfig,
)
from shardbee.evm import SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.relays import resolve_relays

_LOG = logging.getLogger("shardbee.donations")


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="shardbee-donations",
        description="ShardBee managed donations publisher and 2-of-3 public verifier services",
    )
    ap.add_argument("--home", default=None, help="Override SHARDBEE_HOME")
    ap.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Log verbosity",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser(
        "publish",
        help="Watch ShardBeeEscrow BountyCreated logs, publish Kind 33005 offers, and reconcile Kind 33007 slots",
    )
    pp.add_argument("--state-dir", type=Path, required=True, help="Local SQLite state directory")
    pp.add_argument(
        "--key-file",
        type=Path,
        default=None,
        help="Path to publisher Nostr nsec/hex secret file (default: <SHARDBEE_HOME>/config/identity.nsec)",
    )
    pp.add_argument("--relay", action="append", default=[], help="Nostr relay URL (repeatable)")
    pp.add_argument("--no-relays", action="store_true", help="Disable default relays")
    pp.add_argument(
        "--rpc-url",
        action="append",
        default=[],
        help="Per-chain JSON-RPC URL as <chain>=<url> (also SHARDBEE_RPC_BASE/ARBITRUM/POLYGON)",
    )
    pp.add_argument(
        "--confirmations",
        action="append",
        default=[],
        help="Confirmation depth as <chain>=<n> or global <n> (default: Base/Arbitrum 10, Polygon 64)",
    )
    pp.add_argument(
        "--start-block",
        action="append",
        default=[],
        help="Initial scan block as <chain>=<n> (used only when cursor does not yet exist)",
    )
    pp.add_argument(
        "--torrent-blob-dir",
        type=Path,
        default=None,
        help="Optional read-only directory of cached <sha256>.torrent files",
    )
    pp.add_argument(
        "--public-verifiers",
        default=None,
        help="Override 2-of-3 public verifiers (else SHARDBEE_PUBLIC_VERIFIERS or evm.PUBLIC_VERIFIERS)",
    )
    pp.add_argument(
        "--contract",
        default=SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        help="ShardBeeEscrow contract address (default: canonical 0xadba...)",
    )
    pp.add_argument("--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL_S)
    pp.add_argument("--slot-interval", type=float, default=DEFAULT_SLOT_INTERVAL_S)
    pp.add_argument("--log-chunk-size", type=int, default=DEFAULT_LOG_CHUNK_SIZE)
    pp.add_argument("--reorg-rewind", type=int, default=DEFAULT_REORG_REWIND_BLOCKS)
    pp.add_argument("--publish-pace", type=float, default=DEFAULT_PUBLISH_PACE_S)
    pp.add_argument(
        "--require-bt-outgoing",
        action="store_true",
        help="(Default) Fail closed at startup unless SHARDBEE_BT_OUTGOING is configured",
    )
    pp.add_argument(
        "--allow-unbound-bt",
        action="store_true",
        help="Allow running without SHARDBEE_BT_OUTGOING (testing/dev only)",
    )
    pp.add_argument("--allow-loopback", action="store_true", help="Allow loopback relays/RPC/peers")
    pp.add_argument(
        "--once", action="store_true", help="Run one poll + slot reconcile pass and exit"
    )
    pp.add_argument(
        "--no-slots",
        action="store_true",
        help="Skip slot reconciliation in --once mode",
    )
    add_trusted_crawler_arg(pp)

    pv = sub.add_parser(
        "verify",
        help="Run a public verifier: discover offers, check on-chain funding, run challenges/probes, sign 33013 vouchers",
    )
    pv.add_argument("--state-dir", type=Path, required=True, help="Local SQLite state directory")
    pv.add_argument(
        "--key-file",
        type=Path,
        default=None,
        help="Path to verifier Nostr nsec/hex secret file (default: <SHARDBEE_HOME>/config/identity.nsec)",
    )
    pv.add_argument(
        "--evm-key-file",
        type=Path,
        default=None,
        help="Path to verifier EVM private key file (default: <SHARDBEE_HOME>/config/verifier_evm.key)",
    )
    pv.add_argument("--relay", action="append", default=[], help="Nostr relay URL (repeatable)")
    pv.add_argument("--no-relays", action="store_true", help="Disable default relays")
    pv.add_argument(
        "--rpc-url",
        action="append",
        default=[],
        help="Per-chain JSON-RPC URL as <chain>=<url> (also SHARDBEE_RPC_BASE/ARBITRUM/POLYGON)",
    )
    pv.add_argument(
        "--torrent-blob-dir",
        type=Path,
        default=None,
        help="Optional read-only directory of cached <sha256>.torrent files",
    )
    pv.add_argument(
        "--catalog-url",
        default=None,
        help="Optional catalog HTTPS base URL for fetching non-inline .torrent files (also SHARDBEE_CATALOG_URL)",
    )
    pv.add_argument(
        "--contract",
        default=SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        help="ShardBeeEscrow contract address (default: canonical 0xadba...)",
    )
    pv.add_argument("--poll-interval", type=float, default=DEFAULT_VERIFIER_POLL_S)
    pv.add_argument("--max-concurrency", type=int, default=DEFAULT_VERIFIER_CONCURRENCY)
    pv.add_argument("--publish-pace", type=float, default=DEFAULT_PUBLISH_PACE_S)
    pv.add_argument("--no-jitter", action="store_true", help="Disable randomized challenge jitter")
    pv.add_argument("--min-epoch-length", type=int, default=DEFAULT_MIN_EPOCH_LENGTH_S)
    pv.add_argument("--min-budget", default=str(DEFAULT_MIN_BUDGET_USD))
    pv.add_argument(
        "--require-bt-outgoing",
        action="store_true",
        help="(Default) Fail closed at startup unless SHARDBEE_BT_OUTGOING is configured",
    )
    pv.add_argument(
        "--allow-unbound-bt",
        action="store_true",
        help="Allow running without SHARDBEE_BT_OUTGOING (testing/dev only)",
    )
    pv.add_argument("--allow-loopback", action="store_true", help="Allow loopback relays/RPC/peers")
    pv.add_argument(
        "--once", action="store_true", help="Run one verification + flush pass and exit"
    )
    add_trusted_crawler_arg(pv)
    return ap


def _resolve_service_relays(args: argparse.Namespace) -> tuple[str, ...]:
    paths = get_paths(getattr(args, "home", None))
    cli_relays = list(getattr(args, "relay", None) or [])
    resolved = resolve_relays(
        cli_relays=cli_relays or None,
        no_relays=bool(getattr(args, "no_relays", False)),
        allow_loopback=bool(getattr(args, "allow_loopback", False)),
        paths=paths,
    )
    return tuple(resolved.relays)


def _cmd_publish(args: argparse.Namespace) -> int:
    paths = get_paths(args.home)
    key_path = args.key_file if args.key_file is not None else paths.key_file
    kp = load_nostr_key_from_path(key_path)
    rpc_urls = parse_chain_rpc_map(args.rpc_url, read_env=True)
    if not rpc_urls:
        print(
            "error: at least one chain RPC URL is required (--rpc-url <chain>=<url> or SHARDBEE_RPC_*)",
            file=sys.stderr,
        )
        return 2
    confirmations = parse_chain_int_map(
        args.confirmations, defaults=DEFAULT_CHAIN_CONFIRMATIONS, min_value=0
    )
    start_blocks = parse_chain_int_map(args.start_block, defaults={}, min_value=0)
    pv_override = (
        parse_public_verifiers_spec(args.public_verifiers) if args.public_verifiers else None
    )
    if args.require_bt_outgoing and args.allow_unbound_bt:
        print(
            "error: --require-bt-outgoing cannot be combined with --allow-unbound-bt",
            file=sys.stderr,
        )
        return 2
    relays = _resolve_service_relays(args)
    cfg = PublisherConfig(
        state_dir=args.state_dir,
        relays=relays,
        rpc_urls=rpc_urls,
        confirmations=confirmations,
        start_blocks=start_blocks,
        public_verifiers=pv_override,
        torrent_blob_dir=args.torrent_blob_dir,
        contract_address=args.contract,
        poll_interval_s=args.poll_interval,
        slot_interval_s=args.slot_interval,
        log_chunk_size=args.log_chunk_size,
        reorg_rewind_blocks=args.reorg_rewind,
        publish_pace_s=args.publish_pace,
        require_bt_outgoing=not bool(args.allow_unbound_bt),
        allow_loopback=bool(args.allow_loopback),
        trusted_crawlers=parse_trusted_crawlers(getattr(args, "trusted_crawler", None)),
    )

    async def _run() -> dict[str, Any] | None:
        with DonationPublisher(kp, cfg) as pub:
            if args.once:
                return await pub.run_once(reconcile_slots=not bool(args.no_slots))
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop.set)
                except NotImplementedError:
                    pass
            await pub.run_forever(stop_event=stop)
            return None

    res = asyncio.run(_run())
    if res is not None:
        print(json.dumps(res, sort_keys=True))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    paths = get_paths(args.home)
    key_path = args.key_file if args.key_file is not None else paths.key_file
    evm_key_path = (
        args.evm_key_file if args.evm_key_file is not None else paths.verifier_evm_key_file
    )
    kp = load_nostr_key_from_path(key_path)
    evm_pk = load_evm_privkey_from_path(evm_key_path)
    rpc_urls = parse_chain_rpc_map(args.rpc_url, read_env=True)
    if not rpc_urls:
        print(
            "error: at least one chain RPC URL is required (--rpc-url <chain>=<url> or SHARDBEE_RPC_*)",
            file=sys.stderr,
        )
        return 2
    if args.require_bt_outgoing and args.allow_unbound_bt:
        print(
            "error: --require-bt-outgoing cannot be combined with --allow-unbound-bt",
            file=sys.stderr,
        )
        return 2
    relays = _resolve_service_relays(args)
    catalog_url = (
        str(args.catalog_url).strip()
        if args.catalog_url is not None
        else os.environ.get("SHARDBEE_CATALOG_URL", "").strip()
    ) or None
    cfg = VerifierConfig(
        state_dir=args.state_dir,
        relays=relays,
        rpc_urls=rpc_urls,
        torrent_blob_dir=args.torrent_blob_dir,
        catalog_url=catalog_url,
        contract_address=args.contract,
        poll_interval_s=args.poll_interval,
        max_concurrency=args.max_concurrency,
        publish_pace_s=args.publish_pace,
        jitter_enabled=not bool(args.no_jitter),
        min_epoch_length_s=args.min_epoch_length,
        min_budget_usd=Decimal(str(args.min_budget)),
        require_bt_outgoing=not bool(args.allow_unbound_bt),
        allow_loopback=bool(args.allow_loopback),
        trusted_crawlers=parse_trusted_crawlers(getattr(args, "trusted_crawler", None)),
    )

    async def _run() -> dict[str, Any] | None:
        with PublicVerifierService(kp, evm_pk, cfg) as verifier:
            if args.once:
                return await verifier.run_once(ignore_jitter=True)
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop.set)
                except NotImplementedError:
                    pass
            await verifier.run_forever(stop_event=stop)
            return None

    res = asyncio.run(_run())
    if res is not None:
        print(json.dumps(res, sort_keys=True))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(list(argv) if argv is not None else None)
    logging.basicConfig(
        level=getattr(logging, args.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if args.cmd == "publish":
        return _cmd_publish(args)
    if args.cmd == "verify":
        return _cmd_verify(args)
    ap.error(f"unknown subcommand: {args.cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
