"""Libtorrent-free CLI entry point for the ShardBee Public Web Catalog (D1/D8)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import signal
import sys
from collections.abc import Sequence

from shardbee.bounty.donate_recipe import parse_public_verifiers_spec
from shardbee.catalog.indexer import (
    DEFAULT_SYNC_INTERVAL_S,
    LIVE_SMALL_RELEASE_MAX_BYTES,
    CatalogConfig,
    parse_pubkey_or_npub,
    parse_verified_creator,
    validate_public_url,
)
from shardbee.catalog.scraper import parse_internal_networks, validate_internal_trackers
from shardbee.catalog.server import CatalogServer
from shardbee.constants import APP_NAME, DEFAULT_SCRAPE_INTERVAL_S, get_paths
from shardbee.relays import resolve_relays


def add_catalog_args(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Attach public catalog server flags to an argparse parser."""
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    parser.add_argument(
        "--db",
        default=None,
        help="Dedicated catalog SQLite DB path (never daemon index.sqlite3; incompatible with --demo)",
    )
    rel_group = parser.add_mutually_exclusive_group()
    rel_group.add_argument(
        "--relay",
        action="append",
        default=None,
        help="Nostr relay URL (wss:// by default; repeatable, max 8; replaces defaults; first relay is primary for backfill completion and cold /readyz; incompatible with --demo/--no-relays)",
    )
    rel_group.add_argument(
        "--no-relays",
        action="store_true",
        help="Disable built-in default Nostr relays in live mode (incompatible with --relay)",
    )
    parser.add_argument(
        "--sync-interval",
        type=int,
        default=DEFAULT_SYNC_INTERVAL_S,
        help=f"Relay sync interval in seconds (default: {DEFAULT_SYNC_INTERVAL_S})",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in isolated in-memory demo showcase mode (cannot combine with --db or --relay)",
    )
    parser.add_argument(
        "--public-url",
        default=None,
        help="Canonical https:// origin (no path/query) for SEO canonical/OG URLs",
    )
    parser.add_argument(
        "--featured",
        action="append",
        default=None,
        help="Featured publisher npub or 64-hex pubkey (repeatable)",
    )
    parser.add_argument(
        "--ignore-publisher",
        action="append",
        default=None,
        help="Publisher npub or 64-hex pubkey to ignore and purge from the catalog (repeatable)",
    )
    parser.add_argument(
        "--verified-creator",
        action="append",
        default=None,
        help="Verified official model creator '<npub_or_hex>:<Creator Name>' (repeatable)",
    )
    parser.add_argument(
        "--trusted-crawler",
        action="append",
        default=None,
        help="Trusted crawler npub or 64-hex pubkey authorized for verified external badges (repeatable)",
    )
    parser.add_argument(
        "--curator",
        action="append",
        default=None,
        help="Trusted curator npub or 64-hex pubkey for Kind 33012 dynamic policy (repeatable, CLI order sets label priority)",
    )
    parser.add_argument(
        "--torrent-blob-dir",
        default=None,
        help="Read-only directory containing verified <sha256>.torrent metadata blobs (<= 2 MiB; incompatible with --demo)",
    )
    parser.add_argument(
        "--official-registry",
        default=None,
        help="Path to official_registry.json for verifying Official Magnet creator badges",
    )
    parser.add_argument(
        "--scrape-interval",
        type=int,
        default=DEFAULT_SCRAPE_INTERVAL_S,
        help=f"BEP 48 tracker scrape interval in seconds (default: {DEFAULT_SCRAPE_INTERVAL_S})",
    )
    parser.add_argument(
        "--no-scrape",
        action="store_true",
        help="Disable background BitTorrent tracker scraping",
    )
    parser.add_argument(
        "--scrape-external-trackers",
        action="store_true",
        help="Also scrape external third-party HTTP/HTTPS trackers (default: OFF for primary-IP isolation)",
    )
    parser.add_argument(
        "--internal-tracker-scrape",
        action="append",
        default=None,
        metavar="ID=HOST",
        help="Internal tracker (RFC1918 or --internal-tracker-network) to scrape for durable download metrics (repeatable, max 4; incompatible with --demo; ignored with --no-scrape)",
    )
    parser.add_argument(
        "--internal-tracker-network",
        action="append",
        default=None,
        metavar="CIDR",
        help="Network the internal trackers resolve into (repeatable; default RFC1918), e.g. the Swarm overlay subnet",
    )
    parser.add_argument(
        "--metrics-dir",
        default=None,
        metavar="PATH",
        help="Shared directory for per-replica download metrics snapshots (incompatible with --demo)",
    )
    parser.add_argument(
        "--verify-publisher-domains",
        action="store_true",
        help="Check publisher domains over HTTPS through the local egress helper and show domain badges (default: OFF; requires python -m shardbee.egress serve)",
    )
    parser.add_argument(
        "--donation-publisher",
        default=None,
        help="ShardBee donation publisher npub or 64-hex pubkey (also SHARDBEE_DONATION_PUBLISHER)",
    )
    parser.add_argument(
        "--public-verifiers",
        default=None,
        help="ShardBee 2-of-3 public verifiers spec '<0xAddr>:<npub>,...' (also SHARDBEE_PUBLIC_VERIFIERS)",
    )
    parser.add_argument(
        "--allow-loopback",
        action="store_true",
        help="Allow ws:// relays ONLY for literal loopback hosts (testing/local dev)",
    )
    return parser


def build_catalog_parser(prog: str | None = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=prog or f"{APP_NAME}-catalog",
        description=f"{APP_NAME} read-only public web catalog server (libtorrent-free)",
    )
    return add_catalog_args(p)


def _parse_internal_tracker_args(raw_items: Sequence[str] | None) -> tuple[tuple[str, str], ...]:
    if not raw_items:
        return ()
    pairs: list[tuple[str, str]] = []
    for raw in raw_items:
        if not isinstance(raw, str) or "=" not in raw:
            raise ValueError(f"invalid --internal-tracker-scrape {raw!r} (expected ID=HOST)")
        tid, _sep, host = raw.partition("=")
        pairs.append((tid, host))
    return validate_internal_trackers(pairs)


def config_from_args(args: argparse.Namespace) -> CatalogConfig:
    """Validate parsed CLI arguments and build an immutable CatalogConfig."""
    if not (0 <= int(args.port) <= 65535):
        raise ValueError(f"invalid --port {args.port!r} (expected 0..65535)")
    if int(args.sync_interval) < 10:
        raise ValueError("--sync-interval must be >= 10 seconds")
    scrape_interval = int(getattr(args, "scrape_interval", DEFAULT_SCRAPE_INTERVAL_S))
    if scrape_interval < 10:
        raise ValueError("--scrape-interval must be >= 10 seconds")
    raw_internal_trackers = getattr(args, "internal_tracker_scrape", None)
    raw_metrics_dir = getattr(args, "metrics_dir", None)
    if args.demo:
        if args.db is not None:
            raise ValueError(
                "--demo cannot be combined with --db (demo mode is strictly in-memory)"
            )
        if args.relay:
            raise ValueError("--demo cannot be combined with --relay")
        if getattr(args, "torrent_blob_dir", None):
            raise ValueError("--demo cannot be combined with --torrent-blob-dir")
        if raw_internal_trackers:
            raise ValueError("--demo cannot be combined with --internal-tracker-scrape")
        if raw_metrics_dir:
            raise ValueError("--demo cannot be combined with --metrics-dir")
        if getattr(args, "verify_publisher_domains", False):
            raise ValueError("--demo cannot be combined with --verify-publisher-domains")
        mode = "demo"
        db_path = ":memory:"
        relays: tuple[str, ...] = ()
    else:
        mode = "live"
        paths = get_paths(getattr(args, "home", None))
        db_path = str(args.db) if args.db else str(paths.data_dir / "catalog.sqlite3")
        relays = resolve_relays(
            cli_relays=args.relay,
            no_relays=bool(getattr(args, "no_relays", False)),
            allow_loopback=bool(args.allow_loopback),
            paths=paths,
        ).relays

    public_url = validate_public_url(args.public_url)
    featured = frozenset(parse_pubkey_or_npub(x) for x in (args.featured or ()))
    ignored = frozenset(
        parse_pubkey_or_npub(x) for x in (getattr(args, "ignore_publisher", None) or ())
    )
    verified_creators = tuple(
        parse_verified_creator(x) for x in (getattr(args, "verified_creator", None) or ())
    )
    trusted_crawlers = frozenset(
        parse_pubkey_or_npub(x) for x in (getattr(args, "trusted_crawler", None) or ())
    )
    curators_seen: set[str] = set()
    curators_ordered: list[str] = []
    for raw_c in getattr(args, "curator", None) or ():
        pk_c = parse_pubkey_or_npub(raw_c)
        if pk_c not in curators_seen:
            curators_seen.add(pk_c)
            curators_ordered.append(pk_c)
    torrent_blob_dir = getattr(args, "torrent_blob_dir", None)
    official_registry_path = getattr(args, "official_registry", None)
    scrape_enabled = False if mode == "demo" else (not bool(getattr(args, "no_scrape", False)))
    parsed_internal = _parse_internal_tracker_args(raw_internal_trackers)
    internal_trackers = parsed_internal if scrape_enabled else ()
    metrics_dir = str(raw_metrics_dir) if (mode == "live" and raw_metrics_dir) else None
    donation_pub_raw = getattr(args, "donation_publisher", None)
    donation_publisher = parse_pubkey_or_npub(donation_pub_raw) if donation_pub_raw else None
    public_verifiers_raw = getattr(args, "public_verifiers", None)
    public_verifiers = (
        parse_public_verifiers_spec(public_verifiers_raw) if public_verifiers_raw else None
    )
    return CatalogConfig(
        mode=mode,
        host=str(args.host),
        port=int(args.port),
        db_path=db_path,
        relays=relays,
        sync_interval_s=float(args.sync_interval),
        public_url=public_url,
        featured_pubkeys=featured,
        ignored_pubkeys=ignored,
        verified_creators=verified_creators,
        trusted_crawlers=trusted_crawlers,
        curators=tuple(curators_ordered),
        torrent_blob_dir=str(torrent_blob_dir) if torrent_blob_dir else None,
        official_registry_path=str(official_registry_path) if official_registry_path else None,
        scrape_enabled=scrape_enabled,
        scrape_interval_s=float(scrape_interval),
        scrape_external_trackers=bool(getattr(args, "scrape_external_trackers", False)),
        internal_trackers=internal_trackers,
        internal_tracker_networks=tuple(
            str(n)
            for n in parse_internal_networks(getattr(args, "internal_tracker_network", None) or ())
        ),
        metrics_dir=metrics_dir,
        verify_publisher_domains=bool(getattr(args, "verify_publisher_domains", False))
        and mode == "live",
        small_release_max_bytes=LIVE_SMALL_RELEASE_MAX_BYTES if mode == "live" else None,
        allow_loopback=bool(args.allow_loopback),
        donation_publisher=donation_publisher,
        public_verifiers=public_verifiers,
    )


async def serve_catalog(config: CatalogConfig) -> None:
    """Run the public catalog HTTP server until SIGINT/SIGTERM."""
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_ev.set)

    async with CatalogServer(config) as srv:
        host_fmt = (
            f"[{config.host}]"
            if ":" in config.host and not config.host.startswith("[")
            else config.host
        )
        print(
            f"{APP_NAME}-catalog listening on http://{host_fmt}:{srv.port} (mode={config.mode})",
            flush=True,
        )
        await stop_ev.wait()


def run_catalog_args(args: argparse.Namespace) -> int:
    try:
        cfg = config_from_args(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(serve_catalog(cfg))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_catalog_parser()
    args = parser.parse_args(argv)
    return run_catalog_args(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
