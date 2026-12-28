"""Plain-text /llms.txt renderer for AI agents."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from shardbee.catalog import og
from shardbee.constants import (
    APP_NAME,
    PRIMARY_NOSTR_RELAY,
    PRIMARY_TRACKER_ANNOUNCE,
)


def render_llms_txt(
    *,
    public_url: str | None,
    stats: Mapping[str, Any],
    external_trackers: bool,
) -> str:
    """Render the live catalog summary and usage guide at ``/llms.txt``."""
    base = public_url.rstrip("/") if public_url else ""
    scope = "on the trackers this catalog checks" if external_trackers else "on ShardBee's tracker"

    models = int(stats.get("models") or 0)
    raw_sel_ver = stats.get("selected_verified_models")
    verified_models = int(
        raw_sel_ver if raw_sel_ver is not None else (stats.get("verified_models") or 0)
    )
    scrape_enabled = bool(stats.get("scrape_enabled"))
    live_models = int(stats.get("live_models") or 0)
    total_bytes = int(stats.get("total_bytes") or 0)
    open_bounties = int(stats.get("open_bounties") or 0)

    stat_lines: list[str] = [
        f"- Models: {models}",
        f"- Models with checked torrents: {verified_models}",
    ]
    if scrape_enabled and live_models > 0:
        stat_lines.append(f"- Models seeded right now {scope}: {live_models}")
    if total_bytes > 0:
        stat_lines.append(f"- Total indexed size: {og.fmt_bytes(total_bytes)}")
    stat_lines.append(f"- Open seeding bounties: {open_bounties}")

    sections: list[str] = [
        "# ShardBee",
        (
            "> ShardBee is a public, read-only index of Open-Weight AI models shared over "
            "BitTorrent. Publishers sign release information on Nostr. ShardBee is in beta."
        ),
        "Current catalog:\n\n" + "\n".join(stat_lines),
        (
            '"Torrent checked" means the torrent matches the publisher\'s signed release '
            "information. It does not mean the model is safe or good."
        ),
        "\n".join(
            (
                "## Pages",
                "",
                f"- [Models]({base}/models): browse and filter releases",
                f"- [Models that need seeders]({base}/needs-seeders): releases with 2 or fewer seeders {scope}",
                f"- [Seeding bounties]({base}/bounties): sponsor-funded USDT and USDC offers",
                f"- [Claim earnings]({base}/claim): check signed bounty earnings and claim from a browser wallet",
                f"- [How to earn]({base}/bounties#how-to-earn): how enrollment and claims work",
                f"- [Publish a model]({base}/publish): step-by-step guide",
                f"- [Interop]({base}/interop): protocol, Hugging Face tools and mirrors",
            )
        ),
        "\n".join(
            (
                "## Read-only API",
                "",
                "JSON, no key needed. Fetch single records as needed. Please don't bulk-crawl `/api/`; robots.txt asks crawlers to stay out.",
                "",
                f"- [Model list]({base}/api/v1/models?limit=24): parameters q, origin, license, verified, live, fits_gb, max_seeders, include_small, sort, limit (max 100), offset",
                f"- [Catalog totals]({base}/api/v1/stats)",
                f"- [Bounty list]({base}/api/v1/bounties?limit=24)",
                "- Signed earnings for a payout address: `/api/v1/bounties?seeder_address={address}`",
                "- Model detail: `/api/v1/models/{npub}/{repo}`",
                "- Torrent file, when stored: `/api/v1/models/{npub}/{repo}/release.torrent`",
                "",
                "fits_gb=N keeps models whose smallest weight variant fits in about N GB of memory, with 15% added for overhead. It does not predict speed or context length.",
                "Live discovery hides releases with a known size of 1 MiB or less by default (unknown-size and magnet-only releases remain shown). Pass include_small=true on /models or /api/v1/models to include them; exact model links and publisher pages stay available.",
            )
        ),
        "\n".join(
            (
                "## Datasets",
                "Datasets are listed separately from models at /datasets and /api/v1/datasets.",
                "Row counts are ranges declared by the publisher.",
                "ShardBee does not seed or fund datasets from independent publishers.",
            )
        ),
    ]

    if base:
        sections.append(
            "\n".join(
                (
                    "## Feed",
                    "",
                    f"- [New releases (RSS)]({base}/feed.xml): torrent-checked releases up to 25 GB each by default; parameters q, origin, max_gb, limit (max 50)",
                    f"- [New releases (Atom)]({base}/feed.atom): same items and parameters as the RSS feed",
                    f"- [New releases (JSON Feed)]({base}/feed.json): same items and parameters as the RSS feed",
                    "",
                    "Feeds always hide releases with a known size of 1 MiB or less, even when max_gb=0.",
                )
            )
        )

    sections.append(
        "\n".join(
            (
                "## Command line",
                "",
                "Install, then start the local node:",
                "",
                f"    uv tool install {APP_NAME} --python 3.13",
                f"    {APP_NAME} daemon",
                "",
                "In a second terminal, point Hugging Face tools at it and check the setup:",
                "",
                f'    eval "$({APP_NAME} env)"',
                f"    {APP_NAME} doctor --offline",
                "",
                "Download one signed release into the Hugging Face cache:",
                "",
                f"    {APP_NAME} pull --hf-cache <npub>/<model> --revision <revision>",
                "",
                "Before your first publish or import, create a ShardBee identity if you don't have one:",
                "",
                f"    {APP_NAME} keygen",
                "",
                "Then publish your own files, or import from Hugging Face:",
                "",
                f"    {APP_NAME} publish ./my-model --repo my-model --license apache-2.0",
                f"    {APP_NAME} import hf org/model@main",
                "",
                f"ShardBee's tracker: {PRIMARY_TRACKER_ANNOUNCE}",
                f"ShardBee's relay: {PRIMARY_NOSTR_RELAY}",
            )
        )
    )

    if base:
        sections.append(
            "\n".join(
                (
                    "## Optional",
                    "",
                    f"- [Sitemap]({base}/sitemap.xml)",
                )
            )
        )

    return "\n\n".join(sections) + "\n"
