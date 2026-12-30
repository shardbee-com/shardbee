"""Central constants, XDG paths, and frozen wire identifiers.

APP_NAME lives only here. Wire identifiers (Nostr kinds, tags, profiles,
and schemas) are frozen literals independent of APP_NAME.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "shardbee"

# Provisional Nostr event kinds (D4, D10).
KIND_MANIFEST = 33003  # Addressable (kind A): d=<repo>@<rev>
KIND_REFS = 33004  # Addressable (kind B): d=<repo>
KIND_BOUNTY_OFFER = 33005  # Addressable: d=<bounty_id>
KIND_BOUNTY_ACCEPT = 33006  # Addressable: d=<bounty_id> (permissionless seeder enroll)
KIND_BOUNTY_SLOT = 33007  # Addressable: d=<bounty_id>:<seeder_pubkey>
KIND_BOUNTY_CHALLENGE = 33008  # Addressable: d=<bounty_id>:<epoch>:<challenge_id>
KIND_BOUNTY_RESPONSE = 33009  # Addressable: d=<challenge_id>
KIND_BOUNTY_ATTESTATION = 33010  # Addressable: d=<bounty_id>:<epoch>:<seeder_pubkey>
KIND_BOUNTY_SETTLEMENT = 33011  # Addressable: d=<bounty_id>:<payout_id>
KIND_CURATOR_DOC = 33012  # Addressable: closed 4-slot curator/crawler control docs
KIND_BOUNTY_VOUCHER = 33013  # Addressable: d=voucher:<bid>:<seeder_evm_lower>:<cumulative_atomic>
KIND_NIP35_TORRENT = 2003  # NIP-35 torrent mirror
KIND_FOLLOW_SET = 30000  # NIP-51 follow/alias list

# Frozen wire identifiers (D2, D3, D4, D10, M10).
NOSTR_HUB_TAG = "shardbee"
NOSTR_BOUNTY_TAG = "shardbee-bounty"
NOSTR_CONTROL_TAG = "shardbee-control"
CURATOR_TRUST_D = "shardbee:curator:trust"
CURATOR_REVIEW_D = "shardbee:curator:review"
CURATOR_HF_IMPORTS_D = "shardbee:curator:hf-imports"
CRAWLER_STATUS_D = "shardbee:crawler:status"
CURATOR_ALLOWED_D_TAGS: frozenset[str] = frozenset(
    {
        CURATOR_TRUST_D,
        CURATOR_REVIEW_D,
        CURATOR_HF_IMPORTS_D,
        CRAWLER_STATUS_D,
    }
)
CURATOR_TRUST_SCHEMA = "shardbee.curator.trust.v1"
CURATOR_REVIEW_SCHEMA = "shardbee.curator.review.v1"
CURATOR_HF_IMPORTS_SCHEMA = "shardbee.curator.hf_imports.v1"
CRAWLER_STATUS_SCHEMA = "shardbee.crawler.status.v1"
HF_SELECTED_EXT_SOURCE = "hf_stream_selected"
CURATOR_DOC_MAX_EVENT_BYTES = 64 * 1024
CURATOR_MAX_FUTURE_SKEW_S = 600
TORRENT_BLOB_MAX_BYTES = 2 * 1024 * 1024
PROFILE_PF_HYBRID = "pf-hybrid-1"
PROFILE_OF_CANONICAL = "of-canonical-1"
PROFILE_NATIVE = "shardbee-1"
PROFILE_EXT_BTV1 = "ext-btv1-1"
ROLE_EXT = "ext"
MANIFEST_SCHEMA = "shardbee.manifest.v1"
SCHEMA_EXT_BTV1 = "shardbee.manifest.ext-btv1.v1"
DATASET_MANIFEST_SCHEMA = "shardbee.dataset.manifest.v1"
REFS_SCHEMA = "shardbee.refs.v1"
DATASET_REFS_SCHEMA = "shardbee.dataset.refs.v1"
DATASET_REPO_PREFIX = "datasets/"
BOUNTY_OFFER_SCHEMA = "shardbee.bounty.offer.v1"
BOUNTY_ACCEPT_SCHEMA = "shardbee.bounty.accept.v1"
BOUNTY_SLOT_SCHEMA = "shardbee.bounty.slot.v1"
BOUNTY_CHALLENGE_SCHEMA = "shardbee.bounty.challenge.v1"
BOUNTY_RESPONSE_SCHEMA = "shardbee.bounty.response.v1"
BOUNTY_ATTESTATION_SCHEMA = "shardbee.bounty.attestation.v1"
BOUNTY_SETTLEMENT_SCHEMA = "shardbee.bounty.settlement.v1"
BOUNTY_VOUCHER_SCHEMA = "shardbee.bounty.voucher.v1"
BOUNTY_PASSES_SCHEMA = "shardbee.bounty.passes.v1"
BOUNTY_DEFAULT_K = 4
BOUNTY_DEFAULT_DEADLINE_S = 5

# Manifest / inline torrent bounds (D3 + raw base64 <= 32 KiB, no compression).
INLINE_TORRENT_MAX_BYTES = 32 * 1024
MANIFEST_MAX_EVENT_BYTES = 240 * 1024
BUNDLE_DIRNAME = ".shardbee"
BUNDLE_MANIFEST_FILE = "manifest.nostr.json"
BUNDLE_TORRENT_FILE = "release.torrent"

# Proxy & daemon defaults (D6/D8, orchestrator decisions 1 & 2).
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 7878
DEFAULT_CONTROL_PORT = 7879
DEFAULT_BT_LISTEN_INTERFACES = "0.0.0.0:6881,[::]:6881"
DEFAULT_HF_TIMEOUT = 60
DEFAULT_HF_ENDPOINT = "https://huggingface.co"
PRIMARY_NOSTR_RELAY = "wss://relay.shardbee.com"
PRIMARY_TRACKER_ANNOUNCE = "https://tracker.shardbee.com/announce"
PRIMARY_TRACKER_SCRAPE = "https://tracker.shardbee.com/scrape"
DEFAULT_NOSTR_RELAYS: tuple[str, ...] = (
    PRIMARY_NOSTR_RELAY,
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
)
DEFAULT_PF_API = "https://pirateface.co"
DEFAULT_OF_API = "https://openface.co"
OF_REUSE_DEFAULT = False
NEUTRAL_USER_AGENT = "Mozilla/5.0"

DEFAULT_MAX_UPLOAD_BPS = 2 * 1024 * 1024  # 2 MB/s
DEFAULT_MAX_STORAGE_BYTES = 50 * 1024 * 1024 * 1024  # 50 GB
DEFAULT_MAX_ACTIVE_TORRENTS = 20
DEFAULT_MIN_FREE_BYTES = 10 * 1024 * 1024 * 1024  # 10 GB
HF_SINGLE_FILE_WARN_BYTES = 50 * 1024 * 1024 * 1024  # local importer warning threshold
MAX_HF_NPZ_FILES = 16
RELAY_HISTORY_PAGE_LIMIT = 100
RELAY_HISTORY_MAX_PAGES = 2000

# License metadata constants (display-only; licenses never gate publish/crawl/import).
UNSPECIFIED_LICENSE = "unspecified"
MAX_LICENSE_LEN = 128

# M9 crawler, tracker scraper, and standalone seedbox constants.
DEFAULT_SCRAPE_INTERVAL_S = 300
DEFAULT_SCRAPE_BATCH_SIZE = 20
DEFAULT_SCRAPE_MAX_BYTES = 256 * 1024
DEFAULT_SCRAPE_STALE_AFTER_S = 3600
INTERNAL_TRACKER_SCRAPE_PORT = 6969
INTERNAL_TRACKER_SCRAPE_PATH = "/scrape"
INTERNAL_SCRAPE_XFF = "192.0.2.1"

# Public catalog NEW badge window (O1: 72 hours; single source of truth).
NEW_MODEL_WINDOW_S = 72 * 3600

# Catalog publisher domain badge timing constants (D12; single source of truth).
DOMAIN_RECHECK_S = 43_200
DOMAIN_GRACE_S = 86_400
DOMAIN_RETRY_S = 3_600
DOMAIN_RETRY_FAST_FOR_S = 86_400

DEFAULT_CRAWLER_STATE_DIR = "/var/lib/shardbee-crawler"
DEFAULT_CRAWLER_NPUB = "npub1lmv20uytx5s48y3z9u8z29y2faxrkxd88ylh9celuxzsrtsapf8sqm2pxt"
DEFAULT_TORRENT_BLOB_DIR = "/var/lib/shardbee-torrents"
DEFAULT_CATALOG_URL = "https://shardbee.com"
DEFAULT_TORRENT_BLOB_BASE_URL = "https://shardbee.com/api/v1/torrents"
DEFAULT_CRAWLER_PUBLISH_PACE_S = 3.0
DEFAULT_CRAWLER_AT_RSS_INTERVAL_S = 6 * 3600
DEFAULT_CRAWLER_AT_DB_INTERVAL_S = 24 * 3600
DEFAULT_CRAWLER_NOSTR_INTERVAL_S = 3600
DEFAULT_CRAWLER_HF_INTERVAL_S = 6 * 3600
DEFAULT_HF_MIN_DOWNLOADS = 1000
DEFAULT_HF_MAX_MODEL_SIZE = "128GB"
DEFAULT_HF_ONDEMAND_MAX_MODEL_SIZE = "200GB"
DEFAULT_HF_MAX_DATASET_SIZE = "500GB"
DEFAULT_HF_MAX_DATASET_BYTES = 500 * 1000**3
DEFAULT_HF_RATE = "20MiB"
DEFAULT_HF_DAILY_BUDGET = "600GB"

DEFAULT_SEEDBOX_POLL_INTERVAL_S = 300
DEFAULT_SEEDBOX_EVICT_HYSTERESIS_S = 24 * 3600
DEFAULT_SEEDBOX_STATE_DIR = "/var/lib/shardbee-seedbox"
DEFAULT_SEEDBOX_STATUS_INTERVAL_S = 5.0
SEEDBOX_STATUS_STALE_S = 30.0
SEEDBOX_STATUS_FILENAME = "status.json"
SEEDBOX_STATUS_FILE_SCHEMA = "shardbee.seedbox.status_file.v1"
SEEDBOX_STATUS_SCHEMA = "shardbee.seedbox.status.v1"
FORBIDDEN_PRIMARY_BT_IPS: frozenset[str] = frozenset()
FORBIDDEN_BT_IPS_ENV = "SHARDBEE_FORBIDDEN_BT_IPS"
BT_OUTGOING_ENV = "SHARDBEE_BT_OUTGOING"
PUBLIC_VERIFIERS_ENV = "SHARDBEE_PUBLIC_VERIFIERS"
DONATION_PUBLISHER_ENV = "SHARDBEE_DONATION_PUBLISHER"


@dataclass(frozen=True)
class ShardBeePaths:
    data_dir: Path
    config_dir: Path
    db_path = property(lambda s: s.data_dir / "index.sqlite3")
    ledger_path = property(lambda s: s.data_dir / "ledger.sqlite3")
    torrents_dir = property(lambda s: s.data_dir / "torrents")
    resume_dir = property(lambda s: s.data_dir / "resume")
    adopted_dir = property(lambda s: s.data_dir / "adopted")
    lock_file = property(lambda s: s.data_dir / "daemon.lock")
    owner_lock = property(lambda s: s.data_dir / "owner.lock")
    token_file = property(lambda s: s.data_dir / "control.token")
    notice_file = property(lambda s: s.data_dir / "first_run_notice_shown")
    key_file = property(lambda s: s.config_dir / "identity.nsec")
    verifier_evm_key_file = property(lambda s: s.config_dir / "verifier_evm.key")
    relays_file = property(lambda s: s.config_dir / "relays.json")

    def ensure_dirs(self) -> None:
        for d in (
            self.data_dir,
            self.config_dir,
            self.torrents_dir,
            self.resume_dir,
            self.adopted_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)


def get_paths(home: Path | str | None = None) -> ShardBeePaths:
    """Resolve XDG data/config paths with SHARDBEE_HOME override (stdlib only)."""
    override = home if home is not None else os.environ.get("SHARDBEE_HOME")
    if override:
        base = Path(override)
        return ShardBeePaths(data_dir=base / "data", config_dir=base / "config")
    xdg_data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    xdg_config = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return ShardBeePaths(data_dir=Path(xdg_data) / APP_NAME, config_dir=Path(xdg_config) / APP_NAME)
