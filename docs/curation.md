# Dynamic Nostr Curation & Remote Operations (`shardbee curate`)

`shardbee curate` lets operators manage catalog trust lists, verified creator seals, seedbox publishers/pins, crawler review approvals, and on-demand Hugging Face streaming imports using signed Nostr **Kind `33012`** addressable documents — with zero admin database, zero login wall, and zero SSH or container restarts after initial setup.

## How It Works

Each curator signs up to three canonical JSON slots on `wss://relay.shardbee.com` (+ configured public relays), and each crawler signs one read-only status snapshot:

| `d` tag | Signer | Purpose |
|---|---|---|
| `shardbee:curator:trust` | Curator | Independent lists for `verified_creators` (`★ <Name> · Official`), `trusted_crawlers`, `featured_publishers`, `ignored_publishers`, `seedbox_publishers`, and `seedbox_pins` |
| `shardbee:curator:review` | Curator | Signed `approve` / `reject` decisions bound to `(crawler, btih, candidate_sha256)` |
| `shardbee:curator:hf-imports` | Curator | Signed on-demand Hugging Face streaming requests (`<= 20` entries) |
| `shardbee:crawler:status` | Crawler | Bounded status snapshot of pending review items, decision ACKs, HF jobs, and daily HF budget |

### Safety & Merge Guarantees

- **Fail-closed read-modify-write:** Every mutating `shardbee curate` command performs a complete, non-truncated read from the primary relay (`wss://relay.shardbee.com` or the first `--relay`), verifies consistency against the local monotonic cache (`~/.shardbee/curator/<pubkey>/<slot>.json`), requires `--init` when creating a slot for the first time, bumps `created_at` monotonically, and requires both primary-relay ACK and readback confirmation. There is intentionally no blind offline overwrite flag.
- **Static + dynamic merge:** Static CLI flags are never remotely revoked (`effective = (static ∪ dynamic) - effective_ignored`). `--curator` is configured via CLI only and is never delegated over Nostr.
- **Independent lists:** Featuring a publisher in `featured_publishers` never grants `trusted_crawlers`, `verified_creators`, or `seedbox_publishers`.
- **`ignored_publishers` always wins:** Ignoring a pubkey from any configured curator overrides grants from all curators and static flags across catalog, crawler, and seedbox.
- **Published approvals are terminal:** Once a crawler publishes an approved review item, a later `reject` is recorded as `conflict` rather than unpublishing. A newer `approve` with matching `candidate_sha256` may override a previously `rejected` pending item.

---

## One-Time `--curator` Setup

Configure `--curator <OWNER_NPUB>` (repeatable; CLI order breaks verified-creator label conflicts) once on each service:

### 1. Operator Laptop / Workstation

```bash
# Generate a dedicated curator Nostr keypair (mode 0600) if you do not already have one
shardbee keygen
shardbee curate whoami
```

Copy the printed `npub1...` value as `<OWNER_NPUB>`.

### 2. Catalog (`shardbee_catalog`)

Pass `--curator <OWNER_NPUB>` (and `--torrent-blob-dir /var/lib/shardbee-torrents` mounted read-only from the shared `torrent_metadata` volume for `> 32 KiB` HF `.torrent` blobs):

```bash
shardbee catalog serve \
  --curator <OWNER_NPUB> \
  --torrent-blob-dir /var/lib/shardbee-torrents
```

### 3. Crawler (`shardbee_crawler`)

Pass `--curator <OWNER_NPUB>` and `--torrent-blob-dir /var/lib/shardbee-torrents` (writable in `shardbee_crawler`):

```bash
shardbee-crawler run \
  --curator <OWNER_NPUB> \
  --torrent-blob-dir /var/lib/shardbee-torrents \
  --torrent-blob-base-url https://shardbee.com/api/v1/torrents
```

> **Note:** Local crawler admin commands (`shardbee-crawler review`, `approve`, `reject`, `keygen`) take `<state_dir>/crawler.lock` non-blocking (including for local single-host setups) and fail closed while `shardbee-crawler run` is active; use remote `shardbee curate` commands above while the daemon is running, or stop the daemon first.

### 4. Seedbox (`shardbee seedbox`)

Pass `--curator <OWNER_NPUB>` (keyless read-only Nostr):

```bash
shardbee seedbox \
  --max-disk 2TB \
  --min-free 50GB \
  --data-dir /mnt/hdd/shardbee \
  --state-dir /var/lib/shardbee-seedbox \
  --curator <OWNER_NPUB>
```

---

## Migrating Static Grants into Signed Policy

1. Bootstrap `shardbee:curator:trust` for the first time with `--init`:

```bash
shardbee curate creator add npub1wxlx6y8am4wsq6yqusgdv4sjy30rl3lgl6nut56a79st9e8hlxrqa652wl "ShardBee Official" --init
```

2. Add existing crawler, seedbox publisher, and featured entries (no `--init` needed after the first write):

```bash
shardbee curate crawler add npub1lmv20uytx5s48y3z9u8z29y2faxrkxd88ylh9celuxzsrtsapf8sqm2pxt
shardbee curate seedbox-publisher add npub1wxlx6y8am4wsq6yqusgdv4sjy30rl3lgl6nut56a79st9e8hlxrqa652wl
shardbee curate seedbox-publisher add npub1lmv20uytx5s48y3z9u8z29y2faxrkxd88ylh9celuxzsrtsapf8sqm2pxt
```

3. Verify the signed policy on relays:

```bash
shardbee curate show
```

4. Once services have synced and persisted `curator_events` in SQLite, you can remove the migrated static grant flags from your container or systemd configuration while keeping `--curator <OWNER_NPUB>`.

---

## Common 1-Line Commands

All commands support `--home <dir>`, `--relay <ws(s)://...>`, `--dry-run`, and `--json`.

### Identity & Inspection

```bash
shardbee curate whoami
shardbee curate show
shardbee curate status
```

### Trust Policy (`shardbee:curator:trust`)

```bash
# Verified creator badge (★ <Name> · Official)
shardbee curate creator add <npub_or_hex> "Mistral AI"
shardbee curate creator rm <npub_or_hex>

# Trusted crawler pubkeys
shardbee curate crawler add <npub_or_hex>
shardbee curate crawler rm <npub_or_hex>

# Featured publishers (catalog visibility only; does not grant crawler/seedbox trust)
shardbee curate feature add <npub_or_hex>
shardbee curate feature rm <npub_or_hex>

# Ignored publishers (overrides all grants; catalog purges & backfills cleanly on un-ignore)
shardbee curate ignore add <npub_or_hex>
shardbee curate ignore rm <npub_or_hex>

# Seedbox publishers & dynamic non-sticky pins
shardbee curate seedbox-publisher add <npub_or_hex>
shardbee curate seedbox-publisher rm <npub_or_hex>
shardbee curate pin add google/gemma-4-12B
shardbee curate pin rm google/gemma-4-12B
```

### Remote Crawler Review Queue (`shardbee:curator:review`)

Licenses are display-only metadata and never block publishing or curation approval. Pending license-only rows (`unverified_license`, `incompatible_license`) from trusted sources (Academic Torrents, or currently trusted non-ignored Nostr authors) are automatically released in bounded batches (up to 20 per crawler cycle after curator sync) while preserving repo-takeover checks and leaving existing human `rejected` rows untouched.

```bash
# Inspect pending review queue & overlay existing decisions
shardbee curate review

# Approve any remaining straggler by unique BTIH prefix (--license is optional; omit to keep candidate license or 'unspecified')
shardbee curate approve a1b2c3d4 --init

# Approve with an optional display license override, normalized repo override, and audit note
shardbee curate approve a1b2c3d4 --license "MiSTRAL 5 MEOW" --repo acme/my-model --reason "Verified upstream announcement"

# Reject by unique BTIH prefix
shardbee curate reject 9f8e7d6c --reason "Spam or duplicate"
```

- `--license` accepts any non-empty display string or SPDX identifier (omitting it preserves the candidate's full stored license, or `unspecified` if absent). Legacy `--force` remains accepted as a hidden no-op so existing scripts continue to work.
- Local single-host alternative (when `shardbee-crawler run` is stopped): `shardbee-crawler review` and `shardbee-crawler approve <review_id>` (optional `--license`).
- **Deploy order for `.basalt`, `.npz`, and `.nfo` / checksum sidecar releases:** Upgrade ShardBee clients, `shardbee-catalog`, `shardbee-crawler`, and `shardbee seedbox` **before** importing or publishing releases containing `.basalt`, `.npz`, `.nfo`, `.sfv`, `.md5`/`.sha1`/`.sha256`/`.sha512`, or extensionless `*SUMS` files — older versions reject those releases during verification. Seeders run a fixed image tag, so a catalog deploy doesn't necessarily update them; check the version each one is running. The standalone seedbox follows the main ShardBee key by default — to seed crawler imports, add the crawler key with `--publisher` and confirm disk space. Merge and deploy everything else planned for that day before starting a large import: any deploy to `main` restarts the crawler, and a running import starts again from byte 0. `shardbee_relay` requires no change.
- **Mixed versions:** upgrade the crawler before curators. An older crawler still enforces the old license allow-list: it records an approve as `failed` when `--license` is omitted or names a custom license (e.g. `MiSTRAL 5 MEOW`). Upgrade the crawler before approving custom-licensed items.

### On-Demand Zero-Disk HF Streaming Import (`shardbee:curator:hf-imports`)

```bash
# Queue an on-demand HF import (pass --init on the very first hf-imports doc write)
shardbee curate import-hf google/gemma-4-12B --init

# Import a pinned commit, also pin on seedbox, cap size, and wait for completion (set --wait-timeout 10800 for large 100+ GB models)
shardbee curate import-hf Qwen/Qwen4-35B-A3B@main --pin --max-size 150 --wait --wait-timeout 10800
```

If `--pin` is used and the `hf-imports` publish succeeds while the separate `trust` pin publish fails, `shardbee curate import-hf` reports explicit partial success (exit code `2`) and prints the exact `shardbee curate pin add <org/repo>` retry command. Note that a deploy restarts the crawler, and any running HF import starts again from byte 0.
