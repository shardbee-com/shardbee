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
- **Deploy order for `.st` (SafeTensors alias), `.basalt`, `.npz`, and `.nfo` / checksum sidecar releases:** Upgrade ShardBee clients, `shardbee-catalog`, `shardbee seedbox`, and `shardbee-crawler` **before** importing or publishing releases containing `.st`, `.basalt`, `.npz`, `.nfo`, `.sfv`, `.md5`/`.sha1`/`.sha256`/`.sha512`, or extensionless `*SUMS` files — older versions reject those releases during verification. Seeders run a fixed image tag, so a catalog deploy doesn't necessarily update them; check the version each one is running. The standalone seedbox follows the main ShardBee key by default — to seed crawler imports, add the crawler key with `--publisher` and confirm disk space. `shardbee_relay` requires no change.
- **SafeTensors `.st` rollout and rollback:** No new keys or key handling are needed. Check for outstanding crawler jobs and any crawler image tag overrides, and wait until the crawler is idle before replacing it. Upgrade standalone seedboxes and ShardBee clients first, one at a time using the reviewed revision, then roll out the updated `shardbee-catalog` and `shardbee-crawler` (which a single deploy may update together). Only replacing or restarting the crawler interrupts an in-flight stream and restarts it from byte 0 (a routine site deploy with an unchanged crawler does not), and once updated, existing trending policy can automatically pick up `.st` weights. Verify both the running crawler image and catalog readiness (including live `.st` support) before starting an import. On rollback, preserve upgraded readers, use a previous compatible crawler image only if appropriate, and never reuse or assume mutable old tags.
- **Mixed versions:** upgrade the crawler before curators. An older crawler still enforces the old license allow-list: it records an approve as `failed` when `--license` is omitted or names a custom license (e.g. `MiSTRAL 5 MEOW`). Upgrade the crawler before approving custom-licensed items.

### On-Demand Zero-Disk HF Streaming Import (`shardbee:curator:hf-imports`)

```bash
# Queue an on-demand HF import (pass --init on the very first hf-imports doc write)
shardbee curate import-hf google/gemma-4-12B --init

# Import a pinned commit, also pin on seedbox, cap size, and wait for completion (set --wait-timeout 10800 for large 100+ GB models)
shardbee curate import-hf Qwen/Qwen4-35B-A3B@main --pin --max-size 150 --wait --wait-timeout 10800
```

If `--pin` is used and the `hf-imports` publish succeeds while the separate `trust` pin publish fails, `shardbee curate import-hf` reports explicit partial success (exit code `2`) and prints the exact `shardbee curate pin add <org/repo>` retry command. Note that only replacing or restarting the crawler interrupts a running HF import (restarting it from byte 0); a routine site deploy with an unchanged crawler does not.

### Selective On-Demand GGUF Imports (`--files-from`)

For large GGUF repositories whose full tree exceeds the on-demand size cap, a curator may explicitly opt in to mirroring an exact subset of unchanged files at an immutable commit:

```bash
# Dry-run a selective GGUF import at an immutable 40-hex commit (one exact relative path per line in paths.txt)
shardbee curate import-hf <org>/<model>@<40-hex-commit> --files-from paths.txt --max-size 731 --pin --dry-run

# Submit and wait (suggest --wait-timeout 21600 for multi-hundred-GB imports)
shardbee curate import-hf <org>/<model>@<40-hex-commit> --files-from paths.txt --max-size 731 --pin --wait --wait-timeout 21600

# Remove selective requests from shardbee:curator:hf-imports while preserving full/dataset requests and all pins
shardbee curate clear-selective-imports --dry-run
shardbee curate clear-selective-imports
```

- **Input & wire bounds:** `--files-from` reads at most `64 KiB` (`65,536` bytes) of strict UTF-8 text with LF endings (one exact relative path per line, no blank lines, BOM, globs, or patterns). The CLI canonicalizes the list into sorted `include_paths` on the signed `shardbee:curator:hf-imports` request: `1..128` unique safe paths, `<= 8,192` bytes of compact UTF-8 JSON, omitted entirely on full imports. Existing `20`-request and `65,536`-byte signed event limits remain unchanged; at capacity, selective insertion only rotates a proven terminal request for the matching crawler (verified by request id and identity from signed `shardbee:crawler:status`), otherwise refuses before any write.
- **File & split rules:** Requires a non-dataset model repo at an immutable 40-hex commit. Allows `.gguf` weights and safe document/notice paths (`doc`/`license`) only; rejects non-GGUF weights, non-document sidecars, dotfiles, and blocked extensions. Requires at least one non-projector `.gguf` (root `mmproj` companions allowed). When root `LICENSE` or `README.md` exist upstream, they must be explicitly listed (never auto-included). Numbered split sets `stem-NNNNN-of-MMMMM.gguf` require strict 1-based indices `1..M` with one common denominator per folder/stem and no conflicting upstream group members. Logical byte accounting charges every selected path (including repeated LFS hashes) against caps, rate, budget, retries, and status.
- **Immutability, limitations & failures:** Only one selection (full or a specific selected subset) is permitted per `(repo, commit)` — no new release key and no `--set-main` flag. Selected releases carry signed `ext.source = "hf_stream_selected"`, retain `origin = "huggingface"`, display `"Selected from Hugging Face"` / `"Selected GGUF files"`, set `hf_endpoint_supported = false`, suppress `AutoConfig` snippets and full-repo summary fallback, and reject mutable trusted-bridge auto-resolution locally in the proxy (directing users to a pinned commit or `shardbee pull --hf-cache`). A conflicting full/selective or differing-subset request for the same `(repo, commit)` fails with `selection_conflict` without streaming, overwriting, or changing refs; an identical selected replay returns `already_published` once primary ACKed. The first release for a repo may establish `refs.main`; later pinned imports never displace newer refs.
- **Rollout, cleanup & rollback order:**
  1. Upgrade the operator CLI before publishing any mixed `hf-imports` document containing `include_paths` — older strict readers reject the document wholesale; never force-init over an existing document.
  2. Confirm the crawler is idle before merging/deploying, as bumping the crawler image tag (`crawler-v4-hf-select`, preserving `CRAWLER_IMAGE_TAG` overrides) restarts the crawler and interrupts any active stream from byte 0.
  3. Deploy `shardbee-catalog` and `shardbee-crawler` together; verify the active tag override, new build, crawler status, `hf-imports` capacity, pins, and absence of a conflicting release for `(repo, commit)` before dry-run/submission.
  4. `clear-selective-imports` only prunes signed request history — it does **not** cancel durable queued crawler jobs (`is_ondemand = 2`), remove pins, or withdraw published torrents. Drain all jobs including `pending_ack` before cleanup, run `clear-selective-imports --dry-run` first, and verify winning events/readback.
  5. Do not downgrade to selection-unaware software after publishing a selected release (an unaware crawler could treat a selected release as full success); retain a selection-aware crawler or backport the selection guards and catalog labels.

---

## Dataset Curation, Imports, and Policy

Datasets use dedicated manifest and refs schemas (`shardbee.dataset.manifest.v1` and `shardbee.dataset.refs.v1`) under the reserved `datasets/` repo namespace (`datasets/<org>/<name>` for bridged HF datasets; `datasets/<slug>` or `datasets/<org>/<name>` for native datasets).

### Dataset Approvals (`shardbee:curator:review`)

Third-party datasets are hidden from the public catalog by default until a configured curator approves the exact revision. Datasets signed by one of ShardBee's official keys or a configured `--trusted-crawler` are visible automatically only when their license is on the open dataset list; a curator `reject` hides any revision. A curator `reject` only hides a dataset from the site; seeding and funding eligibility follow the license and signer rule.

```bash
# Inspect and approve an exact dataset revision on relays
shardbee curate approve-dataset <npub>/datasets/<org>/<name> --revision <40-hex> --reason "Verified dataset"

# Hide/reject an exact dataset revision on relays
shardbee curate reject-dataset <npub>/datasets/<org>/<name> --revision <40-hex> --reason "Withdrawn"
```

- Both commands fetch and verify the manifest from relays, print publisher, repo, license (open or contested), size, file count, and manifest digest, and write an entry in the existing `shardbee:curator:review` document (`crawler` = publisher pubkey hex, `btih` = primary BTIH, `candidate_sha256` = manifest digest, `repo` = `datasets/...`, `action` = `approve` or `reject`).
- Dataset decisions (`repo` starting with `datasets/`) are kept and never pruned automatically when the review list fills up. The crawler ignores review entries whose `repo` starts with `datasets/`.
- Visible datasets appear separately from models on `/datasets`, `/datasets/{npub}/{name}` (dropping the `datasets/` prefix in site URLs), `/api/v1/datasets`, `/sitemap.xml` (up to 500 datasets), and `/llms.txt`. Feeds and model stats stay models-only.
- Dataset cards, detail pages, and share images label publishers by signer key (`ShardBee (official)`, `Trusted crawler`, or `Independent publisher`, never showing verified-creator or featured badges on independent datasets). Only visible, open-licensed datasets signed by an official key or configured `--trusted-crawler` with verified torrent bytes are served as `.torrent` files (`Cache-Control: public, max-age=30`) or listed on public bounty pages; rejecting a dataset hides it from dataset and bounty pages on the next sync while CLI claim, withdraw, and reclaim continue to work.

### Dataset HF Import Requests & Rollback Cleanup

```bash
# Request a zero-disk HF dataset import (default dataset cap: 500 GB; crawler daily budget: 600 GB)
shardbee curate import-hf datasets/<org>/<name>

# Lower the per-request size cap (can only lower the 500 GB cap)
shardbee curate import-hf datasets/<org>/<name>@<rev> --max-size 350

# Rollback helper: remove all datasets/ import requests while keeping model requests byte-identical
shardbee curate clear-dataset-imports --dry-run
shardbee curate clear-dataset-imports
```

- `shardbee curate import-hf datasets/<org>/<name> --pin` is refused; pin an eligible dataset with `shardbee curate pin add` only after it is published.
- The crawler accepts `--hf-max-dataset-size` (default `500GB`, cannot exceed `500GB`) and refuses contested-license datasets before making any file request.

### Trusted Crawler Configuration (`--trusted-crawler`)

Every dataset eligibility boundary (catalog automatic visibility, `shardbee seedbox`, `shardbee daemon`, `shardbee-donations`, `shardbee bounty`, `shardbee curate pin`, `shardbee import hf`, and `shardbee publish`) uses one shared key-ownership check: the fixed official keys plus repeatable `--trusted-crawler <npub|hex>`. Verified creators, featured publishers, curator-doc `trusted_crawlers`, and seedbox pins never grant dataset eligibility. Pass the same `--trusted-crawler` set to every worker if you operate an additional crawler key; a worker started without it safely refuses that crawler's datasets.

### Open Dataset License List

Every declared license on a dataset (from `cardData.license`, `license:*` tags, and `cardData.license_name`, before display normalization) must match this table (exact case-insensitive match) for the dataset to count as open. Any other license — including `other`, `unspecified`, non-commercial/no-derivatives variants, copyleft licenses, or compound `OR` expressions — is treated as contested (only independent publishers may publish contested datasets).

| Open license | Accepted spellings (lower case) |
|---|---|
| `CC0-1.0` | `cc0-1.0`, `cc0` |
| `PDDL-1.0` | `pddl-1.0`, `pddl` |
| `Unlicense` | `unlicense` |
| `CC-BY-3.0` | `cc-by-3.0` |
| `CC-BY-4.0` | `cc-by-4.0` |
| `CC-BY-SA-3.0` | `cc-by-sa-3.0` |
| `CC-BY-SA-4.0` | `cc-by-sa-4.0` |
| `ODC-By-1.0` | `odc-by-1.0`, `odc-by` |
| `ODbL-1.0` | `odbl-1.0`, `odbl` |
| `CDLA-Permissive-1.0` | `cdla-permissive-1.0` |
| `CDLA-Permissive-2.0` | `cdla-permissive-2.0` |
| `CDLA-Sharing-1.0` | `cdla-sharing-1.0` |
| `Apache-2.0` | `apache-2.0` |
| `MIT` | `mit` |
| `BSD-2-Clause` | `bsd-2-clause` |
| `BSD-3-Clause` | `bsd-3-clause` |
| `ISC` | `isc` |
| `MPL-2.0` | `mpl-2.0` |

### Dataset File Policy

Checked in order (first match wins); total repo size (including dotfiles) is capped at 500 GB, at least one non-empty `data` file is required, and selected files must cover at least 90% of non-dotfile bytes (`selected * 10 >= total * 9`):

| Files | Role | Check |
|---|---|---|
| Any path segment starting with `.` | left out | Not counted as skipped; still counted toward the 500 GB size cap |
| License files (`LICENSE`, `NOTICE`, `COPYING`, and standard spelling variants; bare, `.txt`, `.md`) | `license` | UTF-8 text, up to 32 MiB |
| `README`, `.md`, `.markdown`, checksum files (`SHA256SUMS`, `.sha256`, `.md5`, `.sha1`, `.sha512`) | `doc` | UTF-8 text, up to 32 MiB |
| `.yaml`, `.yml` | `config` | UTF-8 text, up to 32 MiB |
| `dataset_info.json`, `dataset_infos.json`, `dataset_dict.json`, `state.json`, `manifest.json`, `schema.json`, `metadata.json`, `croissant.json` | `config` | UTF-8 text, up to 32 MiB |
| `.sql` | `doc` | UTF-8 text, up to 1 MiB |
| `.parquet` | `data` | `PAR1` magic at start and end, at least 12 bytes |
| `.arrow`, `.ipc`, `.feather` | `data` | `ARROW1` at start and end (>= 18 bytes), or IPC stream `FF FF FF FF` (>= 8 bytes) |
| `.jsonl`, `.ndjson`, `.json`, `.csv`, `.tsv`, `.txt` | `data` | Streamed UTF-8 text check (no NUL byte, no ZIP magic, no `#!` prefix) |
| Everything else (archives, pickles, model weights, scripts, notebooks, media, executables) | skipped | Counted in `dataset.skipped` (never staged or downloaded) |
