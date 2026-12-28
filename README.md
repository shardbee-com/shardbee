# ShardBee

Decentralized, BitTorrent-based open ML model hub with Nostr-signed provenance, drop-in `HF_ENDPOINT` compatibility, Pirate Face and OpenFace swarm reuse, and sponsor-funded stablecoin seeding bounties.

## Highlights

- **Zero-config relays & 1-click BitTorrent downloads:** Built-in default relays (`wss://relay.shardbee.com` + public Nostr relays) work out of the box with no `--relay` flag required, and the web catalog provides 1-click Magnet links and verified `.torrent` downloads for qBittorrent, uTorrent, Transmission, and Deluge.
- **Creator-signed provenance:** Releases are signed with a publisher's Nostr key (`Kind 33003/33004`) and verify offline with Hugging Face and every website gone.
- **Native publishing with no account or website:** Publish any safe model directory directly to BitTorrent + Nostr (`shardbee publish`).
- **Drop-in HF tooling:** Point `HF_ENDPOINT` at the local daemon and keep using `huggingface_hub`, `transformers`, `hf`, `llama.cpp -hf`, and vLLM unchanged (Python 3.13, 3.14, and non-Python clients all work).
- **Join existing Pirate Face & OpenFace swarms:** `shardbee import hf` reuses existing Pirate Face or OpenFace infohashes when available and skips unsafe/unlisted files (`.bin`, `.pt`, `.pkl`, …) at priority 0 so zero unsafe bytes are fetched or served.
- **Paid seeding bounties:** Sponsors pay seeders in USDT/USDC for proven availability. Open and permissionless — enroll with a Nostr key, BitTorrent endpoint, and payout address.
- **Separate datasets section:** Browse, filter, and download signed datasets separately from models at `/datasets` and `/api/v1/datasets`, with publisher-declared row ranges, Python loading snippets, and independent-publisher notices.

---

## Install

The daemon requires **Python 3.12 or 3.13** (for `libtorrent 2.1.x` wheels). Client apps can run on any Python (including 3.14) or non-Python runtime.

```bash
# Recommended: isolated daemon tool install
uv tool install shardbee --python 3.13

# Or from source
python3.13 -m venv .venv && source .venv/bin/activate
pip install -e .
```

Check your setup at any time:

```bash
shardbee doctor --offline
```

---

## Quickstart

### 1. Start the daemon and configure your shell

ShardBee automatically connects to its built-in default relays (`wss://relay.shardbee.com`, `wss://relay.damus.io`, `wss://nos.lol`, `wss://relay.primal.net`). Manage or customize relays anytime with `shardbee relays [list|add|remove|set|reset]`, or pass `--relay <wss://...>` / `--no-relays`.

```bash
shardbee daemon
```

In another terminal, export `HF_ENDPOINT` and the recommended 60 s download timeout:

```bash
eval "$(shardbee env)"

# Recommended when using local aliases alongside public HF models:
eval "$(shardbee env --hf-cache ~/.cache/shardbee-hf)"
```

Verify everything is healthy:

```bash
shardbee doctor
```

### 2. Pull models with unchanged HF tools (or directly into the HF cache)

```python
from transformers import AutoConfig, AutoTokenizer

cfg = AutoConfig.from_pretrained("npub1.../my-model")
tok = AutoTokenizer.from_pretrained("npub1.../my-model")
```

For very large shards (>50 GB) or tools like Ollama that read the HF cache directly:

```bash
shardbee pull --hf-cache npub1.../my-model --revision main
```

### Datasets (publish, import, and pull)

Datasets use the `datasets/` namespace and dedicated dataset schemas (`shardbee.dataset.manifest.v1` / `shardbee.dataset.refs.v1`):

```bash
# Publish a local dataset directory (prefixes datasets/ if omitted; skips unsupported files)
shardbee publish ./my-dataset-dir --repo org/my-dataset --license CC-BY-4.0 --dataset

# Import a public HF dataset revision (no HF token sent; no NIP-35 mirror)
shardbee import hf --dataset org/my-dataset@main

# Pull any dataset by full npub path into the HF datasets cache (prints snapshot path and loading hint)
shardbee pull --hf-cache npub1.../datasets/org/my-dataset --revision main
```

See [docs/curation.md](./docs/curation.md) for dataset curation (`approve-dataset`, `reject-dataset`, `clear-dataset-imports`), `--trusted-crawler`, and the dataset file and open license policies. The public catalog lists visible datasets separately from models at `/datasets` and `/api/v1/datasets` (see [docs/catalog-deploy.md](./docs/catalog-deploy.md)).

### 3. Publish a native model (no website or account)

```bash
shardbee keygen            # writes mode-0600 nsec to ~/.config/shardbee/identity.nsec
shardbee whoami
shardbee publish ./my-model-dir \
  --repo my-model \
  --license Apache-2.0 \
  --tracker https://tracker.example/announce
```

`publish` runs the D9 safety gate (`.safetensors` (including `.st`), `.gguf`, and `.basalt` weights, number-only `.npz` archives, tokenizers, configs, and plain-text docs/checksums including `.nfo` and `SHA256SUMS`; hidden files and directories are skipped and reported), builds a deterministic `shardbee-1` hybrid v1+v2 torrent, exports an offline bundle (`.shardbee/manifest.nostr.json` + `.shardbee/release.torrent`), signs Kind A/B/2003 events, pins the release for seeding, publishes to your configured/default relays, and reports per-event relay ACK counts (`publication_status`: `published`/`partial`/`local_only`). `--license` is optional and display-only (any custom or SPDX string is preserved as written; omitting it records `unspecified`, shown in the catalog as "License not specified"). Because DHT and local peer discovery default to disabled, supply at least one `--tracker` or `--web-seed` for peer discovery across machines.

To publish or update your public Nostr profile (for example, to advertise a NIP-05 domain):

```bash
# Add --new if this key has never published a Nostr profile before
shardbee profile --name "Example Lab" --nip05 _@example.org --new

# If one of the default public relays is down, select working relays explicitly:
SHARDBEE_NO_DEFAULT_RELAYS=1 shardbee profile \
  --relay wss://relay.damus.io --relay wss://nos.lol \
  --name "Example Lab" --nip05 _@example.org
```

`shardbee profile` reads your current profile from every selected public relay (`relay.shardbee.com` does not store kind-0 profiles), preserves existing fields and tags, and refuses to publish if any selected relay fails to answer in full.

### 4. Bridge an HF model & adopt existing HF caches

```bash
# Import an accessible HF revision (reuses Pirate Face infohash when available, skips unsafe files; licenses are display-only)
shardbee import hf org/model@<40-hex-commit>

# Seed existing local HF cache snapshots read-only after full cryptographic recheck
shardbee adopt-cache --pin

# Opt-in: seed whole verified files from a partial local HF cache without copying or fetching gaps
shardbee adopt-cache --partial --pin

# Inspect or customize Nostr relays (stored in ~/.config/shardbee/relays.json)
shardbee relays list
shardbee relays add wss://relay.your-domain.example
shardbee relays reset

# Search locally indexed models (trust-marked: local_alias > nip51 > tofu > trusted_bridge > untrusted)
shardbee search llama
```

**Partial HF cache seeding (`--partial`):**

- **Opt-in & read-only:** Default `adopt-cache` requires a complete snapshot; `--partial` admits whole verified files from locally known verified manifests without copying blobs or fetching missing files (candidates with zero verified bytes, escaping/unsafe links, or corrupt data are rejected; unlisted extras are ignored).
- **Explicit rescans & restart behavior:** Rescans are explicit only (`adopt-cache --partial` is idempotent, upgrades strict supersets, repairs degraded selections, and refuses to downgrade healthy selections). On daemon restart, partial entries revalidate provenance and run libtorrent async recheck (narrowing only on absent files and withdrawing on corruption, same-length failed recheck, or empty selection). Note that ShardBee never writes to or deletes HF cache blobs, and binds adoption scans to `O_NOFOLLOW` + `fstat` regular-file verification; however, read-only views link into the existing HF cache (full immutable/copy adoption mode is post-0.1.0), so treat the HF cache directory as single-user trusted storage — simultaneous external in-place edits to writable third-party HF files are a filesystem-level limit rather than an absolute immutability guarantee (peers still reject corrupted pieces cryptographically).
- **Demand reads & full pull:** Proxy `HEAD`/prewarm never expands read-only caches; `GET` for a present file stays read-only, while `GET` for a missing file uses a bounded temporary download-only session for just that file without copying existing weights or dropping read-only seed coverage. Daemon-backed in-process `pull_to_hf_cache(..., daemon=...)` promotes a partial read-only cache to managed storage only after checking capacity (regular verified copies, downloading only remaining gaps, retiring the read-only view only after safe handoff); standalone CLI `shardbee pull --hf-cache` downloads independently without a daemon RPC (so it may download all files into the target HF cache and leaves any existing adopted view untouched).
- **Full-only paid bounties:** Paid seeding bounties (`bounty enroll`, `bounty serve`) strictly require complete current safe manifest coverage; partial caches are rejected.

### 5. OpenFace swarm interop

`shardbee import hf` can join existing [OpenFace](https://openface.co) model swarms by **exact infohash** (`of-canonical-1`, `role: "of"`, frozen to upstream commit `74ec5e9`), so downloads, `pull --hf-cache`, full read-only `adopt-cache`, and paid seeding bounties all interoperate directly with OpenFace's swarm:

- **Selection order:** `existing local pin → Pirate Face → OpenFace → local pf-hybrid-1 build`. Pass `--prefer pf` or `--prefer of` to require a specific upstream swarm (fails loudly if unavailable), `--of-api <url>` to specify an OpenFace API endpoint, or `--no-of` to skip OpenFace lookup.
- **Off by default until parity check passes:** OpenFace reuse is off by default (`OF_REUSE_DEFAULT = False`) until a manual parity check against 3 real catalog `.torrent` files passes; enable it explicitly with `--of-api https://openface.co` or `--prefer of`.
- **Strict commit match, models only:** Only exact 40-hex HF commit matches for full model repos (no datasets, subsets, or multipart splits) are reused. If OpenFace has a different revision, `import hf` prints it so you can run `shardbee import hf <org/model>@<rev>`. Torrents with a whole-path vs. per-segment sort conflict are rejected by the pure-Python order gate and fall back cleanly.
- **Safety & stealth posture:** ShardBee reuses OpenFace's exact `.torrent` with every unlisted/unsafe file at priority 0 and ignores OpenFace's `url-list` (`/ws/`). API lookups are GET-only, cached, and use a neutral `User-Agent` (zero POSTs, heartbeats, or `/ws/` hits, and no `openface.co` URLs are ever written into manifests). Non-enrolled daemons use libtorrent's default peer fingerprint (`-SB01-` is used only while an active bounty enrollment is live). Note that joining a public BitTorrent swarm still exposes your peer IP to the swarm's trackers and peers.
- **Read-only endangered swarm suggestions for sponsors:**

```bash
# One cached GET /api/v1/swarm/endangered?verified=true (models only; license_hint is display-only)
shardbee bounty suggest --limit 20
```

You can also browse `/needs-seeders` on the web catalog to find Open-Weight releases with 2 or fewer seeders on ShardBee's tracker, or subscribe your torrent app to `/feed.xml` to auto-seed new torrent-checked releases (up to 25 GB each by default).

---

## Seeding Caps, Privacy, and `--no-seed`

On first run, the daemon prints a one-time notice reminding you that BitTorrent downloads and seeding expose your IP address to peers and trackers.

While the daemon runs, verified downloads are seeded by default under conservative caps:
- **Upload cap:** `2 MB/s` (`--max-upload-bps`)
- **Storage cap:** `50 GB` LRU (`--max-storage-gb`)
- **Active torrents:** `20` (`--max-active`)
- **Minimum free disk:** `10 GB` (`--min-free-gb`)

Control seeding behavior:

```bash
# Disable uploading completely (downloads still work; completed torrents pause)
shardbee daemon --no-seed

# Inspect daemon status and protect releases from LRU eviction
shardbee status
shardbee pin <btmh>
shardbee unpin <btmh>
```

---

## Local Web UI

The daemon hosts an offline, loopback-only Web UI on its existing control server (enabled by default; disable with `shardbee daemon --no-ui`). It uses single-use `#n=<nonce>` fragment links exchanged for an in-memory session header (`X-ShardBee-Session`, zero cookies, zero external network requests, and the privileged `control_token` never enters browser memory).

```bash
# Mint a single-use login URL and open it in your browser
shardbee ui

# Print the one-time URL without opening a browser (e.g. headless or SSH)
# Over SSH, forward the same loopback port first: ssh -L 7879:127.0.0.1:7879 <host>
shardbee ui --no-open

# Disable the local Web UI on the daemon
shardbee daemon --no-ui
```

The UI provides five views: **Overview & Quickstart** (live health, rates, storage caps, copy-paste `HF_ENDPOINT` / `transformers` / `llama.cpp` / `vLLM` snippets), **Swarms & Shards** (expandable per-file shard coverage including policy-excluded `skipped_unsafe` files, pin/unpin, and non-destructive remove), **Adopt HF Cache** (read-only `--partial` / `--pin` adoption), **Local Model Index** (trust-ranked offline search with copyable model IDs and `shardbee pull` commands), and **Bounties & Payouts** (strictly read-only local view of active enrollments and verified local escrow offers).

---

## Public Web Catalog

Run a standalone, unauthenticated, strictly read-only public web catalog (no `libtorrent` required) in live mode or in-memory `--demo` showcase mode, with 1-click Magnet links, verified `.torrent` downloads, honest source attribution pills, and `/interop`:

```bash
# Isolated in-memory showcase (synthetic signed models & bounties)
shardbee-catalog --demo --port 8080

# Live public catalog backed by a dedicated SQLite DB (uses built-in default relays automatically)
shardbee-catalog --db ./catalog.sqlite3 --public-url https://shardbee.com
```

See [docs/catalog-deploy.md](./docs/catalog-deploy.md) for Caddy, nginx, hardened `systemd`, and slim libtorrent-free Docker deployment guides.

---

## Paid Seeding Bounties (On-Chain Escrow)

Downloads stay free. Sponsors fund USDT/USDC availability bounties via the immutable, zero-admin on-chain escrow contract **`ShardBeeEscrow`** (`evm_escrow_v1`), deployed at the same deterministic address on **Base** (USDC), **Arbitrum One** (USDC/USDT), and **Polygon PoS** (USDC/USDT):

- **Contract address (Base `8453`, Arbitrum One `42161`, Polygon PoS `137`):** `0xadba176999cA1cBe2931eBae70a0577d814A904B` (runtime codehash `0x4dac8d69bfa32958667c93203534576ec22f105c08b3c126cb13040cf37cab0c`). Base Sepolia is not deployed yet.
- **Security note:** `ShardBeeEscrow.sol` has had no independent third-party audit yet — start with small budgets. See [docs/escrow.md](./docs/escrow.md) for the full runbook and disclosures.
- **Permissionless enrollment:** Seeders enroll with a Nostr key, a BitTorrent `ip:port` + `peer_id`, and an EVM payout address — nothing else.
- **What proofs guarantee:** Random `k=4` 16 KiB BEP 52 Merkle block challenges plus a direct BitTorrent retrieval probe (web seeds disabled) demonstrate **sampled retrieval within a short deadline, not unique physical replicas**. Fraud is bounded by fixed slot caps, 1 paid slot per `/24` (IPv4) or `/48` (IPv6) subnet, per-epoch caps, and the sponsor's finite on-chain pool.

### Website donations (browser wallet, no CLI or Nostr key)

Anyone can keep an Open-Weight model seeded directly from its model page on the web catalog:
1. Open an eligible model page (hybrid BitTorrent v1+v2 with an inline/stored `.torrent` and at least 4 regular pieces) and click **Donate to keep this model seeded**.
2. Pick an amount (default $10, minimum $5 whole cents, no upper cap) and a supported chain/token (**Base** USDC, **Arbitrum One** USDC/USDT, or **Polygon PoS** USDC/USDT); optionally open **Customize** to choose how many seeders to pay (1–5) and for how long (7, 14, 25, 50, or 100 days), with a $0.05 per seeder per check floor.
3. Connect your injected browser wallet (EIP-6963 or `window.ethereum`), approve the exact ERC-20 amount (resetting any insufficient non-zero USDT allowance to 0 first), and confirm `createBounty`.
4. ShardBee's donation publisher detects the confirmed on-chain event, publishes the signed Kind `33005` offer, and manages slots automatically; ShardBee's **2-of-3 public verifiers** run availability probes and issue cumulative Kind `33013` vouchers.
5. After the claim deadline (active window + 14-day claim grace), reclaim any unspent funds straight from the model or bounty page (or by creation transaction hash / bytes32 escrow ID, even if no offer was ever published) — only your donor wallet can reclaim.

### Sponsor workflow (CLI)

By default, `shardbee bounty create` creates a **managed** recipe bounty backed by ShardBee's **2-of-3 public verifiers** — requiring **no local Nostr key, no local save, and no sponsor cron**. Fund `approve` + `createBounty` from `--sponsor-address` and walk away:

```bash
# Managed default (Base USDC; D11 recipe: 12h epochs, 14-day claim grace, 2-of-3 public verifiers)
shardbee bounty create npub1.../my-model \
  --budget 20 \
  --sponsor-address 0xYourSponsorWallet

# Switch chains/tokens with --chain arbitrum|polygon --asset usdc|usdt
# Reclaim unspent funds directly by bytes32 escrow ID after claim_deadline (even without an offer):
shardbee bounty reclaim 0x<64-hex-bounty-id> --chain base --rpc-url "$BASE_RPC_URL"
```

To use custom economics (`--amount`, `--max-slots`, `--epoch-length`, `--duration-epochs`, `--k-blocks`, etc.) or your own verifiers, opt into **self-managed mode** with `--self-managed`, `--verifier self` (1-of-1 key at `~/.config/shardbee/verifier_evm.key`), or repeatable `--verifier 0x<evm>:<npub> --threshold <M>`:

```bash
# 1. Create a self-managed escrow bounty locally (1-of-1 self-verifier; budget >= amount * max_slots * duration_epochs)
shardbee bounty create npub1.../my-model \
  --self-managed \
  --amount 0.50 \
  --budget 120.00 \
  --sponsor-address 0xYourSponsorWallet

# 2. Submit the printed approve() + createBounty() transactions from 0xYourSponsorWallet
#    (on Arbitrum/Polygon USDT, reset any pre-existing non-zero allowance to 0 before approving a new amount).

# 3. Verify on-chain funding and publish the signed offer to Nostr relays
shardbee bounty publish <bounty_id> --rpc-url "$BASE_RPC_URL"

# 4. Run the verifier once per epoch (aligned to --start-at / epoch boundaries) to issue Kind 33013 vouchers.
shardbee bounty verify <bounty_id> --jitter-s 3000

# 5. After claim_deadline passes, reclaim any unspent ERC-20 balance:
shardbee bounty reclaim <bounty_id> --rpc-url "$BASE_RPC_URL"
# Or submit directly via EIP-1559:
# shardbee bounty reclaim <bounty_id> --rpc-url "$BASE_RPC_URL" --private-key-env SPONSOR_EVM_KEY --wait
```

> **Upgrading from the old off-chain payout rail:** Anyone with unpaid awards from the old off-chain payout rail (the removed `shardbee payouts` commands) should settle them with the previous ShardBee release before upgrading. Existing local `ledger.sqlite3` files with legacy tables continue to open without error.

### Seeder workflow

```bash
# 1. Generate a Nostr identity keypair (once per seeder host)
shardbee keygen

# 2. Start your daemon, pull/finish the release (and pin it if you want it retained beyond the bounty term)
shardbee daemon
# (Download the model through HF_ENDPOINT or adopt-cache, then ensure it is complete and seeding; optional: shardbee pin <btmh>)

# 3. Discover bounties, verify contract bytecode + on-chain funding, and enroll
shardbee bounty list
shardbee escrow status <bounty_id> --rpc-url "$BASE_RPC_URL"
shardbee bounty enroll <bounty_id> \
  --endpoint 203.0.113.10:6881 \
  --payout-address 0xYourEvmAddress \
  --rpc-url "$BASE_RPC_URL"
# (If no relay acknowledged the enrollment, retry with: shardbee bounty publish <bounty_id>)

# 4. Watch relays and answer challenges from local verified torrent data while your daemon seeds
shardbee bounty serve <bounty_id> --watch

# Or serve ALL enrolled bounties in one process over a single shared relay pool,
# automatically enrolling in verified-funded managed/donation bounties for models you already seed:
shardbee bounty serve --all --auto-enroll \
  --endpoint 203.0.113.10:6881 \
  --payout-address 0xYourEvmAddress \
  --rpc-url base="$BASE_RPC_URL" \
  --rpc-url arbitrum="$ARBITRUM_RPC_URL" \
  --rpc-url polygon="$POLYGON_RPC_URL" \
  --max-bounties 25 \
  --watch

# 5. Inspect accrued Kind 33013 vouchers and prepare calldata / cast send to claim before claim_deadline
#    (claims stay explicit; by default `bounty claim` only prepares calldata and does not broadcast;
#    pass --private-key-env <ENV> --wait to sign and broadcast directly;
#    or check signed earnings and claim from a browser wallet at /claim on the catalog):
shardbee bounty vouchers <bounty_id> --address 0xYourEvmAddress
shardbee bounty claim <bounty_id> --rpc-url "$BASE_RPC_URL"
# Or submit directly via EIP-1559:
# shardbee bounty claim <bounty_id> --rpc-url "$BASE_RPC_URL" --private-key-env SEEDER_EVM_KEY --wait
```
---

## Protocol Specification & Licensing

- **Code:** Apache License 2.0 ([LICENSE](./LICENSE), [NOTICE](./NOTICE)). The hybrid torrent builder in `src/shardbee/torrent/profile.py` is derived from Pirate Face CLI under the MIT License, and the canonical OpenFace profile rules in `src/shardbee/torrent/of_canonical.py` are derived from OpenFace (`commit 74ec5e9`) under the MIT License (both credited in `NOTICE` and file headers).
- **Protocol specification:** [spec/SPEC.md](./spec/SPEC.md) and everything under `spec/` is dedicated to the public domain under **CC0 1.0 Universal** ([spec/LICENSE](./spec/LICENSE)).
