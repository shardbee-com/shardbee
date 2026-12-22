# Standalone Unprivileged Seedbox (`shardbee seedbox`)

Without `--earn`, `shardbee seedbox` turns any dedicated Linux server or multi-TB storage host into a **keyless, read-only open-weights BitTorrent seedbox** for the ShardBee network. It automatically syncs signed releases from trusted publishers over Nostr, verifies safe model files before touching disk, seeds both **hybrid v1+v2** and **pure safe BitTorrent v1 (`ext-btv1-1`)** swarms up to `--max-disk`, and announces to `https://tracker.shardbee.com/announce` alongside each swarm's trackers so live seeder counts on `https://shardbee.com` increase automatically.

## Security & Storage Design

1. **Strictly Keyless & Read-Only Nostr (without `--earn`):**
   - Without `--earn`, never generates, reads, or requires `identity.nsec`.
   - Without `--earn`, never publishes any Nostr `EVENT` — only issues read-only `REQ` queries restricted to your configured `--publisher` and optional `--curator` keys.
   - Dynamic curation (`--curator <npub>`, repeatable): automatically syncs signed Kind `33012` (`shardbee:curator:trust`) documents for dynamic `seedbox_publishers`, `seedbox_pins`, and `ignored_publishers` without SSH or restarts. Removing or ignoring the last trusted publisher fails closed (unloading active handles as `paused_revoked` without deleting files).
   - Zero-peer Hugging Face bootstrap: starts a local loopback `WebSeedShim` (`restrict_registered=True`, opt-out via `--no-hf-webseed`) and verifies exact `.torrent` URLs (`<= 2 MiB`) before BEP 9 so newly indexed HF hybrid releases can bootstrap with 0 initial peers and immediately begin serving pure P2P.
2. **Clean SSD / HDD Separation:**
   - `--state-dir` (OS SSD): stores `seedbox.sqlite3` (WAL + `PRAGMA temp_store=MEMORY`), `resume/*.fastresume`, `metadata/*.torrent`, and `seedbox.lock`.
   - `--data-dir` (HDD): stores only per-swarm payload folders (`btmh-<64-hex>/` for hybrid releases, `btih-<40-hex>/` for external BT v1 releases).
   - **Mount Safety Guard:** If `--data-dir` does not exist or is not writable, `shardbee seedbox` refuses to start or download so multi-TB weights can never spill onto your OS root SSD.
3. **Metadata-First Safe-File & Quota Gating:**
   - Fetches and validates `.torrent` metadata in `--state-dir` **before** allocating any payload bytes on `--data-dir`.
   - Rejects unsafe weights (`.pth`, `.bin`, `.pkl`, executables, symlinks, private torrents) and v1 piece-boundary overlaps. Plain-text doc/checksum sidecars (`.nfo`, `.sfv`, `.md5`, `.sha1`, `.sha256`, `.sha512`, extensionless `SHA256SUMS`/`MD5SUMS`/`SHA1SUMS`/`SHA512SUMS`) are admitted as `doc` files.
   - **Upgrade order:** deploy the updated `shardbee seedbox` and ShardBee clients (alongside `shardbee-catalog` and `shardbee-crawler`) **before** importing or publishing releases containing `.basalt`, `.npz`, `.nfo`, or checksum sidecar files; older versions reject releases that list `.basalt`, `.npz`, or `.nfo`. Seeders run a fixed image tag, so a catalog deploy doesn't necessarily update them — check the version each one is running. The standalone seedbox follows the main ShardBee key by default; to seed crawler imports, add the crawler key with `--publisher` and make sure there is enough disk space.
   - Reserves full logical `total_wanted` across all active downloads and seeds against `--max-disk` and `--min-free`.
4. **Deterministic Priority & 24-Hour Hysteresis Eviction:**
   - Priority order: `pinned (--pin) > official/featured > fewest seeders > smallest > swarm_key`.
   - Operator-pinned releases are **never** evicted.
   - Unpinned lower-priority swarms are eligible for eviction only after `24h` (`--evict-hysteresis 86400`), and the seedbox waits for physical disk deletion to complete before admitting any replacement swarm.
5. **Primary-IP Isolation Guard:**
   - Operators on multi-homed hosts can forbid BitTorrent binding/outbound traffic on primary infrastructure IPs via `SHARDBEE_FORBIDDEN_BT_IPS` (comma/space-separated IP list, e.g. in `/etc/shardbee/seedbox.env`) or repeatable `--forbid-bt-ip <ip>` (on both `shardbee seedbox` and `shardbee daemon`), unless `--allow-primary-ip` is explicitly supplied.

## Size Units

`--max-disk` and `--min-free` support both decimal SI and binary IEC suffixes:

- Decimal (powers of `1000`): `KB`, `MB`, `GB`, `TB` (e.g. `2TB` = `2,000,000,000,000` bytes).
- Binary (powers of `1024`): `KiB`, `MiB`, `GiB`, `TiB` (e.g. `2TiB` = `2,199,023,255,552` bytes).

## Quick Start (CLI)

```bash
# 1. Prepare HDD mount and SSD state directory
sudo mkdir -p /var/lib/shardbee-seedbox /mnt/hdd/shardbee
sudo chown shardbee:shardbee /var/lib/shardbee-seedbox /mnt/hdd/shardbee

# 2. Run seedbox (pass additional --publisher <CRAWLER_NPUB> to also seed crawled ext-btv1-1 swarms)
shardbee seedbox \
  --max-disk 2TB \
  --min-free 50GB \
  --data-dir /mnt/hdd/shardbee \
  --state-dir /var/lib/shardbee-seedbox \
  --publisher npub1wxlx6y8am4wsq6yqusgdv4sjy30rl3lgl6nut56a79st9e8hlxrqa652wl
```

Press `Ctrl+C` (or send `SIGINT`/`SIGTERM`) for clean shutdown: the seedbox flushes `.fastresume` files for every active swarm to `--state-dir/resume/` so restarts resume seeding immediately without re-downloading.

## Deploying with systemd

Copy [`deploy/seedbox/shardbee-seedbox.service`](../deploy/seedbox/shardbee-seedbox.service) to `/etc/systemd/system/`, adjust `--max-disk`, `--data-dir`, and `--publisher` flags, and enable:

```bash
sudo cp deploy/seedbox/shardbee-seedbox.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now shardbee-seedbox.service
sudo journalctl -u shardbee-seedbox.service -f
```

The unit sets `RequiresMountsFor=/mnt/hdd/shardbee`, `KillSignal=SIGINT`, and `TimeoutStopSec=60` to guarantee HDD mount protection and clean fastresume saves on reboot.

## Earning seeding bounties (beta)

By default the seedbox holds no keys. With `--earn`, it can enroll in funded seeding bounties for releases it already seeds completely.

- **Nostr key:** generated on first start in `<state-dir>/earn/identity.nsec`. It must stay on this box: never print, copy or move it. Keep the `earn` directory in place across upgrades. If the key is lost, current enrollments cannot be continued.
- **No wallet key:** the box only knows your public payout address. Anyone can submit a claim, and the contract always pays that address.
- **Which bounties:** only those from the configured donation publisher, using the ShardBee public verifiers, after an on-chain funding check.
- **Disk use:** enrolled releases are not evicted until the bounty ends, typically 25 to 50 days. Curator revocation still applies.
- **Peer ID:** all swarms on the box share one public `-SB01-` peer ID, so observers can link them.
- **Endpoint:** use the box's public IPv4 address and an open TCP port. `--earn` cannot be combined with `--allow-primary-ip`.
- **Several boxes:** use a different payout address for each. Two boxes sharing one address, or one /24 network, cannot both hold a slot on the same bounty.

Put RPC URLs in `/etc/shardbee/seedbox.env`, never on the command line. They must use HTTPS and must not contain a username or password:

    SHARDBEE_RPC_BASE=https://<your-base-rpc>

Then add these flags:

    --earn --endpoint <public-ip>:6881 --payout-address 0x...

Enrollment does not guarantee a slot or a payout. Each verifier checks once per 12-hour epoch, and payment needs two of three verifiers to agree.

To claim, run this on any machine and submit the prepared transaction from any wallet before the claim deadline, 14 days after the bounty ends. It does not need the seedbox's key:

    shardbee bounty claim <bounty_id> --address 0x...

## Deploying in a Container

You can run `shardbee seedbox` in a read-only unprivileged container (UID/GID `10001:10001`) with host networking and two bind mounts (`/var/lib/shardbee-seedbox` on SSD and `/mnt/hdd/shardbee` on HDD). Ensure both host bind-mount directories are owned by `10001:10001` before starting:

```bash
sudo mkdir -p /var/lib/shardbee-seedbox /mnt/hdd/shardbee
sudo chown -R 10001:10001 /var/lib/shardbee-seedbox /mnt/hdd/shardbee
docker run -d --name shardbee-seedbox \
  --restart unless-stopped \
  --user 10001:10001 \
  --read-only \
  --tmpfs /tmp:noexec,nosuid,size=64m \
  --network host \
  --stop-signal SIGINT \
  --stop-timeout 60 \
  -e SHARDBEE_FORBIDDEN_BT_IPS="" \
  -v /var/lib/shardbee-seedbox:/var/lib/shardbee-seedbox \
  -v /mnt/hdd/shardbee:/mnt/hdd/shardbee \
  <your-shardbee-image> seedbox \
  --max-disk 2TB \
  --min-free 50GB \
  --data-dir /mnt/hdd/shardbee \
  --state-dir /var/lib/shardbee-seedbox \
  --bt-listen 0.0.0.0:6881,[::]:6881 \
  --publisher npub1wxlx6y8am4wsq6yqusgdv4sjy30rl3lgl6nut56a79st9e8hlxrqa652wl
```

Pass `--require-mount` on Linux hosts where `/mnt/hdd/shardbee` is a dedicated mountpoint so startup and downloads also fail if the directory exists as an unmounted stub on the root SSD.
