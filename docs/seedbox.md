# Standalone Unprivileged Seedbox (`shardbee seedbox`)

Without `--earn`, `shardbee seedbox` turns any dedicated Linux server or multi-TB storage host into a **keyless, read-only open-weights BitTorrent seedbox** for the ShardBee network. It automatically syncs signed releases from trusted publishers over Nostr, verifies safe model files before touching disk, seeds both **hybrid v1+v2** and **pure safe BitTorrent v1 (`ext-btv1-1`)** swarms up to `--max-disk`, and announces to `https://tracker.shardbee.com/announce` alongside each swarm's trackers so live seeder counts on `https://shardbee.com` increase automatically.

## Security & Storage Design

1. **Strictly Keyless & Read-Only Nostr (without `--earn`):**
   - Without `--earn`, never generates, reads, or requires `identity.nsec`.
   - Without `--earn`, never publishes any Nostr `EVENT` — only issues read-only `REQ` queries restricted to your configured `--publisher` and optional `--curator` keys.
   - Dynamic curation (`--curator <npub>`, repeatable): automatically syncs signed Kind `33012` (`shardbee:curator:trust`) documents for dynamic `seedbox_publishers`, `seedbox_pins`, and `ignored_publishers` without SSH or restarts. Removing or ignoring the last trusted publisher fails closed (unloading active handles as `paused_revoked` without deleting files).
   - Zero-peer Hugging Face bootstrap: starts a local loopback `WebSeedShim` (`restrict_registered=True`, opt-out via `--no-hf-webseed`) and verifies exact `.torrent` URLs (`<= 2 MiB`) before BEP 9 so newly indexed HF hybrid releases can bootstrap with 0 initial peers and immediately begin serving pure P2P.
2. **Clean SSD / HDD Separation:**
   - `--state-dir` (OS SSD): stores `seedbox.sqlite3` (WAL + `PRAGMA temp_store=MEMORY`), `resume/*.fastresume`, `metadata/*.torrent`, `seedbox.lock`, `status.json` (current progress, rewritten every 5 seconds), and (with `--earn`) `earn/index.sqlite3`. Any `resume/*.fastresume.bad` file is an unreadable resume kept for diagnosis and safe to delete.
   - `--data-dir` (HDD): stores only per-swarm payload folders (`btmh-<64-hex>/` for hybrid releases, `btih-<40-hex>/` for external BT v1 releases).
   - **Mount Safety Guard:** If `--data-dir` does not exist or is not writable, `shardbee seedbox` refuses to start or download so multi-TB weights can never spill onto your OS root SSD.
3. **Metadata-First Safe-File & Quota Gating:**
   - Fetches and validates `.torrent` metadata in `--state-dir` **before** allocating any payload bytes on `--data-dir`.
   - Rejects unsafe weights (`.pth`, `.bin`, `.pkl`, executables, symlinks, private torrents) and v1 piece-boundary overlaps. Plain-text doc/checksum sidecars (`.nfo`, `.sfv`, `.md5`, `.sha1`, `.sha256`, `.sha512`, extensionless `SHA256SUMS`/`MD5SUMS`/`SHA1SUMS`/`SHA512SUMS`) are admitted as `doc` files.
   - **Upgrade order:** upgrade standalone `shardbee seedbox` hosts and ShardBee clients first, one at a time using the reviewed revision (no new keys or key handling), then roll out the updated `shardbee-catalog` and `shardbee-crawler` (which a single deploy may update together) and verify both **before** importing or publishing releases containing `.st` (SafeTensors alias), `.basalt`, `.npz`, `.nfo`, or checksum sidecar files; older versions reject releases that list those extensions. Seeders run a fixed image tag, so a catalog deploy doesn't necessarily update them — check the version each one is running. The standalone seedbox follows the main ShardBee key by default; to seed crawler imports, add the crawler key with `--publisher` and make sure there is enough disk space. Preserve upgraded readers after a rollback.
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

Press `Ctrl+C` (or send `SIGINT`/`SIGTERM`) for clean shutdown: the seedbox attempts to save `.fastresume` files for active non-checking swarms to `--state-dir/resume/` so unchanged swarms can resume seeding without re-downloading, subject to per-swarm save timeouts and the shutdown deadline.

Compact resumes omit block-level hash trees. In a measured 256 MiB test, the resume was about 1 KB. Actual sizes vary. A successful compact save allows unchanged torrents to resume without a full recheck.

The seedbox saves resumes for non-checking swarms after each successful poll cycle and during clean shutdown (within the save timeout and shutdown deadline). The default poll interval is five minutes.

Resume replacement is atomic. After an unexpected shutdown, a missing or unreadable resume may require another recheck.

## Deploying with systemd

Copy [`deploy/seedbox/shardbee-seedbox.service`](../deploy/seedbox/shardbee-seedbox.service) to `/etc/systemd/system/`, adjust `--max-disk`, `--data-dir`, and `--publisher` flags, and enable:

```bash
sudo cp deploy/seedbox/shardbee-seedbox.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now shardbee-seedbox.service
sudo journalctl -u shardbee-seedbox.service -f
```

The unit sets `RequiresMountsFor=/mnt/hdd/shardbee`, `KillSignal=SIGINT`, and `TimeoutStopSec=60` to enforce HDD mount protection and give clean shutdown up to 60 seconds to save fastresume files on reboot.

## Checking progress

```bash
sudo shardbee seedbox status
sudo shardbee seedbox status glm
sudo shardbee seedbox status --json
```

The command only reads `status.json` in the state directory, so it is safe to run at any time. It never opens a BitTorrent session, takes the service lock or affects transfers.

By default it checks `/var/lib/shardbee-seedbox`, the location used by the standard systemd unit. `--state-dir`, `--home` or `SHARDBEE_HOME` can select another one.

- `—` means there is no reliable value yet.
- `checking NN%` is recheck progress. The `%` column is how much of the model is complete.
- `finished` means every selected file is complete and shared, but some files in the torrent were skipped. `seeding` means the whole torrent is complete.
- `paused` can appear after a restart until the curator list has been refreshed.
- `broken` means the seedbox could not restore or validate the model. Check the service log.
- `OFFLINE` or `STALE` means the numbers are the last known ones. Right after a restart, wait until the models have loaded.

The exit code is `0` when the seedbox is running, `1` when it is offline, stale or can't be read, and `2` for a usage error.

In a container:

```bash
docker exec shardbee-seedbox shardbee seedbox status
```

### Upgrading a box to get status

No step needs to print, copy or move `identity.nsec` or any other key file.

1. Upgrade one box at a time, and don't restart a box while models are still checking. If it runs with `--earn`, follow "Upgrading an earning seedbox" for the restart.
2. Update the source checkout. From that directory, install it into the environment the service uses, with the account that owns that environment. For example:

   ```bash
   /opt/shardbee-venv/bin/pip install .
   ```

3. Make sure `sudo` can find the command. This adds a link only if no command is found and the installed one exists:

   ```bash
   sudo sh -c 'command -v shardbee' || { sudo test -x /opt/shardbee-venv/bin/shardbee && sudo ln -s /opt/shardbee-venv/bin/shardbee /usr/local/bin/shardbee; }
   ```

   If a command was already there, check that it is the installation you just upgraded. If `ln` says the file already exists, look at what is there. Don't overwrite it.
4. Restart:

   ```bash
   sudo systemctl restart shardbee-seedbox.service
   ```

5. Once the models have loaded, run `sudo shardbee seedbox status`.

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

To claim, open `/claim` on the catalog with any browser wallet and enter your payout address, or run this command on any machine and submit the prepared transaction from any wallet before the claim deadline, 14 days after the bounty ends. Neither method needs the seedbox's key:

    shardbee bounty claim <bounty_id> --address 0x...

Previously verified releases with matching file signatures can become ready to answer challenges within seconds of startup. Actual answers depend on challenge arrival and relay availability. Changed files require verification again, for example after a re-download, a chown or a disk move.

The log line "earn: recovery scan done" shows how many bounties are ready to answer.

### Upgrading an earning seedbox

Upgrade one box at a time. No step needs to print, copy or move a key file.

1. Before upgrading, set `STATE_DIR` to the seedbox state directory and list the largest resume files. Any file over 536,870,911 bytes will be removed and rechecked once:

       ls -lS -- "$STATE_DIR/resume" | head

2. Note how many live bounties the box is enrolled in, then update and restart. Expect one `over libtorrent's limit; removed, rechecking once` line per oversized swarm, one final recheck of those swarms, and one last full hash of each enrolled release to fill the cache.
3. Wait for `earn: recovery scan done`. Continue only when `registered` covers every expected bounty, `failed=0`, and `cache_write_errors=0` (investigate if `waiting` is non-zero; a revoked release can stay there).
4. Do not restart while affected swarms are still checking. Resume files are not written while a swarm is checking, so the `ls` check reflects the last completed state; once checking finishes and a poll saves new compact resumes, re-run the `ls` command above to confirm. Stop and investigate if a large swarm logs `could not save fastresume`.
5. Restart a second time without touching the model files and confirm that `cached` covers the bounties recovered in step 3, no swarm runs a full recheck, and the next valid challenge gets a timely answer.
6. Move on to the next box. Allow for the slow first restart when timing the upgrade; challenges arriving during it can be missed.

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
