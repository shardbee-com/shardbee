# Deploying the ShardBee Public Web Catalog

The ShardBee Public Web Catalog is an unauthenticated, strictly read-only (`GET`/`HEAD`) HTTP server that indexes signed Nostr model manifests (`Kind 33003`/`33004`) and on-chain EVM escrow availability bounties (`Kind 33005`/`33007`; legacy `Kind 33010`/`33011` events are only projected in `--demo` mode). It runs **without `libtorrent`** and never reads daemon keys, tokens, API keys, or payment ledgers.

## Quick Launch

### Demo Showcase Mode (In-Memory)

Launch an immediate deterministic showcase with synthetic cryptographically signed models and bounties (strictly `:memory:` SQLite, zero relays, `robots.txt` serves `Disallow: /`):

```bash
# Libtorrent-free entry points (work in slim catalog-only installs):
shardbee-catalog --demo --host 127.0.0.1 --port 8080 --public-url https://shardbee.com
python -m shardbee.catalog --demo --port 8080

# Full-install CLI subcommand (imports main CLI, requires libtorrent):
shardbee catalog serve --demo --port 8080
```

### Live Public Mode

Provide a dedicated SQLite DB path (never point at a daemon's `index.sqlite3` — the server refuses non-catalog databases). When `--relay` is omitted in live mode, `shardbee-catalog` automatically connects to ShardBee's built-in default public relays (`wss://relay.shardbee.com`, `wss://relay.damus.io`, `wss://nos.lol`, `wss://relay.primal.net`). Pass `--relay` (up to 8) to replace defaults — the **first** configured relay is the primary for backfill completion and cold `/readyz` — or `--no-relays` to run offline against an existing catalog DB:

```bash
shardbee-catalog \
  --host 127.0.0.1 \
  --port 8080 \
  --db /var/lib/shardbee-catalog/catalog.sqlite3 \
  --sync-interval 300 \
  --public-url https://shardbee.com \
  --featured npub1...
```

### Download & Interop Endpoints

- `GET/HEAD /api/v1/models/{npub}/{repo}/release.torrent[?rev=...]` serves exact verified `.torrent` bytes — up to 32 KiB inline or from the database, and up to 2 MiB from the torrent directory (`--torrent-blob-dir`) (`Content-Type: application/x-bittorrent`, safe ASCII `Content-Disposition: attachment`, strict tracker/webseed wrapper validation, `404` JSON when unavailable).
- `GET /interop` serves the open interoperability & collaboration page (CC0 1.0 manifest spec, shared hybrid swarm profiles, self-serve publishing to `wss://relay.shardbee.com`, honest source attribution pills, and mirror/seeder bounty info).
- `GET/HEAD /feed.xml` serves an RSS 2.0 feed of new Open-Weight releases (`Content-Type: application/rss+xml; charset=utf-8`, `Cache-Control: public, max-age=60`, bounded 32-entry LRU cache). Supports `q`, `origin`, `max_gb` (default `25`, decimal GB, torrent-checked `own` releases with a stored `.torrent` only; `0` removes the size cap and falls back to magnet links), and `limit` (default `20`, max `50`). Returns `404` in `--demo` mode or without `--public-url`.
- `GET/HEAD /needs-seeders` lists torrent-checked releases with a fresh reading of 2 or fewer seeders on ShardBee's tracker, paired with torrent download actions, exact-revision bounty links, and `#sponsor` donation links. Returns the demo notice without querying seeder counts in `--demo` mode.
- `GET/HEAD /llms.txt` serves a plain-text catalog overview and CLI/API guide for AI agents (`Content-Type: text/plain; charset=utf-8`, `Cache-Control: public, max-age=300`; `404` in `--demo` mode).
- `GET/HEAD /api/v1/models` additionally supports `fits_gb` (`1`–`1024`, keeps models whose smallest weight variant fits in about `N` GB with 15% overhead), `max_seeders` (`0`–`1000`, requires a fresh reading and adds a `needs` metadata object), and `sort=needs_seeders` (requires a fresh reading and sorts lowest seeder counts first).
- **CDN rule:** do not put bot challenges or interactive interstitials in front of `/feed.xml` or `release.torrent`, so RSS readers and torrent apps (such as qBittorrent) can fetch feeds and `.torrent` files directly.

### Health & Readiness Checks

- `GET /healthz` returns `Cache-Control: no-store` JSON (`{"ok": true, "status": "ok"|"degraded", "mode": "demo"|"live", "last_sync_at": ..., "relays_ok": ..., "counts": {...}, "scrape": {...}, "download_metrics": {...}, "domain_checks": {"enabled": ..., "egress": "disabled"|"unknown"|"ok"|"failed", "last_failure": ..., "last_ok_at": ...}}`) without exposing relay URLs, tracker hostnames, download totals, replica IDs, hashes, domains, IPs, exception text, or local paths. `domain_checks` reports only egress-path health and never contacts the helper while serving `/healthz`.
- `GET /readyz` returns `Cache-Control: no-store` JSON (`{"ready": true|false, "mode": "demo"|"live", "backfill_pending": true|false}`): HTTP `503` until a persisted one-way readiness latch (`catalog_meta('initial_sync_complete', '1')`) is set after the first complete curator + manifest + refs sync cycle with the **first configured relay** (primary) answering and no backfill pending, or immediately for `--demo` or a warm DB that already holds models. Once set, `/readyz` stays `200` through transient relay outages and later un-ignore backfills; `/readyz` never depends on download metrics availability.
- During cold backfill, the background sync loop accelerates to ~3 s intervals while cycles make progress (falling back to the normal `--sync-interval` on errors or when no progress is made), and immediately triggers one tracker scrape right after the readiness latch transitions to ready.

### Download Metrics (Aggregate Lower Bounds)

Live catalogs expose two independent, aggregate-only lower-bound download counters on `/api/v1/stats`, `/api/v1/models/{npub}/{repo}`, the homepage (completed tracker downloads only), and model pages — never summed together:

- **Completed tracker downloads (`tracker_completed`):** configured via repeatable `--internal-tracker-scrape ID=HOST` (up to 4 entries; rejected with `--demo`, ignored with `--no-scrape`). Each entry resolves strictly within RFC1918 addresses and scrapes `http://<HOST>:6969/scrape` without following redirects using a fixed `X-Forwarded-For: 192.0.2.1` header. Counts survive tracker restarts, peerless torrent eviction, failover/failback, and catalog-replica rebuilds by tracking `(banked, last_seen)` per `(tracker_id, btih, kind)` and banking only on an explicit valid `downloaded < last_seen` reading (omitted hashes, missing/invalid fields, errors, and backoffs are treated as no reading). Per swarm, hybrid v1/v2 counts are combined via `Σ_tracker max(total_v1, total_v2)`, and model pages sum across the distinct `btih` set of all retained revisions.
- **Catalog `.torrent` file requests (`torrent_files`):** counts only uncached `GET` 200 responses without a `Range` header across `/api/v1/models/{npub}/{repo}/release.torrent` and `/api/v1/torrents/{sha256}.torrent`, keyed by verified torrent SHA-256 and flushed to SQLite every 30 s and on shutdown. Model pages sum across the distinct SHA-256 set of all retained revisions.
- **Multi-replica sharing (`--metrics-dir PATH`):** optional writable shared directory (rejected with `--demo`). Each replica writes only its own atomic `replica-<16hex>.json` snapshot (`O_NOFOLLOW`, ≤ 8 MiB, ≤ 50,000 keys) and continuously reconciles A pairs via lexicographic `maxpair` before every internal scrape and every 30 s tick, while summing B across all valid replica files (including retired IDs). Before the first successful directory read in shared-dir mode, metric fields return `null`; later transient directory outages retain the last good peer view.
- **Known undercounts and small overcounts:** tracker counts are honest lower bounds (`N+`) and do not include completions between the last scrape and a tracker restart, a reset followed by regrowth to `≥ last_seen` within one scrape interval, peerless torrent cleanup before the next scrape, or a peer whose first post-failover announce is `completed`. `.torrent` request counts omit browser/CDN cache hits, `Range` requests, and `HEAD` requests, and may include small overcounts from automated verifier fetches or retries.
- **Privacy:** download metrics store aggregate counters only — no client IPs, user agents, cookies, referrers, or per-request records exist in any database table or snapshot file. The catalog's built-in access logger records only timestamp, HTTP method, query-free path, status, and body size (omitting client IP and `User-Agent`). Operators running a reverse proxy in front of the catalog or tracker should verify edge access-log policies separately.

### Publisher Domain Badges (`--verify-publisher-domains`)

- **Off by default:** domain checking ships disabled (`--verify-publisher-domains` is opt-in and rejected with `--demo`). When disabled, the catalog makes no kind-0 profile queries, helper pings, or HTTPS domain lookups and shows no third-party domain badges.
- **Local source-bound egress helper required:** enabling `--verify-publisher-domains` routes every domain check (`https://<domain>/.well-known/nostr.json?name=_`, no redirects) through a separate local helper over a Unix socket (`/run/shardbee-egress/egress.sock`). The catalog contains no direct-fetch fallback; if the helper is down or unreachable, domain checks pause and `/healthz` reports `domain_checks.egress: "failed"` until the helper returns. Self-hosters who turn on `--verify-publisher-domains` must run the helper and catalog as the **same Unix user** (the helper verifies peer credentials via `SO_PEERCRED`), share the `0700` `/run/shardbee-egress` directory between them, and bind the helper to an isolated IPv4 source address:

```bash
install -d -m 0700 -o <catalog-user> /run/shardbee-egress
SHARDBEE_FORBIDDEN_EGRESS_IPS="198.51.100.1" \
  python -m shardbee.egress serve \
  --source-ip 192.0.2.10
```

- **IPv4-only egress:** the helper validates all resolved `A` and `AAAA` answers against private, loopback, forbidden, and `--internal-network` rules, then connects over IPv4 bound to `--source-ip`. IPv6-only domains do not receive a badge.
- **Scope & limits:** only root NIP-05 claims (`_@domain`) on ASCII domains (≤ 64 characters) are eligible, official keys always take precedence, and reserved domains are refused before lookup. Verified domains recheck every 12 hours and keep their badge for up to 24 hours across transient failures. A domain badge confirms only that the domain and publisher ID agree — never that a model is safe or endorsed.

---

## Security & Operational Notes

- **Strictly read-only:** Only `GET` and `HEAD` are accepted (`405` otherwise); request body size is capped at 1 KiB and query strings at 512 bytes.
- **Canonical URLs:** `<link rel="canonical">` and `og:url` derive exclusively from `--public-url` (strictly `https://`, no path/query). Incoming `Host` and `X-Forwarded-Host` headers are never trusted.
- **Hostile-Nostr bounds:** Enforces `wss://` relays (`ws://` rejected unless `--allow-loopback` with literal loopback hosts), 256 KiB WS frame cap, 100 events / 4 MiB per query, 1,000 events / 16 MiB per sync cycle, 10-minute future timestamp skew cap, and DB row caps (5,000 manifests / 2,000 bounties / 50,000 bounty events).
- **Known limitation:** Operator-configured `--relay` hostnames are validated via standard system DNS resolution at connect time without a custom DNS-pinning resolver; only configure relays you trust not to perform DNS rebinding.
- **Honest verification:** Releases are labeled **Torrent-verified** (inline `.torrent` verified & pinned) or **Signature-verified (pending torrent)**. Live escrow bounties display their canonical contract address, explorer link, sponsor-chosen verifier quorum, and claim deadline; always verify contract bytecode and on-chain funding locally via `shardbee escrow status`.
- **Read-only HF summary snapshot:** New HF crawler streams (`shardbee-crawler`) and fresh own `shardbee import hf` builds populate `ext.summary` directly from the validated root `README.md` via `shardbee.summaries.extract_readme_summary` (first 64 KiB, plain text, ≤240 Unicode characters). For historical HF listings whose signed manifests omitted `ext.summary` and `ext.description`, the catalog ships a small read-only offline snapshot (`src/shardbee/catalog/hf_summaries.py`) keyed strictly by SHA-256 of `<hf_repo>@<commit_40hex>`. Scope & invariants: applies only at presentation time across list, detail, publisher, historical `?rev=`, and SSR responses when manifest summary/description is absent and `hf_origin` matches the selected revision; works identically across catalog replicas without mutating SQLite, re-signing events, altering bounty digests, or making request-time HF requests; unmatched or stale revisions fall back to compact summaryless cards; non-HF models are unaffected. To regenerate or extend the snapshot offline: pin each `(hf_repo, commit, readme_sha256)` tuple from verified manifests, verify each local copy of `README.md` against its manifest SHA-256 digest, extract plain-text summaries offline with `shardbee.summaries.extract_readme_summary`, inspect every output and select a faithful prose excerpt from the verified README where automatic first-sentence extraction lands on boilerplate or tables (no invented claims, ≤240 chars, no URLs or disallowed hosts/terms), update `HF_SUMMARY_SNAPSHOT`, and verify with the catalog unit and security test suites.

---

## Caddy (Auto-TLS + `shardbee.ai` 301 Redirect)

```caddyfile
shardbee.ai, www.shardbee.ai, www.shardbee.com {
    redir https://shardbee.com{uri} permanent
}

shardbee.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8080 {
        transport http {
            read_timeout 15s
            write_timeout 15s
        }
    }
}
```

---

## nginx

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name shardbee.com www.shardbee.com shardbee.ai www.shardbee.ai;
    return 301 https://shardbee.com$request_uri;
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name shardbee.ai www.shardbee.ai www.shardbee.com;
    ssl_certificate /etc/letsencrypt/live/shardbee.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shardbee.com/privkey.pem;
    return 301 https://shardbee.com$request_uri;
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name shardbee.com;
    ssl_certificate /etc/letsencrypt/live/shardbee.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shardbee.com/privkey.pem;

    client_max_body_size 1k;

    location / {
        limit_except GET HEAD { deny all; }
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_read_timeout 15s;
    }
}
```

---

## Hardened systemd Unit (`/etc/systemd/system/shardbee-catalog.service`)

```ini
[Unit]
Description=ShardBee Public Web Catalog (read-only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=shardbee-catalog
StateDirectoryMode=0750
ExecStart=/usr/local/bin/shardbee-catalog \
  --host 127.0.0.1 \
  --port 8080 \
  --db /var/lib/shardbee-catalog/catalog.sqlite3 \
  --sync-interval 300 \
  --public-url https://shardbee.com
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
MemoryMax=512M
# AF_UNIX is required by Python 3.13 asyncio selector event loop self-pipe (socketpair)
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallFilter=@system-service
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

---

## Docker

Ready-to-use container definitions included in this repository:

- `Dockerfile` — multi-stage `python:3.13-slim` image that installs only pinned `aiohttp`, `coincurve`, `pillow` (for per-model `/og/models/...` social cards; installs without Pillow or the `og` extra fall back to the static `og-card.png`), and the `shardbee` wheel (`--no-deps`), so `libtorrent` is never pulled in. Runs as non-root `catalog` (`uid 10001`) with a built-in `/healthz` healthcheck (override with `/readyz` in multi-replica orchestrators) and defaults to `--demo`.
- `deploy/relay/` — pinned prebuilt `strfry` relay image, `strfry.conf` (with negentropy enabled), stdlib Python `write_policy.py` plugin, and stdlib `entrypoint.py` supervisor for running a dedicated or peer-replicated ShardBee Nostr relay behind any TLS reverse proxy (nginx, Caddy, Envoy). Passing arguments to the container (`docker run <relay-image> --config /app/strfry.conf export`) execs `strfry` directly; running with no arguments launches the supervisor. Set `SHARDBEE_RELAY_SYNC_PEER=ws://<peer-host>:7777` to enable bounded startup pull (`strfry sync --dir down`, timeout `SHARDBEE_RELAY_STARTUP_SYNC_TIMEOUT_S`), live pull (`strfry stream --dir down` when supported), and periodic gap repair (`SHARDBEE_RELAY_SYNC_INTERVAL_S`, default `120`). Replication sources (`Sync`, `Stream`, `Import`) bypass only rate/byte buckets and the `max_db_bytes` cap while continuing to enforce the kind allowlist (Kind 5 rejected), size/tag/schema checks, and the `min_free_bytes` disk reserve; verify on your pinned `strfry` binary with a disposable DB that `sync`/`stream` invoke `writePolicy.plugin` (and check whether your `strfry` build requires any explicit plugin option for `sync`/`stream`) before enabling peer replication in production.
- `shardbee-crawler` locking & shared-state mode: `shardbee-crawler run` and all state-opening local admin commands (`review`, `approve`, `reject`, `keygen`) acquire an exclusive `fcntl.lockf` lock on `<state_dir>/crawler.lock` — including for local single-host users — and admin commands fail closed while the daemon holds the lock (use remote `shardbee curate` Kind 33012 controls while running, or stop the daemon first). Enabling shared-state mode (`--shared-state` or `SHARDBEE_CRAWLER_SHARED_STATE=1`) switches SQLite to `PRAGMA journal_mode=DELETE` + `synchronous=FULL` + `busy_timeout=5000`, fails closed if `crawler.nsec` or `crawler.sqlite3` is missing (refusing `keygen` and never minting a replacement identity on an unmounted shared directory), and tags heartbeats with per-task identity (`SHARDBEE_TASK_ID` or hostname).
- **Open-weight licenses, `official_registry.json`, and deploy order:** Licenses are display-only metadata across crawler, catalog, and CLI (custom names are shown verbatim; missing licenses store `unspecified` and render as `"License not specified"`). `official_registry.json` entries (passed via `--official-registry` to both catalog and crawler) accept any display license and verified `files` lists including `.nfo`, `.sfv`, `.md5`/`.sha1`/`.sha256`/`.sha512`, and extensionless `*SUMS` doc sidecars (generated via `shardbee import magnet ... --torrent <file>.torrent --emit-registry-entry --dry-run`). **Deploy order:** upgrade `shardbee-catalog`, `shardbee-crawler`, and `shardbee seedbox` **before** publishing releases containing `.nfo` or checksum sidecars, because older catalog/seedbox builds verify file roles via `verify_manifest_event` and reject `.nfo`; `shardbee_relay` requires no change. Academic Torrents torrents previously recorded in `inspected_btihs` as `rejected` solely for a `.nfo` stay skipped (do not wipe `inspected_btihs`).

```bash
# Build the slim libtorrent-free catalog image
docker build -t shardbee-catalog:local .

# Run in live SQLite mode with a single writer per local SQLite volume
docker run -d --name shardbee-catalog \
  --read-only \
  --tmpfs /tmp:noexec,nosuid,size=32m \
  --stop-signal SIGINT \
  --stop-timeout 30 \
  -p 127.0.0.1:8080:8080 \
  -v shardbee_catalog_data:/var/lib/shardbee-catalog \
  shardbee-catalog:local \
  --host 0.0.0.0 --port 8080 \
  --db /var/lib/shardbee-catalog/catalog.sqlite3 \
  --sync-interval 120 \
  --public-url https://catalog.example.com
```

When running live mode (`--db`), never share one SQLite volume across two containers simultaneously. For multi-replica catalog deployments, run at most one replica per node (`max_replicas_per_node: 1`, `order: stop-first`) with each replica using its own node-local SQLite WAL volume, an optional shared read-only `--torrent-blob-dir`, and a `/readyz` healthcheck (`start_period: 1800s`).
