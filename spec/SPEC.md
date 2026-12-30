# ShardBee Protocol Specification (v1)

> **Public Domain Dedication:** This specification (`spec/SPEC.md`) and everything in `spec/` is dedicated to the public domain under **CC0 1.0 Universal** (see [spec/LICENSE](./LICENSE)). Anyone may implement it, in any language, for any purpose, without asking.

---

## 1. Frozen Wire Identifiers

Wire identifiers are independent of implementation branding and do not change on application rename:

| Constant | Value | Purpose |
|---|---|---|
| `NOSTR_HUB_TAG` | `"shardbee"` | Nostr `t` tag for hub discovery |
| `NOSTR_BOUNTY_TAG` | `"shardbee-bounty"` | Nostr `t` tag for bounty events |
| `NOSTR_CONTROL_TAG` | `"shardbee-control"` | Nostr `t` tag for curator/crawler control documents (`33012`) |
| `PROFILE_NATIVE` | `"shardbee-1"` | Native hybrid torrent profile |
| `PROFILE_PF_HYBRID` | `"pf-hybrid-1"` | HF-bridged / Pirate Face compatible hybrid profile |
| `PROFILE_OF_CANONICAL` | `"of-canonical-1"` | OpenFace canonical hybrid profile (frozen to upstream `74ec5e9`) |
| `PROFILE_EXT_BTV1` | `"ext-btv1-1"` | External BitTorrent v1 (`btih`-only) open-weights swarm profile |
| `ROLE_EXT` | `"ext"` | External BitTorrent v1 torrent entry role |
| `MANIFEST_SCHEMA` | `"shardbee.manifest.v1"` | Kind A hybrid v1+v2 manifest JSON schema |
| `SCHEMA_EXT_BTV1` | `"shardbee.manifest.ext-btv1.v1"` | Kind A external BitTorrent v1 (`btih`-only) manifest JSON schema |
| `DATASET_MANIFEST_SCHEMA` | `"shardbee.dataset.manifest.v1"` | Kind A dataset hybrid v1+v2 manifest JSON schema |
| `REFS_SCHEMA` | `"shardbee.refs.v1"` | Kind B mutable refs/tags JSON schema |
| `DATASET_REFS_SCHEMA` | `"shardbee.dataset.refs.v1"` | Kind B mutable dataset refs/tags JSON schema |
| `BOUNTY_OFFER_SCHEMA` | `"shardbee.bounty.offer.v1"` | Sponsor bounty offer |
| `BOUNTY_ACCEPT_SCHEMA` | `"shardbee.bounty.accept.v1"` | Permissionless seeder enrollment |
| `BOUNTY_SLOT_SCHEMA` | `"shardbee.bounty.slot.v1"` | Sponsor slot assignment |
| `BOUNTY_CHALLENGE_SCHEMA` | `"shardbee.bounty.challenge.v1"` | Sponsor random block challenge |
| `BOUNTY_RESPONSE_SCHEMA` | `"shardbee.bounty.response.v1"` | Seeder Merkle proof response |
| `BOUNTY_ATTESTATION_SCHEMA` | `"shardbee.bounty.attestation.v1"` | Sponsor epoch pass/fail attestation |
| `BOUNTY_SETTLEMENT_SCHEMA` | `"shardbee.bounty.settlement.v1"` | Sponsor on-chain settlement receipt |
| `CURATOR_TRUST_SCHEMA` | `"shardbee.curator.trust.v1"` | Signed curator trust/creator/crawler/seedbox policy (`d="shardbee:curator:trust"`) |
| `CURATOR_REVIEW_SCHEMA` | `"shardbee.curator.review.v1"` | Signed curator remote review decisions (`d="shardbee:curator:review"`) |
| `CURATOR_HF_IMPORTS_SCHEMA` | `"shardbee.curator.hf_imports.v1"` | Signed curator on-demand HF streaming import requests (`d="shardbee:curator:hf-imports"`) |
| `CRAWLER_STATUS_SCHEMA` | `"shardbee.crawler.status.v1"` | Crawler-signed review queue, decision ACK, and HF job status snapshot (`d="shardbee:crawler:status"`) |

---

## 2. Nostr Event Kinds

All events follow NIP-01 (BIP-340 Schnorr signatures over `sha256([0, pubkey, created_at, kind, tags, content])`). Custom kind numbers in the `33000` range are provisional and isolated in implementation constants.

| Name | Kind | NIP-01 Type | `d` Tag | Valid Signer | Purpose |
|---|---|---|---|---|---|
| Kind A (Manifest) | `33003` | Addressable | `<repo>@<revision>` | Publisher / Bridge | Immutable release manifest & provenance |
| Kind B (Refs) | `33004` | Addressable | `<repo>` | Publisher / Bridge | Mutable branch refs (`main`, …) and tags |
| NIP-35 Mirror | `2003` | Regular | — | Publisher / Bridge | Torrent discovery mirror (`x`, `i`, `a` tags) |
| NIP-51 Alias List | `30000` | Addressable | `<list-name>` | Trusted list owner | Delegated alias bindings |
| Bounty Offer | `33005` | Addressable | `<bounty_id>` | **Sponsor only** | Paid seeding terms & budget |
| Bounty Accept | `33006` | Addressable | `<bounty_id>` | **Seeder only** | Permissionless enrollment (Nostr key + payout address only) |
| Bounty Slot | `33007` | Addressable | `<bounty_id>:<seeder_pubkey>` | **Sponsor only** | Slot assignment & `/24` or `/48` subnet binding |
| Bounty Challenge | `33008` | Addressable | `<bounty_id>:<epoch>:<challenge_id>` | **Authorized verifier** *(sponsor may be a verifier)* | Signed nonce + `k` non-pad block picks + deadline |
| Bounty Response | `33009` | Addressable | `<challenge_id>` | **Enrolled seeder only** | Signed block payloads + BEP 52 Merkle siblings |
| Bounty Attestation *(Legacy / removed)* | `33010` | Addressable | `<bounty_id>:<epoch>:<seeder_pubkey>` | **Sponsor only** | Historical off-chain pass/fail verdict, evidence digest, award (removed; codec-only) |
| Bounty Settlement *(Legacy / removed)* | `33011` | Addressable | `<bounty_id>:<payout_id>` | **Sponsor only** | Historical off-chain payout receipt (removed; codec-only) |
| Curator Control Doc | `33012` | Addressable | Closed 4-slot namespace (`shardbee:curator:trust`, `shardbee:curator:review`, `shardbee:curator:hf-imports`, `shardbee:crawler:status`) | Curator / Crawler | Signed dynamic trust lists, remote review decisions, on-demand HF import requests, and crawler status snapshots |
| Bounty Voucher / Passes | `33013` | Addressable | `voucher:<bounty_id>:<seeder_evm_lower>:<cumulative_atomic>` or `passes:<bounty_id>:<seeder_evm_lower>` | **Authorized verifier** *(sponsor may be a verifier)* | Cumulative EIP-712 escrow claim voucher (`evm_escrow_v1`) or non-redeemable per-epoch pass record (`shardbee.bounty.passes.v1`) |

### 2.1 Canonical JSON Content (RFC 8785 Integer-Only JCS)

All structured event contents (`33003–33013`) MUST be canonical RFC 8785 JSON (JCS):
- Object keys sorted by UTF-16BE code units; duplicate keys rejected.
- No insignificant whitespace.
- Integers MUST stay within IEEE-754 safe range `-(2^53 - 1) .. +(2^53 - 1)`.
- Floating-point numbers are **forbidden**; monetary values are plain decimal strings (e.g. `"0.50"`).

### 2.2 NIP-35 (`2003`) & NIP-51 (`30000`) Tag Formats

- **NIP-35 (`2003`):** `content` is `"<repo>@<revision> (<license>)"`; tags include `["title", "<repo>@<rev>"]`, `["x", "<btih>"]`, `["i", "btmh:<btmh>"]`, `["a", "33003:<pubkey>:<repo>@<rev>"]`, `["t", "shardbee"]`, `["file", "<path>", "<size>"]` per file, and `["tracker", "<url>"]` per tracker.
- **NIP-51 (`30000`):** Alias entries are encoded as either `["alias", "<alias>", "<target_pubkey_hex>", "<target_repo>"]` or `["a", "33004:<target_pubkey_hex>:<target_repo>", "<relay_hint>", "<alias>"]`.
- **Curator Control Documents (`33012`):** MUST carry ONLY `["d", <slot>]` (from the closed 4-slot allowlist) and `["t", "shardbee-control"]` (NO `p` tags), integer-only canonical JCS JSON content matching the slot schema, and serialized event length `<= 65,536` bytes (`64 KiB`). Consumers MUST reject events with `created_at > now + 600` seconds, enforce monotonic `select_winning_event()` persistence, and treat `ignored_publishers` from any configured curator as overriding grants.
  - **Selective GGUF HF import requests (`shardbee:curator:hf-imports`):** An individual model request entry MAY include an optional `include_paths` array (omitted completely for full imports) when `repo` is not a dataset and `revision` is a 40-lowercase-hex commit SHA. `include_paths` MUST contain `1..128` unique, exact, safe, non-dot relative paths in strict canonical sorted order, serialized to `<= 8,192` bytes of compact UTF-8 JSON, restricted to `.gguf` weights (at least one non-projector `.gguf`; strict 1-based `stem-NNNNN-of-MMMMM.gguf` split completeness `1..M` with no conflicting upstream group members) and safe `doc`/`license` paths (with root `LICENSE` and `README.md` explicitly listed whenever present upstream). Each `(repo, commit)` holds at most one immutable selection (full or exact selected set); conflicting mode or path sets MUST fail without streaming, overwriting, or updating refs.

---

## 3. Manifest Schema & Revision Derivation (D2/D3)

### 3.1 Valid Kind A (`33003`) Examples

#### Native Release (`shardbee-1`, `role: "own"`, NO `hf_origin`)

```json
{
  "schema": "shardbee.manifest.v1",
  "repo": "my-model",
  "revision": "7aaec243c3946f015aab3950af3afa26a11d7171",
  "files": [
    {
      "path": "config.json",
      "size": 128,
      "sha256": "<64-hex>",
      "pieces_root": "<64-hex; mandatory when size > 0 for native>",
      "role": "config"
    }
  ],
  "torrents": [
    {
      "btih": "<40-hex>",
      "btmh": "<64-hex>",
      "profile": "shardbee-1",
      "role": "own",
      "file_map": {"config.json": "config.json"}
    }
  ],
  "torrent_file": {
    "sha256": "<64-hex>",
    "urls": ["https://blossom.example/<sha256>"],
    "inline_b64": "<optional raw base64 .torrent when <= 32768 bytes, no compression>"
  },
  "web_seeds": [],
  "trackers": [],
  "license": "Apache-2.0",
  "ext": {}
}
```

#### HF-Bridged Release (`pf-hybrid-1`, `role: "pf"` or `"own"`, WITH `hf_origin`)

```json
{
  "schema": "shardbee.manifest.v1",
  "repo": "org/model",
  "revision": "<40-hex HF git commit>",
  "files": [
    {
      "path": "config.json",
      "size": 128,
      "sha256": "<64-hex>",
      "pieces_root": "<64-hex>",
      "role": "config"
    }
  ],
  "torrents": [
    {
      "btih": "<40-hex>",
      "btmh": "<64-hex>",
      "profile": "pf-hybrid-1",
      "role": "pf",
      "file_map": {"config.json": "config.json"}
    }
  ],
  "torrent_file": {"sha256": "<64-hex>", "urls": []},
  "web_seeds": [],
  "trackers": [],
  "license": "Apache-2.0",
  "hf_origin": {"repo": "org/model", "commit": "<40-hex HF git commit>", "upstream_digest_alg": "sha256"},
  "ext": {}
}
```

#### HF-Bridged OpenFace Reuse (`of-canonical-1`, `role: "of"`, WITH `hf_origin`)

```json
{
  "schema": "shardbee.manifest.v1",
  "repo": "org/model",
  "revision": "<40-hex HF git commit>",
  "files": [
    {
      "path": "config.json",
      "size": 128,
      "sha256": "<64-hex>",
      "pieces_root": "<64-hex>",
      "role": "config"
    }
  ],
  "torrents": [
    {
      "btih": "<40-hex>",
      "btmh": "<64-hex>",
      "profile": "of-canonical-1",
      "role": "of",
      "file_map": {"config.json": "config.json"}
    }
  ],
  "torrent_file": {"sha256": "<64-hex>", "urls": []},
  "web_seeds": [],
  "trackers": [],
  "license": "Apache-2.0",
  "hf_origin": {"repo": "org/model", "commit": "<40-hex HF git commit>", "upstream_digest_alg": "sha256"},
  "ext": {}
}
```

#### External BitTorrent v1 Release (`ext-btv1-1`, `role: "ext"`, `btih`-only)

```json
{
  "schema": "shardbee.manifest.ext-btv1.v1",
  "repo": "mistralai/Mistral-Small-3-Instruct",
  "revision": "<40-hex btih>",
  "files": [
    {
      "path": "consolidated.safetensors",
      "size": 48000000000,
      "role": "weights"
    }
  ],
  "torrents": [
    {
      "btih": "<40-hex>",
      "profile": "ext-btv1-1",
      "role": "ext"
    }
  ],
  "trackers": ["https://tracker.shardbee.com/announce"],
  "license": "Apache-2.0",
  "ext": {
    "source": "official",
    "source_url": "https://mistral.ai/...",
    "summary": "Official Mistral Small 3 open-weights magnet release"
  }
}
```

#### Dataset Release (`shardbee.dataset.manifest.v1`, `role: "own"`)

Dataset manifests use `schema: "shardbee.dataset.manifest.v1"` on Kind `33003` and `schema: "shardbee.dataset.refs.v1"` on Kind `33004`. Schema alone decides the asset type; model schemas refuse repos starting with `datasets/`, and dataset schemas require `repo` under `datasets/<org>/<name>` (or `datasets/<slug>` for native releases).

- Bridged datasets carry `hf_origin: {"repo": "<org>/<name>", "repo_type": "dataset", "commit": "<40-hex>", "upstream_digest_alg": ...}` with `repo == "datasets/" + hf_origin.repo` and `profile: "pf-hybrid-1"`.
- Native datasets omit `hf_origin`, use `profile: "shardbee-1"`, and derive `revision` from the dataset allow-list below.
- `base_model` and `torrents[].file_map` are forbidden; only `role: "own"` is allowed.
- `dataset` is required with `skipped: {"files": <0..20000>, "bytes": <0..2^53-1>}` and optional `size_category`.
- Files are classified by the dataset file policy (`data`, `config`, `doc`, `license`); at least one non-empty `data` file is required, total size (`included + skipped.bytes`, with dotfiles counted before filtering) is capped at 500 GB, and coverage satisfies `included * 10 >= total * 9`.
- NIP-35 mirror events (`2003`) are not emitted for datasets.
- Dataset curation decisions reuse `shardbee:curator:review` (`Kind 33012`) with `crawler` set to the publisher pubkey hex, `btih` to the primary BTIH, `candidate_sha256` to `manifest_digest(body)`, `repo` to `datasets/...`, `action` to `approve` or `reject`, and `decided_at` to a Unix timestamp. Dataset decisions are never pruned automatically.
- Dataset file policy (first match wins): dotfiles are excluded (not counted as skipped, still counted toward the 500 GB cap); license files (`LICENSE`, `NOTICE`, `COPYING`, and standard spelling variants; bare, `.txt`, `.md`), docs (`README`, `.md`, `.markdown`, checksum files), and configs (`.yaml`, `.yml`, `dataset_info.json`, `dataset_infos.json`, `dataset_dict.json`, `state.json`, `manifest.json`, `schema.json`, `metadata.json`, `croissant.json`) require UTF-8 text `<= 32 MiB` (`.sql` docs `<= 1 MiB`); data files accept `.parquet` (`PAR1` header/footer, `>= 12` bytes), `.arrow`/`.ipc`/`.feather` (`ARROW1` `>= 18` bytes or `FF FF FF FF` `>= 8` bytes), and `.jsonl`/`.ndjson`/`.json`/`.csv`/`.tsv`/`.txt` (streamed UTF-8 text without NUL, ZIP magic, or `#!`); all other files, empty data files, and oversized non-data files are skipped and counted in `dataset.skipped`.
- Open dataset license allow-list (exact case-insensitive match on every declared license before display normalization): `CC0-1.0`, `PDDL-1.0`, `Unlicense`, `CC-BY-3.0`, `CC-BY-4.0`, `CC-BY-SA-3.0`, `CC-BY-SA-4.0`, `ODC-By-1.0`, `ODbL-1.0`, `CDLA-Permissive-1.0`, `CDLA-Permissive-2.0`, `CDLA-Sharing-1.0`, `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0` (plus short aliases `cc0`, `pddl`, `odc-by`, `odbl`). Any other license is contested.

> Valid `(schema, profile, role, hf_origin)` combinations:
> - `shardbee.manifest.v1` / `shardbee-1`: `role: "own"`, `hf_origin` MUST be absent.
> - `shardbee.manifest.v1` / `pf-hybrid-1`: `role: "own"` or `"pf"`, `hf_origin` MUST be present.
> - `shardbee.manifest.v1` / `of-canonical-1`: `role: "of"`, `hf_origin` MUST be present, `revision` MUST equal `hf_origin.commit`, and `file_map` MUST be an identity mapping (`file_map[p] == p`) over the manifest's safe files.
> - `shardbee.manifest.ext-btv1.v1` / `ext-btv1-1`: `role: "ext"`, `btih` MUST be 40 lowercase hex, `btmh` MUST be absent, `hf_origin`/`web_seeds`/`torrent_file` MUST be absent, `revision` MUST equal `btih`, `d = "<repo>@<btih>"`. `files` MAY be `[]` (magnet-only) or a bytewise-sorted list of `{path, size, role}` entries (no `sha256` or `pieces_root`; every path MUST pass the D9 safety gate). Complete serialized Kind `33003` event MUST NOT exceed 240 KiB.
> - External BT v1 releases are acyclic: `btih = sha1(bencode(upstream_info_dict))`, `revision := btih`, `d := "<repo>@<btih>"`, and `event.id` is never fed back into the body. Updating `trackers`, `files`, `ext`, or `license` replaces the Kind `33003` addressable event in-place at `(pubkey, d)`.
> - `shardbee pull`, the local `HF_ENDPOINT` proxy, and availability bounties (`33005–33011`) remain strictly BEP 52 hybrid v2 (`shardbee.manifest.v1`) and MUST reject `ext-btv1-1`.
>
> Clients MUST NEVER embed `openface.co` URLs in `torrent_file.urls`, `web_seeds`, `trackers`, or `ext`.

Required tags on Kind A:
- For `shardbee.manifest.v1`: `["d", "<repo>@<revision>"]`, `["t", "shardbee"]`, `["t", "repo:<repo>"]`, `["rev", "<revision>"]`, `["license", "<license>"]` (any non-empty display string; `"unspecified"` if absent — licenses are display metadata and never gate publishing or ingest), plus `["x", "<btih>"]` and `["i", "btmh:<btmh>"]` for each torrent entry, and `["hf", "<org/model>", "<commit>"]` + `["t", "hf:<org/model>"]` when `hf_origin` is present.
- For `shardbee.manifest.ext-btv1.v1`: `["d", "<repo>@<btih>"]`, `["t", "shardbee"]`, `["t", "repo:<repo>"]`, `["rev", "<btih>"]`, `["license", "<license>"]` (any non-empty display string; `"unspecified"` if absent), and `["x", "<btih>"]` (NO `["i", "btmh:..."]` tag).

Reserved `ext` keys (hashed into native `revision`, never transport hints):
- `ext.successor`: reserved for publisher key-rotation / key-loss continuity.
- `ext.bep46_pubkey`: reserved for future BEP 46 mutable torrent pointers.
- `ext.source = "hf_stream_selected"` (on `shardbee.manifest.v1` / `pf-hybrid-1` / `role: "own"` with `hf_origin`): marks a complete torrent of explicitly selected unchanged files from Hugging Face rather than the entire upstream repository. Readers MUST preserve canonical `repo`, `revision`, `hf_origin`, and manifest verification, label the release as selected files, suppress full-repo `AutoConfig`/summary fallbacks, and reject mutable trusted-bridge auto-resolution locally (requiring a pinned commit or explicit `npub`/alias pull) without falling back upstream.

### 3.2 Native Revision Derivation (Allow-List Refinement)

For native releases (`hf_origin` absent), `revision` is the first 40 lowercase hex characters of `SHA-256` over the JCS serialization of the **explicit schema-bound allow-list**:

```
allow-list("shardbee.manifest.v1") = {
  schema, repo, parent_revision, files, license, base_model, hf_origin, ext
}
allow-list("shardbee.dataset.manifest.v1") = {
  schema, repo, parent_revision, files, license, hf_origin, dataset, ext
}
```

- Absent optional fields MUST be omitted (JSON `null` is forbidden for allow-list fields).
- `files` MUST be sorted in D2 bytewise UTF-8 path-component order.
- `pieces_root` (BEP 52 Merkle root) is mandatory for every non-empty native file and omitted for 0-byte files.
- Transport fields (`torrents`, `torrent_file`, `web_seeds`, `trackers`, `transport`) are signed by Nostr inside Kind A, but excluded from the `revision` hash.

For HF-bridged releases (`hf_origin` present), `revision` MUST equal `hf_origin.commit`.

### 3.3 Verification Order & First-Sight Pinning

1. NIP-01 event id and BIP-340 Schnorr signature.
2. Canonical JCS parse, schema check, `d == <repo>@<revision>`, D9 path/file allow-list, `files[].role` match, and bytewise sort order.
3. Recompute native `revision` over the allow-list (or verify `hf_origin.commit == revision`).
4. Check local first-sight pin `(pubkey, repo, revision) -> (btmh, is_bridged, release_kind)` where `release_kind ∈ {"native", "bridged", "ext_btv1"}`. Replacement Kind A events are accepted **only** when recomputed `revision`, primary `btmh` (empty `""` for `ext_btv1`), and release kind all match the pin.
5. Verify `.torrent` metadata:
   - **Exact `.torrent` path** (inline `torrent_file.inline_b64`, cached `.torrent`, or `torrent_file.urls` fetch): MUST satisfy `sha256(raw) == torrent_file.sha256` (inline `.torrent` uses raw uncompressed base64 ≤ 32,768 bytes) and include required v2 `piece layers` for files `> piece_length`.
   - **Verified BEP 9 admission path** (reconstructed `info` dict fetched from BitTorrent peers when an exact `.torrent` blob is unavailable): `torrent_file.sha256` does not apply to the reconstructed wrapper; the client MUST still verify every signed `info` invariant below (`sha256(info) == btmh`, `sha1(info) == btih`, hybrid v1+v2 structure, `info.name`, profile piece length rule, profile-dispatched exact BEP 47 padding, `of-canonical-1` order gate, and file paths/sizes/`pieces_root` via `file_map` for external roles `role != "own"`). When fetching missing v2 piece layers via BEP 52 `HASH_REQUEST`, verifiers MUST restrict `HASH_REQUEST`s to files listed in the manifest (never priority-0 unlisted/unsafe files) and authenticate every returned layer against the manifest's signed `pieces_root`. Under BEP 9 v1 fallback, per-file v1 tail padding is determined from whether a `.pad` entry immediately follows each file in `info.files`.
   - **Common signed `info` checks (both paths):** hybrid v1+v2 fields, `info.name`, profile piece length rule, profile-dispatched exact BEP 47 padding, `of-canonical-1` order gate, file paths/sizes/`pieces_root` (via `file_map` for `role != "own"`), and `sha256(info) == btmh` + `sha1(info) == btih`.
6. Verify downloaded bytes against BEP 52 piece layers / `pieces_root` and full-file linear `sha256`.

### 3.4 Kind B (`33004`) Mutable Refs & Offline Bundle

Kind B content: `{"schema":"shardbee.refs.v1","repo":"<repo>","refs":{"main":"<rev>"},"tags":{},"ext":{}}` with `d=<repo>` and optional `a` tag `33003:<pubkey>:<repo>@<main_rev>`.

Offline release bundle layout: `.shardbee/manifest.nostr.json` + `.shardbee/release.torrent`.

---

## 4. Torrent Profiles & Safety Gate (D2, D9, D11)

All profiles use deterministic hybrid **BitTorrent v1 + v2 (BEP 52)** multi-file torrents with no timestamps inside `info`, no non-pad file attributes, and **BEP 47 padding** (`attr: "p"`). External torrents (such as upstream OpenFace torrents carrying a top-level `creation date`, `created by`, `comment`, `announce`, `announce-list`, or `url-list`) have those top-level wrapper keys stripped outside `info` before embedding into a ShardBee manifest, leaving `btih` and `btmh` unchanged.

- **`shardbee-1` and `pf-hybrid-1`:** canonical bytewise UTF-8 path-component sort (`[seg.encode("utf-8") for seg in path.split("/")]`) and Transmission-safe BEP 47 padding (`.pad/<n>-<len>` with `attr: "p"`, inserted after every file whose length is not a multiple of `piece_length` whenever the torrent has more than one regular file).
- **`of-canonical-1` (frozen to OpenFace `74ec5e9`):**
  - **File ordering & pure-Python order gate:** OpenFace sorts regular files by whole-path UTF-8 bytes (`path.encode("utf-8")`). When whole-path order differs from BEP 52 per-segment order for non-empty files (e.g., `tokenizer.json` alongside `tokenizer/sub.json`), libtorrent 2.1.x rejects the torrent (`[libtorrent:213]`), though empty-file-only divergences may still load in libtorrent. ShardBee enforces a conservative pure-Python **order gate** requiring whole-path order to equal per-segment order across all files; any conflicting candidate is rejected and falls back to Pirate Face or a local `pf-hybrid-1` build.
  - **Padding rule:** `.pad/<padLen>` (`attr: "p"`) is inserted immediately after a non-empty file whose length is not a multiple of `piece_length` **only when a later non-empty regular file exists**. The last non-empty regular file is **not** tail-padded (even if trailing 0-byte files follow). Verifiers and streaming fallback therefore determine v1 tail padding per file (whether the next entry in `info.files` is a pad file) rather than assuming every file in a multi-file torrent is padded.
  - **Scope & strict commit match:** models only (no datasets, subsets, or multipart entries), exact 40-hex commit match (`revision == hf_origin.commit`).

### 4.1 Piece Length Rules

- **`shardbee-1` and `pf-hybrid-1`:** given total regular file bytes `S`, start at `exp = 18` (`256 KiB`); increment `exp` while `exp < 26` (`64 MiB`) and `S / 2^exp > 2000`; for huge models increment up to `28` (`256 MiB`) while `S / 2^exp > 57000`. `piece_length = 2^exp`.
- **`of-canonical-1`:** table over total regular file bytes `S`:
  - `S <= 64 MiB` → `256 KiB`
  - `S <= 512 MiB` → `1 MiB`
  - `S <= 4 GiB` → `4 MiB`
  - `S <= 32 GiB` → `8 MiB`
  - `S > 32 GiB` → `16 MiB`

### 4.2 Profiles

| Profile | Used For | `info.name` | BEP 19 Web-Seed Mapping |
|---|---|---|---|
| `shardbee-1` | Native releases (`role: "own"`) | 40-hex `revision` | `<web_seed>/<revision>/<path>` |
| `pf-hybrid-1` | HF-bridged releases (`role: "own"` or `"pf"`) | HF model name (`org/model` → `model`) | Loopback shim `<shim>/ws/<org>/<model>/<commit>/` → `huggingface.co/<org>/<model>/resolve/<commit>/<path>` |
| `of-canonical-1` | OpenFace swarm reuse (`role: "of"`) | `<org>--<repo>@<commit12>` | Loopback shim `<shim>/ws/<org>/<model>/<commit>/` → `huggingface.co/<org>/<model>/resolve/<commit>/<path>` |

The loopback BEP 19 web-seed shim serves a single HF route `/ws/<org>/<model>/<commit>/` (optionally prefixed by a per-session secret). It accepts torrent names containing `@`, checks that the appended `<torrent_name>` path segment matches the registered `meta.name`, and requires an identity `file_map` (renamed external torrents never receive an HF web seed).

### 4.3 `files[].role` Classification & Safety Gate (D9, D11)

| Role | Matching Filenames / Extensions | Payload Validation |
|---|---|---|
| `"weights"` | `.safetensors` (including `.st`), `.gguf`, `.basalt`, and exact case-sensitive byte-pinned runtime pack paths (`models/*.tzf.gz`, `models/silero_vad.onnx.gz`, `models/tinylid.bin.gz`, `models/tinypar.tpar.gz` from `TelegramMessenger/TinyASR@0b8ad96c026b90e3d47e20fa2b3d7b0c87a68239`) | Safetensors header ≤ 25 MiB & contiguous in-bounds offsets; GGUF magic `GGUF` v2/v3; Basalt 64 KiB header (`BASALTMF` v2/v3, aligned non-overlapping per-part section table and multi-part records/filename suffix `-NN.basalt`, without hashing sections); pinned runtime packs require exact pinned compressed byte length and lowercase SHA-256 (matching LFS metadata on HF crawler/bridge; no generic `.gz` support; rejected on datasets, `ext-btv1-1`, official registry, magnet, Academic Torrents, and NIP-35) |
| `"tokenizer"` | `tokenizer.model`, `tokenizer.model.v3`, `spiece.model`, `.tiktoken`, or allowed text files whose basename contains `tokenizer`, `vocab`, or `merges` | Protobufs ≤ 32 MiB, not pickle/ZIP, valid ModelProto top-level wire tags |
| `"license"` | Extensionless or `.txt`/`.md`/`.markdown` stem in `{LICENSE, LICENCE, NOTICE, COPYING}` | UTF-8 text, no NUL/ZIP/shebang |
| `"doc"` | `.nfo`, `.sfv`, `.md5`, `.sha1`, `.sha256`, `.sha512` (checked before license/tokenizer heuristics, so `tokenizer.json.sha256` and `LICENSE.nfo` classify as `"doc"`), `.md`, `.markdown`, extensionless/text stem in `{README, MODEL_CARD}`, extensionless `{SHA256SUMS, MD5SUMS, SHA1SUMS, SHA512SUMS}` (`SHA256SUMS.txt` remains `"config"`), and — exclusively for multi-file `ext-btv1-1` external torrents/manifests — exact root `.gitattributes` | UTF-8 text, no NUL/ZIP/shebang (external BT v1 manifests do not decode doc payloads; Academic Torrents, NIP-35, and native/bridged manifests never admit root `.gitattributes`, while curated official-registry entries intentionally accept it) |
| `"config"` | Other allowed text files (`.json`, `.txt`, `.jinja`, `.jinja2`, `.yaml`, `.yml`) and numeric-only `.npz` archives | UTF-8 text (valid JSON for `.json`), no NUL/ZIP/shebang; `.npz` ≤ 32 MiB strict ZIP of 1–64 numeric-only `.npy` members (≤ 256 MiB total uncompressed, streaming bounded DEFLATE + full CRC-32 + strict NPY header regex, rejecting object/structured/string/void dtypes, pickles, symlinks, encryption, data descriptors, comments, gaps, and ZIP64 central sentinels) |

Blocked: `.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.h5`, `.npy`, `.py`, executables, archives, symlinks, path traversal, case-fold collisions, Windows reserved names. On external swarms (`role != "own"`, i.e. `"pf"` and `"of"`), clients set all unlisted/unsafe/pad files to **priority 0** and ignore any `url-list` embedded in the `.torrent` (BEP 47 padding ensures zero unsafe bytes are requested or stored). Academic Torrents and NIP-35 crawls refuse root `.gitattributes`; curated official-registry entries intentionally accept a root `.gitattributes`. All automatic sources (including the official-registry collector) refuse `.npz` listings.

---

## 5. Availability Bounty Protocol (D10)

Downloads are always free. Sponsors may fund availability bounties in **USDT or USDC** on supported EVM L2 chains (Base, Arbitrum One, Polygon PoS) via on-chain escrow (`settlement.mode = "evm_escrow_v1"`) to reward seeders for proven availability. Legacy off-chain and Solana settlement schemas are historical/removed and rejected by current clients.

> **Permissionless Enrollment:** Seeders enroll with a Nostr public key, a BitTorrent IP:port endpoint, a key-bound `peer_id`, and a stablecoin payout address — **nothing else**. Implementations MUST reject extra identity or geofencing fields in enrollment events.

> **Security Model Disclaimer:** Availability proofs demonstrate **sampled retrieval within a short deadline**, not unique physical replicas. Economic exposure is bounded by fixed slot counts, `/24` (IPv4) / `/48` (IPv6) subnet caps, per-epoch caps, and the sponsor's finite `budget`. On-chain EVM escrow (`settlement.mode = "evm_escrow_v1"`) is the only settlement mechanism in current releases: sponsors lock full max-exposure ERC-20 funding in immutable `ShardBeeEscrow.sol`, sponsor-chosen verifiers (1..7, where the sponsor may be a verifier — defaulting to a 1-of-1 self-verifier) issue cumulative EIP-712 vouchers (`33013`), and seeders claim directly on-chain. Legacy off-chain Attestation (`33010`) and Settlement (`33011`) schemas are historical/removed (retained only for event codec compatibility).

### 5.1 Normative Signer, Identity & Address Rules

- **Sponsor-only vs authorized-verifier kinds:** ONLY the bounty sponsor's pubkey is valid for `33005` (Offer) and `33007` (Slot). For `evm_escrow_v1` bounties (the only supported settlement), any sponsor-chosen authorized verifier listed in `settlement.verifiers` (which may include the sponsor itself) may sign `33008` (Challenge) and `33013` (Cumulative Voucher) events. Historical/removed off-chain schemas (`33010` Attestation, `33011` Settlement) were sponsor-only and are not used for escrow settlement.
- **`manifest_digest`:** Lowercase 64-hex SHA-256 of the UTF-8 JCS (RFC 8785) serialization of the complete Kind `33003` manifest body: `sha256(JCS(manifest_body))`.
- **Sponsor-bound `bounty_id`:** For `evm_escrow_v1` bounties, `bounty_id = sha256(JCS([sponsor_pubkey, manifest_digest, btmh, chain_asset, start_at, salt]))[:32]`, where `salt` is the 64-hex salt derived from sponsor pubkey + immutable offer terms (see `On-Chain Escrow Settlement` below). (Historical/removed off-chain bounties used `""` as the final tuple element.) Clients MUST verify this derivation on every `33005` event so no third party can spoof an offer or downgrade settlement mode for an existing `bounty_id`.
- **Normative `peer_id` binding:** Every enrolled seeder's 20-byte BitTorrent peer ID MUST equal the ASCII string `"-SB01-" + seeder_pubkey_hex[:14]` encoded as 40 lowercase hex characters (`derive_peer_id(seeder_pubkey)`). Verifiers MUST reject any `33006` Accept, `33009` Response, or BitTorrent handshake whose `peer_id` differs. Outside active paid bounty enrollment, daemons MUST use libtorrent's default peer fingerprint (and restore it once all enrollments expire) rather than advertising `-SB01-`. A dedicated seedbox that explicitly opts into earning (`seedbox --earn`) MAY advertise `-SB01-` for its whole run.
- **Address canonicalization:** On `evm_escrow_v1` settlement, pinned `33007` slots, and `33013` vouchers, EVM addresses MUST use canonical EIP-55 checksum form (and non-zero addresses). (Historical/removed off-chain lowercase EVM and Solana base58 address rules remain only for legacy codec compatibility.)
- **Decimal precision:** `chain_asset` MUST be a configured `<chain>/usdt` or `<chain>/usdc` ticker (or canonical EVM escrow chain/token pair for `evm_escrow_v1`), and `amount_per_epoch` / `budget` MUST be plain decimal strings with at most 18 integer digits and MUST NOT exceed the token's decimal precision (6 fractional digits for pilot and canonical escrow stablecoins) so a positive award never rounds to zero.

### 5.2 Event Schemas & Required Tags (`33005–33011`, `33013`)

All new writers MUST emit both `["t", "shardbee-bounty"]` and `["t", "bounty:<bounty_id>"]` on every bounty event (`33005–33011`, `33013`). Readers recovering legacy off-chain sponsor-authored money history (`33005`, `33010`, `33011`) MUST fall back to filtering by `authors=[sponsor_pubkey]` + `#t=["shardbee-bounty"]` and matching `bounty_id` from event content/tags so v1 events written without `["t", "bounty:<bounty_id>"]` are never missed.

#### Kind `33005` — Bounty Offer (Sponsor)
- Tags: `["d", bounty_id]`, `["t", "shardbee"]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["i", "btmh:<btmh>"]`, `["x", manifest_digest]`, `["asset", chain_asset]`
- Content:
  `{schema: "shardbee.bounty.offer.v1", bounty_id, manifest_digest, manifest_event_id, repo, revision, btmh, chain_asset, amount_per_epoch, max_slots, budget, epoch_length_s, challenge_deadline_s, k_blocks, start_at, end_at, status}` where `status ∈ {"active", "paused", "closed"}`, `1 <= k_blocks <= 16` (default `4`), `1 <= challenge_deadline_s <= 300`, `end_at > start_at`, `Decimal(budget) >= Decimal(amount_per_epoch)`.

#### Kind `33006` — Bounty Accept / Enroll (Seeder)
- Tags: `["d", bounty_id]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["p", sponsor_pubkey]`, `["i", "btmh:<btmh>"]`
- Content (**exact 6 keys ONLY; unexpected extra keys MUST be rejected**):
  `{schema: "shardbee.bounty.accept.v1", bounty_id, btmh, endpoint, peer_id, payout_address}`
  - `endpoint`: strict IP literal `"ipv4:port"` or `"[ipv6]:port"` (no hostnames; non-public IPs rejected outside loopback tests).
  - `peer_id`: MUST equal `derive_peer_id(event.pubkey)`.

#### Kind `33007` — Slot Assignment (Sponsor)
- Tags: `["d", "<bounty_id>:<seeder_pubkey>"]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["p", seeder_pubkey]`, `["e", accept_event_id]`
- Content: `{schema: "shardbee.bounty.slot.v1", bounty_id, seeder_pubkey, accept_event_id, slot_index, subnet_key, status[, payout_address]}` where `status ∈ {"assigned", "revoked"}`, `0 <= slot_index < max_slots`, and `subnet_key` is canonical `/24` IPv4 (unwrapping IPv4-mapped IPv6) or `/48` IPv6 CIDR. At most 1 active slot per subnet; active slots MUST NEVER exceed `max_slots`. For `evm_escrow_v1` bounties, canonical EIP-55 `payout_address` is REQUIRED and MUST match the seeder's `33006` accept.

#### Kind `33008` — Challenge (Sponsor, or Authorized Verifier for `evm_escrow_v1`)
- Tags: `["d", "<bounty_id>:<epoch>:<challenge_id>"]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["p", seeder_pubkey]`, `["i", "btmh:<btmh>"]`
- Content:
  ```json
  {
    "schema": "shardbee.bounty.challenge.v1",
    "bounty_id": "<32-hex>",
    "btmh": "<64-hex>",
    "challenge_id": "<32-hex>",
    "epoch": 0,
    "seeder_pubkey": "<64-hex>",
    "nonce": "<64-hex CSPRNG>",
    "issued_at": 1700000010,
    "deadline_at": 1700000015,
    "picks": [
      {"file_path": "model.safetensors", "piece_index": 3, "block_index": 5}
    ]
  }
  ```
  - `epoch = (issued_at - start_at) // epoch_length_s` for `start_at <= issued_at < end_at`; issuance MUST require equality with `epoch_of(issued_at)` (explicit historical epochs are for evaluation only).
  - `picks` MUST have length `k_blocks` with **strictly distinct global `piece_index`** values across safe regular manifest files ONLY.
  - `block_index` is **file-relative** (`0 <= block_index < ceil(file_size / 16384)`).
  - `piece_index` is the **global torrent piece index**: `(tf.piece_offset // piece_length) + (block_index // (piece_length // 16384))`.
  - Any pick targeting `.pad/*`, a pad entry, or an out-of-bounds block/piece MUST be rejected by both seeders and verifiers.

#### Kind `33009` — Response (Enrolled Seeder)
- Tags: `["d", challenge_id]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["p", challenger_pubkey]`, `["e", challenge_event_id]`
- Content:
  ```json
  {
    "schema": "shardbee.bounty.response.v1",
    "bounty_id": "<32-hex>",
    "challenge_id": "<32-hex>",
    "challenge_event_id": "<64-hex id of Kind 33008>",
    "epoch": 0,
    "nonce": "<64-hex echoed from challenge>",
    "responded_at": 1700000011,
    "peer_id": "<40-hex == derive_peer_id(seeder_pubkey)>",
    "proofs": [
      {
        "file_path": "model.safetensors",
        "piece_index": 3,
        "block_index": 5,
        "block_b64": "<standard base64 of exact block bytes, len = min(16384, file_size - block_index*16384)>",
        "siblings": ["<64-hex leaf-level sibling>", "... up to root-1 level"]
      }
    ]
  }
  ```
  - **`proofs[]` order:** MUST match `picks[]` 1-to-1 in order.
  - **BEP 52 Merkle folding rules (`siblings` ordered leaf → root):**
    - Let `count = ceil(file_size / 16384)` and `per_piece = piece_length // 16384`.
    - **Files `> piece_length` (`count > per_piece`):** Piece subtree covers `base = block_index - (block_index % per_piece)` with padded leaf width `per_piece` (missing tail leaves padded with 32 zero bytes), depth `log2(per_piece)`. Fold `h = sha256(block_bytes)` upward with `siblings[0..depth-1]` (using `idx = block_index - base`; if `idx & 1 == 0`: `sha256(h || sib)` else `sha256(sib || h)`, then `idx >>= 1`). Resulting root MUST equal `piece_layers[pieces_root][local_piece*32 : (local_piece+1)*32]`.
    - **Files `<= piece_length` (`0 < count <= per_piece`):** Subtree covers `base = 0` with padded width `width = 1 << (count - 1).bit_length()` (next power of 2; `width = 1`, `depth = 0`, `siblings = []` when `count == 1`), missing leaves padded with 32 zero bytes, depth `(count - 1).bit_length()`. Resulting root MUST equal `pieces_root`.

#### Kind `33010` — Attestation (Legacy Historical Off-Chain; Removed)
- Tags: `["d", "<bounty_id>:<epoch>:<seeder_pubkey>"]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["p", seeder_pubkey]`, `["e", challenge_event_id]`
- Content:
  `{schema: "shardbee.bounty.attestation.v1", bounty_id, epoch, seeder_pubkey, passed, reason, evidence_digest, challenge_event_id, response_event_id, bt_probe_passed, award_amount, chain_asset}`
  - `evidence_digest = sha256(JCS({bounty_id, epoch, seeder, challenge, response, passed, bt_ok, reason, probe_sha256, d}))`.
  - If `passed == true`: `bt_probe_passed` MUST be `true` and `award_amount == offer.amount_per_epoch`.
  - If `passed == false`: `award_amount` MUST be `"0"`.
  - **Deadline & `received_at` semantics:** The verifier records its own wall-clock receipt time `received_at` when each `EVENT` frame arrives from the relay/peer and MUST enforce `issued_at <= received_at <= deadline_at`, while tolerating up to ±30 s of seeder clock skew on `responded_at` (`issued_at - 30 <= responded_at <= deadline_at + 30`).
  - **Budget policy ("refuse, not cap"):** If `remaining_budget < amount_per_epoch`, the verifier MUST refuse the award (`passed=false, reason="budget_exhausted", award_amount="0"`); it MUST NOT pay a partial capped amount.
  - **Verdict finality & replay policy:** The first final verdict (pass or fail) for `(bounty_id, epoch, seeder_pubkey)` is immutable; re-evaluating an already-attested `(epoch, seeder_pubkey)` MUST return that existing attestation without emitting a conflicting event. Cross-bounty challenges (`ch.bounty_id != bounty_id`) MUST be rejected.

#### Kind `33011` — Settlement (Legacy Historical Off-Chain Receipt)
- Tags: `["d", "<bounty_id>:<payout_id>"]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["txid", txid]` (when `txid` non-empty)
- Content:
  `{schema: "shardbee.bounty.settlement.v1", bounty_id, payout_id, chain_asset, txid, request_txids, outputs, attestation_ids}`
  - Either `txid` or `request_txids` MUST be non-empty.
  - Historical off-chain settlement receipt schema retained for event codec compatibility; current ShardBee releases settle exclusively via `evm_escrow_v1` on-chain escrow and Kind `33013` vouchers.

#### On-Chain Escrow Settlement (`settlement.mode = "evm_escrow_v1"`) & Kind `33013` Vouchers
- **Kind `33005` `settlement` object (closed 11-key schema):**
  `{mode: "evm_escrow_v1", chain_id, contract, token, sponsor_address, offer_nonce, salt, bounty_id_bytes32, verifiers: [{address, nostr_pubkey}], threshold, claim_deadline}`.
  - `salt = "0x" + sha256(JCS(["shardbee.evm_escrow.v1", sponsor_pubkey, immutable_terms_without_status_and_ids]))`.
  - `bounty_id = derive_bounty_id(..., salt=salt_hex)` prevents settlement downgrade/replacement and causes legacy clients to reject escrow offers safely.
  - `bounty_id_bytes32 = keccak256(abi.encode(sponsor_address, salt))`.
  - `verifiers` MUST contain `1..7` entries sorted strictly ascending by numeric EVM address with unique EVM addresses and unique Nostr pubkeys; `1 <= threshold <= len(verifiers)`; `end_at + 259200 <= claim_deadline <= start_at + 63072000` (minimum 3 days grace after `end_at`, capped at 730 days from `start_at`); `budget >= max_slots * duration_epochs * amount_per_epoch`.
- **Kind `33007` pinned `payout_address`:** For `evm_escrow_v1` bounties, `33007` slot assignments MUST include canonical EIP-55 `"payout_address"` matching the referenced `33006` accept's payout address, and sponsors MUST reject duplicate `payout_address` across slots of the same escrow bounty so replaceable `33006` accepts cannot split-brain M-of-N verifiers. Sponsor-chosen verifiers and seeders MUST reject any `33007` slot whose `payout_address` disagrees with the seeder's referenced `33006` accept.
- **Kind `33013` — EVM Escrow Cumulative Voucher (Authorized Verifier):**
  - Tags: `["d", "voucher:<bounty_id>:<seeder_evm_lower>:<cumulative_atomic>"]`, `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["p", seeder_pubkey]`, `["a", "33005:<sponsor_pubkey>:<bounty_id>"]`.
  - Content (`schema: "shardbee.bounty.voucher.v1"`): `{schema, bounty_id, bounty_id_bytes32, chain_id, contract, token, seeder_pubkey, seeder, cumulative_amount, through_epoch, verifier, signature}`.
  - Independently addressable per `(verifier, seeder, cumulative_amount)` milestone so offline seeders recover M-of-N quorums from relays without peer co-signing sync.
  - Verification MUST enforce BOTH outer Nostr BIP-340 `ev.pubkey == peer.nostr_pubkey` AND inner EIP-712 `ecrecover == peer.address` (strict low-s, `v ∈ {27, 28}`, `cumulative_amount <= budget`). Seeders cache verified vouchers in insert-only `escrow_vouchers` and claim the highest cumulative milestone with `>= threshold` distinct authorized signatures sorted strictly ascending by verifier EVM address.
- **Kind `33013` — Per-Epoch Pass Records (`shardbee.bounty.passes.v1`, multi-verifier agreement):** Because the on-chain EIP-712 voucher digest commits only `(bountyId, seeder, cumulativeAmount)` without an epoch number, signing cumulative totals unilaterally across `threshold >= 2` verifiers would allow two verifiers that passed a seeder in disjoint epochs to co-sign the same total. For `threshold >= 2` public-verifier bounties, each verifier publishes its own signed, **non-redeemable** Kind `33013` pass record with `d = "passes:<bounty_id>:<seeder_evm_lower>"`, tags `["t", "shardbee-bounty"]`, `["t", "bounty:<bounty_id>"]`, `["p", seeder_pubkey]`, `["a", "33005:<sponsor_pubkey>:<bounty_id>"]`, and content `{schema: "shardbee.bounty.passes.v1", bounty_id, seeder_pubkey, seeder, verifier, epochs}` (no EVM signature, strictly ascending unique integer epochs `< duration_epochs`). Pass records are strictly rejected by `verify_bounty_voucher` and never treated as claimable vouchers. Each cycle (including claim grace), a verifier syncs authorized peers' pass records from relays, computes `agreed_epochs` as every epoch in which `>= threshold` distinct authorized verifiers of the bounty (including its own passes) passed the seeder, and signs/publishes the milestone-keyed cumulative voucher for `len(agreed_epochs) * amount_per_epoch` only when it exceeds its last signed total (so rotating verifier pairs converge on the same total); restarts rehydrate both own pass records and own vouchers from relays without losing or double-counting epochs.

#### Managed Donations, Deterministic Recipe (`donate-v1`), and 2-of-3 Public Verifiers
- **Eligibility:** A release is eligible for managed donations iff it is a hybrid BitTorrent v1+v2 release (`ext-btv1-1` excluded), carries a verified inline or stored `.torrent`, and has at least `k_blocks = 4` distinct non-pad pieces.
- **Deterministic `offer_nonce`:** Managed donation offers derive `offer_nonce = sha256("shardbee.donation.v1:v1:" + manifest_event_id)` (32-byte / 64-char lowercase hex; self-managed offers keep a random 32-byte `offer_nonce`). Combined with the canonical `evm_escrow_v1` salt (`sha256(JCS(["shardbee.evm_escrow.v1", publisher_pubkey, immutable_terms]))`) and `bountyIdOf(donor_wallet, salt)`, no party can bind a different model, signer, or term set to a donor's on-chain bounty ID.
- **Deterministic economics table (`donate-v1`):** Minimum `$5.00` (whole cents, no upper cap), `epoch_length_s = 43200` (12 h), `claim_grace = 14 days` (`1209600` s), `k_blocks = 4`, `challenge_deadline_s = 30`, exact floor division `amount_per_epoch_atomic = budget_atomic // (max_slots * duration_epochs)`:
  - `$5.00 <= budget < $25.00`: `max_slots = 2`, `duration_epochs = 50` (25 days)
  - `$25.00 <= budget < $100.00`: `max_slots = 5`, `duration_epochs = 50` (25 days)
  - `budget >= $100.00`: `max_slots = 5`, `duration_epochs = 100` (50 days)
  - **Custom menu (`v1` unchanged):** Website donors may optionally override the tier with paired `max_slots ∈ {1, 2, 3, 4, 5}` and `duration_days ∈ {7, 14, 25, 50, 100}` (`duration_epochs = duration_days * 2`), subject to a per-seeder per-check floor of `$0.05` (`min_budget_cents = max(500, 5 * slots * duration_epochs)`). Any integer-division remainder (`budget_atomic - amount_per_epoch_atomic * max_slots * duration_epochs`, strictly `< max_slots * duration_epochs`) stays in escrow and is reclaimable by the donor after `claim_deadline`. An explicit choice equal to the default tier produces the exact same `v1` recipe, salt, IDs, and calldata.
- **2-of-3 public verifiers:** Managed donations bind 3 distinct ShardBee public verifier `(address, nostr_pubkey)` pairs sorted strictly ascending by numeric EVM address with `threshold = 2`. Each verifier runs independently with its own Nostr key and off-chain EIP-712 key, exchanging non-redeemable `passes:` Kind `33013` records so cumulative vouchers are signed only for epochs with `>= 2` passing verifiers.
- **On-chain reconstruction:** A keyless-EVM donation publisher watches confirmed `BountyCreated` logs on Base (`8453`), Arbitrum One (`42161`), and Polygon PoS (`137`) naming the canonical contract, canonical token, and 2-of-3 public verifier set. From `claimDeadline` and `deposited`, it first tries the default tier (`start_at = claimDeadline - duration - grace`), and if unmatched tries the remaining valid custom menu pairs in order, reading `salt` from direct `createBounty` tx calldata (fast path) or scanning eligible candidate manifests via `bountyIdOf(sponsor, salt)` (smart-account fallback), requiring exactly one match, verifying on-chain via `getBounty()`, and publishing the signed Kind `33005` offer while the window is open (never after `end_at`). Publishers MUST NOT publish offers for off-menu or below-floor terms.
- **Stateless catalog prepare endpoint:** `GET /api/v1/donations/prepare` (read-only, zero RPC, `Cache-Control: no-store`, `405` on non-GET) accepts optional paired `slots` and `days` parameters and computes terms, salt, IDs, and unsigned `approve` / `approve_zero` / `create_bounty` calldata. Browser clients MUST independently verify every transaction field (`to`, selector, spender, token, amount, deadline, verifier set, threshold, zero native value) and donor intent (`chain_id`, `token`, model identity, D11 economics, clock window, `bountyIdOf`) with `BigInt` against pinned constants before prompting a wallet.

### 5.3 BitTorrent Retrieval Probe

In addition to verifying the `k` Merkle proofs, the verifier opens a direct TCP BitTorrent connection to the seeder's enrolled `endpoint` with **web seeds, trackers, and DHT disabled**:
1. Sends a 68-byte BEP 52 handshake (`\x13BitTorrent protocol`, `reserved[7] |= 0x10`, truncated 20-byte `btmh[:20]`, random verifier peer id).
2. Verifies remote handshake `info_hash == btmh[:20]` and `remote_peer_id == derive_peer_id(seeder_pubkey)`.
3. Sends `INTERESTED` (id `2`), waits for `UNCHOKE` (id `1`), sends `REQUEST` (id `6`) for `(global_piece, (block_index % per_piece) * 16384, expected_len)`, and verifies the returned `PIECE` (id `7`) payload matches the verified block bytes within `max(challenge_deadline_s, 45)` seconds (allowing for libtorrent unchoke intervals on busy seeders, bounded by message/byte flood caps).

### 5.4 Signed Test Vector (Challenge / Response / Attestation)

Deterministic fixture:
- Sponsor seckey `11*32` (`pubkey = 4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa`)
- Seeder seckey `22*32` (`pubkey = 466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27`, normative `peer_id = 2d534230312d3436366437666361653536336535`)
- Files (`plen = 262144`, normative default; `repo = "vec-model"`, `license = "Apache-2.0"`): `a.txt = "A"*20`, `b.txt = "B"*20`, `c.txt = "C"*20`, `d.txt = "D"*16384 + "E"*20` (`d.txt` has 2 blocks in piece 3 -> width 2, 1 leaf-to-root sibling for block 1).
- Offer: `chain_asset = "polygon/usdc"`, `amount_per_epoch = "0.50"`, `start_at = 1700000000`, `bounty_id = "988e0c3c8b0da42eb60acbdf6a0eb139"`.
- Expected verification result: `passed = true` at `current_epoch = 0`, `received_at = 1700000012`.

```json
{
  "bounty_id": "988e0c3c8b0da42eb60acbdf6a0eb139",
  "btmh": "b4098f52b032829f539f65bd35fbb2b7cbf268186fe11e10254680607f9c7dbd",
  "piece_length": 262144,
  "revision": "b5167294a436f5aa8c6fb144be2afe88bceed2d6",
  "manifest_digest": "231a7f8eb40e7929c421c8eec4a7dd92b037455728c65e447cba13df84a0464e",
  "challenge": {
    "id": "1c9f9dca291215562db4ecbf2b063385ef18781a514a516fe02ada315fc5587e",
    "pubkey": "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
    "created_at": 1700000010,
    "kind": 33008,
    "tags": [
      ["d", "988e0c3c8b0da42eb60acbdf6a0eb139:0:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
      ["t", "shardbee-bounty"],
      ["t", "bounty:988e0c3c8b0da42eb60acbdf6a0eb139"],
      ["p", "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"],
      ["i", "btmh:b4098f52b032829f539f65bd35fbb2b7cbf268186fe11e10254680607f9c7dbd"]
    ],
    "content": "{\"bounty_id\":\"988e0c3c8b0da42eb60acbdf6a0eb139\",\"btmh\":\"b4098f52b032829f539f65bd35fbb2b7cbf268186fe11e10254680607f9c7dbd\",\"challenge_id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"deadline_at\":1700000015,\"epoch\":0,\"issued_at\":1700000010,\"nonce\":\"1414141414141414141414141414141414141414141414141414141414141414\",\"picks\":[{\"block_index\":0,\"file_path\":\"c.txt\",\"piece_index\":2},{\"block_index\":1,\"file_path\":\"d.txt\",\"piece_index\":3},{\"block_index\":0,\"file_path\":\"b.txt\",\"piece_index\":1},{\"block_index\":0,\"file_path\":\"a.txt\",\"piece_index\":0}],\"schema\":\"shardbee.bounty.challenge.v1\",\"seeder_pubkey\":\"466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27\"}",
    "sig": "271d6571f919a3eb67655a09e590caae67fbd3efd60f79688c1f59f87881d542a0e65f82b4a4a61e2a7f37e20f756cb9f42f4f0a9c81d94ac0f6489fb9a89682"
  },
  "response": {
    "id": "dfa5bcea6992ef0274770ca053edb5c2571f80addf18c58a7f0c483264a8c70a",
    "pubkey": "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27",
    "created_at": 1700000011,
    "kind": 33009,
    "tags": [
      ["d", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
      ["t", "shardbee-bounty"],
      ["t", "bounty:988e0c3c8b0da42eb60acbdf6a0eb139"],
      ["p", "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"],
      ["e", "1c9f9dca291215562db4ecbf2b063385ef18781a514a516fe02ada315fc5587e"]
    ],
    "content": "{\"bounty_id\":\"988e0c3c8b0da42eb60acbdf6a0eb139\",\"challenge_event_id\":\"1c9f9dca291215562db4ecbf2b063385ef18781a514a516fe02ada315fc5587e\",\"challenge_id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"epoch\":0,\"nonce\":\"1414141414141414141414141414141414141414141414141414141414141414\",\"peer_id\":\"2d534230312d3436366437666361653536336535\",\"proofs\":[{\"block_b64\":\"Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=\",\"block_index\":0,\"file_path\":\"c.txt\",\"piece_index\":2,\"siblings\":[]},{\"block_b64\":\"RUVFRUVFRUVFRUVFRUVFRUVFRUU=\",\"block_index\":1,\"file_path\":\"d.txt\",\"piece_index\":3,\"siblings\":[\"164f6840c9ce0a9a0d67bfb13b87ff49775bb318a3fd6ebe277bd381668e99c7\"]},{\"block_b64\":\"QkJCQkJCQkJCQkJCQkJCQkJCQkI=\",\"block_index\":0,\"file_path\":\"b.txt\",\"piece_index\":1,\"siblings\":[]},{\"block_b64\":\"QUFBQUFBQUFBQUFBQUFBQUFBQUE=\",\"block_index\":0,\"file_path\":\"a.txt\",\"piece_index\":0,\"siblings\":[]}],\"responded_at\":1700000011,\"schema\":\"shardbee.bounty.response.v1\"}",
    "sig": "8f344c47c60ad58d20263d8f22f6ac177b436a3f94fe5605978aed5b86090941206b22c5f86a58d68572e0734b57b633ab3ae9331cb531d8d673c406b6ca257d"
  },
  "attestation": {
    "id": "36940738234323131773c86c74845ef819bd6e2e5c17e2444d47cd9eb3f08d9d",
    "pubkey": "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
    "created_at": 1700000012,
    "kind": 33010,
    "tags": [
      ["d", "988e0c3c8b0da42eb60acbdf6a0eb139:0:466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"],
      ["t", "shardbee-bounty"],
      ["t", "bounty:988e0c3c8b0da42eb60acbdf6a0eb139"],
      ["p", "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"],
      ["e", "1c9f9dca291215562db4ecbf2b063385ef18781a514a516fe02ada315fc5587e"]
    ],
    "content": "{\"award_amount\":\"0.50\",\"bounty_id\":\"988e0c3c8b0da42eb60acbdf6a0eb139\",\"bt_probe_passed\":true,\"chain_asset\":\"polygon/usdc\",\"challenge_event_id\":\"1c9f9dca291215562db4ecbf2b063385ef18781a514a516fe02ada315fc5587e\",\"epoch\":0,\"evidence_digest\":\"15b1d7b51cb2fb17b40f9e01d8ab6e539869cdd416371ffbc927e2b0af40d327\",\"passed\":true,\"reason\":\"ok\",\"response_event_id\":\"dfa5bcea6992ef0274770ca053edb5c2571f80addf18c58a7f0c483264a8c70a\",\"schema\":\"shardbee.bounty.attestation.v1\",\"seeder_pubkey\":\"466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27\"}",
    "sig": "00c1406e49c428f30b4955f320b1530747529d8e0c0e2ed8ed0232c4629a5660670eb391171babb4697cb357e6ed5f67c57bb8f7c0419bc912b30a9053c4a05a"
  }
}
```

---

## 6. Loopback `HF_ENDPOINT` Proxy Contract Summary (D6, D6b)

The local daemon binds an HTTP proxy on loopback only (`127.0.0.1:7878` by default) and rejects non-loopback `Host` headers (`403`).

### 6.1 Routes

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/api/models/{id}` and `/api/models/{id}/revision/{rev}` | Model metadata JSON (`id`, `sha`, `siblings`, `cardData.license`; no Xet fields) |
| `GET` | `/api/models/{id}/refs` | Branches and tags JSON (`branches`, `tags`, `converts`, `pullRequests`) |
| `GET` | `/api/models/{id}/tree/{rev}[/{path}]` | Directory/file listing with `lfs.oid` = sha256 (`?recursive=1` supported) |
| `POST` | `/api/models/{id}/paths-info/{rev}` | Metadata for requested `paths` (JSON or form-encoded) |
| `HEAD\|GET` | `/{id}/resolve/{rev}/{path}` | Mutable ref → `307` to immutable `/resolve/{commit}/{path}` with `X-Repo-Commit`, `X-Linked-Etag`, `X-Linked-Size`. Immutable → `200`/`206`/`416` with quoted `ETag: "<sha256>"`, `Content-Length`, `Accept-Ranges: bytes`. |

Missing resources return `404` with `X-Error-Code` (`RepoNotFound`, `RevisionNotFound`, or `EntryNotFound` + `X-Repo-Commit`).

### 6.2 Name Resolution & Fallback

Resolution order: `npub1.../<repo>` → NIP-05 (`user@domain/<repo>` or `domain/<repo>`, TOFU-pinned, no redirects) → local alias → trusted NIP-51 list → trusted bridge `hf` mapping → upstream `huggingface.co` fallback (unbound HF-style names **only**). Explicit `npub`/domain/bound aliases and verification failures **never** fall back.

### 6.3 Piece-Authenticated Streaming (D6b)

- `HEAD` triggers background pre-warming of initial pieces.
- Only pieces verified against the signed v2 Merkle tree are served.
- `.safetensors` (including `.st`), `.gguf`, `.basalt` (64 KiB header), complete `.npz` files, complete byte-pinned runtime packs (incremental SHA-256 over all verified pieces against the independent pin), and protobuf headers are validated before forwarding any payload byte, including for range requests (even when headers, `.npz` archives, or pinned packs span multiple pieces).
- Full-file `GET` responses compute a streaming linear `SHA-256` and **hold the final chunk** until the digest matches the signed manifest; any mismatch aborts the stream and marks the file failed.

### 6.4 Catalog Publisher Domain Badges (NIP-05)

- **Opt-in catalog verification:** When enabled (`--verify-publisher-domains`, off by default), the catalog polls public relays (excluding `relay.shardbee.com`) for kind-0 profiles of known publishers and checks `https://<domain>/.well-known/nostr.json?name=<url-encoded-name>` (using `_` for root claims and the normalized, URL-encoded name for named claims) over SSRF-safe HTTPS without redirects through a separate local source-bound egress helper over a Unix socket, with no direct fallback from the catalog process. If the helper is unavailable, checks stop and domains stay due until it returns.
- **Root and named addresses:** Both `_@domain` (shown as `✓ example.org`) and named addresses `name@domain` (shown as the full address, `✓ alice@example.org`) on valid ASCII domains (at most 64 characters) with ASCII names (`[a-z0-9._-]`, at most 32 characters) are eligible. Official ShardBee keys always take priority, and reserved names and domains are refused before lookup.
- **Recheck & grace window:** Verified domains are rechecked every 12 hours (`43,200` s). A mismatched key, `404`/`410`, or missing entry removes the badge immediately; transient errors retain a previously verified badge for up to 24 hours (`86,400` s) after its last successful check.
- **Honest scope:** A domain badge confirms only that the domain's `nostr.json` and the publisher's signed profile agree on the publisher ID — never that models are safe or endorsed.
