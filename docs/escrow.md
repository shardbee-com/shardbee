# ShardBee On-Chain EVM Escrow (`ShardBeeEscrow.sol`) Runbook

ShardBee settles all availability bounties via **immutable, zero-admin on-chain ERC-20 pull-payment escrow** (`settlement.mode = "evm_escrow_v1"`). `ShardBeeEscrow.sol` is deployed and immutable at **`0xadba176999cA1cBe2931eBae70a0577d814A904B`** (runtime codehash `0x4dac8d69bfa32958667c93203534576ec22f105c08b3c126cb13040cf37cab0c`) on **Base (8453)**, **Arbitrum One (42161)**, and **Polygon PoS (137)**. Donors and sponsors lock the full max-exposure stablecoin pool in `ShardBeeEscrow.sol`; verifiers (**2-of-3 ShardBee public verifiers** by default for website donations and managed CLI bounties, or sponsor-chosen `1-of-1` up to `7-of-7` via `--self-managed` / `--verifier`) issue EIP-712 cumulative vouchers as Kind `33013` Nostr events, seeders pull accrued rewards directly on-chain before `claimDeadline`, and donors/sponsors reclaim unspent funds after `claimDeadline`.

## Security Properties & Honest Disclosures

- **No independent audit yet — start small:** `ShardBeeEscrow.sol` and the EIP-712 voucher flow have not undergone an independent third-party security audit yet. Start with small bounty pools and verify contract bytecode and funding locally before seeding.
- **Zero contract admin keys:** `ShardBeeEscrow.sol` has no owner, admin, pauser, upgrade proxy, fee switch, or rescue function.
- **2-of-3 ShardBee public verifiers (default) & custom override:** Each bounty stores its verifier set (`1..7` addresses) and threshold immutably in the contract. Website donations and CLI `bounty create` without `--verifier` or `--self-managed` default to **ShardBee's 2-of-3 public verifiers** (3 independent verifier keys on separate hosts, threshold 2 — no single stolen key can authorize payouts and 1 offline verifier does not stop payouts). The catalog displays *"Verified by ShardBee public verifiers (2 of 3)"* (`public_verifier: true`). Sponsors who want custom economics or custom verifiers pass `--self-managed`, `--verifier self`, or repeatable `--verifier 0x<evm>:<npub> --threshold <M>`.
- **Per-epoch quorum agreement on cumulative vouchers:** Because `ShardBeeEscrow.sol`'s EIP-712 voucher digest binds `(bountyId, seeder, cumulativeAmount)` without an epoch number, ShardBee public verifiers do not sign cumulative totals for epochs they alone passed. Instead, each public verifier publishes its own signed, non-redeemable Kind `33013` pass record (`d = passes:<bounty_id>:<seeder_evm_lower>`, `schema = shardbee.bounty.passes.v1`, no EVM signature — rejected by `bounty claim` and ignored by the catalog), syncs peer pass records from authorized verifiers each cycle (including claim grace), and signs a cumulative EIP-712 voucher only for epochs in which at least `threshold` (2) distinct authorized verifiers of the bounty (including its own passes) passed that seeder, so rotating available verifier pairs converge on the same cumulative total. Late-arriving peer passes converge on subsequent cycles, and verifier restarts rehydrate pass records and vouchers from relays without double-counting.
- **One-time deposit per bounty:** Each `(sponsor, salt)` bounty ID is permanently bound once created (no `topUp`). Always submit `createBounty()` from the exact `--sponsor-address` wallet, or `bounty publish` verification will fail. `start_at` defaults to now, so slow funding wastes early epochs.
- **USDT `approve()` caveat (Arbitrum / Polygon):** Funding instructions approve the exact bounty budget once. For USDT contracts that reject non-zero-to-non-zero `approve()` calls, reset any pre-existing non-zero allowance to `0` before approving the new bounty budget.
- **Strict accounting:** `claim()` reverts with `InsufficientRemaining()` if `delta > remaining`; seeders can always claim any lower qualifying milestone that fits remaining funds.
- **Dynamic EIP-712 domain:** `DOMAIN_SEPARATOR()` computes from `block.chainid` and `address(this)` on the fly, so compiled runtime bytecode is identical across chains and fork-safe.
- **Token issuer & transfer disclosure:** *No admin keys in `ShardBeeEscrow`; token issuer (Circle/Tether) freeze controls still apply to USDC/USDT. Direct unsolicited transfers to the contract cannot be rescued.*
- **Catalog verification note:** The public catalog (`shardbee.com/bounties`) is strictly Nostr-driven and performs zero outbound RPC. Always run `shardbee escrow status <bounty_id> --rpc-url <RPC_URL>` before seeding an escrow bounty — it verifies both the pinned `ShardBeeEscrow` deployed runtime bytecode hash (`SHARDBEE_ESCROW_RUNTIME_CODE_HASH`) and exact on-chain funding/terms.
- **Claim promptly before `claimDeadline`:** Seeders should claim accrued quorum milestones promptly (well ahead of `claimDeadline`, and whenever meaningful rewards accumulate) so L2 congestion, RPC downtime, or verifier offline windows cannot cause funds to expire and return to the sponsor via `reclaim()`.

## Canonical Chain & Token Registry

| Network | Chain ID | Deployment Status | Canonical Stablecoins (6 decimals) | Production Catalog |
|---|---:|---|---|---|
| **Base** | `8453` | **Live** at `0xadba176999cA1cBe2931eBae70a0577d814A904B` | Native USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` *(no bridged USDT)* | Included |
| **Arbitrum One** | `42161` | **Live** at `0xadba176999cA1cBe2931eBae70a0577d814A904B` | Native USDC `0xaf88d065e77c8cC2239327C5EDb3A432268e5831`, USDT0 `0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9` | Included |
| **Polygon PoS** | `137` | **Live** at `0xadba176999cA1cBe2931eBae70a0577d814A904B` | Native USDC `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359`, USDT0 `0xc2132D05D31c914a87C6611C10748AEb04B58e8F` | Included |
| **Base Sepolia** *(testnet)* | `84532` | **Not deployed** (unusable until deployed there) | Testnet USDC `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | Excluded (`allow_loopback` only) |

## Deployed `CREATE2` Contract & Verification

`ShardBeeEscrow.sol` is already deployed via Arachnid's `CREATE2` proxy and source-verified on Basescan, Arbiscan, and Polygonscan. `contracts/src/ShardBeeEscrow.sol` and `contracts/foundry.toml` are frozen and must never change. Base Sepolia is not deployed yet and cannot be used until the canonical contract is deployed there.

### Compiler & Bytecode Fingerprint

- **Compiler:** `solc 0.8.28`, `evm_version = "paris"`, `optimizer = true`, `optimizer_runs = 200`, `bytecode_hash = "none"`, `cbor_metadata = false`
- **Arachnid CREATE2 Proxy:** `0x4e59b44847b379578588920cA78FbF26c0B4956C`
- **Frozen Salt:** `keccak256("ShardBeeEscrow:v1")` = `0xb3295fbdacbdf4ebfb3df9ba3357e15748bca1bb1b5f1b3cbfef01cc6809f950`
- **Init Code Hash:** `0x46528b345246909c193586cc514030fa99995c7156d1c52ef8f81925cae3a7c2`
- **Runtime Code Hash:** `0x4dac8d69bfa32958667c93203534576ec22f105c08b3c126cb13040cf37cab0c`
- **Predicted Deterministic Address (identical on all chains):** `0xadba176999cA1cBe2931eBae70a0577d814A904B`

### Pre-Flight Checks (Per Target Chain)

1. Verify Arachnid's Deterministic Deployment Proxy is deployed on the target chain:
   ```bash
   cast code 0x4e59b44847b379578588920cA78FbF26c0B4956C --rpc-url "$RPC_URL"
   # Must return non-empty bytecode (not 0x)
   ```
2. Verify canonical token `decimals()` equals `6`:
   ```bash
   cast call "$TOKEN_ADDRESS" "decimals()(uint8)" --rpc-url "$RPC_URL"
   # Must return 6
   ```
3. Run the full offline Foundry unit, fuzz, and invariant suite (the suite uses a self-contained dependency-free Foundry cheatcode base in `contracts/test/TestBase.sol` instead of an external `forge-std` git submodule so `forge test --offline` runs deterministically with zero network fetches):
   ```bash
   (cd contracts && forge build && forge test --offline -vv)
   ```

### Live Deployment Record & Verification

The live deployments on **Base (8453)**, **Arbitrum One (42161)**, and **Polygon PoS (137)** were broadcast via `contracts/script/Deploy.s.sol` using a hardware wallet (never put deployer keys in shell history or `.env` files) and source-verified on Basescan, Arbiscan, and Polygonscan:

```bash
cd contracts

# Live mainnet L2 deployments (Base 8453, Arbitrum One 42161, Polygon PoS 137)
forge script script/Deploy.s.sol:Deploy --rpc-url "$BASE_RPC_URL" --ledger --broadcast
forge verify-contract --chain-id 8453 --compiler-version 0.8.28 --num-of-optimizations 200 --watch \
  0xadba176999cA1cBe2931eBae70a0577d814A904B src/ShardBeeEscrow.sol:ShardBeeEscrow

forge script script/Deploy.s.sol:Deploy --rpc-url "$ARBITRUM_RPC_URL" --ledger --broadcast
forge verify-contract --chain-id 42161 --compiler-version 0.8.28 --num-of-optimizations 200 --watch \
  0xadba176999cA1cBe2931eBae70a0577d814A904B src/ShardBeeEscrow.sol:ShardBeeEscrow

forge script script/Deploy.s.sol:Deploy --rpc-url "$POLYGON_RPC_URL" --ledger --broadcast
forge verify-contract --chain-id 137 --compiler-version 0.8.28 --num-of-optimizations 200 --watch \
  0xadba176999cA1cBe2931eBae70a0577d814A904B src/ShardBeeEscrow.sol:ShardBeeEscrow

# Base Sepolia (84532) is not deployed yet; deploying there later uses the same script & deterministic address.
```

Verify identical deployed runtime bytecode on any chain with `cast codehash`:

```bash
cast codehash 0xadba176999cA1cBe2931eBae70a0577d814A904B --rpc-url "$RPC_URL"
# Must equal 0x4dac8d69bfa32958667c93203534576ec22f105c08b3c126cb13040cf37cab0c
```

## Operator & User CLI Recipes

### 1. Verifier Key Setup (Dedicated Hot Key, Mode `0600`)

Keep the verifier EVM key (`~/.config/shardbee/verifier_evm.key`) strictly separate from your Nostr key and any sponsor cold wallet — it holds **zero ETH/tokens** and only signs off-chain EIP-712 vouchers:

```bash
shardbee escrow keygen
shardbee escrow address
```

### 2. Donors & Sponsors: Managed Default, Website Donations, and Self-Managed Mode

**Website donations (browser wallet):** On any eligible Open-Weight model page in the catalog, click **Donate to keep this model seeded**, pick an amount ($5.00 minimum, whole cents, no upper cap; donations >= $500 show an extra beta confirmation screen before any wallet prompt) and chain/token, and confirm exact `approve` + `createBounty` in your browser wallet. Donors can optionally open **Customize** to choose how many seeders to pay (1–5) and for how long (7, 14, 25, 50, or 100 days), subject to a $0.05 per seeder per check floor. `donate.js` independently verifies every prepared transaction field with `BigInt` against pinned constants. ShardBee's donation publisher reconstructs the confirmed on-chain event, publishes the Kind `33005` offer, and assigns slots automatically; ShardBee's 2-of-3 public verifiers issue cumulative Kind `33013` vouchers. After `claimDeadline`, reclaim unspent funds directly from the page (including offer-independent recovery by bytes32 escrow ID or creation transaction hash).

**Managed CLI bounty (default — no local Nostr key, no sponsor cron):**

```bash
shardbee bounty create "<npub>/<repo>" \
  --budget 20 \
  --sponsor-address 0xYourSponsorWallet
```

Managed mode applies the canonical D11 donation recipe (`$5–<$25`: 2 slots × 50 12h epochs; `$25–<$100`: 5 × 50; `>= $100`: 5 × 100; 14-day claim grace, `k_blocks = 4`, 30 s deadline), prints exact `approve` + `createBounty` calldata and the predicted `bounty_id` / `bounty_id_bytes32`, and saves/publishes nothing locally. Fund on-chain from `--sponsor-address` and walk away; reclaim directly anytime after `claimDeadline`:

```bash
shardbee bounty reclaim 0x<64-hex-bounty-id> --chain base --rpc-url "$BASE_RPC_URL"
```

**Self-managed 1-of-1 self-verifier (`--self-managed` or `--verifier self`):**

```bash
shardbee bounty create "<npub>/<repo>" \
  --self-managed \
  --amount 0.50 \
  --budget 120.00 \
  --sponsor-address 0xYourSponsorWallet
```

When `--self-managed` (or `--verifier self`) is passed, `bounty create` loads `~/.config/shardbee/verifier_evm.key` (creating it mode `0600` if absent; never overwriting an existing or corrupt file) and binds it to your sponsor Nostr key. Run `shardbee bounty verify <bounty_id>` every epoch (e.g. via cron), copy `verifier_evm.key` if `verify` runs on another host, and never run `shardbee escrow keygen --force` while a bounty is live.

**Multi-verifier quorum (sponsor-chosen verifiers, 1..7):**

```bash
shardbee bounty create "<npub>/<repo>" \
  --chain base \
  --asset usdc \
  --sponsor-address 0xYourSponsorWallet \
  --verifier 0xVerifier1Evm:<npub1...> \
  --verifier 0xVerifier2Evm:<npub2...> \
  --verifier 0xVerifier3Evm:<npub3...> \
  --threshold 2 \
  --amount 0.50 \
  --max-slots 10 \
  --duration-epochs 24 \
  --budget 120.00 \
  --claim-grace-days 14
```

Fund `approve` + `createBounty` from `0xYourSponsorWallet` (hardware wallet / Safe / `cast send --ledger`), then publish only after on-chain verification succeeds (`--rpc-url` is always required):

```bash
shardbee bounty publish <bounty_id> --rpc-url "$BASE_RPC_URL"
```

If the sponsor is outside the verifier quorum, assign and publish `33007` slots (which pin each seeder's canonical EVM `payout_address`) using:

```bash
shardbee bounty verify <bounty_id> --assign-slots-only
```

When an assignment-only sponsor probes a single unvouchered seeder with no recently vouchered canary available, a failed BitTorrent reachability probe still records a miss (two independent signals agree: no verifier voucher and a failed direct probe); this is the accepted 0.1.0 behaviour so single-slot bounties can recover offline slots.

After `claim_deadline` passes, reclaim any unspent ERC-20 balance:

```bash
shardbee bounty reclaim <bounty_id> --rpc-url "$BASE_RPC_URL"
# Or submit directly via an env-backed sponsor key:
# shardbee bounty reclaim <bounty_id> --rpc-url "$BASE_RPC_URL" --private-key-env SPONSOR_PK --wait
```

### 3. Verifiers: Sponsor-Chosen M-of-N Availability Checks

Each external verifier runs with its own Nostr key + `verifier_evm.key`, passing `--sponsor <sponsor_npub>` (for the default 1-of-1 self-verifier, the sponsor runs `shardbee bounty verify <bounty_id>` directly):

```bash
shardbee bounty verify <bounty_id> --sponsor <sponsor_npub>
```

Passed epochs record monotonic cumulative totals in `escrow_awards` and enqueue Kind `33013` vouchers in the durable `escrow_voucher_outbox`.

If a relay outage prevented final-epoch vouchers from being published before `end_at`, flush any pending `escrow_voucher_outbox` rows during the claim grace period (before `claim_deadline`) with `--epoch 0 --evaluate-only` (which bypasses the active-window epoch check and publishes all unpublished vouchers for the bounty; pass `--epoch <last_epoch> --evaluate-only` if the final epoch's delivered challenges also still need evaluation, and include `--sponsor <sponsor_npub>` for non-sponsor verifiers):

```bash
shardbee bounty verify <bounty_id> --epoch 0 --evaluate-only
# Non-sponsor verifier:
# shardbee bounty verify <bounty_id> --sponsor <sponsor_npub> --epoch 0 --evaluate-only
```

### 4. Seeders: Verify Funding, Enroll, Serve, and Claim

```bash
# 1. Verify on-chain contract funding & terms before seeding
shardbee escrow status <bounty_id> --rpc-url "$BASE_RPC_URL"

# 2. Enroll with on-chain funding verification
shardbee bounty enroll <bounty_id> \
  --endpoint <your-public-ip:6881> \
  --payout-address 0xYourSeederWallet \
  --rpc-url "$BASE_RPC_URL"

# 3. Answer challenges from sponsor and all authorized verifiers
shardbee bounty serve <bounty_id> --watch

# Or run one shared-relay-pool process for all enrolled bounties with verified-funded auto-enroll:
shardbee bounty serve --all --auto-enroll \
  --endpoint <your-public-ip:6881> \
  --payout-address 0xYourSeederWallet \
  --rpc-url base="$BASE_RPC_URL" \
  --max-bounties 25 \
  --watch

# 4. Inspect cached Kind 33013 vouchers and quorum readiness
shardbee bounty vouchers <bounty_id> --address 0xYourSeederWallet

# 5. Generate claim calldata / cast command (or submit directly with --private-key-env)
shardbee bounty claim <bounty_id> --address 0xYourSeederWallet --rpc-url "$BASE_RPC_URL"
# Direct EIP-1559 submission (runs eth_chainId, eth_getCode, and eth_call simulation first):
# shardbee bounty claim <bounty_id> --address 0xYourSeederWallet --rpc-url "$BASE_RPC_URL" --private-key-env SEEDER_PK --wait
```

### Claiming in a browser (`/claim`)

Seeders can also check signed earnings and send claims from a browser wallet at `/claim` on the public catalog:

- **Wallet prefill and third-party payers:** Connecting a wallet prefills the payout address, and you can replace it with another seeder's address to pay the network fee on their behalf. `ShardBeeEscrow.claim` always sends the reward to the payout address, never the transaction sender.
- **On-chain checks:** The browser checks the escrow contract, token, claim deadline, verifier threshold, remaining funds, native gas balance, and an `eth_call` simulation through your wallet before requesting a signature.
- **When the CLI is still needed:** Use `shardbee bounty claim` if you do not use a browser wallet, need to claim against a private or custom relay not indexed by the catalog, want to script or batch claims, or need to fall back to a lower signed milestone when remaining escrow funds are smaller than the latest milestone.
