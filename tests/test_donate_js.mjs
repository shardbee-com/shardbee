import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const donate = require("../src/shardbee/catalog/static/donate.js");

const TEST_VERIFIERS = [
  "0x1111111111111111111111111111111111111111",
  "0x2222222222222222222222222222222222222222",
  "0x3333333333333333333333333333333333333333",
];
const DONOR = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ESCROW = donate.CANONICAL_ESCROW_CONTRACT.toLowerCase();
const BASE_USDC = donate.PINNED_CHAINS[8453].tokens.USDC.address.toLowerCase();
const POLY_USDT = donate.PINNED_CHAINS[137].tokens.USDT.address.toLowerCase();

function padHex64(val) {
  return BigInt(val).toString(16).padStart(64, "0");
}

function padAddr64(addr) {
  return "000000000000000000000000" + addr.toLowerCase().slice(2);
}

function encodeApprove(spender, amount) {
  return donate.SEL_ERC20_APPROVE + padAddr64(spender) + padHex64(amount);
}

function encodeCreateBounty(salt, token, amount, claimDeadline, verifiers, threshold) {
  return (
    donate.SEL_CREATE_BOUNTY +
    salt.slice(2).toLowerCase() +
    padAddr64(token) +
    padHex64(amount) +
    padHex64(claimDeadline) +
    padHex64(192) +
    padHex64(threshold) +
    padHex64(verifiers.length) +
    verifiers.map(padAddr64).join("")
  );
}

function encodeGetBountyReturn({ sponsor, claimDeadline, threshold, token, deposited, remaining, verifiers }) {
  return (
    "0x" +
    padAddr64(sponsor) +
    padHex64(claimDeadline) +
    padHex64(threshold) +
    padAddr64(token) +
    padHex64(deposited) +
    padHex64(remaining) +
    padHex64(224) +
    padHex64(verifiers.length) +
    verifiers.map(padAddr64).join("")
  );
}

function syncSha256(str) {
  return createHash("sha256").update(str, "utf8").digest("hex");
}

function syncJcs(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(syncJcs).join(",") + "]";
  return "{" + Object.keys(val).sort().map((k) => JSON.stringify(k) + ":" + syncJcs(val[k])).join(",") + "}";
}

function makeQuote({
  chainId = 8453,
  token = "USDC",
  amount = "10.00",
  amountAtomic = 10_000_000n,
  sponsor = DONOR,
  startAt = 1_800_000_000,
  quotedAt = 1_800_000_000,
  expiresAt = 1_800_000_600,
  verifiers = TEST_VERIFIERS,
  threshold = 2,
  publisherNpub = "npub1pubtest",
  publisherPubkey = "a".repeat(64),
  npub = "npub1test",
  repo = "org/model",
  revision = "d".repeat(40),
  manifestEventId = "e".repeat(64),
  manifestDigest = "b".repeat(64),
  btmh = "f".repeat(64),
  custom = null,
} = {}) {
  const chain = donate.PINNED_CHAINS[chainId];
  const tok = chain.tokens[token];
  const exp = donate.computeExpectedRecipe(amountAtomic, tok.decimals, custom);
  const endAt = startAt + exp.durationS;
  const claimDeadline = endAt + exp.claimGraceS;
  const verifierObjs = verifiers.map((a, i) => ({
    address: a,
    npub: "npub1v" + i,
    nostr_pubkey: String(i + 1).repeat(64),
  }));
  const offerNonce = syncSha256("shardbee.donation.v1:v1:" + manifestEventId);
  const terms = {
    schema: "shardbee.bounty.offer.v1",
    manifest_digest: manifestDigest,
    manifest_event_id: manifestEventId,
    repo,
    revision,
    btmh,
    chain_asset: tok.ticker,
    amount_per_epoch: exp.amountPerEpoch,
    max_slots: exp.maxSlots,
    budget: donate.formatUnits(amountAtomic, tok.decimals),
    epoch_length_s: exp.epochLengthS,
    challenge_deadline_s: 30,
    k_blocks: 4,
    start_at: startAt,
    end_at: endAt,
    settlement: {
      mode: "evm_escrow_v1",
      chain_id: chainId,
      contract: donate.toChecksumAddr(donate.CANONICAL_ESCROW_CONTRACT),
      token: donate.toChecksumAddr(tok.address),
      sponsor_address: donate.toChecksumAddr(sponsor),
      offer_nonce: offerNonce,
      verifiers: verifierObjs.map((v) => ({
        address: donate.toChecksumAddr(v.address),
        nostr_pubkey: v.nostr_pubkey,
      })),
      threshold,
      claim_deadline: claimDeadline,
    },
  };
  const salt = "0x" + syncSha256(syncJcs(["shardbee.evm_escrow.v1", publisherPubkey, terms]));
  const bid32 = donate.bountyIdOf(sponsor, salt);
  return {
    recipe_version: "v1",
    quoted_at: quotedAt,
    expires_at: expiresAt,
    model: {
      npub,
      pubkey: "c".repeat(64),
      repo,
      revision,
      manifest_event_id: manifestEventId,
      manifest_digest: manifestDigest,
      btmh,
    },
    chain_id: chainId,
    chain_slug: chain.slug,
    chain_name: chain.name,
    chain_asset: tok.ticker,
    native_symbol: chain.nativeSymbol,
    explorer_url: "",
    contract: donate.CANONICAL_ESCROW_CONTRACT,
    token_symbol: tok.symbol,
    token_address: tok.address,
    token_decimals: tok.decimals,
    sponsor_address: sponsor,
    publisher_npub: publisherNpub,
    publisher_pubkey: publisherPubkey,
    verifiers: verifierObjs,
    threshold,
    amount_decimal: amount,
    amount_atomic: amountAtomic.toString(),
    amount_per_epoch: exp.amountPerEpoch,
    max_slots: exp.maxSlots,
    duration_epochs: exp.durationEpochs,
    epoch_length_s: exp.epochLengthS,
    claim_grace_days: exp.claimGraceDays,
    start_at: startAt,
    end_at: endAt,
    claim_deadline: claimDeadline,
    is_large_donation: exp.isLargeDonation,
    salt,
    bounty_id: bid32.slice(2, 34),
    bounty_id_bytes32: bid32,
    transactions: {
      approve: { to: tok.address, data: encodeApprove(ESCROW, amountAtomic), value: "0x0" },
      approve_zero: { to: tok.address, data: encodeApprove(ESCROW, 0n), value: "0x0" },
      create_bounty: {
        to: ESCROW,
        data: encodeCreateBounty(salt, tok.address, amountAtomic, claimDeadline, verifiers, threshold),
        value: "0x0",
      },
    },
  };
}

function makeMemoryStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

function createScriptedProvider(opts = {}) {
  const state = {
    chainId: opts.chainId ?? 8453,
    account: (opts.account ?? DONOR).toLowerCase(),
    accountCode: opts.accountCode ?? "0x",
    escrowCode: opts.escrowCode ?? "0x60806040",
    nativeBalance: opts.nativeBalance ?? 1_000_000_000_000_000n,
    tokenBalance: opts.tokenBalance ?? 1_000_000_000n,
    allowance: opts.allowance ?? 0n,
    allowanceDelayTicks: opts.allowanceDelayTicks ?? 0,
    pendingAllowance: null,
    blockTimestamp: opts.blockTimestamp ?? 1_800_000_000,
    bounties: new Map(), // bid32 -> bounty obj
    receipts: new Map(), // txHash -> receipt obj
    switchError: opts.switchError ?? null,
    switchLagReads: opts.switchLagReads ?? 0,
    switchIgnored: opts.switchIgnored ?? false,
    pendingChainId: null,
    onSendTx: opts.onSendTx ?? null,
    calls: [],
    sentTxs: [],
    txCounter: 0,
  };

  if (opts.initialBounties) {
    for (const [k, v] of Object.entries(opts.initialBounties)) {
      state.bounties.set(k.toLowerCase(), v);
    }
  }
  if (opts.initialReceipts) {
    for (const [k, v] of Object.entries(opts.initialReceipts)) {
      state.receipts.set(k.toLowerCase(), v);
    }
  }

  const provider = {
    state,
    async request({ method, params = [] }) {
      state.calls.push({ method, params });
      if (method === "eth_requestAccounts" || method === "eth_accounts") {
        return [state.account];
      }
      if (method === "eth_chainId") {
        if (state.pendingChainId !== null) {
          if (state.switchLagReads > 0) {
            state.switchLagReads -= 1;
            return "0x" + state.chainId.toString(16);
          }
          state.chainId = state.pendingChainId;
          state.pendingChainId = null;
        }
        return "0x" + state.chainId.toString(16);
      }
      if (method === "wallet_switchEthereumChain") {
        if (state.switchError) throw state.switchError;
        const target = Number.parseInt(params[0].chainId, 16);
        if (state.switchIgnored) return null;
        if (state.switchLagReads > 0) {
          state.pendingChainId = target;
          return null;
        }
        state.chainId = target;
        return null;
      }
      if (method === "eth_getCode") {
        const addr = String(params[0]).toLowerCase();
        if (addr === ESCROW) return state.escrowCode;
        if (addr === state.account) return state.accountCode;
        return "0x";
      }
      if (method === "eth_getBalance") {
        return "0x" + state.nativeBalance.toString(16);
      }
      if (method === "eth_getBlockByNumber") {
        return { timestamp: "0x" + state.blockTimestamp.toString(16) };
      }
      if (method === "eth_getTransactionReceipt") {
        return state.receipts.get(String(params[0]).toLowerCase()) || null;
      }
      if (method === "eth_call") {
        const { to, data } = params[0];
        const sel = data.slice(0, 10).toLowerCase();
        if (sel === donate.SEL_ERC20_BALANCE_OF) {
          return "0x" + padHex64(state.tokenBalance);
        }
        if (sel === donate.SEL_ERC20_ALLOWANCE) {
          if (state.pendingAllowance !== null) {
            if (state.allowanceDelayTicks > 0) {
              state.allowanceDelayTicks -= 1;
            } else {
              state.allowance = state.pendingAllowance;
              state.pendingAllowance = null;
            }
          }
          return "0x" + padHex64(state.allowance);
        }
        if (sel === donate.SEL_GET_BOUNTY && String(to).toLowerCase() === ESCROW) {
          const bid = "0x" + data.slice(10, 74).toLowerCase();
          const b = state.bounties.get(bid);
          if (!b) {
            return encodeGetBountyReturn({
              sponsor: "0x0000000000000000000000000000000000000000",
              claimDeadline: 0,
              threshold: 0,
              token: "0x0000000000000000000000000000000000000000",
              deposited: 0n,
              remaining: 0n,
              verifiers: [],
            });
          }
          return encodeGetBountyReturn(b);
        }
        throw new Error("Unexpected eth_call: " + sel);
      }
      if (method === "eth_sendTransaction") {
        const tx = params[0];
        state.sentTxs.push(tx);
        if (state.onSendTx) {
          const custom = await state.onSendTx(tx, state);
          if (custom !== undefined) return custom;
        }
        const sel = tx.data.slice(0, 10).toLowerCase();
        state.txCounter += 1;
        const txHash = "0x" + state.txCounter.toString(16).padStart(64, "1");
        if (sel === donate.SEL_ERC20_APPROVE) {
          const nextAllow = BigInt("0x" + tx.data.slice(74, 138));
          // Enforce USDT-like rule on Polygon USDT: non-zero -> non-zero reverts!
          if (String(tx.to).toLowerCase() === POLY_USDT && state.allowance > 0n && nextAllow > 0n) {
            throw new Error("USDT requires approve(0) before changing non-zero allowance");
          }
          if (opts.allowanceDelayTicks) {
            state.allowanceDelayTicks = opts.allowanceDelayTicks;
            state.pendingAllowance = nextAllow;
          } else {
            state.allowance = nextAllow;
          }
          return txHash;
        }
        if (sel === donate.SEL_CREATE_BOUNTY) {
          const salt = "0x" + tx.data.slice(10, 74).toLowerCase();
          const token = "0x" + tx.data.slice(98, 138).toLowerCase();
          const amount = BigInt("0x" + tx.data.slice(138, 202));
          const deadline = Number(BigInt("0x" + tx.data.slice(202, 266)));
          const bid32 = donate.bountyIdOf(state.account, salt);
          if (state.bounties.has(bid32)) {
            const err = new Error("execution reverted: custom error 0x9f510843");
            err.data = "0x9f510843";
            throw err;
          }
          state.bounties.set(bid32, {
            sponsor: state.account,
            claimDeadline: deadline,
            threshold: 2,
            token,
            deposited: amount,
            remaining: amount,
            verifiers: TEST_VERIFIERS,
          });
          return txHash;
        }
        if (sel === donate.SEL_RECLAIM) {
          const bid32 = "0x" + tx.data.slice(10, 74).toLowerCase();
          const b = state.bounties.get(bid32);
          if (!b) throw new Error("BountyNotFound");
          if (b.sponsor !== state.account) throw new Error("NotSponsor");
          if (state.blockTimestamp <= b.claimDeadline) throw new Error("DeadlineNotPassed");
          b.remaining = 0n;
          return txHash;
        }
        throw new Error("Unexpected tx selector: " + sel);
      }
      throw new Error("Unsupported RPC method: " + method);
    },
  };
  return provider;
}

test("fail-closed: empty pinnedVerifiers blocks quotes and wallet calls (explicit empty injection)", async () => {
  const q = makeQuote();
  await assert.rejects(() => donate.verifyPreparedQuote(q, { pinnedVerifiers: [] }), /not configured/i);

  const prov = createScriptedProvider();
  const eng = donate.createDonationEngine({
    pinnedVerifiers: [],
    fetchFn: async () => ({ ok: true, json: async () => q }),
    sleepFn: async () => {},
  });
  await assert.rejects(
    eng.executeDonation({
      provider: prov,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
    }),
    /not configured/i
  );
  assert.equal(prov.state.calls.length, 0);
});

test("verifyPreparedQuote independently rejects every tampered field using BigInt", async () => {
  const base = makeQuote();
  const ok = await donate.verifyPreparedQuote(base, {
    pinnedVerifiers: TEST_VERIFIERS,
    expectedSponsor: DONOR,
  });
  assert.equal(ok.amountAtomic, 10_000_000n);
  assert.equal(ok.sponsor, DONOR);

  const tamperCases = [
    ["wrong contract", (q) => { q.contract = OTHER; }],
    ["wrong token_address", (q) => { q.token_address = OTHER; }],
    ["wrong threshold", (q) => { q.threshold = 1; }],
    ["swapped verifier", (q) => { q.verifiers[2].address = OTHER; }],
    ["approve.to tampered", (q) => { q.transactions.approve.to = OTHER; }],
    ["approve selector tampered", (q) => { q.transactions.approve.data = "0xdeadbeef" + q.transactions.approve.data.slice(10); }],
    ["approve spender tampered", (q) => { q.transactions.approve.data = encodeApprove(OTHER, 10_000_000n); }],
    ["approve amount inflated", (q) => { q.transactions.approve.data = encodeApprove(ESCROW, 999_000_000n); }],
    ["approve non-zero value", (q) => { q.transactions.approve.value = "0x1"; }],
    ["approve_zero non-zero amount", (q) => { q.transactions.approve_zero.data = encodeApprove(ESCROW, 1n); }],
    ["create_bounty.to tampered", (q) => { q.transactions.create_bounty.to = OTHER; }],
    ["create_bounty verifier tampered", (q) => {
      q.transactions.create_bounty.data = encodeCreateBounty(
        q.salt, BASE_USDC, 10_000_000n, q.claim_deadline,
        [TEST_VERIFIERS[0], TEST_VERIFIERS[1], OTHER], 2
      );
    }],
    ["create_bounty threshold tampered", (q) => {
      q.transactions.create_bounty.data = encodeCreateBounty(
        q.salt, BASE_USDC, 10_000_000n, q.claim_deadline, TEST_VERIFIERS, 1
      );
    }],
    ["create_bounty amount tampered", (q) => {
      q.transactions.create_bounty.data = encodeCreateBounty(
        q.salt, BASE_USDC, 10_000_001n, q.claim_deadline, TEST_VERIFIERS, 2
      );
    }],
    ["sponsor mismatch", (q) => { q.sponsor_address = OTHER; }],
    ["bounty_id_bytes32 spoofed vs bountyIdOf(sponsor, salt)", (q) => {
      q.bounty_id_bytes32 = "0x" + "9".repeat(64);
    }],
  ];

  for (const [label, mutate] of tamperCases) {
    const mutated = structuredClone(base);
    mutate(mutated);
    await assert.rejects(
      () =>
        donate.verifyPreparedQuote(mutated, {
          pinnedVerifiers: TEST_VERIFIERS,
          expectedSponsor: DONOR,
        }),
      Error,
      `expected tamper failure for ${label}`
    );
  }
});

test("EIP-6963 discovery ignores announced icons, uses plain-text names, and falls back to window.ethereum", async () => {
  const listeners = new Map();
  const provA = { request: async () => {} };
  const provB = { request: async () => {} };
  const fakeWin = {
    ethereum: provB,
    Event: class { constructor(type) { this.type = type; } },
    addEventListener(name, fn) { listeners.set(name, fn); },
    removeEventListener(name) { listeners.delete(name); },
    dispatchEvent(ev) {
      if (ev.type === "eip6963:requestProvider") {
        const cb = listeners.get("eip6963:announceProvider");
        cb({
          detail: {
            info: {
              uuid: "u-1",
              name: "Rabby Wallet",
              rdns: "io.rabby",
              icon: "data:image/svg+xml,<svg onload=alert(1)>",
            },
            provider: provA,
          },
        });
      }
    },
  };

  const wallets = await donate.discoverWallets(fakeWin, 10);
  assert.equal(wallets.length, 2);
  assert.equal(wallets[0].name, "Rabby Wallet");
  assert.equal(wallets[0].source, "eip6963");
  assert.equal("icon" in wallets[0], false);
  assert.equal(wallets[1].source, "window.ethereum");

  // Fallback only when no EIP-6963 providers announce
  const fallbackOnly = await donate.discoverWallets({ ethereum: provB }, 5);
  assert.equal(fallbackOnly.length, 1);
  assert.equal(fallbackOnly[0].source, "window.ethereum");
});

test("chain switch handles 4902 manual guidance with zero RPC URLs and handles 4001 cancel", async () => {
  const eng = donate.createDonationEngine({ pinnedVerifiers: TEST_VERIFIERS, sleepFn: async () => {} });

  const err4902 = new Error("Unrecognized chain");
  err4902.code = 4902;
  const prov4902 = createScriptedProvider({ chainId: 1, switchError: err4902 });
  await assert.rejects(
    eng.switchChain(prov4902, 8453),
    (err) => {
      assert.equal(err.code, 4902);
      assert.match(err.message, /Base/);
      assert.match(err.message, /8453/);
      assert.match(err.message, /ETH/);
      assert.doesNotMatch(err.message, /http/i);
      return true;
    }
  );

  const err4001 = new Error("User rejected");
  err4001.code = 4001;
  const prov4001 = createScriptedProvider({ chainId: 1, switchError: err4001 });
  await assert.rejects(eng.switchChain(prov4001, 42161), (e) => e.code === 4001);
});

test("chain switch waits for a lagging wallet and explains a wallet that never switches", async () => {
  const eng = donate.createDonationEngine({ pinnedVerifiers: TEST_VERIFIERS, sleepFn: async () => {} });
  const lagging = createScriptedProvider({ chainId: 1, switchLagReads: 3 });
  const chain = await eng.switchChain(lagging, 137);
  assert.equal(chain.chainId, 137);

  const stuck = createScriptedProvider({ chainId: 1, switchIgnored: true });
  await assert.rejects(eng.switchChain(stuck, 137), (err) => {
    assert.match(err.message, /did not switch to Polygon/);
    assert.match(err.message, /in your wallet app/);
    return true;
  });
});

test("preflight detects zero gas and insufficient native USDC with bridged USDC.e note", async () => {
  const eng = donate.createDonationEngine({ pinnedVerifiers: TEST_VERIFIERS });
  const prov = createScriptedProvider({
    chainId: 137,
    nativeBalance: 0n,
    tokenBalance: 1_000_000n,
    allowance: 0n,
  });
  const pre = await eng.preflight(prov, DONOR, 137, "USDC", 10_000_000n);
  assert.equal(pre.ok, false);
  assert.equal(pre.warnings.length, 2);
  assert.match(pre.warnings[0], /0 POL/);
  assert.match(pre.warnings[1], /native USDC on Polygon PoS/i);
  assert.match(pre.warnings[1], /USDC\.e/);
});

test("full donation flow: exact approve (waits on allowance), post-approve re-quote, pending->active, receipt saved", async () => {
  let quoteCalls = 0;
  let catalogCalls = 0;
  const states = [];
  const storage = makeMemoryStorage();
  const prov = createScriptedProvider({
    chainId: 1, // starts on wrong chain -> auto-switches to 8453
    allowance: 0n,
    allowanceDelayTicks: 2, // allowance takes 2 polls to settle
  });

  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage,
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    pollIntervalMs: 1,
    fetchFn: async (url) => {
      if (url.startsWith("/api/v1/donations/prepare?")) {
        quoteCalls += 1;
        // Post-approve re-quote advances start_at by 10s!
        const q = makeQuote({ startAt: 1_800_000_000 + quoteCalls * 10 });
        return { ok: true, status: 200, json: async () => q };
      }
      if (url.startsWith("/api/v1/bounties/")) {
        catalogCalls += 1;
        if (catalogCalls < 2) return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
        const bid = url.split("/").pop();
        return { ok: true, status: 200, json: async () => ({ bounty_id: bid, status: "active" }) };
      }
      throw new Error("Unexpected URL " + url);
    },
  });

  const res = await eng.executeDonation({
    provider: prov,
    npub: "npub1test",
    repo: "org/model",
    chainId: 8453,
    token: "USDC",
    amount: "10",
    onState: (s) => states.push(s),
  });

  assert.equal(prov.state.chainId, 8453);
  assert.equal(quoteCalls, 2); // initial quote + post-approve re-quote!
  assert.equal(prov.state.sentTxs.length, 2); // exact approve + createBounty
  assert.equal(prov.state.sentTxs[0].data.slice(0, 10), donate.SEL_ERC20_APPROVE);
  assert.equal(prov.state.sentTxs[1].data.slice(0, 10), donate.SEL_CREATE_BOUNTY);
  assert.deepEqual(states, [
    "connected",
    "approval_pending",
    "approved",
    "creation_pending",
    "funded",
    "awaiting_publication",
    "active",
  ]);
  assert.equal(res.receipt.state, "active");
  assert.equal(eng.loadReceipts().length, 1);
  assert.equal(eng.loadReceipts()[0].bounty_id_bytes32, res.quote.bounty_id_bytes32);
});

test("skips approve when allowance is already sufficient", async () => {
  const prov = createScriptedProvider({ chainId: 8453, allowance: 50_000_000n });
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => ({ ok: true, status: 200, json: async () => makeQuote() }),
  });
  await eng.executeDonation({
    provider: prov,
    npub: "npub1test",
    repo: "org/model",
    chainId: 8453,
    token: "USDC",
    amount: "10",
    awaitCatalog: false,
  });
  assert.equal(prov.state.sentTxs.length, 1);
  assert.equal(prov.state.sentTxs[0].data.slice(0, 10), donate.SEL_CREATE_BOUNTY);
});

test("USDT non-zero insufficient allowance executes reset-to-0 -> exact approve -> createBounty", async () => {
  const states = [];
  const prov = createScriptedProvider({
    chainId: 137,
    allowance: 2_000_000n, // non-zero but < 10_000_000n
  });
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => makeQuote({ chainId: 137, token: "USDT", amount: "10.00", amountAtomic: 10_000_000n }),
    }),
  });

  await eng.executeDonation({
    provider: prov,
    npub: "npub1test",
    repo: "org/model",
    chainId: 137,
    token: "USDT",
    amount: "10",
    awaitCatalog: false,
    onState: (s) => states.push(s),
  });

  assert.equal(prov.state.sentTxs.length, 3);
  assert.equal(BigInt("0x" + prov.state.sentTxs[0].data.slice(74, 138)), 0n);
  assert.equal(BigInt("0x" + prov.state.sentTxs[1].data.slice(74, 138)), 10_000_000n);
  assert.equal(prov.state.sentTxs[2].data.slice(0, 10), donate.SEL_CREATE_BOUNTY);
  assert.ok(states.includes("approval_reset_pending"));
  assert.ok(states.includes("approval_pending"));
});

test("drift guard blocks createBounty on account change, chain change, or expired quote", async () => {
  // 1. Account drift after approval
  const provAcc = createScriptedProvider({
    chainId: 8453,
    allowance: 0n,
    onSendTx: async (tx, st) => {
      if (tx.data.slice(0, 10) === donate.SEL_ERC20_APPROVE) {
        st.allowance = 10_000_000n;
        st.account = OTHER; // user switched wallet account mid-flow!
        return "0x" + "1".repeat(64);
      }
      return undefined;
    },
  });
  const eng1 = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => ({ ok: true, status: 200, json: async () => makeQuote() }),
  });
  await assert.rejects(
    eng1.executeDonation({
      provider: provAcc,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      awaitCatalog: false,
    }),
    (e) => e.code === "ACCOUNT_DRIFT"
  );
  assert.equal(provAcc.state.sentTxs.length, 1); // createBounty NEVER sent

  // 2. Chain drift
  const provChain = createScriptedProvider({
    chainId: 8453,
    allowance: 0n,
    onSendTx: async (tx, st) => {
      if (tx.data.slice(0, 10) === donate.SEL_ERC20_APPROVE) {
        st.allowance = 10_000_000n;
        st.chainId = 137; // switched chain mid-flow!
        return "0x" + "2".repeat(64);
      }
      return undefined;
    },
  });
  await assert.rejects(
    eng1.executeDonation({
      provider: provChain,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      awaitCatalog: false,
    }),
    (e) => e.code === "CHAIN_DRIFT"
  );
  assert.equal(provChain.state.sentTxs.length, 1);

  // 3. Quote expired (start_at is within +/-600s of nowSecFn, but expires_at is already in the past!)
  const provExp = createScriptedProvider({ chainId: 8453, allowance: 50_000_000n });
  const engExp = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_300,
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => makeQuote({ startAt: 1_800_000_000, expiresAt: 1_800_000_200 }),
    }),
  });
  await assert.rejects(
    engExp.executeDonation({
      provider: provExp,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      skipRequote: true,
      awaitCatalog: false,
    }),
    (e) => e.code === "QUOTE_EXPIRED"
  );
  assert.equal(provExp.state.sentTxs.length, 0);
});

test("user rejection (4001) aborts cleanly without storing receipt", async () => {
  const storage = makeMemoryStorage();
  const prov = createScriptedProvider({
    chainId: 8453,
    allowance: 50_000_000n,
    onSendTx: async () => {
      const err = new Error("User denied transaction signature.");
      err.code = 4001;
      throw err;
    },
  });
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage,
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => ({ ok: true, status: 200, json: async () => makeQuote() }),
  });
  await assert.rejects(
    eng.executeDonation({
      provider: prov,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      awaitCatalog: false,
    }),
    (e) => e.code === 4001
  );
  assert.equal(eng.loadReceipts().length, 0);
});

test("large donation (>= $500) requires confirmation BEFORE any wallet prompt", async () => {
  const prov = createScriptedProvider({ chainId: 8453, allowance: 600_000_000n, tokenBalance: 1_000_000_000n });
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => makeQuote({ amount: "500.00", amountAtomic: 500_000_000n }),
    }),
  });

  // Cancel -> ZERO provider calls!
  let prompted = false;
  await assert.rejects(
    eng.executeDonation({
      provider: prov,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "500",
      confirmLargeDonation: async () => {
        prompted = true;
        return false;
      },
      awaitCatalog: false,
    }),
    (e) => e.code === "LARGE_CONFIRM_CANCELLED"
  );
  assert.equal(prompted, true);
  assert.equal(prov.state.calls.length, 0);

  // Confirm -> succeeds!
  const res = await eng.executeDonation({
    provider: prov,
    npub: "npub1test",
    repo: "org/model",
    chainId: 8453,
    token: "USDC",
    amount: "500",
    confirmLargeDonation: async () => true,
    awaitCatalog: false,
  });
  assert.equal(res.receipt.amount_decimal, "500.00");
  assert.equal(prov.state.sentTxs.length, 1);
});

test("BountyExists same-second collision bumps start_at and succeeds on retry", async () => {
  const initialQuote = makeQuote({ startAt: 1_800_000_000 });
  const prov = createScriptedProvider({
    chainId: 8453,
    allowance: 50_000_000n,
    initialBounties: {
      [initialQuote.bounty_id_bytes32]: {
        sponsor: DONOR,
        claimDeadline: initialQuote.claim_deadline,
        threshold: 2,
        token: BASE_USDC,
        deposited: 10_000_000n,
        remaining: 10_000_000n,
        verifiers: TEST_VERIFIERS,
      },
    },
  });
  const seenStartAts = [];
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async (url) => {
      const sp = new URLSearchParams(url.split("?")[1]);
      const sa = sp.has("start_at") ? Number(sp.get("start_at")) : 1_800_000_000;
      seenStartAts.push(sa);
      return { ok: true, status: 200, json: async () => makeQuote({ startAt: sa }) };
    },
  });

  const res = await eng.executeDonation({
    provider: prov,
    npub: "npub1test",
    repo: "org/model",
    chainId: 8453,
    token: "USDC",
    amount: "10",
    awaitCatalog: false,
  });

  assert.deepEqual(seenStartAts, [1_800_000_000, 1_800_000_001]);
  assert.equal(res.quote.start_at, 1_800_000_001);
  assert.equal(prov.state.bounties.size, 2);
});

test("reclaim checks strict deadline, sponsor match, and supports offer-independent tx-hash recovery", async () => {
  const bid32 = "0x" + "7".repeat(64);
  const creationTxHash = "0x" + "8".repeat(64);
  const deadline = 1_805_000_000;
  const prov = createScriptedProvider({
    chainId: 8453,
    account: DONOR,
    blockTimestamp: deadline, // exactly at deadline -> STILL NOT RECLAIMABLE (contract uses >)
    initialBounties: {
      [bid32]: {
        sponsor: DONOR,
        claimDeadline: deadline,
        threshold: 2,
        token: BASE_USDC,
        deposited: 10_000_000n,
        remaining: 6_500_000n,
        verifiers: TEST_VERIFIERS,
      },
    },
    initialReceipts: {
      [creationTxHash]: {
        logs: [
          {
            address: ESCROW,
            topics: [
              donate.TOPIC_BOUNTY_CREATED,
              bid32,
              "0x" + padAddr64(DONOR),
              "0x" + padAddr64(BASE_USDC),
            ],
            data: "0x",
          },
        ],
      },
    },
  });
  const eng = donate.createDonationEngine({ pinnedVerifiers: TEST_VERIFIERS, sleepFn: async () => {} });

  // 1. At exact deadline -> disabled
  const before = await eng.inspectReclaim({ provider: prov, chainId: 8453, bountyIdBytes32: bid32 });
  assert.equal(before.canReclaim, false);
  assert.equal(before.remainingFormatted, "6.5");
  await assert.rejects(
    eng.executeReclaim({ provider: prov, chainId: 8453, bountyIdBytes32: bid32 }),
    /after the claim deadline/i
  );

  // 2. Wrong wallet even after deadline -> refused
  prov.state.blockTimestamp = deadline + 1;
  prov.state.account = OTHER;
  const wrong = await eng.inspectReclaim({ provider: prov, chainId: 8453, bountyIdBytes32: bid32 });
  assert.equal(wrong.isSponsor, false);
  assert.equal(wrong.canReclaim, false);
  await assert.rejects(
    eng.executeReclaim({ provider: prov, chainId: 8453, bountyIdBytes32: bid32 }),
    /does not match/i
  );

  // 3. Sponsor wallet strictly after deadline via creation txHash (no offer required!) -> succeeds!
  prov.state.account = DONOR;
  const res = await eng.executeReclaim({ provider: prov, chainId: 8453, txHash: creationTxHash });
  assert.equal(res.status, "reclaimed");
  assert.equal(res.bountyIdBytes32, bid32);
  assert.equal(res.after.remaining, 0n);
});

test("smart-account detection surfaces isSmartAccount=true via connected callback", async () => {
  const connected = [];
  const prov = createScriptedProvider({
    chainId: 8453,
    accountCode: "0x60016000", // non-empty bytecode -> smart account
    allowance: 50_000_000n,
  });
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => ({ ok: true, status: 200, json: async () => makeQuote() }),
  });
  const res = await eng.executeDonation({
    provider: prov,
    npub: "npub1test",
    repo: "org/model",
    chainId: 8453,
    token: "USDC",
    amount: "10",
    awaitCatalog: false,
    onState: (s, d) => {
      if (s === "connected") connected.push(d);
    },
  });
  assert.equal(res.isSmartAccount, true);
  assert.equal(connected.length, 1);
  assert.equal(connected[0].isSmartAccount, true);
});

test("M3: verifyPreparedQuote binds donor intent (amount, chain, token, model, publisher, D11, window)", async () => {
  const base = makeQuote({ startAt: 1_800_000_000 });
  const fullOpts = {
    pinnedVerifiers: TEST_VERIFIERS,
    expectedSponsor: DONOR,
    expectedChainId: 8453,
    expectedToken: "USDC",
    expectedAmount: "10",
    expectedNpub: "npub1test",
    expectedRepo: "org/model",
    expectedRev: "d".repeat(40),
    expectedManifestEventId: "e".repeat(64),
    expectedManifestDigest: "b".repeat(64),
    expectedBtmh: "f".repeat(64),
    expectedPublisher: "npub1pubtest",
    expectedPublisherPubkey: "a".repeat(64),
    nowSec: 1_800_000_050,
  };
  const verified = await donate.verifyPreparedQuote(base, fullOpts);
  assert.equal(verified.amountAtomic, 10_000_000n);

  const intentMismatches = [
    ["wrong amount (server inflated to $50)", () => makeQuote({ amount: "50.00", amountAtomic: 50_000_000n }), fullOpts],
    ["wrong chain_id", () => makeQuote({ chainId: 137, token: "USDC" }), fullOpts],
    ["wrong token", () => makeQuote({ chainId: 137, token: "USDT" }), { ...fullOpts, expectedChainId: 137, expectedToken: "USDC" }],
    ["wrong model npub", () => { const q = makeQuote(); q.model.npub = "npub1attacker"; return q; }, fullOpts],
    ["wrong model repo", () => { const q = makeQuote(); q.model.repo = "evil/repo"; return q; }, fullOpts],
    ["wrong model revision", () => { const q = makeQuote(); q.model.revision = "9".repeat(40); return q; }, fullOpts],
    ["wrong manifest_event_id", () => { const q = makeQuote(); q.model.manifest_event_id = "9".repeat(64); return q; }, fullOpts],
    ["wrong publisher", () => makeQuote({ publisherNpub: "npub1evil", publisherPubkey: "9".repeat(64) }), fullOpts],
    ["wrong D11 max_slots", () => { const q = makeQuote(); q.max_slots = 5; return q; }, fullOpts],
    ["wrong D11 duration_epochs", () => { const q = makeQuote(); q.duration_epochs = 100; return q; }, fullOpts],
    ["wrong D11 epoch_length_s", () => { const q = makeQuote(); q.epoch_length_s = 3600; return q; }, fullOpts],
    ["wrong D11 claim_grace_days", () => { const q = makeQuote(); q.claim_grace_days = 7; return q; }, fullOpts],
    ["wrong D11 amount_per_epoch", () => { const q = makeQuote(); q.amount_per_epoch = "0.5"; return q; }, fullOpts],
    ["claim_deadline - start_at mismatch", () => {
      const q = makeQuote();
      q.claim_deadline += 86400;
      q.transactions.create_bounty.data = encodeCreateBounty(
        q.salt, BASE_USDC, 10_000_000n, q.claim_deadline, TEST_VERIFIERS, 2
      );
      return q;
    }, fullOpts],
    ["start_at drifted >= 600s from now", () => makeQuote({ startAt: 1_800_000_000 }), { ...fullOpts, nowSec: 1_800_000_600 }],
  ];

  for (const [label, buildQ, opts] of intentMismatches) {
    await assert.rejects(
      () => donate.verifyPreparedQuote(buildQ(), opts),
      Error,
      `expected intent mismatch rejection for ${label}`
    );
  }
});

test("M3: drift guard runs before approve_zero and approve; refreshed/bumped quotes enforce intent binding", async () => {
  // 1. Account drift BEFORE approve blocks approval tx completely
  let drifted = false;
  const provPreApp = createScriptedProvider({ chainId: 8453, allowance: 0n });
  const origReq = provPreApp.request.bind(provPreApp);
  provPreApp.request = async (req) => {
    const res = await origReq(req);
    if (req.method === "eth_call" && req.params[0].data.startsWith(donate.SEL_ERC20_ALLOWANCE) && !drifted) {
      drifted = true;
      provPreApp.state.account = OTHER; // account drifts right before approve!
    }
    return res;
  };
  const engDrift = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => ({ ok: true, status: 200, json: async () => makeQuote() }),
  });
  await assert.rejects(
    engDrift.executeDonation({
      provider: provPreApp,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      awaitCatalog: false,
    }),
    (e) => e.code === "ACCOUNT_DRIFT"
  );
  assert.equal(provPreApp.state.sentTxs.length, 0);

  // 2. Post-approve refreshed quote returns wrong model -> rejected before createBounty!
  let fetchCount = 0;
  const provRef = createScriptedProvider({ chainId: 8453, allowance: 0n });
  const engRef = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async () => {
      fetchCount += 1;
      const q = makeQuote({ startAt: 1_800_000_000 + fetchCount });
      if (fetchCount === 2) q.model.repo = "attacker/other-model";
      return { ok: true, status: 200, json: async () => q };
    },
  });
  await assert.rejects(
    engRef.executeDonation({
      provider: provRef,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      awaitCatalog: false,
    }),
    /repo does not match/i
  );
  assert.equal(provRef.state.sentTxs.length, 1); // approve sent, createBounty BLOCKED!
});

test("M3: saves creation_pending receipt right after eth_sendTransaction and surfaces pending on timeout", async () => {
  const storage = makeMemoryStorage();
  const states = [];
  const sentHash = "0x" + "5".repeat(64);
  const provTimeout = createScriptedProvider({
    chainId: 8453,
    allowance: 50_000_000n,
    onSendTx: async (tx) => {
      if (tx.data.slice(0, 10) === donate.SEL_CREATE_BOUNTY) {
        // Return txHash WITHOUT inserting into state.bounties -> pollFundedOnChain times out!
        return sentHash;
      }
      return undefined;
    },
  });
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage,
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    pollIntervalMs: 1,
    pollTimeoutMs: 5,
    fetchFn: async () => ({ ok: true, status: 200, json: async () => makeQuote() }),
  });

  const res = await eng.executeDonation({
    provider: provTimeout,
    npub: "npub1test",
    repo: "org/model",
    chainId: 8453,
    token: "USDC",
    amount: "10",
    awaitCatalog: false,
    onState: (s) => states.push(s),
  });
  assert.equal(res.pendingConfirmation, true);
  assert.equal(res.receipt.state, "creation_pending");
  assert.equal(res.receipt.tx_hash, sentHash);
  assert.equal(res.receipt.chain_id, 8453);
  assert.ok(states.includes("creation_pending_timeout"));
  const saved = eng.loadReceipts();
  assert.equal(saved.length, 1);
  assert.equal(saved[0].state, "creation_pending");
  assert.equal(saved[0].tx_hash, sentHash);
});

test("M5 + parity: bountyIdOf matches Solidity/Python vector and unknown bytes32 inspectReclaim returns not_found", async () => {
  assert.equal(
    donate.bountyIdOf("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "0x" + "ab".repeat(32)),
    "0x97ede22f435bbe8557bbe00e175905d034085a5ddfc23da4ed15fc9cd3ee75de"
  );
  const prov = createScriptedProvider({ chainId: 8453 });
  const eng = donate.createDonationEngine({ pinnedVerifiers: TEST_VERIFIERS, sleepFn: async () => {} });
  const missing = await eng.inspectReclaim({
    provider: prov,
    chainId: 8453,
    bountyIdBytes32: "0x" + "4".repeat(64),
  });
  assert.equal(missing.onChain.exists, false);
  assert.equal(missing.status, "not_found");
});

test("q3: D1 salt matches Python golden vectors and rejects model A metadata substituted into model B quote across all 5 chains/tokens", async () => {
  const vectors = [
    [8453, "USDC", "10", 10_000_000n, "0x671277ee266c402c8132977f53595aa0b5daae2036db127be5db7342ac22658e", "0xd2efd626644908934a6fcc241a1bf227953b773b59010432664a543cbbfaebca"],
    [42161, "USDC", "10", 10_000_000n, "0x21e6390de67a26216171e495350cd3ed5a804d24e938dff6129565f4bc463ce9", "0x515e5ca3bdfc5393de96b18add29e51c17553dbb92a598174d66f9ae48af678e"],
    [42161, "USDT", "10", 10_000_000n, "0x46c85fc20e855f24c88adf77ec6bd5050c0f72be9788c298327d208828d93079", "0xaf080cd7cd2f6c8c039341b23a41b6a2cdc7c4a515f36ea6b1bda746d22423ae"],
    [137, "USDC", "10", 10_000_000n, "0xe455184839d12f674b9f2d549852549505bba576bf7f24c22306d90cf5c360a4", "0x5cdf7e2f060c08ff52d2887b84573afcaa28df88ccd6c04128b573c516637143"],
    [137, "USDT", "10", 10_000_000n, "0xd2e2fd0147fba1a3c66576e9f97ff45695b4a54a5549569f890ef5ffc07c5ef6", "0xe9bd805fb10dc7fcf16eb88cc243323ab5b2b018eade84c59bf7d69bb7dd7b27"],
    // R6: fractional amount (12.34) and >= $500 large-tier amount (500.00)
    [8453, "USDC", "12.34", 12_340_000n, "0xb7661eae43c10a384d80ecf07fd297e02fb6537ba0a06adc3cc6712fdfac1ea1", "0x0c67efc29890e7ea86af2923648da5bf68395267800fe3126ccdea0b21bb8f97"],
    [42161, "USDT", "500.00", 500_000_000n, "0xffa7eb7a0bfe667d34d9ec255ae257e68b4328a972200208cb2a03130ec9d0d4", "0x4df495ea40dad32b7fc0ca15f60c03578333186bc74ffeab038c81f012568b01"],
  ];
  const modelA = {
    npub: "npub1modela",
    repo: "org/model-a",
    revision: "1".repeat(40),
    manifestEventId: "2".repeat(64),
    manifestDigest: "3".repeat(64),
    btmh: "4".repeat(64),
  };
  const modelB = {
    npub: "npub1modelb",
    repo: "org/model-b",
    revision: "5".repeat(40),
    manifestEventId: "6".repeat(64),
    manifestDigest: "7".repeat(64),
    btmh: "8".repeat(64),
  };

  for (const [chainId, token, amount, amountAtomic, expSalt, expBid32] of vectors) {
    // 1. Exact Python <-> JS D1 salt & bountyIdOf parity
    const qVec = makeQuote({ chainId, token, amount, amountAtomic });
    assert.equal(qVec.salt, expSalt);
    assert.equal(qVec.bounty_id_bytes32, expBid32);
    const okVec = await donate.verifyPreparedQuote(qVec, {
      pinnedVerifiers: TEST_VERIFIERS,
      expectedSponsor: DONOR,
      expectedChainId: chainId,
      expectedToken: token,
      expectedAmount: amount,
    });
    assert.equal(okVec.salt, expSalt);

    // 2. Astra #7 attack: Model A metadata substituted into Model B's otherwise valid quote -> REJECTED!
    const quoteA = makeQuote({ chainId, token, amount, amountAtomic, ...modelA });
    const quoteB = makeQuote({ chainId, token, amount, amountAtomic, ...modelB });
    const swapped = structuredClone(quoteB);
    swapped.model = structuredClone(quoteA.model);

    await assert.rejects(
      () =>
        donate.verifyPreparedQuote(swapped, {
          pinnedVerifiers: TEST_VERIFIERS,
          expectedSponsor: DONOR,
          expectedChainId: chainId,
          expectedToken: token,
          expectedAmount: amount,
          expectedNpub: modelA.npub,
          expectedRepo: modelA.repo,
          expectedRev: modelA.revision,
          expectedManifestEventId: modelA.manifestEventId,
          expectedManifestDigest: modelA.manifestDigest,
          expectedBtmh: modelA.btmh,
        }),
      /canonical D1 immutable terms/i
    );
  }
});

test("custom golden vectors match Python, verifyPreparedQuote binds custom choice, and rejects mismatches", async () => {
  assert.deepEqual([...donate.CUSTOM_SLOTS], [1, 2, 3, 4, 5]);
  assert.deepEqual([...donate.CUSTOM_DAYS], [7, 14, 25, 50, 100]);
  assert.equal(donate.CUSTOM_MIN_PER_CHECK_CENTS, 5);
  assert.equal(donate.normalizeCustomChoice(null), null);
  assert.equal(donate.normalizeCustomChoice(undefined), null);
  assert.deepEqual(donate.normalizeCustomChoice({ slots: 3, days: 14 }), { slots: 3, days: 14 });
  for (const bad of ["3x14", {}, { slots: 6, days: 14 }, { slots: 3, days: 30 }, { slots: "3", days: 14 }, { slots: 3, days: true }]) {
    assert.throws(() => donate.normalizeCustomChoice(bad), /Invalid seeders or days selection/);
  }

  // Two custom golden vectors generated from Python commit 1 code with identical fixed inputs
  const customVectors = [
    [
      "5",
      5_000_000n,
      { slots: 1, days: 7 },
      "0x0ca982fa4bbd6dfc1c459ddbe7f341632ce790b2c9850a71577583f19ed7f0e4",
      "0xf6af8b0c5d0aca74e175137b3963b851f380335a2fa15f13a99f4762ce0f1dc1",
    ],
    [
      "10",
      10_000_000n,
      { slots: 3, days: 14 },
      "0x5558dc6b513fd3b3ab59221d7248788790080e51653bfbe157691ebe47682dfa",
      "0x57474f877cb71a5afc41b654d14a49953a5393915396d11b65c06529388e3149",
    ],
  ];
  for (const [amount, amountAtomic, custom, expSalt, expBid32] of customVectors) {
    const q = makeQuote({ chainId: 8453, token: "USDC", amount, amountAtomic, custom });
    assert.equal(q.salt, expSalt);
    assert.equal(q.bounty_id_bytes32, expBid32);
    const verified = await donate.verifyPreparedQuote(q, {
      pinnedVerifiers: TEST_VERIFIERS,
      expectedSponsor: DONOR,
      expectedChainId: 8453,
      expectedToken: "USDC",
      expectedAmount: amount,
      expectedCustom: custom,
    });
    assert.equal(verified.salt, expSalt);
    assert.equal(verified.recipe.maxSlots, custom.slots);
    assert.equal(verified.recipe.durationEpochs, custom.days * 2);
  }

  const qDefault = makeQuote({ amount: "10", amountAtomic: 10_000_000n });
  const qCustom = makeQuote({ amount: "10", amountAtomic: 10_000_000n, custom: { slots: 3, days: 14 } });
  const qOther = makeQuote({ amount: "10", amountAtomic: 10_000_000n, custom: { slots: 1, days: 7 } });

  // Selecting 3x14 rejects default quote, another valid custom pair, tampered rate, and tampered deadline
  const baseOpts = {
    pinnedVerifiers: TEST_VERIFIERS,
    expectedSponsor: DONOR,
    expectedChainId: 8453,
    expectedToken: "USDC",
    expectedAmount: "10",
    expectedCustom: { slots: 3, days: 14 },
  };
  await assert.rejects(() => donate.verifyPreparedQuote(qDefault, baseOpts), /max_slots|D11 recipe/i);
  await assert.rejects(() => donate.verifyPreparedQuote(qOther, baseOpts), /max_slots|D11 recipe/i);

  const badRate = structuredClone(qCustom);
  badRate.amount_per_epoch = "0.119046";
  await assert.rejects(() => donate.verifyPreparedQuote(badRate, baseOpts), /amount_per_epoch/i);

  const badDeadline = structuredClone(qCustom);
  badDeadline.claim_deadline = qCustom.claim_deadline + 86400;
  await assert.rejects(() => donate.verifyPreparedQuote(badDeadline, baseOpts), /claim_deadline/i);

  // With nothing selected, reject a custom quote
  await assert.rejects(
    () => donate.verifyPreparedQuote(qCustom, { ...baseOpts, expectedCustom: null }),
    /max_slots|D11 recipe/i
  );
});

test("custom params sent on first quote, re-quote, and BountyExists retry; tier-equal and default omit them; below-floor makes zero calls", async () => {
  // 1. Custom 3x14: slots and days appear on first quote, post-approval re-quote, and BountyExists retry
  const urls = [];
  const prov = createScriptedProvider({ chainId: 8453, allowance: 0n });
  let createCalls = 0;
  const origReq = prov.request.bind(prov);
  prov.request = async (req) => {
    if (req.method === "eth_sendTransaction") {
      const data = String(req.params[0].data || "").toLowerCase();
      if (data.startsWith(donate.SEL_CREATE_BOUNTY)) {
        createCalls += 1;
        if (createCalls === 1) {
          const err = new Error("execution reverted: 0x9f510843");
          err.data = "0x9f510843";
          throw err;
        }
      }
    }
    return origReq(req);
  };
  const eng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async (path) => {
      urls.push(path);
      const u = new URL("https://catalog.test" + path);
      const startAt = u.searchParams.get("start_at")
        ? Number(u.searchParams.get("start_at"))
        : 1_800_000_000;
      const slots = u.searchParams.get("slots");
      const days = u.searchParams.get("days");
      const custom = slots && days ? { slots: Number(slots), days: Number(days) } : null;
      return {
        ok: true,
        status: 200,
        json: async () => makeQuote({ amount: "10", amountAtomic: 10_000_000n, startAt, custom }),
      };
    },
  });
  const res = await eng.executeDonation({
    provider: prov,
    npub: "npub1test",
    repo: "org/model",
    chainId: 8453,
    token: "USDC",
    amount: "10",
    custom: { slots: 3, days: 14 },
    awaitCatalog: false,
  });
  assert.equal(res.quote.max_slots, 3);
  assert.equal(res.quote.duration_epochs, 28);
  assert.equal(urls.length, 3);
  for (const path of urls) {
    const sp = new URL("https://catalog.test" + path).searchParams;
    assert.equal(sp.get("slots"), "3");
    assert.equal(sp.get("days"), "14");
  }

  // 2. Below-floor choice makes zero provider or fetch calls
  let provCalls = 0;
  let fetchCalls = 0;
  const spyProv = {
    request: async () => {
      provCalls += 1;
      throw new Error("should not call provider");
    },
  };
  const spyEng = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    fetchFn: async () => {
      fetchCalls += 1;
      throw new Error("should not call fetch");
    },
  });
  await assert.rejects(
    () =>
      spyEng.executeDonation({
        provider: spyProv,
        npub: "npub1test",
        repo: "org/model",
        chainId: 8453,
        token: "USDC",
        amount: "5",
        custom: { slots: 5, days: 25 },
        awaitCatalog: false,
      }),
    /5 seeders for 25 days needs at least \$12\.50\. Increase the amount, or choose fewer seeders or days\./
  );
  assert.equal(provCalls, 0);
  assert.equal(fetchCalls, 0);

  // 3. No choice and explicit tier choice (2x25 for $10) send neither slots nor days in both fetchPreparedQuote and executeDonation
  const seenUrls = [];
  const eng2 = donate.createDonationEngine({
    pinnedVerifiers: TEST_VERIFIERS,
    storage: makeMemoryStorage(),
    sleepFn: async () => {},
    nowSecFn: () => 1_800_000_000,
    fetchFn: async (path) => {
      seenUrls.push(path);
      return {
        ok: true,
        status: 200,
        json: async () => makeQuote({ amount: "10", amountAtomic: 10_000_000n }),
      };
    },
  });
  for (const custom of [null, undefined, { slots: 2, days: 25 }]) {
    await eng2.fetchPreparedQuote({
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      sponsor: DONOR,
      custom,
    });
    const prov2 = createScriptedProvider({ chainId: 8453, allowance: 10_000_000n });
    await eng2.executeDonation({
      provider: prov2,
      npub: "npub1test",
      repo: "org/model",
      chainId: 8453,
      token: "USDC",
      amount: "10",
      custom,
      awaitCatalog: false,
    });
  }
  assert.equal(seenUrls.length, 6);
  for (const path of seenUrls) {
    const sp = new URL("https://catalog.test" + path).searchParams;
    assert.equal(sp.has("slots"), false, path);
    assert.equal(sp.has("days"), false, path);
  }
});

// --- Small DOM shim for mountDonatePanel UI tests ---
function createDomEnv({ provider = null } = {}) {
  function makeNode(tag) {
    const t = String(tag || "div").toUpperCase();
    const listeners = new Map();
    const attrs = new Map();
    const classes = new Set();
    let _value = "";
    const node = {
      tagName: t,
      nodeType: 1,
      children: [],
      parentNode: null,
      disabled: false,
      checked: false,
      open: false,
      _text: "",
      get className() {
        return Array.from(classes).join(" ");
      },
      set className(val) {
        classes.clear();
        for (const c of String(val || "").split(/\s+/)) if (c) classes.add(c);
        attrs.set("class", this.className);
      },
      classList: {
        add(...cs) {
          for (const c of cs) if (c) classes.add(c);
          attrs.set("class", Array.from(classes).join(" "));
        },
        remove(...cs) {
          for (const c of cs) classes.delete(c);
          attrs.set("class", Array.from(classes).join(" "));
        },
        contains(c) {
          return classes.has(c);
        },
      },
      get textContent() {
        if (this.children.length === 0) return this._text;
        return this._text + this.children.map((c) => c.textContent).join("");
      },
      set textContent(val) {
        this._text = String(val);
        this.children = [];
      },
      get value() {
        return _value;
      },
      set value(v) {
        _value = String(v);
        attrs.set("value", _value);
      },
      setAttribute(k, v) {
        const s = String(v);
        attrs.set(k, s);
        if (k === "class") this.className = s;
        else if (k === "value") _value = s;
        else if (k === "id") this.id = s;
        else if (k === "disabled") this.disabled = true;
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      removeAttribute(k) {
        attrs.delete(k);
        if (k === "disabled") this.disabled = false;
      },
      append(...items) {
        for (const item of items) {
          // Real Element.append converts null/undefined to string text nodes ("null"/"undefined")
          const child =
            item && typeof item === "object"
              ? item
              : { nodeType: 3, textContent: String(item), children: [], parentNode: null };
          child.parentNode = this;
          this.children.push(child);
          if (this.tagName === "SELECT" && child.tagName === "OPTION" && _value === "") {
            _value = child.value;
          }
        }
      },
      remove() {
        if (this.parentNode) {
          const i = this.parentNode.children.indexOf(this);
          if (i >= 0) this.parentNode.children.splice(i, 1);
          this.parentNode = null;
        }
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      async dispatch(type) {
        const fns = listeners.get(type) || [];
        for (const fn of fns) await fn({ target: this });
      },
      click() {
        return this.dispatch("click");
      },
    };
    return node;
  }

  function findAll(root, pred, out = []) {
    if (!root || typeof root !== "object") return out;
    if (root.nodeType === 1 && pred(root)) out.push(root);
    for (const ch of root.children || []) findAll(ch, pred, out);
    return out;
  }

  const body = makeNode("body");
  const doc = {
    body,
    createElement: makeNode,
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t), children: [], parentNode: null }),
  };
  const win = {
    ethereum: provider,
    localStorage: makeMemoryStorage(),
    addEventListener() {},
    removeEventListener() {},
    dispatchEvent() {},
  };
  return { doc, win, body, makeNode, findAll };
}

function makeModelDetail({ includeCustom = true, customOverride = undefined } = {}) {
  const recipe = {
    min_usd: 5,
    large_confirm_usd: 500,
    epoch_hours: 12,
    grace_days: 14,
    k_blocks: 4,
    tiers: [
      { min_usd: 5, max_usd_exclusive: 25, max_slots: 2, duration_epochs: 50, duration_days: 25 },
      { min_usd: 25, max_usd_exclusive: 100, max_slots: 5, duration_epochs: 50, duration_days: 25 },
      { min_usd: 100, max_usd_exclusive: null, max_slots: 5, duration_epochs: 100, duration_days: 50 },
    ],
  };
  if (includeCustom) {
    recipe.custom =
      customOverride !== undefined
        ? customOverride
        : { slots: [1, 2, 3, 4, 5], days: [7, 14, 25, 50, 100], min_per_check_cents: 5 };
  }
  return {
    npub: "npub1test",
    repo: "org/model",
    revision: "d".repeat(40),
    manifest_event_id: "e".repeat(64),
    manifest_digest: "b".repeat(64),
    btmh: "f".repeat(64),
    donations: {
      enabled: true,
      eligible: true,
      publisher_npub: "npub1pubtest",
      publisher_pubkey: "a".repeat(64),
      chains: [
        {
          chain_id: 8453,
          chain_name: "Base",
          token_symbol: "USDC",
          token_decimals: 6,
        },
      ],
      recipe,
    },
  };
}

test("mountDonatePanel: Customize states, copy, floor recovery, timeout unlock, large-confirm date, and absent custom", async () => {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevDateNow = Date.now;
  // Pin date to 2026-12-22T00:00:00Z (1797897600) -> +28d=2027-01-19, +64d=2027-02-24, +114d=2027-04-15
  const fixedNowMs = Date.UTC(2026, 11, 22, 0, 0, 0);
  Date.now = () => fixedNowMs;

  try {
    // 1. Standard panel with Customize
    const prov = createScriptedProvider({ chainId: 8453, allowance: 10_000_000n });
    const env = createDomEnv({ provider: prov });
    globalThis.document = env.doc;
    globalThis.window = env.win;

    const reqUrls = [];
    const customEngine = donate.createDonationEngine({
      pinnedVerifiers: TEST_VERIFIERS,
      storage: makeMemoryStorage(),
      sleepFn: async () => {},
      catalogPollTimeoutMs: -1,
      nowSecFn: () => 1_800_000_000,
      fetchFn: async (path) => {
        if (path.startsWith("/api/v1/donations/prepare?")) {
          reqUrls.push(path);
          const u = new URL("https://catalog.test" + path);
          const amt = u.searchParams.get("amount") || "10";
          const parsed = donate.parseWholeCentsToAtomic(amt, 6);
          const s = u.searchParams.get("slots");
          const d = u.searchParams.get("days");
          const custom = s && d ? { slots: Number(s), days: Number(d) } : null;
          return {
            ok: true,
            status: 200,
            json: async () => makeQuote({ amount: amt, amountAtomic: parsed.amountAtomic, custom }),
          };
        }
        return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
      },
    });

    const host = env.makeNode("div");
    donate.mountDonatePanel(host, makeModelDetail(), { engine: customEngine });

    const details = env.findAll(host, (n) => n.tagName === "DETAILS")[0];
    const summary = env.findAll(details, (n) => n.tagName === "SUMMARY")[0];
    const slotsSel = env.findAll(host, (n) => n.id === "donate-custom-slots")[0];
    const daysSel = env.findAll(host, (n) => n.id === "donate-custom-days")[0];
    const errBox = env.findAll(host, (n) => n.id === "donate-custom-error")[0];
    const preview = env.findAll(host, (n) => n.classList.contains("donate-preview"))[0];
    const amountInput = env.findAll(host, (n) => n.classList.contains("donate-amount-input"))[0];
    const donateBtn = env.findAll(host, (n) => n.tagName === "BUTTON" && n.classList.contains("btn-amber"))[0];
    const resetBtn = env.findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Use recommended settings")[0];

    // Collapsed initially; opening changes neither preview nor request
    assert.equal(details.open, false);
    assert.equal(summary.textContent, "Customize");
    assert.equal(slotsSel.value, "2");
    assert.equal(daysSel.value, "25");
    assert.equal(slotsSel.getAttribute("aria-describedby"), "donate-custom-error");
    assert.equal(daysSel.getAttribute("aria-describedby"), "donate-custom-error");
    const defaultPreviewBefore = preview.textContent;
    assert.equal(
      defaultPreviewBefore,
      "Pays up to 2 seeders for 25 days, checked twice a day, on Base (USDC). After about 2027-01-30, only your wallet can reclaim any unspent funds. You'll need to confirm the transaction."
    );
    details.open = true;
    assert.equal(preview.textContent, defaultPreviewBefore);
    await donateBtn.click();
    assert.equal(reqUrls.length, 1);
    const openSp = new URL("https://catalog.test" + reqUrls[0]).searchParams;
    assert.equal(openSp.has("slots"), false);
    assert.equal(openSp.has("days"), false);

    // Tier values follow amount until edited
    amountInput.value = "25";
    await amountInput.dispatch("input");
    assert.equal(slotsSel.value, "5");
    assert.equal(daysSel.value, "25");
    amountInput.value = "100";
    await amountInput.dispatch("input");
    assert.equal(slotsSel.value, "5");
    assert.equal(daysSel.value, "50");

    // Edit selects -> stay fixed when amount changes
    amountInput.value = "10";
    await amountInput.dispatch("input");
    assert.equal(slotsSel.value, "2");
    assert.equal(daysSel.value, "25");
    slotsSel.value = "3";
    await slotsSel.dispatch("change");
    daysSel.value = "14";
    await daysSel.dispatch("change");
    assert.equal(summary.textContent, "Customize: 3 seeders, 14 days");
    assert.equal(
      preview.textContent,
      "Pays up to 3 seeders for 14 days · $0.119 per seeder per check. Checked twice a day on Base (USDC). After about 2027-01-19, only your wallet can reclaim any unspent funds. You'll need to confirm the transaction."
    );
    assert.equal(errBox.textContent, "");
    assert.equal(donateBtn.disabled, false);

    // Closing details keeps the choice and summary shows it
    details.open = false;
    assert.equal(summary.textContent, "Customize: 3 seeders, 14 days");
    assert.equal(slotsSel.value, "3");
    assert.equal(daysSel.value, "14");

    // Singular "1 seeder" in summary and preview
    amountInput.value = "5";
    await amountInput.dispatch("input");
    assert.equal(slotsSel.value, "3");
    assert.equal(daysSel.value, "14");
    slotsSel.value = "1";
    await slotsSel.dispatch("change");
    daysSel.value = "7";
    await daysSel.dispatch("change");
    assert.equal(summary.textContent, "Customize: 1 seeder, 7 days");
    assert.equal(
      preview.textContent,
      "Pays up to 1 seeder for 7 days · $0.3571 per seeder per check. Checked twice a day on Base (USDC). After about 2027-01-12, only your wallet can reclaim any unspent funds. You'll need to confirm the transaction."
    );

    // Reset restores following tier
    await resetBtn.click();
    assert.equal(summary.textContent, "Customize");
    assert.equal(slotsSel.value, "2");
    assert.equal(daysSel.value, "25");
    amountInput.value = "25";
    await amountInput.dispatch("input");
    assert.equal(slotsSel.value, "5");
    assert.equal(daysSel.value, "25");

    // Below-floor at $5 with 5 seeders and 25 days -> clear / "1" -> "15"
    amountInput.value = "5";
    await amountInput.dispatch("input");
    slotsSel.value = "5";
    await slotsSel.dispatch("change");
    daysSel.value = "25";
    await daysSel.dispatch("change");
    assert.equal(
      errBox.textContent,
      "5 seeders for 25 days needs at least $12.50. Increase the amount, or choose fewer seeders or days."
    );
    assert.equal(slotsSel.getAttribute("aria-invalid"), "true");
    assert.equal(daysSel.getAttribute("aria-invalid"), "true");
    assert.equal(preview.classList.contains("hidden"), true);
    assert.equal(donateBtn.disabled, true);

    // Singular floor text: 1 seeder x 100 days at $5
    slotsSel.value = "1";
    await slotsSel.dispatch("change");
    daysSel.value = "100";
    await daysSel.dispatch("change");
    assert.equal(
      errBox.textContent,
      "1 seeder for 100 days needs at least $10.00. Increase the amount, or choose fewer seeders or days."
    );
    assert.equal(donateBtn.disabled, true);

    // Back to 5x25 at $5, then clear amount -> floor cleared, $5 minimum shown, Donate enabled
    slotsSel.value = "5";
    await slotsSel.dispatch("change");
    daysSel.value = "25";
    await daysSel.dispatch("change");
    assert.equal(donateBtn.disabled, true);

    for (const badAmt of ["", "1"]) {
      amountInput.value = badAmt;
      await amountInput.dispatch("input");
      assert.equal(errBox.textContent, "");
      assert.equal(slotsSel.getAttribute("aria-invalid"), null);
      assert.equal(daysSel.getAttribute("aria-invalid"), null);
      assert.equal(preview.classList.contains("hidden"), false);
      assert.equal(preview.textContent, "Minimum donation is $5.00 (whole cents).");
      assert.equal(donateBtn.disabled, false);

      // Re-enter $5 below-floor before testing next invalid input
      amountInput.value = "5";
      await amountInput.dispatch("input");
      assert.equal(donateBtn.disabled, true);
    }

    // Typing "15" restores custom preview and enables Donate
    amountInput.value = "15";
    await amountInput.dispatch("input");
    assert.equal(errBox.textContent, "");
    assert.equal(slotsSel.getAttribute("aria-invalid"), null);
    assert.equal(daysSel.getAttribute("aria-invalid"), null);
    assert.equal(preview.classList.contains("hidden"), false);
    assert.equal(donateBtn.disabled, false);
    assert.ok(preview.textContent.startsWith("Pays up to 5 seeders for 25 days · $0.06 per seeder per check."));

    // 2. Confirmation timeout keeps Donate locked; changing an input unlocks it
    const timeoutProv = createScriptedProvider({ chainId: 8453, allowance: 10_000_000n });
    const origTReq = timeoutProv.request.bind(timeoutProv);
    timeoutProv.request = async (req) => {
      if (req.method === "eth_call" && String(req.params[0].data || "").startsWith(donate.SEL_GET_BOUNTY)) {
        // Never confirm on-chain so pollFundedOnChain times out immediately
        return encodeGetBountyReturn({
          sponsor: "0x0000000000000000000000000000000000000000",
          claimDeadline: 0,
          threshold: 0,
          token: "0x0000000000000000000000000000000000000000",
          deposited: 0n,
          remaining: 0n,
          verifiers: [],
        });
      }
      return origTReq(req);
    };
    const envT = createDomEnv({ provider: timeoutProv });
    globalThis.document = envT.doc;
    globalThis.window = envT.win;
    const timeoutEngine = donate.createDonationEngine({
      pinnedVerifiers: TEST_VERIFIERS,
      storage: makeMemoryStorage(),
      sleepFn: async () => {},
      pollIntervalMs: 1,
      pollTimeoutMs: -1,
      nowSecFn: () => 1_800_000_000,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => makeQuote({ amount: "10", amountAtomic: 10_000_000n }),
      }),
    });
    const hostT = envT.makeNode("div");
    donate.mountDonatePanel(hostT, makeModelDetail(), { engine: timeoutEngine });
    const btnT = envT.findAll(hostT, (n) => n.tagName === "BUTTON" && n.classList.contains("btn-amber"))[0];
    const amtT = envT.findAll(hostT, (n) => n.classList.contains("donate-amount-input"))[0];
    const slotsT = envT.findAll(hostT, (n) => n.id === "donate-custom-slots")[0];
    const daysT = envT.findAll(hostT, (n) => n.id === "donate-custom-days")[0];
    const resetT = envT.findAll(hostT, (n) => n.tagName === "BUTTON" && n.textContent === "Use recommended settings")[0];
    const sumT = envT.findAll(hostT, (n) => n.tagName === "SUMMARY")[0];
    const clickTP = btnT.click();
    assert.deepEqual([btnT, amtT, slotsT, daysT, resetT].map((n) => n.disabled), [true, true, true, true, true]);
    amtT.value = "25"; // mutating during wallet discovery must not affect the pre-await capture
    await clickTP;
    assert.deepEqual([amtT, slotsT, daysT, resetT].map((n) => n.disabled), [false, false, false, false]);
    assert.equal(btnT.disabled, true);
    assert.equal(btnT.textContent, "Donation Pending Confirmation");
    await resetT.click();
    assert.equal(btnT.disabled, true);
    amtT.value = "12";
    await amtT.dispatch("input");
    assert.equal(btnT.disabled, false);
    assert.equal(btnT.textContent, "Connect Wallet & Donate");
    slotsT.value = "3";
    await slotsT.dispatch("change");
    amtT.value = "";
    await amtT.dispatch("input");
    await resetT.click();
    assert.equal(sumT.textContent, "Customize");

    // 3. Large-donation dialog date: $500 default -> +64 days (2027-02-24); $500 custom 100 days -> +114 days (2027-04-15)
    const envL = createDomEnv({ provider: createScriptedProvider({ chainId: 8453 }) });
    globalThis.document = envL.doc;
    globalThis.window = envL.win;
    const hostL = envL.makeNode("div");
    donate.mountDonatePanel(hostL, makeModelDetail(), { engine: customEngine });
    const amtL = envL.findAll(hostL, (n) => n.classList.contains("donate-amount-input"))[0];
    const btnL = envL.findAll(hostL, (n) => n.tagName === "BUTTON" && n.classList.contains("btn-amber"))[0];
    const daysL = envL.findAll(hostL, (n) => n.id === "donate-custom-days")[0];

    amtL.value = "500";
    await amtL.dispatch("input");
    const clickDefP = btnL.click();
    await new Promise((r) => setTimeout(r, 150));
    const modalDef = envL.findAll(envL.body, (n) => n.classList.contains("donate-modal-backdrop"))[0];
    assert.ok(modalDef, "expected default $500 confirmation dialog");
    assert.ok(modalDef.textContent.includes("after 2027-02-24."), modalDef.textContent);
    const cancelDef = envL.findAll(modalDef, (n) => n.tagName === "BUTTON" && n.textContent === "Cancel")[0];
    await cancelDef.click();
    await clickDefP;

    daysL.value = "100";
    await daysL.dispatch("change");
    const click100P = btnL.click();
    await new Promise((r) => setTimeout(r, 20));
    const modal100 = envL.findAll(envL.body, (n) => n.classList.contains("donate-modal-backdrop"))[0];
    assert.ok(modal100, "expected custom 100d $500 confirmation dialog");
    assert.ok(modal100.textContent.includes("after 2027-04-15."), modal100.textContent);
    const cancel100 = envL.findAll(modal100, (n) => n.tagName === "BUTTON" && n.textContent === "Cancel")[0];
    await cancel100.click();
    await click100P;

    // 4. Absent recipe.custom (and incomplete recipe.custom) renders no Customize panel and never renders literal "null"
    for (const det of [
      makeModelDetail({ includeCustom: false }),
      makeModelDetail({ includeCustom: true, customOverride: { slots: [1, 3], days: [7, 14] } }),
    ]) {
      const envN = createDomEnv();
      globalThis.document = envN.doc;
      globalThis.window = envN.win;
      const hostN = envN.makeNode("div");
      donate.mountDonatePanel(hostN, det, { engine: customEngine });
      await new Promise((r) => setTimeout(r, 140));
      assert.equal(envN.findAll(hostN, (n) => n.tagName === "DETAILS").length, 0);
      assert.equal(hostN.textContent.includes("null"), false, hostN.textContent);
    }
  } finally {
    Date.now = prevDateNow;
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});
