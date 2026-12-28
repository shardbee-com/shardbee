import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { createDomEnv } from "./js_dom_env.mjs";

const require = createRequire(import.meta.url);
const donate = require("../src/shardbee/catalog/static/donate.js");
const claim = require("../src/shardbee/catalog/static/claim.js");

const SEEDER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const PAYER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const OTHER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const ESCROW = donate.CANONICAL_ESCROW_CONTRACT;
const POLY_USDT = donate.PINNED_CHAINS[137].tokens.USDT.address;
const BASE_USDC = donate.PINNED_CHAINS[8453].tokens.USDC.address;
const BID32 = "0x" + "ab".repeat(32);
const TX_HASH = "0x" + "cc".repeat(32);
const MIDDAY_DL = 1790000000; // 2026-09-21 14:13:20 UTC

function pad64(v) {
  return BigInt(v).toString(16).padStart(64, "0");
}
function padAddr(a) {
  return "000000000000000000000000" + a.toLowerCase().slice(2);
}
function buildCalldata({ bid32 = BID32, seeder = SEEDER, amount = 50000n, offset = 0x80n, sel = claim.SEL_CLAIM } = {}) {
  return sel + bid32.slice(2).toLowerCase() + padAddr(seeder) + pad64(amount) + pad64(offset) + pad64(0);
}
function encodeGetBounty({ sponsor = PAYER, claimDeadline = MIDDAY_DL, threshold = 2, token = POLY_USDT, deposited = 1000000n, remaining = 500000n, verifiers = [OTHER] } = {}) {
  return (
    "0x" + padAddr(sponsor) + pad64(claimDeadline) + pad64(threshold) + padAddr(token) +
    pad64(deposited) + pad64(remaining) + pad64(224) + pad64(verifiers.length) + verifiers.map(padAddr).join("")
  );
}
function makeItem(overrides = {}) {
  const seeder = overrides._seeder || SEEDER;
  const amount = overrides._amount ?? 50000n;
  const chainId = overrides.chain_id ?? 137;
  const chain = donate.PINNED_CHAINS[chainId] || donate.PINNED_CHAINS[137];
  const tokSym = overrides.token_symbol ?? (chainId === 8453 ? "USDC" : "USDT");
  const tokObj = chain.tokens[tokSym] || Object.values(chain.tokens)[0];
  const bid32 = overrides.bounty_id_bytes32 ?? BID32;
  return {
    bounty_id: "1".repeat(32),
    bounty_id_bytes32: bid32,
    repo: "org/model",
    model_npub: null,
    status: "active",
    claim_deadline: MIDDAY_DL,
    chain_id: chainId,
    chain_name: chain.name,
    chain_short_name: chain.shortName,
    explorer_url: "https://polygonscan.example",
    contract: ESCROW,
    token: tokObj.address,
    token_symbol: tokObj.symbol,
    token_decimals: tokObj.decimals,
    threshold: 2,
    verifier_count: 3,
    public_verifier: true,
    milestone: { cumulative_atomic: amount.toString(), cumulative: donate.formatUnits(amount, tokObj.decimals), through_epoch: 0, verifiers: [], signatures: [] },
    calldata: buildCalldata({ bid32, seeder, amount }),
    ...overrides,
  };
}

function makeMockProvider(opts = {}) {
  const listeners = new Map();
  const st = {
    chainId: opts.chainId ?? 137,
    account: (opts.account ?? SEEDER).toLowerCase(),
    claimed: opts.claimed ?? 0n,
    bounty: opts.bounty ?? { sponsor: PAYER, claimDeadline: MIDDAY_DL, threshold: 2, token: POLY_USDT, deposited: 1000000n, remaining: 500000n },
    blockTs: opts.blockTs ?? MIDDAY_DL - 10,
    balanceByChain: opts.balanceByChain ?? { 137: 10n ** 15n, 8453: 10n ** 15n },
    codeByChain: opts.codeByChain ?? {},
    failRead: opts.failRead ?? false,
    failSim: opts.failSim ?? false,
    switchError: opts.switchError ?? null,
    switchIgnored: opts.switchIgnored ?? false,
    sendError: opts.sendError ?? null,
    txHash: opts.txHash ?? TX_HASH,
    receipt: opts.receipt ?? null,
    simTxs: [],
    sentTxs: [],
    switchCalls: [],
    onCall: opts.onCall ?? null,
    onSend: opts.onSend ?? null,
  };
  const prov = {
    state: st,
    listeners,
    on(ev, fn) {
      if (!listeners.has(ev)) listeners.set(ev, new Set());
      listeners.get(ev).add(fn);
    },
    removeListener(ev, fn) {
      if (listeners.has(ev)) listeners.get(ev).delete(fn);
    },
    emit(ev, val) {
      for (const fn of listeners.get(ev) || []) fn(val);
    },
    async request({ method, params = [] }) {
      if (method === "eth_requestAccounts" || method === "eth_accounts") return st.account ? [st.account] : [];
      if (method === "eth_chainId") return "0x" + st.chainId.toString(16);
      if (method === "wallet_switchEthereumChain") {
        st.switchCalls.push(params[0].chainId);
        if (st.switchError) throw st.switchError;
        if (!st.switchIgnored) st.chainId = parseInt(params[0].chainId, 16);
        return null;
      }
      if (method === "eth_getBalance") {
        const b = st.balanceByChain[st.chainId];
        return "0x" + (b !== undefined ? b : 0n).toString(16);
      }
      if (method === "eth_getCode") return st.codeByChain[st.chainId] || "0x";
      if (method === "eth_getBlockByNumber") {
        if (st.failRead) throw new Error("rpc fail");
        return { timestamp: "0x" + st.blockTs.toString(16) };
      }
      if (method === "eth_getTransactionReceipt") return typeof st.receipt === "function" ? st.receipt(params[0]) : st.receipt;
      if (method === "eth_call") {
        const tx = params[0];
        const sel = tx.data.slice(0, 10).toLowerCase();
        if (sel === claim.SEL_CLAIMED) {
          if (st.failRead) throw new Error("read fail");
          const cur = typeof st.claimed === "function" ? st.claimed() : st.claimed;
          return "0x" + pad64(cur);
        }
        if (sel === donate.SEL_GET_BOUNTY) {
          if (st.failRead) throw new Error("read fail");
          return encodeGetBounty(st.bounty);
        }
        if (sel === claim.SEL_CLAIM) {
          st.simTxs.push({ from: tx.from, to: tx.to, data: tx.data, value: tx.value });
          if (st.onCall) await st.onCall(tx, st);
          if (st.failSim) throw new Error("execution reverted");
          return "0x";
        }
      }
      if (method === "eth_sendTransaction") {
        const tx = params[0];
        st.sentTxs.push({ from: tx.from, to: tx.to, data: tx.data, value: tx.value });
        if (st.sendError) throw st.sendError;
        if (st.onSend) return await st.onSend(tx, st);
        return st.txHash;
      }
      throw new Error("Unexpected RPC method: " + method);
    },
  };
  return prov;
}

async function flush(ms = 10) {
  for (let i = 0; i < 6; i++) await new Promise((r) => setTimeout(r, ms));
}

function withDom(provider, fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const env = createDomEnv({ provider });
  globalThis.document = env.doc;
  globalThis.window = env.win;
  return Promise.resolve()
    .then(() => fn(env))
    .finally(() => {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
    });
}

function assertNoNullText(node) {
  const txt = node.textContent;
  assert.doesNotMatch(txt, /\bnull\b|\bundefined\b/, "Unexpected null/undefined in UI text: " + txt);
}

test("address validation accepts lower/upper/checksummed and rejects bad checksum, zero, escrow, malformed", () => {
  assert.equal(claim.validatePayoutAddress(SEEDER).ok, true);
  assert.equal(claim.validatePayoutAddress(SEEDER.toLowerCase()).address, SEEDER);
  assert.equal(claim.validatePayoutAddress("0x" + SEEDER.slice(2).toUpperCase()).address, SEEDER);
  const badChk = SEEDER.slice(0, -2) + "c" + SEEDER.slice(-1);
  assert.equal(claim.validatePayoutAddress(badChk).error, "This address may have a typo. Check it, or paste it again from your wallet.");
  assert.equal(claim.validatePayoutAddress("0x1234").error, "Enter a full address: 0x followed by 40 characters.");
  assert.equal(claim.validatePayoutAddress(donate.ZERO_ADDRESS).error, "This address can't receive claims. Enter the seeder's payout address.");
  assert.equal(claim.validatePayoutAddress(ESCROW).error, "This address can't receive claims. Enter the seeder's payout address.");
});

test("parseClaimRow validates contract, chain, token, decimals, bytes32, deadline, threshold, selector, seeder, amount, offset", () => {
  const okRow = claim.parseClaimRow(makeItem(), SEEDER);
  assert.equal(okRow.seeder, SEEDER);
  assert.equal(okRow.cumulativeAtomic, 50000n);
  assert.equal(okRow.cumulativeFormatted, "0.05");

  // Accepts checksummed API addresses against lowercase calldata words
  const chkRow = claim.parseClaimRow(makeItem({ contract: ESCROW, token: POLY_USDT }), SEEDER.toLowerCase());
  assert.equal(chkRow.seeder, SEEDER);

  const badCases = [
    ["contract", makeItem({ contract: OTHER })],
    ["chain", makeItem({ chain_id: 99999 })],
    ["token", makeItem({ token: BASE_USDC })], // Base USDC on Polygon
    ["decimals", makeItem({ token_decimals: 18 })],
    ["bytes32", makeItem({ bounty_id_bytes32: "0x1234" })],
    ["deadline", makeItem({ claim_deadline: 0 })],
    ["threshold", makeItem({ threshold: 8 })],
    ["selector", makeItem({ calldata: buildCalldata({ sel: "0xdeadbeef" }) })],
    ["seeder", makeItem({ calldata: buildCalldata({ seeder: OTHER }) })],
    ["amount", makeItem({ calldata: buildCalldata({ amount: 99999n }) })],
    ["offset", makeItem({ calldata: buildCalldata({ offset: 0x60n }) })],
  ];
  for (const [label, item] of badCases) {
    assert.throws(() => claim.parseClaimRow(item, SEEDER), Error, "should reject " + label);
  }
});

test("classifyClaim covers every result and midday deadline equality vs +1s", () => {
  const row = claim.parseClaimRow(makeItem({ claim_deadline: MIDDAY_DL }), SEEDER);
  assert.equal(claim.fmtUtcDateTime(MIDDAY_DL), "2026-09-21 14:13:20");
  const baseOnChain = { exists: true, token: POLY_USDT.toLowerCase(), claimDeadline: MIDDAY_DL, threshold: 2, remaining: 500000n };

  assert.equal(claim.classifyClaim(row, { claimed: 0n, onChain: { ...baseOnChain, exists: false }, chainNow: MIDDAY_DL }), "mismatch");
  assert.equal(claim.classifyClaim(row, { claimed: 0n, onChain: { ...baseOnChain, token: BASE_USDC.toLowerCase() }, chainNow: MIDDAY_DL }), "mismatch");
  assert.equal(claim.classifyClaim(row, { claimed: 0n, onChain: { ...baseOnChain, claimDeadline: MIDDAY_DL + 1 }, chainNow: MIDDAY_DL }), "mismatch");
  assert.equal(claim.classifyClaim(row, { claimed: 0n, onChain: { ...baseOnChain, threshold: 3 }, chainNow: MIDDAY_DL }), "mismatch");
  assert.equal(claim.classifyClaim(row, { claimed: 50000n, onChain: baseOnChain, chainNow: MIDDAY_DL + 50 }), "claimed");
  assert.equal(claim.classifyClaim(row, { claimed: 0n, onChain: baseOnChain, chainNow: MIDDAY_DL }), "ready");
  assert.equal(claim.classifyClaim(row, { claimed: 0n, onChain: baseOnChain, chainNow: MIDDAY_DL + 1 }), "expired");
  assert.equal(claim.classifyClaim(row, { claimed: 0n, onChain: { ...baseOnChain, remaining: 49999n }, chainNow: MIDDAY_DL }), "underfunded");
});

test("connect prefills, manual edit survives connect, Use my wallet resets, paying-for-other copy, stale response dropped", async () => {
  const prov = makeMockProvider({ account: PAYER, chainId: 137 });
  const resolvers = [];
  const fetchedAddrs = [];
  const eng = claim.createClaimEngine({
    sleepFn: async () => {},
    fetchFn: (url) => {
      fetchedAddrs.push(url);
      return new Promise((resolve) => resolvers.push({ url, resolve }));
    },
  });

  await withDom(prov, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: eng, pendingClaims: new Map() });
    const input = findAll(host, (n) => n.tagName === "INPUT")[0];
    const checkBtn = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Check")[0];
    const connectBtn = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0];
    const useWalletBtn = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Use my wallet")[0];

    // 1. Type SEEDER before connecting -> Check starts lookup 1
    input.value = SEEDER;
    await input.dispatch("input");
    await checkBtn.click();
    assert.equal(resolvers.length, 1);

    // 2. Immediately change to OTHER -> Check starts lookup 2; resolve stale lookup 1 AFTER lookup 2
    input.value = OTHER;
    await input.dispatch("input");
    await checkBtn.click();
    assert.equal(resolvers.length, 2);

    resolvers[1].resolve({ ok: true, status: 200, json: async () => ({ items: [makeItem({ _seeder: OTHER, repo: "org/new" })], total: 1, expired_count: 0, vouchers_syncing: false }) });
    await flush();
    assert.match(host.textContent, /org\/new/);

    // Stale lookup 1 resolves late -> MUST BE IGNORED
    resolvers[0].resolve({ ok: true, status: 200, json: async () => ({ items: [makeItem({ _seeder: SEEDER, repo: "org/stale" })], total: 1, expired_count: 0, vouchers_syncing: false }) });
    await flush();
    assert.doesNotMatch(host.textContent, /org\/stale/);
    assert.match(host.textContent, /org\/new/);

    // 3. Connect wallet (PAYER): manually edited address OTHER survives connecting!
    await connectBtn.click();
    await flush();
    assert.equal(input.value, OTHER);
    assert.match(host.textContent, new RegExp("Paying for another seeder: the escrow sends the money to " + OTHER + "; your wallet only pays the network fee\\."));
    assert.equal(prov.state.switchCalls.length, 0); // never switches on load!
    assert.match(host.textContent, /Claim by 2026-09-21 14:13:20 UTC/);

    // Verify claiming for OTHER sends from PAYER while calldata word 1 still names OTHER
    prov.state.onSend = async (_tx, st) => { st.claimed = 50000n; return TX_HASH; };
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Claim 0.05 USDT")[0].click();
    await flush();
    assert.equal(prov.state.sentTxs.length, 1);
    assert.equal(prov.state.sentTxs[0].from, PAYER.toLowerCase());
    assert.equal(donate.readStrictAddrWord(prov.state.sentTxs[0].data.slice(10), 1), OTHER.toLowerCase());
    assert.match(host.textContent, new RegExp("Claimed\\. The escrow sent the money to " + OTHER + "\\."));
    prov.state.onSend = null;
    prov.state.claimed = 0n;

    // 4. Use my wallet resets to PAYER and looks up PAYER
    await useWalletBtn.click();
    assert.equal(input.value, PAYER);
    resolvers[2].resolve({ ok: true, status: 200, json: async () => ({ items: [], total: 0, expired_count: 0, vouchers_syncing: false }) });
    await flush();
    assert.doesNotMatch(host.textContent, /Paying for another seeder/);
    assertNoNullText(host);

    // 5. Connect on fresh page prefills automatically
    destroy();
    const host2 = makeNode("div");
    const destroy2 = claim.mountClaimPage(host2, { mode: "live", engine: eng, pendingClaims: new Map() });
    const connect2 = findAll(host2, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0];
    const input2 = findAll(host2, (n) => n.tagName === "INPUT")[0];
    await connect2.click();
    assert.equal(input2.value, PAYER);
    resolvers[3].resolve({ ok: true, status: 200, json: async () => ({ items: [], total: 0, expired_count: 0, vouchers_syncing: false }) });
    await flush();
    assertNoNullText(host2);
    destroy2();
  });
});

test("on-chain token/deadline/threshold mismatch, already claimed, expired, underfunded block send", async () => {
  const cases = [
    ["token mismatch", { token: BASE_USDC }, 0n, MIDDAY_DL - 5, /payment contract doesn't match its offer/],
    ["deadline mismatch", { claimDeadline: MIDDAY_DL + 60 }, 0n, MIDDAY_DL - 5, /payment contract doesn't match its offer/],
    ["threshold mismatch", { threshold: 3 }, 0n, MIDDAY_DL - 5, /payment contract doesn't match its offer/],
    ["already claimed", {}, 50000n, MIDDAY_DL - 5, /Claimed\. Nothing new to claim yet\./],
    ["expired", {}, 0n, MIDDAY_DL + 1, /deadline has passed/],
    ["underfunded", { remaining: 1000n }, 0n, MIDDAY_DL - 5, /doesn't have enough funds left/],
  ];
  for (const [label, bOv, claimed, blockTs, errRe] of cases) {
    const prov = makeMockProvider({
      chainId: 137,
      account: SEEDER,
      claimed,
      blockTs,
      bounty: { sponsor: PAYER, claimDeadline: MIDDAY_DL, threshold: 2, token: POLY_USDT, deposited: 1000000n, remaining: 500000n, ...bOv },
    });
    const eng = claim.createClaimEngine({
      sleepFn: async () => {},
      fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ items: [makeItem()], total: 1, expired_count: 0, vouchers_syncing: false }) }),
    });
    await withDom(prov, async ({ body, makeNode, findAll }) => {
      const host = makeNode("div");
      body.append(host);
      const destroy = claim.mountClaimPage(host, { mode: "live", engine: eng, pendingClaims: new Map() });
      await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
      await flush();
      assert.match(host.textContent, errRe, label);
      const claimBtns = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent.startsWith("Claim "));
      assert.equal(claimBtns.length, 0, label + " should disable/omit Claim button");
      if (label !== "already claimed") {
        assert.doesNotMatch(host.textContent, /Claimable now/, label + " must not show Claimable now");
      }
      assert.equal(prov.state.sentTxs.length, 0, label + " must send zero txs");
      assertNoNullText(host);
      destroy();
    });
  }
});

test("runClaim directly enforces token/deadline/threshold mismatch, expired, underfunded and passes mutable tx copy", async () => {
  const row = claim.parseClaimRow(makeItem(), SEEDER);
  const eng = claim.createClaimEngine({ sleepFn: async () => {}, pollIntervalMs: 1, pollTimeoutMs: 5 });
  const directCases = [
    ["token mismatch", { token: BASE_USDC }, MIDDAY_DL - 5, "mismatch"],
    ["deadline mismatch", { claimDeadline: MIDDAY_DL + 60 }, MIDDAY_DL - 5, "mismatch"],
    ["threshold mismatch", { threshold: 3 }, MIDDAY_DL - 5, "mismatch"],
    ["expired", {}, MIDDAY_DL + 1, "expired"],
    ["underfunded", { remaining: 1000n }, MIDDAY_DL - 5, "underfunded"],
  ];
  for (const [label, bOv, blockTs, wantStatus] of directCases) {
    const prov = makeMockProvider({
      chainId: 137,
      account: PAYER,
      blockTs,
      bounty: { sponsor: PAYER, claimDeadline: MIDDAY_DL, threshold: 2, token: POLY_USDT, deposited: 1000000n, remaining: 500000n, ...bOv },
    });
    const res = await eng.runClaim({ provider: prov, account: PAYER, row });
    assert.equal(res.status, wantStatus, label);
    assert.equal(prov.state.sentTxs.length, 0, label + " must make zero eth_sendTransaction calls");
  }

  // Provider mutating tx params[0] in-place must not crash strict-mode execution
  const pMut = makeMockProvider({
    chainId: 137,
    account: PAYER,
    onCall: (tx) => { tx.gas = "0x5208"; },
    onSend: async (tx, st) => { tx.gas = "0x5208"; st.claimed = 50000n; return TX_HASH; },
  });
  const rMut = await eng.runClaim({ provider: pMut, account: PAYER, row });
  assert.equal(rMut.status, "confirmed");
  assert.equal(pMut.state.sentTxs.length, 1);
});

test("zero gas EOA blocked, zero gas smart-account on target chain allowed, code only on connection-time chain blocked", async () => {
  const row = claim.parseClaimRow(makeItem({ chain_id: 137 }), SEEDER);
  const eng = claim.createClaimEngine({ sleepFn: async () => {}, pollIntervalMs: 1, pollTimeoutMs: 5 });

  // 1. Zero gas EOA -> no_gas, 0 sends
  const pEoa = makeMockProvider({ chainId: 137, account: PAYER, balanceByChain: { 137: 0n }, codeByChain: { 137: "0x" } });
  const r1 = await eng.runClaim({ provider: pEoa, account: PAYER, row });
  assert.equal(r1.status, "no_gas");
  assert.equal(pEoa.state.sentTxs.length, 0);

  // 2. Zero gas with code on target chain 137 -> proceeds and simulates/sends identical tx
  const pSmart = makeMockProvider({
    chainId: 137, account: PAYER, balanceByChain: { 137: 0n }, codeByChain: { 137: "0x60016000" },
    onSend: async (_tx, st) => { st.claimed = 50000n; return TX_HASH; },
  });
  const r2 = await eng.runClaim({ provider: pSmart, account: PAYER, row });
  assert.equal(r2.status, "confirmed");
  assert.equal(pSmart.state.sentTxs.length, 1);
  assert.deepEqual(pSmart.state.simTxs[0], pSmart.state.sentTxs[0]);

  // 3. Connected on Base 8453 (has code), target Polygon 137 (no code, 0 POL) -> no_gas, 0 sends!
  const pWrongChainCode = makeMockProvider({
    chainId: 8453, account: PAYER, balanceByChain: { 8453: 10n ** 15n, 137: 0n }, codeByChain: { 8453: "0x60016000", 137: "0x" },
  });
  const r3 = await eng.runClaim({ provider: pWrongChainCode, account: PAYER, row });
  assert.equal(r3.status, "no_gas");
  assert.equal(pWrongChainCode.state.sentTxs.length, 0);
});

test("failed simulation, account drift, chain drift, 4001 rejection, reverted unpaid vs paid, timeout & reopen", async () => {
  const row = claim.parseClaimRow(makeItem(), SEEDER);
  const eng = claim.createClaimEngine({ sleepFn: async () => {}, pollIntervalMs: 1, pollTimeoutMs: 5 });

  // Failed simulation -> no send
  const pSim = makeMockProvider({ chainId: 137, account: PAYER, failSim: true });
  assert.equal((await eng.runClaim({ provider: pSim, account: PAYER, row })).status, "simulation_failed");
  assert.equal(pSim.state.sentTxs.length, 0);

  // Account drift right after simulation -> no send
  const pAcc = makeMockProvider({ chainId: 137, account: PAYER, onCall: (_tx, st) => { st.account = OTHER.toLowerCase(); } });
  assert.equal((await eng.runClaim({ provider: pAcc, account: PAYER, row })).status, "account_changed");
  assert.equal(pAcc.state.sentTxs.length, 0);

  // Chain drift right after simulation -> no send
  const pCh = makeMockProvider({ chainId: 137, account: PAYER, onCall: (_tx, st) => { st.chainId = 8453; } });
  assert.equal((await eng.runClaim({ provider: pCh, account: PAYER, row })).status, "network_changed");
  assert.equal(pCh.state.sentTxs.length, 0);

  // Reverted & unpaid -> stops early as reverted
  const pRev = makeMockProvider({ chainId: 137, account: PAYER, receipt: { status: "0x0" }, claimed: 0n });
  assert.equal((await eng.runClaim({ provider: pRev, account: PAYER, row })).status, "reverted");

  // Reverted & already paid -> returns confirmed!
  let sendHappened = false;
  const pRevPaid = makeMockProvider({
    chainId: 137, account: PAYER, receipt: { status: "0x0" },
    claimed: () => (sendHappened ? 50000n : 0n),
    onSend: async () => { sendHappened = true; return TX_HASH; },
  });
  const rPaid = await eng.runClaim({ provider: pRevPaid, account: PAYER, row });
  assert.equal(rPaid.status, "confirmed");
  assert.equal(rPaid.claimed, 50000n);
});

test("UI: switch+claim, 4001 unlocks, polling updates amounts, timeout & Check status, leave/reopen, failed read never shows 0, failed switch never says donate, destroy removes listeners", async () => {
  const pending = new Map();
  // 1. Start on Base (8453) with a Polygon (137) row -> Switch & claim -> 4001 unlocks -> retry -> timeout -> Check status -> confirmed!
  const err4001 = Object.assign(new Error("Rejected"), { code: 4001 });
  const prov = makeMockProvider({ chainId: 8453, account: SEEDER, sendError: err4001 });
  const eng = claim.createClaimEngine({
    sleepFn: async () => {}, pollIntervalMs: 1, pollTimeoutMs: 4,
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ items: [makeItem()], total: 1, expired_count: 0, vouchers_syncing: false }) }),
  });

  await withDom(prov, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: eng, pendingClaims: pending });
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    assert.equal(prov.state.switchCalls.length, 0); // never switches on load
    const swClaimBtn = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Switch & claim")[0];
    assert.ok(swClaimBtn);

    // 4001 rejection -> shows rejection text and unlocks row
    await swClaimBtn.click();
    await flush();
    assert.match(host.textContent, /Claim cancelled in your wallet\. Nothing was sent\./);
    assert.equal(pending.size, 0);
    const claimBtn = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Claim 0.05 USDT")[0];
    assert.ok(claimBtn && !claimBtn.disabled);

    // Next attempt times out -> row stays locked with hash and Check status
    prov.state.sendError = null;
    await claimBtn.click();
    await flush();
    assert.equal(pending.size, 1);
    assert.match(host.textContent, new RegExp("Transaction: " + TX_HASH));
    assert.match(host.textContent, /Still waiting for confirmation\. Don't send it again; use Check status\. If you cancelled it in your wallet, refresh this page to try again\./);
    assert.equal(findAll(host, (n) => n.tagName === "BUTTON" && n.textContent.startsWith("Claim ")).length, 0);

    // Leave page and reopen -> destroy removes listeners, pending row STILL locked with hash & Check status!
    destroy();
    assert.equal(prov.listeners.get("accountsChanged").size, 0);
    assert.equal(prov.listeners.get("chainChanged").size, 0);

    const host2 = makeNode("div");
    body.append(host2);
    const destroy2 = claim.mountClaimPage(host2, { mode: "live", engine: eng, pendingClaims: pending });
    await findAll(host2, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    assert.match(host2.textContent, new RegExp("Transaction: " + TX_HASH));
    const checkStBtn = findAll(host2, (n) => n.tagName === "BUTTON" && n.textContent === "Check status")[0];
    assert.ok(checkStBtn);

    // Claim now mined on-chain -> Check status completes it, updates Claimable now (0) & Already claimed (0.05), unlocks map
    prov.state.claimed = 50000n;
    await checkStBtn.click();
    await flush();
    assert.equal(pending.size, 0);
    assert.match(host2.textContent, new RegExp("Claimed\\. The escrow sent the money to " + SEEDER + "\\."));
    assert.match(host2.textContent, /Claimable now0 USDT/);
    assert.match(host2.textContent, /Already claimed0\.05 USDT/);
    assertNoNullText(host2);
    destroy2();
  });

  // 2. Failed read never shows 0; failed switch never mentions donating
  const provFail = makeMockProvider({ chainId: 137, account: SEEDER, failRead: true });
  await withDom(provFail, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: eng, pendingClaims: new Map() });
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    assert.match(host.textContent, /Couldn't check on Polygon\. Try again\./);
    assert.doesNotMatch(host.textContent, /Claimable now/);
    assert.doesNotMatch(host.textContent, /Already claimed/);
    assertNoNullText(host);
    destroy();
  });

  const provStuck = makeMockProvider({ chainId: 8453, account: SEEDER, switchIgnored: true });
  await withDom(provStuck, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: eng, pendingClaims: new Map() });
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Switch & claim")[0].click();
    await flush();
    assert.match(host.textContent, /tap Claim again\./);
    assert.doesNotMatch(host.textContent.toLowerCase(), /donate/);
    assertNoNullText(host);
    destroy();
  });
});

test("review polish: terminal rows across chainChanged, pre-send read_failed, silent switch refresh, same-account & lock/unlock, cancel copy & Check status lock", async () => {
  // 1. Claimed and expired rows keep classification across chainChanged (no Switch & claim restored)
  const itemA = makeItem({ bounty_id: "1".repeat(32), bounty_id_bytes32: "0x" + "11".repeat(32), repo: "org/a" });
  const itemB = makeItem({ bounty_id: "2".repeat(32), bounty_id_bytes32: "0x" + "22".repeat(32), repo: "org/b" });
  for (const [label, pOpts, textRe] of [
    ["claimed", { claimed: 50000n }, /Claimed\. Nothing new to claim yet\./],
    ["expired", { blockTs: MIDDAY_DL + 1 }, /deadline has passed/],
  ]) {
    const provTerm = makeMockProvider({ chainId: 137, account: SEEDER, ...pOpts });
    const engTerm = claim.createClaimEngine({
      sleepFn: async () => {},
      fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ items: [itemA], total: 1, expired_count: 0, vouchers_syncing: false }) }),
    });
    await withDom(provTerm, async ({ body, makeNode, findAll }) => {
      const host = makeNode("div");
      body.append(host);
      const destroy = claim.mountClaimPage(host, { mode: "live", engine: engTerm, pendingClaims: new Map() });
      await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
      await flush();
      assert.match(host.textContent, textRe, label);
      provTerm.state.chainId = 8453;
      provTerm.emit("chainChanged", "0x2105");
      await flush();
      assert.equal(findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Switch & claim").length, 0, label);
      assert.match(host.textContent, textRe, label);
      destroy();
    });
  }

  // 2. Pre-send read_failed clears read state, disables Claim and shows Try again; switch+chainChanged does not duplicate eth_calls
  const engTerm = claim.createClaimEngine({
    sleepFn: async () => {},
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ items: [itemA], total: 1, expired_count: 0, vouchers_syncing: false }) }),
  });
  let getBountyReads = 0;
  const provDedup = makeMockProvider({ chainId: 8453, account: SEEDER });
  const origDedupReq = provDedup.request.bind(provDedup);
  provDedup.request = async (req) => {
    if (req.method === "eth_call" && req.params[0].data.startsWith(donate.SEL_GET_BOUNTY)) getBountyReads += 1;
    const res = await origDedupReq(req);
    if (req.method === "wallet_switchEthereumChain") provDedup.emit("chainChanged", "0x89");
    return res;
  };
  await withDom(provDedup, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: engTerm, pendingClaims: new Map() });
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Switch to Polygon to check")[0].click();
    await flush();
    assert.equal(getBountyReads, 1, "Switch with chainChanged must not fire duplicate eth_call reads");
    destroy();
  });

  const provPreFail = makeMockProvider({ chainId: 137, account: SEEDER });
  await withDom(provPreFail, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: engTerm, pendingClaims: new Map() });
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    provPreFail.state.failRead = true;
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Claim 0.05 USDT")[0].click();
    await flush();
    assert.equal(findAll(host, (n) => n.tagName === "BUTTON" && n.textContent.startsWith("Claim ")).length, 0);
    assert.equal(findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Try again").length, 1);
    assert.doesNotMatch(host.textContent, /Claimable now/);
    destroy();
  });

  // 3. Silent switch (no chainChanged) refreshes sibling row; same-account accountsChanged is no-op; Check status disabled while polling; lock/unlock re-reads chainId
  let fetchCount = 0;
  let releasePoll;
  const pollGate = new Promise((r) => { releasePoll = r; });
  const err4001 = Object.assign(new Error("User rejected"), { code: 4001 });
  const provSilent = makeMockProvider({
    chainId: 8453,
    account: SEEDER,
    onSend: async (_tx, st) => { st.claimed = 0n; return TX_HASH; },
  });
  const engSilent = claim.createClaimEngine({
    sleepFn: async () => { await pollGate; },
    pollIntervalMs: 1,
    pollTimeoutMs: 10,
    fetchFn: async () => {
      fetchCount += 1;
      return { ok: true, status: 200, json: async () => ({ items: [itemA, itemB], total: 2, expired_count: 0, vouchers_syncing: false }) };
    },
  });
  await withDom(provSilent, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: engSilent, pendingClaims: new Map() });
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    assert.equal(fetchCount, 1);

    // Switch & claim row A without chainChanged -> row B refreshes to Claim; row A's Check status is disabled while polling
    const claimPromise = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Switch & claim")[0].click();
    await flush();
    const csBtn = findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Check status")[0];
    assert.ok(csBtn && csBtn.disabled, "Check status must be disabled while claim is polling");
    assert.equal(findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Claim 0.05 USDT").length, 1, "sibling Polygon row must refresh after silent switch");

    // Same-account accountsChanged during polling -> no-op, polling completes cleanly
    provSilent.emit("accountsChanged", [SEEDER]);
    assert.equal(fetchCount, 1);
    provSilent.state.claimed = 50000n;
    releasePoll();
    await claimPromise;
    await flush();
    assert.match(host.textContent, new RegExp("Claimed\\. The escrow sent the money to " + SEEDER + "\\."));

    // Lock (accountsChanged []) then unlock (accountsChanged [SEEDER]) -> re-reads eth_chainId (Polygon, not "another network")
    provSilent.emit("accountsChanged", []);
    await flush();
    provSilent.emit("accountsChanged", [SEEDER]);
    await flush();
    assert.match(host.textContent, /on Polygon/);
    assert.doesNotMatch(host.textContent, /on another network/);
    destroy();
  });

  // 4. Cancelled network switch on Switch-only and Check status shows switch message, never "Claim cancelled... Nothing was sent."
  const provCancel = makeMockProvider({ chainId: 8453, account: SEEDER, switchError: err4001 });
  const pendingCancel = new Map([["137:" + itemA.bounty_id_bytes32 + ":" + SEEDER.toLowerCase(), { row: claim.parseClaimRow(itemA, SEEDER), txHash: TX_HASH }]]);
  const engCancel = claim.createClaimEngine({
    sleepFn: async () => {},
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ items: [itemA, itemB], total: 2, expired_count: 0, vouchers_syncing: false }) }),
  });
  await withDom(provCancel, async ({ body, makeNode, findAll }) => {
    const host = makeNode("div");
    body.append(host);
    const destroy = claim.mountClaimPage(host, { mode: "live", engine: engCancel, pendingClaims: pendingCancel });
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Connect wallet")[0].click();
    await flush();
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Check status")[0].click();
    await flush();
    assert.match(host.textContent, /Network switch cancelled in wallet\./);
    assert.doesNotMatch(host.textContent, /Nothing was sent\./);
    await findAll(host, (n) => n.tagName === "BUTTON" && n.textContent === "Switch to Polygon to check")[0].click();
    await flush();
    assert.match(host.textContent, /Network switch cancelled in wallet\./);
    assert.doesNotMatch(host.textContent, /Nothing was sent\./);
    destroy();
  });
});
