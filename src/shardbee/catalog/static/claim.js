/* ShardBee Seeder Claim UI & Engine (zero deps, zero build step, CSP-safe). */
(function (root) {
  "use strict";
  const donate =
    typeof module !== "undefined" && module.exports ? require("./donate.js") : root && root.ShardBeeDonate;
  if (!donate) return;

  const {
    CANONICAL_ESCROW_CONTRACT, ZERO_ADDRESS, PINNED_CHAINS, isAddress, normAddr, isBytes32,
    normBytes32, padAddrWord, readWordHex, readUintWord, readStrictAddrWord, decodeUint256,
    formatUnits, toChecksumAddr, parseChainId, isUserRejection, discoverWallets,
    createDonationEngine, domEl,
  } = donate;

  const SEL_CLAIM = "0x62e3052a";
  const SEL_CLAIMED = "0xdfcae622";
  const POS_INT_RE = /^[1-9]\d{0,77}$/;
  const HEX_EVEN_RE = /^0x(?:[0-9a-fA-F]{2})+$/;
  const HEX_QTY_RE = /^0x[0-9a-fA-F]+$/;
  const BOUNTY_ID_RE = /^[0-9a-f]{1,64}$/;
  const ESCROW_LOW = normAddr(CANONICAL_ESCROW_CONTRACT);
  const DEFAULT_PENDING = new Map();

  function encodeClaimed(bytes32, seeder) {
    return SEL_CLAIMED + normBytes32(bytes32).slice(2) + padAddrWord(seeder);
  }

  function fmtUtcDateTime(ts) {
    const n = Number(ts);
    if (!Number.isFinite(n) || n <= 0) return "—";
    const d = new Date(n * 1000);
    return Number.isNaN(d.getTime()) ? "—" : d.toISOString().slice(0, 19).replace("T", " ");
  }

  function validatePayoutAddress(raw) {
    const s = typeof raw === "string" ? raw.trim() : "";
    if (!isAddress(s)) return { ok: false, address: null, error: "Enter a full address: 0x followed by 40 characters." };
    const body = s.slice(2), chk = toChecksumAddr(s);
    if (body !== body.toLowerCase() && body !== body.toUpperCase() && s !== chk) {
      return { ok: false, address: null, error: "This address may have a typo. Check it, or paste it again from your wallet." };
    }
    const low = normAddr(chk);
    if (low === ZERO_ADDRESS || low === ESCROW_LOW) {
      return { ok: false, address: null, error: "This address can't receive claims. Enter the seeder's payout address." };
    }
    return { ok: true, address: chk, error: null };
  }

  function parseClaimRow(item, seeder) {
    if (!item || typeof item !== "object") throw new Error("Invalid claim item");
    const chkSeeder = toChecksumAddr(seeder), seederLow = normAddr(chkSeeder);
    const chainId = Number(item.chain_id);
    const chain = Number.isInteger(chainId) ? PINNED_CHAINS[chainId] : null;
    if (!chain) throw new Error("Unsupported chain");
    if (!isAddress(item.contract) || normAddr(item.contract) !== ESCROW_LOW) throw new Error("Contract mismatch");
    if (!isAddress(item.token)) throw new Error("Invalid token");
    const tokLow = normAddr(item.token);
    const tok = Object.values(chain.tokens).find((t) => normAddr(t.address) === tokLow);
    if (!tok || String(item.token_symbol || "") !== tok.symbol || typeof item.token_decimals !== "number" || item.token_decimals !== tok.decimals) {
      throw new Error("Token mismatch");
    }
    if (!isBytes32(item.bounty_id_bytes32)) throw new Error("Invalid bounty_id_bytes32");
    const bountyIdBytes32 = normBytes32(item.bounty_id_bytes32);
    const claimDeadline = item.claim_deadline, threshold = item.threshold;
    if (typeof claimDeadline !== "number" || !Number.isSafeInteger(claimDeadline) || claimDeadline <= 0) throw new Error("Invalid claim_deadline");
    if (typeof threshold !== "number" || !Number.isInteger(threshold) || threshold < 1 || threshold > 7) throw new Error("Invalid threshold");
    const ms = item.milestone;
    if (!ms || typeof ms !== "object" || typeof ms.cumulative_atomic !== "string" || !POS_INT_RE.test(ms.cumulative_atomic)) {
      throw new Error("Invalid cumulative_atomic");
    }
    const cumulativeAtomic = BigInt(ms.cumulative_atomic);
    if (cumulativeAtomic >= (1n << 256n)) throw new Error("Amount out of uint256 range");
    const calldata = typeof item.calldata === "string" ? item.calldata.trim() : "";
    if (!HEX_EVEN_RE.test(calldata) || calldata.length < 266 || calldata.slice(0, 10).toLowerCase() !== SEL_CLAIM) {
      throw new Error("Invalid calldata");
    }
    const cdBody = calldata.slice(10);
    if ("0x" + readWordHex(cdBody, 0).toLowerCase() !== bountyIdBytes32) throw new Error("Bounty ID mismatch");
    if (readStrictAddrWord(cdBody, 1) !== seederLow) throw new Error("Seeder mismatch");
    if (readUintWord(cdBody, 2) !== cumulativeAtomic) throw new Error("Amount mismatch");
    if (readUintWord(cdBody, 3) !== 0x80n) throw new Error("Offset mismatch");
    return {
      bountyId: typeof item.bounty_id === "string" ? item.bounty_id : "",
      bountyIdBytes32, repo: typeof item.repo === "string" ? item.repo : "",
      modelNpub: typeof item.model_npub === "string" && item.model_npub ? item.model_npub : null,
      status: typeof item.status === "string" ? item.status : "",
      claimDeadline, chainId: chain.chainId, chainName: chain.name, chainShortName: chain.shortName,
      nativeSymbol: chain.nativeSymbol, explorerUrl: typeof item.explorer_url === "string" ? item.explorer_url : "",
      contract: CANONICAL_ESCROW_CONTRACT, token: tok.address, tokenLow: tokLow, tokenSymbol: tok.symbol,
      tokenDecimals: tok.decimals, threshold, verifierCount: Number(item.verifier_count || 0),
      publicVerifier: Boolean(item.public_verifier), seeder: chkSeeder, seederLow, cumulativeAtomic,
      cumulativeFormatted: formatUnits(cumulativeAtomic, tok.decimals),
      throughEpoch: Number(ms.through_epoch || 0), calldata: "0x" + calldata.slice(2).toLowerCase(),
    };
  }

  function classifyClaim(row, chainState) {
    const onChain = chainState && chainState.onChain;
    const claimed = BigInt(chainState && chainState.claimed !== undefined ? chainState.claimed : 0n);
    const chainNow = Number(chainState && chainState.chainNow);
    if (
      !onChain || !onChain.exists || !isAddress(onChain.token) ||
      normAddr(onChain.token) !== normAddr(row.token) ||
      Number(onChain.claimDeadline) !== Number(row.claimDeadline) ||
      Number(onChain.threshold) !== Number(row.threshold)
    ) return "mismatch";
    const cum = BigInt(row.cumulativeAtomic);
    if (claimed >= cum) return "claimed";
    if (!Number.isFinite(chainNow) || chainNow > Number(row.claimDeadline)) return "expired";
    return BigInt(onChain.remaining) < cum - claimed ? "underfunded" : "ready";
  }

  function createClaimEngine(opts) {
    const o = opts || {};
    const fetchFn = o.fetchFn || (typeof fetch === "function" ? fetch.bind(globalThis) : null);
    const sleepFn = o.sleepFn || ((ms) => new Promise((r) => setTimeout(r, ms)));
    const pollIntervalMs = typeof o.pollIntervalMs === "number" ? o.pollIntervalMs : 3000;
    const pollTimeoutMs = typeof o.pollTimeoutMs === "number" ? o.pollTimeoutMs : 120000;
    const donationEngine = createDonationEngine({ sleepFn });

    async function fetchClaims(address) {
      if (!fetchFn) throw new Error("fetch unavailable");
      const res = await fetchFn("/api/v1/bounties?seeder_address=" + encodeURIComponent(String(address)), {
        method: "GET", credentials: "omit", cache: "no-store", headers: { Accept: "application/json" },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { const err = new Error((data && data.error) || "HTTP " + res.status); err.status = res.status; throw err; }
      return data;
    }

    async function readClaimed(provider, row) {
      const res = await provider.request({
        method: "eth_call",
        params: [{ to: CANONICAL_ESCROW_CONTRACT, data: encodeClaimed(row.bountyIdBytes32, row.seeder) }, "latest"],
      });
      return decodeUint256(res);
    }

    async function readClaimState(provider, row) {
      const [claimed, onChain, chainNow] = await Promise.all([
        readClaimed(provider, row),
        donationEngine.readOnChainBounty(provider, row.bountyIdBytes32),
        donationEngine.readChainTimestamp(provider),
      ]);
      return { claimed, onChain, chainNow };
    }

    async function waitForClaim({ provider, row, txHash, isCancelled }) {
      const checkCancel = typeof isCancelled === "function" ? isCancelled : () => false;
      const startMs = Date.now(), target = BigInt(row.cumulativeAtomic);
      const maxTicks = Math.max(1, Math.ceil(pollTimeoutMs / Math.max(1, pollIntervalMs)));
      for (let tick = 0; tick <= maxTicks; tick += 1) {
        if (checkCancel()) return { status: "cancelled" };
        let onChain = false;
        try { onChain = parseChainId(await provider.request({ method: "eth_chainId" })) === Number(row.chainId); } catch (_e) {}
        if (onChain) {
          try {
            const claimed = await readClaimed(provider, row);
            if (claimed >= target) return { status: "confirmed", claimed, txHash };
          } catch (_e) {}
          if (txHash && isBytes32(txHash)) {
            let receipt = null;
            try { receipt = await provider.request({ method: "eth_getTransactionReceipt", params: [txHash] }); } catch (_e) {}
            if (receipt && receipt.status !== undefined && receipt.status !== null && Number(BigInt(receipt.status)) === 0) {
              try {
                const lastClaimed = await readClaimed(provider, row);
                return { status: lastClaimed >= target ? "confirmed" : "reverted", claimed: lastClaimed, txHash };
              } catch (_e) {}
            }
          }
        }
        if (tick >= maxTicks || Date.now() - startMs >= pollTimeoutMs) break;
        await sleepFn(pollIntervalMs);
      }
      return checkCancel() ? { status: "cancelled" } : { status: "timeout", txHash };
    }

    async function runClaim({ provider, account, row, onState, isCancelled }) {
      const report = typeof onState === "function" ? onState : () => {}, payer = normAddr(account);
      report("switching", { row });
      await donationEngine.switchChain(provider, row.chainId, "tap Claim again.");

      report("reading", { row });
      let chainState;
      try { chainState = await readClaimState(provider, row); } catch (_e) { return { status: "read_failed" }; }
      const kind = classifyClaim(row, chainState);
      if (kind !== "ready") return { status: kind, chainState };

      const tx = Object.freeze({ from: payer, to: CANONICAL_ESCROW_CONTRACT, data: row.calldata, value: "0x0" });
      report("checking", { row });
      let balZero = false;
      try {
        const balHex = await provider.request({ method: "eth_getBalance", params: [payer, "latest"] });
        if (typeof balHex === "string" && HEX_QTY_RE.test(balHex)) balZero = BigInt(balHex) === 0n;
      } catch (_e) {}
      if (balZero) {
        let hasCode = false;
        try {
          const code = await provider.request({ method: "eth_getCode", params: [payer, "latest"] });
          hasCode = typeof code === "string" && code !== "0x" && code !== "0x0" && code.length > 2;
        } catch (_e) {}
        if (!hasCode) return { status: "no_gas", chainState };
      }
      try { await provider.request({ method: "eth_call", params: [{ ...tx }, "latest"] }); } catch (_e) { return { status: "simulation_failed", chainState }; }

      let accts, chainHex;
      try {
        [accts, chainHex] = await Promise.all([provider.request({ method: "eth_accounts" }), provider.request({ method: "eth_chainId" })]);
      } catch (_e) { return { status: "send_failed", chainState }; }
      const curAcct = Array.isArray(accts) && accts[0] && isAddress(accts[0]) ? normAddr(accts[0]) : "";
      if (curAcct !== payer) return { status: "account_changed", chainState };
      if (parseChainId(chainHex) !== Number(row.chainId)) return { status: "network_changed", chainState };

      report("sending", { row });
      let txHash;
      try { txHash = await provider.request({ method: "eth_sendTransaction", params: [{ ...tx }] }); } catch (err) {
        return { status: isUserRejection(err) ? "rejected" : "send_failed", chainState };
      }
      if (typeof txHash !== "string" || !isBytes32(txHash)) return { status: "send_failed", chainState };
      report("submitted", { row, txHash });
      const finalRes = await waitForClaim({ provider, row, txHash, isCancelled });
      return { ...finalRes, txHash, chainState };
    }

    return {
      switchChain: (provider, targetChainId) => donationEngine.switchChain(provider, targetChainId, "tap Claim again."),
      connectWallet: (provider) => donationEngine.connectWallet(provider),
      fetchClaims, readClaimState, runClaim, waitForClaim,
    };
  }

  function makeExplorerTxLink(explorerUrl, txHash) {
    if (!explorerUrl || !txHash || !isBytes32(txHash)) return null;
    try {
      const parsed = new URL(String(explorerUrl));
      if (parsed.protocol !== "https:") return null;
      return domEl("a", {
        class: "btn btn-sm btn-ghost", href: parsed.origin + "/tx/" + txHash,
        target: "_blank", rel: "noopener noreferrer", text: "View transaction ↗",
      });
    } catch (_e) { return null; }
  }

  function statusCopyFor(code, row) {
    const ch = row ? row.chainShortName : "", nat = row ? row.nativeSymbol : "";
    return ({
      mismatch: "This bounty's payment contract doesn't match its offer, so claiming is disabled here.",
      expired: "The claim deadline has passed, so this can't be claimed.",
      underfunded: "The bounty doesn't have enough funds left for this claim.",
      no_gas: "You need a little " + nat + " on " + ch + " to pay the network fee.",
      simulation_failed: "A test run of this claim failed, so nothing was sent. Try again in a moment.",
      account_changed: "Your wallet account changed. Check the details and claim again.",
      network_changed: "Your wallet's network changed. Switch back to " + ch + " and claim again.",
      rejected: "Claim cancelled in your wallet. Nothing was sent.",
      send_failed: "Your wallet reported a problem. Check its recent activity before trying again.",
      reverted: "The claim reverted on " + ch + ". This transaction paid no reward. A network fee may still apply.",
      timeout: "Still waiting for confirmation. Don't send it again; use Check status. If you cancelled it in your wallet, refresh this page to try again.",
      read_failed: "Couldn't check on " + ch + ". Try again.",
    })[code] || "";
  }

  function mountClaimPage(container, opts) {
    const o = opts || {};
    const linkFn = typeof o.link === "function" ? o.link : null;
    const pendingClaims = o.pendingClaims instanceof Map ? o.pendingClaims : DEFAULT_PENDING;
    const engine = o.engine || createClaimEngine(o.engineOpts || {});
    const win = o.win || (typeof window !== "undefined" ? window : null);

    container.textContent = "";
    if ((o.mode || "live") === "demo") {
      container.append(domEl("div", { class: "card" }, domEl("p", { class: "muted", text: "The demo catalog has no earnings to claim." })));
      return function destroyDemo() {};
    }

    let provider = null, account = null, walletChainId = null, edited = false;
    let reqSeq = 0, busy = false, destroyed = false, debounceTimer = null;
    let selectedAddress = null, addrError = "", walletError = "", walletChoices = [];
    let loading = false, listError = "", lastResponse = null, rowStates = [];
    let deferredAccounts = null, deferredChain = null;

    const btn = (text, cls, onclick, disabled) => domEl("button", { type: "button", class: cls, text, disabled: Boolean(disabled), onclick });
    const metric = (label, val) => domEl("div", { class: "claim-metric" }, domEl("span", { class: "kpi-label", text: label }), domEl("strong", { text: val }));
    const errText = (err, row, fb) => isUserRejection(err) ? statusCopyFor("rejected", row) : (err && err.message) || statusCopyFor(fb, row);

    const connectBtn = btn("Connect wallet", "btn btn-primary btn-sm", () => handleConnectClick(), false);
    const walletMeta = domEl("span", { class: "subtle" });
    const chooserWrap = domEl("div", { class: "donate-wallet-row" });
    const walletStatus = domEl("div", { class: "donate-status donate-status-err", role: "status", "aria-live": "polite" });
    const addrInput = domEl("input", {
      id: "claim-seeder-input", type: "text", class: "input claim-addr-input",
      autocomplete: "off", spellcheck: "false", placeholder: "0x...",
      "aria-describedby": "claim-addr-help claim-addr-error",
    });
    const checkBtn = btn("Check", "btn btn-sm", () => triggerImmediateCheck(), false);
    const useWalletBtn = btn("Use my wallet", "btn btn-sm btn-ghost", () => {
      if (busy || destroyed || !account) return;
      clearDebounce(); edited = false; addrInput.value = account; selectedAddress = account; addrError = ""; runLookup(account);
    }, false);
    const addrErrBox = domEl("div", { id: "claim-addr-error", class: "donate-status donate-status-err", role: "status", "aria-live": "polite" });
    const payerNotice = domEl("div", { class: "trust-note trust-note-warn hidden", role: "status", "aria-live": "polite" });
    const listStatus = domEl("div", { class: "claim-list-status", role: "status", "aria-live": "polite" });
    const listWrap = domEl("div", { class: "claim-rows" });

    function clearDebounce() { if (debounceTimer) { clearTimeout(debounceTimer); debounceTimer = null; } }
    function resetRead(rs) {
      rs.chainState = null; rs.claimed = null; rs.classification = null;
      rs.readStatus = "idle"; rs.readChainId = null; rs.errorText = "";
    }
    function resetLookupState(err) {
      reqSeq += 1; selectedAddress = null; addrError = err; lastResponse = null; rowStates = []; listError = ""; loading = false;
    }
    function detachListeners() {
      if (!provider) return;
      const fn = typeof provider.removeListener === "function" ? "removeListener" : typeof provider.off === "function" ? "off" : null;
      if (fn) { provider[fn]("accountsChanged", onAccountsChanged); provider[fn]("chainChanged", onChainChanged); }
    }
    function syncAfterAccount() {
      const curVal = addrInput.value.trim();
      if (!edited || !curVal) { edited = false; addrInput.value = account; selectedAddress = account; addrError = ""; runLookup(account); return; }
      if (selectedAddress) { if (lastResponse && rowStates.length) { render(); readMatchingRows(reqSeq); } else runLookup(selectedAddress); return; }
      const v = validatePayoutAddress(curVal);
      if (v.ok) { selectedAddress = v.address; addrError = ""; runLookup(v.address); } else render();
    }
    async function applyAccounts(accts) {
      const next = Array.isArray(accts) && accts[0] && isAddress(accts[0]) ? toChecksumAddr(accts[0]) : null;
      if (!next) { account = null; walletChainId = null; rowStates.forEach(resetRead); render(); return; }
      if (next === account) return;
      account = next;
      if (walletChainId === null && provider) {
        try {
          const cid = parseChainId(await provider.request({ method: "eth_chainId" }));
          if (!destroyed && account === next) walletChainId = Number.isInteger(cid) ? cid : null;
        } catch (_e) {
          if (!destroyed && account === next) walletChainId = null;
        }
      }
      if (!destroyed && account === next) syncAfterAccount();
    }
    function applyChain(rawChain) {
      const nextId = parseChainId(rawChain);
      walletChainId = Number.isInteger(nextId) ? nextId : null;
      rowStates.forEach((rs) => {
        if (rs.readChainId !== walletChainId && rs.classification !== "claimed" && rs.classification !== "expired") {
          resetRead(rs);
        }
      });
      render();
      if (account && rowStates.length) readMatchingRows(reqSeq);
    }
    function onAccountsChanged(accts) { if (!destroyed) { if (busy) deferredAccounts = accts; else applyAccounts(accts); } }
    function onChainChanged(rawChain) { if (!destroyed) { if (busy) deferredChain = rawChain; else applyChain(rawChain); } }
    function flushDeferred() {
      if (destroyed || busy) return;
      if (deferredAccounts !== null) { const a = deferredAccounts; deferredAccounts = null; applyAccounts(a); }
      if (deferredChain !== null) { const c = deferredChain; deferredChain = null; applyChain(c); }
    }

    async function connectProvider(prov) {
      walletError = ""; walletChoices = []; render();
      try {
        const res = await engine.connectWallet(prov);
        if (destroyed) return;
        detachListeners(); provider = prov;
        if (typeof provider.on === "function") { provider.on("accountsChanged", onAccountsChanged); provider.on("chainChanged", onChainChanged); }
        account = toChecksumAddr(res.account);
        try { const cid = parseChainId(await provider.request({ method: "eth_chainId" })); walletChainId = Number.isInteger(cid) ? cid : null; } catch (_e) { walletChainId = null; }
        if (!destroyed) syncAfterAccount();
      } catch (err) {
        if (!destroyed) {
          walletError = isUserRejection(err) ? "Wallet connection cancelled." : "Your wallet reported a problem. Check its recent activity before trying again.";
          render();
        }
      }
    }

    async function handleConnectClick() {
      if (busy || destroyed) return;
      walletError = ""; walletChoices = [];
      const wallets = await discoverWallets(win);
      if (destroyed) return;
      if (!wallets.length) { walletError = "No browser wallet found. Open this page in your wallet app's browser, or use the command line on the bounty page."; render(); return; }
      if (wallets.length === 1) { await connectProvider(wallets[0].provider); return; }
      walletChoices = wallets; render();
    }

    async function readSingleRow(rs, seq) {
      if (!provider || !account || !rs.row) return;
      rs.readStatus = "reading"; rs.errorText = ""; render();
      try {
        const cs = await engine.readClaimState(provider, rs.row);
        if (destroyed || seq !== reqSeq) return;
        rs.chainState = cs; rs.claimed = cs.claimed; rs.classification = classifyClaim(rs.row, cs);
        rs.readStatus = "ok"; rs.readChainId = rs.row.chainId;
      } catch (_e) {
        if (destroyed || seq !== reqSeq) return;
        resetRead(rs); rs.readStatus = "error"; rs.errorText = statusCopyFor("read_failed", rs.row);
      }
      render();
    }

    async function readMatchingRows(seq) {
      if (!provider || !account || !Number.isInteger(walletChainId)) return;
      for (const rs of rowStates) {
        if (destroyed || seq !== reqSeq) return;
        if (rs.parseError || !rs.row || rs.row.chainId !== walletChainId || pendingClaims.has(rs.pKey)) continue;
        if (rs.readStatus !== "idle" || rs.progressText) continue;
        await readSingleRow(rs, seq);
      }
    }

    async function runLookup(address) {
      const seq = ++reqSeq;
      loading = true; listError = ""; lastResponse = null; rowStates = []; render();
      try {
        const data = await engine.fetchClaims(address);
        if (destroyed || seq !== reqSeq || selectedAddress !== address) return;
        loading = false; lastResponse = data;
        rowStates = (Array.isArray(data && data.items) ? data.items : []).map((it) => {
          try {
            const row = parseClaimRow(it, address);
            return {
              raw: it, row, pKey: row.chainId + ":" + row.bountyIdBytes32 + ":" + row.seederLow,
              parseError: false, readStatus: "idle", readChainId: null, chainState: null, claimed: null,
              classification: null, progressText: "", errorText: "", doneText: "", checkingPending: false,
            };
          } catch (_e) { return { raw: it, row: null, pKey: "", parseError: true, errorText: statusCopyFor("mismatch", null) }; }
        });
        render();
        if (account && Number.isInteger(walletChainId)) await readMatchingRows(seq);
      } catch (err) {
        if (destroyed || seq !== reqSeq || selectedAddress !== address) return;
        loading = false;
        listError = err && err.status === 429 ? "Too many checks. Wait a moment and try again." : "Couldn't load earnings. Try again in a moment.";
        render();
      }
    }

    function applyPollOutcome(rs, pKey, res) {
      rs.progressText = "";
      if (res.status === "confirmed") {
        pendingClaims.delete(pKey); rs.claimed = res.claimed;
        rs.classification = res.claimed >= rs.row.cumulativeAtomic ? "claimed" : "ready";
        rs.readStatus = "ok"; rs.readChainId = rs.row.chainId; rs.errorText = "";
        rs.doneText = "Claimed. The escrow sent the money to " + rs.row.seeder + ".";
      } else if (res.status === "reverted") {
        pendingClaims.delete(pKey);
        if (res.claimed !== undefined) rs.claimed = res.claimed;
        rs.classification =
          rs.chainState && rs.claimed !== null
            ? classifyClaim(rs.row, { ...rs.chainState, claimed: rs.claimed })
            : "ready";
        rs.readStatus = "ok";
        rs.readChainId = rs.row.chainId;
        rs.errorText = statusCopyFor("reverted", rs.row);
      } else if (res.status === "timeout") rs.errorText = statusCopyFor("timeout", rs.row);
    }

    async function handleSwitchOnly(rs) {
      if (busy || destroyed || !provider || !account || !rs.row) return;
      const seq = reqSeq;
      rs.errorText = ""; rs.progressText = "Switch to " + rs.row.chainShortName + " in your wallet…"; busy = true; render();
      try { await engine.switchChain(provider, rs.row.chainId); if (!destroyed) walletChainId = rs.row.chainId; }
      catch (err) { if (!destroyed) rs.errorText = (err && err.message) || statusCopyFor("read_failed", rs.row); }
      finally { rs.progressText = ""; busy = false; if (!destroyed) render(); flushDeferred(); }
      if (!destroyed && seq === reqSeq && walletChainId === rs.row.chainId) await readMatchingRows(seq);
    }

    async function handleClaimRow(rs) {
      if (busy || destroyed || !provider || !account || !rs.row || pendingClaims.has(rs.pKey)) return;
      const seq = reqSeq, row = rs.row, pKey = rs.pKey;
      let submitted = false;
      busy = true; rs.errorText = ""; rs.doneText = "";
      rs.progressText = "Switch to " + row.chainShortName + " in your wallet…"; render();
      let res;
      try {
        res = await engine.runClaim({
          provider, account, row, isCancelled: () => destroyed || seq !== reqSeq,
          onState: (phase, info) => {
            if (phase === "submitted" && info && info.txHash) {
              submitted = true; pendingClaims.set(pKey, { row, txHash: info.txHash });
              busy = false; rs.checkingPending = true; rs.progressText = "Claim sent. Waiting for confirmation…";
              if (!destroyed) render();
              flushDeferred();
              if (!destroyed && seq === reqSeq && walletChainId === row.chainId) void readMatchingRows(seq);
              return;
            }
            if (destroyed) return;
            if (phase === "switching") rs.progressText = "Switch to " + row.chainShortName + " in your wallet…";
            else if (phase === "reading") { walletChainId = row.chainId; rs.progressText = "Reading " + row.chainShortName + "…"; }
            else if (phase === "checking") rs.progressText = "Checking the claim…";
            else if (phase === "sending") rs.progressText = "Confirm the claim in your wallet…";
            render();
          },
        });
      } catch (err) {
        if (!submitted) {
          busy = false;
          if (!destroyed) { rs.progressText = ""; rs.errorText = errText(err, row, "send_failed"); render(); }
          flushDeferred();
        } else {
          rs.checkingPending = false;
          if (!destroyed) { rs.progressText = ""; render(); }
        }
        return;
      }
      if (!submitted) busy = false;
      rs.checkingPending = false;
      if (destroyed) { if (res && (res.status === "confirmed" || res.status === "reverted")) pendingClaims.delete(pKey); return; }
      rs.progressText = "";
      if (res.chainState) {
        rs.chainState = res.chainState; rs.claimed = res.chainState.claimed;
        rs.classification = classifyClaim(row, res.chainState);
        rs.readStatus = "ok"; rs.readChainId = row.chainId;
      }
      if (res.status === "confirmed" || res.status === "reverted" || res.status === "timeout") applyPollOutcome(rs, pKey, res);
      else if (res.status === "claimed") { rs.classification = "claimed"; rs.doneText = "Claimed. Nothing new to claim yet."; }
      else if (res.status === "read_failed") { resetRead(rs); rs.readStatus = "error"; rs.errorText = statusCopyFor("read_failed", row); }
      else if (res.status !== "cancelled") {
        if (res.status === "mismatch" || res.status === "expired" || res.status === "underfunded") rs.classification = res.status;
        rs.errorText = statusCopyFor(res.status, row);
      }
      render();
      if (!submitted) flushDeferred();
      if (!destroyed && seq === reqSeq && walletChainId === row.chainId) await readMatchingRows(seq);
    }

    async function handleCheckStatus(rs) {
      if (destroyed || !rs.row) return;
      const entry = pendingClaims.get(rs.pKey);
      if (!entry) return;
      if (!provider || !account) { await handleConnectClick(); return; }
      if (busy || rs.checkingPending) return;
      const seq = reqSeq;
      rs.checkingPending = true; rs.errorText = "";
      rs.progressText = "Switch to " + entry.row.chainShortName + " in your wallet…"; busy = true; render();
      try {
        try {
          await engine.switchChain(provider, entry.row.chainId);
          if (!destroyed) walletChainId = entry.row.chainId;
        } finally {
          busy = false;
        }
        flushDeferred();
        if (destroyed || seq !== reqSeq) return;
        rs.progressText = "Claim sent. Waiting for confirmation…"; render();
        if (walletChainId === entry.row.chainId) void readMatchingRows(seq);
        const res = await engine.waitForClaim({ provider, row: entry.row, txHash: entry.txHash, isCancelled: () => destroyed || seq !== reqSeq });
        if (destroyed) { if (res.status === "confirmed" || res.status === "reverted") pendingClaims.delete(rs.pKey); return; }
        if (seq === reqSeq) applyPollOutcome(rs, rs.pKey, res);
      } catch (err) { if (!destroyed) { rs.progressText = ""; rs.errorText = (err && err.message) || statusCopyFor("read_failed", entry.row); } }
      finally { rs.checkingPending = false; if (!destroyed) render(); flushDeferred(); }
    }

    function bountyLink(bid) {
      const href = "/bounties/" + encodeURIComponent(bid);
      return linkFn ? linkFn(href, "View bounty", "btn btn-sm btn-ghost") : domEl("a", { class: "btn btn-sm btn-ghost", href, text: "View bounty" });
    }

    function renderRow(rs) {
      if (rs.parseError || !rs.row) {
        const rawBid = rs.raw && typeof rs.raw.bounty_id === "string" && BOUNTY_ID_RE.test(rs.raw.bounty_id) ? rs.raw.bounty_id : "";
        return domEl("article", { class: "card claim-row" },
          domEl("div", { class: "claim-row-head" }, domEl("strong", { class: "claim-row-title", text: (rs.raw && rs.raw.repo) || rawBid || "Bounty" }), rawBid ? bountyLink(rawBid) : null),
          domEl("div", { class: "donate-status donate-status-err", role: "status", "aria-live": "polite", text: rs.errorText })
        );
      }
      const row = rs.row, pending = pendingClaims.get(rs.pKey) || null;
      const hasRead = rs.readStatus === "ok" && rs.claimed !== null;
      const showClaimable = hasRead && (rs.classification === "ready" || rs.classification === "claimed");
      const isTerminal = hasRead && (rs.classification === "claimed" || rs.classification === "expired");
      const claimable = showClaimable ? (row.cumulativeAtomic > rs.claimed ? row.cumulativeAtomic - rs.claimed : 0n) : null;
      const claimableFmt = claimable !== null ? formatUnits(claimable, row.tokenDecimals) : "";
      const actions = [];
      if (pending) {
        actions.push(btn("Check status", "btn btn-sm", () => handleCheckStatus(rs), busy || rs.checkingPending || Boolean(rs.progressText)));
        const expLink = makeExplorerTxLink(row.explorerUrl, pending.txHash);
        if (expLink) actions.push(expLink);
      } else if (!account) actions.push(btn("Connect wallet to claim", "btn btn-primary btn-sm", () => handleConnectClick(), busy));
      else if (isTerminal) {
        // Terminal claimed/expired rows stay suppressed across network changes.
      } else if (walletChainId !== row.chainId) {
        actions.push(btn("Switch to " + row.chainShortName + " to check", "btn btn-sm", () => handleSwitchOnly(rs), busy), btn("Switch & claim", "btn btn-primary btn-sm", () => handleClaimRow(rs), busy));
      } else if (rs.readStatus === "error") actions.push(btn("Try again", "btn btn-sm", () => readSingleRow(rs, reqSeq), busy));
      else if (rs.classification === "ready") actions.push(btn("Claim " + claimableFmt + " " + row.tokenSymbol, "btn btn-primary btn-sm", () => handleClaimRow(rs), busy));
      actions.push(bountyLink(row.bountyId));

      let stText = "", stCls = "donate-status";
      if (rs.progressText) { stText = rs.progressText; stCls += " donate-status-info"; }
      else if (rs.readStatus === "reading") { stText = "Reading " + row.chainShortName + "…"; stCls += " donate-status-info"; }
      else if (rs.errorText) { stText = rs.errorText; stCls += " donate-status-err"; }
      else if (rs.doneText) { stText = rs.doneText; stCls += " donate-status-ok"; }
      else if (hasRead && rs.classification === "claimed") { stText = "Claimed. Nothing new to claim yet."; stCls += " donate-status-ok"; }
      else if (hasRead && rs.classification !== "ready") { stText = statusCopyFor(rs.classification, row); stCls += " donate-status-err"; }

      return domEl("article", { class: "card claim-row" },
        domEl("div", { class: "claim-row-head" },
          domEl("strong", { class: "claim-row-title", text: row.repo || row.bountyId }),
          domEl("div", { class: "claim-row-meta" },
            domEl("span", { class: "badge badge-info", text: row.chainShortName }),
            domEl("span", { class: row.publicVerifier ? "badge badge-ok" : "badge", text: row.publicVerifier ? "ShardBee verifiers" : "custom verifiers" })
          )
        ),
        domEl("p", { class: "subtle", text: "Claim by " + fmtUtcDateTime(row.claimDeadline) + " UTC" }),
        domEl("div", { class: "claim-amounts" },
          showClaimable ? metric("Claimable now", claimableFmt + " " + row.tokenSymbol) : null,
          hasRead ? metric("Already claimed", formatUnits(rs.claimed, row.tokenDecimals) + " " + row.tokenSymbol) : null,
          metric("Signed so far", row.cumulativeFormatted + " " + row.tokenSymbol)
        ),
        domEl("p", { class: "subtle", text: "Your wallet pays the network fee in " + row.nativeSymbol + " on " + row.chainShortName + "." }),
        pending ? domEl("p", { class: "mono claim-tx-hash", text: "Transaction: " + pending.txHash }) : null,
        domEl("div", { class: "dl-cta-row claim-actions" }, ...actions),
        domEl("div", { class: stCls, role: "status", "aria-live": "polite", text: stText })
      );
    }

    function render() {
      if (destroyed) return;
      connectBtn.disabled = busy; addrInput.disabled = busy; checkBtn.disabled = busy; useWalletBtn.disabled = busy || !account;
      if (account) {
        const ch = Number.isInteger(walletChainId) ? PINNED_CHAINS[walletChainId] : null;
        walletMeta.textContent = "Connected: " + account.slice(0, 6) + "…" + account.slice(-4) + (ch ? " on " + ch.shortName : " on another network");
        useWalletBtn.classList.remove("hidden");
      } else { walletMeta.textContent = ""; useWalletBtn.classList.add("hidden"); }

      chooserWrap.textContent = "";
      walletChoices.forEach((w) => chooserWrap.append(btn(w.name, "btn btn-sm", () => connectProvider(w.provider), busy)));
      walletStatus.textContent = walletError; addrErrBox.textContent = addrError;

      if (account && selectedAddress && normAddr(selectedAddress) !== normAddr(account)) {
        payerNotice.textContent = "Paying for another seeder: the escrow sends the money to " + selectedAddress + "; your wallet only pays the network fee.";
        payerNotice.classList.remove("hidden");
      } else { payerNotice.textContent = ""; payerNotice.classList.add("hidden"); }

      listStatus.textContent = ""; listWrap.textContent = "";
      if (loading) { listStatus.append(domEl("p", { class: "muted", text: "Checking signed earnings…" })); return; }
      if (listError) { listStatus.append(domEl("div", { class: "donate-status donate-status-err", text: listError })); return; }
      if (!lastResponse) {
        if (!addrError) listStatus.append(domEl("p", { class: "muted", text: "Connect a wallet or enter a payout address to see signed earnings." }));
        return;
      }
      if (lastResponse.vouchers_syncing) {
        listStatus.append(domEl("div", { class: "trust-note", text: "The catalog is still loading earnings, so this list may be incomplete. Check again in a few minutes." }));
      }
      const expN = Number(lastResponse.expired_count || 0);
      if (expN > 0) {
        listStatus.append(domEl("p", {
          class: "subtle",
          text: expN === 1
            ? "1 bounty with signed earnings is past the claim deadline and can't be claimed."
            : expN + " bounties with signed earnings are past the claim deadline and can't be claimed.",
        }));
      }
      if (!rowStates.length) { listStatus.append(domEl("p", { class: "muted", text: "No signed earnings found for this address in the catalog yet." })); return; }
      const totals = new Map();
      rowStates.forEach((rs) => {
        if (rs.row) {
          const prev = totals.get(rs.row.tokenSymbol) || { sum: 0n, dec: rs.row.tokenDecimals };
          totals.set(rs.row.tokenSymbol, { sum: prev.sum + rs.row.cumulativeAtomic, dec: rs.row.tokenDecimals });
        }
      });
      const parts = Array.from(totals.entries()).sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([s, v]) => formatUnits(v.sum, v.dec) + " " + s);
      const countText = rowStates.length === 1 ? "1 bounty" : rowStates.length + " bounties";
      listStatus.append(domEl("p", { class: "claim-total-line", text: parts.length ? countText + " · " + parts.join(", ") + " signed so far" : countText }));
      if (Number(lastResponse.total || 0) > rowStates.length) {
        listStatus.append(domEl("p", { class: "subtle", text: "Showing the 100 bounties with the earliest deadlines, out of " + lastResponse.total + "." }));
      }
      if (!account) listStatus.append(domEl("p", { class: "subtle", text: "These are the amounts signed so far. Connect a wallet to check what's already claimed." }));
      rowStates.forEach((rs) => listWrap.append(renderRow(rs)));
    }

    function triggerImmediateCheck() {
      if (busy || destroyed) return;
      clearDebounce();
      const raw = addrInput.value.trim();
      if (!raw) { resetLookupState(""); render(); return; }
      const v = validatePayoutAddress(raw);
      if (!v.ok) { resetLookupState(v.error); render(); return; }
      addrError = ""; selectedAddress = v.address; runLookup(v.address);
    }

    addrInput.addEventListener("input", () => {
      if (destroyed) return;
      edited = true; clearDebounce();
      const raw = addrInput.value.trim();
      if (!raw) { resetLookupState(""); render(); return; }
      const v = validatePayoutAddress(raw);
      if (!v.ok) { resetLookupState(v.error); render(); return; }
      resetLookupState(""); selectedAddress = v.address; render();
      const target = v.address;
      debounceTimer = setTimeout(() => { debounceTimer = null; if (!destroyed && selectedAddress === target) runLookup(target); }, 400);
    });
    addrInput.addEventListener("keydown", (ev) => {
      if (ev && ev.key === "Enter") { if (typeof ev.preventDefault === "function") ev.preventDefault(); triggerImmediateCheck(); }
    });

    container.append(
      domEl("div", { class: "card claim-controls" },
        domEl("div", { class: "donate-wallet-row" }, connectBtn, walletMeta),
        chooserWrap, walletStatus,
        domEl("div", { class: "claim-field" },
          domEl("label", { for: "claim-seeder-input", class: "kpi-label", text: "Payout address" }),
          domEl("div", { class: "claim-input-row" }, addrInput, checkBtn, useWalletBtn),
          domEl("p", { id: "claim-addr-help", class: "subtle", text: "Filled in from your wallet. You can enter another seeder's address and pay the network fee for them." }),
          addrErrBox
        )
      ),
      payerNotice, listStatus, listWrap
    );
    render();
    return function destroy() { destroyed = true; reqSeq += 1; clearDebounce(); detachListeners(); };
  }

  const api = {
    SEL_CLAIM, SEL_CLAIMED, encodeClaimed, validatePayoutAddress, parseClaimRow,
    classifyClaim, fmtUtcDateTime, createClaimEngine, mountClaimPage,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else if (root) root.ShardBeeClaim = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
