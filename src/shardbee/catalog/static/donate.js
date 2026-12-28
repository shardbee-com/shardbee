/* ShardBee M15 Website Donations + Reclaim Engine (zero deps, zero build step, CSP-safe).
 * Standing invariants:
 * - Zero external links or inline DOM injection; CSP unchanged.
 * - Independently verifies every prepared transaction with BigInt against pinned constants.
 * - Fails closed until PINNED_PUBLIC_VERIFIERS is configured (3 sorted non-zero addresses).
 */
(function (root) {
  "use strict";

  const CANONICAL_ESCROW_CONTRACT = "0xadba176999cA1cBe2931eBae70a0577d814A904B";
  const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
  const PINNED_PUBLIC_VERIFIER_THRESHOLD = 2;
  // The 3 public verifier EVM addresses, strictly ascending; must equal PUBLIC_VERIFIERS in evm.py.
  // An empty array fails closed in browser mode.
  const PINNED_PUBLIC_VERIFIERS = Object.freeze(["0x04F1eFC8c78eE34BDf682C99E23273C66A1e4F09", "0x553DeE20aEa6E2540B2eF90Ea93361E73b0b2946", "0xcF5B03dd674FE2e3B53d70Acc770C2CD17234210"]);

  const SEL_ERC20_APPROVE = "0x095ea7b3";
  const SEL_ERC20_BALANCE_OF = "0x70a08231";
  const SEL_ERC20_ALLOWANCE = "0xdd62ed3e";
  const SEL_CREATE_BOUNTY = "0x8312766b";
  const SEL_GET_BOUNTY = "0x2417395c";
  const SEL_RECLAIM = "0x96afb365";
  const SEL_ERR_BOUNTY_EXISTS = "0x9f510843";
  const TOPIC_BOUNTY_CREATED =
    "0x0893397c55568390cfe16c22062e9cd5cd70be85b0631f068281480412a98685";

  const LARGE_DONATION_USD = 500;
  const CUSTOM_SLOTS = Object.freeze([1, 2, 3, 4, 5]);
  const CUSTOM_DAYS = Object.freeze([7, 14, 25, 50, 100]);
  const CUSTOM_MIN_PER_CHECK_CENTS = 5;
  const RECEIPT_STORAGE_KEY = "shardbee.donations.v1";
  const MAX_STORED_RECEIPTS = 100;

  const PINNED_CHAINS = Object.freeze({
    8453: Object.freeze({
      chainId: 8453,
      chainHex: "0x2105",
      slug: "base",
      name: "Base",
      shortName: "Base",
      nativeSymbol: "ETH",
      contract: CANONICAL_ESCROW_CONTRACT,
      tokens: Object.freeze({
        USDC: Object.freeze({
          symbol: "USDC",
          address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          decimals: 6,
          ticker: "base/usdc",
        }),
      }),
    }),
    42161: Object.freeze({
      chainId: 42161,
      chainHex: "0xa4b1",
      slug: "arbitrum",
      name: "Arbitrum One",
      shortName: "Arbitrum",
      nativeSymbol: "ETH",
      contract: CANONICAL_ESCROW_CONTRACT,
      tokens: Object.freeze({
        USDC: Object.freeze({
          symbol: "USDC",
          address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
          decimals: 6,
          ticker: "arbitrum/usdc",
        }),
        USDT: Object.freeze({
          symbol: "USDT",
          address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
          decimals: 6,
          ticker: "arbitrum/usdt",
        }),
      }),
    }),
    137: Object.freeze({
      chainId: 137,
      chainHex: "0x89",
      slug: "polygon",
      name: "Polygon PoS",
      shortName: "Polygon",
      nativeSymbol: "POL",
      contract: CANONICAL_ESCROW_CONTRACT,
      tokens: Object.freeze({
        USDC: Object.freeze({
          symbol: "USDC",
          address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
          decimals: 6,
          ticker: "polygon/usdc",
        }),
        USDT: Object.freeze({
          symbol: "USDT",
          address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
          decimals: 6,
          ticker: "polygon/usdt",
        }),
      }),
    }),
  });

  const HEX40_RE = /^0x[0-9a-fA-F]{40}$/;
  const HEX64_RE = /^0x[0-9a-fA-F]{64}$/;
  const HEX_ANY_RE = /^0x[0-9a-fA-F]*$/;

  function isAddress(val) {
    return typeof val === "string" && HEX40_RE.test(val.trim());
  }

  function normAddr(val) {
    if (!isAddress(val)) throw new Error("Invalid EVM address");
    return val.trim().toLowerCase();
  }

  function isBytes32(val) {
    return typeof val === "string" && HEX64_RE.test(val.trim());
  }

  function normBytes32(val) {
    if (!isBytes32(val)) throw new Error("Invalid bytes32 hex");
    return val.trim().toLowerCase();
  }

  function padAddrWord(addr) {
    return "000000000000000000000000" + normAddr(addr).slice(2);
  }

  function readWordHex(hexBody, wordIndex) {
    const start = wordIndex * 64;
    if (start + 64 > hexBody.length) throw new Error("Truncated ABI calldata");
    return hexBody.slice(start, start + 64);
  }

  function readUintWord(hexBody, wordIndex) {
    return BigInt("0x" + readWordHex(hexBody, wordIndex));
  }

  function readStrictAddrWord(hexBody, wordIndex) {
    const w = readWordHex(hexBody, wordIndex);
    if (w.slice(0, 24) !== "000000000000000000000000") {
      throw new Error("Non-zero high bits in ABI address word");
    }
    return "0x" + w.slice(24).toLowerCase();
  }

  function encodeBalanceOf(account) {
    return SEL_ERC20_BALANCE_OF + padAddrWord(account);
  }

  function encodeAllowance(owner, spender) {
    return SEL_ERC20_ALLOWANCE + padAddrWord(owner) + padAddrWord(spender);
  }

  function encodeGetBounty(bountyIdBytes32) {
    return SEL_GET_BOUNTY + normBytes32(bountyIdBytes32).slice(2);
  }

  function encodeReclaim(bountyIdBytes32) {
    return SEL_RECLAIM + normBytes32(bountyIdBytes32).slice(2);
  }

  function decodeUint256(hexData) {
    if (typeof hexData !== "string" || !HEX_ANY_RE.test(hexData) || hexData.length < 66) {
      throw new Error("Invalid uint256 RPC return");
    }
    return BigInt("0x" + hexData.slice(2, 66));
  }

  function decodeGetBounty(hexData) {
    if (typeof hexData !== "string" || !HEX_ANY_RE.test(hexData)) {
      throw new Error("Invalid getBounty RPC return");
    }
    const body = hexData.slice(2);
    if (body.length < 7 * 64) {
      throw new Error("Truncated getBounty return data");
    }
    const sponsor = readStrictAddrWord(body, 0);
    const claimDeadline = Number(readUintWord(body, 1));
    const threshold = Number(readUintWord(body, 2));
    const token = readStrictAddrWord(body, 3);
    const deposited = readUintWord(body, 4);
    const remaining = readUintWord(body, 5);
    const verOffBytes = Number(readUintWord(body, 6));
    if (verOffBytes % 32 !== 0) throw new Error("Unaligned verifiers offset");
    const verWord = verOffBytes / 32;
    const vLen = Number(readUintWord(body, verWord));
    if (vLen < 0 || vLen > 7) throw new Error("Unexpected verifier count");
    const verifiers = [];
    for (let i = 0; i < vLen; i += 1) {
      verifiers.push(readStrictAddrWord(body, verWord + 1 + i));
    }
    return {
      exists: sponsor !== ZERO_ADDRESS,
      sponsor,
      claimDeadline,
      threshold,
      token,
      deposited,
      remaining,
      verifiers,
    };
  }

  function formatUnits(atomicBigInt, decimals) {
    const val = BigInt(atomicBigInt);
    const dec = Number(decimals || 6);
    if (val < 0n) return "-" + formatUnits(-val, dec);
    const base = 10n ** BigInt(dec);
    const whole = val / base;
    const frac = val % base;
    if (frac === 0n) return whole.toString();
    const fracStr = frac.toString().padStart(dec, "0").replace(/0+$/, "");
    return whole.toString() + "." + fracStr;
  }

  const WHOLE_CENTS_RE = /^(?:0|[1-9][0-9]{0,11})(?:\.[0-9]{1,2})?$/;

  function parseWholeCentsToAtomic(amountRaw, decimals) {
    const dec = Number(decimals || 6);
    if (dec < 2) throw new Error("Unsupported token decimals");
    const s = String(amountRaw === undefined || amountRaw === null ? "" : amountRaw).trim();
    if (!WHOLE_CENTS_RE.test(s)) {
      throw new Error("Donation amount must be a decimal in whole cents (e.g. 10 or 10.50)");
    }
    const parts = s.split(".");
    const whole = BigInt(parts[0]);
    const frac = BigInt((parts[1] || "").padEnd(2, "0"));
    const cents = whole * 100n + frac;
    if (cents < 500n) throw new Error("Minimum donation is $5.00");
    const amountAtomic = cents * (10n ** BigInt(dec - 2));
    return { cents, amountAtomic };
  }

  function formatSeederCount(n) {
    return n === 1 ? "1 seeder" : n + " seeders";
  }

  function formatFloorError(slots, days, minCents) {
    const c = BigInt(minCents);
    const usd = "$" + (c / 100n).toString() + "." + (c % 100n).toString().padStart(2, "0");
    return (
      formatSeederCount(slots) + " for " + days + " days needs at least " + usd +
      ". Increase the amount, or choose fewer seeders or days."
    );
  }

  function formatPreviewRate(amountPerEpochAtomic, decimals) {
    const dec = Number(decimals || 6);
    const val = BigInt(amountPerEpochAtomic);
    const units4 = dec >= 4 ? val / (10n ** BigInt(dec - 4)) : val * (10n ** BigInt(4 - dec));
    let frac = (units4 % 10000n).toString().padStart(4, "0").replace(/0+$/, "");
    if (frac.length < 2) frac = frac.padEnd(2, "0");
    return "$" + (units4 / 10000n).toString() + "." + frac;
  }

  function normalizeCustomChoice(custom) {
    if (custom === null || custom === undefined) return null;
    if (typeof custom !== "object") throw new Error("Invalid seeders or days selection");
    const { slots, days } = custom;
    if (
      typeof slots !== "number" || !Number.isInteger(slots) || !CUSTOM_SLOTS.includes(slots) ||
      typeof days !== "number" || !Number.isInteger(days) || !CUSTOM_DAYS.includes(days)
    ) {
      throw new Error("Invalid seeders or days selection");
    }
    return { slots, days };
  }

  function minCustomCents(slots, days) {
    const c = normalizeCustomChoice({ slots, days });
    const needed = BigInt(CUSTOM_MIN_PER_CHECK_CENTS) * BigInt(c.slots) * BigInt(c.days) * 2n;
    return needed > 500n ? needed : 500n;
  }

  function computeExpectedRecipe(amountAtomic, decimals, custom) {
    const choice = normalizeCustomChoice(custom);
    const dec = Number(decimals || 6);
    const centUnit = 10n ** BigInt(dec - 2);
    if (amountAtomic <= 0n || amountAtomic % centUnit !== 0n) {
      throw new Error("Quote amount_atomic must be an exact whole-cent amount");
    }
    const cents = amountAtomic / centUnit;
    if (cents < 500n) throw new Error("Quote amount below $5.00 minimum");
    let maxSlots = cents < 2500n ? 2 : 5;
    let durationEpochs = cents < 10000n ? 50 : 100;
    if (choice) {
      const minCents = minCustomCents(choice.slots, choice.days);
      if (cents < minCents) {
        throw new Error(formatFloorError(choice.slots, choice.days, minCents));
      }
      maxSlots = choice.slots;
      durationEpochs = choice.days * 2;
    }
    const epochLengthS = 43200;
    const claimGraceDays = 14;
    const durationS = durationEpochs * epochLengthS;
    const claimGraceS = claimGraceDays * 86400;
    const divisor = BigInt(maxSlots * durationEpochs);
    const amountPerEpochAtomic = amountAtomic / divisor;
    return {
      cents,
      maxSlots,
      durationEpochs,
      epochLengthS,
      claimGraceDays,
      durationS,
      claimGraceS,
      amountPerEpochAtomic,
      amountPerEpoch: formatUnits(amountPerEpochAtomic, dec),
      isLargeDonation: cents >= 50000n,
    };
  }

  const KECCAK_MASK64 = (1n << 64n) - 1n;
  const KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
  ];
  const KECCAK_RHO = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
  ];
  const KECCAK_PI = Array.from({ length: 25 }, (_, i) => {
    const x = i % 5;
    const y = Math.floor(i / 5);
    return y + 5 * ((2 * x + 3 * y) % 5);
  });

  function keccak256Hex(hexNoPrefix) {
    const rawLen = hexNoPrefix.length / 2;
    const rate = 136;
    const rem = rawLen % rate;
    const padLen = rate - rem;
    const padded = new Uint8Array(rawLen + padLen);
    for (let i = 0; i < rawLen; i += 1) {
      padded[i] = Number.parseInt(hexNoPrefix.slice(i * 2, i * 2 + 2), 16);
    }
    if (padLen === 1) {
      padded[rawLen] = 0x81;
    } else {
      padded[rawLen] = 0x01;
      padded[padded.length - 1] = 0x80;
    }
    const st = new Array(25).fill(0n);
    const b = new Array(25).fill(0n);
    for (let off = 0; off < padded.length; off += rate) {
      for (let lane = 0; lane < 17; lane += 1) {
        let w = 0n;
        const base = off + lane * 8;
        for (let k = 7; k >= 0; k -= 1) w = (w << 8n) | BigInt(padded[base + k]);
        st[lane] ^= w;
      }
      for (let rnd = 0; rnd < 24; rnd += 1) {
        const c = [0, 1, 2, 3, 4].map(
          (x) => st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]
        );
        const d = [0, 1, 2, 3, 4].map((x) => {
          const r = c[(x + 1) % 5];
          return c[(x + 4) % 5] ^ (((r << 1n) & KECCAK_MASK64) | (r >> 63n));
        });
        for (let y = 0; y < 25; y += 5) {
          for (let x = 0; x < 5; x += 1) st[y + x] ^= d[x];
        }
        for (let i = 0; i < 25; i += 1) {
          const r = BigInt(KECCAK_RHO[i]);
          const v = st[i];
          b[KECCAK_PI[i]] =
            r === 0n ? v : ((v << r) & KECCAK_MASK64) | (v >> (64n - r));
        }
        for (let y = 0; y < 25; y += 5) {
          for (let x = 0; x < 5; x += 1) {
            st[y + x] =
              b[y + x] ^ ((~b[y + ((x + 1) % 5)] & KECCAK_MASK64) & b[y + ((x + 2) % 5)]);
          }
        }
        st[0] ^= KECCAK_RC[rnd];
      }
    }
    let out = "0x";
    for (let lane = 0; lane < 4; lane += 1) {
      let w = st[lane];
      for (let k = 0; k < 8; k += 1) {
        out += Number(w & 0xffn).toString(16).padStart(2, "0");
        w >>= 8n;
      }
    }
    return out;
  }

  function bountyIdOf(sponsor, salt) {
    return keccak256Hex(padAddrWord(sponsor) + normBytes32(salt).slice(2));
  }

  function toChecksumAddr(addr) {
    const body = normAddr(addr).slice(2);
    let asciiHex = "";
    for (let i = 0; i < body.length; i += 1) asciiHex += body.charCodeAt(i).toString(16).padStart(2, "0");
    const h = keccak256Hex(asciiHex).slice(2);
    let out = "0x";
    for (let i = 0; i < 40; i += 1) {
      out += body[i] >= "a" && Number.parseInt(h[i], 16) >= 8 ? body[i].toUpperCase() : body[i];
    }
    return out;
  }

  async function sha256Hex(str) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
      throw new Error("Secure context (HTTPS) required for cryptographic quote verification");
    }
    const h = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(str)));
    return Array.from(new Uint8Array(h), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function jcsStringify(val) {
    if (val === null || typeof val !== "object") return JSON.stringify(val);
    if (Array.isArray(val)) return "[" + val.map(jcsStringify).join(",") + "]";
    return "{" + Object.keys(val).sort().map((k) => JSON.stringify(k) + ":" + jcsStringify(val[k])).join(",") + "}";
  }

  async function deriveDonationSalt(p) {
    const hex64 = /^[0-9a-f]{64}$/;
    const pubPk = String(p.publisherPubkey || "").trim().toLowerCase();
    const mEventId = String(p.manifestEventId || "").trim().toLowerCase();
    const mDigest = String(p.manifestDigest || "").trim().toLowerCase();
    const btmh = String(p.btmh || "").trim().toLowerCase();
    const rev = String(p.revision || "").trim().toLowerCase();
    if (!hex64.test(pubPk) || !hex64.test(mEventId) || !hex64.test(mDigest) || !hex64.test(btmh) || !/^[0-9a-f]{40}$/.test(rev)) {
      throw new Error("Invalid canonical manifest or publisher field for D1 salt");
    }
    const verifiers = (p.verifiers || []).map((v) => {
      const npk = String((v && v.nostr_pubkey) || "").trim().toLowerCase();
      if (!hex64.test(npk)) throw new Error("Invalid verifier nostr_pubkey");
      return { address: toChecksumAddr(v.address), nostr_pubkey: npk };
    }).sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
    const offerNonce = await sha256Hex("shardbee.donation.v1:" + (p.recipeVersion || "v1") + ":" + mEventId);
    const terms = {
      schema: "shardbee.bounty.offer.v1",
      manifest_digest: mDigest,
      manifest_event_id: mEventId,
      repo: String(p.repo || ""),
      revision: rev,
      btmh,
      chain_asset: String(p.chainAsset || "").toLowerCase(),
      amount_per_epoch: String(p.amountPerEpoch),
      max_slots: Number(p.maxSlots),
      budget: String(p.budget),
      epoch_length_s: Number(p.epochLengthS),
      challenge_deadline_s: 30,
      k_blocks: 4,
      start_at: Number(p.startAt),
      end_at: Number(p.endAt),
      settlement: {
        mode: "evm_escrow_v1",
        chain_id: Number(p.chainId),
        contract: toChecksumAddr(p.contract),
        token: toChecksumAddr(p.token),
        sponsor_address: toChecksumAddr(p.sponsorAddress),
        offer_nonce: offerNonce,
        verifiers,
        threshold: Number(p.threshold),
        claim_deadline: Number(p.claimDeadline),
      },
    };
    return "0x" + (await sha256Hex(jcsStringify(["shardbee.evm_escrow.v1", pubPk, terms])));
  }

  function parseChainId(raw) {
    if (typeof raw === "number" && Number.isInteger(raw)) return raw;
    if (typeof raw === "string") {
      const s = raw.trim();
      if (s.startsWith("0x") || s.startsWith("0X")) return Number.parseInt(s, 16);
      if (/^\d+$/.test(s)) return Number.parseInt(s, 10);
    }
    return NaN;
  }

  function validatePinnedVerifiers(verifiers) {
    if (!Array.isArray(verifiers) || verifiers.length !== 3) {
      throw new Error("ShardBee public verifiers are not configured");
    }
    const out = [];
    let prev = 0n;
    for (let i = 0; i < verifiers.length; i += 1) {
      const a = normAddr(verifiers[i]);
      if (a === ZERO_ADDRESS) throw new Error("Zero address in public verifiers");
      const n = BigInt(a);
      if (n <= prev) throw new Error("Public verifiers must be strictly ascending");
      prev = n;
      out.push(a);
    }
    return out;
  }

  function assertZeroTxValue(tx) {
    if (!tx || typeof tx !== "object") throw new Error("Missing transaction object");
    if (tx.value !== undefined && tx.value !== null && tx.value !== "0x0" && tx.value !== "0x00" && tx.value !== 0) {
      if (BigInt(tx.value) !== 0n) throw new Error("Non-zero native transaction value rejected");
    }
  }

  /**
   * Independently verify every prepared transaction field with BigInt against pinned constants (D7).
   */
  async function verifyPreparedQuote(quote, opts) {
    const o = opts || {};
    const pinnedVerifiers = validatePinnedVerifiers(
      o.pinnedVerifiers !== undefined ? o.pinnedVerifiers : PINNED_PUBLIC_VERIFIERS
    );
    const pinnedContract = normAddr(o.pinnedContract || CANONICAL_ESCROW_CONTRACT);
    if (!quote || typeof quote !== "object") throw new Error("Invalid donation quote");

    const chainId = Number(quote.chain_id);
    const chain = PINNED_CHAINS[chainId];
    if (!chain) throw new Error("Unsupported chain_id " + chainId);
    if (o.expectedChainId !== undefined && Number(o.expectedChainId) !== chainId) {
      throw new Error("Quote chain_id does not match requested chain");
    }
    const tokSym = String(quote.token_symbol || "").toUpperCase();
    const tok = chain.tokens[tokSym];
    if (!tok) throw new Error("Unsupported token " + tokSym + " on " + chain.name);
    if (o.expectedToken !== undefined && String(o.expectedToken).toUpperCase() !== tokSym) {
      throw new Error("Quote token does not match requested token");
    }

    const pinnedToken = normAddr(tok.address);
    if (normAddr(quote.contract) !== pinnedContract) {
      throw new Error("Quote contract does not match pinned ShardBeeEscrow address");
    }
    if (normAddr(quote.token_address) !== pinnedToken) {
      throw new Error("Quote token address does not match pinned token");
    }
    const sponsor = normAddr(quote.sponsor_address);
    if (sponsor === ZERO_ADDRESS) throw new Error("Zero sponsor address rejected");
    if (o.expectedSponsor && normAddr(o.expectedSponsor) !== sponsor) {
      throw new Error("Quote sponsor does not match connected wallet");
    }

    // Bind model identity (npub, repo, revision, manifest_event_id, manifest_digest, btmh) when supplied
    const qModel = quote.model;
    if (!qModel || typeof qModel !== "object") {
      throw new Error("Quote missing model identity");
    }
    for (const [exp, got, label, ci] of [
      [o.expectedNpub, qModel.npub, "model npub", false],
      [o.expectedRepo, qModel.repo, "model repo", false],
      [o.expectedRev, qModel.revision, "model revision", true],
      [o.expectedManifestEventId, qModel.manifest_event_id, "manifest_event_id", true],
      [o.expectedManifestDigest, qModel.manifest_digest, "manifest_digest", true],
      [o.expectedBtmh, qModel.btmh, "btmh", true],
    ]) {
      if (exp !== undefined && exp !== null && String(exp) !== "") {
        const a = ci ? String(got || "").toLowerCase() : String(got || "");
        const b = ci ? String(exp).toLowerCase() : String(exp);
        if (a !== b) throw new Error("Quote " + label + " does not match requested release");
      }
    }
    if (o.expectedPublisher) {
      const wantPub = String(o.expectedPublisher).trim().toLowerCase();
      const gotNpub = String(quote.publisher_npub || "").trim().toLowerCase();
      const gotPk = String(quote.publisher_pubkey || "").trim().toLowerCase();
      if (wantPub !== gotNpub && wantPub !== gotPk) {
        throw new Error("Quote publisher does not match expected donation publisher");
      }
    }
    if (o.expectedPublisherPubkey) {
      const wantPk = String(o.expectedPublisherPubkey).trim().toLowerCase();
      const gotPk = String(quote.publisher_pubkey || "").trim().toLowerCase();
      if (wantPk !== gotPk) {
        throw new Error("Quote publisher_pubkey does not match expected donation publisher");
      }
    }
    if (quote.recipe_version !== undefined && quote.recipe_version !== "v1") {
      throw new Error("Unsupported donation recipe_version");
    }

    const amountAtomic = BigInt(String(quote.amount_atomic || "0"));
    if (amountAtomic <= 0n) throw new Error("Quote amount_atomic must be positive");
    if (o.expectedAmount !== undefined && o.expectedAmount !== null) {
      const parsedAmt = parseWholeCentsToAtomic(o.expectedAmount, tok.decimals);
      if (amountAtomic !== parsedAmt.amountAtomic) {
        throw new Error("Quote amount_atomic does not match typed donation amount");
      }
    }
    if (o.expectedAmountAtomic !== undefined && o.expectedAmountAtomic !== null) {
      if (amountAtomic !== BigInt(o.expectedAmountAtomic)) {
        throw new Error("Quote amount_atomic mismatch");
      }
    }

    // Bind D11 economics, timing window, and claim_deadline
    const expRecipe = computeExpectedRecipe(
      amountAtomic,
      tok.decimals,
      normalizeCustomChoice(o.expectedCustom)
    );
    if (quote.max_slots !== undefined && Number(quote.max_slots) !== expRecipe.maxSlots) {
      throw new Error("Quote max_slots does not match D11 recipe");
    }
    if (
      quote.duration_epochs !== undefined &&
      Number(quote.duration_epochs) !== expRecipe.durationEpochs
    ) {
      throw new Error("Quote duration_epochs does not match D11 recipe");
    }
    if (
      quote.epoch_length_s !== undefined &&
      Number(quote.epoch_length_s) !== expRecipe.epochLengthS
    ) {
      throw new Error("Quote epoch_length_s does not match D11 recipe");
    }
    if (
      quote.claim_grace_days !== undefined &&
      Number(quote.claim_grace_days) !== expRecipe.claimGraceDays
    ) {
      throw new Error("Quote claim_grace_days does not match D11 recipe");
    }
    if (quote.amount_per_epoch !== undefined) {
      const gotPerEp = String(quote.amount_per_epoch).trim();
      if (gotPerEp !== expRecipe.amountPerEpoch) {
        // Also compare normalized trailing-zero decimal forms
        const normGot = gotPerEp.includes(".") ? gotPerEp.replace(/\.?0+$/, "") : gotPerEp;
        const normExp = expRecipe.amountPerEpoch.includes(".")
          ? expRecipe.amountPerEpoch.replace(/\.?0+$/, "")
          : expRecipe.amountPerEpoch;
        if (normGot !== normExp) {
          throw new Error("Quote amount_per_epoch does not match D11 recipe");
        }
      }
    }

    const startAt = Number(quote.start_at);
    if (!Number.isInteger(startAt) || startAt <= 0) {
      throw new Error("Quote start_at must be a positive integer");
    }
    if (o.nowSec !== undefined && o.nowSec !== null) {
      if (Math.abs(startAt - Number(o.nowSec)) >= 600) {
        throw new Error("Quote start_at is outside the +/- 600s clock window");
      }
    }
    const claimDeadline = BigInt(String(quote.claim_deadline || "0"));
    if (claimDeadline <= 0n || claimDeadline >= (1n << 64n)) {
      throw new Error("Quote claim_deadline out of uint64 range");
    }
    const expectedWindowS = BigInt(expRecipe.durationS + expRecipe.claimGraceS);
    if (claimDeadline - BigInt(startAt) !== expectedWindowS) {
      throw new Error("Quote claim_deadline - start_at does not match D11 duration + grace");
    }
    if (quote.end_at !== undefined && Number(quote.end_at) - startAt !== expRecipe.durationS) {
      throw new Error("Quote end_at does not match D11 duration");
    }

    const threshold = Number(quote.threshold);
    if (threshold !== PINNED_PUBLIC_VERIFIER_THRESHOLD) {
      throw new Error("Quote threshold must equal 2");
    }
    if (!Array.isArray(quote.verifiers) || quote.verifiers.length !== 3) {
      throw new Error("Quote verifiers must contain 3 public verifiers");
    }
    for (let i = 0; i < 3; i += 1) {
      const vAddr = normAddr(quote.verifiers[i] && quote.verifiers[i].address);
      if (vAddr !== pinnedVerifiers[i]) {
        throw new Error("Quote verifier mismatch at index " + i);
      }
    }

    const salt = normBytes32(quote.salt);
    const expectedSalt = await deriveDonationSalt({
      publisherPubkey: quote.publisher_pubkey,
      manifestDigest: o.expectedManifestDigest || qModel.manifest_digest,
      manifestEventId: o.expectedManifestEventId || qModel.manifest_event_id,
      repo: o.expectedRepo !== undefined ? o.expectedRepo : qModel.repo,
      revision: o.expectedRev || qModel.revision,
      btmh: o.expectedBtmh || qModel.btmh,
      chainAsset: tok.ticker,
      amountPerEpoch: expRecipe.amountPerEpoch,
      maxSlots: expRecipe.maxSlots,
      budget: formatUnits(amountAtomic, tok.decimals),
      epochLengthS: expRecipe.epochLengthS,
      startAt,
      endAt: startAt + expRecipe.durationS,
      chainId,
      contract: pinnedContract,
      token: pinnedToken,
      sponsorAddress: sponsor,
      verifiers: quote.verifiers,
      threshold,
      claimDeadline: Number(claimDeadline),
      recipeVersion: "v1",
    });
    if (expectedSalt !== salt) {
      throw new Error("Quote salt does not match canonical D1 immutable terms");
    }
    const bid32 = normBytes32(quote.bounty_id_bytes32);
    if (bountyIdOf(sponsor, salt) !== bid32) {
      throw new Error("Quote bounty_id_bytes32 does not match bountyIdOf(sponsor, salt)");
    }
    const txs = quote.transactions;
    if (!txs || typeof txs !== "object") throw new Error("Quote missing transactions");

    // 1. Verify approve(contract, amountAtomic)
    const txApp = txs.approve;
    assertZeroTxValue(txApp);
    if (normAddr(txApp.to) !== pinnedToken) throw new Error("approve.to mismatch");
    if (typeof txApp.data !== "string" || !HEX_ANY_RE.test(txApp.data)) {
      throw new Error("approve.data invalid hex");
    }
    if (txApp.data.slice(0, 10).toLowerCase() !== SEL_ERC20_APPROVE) {
      throw new Error("approve selector mismatch");
    }
    const appBody = txApp.data.slice(10);
    if (appBody.length !== 128) throw new Error("approve calldata length mismatch");
    if (readStrictAddrWord(appBody, 0) !== pinnedContract) {
      throw new Error("approve spender mismatch");
    }
    if (readUintWord(appBody, 1) !== amountAtomic) {
      throw new Error("approve amount mismatch");
    }

    // 2. Verify approve_zero(contract, 0)
    const txApp0 = txs.approve_zero;
    assertZeroTxValue(txApp0);
    if (normAddr(txApp0.to) !== pinnedToken) throw new Error("approve_zero.to mismatch");
    if (typeof txApp0.data !== "string" || !HEX_ANY_RE.test(txApp0.data)) {
      throw new Error("approve_zero.data invalid hex");
    }
    if (txApp0.data.slice(0, 10).toLowerCase() !== SEL_ERC20_APPROVE) {
      throw new Error("approve_zero selector mismatch");
    }
    const app0Body = txApp0.data.slice(10);
    if (app0Body.length !== 128) throw new Error("approve_zero calldata length mismatch");
    if (readStrictAddrWord(app0Body, 0) !== pinnedContract) {
      throw new Error("approve_zero spender mismatch");
    }
    if (readUintWord(app0Body, 1) !== 0n) {
      throw new Error("approve_zero amount must be 0");
    }

    // 3. Verify createBounty(salt, token, amount, claimDeadline, verifiers[], threshold)
    const txCb = txs.create_bounty;
    assertZeroTxValue(txCb);
    if (normAddr(txCb.to) !== pinnedContract) throw new Error("create_bounty.to mismatch");
    if (typeof txCb.data !== "string" || !HEX_ANY_RE.test(txCb.data)) {
      throw new Error("create_bounty.data invalid hex");
    }
    if (txCb.data.slice(0, 10).toLowerCase() !== SEL_CREATE_BOUNTY) {
      throw new Error("create_bounty selector mismatch");
    }
    const cbBody = txCb.data.slice(10);
    if (cbBody.length !== (6 + 1 + 3) * 64) {
      throw new Error("create_bounty calldata length mismatch");
    }
    if ("0x" + readWordHex(cbBody, 0).toLowerCase() !== salt) {
      throw new Error("create_bounty salt mismatch");
    }
    if (readStrictAddrWord(cbBody, 1) !== pinnedToken) {
      throw new Error("create_bounty token mismatch");
    }
    if (readUintWord(cbBody, 2) !== amountAtomic) {
      throw new Error("create_bounty amount mismatch");
    }
    if (readUintWord(cbBody, 3) !== claimDeadline) {
      throw new Error("create_bounty claimDeadline mismatch");
    }
    if (readUintWord(cbBody, 4) !== 192n) {
      throw new Error("create_bounty verifiers offset mismatch");
    }
    if (readUintWord(cbBody, 5) !== BigInt(PINNED_PUBLIC_VERIFIER_THRESHOLD)) {
      throw new Error("create_bounty threshold mismatch");
    }
    if (readUintWord(cbBody, 6) !== 3n) {
      throw new Error("create_bounty verifiers length mismatch");
    }
    for (let i = 0; i < 3; i += 1) {
      if (readStrictAddrWord(cbBody, 7 + i) !== pinnedVerifiers[i]) {
        throw new Error("create_bounty verifier address mismatch at index " + i);
      }
    }

    return {
      chain,
      token: tok,
      contract: pinnedContract,
      sponsor,
      amountAtomic,
      claimDeadline: Number(claimDeadline),
      verifiers: pinnedVerifiers,
      salt,
      bountyIdBytes32: bid32,
      recipe: expRecipe,
    };
  }

  function formatManualAddNetwork(chainId) {
    const chain = PINNED_CHAINS[Number(chainId)];
    if (!chain) return "Add Chain ID " + chainId + " manually in your wallet settings.";
    return (
      chain.name +
      " (Chain ID " +
      chain.chainId +
      ", Currency: " +
      chain.nativeSymbol +
      ") is not configured in your wallet yet. Add " +
      chain.name +
      " in your wallet network settings, then retry."
    );
  }

  function isUserRejection(err) {
    if (!err) return false;
    const code = err.code !== undefined ? err.code : err.cause && err.cause.code;
    return code === 4001 || code === "ACTION_REJECTED";
  }

  function isBountyExistsError(err) {
    if (!err) return false;
    const text = [
      err.message,
      err.data,
      err.cause && err.cause.message,
      err.cause && err.cause.data,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return text.includes("bountyexists") || text.includes(SEL_ERR_BOUNTY_EXISTS);
  }

  /**
   * EIP-6963 discovery with window.ethereum fallback (plain-text names ONLY; announced icons ignored).
   */
  function discoverWallets(win, timeoutMs) {
    const w = win || (typeof window !== "undefined" ? window : null);
    const waitMs = typeof timeoutMs === "number" ? timeoutMs : 120;
    return new Promise((resolve) => {
      if (!w) {
        resolve([]);
        return;
      }
      const found = [];
      const seenProviders = new Set();

      function onAnnounce(ev) {
        const detail = ev && ev.detail;
        if (!detail || !detail.provider || typeof detail.provider.request !== "function") return;
        if (seenProviders.has(detail.provider)) return;
        seenProviders.add(detail.provider);
        const info = detail.info || {};
        // Plain-text name only; ignore info.icon strictly (D6).
        const rawName = typeof info.name === "string" && info.name.trim() ? info.name.trim() : "Browser Wallet";
        const rdns = typeof info.rdns === "string" ? info.rdns.trim() : "";
        found.push({
          id: (typeof info.uuid === "string" && info.uuid) || rdns || "eip6963-" + found.length,
          name: rawName.slice(0, 64),
          rdns: rdns.slice(0, 128),
          source: "eip6963",
          provider: detail.provider,
        });
      }

      if (typeof w.addEventListener === "function" && typeof w.dispatchEvent === "function") {
        w.addEventListener("eip6963:announceProvider", onAnnounce);
        try {
          const EventCtor = w.Event || (typeof Event !== "undefined" ? Event : null);
          if (EventCtor) w.dispatchEvent(new EventCtor("eip6963:requestProvider"));
        } catch (_e) {
          // Ignore dispatch error in non-DOM runtimes.
        }
      }

      setTimeout(() => {
        if (typeof w.removeEventListener === "function") {
          w.removeEventListener("eip6963:announceProvider", onAnnounce);
        }
        if (w.ethereum && typeof w.ethereum.request === "function" && !seenProviders.has(w.ethereum)) {
          found.push({
            id: "injected-ethereum",
            name: "Injected Browser Wallet",
            rdns: "",
            source: "window.ethereum",
            provider: w.ethereum,
          });
        }
        resolve(found);
      }, waitMs);
    });
  }

  function defaultStorage() {
    if (typeof window === "undefined") return null;
    try {
      return window.localStorage || null;
    } catch (_e) {
      return null;
    }
  }

  function loadReceipts(storage) {
    const st = storage || defaultStorage();
    if (!st) return [];
    try {
      const raw = st.getItem(RECEIPT_STORAGE_KEY);
      if (!raw) return [];
      const arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr : [];
    } catch (_e) {
      return [];
    }
  }

  function saveReceipt(receipt, storage) {
    const st = storage || defaultStorage();
    if (!st || !receipt || !receipt.bounty_id_bytes32) return;
    const list = loadReceipts(st).filter(
      (r) =>
        !(
          Number(r.chain_id) === Number(receipt.chain_id) &&
          String(r.bounty_id_bytes32 || "").toLowerCase() ===
            String(receipt.bounty_id_bytes32 || "").toLowerCase()
        )
    );
    list.unshift(receipt);
    if (list.length > MAX_STORED_RECEIPTS) list.length = MAX_STORED_RECEIPTS;
    try {
      st.setItem(RECEIPT_STORAGE_KEY, JSON.stringify(list));
    } catch (_e) {
      // Storage quota or private mode: ignore silently.
    }
  }

  function makeReceiptObject(quote, extra) {
    const x = extra || {};
    return {
      schema: "shardbee.donation.receipt.v1",
      saved_at: Math.floor(Date.now() / 1000),
      chain_id: Number(quote.chain_id),
      chain_name: quote.chain_name,
      chain_asset: quote.chain_asset,
      contract: quote.contract,
      token_symbol: quote.token_symbol,
      token_address: quote.token_address,
      token_decimals: Number(quote.token_decimals || 6),
      sponsor_address: quote.sponsor_address,
      amount_decimal: quote.amount_decimal,
      amount_atomic: String(quote.amount_atomic),
      start_at: Number(quote.start_at),
      end_at: Number(quote.end_at),
      claim_deadline: Number(quote.claim_deadline),
      salt: quote.salt,
      bounty_id: quote.bounty_id,
      bounty_id_bytes32: quote.bounty_id_bytes32,
      model: quote.model || null,
      tx_hash: x.txHash || null,
      approve_tx_hash: x.approveTxHash || null,
      state: x.state || "funded",
    };
  }

  function parseBountyCreatedFromReceipt(txReceipt, expectedContract) {
    if (!txReceipt || !Array.isArray(txReceipt.logs)) return null;
    const wantContract = normAddr(expectedContract || CANONICAL_ESCROW_CONTRACT);
    for (let i = 0; i < txReceipt.logs.length; i += 1) {
      const lg = txReceipt.logs[i];
      if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 4) continue;
      if (lg.address && normAddr(lg.address) !== wantContract) continue;
      if (String(lg.topics[0] || "").toLowerCase() !== TOPIC_BOUNTY_CREATED) continue;
      return {
        bountyIdBytes32: normBytes32(lg.topics[1]),
        sponsor: readStrictAddrWord(String(lg.topics[2]).slice(2), 0),
        token: readStrictAddrWord(String(lg.topics[3]).slice(2), 0),
      };
    }
    return null;
  }

  function createDonationEngine(opts) {
    const o = opts || {};
    const fetchFn = o.fetchFn || (typeof fetch === "function" ? fetch.bind(globalThis) : null);
    const sleepFn = o.sleepFn || ((ms) => new Promise((r) => setTimeout(r, ms)));
    const nowSecFn = o.nowSecFn || (() => Math.floor(Date.now() / 1000));
    const storage = o.storage !== undefined ? o.storage : defaultStorage();
    const pinnedVerifiers = o.pinnedVerifiers !== undefined ? o.pinnedVerifiers : PINNED_PUBLIC_VERIFIERS;
    const pinnedContract = normAddr(o.pinnedContract || CANONICAL_ESCROW_CONTRACT);
    const pollIntervalMs = typeof o.pollIntervalMs === "number" ? o.pollIntervalMs : 1500;
    const pollTimeoutMs = typeof o.pollTimeoutMs === "number" ? o.pollTimeoutMs : 90000;
    const catalogPollTimeoutMs = typeof o.catalogPollTimeoutMs === "number" ? o.catalogPollTimeoutMs : 120000;

    async function fetchJson(path) {
      if (!fetchFn) throw new Error("fetch unavailable");
      const res = await fetchFn(path, {
        method: "GET",
        credentials: "omit",
        headers: { Accept: "application/json" },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = (data && data.error) || "HTTP " + res.status;
        const err = new Error(msg);
        err.status = res.status;
        throw err;
      }
      return data;
    }

    async function switchChain(provider, targetChainId, retryHint) {
      const chain = PINNED_CHAINS[Number(targetChainId)];
      if (!chain) throw new Error("Unsupported chain " + targetChainId);
      const curHex = await provider.request({ method: "eth_chainId" });
      if (parseChainId(curHex) === chain.chainId) return chain;
      try {
        await provider.request({
          method: "wallet_switchEthereumChain",
          params: [{ chainId: chain.chainHex }],
        });
      } catch (err) {
        if (err && Number(err.code) === 4902) {
          const e = new Error(formatManualAddNetwork(chain.chainId));
          e.code = 4902;
          throw e;
        }
        if (isUserRejection(err)) {
          const e = new Error("Network switch cancelled in wallet.");
          e.code = 4001;
          throw e;
        }
        throw err;
      }
      // Some mobile wallets (e.g. Trust Wallet) resolve the switch request
      // before eth_chainId reports the new chain, so poll briefly.
      let afterId = parseChainId(await provider.request({ method: "eth_chainId" }));
      for (let i = 0; i < 10 && afterId !== chain.chainId; i++) {
        await sleepFn(300);
        afterId = parseChainId(await provider.request({ method: "eth_chainId" }));
      }
      if (afterId !== chain.chainId) {
        throw new Error(
          "Your wallet did not switch to " + chain.name + ". Select " + chain.name +
            " in your wallet app, then " + (retryHint || "tap Connect Wallet & Donate again.")
        );
      }
      return chain;
    }

    async function connectWallet(provider) {
      const accounts = await provider.request({ method: "eth_requestAccounts" });
      if (!Array.isArray(accounts) || !accounts.length || !isAddress(accounts[0])) {
        throw new Error("No wallet account returned");
      }
      const account = normAddr(accounts[0]);
      let isSmartAccount = false;
      try {
        const code = await provider.request({ method: "eth_getCode", params: [account, "latest"] });
        if (typeof code === "string" && code !== "0x" && code !== "0x0" && code.length > 2) {
          isSmartAccount = true;
        }
      } catch (_e) {
        // Ignore eth_getCode failures on older providers.
      }
      return { account, isSmartAccount };
    }

    async function readAllowance(provider, tokenAddress, owner, spender) {
      const res = await provider.request({
        method: "eth_call",
        params: [{ to: tokenAddress, data: encodeAllowance(owner, spender) }, "latest"],
      });
      return decodeUint256(res);
    }

    async function readTokenBalance(provider, tokenAddress, owner) {
      const res = await provider.request({
        method: "eth_call",
        params: [{ to: tokenAddress, data: encodeBalanceOf(owner) }, "latest"],
      });
      return decodeUint256(res);
    }

    async function readOnChainBounty(provider, bountyIdBytes32) {
      const res = await provider.request({
        method: "eth_call",
        params: [{ to: pinnedContract, data: encodeGetBounty(bountyIdBytes32) }, "latest"],
      });
      return decodeGetBounty(res);
    }

    async function readChainTimestamp(provider) {
      const blk = await provider.request({
        method: "eth_getBlockByNumber",
        params: ["latest", false],
      });
      if (!blk || !blk.timestamp) throw new Error("Unable to read latest block timestamp");
      return Number(BigInt(blk.timestamp));
    }

    async function preflight(provider, account, chainId, tokenSymbol, amountAtomic) {
      const chain = PINNED_CHAINS[Number(chainId)];
      if (!chain) throw new Error("Unsupported chain " + chainId);
      const tok = chain.tokens[String(tokenSymbol || "").toUpperCase()];
      if (!tok) throw new Error("Unsupported token " + tokenSymbol + " on " + chain.name);

      const [nativeHex, escrowCode, tokenBal, allowance] = await Promise.all([
        provider.request({ method: "eth_getBalance", params: [account, "latest"] }),
        provider.request({ method: "eth_getCode", params: [pinnedContract, "latest"] }),
        readTokenBalance(provider, tok.address, account),
        readAllowance(provider, tok.address, account, pinnedContract),
      ]);
      const nativeBalance = BigInt(nativeHex || "0x0");
      const contractDeployed = typeof escrowCode === "string" && escrowCode.length > 2 && escrowCode !== "0x0";
      if (!contractDeployed) {
        throw new Error("ShardBeeEscrow contract bytecode not found on " + chain.name);
      }
      const needAmount = BigInt(amountAtomic);
      const warnings = [];
      if (nativeBalance <= 0n) {
        warnings.push("Your wallet has 0 " + chain.nativeSymbol + " on " + chain.name + " for transaction gas.");
      }
      if (tokenBal < needAmount) {
        let extra = "";
        if (tok.symbol === "USDC" && (chain.chainId === 137 || chain.chainId === 42161)) {
          extra = " Note: ShardBee uses native USDC on " + chain.name + " (not bridged USDC.e).";
        }
        warnings.push(
          "Insufficient " +
            tok.symbol +
            " balance (" +
            formatUnits(tokenBal, tok.decimals) +
            " available, " +
            formatUnits(needAmount, tok.decimals) +
            " needed)." +
            extra
        );
      }
      return {
        chain,
        token: tok,
        nativeBalance,
        tokenBalance: tokenBal,
        allowance,
        needsResetToZero: allowance > 0n && allowance < needAmount,
        needsApprove: allowance < needAmount,
        ok: nativeBalance > 0n && tokenBal >= needAmount,
        warnings,
      };
    }

    async function fetchPreparedQuote(params) {
      let choice = normalizeCustomChoice(params.custom);
      if (choice) {
        const pChain = PINNED_CHAINS[Number(params.chainId)];
        const pTok = pChain && pChain.tokens[String(params.token || "").toUpperCase()];
        const pDec = pTok ? pTok.decimals : 6;
        const parsed = parseWholeCentsToAtomic(params.amount, pDec);
        const defRecipe = computeExpectedRecipe(parsed.amountAtomic, pDec);
        if (
          choice.slots === defRecipe.maxSlots &&
          choice.days === Math.round(defRecipe.durationS / 86400)
        ) {
          choice = null;
        }
      }
      const qs = new URLSearchParams({
        npub: String(params.npub),
        repo: String(params.repo),
        chain_id: String(params.chainId),
        token: String(params.token).toUpperCase(),
        amount: String(params.amount),
        sponsor: normAddr(params.sponsor),
      });
      if (params.rev) qs.set("rev", String(params.rev));
      if (params.startAt !== undefined && params.startAt !== null) {
        qs.set("start_at", String(params.startAt));
      }
      if (choice) {
        qs.set("slots", String(choice.slots));
        qs.set("days", String(choice.days));
      }
      const quote = await fetchJson("/api/v1/donations/prepare?" + qs.toString());
      const verified = await verifyPreparedQuote(quote, {
        pinnedVerifiers,
        pinnedContract,
        expectedSponsor: params.sponsor,
        expectedChainId: params.chainId,
        expectedToken: params.token,
        expectedAmount: params.amount,
        expectedNpub: params.npub,
        expectedRepo: params.repo,
        expectedRev: params.rev,
        expectedManifestEventId: params.manifestEventId,
        expectedManifestDigest: params.manifestDigest,
        expectedBtmh: params.btmh,
        expectedPublisher: params.publisherNpub,
        expectedPublisherPubkey: params.publisherPubkey,
        expectedCustom: choice,
        nowSec: nowSecFn(),
      });
      return { quote, verified };
    }

    async function assertNoDrift(provider, expectedAccount, expectedChainId, quote) {
      const [accounts, curChainHex] = await Promise.all([
        provider.request({ method: "eth_accounts" }),
        provider.request({ method: "eth_chainId" }),
      ]);
      const activeAcc = Array.isArray(accounts) && accounts.length ? normAddr(accounts[0]) : "";
      if (activeAcc !== normAddr(expectedAccount)) {
        const err = new Error("Wallet account changed during donation flow; please restart with the active account.");
        err.code = "ACCOUNT_DRIFT";
        throw err;
      }
      const activeChain = parseChainId(curChainHex);
      if (activeChain !== Number(expectedChainId)) {
        const err = new Error("Wallet network changed during donation flow; switch back and retry.");
        err.code = "CHAIN_DRIFT";
        throw err;
      }
      if (quote && Number(quote.expires_at) > 0 && nowSecFn() > Number(quote.expires_at)) {
        const err = new Error("Donation quote expired; please re-quote.");
        err.code = "QUOTE_EXPIRED";
        throw err;
      }
    }

    async function pollAllowance(provider, tokenAddress, owner, predicate) {
      const deadline = Date.now() + pollTimeoutMs;
      while (Date.now() <= deadline) {
        const cur = await readAllowance(provider, tokenAddress, owner, pinnedContract);
        if (predicate(cur)) return cur;
        await sleepFn(pollIntervalMs);
      }
      throw new Error("Timed out waiting for token allowance update on-chain");
    }

    async function pollFundedOnChain(provider, bountyIdBytes32, expectedSponsor) {
      const want = normAddr(expectedSponsor);
      const deadline = Date.now() + pollTimeoutMs;
      while (Date.now() <= deadline) {
        try {
          const b = await readOnChainBounty(provider, bountyIdBytes32);
          if (b.exists && b.sponsor === want) return b;
        } catch (_e) {
          // Keep polling through temporary RPC hiccups.
        }
        await sleepFn(pollIntervalMs);
      }
      throw new Error("Timed out waiting for on-chain createBounty confirmation");
    }

    async function pollCatalogVisibility(bountyId) {
      const deadline = Date.now() + catalogPollTimeoutMs;
      while (Date.now() <= deadline) {
        try {
          const b = await fetchJson("/api/v1/bounties/" + encodeURIComponent(bountyId));
          if (b && b.bounty_id === bountyId) return b;
        } catch (_e) {
          // 404 expected until publisher publishes and catalog syncs.
        }
        await sleepFn(pollIntervalMs);
      }
      return null;
    }

    /**
     * Full donation execution pipeline (D5, D6, D7):
     * - Large donation (>= $500) requires confirmLargeDonation(quote) === true BEFORE any wallet prompt.
     * - Switches chain, preflights native gas + token balance + allowance.
     * - Resets allowance to 0 if 0 < allowance < amount (USDT quirk), approves exact amount,
     *   polls allowance (not receipt).
     * - Re-quotes right before createBounty, runs account/chain drift guard, confirms via
     *   getBounty(id).sponsor === account (survives speed-ups/replacements), handles BountyExists.
     * - Persists receipt to localStorage before awaiting publication, optionally polls catalog.
     */
    async function executeDonation(params) {
      const onState = typeof params.onState === "function" ? params.onState : () => {};
      const provider = params.provider;
      if (!provider || typeof provider.request !== "function") {
        throw new Error("No EIP-1193 wallet provider supplied");
      }

      // 1. Validate pinned verifiers & typed amount fail-closed before touching wallet
      validatePinnedVerifiers(pinnedVerifiers);
      const targetChain = PINNED_CHAINS[Number(params.chainId)];
      const targetTok =
        targetChain && targetChain.tokens[String(params.token || "").toUpperCase()];
      const targetDec = targetTok ? targetTok.decimals : 6;
      const parsedTypedAmt = parseWholeCentsToAtomic(params.amount, targetDec);
      const customChoice = normalizeCustomChoice(params.custom);
      if (customChoice) {
        computeExpectedRecipe(parsedTypedAmt.amountAtomic, targetDec, customChoice);
      }

      // 2. Large-donation check BEFORE any wallet prompt (Owner decision 5 / D5)
      let largeConfirmed = false;
      async function requireLargeConfirmation(amountStr) {
        onState("large_confirm", { amount: amountStr });
        if (typeof params.confirmLargeDonation !== "function") {
          const err = new Error("Large donation confirmation required before wallet prompt");
          err.code = "LARGE_CONFIRM_REQUIRED";
          throw err;
        }
        const confirmed = await params.confirmLargeDonation({
          amount: amountStr,
          chainId: Number(params.chainId),
          token: String(params.token).toUpperCase(),
        });
        if (!confirmed) {
          const err = new Error("Donation cancelled at large-donation confirmation.");
          err.code = "LARGE_CONFIRM_CANCELLED";
          throw err;
        }
        largeConfirmed = true;
      }
      if (parsedTypedAmt.cents >= BigInt(LARGE_DONATION_USD) * 100n) {
        await requireLargeConfirmation(formatUnits(parsedTypedAmt.amountAtomic, targetTok ? targetTok.decimals : 6));
      }

      // 3. Connect & switch chain
      const { account, isSmartAccount } = await connectWallet(provider);
      onState("connected", { account, isSmartAccount });
      await switchChain(provider, params.chainId);

      // 4. Fetch initial quote & verify with BigInt against full donor intent
      const quoteReq = {
        npub: params.npub,
        repo: params.repo,
        rev: params.rev,
        manifestEventId: params.manifestEventId,
        manifestDigest: params.manifestDigest,
        btmh: params.btmh,
        publisherNpub: params.publisherNpub,
        publisherPubkey: params.publisherPubkey,
        chainId: params.chainId,
        token: params.token,
        amount: params.amount,
        sponsor: account,
        startAt: params.startAt,
        custom: customChoice,
      };
      let { quote, verified } = await fetchPreparedQuote(quoteReq);
      // Confirm >= $500 using the verified quote amount as well (fail closed)
      if (verified.recipe.isLargeDonation && !largeConfirmed) {
        await requireLargeConfirmation(formatUnits(verified.amountAtomic, verified.token.decimals));
      }

      // 5. Preflight native gas, token balance, allowance
      const pre = await preflight(
        provider,
        account,
        quote.chain_id,
        quote.token_symbol,
        verified.amountAtomic
      );
      if (!pre.ok) {
        const err = new Error(pre.warnings.join(" "));
        err.code = "PREFLIGHT_FAILED";
        err.preflight = pre;
        throw err;
      }

      // 6. Exact approval flow (drift guard BEFORE every approve; reset to 0 if 0 < allowance < amount)
      let approveTxHash = null;
      if (pre.needsApprove) {
        if (pre.needsResetToZero) {
          await assertNoDrift(provider, account, quote.chain_id, quote);
          onState("approval_reset_pending", { quote, preflight: pre });
          try {
            await provider.request({
              method: "eth_sendTransaction",
              params: [
                {
                  from: account,
                  to: quote.transactions.approve_zero.to,
                  data: quote.transactions.approve_zero.data,
                  value: "0x0",
                },
              ],
            });
          } catch (err) {
            if (isUserRejection(err)) {
              const e = new Error("Allowance reset rejected in wallet.");
              e.code = 4001;
              throw e;
            }
            throw err;
          }
          await pollAllowance(provider, verified.token.address, account, (cur) => cur === 0n);
        }

        await assertNoDrift(provider, account, quote.chain_id, quote);
        onState("approval_pending", { quote, preflight: pre });
        try {
          approveTxHash = await provider.request({
            method: "eth_sendTransaction",
            params: [
              {
                from: account,
                to: quote.transactions.approve.to,
                data: quote.transactions.approve.data,
                value: "0x0",
              },
            ],
          });
        } catch (err) {
          if (isUserRejection(err)) {
            const e = new Error("Token approval rejected in wallet.");
            e.code = 4001;
            throw e;
          }
          throw err;
        }
        await pollAllowance(
          provider,
          verified.token.address,
          account,
          (cur) => cur >= verified.amountAtomic
        );
      }
      onState("approved", { quote, approveTxHash });

      // 7. Re-quote right before createBounty (D6) after approval or if quote aged
      const quoteAge = quote && quote.quoted_at ? nowSecFn() - Number(quote.quoted_at) : 0;
      if (params.skipRequote !== true && (pre.needsApprove || quoteAge >= 5 || params.forceRequote === true)) {
        const refreshed = await fetchPreparedQuote(quoteReq);
        quote = refreshed.quote;
        verified = refreshed.verified;
        if (verified.recipe.isLargeDonation && !largeConfirmed) {
          await requireLargeConfirmation(formatUnits(verified.amountAtomic, verified.token.decimals));
        }
      }

      // 8. Account + chain + expiry drift guard right before createBounty
      await assertNoDrift(provider, account, quote.chain_id, quote);

      // 9. Send createBounty, persist creation_pending receipt right after send, handle BountyExists bump
      let createTxHash = null;
      let onChain = null;
      let pendingReceipt = null;
      onState("creation_pending", { quote });

      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          createTxHash = await provider.request({
            method: "eth_sendTransaction",
            params: [
              {
                from: account,
                to: quote.transactions.create_bounty.to,
                data: quote.transactions.create_bounty.data,
                value: "0x0",
              },
            ],
          });
          // Save creation_pending receipt immediately so donor can recover/reclaim even if confirmation times out
          pendingReceipt = makeReceiptObject(quote, {
            txHash: createTxHash,
            approveTxHash,
            state: "creation_pending",
          });
          saveReceipt(pendingReceipt, storage);
          try {
            onChain = await pollFundedOnChain(provider, verified.bountyIdBytes32, account);
          } catch (pollErr) {
            // Tx was already broadcast! Surface pending state & saved receipt rather than re-enabling duplicate send.
            onState("creation_pending_timeout", { quote, receipt: pendingReceipt, error: pollErr });
            return {
              quote,
              receipt: pendingReceipt,
              onChain: null,
              catalogBounty: null,
              pendingConfirmation: true,
              isSmartAccount,
            };
          }
          break;
        } catch (err) {
          if (isUserRejection(err)) {
            const e = new Error("createBounty transaction rejected in wallet.");
            e.code = 4001;
            throw e;
          }
          if (isBountyExistsError(err) && attempt < 2) {
            const bumpedStart = Number(quote.start_at) + 1;
            const bumped = await fetchPreparedQuote({
              ...quoteReq,
              startAt: bumpedStart,
            });
            quote = bumped.quote;
            verified = bumped.verified;
            if (verified.recipe.isLargeDonation && !largeConfirmed) {
              await requireLargeConfirmation(formatUnits(verified.amountAtomic, verified.token.decimals));
            }
            await assertNoDrift(provider, account, quote.chain_id, quote);
            continue;
          }
          throw err;
        }
      }

      // 10. Funded! Persist receipt BEFORE awaiting catalog visibility (D6)
      const receipt = makeReceiptObject(quote, {
        txHash: createTxHash,
        approveTxHash,
        state: "funded",
      });
      saveReceipt(receipt, storage);
      onState("funded", { quote, receipt, onChain, isSmartAccount });

      // 11. Await catalog publication if requested
      let catalogBounty = null;
      if (params.awaitCatalog !== false) {
        receipt.state = "awaiting_publication";
        saveReceipt(receipt, storage);
        onState("awaiting_publication", { quote, receipt });
        catalogBounty = await pollCatalogVisibility(quote.bounty_id);
        if (catalogBounty) {
          receipt.state = "active";
          saveReceipt(receipt, storage);
          onState("active", { quote, receipt, bounty: catalogBounty });
        }
      }

      return {
        quote,
        receipt,
        onChain,
        catalogBounty,
        isSmartAccount,
      };
    }

    /**
     * Inspect live on-chain reclaim state by (chainId, bountyIdBytes32) OR creation txHash.
     * Works even if no Nostr offer was ever published (D6).
     */
    async function inspectReclaim(params) {
      const provider = params.provider;
      if (!provider || typeof provider.request !== "function") {
        throw new Error("No wallet provider");
      }
      const { account } = await connectWallet(provider);
      await switchChain(provider, params.chainId);

      let bid32 = params.bountyIdBytes32 ? normBytes32(params.bountyIdBytes32) : null;
      if (!bid32 && params.txHash) {
        const txRcpt = await provider.request({
          method: "eth_getTransactionReceipt",
          params: [normBytes32(params.txHash)],
        });
        const parsed = parseBountyCreatedFromReceipt(txRcpt, pinnedContract);
        if (!parsed) {
          throw new Error("No ShardBeeEscrow BountyCreated log found in that transaction");
        }
        bid32 = parsed.bountyIdBytes32;
      }
      if (!bid32) throw new Error("Provide a bytes32 escrow bounty ID or creation tx hash");

      const [onChain, chainNow] = await Promise.all([
        readOnChainBounty(provider, bid32),
        readChainTimestamp(provider),
      ]);
      const chain = PINNED_CHAINS[Number(params.chainId)];
      let tokenSym = "TOKEN";
      let tokenDec = 6;
      if (chain) {
        const vals = Object.values(chain.tokens);
        for (let i = 0; i < vals.length; i += 1) {
          if (normAddr(vals[i].address) === onChain.token) {
            tokenSym = vals[i].symbol;
            tokenDec = vals[i].decimals;
          }
        }
      }
      const isSponsor = onChain.exists && onChain.sponsor === account;
      const pastDeadline = onChain.exists && chainNow > onChain.claimDeadline;
      const canReclaim = isSponsor && onChain.remaining > 0n && pastDeadline;
      let status = "not_found";
      if (onChain.exists) {
        if (onChain.remaining === 0n) status = "reclaimed";
        else if (pastDeadline) status = "reclaim_available";
        else status = "earning_ended";
      }
      return {
        bountyIdBytes32: bid32,
        chainId: Number(params.chainId),
        account,
        onChain,
        chainNow,
        tokenSymbol: tokenSym,
        tokenDecimals: tokenDec,
        depositedFormatted: formatUnits(onChain.deposited, tokenDec),
        remainingFormatted: formatUnits(onChain.remaining, tokenDec),
        isSponsor,
        pastDeadline,
        canReclaim,
        status,
      };
    }

    /**
     * Execute on-chain reclaim(bytes32) when connected wallet is sponsor and chainNow > claimDeadline (D6).
     */
    async function executeReclaim(params) {
      const onState = typeof params.onState === "function" ? params.onState : () => {};
      const info = await inspectReclaim(params);
      if (!info.onChain.exists) throw new Error("Escrow bounty not found on-chain");
      if (!info.isSponsor) {
        throw new Error(
          "Connected wallet does not match the donor sponsor address (" + info.onChain.sponsor + ")"
        );
      }
      if (info.onChain.remaining === 0n) throw new Error("Nothing remaining to reclaim");
      if (!info.pastDeadline) {
        throw new Error("Reclaim is only available after the claim deadline passes on-chain");
      }

      const calldata = encodeReclaim(info.bountyIdBytes32);
      await assertNoDrift(params.provider, info.account, info.chainId, null);
      onState("reclaim_pending", info);
      let txHash = null;
      try {
        txHash = await params.provider.request({
          method: "eth_sendTransaction",
          params: [
            {
              from: info.account,
              to: pinnedContract,
              data: calldata,
              value: "0x0",
            },
          ],
        });
      } catch (err) {
        if (isUserRejection(err)) {
          const e = new Error("Reclaim transaction rejected in wallet.");
          e.code = 4001;
          throw e;
        }
        throw err;
      }

      // Poll until on-chain remaining === 0n (survives speed-ups / replacement txs)
      const deadline = Date.now() + pollTimeoutMs;
      let after = info.onChain;
      while (Date.now() <= deadline) {
        after = await readOnChainBounty(params.provider, info.bountyIdBytes32);
        if (after.remaining === 0n) break;
        await sleepFn(pollIntervalMs);
      }
      if (after.remaining !== 0n) {
        throw new Error("Timed out waiting for reclaim confirmation on-chain");
      }
      onState("reclaimed", { ...info, txHash, after });
      return { ...info, txHash, after, status: "reclaimed" };
    }

    return {
      fetchPreparedQuote,
      connectWallet,
      switchChain,
      preflight,
      readAllowance,
      readTokenBalance,
      readOnChainBounty,
      readChainTimestamp,
      executeDonation,
      inspectReclaim,
      executeReclaim,
      loadReceipts: () => loadReceipts(storage),
      saveReceipt: (r) => saveReceipt(r, storage),
    };
  }

  // --- Browser DOM Helpers (strictly domEl/textContent) ---

  function domEl(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === "class") node.className = String(v);
        else if (k === "text") node.textContent = String(v);
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v === true) node.setAttribute(k, "");
        else node.setAttribute(k, String(v));
      }
    }
    for (const c of children) {
      if (c == null || c === false) continue;
      node.append(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return node;
  }

  function fmtUtcDate(ts) {
    if (!ts || !Number.isFinite(Number(ts))) return "—";
    return new Date(Number(ts) * 1000).toISOString().slice(0, 10);
  }

  function triggerReceiptDownload(receipt) {
    if (typeof Blob === "undefined" || typeof URL === "undefined" || !URL.createObjectURL) return;
    const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = domEl("a", {
      href: url,
      download: "shardbee-donation-" + String(receipt.bounty_id || "receipt").slice(0, 12) + ".json",
    });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function buildLargeConfirmModal(amountStr, chainName, tokenSym, claimDeadline) {
    return new Promise((resolve) => {
      const dlText = claimDeadline ? " after " + fmtUtcDate(claimDeadline) : " after the claim deadline";
      const overlay = domEl("div", { class: "donate-modal-backdrop", role: "dialog", "aria-modal": "true" });
      const checkInput = domEl("input", { type: "checkbox", id: "donate-large-ack" });
      const confirmBtn = domEl("button", {
        type: "button",
        class: "btn btn-amber",
        disabled: true,
        text: "Confirm $" + amountStr + " Donation",
      });
      const cancelBtn = domEl("button", { type: "button", class: "btn btn-ghost", text: "Cancel" });
      checkInput.addEventListener("change", () => {
        confirmBtn.disabled = !checkInput.checked;
      });
      function finish(ok) {
        overlay.remove();
        resolve(ok);
      }
      cancelBtn.addEventListener("click", () => finish(false));
      confirmBtn.addEventListener("click", () => finish(true));
      overlay.append(
        domEl(
          "div",
          { class: "card donate-modal-card" },
          domEl("h3", { class: "section-title", text: "Confirm Large Donation ($" + amountStr + ")" }),
          domEl("p", {
            class: "action-lead",
            text:
              "You are about to donate $" +
              amountStr +
              " (" +
              tokenSym +
              " on " +
              chainName +
              "). This is a large donation and ShardBee is in beta. ShardBee's public verifiers (2 of 3) approve payouts to seeders as they prove seeding; any unspent funds can only be reclaimed by your wallet" +
              dlText +
              ".",
          }),
          domEl(
            "label",
            { class: "check-inline donate-ack-row", for: "donate-large-ack" },
            checkInput,
            "I understand this is a large donation and ShardBee is in beta."
          ),
          domEl("div", { class: "dl-cta-row" }, confirmBtn, cancelBtn)
        )
      );
      document.body.append(overlay);
    });
  }

  function mountDonatePanel(container, modelDetail, opts) {
    const don = modelDetail && modelDetail.donations;
    if (!don || !don.enabled || !don.eligible) return;

    const engine = (opts && opts.engine) || createDonationEngine();
    const chains = don.chains || [];
    if (!chains.length) return;

    let selectedIdx = 0;
    let selectedWallet = null;
    let discoveredWallets = [];
    let edited = false;
    let busy = false;
    let belowFloor = false;
    let keepLockedForPending = false;

    const donateBtn = domEl("button", {
      type: "button",
      class: "btn btn-amber",
      text: "Connect Wallet & Donate",
    });

    const amountInput = domEl("input", {
      type: "text",
      class: "input donate-amount-input",
      value: "10",
      inputmode: "decimal",
      "aria-label": "Donation amount in USD",
    });
    const chainSelect = domEl("select", { class: "select", "aria-label": "Chain and token" });
    chains.forEach((c, idx) => {
      chainSelect.append(
        domEl("option", { value: String(idx), text: c.chain_name + " — " + c.token_symbol })
      );
    });
    function unlockDonateIfChanged() {
      if (keepLockedForPending) {
        keepLockedForPending = false;
        donateBtn.textContent = "Connect Wallet & Donate";
      }
      syncDonateBtn();
    }
    chainSelect.addEventListener("change", () => {
      selectedIdx = Number(chainSelect.value) || 0;
      unlockDonateIfChanged();
      refreshRecipePreview();
    });

    const presetRow = domEl("div", { class: "donate-presets" });
    const presetBtns = ["5", "10", "25", "50", "100"].map((val) =>
      domEl("button", {
        type: "button",
        class: "btn btn-sm btn-ghost",
        text: "$" + val,
        onclick: () => {
          amountInput.value = val;
          unlockDonateIfChanged();
          refreshRecipePreview();
        },
      })
    );
    presetRow.append(...presetBtns);

    const rawCustom = don.recipe && don.recipe.custom;
    const filterMenu = (arr, allowed) =>
      Array.from(new Set(Array.isArray(arr) ? arr.filter((v) => typeof v === "number" && allowed.includes(v)) : []));
    const availSlots = rawCustom ? filterMenu(rawCustom.slots, CUSTOM_SLOTS) : [];
    const availDays = rawCustom ? filterMenu(rawCustom.days, CUSTOM_DAYS) : [];
    const hasCustomize =
      Boolean(rawCustom) && [2, 5].every((s) => availSlots.includes(s)) && [25, 50].every((d) => availDays.includes(d));

    let customizeDetails = null;
    let customSummary = null;
    let customSlotsSelect = null;
    let customDaysSelect = null;
    let resetCustomBtn = null;
    let customErrorBox = null;

    if (hasCustomize) {
      customSummary = domEl("summary", { text: "Customize" });
      customSlotsSelect = domEl("select", { id: "donate-custom-slots", class: "select", "aria-describedby": "donate-custom-error" });
      availSlots.forEach((s) => customSlotsSelect.append(domEl("option", { value: String(s), text: formatSeederCount(s) })));
      customDaysSelect = domEl("select", { id: "donate-custom-days", class: "select", "aria-describedby": "donate-custom-error" });
      availDays.forEach((d) => customDaysSelect.append(domEl("option", { value: String(d), text: d + " days" })));
      const onCustomChange = () => { edited = true; unlockDonateIfChanged(); refreshRecipePreview(); };
      customSlotsSelect.addEventListener("change", onCustomChange);
      customDaysSelect.addEventListener("change", onCustomChange);
      resetCustomBtn = domEl("button", {
        type: "button",
        class: "btn btn-sm btn-ghost",
        text: "Use recommended settings",
        onclick: () => {
          if (busy || !edited) return;
          let hadActive = false;
          try {
            const ch = chains[selectedIdx] || chains[0];
            const parsed = parseWholeCentsToAtomic(amountInput.value, ch.token_decimals);
            hadActive = activeChoiceFor(computeExpectedRecipe(parsed.amountAtomic, ch.token_decimals)) !== null;
          } catch (_e) {
            hadActive = false;
          }
          edited = false;
          if (customSummary) customSummary.textContent = "Customize";
          if (hadActive) unlockDonateIfChanged();
          refreshRecipePreview();
        },
      });
      customizeDetails = domEl(
        "details", { class: "tech-details donate-customize" }, customSummary,
        domEl("div", { class: "tech-details-body" },
          domEl("p", { class: "subtle", text: "Choose how many seeders to pay and for how long. Fewer seeders or fewer days means a higher reward per check." }),
          domEl("div", { class: "donate-form-grid" },
            domEl("div", null, domEl("label", { class: "kpi-label", for: "donate-custom-slots", text: "Seeders" }), customSlotsSelect),
            domEl("div", null, domEl("label", { class: "kpi-label", for: "donate-custom-days", text: "Days" }), customDaysSelect)
          ),
          resetCustomBtn
        )
      );
      customErrorBox = domEl("div", { id: "donate-custom-error", class: "donate-status donate-status-warn", role: "status", "aria-live": "polite" });
    }

    const previewBox = domEl("div", { class: "donate-preview subtle" });
    const walletRow = domEl("div", { class: "donate-wallet-row" });
    const statusBox = domEl("div", { class: "donate-status", role: "status", "aria-live": "polite" });
    const receiptBox = domEl("div", { class: "donate-receipt-box hidden" });

    function syncDonateBtn() {
      donateBtn.disabled = busy || keepLockedForPending || belowFloor;
      amountInput.disabled = busy;
      chainSelect.disabled = busy;
      presetBtns.forEach((b) => { b.disabled = busy; });
      if (customSlotsSelect) customSlotsSelect.disabled = busy;
      if (customDaysSelect) customDaysSelect.disabled = busy;
      if (resetCustomBtn) resetCustomBtn.disabled = busy;
    }

    function activeChoiceFor(defaultRecipe, snap) {
      if (!hasCustomize || !(snap ? snap.edited : edited)) return null;
      const slots = snap ? snap.slots : Number(customSlotsSelect.value);
      const days = snap ? snap.days : Number(customDaysSelect.value);
      return slots === defaultRecipe.maxSlots && days === Math.round(defaultRecipe.durationS / 86400)
        ? null
        : { slots, days };
    }

    function clearFloorUi() {
      belowFloor = false;
      if (customErrorBox) customErrorBox.textContent = "";
      if (customSlotsSelect) customSlotsSelect.removeAttribute("aria-invalid");
      if (customDaysSelect) customDaysSelect.removeAttribute("aria-invalid");
      previewBox.classList.remove("hidden");
    }

    function refreshRecipePreview() {
      const ch = chains[selectedIdx] || chains[0];
      let parsed;
      let defaultRecipe;
      try {
        parsed = parseWholeCentsToAtomic(amountInput.value, ch.token_decimals);
        defaultRecipe = computeExpectedRecipe(parsed.amountAtomic, ch.token_decimals);
      } catch (_e) {
        clearFloorUi();
        previewBox.textContent = "Minimum donation is $5.00 (whole cents).";
        syncDonateBtn();
        return;
      }

      const defaultDays = Math.round(defaultRecipe.durationS / 86400);
      if (hasCustomize && !edited) {
        customSlotsSelect.value = String(defaultRecipe.maxSlots);
        customDaysSelect.value = String(defaultDays);
      }

      const activeChoice = activeChoiceFor(defaultRecipe);
      if (customSummary) {
        customSummary.textContent = activeChoice
          ? "Customize: " + formatSeederCount(activeChoice.slots) + ", " + activeChoice.days + " days"
          : "Customize";
      }

      let recipe = defaultRecipe;
      if (activeChoice) {
        try {
          recipe = computeExpectedRecipe(parsed.amountAtomic, ch.token_decimals, activeChoice);
        } catch (err) {
          belowFloor = true;
          if (customErrorBox) customErrorBox.textContent = err && err.message ? err.message : "";
          if (customSlotsSelect) customSlotsSelect.setAttribute("aria-invalid", "true");
          if (customDaysSelect) customDaysSelect.setAttribute("aria-invalid", "true");
          previewBox.classList.add("hidden");
          syncDonateBtn();
          return;
        }
      }

      clearFloorUi();
      const estReclaimDate = fmtUtcDate(Math.floor(Date.now() / 1000) + recipe.durationS + recipe.claimGraceS);
      previewBox.textContent = activeChoice
        ? "Pays up to " + formatSeederCount(recipe.maxSlots) + " for " + activeChoice.days +
          " days · " + formatPreviewRate(recipe.amountPerEpochAtomic, ch.token_decimals) +
          " per seeder per check. Checked twice a day on " + ch.chain_name + " (" + ch.token_symbol +
          "). After about " + estReclaimDate +
          ", only your wallet can reclaim any unspent funds. You'll need to confirm the transaction."
        : "Pays up to " + recipe.maxSlots + " seeders for " + defaultDays +
          " days, checked twice a day, on " + ch.chain_name + " (" + ch.token_symbol +
          "). After about " + estReclaimDate +
          ", only your wallet can reclaim any unspent funds. You'll need to confirm the transaction.";
      syncDonateBtn();
    }
    amountInput.addEventListener("input", () => {
      unlockDonateIfChanged();
      refreshRecipePreview();
    });
    refreshRecipePreview();

    function setStatus(text, tone) {
      statusBox.textContent = text;
      statusBox.className = "donate-status" + (tone ? " donate-status-" + tone : "");
    }

    async function refreshWallets() {
      discoveredWallets = await discoverWallets(window, 120);
      walletRow.textContent = "";
      if (!discoveredWallets.length) {
        walletRow.append(
          domEl("div", {
            class: "trust-note",
            text: "No browser wallet detected. On desktop, install a browser wallet extension; on mobile, open this page inside your wallet app's built-in browser.",
          })
        );
        return;
      }
      selectedWallet = discoveredWallets[0];
      if (discoveredWallets.length > 1) {
        const wSel = domEl("select", { class: "select", "aria-label": "Choose wallet" });
        discoveredWallets.forEach((w, idx) => {
          wSel.append(domEl("option", { value: String(idx), text: w.name }));
        });
        wSel.addEventListener("change", () => {
          selectedWallet = discoveredWallets[Number(wSel.value) || 0];
        });
        walletRow.append(domEl("span", { class: "subtle", text: "Wallet: " }), wSel);
      } else {
        walletRow.append(domEl("span", { class: "subtle", text: "Detected wallet: " + selectedWallet.name }));
      }
    }

    donateBtn.addEventListener("click", async () => {
      if (busy) return;
      const ch = chains[selectedIdx] || chains[0];
      const rawAmt = amountInput.value.trim();
      const snap = hasCustomize
        ? { edited, slots: Number(customSlotsSelect.value), days: Number(customDaysSelect.value) }
        : null;
      busy = true;
      syncDonateBtn();
      try {
        if (!selectedWallet) {
          await refreshWallets();
        }
        if (!selectedWallet) {
          setStatus("No browser wallet found. Open this page in your wallet app's browser.", "warn");
          return;
        }
        receiptBox.className = "donate-receipt-box hidden";
        const parsedSnap = parseWholeCentsToAtomic(rawAmt, ch.token_decimals);
        const capturedCustom = activeChoiceFor(
          computeExpectedRecipe(parsedSnap.amountAtomic, ch.token_decimals),
          snap
        );
        const capturedRecipe = computeExpectedRecipe(
          parsedSnap.amountAtomic,
          ch.token_decimals,
          capturedCustom
        );
        const res = await engine.executeDonation({
          provider: selectedWallet.provider,
          npub: modelDetail.npub,
          repo: modelDetail.repo,
          rev: modelDetail.revision,
          manifestEventId: modelDetail.manifest_event_id || undefined,
          manifestDigest: modelDetail.manifest_digest || undefined,
          btmh: modelDetail.btmh || undefined,
          publisherNpub: don.publisher_npub || undefined,
          publisherPubkey: don.publisher_pubkey || undefined,
          chainId: ch.chain_id,
          token: ch.token_symbol,
          amount: rawAmt,
          custom: capturedCustom,
          confirmLargeDonation: (info) => {
            const estDeadline =
              Math.floor(Date.now() / 1000) + capturedRecipe.durationS + capturedRecipe.claimGraceS;
            return buildLargeConfirmModal(info.amount, ch.chain_name, info.token, estDeadline);
          },
          onState: (st, detail) => {
            if (st === "connected") {
              if (detail && detail.isSmartAccount) {
                setStatus(
                  "Smart-contract wallet detected. Some donations from these wallets may take longer to appear.",
                  "warn"
                );
              }
              return;
            }
            const labels = {
              large_confirm: "Please confirm this large donation...",
              approval_reset_pending: "Resetting a previous approval in your wallet…",
              approval_pending: "Step 1/2: Approve the exact amount in your wallet…",
              approved: "Preparing your donation…",
              creation_pending: "Step 2/2: Confirm the donation in your wallet…",
              creation_pending_timeout:
                "Transaction submitted — still pending on-chain confirmation. Your receipt has been saved below; do not re-submit for this quote.",
              funded: "Funded on-chain! Saving receipt and waiting for publication...",
              awaiting_publication: "Funded on-chain — awaiting publisher & catalog sync...",
              active: "Active! Your donation bounty is now live in the catalog.",
            };
            const tone =
              st === "active" || st === "funded"
                ? "ok"
                : st === "creation_pending_timeout"
                  ? "warn"
                  : "info";
            setStatus(labels[st] || st, tone);
            if (detail && detail.receipt) {
              renderReceiptBox(detail.receipt, detail.quote);
            }
          },
        });
        renderReceiptBox(res.receipt, res.quote);
        if (res.pendingConfirmation) {
          keepLockedForPending = true;
          donateBtn.textContent = "Donation Pending Confirmation";
        }
      } catch (err) {
        setStatus(err && err.message ? err.message : "Donation failed", "err");
      } finally {
        busy = false;
        syncDonateBtn();
      }
    });

    function renderReceiptBox(receipt, quote) {
      receiptBox.textContent = "";
      receiptBox.className = "donate-receipt-box";
      const dlBtn = domEl("button", {
        type: "button",
        class: "btn btn-sm",
        text: "Download Receipt JSON",
        onclick: () => triggerReceiptDownload(receipt),
      });
      const linkRow = domEl("div", { class: "dl-cta-row" }, dlBtn);
      if (quote && quote.explorer_url && receipt.tx_hash && isBytes32(receipt.tx_hash)) {
        try {
          const parsedExp = new URL(String(quote.explorer_url));
          if (parsedExp.protocol === "https:") {
            linkRow.append(
              domEl("a", {
                class: "btn btn-sm btn-ghost",
                href: parsedExp.origin + "/tx/" + receipt.tx_hash,
                target: "_blank",
                rel: "noopener noreferrer",
                text: "View TX on Explorer ↗",
              })
            );
          }
        } catch (_e) {
          // Ignore malformed explorer URL.
        }
      }
      receiptBox.append(
        domEl("div", { class: "kpi-label", text: "DONATION RECEIPT (SAVED IN BROWSER)" }),
        domEl("p", {
          class: "mono",
          text: "Donation ID: " + receipt.bounty_id_bytes32 + " · Bounty: " + receipt.bounty_id,
        }),
        domEl("p", {
          class: "subtle",
          text: "Reclaim unspent funds after " + fmtUtcDate(receipt.claim_deadline) + " from this wallet.",
        }),
        linkRow
      );
    }

    container.append(
      ...[
        domEl(
          "div",
          { class: "donate-explainer" },
          domEl("p", {
            class: "action-lead",
            text:
              "Seeders earn as they prove seeding; ShardBee's public verifiers approve payouts (2 of 3). Whatever isn't earned returns only to your wallet after the claim deadline. ShardBee is in beta. Your wallet address becomes public on-chain and in the signed offer.",
          })
        ),
        domEl(
          "div",
          { class: "donate-form-grid" },
          domEl("div", null, domEl("label", { class: "kpi-label", text: "AMOUNT (USD, WHOLE CENTS)" }), amountInput, presetRow),
          domEl("div", null, domEl("label", { class: "kpi-label", text: "CHAIN & TOKEN" }), chainSelect)
        ),
        customizeDetails,
        customErrorBox,
        previewBox,
        walletRow,
        domEl("div", { class: "dl-cta-row" }, donateBtn),
        statusBox,
        receiptBox,
      ].filter(Boolean)
    );
    refreshWallets();
  }

  function mountReclaimPanel(container, opts) {
    const o = opts || {};
    const engine = createDonationEngine();
    const defaultChainId = o.chainId ? Number(o.chainId) : 8453;
    const defaultBid32 = o.bountyIdBytes32 || "";

    const chainSel = domEl("select", { class: "select", "aria-label": "Escrow chain" });
    Object.values(PINNED_CHAINS).forEach((c) => {
      const opt = domEl("option", { value: String(c.chainId), text: c.name + " (" + c.chainId + ")" });
      if (c.chainId === defaultChainId) opt.selected = true;
      chainSel.append(opt);
    });
    const idInput = domEl("input", {
      type: "text",
      class: "input mono",
      value: defaultBid32,
      placeholder: "Donation ID or transaction hash (starts with 0x)",
      "aria-label": "Donation ID or transaction hash",
    });

    const checkBtn = domEl("button", { type: "button", class: "btn btn-sm", text: "Check balance" });
    const reclaimBtn = domEl("button", {
      type: "button",
      class: "btn btn-amber btn-sm",
      disabled: true,
      text: "Reclaim Unspent Funds",
    });
    const walletRow = domEl("div", { class: "donate-wallet-row" });
    const statusBox = domEl("div", { class: "donate-status", role: "status", "aria-live": "polite" });

    let lastInfo = null;
    let selectedWallet = null;
    let discoveredWallets = [];

    async function refreshWallets() {
      discoveredWallets = await discoverWallets(window, 120);
      walletRow.textContent = "";
      if (!discoveredWallets.length) {
        selectedWallet = null;
        walletRow.append(
          domEl("div", {
            class: "trust-note",
            text: "No browser wallet detected. Open this page in your wallet browser to reclaim.",
          })
        );
        return;
      }
      selectedWallet = discoveredWallets[0];
      if (discoveredWallets.length > 1) {
        const wSel = domEl("select", { class: "select", "aria-label": "Choose wallet" });
        discoveredWallets.forEach((w, idx) => {
          wSel.append(domEl("option", { value: String(idx), text: w.name }));
        });
        wSel.addEventListener("change", () => {
          selectedWallet = discoveredWallets[Number(wSel.value) || 0];
        });
        walletRow.append(domEl("span", { class: "subtle", text: "Wallet: " }), wSel);
      } else {
        walletRow.append(
          domEl("span", { class: "subtle", text: "Detected wallet: " + selectedWallet.name })
        );
      }
    }

    async function ensureProvider() {
      if (!selectedWallet) await refreshWallets();
      if (!selectedWallet) {
        throw new Error("No browser wallet detected. Open this page in your wallet browser to reclaim.");
      }
      return selectedWallet.provider;
    }

    checkBtn.addEventListener("click", async () => {
      reclaimBtn.disabled = true;
      try {
        const provider = await ensureProvider();
        const rawVal = idInput.value.trim();
        let info = await engine.inspectReclaim({
          provider,
          chainId: Number(chainSel.value),
          bountyIdBytes32: rawVal,
        });
        if (!info.onChain.exists && isBytes32(rawVal)) {
          // Also try interpreting 0x64hex as a creation tx hash for offer-independent recovery (D6)
          try {
            const byTx = await engine.inspectReclaim({
              provider,
              chainId: Number(chainSel.value),
              txHash: rawVal,
            });
            if (byTx.onChain.exists) info = byTx;
          } catch (_txErr) {
            // Not a ShardBeeEscrow creation tx hash either -> preserve "not found" below.
          }
        }
        lastInfo = info;
        if (!info.onChain.exists) {
          statusBox.textContent = "No funded escrow bounty found on-chain for that ID.";
          statusBox.className = "donate-status donate-status-warn";
          return;
        }
        const dlDate = fmtUtcDate(info.onChain.claimDeadline);
        if (info.canReclaim) {
          statusBox.textContent =
            "Reclaim available: " +
            info.remainingFormatted +
            " " +
            info.tokenSymbol +
            " remaining (deadline " +
            dlDate +
            " passed).";
          statusBox.className = "donate-status donate-status-ok";
          reclaimBtn.disabled = false;
        } else if (info.onChain.remaining === 0n) {
          statusBox.textContent = "Remaining on-chain balance is 0 " + info.tokenSymbol + " (already claimed or reclaimed).";
          statusBox.className = "donate-status donate-status-info";
        } else if (!info.isSponsor) {
          statusBox.textContent =
            "Live remaining: " +
            info.remainingFormatted +
            " " +
            info.tokenSymbol +
            ". Only donor wallet " +
            info.onChain.sponsor +
            " can reclaim after " +
            dlDate +
            ".";
          statusBox.className = "donate-status donate-status-info";
        } else {
          statusBox.textContent =
            "Live remaining: " +
            info.remainingFormatted +
            " " +
            info.tokenSymbol +
            ". Reclaim unlocks after " +
            dlDate +
            ".";
          statusBox.className = "donate-status donate-status-info";
        }
      } catch (err) {
        statusBox.textContent = err && err.message ? err.message : "Failed to inspect escrow on-chain";
        statusBox.className = "donate-status donate-status-err";
      }
    });

    reclaimBtn.addEventListener("click", async () => {
      if (!lastInfo || !selectedWallet) return;
      reclaimBtn.disabled = true;
      try {
        const res = await engine.executeReclaim({
          provider: selectedWallet.provider,
          chainId: lastInfo.chainId,
          bountyIdBytes32: lastInfo.bountyIdBytes32,
          onState: (st) => {
            if (st === "reclaim_pending") {
              statusBox.textContent = "Confirm the refund transaction in your wallet…";
              statusBox.className = "donate-status donate-status-info";
            }
          },
        });
        statusBox.textContent = "Reclaimed! Remaining on-chain balance is now 0 " + res.tokenSymbol + ".";
        statusBox.className = "donate-status donate-status-ok";
      } catch (err) {
        statusBox.textContent = err && err.message ? err.message : "Reclaim failed";
        statusBox.className = "donate-status donate-status-err";
        reclaimBtn.disabled = false;
      }
    });

    // Saved receipts picker for quick recovery even if offer was never published
    const saved = engine.loadReceipts();
    const savedNode =
      !defaultBid32 && saved.length
        ? domEl(
            "div",
            { class: "donate-saved-list" },
            domEl("div", { class: "kpi-label", text: "YOUR SAVED DONATION RECEIPTS" }),
            ...saved.slice(0, 5).map((r) =>
              domEl("button", {
                type: "button",
                class: "btn btn-sm btn-ghost mono",
                text:
                  (r.chain_name || "Chain " + r.chain_id) +
                  " · $" +
                  (r.amount_decimal || "?") +
                  " · " +
                  String(r.bounty_id_bytes32 || "").slice(0, 14) +
                  "...",
                onclick: () => {
                  chainSel.value = String(r.chain_id);
                  idInput.value = r.bounty_id_bytes32 || r.tx_hash || "";
                },
              })
            )
          )
        : null;

    // Element.append() renders null as the text "null", so drop absent parts.
    container.append(
      ...[
        defaultBid32 ? null : domEl("div", { class: "donate-form-grid" }, chainSel, idInput),
        walletRow,
        savedNode,
        domEl("div", { class: "dl-cta-row" }, checkBtn, reclaimBtn),
        statusBox,
      ].filter(Boolean)
    );
    refreshWallets();
  }

  const api = {
    CANONICAL_ESCROW_CONTRACT,
    ZERO_ADDRESS,
    PINNED_PUBLIC_VERIFIER_THRESHOLD,
    PINNED_PUBLIC_VERIFIERS,
    PINNED_CHAINS,
    SEL_ERC20_APPROVE,
    SEL_ERC20_BALANCE_OF,
    SEL_ERC20_ALLOWANCE,
    SEL_CREATE_BOUNTY,
    SEL_GET_BOUNTY,
    SEL_RECLAIM,
    TOPIC_BOUNTY_CREATED,
    LARGE_DONATION_USD,
    CUSTOM_SLOTS,
    CUSTOM_DAYS,
    CUSTOM_MIN_PER_CHECK_CENTS,
    RECEIPT_STORAGE_KEY,
    isAddress,
    normAddr,
    isBytes32,
    normBytes32,
    padAddrWord,
    readWordHex,
    readUintWord,
    readStrictAddrWord,
    encodeBalanceOf,
    encodeAllowance,
    encodeGetBounty,
    encodeReclaim,
    decodeUint256,
    decodeGetBounty,
    formatUnits,
    parseWholeCentsToAtomic,
    normalizeCustomChoice,
    computeExpectedRecipe,
    keccak256Hex,
    toChecksumAddr,
    deriveDonationSalt,
    bountyIdOf,
    parseChainId,
    formatManualAddNetwork,
    validatePinnedVerifiers,
    verifyPreparedQuote,
    isUserRejection,
    discoverWallets,
    loadReceipts,
    saveReceipt,
    makeReceiptObject,
    parseBountyCreatedFromReceipt,
    createDonationEngine,
    domEl,
    mountDonatePanel,
    mountReclaimPanel,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.ShardBeeDonate = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
