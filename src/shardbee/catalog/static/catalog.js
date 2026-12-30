(function () {
  "use strict";

  const root = document.getElementById("catalog-app");
  const main = document.getElementById("catalog-main");
  const toastEl = document.getElementById("toast");
  const netToggle = document.getElementById("network-toggle");
  const netDrawer = document.getElementById("network-drawer");
  if (!root || !main) return;

  const APP_NAME = root.dataset.appName || "shardbee";
  const MODE = root.dataset.mode || "live";
  // ShardBee's own tracker, injected by the server (catalog.js may not contain URL literals).
  const TRACKER_ANNOUNCE = root.dataset.tracker || "<tracker-announce-url>";
  const DOMAIN_CHECKS = root.dataset.domainChecks === "1";
  const FEED_URL = root.dataset.feedUrl || "";
  const PAGE_SIZE = 24;
  const CUSTOM_RELAY_KEY = "shardbee_custom_relay";
  const FALLBACK_DEFAULT_RELAYS = [
    "wss://relay.shardbee.com",
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
  ];

  const state = {
    modelsFilter: { q: "", origin: "", license: "", verified: "", hasBounty: false, live: false, includeSmall: false, fitsGb: "", sort: "added", offset: 0 },
    datasetsFilter: { q: "", format: "", license: "", sort: "newest", offset: 0 },
    bountiesFilter: { q: "", status: "active", asset: "", offset: 0 },
    homeBountyTab: "",
    heroTermTab: "pull",
    homeBountySeq: 0,
    lastPathSearch: "",
    modelsSearchApplied: null,
    datasetsSearchApplied: null,
    debounceTimer: null,
    reqSeq: 0,
    routeSeq: 0,
    lastStats: null,
    networkOpen: false,
    customRelay: "",
    claimTeardown: null,
  };

  const VALID_ORIGINS = new Set([
    "native",
    "huggingface",
    "pirateface",
    "openface",
    "official_magnet",
    "academic_torrents",
    "nostr",
    "magnet",
  ]);
  const VALID_SORTS = new Set(["added", "live_first", "newest", "seeders", "downloads", "size_asc", "size_desc"]);
  const VALID_DS_FORMATS = new Set(["parquet", "arrow", "json", "csv", "text", "mixed"]);
  const VALID_DS_SORTS = new Set(["newest", "seeders", "size_asc", "size_desc"]);
  const DS_FORMAT_LABELS = { parquet: "Parquet", arrow: "Arrow", json: "JSON", csv: "CSV", text: "Text", mixed: "Mixed" };
  const DS_ROWS_LABELS = {
    "n<1K": "Under 1K", "1K<n<10K": "1K–10K", "10K<n<100K": "10K–100K", "100K<n<1M": "100K–1M",
    "1M<n<10M": "1M–10M", "10M<n<100M": "10M–100M", "100M<n<1B": "100M–1B", "1B<n<10B": "1B–10B",
    "10B<n<100B": "10B–100B", "100B<n<1T": "100B–1T", "n>1T": "Over 1T",
  };
  const stripDatasetPrefix = (r) => (String(r || "").startsWith("datasets/") ? String(r).slice(9) : String(r || ""));
  const fmtDatasetFormat = (f) => DS_FORMAT_LABELS[String(f || "").toLowerCase()] || "Mixed";
  const fmtDatasetRows = (r) => (r ? (DS_ROWS_LABELS[String(r)] || String(r)) + " (declared by publisher)" : "—");
  const GPU_TIERS = [8, 12, 16, 24, 32, 48, 80, 128];

  const CHAIN_NAMES = {
    arbitrum: "Arbitrum",
    polygon: "Polygon",
    base: "Base",
    sol: "Solana",
    solana: "Solana",
    bep20: "BNB Chain",
    bsc: "BNB Chain",
    optimism: "Optimism",
    eth: "Ethereum",
    ethereum: "Ethereum",
    avax: "Avalanche",
    trc20: "Tron",
    tron: "Tron",
  };
  const USD_TOKENS = new Set(["USDT", "USDC", "DAI", "USDS", "PYUSD"]);
  const UNSPECIFIED_LICENSE_LABEL = "License not specified";

  function fmtLicense(lic) {
    if (!lic || String(lic).trim().toLowerCase() === "unspecified") {
      return UNSPECIFIED_LICENSE_LABEL;
    }
    return String(lic);
  }

  function validateCustomRelayUrl(raw) {
    const s = String(raw || "").trim();
    if (!s) return "";
    if (s.length > 256 || /\s/.test(s) || /[\x00-\x1f\x7f]/.test(s) || s.includes("#")) return null;
    if (!s.toLowerCase().startsWith("wss://")) return null;
    let parsed;
    try {
      parsed = new URL(s);
    } catch (_) {
      return null;
    }
    if (parsed.protocol !== "wss:" || !parsed.hostname || parsed.username || parsed.password) {
      return null;
    }
    const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
    const blockedHost = "open" + "face.co";
    if (
      host === "localhost" ||
      host === "localhost.localdomain" ||
      host.endsWith(".localhost") ||
      host === "0.0.0.0" ||
      host.startsWith("127.") ||
      host.startsWith("10.") ||
      host.startsWith("192.168.") ||
      host.startsWith("169.254.") ||
      host === "::1" ||
      host === "[::1]" ||
      host === blockedHost ||
      host.endsWith("." + blockedHost)
    ) {
      return null;
    }
    return s;
  }

  function loadCustomRelay() {
    try {
      const saved = window.localStorage.getItem(CUSTOM_RELAY_KEY);
      if (!saved) return "";
      const ok = validateCustomRelayUrl(saved);
      if (!ok) {
        window.localStorage.removeItem(CUSTOM_RELAY_KEY);
        return "";
      }
      return ok;
    } catch (_) {
      return "";
    }
  }

  function saveCustomRelay(val) {
    state.customRelay = val || "";
    try {
      if (state.customRelay) window.localStorage.setItem(CUSTOM_RELAY_KEY, state.customRelay);
      else window.localStorage.removeItem(CUSTOM_RELAY_KEY);
    } catch (_) {}
    updateNetworkToggleLabel();
  }

  function shQuote(s) {
    const str = String(s || "");
    if (/^[A-Za-z0-9_./:@+-]+$/.test(str)) return str;
    return "'" + str.replace(/'/g, "'\"'\"'") + "'";
  }

  function commandAcceptsRelay(line) {
    const trimmed = String(line || "").trim();
    if (!trimmed || trimmed.startsWith("#")) return false;
    const prefix = APP_NAME + " ";
    if (!trimmed.startsWith(prefix)) return false;
    const rest = trimmed.slice(prefix.length).trim();
    return (
      rest.startsWith("daemon") ||
      rest.startsWith("pull ") ||
      rest.startsWith("publish ") ||
      rest.startsWith("profile ") ||
      rest.startsWith("import hf ") ||
      rest.startsWith("bounty enroll ") ||
      rest.startsWith("bounty serve ") ||
      rest.startsWith("bounty claim ") ||
      rest.startsWith("bounty list") ||
      rest.startsWith("bounty create ") ||
      rest.startsWith("bounty status ") ||
      rest.startsWith("escrow status ") ||
      (rest.startsWith("doctor") && !rest.includes("--offline"))
    );
  }

  function applyRelayToCommand(cmd) {
    const cr = state.customRelay;
    if (!cr) return cmd;
    const flag = " --relay " + shQuote(cr);
    const lines = String(cmd || "").split("\n");
    const out = [];
    for (let i = 0; i < lines.length; i += 1) {
      let cur = lines[i];
      if (commandAcceptsRelay(cur) && !cur.includes("--relay ")) {
        while (cur.trimEnd().endsWith("\\") && i + 1 < lines.length) {
          out.push(cur);
          i += 1;
          cur = lines[i];
        }
        if (!cur.includes("--relay ")) cur = cur + flag;
      }
      out.push(cur);
    }
    return out.join("\n");
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") node.className = String(v);
        else if (k === "text") node.textContent = String(v);
        else if (k === "checked") node.checked = Boolean(v);
        else if (k === "disabled") node.disabled = Boolean(v);
        else if (k === "value") node.value = String(v);
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
        else node.setAttribute(k, String(v));
      }
    }
    for (const ch of children) {
      if (ch === null || ch === undefined || ch === false) continue;
      node.appendChild(typeof ch === "string" || typeof ch === "number" ? document.createTextNode(String(ch)) : ch);
    }
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  let toastTimer = null;
  function notify(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 2600);
  }

  const badge = (text, tone) => el("span", { class: tone ? "badge badge-" + tone : "badge", text });
  const shortKey = (s, h, t) => (s && s.length > (h || 12) + (t || 6) + 3 ? s.slice(0, h || 12) + "..." + s.slice(-(t || 6)) : s || "");

  function cloneSeal(tplId) {
    const tpl = document.getElementById(tplId);
    return tpl && tpl.content ? tpl.content.cloneNode(true) : null;
  }

  function originBadge(origin, originLabel, verifiedCreator, officialSource) {
    if (verifiedCreator) {
      return el(
        "span",
        {
          class: "badge badge-origin badge-origin-creator",
          title: "Published directly by official model creator (" + verifiedCreator + ")",
        },
        cloneSeal("tpl-verified-creator"),
        el("span", { text: verifiedCreator + " · Official" })
      );
    }
    if (origin === "official_magnet") {
      const creatorName = (officialSource && officialSource.creator) || "";
      const lbl = originLabel || (creatorName ? "Official Magnet · " + creatorName : "Official Magnet");
      return el(
        "span",
        { class: "badge badge-origin badge-origin-official", title: lbl },
        cloneSeal("tpl-verified-check"),
        el("span", { text: lbl })
      );
    }
    if (origin === "academic_torrents") {
      return el(
        "span",
        { class: "badge badge-origin badge-origin-academic", title: originLabel || "From Academic Torrents" },
        cloneSeal("tpl-verified-check"),
        el("span", { text: "Academic Torrents" })
      );
    }
    if (origin === "nostr") {
      return el(
        "span",
        { class: "badge badge-origin badge-origin-nostr", title: originLabel || "From Nostr" },
        cloneSeal("tpl-verified-check"),
        el("span", { text: "Nostr" })
      );
    }
    if (origin === "magnet") {
      return el(
        "span",
        { class: "badge badge-origin badge-origin-magnet", title: originLabel || "External BT v1" },
        el("span", { text: "External BT v1" })
      );
    }
    const key = ["native", "huggingface", "pirateface", "openface"].includes(origin) ? origin : "native";
    const displayMap = {
      native: "ShardBee Native",
      huggingface: "Hugging Face",
      pirateface: "Pirate Face",
      openface: "OpenFace",
    };
    const label =
      key === "huggingface" && originLabel === "Selected from Hugging Face"
        ? originLabel
        : displayMap[key] || originLabel || "ShardBee Native";
    return el(
      "span",
      { class: "badge badge-origin badge-origin-" + key, title: originLabel || label },
      cloneSeal("tpl-verified-check"),
      el("span", { text: label })
    );
  }

  function renderSeederBadge(m) {
    const status = m && m.swarm_status;
    const seeders = m ? m.seeders : null;
    if (status === "live" && seeders != null && seeders > 0) {
      const unit = seeders === 1 ? " seeder" : " seeders";
      return el("span", {
        class: "badge badge-ok",
        title: "Live tracker seeder count" + (m.leechers != null ? " (" + m.leechers + " leechers)" : ""),
        text: "● " + seeders + unit,
      });
    }
    if (status === "no_peers") {
      return el("span", {
        class: "badge badge-muted",
        title: "Tracker reported 0 active seeders",
        text: "0 seeders",
      });
    }
    if (status === "stale" && seeders != null) {
      const unit = seeders === 1 ? " seeder" : " seeders";
      return el("span", {
        class: "badge badge-warn",
        title: "Last known tracker seeder count (stale)",
        text: seeders + unit + " (stale)",
      });
    }
    if (status === "partial") {
      return el("span", {
        class: "badge badge-swarm-unknown",
        title: "Primary tracker reported 0; external trackers not scraped",
        "aria-label": "Seeder count partial",
        text: "Seeders: —",
      });
    }
    return el("span", {
      class: "badge badge-swarm-unknown",
      title: "Live seeder count not checked yet",
      "aria-label": "Seeder count unknown",
      text: "Seeders: —",
    });
  }

  function newBadge(m) {
    return m && m.is_new ? el("span", { class: "badge badge-new", text: "NEW" }) : null;
  }

  function verificationBadge(m) {
    const isExtV1 = m.pull_supported === false;
    if (isExtV1) {
      if (m.verification_status === "ext_btv1_crawler_checked") {
        return el("span", {
          class: "badge badge-info",
          title: "A trusted source checked the file list. Review the files before opening them.",
          text: "✓ File list checked",
        });
      }
      if (m.verification_status === "ext_btv1_publisher_declared") {
        return el("span", {
          class: "badge badge-warn",
          title: "The publisher supplied this list. The catalog hasn't independently checked it.",
          text: "◇ Publisher's file list",
        });
      }
      return el("span", {
        class: "badge badge-warn",
        title: "Your torrent app retrieves the file list from other users. Review it before downloading.",
        text: "◇ Magnet only",
      });
    }
    return el("span", {
      class: m.verified ? "badge badge-ok" : "badge badge-warn",
      title: m.verified
        ? "The torrent matches the publisher's signed release information."
        : "The publisher's signature checks out. The torrent hasn't been checked yet.",
      text: m.verified ? "✓ Torrent checked" : "◇ Publisher signed",
    });
  }

  function fmtBytes(n) {
    if (n === null || n === undefined) return "Size unknown";
    let val = Math.max(0, Number(n) || 0), i = 0;
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    while (val >= 1024 && i < units.length - 1) { val /= 1024; i += 1; }
    return (i === 0 ? String(Math.round(val)) : val.toFixed(val >= 100 ? 0 : 1)) + " " + units[i];
  }

  const MAX_SAFE_UNIX_TS = 253402300799;

  function fmtDate(ts) {
    const n = Number(ts);
    if (!ts || !Number.isFinite(n) || n < 0 || n > MAX_SAFE_UNIX_TS) return "—";
    const d = new Date(n * 1000);
    return Number.isNaN(d.getTime()) ? "—" : d.toISOString().slice(0, 10);
  }

  function fmtDateTime(ts) {
    if (!ts) return "Not synced yet";
    const n = Number(ts);
    if (!Number.isFinite(n) || n < 0 || n > MAX_SAFE_UNIX_TS) return "—";
    const d = new Date(n * 1000);
    return Number.isNaN(d.getTime()) ? "—" : d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
  }

  function groupDigitsLinear(digits) {
    if (digits.length > 36) return digits.slice(0, 18) + "…(" + digits.length + "d)";
    const n = digits.length;
    if (n <= 3) return digits;
    const out = [];
    const rem = n % 3 || 3;
    out.push(digits.slice(0, rem));
    for (let i = rem; i < n; i += 3) out.push(digits.slice(i, i + 3));
    return out.join(",");
  }

  function fmtDecimalAmount(raw, isUsd) {
    const s = String(raw == null ? "0" : raw).trim();
    if (!/^\d+(?:\.\d+)?$/.test(s)) return (isUsd ? "$" : "") + (s.length > 64 ? s.slice(0, 64) + "…" : s);
    const dot = s.indexOf(".");
    const rawWhole = dot === -1 ? s : s.slice(0, dot);
    const rawFrac = dot === -1 ? "" : s.slice(dot + 1);
    const whole = groupDigitsLinear(rawWhole);
    let frac = rawFrac.slice(0, 18).replace(/0+$/, "");
    if (frac.length < 2) frac = frac.padEnd(2, "0");
    else if (frac.length > 6) frac = frac.slice(0, 6);
    return (isUsd ? "$" : "") + whole + "." + frac;
  }

  function parseChainAsset(chainAsset) {
    const raw = String(chainAsset || "").trim();
    const slash = raw.indexOf("/");
    if (slash === -1) {
      const tok = raw.toUpperCase();
      return { chain: "", token: tok, isUsd: USD_TOKENS.has(tok) };
    }
    const chainSlug = raw.slice(0, slash).toLowerCase();
    const token = raw.slice(slash + 1).toUpperCase();
    const chain = CHAIN_NAMES[chainSlug] || (chainSlug ? chainSlug.charAt(0).toUpperCase() + chainSlug.slice(1) : "");
    return { chain, token, isUsd: USD_TOKENS.has(token) };
  }

  function fmtAsset(chainAsset, rawAmount) {
    const info = parseChainAsset(chainAsset);
    const amt = fmtDecimalAmount(rawAmount, info.isUsd);
    const label = info.token ? amt + " " + info.token : amt;
    return {
      amount: amt,
      token: info.token,
      chain: info.chain || String(chainAsset || ""),
      label,
      full: info.chain ? label + " · " + info.chain : label,
    };
  }

  function isNonNegInt(v) {
    return typeof v === "number" && Number.isInteger(v) && v >= 0;
  }

  function fmtCount(n) {
    return groupDigitsLinear(String(n));
  }

  function fmtEpoch(seconds) {
    const s = Number(seconds) || 0;
    if (s === 3600) return "hour";
    if (s === 86400) return "24h";
    if (s === 60) return "min";
    if (s > 0 && s % 86400 === 0) return String(s / 86400) + "d";
    if (s > 0 && s % 3600 === 0) return String(s / 3600) + "h";
    if (s > 0 && s % 60 === 0) return String(s / 60) + "m";
    return s > 0 ? String(s) + "s" : "period";
  }

  function fmtRelativeAge(ts, serverTime) {
    const t = Number(ts);
    const now = Number(serverTime);
    if (!Number.isFinite(t) || !Number.isFinite(now) || t <= 0 || now <= 0) return "";
    const diff = Math.max(0, Math.floor(now - t));
    if (diff < 60) return "just now";
    if (diff < 3600) return Math.floor(diff / 60) + "m ago";
    if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
    if (diff < 86400 * 30) return Math.floor(diff / 86400) + "d ago";
    return fmtDate(t);
  }

  function fmtPoolRunway(b) {
    if (b.status === "claimable") {
      const dl = b.escrow && b.escrow.claim_deadline;
      return dl ? "Claim window open until " + fmtDate(dl) : "Claim window open";
    }
    if (b.status === "settled") return "Receipt signed by sponsor";
    if (b.status === "exhausted") return "Pool exhausted";
    if (b.status === "closed" || b.status === "expired") return "Bounty ended";
    if (b.status === "paused") return "Paused by sponsor";
    if (b.status === "scheduled") return "Starts " + fmtDate(b.start_at);
    const budget = Number(b.budget);
    const rate = Number(b.amount_per_epoch);
    const slots = Number(b.max_slots);
    const epochS = Number(b.epoch_length_s);
    if (budget > 0 && rate > 0 && slots > 0 && epochS > 0) {
      const totalSec = (budget / (rate * slots)) * epochS;
      let dur;
      if (totalSec >= 86400 * 2) dur = String(Math.round(totalSec / 86400)) + "d";
      else if (totalSec >= 3600) dur = String(Math.round(totalSec / 3600)) + "h";
      else dur = String(Math.max(1, Math.round(totalSec / 60))) + "m";
      return "Original pool covers ≈" + dur + " at full slots";
    }
    return "Pool funded by sponsor";
  }

  function statusLabel(st) {
    return {
      active: "Open",
      full: "Full",
      claimable: "Claim window open",
      settled: "Paid out",
      exhausted: "Exhausted",
      scheduled: "Upcoming",
      paused: "Paused",
      closed: "Closed",
      expired: "Expired",
    }[st] || String(st || "");
  }

  function statusTone(st) {
    return { active: "ok", full: "info", claimable: "amber", settled: "amber", scheduled: "info", paused: "warn" }[st] || "";
  }

  function bountyActionLabel(st) {
    if (st === "active") return "Seed & Earn →";
    if (st === "claimable") return "Claim →";
    if (st === "settled") return "Receipts →";
    return "Inspect →";
  }

  const modelHref = (npub, repo, rev) => "/models/" + encodeURIComponent(String(npub || "")) + "/" + String(repo || "").split("/").map(encodeURIComponent).join("/") + (rev ? "?rev=" + encodeURIComponent(String(rev)) : "");
  const datasetHref = (npub, name, rev) => "/datasets/" + encodeURIComponent(String(npub || "")) + "/" + String(name || "").split("/").map(encodeURIComponent).join("/") + (rev ? "?rev=" + encodeURIComponent(String(rev)) : "");
  const bountyHref = (id) => "/bounties/" + encodeURIComponent(String(id || ""));
  const publisherHref = (npub) => "/publishers/" + encodeURIComponent(String(npub || ""));

  function navLink(href, label, cls) {
    const a = el("a", { href, class: cls || "", text: label });
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
      ev.preventDefault();
      navigate(href);
    });
    return a;
  }

  function copyBtn(label, text, cls) {
    const btn = el("button", { type: "button", class: cls || "btn btn-sm", text: label });
    btn.addEventListener("click", () => {
      const done = () => {
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = label; }, 1200);
        notify("Copied to clipboard");
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(() => notify("Copy failed"));
      } else {
        const ta = el("textarea", { class: "sr-clip", value: text });
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand("copy"); done(); } catch (_) { notify("Copy failed"); }
        document.body.removeChild(ta);
      }
    });
    return btn;
  }

  function codeSnippet(title, code, note) {
    const effCode = applyRelayToCommand(code);
    const wrap = el(
      "div", { class: "earn-step-cmd" },
      el("div", { class: "snippet-head" }, el("span", { class: "subtle", text: title }), copyBtn("Copy", effCode)),
      el("div", { class: "code-block" }, el("pre", { text: effCode }))
    );
    if (note) wrap.appendChild(el("p", { class: "subtle", text: note }));
    return wrap;
  }

  function updateNetworkToggleLabel() {
    if (!netToggle) return;
    const relays = (state.lastStats && state.lastStats.default_relays) || FALLBACK_DEFAULT_RELAYS;
    netToggle.textContent = state.customRelay
      ? "Network · Custom relay"
      : "Network · " + relays.length + " relays";
    netToggle.setAttribute("aria-expanded", state.networkOpen ? "true" : "false");
  }

  function paintNetworkDrawer() {
    if (!netDrawer) return;
    updateNetworkToggleLabel();
    if (!state.networkOpen) {
      netDrawer.classList.add("hidden");
      return;
    }
    netDrawer.classList.remove("hidden");
    clear(netDrawer);

    const relays = (state.lastStats && state.lastStats.default_relays) || FALLBACK_DEFAULT_RELAYS;
    const syncText = MODE === "demo"
      ? "Demo catalog — synthetic showcase data (offline)."
      : (state.lastStats && state.lastStats.last_sync_at
        ? "Last catalog sync: " + fmtDateTime(state.lastStats.last_sync_at) + " (" + (state.lastStats.relays_ok || 0) + " relay(s) responded)."
        : "Catalog syncs automatically in the background.");

    const input = el("input", {
      type: "text",
      class: "input input-wide",
      placeholder: "wss://relay.your-domain.example",
      "aria-label": "Custom Nostr relay URL",
      value: state.customRelay,
    });
    const errEl = el("p", { class: "net-drawer-err hidden", role: "alert" });

    function applyOverride() {
      const val = input.value.trim();
      if (!val) {
        saveCustomRelay("");
        errEl.classList.add("hidden");
        notify("Using built-in relays");
        paintNetworkDrawer();
        renderRoute();
        return;
      }
      const checked = validateCustomRelayUrl(val);
      if (!checked) {
        errEl.textContent = "Enter a valid public wss:// relay URL (no credentials, fragments, or loopback).";
        errEl.classList.remove("hidden");
        return;
      }
      errEl.classList.add("hidden");
      saveCustomRelay(checked);
      notify("Custom relay saved for CLI snippets");
      paintNetworkDrawer();
      renderRoute();
    }

    const form = el(
      "div", { class: "net-relay-form" },
      input,
      el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Save", onClick: applyOverride }),
      state.customRelay
        ? el("button", {
            type: "button",
            class: "btn btn-sm btn-ghost",
            text: "Reset",
            onClick: () => {
              saveCustomRelay("");
              notify("Reset to built-in relays");
              paintNetworkDrawer();
              renderRoute();
            },
          })
        : null
    );
    input.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        applyOverride();
      }
    });

    netDrawer.append(
      el("div", { class: "net-drawer-grid" },
        el("div", null,
          el("h3", { class: "net-drawer-title", text: "Servers ShardBee uses to find releases (Nostr relays)" }),
          el("p", { class: "subtle", text: "ShardBee connects automatically to these public relays to discover signed model releases — you don't need to type any relay flags." }),
          el("p", { class: "subtle", text: syncText }),
          el("ul", { class: "net-relay-list" },
            ...relays.map((r) => el("li", null, el("span", { class: "text-green", text: "•" }), el("code", { class: "mono", text: r })))
          )
        ),
        el("div", null,
          el("h3", { class: "net-drawer-title", text: "Optional Custom Relay (CLI Snippets)" }),
          el("p", { class: "subtle", text: "Run your own relay? Enter its wss:// address and the commands on this site will include it." }),
          form,
          errEl
        )
      )
    );
  }

  function renderSlotsGraphic(filled, maxSlots) {
    const f = Math.max(0, Number(filled) || 0);
    const m = Math.max(0, Number(maxSlots) || 0);
    if (m > 0 && m <= 20) {
      const pips = [];
      for (let i = 0; i < m; i += 1) {
        pips.push(el("span", { class: i < f ? "slot-pip slot-pip-filled" : "slot-pip" }));
      }
      return el("span", { class: "slot-pips", "aria-hidden": "true" }, ...pips);
    }
    return el("progress", { class: "slot-progress", value: String(Math.min(f, m)), max: String(Math.max(1, m)) });
  }

  function renderSlotsCell(b) {
    const maxS = Math.max(0, Number(b.max_slots) || 0);
    if (b.coverage_incomplete && b.slots_remaining == null) {
      return el("td", null, renderSlotsGraphic(b.slots_filled, maxS), el("span", { class: "slot-caption", text: b.slots_filled + "+ / " + maxS + " (incomplete)" }));
    }
    const open = Math.max(0, Number(b.slots_remaining) || 0);
    let caption = open + " of " + maxS + " open";
    if (b.status === "settled" || b.status === "exhausted" || b.status === "closed" || b.status === "expired") {
      caption = b.slots_filled + "/" + maxS + " assigned";
    } else if (b.status === "full" || open === 0) {
      caption = "0 of " + maxS + " open · Full";
    }
    return el("td", null, renderSlotsGraphic(b.slots_filled, maxS), el("span", { class: "slot-caption", text: caption }));
  }

  const makeTable = (headers, rows) => el(
    "div", { class: "table-wrap" },
    el("table", null,
      el("thead", null, el("tr", null, ...headers.map((h, i) => el("th", { class: i === headers.length - 1 && h === "" ? "text-right" : "", text: h })))),
      el("tbody", null, ...rows)
    )
  );

  const makeKv = (items) => el(
    "div", { class: "kv-grid" },
    ...items.filter(Boolean).map(([lbl, nodeOrText, mono]) =>
      el("div", { class: "kv-item" }, el("div", { class: "kpi-label", text: lbl }),
        typeof nodeOrText === "string" ? el("div", { class: mono ? "mono" : "", text: nodeOrText }) : nodeOrText)
    )
  );

  function makePager(offset, count, total, onPage) {
    return el(
      "div", { class: "pager" },
      el("button", { type: "button", class: "btn btn-sm", text: "← Previous", disabled: offset <= 0, onClick: () => onPage(Math.max(0, offset - PAGE_SIZE)) }),
      el("span", { class: "subtle", text: "Showing " + (total ? offset + 1 : 0) + "–" + (offset + count) + " of " + total }),
      el("button", { type: "button", class: "btn btn-sm", text: "Next →", disabled: offset + count >= total, onClick: () => onPage(offset + PAGE_SIZE) })
    );
  }

  function makeSelect(label, opts, value, onChange) {
    const sel = el("select", { class: "select", "aria-label": label }, ...opts.map(([v, t]) => el("option", { value: v, text: t })));
    sel.value = value;
    sel.addEventListener("change", () => onChange(sel.value));
    return sel;
  }

  function renderPoolLedger(mapObj, emptyText) {
    const entries = Object.entries(mapObj || {});
    if (!entries.length) return el("div", { class: "kpi-sub", text: emptyText || "None yet" });
    return el(
      "div", { class: "pool-ledger" },
      ...entries.map(([ca, amt]) => {
        const f = fmtAsset(ca, amt);
        return el("div", { class: "pool-ledger-line" },
          el("span", { class: "pool-ledger-amt", text: f.label }),
          f.chain ? el("span", { class: "pool-ledger-chain", text: "· " + f.chain }) : null
        );
      })
    );
  }

  function renderBountyRow(b) {
    const pay = fmtAsset(b.chain_asset, b.amount_per_epoch);
    const pool = fmtAsset(b.chain_asset, b.budget);
    const metaParts = [];
    if (b.model_verified === true) metaParts.push("✓ Torrent checked");
    else if (b.model_verified === false) metaParts.push("◇ Publisher signed");
    if (b.model_license) metaParts.push(fmtLicense(b.model_license));
    if (b.model_total_bytes != null) {
      metaParts.push(fmtBytes(b.model_total_bytes) + (MODE === "demo" ? " sample" : ""));
    }
    if (b.model_file_count != null) metaParts.push(b.model_file_count + " files");
    const isDataset = b.asset_type === "dataset";
    const isEscrow = b.settlement_mode === "evm_escrow_v1" && b.escrow;
    const chainLabel = isEscrow ? (b.escrow.chain_short_name || b.escrow.chain_name || pay.chain) : (pay.chain || b.chain_asset);
    const ctaCls = !isDataset && (b.status === "active" || b.status === "claimable") ? "btn btn-primary btn-sm" : "btn btn-sm";
    const rowBadges = [
      isDataset ? badge("Dataset", "info") : null,
      ...(isEscrow ? [badge("On-Chain Escrow (EVM)", "ok"), b.escrow.public_verifier ? badge(b.escrow.verifier_badge || "Verified by ShardBee public verifiers (2 of 3)", "ok") : badge(b.escrow.quorum, "info"), b.escrow.testnet ? badge("Testnet", "warn") : null] : []),
    ].filter(Boolean);
    return el(
      "tr", null,
      el("td", { class: "b-model-col" },
        navLink(bountyHref(b.bounty_id), b.repo || shortKey(b.bounty_id, 12, 6), "b-model-link"),
        rowBadges.length ? el("div", { class: "badges-row escrow-row-badges" }, ...rowBadges) : null,
        metaParts.length ? el("span", { class: "b-model-meta", text: metaParts.join(" · ") }) : null
      ),
      el("td", { class: "pay-cell" },
        el("span", { class: "pay-amt", text: pay.amount }),
        pay.token ? el("span", { class: "pay-tok", text: pay.token }) : null,
        el("span", { class: "pay-per", text: " / " + fmtEpoch(b.epoch_length_s) })
      ),
      el("td", null, el("span", { class: "chain-pill", text: chainLabel })),
      renderSlotsCell(b),
      el("td", null,
        el("span", { class: "pool-amt", text: pool.label }),
        el("span", { class: "pool-runway", text: fmtPoolRunway(b) })
      ),
      el("td", null, badge(statusLabel(b.status), statusTone(b.status))),
      el("td", { class: "text-right" }, navLink(bountyHref(b.bounty_id), isDataset && (b.status === "active" || b.status === "claimable") ? "Inspect →" : bountyActionLabel(b.status), ctaCls))
    );
  }

  function renderModelCard(m, serverTime) {
    const isExtV1 = m.pull_supported === false;
    let bountyBadge = null;
    if (!isExtV1 && m.open_bounty_count > 0) bountyBadge = badge("● Open Bounty", "ok");
    else if (!isExtV1 && m.active_bounty_count > 0) bountyBadge = badge("○ Bounty Full", "info");
    const verBadge = verificationBadge(m);
    const sizeText = fmtBytes(m.total_bytes) + (MODE === "demo" && m.total_bytes != null ? " sample" : "");
    const licLabel = fmtLicense(m.license);
    const smallestSuffix =
      m.show_smallest && m.variant_count > 1 && m.min_variant_bytes
        ? " · smallest ~" + fmtBytes(m.min_variant_bytes)
        : "";
    const downloadsSuffix =
      m.show_downloads && Number.isInteger(m.tracker_completed) && m.tracker_completed > 0
        ? " · " + fmtCount(m.tracker_completed) + (m.tracker_completed === 1 ? "+ completed download" : "+ completed downloads")
        : "";
    const statsText = (isExtV1 && m.file_count === 0
      ? licLabel + " · Magnet only · " + sizeText
      : licLabel + " · " + m.file_count + (m.file_count === 1 ? " file · " : " files · ") + sizeText) + smallestSuffix + downloadsSuffix;
    const age = serverTime && m.added_at ? fmtRelativeAge(m.added_at, serverTime) : "";
    const summaryText = typeof m.summary === "string" ? m.summary.trim() : "";
    const hasSummary = Boolean(summaryText);
    const repoStr = String(m.repo || "");
    const slashIdx = repoStr.indexOf("/");
    const org = slashIdx > 0 ? repoStr.slice(0, slashIdx) : null;
    const name = slashIdx > 0 ? repoStr.slice(slashIdx + 1) : repoStr;
    const title = navLink(modelHref(m.npub, m.repo), "", "model-card-title");
    if (org) {
      title.append(el("span", { class: "model-card-org", text: org }));
      title.append(el("span", { class: "sr-only", text: " / " }));
    }
    title.append(el("span", { class: "model-card-name", text: name }));
    const verDesc =
      (verBadge &&
        (typeof verBadge.getAttribute === "function"
          ? verBadge.getAttribute("title")
          : verBadge.attrs && verBadge.attrs.title)) ||
      "";
    let verDescEl = null;
    if (verDesc) {
      const verDescId =
        "mc-ver-" +
        String(m.npub || "").slice(-8) +
        "-" +
        repoStr.replace(/[^a-zA-Z0-9_-]/g, "_");
      if (typeof title.setAttribute === "function") {
        title.setAttribute("title", repoStr + " — " + verDesc);
        title.setAttribute("aria-describedby", verDescId);
      }
      verDescEl = el("span", { id: verDescId, class: "sr-only", text: verDesc });
    }
    const pubHref = publisherHref(m.npub);
    const pubClaim = m.publisher_domain || m.publisher_nip05;
    let pubLink;
    if (m.publisher_official) {
      pubLink = navLink(pubHref, "ShardBee ✓", "pub-official");
    } else if (pubClaim) {
      const dom = String(pubClaim);
      if (dom.length > 32) {
        pubLink = navLink(pubHref, shortKey(m.npub, 8, 4), "mono");
        if (typeof pubLink.setAttribute === "function") pubLink.setAttribute("title", dom);
      } else {
        pubLink = navLink(pubHref, dom + " ✓", "pub-nip05");
      }
    } else {
      pubLink = navLink(pubHref, shortKey(m.npub, 8, 4), "mono");
    }
    return el(
      "article", { class: hasSummary ? "model-card" : "model-card model-card-no-summary" },
      el("div", { class: "badges-row" },
        originBadge(m.origin, m.origin_label, m.verified_creator, m.official_source),
        (m.selected_files || m.origin_label === "Selected from Hugging Face") ? badge("Selected GGUF files", "info") : null,
        verBadge,
        renderSeederBadge(m),
        m.featured ? badge("Featured", "amber") : null,
        bountyBadge,
        newBadge(m)
      ),
      el("div", null,
        title,
        verDescEl,
        hasSummary ? el("p", { class: "model-card-desc", text: summaryText }) : null
      ),
      el("div", { class: "model-card-foot" },
        el("div", { class: "model-card-meta" },
          el("span", { class: "model-card-stats license-meta", title: licLabel, text: statsText }),
          el("span", { class: "model-card-pub mono" },
            pubLink,
            age ? el("span", { class: "nowrap", text: " · " + age }) : null
          )
        )
      )
    );
  }

  function renderLatestRow(m, serverTime) {
    const isExtV1 = m.pull_supported === false;
    const variants = Array.isArray(m.variants) ? m.variants : [];
    const hasGroup = variants.length > 1;
    const titleText = hasGroup && m.group_base ? m.group_base : m.repo;
    const age = serverTime && m.added_at ? fmtRelativeAge(m.added_at, serverTime) : "";
    const licLabel = fmtLicense(m.license);
    const sizeText = fmtBytes(m.total_bytes) + (MODE === "demo" && m.total_bytes != null ? " sample" : "");
    let specsText;
    if (hasGroup) {
      specsText = licLabel + " · " + variants.length + " variants";
    } else if (isExtV1 && m.file_count === 0) {
      specsText = licLabel + " · Magnet only · " + sizeText;
    } else {
      specsText = licLabel + " · " + m.file_count + (m.file_count === 1 ? " file · " : " files · ") + sizeText;
    }
    let variantsEl = null;
    if (hasGroup) {
      const MAX_CHIPS = 4;
      const chipNodes = variants.slice(0, MAX_CHIPS).map((v) => {
        const sz = fmtBytes(v.total_bytes);
        const lbl = v.label ? v.label + " · " + sz : sz;
        return navLink(modelHref(v.npub || m.npub, v.repo), lbl, "latest-chip");
      });
      if (variants.length > MAX_CHIPS) {
        const qBase = m.group_base || m.repo;
        chipNodes.push(
          navLink("/models?q=" + encodeURIComponent(qBase), "+" + (variants.length - MAX_CHIPS), "latest-chip latest-chip-more")
        );
      }
      variantsEl = el("div", { class: "latest-variants" }, ...chipNodes);
    }
    return el(
      "article", { class: "latest-row" },
      el("div", { class: "latest-main" },
        el("div", { class: "latest-top" },
          navLink(modelHref(m.npub, m.repo), titleText, "latest-name"),
          newBadge(m),
          age ? el("span", { class: "latest-age", text: age }) : null
        ),
        el("div", { class: "latest-meta-line" },
          el("div", { class: "badges-row" },
            originBadge(m.origin, m.origin_label, m.verified_creator, m.official_source),
            (m.selected_files || m.origin_label === "Selected from Hugging Face") ? badge("Selected GGUF files", "info") : null,
            verificationBadge(m),
            renderSeederBadge(m)
          ),
          el("span", { class: "latest-specs license-meta", title: licLabel, text: specsText })
        ),
        variantsEl
      ),
      el("div", { class: "latest-cta" },
        navLink(modelHref(m.npub, m.repo), "Download →", "btn btn-sm")
      )
    );
  }

  function trackerScopeText(needs) {
    return needs && needs.external_trackers
      ? "on the trackers this catalog checks"
      : "on ShardBee's tracker";
  }

  function renderNeedRow(m, needs) {
    const n = needs || {};
    const scope = trackerScopeText(n);
    const hasSeeders = typeof m.seeders === "number" && Number.isFinite(m.seeders);
    const seederText = hasSeeders
      ? m.seeders + (m.seeders === 1 ? " seeder " : " seeders ") + scope
      : "";
    const licLabel = fmtLicense(m.license);
    const sizeText = fmtBytes(m.total_bytes);
    const actions = [];
    if (m.magnet_uri) {
      actions.push(el("a", { href: m.magnet_uri, class: "btn btn-primary btn-sm", text: "Open in torrent app" }));
    }
    if (m.torrent_download_available) {
      const repoEnc = String(m.repo || "").split("/").map(encodeURIComponent).join("/");
      const revQ = m.revision ? "?rev=" + encodeURIComponent(String(m.revision)) : "";
      const tHref = "/api/v1/models/" + encodeURIComponent(String(m.npub || "")) + "/" + repoEnc + "/release.torrent" + revQ;
      actions.push(el("a", { href: tHref, class: "btn btn-sm", download: "", text: ".torrent" }));
    }
    if (m.open_bounty_id) {
      actions.push(navLink(bountyHref(m.open_bounty_id), "Seed & earn →", "btn btn-amber btn-sm"));
    } else if (n.donations_enabled && m.torrent_download_available) {
      actions.push(navLink(modelHref(m.npub, m.repo, m.revision) + "#sponsor", "Sponsor →", "btn btn-sm btn-ghost"));
    }
    return el("div", { class: "need-row" },
      el("div", { class: "need-main" },
        el("div", { class: "need-top" },
          navLink(modelHref(m.npub, m.repo, m.revision), m.repo, "need-name"),
          m.selected_files ? badge("Selected GGUF files", "info") : null,
          seederText ? el("span", { class: "badge badge-warn", text: seederText }) : null
        ),
        el("div", { class: "need-meta" },
          el("span", { text: sizeText }),
          el("span", { class: "license-meta", title: licLabel, text: " · " + licLabel })
        )
      ),
      actions.length ? el("div", { class: "need-actions" }, ...actions) : null
    );
  }

  function renderNeedsSkeleton(count) {
    const rows = [];
    for (let i = 0; i < count; i += 1) {
      rows.push(
        el("div", { class: "need-row need-skel", "aria-hidden": "true" },
          el("div", { class: "need-main" },
            el("div", { class: "skel-bar need-skel-title" }),
            el("div", { class: "skel-bar need-skel-sub" })
          ),
          el("div", { class: "need-actions" },
            el("div", { class: "skel-bar need-skel-btn" })
          )
        )
      );
    }
    return el("div", { class: "need-list" }, ...rows);
  }

  function renderFeedHelp() {
    if (!FEED_URL) return null;
    return el("details", { class: "tech-details section-block" },
      el("summary", { text: "Auto-seed new releases via RSS" }),
      el("div", { class: "tech-details-body" },
        el("p", { class: "muted", text: "Add this feed to a torrent app that reads RSS, such as qBittorrent, then create an RSS download rule. Matching new releases download automatically, and your app keeps sharing them while seeding is on." }),
        el("p", { class: "muted", text: "By default the feed lists only torrent-checked releases up to 25 GB each. There is no limit on the total, so check your free disk space first." }),
        el("p", { class: "muted", text: "Transmission doesn't read RSS by itself. Use FlexGet or transmission-rss with it." }),
        el("div", { class: "dl-cta-row" },
          el("code", { class: "mono", text: FEED_URL }),
          copyBtn("Copy feed address", FEED_URL, "btn btn-sm")
        ),
        el("p", { class: "muted", text: "For developers: add ?q=gguf, ?origin=huggingface, ?limit=50 or ?max_gb=100. max_gb=0 removes the upper size limit and includes releases with unknown or unchecked sizes; live feeds still exclude known sizes of 1 MiB or less." })
      )
    );
  }

  function buildSeederSteps(bounty) {
    const bid = bounty ? bounty.bounty_id : "<bounty_id>";
    const isEscrow = bounty
      ? Boolean(bounty.settlement_mode === "evm_escrow_v1" && bounty.escrow)
      : MODE !== "demo";
    const installCmd = [
      "uv tool install " + APP_NAME + " --python 3.13",
      APP_NAME + " keygen",
      APP_NAME + " daemon",
    ].join("\n");

    let step2Desc = "Download the whole model with ShardBee. If it's already in your Hugging Face cache, ShardBee can reuse it (partial copies can't join). Then check with " + APP_NAME + " status that you're sharing it.";
    let step2Cmd = [
      APP_NAME + " pull --hf-cache <npub>/<repo> --revision <rev>",
      APP_NAME + " adopt-cache --pin",
      APP_NAME + " status",
    ].join("\n");
    let step2Note = null;
    let step2Dev = "Download through your running node via HF_ENDPOINT on the model page, or run pull + adopt-cache --pin for compatible complete caches.";

    if (bounty && bounty.model_npub && bounty.model_repo) {
      const target = bounty.model_npub + "/" + bounty.model_repo;
      step2Cmd = [
        APP_NAME + " pull --hf-cache " + target + " --revision " + bounty.revision,
        APP_NAME + " adopt-cache --pin",
        APP_NAME + " status",
      ].join("\n");
      if (bounty.model_repo.includes("/") && bounty.model_hf_endpoint_supported === false) {
        step2Note = "Note: download this model with the command above. It can't be loaded through Hugging Face tools.";
        step2Dev = "Host all files of this release using the pinned pull and adopt-cache commands above.";
      }
    } else if (bounty) {
      step2Cmd = null;
      step2Note = "This model isn't in the catalog yet. Download it with ShardBee first, then check with " + APP_NAME + " status.";
      step2Dev = "Target release not indexed yet: btmh " + shortKey(bounty.btmh, 12, 8) + ", revision " + shortKey(bounty.revision, 10, 6) + ". " + step2Dev;
    }

    const rawEnrol = (bounty && bounty.enrol_command) || (
      isEscrow
        ? APP_NAME + " bounty enroll " + bid + " --endpoint <public-ip:6881> --payout-address <your-evm-address> --rpc-url <your-rpc-url>"
        : APP_NAME + " bounty enroll " + bid + " --endpoint <public-ip:6881> --payout-address <wallet>"
    );
    const enrolCmd = rawEnrol
      .replace(" --endpoint ", " \\\n  --endpoint ")
      .replace(" --payout-address ", " \\\n  --payout-address ")
      .replace(" --rpc-url ", " \\\n  --rpc-url ");

    const rawServe = (bounty && bounty.serve_command) || (
      APP_NAME + " bounty serve " + bid + " --watch"
    );
    const rawClaim = (bounty && bounty.claim_command) || (
      APP_NAME + " bounty claim " + bid + " --rpc-url <your-rpc-url>"
    );
    const verifyCmd = (bounty && bounty.verify_funding_command) || (
      isEscrow ? APP_NAME + " escrow status " + bid + " --rpc-url <your-rpc-url>" : null
    );
    const step3Cmd = isEscrow && verifyCmd
      ? verifyCmd + "\n" + enrolCmd
      : enrolCmd;

    const steps = [
      {
        num: "01 // Install & create your key",
        tag: "Terminal 1",
        title: "Install ShardBee & start your node",
        desc: "Install ShardBee once, create your key, and start ShardBee. It connects automatically. Keep this terminal open.",
        summaryLabel: "Setup commands",
        cmdLabel: "Terminal 1 — install, keygen & daemon",
        cmd: installCmd,
        note: null,
        devDetails: null,
        final: false,
      },
      {
        num: "02 // Host the full model",
        tag: "Complete files required",
        title: "Download & confirm active seeding",
        desc: step2Desc,
        summaryLabel: "Hosting commands",
        cmdLabel: "Pull full snapshot, pin & verify",
        cmd: step2Cmd,
        note: step2Note,
        devDetails: step2Dev,
        final: false,
      },
      {
        num: isEscrow ? "03 // Check the bounty & sign up" : "03 // Sign up your node & wallet",
        tag: "One place per network range",
        title: isEscrow ? "Check the bounty is funded, then sign up" : "Register your address & payout wallet",
        desc: isEscrow
          ? "Use the funding-check command shown for this bounty. Confirm that the payment contract matches the offer and that funds remain. Then sign up with your public address (IP:port) and the wallet you want to be paid in" + (bounty && bounty.escrow ? " on " + bounty.escrow.chain_name : "") + ". One paid place per network range."
          : "Tell the sponsor your public address (forward port 6881) and your USDT/USDC wallet. One paid place per network range.",
        summaryLabel: "Enroll command",
        cmdLabel: isEscrow ? "Check funding and sign up" : "Register for an open place",
        cmd: step3Cmd,
        note: null,
        devDetails: isEscrow
          ? "Verifies contract bytecode and funding; payout address is your canonical EVM address; 1 slot per /24 IPv4 or /48 IPv6 prefix."
          : null,
        final: false,
      },
      {
        num: isEscrow ? "04 // Run the watcher" : "04 // Run the watcher & get paid",
        tag: "Terminal 2",
        title: "Leave it running and pass checks",
        desc: isEscrow
          ? "Keep the checker running. It answers checks from " +
            (bounty && bounty.escrow && bounty.escrow.public_verifier
              ? "ShardBee public verifiers (2 of 3)"
              : "the sponsor-chosen verifiers" + (bounty && bounty.escrow ? " (" + bounty.escrow.quorum + ")" : "")) +
            ". When enough verifiers approve a check, you can earn a reward while funds remain."
          : "Keep the checker running next to ShardBee. Passed checks count toward your reward only while the sponsor's budget lasts, paid in sponsor batches once earnings reach the minimum payout threshold (default $5) with sponsor-signed receipts.",
        summaryLabel: "Watcher command",
        cmdLabel: "Terminal 2 — keep watcher running",
        cmd: rawServe,
        note: null,
        devDetails: isEscrow
          ? "Passed checks accrue cumulative EIP-712 vouchers (Kind 33013) once the verifier quorum signs."
          : null,
        final: !isEscrow,
      },
    ];
    if (isEscrow) {
      steps.push({
        num: "05 // Claim on-chain",
        tag: "Terminal 3 (separate terminal)",
        title: "Prepare and submit your claim",
        desc: bounty && bounty.escrow
          ? "Keep the checker running and open another terminal. The command below prepares your claim. Follow its instructions to submit the transaction before " + fmtDateTime(bounty.escrow.claim_deadline) + ". A network fee applies."
          : "Keep the checker running and open another terminal. The command below prepares your claim. Follow its instructions to submit the transaction before the bounty's claim deadline. A network fee applies.",
        summaryLabel: "Claim command",
        cmdLabel: "Terminal 3 — prepare your claim",
        cmd: rawClaim,
        claimLink: MODE !== "demo",
        note: null,
        devDetails: null,
        final: true,
      });
    }
    return steps;
  }

  function renderEarnSummaryBoxes(bounty) {
    const isEscrow = bounty
      ? Boolean(bounty.settlement_mode === "evm_escrow_v1" && bounty.escrow)
      : MODE !== "demo";
    const titleId = bounty ? "earn-info-title-b" : "earn-info-title";
    const walletItem = isEscrow
      ? "A wallet on " + (bounty && bounty.escrow ? bounty.escrow.chain_name : "Base, Arbitrum One or Polygon PoS") + " and enough of that network's coin to pay transaction fees."
      : "A USDT/USDC wallet on the bounty's payout chain";
    const goodToKnow = isEscrow
      ? el("p", null,
          el("strong", { text: "You check the bounty yourself. " }),
          "Use the funding-check command shown for this bounty. Confirm that the payment contract matches the offer and that funds remain before you start. When enough " +
            (bounty && bounty.escrow && bounty.escrow.public_verifier
              ? "ShardBee public verifiers (2 of 3)"
              : "sponsor-chosen verifiers") +
            " approve your work, you can prepare and submit a claim before the deadline" + (bounty && bounty.escrow ? " (" + fmtDateTime(bounty.escrow.claim_deadline) + ")" : "") + ". After the deadline, the sponsor can reclaim unspent funds."
        )
      : el("p", null,
          el("strong", { text: "Sponsors fund and pay bounties — not ShardBee. " }),
          "Pools run first-come while budget remains and pay in batches once you pass the sponsor's minimum threshold (default $5). Every payout publishes a sponsor-signed receipt; always verify transfers in your own wallet."
        );
    return el(
      "section", { class: "earn-info", "aria-labelledby": titleId },
      el("h3", { id: titleId, class: "earn-info-title", text: "Before you start" }),
      el("div", { class: "earn-info-grid" },
        el("div", { class: "earn-info-col" },
          el("h4", { text: "What you need" }),
          el("ul", { class: "earn-list" },
            el("li", { text: "An always-on computer or server (Python 3.12 or 3.13)" }),
            el("li", { text: "Free disk space >= the full model size" }),
            el("li", { text: "A public IP or forwarded BitTorrent port (e.g. 6881)" }),
            el("li", { text: walletItem })
          )
        ),
        el("div", { class: "earn-info-col" },
          el("h4", { text: "Good to know" }),
          goodToKnow
        )
      )
    );
  }

  function renderEarnWalkthrough2x2(bounty) {
    const steps = buildSeederSteps(bounty);
    return el(
      "div", { class: "earn-panel" },
      el("div", { class: "earn-grid" },
        ...steps.map((st) => el(
          "article", { class: st.final ? "earn-step earn-step-final" : "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: st.num }),
            el("span", { class: "earn-step-tag", text: st.tag })
          ),
          el("h3", { text: st.title }),
          el("p", { text: st.desc }),
          st.note ? el("div", { class: "banner banner-info", text: st.note }) : null,
          st.claimLink ? el("p", { class: "claim-cta-line" }, navLink("/claim", "Claim your earnings →", "btn btn-sm")) : null,
          st.cmd ? codeSnippet(st.cmdLabel, st.cmd) : null,
          st.devDetails
            ? el("details", { class: "dev-details" },
                el("summary", { text: "Details for developers" }),
                el("div", { class: "dev-details-body" }, el("p", { text: st.devDetails }))
              )
            : null
        ))
      ),
      renderEarnSummaryBoxes(bounty)
    );
  }

  async function apiGet(path) {
    const resp = await fetch(path, { method: "GET", credentials: "omit" });
    let data = {};
    try { data = await resp.json(); } catch (_) {}
    if (!resp.ok) { const err = new Error(data.error || "HTTP " + resp.status); err.status = resp.status; throw err; }
    return data;
  }

  function setActiveNav(key) {
    document.querySelectorAll(".nav-link").forEach((a) => a.classList.toggle("active", a.dataset.route === key));
  }

  function scrollToHashOrTop(hash) {
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (hash && hash.length > 1) {
      const target = document.getElementById(hash.slice(1));
      if (target && typeof target.scrollIntoView === "function") {
        target.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
        return;
      }
    }
    window.scrollTo(0, 0);
  }

  function navigate(href) {
    const url = new URL(href, window.location.origin);
    if (url.pathname === "/earn" || ((url.pathname === "/" || url.pathname === "") && url.hash === "#how-to-earn")) {
      return navigate("/bounties#how-to-earn");
    }
    if ((url.pathname === "/" || url.pathname === "") && url.hash === "#quickstart") {
      return navigate("/interop#quickstart");
    }
    const nextPathSearch = url.pathname + url.search;
    const nextHash = url.hash || "";
    const curPathSearch = window.location.pathname + window.location.search;
    const isBareModels = url.pathname === "/models" && !url.search;
    if (nextPathSearch === curPathSearch) {
      const f = state.modelsFilter;
      if (isBareModels && (f.offset > 0 || f.license || f.verified || f.hasBounty || f.includeSmall)) {
        state.modelsSearchApplied = null;
        renderRoute();
        return;
      }
      if (nextHash !== window.location.hash) {
        window.history.pushState({}, "", nextPathSearch + nextHash);
      }
      state.lastPathSearch = nextPathSearch;
      scrollToHashOrTop(nextHash);
      return;
    }
    if (url.pathname === "/models") state.modelsSearchApplied = null;
    if (url.pathname === "/datasets") state.datasetsSearchApplied = null;
    window.history.pushState({}, "", nextPathSearch + nextHash);
    renderRoute();
  }

  function renderKpiSkeleton() {
    const labels = ["Open-Weight models", "Catalog status", "Indexed weights", "Open network"];
    return labels.map((lbl) =>
      el("div", { class: "kpi-cell skel-cell", "aria-hidden": "true" },
        el("div", { class: "skel-label", text: lbl }),
        el("div", { class: "skel-bar skel-val" }),
        el("div", { class: "skel-bar skel-sub" })
      )
    );
  }

  function renderLatestSkeleton(count) {
    const rows = [];
    for (let i = 0; i < count; i += 1) {
      rows.push(
        el("div", { class: "latest-row skel-row", "aria-hidden": "true" },
          el("div", { class: "latest-main" },
            el("div", { class: "latest-top" },
              el("span", { class: "skel-bar skel-title" }),
              el("span", { class: "skel-bar skel-age" })
            ),
            el("div", { class: "latest-meta-line" },
              el("div", { class: "skel-pills" },
                el("span", { class: "skel-bar skel-pill" }),
                el("span", { class: "skel-bar skel-pill skel-pill-wide" }),
                el("span", { class: "skel-bar skel-pill skel-pill-short" })
              ),
              el("span", { class: "skel-bar skel-meta" })
            )
          ),
          el("div", { class: "latest-cta skel-action" },
            el("span", { class: "skel-bar skel-cta" })
          )
        )
      );
    }
    return el("div", { class: "latest-panel skel-panel" }, ...rows);
  }

  function renderFeaturedSkeleton(count) {
    const cards = [];
    for (let i = 0; i < count; i += 1) {
      cards.push(
        el("article", { class: "model-card skel-card", "aria-hidden": "true" },
          el("div", { class: "skel-pills" },
            el("span", { class: "skel-bar skel-pill" }),
            el("span", { class: "skel-bar skel-pill skel-pill-wide" })
          ),
          el("div", { class: "skel-body" },
            el("div", { class: "skel-bar skel-heading" }),
            el("div", { class: "skel-bar skel-line" }),
            el("div", { class: "skel-bar skel-line skel-line-short" })
          ),
          el("div", { class: "model-card-foot skel-foot" },
            el("div", { class: "model-card-meta" },
              el("span", { class: "skel-bar skel-foot-meta" }),
              el("span", { class: "skel-bar skel-foot-pub" })
            )
          )
        )
      );
    }
    return el("div", { class: "grid-3 skel-grid" }, ...cards);
  }

  function renderSectionError(msg, onRetry) {
    return el("div", { class: "card skel-error", role: "alert" },
      el("p", { class: "muted", text: msg || "Failed to load this section." }),
      el("button", { type: "button", class: "btn btn-sm", text: "Retry", onClick: onRetry })
    );
  }

  async function renderHome() {
    setActiveNav("home");
    document.title = "ShardBee — Open-Weight Models Over BitTorrent & Nostr";
    const seq = ++state.reqSeq;

    const genericPlaceholder = "Search open-weight models — Qwen, Mistral, DeepSeek, GGUF...";
    const heroSearchInput = el("input", {
      class: "hero-search-input",
      type: "search",
      "aria-label": "Search open-weight models",
      placeholder: genericPlaceholder,
    });
    function submitHeroSearch() {
      const q = heroSearchInput.value.trim();
      state.modelsSearchApplied = null;
      navigate(q ? "/models?q=" + encodeURIComponent(q) : "/models");
    }
    heroSearchInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        submitHeroSearch();
      }
    });

    const loadingStatusEl = el("div", {
      class: "sr-only",
      role: "status",
      "aria-live": "polite",
      text: "Loading…",
    });

    const heroSection = el("section", { class: "hero" },
      el("div", { class: "hero-copy" },
        el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "OPEN-WEIGHT MODEL HUB // BITTORRENT + NOSTR"),
        el("h1", { class: "hero-title" },
          "Open-Weight Models",
          el("br"),
          el("span", { class: "phosphor" },
            "Nobody Can Take ",
            el("span", { class: "nowrap", text: "Down" })
          )
        ),
        el("p", { class: "hero-sub" },
          "Download Open-Weight AI models in ",
          el("strong", { text: "one click with any BitTorrent app" }),
          " or with Hugging Face tools — with no central gatekeeper. Each publisher signs its release information, so you can check where it came from."
        ),
        el("div", { class: "hero-search", role: "search" },
          heroSearchInput,
          el("button", { type: "button", class: "btn btn-primary", text: "Search", onClick: submitHeroSearch })
        ),
        el("div", { class: "hero-actions" },
          navLink("/models", "Browse All Models →", "btn btn-primary btn-lg"),
          navLink("/bounties#how-to-earn", "Seed & Earn →", "btn btn-amber btn-lg")
        ),
        MODE === "demo"
          ? el("p", { class: "hero-note hero-note-demo" }, el("strong", { text: "Demo Catalog: " }), "models, bounties, file sizes, and commands shown here are synthetic sample data — no live swarm or real payouts.")
          : el("p", { class: "hero-note", text: "Works with qBittorrent, uTorrent, Transmission & Deluge · Also works with Hugging Face tools, llama.cpp & vLLM." })
      )
    );

    const kpiSection = el(
      "section",
      { class: "kpi-strip stat-tiles", "aria-label": "Catalog overview metrics", "aria-busy": "true" },
      ...renderKpiSkeleton()
    );
    const datasetsHomeLine = el("p", { class: "hero-note" }, navLink("/datasets", "Browse datasets →"));

    const latestHost = el("div", { "aria-busy": "true" }, renderLatestSkeleton(5));
    const latestSection = el("section", { class: "section-block section-block-first" },
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "01 // LATEST ADDED"),
          el("h2", { class: "section-title", text: "Freshly indexed releases." }),
          el("p", { class: "section-sub", text: "Newest open-weight models discovered across relays and mirrors, grouped by model family." })
        ),
        navLink("/models?sort=added", "View all by latest →", "btn btn-sm")
      ),
      latestHost
    );

    const browseAllModelsLink = navLink("/models", "Browse all models →", "btn btn-sm");
    const featuredHost = el("div", { "aria-busy": "true" }, renderFeaturedSkeleton(6));
    const featuredSection = el("section", { class: "section-block" },
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "02 // FEATURED"),
          el("h2", { class: "section-title", text: "Popular open-weight releases." }),
          el("p", { class: "section-sub", text: "Starter models ready for 1-click torrent downloads and local Hugging Face tools." })
        ),
        browseAllModelsLink
      ),
      featuredHost
    );

    let needsSection = null;
    let needsMounted = false;
    let needsIntroEl = null;
    let needsViewAllLink = null;
    let needsHost = null;
    if (MODE !== "demo") {
      needsIntroEl = el("p", { class: "section-sub", text: "Checking seeder counts…" });
      needsViewAllLink = navLink("/needs-seeders", "View all →", "btn btn-sm");
      needsHost = el("div", { "aria-busy": "true" }, renderNeedsSkeleton(3));
      needsSection = el("section", { class: "section-block" },
        el("div", { class: "section-head" },
          el("div", null,
            el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "NEEDS SEEDERS"),
            el("h2", { class: "section-title", text: "Help keep these models online." }),
            needsIntroEl
          ),
          needsViewAllLink
        ),
        needsHost
      );
    }

    const pillars = [
      ["1-Click BitTorrent", "Download with any torrent app.", "Every model has a standard Magnet link that works directly in qBittorrent, uTorrent, Transmission, or Deluge — no command-line install required."],
      ["Signed releases", "No gatekeepers.", "Each publisher signs the release information so you can check which publisher ID it came from."],
      ["No Central Switch", "Built to stay online.", "No single company stores the weights. This website is a read-only index of public signed records — downloads can continue while other people keep sharing the files, even if this website goes offline."],
    ];
    const howItWorksSection = el("section", { class: "section-block" },
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "03 // HOW IT WORKS"),
          el("h2", { class: "section-title", text: "Three ideas, plain and simple." })
        )
      ),
      el("div", { class: "pillars-grid" },
        ...pillars.map(([tag, title, body]) => el(
          "article", { class: "pillar-card" },
          el("span", { class: "pillar-tag", text: tag }),
          el("h3", { text: title }),
          el("p", { text: body })
        ))
      )
    );

    const teaserStatusEl = el("p", { class: "teaser-status hidden" });
    const teasersSection = el("section", { class: "section-block" },
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "04 // SEED, EARN & BUILD"),
          el("h2", { class: "section-title", text: "Keep models online or plug into your tools." })
        )
      ),
      el("div", { class: "teasers-grid" },
        el("article", { class: "teaser-card teaser-card-amber" },
          el("div", { class: "eyebrow eyebrow-amber" }, el("span", { class: "eyebrow-bar" }), "SEEDING BOUNTIES"),
          el("h3", { text: "Get paid in USDT or USDC to host models." }),
          el("p", { text: "Sponsors put up USDT or USDC to keep popular models fast. Keep a full copy running on your computer, pass automatic spot checks, and claim rewards while funds remain." }),
          teaserStatusEl,
          el("div", { class: "teaser-actions" },
            navLink("/bounties#how-to-earn", "How to earn →", "btn btn-amber"),
            navLink("/bounties", "View bounties →", "btn btn-ghost")
          )
        ),
        el("article", { class: "teaser-card" },
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "PUBLISH YOUR MODEL"),
          el("h3", { text: "Share an Open-Weight model." }),
          el("p", { text: "Share an Open-Weight model from your computer or Hugging Face. Learn how to publish it and check whether it appears in the catalog." }),
          el("div", { class: "teaser-actions" },
            navLink("/publish", "How to publish →", "btn btn-primary")
          )
        ),
        el("article", { class: "teaser-card" },
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "DEVELOPER QUICKSTART & INTEROP"),
          el("h3", { text: "Use ShardBee with your existing tools." }),
          el("p", null,
            "Run a local ShardBee node to load verified torrents directly from ",
            el("strong", { text: "transformers" }), ", ",
            el("strong", { text: "hf" }), ", ",
            el("strong", { text: "llama.cpp" }), ", and ",
            el("strong", { text: "vLLM" }),
            ", or publish your own open-weight releases under our CC0 1.0 protocol."
          ),
          el("div", { class: "teaser-cmd", text: "$ uv tool install " + APP_NAME + " --python 3.13" }),
          el("div", { class: "teaser-actions" },
            navLink("/interop#quickstart", "Developer quickstart →", "btn btn-primary"),
            navLink("/interop", "Interop →", "btn btn-ghost")
          )
        )
      )
    );

    clear(main);
    const homeSections = [
      loadingStatusEl,
      heroSection,
      kpiSection,
      datasetsHomeLine,
      latestSection,
      featuredSection,
    ];
    if (needsSection) {
      homeSections.push(needsSection);
      needsMounted = true;
    }
    homeSections.push(howItWorksSection, teasersSection);
    main.append(...homeSections);

    let statsLoadId = 0;
    let latestLoadId = 0;
    let featuredLoadId = 0;
    let bountiesSectionEl = null;

    async function mountHomeBounties(stats, myStatsId) {
      const initStatusQs = state.homeBountyTab ? "&status=" + encodeURIComponent(state.homeBountyTab) : "";
      let bountiesRes;
      try {
        bountiesRes = await apiGet("/api/v1/bounties?limit=6" + initStatusQs);
      } catch (err) {
        if (seq !== state.reqSeq || myStatsId !== statsLoadId) return;
        if (bountiesSectionEl) { main.removeChild(bountiesSectionEl); bountiesSectionEl = null; }
        bountiesSectionEl = el("section", { class: "section-block" },
          el("div", { class: "section-head" },
            el("div", null,
              el("div", { class: "eyebrow eyebrow-amber" }, el("span", { class: "eyebrow-bar" }), "LIVE SEEDING BOUNTIES"),
              el("h2", { class: "section-title", text: "Pick a release to seed." })
            )
          ),
          renderSectionError((err && err.message) || "Failed to load bounties.", () => mountHomeBounties(stats, myStatsId))
        );
        main.appendChild(bountiesSectionEl);
        return;
      }
      if (seq !== state.reqSeq || myStatsId !== statsLoadId) return;

      const bountyTableHost = el("div", null);
      const tabsHost = el("div", { class: "seg-tabs", role: "tablist", "aria-label": "Filter bounties" });
      const tabDefs = [
        ["", "All", stats.all_bounties != null ? stats.all_bounties : (stats.bounties || 0)],
        ["active", "Open", stats.all_open_bounties != null ? stats.all_open_bounties : (stats.open_bounties != null ? stats.open_bounties : stats.active_bounties)],
        ["full", "Full", stats.all_full_bounties != null ? stats.all_full_bounties : (stats.full_bounties || 0)],
        ["settled", "Paid out", stats.all_settled_bounties != null ? stats.all_settled_bounties : (stats.settled_bounties || 0)],
      ];

      function paintHomeBountyTabs() {
        clear(tabsHost);
        tabDefs.forEach(([val, lbl, cnt]) => {
          const selected = state.homeBountyTab === val;
          tabsHost.appendChild(
            el("button", {
              type: "button",
              class: "seg-tab",
              role: "tab",
              "aria-selected": selected ? "true" : "false",
              onClick: () => {
                state.homeBountyTab = val;
                paintHomeBountyTabs();
                loadHomeBounties(val);
              },
            }, lbl, el("span", { class: "seg-tab-count", text: String(cnt) }))
          );
        });
      }

      function paintHomeBountyTable(res) {
        const shown = (res && res.items) || [];
        const total = (res && typeof res.total === "number") ? res.total : shown.length;
        clear(bountyTableHost);
        if (!shown.length) {
          bountyTableHost.append(el("div", { class: "card" }, el("p", { class: "muted", text: "No bounties in this category right now." })));
          return;
        }
        bountyTableHost.append(
          el("div", { class: "table-panel" },
            makeTable(["Release", "Pays (per seeder)", "Chain", "Slots", "Pool", "Status", ""], shown.map(renderBountyRow)),
            el("div", { class: "table-foot" },
              el("span", { text: "Showing " + shown.length + " of " + total + (MODE === "demo" ? " · synthetic demo offers (illustrative)" : " · live indexed offers") }),
              navLink("/bounties", "View all bounties →")
            )
          )
        );
      }

      async function loadHomeBounties(statusVal) {
        const bSeq = ++state.homeBountySeq;
        const rSeq = state.routeSeq;
        const qs = statusVal ? "?limit=6&status=" + encodeURIComponent(statusVal) : "?limit=6";
        try {
          const res = await apiGet("/api/v1/bounties" + qs);
          if (bSeq !== state.homeBountySeq || rSeq !== state.routeSeq) return;
          paintHomeBountyTable(res);
        } catch (err) {
          if (bSeq !== state.homeBountySeq || rSeq !== state.routeSeq) return;
          clear(bountyTableHost);
          bountyTableHost.append(el("div", { class: "card" }, el("p", { class: "muted", text: (err && err.message) || "Failed to load bounties" })));
        }
      }

      paintHomeBountyTabs();
      paintHomeBountyTable(bountiesRes);
      if (bountiesSectionEl) { main.removeChild(bountiesSectionEl); bountiesSectionEl = null; }
      bountiesSectionEl = el("section", { class: "section-block" },
        el("div", { class: "section-head" },
          el("div", null,
            el("div", { class: "eyebrow eyebrow-amber" }, el("span", { class: "eyebrow-bar" }), "LIVE SEEDING BOUNTIES"),
            el("h2", { class: "section-title", text: "Pick a release to seed." }),
            el("p", { class: "section-sub", text: "Compare rewards, payout chains, open slots, and original pool runway before you enroll." })
          ),
          tabsHost
        ),
        bountyTableHost
      );
      main.appendChild(bountiesSectionEl);
    }

    async function loadStats(isRetry) {
      const myId = ++statsLoadId;
      if (isRetry) {
        clear(kpiSection);
        kpiSection.setAttribute("aria-busy", "true");
        kpiSection.append(...renderKpiSkeleton());
      }
      let stats;
      try {
        stats = await apiGet("/api/v1/stats");
      } catch (err) {
        if (seq !== state.reqSeq || myId !== statsLoadId) return;
        clear(kpiSection);
        kpiSection.setAttribute("aria-busy", "false");
        kpiSection.append(
          renderSectionError((err && err.message) || "Failed to load catalog metrics.", () => loadStats(true))
        );
        return;
      }
      if (seq !== state.reqSeq || myId !== statsLoadId) return;

      state.lastStats = stats;
      updateNetworkToggleLabel();

      const hasModels = Number(stats.models) > 0;
      const dsCount = Number(stats.datasets) || 0;
      clear(datasetsHomeLine);
      if (dsCount === 1) datasetsHomeLine.append("1 dataset · ", navLink("/datasets", "Browse datasets →"));
      else if (dsCount > 1) datasetsHomeLine.append(dsCount + " datasets · ", navLink("/datasets", "Browse datasets →"));
      else datasetsHomeLine.append(navLink("/datasets", "Browse datasets →"));
      const searchPlaceholder = hasModels
        ? "Search " + stats.models + " models — Qwen, Mistral, DeepSeek, GGUF..."
        : genericPlaceholder;
      heroSearchInput.setAttribute("placeholder", searchPlaceholder);
      browseAllModelsLink.textContent = hasModels ? "Browse all " + stats.models + " models →" : "Browse all models →";

      const openBounties = Number(stats.open_bounties) || 0;
      if (openBounties > 0) {
        teaserStatusEl.textContent = openBounties + (openBounties === 1 ? " open bounty accepting seeders right now." : " open bounties accepting seeders right now.");
        teaserStatusEl.className = "teaser-status";
      } else {
        teaserStatusEl.textContent = "";
        teaserStatusEl.className = "teaser-status hidden";
      }

      const relays = (stats && stats.default_relays) || FALLBACK_DEFAULT_RELAYS;
      const selVerified = Number(
        stats.selected_verified_models != null ? stats.selected_verified_models : stats.verified_models
      ) || 0;

      let tile2Label, tile2Val, tile2Sub;
      let tile2ShowsVerified = false;
      if (MODE !== "demo" && stats.scrape_enabled && Number(stats.live_models) > 0) {
        tile2Label = "Seeded right now";
        tile2Val = String(stats.live_models);
        tile2Sub = "Seeded & ready to download";
      } else if (selVerified > 0) {
        tile2Label = "Torrents checked";
        tile2Val = String(selVerified);
        tile2Sub = MODE === "demo" ? "Sample checked releases" : "Torrents matching signed release info";
        tile2ShowsVerified = true;
      } else if (Number(stats.publishers) > 0) {
        tile2Label = "Publishers";
        tile2Val = String(stats.publishers);
        tile2Sub = "Signed Nostr publishers";
      } else {
        tile2Label = "Catalog status";
        tile2Val = "Ready";
        tile2Sub = "Read-only public index";
      }

      const tile1Val = hasModels ? String(stats.models) : "—";
      const tile1Parts = [];
      if (selVerified > 0 && !tile2ShowsVerified) tile1Parts.push(selVerified + " with checked torrents");
      const manifestsN = Number(stats.manifests) || 0;
      if (manifestsN > 0) tile1Parts.push(manifestsN + (manifestsN === 1 ? " revision" : " revisions"));
      const tile1Sub = hasModels ? tile1Parts.join(" · ") : "Syncing from Nostr relays";

      const totalBytes = Number(stats.total_bytes) || 0;
      const totalFiles = Number(stats.total_files) || 0;
      const tile3Val = totalBytes > 0 ? fmtBytes(totalBytes) : "—";
      const tile3Sub = totalFiles > 0
        ? groupDigitsLinear(String(totalFiles)) + (totalFiles === 1 ? " file" : " files") + " · safetensors, GGUF & Basalt"
        : "safetensors, GGUF & Basalt";

      const d = (stats && stats.downloads) || null;
      const dlA = MODE !== "demo" && d && isNonNegInt(d.tracker_completed) && d.tracker_completed > 0
        ? d.tracker_completed
        : null;
      const tile4Label = dlA != null ? "Completed downloads" : "Open network";
      const tile4Val = dlA != null ? fmtCount(dlA) + "+" : relays.length + " relays";
      const tile4Sub = dlA != null ? "reported to ShardBee's tracker" : "HF · Official Magnets · Academic";

      clear(kpiSection);
      kpiSection.setAttribute("aria-busy", "false");
      kpiSection.append(
        el("div", { class: "kpi-cell" },
          el("div", { class: "kpi-label", text: "Open-Weight models" }),
          el("div", { class: "kpi-value", text: tile1Val }),
          tile1Sub ? el("div", { class: "kpi-sub", text: tile1Sub }) : null
        ),
        el("div", { class: "kpi-cell" },
          el("div", { class: "kpi-label", text: tile2Label }),
          el("div", { class: "kpi-value kpi-value-green", text: tile2Val }),
          el("div", { class: "kpi-sub", text: tile2Sub })
        ),
        el("div", { class: "kpi-cell" },
          el("div", { class: "kpi-label", text: "Indexed weights" }),
          el("div", { class: "kpi-value", text: tile3Val }),
          el("div", { class: "kpi-sub", text: tile3Sub })
        ),
        el("div", { class: "kpi-cell", "data-metric-slot": "downloads" },
          el("div", { class: "kpi-label", text: tile4Label }),
          el("div", { class: "kpi-value", text: tile4Val }),
          el("div", { class: "kpi-sub", text: tile4Sub })
        )
      );

      if ((stats.all_bounties != null ? stats.all_bounties : stats.bounties) > 0) {
        await mountHomeBounties(stats, myId);
      } else if (bountiesSectionEl) {
        main.removeChild(bountiesSectionEl);
        bountiesSectionEl = null;
      }
    }

    async function loadLatest(isRetry) {
      const myId = ++latestLoadId;
      if (isRetry) {
        clear(latestHost);
        latestHost.setAttribute("aria-busy", "true");
        latestHost.append(renderLatestSkeleton(5));
      }
      let latestRes;
      try {
        latestRes = await apiGet("/api/v1/models/latest?limit=5");
      } catch (err) {
        if (seq !== state.reqSeq || myId !== latestLoadId) return;
        clear(latestHost);
        latestHost.setAttribute("aria-busy", "false");
        latestHost.append(
          renderSectionError((err && err.message) || "Failed to load latest models.", () => loadLatest(true))
        );
        return;
      }
      if (seq !== state.reqSeq || myId !== latestLoadId) return;
      const latestItems = (latestRes && latestRes.items) || [];
      clear(latestHost);
      latestHost.setAttribute("aria-busy", "false");
      latestHost.append(
        latestItems.length
          ? el("div", { class: "latest-panel" }, ...latestItems.map((m) => renderLatestRow(m, latestRes.server_time)))
          : el("div", { class: "card" }, el("p", { class: "muted", text: "No models indexed yet." }))
      );
    }

    async function loadFeatured(isRetry) {
      const myId = ++featuredLoadId;
      if (isRetry) {
        clear(featuredHost);
        featuredHost.setAttribute("aria-busy", "true");
        featuredHost.append(renderFeaturedSkeleton(6));
      }
      let featuredRes;
      try {
        featuredRes = await apiGet("/api/v1/models?featured=true&sort=live_first&limit=6");
        if (seq !== state.reqSeq || myId !== featuredLoadId) return;
        if (!featuredRes.items || !featuredRes.items.length) {
          featuredRes = await apiGet("/api/v1/models?sort=live_first&limit=6");
          if (seq !== state.reqSeq || myId !== featuredLoadId) return;
        }
      } catch (err) {
        if (seq !== state.reqSeq || myId !== featuredLoadId) return;
        clear(featuredHost);
        featuredHost.setAttribute("aria-busy", "false");
        featuredHost.append(
          renderSectionError((err && err.message) || "Failed to load featured models.", () => loadFeatured(true))
        );
        return;
      }
      if (seq !== state.reqSeq || myId !== featuredLoadId) return;
      const featuredItems = (featuredRes && featuredRes.items) || [];
      clear(featuredHost);
      featuredHost.setAttribute("aria-busy", "false");
      featuredHost.append(
        featuredItems.length
          ? el("div", { class: "grid-3" }, ...featuredItems.map((m) => renderModelCard(m, featuredRes.server_time)))
          : el("div", { class: "card" }, el("p", { class: "muted", text: "No models indexed yet." }))
      );
    }

    async function loadNeedsTeaser() {
      if (!needsSection || !needsHost) return;
      let res;
      try {
        res = await apiGet("/api/v1/models?max_seeders=2&verified=true&sort=needs_seeders&limit=3");
      } catch (_) {
        if (seq !== state.reqSeq) return;
        if (needsMounted) {
          main.removeChild(needsSection);
          needsMounted = false;
        }
        return;
      }
      if (seq !== state.reqSeq) return;
      const items = (res && res.items) || [];
      const n = (res && res.needs) || {};
      const total = res && res.total != null ? res.total : items.length;
      if (!items.length) {
        if (needsMounted) {
          main.removeChild(needsSection);
          needsMounted = false;
        }
        return;
      }
      needsIntroEl.textContent = "These releases have 2 or fewer seeders " + trackerScopeText(n) + ".";
      needsViewAllLink.textContent = "View all " + total + " →";
      clear(needsHost);
      needsHost.setAttribute("aria-busy", "false");
      needsHost.append(el("div", { class: "need-list" }, ...items.map((m) => renderNeedRow(m, n))));
    }

    const homeLoads = [loadStats(false), loadLatest(false), loadFeatured(false)];
    if (needsSection) homeLoads.push(loadNeedsTeaser());
    await Promise.all(homeLoads);
    if (seq === state.reqSeq) loadingStatusEl.textContent = "";
  }

  async function renderPublish() {
    ++state.reqSeq;
    setActiveNav("publish");
    clear(main);
    document.title = "Publish an Open-Weight Model — ShardBee";

    const installCmd = "uv tool install " + APP_NAME + " --python 3.13";
    const keygenCmd = APP_NAME + " keygen";
    const whoamiCmd = APP_NAME + " whoami";
    const daemonCmd = APP_NAME + " daemon";
    const publishLocalCmd =
      APP_NAME +
      " publish ./my-model --repo my-model --license Apache-2.0 --tracker " +
      TRACKER_ANNOUNCE;
    const importHfCmd =
      APP_NAME +
      " import hf org/model@main --tracker " +
      TRACKER_ANNOUNCE;
    const relaysCmd = APP_NAME + " relays list";
    const statusCmd = APP_NAME + " status";
    const doctorCmd = APP_NAME + " doctor";

    main.append(
      el("section", { class: "card" },
        el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "PUBLISHER GUIDE // SELF-SERVE"),
        el("h1", { class: "section-title", text: "Publish an Open-Weight Model" }),
        el("p", {
          class: "section-sub",
          text: "Share an Open-Weight model from your computer or Hugging Face. Learn how to publish it and check whether it appears in the catalog.",
        })
      ),
      el("div", { class: "publish-steps" },
        el("article", { class: "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "01 // Install ShardBee" }),
            el("span", { class: "earn-step-tag", text: "Python 3.12 or 3.13" })
          ),
          el("h2", { class: "card-title", text: "Install ShardBee" }),
          el("p", { text: "ShardBee runs on your computer. You need Python 3.12 or 3.13." }),
          codeSnippet("Install ShardBee", installCmd)
        ),
        el("article", { class: "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "02 // Create your publisher ID" }),
            el("span", { class: "earn-step-tag", text: "Back up your key" })
          ),
          el("h2", { class: "card-title", text: "Create your publisher ID" }),
          el("p", null,
            "This creates the key that signs everything you publish. Back up the key file: it ",
            el("em", { text: "is" }),
            " your publisher identity."
          ),
          codeSnippet("Generate your publisher key", keygenCmd),
          codeSnippet("Shows your publisher ID (npub)", whoamiCmd)
        ),
        el("article", { class: "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "03 // Start ShardBee" }),
            el("span", { class: "earn-step-tag", text: "Terminal 1 — leave running" })
          ),
          el("h2", { class: "card-title", text: "Start ShardBee" }),
          el("p", { text: "Leave it running. It shares your files with people who download them." }),
          codeSnippet("Terminal 1 — leave running", daemonCmd)
        ),
        el("article", { class: "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "04 // Publish your model" }),
            el("span", { class: "earn-step-tag", text: "Terminal 2" })
          ),
          el("h2", { class: "card-title", text: "Publish your model" }),
          el("p", { text: "Run one of the commands below in a second terminal." }),
          el("div", { class: "publish-option" },
            el("h3", { text: "From a folder on your computer" }),
            codeSnippet("Terminal 2 — publish a local folder", publishLocalCmd),
            el("p", {
              class: "publish-note",
              text: "Replace ./my-model with your folder, my-model with your repository name and Apache-2.0 with the model's actual license. Omit the license flag if you don't know it.",
            }),
            el("p", {
              class: "publish-note",
              text: "Without --tracker, ShardBee warns that peers may not find your files. ShardBee keeps its own copy of the files, so you need free disk space at least the size of the model.",
            })
          ),
          el("div", { class: "publish-option" },
            el("h3", { text: "Mirror a release from Hugging Face" }),
            codeSnippet("Terminal 2 — mirror from Hugging Face", importHfCmd),
            el("p", {
              class: "publish-note",
              text: "Replace org/model with the Hugging Face repository you want to mirror. For a specific release, replace main with its 40-character commit ID. Only mirror releases you're allowed to redistribute.",
            })
          )
        ),
        el("article", { class: "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "05 // What gets signed" })
          ),
          el("h2", { class: "card-title", text: "What gets signed" }),
          el("p", {
            text: "ShardBee signs a record listing every file with its size and fingerprint, the license, and the torrent. Anyone can check that the torrent matches what you signed.",
          }),
          el("details", { class: "dev-details" },
            el("summary", { text: "Details for developers" }),
            el("div", { class: "dev-details-body" },
              el("p", {
                text: "Publishes a Kind 33003 manifest with d=<repo>@<rev>, Kind 33004 refs when applicable (explicit historical Hugging Face imports can omit refs), and a Kind 2003 NIP-35 torrent. ShardBee accepts .safetensors (including .st), .gguf and .basalt weights, and .npz files containing only numeric arrays. When publishing or importing from Hugging Face, ShardBee checks the file structure. External torrent listings can describe files whose contents ShardBee hasn't inspected. These checks don't tell you whether a model is safe or good. Executable and pickle files are excluded.",
              })
            )
          )
        ),
        el("article", { class: "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "06 // How it shows up" })
          ),
          el("h2", { class: "card-title", text: "How it shows up" }),
          el("p", {
            text: "ShardBee sends your signed release information to your configured servers. The catalog lists valid releases it receives automatically. Check the publication result: local_only means no server confirmed your release yet; partial means only some publication attempts were confirmed — check the acknowledgements in the output and retry.",
          }),
          el("details", { class: "dev-details" },
            el("summary", { text: "Details for developers" }),
            el("div", { class: "dev-details-body" },
              codeSnippet("Terminal 2 — inspect configured relays", relaysCmd)
            )
          )
        ),
        el("article", { class: "earn-step" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "07 // Check everything works" }),
            el("span", { class: "earn-step-tag", text: "Terminal 2" })
          ),
          el("h2", { class: "card-title", text: "Check everything works" }),
          codeSnippet("Terminal 2 — shows what your running ShardBee is sharing", statusCmd),
          codeSnippet("Terminal 2 — checks your setup", doctorCmd)
        ),
        DOMAIN_CHECKS
          ? el("article", { class: "earn-step" },
              el("div", { class: "earn-step-head" },
                el("span", { class: "earn-step-num", text: "08 // Verify your domain" }),
                el("span", { class: "earn-step-tag", text: "Optional" })
              ),
              el("h2", { class: "card-title", text: "Verify your domain" }),
              el("p", {
                text: "If you control a website, you can link its domain to your publisher ID.",
              }),
              el("p", {
                text: "Run " + APP_NAME + " whoami and copy the pubkey value. Then publish this file at example.org/.well-known/nostr.json over HTTPS, without redirects, with your own pubkey in it.",
              }),
              codeSnippet("File on your website — nostr.json", '{"names": {"_": "your-64-character-pubkey"}}'),
              el("p", {
                text: "Then sign a public profile that names your domain. Use the same key that signs your models.",
              }),
              codeSnippet("Terminal 2 — sign your profile", APP_NAME + " profile --name Example --nip05 _@example.org"),
              el("p", {
                text: "If this key has never had a Nostr profile, add --new.",
              }),
              el("p", {
                text: "ShardBee checks your domain in the background. When your public profile and your website agree, your models show ✓ example.org. This confirms the link between the domain and your publisher ID. It doesn't tell anyone whether a model is safe or good.",
              }),
              el("p", {
                text: "To use a named address such as alice@example.org, list the same pubkey value under alice in nostr.json. In the profile command above, use --nip05 alice@example.org. Sign with the same key you use for your models. Once the catalog confirms that the address and publisher ID match, the badge shows ✓ alice@example.org.",
              })
            )
          : el("article", { class: "earn-step" },
              el("div", { class: "earn-step-head" },
                el("span", { class: "earn-step-num", text: "08 // Verified publisher badge" })
              ),
              el("h2", { class: "card-title", text: "Verified publisher badge" }),
              el("p", {
                text: "Today the ✓ badge marks ShardBee's own keys. Verification for other publishers through their own website (NIP-05) is coming. It will be linked to your publisher ID, the same one that signs your releases.",
              })
            ),
        el("article", { class: "earn-step earn-step-final" },
          el("div", { class: "earn-step-head" },
            el("span", { class: "earn-step-num", text: "09 // Keep downloads fast" })
          ),
          el("h2", { class: "card-title", text: "Keep downloads fast" }),
          el("p", {
            text: "Leave ShardBee running on an always-on computer. Sponsors can also fund seeding bounties so others keep your model online too.",
          }),
          el("div", { class: "teaser-actions" },
            navLink("/bounties", "See bounties →", "btn btn-amber"),
            navLink("/bounties#how-to-earn", "How to earn →", "btn btn-ghost")
          )
        )
      )
    );
  }

  function readModelsUrlParams(f) {
    const params = new URLSearchParams(window.location.search);
    f.q = "";
    f.origin = "";
    f.license = "";
    f.verified = "";
    f.hasBounty = false;
    f.live = false;
    f.includeSmall = false;
    f.fitsGb = "";
    f.sort = "added";
    f.offset = 0;
    const rawQ = params.get("q");
    if (rawQ !== null) f.q = rawQ.slice(0, 200);
    const rawOrigin = (params.get("origin") || "").trim().toLowerCase();
    if (VALID_ORIGINS.has(rawOrigin)) f.origin = rawOrigin;
    const rawSort = (params.get("sort") || "").trim().toLowerCase();
    if (VALID_SORTS.has(rawSort)) f.sort = rawSort;
    const rawLive = (params.get("live") || "").trim().toLowerCase();
    if (rawLive === "true" || rawLive === "1") f.live = true;
    const rawSmall = (params.get("include_small") || "").trim().toLowerCase();
    if (rawSmall === "true" || rawSmall === "1" || rawSmall === "yes") f.includeSmall = true;
    const rawFits = (params.get("fits_gb") || "").trim();
    if (/^[1-9]\d{0,3}$/.test(rawFits) && Number(rawFits) <= 1024) f.fitsGb = rawFits;
  }

  function syncModelsUrl(f) {
    const qs = new URLSearchParams();
    const trimmedQ = f.q.trim();
    if (trimmedQ) qs.set("q", trimmedQ);
    if (f.origin && VALID_ORIGINS.has(f.origin)) qs.set("origin", f.origin);
    if (f.sort && VALID_SORTS.has(f.sort) && f.sort !== "added") qs.set("sort", f.sort);
    if (f.live) qs.set("live", "true");
    if (f.includeSmall) qs.set("include_small", "true");
    if (f.fitsGb) qs.set("fits_gb", f.fitsGb);
    const searchStr = qs.toString() ? "?" + qs.toString() : "";
    const next = "/models" + searchStr;
    if (next !== window.location.pathname + window.location.search) {
      window.history.replaceState({}, "", next);
      state.lastPathSearch = next;
    }
    state.modelsSearchApplied = searchStr;
  }

  async function renderModels() {
    setActiveNav("models");
    document.title = "Open-Weight Models — Download via BitTorrent | ShardBee";
    const f = state.modelsFilter;
    const curSearch = window.location.search || "";
    if (state.modelsSearchApplied === null || curSearch !== state.modelsSearchApplied) {
      readModelsUrlParams(f);
      state.modelsSearchApplied = curSearch;
    }
    const countBadge = badge("…");
    const fitsNoteWrap = el("div", null);
    const resultsWrap = el("div", null);
    let lastLicKey = "";

    const qInput = el("input", { type: "search", class: "input input-wide", placeholder: "Search model name, Hugging Face repo, or license...", value: f.q });
    const gpuOpts = [["", "Any GPU memory"]].concat(
      GPU_TIERS.map((n) => [String(n), "Weights fit in " + n + " GB"])
    );
    if (f.fitsGb && !GPU_TIERS.includes(Number(f.fitsGb))) {
      gpuOpts.push([f.fitsGb, "Weights fit in " + f.fitsGb + " GB"]);
    }
    const gpuSel = makeSelect("GPU memory", gpuOpts, f.fitsGb, (v) => { f.fitsGb = v; f.offset = 0; refreshModels(); });
    const licSel = makeSelect("License", [["", "All licenses"]], f.license, (v) => { f.license = v; f.offset = 0; refreshModels(); });
    const bountyChk = el("input", { type: "checkbox", checked: f.hasBounty });
    const liveChk = el("input", { type: "checkbox", checked: f.live });
    const smallChk = el("input", { type: "checkbox", checked: f.includeSmall });

    function syncFitsCaveat() {
      clear(fitsNoteWrap);
      if (f.fitsGb) {
        fitsNoteWrap.append(
          el("p", {
            class: "muted",
            text: "Showing models whose weights fit in ~" + f.fitsGb + " GB, with 15% added for overhead. Long prompts and your software may need more. Models with unknown weight sizes are hidden.",
          })
        );
      }
    }

    async function refreshModels() {
      syncModelsUrl(f);
      syncFitsCaveat();
      const seq = ++state.reqSeq;
      const qs = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(f.offset) });
      const trimmedQ = f.q.trim();
      if (trimmedQ) qs.set("q", trimmedQ);
      if (f.origin) qs.set("origin", f.origin);
      if (f.license) qs.set("license", f.license);
      if (f.verified) qs.set("verified", f.verified);
      if (f.hasBounty) qs.set("has_bounty", "true");
      if (f.live) qs.set("live", "true");
      if (f.includeSmall) qs.set("include_small", "true");
      if (f.fitsGb) qs.set("fits_gb", f.fitsGb);
      if (f.sort) qs.set("sort", f.sort);
      let data;
      try {
        data = await apiGet("/api/v1/models?" + qs.toString());
      } catch (err) {
        if (seq !== state.reqSeq) return;
        clear(resultsWrap);
        resultsWrap.append(el("div", { class: "card" }, el("p", { class: "muted", text: (err && err.message) || "Failed to load models" })));
        return;
      }
      if (seq !== state.reqSeq) return;
      countBadge.textContent = data.total + " models";
      const rawLics = (data.facets && data.facets.licenses) || [];
      const lics = f.license && !rawLics.includes(f.license) ? rawLics.concat([f.license]) : rawLics;
      const licKey = lics.join("\0");
      if (licKey !== lastLicKey) {
        lastLicKey = licKey;
        clear(licSel);
        licSel.append(el("option", { value: "", text: "All licenses" }), ...lics.map((l) => el("option", { value: l, text: fmtLicense(l) })));
        licSel.value = f.license;
      }
      clear(resultsWrap);
      const showSmallest = Boolean(f.fitsGb);
      const showDownloads = f.sort === "downloads";
      resultsWrap.append(
        data.items.length
          ? el("div", { class: "grid-3" }, ...data.items.map((m) => { m.show_smallest = showSmallest; m.show_downloads = showDownloads; return renderModelCard(m, data.server_time); }))
          : el("div", { class: "card" }, el("p", { class: "muted", text: "No models matched the selected filters." })),
        makePager(f.offset, data.items.length, data.total, (off) => { f.offset = off; refreshModels(); })
      );
    }

    qInput.addEventListener("input", () => {
      f.q = qInput.value; f.offset = 0;
      if (state.debounceTimer) clearTimeout(state.debounceTimer);
      state.debounceTimer = setTimeout(refreshModels, 220);
    });
    bountyChk.addEventListener("change", () => { f.hasBounty = bountyChk.checked; f.offset = 0; refreshModels(); });
    liveChk.addEventListener("change", () => { f.live = liveChk.checked; f.offset = 0; refreshModels(); });
    smallChk.addEventListener("change", () => { f.includeSmall = smallChk.checked; f.offset = 0; refreshModels(); });

    clear(main);
    const modelsNodes = [
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "MODEL EXPLORER // 1-CLICK TORRENTS & AI TOOLS"),
          el("h1", { class: "section-title", text: "Open-Weight Models" }),
          el("p", { class: "section-sub", text: "Pick any model to download directly in your torrent app or load with Hugging Face tools." })
        ),
        countBadge
      ),
      el("div", { class: "toolbar" },
        qInput,
        makeSelect("Source", [
          ["", "All sources"],
          ["native", "Native on ShardBee"],
          ["huggingface", "From Hugging Face"],
          ["pirateface", "From Pirate Face"],
          ["openface", "From OpenFace"],
          ["official_magnet", "Official Magnets"],
          ["academic_torrents", "From Academic Torrents"],
          ["nostr", "From Nostr"],
          ["magnet", "External BT v1"],
        ], f.origin, (v) => { f.origin = v; f.offset = 0; refreshModels(); }),
        gpuSel,
        licSel,
        makeSelect("Verification", [["", "Any verification"], ["true", "Torrent checked"], ["false", "Not yet checked / older torrents"]], f.verified, (v) => { f.verified = v; f.offset = 0; refreshModels(); }),
        makeSelect("Sort", [
          ["added", "Latest added"],
          ["live_first", "Live seeders first"],
          ["newest", "Recently updated"],
          ["seeders", "Most seeders"],
          ["downloads", "Most downloaded"],
          ["size_asc", "Smallest first"],
          ["size_desc", "Largest first"],
        ], f.sort, (v) => { f.sort = v; f.offset = 0; refreshModels(); }),
        el("label", { class: "check-inline" }, liveChk, "Live seeders only"),
        el("label", { class: "check-inline" }, bountyChk, "Has live bounty"),
        el("label", { class: "check-inline" }, smallChk, "Include small releases (1 MiB or less)")
      ),
      fitsNoteWrap,
      resultsWrap,
      renderFeedHelp(),
    ].filter(Boolean);
    main.append(...modelsNodes);
    await refreshModels();
  }

  async function renderModelDetail(npub, repo) {
    setActiveNav("models");
    const seq = ++state.reqSeq;
    const rev = new URLSearchParams(window.location.search).get("rev");
    const apiPath = "/api/v1/models/" + encodeURIComponent(npub) + "/" + repo.split("/").map(encodeURIComponent).join("/") + (rev ? "?rev=" + encodeURIComponent(rev) : "");
    const m = await apiGet(apiPath);
    if (seq !== state.reqSeq) return;
    document.title = m.repo + " (" + fmtLicense(m.license) + ") — BitTorrent Download | ShardBee";

    const isDemo = MODE === "demo" || m.mode === "demo";
    const isExtV1 = m.pull_supported === false;
    const revOpts = (m.available_revisions || []).map((r) => [r.revision, shortKey(r.revision, 10, 4) + (r.is_main ? " (main)" : "") + " · " + fmtDate(r.created_at)]);
    const sn = m.snippets || {};

    // Action Card 1: 1-Click Torrent Download (plain <a> anchors — NEVER navLink!)
    const ctaNodes = [];
    if (isDemo) {
      ctaNodes.push(
        el("button", { type: "button", class: "btn btn-primary btn-lg", disabled: true, text: "Open in Torrent App (Sample data — no live swarm)" }),
        m.torrent_download_available
          ? el("button", { type: "button", class: "btn btn-lg", disabled: true, text: "Download .torrent (Sample data)" })
          : null,
        el("button", { type: "button", class: "btn btn-ghost", disabled: true, text: "Copy Magnet Link (Sample data)" })
      );
    } else {
      if (m.magnet_uri) {
        ctaNodes.push(el("a", { href: m.magnet_uri, class: "btn btn-primary btn-lg", text: "Open in Torrent App (Magnet)" }));
      }
      if (m.torrent_download_available && m.torrent_download_url) {
        ctaNodes.push(el("a", { href: m.torrent_download_url, class: "btn btn-lg", download: "", text: "Download .torrent" }));
      }
      if (m.magnet_uri) {
        ctaNodes.push(copyBtn("Copy Magnet Link", m.magnet_uri, "btn btn-ghost"));
      }
    }

    const trustNotes = [];
    if (isExtV1) {
      if (m.verification_status === "ext_btv1_crawler_checked") {
        trustNotes.push(el("div", { class: "trust-note trust-note-ok", text: "This torrent uses an older format. A trusted source checked its file list, but the catalog cannot verify each downloaded file individually. Review the files in your torrent app before opening them." }));
      } else if (m.verification_status === "ext_btv1_publisher_declared") {
        trustNotes.push(el("div", { class: "trust-note trust-note-warn", text: "The publisher supplied this file list. The catalog hasn't independently checked it. Review every file before downloading." }));
      } else {
        trustNotes.push(el("div", { class: "trust-note trust-note-warn", text: "This link doesn't include a file list. Your torrent app retrieves it from other users. Review every file before you download it." }));
      }
    } else {
      if (m.verified) {
        trustNotes.push(el("div", { class: "trust-note trust-note-ok", text: "The torrent matches the publisher's signed release information." }));
      } else {
        trustNotes.push(el("div", { class: "trust-note trust-note-warn", text: "The publisher's signature checks out. The torrent hasn't been checked yet — review files in your torrent app before downloading." }));
      }
      if (m.role && m.role !== "own") {
        trustNotes.push(el("div", { class: "trust-note trust-note-warn", text: "External swarm may include extra files. Use ShardBee to download only the files listed in the signed release." }));
      }
      if (!m.torrent_download_available) {
        trustNotes.push(el("div", { class: "trust-note", text: "Large release — click Open in Torrent App and your torrent app fetches the file list from peers." }));
      }
    }
    const isSelected = Boolean(m.selected_files || m.origin_label === "Selected from Hugging Face");
    if (isSelected) {
      trustNotes.push(el("div", { class: "trust-note", text: "Selected GGUF files from Hugging Face, not the full repository. Download every numbered part of a split model along with any vision projector you need." }));
    }
    if (m.variant_count > 1) {
      trustNotes.push(el("div", { class: "trust-note", text: "This torrent holds several variants. Pick the files you need in your torrent app." }));
    }

    const torrentCard = el("section", { class: "card action-card-primary" },
      el("div", { class: "card-header" },
        el("h2", { class: "card-title", text: isExtV1 ? "Download with any Torrent app (Magnet)" : "1. Download with any Torrent app" }),
        isDemo ? badge("Sample data — no live swarm", "warn") : badge("No CLI install needed", "ok")
      ),
      el("p", { class: "action-lead", text: isExtV1 ? "This torrent uses an older format — click below to open this magnet link in your torrent app and download from peers. Loading through Hugging Face tools and seeding bounties are only available for newer ShardBee releases." : "Click below to open this model straight in your torrent app and download the files from peers." }),
      el("div", { class: "dl-cta-row" }, ...ctaNodes.filter(Boolean)),
      el("p", { class: "dl-clients-note", text: "Works with qBittorrent, uTorrent, Transmission, Deluge." }),
      ...trustNotes
    );

    // Action Card 2: Use with Hugging Face / AI tools (hidden on ext-btv1-1)
    const hfCard = isExtV1
      ? null
      : el("section", { class: "card" },
          el("div", { class: "card-header" },
            el("h2", { class: "card-title", text: isSelected ? "2. Download selected files with ShardBee" : "2. Use with Hugging Face / AI tools" }),
            sn.illustrative ? badge("Sample Demo Command", "warn") : null
          ),
          sn.illustrative_note ? el("p", { class: "subtle", text: sn.illustrative_note }) : null,
          codeSnippet(isSelected ? "Download all selected files with ShardBee" : "Pull directly into your Hugging Face cache", sn.pull_cmd || "", sn.pull_note),
          sn.hf_endpoint_supported && sn.hf_python
            ? codeSnippet("Use with Hugging Face tools (" + sn.hf_repo_id + ")", sn.hf_python, sn.hf_note)
            : (sn.hf_note ? el("div", { class: "banner banner-info", text: sn.hf_note }) : null)
        );

    // Action Card 3: Donations & Seeding Bounties (hidden on ext-btv1-1; bounties are strictly BEP 52 hybrid v1+v2)
    // Keep reclaim panel available even when new donations are disabled (M5).
    const don = !isExtV1 ? m.donations : null;
    let donationsCard = null;
    const hasDonationGroups = Boolean(don && don.groups && don.groups.length);
    if (!isExtV1 && !isDemo && ((don && (don.enabled || hasDonationGroups)) || window.ShardBeeDonate)) {
      const groupNodes = ((don && don.groups) || []).map((g) => {
        const tot = fmtAsset(g.chain_asset, g.total_donated);
        const act = fmtAsset(g.chain_asset, g.active_pool);
        const slotsTxt = g.open_slots == null ? "slots unknown" : g.open_slots + " open slots";
        return el("div", { class: "donate-group-tile" },
          el("div", { class: "kpi-label", text: g.chain_name + " · " + g.token_symbol }),
          el("div", { class: "donate-group-val", text: act.label + " active" }),
          el("div", { class: "kpi-sub", text: "Total donated: " + tot.label + " · " + g.distinct_donors + (g.distinct_donors === 1 ? " donor" : " donors") }),
          el("div", { class: "kpi-sub", text: slotsTxt + (g.funded_through ? " · funded through " + fmtDate(g.funded_through) : "") })
        );
      });

      const donateHost = el("div", { class: "donate-panel-host hidden" });
      let donateMounted = false;
      function openDonatePanel() {
        donateHost.classList.remove("hidden");
        if (!donateMounted && window.ShardBeeDonate) {
          donateMounted = true;
          window.ShardBeeDonate.mountDonatePanel(donateHost, m);
        }
      }
      const donateToggleBtn =
        don && don.enabled && don.eligible && window.ShardBeeDonate
          ? el("button", {
              type: "button",
              class: "btn btn-amber",
              text: "Donate to keep this model seeded",
              onClick: () => {
                if (donateHost.classList.contains("hidden")) {
                  openDonatePanel();
                } else {
                  donateHost.classList.add("hidden");
                }
              },
            })
          : null;

      const reclaimHost = el("div", { class: "donate-panel-host" });
      let reclaimMounted = false;
      const reclaimDetails =
        window.ShardBeeDonate
          ? el("details", { class: "tech-details donate-reclaim-details" },
              el("summary", { text: "Recover or reclaim a past donation (browser wallet)" }),
              el("div", { class: "tech-details-body" }, reclaimHost)
            )
          : null;
      if (reclaimDetails) {
        reclaimDetails.addEventListener("toggle", () => {
          if (reclaimDetails.open && !reclaimMounted) {
            reclaimMounted = true;
            window.ShardBeeDonate.mountReclaimPanel(reclaimHost, {});
          }
        });
      }

      const closedDonations = (m.bounties || []).filter(
        (b) => b.escrow && b.escrow.is_managed_donation && ["settled", "exhausted", "closed", "expired"].includes(b.status)
      );
      const closedDetails = closedDonations.length
        ? el("details", { class: "tech-details donate-closed-details" },
            el("summary", { text: "Closed donations (" + closedDonations.length + ")" }),
            el("div", { class: "tech-details-body" },
              makeTable(["Bounty", "Pays (per seeder)", "Chain", "Slots", "Pool", "Status", ""], closedDonations.map(renderBountyRow))
            )
          )
        : null;

      donationsCard = el("section", { id: "sponsor", class: "card donate-card" },
        el("div", { class: "card-header" },
          el("h2", { class: "card-title", text: "Support Seeding (Donations)" }),
          don && don.verifier_badge ? badge(don.verifier_badge, "ok") : null
        ),
        groupNodes.length
          ? el("div", { class: "donate-groups-grid" }, ...groupNodes)
          : el("p", {
              class: "action-lead",
              text:
                don && don.enabled
                  ? "Fund on-chain seeding bounties directly from your browser wallet — seeders earn as they prove seeding, and unspent funds return only to your wallet after the deadline."
                  : "New browser donations are not enabled on this catalog instance; you can still inspect or reclaim any past on-chain escrow bounty below.",
            }),
        donateToggleBtn ? el("div", { class: "dl-cta-row" }, donateToggleBtn) : null,
        donateHost,
        closedDetails,
        reclaimDetails
      );
      if (window.location.hash === "#sponsor" && donateToggleBtn) {
        openDonatePanel();
      }
    }

    const activeOrNonClosedBounties = (m.bounties || []).filter(
      (b) => !(b.escrow && b.escrow.is_managed_donation && ["settled", "exhausted", "closed", "expired"].includes(b.status))
    );
    const bountyCard = isExtV1
      ? null
      : (activeOrNonClosedBounties.length
          ? el("section", { class: "card" },
              el("div", { class: "card-header" },
                el("h2", { class: "card-title", text: "3. Earn Bounties for This Model" }),
                navLink("/bounties#how-to-earn", "How to earn →", "btn btn-sm btn-ghost")
              ),
              makeTable(["Bounty", "Pays (per seeder)", "Chain", "Slots", "Pool", "Status", ""], activeOrNonClosedBounties.map(renderBountyRow))
            )
          : el("section", { class: "card" },
              el("div", { class: "card-header" },
                el("h2", { class: "card-title", text: "3. Earn Bounties" }),
                navLink("/bounties", "Browse Active Bounties →", "btn btn-amber btn-sm")
              ),
              el("p", { class: "action-lead", text: "No active seeding bounty is attached to this revision right now. Browse open bounties to earn USDT or USDC for hosting other open-weight models." })
            ));

    // Clean human-readable Files list (raw SHA-256 column collapsed in Details for developers)
    const filesCard = isExtV1 && (!m.files || !m.files.length)
      ? el("section", { class: "card" },
          el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Included Files" })),
          el("p", { class: "muted", text: "This link doesn't include a file list. Your torrent app retrieves it from other users. Review every file before you download it." })
        )
      : el("section", { class: "card" },
          el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Included Files (" + m.file_count + ")" })),
          makeTable(
            ["File Name", "Type", "Size"],
            (m.files || []).map((fi) => el("tr", null,
              el("td", { class: "mono", text: fi.path }),
              el("td", null, badge(fi.role)),
              el("td", { class: "mono", text: fmtBytes(fi.size) })
            ))
          )
        );

    const d = (!isDemo && m && m.downloads) || null;
    const dlCompleted = d && isNonNegInt(d.tracker_completed) ? d.tracker_completed : null;
    const dlTorrents = d && isNonNegInt(d.torrent_files) ? d.torrent_files : null;
    const swarmCompletedPart = dlCompleted != null ? " · " + fmtCount(dlCompleted) + "+ completed" : "";
    const swarmSummary = m.seeders != null
      ? m.seeders + " seeders · " + (m.leechers != null ? m.leechers : 0) + " leechers" + swarmCompletedPart + " (" + (m.swarm_status || "unknown") + ")"
      : "Not checked yet (" + (m.swarm_status || "unknown") + ")";

    // Collapsible native <details> for developer details
    const techBody = el("div", { class: "tech-details-body" },
      el("p", { class: "subtle", text: "Origin derived server-side from verified signed manifest (" + (m.origin_label || "Native on ShardBee") + ")." }),
      isExtV1 ? el("p", { class: "subtle", text: "Older BitTorrent v1 torrents do not provide per-file BEP 52 Merkle proofs." }) : null,
      makeKv([
        ["Publisher ID (npub)", el("div", null, navLink(publisherHref(m.npub), m.npub, "mono"), " ", copyBtn("Copy publisher ID", m.npub))],
        ["Revision", m.revision, true],
        m.btmh ? ["BitTorrent v2 Hash (btmh)", m.btmh, true] : null,
        ["BitTorrent v1 Hash (btih)", m.btih, true],
        !isExtV1 ? ["Torrent SHA-256", m.torrent_sha256 || "—", true] : null,
        ["Swarm Profile", (m.profile || "—") + " (role: " + (m.role || "own") + ")", true],
        ["Live Swarm Status", swarmSummary + (m.swarm_checked_at ? " · checked " + fmtDateTime(m.swarm_checked_at) : ""), false],
        m.hf_origin ? ["Original HF Repo", m.hf_origin.repo + "@" + m.hf_origin.commit, true] : null,
        m.official_source ? ["Official Registry Source (Plain Text)", m.official_source.creator + (m.official_source.source_url ? " · " + m.official_source.source_url : ""), true] : null,
        (!m.official_source && m.ext_origin && m.ext_origin.source_url) ? ["External Source URL (Plain Text)", m.ext_origin.source_url, true] : null,
      ])
    );
    if (m.trackers && m.trackers.length) {
      techBody.append(
        el("div", null,
          el("h3", { class: "kpi-label", text: "Validated Trackers (Plain Text Only)" }),
          el("ul", { class: "tracker-list" }, ...m.trackers.map((t) => el("li", null, el("code", { class: "mono", text: t }))))
        )
      );
    }
    if (m.files && m.files.some((fi) => fi.sha256)) {
      techBody.append(
        el("div", null,
          el("h3", { class: "kpi-label", text: "Per-File SHA-256 Digests" }),
          makeTable(
            ["File Path", "Size", "SHA-256", ""],
            m.files.map((fi) => el("tr", null,
              el("td", { class: "mono", text: fi.path }),
              el("td", { class: "mono", text: fmtBytes(fi.size) }),
              el("td", { class: "mono", text: shortKey(fi.sha256, 12, 8) }),
              el("td", { class: "text-right" }, copyBtn("Copy SHA", fi.sha256))
            ))
          )
        )
      );
    }
    const techDetails = el("details", { class: "tech-details" },
      el("summary", { text: "Details for developers" }),
      techBody
    );

    const verTone = m.verified ? "ok" : (m.verification_status === "ext_btv1_crawler_checked" ? "info" : "warn");
    const licLabel = fmtLicense(m.license);
    const factItems = [
      el("span", null, el("strong", { text: "Total size: " }), fmtBytes(m.total_bytes) + (isDemo && m.total_bytes != null ? " sample" : "")),
      el("span", null, el("strong", { text: "Files: " }), isExtV1 && m.file_count === 0 ? "Magnet only" : String(m.file_count)),
      el("span", { class: "license-meta", title: licLabel }, el("strong", { text: "License: " }), licLabel),
      el("span", null, el("strong", { text: "Published: " }), fmtDate(m.created_at)),
      el("span", null,
        el("strong", { text: "Publisher: " }),
        m.publisher_official
          ? navLink(publisherHref(m.npub), "✓ ShardBee (official) · shardbee.com", "pub-official")
          : (m.publisher_domain || m.publisher_nip05)
            ? navLink(publisherHref(m.npub), "✓ " + String(m.publisher_domain || m.publisher_nip05), "pub-nip05")
            : navLink(publisherHref(m.npub), shortKey(m.npub, 10, 4), "mono")
      ),
    ];
    let factInsertAt = 2;
    if (m.swarm_status === "live" && m.seeders != null) {
      factItems.splice(factInsertAt++, 0, el("span", null, el("strong", { text: "Seeders: " }), String(m.seeders)));
    }
    if (dlCompleted != null && dlCompleted > 0) {
      factItems.splice(
        factInsertAt++,
        0,
        el(
          "span",
          { title: "Completed downloads reported to ShardBee's tracker across retained revisions." },
          el("strong", { text: "Downloads: " }),
          fmtCount(dlCompleted) + "+ completed, reported to ShardBee's tracker"
        )
      );
    }
    if (dlTorrents != null && dlTorrents > 0) {
      factItems.splice(
        factInsertAt++,
        0,
        el(
          "span",
          { title: "Catalog requests for .torrent files. Cached copies and range requests aren't counted." },
          el("strong", { text: ".torrent files: " }),
          fmtCount(dlTorrents) + (dlTorrents === 1 ? " request served by the catalog" : " requests served by the catalog")
        )
      );
    }
    if (m.fits_memory_gb != null && m.min_variant_bytes) {
      const gpuTip = "An estimate from file sizes with 15% added. Context length and your software also use memory.";
      if (m.variant_count > 1) {
        factItems.push(
          el(
            "span",
            { title: gpuTip },
            el("strong", { text: "Smallest variant: " }),
            "~" + fmtBytes(m.min_variant_bytes) + " · weights fit in ~" + m.fits_memory_gb + " GB"
          )
        );
      } else {
        factItems.push(
          el(
            "span",
            { title: gpuTip },
            el("strong", { text: "GPU memory: " }),
            "weights fit in ~" + m.fits_memory_gb + " GB"
          )
        );
      }
    }

    const nodes = [
      el("nav", { class: "breadcrumb", "aria-label": "Breadcrumb" }, navLink("/models", "Models"), el("span", { text: "/" }), el("span", { text: m.repo })),
      el("section", { class: "card" },
        el("div", { class: "card-header" },
          el("h1", { class: "section-title", text: m.repo }),
          revOpts.length > 1
            ? makeSelect("Revision", revOpts, m.revision, (v) => navigate(modelHref(m.npub, m.repo, v)))
            : null
        ),
        el("div", { class: "badges-row" },
          originBadge(m.origin, m.origin_label, m.verified_creator, m.official_source),
          isSelected ? badge("Selected GGUF files", "info") : null,
          badge(m.verification_label, verTone),
          renderSeederBadge(m),
          el("span", { class: "badge badge-license", title: licLabel, text: licLabel }),
          m.featured ? badge("Featured Publisher", "amber") : null,
          newBadge(m)
        ),
        m.summary ? el("p", { class: "action-lead", text: m.summary }) : null,
        el("div", { class: "facts-row" }, ...factItems)
      ),
      m.main_ref_missing
        ? el("div", { class: "banner banner-warn", text: "Warning: signed main ref points to an unstored revision. Showing available revision " + shortKey(m.revision, 10, 4) + "." })
        : null,
      torrentCard,
      donationsCard,
      hfCard,
      bountyCard,
      filesCard,
      techDetails,
    ];

    clear(main);
    main.append(...nodes.filter(Boolean));
  }

  function renderDatasetPubBadges(pub) {
    const p = pub || { label: "Independent publisher", independent: true, domain: null };
    const mainBadge = !p.independent && p.label === "ShardBee (official)"
      ? el("span", { class: "badge badge-origin badge-origin-official" }, cloneSeal("tpl-verified-check"), el("span", { text: p.label }))
      : (!p.independent && p.label === "Trusted crawler" ? badge("Trusted crawler", "ok") : badge("Independent publisher", "muted"));
    return p.domain ? [mainBadge, badge(String(p.domain), "info")] : [mainBadge];
  }

  function renderDatasetCard(d) {
    const pub = d.publisher || { label: "Independent publisher", independent: true, domain: null };
    const licLabel = fmtLicense(d.license), fmtLabel = fmtDatasetFormat(d.format);
    const pubMeta = pub.domain ? pub.label + " · " + pub.domain : pub.label;
    return el("article", { class: "model-card model-card-no-summary" },
      el("div", { class: "badges-row" }, ...renderDatasetPubBadges(pub), d.torrent_checked ? badge("Torrent checked", "ok") : null, badge(fmtLabel, "info")),
      el("div", null,
        navLink(datasetHref(d.npub, d.name), d.name, "model-card-title"),
        el("div", { class: "model-card-meta" },
          el("span", { class: "model-card-stats", text: "Rows: " + fmtDatasetRows(d.rows_declared) + " · Format: " + fmtLabel + " · Size: " + fmtBytes(d.total_bytes) }),
          el("span", { class: "model-card-stats license-meta", title: licLabel, text: "License: " + licLabel + " · Seeders: " + (d.seeders_known ? String(d.seeders) : "—") })
        )
      ),
      el("div", { class: "model-card-foot" }, el("div", { class: "model-card-meta" }, el("span", { class: "model-card-pub mono" }, navLink(publisherHref(d.npub), shortKey(d.npub, 8, 4), "mono"), " · ", pubMeta)))
    );
  }

  function readDatasetsUrlParams(f) {
    const params = new URLSearchParams(window.location.search);
    f.q = (params.get("q") || "").slice(0, 200);
    const rawFmt = (params.get("format") || "").trim().toLowerCase();
    f.format = VALID_DS_FORMATS.has(rawFmt) ? rawFmt : "";
    f.license = (params.get("license") || "").trim().slice(0, 128);
    const rawSort = (params.get("sort") || "").trim().toLowerCase();
    f.sort = VALID_DS_SORTS.has(rawSort) ? rawSort : "newest";
    f.offset = 0;
  }

  function syncDatasetsUrl(f) {
    const qs = new URLSearchParams();
    if (f.q.trim()) qs.set("q", f.q.trim());
    if (f.format && VALID_DS_FORMATS.has(f.format)) qs.set("format", f.format);
    if (f.license) qs.set("license", f.license);
    if (f.sort && VALID_DS_SORTS.has(f.sort) && f.sort !== "newest") qs.set("sort", f.sort);
    const searchStr = qs.toString() ? "?" + qs.toString() : "";
    const next = "/datasets" + searchStr;
    if (next !== window.location.pathname + window.location.search) { window.history.replaceState({}, "", next); state.lastPathSearch = next; }
    state.datasetsSearchApplied = searchStr;
  }

  async function renderDatasets() {
    setActiveNav("datasets");
    document.title = "Datasets | ShardBee";
    const f = state.datasetsFilter, curSearch = window.location.search || "";
    if (state.datasetsSearchApplied === null || curSearch !== state.datasetsSearchApplied) { readDatasetsUrlParams(f); state.datasetsSearchApplied = curSearch; }
    const countBadge = badge("…"), resultsWrap = el("div", null);
    const qInput = el("input", { type: "search", class: "input input-wide", placeholder: "Search datasets by name or license", value: f.q });
    const licOpts = [["", "All licenses"], ["open", "Open licenses"], ["contested", "Other licenses"]];
    if (f.license && !["open", "contested"].includes(f.license)) licOpts.push([f.license, fmtLicense(f.license)]);

    async function refreshDatasets() {
      syncDatasetsUrl(f);
      const seq = ++state.reqSeq, trimmedQ = f.q.trim();
      const qs = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(f.offset) });
      if (trimmedQ) qs.set("q", trimmedQ);
      if (f.format) qs.set("format", f.format);
      if (f.license) qs.set("license", f.license);
      if (f.sort) qs.set("sort", f.sort);
      let data;
      try { data = await apiGet("/api/v1/datasets?" + qs.toString()); } catch (err) {
        if (seq !== state.reqSeq) return;
        clear(resultsWrap);
        resultsWrap.append(el("div", { class: "card" }, el("p", { class: "muted", text: (err && err.message) || "Failed to load datasets" })));
        return;
      }
      if (seq !== state.reqSeq) return;
      countBadge.textContent = data.total + (data.total === 1 ? " dataset" : " datasets");
      clear(resultsWrap);
      resultsWrap.append(
        data.items.length
          ? el("div", { class: "grid-3" }, ...data.items.map(renderDatasetCard))
          : el("div", { class: "card" }, el("p", { class: "muted", text: (trimmedQ || f.format || f.license) ? "No datasets match your search." : "No datasets yet." })),
        makePager(f.offset, data.items.length, data.total, (off) => { f.offset = off; refreshDatasets(); })
      );
    }

    qInput.addEventListener("input", () => { f.q = qInput.value; f.offset = 0; if (state.debounceTimer) clearTimeout(state.debounceTimer); state.debounceTimer = setTimeout(refreshDatasets, 220); });
    clear(main);
    main.append(
      el("div", { class: "section-head" }, el("div", null, el("h1", { class: "section-title", text: "Datasets" }), el("p", { class: "section-sub", text: "Data for training and testing AI, shared over BitTorrent. Each release is signed by its publisher." })), countBadge),
      el("div", { class: "toolbar" },
        qInput,
        makeSelect("Format", [["", "All formats"], ["parquet", "Parquet"], ["arrow", "Arrow"], ["json", "JSON"], ["csv", "CSV"], ["text", "Text"], ["mixed", "Mixed"]], f.format, (v) => { f.format = v; f.offset = 0; refreshDatasets(); }),
        makeSelect("License", licOpts, f.license, (v) => { f.license = v; f.offset = 0; refreshDatasets(); }),
        makeSelect("Sort", [["newest", "Newest"], ["seeders", "Most seeders"], ["size_asc", "Smallest"], ["size_desc", "Largest"]], f.sort, (v) => { f.sort = v; f.offset = 0; refreshDatasets(); })
      ),
      resultsWrap
    );
    await refreshDatasets();
  }

  async function renderDatasetDetail(npub, name) {
    setActiveNav("datasets");
    const seq = ++state.reqSeq, rev = new URLSearchParams(window.location.search).get("rev");
    const apiPath = "/api/v1/datasets/" + encodeURIComponent(npub) + "/" + String(name || "").split("/").map(encodeURIComponent).join("/") + (rev ? "?rev=" + encodeURIComponent(rev) : "");
    let d;
    try { d = await apiGet(apiPath); } catch (err) {
      if (seq !== state.reqSeq) return;
      return renderError((err && err.status) || 404, (err && err.status === 404) ? "Dataset not found" : ((err && err.message) || "Dataset not found"));
    }
    if (seq !== state.reqSeq) return;
    document.title = d.name + " dataset | ShardBee";
    const isDemo = MODE === "demo" || d.mode === "demo";
    const pub = d.publisher || { label: "Independent publisher", independent: true, domain: null };
    const licLabel = fmtLicense(d.license), fmtLabel = fmtDatasetFormat(d.format);
    const revOpts = (d.revisions || []).map((r) => [r.revision, shortKey(r.revision, 10, 4) + (r.is_main ? " (main)" : "") + " · " + fmtDate(r.created_at)]);
    const notices = [];
    if (pub.independent) notices.push(el("div", { class: "banner banner-info", text: "Published by an independent publisher. ShardBee doesn't seed or fund this dataset." }));
    if (d.swarm_status === "no_peers") notices.push(el("div", { class: "banner banner-warn", text: "The trackers we checked reported no seeders. Your torrent app may have trouble downloading this dataset." }));
    const sk = d.files_not_included || { files: 0, bytes: 0 };
    if (sk.files > 0) {
      notices.push(el("div", { class: "banner banner-info", text: "The publisher's signed release says " + (sk.files === 1 ? "1 file is" : sk.files + " files are") + " not included (" + fmtBytes(sk.bytes) + "). ShardBee doesn't accept some file types, empty data files, or oversized documentation and configuration files." }));
    }
    const ctaNodes = isDemo
      ? [el("button", { type: "button", class: "btn btn-primary btn-lg", disabled: true, text: "Open magnet link" }), d.torrent_url ? el("button", { type: "button", class: "btn btn-lg", disabled: true, text: "Download .torrent" }) : null]
      : [d.magnet ? el("a", { href: d.magnet, class: "btn btn-primary btn-lg", text: "Open magnet link" }) : null, d.torrent_url ? el("a", { href: d.torrent_url, class: "btn btn-lg", download: "", text: "Download .torrent" }) : null, d.magnet ? copyBtn("Copy magnet link", d.magnet, "btn btn-ghost") : null];
    const pubText = pub.domain ? pub.label + " · " + pub.domain : pub.label;
    const nodes = [
      el("nav", { class: "breadcrumb", "aria-label": "Breadcrumb" }, navLink("/datasets", "Datasets"), el("span", { text: "/" }), el("span", { text: d.name })),
      el("section", { class: "card" },
        el("div", { class: "card-header" }, el("h1", { class: "section-title", text: d.name }), revOpts.length > 1 ? makeSelect("Revision", revOpts, d.revision, (v) => navigate(datasetHref(d.npub, d.name, v))) : null),
        el("div", { class: "badges-row" }, ...renderDatasetPubBadges(pub), d.torrent_checked ? badge("Torrent checked", "ok") : null, badge(fmtLabel, "info"), el("span", { class: "badge badge-license", title: licLabel, text: licLabel })),
        d.summary ? el("p", { class: "action-lead", text: d.summary }) : null,
        el("div", { class: "facts-row" },
          el("span", null, el("strong", { text: "Rows: " }), fmtDatasetRows(d.rows_declared)),
          el("span", null, el("strong", { text: "Format: " }), fmtLabel),
          el("span", null, el("strong", { text: "Size: " }), fmtBytes(d.total_bytes)),
          el("span", { class: "license-meta", title: licLabel }, el("strong", { text: "License: " }), licLabel),
          el("span", null, el("strong", { text: "Seeders: " }), d.seeders_known ? String(d.seeders) : "—"),
          el("span", null, el("strong", { text: "Publisher: " }), navLink(publisherHref(d.npub), shortKey(d.npub, 10, 4), "mono"), " · ", pubText)
        )
      ),
      ...notices,
      el("section", { class: "card action-card-primary" }, el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Download over BitTorrent" }), isDemo ? badge("Sample data — no live swarm", "warn") : null), el("div", { class: "dl-cta-row" }, ...ctaNodes.filter(Boolean))),
      el("section", { class: "card" }, el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Download with ShardBee" })), codeSnippet("Download with ShardBee", d.pull_command || "")),
      d.load_snippet ? el("section", { class: "card" }, el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Load in Python" })), el("p", { class: "subtle", text: "After downloading, use the folder that the command prints." }), codeSnippet("Load in Python", d.load_snippet)) : null,
      el("section", { class: "card" }, el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Files (" + d.file_count + ")" })), makeTable(["File Name", "Type", "Size"], (d.files || []).map((fi) => el("tr", null, el("td", { class: "mono", text: fi.path }), el("td", null, badge(fi.role)), el("td", { class: "mono", text: fmtBytes(fi.size) }))))),
      el("section", { class: "card" }, el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Revisions" })), makeTable(["Revision", "Published", "Status"], (d.revisions || []).map((r) => el("tr", null, el("td", null, navLink(datasetHref(d.npub, d.name, r.revision), shortKey(r.revision, 12, 6) + (r.is_main ? " (main)" : ""), "mono")), el("td", { class: "mono", text: fmtDate(r.created_at) }), el("td", null, r.torrent_checked ? badge("Torrent checked", "ok") : badge("Publisher signed", "warn")))))),
    ];
    clear(main);
    main.append(...nodes.filter(Boolean));
  }

  async function renderBounties() {
    setActiveNav("bounties");
    document.title = "Seeding Bounties — Earn USDT & USDC | ShardBee";
    const f = state.bountiesFilter;
    const countBadge = badge("…");
    const totalsWrap = el("div", { class: "grid-2" });
    const tabsHost = el("div", { class: "seg-tabs", role: "tablist", "aria-label": "Filter bounties by status" });
    const resultsWrap = el("div", null);
    const qInput = el("input", { type: "search", class: "input input-wide", placeholder: "Search model name, bounty ID, or chain/asset...", value: f.q });
    const statusSel = makeSelect("Status", [
      ["", "All statuses"], ["active", "Open"], ["full", "Full"], ["claimable", "Claim window open"], ["settled", "Paid out"],
      ["exhausted", "Exhausted"], ["scheduled", "Upcoming"], ["paused", "Paused"], ["closed", "Closed"], ["expired", "Expired"],
    ], f.status, (v) => { f.status = v; f.offset = 0; refreshBounties(); });

    async function refreshBounties() {
      const seq = ++state.reqSeq;
      const qs = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(f.offset) });
      const trimmedQ = f.q.trim();
      if (trimmedQ) qs.set("q", trimmedQ);
      if (f.status) qs.set("status", f.status);
      if (f.asset) qs.set("asset", f.asset);
      let data, stats;
      try {
        [data, stats] = await Promise.all([apiGet("/api/v1/bounties?" + qs.toString()), apiGet("/api/v1/stats")]);
      } catch (err) {
        if (seq !== state.reqSeq) return;
        clear(resultsWrap);
        resultsWrap.append(el("div", { class: "card" }, el("p", { class: "muted", text: (err && err.message) || "Failed to load bounties" })));
        return;
      }
      if (seq !== state.reqSeq) return;
      state.lastStats = stats;
      updateNetworkToggleLabel();

      statusSel.value = f.status;
      countBadge.textContent = data.total + " bounties";

      clear(tabsHost);
      [
        ["", "All", stats.all_bounties != null ? stats.all_bounties : stats.bounties],
        ["active", "Open", stats.all_open_bounties != null ? stats.all_open_bounties : (stats.open_bounties != null ? stats.open_bounties : stats.active_bounties)],
        ["full", "Full", stats.all_full_bounties != null ? stats.all_full_bounties : (stats.full_bounties || 0)],
        ["settled", "Paid out", stats.all_settled_bounties != null ? stats.all_settled_bounties : (stats.settled_bounties || 0)],
      ].forEach(([val, lbl, cnt]) => {
        tabsHost.appendChild(
          el("button", {
            type: "button",
            class: "seg-tab",
            role: "tab",
            "aria-selected": f.status === val ? "true" : "false",
            onClick: () => { f.status = val; f.offset = 0; refreshBounties(); },
          }, lbl, el("span", { class: "seg-tab-count", text: String(cnt) }))
        );
      });

      const totals = data.totals_by_asset || {};
      clear(totalsWrap);
      totalsWrap.append(
        el("div", { class: "card" }, el("div", { class: "kpi-label", text: "Live payout pools (filtered)" }), renderPoolLedger(totals.active_budgets, "No live pools matching filter")),
        MODE === "demo"
          ? el("div", { class: "card" }, el("div", { class: "kpi-label", text: "Paid out (sponsor receipts)" }), renderPoolLedger(totals.settled_totals, "No receipts matching filter"))
          : el("div", { class: "card" },
              el("div", { class: "kpi-label", text: "How you get paid" }),
              el("p", { class: "subtle", text: "From a public payment contract on Base, Arbitrum One or Polygon PoS. You prepare and submit your own claim." }),
              el("p", { class: "claim-cta-line" }, navLink("/claim", "Claim your earnings →", "btn btn-sm"))
            )
      );

      clear(resultsWrap);
      if (!data.items.length) {
        if (f.status === "active" && !trimmedQ && !f.asset) {
          resultsWrap.append(
            el("div", { class: "card" },
              el("p", { class: "muted" },
                "No open bounties right now. ",
                el("button", {
                  type: "button",
                  class: "btn btn-sm btn-ghost",
                  text: "View all bounties",
                  onClick: () => { f.q = ""; qInput.value = ""; f.asset = ""; f.status = ""; f.offset = 0; refreshBounties(); },
                }),
                " to see previous offers."
              )
            )
          );
        } else {
          resultsWrap.append(el("div", { class: "card" }, el("p", { class: "muted", text: "No bounties matched the selected filters." })));
        }
      } else {
        resultsWrap.append(
          el("div", { class: "table-panel" },
            makeTable(["Release", "Pays (per seeder)", "Chain", "Slots", "Pool", "Status", ""], data.items.map(renderBountyRow)),
            el("div", { class: "table-foot" },
              el("span", {
                text: MODE === "demo"
                  ? "Sponsors sign payout receipts on Nostr. Always verify transfers in your own wallet."
                  : "Use the funding-check command shown for each bounty. Confirm that the payment contract matches the offer and that funds remain before you start."
              }),
              el("span", { text: MODE === "demo" ? "Demo Catalog · synthetic offers" : "Read-only public index" })
            )
          ),
          makePager(f.offset, data.items.length, data.total, (off) => { f.offset = off; refreshBounties(); })
        );
      }
    }

    qInput.addEventListener("input", () => {
      f.q = qInput.value; f.offset = 0;
      if (state.debounceTimer) clearTimeout(state.debounceTimer);
      state.debounceTimer = setTimeout(refreshBounties, 220);
    });

    clear(main);
    main.append(
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow eyebrow-amber" }, el("span", { class: "eyebrow-bar" }), "BOUNTY MARKETPLACE // USDT & USDC"),
          el("h1", { class: "section-title", text: "Seeding Bounties" }),
          el("p", { class: "section-sub", text: "Keep a model online with ShardBee and earn USDT or USDC from sponsors." })
        ),
        countBadge
      ),
      totalsWrap,
      el("div", { class: "toolbar" }, tabsHost, qInput, statusSel),
      resultsWrap,
      el("p", { class: "muted" }, "Want to help without a bounty? ", navLink("/needs-seeders", "See models that need seeders →")),
      el(
        "section",
        { id: "how-to-earn", class: "section-block", "aria-labelledby": "how-to-earn-title" },
        el("h2", { id: "how-to-earn-title", class: "section-title", text: "How to earn" }),
        renderEarnWalkthrough2x2(null)
      )
    );
    await refreshBounties();
  }

  async function renderNeedsSeeders() {
    const seq = ++state.reqSeq;
    setActiveNav("needs-seeders");
    document.title = "Models That Need Seeders — Help Keep Them Online | ShardBee";
    clear(main);
    if (MODE === "demo") {
      main.append(
        el("div", { class: "section-head" },
          el("div", null,
            el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "NEEDS SEEDERS // KEEP MODELS ONLINE"),
            el("h1", { class: "section-title", text: "Models that need seeders" })
          )
        ),
        el("div", { class: "card" }, el("p", { class: "muted", text: "The demo catalog has no live seeder counts." }))
      );
      return;
    }

    let offset = 0;
    let loadId = 0;
    const introEl = el("p", { class: "section-sub", text: "Checking seeder counts…" });
    const countBadge = badge("…");
    const resultsWrap = el("div", { "aria-busy": "true" }, renderNeedsSkeleton(6));
    const devCmds = [
      APP_NAME + " pull --hf-cache <npub>/<model> --revision <revision>",
      APP_NAME + " adopt-cache --pin",
      APP_NAME + " daemon",
    ].join("\n");
    const seedboxCmd = APP_NAME + " seedbox --max-disk 2TB --data-dir /path/to/models";
    const helpSection = el("section", { class: "card section-block" },
      el("h2", { class: "card-title", text: "How to help" }),
      el("ol", { class: "need-steps" },
        el("li", { text: "Open a release in your torrent app. qBittorrent, uTorrent, Transmission and Deluge all work." }),
        el("li", { text: "Download the whole release." }),
        el("li", { text: "Keep the app running with seeding turned on. It shares the files with other people." })
      ),
      el("p", { class: "muted", text: "Like any BitTorrent download, this shows your IP address to trackers and other people sharing the files." }),
      el("p", { class: "muted" },
        "Earning a bounty takes the ShardBee app and enrollment. Seeding from a torrent app alone doesn't pay. ",
        navLink("/bounties#how-to-earn", "How to earn →")
      ),
      el("details", { class: "tech-details" },
        el("summary", { text: "For developers" }),
        el("div", { class: "tech-details-body" },
          el("p", { class: "muted", text: "Download with ShardBee, add the files to your local node, then keep the node running:" }),
          codeSnippet("Seed with ShardBee", devCmds),
          el("p", { class: "muted", text: "Have a server with spare disk? Run a seedbox:" }),
          codeSnippet("Run a seedbox", seedboxCmd)
        )
      )
    );

    const needsNodes = [
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "NEEDS SEEDERS // KEEP MODELS ONLINE"),
          el("h1", { class: "section-title", text: "Models that need seeders" }),
          introEl
        ),
        countBadge
      ),
      resultsWrap,
      helpSection,
      renderFeedHelp(),
    ].filter(Boolean);
    main.append(...needsNodes);

    async function loadPage() {
      const myId = ++loadId;
      introEl.textContent = "Checking seeder counts…";
      clear(resultsWrap);
      resultsWrap.setAttribute("aria-busy", "true");
      resultsWrap.append(renderNeedsSkeleton(6));
      let res;
      try {
        res = await apiGet("/api/v1/models?max_seeders=2&verified=true&sort=needs_seeders&limit=24&offset=" + offset);
      } catch (_) {
        if (seq !== state.reqSeq || myId !== loadId) return;
        introEl.textContent = "";
        countBadge.textContent = "—";
        clear(resultsWrap);
        resultsWrap.setAttribute("aria-busy", "false");
        resultsWrap.append(
          renderSectionError("Failed to load releases that need seeders.", () => loadPage())
        );
        return;
      }
      if (seq !== state.reqSeq || myId !== loadId) return;
      const items = (res && res.items) || [];
      const n = (res && res.needs) || {};
      const total = res && res.total != null ? res.total : items.length;
      if (!items.length && total > 0 && offset > 0) {
        offset = 0;
        return loadPage();
      }
      const scope = trackerScopeText(n);
      introEl.textContent = items.length
        ? "These releases have 2 or fewer seeders " + scope + ". Download one and keep your torrent app running to help."
        : "";
      countBadge.textContent = total + (total === 1 ? " release" : " releases");
      clear(resultsWrap);
      resultsWrap.setAttribute("aria-busy", "false");
      if (!items.length) {
        resultsWrap.append(
          el("div", { class: "card" },
            n.readings_available
              ? el("p", { class: "muted" },
                  "No checked release with a fresh reading has 2 or fewer seeders " + scope + ". ",
                  navLink("/models", "Browse all models →")
                )
              : el("p", { class: "muted", text: "Seeder counts aren't available right now. Please check back soon." })
          )
        );
        return;
      }
      resultsWrap.append(
        el("div", { class: "need-list" }, ...items.map((m) => renderNeedRow(m, n))),
        makePager(offset, items.length, total, (off) => { offset = off; loadPage(); })
      );
    }

    await loadPage();
  }

  async function renderBountyDetail(bountyId) {
    setActiveNav("bounties");
    const seq = ++state.reqSeq;
    const b = await apiGet("/api/v1/bounties/" + encodeURIComponent(bountyId));
    if (seq !== state.reqSeq) return;
    document.title = "Bounty · " + (b.repo || String(b.bounty_id || "").slice(0, 12)) + " | ShardBee";

    const pay = fmtAsset(b.chain_asset, b.amount_per_epoch);
    const pool = fmtAsset(b.chain_asset, b.budget);
    const settledFmt = fmtAsset(b.chain_asset, b.settlements_summary.total_amount);

    const slotRows = (b.slots || []).map((s) => el("tr", null,
      el("td", { class: "mono", text: "#" + s.slot_index }),
      el("td", { class: "mono", text: s.seeder_npub }),
      el("td", null, badge(s.status, "ok")),
      el("td", { class: "mono", text: fmtDate(s.updated_at) })
    ));
    const setRows = (b.settlements || []).map((s) => {
      const sa = fmtAsset(s.chain_asset, s.total_amount);
      return el("tr", null,
        el("td", { class: "mono", text: s.payout_id }),
        el("td", { class: "mono text-amber", text: sa.full }),
        el("td", { class: "mono", text: String(s.output_count) }),
        el("td", null, s.txid_status === "valid" && s.txid ? el("code", { class: "mono", text: s.txid }) : badge("unrecognized", "warn")),
        el("td", null, badge(s.verification_label, "info"))
      );
    });
    const attRows = (b.recent_attestations || []).map((a) => el("tr", null,
      el("td", { class: "mono", text: String(a.epoch) }),
      el("td", { class: "mono", text: shortKey(a.seeder_npub, 12, 6) }),
      el("td", null, badge(a.passed ? "Passed" : "Failed", a.passed ? "ok" : "err")),
      el("td", { class: "mono", text: fmtAsset(b.chain_asset, a.award_amount).label }),
      el("td", { text: a.reason })
    ));

    const isEscrow = b.settlement_mode === "evm_escrow_v1" && b.escrow;
    const isInactive = ["settled", "exhausted", "closed", "expired", "claimable"].includes(b.status);
    const isDataset = b.asset_type === "dataset";
    const hasModel = Boolean(b.model_npub && b.model_repo);
    const targetHref = hasModel
      ? (isDataset ? datasetHref(b.model_npub, stripDatasetPrefix(b.model_repo), b.revision) : modelHref(b.model_npub, b.model_repo, b.revision))
      : null;
    const targetModelNode = hasModel
      ? navLink(targetHref, isDataset ? stripDatasetPrefix(b.model_repo) : b.model_repo)
      : el("span", { class: "muted", text: "Target manifest not indexed yet" + (b.repo ? " (" + b.repo + ")" : "") });

    const slotsMetricBox = isInactive
      ? el("div", { class: "bounty-metric-box" },
          el("div", { class: "kpi-label", text: "ASSIGNED SLOTS" }),
          el("div", { class: "bounty-metric-val", text: b.slots_filled + " of " + b.max_slots + " assigned" }),
          el("div", { class: "kpi-sub", text: "Historical assignment · bounty " + statusLabel(b.status).toLowerCase() })
        )
      : (b.coverage_incomplete && b.slots_remaining == null)
        ? el("div", { class: "bounty-metric-box" },
            el("div", { class: "kpi-label", text: "OPEN SLOTS" }),
            el("div", { class: "bounty-metric-val", text: "Incomplete coverage" }),
            el("div", { class: "kpi-sub", text: b.slots_filled + "+ observed · catalog child cap exceeded" })
          )
        : el("div", { class: "bounty-metric-box" },
            el("div", { class: "kpi-label", text: "OPEN SLOTS" }),
            el("div", { class: "bounty-metric-val", text: b.slots_remaining + " of " + b.max_slots }),
            el("div", { class: "kpi-sub", text: b.slots_filled + " places taken · one paid place per network range" })
          );

    const copyAddrField = (addr) => el("div", { class: "escrow-addr-cell" },
      el("code", { class: "mono", text: addr }),
      " ",
      copyBtn("Copy", addr)
    );

    const heroKvRows = [
      [isDataset ? "Target Dataset" : "Target Model", targetModelNode],
      [isDataset ? "Dataset Size & License" : "Model Size & License", hasModel && b.model_total_bytes != null ? fmtBytes(b.model_total_bytes) + (MODE === "demo" ? " sample" : "") + " · " + (b.model_file_count || 0) + " files" + (b.model_license ? " · " + fmtLicense(b.model_license) : "") : "Target manifest not indexed yet", false],
      ["Checks", "Every " + fmtEpoch(b.epoch_length_s) + " · answer within " + b.challenge_deadline_s + "s", false],
      ["Active Window", fmtDate(b.start_at) + " → " + fmtDate(b.end_at), false],
    ];
    if (isEscrow) {
      heroKvRows.push(
        ["Settlement Rail", "On-Chain Escrow (EVM) · " + b.escrow.chain_name + " (Chain " + b.escrow.chain_id + ") · " + b.escrow.quorum + (b.escrow.sponsor_is_verifier ? " (includes sponsor)" : ""), false],
        ["Claim Deadline", fmtDateTime(b.escrow.claim_deadline), false]
      );
    } else {
      heroKvRows.push(
        ["Paid Out (Sponsor Receipts)", b.settlements_summary.count > 0 ? settledFmt.full + " (" + b.settlements_summary.count + " receipt(s))" : "None published yet", false],
        ["Availability Checks", b.attestations_summary.passed + " passed / " + b.attestations_summary.failed + " failed", false]
      );
    }

    const detailNodes = [
      el("nav", { class: "breadcrumb", "aria-label": "Breadcrumb" }, navLink("/bounties", "Bounties"), el("span", { text: "/" }), el("span", { text: b.repo || shortKey(b.bounty_id, 12, 6) })),
      el("section", { class: "card" },
        el("div", { class: "card-header" },
          el("h1", { class: "section-title", text: "Seeding Bounty · " + (b.repo || shortKey(b.bounty_id, 12, 6)) }),
          el("div", { class: "badges-row" },
            badge(statusLabel(b.status), statusTone(b.status)),
            isEscrow ? badge("On-Chain Escrow (EVM)", "ok") : null,
            el("span", { class: "chain-pill", text: isEscrow ? (b.escrow.chain_short_name || b.escrow.chain_name) : (pay.chain || b.chain_asset) }),
            isEscrow && b.escrow.public_verifier
              ? badge(b.escrow.verifier_badge || "Verified by ShardBee public verifiers (2 of 3)", "ok")
              : (isEscrow ? badge(b.escrow.quorum, "info") : null),
            isEscrow && b.escrow.sponsor_is_verifier ? badge("Sponsor is verifier", "warn") : null,
            isEscrow && b.escrow.testnet ? badge("Testnet", "warn") : null,
            b.illustrative ? badge("Sample Demo Offer", "warn") : null
          )
        ),
        b.coverage_incomplete
          ? el("div", { class: "banner banner-warn", text: "Partial catalog coverage — child events exceeded catalog retention caps; open-slot and remaining-budget totals are withheld." })
          : null,
        isEscrow
          ? el("div", { class: "banner banner-info", text: "The sponsor set up this payment contract. Use the funding-check command shown for this bounty. Confirm that the payment contract matches the offer and that funds remain before you start. Nobody can change the contract's rules, but the token's issuer (USDT/USDC) can still freeze funds." })
          : null,
        el("div", { class: "bounty-hero-metrics" },
          el("div", { class: "bounty-metric-box bounty-metric-box-amber" },
            el("div", { class: "kpi-label", text: "REWARD PER SEEDER" }),
            el("div", { class: "bounty-metric-val bounty-metric-val-amber", text: pay.label + " / " + fmtEpoch(b.epoch_length_s) }),
            el("div", { class: "kpi-sub", text: isEscrow ? "Claim it yourself on " + b.escrow.chain_name : "Paid on " + (pay.chain || b.chain_asset) + " per passed check" })
          ),
          el("div", { class: "bounty-metric-box" },
            el("div", { class: "kpi-label", text: "TOTAL BOUNTY POOL" }),
            el("div", { class: "bounty-metric-val", text: pool.label }),
            el("div", { class: "kpi-sub", text: fmtPoolRunway(b) })
          ),
          slotsMetricBox
        ),
        makeKv(heroKvRows),
        el("div", { class: "slots-bar" },
          el("div", { class: "subtle", text: isInactive ? "Assigned Slots: " + b.slots_filled + " / " + b.max_slots + " (" + statusLabel(b.status) + ")" : (b.coverage_incomplete && b.slots_remaining == null ? "Assigned Slots: " + b.slots_filled + "+ / " + b.max_slots + " (incomplete coverage)" : "Assigned Slots: " + b.slots_filled + " / " + b.max_slots + " (" + b.slots_remaining + " open)") }),
          renderSlotsGraphic(b.slots_filled, b.max_slots)
        )
      ),
    ];

    if (isEscrow) {
      const contractNode = el("div", { class: "escrow-addr-cell" },
        el("code", { class: "mono", text: b.escrow.contract }),
        " ",
        copyBtn("Copy", b.escrow.contract),
        b.escrow.contract_explorer_url
          ? " "
          : null,
        b.escrow.contract_explorer_url
          ? el("a", {
              class: "btn btn-sm",
              href: b.escrow.contract_explorer_url,
              target: "_blank",
              rel: "noopener noreferrer",
              text: "View on explorer ↗",
            })
          : null
      );
      const verifierDesc = b.escrow.public_verifier
        ? (b.escrow.verifier_badge || "Verified by ShardBee public verifiers (2 of 3)")
        : b.escrow.quorum + " (sponsor-chosen verifiers" + (b.escrow.sponsor_is_verifier ? "; includes sponsor" : "") + ")";
      const escrowKv = [
        b.escrow.sponsor_address ? ["Sponsor / Donor Wallet", copyAddrField(b.escrow.sponsor_address)] : null,
        ["Approvals needed", verifierDesc, false],
        ["Claim Deadline", fmtDateTime(b.escrow.claim_deadline), false],
      ];
      const escrowDevKv = [
        ["Escrow Contract", contractNode],
        ["ERC-20 Token", copyAddrField(b.escrow.token)],
        ["Escrow Bounty ID (bytes32)", copyAddrField(b.escrow.bounty_id_bytes32)],
      ];
      const reclaimSection =
        MODE !== "demo" &&
        window.ShardBeeDonate &&
        !b.escrow.testnet &&
        window.ShardBeeDonate.PINNED_CHAINS[b.escrow.chain_id]
          ? (() => {
              const host = el("div", { class: "donate-panel-host" });
              window.ShardBeeDonate.mountReclaimPanel(host, {
                chainId: b.escrow.chain_id,
                bountyIdBytes32: b.escrow.bounty_id_bytes32,
              });
              return el("div", { class: "donate-reclaim-box" },
                el("h3", { class: "kpi-label", text: "DONOR RECLAIM (BROWSER WALLET)" }),
                el("p", { class: "subtle", text: "Check live remaining balance with your wallet and reclaim unspent funds after the claim deadline." }),
                host
              );
            })()
          : null;
      detailNodes.push(
        el("section", { class: "card escrow-card" },
          el("div", { class: "card-header" },
            el("h2", { class: "section-title", text: "Payment contract" }),
            badge(b.escrow.chain_name, "info")
          ),
          makeKv(escrowKv),
          MODE !== "demo" && !isDataset ? el("p", { class: "claim-cta-line" }, navLink("/claim", "Claim your earnings →", "btn btn-sm")) : null,
          reclaimSection,
          b.verify_funding_command ? codeSnippet("Check the bounty is funded before you start", b.verify_funding_command) : null,
          b.claim_command && !isDataset ? codeSnippet("Prepare your claim", b.claim_command) : null,
          el("details", { class: "dev-details" },
            el("summary", { text: "Details for developers" }),
            el("div", { class: "dev-details-body" }, makeKv(escrowDevKv))
          )
        )
      );
    }

    if (isDataset) {
      const pullCmd = b.pull_command || (hasModel ? APP_NAME + " pull " + shQuote(b.model_npub + "/" + b.model_repo) + " --revision " + shQuote(b.revision) : null);
      detailNodes.push(
        el("section", { class: "card" },
          el("div", { class: "card-header" },
            el("h2", { class: "section-title", text: "Download with ShardBee" }),
            hasModel ? navLink(targetHref, "View dataset", "btn btn-sm") : null
          ),
          pullCmd ? codeSnippet("Download with ShardBee", pullCmd) : null,
          el("p", { class: "muted", text: "Earning on datasets from your own computer isn't available yet. You can still download this dataset with the command above." })
        )
      );
    } else if (!isInactive) {
      detailNodes.push(
        el("section", { class: "section-block" },
          el("div", { class: "section-head" },
            el("div", null,
              el("div", { class: "eyebrow eyebrow-amber" }, el("span", { class: "eyebrow-bar" }), "HOW TO EARN THIS BOUNTY"),
              el("h2", { class: "section-title", text: "How to earn this bounty" }),
              el("p", { class: "section-sub", text: b.illustrative ? "Commands below are pre-filled for this synthetic demo offer." : "Commands below are pre-filled with this bounty's ID and target model — built-in relays are used automatically." })
            ),
            hasModel ? navLink(targetHref, "Open Model Page →", "btn btn-sm") : null
          ),
          renderEarnWalkthrough2x2(b)
        )
      );
    }

    // Collapsible native <details> for developer details
    const techBody = el("div", { class: "tech-details-body" },
      makeKv([
        ["Sponsor ID (npub)", el("div", null, navLink(publisherHref(b.sponsor_npub), b.sponsor_npub, "mono"), " ", copyBtn("Copy sponsor ID", b.sponsor_npub))],
        ["Bounty ID", b.bounty_id, true],
        ["Target Revision", b.revision, true],
        ["BitTorrent v2 Hash (btmh)", b.btmh, true],
        ["Manifest Digest", b.manifest_digest, true],
      ]),
      el("div", null,
        el("h3", { class: "kpi-label", text: "Assigned Slots (" + b.slots_filled + "/" + b.max_slots + ")" }),
        slotRows.length ? makeTable(["Slot", "Seeder Nostr Key", "Status", "Updated"], slotRows) : el("p", { class: "muted", text: "No assigned slots yet." })
      ),
      isEscrow
        ? el("div", null,
            el("h3", { class: "kpi-label", text: "How payouts work" }),
            el("p", { class: "subtle", text: "When enough verifiers approve your work, you can submit a claim before the deadline. The funding check shows the bounty's remaining balance." }),
            el("p", { class: "subtle", text: "Developer note: settles on-chain via cumulative Kind 33013 EIP-712 vouchers; verify contract bytecode, funding, and claimed balances locally with " + APP_NAME + " escrow status." })
          )
        : el("div", null,
            el("h3", { class: "kpi-label", text: "Paid Out (Sponsor Receipts) — " + b.settlements_summary.verification_label }),
            el("p", { class: "subtle", text: "Receipts are cryptographically signed by the sponsor's Nostr key and are not independently verified on-chain. Transaction IDs are shown as plain text only." }),
            setRows.length ? makeTable(["Payout ID", "Amount", "Recipients", "Transaction ID (Plain Text)", "Verification"], setRows) : el("p", { class: "muted", text: "No sponsor-signed payout receipts published yet." })
          ),
      isEscrow
        ? null
        : el("div", null,
            el("h3", { class: "kpi-label", text: "Recent Availability Checks (" + b.attestations_summary.passed + " passed / " + b.attestations_summary.failed + " failed)" }),
            attRows.length ? makeTable(["Check #", "Seeder", "Result", "Accrued", "Detail"], attRows) : el("p", { class: "muted", text: "No availability checks recorded yet." })
          )
    );

    detailNodes.push(
      el("details", { class: "tech-details" },
        el("summary", { text: "Details for developers" }),
        techBody
      )
    );

    clear(main);
    main.append(...detailNodes);
  }

  async function renderPublisher(npub) {
    setActiveNav("models");
    const seq = ++state.reqSeq;
    const p = await apiGet("/api/v1/publishers/" + encodeURIComponent(npub));
    if (seq !== state.reqSeq) return;

    const ident = p.identity || { status: "independent", label: "Independent publisher", domain: null, note: p.identity_note };
    const isOfficial = ident.status === "official";
    const isNip05 = !isOfficial && ident.status === "nip05" && Boolean(ident.label);
    document.title = isOfficial
      ? "ShardBee (official) — Publisher"
      : isNip05
        ? String(ident.label) + " — Publisher | ShardBee"
        : "Publisher " + String(p.npub || "").slice(0, 16) + "... | ShardBee";
    const headingBadges = el("div", { class: "badges-row" },
      isOfficial
        ? el("span", { class: "badge badge-origin badge-origin-official" },
            cloneSeal("tpl-verified-check"),
            el("span", { text: ident.label || "ShardBee (official)" })
          )
        : isNip05
          ? el("span", { class: "badge badge-origin badge-origin-nip05" },
              cloneSeal("tpl-verified-check"),
              el("span", { text: String(ident.label) })
            )
          : badge(ident.label || "Independent publisher", "muted"),
      isOfficial && ident.domain ? el("span", { class: "subtle mono", text: ident.domain }) : null,
      p.featured ? badge("Featured Publisher", "amber") : null
    );

    clear(main);
    main.append(...[
      el(
        "nav",
        { class: "breadcrumb", "aria-label": "Breadcrumb" },
        navLink("/models", "Models"),
        el("span", { text: "/" }),
        el("span", {
          text: isOfficial
            ? "ShardBee (official)"
            : isNip05
              ? String(ident.label)
              : shortKey(p.npub, 12, 6),
        })
      ),
      el("section", { class: "card" },
        el("div", { class: "card-header" },
          el("h1", { class: "section-title", text: "Publisher Profile" }),
          headingBadges
        ),
        el("div", { class: "snippet-head" }, el("code", { class: "mono", text: p.npub }), copyBtn("Copy publisher ID", p.npub)),
        el("div", { class: "banner banner-info", text: ident.note || p.identity_note }),
        el("p", { class: "subtle", text: p.model_count + " Open-Weight models (" + p.verified_model_count + " with checked torrents)" + (p.dataset_count ? " · " + p.dataset_count + (p.dataset_count === 1 ? " dataset" : " datasets") : "") + " · " + p.bounty_count + " seeding bounties (" + p.active_bounty_count + " live)" })
      ),
      el("div", { class: "section-head" }, el("h2", { class: "section-title", text: "Published Models" })),
      p.models.length
        ? el("div", { class: "grid-3" }, ...p.models.map((m) => renderModelCard(m, p.server_time)))
        : el("div", { class: "card" }, el("p", { class: "muted", text: "No models published by this key." })),
      p.datasets && p.datasets.length
        ? el("div", { class: "section-head" }, el("h2", { class: "section-title", text: "Published Datasets" }))
        : null,
      p.datasets && p.datasets.length
        ? el("div", { class: "grid-3" }, ...p.datasets.map(renderDatasetCard))
        : null,
      el("section", { class: "card" },
        el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "Sponsored Bounties" })),
        p.bounties && p.bounties.length
          ? makeTable(["Release", "Pays (per seeder)", "Chain", "Slots", "Pool", "Status", ""], p.bounties.map(renderBountyRow))
          : el("p", { class: "muted", text: "No bounties sponsored by this key." })
      ),
    ].filter(Boolean));
  }

  async function renderInterop() {
    setActiveNav("interop");
    document.title = "Interoperability & Open Protocol | ShardBee";
    const seq = ++state.reqSeq;
    const installCmd = "uv tool install " + APP_NAME + " --python 3.13";
    const daemonCmd = APP_NAME + " daemon";
    const envCmd = 'eval "$(' + APP_NAME + ' env)"\n' + APP_NAME + " doctor --offline";

    let modelsRes = { items: [] };
    let bountiesRes = { items: [] };
    try {
      [modelsRes, bountiesRes] = await Promise.all([
        apiGet("/api/v1/models?limit=6"),
        apiGet("/api/v1/bounties?limit=24"),
      ]);
    } catch (_) {}
    if (seq !== state.reqSeq) return;

    const pullableModels = (modelsRes.items || []).filter((m) => m.pull_supported !== false);
    let topModel = pullableModels.find((m) => m.verified) || pullableModels[0] || null;
    if (!topModel) {
      try {
        const fbRes = await apiGet("/api/v1/models?verified=true&limit=1");
        if (seq !== state.reqSeq) return;
        const fbPullable = (fbRes.items || []).filter((m) => m.pull_supported !== false);
        topModel = fbPullable[0] || null;
      } catch (_) {}
    }
    const modelBounties = (bountiesRes.items || []).filter((b) => b.asset_type !== "dataset");
    const topBounty =
      modelBounties.find((b) => b.status === "active" && !b.coverage_incomplete) ||
      modelBounties.find((b) => b.status === "active") ||
      modelBounties[0] ||
      null;
    const heroTermHost = el("div", { class: "hero-term" });

    function termLine(kind, text) {
      if (kind === "comment") return el("div", { class: "ht-line ht-comment", text: text });
      if (kind === "blank") return el("div", { class: "ht-gap" });
      return el("div", { class: "ht-line" }, el("span", { class: "ht-prompt", text: "$" }), el("code", { text: text }));
    }

    function paintHeroTerminal() {
      const tab = state.heroTermTab === "earn" ? "earn" : "pull";
      clear(heroTermHost);

      let lines = [];
      let copyText = "";
      let metaRows = [];

      if (tab === "pull") {
        const fullTarget = topModel ? topModel.npub + "/" + topModel.repo : "<npub>/<model>";
        const dispTarget = topModel ? shortKey(topModel.npub, 12, 6) + "/" + topModel.repo : "<npub>/<model>";
        const revFull = topModel && topModel.revision ? topModel.revision : "<rev>";
        const revDisp = topModel && topModel.revision ? shortKey(topModel.revision, 10, 6) : "<rev>";
        const pullDisp = applyRelayToCommand(
          APP_NAME + " pull --hf-cache " + dispTarget + " \\\n    --revision " + revDisp
        );
        const pullFull = applyRelayToCommand(
          APP_NAME + " pull --hf-cache " + shQuote(fullTarget) + " --revision " + shQuote(revFull)
        );
        lines = [
          ["comment", "# 1. Install ShardBee once (built-in relays included)"],
          ["cmd", installCmd],
          ["blank", ""],
          ["comment", "# 2. Verify & pull this signed release into your HF cache"],
          ["cmd", pullDisp],
        ];
        copyText = [installCmd, pullFull].join("\n");
        metaRows = topModel
          ? [
              ["MODEL", navLink(modelHref(topModel.npub, topModel.repo), topModel.repo, "ht-link"), navLink(modelHref(topModel.npub, topModel.repo), "Download →", "ht-go")],
              ["SOURCE", el("span", { class: "ht-val-ok", text: (topModel.origin_label || "Native on ShardBee") + " · " + (topModel.verified ? "Torrent checked" : "Publisher signed") }), null],
              ["SIZE", el("span", { text: fmtBytes(topModel.total_bytes) + (MODE === "demo" ? " sample" : "") + " · " + topModel.file_count + " files · " + fmtLicense(topModel.license) }), null],
            ]
          : [
              ["TORRENT", el("span", { text: "1-click Magnet links for qBittorrent, uTorrent, Transmission & Deluge" }), navLink("/models", "Models →", "ht-go")],
              ["AI TOOLS", el("span", { class: "ht-val-ok", text: "Drop-in hf, transformers, vLLM & llama.cpp" }), null],
            ];
      } else {
        const bid = topBounty ? topBounty.bounty_id : "<bounty_id>";
        const isEscrowTerm = topBounty
          ? Boolean(topBounty.settlement_mode === "evm_escrow_v1" && topBounty.escrow)
          : MODE !== "demo";
        const enrolFull = applyRelayToCommand(
          (topBounty && topBounty.enrol_command) ||
            (isEscrowTerm
              ? APP_NAME + " bounty enroll " + bid + " --endpoint <ip:6881> --payout-address <your-evm-address> --rpc-url <your-rpc-url>"
              : APP_NAME + " bounty enroll " + bid + " --endpoint <ip:6881> --payout-address <wallet>")
        );
        const serveFull = applyRelayToCommand(
          (topBounty && topBounty.serve_command) || APP_NAME + " bounty serve " + bid + " --watch"
        );
        const enrolDisp = applyRelayToCommand(
          isEscrowTerm
            ? APP_NAME + " bounty enroll " + shortKey(bid, 14, 6) + " \\\n    --endpoint <ip:6881> --payout-address <your-evm-address> \\\n    --rpc-url <your-rpc-url>"
            : APP_NAME + " bounty enroll " + shortKey(bid, 14, 6) + " \\\n    --endpoint <ip:6881> --payout-address <wallet>"
        );
        const serveDisp = applyRelayToCommand(APP_NAME + " bounty serve " + shortKey(bid, 14, 6) + " --watch");
        lines = [
          ["comment", "# Terminal 1 — create key, start node & pin full model"],
          ["cmd", APP_NAME + " keygen && " + APP_NAME + " adopt-cache --pin"],
          ["cmd", applyRelayToCommand(daemonCmd)],
          ["blank", ""],
          ["comment", "# Terminal 2 — claim a slot & earn USDT/USDC"],
          ["cmd", enrolDisp],
          ["cmd", serveDisp],
        ];
        copyText = [
          "# Terminal 1",
          APP_NAME + " keygen",
          APP_NAME + " adopt-cache --pin",
          applyRelayToCommand(daemonCmd),
          "",
          "# Terminal 2",
          enrolFull,
          serveFull,
        ].join("\n");
        if (topBounty) {
          const pay = fmtAsset(topBounty.chain_asset, topBounty.amount_per_epoch);
          const pool = fmtAsset(topBounty.chain_asset, topBounty.budget);
          const maxSlots = Math.max(0, Number(topBounty.max_slots) || 0);
          const slotsLabel =
            topBounty.slots_remaining == null
              ? "slots unknown"
              : Math.max(0, Number(topBounty.slots_remaining) || 0) + " of " + maxSlots + " slots open";
          metaRows = [
            ["POOL", el("span", { class: "ht-val-amber", text: pool.label + (pay.chain ? " · " + pay.chain : "") }), navLink(bountyHref(topBounty.bounty_id), "View bounty →", "ht-go ht-go-amber")],
            ["PAYS", el("span", { text: pay.amount + (pay.token ? " " + pay.token : "") + " / " + fmtEpoch(topBounty.epoch_length_s) + " · " + slotsLabel }), null],
            ["MODEL", navLink(bountyHref(topBounty.bounty_id), topBounty.repo || shortKey(topBounty.bounty_id, 12, 6), "ht-link"), null],
          ];
        } else if (MODE === "demo") {
          metaRows = [
            ["PAYOUTS", el("span", { class: "ht-val-amber", text: "USDT / USDC batched by sponsor" }), navLink("/bounties", "Bounties →", "ht-go")],
            ["PROOF", el("span", { text: "Automatic spot checks test whether people can download parts of the model · signed receipts" }), null],
          ];
        } else {
          metaRows = [
            ["PAYOUTS", el("span", { class: "ht-val-amber", text: "On-chain USDT / USDC escrow · you claim on-chain" }), navLink("/bounties", "Bounties →", "ht-go")],
            ["PROOF", el("span", { text: "Automatic spot checks test whether people can download parts of the model · claim on-chain" }), null],
          ];
        }
      }

      heroTermHost.append(
        el("div", { class: "ht-head" },
          el("div", { class: "ht-tabs", role: "tablist", "aria-label": "Quick CLI workflows" },
            el("button", {
              type: "button",
              class: "ht-tab",
              role: "tab",
              "aria-selected": tab === "pull" ? "true" : "false",
              onClick: () => { state.heroTermTab = "pull"; paintHeroTerminal(); },
            }, "Pull a model"),
            el("button", {
              type: "button",
              class: "ht-tab ht-tab-amber",
              role: "tab",
              "aria-selected": tab === "earn" ? "true" : "false",
              onClick: () => { state.heroTermTab = "earn"; paintHeroTerminal(); },
            }, "Earn bounties")
          ),
          copyBtn("Copy", copyText)
        ),
        el("div", { class: "ht-body" }, ...lines.map(([k, t]) => termLine(k, t))),
        el("div", { class: "ht-meta" },
          ...metaRows.map(([k, val, right]) =>
            el("div", { class: "ht-meta-row" },
              el("span", { class: "ht-meta-k", text: k }),
              el("span", { class: "ht-meta-v" }, val),
              right ? el("span", { class: "ht-meta-r" }, right) : null
            )
          )
        )
      );
    }

    paintHeroTerminal();

    clear(main);
    main.append(
      el("section", { class: "card" },
        el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "OPEN INTEROPERABILITY // CC0 1.0 PROTOCOL"),
        el("h1", { class: "section-title", text: "Build, mirror, and share swarms with ShardBee." }),
        el("p", { class: "section-sub", text: "ShardBee is built for collaboration. Open-weight model projects, BitTorrent hubs, and independent mirror operators can interoperate by exact hybrid BitTorrent v1+v2 infohash and publish signed Nostr records with zero accounts or approvals." })
      ),
      el("section", { class: "section-block section-block-first", id: "quickstart" },
        el("div", { class: "section-head" },
          el("div", null,
            el("div", { class: "eyebrow" }, el("span", { class: "eyebrow-bar" }), "DEVELOPER QUICKSTART"),
            el("h2", { class: "section-title", text: "Using Hugging Face tools? Three commands." }),
            el("p", { class: "section-sub", text: "Start your local node in Terminal 1 (relays are built in), connect your tools in Terminal 2, and verify offline." })
          ),
          navLink("/models", "Browse Models →", "btn btn-sm")
        ),
        el("div", { class: "qs-grid" },
          el("div", { class: "qs-card" }, codeSnippet("1. Install (Python 3.12 / 3.13)", installCmd)),
          el("div", { class: "qs-card" }, codeSnippet("2. Terminal 1 — Start daemon", daemonCmd)),
          el("div", { class: "qs-card" }, codeSnippet("3. Terminal 2 — Set HF_ENDPOINT", envCmd))
        ),
        el("div", { class: "interop-term-wrap" }, heroTermHost)
      ),
      el("section", { class: "card" },
        el("div", { class: "card-header" },
          el("h2", { class: "card-title", text: "1. Open Protocol & Shared Swarm Profiles (CC0 1.0)" }),
          badge("Public Domain Spec · CC0 1.0", "ok")
        ),
        el("p", { class: "interop-prose", text: "The ShardBee manifest specification (spec/SPEC.md) is dedicated to the public domain under CC0 1.0 Universal so any client, index, or torrent hub can adopt or extend it freely. Hybrid BitTorrent v1+v2 torrents ensure legacy v1 clients and modern BEP 52 v2 clients share the exact same peer swarm." }),
        makeTable(
          ["Profile", "Origin Badge", "Who Uses It", "Compatibility"],
          [
            el("tr", null,
              el("td", { class: "mono nowrap", text: "shardbee-1" }),
              el("td", null, el("div", { class: "interop-badges" }, originBadge("native", "Native on ShardBee"))),
              el("td", { text: "Creators publishing native releases directly via ShardBee" }),
              el("td", { text: "Deterministic hybrid v1+v2 torrent + Kind 33003/33004 Nostr manifest" })
            ),
            el("tr", null,
              el("td", { class: "mono nowrap", text: "pf-hybrid-1" }),
              el("td", null, el("div", { class: "interop-badges" }, originBadge("huggingface", "From Hugging Face"), originBadge("pirateface", "From Pirate Face"))),
              el("td", { text: "Direct Hugging Face imports and Pirate Face hybrid model swarms" }),
              el("td", { text: "Exact shared infohash with Pirate Face swarms; safe-file filtering at priority 0" })
            ),
            el("tr", null,
              el("td", { class: "mono nowrap", text: "of-canonical-1" }),
              el("td", null, el("div", { class: "interop-badges" }, originBadge("openface", "From OpenFace"), originBadge("native", "Official Creator", "Mistral AI"))),
              el("td", { text: "OpenFace canonical hybrid swarms (frozen commit parity)" }),
              el("td", { text: "Exact shared infohash with OpenFace swarms; skips unlisted/unsafe files cleanly" })
            ),
            el("tr", null,
              el("td", { class: "mono nowrap", text: "ext-btv1-1" }),
              el("td", null, el("div", { class: "interop-badges" },
                originBadge("official_magnet", "Official Magnet · Mistral AI", null, { creator: "Mistral AI" }),
                originBadge("academic_torrents", "From Academic Torrents"),
                originBadge("nostr", "From Nostr"),
                originBadge("magnet", "External BT v1")
              )),
              el("td", { text: "External BitTorrent v1 open-weight magnets & Academic Torrents drops" }),
              el("td", { text: "1-click BitTorrent v1 magnet downloads; verified badges gated strictly on trusted crawler keys" })
            ),
          ]
        )
      ),
      el("section", { class: "card" },
        el("p", { class: "interop-prose" },
          "Publishing a model? ",
          navLink("/publish", "See the step-by-step guide →")
        )
      ),
      el("div", { class: "grid-2" },
        el("section", { class: "card" },
          el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "2. Honest Attribution & Safe-File Policy" })),
          el("p", { class: "interop-prose", text: "Source pills are derived strictly server-side from verified signed manifest fields — never free-text claims — so every upstream community and mirror receives clear, honest credit:" }),
          el("div", { class: "badges-row" },
            originBadge("native", "Native on ShardBee"),
            originBadge("huggingface", "From Hugging Face"),
            originBadge("pirateface", "From Pirate Face"),
            originBadge("openface", "From OpenFace")
          ),
          el("p", { class: "interop-prose", text: "ShardBee accepts .safetensors (including .st), .gguf and .basalt weights, and .npz files containing only numeric arrays. When publishing or importing from Hugging Face, ShardBee checks the file structure. External torrent listings can describe files whose contents ShardBee hasn't inspected. These checks don't tell you whether a model is safe or good. It also accepts SentencePiece tokenizer models, JSON and text configs, and license, README and checksum files. Executable and pickle formats (.bin, .pt, .pkl, .py) and other archives are excluded." })
        ),
        el("section", { class: "card" },
          el("div", { class: "card-header" }, el("h2", { class: "card-title", text: "3. Mirror & Seeder Bounties" })),
          el("p", { class: "interop-prose", text: "Already mirroring open-weight models? Adopt existing complete Hugging Face caches read-only or seed verified torrents directly, then enroll in sponsor-funded USDT/USDC availability bounties." }),
          el("p", { class: "interop-prose", text: "Enrollment is completely permissionless: you only need a Nostr keypair, a reachable BitTorrent port, and a stablecoin payout wallet." }),
          el("div", { class: "hero-actions" },
            navLink("/bounties", "Explore Seeding Bounties →", "btn btn-amber"),
            navLink("/models", "Browse Models →", "btn btn-ghost")
          )
        )
      )
    );
  }

  function renderError(status, msg) {
    ++state.reqSeq;
    document.title = "ShardBee — " + (msg || "Error");
    clear(main);
    main.append(
      el("section", { class: "card" },
        el("div", { class: "eyebrow eyebrow-amber" }, el("span", { class: "eyebrow-bar" }), "STATUS // " + (status || 500)),
        el("h1", { class: "section-title", text: msg || "Something went wrong" }),
        el("p", { class: "muted", text: "This route or record could not be loaded from the read-only catalog index." }),
        navLink("/", "Return to Overview →", "btn btn-primary")
      )
    );
  }

  // Keep <link rel=canonical> and og:url on the current route after SPA navigation:
  // iOS Safari's Share sheet shares the canonical URL, not the address bar.
  // Best effort: a failure here must never block rendering the route.
  function syncCanonical(path) {
    try {
      const link = document.querySelector('link[rel="canonical"]');
      const ogUrl = document.querySelector('meta[property="og:url"]');
      if (!link) return;
      const href = new URL(path || "/", link.href).href;
      link.setAttribute("href", href);
      if (ogUrl) ogUrl.setAttribute("content", href);
    } catch (_) {}
  }

  async function renderClaim() {
    ++state.reqSeq;
    setActiveNav("claim");
    document.title = "Claim Your Earnings — Seeding Bounties | ShardBee";
    clear(main);
    const host = el("div", { class: "claim-host" });
    main.append(
      el("div", { class: "section-head" },
        el("div", null,
          el("div", { class: "eyebrow eyebrow-amber" }, el("span", { class: "eyebrow-bar" }), "CLAIM // SEEDING BOUNTIES"),
          el("h1", { class: "section-title", text: "Claim your earnings" }),
          el("p", { class: "section-sub", text: "ShardBee prepares the claim and your wallet sends it. Payment needs enough verifier signatures and funds left in the bounty." })
        )
      ),
      host
    );
    if (window.ShardBeeClaim && typeof window.ShardBeeClaim.mountClaimPage === "function") {
      state.claimTeardown = window.ShardBeeClaim.mountClaimPage(host, { mode: MODE, link: navLink });
    } else {
      host.append(el("div", { class: "card" }, el("p", { class: "muted", text: "The claim tool didn't load. Refresh the page to try again." })));
    }
  }

  function teardownClaim() {
    if (typeof state.claimTeardown === "function") {
      const td = state.claimTeardown;
      state.claimTeardown = null;
      try { td(); } catch (_) {}
    }
  }

  async function renderRoute() {
    teardownClaim();
    if (state.debounceTimer) { clearTimeout(state.debounceTimer); state.debounceTimer = null; }
    const routeSeq = ++state.routeSeq;
    let path = window.location.pathname || "/";
    if (path === "/earn" || ((path === "/" || path === "") && window.location.hash === "#how-to-earn")) {
      window.history.replaceState({}, "", "/bounties#how-to-earn");
      path = "/bounties";
    } else if ((path === "/" || path === "") && window.location.hash === "#quickstart") {
      window.history.replaceState({}, "", "/interop#quickstart");
      path = "/interop";
    }
    const hash = window.location.hash || "";
    state.lastPathSearch = path + (window.location.search || "");
    syncCanonical(path);
    try {
      if (path === "/" || path === "") {
        const homeDone = renderHome();
        scrollToHashOrTop(hash);
        await homeDone;
        return;
      } else if (path === "/models") await renderModels();
      else if (path === "/datasets") await renderDatasets();
      else if (path.startsWith("/datasets/")) {
        const rest = path.slice("/datasets/".length), slash = rest.indexOf("/");
        if (slash <= 0 || slash === rest.length - 1) return renderError(404, "Dataset not found");
        await renderDatasetDetail(decodeURIComponent(rest.slice(0, slash)), rest.slice(slash + 1).split("/").map(decodeURIComponent).join("/"));
      } else if (path === "/needs-seeders") await renderNeedsSeeders();
      else if (path.startsWith("/models/")) {
        const rest = path.slice("/models/".length), slash = rest.indexOf("/");
        if (slash <= 0 || slash === rest.length - 1) return renderError(404, "Model not found");
        await renderModelDetail(decodeURIComponent(rest.slice(0, slash)), rest.slice(slash + 1).split("/").map(decodeURIComponent).join("/"));
      } else if (path === "/bounties") await renderBounties();
      else if (path.startsWith("/bounties/")) await renderBountyDetail(decodeURIComponent(path.slice("/bounties/".length)));
      else if (path === "/claim") await renderClaim();
      else if (path === "/publish") await renderPublish();
      else if (path.startsWith("/publishers/")) await renderPublisher(decodeURIComponent(path.slice("/publishers/".length)));
      else if (path === "/interop") await renderInterop();
      else renderError(404, "Page not found");
      if (routeSeq !== state.routeSeq) return;
      scrollToHashOrTop(hash);
    } catch (err) {
      if (routeSeq !== state.routeSeq) return;
      renderError((err && err.status) || 500, (err && err.message) || "Failed to load catalog data");
    }
  }

  state.customRelay = loadCustomRelay();
  updateNetworkToggleLabel();

  if (netToggle && netDrawer) {
    netToggle.addEventListener("click", async () => {
      state.networkOpen = !state.networkOpen;
      if (state.networkOpen && !state.lastStats) {
        try { state.lastStats = await apiGet("/api/v1/stats"); } catch (_) {}
      }
      paintNetworkDrawer();
    });
  }

  document.querySelectorAll('a[data-nav="1"]').forEach((a) => {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
      ev.preventDefault();
      navigate(a.getAttribute("href") || "/");
    });
  });
  window.addEventListener("popstate", () => {
    const curPathSearch = (window.location.pathname || "/") + (window.location.search || "");
    if (curPathSearch === state.lastPathSearch) {
      const hash = window.location.hash || "";
      if (
        window.location.pathname === "/earn" ||
        ((window.location.pathname === "/" || window.location.pathname === "") &&
          (hash === "#how-to-earn" || hash === "#quickstart"))
      ) {
        renderRoute();
        return;
      }
      scrollToHashOrTop(hash);
      return;
    }
    renderRoute();
  });
  renderRoute();
})();
