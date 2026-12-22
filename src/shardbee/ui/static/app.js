(function () {
  "use strict";

  const SESSION_KEY = "shardbee_ui_session_v1";
  const SESSION_HEADER = "X-ShardBee-Session";
  const POLL_MS = 2500;
  const appRoot = document.getElementById("app");
  const APP_NAME = (appRoot && appRoot.dataset.appName) || "shardbee";

  const state = {
    token: null,
    view: "overview",
    paused: false,
    pollTimer: null,
    pollInFlight: false,
    overview: null,
    swarmFilter: { q: "", role: "", mode: "" },
    swarmsInit: false,
    expandedBtmhs: new Set(),
    fileDetails: new Map(),
    adoptDefault: "",
    adoptBusy: false,
    adoptResult: null,
    adoptFormInit: false,
    modelQuery: "",
    models: [],
    modelsInit: false,
    modelsLoaded: false,
    modelDebounce: null,
    bounties: null,
    pendingRemove: null,
  };

  const dom = {
    pill: document.getElementById("daemon-pill"),
    nav: document.getElementById("main-nav"),
    actions: document.getElementById("topbar-actions"),
    btnPause: document.getElementById("btn-pause"),
    btnRefresh: document.getElementById("btn-refresh"),
    btnLogout: document.getElementById("btn-logout"),
    locked: document.getElementById("locked-view"),
    lockedMsg: document.getElementById("locked-msg"),
    lockedCmd: document.getElementById("locked-cli-cmd"),
    lockedSsh: document.getElementById("locked-ssh-note"),
    toast: document.getElementById("toast"),
    removeDialog: document.getElementById("remove-dialog"),
    removeTarget: document.getElementById("remove-target"),
    removeNotice: document.getElementById("remove-notice"),
    removeCancel: document.getElementById("remove-cancel"),
    removeConfirm: document.getElementById("remove-confirm"),
    views: {
      overview: document.getElementById("view-overview"),
      swarms: document.getElementById("view-swarms"),
      adopt: document.getElementById("view-adopt"),
      models: document.getElementById("view-models"),
      bounties: document.getElementById("view-bounties"),
    },
  };

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else if (k === "checked") node.checked = Boolean(v);
        else if (k === "disabled") node.disabled = Boolean(v);
        else if (k === "value") node.value = String(v);
        else if (k === "styleWidth") node.style.width = String(v);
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

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function badge(text, tone) {
    return el("span", { class: tone ? "badge badge-" + tone : "badge", text });
  }

  function makeCard(title, rightNode, ...children) {
    return el(
      "div",
      { class: "card" },
      el("div", { class: "card-header" }, el("h2", { class: "card-title", text: title }), rightNode),
      ...children
    );
  }

  function makeTable(headers, rowNodes) {
    const thead = el("thead", null, el("tr", null, ...headers.map((h) => el("th", { text: h }))));
    const tbody = el("tbody", null, ...rowNodes);
    return el("div", { class: "table-wrap" }, el("table", null, thead, tbody));
  }

  function fmtBytes(n) {
    let val = Number(n) || 0;
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    while (val >= 1024 && i < units.length - 1) {
      val /= 1024;
      i += 1;
    }
    return (i === 0 ? String(Math.round(val)) : val.toFixed(val >= 100 ? 0 : 1)) + " " + units[i];
  }

  function fmtRate(bps) {
    return fmtBytes(bps) + "/s";
  }

  function fmtDuration(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (h > 0) return h + "h " + m + "m";
    if (m > 0) return m + "m " + (s % 60) + "s";
    return (s % 60) + "s";
  }

  function shortHex(h) {
    return h && h.length > 16 ? h.slice(0, 10) + "..." + h.slice(-6) : h || "";
  }

  let toastTimer = null;
  function notify(msg) {
    dom.toast.textContent = msg;
    dom.toast.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => dom.toast.classList.add("hidden"), 3200);
  }

  function copyBtn(label, text) {
    const btn = el("button", { type: "button", class: "btn btn-sm", text: label });
    btn.addEventListener("click", () => {
      const done = () => {
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = label; }, 1200);
        notify("Copied to clipboard");
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(() => notify("Copy failed"));
      } else {
        const ta = el("textarea", { value: text });
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand("copy"); done(); } catch (_) { notify("Copy failed"); }
        document.body.removeChild(ta);
      }
    });
    return btn;
  }

  async function api(method, path, body) {
    const headers = state.token ? { [SESSION_HEADER]: state.token } : {};
    const opts = { method, headers, credentials: "omit" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    let data = {};
    try { data = await resp.json(); } catch (_) {}
    if (resp.status === 401 && path !== "/ui/api/session") {
      lockSession("Your UI session expired or the daemon restarted. Run `" + APP_NAME + " ui` for a fresh login link.");
      throw new Error("unauthorized");
    }
    if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
    return data;
  }

  function setPill(text, tone) {
    dom.pill.textContent = text;
    dom.pill.className = tone ? "badge badge-" + tone : "badge";
  }

  function isLiveView() {
    return state.view === "overview" || state.view === "swarms";
  }

  function closeRemoveDialog() {
    state.pendingRemove = null;
    if (typeof dom.removeDialog.close === "function") {
      if (dom.removeDialog.open) dom.removeDialog.close();
    } else {
      dom.removeDialog.removeAttribute("open");
    }
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function schedulePoll(delay) {
    stopPolling();
    if (!state.token || state.paused || document.hidden || !isLiveView()) return;
    state.pollTimer = setTimeout(runPollTick, delay !== undefined ? delay : POLL_MS);
  }

  function lockSession(message) {
    state.token = null;
    try { window.sessionStorage.removeItem(SESSION_KEY); } catch (_) {}
    stopPolling();
    closeRemoveDialog();
    setPill("Locked", "warn");
    dom.nav.classList.add("hidden");
    dom.actions.classList.add("hidden");
    Object.values(dom.views).forEach((s) => s.classList.add("hidden"));
    dom.locked.classList.remove("hidden");
    if (message) dom.lockedMsg.textContent = message;
    dom.lockedCmd.textContent = APP_NAME + " ui\n# Headless / SSH:\n" + APP_NAME + " ui --no-open";
    dom.lockedSsh.textContent = "Remote over SSH? Forward the same loopback port first: ssh -L 7879:127.0.0.1:7879 <host>";
  }

  function unlockSession(token) {
    state.token = token;
    try { window.sessionStorage.setItem(SESSION_KEY, token); } catch (_) {}
    dom.locked.classList.add("hidden");
    dom.nav.classList.remove("hidden");
    dom.actions.classList.remove("hidden");
    setPill("Connected", "ok");
    switchView(state.view);
  }

  async function runPollTick() {
    if (!state.token || state.pollInFlight || document.hidden || !isLiveView()) return;
    state.pollInFlight = true;
    try {
      await refreshActiveView();
      if (state.token) setPill(state.paused ? "Paused" : "Live", state.paused ? "warn" : "ok");
    } catch (err) {
      if (state.token && err && err.message !== "unauthorized") setPill("Error", "err");
    } finally {
      state.pollInFlight = false;
      if (state.token && !state.paused && !document.hidden && isLiveView()) schedulePoll(POLL_MS);
    }
  }

  async function refreshActiveView() {
    if (state.view === "overview" || state.view === "swarms") {
      state.overview = await api("GET", "/ui/api/overview");
      if (state.view === "overview") renderOverview();
      else {
        const present = new Set((state.overview.torrents || []).map((t) => t.btmh));
        for (const btmh of Array.from(state.expandedBtmhs)) {
          if (!present.has(btmh)) {
            state.expandedBtmhs.delete(btmh);
            state.fileDetails.delete(btmh);
          } else {
            try {
              state.fileDetails.set(btmh, await api("GET", "/ui/api/torrents/" + btmh + "/files"));
            } catch (err) {
              if (err && err.message === "unauthorized") throw err;
            }
          }
        }
        renderSwarms();
      }
    } else if (state.view === "adopt") {
      if (!state.adoptFormInit && !state.adoptDefault) {
        const d = await api("GET", "/ui/api/adopt/default");
        state.adoptDefault = d.hf_cache_dir || "";
      }
      renderAdopt();
    } else if (state.view === "models") {
      const qs = new URLSearchParams({ q: state.modelQuery, limit: "100" });
      state.models = (await api("GET", "/ui/api/models?" + qs.toString())).models || [];
      state.modelsLoaded = true;
      renderModels();
    } else if (state.view === "bounties") {
      state.bounties = await api("GET", "/ui/api/bounties");
      renderBounties();
    }
  }

  function switchView(name) {
    state.view = name;
    dom.nav.querySelectorAll(".nav-tab").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    Object.entries(dom.views).forEach(([k, sec]) => sec.classList.toggle("hidden", k !== name));
    stopPolling();
    refreshActiveView()
      .then(() => {
        if (!state.token) return;
        if (isLiveView()) {
          setPill(state.paused ? "Paused" : "Live", state.paused ? "warn" : "ok");
          schedulePoll(POLL_MS);
        } else {
          setPill(state.paused ? "Paused" : "Connected", state.paused ? "warn" : "ok");
        }
      })
      .catch((e) => {
        if (e && e.message !== "unauthorized") notify(e.message);
      });
  }

  function renderOverview() {
    const sec = dom.views.overview;
    clear(sec);
    const ov = state.overview;
    if (!ov) {
      sec.appendChild(el("div", { class: "card muted", text: "Loading daemon telemetry..." }));
      return;
    }
    if (!ov.seed_enabled) {
      sec.appendChild(
        el(
          "div",
          { class: "banner banner-warn" },
          el("span", { text: "Seeding is disabled (--no-seed). Downloads work normally, and completed releases pause automatically without uploading." }),
          badge("NO-SEED", "warn")
        )
      );
    }
    const kpi = (lbl, val, sub, monoVal) =>
      el(
        "div",
        { class: "card" },
        el("div", { class: "kpi-label", text: lbl }),
        el("div", { class: monoVal ? "kpi-value mono" : "kpi-value", text: val }),
        el("div", { class: "kpi-sub", text: sub })
      );
    sec.appendChild(
      el(
        "div",
        { class: "grid-4" },
        kpi("Daemon Health", ov.seed_enabled ? "Seeding On" : "Download Only", "PID " + ov.pid + " · BT :" + ov.bt_port),
        kpi("Swarm Throughput", fmtRate(ov.download_rate) + " ↓", fmtRate(ov.upload_rate) + " ↑ · " + ov.num_peers + " peers"),
        kpi("Tracked Releases", ov.serving_torrents + " / " + ov.tracked_torrents, "Serving / Tracked · " + ov.active_bounties + " active bounties"),
        kpi("HF Proxy Endpoint", ov.proxy_url, ov.caps.max_upload_bps > 0 ? "Upload cap: " + fmtRate(ov.caps.max_upload_bps) : "Upload cap: Unlimited", true)
      )
    );

    const storPct = ov.caps.max_storage_bytes > 0 ? Math.min(100, Math.round((ov.managed_bytes / ov.caps.max_storage_bytes) * 100)) : 0;
    const actPct = ov.caps.max_active_torrents > 0 ? Math.min(100, Math.round((ov.active_torrents / ov.caps.max_active_torrents) * 100)) : 0;
    sec.appendChild(
      el(
        "div",
        { class: "grid-2" },
        makeCard(
          "Managed Storage Cap",
          badge(storPct + "%", storPct > 85 ? "warn" : "amber"),
          el("div", { class: "muted mono", text: fmtBytes(ov.managed_bytes) + " / " + fmtBytes(ov.caps.max_storage_bytes) + " (min free " + fmtBytes(ov.caps.min_free_bytes) + ")" }),
          el("div", { class: "gauge" }, el("div", { class: "gauge-fill", styleWidth: storPct + "%" }))
        ),
        makeCard(
          "Active Torrents Cap",
          badge(ov.active_torrents + " / " + ov.caps.max_active_torrents, actPct > 85 ? "warn" : "ok"),
          el("div", { class: "muted", text: "LRU eviction protects pinned releases, active leases, and active bounty enrollments." }),
          el("div", { class: "gauge" }, el("div", { class: "gauge-fill", styleWidth: actPct + "%" }))
        )
      )
    );

    const tout = ov.hf_timeout || 60;
    const qProxy = "'" + String(ov.proxy_url || "").replace(/'/g, "'\\''") + "'";
    const snippets = [
      ["Shell Environment", "export HF_ENDPOINT=" + qProxy + "\nexport HF_HUB_DOWNLOAD_TIMEOUT=" + tout],
      ["transformers (Python)", 'from transformers import AutoConfig, AutoTokenizer\n\ncfg = AutoConfig.from_pretrained("npub1.../my-model")\ntok = AutoTokenizer.from_pretrained("npub1.../my-model")'],
      ["llama.cpp", "HF_ENDPOINT=" + qProxy + " HF_HUB_DOWNLOAD_TIMEOUT=" + tout + " llama-cli -hf npub1.../my-model:Q4_K_M"],
      ["vLLM", "HF_ENDPOINT=" + qProxy + " HF_HUB_DOWNLOAD_TIMEOUT=" + tout + " vllm serve npub1.../my-model"],
    ];
    const quickNodes = [];
    for (const [label, code] of snippets) {
      quickNodes.push(el("div", { class: "snippet-head" }, el("strong", { text: label }), copyBtn("Copy", code)));
      quickNodes.push(el("div", { class: "code-block" }, el("pre", { text: code })));
    }
    sec.appendChild(makeCard("Drop-In HF_ENDPOINT Quickstart", badge("Zero Client Changes", "amber"), ...quickNodes));
  }

  function statusTone(st) {
    if (st === "seeding" || st === "verified") return "ok";
    if (st === "downloading") return "info";
    if (st === "checking") return "warn";
    if (st === "failed") return "err";
    return st === "skipped_unsafe" || st === "skipped_unlisted" ? "skip" : "";
  }

  function renderShardDetailPanel(btmh) {
    const det = state.fileDetails.get(btmh);
    if (!det) return el("div", { class: "muted", text: "Loading per-file shard coverage..." });
    const box = el("div");
    if (!det.coverage_known) {
      box.appendChild(el("div", { class: "banner banner-warn", text: "Local .torrent metadata is unavailable; per-file shard coverage cannot be computed yet." }));
    }
    const totalSafe = det.safe_total_bytes || 0;
    let okB = 0;
    let dlB = 0;
    let chkB = 0;
    let errB = 0;
    for (const f of det.files || []) {
      if (f.status === "seeding" || f.status === "verified") okB += f.size;
      else if (f.status === "downloading") dlB += f.done_bytes;
      else if (f.status === "checking") chkB += f.done_bytes;
      else if (f.status === "failed") errB += f.size;
    }
    const pct = (b) => (totalSafe > 0 ? ((b / totalSafe) * 100).toFixed(2) + "%" : "0%");
    const summary = el(
      "div",
      { class: "badges-row" },
      badge("Safe verified: " + det.verified_files + "/" + det.safe_total_files + " files (" + fmtBytes(det.verified_bytes) + " / " + fmtBytes(totalSafe) + ")", "ok"),
      badge("Mode: " + det.mode, "info"),
      det.skipped_unsafe_count > 0 ? badge(det.skipped_unsafe_count + " excluded by safety policy (priority 0)", "skip") : null,
      det.skipped_unlisted_count > 0 ? badge(det.skipped_unlisted_count + " unlisted external", "warn") : null
    );
    box.appendChild(summary);
    box.appendChild(
      el(
        "div",
        { class: "shard-bar", title: "Safe manifest coverage (policy-excluded files omitted from denominator)" },
        el("div", { class: "shard-seg-ok", styleWidth: pct(okB) }),
        el("div", { class: "shard-seg-info", styleWidth: pct(dlB) }),
        el("div", { class: "shard-seg-warn", styleWidth: pct(chkB) }),
        el("div", { class: "shard-seg-err", styleWidth: pct(errB) })
      )
    );
    const rows = (det.files || []).map((f) => {
      const fpct = f.size > 0 ? Math.min(100, Math.round((f.done_bytes / f.size) * 100)) + "%" : (f.status === "seeding" || f.status === "verified" ? "100%" : "0%");
      return el(
        "tr",
        null,
        el("td", { class: "mono", text: f.path }),
        el("td", null, badge(f.role || "file", "")),
        el("td", { class: "mono", text: fmtBytes(f.size) }),
        el("td", { class: "mono", text: fmtBytes(f.done_bytes) + " (" + fpct + ")" }),
        el("td", null, badge(f.status, statusTone(f.status))),
        el("td", { class: "subtle", text: f.priority > 0 ? "prio " + f.priority : "prio 0" })
      );
    });
    for (const sf of det.skipped_files || []) {
      const label = sf.status === "skipped_unsafe" ? "excluded by policy" : "unlisted external";
      rows.push(
        el(
          "tr",
          { class: "row-skipped" },
          el("td", { class: "mono", text: sf.path }),
          el("td", null, badge("excluded", "skip")),
          el("td", { class: "mono", text: fmtBytes(sf.size) }),
          el("td", { class: "mono", text: "0 B (0%)" }),
          el("td", null, badge(label, "skip")),
          el("td", { class: "subtle", text: sf.reason || "priority 0" })
        )
      );
    }
    box.appendChild(makeTable(["File", "Role", "Size", "Verified / Done", "Status", "Notes"], rows));
    return box;
  }

  function openRemoveModal(item) {
    state.pendingRemove = item;
    dom.removeTarget.textContent = item.repo + " @ " + item.revision.slice(0, 12) + " (" + item.btmh + ")";
    dom.removeNotice.textContent = item.read_only
      ? "Read-only adoption removal deletes ONLY ShardBee's private symlink view under adopted/. Your Hugging Face cache blobs are never modified or deleted."
      : "Removes this release from ShardBee tracking and stops the torrent. Managed files remain intact on disk under data/torrents/" + item.btmh + " (the browser UI never deletes managed files).";
    if (typeof dom.removeDialog.showModal === "function") dom.removeDialog.showModal();
    else dom.removeDialog.setAttribute("open", "open");
  }

  async function toggleExpand(btmh) {
    if (state.expandedBtmhs.has(btmh)) {
      state.expandedBtmhs.delete(btmh);
      renderSwarms();
      return;
    }
    state.expandedBtmhs.add(btmh);
    renderSwarms();
    try {
      state.fileDetails.set(btmh, await api("GET", "/ui/api/torrents/" + btmh + "/files"));
      renderSwarms();
    } catch (err) {
      if (err && err.message !== "unauthorized") notify(err.message);
    }
  }

  async function togglePin(item) {
    try {
      if (item.pinned) await api("DELETE", "/ui/api/torrents/" + item.btmh + "/pin");
      else await api("POST", "/ui/api/torrents/" + item.btmh + "/pin", {});
      notify((item.pinned ? "Unpinned " : "Pinned ") + item.repo);
      await refreshActiveView();
    } catch (err) {
      if (err && err.message !== "unauthorized") notify("Pin error: " + err.message);
    }
  }

  function renderSwarms() {
    const sec = dom.views.swarms;
    if (!state.swarmsInit) {
      clear(sec);
      const qInput = el("input", {
        id: "swarm-q",
        class: "input input-wide",
        type: "search",
        placeholder: "Filter by repo, HF origin, btmh, or npub...",
        value: state.swarmFilter.q,
        onInput: (e) => { state.swarmFilter.q = e.target.value; renderSwarms(); },
      });
      const makeSel = (label, opts, cur, onChange) => {
        const s = el("select", { class: "select", "aria-label": label }, ...opts.map(([v, t]) => el("option", { value: v, text: t })));
        s.value = cur;
        s.addEventListener("change", (e) => { onChange(e.target.value); renderSwarms(); });
        return s;
      };
      const roleSel = makeSel("Filter by role", [["", "All roles"], ["own", "own (native)"], ["pf", "pf (Pirate Face)"], ["of", "of (OpenFace)"]], state.swarmFilter.role, (v) => { state.swarmFilter.role = v; });
      const modeSel = makeSel("Filter by mode", [["", "All modes"], ["managed", "managed"], ["full_ro", "full_ro"], ["partial_ro", "partial_ro"]], state.swarmFilter.mode, (v) => { state.swarmFilter.mode = v; });
      sec.appendChild(
        makeCard(
          "Swarms & Partial-Cache Shards",
          el("span", { id: "swarms-count", class: "badge badge-amber", text: "0 tracked" }),
          el("div", { class: "toolbar" }, qInput, roleSel, modeSel),
          el("div", { id: "swarms-table" })
        )
      );
      state.swarmsInit = true;
    }

    const all = (state.overview && state.overview.torrents) || [];
    const cnt = document.getElementById("swarms-count");
    if (cnt) cnt.textContent = all.length + " tracked";
    const host = document.getElementById("swarms-table");
    if (!host) return;
    clear(host);

    const ql = state.swarmFilter.q.trim().toLowerCase();
    const filtered = all.filter((it) => {
      if (state.swarmFilter.role && it.role !== state.swarmFilter.role) return false;
      if (state.swarmFilter.mode && it.mode !== state.swarmFilter.mode) return false;
      return !ql || [it.repo, it.hf_repo, it.btmh, it.npub].some((s) => (s || "").toLowerCase().includes(ql));
    });

    const rows = [];
    for (const it of filtered) {
      const expanded = state.expandedBtmhs.has(it.btmh);
      const pct = Math.min(100, Math.round((Number(it.progress) || 0) * 100));
      const badges = el(
        "div",
        { class: "badges-row" },
        it.role ? badge(it.role, it.role === "own" ? "amber" : "info") : null,
        badge(it.mode || (it.read_only ? "full_ro" : "managed"), ""),
        it.serving ? badge("serving", "ok") : null,
        it.pinned ? badge("pinned", "amber") : null,
        it.has_active_bounty ? badge("active bounty", "warn") : null,
        it.leased ? badge("leased", "info") : null
      );
      rows.push(
        el(
          "tr",
          { class: "row-expandable" },
          el(
            "td",
            null,
            el("div", null, el("strong", { text: it.repo }), it.hf_repo ? el("span", { class: "subtle", text: " (" + it.hf_repo + ")" }) : null),
            el("div", { class: "mono subtle", text: shortHex(it.npub || it.pubkey) + " · " + shortHex(it.btmh) }),
            badges
          ),
          el(
            "td",
            null,
            el("div", { class: "mono", text: pct + "% · " + it.verified_files + "/" + it.total_files + " files" }),
            el("div", { class: "subtle mono", text: fmtBytes(it.verified_bytes) + " / " + fmtBytes(it.total_bytes) }),
            el("div", { class: "gauge" }, el("div", { class: "gauge-fill", styleWidth: pct + "%" }))
          ),
          el("td", { class: "mono" }, el("div", { text: fmtRate(it.download_rate) + " ↓ / " + fmtRate(it.upload_rate) + " ↑" }), el("div", { class: "subtle", text: it.num_peers + " peers · " + it.state })),
          el(
            "td",
            null,
            el(
              "div",
              { class: "actions-cell" },
              el("button", { type: "button", class: "btn btn-sm", text: expanded ? "Hide Shards" : "Shards", onClick: () => toggleExpand(it.btmh) }),
              el("button", { type: "button", class: "btn btn-sm", text: it.pinned ? "Unpin" : "Pin", disabled: it.pinned && it.has_active_bounty, onClick: () => togglePin(it) }),
              el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Remove", disabled: it.has_active_bounty || it.leased, onClick: () => openRemoveModal(it) })
            )
          )
        )
      );
      if (expanded) rows.push(el("tr", { class: "row-detail" }, el("td", { colspan: "4" }, renderShardDetailPanel(it.btmh))));
    }

    host.appendChild(
      rows.length
        ? makeTable(["Release & Publisher", "Coverage", "Rates & State", "Actions"], rows)
        : el("p", { class: "muted", text: all.length ? "No tracked releases match the current filter." : "No releases tracked yet. Pull a model via HF_ENDPOINT or adopt an existing HF cache." })
    );
  }

  function renderAdopt() {
    const sec = dom.views.adopt;
    if (state.adoptFormInit) return;
    clear(sec);
    const pathInput = el("input", { id: "adopt-dir", class: "input input-wide mono", type: "text", value: state.adoptDefault, placeholder: state.adoptDefault || "Default HF hub cache directory" });
    const chkPartial = el("input", { id: "adopt-partial", type: "checkbox" });
    const chkPin = el("input", { id: "adopt-pin", type: "checkbox" });
    const submitBtn = el("button", { id: "adopt-submit", type: "submit", class: "btn btn-primary", text: "Scan & Adopt" });
    const busySpan = el("span", { id: "adopt-busy", class: "hidden muted" }, el("span", { class: "spinner" }), " Verifying files...");

    const form = el(
      "form",
      { id: "adopt-form" },
      el("div", { class: "toolbar" }, pathInput, submitBtn, busySpan),
      el(
        "div",
        { class: "grid-2" },
        el("label", { class: "check-card" }, chkPartial, el("div", null, el("strong", { text: "Opt-in partial cache adoption (--partial)" }), el("div", { class: "subtle", text: "Admit whole verified files from incomplete snapshots without fetching missing gaps. Paid bounties still require full coverage." }))),
        el("label", { class: "check-card" }, chkPin, el("div", null, el("strong", { text: "Pin adopted releases (--pin)" }), el("div", { class: "subtle", text: "Protect adopted entries from automatic LRU eviction." })))
      )
    );
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.adoptBusy) return;
      state.adoptBusy = true;
      submitBtn.disabled = true;
      busySpan.classList.remove("hidden");
      try {
        state.adoptResult = await api("POST", "/ui/api/adopt", {
          hf_cache_dir: pathInput.value.trim() || null,
          partial: chkPartial.checked,
          pin: chkPin.checked,
        });
        notify("Adoption scan finished: " + (state.adoptResult.adopted || []).length + " adopted");
        renderAdoptResults();
      } catch (err) {
        if (err && err.message !== "unauthorized") notify("Adopt failed: " + err.message);
      } finally {
        state.adoptBusy = false;
        submitBtn.disabled = false;
        busySpan.classList.add("hidden");
      }
    });

    sec.appendChild(
      makeCard(
        "Adopt Local Hugging Face Cache (Read-Only)",
        badge("Zero Blob Copies", "ok"),
        el("p", { class: "muted", text: "Scan a local HF hub cache directory, cryptographically verify files against locally indexed manifests, and seed read-only via private symlinks without copying weights." }),
        form
      )
    );
    sec.appendChild(el("div", { id: "adopt-results" }));
    state.adoptFormInit = true;
    renderAdoptResults();
  }

  function renderAdoptResults() {
    const host = document.getElementById("adopt-results");
    if (!host || !state.adoptResult) return;
    clear(host);
    const adopted = state.adoptResult.adopted || [];
    const rejEntries = Object.entries(state.adoptResult.rejected || {});
    const adBody = adopted.length
      ? makeTable(
          ["Repo", "BTMH", "Mode", "Verified", "Status"],
          adopted.map((a) =>
            el(
              "tr",
              null,
              el("td", { class: "mono", text: a.repo_id }),
              el("td", { class: "mono", text: shortHex(a.btmh) }),
              el("td", null, badge(a.partial ? "partial_ro" : "full_ro", a.partial ? "warn" : "ok")),
              el("td", { class: "mono", text: a.verified_files + "/" + a.total_files + " (" + fmtBytes(a.verified_bytes) + ")" }),
              el("td", null, badge(a.serving ? "serving" : "registered", a.serving ? "ok" : "info"))
            )
          )
        )
      : el("p", { class: "muted", text: "No new snapshots adopted." });
    host.appendChild(makeCard("Adopted Snapshots", badge(String(adopted.length), adopted.length ? "ok" : ""), adBody));

    if (rejEntries.length) {
      const rjBody = makeTable(
        ["Snapshot", "Reason"],
        rejEntries.map(([k, reason]) => el("tr", null, el("td", { class: "mono", text: k }), el("td", { class: "muted", text: reason })))
      );
      host.appendChild(makeCard("Rejected Candidates", badge(String(rejEntries.length), "err"), rjBody));
    }
  }

  function renderModels() {
    const sec = dom.views.models;
    if (!state.modelsInit) {
      clear(sec);
      const inp = el("input", {
        id: "model-search",
        class: "input input-wide",
        type: "search",
        placeholder: "Search local index by repo, HF origin, or SPDX license...",
        value: state.modelQuery,
        onInput: (e) => {
          state.modelQuery = e.target.value;
          if (state.modelDebounce) clearTimeout(state.modelDebounce);
          state.modelDebounce = setTimeout(() => refreshActiveView().catch((err) => { if (err && err.message !== "unauthorized") notify(err.message); }), 260);
        },
      });
      sec.appendChild(
        makeCard(
          "Local Model Index",
          badge("Local Only · Trust Ranked", "amber"),
          el("div", { class: "toolbar" }, inp, el("span", { id: "models-count", class: "badge", text: "0 shown" })),
          el("div", { id: "models-table" })
        )
      );
      state.modelsInit = true;
    }

    const cnt = document.getElementById("models-count");
    if (cnt) cnt.textContent = state.models.length + " shown";
    const host = document.getElementById("models-table");
    if (!host) return;
    clear(host);

    const trustTone = (t) => (t === "local_alias" || t === "nip51" ? "ok" : (t === "tofu" || t === "trusted_bridge" ? "info" : "warn"));
    let bodyNode;
    if (!state.modelsLoaded) bodyNode = el("p", { class: "muted", text: "Searching local SQLite index..." });
    else if (!state.models.length) bodyNode = el("p", { class: "muted", text: "No locally indexed manifests match your query." });
    else {
      bodyNode = makeTable(
        ["Model & Trust", "License", "Files / Size", "Copy"],
        state.models.map((m) =>
          el(
            "tr",
            null,
            el(
              "td",
              null,
              el("div", null, el("strong", { text: m.repo }), m.hf_repo ? el("span", { class: "subtle", text: " (" + m.hf_repo + ")" }) : null),
              el("div", { class: "mono subtle", text: shortHex(m.npub) + " · " + m.revision.slice(0, 12) }),
              el(
                "div",
                { class: "badges-row" },
                badge(m.trust, trustTone(m.trust)),
                badge(m.verified ? "verified" : "pending", m.verified ? "ok" : "warn"),
                badge(m.role || "own", ""),
                m.serving ? badge("serving", "ok") : (m.tracked ? badge("tracked", "info") : null)
              )
            ),
            el("td", { class: "mono", text: m.license }),
            el("td", { class: "mono", text: m.file_count + " files · " + fmtBytes(m.total_bytes) }),
            el("td", null, el("div", { class: "actions-cell" }, copyBtn("Copy ID", m.canonical_id), copyBtn("Copy Pull Cmd", m.pull_command)))
          )
        )
      );
    }
    host.appendChild(bodyNode);
  }

  function offerDisplayStatus(o, nowSec) {
    if (o.status === "paused" || o.status === "closed") return [o.status, ""];
    if (o.active_now) return ["active", "ok"];
    if (typeof o.end_at === "number" && nowSec >= o.end_at) return ["expired", ""];
    if (typeof o.start_at === "number" && nowSec < o.start_at) return ["scheduled", "info"];
    return [o.status || "inactive", ""];
  }

  function renderBounties() {
    const sec = dom.views.bounties;
    clear(sec);
    const bv = state.bounties;
    if (!bv) {
      sec.appendChild(el("div", { class: "card muted", text: "Loading local bounty & ledger snapshot..." }));
      return;
    }

    sec.appendChild(
      el(
        "div",
        { class: "banner banner-info" },
        el("span", { text: bv.note || "Read-only local view. ShardBee never auto-pays and makes zero outbound network requests from the UI." }),
        badge("READ-ONLY · ZERO NETWORK", "info")
      )
    );

    const enrolls = bv.enrolments || [];
    sec.appendChild(
      makeCard(
        "Active Seeder Enrollments",
        badge(String(enrolls.length), "amber"),
        enrolls.length
          ? makeTable(
              ["Bounty ID", "Release", "BTMH", "Expiry"],
              enrolls.map((e) => el("tr", null, el("td", { class: "mono", text: e.bounty_id }), el("td", { text: e.repo || shortHex(e.btmh) }), el("td", { class: "mono", text: shortHex(e.btmh) }), el("td", null, badge("expires in " + fmtDuration(e.expires_in_s), "warn"))))
            )
          : el("p", { class: "muted", text: "No active paid bounty enrollments on this daemon." })
      )
    );

    const offers = bv.offers || [];
    const nowSec = Math.floor(Date.now() / 1000);
    sec.appendChild(
      makeCard(
        "Locally Verified Bounty Offers",
        badge(String(offers.length), ""),
        offers.length
          ? makeTable(
              ["Bounty ID", "Asset", "Reward / Budget", "Terms", "Status"],
              offers.map((o) => {
                const [oLabel, oTone] = offerDisplayStatus(o, nowSec);
                return el(
                  "tr",
                  null,
                  el("td", { class: "mono", text: o.bounty_id }),
                  el("td", { class: "mono", text: o.chain_asset }),
                  el("td", { class: "mono", text: o.amount_per_epoch + " / epoch · budget " + o.budget }),
                  el("td", { class: "mono", text: o.max_slots + " slots · " + fmtDuration(o.epoch_length_s) }),
                  el("td", null, badge(oLabel, oTone))
                );
              })
            )
          : el("p", { class: "muted", text: "No verified local bounty offer events cached." })
      )
    );

    const led = bv.ledger || { available: false };
    const ledChildren = [];
    if (!led.available) {
      ledChildren.push(el("p", { class: "muted", text: led.reason || "No local payment ledger file present." }));
    } else {
      const bal = led.unpaid_balances || [];
      const held = led.held_awards || [];
      const intents = led.intents || [];
      const chains = led.chains || [];
      ledChildren.push(el("h3", { class: "card-title", text: "Unpaid Accrued Balances (" + bal.length + ")" }));
      ledChildren.push(
        bal.length
          ? makeTable(["Asset", "Address", "Amount"], bal.map((b) => el("tr", null, el("td", { class: "mono", text: b.ticker }), el("td", { class: "mono", text: b.payout_address }), el("td", { class: "mono", text: b.amount }))))
          : el("p", { class: "subtle", text: "No unbatched unpaid balances." })
      );
      if (held.length) {
        ledChildren.push(el("h3", { class: "card-title", text: "Held Awards (" + held.length + ")" }));
        ledChildren.push(
          makeTable(["Award", "Amount", "Reason"], held.map((h) => el("tr", null, el("td", { class: "mono", text: h.award_id.slice(0, 12) }), el("td", { class: "mono", text: h.ticker + " " + h.amount }), el("td", { class: "muted", text: h.hold_reason || "held" }))))
        );
      }
      ledChildren.push(el("h3", { class: "card-title", text: "Payout Intents (" + intents.length + ")" }));
      ledChildren.push(
        intents.length
          ? makeTable(
              ["Intent", "Status", "Total", "Manual Guidance"],
              intents.map((it) =>
                el(
                  "tr",
                  null,
                  el("td", { class: "mono", text: it.intent_id.slice(0, 14) }),
                  el("td", null, badge(it.status, it.status === "done" ? "ok" : (it.status === "ambiguous" ? "err" : "warn"))),
                  el("td", { class: "mono", text: it.total_requested + " " + it.ticker + " (" + it.recipient_count + " addr)" }),
                  el(
                    "td",
                    { class: "subtle" },
                    it.state_note ? el("div", { text: it.state_note }) : null,
                    it.cli_hint ? el("div", { text: it.cli_hint }) : null
                  )
                )
              )
            )
          : el("p", { class: "subtle", text: "No payout intents recorded." })
      );
      if (chains.length) {
        ledChildren.push(el("h3", { class: "card-title", text: "Configured Chains (" + chains.length + ")" }));
        ledChildren.push(el("div", { class: "badges-row" }, ...chains.map((c) => badge(c.ticker + " · min " + c.min_payout + " (" + c.native_coin + ")", ""))));
      }
      if (bv.manual_approval_note) ledChildren.push(el("p", { class: "subtle", text: bv.manual_approval_note }));
      if (bv.cli_reconcile_cmd) {
        ledChildren.push(el("div", { class: "snippet-head" }, el("strong", { text: "Manual CLI Reconciliation" }), copyBtn("Copy", bv.cli_reconcile_cmd)));
        ledChildren.push(el("div", { class: "code-block" }, el("pre", { text: bv.cli_reconcile_cmd })));
      }
    }
    sec.appendChild(makeCard("Sponsor Payment Ledger (Read-Only)", badge(led.available ? "Available" : "Not Present", led.available ? "ok" : ""), ...ledChildren));
  }

  dom.nav.querySelectorAll(".nav-tab").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  dom.btnPause.addEventListener("click", () => {
    state.paused = !state.paused;
    dom.btnPause.textContent = state.paused ? "Resume" : "Pause";
    if (state.paused) {
      stopPolling();
      setPill("Paused", "warn");
    } else {
      setPill(isLiveView() ? "Live" : "Connected", "ok");
      schedulePoll(50);
    }
  });
  dom.btnRefresh.addEventListener("click", () => refreshActiveView().then(() => notify("Refreshed")).catch((e) => { if (e && e.message !== "unauthorized") notify(e.message); }));
  dom.btnLogout.addEventListener("click", async () => {
    try { await api("DELETE", "/ui/api/session"); } catch (_) {}
    lockSession("Signed out. Run `" + APP_NAME + " ui` to open a new session.");
  });
  dom.removeCancel.addEventListener("click", closeRemoveDialog);
  dom.removeConfirm.addEventListener("click", async () => {
    const item = state.pendingRemove;
    if (!item) return;
    dom.removeConfirm.disabled = true;
    try {
      await api("DELETE", "/ui/api/torrents/" + item.btmh, { confirm: item.btmh });
      state.expandedBtmhs.delete(item.btmh);
      state.fileDetails.delete(item.btmh);
      closeRemoveDialog();
      notify("Removed " + item.repo);
      await refreshActiveView();
    } catch (err) {
      if (err && err.message !== "unauthorized") notify("Remove failed: " + err.message);
    } finally {
      dom.removeConfirm.disabled = false;
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stopPolling();
    else if (state.token && !state.paused && isLiveView()) schedulePoll(150);
  });

  async function tryHashBootstrap() {
    const hash = window.location.hash || "";
    const nonce = hash.startsWith("#") ? new URLSearchParams(hash.slice(1)).get("n") : null;
    if (!nonce) return false;
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    try {
      const res = await api("POST", "/ui/api/session", { nonce });
      if (res && res.token) {
        unlockSession(res.token);
        return true;
      }
    } catch (err) {
      lockSession("Bootstrap link is invalid or expired (" + (err ? err.message : "error") + "). Run `" + APP_NAME + " ui` for a fresh link.");
      return true;
    }
    return false;
  }

  window.addEventListener("hashchange", () => {
    tryHashBootstrap();
  });

  async function init() {
    if (await tryHashBootstrap()) return;
    let existing = null;
    try { existing = window.sessionStorage.getItem(SESSION_KEY); } catch (_) {}
    if (existing) unlockSession(existing);
    else lockSession("Open this dashboard via `" + APP_NAME + " ui` to obtain a single-use session link.");
  }

  init();
})();
