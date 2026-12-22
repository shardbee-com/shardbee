"""Tests for D3 read-only HF summary backfill snapshot and D4 compact empty model cards."""

from __future__ import annotations

import asyncio
import io
import re
import shutil
import subprocess
from pathlib import Path

from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.hf_summaries import HF_SUMMARY_SNAPSHOT, lookup_hf_summary
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE, PROFILE_PF_HYBRID
from shardbee.manifest import (
    build_manifest_event,
    build_refs_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.summaries import SUMMARY_MAX_CHARS
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    hash_sources_once,
    piece_length,
    profile_torrent_name,
)
from tests.test_summaries import GLIMMER_EXPECTED


def test_hf_summary_snapshot_invariants_and_exact_lookup() -> None:
    assert len(HF_SUMMARY_SNAPSHOT) == 41
    glimmer_gguf_commit = "916bf4e6737f6e99751310a7d4c569f21da516aa"
    glimmer_bf16_commit = "4bc2b4050e6e7ea0d989131dbe55d7eb5b1a72aa"
    assert (
        lookup_hf_summary("meta-models/Muse-Glimmer-1.5-30B-GGUF", glimmer_gguf_commit)
        == GLIMMER_EXPECTED
    )
    assert (
        lookup_hf_summary("meta-models/Muse-Glimmer-1.5-30B-GGUF", glimmer_gguf_commit.upper())
        == GLIMMER_EXPECTED
    )
    assert (
        lookup_hf_summary("meta-models/Muse-Glimmer-1.5-30B", glimmer_bf16_commit)
        == GLIMMER_EXPECTED
    )
    assert (
        lookup_hf_summary("Comfy-Org/Direct3D-v3", "87eb28efa85057d6b2b4843b2641b22df8ede363")
        == "Repackaged model files for ComfyUI."
    )
    assert lookup_hf_summary("meta-models/Muse-Glimmer-1.5-30B-GGUF", "0" * 40) == ""
    assert lookup_hf_summary("other/Muse-Glimmer-1.5-30B-GGUF", glimmer_gguf_commit) == ""
    assert lookup_hf_summary("meta-models/Muse-Glimmer-1.5-30B-GGUF", "not-40-hex") == ""
    assert lookup_hf_summary("", glimmer_gguf_commit) == ""

    disallowed_enrol = "k" + "yc"
    removed_rail = "block" + "bee"
    trademark_sp = "open" + " ai"
    trademark_joined = "open" + "ai"
    for k, val in HF_SUMMARY_SNAPSHOT.items():
        assert len(k) == 64 and all(c in "0123456789abcdef" for c in k)
        assert isinstance(val, str) and 20 <= len(val) <= SUMMARY_MAX_CHARS
        assert "\n" not in val and "\r" not in val and "\t" not in val
        low = val.lower()
        assert "http://" not in low and "https://" not in low
        assert "openface.co" not in low
        assert disallowed_enrol not in low
        assert removed_rail not in low
        assert trademark_sp not in low
        assert trademark_joined not in low


def test_catalog_hf_summary_backfill_list_detail_publisher_historical_and_ssr() -> None:
    kp_legacy = demo_keypair("d3-legacy-pub")
    kp_crawler = demo_keypair("d3-crawler-pub")
    glimmer_gguf_commit = "916bf4e6737f6e99751310a7d4c569f21da516aa"
    glimmer_bf16_commit = "4bc2b4050e6e7ea0d989131dbe55d7eb5b1a72aa"
    qwen_commit = "2e1fd397ee46e1388853d2af2c993145b0f1098a"
    qwen_desc_commit = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
    unmatched_commit = "b" * 40

    def _build_hf_ev(
        kp: object,
        repo: str,
        commit: str,
        *,
        ext: dict[str, object],
        created_at: int,
        seed: str,
    ) -> object:
        files_map = {
            "config.json": _make_json({"seed": seed}),
            "model.safetensors": _make_safetensors(seed),
        }
        rel_paths = sorted(files_map)
        hashed = hash_sources_once(
            [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
            piece_length(sum(len(b) for b in files_map.values())),
            compute_sums=True,
        )
        raw_t, _, btih, btmh = finalize_hybrid_torrent(
            profile_torrent_name(PROFILE_PF_HYBRID, repo=repo), hashed, []
        )
        body = {
            "schema": MANIFEST_SCHEMA,
            "repo": repo,
            "revision": commit,
            "files": [
                {
                    "path": p,
                    "size": hashed.file_sizes[p],
                    "sha256": hashed.file_hashes[p],
                    "role": safety.classify_file_role(p),
                    "pieces_root": hashed.file_roots[p].hex(),
                }
                for p in rel_paths
            ],
            "torrents": [
                {
                    "btih": btih,
                    "btmh": btmh,
                    "profile": PROFILE_PF_HYBRID,
                    "role": "own",
                    "file_map": {p: p for p in rel_paths},
                }
            ],
            "torrent_file": make_torrent_file_entry(raw_t),
            "web_seeds": [],
            "trackers": [],
            "license": "Apache-2.0",
            "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
            "ext": ext,
        }
        return build_manifest_event(kp, body, created_at=created_at)  # type: ignore[arg-type]

    def _build_native_ev(
        kp: object, repo: str, *, ext: dict[str, object], created_at: int, seed: str
    ) -> object:
        files_map = {
            "config.json": _make_json({"native": seed}),
            "model.safetensors": _make_safetensors(seed),
        }
        rel_paths = sorted(files_map)
        hashed = hash_sources_once(
            [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
            piece_length(sum(len(b) for b in files_map.values())),
            compute_sums=True,
        )
        draft = {
            "schema": MANIFEST_SCHEMA,
            "repo": repo,
            "files": [
                {
                    "path": p,
                    "size": hashed.file_sizes[p],
                    "sha256": hashed.file_hashes[p],
                    "role": safety.classify_file_role(p),
                    "pieces_root": hashed.file_roots[p].hex(),
                }
                for p in rel_paths
            ],
            "license": "MIT",
            "ext": ext,
        }
        rev = derive_native_revision(draft)
        raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, [])
        body = {
            **draft,
            "revision": rev,
            "torrents": [
                {
                    "btih": btih,
                    "btmh": btmh,
                    "profile": PROFILE_NATIVE,
                    "role": "own",
                    "file_map": {p: p for p in rel_paths},
                }
            ],
            "torrent_file": make_torrent_file_entry(raw_t),
            "web_seeds": [],
            "trackers": [],
        }
        return build_manifest_event(kp, body, created_at=created_at)  # type: ignore[arg-type]

    ev_gguf_match = _build_hf_ev(
        kp_legacy,
        "meta-models/Muse-Glimmer-1.5-30B-GGUF",
        glimmer_gguf_commit,
        ext={},
        created_at=DEMO_BASE_TS + 10,
        seed="gguf-match",
    )
    ev_gguf_new = _build_hf_ev(
        kp_legacy,
        "meta-models/Muse-Glimmer-1.5-30B-GGUF",
        unmatched_commit,
        ext={},
        created_at=DEMO_BASE_TS + 20,
        seed="gguf-new",
    )
    ev_gguf_refs = build_refs_event(
        kp_legacy,
        "meta-models/Muse-Glimmer-1.5-30B-GGUF",
        {"main": unmatched_commit},
        created_at=DEMO_BASE_TS + 21,
    )
    ev_bf16 = _build_hf_ev(
        kp_crawler,
        "meta-models/Muse-Glimmer-1.5-30B",
        glimmer_bf16_commit,
        ext={"source": "hf_stream"},
        created_at=DEMO_BASE_TS + 30,
        seed="bf16",
    )
    ev_exp_sum = _build_hf_ev(
        kp_legacy,
        "Qwen/Qwen2.5-Coder-1.5B-Instruct",
        qwen_commit,
        ext={"summary": "Explicit signed summary stays."},
        created_at=DEMO_BASE_TS + 40,
        seed="exp-sum",
    )
    ev_exp_desc = _build_hf_ev(
        kp_legacy,
        "Qwen/Qwen2.5-1.5B-Instruct",
        qwen_desc_commit,
        ext={"description": "Explicit signed description stays."},
        created_at=DEMO_BASE_TS + 50,
        seed="exp-desc",
    )
    ev_nat_empty = _build_native_ev(
        kp_legacy, "native-empty", ext={}, created_at=DEMO_BASE_TS + 60, seed="nat-e"
    )
    ev_nat_pop = _build_native_ev(
        kp_legacy,
        "native-pop",
        ext={"summary": "Native model summary intact."},
        created_at=DEMO_BASE_TS + 70,
        seed="nat-p",
    )

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            st = srv.indexer.ingest_events(
                [
                    ev_gguf_match,
                    ev_gguf_new,
                    ev_gguf_refs,
                    ev_bf16,
                    ev_exp_sum,
                    ev_exp_desc,
                    ev_nat_empty,
                    ev_nat_pop,
                ],
                now=DEMO_BASE_TS + 100,
            )
            assert st.accepted == 8

            raw_rows, _ = srv.store.catalog_list_models(limit=20)
            raw_by_repo = {r["repo"]: r for r in raw_rows}
            assert raw_by_repo["meta-models/Muse-Glimmer-1.5-30B"]["summary"] == ""

            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                list_data = await (await cli.get("/api/v1/models?sort=newest&limit=20")).json()
                items = list_data["items"]
                assert [m["repo"] for m in items] == [
                    "native-pop",
                    "native-empty",
                    "Qwen/Qwen2.5-1.5B-Instruct",
                    "Qwen/Qwen2.5-Coder-1.5B-Instruct",
                    "meta-models/Muse-Glimmer-1.5-30B",
                    "meta-models/Muse-Glimmer-1.5-30B-GGUF",
                ]
                by_repo = {m["repo"]: m for m in items}
                assert by_repo["meta-models/Muse-Glimmer-1.5-30B"]["summary"] == GLIMMER_EXPECTED
                assert (
                    by_repo["meta-models/Muse-Glimmer-1.5-30B"]["created_at"] == DEMO_BASE_TS + 30
                )
                assert by_repo["meta-models/Muse-Glimmer-1.5-30B-GGUF"]["summary"] == ""
                assert (
                    by_repo["Qwen/Qwen2.5-Coder-1.5B-Instruct"]["summary"]
                    == "Explicit signed summary stays."
                )
                assert (
                    by_repo["Qwen/Qwen2.5-1.5B-Instruct"]["summary"]
                    == "Explicit signed description stays."
                )
                assert by_repo["native-pop"]["summary"] == "Native model summary intact."
                assert by_repo["native-empty"]["summary"] == ""

                d_main = await (
                    await cli.get(
                        f"/api/v1/models/{kp_legacy.npub}/meta-models/Muse-Glimmer-1.5-30B-GGUF"
                    )
                ).json()
                assert d_main["revision"] == unmatched_commit
                assert d_main["summary"] == ""

                d_hist = await (
                    await cli.get(
                        f"/api/v1/models/{kp_legacy.npub}/meta-models/Muse-Glimmer-1.5-30B-GGUF"
                        f"?rev={glimmer_gguf_commit}"
                    )
                ).json()
                assert d_hist["revision"] == glimmer_gguf_commit
                assert d_hist["summary"] == GLIMMER_EXPECTED

                pub_cr = await (await cli.get(f"/api/v1/publishers/{kp_crawler.npub}")).json()
                assert pub_cr["models"][0]["summary"] == GLIMMER_EXPECTED

                html_models = await (await cli.get("/models")).text()
                assert GLIMMER_EXPECTED in html_models
                html_home = await (await cli.get("/")).text()
                assert GLIMMER_EXPECTED in html_home
                html_pub = await (await cli.get(f"/publishers/{kp_crawler.npub}")).text()
                assert GLIMMER_EXPECTED in html_pub
                html_det_hist = await (
                    await cli.get(
                        f"/models/{kp_legacy.npub}/meta-models/Muse-Glimmer-1.5-30B-GGUF"
                        f"?rev={glimmer_gguf_commit}"
                    )
                ).text()
                assert GLIMMER_EXPECTED in html_det_hist
                html_det_main = await (
                    await cli.get(f"/models/{kp_legacy.npub}/meta-models/Muse-Glimmer-1.5-30B-GGUF")
                ).text()
                assert GLIMMER_EXPECTED not in html_det_main
        finally:
            srv.close()

    asyncio.run(_run())


def test_compact_summaryless_model_card_css_and_js_behavior() -> None:
    """D4: summaryless cards get scoped compact class without altering populated cards or grids."""
    static_dir = Path(__file__).resolve().parents[1] / "src" / "shardbee" / "catalog" / "static"
    css_src = (static_dir / "catalog.css").read_text(encoding="utf-8")
    js_src = (static_dir / "catalog.js").read_text(encoding="utf-8")

    assert re.search(r"\.model-card-no-summary\s*\{[^}]*align-self:\s*start;", css_src)
    assert re.search(
        r"\.model-card-no-summary\s+\.model-card-title\s*\{[^}]*margin-bottom:\s*0;", css_src
    )
    assert re.search(
        r"\.model-card-no-summary\s+\.model-card-foot\s*\{[^}]*margin-top:\s*0;", css_src
    )
    assert re.search(r"\.model-card\s*\{[^}]*gap:\s*12px;", css_src)
    assert re.search(r"\.model-card-title\s*\{[^}]*margin-bottom:\s*6px;", css_src)
    assert re.search(
        r"\.model-card-foot\s*\{[^}]*margin-top:\s*auto;[^}]*padding-top:\s*12px;", css_src
    )
    grid3_m = re.search(r"\.grid-3\s*\{[^}]*\}", css_src)
    assert grid3_m is not None and "align-items" not in grid3_m.group(0)
    assert "model-card-no-summary" in js_src

    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is not None:
        start = js_src.index("function renderModelCard(m, serverTime)")
        end = js_src.index("function renderLatestRow(")
        snippet = js_src[start:end]
        probe = (
            """
const assert = require("assert");
const MODE = "live";
function el(tag, attrs, ...children) {
  const node = {
    tag,
    attrs: attrs || {},
    children: children.flat().filter((c) => c != null && c !== false),
    append(...chs) {
      for (const c of chs) {
        if (c == null) throw new TypeError("null child passed to append()");
        this.children.push(c);
      }
    },
  };
  return node;
}
function badge(text, tone) { return el("span", { class: "badge badge-" + tone, text }); }
function navLink(href, text, cls) { return el("a", { href, class: cls || "", text }); }
function originBadge(o, l) { return el("span", { class: "badge", text: l || o }); }
function verificationBadge(m) { return m.verified ? badge("Verified", "ok") : badge("Pending", "warn"); }
function newBadge(m) { return m.is_new ? badge("NEW", "new") : null; }
function renderSeederBadge() { return null; }
function fmtBytes(n) { return String(n) + " B"; }
function fmtLicense(l) { return l || "License not specified"; }
function fmtRelativeAge(ts, now) { return ts && now ? "2h ago" : ""; }
function modelHref(n, r) { return "/models/" + n + "/" + r; }
function publisherHref(n) { return "/publishers/" + n; }
function shortKey(k) { return k.slice(0, 10); }
function findNodes(node, pred, out = []) {
  if (!node || typeof node !== "object") return out;
  if (pred(node)) out.push(node);
  for (const c of (node.children || [])) findNodes(c, pred, out);
  return out;
}
"""
            + snippet
            + """
const base = {
  npub: "npub1example000000",
  repo: "org/example",
  origin: "huggingface",
  origin_label: "From Hugging Face",
  verified: true,
  pull_supported: true,
  total_bytes: 1024,
  file_count: 1,
  license: "Apache-2.0",
  featured: false,
  is_new: true,
  added_at: 1700000000,
  open_bounty_count: 0,
  active_bounty_count: 0,
};
const pop = renderModelCard({ ...base, summary: "  Useful model description.  " }, 1700007200);
assert.strictEqual(pop.attrs.class, "model-card");
const popDescs = findNodes(pop, (n) => n.tag === "p" && n.attrs.class === "model-card-desc");
assert.strictEqual(popDescs.length, 1);
assert.strictEqual(popDescs[0].attrs.text, "Useful model description.");
const statsNode = findNodes(pop, (n) => n.attrs.class === "model-card-stats license-meta")[0];
assert.ok(statsNode.attrs.text.includes("1 file ·"));
assert.ok(findNodes(pop, (n) => n.attrs.text === " · 2h ago").length === 1);
assert.ok(findNodes(pop, (n) => n.attrs.text === "NEW").length === 1);

for (const emptyVal of ["", "   ", null, undefined]) {
  const emptyCard = renderModelCard({ ...base, summary: emptyVal }, 1700007200);
  assert.strictEqual(emptyCard.attrs.class, "model-card model-card-no-summary");
  const emptyDescs = findNodes(emptyCard, (n) => n.tag === "p");
  assert.strictEqual(emptyDescs.length, 0);
}
console.log("COMPACT_CARD_JS_OK");
"""
        )
        proc = subprocess.run(
            [node, "-e", probe], capture_output=True, text=True, timeout=10, check=False
        )
        assert proc.returncode == 0, f"stderr={proc.stderr}"
        assert "COMPACT_CARD_JS_OK" in proc.stdout
