"""MR-2 C2 tests: Tokyo Day light theme, theme.js lint & behavior, toggle markup, WCAG contrast."""

from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from aiohttp import test_utils

from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CATALOG_CSP, CatalogServer
from tests.test_catalog_origin import _contrast_ratio

REPO_ROOT = Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "shardbee" / "catalog" / "static"

ORIGIN_KEYS = (
    "creator",
    "official",
    "native",
    "huggingface",
    "pirateface",
    "openface",
    "academic",
    "nostr",
)


def _parse_tokens(block: str) -> dict[str, str]:
    tokens: dict[str, str] = {}
    for m in re.finditer(r"(--crt-[a-z0-9-]+)\s*:\s*([^;]+);", block):
        tokens[m.group(1)] = m.group(2).strip().lower()
    return tokens


def _extract_theme_blocks(css: str) -> tuple[str, str, str]:
    dark_m = re.search(r":root\s*\{(.*?)\n\}", css, re.DOTALL)
    media_m = re.search(
        r'@media\s*\(prefers-color-scheme:\s*light\)\s*\{\s*:root:not\(\[data-theme="dark"\]\)\s*\{(.*?)\n\s*\}\s*\}',
        css,
        re.DOTALL,
    )
    attr_m = re.search(r':root\[data-theme="light"\]\s*\{(.*?)\n\}', css, re.DOTALL)
    assert dark_m is not None, "missing dark :root block"
    assert media_m is not None, "missing light @media block"
    assert attr_m is not None, "missing :root[data-theme='light'] block"
    return dark_m.group(1), media_m.group(1), attr_m.group(1)


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def _rgb_to_hex(rgb: tuple[float, float, float]) -> str:
    r, g, b = (max(0, min(255, round(c))) for c in rgb)
    return f"#{r:02x}{g:02x}{b:02x}"


def _composite_over(fg_css: str, bg_hex: str) -> str:
    """Alpha-blend a hex or rgba(...) colour over an opaque hex background."""
    val = fg_css.strip().lower()
    if val.startswith("#") and len(val) == 7:
        return val
    m = re.match(
        r"rgba\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d*(?:\.\d+)?)\s*\)$",
        val,
    )
    assert m is not None, f"unsupported CSS color: {fg_css!r}"
    fr, fg, fb, a = (float(m.group(i)) for i in range(1, 5))
    br, bg, bb = _hex_to_rgb(bg_hex)
    return _rgb_to_hex((fr * a + br * (1.0 - a), fg * a + bg * (1.0 - a), fb * a + bb * (1.0 - a)))


def _composite_hex_alpha(fg_hex: str, alpha: float, bg_hex: str) -> str:
    fr, fg, fb = _hex_to_rgb(fg_hex)
    br, bg, bb = _hex_to_rgb(bg_hex)
    return _rgb_to_hex(
        (
            fr * alpha + br * (1.0 - alpha),
            fg * alpha + bg * (1.0 - alpha),
            fb * alpha + bb * (1.0 - alpha),
        )
    )


def test_theme_js_lint_size_and_matchmedia_method_call() -> None:
    path = STATIC_DIR / "theme.js"
    raw = path.read_bytes()
    assert len(raw) <= 4096, f"theme.js too large: {len(raw)} bytes"
    src = raw.decode("utf-8")

    for bad in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "javascript:",
        "openface.co",
        "http://",
        "https://",
        "style:",
        ".style.",
        "styleWidth",
    ):
        assert bad not in src, f"forbidden pattern {bad!r} in theme.js"
    assert "unaudited" not in src.lower()
    assert ("k" + "yc") not in src.lower()

    # Regression for detached matchMedia Illegal invocation blocker
    assert not re.search(r"=\s*window\.matchMedia\s*;", src), "matchMedia must never be detached"
    assert re.search(r"(?<!window\.)matchMedia\(", src) is None, (
        "every matchMedia( call must be called directly on window."
    )
    assert "data-theme-switching" in src


def test_theme_served_head_script_order_csp_and_toggle_markup() -> None:
    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="demo", public_url="https://shardbee.com"))
        try:
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                r_js = await cli.get("/static/theme.js")
                assert r_js.status == 200
                assert r_js.headers.get("Content-Type") == "application/javascript; charset=utf-8"
                assert r_js.headers.get("Content-Security-Policy") == CATALOG_CSP

                r_home = await cli.get("/")
                assert r_home.status == 200
                assert r_home.headers.get("Content-Security-Policy") == CATALOG_CSP
                html_doc = await r_home.text()

                # Blocking theme.js script before first stylesheet, no defer/async
                script_m = re.search(
                    r'<script\s+src="/static/theme\.js\?v=[^"]+"[^>]*></script>', html_doc
                )
                assert script_m is not None
                assert "defer" not in script_m.group(0)
                assert "async" not in script_m.group(0)
                css_pos = html_doc.index('<link rel="stylesheet"')
                assert script_m.start() < css_pos

                # Toggle button inside topbar-right before topbar-cta
                right_m = re.search(r'<div class="topbar-right">(.*?)</div>', html_doc, re.DOTALL)
                assert right_m is not None
                right_html = right_m.group(1)
                assert 'id="theme-toggle"' in right_html
                assert 'type="button"' in right_html
                assert 'aria-label="Dark mode"' in right_html
                assert 'aria-pressed="' in right_html
                assert right_html.index('id="theme-toggle"') < right_html.index("topbar-cta")

                # Strict CSP hygiene: no inline style= or xmlns=
                assert "style=" not in html_doc
                assert "xmlns=" not in html_doc
        finally:
            srv.close()

    asyncio.run(_run())


def test_theme_contrast_both_themes_and_block_parity() -> None:
    css = (STATIC_DIR / "catalog.css").read_text(encoding="utf-8")
    dark_body, media_body, attr_body = _extract_theme_blocks(css)

    # Block parity: media block body matches [data-theme="light"] body line-for-line (ignoring indent)
    media_lines = [ln.strip() for ln in media_body.strip().splitlines() if ln.strip()]
    attr_lines = [ln.strip() for ln in attr_body.strip().splitlines() if ln.strip()]
    assert media_lines == attr_lines, "light @media and :root[data-theme='light'] bodies diverged"

    dark_tokens = _parse_tokens(dark_body)
    light_tokens = {**dark_tokens, **_parse_tokens(attr_body)}

    for label, toks in (("dark", dark_tokens), ("light", light_tokens)):
        surfaces = [
            toks["--crt-bg"],
            toks["--crt-bg-elev"],
            toks["--crt-surface"],
            toks["--crt-surface-2"],
            toks["--crt-surface-hover"],
        ]
        text_tokens = [
            "--crt-ink",
            "--crt-ink-2",
            "--crt-ink-muted",
            "--crt-green",
            "--crt-green-hi",
            "--crt-amber",
            "--crt-amber-hi",
            "--crt-link",
        ]
        for s in surfaces:
            for t in text_tokens:
                ratio = _contrast_ratio(toks[t], s)
                assert ratio >= 4.5, f"{label} {t} ({toks[t]}) on {s} failed AA: {ratio:.2f}:1"

        for s in surfaces[:4]:
            ratio = _contrast_ratio(toks["--crt-red"], s)
            assert ratio >= 4.5, f"{label} --crt-red on {s} failed AA: {ratio:.2f}:1"

        prose_ratio = _contrast_ratio(toks["--crt-ink"], toks["--crt-bg"])
        assert 10.0 <= prose_ratio <= 15.0, (
            f"{label} prose contrast {prose_ratio:.2f}:1 out of band"
        )

        assert _contrast_ratio(toks["--crt-btn-ink"], toks["--crt-green"]) >= 7.0, label
        assert _contrast_ratio(toks["--crt-btn-ink"], toks["--crt-green-hi"]) >= 7.0, label
        assert _contrast_ratio(toks["--crt-btn-ink"], toks["--crt-amber"]) >= 7.0, label

    # Origin badges + err/muted badges contrast in both themes
    for label, toks in (("dark", dark_tokens), ("light", light_tokens)):
        for k in ORIGIN_KEYS:
            ink = toks[f"--crt-o-{k}-ink"]
            seal = toks[f"--crt-o-{k}-seal"]
            bg = toks[f"--crt-o-{k}-bg"]
            for surf_name in ("--crt-surface", "--crt-surface-2"):
                comp_bg = _composite_over(bg, toks[surf_name])
                ratio = _contrast_ratio(ink, comp_bg)
                assert ratio >= 4.5, f"{label} badge {k} on {surf_name}: {ratio:.2f}:1"
            if label == "light":
                assert seal == ink, f"light badge {k} seal {seal} must equal ink {ink}"
                assert _contrast_ratio(seal, toks["--crt-surface"]) >= 3.0, (
                    f"light seal {k} vs surface"
                )
                comp_bg = _composite_over(bg, toks["--crt-surface"])
                comp_interior = _composite_hex_alpha(seal, 0.22, comp_bg)
                assert _contrast_ratio(seal, comp_interior) >= 3.0, (
                    f"light seal {k} vs interior ({comp_interior})"
                )

        # .badge-err and .badge-muted >= 4.5 on surface-2
        err_bg = _composite_over(toks["--crt-err-badge-bg"], toks["--crt-surface-2"])
        assert _contrast_ratio(toks["--crt-red"], err_bg) >= 4.5, f"{label} .badge-err"
        assert _contrast_ratio(toks["--crt-ink-muted"], toks["--crt-surface-2"]) >= 4.5, (
            f"{label} .badge-muted"
        )


def test_theme_transition_suppression_and_dist_packaging() -> None:
    css = (STATIC_DIR / "catalog.css").read_text(encoding="utf-8")
    assert re.search(
        r":root\[data-theme-switching\]\s*\*[^\{]*\{[^}]*transition:\s*none\s*!important",
        css,
        re.DOTALL,
    )
    assert ":root:not([data-theme]) .theme-toggle" in css
    check_dist_src = (REPO_ROOT / "tools" / "check_dist.py").read_text(encoding="utf-8")
    assert "shardbee/catalog/static/theme.js" in check_dist_src


def test_theme_js_runtime_behavior_in_node() -> None:
    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")

    js_path = STATIC_DIR / "theme.js"
    probe = r"""
const fs = require("fs");
const assert = require("assert");
const vm = require("vm");

const code = fs.readFileSync(process.argv[1], "utf8");

function runTheme(opts) {
  const attrs = {};
  const metas = {
    "color-scheme": { content: "dark", setAttribute(k, v) { if (k === "content") this.content = v; } },
    "theme-color": { content: "#1a1b26", setAttribute(k, v) { if (k === "content") this.content = v; } },
  };
  let toggleBtn = null;
  let docListeners = {};
  let mqChangeFn = null;
  const animations = [];
  const storage = Object.assign({}, opts.initialStorage || {});
  const rafQueue = [];

  const mqLightObj = {
    matches: !!opts.osLight,
    addEventListener(ev, fn) { if (ev === "change") mqChangeFn = fn; },
  };
  const mqReduceObj = { matches: !!opts.reducedMotion };

  const root = {
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return k in attrs ? attrs[k] : null; },
    removeAttribute(k) { delete attrs[k]; },
    animate: opts.noWaapi ? undefined : (kf, timing) => { animations.push({ kf, timing }); },
  };

  let vtResolveReady, vtResolveFinished;
  const doc = {
    documentElement: root,
    querySelector(sel) {
      const m = sel.match(/meta\[name="([^"]+)"\]/);
      return m ? metas[m[1]] || null : null;
    },
    getElementById(id) { return id === "theme-toggle" ? toggleBtn : null; },
    addEventListener(ev, fn) { (docListeners[ev] = docListeners[ev] || []).push(fn); },
  };
  if (opts.vtMode === "ok") {
    doc.startViewTransition = (cb) => {
      cb();
      return {
        ready: new Promise((res) => { vtResolveReady = res; }),
        finished: new Promise((res) => { vtResolveFinished = res; }),
      };
    };
  } else if (opts.vtMode === "throw") {
    doc.startViewTransition = () => { throw new Error("vt-boom"); };
  }

  const win = {
    innerWidth: 1440,
    innerHeight: 900,
    matchMedia(q) {
      if (this !== win) throw new TypeError("Illegal invocation");
      if (q.includes("prefers-color-scheme: light")) return mqLightObj;
      if (q.includes("prefers-reduced-motion: reduce")) return mqReduceObj;
      return { matches: false };
    },
    localStorage: {
      getItem(k) {
        if (opts.storageBlocked) throw new Error("blocked");
        return k in storage ? storage[k] : null;
      },
      setItem(k, v) {
        if (opts.storageBlocked) throw new Error("blocked");
        storage[k] = String(v);
      },
    },
    requestAnimationFrame(fn) { rafQueue.push(fn); },
  };

  vm.runInNewContext(code, { window: win, document: doc, Math });

  // Simulate DOMContentLoaded once button exists
  const btnListeners = {};
  const btnAttrs = { "aria-pressed": "true" };
  toggleBtn = {
    setAttribute(k, v) { btnAttrs[k] = String(v); },
    getAttribute(k) { return btnAttrs[k]; },
    addEventListener(ev, fn) { (btnListeners[ev] = btnListeners[ev] || []).push(fn); },
    getBoundingClientRect() { return { left: 1200, top: 16, width: 36, height: 36 }; },
  };
  for (const fn of (docListeners.DOMContentLoaded || [])) fn();

  const click = () => {
    for (const fn of (btnListeners.click || [])) fn({ currentTarget: toggleBtn });
  };
  const flipOs = (isLight) => {
    mqLightObj.matches = isLight;
    if (mqChangeFn) mqChangeFn();
  };
  const flushRaf = () => { while (rafQueue.length) rafQueue.shift()(); };
  return {
    attrs, metas, btnAttrs, storage, animations, click, flipOs, flushRaf,
    resolveVt: () => { if (vtResolveReady) vtResolveReady(); if (vtResolveFinished) vtResolveFinished(); },
  };
}

(async () => {
  // 1. OS light default, follows OS live until explicit click
  const s1 = runTheme({ osLight: true });
  assert.strictEqual(s1.attrs["data-theme"], "light");
  assert.strictEqual(s1.metas["theme-color"].content, "#ffffff");
  assert.strictEqual(s1.btnAttrs["aria-pressed"], "false");
  s1.flipOs(false);
  assert.strictEqual(s1.attrs["data-theme"], "dark");
  assert.strictEqual(s1.attrs["data-theme-switching"], "");
  s1.flushRaf();
  assert.strictEqual("data-theme-switching" in s1.attrs, false);

  // 2. View Transition reveal + busy lock
  const s2 = runTheme({ osLight: false, vtMode: "ok" });
  assert.strictEqual(s2.attrs["data-theme"], "dark");
  s2.click();
  assert.strictEqual(s2.attrs["data-theme"], "light");
  assert.strictEqual(s2.storage["shardbee-theme"], "light");
  // Second click while busy is ignored
  s2.click();
  assert.strictEqual(s2.attrs["data-theme"], "light");
  s2.resolveVt();
  await new Promise((r) => setTimeout(r, 10));
  assert.strictEqual(s2.animations.length, 1);
  assert.strictEqual(s2.animations[0].timing.duration, 560);
  assert.strictEqual(s2.animations[0].timing.pseudoElement, "::view-transition-new(root)");
  // Now busy cleared, click toggles back
  s2.click();
  assert.strictEqual(s2.attrs["data-theme"], "dark");

  // 3. Reduced motion skips VT and uses instant swap
  const s3 = runTheme({ osLight: false, vtMode: "ok", reducedMotion: true });
  s3.click();
  assert.strictEqual(s3.attrs["data-theme"], "light");
  assert.strictEqual(s3.attrs["data-theme-switching"], "");
  assert.strictEqual(s3.animations.length, 0);

  // 4. startViewTransition throws -> falls back cleanly, clears busy
  const s4 = runTheme({ osLight: false, vtMode: "throw" });
  s4.click();
  assert.strictEqual(s4.attrs["data-theme"], "light");
  assert.strictEqual(s4.attrs["data-theme-switching"], "");
  s4.flushRaf();
  s4.click();
  assert.strictEqual(s4.attrs["data-theme"], "dark");

  // 5. Storage blocked: explicit choice held in memory, ignores OS flip
  const s5 = runTheme({ osLight: false, storageBlocked: true });
  s5.click();
  assert.strictEqual(s5.attrs["data-theme"], "light");
  s5.flipOs(false);
  assert.strictEqual(s5.attrs["data-theme"], "light");

  // 6. Stored choice wins over OS
  const s6 = runTheme({ osLight: true, initialStorage: { "shardbee-theme": "dark" } });
  assert.strictEqual(s6.attrs["data-theme"], "dark");
  assert.strictEqual(s6.btnAttrs["aria-pressed"], "true");

  console.log("THEME_JS_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run(
        [node, "-e", probe, str(js_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "THEME_JS_OK" in proc.stdout
