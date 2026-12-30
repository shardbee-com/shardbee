"""Step 10 tests: D6/D6b HF_ENDPOINT proxy routes, piece-authenticated streaming, and real HF client contracts."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from shardbee.engine import LibtorrentEngine, SessionConfig, add_manifest_torrent
from shardbee.index import Index
from shardbee.manifest import build_manifest_event, build_native_release, build_refs_event
from shardbee.names import NameResolver
from shardbee.nostr import KeyPair
from shardbee.proxy import HFProxyServer, ProxyConfig
from shardbee.store import Store
from shardbee.torrent.profile import parse_torrent
from shardbee.webseed_shim import WebSeedShim
from tests.fakes.hf import FakeHF

PY313 = os.environ.get("SHARDBEE_PY313") or sys.executable
PY314 = os.environ.get("SHARDBEE_PY314") or sys.executable
PY_HF036 = os.environ.get("SHARDBEE_PY_HF036") or ""
HF_CLI = os.environ.get("SHARDBEE_HF_CLI") or shutil.which("hf") or str(Path(PY314).with_name("hf"))
HF036_CLI = (
    os.environ.get("SHARDBEE_HF036_CLI")
    or shutil.which("huggingface-cli")
    or (str(Path(PY_HF036).with_name("huggingface-cli")) if PY_HF036 else "")
)


def _client_pythons(*pairs: tuple[str, str]) -> list[tuple[str, str]]:
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for label, py_bin in pairs:
        if not py_bin or not Path(py_bin).is_file():
            continue
        key = str(Path(py_bin).resolve())
        if key in seen:
            continue
        seen.add(key)
        out.append((label, py_bin))
    return out


def _make_safetensors(tensor_bytes: bytes, *, extra_meta: dict[str, str] | None = None) -> bytes:
    hdr_obj: dict[str, Any] = {
        "weight": {
            "dtype": "U8",
            "shape": [len(tensor_bytes)],
            "data_offsets": [0, len(tensor_bytes)],
        },
    }
    if extra_meta:
        hdr_obj["__metadata__"] = extra_meta
    hdr = json.dumps(hdr_obj).encode("utf-8")
    return struct.pack("<Q", len(hdr)) + hdr + tensor_bytes


def _make_bert_model_dir(root: Path, *, tag: str = "v1", tensor_size: int = 80_000) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text(
        json.dumps(
            {
                "model_type": "bert",
                "architectures": ["BertModel"],
                "vocab_size": 16,
                "hidden_size": 16,
                "num_hidden_layers": 1,
                "num_attention_heads": 2,
                "intermediate_size": 32,
                "_shardbee_tag": tag,
            }
        ),
        encoding="utf-8",
    )
    (root / "vocab.txt").write_text(
        "\n".join(
            [
                "[PAD]",
                "[UNK]",
                "[CLS]",
                "[SEP]",
                "[MASK]",
                "hello",
                "world",
                "shard",
                "bee",
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "tokenizer_config.json").write_text(
        json.dumps({"tokenizer_class": "BertTokenizer", "do_lower_case": True}), encoding="utf-8"
    )
    (root / "subdir").mkdir(exist_ok=True)
    (root / "subdir" / "notes.txt").write_text(f"notes-{tag}\n", encoding="utf-8")
    weights = bytes((i * 29 + (1 if tag == "v1" else 7)) % 256 for i in range(tensor_size))
    (root / "model.safetensors").write_bytes(_make_safetensors(weights))
    return root


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    follow: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class _ProxyHarness:
    """Runs HFProxyServer in a background asyncio thread so sync/subprocess tests can hit it cleanly."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        hf_upstream: str,
        enforce_profile_plen: bool = False,
        range_reader: Any = None,
    ) -> None:
        self.tmp_path = tmp_path
        self.store = Store(tmp_path / "proxy.sqlite3")
        self.index = Index(self.store)
        self.resolver = NameResolver(self.store, allow_hf_fallback=True, allow_loopback=True)
        self.shim = WebSeedShim(hf_base=hf_upstream, allow_loopback=True)
        self.engine = LibtorrentEngine(SessionConfig(allow_loopback_urls=True))
        self._meta_cache: dict[str, Any] = {}

        async def _ensure(_pk: str, _repo: str, body: dict[str, Any], _req_file: str | None = None):
            from shardbee.manifest import primary_torrent_entry

            entry = primary_torrent_entry(body)
            return entry["btmh"], self._meta_cache[entry["btmh"]], entry

        self.proxy = HFProxyServer(
            store=self.store,
            index=self.index,
            resolver=self.resolver,
            engine=self.engine,
            ensure_torrent=_ensure,
            config=ProxyConfig(
                host="127.0.0.1",
                port=0,
                hf_upstream=hf_upstream,
                allow_hf_fallback=True,
                allow_loopback_upstream=True,
                enforce_profile_plen=enforce_profile_plen,
            ),
            range_reader=range_reader,
        )
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._stop_ev: asyncio.Event | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return self.proxy.base_url

    def seed_native(
        self,
        kp: KeyPair,
        repo: str,
        src_dir: Path,
        *,
        ref: str = "main",
        tags: dict[str, str] | None = None,
        plen: int = 32768,
        created_at: int = 100,
    ) -> tuple[dict[str, Any], bytes]:
        ev, body, built = build_native_release(
            kp, src_dir, repo=repo, license_spdx="Apache-2.0", plen=plen, created_at=created_at
        )
        self.index.ingest_manifest(ev, torrent_bytes=built.raw, enforce_profile_plen=False)
        self.store.put_torrent_blob(built.raw, built.btmh)
        existing_refs = dict(self.store.get_refs(kp.pubkey_hex, repo) or {})
        existing_refs[ref] = body["revision"]
        refs_ev = build_refs_event(kp, repo, existing_refs, tags_map=tags, created_at=created_at)
        self.index.ingest_refs(refs_ev)
        # Stage files under proxy_data/torrents/<btmh>/<rev>/ so engine immediately seeds them!
        save_root = self.tmp_path / "proxy_data" / "torrents" / built.btmh
        rev_dir = save_root / built.name
        rev_dir.mkdir(parents=True, exist_ok=True)
        for p in built.file_sizes:
            dst = rev_dir / p
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes((src_dir / p).read_bytes())
        fut = asyncio.run_coroutine_threadsafe(
            self._add_and_wait(body, built.raw, save_root), self._loop
        )
        fut.result(timeout=20)
        return body, built.raw

    async def _add_and_wait(self, body: dict[str, Any], raw: bytes, save_root: Path) -> None:
        key = add_manifest_torrent(self.engine, body, raw, save_root, shim=self.shim)
        self._meta_cache[key] = parse_torrent(raw)
        await self.engine.wait_complete(key, timeout=15.0)

    def start(self) -> _ProxyHarness:
        self.shim.start()
        self.engine.start()

        def _run() -> None:
            asyncio.set_event_loop(self._loop)

            async def _main() -> None:
                self._stop_ev = asyncio.Event()
                await self.proxy.start()
                self._ready.set()
                await self._stop_ev.wait()
                await self.proxy.stop()

            self._loop.run_until_complete(_main())
            self._loop.close()

        self._thread = threading.Thread(target=_run, name="test-proxy-loop", daemon=True)
        self._thread.start()
        assert self._ready.wait(timeout=10.0)
        return self

    def stop(self) -> None:
        if self._stop_ev is not None and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._stop_ev.set)
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self.engine.stop()
        self.shim.stop()
        self.store.close()

    def __enter__(self) -> _ProxyHarness:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


def _client_env(endpoint: str, hf_home: Path, *, default_timeout: bool = False) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(hf_home),
        "HF_ENDPOINT": endpoint,
        "HF_HOME": str(hf_home),
        "HF_HUB_CACHE": str(hf_home / "hub"),
        "HF_HUB_DISABLE_TELEMETRY": "1",
        "DO_NOT_TRACK": "1",
    }
    if not default_timeout:
        env["HF_HUB_DOWNLOAD_TIMEOUT"] = "30"
    return env


def _run_py_client(
    python_bin: str, code: str, endpoint: str, hf_home: Path, *, default_timeout: bool = False
) -> str:
    proc = subprocess.run(
        [python_bin, "-c", code],
        env=_client_env(endpoint, hf_home, default_timeout=default_timeout),
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert proc.returncode == 0, (
        f"Client {python_bin} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    return proc.stdout


@pytest.mark.timeout(60)
def test_real_hf_clients_contract_suite_and_transformers(tmp_path: Path) -> None:
    """Step 10 contract suite: py3.13 hub 2.7, py3.14 hub 2.7 + transformers, hub 0.36, hf CLI, huggingface-cli."""
    kp = KeyPair.generate()
    m_dir = _make_bert_model_dir(tmp_path / "src_model", tag="v1")
    expected_cfg = (m_dir / "config.json").read_bytes()
    expected_weights = (m_dir / "model.safetensors").read_bytes()
    expected_notes = (m_dir / "subdir" / "notes.txt").read_bytes()

    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        body, _ = h.seed_native(kp, "tiny-bert", m_dir, tags={"v1.0": "placeholder"})
        commit = body["revision"]
        # Update refs event so tag v1.0 points at actual commit too.
        h.index.ingest_refs(
            build_refs_event(
                kp, "tiny-bert", {"main": commit}, tags_map={"v1.0": commit}, created_at=101
            )
        )
        repo_id = f"{kp.npub}/tiny-bert"

        hub_contract_script = f"""
import os, json
from pathlib import Path
from huggingface_hub import HfApi, hf_hub_download, snapshot_download, file_exists

api = HfApi()
repo_id = {repo_id!r}
commit = {commit!r}

# 1. model_info
info = api.model_info(repo_id, files_metadata=True)
assert info.sha == commit, f"sha mismatch: {{info.sha}}"
rfiles = {{s.rfilename for s in info.siblings}}
assert {{"config.json", "model.safetensors", "vocab.txt", "tokenizer_config.json", "subdir/notes.txt"}} <= rfiles

# 2. list_repo_refs
refs = api.list_repo_refs(repo_id)
assert any(b.name == "main" and b.target_commit == commit for b in refs.branches)
assert any(t.name == "v1.0" and t.target_commit == commit for t in refs.tags)

# 3. list_repo_tree (non-recursive + recursive + subdir)
top = list(api.list_repo_tree(repo_id, recursive=False))
assert any(getattr(x, "path", "") == "subdir" for x in top)
rec = list(api.list_repo_tree(repo_id, recursive=True))
assert any(getattr(x, "path", "") == "subdir/notes.txt" for x in rec)
for item in rec:
    assert getattr(item, "xet_hash", None) is None

# 4. get_paths_info
pinfo = api.get_paths_info(repo_id, ["config.json", "subdir", "missing.txt"])
assert {{p.path for p in pinfo}} == {{"config.json", "subdir"}}

# 5. file_exists (present, missing file, missing explicit repo)
assert file_exists(repo_id, "config.json") is True
assert file_exists(repo_id, "does-not-exist.json") is False
assert file_exists("{kp.npub}/no-such-repo", "config.json") is False

# 6. hf_hub_download
p_cfg = Path(hf_hub_download(repo_id, "config.json"))
assert json.loads(p_cfg.read_text())["_shardbee_tag"] == "v1"
p_w = Path(hf_hub_download(repo_id, "model.safetensors"))
assert p_w.stat().st_size == {len(expected_weights)}

# 7. snapshot_download
snap = Path(snapshot_download(repo_id))
assert (snap / "config.json").read_bytes() == Path({str(m_dir / "config.json")!r}).read_bytes()
assert (snap / "subdir" / "notes.txt").read_bytes() == Path({str(m_dir / "subdir" / "notes.txt")!r}).read_bytes()
assert (snap / "model.safetensors").read_bytes() == Path({str(m_dir / "model.safetensors")!r}).read_bytes()
print("HUB_CONTRACT_OK")
"""

        # Test on configured Python HF client interpreters (defaulting to current interpreter)
        for label, py_bin in _client_pythons(
            ("py313", PY313), ("py314", PY314), ("hf036", PY_HF036)
        ):
            out = _run_py_client(
                py_bin,
                hub_contract_script,
                h.base_url,
                tmp_path / f"hf_home_{label}",
                default_timeout=(label == "py313"),
            )
            assert "HUB_CONTRACT_OK" in out

        # Test transformers AutoConfig + AutoTokenizer when transformers is installed in PY314
        tf_script = f"""
import importlib.util
if importlib.util.find_spec("transformers") is None:
    print("TRANSFORMERS_UNAVAILABLE")
else:
    from transformers import AutoConfig, AutoTokenizer
    cfg = AutoConfig.from_pretrained({repo_id!r})
    tok = AutoTokenizer.from_pretrained({repo_id!r})
    assert cfg.model_type == "bert" and cfg.hidden_size == 16
    enc = tok("hello world")
    assert len(enc["input_ids"]) >= 4
    print("TRANSFORMERS_OK")
"""
        tf_out = _run_py_client(PY314, tf_script, h.base_url, tmp_path / "hf_home_tf")
        assert "TRANSFORMERS_OK" in tf_out or "TRANSFORMERS_UNAVAILABLE" in tf_out

        # Test `hf download` CLI when installed
        if HF_CLI and Path(HF_CLI).is_file():
            cli_dl1 = tmp_path / "cli_hf_dl"
            proc1 = subprocess.run(
                [HF_CLI, "download", repo_id, "config.json", "--local-dir", str(cli_dl1)],
                env=_client_env(h.base_url, tmp_path / "hf_home_cli1"),
                capture_output=True,
                text=True,
                timeout=45,
            )
            assert proc1.returncode == 0, f"hf download failed: {proc1.stderr}"
            assert (cli_dl1 / "config.json").read_bytes() == expected_cfg

        # Test `huggingface-cli download` CLI when installed (hub 0.36)
        if HF036_CLI and Path(HF036_CLI).is_file():
            cli_dl2 = tmp_path / "cli_hf036_dl"
            proc2 = subprocess.run(
                [HF036_CLI, "download", repo_id, "config.json", "--local-dir", str(cli_dl2)],
                env=_client_env(h.base_url, tmp_path / "hf_home_cli2"),
                capture_output=True,
                text=True,
                timeout=45,
            )
            assert proc2.returncode == 0, f"huggingface-cli download failed: {proc2.stderr}"
            assert (cli_dl2 / "config.json").read_bytes() == expected_cfg

        # Verify zero requests ever hit FakeHF for the npub model (only non-model catch-all probes like /api/agent-harnesses may pass under allow_hf_fallback=True)!
        assert not any(
            kp.npub in r["path"] or "tiny-bert" in r["path"] or r["path"].startswith("/api/models/")
            for r in fake_hf.hf_requests
        )
        w_sha = hashlib.sha256(expected_weights).hexdigest()
        vf = h.store._one(
            "SELECT sha256 FROM verified_files WHERE pubkey=? AND repo=? AND revision=? AND rel_path=?",
            (kp.pubkey_hex, "tiny-bert", commit, "model.safetensors"),
        )
        assert vf is not None and vf["sha256"] == w_sha


@pytest.mark.timeout(45)
def test_main_moving_between_head_and_get_range_416_404_and_fallback(tmp_path: Path) -> None:
    """Step 10: main moving between HEAD and GET, Range/206/416, 404 X-Error-Code, no Xet, HF fallback for unbound only."""
    kp = KeyPair.generate()
    m1 = _make_bert_model_dir(tmp_path / "m1", tag="v1")
    m2 = _make_bert_model_dir(tmp_path / "m2", tag="v2")
    w1 = (m1 / "model.safetensors").read_bytes()
    cfg1 = (m1 / "config.json").read_bytes()
    cfg2 = (m2 / "config.json").read_bytes()

    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        # Upstream-only unbound HF repo on FakeHF
        up_commit = "u" * 40
        up_cfg = b'{"upstream_only":true}\n'
        fake_hf.configure_repo(
            "upstreamorg/unbound-model", default_commit=up_commit, license_name="mit"
        )
        fake_hf.add_file("upstreamorg/unbound-model", up_commit, "config.json", up_cfg)

        b1, _ = h.seed_native(kp, "moving-m", m1, created_at=100)
        rev1 = b1["revision"]
        repo_id = f"{kp.npub}/moving-m"

        # 1. Mutable ref HEAD returns 307 to immutable URL with X-Repo-Commit, X-Linked-Etag, X-Linked-Size.
        st, hdrs, _ = _http(
            f"{h.base_url}/{repo_id}/resolve/main/config.json", method="HEAD", follow=False
        )
        assert st == 307
        assert hdrs["x-repo-commit"] == rev1
        assert hdrs["x-linked-etag"] == f'"{hashlib.sha256(cfg1).hexdigest()}"'
        assert hdrs["x-linked-size"] == str(len(cfg1))
        immutable_loc = hdrs["location"]
        assert f"/resolve/{rev1}/config.json" in immutable_loc
        assert not any("xet" in k for k in hdrs)

        # Now move `main` to rev2 BEFORE the client fetches the immutable URL from HEAD!
        b2, _ = h.seed_native(kp, "moving-m", m2, created_at=200)
        rev2 = b2["revision"]
        assert rev2 != rev1

        # GET on immutable Location from HEAD STILL returns rev1's exact bytes (not rev2)!
        st_get, hdrs_get, data_get = _http(
            f"{h.base_url}{immutable_loc}", method="GET", follow=False
        )
        assert st_get == 200
        assert data_get == cfg1
        assert hdrs_get["x-repo-commit"] == rev1
        assert hdrs_get["etag"] == f'"{hashlib.sha256(cfg1).hexdigest()}"'
        assert hdrs_get["accept-ranges"] == "bytes"

        # Meanwhile a NEW HEAD on `main` now points to rev2!
        st2, hdrs2, _ = _http(
            f"{h.base_url}/{repo_id}/resolve/main/config.json", method="HEAD", follow=False
        )
        assert st2 == 307 and hdrs2["x-repo-commit"] == rev2
        _, _, data_get2 = _http(f"{h.base_url}{hdrs2['location']}", method="GET", follow=False)
        assert data_get2 == cfg2

        # 2. Range resume (206) across piece boundaries + suffix range + 416 unsatisfiable range.
        st_r1, h_r1, b_r1 = _http(
            f"{h.base_url}/{repo_id}/resolve/{rev1}/model.safetensors",
            headers={"Range": "bytes=0-19999"},
        )
        assert st_r1 == 206 and b_r1 == w1[:20000]
        assert h_r1["content-range"] == f"bytes 0-19999/{len(w1)}"
        st_r2, h_r2, b_r2 = _http(
            f"{h.base_url}/{repo_id}/resolve/{rev1}/model.safetensors",
            headers={"Range": "bytes=20000-"},
        )
        assert st_r2 == 206 and b_r2 == w1[20000:]
        assert b_r1 + b_r2 == w1
        st_r3, _, b_r3 = _http(
            f"{h.base_url}/{repo_id}/resolve/{rev1}/model.safetensors",
            headers={"Range": "bytes=-512"},
        )
        assert st_r3 == 206 and b_r3 == w1[-512:]
        st_416, h_416, _ = _http(
            f"{h.base_url}/{repo_id}/resolve/{rev1}/model.safetensors",
            headers={"Range": f"bytes={len(w1)}-{len(w1) + 10}"},
        )
        assert st_416 == 416 and h_416["content-range"] == f"bytes */{len(w1)}"

        # 3. 404 X-Error-Code headers: EntryNotFound (+ X-Repo-Commit), RevisionNotFound, RepoNotFound.
        s_ent, h_ent, _ = _http(
            f"{h.base_url}/{repo_id}/resolve/{rev1}/optional_missing.json", method="HEAD"
        )
        assert (
            s_ent == 404
            and h_ent["x-error-code"] == "EntryNotFound"
            and h_ent["x-repo-commit"] == rev1
        )
        s_rev, h_rev, _ = _http(f"{h.base_url}/api/models/{repo_id}/revision/nonexistent-branch")
        assert s_rev == 404 and h_rev["x-error-code"] == "RevisionNotFound"
        s_rep, h_rep, _ = _http(f"{h.base_url}/api/models/{kp.npub}/no-such-model")
        assert s_rep == 404 and h_rep["x-error-code"] == "RepoNotFound"

        # 4. Explicit names NEVER hit FakeHF; unbound HF name DOES fall back to FakeHF!
        assert fake_hf.hf_requests == []
        out = _run_py_client(
            PY313,
            """
from pathlib import Path
from huggingface_hub import hf_hub_download
p = Path(hf_hub_download("upstreamorg/unbound-model", "config.json"))
assert p.read_bytes() == b'{"upstream_only":true}\\n'
print("FALLBACK_OK")
""",
            h.base_url,
            tmp_path / "hf_home_fallback",
        )
        assert "FALLBACK_OK" in out
        assert len(fake_hf.hf_requests) >= 1

        # Explicit alias pointing to missing repo must NOT fall back to FakeHF!
        before_hf = len(fake_hf.hf_requests)
        h.store.set_alias("upstreamorg/unbound-model", kp.pubkey_hex, "missing-local-repo")
        s_al, h_al, _ = _http(f"{h.base_url}/api/models/upstreamorg/unbound-model")
        assert s_al == 404 and h_al["x-error-code"] == "RepoNotFound"
        assert len(fake_hf.hf_requests) == before_hf


@pytest.mark.timeout(45)
def test_header_spanning_pieces_and_corrupt_stream_abort(tmp_path: Path) -> None:
    """D6b: safetensors header spanning >1 piece validated first; bad header -> 502; sha256 mismatch aborts stream."""
    kp = KeyPair.generate()

    # 1. Valid safetensors whose JSON header is >40 KiB (spans 2 pieces at plen=32768)!
    big_meta = {f"k{i:04d}": "v" * 80 for i in range(500)}  # ~45 KiB header
    valid_big_st = _make_safetensors(b"\xab" * 40_000, extra_meta=big_meta)
    assert struct.unpack_from("<Q", valid_big_st, 0)[0] > 32768

    d_span = tmp_path / "span_model"
    d_span.mkdir()
    (d_span / "model.safetensors").write_bytes(valid_big_st)
    (d_span / "config.json").write_bytes(b'{"span":true}\n')

    # 2. Corrupt-stream model: manifest sha256 mismatches actual torrent bytes (valid v2 pieces, wrong flat sha256)!
    d_corrupt = tmp_path / "corrupt_model"
    d_corrupt.mkdir()
    good_st = _make_safetensors(bytes((i * 13) % 256 for i in range(90_000)))
    (d_corrupt / "model.safetensors").write_bytes(good_st)
    (d_corrupt / "config.json").write_bytes(b'{"corrupt":true}\n')

    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        b_span, _ = h.seed_native(kp, "span-m", d_span, plen=32768, created_at=100)
        st, _, got = _http(
            f"{h.base_url}/{kp.npub}/span-m/resolve/{b_span['revision']}/model.safetensors"
        )
        assert st == 200 and got == valid_big_st

        # Inject a manifest with wrong sha256 for model.safetensors (bypassing files_dir check, as a malicious publisher could sign!).
        ev_c, body_c, built_c = build_native_release(
            kp, d_corrupt, repo="corrupt-m", license_spdx="MIT", plen=32768, created_at=100
        )
        # Re-sign a manifest whose sha256 for model.safetensors is flipped while torrent pieces_root matches actual bytes!
        bad_body = json.loads(ev_c.content)
        for mf in bad_body["files"]:
            if mf["path"] == "model.safetensors":
                mf["sha256"] = ("0" if mf["sha256"][0] != "0" else "1") + mf["sha256"][1:]
        # Make it a bridged manifest so revision doesn't need to re-derive info.name while keeping the exact torrent!
        bad_body["hf_origin"] = {
            "repo": "evil/corrupt-m",
            "commit": built_c.name,
            "upstream_digest_alg": "sha256",
        }
        # Build pf-hybrid-1 torrent for evil/corrupt-m with the actual bytes.
        from shardbee.constants import PROFILE_PF_HYBRID
        from shardbee.torrent.profile import build_profile_torrent

        pf_built = build_profile_torrent(
            PROFILE_PF_HYBRID, d_corrupt, [], repo="evil/corrupt-m", plen=32768
        )
        bad_body["torrents"] = [
            {
                "btih": pf_built.btih,
                "btmh": pf_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {f["path"]: f["path"] for f in bad_body["files"]},
            }
        ]
        bad_body["torrent_file"] = {"sha256": hashlib.sha256(pf_built.raw).hexdigest(), "urls": []}
        bad_ev = build_manifest_event(kp, bad_body, created_at=100)
        h.index.ingest_manifest(bad_ev, torrent_bytes=pf_built.raw, enforce_profile_plen=False)
        h.store.put_torrent_blob(pf_built.raw, pf_built.btmh)
        h.index.ingest_refs(
            build_refs_event(kp, "corrupt-m", {"main": bad_body["revision"]}, created_at=100)
        )

        save_root = tmp_path / "proxy_data" / "torrents" / pf_built.btmh
        rev_dir = save_root / pf_built.name
        rev_dir.mkdir(parents=True, exist_ok=True)
        for p in pf_built.file_sizes:
            (rev_dir / p).write_bytes((d_corrupt / p).read_bytes())
        asyncio.run_coroutine_threadsafe(
            h._add_and_wait(bad_body, pf_built.raw, save_root), h._loop
        ).result(timeout=20)

        # Raw HTTP read MUST receive truncated body (< Content-Length) or connection error!
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", h.proxy.port, timeout=15)
        try:
            conn.request(
                "GET", f"/{kp.npub}/corrupt-m/resolve/{bad_body['revision']}/model.safetensors"
            )
            resp = conn.getresponse()
            assert resp.status == 200
            declared_len = int(resp.getheader("Content-Length") or "0")
            assert declared_len == len(good_st)
            with pytest.raises(http.client.IncompleteRead) as inc_exc:
                resp.read()
            assert len(inc_exc.value.partial) < declared_len
        finally:
            conn.close()

        # H9+J11+U4: after full-file sha256 failure, subsequent reads/suffix retries return 502 via SQLite only!
        st_suf, _, b_suf = _http(
            f"{h.base_url}/{kp.npub}/corrupt-m/resolve/{bad_body['revision']}/model.safetensors",
            headers={"Range": "bytes=-1024"},
        )
        assert st_suf == 502 and b"prior integrity failure" in b_suf
        st_res, _, _ = _http(
            f"{h.base_url}/{kp.npub}/corrupt-m/resolve/{bad_body['revision']}/model.safetensors",
            headers={"Range": "bytes=65536-"},
        )
        assert st_res == 502

        # Real huggingface_hub client MUST fail and NEVER cache the corrupt file!
        proc = subprocess.run(
            [
                PY313,
                "-c",
                f"""
from huggingface_hub import hf_hub_download
hf_hub_download("{kp.npub}/corrupt-m", "model.safetensors")
""",
            ],
            env=_client_env(h.base_url, tmp_path / "hf_home_corrupt"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode != 0, "huggingface_hub MUST reject corrupt-stream abort!"
        # And the file is NOT marked verified in Store!
        assert (
            h.store._one(
                "SELECT sha256 FROM verified_files WHERE pubkey=? AND repo=? AND revision=? AND rel_path=?",
                (kp.pubkey_hex, "corrupt-m", bad_body["revision"], "model.safetensors"),
            )
            is None
        )
        assert fake_hf.hf_requests == []  # Verification failure NEVER falls back to HF!
        # U4: once mark_file_verified clears SQLite failed_files, the live streamer immediately stops returning 502!
        bad_sha = next(
            mf["sha256"] for mf in bad_body["files"] if mf["path"] == "model.safetensors"
        )
        h.store.mark_file_verified(
            kp.pubkey_hex,
            "corrupt-m",
            bad_body["revision"],
            "model.safetensors",
            bad_sha,
            pf_built.btmh,
        )
        st_clr, _, b_clr = _http(
            f"{h.base_url}/{kp.npub}/corrupt-m/resolve/{bad_body['revision']}/model.safetensors",
            headers={"Range": "bytes=-128"},
        )
        assert st_clr == 206 and b_clr == good_st[-128:]

    # 3. Also test bad safetensors header spanning 2 pieces -> rejected with 502 BEFORE sending any body!
    bad_hdr_json = (
        b'{"bad":{"dtype":"F32","shape":[1],"data_offsets":[999999,9999999]},'
        + b'"__metadata":{"p":"'
        + b"x" * 35000
        + b'"}}'
    )
    bad_st = struct.pack("<Q", len(bad_hdr_json)) + bad_hdr_json + b"\x00" * 16
    d_badhdr = tmp_path / "badhdr_model"
    d_badhdr.mkdir()
    (d_badhdr / "model.safetensors").write_bytes(bad_st)
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_PF_HYBRID
    from shardbee.torrent.profile import build_profile_torrent

    bh_built = build_profile_torrent(
        PROFILE_PF_HYBRID, d_badhdr, [], repo="evil/badhdr", plen=32768
    )
    bh_rev = "b" * 40
    bh_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "badhdr-m",
        "revision": bh_rev,
        "files": [
            {
                "path": "model.safetensors",
                "size": len(bad_st),
                "sha256": hashlib.sha256(bad_st).hexdigest(),
                "pieces_root": bh_built.file_roots["model.safetensors"],
                "role": "weights",
            }
        ],
        "torrents": [
            {
                "btih": bh_built.btih,
                "btmh": bh_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {"model.safetensors": "model.safetensors"},
            }
        ],
        "torrent_file": {"sha256": hashlib.sha256(bh_built.raw).hexdigest(), "urls": []},
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "evil/badhdr", "commit": bh_rev, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    bh_ev = build_manifest_event(kp, bh_body, created_at=100)
    with FakeHF() as fake_hf2, _ProxyHarness(tmp_path / "h2", hf_upstream=fake_hf2.base_url) as h2:
        h2.index.ingest_manifest(bh_ev, torrent_bytes=bh_built.raw, enforce_profile_plen=False)
        h2.store.put_torrent_blob(bh_built.raw, bh_built.btmh)
        h2.index.ingest_refs(build_refs_event(kp, "badhdr-m", {"main": bh_rev}, created_at=100))
        sr = tmp_path / "h2" / "proxy_data" / "torrents" / bh_built.btmh
        (sr / bh_built.name).mkdir(parents=True)
        (sr / bh_built.name / "model.safetensors").write_bytes(bad_st)
        asyncio.run_coroutine_threadsafe(
            h2._add_and_wait(bh_body, bh_built.raw, sr), h2._loop
        ).result(timeout=20)
        st_bh, _, body_bh = _http(
            f"{h2.base_url}/{kp.npub}/badhdr-m/resolve/{bh_rev}/model.safetensors"
        )
        assert st_bh == 502
        assert b"verification failed" in body_bh
        assert fake_hf2.hf_requests == []


@pytest.mark.timeout(20)
def test_v2_piece_tamper_rejected_and_head_prewarms(tmp_path: Path) -> None:
    """D6b: tampered v2 piece is never emitted; HEAD triggers background prewarm."""
    kp = KeyPair.generate()
    m_dir = _make_bert_model_dir(tmp_path / "tamper_src", tag="v1", tensor_size=80_000)
    w_bytes = (m_dir / "model.safetensors").read_bytes()

    tamper_piece_idx: list[int] = [0]

    async def _tampering_reader(
        key: str, torrent_path: str, offset: int, length: int, timeout: float
    ) -> bytes:
        chunk = w_bytes[offset : offset + length]
        if torrent_path == "model.safetensors" and offset // 32768 in tamper_piece_idx:
            # Flip 1 byte inside the piece -> breaks v2 Merkle check!
            return bytes([chunk[0] ^ 0xFF]) + chunk[1:]
        return chunk

    with (
        FakeHF() as fake_hf,
        _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url, range_reader=_tampering_reader) as h,
    ):
        body, _ = h.seed_native(kp, "v2-check", m_dir, plen=32768)
        rev = body["revision"]

        # Tampered piece 0 fails header-phase v2 verification -> 502 with zero file bytes emitted!
        st0, _, b0 = _http(f"{h.base_url}/{kp.npub}/v2-check/resolve/{rev}/model.safetensors")
        assert st0 == 502 and b"verification failed" in b0

        # Tampered piece 2 (after valid piece 0 & 1) aborts mid-stream -> IncompleteRead!
        tamper_piece_idx[:] = [2]
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", h.proxy.port, timeout=15)
        try:
            conn.request("GET", f"/{kp.npub}/v2-check/resolve/{rev}/model.safetensors")
            resp = conn.getresponse()
            assert resp.status == 200
            with pytest.raises(http.client.IncompleteRead) as exc:
                resp.read()
            assert len(exc.value.partial) < len(w_bytes)
        finally:
            conn.close()

        # Verify HEAD triggers _schedule_prewarm cleanly!
        prewarmed: list[str] = []
        orig_prewarm = h.engine.prewarm_range

        def _spy_prewarm(key: str, file_path: str, offset: int = 0, length: int = 1) -> None:
            prewarmed.append(file_path)
            orig_prewarm(key, file_path, offset, length)

        h.engine.prewarm_range = _spy_prewarm  # type: ignore[method-assign]
        st_h, _, _ = _http(
            f"{h.base_url}/{kp.npub}/v2-check/resolve/main/model.safetensors", method="HEAD"
        )
        assert st_h == 307
        import time

        for _ in range(50):
            if "model.safetensors" in prewarmed:
                break
            time.sleep(0.02)
        assert "model.safetensors" in prewarmed


@pytest.mark.timeout(30)
def test_h8_fallback_auth_scoping_relative_redirect_and_streaming(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """H8+J4: Auth/HF_TOKEN scoped to huggingface.co/hf.co; catch-all forwards non-model routes & relative redirects for real Hub 0.36/2.7; bound names never fall back."""
    from shardbee.constants import get_paths
    from shardbee.daemon import Daemon, DaemonConfig
    from shardbee.net import is_official_hf_origin

    assert is_official_hf_origin("https://huggingface.co") and is_official_hf_origin(
        "https://hf.co"
    )
    assert not is_official_hf_origin("http://huggingface.co") and not is_official_hf_origin(
        "http://127.0.0.1:8080"
    )
    assert not is_official_hf_origin("https://huggingface.co.evil.test")

    kp = KeyPair.generate()
    commit = "8" * 40
    payload = b'{"rel_redirect":true,"blob":"' + b"z" * 100_000 + b'"}\n'
    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        fake_hf.configure_repo("uporg/rel-m", default_commit=commit, license_name="mit")
        fake_hf.add_file("uporg/rel-m", commit, "config.json", payload)
        rel_loc = f"/api/resolve-cache/models/uporg/rel-m/{commit}/config.json"
        fake_hf.set_redirect_override("uporg/rel-m", commit, "config.json", rel_loc)

        # 1. J4: Real Hub 2.7 (PY314) and Hub 0.36 (PY_HF036) follow relative redirect through proxy & get HEAD metadata + streamed body!
        dl_code = f"""
from pathlib import Path
from huggingface_hub import hf_hub_download
p = Path(hf_hub_download("uporg/rel-m", "config.json"))
assert len(p.read_bytes()) == {len(payload)}
print("J4_REL_OK")
"""
        for label, py_bin in _client_pythons(("py314", PY314), ("hf036", PY_HF036)):
            assert "J4_REL_OK" in _run_py_client(
                py_bin, dl_code, h.base_url, tmp_path / f"hf_home_j4_{label}"
            )

        # 2. Authorization header MUST NOT be forwarded to non-official upstream; relative Location stays relative!
        st_r, hdrs_r, _ = _http(
            f"{h.base_url}/uporg/rel-m/resolve/main/config.json",
            headers={"Authorization": "Bearer hf_secret"},
            follow=False,
        )
        assert st_r == 307 and hdrs_r["location"] == rel_loc
        assert fake_hf.hf_requests and "authorization" not in fake_hf.hf_requests[-1]["headers"]

        # 3. J4: Catch-all forwards non-model routes (/api/whoami-v2) while NEVER falling back for bound names!
        st_w, _, b_w = _http(f"{h.base_url}/api/whoami-v2")
        assert st_w == 200 and json.loads(b_w)["name"] == "fake-hf-user"
        h.store.set_alias("boundorg/bound-m", kp.pubkey_hex, "bound-m")
        before = len(fake_hf.hf_requests)
        for blocked in (
            f"/{kp.npub}/any/raw/main/a",
            "/alice@example.com/any/raw/main/a",
            "/boundorg/bound-m/raw/main/a",
            f"/api/models/{kp.npub}/any/commits/main",
        ):
            st_b, _, _ = _http(f"{h.base_url}{blocked}")
            assert st_b == 404
        assert len(fake_hf.hf_requests) == before

        # 4. Daemon ignores ambient HF_TOKEN when hf_upstream is not huggingface.co/hf.co!
        monkeypatch.setenv("HF_TOKEN", "hf_ambient_secret")
        d = Daemon(
            DaemonConfig(
                paths=get_paths(tmp_path / "d_h8"),
                hf_upstream=fake_hf.base_url,
                allow_loopback=True,
                emit_notice=False,
            )
        )
        try:
            assert d.shim._hf_token is None
        finally:
            d.store.close()


@pytest.mark.timeout(20)
def test_h12_missing_kind_b_refs_gives_revision_not_found_not_invented_main(tmp_path: Path) -> None:
    """H12: missing signed Kind B refs -> mutable main gives 404 RevisionNotFound, /refs has no branches, immutable works."""
    kp = KeyPair.generate()
    src = tmp_path / "norefs_src"
    src.mkdir()
    cfg = b'{"norefs":true}\n'
    (src / "config.json").write_bytes(cfg)
    ev, body, built = build_native_release(kp, src, repo="norefs-m", license_spdx="MIT", plen=32768)
    commit = body["revision"]

    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        h.index.ingest_manifest(ev, torrent_bytes=built.raw, enforce_profile_plen=False)
        h.store.put_torrent_blob(built.raw, built.btmh)
        sr = tmp_path / "proxy_data" / "torrents" / built.btmh
        (sr / built.name).mkdir(parents=True)
        (sr / built.name / "config.json").write_bytes(cfg)
        asyncio.run_coroutine_threadsafe(h._add_and_wait(body, built.raw, sr), h._loop).result(
            timeout=15
        )

        st_main, h_main, _ = _http(f"{h.base_url}/{kp.npub}/norefs-m/resolve/main/config.json")
        assert st_main == 404 and h_main["x-error-code"] == "RevisionNotFound"
        st_refs, _, b_refs = _http(f"{h.base_url}/api/models/{kp.npub}/norefs-m/refs")
        assert (
            st_refs == 200
            and json.loads(b_refs)["branches"] == []
            and json.loads(b_refs)["tags"] == []
        )
        st_imm, _, b_imm = _http(f"{h.base_url}/{kp.npub}/norefs-m/resolve/{commit}/config.json")
        assert st_imm == 200 and b_imm == cfg
        # S2+T3: proxy rejects foreign/malformed Host headers (including [::1]evil.com) and runs NIP-05 lookup off the event loop!
        for bad_host in ("evil.example:7878", "[::1]evil.com", "[::1]:abc"):
            assert (
                _http(
                    f"{h.base_url}/api/models/{kp.npub}/norefs-m/refs", headers={"Host": bad_host}
                )[0]
                == 403
            )
        called_on: list[int] = []
        h.resolver._nip05_fetcher = lambda u, d: (
            called_on.append(threading.get_ident()),
            kp.pubkey_hex,
        )[1]
        st_n05, _, _ = _http(f"{h.base_url}/api/models/alice@example.com/norefs-m/refs")
        assert st_n05 == 200 and called_on and called_on[0] != h._thread.ident


@pytest.mark.timeout(45)
def test_j2_hf_fallback_strips_xet_headers_for_real_hub_clients(tmp_path: Path) -> None:
    """J2: _proxy_hf_fallback drops x-xet-* and Link headers so hub 0.36 & 2.7 download signed CDN Location directly."""
    commit = "2" * 40
    payload = b"XET_BACKED_WEIGHT_BYTES_" * 4096
    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        fake_hf.configure_repo("xetorg/xet-m", default_commit=commit, license_name="mit")
        fake_hf.add_file("xetorg/xet-m", commit, "weights.bin", payload, is_lfs=True)
        fake_hf.set_resolve_headers(
            "xetorg/xet-m",
            commit,
            "weights.bin",
            {
                "X-Xet-Hash": hashlib.sha256(payload).hexdigest(),
                "Link": f'<{fake_hf.base_url}/api/models/xetorg/xet-m/xet-read-token/{commit}>; rel="xet-auth"',
            },
        )
        dl_code = f"""
from pathlib import Path
from huggingface_hub import hf_hub_download
p = Path(hf_hub_download("xetorg/xet-m", "weights.bin"))
assert p.read_bytes() == {payload!r}
print("J2_XET_FALLBACK_OK")
"""
        for label, py_bin in _client_pythons(("py314", PY314), ("hf036", PY_HF036)):
            out = _run_py_client(py_bin, dl_code, h.base_url, tmp_path / f"hf_home_j2_{label}")
            assert "J2_XET_FALLBACK_OK" in out
        st, hdrs, _ = _http(
            f"{h.base_url}/xetorg/xet-m/resolve/main/weights.bin", method="HEAD", follow=False
        )
        assert st == 307 and "link" not in hdrs and not any(k.startswith("x-xet-") for k in hdrs)
        assert not any("xet-read-token" in r["path"] for r in fake_hf.hf_requests)


@pytest.mark.timeout(45)
def test_k1_scoped_xet_strip_preserves_token_headers_and_tree_pagination(tmp_path: Path) -> None:
    """K1: xet-read-token keeps X-Xet-* headers for snapshot_download; list_repo_tree keeps Link rel='next' across pages."""
    c_xet, c_pg = "1" * 40, "2" * 40
    payload = b"XET_SNAP_PAYLOAD_" * 512
    cas_url = "http://127.0.0.1:9/cas"
    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        fake_hf.configure_repo("xetorg/snap-m", default_commit=c_xet, license_name="mit")
        fake_hf.add_file("xetorg/snap-m", c_xet, "weights.bin", payload, is_lfs=True)
        fake_hf.enable_xet_tree("xetorg/snap-m", cas_url)

        fake_hf.configure_repo("pageorg/big-m", default_commit=c_pg, license_name="mit")
        fake_hf.add_file("pageorg/big-m", c_pg, "f1.json", b'{"p":1}\n')
        fake_hf.add_file("pageorg/big-m", c_pg, "f2.json", b'{"p":2}\n')
        fake_hf.set_tree_page_size("pageorg/big-m", 1)

        code = f"""
from pathlib import Path
import huggingface_hub.utils._xet as _xet_mod
from huggingface_hub import HfApi, snapshot_download

seen = []
class _FakeGroup:
    def __init__(self, endpoint, token, **_):
        self._info = (endpoint, token)
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def start_download_file(self, _fi, dest):
        seen.append(self._info)
        Path(dest).write_bytes({payload!r})
class _FakeSession:
    def new_file_download_group(self, **kw): return _FakeGroup(kw["endpoint"], kw["token"])
_xet_mod.get_xet_session = lambda: _FakeSession()

snap = Path(snapshot_download("xetorg/snap-m"))
assert (snap / "weights.bin").read_bytes() == {payload!r}
assert seen == [({cas_url!r}, "xet_tok_ok")]

paths = [x.path for x in HfApi().list_repo_tree("pageorg/big-m")]
assert paths == ["f1.json", "f2.json"], f"got {{paths}}"
print("K1_OK")
"""
        assert "K1_OK" in _run_py_client(PY314, code, h.base_url, tmp_path / "hf_home_k1")
        # K2 + Fix Loop #5: unbound HF fallback forwards >1 MiB uploads (2 MiB POST reaches FakeHF intact)!
        ok_body = b"x" * (2 * 1024 * 1024)
        st_p, _, b_p = _http(
            f"{h.base_url}/api/models/uporg/u-m/commit/main",
            method="POST",
            data=ok_body,
            headers={"Content-Type": "application/json"},
        )
        assert st_p == 200 and json.loads(b_p) == {"method": "POST", "len": len(ok_body)}
        del_body = b'{"name":"u-m","type":"model"}'
        st_d, _, b_d = _http(
            f"{h.base_url}/api/repos/delete",
            method="DELETE",
            data=del_body,
            headers={"Content-Type": "application/json"},
        )
        assert st_d == 200 and json.loads(b_d) == {"method": "DELETE", "len": len(del_body)}
        # K6: unbound single-component HF id falls back; bound /api/resolve-cache/models/<id> returns 404 without upstream!
        c_g = "3" * 40
        fake_hf.configure_repo("gpt2", default_commit=c_g, license_name="mit")
        fake_hf.add_file("gpt2", c_g, "config.json", b'{"arch":"gpt2"}\n')
        st_gi, _, b_gi = _http(f"{h.base_url}/api/models/gpt2")
        assert st_gi == 200 and json.loads(b_gi)["id"] == "gpt2"
        st_gf, _, b_gf = _http(f"{h.base_url}/gpt2/resolve/main/config.json", follow=True)
        assert st_gf == 200 and b_gf == b'{"arch":"gpt2"}\n'
        h.store.set_alias("team/local", KeyPair.generate().pubkey_hex, "local")
        before = len(fake_hf.hf_requests)
        st_rc, _, _ = _http(f"{h.base_url}/api/resolve-cache/models/team/local/{c_g}/config.json")
        assert st_rc == 404 and len(fake_hf.hf_requests) == before
        # V2: bound one-component alias /refs MUST hit local /refs (not /api/models/{ns}/{repo}) with 0 upstream requests!
        kp_v2 = KeyPair.generate()
        d_v2 = tmp_path / "v2_m"
        d_v2.mkdir()
        (d_v2 / "config.json").write_bytes(b'{"v2":true}\n')
        b_v2, _ = h.seed_native(kp_v2, "short-target", d_v2, plen=32768)
        h.store.set_alias("short", kp_v2.pubkey_hex, "short-target")
        st_v2, _, body_v2 = _http(f"{h.base_url}/api/models/short/refs")
        assert st_v2 == 200 and len(fake_hf.hf_requests) == before
        assert json.loads(body_v2)["branches"] == [
            {"name": "main", "ref": "refs/heads/main", "targetCommit": b_v2["revision"]}
        ]
        # M2 follow-up #1: bound alias whose second segment is literally 'refs' (team/refs) MUST NOT leak to HF fallback!
        h.store.set_alias("team/refs", kp_v2.pubkey_hex, "short-target")
        st_tr, _, body_tr = _http(f"{h.base_url}/api/models/team/refs")
        assert st_tr == 200 and len(fake_hf.hf_requests) == before
        assert (
            json.loads(body_tr)["id"] == "team/refs"
            and json.loads(body_tr)["sha"] == b_v2["revision"]
        )
        st_tr_refs, _, body_tr_refs = _http(f"{h.base_url}/api/models/team/refs/refs")
        assert st_tr_refs == 200 and len(fake_hf.hf_requests) == before
        assert json.loads(body_tr_refs)["branches"][0]["targetCommit"] == b_v2["revision"]
        h.store.set_alias("ghost/refs", KeyPair.generate().pubkey_hex, "missing-target")
        st_gr, _, _ = _http(f"{h.base_url}/api/models/ghost/refs")
        assert st_gr == 404 and len(fake_hf.hf_requests) == before


@pytest.mark.timeout(25)
def test_pr7_proxy_host_port_browser_headers_and_body_cap(tmp_path: Path) -> None:
    """PR7 (#36): exact loopback Host incl. port, 403 on any Origin or Sec-Fetch-Site, nosniff + CORP same-origin, 1 MiB cap."""
    kp = KeyPair.generate()
    src = tmp_path / "pr7_m"
    src.mkdir()
    (src / "config.json").write_bytes(b'{"pr7":true}\n')
    with FakeHF() as fake_hf, _ProxyHarness(tmp_path, hf_upstream=fake_hf.base_url) as h:
        body, _ = h.seed_native(kp, "pr7-model", src, plen=32768)
        rev = body["revision"]

        # 1) Wrong Host port rejected with 403 + security headers
        from urllib.parse import urlsplit

        bound_port = urlsplit(h.base_url).port
        assert bound_port is not None
        wrong_port = bound_port + 1 if bound_port < 65535 else bound_port - 1
        st_hp, hdrs_hp, raw_hp = _http(
            f"{h.base_url}/api/models/{kp.npub}/pr7-model",
            headers={"Host": f"127.0.0.1:{wrong_port}"},
        )
        assert st_hp == 403
        assert f"{bound_port}" in raw_hp.decode("utf-8") and "remapped port" in raw_hp.decode(
            "utf-8"
        )
        assert hdrs_hp.get("x-content-type-options") == "nosniff"
        assert hdrs_hp.get("cross-origin-resource-policy") == "same-origin"

        # 1b) Bound route (>1 MiB POST to paths-info) still rejected with 413 (#5)
        st_bound_over, _, _ = _http(
            f"{h.base_url}/api/models/{kp.npub}/pr7-model/paths-info/{rev}",
            method="POST",
            data=b'{"paths":["' + (b"a" * 1_200_000) + b'"]}',
            headers={"Content-Type": "application/json"},
        )
        assert st_bound_over == 413

        # 2) ANY Origin or Sec-Fetch-Site header -> 403 across GET, HEAD, POST paths-info, OPTIONS preflight, fallback
        for meth, path, hdr in (
            ("GET", f"/api/models/{kp.npub}/pr7-model", {"Origin": "https://evil.example"}),
            (
                "GET",
                f"/api/models/{kp.npub}/pr7-model",
                {"Origin": f"http://127.0.0.1:{bound_port}"},
            ),
            (
                "HEAD",
                f"/{kp.npub}/pr7-model/resolve/{rev}/config.json",
                {"Sec-Fetch-Site": "cross-site"},
            ),
            (
                "GET",
                f"/{kp.npub}/pr7-model/resolve/{rev}/config.json",
                {"Sec-Fetch-Site": "same-origin"},
            ),
            ("POST", f"/api/models/{kp.npub}/pr7-model/paths-info/{rev}", {"Origin": "null"}),
            ("OPTIONS", f"/api/models/{kp.npub}/pr7-model", {"Origin": "https://evil.example"}),
            ("GET", "/api/models/unbound/repo", {"Sec-Fetch-Site": "none"}),
        ):
            st_b, hdrs_b, _ = _http(f"{h.base_url}{path}", method=meth, headers=hdr)
            assert st_b == 403, f"expected 403 for {meth} {path} {hdr}, got {st_b}"
            assert hdrs_b.get("x-content-type-options") == "nosniff"
            assert hdrs_b.get("cross-origin-resource-policy") == "same-origin"
        assert fake_hf.hf_requests == []  # rejected BEFORE fallback or resolution!

        # 3) Native HF client without Origin/Sec-Fetch-Site succeeds on JSON + streamed GET with security headers
        st_info, hdrs_info, _ = _http(f"{h.base_url}/api/models/{kp.npub}/pr7-model")
        assert st_info == 200
        assert hdrs_info.get("x-content-type-options") == "nosniff"
        assert hdrs_info.get("cross-origin-resource-policy") == "same-origin"

        st_file, hdrs_file, raw_file = _http(
            f"{h.base_url}/{kp.npub}/pr7-model/resolve/{rev}/config.json"
        )
        assert st_file == 200 and raw_file == b'{"pr7":true}\n'
        assert hdrs_file.get("x-content-type-options") == "nosniff"
        assert hdrs_file.get("cross-origin-resource-policy") == "same-origin"


def _make_proxy_basalt(total_size: int = 2 * 1024 * 1024 + 4096) -> bytes:
    from shardbee import safety

    buf = bytearray(total_size)
    struct.pack_into(
        "<8sIIQBB6s32s",
        buf,
        0,
        b"BASALTMF",
        2,
        1,
        total_size,
        0,
        0,
        b"\x00" * 6,
        b"\x00" * 32,
    )
    struct.pack_into(
        "<64sQQ32sB15s",
        buf,
        64,
        b"meta".ljust(64, b"\x00"),
        safety.BASALT_SECTION_ALIGN,
        4096,
        b"\x00" * 32,
        0,
        b"\x00" * 15,
    )
    buf[safety.BASALT_SECTION_ALIGN : safety.BASALT_SECTION_ALIGN + 16] = b"BASALT_PAYLOAD!!"
    return bytes(buf)


def _make_proxy_npz(*, bad_pickle: bool = False, n_floats: int = 8192) -> bytes:
    import io
    import pickle
    import zipfile

    if bad_pickle:
        hdr = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + pickle.dumps({"evil": 1})
    else:
        hdr = f"{{'descr': '<f4', 'fortran_order': False, 'shape': ({n_floats},), }}\n".encode(
            "ascii"
        )
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + (b"\x42" * (n_floats * 4))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("w.npy", npy)
    return buf.getvalue()


@pytest.mark.timeout(45)
def test_proxy_basalt_and_npz_200_206_multipiece_invalid_suffix_and_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Proxy validates multi-piece .basalt headers and full .npz before sending bytes; rejects bad suffix range and empties."""
    import io

    from shardbee import safety
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
    from shardbee.manifest import derive_native_revision, make_torrent_file_entry
    from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once

    kp = KeyPair.generate()
    basalt_bytes = _make_proxy_basalt()
    good_npz = _make_proxy_npz(bad_pickle=False, n_floats=8192)  # > 32 KiB -> multi-piece at 16 KiB
    assert len(good_npz) > 32_768
    bad_npz = _make_proxy_npz(bad_pickle=True)
    good_st = _make_safetensors(b"ST_PAYLOAD_BYTES" * 16, extra_meta={"pad": "x" * 70_000})
    assert len(good_st) > 70_000

    # 1. Valid .basalt (header spans 4 pieces at plen=16384), multi-piece .st (>64 KiB header), and .npz serve 200/206.
    src_ok = tmp_path / "ok_basalt"
    src_ok.mkdir()
    (src_ok / "model.basalt").write_bytes(basalt_bytes)
    (src_ok / "model.st").write_bytes(good_st)
    (src_ok / "edit.npz").write_bytes(good_npz)

    read_log: list[tuple[str, int, int]] = []
    basalt_hdr_lens: list[int] = []
    full_val_paths: list[str] = []
    orig_val_basalt = safety.validate_basalt_header
    orig_val_bytes = safety.validate_file_bytes

    def _spy_val_basalt(data: bytes | bytearray, file_size: int, rel_path: str) -> dict[str, int]:
        basalt_hdr_lens.append(len(data))
        return orig_val_basalt(data, file_size, rel_path)

    def _spy_val_bytes(rel_path: str, data: bytes) -> str:
        full_val_paths.append(rel_path)
        return orig_val_bytes(rel_path, data)

    monkeypatch.setattr(safety, "validate_basalt_header", _spy_val_basalt)
    monkeypatch.setattr(safety, "validate_file_bytes", _spy_val_bytes)
    with FakeHF() as fake_hf, _ProxyHarness(tmp_path / "h_ok", hf_upstream=fake_hf.base_url) as h:
        body_ok, _ = h.seed_native(kp, "basalt-ok", src_ok, plen=16384)
        rev_ok = body_ok["revision"]
        body_bigp, _ = h.seed_native(kp, "basalt-bigp", src_ok, plen=131072)
        rev_bigp = body_bigp["revision"]

        orig_read = h.proxy._range_reader

        async def _spy_read(key: str, path: str, off: int, length: int, timeout: float) -> bytes:
            read_log.append((path, off, length))
            return await orig_read(key, path, off, length, timeout)

        h.proxy._range_reader = _spy_read

        # Full 200 for .npz: pieces cached during ensure_header_valid are NOT read twice!
        read_log.clear()
        st, _hdrs, data = _http(f"{h.base_url}/{kp.npub}/basalt-ok/resolve/{rev_ok}/edit.npz")
        assert st == 200 and data == good_npz
        # Number of piece reads equals ceil(len(good_npz) / 16384) (each piece read once, not twice).
        exp_npz_pieces = (len(good_npz) + 16384 - 1) // 16384
        assert len(read_log) == exp_npz_pieces

        # 206 range for .npz
        st_r, hdrs_r, data_r = _http(
            f"{h.base_url}/{kp.npub}/basalt-ok/resolve/{rev_ok}/edit.npz",
            headers={"Range": "bytes=10-49"},
        )
        assert st_r == 206 and data_r == good_npz[10:50]
        assert hdrs_r["content-range"] == f"bytes 10-49/{len(good_npz)}"

        # 206 range for .basalt (4-piece 64 KiB header validated before serving tail!)
        off_sig = safety.BASALT_SECTION_ALIGN
        st_b26, hdrs_b26, data_b26 = _http(
            f"{h.base_url}/{kp.npub}/basalt-ok/resolve/{rev_ok}/model.basalt",
            headers={"Range": f"bytes={off_sig}-{off_sig + 15}"},
        )
        assert st_b26 == 206 and data_b26 == b"BASALT_PAYLOAD!!"
        assert hdrs_b26["content-range"] == f"bytes {off_sig}-{off_sig + 15}/{len(basalt_bytes)}"

        # Full 200 for .basalt (and large 128 KiB piece passes <= 64 KiB buffer to validator)
        st_b200, _, data_b200 = _http(
            f"{h.base_url}/{kp.npub}/basalt-ok/resolve/{rev_ok}/model.basalt"
        )
        assert st_b200 == 200 and data_b200 == basalt_bytes
        st_bp, _, data_bp = _http(
            f"{h.base_url}/{kp.npub}/basalt-bigp/resolve/{rev_bigp}/model.basalt",
            headers={"Range": "bytes=0-15"},
        )
        assert st_bp == 206 and data_bp == basalt_bytes[:16]
        assert basalt_hdr_lens and all(n <= safety.BASALT_HEADER_BYTES for n in basalt_hdr_lens)

        # Full 200 and Range 206 for multi-piece >64 KiB .st (no whole-text buffering, no double piece reads).
        read_log.clear()
        full_val_paths.clear()
        st_s200, _, data_s200 = _http(f"{h.base_url}/{kp.npub}/basalt-ok/resolve/{rev_ok}/model.st")
        assert st_s200 == 200 and data_s200 == good_st
        assert "model.st" not in full_val_paths
        assert len(read_log) == (len(good_st) + 16384 - 1) // 16384
        st_s26, _, data_s26 = _http(
            f"{h.base_url}/{kp.npub}/basalt-ok/resolve/{rev_ok}/model.st",
            headers={"Range": "bytes=-16"},
        )
        assert st_s26 == 206 and data_s26 == good_st[-16:]

        # 2. Synthetic manifest containing invalid .npz/.st + empty .basalt/.npz/.safetensors/.st/.gguf.
        bad_files = {
            "bad.npz": bad_npz,
            "bad.st": b"NOT_ST_HEADER" + b"\x00" * 32,
            "empty.basalt": b"",
            "empty.gguf": b"",
            "empty.npz": b"",
            "empty.safetensors": b"",
            "empty.st": b"",
        }
        rel_paths = sorted(bad_files)
        hashed = hash_sources_once(
            [(p.split("/"), lambda b=bad_files[p]: io.BytesIO(b)) for p in rel_paths],
            16384,
            compute_sums=True,
        )
        draft = {
            "schema": MANIFEST_SCHEMA,
            "repo": "basalt-bad",
            "files": [
                {
                    "path": p,
                    "size": hashed.file_sizes[p],
                    "sha256": hashed.file_hashes[p],
                    "role": safety.classify_file_role(p),
                    **(
                        {"pieces_root": hashed.file_roots[p].hex()}
                        if hashed.file_sizes[p] > 0
                        else {}
                    ),
                }
                for p in rel_paths
            ],
            "license": "MIT",
            "ext": {},
        }
        rev_bad = derive_native_revision(draft)
        raw_bad, _, btih_bad, btmh_bad = finalize_hybrid_torrent(rev_bad, hashed, [])
        body_bad = {
            **draft,
            "revision": rev_bad,
            "torrents": [
                {
                    "btih": btih_bad,
                    "btmh": btmh_bad,
                    "profile": PROFILE_NATIVE,
                    "role": "own",
                    "file_map": {p: p for p in rel_paths},
                }
            ],
            "torrent_file": make_torrent_file_entry(raw_bad),
            "web_seeds": [],
            "trackers": [],
        }
        ev_bad = build_manifest_event(kp, body_bad, created_at=200)
        h.index.ingest_manifest(ev_bad, torrent_bytes=raw_bad, enforce_profile_plen=False)
        h.store.put_torrent_blob(raw_bad, btmh_bad)
        h.index.ingest_refs(build_refs_event(kp, "basalt-bad", {"main": rev_bad}, created_at=200))

        save_bad = h.tmp_path / "proxy_data" / "torrents" / btmh_bad
        rev_bad_dir = save_bad / rev_bad
        rev_bad_dir.mkdir(parents=True, exist_ok=True)
        for p, content in bad_files.items():
            (rev_bad_dir / p).write_bytes(content)
        fut = asyncio.run_coroutine_threadsafe(
            h._add_and_wait(body_bad, raw_bad, save_bad), h._loop
        )
        fut.result(timeout=20)

        # Suffix range on invalid .npz returns 502 JSON error and NO model bytes.
        st_bad, _hdrs_bad, raw_bad_resp = _http(
            f"{h.base_url}/{kp.npub}/basalt-bad/resolve/{rev_bad}/bad.npz",
            headers={"Range": "bytes=-16"},
        )
        assert st_bad == 502
        err_json = json.loads(raw_bad_resp.decode("utf-8"))
        assert "verification failed:" in err_json["error"]
        assert b"evil" not in raw_bad_resp and b"PK\x03\x04" not in raw_bad_resp

        # Invalid .st fails 502 on full GET and Range with zero payload leaked.
        for hdrs in (None, {"Range": "bytes=-16"}):
            st_bs, _, raw_bs = _http(
                f"{h.base_url}/{kp.npub}/basalt-bad/resolve/{rev_bad}/bad.st", headers=hdrs
            )
            assert st_bs == 502 and b"NOT_ST_HEADER" not in raw_bs
            assert "verification failed:" in json.loads(raw_bs.decode("utf-8"))["error"]

        # Empty .basalt, .npz, .safetensors, and .st return 502 on GET, Range, and ensure_header_valid; .gguf unchanged.
        for empty_name in ("empty.basalt", "empty.npz", "empty.safetensors", "empty.st"):
            for hdrs in (None, {"Range": "bytes=0-0"}):
                st_e, _, raw_e = _http(
                    f"{h.base_url}/{kp.npub}/basalt-bad/resolve/{rev_bad}/{empty_name}",
                    headers=hdrs,
                )
                assert st_e == 502, (empty_name, hdrs)
                assert "verification failed:" in json.loads(raw_e.decode("utf-8"))["error"]
            with pytest.raises(safety.SafetyError, match="empty"):
                asyncio.run(
                    h.proxy.streamer.ensure_header_valid(
                        h.proxy._range_reader,
                        btmh_bad,
                        empty_name,
                        empty_name,
                        0,
                        parse_torrent(raw_bad),
                    )
                )
        st_eg, _, raw_eg = _http(f"{h.base_url}/{kp.npub}/basalt-bad/resolve/{rev_bad}/empty.gguf")
        assert st_eg == 200 and raw_eg == b""
        st_egr, _, _ = _http(
            f"{h.base_url}/{kp.npub}/basalt-bad/resolve/{rev_bad}/empty.gguf",
            headers={"Range": "bytes=0-0"},
        )
        assert st_egr == 416


@pytest.mark.timeout(45)
def test_proxy_pinned_runtime_pack_streaming_reuse_cache_and_malicious_206(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D2/D3: proxy verifies full pack before any 200/206, reuses pieces, skips text buffer, blocks malicious 206 & zero/oversize."""
    import io

    from aiohttp.test_utils import make_mocked_request

    from shardbee import safety
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_NATIVE
    from shardbee.manifest import derive_native_revision, make_torrent_file_entry
    from shardbee.torrent.profile import finalize_hybrid_torrent, hash_sources_once

    pack, good_bytes = "models/ar.tzf.gz", b"\x1f\x8b\x08\x00" + bytes((i * 37) % 256 for i in range(40_000))
    evil_bytes = b"EVIL_PACK_PAYLOAD" + bytes((i * 11) % 256 for i in range(len(good_bytes) - 17))
    good_sha, kp = hashlib.sha256(good_bytes).hexdigest(), KeyPair.generate()
    monkeypatch.setattr(safety, "PINNED_RUNTIME_PACKS", {pack: (len(good_bytes), good_sha)})

    src_ok = tmp_path / "pack_ok"
    (src_ok / "models").mkdir(parents=True)
    (src_ok / pack).write_bytes(good_bytes)
    full_val_paths, orig_val_bytes = [], safety.validate_file_bytes
    monkeypatch.setattr(safety, "validate_file_bytes", lambda rp, d: (full_val_paths.append(rp), orig_val_bytes(rp, d))[1])

    with FakeHF() as fake_hf, _ProxyHarness(tmp_path / "h_pack", hf_upstream=fake_hf.base_url) as h:
        body_ok, raw_ok = h.seed_native(kp, "tinyasr-ok", src_ok, plen=16384)
        rev_ok, btmh_ok = body_ok["revision"], body_ok["torrents"][0]["btmh"]
        read_log, orig_read = [], h.proxy._range_reader

        async def _spy_read(key: str, path: str, off: int, length: int, timeout: float) -> bytes:
            read_log.append((path, off, length))
            return await orig_read(key, path, off, length, timeout)

        h.proxy._range_reader = _spy_read
        st, _, data = _http(f"{h.base_url}/{kp.npub}/tinyasr-ok/resolve/{rev_ok}/{pack}")
        assert st == 200 and data == good_bytes and len(read_log) == 3 and pack not in full_val_paths
        read_log.clear()
        st2, hdrs2, d2 = _http(f"{h.base_url}/{kp.npub}/tinyasr-ok/resolve/{rev_ok}/{pack}", headers={"Range": "bytes=16384-16415"})
        assert st2 == 206 and d2 == good_bytes[16384:16416] and len(read_log) == 1 and hdrs2["content-range"] == f"bytes 16384-16415/{len(good_bytes)}"
        h.proxy.streamer.invalidate(btmh_ok)
        read_log.clear()
        st3, _, d3 = _http(f"{h.base_url}/{kp.npub}/tinyasr-ok/resolve/{rev_ok}/{pack}", headers={"Range": "bytes=16384-16415"})
        assert st3 == 206 and d3 == good_bytes[16384:16416] and len(read_log) == 3

        meta_ok = parse_torrent(raw_ok)
        for bad_sz in (0, len(good_bytes) + 1):
            with pytest.raises(safety.SafetyError):
                asyncio.run(h.proxy.streamer.ensure_header_valid(h.proxy._range_reader, btmh_ok, pack, pack, bad_sz, meta_ok))
            resp_bad = asyncio.run(h.proxy.streamer.stream_file(make_mocked_request("GET", "/"), reader=h.proxy._range_reader, key=btmh_ok, torrent_path=pack, rel_path=pack, file_size=bad_sz, expected_sha256=good_sha, commit=rev_ok, meta=meta_ok, range_hdr="bytes=0-0"))
            assert resp_bad.status == 502

        h_evil = hash_sources_once([(pack.split("/"), lambda: io.BytesIO(evil_bytes))], 16384, compute_sums=True)
        draft = {"schema": MANIFEST_SCHEMA, "repo": "tinyasr-evil", "license": "MIT", "ext": {}, "files": [{"path": pack, "size": len(good_bytes), "sha256": good_sha, "role": "weights", "pieces_root": h_evil.file_roots[pack].hex()}]}
        rev_e = derive_native_revision(draft)
        raw_e, _, btih_e, btmh_e = finalize_hybrid_torrent(rev_e, h_evil, [])
        body_e = {**draft, "revision": rev_e, "torrents": [{"btih": btih_e, "btmh": btmh_e, "profile": PROFILE_NATIVE, "role": "own", "file_map": {pack: pack}}], "torrent_file": make_torrent_file_entry(raw_e), "web_seeds": [], "trackers": []}
        h.index.ingest_manifest(build_manifest_event(kp, body_e, created_at=200), torrent_bytes=raw_e, enforce_profile_plen=False)
        h.store.put_torrent_blob(raw_e, btmh_e)
        save_e = h.tmp_path / "proxy_data" / "torrents" / btmh_e
        (save_e / rev_e / "models").mkdir(parents=True, exist_ok=True)
        (save_e / rev_e / pack).write_bytes(evil_bytes)
        asyncio.run_coroutine_threadsafe(h._add_and_wait(body_e, raw_e, save_e), h._loop).result(timeout=20)
        for hdrs in ({"Range": "bytes=16384-16415"}, {"Range": "bytes=-16"}, None):
            st_e, _, raw_resp = _http(f"{h.base_url}/{kp.npub}/tinyasr-evil/resolve/{rev_e}/{pack}", headers=hdrs)
            assert st_e == 502 and b"EVIL_PACK_PAYLOAD" not in raw_resp and "verification failed:" in json.loads(raw_resp.decode("utf-8"))["error"]
