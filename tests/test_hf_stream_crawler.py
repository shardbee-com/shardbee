"""M10 Step 4 tests: transport hardening, zero-disk HF streaming crawler, remote review approvals & on-demand imports."""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from shardbee import net, safety
from shardbee.constants import (
    CRAWLER_STATUS_D,
    KIND_CURATOR_DOC,
    KIND_MANIFEST,
    KIND_REFS,
    PROFILE_PF_HYBRID,
)
from shardbee.crawler.cli import CrawlerConfig, CrawlerRunner
from shardbee.crawler.hfstream import (
    HFSkippedError,
    HFStreamError,
    inspect_hf_repo,
    is_allowed_hf_host,
    make_hf_header_factory,
    stream_build_hf_torrent,
)
from shardbee.crawler.policy import CrawledCandidate, candidate_sha256
from shardbee.crawler.sources.hf_trending import fetch_hf_trending_candidates
from shardbee.curator import (
    build_curator_hf_imports_event,
    build_curator_review_event,
    verify_curator_event,
)
from shardbee.nostr.keys import KeyPair
from shardbee.nostr.relay import RelayPool
from shardbee.torrent.profile import build_profile_torrent
from tests.fakes.relay import FakeRelay


def _make_valid_safetensors(seed: bytes, payload_bytes: int = 4096) -> bytes:
    n_floats = max(1, payload_bytes // 4)
    raw_len = n_floats * 4
    header = json.dumps(
        {"w": {"dtype": "F32", "shape": [n_floats], "data_offsets": [0, raw_len]}},
        separators=(",", ":"),
    ).encode("utf-8")
    body = (seed * ((raw_len // len(seed)) + 1))[:raw_len]
    return struct.pack("<Q", len(header)) + header + body


def _git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\x00".encode("ascii") + data).hexdigest()


class _MockHFServer:
    """Loopback Hugging Face API + separate CDN server supporting trending, ?blobs=true, Range 206 & fault injection."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.repos: dict[str, dict[str, Any]] = {}
        self.files: dict[tuple[str, str, str], tuple[bytes, bool]] = {}  # -> (data, is_lfs)
        self.drop_once_at: dict[tuple[str, str, str], int] = {}
        self.drop_seq_bytes: dict[tuple[str, str, str], list[int]] = {}
        self.ignore_range_for: set[tuple[str, str, str]] = set()
        self.bad_content_range_for: dict[tuple[str, str, str], tuple[int, int]] = {}
        self.size_override: dict[tuple[str, str, str], int] = {}
        self.digest_override: dict[tuple[str, str, str], str] = {}
        self.omit_blob_id_for: set[tuple[str, str, str]] = set()
        self.transient_status_seq: dict[tuple[str, str, str], list[int]] = {}
        self.redirect_override: dict[tuple[str, str, str], str] = {}
        self.slow_delay_s: float = 0.0
        self.cdn_hits: list[dict[str, Any]] = []
        self._api_srv: ThreadingHTTPServer | None = None
        self._cdn_srv: ThreadingHTTPServer | None = None
        self.api_port = 0
        self.cdn_port = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.api_port}"

    def add_repo(
        self,
        repo: str,
        *,
        commit: str,
        license_tag: str = "apache-2.0",
        downloads: int = 5000,
        private: bool = False,
        gated: bool = False,
        disabled: bool = False,
        revs: dict[str, str] | None = None,
    ) -> None:
        with self._lock:
            entry = self.repos.setdefault(
                repo,
                {
                    "main": commit,
                    "revs": {"main": commit},
                    "license_tag": license_tag,
                    "downloads": downloads,
                    "private": private,
                    "gated": gated,
                    "disabled": disabled,
                },
            )
            entry["main"] = commit
            entry["revs"]["main"] = commit
            if revs:
                entry["revs"].update(revs)
            entry["license_tag"] = license_tag
            entry["downloads"] = downloads
            entry["private"] = private
            entry["gated"] = gated
            entry["disabled"] = disabled

    def add_file(
        self, repo: str, commit: str, rel_path: str, data: bytes, *, is_lfs: bool = False
    ) -> None:
        with self._lock:
            self.files[(repo, commit, rel_path)] = (data, is_lfs)

    def start(self) -> _MockHFServer:
        srv_self = self

        class _APIHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)
                if path == "/api/models":
                    with srv_self._lock:
                        out = [
                            {
                                "id": repo,
                                "downloads": meta["downloads"],
                                "private": meta["private"],
                                "gated": meta["gated"],
                                "disabled": meta["disabled"],
                                "tags": [f"license:{meta['license_tag']}"]
                                if meta["license_tag"]
                                else [],
                            }
                            for repo, meta in srv_self.repos.items()
                        ]
                    self._send_json(200, out)
                    return

                if path.startswith("/api/models/"):
                    rest = path[len("/api/models/") :].strip("/")
                    parts = [unquote(p) for p in rest.split("/")]
                    repo = f"{parts[0]}/{parts[1]}" if len(parts) >= 2 else ""
                    tail = parts[2:]
                    with srv_self._lock:
                        meta = srv_self.repos.get(repo)
                        if meta is None:
                            self._send_json(404, {"error": "not found"})
                            return
                        rev = tail[1] if (len(tail) == 2 and tail[0] == "revision") else "main"
                        commit = meta["revs"].get(rev)
                        if commit is None and any(
                            r == repo and c == rev for (r, c, _) in srv_self.files
                        ):
                            commit = rev
                        if commit is None:
                            self._send_json(404, {"error": "rev not found"})
                            return
                        blobs = qs.get("blobs", [""])[0].lower() in ("1", "true")
                        siblings = []
                        for (r, c, fp), (data, is_lfs) in sorted(srv_self.files.items()):
                            if r != repo or c != commit:
                                continue
                            eff_size = srv_self.size_override.get((repo, commit, fp), len(data))
                            dig_ov = srv_self.digest_override.get((repo, commit, fp))
                            s_item: dict[str, Any] = {"rfilename": fp}
                            if blobs:
                                s_item["size"] = eff_size
                                if (repo, commit, fp) not in srv_self.omit_blob_id_for:
                                    s_item["blobId"] = (
                                        dig_ov
                                        if (dig_ov is not None and not is_lfs)
                                        else _git_blob_sha1(data)
                                    )
                                if is_lfs:
                                    s_item["lfs"] = {
                                        "sha256": (
                                            dig_ov
                                            if dig_ov is not None
                                            else hashlib.sha256(data).hexdigest()
                                        ),
                                        "size": eff_size,
                                    }
                            siblings.append(s_item)
                        payload = {
                            "id": repo,
                            "sha": commit,
                            "downloads": meta["downloads"],
                            "private": meta["private"],
                            "gated": meta["gated"],
                            "disabled": meta["disabled"],
                            "tags": [f"license:{meta['license_tag']}"]
                            if meta["license_tag"]
                            else [],
                            "cardData": {"license": meta["license_tag"]}
                            if meta["license_tag"]
                            else {},
                            "siblings": siblings,
                        }
                    self._send_json(200, payload)
                    return

                # /{org}/{model}/resolve/{commit}/{rel_path} -> 307 redirect to CDN
                segs = [unquote(s) for s in path.strip("/").split("/")]
                if len(segs) >= 5 and segs[2] == "resolve":
                    repo = f"{segs[0]}/{segs[1]}"
                    commit = segs[3]
                    rel_path = "/".join(segs[4:])
                    with srv_self._lock:
                        override = srv_self.redirect_override.get((repo, commit, rel_path))
                    if override is not None:
                        loc = override
                    else:
                        loc = f"http://127.0.0.1:{srv_self.cdn_port}/cdn/{repo}/{commit}/{rel_path}"
                    self.send_response(307)
                    self.send_header("Location", loc)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                self._send_json(404, {"error": "unknown"})

        class _CDNHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                segs = [unquote(s) for s in parsed.path.strip("/").split("/")]
                if len(segs) < 5 or segs[0] != "cdn":
                    self.send_response(404)
                    self.end_headers()
                    return
                repo = f"{segs[1]}/{segs[2]}"
                commit = segs[3]
                rel_path = "/".join(segs[4:])
                range_hdr = self.headers.get("Range")
                with srv_self._lock:
                    entry = srv_self.files.get((repo, commit, rel_path))
                    drop_at = srv_self.drop_once_at.pop((repo, commit, rel_path), None)
                    drop_seq = srv_self.drop_seq_bytes.get((repo, commit, rel_path))
                    drop_seq_n = drop_seq.pop(0) if drop_seq else None
                    ignore_range = (repo, commit, rel_path) in srv_self.ignore_range_for
                    bad_cr = srv_self.bad_content_range_for.get((repo, commit, rel_path))
                    err_seq = srv_self.transient_status_seq.get((repo, commit, rel_path))
                    err_status = err_seq.pop(0) if err_seq else None
                    delay = srv_self.slow_delay_s
                    srv_self.cdn_hits.append(
                        {"repo": repo, "commit": commit, "path": rel_path, "range": range_hdr}
                    )
                if err_status is not None:
                    self.send_response(err_status)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if entry is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                data = entry[0]
                total = len(data)
                if delay > 0:
                    time.sleep(delay)

                if range_hdr and not ignore_range and range_hdr.startswith("bytes="):
                    start_s, end_s = range_hdr[6:].split("-", 1)
                    start = int(start_s)
                    end = min(int(end_s), total - 1) if end_s else total - 1
                    body = data[start : end + 1]
                    cr_end, cr_total = end, total
                    if bad_cr is not None:
                        cr_end += bad_cr[0]
                        cr_total += bad_cr[1]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{cr_end}/{cr_total}")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    cut = drop_seq_n if drop_seq_n is not None else drop_at
                    if cut is not None and cut < len(body):
                        self.wfile.write(body[:cut])
                        self.wfile.flush()
                        return
                    self.wfile.write(body)
                    return

                self.send_response(200)
                self.send_header("Content-Length", str(total))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Connection", "close")
                self.end_headers()
                cut = drop_seq_n if drop_seq_n is not None else drop_at
                if cut is not None and cut < total:
                    # Simulate mid-stream TCP truncation!
                    self.wfile.write(data[:cut])
                    self.wfile.flush()
                    return
                self.wfile.write(data)

        class _Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._api_srv = _Server(("127.0.0.1", 0), _APIHandler)
        self._cdn_srv = _Server(("127.0.0.1", 0), _CDNHandler)
        self.api_port = int(self._api_srv.server_address[1])
        self.cdn_port = int(self._cdn_srv.server_address[1])
        threading.Thread(target=self._api_srv.serve_forever, daemon=True).start()
        threading.Thread(target=self._cdn_srv.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self._api_srv is not None:
            self._api_srv.shutdown()
            self._api_srv.server_close()
        if self._cdn_srv is not None:
            self._cdn_srv.shutdown()
            self._cdn_srv.server_close()

    def __enter__(self) -> _MockHFServer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def test_transport_hardening_schemes_and_per_hop_host_allowlist() -> None:
    # 1. allowed_schemes={"https"} rejects http:// even with allow_loopback=True
    with pytest.raises(safety.SSRFError):
        net.read_http_safe(
            "http://127.0.0.1:80/api/models",
            allow_loopback=True,
            allowed_schemes=frozenset({"https"}),
        )

    # 2. Per-hop HF header_factory enforces HTTPS-only + huggingface.co / hf.co / *.hf.co
    factory = make_hf_header_factory(allow_loopback=False)
    for ok_url in (
        "https://huggingface.co/api/models",
        "https://hf.co/org/model/resolve/main/model.safetensors",
        "https://us.aws.cdn.hf.co/blobs/123",
        "https://cas-bridge.xethub.hf.co/obj",
    ):
        assert "User-Agent" in factory(ok_url)

    for bad_url in (
        "http://huggingface.co/api/models",  # HTTP downgrade blocked!
        "http://us.aws.cdn.hf.co/blob",  # HTTP downgrade blocked!
        "https://evil.example/payload",  # arbitrary redirect host blocked!
        "https://nothf.co/payload",  # suffix trick blocked!
        "https://openface.co/api/v1",  # openface blocked!
        "https://127.0.0.1/local",  # loopback blocked when allow_loopback=False!
    ):
        with pytest.raises(safety.SSRFError):
            factory(bad_url)

    assert is_allowed_hf_host("us.aws.cdn.hf.co", allow_loopback=False)
    assert not is_allowed_hf_host("evil.example", allow_loopback=True)


def test_hf_stream_range_resume_parity_and_200_refusal(tmp_path: Path) -> None:
    commit = "a" * 40
    st_bytes = _make_valid_safetensors(b"GEMMA4", payload_bytes=40_000)
    cfg_bytes = b'{"model_type":"gemma4","hidden_size":128}\n'
    pickle_bytes = b"\x80\x04fake-pickle"
    dot_bytes = b"*.safetensors filter=lfs\n"

    with _MockHFServer() as hf:
        hf.add_repo("google/gemma-4-12B", commit=commit, license_tag="apache-2.0", downloads=9000)
        hf.add_file("google/gemma-4-12B", commit, "model.safetensors", st_bytes, is_lfs=True)
        hf.add_file("google/gemma-4-12B", commit, "config.json", cfg_bytes, is_lfs=False)
        hf.add_file("google/gemma-4-12B", commit, "pytorch_model.bin", pickle_bytes, is_lfs=True)
        hf.add_file("google/gemma-4-12B", commit, ".gitattributes", dot_bytes, is_lfs=False)

        # Force mid-stream TCP drop at byte 12_345 to verify Range 206 resume!
        hf.drop_once_at[("google/gemma-4-12B", commit, "model.safetensors")] = 12_345

        plan = inspect_hf_repo(
            "google/gemma-4-12B",
            hf_endpoint=hf.base_url,
            max_model_bytes=10 * 1024 * 1024,
            allow_loopback=True,
        )
        # Dotfiles and .bin pickles dropped cleanly!
        assert [f.path for f in plan.files] == ["config.json", "model.safetensors"]
        assert plan.license == "Apache-2.0"

        # Exceeding max_model_bytes raises HFSkippedError cleanly before any download
        with pytest.raises(HFSkippedError, match="exceeds_max_model_size|exceeds cap"):
            inspect_hf_repo(
                "google/gemma-4-12B",
                hf_endpoint=hf.base_url,
                max_model_bytes=1024,
                allow_loopback=True,
            )

        budget_used = [0]
        res = stream_build_hf_torrent(
            plan,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            daily_budget_bytes=10 * 1024 * 1024,
            budget_used_fn=lambda: budget_used[0],
            budget_add_fn=lambda d: (
                budget_used.__setitem__(0, budget_used[0] + d) or budget_used[0]
            ),
            allow_loopback=True,
        )
        # Resumed cleanly via HTTP 206 Range!
        assert any(h["range"] == "bytes=12345-" for h in hf.cdn_hits)
        # Actual bytes transferred counted properly.
        assert budget_used[0] == len(st_bytes) + len(cfg_bytes)

        # Verify byte-for-byte parity with disk build_profile_torrent(PROFILE_PF_HYBRID, ...)!
        disk_dir = tmp_path / "disk-ref"
        disk_dir.mkdir()
        (disk_dir / "config.json").write_bytes(cfg_bytes)
        (disk_dir / "model.safetensors").write_bytes(st_bytes)
        disk_built = build_profile_torrent(
            PROFILE_PF_HYBRID,
            disk_dir,
            ["https://tracker.shardbee.com/announce"],
            repo="google/gemma-4-12B",
            web_seeds=[],
        )
        assert res.built.raw == disk_built.raw
        assert res.built.btih == disk_built.btih
        assert res.built.btmh == disk_built.btmh

        # Server ignoring Range and replying HTTP 200 on resume MUST fail!
        hf.drop_once_at[("google/gemma-4-12B", commit, "model.safetensors")] = 5_000
        hf.ignore_range_for.add(("google/gemma-4-12B", commit, "model.safetensors"))
        with pytest.raises(HFStreamError, match="required HTTP 206"):
            stream_build_hf_torrent(
                plan,
                hf_endpoint=hf.base_url,
                rate_bps=0,
                allow_loopback=True,
            )

        # Malicious redirect to non-HF non-loopback host MUST fail via header_factory!
        hf.ignore_range_for.clear()
        hf.redirect_override[("google/gemma-4-12B", commit, "config.json")] = (
            "https://evil.attacker.example/steal"
        )
        with pytest.raises(safety.SSRFError, match="disallowed redirect host"):
            stream_build_hf_torrent(
                plan,
                hf_endpoint=hf.base_url,
                rate_bps=0,
                allow_loopback=True,
            )


def test_hf_trending_budget_dedup_ondemand_and_historical_ref_pin(tmp_path: Path) -> None:
    async def _run() -> None:
        curator = KeyPair.generate()
        now = 1_760_000_000
        commit_v1 = "1" * 40
        commit_v2 = "2" * 40
        commit_dup = "3" * 40
        commit_big = "4" * 40
        st_a = _make_valid_safetensors(b"MODELA", payload_bytes=8192)
        st_b = _make_valid_safetensors(b"MODELB", payload_bytes=8192)
        cfg = b'{"ok":true}\n'

        with _MockHFServer() as hf:
            # 1. Trending open model (newest commit v2 + historical commit v1)
            hf.add_repo(
                "google/gemma-4-12B",
                commit=commit_v2,
                revs={"main": commit_v2, commit_v1: commit_v1},
                license_tag="apache-2.0",
                downloads=5000,
            )
            hf.add_file("google/gemma-4-12B", commit_v2, "model.safetensors", st_a, is_lfs=True)
            hf.add_file("google/gemma-4-12B", commit_v2, "config.json", cfg, is_lfs=False)
            hf.add_file("google/gemma-4-12B", commit_v1, "model.safetensors", st_b, is_lfs=True)
            hf.add_file("google/gemma-4-12B", commit_v1, "config.json", cfg, is_lfs=False)

            # 2. Mirror repo with IDENTICAL weights_set_sha256 -> skipped by 7d dedup!
            hf.add_repo(
                "mirror/gemma-4-12B-copy",
                commit=commit_dup,
                license_tag="apache-2.0",
                downloads=4000,
            )
            hf.add_file(
                "mirror/gemma-4-12B-copy", commit_dup, "model.safetensors", st_a, is_lfs=True
            )
            hf.add_file("mirror/gemma-4-12B-copy", commit_dup, "config.json", cfg, is_lfs=False)

            # 3. Gated / low-download repos filtered cleanly by trending; NC/custom licenses included!
            hf.add_repo(
                "gated/model", commit="5" * 40, license_tag="apache-2.0", downloads=9000, gated=True
            )
            hf.add_repo("nc/model", commit="6" * 40, license_tag="cc-by-nc-4.0", downloads=9000)
            hf.add_repo("tiny/lowdl", commit="7" * 40, license_tag="mit", downloads=50)

            # 4. On-demand model exceeding remaining daily budget -> deferred_budget!
            hf.add_repo(
                "qwen/big-budget", commit=commit_big, license_tag="apache-2.0", downloads=100
            )
            hf.add_file(
                "qwen/big-budget",
                commit_big,
                "model.safetensors",
                _make_valid_safetensors(b"BIG", payload_bytes=20_000),
                is_lfs=True,
            )

            trending = fetch_hf_trending_candidates(
                hf_endpoint=hf.base_url, min_downloads=1000, allow_loopback=True
            )
            assert [t.repo for t in trending] == [
                "google/gemma-4-12B",
                "mirror/gemma-4-12B-copy",
                "nc/model",
            ]
            assert trending[2].license == "CC-BY-NC-4.0"

            # inspect_hf_repo keeps gated exclusion while accepting NC/custom/missing licenses
            with pytest.raises(HFSkippedError, match="gated"):
                inspect_hf_repo(
                    "gated/model",
                    hf_endpoint=hf.base_url,
                    max_model_bytes=10 * 1024 * 1024,
                    allow_loopback=True,
                )
            hf.add_repo(
                "mistral/custom-nc",
                commit="8" * 40,
                license_tag="MiSTRAL 5 MEOW",
                downloads=100,
            )
            hf.add_file("mistral/custom-nc", "8" * 40, "model.safetensors", st_a, is_lfs=True)
            custom_plan = inspect_hf_repo(
                "mistral/custom-nc",
                hf_endpoint=hf.base_url,
                max_model_bytes=10 * 1024 * 1024,
                allow_loopback=True,
            )
            assert custom_plan.license == "MiSTRAL 5 MEOW"

            blob_dir = tmp_path / "torrents"
            state_dir = tmp_path / "crawler-state"
            async with FakeRelay() as relay:
                runner = CrawlerRunner(
                    CrawlerConfig(
                        state_dir=state_dir,
                        relays=(relay.url,),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=False,
                        curators=(curator.pubkey_hex,),
                        torrent_blob_dir=blob_dir,
                        enable_hf_trending=True,
                        hf_endpoint=hf.base_url,
                        hf_rate_bps=0,
                        hf_daily_budget_bytes=30_000,  # Enough for gemma v2 + v1 (~17 KB), NOT big-budget (60 KB)
                        pace_s=0.0,
                    ),
                    clock=lambda: float(now),
                )
                try:
                    # Run trending HF cycle: streams gemma-4-12B@v2, skips mirror by 7d weights dedup!
                    hf_res1 = await runner.run_hf_cycle()
                    assert hf_res1["trending_processed"] == 1
                    assert runner.state.has_hf_release("google/gemma-4-12B", commit_v2)
                    assert not runner.state.has_hf_release("mirror/gemma-4-12B-copy", commit_dup)

                    # Verify .torrent metadata blob written to blob_dir and ZERO weight files on disk!
                    blobs = list(blob_dir.glob("*.torrent"))
                    assert len(blobs) == 1
                    assert list(state_dir.rglob("*.safetensors")) == []
                    assert list(blob_dir.rglob("*.safetensors")) == []

                    # Verify Kind 33003 & 33004 published with refs.main == commit_v2 and web_seeds == []!
                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        m_evs = await pool.query([{"kinds": [KIND_MANIFEST]}])
                        r_evs = await pool.query([{"kinds": [KIND_REFS]}])
                    assert len(m_evs) == 1
                    m_body = json.loads(m_evs[0].content)
                    assert m_body["web_seeds"] == []
                    assert m_body["torrent_file"]["urls"][0].endswith(f"/{blobs[0].name}")
                    assert json.loads(r_evs[0].content)["refs"]["main"] == commit_v2

                    # Now curator requests TWO on-demand HF imports:
                    # (a) historical @commit_v1 of google/gemma-4-12B -> MUST NOT overwrite refs.main (commit_v2)!
                    # (b) qwen/big-budget -> MUST be deferred_budget under shared 30 KB daily ceiling!
                    ev_req, _ = build_curator_hf_imports_event(
                        curator,
                        [
                            {
                                "crawler": runner.keypair.pubkey_hex,
                                "request_id": "req-hist",
                                "repo": "google/gemma-4-12B",
                                "revision": commit_v1,
                                "requested_at": now + 10,
                            },
                            {
                                "crawler": runner.keypair.pubkey_hex,
                                "request_id": "req-big",
                                "repo": "qwen/big-budget",
                                "revision": "main",
                                "requested_at": now + 11,
                            },
                        ],
                        created_at=now + 12,
                    )
                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        await pool.publish(ev_req)

                    await runner.sync_curator_controls()
                    await runner.run_hf_cycle()

                    # Historical commit published, BUT refs.main stays commit_v2!
                    assert runner.state.has_hf_release("google/gemma-4-12B", commit_v1)
                    j_hist = runner.state.get_hf_job_by_request(curator.pubkey_hex, "req-hist")
                    assert j_hist is not None and j_hist["state"] == "published"
                    j_big = runner.state.get_hf_job_by_request(curator.pubkey_hex, "req-big")
                    assert j_big is not None and j_big["state"] == "deferred_budget"

                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        r_evs2 = await pool.query([{"kinds": [KIND_REFS]}])
                        st_evs = await pool.query(
                            [{"kinds": [KIND_CURATOR_DOC], "#d": [CRAWLER_STATUS_D]}]
                        )
                    assert len(r_evs2) == 1
                    assert json.loads(r_evs2[0].content)["refs"]["main"] == commit_v2
                    assert len(st_evs) == 1
                    _, _, st_body = verify_curator_event(
                        st_evs[0], expected_d=CRAWLER_STATUS_D, now=now + 20
                    )
                    job_states = {
                        j["request_id"]: j["state"] for j in st_body["hf_jobs"] if j["request_id"]
                    }
                    assert job_states == {"req-hist": "published", "req-big": "deferred_budget"}
                finally:
                    runner.close()

    asyncio.run(_run())


def test_remote_review_approve_override_terminal_conflict_and_stale_candidate(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        curator = KeyPair.generate()
        now = 1_760_000_000
        btih_ok = "a" * 40
        btih_stale = "b" * 40

        cand_ok = CrawledCandidate(
            source="nostr",
            btih=btih_ok,
            repo="org/needs-review",
            license="",
            files=({"path": "model.safetensors", "size": 1024, "role": "weights"},),
            trackers=("https://tracker.shardbee.com/announce",),
            auto_publish=False,
            review_reason="untrusted_nostr_author",
        )
        cand_stale = CrawledCandidate(
            source="nostr",
            btih=btih_stale,
            repo="org/stale-item",
            license="",
            files=({"path": "m.gguf", "size": 2048, "role": "weights"},),
            trackers=("https://tracker.shardbee.com/announce",),
            auto_publish=False,
            review_reason="untrusted_nostr_author",
            license_hint="CC-BY-NC-4.0",
            incompatible_license=True,
        )
        sha_ok = candidate_sha256(cand_ok)

        async with FakeRelay() as relay:
            runner = CrawlerRunner(
                CrawlerConfig(
                    state_dir=tmp_path / "st",
                    relays=(relay.url,),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=False,
                    enable_nostr35=False,
                    curators=(curator.pubkey_hex,),
                    pace_s=0.0,
                ),
                clock=lambda: float(now),
            )
            try:
                runner.state.enqueue_review(cand_ok, now=float(now))
                runner.state.enqueue_review(cand_stale, now=float(now))
                await runner.run_cycle()

                # 1. Verify status snapshot published pending items with candidate_sha256 & incompatible_license!
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    st_evs = await pool.query(
                        [{"kinds": [KIND_CURATOR_DOC], "#d": [CRAWLER_STATUS_D]}]
                    )
                assert len(st_evs) == 1
                _, _, st_body = verify_curator_event(
                    st_evs[0], expected_d=CRAWLER_STATUS_D, now=now
                )
                assert st_body["review"]["pending_total"] == 2
                by_btih = {it["btih"]: it for it in st_body["review"]["items"]}
                assert by_btih[btih_ok]["candidate_sha256"] == sha_ok
                # Status snapshots never re-advertise legacy incompatible flags (old curators refuse on True).
                assert by_btih[btih_stale]["incompatible_license"] is False
                assert by_btih[btih_stale]["license_hint"] == "CC-BY-NC-4.0"

                # 2. Curator rejects cand_ok AND sends wrong candidate_sha256 for cand_stale -> rejected + stale_candidate!
                ev_r1, _ = build_curator_review_event(
                    curator,
                    [
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih_ok,
                            "candidate_sha256": sha_ok,
                            "action": "reject",
                            "reason": "wait",
                            "decided_at": now + 10,
                        },
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih_stale,
                            "candidate_sha256": "0" * 64,
                            "action": "approve",
                            "license": "MIT",
                            "decided_at": now + 10,
                        },
                    ],
                    created_at=now + 10,
                )
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(ev_r1)
                await runner.run_cycle()
                assert runner.state.get_review_item_by_btih(btih_ok)["status"] == "rejected"
                assert runner.state.get_curator_decision(btih_ok, sha_ok)["status"] == "rejected"
                assert (
                    runner.state.get_curator_decision(btih_stale, "0" * 64)["status"]
                    == "stale_candidate"
                )

                # 3. Newer approve with matching candidate_sha256 overrides rejected and publishes!
                ev_r2, _ = build_curator_review_event(
                    curator,
                    [
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih_ok,
                            "candidate_sha256": sha_ok,
                            "action": "approve",
                            "license": "Apache-2.0",
                            "repo": "org/clean-approved",
                            "decided_at": now + 20,
                        }
                    ],
                    created_at=now + 20,
                )
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(ev_r2)
                await runner.run_cycle()
                pub = runner.state.get_published(btih_ok)
                assert pub is not None and pub["repo"] == "org/clean-approved"
                assert runner.state.get_curator_decision(btih_ok, sha_ok)["status"] == "published"

                # 4. Subsequent reject on already-published item logs 'conflict' and NEVER unpublishes!
                ev_r3, _ = build_curator_review_event(
                    curator,
                    [
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih_ok,
                            "candidate_sha256": sha_ok,
                            "action": "reject",
                            "reason": "too late",
                            "decided_at": now + 30,
                        }
                    ],
                    created_at=now + 30,
                )
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(ev_r3)
                await runner.run_cycle()
                assert runner.state.get_published(btih_ok) is not None
                assert runner.state.get_curator_decision(btih_ok, sha_ok)["status"] == "conflict"
            finally:
                runner.close()

    asyncio.run(_run())


def test_decoupled_hf_stream_does_not_block_concurrent_remote_approval(tmp_path: Path) -> None:
    """D5: Slow in-flight HF stream in asyncio.to_thread must not block remote review approval or SIGINT."""

    async def _run() -> None:
        curator = KeyPair.generate()
        now = 1_760_000_000
        commit = "c" * 40
        btih = "d" * 40
        cand = CrawledCandidate(
            source="academic_torrents",
            btih=btih,
            repo="org/fast-approve",
            license="",
            files=({"path": "w.safetensors", "size": 512, "role": "weights"},),
            trackers=("https://tracker.shardbee.com/announce",),
            auto_publish=False,
            review_reason="unverified_license",
        )
        sha = candidate_sha256(cand)

        with _MockHFServer() as hf:
            hf.slow_delay_s = 0.6
            hf.add_repo("org/slow-hf", commit=commit, license_tag="mit", downloads=5000)
            hf.add_file(
                "org/slow-hf",
                commit,
                "model.safetensors",
                _make_valid_safetensors(b"SLOW", payload_bytes=8192),
                is_lfs=True,
            )

            async with FakeRelay() as relay:
                runner = CrawlerRunner(
                    CrawlerConfig(
                        state_dir=tmp_path / "decoupled",
                        relays=(relay.url,),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=False,
                        curators=(curator.pubkey_hex,),
                        torrent_blob_dir=tmp_path / "blobs",
                        enable_hf_trending=True,
                        hf_endpoint=hf.base_url,
                        hf_rate_bps=0,
                        hf_heartbeat_interval_s=0.1,
                        pace_s=0.0,
                    ),
                    clock=lambda: float(now),
                )
                try:
                    runner.state.enqueue_review(cand, now=float(now))
                    ev_app, _ = build_curator_review_event(
                        curator,
                        [
                            {
                                "crawler": runner.keypair.pubkey_hex,
                                "btih": btih,
                                "candidate_sha256": sha,
                                "action": "approve",
                                "license": "MIT",
                                "decided_at": now + 5,
                            }
                        ],
                        created_at=now + 5,
                    )
                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        await pool.publish(ev_app)

                    # Start slow HF stream concurrently with control cycle!
                    hf_task = asyncio.create_task(runner.run_hf_cycle())
                    await asyncio.sleep(0.05)
                    t0 = time.monotonic()
                    await runner.sync_curator_controls()
                    elapsed = time.monotonic() - t0
                    # Remote approval completed immediately while HF stream was still running!
                    assert runner.state.get_published(btih) is not None
                    assert elapsed < 0.45
                    await hf_task
                    assert runner.state.has_hf_release("org/slow-hf", commit)
                finally:
                    runner.close()

    asyncio.run(_run())


def test_m10_r1_hf_pending_ack_permanent_reject_manifest_240kib_and_refs_monotonic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 1 Items 2 & 11: pending_ack on failed relay, no false already_published, permanent reject -> failed, 240 KiB cap, refs created_at after historical pin."""
    from shardbee.crawler import publisher as pub_mod

    async def _run() -> None:
        curator = KeyPair.generate()
        now_box = [1_760_000_000.0]
        commit = "a" * 40
        commit_hist = "b" * 40
        commit_v3 = "c" * 40
        st_bytes = _make_valid_safetensors(b"ACK", payload_bytes=4096)
        cfg = b'{"ok":true}\n'

        with _MockHFServer() as hf:
            hf.add_repo(
                "org/ack-model",
                commit=commit,
                revs={"main": commit, commit_hist: commit_hist, commit_v3: commit_v3},
                license_tag="apache-2.0",
                downloads=5000,
            )
            for c_sha, tag in ((commit, b"V1"), (commit_hist, b"VH"), (commit_v3, b"V3")):
                hf.add_file(
                    "org/ack-model",
                    c_sha,
                    "model.safetensors",
                    _make_valid_safetensors(tag, payload_bytes=4096),
                    is_lfs=True,
                )
                hf.add_file("org/ack-model", c_sha, "config.json", cfg, is_lfs=False)

            # 1) Unreachable primary relay -> records pending_ack (NOT published) & subsequent import does NOT falsely report already_published!
            runner_down = CrawlerRunner(
                CrawlerConfig(
                    state_dir=tmp_path / "down",
                    relays=("ws://127.0.0.1:1",),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=False,
                    enable_nostr35=False,
                    curators=(curator.pubkey_hex,),
                    torrent_blob_dir=tmp_path / "blobs-down",
                    hf_endpoint=hf.base_url,
                    hf_rate_bps=0,
                    pace_s=0.0,
                ),
                clock=lambda: now_box[0],
            )
            try:
                job1 = {
                    "job_id": f"ondemand:{curator.pubkey_hex}:r1",
                    "request_id": "r1",
                    "curator": curator.pubkey_hex,
                    "repo": "org/ack-model",
                    "revision": "main",
                    "is_ondemand": True,
                    "max_size_bytes": 10_000_000,
                }
                res1 = await runner_down.process_one_hf_job(job1)
                assert res1["state"] == "pending_ack"
                jrow = runner_down.state.get_hf_job(job1["job_id"])
                assert jrow is not None and jrow["state"] == "pending_ack"

                # Subsequent import against unreachable relay MUST NOT claim already_published!
                job2 = {**job1, "job_id": f"ondemand:{curator.pubkey_hex}:r2", "request_id": "r2"}
                res2 = await runner_down.process_one_hf_job(job2)
                assert res2["state"] == "pending_ack"
                assert res2.get("reason") != "already_published"

                # Once primary relay comes online and ACKs on retry, pending_ack promotes to published!
                async with FakeRelay() as live_relay:
                    runner_down.publisher.relays = (live_relay.url,)
                    runner_down.config = CrawlerConfig(
                        state_dir=tmp_path / "down",
                        relays=(live_relay.url,),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=False,
                        curators=(curator.pubkey_hex,),
                        torrent_blob_dir=tmp_path / "blobs-down",
                        hf_endpoint=hf.base_url,
                        hf_rate_bps=0,
                        pace_s=0.0,
                    )
                    await runner_down.publisher.retry_pending_acks(
                        max_models=10, retry_cooldown_s=0.0
                    )
                    jrow_after = runner_down.state.get_hf_job(job1["job_id"])
                    assert jrow_after is not None and jrow_after["state"] == "published"

                    # Item 11: historical pin writes empty refs_event_json, then later main update still gets prev_r.created_at + 1!
                    r_before = runner_down.state.latest_hf_release_with_refs("org/ack-model")
                    assert r_before is not None
                    prev_refs_ts = json.loads(str(r_before["refs_event_json"]))["created_at"]
                    job_hist = {
                        **job1,
                        "job_id": f"ondemand:{curator.pubkey_hex}:rh",
                        "request_id": "rh",
                        "revision": commit_hist,
                    }
                    assert (await runner_down.process_one_hf_job(job_hist))["state"] == "published"
                    # Set main to commit_v3 at same clock second -> refs_ts MUST exceed prev_refs_ts!
                    hf.repos["org/ack-model"]["revs"]["main"] = commit_v3
                    job_v3 = {
                        **job1,
                        "job_id": f"ondemand:{curator.pubkey_hex}:rv3",
                        "request_id": "rv3",
                        "revision": "main",
                    }
                    assert (await runner_down.process_one_hf_job(job_v3))["state"] == "published"
                    r_after = runner_down.state.latest_hf_release_with_refs("org/ack-model")
                    assert r_after is not None
                    assert json.loads(str(r_after["refs_event_json"]))["created_at"] > prev_refs_ts
            finally:
                runner_down.close()

            # 2) Permanent relay rejection -> state == "failed"
            async with FakeRelay(reject_kinds={KIND_MANIFEST}) as rej_relay:
                runner_rej = CrawlerRunner(
                    CrawlerConfig(
                        state_dir=tmp_path / "rej",
                        relays=(rej_relay.url,),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=False,
                        curators=(curator.pubkey_hex,),
                        torrent_blob_dir=tmp_path / "blobs-rej",
                        hf_endpoint=hf.base_url,
                        hf_rate_bps=0,
                        pace_s=0.0,
                    ),
                    clock=lambda: now_box[0],
                )
                try:
                    j_rej = {
                        "job_id": f"ondemand:{curator.pubkey_hex}:rj",
                        "request_id": "rj",
                        "curator": curator.pubkey_hex,
                        "repo": "org/ack-model",
                        "revision": commit,
                        "is_ondemand": True,
                        "max_size_bytes": 10_000_000,
                    }
                    res_rej = await runner_rej.process_one_hf_job(j_rej)
                    assert res_rej["state"] == "failed"
                    assert "blocked:" in res_rej["reason"]
                finally:
                    runner_rej.close()

            # 3) Manifest exceeding 240 KiB -> skipped cleanly with reason='manifest_too_large' and NOT saved!
            monkeypatch.setattr(pub_mod, "MANIFEST_MAX_EVENT_BYTES", 512)
            runner_big = CrawlerRunner(
                CrawlerConfig(
                    state_dir=tmp_path / "bigm",
                    relays=(),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=False,
                    enable_nostr35=False,
                    curators=(curator.pubkey_hex,),
                    torrent_blob_dir=tmp_path / "blobs-bigm",
                    hf_endpoint=hf.base_url,
                    hf_rate_bps=0,
                    pace_s=0.0,
                ),
                clock=lambda: now_box[0],
            )
            try:
                j_bigm = {
                    "job_id": f"ondemand:{curator.pubkey_hex}:rbm",
                    "request_id": "rbm",
                    "curator": curator.pubkey_hex,
                    "repo": "org/ack-model",
                    "revision": commit,
                    "is_ondemand": True,
                    "max_size_bytes": 10_000_000,
                }
                res_bigm = await runner_big.process_one_hf_job(j_bigm)
                assert res_bigm["state"] == "skipped"
                assert res_bigm["reason"] == "manifest_too_large"
                assert not runner_big.state.has_hf_release("org/ack-model", commit)
                assert list((tmp_path / "blobs-bigm").glob("*.torrent")) == []
            finally:
                runner_big.close()

        assert st_bytes  # keep local helper referenced cleanly

    asyncio.run(_run())


def test_m10_r1_hf_restart_reset_removed_curator_sql_filter_and_budget_skip_continue(
    tmp_path: Path,
) -> None:
    """Round 1 Item 3: restart resets streaming->queued; removed curator ignored; >200 trending don't hide on-demand; >daily_budget skipped & deferred_budget continues."""
    from shardbee.crawler.state import CrawlerState, utc_day_bucket

    async def _run() -> None:
        active_cur = KeyPair.generate()
        removed_cur = KeyPair.generate()
        now = 1_760_000_000
        cfg_b = b'{"ok":true}\n'

        with _MockHFServer() as hf:
            for repo, c_sha, psize in (
                ("org/huge-over-daily", "1" * 40, 25_000),  # > entire 20 KB daily budget -> skipped
                (
                    "org/med-deferred",
                    "2" * 40,
                    14_000,
                ),  # <= 20 KB, but > remaining 10 KB -> deferred_budget
                ("org/small-ok", "3" * 40, 4_000),  # fits remaining 10 KB -> published!
                ("org/removed-cur-model", "4" * 40, 4_000),
            ):
                hf.add_repo(repo, commit=c_sha, license_tag="mit", downloads=5000)
                hf.add_file(
                    repo,
                    c_sha,
                    "model.safetensors",
                    _make_valid_safetensors(c_sha[:4].encode(), payload_bytes=psize),
                    is_lfs=True,
                )
                hf.add_file(repo, c_sha, "config.json", cfg_b, is_lfs=False)

            state_dir = tmp_path / "r3-state"
            # Seed SQLite before CrawlerRunner startup:
            # - 1 stuck 'streaming' job for active_cur
            # - 1 queued job for removed_cur (must NEVER execute!)
            # - 210 trending rows with newer updated_at (would hide on-demand without SQL filter!)
            # - 3 active_cur jobs: huge (>daily), med (deferred), small (fits!)
            with CrawlerState(state_dir / "crawler.sqlite3") as st:
                st.add_hf_budget_bytes(utc_day_bucket(float(now)), 10_000, now=float(now))
                st.upsert_hf_job(
                    job_id=f"ondemand:{active_cur.pubkey_hex}:stuck",
                    request_id="stuck",
                    curator=active_cur.pubkey_hex,
                    repo="org/huge-over-daily",
                    revision="main",
                    is_ondemand=True,
                    max_size_bytes=100_000,
                    state="streaming",
                    requested_at=now + 1,
                    now=float(now),
                )
                st.upsert_hf_job(
                    job_id=f"ondemand:{removed_cur.pubkey_hex}:rem",
                    request_id="rem",
                    curator=removed_cur.pubkey_hex,
                    repo="org/removed-cur-model",
                    revision="main",
                    is_ondemand=True,
                    max_size_bytes=100_000,
                    state="queued",
                    requested_at=now + 2,
                    now=float(now),
                )
                st.upsert_hf_job(
                    job_id=f"ondemand:{active_cur.pubkey_hex}:med",
                    request_id="med",
                    curator=active_cur.pubkey_hex,
                    repo="org/med-deferred",
                    revision="main",
                    is_ondemand=True,
                    max_size_bytes=100_000,
                    state="queued",
                    requested_at=now + 3,
                    now=float(now),
                )
                st.upsert_hf_job(
                    job_id=f"ondemand:{active_cur.pubkey_hex}:small",
                    request_id="small",
                    curator=active_cur.pubkey_hex,
                    repo="org/small-ok",
                    revision="main",
                    is_ondemand=True,
                    max_size_bytes=100_000,
                    state="deferred_budget",
                    requested_at=now + 4,
                    now=float(now),
                )
                for i in range(210):
                    st.upsert_hf_job(
                        job_id=f"trending:2026-12-16:org/t-{i}",
                        repo=f"org/t-{i}",
                        revision="main",
                        is_ondemand=False,
                        state="skipped",
                        now=float(now + 1000 + i),
                    )

            async with FakeRelay() as relay:
                runner = CrawlerRunner(
                    CrawlerConfig(
                        state_dir=state_dir,
                        relays=(relay.url,),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=False,
                        curators=(active_cur.pubkey_hex,),
                        torrent_blob_dir=tmp_path / "r3-blobs",
                        enable_hf_trending=False,
                        hf_endpoint=hf.base_url,
                        hf_rate_bps=0,
                        hf_daily_budget_bytes=20_000,
                        hf_max_ondemand_per_cycle=3,
                        pace_s=0.0,
                    ),
                    clock=lambda: float(now + 10),
                )
                try:
                    # Stuck 'streaming' job was reset on __init__!
                    j_stuck_init = runner.state.get_hf_job(
                        f"ondemand:{active_cur.pubkey_hex}:stuck"
                    )
                    assert j_stuck_init is not None
                    assert j_stuck_init["state"] == "queued"
                    assert j_stuck_init["reason"] == "interrupted_restart"

                    await runner.run_hf_cycle()

                    # Huge model (> entire daily budget) -> skipped('exceeds_daily_budget')
                    j_huge = runner.state.get_hf_job(f"ondemand:{active_cur.pubkey_hex}:stuck")
                    assert j_huge is not None and j_huge["state"] == "skipped"
                    assert j_huge["reason"] == "exceeds_daily_budget"

                    # Med model (> remaining budget) -> deferred_budget, AND did NOT block small-ok!
                    j_med = runner.state.get_hf_job(f"ondemand:{active_cur.pubkey_hex}:med")
                    assert j_med is not None and j_med["state"] == "deferred_budget"
                    j_small = runner.state.get_hf_job(f"ondemand:{active_cur.pubkey_hex}:small")
                    assert j_small is not None and j_small["state"] == "published"

                    # Removed curator's job was NEVER executed!
                    j_rem = runner.state.get_hf_job(f"ondemand:{removed_cur.pubkey_hex}:rem")
                    assert j_rem is not None and j_rem["state"] == "queued"
                    assert not runner.state.has_hf_release("org/removed-cur-model", "4" * 40)
                finally:
                    runner.close()

    asyncio.run(_run())


def test_m10_r1_hf_trending_skips_already_published_and_streams_rank3(tmp_path: Path) -> None:
    """Round 1 Item 4: Day 2+ already-published top-2 trending repos do not consume trending budget or pollute hf_jobs."""
    from shardbee.crawler.state import utc_day_bucket

    async def _run() -> None:
        now_box = [1_760_000_000.0]
        cfg_b = b'{"ok":true}\n'

        with _MockHFServer() as hf:
            for idx, repo in enumerate(("org/rank1", "org/rank2", "org/rank3"), start=1):
                c_sha = f"{idx}" * 40
                hf.add_repo(
                    repo, commit=c_sha, license_tag="apache-2.0", downloads=9000 - idx * 100
                )
                hf.add_file(
                    repo,
                    c_sha,
                    "model.safetensors",
                    _make_valid_safetensors(f"R{idx}".encode(), payload_bytes=4096),
                    is_lfs=True,
                )
                hf.add_file(repo, c_sha, "config.json", cfg_b, is_lfs=False)

            async with FakeRelay() as relay:
                runner = CrawlerRunner(
                    CrawlerConfig(
                        state_dir=tmp_path / "r4-state",
                        relays=(relay.url,),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=False,
                        torrent_blob_dir=tmp_path / "r4-blobs",
                        enable_hf_trending=True,
                        hf_endpoint=hf.base_url,
                        hf_rate_bps=0,
                        hf_max_trending_per_cycle=2,
                        pace_s=0.0,
                    ),
                    clock=lambda: now_box[0],
                )
                try:
                    # Day 1: streams rank1 and rank2 (cap=2)
                    res1 = await runner.run_hf_cycle()
                    assert res1["trending_processed"] == 2
                    assert runner.state.has_hf_release("org/rank1", "1" * 40)
                    assert runner.state.has_hf_release("org/rank2", "2" * 40)
                    assert not runner.state.has_hf_release("org/rank3", "3" * 40)

                    # Day 2: rank1 & rank2 are already_published -> MUST stream rank3 in the same cycle
                    # and MUST NOT write redundant Day 2 already_published trending rows to hf_jobs!
                    now_box[0] += 86400.0
                    day2 = utc_day_bucket(now_box[0])
                    res2 = await runner.run_hf_cycle()
                    assert res2["trending_processed"] == 1
                    assert runner.state.has_hf_release("org/rank3", "3" * 40)
                    assert runner.state.get_hf_job(f"trending:{day2}:org/rank1") is None
                    assert runner.state.get_hf_job(f"trending:{day2}:org/rank2") is None
                    assert runner.state.get_hf_job(f"trending:{day2}:org/rank3") is not None
                finally:
                    runner.close()

    asyncio.run(_run())


def test_m10_r1_hf_429_5xx_retry_missing_git_blob_sha1_and_bounded_ram() -> None:
    """Round 1 Item 10: retry transient HTTP 429/503; reject non-LFS missing blobId; bounded peak RAM via tracemalloc."""
    import tracemalloc

    from shardbee.crawler.hfstream import _iter_validated_file_stream

    commit = "e" * 40
    st_bytes = _make_valid_safetensors(b"RETRY", payload_bytes=8192)
    cfg_bytes = b'{"retry":true}\n'

    with _MockHFServer() as hf:
        # 1) Non-LFS file missing valid 40-hex blobId MUST be rejected (missing_git_blob_sha1)!
        hf.add_repo("org/no-blobid", commit=commit, license_tag="mit")
        hf.add_file("org/no-blobid", commit, "model.safetensors", st_bytes, is_lfs=True)
        hf.add_file("org/no-blobid", commit, "config.json", cfg_bytes, is_lfs=False)
        hf.omit_blob_id_for.add(("org/no-blobid", commit, "config.json"))
        with pytest.raises(HFSkippedError) as exc_info:
            inspect_hf_repo(
                "org/no-blobid",
                hf_endpoint=hf.base_url,
                max_model_bytes=10_000_000,
                allow_loopback=True,
            )
        assert exc_info.value.reason == "missing_git_blob_sha1"

        # 2) Transient HTTP 429 + 503 retried cleanly inside _iter_resumable_hf_file()!
        hf.add_repo("org/retry-429-503", commit=commit, license_tag="mit")
        hf.add_file("org/retry-429-503", commit, "model.safetensors", st_bytes, is_lfs=True)
        hf.add_file("org/retry-429-503", commit, "config.json", cfg_bytes, is_lfs=False)
        hf.transient_status_seq[("org/retry-429-503", commit, "model.safetensors")] = [429, 503]
        plan = inspect_hf_repo(
            "org/retry-429-503",
            hf_endpoint=hf.base_url,
            max_model_bytes=10_000_000,
            allow_loopback=True,
        )
        stream_res = stream_build_hf_torrent(
            plan, hf_endpoint=hf.base_url, rate_bps=0, allow_loopback=True
        )
        assert stream_res.built.file_sizes["model.safetensors"] == len(st_bytes)

    # 3) Bounded RAM validation via tracemalloc: streaming a 4 MiB non-JSON text file keeps peak << 1 MiB
    #    (no 4 MiB full buffer or 8 MiB doubled bytes(buf) copy!).
    chunk = b"a" * 65535 + b"\n"
    n_chunks = 64  # 4 MiB total
    total_sz = len(chunk) * n_chunks
    from shardbee.crawler.hfstream import HFFilePlan

    fplan = HFFilePlan(
        path="README.md",
        size=total_sz,
        role="docs",
        expected_sha256=None,
        expected_git_sha1=None,
    )
    tracemalloc.start()
    try:
        consumed = 0
        for c in _iter_validated_file_stream(fplan, (chunk for _ in range(n_chunks))):
            consumed += len(c)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert consumed == total_sz
    assert peak < 512 * 1024  # < 512 KiB peak for a 4 MiB text stream!


def test_m10_r2_large_streaming_json_bounded_ram_and_malformed_rejected() -> None:
    """Round 2 Item 2: multi-MB tokenizer.json streams in O(chunk) RAM without AST allocation; malformed JSON fails closed."""
    import tracemalloc

    from shardbee import safety
    from shardbee.crawler.hfstream import HFFilePlan, _iter_validated_file_stream

    # Construct a ~4.5 MiB synthetic tokenizer.json (> 2 MiB streaming JSON threshold) streamed in 64 KiB chunks.
    header = b'{"version":"1.0","model":{"vocab":{'
    entry = b'"tok_%06d":%d,'
    entries_count = 160_000  # ~3.5-4.5 MiB JSON object with escapes, ints, strings
    tail = b'"__end__":true},"merges":["a b","\\u0041\\n\\t\\\\"]}}'

    def _gen_chunks() -> Any:
        buf = bytearray(header)
        for i in range(entries_count):
            buf.extend(entry % (i, i))
            if len(buf) >= 65536:
                yield bytes(buf[:65536])
                del buf[:65536]
        buf.extend(tail)
        while buf:
            yield bytes(buf[:65536])
            del buf[:65536]

    total_sz = sum(len(c) for c in _gen_chunks())
    assert total_sz > 2 * 1024 * 1024

    fplan = HFFilePlan(
        path="tokenizer.json",
        size=total_sz,
        role="tokenizer",
        expected_sha256=None,
        expected_git_sha1=None,
    )
    tracemalloc.start()
    try:
        got = 0
        for c in _iter_validated_file_stream(fplan, _gen_chunks()):
            got += len(c)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert got == total_sz
    # Peak RAM is tiny (< 2 MiB for > 2.5 MiB JSON, nowhere near 346 MiB AST explosion)!
    assert peak < 2 * 1024 * 1024

    # Malformed large JSON payloads fail closed even split across tiny chunk boundaries!
    pad = b" " * (2 * 1024 * 1024 + 100)
    bad_payloads = [
        b'{"a":1,}' + pad,
        b'{"a":"bad\\xescape"}' + pad,
        b'{"a":"\\u123g"}' + pad,
        b'{"a":01}' + pad,
        b'{"a":1}{"b":2}' + pad,
        b'{"a":[1,2,3}' + pad,
        b'{"a":"unterminated' + pad,
    ]
    for bad in bad_payloads:
        bad_plan = HFFilePlan(
            path="tokenizer.json",
            size=len(bad),
            role="tokenizer",
            expected_sha256=None,
            expected_git_sha1=None,
        )
        with pytest.raises(safety.SafetyError):
            for _ in _iter_validated_file_stream(
                bad_plan, (bad[i : i + 65536] for i in range(0, len(bad), 65536))
            ):
                pass


def test_m10_r2_hf_deferred_no_spam_pending_ack_cap_queued_resume_and_ondemand_preempt(
    tmp_path: Path,
) -> None:
    """Round 2 Item 3: today's deferred_budget skipped silently; pending_ack counts toward trending cap; queued trending resumes; on-demand preempts trending; initial_sync_event set."""
    from shardbee.crawler.state import CrawlerState, utc_day_bucket

    async def _run() -> None:
        curator = KeyPair.generate()
        now = 1_760_000_000
        cfg_b = b'{"ok":true}\n'

        with _MockHFServer() as hf:
            for repo, c_sha, sz, dls in (
                ("org/def-big", "1" * 40, 15_000, 100),
                ("org/od-small", "2" * 40, 3_000, 100),
                ("org/tr-1", "3" * 40, 3_000, 5000),
                ("org/tr-2", "4" * 40, 3_000, 4900),
            ):
                hf.add_repo(repo, commit=c_sha, license_tag="mit", downloads=dls)
                hf.add_file(
                    repo,
                    c_sha,
                    "model.safetensors",
                    _make_valid_safetensors(c_sha[:4].encode(), payload_bytes=sz),
                    is_lfs=True,
                )
                hf.add_file(repo, c_sha, "config.json", cfg_b, is_lfs=False)

            state_dir = tmp_path / "r2-i3"
            day = utc_day_bucket(float(now))
            with CrawlerState(state_dir / "crawler.sqlite3") as st:
                # 10 KB used out of 20 KB daily budget; def-big (15 KB) already deferred TODAY!
                st.add_hf_budget_bytes(day, 10_000, now=float(now))
                st.upsert_hf_job(
                    job_id=f"ondemand:{curator.pubkey_hex}:defbig",
                    request_id="defbig",
                    curator=curator.pubkey_hex,
                    repo="org/def-big",
                    revision="main",
                    is_ondemand=True,
                    max_size_bytes=50_000,
                    state="deferred_budget",
                    bytes_total=15_000,
                    reason="daily_budget_exceeded",
                    requested_at=now + 1,
                    now=float(now),
                )
                st.upsert_hf_job(
                    job_id=f"ondemand:{curator.pubkey_hex}:smallod",
                    request_id="smallod",
                    curator=curator.pubkey_hex,
                    repo="org/od-small",
                    revision="main",
                    is_ondemand=True,
                    max_size_bytes=50_000,
                    state="queued",
                    requested_at=now + 2,
                    now=float(now),
                )
                # Interrupted trending job reset to 'queued' on restart MUST be resumed!
                st.upsert_hf_job(
                    job_id=f"trending:{day}:org/tr-1",
                    repo="org/tr-1",
                    revision="main",
                    is_ondemand=False,
                    max_size_bytes=50_000,
                    state="streaming",
                    now=float(now),
                )

            # Unreachable primary relay -> tr-1 finishes in pending_ack AND counts toward hf_max_trending_per_cycle=1
            # so tr-2 is NOT streamed!
            runner = CrawlerRunner(
                CrawlerConfig(
                    state_dir=state_dir,
                    relays=("ws://127.0.0.1:1",),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=False,
                    enable_nostr35=False,
                    curators=(curator.pubkey_hex,),
                    torrent_blob_dir=tmp_path / "r2-i3-blobs",
                    enable_hf_trending=True,
                    hf_endpoint=hf.base_url,
                    hf_rate_bps=0,
                    hf_daily_budget_bytes=20_000,
                    hf_max_trending_per_cycle=1,
                    hf_max_ondemand_per_cycle=2,
                    pace_s=0.0,
                ),
                clock=lambda: float(now + 60),
            )
            try:
                # 1) Initial sync event gets signalled by run_cycle()!
                init_ev = asyncio.Event()
                runner._initial_sync_event = init_ev
                await runner.run_cycle()
                assert init_ev.is_set()

                # 2) Run HF cycle:
                # - def-big skipped silently (updated_at unchanged == now, NOT bumped to now+60!)
                # - od-small streamed & recorded (pending_ack since relay is down)
                # - interrupted queued trending tr-1 resumed -> pending_ack -> counts toward cap=1 -> tr-2 NOT streamed!
                res = await runner.run_hf_cycle()
                j_def = runner.state.get_hf_job(f"ondemand:{curator.pubkey_hex}:defbig")
                assert j_def is not None and j_def["state"] == "deferred_budget"
                assert j_def["updated_at"] == float(now)  # NOT touched / spammed!
                assert all(r["job_id"] != j_def["job_id"] for r in res["results"])

                assert runner.state.has_hf_release("org/od-small", "2" * 40)
                assert runner.state.has_hf_release("org/tr-1", "3" * 40)
                assert res["trending_processed"] == 1
                assert not runner.state.has_hf_release("org/tr-2", "4" * 40)

                # 3) On-demand arriving before trending preempts trending early (no hf_trending_last_at stamped)!
                runner.state.set_meta("hf_trending_last_at", "0")
                runner.state.upsert_hf_job(
                    job_id=f"ondemand:{curator.pubkey_hex}:preempt",
                    request_id="preempt",
                    curator=curator.pubkey_hex,
                    repo="org/tr-2",
                    revision="main",
                    is_ondemand=True,
                    max_size_bytes=50_000,
                    state="queued",
                    requested_at=now + 100,
                    now=float(now + 60),
                )
                assert runner._has_eligible_ondemand_hf_job(now=float(now + 60)) is True
            finally:
                runner.close()

    asyncio.run(_run())


def test_m10_r2_main_import_updates_stale_refs_and_refresh_pending_hf_perm_reject(
    tmp_path: Path,
) -> None:
    """Round 2 Items 5 & 6: main import updates stale refs.main for previously pinned commit with 0 re-streaming; refresh_pending_hf_job_acks marks permanent reject failed."""

    async def _run() -> None:
        curator = KeyPair.generate()
        now_box = [1_760_000_000.0]
        commit_v0 = "a" * 40
        commit_v1 = "b" * 40
        cfg_b = b'{"ok":true}\n'

        with _MockHFServer() as hf:
            hf.add_repo(
                "org/ref-stale",
                commit=commit_v0,
                revs={"main": commit_v0, commit_v1: commit_v1},
                license_tag="apache-2.0",
                downloads=5000,
            )
            hf.add_file(
                "org/ref-stale",
                commit_v0,
                "model.safetensors",
                _make_valid_safetensors(b"V0", payload_bytes=4096),
                is_lfs=True,
            )
            hf.add_file("org/ref-stale", commit_v0, "config.json", cfg_b, is_lfs=False)
            hf.add_file(
                "org/ref-stale",
                commit_v1,
                "model.safetensors",
                _make_valid_safetensors(b"V1", payload_bytes=4096),
                is_lfs=True,
            )
            hf.add_file("org/ref-stale", commit_v1, "config.json", cfg_b, is_lfs=False)

            async with FakeRelay() as relay:
                runner = CrawlerRunner(
                    CrawlerConfig(
                        state_dir=tmp_path / "r2-i5",
                        relays=(relay.url,),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=False,
                        curators=(curator.pubkey_hex,),
                        torrent_blob_dir=tmp_path / "r2-i5-blobs",
                        hf_endpoint=hf.base_url,
                        hf_rate_bps=0,
                        pace_s=0.0,
                    ),
                    clock=lambda: now_box[0],
                )
                try:
                    # 1. Import main (commit_v0) -> refs.main == commit_v0
                    res0 = await runner.process_one_hf_job(
                        {
                            "job_id": f"ondemand:{curator.pubkey_hex}:r0",
                            "request_id": "r0",
                            "curator": curator.pubkey_hex,
                            "repo": "org/ref-stale",
                            "revision": "main",
                            "is_ondemand": True,
                            "max_size_bytes": 10_000_000,
                        }
                    )
                    assert res0["state"] == "published"

                    # 2. Import commit_v1 as explicit pin (@commit_v1) -> refs.main MUST stay commit_v0!
                    now_box[0] += 5.0
                    res1 = await runner.process_one_hf_job(
                        {
                            "job_id": f"ondemand:{curator.pubkey_hex}:r1",
                            "request_id": "r1",
                            "curator": curator.pubkey_hex,
                            "repo": "org/ref-stale",
                            "revision": commit_v1,
                            "is_ondemand": True,
                            "max_size_bytes": 10_000_000,
                        }
                    )
                    assert res1["state"] == "published"
                    latest_r1 = runner.state.latest_hf_release_with_refs("org/ref-stale")
                    assert latest_r1 is not None and latest_r1["commit_sha"] == commit_v0

                    # 3. Upstream moves main -> commit_v1! Importing main MUST update refs.main to commit_v1
                    #    with ZERO CDN re-downloads of commit_v1 weights!
                    hf.repos["org/ref-stale"]["revs"]["main"] = commit_v1
                    hits_before = len(hf.cdn_hits)
                    now_box[0] += 5.0
                    res2 = await runner.process_one_hf_job(
                        {
                            "job_id": f"ondemand:{curator.pubkey_hex}:r2",
                            "request_id": "r2",
                            "curator": curator.pubkey_hex,
                            "repo": "org/ref-stale",
                            "revision": "main",
                            "is_ondemand": True,
                            "max_size_bytes": 10_000_000,
                        }
                    )
                    assert res2["state"] == "published" and res2.get("refs_updated") is True
                    assert len(hf.cdn_hits) == hits_before  # ZERO re-streaming!
                    latest_r2 = runner.state.latest_hf_release_with_refs("org/ref-stale")
                    assert latest_r2 is not None and latest_r2["commit_sha"] == commit_v1
                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        r_evs = await pool.query([{"kinds": [KIND_REFS]}])
                    assert json.loads(r_evs[0].content)["refs"]["main"] == commit_v1

                    # 4. Round 2 Item 6: refresh_pending_hf_job_acks transitions pending_ack -> failed on permanent rejection!
                    rel_v1 = runner.state.get_hf_release("org/ref-stale", commit_v1)
                    assert rel_v1 is not None
                    runner.state.upsert_hf_job(
                        job_id=f"ondemand:{curator.pubkey_hex}:permrej",
                        request_id="permrej",
                        curator=curator.pubkey_hex,
                        repo="org/ref-stale",
                        revision="main",
                        commit_sha=commit_v1,
                        is_ondemand=True,
                        state="pending_ack",
                        now=now_box[0],
                    )
                    # Record a permanent primary-relay rejection for a synthetic un-ACKed event ID
                    runner.state._conn.execute(
                        "UPDATE hf_releases SET manifest_event_id=? WHERE repo=? AND commit_sha=?",
                        ("f" * 64, "org/ref-stale", commit_v1),
                    )
                    runner.state._conn.commit()
                    runner.state.record_relay_acks(
                        "f" * 64,
                        {relay.url: (False, "blocked: policy rejected")},
                        updated_at=now_box[0],
                    )
                    assert runner.publisher.refresh_pending_hf_job_acks() == 1
                    j_fail = runner.state.get_hf_job(f"ondemand:{curator.pubkey_hex}:permrej")
                    assert j_fail is not None and j_fail["state"] == "failed"
                    assert "blocked:" in j_fail["reason"]
                finally:
                    runner.close()

    asyncio.run(_run())


def test_rate_pacer_consume_larger_than_burst_terminates(monkeypatch: pytest.MonkeyPatch) -> None:
    """PR1 verify-then-fix: _RatePacer.consume must not infinite-loop when nbytes > _burst."""
    from shardbee.crawler import hfstream

    now = [0.0]
    sleeps: list[float] = []

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += dt
        if len(sleeps) > 50:
            raise AssertionError("_RatePacer.consume entered an infinite loop")

    monkeypatch.setattr(hfstream.time, "sleep", fake_sleep)
    pacer = hfstream._RatePacer(100_000, clock=lambda: now[0])
    big = int(pacer._burst) + 50_000
    pacer.consume(big)
    assert now[0] > 0.0
    assert len(sleeps) <= 50


def test_pr5_hf_metadata_json_caps_containers_siblings_and_bridge_cap() -> None:
    """PR5 (#22): 8 MiB HF meta cap, 4 MiB trending cap, >100k container guard, RecursionError guard, <=20k siblings."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from shardbee.bridge import hf as bridge_hf
    from shardbee.crawler import hfstream
    from shardbee.crawler.sources import hf_trending

    assert hfstream.DEFAULT_HF_META_MAX_BYTES == 8 * 1024 * 1024
    assert hf_trending.MAX_HF_TRENDING_JSON_BYTES == 4 * 1024 * 1024
    assert bridge_hf.MAX_HF_META_BYTES == 8 * 1024 * 1024

    payload_box = [b"{}"]

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            data = payload_box[0]
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args: object) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # 1) Dense JSON (> 100,000 containers) rejected BEFORE json.loads in all three paths
        payload_box[0] = b"[" + (b"{}," * 100_005) + b"{}]"
        with pytest.raises(hfstream.HFStreamError, match="container"):
            hfstream.inspect_hf_repo(
                "org/dense", max_model_bytes=10_000_000, hf_endpoint=base, allow_loopback=True
            )
        with pytest.raises(hfstream.HFStreamError, match="container"):
            hf_trending.fetch_hf_trending_candidates(hf_endpoint=base, allow_loopback=True)
        with pytest.raises(ValueError, match="container"):
            bridge_hf._fetch_hf_meta(
                base, "org/dense", "main", hf_token=None, timeout=5.0, allow_loopback=True
            )

        # 2) Deeply nested JSON triggering RecursionError caught cleanly
        payload_box[0] = (b"[" * 5_000) + (b"]" * 5_000)
        with pytest.raises(hfstream.HFStreamError):
            hfstream.inspect_hf_repo(
                "org/deep", max_model_bytes=10_000_000, hf_endpoint=base, allow_loopback=True
            )
        with pytest.raises(ValueError):
            bridge_hf._fetch_hf_meta(
                base, "org/deep", "main", hf_token=None, timeout=5.0, allow_loopback=True
            )

        # 3) > 20,000 siblings rejected cleanly in crawler & bridge
        sibs = [{"rfilename": f"f{i}.txt", "size": 1} for i in range(20_001)]
        payload_box[0] = json.dumps(
            {"sha": "a" * 40, "tags": ["license:mit"], "siblings": sibs}
        ).encode("utf-8")
        with pytest.raises(hfstream.HFStreamError, match="siblings"):
            hfstream.inspect_hf_repo(
                "org/many", max_model_bytes=10_000_000, hf_endpoint=base, allow_loopback=True
            )
        with pytest.raises(ValueError, match="siblings"):
            bridge_hf._fetch_hf_meta(
                base, "org/many", "main", hf_token=None, timeout=5.0, allow_loopback=True
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_m13_hf_stream_flush_coalescing_hard_budget_and_cancel_force() -> None:
    """M13 Step 1: HF flush thresholds (32 MiB & >=5s), in-memory hard budget, force flush on completion/cancel."""
    from shardbee.crawler import hfstream

    assert hfstream.HF_BUDGET_FLUSH_BYTES == 32 * 1024 * 1024
    assert hfstream.HF_PROGRESS_FLUSH_BYTES == 32 * 1024 * 1024
    assert hfstream.HF_FLUSH_INTERVAL_S == 5.0

    commit = "5" * 40
    st_bytes = _make_valid_safetensors(b"FLUSH", payload_bytes=256 * 1024)
    cfg_bytes = b'{"ok":true}\n'
    total_size = len(st_bytes) + len(cfg_bytes)

    with _MockHFServer() as hf:
        hf.add_repo("org/flush-test", commit=commit, license_tag="apache-2.0")
        hf.add_file("org/flush-test", commit, "model.safetensors", st_bytes, is_lfs=True)
        hf.add_file("org/flush-test", commit, "config.json", cfg_bytes, is_lfs=False)

        plan = inspect_hf_repo(
            "org/flush-test",
            hf_endpoint=hf.base_url,
            max_model_bytes=10 * 1024 * 1024,
            allow_loopback=True,
        )

        # 1) Fast burst (clock constant): 0 intermediate flushes even though > 64 KiB threshold,
        #    1 force=True budget flush + 1 final completion progress flush.
        budget_deltas: list[int] = []
        progress_events: list[tuple[int, int]] = []
        res_fast = stream_build_hf_torrent(
            plan,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            daily_budget_bytes=10 * 1024 * 1024,
            budget_used_fn=lambda: sum(budget_deltas),
            budget_add_fn=lambda d: budget_deltas.append(d) or sum(budget_deltas),
            on_progress=lambda done, tot: progress_events.append((done, tot)),
            allow_loopback=True,
            chunk_size=16 * 1024,
            budget_flush_bytes=64 * 1024,
            progress_flush_bytes=64 * 1024,
            flush_interval_s=5.0,
            monotonic_clock=lambda: 100.0,
        )
        assert res_fast.transferred_bytes == total_size
        assert budget_deltas == [total_size]
        assert progress_events == [(total_size, total_size)]

        # 2) Clock advances 2.0s per clock read -> intermediate flushes fire once BOTH >=64 KiB AND >=5.0s!
        clock_val = [100.0]

        def _tick_clock() -> float:
            clock_val[0] += 2.0
            return clock_val[0]

        budget_deltas2: list[int] = []
        progress_events2: list[tuple[int, int]] = []
        stream_build_hf_torrent(
            plan,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            daily_budget_bytes=10 * 1024 * 1024,
            budget_used_fn=lambda: sum(budget_deltas2),
            budget_add_fn=lambda d: budget_deltas2.append(d) or sum(budget_deltas2),
            on_progress=lambda done, tot: progress_events2.append((done, tot)),
            allow_loopback=True,
            chunk_size=16 * 1024,
            budget_flush_bytes=64 * 1024,
            progress_flush_bytes=64 * 1024,
            flush_interval_s=5.0,
            monotonic_clock=_tick_clock,
        )
        assert sum(budget_deltas2) == total_size
        assert len(budget_deltas2) >= 2  # at least one intermediate flush + final flush
        assert len(progress_events2) >= 2
        assert progress_events2[-1] == (total_size, total_size)

        # 3) Hard in-memory budget enforcement fires mid-stream even well below 32 MiB flush threshold
        #    and forces a flush of transferred bytes!
        from dataclasses import replace as dc_replace

        budget_deltas3: list[int] = []
        plan_under = dc_replace(plan, total_bytes=16 * 1024)
        with pytest.raises(hfstream.HFBudgetExhaustedError):
            stream_build_hf_torrent(
                plan_under,
                hf_endpoint=hf.base_url,
                rate_bps=0,
                daily_budget_bytes=64 * 1024,  # pre-check passes; mid-stream exceeds 64 KiB!
                budget_used_fn=lambda: sum(budget_deltas3),
                budget_add_fn=lambda d: budget_deltas3.append(d) or sum(budget_deltas3),
                allow_loopback=True,
                chunk_size=16 * 1024,
                budget_flush_bytes=32 * 1024 * 1024,
                flush_interval_s=60.0,
                monotonic_clock=lambda: 100.0,
            )
        assert sum(budget_deltas3) > 64 * 1024
        assert sum(budget_deltas3) < total_size

        # 4) Cancel via stop_event mid-stream still force-flushes exact transferred bytes in finally!
        stop_ev = threading.Event()
        budget_deltas4: list[int] = []
        orig_open = hfstream._iter_resumable_hf_file

        def _cancel_after_first_chunk(*args: Any, **kwargs: Any) -> Any:
            for idx, chunk in enumerate(orig_open(*args, **kwargs)):
                yield chunk
                if idx == 0:
                    stop_ev.set()

        orig_ref = hfstream._iter_resumable_hf_file
        hfstream._iter_resumable_hf_file = _cancel_after_first_chunk  # type: ignore[assignment]
        try:
            with pytest.raises(hfstream.HFStreamCancelledError):
                stream_build_hf_torrent(
                    plan,
                    hf_endpoint=hf.base_url,
                    rate_bps=0,
                    daily_budget_bytes=10 * 1024 * 1024,
                    budget_used_fn=lambda: sum(budget_deltas4),
                    budget_add_fn=lambda d: budget_deltas4.append(d) or sum(budget_deltas4),
                    stop_event=stop_ev,
                    allow_loopback=True,
                    chunk_size=16 * 1024,
                    budget_flush_bytes=32 * 1024 * 1024,
                    flush_interval_s=60.0,
                    monotonic_clock=lambda: 100.0,
                )
        finally:
            hfstream._iter_resumable_hf_file = orig_ref  # type: ignore[assignment]
        assert sum(budget_deltas4) > 0


def test_hf_stream_captures_readme_summary_and_publishes_with_size_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D2 crawler: capture root README summary in stream without extra HTTP, respect explicit plan summary, and omit on event-size pressure."""
    from dataclasses import replace as dc_replace

    from shardbee.crawler import publisher as crawler_pub
    from shardbee.crawler.state import CrawlerState
    from shardbee.manifest import serialized_event_bytes
    from tests.test_summaries import GLIMMER_EXPECTED, GLIMMER_REALISTIC_README

    commit = "916bf4e6737f6e99751310a7d4c569f21da516aa"
    repo = "meta-models/Muse-Glimmer-1.5-30B-GGUF"
    readme_bytes = GLIMMER_REALISTIC_README.encode("utf-8")
    nested_readme = b"# Nested\n\nNested docs readme must never be used as model summary.\n"
    cfg_bytes = b'{"model_type":"glimmer"}\n'
    st_bytes = _make_valid_safetensors(b"GLIMMER", payload_bytes=8192)

    with _MockHFServer() as hf:
        hf.add_repo(repo, commit=commit, license_tag="apache-2.0")
        hf.add_file(repo, commit, "README.md", readme_bytes, is_lfs=False)
        hf.add_file(repo, commit, "docs/README.md", nested_readme, is_lfs=False)
        hf.add_file(repo, commit, "config.json", cfg_bytes, is_lfs=False)
        hf.add_file(repo, commit, "model.safetensors", st_bytes, is_lfs=True)

        plan = inspect_hf_repo(
            repo,
            hf_endpoint=hf.base_url,
            max_model_bytes=10 * 1024 * 1024,
            allow_loopback=True,
        )
        assert plan.summary == ""

        budget_used = [0]
        res = stream_build_hf_torrent(
            plan,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            daily_budget_bytes=10 * 1024 * 1024,
            budget_used_fn=lambda: budget_used[0],
            budget_add_fn=lambda d: (
                budget_used.__setitem__(0, budget_used[0] + d) or budget_used[0]
            ),
            allow_loopback=True,
        )
        assert res.plan.summary == GLIMMER_EXPECTED
        assert res.summary_from_readme is True
        # Exactly one CDN fetch of README.md (no extra HTTP!) and unchanged byte accounting.
        assert [h["path"] for h in hf.cdn_hits].count("README.md") == 1
        assert [h["path"] for h in hf.cdn_hits].count("docs/README.md") == 1
        expected_total = len(readme_bytes) + len(nested_readme) + len(cfg_bytes) + len(st_bytes)
        assert res.transferred_bytes == expected_total
        assert budget_used[0] == expected_total

        # Parity with disk build (hashes, btih, btmh untouched).
        disk_dir = tmp_path / "disk-ref"
        (disk_dir / "docs").mkdir(parents=True)
        (disk_dir / "README.md").write_bytes(readme_bytes)
        (disk_dir / "docs" / "README.md").write_bytes(nested_readme)
        (disk_dir / "config.json").write_bytes(cfg_bytes)
        (disk_dir / "model.safetensors").write_bytes(st_bytes)
        disk_built = build_profile_torrent(
            PROFILE_PF_HYBRID,
            disk_dir,
            ["https://tracker.shardbee.com/announce"],
            repo=repo,
            web_seeds=[],
        )
        assert res.built.raw == disk_built.raw
        assert res.built.btih == disk_built.btih
        assert res.built.btmh == disk_built.btmh

        # Existing explicit plan summary is preserved (never overwritten by README).
        explicit_plan = dc_replace(plan, summary="Explicit curator summary.")
        res_explicit = stream_build_hf_torrent(
            explicit_plan,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            allow_loopback=True,
        )
        assert res_explicit.plan.summary == "Explicit curator summary."
        assert res_explicit.summary_from_readme is False

        # Nested docs/README.md alone does NOT produce a summary when root README.md is absent.
        repo_nested = "org/nested-only"
        hf.add_repo(repo_nested, commit="2" * 40, license_tag="mit")
        hf.add_file(repo_nested, "2" * 40, "docs/README.md", nested_readme, is_lfs=False)
        hf.add_file(repo_nested, "2" * 40, "model.safetensors", st_bytes, is_lfs=True)
        plan_nested = inspect_hf_repo(
            repo_nested,
            hf_endpoint=hf.base_url,
            max_model_bytes=10 * 1024 * 1024,
            allow_loopback=True,
        )
        res_nested = stream_build_hf_torrent(
            plan_nested, hf_endpoint=hf.base_url, rate_bps=0, allow_loopback=True
        )
        assert res_nested.plan.summary == ""
        assert res_nested.summary_from_readme is False

        # Invalid root README.md (NUL byte) must still raise SafetyError (never swallowed).
        repo_bad = "org/bad-readme"
        hf.add_repo(repo_bad, commit="3" * 40, license_tag="mit")
        hf.add_file(repo_bad, "3" * 40, "README.md", b"Bad\x00README content.\n", is_lfs=False)
        hf.add_file(repo_bad, "3" * 40, "model.safetensors", st_bytes, is_lfs=True)
        plan_bad = inspect_hf_repo(
            repo_bad,
            hf_endpoint=hf.base_url,
            max_model_bytes=10 * 1024 * 1024,
            allow_loopback=True,
        )
        with pytest.raises(safety.SafetyError):
            stream_build_hf_torrent(
                plan_bad, hf_endpoint=hf.base_url, rate_bps=0, allow_loopback=True
            )

    # Publisher sets ext.summary alongside source, omits empty summary, and drops newly generated summary under event-size pressure.
    kp = KeyPair.generate()
    with CrawlerState(tmp_path / "crawler.sqlite3") as st:
        pub = crawler_pub.CrawlerPublisher(
            kp,
            st,
            relays=(),
            torrent_blob_dir=tmp_path / "blobs",
            clock=lambda: 1_760_000_100.0,
        )
        out = asyncio.run(pub.publish_hf_hybrid_release(res))
        rel_row = st.get_hf_release(repo, commit)
        assert rel_row is not None
        body = json.loads(json.loads(rel_row["manifest_event_json"])["content"])
        assert body["ext"] == {"source": "hf_stream", "summary": GLIMMER_EXPECTED}
        assert out["btih"] == res.built.btih
        assert out["btmh"] == res.built.btmh

        # Empty summary -> ext has only source.
        asyncio.run(pub.publish_hf_hybrid_release(res_nested))
        rel_nested = st.get_hf_release(repo_nested, "2" * 40)
        assert rel_nested is not None
        body_nested = json.loads(json.loads(rel_nested["manifest_event_json"])["content"])
        assert body_nested["ext"] == {"source": "hf_stream"}

        # Event-size pressure: cap just below the event-with-summary size, above event-without-summary size.
        ev_with_summary = json.loads(rel_row["manifest_event_json"])
        from shardbee.nostr.event import Event

        with_sz = serialized_event_bytes(Event.from_dict(ev_with_summary))
        tight_cap = with_sz - 20
        monkeypatch.setattr(crawler_pub, "MANIFEST_MAX_EVENT_BYTES", tight_cap)
        asyncio.run(pub.publish_hf_hybrid_release(res))
        rel_tight = st.get_hf_release(repo, commit)
        assert rel_tight is not None
        body_tight = json.loads(json.loads(rel_tight["manifest_event_json"])["content"])
        assert body_tight["ext"] == {"source": "hf_stream"}

        # If STILL over cap even without summary, original HFSkippedError("manifest_too_large") applies.
        monkeypatch.setattr(crawler_pub, "MANIFEST_MAX_EVENT_BYTES", 200)
        with pytest.raises(HFSkippedError, match="exceeds"):
            asyncio.run(pub.publish_hf_hybrid_release(res))


def _make_valid_basalt_bytes(total_size: int = safety.BASALT_SECTION_ALIGN + 4096) -> bytes:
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
    return bytes(buf)


def _make_valid_npz_bytes(name: str = "Q.npy", n: int = 4) -> bytes:
    import io
    import zipfile

    hdr = f"{{'descr': '<f4', 'fortran_order': False, 'shape': ({n},), }}\n".encode("ascii")
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + b"\x00" * (n * 4)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(name, npy)
    return buf.getvalue()


def _make_bad_pickle_npz_bytes() -> bytes:
    import io
    import pickle
    import zipfile

    hdr = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + pickle.dumps({"bad": 1})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("evil.npy", npy)
    return buf.getvalue()


def test_hf_stream_basalt_npz_target_precheck_caps_digest_and_byte_stream(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Target basalt+npz repo imports; z-bad.npz dropped before weights; oversized & 17th npz dropped; digest mismatch fails."""
    import logging

    from shardbee.crawler.hfstream import (
        HFFilePlan,
        _iter_validated_file_stream,
    )

    basalt_bytes = _make_valid_basalt_bytes()
    good_npz = _make_valid_npz_bytes()
    bad_npz = _make_bad_pickle_npz_bytes()
    commit = "a" * 40

    # 1. Basalt header arriving 1 byte at a time validates cleanly.
    fplan_b = HFFilePlan(path="model.basalt", size=len(basalt_bytes), role="weights")
    out_chunks = list(
        _iter_validated_file_stream(
            fplan_b,
            (basalt_bytes[i : i + 1] for i in range(safety.BASALT_HEADER_BYTES + 16)),
        )
    )
    assert len(out_chunks) == safety.BASALT_HEADER_BYTES + 16

    with _MockHFServer() as hf:
        # 2. Target-shaped repo: .basalt, valid .npz, LICENSE, NOTICE, README.md, .gitattributes
        repo = "aesoteric/DeepSeek-Basalt-Test"
        hf.add_repo(repo, commit=commit, license_tag="mit")
        hf.add_file(repo, commit, "DeepSeek.basalt", basalt_bytes, is_lfs=True)
        hf.add_file(repo, commit, "abliteration-edit.npz", good_npz, is_lfs=False)
        hf.add_file(repo, commit, "LICENSE", b"MIT License\n", is_lfs=False)
        hf.add_file(repo, commit, "NOTICE", b"Notice text\n", is_lfs=False)
        hf.add_file(
            repo, commit, "README.md", b"# Basalt Model\n\nOpen-weight test.\n", is_lfs=False
        )
        hf.add_file(repo, commit, ".gitattributes", b"*.basalt filter=lfs\n", is_lfs=False)

        plan = inspect_hf_repo(
            repo, hf_endpoint=hf.base_url, max_model_bytes=10 * 1024 * 1024, allow_loopback=True
        )
        assert [f.path for f in plan.files] == [
            "DeepSeek.basalt",
            "LICENSE",
            "NOTICE",
            "README.md",
            "abliteration-edit.npz",
        ]
        assert plan.transfer_bytes == plan.total_bytes + len(good_npz)

        charged = 0

        def _add_budget(delta: int) -> int:
            nonlocal charged
            charged += delta
            return charged

        res = stream_build_hf_torrent(
            plan,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            daily_budget_bytes=plan.transfer_bytes,
            budget_used_fn=lambda: charged,
            budget_add_fn=_add_budget,
            allow_loopback=True,
        )
        assert res.transferred_bytes == plan.transfer_bytes
        assert charged == plan.transfer_bytes
        assert res.plan.total_bytes == plan.total_bytes
        assert [f.path for f in res.plan.files] == [f.path for f in plan.files]

        # 3. z-bad.npz sorted AFTER weights is pre-checked & dropped BEFORE any weight byte is requested!
        hf.cdn_hits.clear()
        repo2 = "aesoteric/Bad-NPZ-After-Weights"
        commit2 = "b" * 40
        hf.add_repo(repo2, commit=commit2, license_tag="mit")
        hf.add_file(repo2, commit2, "a-weights.basalt", basalt_bytes, is_lfs=True)
        hf.add_file(repo2, commit2, "z-bad.npz", bad_npz, is_lfs=False)

        plan2 = inspect_hf_repo(
            repo2, hf_endpoint=hf.base_url, max_model_bytes=10 * 1024 * 1024, allow_loopback=True
        )
        charged2 = 0

        def _add2(delta: int) -> int:
            nonlocal charged2
            charged2 += delta
            return charged2

        with caplog.at_level(logging.WARNING):
            res2 = stream_build_hf_torrent(
                plan2,
                hf_endpoint=hf.base_url,
                rate_bps=0,
                daily_budget_bytes=plan2.transfer_bytes,
                budget_used_fn=lambda: charged2,
                budget_add_fn=_add2,
                allow_loopback=True,
            )
        hit_paths = [h["path"] for h in hf.cdn_hits]
        assert hit_paths == ["z-bad.npz", "a-weights.basalt"]
        assert [f.path for f in res2.plan.files] == ["a-weights.basalt"]
        assert res2.plan.total_bytes == len(basalt_bytes)
        assert res2.plan.skipped_unsafe == ("z-bad.npz",)
        assert charged2 == len(bad_npz) + len(basalt_bytes)
        assert any(repo2 in r.message and "z-bad.npz" in r.message for r in caplog.records)

        # 4. Oversized .npz and 17th .npz dropped at inspect time; import succeeds.
        repo3 = "aesoteric/Cap-NPZ"
        commit3 = "c" * 40
        hf.add_repo(repo3, commit=commit3, license_tag="mit")
        hf.add_file(repo3, commit3, "model.basalt", basalt_bytes, is_lfs=True)
        hf.add_file(repo3, commit3, "oversized.npz", good_npz, is_lfs=True)
        hf.size_override[(repo3, commit3, "oversized.npz")] = safety.MAX_NPZ_BYTES + 1
        hf.add_file(repo3, commit3, "empty.npz", b"", is_lfs=False)
        for idx in range(17):
            hf.add_file(repo3, commit3, f"n{idx:02d}.npz", good_npz, is_lfs=False)
        plan3 = inspect_hf_repo(
            repo3, hf_endpoint=hf.base_url, max_model_bytes=10 * 1024 * 1024, allow_loopback=True
        )
        kept_npzs = [f.path for f in plan3.files if f.path.endswith(".npz")]
        assert len(kept_npzs) == 16
        assert "n16.npz" in plan3.skipped_unsafe
        assert "oversized.npz" in plan3.skipped_unsafe
        assert "empty.npz" in plan3.skipped_unsafe
        res3 = stream_build_hf_torrent(
            plan3, hf_endpoint=hf.base_url, rate_bps=0, allow_loopback=True
        )
        assert len([f for f in res3.plan.files if f.path.endswith(".npz")]) == 16

        # 5. Digest mismatch on .npz (both LFS sha256 and non-LFS git sha1) fails import & records bytes!
        for is_lfs, bad_dig, rname in (
            (True, "0" * 64, "aesoteric/Bad-NPZ-LFS-Digest"),
            (False, "0" * 40, "aesoteric/Bad-NPZ-Git-Digest"),
        ):
            cm = "d" * 40 if is_lfs else "e" * 40
            hf.add_repo(rname, commit=cm, license_tag="mit")
            hf.add_file(rname, cm, "model.basalt", basalt_bytes, is_lfs=True)
            hf.add_file(rname, cm, "edit.npz", good_npz, is_lfs=is_lfs)
            hf.digest_override[(rname, cm, "edit.npz")] = bad_dig
            p_dig = inspect_hf_repo(
                rname,
                hf_endpoint=hf.base_url,
                max_model_bytes=10 * 1024 * 1024,
                allow_loopback=True,
            )
            recorded = [0]

            def _rec(delta: int, box: list[int] = recorded) -> int:
                box[0] += delta
                return box[0]

            with pytest.raises(HFStreamError, match="mismatch"):
                stream_build_hf_torrent(
                    p_dig,
                    hf_endpoint=hf.base_url,
                    rate_bps=0,
                    budget_used_fn=lambda box=recorded: box[0],
                    budget_add_fn=_rec,
                    allow_loopback=True,
                )
            assert recorded[0] == len(good_npz)


def test_hf_stream_budget_deferral_no_repeat_pickup_same_day(tmp_path: Path) -> None:
    """Budget covering total_bytes once but not transfer_bytes defers job and next cycle same day skips it."""
    basalt_bytes = _make_valid_basalt_bytes()
    good_npz = _make_valid_npz_bytes()
    commit = "f" * 40
    repo = "aesoteric/Budget-Defer-Basalt"
    curator_kp = KeyPair.generate()

    async def _run() -> None:
        with _MockHFServer() as hf:
            hf.add_repo(repo, commit=commit, license_tag="mit")
            hf.add_file(repo, commit, "model.basalt", basalt_bytes, is_lfs=True)
            hf.add_file(repo, commit, "edit.npz", good_npz, is_lfs=False)

            plan = inspect_hf_repo(
                repo, hf_endpoint=hf.base_url, max_model_bytes=10 * 1024 * 1024, allow_loopback=True
            )
            # Budget larger than transfer_bytes (so not permanently skipped), but used_today leaves
            # enough for total_bytes once and NOT enough for transfer_bytes.
            daily_cap = plan.transfer_bytes + 10_000
            pre_used = daily_cap - plan.total_bytes - (len(good_npz) // 2)
            assert pre_used + plan.total_bytes <= daily_cap
            assert pre_used + plan.transfer_bytes > daily_cap

            now_ts = 1_760_000_000.0
            cfg = CrawlerConfig(
                state_dir=tmp_path / "crawler_state",
                torrent_blob_dir=tmp_path / "blobs",
                relays=(),
                curators=(curator_kp.pubkey_hex,),
                hf_endpoint=hf.base_url,
                hf_daily_budget_bytes=daily_cap,
                hf_ondemand_max_model_bytes=10 * 1024 * 1024,
                enable_official=False,
                enable_academic_torrents=False,
                enable_nostr35=False,
                enable_hf_trending=False,
                allow_loopback=True,
            )
            cr = CrawlerRunner(cfg, clock=lambda: now_ts)
            try:
                from shardbee.crawler.state import utc_day_bucket

                cr.state.add_hf_budget_bytes(utc_day_bucket(now_ts), pre_used, now=now_ts)
                cr.state.upsert_hf_job(
                    job_id="ondemand:req-1",
                    request_id="req-1",
                    curator=curator_kp.pubkey_hex,
                    repo=repo,
                    revision="main",
                    commit_sha="",
                    is_ondemand=True,
                    max_size_bytes=10 * 1024 * 1024,
                    state="queued",
                    now=now_ts,
                )

                r1 = await cr.run_hf_cycle()
                assert len(r1["results"]) == 1
                assert r1["results"][0]["state"] == "deferred_budget"
                job = cr.state.get_hf_job("ondemand:req-1")
                assert job is not None
                assert job["state"] == "deferred_budget"
                assert int(job["bytes_total"]) == plan.transfer_bytes

                # Second cycle on the same day must NOT pick up the deferred job again.
                r2 = await cr.run_hf_cycle()
                assert r2["results"] == []
            finally:
                cr.close()

            # Also verify a CrawlerRunner import with a bad .npz records retained total_bytes on completion!
            repo_bad = "aesoteric/Runner-Drop-Bad-NPZ"
            c_bad = "9" * 40
            bad_npz = _make_bad_pickle_npz_bytes()
            hf.add_repo(repo_bad, commit=c_bad, license_tag="mit")
            hf.add_file(repo_bad, c_bad, "model.basalt", basalt_bytes, is_lfs=True)
            hf.add_file(repo_bad, c_bad, "z-bad.npz", bad_npz, is_lfs=False)

            cfg2 = CrawlerConfig(
                state_dir=tmp_path / "crawler_state2",
                torrent_blob_dir=tmp_path / "blobs2",
                relays=(),
                curators=(curator_kp.pubkey_hex,),
                hf_endpoint=hf.base_url,
                hf_daily_budget_bytes=10 * 1024 * 1024,
                hf_ondemand_max_model_bytes=10 * 1024 * 1024,
                enable_official=False,
                enable_academic_torrents=False,
                enable_nostr35=False,
                enable_hf_trending=False,
                allow_loopback=True,
            )
            cr2 = CrawlerRunner(cfg2, clock=lambda: now_ts)
            try:
                cr2.state.upsert_hf_job(
                    job_id="ondemand:req-2",
                    request_id="req-2",
                    curator=curator_kp.pubkey_hex,
                    repo=repo_bad,
                    revision="main",
                    commit_sha="",
                    is_ondemand=True,
                    max_size_bytes=10 * 1024 * 1024,
                    state="queued",
                    now=now_ts,
                )
                r3 = await cr2.run_hf_cycle()
                assert r3["ondemand_processed"] == 1
                assert r3["results"][0]["state"] == "published"
                job2 = cr2.state.get_hf_job("ondemand:req-2")
                assert job2 is not None
                assert int(job2["bytes_done"]) == len(basalt_bytes)
                assert int(job2["bytes_total"]) == len(basalt_bytes)
            finally:
                cr2.close()

    asyncio.run(_run())


def test_hf_stream_windowed_ranges_resumes_retries_and_validation() -> None:
    """Windowed Range 206: exact headers, short last window, mid-window resume, >5 total drops, 6 in one window fails, bad 200/end/total refused."""
    from shardbee.crawler.hfstream import _iter_resumable_hf_file, _RatePacer

    payload = bytes((i * 131 + 17) % 256 for i in range(2500))
    repo = "aesoteric/Range-Model"
    commit = "1" * 40
    rel = "weights.basalt"

    with _MockHFServer() as hf:
        hf.add_repo(repo, commit=commit, license_tag="mit")
        hf.add_file(repo, commit, rel, payload, is_lfs=True)
        url = f"{hf.base_url}/{repo}/resolve/{commit}/{rel}"

        def _fetch(win: int, max_retries: int = 5) -> bytes:
            return b"".join(
                _iter_resumable_hf_file(
                    url,
                    expected_size=len(payload),
                    allow_loopback=True,
                    timeout=5.0,
                    pacer=_RatePacer(0),
                    charge_budget=lambda _n: None,
                    on_chunk_bytes=lambda _n: None,
                    max_retries=max_retries,
                    chunk_size=256,
                    window_bytes=win,
                )
            )

        # 1. Exact headers + shorter last window (1000, 1000, 500)
        hf.cdn_hits.clear()
        assert _fetch(1000) == payload
        assert [h["range"] for h in hf.cdn_hits] == [
            "bytes=0-999",
            "bytes=1000-1999",
            "bytes=2000-2499",
        ]

        # 2. Mid-window resume + >5 drops spread across windows (3 drops in w1, 3 in w2, 2 in w3 = 8 drops) succeed!
        hf.cdn_hits.clear()
        hf.drop_seq_bytes[(repo, commit, rel)] = [
            200,
            200,
            200,
            1000,  # window 1: 3 drops then finishes
            150,
            150,
            150,
            1000,  # window 2: 3 drops then finishes
            100,
            100,
            500,  # window 3: 2 drops then finishes
        ]
        assert _fetch(1000, max_retries=5) == payload
        assert hf.cdn_hits[0]["range"] == "bytes=0-999"
        assert hf.cdn_hits[1]["range"] == "bytes=200-999"
        assert hf.cdn_hits[4]["range"] == "bytes=1000-1999"
        assert hf.cdn_hits[5]["range"] == "bytes=1150-1999"

        # 3. 6 drops inside a single window fails with max_retries=5.
        hf.drop_seq_bytes[(repo, commit, rel)] = [10, 10, 10, 10, 10, 10]
        with pytest.raises(HFStreamError, match="failed streaming"):
            _fetch(1000, max_retries=5)
        hf.drop_seq_bytes.clear()

        # 4. 200 response to windowed Range request is refused.
        hf.ignore_range_for.add((repo, commit, rel))
        with pytest.raises(HFStreamError, match="HTTP 200"):
            _fetch(1000)
        hf.ignore_range_for.discard((repo, commit, rel))

        # 5. Wrong Content-Range end and wrong total are refused.
        hf.bad_content_range_for[(repo, commit, rel)] = (1, 0)
        with pytest.raises(HFStreamError, match="Content-Range mismatch"):
            _fetch(1000)
        hf.bad_content_range_for[(repo, commit, rel)] = (0, 1)
        with pytest.raises(HFStreamError, match="Content-Range mismatch"):
            _fetch(1000)
        hf.bad_content_range_for.clear()

        # 6. File <= window_bytes keeps unchanged plain GET (no Range header on first request).
        hf.cdn_hits.clear()
        assert _fetch(len(payload)) == payload
        assert [h["range"] for h in hf.cdn_hits] == [None]


def test_hf_stream_st_alias_selection_multichunk_reuse_and_invalid_abort(tmp_path: Path) -> None:
    """D2/D5: .st selection, >64 KiB header byte identity, invalid abort before publish, and release reuse."""
    payload = bytes((i * 19 + 5) % 256 for i in range(4096))
    hdr = json.dumps(
        {
            "__metadata__": {"p": "x" * 70_000},
            "w": {"dtype": "U8", "shape": [4096], "data_offsets": [0, 4096]},
        },
        separators=(",", ":"),
    ).encode()
    st_bytes, curator_kp, now_ts = (
        struct.pack("<Q", len(hdr)) + hdr + payload,
        KeyPair.generate(),
        1_760_100_000.0,
    )

    async def _run() -> None:
        with _MockHFServer() as hf:
            hf.add_repo("org/no-weights-st", commit="1" * 40, license_tag="mit")
            hf.add_file("org/no-weights-st", "1" * 40, "config.json", b"{}\n")
            with pytest.raises(HFSkippedError) as exc_info:
                inspect_hf_repo(
                    "org/no-weights-st",
                    hf_endpoint=hf.base_url,
                    max_model_bytes=10**7,
                    allow_loopback=True,
                )
            assert exc_info.value.reason == "no_safe_weights" and ".st" in str(exc_info.value)

            repo, commit = "org/st-valid", "2" * 40
            hf.add_repo(repo, commit=commit, license_tag="Custom-License-1.0")
            for rel, data, lfs in (
                ("model.st", st_bytes, True),
                ("LICENSE", b"Custom\n", False),
                ("NOTICE", b"Notice\n", False),
                ("README.md", b"# ST Model\n", False),
                ("config.json", b'{"arch":"t"}\n', False),
                ("modeling.py", b"print(1)\n", False),
                ("weights.bin", b"bad\n", True),
            ):
                hf.add_file(repo, commit, rel, data, is_lfs=lfs)
            plan = inspect_hf_repo(
                repo, hf_endpoint=hf.base_url, max_model_bytes=10**7, allow_loopback=True
            )
            assert plan.license == "Custom-License-1.0"
            assert [(f.path, f.role) for f in plan.files] == [
                ("LICENSE", "license"),
                ("NOTICE", "license"),
                ("README.md", "doc"),
                ("config.json", "config"),
                ("model.st", "weights"),
            ]
            res = stream_build_hf_torrent(
                plan, hf_endpoint=hf.base_url, rate_bps=0, chunk_size=16384, allow_loopback=True
            )
            assert res.built.file_hashes["model.st"] == hashlib.sha256(st_bytes).hexdigest()
            assert res.built.file_sizes["model.st"] == len(st_bytes)

            hf.add_repo("org/st-bad", commit="3" * 40, license_tag="mit")
            hf.add_file("org/st-bad", "3" * 40, "bad.st", st_bytes[:128], is_lfs=True)
            blobs_dir = tmp_path / "blobs"
            cfg = CrawlerConfig(
                state_dir=tmp_path / "st_state",
                torrent_blob_dir=blobs_dir,
                relays=(),
                curators=(curator_kp.pubkey_hex,),
                hf_endpoint=hf.base_url,
                hf_daily_budget_bytes=10**7,
                hf_ondemand_max_model_bytes=10**7,
                enable_official=False,
                enable_academic_torrents=False,
                enable_nostr35=False,
                enable_hf_trending=False,
                allow_loopback=True,
            )
            cr = CrawlerRunner(cfg, clock=lambda: now_ts)
            try:

                def _q(jid: str, r: str, ts: float) -> None:
                    cr.state.upsert_hf_job(
                        job_id=f"ondemand:{jid}",
                        request_id=jid,
                        curator=curator_kp.pubkey_hex,
                        repo=r,
                        revision="main",
                        commit_sha="",
                        is_ondemand=True,
                        max_size_bytes=10**7,
                        state="queued",
                        now=ts,
                    )

                _q("st-bad", "org/st-bad", now_ts)
                assert (await cr.run_hf_cycle())["results"][0]["state"] == "failed"
                assert cr.state.get_hf_release("org/st-bad", "3" * 40) is None
                assert not blobs_dir.exists() or not list(blobs_dir.iterdir())
                _q("st-ok-1", repo, now_ts + 1)
                assert (await cr.run_hf_cycle())["results"][0]["state"] == "published"
                rel1 = cr.state.get_hf_release(repo, commit)
                assert rel1 is not None and rel1["btmh"] == res.built.btmh
                hf.cdn_hits.clear()
                _q("st-ok-2", repo, now_ts + 2)
                assert (await cr.run_hf_cycle())["results"][0][
                    "state"
                ] == "published" and not hf.cdn_hits
                assert cr.state.get_hf_release(repo, commit)["btmh"] == rel1["btmh"]
            finally:
                cr.close()

    asyncio.run(_run())


def test_hf_stream_pinned_runtime_packs_selection_streaming_lfs_and_32mib(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D1/D2/D3: HF selection + >32 MiB weights threshold + single-pass streaming + fail-closed LFS/data errors."""
    from shardbee.crawler.hfstream import HFFilePlan, _iter_validated_file_stream

    st_bytes, pack = _make_valid_safetensors(b"FP32", payload_bytes=4096), "models/ar.tzf.gz"
    pack_bytes = b"\x1f\x8b\x08\x00" + bytes((i * 29) % 256 for i in range(40_000))
    pack_sha = hashlib.sha256(pack_bytes).hexdigest()
    yue_size, yue_sha = safety.PINNED_RUNTIME_PACKS["models/yue.tzf.gz"]
    assert yue_size > safety.MAX_PROTOBUF_MODEL_BYTES

    with _MockHFServer() as hf:
        r_big, c_big = "org/tinyasr-big", "1" * 40
        hf.add_repo(r_big, commit=c_big, license_tag="mit")
        hf.add_file(r_big, c_big, "models/yue.tzf.gz", b"stub", is_lfs=True)
        hf.size_override[(r_big, c_big, "models/yue.tzf.gz")] = yue_size
        hf.digest_override[(r_big, c_big, "models/yue.tzf.gz")] = yue_sha
        p_big = inspect_hf_repo(r_big, hf_endpoint=hf.base_url, max_model_bytes=10**8, allow_loopback=True)
        assert [(f.path, f.size, f.role, f.expected_sha256) for f in p_big.files] == [("models/yue.tzf.gz", yue_size, "weights", yue_sha)]

        monkeypatch.setattr(safety, "PINNED_RUNTIME_PACKS", {pack: (len(pack_bytes), pack_sha)})
        r_ok, c_ok = "org/tinyasr-ok", "2" * 40
        hf.add_repo(r_ok, commit=c_ok, license_tag="mit")
        for rel, data, lfs in (
            ("fp32/model.safetensors", st_bytes, True), ("config.json", b'{"ok":true}\n', False),
            (pack, pack_bytes, True), ("models/AR.tzf.gz", pack_bytes, True),
            ("models/other.tzf.gz", pack_bytes, True), ("models/tinylid.bin", b"bin", True),
            ("models/silero_vad.onnx", b"onnx", True), ("train.py", b"print(1)\n", False),
        ):
            hf.add_file(r_ok, c_ok, rel, data, is_lfs=lfs)
        plan = inspect_hf_repo(r_ok, hf_endpoint=hf.base_url, max_model_bytes=10**7, allow_loopback=True)
        assert [(f.path, f.role) for f in plan.files] == [("config.json", "config"), ("fp32/model.safetensors", "weights"), (pack, "weights")]
        assert plan.transfer_bytes == plan.total_bytes
        hf.cdn_hits.clear()
        res = stream_build_hf_torrent(plan, hf_endpoint=hf.base_url, rate_bps=0, chunk_size=16384, allow_loopback=True)
        assert res.built.file_hashes[pack] == pack_sha and res.built.file_sizes[pack] == len(pack_bytes)
        assert [h["path"] for h in hf.cdn_hits].count(pack) == 1

        for idx, (is_lfs, sz_ov, dig_ov) in enumerate(((False, None, None), (True, len(pack_bytes) - 1, None), (True, None, "0" * 64))):
            rb, cb = f"org/tinyasr-meta-{idx}", f"{idx + 3}" * 40
            hf.add_repo(rb, commit=cb, license_tag="mit")
            hf.add_file(rb, cb, "fp32/model.safetensors", st_bytes, is_lfs=True)
            hf.add_file(rb, cb, pack, pack_bytes, is_lfs=is_lfs)
            if sz_ov is not None: hf.size_override[(rb, cb, pack)] = sz_ov
            if dig_ov is not None: hf.digest_override[(rb, cb, pack)] = dig_ov
            with pytest.raises(HFSkippedError) as ei:
                inspect_hf_repo(rb, hf_endpoint=hf.base_url, max_model_bytes=10**7, allow_loopback=True)
            assert ei.value.reason == "pinned_pack_mismatch"

        with pytest.raises(safety.SafetyError):
            list(_iter_validated_file_stream(HFFilePlan(pack, len(pack_bytes), "weights"), iter([pack_bytes])))
        hf.files[(r_ok, c_ok, pack)] = (pack_bytes[:-1] + bytes([pack_bytes[-1] ^ 1]), True)
        hf.digest_override[(r_ok, c_ok, pack)] = pack_sha
        with pytest.raises(ValueError, match="sha256 mismatch"):
            stream_build_hf_torrent(plan, hf_endpoint=hf.base_url, rate_bps=0, chunk_size=16384, allow_loopback=True)

        async def _run_bg() -> None:
            curator_kp, blobs = KeyPair.generate(), tmp_path / "p_blobs"
            cfg = CrawlerConfig(
                state_dir=tmp_path / "p_state", torrent_blob_dir=blobs, relays=(),
                curators=(curator_kp.pubkey_hex,), hf_endpoint=hf.base_url, hf_daily_budget_bytes=10**7,
                hf_ondemand_max_model_bytes=10**7, enable_official=False, enable_academic_torrents=False,
                enable_nostr35=False, enable_hf_trending=False, allow_loopback=True,
            )
            cr = CrawlerRunner(cfg, clock=lambda: 1_760_200_000.0)
            try:
                for rid, repo_t, exp_st, ts in (("bad-meta", "org/tinyasr-meta-0", "skipped", 1_760_200_000.0), ("bad-stream", r_ok, "failed", 1_760_200_001.0)):
                    cr.state.upsert_hf_job(job_id=f"ondemand:{rid}", request_id=rid, curator=curator_kp.pubkey_hex, repo=repo_t, revision="main", commit_sha="", is_ondemand=True, max_size_bytes=10**7, state="queued", now=ts)
                    assert (await cr.run_hf_cycle())["results"][0]["state"] == exp_st
                assert not blobs.exists() or not list(blobs.iterdir())
            finally:
                cr.close()

        asyncio.run(_run_bg())
