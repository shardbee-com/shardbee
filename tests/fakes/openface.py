"""Protocol-faithful Fake OpenFace HTTP API on 127.0.0.1:0 (commit 74ec5e9 shapes).

Mirrors real `cmd/openface-api/main.go`, `pkg/catalog/store.go`, and `pkg/manifest/manifest.go`:
- GET /api/v1/repos/{model|dataset}/{org}/{repo} -> nested Entry (incl. 0001-01-01T00:00:00Z zero times)
- GET /api/v1/torrents/<infohash_v2>[.torrent] -> raw .torrent bytes (400 on bad hex, 404 on missing)
- GET /api/v1/swarm/endangered?verified=true&limit=N -> {"strategy": "endangered-first", "count": ..., "items": [...]}
- Placeholders with `files: []` and `has_torrent_blob: false`
- `{"error": ...}` bodies for 400 / 404 / 429
- Records every request and asserts ZERO POSTs, ZERO /ws/ hits, and neutral User-Agent (D10).
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from shardbee.torrent.profile import parse_torrent

ZERO_TIME = "0001-01-01T00:00:00Z"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_PICKLE_EXTS = frozenset({".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt", ".joblib"})


def _audit_security(paths: list[str]) -> dict[str, Any]:
    risky = sorted(p for p in paths if Path(p.lower()).suffix in _PICKLE_EXTS)
    if risky:
        return {
            "status": "caution_pickle",
            "has_pickle_files": True,
            "pickle_files": risky,
            "notes": "Contains legacy PyTorch/pickle files (.bin/.pt/.pkl).",
        }
    return {
        "status": "safe",
        "has_pickle_files": False,
        "notes": "No pickle-based executable weight files detected.",
    }


def _classify_health(seeders: int) -> str:
    if seeders < 3:
        return "endangered"
    if seeders < 10:
        return "vulnerable"
    return "immortal"


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class FakeOpenFace:
    """In-memory OpenFace catalog API fake on loopback with stealth assertions."""

    def __init__(self, *, assert_stealth_on_exit: bool = True) -> None:
        self.assert_stealth_on_exit = assert_stealth_on_exit
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._torrents: dict[str, bytes] = {}
        self._next_errors: list[tuple[int, str]] = []
        self.requests: list[dict[str, Any]] = []
        self._srv: _Server | None = None
        self._thr: threading.Thread | None = None
        self.port = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def inject_error(self, status: int, message: str = "rate limit exceeded") -> None:
        """Queue a one-shot HTTP error (e.g. 429, 400, 500) returned as `{"error": message}`."""
        with self._lock:
            self._next_errors.append((status, message))

    def register_torrent(
        self,
        repo_id: str,
        revision: str,
        torrent_bytes: bytes,
        file_sha256s: dict[str, str],
        *,
        repo_type: str = "model",
        license_name: str = "apache-2.0",
        seeder_count: int = 1,
        tracker_seeders: int = 1,
        trackers: list[str] | None = None,
        webseeds: list[str] | None = None,
        subset: str = "",
        include_prefixes: list[str] | None = None,
        part_index: int = 0,
        part_total: int = 0,
        store_blob: bool = True,
        security_override: dict[str, Any] | None = None,
        infohash_v2_override: str | None = None,
        torrent_blob_override: bytes | None = None,
    ) -> dict[str, Any]:
        meta = parse_torrent(torrent_bytes)
        v2 = (infohash_v2_override or meta.btmh).lower()
        files_list = [
            {
                "path": f.path,
                "size_bytes": f.length,
                "sha256": file_sha256s.get(f.path, ""),
                **({"pieces_root": f.pieces_root.hex()} if f.pieces_root else {}),
                "format": Path(f.path).suffix.lstrip(".").lower() or "raw",
            }
            for f in meta.regular_files
        ]
        manifest: dict[str, Any] = {
            "schema_version": "openface.manifest.v1",
            "repo_id": repo_id,
            "repo_type": repo_type,
            "revision": revision,
            "license": license_name,
            "tier": 1,
            "total_size_bytes": sum(f.length for f in meta.regular_files),
            "piece_length": meta.piece_length,
            "infohash_v1": meta.btih,
            "infohash_v2": v2,
            "magnet_uri": f"magnet:?xt=urn:btmh:1220{v2}&xt=urn:btih:{meta.btih}",
            "webseeds": list(
                webseeds
                if webseeds is not None
                else [f"https://openface.co/ws/{repo_type}/{repo_id}/{revision}/"]
            ),
            "trackers": list(trackers if trackers is not None else meta.trackers),
            "files": files_list,
            "security": security_override
            if security_override is not None
            else _audit_security([f.path for f in meta.regular_files]),
            "created_at": ZERO_TIME,
        }
        if subset:
            manifest["subset"] = subset
        if include_prefixes:
            manifest["include_prefixes"] = list(include_prefixes)
        if part_index:
            manifest["part_index"] = part_index
        if part_total:
            manifest["part_total"] = part_total

        entry: dict[str, Any] = {
            "manifest": manifest,
            "seeder_count": seeder_count,
            "tracker_seeders": tracker_seeders,
            "tracker_leechers": 0,
            "tracker_scraped_at": ZERO_TIME,
            "health": _classify_health(seeder_count),
            "verified_witnesses": 1 if store_blob else 0,
            "has_torrent_blob": store_blob,
            "updated_at": ZERO_TIME,
        }
        key = self._entry_key(repo_type, repo_id, subset)
        with self._lock:
            self._entries[key] = entry
            if store_blob:
                self._torrents[v2] = (
                    torrent_blob_override if torrent_blob_override is not None else torrent_bytes
                )
        return entry

    def register_placeholder(
        self,
        repo_id: str,
        *,
        repo_type: str = "model",
        revision: str = "",
        license_name: str = "apache-2.0",
        seeder_count: int = 0,
    ) -> dict[str, Any]:
        """Register an unindexed Tier-0 placeholder entry (`files: []`, `has_torrent_blob: false`)."""
        entry: dict[str, Any] = {
            "manifest": {
                "schema_version": "openface.manifest.v1",
                "repo_id": repo_id,
                "repo_type": repo_type,
                "revision": revision,
                "license": license_name,
                "tier": 0,
                "total_size_bytes": 0,
                "piece_length": 0,
                "infohash_v1": "",
                "infohash_v2": "",
                "magnet_uri": "",
                "files": [],
                "security": {"status": "unknown", "has_pickle_files": False},
                "created_at": ZERO_TIME,
            },
            "seeder_count": seeder_count,
            "tracker_scraped_at": ZERO_TIME,
            "health": _classify_health(seeder_count),
            "verified_witnesses": 0,
            "has_torrent_blob": False,
            "updated_at": ZERO_TIME,
        }
        with self._lock:
            self._entries[self._entry_key(repo_type, repo_id, "")] = entry
        return entry

    @staticmethod
    def _entry_key(repo_type: str, repo_id: str, subset: str) -> str:
        base = f"{repo_type or 'model'}:{repo_id.strip('/')}".lower()
        return f"{base}::{subset.strip().lower()}" if subset.strip() else base

    def assert_stealth(self) -> None:
        """Assert D10 invariants: zero POST/non-GET requests, zero /ws/ hits, neutral User-Agent."""
        with self._lock:
            reqs = list(self.requests)
        posts = [r for r in reqs if r["method"] != "GET"]
        assert posts == [], f"unexpected non-GET OpenFace requests: {posts}"
        ws_hits = [r for r in reqs if r["path"].startswith("/ws/") or "/ws/" in r["path"]]
        assert ws_hits == [], f"unexpected OpenFace /ws/ hits: {ws_hits}"
        bad_ua = [
            r for r in reqs if "shardbee" in (r.get("headers", {}).get("user-agent") or "").lower()
        ]
        assert bad_ua == [], f"non-neutral User-Agent sent to OpenFace: {bad_ua}"

    def start(self) -> FakeOpenFace:
        of = self

        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(
                self,
                code: int,
                body: bytes,
                ctype: str = "application/json; charset=utf-8",
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.close_connection = True
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(body)))
                    for k, v in (extra_headers or {}).items():
                        self.send_header(k, v)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def _send_error_json(self, code: int, msg: str) -> None:
                self._send(code, json.dumps({"error": msg}).encode("utf-8"))

            def _record(self, method: str) -> tuple[str, str]:
                parsed = urlsplit(self.path)
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with of._lock:
                    of.requests.append(
                        {
                            "method": method,
                            "path": parsed.path,
                            "query": parsed.query,
                            "headers": hdrs,
                        }
                    )
                return parsed.path, parsed.query

            def _pop_injected_error(self) -> tuple[int, str] | None:
                with of._lock:
                    return of._next_errors.pop(0) if of._next_errors else None

            def do_GET(self) -> None:
                path, query = self._record("GET")
                if (inj := self._pop_injected_error()) is not None:
                    self._send_error_json(inj[0], inj[1])
                    return

                if path.startswith("/ws/"):
                    self._send_error_json(404, "webseed redirector forbidden in stealth tests")
                    return

                if path.startswith("/api/v1/repos/"):
                    rest = path[len("/api/v1/repos/") :]
                    parts = rest.split("/", 1)
                    if len(parts) != 2 or not parts[1] or "/" not in parts[1]:
                        self._send_error_json(
                            400, "expected /api/v1/repos/{model|dataset}/{org/repo}"
                        )
                        return
                    repo_type = unquote(parts[0])
                    repo_id = unquote(parts[1])
                    subset = (parse_qs(query).get("subset") or [""])[0].strip()
                    key = of._entry_key(repo_type, repo_id, subset)
                    with of._lock:
                        entry = of._entries.get(key)
                    if entry is None:
                        self._send_error_json(404, "repository not found in OpenFace catalog")
                        return
                    self._send(200, json.dumps(entry).encode("utf-8"))
                    return

                if path.startswith("/api/v1/torrents/"):
                    name = unquote(path[len("/api/v1/torrents/") :])
                    ih = name.removesuffix(".torrent").lower()
                    if not _HEX64_RE.match(ih):
                        self._send_error_json(
                            400, "invalid infohash_v2 (expected 64 lowercase hex characters)"
                        )
                        return
                    with of._lock:
                        raw = of._torrents.get(ih)
                    if raw is None:
                        self._send_error_json(
                            404, "torrent blob not yet uploaded for this infohash"
                        )
                        return
                    self._send(
                        200,
                        raw,
                        ctype="application/x-bittorrent",
                        extra_headers={
                            "Cache-Control": "public, max-age=86400, immutable",
                            "ETag": f'"{ih}"',
                        },
                    )
                    return

                if path == "/api/v1/swarm/endangered":
                    qs = parse_qs(query)
                    verified_only = (qs.get("verified") or [""])[0].lower() in ("true", "1")
                    try:
                        limit = int((qs.get("limit") or ["50"])[0])
                    except ValueError:
                        limit = 50
                    limit = max(1, min(500, limit))
                    with of._lock:
                        items = [
                            e
                            for e in of._entries.values()
                            if (not verified_only or e.get("has_torrent_blob"))
                        ]
                    items.sort(
                        key=lambda e: (
                            e["seeder_count"] if isinstance(e.get("seeder_count"), int) else 0,
                            str((e.get("manifest") or {}).get("repo_id", "")),
                        )
                    )
                    items = items[:limit]
                    payload = {
                        "strategy": "endangered-first",
                        "count": len(items),
                        "items": items,
                    }
                    self._send(
                        200,
                        json.dumps(payload).encode("utf-8"),
                        extra_headers={"Cache-Control": "public, max-age=60"},
                    )
                    return

                self._send_error_json(404, "not found")

            def _reject_write(self, method: str) -> None:
                clen = int(self.headers.get("Content-Length", "0") or 0)
                if clen:
                    self.rfile.read(clen)
                self._record(method)
                self._send_error_json(405, "method not allowed")

            def do_POST(self) -> None:
                self._reject_write("POST")

            def do_PUT(self) -> None:
                self._reject_write("PUT")

            def do_PATCH(self) -> None:
                self._reject_write("PATCH")

            def do_DELETE(self) -> None:
                self._reject_write("DELETE")

        self._srv = _Server(("127.0.0.1", 0), _H)
        self.port = self._srv.server_address[1]
        self._thr = threading.Thread(
            target=self._srv.serve_forever, name="fake-openface", daemon=True
        )
        self._thr.start()
        return self

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._thr is not None:
            self._thr.join(timeout=2.0)
        self._srv = self._thr = None

    def __enter__(self) -> FakeOpenFace:
        return self.start()

    def __exit__(self, exc_type: Any, *exc: Any) -> None:
        self.stop()
        if exc_type is None and self.assert_stealth_on_exit:
            self.assert_stealth()
