"""Protocol-faithful Fake Pirate Face HTTP API on 127.0.0.1:0.

Mirrors the exact API shapes from Pirate Face's MIT client (`client/api/endpoints.py`):
- POST /api/files/by-sha256 (max 100 digests per call)
- GET  /api/files/<pieces_root>
- GET  /api/torrents?repo=<repo_id>[&quant=<quant>]
- GET  /api/torrents/<id>.torrent
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from shardbee.torrent.profile import parse_torrent


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class FakePF:
    """In-memory Pirate Face API fake on loopback."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._torrents_by_id: dict[str, bytes] = {}
        self._listings_by_repo: dict[str, dict[str, Any]] = {}
        self._by_sha256: dict[str, list[dict[str, Any]]] = {}
        self._by_root: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self._srv: _Server | None = None
        self._thr: threading.Thread | None = None
        self.port = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def register_torrent(
        self,
        repo_id: str,
        revision: str,
        torrent_bytes: bytes,
        file_sha256s: dict[str, str],
        *,
        trackers: list[str] | None = None,
        tid: str | None = None,
        quant: str | None = None,
    ) -> str:
        meta = parse_torrent(torrent_bytes)
        key = tid or meta.btmh[:16]
        tpath = f"/api/torrents/{key}.torrent"
        files_list = [
            {"path": f.path, "size": f.length, "sha256": file_sha256s.get(f.path, "")}
            for f in meta.regular_files
        ]
        listing = {
            "repoId": repo_id,
            "revision": revision,
            "torrent": tpath,
            "infohash": meta.btih,
            "infohashV2": meta.btmh,
            "hf": True,
            "files": files_list,
            "trackers": list(trackers or meta.trackers),
        }
        with self._lock:
            self._torrents_by_id[key] = torrent_bytes
            if quant:
                self._listings_by_repo[f"{repo_id}?{quant}"] = listing
                top = self._listings_by_repo.setdefault(repo_id, {"repoId": repo_id, "quants": []})
                top.setdefault("quants", []).append({"quant": quant})
            else:
                self._listings_by_repo[repo_id] = listing
            for f in meta.regular_files:
                if sha := file_sha256s.get(f.path):
                    self._by_sha256.setdefault(sha.lower(), []).append(
                        {
                            "repoId": repo_id,
                            "path": f.path,
                            "length": f.length,
                            "infohash": meta.btih,
                        }
                    )
                if f.pieces_root:
                    rhex = f.pieces_root.hex()
                    self._by_root[rhex] = {
                        "name": f.path,
                        "infohashV2": meta.btmh,
                        "torrent": tpath,
                        "siblings": [{"repoId": repo_id, "path": f.path}],
                    }
        return tpath

    def start(self) -> FakePF:
        pf = self

        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
                self.close_connection = True
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_POST(self) -> None:
                parsed = urlsplit(self.path)
                clen = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(clen) if clen else b""
                with pf._lock:
                    pf.requests.append({"method": "POST", "path": parsed.path, "len": len(raw)})
                if parsed.path != "/api/files/by-sha256":
                    self._send(404, b'{"error":"not found"}')
                    return
                try:
                    payload = json.loads(raw.decode("utf-8"))
                    hashes = payload.get("hashes")
                except Exception:
                    self._send(400, b'{"error":"invalid JSON"}')
                    return
                if not isinstance(hashes, list) or len(hashes) > 100:
                    self._send(400, b'{"error":"hashes must be a list of <= 100 digests"}')
                    return
                with pf._lock:
                    res = {
                        str(h).lower(): list(pf._by_sha256.get(str(h).lower(), [])) for h in hashes
                    }
                self._send(200, json.dumps(res).encode("utf-8"))

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                with pf._lock:
                    pf.requests.append(
                        {"method": "GET", "path": parsed.path, "query": parsed.query}
                    )
                if parsed.path == "/api/torrents":
                    qs = parse_qs(parsed.query)
                    repo, quant = (qs.get("repo") or [""])[0], (qs.get("quant") or [""])[0]
                    with pf._lock:
                        listing = pf._listings_by_repo.get(f"{repo}?{quant}" if quant else repo)
                    if listing is None:
                        self._send(404, b'{"error":"not listed"}')
                    else:
                        self._send(200, json.dumps(listing).encode("utf-8"))
                    return
                if parsed.path.startswith("/api/torrents/") and parsed.path.endswith(".torrent"):
                    key = unquote(parsed.path[len("/api/torrents/") : -len(".torrent")])
                    with pf._lock:
                        raw = pf._torrents_by_id.get(key)
                    if raw is None:
                        self._send(404, b"")
                    else:
                        self._send(200, raw, "application/x-bittorrent")
                    return
                if parsed.path.startswith("/api/files/"):
                    root = unquote(parsed.path[len("/api/files/") :])
                    with pf._lock:
                        info = pf._by_root.get(root)
                    if info is None:
                        self._send(404, b'{"error":"not found"}')
                    else:
                        self._send(200, json.dumps(info).encode("utf-8"))
                    return
                self._send(404, b'{"error":"not found"}')

        self._srv = _Server(("127.0.0.1", 0), _H)
        self.port = self._srv.server_address[1]
        self._thr = threading.Thread(target=self._srv.serve_forever, name="fake-pf", daemon=True)
        self._thr.start()
        return self

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._thr is not None:
            self._thr.join(timeout=2.0)
        self._srv = self._thr = None

    def __enter__(self) -> FakePF:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
