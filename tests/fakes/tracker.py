"""Protocol-faithful BEP 3 HTTP tracker on 127.0.0.1:0 with compact peers."""

from __future__ import annotations

import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote_to_bytes, urlsplit

from shardbee.torrent.profile import bencode


def _parse_raw_query_multi(query: str) -> dict[str, list[bytes]]:
    out: dict[str, list[bytes]] = {}
    if not query:
        return out
    for part in query.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k, []).append(unquote_to_bytes(v))
    return out


def _parse_raw_query(query: str) -> dict[str, bytes]:
    return {k: vals[-1] for k, vals in _parse_raw_query_multi(query).items()}


class FakeTracker:
    """In-memory BEP 3 HTTP tracker serving compact IPv4 peers on loopback."""

    def __init__(self, *, interval: int = 2, omit_peerless: bool = True) -> None:
        self.interval = interval
        self.omit_peerless = omit_peerless
        self._lock = threading.Lock()
        # info_hash (20B) -> {(ip, port): is_complete}
        self._swarms: dict[bytes, dict[tuple[str, int], bool]] = {}
        # Optional explicit scrape overrides: info_hash (20B) -> (complete, incomplete, downloaded)
        self._scrape_counts: dict[bytes, tuple[int, int, int]] = {}
        self.announces: list[dict[str, Any]] = []
        self.scrapes: list[list[str]] = []
        self.scrape_headers: list[dict[str, str]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def announce_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/announce"

    @property
    def scrape_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/scrape"

    def set_scrape_counts(
        self, info_hash: bytes, *, complete: int = 0, incomplete: int = 0, downloaded: int = 0
    ) -> None:
        with self._lock:
            self._scrape_counts[info_hash] = (int(complete), int(incomplete), int(downloaded))

    def clear_scrape_counts(self, info_hash: bytes) -> None:
        with self._lock:
            self._scrape_counts.pop(info_hash, None)

    def peers_for(self, info_hash: bytes) -> list[tuple[str, int]]:
        with self._lock:
            return list(self._swarms.get(info_hash, {}).keys())

    def start(self) -> FakeTracker:
        tracker = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                if parsed.path == "/scrape":
                    self._handle_scrape(parsed.query)
                    return
                if parsed.path != "/announce":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                params = _parse_raw_query(parsed.query)
                ih = params.get("info_hash", b"")
                if len(ih) != 20:
                    body = bencode({"failure reason": "invalid info_hash"})
                    self._reply(200, body)
                    return
                port = int(params.get("port", b"0").decode("ascii", "ignore") or 0)
                left = int(params.get("left", b"1").decode("ascii", "ignore") or 1)
                event = params.get("event", b"").decode("ascii", "ignore")
                compact = params.get("compact", b"1") != b"0"
                ip = self.client_address[0]

                with tracker._lock:
                    swarm = tracker._swarms.setdefault(ih, {})
                    if event == "stopped":
                        swarm.pop((ip, port), None)
                    elif port > 0:
                        swarm[(ip, port)] = left == 0
                    complete = sum(1 for done in swarm.values() if done)
                    incomplete = len(swarm) - complete
                    others = [(pip, pport) for (pip, pport) in swarm if (pip, pport) != (ip, port)]
                    tracker.announces.append(
                        {
                            "info_hash": ih.hex(),
                            "ip": ip,
                            "port": port,
                            "left": left,
                            "event": event,
                        }
                    )

                if compact:
                    peers_val: Any = b"".join(
                        socket.inet_aton(pip) + struct.pack("!H", pport) for pip, pport in others
                    )
                else:
                    peers_val = [{"ip": pip, "port": pport} for pip, pport in others]

                body = bencode(
                    {
                        "interval": tracker.interval,
                        "complete": complete,
                        "incomplete": incomplete,
                        "peers": peers_val,
                    }
                )
                self._reply(200, body)

            def _handle_scrape(self, query: str) -> None:
                multi = _parse_raw_query_multi(query)
                req_hashes = multi.get("info_hash", [])
                req_hdrs = {k.lower(): v for k, v in self.headers.items()}
                with tracker._lock:
                    tracker.scrapes.append([ih.hex() for ih in req_hashes])
                    tracker.scrape_headers.append(req_hdrs)
                    keys = (
                        req_hashes
                        if req_hashes
                        else list(dict.fromkeys([*tracker._swarms, *tracker._scrape_counts]))
                    )
                    files: dict[bytes, dict[str, int]] = {}
                    for ih in keys:
                        if len(ih) != 20:
                            continue
                        if ih in tracker._scrape_counts:
                            comp, incomp, dl = tracker._scrape_counts[ih]
                        elif ih in tracker._swarms:
                            swarm = tracker._swarms[ih]
                            comp = sum(1 for done in swarm.values() if done)
                            incomp = len(swarm) - comp
                            dl = comp
                        else:
                            comp = incomp = dl = 0
                        if tracker.omit_peerless and comp == 0 and incomp == 0 and dl == 0:
                            continue
                        files[ih] = {
                            "complete": comp,
                            "downloaded": dl,
                            "incomplete": incomp,
                        }
                self._reply(200, bencode({"files": files}))

            def _reply(self, code: int, body: bytes) -> None:
                self.close_connection = True
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        class _Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = _Server(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="fake-tracker", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> FakeTracker:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
