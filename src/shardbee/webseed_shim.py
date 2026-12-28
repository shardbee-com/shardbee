"""Loopback BEP 19 web-seed shim for HF repos: streaming proxy, redirect cache, host-scoped HF_TOKEN, SSRF guard (D7/F5/F13)."""

from __future__ import annotations

import hmac
import http.client
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from shardbee import safety
from shardbee.constants import APP_NAME
from shardbee.manifest import is_external, manifest_asset_type, primary_torrent_entry
from shardbee.net import open_http_safe
from shardbee.torrent.profile import profile_torrent_name

_SAFE_SEG, _SAFE_TNAME_SEG, _MAX_AGE_RE = (
    re.compile(r"^[A-Za-z0-9._-]+\Z"),
    re.compile(r"^[A-Za-z0-9._@-]+\Z"),
    re.compile(r"max-age=(\d+)", re.I | re.A),
)
_RANGE_RE = re.compile(r"^bytes=(?:(\d+)-(\d*)|-(\d+))\Z", re.A)
_CRANGE_RE = re.compile(r"^bytes (\d+)-(\d+)/(\d+|\*)\Z", re.A)
_CHUNK = 65536


@dataclass
class _CachedRedirect:
    url: str
    expires_at: float


def _origin_key(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    s = p.scheme.lower()
    return s, (p.hostname or "").lower(), p.port or (443 if s == "https" else 80)


def _extract_expiry(
    target_url: str, headers: dict[str, str], default_ttl: float, now: float
) -> float:
    qs = parse_qs(urlsplit(target_url).query)
    for k, rel in (("exp", False), ("Expires", False), ("X-Amz-Expires", True)):
        if k in qs:
            try:
                v = float(qs[k][0])
                if rel:
                    return now + max(1.0, v - 2.0)
                if v > now:
                    return max(now, v - 1.0)
            except ValueError:
                pass
    if m := _MAX_AGE_RE.search(headers.get("cache-control", "")):
        return now + max(1.0, int(m.group(1)) - 2.0)
    if exp_hdr := headers.get("expires"):
        try:
            return max(now, parsedate_to_datetime(exp_hdr).timestamp() - 1.0)
        except Exception:
            pass
    return now + default_ttl


class WebSeedShim:
    """Loopback streaming HTTP server translating /ws/<org>/<model>/<commit>/<tname>/<path> to HF resolve URLs."""

    def __init__(
        self,
        *,
        hf_base: str = "https://huggingface.co",
        hf_token: str | None = None,
        default_ttl: float = 300.0,
        timeout: float = 15.0,
        allow_loopback: bool = False,
        resolver: Callable[[str, int], Iterable[str]] | None = None,
        secret: str | None = None,
        restrict_registered: bool = False,
    ) -> None:
        self.hf_base, self._hf_origin, self._hf_token = (
            hf_base.rstrip("/"),
            _origin_key(hf_base),
            hf_token,
        )
        self.default_ttl, self.timeout, self.allow_loopback, self._resolver = (
            default_ttl,
            timeout,
            allow_loopback,
            resolver,
        )
        self._secret, self._restrict_registered = secret or "", restrict_registered
        self._allowed_paths: set[tuple[str, str, str, str, str, str]] = set()
        self._registered_names: dict[tuple[str, str, str, str], set[str]] = {}
        self._lock, self._cache = threading.Lock(), {}
        self.cache_hits = self.cache_misses = self.expiry_refreshes = self.port = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url_prefix(self) -> str:
        if not self.port:
            raise RuntimeError("WebSeedShim not started")
        return (
            f"http://127.0.0.1:{self.port}/{self._secret}/ws/"
            if self._secret
            else f"http://127.0.0.1:{self.port}/ws/"
        )

    def seed_url(self, org: str, model: str, commit: str, *, asset_type: str = "model") -> str:
        prefix = "~datasets/" if asset_type == "dataset" else ""
        return f"{self.url_prefix}{prefix}{org}/{model}/{commit}/"

    def seed_url_for_manifest(
        self,
        body: dict[str, Any],
        torrent_entry: dict[str, Any] | None = None,
        *,
        torrent_name: str | None = None,
    ) -> str | None:
        """Return loopback HF shim URL for bridged own/identity-mapped external; else None."""
        hf = body.get("hf_origin")
        if (
            not isinstance(hf, dict)
            or not isinstance(hf.get("repo"), str)
            or not isinstance(hf.get("commit"), str)
        ):
            return None
        segs = safety.validate_rel_path(hf["repo"])
        if len(segs) != 2:
            return None
        entry = torrent_entry or primary_torrent_entry(body)
        if is_external(entry):
            fmap = entry.get("file_map")
            if not isinstance(fmap, dict) or not fmap or any(k != v for k, v in fmap.items()):
                return None
        asset_type = manifest_asset_type(body)
        org, model, commit = segs[0], segs[1], hf["commit"]
        if torrent_name is not None:
            tname = torrent_name
        elif isinstance(prof := entry.get("profile"), str):
            tname = profile_torrent_name(prof, repo=hf["repo"], revision=commit)
        else:
            tname = model
        with self._lock:
            self._registered_names.setdefault((asset_type, org, model, commit), set()).add(tname)
            if self._restrict_registered:
                for mf in body.get("files") or []:
                    if isinstance(p := mf.get("path"), str):
                        self._allowed_paths.add((asset_type, org, model, commit, tname, p))
        return self.seed_url(org, model, commit, asset_type=asset_type)

    def _headers_for(
        self, url: str, range_hdr: str | None, *, allow_token: bool = True
    ) -> dict[str, str]:
        hdrs = {"Accept-Encoding": "identity", "Connection": "close"}
        if range_hdr:
            hdrs["Range"] = range_hdr
        if allow_token and self._hf_token and _origin_key(url) == self._hf_origin:
            hdrs["Authorization"] = f"Bearer {self._hf_token}"
        return hdrs

    @staticmethod
    def _write_small(handler: BaseHTTPRequestHandler, status: int, body: bytes) -> None:
        handler.close_connection = True
        try:
            handler.send_response(status)
            handler.send_header("Content-Length", str(len(body)))
            handler.send_header("Connection", "close")
            handler.end_headers()
            if handler.command != "HEAD" and body:
                handler.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _stream_response(
        self,
        handler: BaseHTTPRequestHandler,
        method: str,
        status: int,
        up: dict[str, str],
        resp: http.client.HTTPResponse,
        range_hdr: str | None,
    ) -> None:
        m = _RANGE_RE.match(range_hdr.strip()) if range_hdr else None
        r_start = int(m.group(1)) if (m and m.group(1) is not None) else None
        r_end = int(m.group(2)) if (m and m.group(2)) else None
        r_suf = int(m.group(3)) if (m and m.group(3) is not None) else None
        valid_req = (r_suf is not None and r_suf > 0) or (
            r_start is not None and (r_end is None or r_end >= r_start)
        )
        req_len = (
            (r_end - r_start + 1)
            if (r_start is not None and r_end is not None and r_end >= r_start)
            else None
        )
        raw_cl = up.get("content-length", "").strip()
        up_clen = int(raw_cl) if (raw_cl.isascii() and raw_cl.isdigit()) else None
        if status == 206:
            cr = _CRANGE_RE.match(up.get("content-range", "").strip())
            if not valid_req or cr is None:
                return self._write_small(
                    handler, 502, b"upstream 206 Content-Range missing or unexpected"
                )
            cs, ce, ct = (
                int(cr.group(1)),
                int(cr.group(2)),
                (None if cr.group(3) == "*" else int(cr.group(3))),
            )
            cr_len = ce - cs + 1
            bad_rng = (
                (ct is None or cs != max(0, ct - r_suf) or ce != ct - 1)
                if r_suf is not None
                else (cs != r_start or (ct is not None and ce != ct - 1))
                if r_end is None
                else (cs != r_start or ce > r_end or (ct is not None and ce != min(r_end, ct - 1)))
            )
            if (
                cs > ce
                or (ct is not None and ce >= ct)
                or (up_clen is not None and up_clen != cr_len)
                or bad_rng
            ):
                return self._write_small(handler, 502, b"upstream Content-Range mismatch")
            up_clen = cr_len
        elif req_len is not None and status == 200 and (up_clen is None or up_clen > req_len):
            return self._write_small(handler, 502, b"upstream Range/length mismatch")
        handler.close_connection = True
        try:
            handler.send_response(status)
            for k in ("content-type", "content-range", "accept-ranges", "etag"):
                if k in up:
                    handler.send_header(k.title(), up[k])
            if up_clen is not None:
                handler.send_header("Content-Length", str(up_clen))
            handler.send_header("Connection", "close")
            handler.end_headers()
            if method == "HEAD":
                return
            rem = up_clen if up_clen is not None else req_len
            while (to_read := _CHUNK if rem is None else min(_CHUNK, rem)) > 0 and (
                chunk := resp.read(to_read)
            ):
                handler.wfile.write(chunk)
                if rem is not None:
                    rem -= len(chunk)
        except (OSError, http.client.HTTPException, TimeoutError):
            # G15: headers already sent; close downstream without retrying or writing a second response.
            handler.close_connection = True

    def _proxy_file(
        self,
        handler: BaseHTTPRequestHandler,
        method: str,
        org: str,
        model: str,
        commit: str,
        tname: str,
        rel_path: str,
        range_hdr: str | None,
        *,
        asset_type: str = "model",
    ) -> None:
        if (
            any(s in (".", "..") or not _SAFE_SEG.match(s) for s in (org, model, commit))
            or tname in (".", "..")
            or not _SAFE_TNAME_SEG.match(tname)
        ):
            return self._write_small(handler, 400, b"invalid path segment")
        is_ds = asset_type == "dataset"
        try:
            if is_ds:
                safety.classify_dataset_file_role(rel_path)
            else:
                safety.classify_file_role(rel_path)
        except safety.SafetyError as exc:
            return self._write_small(handler, 403, str(exc).encode("utf-8"))

        allow_token = not is_ds
        key, now = (asset_type, org, model, commit, rel_path), time.time()
        with self._lock:
            cached = self._cache.get(key)
            if cached and cached.expires_at <= now:
                self._cache.pop(key, None)
                cached = None

        if cached is not None:
            try:
                with open_http_safe(
                    method,
                    cached.url,
                    header_factory=lambda u: self._headers_for(
                        u, range_hdr, allow_token=allow_token
                    ),
                    timeout=self.timeout,
                    max_redirects=0,
                    allow_loopback=self.allow_loopback,
                    resolver=self._resolver,
                ) as (status, hdrs, resp, _):
                    if status not in (401, 403, 410):
                        with self._lock:
                            self.cache_hits += 1
                        return self._stream_response(handler, method, status, hdrs, resp, range_hdr)
            except (OSError, http.client.HTTPException, safety.SSRFError):
                pass
            with self._lock:
                self._cache.pop(key, None)
                self.expiry_refreshes += 1

        with self._lock:
            self.cache_misses += 1
        quoted_rel = "/".join(quote(s, safe="") for s in rel_path.split("/"))
        up_prefix = "datasets/" if is_ds else ""
        origin = f"{self.hf_base}/{up_prefix}{org}/{model}/resolve/{commit}/{quoted_rel}"
        redirects: list[tuple[str, dict[str, str]]] = []
        try:
            with open_http_safe(
                method,
                origin,
                header_factory=lambda u: self._headers_for(u, range_hdr, allow_token=allow_token),
                timeout=self.timeout,
                max_redirects=5,
                allow_loopback=self.allow_loopback,
                resolver=self._resolver,
                redirects_out=redirects,
            ) as (status, hdrs, resp, final_url):
                if redirects and status in (200, 206):
                    with self._lock:
                        self._cache[key] = _CachedRedirect(
                            final_url,
                            _extract_expiry(
                                redirects[-1][0], redirects[-1][1], self.default_ttl, time.time()
                            ),
                        )
                self._stream_response(handler, method, status, hdrs, resp, range_hdr)
        except Exception as exc:
            self._write_small(handler, 502, str(exc).encode("utf-8"))

    def start(self) -> WebSeedShim:
        shim = self

        class _H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                if (self.headers.get("Host") or "").lower() != f"127.0.0.1:{shim.port}":
                    return shim._write_small(self, 403, b"forbidden Host header")
                raw = urlsplit(self.path).path
                if shim._secret:
                    segs = raw.lstrip("/").split("/", 2)
                    if (
                        len(segs) < 3
                        or segs[1] != "ws"
                        or not hmac.compare_digest(segs[0], shim._secret)
                    ):
                        return shim._write_small(self, 403, b"forbidden")
                    rest = segs[2]
                else:
                    if not raw.startswith("/ws/"):
                        return shim._write_small(self, 404, b"not found")
                    rest = raw[4:]
                if rest.startswith("~datasets/"):
                    asset_type, rest_after = "dataset", rest[len("~datasets/") :]
                else:
                    asset_type, rest_after = "model", rest
                parts = rest_after.split("/", 4)
                if len(parts) < 5 or not parts[4]:
                    return shim._write_small(self, 400, b"bad /ws/ path")
                org, model, commit, tname, rel_path = (unquote(p) for p in parts)
                with shim._lock:
                    if shim._restrict_registered:
                        allowed = (
                            asset_type,
                            org,
                            model,
                            commit,
                            tname,
                            rel_path,
                        ) in shim._allowed_paths
                    else:
                        reg_names = shim._registered_names.get((asset_type, org, model, commit))
                        allowed = reg_names is None or tname in reg_names
                if not allowed:
                    return shim._write_small(self, 403, b"unregistered manifest path")
                shim._proxy_file(
                    self,
                    method,
                    org,
                    model,
                    commit,
                    tname,
                    rel_path,
                    self.headers.get("Range"),
                    asset_type=asset_type,
                )

            def do_GET(self) -> None:
                self._handle("GET")

            def do_HEAD(self) -> None:
                self._handle("HEAD")

        class _S(ThreadingHTTPServer):
            daemon_threads = allow_reuse_address = True

        self._server = _S(("127.0.0.1", 0), _H)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, name=f"{APP_NAME}-ws-shim", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._server, self._thread = None, None

    def __enter__(self) -> WebSeedShim:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
