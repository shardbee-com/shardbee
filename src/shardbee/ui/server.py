"""Local Daemon Web UI session store, security middleware, static allowlist, and API routes (D1-D7)."""

from __future__ import annotations

import hashlib
import hmac
import html
import importlib.resources
import json
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from aiohttp import web

from shardbee.constants import APP_NAME, DEFAULT_HF_TIMEOUT
from shardbee.net import effective_request_port, host_headers_are_loopback
from shardbee.ui.ledger_view import redact_text

if TYPE_CHECKING:
    from shardbee.daemon import Daemon

SESSION_HEADER = "X-ShardBee-Session"
NONCE_TTL_S = 60.0
MAX_PENDING_NONCES = 16
SESSION_IDLE_TTL_S = 12 * 3600.0
SESSION_ABS_TTL_S = 24 * 3600.0
MAX_SESSIONS = 16
MAX_UI_BODY_BYTES = 16 * 1024

UI_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

UI_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": UI_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

_STATIC_ALLOWLIST: dict[str, tuple[str, str]] = {
    "tokens.css": ("tokens.css", "text/css; charset=utf-8"),
    "app.css": ("app.css", "text/css; charset=utf-8"),
    "app.js": ("app.js", "application/javascript; charset=utf-8"),
}

_DUMMY_HASH = hashlib.sha256(b"shardbee-ui-dummy-compare").hexdigest()


@dataclass
class _NonceRecord:
    secret_hash: str
    created_at: float
    expires_at: float


@dataclass
class _SessionRecord:
    created_at: float
    last_seen: float


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


class UISessionStore:
    """In-memory single-use bootstrap nonce and header-session store (zero cookies, D2)."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._nonces: dict[str, _NonceRecord] = {}
        self._sessions: dict[str, _SessionRecord] = {}

    def clear(self) -> None:
        self._nonces.clear()
        self._sessions.clear()

    def _prune_nonces(self, now: float) -> None:
        expired = [nid for nid, rec in self._nonces.items() if now >= rec.expires_at]
        for nid in expired:
            self._nonces.pop(nid, None)

    def _prune_sessions(self, now: float) -> None:
        expired = [
            sh
            for sh, rec in self._sessions.items()
            if (now - rec.last_seen) >= SESSION_IDLE_TTL_S
            or (now - rec.created_at) >= SESSION_ABS_TTL_S
        ]
        for sh in expired:
            self._sessions.pop(sh, None)

    def mint_nonce(self) -> tuple[str, int]:
        """Mint a 256-bit single-use bootstrap nonce stored hashed in memory (max 16 pending)."""
        now = self._clock()
        self._prune_nonces(now)
        while len(self._nonces) >= MAX_PENDING_NONCES:
            oldest = min(self._nonces, key=lambda k: self._nonces[k].created_at)
            self._nonces.pop(oldest, None)
        nid = secrets.token_hex(8)
        secret = secrets.token_hex(32)
        self._nonces[nid] = _NonceRecord(
            secret_hash=_sha256_hex(secret),
            created_at=now,
            expires_at=now + NONCE_TTL_S,
        )
        return f"{nid}.{secret}", int(NONCE_TTL_S)

    def exchange_nonce(self, raw_nonce: Any) -> str | None:
        """Consume a bootstrap nonce in constant time (deleting even on mismatch) and mint a session."""
        now = self._clock()
        if not isinstance(raw_nonce, str) or not raw_nonce or len(raw_nonce) > 256:
            hmac.compare_digest(_DUMMY_HASH, _DUMMY_HASH)
            return None
        nid, sep, secret = raw_nonce.partition(".")
        if not sep or not nid or not secret:
            hmac.compare_digest(_DUMMY_HASH, _DUMMY_HASH)
            return None
        # Always delete the matching nonce record immediately, even on secret mismatch or expiry.
        rec = self._nonces.pop(nid, None)
        self._prune_nonces(now)
        cand_hash = _sha256_hex(secret)
        expected_hash = rec.secret_hash if rec is not None else _DUMMY_HASH
        matched = hmac.compare_digest(expected_hash, cand_hash)
        if rec is None or not matched or now >= rec.expires_at:
            return None

        self._prune_sessions(now)
        while len(self._sessions) >= MAX_SESSIONS:
            oldest = min(self._sessions, key=lambda k: self._sessions[k].created_at)
            self._sessions.pop(oldest, None)
        token = secrets.token_hex(32)
        self._sessions[_sha256_hex(token)] = _SessionRecord(created_at=now, last_seen=now)
        return token

    def validate_session(self, token: Any) -> bool:
        """Validate session header token in constant time and refresh idle TTL."""
        now = self._clock()
        self._prune_sessions(now)
        if not isinstance(token, str) or not token or len(token) > 256:
            hmac.compare_digest(_DUMMY_HASH, _DUMMY_HASH)
            return False
        cand = _sha256_hex(token)
        matched_key: str | None = None
        for stored_hash in list(self._sessions):
            if hmac.compare_digest(stored_hash, cand):
                matched_key = stored_hash
        if matched_key is None:
            return False
        rec = self._sessions[matched_key]
        if (now - rec.last_seen) >= SESSION_IDLE_TTL_S or (
            now - rec.created_at
        ) >= SESSION_ABS_TTL_S:
            self._sessions.pop(matched_key, None)
            return False
        rec.last_seen = now
        return True

    def revoke_session(self, token: Any) -> bool:
        if not isinstance(token, str) or not token or len(token) > 256:
            return False
        cand = _sha256_hex(token)
        matched_key: str | None = None
        for stored_hash in list(self._sessions):
            if hmac.compare_digest(stored_hash, cand):
                matched_key = stored_hash
        if matched_key is not None:
            self._sessions.pop(matched_key, None)
            return True
        return False


def _is_ui_path(path: str) -> bool:
    return path == "/ui" or path.startswith("/ui/")


def _apply_ui_headers(resp: web.StreamResponse, *, is_api: bool) -> web.StreamResponse:
    for k, v in UI_SECURITY_HEADERS.items():
        resp.headers[k] = v
    resp.headers["Cache-Control"] = "no-store" if is_api else "no-cache"
    return resp


async def _read_json_capped(
    req: web.Request, *, max_bytes: int = MAX_UI_BODY_BYTES, allow_empty: bool = False
) -> tuple[dict[str, Any] | None, web.Response | None]:
    buf = bytearray()
    while chunk := await req.content.read(min(4096, max_bytes + 1 - len(buf))):
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None, web.json_response({"error": "request body too large"}, status=413)
    if not buf:
        if allow_empty:
            return {}, None
        return None, web.json_response({"error": "empty JSON body"}, status=400)
    try:
        parsed = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, web.json_response({"error": "invalid JSON"}, status=400)
    if not isinstance(parsed, dict):
        return None, web.json_response({"error": "JSON body must be an object"}, status=400)
    return parsed, None


async def _reject_non_empty_body(req: web.Request, *, max_bytes: int = 4096) -> web.Response | None:
    buf = bytearray()
    while chunk := await req.content.read(min(4096, max_bytes + 1 - len(buf))):
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return web.json_response({"error": "request body too large"}, status=413)
    if bytes(buf).strip():
        return web.json_response({"error": "unexpected request body"}, status=400)
    return None


def _read_static_resource(literal_name: str) -> bytes:
    return importlib.resources.files("shardbee.ui").joinpath("static", literal_name).read_bytes()


def build_control_security_middleware(daemon: Daemon) -> Any:
    """Unified Host/auth/namespace middleware isolating /v1/* (Bearer) from /ui/* (UI session)."""

    @web.middleware
    async def _guard(req: web.Request, handler: Any) -> web.StreamResponse:
        path = req.path
        is_ui = _is_ui_path(path)
        is_ui_api = path.startswith("/ui/api/")

        hosts = req.headers.getall("Host", [])
        exp_port = effective_request_port(daemon.control_port, req.transport)
        if not host_headers_are_loopback(hosts, expected_port=exp_port):
            resp = web.json_response({"error": "forbidden Host header"}, status=403)
            return _apply_ui_headers(resp, is_api=is_ui_api) if is_ui else resp
        host_val = hosts[0]

        if is_ui:
            if not daemon.config.ui_enabled:
                return _apply_ui_headers(
                    web.json_response({"error": "UI disabled"}, status=404),
                    is_api=is_ui_api,
                )
            if is_ui_api:
                expected_origin = f"http://{host_val}"
                origins = req.headers.getall("Origin", [])
                if req.method in ("GET", "HEAD"):
                    if origins and (len(origins) != 1 or origins[0] != expected_origin):
                        return _apply_ui_headers(
                            web.json_response({"error": "forbidden Origin header"}, status=403),
                            is_api=True,
                        )
                else:
                    if len(origins) != 1 or origins[0] != expected_origin:
                        return _apply_ui_headers(
                            web.json_response({"error": "forbidden Origin header"}, status=403),
                            is_api=True,
                        )

                sfs = req.headers.getall("Sec-Fetch-Site", [])
                if sfs and (len(sfs) != 1 or sfs[0] not in ("same-origin", "none")):
                    return _apply_ui_headers(
                        web.json_response({"error": "forbidden Sec-Fetch-Site"}, status=403),
                        is_api=True,
                    )

                is_json_required = req.method == "POST" or (
                    req.method == "DELETE"
                    and path != "/ui/api/session"
                    and not path.endswith("/pin")
                )
                if (
                    is_json_required or (req.method == "DELETE" and req.headers.get("Content-Type"))
                ) and (req.content_type or "").lower() != "application/json":
                    return _apply_ui_headers(
                        web.json_response(
                            {"error": "Content-Type must be application/json"}, status=415
                        ),
                        is_api=True,
                    )

                if not (req.method == "POST" and path == "/ui/api/session"):
                    sess_hdrs = req.headers.getall(SESSION_HEADER, [])
                    if len(sess_hdrs) != 1 or not daemon._ui_sessions.validate_session(
                        sess_hdrs[0]
                    ):
                        return _apply_ui_headers(
                            web.json_response({"error": "unauthorized"}, status=401),
                            is_api=True,
                        )

            try:
                resp = await handler(req)
            except web.HTTPException as exc:
                if is_ui_api:
                    err_resp = web.json_response({"error": exc.reason}, status=exc.status)
                    return _apply_ui_headers(err_resp, is_api=True)
                _apply_ui_headers(exc, is_api=False)
                raise
            except Exception as exc:
                if is_ui_api:
                    secrets_list = (
                        *daemon._runtime_secrets(),
                        str(daemon.paths.adopted_dir),
                        str(daemon.paths.torrents_dir),
                    )
                    err_resp = web.json_response(
                        {
                            "error": redact_text(
                                f"internal server error: {exc}", extra_secrets=secrets_list
                            )
                        },
                        status=500,
                    )
                    return _apply_ui_headers(err_resp, is_api=True)
                raise
            return _apply_ui_headers(resp, is_api=is_ui_api)

        # /v1/* and any non-UI path: strictly Bearer-only (never accepts UI session header).
        auth = req.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(
            auth[7:], daemon.control_token
        ):
            return web.json_response({"error": "unauthorized"}, status=401)
        if path == "/v1/ui/bootstrap" and not daemon.config.ui_enabled:
            return web.json_response({"error": "UI disabled"}, status=404)
        resp = await handler(req)
        if path == "/v1/ui/bootstrap":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    return _guard


def register_ui_routes(app: web.Application, daemon: Daemon) -> None:
    """Register Bearer /v1/ui/bootstrap and session-authenticated /ui/* & /ui/api/* routes."""
    from shardbee.daemon import is_valid_btmh, sanitize_torrent_item_for_ui

    def _error_secrets() -> tuple[str, ...]:
        return (
            *daemon._runtime_secrets(),
            str(daemon.paths.adopted_dir),
            str(daemon.paths.torrents_dir),
        )

    async def _bootstrap(req: web.Request) -> web.Response:
        nonce, expires_in = daemon._ui_sessions.mint_nonce()
        base = (
            daemon.control_url
            if daemon.control_port > 0
            else f"http://{req.headers.get('Host', '')}"
        )
        return web.json_response(
            {
                "nonce": nonce,
                "expires_in": expires_in,
                "url": f"{base}/ui/#n={nonce}",
            },
            headers={"Cache-Control": "no-store"},
        )

    async def _ui_redirect(_req: web.Request) -> web.Response:
        return web.Response(status=302, headers={"Location": "/ui/"})

    async def _ui_index(_req: web.Request) -> web.Response:
        raw_html = _read_static_resource("index.html").decode("utf-8")
        rendered = raw_html.replace("{{APP_NAME}}", html.escape(APP_NAME))
        return web.Response(text=rendered, content_type="text/html", charset="utf-8")

    async def _ui_static(req: web.Request) -> web.Response:
        name = req.match_info.get("name", "")
        entry = _STATIC_ALLOWLIST.get(name)
        if entry is None:
            return web.Response(status=404, text="not found", content_type="text/plain")
        literal_name, ctype = entry
        body = _read_static_resource(literal_name)
        return web.Response(body=body, headers={"Content-Type": ctype})

    async def _ui_static_not_found(_req: web.Request) -> web.Response:
        return web.Response(status=404, text="not found", content_type="text/plain")

    async def _session_create(req: web.Request) -> web.Response:
        data, err = await _read_json_capped(req, max_bytes=4096)
        if err is not None:
            return err
        assert data is not None
        tok = daemon._ui_sessions.exchange_nonce(data.get("nonce"))
        if tok is None:
            return web.json_response({"error": "invalid or expired bootstrap nonce"}, status=401)
        return web.json_response(
            {
                "token": tok,
                "idle_ttl_s": int(SESSION_IDLE_TTL_S),
                "abs_ttl_s": int(SESSION_ABS_TTL_S),
            }
        )

    async def _session_delete(req: web.Request) -> web.Response:
        if (err := await _reject_non_empty_body(req)) is not None:
            return err
        daemon._ui_sessions.revoke_session(req.headers.get(SESSION_HEADER, ""))
        return web.json_response({"ok": True})

    async def _overview(_req: web.Request) -> web.Response:
        c = daemon.config.seeding
        raw_items = daemon._torrent_report_items()
        ui_items = [sanitize_torrent_item_for_ui(it) for it in raw_items]
        active_bounties = len(daemon.store.active_bounty_enrolments(int(time.time())))
        return web.json_response(
            {
                "app_name": APP_NAME,
                "pid": os.getpid(),
                "proxy_url": daemon.proxy_url,
                "bt_port": daemon.engine.listen_port,
                "seed_enabled": c.seed_enabled,
                "hf_timeout": DEFAULT_HF_TIMEOUT,
                "caps": {
                    "max_upload_bps": c.max_upload_bps,
                    "max_storage_bytes": c.max_storage_bytes,
                    "max_active_torrents": c.max_active_torrents,
                    "min_free_bytes": c.min_free_bytes,
                },
                "active_torrents": len(daemon.engine.list_keys()),
                "tracked_torrents": len(ui_items),
                "serving_torrents": sum(1 for it in ui_items if it.get("serving")),
                "managed_bytes": daemon.seeding.total_managed_bytes(),
                "download_rate": sum(int(it.get("download_rate", 0)) for it in ui_items),
                "upload_rate": sum(int(it.get("upload_rate", 0)) for it in ui_items),
                "num_peers": sum(int(it.get("num_peers", 0)) for it in ui_items),
                "active_bounties": active_bounties,
                "torrents": ui_items,
            }
        )

    async def _torrents(_req: web.Request) -> web.Response:
        ui_items = [sanitize_torrent_item_for_ui(it) for it in daemon._torrent_report_items()]
        return web.json_response({"torrents": ui_items})

    async def _torrent_files(req: web.Request) -> web.Response:
        btmh = req.match_info["btmh"]
        if not is_valid_btmh(btmh):
            return web.json_response({"error": "invalid btmh"}, status=400)
        detail = daemon._torrent_files_detail(btmh)
        if detail is None:
            return web.json_response({"error": "torrent not found"}, status=404)
        return web.json_response(detail)

    async def _pin(req: web.Request) -> web.Response:
        btmh = req.match_info["btmh"]
        if req.method == "DELETE":
            if (err := await _reject_non_empty_body(req)) is not None:
                return err
            st_code, payload = await daemon.unpin_torrent_guarded(btmh)
            return web.json_response(payload, status=st_code)
        _, err = await _read_json_capped(req, max_bytes=4096, allow_empty=True)
        if err is not None:
            return err
        st_code, payload = await daemon.pin_torrent_guarded(btmh)
        return web.json_response(payload, status=st_code)

    async def _delete_torrent(req: web.Request) -> web.Response:
        btmh = req.match_info["btmh"]
        if not is_valid_btmh(btmh):
            return web.json_response({"error": "invalid btmh"}, status=400)
        if "delete_files" in req.query:
            return web.json_response({"error": "delete_files is forbidden in UI API"}, status=400)
        data, err = await _read_json_capped(req, max_bytes=4096)
        if err is not None:
            return err
        assert data is not None
        if "delete_files" in data:
            return web.json_response({"error": "delete_files is forbidden in UI API"}, status=400)
        if data.get("confirm") != btmh:
            return web.json_response(
                {"error": "confirmation btmh does not match target"}, status=400
            )
        st_code, payload = await daemon.remove_torrent_guarded(btmh, delete_files=False)
        return web.json_response(payload, status=st_code)

    async def _adopt_default(_req: web.Request) -> web.Response:
        from shardbee.pull import default_hf_cache_dir

        return web.json_response({"hf_cache_dir": str(default_hf_cache_dir())})

    async def _adopt(req: web.Request) -> web.Response:
        data, err = await _read_json_capped(req, max_bytes=MAX_UI_BODY_BYTES)
        if err is not None:
            return err
        assert data is not None
        raw_dir = data.get("hf_cache_dir")
        if raw_dir is None:
            hf_dir: str | None = None
        elif isinstance(raw_dir, str):
            hf_dir = raw_dir.strip() or None
        else:
            return web.json_response({"error": "hf_cache_dir must be a string"}, status=400)
        if "partial" in data and not isinstance(data["partial"], bool):
            return web.json_response({"error": "partial must be a boolean"}, status=400)
        if "pin" in data and not isinstance(data["pin"], bool):
            return web.json_response({"error": "pin must be a boolean"}, status=400)
        partial = bool(data.get("partial", False))
        pin = bool(data.get("pin", False))
        from shardbee.adopt import adopt_hf_cache

        try:
            rep = await adopt_hf_cache(
                hf_dir,
                paths=daemon.paths,
                daemon=daemon,
                pin=pin,
                partial=partial,
            )
        except (ValueError, OSError) as exc:
            return web.json_response(
                {"error": redact_text(str(exc), extra_secrets=_error_secrets())},
                status=400,
            )
        secrets_list = _error_secrets()
        return web.json_response(
            {
                "adopted": [x.to_dict(full=False) for x in rep.adopted],
                "rejected": {
                    k: redact_text(v, extra_secrets=secrets_list) for k, v in rep.rejected.items()
                },
            }
        )

    async def _models(req: web.Request) -> web.Response:
        q = req.query.get("q", "")
        raw_lim = req.query.get("limit")
        limit = 100
        if raw_lim is not None and raw_lim != "":
            try:
                limit = int(raw_lim)
            except ValueError:
                return web.json_response({"error": "limit must be an integer"}, status=400)
            if limit < 1:
                return web.json_response({"error": "limit must be >= 1"}, status=400)
            limit = min(limit, 200)
        return web.json_response({"models": daemon._models_search(q, limit=limit)})

    async def _bounties(_req: web.Request) -> web.Response:
        return web.json_response(await daemon._bounties_view())

    if daemon.config.ui_enabled:
        app.router.add_post("/v1/ui/bootstrap", _bootstrap)
        app.router.add_get("/ui", _ui_redirect)
        app.router.add_get("/ui/", _ui_index)
        app.router.add_get("/ui/static/{name}", _ui_static)
        app.router.add_get("/ui/static/{tail:.+}", _ui_static_not_found)
        app.router.add_post("/ui/api/session", _session_create)
        app.router.add_delete("/ui/api/session", _session_delete)
        app.router.add_get("/ui/api/overview", _overview)
        app.router.add_get("/ui/api/torrents", _torrents)
        app.router.add_get("/ui/api/torrents/{btmh}/files", _torrent_files)
        app.router.add_post("/ui/api/torrents/{btmh}/pin", _pin)
        app.router.add_delete("/ui/api/torrents/{btmh}/pin", _pin)
        app.router.add_delete("/ui/api/torrents/{btmh}", _delete_torrent)
        app.router.add_get("/ui/api/adopt/default", _adopt_default)
        app.router.add_post("/ui/api/adopt", _adopt)
        app.router.add_get("/ui/api/models", _models)
        app.router.add_get("/ui/api/bounties", _bounties)
