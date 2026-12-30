"""Loopback Hugging Face HTTP API proxy backed by ShardBee Index/Store/Engine (D6/D6b)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote

from aiohttp import web

from shardbee import safety
from shardbee.constants import DEFAULT_HF_ENDPOINT, DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT
from shardbee.engine import LibtorrentEngine
from shardbee.index import Index
from shardbee.manifest import (
    ManifestError,
    PinConflictError,
    UnsupportedReleaseKindError,
    is_selected_hf_manifest,
    primary_torrent_entry,
)
from shardbee.names import NameResolver, ResolvedName, ResolutionError
from shardbee.net import (
    effective_request_port,
    format_host_port,
    host_headers_are_loopback,
    is_official_hf_origin,
    open_http_safe,
)
from shardbee.nostr.keys import encode_npub
from shardbee.proxy.stream import RangeReader, VerifiedStreamer
from shardbee.seeding import InsufficientCapacityError, SwapBusyError
from shardbee.store import Store, TofuMismatchError
from shardbee.torrent.profile import TorrentMeta

_HEX40 = re.compile(r"^[0-9a-f]{40}\Z")
_PROXY_MAX_REQUEST_BYTES = 1024 * 1024
_PROXY_FALLBACK_MAX_REQUEST_BYTES = 1024 * 1024 * 1024
_PROXY_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
}
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)

EnsureTorrentFn = Callable[..., Awaitable[tuple[str, TorrentMeta, dict[str, Any]]]]
OnVerifiedFn = Callable[[str, str, str, str, str, str], None]
LeaseFn = Callable[..., contextlib.AbstractContextManager[None]]


@dataclass
class ProxyConfig:
    host: str = DEFAULT_PROXY_HOST
    port: int = DEFAULT_PROXY_PORT
    hf_upstream: str = DEFAULT_HF_ENDPOINT
    allow_hf_fallback: bool = True
    allow_loopback_upstream: bool = False
    enforce_profile_plen: bool = True
    read_timeout: float = 60.0


def _err(status: int, code: str, message: str, *, commit: str | None = None) -> web.Response:
    return web.json_response(
        {"error": message},
        status=status,
        headers={
            "X-Error-Code": code,
            "X-Error-Message": message,
            **({"X-Repo-Commit": commit} if commit is not None else {}),
        },
    )


def _oid(seed: str) -> str:
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()


def _tree_file(mf: dict[str, Any]) -> dict[str, Any]:
    sz, sha = int(mf["size"]), mf["sha256"]
    return {
        "type": "file",
        "oid": _oid(f"blob:{sha}"),
        "size": sz,
        "path": mf["path"],
        "lfs": {"oid": sha, "size": sz, "pointerSize": 134},
    }


def _tree_dir(path: str, commit: str) -> dict[str, Any]:
    return {"type": "directory", "oid": _oid(f"tree:{commit}:{path}"), "path": path}


def _enc_path(path: str) -> str:
    return "/".join(quote(seg, safe="") for seg in path.split("/"))


class HFProxyServer:
    """Drop-in loopback HF_ENDPOINT server implementing D6 routes, D6b streaming, and unbound HF fallback."""

    def __init__(
        self,
        *,
        store: Store,
        index: Index,
        resolver: NameResolver,
        engine: LibtorrentEngine,
        ensure_torrent: EnsureTorrentFn,
        config: ProxyConfig | None = None,
        range_reader: RangeReader | None = None,
        on_file_verified: OnVerifiedFn | None = None,
        lease_fn: LeaseFn | None = None,
        open_read_source: Callable[..., Any] | None = None,
        should_prewarm: Callable[[str], bool] | None = None,
        on_integrity_failure: Callable[[str], Any] | None = None,
    ) -> None:
        self.store, self.index, self.resolver, self.engine = store, index, resolver, engine
        self._ensure_torrent, self.config = ensure_torrent, config or ProxyConfig()
        self._range_reader: RangeReader = range_reader or self._default_read_range
        self._on_file_verified = on_file_verified
        self._lease: LeaseFn = lease_fn or (lambda _k, _enf=True: contextlib.nullcontext())
        self._open_read_source = open_read_source or self._default_open_read_source
        self._should_prewarm = should_prewarm
        self._on_integrity_failure = on_integrity_failure
        self.streamer = VerifiedStreamer(store=store)
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self.port = 0

    @property
    def base_url(self) -> str:
        return f"http://{format_host_port(self.config.host, self.port)}"

    async def _default_read_range(
        self, key: str, torrent_path: str, offset: int, length: int, timeout: float
    ) -> bytes:
        return await self.engine.read_range(key, torrent_path, offset, length, timeout=timeout)

    @contextlib.asynccontextmanager
    async def _default_open_read_source(
        self, pubkey: str, repo: str, body: dict[str, Any], rel_path: str
    ) -> Any:
        btmh = primary_torrent_entry(body)["btmh"]
        with self._lease(btmh):
            key, meta, entry = await self._ensure_torrent(pubkey, repo, body, rel_path)
            t_path = (entry.get("file_map") or {}).get(rel_path, rel_path)
            yield (
                key,
                meta,
                entry,
                self._range_reader,
                lambda next_off: self.engine.prewarm_range(key, t_path, next_off, pieces_ahead=3),
                False,
            )

    def _schedule_prewarm(
        self, pubkey: str, repo: str, body: dict[str, Any], rel_path: str
    ) -> None:
        btmh = primary_torrent_entry(body)["btmh"]
        if self._should_prewarm is not None and not self._should_prewarm(btmh):
            return

        async def _warm() -> None:
            with contextlib.suppress(Exception), self._lease(btmh, False):
                if self._should_prewarm is not None and not self._should_prewarm(btmh):
                    return
                key, _, entry = await self._ensure_torrent(pubkey, repo, body, rel_path)
                self.engine.prewarm_range(
                    key, (entry.get("file_map") or {}).get(rel_path, rel_path)
                )

        task = asyncio.create_task(_warm())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    def _repo_id(self, request: web.Request) -> str:
        ns = request.match_info.get("ns")
        return f"{ns}/{request.match_info['repo']}" if ns else request.match_info["repo"]

    async def _resolve_request(
        self,
        request: web.Request,
        *,
        repo_id: str | None = None,
        rev: str | None = None,
    ) -> tuple[
        str, ResolvedName | None, dict[str, Any] | None, str | None, bool, web.StreamResponse | None
    ]:
        """Shared preamble: resolve name -> HF fallback -> optional revision/manifest lookup."""
        rid = repo_id if repo_id is not None else self._repo_id(request)
        try:
            resolved = await asyncio.to_thread(self.resolver.resolve, rid)
        except TofuMismatchError as exc:
            return (
                rid,
                None,
                None,
                None,
                False,
                _err(403, "RepoNotFound", f"NIP-05 TOFU verification failed: {exc}"),
            )
        except ResolutionError as exc:
            return rid, None, None, None, False, _err(404, "RepoNotFound", str(exc))
        if resolved.source == "hf_fallback":
            if not self.config.allow_hf_fallback:
                return (
                    rid,
                    None,
                    None,
                    None,
                    False,
                    _err(404, "RepoNotFound", f"model not found: {rid}"),
                )
            return rid, None, None, None, False, await self._proxy_hf_fallback(request)
        if rev is None:
            return rid, resolved, None, None, False, None
        assert resolved.pubkey is not None
        pk, repo, is_commit = resolved.pubkey, resolved.repo, bool(_HEX40.match(rev))
        try:
            _, body = await self.index.resolve_revision(pk, repo, rev)
            commit = body["revision"]
            is_mutable = not is_commit or rev != commit
            is_bridge = resolved.trust == "trusted_bridge" or resolved.source in (
                "bridge",
                "trusted_bridge",
            )
            if is_mutable and is_bridge and is_selected_hf_manifest(body):
                msg = (
                    f"{repo}@{rev} resolves to a selected-files mirror ({commit}), not a full "
                    f"Hugging Face repository. Pin revision={commit!r} or run "
                    f"shardbee pull --hf-cache {encode_npub(pk)}/{repo} --revision {commit}"
                )
                return (
                    rid,
                    None,
                    None,
                    None,
                    False,
                    _err(400, "SelectedMirrorRequiresPin", msg, commit=commit),
                )
            return rid, resolved, body, commit, is_mutable, None
        except PinConflictError as exc:
            return rid, None, None, None, False, web.json_response({"error": str(exc)}, status=502)
        except UnsupportedReleaseKindError as exc:
            return (
                rid,
                None,
                None,
                None,
                False,
                _err(400, "UnsupportedReleaseKind", str(exc)),
            )
        except ManifestError:
            pass
        if not self.store.has_repo(pk, repo):
            return (
                rid,
                None,
                None,
                None,
                False,
                _err(404, "RepoNotFound", f"Repository not found: {repo}"),
            )
        return rid, None, None, None, False, _err(404, "RevisionNotFound", f"Invalid rev id: {rev}")

    async def _proxy_hf_fallback(self, request: web.Request) -> web.StreamResponse:
        target = f"{self.config.hf_upstream.rstrip('/')}{request.raw_path}"
        body: bytes | None = None
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            cl_raw = request.headers.get("Content-Length")
            if cl_raw is not None:
                with contextlib.suppress(ValueError):
                    if int(cl_raw) > _PROXY_FALLBACK_MAX_REQUEST_BYTES:
                        return web.json_response(
                            {"error": "request body too large"},
                            status=413,
                            headers=_PROXY_SECURITY_HEADERS,
                        )
            chunks = bytearray()
            async for chunk in request.content.iter_chunked(65536):
                chunks.extend(chunk)
                if len(chunks) > _PROXY_FALLBACK_MAX_REQUEST_BYTES:
                    return web.json_response(
                        {"error": "request body too large"},
                        status=413,
                        headers=_PROXY_SECURITY_HEADERS,
                    )
            body = bytes(chunks)
        allow_hdrs = ("accept", "range", "user-agent", "content-type") + (
            ("authorization",) if is_official_hf_origin(self.config.hf_upstream) else ()
        )
        fwd = {
            "Accept-Encoding": "identity",
            **{k.title(): v for k in allow_hdrs if (v := request.headers.get(k))},
        }
        cm = open_http_safe(
            request.method,
            target,
            headers=fwd,
            body=body,
            timeout=self.config.read_timeout,
            max_redirects=0,
            return_redirects=True,
            allow_loopback=self.config.allow_loopback_upstream,
        )
        try:
            status, hdrs, up_resp, _ = await asyncio.to_thread(cm.__enter__)
        except Exception as exc:
            return web.json_response({"error": f"HF upstream fallback failed: {exc}"}, status=502)
        try:
            strip_xet = "/resolve/" in request.path and "x-xet-hash" in hdrs
            out = {
                k: v
                for k, v in hdrs.items()
                if k not in _HOP_BY_HOP
                and not (strip_xet and (k == "link" or k.startswith("x-xet-")))
            }
            if "content-length" in hdrs:
                out["Content-Length"] = hdrs["content-length"]
            out.update(_PROXY_SECURITY_HEADERS)
            if request.method == "HEAD":
                return web.Response(status=status, headers=out)
            resp = web.StreamResponse(status=status, headers=out)
            await resp.prepare(request)
            while chunk := await asyncio.to_thread(up_resp.read, 65536):
                await resp.write(chunk)
            await resp.write_eof()
            return resp
        finally:
            cm.__exit__(None, None, None)

    async def _handle_model_info(
        self, request: web.Request, *, repo_id: str | None = None
    ) -> web.StreamResponse:
        rid, resolved, body, commit, _, early = await self._resolve_request(
            request, repo_id=repo_id, rev=request.match_info.get("rev", "main")
        )
        if early is not None:
            return early
        assert resolved is not None and body is not None and commit is not None
        blobs = request.query.get("blobs", "").lower() in ("1", "true", "yes")
        siblings = [
            {
                "rfilename": mf["path"],
                "size": int(mf["size"]),
                **(
                    {
                        "blobId": _oid(f"blob:{mf['sha256']}"),
                        "lfs": {
                            "sha256": mf["sha256"],
                            "size": int(mf["size"]),
                            "pointerSize": 134,
                        },
                    }
                    if blobs
                    else {}
                ),
            }
            for mf in body["files"]
        ]
        author = rid.split("/", 1)[0] if "/" in rid else (resolved.pubkey or "")[:12]
        lic = body.get("license", "")
        return web.json_response(
            {
                "id": rid,
                "modelId": rid,
                "author": author,
                "sha": commit,
                "private": False,
                "disabled": False,
                "gated": False,
                "tags": [f"license:{lic.lower()}"] if lic else [],
                "cardData": {"license": lic} if lic else {},
                "siblings": siblings,
            }
        )

    def _is_bound_name(self, name: str) -> bool:
        s0 = name.split("/", 1)[0]
        if "/" in name and (s0.lower().startswith("npub1") or "@" in s0 or "." in s0):
            return True
        return bool(
            self.store.get_alias(name)
            or self.store.get_nip51_alias(name)
            or self.store.find_bridged_by_hf(name)
        )

    async def _handle_refs(self, request: web.Request) -> web.StreamResponse:
        if request.match_info.get("ns") is None:
            single = request.match_info["repo"]
            if not self._is_bound_name(single) and self._is_bound_name(f"{single}/refs"):
                return await self._handle_model_info(request, repo_id=f"{single}/refs")
        rid, resolved, _, _, _, early = await self._resolve_request(request)
        if early is not None:
            return early
        assert resolved is not None and resolved.pubkey is not None
        pk, repo = resolved.pubkey, resolved.repo
        if self.index.relay_pool is not None:
            await self.index.sync_repo(pk, repo)
        if (rt := self.store.get_refs_and_tags(pk, repo)) is None:
            if not self.store.has_repo(pk, repo):
                return _err(404, "RepoNotFound", f"Repository not found: {rid}")
            refs_map, tags_map = {}, {}
        else:
            refs_map, tags_map = rt
        return web.json_response(
            {
                "branches": [
                    {"name": k, "ref": f"refs/heads/{k}", "targetCommit": v}
                    for k, v in sorted(refs_map.items())
                ],
                "converts": [],
                "tags": [
                    {"name": k, "ref": f"refs/tags/{k}", "targetCommit": v}
                    for k, v in sorted(tags_map.items())
                ],
                "pullRequests": [],
            }
        )

    async def _handle_tree(self, request: web.Request) -> web.StreamResponse:
        _, _, body, commit, _, early = await self._resolve_request(
            request, rev=request.match_info["rev"]
        )
        if early is not None:
            return early
        assert body is not None and commit is not None
        sub = request.match_info.get("path", "").strip("/")
        recursive = request.query.get("recursive", "").lower() in ("1", "true", "yes")
        prefix, dirs, items, matched = (f"{sub}/" if sub else ""), set(), [], not sub
        for mf in body["files"]:
            p = mf["path"]
            if prefix and not p.startswith(prefix):
                continue
            matched, rel = True, p[len(prefix) :]
            if "/" not in rel:
                items.append(_tree_file(mf))
            elif recursive:
                parts = rel.split("/")
                dirs.update(f"{prefix}{'/'.join(parts[:i])}" for i in range(1, len(parts)))
                items.append(_tree_file(mf))
            else:
                dirs.add(f"{prefix}{rel.split('/', 1)[0]}")
        if not matched:
            return _err(404, "EntryNotFound", f"Path not found: {sub}", commit=commit)
        return web.json_response(
            [_tree_dir(d, commit) for d in sorted(dirs)] + sorted(items, key=lambda x: x["path"])
        )

    async def _handle_paths_info(self, request: web.Request) -> web.StreamResponse:
        _, _, body, commit, _, early = await self._resolve_request(
            request, rev=request.match_info["rev"]
        )
        if early is not None:
            return early
        assert body is not None and commit is not None
        if "json" in (request.content_type or "").lower():
            raw = await request.json()
            pv = raw.get("paths") if isinstance(raw, dict) else []
            req_paths = [pv] if isinstance(pv, str) else [str(x) for x in (pv or [])]
        else:
            req_paths = [str(x) for x in (await request.post()).getall("paths", [])]
        by_path = {mf["path"]: mf for mf in body["files"]}
        all_dirs = {
            "/".join(p.split("/")[:i]) for p in by_path for i in range(1, len(p.split("/")))
        }
        return web.json_response(
            [
                _tree_file(by_path[n]) if n in by_path else _tree_dir(n, commit)
                for rp in req_paths
                if (n := rp.strip("/")) in by_path or n in all_dirs
            ]
        )

    async def _handle_resolve(self, request: web.Request) -> web.StreamResponse:
        rid, resolved, body, commit, is_mutable, early = await self._resolve_request(
            request, rev=request.match_info["rev"]
        )
        if early is not None:
            return early
        assert (
            resolved is not None
            and body is not None
            and commit is not None
            and resolved.pubkey is not None
        )
        rel_path = unquote(request.match_info["path"]).lstrip("/")
        try:
            safety.classify_file_role(rel_path)
        except safety.SafetyError as exc:
            return _err(404, "EntryNotFound", str(exc), commit=commit)
        if (mf := next((f for f in body["files"] if f["path"] == rel_path), None)) is None:
            return _err(404, "EntryNotFound", f"File not found: {rel_path}", commit=commit)

        size, sha256, etag = int(mf["size"]), mf["sha256"], f'"{mf["sha256"]}"'
        if request.method == "HEAD":
            self._schedule_prewarm(resolved.pubkey, resolved.repo, body, rel_path)
        if is_mutable:
            return web.Response(
                status=307,
                headers={
                    "Location": f"/{_enc_path(rid)}/resolve/{commit}/{_enc_path(rel_path)}",
                    "X-Repo-Commit": commit,
                    "X-Linked-Etag": etag,
                    "X-Linked-Size": str(size),
                    "ETag": etag,
                    "Accept-Ranges": "bytes",
                },
            )
        if request.method == "HEAD":
            return web.Response(
                status=200,
                headers={
                    "X-Repo-Commit": commit,
                    "ETag": etag,
                    "Content-Length": str(size),
                    "Accept-Ranges": "bytes",
                    "Content-Type": "application/octet-stream",
                },
            )
        try:
            async with self._open_read_source(resolved.pubkey, resolved.repo, body, rel_path) as (
                key,
                meta,
                entry,
                reader,
                prewarm_fn,
                is_transient,
            ):
                t_path = (entry.get("file_map") or {}).get(rel_path, rel_path)

                def _on_verified_src() -> None:
                    if not is_transient:
                        self.store.mark_file_verified(
                            resolved.pubkey or "", resolved.repo, commit, rel_path, sha256, key
                        )
                    if self._on_file_verified is not None:
                        self._on_file_verified(
                            resolved.pubkey or "", resolved.repo, commit, rel_path, sha256, key
                        )

                on_fail = (
                    (lambda: self._on_integrity_failure(key))
                    if (not is_transient and self._on_integrity_failure is not None)
                    else None
                )
                return await self.streamer.stream_file(
                    request,
                    reader=reader,
                    key=key,
                    torrent_path=t_path,
                    rel_path=rel_path,
                    file_size=size,
                    expected_sha256=sha256,
                    commit=commit,
                    meta=meta,
                    range_hdr=request.headers.get("Range"),
                    timeout=self.config.read_timeout,
                    on_verified=_on_verified_src,
                    on_integrity_failure=on_fail,
                    record_failure=not is_transient,
                    prewarm_fn=prewarm_fn,
                )
        except InsufficientCapacityError as exc:
            return web.json_response({"error": str(exc)}, status=507)
        except SwapBusyError as exc:
            return web.json_response({"error": str(exc)}, status=503, headers={"Retry-After": "1"})
        except Exception as exc:
            return web.json_response(
                {"error": f"failed to load verified torrent: {exc}"}, status=502
            )

    def _is_bound_path(self, path: str) -> bool:
        segs = [unquote(s) for s in path.strip("/").split("/") if s]
        head = (
            segs[3:]
            if segs[:3] == ["api", "resolve-cache", "models"]
            else (segs[2:] if segs[:2] == ["api", "models"] else segs)
        )
        if not head:
            return False
        s0 = head[0]
        if s0.lower().startswith("npub1") or "@" in s0 or "." in s0:
            return True
        cands = (s0, f"{s0}/{head[1]}") if len(head) >= 2 else (s0,)
        return any(
            self.store.get_alias(c)
            or self.store.get_nip51_alias(c)
            or self.store.find_bridged_by_hf(c)
            for c in cands
        )

    async def _handle_fallback(self, request: web.Request) -> web.StreamResponse:
        if not self.config.allow_hf_fallback or self._is_bound_path(request.path):
            return _err(404, "RepoNotFound", f"not found: {request.path}")
        return await self._proxy_hf_fallback(request)

    def build_app(self) -> web.Application:
        @web.middleware
        async def _host_guard(req: web.Request, handler: Any) -> web.StreamResponse:
            exp_port = effective_request_port(self.port or self.config.port, req.transport)
            if not host_headers_are_loopback(
                req.headers.getall("Host", []), expected_port=exp_port
            ):
                return web.json_response(
                    {
                        "error": (
                            f"forbidden Host header (expected loopback port {exp_port}; "
                            "if using a remapped port, connect to the daemon's real port)"
                        )
                    },
                    status=403,
                    headers=_PROXY_SECURITY_HEADERS,
                )
            if req.headers.getall("Origin", []) or req.headers.getall("Sec-Fetch-Site", []):
                return web.json_response(
                    {"error": "forbidden browser cross-origin request"},
                    status=403,
                    headers=_PROXY_SECURITY_HEADERS,
                )
            try:
                resp = await handler(req)
            except web.HTTPException as exc:
                for k, v in _PROXY_SECURITY_HEADERS.items():
                    exc.headers[k] = v
                raise
            if not resp.prepared:
                for k, v in _PROXY_SECURITY_HEADERS.items():
                    resp.headers[k] = v
            return resp

        app = web.Application(middlewares=[_host_guard], client_max_size=_PROXY_MAX_REQUEST_BYTES)
        r = app.router
        for pfx in ("/api/models/{ns}/{repo}", "/api/models/{repo}"):
            r.add_get(f"{pfx}/refs", self._handle_refs)
            r.add_get(f"{pfx}/revision/{{rev}}", self._handle_model_info)
            r.add_get(f"{pfx}/tree/{{rev}}/{{path:.+}}", self._handle_tree)
            r.add_get(f"{pfx}/tree/{{rev}}", self._handle_tree)
            r.add_post(f"{pfx}/paths-info/{{rev}}", self._handle_paths_info)
        r.add_get("/api/models/{ns}/{repo}", self._handle_model_info)
        r.add_get("/api/models/{repo}", self._handle_model_info)
        for pfx in ("/{ns}/{repo}", "/{repo}"):
            for m in ("GET", "HEAD"):
                r.add_route(m, f"{pfx}/resolve/{{rev}}/{{path:.+}}", self._handle_resolve)
        r.add_route("*", "/{tail:.*}", self._handle_fallback)
        return app

    async def start(self) -> HFProxyServer:
        self._runner = web.AppRunner(self.build_app())
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, self.config.host, self.config.port)
        await self._site.start()
        self.port = self._site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        return self

    async def stop(self) -> None:
        for t in list(self._bg_tasks):
            t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
        self._bg_tasks.clear()
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = self._site = None

    async def __aenter__(self) -> HFProxyServer:
        return await self.start()

    async def __aexit__(self, *exc: Any) -> None:
        await self.stop()
