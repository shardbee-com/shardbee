"""Protocol-faithful Fake Hugging Face origin + separate Fake CDN on loopback.

Implements:
- /{org}/{model}/resolve/{rev}/{path} -> 307/302 redirect to a separate CDN port with Range/206/416
  support and revocable/expiring signed CDN tokens (403)
- /api/models/{org}/{model}[/revision/{rev}] (with ?blobs=true, cardData, gated, private, siblings)
- /api/models/{org}/{model}/refs
- /api/models/{org}/{model}/tree/{rev}[/{path}]
- POST /api/models/{org}/{model}/paths-info/{rev}
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)\Z")


def _parse_range(range_hdr: str, total: int) -> tuple[int, int] | None:
    m = _RANGE_RE.match(range_hdr.strip())
    if not m or total <= 0:
        return None
    start_s, end_s = m.group(1), m.group(2)
    if not start_s and not end_s:
        return None
    if not start_s:
        suffix = int(end_s)
        if suffix <= 0:
            return None
        start, end = max(0, total - suffix), total - 1
    else:
        start = int(start_s)
        end = int(end_s) if end_s else total - 1
    if start >= total or start > end:
        return None
    return start, min(end, total - 1)


def _git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


class _DaemonHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class FakeHF:
    """Two-port fake Hugging Face Hub + signed CDN on 127.0.0.1."""

    def __init__(self, *, redirect_code: int = 307, token_ttl: float = 60.0) -> None:
        self.redirect_code = redirect_code
        self.token_ttl = token_ttl
        self._lock = threading.Lock()
        # (repo, commit, path) -> bytes
        self._files: dict[tuple[str, str, str], bytes] = {}
        # (repo, commit, path) -> bool (True = LFS sha256, False = git blob sha1)
        self._lfs_flags: dict[tuple[str, str, str], bool] = {}
        # repo -> {"refs": {"main": commit, ...}, "tags": {...}, "cardData": {...}, "gated": False, "private": False, "disabled": False}
        self._repos: dict[str, dict[str, Any]] = {}
        # (repo, commit, path) -> custom redirect URL (e.g. for SSRF tests)
        self._override_redirects: dict[tuple[str, str, str], str] = {}
        self._extra_resolve_headers: dict[tuple[str, str, str], dict[str, str]] = {}
        self._dataset_files: dict[tuple[str, str, str], bytes] = {}
        self._dataset_lfs_flags: dict[tuple[str, str, str], bool] = {}
        self._dataset_virtual_sizes: dict[tuple[str, str, str], int | None] = {}
        self._dataset_repos: dict[str, dict[str, Any]] = {}
        self._dataset_override_redirects: dict[tuple[str, str, str], str] = {}
        self._dataset_extra_resolve_headers: dict[tuple[str, str, str], dict[str, str]] = {}
        self._xet_cas: dict[str, str] = {}
        self._tree_page_size: dict[str, int] = {}
        self._valid_tokens: dict[str, tuple[str, str, str, str, float]] = {}
        self.hf_requests: list[dict[str, Any]] = []
        self.cdn_requests: list[dict[str, Any]] = []
        self._hf_server: _DaemonHTTPServer | None = None
        self._cdn_server: _DaemonHTTPServer | None = None
        self._hf_thread: threading.Thread | None = None
        self._cdn_thread: threading.Thread | None = None
        self.hf_port = 0
        self.cdn_port = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.hf_port}"

    @property
    def cdn_url(self) -> str:
        return f"http://127.0.0.1:{self.cdn_port}"

    def configure_repo(
        self,
        repo: str,
        *,
        default_commit: str | None = None,
        refs: dict[str, str] | None = None,
        tags: dict[str, str] | None = None,
        license_name: str | None = None,
        card_data: dict[str, Any] | None = None,
        gated: bool | str = False,
        private: bool = False,
        disabled: bool = False,
    ) -> None:
        with self._lock:
            meta = self._repos.setdefault(
                repo,
                {
                    "refs": {},
                    "tags": {},
                    "cardData": {},
                    "gated": False,
                    "private": False,
                    "disabled": False,
                },
            )
            if default_commit is not None:
                meta["refs"]["main"] = default_commit
            if refs:
                meta["refs"].update(refs)
            if tags:
                meta["tags"].update(tags)
            if card_data is not None:
                meta["cardData"] = dict(card_data)
            if license_name is not None:
                meta["cardData"]["license"] = license_name
            meta["gated"] = gated
            meta["private"] = private
            meta["disabled"] = disabled

    def add_file(
        self, repo: str, commit: str, rel_path: str, content: bytes, *, is_lfs: bool | None = None
    ) -> None:
        with self._lock:
            self._files[(repo, commit, rel_path)] = content
            self._lfs_flags[(repo, commit, rel_path)] = (
                is_lfs
                if is_lfs is not None
                else rel_path.endswith((".safetensors", ".gguf", ".bin", ".pt", ".model"))
            )
            meta = self._repos.setdefault(
                repo,
                {
                    "refs": {},
                    "tags": {},
                    "cardData": {},
                    "gated": False,
                    "private": False,
                    "disabled": False,
                },
            )
            meta["refs"].setdefault("main", commit)

    def set_redirect_override(self, repo: str, commit: str, rel_path: str, location: str) -> None:
        with self._lock:
            self._override_redirects[(repo, commit, rel_path)] = location

    def set_resolve_headers(
        self, repo: str, commit: str, rel_path: str, headers: dict[str, str]
    ) -> None:
        with self._lock:
            self._extra_resolve_headers[(repo, commit, rel_path)] = dict(headers)

    def configure_dataset(
        self,
        repo: str,
        *,
        default_commit: str | None = None,
        refs: dict[str, str] | None = None,
        tags: dict[str, str] | None = None,
        license_name: str | None = None,
        card_data: dict[str, Any] | None = None,
        extra_tags: list[str] | None = None,
        gated: bool | str = False,
        private: bool = False,
        disabled: bool = False,
    ) -> None:
        with self._lock:
            meta = self._dataset_repos.setdefault(
                repo,
                {
                    "refs": {},
                    "tags": {},
                    "cardData": {},
                    "extra_tags": None,
                    "gated": False,
                    "private": False,
                    "disabled": False,
                },
            )
            if default_commit is not None:
                meta["refs"]["main"] = default_commit
            if refs:
                meta["refs"].update(refs)
            if tags:
                meta["tags"].update(tags)
            if card_data is not None:
                meta["cardData"] = dict(card_data)
            if license_name is not None:
                meta["cardData"]["license"] = license_name
            if extra_tags is not None:
                meta["extra_tags"] = list(extra_tags)
            meta["gated"] = gated
            meta["private"] = private
            meta["disabled"] = disabled

    def add_dataset_file(
        self,
        repo: str,
        commit: str,
        rel_path: str,
        content: bytes,
        *,
        is_lfs: bool | None = None,
        virtual_size: int | None = None,
        omit_size: bool = False,
    ) -> None:
        with self._lock:
            self._dataset_files[(repo, commit, rel_path)] = content
            self._dataset_lfs_flags[(repo, commit, rel_path)] = (
                is_lfs
                if is_lfs is not None
                else rel_path.endswith((".parquet", ".arrow", ".ipc", ".feather", ".zip", ".tar"))
            )
            if omit_size:
                self._dataset_virtual_sizes[(repo, commit, rel_path)] = -1
            elif virtual_size is not None:
                self._dataset_virtual_sizes[(repo, commit, rel_path)] = int(virtual_size)
            else:
                self._dataset_virtual_sizes.pop((repo, commit, rel_path), None)
            meta = self._dataset_repos.setdefault(
                repo,
                {
                    "refs": {},
                    "tags": {},
                    "cardData": {},
                    "extra_tags": None,
                    "gated": False,
                    "private": False,
                    "disabled": False,
                },
            )
            meta["refs"].setdefault("main", commit)

    def set_dataset_redirect_override(
        self, repo: str, commit: str, rel_path: str, location: str
    ) -> None:
        with self._lock:
            self._dataset_override_redirects[(repo, commit, rel_path)] = location

    def set_dataset_resolve_headers(
        self, repo: str, commit: str, rel_path: str, headers: dict[str, str]
    ) -> None:
        with self._lock:
            self._dataset_extra_resolve_headers[(repo, commit, rel_path)] = dict(headers)

    def enable_xet_tree(self, repo: str, cas_url: str) -> None:
        with self._lock:
            self._xet_cas[repo] = cas_url

    def set_tree_page_size(self, repo: str, page_size: int) -> None:
        with self._lock:
            self._tree_page_size[repo] = page_size

    def expire_all_tokens(self) -> None:
        """Invalidate all issued CDN tokens so cached URLs return 403 Forbidden."""
        with self._lock:
            self._valid_tokens.clear()

    def _resolve_commit(self, repo: str, rev: str, *, repo_type: str = "model") -> str | None:
        repos = self._dataset_repos if repo_type == "dataset" else self._repos
        files = self._dataset_files if repo_type == "dataset" else self._files
        overrides = (
            self._dataset_override_redirects if repo_type == "dataset" else self._override_redirects
        )
        meta = repos.get(repo)
        if meta is None:
            return None
        if rev in meta["refs"]:
            return meta["refs"][rev]
        if rev in meta["tags"]:
            return meta["tags"][rev]
        if any(r == repo and c == rev for (r, c, _) in files) or any(
            r == repo and c == rev for (r, c, _) in overrides
        ):
            return rev
        return None

    def _repo_files(self, repo: str, commit: str, *, repo_type: str = "model") -> dict[str, bytes]:
        files = self._dataset_files if repo_type == "dataset" else self._files
        return {p: d for (r, c, p), d in files.items() if r == repo and c == commit}

    def start(self) -> FakeHF:
        fake = self

        class _HFHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _handle_api(
                self, method: str, path: str, query: str, *, repo_type: str = "model"
            ) -> None:
                # /api/{models|datasets}/{org}/{name}[/refs|/revision/{rev}|/tree/{rev}[/{sub}]|/paths-info/{rev}]
                prefix = "/api/datasets/" if repo_type == "dataset" else "/api/models/"
                rest = path[len(prefix) :].strip("/")
                parts = [unquote(p) for p in rest.split("/")]
                qs = parse_qs(query)
                repos_map = fake._dataset_repos if repo_type == "dataset" else fake._repos
                lfs_map = fake._dataset_lfs_flags if repo_type == "dataset" else fake._lfs_flags

                with fake._lock:
                    if len(parts) >= 2 and f"{parts[0]}/{parts[1]}" in repos_map:
                        repo, tail = f"{parts[0]}/{parts[1]}", parts[2:]
                    elif len(parts) >= 1 and parts[0] in repos_map:
                        repo, tail = parts[0], parts[1:]
                    else:
                        self._reply_json(
                            404, {"X-Error-Code": "RepoNotFound"}, {"error": "repo not found"}
                        )
                        return
                    meta = repos_map[repo]

                    if tail == ["refs"]:
                        payload = {
                            "branches": [
                                {"name": k, "ref": f"refs/heads/{k}", "targetCommit": v}
                                for k, v in sorted(meta["refs"].items())
                            ],
                            "converts": [],
                            "tags": [
                                {"name": k, "ref": f"refs/tags/{k}", "targetCommit": v}
                                for k, v in sorted(meta["tags"].items())
                            ],
                            "pullRequests": [],
                        }
                        self._reply_json(200, {}, payload)
                        return

                    if not tail or (len(tail) == 2 and tail[0] == "revision"):
                        rev = tail[1] if tail else "main"
                        commit = fake._resolve_commit(repo, rev, repo_type=repo_type)
                        if commit is None:
                            self._reply_json(
                                404,
                                {"X-Error-Code": "RevisionNotFound"},
                                {"error": "rev not found"},
                            )
                            return
                        files = fake._repo_files(repo, commit, repo_type=repo_type)
                        blobs = qs.get("blobs", [""])[0].lower() in ("1", "true")
                        siblings = []
                        for fp, data in sorted(files.items()):
                            item: dict[str, Any] = {"rfilename": fp}
                            if blobs:
                                v_sz = (
                                    fake._dataset_virtual_sizes.get((repo, commit, fp))
                                    if repo_type == "dataset"
                                    else None
                                )
                                omit_sz = v_sz == -1
                                eff_sz = len(data) if (v_sz is None or omit_sz) else v_sz
                                if not omit_sz:
                                    item["size"] = eff_sz
                                item["blobId"] = _git_blob_sha1(data)
                                if lfs_map.get((repo, commit, fp), False):
                                    lfs_obj: dict[str, Any] = {
                                        "sha256": hashlib.sha256(data).hexdigest(),
                                        "pointerSize": 134,
                                    }
                                    if not omit_sz:
                                        lfs_obj["size"] = eff_sz
                                    item["lfs"] = lfs_obj
                            siblings.append(item)
                        lic = meta["cardData"].get("license")
                        if repo_type == "dataset" and meta.get("extra_tags") is not None:
                            tags_out = list(meta["extra_tags"])
                        else:
                            tags_out = [f"license:{lic}"] if isinstance(lic, str) else []
                        payload = {
                            "id": repo,
                            **({"modelId": repo} if repo_type == "model" else {}),
                            "author": parts[0],
                            "sha": commit,
                            "private": meta["private"],
                            "disabled": meta["disabled"],
                            "gated": meta["gated"],
                            "tags": tags_out,
                            "cardData": dict(meta["cardData"]),
                            "siblings": siblings,
                        }
                        self._reply_json(200, {}, payload)
                        return

                    if (
                        len(tail) == 2
                        and tail[0] in ("xet-read-token", "xet-write-token")
                        and (cas := fake._xet_cas.get(repo))
                    ):
                        self._reply_json(
                            200,
                            {
                                "X-Xet-Access-Token": "xet_tok_ok",
                                "X-Xet-Token-Expiration": str(int(time.time()) + 3600),
                                "X-Xet-Cas-Url": cas,
                            },
                            {"accessToken": "xet_tok_ok"},
                        )
                        return

                    if len(tail) >= 2 and tail[0] == "tree":
                        rev, sub = tail[1], "/".join(tail[2:]).strip("/")
                        commit = fake._resolve_commit(repo, rev)
                        if commit is None:
                            self._reply_json(
                                404,
                                {"X-Error-Code": "RevisionNotFound"},
                                {"error": "rev not found"},
                            )
                            return
                        files = fake._repo_files(repo, commit)
                        prefix = f"{sub}/" if sub else ""
                        recursive = qs.get("recursive", [""])[0].lower() in ("1", "true")
                        dirs: set[str] = set()
                        out: list[dict[str, Any]] = []
                        for fp, data in sorted(files.items()):
                            if prefix and not fp.startswith(prefix):
                                continue
                            rel = fp[len(prefix) :]
                            if "/" not in rel or recursive:
                                if "/" in rel:
                                    segs = rel.split("/")
                                    for i in range(1, len(segs)):
                                        dirs.add(f"{prefix}{'/'.join(segs[:i])}")
                                entry: dict[str, Any] = {
                                    "type": "file",
                                    "oid": _git_blob_sha1(data),
                                    "size": len(data),
                                    "path": fp,
                                }
                                if fake._lfs_flags.get((repo, commit, fp), False):
                                    entry["lfs"] = {
                                        "oid": hashlib.sha256(data).hexdigest(),
                                        "size": len(data),
                                        "pointerSize": 134,
                                    }
                                if repo in fake._xet_cas:
                                    entry["xetHash"] = hashlib.sha256(data).hexdigest()
                                out.append(entry)
                            else:
                                dirs.add(f"{prefix}{rel.split('/', 1)[0]}")
                        out = [
                            {
                                "type": "directory",
                                "oid": hashlib.sha1(d.encode()).hexdigest(),
                                "path": d,
                            }
                            for d in sorted(dirs)
                        ] + out
                        hdrs_out: dict[str, str] = {}
                        if (psz := fake._tree_page_size.get(repo)) and psz > 0:
                            off = int(qs.get("cursor", ["0"])[0] or 0)
                            if off + psz < len(out):
                                hdrs_out["Link"] = (
                                    f'<{fake.base_url}{path}?cursor={off + psz}>; rel="next"'
                                )
                            out = out[off : off + psz]
                        self._reply_json(200, hdrs_out, out)
                        return

                    if method == "POST" and len(tail) == 2 and tail[0] == "paths-info":
                        rev = tail[1]
                        commit = fake._resolve_commit(repo, rev)
                        if commit is None:
                            self._reply_json(
                                404,
                                {"X-Error-Code": "RevisionNotFound"},
                                {"error": "rev not found"},
                            )
                            return
                        clen = int(self.headers.get("Content-Length", "0") or 0)
                        raw_body = self.rfile.read(clen) if clen else b""
                        ctype = (self.headers.get("Content-Type") or "").lower()
                        if "json" in ctype:
                            req_paths = json.loads(raw_body.decode("utf-8")).get("paths", [])
                        else:
                            req_paths = parse_qs(raw_body.decode("utf-8")).get("paths", [])
                        files = fake._repo_files(repo, commit)
                        out = []
                        for rp in req_paths:
                            if rp in files:
                                data = files[rp]
                                entry = {
                                    "type": "file",
                                    "oid": _git_blob_sha1(data),
                                    "size": len(data),
                                    "path": rp,
                                }
                                if fake._lfs_flags.get((repo, commit, rp), False):
                                    entry["lfs"] = {
                                        "oid": hashlib.sha256(data).hexdigest(),
                                        "size": len(data),
                                        "pointerSize": 134,
                                    }
                                out.append(entry)
                        self._reply_json(200, {}, out)
                        return

                self._reply_json(404, {"X-Error-Code": "RepoNotFound"}, {"error": "not found"})

            def _handle(self, method: str) -> None:
                parsed = urlsplit(self.path)
                path = parsed.path
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with fake._lock:
                    fake.hf_requests.append({"method": method, "path": path, "headers": hdrs})

                if path == "/api/whoami-v2":
                    self._reply_json(200, {}, {"type": "user", "name": "fake-hf-user"})
                    return
                if path in ("/api/repos/delete", "/api/models/uporg/u-m/commit/main"):
                    clen = int(self.headers.get("Content-Length", "0") or 0)
                    raw_b = self.rfile.read(clen) if clen else b""
                    self._reply_json(200, {}, {"method": method, "len": len(raw_b)})
                    return
                if path.startswith("/api/models/"):
                    self._handle_api(method, path, parsed.query, repo_type="model")
                    return
                if path.startswith("/api/datasets/"):
                    self._handle_api(method, path, parsed.query, repo_type="dataset")
                    return
                if path.startswith("/api/resolve-cache/models/") or path.startswith(
                    "/api/resolve-cache/datasets/"
                ):
                    is_ds_rc = path.startswith("/api/resolve-cache/datasets/")
                    rc_prefix = (
                        "/api/resolve-cache/datasets/" if is_ds_rc else "/api/resolve-cache/models/"
                    )
                    cp = path[len(rc_prefix) :].split("/", 3)
                    files_rc = fake._dataset_files if is_ds_rc else fake._files
                    cdata = (
                        files_rc.get(
                            (f"{unquote(cp[0])}/{unquote(cp[1])}", unquote(cp[2]), unquote(cp[3]))
                        )
                        if len(cp) == 4
                        else None
                    )
                    if cdata is not None:
                        self._reply(
                            200,
                            {
                                "Content-Type": "application/octet-stream",
                                "ETag": f'"{hashlib.sha256(cdata).hexdigest()}"',
                                "X-Repo-Commit": unquote(cp[2]),
                            },
                            cdata,
                        )
                    else:
                        self._reply(404, {}, b"cache miss")
                    return

                parts = [unquote(p) for p in path.lstrip("/").split("/")]
                repo_type = "model"
                if len(parts) >= 6 and parts[0] == "datasets" and parts[3] == "resolve":
                    repo_type = "dataset"
                    repo, rev, rel_path = f"{parts[1]}/{parts[2]}", parts[4], "/".join(parts[5:])
                elif len(parts) >= 5 and parts[2] == "resolve":
                    repo, rev, rel_path = f"{parts[0]}/{parts[1]}", parts[3], "/".join(parts[4:])
                elif len(parts) >= 4 and parts[1] == "resolve":
                    repo, rev, rel_path = parts[0], parts[2], "/".join(parts[3:])
                else:
                    self._reply(404, {"X-Error-Code": "RepoNotFound"}, b"not found")
                    return

                with fake._lock:
                    commit = fake._resolve_commit(repo, rev, repo_type=repo_type) or rev
                    key = (repo, commit, rel_path)
                    overrides = (
                        fake._dataset_override_redirects
                        if repo_type == "dataset"
                        else fake._override_redirects
                    )
                    files_map = fake._dataset_files if repo_type == "dataset" else fake._files
                    extra_hdrs_map = (
                        fake._dataset_extra_resolve_headers
                        if repo_type == "dataset"
                        else fake._extra_resolve_headers
                    )
                    override = overrides.get(key)
                    data = files_map.get(key)
                    if override is not None:
                        loc = override
                    elif data is not None:
                        tok = secrets.token_hex(8)
                        exp = time.time() + fake.token_ttl
                        fake._valid_tokens[tok] = (repo_type, repo, commit, rel_path, exp)
                        loc = f"{fake.cdn_url}/cdn/{tok}/{repo}/{commit}/{rel_path}?exp={int(exp)}"
                    else:
                        loc = None

                if loc is None:
                    self._reply(
                        404,
                        {"X-Error-Code": "EntryNotFound", "X-Repo-Commit": commit},
                        b"entry not found",
                    )
                    return
                resp_hdrs = {"Location": loc}
                if not loc.startswith("/"):
                    resp_hdrs["X-Repo-Commit"] = commit
                    if data is not None:
                        resp_hdrs["X-Linked-Etag"] = f'"{hashlib.sha256(data).hexdigest()}"'
                        resp_hdrs["X-Linked-Size"] = str(len(data))
                if extra := extra_hdrs_map.get(key):
                    resp_hdrs.update(extra)
                self._reply(fake.redirect_code, resp_hdrs, b"")

            def do_GET(self) -> None:
                self._handle("GET")

            def do_HEAD(self) -> None:
                self._handle("HEAD")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

            def _reply_json(self, code: int, headers: dict[str, str], obj: Any) -> None:
                body = json.dumps(obj).encode("utf-8")
                self._reply(code, {**headers, "Content-Type": "application/json"}, body)

            def _reply(self, code: int, headers: dict[str, str], body: bytes) -> None:
                self.close_connection = True
                try:
                    self.send_response(code)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if body and self.command != "HEAD":
                        self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        class _CDNHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                parsed = urlsplit(self.path)
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with fake._lock:
                    fake.cdn_requests.append(
                        {"method": method, "path": parsed.path, "headers": hdrs}
                    )

                parts = parsed.path.lstrip("/").split("/", 2)
                if len(parts) < 3 or parts[0] != "cdn":
                    self._reply(404, {}, b"not found")
                    return
                tok = parts[1]
                qs = parse_qs(parsed.query)
                with fake._lock:
                    meta = fake._valid_tokens.get(tok)
                    if meta is not None:
                        fmap = fake._dataset_files if meta[0] == "dataset" else fake._files
                        data = fmap.get((meta[1], meta[2], meta[3]))
                    else:
                        data = None

                if meta is None or data is None or time.time() > meta[4]:
                    self._reply(403, {}, b"signed URL expired")
                    return
                if "exp" in qs and time.time() > float(qs["exp"][0]):
                    self._reply(403, {}, b"signed URL expired")
                    return

                etag = f'"{hashlib.sha256(data).hexdigest()}"'
                total = len(data)
                range_hdr = self.headers.get("Range")
                if range_hdr:
                    rng = _parse_range(range_hdr, total)
                    if rng is None:
                        self._reply(416, {"Content-Range": f"bytes */{total}"}, b"")
                        return
                    start, end = rng
                    chunk = data[start : end + 1]
                    self._reply(
                        206,
                        {
                            "Content-Type": "application/octet-stream",
                            "Content-Range": f"bytes {start}-{end}/{total}",
                            "Accept-Ranges": "bytes",
                            "ETag": etag,
                        },
                        chunk,
                    )
                    return

                self._reply(
                    200,
                    {
                        "Content-Type": "application/octet-stream",
                        "Accept-Ranges": "bytes",
                        "ETag": etag,
                    },
                    data,
                )

            def do_GET(self) -> None:
                self._handle("GET")

            def do_HEAD(self) -> None:
                self._handle("HEAD")

            def _reply(self, code: int, headers: dict[str, str], body: bytes) -> None:
                self.close_connection = True
                try:
                    self.send_response(code)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if body and self.command != "HEAD":
                        self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self._cdn_server = _DaemonHTTPServer(("127.0.0.1", 0), _CDNHandler)
        self.cdn_port = self._cdn_server.server_address[1]
        self._hf_server = _DaemonHTTPServer(("127.0.0.1", 0), _HFHandler)
        self.hf_port = self._hf_server.server_address[1]

        self._cdn_thread = threading.Thread(
            target=self._cdn_server.serve_forever, name="fake-cdn", daemon=True
        )
        self._hf_thread = threading.Thread(
            target=self._hf_server.serve_forever, name="fake-hf", daemon=True
        )
        self._cdn_thread.start()
        self._hf_thread.start()
        return self

    def stop(self) -> None:
        for srv in (self._hf_server, self._cdn_server):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for thr in (self._hf_thread, self._cdn_thread):
            if thr is not None:
                thr.join(timeout=2.0)
        self._hf_server = self._cdn_server = None
        self._hf_thread = self._cdn_thread = None

    def __enter__(self) -> FakeHF:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
