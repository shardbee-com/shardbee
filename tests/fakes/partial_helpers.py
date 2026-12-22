"""Shared synthetic builders and loopback BT wire sniffer for M4.5 partial-adoption tests."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shardbee import safety
from shardbee.constants import MANIFEST_SCHEMA, PROFILE_OF_CANONICAL, PROFILE_PF_HYBRID
from shardbee.daemon import DaemonConfig
from shardbee.manifest import build_manifest_event, build_refs_event, make_torrent_file_entry
from shardbee.nostr import KeyPair
from shardbee.pull import hf_repo_cache_dir
from shardbee.store import Store
from shardbee.torrent.of_canonical import build_of_torrent
from shardbee.torrent.profile import build_profile_torrent


def make_safetensors(n_bytes: int, seed: int = 11, *, offset: int = 3) -> bytes:
    data = bytes((i * seed + offset) % 256 for i in range(n_bytes))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(data)], "data_offsets": [0, len(data)]}}
    ).encode("utf-8")
    return struct.pack("<Q", len(hdr)) + hdr + data


def populate_hf_snapshot(
    hf_cache: Path, repo_id: str, commit: str, files: dict[str, bytes]
) -> Path:
    rdir = hf_repo_cache_dir(hf_cache, repo_id)
    bdir, sdir = rdir / "blobs", rdir / "snapshots" / commit
    (rdir / "refs").mkdir(parents=True, exist_ok=True)
    bdir.mkdir(parents=True, exist_ok=True)
    sdir.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        sha = hashlib.sha256(data).hexdigest()
        bf = bdir / sha
        bf.write_bytes(data)
        sf = sdir / rel
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.unlink(missing_ok=True)
        os.symlink(os.path.relpath(bf, sf.parent), sf)
    (rdir / "refs" / "main").write_text(commit, encoding="utf-8")
    return rdir


def build_pf_release(
    kp: KeyPair,
    tmp_path: Path,
    repo: str,
    commit: str,
    files: dict[str, bytes],
    trackers: list[str] | None = None,
    *,
    rename_map: dict[str, str] | None = None,
    include_inline: bool = True,
    make_seed_root: bool = True,
) -> tuple[Any, Any, dict[str, Any], bytes, Path]:
    fmap = rename_map or {p: p for p in files}
    src = tmp_path / f"src_{repo.replace('/', '_')}_{commit[:8]}"
    src.mkdir(parents=True, exist_ok=True)
    for m_path, data in files.items():
        fp = src / fmap[m_path]
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(data)
    built = build_profile_torrent(PROFILE_PF_HYBRID, src, trackers or [], repo=repo)
    tf_entry = make_torrent_file_entry(built.raw)
    if not include_inline:
        tf_entry.pop("inline_b64", None)
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
        "files": [
            {
                "path": p,
                "size": len(files[p]),
                "sha256": hashlib.sha256(files[p]).hexdigest(),
                **({"pieces_root": built.file_roots[fmap[p]]} if len(files[p]) > 0 else {}),
                "role": safety.classify_file_role(p),
            }
            for p in sorted(files)
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf" if rename_map else "own",
                "file_map": fmap,
            }
        ],
        "torrent_file": tf_entry,
        "web_seeds": [],
        "trackers": list(trackers or []),
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body, created_at=100)
    refs_ev = build_refs_event(kp, repo, {"main": commit}, created_at=100)
    seed_root = tmp_path / f"seed_{repo.replace('/', '_')}_{commit[:8]}"
    if make_seed_root:
        (seed_root / built.name).mkdir(parents=True, exist_ok=True)
        for m_path, data in files.items():
            dst = seed_root / built.name / fmap[m_path]
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
    return ev, refs_ev, body, built.raw, seed_root


def build_of_release(
    kp: KeyPair,
    tmp_path: Path,
    repo: str,
    commit: str,
    all_files: dict[str, bytes],
    safe_paths: tuple[str, ...],
) -> tuple[Any, Any, dict[str, Any], Any, Path]:
    src = tmp_path / f"of_{repo.replace('/', '_')}_{commit[:8]}"
    src.mkdir(parents=True, exist_ok=True)
    for rel, raw_b in all_files.items():
        fp = src / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(raw_b)
    built = build_of_torrent(src, [], repo=repo, revision=commit)
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
        "files": [
            {
                "path": p,
                "size": len(all_files[p]),
                "sha256": hashlib.sha256(all_files[p]).hexdigest(),
                "pieces_root": built.file_roots[p],
                "role": safety.classify_file_role(p),
            }
            for p in sorted(safe_paths)
        ],
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_OF_CANONICAL,
                "role": "of",
                "file_map": {p: p for p in safe_paths},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body, created_at=100)
    refs_ev = build_refs_event(kp, repo, {"main": commit}, created_at=100)
    return ev, refs_ev, body, built, src


def register_pf_model(
    store: Store,
    kp: KeyPair,
    tmp_path: Path,
    repo: str,
    commit: str,
    manifest_files: dict[str, bytes],
    *,
    rename_map: dict[str, str] | None = None,
    verified: bool = True,
    store_blob: bool = True,
    include_inline: bool = True,
    trackers: list[str] | None = None,
) -> tuple[Any, dict[str, Any], bytes]:
    ev, refs_ev, body, raw_t, _ = build_pf_release(
        kp,
        tmp_path,
        repo,
        commit,
        manifest_files,
        trackers=trackers,
        rename_map=rename_map,
        include_inline=include_inline,
        make_seed_root=False,
    )
    store.upsert_manifest(ev, body, torrent_verified=verified)
    store.upsert_refs(refs_ev, {"repo": repo, "refs": {"main": commit}})
    if store_blob:
        store.put_torrent_blob(raw_t, body["torrents"][0]["btmh"])
    return ev, body, raw_t


def make_daemon_config(paths: Any, **overrides: Any) -> DaemonConfig:
    kw: dict[str, Any] = {
        "paths": paths,
        "proxy_port": 0,
        "control_port": 0,
        "bt_listen_interfaces": "127.0.0.1:0",
        "hf_upstream": "http://127.0.0.1:9",
        "allow_hf_fallback": False,
        "allow_loopback": True,
        "emit_notice": False,
    }
    kw.update(overrides)
    return DaemonConfig(**kw)


def chmod_tree(root: Path, *, dir_mode: int, file_mode: int) -> None:
    if dir_mode & 0o200:
        for cur, _, files in os.walk(root, topdown=True):
            os.chmod(cur, dir_mode)
            for fname in files:
                fp = Path(cur) / fname
                if not fp.is_symlink():
                    os.chmod(fp, file_mode)
    else:
        for cur, _, files in os.walk(root, topdown=False):
            for fname in files:
                fp = Path(cur) / fname
                if not fp.is_symlink():
                    os.chmod(fp, file_mode)
            os.chmod(cur, dir_mode)


def snapshot_tree_fingerprint(root: Path) -> dict[str, tuple[str, Any]]:
    """Capture exact paths, symlink targets, and blob SHA-256/inodes to prove HF cache trees stay unchanged."""
    out: dict[str, tuple[str, Any]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            out[rel] = ("symlink", os.readlink(p))
        elif p.is_dir():
            out[rel] = ("dir", None)
        elif p.is_file():
            st = p.stat()
            out[rel] = ("file", (st.st_ino, st.st_size, hashlib.sha256(p.read_bytes()).hexdigest()))
    return out


@dataclass
class WireStats:
    client_to_seeder_requests: set[int] = field(default_factory=set)
    seeder_to_client_requests: set[int] = field(default_factory=set)
    seeder_to_client_piece_bytes: int = 0


def start_bidir_bt_sniffer(
    target_port: int,
) -> tuple[int, socket.socket, threading.Event, WireStats]:
    """Loopback TCP relay recording plaintext BT REQUEST (id=6) in BOTH directions and PIECE (id=7) bytes from seeder."""
    stats = WireStats()
    lock = threading.Lock()
    stop_ev = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.2)

    def _pump(src_s: socket.socket, dst_s: socket.socket, *, from_seeder: bool) -> None:
        buf, hs = bytearray(), False
        try:
            while chunk := src_s.recv(4096):
                dst_s.sendall(chunk)
                buf.extend(chunk)
                if not hs:
                    if len(buf) < 68:
                        continue
                    del buf[:68]
                    hs = True
                while len(buf) >= 4:
                    mlen = struct.unpack("!I", buf[:4])[0]
                    if len(buf) < 4 + mlen:
                        break
                    if mlen > 0:
                        mid = buf[4]
                        if mid == 6 and mlen == 13:
                            pidx = struct.unpack("!I", buf[5:9])[0]
                            with lock:
                                if from_seeder:
                                    stats.seeder_to_client_requests.add(pidx)
                                else:
                                    stats.client_to_seeder_requests.add(pidx)
                        elif mid == 7 and mlen > 9 and from_seeder:
                            with lock:
                                stats.seeder_to_client_piece_bytes += mlen - 9
                    del buf[: 4 + mlen]
        except OSError:
            pass
        finally:
            for s in (src_s, dst_s):
                try:
                    s.close()
                except OSError:
                    pass

    def _accept() -> None:
        while not stop_ev.is_set():
            try:
                cs, _ = srv.accept()
                us = socket.create_connection(("127.0.0.1", target_port), timeout=5.0)
            except OSError:
                continue
            threading.Thread(
                target=_pump, args=(cs, us), kwargs={"from_seeder": False}, daemon=True
            ).start()
            threading.Thread(
                target=_pump, args=(us, cs), kwargs={"from_seeder": True}, daemon=True
            ).start()

    threading.Thread(target=_accept, daemon=True).start()
    return srv.getsockname()[1], srv, stop_ev, stats
