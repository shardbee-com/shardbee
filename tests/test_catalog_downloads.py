"""M8 Step 2-3 tests: Magnet URI builder and /api/v1/models/{npub}/{repo}/release.torrent verification."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from aiohttp import test_utils

from shardbee import safety
from shardbee.catalog.demo import DEMO_BASE_TS, _make_json, _make_safetensors, demo_keypair
from shardbee.catalog.downloads import (
    MAX_MAGNET_URI_LEN,
    build_magnet_uri,
    safe_torrent_filename,
    validate_downloadable_torrent,
)
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CATALOG_SECURITY_HEADERS, CatalogServer
from shardbee.constants import (
    INLINE_TORRENT_MAX_BYTES,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
    PROFILE_PF_HYBRID,
)
from shardbee.manifest import (
    build_manifest_event,
    build_refs_event,
    derive_native_revision,
    make_torrent_file_entry,
)
from shardbee.torrent.profile import (
    bdecode,
    bencode,
    finalize_hybrid_torrent,
    hash_sources_once,
    piece_length,
)
from tests.test_catalog_ingest import _make_manifest


def _build_custom_torrent_and_manifest(
    kp: Any,
    *,
    repo: str = "acme/test-m",
    role: str = "own",
    hf_origin: dict[str, str] | None = None,
    trackers: list[str] | None = None,
    web_seeds: list[str] | None = None,
    extra_top_keys: dict[bytes, Any] | None = None,
    created_at: int = DEMO_BASE_TS,
    inline: bool = True,
) -> tuple[Any, dict[str, Any], bytes]:
    files_map = {
        "config.json": _make_json({"ok": True, "repo": repo}),
        "model.safetensors": _make_safetensors(f"dl-{repo}-{role}"),
    }
    rel_paths = sorted(files_map)
    hashed = hash_sources_once(
        [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths],
        piece_length(sum(len(b) for b in files_map.values())),
        compute_sums=True,
    )
    f_entries = [
        {
            "path": p,
            "size": hashed.file_sizes[p],
            "sha256": hashed.file_hashes[p],
            "role": safety.classify_file_role(p),
            "pieces_root": hashed.file_roots[p].hex(),
        }
        for p in rel_paths
    ]
    draft: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "files": f_entries,
        "license": "Apache-2.0",
        "ext": {},
    }
    if hf_origin is not None:
        rev = hf_origin["commit"]
        profile = PROFILE_PF_HYBRID
        t_name = repo.split("/")[-1]
    else:
        rev = derive_native_revision(draft)
        profile = PROFILE_NATIVE
        t_name = rev
    raw_t, _, btih, btmh = finalize_hybrid_torrent(
        t_name, hashed, list(trackers or []), web_seeds=web_seeds
    )
    if extra_top_keys:
        doc = bdecode(raw_t)
        doc.update(extra_top_keys)
        raw_t = bencode(doc)
    tf = make_torrent_file_entry(raw_t)
    if not inline:
        tf.pop("inline_b64", None)
    body = {
        **draft,
        "revision": rev,
        **({"hf_origin": hf_origin} if hf_origin is not None else {}),
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": profile,
                "role": role,
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": tf,
        "web_seeds": list(web_seeds or []),
        "trackers": list(trackers or []),
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body, raw_t


def test_build_magnet_uri_hybrid_escaping_and_bounds() -> None:
    btih = "a" * 40
    btmh = "b" * 64
    uri = build_magnet_uri(
        btih,
        btmh,
        "org/Modél & Weights",
        [
            "wss://tracker.ws.example/ws",
            "https://tracker.https.example/announce",
            "udp://tracker.udp.example:6969/announce",
            "udp://tracker.udp.example:6969/announce",  # duplicate
            "https://openface.co/announce",  # blocked
            "http://127.0.0.1:6969/announce",  # loopback blocked
            "http://10.0.0.5:6969/announce",  # private blocked
            "http://localhost:6969/announce",  # localhost blocked
            "https://user:pass@tracker.example/announce",  # creds blocked
            "ftp://tracker.example/announce",  # bad scheme
            "https://tracker.example/announce#frag",  # fragment blocked
        ],
    )
    assert uri is not None
    assert uri.isascii()
    assert len(uri) <= MAX_MAGNET_URI_LEN
    # btih MUST appear before btmh; single 1220 prefix; zero ws=
    assert uri.startswith(f"magnet:?xt=urn:btih:{btih}&xt=urn:btmh:1220{btmh}&dn=")
    assert "12201220" not in uri
    assert "&ws=" not in uri
    assert "openface.co" not in uri.lower()
    qs = parse_qs(urlsplit(uri).query)
    assert qs["dn"] == ["org/Modél & Weights"]
    # Preferred scheme order: udp -> https -> wss
    assert qs["tr"] == [
        "udp://tracker.udp.example:6969/announce",
        "https://tracker.https.example/announce",
        "wss://tracker.ws.example/ws",
    ]

    # Long display names truncate cleanly to <= 96 UTF-8 bytes & max 8 trackers <= 2048 bytes
    long_uri = build_magnet_uri(
        btih,
        btmh,
        "é" * 100,
        [f"udp://t{i}.example:6969/announce?k={'x' * 120}" for i in range(12)],
    )
    assert long_uri is not None and len(long_uri) <= MAX_MAGNET_URI_LEN and long_uri.isascii()
    long_qs = parse_qs(urlsplit(long_uri).query)
    assert len(long_qs["dn"][0].encode("utf-8")) <= 96
    assert len(long_qs["tr"]) <= 8

    # Invalid hashes return None
    assert build_magnet_uri("bad", btmh, "m") is None
    assert build_magnet_uri(btih, "bad", "m") is None

    # Safe ASCII attachment filename
    fn = safe_torrent_filename("org/My Model! (v2)", "abcdef1234567890" + "0" * 24)
    assert fn == "org-My-Model-v2-abcdef12.torrent"
    assert fn.isascii() and "/" not in fn and '"' not in fn


def test_release_torrent_endpoint_verification_wrapper_rules_and_head() -> None:
    kp = demo_keypair("dl-test-pub")
    now = DEMO_BASE_TS + 1000

    # 1. Valid native release with public https web seed + public trackers
    ev_own, b_own, raw_own = _build_custom_torrent_and_manifest(
        kp,
        repo="nested/sub/native-model",
        role="own",
        trackers=["udp://tracker.ok.example:6969/announce"],
        web_seeds=["https://cdn.ok.example/models/"],
        created_at=now,
    )
    # 2. External pf release with url-list -> MUST be rejected (404) on /release.torrent!
    ev_pf_ws, _, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="org/pf-with-webseed",
        role="pf",
        hf_origin={"repo": "org/pf-with-webseed", "commit": "c" * 40},
        trackers=["udp://tracker.ok.example:6969/announce"],
        web_seeds=["https://cdn.ok.example/ws/"],
        created_at=now + 10,
    )
    # 3. Native release with disallowed httpseeds / nodes / openface announce -> rejected (404)
    ev_httpseeds, _, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="bad-httpseeds",
        extra_top_keys={b"httpseeds": [b"https://cdn.ok.example/seed"]},
        created_at=now + 20,
    )
    ev_nodes, _, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="bad-nodes",
        extra_top_keys={b"nodes": [[b"1.2.3.4", 6881]]},
        created_at=now + 30,
    )
    ev_of_tr, _, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="bad-of-tracker",
        trackers=["https://tracker.openface.co/announce"],
        created_at=now + 40,
    )
    ev_lb_tr, _, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="bad-lb-tracker",
        trackers=["http://127.0.0.1:6969/announce"],
        created_at=now + 50,
    )
    # 4. Non-inline release (signature-only) -> Magnet present, /release.torrent returns 404
    ev_no_inl, _, _ = _build_custom_torrent_and_manifest(
        kp, repo="no-inline-model", inline=False, created_at=now + 60
    )

    # Exact 32 KiB inline size boundary check on validate_downloadable_torrent
    with pytest.raises(ValueError, match="inline size cap"):
        validate_downloadable_torrent(
            b"x" * (INLINE_TORRENT_MAX_BYTES + 1),
            expected_sha256=hashlib.sha256(b"x" * (INLINE_TORRENT_MAX_BYTES + 1)).hexdigest(),
            expected_btih="a" * 40,
            expected_btmh="b" * 64,
            role="own",
        )

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert (
                srv.indexer.ingest_events(
                    [ev_own, ev_pf_ws, ev_httpseeds, ev_nodes, ev_of_tr, ev_lb_tr, ev_no_inl],
                    now=now + 100,
                ).accepted
                == 7
            )
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Valid nested multi-segment repo serves exact verbatim bytes + immutable rev cache
                rev_own = b_own["revision"]
                url_exact = f"/api/v1/models/{kp.npub}/nested/sub/native-model/release.torrent?rev={rev_own}"
                r_get = await cli.get(url_exact)
                assert r_get.status == 200
                body = await r_get.read()
                assert body == raw_own
                assert hashlib.sha256(body).hexdigest() == b_own["torrent_file"]["sha256"]
                assert r_get.headers["Content-Type"] == "application/x-bittorrent"
                assert r_get.headers["Content-Disposition"] == (
                    f'attachment; filename="{safe_torrent_filename("nested/sub/native-model", rev_own)}"'
                )
                assert r_get.headers["Cache-Control"] == "public, max-age=3600"
                for k, v in CATALOG_SECURITY_HEADERS.items():
                    assert r_get.headers.get(k) == v

                # HEAD equivalence with empty body
                r_head = await cli.head(url_exact)
                assert r_head.status == 200
                assert await r_head.read() == b""
                assert r_head.headers["Content-Type"] == "application/x-bittorrent"
                assert r_head.headers["Content-Disposition"] == r_get.headers["Content-Disposition"]
                assert r_head.headers["Cache-Control"] == "public, max-age=3600"

                # Default (no ?rev=) uses max-age=30
                r_def = await cli.get(
                    f"/api/v1/models/{kp.npub}/nested/sub/native-model/release.torrent"
                )
                assert r_def.status == 200
                assert r_def.headers["Cache-Control"] == "public, max-age=30"

                # Disallowed wrapper fields return 404 JSON + full security headers
                for bad_repo in (
                    "org/pf-with-webseed",
                    "bad-httpseeds",
                    "bad-nodes",
                    "bad-of-tracker",
                    "bad-lb-tracker",
                    "no-inline-model",
                ):
                    r_bad = await cli.get(f"/api/v1/models/{kp.npub}/{bad_repo}/release.torrent")
                    assert r_bad.status == 404, bad_repo
                    for k, v in CATALOG_SECURITY_HEADERS.items():
                        assert r_bad.headers.get(k) == v
                    # Model detail reflects torrent_download_available == False honestly
                    det = await (await cli.get(f"/api/v1/models/{kp.npub}/{bad_repo}")).json()
                    assert det["torrent_download_available"] is False
                    assert det["torrent_download_url"] is None
                    assert det["magnet_uri"] is not None

                # Corrupt inline_b64 in stored row returns 404 cleanly
                corrupt_body = {
                    **b_own,
                    "torrent_file": {
                        "sha256": b_own["torrent_file"]["sha256"],
                        "inline_b64": "!!!not-base64!!!",
                    },
                }
                srv.store.upsert_manifest(
                    build_manifest_event(kp, corrupt_body, created_at=now + 200),
                    corrupt_body,
                    torrent_verified=False,
                )
                # Tampered sha256 mismatch also rejected
                bad_b64 = base64.b64encode(raw_own + b"tamper").decode("ascii")
                assert (
                    srv.indexer._extract_verified_torrent(
                        {
                            **b_own,
                            "torrent_file": {
                                "sha256": b_own["torrent_file"]["sha256"],
                                "inline_b64": bad_b64,
                            },
                        },
                        btih=b_own["torrents"][0]["btih"],
                        btmh=b_own["torrents"][0]["btmh"],
                        role="own",
                    )
                    is None
                )
        finally:
            srv.close()

    asyncio.run(_run())


def test_release_torrent_explicit_missing_rev_and_beyond_100_revisions() -> None:
    kp = demo_keypair("dl-many-revs")
    now = DEMO_BASE_TS + 5000
    evs, revs = [], []
    for i in range(102):
        ev, body = _make_manifest(kp, "many-dl", seed=f"dl-{i}", created_at=now + i, inline=True)
        evs.append(ev)
        revs.append(body["revision"])
    # Point main to a missing revision to verify explicit ?rev=main returns 404 (never silently substitutes!)
    missing_rev = "e" * 40
    refs_ev = build_refs_event(kp, "many-dl", {"main": missing_rev}, created_at=now + 200)

    async def _run() -> None:
        srv = CatalogServer(CatalogConfig(mode="live", db_path=":memory:"), start_sync_loop=False)
        try:
            assert srv.indexer.ingest_events([*evs, refs_ev], now=now + 300).accepted == 103
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                # Explicit ?rev=main with unstored main target returns 404 on /release.torrent
                assert (
                    await cli.get(f"/api/v1/models/{kp.npub}/many-dl/release.torrent?rev=main")
                ).status == 404
                # Explicit unknown hex ?rev= returns 404
                assert (
                    await cli.get(
                        f"/api/v1/models/{kp.npub}/many-dl/release.torrent?rev={'0' * 40}"
                    )
                ).status == 404
                # Oldest revision (outside newest 100!) resolves directly by exact 40-hex ?rev=
                r_old = await cli.get(
                    f"/api/v1/models/{kp.npub}/many-dl/release.torrent?rev={revs[0]}"
                )
                assert r_old.status == 200
                assert r_old.headers["Cache-Control"] == "public, max-age=3600"
        finally:
            srv.close()

    asyncio.run(_run())


def test_magnet_prioritizes_shardbee_tracker_first() -> None:
    uri = build_magnet_uri(
        "a" * 40,
        "b" * 64,
        "org/demo",
        [
            "udp://tracker.opentrackr.org:1337/announce",
            "https://tracker.shardbee.com/announce",
            "udp://open.stealth.si:80/announce",
        ],
    )
    assert uri is not None
    qs = parse_qs(urlsplit(uri).query)
    assert qs["tr"][0] == "https://tracker.shardbee.com/announce"


def test_validate_downloadable_torrent_respects_inline_default_and_explicit_2mib_cap() -> None:
    from shardbee.constants import TORRENT_BLOB_MAX_BYTES

    kp = demo_keypair("dl-2mib-cap")
    _, body, raw_t = _build_custom_torrent_and_manifest(
        kp,
        repo="acme/big-meta",
        trackers=["https://tracker.shardbee.com/announce"],
        extra_top_keys={b"comment": b"X" * (INLINE_TORRENT_MAX_BYTES + 4096)},
        inline=False,
    )
    assert len(raw_t) > INLINE_TORRENT_MAX_BYTES
    sha64 = hashlib.sha256(raw_t).hexdigest()
    btih = body["torrents"][0]["btih"]
    btmh = body["torrents"][0]["btmh"]

    # Default cap remains strictly 32 KiB for inline payloads.
    with pytest.raises(ValueError, match="size cap"):
        validate_downloadable_torrent(
            raw_t, expected_sha256=sha64, expected_btih=btih, expected_btmh=btmh, role="own"
        )
    # Explicit 2 MiB cap succeeds ONLY when requested by --torrent-blob-dir callers.
    assert (
        validate_downloadable_torrent(
            raw_t,
            expected_sha256=sha64,
            expected_btih=btih,
            expected_btmh=btmh,
            role="own",
            max_bytes=TORRENT_BLOB_MAX_BYTES,
        )
        == raw_t
    )
