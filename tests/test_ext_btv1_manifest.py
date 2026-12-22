"""M9 Step 3 tests: ext-btv1-1 manifests, store pin migration/guards, and hybrid-only refusals."""

from __future__ import annotations

import asyncio
import copy
import json
import sqlite3
import struct
from pathlib import Path

import pytest
from aiohttp import test_utils

from shardbee.cli import main as cli_main
from shardbee.constants import (
    KIND_MANIFEST,
    MANIFEST_MAX_EVENT_BYTES,
    PROFILE_EXT_BTV1,
    ROLE_EXT,
    SCHEMA_EXT_BTV1,
    ShardBeePaths,
)
from shardbee.index import Index
from shardbee.manifest import (
    ManifestError,
    PinConflictError,
    UnsupportedReleaseKindError,
    build_ext_v1_manifest,
    build_manifest_event,
    build_native_release,
    build_nip35_event,
    build_refs_event,
    jcs_canonicalize,
    serialized_event_bytes,
    verify_manifest_event,
)
from shardbee.names import NameResolver
from shardbee.nostr.event import sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.proxy.server import HFProxyServer, ProxyConfig
from shardbee.pull import pull_to_hf_cache
from shardbee.store import Store


def _make_model_dir(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    st = struct.pack("<Q", len(hdr)) + hdr + b"\x00" * 16
    (root / "config.json").write_bytes(b'{"model_type":"tiny"}\n')
    (root / "model.safetensors").write_bytes(st)
    return root


def test_ext_btv1_build_verify_acyclic_and_rejections() -> None:
    kp = KeyPair.generate()
    btih = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

    # 1. Magnet-only (files: []) builds and verifies cleanly
    ev_mag, body_mag = build_ext_v1_manifest(
        kp,
        repo="mistralai/Mistral-Small-3-Instruct",
        btih=btih,
        license_spdx="Apache-2.0",
        files=[],
        trackers=[
            "https://tracker.shardbee.com/announce",
            "https://tracker.openface.co/announce",  # stripped
        ],
        ext={"source": "official", "summary": "Official release"},
        created_at=1_700_000_000,
    )
    assert body_mag["schema"] == SCHEMA_EXT_BTV1
    assert body_mag["revision"] == btih
    assert body_mag["files"] == []
    assert body_mag["torrents"] == [{"btih": btih, "profile": PROFILE_EXT_BTV1, "role": ROLE_EXT}]
    assert body_mag["trackers"] == ["https://tracker.shardbee.com/announce"]
    assert not any(t[0] == "i" and t[1].startswith("btmh:") for t in ev_mag.tags)
    assert ("x", btih) in ev_mag.tags
    assert ("d", f"mistralai/Mistral-Small-3-Instruct@{btih}") in ev_mag.tags
    assert verify_manifest_event(ev_mag, expected_pubkey=kp.pubkey_hex) == body_mag

    # NIP-35 mirror forbidden for ext-btv1-1
    with pytest.raises(ManifestError, match="NIP-35"):
        build_nip35_event(kp, body_mag)

    # 2. Enriched in-place replacement (files + trackers + license) preserves revision & d-tag (acyclic!)
    ev_rich, body_rich = build_ext_v1_manifest(
        kp,
        repo="mistralai/Mistral-Small-3-Instruct",
        btih=btih,
        license_spdx="MIT",
        files=[
            {"path": "tokenizer.model.v3", "size": 512, "role": "tokenizer"},
            {"path": "consolidated.safetensors", "size": 4096, "role": "weights"},
        ],
        trackers=["https://tracker.shardbee.com/announce", "https://t2.example/announce"],
        ext={"source": "official", "summary": "Updated summary"},
        created_at=1_700_000_100,
    )
    assert body_rich["revision"] == btih
    assert [f["path"] for f in body_rich["files"]] == [
        "consolidated.safetensors",
        "tokenizer.model.v3",
    ]
    with Store(":memory:") as st:
        idx = Index(st)
        idx.ingest_manifest(ev_mag)
        assert st.is_manifest_verified(kp.pubkey_hex, body_mag["repo"], btih) is False
        assert st.get_revision_pin_details(kp.pubkey_hex, body_mag["repo"], btih) == (
            "",
            False,
            "ext_btv1",
        )
        # In-place update accepted without PinConflictError!
        idx.ingest_manifest(ev_rich)
        stored = st.get_manifest(kp.pubkey_hex, body_mag["repo"], btih)
        assert stored is not None and stored[0].id == ev_rich.id
        assert len(stored[1]["files"]) == 2

    # 3. Forbidden fields rejected
    for forbidden_key, forbidden_val in (
        ("hf_origin", {"repo": "a/b", "commit": btih}),
        ("web_seeds", ["https://cdn.example/"]),
        ("torrent_file", {"sha256": "0" * 64, "urls": []}),
    ):
        bad = copy.deepcopy(body_mag)
        bad[forbidden_key] = forbidden_val
        ev_bad = sign_event(kp, KIND_MANIFEST, jcs_canonicalize(bad), ev_mag.tags)
        with pytest.raises(ManifestError, match=forbidden_key):
            verify_manifest_event(ev_bad)

    # btmh in torrent entry rejected
    bad_btmh = copy.deepcopy(body_mag)
    bad_btmh["torrents"][0]["btmh"] = "b" * 64
    ev_btmh = sign_event(kp, KIND_MANIFEST, jcs_canonicalize(bad_btmh), ev_mag.tags)
    with pytest.raises(ManifestError, match="btmh"):
        verify_manifest_event(ev_btmh)

    # i=btmh:... tag rejected
    ev_bad_tag = sign_event(
        kp,
        KIND_MANIFEST,
        jcs_canonicalize(body_mag),
        [*ev_mag.tags, ["i", "btmh:" + "b" * 64]],
    )
    with pytest.raises(ManifestError, match="btmh i-tag"):
        verify_manifest_event(ev_bad_tag)

    # sha256 / pieces_root in files rejected
    bad_f = copy.deepcopy(body_rich)
    bad_f["files"][0]["sha256"] = "c" * 64
    ev_bad_f = sign_event(kp, KIND_MANIFEST, jcs_canonicalize(bad_f), ev_rich.tags)
    with pytest.raises(ManifestError, match="sha256"):
        verify_manifest_event(ev_bad_f)

    # Unsafe .pth file rejected
    with pytest.raises(Exception, match="blocked"):
        build_ext_v1_manifest(
            kp,
            repo="mistralai/legacy-pth",
            btih=btih,
            license_spdx="Apache-2.0",
            files=[{"path": "consolidated.00.pth", "size": 100}],
        )

    # openface.co in ext rejected
    with pytest.raises(ManifestError, match="disallowed host"):
        build_ext_v1_manifest(
            kp,
            repo="mistralai/bad-ext",
            btih=btih,
            license_spdx="Apache-2.0",
            ext={"source_url": "https://openface.co/model"},
        )

    # 240 KiB serialized event cap enforced
    big_files = [{"path": f"shards/model-{i:05d}.safetensors", "size": 100} for i in range(4000)]
    with pytest.raises(ManifestError, match="byte cap"):
        build_ext_v1_manifest(
            kp,
            repo="mistralai/too-big",
            btih=btih,
            license_spdx="Apache-2.0",
            files=big_files,
        )
    assert serialized_event_bytes(ev_rich) <= MANIFEST_MAX_EVENT_BYTES


def test_store_pin_migration_cross_type_rejection_and_btmh_guards(tmp_path: Path) -> None:
    kp = KeyPair.generate()

    # 1. Legacy 7-column revision_pins table migrates idempotently to 8-column with release_kind
    legacy_db = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        "CREATE TABLE revision_pins ("
        "pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL, btmh TEXT NOT NULL, "
        "is_bridged INTEGER NOT NULL DEFAULT 0, event_id TEXT NOT NULL, pinned_at INTEGER NOT NULL, "
        "PRIMARY KEY (pubkey, repo, revision))"
    )
    conn.execute(
        "INSERT INTO revision_pins VALUES(?,?,?,?,?,?,?)",
        (kp.pubkey_hex, "nat-repo", "1" * 40, "a" * 64, 0, "e" * 64, 1000),
    )
    conn.execute(
        "INSERT INTO revision_pins VALUES(?,?,?,?,?,?,?)",
        (kp.pubkey_hex, "br-repo", "2" * 40, "b" * 64, 1, "f" * 64, 1000),
    )
    conn.commit()
    conn.close()

    with Store(legacy_db) as st:
        assert st.get_revision_pin_details(kp.pubkey_hex, "nat-repo", "1" * 40) == (
            "a" * 64,
            False,
            "native",
        )
        assert st.get_revision_pin_details(kp.pubkey_hex, "br-repo", "2" * 40) == (
            "b" * 64,
            True,
            "bridged",
        )
        # Re-opening is completely idempotent
    with Store(legacy_db) as st2:
        assert st2.get_revision_pin_info(kp.pubkey_hex, "nat-repo", "1" * 40) == ("a" * 64, False)

    # 2. Cross-type pin conflict: ext_btv1 cannot replace pinned native, and native cannot replace pinned ext_btv1
    model_dir = _make_model_dir(tmp_path / "m")
    ev_nat, body_nat, built_nat = build_native_release(
        kp, model_dir, repo="clash-model", license_spdx="Apache-2.0", created_at=100
    )
    nat_rev = body_nat["revision"]
    ev_ext_same_rev, _ = build_ext_v1_manifest(
        kp,
        repo="clash-model",
        btih=nat_rev,
        license_spdx="Apache-2.0",
        created_at=200,
    )

    with Store(":memory:") as st:
        idx = Index(st)
        idx.ingest_manifest(ev_nat, torrent_bytes=built_nat.raw)
        with pytest.raises(PinConflictError):
            idx.ingest_manifest(ev_ext_same_rev)

    # Reverse order: ext_btv1 pinned first (verified=0), later hybrid native event rejected!
    ev_ext_first, _ = build_ext_v1_manifest(
        kp,
        repo="clash-model",
        btih=nat_rev,
        license_spdx="Apache-2.0",
        created_at=50,
    )
    ev_nat_later = build_manifest_event(kp, body_nat, created_at=300)
    with Store(":memory:") as st:
        idx = Index(st)
        idx.ingest_manifest(ev_ext_first)
        with pytest.raises(PinConflictError):
            idx.ingest_manifest(ev_nat_later, torrent_bytes=built_nat.raw)

        # 3. length(btmh)=64 guards prevent empty btmh='' from ever matching bounty/btmh queries
        assert st.catalog_find_manifests_for_bounty(btmh="") == []
        assert st.catalog_find_models_by_btmh("") == []
        assert st.catalog_list_repo_btmhs(kp.pubkey_hex, "clash-model") == set()
        rows_b, total_b = st.catalog_list_models(
            has_bounty=True, active_bounty_btmhs=frozenset({""})
        )
        assert rows_b == [] and total_b == 0


def test_hybrid_only_guards_refuse_ext_btv1_in_index_pull_proxy_and_bounty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kp = KeyPair.generate()
    btih = "5" * 40
    repo = "mistralai/Mistral-Small-3"
    ev_ext, _ = build_ext_v1_manifest(
        kp,
        repo=repo,
        btih=btih,
        license_spdx="Apache-2.0",
        created_at=1_700_000_000,
    )
    ev_refs = build_refs_event(kp, repo, {"main": btih}, created_at=1_700_000_001)

    paths = ShardBeePaths(data_dir=tmp_path / "data", config_dir=tmp_path / "config")
    paths.ensure_dirs()
    from shardbee.publish import keygen

    keygen(paths)

    with Store(paths.db_path) as st:
        idx = Index(st)
        idx.ingest_manifest(ev_ext)
        idx.ingest_refs(ev_refs)

        # 1. Index.resolve_revision refuses ext-btv1-1 by default, allows only with allow_ext_btv1=True
        with pytest.raises(UnsupportedReleaseKindError, match="ext-btv1-1"):
            asyncio.run(idx.resolve_revision(kp.pubkey_hex, repo, "main"))
        ev_ok, body_ok = asyncio.run(
            idx.resolve_revision(kp.pubkey_hex, repo, "main", allow_ext_btv1=True)
        )
        assert ev_ok.id == ev_ext.id and body_ok["revision"] == btih

        # 2. pull_to_hf_cache refuses ext-btv1-1 cleanly
        with pytest.raises(UnsupportedReleaseKindError, match="ext-btv1-1"):
            asyncio.run(
                pull_to_hf_cache(
                    f"{kp.npub}/{repo}",
                    paths=paths,
                    store=st,
                    hf_cache_dir=tmp_path / "hf",
                )
            )

        # 3. HFProxyServer returns HTTP 400 UnsupportedReleaseKind cleanly (not 404 or KeyError)
        st.set_alias(repo, kp.pubkey_hex, repo)

        async def _check_proxy() -> None:
            resolver = NameResolver(st, allow_hf_fallback=False, allow_loopback=True)
            proxy = HFProxyServer(
                store=st,
                index=idx,
                resolver=resolver,
                engine=None,  # type: ignore[arg-type]
                ensure_torrent=None,  # type: ignore[arg-type]
                config=ProxyConfig(allow_hf_fallback=False),
            )
            async with test_utils.TestClient(test_utils.TestServer(proxy.build_app())) as cli:
                resp = await cli.get(
                    f"/api/models/{repo}",
                    headers={"Host": "127.0.0.1:7878"},
                )
                assert resp.status == 400
                assert resp.headers.get("X-Error-Code") == "UnsupportedReleaseKind"
                payload = await resp.json()
                assert "ext-btv1-1" in payload["error"]

        asyncio.run(_check_proxy())

    # 4. bounty create refuses ext-btv1-1 cleanly
    with pytest.raises(UnsupportedReleaseKindError, match="ext-btv1-1"):
        cli_main(
            [
                "--home",
                str(tmp_path),
                "bounty",
                "create",
                f"{kp.npub}/{repo}",
                "--no-relays",
                "--amount",
                "0.50",
                "--budget",
                "120",
                "--sponsor-address",
                "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            ]
        )

    # 5. bounty suggest does not crash on ext-btv1-1 rows in local store
    from shardbee.bridge.openface import OpenFaceClient

    monkeypatch.setattr(OpenFaceClient, "fetch_endangered", lambda self, limit=20: [])
    rc = cli_main(["--home", str(tmp_path), "bounty", "suggest", "--no-relays"])
    assert rc == 0


def test_ext_btv1_uppercase_btmh_tag_and_files_dir_rejected(tmp_path: Path) -> None:
    """Round 2 #7: uppercase i=BTMH: tag and local files_dir verification are rejected for ext-btv1-1."""
    kp = KeyPair.generate()
    btih = "7" * 40
    ev, body = build_ext_v1_manifest(
        kp, repo="org/ext-guard", btih=btih, license_spdx="MIT", created_at=1_750_000_000
    )
    with pytest.raises(ManifestError, match="files_dir"):
        verify_manifest_event(ev, files_dir=tmp_path)

    ev_upper_btmh = sign_event(
        kp,
        KIND_MANIFEST,
        ev.content,
        [*ev.tags, ["i", "BTMH:" + ("a" * 64)]],
        created_at=1_750_000_000,
    )
    with pytest.raises(ManifestError, match="btmh"):
        verify_manifest_event(ev_upper_btmh)


def test_ext_btv1_gitattributes_basalt_npz_verify_and_wrong_role_refused() -> None:
    """ext-btv1-1 manifest with root .gitattributes, .basalt and .npz verifies against torrent; wrong role refused."""
    import hashlib

    from shardbee.torrent.profile import bencode

    files_map = {
        ".gitattributes": b"*.basalt filter=lfs\n",
        "LICENSE": b"Apache-2.0\n",
        "NOTICE": b"Notice\n",
        "README.md": b"# Basalt\n",
        "abliteration-edit.npz": b"Z" * 128,
        "model.basalt": b"W" * 512,
    }
    piece_len = 16384
    stream = bytearray()
    flist = []
    for rel, data in files_map.items():
        flist.append({b"length": len(data), b"path": [p.encode("utf-8") for p in rel.split("/")]})
        stream.extend(data)
    pieces = b"".join(
        hashlib.sha1(stream[off : off + piece_len]).digest()
        for off in range(0, len(stream), piece_len)
    )
    info = {
        b"name": b"basalt-pack",
        b"piece length": piece_len,
        b"pieces": pieces,
        b"files": flist,
    }
    btih = hashlib.sha1(bencode(info)).hexdigest()
    raw_torrent = bencode({b"announce": b"https://tracker.example/announce", b"info": info})

    kp = KeyPair.generate()
    ev, body = build_ext_v1_manifest(
        kp,
        repo="aesoteric/basalt-pack",
        btih=btih,
        license_spdx="Apache-2.0",
        files=[
            {"path": ".gitattributes", "size": len(files_map[".gitattributes"]), "role": "doc"},
            {"path": "LICENSE", "size": len(files_map["LICENSE"]), "role": "license"},
            {"path": "NOTICE", "size": len(files_map["NOTICE"]), "role": "license"},
            {"path": "README.md", "size": len(files_map["README.md"]), "role": "doc"},
            {
                "path": "abliteration-edit.npz",
                "size": len(files_map["abliteration-edit.npz"]),
                "role": "config",
            },
            {"path": "model.basalt", "size": len(files_map["model.basalt"]), "role": "weights"},
        ],
        created_at=1_750_000_000,
    )
    verified = verify_manifest_event(ev, torrent_bytes=raw_torrent, expected_pubkey=kp.pubkey_hex)
    assert verified == body

    # Wrong role for .gitattributes is refused both at build and verification time.
    with pytest.raises(ManifestError, match="role mismatch"):
        build_ext_v1_manifest(
            kp,
            repo="aesoteric/basalt-pack",
            btih=btih,
            license_spdx="Apache-2.0",
            files=[{"path": ".gitattributes", "size": 10, "role": "config"}],
        )
    bad_body = copy.deepcopy(body)
    for f in bad_body["files"]:
        if f["path"] == ".gitattributes":
            f["role"] = "config"
    ev_bad = sign_event(kp, KIND_MANIFEST, jcs_canonicalize(bad_body), ev.tags)
    with pytest.raises(ManifestError, match="role mismatch"):
        verify_manifest_event(ev_bad, torrent_bytes=raw_torrent)
