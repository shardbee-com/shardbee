"""MR1 Commit 1 tests: dataset manifest/refs schemas, allowlist, 7.3 validation rules, and file classifier."""

from __future__ import annotations

import copy
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

import pytest

from shardbee.bounty.events import manifest_digest
from shardbee.constants import (
    DATASET_MANIFEST_SCHEMA,
    DATASET_REFS_SCHEMA,
    DEFAULT_HF_MAX_DATASET_BYTES,
    DEFAULT_HF_MAX_DATASET_SIZE,
    KIND_MANIFEST,
    KIND_REFS,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
    PROFILE_PF_HYBRID,
    REFS_SCHEMA,
    SCHEMA_EXT_BTV1,
)
from shardbee.index import Index
from shardbee.manifest import (
    DATASET_SIZE_CATEGORIES,
    REVISION_ALLOWLIST_BY_SCHEMA,
    ManifestError,
    build_ext_v1_manifest,
    build_manifest_event,
    build_native_release,
    build_nip35_event,
    build_refs_event,
    classify_manifest_path,
    derive_native_revision,
    jcs_canonicalize,
    make_torrent_file_entry,
    manifest_asset_type,
    sort_manifest_files,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nostr import KeyPair, sign_event
from shardbee.safety import SafetyError, classify_dataset_file_role, classify_file_role
from shardbee.store import Store
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    from_folder,
    hash_sources_once,
    piece_length,
    profile_torrent_name,
    torrent_order,
)


def _parquet_bytes(payload: bytes = b"abcd") -> bytes:
    return b"PAR1" + payload + b"PAR1"


def _make_dataset_dir(root: Path, files: dict[str, bytes] | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    default_files = {
        "README.md": b"# Sample dataset\n",
        "LICENSE": b"ODC-By-1.0\n",
        "manifest.json": b'{"version":1}\n',
        "schema.sql": b"CREATE TABLE t(id INT);\n",
        "data/000.parquet": _parquet_bytes(b"row1row2"),
        "coverage.csv": b"split,rows\ntrain,2\n",
    }
    for rel, data in (files if files is not None else default_files).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def _build_dataset_manifest(
    kp: KeyPair,
    root: Path,
    *,
    repo: str = "datasets/org/sample",
    bridged: bool = True,
    hf_repo: str = "org/sample",
    commit: str = "a" * 40,
    license_str: str = "ODC-By-1.0",
    dataset_meta: dict[str, Any] | None = None,
    created_at: int = 1790000000,
) -> tuple[Any, dict[str, Any], bytes]:
    rel_paths = sorted(
        (
            "/".join(p.relative_to(root).parts)
            for p in root.rglob("*")
            if p.is_file() and not any(seg.startswith(".") for seg in p.relative_to(root).parts)
        ),
        key=lambda p: torrent_order(p.split("/")),
    )
    roles = {p: classify_dataset_file_role(p) for p in rel_paths}
    total_sz = sum((root / p).stat().st_size for p in rel_paths)
    plen = piece_length(total_sz)
    hashed = hash_sources_once(
        from_folder(root, [p.split("/") for p in rel_paths]), plen, compute_sums=True
    )
    file_entries = [
        {
            "path": p,
            "size": hashed.file_sizes[p],
            "sha256": hashed.file_hashes[p],
            "role": roles[p],
            **({"pieces_root": hashed.file_roots[p].hex()} if hashed.file_sizes[p] > 0 else {}),
        }
        for p in rel_paths
    ]
    ds_obj = (
        dict(dataset_meta)
        if dataset_meta is not None
        else {"size_category": "1K<n<10K", "skipped": {"files": 0, "bytes": 0}}
    )
    draft: dict[str, Any] = {
        "schema": DATASET_MANIFEST_SCHEMA,
        "repo": repo,
        "files": file_entries,
        "license": license_str,
        "dataset": ds_obj,
        "ext": {"source": "hf_stream" if bridged else "native"},
    }
    if bridged:
        draft["hf_origin"] = {
            "repo": hf_repo,
            "repo_type": "dataset",
            "commit": commit,
            "upstream_digest_alg": "sha256",
        }
        revision = commit
        profile = PROFILE_PF_HYBRID
        t_name = profile_torrent_name(profile, repo=hf_repo, revision=revision)
    else:
        revision = derive_native_revision(draft)
        profile = PROFILE_NATIVE
        t_name = profile_torrent_name(profile, repo=repo, revision=revision)

    raw, _info, btih, btmh = finalize_hybrid_torrent(t_name, hashed, [], web_seeds=[])
    body = {
        **draft,
        "revision": revision,
        "torrents": [{"btih": btih, "btmh": btmh, "profile": profile, "role": "own"}],
        "torrent_file": make_torrent_file_entry(raw, []),
        "web_seeds": [],
        "trackers": [],
    }
    ev = build_manifest_event(kp, body, created_at=created_at)
    return ev, body, raw


def _sign_tampered(kp: KeyPair, body: dict[str, Any], *, d_tag: str | None = None) -> Any:
    repo = body.get("repo", "datasets/org/sample")
    rev = body.get("revision", "a" * 40)
    tags = [["d", d_tag if d_tag is not None else f"{repo}@{rev}"], ["t", "shardbee"]]
    return sign_event(kp, KIND_MANIFEST, jcs_canonicalize(body), tags, created_at=1790000000)


def test_constants_and_allowlist_unchanged() -> None:
    assert DATASET_MANIFEST_SCHEMA == "shardbee.dataset.manifest.v1"
    assert DATASET_REFS_SCHEMA == "shardbee.dataset.refs.v1"
    assert DEFAULT_HF_MAX_DATASET_SIZE == "500GB"
    assert DEFAULT_HF_MAX_DATASET_BYTES == 500_000_000_000
    assert REVISION_ALLOWLIST_BY_SCHEMA[MANIFEST_SCHEMA] == (
        "schema",
        "repo",
        "parent_revision",
        "files",
        "license",
        "base_model",
        "hf_origin",
        "ext",
    )
    assert REVISION_ALLOWLIST_BY_SCHEMA[DATASET_MANIFEST_SCHEMA] == (
        "schema",
        "repo",
        "parent_revision",
        "files",
        "license",
        "hf_origin",
        "dataset",
        "ext",
    )


def test_bridged_and_native_dataset_round_trips(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    ds_dir = _make_dataset_dir(tmp_path / "ds")

    ev_b, body_b, raw_b = _build_dataset_manifest(kp, ds_dir, bridged=True)
    verified_b = verify_manifest_event(ev_b, torrent_bytes=raw_b, expected_pubkey=kp.pubkey_hex)
    assert verified_b == body_b
    assert manifest_asset_type(verified_b) == "dataset"
    assert "file_map" not in verified_b["torrents"][0]

    # Native 2-segment datasets/<slug> and 3-segment datasets/<org>/<name>
    for native_repo in ("datasets/my-corpus", "datasets/org/my-corpus"):
        ev_n, body_n, raw_n = _build_dataset_manifest(kp, ds_dir, repo=native_repo, bridged=False)
        verified_n = verify_manifest_event(ev_n, torrent_bytes=raw_n, expected_pubkey=kp.pubkey_hex)
        assert verified_n == body_n
        assert manifest_asset_type(verified_n) == "dataset"
        assert "hf_origin" not in verified_n

    # Schema alone decides asset type; tags never override it
    assert manifest_asset_type({"schema": MANIFEST_SCHEMA, "repo": "datasets/fake"}) == "model"
    assert manifest_asset_type({"schema": DATASET_MANIFEST_SCHEMA, "repo": "org/m"}) == "dataset"

    # NIP-35 mirror is refused for datasets
    with pytest.raises(ManifestError, match="dataset"):
        build_nip35_event(kp, body_b)


def test_native_and_bridged_revision_sensitivity(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    ds_dir = _make_dataset_dir(tmp_path / "ds")

    _, body_n1, _ = _build_dataset_manifest(
        kp,
        ds_dir,
        repo="datasets/org/revtest",
        bridged=False,
        license_str="MIT",
        dataset_meta={"size_category": "1K<n<10K", "skipped": {"files": 0, "bytes": 0}},
    )
    _, body_n2, _ = _build_dataset_manifest(
        kp,
        ds_dir,
        repo="datasets/org/revtest",
        bridged=False,
        license_str="ODC-By-1.0",
        dataset_meta={"size_category": "1K<n<10K", "skipped": {"files": 0, "bytes": 0}},
    )
    _, body_n3, _ = _build_dataset_manifest(
        kp,
        ds_dir,
        repo="datasets/org/revtest",
        bridged=False,
        license_str="MIT",
        dataset_meta={"size_category": "10K<n<100K", "skipped": {"files": 0, "bytes": 0}},
    )
    _, body_n4, _ = _build_dataset_manifest(
        kp,
        ds_dir,
        repo="datasets/org/revtest",
        bridged=False,
        license_str="MIT",
        dataset_meta={"size_category": "1K<n<10K", "skipped": {"files": 1, "bytes": 1}},
    )
    assert (
        len({body_n1["revision"], body_n2["revision"], body_n3["revision"], body_n4["revision"]})
        == 4
    )

    # Bridged revision stays the HF commit; only the manifest digest changes
    commit = "b" * 40
    _, body_b1, _ = _build_dataset_manifest(
        kp, ds_dir, bridged=True, commit=commit, license_str="MIT"
    )
    _, body_b2, _ = _build_dataset_manifest(
        kp, ds_dir, bridged=True, commit=commit, license_str="ODC-By-1.0"
    )
    assert body_b1["revision"] == commit
    assert body_b2["revision"] == commit
    assert manifest_digest(body_b1) != manifest_digest(body_b2)


def test_section_7_3_failing_cases(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    ds_dir = _make_dataset_dir(tmp_path / "ds")
    _, base_bridged, _ = _build_dataset_manifest(kp, ds_dir, bridged=True)
    _, base_native, _ = _build_dataset_manifest(kp, ds_dir, repo="datasets/slug", bridged=False)

    def _expect_fail(body: dict[str, Any], *, rederive_native: bool = False) -> None:
        b = copy.deepcopy(body)
        if rederive_native and "hf_origin" not in b:
            b["revision"] = derive_native_revision(b)
        ev = _sign_tampered(kp, b)
        with pytest.raises(ManifestError):
            verify_manifest_event(ev)

    # Bad repo names
    for bad_repo in ("org/sample", "datasets", "datasets/a/b/c", "datasets/../evil"):
        b = copy.deepcopy(base_bridged)
        b["repo"] = bad_repo
        _expect_fail(b)

    # Bridged with 2-segment repo
    b = copy.deepcopy(base_bridged)
    b["repo"] = "datasets/sample"
    _expect_fail(b)

    # Bridged missing/wrong repo_type
    for bad_rt in (None, "model", "space"):
        b = copy.deepcopy(base_bridged)
        if bad_rt is None:
            b["hf_origin"].pop("repo_type")
        else:
            b["hf_origin"]["repo_type"] = bad_rt
        _expect_fail(b)

    # Bridged mismatched repo vs hf_origin.repo
    b = copy.deepcopy(base_bridged)
    b["hf_origin"]["repo"] = "other/sample"
    _expect_fail(b)

    # base_model forbidden
    b = copy.deepcopy(base_bridged)
    b["base_model"] = "org/base"
    _expect_fail(b)

    # file_map forbidden
    b = copy.deepcopy(base_bridged)
    b["torrents"][0]["file_map"] = {f["path"]: f["path"] for f in b["files"]}
    _expect_fail(b)

    # Non-own torrent role forbidden
    for bad_role in ("pf", "of", "ext"):
        b = copy.deepcopy(base_bridged)
        b["torrents"][0]["role"] = bad_role
        _expect_fail(b)

    # dataset object rules
    b = copy.deepcopy(base_bridged)
    b.pop("dataset")
    _expect_fail(b)

    b = copy.deepcopy(base_bridged)
    b["dataset"]["extra"] = 1
    _expect_fail(b)

    b = copy.deepcopy(base_bridged)
    b["dataset"].pop("skipped")
    _expect_fail(b)

    for bad_skipped in (
        {"files": 0},
        {"files": 0, "bytes": 0, "extra": 0},
        {"files": -1, "bytes": 0},
        {"files": 20_001, "bytes": 0},
        {"files": True, "bytes": 0},
        {"files": 0, "bytes": -1},
        {"files": 0, "bytes": False},
    ):
        b = copy.deepcopy(base_bridged)
        b["dataset"]["skipped"] = bad_skipped
        _expect_fail(b)

    # Invalid size_category
    for bad_sc in ("", "invalid", "1B<n<2B", None):
        b = copy.deepcopy(base_bridged)
        b["dataset"]["size_category"] = bad_sc
        _expect_fail(b)

    # All valid size_categories pass when torrent check isn't tripped (no inline_b64)
    for sc in DATASET_SIZE_CATEGORIES:
        b = copy.deepcopy(base_bridged)
        b["torrent_file"].pop("inline_b64", None)
        b["dataset"]["size_category"] = sc
        verify_manifest_event(_sign_tampered(kp, b))

    # Hidden and unsupported files refused
    for bad_path, role in (
        (".gitattributes", "doc"),
        ("sub/.hidden.parquet", "data"),
        ("archive.zip", "data"),
        ("model.safetensors", "weights"),
        ("script.py", "doc"),
    ):
        b = copy.deepcopy(base_bridged)
        b["torrent_file"].pop("inline_b64", None)
        b["files"] = sort_manifest_files(
            b["files"] + [{"path": bad_path, "size": 16, "sha256": "1" * 64, "role": role}]
        )
        _expect_fail(b)

    # Wrong role on valid file
    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    b["files"][0]["role"] = "data" if b["files"][0]["role"] != "data" else "doc"
    _expect_fail(b)

    # Empty data file refused
    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    for f in b["files"]:
        if f["role"] == "data":
            f["size"] = 0
            f.pop("pieces_root", None)
            break
    _expect_fail(b)

    # Non-data size caps: > 32 MiB doc/config/license refused; > 1 MiB .sql refused
    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    for f in b["files"]:
        if f["path"] == "README.md":
            f["size"] = 32 * 1024 * 1024 + 1
    _expect_fail(b)

    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    for f in b["files"]:
        if f["path"] == "schema.sql":
            f["size"] = 1 * 1024 * 1024 + 1
    _expect_fail(b)

    # Exact 1 MiB .sql and 32 MiB doc pass
    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    for f in b["files"]:
        if f["path"] == "README.md":
            f["size"] = 32 * 1024 * 1024
        if f["path"] == "schema.sql":
            f["size"] = 1 * 1024 * 1024
    verify_manifest_event(_sign_tampered(kp, b))

    # No data file refused
    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    b["files"] = [f for f in b["files"] if f["role"] != "data"]
    _expect_fail(b)

    # Total size cap: 500_000_000_000 passes, +1 fails
    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    b["files"] = [
        {
            "path": "data/big.parquet",
            "size": DEFAULT_HF_MAX_DATASET_BYTES,
            "sha256": "2" * 64,
            "role": "data",
        }
    ]
    b["dataset"]["skipped"] = {"files": 0, "bytes": 0}
    verify_manifest_event(_sign_tampered(kp, b))

    b["dataset"]["skipped"] = {"files": 1, "bytes": 1}
    _expect_fail(b)

    # Coverage: exact 90% passes, below 90% fails
    b = copy.deepcopy(base_bridged)
    b["torrent_file"].pop("inline_b64", None)
    b["files"] = [{"path": "data/part.parquet", "size": 90, "sha256": "3" * 64, "role": "data"}]
    b["dataset"]["skipped"] = {"files": 1, "bytes": 10}
    verify_manifest_event(_sign_tampered(kp, b))

    b["files"][0]["size"] = 89
    b["dataset"]["skipped"] = {"files": 1, "bytes": 11}
    _expect_fail(b)

    # Native revision mismatch refused
    b = copy.deepcopy(base_native)
    b["license"] = "Apache-2.0"
    _expect_fail(b, rederive_native=False)


def test_model_and_dataset_same_upstream_coexist(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    commit = "c" * 40
    upstream = "acme/shared-name"

    # Dataset manifest & refs
    ds_dir = _make_dataset_dir(tmp_path / "ds")
    ds_ev, ds_body, ds_raw = _build_dataset_manifest(
        kp, ds_dir, repo=f"datasets/{upstream}", bridged=True, hf_repo=upstream, commit=commit
    )
    ds_refs = build_refs_event(kp, f"datasets/{upstream}", {"main": commit}, asset_type="dataset")
    verify_refs_event(ds_refs)

    # Model manifest & refs with identical upstream name & commit
    m_dir = tmp_path / "model"
    m_dir.mkdir()
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    (m_dir / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + b"\x00" * 16)
    (m_dir / "config.json").write_bytes(b'{"model_type":"tiny"}\n')
    m_paths = ["config.json", "model.safetensors"]
    m_plen = piece_length(sum((m_dir / p).stat().st_size for p in m_paths))
    m_hashed = hash_sources_once(
        from_folder(m_dir, [p.split("/") for p in m_paths]), m_plen, compute_sums=True
    )
    m_raw, _, m_btih, m_btmh = finalize_hybrid_torrent(
        profile_torrent_name(PROFILE_PF_HYBRID, repo=upstream, revision=commit), m_hashed, []
    )
    m_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": upstream,
        "revision": commit,
        "files": [
            {
                "path": p,
                "size": m_hashed.file_sizes[p],
                "sha256": m_hashed.file_hashes[p],
                "pieces_root": m_hashed.file_roots[p].hex(),
                "role": classify_file_role(p),
            }
            for p in m_paths
        ],
        "torrents": [
            {
                "btih": m_btih,
                "btmh": m_btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
            }
        ],
        "torrent_file": make_torrent_file_entry(m_raw, []),
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": upstream, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    m_ev = build_manifest_event(kp, m_body, created_at=1790000000)
    m_refs = build_refs_event(kp, upstream, {"main": commit}, asset_type="model")

    store = Store(tmp_path / "index.sqlite3")
    idx = Index(store)
    idx.ingest_manifest(m_ev, torrent_bytes=m_raw)
    idx.ingest_refs(m_refs)
    idx.ingest_manifest(ds_ev, torrent_bytes=ds_raw)
    idx.ingest_refs(ds_refs)

    got_m = store.get_manifest(kp.pubkey_hex, upstream, commit)
    got_d = store.get_manifest(kp.pubkey_hex, f"datasets/{upstream}", commit)
    assert got_m is not None and got_m[1]["schema"] == MANIFEST_SCHEMA
    assert got_d is not None and got_d[1]["schema"] == DATASET_MANIFEST_SCHEMA
    assert store.resolve_ref_target(kp.pubkey_hex, upstream, "main") == commit
    assert store.resolve_ref_target(kp.pubkey_hex, f"datasets/{upstream}", "main") == commit
    store.close()


def test_namespace_reservation_and_refs_schema_isolation(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    rev = "d" * 40

    # Valid dataset refs (2- and 3-segment)
    for r in ("datasets/slug", "datasets/org/name"):
        ev = build_refs_event(kp, r, {"main": rev}, asset_type="dataset")
        body = verify_refs_event(ev)
        assert body["schema"] == DATASET_REFS_SCHEMA
        assert body["repo"] == r

    # Model refs with datasets/ refused in builder & verifier
    with pytest.raises(ManifestError, match="datasets/"):
        build_refs_event(kp, "datasets/org/name", {"main": rev}, asset_type="model")

    bad_model_refs = sign_event(
        kp,
        KIND_REFS,
        jcs_canonicalize(
            {"schema": REFS_SCHEMA, "repo": "datasets/org/name", "refs": {"main": rev}, "ext": {}}
        ),
        [["d", "datasets/org/name"]],
    )
    with pytest.raises(ManifestError):
        verify_refs_event(bad_model_refs)

    # Dataset refs with model repo refused in builder & verifier
    with pytest.raises(ManifestError):
        build_refs_event(kp, "org/name", {"main": rev}, asset_type="dataset")
    with pytest.raises(ManifestError):
        build_refs_event(kp, "datasets/a/b/c", {"main": rev}, asset_type="dataset")

    bad_ds_refs = sign_event(
        kp,
        KIND_REFS,
        jcs_canonicalize(
            {"schema": DATASET_REFS_SCHEMA, "repo": "org/name", "refs": {"main": rev}, "ext": {}}
        ),
        [["d", "org/name"]],
    )
    with pytest.raises(ManifestError):
        verify_refs_event(bad_ds_refs)

    # Model manifests (native, ext-btv1, direct verify) refuse datasets/ prefix
    m_dir = tmp_path / "m"
    m_dir.mkdir()
    (m_dir / "config.json").write_bytes(b"{}")
    with pytest.raises(ManifestError, match="datasets/"):
        build_native_release(kp, m_dir, repo="datasets/org/m", license_spdx="MIT")
    with pytest.raises(ManifestError, match="datasets/"):
        build_ext_v1_manifest(kp, repo="datasets/org/m", btih=rev, license_spdx="MIT")

    raw_ext = {
        "schema": SCHEMA_EXT_BTV1,
        "repo": "datasets/org/m",
        "revision": rev,
        "files": [],
        "torrents": [{"btih": rev, "profile": "ext-btv1-1", "role": "ext"}],
        "trackers": [],
        "license": "MIT",
        "ext": {},
    }
    with pytest.raises(ManifestError):
        verify_manifest_event(build_manifest_event(kp, raw_ext))

    raw_model = {
        "schema": MANIFEST_SCHEMA,
        "repo": "datasets/org/m",
        "revision": rev,
        "files": [
            {
                "path": "config.json",
                "size": 2,
                "sha256": hashlib.sha256(b"{}").hexdigest(),
                "role": "config",
            }
        ],
        "torrents": [{"btih": rev, "btmh": "e" * 64, "profile": PROFILE_PF_HYBRID, "role": "own"}],
        "torrent_file": {"sha256": "f" * 64, "urls": []},
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/m", "commit": rev},
        "ext": {},
    }
    with pytest.raises(ManifestError):
        verify_manifest_event(build_manifest_event(kp, raw_model))


def test_older_model_only_client_rejects_dataset_events(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    ds_dir = _make_dataset_dir(tmp_path / "ds")
    ds_ev, _, _ = _build_dataset_manifest(kp, ds_dir, bridged=True)
    ds_refs = build_refs_event(kp, "datasets/org/sample", {"main": "a" * 40}, asset_type="dataset")

    old_manifest_schemas = {MANIFEST_SCHEMA, SCHEMA_EXT_BTV1}
    assert json.loads(ds_ev.content)["schema"] not in old_manifest_schemas
    assert json.loads(ds_refs.content)["schema"] != REFS_SCHEMA


def test_classify_dataset_file_role_and_dispatch() -> None:
    assert classify_dataset_file_role("LICENSE") == "license"
    assert classify_dataset_file_role("COPYING.txt") == "license"
    assert classify_dataset_file_role("NOTICE.md") == "license"
    assert classify_dataset_file_role("README") == "doc"
    assert classify_dataset_file_role("README.md") == "doc"
    assert classify_dataset_file_role("SCHEMA.markdown") == "doc"
    assert classify_dataset_file_role("SHA256SUMS") == "doc"
    assert classify_dataset_file_role("checksums.sha256") == "doc"
    assert classify_dataset_file_role("checksums.md5") == "doc"
    assert classify_dataset_file_role("dataset_infos.yaml") == "config"
    assert classify_dataset_file_role("meta.yml") == "config"
    assert classify_dataset_file_role("manifest.json") == "config"
    assert classify_dataset_file_role("train/dataset_info.json") == "config"
    assert classify_dataset_file_role("schema.sql") == "doc"
    assert classify_dataset_file_role("data/000.parquet") == "data"
    assert classify_dataset_file_role("data/000.arrow") == "data"
    assert classify_dataset_file_role("data/000.ipc") == "data"
    assert classify_dataset_file_role("data/000.feather") == "data"
    assert classify_dataset_file_role("data/train.jsonl") == "data"
    assert classify_dataset_file_role("data/train.ndjson") == "data"
    assert classify_dataset_file_role("data/records.json") == "data"
    assert classify_dataset_file_role("coverage.csv") == "data"
    assert classify_dataset_file_role("table.tsv") == "data"
    assert classify_dataset_file_role("corpus.txt") == "data"

    for bad in (
        ".gitattributes",
        "sub/.env",
        "a.zip",
        "a.tar.gz",
        "a.safetensors",
        "a.py",
        "a.png",
    ):
        with pytest.raises(SafetyError):
            classify_dataset_file_role(bad)

    assert classify_manifest_path({"schema": DATASET_MANIFEST_SCHEMA}, "data/0.parquet") == "data"
    assert classify_manifest_path({"schema": MANIFEST_SCHEMA}, "model.safetensors") == "weights"
