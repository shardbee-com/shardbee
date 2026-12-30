"""Step 5 tests: RFC 8785 JCS, allow-list revision derivation, Kind A/B/2003, bundles, tamper checks."""

from __future__ import annotations

import copy
import hashlib
import json
import struct
from pathlib import Path

import pytest

from shardbee.constants import (
    INLINE_TORRENT_MAX_BYTES,
    KIND_MANIFEST,
    KIND_NIP35_TORRENT,
    KIND_REFS,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
    PROFILE_OF_CANONICAL,
    PROFILE_PF_HYBRID,
)
from shardbee.manifest import (
    ManifestError,
    PinConflictError,
    build_manifest_event,
    build_native_release,
    build_nip35_event,
    build_refs_event,
    derive_native_revision,
    export_bundle,
    is_external,
    jcs_canonicalize,
    make_torrent_file_entry,
    verify_bundle,
    verify_manifest_event,
    verify_refs_event,
)
from shardbee.nostr import Event, KeyPair, sign_event, verify_event
from shardbee.torrent.of_canonical import build_of_torrent
from shardbee.torrent.profile import bdecode, bencode, build_profile_torrent


def _make_model_dir(root: Path, *, extra: dict[str, bytes] | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    st = struct.pack("<Q", len(hdr)) + hdr + b"\x00" * 16
    files = {
        "config.json": b'{"model_type":"tiny"}\n',
        "model.safetensors": st,
        "LICENSE": b"Apache-2.0\n",
        "empty.txt": b"",
    }
    if extra:
        files.update(extra)
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def test_rfc8785_jcs_vectors() -> None:
    # RFC 8785 §3.2.3 UTF-16 code-unit sort: U+1F600 (surrogate 0xD83D 0xDE00) sorts BEFORE U+FB33 (0xFB33)!
    obj = {"\ufb33": 1, "\U0001f600": 2, "b": 3, "a": 4, "\u0080": 5, "\r": 6}
    assert jcs_canonicalize(obj) == '{"\\r":6,"a":4,"b":3,"\u0080":5,"\U0001f600":2,"\ufb33":1}'

    # Integer-only JSON policy (F17): safe integers pass; floats, >2^53 ints, and non-str keys fail.
    assert (
        jcs_canonicalize([0, -1, (1 << 53) - 1, -((1 << 53) - 1)])
        == "[0,-1,9007199254740991,-9007199254740991]"
    )
    assert jcs_canonicalize({"s": 'a"b\\c\n\t\x01'}) == '{"s":"a\\"b\\\\c\\n\\t\\u0001"}'
    with pytest.raises(TypeError):
        jcs_canonicalize(1.5)
    with pytest.raises(ValueError):
        jcs_canonicalize(1 << 53)
    with pytest.raises(TypeError):
        jcs_canonicalize({1: "a"})  # type: ignore[dict-item]

    # Non-canonical JSON (extra spaces / unsorted keys) and duplicate keys rejected on ingest (F17)
    kp = KeyPair.generate()
    from shardbee.nostr import sign_event

    ev_noncanon = sign_event(
        kp,
        KIND_REFS,
        '{"repo": "m", "refs": {}, "schema": "shardbee.refs.v1", "ext": {}}',
        [["d", "m"]],
    )
    with pytest.raises(ManifestError, match="canonical"):
        verify_refs_event(ev_noncanon)
    ev_dup = sign_event(
        kp,
        KIND_REFS,
        '{"ext":{},"refs":{},"repo":"m","repo":"m","schema":"shardbee.refs.v1"}',
        [["d", "m"]],
    )
    with pytest.raises(ManifestError, match="duplicate"):
        verify_refs_event(ev_dup)


def test_native_release_refs_nip35_and_offline_bundle(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    model_dir = _make_model_dir(tmp_path / "model")

    ev, body, built = build_native_release(
        kp,
        model_dir,
        repo="tiny-llm",
        license_spdx="Apache-2.0",
        web_seeds=["https://cdn.example.com/models/"],
        trackers=["http://127.0.0.1:8080/announce"],
        created_at=1700000000,
    )
    assert ev.kind == KIND_MANIFEST
    assert len(body["revision"]) == 40
    assert built.name == body["revision"]
    assert "inline_b64" in body["torrent_file"]  # <= 32 KiB raw base64

    # Full verification (signature -> allow-list -> torrent -> disk files)
    verified = verify_manifest_event(
        ev, torrent_bytes=built.raw, files_dir=model_dir, expected_pubkey=kp.pubkey_hex
    )
    assert verified == body

    # Inline base64 alone verifies even without passing torrent_bytes explicitly.
    verify_manifest_event(ev, expected_pubkey=kp.pubkey_hex)

    # Large .torrent (>32 KiB) omits inline_b64
    big_entry = make_torrent_file_entry(
        b"x" * (INLINE_TORRENT_MAX_BYTES + 1), ["https://blossom.example/t"]
    )
    assert "inline_b64" not in big_entry

    # Kind B refs & NIP-35 kind 2003 mirror
    refs_ev = build_refs_event(
        kp, "tiny-llm", {"main": body["revision"]}, tags_map={"v1": body["revision"]}
    )
    assert refs_ev.kind == KIND_REFS
    assert (
        verify_refs_event(refs_ev, expected_pubkey=kp.pubkey_hex)["refs"]["main"]
        == body["revision"]
    )

    n35 = build_nip35_event(kp, body)
    assert n35.kind == KIND_NIP35_TORRENT
    assert verify_event(n35)
    tag_map = {t[0]: t[1] for t in n35.tags}
    assert tag_map["x"] == built.btih
    assert tag_map["i"] == f"btmh:{built.btmh}"
    assert tag_map["a"] == f"{KIND_MANIFEST}:{kp.pubkey_hex}:tiny-llm@{body['revision']}"

    # Offline bundle export & verify
    m_path, t_path = export_bundle(model_dir, ev, built.raw)
    assert m_path.exists() and t_path.exists()
    b_ev, b_body, b_raw = verify_bundle(model_dir, expected_pubkey=kp.pubkey_hex, check_files=True)
    assert b_ev.id == ev.id
    assert b_body["revision"] == body["revision"]
    assert b_raw == built.raw


def test_transport_update_keeps_revision_while_content_change_rotates_revision(
    tmp_path: Path,
) -> None:
    kp = KeyPair.generate()
    model_dir = _make_model_dir(tmp_path / "model")

    ev1, body1, built1 = build_native_release(
        kp,
        model_dir,
        repo="m1",
        license_spdx="MIT",
        trackers=["http://t1.example/a"],
        created_at=100,
    )
    # Changing tracker & web seed keeps identical revision & btmh, but produces a new signed event!
    ev2, body2, built2 = build_native_release(
        kp,
        model_dir,
        repo="m1",
        license_spdx="MIT",
        trackers=["http://t2.example/a"],
        web_seeds=["https://mirror2.example/"],
        created_at=200,
    )
    assert body2["revision"] == body1["revision"]
    assert built2.btmh == built1.btmh
    assert ev2.id != ev1.id
    assert ev2.sig != ev1.sig
    # Accepted as a replacement event under the same pinned btmh!
    verify_manifest_event(ev2, torrent_bytes=built2.raw, pinned_btmh=built1.btmh)

    # Changing license, parent_revision, pieces_root, ext, or file bytes produces a DIFFERENT revision.
    _, body_lic, _ = build_native_release(kp, model_dir, repo="m1", license_spdx="Apache-2.0")
    assert body_lic["revision"] != body1["revision"]

    _, body_par, _ = build_native_release(
        kp, model_dir, repo="m1", license_spdx="MIT", parent_revision="0" * 40
    )
    assert body_par["revision"] != body1["revision"]

    _, body_ext, _ = build_native_release(
        kp, model_dir, repo="m1", license_spdx="MIT", ext={"quant": "q8"}
    )
    assert body_ext["revision"] != body1["revision"]

    altered_proot = copy.deepcopy(body1)
    altered_proot["files"][0]["pieces_root"] = "f" * 64
    assert derive_native_revision(altered_proot) != body1["revision"]

    (model_dir / "config.json").write_bytes(b'{"model_type":"tiny2"}\n')
    _, body_file, _ = build_native_release(kp, model_dir, repo="m1", license_spdx="MIT")
    assert body_file["revision"] != body1["revision"]


def test_tamper_checks_and_pin_conflict(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    other_kp = KeyPair.generate()
    model_dir = _make_model_dir(tmp_path / "model")
    ev, body, built = build_native_release(kp, model_dir, repo="m1", license_spdx="MIT")

    # 1. Wrong signer
    with pytest.raises(ManifestError, match="signer"):
        verify_manifest_event(ev, expected_pubkey=other_kp.pubkey_hex)

    # 2. Tampered license without updating revision (even if re-signed by publisher!)
    bad_lic = copy.deepcopy(body)
    bad_lic["license"] = "GPL-3.0"
    ev_bad_lic = build_manifest_event(kp, bad_lic)
    with pytest.raises(ManifestError, match="revision mismatch"):
        verify_manifest_event(ev_bad_lic)

    # 3. Tampered parent_revision
    bad_par = copy.deepcopy(body)
    bad_par["parent_revision"] = "1" * 40
    ev_bad_par = build_manifest_event(kp, bad_par)
    with pytest.raises(ManifestError, match="revision mismatch"):
        verify_manifest_event(ev_bad_par)

    # 4. Replacement Kind A event claiming a DIFFERENT btmh -> PinConflictError!
    bad_btmh_body = copy.deepcopy(body)
    bad_btmh_body["torrents"][0]["btmh"] = "9" * 64
    bad_btmh_body["torrent_file"].pop("inline_b64", None)
    ev_bad_btmh = build_manifest_event(kp, bad_btmh_body, created_at=ev.created_at + 10)
    with pytest.raises(PinConflictError):
        verify_manifest_event(ev_bad_btmh, pinned_btmh=built.btmh)

    # 5. Native manifest missing pieces_root on a non-empty file -> rejected!
    no_proot = copy.deepcopy(body)
    no_proot["files"][0].pop("pieces_root", None)
    no_proot["revision"] = derive_native_revision(no_proot)
    no_proot["torrent_file"].pop("inline_b64", None)
    ev_no_proot = build_manifest_event(kp, no_proot)
    with pytest.raises(ManifestError, match="pieces_root"):
        verify_manifest_event(ev_no_proot)

    # 6. Malformed torrent (wrong piece length vs profile rule, or corrupted pad path)
    _, bad_plen_body, bad_plen_built = build_native_release(
        kp, model_dir, repo="m1", license_spdx="MIT", plen=32768
    )
    with pytest.raises(ManifestError, match="piece length"):
        verify_manifest_event(
            build_manifest_event(kp, bad_plen_body),
            torrent_bytes=bad_plen_built.raw,
            enforce_profile_plen=True,
        )

    # Corrupt pad path in torrent info dict (and re-sign manifest pointing to the bad torrent's hashes)
    doc = bdecode(built.raw)
    for f in doc[b"info"][b"files"]:
        if b"attr" in f:
            f[b"path"] = [b".pad", b"999-bad"]
            break
    bad_pad_raw = bencode(doc)
    bad_pad_info = bencode(doc[b"info"])
    bad_pad_body = copy.deepcopy(body)
    bad_pad_body["torrents"][0]["btih"] = hashlib.sha1(bad_pad_info).hexdigest()
    bad_pad_body["torrents"][0]["btmh"] = hashlib.sha256(bad_pad_info).hexdigest()
    bad_pad_body["torrent_file"] = make_torrent_file_entry(bad_pad_raw)
    ev_bad_pad = build_manifest_event(kp, bad_pad_body)
    with pytest.raises(ManifestError, match="padding"):
        verify_manifest_event(ev_bad_pad, torrent_bytes=bad_pad_raw)

    # 7. Tampered byte on disk fails offline bundle verification
    export_bundle(model_dir, ev, built.raw)
    (model_dir / "config.json").write_bytes(b'{"model_type":"evil"}\n')
    with pytest.raises(ManifestError, match="pieces_root|sha256|size"):
        verify_bundle(model_dir, check_files=True)


def test_bridged_manifest_and_file_map_tamper(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    # Suppose PF torrent contains both safe files AND an unsafe pickle file (D11!).
    folder = _make_model_dir(tmp_path / "pf-model", extra={"evil.bin": b"pickle-bytes"})
    built = build_profile_torrent(PROFILE_PF_HYBRID, folder, [], repo="org/pf-model", plen=32768)
    commit = "b" * 40
    safe_files = [
        {
            "path": p,
            "size": built.file_sizes[p],
            "sha256": built.file_hashes[p],
            **({"pieces_root": built.file_roots[p]} if built.file_roots[p] else {}),
            "role": "weights"
            if p.endswith(".safetensors")
            else ("license" if p == "LICENSE" else "config"),
        }
        for p in ("LICENSE", "config.json", "empty.txt", "model.safetensors")
    ]
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/pf-model",
        "revision": commit,
        "files": safe_files,
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {f["path"]: f["path"] for f in safe_files},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": "org/pf-model", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body)
    assert (
        verify_manifest_event(ev, torrent_bytes=built.raw, enforce_profile_plen=False)["revision"]
        == commit
    )

    # Tamper file_map to point to nonexistent path -> rejected!
    bad_map = copy.deepcopy(body)
    bad_map["torrents"][0]["file_map"]["config.json"] = "missing.json"
    ev_bad = build_manifest_event(kp, bad_map)
    with pytest.raises(ManifestError, match="mapped torrent file"):
        verify_manifest_event(ev_bad, torrent_bytes=built.raw, enforce_profile_plen=False)

    # F3: Bridged `own` `pf-hybrid-1` release verifies cleanly!
    clean_dir = _make_model_dir(tmp_path / "pf-own")
    own_built = build_profile_torrent(PROFILE_PF_HYBRID, clean_dir, [], repo="org/pf-own")
    own_files = [
        {
            "path": p,
            "size": own_built.file_sizes[p],
            "sha256": own_built.file_hashes[p],
            **({"pieces_root": own_built.file_roots[p]} if own_built.file_roots[p] else {}),
            "role": "weights"
            if p.endswith(".safetensors")
            else ("license" if p == "LICENSE" else "config"),
        }
        for p in ("LICENSE", "config.json", "empty.txt", "model.safetensors")
    ]
    own_body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/pf-own",
        "revision": commit,
        "files": own_files,
        "torrents": [
            {
                "btih": own_built.btih,
                "btmh": own_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "own",
                "file_map": {f["path"]: f["path"] for f in own_files},
            }
        ],
        "torrent_file": make_torrent_file_entry(own_built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": "org/pf-own", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    assert (
        verify_manifest_event(build_manifest_event(kp, own_body), torrent_bytes=own_built.raw)[
            "revision"
        ]
        == commit
    )

    # F3: `pf` torrent with a misaligned excluded file (pads stripped -> shares piece with wanted file) is rejected!
    doc = bdecode(built.raw)
    doc[b"info"][b"files"] = [f for f in doc[b"info"][b"files"] if b"attr" not in f]
    unpadded_total = sum(f[b"length"] for f in doc[b"info"][b"files"])
    doc[b"info"][b"pieces"] = b"\x00" * (-(-unpadded_total // doc[b"info"][b"piece length"]) * 20)
    mis_raw = bencode(doc)
    mis_info = bencode(doc[b"info"])
    mis_body = copy.deepcopy(body)
    mis_body["torrents"][0]["btih"] = hashlib.sha1(mis_info).hexdigest()
    mis_body["torrents"][0]["btmh"] = hashlib.sha256(mis_info).hexdigest()
    mis_body["torrent_file"] = make_torrent_file_entry(mis_raw)
    with pytest.raises(ManifestError, match="misaligned|pad"):
        verify_manifest_event(
            build_manifest_event(kp, mis_body), torrent_bytes=mis_raw, enforce_profile_plen=False
        )

    # G13: v2-only torrent (missing hybrid files + pieces) is rejected for both profiles.
    v2_doc = bdecode(own_built.raw)
    v2_doc[b"info"].pop(b"files")
    v2_doc[b"info"].pop(b"pieces")
    v2_raw, v2_info = bencode(v2_doc), bencode(v2_doc[b"info"])
    v2_body = copy.deepcopy(own_body)
    v2_body["torrents"][0]["btih"] = hashlib.sha1(v2_info).hexdigest()
    v2_body["torrents"][0]["btmh"] = hashlib.sha256(v2_info).hexdigest()
    v2_body["torrent_file"] = make_torrent_file_entry(v2_raw)
    with pytest.raises(ManifestError, match="hybrid v1"):
        verify_manifest_event(build_manifest_event(kp, v2_body), torrent_bytes=v2_raw)

    # G16: pf non-empty mapped file without 64-hex pieces_root is rejected; G5: bad hf_origin.repo rejected.
    no_root = copy.deepcopy(body)
    no_root["files"][0].pop("pieces_root", None)
    with pytest.raises(ManifestError, match="pieces_root"):
        verify_manifest_event(
            build_manifest_event(kp, no_root), torrent_bytes=built.raw, enforce_profile_plen=False
        )
    for bad_hf in ("org/a/b", "../evil", "single"):
        bad_h = copy.deepcopy(body)
        bad_h["hf_origin"]["repo"] = bad_hf
        with pytest.raises(ManifestError):
            verify_manifest_event(
                build_manifest_event(kp, bad_h), torrent_bytes=built.raw, enforce_profile_plen=False
            )

    # G17: deeply nested JSON and out-of-range created_at become validation errors, not crashes.
    for depth in (40, 2000):
        nested = '{"a":' * depth + "1" + "}" * depth
        ev_deep = sign_event(kp, KIND_MANIFEST, nested, [["d", "x@" + commit]], created_at=10)
        with pytest.raises(ManifestError):
            verify_manifest_event(ev_deep)
    with pytest.raises(ValueError):
        Event.from_dict({**ev.to_dict(), "created_at": 1 << 63})

    # P5: pf torrent-side case-fold collision (Config.json vs config.json) is rejected!
    cf_dir = tmp_path / "pf_casefold"
    cf_dir.mkdir()
    (cf_dir / "Config.json").write_bytes(b'{"a":1}')
    (cf_dir / "config.json").write_bytes(b'{"b":2}')
    cf_built = build_profile_torrent(PROFILE_PF_HYBRID, cf_dir, [], repo="org/pf-cf", plen=32768)
    cf_files = [
        {
            "path": "a.json",
            "size": cf_built.file_sizes["Config.json"],
            "sha256": cf_built.file_hashes["Config.json"],
            "pieces_root": cf_built.file_roots["Config.json"],
            "role": "config",
        },
        {
            "path": "b.json",
            "size": cf_built.file_sizes["config.json"],
            "sha256": cf_built.file_hashes["config.json"],
            "pieces_root": cf_built.file_roots["config.json"],
            "role": "config",
        },
    ]
    cf_body = {
        **body,
        "repo": "org/pf-cf",
        "files": cf_files,
        "torrents": [
            {
                "btih": cf_built.btih,
                "btmh": cf_built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"a.json": "Config.json", "b.json": "config.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(cf_built.raw),
        "hf_origin": {"repo": "org/pf-cf", "commit": commit, "upstream_digest_alg": "sha256"},
    }
    with pytest.raises(ManifestError, match="case-fold"):
        verify_manifest_event(
            build_manifest_event(kp, cf_body),
            torrent_bytes=cf_built.raw,
            enforce_profile_plen=False,
        )

    # F3: Replacement adding hf_origin to a pinned native release is rejected!
    ev_nat, nat_body, nat_built = build_native_release(
        kp, clean_dir, repo="nat-m", license_spdx="MIT"
    )
    swapped = copy.deepcopy(nat_body)
    swapped["hf_origin"] = {
        "repo": "org/nat-m",
        "commit": nat_body["revision"],
        "upstream_digest_alg": "sha256",
    }
    swapped["torrent_file"].pop("inline_b64", None)
    with pytest.raises(PinConflictError, match="release type"):
        verify_manifest_event(
            build_manifest_event(kp, swapped), pinned_btmh=nat_built.btmh, pinned_is_bridged=False
        )

    # F8 + F12: missing torrent_file.sha256 and malformed shapes raise ManifestError (never TypeError/SafetyError)
    no_sha = copy.deepcopy(nat_body)
    no_sha["torrent_file"] = {"urls": []}
    with pytest.raises(ManifestError, match="sha256"):
        verify_manifest_event(build_manifest_event(kp, no_sha))

    bad_shape = copy.deepcopy(nat_body)
    bad_shape["files"] = [1]
    with pytest.raises(ManifestError):
        verify_manifest_event(build_manifest_event(kp, bad_shape))

    # P9: JSON null in any revision allow-list field is rejected by both derivation and verification!
    null_nat = copy.deepcopy(nat_body)
    null_nat["base_model"] = None
    with pytest.raises(ManifestError, match="null"):
        derive_native_revision(null_nat)
    with pytest.raises(ManifestError, match="null"):
        verify_manifest_event(build_manifest_event(kp, null_nat))


def test_openface_manifest_role_of_profile_dispatch_and_rejections(tmp_path: Path) -> None:
    """M4 step 2: is_external, hf_origin + of-canonical-1 + role='of', profile-dispatched checks."""
    assert is_external({"role": "own"}) is False
    assert is_external({"role": "pf"}) is True
    assert is_external({"role": "of"}) is True

    kp = KeyPair.generate()
    commit = "a1b2c3d4e5f6" + "0" * 28
    repo = "org/of-model"
    folder = _make_model_dir(
        tmp_path / "of-model",
        extra={".gitattributes": b"*.safetensors filter=lfs\n", "pytorch_model.bin": b"pickle!"},
    )
    built = build_of_torrent(folder, [], repo=repo, revision=commit)
    safe_paths = ("LICENSE", "config.json", "empty.txt", "model.safetensors")
    safe_files = [
        {
            "path": p,
            "size": built.file_sizes[p],
            "sha256": built.file_hashes[p],
            **({"pieces_root": built.file_roots[p]} if built.file_roots[p] else {}),
            "role": "weights"
            if p.endswith(".safetensors")
            else ("license" if p == "LICENSE" else "config"),
        }
        for p in safe_paths
    ]
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": repo,
        "revision": commit,
        "files": safe_files,
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_OF_CANONICAL,
                "role": "of",
                "file_map": {f["path"]: f["path"] for f in safe_files},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev = build_manifest_event(kp, body)
    assert (
        verify_manifest_event(ev, torrent_bytes=built.raw, files_dir=folder)["revision"] == commit
    )

    # Incompatible profile/role/origin pairs are rejected even before checking torrent bytes.
    for prof, role, drop_hf in (
        (PROFILE_PF_HYBRID, "of", False),
        (PROFILE_OF_CANONICAL, "pf", False),
        (PROFILE_OF_CANONICAL, "own", False),
        (PROFILE_NATIVE, "of", False),
        (PROFILE_OF_CANONICAL, "of", True),
    ):
        bad = copy.deepcopy(body)
        bad["torrents"][0]["profile"] = prof
        bad["torrents"][0]["role"] = role
        bad["torrent_file"].pop("inline_b64", None)
        if drop_hf:
            bad.pop("hf_origin")
            bad["revision"] = derive_native_revision(bad)
        with pytest.raises(ManifestError, match="incompatible"):
            verify_manifest_event(build_manifest_event(kp, bad))

    # Non-identity file_map is rejected for role="of".
    ren_dir = tmp_path / "of-ren"
    ren_dir.mkdir()
    (ren_dir / "config-alt.json").write_bytes(b'{"ok":true}')
    ren_built = build_of_torrent(ren_dir, [], repo="org/of-ren", revision=commit)
    ren_body = {
        **body,
        "repo": "org/of-ren",
        "files": [
            {
                "path": "config.json",
                "size": ren_built.file_sizes["config-alt.json"],
                "sha256": ren_built.file_hashes["config-alt.json"],
                "pieces_root": ren_built.file_roots["config-alt.json"],
                "role": "config",
            }
        ],
        "torrents": [
            {
                "btih": ren_built.btih,
                "btmh": ren_built.btmh,
                "profile": PROFILE_OF_CANONICAL,
                "role": "of",
                "file_map": {"config.json": "config-alt.json"},
            }
        ],
        "torrent_file": make_torrent_file_entry(ren_built.raw),
        "hf_origin": {"repo": "org/of-ren", "commit": commit, "upstream_digest_alg": "sha256"},
    }
    with pytest.raises(ManifestError, match="identity"):
        verify_manifest_event(build_manifest_event(kp, ren_body), torrent_bytes=ren_built.raw)

    # Order-conflict OpenFace torrent is rejected by manifest verification.
    oc_dir = tmp_path / "of-oc"
    (oc_dir / "tokenizer").mkdir(parents=True)
    (oc_dir / "tokenizer.json").write_bytes(b'{"a":1}')
    (oc_dir / "tokenizer/sub.json").write_bytes(b'{"b":2}')
    oc_built = build_of_torrent(oc_dir, [], repo="org/of-oc", revision=commit, check_order=False)
    oc_files = [
        {
            "path": p,
            "size": oc_built.file_sizes[p],
            "sha256": oc_built.file_hashes[p],
            "pieces_root": oc_built.file_roots[p],
            "role": "config" if p == "tokenizer/sub.json" else "tokenizer",
        }
        for p in ("tokenizer/sub.json", "tokenizer.json")
    ]
    oc_body = {
        **body,
        "repo": "org/of-oc",
        "files": oc_files,
        "torrents": [
            {
                "btih": oc_built.btih,
                "btmh": oc_built.btmh,
                "profile": PROFILE_OF_CANONICAL,
                "role": "of",
                "file_map": {f["path"]: f["path"] for f in oc_files},
            }
        ],
        "torrent_file": make_torrent_file_entry(oc_built.raw),
        "hf_origin": {"repo": "org/of-oc", "commit": commit, "upstream_digest_alg": "sha256"},
    }
    with pytest.raises(ManifestError, match="conflicts"):
        verify_manifest_event(build_manifest_event(kp, oc_body), torrent_bytes=oc_built.raw)


def test_hybrid_manifest_validates_trackers_web_seeds_and_urls_keeping_of_interop(
    tmp_path: Path,
) -> None:
    """PR1 (#32): hybrid manifest trackers/web_seeds/urls must be bounded list[str]; of interop kept."""
    kp = KeyPair.generate()
    src = tmp_path / "src"
    src.mkdir()
    (src / "config.json").write_bytes(b'{"ok":true}\n')
    ev, body, built = build_native_release(
        kp,
        src,
        repo="org/tracker-bounds",
        license_spdx="MIT",
        trackers=["https://tracker.openface.co/announce"],
        web_seeds=["https://openface.co/ws/"],
    )
    # of interop: hybrid manifest containing openface.co in trackers/web_seeds still verifies
    assert verify_manifest_event(ev, torrent_bytes=built.raw)["repo"] == "org/tracker-bounds"

    for mut_field, bad_val in (
        ("trackers", 123),
        ("trackers", None),
        ("trackers", "https://t.example/announce"),
        ("trackers", [123]),
        ("trackers", [f"https://t{i}.example/announce" for i in range(65)]),
        ("trackers", ["https://t.example/" + "a" * 1020]),
        ("web_seeds", 456),
        ("web_seeds", [None]),
        ("web_seeds", [f"https://ws{i}.example/" for i in range(33)]),
    ):
        bad = copy.deepcopy(body)
        bad[mut_field] = bad_val
        with pytest.raises(ManifestError):
            verify_manifest_event(build_manifest_event(kp, bad), torrent_bytes=built.raw)

    bad_urls = copy.deepcopy(body)
    bad_urls["torrent_file"]["urls"] = "not-a-list"
    with pytest.raises(ManifestError):
        verify_manifest_event(build_manifest_event(kp, bad_urls), torrent_bytes=built.raw)


def test_pinned_runtime_pack_manifest_pull_adopt_and_disk_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D2/D3: manifest, publish, pull cache write, adopt recheck enforce exact pin; ext-btv1 stays closed."""
    from shardbee import safety
    from shardbee.adopt import SnapshotIntegrityError, _verify_snapshot_sync
    from shardbee.manifest import build_ext_v1_manifest
    from shardbee.pull import _write_hf_cache

    pack, payload = "models/ar.tzf.gz", b"\x1f\x8b\x08\x00" + b"P" * 4096
    sha, kp = hashlib.sha256(payload).hexdigest(), KeyPair.generate()
    monkeypatch.setattr(safety, "PINNED_RUNTIME_PACKS", {pack: (len(payload), sha)})
    src = _make_model_dir(tmp_path / "m", extra={pack: payload})
    ev, body, built = build_native_release(kp, src, repo="tinyasr-synth", license_spdx="MIT")
    verified = verify_manifest_event(ev, torrent_bytes=built.raw, files_dir=src)
    pf = next(f for f in verified["files"] if f["path"] == pack)
    assert (pf["size"], pf["sha256"], pf["role"]) == (len(payload), sha, "weights")

    # Pull cache write and adopt snapshot verification accept valid pack and reject tampered pack.
    cache_root = tmp_path / "hf_cache"
    assert pack in _write_hf_cache(cache_root, "org/tinyasr", "main", body["revision"], body, {}, src)
    repo_cache = cache_root / "models--org--tinyasr"
    snap_dir = repo_cache / "snapshots" / body["revision"]
    _, _, adopted_paths = _verify_snapshot_sync(
        repo_cache, snap_dir, ev, body, built.raw, pin_info=(built.btmh, False), partial=False, enforce_profile_plen=True
    )
    assert pack in adopted_paths
    (src / pack).write_bytes(payload[:-1] + b"X")
    for fn in (
        lambda: verify_manifest_event(ev, torrent_bytes=built.raw, files_dir=src),
        lambda: _write_hf_cache(tmp_path / "hf2", "org/tinyasr", "main", body["revision"], body, {}, src),
    ):
        with pytest.raises((ManifestError, safety.SafetyError)):
            fn()
    (repo_cache / "blobs" / sha).write_bytes(payload[:-1] + b"X")
    with pytest.raises(SnapshotIntegrityError):
        _verify_snapshot_sync(
            repo_cache, snap_dir, ev, body, built.raw, pin_info=(built.btmh, False), partial=False, enforce_profile_plen=True
        )

    for mut in ({"size": len(payload) - 1}, {"size": 0}, {"sha256": "0" * 64}, {"role": "config"}):
        bad = copy.deepcopy(body)
        for f in bad["files"]:
            if f["path"] == pack:
                f.update(mut)
                if f["size"] == 0:
                    f.pop("pieces_root", None)
        bad["revision"] = derive_native_revision(bad)
        with pytest.raises(ManifestError):
            verify_manifest_event(build_manifest_event(kp, bad))
    with pytest.raises(safety.SafetyError):
        build_ext_v1_manifest(kp, repo="ext/tinyasr", btih="a" * 40, license_spdx="MIT", files=[{"path": pack, "size": len(payload), "role": "weights"}])
    ev_ext_ok, body_ext = build_ext_v1_manifest(kp, repo="ext/tinyasr", btih="a" * 40, license_spdx="MIT", files=[])
    body_ext["files"] = [{"path": pack, "size": len(payload), "role": "weights"}]
    with pytest.raises(ManifestError):
        verify_manifest_event(build_manifest_event(kp, body_ext, created_at=ev_ext_ok.created_at))
