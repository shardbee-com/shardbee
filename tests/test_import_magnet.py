"""M9 Step 6 tests: `shardbee import magnet` CLI and pure-Python ext-btv1-1 magnet importer."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from shardbee import safety
from shardbee.cli import main as cli_main
from shardbee.constants import (
    KIND_MANIFEST,
    KIND_NIP35_TORRENT,
    KIND_REFS,
    PRIMARY_TRACKER_ANNOUNCE,
    PROFILE_EXT_BTV1,
    ROLE_EXT,
    get_paths,
)
from shardbee.importer_magnet import import_magnet
from shardbee.nostr.keys import KeyPair
from shardbee.publish import keygen
from shardbee.store import Store
from shardbee.torrent.profile import bencode
from tests.fakes.relay import FakeRelay


def _make_v1_torrent(
    name: str,
    files: dict[str, bytes],
    *,
    piece_len: int = 16384,
    announce: str = "https://tracker.example/announce",
    announce_list: list[list[str]] | None = None,
) -> tuple[bytes, str]:
    file_list = []
    stream = bytearray()
    for rel, data in files.items():
        file_list.append(
            {b"length": len(data), b"path": [p.encode("utf-8") for p in rel.split("/")]}
        )
        stream.extend(data)
    pieces = bytearray()
    for off in range(0, len(stream), piece_len):
        pieces.extend(hashlib.sha1(stream[off : off + piece_len]).digest())
    info = {
        b"name": name.encode("utf-8"),
        b"piece length": piece_len,
        b"pieces": bytes(pieces),
        b"files": file_list,
    }
    info_bytes = bencode(info)
    btih = hashlib.sha1(info_bytes).hexdigest()
    doc: dict[bytes, object] = {
        b"announce": announce.encode("utf-8"),
        b"info": info,
    }
    if announce_list is not None:
        doc[b"announce-list"] = [[u.encode("utf-8") for u in tier] for tier in announce_list]
    return bencode(doc), btih


def test_import_magnet_hex_publish_and_store(tmp_path: Path) -> None:
    paths = get_paths(tmp_path)
    kp = keygen(paths)
    btih = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    uri = (
        f"magnet:?xt=urn:btih:{btih.upper()}"
        "&dn=Mistral-Small-3"
        f"&tr={quote('https://openface.co/announce', safe='')}"
        f"&tr={quote('udp://tracker.opentrackr.org:1337/announce', safe='')}"
    )

    async def _run() -> None:
        async with FakeRelay() as relay:
            res = await import_magnet(
                uri,
                repo="mistralai/Mistral-Small-3-Instruct",
                license_spdx="apache-2.0",
                paths=paths,
                keypair=kp,
                summary="Official Mistral Small 3 release",
                source_url="https://mistral.ai/news/mistral-small-3/",
                creator="Mistral AI",
                trackers=["https://sub.openface.co/t", "https://extra.tracker.example/announce"],
                relays=[relay.url],
                allow_loopback=True,
                created_at=1_750_000_000,
            )
            assert res.btih == btih
            assert res.revision == btih
            assert res.license == "Apache-2.0"
            assert res.role == ROLE_EXT
            assert res.profile == PROFILE_EXT_BTV1
            assert res.total_bytes is None
            assert res.files == ()
            assert res.trackers[0] == PRIMARY_TRACKER_ANNOUNCE
            assert "https://extra.tracker.example/announce" in res.trackers
            assert "udp://tracker.opentrackr.org:1337/announce" in res.trackers
            assert all("openface.co" not in t.lower() for t in res.trackers)
            assert "openface.co" not in res.magnet_uri.lower()
            assert res.warnings

            # Relay received Kind 33003 + Kind 33004 ONLY (never Kind 2003!)
            kinds = {ev.kind for ev in relay.all_events()}
            assert kinds == {KIND_MANIFEST, KIND_REFS}
            assert KIND_NIP35_TORRENT not in kinds
            assert res.relay_results["manifest"][relay.url][0] is True
            assert res.relay_results["refs"][relay.url][0] is True

            # Registry entry is clean and complete
            assert res.registry_entry["btih"] == btih
            assert res.registry_entry["creator"] == "Mistral AI"
            assert res.registry_entry["repo"] == "mistralai/Mistral-Small-3-Instruct"
            assert res.registry_entry["license"] == "Apache-2.0"
            assert res.registry_entry["trackers"][0] == PRIMARY_TRACKER_ANNOUNCE
            assert "openface.co" not in json.dumps(res.registry_entry).lower()

            # Store persisted manifest & ext_btv1 pin
            with Store(paths.db_path) as st:
                pin = st.get_revision_pin_details(kp.pubkey_hex, res.repo, btih)
                assert pin is not None
                pin_btmh, _pin_bridged, pin_kind = pin
                assert pin_kind == "ext_btv1"
                assert pin_btmh == ""

    asyncio.run(_run())


def test_import_magnet_base32_and_torrent_inspection(tmp_path: Path) -> None:
    raw_t, btih = _make_v1_torrent(
        "qwen-gguf",
        {
            "config.json": b'{"arch": "qwen"}\n',
            "model.gguf": b"GGUF" + b"\x00" * 128,
        },
        announce="https://openface.co/announce",
        announce_list=[["https://tracker.good.example/announce", "https://api.openface.co/a"]],
    )
    t_path = tmp_path / "qwen.torrent"
    t_path.write_bytes(raw_t)
    b32_btih = base64.b32encode(bytes.fromhex(btih)).decode("ascii")
    assert len(b32_btih) == 32
    uri = f"magnet:?xt=urn:btih:{b32_btih}&dn=Qwen-GGUF"

    res = asyncio.run(
        import_magnet(
            uri,
            repo="org/qwen-gguf",
            license_spdx="MIT",
            paths=get_paths(tmp_path),
            torrent_file=t_path,
            dry_run=True,
        )
    )
    assert res.dry_run is True
    assert res.btih == btih
    assert len(res.files) == 2
    assert res.total_bytes == len(b'{"arch": "qwen"}\n') + 132
    assert res.trackers[0] == PRIMARY_TRACKER_ANNOUNCE
    assert "https://tracker.good.example/announce" in res.trackers
    assert all("openface.co" not in t.lower() for t in res.trackers)
    # dry_run created no local store
    assert not get_paths(tmp_path).db_path.exists()


def test_import_magnet_rejects_mixed_unsafe_torrent_bad_license_and_openface(
    tmp_path: Path,
) -> None:
    paths = get_paths(tmp_path)
    kp = KeyPair.generate()
    btih = "c" * 40
    btmh = "d" * 64

    # 1. Reject mixed btih+btmh magnet clearly
    mixed_uri = f"magnet:?xt=urn:btih:{btih}&xt=urn:btmh:1220{btmh}"
    with pytest.raises(ValueError, match="mixed btih\\+btmh"):
        asyncio.run(
            import_magnet(
                mixed_uri,
                repo="org/mixed",
                license_spdx="MIT",
                paths=paths,
                keypair=kp,
                dry_run=True,
            )
        )

    # 2. Reject v2-only magnet
    v2_uri = f"magnet:?xt=urn:btmh:1220{btmh}"
    with pytest.raises(ValueError, match="not supported for ext-btv1-1"):
        asyncio.run(
            import_magnet(
                v2_uri, repo="org/v2", license_spdx="MIT", paths=paths, keypair=kp, dry_run=True
            )
        )

    # 3. Custom and omitted licenses succeed; openface.co in license stays rejected
    custom_res = asyncio.run(
        import_magnet(
            f"magnet:?xt=urn:btih:{btih}",
            repo="mistralai/Mistral-Nano",
            license_spdx="MiSTRAL 5 MEOW",
            paths=paths,
            keypair=kp,
            dry_run=True,
        )
    )
    assert custom_res.license == "MiSTRAL 5 MEOW"
    prop_res = asyncio.run(
        import_magnet(
            f"magnet:?xt=urn:btih:{btih}",
            repo="org/prop",
            license_spdx="Proprietary-NC",
            paths=paths,
            keypair=kp,
            dry_run=True,
        )
    )
    assert prop_res.license == "Proprietary-NC"
    omitted_res = asyncio.run(
        import_magnet(
            f"magnet:?xt=urn:btih:{btih}",
            repo="org/omitted-lic",
            paths=paths,
            keypair=kp,
            dry_run=True,
        )
    )
    assert omitted_res.license == "unspecified"
    with pytest.raises(ValueError, match="disallowed host"):
        asyncio.run(
            import_magnet(
                f"magnet:?xt=urn:btih:{btih}",
                repo="org/badlic",
                license_spdx="https://openface.co/license",
                paths=paths,
                keypair=kp,
                dry_run=True,
            )
        )

    # 4. Reject openface source_url or summary
    with pytest.raises(ValueError, match="disallowed host"):
        asyncio.run(
            import_magnet(
                f"magnet:?xt=urn:btih:{btih}",
                repo="org/badurl",
                license_spdx="MIT",
                source_url="https://openface.co/models/x",
                paths=paths,
                keypair=kp,
                dry_run=True,
            )
        )
    with pytest.raises(ValueError, match="disallowed host"):
        asyncio.run(
            import_magnet(
                f"magnet:?xt=urn:btih:{btih}",
                repo="org/badsum",
                license_spdx="MIT",
                summary="mirrored from openface.co",
                paths=paths,
                keypair=kp,
                dry_run=True,
            )
        )

    # 5. Reject .torrent containing unsafe .pth pickle file
    unsafe_raw, unsafe_btih = _make_v1_torrent(
        "mistral-legacy",
        {"consolidated.00.pth": b"PK\x03\x04pickle", "params.json": b"{}"},
    )
    unsafe_path = tmp_path / "unsafe.torrent"
    unsafe_path.write_bytes(unsafe_raw)
    with pytest.raises(safety.SafetyError):
        asyncio.run(
            import_magnet(
                f"magnet:?xt=urn:btih:{unsafe_btih}",
                repo="mistralai/legacy-pth",
                license_spdx="Apache-2.0",
                torrent_file=unsafe_path,
                paths=paths,
                keypair=kp,
                dry_run=True,
            )
        )

    # 6. Reject .torrent with mismatched btih
    good_raw, _good_btih = _make_v1_torrent("safe", {"model.safetensors": b"\x00" * 64})
    good_path = tmp_path / "good.torrent"
    good_path.write_bytes(good_raw)
    with pytest.raises(ValueError, match="infohash mismatch"):
        asyncio.run(
            import_magnet(
                f"magnet:?xt=urn:btih:{'e' * 40}",
                repo="org/mismatch",
                license_spdx="Apache-2.0",
                torrent_file=good_path,
                paths=paths,
                keypair=kp,
                dry_run=True,
            )
        )


def test_cli_import_magnet_end_to_end_and_emit_registry_entry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    btih = "f" * 40
    uri = f"magnet:?xt=urn:btih:{btih}&dn=Test-Model"

    # Dry-run with --emit-registry-entry works even without prior keygen
    rc = cli_main(
        [
            "--home",
            str(tmp_path),
            "import",
            "magnet",
            uri,
            "--repo",
            "mistralai/Test-Small",
            "--license",
            "Apache-2.0",
            "--creator",
            "Mistral AI",
            "--source-url",
            "https://mistral.ai/news/test/",
            "--summary",
            "Test dry-run entry",
            "--emit-registry-entry",
            "--dry-run",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["btih"] == btih
    assert payload["trackers"][0] == PRIMARY_TRACKER_ANNOUNCE
    assert payload["registry_entry"]["creator"] == "Mistral AI"
    assert payload["registry_entry"]["btih"] == btih
    assert payload["registry_entry"]["source_url"] == "https://mistral.ai/news/test/"

    # Live publish via CLI with keygen + FakeRelay
    keygen(get_paths(tmp_path))

    async def _run_relay_cli() -> None:
        async with FakeRelay() as relay:
            # Invoke via thread or directly since FakeRelay runs on this event loop!
            res_code = await asyncio.to_thread(
                cli_main,
                [
                    "--home",
                    str(tmp_path),
                    "import",
                    "magnet",
                    uri,
                    "--repo",
                    "mistralai/Test-Small",
                    "--license",
                    "Apache-2.0",
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            assert res_code == 0
            out = json.loads(capsys.readouterr().out)
            assert out["dry_run"] is False
            assert out["publication_status"] == "published"
            assert out["relay_acks"]["manifest"]["accepted"] == 1
            assert out["relay_acks"]["refs"]["accepted"] == 1
            assert "registry_entry" not in out

    asyncio.run(_run_relay_cli())

    # Mistral-shaped v1 torrent (4 safetensors + .nfo + .sha256) with custom license emits files in registry_entry
    mistral_raw, mistral_btih = _make_v1_torrent(
        "Mistral-Nano",
        {
            "model-00001-of-00004.safetensors": b"W" * 512,
            "model-00002-of-00004.safetensors": b"W" * 512,
            "model-00003-of-00004.safetensors": b"W" * 512,
            "model-00004-of-00004.safetensors": b"W" * 512,
            "release.nfo": b"Mistral Nano release notes\n",
            "model.safetensors.sha256": b"0" * 64 + b"  model-00001-of-00004.safetensors\n",
        },
    )
    mistral_path = tmp_path / "mistral-nano.torrent"
    mistral_path.write_bytes(mistral_raw)
    rc_m = cli_main(
        [
            "--home",
            str(tmp_path),
            "import",
            "magnet",
            f"magnet:?xt=urn:btih:{mistral_btih}",
            "--repo",
            "mistralai/Mistral-Nano",
            "--license",
            "MiSTRAL 5 MEOW",
            "--torrent",
            str(mistral_path),
            "--creator",
            "Mistral AI",
            "--emit-registry-entry",
            "--dry-run",
        ]
    )
    assert rc_m == 0
    m_out = json.loads(capsys.readouterr().out)
    assert m_out["btih"] == mistral_btih
    assert m_out["license"] == "MiSTRAL 5 MEOW"
    assert m_out["file_count"] == 6
    reg_files = m_out["registry_entry"]["files"]
    assert len(reg_files) == 6
    assert {f["path"]: f["role"] for f in reg_files}["release.nfo"] == "doc"
    assert {f["path"]: f["role"] for f in reg_files}["model.safetensors.sha256"] == "doc"

    # CLI import magnet with omitted --license succeeds with "unspecified"
    rc_u = cli_main(
        [
            "--home",
            str(tmp_path),
            "import",
            "magnet",
            f"magnet:?xt=urn:btih:{btih}",
            "--repo",
            "org/no-lic-cli",
            "--dry-run",
        ]
    )
    assert rc_u == 0
    u_out = json.loads(capsys.readouterr().out)
    assert u_out["license"] == "unspecified"


def test_import_magnet_basalt_npz_gitattributes_and_nested_refusal(tmp_path: Path) -> None:
    """Target basalt+npz+.gitattributes v1 torrent imports with warnings; nested/.env refused."""
    raw_t, btih = _make_v1_torrent(
        "DeepSeek-Basalt",
        {
            "DeepSeek-V4.1.basalt": b"B" * 256,
            "abliteration-edit.npz": b"N" * 64,
            "LICENSE": b"MIT\n",
            "NOTICE": b"Notice\n",
            "README.md": b"# Model\n",
            ".gitattributes": b"*.basalt filter=lfs\n",
        },
    )
    t_path = tmp_path / "target.torrent"
    t_path.write_bytes(raw_t)
    res = asyncio.run(
        import_magnet(
            f"magnet:?xt=urn:btih:{btih}",
            repo="aesoteric/DeepSeek-Basalt",
            license_spdx="MIT",
            paths=get_paths(tmp_path),
            torrent_file=t_path,
            dry_run=True,
        )
    )
    roles = {f["path"]: f["role"] for f in res.files}
    assert roles == {
        ".gitattributes": "doc",
        "DeepSeek-V4.1.basalt": "weights",
        "LICENSE": "license",
        "NOTICE": "license",
        "README.md": "doc",
        "abliteration-edit.npz": "config",
    }
    assert "this torrent includes .gitattributes; it will be listed as a document" in res.warnings
    assert (
        "This torrent lists an NPZ file. Its contents cannot be checked from torrent metadata. "
        "ShardBee seedboxes check the file when the download completes."
    ) in res.warnings

    # Nested sub/.gitattributes and root .env stay refused.
    for bad_rel in ("sub/.gitattributes", ".env"):
        bad_raw, bad_btih = _make_v1_torrent(
            "bad-hidden",
            {"model.basalt": b"B" * 64, bad_rel: b"nope\n"},
        )
        bad_path = tmp_path / f"{bad_rel.replace('/', '_')}.torrent"
        bad_path.write_bytes(bad_raw)
        with pytest.raises(safety.SafetyError):
            asyncio.run(
                import_magnet(
                    f"magnet:?xt=urn:btih:{bad_btih}",
                    repo="org/bad-hidden",
                    license_spdx="MIT",
                    paths=get_paths(tmp_path),
                    torrent_file=bad_path,
                    dry_run=True,
                )
            )
