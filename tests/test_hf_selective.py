"""TDD tests for selective on-demand GGUF HF imports."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sqlite3
import subprocess
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from aiohttp import test_utils

from shardbee import net
from shardbee.catalog import indexer as cat_indexer
from shardbee.catalog import og as cat_og
from shardbee.catalog.demo import _pack_model
from shardbee.catalog.indexer import CatalogConfig
from shardbee.catalog.server import CatalogServer
from shardbee.constants import (
    CURATOR_HF_IMPORTS_D,
    CURATOR_HF_IMPORTS_SCHEMA,
    CURATOR_TRUST_D,
    HF_SELECTED_EXT_SOURCE,
    KIND_CURATOR_DOC,
    NOSTR_CONTROL_TAG,
    get_paths,
)
from shardbee.crawler.cli import CrawlerConfig, CrawlerRunner
from shardbee.crawler.hfstream import HFSkippedError, inspect_hf_repo, stream_build_hf_torrent
from shardbee.crawler.publisher import CrawlerPublisher
from shardbee.crawler.state import CrawlerState
from shardbee.curator import (
    MAX_HF_IMPORT_REQUESTS,
    CuratorError,
    build_crawler_status_event,
    build_curator_hf_imports_event,
    verify_curator_event,
)
from shardbee.manifest import build_manifest_event, build_refs_event, jcs_canonicalize
from shardbee.nostr.event import Event, sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.pull import pull_to_hf_cache
from shardbee.seedbox import Seedbox, SeedboxConfig, parse_byte_size
from shardbee.webseed_shim import WebSeedShim
from tests.fakes.hf import FakeHF
from tests.fakes.relay import FakeRelay
from tests.test_catalog_downloads import _build_custom_torrent_and_manifest
from tests.test_catalog_guard import _offer
from tests.test_curate_cli import _run_json, _setup_home, _ThreadedFakeRelay
from tests.test_proxy import _ProxyHarness

_COMMIT_A, _COMMIT_B = "a" * 40, "b" * 40


def _write_paths(tmp_path: Path, name: str, data: str | bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data) if isinstance(data, bytes) else p.write_text(data, encoding="utf-8")
    return p


def _req(
    crawler_pk: str,
    rid: str,
    *,
    repo: str = "org/model-gguf",
    rev: str = _COMMIT_A,
    ts: int = 1_750_000_000,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "crawler": crawler_pk,
        "request_id": rid,
        "repo": repo,
        "revision": rev,
        "requested_at": ts,
        **extra,
    }


def _curate(
    capsys: pytest.CaptureFixture[str], home: Path, relay: _ThreadedFakeRelay, *args: str
) -> tuple[int, dict[str, Any]]:
    argv = [
        "curate",
        "--json",
        *args,
        "--home",
        str(home),
        "--relay",
        relay.url,
        "--allow-loopback",
    ]
    return _run_json(capsys, argv)


def _status_job(rid: str, *, repo: str = "org/model-gguf", rev: str = _COMMIT_A) -> dict[str, Any]:
    return {
        "request_id": rid,
        "repo": repo,
        "revision": rev,
        "commit": rev,
        "state": "published",
        "bytes_done": 1,
        "bytes_total": 1,
        "btih": "1" * 40,
        "btmh": "2" * 64,
        "reason": "",
    }


def _make_gguf(size: int, tag: bytes = b"A") -> bytes:
    hdr = b"GGUF" + (3).to_bytes(4, "little") + (0).to_bytes(16, "little")
    return hdr + (tag * max(0, size - len(hdr)))


def _seed_tiny_gguf_hf(
    hf: FakeHF, repo: str, commit: str, *, include_engram_doc: bool = True
) -> tuple[dict[str, bytes], bytes]:
    shared_eng = _make_gguf(300_000, b"E")
    files_map: dict[str, bytes] = {
        "LICENSE": b"Apache-2.0\n",
        "README.md": b"# Tiny GGUF\n\nSelected GGUF release.\n",
        "UD-A/M-00001-of-00002.gguf": _make_gguf(300_000, b"A"),
        "UD-A/M-00002-of-00002.gguf": shared_eng,
        "UD-B/M-00001-of-00002.gguf": _make_gguf(300_000, b"B"),
        "UD-B/M-00002-of-00002.gguf": shared_eng,
        "mmproj-F16.gguf": _make_gguf(40_000, b"M"),
    }
    if include_engram_doc:
        files_map["engram/README.md"] = b"# Engram\n"
    hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
    for rel, data in files_map.items():
        hf.add_file(repo, commit, rel, data, is_lfs=rel.endswith(".gguf"))
    hf.add_file(repo, commit, "Q8_0/excluded.gguf", _make_gguf(400_000, b"X"), is_lfs=True)
    hf.add_file(repo, commit, "scripts/skip.py", b"print('no')\n", is_lfs=False)
    return files_map, shared_eng


def _job(
    jid: str, repo: str, rev: str, mode: int, pjson: str = "", cur: str = ""
) -> dict[str, Any]:
    return {
        "job_id": jid,
        "request_id": jid,
        "curator": cur,
        "repo": repo,
        "revision": rev,
        "is_ondemand": mode,
        "include_paths_json": pjson,
        "max_size_bytes": 0,
    }


def _crawler_cfg(
    state_dir: Path, relay_url: str, curator_pk: str, hf_url: str, *, blob_dir: Path | None = None
) -> CrawlerConfig:
    return CrawlerConfig(
        state_dir=state_dir,
        relays=(relay_url,),
        curators=(curator_pk,),
        hf_endpoint=hf_url,
        torrent_blob_dir=blob_dir,
        allow_loopback=True,
        enable_hf_trending=False,
        hf_rate_bps=0,
        hf_daily_budget_bytes=50_000_000,
        pace_s=0.0,
    )


def test_slice1_signed_request_validation_and_cli_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Slice 1: --files-from canonicalizes include_paths, rejects bad inputs/overflow, clear-selective-imports preserves full & pins."""
    home, kp = _setup_home(tmp_path)
    kp_c, kp_o = KeyPair.generate(), KeyPair.generate()
    unsorted = [
        "UD-Q4_K_XL/M-00002-of-00002.gguf",
        "README.md",
        "UD-Q4_K_XL/M-00001-of-00002.gguf",
        "mmproj-BF16.gguf",
        "LICENSE",
        "engram/README.md",
    ]
    valid_list = _write_paths(tmp_path, "paths.txt", "\n".join(unsorted) + "\n")
    expected = sorted(unsorted)

    bad_payloads: list[tuple[Any, dict[str, Any]]] = [
        (None, {}),
        ([], {}),
        ("m.gguf", {}),
        ([123], {}),
        ([".hidden.gguf", "m.gguf"], {}),
        (["UD-*/*.gguf"], {}),
        (["UD-[01]/m.gguf"], {}),
        (["model.safetensors"], {}),
        (["config.json", "m.gguf"], {}),
        (["run.py", "m.gguf"], {}),
        (["mmproj-BF16.gguf"], {}),
        (["UD-Q4/m-00001-of-00002.gguf"], {}),
        (["UD-Q4/m-00000-of-00001.gguf", "UD-Q4/m-00001-of-00001.gguf"], {}),
        (["UD-Q4/m-1-of-2.gguf", "UD-Q4/m-2-of-2.gguf"], {}),
        (["m.gguf"], {"rev": "main"}),
        (["m.gguf"], {"repo": "datasets/org/ds"}),
        ([f"f{i:03d}.gguf" for i in range(129)], {}),
        ([f"{'a' * 70}/{i:03d}.gguf" for i in range(110)], {}),
    ]
    for i, (paths, kw) in enumerate(bad_payloads):
        with pytest.raises(CuratorError):
            build_curator_hf_imports_event(
                kp, [_req(kp_c.pubkey_hex, f"r{i}", include_paths=paths, **kw)]
            )

    ev_ok, body_ok = build_curator_hf_imports_event(
        kp, [_req(kp_c.pubkey_hex, "ok", include_paths=list(reversed(expected)))]
    )
    assert body_ok["requests"][0]["include_paths"] == expected
    assert (
        verify_curator_event(ev_ok, expected_d=CURATOR_HF_IMPORTS_D)[2]["requests"][0][
            "include_paths"
        ]
        == expected
    )
    unsorted_doc = {
        "schema": CURATOR_HF_IMPORTS_SCHEMA,
        "requests": [_req(kp_c.pubkey_hex, "u", include_paths=["z.gguf", "a.gguf"])],
    }
    ev_u = sign_event(
        kp,
        KIND_CURATOR_DOC,
        jcs_canonicalize(unsorted_doc),
        [["d", CURATOR_HF_IMPORTS_D], ["t", NOSTR_CONTROL_TAG]],
    )
    with pytest.raises(CuratorError):
        verify_curator_event(ev_u, expected_d=CURATOR_HF_IMPORTS_D)
    big_paths = [f"{'p' * 55}/{i:03d}.gguf" for i in range(110)]
    with pytest.raises(CuratorError):
        build_curator_hf_imports_event(
            kp, [_req(kp_c.pubkey_hex, f"b{i}", include_paths=big_paths) for i in range(10)]
        )
    assert (
        "include_paths"
        not in build_curator_hf_imports_event(kp, [_req(kp_c.pubkey_hex, "full")])[1]["requests"][0]
    )

    bad_files = [
        _write_paths(tmp_path, "over.txt", b"a.gguf\n" * 10_000),
        _write_paths(tmp_path, "bad.txt", b"\xff\xfe.gguf\n"),
        _write_paths(tmp_path, "blank.txt", "a.gguf\n\nb.gguf\n"),
        _write_paths(tmp_path, "crlf.txt", b"a.gguf\r\n"),
    ]
    with _ThreadedFakeRelay() as relay:
        spec_a = f"org/model-gguf@{_COMMIT_A}"
        for bf in bad_files:
            args = (
                "import-hf",
                spec_a,
                "--crawler",
                kp_c.npub,
                "--files-from",
                str(bf),
                "--init",
                "--dry-run",
            )
            rc, err = _curate(capsys, home, relay, *args)
            assert rc == 1 and err["ok"] is False
        sel_args = (
            "import-hf",
            spec_a,
            "--crawler",
            kp_c.npub,
            "--files-from",
            str(valid_list),
            "--max-size",
            "731",
            "--pin",
            "--init",
        )
        rc, dry = _curate(capsys, home, relay, *sel_args, "--dry-run")
        assert rc == 0 and dry["ok"] is True and dry["hf_imports"]["dry_run"] is True
        assert dry["hf_imports"]["body"]["requests"][0]["include_paths"] == expected
        assert dry["hf_imports"]["body"]["requests"][0]["max_size_gb"] == 731
        assert (
            dry["trust_pin"]["body"]["seedbox_pins"] == ["org/model-gguf"]
            and relay.all_events() == []
        )

        rc, full_res = _curate(
            capsys,
            home,
            relay,
            "import-hf",
            "org/full-model@main",
            "--crawler",
            kp_c.npub,
            "--init",
        )
        assert rc == 0 and "include_paths" not in full_res["hf_imports"]["body"]["requests"][0]
        rc, sel_res = _curate(capsys, home, relay, *sel_args)
        assert (
            rc == 0
            and sel_res["hf_imports"]["readback_verified"] is True
            and sel_res["trust_pin"]["readback_verified"] is True
        )

        rc, clr_dry = _curate(capsys, home, relay, "clear-selective-imports", "--dry-run")
        assert rc == 0 and clr_dry["removed_count"] == 1 and clr_dry["remaining_count"] == 1
        rc, clr = _curate(capsys, home, relay, "clear-selective-imports")
        assert (
            rc == 0
            and clr["removed_count"] == 1
            and clr["body"]["requests"][0]["repo"] == "org/full-model"
            and clr["readback_verified"] is True
        )
        rc, shown = _curate(capsys, home, relay, "show")
        assert (
            rc == 0
            and "org/model-gguf" in shown["documents"][CURATOR_TRUST_D]["body"]["seedbox_pins"]
        )

        home2, kp2 = _setup_home(tmp_path, "home2")
        reqs20 = [
            _req(
                kp_o.pubkey_hex if i == 0 else kp_c.pubkey_hex, f"req{i:02d}", ts=1_750_000_000 + i
            )
            for i in range(MAX_HF_IMPORT_REQUESTS)
        ]
        relay.inject(build_curator_hf_imports_event(kp2, reqs20, created_at=1_750_000_100)[0])
        budget = {"day": "2026-12-28", "used_bytes": 0, "limit_bytes": 1000}
        cap_args = (
            "import-hf",
            f"org/model-gguf@{_COMMIT_B}",
            "--crawler",
            kp_c.npub,
            "--files-from",
            str(valid_list),
        )

        def _inject_st(rid: str, ts: int) -> None:
            relay.inject(
                build_crawler_status_event(
                    kp_c,
                    pending_total=0,
                    hf_jobs=[_status_job(rid)],
                    hf_budget=budget,
                    created_at=ts,
                )[0]
            )

        _inject_st("req00", 1_750_000_200)
        assert _curate(capsys, home2, relay, *cap_args)[0] == 1
        _inject_st("req01", 1_750_000_300)
        rc, cap_ok = _curate(capsys, home2, relay, *cap_args)
        rids = [r["request_id"] for r in cap_ok["hf_imports"]["body"]["requests"]]
        assert rc == 0 and len(rids) == MAX_HF_IMPORT_REQUESTS
        assert "req01" not in rids and "req00" in rids


def test_slice2_inspection_48_path_scale_gates_and_streaming(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Slice 2: 48-path 730.85 GB metadata scale, root doc/split/conflict gates, and duplicate multi-piece streaming."""
    engram_shas = [hashlib.sha256(f"engram-{k}".encode()).hexdigest() for k in range(3)]
    doc_sizes = {"LICENSE": 11_357, "README.md": 25_000, "engram/README.md": 4_100}
    siblings: list[dict[str, Any]] = [
        {"rfilename": p, "size": sz, "blobId": hashlib.sha1(p.encode()).hexdigest()}
        for p, sz in doc_sizes.items()
    ]
    sel_paths = list(doc_sizes)
    target_total, mm_sz, eng_sz = 730_849_254_122, 1_500_000_000, 10_000_000_000
    base_p1, extra_p1 = divmod(target_total - sum(doc_sizes.values()) - 3 * mm_sz - 21 * eng_sz, 21)
    for i in range(21):
        fld = f"UD-Q{i:02d}_K_XL"
        p1, p2 = f"{fld}/M-{fld}-00001-of-00002.gguf", f"{fld}/M-{fld}-00002-of-00002.gguf"
        siblings.append(
            {
                "rfilename": p1,
                "lfs": {
                    "sha256": hashlib.sha256(f"p1-{i}".encode()).hexdigest(),
                    "size": base_p1 + (i < extra_p1),
                },
            }
        )
        siblings.append({"rfilename": p2, "lfs": {"sha256": engram_shas[i % 3], "size": eng_sz}})
        sel_paths.extend((p1, p2))
    for i, tag in enumerate(("F16", "BF16", "F32")):
        mp = f"mmproj-{tag}.gguf"
        siblings.append(
            {
                "rfilename": mp,
                "lfs": {"sha256": hashlib.sha256(f"mm-{i}".encode()).hexdigest(), "size": mm_sz},
            }
        )
        sel_paths.append(mp)
    sel_paths.sort()
    omitted = [
        {"rfilename": "Q8_0/M-Q8_0.gguf", "lfs": {"sha256": "1" * 64, "size": 100_000_000_000}},
        {"rfilename": "BF16/M-BF16.gguf", "lfs": {"sha256": "2" * 64, "size": 100_000_000_000}},
        {"rfilename": "MTP/M-MTP.gguf", "lfs": {"sha256": "3" * 64, "size": 50_000_000_000}},
        {"rfilename": "UD-Q00_K_XL/extra.gguf_file", "size": 100, "blobId": "4" * 40},
        {"rfilename": "scripts/convert.py", "size": 500, "blobId": "5" * 40},
    ]
    meta_doc = {
        "id": "org/big-gguf",
        "sha": _COMMIT_A,
        "tags": ["license:apache-2.0"],
        "siblings": siblings + omitted,
    }
    monkeypatch.setattr(net, "read_http_safe", lambda *a, **kw: json.dumps(meta_doc).encode())

    with pytest.raises(HFSkippedError) as exc_full:
        inspect_hf_repo("org/big-gguf", revision=_COMMIT_A, max_model_bytes=800_000_000_000)
    assert exc_full.value.reason == "exceeds_max_model_size"

    plan = inspect_hf_repo(
        "org/big-gguf", revision=_COMMIT_A, max_model_bytes=800_000_000_000, include_paths=sel_paths
    )
    assert (
        len(plan.files) == 48
        and plan.total_bytes == target_total
        and plan.include_paths == tuple(sel_paths)
    )
    w_files = [f for f in plan.files if f.role == "weights"]
    assert len(w_files) == 45 and len({f.expected_sha256 for f in w_files}) == 27
    assert all("Q8_0/" not in f.path and "scripts/" not in f.path for f in plan.files)

    for bad_sel, rev in (
        ([p for p in sel_paths if p != "LICENSE"], _COMMIT_A),
        (sorted([*sel_paths, "UD-MISSING/none.gguf"]), _COMMIT_A),
        (sel_paths, _COMMIT_B),
    ):
        with pytest.raises(HFSkippedError):
            inspect_hf_repo(
                "org/big-gguf", revision=rev, max_model_bytes=800_000_000_000, include_paths=bad_sel
            )

    for bad_sibs in (
        [
            *siblings,
            {
                "rfilename": "UD-Q00_K_XL/M-UD-Q00_K_XL-00003-of-00003.gguf",
                "lfs": {"sha256": "9" * 64, "size": 100},
            },
        ],
        [*siblings, siblings[0]],
    ):
        monkeypatch.setattr(
            net,
            "read_http_safe",
            lambda *a, s=bad_sibs, **kw: json.dumps({**meta_doc, "siblings": s}).encode(),
        )
        with pytest.raises(HFSkippedError):
            inspect_hf_repo(
                "org/big-gguf",
                revision=_COMMIT_A,
                max_model_bytes=800_000_000_000,
                include_paths=sel_paths,
            )
    monkeypatch.undo()

    with FakeHF() as hf:
        files_map, _ = _seed_tiny_gguf_hf(hf, "org/tiny-gguf", _COMMIT_A)
        tiny_plan = inspect_hf_repo(
            "org/tiny-gguf",
            revision=_COMMIT_A,
            hf_endpoint=hf.base_url,
            max_model_bytes=sum(len(v) for v in files_map.values()),
            allow_loopback=True,
            include_paths=sorted(files_map),
        )
        res = stream_build_hf_torrent(
            tiny_plan,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            daily_budget_bytes=10_000_000,
            allow_loopback=True,
        )
        assert res.transferred_bytes == sum(len(v) for v in files_map.values())
        assert (
            res.built.file_hashes["UD-A/M-00002-of-00002.gguf"]
            == res.built.file_hashes["UD-B/M-00002-of-00002.gguf"]
        )
        assert (
            res.built.file_roots["UD-A/M-00002-of-00002.gguf"]
            == res.built.file_roots["UD-B/M-00002-of-00002.gguf"]
        )
        assert all("Q8_0" not in r["path"] and "skip.py" not in r["path"] for r in hf.hf_requests)


def test_slice3_durable_queue_upgrade_immutability_and_corrupt_guards(tmp_path: Path) -> None:
    """Slice 3: DB migration, is_ondemand=2 persistence, FIFO/restart immutability, idempotency, corrupt/RecursionError guards."""
    db_path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE hf_jobs (job_id TEXT PRIMARY KEY, request_id TEXT NOT NULL DEFAULT '', "
            "curator TEXT NOT NULL DEFAULT '', repo TEXT NOT NULL, revision TEXT NOT NULL, "
            "commit_sha TEXT NOT NULL DEFAULT '', is_ondemand INTEGER NOT NULL DEFAULT 0, "
            "max_size_bytes INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, "
            "bytes_done INTEGER NOT NULL DEFAULT 0, bytes_total INTEGER NOT NULL DEFAULT 0, "
            "btih TEXT NOT NULL DEFAULT '', btmh TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', "
            "requested_at INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL)"
        )

    with CrawlerState(db_path) as st:
        assert "include_paths_json" in {
            str(r[1]) for r in st._conn.execute("PRAGMA table_info(hf_jobs)")
        }
        sel_json = jcs_canonicalize(["LICENSE", "README.md", "UD-A/m.gguf"])
        base_j = {
            "job_id": "ondemand:c1:sel1",
            "request_id": "sel1",
            "curator": "a" * 64,
            "repo": "org/m",
            "revision": _COMMIT_A,
        }
        st.upsert_hf_job(
            **base_j,
            is_ondemand=2,
            include_paths_json=sel_json,
            state="queued",
            requested_at=100,
            now=100.0,
        )
        st.upsert_hf_job(
            **base_j,
            is_ondemand=True,
            include_paths_json="",
            state="streaming",
            bytes_done=50,
            bytes_total=100,
            now=101.0,
        )
        assert st.reset_interrupted_hf_jobs(now=102.0) == 1
        row = st.get_hf_job("ondemand:c1:sel1")
        assert row is not None and row["is_ondemand"] == 2 and row["include_paths_json"] == sel_json
        assert row["state"] == "queued"
        assert (
            st._conn.execute("SELECT COUNT(*) FROM hf_jobs WHERE is_ondemand = 1").fetchone()[0]
            == 0
        )
        assert [p["job_id"] for p in st.list_pending_ondemand_hf_jobs(["a" * 64])] == [
            "ondemand:c1:sel1"
        ]

    kp_cur = KeyPair.generate()
    now_t = [1_750_000_010.0]

    async def _run() -> None:
        async with FakeRelay() as relay:
            runner = CrawlerRunner(
                _crawler_cfg(tmp_path / "cr3", relay.url, kp_cur.pubkey_hex, "http://127.0.0.1:1"),
                clock=lambda: now_t[0],
            )
            try:
                cr_pk = runner.keypair.pubkey_hex
                relay.inject_event(
                    build_curator_hf_imports_event(
                        kp_cur,
                        [_req(cr_pk, "req-idem", include_paths=["UD-A/m.gguf"])],
                        created_at=1_750_000_000,
                    )[0]
                )
                await runner.sync_curator_controls()
                j = runner.state.get_hf_job(f"ondemand:{kp_cur.pubkey_hex}:req-idem")
                assert (
                    j is not None
                    and j["is_ondemand"] == 2
                    and j["include_paths_json"] == '["UD-A/m.gguf"]'
                )

                now_t[0] = 1_750_000_030.0
                relay.inject_event(
                    build_curator_hf_imports_event(
                        kp_cur,
                        [_req(cr_pk, "req-idem", repo="org/other", rev="main")],
                        created_at=1_750_000_020,
                    )[0]
                )
                await runner.sync_curator_controls()
                j2 = runner.state.get_hf_job(f"ondemand:{kp_cur.pubkey_hex}:req-idem")
                assert j2 is not None and j2["repo"] == "org/model-gguf" and j2["is_ondemand"] == 2

                for bid, mode, pjson in (
                    ("b0", 2, ""),
                    ("b1", 2, "{bad"),
                    ("b2", 2, "[" * 4000 + "]" * 4000),
                    ("b3", 1, '["UD-A/m.gguf"]'),
                ):
                    job_b = _job(
                        f"ondemand:{bid}",
                        "org/model-gguf",
                        _COMMIT_A,
                        mode,
                        pjson,
                        kp_cur.pubkey_hex,
                    )
                    res_b = await runner.process_one_hf_job(job_b)
                    assert res_b["state"] == "failed" and res_b["reason"].startswith(
                        "invalid_selection_intent:"
                    )
                st_res = await runner.publisher.publish_crawler_status(
                    daily_budget_limit=1000, force=True
                )
                assert st_res["published"] is True and all(
                    "include_paths" not in hj for hj in st_res["body"]["hf_jobs"]
                )
            finally:
                runner.close()

    asyncio.run(_run())


def test_slice4_publication_conflicts_replay_refs_and_pull_e2e(tmp_path: Path) -> None:
    """Slice 4: ext.source=hf_stream_selected, conflict guards (full/sel/subset/trend/pending_ack), replay, historical refs, budget deferral, real libtorrent pull & seedbox."""
    kp_cur = KeyPair.generate()

    async def _run() -> None:
        with FakeHF() as hf:
            files_a, shared_eng = _seed_tiny_gguf_hf(
                hf, "org/sel-e2e", _COMMIT_A, include_engram_doc=False
            )
            sel_a = sorted(files_a)
            sel_sub = sorted(k for k in files_a if not k.startswith("UD-B/"))
            hf.configure_repo("org/sel-refs", default_commit=_COMMIT_B, license_name="apache-2.0")
            hf.add_file(
                "org/sel-refs", _COMMIT_B, "full.gguf", _make_gguf(40_000, b"F"), is_lfs=True
            )
            hf.add_file(
                "org/sel-refs", _COMMIT_A, "old.gguf", _make_gguf(40_000, b"O"), is_lfs=True
            )

            async with FakeRelay() as relay:
                runner = CrawlerRunner(
                    _crawler_cfg(
                        tmp_path / "cr4",
                        relay.url,
                        kp_cur.pubkey_hex,
                        hf.base_url,
                        blob_dir=tmp_path / "blobs",
                    )
                )
                try:
                    cr_pk = runner.keypair.pubkey_hex
                    relay.inject_event(
                        build_curator_hf_imports_event(
                            kp_cur, [_req(cr_pk, "r-sel1", repo="org/sel-e2e", include_paths=sel_a)]
                        )[0]
                    )
                    await runner.sync_curator_controls()
                    cyc = await runner.run_hf_cycle()
                    assert cyc["results"][0]["state"] == "published"
                    rel_row = runner.state.get_hf_release("org/sel-e2e", _COMMIT_A)
                    assert rel_row is not None and rel_row["refs_event_id"] != ""
                    m_body = json.loads(json.loads(rel_row["manifest_event_json"])["content"])
                    assert m_body["ext"]["source"] == HF_SELECTED_EXT_SOURCE
                    assert [f["path"] for f in m_body["files"]] == sorted(
                        sel_a, key=lambda p: [s.encode() for s in p.split("/")]
                    )
                    assert all("Q8_0" not in r["path"] for r in hf.hf_requests)

                    async def _run_j(
                        jid: str, repo: str, rev: str, mode: int, pjson: str = ""
                    ) -> dict[str, Any]:
                        cur = kp_cur.pubkey_hex if mode else ""
                        return await runner.process_one_hf_job(
                            _job(jid, repo, rev, mode, pjson, cur)
                        )

                    reqs_before = len(hf.hf_requests)
                    res_rep = await _run_j(
                        "ondemand:rep", "org/sel-e2e", _COMMIT_A, 2, jcs_canonicalize(sel_a)
                    )
                    assert (
                        res_rep["state"] == "published" and res_rep["reason"] == "already_published"
                    )
                    for jid, mode, pjson, rev in (
                        ("ondemand:f2s", 1, "", _COMMIT_A),
                        ("ondemand:sub", 2, jcs_canonicalize(sel_sub), _COMMIT_A),
                        ("trending:tr", 0, "", "main"),
                    ):
                        res_c = await _run_j(jid, "org/sel-e2e", rev, mode, pjson)
                        assert (
                            res_c["state"] == "failed" and res_c["reason"] == "selection_conflict"
                        )
                    assert len(hf.hf_requests) == reqs_before + 4
                    assert all("/resolve/" not in r["path"] for r in hf.hf_requests[reqs_before:])

                    runner.state.upsert_hf_job(
                        job_id="ondemand:pb",
                        request_id="pb",
                        curator=kp_cur.pubkey_hex,
                        repo="org/sel-e2e",
                        revision=_COMMIT_A,
                        commit_sha=_COMMIT_A,
                        is_ondemand=1,
                        include_paths_json="",
                        state="pending_ack",
                        now=200.0,
                    )
                    assert runner.publisher.refresh_pending_hf_job_acks() == 1
                    pb = runner.state.get_hf_job("ondemand:pb")
                    assert (
                        pb is not None
                        and pb["state"] == "failed"
                        and pb["reason"] == "selection_conflict"
                    )

                    assert (await _run_j("ondemand:rf", "org/sel-refs", "main", 1))[
                        "state"
                    ] == "published"
                    res_s2f = await _run_j(
                        "ondemand:s2f",
                        "org/sel-refs",
                        _COMMIT_B,
                        2,
                        jcs_canonicalize(["full.gguf"]),
                    )
                    assert (
                        res_s2f["state"] == "failed" and res_s2f["reason"] == "selection_conflict"
                    )
                    res_pin = await _run_j(
                        "ondemand:hp", "org/sel-refs", _COMMIT_A, 2, jcs_canonicalize(["old.gguf"])
                    )
                    assert res_pin["state"] == "published" and res_pin["refs_updated"] is False

                    hf.hf_requests.clear()
                    pulled = await pull_to_hf_cache(
                        f"{runner.keypair.npub}/org/sel-e2e",
                        revision=_COMMIT_A,
                        hf_cache_dir=tmp_path / "hf_cache",
                        paths=get_paths(tmp_path / "pull_home"),
                        relays=[relay.url],
                        hf_upstream=hf.base_url,
                        allow_loopback=True,
                    )
                    assert set(pulled.files_written) == set(sel_a)
                    assert (
                        pulled.snapshot_dir / "UD-A/M-00002-of-00002.gguf"
                    ).read_bytes() == shared_eng
                    assert (
                        pulled.snapshot_dir / "UD-B/M-00002-of-00002.gguf"
                    ).read_bytes() == shared_eng
                    assert all("Q8_0" not in r["path"] for r in hf.hf_requests)

                    # Budget deferral preserves is_ondemand=2 on a new commit
                    runner.state.add_hf_budget_bytes("2026-12-28", 49_990_000, now=1_798_416_000.0)
                    runner._clock = lambda: 1_798_416_000.0
                    commit_c = "c" * 40
                    hf.add_file(
                        "org/sel-refs", commit_c, "old.gguf", _make_gguf(40_000, b"C"), is_lfs=True
                    )
                    runner.state.upsert_hf_job(
                        job_id="ondemand:defc",
                        request_id="defc",
                        curator=kp_cur.pubkey_hex,
                        repo="org/sel-refs",
                        revision=commit_c,
                        is_ondemand=2,
                        include_paths_json='["old.gguf"]',
                        state="queued",
                        now=1_798_416_000.0,
                    )
                    def_job = runner.state.get_hf_job("ondemand:defc")
                    assert def_job is not None
                    assert (await runner.process_one_hf_job(def_job))["state"] == "deferred_budget"
                    def_row = runner.state.get_hf_job("ondemand:defc")
                    assert (
                        def_row is not None
                        and def_row["is_ondemand"] == 2
                        and def_row["include_paths_json"] == '["old.gguf"]'
                    )

                    # Loopback Seedbox admits selective release via bounded WebSeedShim with zero excluded requests
                    hf.hf_requests.clear()
                    sb_hdd, sb_ssd = tmp_path / "sb_hdd", tmp_path / "sb_ssd"
                    sb_hdd.mkdir()
                    sb_cfg = SeedboxConfig(
                        data_dir=sb_hdd,
                        state_dir=sb_ssd,
                        max_disk_bytes=parse_byte_size("20MB"),
                        min_free_bytes=0,
                        relays=(relay.url,),
                        publishers=(cr_pk,),
                        official_publishers=frozenset({cr_pk}),
                        pins=("org/sel-e2e",),
                        hf_upstream=hf.base_url,
                        bt_listen="127.0.0.1:0",
                        enable_dht=False,
                        allow_loopback=True,
                        include_primary_tracker=False,
                    )
                    async with Seedbox(
                        sb_cfg,
                        disk_free_fn=lambda _p: 100 * 1024 * 1024,
                        local_ips_fn=lambda: frozenset({"127.0.0.1"}),
                    ) as sb:
                        poll = await sb.poll_once()
                        assert poll["admitted"] >= 1 and sb.engine is not None
                        await sb.engine.wait_complete(rel_row["btmh"], timeout=20.0)
                        assert all("Q8_0" not in r["path"] for r in hf.hf_requests)
                finally:
                    runner.close()

    asyncio.run(_run())


def test_slice5_catalog_js_ssr_and_proxy_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slice 5: catalog labels, no AutoConfig/snapshot fallback, JS rendering, and proxy trusted-bridge local rejection."""
    kp = KeyPair.generate()
    # Synthetic snapshot fallback proves full-repo summary fallback is suppressed on selected mirrors but retained on full HF models.
    monkeypatch.setattr(
        cat_indexer, "lookup_hf_summary", lambda _r, _c: "Full-repo fallback summary."
    )
    _, body_sel, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="org/sel-cat",
        role="own",
        hf_origin={"repo": "org/sel-cat", "commit": _COMMIT_A, "upstream_digest_alg": "sha256"},
        created_at=1_750_000_010,
    )
    body_sel["ext"] = {"source": HF_SELECTED_EXT_SOURCE}
    ev_sel = build_manifest_event(kp, body_sel, created_at=1_750_000_010)
    ref_sel = build_refs_event(
        kp, "org/sel-cat", {"main": body_sel["revision"]}, created_at=1_750_000_010
    )
    ev_full, _, _ = _build_custom_torrent_and_manifest(
        kp,
        repo="org/full-hf",
        role="own",
        hf_origin={"repo": "org/full-hf", "commit": _COMMIT_B, "upstream_digest_alg": "sha256"},
        created_at=1_750_000_020,
    )
    ev_nat, _ = _pack_model(
        kp,
        repo="native-m",
        lic="MIT",
        files_map={"m.gguf": _make_gguf(1024)},
        created_at=1_750_000_030,
        label="native-m",
        summary="",
        inline=True,
    )

    bounties: dict[str, Any] = {}

    async def _run_catalog() -> tuple[dict[str, Any], dict[str, Any]]:
        srv = CatalogServer(
            CatalogConfig(
                mode="live",
                db_path=":memory:",
                public_url="https://shardbee.example",
                small_release_max_bytes=0,
            ),
            clock=lambda: 1_750_000_100.0,
            start_sync_loop=False,
        )
        try:
            assert (
                srv.indexer.ingest_events(
                    [ev_sel, ref_sel, ev_full, ev_nat], now=1_750_000_100
                ).accepted
                == 4
            )
            async with test_utils.TestClient(test_utils.TestServer(srv.build_app())) as cli:
                lst = await (
                    await cli.get("/api/v1/models?origin=huggingface&include_small=true")
                ).json()
                by_repo = {it["repo"]: it for it in lst["items"]}
                sel_item, full_item = by_repo["org/sel-cat"], by_repo["org/full-hf"]
                assert sel_item["origin"] == "huggingface"
                assert sel_item["origin_label"] == "Selected from Hugging Face"
                assert (
                    sel_item["selected_files"] is True
                    and sel_item["hf_endpoint_supported"] is False
                )
                assert sel_item["hf_repo_id"] is None and sel_item["summary"] == ""
                assert (
                    full_item["origin_label"] == "From Hugging Face"
                    and full_item["hf_endpoint_supported"] is True
                )
                assert full_item["summary"] == "Full-repo fallback summary."

                det = await (await cli.get(f"/api/v1/models/{kp.npub}/org/sel-cat")).json()
                assert (
                    det["origin"] == "huggingface"
                    and det["origin_label"] == "Selected from Hugging Face"
                )
                assert det["selected_files"] is True and det["hf_endpoint_supported"] is False
                assert (
                    det["snippets"]["hf_endpoint_supported"] is False
                    and det["snippets"]["hf_python"] is None
                )
                assert "AutoConfig" not in json.dumps(det["snippets"]) and det["summary"] == ""
                assert "pull --hf-cache" in det["snippets"]["pull_cmd"]
                assert (
                    "parts" in det["snippets"]["pull_note"].lower()
                    and "parts" in det["snippets"]["hf_note"].lower()
                )

                ssr = await (await cli.get(f"/models/{kp.npub}/org/sel-cat")).text()
                assert "Selected from Hugging Face" in ssr and "Selected GGUF files" in ssr
                assert "AutoConfig" not in ssr and "pull --hf-cache" in ssr

                for ev_m in (ev_sel, ev_full):
                    srv.store.upsert_swarm_stats(
                        btih=json.loads(ev_m.content)["torrents"][0]["btih"],
                        seeders=1,
                        leechers=0,
                        completed=0,
                        checked_at=1_750_000_090.0,
                        trackers_ok=1,
                        trackers_total=1,
                        scrape_status="ok",
                    )
                for route in ("/models", "/needs-seeders"):
                    page = await (await cli.get(route)).text()
                    assert "org/sel-cat</a> · Selected GGUF files" in page
                    assert "org/full-hf</a> · Selected GGUF files" not in page
                rss_items = {
                    (it.findtext("title") or "").split()[0]: (
                        it.findtext("title") or "",
                        it.findtext("description") or "",
                    )
                    for it in ET.fromstring(await (await cli.get("/feed.xml")).text()).findall(
                        ".//item"
                    )
                }
                assert all("Selected GGUF files" in s for s in rss_items["org/sel-cat"])
                assert all("Selected GGUF files" not in s for s in rss_items["org/full-hf"])

                sel_og = srv.indexer.get_model_og_meta(kp.pubkey_hex, "org/sel-cat", rev=_COMMIT_A)
                full_og = srv.indexer.get_model_og_meta(kp.pubkey_hex, "org/full-hf", rev=_COMMIT_B)
                assert sel_og is not None and full_og is not None
                f_sel, f_full = cat_og.card_fields(sel_og), cat_og.card_fields(full_og)
                assert (f_sel["badge"], f_sel["badge_kind"]) == (
                    "Selected from Hugging Face",
                    "huggingface",
                )
                assert (f_full["badge"], f_full["badge_kind"]) == ("Hugging Face", "huggingface")
                assert (
                    cat_og.card_fields({**sel_og, "verified_creator": "Acme"})["badge_kind"]
                    == "creator"
                )
                assert (
                    cat_og.card_fields({**sel_og, "origin_label": "Spoofed"})["badge"]
                    == "Hugging Face"
                )
                assert (
                    cat_og.card_fields({**sel_og, "origin": "native"})["badge"] == "ShardBee Native"
                )

                for key, ev_m in (("sel", ev_sel), ("full", ev_full)):
                    o_ev, bid = _offer(kp, ev_m, json.loads(ev_m.content))
                    assert srv.indexer.ingest_events([o_ev], now=1_750_000_100).accepted == 1
                    bounties[key] = await (await cli.get(f"/api/v1/bounties/{bid}")).json()
                assert bounties["sel"]["model_hf_endpoint_supported"] is False
                assert bounties["full"]["model_hf_endpoint_supported"] is True
                return sel_item, det
        finally:
            srv.close()

    sel_item, det = asyncio.run(_run_catalog())
    monkeypatch.undo()

    # Verify catalog.js does NOT override origin_label and renders Selected GGUF files without AutoConfig
    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    assert node is not None
    js_path = Path(__file__).resolve().parents[1] / "src/shardbee/catalog/static/catalog.js"
    probe = r"""
const fs = require("fs"), assert = require("assert"), vm = require("vm");
const [jsPath, dataJson] = process.argv.slice(1);
const { item, det, bounties } = JSON.parse(dataJson);
function mk(tag) {
  return {
    tagName: String(tag || "div").toUpperCase(), className: "", textContent: "", dataset: {}, attrs: {}, children: [],
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    get firstChild() { return this.children[0] || null; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
    appendChild(c) { this.children.push(c); return c; },
    append(...cs) { for (const c of cs) if (c != null) this.children.push(c); },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === "class") this.className = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; }, addEventListener() {}, scrollIntoView() {},
  };
}
const textOf = (n) => !n ? "" : n.nodeType === 3 ? n.textContent : (n.textContent || "") + (n.children || []).map(textOf).join(" ");
async function run(pathname, payload) {
  const app = mk("div"), main = mk("main");
  app.dataset = { appName: "shardbee", mode: "live", route: "models" };
  const sb = {
    console, URL, URLSearchParams, Date, Number, String, Boolean, Array, Object, Set, Map, Math, RegExp, Error, Promise,
    encodeURIComponent, decodeURIComponent, setTimeout, clearTimeout, navigator: {},
    document: { body: mk("body"), createElement: mk, createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
      getElementById: (id) => id === "catalog-app" ? app : (id === "catalog-main" ? main : null), querySelectorAll: () => [] },
    fetch: async () => ({ ok: true, status: 200, json: async () => payload }),
    window: { location: { origin: "https://shardbee.example", pathname, search: "", hash: "" },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      history: { pushState() {}, replaceState() {} }, matchMedia: () => ({ matches: false }), scrollTo() {}, addEventListener() {} },
  };
  vm.runInNewContext(fs.readFileSync(jsPath, "utf8"), sb);
  await new Promise((r) => setTimeout(r, 20));
  return textOf(main);
}
(async () => {
  const cardTxt = await run("/models", { items: [item], total: 1, limit: 24, offset: 0, facets: { origins: ["huggingface"], licenses: ["Apache-2.0"] }, server_time: 1750000100 });
  assert(cardTxt.includes("Selected from Hugging Face"), "card missing Selected from Hugging Face: " + cardTxt);
  assert(cardTxt.includes("Selected GGUF files"), "card missing Selected GGUF files: " + cardTxt);
  const detTxt = await run("/models/" + det.npub + "/" + det.repo, det);
  assert(detTxt.includes("Selected from Hugging Face") && detTxt.includes("Selected GGUF files"));
  assert(detTxt.includes("pull --hf-cache") && !detTxt.includes("AutoConfig"));
  const bSelTxt = await run("/bounties/" + bounties.sel.bounty_id, bounties.sel);
  assert(bSelTxt.includes("pull --hf-cache") && bSelTxt.includes("Host all files of this release") && !bSelTxt.includes("upstream repository") && !bSelTxt.includes("HF_ENDPOINT"), bSelTxt);
  const bFullTxt = await run("/bounties/" + bounties.full.bounty_id, bounties.full);
  assert(bFullTxt.includes("HF_ENDPOINT"), bFullTxt);
  const needTxt = await run("/needs-seeders", { items: [item], total: 1, limit: 24, offset: 0, needs: { readings_available: true, donations_enabled: false, external_trackers: false } });
  assert(needTxt.includes("Selected GGUF files"), needTxt);
  const needNormTxt = await run("/needs-seeders", { items: [{ ...item, selected_files: false, origin_label: "From Hugging Face" }], total: 1, limit: 24, offset: 0, needs: { readings_available: true, donations_enabled: false, external_trackers: false } });
  assert(!needNormTxt.includes("Selected GGUF files"), needNormTxt);
  console.log("JS_SELECTIVE_OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
    js_data = json.dumps({"item": sel_item, "det": det, "bounties": bounties})
    proc = subprocess.run(
        [node, "-e", probe, str(js_path), js_data],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0 and "JS_SELECTIVE_OK" in proc.stdout, proc.stderr

    # Proxy & WebSeedShim: trusted_bridge mutable -> local 400 error (no HF leak); pinned/alias/npub work; missing file -> 404 (no HF leak)
    with FakeHF() as hf:
        hf.configure_repo("org/sel-proxy", default_commit=_COMMIT_A, license_name="apache-2.0")
        hf.add_file(
            "org/sel-proxy", _COMMIT_A, "UD-A/m.gguf", _make_gguf(40_000, b"P"), is_lfs=True
        )
        hf.add_file(
            "org/sel-proxy", _COMMIT_A, "Q8_0/omitted.gguf", _make_gguf(40_000, b"O"), is_lfs=True
        )
        plan_p = inspect_hf_repo(
            "org/sel-proxy",
            revision=_COMMIT_A,
            hf_endpoint=hf.base_url,
            max_model_bytes=1_000_000,
            allow_loopback=True,
            include_paths=["UD-A/m.gguf"],
        )
        sres = stream_build_hf_torrent(
            plan_p,
            hf_endpoint=hf.base_url,
            rate_bps=0,
            daily_budget_bytes=5_000_000,
            allow_loopback=True,
        )
        with CrawlerState(":memory:") as pub_st:
            pub = CrawlerPublisher(kp, pub_st, relays=(), allow_loopback=True)
            asyncio.run(pub.publish_hf_hybrid_release(sres, is_historical_pin=True))
            rel_p = pub_st.get_hf_release("org/sel-proxy", _COMMIT_A)
            assert rel_p is not None
            ev_p = Event.from_dict(json.loads(rel_p["manifest_event_json"]))
            ref_p = Event.from_dict(json.loads(rel_p["refs_event_json"]))
            p_body = json.loads(ev_p.content)

        h = _ProxyHarness(tmp_path / "px", hf_upstream=hf.base_url).start()
        try:
            h.index.ingest_manifest(ev_p, torrent_bytes=sres.built.raw, enforce_profile_plen=False)
            h.index.ingest_refs(ref_p)
            h.store.add_trusted_bridge(kp.pubkey_hex, "crawler")
            h.store.set_alias("my-sel", kp.pubkey_hex, "org/sel-proxy")
            hf.hf_requests.clear()

            def _get(path: str) -> tuple[int, bytes]:
                try:
                    with urllib.request.urlopen(f"{h.base_url}{path}", timeout=5) as r:
                        return r.status, r.read()
                except urllib.error.HTTPError as e:
                    return e.code, e.read()

            st_mut, b_mut = _get("/api/models/org/sel-proxy")
            err_mut = json.loads(b_mut)["error"]
            assert st_mut == 400 and err_mut.split("--revision ", 1)[1].split()[0] == _COMMIT_A
            assert _get("/org/sel-proxy/resolve/main/UD-A/m.gguf")[0] == 400
            st_pin, b_pin = _get(f"/api/models/org/sel-proxy/revision/{_COMMIT_A}")
            assert st_pin == 200 and [s["rfilename"] for s in json.loads(b_pin)["siblings"]] == [
                "UD-A/m.gguf"
            ]
            assert _get(f"/org/sel-proxy/resolve/{_COMMIT_A}/Q8_0/omitted.gguf")[0] == 404
            assert _get("/api/models/my-sel")[0] == 200
            assert _get("/my-sel/resolve/main/Q8_0/omitted.gguf")[0] == 404
            npub_res = h.resolver.resolve(f"{kp.npub}/org/sel-proxy")
            assert npub_res.source == "npub" and npub_res.pubkey == kp.pubkey_hex
            assert hf.hf_requests == []

            with WebSeedShim(
                hf_base=hf.base_url, allow_loopback=True, restrict_registered=True
            ) as shim:
                ws_url = shim.seed_url_for_manifest(p_body)
                assert ws_url is not None
                with urllib.request.urlopen(f"{ws_url}sel-proxy/UD-A/m.gguf", timeout=5) as r_ok:
                    assert r_ok.status == 200
                with pytest.raises(urllib.error.HTTPError) as exc_ws:
                    urllib.request.urlopen(f"{ws_url}sel-proxy/Q8_0/omitted.gguf", timeout=5)
                assert exc_ws.value.code == 403
                assert all("omitted.gguf" not in r["path"] for r in hf.hf_requests)
        finally:
            h.stop()
