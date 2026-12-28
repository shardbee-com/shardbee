"""Commit 8 tests: dataset pull, HF cache layout, HF rebuild URL, webseed shim, and loading hints."""

from __future__ import annotations

import asyncio
import http.client
import json
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from shardbee.bridge.hf import import_hf
from shardbee.cli import main as cli_main
from shardbee.constants import DATASET_MANIFEST_SCHEMA, MANIFEST_SCHEMA, get_paths
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.fetch import fetch_torrent_metadata
from shardbee.nostr.keys import KeyPair
from shardbee.publish import keygen, publish_dir
from shardbee.pull import (
    dataset_loading_hint,
    dataset_skipped_line,
    hf_repo_cache_dir,
    pull_to_hf_cache,
)
from shardbee.store import open_store
from shardbee.torrent.profile import profile_torrent_name
from shardbee.webseed_shim import WebSeedShim
from tests.fakes.hf import FakeHF
from tests.fakes.relay import FakeRelay

_COMMIT_A = "a" * 40
_COMMIT_B = "b" * 40


def _valid_parquet(tag: bytes = b"000", body_len: int = 32) -> bytes:
    return b"PAR1" + tag + (b"x" * body_len) + b"PAR1"


def _valid_safetensors() -> bytes:
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode("utf-8")
    return len(hdr).to_bytes(8, "little") + hdr + (b"\x00" * 4)


def _http_get(url: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    p = urlsplit(url)
    conn = http.client.HTTPConnection(p.hostname or "127.0.0.1", p.port or 80, timeout=10)
    try:
        path = p.path + (f"?{p.query}" if p.query else "")
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def test_cache_dir_side_by_side_and_pull_revision_and_unapproved_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Cache dir builds datasets--<npub>--<org>--<name>, works with --revision, coexists with same-name model, and prints dataset pull output."""
    kp = KeyPair.generate()
    cache_dir = tmp_path / "hf_cache"
    assert hf_repo_cache_dir(cache_dir, f"{kp.npub}/datasets/org/same", asset_type="dataset") == (
        cache_dir / f"datasets--{kp.npub}--org--same"
    )
    assert hf_repo_cache_dir(cache_dir, f"{kp.npub}/org/same", asset_type="model") == (
        cache_dir / f"models--{kp.npub}--org--same"
    )
    assert hf_repo_cache_dir(cache_dir, "datasets/org/same", asset_type="dataset") == (
        cache_dir / "datasets--org--same"
    )

    async def _run() -> None:
        with FakeHF() as fake:
            async with FakeRelay() as relay:
                # Same org/name as both a model and an unapproved third-party dataset (with skipped files)
                fake.configure_repo("org/same", default_commit=_COMMIT_A, license_name="mit")
                fake.add_file("org/same", _COMMIT_A, "model.safetensors", _valid_safetensors())

                fake.configure_dataset(
                    "org/same",
                    default_commit=_COMMIT_B,
                    refs={"main": _COMMIT_B, "v1": _COMMIT_A},
                    license_name="gpl-3.0",  # contested independent third-party dataset, never curated/approved
                )
                ds_v1 = _valid_parquet(b"v1", 200)
                ds_v2 = _valid_parquet(b"v2", 200)
                fake.add_dataset_file("org/same", _COMMIT_A, "data/v1.parquet", ds_v1)
                fake.add_dataset_file("org/same", _COMMIT_B, "data/v2.parquet", ds_v2)
                fake.add_dataset_file("org/same", _COMMIT_B, "extra.zip", b"PK\x03\x04skip")

                pub_paths = get_paths(tmp_path / "pub_home")
                pub_paths.ensure_dirs()
                await import_hf(
                    "org/same",
                    paths=pub_paths,
                    keypair=kp,
                    hf_base=fake.base_url,
                    relays=[relay.url],
                    allow_loopback=True,
                    notify_daemon=False,
                )
                await import_hf(
                    f"org/same@{_COMMIT_A}",
                    dataset=True,
                    paths=pub_paths,
                    keypair=kp,
                    hf_base=fake.base_url,
                    relays=[relay.url],
                    allow_loopback=True,
                    notify_daemon=False,
                )
                await import_hf(
                    "org/same",
                    dataset=True,
                    paths=pub_paths,
                    keypair=kp,
                    hf_base=fake.base_url,
                    relays=[relay.url],
                    allow_loopback=True,
                    notify_daemon=False,
                )

                # Pull model and dataset side by side on a fresh client (no curator, unapproved dataset allowed!)
                pull_home = tmp_path / "pull_home"
                pull_paths = get_paths(pull_home)

                res_mod = await pull_to_hf_cache(
                    f"{kp.npub}/org/same",
                    hf_cache_dir=cache_dir,
                    paths=pull_paths,
                    relays=[relay.url],
                    hf_upstream=fake.base_url,
                    allow_loopback=True,
                )
                assert res_mod.asset_type == "model"
                assert res_mod.snapshot_dir == (
                    cache_dir / f"models--{kp.npub}--org--same" / "snapshots" / _COMMIT_A
                )
                assert (
                    res_mod.snapshot_dir / "model.safetensors"
                ).read_bytes() == _valid_safetensors()

                # Pull older dataset revision explicitly with --revision
                res_ds_v1 = await pull_to_hf_cache(
                    f"{kp.npub}/datasets/org/same",
                    revision=_COMMIT_A,
                    hf_cache_dir=cache_dir,
                    paths=pull_paths,
                    relays=[relay.url],
                    hf_upstream=fake.base_url,
                    allow_loopback=True,
                )
                assert res_ds_v1.asset_type == "dataset"
                assert res_ds_v1.snapshot_dir == (
                    cache_dir / f"datasets--{kp.npub}--org--same" / "snapshots" / _COMMIT_A
                )
                assert (res_ds_v1.snapshot_dir / "data" / "v1.parquet").read_bytes() == ds_v1
                assert res_ds_v1.skipped_files == 0

                # Pull main dataset via CLI (prints snapshot path, skipped-files line, and loading hint)
                capsys.readouterr()
                rc = await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        str(pull_home),
                        "pull",
                        f"{kp.npub}/datasets/org/same",
                        "--hf-cache-dir",
                        str(cache_dir),
                        "--hf-upstream",
                        fake.base_url,
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                assert rc == 0
                lines = capsys.readouterr().out.strip().splitlines()
                expected_snap = str(
                    cache_dir / f"datasets--{kp.npub}--org--same" / "snapshots" / _COMMIT_B
                )
                assert lines == [
                    expected_snap,
                    "1 file not included (8 B), as declared by the publisher.",
                    f'load_dataset("parquet", data_files="{expected_snap}/**/*.parquet")',
                ]
                assert (Path(expected_snap) / "data" / "v2.parquet").read_bytes() == ds_v2
                assert (cache_dir / f"datasets--{kp.npub}--org--same" / "refs" / "main").read_text(
                    encoding="utf-8"
                ) == _COMMIT_B
                # Model snapshot untouched beside dataset snapshot
                assert (
                    res_mod.snapshot_dir / "model.safetensors"
                ).read_bytes() == _valid_safetensors()

    asyncio.run(_run())


def test_hf_rebuild_url_uses_datasets_prefix(tmp_path: Path) -> None:
    """Stage-5 HTTP rebuild fetches /datasets/<org>/<name>/resolve/<commit>/<path> for dataset manifests."""
    with FakeHF() as fake:
        fake.configure_dataset("org/rebuild-ds", default_commit=_COMMIT_A, license_name="mit")
        pq = _valid_parquet(b"reb", 128)
        fake.add_dataset_file("org/rebuild-ds", _COMMIT_A, "data/0.parquet", pq)

        p = get_paths(tmp_path / "pub")
        kp = keygen(p)
        imp = asyncio.run(
            import_hf(
                "org/rebuild-ds",
                dataset=True,
                paths=p,
                keypair=kp,
                hf_base=fake.base_url,
                allow_loopback=True,
                stage_into_daemon=False,
                notify_daemon=False,
            )
        )
        body = json.loads(imp.manifest_event.content)
        # Drop inline_b64 and use a fresh empty store so fetch_torrent_metadata falls through to stage 5 HTTP rebuild!
        body_no_inline = {
            **body,
            "torrent_file": {"sha256": body["torrent_file"]["sha256"], "urls": []},
        }
        fake.hf_requests.clear()

        with open_store(tmp_path / "fresh.sqlite3") as empty_store:
            res = asyncio.run(
                fetch_torrent_metadata(
                    body_no_inline,
                    store=empty_store,
                    rebuild_dir=tmp_path / "rebuilt",
                    hf_base=fake.base_url,
                    allow_loopback=True,
                )
            )
        assert res.rebuilt is True
        assert res.torrent_bytes == imp.torrent_bytes
        assert any(
            r["path"] == f"/datasets/org/rebuild-ds/resolve/{_COMMIT_A}/data/0.parquet"
            for r in fake.hf_requests
        )


def test_shim_routes_engine_filter_and_no_token_for_datasets(tmp_path: Path) -> None:
    """Shim routes both models and ~datasets through engine URL filter (restricted & unrestricted), never sending HF token for datasets."""
    with FakeHF() as fake:
        fake.configure_repo("org/same", default_commit=_COMMIT_A, license_name="mit")
        mod_bytes = _valid_safetensors()
        fake.add_file("org/same", _COMMIT_A, "model.safetensors", mod_bytes)
        fake.add_file("org/same", _COMMIT_A, "README.md", b"model readme")

        fake.configure_dataset("org/same", default_commit=_COMMIT_A, license_name="mit")
        ds_bytes = _valid_parquet(b"ds", 64)
        fake.add_dataset_file("org/same", _COMMIT_A, "data/0.parquet", ds_bytes)
        fake.add_dataset_file("org/same", _COMMIT_A, "README.md", b"dataset readme")

        # Also test a dataset redirect staying on the same origin (same host/port as hf_base) to prove redirected dataset requests never send Authorization!
        fake.add_dataset_file("org/same", _COMMIT_A, "data/1.parquet", ds_bytes)
        same_origin_target = (
            f"{fake.base_url}/api/resolve-cache/datasets/org/same/{_COMMIT_A}/data/1.parquet"
        )
        fake.set_dataset_redirect_override(
            "org/same", _COMMIT_A, "data/1.parquet", same_origin_target
        )

        tname = profile_torrent_name("pf-hybrid-1", repo="org/same", revision=_COMMIT_A)
        model_body: dict[str, Any] = {
            "schema": MANIFEST_SCHEMA,
            "repo": "org/same",
            "revision": _COMMIT_A,
            "files": [{"path": "model.safetensors"}, {"path": "README.md"}],
            "torrents": [
                {"btih": "0" * 40, "btmh": "0" * 64, "profile": "pf-hybrid-1", "role": "own"}
            ],
            "hf_origin": {"repo": "org/same", "commit": _COMMIT_A},
        }
        ds_body: dict[str, Any] = {
            "schema": DATASET_MANIFEST_SCHEMA,
            "repo": "datasets/org/same",
            "revision": _COMMIT_A,
            "files": [
                {"path": "data/0.parquet"},
                {"path": "data/1.parquet"},
                {"path": "README.md"},
            ],
            "torrents": [
                {"btih": "1" * 40, "btmh": "1" * 64, "profile": "pf-hybrid-1", "role": "own"}
            ],
            "hf_origin": {"repo": "org/same", "repo_type": "dataset", "commit": _COMMIT_A},
        }

        for restrict in (True, False):
            sec = secrets.token_hex(8)
            with WebSeedShim(
                hf_base=fake.base_url,
                hf_token="hf_secret_tok",
                allow_loopback=True,
                secret=sec,
                restrict_registered=restrict,
            ) as shim:
                mod_seed = shim.seed_url_for_manifest(model_body)
                ds_seed = shim.seed_url_for_manifest(ds_body)
                assert mod_seed == f"{shim.url_prefix}org/same/{_COMMIT_A}/"
                assert ds_seed == f"{shim.url_prefix}~datasets/org/same/{_COMMIT_A}/"

                # Pass both through the engine's REAL URL filter with allow_loopback_urls=False (seedbox/pull mode)
                eng = LibtorrentEngine(
                    SessionConfig(
                        allow_loopback_urls=False, allowed_url_prefixes=(shim.url_prefix,)
                    )
                )
                filtered = eng._filter_urls(
                    [mod_seed, ds_seed, "http://127.0.0.1:9999/evil/"],
                    schemes=frozenset({"https"}),
                )
                assert filtered == [mod_seed, ds_seed]

                # Same-name README.md is isolated between model and dataset (registration & redirect cache keys!)
                st_m, b_m = _http_get(f"{mod_seed}{tname}/README.md")
                st_d, b_d = _http_get(f"{ds_seed}{tname}/README.md")
                assert (st_m, b_m) == (200, b"model readme")
                assert (st_d, b_d) == (200, b"dataset readme")

                # Classifier choice: dataset route allows .parquet, model route refuses .parquet (403);
                # model route allows .safetensors, dataset route refuses .safetensors (403)
                fake.hf_requests.clear()
                fake.cdn_requests.clear()
                assert _http_get(f"{mod_seed}{tname}/model.safetensors") == (200, mod_bytes)
                # Model request sends Authorization header to origin
                assert any(
                    r["path"].startswith("/org/same/resolve/")
                    and r["headers"].get("authorization") == "Bearer hf_secret_tok"
                    for r in fake.hf_requests
                )
                assert _http_get(f"{ds_seed}{tname}/data/0.parquet") == (200, ds_bytes)
                assert _http_get(f"{mod_seed}{tname}/data/0.parquet")[0] == 403
                assert _http_get(f"{ds_seed}{tname}/model.safetensors")[0] == 403

                # Restricted mode refuses unregistered dataset file path
                if restrict:
                    assert _http_get(f"{ds_seed}{tname}/data/unregistered.parquet")[0] == 403

                # Direct + cached + same-origin redirected dataset requests NEVER send Authorization
                fake.hf_requests.clear()
                fake.cdn_requests.clear()
                # First request to data/1.parquet -> direct origin + same-origin redirect (caches same_origin_target)
                assert _http_get(f"{ds_seed}{tname}/data/1.parquet") == (200, ds_bytes)
                # Second request to data/1.parquet -> cached same-origin request!
                hits_before = shim.cache_hits
                assert _http_get(f"{ds_seed}{tname}/data/1.parquet") == (200, ds_bytes)
                assert shim.cache_hits == hits_before + 1
                # Also cached CDN request for data/0.parquet
                assert _http_get(f"{ds_seed}{tname}/data/0.parquet") == (200, ds_bytes)

                assert fake.hf_requests
                assert all("authorization" not in r["headers"] for r in fake.hf_requests)
                assert all("authorization" not in r["headers"] for r in fake.cdn_requests)


def test_loading_hints_and_skipped_lines() -> None:
    """Every 7.7 loading hint matches verbatim; mixed or non-hinted extensions produce None; skipped singular/plural works."""
    snap = "/cache/datasets--npub1x--org--ds/snapshots/" + _COMMIT_A

    def _body(files: list[tuple[str, int, str]]) -> dict[str, Any]:
        return {
            "schema": DATASET_MANIFEST_SCHEMA,
            "files": [{"path": p, "size": sz, "role": r} for p, sz, r in files],
        }

    assert (
        dataset_loading_hint(
            _body(
                [
                    ("data/a.parquet", 900, "data"),
                    ("data/b.csv", 100, "data"),
                    ("README.md", 5000, "doc"),
                ]
            ),
            snap,
        )
        == f'load_dataset("parquet", data_files="{snap}/**/*.parquet")'
    )
    assert (
        dataset_loading_hint(_body([("data/a.jsonl", 100, "data")]), snap)
        == f'load_dataset("json", data_files="{snap}/**/*.jsonl")'
    )
    assert (
        dataset_loading_hint(_body([("data/a.ndjson", 100, "data")]), snap)
        == f'load_dataset("json", data_files="{snap}/**/*.ndjson")'
    )
    assert (
        dataset_loading_hint(_body([("data/a.json", 100, "data")]), snap)
        == f'load_dataset("json", data_files="{snap}/**/*.json")'
    )
    assert (
        dataset_loading_hint(
            _body([("data/a.json", 10_000, "data"), ("dataset_infos.json", 200, "config")]),
            snap,
        )
        is None
    )
    assert (
        dataset_loading_hint(
            _body([("data/a.jsonl", 10_000, "data"), ("dataset_infos.json", 200, "config")]),
            snap,
        )
        == f'load_dataset("json", data_files="{snap}/**/*.jsonl")'
    )
    assert (
        dataset_loading_hint(_body([("data/a.csv", 100, "data")]), snap)
        == f'load_dataset("csv", data_files="{snap}/**/*.csv")'
    )
    assert (
        dataset_loading_hint(_body([("data/a.tsv", 100, "data")]), snap)
        == f'load_dataset("csv", data_files="{snap}/**/*.tsv", sep="\\t")'
    )
    assert (
        dataset_loading_hint(_body([("data/a.arrow", 100, "data")]), snap)
        == f'load_dataset("arrow", data_files="{snap}/**/*.arrow")'
    )
    # Non-hinted extensions (.txt, .ipc, .feather) -> None
    assert dataset_loading_hint(_body([("data/a.txt", 100, "data")]), snap) is None
    assert dataset_loading_hint(_body([("data/a.feather", 100, "data")]), snap) is None
    # Mixed (89% / 11% and 50% / 50%) -> None
    assert (
        dataset_loading_hint(
            _body([("data/a.parquet", 89, "data"), ("data/b.csv", 11, "data")]), snap
        )
        is None
    )
    assert (
        dataset_loading_hint(
            _body([("data/a.jsonl", 50, "data"), ("data/b.json", 50, "data")]), snap
        )
        is None
    )
    # Model manifest -> None
    assert (
        dataset_loading_hint(
            {
                "schema": MANIFEST_SCHEMA,
                "files": [{"path": "a.parquet", "size": 100, "role": "data"}],
            },
            snap,
        )
        is None
    )

    # Skipped-files line singular, plural, zero
    assert dataset_skipped_line(0, 0) is None
    assert (
        dataset_skipped_line(1, 512) == "1 file not included (512 B), as declared by the publisher."
    )
    assert (
        dataset_skipped_line(3, 2_500_000)
        == "3 files not included (2.5 MB), as declared by the publisher."
    )
