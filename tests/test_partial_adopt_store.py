"""M4.5 Step 1 (D3) tests: adopted_partial schema, migration compatibility, atomic lifecycle, malformed/stale guards."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from shardbee.constants import get_paths
from shardbee.nostr import KeyPair
from shardbee.seeding import SeedingManager
from shardbee.store import (
    AdoptedPartialSelection,
    MalformedPartialSelectionError,
    Store,
    derive_selection_totals,
    parse_adopted_partial,
)
from shardbee.torrent.profile import parse_torrent
from tests.fakes.partial_helpers import build_pf_release


def _make_renamed_pf_manifest(tmp_path: Path):
    kp = KeyPair.generate()
    ev, _, body, raw_t, _ = build_pf_release(
        kp,
        tmp_path,
        "org/pf-renamed",
        "a" * 40,
        {"config.json": b'{"model_type":"bert"}\n', "notes.txt": b"hello-partial-world\n"},
        rename_map={"config.json": "alt-config.json", "notes.txt": "alt-notes.txt"},
        make_seed_root=False,
    )
    meta = parse_torrent(raw_t)
    return kp, ev, body, type("_B", (), {"btmh": meta.btmh, "btih": meta.btih, "raw": raw_t})()


def test_d3_additive_migration_preserves_legacy_full_ro_without_partial_row(
    tmp_path: Path,
) -> None:
    """Opening a pre-M4.5 DB adds adopted_partial cleanly and leaves legacy full RO entries row-free."""
    db_path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE seeding_entries (
            btmh TEXT PRIMARY KEY, pubkey TEXT NOT NULL, repo TEXT NOT NULL, revision TEXT NOT NULL,
            save_path TEXT NOT NULL, size_bytes INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0,
            read_only INTEGER NOT NULL DEFAULT 0, last_accessed REAL NOT NULL, torrent_sha TEXT NOT NULL DEFAULT ''
        );
        INSERT INTO seeding_entries VALUES (
            '1111111111111111111111111111111111111111111111111111111111111111',
            '2222222222222222222222222222222222222222222222222222222222222222',
            'org/legacy',
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            '/tmp/legacy-view',
            1234,
            1,
            1,
            100.0,
            '3333333333333333333333333333333333333333333333333333333333333333'
        );
        """
    )
    conn.commit()
    conn.close()

    with Store(db_path) as st:
        btmh = "1" * 64
        entry = st.get_seeding_entry(btmh)
        assert entry is not None and entry["read_only"] == 1 and entry["pinned"] == 1
        assert st.has_adopted_partial(btmh) is False
        assert st.get_adopted_partial_raw(btmh) is None


def test_d3_partial_roundtrip_atomic_lifecycle_and_mapped_paths(tmp_path: Path) -> None:
    """Selection persists sorted manifest paths, survives reopen/size/pin/touch, and clears on full/managed/delete."""
    kp, ev, body, built = _make_renamed_pf_manifest(tmp_path)
    db_path = tmp_path / "m45.sqlite3"
    t_sha = hashlib.sha256(built.raw).hexdigest()
    repo_cache = str(tmp_path / "hf" / "models--org--pf-renamed")
    snap_dir = f"{repo_cache}/snapshots/{body['revision']}"
    view_dir = str(tmp_path / "adopted" / f"{built.btmh}-gen1")

    with Store(db_path) as st:
        st.upsert_manifest(ev, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        sel = AdoptedPartialSelection(
            btmh=built.btmh,
            pubkey=kp.pubkey_hex,
            repo=body["repo"],
            revision=body["revision"],
            manifest_event_id=ev.id,
            torrent_sha=t_sha,
            repo_cache_dir=repo_cache,
            snapshot_dir=snap_dir,
            selected_paths=("config.json",),
        )
        st.upsert_seeding_entry(
            built.btmh,
            kp.pubkey_hex,
            body["repo"],
            body["revision"],
            view_dir,
            body["files"][0]["size"],
            pinned=False,
            read_only=True,
            torrent_sha=t_sha,
            partial=sel,
        )
        assert st.has_adopted_partial(built.btmh) is True

        # Size/pin/touch updates MUST preserve adopted_partial!
        sm = SeedingManager(st, get_paths(tmp_path / "home"))
        sm.pin(built.btmh)
        sm.touch(built.btmh)
        sm.update_size(built.btmh, body["files"][0]["size"])
        assert st.has_adopted_partial(built.btmh) is True

    # Reopen from disk and validate round-trip + derived totals + torrent path mapping distinction.
    with Store(db_path) as st2:
        raw_row = st2.get_adopted_partial_raw(built.btmh)
        assert raw_row is not None
        parsed = parse_adopted_partial(raw_row, manifest_ev=ev, body=body, torrent_sha=t_sha)
        assert parsed.selected_paths == ("config.json",)
        assert parsed.repo_cache_dir == repo_cache
        assert parsed.snapshot_dir == snap_dir
        totals = derive_selection_totals(body, set(parsed.selected_paths))
        assert totals == {
            "partial": True,
            "verified_files": 1,
            "total_files": 2,
            "verified_bytes": body["files"][0]["size"],
            "total_bytes": sum(int(f["size"]) for f in body["files"]),
        }

        # Invalid partial payload MUST roll back atomically without mutating seeding_entries!
        before = st2.get_seeding_entry(built.btmh)
        bad_sel = AdoptedPartialSelection(
            btmh=built.btmh,
            pubkey=kp.pubkey_hex,
            repo=body["repo"],
            revision=body["revision"],
            manifest_event_id=ev.id,
            torrent_sha=t_sha,
            repo_cache_dir=repo_cache,
            snapshot_dir=snap_dir,
            selected_paths=(),
        )
        with pytest.raises(ValueError):
            st2.upsert_seeding_entry(
                built.btmh,
                kp.pubkey_hex,
                body["repo"],
                body["revision"],
                "/tmp/should-not-apply",
                999999,
                read_only=True,
                torrent_sha=t_sha,
                partial=bad_sel,
            )
        assert st2.get_seeding_entry(built.btmh) == before

        # Full RO replacement (partial=None) atomically deletes adopted_partial!
        st2.upsert_seeding_entry(
            built.btmh,
            kp.pubkey_hex,
            body["repo"],
            body["revision"],
            str(tmp_path / "adopted" / f"{built.btmh}-gen2"),
            sum(int(f["size"]) for f in body["files"]),
            read_only=True,
            torrent_sha=t_sha,
        )
        assert st2.has_adopted_partial(built.btmh) is False

        # Re-insert partial then replace with managed (read_only=False) -> atomically deletes adopted_partial!
        st2.upsert_seeding_entry(
            built.btmh,
            kp.pubkey_hex,
            body["repo"],
            body["revision"],
            view_dir,
            body["files"][0]["size"],
            read_only=True,
            torrent_sha=t_sha,
            partial=sel,
        )
        assert st2.has_adopted_partial(built.btmh) is True
        st2.upsert_seeding_entry(
            built.btmh,
            kp.pubkey_hex,
            body["repo"],
            body["revision"],
            str(tmp_path / "torrents" / built.btmh),
            sum(int(f["size"]) for f in body["files"]),
            read_only=False,
            torrent_sha=t_sha,
        )
        assert st2.has_adopted_partial(built.btmh) is False

        # Re-insert partial then delete_seeding_entry -> atomically removes BOTH rows!
        st2.upsert_seeding_entry(
            built.btmh,
            kp.pubkey_hex,
            body["repo"],
            body["revision"],
            view_dir,
            body["files"][0]["size"],
            read_only=True,
            torrent_sha=t_sha,
            partial=sel,
        )
        st2.delete_seeding_entry(built.btmh)
        assert st2.get_seeding_entry(built.btmh) is None
        assert st2.has_adopted_partial(built.btmh) is False


def test_d3_malformed_or_stale_partial_selection_never_widens_to_full(tmp_path: Path) -> None:
    """Corrupt JSON, mapped torrent path instead of manifest name, or stale metadata raises instead of widening."""
    kp, ev, body, built = _make_renamed_pf_manifest(tmp_path)
    t_sha = hashlib.sha256(built.raw).hexdigest()
    base_row = {
        "btmh": built.btmh,
        "pubkey": kp.pubkey_hex,
        "repo": body["repo"],
        "revision": body["revision"],
        "manifest_event_id": ev.id,
        "torrent_sha": t_sha,
        "repo_cache_dir": "/tmp/hf/models--org--pf-renamed",
        "snapshot_dir": f"/tmp/hf/models--org--pf-renamed/snapshots/{body['revision']}",
        "selected_paths_json": json.dumps(["config.json"]),
        "updated_at": 100.0,
    }
    # Sanity check valid row parses cleanly.
    assert parse_adopted_partial(
        base_row, manifest_ev=ev, body=body, torrent_sha=t_sha
    ).selected_paths == ("config.json",)

    bad_mutations = [
        {"selected_paths_json": "{not-json"},
        {"selected_paths_json": json.dumps({"a": 1})},
        {"selected_paths_json": json.dumps([])},
        {
            "selected_paths_json": json.dumps(["alt-config.json"])
        },  # torrent path, not manifest path!
        {"selected_paths_json": json.dumps(["notes.txt", "config.json"])},  # unsorted!
        {"selected_paths_json": json.dumps(["config.json", "config.json"])},  # duplicate!
        {
            "selected_paths_json": json.dumps(["config.json", "notes.txt"])
        },  # full set in partial table!
        {"manifest_event_id": "0" * 64},  # stale manifest event!
        {"torrent_sha": "f" * 64},  # stale torrent blob sha!
        {"repo": "org/other"},
        {"repo_cache_dir": ""},
        {"snapshot_dir": ""},
    ]
    for patch in bad_mutations:
        with pytest.raises(MalformedPartialSelectionError):
            parse_adopted_partial(
                {**base_row, **patch}, manifest_ev=ev, body=body, torrent_sha=t_sha
            )
