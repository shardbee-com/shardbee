"""Step 6 tests: SQLite store, name resolution chain, TOFU, first-sight pinning, trust-marked search."""

from __future__ import annotations

import asyncio
import copy
import json
import struct
from pathlib import Path

import pytest

from shardbee.constants import KIND_FOLLOW_SET, KIND_REFS, MANIFEST_SCHEMA, PROFILE_PF_HYBRID
from shardbee.index import Index
from shardbee.manifest import (
    PinConflictError,
    build_manifest_event,
    build_native_release,
    build_refs_event,
    make_torrent_file_entry,
)
from shardbee.names import NameResolver, ResolutionError
from shardbee.nostr import KeyPair, RelayPool, sign_event
from shardbee.store import Store, TofuMismatchError
from shardbee.torrent.profile import build_profile_torrent
from tests.fakes.relay import FakeRelay


def _make_model(root: Path, text: str = "tiny") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}).encode()
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + b"\x00" * 8)
    (root / "config.json").write_bytes(json.dumps({"name": text}).encode())
    return root


def _make_bridged_event(
    kp: KeyPair, folder: Path, hf_repo: str, commit: str, *, created_at: int = 100
):
    built = build_profile_torrent(PROFILE_PF_HYBRID, folder, [], repo=hf_repo, plen=32768)
    files = [
        {
            "path": p,
            "size": built.file_sizes[p],
            "sha256": built.file_hashes[p],
            "pieces_root": built.file_roots[p],
            "role": "weights" if p.endswith(".safetensors") else "config",
        }
        for p in sorted(built.file_sizes)
    ]
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": hf_repo,
        "revision": commit,
        "files": files,
        "torrents": [
            {
                "btih": built.btih,
                "btmh": built.btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {f["path"]: f["path"] for f in files},
            }
        ],
        "torrent_file": make_torrent_file_entry(built.raw),
        "web_seeds": [],
        "trackers": [],
        "license": "Apache-2.0",
        "hf_origin": {"repo": hf_repo, "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    return build_manifest_event(kp, body, created_at=created_at), body, built


def test_resolution_chain_and_tofu_and_no_fallback_for_explicit(tmp_path: Path) -> None:
    kp_creator = KeyPair.generate()
    kp_attacker = KeyPair.generate()
    kp_bridge = KeyPair.generate()
    kp_untrusted = KeyPair.generate()
    kp_curator = KeyPair.generate()

    store = Store(tmp_path / "shardbee.sqlite3")
    idx = Index(store)

    # Seed bridged model from trusted bridge AND another from untrusted pubkey.
    m_dir = _make_model(tmp_path / "hf_m")
    br_ev, _, _ = _make_bridged_event(kp_bridge, m_dir, "org/bridged-llm", "a" * 40)
    un_ev, _, _ = _make_bridged_event(kp_untrusted, m_dir, "org/untrusted-llm", "b" * 40)
    store.add_trusted_bridge(kp_bridge.pubkey_hex, label="official-bridge")
    idx.ingest_manifest(br_ev, enforce_profile_plen=False)
    idx.ingest_manifest(un_ev, enforce_profile_plen=False)

    # Seed local alias + NIP-51 list
    store.set_alias("my-alias", kp_creator.pubkey_hex, "creator-llm")
    nip51_ev = sign_event(
        kp_curator,
        KIND_FOLLOW_SET,
        "",
        [
            ["d", "models"],
            ["alias", "curated-llm", kp_creator.pubkey_hex, "creator-llm"],
            ["a", f"{KIND_REFS}:{kp_creator.pubkey_hex}:another-llm", "", "via-a-tag"],
        ],
        created_at=500,
    )
    assert idx.ingest_nip51(nip51_ev, trusted_owners={kp_curator.pubkey_hex}) == 2

    nip05_table = {
        ("_", "creator.example"): kp_creator.pubkey_hex,
        ("alice", "lab.example"): kp_creator.pubkey_hex,
    }
    resolver = NameResolver(store, nip05_fetcher=lambda u, d: nip05_table.get((u, d)))

    # 1. npub/<repo>
    r_npub = resolver.resolve(f"{kp_creator.npub}/creator-llm")
    assert (
        r_npub.source == "npub"
        and r_npub.pubkey == kp_creator.pubkey_hex
        and r_npub.explicit is True
    )
    with pytest.raises(ResolutionError):
        resolver.resolve("npub1invalidchecksum/foo")  # NEVER falls back to HF

    # 2. NIP-05 with TOFU pin (both domain/repo and user@domain/repo)
    r_dom = resolver.resolve("creator.example/creator-llm")
    assert (
        r_dom.source == "nip05" and r_dom.pubkey == kp_creator.pubkey_hex and r_dom.trust == "tofu"
    )
    r_user = resolver.resolve("alice@lab.example/creator-llm")
    assert r_user.pubkey == kp_creator.pubkey_hex

    # Missing NIP-05 raises ResolutionError, NEVER falls back to HF!
    with pytest.raises(ResolutionError):
        resolver.resolve("missing.example/some-model")

    # Key rotation at NIP-05 endpoint trips TOFU pin and NEVER falls back!
    nip05_table[("_", "creator.example")] = kp_attacker.pubkey_hex
    with pytest.raises(TofuMismatchError):
        resolver.resolve("creator.example/creator-llm")

    # 3. Local alias
    r_alias = resolver.resolve("my-alias")
    assert (
        r_alias.source == "alias"
        and r_alias.trust == "local_alias"
        and r_alias.repo == "creator-llm"
    )

    # 4. NIP-51 list
    r_n51 = resolver.resolve("curated-llm")
    assert r_n51.source == "nip51" and r_n51.pubkey == kp_creator.pubkey_hex
    assert resolver.resolve("via-a-tag").repo == "another-llm"

    # 5. Trusted bridge resolves; untrusted bridge falls through to HF fallback instead of hijacking!
    r_br = resolver.resolve("org/bridged-llm")
    assert (
        r_br.source == "bridge"
        and r_br.pubkey == kp_bridge.pubkey_hex
        and r_br.trust == "trusted_bridge"
    )

    r_un = resolver.resolve("org/untrusted-llm")
    assert r_un.source == "hf_fallback" and r_un.pubkey is None

    # 6. Unbound HF-style name falls back when allowed, fails when disabled; ./.. and NIP-05 injection rejected.
    r_hf = resolver.resolve("meta-llama/Llama-3-8B")
    assert r_hf.source == "hf_fallback" and r_hf.repo == "meta-llama/Llama-3-8B"
    for bad_name in ("org/..", "org/.", "alice@evil.com?x=1#y/model", "alice@evil.com#frag/m"):
        with pytest.raises(ResolutionError):
            resolver.resolve(bad_name)
    no_fb = NameResolver(store, nip05_fetcher=lambda u, d: None, allow_hf_fallback=False)
    with pytest.raises(ResolutionError):
        no_fb.resolve("meta-llama/Llama-3-8B")

    # Persistence check: close & reopen SQLite file.
    store.close()
    reopened = Store(tmp_path / "shardbee.sqlite3")
    assert reopened.get_nip05_pin("_@creator.example") == kp_creator.pubkey_hex
    assert reopened.get_alias("my-alias") == (kp_creator.pubkey_hex, "creator-llm")
    reopened.close()


def test_first_sight_revision_pin_and_search_trust_marking(tmp_path: Path) -> None:
    kp_a = KeyPair.generate()
    kp_b = KeyPair.generate()
    kp_c = KeyPair.generate()
    model_dir = _make_model(tmp_path / "m")

    with Store(":memory:") as store:
        idx = Index(store)
        ev1, body1, built1 = build_native_release(
            kp_a,
            model_dir,
            repo="bee-7b",
            license_spdx="Apache-2.0",
            trackers=["http://t1.example/a"],
            created_at=100,
        )
        idx.ingest_manifest(ev1)

        # Updating trackers (same revision, same btmh) is ACCEPTED as a replacement Kind A event!
        ev2, _, _ = build_native_release(
            kp_a,
            model_dir,
            repo="bee-7b",
            license_spdx="Apache-2.0",
            trackers=["http://t2.example/a"],
            created_at=200,
        )
        idx.ingest_manifest(ev2)
        stored_ev, stored_body = store.get_manifest(kp_a.pubkey_hex, "bee-7b", body1["revision"])
        assert stored_ev.id == ev2.id
        assert stored_body["trackers"] == ["http://t2.example/a"]

        # Attempt to replace same (pubkey, repo, rev) with a DIFFERENT btmh -> PinConflictError!
        evil_body = copy.deepcopy(body1)
        evil_body["torrents"][0]["btmh"] = "9" * 64
        evil_body["torrent_file"].pop("inline_b64", None)
        evil_ev = build_manifest_event(kp_a, evil_body, created_at=300)
        with pytest.raises(PinConflictError):
            idx.ingest_manifest(evil_ev)

        # Add more manifests with different trust levels to test search trust marking & ordering.
        ev_b, _, _ = build_native_release(
            kp_b, model_dir, repo="bee-tofu", license_spdx="MIT", created_at=150
        )
        ev_c, _, _ = build_native_release(
            kp_c, model_dir, repo="bee-random", license_spdx="MIT", created_at=400
        )
        idx.ingest_manifest(ev_b)
        idx.ingest_manifest(ev_c)

        store.set_alias("fav-bee", kp_a.pubkey_hex, "bee-7b")
        store.pin_or_check_nip05("_@b.example", kp_b.pubkey_hex)

        hits = idx.search("bee")
        assert [(h.repo, h.trust) for h in hits] == [
            ("bee-7b", "local_alias"),
            ("bee-tofu", "tofu"),
            ("bee-random", "untrusted"),
        ]


@pytest.mark.timeout(20)
def test_index_relay_sync_and_ref_resolution(tmp_path: Path) -> None:
    async def _run() -> None:
        kp = KeyPair.generate()
        model_dir = _make_model(tmp_path / "m")
        m_ev, m_body, _ = build_native_release(
            kp, model_dir, repo="swarm-1b", license_spdx="MIT", created_at=100
        )
        r_ev = build_refs_event(kp, "swarm-1b", {"main": m_body["revision"]}, created_at=110)

        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(m_ev)
                await pool.publish(r_ev)

                with Store(":memory:") as store:
                    idx = Index(store, relay_pool=pool)
                    got_ev, got_body = await idx.resolve_revision(kp.pubkey_hex, "swarm-1b", "main")
                    assert got_ev.id == m_ev.id
                    assert got_body["revision"] == m_body["revision"]

    asyncio.run(_run())


@pytest.mark.timeout(15)
def test_nip05_refuses_http_redirects_and_lowercases() -> None:
    """F5: real _default_nip05_fetch refuses 302 redirects and resolves 200 lowercase."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    kp = KeyPair.generate()
    hit_secret = False

    class _H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self) -> None:
            nonlocal hit_secret
            self.close_connection = True
            if self.path.startswith("/.well-known/nostr.json?name=redir"):
                self.send_response(302)
                self.send_header("Location", "/secret")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path.startswith("/.well-known/nostr.json?name=alice"):
                body = json.dumps({"names": {"alice": kp.pubkey_hex}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                hit_secret = True
                self.send_response(200)
                self.send_header("Content-Length", "6")
                self.end_headers()
                self.wfile.write(b"SECRET")

    class _S(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    srv = _S(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        with Store(":memory:") as store:
            res = NameResolver(store, allow_loopback=True)
            # Uppercase user/domain normalized to lowercase and resolved via real HTTP
            got = res.resolve(f"Alice@127.0.0.1:{port}/tiny")
            assert got.pubkey == kp.pubkey_hex
            # 302 redirect MUST be refused and /secret never contacted
            with pytest.raises(ResolutionError):
                res.resolve(f"redir@127.0.0.1:{port}/tiny")
            assert hit_secret is False
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=2.0)


def test_store_concurrent_writes_thread_safe() -> None:
    """F6: 8 threads x 100 concurrent writes produce zero SQLite errors."""
    import concurrent.futures

    errors: list[Exception] = []
    with Store(":memory:") as store:

        def _worker(tid: int) -> None:
            try:
                for i in range(100):
                    store.set_alias(f"a-{tid}-{i}", "1" * 64, f"repo-{i}")
                    store.pin_revision("2" * 64, f"r-{i % 10}", "a" * 40, "b" * 64, f"{i:064x}")
                    store.replace_nip51_list(
                        "3" * 64, f"list-{tid}", f"{i:064x}", i + 1, [(f"n-{tid}", "1" * 64, "m")]
                    )
            except Exception as exc:
                errors.append(exc)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_worker, range(8)))
    assert errors == []


def test_stale_nip51_replay_and_invalid_pubkey() -> None:
    """F7: newer NIP-51 wins over older replay (including empty lists); invalid target pubkey rejected."""
    kp_cur = KeyPair.generate()
    kp_new = KeyPair.generate()
    kp_old = KeyPair.generate()
    with Store(":memory:") as store:
        idx = Index(store)
        trusted = {kp_cur.pubkey_hex}
        newer = sign_event(
            kp_cur,
            KIND_FOLLOW_SET,
            "",
            [["d", "l1"], ["alias", "my-m", kp_new.pubkey_hex, "new-repo"]],
            created_at=200,
        )
        older = sign_event(
            kp_cur,
            KIND_FOLLOW_SET,
            "",
            [["d", "l1"], ["alias", "my-m", kp_old.pubkey_hex, "old-repo"]],
            created_at=100,
        )
        assert idx.ingest_nip51(newer, trusted_owners=trusted) == 1
        assert idx.ingest_nip51(older, trusted_owners=trusted) == 0
        assert store.get_nip51_alias("my-m") == (kp_new.pubkey_hex, "new-repo")

        # G18: untrusted pubkey rejected (trusted_owners is mandatory).
        with pytest.raises(Exception):
            idx.ingest_nip51(newer, trusted_owners={kp_new.pubkey_hex})

        # Newer empty list clears entries and still beats stale replay.
        empty_newer = sign_event(kp_cur, KIND_FOLLOW_SET, "", [["d", "l1"]], created_at=300)
        idx.ingest_nip51(empty_newer, trusted_owners=trusted)
        assert store.get_nip51_alias("my-m") is None
        idx.ingest_nip51(newer, trusted_owners=trusted)
        assert store.get_nip51_alias("my-m") is None

        bad_pk = sign_event(
            kp_cur,
            KIND_FOLLOW_SET,
            "",
            [["d", "l2"], ["alias", "bad", "not-hex", "r"]],
            created_at=400,
        )
        with pytest.raises(Exception):
            idx.ingest_nip51(bad_pk, trusted_owners=trusted)


def test_pin_committed_only_after_torrent_verified(tmp_path: Path) -> None:
    """F8: large release without inline .torrent stays pending until its .torrent verifies."""
    kp = KeyPair.generate()
    m_dir = _make_model(tmp_path / "big")
    _, body, built = build_native_release(
        kp, m_dir, repo="big-m", license_spdx="MIT", created_at=100
    )
    no_inline = copy.deepcopy(body)
    no_inline["torrent_file"].pop("inline_b64", None)
    ev = build_manifest_event(kp, no_inline, created_at=100)

    with Store(":memory:") as store:
        idx = Index(store)
        idx.ingest_manifest(ev)
        # Pending only — NOT pinned yet!
        assert store.get_revision_pin(kp.pubkey_hex, "big-m", body["revision"]) is None
        # Once torrent bytes verify, first-sight pin commits!
        idx.verify_and_pin_manifest(kp.pubkey_hex, "big-m", body["revision"], built.raw)
        assert store.get_revision_pin(kp.pubkey_hex, "big-m", body["revision"]) == built.btmh


@pytest.mark.timeout(20)
def test_tags_persist_new_ref_resync_and_bad_relay_event_isolated(tmp_path: Path) -> None:
    """F10 + F12 + F18: tags resolve after reopen, new ref re-syncs, malformed event doesn't abort sync, LIKE escapes %/_."""

    async def _run() -> None:
        kp = KeyPair.generate()
        other = KeyPair.generate()
        m_dir = _make_model(tmp_path / "m")
        m_ev, m_body, _ = build_native_release(
            kp, m_dir, repo="bee_100%", license_spdx="MIT", created_at=100
        )
        r_ev1 = build_refs_event(
            kp,
            "bee_100%",
            {"main": m_body["revision"]},
            tags_map={"v1": m_body["revision"]},
            created_at=110,
        )

        # Malformed signed event (unsafe .bin file, distinct d-tag) and wrong-author event on the same relay (F12).
        bad_body = copy.deepcopy(m_body)
        bad_body["revision"] = "f" * 40
        bad_body["files"] = [{"path": "evil.bin", "size": 1, "sha256": "0" * 64, "role": "weights"}]
        bad_ev = build_manifest_event(kp, bad_body, created_at=105)
        wrong_author_ev = build_manifest_event(other, m_body, created_at=106)

        db_path = tmp_path / "tags.sqlite3"
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(m_ev)
                await pool.publish(r_ev1)
                await pool.publish(bad_ev)
                await pool.publish(wrong_author_ev)

                with Store(db_path) as store:
                    idx = Index(store, relay_pool=pool)
                    ingested, errs = await idx.sync_repo(kp.pubkey_hex, "bee_100%")
                    assert ingested >= 2 and len(errs) >= 1
                    # LIKE wildcard escaping (F18): "%" must match literal %, not arbitrary chars
                    assert len(idx.search("100%")) == 1
                    assert idx.search("beeX100") == []

                # Reopen store from disk: tag v1 still resolves! (F10)
                with Store(db_path) as reopened:
                    idx2 = Index(reopened, relay_pool=pool)
                    ev_v1, _ = await idx2.resolve_revision(kp.pubkey_hex, "bee_100%", "v1")
                    assert ev_v1.id == m_ev.id

                    # Publish a brand-new ref 'beta' AFTER cache was filled -> re-syncs and resolves! (F10)
                    r_ev2 = build_refs_event(
                        kp,
                        "bee_100%",
                        {"main": m_body["revision"], "beta": m_body["revision"]},
                        tags_map={"v1": m_body["revision"]},
                        created_at=200,
                    )
                    await pool.publish(r_ev2)
                    ev_beta, _ = await idx2.resolve_revision(kp.pubkey_hex, "bee_100%", "beta")
                    assert ev_beta.id == m_ev.id

    asyncio.run(_run())


def test_stale_event_does_not_create_pin(tmp_path: Path) -> None:
    """G3: newer pending event followed by older verified event must NOT pin the older btmh."""
    kp = KeyPair.generate()
    commit = "e" * 40
    m1 = _make_model(tmp_path / "v1", text="old")
    m2 = _make_model(tmp_path / "v2", text="new")
    ev_old, _, b_old = _make_bridged_event(kp, m1, "org/race", commit, created_at=100)
    _, body_new, b_new = _make_bridged_event(kp, m2, "org/race", commit, created_at=200)
    assert b_old.btmh != b_new.btmh
    body_new_pending = copy.deepcopy(body_new)
    body_new_pending["torrent_file"].pop("inline_b64", None)
    ev_new_pending = build_manifest_event(kp, body_new_pending, created_at=200)

    with Store(":memory:") as store:
        idx = Index(store)
        idx.ingest_manifest(ev_new_pending, enforce_profile_plen=False)  # pending (created_at=200)
        assert store.get_revision_pin(kp.pubkey_hex, "org/race", commit) is None
        # Stale older verified event (created_at=100) arrives -> must NOT create pin for b_old!
        idx.ingest_manifest(ev_old, enforce_profile_plen=False)
        assert store.get_revision_pin(kp.pubkey_hex, "org/race", commit) is None
        # Newer event can still be verified and pinned cleanly!
        idx.verify_and_pin_manifest(
            kp.pubkey_hex, "org/race", commit, b_new.raw, enforce_profile_plen=False
        )
        assert store.get_revision_pin(kp.pubkey_hex, "org/race", commit) == b_new.btmh


@pytest.mark.timeout(20)
def test_mutable_ref_refreshes_after_ttl(tmp_path: Path) -> None:
    """G8: mutable refs refresh from relays once TTL expires; 40-hex revision lookup stays local."""

    async def _run() -> None:
        kp = KeyPair.generate()
        now = [1000.0]
        ev1, b1, _ = build_native_release(
            kp, _make_model(tmp_path / "r1", "v1"), repo="ttl-m", license_spdx="MIT", created_at=100
        )
        ev2, b2, _ = build_native_release(
            kp, _make_model(tmp_path / "r2", "v2"), repo="ttl-m", license_spdx="MIT", created_at=200
        )
        refs1 = build_refs_event(kp, "ttl-m", {"main": b1["revision"]}, created_at=110)
        refs2 = build_refs_event(kp, "ttl-m", {"main": b2["revision"]}, created_at=210)

        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(ev1)
                await pool.publish(refs1)
                with Store(":memory:") as store:
                    idx = Index(store, relay_pool=pool, ref_ttl=60.0, clock=lambda: now[0])
                    _, got1 = await idx.resolve_revision(kp.pubkey_hex, "ttl-m", "main")
                    assert got1["revision"] == b1["revision"]

                    await pool.publish(ev2)
                    await pool.publish(refs2)
                    now[0] += 30.0  # within TTL -> served from cache
                    _, cached = await idx.resolve_revision(kp.pubkey_hex, "ttl-m", "main")
                    assert cached["revision"] == b1["revision"]

                    now[0] += 31.0  # past 60s TTL -> refreshes from relays!
                    _, refreshed = await idx.resolve_revision(kp.pubkey_hex, "ttl-m", "main")
                    assert refreshed["revision"] == b2["revision"]

                    # 40-hex revision lookup stays local even without relay_pool
                    offline = Index(store, relay_pool=None)
                    _, local_rev = await offline.resolve_revision(
                        kp.pubkey_hex, "ttl-m", b1["revision"]
                    )
                    assert local_rev["revision"] == b1["revision"]

    asyncio.run(_run())


def test_pr7_hex40_revision_bypasses_refs_and_refs_reject_hex40_keys(tmp_path: Path) -> None:
    """PR7 (#29): verify_refs_event rejects 40-hex ref/tag keys; 40-hex lookup in Index and CatalogIndexer bypasses refs."""
    from shardbee.catalog.indexer import CatalogConfig, CatalogIndexer
    from shardbee.manifest import ManifestError, verify_refs_event

    kp = KeyPair.generate()
    ev1, b1, _ = build_native_release(
        kp,
        _make_model(tmp_path / "rev_a", "rev-a"),
        repo="pin-m",
        license_spdx="MIT",
        created_at=100,
    )
    ev2, b2, _ = build_native_release(
        kp,
        _make_model(tmp_path / "rev_b", "rev-b"),
        repo="pin-m",
        license_spdx="MIT",
        created_at=200,
    )
    rev_a, rev_b = b1["revision"], b2["revision"]
    assert rev_a != rev_b

    # 1) verify_refs_event rejects 40-hex ref and tag keys
    bad_ref_ev = build_refs_event(kp, "pin-m", {"main": rev_b, rev_a: rev_b}, created_at=210)
    with pytest.raises(ManifestError, match="40-hex"):
        verify_refs_event(bad_ref_ev, expected_pubkey=kp.pubkey_hex)
    bad_tag_ev = build_refs_event(
        kp, "pin-m", {"main": rev_b}, tags_map={rev_a.upper(): rev_b}, created_at=211
    )
    with pytest.raises(ManifestError, match="40-hex"):
        verify_refs_event(bad_tag_ev, expected_pubkey=kp.pubkey_hex)

    # 2) Even if a legacy DB row maps rev_a -> rev_b, Index.resolve_revision and CatalogIndexer bypass refs for 40-hex!
    with Store(":memory:") as store:
        idx = Index(store)
        idx.ingest_manifest(
            ev2, enforce_profile_plen=False
        )  # ONLY rev_b is cached; rev_a is absent!
        store.upsert_refs(
            bad_ref_ev, {"repo": "pin-m", "refs": {"main": rev_b, rev_a: rev_b}, "tags": {}}
        )
        # Missing rev_a MUST fail instead of being redirected to rev_b!
        with pytest.raises(ManifestError):
            asyncio.run(idx.resolve_revision(kp.pubkey_hex, "pin-m", rev_a))

        # CatalogIndexer._select_revision_row must also bypass refs for 40-hex rev_a
        cat = CatalogIndexer(store, CatalogConfig(mode="live"))
        assert cat._select_revision_row(kp.pubkey_hex, "pin-m", rev=rev_a) is None
        sel_b = cat._select_revision_row(kp.pubkey_hex, "pin-m", rev=rev_b)
        assert sel_b is not None and sel_b[0]["revision"] == rev_b

        # Once rev_a is ingested, exact 40-hex lookup returns rev_a (never rev_b)
        idx.ingest_manifest(ev1, enforce_profile_plen=False)
        _, got_a = asyncio.run(idx.resolve_revision(kp.pubkey_hex, "pin-m", rev_a))
        assert got_a["revision"] == rev_a
