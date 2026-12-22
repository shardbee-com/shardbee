"""M9 Step 7 tests: libtorrent-free shardbee-crawler, XML/XXE security, NIP-35 filtering, ACKs & CLI."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest
from aiohttp import web

from shardbee.constants import (
    KIND_MANIFEST,
    KIND_NIP35_TORRENT,
    KIND_REFS,
    PRIMARY_TRACKER_ANNOUNCE,
)
from shardbee.crawler.cli import CrawlerConfig, CrawlerRunner
from shardbee.crawler.cli import main as crawler_main
from shardbee.crawler.policy import (
    CrawledCandidate,
    candidate_fingerprint,
    sanitize_repo_slug,
)
from shardbee.crawler.publisher import CrawlerPublisher
from shardbee.crawler.registry import load_official_registry
from shardbee.crawler.sources.academictorrents import (
    XMLSecurityError,
    parse_academictorrents_xml,
)
from shardbee.crawler.sources.nostr35 import crawl_nostr35, parse_nip35_event
from shardbee.crawler.state import (
    CrawlerState,
    crawler_heartbeat_path,
    ensure_crawler_keypair,
)
from shardbee.licenses import extract_display_license, normalize_license
from shardbee.nostr.event import sign_event
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.profile import bencode
from tests.fakes.relay import FakeRelay

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_v1_torrent(
    name: str,
    files: dict[str, bytes],
    *,
    piece_len: int = 16384,
    announce: str = "https://academictorrents.com/announce.php",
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
    return bencode({b"announce": announce.encode("utf-8"), b"info": info}), btih


def test_official_registry_bundled_valid_and_license_extractor(tmp_path: Path) -> None:
    import json

    entries = load_official_registry()
    assert len(entries) >= 1
    for e in entries:
        assert len(e.btih) == 40
        assert e.trackers[0] == PRIMARY_TRACKER_ANNOUNCE
        assert "openface.co" not in e.repo.lower()
        assert "openface.co" not in (e.source_url or "").lower()
        assert all("openface.co" not in t.lower() for t in e.trackers)
        assert "mistral-7b-v0.1" not in e.repo.lower()
        assert "mixtral-8x7b" not in e.repo.lower()

    assert extract_display_license("Apache-2.0") == "Apache-2.0"
    assert extract_display_license("MIT License") == "MIT"
    assert extract_display_license("", "Released under Apache 2.0 license.") == "Apache-2.0"
    assert extract_display_license("CC-BY-NC-4.0") == "CC-BY-NC-4.0"
    assert extract_display_license("", "Apache 2.0 but non-commercial only") == "unspecified"
    assert extract_display_license("Llama 3 Community License") == "Llama 3 Community License"
    assert extract_display_license("MiSTRAL 5 MEOW") == "MiSTRAL 5 MEOW"

    # Official registry accepts custom license + .nfo/.sha256 sidecars and rejects openface.co license
    custom_reg = tmp_path / "custom_registry.json"
    custom_reg.write_text(
        json.dumps(
            {
                "version": 1,
                "entries": [
                    {
                        "btih": "a" * 40,
                        "creator": "Mistral AI",
                        "repo": "mistralai/Mistral-Nano",
                        "license": "MiSTRAL 5 MEOW",
                        "files": [
                            {"path": "model-00001-of-00004.safetensors", "size": 1024},
                            {"path": "release.nfo", "size": 128},
                            {"path": "SHA256SUMS", "size": 64},
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_official_registry(custom_reg)
    assert len(loaded) == 1
    assert loaded[0].license == "MiSTRAL 5 MEOW"
    assert {f["path"]: f["role"] for f in loaded[0].files} == {
        "model-00001-of-00004.safetensors": "weights",
        "release.nfo": "doc",
        "SHA256SUMS": "doc",
    }

    # Apache-2.0 candidate fingerprint must stay identical to base (zero republish churn)
    fp_cand = CrawledCandidate(
        source="academic_torrents",
        btih="a" * 40,
        repo="academictorrents/demo-7b",
        license=normalize_license("apache-2.0"),
        files=({"path": "model.safetensors", "size": 4096, "role": "weights"},),
        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
        summary="Demo model",
        source_url="https://academictorrents.com/details/" + "a" * 40,
        auto_publish=True,
    )
    assert (
        candidate_fingerprint(fp_cand)
        == "067c0dea2d4c23816c750236191c7d981ec373392ac2090a5eb89386c8b75abe"
    )


def test_xml_xxe_and_billion_laughs_rejected() -> None:
    xxe = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<rss><channel><item><title>&xxe;</title></item></channel></rss>"
    )
    with pytest.raises(XMLSecurityError):
        parse_academictorrents_xml(xxe)

    billion_laughs = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>'
        b"<rss><channel><item><title>&lol2;</title></item></channel></rss>"
    )
    with pytest.raises(XMLSecurityError):
        parse_academictorrents_xml(billion_laughs)

    # Size cap enforced before parsing
    with pytest.raises(ValueError, match="exceeds maximum size"):
        parse_academictorrents_xml(b"<rss/>", max_bytes=4)


def test_crawler_academictorrents_and_idempotent_cycles(tmp_path: Path) -> None:
    # Build 4 mock torrents:
    # 1. Safe safetensors + MIT license -> auto-publish
    safe_raw, safe_btih = _make_v1_torrent(
        "DeepSeek-R1-Safe",
        {"config.json": b'{"ok":true}', "model-00001.safetensors": b"\x00" * 128},
    )
    # 2. Safe GGUF + NO license -> auto-publishes with license="unspecified"
    gguf_raw, gguf_btih = _make_v1_torrent(
        "Qwen-35B-GGUF",
        {"qwen-q4.gguf": b"GGUF" + b"\x00" * 128},
    )
    # 2b. Safe safetensors + custom/NC license -> auto-publishes with verbatim license
    custom_raw, custom_btih = _make_v1_torrent(
        "Mistral-Custom-7B",
        {"model.safetensors": b"\x00" * 128, "release.nfo": b"Mistral notes\n"},
    )
    # 3. Legacy .pth pickle -> REJECTED!
    pth_raw, pth_btih = _make_v1_torrent(
        "mixtral-8x7b-32kseqlen",
        {"consolidated.00.pth": b"PK\x03\x04pickle", "params.json": b"{}"},
    )
    # 4. Safe weights but served mismatched bytes -> REJECTED!
    mismatch_btih = "9" * 40

    rss_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>DeepSeek-R1 Safetensors Weights</title>
    <category>Dataset</category>
    <infohash>{safe_btih}</infohash>
    <description>Open reasoning model weights released under MIT license.</description>
    <license>MIT</license>
  </item>
  <item>
    <title>TalkToAi Code Qwen4 35B A3B GGUF</title>
    <category>Dataset</category>
    <infohash>{gguf_btih}</infohash>
    <description>Single-file GGUF weights for local inference.</description>
  </item>
  <item>
    <title>Mistral Custom 7B Safetensors</title>
    <category>Dataset</category>
    <infohash>{custom_btih}</infohash>
    <description>Weights with custom license and release notes.</description>
    <license>MiSTRAL 5 MEOW</license>
  </item>
  <item>
    <title>mixtral-8x7b-32kseqlen weights</title>
    <category>Dataset</category>
    <infohash>{pth_btih}</infohash>
    <description>Legacy PyTorch checkpoint Apache-2.0.</description>
    <license>Apache-2.0</license>
  </item>
  <item>
    <title>Mismatch 7B LLM Weights</title>
    <category>Dataset</category>
    <infohash>{mismatch_btih}</infohash>
    <description>Apache-2.0 model weights</description>
    <license>Apache-2.0</license>
  </item>
  <item>
    <title>Transformer Paper PDF</title>
    <category>Paper</category>
    <infohash>{"1" * 40}</infohash>
    <description>LLM paper</description>
  </item>
  <item>
    <title>Human Genome Alignment Dataset</title>
    <category>Dataset</category>
    <infohash>{"2" * 40}</infohash>
    <description>Bioinformatics sequencing records</description>
  </item>
</channel></rss>""".encode()

    torrents_by_btih = {
        safe_btih: safe_raw,
        gguf_btih: gguf_raw,
        custom_btih: custom_raw,
        pth_btih: pth_raw,
        mismatch_btih: safe_raw,  # Wrong infohash!
    }
    fetched_paths: list[str] = []

    async def _handle_rss(_req: web.Request) -> web.Response:
        return web.Response(body=rss_xml, content_type="application/xml")

    async def _handle_torrent(req: web.Request) -> web.Response:
        btih = req.match_info["btih"].lower()
        fetched_paths.append(btih)
        raw = torrents_by_btih.get(btih)
        if raw is None:
            return web.Response(status=404)
        return web.Response(body=raw, content_type="application/x-bittorrent")

    async def _run() -> None:
        app = web.Application()
        app.router.add_get("/rss.xml", _handle_rss)
        app.router.add_get("/download/{btih}.torrent", _handle_torrent)
        runner_web = web.AppRunner(app)
        await runner_web.setup()
        site = web.TCPSite(runner_web, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        base = f"http://127.0.0.1:{port}"

        try:
            async with FakeRelay() as relay:
                state_dir = tmp_path / "state"
                cfg = CrawlerConfig(
                    state_dir=state_dir,
                    relays=(relay.url,),
                    allow_loopback=True,
                    enable_official=True,
                    enable_academic_torrents=True,
                    enable_nostr35=False,
                    at_rss_url=f"{base}/rss.xml",
                    at_db_url="",
                    at_torrent_url_template=f"{base}/download/{{btih}}.torrent",
                    at_fetch_interval_s=0.0,
                    pace_s=0.0,
                )
                now_val = [1_750_000_000.0]
                cr = CrawlerRunner(cfg, clock=lambda: now_val[0])
                try:
                    # Cycle 1
                    res1 = await cr.run_cycle()
                    assert res1["ok"] is True
                    # 4 official entries + 3 auto-published AT models (MIT, unspecified, MiSTRAL 5 MEOW) = 7 published
                    assert res1["cycle"]["published_new"] == 7
                    assert res1["cycle"]["queued_review"] == 0
                    assert res1["cycle"]["events_sent"] == 14  # 7 * (Kind 33003 + Kind 33004)
                    assert res1["pending_review"] == 0
                    assert crawler_heartbeat_path(state_dir).is_file()

                    # Paper & Genome datasets were NEVER fetched!
                    assert "1" * 40 not in fetched_paths
                    assert "2" * 40 not in fetched_paths
                    # Legacy .pth & mismatched torrent were NOT published or queued!
                    assert cr.state.get_published(pth_btih) is None
                    assert cr.state.get_published(mismatch_btih) is None
                    assert cr.state.get_published(safe_btih) is not None
                    assert cr.state.get_published(gguf_btih) is not None
                    assert cr.state.get_published(custom_btih) is not None

                    import json

                    gguf_body = json.loads(
                        json.loads(cr.state.get_published(gguf_btih)["manifest_event_json"])[
                            "content"
                        ]
                    )
                    assert gguf_body["license"] == "unspecified"
                    custom_body = json.loads(
                        json.loads(cr.state.get_published(custom_btih)["manifest_event_json"])[
                            "content"
                        ]
                    )
                    assert custom_body["license"] == "MiSTRAL 5 MEOW"

                    # Relay received ONLY Kind 33003 and Kind 33004 (ZERO Kind 2003!)
                    relay_evs = relay.all_events()
                    assert {e.kind for e in relay_evs} == {KIND_MANIFEST, KIND_REFS}
                    assert KIND_NIP35_TORRENT not in {e.kind for e in relay_evs}
                    assert len(relay_evs) == 14

                    # Cycle 2 (idempotent!): ZERO duplicate events sent!
                    now_val[0] += 10.0
                    res2 = await cr.run_cycle()
                    assert res2["cycle"]["published_new"] == 0
                    assert res2["cycle"]["retried_acks"] == 0
                    assert res2["cycle"]["events_sent"] == 0
                    assert len(relay.all_events()) == 14

                    # Review queue holds an untrusted Nostr hit -> approve WITHOUT --license succeeds!
                    untrusted_btih = "7" * 40
                    untrusted_cand = CrawledCandidate(
                        source="nostr",
                        btih=untrusted_btih,
                        repo="nostr/untrusted-community-gguf",
                        license="CC-BY-NC-4.0",
                        files=({"path": "qwen-q4.gguf", "size": 132, "role": "weights"},),
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="untrusted_nostr_author",
                        license_hint="CC-BY-NC-4.0",
                    )
                    rid, queued = cr.state.enqueue_review(untrusted_cand, now=now_val[0])
                    assert queued is True
                    app_res = await cr.publisher.approve_review_item(rid)
                    assert app_res["action"] == "published"
                    assert app_res["license"] == "CC-BY-NC-4.0"
                    assert app_res["events_sent"] == 2
                    assert cr.state.count_review(status="pending") == 0
                    assert cr.state.get_published(untrusted_btih) is not None
                    assert len(relay.all_events()) == 16
                finally:
                    cr.close()
        finally:
            await runner_web.cleanup()

    asyncio.run(_run())


def test_nostr35_hostile_filtering_anti_echo_and_caps(tmp_path: Path) -> None:
    crawler_kp = KeyPair.generate()
    trusted_kp = KeyPair.generate()
    untrusted_kp = KeyPair.generate()
    spammer_kp = KeyPair.generate()

    def _mk_nip35(
        kp: KeyPair,
        btih: str,
        *,
        title: str = "Safe-Model-7B",
        files: list[tuple[str, str]] | None = None,
        extra_tags: list[list[str]] | None = None,
        content: str = "Released under Apache-2.0",
        created_at: int = 1_750_000_100,
    ):
        tags: list[list[str]] = [["title", title], ["x", btih]]
        for fp, fsz in files or [("model.safetensors", "4096"), ("config.json", "256")]:
            tags.append(["file", fp, fsz])
        if extra_tags:
            tags.extend(extra_tags)
        return sign_event(kp, KIND_NIP35_TORRENT, content, tags, created_at=created_at)

    # Anti-echo: own pubkey -> rejected
    ev_own = _mk_nip35(crawler_kp, "a" * 40)
    assert parse_nip35_event(ev_own, own_pubkey=crawler_kp.pubkey_hex) is None

    # Anti-echo: #a pointing to 33003: manifest -> rejected
    ev_echo = _mk_nip35(
        trusted_kp,
        "b" * 40,
        extra_tags=[["a", f"{KIND_MANIFEST}:{trusted_kp.pubkey_hex}:repo@{'b' * 40}"]],
    )
    assert parse_nip35_event(ev_echo, own_pubkey=crawler_kp.pubkey_hex) is None

    # Hostile: unsafe .pth file tag -> rejected
    ev_pth = _mk_nip35(
        trusted_kp, "c" * 40, files=[("model.safetensors", "4096"), ("evil.pth", "128")]
    )
    assert parse_nip35_event(ev_pth, own_pubkey=crawler_kp.pubkey_hex) is None

    # Hostile: path traversal -> rejected
    ev_trav = _mk_nip35(trusted_kp, "d" * 40, files=[("../escape.safetensors", "4096")])
    assert parse_nip35_event(ev_trav, own_pubkey=crawler_kp.pubkey_hex) is None

    # Hostile: no weights file (config.json only) -> rejected
    ev_now = _mk_nip35(trusted_kp, "e" * 40, files=[("config.json", "256")])
    assert parse_nip35_event(ev_now, own_pubkey=crawler_kp.pubkey_hex) is None

    # Hostile: hybrid btmh mirror -> rejected
    ev_hyb = _mk_nip35(trusted_kp, "f" * 40, extra_tags=[["i", f"btmh:{'0' * 64}"]])
    assert parse_nip35_event(ev_hyb, own_pubkey=crawler_kp.pubkey_hex) is None

    # Hostile: openface.co content -> rejected
    ev_of = _mk_nip35(trusted_kp, "1" * 40, content="mirror from https://openface.co/x")
    assert parse_nip35_event(ev_of, own_pubkey=crawler_kp.pubkey_hex) is None

    # Valid trusted author -> auto_publish=True even with custom license
    ev_trusted = _mk_nip35(
        trusted_kp, "2" * 40, title="org/Trusted-Model", extra_tags=[["license", "MiSTRAL 5 MEOW"]]
    )
    # Valid untrusted author -> auto_publish=False (review queue) with license + license_hint preserved
    ev_untrusted = _mk_nip35(
        untrusted_kp,
        "3" * 40,
        title="anon/Community-GGUF",
        files=[("m.gguf", "8192")],
        extra_tags=[["license", "CC-BY-NC-4.0"]],
    )
    # Spammer sends 4 valid events; per-author daily cap of 2 allows only 2!
    spam_evs = [
        _mk_nip35(spammer_kp, f"{i:040x}", title=f"spam/model-{i}", created_at=1_750_000_200 + i)
        for i in range(10, 14)
    ]

    async def _run() -> None:
        async with FakeRelay() as relay:
            for ev in (
                ev_own,
                ev_echo,
                ev_pth,
                ev_trav,
                ev_now,
                ev_hyb,
                ev_of,
                ev_trusted,
                ev_untrusted,
                *spam_evs,
            ):
                relay.inject_event(ev)

            with CrawlerState(tmp_path / "crawler.sqlite3") as st:
                cands = await crawl_nostr35(
                    relays=[relay.url],
                    own_pubkey=crawler_kp.pubkey_hex,
                    state=st,
                    trusted_authors=frozenset({trusted_kp.pubkey_hex}),
                    max_per_author_day=2,
                    allow_loopback=True,
                    clock=lambda: 1_750_000_500.0,
                )
                by_btih = {c.btih: c for c in cands}
                assert "2" * 40 in by_btih and by_btih["2" * 40].auto_publish is True
                assert by_btih["2" * 40].license == "MiSTRAL 5 MEOW"
                assert "3" * 40 in by_btih and by_btih["3" * 40].auto_publish is False
                assert by_btih["3" * 40].review_reason == "untrusted_nostr_author"
                assert by_btih["3" * 40].license == "CC-BY-NC-4.0"
                assert by_btih["3" * 40].license_hint == "CC-BY-NC-4.0"
                assert by_btih["3" * 40].incompatible_license is False
                spam_accepted = [c for c in cands if c.author_pubkey == spammer_kp.pubkey_hex]
                assert len(spam_accepted) == 2

    asyncio.run(_run())


def test_per_event_relay_ack_retry_never_republishes_acked_relays(tmp_path: Path) -> None:
    """Codex M4: retries send ONLY to relays that have not yet ACKed an event."""
    kp, _, _ = ensure_crawler_keypair(tmp_path)
    cand = CrawledCandidate(
        source="official",
        btih="7" * 40,
        repo="org/retry-test",
        license="MIT",
        files=(),
        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
        summary="Retry test",
        auto_publish=True,
    )

    async def _run() -> None:
        # Relay 1 accepts everything; Relay 2 rejects KIND_MANIFEST on first attempt
        async with FakeRelay() as r1, FakeRelay(reject_kinds={KIND_MANIFEST}) as r2:
            with CrawlerState(tmp_path / "retry.sqlite3") as st:
                pub = CrawlerPublisher(
                    kp,
                    st,
                    relays=(r1.url, r2.url),
                    allow_loopback=True,
                    pace_s=0.0,
                    clock=lambda: 1_750_000_000.0,
                )
                s1 = await pub.process_batch([cand])
                assert s1.published_new == 1
                assert len(r1.all_events()) == 2
                assert len(r2.all_events()) == 1  # Only refs accepted on r2

                # Now r2 stops rejecting KIND_MANIFEST; retry must send ONLY manifest to r2 (1 send total!)
                r2.reject_kinds.clear()
                s2 = await pub.process_batch([cand])
                assert s2.published_new == 0
                assert s2.retried_acks == 1
                assert s2.events_sent == 1  # Strictly 1 event sent (manifest -> r2 only!)
                assert len(r2.all_events()) == 2

                # Third cycle: 0 events sent!
                s3 = await pub.process_batch([cand])
                assert s3.unchanged == 1
                assert s3.events_sent == 0

    asyncio.run(_run())


def test_untrusted_candidate_cannot_repoint_taken_repo_name(tmp_path: Path) -> None:
    """A second torrent claiming an already-published repo name goes to review, not refs.main."""
    kp, _, _ = ensure_crawler_keypair(tmp_path)

    def _cand(btih: str) -> CrawledCandidate:
        return CrawledCandidate(
            source="academic_torrents",
            btih=btih,
            repo="academictorrents/same-title",
            license="MIT",
            files=(),
            trackers=(PRIMARY_TRACKER_ANNOUNCE,),
            auto_publish=True,
        )

    async def _run() -> None:
        with CrawlerState(tmp_path / "taken.sqlite3") as st:
            pub = CrawlerPublisher(kp, st, relays=(), pace_s=0.0, clock=lambda: 1_750_000_000.0)
            assert await pub.process_candidate(_cand("a" * 40)) == "published"
            assert await pub.process_candidate(_cand("b" * 40)) == "queued"
            assert st.get_published("b" * 40) is None
            assert (st.get_published("a" * 40) or {}).get("repo") == "academictorrents/same-title"
            # Approving the blocked item fails cleanly and leaves it pending.
            rid = st.list_review_queue(status="pending", limit=5)[0]["id"]
            with pytest.raises(ValueError, match="already used"):
                await pub.approve_review_item(int(rid))
            assert len(st.list_review_queue(status="pending", limit=5)) == 1
            # An HF release owns its name too, case-insensitively.
            ev = sign_event(kp, 1, "hf")
            st.save_hf_release(
                repo="Org/HF-Name",
                commit_sha="c" * 40,
                weights_set_sha256="d" * 64,
                btih="e" * 40,
                btmh="f" * 64,
                torrent_sha256="0" * 64,
                total_bytes=1,
                manifest_ev=ev,
                refs_ev=ev,
                is_historical_pin=False,
                now=1.0,
            )
            hf_clash = CrawledCandidate(
                source="nostr",
                btih="9" * 40,
                repo="org/hf-name",
                license="MIT",
                files=(),
                trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                auto_publish=True,
            )
            assert await pub.process_candidate(hf_clash) == "queued"

    asyncio.run(_run())


def test_crawler_cli_keygen_healthcheck_and_swarm_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sd = tmp_path / "cstate"
    # Healthcheck fails when no heartbeat exists
    assert crawler_main(["healthcheck", "--state-dir", str(sd)]) == 1
    capsys.readouterr()

    # Keygen + whoami work without libtorrent and print CRAWLER_NPUB=
    assert crawler_main(["keygen", "--state-dir", str(sd)]) == 0
    out_kg = capsys.readouterr().out
    assert "CRAWLER_NPUB=npub1" in out_kg
    npub_line = next(ln for ln in out_kg.splitlines() if ln.startswith("CRAWLER_NPUB="))
    crawler_npub = npub_line.split("=", 1)[1].strip()
    assert crawler_main(["whoami", "--state-dir", str(sd)]) == 0
    assert "CRAWLER_NPUB=npub1" in capsys.readouterr().out

    # Run once offline (official source only, testing --trusted-nostr-author npub decoding) -> writes heartbeat!
    assert (
        crawler_main(
            [
                "run",
                "--state-dir",
                str(sd),
                "--once",
                "--no-relays",
                "--trusted-nostr-author",
                crawler_npub,
                "--disable-academic-torrents",
                "--disable-nostr35",
                "--pace-seconds",
                "0",
                "--json",
            ]
        )
        == 0
    )
    assert crawler_main(["healthcheck", "--state-dir", str(sd)]) == 0

    # Verify root Dockerfile invariants (pinned deps, crawler state dir)
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "/var/lib/shardbee-crawler" in dockerfile
    assert '"aiohttp>=3.14.5,<4"' in dockerfile
    assert '"coincurve>=21.0.0,<22"' in dockerfile


def test_crawler_pending_ack_retry_on_cycle_2(tmp_path: Path) -> None:
    """Finding #6: CrawlerRunner.run_cycle() retries rejected Kind 33004 refs for AT models on Cycle 2."""
    safe_raw, safe_btih = _make_v1_torrent(
        "AT-Retry-Model",
        {"model.safetensors": b"\x00" * 128},
    )
    rss_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><item>
  <title>AT Retry LLM 7B Safetensors</title>
  <category>Dataset</category>
  <infohash>{safe_btih}</infohash>
  <license>Apache-2.0</license>
</item></channel></rss>""".encode()

    async def _handle_rss(_r: web.Request) -> web.Response:
        return web.Response(body=rss_xml, content_type="application/xml")

    async def _handle_t(_r: web.Request) -> web.Response:
        return web.Response(body=safe_raw, content_type="application/x-bittorrent")

    async def _run() -> None:
        app = web.Application()
        app.router.add_get("/rss.xml", _handle_rss)
        app.router.add_get("/download/{btih}.torrent", _handle_t)
        web_r = web.AppRunner(app)
        await web_r.setup()
        site = web.TCPSite(web_r, "127.0.0.1", 0)
        await site.start()
        base = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        try:
            async with FakeRelay(reject_kinds={KIND_REFS}) as relay:
                cfg = CrawlerConfig(
                    state_dir=tmp_path / "st",
                    relays=(relay.url,),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=True,
                    enable_nostr35=False,
                    at_rss_url=f"{base}/rss.xml",
                    at_db_url="",
                    at_torrent_url_template=f"{base}/download/{{btih}}.torrent",
                    at_fetch_interval_s=0.0,
                    pace_s=0.0,
                    retry_cooldown_s=0.0,
                )
                cr = CrawlerRunner(cfg)
                try:
                    c1 = await cr.run_cycle()
                    assert c1["cycle"]["published_new"] == 1
                    assert {e.kind for e in relay.all_events()} == {KIND_MANIFEST}

                    # Record failure as a transient error (not permanent blocked: policy rejection)
                    pub_row = cr.state.get_published(safe_btih)
                    assert pub_row is not None
                    cr.state.record_relay_acks(
                        str(pub_row["refs_event_id"]),
                        {relay.url: (False, "error: temporary relay timeout")},
                        updated_at=0.0,
                    )

                    # Relay accepts KIND_REFS again; Cycle 2 MUST retry refs even though RSS interval hasn't elapsed!
                    relay.reject_kinds.clear()
                    c2 = await cr.run_cycle()
                    assert c2["cycle"]["retried_acks"] == 1
                    assert c2["cycle"]["events_sent"] == 1
                    assert {e.kind for e in relay.all_events()} == {KIND_MANIFEST, KIND_REFS}
                finally:
                    cr.close()
        finally:
            await web_r.cleanup()

    asyncio.run(_run())


def test_crawler_rejected_at_items_do_not_starve_later_models(tmp_path: Path) -> None:
    """Finding #7: >max_candidates rejected .pth items are recorded so Cycle 2 reaches later valid models."""
    bad_torrents = [
        _make_v1_torrent(f"bad-pth-{i}", {f"m{i}.pth": b"PK\x03\x04pickle"}) for i in range(3)
    ]
    good_raw, good_btih = _make_v1_torrent("good-model", {"weights.safetensors": b"\x00" * 128})
    tmap = {btih: raw for raw, btih in bad_torrents}
    tmap[good_btih] = good_raw
    items_xml = "\n".join(
        f"<item><title>Legacy LLM 7B #{i}</title><category>Dataset</category>"
        f"<infohash>{btih}</infohash><license>MIT</license></item>"
        for i, (_raw, btih) in enumerate(bad_torrents)
    ) + (
        f"\n<item><title>Good Safe LLM 7B Safetensors</title><category>Dataset</category>"
        f"<infohash>{good_btih}</infohash><license>MIT</license></item>"
    )
    rss_xml = f'<?xml version="1.0"?><rss><channel>{items_xml}</channel></rss>'.encode()

    async def _handle_rss2(_r: web.Request) -> web.Response:
        return web.Response(body=rss_xml, content_type="application/xml")

    async def _handle_t2(r: web.Request) -> web.Response:
        return web.Response(
            body=tmap[r.match_info["btih"].lower()], content_type="application/x-bittorrent"
        )

    async def _run() -> None:
        app = web.Application()
        app.router.add_get("/rss.xml", _handle_rss2)
        app.router.add_get("/download/{btih}.torrent", _handle_t2)
        web_r = web.AppRunner(app)
        await web_r.setup()
        site = web.TCPSite(web_r, "127.0.0.1", 0)
        await site.start()
        base = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        try:
            async with FakeRelay() as relay:
                cfg = CrawlerConfig(
                    state_dir=tmp_path / "st",
                    relays=(relay.url,),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=True,
                    enable_nostr35=False,
                    at_rss_url=f"{base}/rss.xml",
                    at_db_url="",
                    at_torrent_url_template=f"{base}/download/{{btih}}.torrent",
                    at_max_candidates=2,  # Less than the 3 bad items!
                    at_fetch_interval_s=0.0,
                    pace_s=0.0,
                )
                cr = CrawlerRunner(cfg)
                try:
                    c1 = await cr.run_cycle()
                    assert c1["cycle"]["published_new"] == 0
                    assert cr.state.get_published(good_btih) is None
                    # Cycle 2 skips recorded rejected btihs and reaches the valid model!
                    c2 = await cr.run_cycle()
                    assert c2["cycle"]["published_new"] == 1
                    assert cr.state.get_published(good_btih) is not None
                finally:
                    cr.close()
        finally:
            await web_r.cleanup()

    asyncio.run(_run())


def test_crawler_slug_sanitization_explicit_license_depth_and_registry(tmp_path: Path) -> None:
    """Findings #8, #9, #10, #11: safe slugs, non-overridable license, XML depth, NIP-35 collisions, Mistral-Small-3."""
    # #8: trailing dot after truncation & Windows-reserved names sanitize cleanly without raising
    s_dot = sanitize_repo_slug("A" * 79 + ".v2-extra", fallback_btih="a" * 40)
    assert not s_dot.endswith(".") and s_dot
    s_con = sanitize_repo_slug("CON", fallback_btih="b" * 40)
    assert s_con == f"model-{'b' * 12}"
    s_aux = sanitize_repo_slug("org/AUX", fallback_btih="c" * 40)
    assert s_aux == f"model-{'c' * 12}"
    # Untrusted "org/model" titles never escape their source prefix.
    assert (
        sanitize_repo_slug("Qwen/Qwen4-35B-A3B", prefix="academictorrents")
        == "academictorrents/Qwen-Qwen4-35B-A3B"
    )
    assert sanitize_repo_slug("phi-4", prefix="nostr") == "nostr/phi-4"

    # #9: explicit license ALWAYS wins over free-text mention of MIT; dual prose stays unspecified
    assert extract_display_license("GPL-3.0", "Includes MIT helper script.") == "GPL-3.0-only"
    assert extract_display_license("", "Dual Apache-2.0 and MIT license") == "unspecified"

    # #11: bundled registry includes Mistral-Small-3-Instruct
    reg_btihs = {e.btih: e.repo for e in load_official_registry()}
    assert reg_btihs.get("11f2d1ca613ccf5a5c60104db9f3babdfa2e6003") == (
        "mistralai/Mistral-Small-3-Instruct"
    )

    # #11: XML nesting depth > 32 rejected
    deep_xml = (b"<a>" * 35) + (b"</a>" * 35)
    with pytest.raises(XMLSecurityError, match="depth"):
        parse_academictorrents_xml(deep_xml)

    # #11: NIP-35 case-colliding file paths rejected by validate_path_set
    kp = KeyPair.generate()
    ev_coll = sign_event(
        kp,
        KIND_NIP35_TORRENT,
        "MIT",
        [
            ["title", "coll/model"],
            ["x", "a" * 40],
            ["file", "Model.safetensors", "1024"],
            ["file", "model.safetensors", "1024"],
        ],
    )
    assert parse_nip35_event(ev_coll, own_pubkey="0" * 64) is None

    # #10: initial 'starting' heartbeat written cleanly before first cycle finishes
    cr = CrawlerRunner(
        CrawlerConfig(
            state_dir=tmp_path / "hb",
            relays=(),
            enable_official=False,
            enable_academic_torrents=False,
            enable_nostr35=False,
        )
    )
    try:
        hb = cr.write_status_heartbeat(status="starting")
        assert hb["status"] == "starting" and crawler_heartbeat_path(tmp_path / "hb").is_file()
    finally:
        cr.close()


def test_crawler_round2_bounded_retry_cooldown_permanent_and_no_double_retry(
    tmp_path: Path,
) -> None:
    """Round 2 #4: retry_pending_acks respects max_models, skips blocked:/cooldown, and Step 1 never double-retries official models."""
    import json

    now = [1_750_000_000.0]
    reg_entries = [
        {
            "btih": f"{i:040x}",
            "repo": f"org/official-{i}",
            "creator": "Org",
            "license": "Apache-2.0",
            "source_url": "https://example.org/model",
            "summary": f"Model {i}",
        }
        for i in range(1, 5)
    ]
    reg_path = tmp_path / "official.json"
    reg_path.write_text(json.dumps({"version": 1, "entries": reg_entries}), encoding="utf-8")

    async def _run() -> None:
        async with FakeRelay(reject_kinds={KIND_REFS}) as relay:
            cfg = CrawlerConfig(
                state_dir=tmp_path / "st",
                relays=(relay.url,),
                allow_loopback=True,
                official_registry_path=reg_path,
                enable_official=True,
                enable_academic_torrents=False,
                enable_nostr35=False,
                pace_s=0.0,
                retry_max_models=2,
                retry_cooldown_s=3600.0,
            )
            cr = CrawlerRunner(cfg, clock=lambda: now[0])
            try:
                # Cycle 1: publishes all 4; KIND_REFS rejected with "blocked: kind rejected"
                c1 = await cr.run_cycle()
                assert c1["cycle"]["published_new"] == 4
                assert len([e for e in relay.all_events() if e.kind == KIND_REFS]) == 0

                # Clear relay rejection; mark models 1, 2, 3 as transient failures while leaving model 4 as permanent "blocked:"
                relay.reject_kinds.clear()
                for idx in (1, 2, 3):
                    row = cr.state.get_published(f"{idx:040x}")
                    assert row is not None
                    cr.state.record_relay_acks(
                        str(row["refs_event_id"]),
                        {relay.url: (False, "error: transient timeout")},
                        updated_at=now[0],
                    )

                # Within cooldown (now + 10s): 0 retries AND Step 1 does NOT bypass cooldown/blocked!
                now[0] += 10.0
                c2 = await cr.run_cycle()
                assert c2["cycle"]["retried_acks"] == 0
                assert c2["cycle"]["events_sent"] == 0

                # Past cooldown (now + 4000s): max_models=2 caps retries to 2 models, and Step 1 MUST NOT double-retry them!
                now[0] += 4000.0
                c3 = await cr.run_cycle()
                assert c3["cycle"]["retried_acks"] == 2
                assert (
                    c3["cycle"]["events_sent"] == 2
                )  # Strictly 1 refs retry per model, NO Step 1 double-retry!

                # Next cycle past cooldown: retries ONLY the 3rd transient model; 4th ("blocked:") is permanently skipped!
                now[0] += 4000.0
                c4 = await cr.run_cycle()
                assert c4["cycle"]["retried_acks"] == 1
                assert c4["cycle"]["events_sent"] == 1
                assert len([e for e in relay.all_events() if e.kind == KIND_REFS]) == 3

                # One more cycle: permanent "blocked:" 4th model still skipped (0 sends)!
                now[0] += 4000.0
                c5 = await cr.run_cycle()
                assert c5["cycle"]["retried_acks"] == 0
                assert c5["cycle"]["events_sent"] == 0
            finally:
                cr.close()

    asyncio.run(_run())


def test_crawler_round2_conflicting_license_transient_at_and_nostr_since(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 2 #5, #6, #7: conflicting free-text license returns None, DNS/IncompleteRead record transient_error & continue, 0 ok relays does not advance nostr_since_ts."""
    import http.client
    import socket

    from shardbee import safety
    from shardbee.crawler.sources import academictorrents as at_mod

    # #5: ambiguous free-text conflicting licenses fall back to "unspecified" (ambiguity guard, never blocks)
    assert extract_display_license("", "Code: Apache-2.0. Weights: CC-BY-SA-4.0.") == "unspecified"
    assert extract_display_license("", "Scripts MIT; weights GPL-3.0.") == "unspecified"
    assert extract_display_license("", "Apache-2.0 with OpenRAIL-M weights") == "unspecified"
    assert extract_display_license("", "MIT code, CC BY-NC 4.0 weights") == "unspecified"

    # #6: DNSResolutionError and http.client.IncompleteRead record "transient_error" and continue inspecting later items!
    good_raw, good_btih = _make_v1_torrent("Good-After-Transient", {"w.safetensors": b"\x00" * 64})
    dns_btih = "1" * 40
    inc_btih = "2" * 40
    rss_xml = f"""<?xml version="1.0"?><rss><channel>
      <item><title>DNS Glitch LLM 7B</title><category>Dataset</category><infohash>{dns_btih}</infohash><license>MIT</license></item>
      <item><title>Incomplete LLM 7B</title><category>Dataset</category><infohash>{inc_btih}</infohash><license>MIT</license></item>
      <item><title>Valid Safe LLM 7B</title><category>Dataset</category><infohash>{good_btih}</infohash><license>MIT</license></item>
    </channel></rss>""".encode()

    async def _fake_fetch(url: str, **_kw: object) -> bytes:
        if url.endswith("/rss.xml"):
            return rss_xml
        if dns_btih in url:
            raise safety.DNSResolutionError("temporary nxdomain")
        if inc_btih in url:
            raise http.client.IncompleteRead(b"partial")
        return good_raw

    monkeypatch.setattr(at_mod, "_fetch_bounded_bytes", _fake_fetch)
    outcomes: dict[str, str] = {}
    cands = asyncio.run(
        at_mod.crawl_academictorrents_feed(
            "https://example.org/rss.xml",
            torrent_url_template="https://example.org/download/{btih}.torrent",
            on_inspected=lambda b, o: outcomes.__setitem__(b, o),
            fetch_interval_s=0.0,
        )
    )
    assert outcomes == {dns_btih: "transient_error", inc_btih: "transient_error"}
    assert [c.btih for c in cands] == [good_btih]

    # #7: When 0 Nostr relays succeed, nostr_since_ts MUST NOT advance and backoff is recorded!
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    dead_port = s.getsockname()[1]
    s.close()

    async def _run_nostr_down() -> None:
        cfg = CrawlerConfig(
            state_dir=tmp_path / "nostr_down",
            relays=(f"ws://127.0.0.1:{dead_port}",),
            allow_loopback=True,
            enable_official=False,
            enable_academic_torrents=False,
            enable_nostr35=True,
            pace_s=0.0,
        )
        cr = CrawlerRunner(cfg, clock=lambda: 1_750_000_500.0)
        try:
            cr.state.set_meta("nostr_since_ts", "1749999000")
            hb = await cr.run_cycle()
            assert cr.state.get_meta("nostr_since_ts") == "1749999000"
            assert cr.state.get_meta("nostr_last_at") is None
            assert cr.state.get_meta("nostr_last_at_fail_at") is not None
            assert "nostr35" in hb["source_errors"]
        finally:
            cr.close()

    asyncio.run(_run_nostr_down())


def test_crawler_incompatible_license_detection_override_and_torrent_volume(tmp_path: Path) -> None:
    from shardbee.crawler.policy import candidate_sha256

    assert extract_display_license("CC-BY-NC-4.0") == "CC-BY-NC-4.0"
    assert extract_display_license("Apache-2.0") == "Apache-2.0"

    # approve_review_item refuses rejected by default, allows override when allow_override_rejected=True
    kp = KeyPair.generate()
    cand = CrawledCandidate(
        source="nostr",
        btih="e" * 40,
        repo="org/override-test",
        license="",
        files=({"path": "model.safetensors", "size": 256, "role": "weights"},),
        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
        auto_publish=False,
        review_reason="untrusted_nostr_author",
        license_hint="MiSTRAL 5 MEOW",
    )
    assert len(candidate_sha256(cand)) == 64

    async def _run() -> None:
        with CrawlerState(tmp_path / "ov.sqlite3") as st:
            rid, _ = st.enqueue_review(cand, now=100.0)
            st.set_review_status(rid, "rejected", now=101.0)
            pub = CrawlerPublisher(kp, st, relays=(), pace_s=0.0)
            with pytest.raises(ValueError, match="already rejected"):
                await pub.approve_review_item(rid, license_spdx="MIT")
            # Override without explicit --license uses legacy license_hint cleanly
            res = await pub.approve_review_item(rid, allow_override_rejected=True)
            assert res["action"] == "published"
            assert res["license"] == "MiSTRAL 5 MEOW"
            assert st.get_review_item(rid)["status"] == "approved"

    asyncio.run(_run())


def test_m10_r1_ignored_publishers_excluded_from_nip35_and_review_approval(tmp_path: Path) -> None:
    """Round 1 Item 1: crawler honors curator ignored_publishers in NIP-35 ingestion and review approval."""
    from shardbee.crawler.policy import candidate_sha256
    from shardbee.curator import build_curator_review_event, build_curator_trust_event

    async def _run() -> None:
        curator = KeyPair.generate()
        bad_author = KeyPair.generate()
        ok_author = KeyPair.generate()
        now = 1_760_000_000

        btih_bad_n35 = "1" * 40
        btih_ok_n35 = "2" * 40
        btih_queued_bad = "3" * 40

        ev_bad_n35 = sign_event(
            bad_author,
            KIND_NIP35_TORRENT,
            "Ignored author model",
            [
                ["x", btih_bad_n35],
                ["title", "Ignored Model"],
                ["license", "MIT"],
                ["file", "model.safetensors", "4096"],
            ],
            created_at=now,
        )
        ev_ok_n35 = sign_event(
            ok_author,
            KIND_NIP35_TORRENT,
            "Allowed author model",
            [
                ["x", btih_ok_n35],
                ["title", "Allowed Model"],
                ["license", "MIT"],
                ["file", "model.safetensors", "4096"],
            ],
            created_at=now,
        )
        ev_trust, _ = build_curator_trust_event(
            curator, ignored_publishers=[bad_author.pubkey_hex], created_at=now
        )

        async with FakeRelay() as relay:
            relay.inject_event(ev_trust)
            relay.inject_event(ev_bad_n35)
            relay.inject_event(ev_ok_n35)

            runner = CrawlerRunner(
                CrawlerConfig(
                    state_dir=tmp_path / "ign-state",
                    relays=(relay.url,),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=False,
                    enable_nostr35=True,
                    trusted_nostr_authors=frozenset({bad_author.pubkey_hex, ok_author.pubkey_hex}),
                    curators=(curator.pubkey_hex,),
                    pace_s=0.0,
                ),
                clock=lambda: float(now + 10),
            )
            try:
                queued_bad = CrawledCandidate(
                    source="nostr",
                    btih=btih_queued_bad,
                    repo="nostr/bad-queued",
                    license="",
                    files=({"path": "model.safetensors", "size": 4096, "role": "weights"},),
                    trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                    auto_publish=False,
                    review_reason="untrusted_nostr_author",
                    author_pubkey=bad_author.pubkey_hex,
                )
                runner.state.enqueue_review(queued_bad, now=float(now))
                ev_app, _ = build_curator_review_event(
                    curator,
                    [
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih_queued_bad,
                            "candidate_sha256": candidate_sha256(queued_bad),
                            "action": "approve",
                            "license": "MIT",
                            "decided_at": now + 5,
                        }
                    ],
                    created_at=now + 5,
                )
                relay.inject_event(ev_app)

                await runner.run_cycle()

                # Ignored author excluded from NIP-35 even though statically in trusted_nostr_authors!
                assert runner.state.get_published(btih_ok_n35) is not None
                assert runner.state.get_published(btih_bad_n35) is None
                assert runner.state.get_review_item_by_btih(btih_bad_n35) is None
                # Remote approval for already-queued candidate from ignored author is REFUSED!
                assert runner.state.get_published(btih_queued_bad) is None
                dec = runner.state.get_curator_decision(
                    btih_queued_bad, candidate_sha256(queued_bad)
                )
                assert dec is not None and dec["status"] == "failed"
                assert "ignored_publishers" in dec["reason"]
            finally:
                runner.close()

    asyncio.run(_run())


def test_m10_r1_idle_status_no_republish_and_pruned_old_approval_no_resurrect(
    tmp_path: Path,
) -> None:
    """Round 1 Item 6: idle cycles emit 0 redundant status publishes; pruned rejection cannot be resurrected by older approval."""
    from shardbee.constants import CRAWLER_STATUS_D, KIND_CURATOR_DOC
    from shardbee.crawler.policy import candidate_sha256
    from shardbee.curator import build_curator_review_event

    async def _run() -> None:
        c1 = KeyPair.generate()
        c2 = KeyPair.generate()
        now_box = [1_760_000_000.0]
        btih = "4" * 40
        cand = CrawledCandidate(
            source="academic_torrents",
            btih=btih,
            repo="org/resurrect-guard",
            license="",
            files=({"path": "model.safetensors", "size": 2048, "role": "weights"},),
            trackers=(PRIMARY_TRACKER_ANNOUNCE,),
            auto_publish=False,
            review_reason="unverified_license",
        )
        csha = candidate_sha256(cand)

        async with FakeRelay() as relay:
            runner = CrawlerRunner(
                CrawlerConfig(
                    state_dir=tmp_path / "idle-state",
                    relays=(relay.url,),
                    allow_loopback=True,
                    enable_official=False,
                    enable_academic_torrents=False,
                    enable_nostr35=False,
                    curators=(c1.pubkey_hex, c2.pubkey_hex),
                    pace_s=0.0,
                ),
                clock=lambda: now_box[0],
            )
            try:
                runner.state.enqueue_review(cand, now=now_box[0])
                # c1 approved at t=100, c2 rejected at t=200 -> c2's newer reject wins!
                ev_c1, _ = build_curator_review_event(
                    c1,
                    [
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih,
                            "candidate_sha256": csha,
                            "action": "approve",
                            "license": "MIT",
                            "decided_at": 100,
                        }
                    ],
                    created_at=int(now_box[0]),
                )
                ev_c2_rej, _ = build_curator_review_event(
                    c2,
                    [
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih,
                            "candidate_sha256": csha,
                            "action": "reject",
                            "reason": "non-open",
                            "decided_at": 200,
                        }
                    ],
                    created_at=int(now_box[0]) + 1,
                )
                relay.inject_event(ev_c1)
                relay.inject_event(ev_c2_rej)

                await runner.run_cycle()
                assert runner.state.get_published(btih) is None
                first_st_id = runner.state.get_meta("crawler_status_event_id")
                assert first_st_id

                # Idle second cycle with advancing clock MUST produce 0 redundant status publishes!
                now_box[0] += 30.0
                s_idle = await runner.sync_curator_controls()
                assert s_idle["decisions_applied"] == 0
                st_res = await runner.publisher.publish_crawler_status(
                    daily_budget_limit=runner.config.hf_daily_budget_bytes
                )
                assert st_res["published"] is False and st_res["reason"] == "unchanged"
                assert runner.state.get_meta("crawler_status_event_id") == first_st_id

                # Now c2 prunes their t=200 rejection, leaving ONLY c1's older t=100 approval -> MUST NOT resurrect!
                now_box[0] += 30.0
                ev_c2_pruned, _ = build_curator_review_event(c2, [], created_at=int(now_box[0]))
                relay.inject_event(ev_c2_pruned)
                await runner.run_cycle()
                assert runner.state.get_published(btih) is None
                assert runner.state.get_meta("crawler_status_event_id") == first_st_id
                st_evs = [
                    e
                    for e in relay.all_events()
                    if e.kind == KIND_CURATOR_DOC
                    and any(
                        len(t) >= 2 and t[0] == "d" and t[1] == CRAWLER_STATUS_D for t in e.tags
                    )
                ]
                assert len(st_evs) == 1

                # Strictly newer approval at t=300 CAN override the persisted rejection.
                now_box[0] += 30.0
                ev_c1_new, _ = build_curator_review_event(
                    c1,
                    [
                        {
                            "crawler": runner.keypair.pubkey_hex,
                            "btih": btih,
                            "candidate_sha256": csha,
                            "action": "approve",
                            "license": "MIT",
                            "decided_at": 300,
                        }
                    ],
                    created_at=int(now_box[0]),
                )
                relay.inject_event(ev_c1_new)
                await runner.run_cycle()
                assert runner.state.get_published(btih) is not None
            finally:
                runner.close()

    asyncio.run(_run())


def test_m10_r1_nip35_oversized_rejected_corrupt_row_isolated_and_sql_limit(
    tmp_path: Path,
) -> None:
    """Round 1 Item 8: out-of-range NIP-35 size rejected; corrupt persisted row isolated; SQL LIMIT 60."""
    import json

    from shardbee.curator import JCS_MAX_INT

    author = KeyPair.generate()
    own = KeyPair.generate()

    # Individual size > JCS_MAX_INT rejected
    ev_huge = sign_event(
        author,
        KIND_NIP35_TORRENT,
        "huge",
        [["x", "5" * 40], ["file", "model.safetensors", str(JCS_MAX_INT + 1)]],
    )
    assert parse_nip35_event(ev_huge, own_pubkey=own.pubkey_hex) is None

    # Aggregate sum > JCS_MAX_INT rejected
    half = (JCS_MAX_INT // 2) + 10
    ev_agg = sign_event(
        author,
        KIND_NIP35_TORRENT,
        "agg",
        [
            ["x", "6" * 40],
            ["file", "a.safetensors", str(half)],
            ["file", "b.safetensors", str(half)],
        ],
    )
    assert parse_nip35_event(ev_agg, own_pubkey=own.pubkey_hex) is None

    async def _run() -> None:
        kp = KeyPair.generate()
        with CrawlerState(tmp_path / "lim.sqlite3") as st:
            # Insert 65 valid pending items + 1 manually poisoned oversized row directly into SQLite
            for i in range(65):
                c = CrawledCandidate(
                    source="academic_torrents",
                    btih=f"{i + 1:040x}",
                    repo=f"org/m-{i}",
                    license="",
                    files=({"path": "model.safetensors", "size": 1024, "role": "weights"},),
                    trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                    auto_publish=False,
                    review_reason="unverified_license",
                )
                st.enqueue_review(c, now=100.0 + i)
            st._conn.execute(
                "UPDATE review_queue SET candidate_json=? WHERE btih=?",
                (
                    json.dumps(
                        {
                            "btih": f"{1:040x}",
                            "files": [{"path": "model.safetensors", "size": JCS_MAX_INT + 99}],
                        }
                    ),
                    f"{1:040x}",
                ),
            )
            st._conn.commit()
            assert len(st.list_review_queue(status="pending", limit=60)) == 60
            pub = CrawlerPublisher(kp, st, relays=(), pace_s=0.0)
            res = await pub.publish_crawler_status(daily_budget_limit=0)
            assert res["published"] is True
            # Corrupt row isolated cleanly; 59 valid rows from the LIMIT 60 window survive!
            assert len(res["body"]["review"]["items"]) == 59

    asyncio.run(_run())


def test_pr5_review_scoping_trust_precedence_clear_on_publish_and_hotfix_leftovers(
    tmp_path: Path,
) -> None:
    """PR5 (#20/#26 + hotfix leftovers): scoped review btihs, trust precedence, clear pending on publish, multi-segment nostr slug, approve --repo."""
    from shardbee.crawler.cli import main as crawler_main
    from shardbee.crawler.policy import sanitize_repo_slug

    # Hotfix leftover: multi-segment nostr title always stays under nostr/ prefix
    assert (
        sanitize_repo_slug("mistralai/Mistral-7B", prefix="nostr") == "nostr/mistralai-Mistral-7B"
    )

    btih = "9" * 40
    kp, _, _ = ensure_crawler_keypair(tmp_path)
    untrusted_cand = CrawledCandidate(
        source="nostr",
        btih=btih,
        repo="nostr/spam-claim",
        license="",
        files=({"path": "model.safetensors", "size": 1024, "role": "weights"},),
        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
        auto_publish=False,
        review_reason="untrusted_nostr_author",
    )
    at_cand_review = CrawledCandidate(
        source="academic_torrents",
        btih=btih,
        repo="academictorrents/real-model",
        license="",
        files=({"path": "model.safetensors", "size": 2048, "role": "weights"},),
        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
        source_url=f"https://academictorrents.com/details/{btih}",
        auto_publish=False,
        review_reason="unverified_license",
    )
    at_cand_auto = CrawledCandidate(
        source="academic_torrents",
        btih=btih,
        repo="academictorrents/real-model",
        license="MIT",
        files=({"path": "model.safetensors", "size": 2048, "role": "weights"},),
        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
        source_url=f"https://academictorrents.com/details/{btih}",
        auto_publish=True,
    )

    with CrawlerState(tmp_path / "crawler.sqlite3") as st:
        rid1, queued1 = st.enqueue_review(untrusted_cand, now=100.0)
        assert queued1 is True
        # Untrusted review row does NOT appear in min_trust=2 (AT / trusted Nostr) dedup set!
        assert btih in st.list_review_btihs(min_trust=1)
        assert btih not in st.list_review_btihs(min_trust=2)

        # Higher-trust AT candidate replaces pending untrusted row, updating source+repo+reason+candidate together
        rid2, queued2 = st.enqueue_review(at_cand_review, now=110.0)
        assert rid2 == rid1 and queued2 is True
        item = st.get_review_item(rid1)
        assert item is not None
        assert item["source"] == "academic_torrents"
        assert item["repo"] == "academictorrents/real-model"
        assert item["reason"] == "unverified_license"

        # Lower-trust candidate MUST NOT overwrite pending higher-trust row!
        rid3, queued3 = st.enqueue_review(untrusted_cand, now=120.0)
        assert rid3 == rid1 and queued3 is False
        assert st.get_review_item(rid1)["source"] == "academic_torrents"  # type: ignore[index]

        # Reject an untrusted row on a second btih -> higher-trust candidate with DIFFERENT bytes
        # MUST NOT inherit the old rejection (re-opens as pending)!
        btih2 = "8" * 40
        u2 = CrawledCandidate(
            source="nostr",
            btih=btih2,
            repo="nostr/bad-claim",
            license="",
            files=({"path": "a.safetensors", "size": 100, "role": "weights"},),
            trackers=(PRIMARY_TRACKER_ANNOUNCE,),
            auto_publish=False,
            review_reason="untrusted_nostr_author",
        )
        at2 = CrawledCandidate(
            source="academic_torrents",
            btih=btih2,
            repo="academictorrents/good-model",
            license="",
            files=({"path": "b.safetensors", "size": 4096, "role": "weights"},),
            trackers=(PRIMARY_TRACKER_ANNOUNCE,),
            auto_publish=False,
            review_reason="unverified_license",
        )
        rid_u2, _ = st.enqueue_review(u2, now=100.0)
        st.set_review_status(rid_u2, "rejected", now=105.0)
        assert btih2 not in st.list_review_btihs(min_trust=2)
        rid_at2, reopened = st.enqueue_review(at2, now=130.0)
        assert rid_at2 == rid_u2 and reopened is True
        it2 = st.get_review_item(rid_u2)
        assert (
            it2 is not None and it2["status"] == "pending" and it2["source"] == "academic_torrents"
        )

        # Auto-publishing btih clears the pending review row!
        pub = CrawlerPublisher(kp, st, relays=(), pace_s=0.0, clock=lambda: 200.0)
        assert asyncio.run(pub.process_candidate(at_cand_auto)) == "published"
        assert st.get_review_item_by_btih(btih) is None

    # Hotfix leftover: shardbee-crawler approve --repo overrides destination repo slug
    rc = crawler_main(
        [
            "approve",
            "--state-dir",
            str(tmp_path),
            "--no-relays",
            "--license",
            "Apache-2.0",
            "--repo",
            "curated/custom-slug",
            str(rid_u2),
        ]
    )
    assert rc == 0
    with CrawlerState(tmp_path / "crawler.sqlite3") as st2:
        pub_row = st2.get_published(btih2)
        assert pub_row is not None and pub_row["repo"] == "curated/custom-slug"
        rev_row = st2.get_review_item(rid_u2)
        assert rev_row is not None and rev_row["status"] == "approved"


def test_pr5_nostr35_trusted_lane_isolation_cursor_hold_paging_skew_and_curator_incomplete(
    tmp_path: Path,
) -> None:
    """PR5 (#21/#24/#25/#47/#48): trusted NIP-35 lane isolated from untrusted pending flood, trust-first dedup, skew guard, cursor held on truncation, crawler incomplete curator fail-closed."""
    import json

    from aiohttp import web

    from shardbee.curator import build_curator_review_event, build_curator_trust_event
    from shardbee.nostr.event import Event

    crawler_kp = KeyPair.generate()
    trusted_kp = KeyPair.generate()
    untrusted_kp = KeyPair.generate()
    curator_kp = KeyPair.generate()
    now = 1_760_100_000

    def _mk_nip35(
        kp: KeyPair,
        btih: str,
        *,
        title: str,
        files: list[tuple[str, str]] | None = None,
        extra_tags: list[list[str]] | None = None,
        created_at: int = now,
    ) -> Event:
        tags: list[list[str]] = [["t", "shardbee"], ["x", btih], ["title", title]]
        for p, sz in files or [("model.safetensors", "4096")]:
            tags.append(["file", p, sz])
        if extra_tags:
            tags.extend(extra_tags)
        return sign_event(kp, KIND_NIP35_TORRENT, title, tags, created_at=created_at)

    # Future skew > 600s rejected!
    ev_future = _mk_nip35(
        trusted_kp,
        "1" * 40,
        title="org/Future-Model",
        extra_tags=[["license", "MIT"]],
        created_at=now + 601,
    )
    assert (
        parse_nip35_event(
            ev_future,
            own_pubkey=crawler_kp.pubkey_hex,
            trusted_authors=frozenset({trusted_kp.pubkey_hex}),
            now=now,
        )
        is None
    )

    # #25: Untrusted author copies trusted author's btih with a NEWER created_at
    shared_btih = "2" * 40
    ev_trusted = _mk_nip35(
        trusted_kp,
        shared_btih,
        title="org/Trusted-Original",
        extra_tags=[["license", "Apache-2.0"]],
        created_at=now - 20,
    )
    ev_hijack = _mk_nip35(
        untrusted_kp,
        shared_btih,
        title="evil/Hijack-Copy",
        created_at=now - 1,
    )
    # 5 trusted events so query_limit=2 requires multi-page `until` paging (3 pages <= 4)!
    extra_trusted = [
        _mk_nip35(
            trusted_kp,
            f"{i + 10:040x}",
            title=f"org/Paged-{i}",
            extra_tags=[["license", "MIT"]],
            created_at=now - 100 - i,
        )
        for i in range(5)
    ]

    async def _run() -> None:
        async with FakeRelay() as relay:
            for ev in (ev_future, ev_hijack, ev_trusted, *extra_trusted):
                relay.inject_event(ev)

            # #24: Fill 500 pending untrusted nostr review items -> trusted lane MUST STILL run!
            with CrawlerState(tmp_path / "lanes.sqlite3") as st:
                for i in range(10):
                    st.enqueue_review(
                        CrawledCandidate(
                            source="nostr",
                            btih=f"{i + 500:040x}",
                            repo=f"nostr/spam-{i}",
                            license="",
                            files=({"path": "m.safetensors", "size": 100, "role": "weights"},),
                            trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                            auto_publish=False,
                            review_reason="untrusted_nostr_author",
                        ),
                        now=float(now),
                    )
                stats_ok: dict[str, int] = {}
                cands = await crawl_nostr35(
                    relays=[relay.url],
                    own_pubkey=crawler_kp.pubkey_hex,
                    state=st,
                    trusted_authors=frozenset({trusted_kp.pubkey_hex}),
                    max_per_author_day=20,
                    max_per_cycle=20,
                    max_total=50,
                    max_untrusted_pending=10,  # Untrusted pending queue is FULL (10/10)!
                    query_limit=3,  # Forces multi-page until paging (3 pages <= 4) for the 6 trusted events!
                    allow_loopback=True,
                    clock=lambda: float(now),
                    stats_out=stats_ok,
                )
                # All 6 trusted events fetched across 3 pages despite full untrusted queue & hijack copy!
                by_btih = {c.btih: c for c in cands}
                assert len(by_btih) == 6
                assert by_btih[shared_btih].auto_publish is True
                assert by_btih[shared_btih].author_pubkey == trusted_kp.pubkey_hex
                assert stats_ok["trusted_truncated"] == 0

                # #21: When trusted lane exceeds 4 pages (query_limit=2) or cycle cap, stats_out["trusted_truncated"] == 1!
                stats_trunc: dict[str, int] = {}
                cands_t = await crawl_nostr35(
                    relays=[relay.url],
                    own_pubkey=crawler_kp.pubkey_hex,
                    state=st,
                    trusted_authors=frozenset({trusted_kp.pubkey_hex}),
                    max_per_author_day=50,
                    max_per_cycle=2,
                    query_limit=2,
                    allow_loopback=True,
                    clock=lambda: float(now),
                    stats_out=stats_trunc,
                )
                assert len(cands_t) == 2
                assert stats_trunc["trusted_truncated"] == 1

        # #47/#48 (crawler/cli.py): truncated curator read -> isolated per-relay retry applies
        # verified newer revocation (ignored_publishers) while withholding new grants (approve)!
        async def _ws_trunc_relay(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    # Blast > 256 malformed frames to trigger per-relay truncation!
                    for _ in range(270):
                        await ws.send_str("{broken")
                    await ws.send_json(["EOSE", frame[1]])
            return ws

        app = web.Application()
        app.router.add_get("/trunc", _ws_trunc_relay)
        runner_srv = web.AppRunner(app)
        await runner_srv.setup()
        site = web.TCPSite(runner_srv, "127.0.0.1", 0)
        await site.start()
        trunc_url = f"ws://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/trunc"  # type: ignore[union-attr]

        try:
            async with FakeRelay() as honest_relay:
                ev_trust_revoke, _ = build_curator_trust_event(
                    curator_kp,
                    ignored_publishers=[trusted_kp.pubkey_hex],
                    created_at=now + 10,
                )
                review_btih = "7" * 40
                rev_cand = CrawledCandidate(
                    source="academic_torrents",
                    btih=review_btih,
                    repo="academictorrents/pending-grant",
                    license="",
                    files=({"path": "w.safetensors", "size": 512, "role": "weights"},),
                    trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                    auto_publish=False,
                    review_reason="unverified_license",
                )
                from shardbee.crawler.policy import candidate_sha256

                st_dir = tmp_path / "cur-inc-state"
                runner = CrawlerRunner(
                    CrawlerConfig(
                        state_dir=st_dir,
                        relays=(trunc_url, honest_relay.url),
                        allow_loopback=True,
                        enable_official=False,
                        enable_academic_torrents=False,
                        enable_nostr35=True,
                        trusted_nostr_authors=frozenset({trusted_kp.pubkey_hex}),
                        curators=(curator_kp.pubkey_hex,),
                        pace_s=0.0,
                    ),
                    clock=lambda: float(now + 20),
                )
                try:
                    runner.state.enqueue_review(rev_cand, now=float(now))
                    ev_rev_approve, _ = build_curator_review_event(
                        curator_kp,
                        [
                            {
                                "crawler": runner.keypair.pubkey_hex,
                                "btih": review_btih,
                                "candidate_sha256": candidate_sha256(rev_cand.to_dict()),
                                "action": "approve",
                                "license": "MIT",
                                "decided_at": now + 15,
                            }
                        ],
                        created_at=now + 15,
                    )
                    honest_relay.inject_event(ev_trust_revoke)
                    honest_relay.inject_event(ev_rev_approve)

                    await runner.sync_curator_controls()
                    assert runner._curator_sync_incomplete is True
                    # Verified newer revocation from honest relay IS applied!
                    assert trusted_kp.pubkey_hex in runner._effective_ignored
                    # New grant (remote approve) is WITHHELD while curator sync is incomplete!
                    assert runner.state.get_published(review_btih) is None
                    # Pending review item data is preserved (not deleted)
                    assert runner.state.get_review_item_by_btih(review_btih) is not None
                finally:
                    runner.close()
        finally:
            await runner_srv.cleanup()

    asyncio.run(_run())


def test_r1_trusted_nostr35_truncation_independent_cursor_and_author_limit_hold(
    tmp_path: Path,
) -> None:
    """Fix Loop #7: trusted lane never clears trunc on empty/cap page, holds cursor at author limit, uses own cursor."""
    import json

    from aiohttp import web

    from shardbee.crawler.sources.nostr35 import KIND_NIP35_TORRENT, crawl_nostr35

    trusted_kp = KeyPair.generate()
    own_kp = KeyPair.generate()
    now = 1_765_000_000

    # 1) Relay sending junk frames -> trunc_t=True, page_evs=[] -> MUST keep trusted_truncated=1!
    async def _run() -> None:
        seen_trusted_sinces: list[int | None] = []

        async def _ws_trunc_empty(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    for _ in range(300):
                        await ws.send_str("{bad-json")
                    await ws.send_json(["EOSE", sub])
            return ws

        evs_author = [
            sign_event(
                trusted_kp,
                KIND_NIP35_TORRENT,
                f"Trusted model {i}",
                [
                    ["x", f"{i + 1:040x}"],
                    ["title", f"trustedorg/model-{i}"],
                    ["t", "ai"],
                    ["t", "open-weights"],
                    ["t", "license:Apache-2.0"],
                    ["file", "model.safetensors", "4096"],
                ],
                created_at=now - 1000 + i,
            )
            for i in range(4)
        ]

        async def _ws_capture_and_serve(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub, flt = frame[1], frame[2]
                    if flt.get("authors"):
                        seen_trusted_sinces.append(flt.get("since"))
                        for ev in evs_author:
                            await ws.send_json(["EVENT", sub, ev.to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        app = web.Application()
        app.router.add_get("/trunc", _ws_trunc_empty)
        app.router.add_get("/good", _ws_capture_and_serve)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            async with FakeRelay() as empty_ok:
                st = CrawlerState(tmp_path / "r1_7a.sqlite3")
                try:
                    stats1: dict[str, int] = {}
                    await crawl_nostr35(
                        relays=[f"ws://127.0.0.1:{port}/trunc", empty_ok.url],
                        own_pubkey=own_kp.pubkey_hex,
                        state=st,
                        trusted_authors=frozenset({trusted_kp.pubkey_hex}),
                        known_btihs=set(),
                        allow_loopback=True,
                        clock=lambda: float(now),
                        stats_out=stats1,
                    )
                    assert stats1["trusted_ok_relays"] >= 1
                    assert stats1["trusted_truncated"] == 1
                finally:
                    st.close()

            # 2) Independent trusted_since (does NOT inherit untrusted since) + author-limit hold!
            st2 = CrawlerState(tmp_path / "r1_7b.sqlite3")
            try:
                stats2: dict[str, int] = {}
                cands = await crawl_nostr35(
                    relays=[f"ws://127.0.0.1:{port}/good"],
                    own_pubkey=own_kp.pubkey_hex,
                    state=st2,
                    trusted_authors=frozenset({trusted_kp.pubkey_hex}),
                    known_btihs=set(),
                    since=now - 50,
                    trusted_since=None,
                    max_per_author_day=2,
                    allow_loopback=True,
                    clock=lambda: float(now),
                    stats_out=stats2,
                )
                # Trusted lane queried WITHOUT inheriting untrusted since!
                assert seen_trusted_sinces == [None]
                # 4 eligible events capped at max_per_author_day=2 -> 2 admitted AND trusted_truncated=1 (holds cursor)!
                assert len(cands) == 2
                assert stats2["trusted_truncated"] == 1
            finally:
                st2.close()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_m13_crawler_two_process_lock_contention_kill_release_and_admin_fail(
    tmp_path: Path,
) -> None:
    """M13 Step 1: real 2-process fcntl.lockf contention, clean SIGTERM wait exit, SIGKILL release, admin refusal."""
    import os
    import signal
    import stat
    import subprocess
    import sys
    import time

    from shardbee.crawler.state import (
        CrawlerLock,
        crawler_lock_path,
        read_heartbeat,
    )

    state_dir = tmp_path / "shared-state"
    src_dir = str(REPO_ROOT / "src")
    base_env = {
        "HOME": str(tmp_path),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": src_dir,
        "PYTHONDONTWRITEBYTECODE": "1",
        "SHARDBEE_CRAWLER_LOCK_POLL_S": "0.1",
    }

    def _spawn_crawler(extra_args: list[str], *, task_id: str) -> subprocess.Popen[str]:
        env = {**base_env, "SHARDBEE_TASK_ID": task_id}
        return subprocess.Popen(
            [sys.executable, "-m", "shardbee.crawler.cli", *extra_args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

    daemon_args = [
        "run",
        "--state-dir",
        str(state_dir),
        "--no-relays",
        "--disable-official",
        "--disable-academic-torrents",
        "--disable-nostr35",
        "--cycle-interval",
        "60",
    ]
    p1 = _spawn_crawler(daemon_args, task_id="node-alpha")
    p2: subprocess.Popen[str] | None = None
    p3: subprocess.Popen[str] | None = None
    try:
        # Wait for process 1 to acquire lock and print CRAWLER_NPUB=
        assert p1.stdout is not None
        first_line = p1.stdout.readline().strip()
        assert first_line.startswith("CRAWLER_NPUB=npub1"), first_line
        lock_file = crawler_lock_path(state_dir)
        assert lock_file.is_file()
        assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600

        # Wait briefly for heartbeat written by node-alpha
        deadline = time.monotonic() + 5.0
        hb1 = None
        while time.monotonic() < deadline:
            hb1 = read_heartbeat(state_dir)
            if hb1 is not None and hb1.get("task_id") == "node-alpha":
                break
            time.sleep(0.05)
        assert hb1 is not None and hb1["task_id"] == "node-alpha"

        # Process 2 contends on lock, logs waiting, does NOT overwrite heartbeat, exits cleanly on SIGTERM
        p2 = _spawn_crawler(daemon_args, task_id="node-beta")
        assert p2.stderr is not None
        wait_line = p2.stderr.readline().strip()
        assert "held by another process" in wait_line, wait_line
        time.sleep(0.25)
        assert p2.poll() is None
        hb_during = read_heartbeat(state_dir)
        assert hb_during is not None and hb_during["task_id"] == "node-alpha"

        p2.send_signal(signal.SIGTERM)
        out2, _err2 = p2.communicate(timeout=10)
        assert p2.returncode == 0
        assert "CRAWLER_NPUB=" not in out2
        p2 = None

        # Admin commands fail non-blocking with clear error while daemon holds lock
        for admin_args in (
            ["review", "--state-dir", str(state_dir)],
            ["reject", "--state-dir", str(state_dir), "1"],
            ["approve", "--state-dir", str(state_dir), "--no-relays", "1"],
            ["keygen", "--state-dir", str(state_dir)],
        ):
            res_adm = subprocess.run(
                [sys.executable, "-m", "shardbee.crawler.cli", *admin_args],
                capture_output=True,
                text=True,
                env=base_env,
                timeout=10,
                check=False,
            )
            assert res_adm.returncode == 1, (admin_args, res_adm.stdout, res_adm.stderr)
            assert "held by another process" in res_adm.stderr, res_adm.stderr

        # Process 3 blocks waiting on lock -> SIGKILL process 1 -> kernel releases lock -> process 3 runs!
        p3 = _spawn_crawler([*daemon_args, "--once"], task_id="node-gamma")
        assert p3.stderr is not None
        wait_line3 = p3.stderr.readline().strip()
        assert "held by another process" in wait_line3, wait_line3
        assert p3.poll() is None

        p1.kill()
        p1.wait(timeout=10)
        out3, err3 = p3.communicate(timeout=15)
        assert p3.returncode == 0, err3
        assert "CRAWLER_NPUB=npub1" in out3
        p3 = None

        # Lock file is never unlinked; heartbeat now reflects node-gamma
        assert lock_file.is_file()
        hb3 = read_heartbeat(state_dir)
        assert hb3 is not None and hb3["task_id"] == "node-gamma"
    finally:
        for proc in (p1, p2, p3):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    # Symlink at crawler.lock is refused (O_NOFOLLOW)
    sym_dir = tmp_path / "sym-state"
    sym_dir.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text("x", encoding="utf-8")
    (sym_dir / "crawler.lock").symlink_to(target)
    sym_lock = CrawlerLock(sym_dir, create_dir=False)
    with pytest.raises(OSError):
        sym_lock.try_acquire()
    sym_lock.release()


def test_m13_crawler_shared_state_pragmas_fail_closed_and_heartbeat_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M13 Step 1: shared-state DELETE+FULL+busy_timeout, fail-closed on missing key/DB, heartbeat task_id."""
    import sqlite3

    from shardbee.crawler.state import (
        crawler_db_path,
        crawler_key_path,
        write_heartbeat,
    )

    # 1. Default local CrawlerState keeps WAL; shared_state=True asserts DELETE + FULL + busy_timeout=5000
    local_db = tmp_path / "local" / "crawler.sqlite3"
    with CrawlerState(local_db) as st_local:
        jm = st_local._conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(jm).lower() == "wal"

    shared_db = tmp_path / "shared" / "crawler.sqlite3"
    shared_db.parent.mkdir()
    with CrawlerState(shared_db, shared_state=True) as st_shared:
        jm = st_shared._conn.execute("PRAGMA journal_mode").fetchone()[0]
        sync_v = st_shared._conn.execute("PRAGMA synchronous").fetchone()[0]
        bt_v = st_shared._conn.execute("PRAGMA busy_timeout").fetchone()[0]
        assert str(jm).lower() == "delete"
        assert int(sync_v) == 2  # FULL
        assert int(bt_v) == 5000
    assert not (shared_db.parent / "crawler.sqlite3-wal").exists()
    assert not (shared_db.parent / "crawler.sqlite3-shm").exists()

    # 2. Shared-state mode fails closed when state_dir, crawler.nsec, or crawler.sqlite3 is missing
    missing_dir = tmp_path / "unmounted-gluster"
    with pytest.raises(FileNotFoundError, match="directory missing"):
        CrawlerRunner(CrawlerConfig(state_dir=missing_dir, relays=(), shared_state=True))
    assert not missing_dir.exists()

    empty_dir = tmp_path / "empty-gluster"
    empty_dir.mkdir()
    with pytest.raises(FileNotFoundError, match="identity key missing"):
        CrawlerRunner(CrawlerConfig(state_dir=empty_dir, relays=(), shared_state=True))
    assert not crawler_key_path(empty_dir).exists()

    # CLI with SHARDBEE_CRAWLER_SHARED_STATE=1 also fails closed and never mints a key
    monkeypatch.setenv("SHARDBEE_CRAWLER_SHARED_STATE", "1")
    rc_empty = crawler_main(
        [
            "run",
            "--state-dir",
            str(empty_dir),
            "--once",
            "--no-relays",
            "--disable-official",
            "--disable-academic-torrents",
            "--disable-nostr35",
        ]
    )
    assert rc_empty == 1
    assert not crawler_key_path(empty_dir).exists()

    # Key present but DB missing -> still fails closed!
    kp, _, _ = ensure_crawler_keypair(empty_dir)
    with pytest.raises(FileNotFoundError, match="state DB missing"):
        CrawlerRunner(CrawlerConfig(state_dir=empty_dir, relays=(), shared_state=True))
    assert not crawler_db_path(empty_dir).exists()

    # Initialize DB in DELETE mode -> shared-state runner now starts cleanly using existing key!
    with CrawlerState(crawler_db_path(empty_dir), shared_state=True):
        pass
    monkeypatch.setenv("SHARDBEE_TASK_ID", "box-a-crawler-1")
    runner = CrawlerRunner(
        CrawlerConfig(
            state_dir=empty_dir,
            relays=(),
            enable_official=False,
            enable_academic_torrents=False,
            enable_nostr35=False,
            shared_state=True,
        )
    )
    try:
        assert runner.key_created is False
        assert runner.keypair.npub == kp.npub
        runner.write_status_heartbeat(status="ok")
    finally:
        runner.close()

    # Verify DB file remains in DELETE mode on disk
    conn = sqlite3.connect(str(crawler_db_path(empty_dir)))
    try:
        assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "delete"
    finally:
        conn.close()

    # 3. Heartbeat task_id enforcement: matching task passes, different node/task fails, missing fails
    assert crawler_main(["healthcheck", "--state-dir", str(empty_dir)]) == 0
    monkeypatch.setenv("SHARDBEE_TASK_ID", "box-b-crawler-1")
    assert crawler_main(["healthcheck", "--state-dir", str(empty_dir)]) == 1
    write_heartbeat(empty_dir, {"ts": 9_999_999_999.0, "status": "ok"})
    assert crawler_main(["healthcheck", "--state-dir", str(empty_dir)]) == 1


def test_m13_atomic_writes_short_write_o_excl_and_cleanup_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M13 Step 1: write-all short-write handling, O_EXCL random suffix, cleanup on write/replace failure."""
    import os
    from typing import Any

    from shardbee.crawler import state as state_mod

    # 1. Short-write loop writes complete bytes intact
    real_write = os.write
    real_open = os.open
    open_calls: list[tuple[str, int]] = []
    write_chunks: list[int] = []

    def _short_write(fd: int, data: Any) -> int:
        chunk = bytes(data)[:7]
        n = real_write(fd, chunk)
        write_chunks.append(n)
        return n

    def _spy_open(path: Any, flags: int, mode: int = 0o777) -> int:
        open_calls.append((str(path), flags))
        return real_open(path, flags, mode)

    monkeypatch.setattr(state_mod.os, "write", _short_write)
    monkeypatch.setattr(state_mod.os, "open", _spy_open)
    monkeypatch.setattr(state_mod.os, "getpid", lambda: 1)

    target = tmp_path / "payload.txt"
    payload = b"0123456789abcdef" * 10
    state_mod.atomic_write_bytes(target, payload, mode=0o600)
    assert target.read_bytes() == payload
    assert len(write_chunks) > 5
    assert open_calls and (open_calls[0][1] & os.O_EXCL) != 0
    # Second write with same PID=1 uses a distinct random suffix
    state_mod.atomic_write_bytes(target, payload + b"!", mode=0o600)
    assert open_calls[0][0] != open_calls[1][0]
    assert target.read_bytes() == payload + b"!"

    # Also exercises CrawlerPublisher._write_torrent_blob_atomic under short writes
    kp = KeyPair.generate()
    with CrawlerState(tmp_path / "c.sqlite3") as st:
        blob_dir = tmp_path / "blobs"
        pub = CrawlerPublisher(kp, st, relays=(), torrent_blob_dir=blob_dir)
        raw_t = b"d4:infod4:name4:teste" + (b"x" * 64) + b"e"
        sha64, dest = pub._write_torrent_blob_atomic(raw_t)
        assert dest is not None and dest.read_bytes() == raw_t
        assert sha64 == hashlib.sha256(raw_t).hexdigest()

    # 2. Failure during os.replace cleans up the temp file
    monkeypatch.setattr(state_mod.os, "write", real_write)
    monkeypatch.setattr(state_mod.os, "open", real_open)
    fail_dir = tmp_path / "fail-replace"
    fail_dir.mkdir()

    def _boom_replace(_src: Any, _dst: Any) -> None:
        raise OSError("simulated rename failure")

    monkeypatch.setattr(state_mod.os, "replace", _boom_replace)
    with pytest.raises(OSError, match="simulated rename failure"):
        state_mod.atomic_write_bytes(fail_dir / "dest.bin", b"hello", mode=0o644)
    assert list(fail_dir.iterdir()) == []

    # 3. Zero-byte os.write raises OSError and cleans up the temp file
    fail_write_dir = tmp_path / "fail-write"
    fail_write_dir.mkdir()
    monkeypatch.setattr(state_mod.os, "write", lambda _fd, _data: 0)
    with pytest.raises(OSError, match="short write"):
        state_mod.atomic_write_bytes(fail_write_dir / "dest.bin", b"hello", mode=0o644)
    assert list(fail_write_dir.iterdir()) == []


def test_m13_r1_shared_state_admin_commands_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """M13-R1 Item 7: keygen refused in shared-state; review/approve/reject require BOTH existing key and DB."""
    from shardbee.crawler.state import crawler_db_path, crawler_key_path

    # 1. keygen refused in shared-state mode (flag and env), never mints a key
    empty_dir = tmp_path / "shared-empty"
    empty_dir.mkdir()
    assert crawler_main(["keygen", "--state-dir", str(empty_dir), "--shared-state"]) == 1
    assert "refused" in capsys.readouterr().err
    assert not crawler_key_path(empty_dir).exists()

    monkeypatch.setenv("SHARDBEE_CRAWLER_SHARED_STATE", "1")
    assert crawler_main(["keygen", "--state-dir", str(empty_dir)]) == 1
    assert not crawler_key_path(empty_dir).exists()
    monkeypatch.delenv("SHARDBEE_CRAWLER_SHARED_STATE")

    # 2. DB present without key -> review, reject, approve all fail closed (rc=1)
    db_only_dir = tmp_path / "shared-db-only"
    db_only_dir.mkdir()
    with CrawlerState(crawler_db_path(db_only_dir), shared_state=True):
        pass
    for cmd in (
        ["review", "--state-dir", str(db_only_dir), "--shared-state"],
        ["reject", "--state-dir", str(db_only_dir), "--shared-state", "1"],
        ["approve", "--state-dir", str(db_only_dir), "--shared-state", "--no-relays", "1"],
    ):
        assert crawler_main(cmd) == 1, cmd
        assert "identity key missing" in capsys.readouterr().err

    # 3. Key present without DB -> review, reject, approve all fail closed (rc=1)
    key_only_dir = tmp_path / "shared-key-only"
    key_only_dir.mkdir()
    ensure_crawler_keypair(key_only_dir)
    for cmd in (
        ["review", "--state-dir", str(key_only_dir), "--shared-state"],
        ["reject", "--state-dir", str(key_only_dir), "--shared-state", "1"],
        ["approve", "--state-dir", str(key_only_dir), "--shared-state", "--no-relays", "1"],
    ):
        assert crawler_main(cmd) == 1, cmd
        assert "state DB missing" in capsys.readouterr().err

    # 4. Both present -> shared-state review succeeds and preserves DELETE journal mode
    with CrawlerState(crawler_db_path(key_only_dir), shared_state=True):
        pass
    assert crawler_main(["review", "--state-dir", str(key_only_dir), "--shared-state"]) == 0
    capsys.readouterr()

    # 5. Local (non-shared) mode unchanged: keygen & review still work on fresh dir
    local_dir = tmp_path / "local-fresh"
    assert crawler_main(["keygen", "--state-dir", str(local_dir)]) == 0
    assert crawler_main(["review", "--state-dir", str(local_dir)]) == 0
    assert crawler_key_path(local_dir).is_file()


def test_pending_license_review_release_pass(tmp_path: Path) -> None:
    """Section 4: bounded pass releases only pending license-only rows from trusted sources, respecting rejections, ignored authors, and takeover guard."""
    import json

    from shardbee.curator import build_curator_trust_event

    curator = KeyPair.generate()
    trusted_ok = KeyPair.generate()
    trusted_ignored = KeyPair.generate()
    untrusted = KeyPair.generate()
    now = 1_760_000_000

    async def _run() -> None:
        async with FakeRelay() as relay:
            ev_trust, _ = build_curator_trust_event(
                curator,
                ignored_publishers=[trusted_ignored.pubkey_hex],
                created_at=now,
            )
            relay.inject_event(ev_trust)

            cfg = CrawlerConfig(
                state_dir=tmp_path / "release-state",
                relays=(relay.url,),
                allow_loopback=True,
                enable_official=False,
                enable_academic_torrents=False,
                enable_nostr35=False,
                trusted_nostr_authors=frozenset(
                    {trusted_ok.pubkey_hex, trusted_ignored.pubkey_hex}
                ),
                curators=(curator.pubkey_hex,),
                pace_s=0.0,
            )
            cr = CrawlerRunner(cfg, clock=lambda: float(now + 10))
            try:
                safe_files = ({"path": "model.safetensors", "size": 1024, "role": "weights"},)
                # Pre-publish an existing repo owner to verify repo-takeover protection
                owner_cand = CrawledCandidate(
                    source="academic_torrents",
                    btih="0" * 40,
                    repo="academictorrents/taken-repo",
                    license="Apache-2.0",
                    files=safe_files,
                    trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                    auto_publish=True,
                )
                assert await cr.publisher.process_candidate(owner_cand) == "published"

                # 1. Pending AT unverified_license (blank license) -> should release as "unspecified"
                btih_at_unv = "1" * 40
                cr.state.enqueue_review(
                    CrawledCandidate(
                        source="academic_torrents",
                        btih=btih_at_unv,
                        repo="academictorrents/legacy-unv",
                        license="",
                        files=safe_files,
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="unverified_license",
                    ),
                    now=float(now),
                )
                # 2. Pending AT incompatible_license with hint -> should release with hint verbatim
                btih_at_inc = "2" * 40
                cr.state.enqueue_review(
                    CrawledCandidate(
                        source="academic_torrents",
                        btih=btih_at_inc,
                        repo="academictorrents/legacy-meow",
                        license="",
                        files=safe_files,
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="incompatible_license",
                        license_hint="MiSTRAL 5 MEOW",
                        incompatible_license=True,
                    ),
                    now=float(now),
                )
                # 3. Pending trusted Nostr incompatible_license -> should release as "CC-BY-NC-4.0"
                btih_n_ok = "3" * 40
                cr.state.enqueue_review(
                    CrawledCandidate(
                        source="nostr",
                        btih=btih_n_ok,
                        repo="nostr/trusted-nc",
                        license="",
                        files=safe_files,
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="incompatible_license",
                        author_pubkey=trusted_ok.pubkey_hex,
                        license_hint="cc-by-nc-4.0",
                        incompatible_license=True,
                    ),
                    now=float(now),
                )
                # 4. Pending ignored Nostr author -> MUST NOT release
                btih_n_ign = "4" * 40
                cr.state.enqueue_review(
                    CrawledCandidate(
                        source="nostr",
                        btih=btih_n_ign,
                        repo="nostr/ignored-author",
                        license="",
                        files=safe_files,
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="incompatible_license",
                        author_pubkey=trusted_ignored.pubkey_hex,
                        license_hint="CC-BY-NC-4.0",
                    ),
                    now=float(now),
                )
                # 5. Pending untrusted Nostr author -> MUST NOT touch
                btih_n_unt = "5" * 40
                cr.state.enqueue_review(
                    CrawledCandidate(
                        source="nostr",
                        btih=btih_n_unt,
                        repo="nostr/untrusted-item",
                        license="MIT",
                        files=safe_files,
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="untrusted_nostr_author",
                        author_pubkey=untrusted.pubkey_hex,
                        license_hint="MIT",
                    ),
                    now=float(now),
                )
                # 6. Human-rejected AT incompatible_license -> MUST stay rejected
                btih_rej = "6" * 40
                rid_rej, _ = cr.state.enqueue_review(
                    CrawledCandidate(
                        source="academic_torrents",
                        btih=btih_rej,
                        repo="academictorrents/human-rejected",
                        license="",
                        files=safe_files,
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="incompatible_license",
                        license_hint="CC-BY-NC-4.0",
                    ),
                    now=float(now),
                )
                cr.state.set_review_status(rid_rej, "rejected", now=float(now + 1))
                # 7. Repo-takeover collision -> MUST NOT publish; re-queued with takeover reason
                btih_takeover = "7" * 40
                cr.state.enqueue_review(
                    CrawledCandidate(
                        source="academic_torrents",
                        btih=btih_takeover,
                        repo="academictorrents/taken-repo",
                        license="",
                        files=safe_files,
                        trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                        auto_publish=False,
                        review_reason="unverified_license",
                    ),
                    now=float(now),
                )

                await cr.run_cycle()

                for btih, exp_lic in (
                    (btih_at_unv, "unspecified"),
                    (btih_at_inc, "MiSTRAL 5 MEOW"),
                    (btih_n_ok, "CC-BY-NC-4.0"),
                ):
                    pub_row = cr.state.get_published(btih)
                    assert pub_row is not None, f"expected {btih} to be published"
                    m_body = json.loads(json.loads(pub_row["manifest_event_json"])["content"])
                    assert m_body["license"] == exp_lic
                    assert cr.state.get_review_item_by_btih(btih) is None

                assert cr.state.get_published(btih_n_ign) is None
                assert cr.state.get_review_item_by_btih(btih_n_ign)["status"] == "pending"
                assert cr.state.get_published(btih_n_unt) is None
                assert cr.state.get_review_item_by_btih(btih_n_unt)["status"] == "pending"
                assert cr.state.get_published(btih_rej) is None
                assert cr.state.get_review_item_by_btih(btih_rej)["status"] == "rejected"
                assert cr.state.get_published(btih_takeover) is None
                tk_row = cr.state.get_review_item_by_btih(btih_takeover)
                assert tk_row is not None and tk_row["status"] == "pending"
                assert "already used" in tk_row["reason"]

                # 8. Bounded per-cycle pass: 25 eligible items release 20 on cycle 1, 5 on cycle 2
                batch_btihs = [f"a{i:039x}" for i in range(25)]
                for i, b in enumerate(batch_btihs):
                    cr.state.enqueue_review(
                        CrawledCandidate(
                            source="academic_torrents",
                            btih=b,
                            repo=f"academictorrents/batch-{i}",
                            license="",
                            files=safe_files,
                            trackers=(PRIMARY_TRACKER_ANNOUNCE,),
                            auto_publish=False,
                            review_reason="unverified_license",
                        ),
                        now=float(now + 20),
                    )
                await cr.run_cycle()
                pub_c1 = sum(1 for b in batch_btihs if cr.state.get_published(b) is not None)
                assert pub_c1 == 20
                await cr.run_cycle()
                pub_c2 = sum(1 for b in batch_btihs if cr.state.get_published(b) is not None)
                assert pub_c2 == 25
            finally:
                cr.close()

    asyncio.run(_run())


def test_crawler_refuses_npz_and_gitattributes_in_auto_sources_and_handles_registry(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Automatic sources refuse .npz and .gitattributes; official registry loads .gitattributes and skips .npz."""
    import json
    import logging

    from shardbee.crawler.policy import has_safe_weights
    from shardbee.crawler.sources.official import collect_official_candidates

    # 1. has_safe_weights refuses weights + .npz (case-insensitive) and weights + .gitattributes
    assert has_safe_weights([{"path": "model.basalt", "size": 1024, "role": "weights"}]) is True
    assert (
        has_safe_weights(
            [
                {"path": "model.basalt", "size": 1024, "role": "weights"},
                {"path": "edit.npz", "size": 128, "role": "config"},
            ]
        )
        is False
    )
    assert (
        has_safe_weights(
            [
                {"path": "model.basalt", "size": 1024, "role": "weights"},
                {"path": "EDIT.NPZ", "size": 128, "role": "config"},
            ]
        )
        is False
    )
    assert (
        has_safe_weights(
            [
                {"path": "model.basalt", "size": 1024, "role": "weights"},
                {"path": ".gitattributes", "size": 32, "role": "doc"},
            ]
        )
        is False
    )

    # 2. NIP-35 event parser accepts basalt-only, refuses weights + .npz and weights + .gitattributes
    kp = KeyPair.generate()
    own_pk = KeyPair.generate().pubkey_hex
    ok_ev = sign_event(
        kp,
        KIND_NIP35_TORRENT,
        "Basalt model release",
        [
            ["x", "1" * 40],
            ["title", "Basalt Model"],
            ["license", "Apache-2.0"],
            ["file", "model.basalt", "4096"],
        ],
        created_at=1_750_000_000,
    )
    assert (
        parse_nip35_event(
            ok_ev, own_pubkey=own_pk, trusted_authors={kp.pubkey_hex}, ignored_authors=set()
        )
        is not None
    )
    for extra_file in ("edit.npz", ".gitattributes"):
        ev = sign_event(
            kp,
            KIND_NIP35_TORRENT,
            "Basalt model release",
            [
                ["x", "1" * 40],
                ["title", "Basalt Model"],
                ["license", "Apache-2.0"],
                ["file", "model.basalt", "4096"],
                ["file", extra_file, "64"],
            ],
            created_at=1_750_000_000,
        )
        assert (
            parse_nip35_event(
                ev, own_pubkey=own_pk, trusted_authors={kp.pubkey_hex}, ignored_authors=set()
            )
            is None
        )

    # 3. Official registry: .gitattributes loads cleanly; entry with .npz is skipped without affecting others
    reg_path = tmp_path / "official_registry.json"
    reg_path.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "btih": "a" * 40,
                        "creator": "Basalt Org",
                        "repo": "org/basalt-with-gitattr",
                        "license": "Apache-2.0",
                        "trackers": [],
                        "files": [
                            {"path": "model.basalt", "size": 100000},
                            {"path": ".gitattributes", "size": 32},
                        ],
                    },
                    {
                        "btih": "b" * 40,
                        "creator": "Basalt Org",
                        "repo": "org/basalt-with-npz",
                        "license": "Apache-2.0",
                        "trackers": [],
                        "files": [
                            {"path": "model.basalt", "size": 100000},
                            {"path": "abliteration-edit.npz", "size": 41780},
                        ],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    loaded = load_official_registry(reg_path)
    assert len(loaded) == 2
    assert {f["path"]: f["role"] for f in loaded[0].files}[".gitattributes"] == "doc"

    with caplog.at_level(logging.WARNING):
        cands = collect_official_candidates(reg_path)
    assert [c.repo for c in cands] == ["org/basalt-with-gitattr"]
    assert any("org/basalt-with-npz" in rec.message for rec in caplog.records)
