"""Step 17 tests: CLI glue, env, doctor, search, licence/spec checks, and CLI escrow bounty invariants."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import time
from pathlib import Path
from typing import Any

import pytest

from shardbee.cli import main as cli_main
from shardbee.constants import get_paths
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.evm import EVM_ESCROW_CHAINS, SHARDBEE_ESCROW_CONTRACT_ADDRESS
from shardbee.payments import PaymentLedger
from shardbee.payments import escrow as _escrow
from shardbee.store import Store
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker

_SPONSOR_EVM = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_SEEDER_ADDR = "0x9999999999999999999999999999999999999999"
_VERIFIER_FALLBACK_EVM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


def _ensure_verifier_addr(home: str | Path) -> str:
    cfg = get_paths(home).config_dir
    cfg.mkdir(parents=True, exist_ok=True)
    if _escrow.verifier_key_path(cfg).is_file():
        pk = _escrow.load_verifier_privkey(cfg)
    else:
        pk = _escrow.generate_evm_privkey()
        _escrow.save_verifier_privkey(cfg, pk, force=False)
    return _escrow.evm_address_from_privkey(pk)


def _escrow_settlement(
    sponsor: Any,
    *,
    claim_deadline: int,
    sponsor_home: str | Path | None = None,
    chain_id: int = 137,
    symbol: str = "USDC",
    offer_nonce: str | None = None,
) -> dict[str, Any]:
    v_addr = (
        _ensure_verifier_addr(sponsor_home) if sponsor_home is not None else _VERIFIER_FALLBACK_EVM
    )
    st: dict[str, Any] = {
        "mode": "evm_escrow_v1",
        "chain_id": chain_id,
        "contract": SHARDBEE_ESCROW_CONTRACT_ADDRESS,
        "token": EVM_ESCROW_CHAINS[chain_id].tokens[symbol].address,
        "sponsor_address": _SPONSOR_EVM,
        "verifiers": [{"address": v_addr, "nostr_pubkey": sponsor.pubkey_hex}],
        "threshold": 1,
        "claim_deadline": claim_deadline,
    }
    if offer_nonce is not None:
        st["offer_nonce"] = offer_nonce
    return st


def _make_bert_dir(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.json").write_text(
        json.dumps(
            {
                "model_type": "bert",
                "architectures": ["BertModel"],
                "vocab_size": 16,
                "hidden_size": 16,
                "num_hidden_layers": 1,
                "num_attention_heads": 2,
                "intermediate_size": 32,
            }
        ),
        encoding="utf-8",
    )
    (root / "vocab.txt").write_text(
        "\n".join(
            [
                "[PAD]",
                "[UNK]",
                "[CLS]",
                "[SEP]",
                "[MASK]",
                "hello",
                "world",
                "shard",
                "bee",
                "a",
                "b",
                "c",
                "d",
                "e",
                "f",
                "g",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "tokenizer_config.json").write_text(
        json.dumps({"tokenizer_class": "BertTokenizer", "do_lower_case": True}), encoding="utf-8"
    )
    tbytes = bytes(
        (i * 19 + 5) % 256 for i in range(140_000)
    )  # >= 4 pieces at 32 KiB / 1 piece at 256 KiB -> wait: default plen is 256 KiB!
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(tbytes)], "data_offsets": [0, len(tbytes)]}}
    ).encode()
    (root / "model.safetensors").write_bytes(struct.pack("<Q", len(hdr)) + hdr + tbytes)
    return root


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_env_doctor_and_search_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify shardbee env (--hf-cache), doctor (offline, live daemon, live/dead relays, HF_ENDPOINT), and search."""
    home = str(tmp_path / "doc_home")
    assert cli_main(["--home", home, "env", "--hf-cache", str(tmp_path / "sep_cache")]) == 0
    out_env = capsys.readouterr().out
    assert "HF_ENDPOINT=http://127.0.0.1:7878" in out_env
    assert "HF_HUB_DOWNLOAD_TIMEOUT=60" in out_env
    assert f"HF_HUB_CACHE={tmp_path / 'sep_cache'}" in out_env
    # M4: IPv6 host bracketing and shlex.quote on paths with spaces
    assert cli_main(["--home", home, "env", "--host", "::1", "--hf-cache", "/tmp/my hf cache"]) == 0
    out_v6 = capsys.readouterr().out
    assert "HF_ENDPOINT=http://[::1]:7878" in out_v6 and "HF_HUB_CACHE='/tmp/my hf cache'" in out_v6

    assert cli_main(["--home", home, "env"]) == 0
    assert "HF_HUB_CACHE" in capsys.readouterr().out

    # Doctor offline (no daemon yet)
    assert cli_main(["--home", home, "doctor", "--offline", "--json"]) == 0
    rep_off = json.loads(capsys.readouterr().out)
    assert rep_off["ok"] is True
    by_name = {c["name"]: c for c in rep_off["checks"]}
    assert by_name["libtorrent"]["status"] == "ok" and "2." in by_name["libtorrent"]["detail"]
    assert by_name["python"]["status"] == "ok"
    assert by_name["dirs"]["status"] == "ok"
    assert by_name["relays"]["status"] == "skip"

    # Doctor against live Daemon + live FakeRelay + matching HF_ENDPOINT, and failing against dead relay!
    async def _live_doctor() -> None:
        async with FakeRelay() as relay:
            cfg = DaemonConfig(
                paths=get_paths(home),
                proxy_port=0,
                control_port=0,
                bt_listen_interfaces="127.0.0.1:0",
                hf_upstream="http://127.0.0.1:9",
                allow_hf_fallback=False,
                allow_loopback=True,
                emit_notice=False,
            )
            async with Daemon(cfg) as d:
                monkeypatch.setenv("HF_ENDPOINT", d.proxy_url)
                monkeypatch.setenv("HF_HUB_DOWNLOAD_TIMEOUT", "60")
                from shardbee.doctor import run_doctor

                rep_live = await run_doctor(
                    paths=get_paths(home), relays=[relay.url], allow_loopback=True
                )
                assert rep_live.ok is True
                b2 = {c.name: c for c in rep_live.checks}
                assert b2["daemon_lock"].status == "ok" and "running" in b2["daemon_lock"].detail
                assert b2["ports"].status == "ok"
                assert b2["hf_endpoint"].status == "ok"
                assert b2[f"relay:{relay.url}"].status == "ok"
                assert "overall: OK" in rep_live.format_text()

                dead_url = f"ws://127.0.0.1:{_unused_port()}"
                rep_dead = await run_doctor(
                    paths=get_paths(home), relays=[dead_url], allow_loopback=True
                )
                assert rep_dead.ok is False
                assert "overall: FAILED" in rep_dead.format_text()

                # M1: doctor --offline makes ZERO network connections even with live daemon lock & foreign --host!
                import shardbee.doctor as doc_mod

                orig_tcp = doc_mod._tcp_open
                monkeypatch.setattr(
                    doc_mod,
                    "_tcp_open",
                    lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("offline connect")),
                )
                try:
                    rep_m1 = await run_doctor(
                        paths=get_paths(home), host="example.com", offline=True
                    )
                    assert (
                        rep_m1.ok is True
                        and {c.name: c.status for c in rep_m1.checks}["ports"] == "skip"
                    )
                finally:
                    monkeypatch.setattr(doc_mod, "_tcp_open", orig_tcp)

            # M4: IPv6 ::1 port check works cleanly (no AF_INET hardcode)!
            rep_v6 = await run_doctor(paths=get_paths(home), host="::1", port=0, control_port=0)
            assert {c.name: c.status for c in rep_v6.checks}["ports"] == "ok"

    asyncio.run(_live_doctor())

    # Search CLI returns trust-marked results!
    src = _make_bert_dir(tmp_path / "search_src")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    assert (
        cli_main(
            ["--home", home, "publish", str(src), "--repo", "alpha-bert", "--license", "Apache-2.0"]
        )
        == 0
    )
    pub_d = json.loads(capsys.readouterr().out)
    with Store(get_paths(home).db_path) as st:
        st.set_alias("my-alpha", pub_d["repo"].split("/")[0], "alpha-bert")
    assert cli_main(["--home", home, "search", "alpha"]) == 0
    sr = json.loads(capsys.readouterr().out)
    assert len(sr) == 1 and sr[0]["repo"] == "alpha-bert" and sr[0]["license"] == "Apache-2.0"


def test_licences_spec_and_readme_present() -> None:
    """Verify Apache-2.0 code licence + MIT hybrid.py NOTICE, CC0 spec/LICENSE + spec/SPEC.md, and README quickstart."""
    root = Path(__file__).resolve().parent.parent
    assert "Apache License" in (root / "LICENSE").read_text(encoding="utf-8")
    notice = (root / "NOTICE").read_text(encoding="utf-8")
    assert "Pirate Face" in notice and "MIT" in notice
    assert "CC0 1.0 Universal" in (root / "spec" / "LICENSE").read_text(encoding="utf-8")

    spec = (root / "spec" / "SPEC.md").read_text(encoding="utf-8")
    for token in (
        "CC0 1.0",
        "33003",
        "33004",
        "2003",
        "33005",
        "33011",
        "shardbee-1",
        "pf-hybrid-1",
        "allow-list",
        "sampled retrieval",
        "HF_ENDPOINT",
        "nothing else",
    ):
        assert token.lower() in spec.lower(), f"missing {token!r} in spec/SPEC.md"

    readme = (root / "README.md").read_text(encoding="utf-8")
    for token in (
        "shardbee env",
        "shardbee doctor",
        "shardbee publish",
        "shardbee import hf",
        "shardbee pull",
        "--no-seed",
        "bounty",
        "escrow",
        "Apache",
        "CC0",
    ):
        assert token in readme, f"missing {token!r} in README.md"


@pytest.mark.timeout(30)
def test_l7_untrusted_relay_events_cannot_hijack_or_crash_bounty_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """L7: malformed/spoofed relay offers, foreign challenges, and backdated attacker responses never hijack or crash CLI."""
    from shardbee.bounty import (
        build_bounty_accept,
        build_bounty_offer,
        build_challenge,
        build_response,
        derive_peer_id,
        manifest_digest,
    )
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_OFFER
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release, jcs_canonicalize
    from shardbee.nostr import KeyPair, RelayPool, sign_event
    from shardbee.publish import load_keypair

    sp_home, sd_home = str(tmp_path / "l7_sp"), str(tmp_path / "l7_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder, attacker = (
        load_keypair(get_paths(sp_home)),
        load_keypair(get_paths(sd_home)),
        KeyPair.generate(),
    )
    src = _make_bert_dir(tmp_path / "l7_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="l7-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "l7_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = 1_700_000_000
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, sponsor_home=sp_home, claim_deadline=t0 + 7200 + 14 * 86_400
        ),
    )
    offer_d = json.loads(offer_ev.content)
    bid = offer_d["bounty_id"]
    for hp in (get_paths(sp_home), get_paths(sd_home)):
        with Store(hp.db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        with LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                allow_loopback_urls=True,
                peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
            )
        ) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            acc_ev = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev)
                    await pool.publish(acc_ev)
                    # 1. Malformed 33005 event on relay
                    await pool.publish(
                        sign_event(
                            attacker,
                            KIND_BOUNTY_OFFER,
                            jcs_canonicalize({"bounty_id": "bad", "schema": "bogus"}),
                            [["d", "bad"], ["t", "shardbee-bounty"]],
                            created_at=t0 + 50,
                        )
                    )
                    # 2. Attacker spoofs sponsor's exact bounty_id with a newer timestamp!
                    spoof_body = {**offer_d}
                    await pool.publish(
                        sign_event(
                            attacker,
                            KIND_BOUNTY_OFFER,
                            jcs_canonicalize(spoof_body),
                            [["d", bid], ["t", "shardbee-bounty"]],
                            created_at=t0 + 999,
                        )
                    )
                    # 3. Attacker publishes a foreign 33008 challenge for the seeder!
                    bad_ch = build_challenge(
                        attacker,
                        bounty_id=bid,
                        btmh=built.btmh,
                        challenge_id="f" * 32,
                        epoch=0,
                        seeder_pubkey=seeder.pubkey_hex,
                        nonce="e" * 64,
                        issued_at=t0 + 5,
                        deadline_at=t0 + 25,
                        picks=[{"file_path": "config.json", "piece_index": 0, "block_index": 0}],
                    )
                    await pool.publish(bad_ch)

                # bounty list must NOT crash on malformed 33005!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd_home,
                            "bounty",
                            "list",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert any(o["bounty_id"] == bid for o in json.loads(capsys.readouterr().out))

                # Sponsor issues real challenge (must ignore attacker spoof offer & foreign challenge!)
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 10),
                            "--issue-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                real_ch_id = json.loads(capsys.readouterr().out)["challenges_issued"][0]

                # Seeder serves real challenge (must ignore attacker spoof offer & foreign challenge!)
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--now",
                            str(t0 + 11),
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert len(json.loads(capsys.readouterr().out)["answered"]) == 1

                # 4. Attacker publishes a backdated spoofed 33009 response for the honest seeder's real challenge!
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    spoof_resp = build_response(
                        attacker,
                        sponsor_pubkey=sponsor.pubkey_hex,
                        bounty_id=bid,
                        challenge_id="1" * 32,
                        challenge_event_id=real_ch_id,
                        epoch=0,
                        nonce="2" * 64,
                        responded_at=t0 + 11,
                        peer_id=derive_peer_id(attacker.pubkey_hex),
                        proofs=[
                            {
                                "file_path": "config.json",
                                "piece_index": 0,
                                "block_index": 0,
                                "block_b64": "AAAA",
                                "siblings": [],
                            }
                        ],
                        created_at=t0 - 100,
                    )
                    await pool.publish(spoof_resp)

                # Sponsor evaluates -> honest seeder MUST STILL PASS (attacker's backdated response ignored)!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 12),
                            "--evaluate-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                vouchers = json.loads(capsys.readouterr().out)["vouchers"]
                assert (
                    len(vouchers) == 1
                    and vouchers[0]["seeder_pubkey"] == seeder.pubkey_hex
                    and int(vouchers[0]["cumulative_amount"]) == 5_000_000
                )

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_l9_live_verify_and_serve_watch_without_now_injection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """L9: documented verify + serve --watch flow works with real wall-clock time (no --now); late response fails too_slow."""
    import time

    from shardbee.bounty import (
        answer_challenge,
        build_bounty_accept,
        build_bounty_offer,
        derive_peer_id,
        manifest_digest,
    )
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_CHALLENGE
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair
    from shardbee.torrent.profile import parse_torrent

    sp_home, sd_home = str(tmp_path / "l9_sp"), str(tmp_path / "l9_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "l9_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="l9-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "l9_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    now_real = int(time.time()) - 5
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=2,
        start_at=now_real,
        end_at=now_real + 7200,
        settlement=_escrow_settlement(
            sponsor, sponsor_home=sp_home, claim_deadline=now_real + 7200 + 14 * 86_400
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    for hp in (get_paths(sp_home), get_paths(sd_home)):
        with Store(hp.db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        with LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                allow_loopback_urls=True,
                peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
            )
        ) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            acc_ev = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev)
                    await pool.publish(acc_ev)

                # 1. Run serve --watch concurrently with verify (NO --now injection!) -> honest seeder answers & passes!
                watch_task = asyncio.create_task(
                    asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--watch",
                            "--poll-interval",
                            "0.1",
                            "--max-seconds",
                            "3.0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                )
                await asyncio.sleep(0.2)
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--wait-s",
                            "2.5",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert await watch_task == 0
                # Check persisted escrow verdict + voucher in sponsor ledger/store (stdout interleaved between threads)
                with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                    vs0 = [v for v in led.list_escrow_verdicts(bid) if v["epoch"] == 0]
                    assert len(vs0) == 1 and vs0[0]["passed"] == 1 and vs0[0]["reason"] == "ok"

                # 2. Late response (arrives after deadline=2s with backdated responded_at) MUST fail too_slow!
                offer_ev2 = build_bounty_offer(
                    sponsor,
                    manifest_dig=manifest_digest(body),
                    btmh=built.btmh,
                    revision=body["revision"],
                    repo=body["repo"],
                    manifest_event_id=ev_m.id,
                    chain_asset="polygon/usdc",
                    amount_per_epoch="5.00",
                    max_slots=2,
                    budget="30.00",
                    epoch_length_s=3600,
                    challenge_deadline_s=2,
                    start_at=now_real - 1,
                    end_at=now_real + 7200,
                    settlement=_escrow_settlement(
                        sponsor, sponsor_home=sp_home, claim_deadline=now_real + 7200 + 14 * 86_400
                    ),
                )
                bid2 = json.loads(offer_ev2.content)["bounty_id"]
                acc_ev2 = build_bounty_accept(
                    seeder,
                    bounty_id=bid2,
                    sponsor_pubkey=sponsor.pubkey_hex,
                    btmh=built.btmh,
                    endpoint=f"127.0.0.1:{eng.listen_port}",
                    payout_address=_SEEDER_ADDR,
                    chain_asset="polygon/usdc",
                )
                with Store(get_paths(sp_home).db_path) as st:
                    st.upsert_bounty_event(offer_ev2, bid2)
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev2)
                    await pool.publish(acc_ev2)

                async def _late_responder() -> None:
                    meta = parse_torrent(built.raw)
                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        for _ in range(30):
                            evs = [
                                e
                                for e in await pool.query(
                                    [{"kinds": [KIND_BOUNTY_CHALLENGE], "#p": [seeder.pubkey_hex]}]
                                )
                                if json.loads(e.content)["bounty_id"] == bid2
                            ]
                            if evs:
                                ch = json.loads(evs[0].content)
                                await asyncio.sleep(2.3)  # past deadline_s=2!
                                # Backdate responded_at to issued_at to try to cheat!
                                r_late = answer_challenge(
                                    seeder,
                                    evs[0],
                                    sponsor_pubkey=sponsor.pubkey_hex,
                                    meta=meta,
                                    manifest_body=body,
                                    data_dir=seed_root,
                                    peer_id=derive_peer_id(seeder.pubkey_hex),
                                    now=ch["issued_at"],
                                )
                                await pool.publish(r_late)
                                return
                            await asyncio.sleep(0.05)

                late_task = asyncio.create_task(_late_responder())
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid2,
                            "--epoch",
                            "0",
                            "--wait-s",
                            "3.0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                await late_task
                with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                    vs1 = [v for v in led.list_escrow_verdicts(bid2) if v["epoch"] == 0]
                    assert (
                        len(vs1) == 1 and vs1[0]["passed"] == 0 and vs1[0]["reason"] == "too_slow"
                    )

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_l14_fresh_sponsor_fetches_and_verifies_non_inline_torrent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """L14: a fresh sponsor store with a non-inline manifest (external URL, no inline_b64) fetches, verifies & pins .torrent."""
    import hashlib
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.probe import ProbeResult

    async def _ok_reach(**kw):
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr("shardbee.cli.probe_bt_reachable", _ok_reach)
    from shardbee.manifest import build_manifest_event, build_native_release
    from shardbee.nostr import KeyPair, RelayPool
    from shardbee.publish import load_keypair

    sp_home = str(tmp_path / "l14_sp")
    assert cli_main(["--home", sp_home, "keygen"]) == 0
    capsys.readouterr()
    sponsor, creator, seeder = (
        load_keypair(get_paths(sp_home)),
        KeyPair.generate(),
        KeyPair.generate(),
    )
    src = _make_bert_dir(tmp_path / "l14_src")
    for idx in range(3):
        (src / f"s_{idx}.txt").write_text(f"payload-{idx}\n" * 40, encoding="utf-8")
    _, body, built = build_native_release(creator, src, repo="ext-m", license_spdx="MIT")

    class _H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Length", str(len(built.raw)))
            self.end_headers()
            self.wfile.write(built.raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # Strip inline_b64 and point torrent_file.urls at external HTTP URL (simulating >32 KiB .torrent)!
        ext_body = {
            **body,
            "torrent_file": {
                "sha256": hashlib.sha256(built.raw).hexdigest(),
                "urls": [f"http://127.0.0.1:{srv.server_address[1]}/r.torrent"],
            },
        }
        ext_ev = build_manifest_event(creator, ext_body)
        t0 = 1_700_000_000
        offer_ev = build_bounty_offer(
            sponsor,
            manifest_dig=manifest_digest(ext_body),
            btmh=built.btmh,
            revision=ext_body["revision"],
            repo=ext_body["repo"],
            manifest_event_id=ext_ev.id,
            chain_asset="polygon/usdc",
            amount_per_epoch="5.00",
            max_slots=2,
            budget="20.00",
            epoch_length_s=3600,
            start_at=t0,
            end_at=t0 + 7200,
            settlement=_escrow_settlement(
                sponsor, sponsor_home=sp_home, claim_deadline=t0 + 7200 + 14 * 86_400
            ),
        )
        bid = json.loads(offer_ev.content)["bounty_id"]
        acc_ev = build_bounty_accept(
            seeder,
            bounty_id=bid,
            sponsor_pubkey=sponsor.pubkey_hex,
            btmh=built.btmh,
            endpoint="127.0.0.1:6881",
            payout_address=_SEEDER_ADDR,
            chain_asset="polygon/usdc",
        )

        async def _run() -> None:
            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(ext_ev)
                    await pool.publish(offer_ev)
                    await pool.publish(acc_ev)
                # Fresh sponsor store has ZERO local manifests or blobs -> fetches from relay + HTTP, verifies & issues challenge!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 10),
                            "--issue-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                out = json.loads(capsys.readouterr().out)
                assert out["slots"] == 1 and len(out["challenges_issued"]) == 1
                with Store(get_paths(sp_home).db_path) as st:
                    assert (
                        st.get_revision_pin(creator.pubkey_hex, "ext-m", ext_body["revision"])
                        == built.btmh
                    )

        asyncio.run(_run())
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


@pytest.mark.timeout(25)
def test_l15_bounty_enrol_requires_verified_seeding_daemon_and_pins(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """L15: bounty enroll goes through daemon control API; refuses without daemon / --no-seed / unseeded; pins & activates bound peer_id."""
    from shardbee.bounty import build_bounty_offer, derive_peer_id, manifest_digest, probe_bt_block
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair
    from shardbee.publish import load_keypair
    from shardbee.seeding import SeedingConfig
    from shardbee.torrent.profile import parse_torrent

    home = str(tmp_path / "l15_home")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    p, sponsor = get_paths(home), KeyPair.generate()
    seeder = load_keypair(p)
    src = _make_bert_dir(tmp_path / "l15_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="l15-m", license_spdx="MIT", plen=32768
    )
    t0 = int(time.time()) - 10
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(sponsor, claim_deadline=t0 + 7200 + 14 * 86_400),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer_ev, bid)

    # 1. No daemon running -> refused with exit 1!
    assert (
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "enroll",
                bid,
                "--endpoint",
                "127.0.0.1:6881",
                "--payout-address",
                _SEEDER_ADDR,
            ]
        )
        == 1
    )
    assert "daemon required" in capsys.readouterr().err

    async def _run() -> None:
        # 2. Daemon with --no-seed -> refused!
        ns_cfg = DaemonConfig(
            paths=p,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
            seeding=SeedingConfig(seed_enabled=False),
        )
        async with Daemon(ns_cfg):
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid,
                        "--endpoint",
                        "127.0.0.1:6881",
                        "--payout-address",
                        _SEEDER_ADDR,
                    ],
                )
                == 1
            )
            assert "--no-seed" in capsys.readouterr().err

        # 3. Normal daemon without release loaded -> refused; once seeded & verified -> succeeds, pins, & activates bound peer_id!
        ok_cfg = DaemonConfig(
            paths=p,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(ok_cfg) as d:
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid,
                        "--endpoint",
                        f"127.0.0.1:{d.engine.listen_port}",
                        "--payout-address",
                        _SEEDER_ADDR,
                    ],
                )
                == 1
            )
            assert "actively seeding" in capsys.readouterr().err

            seed_root = p.torrents_dir / built.btmh
            (seed_root / built.name).mkdir(parents=True, exist_ok=True)
            for rel in built.file_sizes:
                (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())
            key, _, _ = await d.ensure_torrent(
                sponsor.pubkey_hex,
                "l15-m",
                body,
                torrent_bytes=built.raw,
                save_path=seed_root,
                pin=False,
            )
            await d.engine.wait_complete(key, timeout=15.0)
            assert d.store.get_seeding_entry(key)["pinned"] == 0  # type: ignore[index]

            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid,
                        "--endpoint",
                        f"127.0.0.1:{d.engine.listen_port}",
                        "--payout-address",
                        _SEEDER_ADDR,
                    ],
                )
                == 0
            )
            out = json.loads(capsys.readouterr().out)
            assert out["pinned"] is True and d.store.get_seeding_entry(key)["pinned"] == 1  # type: ignore[index]
            pr = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=parse_torrent(built.raw),
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                expected_peer_id=derive_peer_id(seeder.pubkey_hex),
                timeout=3.0,
                allow_loopback=True,
            )
            assert pr.ok is True

    asyncio.run(_run())


def test_n5_paused_ended_out_of_window_and_final_failed_attestation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """N5: paused/ended offers issue no new challenges, --epoch stays in window, and failed verdicts are reloaded as final."""
    from shardbee.bounty import (
        BountyEventError,
        build_bounty_accept,
        build_bounty_offer,
        build_slot_assignment,
        manifest_digest,
    )
    from shardbee.constants import KIND_BOUNTY_CHALLENGE
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair
    from shardbee.publish import load_keypair

    home = str(tmp_path / "n5_home")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    p = get_paths(home)
    sponsor, seeder = load_keypair(p), KeyPair.generate()
    src = _make_bert_dir(tmp_path / "n5_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="n5-m", license_spdx="MIT", plen=32768
    )
    t0 = 1_700_000_000
    n5_nonce = "55" * 32
    offer_paused = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        status="paused",
        settlement=_escrow_settlement(
            sponsor,
            sponsor_home=home,
            claim_deadline=t0 + 7200 + 14 * 86_400,
            offer_nonce=n5_nonce,
        ),
        created_at=t0 + 10,
    )
    bid = json.loads(offer_paused.content)["bounty_id"]
    acc = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_SEEDER_ADDR,
        chain_asset="polygon/usdc",
        created_at=t0 + 1,
    )
    slot = build_slot_assignment(
        sponsor,
        bounty_id=bid,
        seeder_pubkey=seeder.pubkey_hex,
        accept_event_id=acc.id,
        slot_index=0,
        subnet_key="127.0.0.0/24",
        payout_address=_SEEDER_ADDR,
        created_at=t0 + 2,
    )
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer_paused, bid)
        st.upsert_bounty_event(acc, bid)
        st.upsert_bounty_event(slot, bid)

    # 1. Paused offer issues ZERO challenges even for a restored slot!
    assert (
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "verify",
                bid,
                "--epoch",
                "0",
                "--now",
                str(t0 + 20),
                "--issue-only",
                "--allow-loopback",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["challenges_issued"] == []

    # 2. Out-of-window --epoch (valid window is [0, 1]) is rejected!
    with pytest.raises(BountyEventError, match="outside bounty window"):
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "verify",
                bid,
                "--epoch",
                "5",
                "--now",
                str(t0 + 20),
                "--issue-only",
                "--allow-loopback",
            ]
        )

    # 3. Re-activated offer: past end_at issues ZERO challenges; existing FAILED verdict on epoch 0 is final & never replaced!
    offer_active = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        status="active",
        settlement=_escrow_settlement(
            sponsor,
            sponsor_home=home,
            claim_deadline=t0 + 7200 + 14 * 86_400,
            offer_nonce=n5_nonce,
        ),
        created_at=t0 + 20,
    )
    with Store(p.db_path) as st:
        st.upsert_bounty_event(offer_active, bid)
    with PaymentLedger(p.ledger_path) as led:
        assert (
            led.commit_escrow_failing_verdict(
                bounty_id=bid, epoch=0, seeder_pubkey=seeder.pubkey_hex, reason="too_slow"
            )
            == "ok"
        )
    assert (
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "verify",
                bid,
                "--epoch",
                "1",
                "--now",
                str(t0 + 7205),
                "--issue-only",
                "--allow-loopback",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["challenges_issued"] == []
    with pytest.raises(
        BountyEventError, match="current epoch"
    ):  # R1: future epoch rejected on issuance!
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "verify",
                bid,
                "--epoch",
                "1",
                "--now",
                str(t0 + 40),
                "--issue-only",
                "--allow-loopback",
            ]
        )
    assert (
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "verify",
                bid,
                "--epoch",
                "0",
                "--now",
                str(t0 + 3640),
                "--evaluate-only",
                "--allow-loopback",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "verify",
                bid,
                "--epoch",
                "0",
                "--now",
                str(t0 + 40),
                "--wait-s",
                "0",
                "--allow-loopback",
            ]
        )
        == 0
    )
    capsys.readouterr()
    with Store(p.db_path) as st:
        assert st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_CHALLENGE) == []
    with PaymentLedger(p.ledger_path) as led:
        vs = led.list_escrow_verdicts(bid)
        assert len(vs) == 1 and vs[0]["passed"] == 0 and vs[0]["reason"] == "too_slow"


@pytest.mark.timeout(35)
def test_n6_slot_delay_does_not_eat_challenge_deadline_and_replacement_response_cannot_extend(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N6: 2.1s Slot ACK delay never eats challenge deadline; replacement response past deadline fails too_slow."""
    import base64
    import time

    from shardbee.bounty import (
        answer_challenge,
        build_bounty_accept,
        build_bounty_offer,
        build_response,
        derive_peer_id,
        manifest_digest,
    )
    from shardbee.bounty.probe import ProbeResult

    async def _ok_reach(**kw):
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr("shardbee.cli.probe_bt_reachable", _ok_reach)
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_CHALLENGE, KIND_BOUNTY_SLOT
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair, RelayPool
    from shardbee.publish import load_keypair
    from shardbee.torrent.profile import parse_torrent

    sp_home, sd_home = str(tmp_path / "n6_sp"), str(tmp_path / "n6_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder, offline_seeder = (
        load_keypair(get_paths(sp_home)),
        load_keypair(get_paths(sd_home)),
        KeyPair.generate(),
    )
    src = _make_bert_dir(tmp_path / "n6_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="n6-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "n6_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = int(time.time()) - 5
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=2,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, sponsor_home=sp_home, claim_deadline=t0 + 7200 + 14 * 86_400
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    for hp in (get_paths(sp_home), get_paths(sd_home)):
        with Store(hp.db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        with LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                allow_loopback_urls=True,
                peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
            )
        ) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            acc1 = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            # Part 1: 2.1s Slot ACK delay on a 2s deadline -> honest seeder MUST still pass because slots publish before challenge timestamp!
            async with FakeRelay(publish_delays={KIND_BOUNTY_SLOT: 2.1}) as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev)
                    await pool.publish(acc1)
                watch_task = asyncio.create_task(
                    asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--watch",
                            "--poll-interval",
                            "0.1",
                            "--max-seconds",
                            "5.0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                )
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--wait-s",
                            "2.0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert await watch_task == 0
                with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                    vs0 = [v for v in led.list_escrow_verdicts(bid) if v["epoch"] == 0]
                    assert len(vs0) == 1 and vs0[0]["passed"] == 1

            # Part 2: replacement response after deadline MUST fail too_slow (receipt time keyed by response event id)!
            offer_ev2 = build_bounty_offer(
                sponsor,
                manifest_dig=manifest_digest(body),
                btmh=built.btmh,
                revision=body["revision"],
                repo=body["repo"],
                manifest_event_id=ev_m.id,
                chain_asset="polygon/usdc",
                amount_per_epoch="5.00",
                max_slots=2,
                budget="30.00",
                epoch_length_s=3600,
                challenge_deadline_s=2,
                start_at=t0 - 1,
                end_at=t0 + 7200,
                settlement=_escrow_settlement(
                    sponsor, sponsor_home=sp_home, claim_deadline=t0 + 7200 + 14 * 86_400
                ),
            )
            bid2 = json.loads(offer_ev2.content)["bounty_id"]
            acc1_2 = build_bounty_accept(
                seeder,
                bounty_id=bid2,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            acc_off = build_bounty_accept(
                offline_seeder,
                bounty_id=bid2,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="127.0.1.9:6889",
                payout_address="0x8888888888888888888888888888888888888888",
                chain_asset="polygon/usdc",
            )
            with Store(get_paths(sp_home).db_path) as st:
                st.upsert_bounty_event(offer_ev2, bid2)
            async with FakeRelay() as relay2:
                async with RelayPool([relay2.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev2)
                    await pool.publish(acc1_2)
                    await pool.publish(acc_off)

                async def _replace_cheat() -> None:
                    meta = parse_torrent(built.raw)
                    async with RelayPool([relay2.url], allow_loopback=True) as pool:
                        for _ in range(40):
                            evs = [
                                e
                                for e in await pool.query(
                                    [{"kinds": [KIND_BOUNTY_CHALLENGE], "#p": [seeder.pubkey_hex]}]
                                )
                                if json.loads(e.content)["bounty_id"] == bid2
                            ]
                            if evs:
                                ch = json.loads(evs[0].content)
                                # Immediately send a dummy valid-schema response to lock old (ch, pk) key, then sleep past deadline and replace!
                                dummy_proofs = [
                                    {
                                        "file_path": p["file_path"],
                                        "piece_index": p["piece_index"],
                                        "block_index": p["block_index"],
                                        "block_b64": base64.b64encode(b"x").decode(),
                                        "siblings": [],
                                    }
                                    for p in ch["picks"]
                                ]
                                r_dummy = build_response(
                                    seeder,
                                    sponsor_pubkey=sponsor.pubkey_hex,
                                    bounty_id=bid2,
                                    challenge_id=ch["challenge_id"],
                                    challenge_event_id=evs[0].id,
                                    epoch=0,
                                    nonce=ch["nonce"],
                                    responded_at=ch["issued_at"],
                                    peer_id=derive_peer_id(seeder.pubkey_hex),
                                    proofs=dummy_proofs,
                                    created_at=ch["issued_at"],
                                )
                                await pool.publish(r_dummy)
                                await asyncio.sleep(2.3)
                                r_real = answer_challenge(
                                    seeder,
                                    evs[0],
                                    sponsor_pubkey=sponsor.pubkey_hex,
                                    meta=meta,
                                    manifest_body=body,
                                    data_dir=seed_root,
                                    peer_id=derive_peer_id(seeder.pubkey_hex),
                                    now=ch["deadline_at"],
                                )
                                await pool.publish(r_real)
                                return
                            await asyncio.sleep(0.05)

                cheat_task = asyncio.create_task(_replace_cheat())
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid2,
                            "--epoch",
                            "0",
                            "--wait-s",
                            "3.0",
                            "--relay",
                            relay2.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                await cheat_task
                with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                    vs1 = [
                        v
                        for v in led.list_escrow_verdicts(bid2)
                        if v["epoch"] == 0 and v["seeder_pubkey"] == seeder.pubkey_hex
                    ]
                    assert (
                        len(vs1) == 1 and vs1[0]["passed"] == 0 and vs1[0]["reason"] == "too_slow"
                    )

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_n7_relay_ack_required_and_same_event_retried_until_deadline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N7+P2: relay rejection keeps seeder response pending and retries the exact same signed event until deadline."""
    from shardbee.bounty import (
        build_bounty_offer,
        build_challenge,
        manifest_digest,
        pick_challenge_blocks,
    )
    from shardbee.constants import KIND_BOUNTY_RESPONSE
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair
    from shardbee.torrent.profile import parse_torrent

    sp_home, sd_home = str(tmp_path / "n7_sp"), str(tmp_path / "n7_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "n7_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="n7-m", license_spdx="MIT", plen=32768
    )
    meta = parse_torrent(built.raw)
    t0 = 1_700_000_000
    offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, sponsor_home=sp_home, claim_deadline=t0 + 7200 + 14 * 86_400
        ),
    )
    bid = json.loads(offer.content)["bounty_id"]

    async def _run() -> None:
        # Seeder response rejected by relay is NOT marked answered; retries SAME event_id while within deadline; skips past deadline!
        from shardbee.bounty import build_bounty_accept

        acc_ev = build_bounty_accept(
            seeder,
            bounty_id=bid,
            sponsor_pubkey=sponsor.pubkey_hex,
            btmh=built.btmh,
            endpoint="127.0.0.1:6881",
            payout_address=_SEEDER_ADDR,
            chain_asset="polygon/usdc",
        )
        ch_ev = build_challenge(
            sponsor,
            bounty_id=bid,
            btmh=built.btmh,
            challenge_id="1" * 32,
            epoch=0,
            seeder_pubkey=seeder.pubkey_hex,
            nonce="2" * 64,
            issued_at=t0 + 10,
            deadline_at=t0 + 15,
            picks=pick_challenge_blocks(meta, body, nonce="2" * 64, k=4),
        )
        with Store(get_paths(sd_home).db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer, bid)
            st.upsert_bounty_event(acc_ev, bid)
            st.upsert_bounty_event(ch_ev, bid)
        async with FakeRelay(reject_kinds={KIND_BOUNTY_RESPONSE}) as r_bad:
            async with RelayPool([r_bad.url], allow_loopback=True) as pool:
                await pool.publish(offer)
                await pool.publish(acc_ev)
                await pool.publish(ch_ev)
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sd_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(src),
                        "--now",
                        str(t0 + 11),
                        "--relay",
                        r_bad.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            assert json.loads(capsys.readouterr().out)["answered"] == []
            with Store(get_paths(sd_home).db_path) as st:
                saved_resp = st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_RESPONSE)
                assert len(saved_resp) == 1
                saved_id = saved_resp[0].id
            # Past deadline (+30s U6 skew allowance): does NOT retry!
            r_bad.reject_kinds.clear()
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sd_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(src),
                        "--now",
                        str(t0 + 50),
                        "--relay",
                        r_bad.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            assert json.loads(capsys.readouterr().out)["answered"] == []
            # Within deadline: retries and delivers the EXACT SAME signed response event_id!
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sd_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(src),
                        "--now",
                        str(t0 + 13),
                        "--relay",
                        r_bad.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            ans = json.loads(capsys.readouterr().out)["answered"]
            assert len(ans) == 1 and ans[0]["response_event_id"] == saved_id

    asyncio.run(_run())


@pytest.mark.timeout(35)
def test_n8_bounty_metadata_uses_daemon_bep9_piece_layers_and_verifies_cache_hits(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N8: fresh sponsor daemon resolves non-inline peer-only release via BEP 9 + authenticated piece layers; mismatched cache fails."""
    import hashlib

    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.cli import _load_manifest_and_meta
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import ManifestError, build_manifest_event, build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair

    sp_home, sd_home = str(tmp_path / "n8_sp"), str(tmp_path / "n8_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "n8_src")
    # Make one file > 256 KiB so multi-piece v2 piece_layers are REQUIRED for proof verification!
    (src / "big.txt").write_text("M" * 300_000, encoding="utf-8")

    async def _run() -> None:
        with FakeTracker() as tracker:
            async with FakeRelay() as relay:
                _, body, built = build_native_release(
                    sponsor,
                    src,
                    repo="n8-bep9",
                    license_spdx="MIT",
                    trackers=[tracker.announce_url],
                )
                bep9_body = {
                    **body,
                    "torrent_file": {"sha256": hashlib.sha256(built.raw).hexdigest(), "urls": []},
                }
                bep9_ev = build_manifest_event(sponsor, bep9_body)
                t0 = 1_700_000_000
                offer = build_bounty_offer(
                    sponsor,
                    manifest_dig=manifest_digest(bep9_body),
                    btmh=built.btmh,
                    revision=bep9_body["revision"],
                    repo=bep9_body["repo"],
                    manifest_event_id=bep9_ev.id,
                    chain_asset="polygon/usdc",
                    amount_per_epoch="5.00",
                    max_slots=2,
                    budget="20.00",
                    epoch_length_s=3600,
                    start_at=t0,
                    end_at=t0 + 7200,
                    settlement=_escrow_settlement(
                        sponsor, sponsor_home=sp_home, claim_deadline=t0 + 7200 + 14 * 86_400
                    ),
                )
                bid = json.loads(offer.content)["bounty_id"]

                seed_root = tmp_path / "n8_seed"
                (seed_root / built.name).mkdir(parents=True)
                for rel in built.file_sizes:
                    (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

                with LibtorrentEngine(
                    SessionConfig(
                        listen_interfaces="127.0.0.1:0",
                        allow_loopback_urls=True,
                        peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
                    )
                ) as seed_eng:
                    k = seed_eng.add_torrent(built.raw, seed_root, trackers=[tracker.announce_url])
                    await seed_eng.wait_complete(k, timeout=15.0)
                    acc = build_bounty_accept(
                        seeder,
                        bounty_id=bid,
                        sponsor_pubkey=sponsor.pubkey_hex,
                        btmh=built.btmh,
                        endpoint=f"127.0.0.1:{seed_eng.listen_port}",
                        payout_address=_SEEDER_ADDR,
                        chain_asset="polygon/usdc",
                    )
                    async with RelayPool([relay.url], allow_loopback=True) as pool:
                        await pool.publish(bep9_ev)
                        await pool.publish(offer)
                        await pool.publish(acc)

                    sp_paths = get_paths(sp_home)
                    sp_cfg = DaemonConfig(
                        paths=sp_paths,
                        proxy_port=0,
                        control_port=0,
                        bt_listen_interfaces="127.0.0.1:0",
                        hf_upstream="http://127.0.0.1:9",
                        allow_hf_fallback=False,
                        allow_loopback=True,
                        emit_notice=False,
                    )
                    async with Daemon(sp_cfg):
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    sp_home,
                                    "bounty",
                                    "verify",
                                    bid,
                                    "--epoch",
                                    "0",
                                    "--now",
                                    str(t0 + 10),
                                    "--issue-only",
                                    "--relay",
                                    relay.url,
                                    "--allow-loopback",
                                ],
                            )
                            == 0
                        )
                        capsys.readouterr()
                        with Store(get_paths(sd_home).db_path) as st_sd:
                            st_sd.upsert_manifest(bep9_ev, bep9_body, torrent_verified=True)
                            st_sd.put_torrent_blob(built.raw, built.btmh)
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    sd_home,
                                    "bounty",
                                    "serve",
                                    bid,
                                    "--data-dir",
                                    str(seed_root),
                                    "--now",
                                    str(t0 + 11),
                                    "--relay",
                                    relay.url,
                                    "--allow-loopback",
                                ],
                            )
                            == 0
                        )
                        capsys.readouterr()
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    sp_home,
                                    "bounty",
                                    "verify",
                                    bid,
                                    "--epoch",
                                    "0",
                                    "--now",
                                    str(t0 + 12),
                                    "--evaluate-only",
                                    "--relay",
                                    relay.url,
                                    "--allow-loopback",
                                ],
                            )
                            == 0
                        )
                        out = json.loads(capsys.readouterr().out)
                        assert len(out["vouchers"]) == 1

                bad_home = get_paths(tmp_path / "n8_bad")
                bad_home.ensure_dirs()
                bad_tor = [{**bep9_body["torrents"][0], "btih": "0" * 40}]
                bad_body = {**bep9_body, "torrents": bad_tor}
                bad_ev = build_manifest_event(sponsor, bad_body)
                bad_offer = json.loads(
                    build_bounty_offer(
                        sponsor,
                        manifest_dig=manifest_digest(bad_body),
                        btmh=built.btmh,
                        revision=bad_body["revision"],
                        repo=bad_body["repo"],
                        manifest_event_id=bad_ev.id,
                        chain_asset="polygon/usdc",
                        amount_per_epoch="5.00",
                        max_slots=2,
                        budget="20.00",
                        epoch_length_s=3600,
                        start_at=t0,
                        end_at=t0 + 7200,
                        settlement=_escrow_settlement(
                            sponsor, claim_deadline=t0 + 7200 + 14 * 86_400
                        ),
                    ).content
                )
                with Store(bad_home.db_path) as st_bad:
                    st_bad.upsert_manifest(bad_ev, bad_body, torrent_verified=False)
                    st_bad.put_torrent_blob(built.raw, built.btmh)
                    with pytest.raises(ManifestError):
                        await _load_manifest_and_meta(
                            st_bad, bad_offer, paths=bad_home, allow_loopback=True
                        )

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_n10_enrol_accepts_pirate_face_safe_subset_and_hashes_off_loop(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N10: D11 Pirate Face torrent with priority-0 unsafe file (is_finished=True, is_seeding=False) enrolls cleanly."""
    import hashlib

    from shardbee.bounty import build_bounty_offer, derive_peer_id, manifest_digest, probe_bt_block
    from shardbee.constants import MANIFEST_SCHEMA, PROFILE_PF_HYBRID
    from shardbee.manifest import build_manifest_event
    from shardbee.nostr import KeyPair
    from shardbee.publish import load_keypair
    from shardbee.torrent.profile import build_from, from_folder, parse_torrent

    home = str(tmp_path / "n10_home")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    p = get_paths(home)
    seeder, sponsor = load_keypair(p), KeyPair.generate()

    # Build a Pirate Face hybrid torrent containing BOTH safe files AND an unsafe pytorch_model.bin!
    full_src = tmp_path / "n10_pf_src"
    full_src.mkdir()
    (full_src / "config.json").write_text('{"model_type":"tiny"}\n', encoding="utf-8")
    (full_src / "README.md").write_text("# PF Model\n" * 20, encoding="utf-8")
    (full_src / "pytorch_model.bin").write_bytes(b"UNSAFE_PICKLE" * 5000)
    raw, btih, btmh = build_from(
        "tiny",
        from_folder(full_src, [["config.json"], ["README.md"], ["pytorch_model.bin"]]),
        [],
        plen=32768,
    )
    meta = parse_torrent(raw)
    commit = "c" * 40
    files_meta = []
    for rel, role in (("README.md", "doc"), ("config.json", "config")):
        data = (full_src / rel).read_bytes()
        tf = meta.file_by_path(rel)
        assert tf is not None
        files_meta.append(
            {
                "path": rel,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "pieces_root": tf.pieces_root.hex(),
                "role": role,
            }
        )
    body = {
        "schema": MANIFEST_SCHEMA,
        "repo": "org/tiny",
        "revision": commit,
        "files": files_meta,
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": PROFILE_PF_HYBRID,
                "role": "pf",
                "file_map": {"README.md": "README.md", "config.json": "config.json"},
            }
        ],
        "torrent_file": {"sha256": hashlib.sha256(raw).hexdigest(), "urls": []},
        "web_seeds": [],
        "trackers": [],
        "license": "MIT",
        "hf_origin": {"repo": "org/tiny", "commit": commit, "upstream_digest_alg": "sha256"},
        "ext": {},
    }
    ev_m = build_manifest_event(sponsor, body)
    t0 = int(time.time()) - 10
    offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=btmh,
        revision=commit,
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(sponsor, claim_deadline=t0 + 7200 + 14 * 86_400),
    )
    bid = json.loads(offer.content)["bounty_id"]
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(raw, btmh)
        st.upsert_bounty_event(offer, bid)

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=p,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(cfg) as d:
            # Place ONLY the safe files on disk (pytorch_model.bin MUST NOT exist — priority 0)!
            save_p = p.torrents_dir / btmh
            (save_p / meta.name).mkdir(parents=True, exist_ok=True)
            for rel in ("README.md", "config.json"):
                (save_p / meta.name / rel).write_bytes((full_src / rel).read_bytes())
            key, _, _ = await d.ensure_torrent(
                sponsor.pubkey_hex, "org/tiny", body, torrent_bytes=raw, save_path=save_p
            )
            await d.engine.wait_complete(key, timeout=15.0)
            st_t = d.engine.status(key)
            assert (
                st_t.is_finished is True
                and st_t.is_seeding is False
                and not (save_p / meta.name / "pytorch_model.bin").exists()
            )

            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid,
                        "--endpoint",
                        f"127.0.0.1:{d.engine.listen_port}",
                        "--payout-address",
                        _SEEDER_ADDR,
                    ],
                )
                == 0
            )
            out = json.loads(capsys.readouterr().out)
            assert out["pinned"] is True
            pr = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                expected_peer_id=derive_peer_id(seeder.pubkey_hex),
                timeout=3.0,
                allow_loopback=True,
            )
            assert pr.ok is True

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_n9_enrol_validates_before_mutating_and_expires_identity_and_pin(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """N9: bad Accept args never mutate daemon state; expiry restores random peer_id & prior pin state across runtime and restart."""
    from shardbee.bounty import (
        BountyEventError,
        build_bounty_offer,
        derive_peer_id,
        manifest_digest,
        probe_bt_block,
    )
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair
    from shardbee.publish import load_keypair
    from shardbee.torrent.profile import parse_torrent

    home = str(tmp_path / "n9_home")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    p, sponsor = get_paths(home), KeyPair.generate()
    seeder = load_keypair(p)
    src = _make_bert_dir(tmp_path / "n9_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="n9-m", license_spdx="MIT", plen=32768
    )
    meta = parse_torrent(built.raw)
    t0 = int(time.time())
    offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=2,
        start_at=t0 - 1,
        end_at=t0 + 2,
        settlement=_escrow_settlement(sponsor, claim_deadline=t0 + 2 + 14 * 86_400),
    )
    bid = json.loads(offer.content)["bounty_id"]
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer, bid)

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=p,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(cfg) as d:
            seed_root = p.torrents_dir / built.btmh
            (seed_root / built.name).mkdir(parents=True, exist_ok=True)
            for rel in built.file_sizes:
                (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())
            key, _, _ = await d.ensure_torrent(
                sponsor.pubkey_hex,
                "n9-m",
                body,
                torrent_bytes=built.raw,
                save_path=seed_root,
                pin=False,
            )
            await d.engine.wait_complete(key, timeout=15.0)
            pr0 = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                timeout=3.0,
                allow_loopback=True,
            )
            from shardbee.engine import default_peer_fingerprint

            lt_pfx = default_peer_fingerprint().encode("ascii")
            assert (
                pr0.ok
                and pr0.peer_id != derive_peer_id(seeder.pubkey_hex)
                and bytes.fromhex(pr0.peer_id).startswith(lt_pfx)
                and not bytes.fromhex(pr0.peer_id).startswith(b"-SB")
            )

            # 1. Invalid endpoint/address MUST fail before pinning or changing peer_id!
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid,
                        "--endpoint",
                        "not-an-ip",
                        "--payout-address",
                        "bad",
                    ],
                )
                == 1
            )
            with pytest.raises(BountyEventError):
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid,
                        "--endpoint",
                        "not-an-ip",
                        "--payout-address",
                        _SEEDER_ADDR,
                    ],
                )
            assert d.store.get_seeding_entry(key)["pinned"] == 0  # type: ignore[index]
            pr1 = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                timeout=3.0,
                allow_loopback=True,
            )
            assert (
                pr1.ok
                and bytes.fromhex(pr1.peer_id).startswith(lt_pfx)
                and pr1.peer_id != derive_peer_id(seeder.pubkey_hex)
            )

            # 2. Overlapping enrollments pin & activate bound peer_id; unpin happens only after the LAST term ends (N9/R2)!
            offer2 = build_bounty_offer(
                sponsor,
                manifest_dig=manifest_digest(body),
                btmh=built.btmh,
                revision=body["revision"],
                repo=body["repo"],
                manifest_event_id=ev_m.id,
                chain_asset="polygon/usdc",
                amount_per_epoch="5.00",
                max_slots=2,
                budget="30.00",
                epoch_length_s=2,
                start_at=t0 - 2,
                end_at=t0 + 3,
                settlement=_escrow_settlement(sponsor, claim_deadline=t0 + 3 + 14 * 86_400),
            )
            bid2 = json.loads(offer2.content)["bounty_id"]
            d.store.upsert_bounty_event(offer2, bid2)
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid,
                        "--endpoint",
                        f"127.0.0.1:{d.engine.listen_port}",
                        "--payout-address",
                        _SEEDER_ADDR,
                    ],
                )
                == 0
            )
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        home,
                        "bounty",
                        "enroll",
                        bid2,
                        "--endpoint",
                        f"127.0.0.1:{d.engine.listen_port}",
                        "--payout-address",
                        _SEEDER_ADDR,
                    ],
                )
                == 0
            )
            capsys.readouterr()
            assert d.store.get_seeding_entry(key)["pinned"] == 1  # type: ignore[index]
            pr2 = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                expected_peer_id=derive_peer_id(seeder.pubkey_hex),
                timeout=3.0,
                allow_loopback=True,
            )
            assert pr2.ok
            await asyncio.sleep(max(0.2, (t0 + 2) - time.time() + 0.2))
            assert d.store.get_seeding_entry(key)["pinned"] == 1  # type: ignore[index]
            await asyncio.sleep(max(0.2, (t0 + 3) - time.time() + 0.3))
            assert d.store.get_seeding_entry(key)["pinned"] == 0  # type: ignore[index]
            pr3 = await probe_bt_block(
                endpoint=f"127.0.0.1:{d.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                timeout=3.0,
                allow_loopback=True,
            )
            assert (
                pr3.ok
                and bytes.fromhex(pr3.peer_id).startswith(lt_pfx)
                and not bytes.fromhex(pr3.peer_id).startswith(b"-SB")
                and pr3.peer_id != derive_peer_id(seeder.pubkey_hex)
            )

        # 3. Restarting daemon with historical Accept in Store does NOT reactivate Nostr-derived peer_id!
        async with Daemon(cfg) as d2:
            pr4 = await probe_bt_block(
                endpoint=f"127.0.0.1:{d2.engine.listen_port}",
                meta=meta,
                manifest_body=body,
                file_path="config.json",
                block_index=0,
                timeout=3.0,
                allow_loopback=True,
            )
            assert (
                pr4.ok
                and bytes.fromhex(pr4.peer_id).startswith(lt_pfx)
                and not bytes.fromhex(pr4.peer_id).startswith(b"-SB")
                and pr4.peer_id != derive_peer_id(seeder.pubkey_hex)
            )

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_q6_slow_relay_and_multi_slot_dispatch_still_pass_on_time_seeders(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Q6: one slow relay delaying challenge ACK > deadline never makes an on-time seeder fail too_slow."""
    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_CHALLENGE, KIND_BOUNTY_VOUCHER
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair

    sp_home, sd_home = str(tmp_path / "q6_sp"), str(tmp_path / "q6_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "q6_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="q6-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "q6_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = int(time.time()) - 5
    offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=3,
        budget="30.00",
        epoch_length_s=3600,
        challenge_deadline_s=2,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 7200 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer.content)["bounty_id"]
    for hp in (get_paths(sp_home), get_paths(sd_home)):
        with Store(hp.db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer, bid)

    async def _run() -> None:
        with LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                allow_loopback_urls=True,
                peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
            )
        ) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            acc = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            # Slow relay delays challenge OK by 3.5s (> 2s deadline); fast relay delivers immediately!
            async with (
                FakeRelay() as fast_relay,
                FakeRelay(publish_delays={KIND_BOUNTY_CHALLENGE: 3.5}) as slow_relay,
            ):
                async with RelayPool([fast_relay.url, slow_relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer)
                    await pool.publish(acc)
                watch_task = asyncio.create_task(
                    asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--watch",
                            "--poll-interval",
                            "0.1",
                            "--max-seconds",
                            "4.0",
                            "--relay",
                            fast_relay.url,
                            "--allow-loopback",
                        ],
                    )
                )
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--wait-s",
                            "2.0",
                            "--jitter-s",
                            "0",
                            "--relay",
                            fast_relay.url,
                            "--relay",
                            slow_relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert await watch_task == 0
                with Store(get_paths(sp_home).db_path) as st:
                    vs = [
                        json.loads(e.content)
                        for e in st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER)
                        if json.loads(e.content)["through_epoch"] == 0
                    ]
                    assert len(vs) == 1 and vs[0]["seeder_pubkey"] == seeder.pubkey_hex

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_q8_rejected_challenge_delivery_never_fails_seeder_and_retries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Q8: relay rejecting challenge leaves epoch open (zero verdict/voucher); later delivery passes cleanly."""
    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_CHALLENGE, KIND_BOUNTY_VOUCHER
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair

    sp_home, sd_home = str(tmp_path / "q8_sp"), str(tmp_path / "q8_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "q8_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="q8-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "q8_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = 1_700_000_000
    offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 7200 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer.content)["bounty_id"]
    for hp in (get_paths(sp_home), get_paths(sd_home)):
        with Store(hp.db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer, bid)

    async def _run() -> None:
        with LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                allow_loopback_urls=True,
                peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
            )
        ) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            acc = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            async with FakeRelay(reject_kinds={KIND_BOUNTY_CHALLENGE}) as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer)
                    await pool.publish(acc)
                # 1. Relay rejects challenge -> ZERO failure attestation emitted!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 10),
                            "--wait-s",
                            "0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                out1 = json.loads(capsys.readouterr().out)
                assert out1["vouchers"] == []
                with Store(get_paths(sp_home).db_path) as st:
                    assert st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER) == []
                with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                    assert led.list_escrow_verdicts(bid) == []

                # 2. Relay recovers -> retry issues delivered challenge -> seeder answers -> PASSES epoch 0!
                relay.reject_kinds.clear()
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 20),
                            "--issue-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert len(json.loads(capsys.readouterr().out)["challenges_issued"]) == 1
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--now",
                            str(t0 + 21),
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                capsys.readouterr()
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 22),
                            "--evaluate-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                out2 = json.loads(capsys.readouterr().out)
                assert (
                    len(out2["vouchers"]) == 1
                    and out2["vouchers"][0]["seeder_pubkey"] == seeder.pubkey_hex
                )

    asyncio.run(_run())


@pytest.mark.timeout(30)
def test_s8_rx_relay_stays_alive_for_new_challenges_and_requests_created_runs_settlement_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """S8: _rx_escrow_relay never exits early when a prior slot is already answered."""
    from shardbee.bounty import (
        build_bounty_accept,
        build_bounty_offer,
        manifest_digest,
    )
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_CHALLENGE, KIND_BOUNTY_VOUCHER
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair

    sp_home, sd1_home, sd2_home = (str(tmp_path / n) for n in ("s8_sp", "s8_sd1", "s8_sd2"))
    for h in (sp_home, sd1_home, sd2_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor = load_keypair(get_paths(sp_home))
    s1 = load_keypair(get_paths(sd1_home))
    s2 = load_keypair(get_paths(sd2_home))
    src = _make_bert_dir(tmp_path / "s8_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="s8-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "s8_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = int(time.time()) - 5
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=3,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 7200 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    for h in (sp_home, sd1_home, sd2_home):
        with Store(get_paths(h).db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        with (
            LibtorrentEngine(
                SessionConfig(
                    listen_interfaces="127.0.0.1:0",
                    allow_loopback_urls=True,
                    peer_fingerprint=peer_fingerprint_for(s1.pubkey_hex),
                )
            ) as eng1,
            LibtorrentEngine(
                SessionConfig(
                    listen_interfaces="[::1]:0",
                    allow_loopback_urls=True,
                    peer_fingerprint=peer_fingerprint_for(s2.pubkey_hex),
                )
            ) as eng2,
        ):
            k1 = eng1.add_torrent(built.raw, seed_root)
            k2 = eng2.add_torrent(built.raw, seed_root)
            await eng1.wait_complete(k1, timeout=15.0)
            await eng2.wait_complete(k2, timeout=15.0)
            acc1 = build_bounty_accept(
                s1,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng1.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            acc2 = build_bounty_accept(
                s2,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"[::1]:{eng2.listen_port}",
                payout_address="0x2222222222222222222222222222222222222222",
                chain_asset="polygon/usdc",
            )
            # 0.35s challenge publish delay lets _rx_relay tick while Slot 2's challenge is in flight!
            async with FakeRelay(publish_delays={KIND_BOUNTY_CHALLENGE: 0.35}) as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev)
                    await pool.publish(acc1)
                # 1. Issue & answer Slot 1 first (Slot 1 response is already answered before Slot 2 enrolls!)
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--issue-only",
                            "--jitter-s",
                            "0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                capsys.readouterr()
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd1_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                capsys.readouterr()

                # 2. Now Slot 2 enrolls and runs serve --watch; sponsor runs verify -> BOTH slots MUST pass!
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(acc2)
                watch2 = asyncio.create_task(
                    asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd2_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--watch",
                            "--poll-interval",
                            "0.1",
                            "--max-seconds",
                            "3.5",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                )
                await asyncio.sleep(0.15)
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--wait-s",
                            "3.0",
                            "--jitter-s",
                            "0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert await watch2 == 0
                with Store(get_paths(sp_home).db_path) as st:
                    vs = {
                        json.loads(e.content)["seeder_pubkey"]: json.loads(e.content)
                        for e in st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER)
                    }
                    assert s1.pubkey_hex in vs and s2.pubkey_hex in vs

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_s3_receipt_time_recorded_at_event_frame_arrival(tmp_path: Path) -> None:
    """S3: event first_seen_at is captured when the EVENT frame arrives, not after a delayed EOSE."""
    from shardbee.bounty import (
        build_bounty_accept,
        build_bounty_offer,
        manifest_digest,
    )
    from shardbee.cli import _sync_bounty
    from shardbee.constants import KIND_BOUNTY_ACCEPT
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair, RelayPool

    sponsor, seeder = KeyPair.generate(), KeyPair.generate()
    src = _make_bert_dir(tmp_path / "s3_src")
    _, body, built = build_native_release(sponsor, src, repo="s3-m", license_spdx="MIT", plen=32768)
    t0 = int(time.time())
    offer = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="10.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
    )
    bid = json.loads(offer.content)["bounty_id"]
    acc = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_SEEDER_ADDR,
        chain_asset="polygon/usdc",
    )

    async def _run() -> None:
        async with FakeRelay(eose_delay=0.9) as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(acc)
            with Store(tmp_path / "s3.sqlite3") as st:
                t_start = time.time()
                added = await _sync_bounty(
                    st, [relay.url], [KIND_BOUNTY_ACCEPT], bounty_id=bid, allow_loopback=True
                )
                t_end = time.time()
                assert len(added) == 1
                seen_at = st.get_event_first_seen(acc.id)
                assert seen_at is not None
                # EVENT arrived immediately near t_start, while EOSE returned >=0.9s later near t_end!
                assert t_end - t_start >= 0.85
                assert seen_at < t_end - 0.5

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_s4_crash_before_dispatch_challenge_never_evaluated_and_retries(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """S4: a locally persisted challenge without positive relay ACK evidence is never evaluated and retries cleanly."""
    from shardbee.bounty import (
        BountyCoordinator,
        build_bounty_accept,
        build_bounty_offer,
        manifest_digest,
    )
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_VOUCHER
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair
    from shardbee.torrent.profile import parse_torrent

    sp_home, sd_home = str(tmp_path / "s4_sp"), str(tmp_path / "s4_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "s4_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="s4-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "s4_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = 1_700_000_000
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=5,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 7200 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]

    async def _run() -> None:
        with LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                allow_loopback_urls=True,
                peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
            )
        ) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            acc = build_bounty_accept(
                seeder,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            # Simulate crash right after persisting challenge locally (NO delivery record & zero challenges on relay)!
            coord = BountyCoordinator(
                sponsor,
                offer_ev,
                meta=parse_torrent(built.raw),
                manifest_body=body,
                allow_loopback=True,
            )
            coord.enrol_seeder(acc, epoch=0)
            crashed_ch = coord.issue_challenge(seeder.pubkey_hex, epoch=0, now=t0 + 10)
            for h in (sp_home, sd_home):
                with Store(get_paths(h).db_path) as st:
                    st.upsert_manifest(ev_m, body, torrent_verified=True)
                    st.put_torrent_blob(built.raw, built.btmh)
                    st.upsert_bounty_event(offer_ev, bid)
            with Store(get_paths(sp_home).db_path) as st:
                st.upsert_bounty_event(acc, bid)
                st.upsert_bounty_event(crashed_ch, bid)  # NO delivery row!

            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev)
                    await pool.publish(acc)

                # 1. Restart + evaluate-only MUST NOT evaluate crashed_ch (no positive delivery evidence)!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 20),
                            "--evaluate-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                assert json.loads(capsys.readouterr().out)["vouchers"] == []
                with Store(get_paths(sp_home).db_path) as st:
                    assert st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER) == []
                with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                    assert led.list_escrow_verdicts(bid) == []

                # 2. Retry dispatch in the same eligible epoch issues a delivered challenge -> honest seeder passes!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 25),
                            "--issue-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                iss = json.loads(capsys.readouterr().out)["challenges_issued"]
                assert len(iss) == 1 and iss[0] != crashed_ch.id
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sd_home,
                            "bounty",
                            "serve",
                            bid,
                            "--data-dir",
                            str(seed_root),
                            "--now",
                            str(t0 + 26),
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                capsys.readouterr()
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--now",
                            str(t0 + 27),
                            "--evaluate-only",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                vs = json.loads(capsys.readouterr().out)["vouchers"]
                assert len(vs) == 1 and vs[0]["seeder_pubkey"] == seeder.pubkey_hex

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_s5_seeder_with_hung_relay_still_passes_on_fast_relay(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """S5: one hung TCP relay in seeder's relay list never delays response past deadline on the healthy relay."""
    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.constants import KIND_BOUNTY_VOUCHER
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair

    sp_home, sd_home = str(tmp_path / "s5_sp"), str(tmp_path / "s5_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "s5_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="s5-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "s5_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = int(time.time()) - 5
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=3,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 7200 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    for h in (sp_home, sd_home):
        with Store(get_paths(h).db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        # Blackhole TCP server that accepts connections and never replies!
        stop_hang = asyncio.Event()

        async def _hang(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                await stop_hang.wait()
            finally:
                w.close()

        hung_srv = await asyncio.start_server(_hang, "127.0.0.1", 0)
        hung_url = f"ws://127.0.0.1:{hung_srv.sockets[0].getsockname()[1]}"
        async with hung_srv, FakeRelay() as fast_relay:
            try:
                with LibtorrentEngine(
                    SessionConfig(
                        listen_interfaces="127.0.0.1:0",
                        allow_loopback_urls=True,
                        peer_fingerprint=peer_fingerprint_for(seeder.pubkey_hex),
                    )
                ) as eng:
                    k = eng.add_torrent(built.raw, seed_root)
                    await eng.wait_complete(k, timeout=15.0)
                    acc = build_bounty_accept(
                        seeder,
                        bounty_id=bid,
                        sponsor_pubkey=sponsor.pubkey_hex,
                        btmh=built.btmh,
                        endpoint=f"127.0.0.1:{eng.listen_port}",
                        payout_address=_SEEDER_ADDR,
                        chain_asset="polygon/usdc",
                    )
                    async with RelayPool([fast_relay.url], allow_loopback=True) as pool:
                        await pool.publish(offer_ev)
                        await pool.publish(acc)

                    watch_t = asyncio.create_task(
                        asyncio.to_thread(
                            cli_main,
                            [
                                "--home",
                                sd_home,
                                "bounty",
                                "serve",
                                bid,
                                "--data-dir",
                                str(seed_root),
                                "--watch",
                                "--poll-interval",
                                "0.1",
                                "--max-seconds",
                                "7.0",
                                "--relay",
                                hung_url,
                                "--relay",
                                fast_relay.url,
                                "--allow-loopback",
                            ],
                        )
                    )
                    await asyncio.sleep(0.2)
                    assert (
                        await asyncio.to_thread(
                            cli_main,
                            [
                                "--home",
                                sp_home,
                                "bounty",
                                "verify",
                                bid,
                                "--epoch",
                                "0",
                                "--wait-s",
                                "3.0",
                                "--jitter-s",
                                "0",
                                "--relay",
                                hung_url,
                                "--relay",
                                fast_relay.url,
                                "--allow-loopback",
                            ],
                        )
                        == 0
                    )
                    assert await watch_t == 0
                    with Store(get_paths(sp_home).db_path) as st:
                        vs = [
                            json.loads(e.content)
                            for e in st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER)
                        ]
                        assert len(vs) == 1 and vs[0]["seeder_pubkey"] == seeder.pubkey_hex
            finally:
                stop_hang.set()

    asyncio.run(_run())


def test_s7_torrent_mirror_manifest_update_does_not_break_active_bounty(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """S7: updating torrent_file.urls in a newer replaceable manifest does not break an active bounty."""
    from shardbee.index import Index
    from shardbee.manifest import build_manifest_event, build_native_release
    from shardbee.publish import load_keypair

    home = str(tmp_path / "s7_home")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    p = get_paths(home)
    sponsor = load_keypair(p)
    src = _make_bert_dir(tmp_path / "s7_src")
    t0 = 1_700_000_000
    ev_m1, body1, built = build_native_release(
        sponsor, src, repo="s7-m", license_spdx="MIT", plen=32768, created_at=t0
    )
    with Store(p.db_path) as st:
        Index(st).ingest_manifest(ev_m1, torrent_bytes=built.raw, enforce_profile_plen=False)
        st.put_torrent_blob(built.raw, built.btmh)

    assert (
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "create",
                f"{sponsor.npub}/s7-m",
                "--self-managed",
                "--revision",
                body1["revision"],
                "--amount",
                "5.00",
                "--budget",
                "10.00",
                "--max-slots",
                "1",
                "--duration-epochs",
                "2",
                "--sponsor-address",
                _SPONSOR_EVM,
                "--start-at",
                str(t0),
                "--allow-loopback",
            ]
        )
        == 0
    )
    bid = json.loads(capsys.readouterr().out)["bounty_id"]

    # Publisher later ingests a valid replacement manifest updating ONLY torrent_file.urls!
    body2 = {
        **body1,
        "torrent_file": {**body1["torrent_file"], "urls": ["https://mirror2.example/m.torrent"]},
    }
    ev_m2 = build_manifest_event(sponsor, body2, created_at=t0 + 60)
    with Store(p.db_path) as st:
        Index(st).ingest_manifest(ev_m2, torrent_bytes=built.raw, enforce_profile_plen=False)

    # Active bounty verification MUST still succeed using the snapshotted manifest digest!
    assert (
        cli_main(
            [
                "--home",
                home,
                "bounty",
                "verify",
                bid,
                "--epoch",
                "0",
                "--now",
                str(t0 + 100),
                "--evaluate-only",
                "--allow-loopback",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["bounty_id"] == bid


@pytest.mark.timeout(20)
def test_t1_restart_after_missed_deadline_leaves_epoch_without_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """T1: restarting verify after a reused challenge's deadline passed unwatched leaves no verdict."""
    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.probe import ProbeResult

    async def _ok_reach(**kw):
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr("shardbee.cli.probe_bt_reachable", _ok_reach)
    from shardbee.constants import KIND_BOUNTY_VOUCHER
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair

    sp_home, sd_home = str(tmp_path / "t1_sp"), str(tmp_path / "t1_sd")
    for h in (sp_home, sd_home):
        assert cli_main(["--home", h, "keygen"]) == 0
        capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "t1_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="t1-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "t1_seed"
    (seed_root / built.name).mkdir(parents=True)
    for rel in built.file_sizes:
        (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())

    t0 = int(time.time()) - 5
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        challenge_deadline_s=1,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 7200 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    acc = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_SEEDER_ADDR,
        chain_asset="polygon/usdc",
    )
    for h in (sp_home, sd_home):
        with Store(get_paths(h).db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(offer_ev)
                await pool.publish(acc)
            # Sponsor issues challenge (deadline=1s) and "crashes" (exits before waiting); seeder answers on time!
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sp_home,
                        "bounty",
                        "verify",
                        bid,
                        "--epoch",
                        "0",
                        "--issue-only",
                        "--jitter-s",
                        "0",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            capsys.readouterr()
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sd_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(seed_root),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            capsys.readouterr()
            # Deadline passes while sponsor is offline; sponsor restarts verify -> MUST leave epoch unattested!
            await asyncio.sleep(1.3)
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sp_home,
                        "bounty",
                        "verify",
                        bid,
                        "--epoch",
                        "0",
                        "--jitter-s",
                        "0",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            out = json.loads(capsys.readouterr().out)
            assert out["vouchers"] == []
            # U7: --evaluate-only MUST also skip an unwatched expired challenge...
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sp_home,
                        "bounty",
                        "verify",
                        bid,
                        "--epoch",
                        "0",
                        "--evaluate-only",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            assert json.loads(capsys.readouterr().out)["vouchers"] == []
            with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                assert led.list_escrow_verdicts(bid) == []
            with Store(get_paths(sp_home).db_path) as st:
                assert st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER) == []
                # ...but once a durably recorded on-time first_seen_at exists, --evaluate-only DOES evaluate it!
                resps_s = st.list_bounty_events(bounty_id=bid, kind=33009)
                chs_s = st.list_bounty_events(bounty_id=bid, kind=33008)
                assert len(resps_s) == 1 and len(chs_s) == 1
                dl = json.loads(chs_s[0].content)["deadline_at"]
                st.upsert_bounty_event(resps_s[0], bid, seen_at=float(dl) - 0.1)
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sp_home,
                        "bounty",
                        "verify",
                        bid,
                        "--epoch",
                        "0",
                        "--evaluate-only",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            _out_ev = json.loads(capsys.readouterr().out)
            with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                assert len(led.list_escrow_verdicts(bid)) == 1

    asyncio.run(_run())


@pytest.mark.timeout(25)
def test_t3_create_and_enrol_report_pending_publication_and_retry_same_event(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """T3: rejected relay on bounty enroll reports pending_publication (exit 1); bounty publish retries the exact saved signed Accept event."""
    from shardbee.bounty import build_bounty_offer, manifest_digest
    from shardbee.constants import KIND_BOUNTY_ACCEPT
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair
    from shardbee.publish import load_keypair

    home = str(tmp_path / "t3_home")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    p, sponsor = get_paths(home), KeyPair.generate()
    _seeder = load_keypair(p)
    src = _make_bert_dir(tmp_path / "t3_src")
    t0 = int(time.time()) - 10
    ev_m, body, built = build_native_release(
        sponsor, src, repo="t3-m", license_spdx="MIT", plen=32768, created_at=t0
    )
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        repo=body["repo"],
        manifest_event_id=ev_m.id,
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=3600,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(sponsor, claim_deadline=t0 + 7200 + 14 * 86_400),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    with Store(p.db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        cfg = DaemonConfig(
            paths=p,
            proxy_port=0,
            control_port=0,
            bt_listen_interfaces="127.0.0.1:0",
            hf_upstream="http://127.0.0.1:9",
            allow_hf_fallback=False,
            allow_loopback=True,
            enforce_profile_plen=False,
            emit_notice=False,
        )
        async with Daemon(cfg) as d, FakeRelay(reject_kinds={KIND_BOUNTY_ACCEPT}) as relay:
            seed_root = p.torrents_dir / built.btmh
            (seed_root / built.name).mkdir(parents=True, exist_ok=True)
            for rel in built.file_sizes:
                (seed_root / built.name / rel).write_bytes((src / rel).read_bytes())
            key, _, _ = await d.ensure_torrent(
                sponsor.pubkey_hex,
                "t3-m",
                body,
                torrent_bytes=built.raw,
                save_path=seed_root,
                pin=False,
            )
            await d.engine.wait_complete(key, timeout=15.0)
            rc = await asyncio.to_thread(
                cli_main,
                [
                    "--home",
                    home,
                    "bounty",
                    "enroll",
                    bid,
                    "--endpoint",
                    f"127.0.0.1:{d.engine.listen_port}",
                    "--payout-address",
                    _SEEDER_ADDR,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            captured = capsys.readouterr()
            out = json.loads(captured.out)
            assert rc == 1 and out["publication_status"] == "pending_publication"
            assert "bounty publish" in captured.err
            ev_id = out["event_id"]
            assert relay.all_events() == []

            # Unblock relay and retry publishing the EXACT SAME saved signed Accept event!
            relay.reject_kinds.clear()
            rc2 = await asyncio.to_thread(
                cli_main,
                [
                    "--home",
                    home,
                    "bounty",
                    "publish",
                    bid,
                    "--relay",
                    relay.url,
                    "--allow-loopback",
                ],
            )
            out2 = json.loads(capsys.readouterr().out)
            assert rc2 == 0 and out2["published"] == [ev_id] and out2["pending"] == []
            assert [e.id for e in relay.all_events()] == [ev_id]

    asyncio.run(_run())


def test_u3_duplicate_event_id_preserves_earliest_first_seen_at(tmp_path: Path) -> None:
    """U3: when two relays deliver the identical response event out of order, Store preserves MIN(first_seen_at)."""
    from shardbee.bounty import build_response, derive_peer_id
    from shardbee.nostr import KeyPair

    seeder = KeyPair.generate()
    resp = build_response(
        seeder,
        bounty_id="b-u3",
        sponsor_pubkey="b" * 64,
        epoch=0,
        nonce="0" * 64,
        responded_at=1_700_000_010,
        challenge_event_id="a" * 64,
        challenge_id="c" * 32,
        proofs=[
            {
                "file_path": "a.bin",
                "piece_index": 0,
                "block_index": 0,
                "block_b64": "AA==",
                "siblings": [],
            }
        ],
        peer_id=derive_peer_id(seeder.pubkey_hex),
        created_at=1_700_000_010,
    )
    with Store(tmp_path / "u3.sqlite3") as st:
        assert st.upsert_bounty_event(resp, "b-u3", seen_at=1_700_000_105.0) is True
        assert st.get_event_first_seen(resp.id) == 1_700_000_105.0
        # Earlier arrival from faster relay arrives second at Store -> must lower first_seen_at to 100.0!
        assert st.upsert_bounty_event(resp, "b-u3", seen_at=1_700_000_100.0) is False
        assert st.get_event_first_seen(resp.id) == 1_700_000_100.0
        # Later arrival afterwards must NOT raise first_seen_at!
        assert st.upsert_bounty_event(resp, "b-u3", seen_at=1_700_000_120.0) is False
        assert st.get_event_first_seen(resp.id) == 1_700_000_100.0


@pytest.mark.timeout(25)
def test_u4_outstanding_challenge_watched_during_jitter_for_new_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """U4: receiver starts BEFORE jitter when an earlier challenge is outstanding, so its on-time response passes."""
    import shutil

    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.probe import ProbeResult

    async def _ok_reach(**kw):
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr("shardbee.cli.probe_bt_reachable", _ok_reach)
    from shardbee.bounty.events import peer_fingerprint_for
    from shardbee.engine import LibtorrentEngine, SessionConfig
    from shardbee.manifest import build_native_release
    from shardbee.nostr import RelayPool
    from shardbee.publish import load_keypair

    sp_home, sd1_home, sd2_home = (str(tmp_path / n) for n in ("u4_sp", "u4_sd1", "u4_sd2"))
    for h in (sp_home, sd1_home, sd2_home):
        assert cli_main(["--home", h, "keygen"]) == 0
    capsys.readouterr()
    sponsor = load_keypair(get_paths(sp_home))
    sd1, sd2 = load_keypair(get_paths(sd1_home)), load_keypair(get_paths(sd2_home))
    src = _make_bert_dir(tmp_path / "u4_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="u4-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "u4_seed"
    seed_root.mkdir()
    shutil.copytree(src, seed_root / built.name)
    t0 = int(time.time()) - 5
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=2,
        budget="20.00",
        epoch_length_s=300,
        challenge_deadline_s=2,
        start_at=t0,
        end_at=t0 + 600,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 600 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    for h in (sp_home, sd1_home):
        with Store(get_paths(h).db_path) as st:
            st.upsert_manifest(ev_m, body, torrent_verified=True)
            st.put_torrent_blob(built.raw, built.btmh)
            st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        with LibtorrentEngine(
            SessionConfig(
                listen_interfaces="127.0.0.1:0",
                allow_loopback_urls=True,
                peer_fingerprint=peer_fingerprint_for(sd1.pubkey_hex),
            )
        ) as eng:
            k = eng.add_torrent(built.raw, seed_root)
            await eng.wait_complete(k, timeout=15.0)
            acc1 = build_bounty_accept(
                sd1,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint=f"127.0.0.1:{eng.listen_port}",
                payout_address=_SEEDER_ADDR,
                chain_asset="polygon/usdc",
            )
            acc2 = build_bounty_accept(
                sd2,
                bounty_id=bid,
                sponsor_pubkey=sponsor.pubkey_hex,
                btmh=built.btmh,
                endpoint="127.0.1.1:6881",
                payout_address="0x2222222222222222222222222222222222222222",
                chain_asset="polygon/usdc",
            )
            async with FakeRelay() as relay:
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(offer_ev)
                    await pool.publish(acc1)
                # 1. Sponsor issues challenge to seeder 1 (deadline=2s) via --issue-only.
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--issue-only",
                            "--jitter-s",
                            "0",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                capsys.readouterr()
                # 2. Seeder 2 enrolls now (needs a NEW challenge); force jitter = 2.5s (> seeder 1's 2s deadline!).
                async with RelayPool([relay.url], allow_loopback=True) as pool:
                    await pool.publish(acc2)
                monkeypatch.setattr("shardbee.cli.random.uniform", lambda _a, b: b)

                async def _serve_sd1() -> None:
                    await asyncio.sleep(0.3)
                    assert (
                        await asyncio.to_thread(
                            cli_main,
                            [
                                "--home",
                                sd1_home,
                                "bounty",
                                "serve",
                                bid,
                                "--data-dir",
                                str(seed_root),
                                "--relay",
                                relay.url,
                                "--allow-loopback",
                            ],
                        )
                        == 0
                    )

                serve_t = asyncio.create_task(_serve_sd1())
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            sp_home,
                            "bounty",
                            "verify",
                            bid,
                            "--epoch",
                            "0",
                            "--jitter-s",
                            "2.5",
                            "--wait-s",
                            "0.5",
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                await serve_t
                capsys.readouterr()
                from shardbee.bounty import verify_bounty_voucher
                from shardbee.constants import KIND_BOUNTY_VOUCHER

                off_d = json.loads(offer_ev.content)
                with Store(get_paths(sp_home).db_path) as st:
                    vs = [
                        verify_bounty_voucher(e, offer=off_d, sponsor_pubkey=sponsor.pubkey_hex)
                        for e in st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER)
                    ]
                by_pk = {v["seeder_pubkey"]: v for v in vs}
                assert sd1.pubkey_hex in by_pk

    asyncio.run(_run())


@pytest.mark.timeout(15)
def test_u5_jitter_is_capped_to_remaining_epoch_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """U5: oversized --jitter-s near epoch end is capped so verify never sleeps past epoch_end and skips the epoch."""
    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.bounty.probe import ProbeResult

    async def _ok_reach(**kw):
        return ProbeResult(True, kw["expected_peer_id"], b"", 0.01, "ok")

    monkeypatch.setattr("shardbee.cli.probe_bt_reachable", _ok_reach)
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair, RelayPool
    from shardbee.publish import load_keypair

    sp_home = str(tmp_path / "u5_sp")
    assert cli_main(["--home", sp_home, "keygen"]) == 0
    capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), KeyPair.generate()
    src = _make_bert_dir(tmp_path / "u5_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="u5-m", license_spdx="MIT", plen=32768
    )
    # Epoch 0 has only ~2.5s left; challenge_deadline_s=2 + dispatch margin=1.0 -> max_jitter=0!
    t0 = int(time.time()) - 57
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=1,
        budget="10.00",
        epoch_length_s=60,
        challenge_deadline_s=2,
        start_at=t0,
        end_at=t0 + 120,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 120 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    acc = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_SEEDER_ADDR,
        chain_asset="polygon/usdc",
    )
    with Store(get_paths(sp_home).db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer_ev, bid)

    # Force random.uniform to pick the upper bound so uncapped --jitter-s 3000 would hang/skip!
    monkeypatch.setattr("shardbee.cli.random.uniform", lambda _a, b: b)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(offer_ev)
                await pool.publish(acc)
            t_start = time.monotonic()
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sp_home,
                        "bounty",
                        "verify",
                        bid,
                        "--epoch",
                        "0",
                        "--issue-only",
                        "--jitter-s",
                        "3000",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            elapsed = time.monotonic() - t_start
            out = json.loads(capsys.readouterr().out)
            assert elapsed < 3.0 and len(out["challenges_issued"]) == 1

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_u6_seeder_serve_tolerates_30s_clock_skew_ahead(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """U6: bounty serve answers when seeder clock is +15s past deadline_at (within ±30s skew) and discards at +45s."""
    import shutil

    from shardbee.bounty import (
        build_bounty_offer,
        build_challenge,
        manifest_digest,
        pick_challenge_blocks,
    )
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair, RelayPool
    from shardbee.publish import load_keypair

    sd_home = str(tmp_path / "u6_sd")
    assert cli_main(["--home", sd_home, "keygen"]) == 0
    capsys.readouterr()
    sponsor, seeder = KeyPair.generate(), load_keypair(get_paths(sd_home))
    src = _make_bert_dir(tmp_path / "u6_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="u6-m", license_spdx="MIT", plen=32768
    )
    seed_root = tmp_path / "u6_seed"
    seed_root.mkdir()
    shutil.copytree(src, seed_root / built.name)
    t0 = 1_700_000_000
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=1,
        budget="10.00",
        epoch_length_s=3600,
        challenge_deadline_s=5,
        k_blocks=2,
        start_at=t0,
        end_at=t0 + 7200,
        settlement=_escrow_settlement(sponsor, claim_deadline=t0 + 7200 + 14 * 86_400),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    from shardbee.torrent.profile import parse_torrent

    meta = parse_torrent(built.raw)
    from shardbee.bounty import build_bounty_accept

    acc_ev = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_SEEDER_ADDR,
        chain_asset="polygon/usdc",
    )
    ch_ev = build_challenge(
        sponsor,
        bounty_id=bid,
        epoch=0,
        seeder_pubkey=seeder.pubkey_hex,
        btmh=built.btmh,
        challenge_id="1" * 32,
        nonce="2" * 64,
        picks=pick_challenge_blocks(meta, body, nonce="2" * 64, k=2),
        issued_at=t0 + 10,
        deadline_at=t0 + 15,
    )
    with Store(get_paths(sd_home).db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer_ev, bid)
        st.upsert_bounty_event(acc_ev, bid)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(offer_ev)
                await pool.publish(acc_ev)
                await pool.publish(ch_ev)
            # Clock +45s past deadline_at (outside ±30s skew) -> discarded.
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sd_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(seed_root),
                        "--now",
                        str(t0 + 15 + 45),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            assert json.loads(capsys.readouterr().out)["answered"] == []
            # Clock +15s past deadline_at (within ±30s skew) -> answered cleanly!
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sd_home,
                        "bounty",
                        "serve",
                        bid,
                        "--data-dir",
                        str(seed_root),
                        "--now",
                        str(t0 + 15 + 15),
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            assert len(json.loads(capsys.readouterr().out)["answered"]) == 1

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_x7_evaluate_only_before_deadline_leaves_challenge_pending(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """X7 / codex #5: --evaluate-only before deadline with no response yet leaves challenge pending (no premature fail verdict)."""
    from shardbee.bounty import build_bounty_accept, build_bounty_offer, manifest_digest
    from shardbee.constants import KIND_BOUNTY_VOUCHER
    from shardbee.manifest import build_native_release
    from shardbee.nostr import KeyPair, RelayPool
    from shardbee.publish import load_keypair

    sp_home = str(tmp_path / "x7_sp")
    assert cli_main(["--home", sp_home, "keygen"]) == 0
    capsys.readouterr()
    sponsor, seeder = load_keypair(get_paths(sp_home)), KeyPair.generate()
    src = _make_bert_dir(tmp_path / "x7_src")
    ev_m, body, built = build_native_release(
        sponsor, src, repo="x7-m", license_spdx="MIT", plen=32768
    )
    t0 = int(time.time()) - 5
    offer_ev = build_bounty_offer(
        sponsor,
        manifest_dig=manifest_digest(body),
        btmh=built.btmh,
        revision=body["revision"],
        chain_asset="polygon/usdc",
        amount_per_epoch="5.00",
        max_slots=1,
        budget="10.00",
        epoch_length_s=300,
        challenge_deadline_s=15,
        start_at=t0,
        end_at=t0 + 600,
        settlement=_escrow_settlement(
            sponsor, claim_deadline=t0 + 600 + 14 * 86_400, sponsor_home=sp_home
        ),
    )
    bid = json.loads(offer_ev.content)["bounty_id"]
    acc = build_bounty_accept(
        seeder,
        bounty_id=bid,
        sponsor_pubkey=sponsor.pubkey_hex,
        btmh=built.btmh,
        endpoint="127.0.0.1:6881",
        payout_address=_SEEDER_ADDR,
        chain_asset="polygon/usdc",
    )
    with Store(get_paths(sp_home).db_path) as st:
        st.upsert_manifest(ev_m, body, torrent_verified=True)
        st.put_torrent_blob(built.raw, built.btmh)
        st.upsert_bounty_event(offer_ev, bid)

    async def _run() -> None:
        async with FakeRelay() as relay:
            async with RelayPool([relay.url], allow_loopback=True) as pool:
                await pool.publish(offer_ev)
                await pool.publish(acc)
            # Issue challenge with 15s deadline, then immediately run --evaluate-only -> MUST emit 0 attestations!
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sp_home,
                        "bounty",
                        "verify",
                        bid,
                        "--epoch",
                        "0",
                        "--issue-only",
                        "--jitter-s",
                        "0",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            capsys.readouterr()
            assert (
                await asyncio.to_thread(
                    cli_main,
                    [
                        "--home",
                        sp_home,
                        "bounty",
                        "verify",
                        bid,
                        "--epoch",
                        "0",
                        "--evaluate-only",
                        "--relay",
                        relay.url,
                        "--allow-loopback",
                    ],
                )
                == 0
            )
            out = json.loads(capsys.readouterr().out)
            assert out["vouchers"] == []
            with Store(get_paths(sp_home).db_path) as st:
                assert st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER) == []
            with PaymentLedger(get_paths(sp_home).ledger_path) as led:
                assert led.list_escrow_verdicts(bid) == []

    asyncio.run(_run())
