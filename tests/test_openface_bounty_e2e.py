"""M4 Step 8 test: full escrow bounty e2e over a caution_pickle OpenFace swarm."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

from shardbee.bounty import (
    derive_peer_id,
    fetch_v2_piece_layers,
    probe_bt_block,
    verify_bounty_voucher,
    verify_challenge,
)
from shardbee.bridge import import_hf
from shardbee.cli import main as cli_main
from shardbee.constants import (
    KIND_BOUNTY_CHALLENGE,
    KIND_BOUNTY_OFFER,
    KIND_BOUNTY_VOUCHER,
    PROFILE_OF_CANONICAL,
    get_paths,
)
from shardbee.daemon import Daemon, DaemonConfig
from shardbee.engine import LibtorrentEngine, SessionConfig
from shardbee.nostr.relay import RelayPool
from shardbee.publish import load_keypair
from shardbee.store import Store
from shardbee.torrent.of_canonical import build_of_torrent
from shardbee.torrent.profile import BLOCK, bdecode, bencode, file_has_v1_pad, parse_torrent
from tests.fakes.hf import FakeHF
from tests.fakes.openface import FakeOpenFace
from tests.fakes.relay import FakeRelay
from tests.fakes.tracker import FakeTracker

_SPONSOR_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_SEEDER_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"


def _make_safetensors(n_bytes: int, seed: int = 19) -> bytes:
    data = bytes((i * seed + 5) % 256 for i in range(n_bytes))
    hdr = json.dumps(
        {"w": {"dtype": "U8", "shape": [len(data)], "data_offsets": [0, len(data)]}}
    ).encode("utf-8")
    return struct.pack("<Q", len(hdr)) + hdr + data


def _start_hash_request_sniffer(
    target_port: int,
) -> tuple[int, socket.socket, threading.Event, list[bytes]]:
    """Loopback TCP relay recording BEP 52 HASH_REQUEST (msg id 21) file roots sent to target_port."""
    roots: list[bytes] = []
    stop_ev = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)

    def _pump(src_s: socket.socket, dst_s: socket.socket, sniff: bool) -> None:
        buf, hs_done = bytearray(), False
        try:
            while chunk := src_s.recv(4096):
                dst_s.sendall(chunk)
                if not sniff:
                    continue
                buf.extend(chunk)
                if not hs_done:
                    if len(buf) < 68:
                        continue
                    del buf[:68]
                    hs_done = True
                while len(buf) >= 4:
                    mlen = struct.unpack("!I", buf[:4])[0]
                    if len(buf) < 4 + mlen:
                        break
                    if mlen >= 49 and buf[4] == 21:
                        roots.append(bytes(buf[5:37]))
                    del buf[: 4 + mlen]
        except OSError:
            pass
        finally:
            for s in (src_s, dst_s):
                try:
                    s.close()
                except OSError:
                    pass

    def _accept() -> None:
        while not stop_ev.is_set():
            try:
                c_sock, _ = srv.accept()
                u_sock = socket.create_connection(("127.0.0.1", target_port), timeout=5.0)
            except OSError:
                continue
            threading.Thread(target=_pump, args=(c_sock, u_sock, True), daemon=True).start()
            threading.Thread(target=_pump, args=(u_sock, c_sock, False), daemon=True).start()

    threading.Thread(target=_accept, daemon=True).start()
    return srv.getsockname()[1], srv, stop_ev, roots


@pytest.mark.timeout(60)
def test_bounty_e2e_over_caution_pickle_openface_swarm_escrow(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """M4 step 8 (ported to M14 escrow): caution_pickle OF swarm bounty e2e producing verified 33013 voucher."""
    repo = "acme/caution-of-llm"
    commit = "f0e1d2c3b4a5" + "9" * 28
    # Canonical OpenFace piece length for <= 64 MiB is 262,144 bytes (256 KiB).
    cfg_bytes = b'{"model_type":"bert","hidden_size":16}\n'  # 1 piece (padded)
    weights_bytes = _make_safetensors(280_000, seed=23)  # 2 pieces (padded)
    unsafe_bin = b"\x80\x04\x95" + bytes(
        (i * 11) % 256 for i in range(280_000)
    )  # 2 pieces (priority 0)
    # Final file: 2 pieces at 256 KiB, unaligned -> UNPADDED under of-canonical-1!
    tok_bytes = json.dumps({"vocab": "v" * 280_000}).encode("utf-8")

    of_src = tmp_path / "of_src"
    of_src.mkdir()
    all_files = {
        "a_config.json": cfg_bytes,
        "b_model.safetensors": weights_bytes,
        "pytorch_model.bin": unsafe_bin,
        "z_tokenizer.json": tok_bytes,
    }
    for rel, raw_b in all_files.items():
        (of_src / rel).write_bytes(raw_b)

    sponsor_home = str(tmp_path / "sponsor_home")
    seeder_home = str(tmp_path / "seeder_home")
    assert cli_main(["--home", sponsor_home, "keygen"]) == 0
    assert cli_main(["--home", seeder_home, "keygen"]) == 0
    capsys.readouterr()
    sponsor_paths = get_paths(sponsor_home)
    seeder_paths = get_paths(seeder_home)
    sponsor_kp = load_keypair(sponsor_paths)
    seeder_kp = load_keypair(seeder_paths)

    async def _run() -> None:
        with (
            FakeTracker(interval=1) as tracker,
            FakeHF() as fake_hf,
            FakeOpenFace() as fake_of,
        ):
            of_built = build_of_torrent(
                of_src,
                [tracker.announce_url],
                repo=repo,
                revision=commit,
                web_seeds=[f"{fake_of.base_url}/ws/model/{repo}/{commit}/"],
            )
            of_meta = parse_torrent(of_built.raw)
            assert file_has_v1_pad(of_meta, "a_config.json") is True
            assert file_has_v1_pad(of_meta, "b_model.safetensors") is True
            assert file_has_v1_pad(of_meta, "pytorch_model.bin") is True
            assert file_has_v1_pad(of_meta, "z_tokenizer.json") is False

            of_entry = fake_of.register_torrent(
                repo,
                commit,
                of_built.raw,
                of_built.file_hashes,
                trackers=[tracker.announce_url],
                webseeds=[f"{fake_of.base_url}/ws/model/{repo}/{commit}/"],
            )
            assert of_entry["manifest"]["security"]["status"] == "caution_pickle"

            fake_hf.configure_repo(repo, default_commit=commit, license_name="apache-2.0")
            for rel, raw_b in all_files.items():
                fake_hf.add_file(
                    repo, commit, rel, raw_b, is_lfs=rel.endswith((".safetensors", ".bin"))
                )

            # Seed full OpenFace swarm (including unsafe .bin) from a volunteer peer.
            vol_root = tmp_path / "of_volunteer"
            vol_dir = vol_root / of_built.name
            vol_dir.mkdir(parents=True)
            for rel, raw_b in all_files.items():
                (vol_dir / rel).write_bytes(raw_b)

            async with FakeRelay() as relay:
                # 1. Sponsor imports HF repo reusing exact OpenFace swarm (role="of", profile="of-canonical-1").
                imp = await import_hf(
                    f"{repo}@{commit}",
                    paths=sponsor_paths,
                    keypair=sponsor_kp,
                    hf_base=fake_hf.base_url,
                    of_base=fake_of.base_url,
                    relays=[relay.url],
                    allow_loopback=True,
                    stage_into_daemon=False,
                )
                assert imp.role == "of"
                assert imp.profile == PROFILE_OF_CANONICAL
                assert imp.btmh == of_built.btmh
                assert imp.skipped_unsafe == ("pytorch_model.bin",)
                m_body = json.loads(imp.manifest_event.content)

                # 2. Seeder daemon joins OpenFace swarm, downloads ONLY safe files (priority 0 on .bin).
                with LibtorrentEngine(SessionConfig(allow_loopback_urls=False)) as volunteer:
                    k_vol = volunteer.add_torrent(of_built.raw, vol_root)
                    await volunteer.wait_complete(k_vol, timeout=15.0)

                    seeder_cfg = DaemonConfig(
                        paths=seeder_paths,
                        proxy_port=0,
                        control_port=0,
                        bt_listen_interfaces="127.0.0.1:0",
                        hf_upstream="http://127.0.0.1:9",
                        allow_hf_fallback=False,
                        allow_loopback=True,
                        relays=(relay.url,),
                        emit_notice=False,
                    )
                    async with Daemon(seeder_cfg) as seeder_d:
                        seeder_d.store.add_trusted_bridge(sponsor_kp.pubkey_hex, label="sponsor")
                        await seeder_d.index.sync_repo(sponsor_kp.pubkey_hex, repo)
                        _, s_body = await seeder_d.index.resolve_revision(
                            sponsor_kp.pubkey_hex, repo, "main"
                        )
                        k_s, _, _ = await seeder_d.ensure_torrent(
                            sponsor_kp.pubkey_hex, repo, s_body, pin=False
                        )
                        seeder_d.engine.connect_peer(k_s, "127.0.0.1", volunteer.listen_port)
                        await seeder_d.engine.wait_complete(k_s, timeout=20.0)
                        assert not (
                            seeder_paths.torrents_dir / k_s / of_built.name / "pytorch_model.bin"
                        ).exists()

                        # 3. Verify D7 layer-fetch filter directly against the live seeder daemon!
                        doc_bep9 = bdecode(of_built.raw)
                        doc_bep9.pop(b"piece layers", None)
                        bep9_meta = parse_torrent(bencode(doc_bep9))
                        sniff_p, sniff_s, sniff_stop, req_roots = _start_hash_request_sniffer(
                            seeder_d.engine.listen_port
                        )
                        try:
                            got_layers = await fetch_v2_piece_layers(
                                f"127.0.0.1:{sniff_p}",
                                bep9_meta,
                                manifest_body=m_body,
                                allow_loopback=True,
                            )
                        finally:
                            sniff_stop.set()
                            sniff_s.close()
                        safe_multi_roots = {
                            of_meta.file_by_path("b_model.safetensors").pieces_root,  # type: ignore[union-attr]
                            of_meta.file_by_path("z_tokenizer.json").pieces_root,  # type: ignore[union-attr]
                        }
                        unsafe_root = of_meta.file_by_path("pytorch_model.bin").pieces_root  # type: ignore[union-attr]
                        assert set(got_layers) == safe_multi_roots
                        assert set(req_roots) == safe_multi_roots
                        assert unsafe_root not in req_roots

                        # 4. Sponsor creates escrow bounty with k=5 (covers ALL 5 safe pieces: padded + unpadded final!).
                        t0 = int(time.time()) - 10
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    sponsor_home,
                                    "bounty",
                                    "create",
                                    repo,
                                    "--self-managed",
                                    "--amount",
                                    "5.00",
                                    "--budget",
                                    "10.00",
                                    "--max-slots",
                                    "2",
                                    "--duration-epochs",
                                    "1",
                                    "--epoch-length",
                                    "3600",
                                    "--deadline",
                                    "20",
                                    "--k-blocks",
                                    "5",
                                    "--start-at",
                                    str(t0),
                                    "--sponsor-address",
                                    _SPONSOR_ADDR,
                                    "--no-relays",
                                ],
                            )
                            == 0
                        )
                        offer_out = json.loads(capsys.readouterr().out)
                        bid = offer_out["bounty_id"]
                        assert offer_out["btmh"] == of_built.btmh
                        # Publish signed offer to loopback relay for offline OF-swarm E2E
                        with Store(sponsor_paths.db_path) as sp_st:
                            off_ev = sp_st.list_bounty_events(
                                bounty_id=bid, kind=KIND_BOUNTY_OFFER
                            )[0]
                        async with RelayPool([relay.url], allow_loopback=True) as rp:
                            await rp.publish(off_ev)

                        # 5. Seeder enrolls via CLI (activates -SB01- bound peer_id and pins safe files).
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    seeder_home,
                                    "bounty",
                                    "enroll",
                                    bid,
                                    "--endpoint",
                                    f"127.0.0.1:{seeder_d.engine.listen_port}",
                                    "--payout-address",
                                    _SEEDER_ADDR,
                                    "--relay",
                                    relay.url,
                                    "--allow-loopback",
                                ],
                            )
                            == 0
                        )
                        capsys.readouterr()

                        # 6. Direct BT probe on BOTH padded file AND unpadded final piece tail block!
                        last_tok_blk = (len(tok_bytes) - 1) // BLOCK
                        assert last_tok_blk >= 16  # inside the unpadded second (partial) piece!
                        for probe_path, probe_blk, expected_slice in (
                            (
                                "b_model.safetensors",
                                16,
                                weights_bytes[16 * BLOCK : 17 * BLOCK],
                            ),
                            (
                                "z_tokenizer.json",
                                last_tok_blk,
                                tok_bytes[last_tok_blk * BLOCK :],
                            ),
                        ):
                            pr = await probe_bt_block(
                                endpoint=f"127.0.0.1:{seeder_d.engine.listen_port}",
                                meta=of_meta,
                                manifest_body=m_body,
                                file_path=probe_path,
                                block_index=probe_blk,
                                expected_block=expected_slice,
                                expected_peer_id=derive_peer_id(seeder_kp.pubkey_hex),
                                timeout=10.0,
                                allow_loopback=True,
                            )
                            assert pr.ok, (
                                f"BT probe failed for {probe_path}:{probe_blk}: {pr.reason}"
                            )

                        # 7. Sponsor issues k=5 challenge (covers all 5 safe pieces: padded + unpadded final).
                        now_ep0 = t0 + 15
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    sponsor_home,
                                    "bounty",
                                    "verify",
                                    bid,
                                    "--epoch",
                                    "0",
                                    "--now",
                                    str(now_ep0),
                                    "--issue-only",
                                    "--relay",
                                    relay.url,
                                    "--allow-loopback",
                                ],
                            )
                            == 0
                        )
                        capsys.readouterr()
                        with Store(sponsor_paths.db_path) as sp_st:
                            ch_evs = sp_st.list_bounty_events(
                                bounty_id=bid, kind=KIND_BOUNTY_CHALLENGE
                            )
                            assert len(ch_evs) == 1
                            ch_body = verify_challenge(ch_evs[0])
                            picked_files = {pk["file_path"] for pk in ch_body["picks"]}
                            assert picked_files == {
                                "a_config.json",
                                "b_model.safetensors",
                                "z_tokenizer.json",
                            }
                            assert "pytorch_model.bin" not in picked_files

                        # 8. Seeder answers challenge from disk (`bounty serve`).
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    seeder_home,
                                    "bounty",
                                    "serve",
                                    bid,
                                    "--now",
                                    str(now_ep0 + 1),
                                    "--relay",
                                    relay.url,
                                    "--allow-loopback",
                                ],
                            )
                            == 0
                        )
                        serve_out = json.loads(capsys.readouterr().out)
                        assert len(serve_out["answered"]) == 1

                        # 9. Sponsor evaluates response + runs real BT probe + signs & publishes 33013 escrow voucher!
                        assert (
                            await asyncio.to_thread(
                                cli_main,
                                [
                                    "--home",
                                    sponsor_home,
                                    "bounty",
                                    "verify",
                                    bid,
                                    "--epoch",
                                    "0",
                                    "--now",
                                    str(now_ep0 + 2),
                                    "--evaluate-only",
                                    "--relay",
                                    relay.url,
                                    "--allow-loopback",
                                ],
                            )
                            == 0
                        )
                        ver_out = json.loads(capsys.readouterr().out)
                        assert ver_out["mode"] == "evm_escrow_v1"
                        assert len(ver_out["vouchers"]) == 1
                        assert ver_out["vouchers_published"] and not ver_out["vouchers_pending"]
                        v0 = ver_out["vouchers"][0]
                        assert v0["seeder"] == _SEEDER_ADDR
                        assert int(v0["cumulative_amount"]) == 5_000_000

                with Store(sponsor_paths.db_path) as sp_st:
                    v_evs = sp_st.list_bounty_events(bounty_id=bid, kind=KIND_BOUNTY_VOUCHER)
                    assert len(v_evs) == 1
                    checked = verify_bounty_voucher(
                        v_evs[0],
                        expected_pubkey=sponsor_kp.pubkey_hex,
                        offer=offer_out,
                        sponsor_pubkey=sponsor_kp.pubkey_hex,
                    )
                    assert int(checked["cumulative_amount"]) == 5_000_000

    asyncio.run(_run())
