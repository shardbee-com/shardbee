"""M4 Step 9 tests: `shardbee bounty suggest` (D8).

Verifies read-only, single cached GET, models-only filtering, and local/bounty annotations.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest

from shardbee.bounty import build_bounty_offer
from shardbee.bridge import import_hf
from shardbee.cli import main as cli_main
from shardbee.constants import KIND_BOUNTY_OFFER, get_paths
from shardbee.nostr.relay import RelayPool
from shardbee.publish import load_keypair
from shardbee.store import Store
from shardbee.torrent.of_canonical import build_of_torrent
from tests.fakes.hf import FakeHF
from tests.fakes.openface import FakeOpenFace
from tests.fakes.relay import FakeRelay


@pytest.mark.timeout(30)
def test_bounty_suggest_read_only_cached_models_only_and_annotated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = str(tmp_path / "suggest_home")
    assert cli_main(["--home", home, "keygen"]) == 0
    capsys.readouterr()
    paths = get_paths(home)
    kp = load_keypair(paths)

    commit1 = "1" * 40
    commit2 = "2" * 40
    cfg1 = b'{"model_type":"m1"}\n'
    cfg2 = b'{"model_type":"m2"}\n'
    d1, d2 = tmp_path / "d1", tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "config.json").write_bytes(cfg1)
    (d2 / "config.json").write_bytes(cfg2)
    b1 = build_of_torrent(d1, [], repo="acme/endangered-one", revision=commit1)
    b2 = build_of_torrent(d2, [], repo="acme/endangered-two", revision=commit2)

    async def _run() -> None:
        with FakeHF() as fake_hf, FakeOpenFace() as fake_of:
            fake_hf.configure_repo(
                "acme/endangered-one", default_commit=commit1, license_name="apache-2.0"
            )
            fake_hf.add_file("acme/endangered-one", commit1, "config.json", cfg1, is_lfs=False)

            # Register: 2 eligible models (one open licence, one NC hint), 1 dataset, 1 placeholder, 1 subset!
            fake_of.register_torrent(
                "acme/endangered-one",
                commit1,
                b1.raw,
                b1.file_hashes,
                license_name="apache-2.0",
                seeder_count=1,
            )
            fake_of.register_torrent(
                "acme/endangered-two",
                commit2,
                b2.raw,
                b2.file_hashes,
                license_name="cc-by-nc-4.0",
                seeder_count=2,
            )
            fake_of.register_torrent(
                "acme/some-dataset",
                commit1,
                b1.raw,
                b1.file_hashes,
                repo_type="dataset",
                seeder_count=0,
            )
            fake_of.register_placeholder("acme/placeholder-only", seeder_count=0)
            fake_of.register_torrent(
                "acme/subset-model",
                commit1,
                b1.raw,
                b1.file_hashes,
                subset="q4",
                seeder_count=0,
            )

            async with FakeRelay() as relay:
                # Import ONLY endangered-one locally and create an active bounty on it.
                imp = await import_hf(
                    f"acme/endangered-one@{commit1}",
                    paths=paths,
                    keypair=kp,
                    hf_base=fake_hf.base_url,
                    of_base=fake_of.base_url,
                    allow_loopback=True,
                    stage_into_daemon=False,
                )
                assert imp.role == "of" and imp.btmh == b1.btmh
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            home,
                            "bounty",
                            "create",
                            "acme/endangered-one",
                            "--self-managed",
                            "--asset",
                            "polygon/usdc",
                            "--amount",
                            "1.00",
                            "--budget",
                            "5.00",
                            "--max-slots",
                            "1",
                            "--duration-epochs",
                            "5",
                            "--sponsor-address",
                            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                            "--start-at",
                            str(int(time.time()) - 5),
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                offer = json.loads(capsys.readouterr().out)
                bid = offer["bounty_id"]

                # Snapshot local DB counts and OpenFace requests before running `bounty suggest`.
                fake_of.requests.clear()
                with Store(paths.db_path) as st:
                    manifests_before = len(st.list_manifests_by_hf_or_repo())
                    offers_before = len(st.list_bounty_events(kind=KIND_BOUNTY_OFFER))

                # 1st `bounty suggest` call -> makes ONE GET /api/v1/swarm/endangered?verified=true&limit=10!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            home,
                            "bounty",
                            "suggest",
                            "--limit",
                            "10",
                            "--of-api",
                            fake_of.base_url,
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                items = json.loads(capsys.readouterr().out)
                assert len(fake_of.requests) == 1
                req = fake_of.requests[0]
                assert req["method"] == "GET"
                assert req["path"] == "/api/v1/swarm/endangered"
                assert "verified=true" in req["query"] and "limit=10" in req["query"]

                # Models only (dataset, placeholder, subset excluded)!
                assert [it["repo_id"] for it in items] == [
                    "acme/endangered-one",
                    "acme/endangered-two",
                ]
                it1, it2 = items
                assert it1["btmh"] == b1.btmh
                assert it1["license_hint"] == "apache-2.0"
                assert "license_hint_allowed" not in it1 and "license_note" not in it1
                assert it1["local_manifest"] is True and it1["local_manifest_btmh"] == b1.btmh
                assert it1["has_active_bounty"] is True and it1["active_bounties"] == [bid]

                assert it2["btmh"] == b2.btmh
                assert it2["license_hint"] == "cc-by-nc-4.0"
                assert "license_hint_allowed" not in it2 and "license_note" not in it2
                assert it2["local_manifest"] is False and it2["local_manifest_btmh"] is None
                assert it2["has_active_bounty"] is False and it2["active_bounties"] == []

                # 2nd `bounty suggest` call hits disk cache -> STILL only 1 HTTP request!
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            home,
                            "bounty",
                            "suggest",
                            "--limit",
                            "10",
                            "--of-api",
                            fake_of.base_url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                items2 = json.loads(capsys.readouterr().out)
                assert items2 == items
                assert len(fake_of.requests) == 1

                # Strictly read-only: local DB untouched!
                with Store(paths.db_path) as st:
                    assert len(st.list_manifests_by_hf_or_repo()) == manifests_before
                    assert len(st.list_bounty_events(kind=KIND_BOUNTY_OFFER)) == offers_before

                # GG4: newer signed `closed` replacement on relay supersedes local `active` offer!
                with Store(paths.db_path) as st:
                    local_ev = st.list_bounty_events(kind=KIND_BOUNTY_OFFER)[0]
                local_body = json.loads(local_ev.content)
                closed_ev = build_bounty_offer(
                    kp,
                    manifest_dig=local_body["manifest_digest"],
                    btmh=local_body["btmh"],
                    revision=local_body["revision"],
                    repo=local_body["repo"],
                    manifest_event_id=local_body["manifest_event_id"],
                    chain_asset=local_body["chain_asset"],
                    amount_per_epoch=local_body["amount_per_epoch"],
                    budget=local_body["budget"],
                    max_slots=local_body["max_slots"],
                    epoch_length_s=local_body["epoch_length_s"],
                    challenge_deadline_s=local_body["challenge_deadline_s"],
                    k_blocks=local_body["k_blocks"],
                    start_at=local_body["start_at"],
                    end_at=local_body["end_at"],
                    status="closed",
                    settlement={
                        k: local_body["settlement"][k]
                        for k in (
                            "mode",
                            "chain_id",
                            "contract",
                            "token",
                            "sponsor_address",
                            "offer_nonce",
                            "verifiers",
                            "threshold",
                            "claim_deadline",
                        )
                    },
                    created_at=local_ev.created_at + 10,
                )
                async with RelayPool([relay.url], allow_loopback=True) as rp:
                    await rp.publish(closed_ev)
                assert (
                    await asyncio.to_thread(
                        cli_main,
                        [
                            "--home",
                            home,
                            "bounty",
                            "suggest",
                            "--limit",
                            "10",
                            "--of-api",
                            fake_of.base_url,
                            "--relay",
                            relay.url,
                            "--allow-loopback",
                        ],
                    )
                    == 0
                )
                items_closed = json.loads(capsys.readouterr().out)
                assert items_closed[0]["repo_id"] == "acme/endangered-one"
                assert items_closed[0]["has_active_bounty"] is False
                assert items_closed[0]["active_bounties"] == []
                # Still read-only: local DB retains the original active offer untouched!
                with Store(paths.db_path) as st:
                    assert (
                        json.loads(st.list_bounty_events(kind=KIND_BOUNTY_OFFER)[0].content)[
                            "status"
                        ]
                        == "active"
                    )

    asyncio.run(_run())
