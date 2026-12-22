"""M10 Step 6 tests: operator CLI (`shardbee curate ...`) end-to-end against loopback FakeRelay."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from shardbee.cli import main as cli_main
from shardbee.constants import (
    CURATOR_HF_IMPORTS_D,
    CURATOR_REVIEW_D,
    CURATOR_TRUST_D,
    get_paths,
)
from shardbee.curator import build_crawler_status_event, curator_cache_path
from shardbee.nostr.event import Event, get_d_tag
from shardbee.nostr.keys import KeyPair
from shardbee.publish import keygen, load_keypair
from tests.fakes.relay import FakeRelay


class _ThreadedFakeRelay:
    """Run FakeRelay on a dedicated background event loop so synchronous cli_main() can talk to it."""

    def __init__(self) -> None:
        self._relay = FakeRelay()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop_fut: asyncio.Future[None] | None = None
        self._err: BaseException | None = None

    @property
    def url(self) -> str:
        return self._relay.url

    def __enter__(self) -> _ThreadedFakeRelay:
        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                loop.run_until_complete(self._serve())
            except BaseException as exc:  # noqa: BLE001
                self._err = exc
                self._ready.set()
            finally:
                loop.close()

        self._thread = threading.Thread(target=_runner, name="test-curate-relay", daemon=True)
        self._thread.start()
        assert self._ready.wait(timeout=10.0), "FakeRelay failed to start"
        if self._err is not None:
            raise self._err
        return self

    async def _serve(self) -> None:
        async with self._relay:
            self._stop_fut = asyncio.get_running_loop().create_future()
            self._ready.set()
            await self._stop_fut

    def __exit__(self, *_exc: object) -> None:
        if self._loop is not None and self._stop_fut is not None:
            with contextlib.suppress(RuntimeError):
                self._loop.call_soon_threadsafe(
                    lambda: None if self._stop_fut.done() else self._stop_fut.set_result(None)  # type: ignore[union-attr]
                )
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def inject(self, ev: Event) -> None:
        assert self._loop is not None
        fut = asyncio.run_coroutine_threadsafe(self._inject_async(ev), self._loop)
        fut.result(timeout=5.0)

    async def _inject_async(self, ev: Event) -> None:
        self._relay.inject_event(ev)

    def clear(self) -> None:
        assert self._loop is not None
        fut = asyncio.run_coroutine_threadsafe(self._clear_async(), self._loop)
        fut.result(timeout=5.0)

    async def _clear_async(self) -> None:
        self._relay._regular.clear()
        self._relay._replaceable.clear()
        self._relay._addressable.clear()

    def all_events(self) -> list[Event]:
        assert self._loop is not None
        fut = asyncio.run_coroutine_threadsafe(self._all_async(), self._loop)
        return fut.result(timeout=5.0)

    async def _all_async(self) -> list[Event]:
        return self._relay.all_events()


def _run_json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, Any]]:
    rc = cli_main(argv)
    out = capsys.readouterr()
    assert out.out.strip(), f"expected JSON stdout (rc={rc}, stderr={out.err!r})"
    return rc, json.loads(out.out)


def _setup_home(tmp_path: Path, name: str = "home") -> tuple[Path, KeyPair]:
    home = tmp_path / name
    keygen(get_paths(home))
    kp = load_keypair(get_paths(home))
    return home, kp


def test_curate_whoami_show_init_dry_run_and_trust_mutations(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """D8: whoami, show, fail-closed --init, --dry-run, local cache anti-wipe, and all 6 trust slots."""
    home, kp = _setup_home(tmp_path)
    kp_creator = KeyPair.generate()
    kp_crawler = KeyPair.generate()
    kp_feat = KeyPair.generate()
    kp_ign = KeyPair.generate()
    kp_sb = KeyPair.generate()

    # No --force-offline escape hatch exists in the CLI parser!
    with pytest.raises(SystemExit) as sysexit:
        cli_main(["curate", "--force-offline", "whoami"])
    assert sysexit.value.code != 0
    capsys.readouterr()

    with _ThreadedFakeRelay() as relay:
        base = ["--home", str(home), "--relay", relay.url, "--allow-loopback"]

        # 1. whoami (text + JSON)
        rc = cli_main(["curate", "whoami", *base])
        assert rc == 0
        txt = capsys.readouterr().out
        assert kp.npub in txt and kp.pubkey_hex in txt

        rc, jw = _run_json(capsys, ["curate", "--json", "whoami", *base])
        assert rc == 0 and jw["ok"] is True and jw["pubkey"] == kp.pubkey_hex

        # 2. show before any publish -> all three slots None
        rc, jshow0 = _run_json(capsys, ["curate", "show", *base, "--json"])
        assert rc == 0 and jshow0["ok"] is True
        assert jshow0["documents"][CURATOR_TRUST_D] is None
        assert jshow0["documents"][CURATOR_REVIEW_D] is None
        assert jshow0["documents"][CURATOR_HF_IMPORTS_D] is None

        # 3. First write WITHOUT --init fails closed (exit 2) and writes nothing
        rc, jerr = _run_json(
            capsys,
            ["curate", "creator", "add", kp_creator.npub, "Mistral AI", *base, "--json"],
        )
        assert rc == 2 and jerr["ok"] is False and "--init" in jerr["error"]
        assert relay.all_events() == []
        assert not curator_cache_path(home, kp.pubkey_hex, CURATOR_TRUST_D).exists()

        # 4. --dry-run with --init previews canonical body WITHOUT publishing or caching
        rc, jdry = _run_json(
            capsys,
            [
                "curate",
                "creator",
                "add",
                kp_creator.npub,
                "Mistral AI",
                *base,
                "--init",
                "--dry-run",
                "--json",
            ],
        )
        assert rc == 0 and jdry["ok"] is True and jdry["dry_run"] is True
        assert jdry["readback_verified"] is False
        assert jdry["body"]["verified_creators"] == {kp_creator.pubkey_hex: "Mistral AI"}
        assert relay.all_events() == []
        assert not curator_cache_path(home, kp.pubkey_hex, CURATOR_TRUST_D).exists()

        # 5. Real --init publish -> ACK + readback verified + local cache written
        rc, jadd1 = _run_json(
            capsys,
            [
                "curate",
                "creator",
                "add",
                kp_creator.npub,
                "Mistral AI",
                *base,
                "--init",
                "--json",
            ],
        )
        assert rc == 0 and jadd1["ok"] is True and jadd1["changed"] is True
        assert jadd1["readback_verified"] is True
        assert curator_cache_path(home, kp.pubkey_hex, CURATOR_TRUST_D).is_file()

        # 6. Subsequent trust updates require NO --init and keep all lists strictly independent!
        rc, jcr = _run_json(capsys, ["curate", "crawler", "add", kp_crawler.npub, *base, "--json"])
        assert rc == 0 and jcr["body"]["trusted_crawlers"] == [kp_crawler.pubkey_hex]
        assert jcr["body"]["featured_publishers"] == []
        assert jcr["body"]["seedbox_publishers"] == []

        rc, jfeat = _run_json(capsys, ["curate", "feature", "add", kp_feat.npub, *base, "--json"])
        assert rc == 0 and jfeat["body"]["featured_publishers"] == [kp_feat.pubkey_hex]
        # Featuring NEVER grants crawler or seedbox trust!
        assert kp_feat.pubkey_hex not in jfeat["body"]["trusted_crawlers"]
        assert kp_feat.pubkey_hex not in jfeat["body"]["seedbox_publishers"]

        rc, jign = _run_json(
            capsys, ["curate", "ignore", "add", kp_ign.pubkey_hex, *base, "--json"]
        )
        assert rc == 0 and jign["body"]["ignored_publishers"] == [kp_ign.pubkey_hex]

        rc, jsb = _run_json(
            capsys, ["curate", "seedbox-publisher", "add", kp_sb.npub, *base, "--json"]
        )
        assert rc == 0 and jsb["body"]["seedbox_publishers"] == [kp_sb.pubkey_hex]

        btih_pin = "a" * 40
        rc, jpin1 = _run_json(capsys, ["curate", "pin", "add", btih_pin, *base, "--json"])
        assert rc == 0 and btih_pin in jpin1["body"]["seedbox_pins"]
        rc, jpin2 = _run_json(
            capsys, ["curate", "pin", "add", "google/gemma-4-12B", *base, "--json"]
        )
        assert rc == 0 and set(jpin2["body"]["seedbox_pins"]) == {btih_pin, "google/gemma-4-12B"}

        # 7. Removals across all 6 slots
        rc, _ = _run_json(capsys, ["curate", "creator", "rm", kp_creator.npub, *base, "--json"])
        assert rc == 0
        rc, _ = _run_json(capsys, ["curate", "crawler", "rm", kp_crawler.npub, *base, "--json"])
        assert rc == 0
        rc, _ = _run_json(capsys, ["curate", "feature", "rm", kp_feat.npub, *base, "--json"])
        assert rc == 0
        rc, _ = _run_json(capsys, ["curate", "ignore", "rm", kp_ign.npub, *base, "--json"])
        assert rc == 0
        rc, _ = _run_json(
            capsys, ["curate", "seedbox-publisher", "rm", kp_sb.npub, *base, "--json"]
        )
        assert rc == 0
        rc, jrm_pin = _run_json(capsys, ["curate", "pin", "rm", btih_pin, *base, "--json"])
        assert rc == 0 and jrm_pin["body"]["seedbox_pins"] == ["google/gemma-4-12B"]
        assert jrm_pin["body"]["verified_creators"] == {}
        assert jrm_pin["body"]["trusted_crawlers"] == []
        assert jrm_pin["body"]["featured_publishers"] == []
        assert jrm_pin["body"]["ignored_publishers"] == []
        assert jrm_pin["body"]["seedbox_publishers"] == []

        # 8. show prints human-readable + JSON for published doc
        rc = cli_main(["curate", "show", *base])
        assert rc == 0
        show_txt = capsys.readouterr().out
        assert "google/gemma-4-12B" in show_txt

        # 9. Fail-closed anti-wipe: if primary relay loses our document, local cache REFUSES overwrite!
        relay.clear()
        rc, jwipe = _run_json(
            capsys,
            ["curate", "pin", "add", "Qwen/Qwen4-35B-A3B", *base, "--init", "--json"],
        )
        assert rc == 1 and jwipe["ok"] is False and "local monotonic cache" in jwipe["error"]


def test_curate_review_approve_reject_and_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """D2/D8: review overlay, unique/ambiguous prefix matching, incompatible_license guard, reject & override, status."""
    home, kp_cur = _setup_home(tmp_path)
    kp_crawler = KeyPair.generate()

    btih_clean = "1111" + "a" * 36
    csha_clean = hashlib.sha256(b"clean-candidate").hexdigest()
    btih_incompat = "2222" + "b" * 36
    csha_incompat = hashlib.sha256(b"incompat-candidate").hexdigest()
    btih_amb1 = "dead1111" + "0" * 32
    csha_amb1 = hashlib.sha256(b"amb-1").hexdigest()
    btih_amb2 = "dead2222" + "0" * 32
    csha_amb2 = hashlib.sha256(b"amb-2").hexdigest()
    btih_term = "9999" + "c" * 36
    csha_term = hashlib.sha256(b"already-published").hexdigest()
    btih_prev_rej = "8888" + "d" * 36
    csha_prev_rej = hashlib.sha256(b"prev-rejected").hexdigest()

    now_i = int(time.time())
    st_ev, _ = build_crawler_status_event(
        kp_crawler,
        updated_at=now_i,
        pending_total=4,
        review_items=[
            {
                "btih": btih_clean,
                "candidate_sha256": csha_clean,
                "source": "academictorrents",
                "repo": "acme/pending-clean",
                "reason": "missing_verified_license",
                "license_hint": "",
                "incompatible_license": False,
                "bytes": 12_345_678,
                "file_count": 3,
                "sample_files": ["config.json", "model.safetensors"],
                "source_url": "https://academictorrents.com/details/1111",
            },
            {
                "btih": btih_incompat,
                "candidate_sha256": csha_incompat,
                "source": "academictorrents",
                "repo": "acme/llama-non-open",
                "reason": "incompatible_license",
                "license_hint": "llama3.1",
                "incompatible_license": True,
                "bytes": 50_000_000,
                "file_count": 4,
                "sample_files": ["model.safetensors"],
                "source_url": "https://academictorrents.com/details/2222",
            },
            {
                "btih": btih_amb1,
                "candidate_sha256": csha_amb1,
                "source": "nip35",
                "repo": "acme/amb-one",
                "reason": "missing_verified_license",
                "license_hint": "",
                "incompatible_license": False,
                "bytes": 1_000_000,
                "file_count": 1,
                "sample_files": ["a.gguf"],
                "source_url": "",
            },
            {
                "btih": btih_amb2,
                "candidate_sha256": csha_amb2,
                "source": "nip35",
                "repo": "acme/amb-two",
                "reason": "missing_verified_license",
                "license_hint": "",
                "incompatible_license": False,
                "bytes": 2_000_000,
                "file_count": 1,
                "sample_files": ["b.gguf"],
                "source_url": "",
            },
        ],
        decisions=[
            {
                "btih": btih_term,
                "candidate_sha256": csha_term,
                "curator": kp_cur.pubkey_hex,
                "action": "approve",
                "status": "published",
                "decided_at": now_i - 100,
                "updated_at": now_i - 50,
                "repo": "acme/done",
                "license": "MIT",
            },
            {
                "btih": btih_prev_rej,
                "candidate_sha256": csha_prev_rej,
                "curator": kp_cur.pubkey_hex,
                "action": "reject",
                "status": "rejected",
                "decided_at": now_i - 80,
                "updated_at": now_i - 40,
                "repo": "acme/revived",
                "reason": "initial mistake",
            },
        ],
        hf_jobs=[
            {
                "request_id": "req1234",
                "repo": "google/gemma-4-12B",
                "revision": "main",
                "commit": "f" * 40,
                "state": "streaming",
                "bytes_done": 1_000_000,
                "bytes_total": 24_000_000_000,
                "btih": "",
                "btmh": "",
                "reason": "",
                "updated_at": now_i,
            }
        ],
        hf_budget={"day": "2026-12-16", "used_bytes": 1_000_000, "limit_bytes": 400_000_000_000},
        created_at=now_i,
    )

    with _ThreadedFakeRelay() as relay:
        base = ["--home", str(home), "--relay", relay.url, "--allow-loopback"]
        relay.inject(st_ev)

        # Register kp_crawler in curator's trust doc so --crawler resolves automatically!
        rc, _ = _run_json(
            capsys, ["curate", "crawler", "add", kp_crawler.npub, *base, "--init", "--json"]
        )
        assert rc == 0

        # 1. status (JSON + human-readable)
        rc, jst = _run_json(capsys, ["curate", "status", *base, "--json"])
        assert rc == 0 and jst["crawler"] == kp_crawler.pubkey_hex
        assert jst["status"]["review"]["pending_total"] == 4
        assert jst["status"]["hf_budget"]["used_bytes"] == 1_000_000
        rc = cli_main(["curate", "status", *base])
        assert rc == 0
        assert "google/gemma-4-12B" in capsys.readouterr().out

        # 2. Ambiguous prefix "dead" refused
        rc, jamb = _run_json(
            capsys,
            ["curate", "approve", "dead", "--license", "MIT", *base, "--init", "--json"],
        )
        assert rc == 1 and "ambiguous" in jamb["error"].lower()

        # 3. Approving an item flagged incompatible_license=True WITHOUT --license or --force succeeds (omits license override)!
        rc, jinc = _run_json(
            capsys,
            ["curate", "approve", "2222", *base, "--init", "--json"],
        )
        assert rc == 0 and jinc["ok"] is True
        assert jinc["btih"] == btih_incompat and jinc["license"] is None
        inc_dec = next(d for d in jinc["body"]["decisions"] if d["btih"] == btih_incompat)
        assert "license" not in inc_dec

        # 4. Custom/NC license override succeeds; openface.co in --license stays rejected
        rc, jcustom = _run_json(
            capsys,
            ["curate", "approve", "1111", "--license", "CC-BY-NC-4.0", *base, "--json"],
        )
        assert rc == 0 and jcustom["ok"] is True and jcustom["license"] == "CC-BY-NC-4.0"
        rc, joflic = _run_json(
            capsys,
            [
                "curate",
                "approve",
                "1111",
                "--license",
                "https://openface.co/lic",
                *base,
                "--json",
            ],
        )
        assert rc == 1 and "disallowed host" in joflic["error"]

        # 5. Unsafe / OpenFace --repo override refused
        rc, jbadrepo = _run_json(
            capsys,
            [
                "curate",
                "approve",
                "1111",
                "--license",
                "MIT",
                "--repo",
                "../escape",
                *base,
                "--json",
            ],
        )
        assert rc == 1
        rc, jofrepo = _run_json(
            capsys,
            [
                "curate",
                "approve",
                "1111",
                "--license",
                "MIT",
                "--repo",
                "evil/openface.co",
                *base,
                "--json",
            ],
        )
        assert rc == 1

        # 6. Clean approve binds exact crawler + candidate_sha256 + normalized license + repo
        rc, japp = _run_json(
            capsys,
            [
                "curate",
                "approve",
                "1111",
                "--license",
                "apache-2.0",
                "--repo",
                "acme/clean-override",
                "--reason",
                "verified upstream",
                *base,
                "--json",
            ],
        )
        assert rc == 0 and japp["ok"] is True
        assert japp["btih"] == btih_clean
        assert japp["candidate_sha256"] == csha_clean
        assert japp["license"] == "Apache-2.0"
        assert japp["repo"] == "acme/clean-override"
        clean_dec = next(d for d in japp["body"]["decisions"] if d["btih"] == btih_clean)
        assert clean_dec["crawler"] == kp_crawler.pubkey_hex

        # 7. Legacy --force flag stays accepted as a hidden no-op (with custom license)
        rc, jforce = _run_json(
            capsys,
            [
                "curate",
                "approve",
                "2222",
                "--license",
                "MiSTRAL 5 MEOW",
                "--force",
                *base,
                "--json",
            ],
        )
        assert rc == 0 and jforce["btih"] == btih_incompat and jforce["license"] == "MiSTRAL 5 MEOW"

        # 8. reject binds exact candidate_sha256 on unique prefix "dead1111"
        rc, jrej = _run_json(
            capsys,
            ["curate", "reject", "dead1111", "--reason", "corrupt", *base, "--json"],
        )
        assert rc == 0 and jrej["action"] == "reject" and jrej["btih"] == btih_amb1
        assert jrej["candidate_sha256"] == csha_amb1

        # 9. Overriding a previously rejected decision (from status.decisions) succeeds!
        rc, jover = _run_json(
            capsys,
            ["curate", "approve", "8888", "--license", "MIT", *base, "--json"],
        )
        assert (
            rc == 0
            and jover["btih"] == btih_prev_rej
            and jover["candidate_sha256"] == csha_prev_rej
        )

        # 10. review overlays curator decisions onto pending items
        rc, jrev = _run_json(capsys, ["curate", "review", *base, "--json"])
        assert rc == 0 and jrev["pending_total"] == 4
        by_btih = {it["btih"]: it for it in jrev["items"]}
        assert by_btih[btih_clean]["curator_decision"]["action"] == "approve"
        assert by_btih[btih_amb1]["curator_decision"]["action"] == "reject"
        assert by_btih[btih_amb2]["curator_decision"] is None

        rc = cli_main(["curate", "review", *base])
        assert rc == 0
        rev_txt = capsys.readouterr().out
        assert "INCOMPATIBLE LICENSE" not in rev_txt and "curator=approve(pending)" in rev_txt


def test_curate_import_hf_pin_partial_success_and_wait(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """D6/D8: import-hf, --pin partial-success reporting, --pin full success, and --wait polling."""
    home, kp_cur = _setup_home(tmp_path)
    kp_crawler = KeyPair.generate()

    with _ThreadedFakeRelay() as relay:
        base = ["--home", str(home), "--relay", relay.url, "--allow-loopback"]

        # Invalid specs rejected before touching relay
        for bad_spec in ("not-a-repo", "org/model@../bad", "openface.co/foo"):
            rc, jbad = _run_json(
                capsys,
                [
                    "curate",
                    "import-hf",
                    bad_spec,
                    "--crawler",
                    kp_crawler.npub,
                    *base,
                    "--init",
                    "--json",
                ],
            )
            assert rc == 1 and jbad["ok"] is False

        # 1. Create hf-imports slot first WITHOUT creating trust slot yet
        rc, j1 = _run_json(
            capsys,
            [
                "curate",
                "import-hf",
                "google/gemma-4-12B",
                "--crawler",
                kp_crawler.npub,
                "--max-size",
                "128",
                *base,
                "--init",
                "--json",
            ],
        )
        assert rc == 0 and j1["ok"] is True
        assert j1["repo"] == "google/gemma-4-12B" and j1["revision"] == "main"
        assert j1["max_size_gb"] == 128
        assert len(j1["hf_imports"]["body"]["requests"]) == 1

        # 2. Two-document partial-success reporting:
        # hf-imports exists (no --init needed), trust does NOT exist yet (fails CuratorInitRequiredError)!
        # Must report partial_success=True, hf_imports_published=True, trust_pin_published=False, exit 2!
        rc, jpart = _run_json(
            capsys,
            [
                "curate",
                "import-hf",
                "Qwen/Qwen4-35B-A3B@main",
                "--crawler",
                kp_crawler.npub,
                "--pin",
                *base,
                "--json",
            ],
        )
        assert rc == 2
        assert jpart["ok"] is False
        assert jpart["partial_success"] is True
        assert jpart["hf_imports_published"] is True
        assert jpart["trust_pin_published"] is False
        assert "--init" in jpart["trust_pin_error"]
        assert "shardbee curate pin add Qwen/Qwen4-35B-A3B" in jpart["retry_hint"]
        assert len(jpart["hf_imports"]["body"]["requests"]) == 2

        # 3. Now initialize trust doc and run import-hf --pin -> BOTH documents succeed!
        rc, _ = _run_json(
            capsys, ["curate", "crawler", "add", kp_crawler.npub, *base, "--init", "--json"]
        )
        assert rc == 0
        commit = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        rc, jboth = _run_json(
            capsys,
            [
                "curate",
                "import-hf",
                f"deepseek-ai/DeepSeek-V4.1-Flash-1214@{commit}",
                "--pin",
                *base,
                "--json",
            ],
        )
        assert rc == 0 and jboth["ok"] is True and jboth["partial_success"] is False
        assert jboth["revision"] == commit
        assert "deepseek-ai/DeepSeek-V4.1-Flash-1214" in jboth["trust_pin"]["body"]["seedbox_pins"]

        # 4. import-hf --wait polls shardbee:crawler:status until request_id reaches terminal state!
        def _complete_job_in_background() -> None:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                for ev in relay.all_events():
                    if ev.pubkey == kp_cur.pubkey_hex and get_d_tag(ev) == CURATOR_HF_IMPORTS_D:
                        reqs = json.loads(ev.content).get("requests") or []
                        for r in reqs:
                            if r.get("repo") == "acme/wait-model":
                                now_i = int(time.time())
                                st_ev, _ = build_crawler_status_event(
                                    kp_crawler,
                                    updated_at=now_i,
                                    pending_total=0,
                                    review_items=[],
                                    decisions=[],
                                    hf_jobs=[
                                        {
                                            "request_id": r["request_id"],
                                            "repo": "acme/wait-model",
                                            "revision": "main",
                                            "commit": "c" * 40,
                                            "state": "published",
                                            "bytes_done": 123456,
                                            "bytes_total": 123456,
                                            "btih": "1" * 40,
                                            "btmh": "2" * 64,
                                            "reason": "",
                                            "updated_at": now_i,
                                        }
                                    ],
                                    hf_budget={
                                        "day": "2026-12-16",
                                        "used_bytes": 123456,
                                        "limit_bytes": 400_000_000_000,
                                    },
                                    created_at=now_i,
                                )
                                relay.inject(st_ev)
                                return
                time.sleep(0.05)

        t_bg = threading.Thread(target=_complete_job_in_background, daemon=True)
        t_bg.start()
        rc, jwait = _run_json(
            capsys,
            [
                "curate",
                "import-hf",
                "acme/wait-model",
                "--wait",
                "--wait-timeout",
                "10",
                "--poll-interval",
                "0.05",
                *base,
                "--json",
            ],
        )
        t_bg.join(timeout=5.0)
        assert rc == 0 and jwait["ok"] is True and jwait["wait_timed_out"] is False
        assert jwait["job"] is not None
        assert jwait["job"]["state"] == "published"
        assert jwait["job"]["btmh"] == "2" * 64


def test_m10_r1_review_doc_pruning_at_180_cap_and_rejected_incompatible_license_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Round 1 Items 5 & 7: 180-cap review doc prunes older decisions outside crawler's 50-entry window; rejected override keeps incompatible_license --force guard."""
    from shardbee.curator import MAX_REVIEW_DECISIONS, build_curator_review_event

    assert MAX_REVIEW_DECISIONS == 180
    home, kp_cur = _setup_home(tmp_path)
    kp_crawler = KeyPair.generate()
    now_i = int(time.time())

    btih_new = "ab" * 20
    csha_new = hashlib.sha256(b"new-pending").hexdigest()
    btih_rej_inc = "cd" * 20
    csha_rej_inc = hashlib.sha256(b"rej-incompat").hexdigest()

    # Pre-seed curator's review doc with 180 decisions (at full cap!) whose timestamps are older than
    # crawler's 50-entry decisions window, AND are absent from review.items & not pending_ack!
    old_decs = [
        {
            "crawler": kp_crawler.pubkey_hex,
            "btih": f"{i + 1:040x}",
            "candidate_sha256": f"{i + 1:064x}",
            "action": "approve",
            "license": "Apache-2.0",
            "repo": f"org/old-model-{i}",
            "decided_at": now_i - 5000 + i,
        }
        for i in range(MAX_REVIEW_DECISIONS)
    ]
    ev_rev_full, _ = build_curator_review_event(kp_cur, old_decs, created_at=now_i - 10)

    # Crawler status has a full 50-entry decisions window (all newer than old_decs) including a
    # rejected item with incompatible_license=True, plus 1 new pending item!
    recent_50 = [
        {
            "btih": btih_rej_inc,
            "candidate_sha256": csha_rej_inc,
            "curator": kp_cur.pubkey_hex,
            "action": "reject",
            "status": "rejected",
            "decided_at": now_i - 50,
            "updated_at": now_i - 50,
            "repo": "acme/rejected-llama",
            "reason": "non-open",
            "license_hint": "llama3.1",
            "incompatible_license": True,
        }
    ] + [
        {
            "btih": f"{i + 1000:040x}",
            "candidate_sha256": f"{i + 1000:064x}",
            "curator": kp_cur.pubkey_hex,
            "action": "approve",
            "status": "published",
            "decided_at": now_i - 100 + i,
            "updated_at": now_i - 100 + i,
            "repo": f"org/recent-{i}",
            "license": "MIT",
        }
        for i in range(49)
    ]
    st_ev, _ = build_crawler_status_event(
        kp_crawler,
        updated_at=now_i,
        pending_total=100,  # Intentionally > len(items) to exercise full-50-window timestamp pruning!
        review_items=[
            {
                "btih": btih_new,
                "candidate_sha256": csha_new,
                "source": "academictorrents",
                "repo": "acme/new-open",
                "reason": "missing_verified_license",
                "license_hint": "",
                "incompatible_license": False,
                "bytes": 4096,
                "file_count": 1,
                "sample_files": ["model.safetensors"],
                "source_url": "",
            }
        ],
        decisions=recent_50,
        hf_jobs=[],
        hf_budget={"day": "2026-12-16", "used_bytes": 0, "limit_bytes": 400_000_000_000},
        created_at=now_i,
    )

    with _ThreadedFakeRelay() as relay:
        base = ["--home", str(home), "--relay", relay.url, "--allow-loopback"]
        relay.inject(ev_rev_full)
        relay.inject(st_ev)

        # Item 5: approving btih_new at full 180-decision cap MUST prune oldest out-of-window decision cleanly!
        rc, japp = _run_json(
            capsys,
            [
                "curate",
                "approve",
                btih_new[:8],
                "--crawler",
                kp_crawler.npub,
                "--license",
                "Apache-2.0",
                *base,
                "--json",
            ],
        )
        assert rc == 0 and japp["ok"] is True
        assert len(japp["body"]["decisions"]) <= MAX_REVIEW_DECISIONS
        assert any(d["btih"] == btih_new for d in japp["body"]["decisions"])

        # Overriding a previously rejected decision with incompatible_license=True succeeds without --license or --force
        rc, jref = _run_json(
            capsys,
            [
                "curate",
                "approve",
                btih_rej_inc[:8],
                "--crawler",
                kp_crawler.npub,
                *base,
                "--json",
            ],
        )
        assert rc == 0 and jref["ok"] is True and jref["btih"] == btih_rej_inc

        # Legacy --force flag remains accepted as a no-op
        rc, jfor = _run_json(
            capsys,
            [
                "curate",
                "approve",
                btih_rej_inc[:8],
                "--crawler",
                kp_crawler.npub,
                "--license",
                "Apache-2.0",
                "--force",
                *base,
                "--json",
            ],
        )
        assert rc == 0 and jfor["ok"] is True and jfor["btih"] == btih_rej_inc


def test_m10_r2_pruning_decision_181_when_status_trimmed_and_wait_skipped_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Round 2 Items 1 & 6: pruned <50 decisions status still allows decision #181 via my_newest_dec_ts; import-hf --wait treats non-already_published skipped as exit 1."""
    from shardbee.curator import MAX_REVIEW_DECISIONS, build_curator_review_event

    home, kp_cur = _setup_home(tmp_path)
    kp_crawler = KeyPair.generate()
    now_i = int(time.time())

    btih_181 = "ef" * 20
    csha_181 = hashlib.sha256(b"cand-181").hexdigest()
    old_decs = [
        {
            "crawler": kp_crawler.pubkey_hex,
            "btih": f"{i + 1:040x}",
            "candidate_sha256": f"{i + 1:064x}",
            "action": "approve",
            "license": "MIT",
            "decided_at": now_i - 1000 + i,
        }
        for i in range(MAX_REVIEW_DECISIONS)
    ]
    ev_rev_180, _ = build_curator_review_event(kp_cur, old_decs, created_at=now_i - 5)

    # Status was trimmed to ONLY 15 decisions (< 50) AND pending_total > len(items)!
    # Because my_newest_dec_ts is present for kp_cur, older decisions outside review.items & pending_ack STILL prune!
    trimmed_15 = [
        {
            "btih": f"{i + 900:040x}",
            "candidate_sha256": f"{i + 900:064x}",
            "curator": kp_cur.pubkey_hex,
            "action": "approve",
            "status": "published",
            "decided_at": now_i - 50 + i,
            "updated_at": now_i - 50 + i,
            "repo": f"org/t-{i}",
            "license": "MIT",
        }
        for i in range(15)
    ]
    st_ev, _ = build_crawler_status_event(
        kp_crawler,
        updated_at=now_i,
        pending_total=120,
        review_items=[
            {
                "btih": btih_181,
                "candidate_sha256": csha_181,
                "source": "academictorrents",
                "repo": "acme/item-181",
                "reason": "unverified_license",
                "license_hint": "",
                "incompatible_license": False,
                "bytes": 4096,
                "file_count": 1,
                "sample_files": [],
                "source_url": "",
            }
        ],
        decisions=trimmed_15,
        hf_jobs=[],
        hf_budget={"day": "2026-12-16", "used_bytes": 0, "limit_bytes": 400_000_000_000},
        created_at=now_i,
    )

    with _ThreadedFakeRelay() as relay:
        base = ["--home", str(home), "--relay", relay.url, "--allow-loopback"]
        relay.inject(ev_rev_180)
        relay.inject(st_ev)

        rc, j181 = _run_json(
            capsys,
            [
                "curate",
                "approve",
                btih_181[:8],
                "--crawler",
                kp_crawler.npub,
                "--license",
                "Apache-2.0",
                *base,
                "--json",
            ],
        )
        assert rc == 0 and j181["ok"] is True
        assert len(j181["body"]["decisions"]) <= MAX_REVIEW_DECISIONS
        assert any(d["btih"] == btih_181 for d in j181["body"]["decisions"])

        # Round 2 Item 6: import-hf --wait treats state='skipped' (non-already_published) as exit 1 (ok=False)!
        def _inject_skipped() -> None:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                for ev in relay.all_events():
                    if ev.pubkey == kp_cur.pubkey_hex and get_d_tag(ev) == CURATOR_HF_IMPORTS_D:
                        for r in json.loads(ev.content).get("requests") or []:
                            if r.get("repo") == "acme/gated-skip":
                                ts_s = int(time.time()) + 2
                                st_sk, _ = build_crawler_status_event(
                                    kp_crawler,
                                    updated_at=ts_s,
                                    pending_total=0,
                                    review_items=[],
                                    decisions=[],
                                    hf_jobs=[
                                        {
                                            "request_id": r["request_id"],
                                            "repo": "acme/gated-skip",
                                            "revision": "main",
                                            "commit": "",
                                            "state": "skipped",
                                            "bytes_done": 0,
                                            "bytes_total": 0,
                                            "btih": "",
                                            "btmh": "",
                                            "reason": "gated_repo",
                                            "updated_at": ts_s,
                                        }
                                    ],
                                    hf_budget={
                                        "day": "2026-12-16",
                                        "used_bytes": 0,
                                        "limit_bytes": 400_000_000_000,
                                    },
                                    created_at=ts_s,
                                )
                                relay.inject(st_sk)
                                return
                time.sleep(0.05)

        t_sk = threading.Thread(target=_inject_skipped, daemon=True)
        t_sk.start()
        rc_sk, j_sk = _run_json(
            capsys,
            [
                "curate",
                "import-hf",
                "acme/gated-skip",
                "--crawler",
                kp_crawler.npub,
                "--wait",
                "--wait-timeout",
                "5",
                "--poll-interval",
                "0.05",
                *base,
                "--init",
                "--json",
            ],
        )
        t_sk.join(timeout=5.0)
        assert rc_sk == 1 and j_sk["ok"] is False
        assert j_sk["job"]["state"] == "skipped" and j_sk["job"]["reason"] == "gated_repo"
