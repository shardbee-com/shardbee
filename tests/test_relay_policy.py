"""M8 Step 5 tests: strfry write_policy.py admission/caps/rate-limits + static deploy config checks."""

from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "relay" / "write_policy.py"


def _load_policy_module() -> Any:
    spec = importlib.util.spec_from_file_location("shardbee_relay_write_policy", POLICY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_req(
    *,
    kind: int,
    tags: list[list[str]],
    content: str = "{}",
    pubkey: str = "a" * 64,
    ev_id: str = "1" * 64,
    source_type: str = "IP4",
    source_info: str = "203.0.113.10:54321",
) -> dict[str, Any]:
    return {
        "type": "new",
        "event": {
            "id": ev_id,
            "pubkey": pubkey,
            "created_at": 1_735_689_600,
            "kind": kind,
            "tags": tags,
            "content": content,
            "sig": "0" * 128,
        },
        "receivedAt": 1_735_689_601,
        "sourceType": source_type,
        "sourceInfo": source_info,
    }


def test_write_policy_kind_allowlist_and_required_tags() -> None:
    mod = _load_policy_module()
    policy = mod.WritePolicy(clock=lambda: 1000.0)

    # All 13 allowed kinds with valid required tags pass
    valid_cases = [
        (33003, [["d", "repo@rev"], ["t", "shardbee"]], "{}"),
        (33004, [["d", "repo"], ["t", "shardbee"]], "{}"),
        (2003, [["t", "shardbee"], ["x", "a" * 40]], "release"),
        (33005, [["d", "bid1"], ["t", "shardbee-bounty"]], "{}"),
        (33006, [["d", "bid1"], ["t", "shardbee-bounty"]], "{}"),
        (33007, [["d", "bid1:pk"], ["t", "shardbee-bounty"]], "{}"),
        (33008, [["d", "bid1:0:ch1"], ["t", "shardbee-bounty"]], "{}"),
        (33009, [["d", "ch1"], ["t", "shardbee-bounty"]], "{}"),
        (33010, [["d", "bid1:0:pk"], ["t", "shardbee-bounty"]], "{}"),
        (33011, [["d", "bid1:pay1"], ["t", "shardbee-bounty"]], "{}"),
        (33013, [["d", "voucher:bid1:0x" + "1" * 40 + ":1000000"], ["t", "shardbee-bounty"]], "{}"),
        (
            33012,
            [["d", "shardbee:curator:trust"], ["t", "shardbee-control"]],
            '{"schema":"shardbee.curator.trust.v1"}',
        ),
        (
            33012,
            [["d", "shardbee:curator:review"], ["t", "shardbee-control"]],
            '{"schema":"shardbee.curator.review.v1"}',
        ),
        (
            33012,
            [["d", "shardbee:curator:hf-imports"], ["t", "shardbee-control"]],
            '{"schema":"shardbee.curator.hf_imports.v1"}',
        ),
        (
            33012,
            [["d", "shardbee:crawler:status"], ["t", "shardbee-control"]],
            '{"schema":"shardbee.crawler.status.v1"}',
        ),
        (30000, [["d", "aliases"], ["alias", "llama", "b" * 64, "org/llama"]], ""),
        (30000, [["d", "aliases"], ["a", f"33004:{'b' * 64}:org/llama", "", "llama"]], ""),
        (30000, [["d", "aliases"]], ""),  # Empty replacement list clears aliases
    ]
    for i, (kind, tags, content) in enumerate(valid_cases):
        res = policy.evaluate(
            _make_req(
                kind=kind, tags=tags, content=content, pubkey=f"{i:064x}", ev_id=f"{i + 1:064x}"
            )
        )
        assert res["action"] == "accept", (kind, res)

    # Disallowed kinds (including Kind 5 deletion!) are rejected
    for bad_kind in (0, 1, 3, 4, 5, 7, 10002, 30023):
        res = policy.evaluate(
            _make_req(kind=bad_kind, tags=[["d", "x"], ["t", "shardbee"]], pubkey="c" * 64)
        )
        assert res["action"] == "reject", bad_kind

    # Missing required discovery tags or d-tags rejected
    assert policy.evaluate(_make_req(kind=33003, tags=[["d", "r@1"]]))["action"] == "reject"
    assert policy.evaluate(_make_req(kind=33003, tags=[["t", "shardbee"]]))["action"] == "reject"
    assert (
        policy.evaluate(_make_req(kind=33003, tags=[["d", "   "], ["t", "shardbee"]]))["action"]
        == "reject"
    )
    assert policy.evaluate(_make_req(kind=2003, tags=[["x", "a" * 40]]))["action"] == "reject"
    assert policy.evaluate(_make_req(kind=33005, tags=[["d", "b1"]]))["action"] == "reject"
    assert (
        policy.evaluate(_make_req(kind=33011, tags=[["t", "shardbee-bounty"]]))["action"]
        == "reject"
    )
    assert (
        policy.evaluate(_make_req(kind=33013, tags=[["d", "voucher:b1:0x" + "1" * 40 + ":1"]]))[
            "action"
        ]
        == "reject"
    )
    assert (
        policy.evaluate(_make_req(kind=33013, tags=[["t", "shardbee-bounty"]]))["action"]
        == "reject"
    )
    assert (
        policy.evaluate(
            _make_req(
                kind=33013,
                tags=[["d", "voucher:b1:0x" + "1" * 40 + ":1"], ["t", "shardbee-bounty"]],
                content="x" * (65 * 1024),
            )
        )["action"]
        == "reject"
    )

    # Kind 30000 rejects unrelated social follow lists, bad pubkeys, and non-empty content on empty list
    assert (
        policy.evaluate(_make_req(kind=30000, tags=[["d", "friends"], ["p", "b" * 64]]))["action"]
        == "reject"
    )
    assert (
        policy.evaluate(_make_req(kind=30000, tags=[["d", "bad"], ["alias", "m", "nothex", "r"]]))[
            "action"
        ]
        == "reject"
    )
    assert (
        policy.evaluate(_make_req(kind=30000, tags=[["d", "bad"]], content="random note"))["action"]
        == "reject"
    )


def test_write_policy_serialized_byte_caps_and_large_bounty_proof() -> None:
    mod = _load_policy_module()
    policy = mod.WritePolicy(clock=lambda: 1000.0)

    # 33003 <= 240 KiB accepted, > 240 KiB rejected
    ok_manifest = _make_req(
        kind=33003, tags=[["d", "m@1"], ["t", "shardbee"]], content="x" * (230 * 1024)
    )
    assert policy.evaluate(ok_manifest)["action"] == "accept"
    big_manifest = _make_req(
        kind=33003, tags=[["d", "m@2"], ["t", "shardbee"]], content="x" * (241 * 1024)
    )
    assert policy.evaluate(big_manifest)["action"] == "reject"

    # 33004 <= 64 KiB accepted, > 64 KiB rejected
    assert (
        policy.evaluate(
            _make_req(kind=33004, tags=[["d", "m"], ["t", "shardbee"]], content="x" * (60 * 1024))
        )["action"]
        == "accept"
    )
    assert (
        policy.evaluate(
            _make_req(kind=33004, tags=[["d", "m"], ["t", "shardbee"]], content="x" * (65 * 1024))
        )["action"]
        == "reject"
    )

    # 33009 allows 16 x 16 KiB base64 proof blocks (~350 KiB serialized <= 480 KiB cap)
    blocks = [base64.b64encode(bytes([i]) * 16384).decode("ascii") for i in range(16)]
    proof_content = json.dumps({"blocks": blocks})
    assert 340_000 < len(proof_content.encode("utf-8")) < 480 * 1024
    assert (
        policy.evaluate(
            _make_req(
                kind=33009, tags=[["d", "ch1"], ["t", "shardbee-bounty"]], content=proof_content
            )
        )["action"]
        == "accept"
    )
    assert (
        policy.evaluate(
            _make_req(
                kind=33009,
                tags=[["d", "ch2"], ["t", "shardbee-bounty"]],
                content="x" * (481 * 1024),
            )
        )["action"]
        == "reject"
    )


def test_write_policy_rate_limits_bounded_memory_and_fail_closed() -> None:
    mod = _load_policy_module()
    now = [100.0]
    policy = mod.WritePolicy(clock=lambda: now[0], max_buckets=32)

    # Per-pubkey burst=20 allowed, 21st rejected until clock advances
    for i in range(20):
        r = policy.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", f"r{i}"], ["t", "shardbee"]],
                pubkey="d" * 64,
                source_info=f"203.0.113.{(i % 200) + 1}:1234",
            )
        )
        assert r["action"] == "accept"
    r_lim = policy.evaluate(
        _make_req(
            kind=33004,
            tags=[["d", "r21"], ["t", "shardbee"]],
            pubkey="d" * 64,
            source_info="198.51.100.9:1234",
        )
    )
    assert r_lim["action"] == "reject" and "rate-limited" in r_lim["msg"]

    # Advance 2 seconds -> refills tokens -> accepted again
    now[0] += 2.0
    assert (
        policy.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", "r22"], ["t", "shardbee"]],
                pubkey="d" * 64,
                source_info="198.51.100.10:1234",
            )
        )["action"]
        == "accept"
    )

    # Per-IP burst=40 across distinct pubkeys allowed, 41st rejected
    p_ip = mod.WritePolicy(clock=lambda: 500.0, max_buckets=64)
    for i in range(40):
        assert (
            p_ip.evaluate(
                _make_req(
                    kind=33004,
                    tags=[["d", f"ip{i}"], ["t", "shardbee"]],
                    pubkey=f"{i + 1:064x}",
                    source_info="198.51.100.55:9000",
                )
            )["action"]
            == "accept"
        )
    r_ip_lim = p_ip.evaluate(
        _make_req(
            kind=33004,
            tags=[["d", "ip41"], ["t", "shardbee"]],
            pubkey="f" * 64,
            source_info="198.51.100.55:9001",
        )
    )
    assert r_ip_lim["action"] == "reject" and "IP" in r_ip_lim["msg"]

    # Bucket count stays strictly bounded under key spray
    p_mem = mod.WritePolicy(clock=lambda: 100.0, max_buckets=10)
    for i in range(50):
        p_mem.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", "m"], ["t", "shardbee"]],
                pubkey=f"{i + 1:064x}",
                source_info=f"203.0.113.{i + 1}:1000",
            )
        )
    assert len(p_mem.pubkey_buckets) <= 10
    assert len(p_mem.ip_buckets) <= 10

    # Fail-closed on malformed JSON / bad request types
    assert policy.evaluate_line("{broken")["action"] == "reject"
    assert policy.evaluate("not-a-dict")["action"] == "reject"
    assert policy.evaluate({"type": "other", "event": {"id": "1" * 64}})["action"] == "reject"

    # End-to-end subprocess JSONL verification
    lines = "\n".join(
        [
            "{not-json",
            json.dumps(_make_req(kind=5, tags=[["e", "a" * 64]], ev_id="2" * 64)),
            json.dumps(
                _make_req(kind=33003, tags=[["d", "ok@1"], ["t", "shardbee"]], ev_id="3" * 64)
            ),
        ]
    )
    proc = subprocess.run(
        [sys.executable, str(POLICY_PATH)],
        input=lines + "\n",
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    outs = [json.loads(ln) for ln in proc.stdout.strip().splitlines()]
    assert len(outs) == 3
    assert outs[0]["action"] == "reject"
    assert outs[1]["id"] == "2" * 64 and outs[1]["action"] == "reject"
    assert outs[2]["id"] == "3" * 64 and outs[2]["action"] == "accept"


def test_static_deploy_configs_match_m8_invariants() -> None:
    # 1. Relay Dockerfile: pinned prebuilt strfry digest (no C++ compile), python3, idempotent strfry user/db, non-root USER strfry
    df = (REPO_ROOT / "deploy" / "relay" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM ghcr.io/hoytech/strfry@sha256:" in df
    assert "python3" in df
    assert "adduser -D -h /app -s /bin/sh strfry" in df
    assert "mkdir -p /app/strfry-db" in df
    assert "USER strfry" in df
    assert "g++" not in df and "make setup-golpe" not in df

    # 2. strfry.conf required settings
    conf = (REPO_ROOT / "deploy" / "relay" / "strfry.conf").read_text(encoding="utf-8")
    for required in (
        'bind = "0.0.0.0"',
        "port = 7777",
        'realIpHeader = "x-real-ip"',
        "autoPingSeconds = 30",
        "maxEventSize = 524288",
        "maxWebsocketPayloadSize = 589824",
        "rejectEventsNewerThanSeconds = 600",
        "maxSubsPerConnection = 20",
        "maxFilterLimit = 500",
        'name = "ShardBee Relay"',
        'nips = "[1,11,33,35,51]"',
        'plugin = "/app/write_policy.py"',
    ):
        assert required in conf, f"missing {required!r} in strfry.conf"


def test_write_policy_accepts_ext_btv1_manifests_and_refs_unchanged() -> None:
    """M9 Step 3 regression: deploy/relay/write_policy.py accepts ext-btv1-1 Kind 33003/33004 unchanged."""
    from shardbee.manifest import build_ext_v1_manifest, build_refs_event
    from shardbee.nostr.keys import KeyPair

    mod = _load_policy_module()
    policy = mod.WritePolicy(clock=lambda: 2000.0)
    kp = KeyPair.generate()
    btih = "7" * 40

    ev_m, _ = build_ext_v1_manifest(
        kp,
        repo="mistralai/Mistral-Small-3-Instruct",
        btih=btih,
        license_spdx="Apache-2.0",
        files=[{"path": "consolidated.safetensors", "size": 1024, "role": "weights"}],
        trackers=["https://tracker.shardbee.com/announce"],
        ext={"source": "official", "summary": "Official Mistral magnet drop"},
        created_at=1_735_689_600,
    )
    ev_r = build_refs_event(
        kp,
        "mistralai/Mistral-Small-3-Instruct",
        {"main": btih},
        created_at=1_735_689_601,
    )
    for ev in (ev_m, ev_r):
        res = policy.evaluate(
            {
                "type": "new",
                "event": ev.to_dict(),
                "receivedAt": 1_735_689_602,
                "sourceType": "IP4",
                "sourceInfo": "203.0.113.42:12345",
            }
        )
        assert res["action"] == "accept", res

    # Magnet-only (files: []) ext-btv1-1 event is also accepted cleanly.
    ev_empty, _ = build_ext_v1_manifest(
        kp,
        repo="mistralai/Mistral-Magnet-Only",
        btih="8" * 40,
        license_spdx="Apache-2.0",
        files=[],
        trackers=["https://tracker.shardbee.com/announce"],
        created_at=1_735_689_602,
    )
    res_empty = policy.evaluate(
        {
            "type": "new",
            "event": ev_empty.to_dict(),
            "receivedAt": 1_735_689_603,
            "sourceType": "IP4",
            "sourceInfo": "203.0.113.42:12346",
        }
    )
    assert res_empty["action"] == "accept", res_empty


def test_write_policy_kind_33012_closed_slots_tags_and_cap() -> None:
    """M10 D1: Kind 33012 allows only closed 4 d-slots, no p-tags, matching schema, and <= 64 KiB."""
    from shardbee.curator import (
        build_crawler_status_event,
        build_curator_hf_imports_event,
        build_curator_review_event,
        build_curator_trust_event,
    )
    from shardbee.nostr.keys import KeyPair

    mod = _load_policy_module()
    policy = mod.WritePolicy(clock=lambda: 3000.0)
    kp = KeyPair.generate()

    ev_trust, _ = build_curator_trust_event(
        kp,
        verified_creators={kp.pubkey_hex: "Mistral AI"},
        trusted_crawlers=[kp.pubkey_hex],
        created_at=1_735_689_600,
    )
    ev_rev, _ = build_curator_review_event(
        kp,
        [
            {
                "crawler": kp.pubkey_hex,
                "btih": "a" * 40,
                "candidate_sha256": "b" * 64,
                "action": "approve",
                "license": "Apache-2.0",
                "decided_at": 1_735_689_601,
            }
        ],
        created_at=1_735_689_601,
    )
    ev_hf, _ = build_curator_hf_imports_event(
        kp,
        [
            {
                "crawler": kp.pubkey_hex,
                "request_id": "req-1",
                "repo": "google/gemma-4-12B",
                "revision": "main",
                "requested_at": 1_735_689_602,
            }
        ],
        created_at=1_735_689_602,
    )
    ev_st, _ = build_crawler_status_event(
        kp,
        pending_total=0,
        hf_budget={"day": "2026-12-16", "used_bytes": 0, "limit_bytes": 400_000_000_000},
        created_at=1_735_689_603,
    )
    for idx, ev in enumerate((ev_trust, ev_rev, ev_hf, ev_st)):
        res = policy.evaluate(
            {
                "type": "new",
                "event": ev.to_dict(),
                "receivedAt": 1_735_689_604 + idx,
                "sourceType": "IP4",
                "sourceInfo": "203.0.113.77:55555",
            }
        )
        assert res["action"] == "accept", res

    # Unlisted d-slot rejected
    assert (
        policy.evaluate(
            _make_req(
                kind=33012,
                tags=[["d", "shardbee:curator:evil"], ["t", "shardbee-control"]],
                content='{"schema":"shardbee.curator.trust.v1"}',
            )
        )["action"]
        == "reject"
    )
    # p-tag rejected (zero notification spam)
    assert (
        policy.evaluate(
            _make_req(
                kind=33012,
                tags=[
                    ["d", "shardbee:curator:trust"],
                    ["t", "shardbee-control"],
                    ["p", "b" * 64],
                ],
                content='{"schema":"shardbee.curator.trust.v1"}',
            )
        )["action"]
        == "reject"
    )
    # Missing shardbee-control tag rejected
    assert (
        policy.evaluate(
            _make_req(
                kind=33012,
                tags=[["d", "shardbee:curator:trust"]],
                content='{"schema":"shardbee.curator.trust.v1"}',
            )
        )["action"]
        == "reject"
    )
    # Mismatched schema rejected
    assert (
        policy.evaluate(
            _make_req(
                kind=33012,
                tags=[["d", "shardbee:curator:trust"], ["t", "shardbee-control"]],
                content='{"schema":"shardbee.curator.review.v1"}',
            )
        )["action"]
        == "reject"
    )
    # Oversize (> 64 KiB) rejected
    big_content = json.dumps({"schema": "shardbee.curator.trust.v1", "pad": "x" * (65 * 1024)})
    assert (
        policy.evaluate(
            _make_req(
                kind=33012,
                tags=[["d", "shardbee:curator:trust"], ["t", "shardbee-control"]],
                content=big_content,
            )
        )["action"]
        == "reject"
    )
    # Kind 5 still strictly forbidden
    assert policy.evaluate(_make_req(kind=5, tags=[["e", "a" * 64]]))["action"] == "reject"


def test_pr4_relay_storage_guard_byte_buckets_ipv6_prefix_and_strfry_conf(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """PR4 (#6/#45): strfry mapsize=20GiB + scrubbed comment, IPv6 /64 + IPv4-mapped unwrap, byte buckets, cached storage guard."""
    conf = (REPO_ROOT / "deploy" / "relay" / "strfry.conf").read_text(encoding="utf-8")
    assert "mapsize = 21474836480" in conf
    assert "reverse proxy" in conf.lower()

    mod = _load_policy_module()
    # #45: IPv6 /64 prefix keying and IPv4-mapped IPv6 unwrapping
    assert mod.normalize_source_ip("IP6", "2001:db8:abcd:1::1") == "2001:db8:abcd:1::/64"
    assert mod.normalize_source_ip("IP6", "[2001:db8:abcd:1::beef]:54321") == "2001:db8:abcd:1::/64"
    assert mod.normalize_source_ip("IP6", "::ffff:203.0.113.10") == "203.0.113.10"
    assert mod.normalize_source_ip("IP4", "203.0.113.10:12345") == "203.0.113.10"

    # Rotating IPv6 addresses inside one /64 share the same 40-event burst bucket!
    p_v6 = mod.WritePolicy(clock=lambda: 1000.0, storage_probe=lambda: (0, 100 * mod.GIB))
    for i in range(40):
        r = p_v6.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", f"v6-{i}"], ["t", "shardbee"]],
                pubkey=f"{i + 1:064x}",
                source_type="IP6",
                source_info=f"[2001:db8:abcd:1::{i + 1:x}]:9000",
            )
        )
        assert r["action"] == "accept"
    r_v6_lim = p_v6.evaluate(
        _make_req(
            kind=33004,
            tags=[["d", "v6-41"], ["t", "shardbee"]],
            pubkey="f" * 64,
            source_type="IP6",
            source_info="[2001:db8:abcd:1::9999]:9001",
        )
    )
    assert r_v6_lim["action"] == "reject" and "IP" in r_v6_lim["msg"]

    # #6: Per-IP byte bucket (burst 2 MiB) stops 400 KiB Kind 33009 proofs after 5 events (~2 MiB)
    # without draining global byte bucket (burst 8 MiB) for a distinct IP!
    big_proof = "p" * (400 * 1024)
    p_bytes = mod.WritePolicy(clock=lambda: 2000.0, storage_probe=lambda: (0, 100 * mod.GIB))
    for i in range(5):
        assert (
            p_bytes.evaluate(
                _make_req(
                    kind=33009,
                    tags=[["d", f"ch-{i}"], ["t", "shardbee-bounty"]],
                    content=big_proof,
                    pubkey=f"{i + 10:064x}",
                    source_type="IP6",
                    source_info=f"2001:db8:1111:1::{i + 1}",
                )
            )["action"]
            == "accept"
        )
    # 6th ~400 KiB proof from same /64 exceeds 2 MiB IP byte burst
    r_ip_b = p_bytes.evaluate(
        _make_req(
            kind=33009,
            tags=[["d", "ch-over"], ["t", "shardbee-bounty"]],
            content=big_proof,
            pubkey="e" * 64,
            source_type="IP6",
            source_info="2001:db8:1111:1::ff",
        )
    )
    assert r_ip_b["action"] == "reject" and "byte quota" in r_ip_b["msg"]

    # Global byte bucket (8 MiB burst): 15 more 400 KiB proofs from distinct /64s (total 20*400KiB = 8 MiB)
    # fit, and the 21st hits the global byte quota!
    accepted_global = 0
    for i in range(20):
        res_g = p_bytes.evaluate(
            _make_req(
                kind=33009,
                tags=[["d", f"gl-{i}"], ["t", "shardbee-bounty"]],
                content=big_proof,
                pubkey=f"{i + 100:064x}",
                source_type="IP4",
                source_info=f"198.51.100.{i + 1}:4000",
            )
        )
        if res_g["action"] == "accept":
            accepted_global += 1
        else:
            assert "global" in res_g["msg"]
            break
    assert 14 <= accepted_global <= 15

    # #6: Storage admission guard: refuses DB > 16 GiB or free < 2 GiB, cached <= 30s, env-overridable!
    now = [100.0]
    probe_state = [(17 * mod.GIB, 50 * mod.GIB)]
    probe_calls = [0]

    def _probe() -> tuple[int, int]:
        probe_calls[0] += 1
        return probe_state[0]

    p_disk = mod.WritePolicy(clock=lambda: now[0], storage_probe=_probe)
    req_ok = _make_req(kind=33004, tags=[["d", "disk"], ["t", "shardbee"]])
    r1 = p_disk.evaluate(req_ok)
    assert r1["action"] == "reject" and "DB size" in r1["msg"]
    assert probe_calls[0] == 1
    # Within 30s TTL -> uses cached result without re-probing
    now[0] += 10.0
    probe_state[0] = (1 * mod.GIB, 50 * mod.GIB)
    assert p_disk.evaluate(req_ok)["action"] == "reject"
    assert probe_calls[0] == 1
    # After 30s TTL -> re-probes and accepts!
    now[0] += 21.0
    assert p_disk.evaluate(req_ok)["action"] == "accept"
    assert probe_calls[0] == 2
    # Free space < 2 GiB -> rejects after TTL!
    now[0] += 31.0
    probe_state[0] = (1 * mod.GIB, 1 * mod.GIB)
    r_free = p_disk.evaluate(req_ok)
    assert r_free["action"] == "reject" and "free space" in r_free["msg"]

    # Env override check on a real disposable temp directory
    db_dir = tmp_path / "strfry-db"
    db_dir.mkdir()
    (db_dir / "data.mdb").write_bytes(b"x" * 2048)
    monkeypatch.setenv("SHARDBEE_RELAY_DB_DIR", str(db_dir))
    monkeypatch.setenv("SHARDBEE_RELAY_MAX_DB_BYTES", "1024")
    monkeypatch.setenv("SHARDBEE_RELAY_MIN_FREE_BYTES", "0")
    p_env = mod.WritePolicy(clock=lambda: 500.0)
    r_env = p_env.evaluate(req_ok)
    assert r_env["action"] == "reject" and "DB size" in r_env["msg"]

    # #18: Sparse LMDB file uses allocated disk blocks (st_blocks * 512), not virtual st_size
    sparse_dir = tmp_path / "sparse-db"
    sparse_dir.mkdir()
    sparse_f = sparse_dir / "data.mdb"
    with sparse_f.open("wb") as fp:
        fp.truncate(10 * 1024 * 1024)
    measured_db, _ = mod._measure_db_and_free(str(sparse_dir), explicit=True)
    assert measured_db < 1024 * 1024


def test_m13_write_policy_replication_exemption_and_boundaries() -> None:
    """M13 Step 3: Sync/Stream/Import skip rate/byte buckets and max_db_bytes ONLY; keep kind/size/schema/min_free_bytes."""
    mod = _load_policy_module()
    now = [1000.0]
    probe_state = [(17 * mod.GIB, 10 * mod.GIB)]  # > 16 GiB DB cap, >= 2 GiB free

    policy = mod.WritePolicy(clock=lambda: now[0], storage_probe=lambda: probe_state[0])

    # 1. Public IP4/IP6 rejected by max_db_bytes while Sync/Stream/Import are accepted
    ip_req = _make_req(
        kind=33004,
        tags=[["d", "m1"], ["t", "shardbee"]],
        source_type="IP4",
        source_info="203.0.113.10:1234",
    )
    r_ip = policy.evaluate(ip_req)
    assert r_ip["action"] == "reject" and "DB size" in r_ip["msg"]

    for stype in ("Sync", "Stream", "Import"):
        r_rep = policy.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", f"rep-{stype}"], ["t", "shardbee"]],
                source_type=stype,
                source_info="ws://peer.example:7777",
            )
        )
        assert r_rep["action"] == "accept", (stype, r_rep)

    # Forged / non-exact sourceType (e.g. lowercase 'sync', or IP4 with sourceInfo='Sync') is NOT exempt!
    for bad_stype, bad_info in (
        ("sync", "ws://peer.example:7777"),
        ("IP4", "Sync"),
        ("IP6", "Stream"),
    ):
        r_forged = policy.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", "forged"], ["t", "shardbee"]],
                source_type=bad_stype,
                source_info=bad_info,
            )
        )
        assert r_forged["action"] == "reject", (bad_stype, bad_info, r_forged)

    # 2. Replication skips per-pubkey, per-IP, and global rate/byte buckets WITHOUT depleting public buckets!
    now[0] += 35.0
    probe_state[0] = (1 * mod.GIB, 10 * mod.GIB)  # healthy disk
    big_proof = "p" * (400 * 1024)
    for i in range(45):
        r_burst = policy.evaluate(
            _make_req(
                kind=33009,
                tags=[["d", f"ch-{i}"], ["t", "shardbee-bounty"]],
                content=big_proof,
                pubkey="a" * 64,
                source_type="Sync" if i % 2 == 0 else "Stream",
                source_info="ws://peer.example:7777",
            )
        )
        assert r_burst["action"] == "accept", (i, r_burst)

    # Same pubkey via public IP4 still gets full untouched public quota (burst=20)
    for i in range(20):
        r_pub = policy.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", f"pub-{i}"], ["t", "shardbee"]],
                pubkey="a" * 64,
                source_type="IP4",
                source_info=f"203.0.113.{i + 1}:4000",
            )
        )
        assert r_pub["action"] == "accept", (i, r_pub)
    r_pub_over = policy.evaluate(
        _make_req(
            kind=33004,
            tags=[["d", "pub-21"], ["t", "shardbee"]],
            pubkey="a" * 64,
            source_type="IP4",
            source_info="198.51.100.21:4000",
        )
    )
    assert r_pub_over["action"] == "reject" and "rate-limited" in r_pub_over["msg"]

    # 3. Replication STILL enforces Kind allowlist (Kind 5 rejected!), size caps, tags, schema!
    for stype in ("Sync", "Stream", "Import"):
        assert (
            policy.evaluate(
                _make_req(kind=5, tags=[["e", "a" * 64]], source_type=stype, source_info="")
            )["action"]
            == "reject"
        )
        assert (
            policy.evaluate(
                _make_req(kind=1, tags=[["t", "shardbee"]], source_type=stype, source_info="")
            )["action"]
            == "reject"
        )
        assert (
            policy.evaluate(
                _make_req(
                    kind=33004,
                    tags=[["d", "m"], ["t", "shardbee"]],
                    content="x" * (65 * 1024),
                    source_type=stype,
                    source_info="",
                )
            )["action"]
            == "reject"
        )
        assert (
            policy.evaluate(
                _make_req(
                    kind=33003,
                    tags=[["d", "missing-t"]],
                    source_type=stype,
                    source_info="",
                )
            )["action"]
            == "reject"
        )
        assert (
            policy.evaluate(
                _make_req(
                    kind=33012,
                    tags=[["d", "shardbee:curator:trust"], ["t", "shardbee-control"]],
                    content='{"schema":"wrong.schema"}',
                    source_type=stype,
                    source_info="",
                )
            )["action"]
            == "reject"
        )

    # 4. Replication STILL enforces min_free_bytes floor — even when db_bytes ALSO exceeds max_db_bytes!
    now[0] += 35.0
    probe_state[0] = (18 * mod.GIB, 1 * mod.GIB)  # BOTH over DB cap AND below 2 GiB free reserve!
    # First evaluate an IP4 event to populate disk cache
    r_ip_both = policy.evaluate(ip_req)
    assert r_ip_both["action"] == "reject" and "DB size" in r_ip_both["msg"]
    # Cached check for Sync/Stream/Import MUST STILL reject on free space reserve!
    for stype in ("Sync", "Stream", "Import"):
        r_low_free = policy.evaluate(
            _make_req(
                kind=33004,
                tags=[["d", "low-disk"], ["t", "shardbee"]],
                source_type=stype,
                source_info="",
            )
        )
        assert r_low_free["action"] == "reject" and "free space" in r_low_free["msg"]


def test_m13_relay_strfry_conf_negentropy_and_dockerfile_entrypoint() -> None:
    """M13 Step 3: strfry.conf enables negentropy (500000), Dockerfile uses entrypoint.py."""
    conf = (REPO_ROOT / "deploy" / "relay" / "strfry.conf").read_text(encoding="utf-8")
    assert "rejectEventsOlderThanSeconds = 94608000" in conf
    neg_block = conf.split("negentropy {", 1)[1].split("}", 1)[0]
    assert "enabled = true" in neg_block
    assert "maxSyncEvents = 500000" in neg_block

    df = (REPO_ROOT / "deploy" / "relay" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY deploy/relay/entrypoint.py /app/entrypoint.py" in df
    assert 'ENTRYPOINT ["python3", "/app/entrypoint.py"]' in df


def test_m13_relay_entrypoint_control_flow_with_fake_strfry(tmp_path: Path) -> None:
    """M13 Step 3: fake strfry tests startup sync timeout, relay supervision, stream backoff, periodic sync, env-only peers."""
    import os
    import signal
    import time

    entrypoint_path = REPO_ROOT / "deploy" / "relay" / "entrypoint.py"
    fake_strfry = tmp_path / "fake_strfry.py"
    fake_strfry.write_text(
        """#!/usr/bin/env python3
import json
import os
import signal
import sys
import time

log_path = os.environ["FAKE_STRFRY_LOG"]
mode = os.environ.get("FAKE_STRFRY_MODE", "normal")
state_dir = os.environ["FAKE_STRFRY_STATE"]


def record(event, extra=None):
    rec = {"ts": time.monotonic(), "pid": os.getpid(), "argv": sys.argv[1:], "event": event}
    if extra:
        rec.update(extra)
    with open(log_path, "a", encoding="utf-8") as fp:
        fp.write(json.dumps(rec) + "\\n")


def bump(name):
    p = os.path.join(state_dir, name)
    n = 0
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as fp:
            n = int(fp.read().strip() or "0")
    n += 1
    with open(p, "w", encoding="utf-8") as fp:
        fp.write(str(n))
    return n


args = sys.argv[1:]
if len(args) >= 2 and args[0] == "stream" and args[1] == "--help":
    record("stream_help")
    if mode == "no_stream":
        sys.stderr.write("unknown command: stream\\n")
        raise SystemExit(1)
    print("usage: strfry stream <url> --dir <up|down|both>")
    raise SystemExit(0)

# Strip --config <path>
cmd_args = args[2:] if len(args) >= 2 and args[0] == "--config" else args
subcmd = cmd_args[0] if cmd_args else ""

stop = False


def _on_term(_sig, _frame):
    global stop
    stop = True


signal.signal(signal.SIGTERM, _on_term)
signal.signal(signal.SIGINT, _on_term)

if subcmd == "sync":
    n = bump("sync_count")
    record("sync_start", {"n": n})
    if mode == "startup_hang" and n == 1:
        while not stop:
            time.sleep(0.05)
        record("sync_terminated", {"n": n})
        raise SystemExit(143)
    if mode == "unreachable":
        record("sync_fail", {"n": n})
        raise SystemExit(1)
    if mode == "normal" and n == 2:
        # Last longer than SHARDBEE_RELAY_SYNC_INTERVAL_S (0.15s) so overlap would fail the test
        time.sleep(0.25)
    elif mode == "normal" and n >= 3:
        time.sleep(0.05)
    record("sync_ok", {"n": n})
    raise SystemExit(0)

if subcmd == "stream":
    n = bump("stream_count")
    record("stream_start", {"n": n})
    if mode == "normal" and n == 1:
        # Exit once to verify restart with backoff
        record("stream_drop", {"n": n})
        raise SystemExit(1)
    while not stop:
        time.sleep(0.05)
    record("stream_stopped", {"n": n})
    raise SystemExit(0)

if subcmd == "relay":
    record("relay_start")
    if mode == "relay_crash":
        time.sleep(0.15)
        record("relay_crash")
        raise SystemExit(42)
    while not stop:
        time.sleep(0.05)
    record("relay_stopped")
    raise SystemExit(0)

if subcmd == "export":
    record("export", {"cmd_args": cmd_args})
    print('{"id":"demo"}')
    raise SystemExit(0)

record("unknown", {"cmd_args": cmd_args})
raise SystemExit(2)
""",
        encoding="utf-8",
    )
    fake_strfry.chmod(0o755)

    def _run_case(
        name: str,
        *,
        mode: str,
        peer: str | None,
        wait_for: Any,
        send_sigterm: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, list[dict[str, Any]], str]:
        case_dir = tmp_path / name
        case_dir.mkdir()
        log_file = case_dir / "events.jsonl"
        env = {
            "HOME": str(case_dir),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "SHARDBEE_STRFRY_BIN": str(fake_strfry),
            "SHARDBEE_STRFRY_CONFIG": str(REPO_ROOT / "deploy" / "relay" / "strfry.conf"),
            "SHARDBEE_RELAY_SYNC_INTERVAL_S": "0.15",
            "SHARDBEE_RELAY_STARTUP_SYNC_TIMEOUT_S": "0.3",
            "SHARDBEE_RELAY_SYNC_TIMEOUT_S": "1.0",
            "SHARDBEE_RELAY_STREAM_BACKOFF_MIN_S": "0.35",
            "SHARDBEE_RELAY_STREAM_BACKOFF_MAX_S": "0.7",
            "FAKE_STRFRY_LOG": str(log_file),
            "FAKE_STRFRY_STATE": str(case_dir),
            "FAKE_STRFRY_MODE": mode,
        }
        if peer is not None:
            env["SHARDBEE_RELAY_SYNC_PEER"] = peer
        if extra_env:
            env.update(extra_env)

        proc = subprocess.Popen(
            [sys.executable, str(entrypoint_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:

            def _read_events() -> list[dict[str, Any]]:
                if not log_file.is_file():
                    return []
                return [
                    json.loads(ln)
                    for ln in log_file.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]

            deadline = time.monotonic() + 8.0
            events: list[dict[str, Any]] = []
            while time.monotonic() < deadline:
                events = _read_events()
                if wait_for(events, proc):
                    break
                time.sleep(0.05)
            else:
                raise AssertionError(f"case {name} timed out; events={events}")

            if send_sigterm and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            _out, err = proc.communicate(timeout=10)
            return int(proc.returncode or 0), _read_events(), err
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    # 1. Normal peer sync: startup sync before relay, stream restarts on exit with backoff, slow periodic sync never overlaps, clean SIGTERM exit
    rc1, ev1, _err1 = _run_case(
        "normal",
        mode="normal",
        peer="ws://peer-relay.example:7777",
        wait_for=lambda evs, _p: (
            any(e["event"] == "stream_start" and e.get("n", 0) >= 2 for e in evs)
            and any(e["event"] == "sync_ok" and e.get("n", 0) >= 3 for e in evs)
        ),
    )
    assert rc1 == 0
    kinds1 = [e["event"] for e in ev1]
    assert kinds1.index("sync_start") < kinds1.index("relay_start")
    assert any(
        e["event"] == "sync_start"
        and e["argv"][-3:] == ["ws://peer-relay.example:7777", "--dir", "down"]
        for e in ev1
    )
    assert any(
        e["event"] == "stream_start"
        and e["argv"][-3:] == ["ws://peer-relay.example:7777", "--dir", "down"]
        for e in ev1
    )
    # Stream restart waits at least backoff_min (0.35s, comfortably above 0.1s poll jitter) after drop
    drop1 = next(e for e in ev1 if e["event"] == "stream_drop" and e.get("n") == 1)
    start2 = next(e for e in ev1 if e["event"] == "stream_start" and e.get("n") == 2)
    assert start2["ts"] - drop1["ts"] >= 0.30
    # Periodic syncs never overlap even when sync #2 lasts longer than sync_interval_s (0.25s > 0.15s)
    sync_seq = [e["event"] for e in ev1 if e["event"] in ("sync_start", "sync_ok")]
    assert len(sync_seq) >= 6
    for i in range(0, len(sync_seq) - 1, 2):
        assert sync_seq[i] == "sync_start" and sync_seq[i + 1] == "sync_ok"

    # 2. Startup sync hang is bounded by timeout and relay still boots!
    rc2, ev2, err2 = _run_case(
        "startup_hang",
        mode="startup_hang",
        peer="ws://peer-relay.example:7777",
        wait_for=lambda evs, _p: any(e["event"] == "relay_start" for e in evs),
    )
    assert rc2 == 0
    assert "timed out" in err2
    assert any(e["event"] == "relay_start" for e in ev2)

    # 3. Unreachable peer on startup & periodic sync is never fatal and keeps retrying
    rc3, ev3, err3 = _run_case(
        "unreachable",
        mode="unreachable",
        peer="ws://peer-relay.example:7777",
        wait_for=lambda evs, _p: (
            any(e["event"] == "relay_start" for e in evs)
            and sum(1 for e in evs if e["event"] == "sync_fail") >= 2
        ),
    )
    assert rc3 == 0
    assert "peer unreachable" in err3
    assert sum(1 for e in ev3 if e["event"] == "sync_fail") >= 2

    # 4. Binary without `stream` support falls back to periodic sync only
    rc4, ev4, err4 = _run_case(
        "no_stream",
        mode="no_stream",
        peer="ws://peer-relay.example:7777",
        wait_for=lambda evs, _p: any(e["event"] == "sync_ok" and e.get("n", 0) >= 2 for e in evs),
    )
    assert rc4 == 0
    assert "periodic sync only" in err4
    assert not any(e["event"] == "stream_start" for e in ev4)

    # 5. Relay crash -> entrypoint exits with relay's exit code and tears down helpers
    rc5, ev5, _err5 = _run_case(
        "relay_crash",
        mode="relay_crash",
        peer="ws://peer-relay.example:7777",
        wait_for=lambda _evs, p: p.poll() is not None,
        send_sigterm=False,
    )
    assert rc5 == 42
    assert any(e["event"] == "relay_crash" for e in ev5)

    # 6. No peer env -> standalone relay only (zero sync/stream calls; peers come only from env)
    rc6, ev6, _err6 = _run_case(
        "no_peer",
        mode="normal",
        peer=None,
        wait_for=lambda evs, _p: any(e["event"] == "relay_start" for e in evs),
    )
    assert rc6 == 0
    assert all(e["event"] in ("relay_start", "relay_stopped") for e in ev6)

    # 7. M13-R1 Item 9: CLI arguments execv strfry directly (bypassing supervision / sync)
    exec_dir = tmp_path / "exec_override"
    exec_dir.mkdir()
    exec_log = exec_dir / "events.jsonl"
    exec_env = {
        "HOME": str(exec_dir),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "SHARDBEE_STRFRY_BIN": str(fake_strfry),
        "SHARDBEE_RELAY_SYNC_PEER": "ws://peer-relay.example:7777",
        "FAKE_STRFRY_LOG": str(exec_log),
        "FAKE_STRFRY_STATE": str(exec_dir),
        "FAKE_STRFRY_MODE": "normal",
    }
    res_exec = subprocess.run(
        [
            sys.executable,
            str(entrypoint_path),
            "--config",
            str(REPO_ROOT / "deploy" / "relay" / "strfry.conf"),
            "export",
        ],
        capture_output=True,
        text=True,
        env=exec_env,
        timeout=10,
        check=False,
    )
    assert res_exec.returncode == 0, res_exec.stderr
    assert '{"id":"demo"}' in res_exec.stdout
    exec_evs = [
        json.loads(ln) for ln in exec_log.read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    assert [e["event"] for e in exec_evs] == ["export"]
