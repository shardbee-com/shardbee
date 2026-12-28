"""Deterministic in-memory --demo showcase generator (D7; zero libtorrent, zero openface.co)."""

from __future__ import annotations

import functools
import hashlib
import io
import json
import struct
from typing import Any

from shardbee import safety
from shardbee.bounty.events import (
    build_attestation,
    build_bounty_offer,
    build_settlement,
    build_slot_assignment,
    manifest_digest,
)
from shardbee.catalog.indexer import CatalogIndexer
from shardbee.constants import (
    DATASET_MANIFEST_SCHEMA,
    MANIFEST_SCHEMA,
    PROFILE_NATIVE,
    PROFILE_OF_CANONICAL,
    PROFILE_PF_HYBRID,
)
from shardbee.curator import build_curator_review_event
from shardbee.manifest import (
    build_manifest_event,
    build_refs_event,
    derive_native_revision,
    make_torrent_file_entry,
    sort_manifest_files,
)
from shardbee.nostr.event import Event
from shardbee.nostr.keys import KeyPair
from shardbee.torrent.of_canonical import of_piece_length, of_torrent_name, pack_of_sources
from shardbee.torrent.profile import (
    finalize_hybrid_torrent,
    hash_sources_once,
    piece_length,
    profile_torrent_name,
    torrent_order,
)

DEMO_BASE_TS = 1_735_689_600  # 2025-01-01T00:00:00Z
DEMO_FUTURE_END_AT = 2_082_758_400  # 2036-01-01T00:00:00Z
DEMO_TRACKERS = [
    "https://tracker.shardbee.example/announce",
    "udp://tracker.shardbee.example:6969/announce",
]


def demo_keypair(label: str) -> KeyPair:
    return KeyPair.from_hex(hashlib.sha256(f"shardbee-demo-v1:{label}".encode()).hexdigest())


def _aux(label: str) -> bytes:
    return hashlib.sha256(f"shardbee-demo-v1:aux:{label}".encode()).digest()


def _h64(label: str) -> str:
    return hashlib.sha256(f"shardbee-demo-v1:{label}".encode()).hexdigest()


def _make_safetensors(seed: str, tensor: str = "model.weight", elems: int = 32) -> bytes:
    nbytes = elems * 2
    hdr = json.dumps(
        {
            "__metadata__": {"format": "pt", "demo_seed": seed},
            tensor: {"dtype": "F16", "shape": [elems], "data_offsets": [0, nbytes]},
        },
        separators=(",", ":"),
    ).encode()
    hdr += b" " * ((-len(hdr)) % 8)
    raw = (hashlib.sha256(seed.encode()).digest() * ((nbytes // 32) + 1))[:nbytes]
    out = struct.pack("<Q", len(hdr)) + hdr + raw
    safety.validate_file_bytes("model.safetensors", out)
    return out


def _make_gguf(seed: str) -> bytes:
    out = (
        b"GGUF"
        + struct.pack("<IQQ", 3, 2, 1)
        + hashlib.sha256(f"gguf:{seed}".encode()).digest() * 4
    )
    safety.validate_file_bytes("model.gguf", out)
    return out


def _make_json(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def _pack_model(
    kp: KeyPair,
    *,
    repo: str,
    lic: str,
    files_map: dict[str, bytes],
    created_at: int,
    label: str,
    summary: str,
    role: str = "own",
    commit: str | None = None,
    parent_rev: str | None = None,
    inline: bool = True,
) -> tuple[Event, dict[str, Any]]:
    rel_paths = sorted(files_map, key=lambda p: torrent_order(p.split("/")))
    safety.validate_path_set(rel_paths)
    roles = {p: safety.validate_file_bytes(p, files_map[p]) for p in rel_paths}
    sources = [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rel_paths]
    total_sz = sum(len(files_map[p]) for p in rel_paths)

    if role == "own" and commit is None:
        hashed = hash_sources_once(
            sources, piece_length(total_sz), compute_sums=True, pad_style="pf"
        )
        f_entries = [
            {
                "path": p,
                "size": hashed.file_sizes[p],
                "sha256": hashed.file_hashes[p],
                "role": roles[p],
                **({"pieces_root": hashed.file_roots[p].hex()} if hashed.file_sizes[p] > 0 else {}),
            }
            for p in rel_paths
        ]
        draft: dict[str, Any] = {
            "schema": MANIFEST_SCHEMA,
            "repo": repo,
            "files": f_entries,
            "license": lic,
            "ext": {"summary": summary},
            **({"parent_revision": parent_rev} if parent_rev else {}),
        }
        rev = derive_native_revision(draft)
        raw_t, _, btih, btmh = finalize_hybrid_torrent(rev, hashed, DEMO_TRACKERS)
        profile, hf_origin = PROFILE_NATIVE, None
    elif role == "of":
        assert commit is not None
        built = pack_of_sources(
            of_torrent_name(repo, commit), sources, list(DEMO_TRACKERS), of_piece_length(total_sz)
        )
        raw_t, btih, btmh, rev, profile = (
            built.raw,
            built.btih,
            built.btmh,
            commit,
            PROFILE_OF_CANONICAL,
        )
        f_entries = sort_manifest_files(
            [
                {
                    "path": p,
                    "size": built.file_sizes[p],
                    "sha256": built.file_hashes[p],
                    "role": roles[p],
                    **({"pieces_root": built.file_roots[p]} if built.file_sizes[p] > 0 else {}),
                }
                for p in rel_paths
            ]
        )
        draft = {
            "schema": MANIFEST_SCHEMA,
            "repo": repo,
            "files": f_entries,
            "license": lic,
            "ext": {"summary": summary},
        }
        hf_origin = {"repo": repo, "commit": commit}
    else:
        assert commit is not None
        profile = PROFILE_PF_HYBRID
        hashed = hash_sources_once(
            sources, piece_length(total_sz), compute_sums=True, pad_style="pf"
        )
        raw_t, _, btih, btmh = finalize_hybrid_torrent(
            profile_torrent_name(profile, repo=repo, revision=commit), hashed, list(DEMO_TRACKERS)
        )
        rev = commit
        f_entries = sort_manifest_files(
            [
                {
                    "path": p,
                    "size": hashed.file_sizes[p],
                    "sha256": hashed.file_hashes[p],
                    "role": roles[p],
                    **(
                        {"pieces_root": hashed.file_roots[p].hex()}
                        if hashed.file_sizes[p] > 0
                        else {}
                    ),
                }
                for p in rel_paths
            ]
        )
        draft = {
            "schema": MANIFEST_SCHEMA,
            "repo": repo,
            "files": f_entries,
            "license": lic,
            "ext": {"summary": summary},
        }
        hf_origin = {"repo": repo, "commit": commit}

    tf = make_torrent_file_entry(raw_t)
    if not inline:
        tf.pop("inline_b64", None)
    body: dict[str, Any] = {
        **draft,
        "revision": rev,
        **({"hf_origin": hf_origin} if hf_origin else {}),
        "torrents": [
            {
                "btih": btih,
                "btmh": btmh,
                "profile": profile,
                "role": role,
                "file_map": {p: p for p in rel_paths},
            }
        ],
        "torrent_file": tf,
        "web_seeds": [],
        "trackers": list(DEMO_TRACKERS),
    }
    return build_manifest_event(kp, body, created_at=created_at, aux_rand=_aux(label)), body


def demo_featured_pubkeys() -> frozenset[str]:
    return frozenset(
        {demo_keypair("publisher-labs").pubkey_hex, demo_keypair("publisher-bridge").pubkey_hex}
    )


def demo_trusted_crawlers() -> frozenset[str]:
    return frozenset({demo_keypair("dataset-crawler").pubkey_hex})


def demo_curators() -> tuple[str, ...]:
    return (demo_keypair("curator").pubkey_hex,)


def _pack_dataset(
    kp: KeyPair,
    *,
    repo: str,
    lic: str,
    files_map: dict[str, bytes],
    created_at: int,
    label: str,
    summary: str,
    size_category: str | None = None,
    skipped: dict[str, int] | None = None,
    commit: str | None = None,
) -> tuple[Event, dict[str, Any], Event]:
    rels = sorted(files_map, key=lambda p: torrent_order(p.split("/")))
    safety.validate_path_set(rels)
    roles = {p: safety.classify_dataset_file_role(p) for p in rels}
    sources = [(p.split("/"), lambda b=files_map[p]: io.BytesIO(b)) for p in rels]
    hashed = hash_sources_once(
        sources,
        piece_length(sum(len(files_map[p]) for p in rels)),
        compute_sums=True,
        pad_style="pf",
    )
    f_entries = sort_manifest_files(
        [
            {
                "path": p,
                "size": hashed.file_sizes[p],
                "sha256": hashed.file_hashes[p],
                "role": roles[p],
                **({"pieces_root": hashed.file_roots[p].hex()} if hashed.file_sizes[p] > 0 else {}),
            }
            for p in rels
        ]
    )
    ds_meta: dict[str, Any] = {"skipped": skipped or {"files": 0, "bytes": 0}}
    if size_category is not None:
        ds_meta["size_category"] = size_category
    draft: dict[str, Any] = {
        "schema": DATASET_MANIFEST_SCHEMA,
        "repo": repo,
        "files": f_entries,
        "license": lic,
        "dataset": ds_meta,
        "ext": {"summary": summary},
    }
    if commit is not None:
        hf_name = repo.removeprefix("datasets/")
        draft["hf_origin"] = {
            "repo": hf_name,
            "repo_type": "dataset",
            "commit": commit,
            "upstream_digest_alg": "sha256",
        }
        rev, profile = commit, PROFILE_PF_HYBRID
        t_name = profile_torrent_name(profile, repo=hf_name, revision=rev)
    else:
        rev, profile = derive_native_revision(draft), PROFILE_NATIVE
        t_name = profile_torrent_name(profile, repo=repo, revision=rev)
    raw_t, _, btih, btmh = finalize_hybrid_torrent(t_name, hashed, list(DEMO_TRACKERS))
    body = {
        **draft,
        "revision": rev,
        "torrents": [{"btih": btih, "btmh": btmh, "profile": profile, "role": "own"}],
        "torrent_file": make_torrent_file_entry(raw_t),
        "web_seeds": [],
        "trackers": list(DEMO_TRACKERS),
    }
    return (
        build_manifest_event(kp, body, created_at=created_at, aux_rand=_aux(label)),
        body,
        build_refs_event(kp, repo, {"main": rev}, asset_type="dataset", created_at=created_at + 5),
    )


@functools.lru_cache(maxsize=1)
def _build_demo_datasets() -> tuple[tuple[Event, ...], tuple[Event, ...]]:
    ds_crawler, ds_indie, curator, t0 = (
        demo_keypair("dataset-crawler"),
        demo_keypair("dataset-indie"),
        demo_keypair("curator"),
        DEMO_BASE_TS,
    )
    d1_ev, _, d1_refs = _pack_dataset(
        ds_crawler,
        repo="datasets/open-data/web-code-sample",
        lic="ODC-By-1.0",
        commit=_h64("commit:ds-web-code")[:40],
        created_at=t0 + 850,
        label="ds1",
        size_category="1M<n<10M",
        skipped={"files": 1, "bytes": 128},
        summary="Sample Parquet dataset released under an open license for demo mode.",
        files_map={
            "README.md": b"# Web Code Sample\n\nSynthetic demo dataset.\n",
            "LICENSE": b"ODC-By-1.0\n",
            "data/train-00000.parquet": b"PAR1" + (b"shardbee-demo-ds" * 256) + b"PAR1",
        },
    )
    d2_ev, d2_body, d2_refs = _pack_dataset(
        ds_indie,
        repo="datasets/community/dialogue-archive",
        lic="CC-BY-NC-4.0",
        created_at=t0 + 880,
        label="ds2",
        size_category="100K<n<1M",
        summary="Independent sample JSONL dataset with a non-commercial license.",
        files_map={
            "README.md": b"# Dialogue Archive\n\nSynthetic independent demo dataset.\n",
            "data/records.jsonl": b'{"prompt":"hello","reply":"world"}\n' * 32,
        },
    )
    review_ev, _ = build_curator_review_event(
        curator,
        [
            {
                "crawler": ds_indie.pubkey_hex,
                "btih": d2_body["torrents"][0]["btih"],
                "candidate_sha256": manifest_digest(d2_body),
                "repo": d2_body["repo"],
                "action": "approve",
                "decided_at": t0 + 900,
            }
        ],
        created_at=t0 + 900,
    )
    return (d1_ev, d1_refs, d2_ev, d2_refs), (review_ev,)


def build_demo_curator_events() -> list[Event]:
    return list(_build_demo_datasets()[1])


def build_demo_events() -> list[Event]:
    """Generate 8 deterministic signed models (native/hf/pf/of + non-inline magnet-only) and 4 bounties."""
    pub_labs, pub_bridge, pub_indie = (
        demo_keypair("publisher-labs"),
        demo_keypair("publisher-bridge"),
        demo_keypair("publisher-indie"),
    )
    sp_a, sp_b = demo_keypair("sponsor-alpha"), demo_keypair("sponsor-beta")
    seeders = [demo_keypair(f"seeder-{i}") for i in range(1, 6)]
    t0, evs = DEMO_BASE_TS, []

    # 1. Native own multi-shard .safetensors (2 revisions + refs/tags)
    m1_v1_ev, m1_v1 = _pack_model(
        pub_labs,
        repo="open-weights-7b",
        lic="Apache-2.0",
        created_at=t0 + 100,
        label="m1-v1",
        summary="Multi-shard 7B dense language model published natively with BIP-340 Nostr provenance.",
        files_map={
            "README.md": b"# Open Weights 7B\n\nSynthetic demo model v1.0.\n",
            "LICENSE": b"Apache-2.0\n",
            "config.json": _make_json({"architectures": ["LlamaForCausalLM"], "hidden_size": 4096}),
            "tokenizer.json": _make_json({"version": "1.0", "model": {"type": "BPE"}}),
            "model-00001-of-00002.safetensors": _make_safetensors("ow7b-v1-s1", "blk.0.weight"),
            "model-00002-of-00002.safetensors": _make_safetensors("ow7b-v1-s2", "blk.1.weight"),
        },
    )
    m1_v2_ev, m1_v2 = _pack_model(
        pub_labs,
        repo="open-weights-7b",
        lic="Apache-2.0",
        created_at=t0 + 200,
        label="m1-v2",
        parent_rev=m1_v1["revision"],
        summary="Multi-shard 7B dense language model (v1.1) with verified safetensors weights and parent lineage.",
        files_map={
            "README.md": b"# Open Weights 7B v1.1\n\nUpdated synthetic demo checkpoint.\n",
            "LICENSE": b"Apache-2.0\n",
            "config.json": _make_json(
                {"architectures": ["LlamaForCausalLM"], "hidden_size": 4096, "rope_theta": 500000}
            ),
            "tokenizer.json": _make_json({"version": "1.1", "model": {"type": "BPE"}}),
            "model-00001-of-00002.safetensors": _make_safetensors("ow7b-v2-s1", "blk.0.weight"),
            "model-00002-of-00002.safetensors": _make_safetensors("ow7b-v2-s2", "blk.1.weight"),
        },
    )
    evs.extend(
        (
            m1_v1_ev,
            m1_v2_ev,
            build_refs_event(
                pub_labs,
                "open-weights-7b",
                {"main": m1_v2["revision"]},
                tags_map={"v1.0": m1_v1["revision"], "v1.1": m1_v2["revision"]},
                created_at=t0 + 210,
            ),
        )
    )

    # 2. Native own GGUF
    m2_ev, m2 = _pack_model(
        pub_labs,
        repo="tiny-coder-gguf",
        lic="MIT",
        created_at=t0 + 300,
        label="m2",
        summary="Compact GGUF v3 code assistant release ready for local llama.cpp inference.",
        files_map={
            "README.md": b"# Tiny Coder GGUF\n",
            "LICENSE": b"MIT\n",
            "config.json": _make_json({"model_type": "qwen2", "quantization": "Q4_K_M"}),
            "tiny-coder-q4_k_m.gguf": _make_gguf("tiny-coder-q4"),
        },
    )
    evs.extend(
        (
            m2_ev,
            build_refs_event(
                pub_labs,
                "tiny-coder-gguf",
                {"main": m2["revision"]},
                tags_map={"q4_k_m": m2["revision"]},
                created_at=t0 + 310,
            ),
        )
    )

    # 3. Native own multi-segment repo (verifies shardbee pull-only snippet rule)
    m3_ev, m3 = _pack_model(
        pub_indie,
        repo="research/vision-encoder-v2",
        lic="Apache-2.0",
        created_at=t0 + 400,
        label="m3",
        summary="Hierarchical native vision encoder demonstrating multi-segment repository paths.",
        files_map={
            "README.md": b"# Vision Encoder v2\n",
            "config.json": _make_json({"model_type": "siglip"}),
            "weights/encoder.safetensors": _make_safetensors("vision-v2", "vit.proj"),
        },
    )
    evs.extend(
        (
            m3_ev,
            build_refs_event(
                pub_indie,
                "research/vision-encoder-v2",
                {"main": m3["revision"]},
                created_at=t0 + 410,
            ),
        )
    )

    # 4 & 5. Bridged pf-hybrid-1 models
    m4_ev, m4 = _pack_model(
        pub_bridge,
        repo="open-llm/Hermes-3-8B-Apache",
        lic="Apache-2.0",
        role="pf",
        commit=_h64("commit:hermes-3")[:40],
        created_at=t0 + 500,
        label="m4",
        summary="Bridged HF release sharing a pf-hybrid-1 BitTorrent v1+v2 swarm with verified safetensors.",
        files_map={
            "README.md": b"# Hermes-3 8B\n",
            "LICENSE": b"Apache-2.0\n",
            "config.json": _make_json({"architectures": ["LlamaForCausalLM"]}),
            "tokenizer.json": _make_json({"version": "1.0"}),
            "model-00001-of-00002.safetensors": _make_safetensors("hermes-s1"),
            "model-00002-of-00002.safetensors": _make_safetensors("hermes-s2"),
        },
    )
    m5_ev, m5 = _pack_model(
        pub_bridge,
        repo="open-audio/Whisper-Turbo-Safe",
        lic="MIT",
        role="pf",
        commit=_h64("commit:whisper-turbo")[:40],
        created_at=t0 + 600,
        label="m5",
        summary="Speech recognition model bridged cleanly with unsafe binary formats excluded.",
        files_map={
            "README.md": b"# Whisper Turbo Safe\n",
            "LICENSE": b"MIT\n",
            "config.json": _make_json({"model_type": "whisper"}),
            "model.safetensors": _make_safetensors("whisper-turbo"),
        },
    )
    # 6. Bridged of-canonical-1 (via pack_of_sources, zero openface.co URLs)
    m6_ev, _ = _pack_model(
        pub_bridge,
        repo="open-embed/BGE-M3-Canonical",
        lic="MIT",
        role="of",
        commit=_h64("commit:bge-m3")[:40],
        created_at=t0 + 700,
        label="m6",
        summary="Multilingual dense embedding release packed under the canonical hybrid swarm profile.",
        files_map={
            "LICENSE": b"MIT\n",
            "README.md": b"# BGE-M3 Canonical\n",
            "config.json": _make_json({"model_type": "xlm-roberta"}),
            "model.safetensors": _make_safetensors("bge-m3"),
        },
    )
    # 7. Direct Hugging Face import with own pf-hybrid-1 torrent ("From Hugging Face")
    m7_hf_ev, _ = _pack_model(
        pub_bridge,
        repo="open-code/StarCoder-Mini-Apache",
        lic="Apache-2.0",
        role="own",
        commit=_h64("commit:starcoder-mini")[:40],
        created_at=t0 + 750,
        label="m7-hf",
        summary="Open-license code model imported directly from Hugging Face into a fresh hybrid BitTorrent swarm.",
        files_map={
            "README.md": b"# StarCoder Mini Apache\n",
            "LICENSE": b"Apache-2.0\n",
            "config.json": _make_json({"model_type": "starcoder2"}),
            "model.safetensors": _make_safetensors("starcoder-mini"),
        },
    )
    # 8. Native own without inline_b64 (non-inline >32 KiB magnet-only sample, "Signature-verified (pending torrent)")
    m8_ev, _ = _pack_model(
        pub_indie,
        repo="mini-reranker-v1",
        lic="Apache-2.0",
        created_at=t0 + 800,
        label="m7",
        inline=False,
        summary="Large signed release whose .torrent metadata (>32 KiB) is fetched from peers via Magnet link.",
        files_map={
            "README.md": b"# Mini Reranker v1\n",
            "config.json": _make_json({"model_type": "bert"}),
            "model.safetensors": _make_safetensors("mini-reranker"),
        },
    )
    evs.extend((m4_ev, m5_ev, m6_ev, m7_hf_ev, m8_ev))

    # 4 Bounties: active polygon/usdc, full arbitrum/usdt, active sol/usdc, settled base/usdc
    bounty_specs = [
        (
            "b1",
            sp_a,
            m1_v2_ev,
            m1_v2,
            "polygon/usdc",
            "1.50",
            6,
            "180.00",
            t0 + 1000,
            DEMO_FUTURE_END_AT,
            "active",
            seeders[:2],
            100,
            True,
            False,
        ),
        (
            "b2",
            sp_a,
            m4_ev,
            m4,
            "arbitrum/usdt",
            "2.00",
            4,
            "240.00",
            t0 + 2000,
            DEMO_FUTURE_END_AT,
            "active",
            seeders[:4],
            110,
            False,
            False,
        ),
        (
            "b3",
            sp_b,
            m2_ev,
            m2,
            "sol/usdc",
            "0.75",
            5,
            "90.00",
            t0 + 3000,
            DEMO_FUTURE_END_AT,
            "active",
            seeders[4:5],
            120,
            False,
            False,
        ),
        (
            "b4",
            sp_b,
            m5_ev,
            m5,
            "base/usdc",
            "5.00",
            3,
            "60.00",
            t0 + 4000,
            t0 + 4000 + 86_400,
            "closed",
            seeders[:2],
            200,
            True,
            True,
        ),
    ]
    for (
        tag,
        sp,
        mev,
        mb,
        asset,
        amt,
        mslots,
        bud,
        sat,
        eat,
        st,
        slist,
        sub_base,
        with_att,
        with_set,
    ) in bounty_specs:
        oev = build_bounty_offer(
            sp,
            manifest_dig=manifest_digest(mb),
            btmh=mb["torrents"][0]["btmh"],
            revision=mb["revision"],
            chain_asset=asset,
            amount_per_epoch=amt,
            max_slots=mslots,
            budget=bud,
            epoch_length_s=3600,
            start_at=sat,
            end_at=eat,
            repo=mb["repo"],
            manifest_event_id=mev.id,
            status=st,
            created_at=sat,
        )
        bid = json.loads(oev.content)["bounty_id"]
        evs.append(oev)
        att_ids = []
        for idx, sd in enumerate(slist):
            evs.append(
                build_slot_assignment(
                    sp,
                    bounty_id=bid,
                    seeder_pubkey=sd.pubkey_hex,
                    accept_event_id=_h64(f"acc:{tag}:{idx}"),
                    slot_index=idx,
                    subnet_key=f"198.51.{sub_base + idx}.0/24",
                    status="assigned",
                    created_at=sat + 100 + idx,
                )
            )
            if with_att:
                aev = build_attestation(
                    sp,
                    bounty_id=bid,
                    epoch=0 if with_set else 1,
                    seeder_pubkey=sd.pubkey_hex,
                    passed=True,
                    reason="ok",
                    evidence_digest=_h64(f"ev:{tag}:{idx}"),
                    challenge_event_id=_h64(f"ch:{tag}:{idx}"),
                    response_event_id=_h64(f"rs:{tag}:{idx}"),
                    bt_probe_passed=True,
                    award_amount=amt,
                    chain_asset=asset,
                    created_at=sat + 200 + idx,
                )
                att_ids.append(aev.id)
                evs.append(aev)
        if with_set:
            evs.append(
                build_settlement(
                    sp,
                    bounty_id=bid,
                    payout_id="demo-payout-001",
                    chain_asset=asset,
                    txid="0x" + _h64(f"txid:{tag}"),
                    outputs={
                        "0x" + _h64("addr:1")[:40]: "15.00",
                        "0x" + _h64("addr:2")[:40]: "15.00",
                    },
                    attestation_ids=att_ids,
                    created_at=sat + 1000,
                )
            )
    ds_events, _ = _build_demo_datasets()
    evs.extend(ds_events)
    return evs


def seed_demo_indexer(indexer: CatalogIndexer) -> list[Event]:
    events = build_demo_events()
    stats = indexer.ingest_events(events)
    if stats.rejected or stats.dropped_kind or stats.dropped_future or stats.dropped_cap:
        raise RuntimeError(f"demo showcase seed failed verification: {stats}")
    indexer.ingest_curator_events(build_demo_curator_events(), now=DEMO_BASE_TS + 900)
    return events
