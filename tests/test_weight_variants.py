"""Unit tests for smallest-variant weight sizing and GPU memory fit helpers."""

from __future__ import annotations

from shardbee.weight_variants import (
    GIB,
    fits_memory_gb,
    fits_threshold_bytes,
    smallest_variant,
)


def _wf(path: str, size: int, role: str = "weights") -> dict[str, object]:
    return {"path": path, "size": size, "role": role}


def test_thresholds_and_memory_gb() -> None:
    assert GIB == 1024**3
    assert fits_threshold_bytes(8) == 7_469_508_340
    assert fits_threshold_bytes(24) == 22_408_525_022
    assert fits_threshold_bytes(48) == 44_817_050_045
    assert fits_memory_gb(None) is None
    assert fits_memory_gb(0) is None
    assert fits_memory_gb(-100) is None
    assert fits_memory_gb(True) is None  # type: ignore[arg-type]


def test_phi4_gguf_23_variants() -> None:
    tags = [
        "IQ3_M",
        "IQ3_S",
        "IQ3_XS",
        "IQ3_XXS",
        "IQ4_NL",
        "IQ4_XS",
        "Q2_K",
        "Q3_K",
        "Q3_K_L",
        "Q3_K_S",
        "Q4_0",
        "Q4_1",
        "Q4_K",
        "Q4_K_S",
        "Q5_0",
        "Q5_1",
        "Q5_K",
        "Q5_K_S",
        "Q6_K",
        "Q8_0",
        "TQ1_0",
        "TQ2_0",
        "bf16",
    ]
    assert len(tags) == 23
    smallest = 3_591_098_560
    files = [
        _wf(f"phi-4-{tag}.gguf", smallest if tag == "TQ1_0" else smallest + (idx + 1) * 100_000_000)
        for idx, tag in enumerate(tags)
    ]
    files.append(_wf("README.md", 4096, role="doc"))
    mv, cnt = smallest_variant(files)
    assert mv == 3_591_098_560
    assert cnt == 23
    assert fits_memory_gb(mv) == 4
    assert mv <= fits_threshold_bytes(8)


def test_gemma3_gguf_with_mmproj() -> None:
    files = [
        _wf("gemma-3-4b-it-Q4_K_M.gguf", 2_489_757_856),
        _wf("gemma-3-4b-it-Q8_0.gguf", 4_130_226_336),
        _wf("gemma-3-4b-it-f16.gguf", 7_767_474_336),
        _wf("mmproj-model-f16.gguf", 851_251_104),
    ]
    mv, cnt = smallest_variant(files)
    assert mv == 2_489_757_856 + 851_251_104
    assert mv == 3_341_008_960
    assert cnt == 3
    assert fits_memory_gb(mv) == 4


def test_mistral_consolidated_vs_sharded_safetensors() -> None:
    files = [_wf("consolidated.safetensors", 48_022_792_280)]
    shard_size = 4_802_280_056
    for i in range(1, 11):
        files.append(_wf(f"model-{i:05d}-of-00010.safetensors", shard_size))
    assert shard_size * 10 == 48_022_800_560
    mv, cnt = smallest_variant(files)
    assert mv == 48_022_792_280
    assert cnt == 2
    assert fits_memory_gb(mv) == 52
    assert mv > fits_threshold_bytes(48)
    assert mv <= fits_threshold_bytes(80)


def test_deepseek_r1_gguf_folders_dot_tag_and_incomplete_variant() -> None:
    iq1_s = [
        _wf("DeepSeek-R1-UD-IQ1_S/DeepSeek-R1-UD-IQ1_S-00001-of-00003.gguf", 49_349_193_664),
        _wf("DeepSeek-R1-UD-IQ1_S/DeepSeek-R1-UD-IQ1_S-00002-of-00003.gguf", 49_397_904_416),
        _wf("DeepSeek-R1-UD-IQ1_S/DeepSeek-R1-UD-IQ1_S-00003-of-00003.gguf", 41_484_340_384),
    ]
    iq1_m = [
        _wf(
            f"DeepSeek-R1-UD-IQ1_M/DeepSeek-R1-UD-IQ1_M-{i:05d}-of-00004.gguf",
            168_916_283_648 // 4,
        )
        for i in range(1, 5)
    ]
    mv, cnt = smallest_variant(iq1_s + iq1_m)
    assert mv == 140_231_438_464
    assert cnt == 2
    assert fits_memory_gb(mv) == 151
    assert mv > fits_threshold_bytes(128)
    assert mv > fits_threshold_bytes(150)
    assert mv <= fits_threshold_bytes(151)

    # Dot-separated BF16 shares the same base; when all 30 shards are present it adds a variant.
    bf16_complete = [
        _wf(f"DeepSeek-R1-BF16/DeepSeek-R1.BF16-{i:05d}-of-00030.gguf", 20_000_000_000)
        for i in range(1, 31)
    ]
    mv2, cnt2 = smallest_variant(iq1_s + bf16_complete)
    assert mv2 == 140_231_438_464
    assert cnt2 == 2

    # Missing one shard makes BF16 incomplete, so it is ignored rather than underestimating.
    bf16_incomplete = bf16_complete[:-1]
    mv3, cnt3 = smallest_variant(iq1_s + bf16_incomplete)
    assert mv3 == 140_231_438_464
    assert cnt3 == 1

    # If the only variant for a base is incomplete, GGUF is unknown.
    assert smallest_variant(bf16_incomplete) == (None, 0)


def test_imatrix_mmproj_only_adapter_only_and_adapter_beside_gguf() -> None:
    # imatrix dropped
    files_im = [
        _wf("model-imatrix.gguf", 10_000),
        _wf("model-Q4_K_M.gguf", 2_000_000_000),
        _wf("model-Q8_0.gguf", 4_000_000_000),
    ]
    assert smallest_variant(files_im) == (2_000_000_000, 2)

    # mmproj-only -> (None, 0)
    assert smallest_variant([_wf("mmproj-model-f16.gguf", 851_251_104)]) == (None, 0)

    # adapter-only -> (None, 0)
    assert smallest_variant([_wf("adapter_model.safetensors", 50_000_000)]) == (None, 0)

    # adapter beside GGUF -> GGUF result unchanged
    files_mixed_adapter = [
        _wf("adapter_model.safetensors", 50_000_000),
        _wf("model-Q4_K_M.gguf", 2_500_000_000),
        _wf("model-Q8_0.gguf", 4_500_000_000),
    ]
    assert smallest_variant(files_mixed_adapter) == (2_500_000_000, 2)


def test_untagged_folder_tags_mixed_formats_and_incomplete_shards() -> None:
    # Untagged distinct GGUF files are summed (overestimates rather than picking one)
    assert smallest_variant(
        [_wf("part-a.gguf", 1_000_000_000), _wf("part-b.gguf", 2_000_000_000)]
    ) == (3_000_000_000, 1)

    # Tag on folder only
    assert smallest_variant(
        [_wf("Q4_K_M/model.gguf", 1_500_000_000), _wf("Q8_0/model.gguf", 3_000_000_000)]
    ) == (1_500_000_000, 2)

    # MXFP4 / MXFP4_MOE tags
    assert smallest_variant(
        [
            _wf("oss-20b-MXFP4_MOE.gguf", 12_000_000_000),
            _wf("oss-20b-BF16.gguf", 40_000_000_000),
        ]
    ) == (12_000_000_000, 2)

    # Mixed formats: minimum size, sum of counts
    mixed = [
        _wf("model.safetensors", 8_000_000_000),
        _wf("model-Q4_K_M.gguf", 2_500_000_000),
        _wf("model-Q8_0.gguf", 4_500_000_000),
        _wf("model.basalt", 6_000_000_000),
    ]
    assert smallest_variant(mixed) == (2_500_000_000, 4)

    # Incomplete safetensors shards with no alternative -> unknown
    assert smallest_variant([_wf("model-00001-of-00002.safetensors", 1_000_000_000)]) == (None, 0)

    # Incomplete model shards with complete consolidated -> consolidated, count 1
    assert smallest_variant(
        [
            _wf("consolidated.safetensors", 5_000_000_000),
            _wf("model-00001-of-00002.safetensors", 2_000_000_000),
        ]
    ) == (5_000_000_000, 1)

    # Incomplete basalt shards -> unknown
    assert smallest_variant([_wf("weights-00001-of-00002.basalt", 1_000_000_000)]) == (None, 0)
    assert smallest_variant(
        [
            _wf("weights-00001-of-00002.basalt", 1_000_000_000),
            _wf("weights-00002-of-00002.basalt", 1_500_000_000),
        ]
    ) == (2_500_000_000, 1)

    # P1: alternative .basalt packs pick smallest and count groups; multi-part (-NN) sums as one
    assert smallest_variant(
        [
            _wf("model-q4.basalt", 6_000_000_000),
            _wf("model-q6.basalt", 12_000_000_000),
            _wf("model-q8.basalt", 24_000_000_000),
        ]
    ) == (6_000_000_000, 3)
    assert smallest_variant(
        [
            _wf("pack-q4-01.basalt", 3_000_000_000),
            _wf("pack-q4-02.basalt", 3_500_000_000),
            _wf("pack-q8.basalt", 12_000_000_000),
        ]
    ) == (6_500_000_000, 2)

    # P2: zero-indexed shard sets (0..n) are complete; missing a shard stays incomplete
    assert smallest_variant(
        [
            _wf("model-00000-of-00002.safetensors", 1_000_000_000),
            _wf("model-00001-of-00002.safetensors", 1_200_000_000),
            _wf("model-00002-of-00002.safetensors", 1_300_000_000),
        ]
    ) == (3_500_000_000, 1)
    assert smallest_variant(
        [
            _wf("model-00000-of-00002.safetensors", 1_000_000_000),
            _wf("model-00001-of-00002.safetensors", 1_200_000_000),
        ]
    ) == (None, 0)

    # D3: .st shares the SafeTensors bucket (including mixed suffixes & complementary shards).
    assert smallest_variant(
        [_wf("layer-01.st", 2_000_000_000), _wf("LAYER-02.ST", 3_000_000_000)]
    ) == (5_000_000_000, 1)
    assert smallest_variant(
        [_wf("encoder.safetensors", 4_000_000_000), _wf("decoder.st", 6_000_000_000)]
    ) == (10_000_000_000, 1)
    assert smallest_variant(
        [
            _wf("consolidated.st", 4_000_000_000),
            _wf("model-00001-of-00002.safetensors", 3_000_000_000),
            _wf("model-00002-of-00002.safetensors", 3_000_000_000),
        ]
    ) == (4_000_000_000, 2)
    assert smallest_variant(
        [_wf("model.safetensors", 2_000_000_000), _wf("model.st", 2_000_000_000)]
    ) == (4_000_000_000, 1)
    assert smallest_variant([_wf("adapter_model.st", 50_000_000)]) == (None, 0)
    assert smallest_variant([_wf("model-00001-of-00002.st", 1_000_000_000)]) == (None, 0)


def test_empty_and_malformed_inputs() -> None:
    assert smallest_variant(None) == (None, 0)
    assert smallest_variant([]) == (None, 0)
    assert smallest_variant("not-a-list") == (None, 0)
    assert smallest_variant({"path": "model.gguf", "size": 100, "role": "weights"}) == (None, 0)
    assert smallest_variant(
        [
            None,
            42,
            {"path": "model.gguf", "size": True, "role": "weights"},
            {"path": "model.gguf", "size": 0, "role": "weights"},
            {"path": "model.gguf", "size": -5, "role": "weights"},
            {"path": "", "size": 100, "role": "weights"},
            {"path": 123, "size": 100, "role": "weights"},
            {"path": "model.gguf", "size": 100, "role": "config"},
            {"path": "model.bin", "size": 100, "role": "weights"},
            {"path": ".gguf", "size": 100, "role": "weights"},
        ]
    ) == (None, 0)
