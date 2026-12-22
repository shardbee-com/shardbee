"""Read-only offline snapshot of Hugging Face model summaries keyed by HF repo + commit (D3).

Generated offline from digest-verified root README.md files using
`shardbee.summaries.extract_readme_summary` (with faithful prose excerpts selected where
necessary). Used strictly as a presentation fallback when a signed manifest omits
`ext.summary` and `ext.description` and its `hf_origin` matches the selected revision.
Never mutates SQLite, manifests, revisions, or bounty digests, and performs zero I/O.
"""

from __future__ import annotations

import hashlib
import re
from types import MappingProxyType

_HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")


def hf_summary_key(hf_repo: str, commit: str) -> str:
    """Compute the canonical SHA-256 lookup key for an exact (hf_repo, commit) identity."""
    return hashlib.sha256(f"{hf_repo}@{commit.lower()}".encode()).hexdigest()


_SNAPSHOT_ENTRIES: dict[str, str] = {
    # ACE-Music/ACE-Music-V1-Flash @ 24af681c6be5
    "dd9b299c6edfe6b5c9d874d762798dc016ca699bda4a09fce3c64b4809c8ffd6": (
        "ACE Music v1 Flash is the edition of ACE Music v1 trained specifically for local "
        "inference; ACE Music v1 is ranked first on AA."
    ),
    # BAAI/bge-m3 @ 5617a9f61b02
    "0e3019462bb1502c9de19dac67c0d41a87e2ed6cb240de3755dc9133f1a7bbe7": (
        "In this project, we introduce BGE-M3, which is distinguished for its versatility in "
        "Multi-Functionality, Multi-Linguality, and Multi-Granularity."
    ),
    # BAAI/bge-small-en-v1.5 @ 5c38ec7c405e
    "0b2926f8a9b123a168c37085c23a70b26adfbcf19368f29bae8401f672b11dd3": (
        "BAAI General Embedding (bge-*-v1.5) English embedding model, updated to alleviate the "
        "issue of the similarity distribution and enhance its retrieval ability without "
        "instruction."
    ),
    # baidu/Unlimited-SVG @ 63a509cb38ff
    "1c817c6d3e572e209c9a67176e7265984bec5996883634dc6fd434d113680bda": (
        "We present Unlimited-SVG, a multimodal model that redraws any image as a structured, "
        "editable SVG using just 0.5B activated parameters."
    ),
    # Cloudflare/clef-2 @ 0fe0dd34811c
    "8cdda1864b2f3b980e285add6ea9de0f9eecf6e36629c162671527db01160cda": (
        "Clef-2 is a multimodal decision model. It takes a state (text, JSON, images, or video) "
        "and a schema of typed questions, then returns probabilities for the allowed options in "
        "one forward pass."
    ),
    # CohereLabs/cohere-transcribe-2.0 @ e7a14c47621a
    "69759cc6324b7cb58442e50d49a007d28af71293c9fd63780b5363ebdb32f0f1": (
        "Cohere Transcribe 2 is an open-weight 2B-parameter speech recognition (ASR) model for "
        "14 languages, and the successor to cohere-transcribe-03-2026."
    ),
    # Comfy-Org/Direct3D-v3 @ 87eb28efa850
    "7c9a4d70b48ff128be1c5b1a5be05de8f37bfc095ad4143eddadb6483f7b8091": (
        "Repackaged model files for ComfyUI."
    ),
    # deepseek-ai/DeepSeek-R1 @ 56d4cbbb4d29
    "c6045ebb308c5c4a499ba1bf44c7cb971da576088ef268cb420f1b841fca8226": (
        "We introduce our first-generation reasoning models, DeepSeek-R1-Zero and DeepSeek-R1."
    ),
    # deepseek-ai/DeepSeek-V4.1-Flash-1214 @ 1589ebaad349
    "76e9207765f1c2d6d9df8bd93babab12a7d52492a589cbb175025d0049b748d0": (
        "DeepSeek-V4.1-Flash-1214 is an upgraded release building on DeepSeek-V4.1-Flash and "
        "DeepSeek-V4.1-Flash-1017, systematically addressing key limitations from earlier versions."
    ),
    # ego-ai/Gemma-4-31B-Persona-Voice-GGUF @ 9791d4282fa7
    "9a4a81db86ed4e9dd9d822c7164ce17507b8e0bb81fce7010348df62430d1add": (
        "Open-source humanlike speech-to-speech, fully local alternative to GPT-Live (beat it "
        "17 to 9 in blind calls)."
    ),
    # facebook/universal-brain-base @ dacd78fe5461
    "20467886cc5e42e1557f6a0838be20a0d2f6e1ea03f41443cac26809a2e4c4b0": (
        "Universal Brain Model is a foundation model jointly trained on five recording devices "
        "of human brain activity: EEG, MEG, intracranial EEG (iEEG), fMRI and fNIRS."
    ),
    # fishaudio/realtime1-mini-thinker @ ef956067ef3e
    "9ea035f62ee394e82386eb30f9507ca07b47ae05a843012abc89f8774b36317f": (
        "Fish Audio Realtime1-Mini-Thinker is the open-weight 35B-A3B speech-in, text-out "
        "reasoning model behind Fish Audio Realtime1-Mini, Fish Audio's full-duplex real-time "
        "voice agent."
    ),
    # google/gemma-4-12B @ 1a2c77293925
    "d8aec839f055af890fd5bbc820c83c45a9278593d60881fe850f10b6f531027f": (
        "Gemma is a family of open models built by Google DeepMind. Gemma 4 models are "
        "multimodal, handling text and image input (with audio supported on E2B, E4B, and 12B) "
        "and generating text output."
    ),
    # HuggingFaceTB/SmolLM2-135M-Instruct @ 12fd25f77366
    "2ca2f9e9fd30d75e5b9af91992f39028d6b41d995324e1e1ce69783126bd9cba": (
        "SmolLM2 is a family of compact language models available in three size: 135M, 360M, "
        "and 1.7B parameters."
    ),
    # HuggingFaceTB/SmolLM2-360M-Instruct @ a10cc1512eab
    "6bcaa5691b2486184a02a02b85f9959d06c0b7bf1f4f1e567d03478d27ef6113": (
        "SmolLM2 is a family of compact language models available in three size: 135M, 360M, "
        "and 1.7B parameters."
    ),
    # LiquidAI/LFM3-1.7B-GGUF @ cd0c74c575b5
    "f94926e834cda25f07eec2b839a9aac8fd1bf1401ec1e941c57f2565fdeb92e4": (
        "GGUF version of LFM3-1.7B for local inference on CPUs and GPUs."
    ),
    # LoyalAI/loyal-6gb @ 0508997ee518
    "764a3b201eca2483e2b49e61c65d85486cb9158a814a608b2af79d44de8b257c": (
        "Loyal 6GB is a 27B ternary model built for local AI: a personal assistant that runs on "
        "your own computer."
    ),
    # meta-models/Muse-Glimmer-1.5-30B @ 4bc2b4050e6e
    "33ed8adf4d8daaccbc1528b4198e1b9d706b32c442b97c749e212eccbd660c4a": (
        "Muse Glimmer 1.5 is a 30-billion-parameter causal language model with a dedicated "
        "perception encoder, designed for agentic workflows and coding, with an emphasis on "
        "efficient local deployment."
    ),
    # meta-models/Muse-Glimmer-1.5-30B-GGUF @ 916bf4e6737f
    "881cff0c39ae422e04552de4825a2eb786b5cf6f2e75bbc8ce9e1fff95fe87dd": (
        "Muse Glimmer 1.5 is a 30-billion-parameter causal language model with a dedicated "
        "perception encoder, designed for agentic workflows and coding, with an emphasis on "
        "efficient local deployment."
    ),
    # microsoft/phi-4-gguf @ 6edc2ef6664b
    "66fdb5812a3975cd6f64b2a0d6352fc1f77fb759df3893f5697aae1af6ae004d": (
        "phi-4 is a state-of-the-art open model built upon a blend of synthetic datasets, data "
        "from filtered public domain websites, and acquired academic books and Q&A datasets."
    ),
    # mistralai/Ministral-3-14B-Instruct-2512 @ d5c22c88d8d8
    "336bb0716fad0e2bee704ccb019500535de5358574bdc7ef51f3b3f9c0a61ed5": (
        "The largest model in the Ministral 3 family, Ministral 3 14B offers frontier "
        "capabilities and performance comparable to its larger Mistral Small 3.2 24B counterpart."
    ),
    # mistralai/Ministral-3-14B-Reasoning-2512 @ 5d85865c0abc
    "0c7d30ca99373e5bb601d683d8c7e0cfa42fe05b845dc0f6a3d4c65f4ab754c8": (
        "The largest model in the Ministral 3 family, Ministral 3 14B offers frontier "
        "capabilities and performance comparable to its larger Mistral Small 3.2 24B counterpart."
    ),
    # mistralai/Ministral-3-8B-Instruct-2512-BF16 @ fb3313d27dd7
    "1f68b9c8c1fee03a535483c3b8ede0a61133898ad039af8d7d8c57cc1a6f8f73": (
        "A balanced model in the Ministral 3 family, Ministral 3 8B is a powerful, efficient "
        "tiny language model with vision capabilities."
    ),
    # mistralai/Mistral-Large-3-675B-Instruct-2512-NVFP4 @ 2f3376781cf6
    "624b4bf2a0b56bd279b1752539057a17c42585ff0cb8f5f4e2e9fec1e91c148e": (
        "From our family of large models, Mistral Large 3 is a state-of-the-art general-purpose "
        "Multimodal granular Mixture-of-Experts model with 41B active parameters and 675B total "
        "parameters trained from the ground up with 3000 H200s."
    ),
    # mistralai/NemoChonk-Nano-95B-A7B-Preview @ 8b1fcd46eae2
    "59476a1bdfa06cafa0fa17f2073e1c5aab2ac3a63934a8de990ce61d1b8da45e": (
        "Mistral 5 Nano Preview, part of the NemoChonk family, matches the frontier performance "
        "of other open-source frontier models in a mixture-of-experts package with 95.2B total "
        "parameters and 6.7B active parameters."
    ),
    # mistralai/Voxtral-Mini-4B-Realtime-2602 @ 8160ae27f747
    "27dbdd59accca619257dfc72e22217690bd27d66c38e302546049da6ad6c84d3": (
        "Voxtral Mini 4B Realtime 2602 is a multilingual, realtime speech-transcription model "
        "and among the first open-source solutions to achieve accuracy comparable to offline "
        "systems with a delay of <500ms."
    ),
    # moonshotai/Kimi-K2.5 @ 94b44e57fb47
    "796235da3acd47442d0cea8c9d360c57552826402b4c3ec85a331bcba489d967": (
        "Kimi K2.5 is an open-source, native multimodal agentic model built through continual "
        "pretraining on approximately 15 trillion mixed visual and text tokens atop Kimi-K2-Base."
    ),
    # Nanbeige/Nanbeige4.3-3B @ 2840e39d4ab7
    "be4ce4e11f5789034d7244a3d01891b753f96aa92304ef8b6695794059c62b99": (
        "Nanbeige4.3-3B is a compact agentic model built on Nanbeige4.2-3B, featuring a Looped "
        "Transformer architecture with only 3B non-embedding parameters."
    ),
    # nvidia/NVIDIA-Nemotron-3.5-Decision-8B-NVFP4 @ c6b695cf42f0
    "71fc9699c7be28c74fd19eff5efaf1ff155c53ce073aa609a4207a9655737603": (
        "NVIDIA Nemotron 3.5 Decision is a compact, open, post-trainable 8B decision model that "
        "makes fast, accurate choices for AI agents, so larger models handle only the steps that "
        "need them."
    ),
    # perplexity-ai/hydra-1-flash @ 0932da0b0130
    "b9e11415308cc166c0730b4f34857049280c441ef8dce0690f7858ab2766eb90": (
        "Perplexity Hydra 1 Flash is a 321B-parameter MoE model (8 of 288 experts active per "
        "token) post-trained from GLM-5.3-Flash with large-scale asynchronous reinforcement "
        "learning for single-agent and multi-agent web research."
    ),
    # Qwen/Qwen2.5-0.5B-Instruct @ 7ae557604adf
    "8039b74746db8f08561663ad8a83fa43a255c424feb3daf5ee279672a1a4dabe": (
        "Qwen2.5 is the latest series of Qwen large language models."
    ),
    # Qwen/Qwen2.5-1.5B-Instruct @ 989aa7980e4c
    "b710b1664a71fd9ef4e04c19ca275ec29958eaf49ebd123c01304620dbcca275": (
        "Qwen2.5 is the latest series of Qwen large language models."
    ),
    # Qwen/Qwen2.5-Coder-1.5B-Instruct @ 2e1fd397ee46
    "320a87cc423b34ed8bb26502dbc503d163076b76edc4078a6d62089aa9d480e0": (
        "Qwen2.5-Coder is the latest series of Code-Specific Qwen large language models "
        "(formerly known as CodeQwen)."
    ),
    # Qwen/Qwen4-35B-A3B @ c93e56b88723
    "593db2fc50e1fb9e9a43caaa5b46a6a33a2a318b67412d34a5435e140bc59bc7": (
        "Built for efficient inference, the Qwen4 architecture has already found its way into a "
        "wide range of new use cases through community-driven work, especially in local, "
        "self-hosted deployment."
    ),
    # Sandflow/dust-research-v1-9b @ a27c8b917269
    "8ee8a8dd5e11b3288888e2ea35bfa5199ed3b658f2548e79d04afc2bb92b615e": (
        "Dust turns images or text into an editable 3D program. Instead of a mesh, it writes "
        "Sand3D Python: named parts, real dimensions."
    ),
    # sentence-transformers/all-MiniLM-L6-v2 @ 1110a243fdf4
    "c6c1836bed62a7f2da4e43f629f0b7c67def238302eec93b18720c31d3d4d960": (
        "This is a sentence-transformers model: It maps sentences & paragraphs to a 384 "
        "dimensional dense vector space and can be used for tasks like clustering or semantic "
        "search."
    ),
    # SteelmanLabs/Dexter-1-0.8B @ 145b45ae6225
    "44a2128bf47af424d23dc7cf5c1ac039a0e47abd3c6d195aa1215278605df55a": (
        "Dexter-1 is a Vision-Language-Action model for computer use."
    ),
    # strata-engine/Qwen4-35B-A3B-Strata @ 7075570aadec
    "fcf2a4ea575470fae42cc04fca0e4aabd1737bab03b32b53e1297d4e11a04c76": (
        "Run Qwen4-35B-A3B on your own computer. Three packs to choose from. It starts on a "
        "graphics card with 6 GB of memory, or on a Mac with 16 GB. Free and open source. "
        "No account needed."
    ),
    # ukisai/Swift-Qwen4-35B-A3B @ b4be5d497ee6
    "71752ec7f6fda7297bb5d95529d6508d385ee0071f5637139b96739bf9ae54fa": (
        "Swift Qwen4-35B-A3B is UkisAI's reasoning-efficient derivative of Qwen4-35B-A3B, "
        "using 54.2% fewer thinking tokens (median on Terminal-Bench 2.1; 48.2% fewer mean) "
        "while beating the base model across coding, math, instruction following…"
    ),
    # whisper-base @ e37978b90ca9
    "32eaa362195d37c343bc16b3b97bfdb48f339e58c4faddbdc297e3c42a3ce703": (
        "Whisper is a pre-trained model for automatic speech recognition (ASR) and speech "
        "translation."
    ),
    # whisper-tiny @ 169d4a4341b3
    "a7a2b850e2559562daaee8f461679ae77c08aaa82770cc07a0131c7ff287324d": (
        "Whisper is a pre-trained model for automatic speech recognition (ASR) and speech "
        "translation."
    ),
}

HF_SUMMARY_SNAPSHOT = MappingProxyType(_SNAPSHOT_ENTRIES)


def lookup_hf_summary(hf_repo: str | None, commit: str | None) -> str:
    """Return bundled summary when (hf_repo, commit) exactly matches a pinned HF snapshot entry."""
    if not isinstance(hf_repo, str) or not isinstance(commit, str):
        return ""
    repo_clean = hf_repo.strip()
    commit_clean = commit.strip().lower()
    if not repo_clean or not _HEX40_RE.match(commit_clean):
        return ""
    return HF_SUMMARY_SNAPSHOT.get(hf_summary_key(repo_clean, commit_clean), "")
