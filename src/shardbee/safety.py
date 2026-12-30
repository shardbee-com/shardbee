"""Unified safety gate for publish, import, manifest ingest, torrent admission, and proxy reads (D9/F11)."""

from __future__ import annotations

import codecs
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import struct
import zlib
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

from shardbee.constants import BUNDLE_DIRNAME

MAX_SAFETENSORS_HEADER, MAX_PROTOBUF_MODEL_BYTES, MAX_GGUF_COUNTS = (
    25 * 1024 * 1024,
    32 * 1024 * 1024,
    10_000_000,
)
MAX_REL_PATH_BYTES = 512
MAX_REL_PATH_SEGMENTS = 16
MAX_PATH_SEGMENT_BYTES = 255
MAX_SAFETENSORS_RANK = 64
MAX_SAFETENSORS_DIM = (1 << 63) - 1
BASALT_HEADER_BYTES = 65_536
BASALT_SECTION_ALIGN = 2_097_152
BASALT_MAX_SECTIONS = 511
BASALT_MAX_PARTS = 99
MAX_NPZ_BYTES = 33_554_432
MAX_NPZ_MEMBERS = 64
MAX_NPZ_UNCOMPRESSED_BYTES = 268_435_456
MAX_NPY_HEADER_BYTES = 10_000
NPZ_CHUNK_BYTES = 65_536
PINNED_PACK_CHUNK_BYTES = 65_536
# Verified TinyASR on-device runtime packs (TelegramMessenger/TinyASR@0b8ad96c026b90e3d47e20fa2b3d7b0c87a68239).
# Exact case-sensitive relative path -> (compressed_bytes, lowercase_sha256); changed bytes require separate review.
PINNED_RUNTIME_PACKS: Mapping[str, tuple[int, str]] = MappingProxyType(
    {
        "models/am.tzf.gz": (36730123, "51a75b6df8bdc1b1d220015c5a9849499dfe63b8e1c59b7e9d4fa5777f6bb827"),
        "models/ar.tzf.gz": (31288180, "ab77dcb6a17fd2b4b0d0ecf1534f6b1147ab28dbabcd6e5a4c4340bdd5eeb4e3"),
        "models/be.tzf.gz": (36771925, "550c75a2e67f7d9a8f9a294a30d174ea3d4e6823035ce7905581f034c406f744"),
        "models/bg-sr-hr-bs-sl-mk.tzf.gz": (36792910, "5a0818f88129b4ca15a6e5684901329a056661d9b8b8025d69ac8bb242d9d189"),
        "models/bn.tzf.gz": (35834382, "acf676cdf33b97072f83224a5af7af105f1a4d86d7e448b6a4afc5d387cba791"),
        "models/el.tzf.gz": (35845004, "d3f8672c1908d2bcc34c92ee33b32ea89deea0c0e94559b923d5b4a7f3cc2361"),
        "models/en-es-it-pt.tzf.gz": (32201841, "7f2dcfcf16abd076769291aff538afa48ae08697c1ec69b90c7b9896f28b2e20"),
        "models/en-fa.tzf.gz": (30111631, "026ec5da9f9eede7619f2c18e1fe2766a389dd6368f998572d2edc7cb9e36411"),
        "models/en-km.tzf.gz": (30127841, "3c967ecf85208ef859f8610084df306b844f01a82f072aeda1413f960774d590"),
        "models/en-ru-uk.tzf.gz": (33400935, "5215d4e6c90b9c119f1267862d83833ba5b6ea9c28c5df4ebefe4265e26f2f53"),
        "models/fa.tzf.gz": (35815690, "88dce8f9af55e337f325834222808017fe5764a35e5a8ac52375b4779808e71f"),
        "models/fr-de.tzf.gz": (32274593, "bad824503ae2250abab9004e36e863746e540209e01200a2294314e185a6b226"),
        "models/gu-bn-pa-si-or-as.tzf.gz": (38290793, "5199fb8981ed019731d7baa1b078043607814b9c10ee76f0ef741a4583d9c83d"),
        "models/he.tzf.gz": (37799563, "dcda824d137c690816796803af6dfccaab82beb3a1d9387e446803b12aa2d365"),
        "models/hi-mr-ur.tzf.gz": (31845582, "e3e961db0dfb0fc7508b70015280a1e7aae97d5a458840ca08b7d475e59a94ed"),
        "models/hu-fi-et.tzf.gz": (37774766, "1a9748a89206e1dd0d34111d36e9c26e6ce81118da9258287601adcaaebca353"),
        "models/id-ms.tzf.gz": (31307736, "5f4dc3a9a59b4ffbac3dfcef3cbd487c1859cb3967f38c1400e7a85230ae7eac"),
        "models/ja.tzf.gz": (38764152, "a45ae9ceefd835f445129186d305162ee40a2c7603b2c8bd762e4a51cbb303d7"),
        "models/ka-hy.tzf.gz": (36813389, "28977ea8f4dae34968e1bc8f717dc8c34773fdbad97e5991c4fa369e22e5d73b"),
        "models/kk-ky.tzf.gz": (37766858, "9af0bc3bb49824d7c5e02a9f81118b19d5d8984af75479a8ab18e8e0ccc7bd12"),
        "models/ko.tzf.gz": (37771646, "90628502ceb88b0d06f7d47a0d01f2a2c5be7ff5df940050c8a58837396a24f0"),
        "models/ku.tzf.gz": (36787158, "142e1985f19571e75761fecd7d40d27d67f6c21090e4245cdebbb28205b08ae8"),
        "models/lt-lv.tzf.gz": (36807639, "908d833e27a77289c20ff114b9567e45836d33eb7b79af037df649906b7d6991"),
        "models/mn.tzf.gz": (36715471, "4ad0c074a4996f2e7de27a96504b5967fb53dc218b1c701c7c7b34d87f50f295"),
        "models/my.tzf.gz": (35838550, "d0deec7b8c745e5f66424c3b98e745d300b0c5f881372a040216dfcbdffda7ce"),
        "models/nl-sv-no-da-is-af.tzf.gz": (38278216, "f3953e13b986071c11fc333ae6d9ca973fc0a67e9364fb5203e4ac7082e8d234"),
        "models/pl-cs-sk.tzf.gz": (31813763, "66ecf9a7b787e9dc77e8b1eb56357e38f309101ea8c531825b34961f8da891fd"),
        "models/ro-sq.tzf.gz": (36809390, "3ded1e7a2330cf38ebabbf1521d90f91ab6f3c32fbf01be009910fc190546d91"),
        "models/silero_vad.onnx.gz": (1936861, "4f4fd094f7d05a852d037c5c190c91fd2c0b87047f4f788da63ad7322e7fbc13"),
        "models/ta-te-kn-ml.tzf.gz": (38749394, "650a602c38c3472f0edc7aed79419fa059dc1b8887dc2e49e2333503add04853"),
        "models/tg.tzf.gz": (36742394, "362f72d70df36b7c7dfeb78b440165d2c3035468dcb39eed0997aa371ebe2f69"),
        "models/th-lo.tzf.gz": (36804870, "0293cfe94a3a344c308365e348570427d6436f7bcc737da961d69eedc4c2b7d8"),
        "models/tinylid.bin.gz": (3877996, "40237963d6012b31ac8a62a3efe887f0a1a1a07ed6dd99bf0b3e48b739029876"),
        "models/tinypar.tpar.gz": (714826, "cc84c450dd4e4fd84932e09f1e4154cced22ce2026a2e949d26ceeca072a4d50"),
        "models/tk.tzf.gz": (36778359, "17c8a03f92f6a80f3d20536fea81b685b8fe801f7b2226c767cf0f27fb27c967"),
        "models/tr-az.tzf.gz": (31313496, "8c24de3262e4615cb0734a32be7ebf9e48eaddf60d9a9bfd4f95d16bb0691a78"),
        "models/tt-ba.tzf.gz": (37754681, "3417ec872ce7cd9fff0935534a01d788d05b66d5c3e1b6c84f2b46d020442052"),
        "models/uz.tzf.gz": (34192838, "28593eb4d94907077162a508c3953913e25ee1ae7e1c49888812e86e4a955546"),
        "models/vi.tzf.gz": (36794068, "57435cb0ccc03aabd571b15fe550dcb5474f7abc75d4e7f541aaa7d5cf6d25fe"),
        "models/yue.tzf.gz": (39728127, "8e7cce5aed5c546930259bb7f0eb5073b72194c2a403775b5b30e00c32fec29e"),
        "models/zh.tzf.gz": (37248428, "533cd1ccf30fc6f4e0308dfa81f80f0323bacc51a927c1850a24e7a8e176bb59"),
    }
)
_BASALT_MAGIC = b"BASALTMF"
_ZERO_PACK_ID = b"\x00" * 32
_NPY_HEADER_RE = re.compile(
    r"\{ ?'descr': ?'(?P<descr>[|<>][biufc][0-9]{1,2})',"
    r" ?'fortran_order': ?(?P<fortran>True|False),"
    r" ?'shape': ?\((?P<shape>[0-9, ]{0,2048})\),? ?\}"
)
_NPY_DTYPE_SIZES: dict[str, int] = {
    "|b1": 1,
    "|i1": 1,
    "|u1": 1,
    **{
        f"{endian}{code}": size
        for endian in ("<", ">")
        for code, size in (
            ("i2", 2),
            ("i4", 4),
            ("i8", 8),
            ("u2", 2),
            ("u4", 4),
            ("u8", 8),
            ("f2", 2),
            ("f4", 4),
            ("f8", 8),
            ("c8", 8),
            ("c16", 16),
        )
    },
}
_WIN_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_WIN_ILLEGAL, _RESERVED_TOP = frozenset('<>:"|?*'), frozenset({".pad", ".git", BUNDLE_DIRNAME})
BLOCKED_EXTENSIONS = frozenset(
    {
        ".bin",
        ".pt",
        ".pth",
        ".ckpt",
        ".pkl",
        ".pickle",
        ".h5",
        ".hdf5",
        ".npy",
        ".py",
        ".pyc",
        ".pyo",
        ".pyw",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bat",
        ".cmd",
        ".ps1",
        ".sh",
        ".bash",
        ".zsh",
        ".com",
        ".msi",
        ".wasm",
        ".jar",
        ".class",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
    }
)
SAFETENSORS_EXTENSIONS = (".safetensors", ".st")
DOC_SIDECAR_EXTENSIONS = frozenset({".nfo", ".sfv", ".md5", ".sha1", ".sha256", ".sha512"})
ALLOWED_TEXT_EXTENSIONS = (
    frozenset(
        {".json", ".txt", ".md", ".markdown", ".jinja", ".jinja2", ".tiktoken", ".yaml", ".yml"}
    )
    | DOC_SIDECAR_EXTENSIONS
)
ALLOWED_LICENSE_NAMES = frozenset(
    {"LICENSE", "LICENCE", "NOTICE", "COPYING", "README", "MODEL_CARD"}
)
CHECKSUM_NAMES = frozenset({"SHA256SUMS", "MD5SUMS", "SHA1SUMS", "SHA512SUMS"})
ALLOWED_PROTOBUF_NAMES = frozenset({"tokenizer.model", "tokenizer.model.v3", "spiece.model"})
DATASET_LICENSE_STEMS = frozenset({"LICENSE", "LICENCE", "NOTICE", "COPYING"})
DATASET_CONFIG_JSON_NAMES = frozenset(
    {
        "dataset_info.json",
        "dataset_infos.json",
        "dataset_dict.json",
        "state.json",
        "manifest.json",
        "schema.json",
        "metadata.json",
        "croissant.json",
    }
)
DATASET_CHECKSUM_EXTENSIONS = frozenset({".sha256", ".md5", ".sha1", ".sha512"})
DATASET_ARROW_EXTENSIONS = frozenset({".arrow", ".ipc", ".feather"})
DATASET_TEXT_DATA_EXTENSIONS = frozenset({".jsonl", ".ndjson", ".json", ".csv", ".tsv", ".txt"})
DATASET_NON_DATA_MAX_BYTES = 32 * 1024 * 1024
DATASET_SQL_MAX_BYTES = 1 * 1024 * 1024
DATASET_READ_CHUNK_BYTES = 1024 * 1024
_ST_DTYPE_BITS = {
    "BOOL": 8,
    "U8": 8,
    "I8": 8,
    "F8_E5M2": 8,
    "F8_E4M3": 8,
    "F8_E8M0": 8,
    "I16": 16,
    "U16": 16,
    "F16": 16,
    "BF16": 16,
    "I32": 32,
    "U32": 32,
    "F32": 32,
    "I64": 64,
    "U64": 64,
    "F64": 64,
    "C64": 64,
    "F4": 4,
    "F6_E2M3": 6,
    "F6_E3M2": 6,
}
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class SafetyError(ValueError):
    """Raised when a path, filename, or file payload violates D9 safety rules."""


class SSRFError(SafetyError):
    """Raised when a URL resolves to a blocked scheme, host, or IP range."""


class DNSResolutionError(SSRFError):
    """Raised when DNS resolution fails (host may resolve later in another client)."""


def validate_rel_path(path: str) -> list[str]:
    if not path or not isinstance(path, str):
        raise SafetyError(f"illegal path: {path!r}")
    if len(path) > MAX_REL_PATH_BYTES:
        raise SafetyError(f"path exceeds {MAX_REL_PATH_BYTES} UTF-8 bytes")
    try:
        path_bytes = path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SafetyError("illegal UTF-8 in path") from exc
    if len(path_bytes) > MAX_REL_PATH_BYTES:
        raise SafetyError(f"path exceeds {MAX_REL_PATH_BYTES} UTF-8 bytes")
    if path.count("/") + 1 > MAX_REL_PATH_SEGMENTS:
        raise SafetyError(f"path exceeds {MAX_REL_PATH_SEGMENTS} segments")
    if (
        "\x00" in path
        or "\\" in path
        or path.startswith("/")
        or path.endswith("/")
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
    ):
        raise SafetyError(f"illegal path: {path!r}")
    parts = path.split("/")
    if parts[0].lower() in _RESERVED_TOP:
        raise SafetyError(f"reserved directory in path: {path!r}")
    for seg in parts:
        if (
            not seg
            or len(seg.encode("utf-8")) > MAX_PATH_SEGMENT_BYTES
            or seg in (".", "..")
            or seg.endswith((" ", "."))
            or any(c in _WIN_ILLEGAL for c in seg)
            or seg.split(".", 1)[0].rstrip(" ").upper() in _WIN_RESERVED
        ):
            raise SafetyError(f"unsafe path segment: {seg!r}")
    return parts


def validate_path_set(paths: Iterable[str]) -> list[str]:
    validated, seen, dirs = [], {}, set()
    for p in paths:
        parts = validate_rel_path(p)
        folded = "/".join(s.casefold() for s in parts)
        if folded in seen:
            raise SafetyError(f"case-fold path collision: {p!r} vs {seen[folded]!r}")
        seen[folded] = p
        dirs.update("/".join(s.casefold() for s in parts[:i]) for i in range(1, len(parts)))
        validated.append(p)
    for folded, orig in seen.items():
        if folded in dirs:
            raise SafetyError(f"file/directory prefix collision: {orig!r}")
    return validated


def is_hidden_path(rel: str) -> bool:
    """Return True when any slash-separated segment starts with '.'."""
    return any(seg.startswith(".") for seg in rel.split("/"))


def pinned_runtime_pack(path: str) -> tuple[int, str] | None:
    """Return (compressed_bytes, lowercase_sha256) for an exact allow-listed runtime pack, or None."""
    return PINNED_RUNTIME_PACKS.get(path)


def verify_pinned_pack_lfs_metadata(rel_path: str, lfs: object) -> tuple[int, str] | None:
    """Require matching LFS size and sha256 for pinned runtime packs; return None for other paths."""
    pin = pinned_runtime_pack(rel_path)
    if pin is None:
        return None
    exp_size, exp_sha = pin
    if exp_size <= 0 or not isinstance(lfs, dict):
        raise SafetyError(f"{rel_path}: pinned runtime pack requires matching LFS metadata")
    lfs_size, sha_val, oid_val = lfs.get("size"), lfs.get("sha256"), lfs.get("oid")
    raw_sha = sha_val if sha_val is not None else oid_val
    bad_oid = sha_val is not None and oid_val is not None and (
        not isinstance(oid_val, str) or oid_val.strip().lower() != exp_sha
    )
    if (
        isinstance(lfs_size, bool) or not isinstance(lfs_size, int) or lfs_size != exp_size
        or not isinstance(raw_sha, str) or raw_sha.strip().lower() != exp_sha or bad_oid
    ):
        raise SafetyError(f"{rel_path}: pinned runtime pack LFS metadata mismatch")
    return exp_size, exp_sha


def validate_pinned_runtime_pack_bytes(
    rel_path: str, data: bytes | bytearray, file_size: int
) -> None:
    pin = pinned_runtime_pack(rel_path)
    if pin is None or pin[0] <= 0 or file_size != pin[0] or len(data) != pin[0]:
        raise SafetyError(f"{rel_path}: pinned runtime pack size mismatch")
    if hashlib.sha256(data).hexdigest() != pin[1]:
        raise SafetyError(f"{rel_path}: pinned runtime pack sha256 mismatch")


def classify_file_role(path: str, *, allow_pinned_packs: bool = True) -> str:
    name = validate_rel_path(path)[-1]
    if allow_pinned_packs and path in PINNED_RUNTIME_PACKS:
        return "weights"
    lower, suffix = name.lower(), Path(name.lower()).suffix
    if suffix in BLOCKED_EXTENSIONS:
        raise SafetyError(f"blocked file extension {suffix!r}: {path}")
    if suffix in (*SAFETENSORS_EXTENSIONS, ".gguf", ".basalt"):
        return "weights"
    if suffix == ".npz":
        return "config"
    if lower in ALLOWED_PROTOBUF_NAMES:
        return "tokenizer"
    if suffix in ALLOWED_TEXT_EXTENSIONS:
        if suffix in DOC_SIDECAR_EXTENSIONS:
            return "doc"
        stem = name.upper().split(".", 1)[0]
        if suffix in (".txt", ".md", ".markdown") and stem in ALLOWED_LICENSE_NAMES:
            return "license" if stem.startswith(("LICEN", "NOTICE", "COPYING")) else "doc"
        if suffix in (".md", ".markdown"):
            return "doc"
        return (
            "tokenizer"
            if (suffix == ".tiktoken" or any(k in lower for k in ("tokenizer", "vocab", "merges")))
            else "config"
        )
    if name.upper() in ALLOWED_LICENSE_NAMES:
        return "license" if name.upper() in {"LICENSE", "LICENCE", "NOTICE", "COPYING"} else "doc"
    if name.upper() in CHECKSUM_NAMES:
        return "doc"
    raise SafetyError(f"file type not on allow-list: {path}")


def classify_ext_v1_file_role(path: str) -> str:
    """Classify an external BitTorrent v1 file, allowing root '.gitattributes' as 'doc'."""
    if path == ".gitattributes":
        return "doc"
    return classify_file_role(path, allow_pinned_packs=False)


def classify_dataset_file_role(path: str) -> str:
    """Classify a dataset file path into license, doc, config, or data (first match wins)."""
    parts = validate_rel_path(path)
    if any(seg.startswith(".") for seg in parts):
        raise SafetyError(f"hidden file not allowed in dataset: {path}")
    name = parts[-1]
    lower = name.lower()
    suffix = Path(lower).suffix
    upper = name.upper()
    stem_upper = Path(name).stem.upper()

    if upper in DATASET_LICENSE_STEMS or (
        suffix in (".txt", ".md") and stem_upper in DATASET_LICENSE_STEMS
    ):
        return "license"
    if (
        upper in ("README", "README.TXT")
        or suffix in (".md", ".markdown")
        or upper in CHECKSUM_NAMES
        or suffix in DATASET_CHECKSUM_EXTENSIONS
    ):
        return "doc"
    if suffix in (".yaml", ".yml"):
        return "config"
    if lower in DATASET_CONFIG_JSON_NAMES:
        return "config"
    if suffix == ".sql":
        return "doc"
    if suffix == ".parquet":
        return "data"
    if suffix in DATASET_ARROW_EXTENSIONS:
        return "data"
    if suffix in DATASET_TEXT_DATA_EXTENSIONS:
        return "data"
    raise SafetyError(f"unsupported dataset file type: {path}")


def dataset_file_max_bytes(path: str, role: str) -> int | None:
    """Return per-file byte limit for non-data dataset files, or None for data files."""
    if role == "data":
        return None
    if path.lower().endswith(".sql"):
        return DATASET_SQL_MAX_BYTES
    return DATASET_NON_DATA_MAX_BYTES


def validate_local_file(root: Path, rel_path: str) -> Path:
    cur = root
    for seg in validate_rel_path(rel_path):
        cur = cur / seg
        if cur.is_symlink():
            raise SafetyError(f"symlink rejected: {rel_path}")
    resolved = cur.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise SafetyError(f"path escapes root: {rel_path}") from exc
    if not resolved.is_file():
        raise SafetyError(f"not a regular file: {rel_path}")
    return resolved


def looks_like_zip(data: bytes) -> bool:
    return any(data.startswith(m) for m in _ZIP_MAGICS)


def looks_like_pickle(data: bytes) -> bool:
    if not data:
        return False
    if len(data) >= 2 and data[0] == 0x80 and data[1] in (2, 3, 4, 5):
        return True
    head = data[:512]
    if head.startswith((b"(dp", b"(lp", b"}q\x00", b"]q\x00")):
        return True
    if head.startswith((b"c", b"(c")):
        lines = head.splitlines()
        if len(lines) >= 2 and all(32 <= b < 127 for b in lines[0][:64]):
            return True
    return any(m in head[:4] for m in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"))


def safetensors_header_needed_bytes(prefix: bytes) -> int:
    if len(prefix) < 8:
        return 8
    hlen = struct.unpack_from("<Q", prefix, 0)[0]
    if not (0 < hlen <= MAX_SAFETENSORS_HEADER):
        raise SafetyError(f"safetensors header length out of bounds: {hlen}")
    return 8 + hlen


def validate_safetensors_header(data: bytes, file_size: int) -> dict:
    if file_size < 8 or len(data) < 8:
        raise SafetyError("safetensors file too short")
    hlen = struct.unpack_from("<Q", data, 0)[0]
    if not (0 < hlen <= MAX_SAFETENSORS_HEADER) or 8 + hlen > file_size or len(data) < 8 + hlen:
        raise SafetyError(f"invalid safetensors header size: {hlen}")
    try:
        header = json.loads(data[8 : 8 + hlen].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SafetyError(f"invalid safetensors JSON header: {exc}") from exc
    if not isinstance(header, dict):
        raise SafetyError("safetensors header must be a JSON object")

    region, intervals = file_size - 8 - hlen, []
    max_bits = region * 8
    for name, entry in header.items():
        if name == "__metadata__":
            if not isinstance(entry, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in entry.items()
            ):
                raise SafetyError("invalid safetensors __metadata__")
            continue
        if not isinstance(entry, dict):
            raise SafetyError(f"invalid tensor entry: {name!r}")
        dtype, shape, offsets = entry.get("dtype"), entry.get("shape"), entry.get("data_offsets")
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(o, int) and not isinstance(o, bool) for o in offsets)
        ):
            raise SafetyError(f"invalid data_offsets: {name!r}")
        start, end = offsets
        if start < 0 or end < start or end > region:
            raise SafetyError(f"invalid tensor offsets or byte length for {name!r}")
        if (
            not isinstance(dtype, str)
            or dtype not in _ST_DTYPE_BITS
            or not isinstance(shape, list)
            or len(shape) > MAX_SAFETENSORS_RANK
            or not all(
                isinstance(d, int) and not isinstance(d, bool) and 0 <= d <= MAX_SAFETENSORS_DIM
                for d in shape
            )
        ):
            raise SafetyError(f"invalid tensor dtype or shape: {name!r}")
        if any(d == 0 for d in shape):
            bits = 0
        else:
            bits = _ST_DTYPE_BITS[dtype]
            for d in shape:
                bits *= d
                if bits > max_bits:
                    raise SafetyError(f"invalid tensor offsets or byte length for {name!r}")
        if bits % 8 != 0 or end - start != bits // 8:
            raise SafetyError(f"invalid tensor offsets or byte length for {name!r}")
        intervals.append((start, end))
    cursor = 0
    for start, end in sorted(intervals):
        if start != cursor:
            raise SafetyError(
                f"non-contiguous safetensors data_offsets at {start} (expected {cursor})"
            )
        cursor = end
    if cursor != region:
        raise SafetyError(f"trailing unclaimed bytes in safetensors: covered {cursor} of {region}")
    return header


def validate_gguf_header(data: bytes, file_size: int) -> dict[str, int]:
    if file_size < 24 or len(data) < 24 or data[:4] != b"GGUF":
        raise SafetyError("invalid GGUF header")
    version, tensors, kvs = struct.unpack_from("<IQQ", data, 4)
    if version not in (2, 3) or tensors > MAX_GGUF_COUNTS or kvs > MAX_GGUF_COUNTS:
        raise SafetyError(f"unsupported or unsafe GGUF header: v={version}")
    return {"version": version, "tensor_count": tensors, "kv_count": kvs}


def validate_basalt_header(
    data: bytes | bytearray, file_size: int, rel_path: str
) -> dict[str, int]:
    """Validate a .basalt container's 64 KiB header without reading or hashing section payloads."""
    if (
        not isinstance(data, (bytes, bytearray))
        or not isinstance(file_size, int)
        or isinstance(file_size, bool)
        or not isinstance(rel_path, str)
    ):
        raise SafetyError("invalid arguments to Basalt header validator")
    if file_size < BASALT_HEADER_BYTES or len(data) < BASALT_HEADER_BYTES:
        raise SafetyError("Basalt file or header buffer shorter than 64 KiB")
    magic, version, n_sections, file_bytes, part, extra_parts, _reserved, pack_id = (
        struct.unpack_from("<8sIIQBB6s32s", data, 0)
    )
    if magic != _BASALT_MAGIC:
        raise SafetyError("invalid Basalt magic")
    if version not in (2, 3):
        raise SafetyError(f"unsupported Basalt version: {version}")
    if not (1 <= n_sections <= BASALT_MAX_SECTIONS):
        raise SafetyError(f"Basalt section count out of bounds: {n_sections}")
    if file_bytes != file_size:
        raise SafetyError(f"Basalt file_bytes ({file_bytes}) != actual size ({file_size})")
    if version == 2 and (part != 0 or extra_parts != 0):
        raise SafetyError("Basalt v2 cannot be a multi-part pack")

    is_one_file = part == 0 and extra_parts == 0
    if is_one_file:
        if pack_id != _ZERO_PACK_ID:
            raise SafetyError("one-file Basalt pack must have all-zero pack_id")
    else:
        if extra_parts < 1 or part > extra_parts or extra_parts >= BASALT_MAX_PARTS:
            raise SafetyError(f"invalid Basalt part header: part={part}, extra_parts={extra_parts}")
        if pack_id == _ZERO_PACK_ID:
            raise SafetyError("multi-part Basalt pack must have non-zero pack_id")
        expected_suffix = f"-{part + 1:02d}.basalt"
        if not Path(rel_path).name.lower().endswith(expected_suffix):
            raise SafetyError(
                f"multi-part Basalt filename must end with {expected_suffix!r}: {rel_path}"
            )

    part_table_offset = 64 + n_sections * 128
    if part_table_offset > BASALT_HEADER_BYTES:
        raise SafetyError("Basalt section table exceeds 64 KiB header")

    part_sizes: dict[int, int] = {part: file_bytes}
    if part == 0 and extra_parts > 0:
        if part_table_offset + extra_parts * 40 > BASALT_HEADER_BYTES:
            raise SafetyError("Basalt section and part tables exceed 64 KiB header")
        for idx in range(extra_parts):
            p_bytes, p_pack_id = struct.unpack_from("<Q32s", data, part_table_offset + idx * 40)
            if p_bytes < BASALT_HEADER_BYTES:
                raise SafetyError(f"Basalt part {idx + 2} size shorter than 64 KiB: {p_bytes}")
            if p_pack_id != pack_id:
                raise SafetyError(f"Basalt part {idx + 2} pack_id mismatch")
            part_sizes[idx + 1] = p_bytes

    seen_names: set[str] = set()
    intervals_by_part: dict[int, list[tuple[int, int]]] = {}
    for idx in range(n_sections):
        name_raw, s_offset, s_bytes, _s_sha256, s_part, _s_reserved = struct.unpack_from(
            "<64sQQ32sB15s", data, 64 + idx * 128
        )
        nul_idx = name_raw.find(b"\x00")
        if nul_idx == -1:
            name_bytes = name_raw
        else:
            name_bytes = name_raw[:nul_idx]
            if any(b != 0 for b in name_raw[nul_idx:]):
                raise SafetyError("non-NUL trailing bytes in Basalt section name")
        if not name_bytes:
            raise SafetyError("empty Basalt section name")
        try:
            name = name_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SafetyError("invalid UTF-8 in Basalt section name") from exc
        if any(ord(c) < 0x20 or ord(c) == 0x7F or 0x80 <= ord(c) <= 0x9F for c in name):
            raise SafetyError(f"control character in Basalt section name: {name!r}")
        if name in seen_names:
            raise SafetyError(f"duplicate Basalt section name: {name!r}")
        seen_names.add(name)

        if s_offset < BASALT_HEADER_BYTES or s_offset % BASALT_SECTION_ALIGN != 0:
            raise SafetyError(f"invalid Basalt section offset for {name!r}: {s_offset}")

        if is_one_file:
            if s_part != 0:
                raise SafetyError(f"Basalt section {name!r} has non-zero part in one-file pack")
        elif part == 0:
            if s_part > extra_parts:
                raise SafetyError(f"Basalt section {name!r} part {s_part} out of range")
        else:
            if s_part != part:
                raise SafetyError(
                    f"Basalt section {name!r} part {s_part} does not match header part {part}"
                )

        bound = file_bytes if s_part == part else part_sizes[s_part]
        if s_offset + s_bytes > bound:
            raise SafetyError(f"Basalt section {name!r} exceeds part {s_part} bounds")

        if s_bytes > 0:
            intervals_by_part.setdefault(s_part, []).append((s_offset, s_offset + s_bytes))

    for p, intervals in intervals_by_part.items():
        intervals.sort()
        prev_end = 0
        for start, end in intervals:
            if start < prev_end:
                raise SafetyError(f"overlapping Basalt sections in part {p}")
            prev_end = end

    return {
        "version": version,
        "sections": n_sections,
        "part": part,
        "extra_parts": extra_parts,
    }


def _validate_npy_header(header_bytes: bytes, payload_bytes: int) -> None:
    try:
        header_text = header_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise SafetyError("non-ASCII bytes in NPY header") from exc
    if not header_text.endswith("\n"):
        raise SafetyError("NPY header must end with newline")
    body = header_text[:-1].rstrip(" ")
    match = _NPY_HEADER_RE.fullmatch(body)
    if match is None:
        raise SafetyError("disallowed or malformed NPY header")
    descr = match.group("descr")
    item_size = _NPY_DTYPE_SIZES.get(descr)
    if item_size is None:
        raise SafetyError(f"disallowed NPY dtype: {descr!r}")
    shape_str = match.group("shape")
    if shape_str.strip() == "":
        dims: list[int] = []
    else:
        if "," not in shape_str:
            raise SafetyError(f"single-dimension NPY shape missing trailing comma: ({shape_str})")
        parts = [seg.strip() for seg in shape_str.split(",")]
        if parts and parts[-1] == "":
            parts.pop()
        if not parts or len(parts) > 64:
            raise SafetyError(f"NPY shape rank out of bounds: {len(parts)}")
        dims = []
        for seg in parts:
            if not (1 <= len(seg) <= 19 and seg.isascii() and seg.isdigit()):
                raise SafetyError(f"invalid NPY shape dimension: {seg!r}")
            val = int(seg)
            if val > MAX_SAFETENSORS_DIM:
                raise SafetyError(f"NPY shape dimension exceeds 2^63-1: {val}")
            dims.append(val)
    if any(d == 0 for d in dims):
        expected_bytes = 0
    else:
        expected_bytes = item_size
        for d in dims:
            expected_bytes *= d
            if expected_bytes > MAX_NPZ_UNCOMPRESSED_BYTES:
                raise SafetyError("NPY array byte size exceeds limit")
    if expected_bytes != payload_bytes:
        raise SafetyError(
            f"NPY payload size mismatch: expected {expected_bytes}, got {payload_bytes}"
        )


def _validate_npz_member(
    data: bytes | bytearray,
    data_start: int,
    data_end: int,
    method: int,
    declared_size: int,
    expected_crc: int,
) -> None:
    running_crc = 0
    produced = 0
    header_buf = bytearray()
    prefix_len: int | None = None
    header_len: int | None = None
    header_validated = False

    def _feed(chunk: bytes | bytearray) -> None:
        nonlocal running_crc, prefix_len, header_len, header_validated
        running_crc = zlib.crc32(chunk, running_crc)
        if header_validated:
            return
        if prefix_len is None:
            need = 12 - len(header_buf)
            take = min(len(chunk), need)
            header_buf.extend(chunk[:take])
            rem = chunk[take:]
            if len(header_buf) < 10:
                return
            if header_buf[:6] != b"\x93NUMPY":
                raise SafetyError("invalid NPY magic")
            major, minor = header_buf[6], header_buf[7]
            if (major, minor) == (1, 0):
                prefix_len = 10
                header_len = struct.unpack_from("<H", header_buf, 8)[0]
            elif (major, minor) in ((2, 0), (3, 0)):
                if len(header_buf) < 12:
                    return
                prefix_len = 12
                header_len = struct.unpack_from("<I", header_buf, 8)[0]
            else:
                raise SafetyError(f"unsupported NPY version: {(major, minor)}")
            if not (1 <= header_len <= MAX_NPY_HEADER_BYTES):
                raise SafetyError(f"NPY header length out of bounds: {header_len}")
            total_hdr = prefix_len + header_len
            if total_hdr > declared_size:
                raise SafetyError("NPY header exceeds declared member size")
            if len(header_buf) < total_hdr and rem:
                take2 = min(len(rem), total_hdr - len(header_buf))
                header_buf.extend(rem[:take2])
            if len(header_buf) >= total_hdr:
                _validate_npy_header(
                    bytes(header_buf[prefix_len:total_hdr]), declared_size - total_hdr
                )
                header_buf.clear()
                header_validated = True
        else:
            assert header_len is not None
            total_hdr = prefix_len + header_len
            need = total_hdr - len(header_buf)
            if need > 0:
                take = min(len(chunk), need)
                header_buf.extend(chunk[:take])
            if len(header_buf) >= total_hdr:
                _validate_npy_header(
                    bytes(header_buf[prefix_len:total_hdr]), declared_size - total_hdr
                )
                header_buf.clear()
                header_validated = True

    cpos = data_start
    if method == 0:
        while cpos < data_end:
            nxt = min(cpos + NPZ_CHUNK_BYTES, data_end)
            chunk = data[cpos:nxt]
            cpos = nxt
            produced += len(chunk)
            _feed(chunk)
    else:
        dec = zlib.decompressobj(-15)
        while not dec.eof:
            if dec.unconsumed_tail:
                inp: bytes | bytearray = dec.unconsumed_tail
                from_tail = True
                fed_empty = False
            elif cpos < data_end:
                nxt = min(cpos + NPZ_CHUNK_BYTES, data_end)
                inp = data[cpos:nxt]
                cpos = nxt
                from_tail = False
                fed_empty = False
            else:
                inp = b""
                from_tail = False
                fed_empty = True
            max_length = min(NPZ_CHUNK_BYTES, declared_size - produced + 1)
            try:
                out = dec.decompress(inp, max_length)
            except zlib.error as exc:
                raise SafetyError(f"invalid DEFLATE stream in NPZ: {exc}") from exc
            if out:
                produced += len(out)
                if produced > declared_size:
                    raise SafetyError("NPZ member decompressed past declared size")
                _feed(out)
            elif not dec.eof and (
                fed_empty or (from_tail and len(dec.unconsumed_tail) >= len(inp))
            ):
                raise SafetyError("truncated DEFLATE stream in NPZ")
        if not dec.eof or dec.unused_data or cpos != data_end:
            raise SafetyError("trailing or unconsumed data in NPZ DEFLATE stream")

    if produced != declared_size:
        raise SafetyError(f"NPZ member size mismatch: expected {declared_size}, got {produced}")
    if (running_crc & 0xFFFFFFFF) != expected_crc:
        raise SafetyError("NPZ member CRC-32 mismatch")
    if not header_validated:
        raise SafetyError("truncated NPY header in NPZ member")


def _parse_zip_extra_zip64(extra: bytes) -> bytes | None:
    """Validate ZIP extra fields: allow at most one ZIP64 (0x0001) field, reject all others."""
    epos = 0
    elen = len(extra)
    z64_payload: bytes | None = None
    while epos < elen:
        if epos + 4 > elen:
            raise SafetyError("truncated ZIP extra field")
        hid, hlen = struct.unpack_from("<HH", extra, epos)
        epos += 4
        if epos + hlen > elen:
            raise SafetyError("truncated ZIP extra field payload")
        if hid != 0x0001:
            raise SafetyError(f"disallowed ZIP extra field 0x{hid:04x} in NPZ")
        if z64_payload is not None:
            raise SafetyError("duplicate ZIP64 extra field in NPZ")
        z64_payload = extra[epos : epos + hlen]
        epos += hlen
    return z64_payload


def validate_npz(data: bytes | bytearray) -> None:
    """Strictly validate an NPZ archive as numeric-only NPY arrays without disk extraction."""
    if not isinstance(data, (bytes, bytearray)):
        raise SafetyError("NPZ data must be bytes or bytearray")
    total_len = len(data)
    if not (22 <= total_len <= MAX_NPZ_BYTES):
        raise SafetyError(f"NPZ size out of bounds: {total_len}")

    eocd_pos = total_len - 22
    sig, disk_no, cd_disk, entries_disk, entries_total, cd_size, cd_offset, comment_len = (
        struct.unpack_from("<4sHHHHIIH", data, eocd_pos)
    )
    if (
        sig != b"PK\x05\x06"
        or comment_len != 0
        or disk_no != 0
        or cd_disk != 0
        or entries_disk != entries_total
        or not (1 <= entries_total <= MAX_NPZ_MEMBERS)
        or cd_offset + cd_size != eocd_pos
    ):
        raise SafetyError("invalid NPZ ZIP end-of-central-directory record")

    entries: list[tuple[int, bytes, int, int, int, int, int]] = []
    names: list[str] = []
    total_uncompressed = 0
    pos = cd_offset
    cd_end = cd_offset + cd_size
    for _ in range(entries_total):
        if pos + 46 > cd_end:
            raise SafetyError("truncated NPZ central directory entry")
        (
            csig,
            _ver_made,
            _ver_need,
            flags,
            method,
            _mtime,
            _mdate,
            crc,
            csize,
            usize,
            name_len,
            extra_len,
            ccomment_len,
            disk_start,
            _int_attr,
            ext_attr,
            local_offset,
        ) = struct.unpack_from("<4sHHHHHHIIIHHHHHII", data, pos)
        if csig != b"PK\x01\x02":
            raise SafetyError("invalid NPZ central directory entry signature")
        if ccomment_len != 0 or disk_start != 0:
            raise SafetyError("disallowed NPZ central entry comment or multi-disk archive")
        if csize == 0xFFFFFFFF or usize == 0xFFFFFFFF or local_offset == 0xFFFFFFFF:
            raise SafetyError("disallowed ZIP64 sentinel in NPZ central directory")
        if flags & ~0x0806 != 0:
            raise SafetyError(f"disallowed ZIP flags in NPZ: 0x{flags:04x}")
        if method not in (0, 8):
            raise SafetyError(f"unsupported ZIP compression method in NPZ: {method}")
        if method == 0 and csize != usize:
            raise SafetyError("stored NPZ member has mismatched compressed/uncompressed sizes")
        file_type = (ext_attr >> 16) & 0xF000
        if file_type not in (0, 0x8000):
            raise SafetyError(f"disallowed ZIP member file type in NPZ: 0x{file_type:04x}")

        next_pos = pos + 46 + name_len + extra_len + ccomment_len
        if next_pos > cd_end:
            raise SafetyError("truncated NPZ central directory entry fields")
        name_bytes = bytes(data[pos + 46 : pos + 46 + name_len])
        cextra = bytes(data[pos + 46 + name_len : pos + 46 + name_len + extra_len])
        if cextra:
            _parse_zip_extra_zip64(cextra)
        pos = next_pos

        encoding = "utf-8" if (flags & 0x0800) else "ascii"
        try:
            name = name_bytes.decode(encoding)
        except UnicodeDecodeError as exc:
            raise SafetyError("invalid filename encoding in NPZ") from exc
        if not name.endswith(".npy"):
            raise SafetyError(f"non-.npy member in NPZ: {name!r}")
        validate_rel_path(name)
        names.append(name)

        total_uncompressed += usize
        if total_uncompressed > MAX_NPZ_UNCOMPRESSED_BYTES:
            raise SafetyError("NPZ total uncompressed size exceeds 256 MiB")

        entries.append((local_offset, name_bytes, flags, method, crc, csize, usize))

    if pos != cd_end:
        raise SafetyError("trailing bytes in NPZ central directory")
    validate_path_set(names)

    entries.sort(key=lambda e: e[0])
    expected_offset = 0
    member_ranges: list[tuple[int, int, int, int, int]] = []
    for local_offset, name_bytes, flags, method, crc, csize, usize in entries:
        if local_offset != expected_offset:
            raise SafetyError("gap, overlap, or prefix bytes in NPZ local entries")
        if local_offset + 30 > cd_offset:
            raise SafetyError("truncated NPZ local file header")
        (
            lsig,
            _lver,
            lflags,
            lmethod,
            _lmtime,
            _lmdate,
            lcrc,
            lcsize,
            lusize,
            lname_len,
            lextra_len,
        ) = struct.unpack_from("<4sHHHHHIIIHH", data, local_offset)
        if lsig != b"PK\x03\x04":
            raise SafetyError("invalid NPZ local file header signature")
        data_start = local_offset + 30 + lname_len + lextra_len
        if data_start > cd_offset:
            raise SafetyError("truncated NPZ local file header fields")
        lname_bytes = bytes(data[local_offset + 30 : local_offset + 30 + lname_len])
        lextra = bytes(data[local_offset + 30 + lname_len : data_start])

        z64_payload = _parse_zip_extra_zip64(lextra) if lextra else None
        if lusize == 0xFFFFFFFF or lcsize == 0xFFFFFFFF:
            need_u = lusize == 0xFFFFFFFF
            need_c = lcsize == 0xFFFFFFFF
            need_bytes = (8 if need_u else 0) + (8 if need_c else 0)
            if z64_payload is None or len(z64_payload) < need_bytes:
                raise SafetyError("missing or short ZIP64 extra field in NPZ local header")
            zpos = 0
            if need_u:
                lusize = struct.unpack_from("<Q", z64_payload, zpos)[0]
                zpos += 8
            if need_c:
                lcsize = struct.unpack_from("<Q", z64_payload, zpos)[0]
                zpos += 8

        if (
            lname_bytes != name_bytes
            or lflags != flags
            or lmethod != method
            or lcrc != crc
            or lcsize != csize
            or lusize != usize
        ):
            raise SafetyError("NPZ local header does not match central directory entry")

        data_end = data_start + csize
        if data_end > cd_offset:
            raise SafetyError("NPZ member data extends past central directory")
        member_ranges.append((data_start, data_end, method, usize, crc))
        expected_offset = data_end

    if expected_offset != cd_offset:
        raise SafetyError("trailing gap between last NPZ member and central directory")

    for data_start, data_end, method, usize, crc in member_ranges:
        _validate_npz_member(data, data_start, data_end, method, usize, crc)


def _read_varint(buf: bytes, pos: int, *, allow_eof: bool = False) -> tuple[int | None, int]:
    val = shift = 0
    for _ in range(10):
        if pos >= len(buf):
            if allow_eof:
                return None, pos
            raise SafetyError("truncated protobuf varint")
        b = buf[pos]
        pos += 1
        if shift > 0 and b == 0:
            raise SafetyError("non-canonical overlong protobuf varint")
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise SafetyError("overlong protobuf varint")


_MODELPROTO_TAGS = frozenset({0x0A, 0x12, 0x1A, 0x22, 0x2A})


def validate_protobuf_model(data: bytes, *, file_size: int | None = None) -> None:
    """Validate SentencePiece ModelProto (full file, or streaming prefix when file_size > len(data)) (F11/G11/P10)."""
    prefix_mode = file_size is not None and len(data) < file_size
    total = len(data) if file_size is None else file_size
    if (
        not data
        or not (0 < total <= MAX_PROTOBUF_MODEL_BYTES)
        or looks_like_zip(data)
        or looks_like_pickle(data)
    ):
        raise SafetyError("invalid or disallowed tokenizer model payload")
    pos, n, seen = 0, len(data), set()
    while pos < n:
        tag = data[pos]
        pos += 1
        if tag not in _MODELPROTO_TAGS:
            raise SafetyError(f"disallowed ModelProto top-level tag byte: 0x{tag:02x}")
        length, pos = _read_varint(data, pos, allow_eof=prefix_mode)
        if length is None:
            break
        if length < 0 or pos + length > total:
            raise SafetyError("truncated ModelProto field")
        pos += length
        seen.add(tag >> 3)
    if not prefix_mode and not (seen & {1, 2}):
        raise SafetyError("ModelProto missing required pieces (1) or trainer_spec (2)")


def validate_text_payload(rel_path: str, data: bytes) -> None:
    if looks_like_zip(data) or data.startswith(b"#!") or b"\x00" in data:
        raise SafetyError(f"{rel_path}: disallowed content in text file")
    try:
        text = data.decode("utf-8")
        if Path(rel_path.lower()).suffix == ".json":
            json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SafetyError(f"{rel_path}: invalid UTF-8 or JSON: {exc}") from exc


def _validate_by_kind(rel_path: str, data: bytes, file_size: int, *, stream_prefix: bool) -> str:
    role = classify_file_role(rel_path)
    if pinned_runtime_pack(rel_path) is not None:
        if stream_prefix:
            raise SafetyError(f"{rel_path}: pinned runtime pack requires full-file verification")
        validate_pinned_runtime_pack_bytes(rel_path, data, file_size)
        return role
    lower, suffix = Path(rel_path).name.lower(), Path(rel_path.lower()).suffix
    if suffix in SAFETENSORS_EXTENSIONS:
        validate_safetensors_header(data, file_size)
    elif suffix == ".gguf":
        validate_gguf_header(data, file_size)
    elif suffix == ".basalt":
        validate_basalt_header(data, file_size, rel_path)
    elif suffix == ".npz":
        if len(data) != file_size:
            raise SafetyError(f"{rel_path}: incomplete NPZ payload ({len(data)} of {file_size})")
        validate_npz(data)
    elif lower in ALLOWED_PROTOBUF_NAMES:
        validate_protobuf_model(
            data[:file_size] if len(data) >= file_size else data,
            file_size=file_size if stream_prefix else None,
        )
    elif stream_prefix:
        if looks_like_zip(data) or data.startswith(b"#!") or b"\x00" in data:
            raise SafetyError(f"{rel_path}: disallowed text prefix")
    else:
        validate_text_payload(rel_path, data)
    return role


def validate_stream_header(rel_path: str, prefix: bytes, file_size: int) -> None:
    _validate_by_kind(rel_path, prefix, file_size, stream_prefix=True)


def validate_file_bytes(rel_path: str, data: bytes) -> str:
    return _validate_by_kind(rel_path, data, len(data), stream_prefix=False)


class DatasetFileChecker:
    """Bounded-memory streaming validator for dataset files (first/last 8 bytes + incremental UTF-8)."""

    def __init__(self, path: str, size: int) -> None:
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise SafetyError(f"{path}: invalid file size {size!r}")
        self.path = path
        self.size = size
        self.role = classify_dataset_file_role(path)
        if self.role == "data" and size == 0:
            raise SafetyError(f"{path}: dataset data file cannot be empty")
        max_sz = dataset_file_max_bytes(path, self.role)
        if max_sz is not None and size > max_sz:
            raise SafetyError(f"{path}: exceeds {max_sz}-byte limit")
        suffix = Path(path.lower()).suffix
        if suffix == ".parquet":
            self.kind = "parquet"
            if size < 12:
                raise SafetyError(f"{path}: Parquet file shorter than 12 bytes")
        elif suffix in DATASET_ARROW_EXTENSIONS:
            self.kind = "arrow"
            if size < 8:
                raise SafetyError(f"{path}: Arrow/IPC file shorter than 8 bytes")
        else:
            self.kind = "text"
        self._head = bytearray()
        self._tail = bytearray()
        self._seen = 0
        self._head_checked = False
        self._decoder = (
            codecs.getincrementaldecoder("utf-8")(errors="strict") if self.kind == "text" else None
        )

    def feed(self, chunk: bytes | bytearray | memoryview) -> None:
        if not chunk:
            return
        data = chunk if isinstance(chunk, (bytes, bytearray)) else bytes(chunk)
        n = len(data)
        self._seen += n
        if self._seen > self.size:
            raise SafetyError(f"{self.path}: exceeded declared size {self.size}")
        if len(self._head) < 8:
            self._head.extend(data[: 8 - len(self._head)])
        if n >= 8:
            self._tail[:] = data[-8:]
        else:
            keep = 8 - n
            prefix = self._tail[-keep:] if len(self._tail) > keep else self._tail
            self._tail[:] = prefix + data

        if self.kind == "parquet":
            if not self._head_checked and len(self._head) >= 4:
                if bytes(self._head[:4]) != b"PAR1":
                    raise SafetyError(f"{self.path}: invalid Parquet header magic")
                self._head_checked = True
        elif self.kind == "arrow":
            if not self._head_checked and len(self._head) >= 4:
                if bytes(self._head[:4]) == b"\xff\xff\xff\xff":
                    self._head_checked = True
                elif len(self._head) >= 6:
                    if bytes(self._head[:6]) == b"ARROW1":
                        if self.size < 18:
                            raise SafetyError(f"{self.path}: Arrow file shorter than 18 bytes")
                        self._head_checked = True
                    else:
                        raise SafetyError(f"{self.path}: invalid Arrow/IPC header magic")
                elif not b"ARROW1".startswith(bytes(self._head)):
                    raise SafetyError(f"{self.path}: invalid Arrow/IPC header magic")
        else:
            if b"\x00" in data:
                raise SafetyError(f"{self.path}: NUL byte in text file")
            if len(self._head) >= 2 and bytes(self._head[:2]) == b"#!":
                raise SafetyError(f"{self.path}: shebang not allowed in text file")
            if len(self._head) >= 4 and looks_like_zip(bytes(self._head[:4])):
                raise SafetyError(f"{self.path}: ZIP archive magic in text file")
            try:
                assert self._decoder is not None
                self._decoder.decode(data, final=False)
            except UnicodeDecodeError as exc:
                raise SafetyError(f"{self.path}: invalid UTF-8: {exc}") from exc

    def _check_final_head_tail(self) -> None:
        head, tail = bytes(self._head), bytes(self._tail)
        if self.kind == "parquet":
            if self.size < 12 or head[:4] != b"PAR1" or tail[-4:] != b"PAR1":
                raise SafetyError(f"{self.path}: invalid Parquet magic header or footer")
        elif self.kind == "arrow":
            is_file = self.size >= 18 and head[:6] == b"ARROW1" and tail[-6:] == b"ARROW1"
            is_stream = self.size >= 8 and head[:4] == b"\xff\xff\xff\xff"
            if not (is_file or is_stream):
                raise SafetyError(f"{self.path}: invalid Arrow/IPC magic header or footer")
        else:
            if head.startswith(b"#!") or looks_like_zip(head):
                raise SafetyError(f"{self.path}: disallowed prefix in text file")

    def check_head_tail(self, head: bytes, tail: bytes) -> str:
        if self.kind not in ("parquet", "arrow"):
            raise SafetyError(f"{self.path}: head/tail shortcut only applies to Parquet/Arrow")
        self._head[:] = head[:8]
        self._tail[:] = tail[-8:]
        self._check_final_head_tail()
        return self.role

    def finish(self) -> str:
        if self._seen != self.size:
            raise SafetyError(f"{self.path}: size mismatch ({self._seen} != {self.size})")
        self._check_final_head_tail()
        if self.kind == "text":
            try:
                assert self._decoder is not None
                self._decoder.decode(b"", final=True)
            except UnicodeDecodeError as exc:
                raise SafetyError(f"{self.path}: truncated or invalid UTF-8: {exc}") from exc
        return self.role


def _validate_dataset_fileobj(rel_path: str, f: Any, size: int) -> str:
    checker = DatasetFileChecker(rel_path, size)
    if checker.kind in ("parquet", "arrow") and size > DATASET_READ_CHUNK_BYTES:
        seekable = getattr(f, "seekable", None)
        can_seek = bool(seekable()) if callable(seekable) else hasattr(f, "seek")
        if can_seek:
            head = f.read(8)
            if len(head) != 8:
                raise SafetyError(f"{rel_path}: short read of header")
            try:
                f.seek(size - 8)
            except (AttributeError, OSError):
                checker.feed(head)
            else:
                tail = f.read(9)
                if len(tail) != 8:
                    raise SafetyError(f"{rel_path}: size mismatch while reading tail")
                return checker.check_head_tail(head, tail)
    while True:
        chunk = f.read(DATASET_READ_CHUNK_BYTES)
        if not chunk:
            break
        checker.feed(chunk)
    return checker.finish()


def validate_open_fd(rel_path: str, fd: int, *, asset_type: str = "model") -> str:
    """Validate an already-opened regular file descriptor strictly via fstat (reused by publish and adopt-cache)."""
    if asset_type == "dataset":
        classify_dataset_file_role(rel_path)
    else:
        classify_file_role(rel_path)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SafetyError(f"not a regular file: {rel_path}")
    size, suffix = st.st_size, Path(rel_path.lower()).suffix
    if asset_type != "dataset" and (pin := pinned_runtime_pack(rel_path)) is not None:
        exp_size, exp_sha = pin
        if exp_size <= 0 or size != exp_size:
            raise SafetyError(
                f"{rel_path}: pinned runtime pack size mismatch ({size} != {exp_size})"
            )
        dup_fd = os.dup(fd)
        try:
            os.lseek(dup_fd, 0, os.SEEK_SET)
            with os.fdopen(dup_fd, "rb") as f:
                dup_fd = -1
                h, total = hashlib.sha256(), 0
                while chunk := f.read(min(PINNED_PACK_CHUNK_BYTES, exp_size - total + 1)):
                    total += len(chunk)
                    if total > exp_size:
                        raise SafetyError(f"{rel_path}: pinned runtime pack grew past {exp_size}")
                    h.update(chunk)
        finally:
            if dup_fd >= 0:
                os.close(dup_fd)
        if total != exp_size or h.hexdigest() != exp_sha:
            raise SafetyError(f"{rel_path}: pinned runtime pack size or sha256 mismatch")
        return "weights"
    dup_fd = os.dup(fd)
    try:
        os.lseek(dup_fd, 0, os.SEEK_SET)
        with os.fdopen(dup_fd, "rb") as f:
            dup_fd = -1
            if asset_type == "dataset":
                return _validate_dataset_fileobj(rel_path, f, size)
            if suffix in SAFETENSORS_EXTENSIONS:
                h8 = f.read(8)
                data = h8 + f.read(safetensors_header_needed_bytes(h8) - len(h8))
            elif suffix == ".gguf":
                data = f.read(24)
            elif suffix == ".basalt":
                data = f.read(BASALT_HEADER_BYTES)
            elif suffix == ".npz":
                if size > MAX_NPZ_BYTES:
                    raise SafetyError(f"{rel_path}: exceeds {MAX_NPZ_BYTES} bytes")
                data = f.read(MAX_NPZ_BYTES + 1)
                if len(data) > MAX_NPZ_BYTES:
                    raise SafetyError(f"{rel_path}: exceeds {MAX_NPZ_BYTES} bytes")
            else:
                if Path(rel_path).name.lower() in ALLOWED_PROTOBUF_NAMES:
                    if size > MAX_PROTOBUF_MODEL_BYTES:
                        raise SafetyError(f"{rel_path}: exceeds 32 MiB")
                    data = f.read(MAX_PROTOBUF_MODEL_BYTES + 1)
                    if len(data) > MAX_PROTOBUF_MODEL_BYTES:
                        raise SafetyError(f"{rel_path}: exceeds 32 MiB")
                else:
                    data = f.read()
    finally:
        if dup_fd >= 0:
            os.close(dup_fd)
    return _validate_by_kind(rel_path, data, size, stream_prefix=False)


def validate_open_file(rel_path: str, resolved: Path, *, asset_type: str = "model") -> str:
    """Validate an already-resolved regular file strictly read-only with O_NOFOLLOW + fstat (#38/#46)."""
    if asset_type == "dataset":
        classify_dataset_file_role(rel_path)
    else:
        classify_file_role(rel_path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(resolved, flags)
    except OSError as exc:
        raise SafetyError(f"symlink or unreadable file rejected: {rel_path} ({exc})") from exc
    try:
        return validate_open_fd(rel_path, fd, asset_type=asset_type)
    finally:
        os.close(fd)


def validate_file_on_disk(root: Path, rel_path: str, *, asset_type: str = "model") -> str:
    # G10: classify and refuse disallowed filenames BEFORE opening or reading any bytes.
    if asset_type == "dataset":
        classify_dataset_file_role(rel_path)
    else:
        classify_file_role(rel_path)
    return validate_open_file(rel_path, validate_local_file(root, rel_path), asset_type=asset_type)


def check_ip_allowed(
    addr: str | ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool = False
) -> None:
    ip = ipaddress.ip_address(addr) if isinstance(addr, str) else addr
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        if not allow_loopback:
            raise SSRFError(f"loopback IP blocked: {ip}")
        return
    if (
        ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
    ):
        raise SSRFError(f"non-public IP blocked: {ip}")


def resolve_url_ips(
    url: str,
    *,
    allow_loopback: bool = False,
    allowed_schemes: frozenset[str] = frozenset({"http", "https"}),
    resolver: Callable[[str, int], Iterable[str]] | None = None,
) -> list[str]:
    if not url or not isinstance(url, str):
        raise SSRFError("empty URL")
    try:
        p = urlsplit(url)
        port = p.port or (443 if p.scheme.lower() in ("https", "wss") else 80)
    except ValueError as exc:
        raise SSRFError(f"invalid URL: {url!r}") from exc
    if (
        p.scheme.lower() not in allowed_schemes
        or p.username is not None
        or p.password is not None
        or not p.hostname
    ):
        raise SSRFError(f"invalid or disallowed URL: {url!r}")
    host = p.hostname
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        check_ip_allowed(ip, allow_loopback=allow_loopback)
        return [str(ip)]
    if host.lower() in ("localhost", "localhost.localdomain") or host.lower().endswith(
        ".localhost"
    ):
        if allow_loopback:
            return ["127.0.0.1"]
        raise SSRFError(f"localhost blocked: {host}")
    try:
        addrs = (
            list(resolver(host, port))
            if resolver
            else [i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
        )
    except OSError as exc:
        raise DNSResolutionError(f"DNS resolution failed for {host}: {exc}") from exc
    if not addrs:
        raise DNSResolutionError(f"DNS returned no addresses for {host}")
    for addr in addrs:
        check_ip_allowed(addr, allow_loopback=allow_loopback)
    return addrs


def is_openface_url(url: str) -> bool:
    """Return True if URL targets openface.co or any subdomain (must never enter manifests or public output, D10)."""
    if not isinstance(url, str):
        return False
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return host == "openface.co" or host.endswith(".openface.co")


def validate_url(
    url: str,
    *,
    allow_loopback: bool = False,
    allowed_schemes: frozenset[str] = frozenset({"http", "https"}),
    resolver: Callable[[str, int], Iterable[str]] | None = None,
) -> str:
    resolve_url_ips(
        url, allow_loopback=allow_loopback, allowed_schemes=allowed_schemes, resolver=resolver
    )
    return url
