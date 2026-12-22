"""Unit and adversarial tests for .basalt and numeric-only .npz validators."""

from __future__ import annotations

import io
import os
import pickle
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Self

import pytest

from shardbee.safety import (
    BASALT_HEADER_BYTES,
    BASALT_SECTION_ALIGN,
    MAX_NPZ_BYTES,
    MAX_NPZ_MEMBERS,
    MAX_NPZ_UNCOMPRESSED_BYTES,
    NPZ_CHUNK_BYTES,
    SafetyError,
    validate_basalt_header,
    validate_file_bytes,
    validate_npz,
    validate_open_fd,
    validate_stream_header,
)


def _pack_basalt_header(
    *,
    magic: bytes = b"BASALTMF",
    version: int = 3,
    file_bytes: int = BASALT_SECTION_ALIGN + 4096,
    part: int = 0,
    extra_parts: int = 0,
    reserved: bytes = b"\x00" * 6,
    pack_id: bytes | None = None,
    sections: list[tuple[bytes, int, int, int, bytes]] | None = None,
    part_records: list[tuple[int, bytes]] | None = None,
    n_sections_override: int | None = None,
    header_size: int = BASALT_HEADER_BYTES,
) -> bytes:
    """Build a 64 KiB Basalt header buffer.

    Each section tuple is (name_raw_or_utf8, offset, size, part_idx, reserved_15).
    """
    if pack_id is None:
        pack_id = b"\x00" * 32 if (part == 0 and extra_parts == 0) else b"\x11" * 32
    if sections is None:
        sections = [(b"meta", BASALT_SECTION_ALIGN, 4096, part, b"\x00" * 15)]
    n_sections = len(sections) if n_sections_override is None else n_sections_override

    buf = bytearray(header_size)
    struct.pack_into(
        "<8sIIQBB6s32s",
        buf,
        0,
        magic,
        version,
        n_sections,
        file_bytes,
        part,
        extra_parts,
        reserved,
        pack_id,
    )
    for idx, (raw_name, s_off, s_bytes, s_part, s_res) in enumerate(sections):
        name64 = raw_name if len(raw_name) == 64 else raw_name.ljust(64, b"\x00")
        struct.pack_into(
            "<64sQQ32sB15s",
            buf,
            64 + idx * 128,
            name64,
            s_off,
            s_bytes,
            b"\xaa" * 32,
            s_part,
            s_res,
        )
    if part_records:
        base = 64 + len(sections) * 128
        for idx, (p_bytes, p_id) in enumerate(part_records):
            struct.pack_into("<Q32s", buf, base + idx * 40, p_bytes, p_id)
    return bytes(buf)


def _make_npy(
    descr: str = "<f4",
    shape_repr: str = "(4,)",
    *,
    fortran: bool = False,
    version: tuple[int, int] = (1, 0),
    payload: bytes | None = None,
    header_override: bytes | None = None,
    trailing_comma_before_brace: bool = True,
) -> bytes:
    if header_override is not None:
        hdr = header_override
    else:
        tail = ", }" if trailing_comma_before_brace else "}"
        raw = f"{{'descr': '{descr}', 'fortran_order': {fortran}, 'shape': {shape_repr}{tail}"
        prefix_len = 10 if version == (1, 0) else 12
        pad_len = (-(prefix_len + len(raw) + 1)) % 64
        hdr = (raw + " " * pad_len + "\n").encode("ascii")
    if version == (1, 0):
        prefix = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr))
    else:
        prefix = b"\x93NUMPY" + bytes(version) + struct.pack("<I", len(hdr))
    if payload is None:
        payload = b"\x00" * 16
    return prefix + hdr + payload


def _deflate_raw(raw: bytes, level: int = 6) -> bytes:
    comp = zlib.compressobj(level, zlib.DEFLATED, -15)
    return comp.compress(raw) + comp.flush()


def _build_zip(
    members: list[dict],
    *,
    prefix: bytes = b"",
    gap_between: bytes = b"",
    gap_before_cd: bytes = b"",
    trailing: bytes = b"",
    eocd_comment: bytes = b"",
    eocd_disk: int = 0,
    eocd_cd_disk: int = 0,
    eocd_entries_disk: int | None = None,
    eocd_entries_total: int | None = None,
) -> bytes:
    """Build a raw ZIP archive with full control over local, central, and EOCD fields."""
    out = bytearray(prefix)
    cd_entries = bytearray()
    for idx, m in enumerate(members):
        if idx > 0 and gap_between:
            out.extend(gap_between)
        local_offset = len(out)
        name_bytes: bytes = m["name_bytes"] if "name_bytes" in m else m["name"].encode("utf-8")
        lname_bytes: bytes = m.get("lname_bytes", name_bytes)
        flags: int = m.get("flags", 0)
        lflags: int = m.get("lflags", flags)
        method: int = m.get("method", 0)
        lmethod: int = m.get("lmethod", method)
        raw: bytes = m["data"]
        comp_data: bytes = (
            m["comp_data"] if "comp_data" in m else (_deflate_raw(raw) if method == 8 else raw)
        )
        crc: int = m.get("crc", zlib.crc32(raw) & 0xFFFFFFFF)
        lcrc: int = m.get("lcrc", crc)
        csize: int = m.get("csize", len(comp_data))
        usize: int = m.get("usize", len(raw))
        lcsize: int = m.get("lcsize", csize)
        lusize: int = m.get("lusize", usize)
        lextra: bytes = m.get("lextra", b"")
        cextra: bytes = m.get("cextra", b"")
        ccomment: bytes = m.get("ccomment", b"")
        disk_start: int = m.get("disk_start", 0)
        ext_attr: int = m.get("ext_attr", 0x81800000)
        cd_local_offset: int = m.get("local_offset", local_offset)

        out.extend(
            struct.pack(
                "<4sHHHHHIIIHH",
                b"PK\x03\x04",
                m.get("lver", 20),
                lflags,
                lmethod,
                0,
                0,
                lcrc,
                lcsize,
                lusize,
                len(lname_bytes),
                len(lextra),
            )
        )
        out.extend(lname_bytes)
        out.extend(lextra)
        out.extend(comp_data)

        cd_entries.extend(
            struct.pack(
                "<4sHHHHHHIIIHHHHHII",
                b"PK\x01\x02",
                m.get("ver_made", 0x031E),
                m.get("ver_need", 20),
                flags,
                method,
                0,
                0,
                crc,
                csize,
                usize,
                len(name_bytes),
                len(cextra),
                len(ccomment),
                disk_start,
                0,
                ext_attr,
                cd_local_offset,
            )
        )
        cd_entries.extend(name_bytes)
        cd_entries.extend(cextra)
        cd_entries.extend(ccomment)

    out.extend(gap_before_cd)
    cd_offset = len(out)
    out.extend(cd_entries)
    n_disk = len(members) if eocd_entries_disk is None else eocd_entries_disk
    n_tot = len(members) if eocd_entries_total is None else eocd_entries_total
    out.extend(
        struct.pack(
            "<4sHHHHIIH",
            b"PK\x05\x06",
            eocd_disk,
            eocd_cd_disk,
            n_disk,
            n_tot,
            len(cd_entries),
            cd_offset,
            len(eocd_comment),
        )
    )
    out.extend(eocd_comment)
    out.extend(trailing)
    return bytes(out)


def _zipfile_npz(members: dict[str, bytes], *, compress: int = zipfile.ZIP_STORED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Basalt accepted tests
# ---------------------------------------------------------------------------


def test_basalt_accepted_variants() -> None:
    # Version 2 one-file pack with real 407 GB size and non-zero reserved bytes (ignored).
    real_size = 407_031_028_871
    v2 = _pack_basalt_header(
        version=2,
        file_bytes=real_size,
        reserved=b"\xde\xad\xbe\xef\x01\x02",
        sections=[
            (b"tokenizer/vocab.json", BASALT_SECTION_ALIGN, 2_730_577, 0, b"\xff" * 15),
            (b"meta", 407_019_454_464, 11_574_407, 0, b"\x00" * 15),
        ],
    )
    assert validate_basalt_header(v2, real_size, "DeepSeek-V4.1.basalt") == {
        "version": 2,
        "sections": 2,
        "part": 0,
        "extra_parts": 0,
    }

    # Version 3 one-file pack named x-01.basalt (one-file allows any filename).
    v3_single = _pack_basalt_header(
        version=3,
        file_bytes=BASALT_SECTION_ALIGN + 1024,
        sections=[
            (b"dense", BASALT_SECTION_ALIGN, 1024, 0, b"\x00" * 15),
            (b"empty", BASALT_SECTION_ALIGN, 0, 0, b"\x00" * 15),
        ],
    )
    assert validate_basalt_header(v3_single, BASALT_SECTION_ALIGN + 1024, "x-01.basalt") == {
        "version": 3,
        "sections": 2,
        "part": 0,
        "extra_parts": 0,
    }

    # Two-part v3 pack whose parts share offset 0x200000; uppercase filename accepted.
    pid = bytes(range(1, 33))
    part1_size = BASALT_SECTION_ALIGN + 8192
    part2_size = BASALT_SECTION_ALIGN + 16384
    p1 = _pack_basalt_header(
        version=3,
        file_bytes=part1_size,
        part=0,
        extra_parts=1,
        pack_id=pid,
        sections=[
            (b"meta", BASALT_SECTION_ALIGN, 8192, 0, b"\x00" * 15),
            (b"experts", BASALT_SECTION_ALIGN, 16384, 1, b"\x00" * 15),
        ],
        part_records=[(part2_size, pid)],
    )
    assert validate_basalt_header(p1, part1_size, "sub/MODEL-01.BASALT") == {
        "version": 3,
        "sections": 2,
        "part": 0,
        "extra_parts": 1,
    }
    p2 = _pack_basalt_header(
        version=3,
        file_bytes=part2_size,
        part=1,
        extra_parts=1,
        pack_id=pid,
        sections=[(b"experts", BASALT_SECTION_ALIGN, 16384, 1, b"\x00" * 15)],
    )
    assert validate_basalt_header(p2, part2_size, "MODEL-02.BASALT") == {
        "version": 3,
        "sections": 1,
        "part": 1,
        "extra_parts": 1,
    }

    # 64-byte full-length section name without NUL padding
    full64 = _pack_basalt_header(
        file_bytes=BASALT_SECTION_ALIGN + 64,
        sections=[(b"a" * 64, BASALT_SECTION_ALIGN, 64, 0, b"\x00" * 15)],
    )
    assert validate_basalt_header(full64, BASALT_SECTION_ALIGN + 64, "m.basalt")["sections"] == 1

    # Dispatch through validate_stream_header works too.
    validate_stream_header("MODEL-01.BASALT", p1, part1_size)


# ---------------------------------------------------------------------------
# Basalt refused tests
# ---------------------------------------------------------------------------


def test_basalt_refused_rules() -> None:
    base_size = BASALT_SECTION_ALIGN + 8192
    pid = b"\x22" * 32

    # 1. Short file_size or short data buffer
    good = _pack_basalt_header(file_bytes=base_size)
    with pytest.raises(SafetyError):
        validate_basalt_header(good, BASALT_HEADER_BYTES - 1, "m.basalt")
    with pytest.raises(SafetyError):
        validate_basalt_header(good[: BASALT_HEADER_BYTES - 1], base_size, "m.basalt")

    # 3. Bad magic, bad version, n_sections=0 / 512, file_bytes mismatch
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(magic=b"BASALTXX", file_bytes=base_size), base_size, "m.basalt"
        )
    for bad_ver in (0, 1, 4):
        with pytest.raises(SafetyError):
            validate_basalt_header(
                _pack_basalt_header(version=bad_ver, file_bytes=base_size), base_size, "m.basalt"
            )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(file_bytes=base_size, n_sections_override=0), base_size, "m.basalt"
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(file_bytes=base_size, n_sections_override=512),
            base_size,
            "m.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(_pack_basalt_header(file_bytes=base_size + 1), base_size, "m.basalt")

    # 4. Version 2 cannot have part or extra_parts != 0
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                version=2,
                file_bytes=base_size,
                part=0,
                extra_parts=1,
                pack_id=pid,
                part_records=[(base_size, pid)],
            ),
            base_size,
            "m-01.basalt",
        )

    # 5. One-file pack with non-zero pack_id
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(file_bytes=base_size, pack_id=pid), base_size, "m.basalt"
        )

    # 6. Multi-part pack checks: extra_parts=0 with part>0, part>extra_parts, extra_parts>=99,
    #    all-zero pack_id, wrong -NN suffix
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(file_bytes=base_size, part=1, extra_parts=0, pack_id=pid),
            base_size,
            "m-02.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(file_bytes=base_size, part=2, extra_parts=1, pack_id=pid),
            base_size,
            "m-03.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=0,
                extra_parts=99,
                pack_id=pid,
                part_records=[(base_size, pid)] * 99,
            ),
            base_size,
            "m-01.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=0,
                extra_parts=1,
                pack_id=b"\x00" * 32,
                part_records=[(base_size, b"\x00" * 32)],
            ),
            base_size,
            "m-01.basalt",
        )
    for bad_name in ("m.basalt", "m-02.basalt", "m-1.basalt", "m_01.basalt"):
        with pytest.raises(SafetyError):
            validate_basalt_header(
                _pack_basalt_header(
                    file_bytes=base_size,
                    part=0,
                    extra_parts=1,
                    pack_id=pid,
                    part_records=[(base_size, pid)],
                ),
                base_size,
                bad_name,
            )

    # 8. Part 1 part-table overflow, part size < 64 KiB, part pack_id mismatch
    many_secs = [
        (f"s{i}".encode("ascii"), BASALT_SECTION_ALIGN, 0, 0, b"\x00" * 15) for i in range(511)
    ]
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=0,
                extra_parts=2,
                pack_id=pid,
                sections=many_secs,
                part_records=None,
            ),
            base_size,
            "m-01.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=0,
                extra_parts=1,
                pack_id=pid,
                part_records=[(BASALT_HEADER_BYTES - 1, pid)],
            ),
            base_size,
            "m-01.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=0,
                extra_parts=1,
                pack_id=pid,
                part_records=[(base_size, b"\x99" * 32)],
            ),
            base_size,
            "m-01.basalt",
        )

    # 9. Section name rules: empty, non-UTF-8, garbage after NUL, control char, duplicate
    bad_names = [
        b"",
        b"\xff\xfe",
        b"meta\x00x" + b"\x00" * 58,
        b"meta\nname",
        b"meta\x7fname",
    ]
    for bad_name_bytes in bad_names:
        with pytest.raises(SafetyError):
            validate_basalt_header(
                _pack_basalt_header(
                    file_bytes=base_size,
                    sections=[(bad_name_bytes, BASALT_SECTION_ALIGN, 64, 0, b"\x00" * 15)],
                ),
                base_size,
                "m.basalt",
            )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=BASALT_SECTION_ALIGN * 3,
                sections=[
                    (b"dup", BASALT_SECTION_ALIGN, 64, 0, b"\x00" * 15),
                    (b"dup", BASALT_SECTION_ALIGN * 2, 64, 0, b"\x00" * 15),
                ],
            ),
            BASALT_SECTION_ALIGN * 3,
            "m.basalt",
        )

    # 9. Alignment and offset < 64 KiB
    for bad_off in (0, BASALT_HEADER_BYTES, BASALT_SECTION_ALIGN + 4096):
        with pytest.raises(SafetyError):
            validate_basalt_header(
                _pack_basalt_header(
                    file_bytes=BASALT_SECTION_ALIGN * 2,
                    sections=[(b"meta", bad_off, 64, 0, b"\x00" * 15)],
                ),
                BASALT_SECTION_ALIGN * 2,
                "m.basalt",
            )

    # 9. Disallowed section part numbers and out-of-bounds sizes
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                sections=[(b"meta", BASALT_SECTION_ALIGN, 64, 1, b"\x00" * 15)],
            ),
            base_size,
            "m.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=1,
                extra_parts=1,
                pack_id=pid,
                sections=[(b"meta", BASALT_SECTION_ALIGN, 64, 0, b"\x00" * 15)],
            ),
            base_size,
            "m-02.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=0,
                extra_parts=1,
                pack_id=pid,
                sections=[(b"meta", BASALT_SECTION_ALIGN, 64, 2, b"\x00" * 15)],
                part_records=[(base_size, pid)],
            ),
            base_size,
            "m-01.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                sections=[(b"meta", BASALT_SECTION_ALIGN, 8193, 0, b"\x00" * 15)],
            ),
            base_size,
            "m.basalt",
        )
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=base_size,
                part=0,
                extra_parts=1,
                pack_id=pid,
                sections=[(b"s2", BASALT_SECTION_ALIGN, 9000, 1, b"\x00" * 15)],
                part_records=[(base_size, pid)],
            ),
            base_size,
            "m-01.basalt",
        )

    # 10. Overlap within one part
    with pytest.raises(SafetyError):
        validate_basalt_header(
            _pack_basalt_header(
                file_bytes=BASALT_SECTION_ALIGN * 3,
                sections=[
                    (b"a", BASALT_SECTION_ALIGN, BASALT_SECTION_ALIGN + 1, 0, b"\x00" * 15),
                    (b"b", BASALT_SECTION_ALIGN * 2, 64, 0, b"\x00" * 15),
                ],
            ),
            BASALT_SECTION_ALIGN * 3,
            "m.basalt",
        )


def test_basalt_validate_open_fd_does_not_read_past_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sparse file much larger than 64 KiB: validate_open_fd only reads BASALT_HEADER_BYTES."""
    sparse_size = 100 * 1024 * 1024  # 100 MiB sparse
    hdr = _pack_basalt_header(
        file_bytes=sparse_size,
        sections=[(b"meta", BASALT_SECTION_ALIGN, 4096, 0, b"\x00" * 15)],
    )
    p = tmp_path / "sparse.basalt"
    with open(p, "wb") as f:
        f.write(hdr)
        f.truncate(sparse_size)

    read_sizes: list[int] = []
    orig_fdopen = os.fdopen

    class _SpyFile:
        def __init__(self, inner: io.BufferedReader) -> None:
            self._inner = inner

        def read(self, n: int = -1) -> bytes:
            data = self._inner.read(n)
            read_sizes.append(len(data))
            return data

        def __enter__(self) -> Self:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.__exit__(*args)

    monkeypatch.setattr(
        os, "fdopen", lambda fd, mode="r", *a, **kw: _SpyFile(orig_fdopen(fd, mode, *a, **kw))
    )

    fd = os.open(p, os.O_RDONLY)
    try:
        assert validate_open_fd("sparse.basalt", fd) == "weights"
    finally:
        os.close(fd)
    assert read_sizes == [BASALT_HEADER_BYTES]


# ---------------------------------------------------------------------------
# NPZ accepted tests
# ---------------------------------------------------------------------------


def test_npz_accepts_edit_npz_layout_byte_for_byte() -> None:
    """Rebuild the exact edit.npz layout: ZIP64 local sizes, plain central sizes, zero file-type bits."""
    q_npy = _make_npy("<f4", "(5120, 2)", fortran=True, payload=b"\x00" * (5120 * 2 * 4))
    s_npy = _make_npy("<f4", "(40, 2)", fortran=False, payload=b"\x00" * (40 * 2 * 4))
    assert len(q_npy) == 41088
    assert len(s_npy) == 448

    def _z64_extra(sz: int) -> bytes:
        return struct.pack("<HHQQ", 0x0001, 16, sz, sz)

    npz = _build_zip(
        [
            {
                "name": "Q.npy",
                "data": q_npy,
                "method": 0,
                "ext_attr": 0x01800000,  # zero POSIX file type bits (0xF000 == 0)
                "lver": 0x2D,
                "ver_made": 0x32D,
                "ver_need": 0x2D,
                "lcsize": 0xFFFFFFFF,
                "lusize": 0xFFFFFFFF,
                "lextra": _z64_extra(len(q_npy)),
            },
            {
                "name": "scales.npy",
                "data": s_npy,
                "method": 0,
                "ext_attr": 0x01800000,
                "lver": 0x2D,
                "ver_made": 0x32D,
                "ver_need": 0x2D,
                "lcsize": 0xFFFFFFFF,
                "lusize": 0xFFFFFFFF,
                "lextra": _z64_extra(len(s_npy)),
            },
        ]
    )
    assert len(npz) == 41780
    validate_npz(npz)
    assert validate_file_bytes("abliteration-edit.npz", npz) == "config"
    # Bytearray input can be cleared immediately after SafetyError (no lingering memoryview export)
    bad_ba = bytearray(npz)
    bad_ba[500] ^= 0xFF
    with pytest.raises(SafetyError):
        validate_npz(bad_ba)
    bad_ba.clear()
    # Incomplete NPZ rejected in stream_prefix mode
    with pytest.raises(SafetyError):
        validate_stream_header("abliteration-edit.npz", npz[:128], len(npz))


@pytest.mark.parametrize(
    ("descr", "item_size"),
    [
        ("|b1", 1),
        ("|i1", 1),
        ("|u1", 1),
        ("<i2", 2),
        (">i2", 2),
        ("<i4", 4),
        (">i4", 4),
        ("<i8", 8),
        (">i8", 8),
        ("<u2", 2),
        (">u2", 2),
        ("<u4", 4),
        (">u4", 4),
        ("<u8", 8),
        (">u8", 8),
        ("<f2", 2),
        (">f2", 2),
        ("<f4", 4),
        (">f4", 4),
        ("<f8", 8),
        (">f8", 8),
        ("<c8", 8),
        (">c8", 8),
        ("<c16", 16),
        (">c16", 16),
    ],
)
def test_npz_accepts_all_allowed_numeric_dtypes(descr: str, item_size: int) -> None:
    npy = _make_npy(descr, "(3,)", payload=b"\x01" * (3 * item_size))
    validate_npz(_zipfile_npz({"a.npy": npy}))


def test_npz_accepts_scalars_zero_length_versions_and_shape_variants() -> None:
    scalar = _make_npy("<f4", "()", payload=b"\x00" * 4)
    zero_len = _make_npy("<f8", "(1000000000000, 0)", payload=b"")
    v2 = _make_npy("<i4", "(2, 2)", version=(2, 0), payload=b"\x00" * 16)
    v3 = _make_npy("<i4", "(2, 2)", version=(3, 0), payload=b"\x00" * 16)
    no_brace_comma = _make_npy(
        "<u2",
        "(3, 4, )",
        payload=b"\x00" * 24,
        trailing_comma_before_brace=False,
    )
    npz = _zipfile_npz(
        {
            "scalar.npy": scalar,
            "zero.npy": zero_len,
            "v2.npy": v2,
            "v3.npy": v3,
            "trail.npy": no_brace_comma,
        }
    )
    validate_npz(npz)

    # UTF-8 filename with bit 0x800 accepted; non-ASCII without bit 0x800 rejected.
    utf8_name = "caf\u00e9.npy".encode()
    validate_npz(_build_zip([{"name_bytes": utf8_name, "flags": 0x0800, "data": scalar}]))
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name_bytes": utf8_name, "flags": 0, "data": scalar}]))

    # Zero-dim overrides huge non-zero dims; rank > 64 and dim >= 2^63 rejected.
    huge_zero = _make_npy("<f4", f"({10**18}, {10**18}, 0)", payload=b"")
    validate_npz(_zipfile_npz({"hz.npy": huge_zero}))
    for bad_shape in (
        "(" + ", ".join(["1"] * 65) + ")",
        f"({1 << 63},)",
        f"({1 << 63}, 0)",
        "(" + "0" * 20 + ",)",
    ):
        with pytest.raises(SafetyError):
            validate_npz(_zipfile_npz({"bad.npy": _make_npy("<f4", bad_shape, payload=b"")}))


def test_npz_deflate_boundaries_and_high_compression() -> None:
    # Small member, highly compressible > 64 KiB, and exact / +/-1 around 64 KiB boundary.
    small = _make_npy("|u1", "(16,)", payload=b"A" * 16)
    big_zeros = _make_npy("|u1", "(262144,)", payload=b"\x00" * 262144)

    members = {"small.npy": small, "big.npy": big_zeros}
    for target_total in (NPZ_CHUNK_BYTES - 1, NPZ_CHUNK_BYTES, NPZ_CHUNK_BYTES + 1):
        # Determine exact header length for shape (N,)
        probe = _make_npy("|u1", "(65536,)", payload=b"")
        hdr_len = len(probe)
        n_elem = target_total - hdr_len
        arr = _make_npy("|u1", f"({n_elem},)", payload=b"\x00" * n_elem)
        # Re-adjust if padding changed header length
        while len(arr) != target_total:
            n_elem += target_total - len(arr)
            arr = _make_npy("|u1", f"({n_elem},)", payload=b"\x00" * n_elem)
        assert len(arr) == target_total
        members[f"b_{target_total}.npy"] = arr

    npz = _zipfile_npz(members, compress=zipfile.ZIP_DEFLATED)
    validate_npz(npz)


# ---------------------------------------------------------------------------
# NPZ refused tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_header",
    [
        b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n",
        b"{'descr': [('x', '<f4')], 'fortran_order': False, 'shape': (1,), }\n",
        b"{'descr': '|S4', 'fortran_order': False, 'shape': (1,), }\n",
        b"{'descr': '<U4', 'fortran_order': False, 'shape': (1,), }\n",
        b"{'descr': '|V8', 'fortran_order': False, 'shape': (1,), }\n",
        b"{'descr': '<f4', 'fortran_order': False, 'shape': (5), }\n",
        b"{'descr': '<f4', 'fortran_order': False, 'shape': (1,,), }\n",
        b"{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }",  # missing \n
    ],
)
def test_npz_refuses_disallowed_dtypes_and_headers(bad_header: bytes) -> None:
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(bad_header)) + bad_header + b"\x00" * 16
    with pytest.raises(SafetyError):
        validate_npz(_zipfile_npz({"bad.npy": npy}))


def test_npz_refuses_pickle_payload() -> None:
    pkl = pickle.dumps({"evil": [1, 2, 3]}, protocol=4)
    hdr = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }\n"
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(hdr)) + hdr + pkl
    with pytest.raises(SafetyError):
        validate_npz(_zipfile_npz({"p.npy": npy}))
    # Raw pickle bytes directly inside a .npy member
    with pytest.raises(SafetyError):
        validate_npz(_zipfile_npz({"raw.npy": pkl}))


def test_npz_refuses_bad_crc_and_header_skipping_crc() -> None:
    npy = _make_npy("<f4", "(4,)", payload=b"\x01\x02\x03\x04" * 4)
    good_crc = zlib.crc32(npy) & 0xFFFFFFFF
    payload_only_crc = zlib.crc32(npy[-16:]) & 0xFFFFFFFF
    assert good_crc != payload_only_crc

    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy, "crc": good_crc ^ 1}]))
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy, "crc": payload_only_crc}]))


def test_npz_refuses_size_lies_bomb_and_truncated_deflate() -> None:
    npy = _make_npy("|u1", "(64,)", payload=b"\x00" * 64)
    comp = _deflate_raw(npy)

    # Declared usize smaller than actual decompressed output
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [
                    {
                        "name": "a.npy",
                        "data": npy,
                        "method": 8,
                        "comp_data": comp,
                        "usize": len(npy) - 1,
                    }
                ]
            )
        )
    # Declared usize larger than actual decompressed output
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [
                    {
                        "name": "a.npy",
                        "data": npy,
                        "method": 8,
                        "comp_data": comp,
                        "usize": len(npy) + 1,
                    }
                ]
            )
        )
    # Stored entry with mismatched csize / usize
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip([{"name": "a.npy", "data": npy, "method": 0, "usize": len(npy) + 1}])
        )
    # Decompression bomb: declared tiny usize, compressed stream expands to 512 KiB
    bomb_raw = _make_npy("|u1", "(524288,)", payload=b"\x00" * 524288)
    bomb_comp = _deflate_raw(bomb_raw)
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [
                    {
                        "name": "bomb.npy",
                        "data": bomb_raw,
                        "method": 8,
                        "comp_data": bomb_comp,
                        "usize": 1024,
                    }
                ]
            )
        )
    # Truncated DEFLATE stream
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [
                    {
                        "name": "trunc.npy",
                        "data": npy,
                        "method": 8,
                        "comp_data": comp[:-2],
                        "csize": len(comp) - 2,
                    }
                ]
            )
        )
    # Trailing garbage after valid DEFLATE stream
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [
                    {
                        "name": "extra.npy",
                        "data": npy,
                        "method": 8,
                        "comp_data": comp + b"\x00",
                        "csize": len(comp) + 1,
                    }
                ]
            )
        )


def test_npz_refuses_zip_structural_violations() -> None:
    npy = _make_npy("<f4", "(4,)", payload=b"\x00" * 16)

    # 65 members (> MAX_NPZ_MEMBERS == 64)
    too_many = {f"m{i}.npy": npy for i in range(MAX_NPZ_MEMBERS + 1)}
    with pytest.raises(SafetyError):
        validate_npz(_zipfile_npz(too_many))

    # Non-.npy member
    with pytest.raises(SafetyError):
        validate_npz(_zipfile_npz({"notes.txt": b"hello"}))

    # Path traversal
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "../x.npy", "data": npy}]))

    # Case-folding collision
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "A.npy", "data": npy}, {"name": "a.npy", "data": npy}]))

    # Symlink file type (0xA000)
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy, "ext_attr": 0xA1FF0000}]))

    # Encryption flag (bit 0) and data descriptor flag (bit 3)
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy, "flags": 0x0001}]))
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy, "flags": 0x0008}]))

    # EOCD comment and central entry comment
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy}], eocd_comment=b"hi"))
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy, "ccomment": b"hi"}]))

    # Prefix, gap between entries, gap before CD, trailing bytes
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy}], prefix=b"JUNK"))
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [{"name": "a.npy", "data": npy}, {"name": "b.npy", "data": npy}], gap_between=b"X"
            )
        )
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy}], gap_before_cd=b"X"))
    with pytest.raises(SafetyError):
        validate_npz(_build_zip([{"name": "a.npy", "data": npy}], trailing=b"X"))

    # Mismatched local and central headers (name, flags, method, crc, size)
    for override in (
        {"lname_bytes": b"b.npy"},
        {"lflags": 0x0800},
        {"lmethod": 8},
        {"lcrc": (zlib.crc32(npy) & 0xFFFFFFFF) ^ 0xFF},
        {"lcsize": len(npy) + 1},
        {"lusize": len(npy) + 1},
    ):
        with pytest.raises(SafetyError):
            validate_npz(_build_zip([{"name": "a.npy", "data": npy, **override}]))

    # Missing or short ZIP64 extra field when local header uses 0xFFFFFFFF
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip([{"name": "a.npy", "data": npy, "lcsize": 0xFFFFFFFF, "lusize": 0xFFFFFFFF}])
        )
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [
                    {
                        "name": "a.npy",
                        "data": npy,
                        "lcsize": 0xFFFFFFFF,
                        "lusize": 0xFFFFFFFF,
                        "lextra": struct.pack("<HHQ", 0x0001, 8, len(npy)),
                    }
                ]
            )
        )

    # Total uncompressed > 256 MiB across members
    big_usize = (MAX_NPZ_UNCOMPRESSED_BYTES // 2) + 1024
    with pytest.raises(SafetyError):
        validate_npz(
            _build_zip(
                [
                    {"name": "a.npy", "data": npy, "method": 8, "usize": big_usize},
                    {"name": "b.npy", "data": npy, "method": 8, "usize": big_usize},
                ]
            )
        )

    # Archive over MAX_NPZ_BYTES rejected immediately
    with pytest.raises(SafetyError):
        validate_npz(b"x" * (MAX_NPZ_BYTES + 1))


def test_truncated_basalt_and_npz_only_raise_safety_error() -> None:
    """Cutting valid Basalt header or NPZ at many lengths must raise only SafetyError."""
    base_size = BASALT_SECTION_ALIGN + 4096
    basalt = _pack_basalt_header(file_bytes=base_size)
    for cut in [0, 1, 7, 8, 15, 32, 63, 64, 128, 1024, 65535]:
        with pytest.raises(SafetyError):
            validate_basalt_header(basalt[:cut], base_size, "m.basalt")

    npy = _make_npy("<f4", "(4,)", payload=b"\x00" * 16)
    npz = _zipfile_npz({"a.npy": npy, "b.npy": npy}, compress=zipfile.ZIP_DEFLATED)
    for cut in range(len(npz)):
        with pytest.raises(SafetyError):
            validate_npz(npz[:cut])


def test_npz_refuses_non_zip64_extra_fields() -> None:
    """Only ZIP64 (0x0001) extra fields are permitted; 0x7075 Unicode Path is rejected in central and local headers."""
    npy = _make_npy("<f4", "(4,)", payload=b"\x00" * 16)
    alt = b"array.dat"
    unicode_path_extra = (
        struct.pack("<HHBI", 0x7075, 5 + len(alt), 1, zlib.crc32(b"a.npy") & 0xFFFFFFFF) + alt
    )
    z64_extra = struct.pack("<HHQQ", 0x0001, 16, len(npy), len(npy))

    # Central directory 0x7075 (causes zipfile to see "array.dat" instead of "a.npy")
    bad_cd = _build_zip([{"name": "a.npy", "data": npy, "cextra": unicode_path_extra}])
    with pytest.raises(SafetyError, match="0x7075"):
        validate_npz(bad_cd)

    # Local header 0x7075 (plain and alongside 0x0001)
    bad_lh = _build_zip([{"name": "a.npy", "data": npy, "lextra": unicode_path_extra}])
    with pytest.raises(SafetyError, match="0x7075"):
        validate_npz(bad_lh)
    bad_both = _build_zip(
        [
            {
                "name": "a.npy",
                "data": npy,
                "lcsize": 0xFFFFFFFF,
                "lusize": 0xFFFFFFFF,
                "lextra": z64_extra + unicode_path_extra,
            }
        ]
    )
    with pytest.raises(SafetyError, match="0x7075"):
        validate_npz(bad_both)
