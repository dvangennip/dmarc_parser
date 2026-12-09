"""Low-level ZIP and gzip assembly for the hostile corpus.

The stdlib writers cannot lie about sizes, set arbitrary flag bits, share local headers between
central-directory entries, or produce a >1 GB stream without producing 1 GB. This module can:
large streams are made by compressing one block once with ``Z_FULL_FLUSH`` (which resets the
dictionary and byte-aligns the output) and repeating the compressed bytes; the CRC of the whole
is derived with :func:`crc32_combine` instead of hashing a gigabyte.
"""

import struct
import zlib
from dataclasses import dataclass
from functools import lru_cache

__all__ = [
    "Deflated",
    "ZipEntry",
    "build_zip",
    "central_header",
    "crc32_combine",
    "crc32_repeat",
    "deflate_repeated",
    "deflated_entry",
    "eocd",
    "gzip_member",
    "local_header",
    "raw_deflate",
    "stored_entry",
]

_DOS_DATE = ((2024 - 1980) << 9) | (1 << 5) | 1
_DOS_TIME = 0

# --------------------------------------------------------------------------
# CRC-32 combination (port of zlib's crc32_combine)
# --------------------------------------------------------------------------


def _gf2_times(mat: list[int], vec: int) -> int:
    s = 0
    i = 0
    while vec:
        if vec & 1:
            s ^= mat[i]
        vec >>= 1
        i += 1
    return s


def _gf2_square(mat: list[int]) -> list[int]:
    return [_gf2_times(mat, mat[n]) for n in range(32)]


def crc32_combine(crc1: int, crc2: int, len2: int) -> int:
    """CRC-32 of ``A + B`` given crc(A), crc(B) and len(B)."""
    if len2 <= 0:
        return crc1
    odd = [0xEDB88320] + [1 << n for n in range(31)]
    even = _gf2_square(odd)
    odd = _gf2_square(even)
    while True:
        even = _gf2_square(odd)
        if len2 & 1:
            crc1 = _gf2_times(even, crc1)
        len2 >>= 1
        if not len2:
            break
        odd = _gf2_square(even)
        if len2 & 1:
            crc1 = _gf2_times(odd, crc1)
        len2 >>= 1
        if not len2:
            break
    return (crc1 ^ crc2) & 0xFFFFFFFF


def crc32_repeat(crc: int, length: int, n: int) -> int:
    """CRC-32 of a block (crc, length) repeated ``n`` times, in O(log n) combinations."""
    acc: int | None = None
    base_crc, base_len = crc, length
    while n:
        if n & 1:
            acc = base_crc if acc is None else crc32_combine(acc, base_crc, base_len)
        n >>= 1
        if n:
            base_crc = crc32_combine(base_crc, base_crc, base_len)
            base_len *= 2
    return 0 if acc is None else acc


# --------------------------------------------------------------------------
# Deflate
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Deflated:
    data: bytes  # raw deflate stream
    crc: int  # CRC-32 of the uncompressed content
    size: int  # uncompressed length


def raw_deflate(data: bytes, level: int = 9) -> bytes:
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


@lru_cache(maxsize=16)
def deflate_repeated(prefix: bytes, unit: bytes, repeats: int, suffix: bytes) -> Deflated:
    """Raw deflate of ``prefix + unit * repeats + suffix`` without materialising it."""
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    head = c.compress(prefix) + c.flush(zlib.Z_FULL_FLUSH)
    block = c.compress(unit) + c.flush(zlib.Z_FULL_FLUSH)
    tail = c.compress(suffix) + c.flush(zlib.Z_FINISH)
    crc = crc32_combine(
        crc32_combine(
            zlib.crc32(prefix),
            crc32_repeat(zlib.crc32(unit), len(unit), repeats),
            len(unit) * repeats,
        ),
        zlib.crc32(suffix),
        len(suffix),
    )
    return Deflated(
        head + block * repeats + tail, crc, len(prefix) + len(unit) * repeats + len(suffix)
    )


def gzip_member(
    deflated: bytes, crc: int, size: int, *, name: bytes | None = None, mtime: int = 0
) -> bytes:
    flags = 0x08 if name is not None else 0
    header = b"\x1f\x8b\x08" + bytes([flags]) + struct.pack("<L", mtime) + b"\x02\x03"
    if name is not None:
        header += name + b"\x00"
    return header + deflated + struct.pack("<LL", crc & 0xFFFFFFFF, size & 0xFFFFFFFF)


# --------------------------------------------------------------------------
# ZIP
# --------------------------------------------------------------------------


@dataclass(slots=True)
class ZipEntry:
    name: bytes
    data: bytes  # the stored payload (already compressed for method 8)
    crc: int = 0
    usize: int = 0
    method: int = 8
    flags: int = 0
    extra: bytes = b""
    external_attr: int = 0
    usize_declared: int | None = None  # what the headers claim, if different from reality
    csize_declared: int | None = None


def deflated_entry(name: str | bytes, content: bytes) -> ZipEntry:
    nb = name.encode() if isinstance(name, str) else name
    return ZipEntry(nb, raw_deflate(content), zlib.crc32(content), len(content), 8)


def stored_entry(name: str | bytes, content: bytes) -> ZipEntry:
    nb = name.encode() if isinstance(name, str) else name
    return ZipEntry(nb, content, zlib.crc32(content), len(content), 0)


def local_header(
    name: bytes, *, method: int, flags: int, crc: int, csize: int, usize: int, extra: bytes = b""
) -> bytes:
    return (
        struct.pack(
            "<4s5H3L2H",
            b"PK\x03\x04",
            20,
            flags,
            method,
            _DOS_TIME,
            _DOS_DATE,
            crc,
            csize,
            usize,
            len(name),
            len(extra),
        )
        + name
        + extra
    )


def central_header(
    name: bytes,
    *,
    method: int,
    flags: int,
    crc: int,
    csize: int,
    usize: int,
    offset: int,
    extra: bytes = b"",
    external_attr: int = 0,
) -> bytes:
    return (
        struct.pack(
            "<4s6H3L5H2L",
            b"PK\x01\x02",
            0x031E,
            20,
            flags,
            method,
            _DOS_TIME,
            _DOS_DATE,
            crc,
            csize,
            usize,
            len(name),
            len(extra),
            0,
            0,
            0,
            external_attr,
            offset,
        )
        + name
        + extra
    )


def eocd(entries: int, cd_size: int, cd_offset: int, comment: bytes = b"") -> bytes:
    """End of central directory; adds ZIP64 records when the count needs them."""
    pre = b""
    n16, size32, off32 = entries, cd_size, cd_offset
    if entries > 0xFFFF:
        z64_offset = cd_offset + cd_size
        pre = struct.pack(
            "<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, entries, entries, cd_size, cd_offset
        )
        pre += struct.pack("<4sLQL", b"PK\x06\x07", 0, z64_offset, 1)
        n16, size32, off32 = 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF
    return (
        pre
        + struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, n16, n16, size32, off32, len(comment))
        + comment
    )


def build_zip(entries: list[ZipEntry], *, comment: bytes = b"") -> bytes:
    out = bytearray()
    central = bytearray()
    for e in entries:
        csize = e.csize_declared if e.csize_declared is not None else len(e.data)
        usize = e.usize_declared if e.usize_declared is not None else e.usize
        offset = len(out)
        out += local_header(
            e.name,
            method=e.method,
            flags=e.flags,
            crc=e.crc,
            csize=csize,
            usize=usize,
            extra=e.extra,
        )
        out += e.data
        central += central_header(
            e.name,
            method=e.method,
            flags=e.flags,
            crc=e.crc,
            csize=csize,
            usize=usize,
            offset=offset,
            extra=e.extra,
            external_attr=e.external_attr,
        )
    cd_offset = len(out)
    out += central
    out += eocd(len(entries), len(central), cd_offset, comment)
    return bytes(out)
