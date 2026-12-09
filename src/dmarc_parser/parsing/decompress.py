"""Safe, in-memory decompression of untrusted report attachments.

The format is decided by sniffing magic bytes only; file names and MIME types
are attacker-controlled hints and are ignored. Output is produced in bounded
chunks and counted as it is produced, so a bomb is rejected as soon as it
crosses the size or ratio cap, long before it could be materialised.
"""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from enum import Enum

from dmarc_parser.config import Limits
from dmarc_parser.parsing.errors import RejectCode, ReportRejected

__all__ = ["Format", "decompress", "sniff"]

_IN_CHUNK = 64 * 1024  # compressed bytes fed to zlib per step
_OUT_CHUNK = 64 * 1024  # maximum decompressed bytes produced per step

# The ratio cap only applies once the output is larger than this. Tiny, highly
# repetitive documents legitimately compress far better than the cap allows,
# and an output this small cannot hurt us anyway.
RATIO_FLOOR = 1024 * 1024

# Cheap pre-check on the zip central directory: more entries than this is
# rejected without letting zipfile build a ZipInfo per entry. A real report
# archive has one file (occasionally preceded by a directory entry).
MAX_ZIP_ENTRIES = 16

# A real report is one gzip member. A stream of thousands of tiny members costs CPU
# per member while producing no output, so it is refused once it passes this count.
MAX_GZIP_MEMBERS = 16

_GZIP_MAGIC = b"\x1f\x8b"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_EOCD_SIG = b"PK\x05\x06"
_CDH_SIG = b"PK\x01\x02"
_EOCD_LEN = 22
_ZIP64_LOCATOR_SIG = b"PK\x06\x07"
_ZIP64_LOCATOR_LEN = 20
_CDH_LEN = 46
_MAX_EOCD_SEARCH = _EOCD_LEN + 0xFFFF  # EOCD plus maximum archive comment
_ZIP_AES = 99  # WinZip AES "compression" method: always encrypted


class Format(Enum):
    XML = "xml"
    GZIP = "gzip"
    ZIP = "zip"


def sniff(data: bytes) -> Format | None:
    """Identify the container format from leading bytes, or None if unknown."""
    if data.startswith(_GZIP_MAGIC):
        return Format.GZIP
    if data.startswith(_ZIP_MAGICS):
        return Format.ZIP
    if _looks_like_xml(data):
        return Format.XML
    return None


def _looks_like_xml(data: bytes) -> bool:
    head = data[:1024]
    if head.startswith((b"\xff\xfe<\x00", b"\xfe\xff\x00<")):  # UTF-16 with BOM
        return True
    head = head.removeprefix(b"\xef\xbb\xbf")
    return head.lstrip(b" \t\r\n").startswith(b"<")


def decompress(data: bytes, limits: Limits) -> bytes:
    """Return the XML document held by ``data`` (plain, gzip or single-file zip).

    Raises ``ReportRejected`` for anything unsupported, unsafe or corrupt, and
    for nothing else.
    """
    if len(data) > limits.max_attachment_bytes:
        raise ReportRejected(
            RejectCode.TOO_LARGE,
            f"attachment is {len(data)} bytes; limit is {limits.max_attachment_bytes}",
        )
    fmt = sniff(data)
    if fmt is None:
        raise ReportRejected(RejectCode.UNSUPPORTED_TYPE, "content is not XML, gzip or zip")
    if fmt is Format.XML:
        if len(data) > limits.max_decompressed_bytes:
            raise ReportRejected(
                RejectCode.DECOMPRESSED_TOO_LARGE,
                f"XML is larger than {limits.max_decompressed_bytes} bytes",
            )
        return data
    try:
        out = _gunzip(data, limits) if fmt is Format.GZIP else _unzip(data, limits)
    except ReportRejected:
        raise
    except Exception as exc:  # anything zlib/zipfile/struct may throw on hostile input
        raise ReportRejected(
            RejectCode.BAD_ARCHIVE, f"corrupt {fmt.value} archive ({type(exc).__name__})"
        ) from None
    nested = sniff(out)
    if nested in (Format.GZIP, Format.ZIP):
        raise ReportRejected(RejectCode.NESTED_ARCHIVE, f"{fmt.value} contains another archive")
    if nested is None:
        # An archive of something else entirely (a program, a text file): ordinary junk
        # mail, treated like any other attachment that is not XML.
        raise ReportRejected(RejectCode.UNSUPPORTED_TYPE, f"{fmt.value} does not contain XML")
    return out


class _Sink:
    """Collects decompressed output, enforcing the size and ratio caps."""

    def __init__(self, limits: Limits, compressed_size: int) -> None:
        self._max = limits.max_decompressed_bytes
        self._max_ratio = limits.max_compression_ratio
        self._compressed = max(compressed_size, 1)
        self._parts: list[bytes] = []
        self.total = 0

    def add(self, chunk: bytes) -> None:
        self.total += len(chunk)
        if self.total > self._max:
            raise ReportRejected(
                RejectCode.DECOMPRESSED_TOO_LARGE,
                f"decompressed size exceeds {self._max} bytes",
            )
        if self.total > RATIO_FLOOR and self.total > self._max_ratio * self._compressed:
            raise ReportRejected(
                RejectCode.COMPRESSION_RATIO,
                f"compression ratio exceeds {self._max_ratio}:1",
            )
        self._parts.append(chunk)

    def result(self) -> bytes:
        return b"".join(self._parts)


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------


def _inflate_chunk(d: zlib._Decompress, chunk: bytes, sink: _Sink) -> None:
    """Feed one input chunk, draining output in bounded pieces."""
    buf = chunk
    while True:
        out = d.decompress(buf, _OUT_CHUNK)
        if out:
            sink.add(out)
        if d.eof:
            return
        buf = d.unconsumed_tail
        if not buf and not out:
            return  # needs more input


def _gunzip(data: bytes, limits: Limits) -> bytes:
    """Decompress a gzip stream, including multi-member streams.

    Trailing NUL padding after the last member is ignored (as ``gzip`` does);
    any other trailing bytes are rejected as a corrupt archive.
    """
    sink = _Sink(limits, len(data))
    view = memoryview(data)
    n = len(data)
    pos = 0
    members = 0
    while pos < n:
        if data[pos : pos + 2] != _GZIP_MAGIC:
            if members and data.count(0, pos) == n - pos:
                break
            raise ReportRejected(RejectCode.BAD_ARCHIVE, "unexpected data after gzip stream")
        if members >= MAX_GZIP_MEMBERS:
            raise ReportRejected(
                RejectCode.ARCHIVE_MEMBERS, f"gzip holds more than {MAX_GZIP_MEMBERS} members"
            )
        d = zlib.decompressobj(wbits=31)
        while not d.eof:
            if pos >= n:
                raise ReportRejected(RejectCode.BAD_ARCHIVE, "gzip stream is truncated")
            chunk = bytes(view[pos : pos + _IN_CHUNK])
            pos += len(chunk)
            _inflate_chunk(d, chunk, sink)
        pos -= len(d.unused_data)
        members += 1
    return sink.result()


# --------------------------------------------------------------------------
# zip
# --------------------------------------------------------------------------


def _count_zip_entries(data: bytes) -> int:
    """Count central-directory entries by walking the headers, stopping early.

    Done before ``zipfile`` sees the archive so a central directory with a
    huge number of entries is refused without allocating one object per entry.
    """
    eocd = data.rfind(_EOCD_SIG, max(0, len(data) - _MAX_EOCD_SEARCH))
    if eocd < 0 or eocd + _EOCD_LEN > len(data):
        raise ReportRejected(RejectCode.BAD_ARCHIVE, "zip end-of-directory record not found")
    # zip64 moves the real entry count and directory location into a second record
    # that ``zipfile`` would follow and this walk would not. No report needs zip64
    # (it is for archives over 4 GB or 65,535 entries), so it is refused outright.
    locator = eocd - _ZIP64_LOCATOR_LEN
    if locator >= 0 and data[locator : locator + 4] == _ZIP64_LOCATOR_SIG:
        raise ReportRejected(RejectCode.BAD_ARCHIVE, "zip64 archives are not supported")
    (declared, cd_size) = struct.unpack_from("<xxxxxxxxxxHI", data, eocd)
    if declared == 0xFFFF or cd_size == 0xFFFFFFFF:
        raise ReportRejected(RejectCode.BAD_ARCHIVE, "zip64 archives are not supported")
    if declared > MAX_ZIP_ENTRIES:
        raise ReportRejected(RejectCode.ARCHIVE_MEMBERS, f"zip declares {declared} entries")
    cd_start = eocd - cd_size
    if cd_start < 0:
        raise ReportRejected(RejectCode.BAD_ARCHIVE, "zip central directory out of range")
    pos, count = cd_start, 0
    while pos < eocd:
        if data[pos : pos + 4] != _CDH_SIG or pos + _CDH_LEN > eocd:
            raise ReportRejected(RejectCode.BAD_ARCHIVE, "zip central directory is corrupt")
        count += 1
        if count > MAX_ZIP_ENTRIES:
            raise ReportRejected(
                RejectCode.ARCHIVE_MEMBERS, f"zip holds more than {MAX_ZIP_ENTRIES} entries"
            )
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", data, pos + 28)
        pos += _CDH_LEN + name_len + extra_len + comment_len
    return count


def _unzip(data: bytes, limits: Limits) -> bytes:
    _count_zip_entries(data)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        # Member names are only used to tell directories from files; they are
        # never used as a path and never reach a log.
        files = [i for i in zf.infolist() if not i.is_dir()]
        if len(files) != 1:
            raise ReportRejected(
                RejectCode.ARCHIVE_MEMBERS, f"zip holds {len(files)} files; expected exactly 1"
            )
        info = files[0]
        if info.flag_bits & 0x1 or info.compress_type == _ZIP_AES:
            raise ReportRejected(RejectCode.ENCRYPTED_ARCHIVE, "zip member is encrypted")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ReportRejected(
                RejectCode.BAD_ARCHIVE,
                f"zip compression method {info.compress_type} is not supported",
            )
        # Declared sizes are untrusted, but they let us refuse early. The
        # streaming caps below are what actually protect us.
        if info.compress_size > len(data):
            raise ReportRejected(RejectCode.BAD_ARCHIVE, "zip member size out of range")
        if info.file_size > limits.max_decompressed_bytes:
            raise ReportRejected(
                RejectCode.DECOMPRESSED_TOO_LARGE,
                f"zip member declares {info.file_size} bytes; "
                f"limit is {limits.max_decompressed_bytes}",
            )
        if info.file_size > RATIO_FLOOR and info.file_size > limits.max_compression_ratio * max(
            info.compress_size, 1
        ):
            raise ReportRejected(
                RejectCode.COMPRESSION_RATIO,
                f"zip member declares a ratio above {limits.max_compression_ratio}:1",
            )
        sink = _Sink(limits, info.compress_size)
        with zf.open(info) as member:
            while chunk := member.read(_OUT_CHUNK):
                sink.add(chunk)
        return sink.result()
