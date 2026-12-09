from __future__ import annotations

import os
import time
import tracemalloc
import zipfile
import zlib

import pytest
from parsing_samples import (
    gz,
    patch_zip,
    report,
    zero_stream_gzip,
    zero_stream_zip,
    zipped,
)

from dmarc_parser.config import Limits
from dmarc_parser.parsing import RejectCode, ReportRejected, decompress, parse_attachment
from dmarc_parser.parsing.decompress import (
    MAX_GZIP_MEMBERS,
    MAX_ZIP_ENTRIES,
    RATIO_FLOOR,
    Format,
    sniff,
)

LIMITS = Limits()
XML = report()


def rejected(data: bytes, limits: Limits = LIMITS) -> RejectCode:
    with pytest.raises(ReportRejected) as info:
        decompress(data, limits)
    return info.value.code


# --------------------------------------------------------------------------
# Sniffing
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"<?xml version='1.0'?><a/>", Format.XML),
        (b"\xef\xbb\xbf  \r\n<feedback/>", Format.XML),
        ("<a/>".encode("utf-16"), Format.XML),
        ("<a/>".encode("utf-16-be").join([b"\xfe\xff", b""]), Format.XML),
        (b"\x1f\x8b\x08", Format.GZIP),
        (b"PK\x03\x04", Format.ZIP),
        (b"PK\x05\x06", Format.ZIP),
        (b"%PDF-1.7", None),
        (b"", None),
        (b"BZh91AY", None),
    ],
)
def test_sniff(data: bytes, expected: Format | None) -> None:
    assert sniff(data) is expected


def test_format_decided_by_content_not_hints() -> None:
    # A gzip named .zip with a text/plain type is still handled as gzip.
    parsed = parse_attachment(
        gz(XML), filename="../../report.zip", content_type="text/plain", limits=LIMITS
    )
    assert parsed.xml == XML
    # Plain text named .xml.gz is not accepted as anything.
    with pytest.raises(ReportRejected) as info:
        parse_attachment(
            b"hello", filename="r.xml.gz", content_type="application/gzip", limits=LIMITS
        )
    assert info.value.code is RejectCode.UNSUPPORTED_TYPE


# --------------------------------------------------------------------------
# Plain and size limits
# --------------------------------------------------------------------------


def test_plain_xml_passthrough() -> None:
    assert decompress(XML, LIMITS) is XML


def test_too_large() -> None:
    limits = Limits(max_attachment_bytes=100)
    assert rejected(b"<" + b"a" * 100, limits) is RejectCode.TOO_LARGE


def test_plain_xml_over_decompressed_limit() -> None:
    limits = Limits(max_attachment_bytes=1000, max_decompressed_bytes=50)
    assert rejected(b"<" + b"a" * 60, limits) is RejectCode.DECOMPRESSED_TOO_LARGE


def test_unsupported() -> None:
    assert rejected(os.urandom(16).replace(b"<", b"x") + b"not xml") in (
        RejectCode.UNSUPPORTED_TYPE,
        RejectCode.BAD_ARCHIVE,
    )
    assert rejected(b"%PDF-1.4 ...") is RejectCode.UNSUPPORTED_TYPE


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------


def test_gzip_roundtrip() -> None:
    assert decompress(gz(XML), LIMITS) == XML


def test_gzip_multi_member() -> None:
    half = len(XML) // 2
    assert decompress(gz(XML[:half]) + gz(XML[half:]), LIMITS) == XML


def test_gzip_trailing_zero_padding_ignored() -> None:
    assert decompress(gz(XML) + b"\0" * 512, LIMITS) == XML


def test_gzip_trailing_garbage_rejected() -> None:
    assert rejected(gz(XML) + b"garbage") is RejectCode.BAD_ARCHIVE


def test_gzip_truncated() -> None:
    data = gz(XML * 50)
    assert rejected(data[: len(data) // 2]) is RejectCode.BAD_ARCHIVE
    assert rejected(data[:-4]) is RejectCode.BAD_ARCHIVE  # missing ISIZE


def test_gzip_bad_crc() -> None:
    data = bytearray(gz(XML))
    data[-8] ^= 0xFF
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE


def test_gzip_corrupt_deflate() -> None:
    data = bytearray(gz(XML))
    data[10:20] = b"\xff" * 10
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE


def test_gzip_size_cap_is_streamed() -> None:
    limits = Limits(max_decompressed_bytes=len(XML) - 1)
    assert rejected(gz(XML), limits) is RejectCode.DECOMPRESSED_TOO_LARGE


def test_gzip_ratio_cap() -> None:
    bomb = zero_stream_gzip(16 * 1024 * 1024)  # ~16 KB compressed, ratio ~1000
    assert rejected(bomb) is RejectCode.COMPRESSION_RATIO


def test_ratio_floor_tolerates_small_repetitive_reports() -> None:
    data = b"<feedback>" + b" " * (RATIO_FLOOR - 100) + b"</feedback>"
    packed = gz(data)
    assert len(data) / len(packed) > LIMITS.max_compression_ratio
    assert decompress(packed, LIMITS) == data


@pytest.fixture(scope="module")
def gzip_gigabomb() -> bytes:
    return zero_stream_gzip(1 << 30)


def test_gzip_gigabyte_bomb_bounded_memory_and_time(gzip_gigabomb: bytes) -> None:
    assert len(gzip_gigabomb) < LIMITS.max_attachment_bytes
    tracemalloc.start()
    started = time.perf_counter()
    try:
        code = rejected(gzip_gigabomb)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code in (RejectCode.DECOMPRESSED_TOO_LARGE, RejectCode.COMPRESSION_RATIO)
    assert peak < LIMITS.max_decompressed_bytes + 16 * 1024 * 1024
    assert time.perf_counter() - started < 10


def test_gzip_bomb_memory_with_tight_limits(gzip_gigabomb: bytes) -> None:
    limits = Limits(max_decompressed_bytes=4 * 1024 * 1024)
    tracemalloc.start()
    try:
        code = rejected(gzip_gigabomb, limits)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code is RejectCode.DECOMPRESSED_TOO_LARGE
    assert peak < 8 * 1024 * 1024


def test_gzip_inside_gzip_is_nested() -> None:
    assert rejected(gz(gz(XML))) is RejectCode.NESTED_ARCHIVE


def test_zip_inside_gzip_is_nested() -> None:
    assert rejected(gz(zipped(data=XML))) is RejectCode.NESTED_ARCHIVE


# --------------------------------------------------------------------------
# zip
# --------------------------------------------------------------------------


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED])
def test_zip_roundtrip(method: int) -> None:
    assert decompress(zipped(data=XML, method=method), LIMITS) == XML


def test_zip_with_directory_entry() -> None:
    assert decompress(zipped([("dir/", b""), ("dir/report.xml", XML)]), LIMITS) == XML


def test_zip_multi_member() -> None:
    data = zipped([("a.xml", XML), ("b.xml", XML)])
    assert rejected(data) is RejectCode.ARCHIVE_MEMBERS


def test_zip_empty() -> None:
    assert rejected(zipped([])) is RejectCode.ARCHIVE_MEMBERS


def test_zip_only_directories() -> None:
    assert rejected(zipped([("a/", b""), ("b/", b"")])) is RejectCode.ARCHIVE_MEMBERS


def test_zip_many_entries_rejected_by_declared_count() -> None:
    data = zipped([(f"f{i}.xml", b"<a/>") for i in range(1000)])
    assert rejected(data) is RejectCode.ARCHIVE_MEMBERS


def test_zip_many_entries_rejected_when_count_lies(monkeypatch: pytest.MonkeyPatch) -> None:
    data = bytearray(zipped([(f"f{i}.xml", b"<a/>") for i in range(MAX_ZIP_ENTRIES + 5)]))
    eocd = data.rfind(b"PK\x05\x06")
    data[eocd + 8 : eocd + 12] = b"\x01\x00\x01\x00"  # entries on disk / total = 1

    def boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("zipfile must not be reached")

    monkeypatch.setattr(zipfile, "ZipFile", boom)
    assert rejected(bytes(data)) is RejectCode.ARCHIVE_MEMBERS


def test_zip_encrypted_flag() -> None:
    assert rejected(patch_zip(zipped(data=XML), flag_bits=0x1)) is RejectCode.ENCRYPTED_ARCHIVE


def test_zip_aes_method() -> None:
    data = patch_zip(zipped(data=XML), compress_type=99)
    assert rejected(data) is RejectCode.ENCRYPTED_ARCHIVE


def test_zip_unsupported_method() -> None:
    data = zipped(data=XML, method=zipfile.ZIP_BZIP2)
    assert rejected(data) is RejectCode.BAD_ARCHIVE


def test_zip_nested_zip() -> None:
    assert rejected(zipped(data=zipped(data=XML))) is RejectCode.NESTED_ARCHIVE


def test_zip_nested_gzip() -> None:
    assert rejected(zipped(data=gz(XML))) is RejectCode.NESTED_ARCHIVE


def test_zip_truncated() -> None:
    data = zipped(data=XML * 20)
    for cut in (len(data) // 2, len(data) - 10, 30):
        assert rejected(data[:cut]) is RejectCode.BAD_ARCHIVE


def test_zip_corrupt_member_data() -> None:
    data = bytearray(zipped(data=XML * 20))
    data[40:60] = b"\x00" * 20
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE


def test_zip_bad_crc() -> None:
    data = bytearray(zipped(data=XML, method=zipfile.ZIP_STORED))
    data[60] ^= 0x01  # inside the stored member data
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE


def test_zip_no_end_record() -> None:
    assert rejected(b"PK\x03\x04" + b"\x00" * 100) is RejectCode.BAD_ARCHIVE


def test_zip_central_directory_out_of_range() -> None:
    data = bytearray(zipped(data=XML))
    eocd = data.rfind(b"PK\x05\x06")
    data[eocd + 12 : eocd + 16] = (0x7FFFFFFF).to_bytes(4, "little")
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE


def test_zip_central_directory_corrupt() -> None:
    data = bytearray(zipped(data=XML))
    cd = data.rfind(b"PK\x01\x02")
    data[cd : cd + 4] = b"XXXX"
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE


def test_zip_declared_compressed_size_out_of_range() -> None:
    data = patch_zip(zipped(data=XML), compress_size=0x7FFFFFFF)
    assert rejected(data) is RejectCode.BAD_ARCHIVE


def test_zip_declared_size_over_limit() -> None:
    data = patch_zip(zipped(data=XML), file_size=LIMITS.max_decompressed_bytes + 1)
    assert rejected(data) is RejectCode.DECOMPRESSED_TOO_LARGE


def test_zip_declared_ratio_over_limit() -> None:
    data = zero_stream_zip(8 * 1024 * 1024)
    assert rejected(data) is RejectCode.COMPRESSION_RATIO


def test_zip_lying_small_declared_size_is_still_capped() -> None:
    # Real content is 8 MiB of zeros; headers claim 2 KiB. Never trusted.
    data = patch_zip(zero_stream_zip(8 * 1024 * 1024), file_size=2048)
    assert rejected(data) in (RejectCode.BAD_ARCHIVE, RejectCode.COMPRESSION_RATIO)


def test_zip_streaming_cap_when_declared_size_is_plausible() -> None:
    limits = Limits(max_decompressed_bytes=len(XML) - 1)
    data = patch_zip(zipped(data=XML), file_size=10)
    assert rejected(data, limits) in (RejectCode.DECOMPRESSED_TOO_LARGE, RejectCode.BAD_ARCHIVE)
    limits = Limits(max_decompressed_bytes=len(XML) + 10)
    data = zipped(data=XML + b" " * 20)
    data = patch_zip(data, file_size=len(XML))  # under the limit, but a lie
    assert rejected(data, limits) in (RejectCode.DECOMPRESSED_TOO_LARGE, RejectCode.BAD_ARCHIVE)


@pytest.fixture(scope="module")
def zip_gigabomb() -> bytes:
    return zero_stream_zip(1 << 30)


def test_zip_gigabyte_bomb_bounded_memory_and_time(zip_gigabomb: bytes) -> None:
    tracemalloc.start()
    started = time.perf_counter()
    try:
        code = rejected(zip_gigabomb)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code in (RejectCode.DECOMPRESSED_TOO_LARGE, RejectCode.COMPRESSION_RATIO)
    assert peak < 8 * 1024 * 1024  # rejected on declared size, nothing inflated
    assert time.perf_counter() - started < 5


def test_zip_gigabyte_bomb_with_lying_header(zip_gigabomb: bytes) -> None:
    # The member claims to be 1 MiB (under every pre-check); it really is 1 GiB.
    data = patch_zip(zip_gigabomb, file_size=1024 * 1024)
    tracemalloc.start()
    started = time.perf_counter()
    try:
        code = rejected(data)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code in (
        RejectCode.BAD_ARCHIVE,
        RejectCode.DECOMPRESSED_TOO_LARGE,
        RejectCode.COMPRESSION_RATIO,
    )
    assert peak < LIMITS.max_decompressed_bytes + 16 * 1024 * 1024
    assert time.perf_counter() - started < 10


def test_zip_path_traversal_name_is_ignored(
    tmp_path: os.PathLike[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for name in ("../../../../tmp/evil.xml", "/etc/passwd", "..\\..\\win.ini", "a/../../b.xml"):
        parsed = parse_attachment(
            zipped([(name, XML)]), filename=name, content_type="application/zip", limits=LIMITS
        )
        assert parsed.xml == XML
    assert os.listdir(tmp_path) == []


def test_unexpected_zip_error_is_wrapped(monkeypatch: pytest.MonkeyPatch) -> None:
    class Exploding:
        def __init__(self, *args: object) -> None:
            raise RecursionError("boom")

    data = zipped(data=XML)
    monkeypatch.setattr(zipfile, "ZipFile", Exploding)
    with pytest.raises(ReportRejected) as info:
        decompress(data, LIMITS)
    assert info.value.code is RejectCode.BAD_ARCHIVE
    assert "RecursionError" in info.value.message


def test_unexpected_zlib_error_is_wrapped(monkeypatch: pytest.MonkeyPatch) -> None:
    def exploding(*args: object, **kwargs: object) -> object:
        raise zlib.error("boom")

    monkeypatch.setattr(zlib, "decompressobj", exploding)
    assert rejected(gz(XML)) is RejectCode.BAD_ARCHIVE


def test_zip_with_prepended_data_uses_last_directory() -> None:
    # Like a self-extracting archive: leading bytes are skipped, one member remains.
    data = zipped(data=XML)
    assert decompress(data + data, LIMITS) == XML


def test_zip_overlapping_entries() -> None:
    # Two central entries pointing at the same local data (overlap-style bomb).
    data = bytearray(zipped(data=XML))
    eocd = data.rfind(b"PK\x05\x06")
    cd = data.rfind(b"PK\x01\x02")
    entry = bytes(data[cd:eocd])
    tail = bytearray(data[eocd:])
    tail[8:10] = tail[10:12] = (2).to_bytes(2, "little")
    tail[12:16] = (2 * len(entry)).to_bytes(4, "little")
    tail[16:20] = cd.to_bytes(4, "little")
    forged = bytes(data[:cd]) + entry + entry + bytes(tail)
    assert rejected(forged) in (RejectCode.ARCHIVE_MEMBERS, RejectCode.BAD_ARCHIVE)


# --------------------------------------------------------------------------
# Review fixes: junk archives, gzip member floods, zip64
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        gz(b"just some plain text, not a report"),
        zipped([("invoice.exe", b"MZ\x90\x00" + b"\x00" * 64)]),
        zipped([("notes.txt", b"hello")]),
        gz(b""),
    ],
)
def test_archive_of_something_else_is_ordinary_junk(data: bytes) -> None:
    # Spam with a zipped program must not look like a broken report.
    assert rejected(data) is RejectCode.UNSUPPORTED_TYPE


def test_gzip_member_count_is_capped() -> None:
    assert decompress(gz(XML) + gz(b"") * (MAX_GZIP_MEMBERS - 1), LIMITS) == XML
    assert rejected(gz(XML) + gz(b"") * MAX_GZIP_MEMBERS) is RejectCode.ARCHIVE_MEMBERS


def test_gzip_flood_of_empty_members_is_refused_quickly() -> None:
    empty = gz(b"")
    flood = empty * (LIMITS.max_attachment_bytes // len(empty))
    start = time.perf_counter()
    assert rejected(flood) is RejectCode.ARCHIVE_MEMBERS
    assert time.perf_counter() - start < 0.5


def _refuse_zipfile(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("zipfile must not be reached")

    monkeypatch.setattr(zipfile, "ZipFile", boom)


def test_zip64_locator_is_refused_before_zipfile(monkeypatch: pytest.MonkeyPatch) -> None:
    data = bytearray(zipped(data=XML))
    eocd = data.rfind(b"PK\x05\x06")
    # A zip64 locator sits directly before the end record and redirects zipfile to a
    # second directory whose entry count the pre-check would never see.
    data[eocd:eocd] = b"PK\x06\x07" + b"\x00" * 16
    _refuse_zipfile(monkeypatch)
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE


def test_zip64_sentinel_counts_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    data = bytearray(zipped(data=XML))
    eocd = data.rfind(b"PK\x05\x06")
    data[eocd + 10 : eocd + 12] = b"\xff\xff"  # total entries: "see the zip64 record"
    _refuse_zipfile(monkeypatch)
    assert rejected(bytes(data)) is RejectCode.BAD_ARCHIVE
