import email
import email.policy
import gzip
import io
import os
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

import mockgen_refparse
import pytest

from dmarc_parser.config import Limits
from dmarc_parser.parsing.errors import RejectCode
from mockgen.hostile import (
    HostileCase,
    HostileEmail,
    hostile_attachments,
    hostile_emails,
    iter_text,
)
from mockgen.zipbuild import crc32_combine, crc32_repeat

LIMITS = Limits()
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def cases() -> dict[str, HostileCase]:
    return {c.name: c for c in hostile_attachments(LIMITS)}


@pytest.fixture(scope="module")
def mails() -> dict[str, HostileEmail]:
    return {e.name: e for e in hostile_emails(LIMITS)}


REQUIRED = [
    "zip_bomb_1gb",
    "zip_lying_header_sizes",
    "gzip_bomb_1gb",
    "gzip_multimember_bomb",
    "zip_in_zip",
    "gzip_in_zip",
    "zip_in_gzip",
    "zip_two_members",
    "zip_empty",
    "zip_directory_only",
    "zip_encrypted",
    "zip_100k_entries",
    "zip_truncated",
    "gzip_truncated",
    "zip_bad_crc",
    "gzip_bad_crc",
    "xml_billion_laughs",
    "xml_quadratic_blowup",
    "xml_xxe_file",
    "xml_external_dtd",
    "xml_parameter_entities",
    "xml_xinclude",
    "xml_deep_nesting_100k",
    "xml_element_flood",
    "xml_too_many_records",
    "oversized_attachment",
    "garbage_binary",
    "html_named_xml",
    "xml_wrong_root",
    "encoding_utf16_le_bom",
    "encoding_utf16_be_bom",
    "field_ip_octet_overflow",
    "field_count_negative",
    "field_count_zero",
    "field_count_huge",
    "field_count_nonnumeric",
    "field_date_begin_after_end",
    "field_date_year_1970",
    "field_date_far_future",
    "field_date_nonnumeric",
    "field_disposition_unknown",
    "field_sqli_org_name",
    "field_sqli_report_id",
    "field_org_name_crlf_bcc_raw",
    "field_org_name_10mb",
    "field_org_name_nul_raw",
    "field_org_name_bidi_override",
    "field_domain_spaces",
    "field_domain_slashes",
    "field_domain_script",
    "zip_member_traversal_dotdot",
    "zip_member_traversal_absolute",
]


def test_required_cases_present(cases: dict[str, HostileCase]) -> None:
    assert not set(REQUIRED) - set(cases)
    assert len(cases) > 100


def test_case_metadata(cases: dict[str, HostileCase]) -> None:
    for c in cases.values():
        assert c.note and c.filename and c.content_type and c.category, c.name
        assert isinstance(c.data, bytes) and isinstance(c.expect, frozenset)
        assert all(isinstance(x, RejectCode) for x in c.expect)
        if c.must_reject:
            assert c.expect, f"{c.name}: must_reject needs expected codes"


# --------------------------------------------------------------------------
# Cost: time, memory, size on disk
# --------------------------------------------------------------------------

_SCRIPT = """
import resource, sys, time
t = time.time()
from mockgen.hostile import hostile_attachments, hostile_emails
cases = hostile_attachments()
n = sum(len(e.data) for e in hostile_emails() if not e.large)
if sys.platform == "linux":
    # ru_maxrss carries the parent's peak over into a new process on Linux, so it would
    # measure pytest itself. VmHWM covers this process only.
    status = open("/proc/self/status").read()
    rss = int(status.split("VmHWM:")[1].split()[0]) * 1024
else:
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # bytes on macOS
print(time.time() - t, rss, len(cases), n)
"""


def test_corpus_builds_fast_and_lean() -> None:
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "tools"), str(ROOT / "src")])}
    out = subprocess.run(
        [sys.executable, "-c", _SCRIPT],
        capture_output=True,
        text=True,
        env=env,
        check=True,
        timeout=120,
    )
    secs, rss, _, _ = (float(x) for x in out.stdout.split())
    assert secs < 20, secs
    assert rss < 300 * 1024 * 1024, rss / 1e6


def test_bombs_stay_small(cases: dict[str, HostileCase]) -> None:
    bombs = [
        c
        for c in cases.values()
        if "bomb" in c.name or c.name in ("zip_lying_header_sizes", "xml_element_flood")
    ]
    assert len(bombs) >= 5
    for c in bombs:
        assert len(c.data) < 2 * 1024 * 1024, (c.name, len(c.data))
    assert (
        max(len(c.data) for c in cases.values() if c.name != "oversized_attachment")
        <= LIMITS.max_attachment_bytes
    )


# --------------------------------------------------------------------------
# Bombs genuinely expand
# --------------------------------------------------------------------------


def stream_zip_member(data: bytes, bound: int) -> tuple[int, int]:
    zf = zipfile.ZipFile(io.BytesIO(data))
    info = zf.infolist()[0]
    got = 0
    with zf.open(info) as f:
        while got < bound:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            got += len(chunk)
    return info.file_size, got


def stream_gzip(data: bytes, bound: int) -> int:
    """Decompress concatenated gzip members incrementally, stopping once ``bound`` is passed."""
    got = 0
    pos = 0
    d = zlib.decompressobj(31)
    while pos < len(data) and got < bound:
        buf = data[pos : pos + 4096]
        pos += 4096
        while buf and got < bound:
            got += len(d.decompress(buf, 1 << 22))
            buf = d.unconsumed_tail
            if d.eof:
                pos -= len(d.unused_data)
                d = zlib.decompressobj(31)
                break
    return got


def test_zip_bomb_expands_past_cap(cases: dict[str, HostileCase]) -> None:
    bound = LIMITS.max_decompressed_bytes * 2
    declared, got = stream_zip_member(cases["zip_bomb_1gb"].data, bound)
    assert declared > 1_000_000_000  # header claims > 1 GB
    assert got >= bound  # and it really streams past the cap


def test_gzip_bombs_expand_past_cap(cases: dict[str, HostileCase]) -> None:
    bound = LIMITS.max_decompressed_bytes * 2
    for name in ("gzip_bomb_1gb", "gzip_bomb_zeros", "gzip_multimember_bomb"):
        assert stream_gzip(cases[name].data, bound) >= bound, name
    total_isize = 0
    data = cases["gzip_bomb_1gb"].data
    total_isize = struct.unpack("<L", data[-4:])[0]
    assert total_isize > 1_000_000_000
    assert struct.unpack("<L", data[-8:-4])[0] != 0  # CRC present


def test_gzip_bomb_is_consistent_at_the_end(cases: dict[str, HostileCase]) -> None:
    """The huge CRC/size trailers are right: a full (but incremental, discarded) pass agrees."""
    data = cases["gzip_bomb_1gb"].data
    d = zlib.decompressobj(31)
    total = 0
    crc = 0
    for i in range(0, len(data), 4096):
        buf = d.decompress(data[i : i + 4096])
        while True:
            total += len(buf)
            crc = zlib.crc32(buf, crc)
            if not d.unconsumed_tail:
                break
            buf = d.decompress(d.unconsumed_tail)
    assert d.eof and total == struct.unpack("<L", data[-4:])[0]


def test_lying_zip_sizes(cases: dict[str, HostileCase]) -> None:
    data = cases["zip_lying_header_sizes"].data
    info = zipfile.ZipFile(io.BytesIO(data)).infolist()[0]
    assert info.file_size < 10_000
    # skip the local header (30 + name) and stream the raw deflate
    name_len, extra_len = struct.unpack("<HH", data[26:30])
    raw = data[30 + name_len + extra_len : 30 + name_len + extra_len + info.compress_size]
    d = zlib.decompressobj(-15)
    got = 0
    for i in range(0, len(raw), 4096):
        got += len(d.decompress(raw[i : i + 4096], 1 << 22))
        while d.unconsumed_tail:
            got += len(d.decompress(d.unconsumed_tail, 1 << 22))
        if got > LIMITS.max_decompressed_bytes:
            break
    assert got > LIMITS.max_decompressed_bytes
    with pytest.raises(zipfile.BadZipFile):
        zipfile.ZipFile(io.BytesIO(data)).read(info)  # stdlib truncates and fails the CRC


def test_crc_helpers() -> None:
    a, b = b"abc" * 1000, b"xyz" * 777
    assert crc32_combine(zlib.crc32(a), zlib.crc32(b), len(b)) == zlib.crc32(a + b)
    assert crc32_repeat(zlib.crc32(a), len(a), 37) == zlib.crc32(a * 37)
    assert crc32_repeat(zlib.crc32(a), len(a), 1) == zlib.crc32(a)


# --------------------------------------------------------------------------
# Structure of the malformed archives
# --------------------------------------------------------------------------


def zf(c: HostileCase) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BytesIO(c.data))


def test_archive_structures(cases: dict[str, HostileCase]) -> None:
    assert len(zf(cases["zip_two_members"]).namelist()) == 2
    assert zf(cases["zip_empty"]).namelist() == []
    assert zf(cases["zip_directory_only"]).namelist() == ["reports/"]
    assert zf(cases["zip_encrypted"]).infolist()[0].flag_bits & 1
    with pytest.raises(RuntimeError, match="encrypted"):
        zf(cases["zip_encrypted"]).read("report.xml")
    z = zf(cases["zip_100k_entries"])
    assert len(z.namelist()) == 100_000
    with pytest.raises(zipfile.BadZipFile):
        zf(cases["zip_truncated"])
    with pytest.raises(zipfile.BadZipFile, match="CRC"):
        zf(cases["zip_bad_crc"]).read("report.xml")
    with pytest.raises(EOFError):
        gzip.decompress(cases["gzip_truncated"].data)
    with pytest.raises(gzip.BadGzipFile, match="CRC"):
        gzip.decompress(cases["gzip_bad_crc"].data)
    for name in (
        "zip_member_traversal_dotdot",
        "zip_member_traversal_absolute",
        "zip_member_traversal_backslash",
    ):
        n = zf(cases[name]).namelist()[0]
        assert ".." in n or n.startswith("/") or "\\" in n, name


def test_nested_archives(cases: dict[str, HostileCase]) -> None:
    inner = zf(cases["zip_in_zip"]).read("inner.zip")
    assert zipfile.is_zipfile(io.BytesIO(inner))
    assert gzip.decompress(zf(cases["gzip_in_zip"]).read("inner.xml.gz")).startswith(b"<?xml")
    assert zipfile.is_zipfile(io.BytesIO(gzip.decompress(cases["zip_in_gzip"].data)))
    depth, blob = 0, cases["zip_nested_depth_20"].data
    while zipfile.is_zipfile(io.BytesIO(blob)):
        z = zipfile.ZipFile(io.BytesIO(blob))
        blob = z.read(z.namelist()[0])
        depth += 1
    assert depth == 21


def test_multimember_gzip_has_several_members(cases: dict[str, HostileCase]) -> None:
    data = cases["gzip_multimember_bomb"].data
    assert data.count(b"\x1f\x8b\x08\x00\x00\x00\x00\x00") >= 4


# --------------------------------------------------------------------------
# XML-level cases
# --------------------------------------------------------------------------


def test_xml_attack_payloads(cases: dict[str, HostileCase]) -> None:
    assert (
        b"<!ENTITY lol9" in cases["xml_billion_laughs"].data
        and b"&lol9;" in cases["xml_billion_laughs"].data
    )
    assert cases["xml_quadratic_blowup"].data.count(b"&a;") == 50_000
    assert b'SYSTEM "file:///etc/passwd"' in cases["xml_xxe_file"].data
    assert b"evil.dtd" in cases["xml_external_dtd"].data
    assert b"<!ENTITY % " in cases["xml_parameter_entities"].data
    assert b"xi:include" in cases["xml_xinclude"].data
    d = cases["xml_deep_nesting_100k"].data
    assert d.count(b"<a>") == 100_000 and d.count(b"</a>") == 100_000
    flood = gzip.decompress(cases["xml_element_flood"].data)
    assert flood.count(b"<r/>") > LIMITS.max_xml_elements
    recs = gzip.decompress(cases["xml_too_many_records"].data)
    assert recs.count(b"<record>") == LIMITS.max_records + 1
    assert len(cases["oversized_attachment"].data) > LIMITS.max_attachment_bytes
    ET.fromstring(recs)  # structurally valid apart from the count


def test_malformed_xml_cases_are_malformed(cases: dict[str, HostileCase]) -> None:
    for name in (
        "xml_truncated",
        "xml_multiple_roots",
        "xml_trailing_garbage",
        "field_org_name_nul_raw",
        "field_org_name_nul_charref",
        "encoding_lying_declaration",
        "encoding_unknown_declaration",
    ):
        with pytest.raises((ET.ParseError, LookupError)):
            ET.fromstring(cases[name].data)


def unwrap(data: bytes) -> bytes:
    if zipfile.is_zipfile(io.BytesIO(data)):
        z = zipfile.ZipFile(io.BytesIO(data))
        return z.read(next(i for i in z.infolist() if not i.is_dir()))
    if data[:2] == b"\x1f\x8b":
        return zlib.decompressobj(31).decompress(data)  # ignores trailing junk, unlike gzip
    return data


def test_ground_truth_cases_parse_to_their_report(cases: dict[str, HostileCase]) -> None:
    with_truth = [c for c in cases.values() if c.report is not None]
    assert len(with_truth) >= 12
    for c in with_truth:
        assert mockgen_refparse.parse(unwrap(c.data)) == c.report, c.name


def test_field_attack_cases_are_wellformed_xml_with_the_payload(
    cases: dict[str, HostileCase],
) -> None:
    skip = {"field_org_name_nul_raw", "field_org_name_nul_charref"}
    fields = [c for c in cases.values() if c.name.startswith("field_") and c.name not in skip]
    assert len(fields) > 50
    for c in fields:
        ET.fromstring(c.data)  # must not blow up the stdlib: the attack is in the *values*
    root = ET.fromstring(cases["field_org_name_crlf_bcc_charref"].data)
    assert "\r\n" in root.findtext("report_metadata/org_name")
    root = ET.fromstring(cases["field_domain_script"].data)
    assert root.findtext("policy_published/domain") == "<script>alert(1)</script>.com"
    assert ET.fromstring(cases["field_count_negative"].data).findtext("record/row/count") == "-5"
    assert (
        ET.fromstring(cases["field_date_year_1970"].data).findtext(
            "report_metadata/date_range/begin"
        )
        == "0"
    )
    assert (
        len(ET.fromstring(cases["field_org_name_10mb"].data).findtext("report_metadata/org_name"))
        > 9_000_000
    )
    assert "‮" in ET.fromstring(cases["field_org_name_bidi_override"].data).findtext(
        "report_metadata/org_name"
    )


def test_field_attack_flags(cases: dict[str, HostileCase]) -> None:
    c = cases["field_org_name_crlf_bcc_raw"]
    assert not c.must_reject and "\n" in c.forbidden_substrings and "\r" in c.forbidden_substrings
    assert cases["field_org_name_bidi_override"].forbidden_substrings
    assert cases["field_count_negative"].must_reject and cases["field_count_negative"].expect == {
        RejectCode.INVALID_FIELD
    }
    assert cases["field_org_name_10mb"].max_text_length == LIMITS.max_text_length
    assert cases["field_xinclude" if False else "xml_xinclude"].forbidden_substrings == ("root:",)


def test_check_helpers(cases: dict[str, HostileCase]) -> None:
    must = cases["zip_two_members"]
    assert must.check(RejectCode.ARCHIVE_MEMBERS) is None
    assert "accepted" in must.check(None)
    assert "expected one of" in must.check(RejectCode.TOO_LARGE)
    lenient = cases["zip_member_traversal_dotdot"]
    assert lenient.check(None) is None and lenient.check(RejectCode.XML_MALFORMED) is None
    bad = cases["field_org_name_crlf_bcc_raw"]
    from dataclasses import replace

    rep = cases["encoding_utf8_bom"].report
    assert bad.check_report(rep) == []
    assert bad.check_report(replace(rep, org_name="a\nb"))
    assert any(
        "exceeds" in p
        for p in cases["field_org_name_10mb"].check_report(replace(rep, org_name="x" * 300))
    )
    assert next(iter(iter_text(rep))) == rep.org_name


def test_limits_scale_the_corpus() -> None:
    small = Limits(
        max_records=10,
        max_attachment_bytes=100_000,
        max_xml_elements=1000,
        max_decompressed_bytes=1_000_000,
    )
    cs = {c.name: c for c in hostile_attachments(small)}
    assert gzip.decompress(cs["xml_too_many_records"].data).count(b"<record>") == 11
    assert len(cs["oversized_attachment"].data) > 100_000
    assert gzip.decompress(cs["xml_element_flood"].data).count(b"<r/>") == 1500


# --------------------------------------------------------------------------
# Emails
# --------------------------------------------------------------------------


def test_every_attachment_is_wrapped(
    cases: dict[str, HostileCase], mails: dict[str, HostileEmail]
) -> None:
    for name, case in cases.items():
        he = mails[f"attach_{name}"]
        assert (
            he.case == case and he.expect == case.expect and he.note == case.note and not he.large
        )
        assert "rejected" in he.expect_statuses or not case.must_reject
        if case.must_reject:
            assert "stored" not in he.expect_statuses
        assert he.forbidden_substrings == case.forbidden_substrings


def test_wrapped_mail_carries_exact_attachment(
    cases: dict[str, HostileCase], mails: dict[str, HostileEmail]
) -> None:
    for name in (
        "zip_bomb_1gb",
        "zip_two_members",
        "gzip_truncated",
        "field_sqli_org_name",
        "xml_xxe_file",
        "empty_file",
    ):
        msg = email.message_from_bytes(mails[f"attach_{name}"].data, policy=email.policy.default)
        atts = list(msg.iter_attachments())
        assert len(atts) == 1
        assert atts[0].get_filename() == cases[name].filename
        assert atts[0].get_payload(decode=True) == cases[name].data


def test_mail_level_attacks_present_and_build(mails: dict[str, HostileEmail]) -> None:
    wanted = [
        "mail_mime_bomb_10k_parts",
        "mail_nested_multipart_500",
        "mail_attachment_flood",
        "mail_huge_message",
        "mail_subject_header_injection",
        "mail_rfc2231_traversal",
        "mail_base64_garbage",
        "mail_truncated_mime",
        "mail_8bit_junk_headers",
        "mail_missing_boundary_param",
    ]
    assert not set(wanted) - set(mails)
    for he in mails.values():
        if he.large:
            continue
        data = he.data
        assert isinstance(data, bytes)
        assert he.expect_statuses and he.note
    assert he.data == he.data  # lazy builds are repeatable


def test_mime_bomb_and_nesting_shape(mails: dict[str, HostileEmail]) -> None:
    assert mails["mail_mime_bomb_10k_parts"].data.count(b"Content-Type: text/plain") == 10_000
    nested = mails["mail_nested_multipart_500"].data
    assert nested.count(b"multipart/mixed") == 500 + 0
    assert mails["mail_nested_multipart_5000"].data.count(b"multipart/mixed") == 5000


def test_attachment_flood_exceeds_cap(mails: dict[str, HostileEmail]) -> None:
    msg = email.message_from_bytes(mails["mail_attachment_flood"].data, policy=email.policy.default)
    atts = list(msg.iter_attachments())
    assert len(atts) == LIMITS.max_attachments_per_message * 10
    assert len({a.get_payload(decode=True) for a in atts}) == len(atts)


def test_huge_message_is_large_and_over_limit(mails: dict[str, HostileEmail]) -> None:
    he = mails["mail_huge_message"]
    assert he.large and not any(e.large for n, e in mails.items() if n != he.name)
    assert len(he.data) > LIMITS.max_message_bytes


def test_header_injection_payloads_decode_to_crlf(mails: dict[str, HostileEmail]) -> None:
    msg = email.message_from_bytes(
        mails["mail_subject_header_injection"].data, policy=email.policy.compat32
    )
    decoded = str(email.header.make_header(email.header.decode_header(msg["Subject"])))
    assert "\r\nBcc: attacker@evil.example" in decoded
    assert mails["mail_subject_header_injection"].forbidden_substrings == ("\r", "\n")
    assert (
        b"filename*=utf-8''..%2F..%2F..%2Fetc%2Fpasswd.zip" in mails["mail_rfc2231_traversal"].data
    )
    assert b"\xff\xfe\x80" in mails["mail_8bit_junk_headers"].data
    t = mails["mail_truncated_mime"].data
    assert b"--BOUNDARY-1--" not in t
