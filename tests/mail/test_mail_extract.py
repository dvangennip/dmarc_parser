from __future__ import annotations

import base64
import gzip
import io
import random
import time
import zipfile
from datetime import UTC, datetime
from email.message import EmailMessage

import pytest

from dmarc_parser.config import Limits
from dmarc_parser.mail import extract_message, sanitize_text
from dmarc_parser.mail.extract import MAX_PARTS

LIMITS = Limits()
XML = b'<?xml version="1.0"?><feedback><report_metadata/></feedback>'


def gz(data: bytes = XML) -> bytes:
    return gzip.compress(data)


def zipped(data: bytes = XML) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("report.xml", data)
    return buf.getvalue()


def base_message(subject: str = "Report domain: example.com") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = "DMARC Reporter <noreply-dmarc@reporter.example>"
    msg["To"] = "dmarc@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg["Message-ID"] = "<abc123@reporter.example>"
    msg.set_content("This is a DMARC aggregate report.")
    return msg


# --------------------------------------------------------------------------
# Report-shaped attachments
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "maintype", "subtype", "filename"),
    [
        (zipped(), "application", "zip", "google.com!example.com!1!2.zip"),
        (gz(), "application", "gzip", "reporter!example.com!1!2.xml.gz"),
        (XML, "text", "xml", "report.xml"),
        (XML, "application", "xml", "report.xml"),
        (zipped(), "application", "x-zip-compressed", "r.zip"),
        (gz(), "application", "x-gzip", "r.gz"),
    ],
)
def test_report_attachment_extracted(
    data: bytes, maintype: str, subtype: str, filename: str
) -> None:
    msg = base_message()
    msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    result = extract_message(msg.as_bytes(), LIMITS)
    assert not result.malformed
    assert result.skipped_kind is None
    assert len(result.attachments) == 1
    att = result.attachments[0]
    assert att.data == data
    assert att.filename == filename
    assert att.content_type == f"{maintype}/{subtype}"


def test_headers_decoded_and_date_aware() -> None:
    msg = base_message("Rapport =?utf-8?q?d=C3=A9j=C3=A0?= vu")
    msg.add_attachment(gz(), maintype="application", subtype="gzip", filename="r.xml.gz")
    result = extract_message(msg.as_bytes(), LIMITS)
    assert result.message_id == "<abc123@reporter.example>"
    assert result.from_addr == "noreply-dmarc@reporter.example"
    assert result.date == datetime(2026, 12, 7, 9, 0, tzinfo=UTC)
    assert result.date is not None and result.date.tzinfo is not None


def test_bare_zip_message_without_multipart() -> None:
    payload = base64.encodebytes(zipped())
    raw = (
        b"From: noreply@reporter.example\r\n"
        b"Subject: Report Domain: example.com\r\n"
        b'Content-Type: application/zip; name="example.com!1!2.zip"\r\n'
        b"Content-Transfer-Encoding: base64\r\n"
        b'Content-Disposition: attachment; filename="example.com!1!2.zip"\r\n'
        b"\r\n" + payload
    )
    result = extract_message(raw, LIMITS)
    assert [a.data for a in result.attachments] == [zipped()]
    assert result.attachments[0].filename == "example.com!1!2.zip"


def test_bare_gzip_message_without_filename() -> None:
    raw = (
        b"From: a@b.example\r\nContent-Type: application/gzip\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(gz())
    )
    result = extract_message(raw, LIMITS)
    assert [a.data for a in result.attachments] == [gz()]
    assert result.attachments[0].filename == ""


def test_rfc2231_filename() -> None:
    raw = (
        b"From: a@b.example\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n"
        b"--XX\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        b"--XX\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename*=UTF-8''r%C3%A9port%20x.xml.gz\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(gz()) + b"--XX--\r\n"
    )
    result = extract_message(raw, LIMITS)
    assert [a.filename for a in result.attachments] == ["réport x.xml.gz"]
    assert result.attachments[0].content_type == "application/octet-stream"


def test_rfc2047_filename() -> None:
    raw = (
        b"From: a@b.example\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n"
        b'--XX\r\nContent-Type: application/zip; name="=?utf-8?B?w6l0w6kuemlw?="\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(zipped()) + b"--XX--\r\n"
    )
    result = extract_message(raw, LIMITS)
    assert [a.filename for a in result.attachments] == ["été.zip"]


def test_octet_stream_needs_matching_filename() -> None:
    msg = base_message()
    msg.add_attachment(gz(), maintype="application", subtype="octet-stream", filename="r.xml.gz")
    msg.add_attachment(gz(), maintype="application", subtype="octet-stream", filename="r.bin")
    msg.add_attachment(gz(), maintype="application", subtype="octet-stream")
    result = extract_message(msg.as_bytes(), LIMITS)
    assert [a.filename for a in result.attachments] == ["r.xml.gz"]


def test_filename_extension_is_case_insensitive() -> None:
    msg = base_message()
    msg.add_attachment(zipped(), maintype="application", subtype="octet-stream", filename="R.ZIP")
    assert len(extract_message(msg.as_bytes(), LIMITS).attachments) == 1


def test_non_dmarc_mail_has_no_attachments() -> None:
    msg = base_message("Lunch?")
    msg.add_alternative(
        "<html><body><img src='http://evil.example/x.zip'></body></html>", subtype="html"
    )
    msg.add_attachment(b"%PDF-1.4 ...", maintype="application", subtype="pdf", filename="a.pdf")
    msg.add_attachment(b"\x89PNG....", maintype="image", subtype="png", filename="x.png")
    result = extract_message(msg.as_bytes(), LIMITS)
    assert result.attachments == ()
    assert not result.malformed
    assert result.skipped_kind is None


def test_html_part_named_like_report_is_ignored() -> None:
    msg = base_message()
    msg.add_attachment("<html>x</html>", subtype="html", filename="report.xml")
    assert extract_message(msg.as_bytes(), LIMITS).attachments == ()


def test_oversized_part_skipped_others_kept() -> None:
    limits = Limits(max_attachment_bytes=1000)
    msg = base_message()
    msg.add_attachment(b"x" * 5000, maintype="application", subtype="gzip", filename="big.gz")
    msg.add_attachment(gz(), maintype="application", subtype="gzip", filename="small.gz")
    result = extract_message(msg.as_bytes(), limits)
    assert [a.filename for a in result.attachments] == ["small.gz"]


def test_oversized_part_checked_before_decoding(monkeypatch: pytest.MonkeyPatch) -> None:
    from email.message import Message

    calls: list[bool] = []
    original = Message.get_payload

    def spy(self: Message, i: int | None = None, decode: bool = False) -> object:
        calls.append(decode)
        return original(self, i, decode)  # type: ignore[call-overload]

    monkeypatch.setattr(Message, "get_payload", spy)
    limits = Limits(max_attachment_bytes=1000)
    msg = base_message()
    msg.add_attachment(b"x" * 5000, maintype="application", subtype="gzip", filename="big.gz")
    assert extract_message(msg.as_bytes(), limits).attachments == ()
    assert True not in calls


def test_attachment_count_cap() -> None:
    limits = Limits(max_attachments_per_message=2)
    msg = base_message()
    for i in range(6):
        msg.add_attachment(gz(), maintype="application", subtype="gzip", filename=f"{i}.gz")
    result = extract_message(msg.as_bytes(), limits)
    assert [a.filename for a in result.attachments] == ["0.gz", "1.gz"]


def test_forwarded_report_inside_rfc822_is_found() -> None:
    inner = base_message()
    inner.add_attachment(gz(), maintype="application", subtype="gzip", filename="inner.xml.gz")
    outer = base_message("Fwd: report")
    outer.add_attachment(inner)
    result = extract_message(outer.as_bytes(), LIMITS)
    assert [a.filename for a in result.attachments] == ["inner.xml.gz"]


# --------------------------------------------------------------------------
# Hostile input
# --------------------------------------------------------------------------


def test_wide_mime_bomb_is_fast() -> None:
    parts = b"".join(b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n" for _ in range(200_000))
    raw = b"From: a@b.example\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
    raw += parts + b"--b--\r\n"
    started = time.perf_counter()
    result = extract_message(raw, LIMITS)
    assert time.perf_counter() - started < 2.0
    assert result.malformed
    assert result.from_addr == "a@b.example"


def test_report_within_first_parts_of_wide_message_survives() -> None:
    report = (
        b"--b\r\nContent-Type: application/gzip; name=r.gz\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(gz())
    )
    filler = b"".join(b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n" for _ in range(5000))
    raw = b"From: a@b.example\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
    raw += report + filler + b"--b--\r\n"
    result = extract_message(raw, LIMITS)
    assert result.malformed
    assert [a.data for a in result.attachments] == [gz()]


def test_report_after_part_cap_is_not_reached() -> None:
    filler = b"".join(b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n" for _ in range(MAX_PARTS))
    report = (
        b"--b\r\nContent-Type: application/gzip; name=r.gz\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(gz())
    )
    raw = b"From: a@b.example\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
    raw += filler + report + b"--b--\r\n"
    result = extract_message(raw, LIMITS)
    assert result.malformed
    assert result.attachments == ()


@pytest.mark.parametrize("depth", [50, 5000])
def test_deep_multipart_nesting_is_fast(depth: int) -> None:
    head = b"".join(
        b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
        for i in range(depth)
    )
    raw = b"From: a@b.example\r\n" + head + b"Content-Type: application/zip\r\n\r\nPK\r\n"
    started = time.perf_counter()
    result = extract_message(raw, LIMITS)
    assert time.perf_counter() - started < 2.0
    assert result.malformed
    assert result.attachments == ()


def test_deep_rfc822_nesting_does_not_raise() -> None:
    raw = b"From: a@b.example\r\n" + b"Content-Type: message/rfc822\r\n\r\n" * 200_000
    raw += b"Content-Type: application/zip\r\n\r\nPK\r\n"
    started = time.perf_counter()
    result = extract_message(raw, LIMITS)
    assert time.perf_counter() - started < 3.0
    assert result.malformed
    assert result.attachments == ()
    assert result.from_addr == "a@b.example"


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x00\x01\x02\xff" * 100,
        b"not a mail at all",
        b"Content-Type: multipart/mixed\r\n\r\nno boundary",
        b"Content-Type: multipart/mixed; boundary=\r\n\r\n--\r\n--",
        b"Subject: =?unknown-charset?q?abc?=\r\nDate: Mon, 99 Foo 99999 99:99\r\n\r\n",
        b"Subject: =?zlib_codec?b?eJw=?=\r\nFrom: =?utf-8?b?!!!?=\r\n\r\n",
        b"Content-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!@@@",
        b"Content-Type: application/zip\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nbegin",
    ],
)
def test_garbage_never_raises(raw: bytes) -> None:
    result = extract_message(raw, LIMITS)
    assert isinstance(result.attachments, tuple)


def test_garbage_bytes_marked_malformed() -> None:
    assert extract_message(b"\x00\x01\x02\xff" * 100, LIMITS).malformed
    assert extract_message(b"", LIMITS).malformed


def test_seeded_random_fuzz_never_raises() -> None:
    rng = random.Random(1234)
    msg = base_message()
    msg.add_attachment(gz(), maintype="application", subtype="gzip", filename="r.xml.gz")
    seed = msg.as_bytes()
    for _ in range(300):
        extract_message(rng.randbytes(rng.randint(0, 4000)), LIMITS)
        mutated = bytearray(seed)
        for _ in range(rng.randint(1, 40)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        extract_message(bytes(mutated), LIMITS)
        cut = rng.randrange(len(seed))
        extract_message(seed[:cut] + rng.randbytes(50) + seed[cut:], LIMITS)


def test_header_injection_in_subject_and_filename() -> None:
    raw = (
        b"From: a@b.example\r\n"
        b"Subject: =?utf-8?q?hello=0D=0ABcc:_victim@x.example=00=E2=80=AEtxt.exe?=\r\n"
        b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n"
        b"--XX\r\nContent-Type: application/gzip\r\n"
        b'Content-Disposition: attachment; filename="../../etc/=?utf-8?q?a=0D=0Ab?=.gz"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(gz()) + b"--XX--\r\n"
    )
    result = extract_message(raw, LIMITS)
    assert result.subject == "hello Bcc: victim@x.example txt.exe"
    for text in (result.subject, result.attachments[0].filename):
        assert not any(c in text for c in "\r\n\x00\u202e")
    assert result.attachments[0].filename == "a b.gz"


def test_windows_path_stripped_from_filename() -> None:
    msg = base_message()
    msg.add_attachment(
        gz(), maintype="application", subtype="gzip", filename="C:\\Users\\x\\..\\report.xml.gz"
    )
    assert extract_message(msg.as_bytes(), LIMITS).attachments[0].filename == "report.xml.gz"


def test_long_subject_truncated() -> None:
    limits = Limits(max_text_length=20)
    result = extract_message(base_message("x" * 5000).as_bytes(), limits)
    assert result.subject == "x" * 20


def test_sanitize_text() -> None:
    assert sanitize_text("a\r\nb\tc\x00d\u202ee\u2028f  g", 100) == "a b c de f g"
    assert sanitize_text("abc", 0) == ""
    assert sanitize_text("\ud800x", 10) == "x"


# --------------------------------------------------------------------------
# Skipped report kinds
# --------------------------------------------------------------------------


def _report(report_type: str, second: tuple[str, str, bytes]) -> bytes:
    maintype, subtype, data = second
    return (
        b"From: a@b.example\r\n"
        b"Content-Type: multipart/report; report-type=" + report_type.encode() + b"; boundary=R\r\n"
        b"\r\n--R\r\nContent-Type: text/plain\r\n\r\nreport\r\n"
        b"--R\r\nContent-Type: " + f"{maintype}/{subtype}".encode() + b"\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(data) + b"--R--\r\n"
    )


def test_tlsrpt_multipart_report() -> None:
    raw = _report("tlsrpt", ("application", "tlsrpt+gzip", gz(b"{}")))
    result = extract_message(raw, LIMITS)
    assert result.skipped_kind == "tlsrpt"
    assert result.attachments == ()


def test_tlsrpt_by_content_type_with_gz_filename() -> None:
    msg = base_message()
    msg.add_attachment(
        gz(b"{}"),
        maintype="application",
        subtype="tlsrpt+gzip",
        filename="google.com!example.com!1!2.json.gz",
    )
    result = extract_message(msg.as_bytes(), LIMITS)
    assert result.skipped_kind == "tlsrpt"
    assert result.attachments == ()


def test_forensic_report() -> None:
    raw = (
        b"From: a@b.example\r\n"
        b"Content-Type: multipart/report; report-type=feedback-report; boundary=R\r\n\r\n"
        b"--R\r\nContent-Type: text/plain\r\n\r\nfailure\r\n"
        b"--R\r\nContent-Type: message/feedback-report\r\n\r\n"
        b"Feedback-Type: auth-failure\r\n\r\n"
        b"--R\r\nContent-Type: message/rfc822\r\n\r\n"
        b"From: x@example.com\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\r\n"
        b"--R--\r\n"
    )
    result = extract_message(raw, LIMITS)
    assert result.skipped_kind == "forensic"
    assert result.attachments == ()


def test_feedback_report_part_without_report_type() -> None:
    msg = base_message()
    msg.add_attachment(
        b"Feedback-Type: auth-failure\r\n", maintype="message", subtype="feedback-report"
    )
    assert extract_message(msg.as_bytes(), LIMITS).skipped_kind == "forensic"


def test_delivery_status_report_is_not_skipped_kind() -> None:
    raw = _report("delivery-status", ("application", "gzip", gz()))
    result = extract_message(raw, LIMITS)
    assert result.skipped_kind is None
