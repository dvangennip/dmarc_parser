import email
import email.policy
import gzip
import io
import json
import random
import re
import zipfile
from datetime import UTC, datetime
from email.message import EmailMessage

import mockgen_refparse
import pytest

from mockgen.emails import NOISE_OUTCOMES, NoiseKind, noise_email, noise_mail, report_email
from mockgen.render import ENCODINGS, STYLES, attachment_basename, package, roundtrip_safe, to_xml
from mockgen.reports import REPORTERS, Scenario, make_report

BEGIN = datetime(2025, 3, 4, tzinfo=UTC)


def parse(raw: bytes) -> EmailMessage:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    assert isinstance(msg, EmailMessage)
    return msg


def report_for(reporter: str, seed: int = 1):
    return make_report(
        random.Random(seed),
        domain="example.com",
        reporter=reporter,
        begin=BEGIN,
        scenario=Scenario.MIXED,
    )


def attachments(msg: EmailMessage) -> list[EmailMessage]:
    if not msg.is_multipart():
        return [msg] if msg.get_content_disposition() == "attachment" else []
    return list(msg.iter_attachments())


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("reporter", sorted(REPORTERS))
def test_report_email_structure(reporter: str, encoding: str) -> None:
    rep = report_for(reporter)
    prof = REPORTERS[reporter]
    raw = report_email(
        rep,
        style=prof.xml_style,
        encoding=encoding,
        to_addr="dmarc@example.com",
        rng=random.Random(3),
    )
    msg = parse(raw)
    assert not msg.defects, msg.defects
    assert msg["To"] == "dmarc@example.com"
    assert rep.org_email in str(msg["From"])
    assert re.fullmatch(
        rf"Report [Dd]omain: example\.com Submitter: {re.escape(prof.submitter)} "
        rf"Report-ID: <?{re.escape(rep.report_id)}>?",
        str(msg["Subject"]),
    )
    assert msg["Message-ID"].startswith("<") and msg["Date"].datetime.year == 2025
    atts = attachments(msg)
    assert len(atts) == 1
    att = atts[0]
    xml = to_xml(rep, style=prof.xml_style)
    data, filename, ctype = package(
        xml,
        encoding=encoding,
        inner_name=attachment_basename(rep, receiver=prof.receiver, with_id=prof.filename_id),
    )
    assert att.get_filename() == filename and att.get_content_type() == ctype
    assert att.get_content_disposition() == "attachment"
    assert att.get_payload(decode=True) == data
    if prof.email_layout == "bare":
        assert not msg.is_multipart()
    else:
        assert msg.get_content_type() == "multipart/mixed"
        assert msg.get_body(("plain",)) is not None


def test_google_is_bare_single_part_zip() -> None:
    rep = report_for("google")
    msg = parse(
        report_email(rep, style="google", encoding="zip", to_addr="d@e.com", rng=random.Random(1))
    )
    assert msg.get_content_type() == "application/zip" and not msg.is_multipart()
    z = zipfile.ZipFile(io.BytesIO(msg.get_payload(decode=True)))
    assert len(z.namelist()) == 1 and z.namelist()[0].endswith(".xml")
    assert re.match(r"google\.com!example\.com!\d+!\d+\.zip", msg.get_filename())


@pytest.mark.parametrize("style", sorted(STYLES))
def test_attachment_xml_roundtrips_through_email(style: str) -> None:
    rep = report_for("outlook")
    assert roundtrip_safe(rep, style)
    msg = parse(
        report_email(rep, style=style, encoding="gzip", to_addr="d@e.com", rng=random.Random(1))
    )
    xml = gzip.decompress(attachments(msg)[0].get_payload(decode=True))
    assert mockgen_refparse.parse(xml) == rep


def test_report_email_deterministic() -> None:
    rep = report_for("yahoo")
    a = report_email(rep, style="google", encoding="gzip", to_addr="d@e.com", rng=random.Random(8))
    b = report_email(rep, style="google", encoding="gzip", to_addr="d@e.com", rng=random.Random(8))
    c = report_email(rep, style="google", encoding="gzip", to_addr="d@e.com", rng=random.Random(9))
    assert a == b and a != c
    assert b"\r\n" in a and b"\n" not in a.replace(b"\r\n", b"")


# --------------------------------------------------------------------------
# Noise
# --------------------------------------------------------------------------


def noise(kind: NoiseKind, seed: int = 1):
    nm = noise_mail(random.Random(seed), kind)
    return nm, parse(nm.data)


def test_every_kind_labelled() -> None:
    assert set(NOISE_OUTCOMES) == set(NoiseKind)
    expected = {
        "newsletter": "not_dmarc",
        "html": "not_dmarc",
        "invoice_pdf": "not_dmarc",
        "image": "not_dmarc",
        "zip_csv": "rejected",
        "xml_not_dmarc": "rejected",
        "calendar": "not_dmarc",
        "bounce": "not_dmarc",
        "tlsrpt": "skipped_kind",
        "forensic": "skipped_kind",
    }
    for kind in NoiseKind:
        nm = noise_mail(random.Random(1), kind)
        assert nm.outcome == expected[kind.value] and nm.outcome in nm.acceptable
        assert nm.acceptable <= {"not_dmarc", "rejected", "skipped_kind"}
        assert noise_email(random.Random(1), kind) == nm.data


@pytest.mark.parametrize("kind", list(NoiseKind))
def test_noise_deterministic_and_parses(kind: NoiseKind) -> None:
    a, msg = noise(kind, 4)
    b, _ = noise(kind, 4)
    c, _ = noise(kind, 5)
    assert a.data == b.data and a.data != c.data
    assert not msg.defects, msg.defects
    assert msg["Subject"] and msg["From"] and msg["Message-ID"]


def test_noise_random_kind() -> None:
    kinds = {noise_mail(random.Random(s)).kind for s in range(60)}
    assert kinds == set(NoiseKind)


def test_noise_contents() -> None:
    _, m = noise(NoiseKind.INVOICE_PDF)
    pdf = attachments(m)[0]
    assert pdf.get_content_type() == "application/pdf" and pdf.get_payload(decode=True).startswith(
        b"%PDF-"
    )
    _, m = noise(NoiseKind.IMAGE)
    assert attachments(m)[0].get_payload(decode=True).startswith(b"\x89PNG\r\n\x1a\n")
    _, m = noise(NoiseKind.ZIP_CSV)
    z = zipfile.ZipFile(io.BytesIO(attachments(m)[0].get_payload(decode=True)))
    assert z.namelist() == ["export.csv"] and z.read("export.csv").startswith(b"id,name,amount")
    for s in range(6):
        _, m = noise(NoiseKind.XML_NOT_DMARC, s)
        att = attachments(m)[0]
        assert att.get_filename().endswith(".xml")
        assert b"<feedback" not in att.get_payload(decode=True)
    _, m = noise(NoiseKind.HTML)
    assert m.get_body(("html",)) is not None
    _, m = noise(NoiseKind.CALENDAR)
    assert any(p.get_content_type() == "text/calendar" for p in m.walk())
    _, m = noise(NoiseKind.BOUNCE)
    assert (
        m.get_content_type() == "multipart/report"
        and m.get_param("report-type") == "delivery-status"
    )
    assert any(p.get_content_type() == "message/delivery-status" for p in m.walk())


def test_tlsrpt_and_forensic() -> None:
    _, m = noise(NoiseKind.TLSRPT)
    assert m.get_content_type() == "application/tlsrpt+gzip"
    doc = json.loads(gzip.decompress(m.get_payload(decode=True)))
    assert "policies" in doc and m.get_filename().endswith(".json.gz")
    _, m = noise(NoiseKind.FORENSIC)
    assert (
        m.get_content_type() == "multipart/report"
        and m.get_param("report-type") == "feedback-report"
    )
    assert any(p.get_content_type() == "message/feedback-report" for p in m.walk())
