"""Whole RFC 5322 messages: DMARC report mail as real reporters send it, and non-DMARC noise.

Noise kinds and the outcome a correct pipeline should record (``IngestStatus`` values):

=============  ===============================================  ==========================
kind           what it is                                       outcome (also acceptable)
=============  ===============================================  ==========================
newsletter     plain-text marketing mail                        not_dmarc
html           multipart/alternative HTML mail                  not_dmarc
invoice_pdf    mail with an invoice PDF attachment              not_dmarc
image          mail with a PNG attachment                       not_dmarc
zip_csv        a .zip holding a CSV, not a report               rejected (not_dmarc)
xml_not_dmarc  a .xml attachment that is RSS / a sitemap        rejected (not_dmarc)
calendar       iCalendar invitation                             not_dmarc
bounce         multipart/report; delivery-status (a DSN)        not_dmarc
tlsrpt         TLS-RPT report (application/tlsrpt+gzip)         skipped_kind
forensic       DMARC failure report (feedback-report, RUF)      skipped_kind
=============  ===============================================  ==========================

``zip_csv`` and ``xml_not_dmarc`` are "rejected" when the attachment is considered
report-shaped (it is a zip / xml) and then fails parsing, "not_dmarc" when the mail layer filters
it first; both are legitimate, so both are listed in :attr:`NoiseMail.acceptable`.
"""

import gzip
import io
import json
import random
import struct
import zipfile
import zlib
from dataclasses import dataclass
from datetime import timedelta
from email.utils import format_datetime
from enum import StrEnum

from dmarc_parser.models import AggregateReport

from . import mime
from .render import Encoding, attachment_basename, package, to_xml
from .reports import DEFAULT_START, Reporter, reporter_for_report

__all__ = [
    "NOISE_OUTCOMES",
    "NoiseKind",
    "NoiseMail",
    "noise_email",
    "noise_mail",
    "report_email",
    "report_subject",
]


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choices("0123456789abcdef", k=n))


def _boundary(rng: random.Random) -> str:
    return f"----=_Part_{rng.randint(10, 99999)}_{rng.randint(10**8, 10**9 - 1)}.{_hex(rng, 10)}"


def report_subject(report: AggregateReport, reporter: Reporter) -> str:
    if reporter.email_layout == "bare":  # Google's spelling
        return (
            f"Report domain: {report.policy.domain} Submitter: {reporter.submitter} "
            f"Report-ID: {report.report_id}"
        )
    return (
        f"Report Domain: {report.policy.domain} Submitter: {reporter.submitter} "
        f"Report-ID: <{report.report_id}>"
    )


def report_email(
    report: AggregateReport,
    *,
    style: str,
    encoding: Encoding,
    to_addr: str,
    rng: random.Random,
    reporter: Reporter | None = None,
    content_type: str | None = None,
    pretty: bool = True,
) -> bytes:
    """A complete message carrying ``report`` the way ``reporter`` would send it.

    Bare layout (Google): one ``application/zip`` (or gzip/xml, per ``encoding``) part with
    ``Content-Disposition: attachment``. Otherwise ``multipart/mixed`` with a short text part
    and the attachment. The reporter defaults to the profile matching ``report.org_name``.
    """
    rep = reporter or reporter_for_report(report)
    xml = to_xml(report, style=style, pretty=pretty)
    inner = attachment_basename(report, receiver=rep.receiver, with_id=rep.filename_id)
    data, filename, ctype = package(
        xml, encoding=encoding, inner_name=inner, content_type=content_type
    )
    from_addr = report.org_email or f"noreply@{rep.submitter}"
    sent = report.date_end + timedelta(minutes=rng.randint(20, 600), seconds=rng.randint(0, 59))
    msgid = f"<{_hex(rng, 24)}@{from_addr.rpartition('@')[2]}>"
    headers = [
        (
            "Received",
            f"by mx.{rep.submitter} with SMTP id {_hex(rng, 12)}; {format_datetime(sent)}",
        ),
        ("From", from_addr if rep.email_layout == "bare" else f'"{rep.org_name}" <{from_addr}>'),
        ("To", to_addr),
        ("Subject", report_subject(report, rep)),
        ("Date", format_datetime(sent)),
        ("Message-ID", msgid),
        ("MIME-Version", "1.0"),
    ]
    if rep.email_layout == "bare":
        att = mime.attachment(filename, ctype, data)
        head, _, body = att.partition(mime.CRLF * 2)
        return mime.header_block(headers) + head + mime.CRLF * 2 + body
    text = (
        f"This is an aggregate DMARC report from {rep.org_name}.\n\n"
        f"Domain: {report.policy.domain}\n"
        f"Report-ID: {report.report_id}\n"
        f"Messages covered: {report.message_count}\n"
    )
    boundary = _boundary(rng)
    headers.append(("Content-Type", f'multipart/mixed; boundary="{boundary}"'))
    body = mime.multipart([mime.text_part(text), mime.attachment(filename, ctype, data)], boundary)
    return mime.message(headers, body)


# --------------------------------------------------------------------------
# Noise
# --------------------------------------------------------------------------


class NoiseKind(StrEnum):
    NEWSLETTER = "newsletter"
    HTML = "html"
    INVOICE_PDF = "invoice_pdf"
    IMAGE = "image"
    ZIP_CSV = "zip_csv"
    XML_NOT_DMARC = "xml_not_dmarc"
    CALENDAR = "calendar"
    BOUNCE = "bounce"
    TLSRPT = "tlsrpt"
    FORENSIC = "forensic"


# primary outcome, acceptable outcomes
NOISE_OUTCOMES: dict[NoiseKind, tuple[str, frozenset[str]]] = {
    NoiseKind.NEWSLETTER: ("not_dmarc", frozenset({"not_dmarc"})),
    NoiseKind.HTML: ("not_dmarc", frozenset({"not_dmarc"})),
    NoiseKind.INVOICE_PDF: ("not_dmarc", frozenset({"not_dmarc"})),
    NoiseKind.IMAGE: ("not_dmarc", frozenset({"not_dmarc"})),
    NoiseKind.ZIP_CSV: ("rejected", frozenset({"rejected", "not_dmarc"})),
    NoiseKind.XML_NOT_DMARC: ("rejected", frozenset({"rejected", "not_dmarc"})),
    NoiseKind.CALENDAR: ("not_dmarc", frozenset({"not_dmarc"})),
    NoiseKind.BOUNCE: ("not_dmarc", frozenset({"not_dmarc"})),
    NoiseKind.TLSRPT: ("skipped_kind", frozenset({"skipped_kind"})),
    NoiseKind.FORENSIC: ("skipped_kind", frozenset({"skipped_kind"})),
}


@dataclass(frozen=True, slots=True)
class NoiseMail:
    kind: NoiseKind
    data: bytes
    outcome: str  # the status a correct pipeline records
    acceptable: frozenset[str]  # every status that is a correct result for this kind


_WORDS = [
    "season",
    "quarterly",
    "update",
    "offer",
    "spring",
    "catalogue",
    "discount",
    "members",
    "newsletter",
    "product",
    "launch",
    "webinar",
    "invite",
    "roadmap",
    "community",
    "highlights",
    "feedback",
    "survey",
    "welcome",
    "account",
    "statement",
    "shipping",
    "delivery",
    "order",
    "receipt",
    "reminder",
    "meeting",
    "agenda",
    "notes",
    "summary",
    "release",
    "changelog",
]
_PEOPLE = ("Alice Jansen", "Bob Smith", "Carla Díaz", "Dmitri Ivanov", "Eve Tanaka")
_SENDER_DOMAINS = ("shop.example", "news.example", "billing.example", "updates.example")


def _sentence(rng: random.Random, n: int = 12) -> str:
    return " ".join(rng.choices(_WORDS, k=n)).capitalize() + "."


def _paragraphs(rng: random.Random, n: int = 3) -> str:
    return "\n\n".join(_sentence(rng, rng.randint(10, 25)) for _ in range(n))


def _png(rng: random.Random, w: int = 24, h: int = 24) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data))

    raw = b"".join(b"\x00" + bytes(rng.randrange(256) for _ in range(w * 3)) for _ in range(h))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _pdf(rng: random.Random) -> bytes:
    content = f"BT /F1 18 Tf 72 720 Td (Invoice {rng.randint(1000, 9999)} - total EUR {rng.randint(10, 999)}.00) Tj ET"  # noqa: E501
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n".encode()
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def _zip_of(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return buf.getvalue()


def _headers(rng: random.Random, kind: str, subject: str, *, ctype: str | None = None):
    domain = rng.choice(_SENDER_DOMAINS)
    person = rng.choice(_PEOPLE)
    sent = DEFAULT_START + timedelta(minutes=rng.randint(0, 60 * 24 * 30))
    hdr = [
        ("From", f'"{person}" <{person.split()[0].lower().replace("í", "i")}@{domain}>'),
        ("To", "dmarc@example.com"),
        ("Subject", subject),
        ("Date", format_datetime(sent)),
        ("Message-ID", f"<{kind}.{_hex(rng, 20)}@{domain}>"),
        ("MIME-Version", "1.0"),
    ]
    if ctype:
        hdr.append(("Content-Type", ctype))
    return hdr, sent


def noise_mail(rng: random.Random, kind: NoiseKind | str | None = None) -> NoiseMail:
    """A non-DMARC message of the given kind (random kind if ``None``) with its labelled outcome."""
    k = NoiseKind(kind) if kind is not None else rng.choice(list(NoiseKind))
    data = _BUILDERS[k](rng)
    primary, acceptable = NOISE_OUTCOMES[k]
    return NoiseMail(k, data, primary, acceptable)


def noise_email(rng: random.Random, kind: NoiseKind | str | None = None) -> bytes:
    """Bytes of :func:`noise_mail` (use that function when you need the labelled outcome)."""
    return noise_mail(rng, kind).data


def _newsletter(rng: random.Random) -> bytes:
    hdr, _ = _headers(rng, "nl", f"{_sentence(rng, 5)[:-1]} - {rng.choice(_WORDS)} edition")
    hdr += [
        ("List-Unsubscribe", "<mailto:unsubscribe@news.example>"),
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Transfer-Encoding", "7bit"),
    ]
    return mime.message(
        hdr,
        (_paragraphs(rng, 4) + "\n\nUnsubscribe: https://news.example/u\n")
        .replace("\n", "\r\n")
        .encode(),
    )


def _html(rng: random.Random) -> bytes:
    b = _boundary(rng)
    hdr, _ = _headers(
        rng, "html", _sentence(rng, 6)[:-1], ctype=f'multipart/alternative; boundary="{b}"'
    )
    html = (
        "<html><body><h1>"
        + _sentence(rng, 4)
        + "</h1><p>"
        + _sentence(rng, 20)
        + '</p><p><a href="https://news.example/x">Read more</a></p></body></html>'
    )
    body = mime.multipart([mime.text_part(_paragraphs(rng, 2)), mime.text_part(html, "html")], b)
    return mime.message(hdr, body)


def _mixed(rng: random.Random, kind: str, subject: str, parts: list[bytes]) -> bytes:
    b = _boundary(rng)
    hdr, _ = _headers(rng, kind, subject, ctype=f'multipart/mixed; boundary="{b}"')
    return mime.message(hdr, mime.multipart([mime.text_part(_paragraphs(rng, 1)), *parts], b))


def _invoice(rng: random.Random) -> bytes:
    n = rng.randint(1000, 9999)
    att = mime.attachment(f"Invoice-{n}.pdf", "application/pdf", _pdf(rng))
    return _mixed(rng, "inv", f"Invoice {n} from {rng.choice(_SENDER_DOMAINS)}", [att])


def _image(rng: random.Random) -> bytes:
    att = mime.attachment(f"photo-{rng.randint(1, 999)}.png", "image/png", _png(rng))
    return _mixed(rng, "img", "Photos from the weekend", [att])


def _zip_csv(rng: random.Random) -> bytes:
    csv = "id,name,amount\n" + "\n".join(
        f"{i},{rng.choice(_PEOPLE)},{rng.randint(1, 500)}" for i in range(40)
    )
    att = mime.attachment("export.zip", "application/zip", _zip_of({"export.csv": csv.encode()}))
    return _mixed(rng, "zipcsv", "Your monthly export", [att])


def _xml_other(rng: random.Random) -> bytes:
    if rng.random() < 0.5:
        items = "".join(
            f"<item><title>{_sentence(rng, 4)}</title><link>https://blog.example/{i}</link></item>"
            for i in range(8)
        )
        doc = f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Blog</title>{items}</channel></rss>'  # noqa: E501
        name = "feed.xml"
    else:
        urls = "".join(f"<url><loc>https://shop.example/p/{i}</loc></url>" for i in range(12))
        doc = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'
        name = "sitemap.xml"
    att = mime.attachment(name, "application/xml", doc.encode())
    return _mixed(rng, "xml", "Site export", [att])


def _calendar(rng: random.Random) -> bytes:
    b = _boundary(rng)
    hdr, sent = _headers(
        rng,
        "cal",
        f"Invitation: {_sentence(rng, 3)[:-1]}",
        ctype=f'multipart/mixed; boundary="{b}"',
    )
    start = sent + timedelta(days=3)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//Cal//EN\r\nMETHOD:REQUEST\r\n"
        f"BEGIN:VEVENT\r\nUID:{_hex(rng, 16)}@example\r\nDTSTAMP:{sent:%Y%m%dT%H%M%SZ}\r\n"
        f"DTSTART:{start:%Y%m%dT%H%M%SZ}\r\nDTEND:{start + timedelta(hours=1):%Y%m%dT%H%M%SZ}\r\n"
        "SUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    cal_part = (
        mime.header_block(
            [
                ("Content-Type", "text/calendar; charset=utf-8; method=REQUEST"),
                ("Content-Transfer-Encoding", "7bit"),
            ]
        )
        + mime.CRLF
        + ics.encode()
    )
    inv = mime.attachment("invite.ics", "application/ics", ics.encode())
    return mime.message(
        hdr, mime.multipart([mime.text_part(_paragraphs(rng, 1)), cal_part, inv], b)
    )


def _bounce(rng: random.Random) -> bytes:
    b = _boundary(rng)
    hdr, sent = _headers(
        rng,
        "dsn",
        "Undelivered Mail Returned to Sender",
        ctype=f'multipart/report; report-type=delivery-status; boundary="{b}"',
    )
    hdr[0] = ("From", "MAILER-DAEMON@mx.example")
    status = (
        "Reporting-MTA: dns; mx.example\r\n\r\n"
        f"Final-Recipient: rfc822; {rng.choice(_PEOPLE).split()[0].lower()}@gone.example\r\n"
        "Action: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\r\n"
    )
    orig = f"From: dmarc@example.com\r\nTo: nobody@gone.example\r\nSubject: hello\r\nDate: {format_datetime(sent)}\r\n"  # noqa: E501
    parts = [
        mime.text_part(
            "This is the mail system at host mx.example.\n\nI'm sorry to have to inform you that your message could not be delivered."  # noqa: E501
        ),
        mime.header_block([("Content-Type", "message/delivery-status")])
        + mime.CRLF
        + status.encode(),
        mime.header_block([("Content-Type", "text/rfc822-headers")]) + mime.CRLF + orig.encode(),
    ]
    return mime.message(hdr, mime.multipart(parts, b))


def _tlsrpt(rng: random.Random) -> bytes:
    begin = DEFAULT_START + timedelta(days=rng.randint(0, 60))
    end = begin + timedelta(days=1) - timedelta(seconds=1)
    domain = "example.com"
    doc = {
        "organization-name": "Google Inc.",
        "date-range": {
            "start-datetime": begin.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end-datetime": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "contact-info": "smtp-tls-reporting@google.com",
        "report-id": _hex(rng, 24),
        "policies": [
            {
                "policy": {
                    "policy-type": "sts",
                    "policy-domain": domain,
                    "mx-host": [f"mx.{domain}"],
                },
                "summary": {
                    "total-successful-session-count": rng.randint(5, 900),
                    "total-failure-session-count": 0,
                },
            }
        ],
    }
    gz = gzip.compress(json.dumps(doc).encode(), mtime=0)
    fname = f"google.com!{domain}!{int(begin.timestamp())}!{int(end.timestamp())}.json.gz"
    hdr = [
        ("From", "noreply-smtp-tls-reporting@google.com"),
        ("To", "dmarc@example.com"),
        (
            "Subject",
            f"Report Domain: {domain} Submitter: google.com Report-ID: <{doc['report-id']}>",
        ),
        ("Date", format_datetime(end + timedelta(hours=3))),
        ("Message-ID", f"<{_hex(rng, 22)}@google.com>"),
        ("TLS-Report-Domain", domain),
        ("TLS-Report-Submitter", "google.com"),
        ("MIME-Version", "1.0"),
    ]
    att = mime.attachment(fname, "application/tlsrpt+gzip", gz)
    head, _, body = att.partition(mime.CRLF * 2)
    return mime.header_block(hdr) + head + mime.CRLF * 2 + body


def _forensic(rng: random.Random) -> bytes:
    b = _boundary(rng)
    hdr, sent = _headers(
        rng,
        "ruf",
        "FW: DMARC failure report for example.com",
        ctype=f'multipart/report; report-type=feedback-report; boundary="{b}"',
    )
    src_ip = f"203.0.113.{rng.randint(1, 250)}"
    fb = (
        "Feedback-Type: auth-failure\r\nVersion: 1\r\nUser-Agent: mockgen/1.0\r\n"
        "Auth-Failure: dmarc\r\nAuthentication-Results: mx.receiver.example; dmarc=fail header.from=example.com\r\n"  # noqa: E501
        f"Original-Mail-From: <spoof@evil.example>\r\nSource-IP: {src_ip}\r\n"
        f"Arrival-Date: {format_datetime(sent)}\r\nReported-Domain: example.com\r\n"
    )
    orig = "From: ceo@example.com\r\nTo: victim@receiver.example\r\nSubject: urgent wire transfer\r\n\r\nplease pay now\r\n"  # noqa: E501
    parts = [
        mime.text_part(
            "This is an authentication failure report for an email message received from IP "
            + src_ip
        ),
        mime.header_block([("Content-Type", "message/feedback-report")]) + mime.CRLF + fb.encode(),
        mime.header_block([("Content-Type", "message/rfc822")]) + mime.CRLF + orig.encode(),
    ]
    return mime.message(hdr, mime.multipart(parts, b))


_BUILDERS = {
    NoiseKind.NEWSLETTER: _newsletter,
    NoiseKind.HTML: _html,
    NoiseKind.INVOICE_PDF: _invoice,
    NoiseKind.IMAGE: _image,
    NoiseKind.ZIP_CSV: _zip_csv,
    NoiseKind.XML_NOT_DMARC: _xml_other,
    NoiseKind.CALENDAR: _calendar,
    NoiseKind.BOUNCE: _bounce,
    NoiseKind.TLSRPT: _tlsrpt,
    NoiseKind.FORENSIC: _forensic,
}
