"""Cross-domain checks: generator output through mail extraction and parsing."""

import contextlib
import random
import tracemalloc
from datetime import UTC, datetime

import pytest

from dmarc_parser.config import Limits
from dmarc_parser.mail import extract_message
from dmarc_parser.parsing import ReportRejected, parse_attachment, parse_xml
from mockgen import hostile_attachments, hostile_emails, make_timeline, noise_mail, report_email
from mockgen.reports import REPORTERS

LIMITS = Limits()
NOW = datetime(2025, 3, 1, tzinfo=UTC)
CASES = hostile_attachments(LIMITS)
MAILS = [m for m in hostile_emails(LIMITS) if not m.large]


def _parse(data, filename="x", content_type="application/octet-stream"):
    return parse_attachment(data, filename=filename, content_type=content_type, limits=LIMITS)


def test_generated_reports_survive_email_and_parse_to_ground_truth():
    rng = random.Random(7)
    reports = make_timeline(
        rng, domains=("example.com", "example.org"), days=5, reporters=tuple(REPORTERS)
    )
    assert len(reports) >= 50
    styles = ["google", "microsoft", "rfc7489_ns", "minimal"]
    for i, report in enumerate(reports):
        raw = report_email(
            report,
            style=styles[i % len(styles)],
            encoding=["xml", "gzip", "zip"][i % 3],
            to_addr="dmarc@example.com",
            rng=rng,
        )
        extracted = extract_message(raw, LIMITS)
        assert not extracted.malformed
        assert len(extracted.attachments) == 1, report.org_name
        att = extracted.attachments[0]
        xml = _parse(att.data, att.filename, att.content_type).xml
        assert parse_xml(xml, LIMITS, now=NOW) == report


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_hostile_attachment(case, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    tracemalloc.start()
    try:
        try:
            parsed = _parse(case.data, case.filename, case.content_type)
            code = None
        except ReportRejected as exc:
            parsed, code = None, exc.code
            assert "\n" not in exc.message and "\r" not in exc.message
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert case.check(code) is None, case.check(code)
    if parsed is not None:
        problems = case.check_report(parsed.report)
        assert not problems, problems
    assert peak < 200 * 1024 * 1024, f"peak {peak / 1e6:.0f} MB"
    assert list(tmp_path.iterdir()) == [], "parser wrote to disk"


@pytest.mark.parametrize("mail", MAILS, ids=[m.name for m in MAILS])
def test_hostile_email_extraction_never_raises(mail):
    extracted = extract_message(mail.data, LIMITS)
    assert len(extracted.attachments) <= LIMITS.max_attachments_per_message
    for att in extracted.attachments:
        assert len(att.data) <= LIMITS.max_attachment_bytes
        assert "/" not in att.filename and "\\" not in att.filename
        with contextlib.suppress(ReportRejected):
            _parse(att.data, att.filename, att.content_type)
    for text in (extracted.subject, extracted.from_addr, extracted.message_id or ""):
        assert "\n" not in text and "\r" not in text and "\x00" not in text


def test_noise_mail_yields_no_valid_report():
    rng = random.Random(3)
    for _ in range(60):
        noise = noise_mail(rng)
        extracted = extract_message(noise.data, LIMITS)
        if noise.outcome == "skipped_kind":
            assert extracted.skipped_kind in {"tlsrpt", "forensic"}, noise.kind
            assert not extracted.attachments
        for att in extracted.attachments:
            with pytest.raises(ReportRejected):
                _parse(att.data, att.filename, att.content_type)
