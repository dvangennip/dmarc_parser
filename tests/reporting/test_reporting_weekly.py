from __future__ import annotations

from datetime import UTC, datetime

from analysis_kit import (
    DAY,
    GOOGLE_IP,
    MIDNIGHT,
    NOW,
    FakeDns,
    Seeder,
    analyzer,
    baseline,
    forwarded,
    google,
    mailchimp,
    make_config,
    rec,
)

from dmarc_parser.models import (
    Digest,
    Disposition,
    DomainStats,
    PeriodFigures,
    PolicyPublished,
    Readiness,
    ReadinessVerdict,
    SenderIssue,
    SourceCategory,
    SourceSummary,
    UnknownSource,
    WeeklyStats,
)
from dmarc_parser.reporting import build_weekly
from dmarc_parser.reporting.text import EN_DASH
from dmarc_parser.storage import Repository

CONFIG = make_config()
START, END = MIDNIGHT - 7 * DAY, MIDNIGHT
SPOOF_IP = "203.0.113.9"


def _check_layout(digest: Digest) -> None:
    assert "\n" not in digest.subject and "\r" not in digest.subject
    for line in digest.body.splitlines():
        longest = max((len(t) for t in line.split()), default=0)
        assert len(line) <= 78 or longest > 40, line
        assert all(c.isprintable() for c in line), repr(line)


def _seeded_digest(repo: Repository, seeder: Seeder) -> Digest:
    baseline(seeder)
    broken = mailchimp(dkim="fail", dkim_auth=[("mcsv.net", "pass", "k1")])
    spoof = rec(SPOOF_IP, 1240, dkim="fail", spf="fail", dkim_auth=[])
    seeder.days(1, 2, [google(), broken, forwarded()])
    seeder.report([spoof], day=1)
    dns = FakeDns(
        ptr={GOOGLE_IP: "mail-sor-f41.google.com", SPOOF_IP: "mail.example.net"},
        forward={"mail-sor-f41.google.com": [GOOGLE_IP]},
    )
    stats = analyzer(CONFIG, repo, dns).weekly_stats(START, END)
    return build_weekly(stats, config=CONFIG, now=NOW)


def test_weekly_digest_key_lines(repo: Repository, seeder: Seeder) -> None:
    digest = _seeded_digest(repo, seeder)
    assert digest.subject.startswith(f"[DMARC] Weekly summary 1{EN_DASH}7 Dec: ")
    assert digest.subject.endswith("% passing")
    body = digest.body
    lines = body.splitlines()
    assert lines[0] == "DMARC weekly summary: 1 Dec to 7 Dec 2026 (Australia/Sydney)"
    # conclusion and actions first, details after
    order = [lines.index(h) for h in ("In short", "What to do", "Overview", "example.com")]
    assert order == sorted(order)
    assert "  1. Fix DKIM signing for Mailchimp on example.com (26 messages failed)." in lines
    assert any(
        line.startswith("  2. Identify or ignore source 203.0.113.9 (mail[.]example[.]net): 1,240")
        for line in lines
    )
    assert any(line.strip() == "3. No DMARC record changes needed." for line in lines)
    assert any(line.startswith("  example.com ") and "p=none" in line for line in lines)
    assert "Policy readiness: Not ready to move to p=quarantine yet" in body
    assert "Top sources (? = name not verified)" in body
    assert any("Google Workspace" in line and "100.0%" in line for line in lines)
    assert any(line.strip().startswith("203.0.113.9 mail[.]example[.]net?") for line in lines)
    assert "- 203.0.113.9 mail[.]example[.]net (unverified)" in body
    assert "1,240 of 1,240 failed (SPF fail, no DKIM); From: example.com" in body
    assert "mail.example.net" not in body  # unknown hostnames are never clickable
    _check_layout(digest)


def test_weekly_empty_week(repo: Repository) -> None:
    stats = analyzer(CONFIG, repo).weekly_stats(START, END)
    digest = build_weekly(stats, config=CONFIG, now=NOW)
    assert digest.subject == f"[DMARC] Weekly summary 1{EN_DASH}7 Dec: no reports received"
    assert "No DMARC reports arrived this week." in digest.body
    assert "1. No reports received for example.com yet" in digest.body
    assert "Policy readiness: No reports about example.com yet" in digest.body
    _check_layout(digest)


def test_weekly_clean_week(repo: Repository, seeder: Seeder) -> None:
    seeder.days(1, 20, [google(), mailchimp(), forwarded()], p=Disposition.REJECT)
    stats = analyzer(CONFIG, repo).weekly_stats(START, END)
    digest = build_weekly(stats, config=CONFIG, now=NOW)
    assert digest.subject == f"[DMARC] Weekly summary 1{EN_DASH}7 Dec: 100.0% passing"
    assert "1. Nothing to do" in digest.body
    assert "Fully protected" in digest.body
    _check_layout(digest)


def test_weekly_month_boundary() -> None:
    start = datetime(2026, 11, 27, 20, 30, tzinfo=UTC)  # Sat 28 Nov 07:30 Sydney
    stats = WeeklyStats(
        start=start,
        end=start + 7 * DAY,
        domains=(),
        total=PeriodFigures(),
        previous_total=PeriodFigures(),
        actions=(),
    )
    digest = build_weekly(stats, config=CONFIG, now=NOW)
    assert f"Weekly summary 28 Nov{EN_DASH}4 Dec" in digest.subject


def test_weekly_hostile_strings() -> None:
    evil = "x\r\nBcc: victim@example.net \u202ehttp://evil.example/\u200b"
    figures = PeriodFigures(messages=10, dmarc_pass=1)
    domain = DomainStats(
        domain="example.com",
        current=figures,
        previous=PeriodFigures(),
        policy=PolicyPublished("example.com", Disposition.NONE),
        readiness=Readiness(ReadinessVerdict.NOT_READY, advice=evil, blockers=(evil,)),
        top_sources=(
            SourceSummary(SourceCategory.UNKNOWN, evil, 9, 0, 1, ip="192.0.2.1", rdns=evil),
        ),
        unknown_failing=(UnknownSource("192.0.2.1", 9, 9, evil, header_from=(evil,), rdns=evil),),
        unknown_failing_total=1,
        sender_issues=(SenderIssue(evil, "example.com", 1, 1, "x", (evil,), evil),),
    )
    stats = WeeklyStats(
        start=START,
        end=END,
        domains=(domain,),
        total=figures,
        previous_total=PeriodFigures(),
        actions=(evil, f"Identify source {evil}"),
    )
    digest = build_weekly(stats, config=CONFIG, now=NOW)
    body = digest.body
    assert "\r" not in body and "\u202e" not in body and "\u200b" not in body
    assert not any(line.startswith("Bcc:") for line in body.splitlines())
    assert "http://" not in body and "evil.example" not in body
    assert "hxxp[:]//evil[.]example/" in body
    _check_layout(digest)
