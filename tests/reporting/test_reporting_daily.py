from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from analysis_kit import (
    DAY,
    GOOGLE_IP,
    NOW,
    FakeDns,
    Seeder,
    analyzer,
    baseline,
    google,
    mailchimp,
    make_config,
    rec,
)

from dmarc_parser.models import Digest, Disposition, Event, Finding, Severity
from dmarc_parser.reporting import build_daily
from dmarc_parser.reporting.daily import TIMES
from dmarc_parser.storage import Repository

CONFIG = make_config()
SPOOF_IP = "203.0.113.9"


def _event(kind: str, severity: Severity = Severity.WARNING, **data: Any) -> Event:
    return Event(
        id=1,
        occurred_at=NOW - timedelta(hours=1),
        kind=kind,
        severity=severity,
        message=data.pop("message", f"{kind} happened"),
        account=data.pop("account", None),
        data=data,
    )


def _finding(
    key: str = "known_sender_failing:example.com:Mailchimp",
    severity: Severity = Severity.WARNING,
    **kw: Any,
) -> Finding:
    base: dict[str, Any] = {
        "rule": key.split(":")[0],
        "severity": severity,
        "title": "Mailchimp is failing DMARC for example.com",
        "detail": "26 of 26 messages failed. What to do: turn on DKIM.",
        "key": key,
        "domain": "example.com",
        "data": {"action": "Fix DKIM signing for Mailchimp on example.com"},
    }
    base.update(kw)
    return Finding(**base)


def _check_layout(digest: Digest) -> None:
    assert "\n" not in digest.subject and "\r" not in digest.subject
    for line in digest.body.splitlines():
        longest = max((len(t) for t in line.split()), default=0)
        assert len(line) <= 78 or longest > 40, line
        assert all(c.isprintable() for c in line), repr(line)


# -- when to send ------------------------------------------------------------------


def test_clean_day_sends_nothing() -> None:
    assert build_daily([], [], config=CONFIG, now=NOW) is None


def test_info_events_alone_send_nothing() -> None:
    events = [_event("attachment_rejected", Severity.INFO, code="not_dmarc")] * 3
    assert build_daily([], events, config=CONFIG, now=NOW) is None


def test_info_events_are_listed_when_sending_anyway() -> None:
    events = [_event("attachment_rejected", Severity.INFO, code="not_dmarc")] * 3
    digest = build_daily([_finding()], events, config=CONFIG, now=NOW)
    assert digest is not None
    assert "Also noted" in digest.body
    assert f"3 attachments rejected (not_dmarc {TIMES}3)" in digest.body


def test_finding_digest_subject_and_lead() -> None:
    digest = build_daily([_finding()], [], config=CONFIG, now=NOW)
    assert digest is not None
    assert digest.subject == "[DMARC] 1 issue needs attention: example.com"
    lines = digest.body.splitlines()
    assert lines[0] == "DMARC daily check - Tue 8 Dec 2026 17:00 (Australia/Sydney)"
    assert lines[2] == "In short: 1 thing needs your attention."
    assert lines.index("What to do") < lines.index("example.com")
    assert "  1. Fix DKIM signing for Mailchimp on example.com" in lines
    _check_layout(digest)


def test_critical_subject_is_urgent_and_first() -> None:
    findings = [
        _finding(),
        _finding(
            "policy_changed:example.com:p=reject->p=none",
            Severity.CRITICAL,
            title="DMARC policy for example.com was weakened",
            data={"action": "Check the DMARC record of example.com"},
        ),
        _finding(
            "reporter_silent:example.org:Yahoo",
            Severity.INFO,
            domain="example.org",
            title="Yahoo stopped sending reports for example.org",
            data={},
        ),
    ]
    config = make_config(domains=("example.com", "example.org"))
    digest = build_daily(findings, [], config=config, now=NOW)
    assert digest is not None
    assert digest.subject == "[DMARC] Urgent: 2 issues need attention: example.com, example.org"
    body = digest.body
    assert "1. URGENT: Check the DMARC record" in body
    assert body.index("[URGENT] DMARC policy") < body.index("[WARNING] Mailchimp")
    assert body.index("[WARNING] Mailchimp") < body.index("example.org\n---")
    assert "[NOTE] Yahoo stopped" in body


def test_info_findings_only() -> None:
    f = _finding("policy_changed:example.com:a->b", Severity.INFO, title="tightened", data={})
    digest = build_daily([f], [], config=CONFIG, now=NOW)
    assert digest is not None
    assert digest.subject == "[DMARC] 1 notice: example.com"
    assert "What to do\n" not in digest.body


# -- events ------------------------------------------------------------------------


def test_events_are_aggregated() -> None:
    events = [_event("attachment_rejected", code="compression_ratio")] * 12 + [
        _event("attachment_rejected", code="xml_forbidden")
    ] * 2
    events += [_event("imap_error", account="dmarc-main", message="login failed")] * 2
    digest = build_daily([], events, config=CONFIG, now=NOW)
    assert digest is not None
    assert digest.subject == "[DMARC] 2 report processing problems"
    body = digest.body
    assert (
        f"[WARNING] 14 attachments rejected (compression_ratio {TIMES}12, xml_forbidden {TIMES}2)"
        in body
    )
    assert "[WARNING] 2 mailbox connection problems" in body
    assert "Mailbox: dmarc-main" in body and "Latest: login failed" in body
    assert body.count("compression_ratio") == 1
    _check_layout(digest)


def test_foreign_domain_breakdown_is_defanged() -> None:
    events = [_event("foreign_domain", domain="evil.example")] * 3
    digest = build_daily([], events, config=CONFIG, now=NOW)
    assert digest is not None
    assert f"3 reports about domains you do not monitor (evil[.]example {TIMES}3)" in digest.body


def test_length_is_capped() -> None:
    findings = [_finding(f"new_unknown_source:example.com:net:10.{i}.0.0/24") for i in range(60)]
    digest = build_daily(findings, [_event("imap_error")], config=CONFIG, now=NOW)
    assert digest is not None
    body = " ".join(digest.body.split())
    assert "... and 20 more findings are not shown here; the next daily digest will" in body
    assert "... and 51 more (see below)" in digest.body
    # 40 findings plus the event group, which never counts against the cap.
    assert digest.body.count("[WARNING]") == 41
    assert "mailbox connection problem" in digest.body
    # Only the findings that were listed are reported back for marking as notified.
    assert len(digest.finding_keys) == 40
    assert len(set(digest.finding_keys)) == 40
    assert set(digest.finding_keys) < {f.key for f in findings}


def test_uncapped_digest_reports_every_finding_key() -> None:
    findings = [_finding(f"new_unknown_source:example.com:net:10.{i}.0.0/24") for i in range(3)]
    digest = build_daily(findings, [], config=CONFIG, now=NOW)
    assert digest is not None
    assert sorted(digest.finding_keys) == sorted(f.key for f in findings)
    assert "not shown" not in digest.body


# -- hostile content ---------------------------------------------------------------


def test_hostile_strings_are_neutralised() -> None:
    evil = "x\r\nBcc: victim@example.net\r\n\r\n<a href='http://evil.example'>\u202eclick\u200b"
    f = _finding(
        title=f"Mail from {evil}",
        detail=f"Seen {evil} via mail.evil.example and _dmarc.example.com",
        domain="example.com\r\nX-Injected: 1",
        data={"action": evil},
    )
    events = [
        _event("imap_error", message=evil, account=evil),
        _event("attachment_rejected", code=evil),
        _event(evil, Severity.INFO),
    ]
    digest = build_daily([f], events, config=CONFIG, now=NOW)
    assert digest is not None
    assert "\r" not in digest.body
    assert not any(line.startswith(("Bcc:", "X-Injected")) for line in digest.body.splitlines())
    assert "X-Injected" in digest.subject  # visible as text, but on the same line
    assert "http://" not in digest.body and "evil.example" not in digest.body
    assert "mail[.]evil[.]example" in digest.body
    assert "_dmarc.example.com" in digest.body  # monitored domains stay readable
    assert "\u202e" not in digest.body and "\u200b" not in digest.body
    _check_layout(digest)


def test_subject_cannot_exceed_one_line() -> None:
    f = _finding(domain="a\nb" * 200)
    digest = build_daily([f], [], config=CONFIG, now=NOW)
    assert digest is not None
    assert "\n" not in digest.subject and len(digest.subject) <= 160


# -- end to end: store -> analysis -> digest ---------------------------------------


def _daily(repo: Repository, dns: FakeDns | None = None, now: Any = NOW) -> Digest | None:
    findings = analyzer(CONFIG, repo, dns).run_rules(now)
    return build_daily(findings, [], config=CONFIG, now=now)


def test_clean_store_sends_nothing(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.days(1, 2)
    assert _daily(repo) is None


@pytest.mark.parametrize(
    ("scenario", "expect_subject", "expect_body"),
    [
        ("known_sender", "attention: example.com", ["Mailchimp is failing", "DKIM"]),
        ("new_source", "attention: example.com", [SPOOF_IP, "mail[.]evil[.]example"]),
        ("policy", "Urgent: 1 issue needs attention: example.com", ["p: reject -> none"]),
        ("silent", "1 issue needs attention: example.com", ["No DMARC reports for example.com"]),
    ],
)
def test_each_scenario_yields_one_digest_naming_domain_and_source(
    repo: Repository, seeder: Seeder, scenario: str, expect_subject: str, expect_body: list[str]
) -> None:
    dns = FakeDns(ptr={GOOGLE_IP: "mail-sor-f41.google.com", SPOOF_IP: "mail.evil.example"})
    policy = {"p": Disposition.REJECT} if scenario == "policy" else {}
    if scenario == "silent":
        seeder.days(5, 16)
    else:
        baseline(seeder, **policy)
    if scenario == "known_sender":
        seeder.days(1, 2, [google(), mailchimp(dkim="fail", dkim_auth=[("mcsv.net", "pass", "x")])])
    elif scenario == "new_source":
        seeder.days(1, 2)
        seeder.report([rec(SPOOF_IP, 20, dkim="fail", spf="fail", dkim_auth=[])], day=1)
    elif scenario == "policy":
        seeder.days(1, 2, p=Disposition.NONE)

    # Run the daily job twice, as app.run_daily does: upsert, send pending, mark notified.
    sent = []
    for now in (NOW, NOW + DAY):
        for f in analyzer(CONFIG, repo, dns).run_rules(now):
            repo.upsert_finding(f, now)
        pending = repo.findings_pending(now, timedelta(days=7))
        digest = build_daily(pending, [], config=CONFIG, now=now)
        if digest is not None:
            sent.append(digest)
            repo.mark_findings_notified([f.key for f in pending], now)
    assert len(sent) == 1
    (digest,) = sent
    assert digest.subject.startswith("[DMARC] ")
    assert digest.subject.endswith(expect_subject)
    for text in expect_body:
        assert text in digest.body
    _check_layout(digest)
