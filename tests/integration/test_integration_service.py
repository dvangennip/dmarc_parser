"""Service-level tests: the full pipeline with a fake mailbox and a fake SMTP sender."""

import random
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest

from dmarc_parser.app import MAX_INGEST_ATTEMPTS, Service
from dmarc_parser.config import parse_config
from dmarc_parser.mail import MailError, extract_message
from dmarc_parser.models import FetchedMessage, Finding, IngestStatus, Severity
from mockgen import (
    Scenario,
    hostile_emails,
    make_report,
    make_timeline,
    noise_mail,
    report_email,
)

START = datetime(2025, 1, 6, tzinfo=UTC)
DAY = timedelta(days=1)


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class Mailbox:
    def __init__(self):
        self.uidvalidity = 1
        self.messages = []  # (uid, raw)
        self.moved = []
        self.fail = None
        self.connects = 0

    def deliver(self, raw):
        self.messages.append((len(self.messages) + 1, raw))

    def factory(self, account, limits, password):
        box = self

        class Fetcher:
            def fetch_new(self, cursor):
                last = cursor.last_uid if cursor and cursor.uidvalidity == box.uidvalidity else 0
                for uid, raw in list(box.messages):
                    if uid <= last:
                        continue
                    common = dict(
                        account=account.name,
                        folder=account.folder,
                        uidvalidity=box.uidvalidity,
                        uid=uid,
                        size=len(raw),
                    )
                    if len(raw) > limits.max_message_bytes:
                        yield FetchedMessage(**common, oversized=True)
                        continue
                    ex = extract_message(raw, limits)
                    yield FetchedMessage(
                        **common,
                        message_id=ex.message_id,
                        subject=ex.subject,
                        from_addr=ex.from_addr,
                        date=ex.date,
                        attachments=ex.attachments,
                        malformed=ex.malformed,
                        skipped_kind=ex.skipped_kind,
                    )

            def mark_processed(self, msg):
                box.moved.append(msg.uid)

        @contextmanager
        def session():
            box.connects += 1
            if box.fail:
                raise MailError(box.fail)
            yield Fetcher()

        return session()


class Outbox:
    def __init__(self):
        self.sent = []
        self.fail = False

    def send(self, subject, body, recipients):
        if self.fail:
            raise MailError("connection refused")
        self.sent.append((subject, body, tuple(recipients)))


def make_config(tmp_path, **account):
    return parse_config(
        {
            "domains": ["example.com", "example.org"],
            "general": {"data_dir": str(tmp_path / "data"), "timezone": "UTC"},
            "accounts": [
                {
                    "name": "box",
                    "host": "imap.invalid",
                    "username": "u",
                    "password_env": "PW",
                    **account,
                }
            ],
            "smtp": {"host": "smtp.invalid", "from_addr": "dmarc@example.com"},
            "digest": {"recipients": ["owner@example.com"], "daily_time": "07:00"},
            "enrichment": {"rdns": False},
        }
    )


@pytest.fixture
def env(tmp_path):
    clock = Clock(START + 20 * DAY)
    box, out = Mailbox(), Outbox()
    svc = Service(
        make_config(tmp_path),
        env={"PW": "secret"},
        clock=clock,
        fetcher_factory=box.factory,
        mailer=out,
    )
    yield svc, box, out, clock, tmp_path
    svc.close()


def email_for(report, rng, i=0):
    return report_email(
        report,
        style=["google", "microsoft", "rfc7489_ns", "minimal"][i % 4],
        encoding=["xml", "gzip", "zip"][i % 3],
        to_addr="dmarc@example.com",
        rng=rng,
    )


def stored_reports(svc):
    conn = sqlite3.connect(svc.config.db_path)
    ids = [r[0] for r in conn.execute("SELECT id FROM reports ORDER BY id")]
    conn.close()
    return [svc.repo.get_report(i) for i in ids]


def key(r):
    return (r.org_name, r.report_id, r.policy.domain, r.date_begin)


# -- criteria 1 and 2 ----------------------------------------------------------


def test_ingests_exactly_the_reports_and_is_idempotent(env):
    svc, box, _, _, _ = env
    rng = random.Random(11)
    reports = make_timeline(
        rng,
        domains=("example.com", "example.org"),
        days=5,
        reporters=("google", "outlook", "yahoo", "fastmail", "mailru"),
    )
    assert len(reports) == 50
    mails = [email_for(r, rng, i) for i, r in enumerate(reports)]
    mails += [noise_mail(rng).data for _ in range(50)]
    rng.shuffle(mails)
    for raw in mails:
        box.deliver(raw)

    assert svc.poll_all()
    got = stored_reports(svc)
    assert len(got) == 50
    assert sorted(got, key=key) == sorted(reports, key=key)
    counts = svc.repo.counts()
    assert counts["messages_total"] == 100
    assert counts["messages"]["stored"] == 50
    assert len(box.moved) == 50  # dedicated mode moves only ingested reports

    # Polling again fetches nothing new.
    assert svc.poll_all()
    assert svc.repo.counts()["reports"] == 50

    # The server renumbers everything (UIDVALIDITY change): all re-read, none duplicated.
    box.uidvalidity = 2
    assert svc.poll_all()
    counts = svc.repo.counts()
    assert counts["reports"] == 50
    assert counts["messages"]["duplicate"] == 50
    assert sorted(stored_reports(svc), key=key) == sorted(reports, key=key)


def test_restart_keeps_data_and_cursor(env):
    svc, box, out, clock, tmp_path = env
    rng = random.Random(5)
    report = make_report(rng, domain="example.com", begin=START)
    box.deliver(email_for(report, rng))
    assert svc.poll_all()
    svc.close()

    again = Service(
        make_config(tmp_path),
        env={"PW": "secret"},
        clock=clock,
        fetcher_factory=box.factory,
        mailer=out,
    )
    try:
        assert again.poll_all()
        counts = again.repo.counts()
        assert counts["reports"] == 1 and counts["messages_total"] == 1
        assert again.repo.get_cursor("box", "INBOX").last_uid == 1
    finally:
        again.close()


def test_readonly_account_never_moves_mail(tmp_path):
    box, out = Mailbox(), Outbox()
    svc = Service(
        make_config(tmp_path, mode="readonly"),
        env={"PW": "secret"},
        clock=Clock(START + 20 * DAY),
        fetcher_factory=box.factory,
        mailer=out,
    )
    rng = random.Random(1)
    box.deliver(email_for(make_report(rng, domain="example.com", begin=START), rng))
    try:
        assert svc.poll_all()
        assert svc.repo.counts()["reports"] == 1
        assert box.moved == []
    finally:
        svc.close()


def test_foreign_domain_report_is_refused_and_flagged(env):
    svc, box, _, clock, _ = env
    rng = random.Random(2)
    box.deliver(email_for(make_report(rng, domain="not-ours.net", begin=START), rng))
    assert svc.poll_all()
    assert svc.repo.counts()["reports"] == 0
    events = svc.repo.events_between(clock.now - DAY, clock.now + DAY)
    assert [e.kind for e in events] == ["foreign_domain"]
    assert box.moved == []


# -- criterion 4 ---------------------------------------------------------------


def test_hostile_mail_is_contained_and_later_mail_still_processed(env):
    svc, box, _, clock, tmp_path = env
    rng = random.Random(9)
    hostile = hostile_emails(svc.config.limits)
    for mail in hostile:
        box.deliver(mail.data)
    good = make_report(rng, domain="example.com", begin=START + 3 * DAY, reporter="yahoo")
    box.deliver(email_for(good, rng))

    assert svc.poll_all()
    counts = svc.repo.counts()
    assert counts["messages_total"] == len(hostile) + 1
    assert counts["messages"].get("error", 0) == 0
    assert counts["messages"].get("oversized", 0) == 1
    assert good in stored_reports(svc)
    assert svc.repo.get_cursor("box", "INBOX").last_uid == len(hostile) + 1

    events = svc.repo.events_between(clock.now - DAY, clock.now + DAY)
    rejected = [e for e in events if e.kind == "attachment_rejected"]
    assert len(rejected) > 50
    for e in events:
        assert "\n" not in e.message and "\x00" not in e.message

    # Nothing but the database was written.
    files = sorted(p.name for p in (tmp_path / "data").iterdir())
    assert all(name.startswith("dmarc.sqlite") for name in files), files

    # Stored text never carries injected control characters.
    for report in stored_reports(svc):
        for text in (report.org_name, report.report_id, report.org_email or ""):
            assert not any(ord(c) < 32 or 0x202A <= ord(c) <= 0x202E for c in text)


# -- criteria 6 and 7 ----------------------------------------------------------


def run_days(svc, box, clock, rng, plan, days, reporters=("google", "outlook", "yahoo")):
    """Deliver one day of reports at a time and run the daily job after each."""
    reports = make_timeline(
        rng, domains=("example.com",), days=days, reporters=reporters, scenario_plan=plan
    )
    digests = []
    for day in range(days):
        begin = START + day * DAY
        for i, report in enumerate(r for r in reports if r.date_begin == begin):
            box.deliver(email_for(report, rng, i))
        clock.now = begin + DAY + timedelta(hours=7)
        assert svc.poll_all()
        clock.now += timedelta(minutes=1)  # the digest job always runs after ingestion
        digests.append(svc.run_daily(clock.now))
    return reports, digests


def test_clean_days_send_no_daily_digest(env):
    svc, box, out, clock, _ = env
    _, digests = run_days(svc, box, clock, random.Random(21), Scenario.ALL_PASS, 16)
    assert digests == [None] * 16
    assert out.sent == []


def test_spoof_burst_sends_one_daily_digest_naming_domain_and_source(env):
    svc, box, out, clock, _ = env
    plan = {15: Scenario.SPOOF_BURST}
    reports, digests = run_days(svc, box, clock, random.Random(22), plan, 16)
    assert digests[:15] == [None] * 15
    assert digests[15] is not None
    assert len(out.sent) == 1
    subject, body, recipients = out.sent[0]
    assert recipients == ("owner@example.com",)
    assert "example.com" in subject
    failing_ips = {
        rec.source_ip
        for r in reports
        if r.date_begin == START + 15 * DAY
        for rec in r.records
        if not rec.dmarc_pass
    }
    prefixes = {ip.rsplit(".", 1)[0] for ip in failing_ips if "." in ip}
    assert any(p in body for p in prefixes), body

    # Same day again: already notified, nothing more is sent.
    assert svc.run_daily(clock.now + timedelta(hours=1)) is None
    assert len(out.sent) == 1


class StubAnalyzer:
    def __init__(self, findings):
        self.findings = findings

    def run_rules(self, now):
        return list(self.findings)


def test_findings_cut_by_the_digest_cap_are_sent_in_the_next_digest(tmp_path):
    findings = [
        Finding(
            rule="new_unknown_source",
            severity=Severity.WARNING,
            title=f"Unknown source number {i:02d}",
            detail="Mail failed DMARC from an unknown network.",
            key=f"new_unknown_source:example.com:net:{i:02d}",
            domain="example.com",
        )
        for i in range(60)
    ]
    clock, out = Clock(START + 20 * DAY), Outbox()
    svc = Service(
        make_config(tmp_path),
        env={"PW": "secret"},
        clock=clock,
        fetcher_factory=Mailbox().factory,
        mailer=out,
        analyzer=StubAnalyzer(findings),
    )
    try:
        first = svc.run_daily(clock.now)
        second = svc.run_daily(clock.now + DAY)
        third = svc.run_daily(clock.now + 2 * DAY)
    finally:
        svc.close()

    assert first is not None and second is not None
    assert len(first.finding_keys) == 40 and len(second.finding_keys) == 20
    assert not set(first.finding_keys) & set(second.finding_keys)
    assert set(first.finding_keys) | set(second.finding_keys) == {f.key for f in findings}
    for f in findings:
        assert (f.title in first.body) != (f.title in second.body)
    assert "20 more findings" in " ".join(first.body.split())
    assert "not shown" not in second.body
    # Everything has now been reported once; the weekly repeat is not due yet.
    assert third is None
    assert len(out.sent) == 2


def test_weekly_digest_matches_database(env):
    svc, box, out, clock, _ = env
    plan = {5: Scenario.SPOOF_BURST, 3: Scenario.MISALIGNED_SENDER}
    run_days(svc, box, clock, random.Random(23), plan, 14)
    out.sent.clear()
    end = START + 14 * DAY
    digest = svc.run_weekly(clock.now, period_end=end)
    assert len(out.sent) == 1 and out.sent[0][0] == digest.subject

    conn = sqlite3.connect(svc.config.db_path)
    total, passed = conn.execute(
        "SELECT SUM(r.count), SUM(CASE WHEN r.dkim_aligned='pass' OR r.spf_aligned='pass'"
        " THEN r.count ELSE 0 END) FROM records r JOIN reports p ON p.id = r.report_id"
        " WHERE p.date_begin >= ? AND p.date_begin < ?",
        (int((end - 7 * DAY).timestamp()), int(end.timestamp())),
    ).fetchone()
    conn.close()
    stats = svc.analyzer.weekly_stats(end - 7 * DAY, end)
    assert stats.total.messages == total
    assert stats.total.dmarc_pass == passed
    assert f"{total:,}" in digest.body
    assert f"{100 * passed / total:.1f}%" in digest.body
    assert stats.actions
    assert all(len(line) <= 100 for line in digest.body.splitlines())


# -- criteria 8 and 9 ----------------------------------------------------------


def test_imap_outage_backs_off_and_recovers(env):
    svc, box, _, clock, _ = env
    box.fail = "connection refused"
    svc.tick()
    svc.tick()  # within backoff: no second attempt
    assert box.connects == 1
    status = svc.status()["accounts"]["box"]
    assert status["consecutive_failures"] == 1 and status["last_error"] == "connection refused"
    clock.now += timedelta(minutes=16)
    svc.tick()
    assert box.connects == 2
    assert svc.status()["accounts"]["box"]["next_attempt"] == clock.now + timedelta(minutes=30)
    events = svc.repo.events_between(clock.now - DAY, clock.now + DAY)
    assert [e.kind for e in events] == ["imap_error"]  # one event per outage

    box.fail = None
    clock.now += timedelta(minutes=31)
    svc.tick()
    status = svc.status()["accounts"]["box"]
    assert status["consecutive_failures"] == 0 and status["last_error"] is None


def test_missing_password_is_reported_without_connecting(tmp_path):
    box = Mailbox()
    svc = Service(
        make_config(tmp_path),
        env={},
        clock=Clock(START),
        fetcher_factory=box.factory,
        mailer=Outbox(),
    )
    try:
        assert not svc.poll_all()
        assert box.connects == 0
        assert "PW is not set" in svc.status()["accounts"]["box"]["last_error"]
    finally:
        svc.close()


def test_unsent_weekly_digest_is_retried(env):
    svc, _, out, clock, _ = env
    svc.tick()  # first start: records the current slots, sends nothing
    assert out.sent == []
    out.fail = True
    clock.now += 7 * DAY
    svc.tick()
    assert out.sent == []
    assert svc.status()["digests"]["weekly"]["consecutive_failures"] == 1
    svc.tick()  # inside the retry delay
    assert svc.status()["digests"]["weekly"]["consecutive_failures"] == 1

    out.fail = False
    clock.now += timedelta(minutes=6)
    svc.tick()
    assert [s for s, _, _ in out.sent if "Weekly" in s or "weekly" in s]
    assert svc.status()["digests"]["weekly"]["consecutive_failures"] == 0
    sent = len(out.sent)
    svc.tick()
    assert len(out.sent) == sent  # not sent twice


def test_health_goes_unhealthy_when_loop_stalls(env):
    svc, _, _, clock, _ = env
    assert svc.health()[0]
    clock.now += timedelta(hours=2)
    healthy, info = svc.health()
    assert not healthy and info["last_tick_age_seconds"] == 7200
    assert svc.status()["healthy"] is False


def test_status_contains_no_secrets_or_mail_content(env):
    svc, box, _, _, _ = env
    rng = random.Random(4)
    box.deliver(email_for(make_report(rng, domain="example.com", begin=START), rng))
    svc.poll_all()
    text = str(svc.status())
    assert "secret" not in text and "Report Domain" not in text
    assert svc.status()["database"]["reports"] == 1
    assert IngestStatus.STORED.value in svc.status()["accounts"]["box"]["last_poll_counts"]


# -- review fixes --------------------------------------------------------------


class FlakyMailbox(Mailbox):
    """A mailbox whose server refuses to hand over some messages for a while."""

    def __init__(self):
        super().__init__()
        self.refuse = {}  # uid -> number of polls on which the download still fails

    def factory(self, account, limits, password):
        inner = super().factory(account, limits, password)
        box = self

        class Fetcher:
            def __init__(self, real):
                self.real = real

            def fetch_new(self, cursor):
                for msg in self.real.fetch_new(cursor):
                    if box.refuse.get(msg.uid, 0) > 0:
                        box.refuse[msg.uid] -= 1
                        yield FetchedMessage(
                            account=msg.account,
                            folder=msg.folder,
                            uidvalidity=msg.uidvalidity,
                            uid=msg.uid,
                            size=msg.size,
                            fetch_failed=True,
                        )
                    else:
                        yield msg

            def mark_processed(self, msg):
                self.real.mark_processed(msg)

        @contextmanager
        def session():
            with inner as real:
                yield Fetcher(real)

        return session()


def flaky_service(tmp_path, box, out=None):
    clock = Clock(START + 20 * DAY)
    svc = Service(
        make_config(tmp_path),
        env={"PW": "secret"},
        clock=clock,
        fetcher_factory=box.factory,
        mailer=out or Outbox(),
    )
    return svc, clock


def three_reports(box, rng):
    reports = [
        make_report(rng, domain="example.com", begin=START + i * DAY, reporter="google")
        for i in range(3)
    ]
    for i, report in enumerate(reports):
        box.deliver(email_for(report, rng, i))
    return reports


def test_message_that_fails_to_download_once_is_not_lost(tmp_path):
    box = FlakyMailbox()
    svc, clock = flaky_service(tmp_path, box)
    try:
        reports = three_reports(box, random.Random(31))
        box.refuse = {2: 1}

        assert svc.poll_all()
        # The cursor stops in front of the failed message; nothing after it is skipped.
        assert svc.repo.get_cursor("box", "INBOX").last_uid == 1
        assert sorted(stored_reports(svc), key=key) == sorted(reports[:1], key=key)
        events = svc.repo.events_between(clock.now - DAY, clock.now + DAY)
        assert [e.kind for e in events if e.kind == "ingest_error"] == []

        assert svc.poll_all()
        assert svc.repo.get_cursor("box", "INBOX").last_uid == 3
        assert sorted(stored_reports(svc), key=key) == sorted(reports, key=key)
        assert svc.repo.counts()["messages"].get("error", 0) == 0
    finally:
        svc.close()


def test_message_that_never_downloads_is_skipped_with_a_warning(tmp_path):
    box = FlakyMailbox()
    svc, clock = flaky_service(tmp_path, box)
    try:
        reports = three_reports(box, random.Random(32))
        box.refuse = {2: 10**6}

        for _ in range(MAX_INGEST_ATTEMPTS - 1):
            assert svc.poll_all()
            assert svc.repo.get_cursor("box", "INBOX").last_uid == 1
        assert svc.poll_all()

        # Given up on message 2 only: the mailbox is not blocked for ever.
        assert svc.repo.get_cursor("box", "INBOX").last_uid == 3
        assert sorted(stored_reports(svc), key=key) == sorted([reports[0], reports[2]], key=key)
        assert svc.repo.counts()["messages"].get("error", 0) == 1
        events = svc.repo.events_between(clock.now - DAY, clock.now + DAY)
        errors = [e for e in events if e.kind == "ingest_error"]
        assert len(errors) == 1 and "could not be downloaded" in errors[0].message
    finally:
        svc.close()


def test_internal_error_during_ingest_is_retried(env, monkeypatch):
    svc, box, _, clock, _ = env
    reports = three_reports(box, random.Random(33))
    real = svc.repo.store_report
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise sqlite3.OperationalError("database or disk is full")
        return real(*args, **kwargs)

    monkeypatch.setattr(svc.repo, "store_report", flaky)

    assert svc.poll_all()
    assert svc.repo.get_cursor("box", "INBOX").last_uid == 1
    assert svc.poll_all()
    assert svc.repo.get_cursor("box", "INBOX").last_uid == 3
    assert sorted(stored_reports(svc), key=key) == sorted(reports, key=key)
    assert svc.repo.counts()["messages"].get("error", 0) == 0
    events = svc.repo.events_between(clock.now - DAY, clock.now + DAY)
    assert not [e for e in events if e.kind == "ingest_error"]
    # In dedicated mode all three were moved once stored.
    assert sorted(box.moved) == [1, 2, 3]


def test_refused_recipient_does_not_make_the_digest_resend(env):
    svc, _, out, clock, _ = env
    sends = []

    def send(subject, body, recipients):
        sends.append(subject)
        return ("gone@example.com",)

    out.send = send
    svc.tick()  # first start: records the current slots without sending
    for _ in range(6 * 120):  # six hours of 30-second ticks, across the 07:00 slot
        clock.now += timedelta(seconds=30)
        svc.tick()
    clock.now += 7 * DAY
    for _ in range(120):
        clock.now += timedelta(seconds=30)
        svc.tick()

    # At most one weekly digest per weekly slot passed, never a retry storm.
    assert 1 <= len(sends) <= 2, sends
    assert svc.status()["digests"]["weekly"]["last_error"] is None
    events = svc.repo.events_between(clock.now - 30 * DAY, clock.now + DAY)
    refused = [e for e in events if e.kind == "recipient_refused"]
    assert len(refused) == len(sends)
    assert all(e.severity is Severity.INFO for e in refused)
    assert not [e for e in events if e.kind == "smtp_error"]


def test_junk_archives_do_not_trigger_a_daily_digest(env):
    import gzip
    import io
    import zipfile
    from email.message import EmailMessage

    svc, box, out, clock, _ = env
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("invoice.exe", b"MZ\x90\x00" + b"\x00" * 200)
    for name, payload, subtype in (
        ("invoice.zip", buf.getvalue(), "zip"),
        ("notes.txt.gz", gzip.compress(b"plain text, not a report"), "gzip"),
    ):
        mail = EmailMessage()
        mail["From"] = "spammer@elsewhere.example"
        mail["To"] = "dmarc@example.com"
        mail["Subject"] = "Your invoice"
        mail.set_content("see attached")
        mail.add_attachment(payload, maintype="application", subtype=subtype, filename=name)
        box.deliver(mail.as_bytes())

    assert svc.poll_all()
    events = svc.repo.events_between(clock.now - DAY, clock.now + DAY)
    rejected = [e for e in events if e.kind == "attachment_rejected"]
    assert len(rejected) == 2
    assert all(e.severity is Severity.INFO for e in rejected)
    clock.now += timedelta(minutes=1)
    assert svc.run_daily(clock.now) is None
    assert out.sent == []
