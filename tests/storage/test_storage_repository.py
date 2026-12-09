from __future__ import annotations

import gzip
import hashlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from dmarc_parser.models import (
    AggregateReport,
    Alignment,
    AlignResult,
    Disposition,
    FetchedMessage,
    Finding,
    IngestStatus,
    MailboxCursor,
    OverrideReason,
    Record,
    Severity,
)
from dmarc_parser.storage import Database, Repository

MakeReport = Callable[..., AggregateReport]
MakeRecord = Callable[..., Record]
MakeMessage = Callable[..., FetchedMessage]

T0 = datetime(2026, 3, 1, 0, 0, tzinfo=UTC)
DAY = timedelta(days=1)
NOW = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)


def _store(
    repo: Repository, report: AggregateReport, now: datetime = NOW, **kw: object
) -> int | None:
    args: dict[str, object] = {
        "raw_xml": b"<feedback/>",
        "raw_sha256": hashlib.sha256(b"<feedback/>").hexdigest(),
        "message_row_id": None,
    }
    args.update(kw)
    return repo.store_report(report, now=now, **args)  # type: ignore[arg-type]


def _count(db: Database, table: str) -> int:
    return int(db.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


# -- reports ------------------------------------------------------------------


def test_round_trip_rich_report(repo: Repository, rich_report: AggregateReport) -> None:
    row_id = _store(repo, rich_report, raw_xml="<x>é</x>".encode())
    assert row_id is not None
    assert repo.get_report(row_id) == rich_report
    assert repo.get_raw_xml(row_id) == "<x>é</x>".encode()


def test_round_trip_minimal_report(repo: Repository, make_report: MakeReport) -> None:
    report = make_report(org_email=None, records=())
    row_id = _store(repo, report, raw_xml=None)
    assert row_id is not None
    assert repo.get_report(row_id) == report
    assert repo.get_raw_xml(row_id) is None


def test_get_missing(repo: Repository) -> None:
    assert repo.get_report(123) is None
    assert repo.get_raw_xml(123) is None


def test_raw_is_gzip_compressed(db: Database, repo: Repository, make_report: MakeReport) -> None:
    row_id = _store(repo, make_report(), raw_xml=b"<a/>" * 1000)
    blob = db.connection.execute("SELECT xml_gz FROM raw_reports").fetchone()[0]
    assert len(blob) < 4000
    assert gzip.decompress(blob) == b"<a/>" * 1000
    assert row_id is not None


def test_dedup_returns_none_and_writes_nothing(
    db: Database, repo: Repository, make_report: MakeReport, make_record: MakeRecord
) -> None:
    assert _store(repo, make_report()) is not None
    before = {t: _count(db, t) for t in ("reports", "records", "raw_reports")}
    again = make_report(records=(make_record("203.0.113.9"), make_record("203.0.113.10")))
    assert _store(repo, again, raw_xml=b"other") is None
    assert {t: _count(db, t) for t in before} == before


def test_dedup_key_components_each_distinguish(repo: Repository, make_report: MakeReport) -> None:
    ids = [
        _store(repo, make_report()),
        _store(repo, make_report(org="yahoo.com")),
        _store(repo, make_report(report_id="r2")),
        _store(repo, make_report(domain="other.org")),
        _store(repo, make_report(begin=T0 + DAY)),
    ]
    assert all(i is not None for i in ids)
    assert len(set(ids)) == 5


def test_store_is_atomic(
    db: Database,
    repo: Repository,
    make_report: MakeReport,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(Repository, "_insert_raw", staticmethod(boom))
    with pytest.raises(RuntimeError):
        _store(repo, make_report())
    assert {t: _count(db, t) for t in ("reports", "records", "raw_reports")} == {
        "reports": 0,
        "records": 0,
        "raw_reports": 0,
    }
    monkeypatch.undo()
    assert _store(repo, make_report()) is not None  # not poisoned by the failed attempt


def test_store_atomic_when_records_fail(
    db: Database, repo: Repository, make_report: MakeReport, make_record: MakeRecord
) -> None:
    bad = make_report(records=(make_record(count=1), make_record(count=-1)))
    with pytest.raises(Exception, match="CHECK"):
        _store(repo, bad)
    assert _count(db, "reports") == 0
    assert _count(db, "records") == 0


def test_message_fk_set_null_on_delete(
    db: Database,
    repo: Repository,
    make_report: MakeReport,
    make_message: MakeMessage,
) -> None:
    msg_id = repo.log_message(make_message(), IngestStatus.STORED, None, NOW)
    row_id = _store(repo, make_report(), message_row_id=msg_id)
    assert row_id is not None
    with db.transaction() as conn:
        conn.execute("DELETE FROM messages")
    row = db.connection.execute("SELECT message_row_id FROM reports").fetchone()
    assert row[0] is None


def test_naive_datetime_rejected(repo: Repository, make_report: MakeReport) -> None:
    with pytest.raises(ValueError, match="timezone"):
        _store(repo, make_report(), now=datetime(2026, 1, 1))


def test_injection_strings_stored_verbatim(
    db: Database, repo: Repository, make_report: MakeReport, make_record: MakeRecord
) -> None:
    evil = "x'); DROP TABLE reports; --"
    report = make_report(
        org=evil,
        report_id=evil,
        domain="a.com",
        records=(
            make_record(
                header_from=evil,
                envelope_from=evil,
                reasons=(OverrideReason(evil, evil),),
            ),
        ),
        errors=(evil,),
    )
    row_id = _store(repo, report)
    assert row_id is not None
    assert repo.get_report(row_id) == report
    repo.set_state(evil, evil, NOW)
    assert repo.get_state(evil) == evil
    repo.add_event(evil, Severity.INFO, evil, NOW, account=evil, data={evil: evil})
    ev = repo.events_between(NOW, NOW + timedelta(seconds=1))[0]
    assert (ev.kind, ev.message, ev.account, ev.data) == (evil, evil, evil, {evil: evil})
    assert repo.records_for_period(T0, T0 + DAY, domain=evil) == []
    assert _count(db, "reports") == 1


# -- cursors / message log ----------------------------------------------------


def test_cursors(repo: Repository) -> None:
    assert repo.get_cursor("a", "INBOX") is None
    repo.set_cursor("a", "INBOX", MailboxCursor(5, 10))
    repo.set_cursor("a", "Other", MailboxCursor(6, 1))
    assert repo.get_cursor("a", "INBOX") == MailboxCursor(5, 10)
    repo.set_cursor("a", "INBOX", MailboxCursor(8, 0))  # uidvalidity reset
    assert repo.get_cursor("a", "INBOX") == MailboxCursor(8, 0)
    assert repo.get_cursor("a", "Other") == MailboxCursor(6, 1)
    assert repo.get_cursor("b", "INBOX") is None


def test_log_message_upsert(repo: Repository, db: Database, make_message: MakeMessage) -> None:
    assert not repo.message_seen("acc", "INBOX", 7, 1)
    first = repo.log_message(make_message(1), IngestStatus.ERROR, "boom", NOW)
    assert repo.message_seen("acc", "INBOX", 7, 1)
    assert not repo.message_seen("acc", "INBOX", 8, 1)  # other uidvalidity
    second = repo.log_message(make_message(1, date=None), IngestStatus.STORED, None, NOW)
    assert first == second
    other = repo.log_message(make_message(2), IngestStatus.NOT_DMARC, None, NOW)
    assert other != first
    row = db.connection.execute("SELECT * FROM messages WHERE id = ?", (first,)).fetchone()
    assert row["status"] == "stored"
    assert row["detail"] is None
    assert row["sent_at"] is None
    assert _count(db, "messages") == 2


# -- events --------------------------------------------------------------------


def test_events(repo: Repository) -> None:
    a = repo.add_event("imap_error", Severity.WARNING, "m1", NOW, account="acc", data={"n": 1})
    b = repo.add_event("smtp_error", Severity.CRITICAL, "m2", NOW + timedelta(hours=1))
    repo.add_event("x", Severity.INFO, "outside", NOW + timedelta(hours=2))
    events = repo.events_between(NOW, NOW + timedelta(hours=2))  # end exclusive
    assert [e.id for e in events] == [a, b]
    assert events[0].account == "acc"
    assert events[0].data == {"n": 1}
    assert events[0].severity is Severity.WARNING
    assert events[0].occurred_at == NOW
    assert events[1].account is None
    assert events[1].data == {}
    assert repo.events_between(NOW + timedelta(seconds=1), NOW + timedelta(hours=1)) == []


# -- findings ------------------------------------------------------------------


def _finding(key: str = "k1", **kw: object) -> Finding:
    base: dict[str, object] = {
        "rule": "r",
        "severity": Severity.WARNING,
        "title": "t",
        "detail": "d",
        "key": key,
        "domain": "example.com",
        "data": {"ip": "192.0.2.1", "n": [1, 2]},
    }
    base.update(kw)
    return Finding(**base)  # type: ignore[arg-type]


def test_findings_lifecycle(repo: Repository) -> None:
    week = timedelta(days=7)
    assert repo.upsert_finding(_finding(), NOW) is True
    assert repo.findings_pending(NOW, week) == [_finding()]

    repo.mark_findings_notified(["k1"], NOW)
    assert repo.findings_pending(NOW, week) == []

    # Seen again, but not yet old enough to renotify.
    assert repo.upsert_finding(_finding(detail="d2"), NOW + timedelta(days=1)) is False
    assert repo.findings_pending(NOW + timedelta(days=1), week) == []

    # Old enough, but the issue stopped a week ago: no reminder.
    later = NOW + timedelta(days=8)
    assert repo.findings_pending(later, week) == []

    # Old enough (strictly more than a week since notification) and still ongoing.
    assert repo.upsert_finding(_finding(detail="d2"), later) is False
    assert repo.findings_pending(later, week) == [_finding(detail="d2")]
    assert repo.findings_pending(NOW + week, week) == []  # exactly a week: not yet

    repo.mark_findings_notified(["k1"], later)
    assert repo.findings_pending(later + timedelta(days=30), week) == []  # not seen since


def test_findings_upsert_preserves_notification_state(db: Database, repo: Repository) -> None:
    repo.upsert_finding(_finding(), NOW)
    repo.mark_findings_notified(["k1"], NOW)
    repo.upsert_finding(_finding(title="t2"), NOW + DAY)
    row = db.connection.execute("SELECT * FROM findings").fetchone()
    assert (row["first_seen"], row["last_notified_at"]) == (
        int(NOW.timestamp()),
        int(NOW.timestamp()),
    )
    assert row["last_seen"] == int((NOW + DAY).timestamp())
    assert (row["severity"], row["title"]) == ("warning", "t2")


def test_finding_that_gets_worse_is_announced_again(repo: Repository) -> None:
    week = timedelta(days=7)
    repo.upsert_finding(_finding(severity=Severity.INFO), NOW)
    repo.mark_findings_notified(["k1"], NOW)

    # Same severity, and a lower one, stay quiet until the weekly reminder.
    repo.upsert_finding(_finding(severity=Severity.INFO), NOW + DAY)
    assert repo.findings_pending(NOW + DAY, week) == []

    worse = _finding(severity=Severity.WARNING)
    repo.upsert_finding(worse, NOW + DAY)
    assert repo.findings_pending(NOW + DAY, week) == [worse]
    repo.mark_findings_notified(["k1"], NOW + DAY)

    worst = _finding(severity=Severity.CRITICAL)
    repo.upsert_finding(worst, NOW + 2 * DAY)
    assert repo.findings_pending(NOW + 2 * DAY, week) == [worst]
    repo.mark_findings_notified(["k1"], NOW + 2 * DAY)

    repo.upsert_finding(_finding(severity=Severity.WARNING), NOW + 3 * DAY)
    assert repo.findings_pending(NOW + 3 * DAY, week) == []


def test_findings_multiple_and_none_domain(repo: Repository) -> None:
    repo.upsert_finding(_finding("b", domain=None, data={}), NOW)
    repo.upsert_finding(_finding("a"), NOW + timedelta(minutes=1))
    pending = repo.findings_pending(NOW, timedelta(days=1))
    assert [f.key for f in pending] == ["b", "a"]  # ordered by first seen
    assert pending[0].domain is None
    repo.mark_findings_notified(iter(["b"]), NOW)
    assert [f.key for f in repo.findings_pending(NOW, timedelta(days=1))] == ["a"]
    repo.mark_findings_notified([], NOW)  # no-op


# -- state / rdns --------------------------------------------------------------


def test_state(repo: Repository) -> None:
    assert repo.get_state("k") is None
    repo.set_state("k", "v1", NOW)
    repo.set_state("k", "v2", NOW)
    assert repo.get_state("k") == "v2"


def test_rdns_cache(repo: Repository) -> None:
    age = timedelta(days=1)
    assert repo.get_rdns("192.0.2.1", NOW, age) == (False, None)
    repo.set_rdns("192.0.2.1", "mail.example.com", NOW)
    repo.set_rdns("192.0.2.2", None, NOW)  # negative result
    assert repo.get_rdns("192.0.2.1", NOW, age) == (True, "mail.example.com")
    assert repo.get_rdns("192.0.2.2", NOW, age) == (True, None)
    just_before = NOW + age - timedelta(seconds=1)
    assert repo.get_rdns("192.0.2.2", just_before, age) == (True, None)
    assert repo.get_rdns("192.0.2.1", NOW + age, age) == (False, None)  # expired
    repo.set_rdns("192.0.2.1", "new.example.com", NOW + age)  # refresh
    assert repo.get_rdns("192.0.2.1", NOW + age, age) == (True, "new.example.com")


# -- prune ---------------------------------------------------------------------


def test_prune(
    db: Database, repo: Repository, make_report: MakeReport, make_message: MakeMessage
) -> None:
    old = NOW - timedelta(days=100)
    recent = NOW - timedelta(days=10)
    r_old = _store(repo, make_report(report_id="old"), now=old)
    r_new = _store(repo, make_report(report_id="new"), now=recent)
    repo.log_message(make_message(1), IngestStatus.STORED, None, old)
    repo.log_message(make_message(2), IngestStatus.STORED, None, recent)
    repo.add_event("k", Severity.INFO, "old", old)
    repo.add_event("k", Severity.INFO, "new", recent)
    repo.set_rdns("192.0.2.1", "a", old)
    repo.set_rdns("192.0.2.2", "b", recent)
    assert r_old is not None
    assert r_new is not None

    counts = repo.prune(NOW, raw_retention_days=90, message_log_retention_days=60)
    assert counts == {"raw_reports": 1, "messages": 1, "events": 1, "rdns_cache": 1}
    assert repo.get_raw_xml(r_old) is None
    assert repo.get_raw_xml(r_new) is not None
    assert repo.get_report(r_old) is not None  # reports themselves are kept
    assert _count(db, "messages") == 1
    assert _count(db, "events") == 1
    assert _count(db, "rdns_cache") == 1

    counts = repo.prune(NOW, raw_retention_days=0, message_log_retention_days=60)
    assert counts["raw_reports"] == 1
    assert _count(db, "raw_reports") == 0
    with pytest.raises(ValueError, match="negative"):
        repo.prune(NOW, raw_retention_days=-1, message_log_retention_days=1)


def test_prune_boundary_keeps_exact_cutoff(repo: Repository, make_report: MakeReport) -> None:
    rid = _store(repo, make_report(), now=NOW - timedelta(days=90))
    counts = repo.prune(NOW, raw_retention_days=90, message_log_retention_days=90)
    assert counts["raw_reports"] == 0
    assert rid is not None
    assert repo.get_raw_xml(rid) is not None


def test_cascade_delete_report(
    db: Database, repo: Repository, rich_report: AggregateReport
) -> None:
    rid = _store(repo, rich_report)
    assert _count(db, "records") == 2
    assert _count(db, "raw_reports") == 1
    with db.transaction() as conn:
        conn.execute("DELETE FROM reports WHERE id = ?", (rid,))
    assert _count(db, "records") == 0
    assert _count(db, "raw_reports") == 0


def test_prune_messages_leaves_reports(
    db: Database, repo: Repository, make_report: MakeReport, make_message: MakeMessage
) -> None:
    old = NOW - timedelta(days=400)
    mid = repo.log_message(make_message(), IngestStatus.STORED, None, old)
    _store(repo, make_report(), message_row_id=mid)
    repo.prune(NOW, raw_retention_days=90, message_log_retention_days=365)
    assert _count(db, "messages") == 0
    assert _count(db, "reports") == 1


# -- counts --------------------------------------------------------------------


def test_counts_empty_and_filled(
    repo: Repository, make_report: MakeReport, make_message: MakeMessage
) -> None:
    empty = repo.counts()
    assert empty["reports"] == 0
    assert empty["last_report_received_at"] is None
    assert empty["messages"] == {}
    assert empty["schema_version"] >= 1

    _store(repo, make_report(report_id="a"), now=NOW)
    _store(repo, make_report(report_id="b"), now=NOW + DAY)
    repo.log_message(make_message(1), IngestStatus.STORED, None, NOW)
    repo.log_message(make_message(2), IngestStatus.STORED, None, NOW)
    repo.log_message(make_message(3), IngestStatus.REJECTED, "x", NOW)
    c = repo.counts()
    assert c["reports"] == 2
    assert c["records"] == 2
    assert c["raw_reports"] == 2
    assert c["messages"] == {"stored": 2, "rejected": 1}
    assert c["messages_total"] == 3
    assert c["last_report_received_at"] == NOW + DAY


# -- analysis queries ------------------------------------------------------------


@pytest.fixture
def seeded(repo: Repository, make_report: MakeReport, make_record: MakeRecord) -> Repository:
    _store(
        repo,
        make_report(
            report_id="1",
            begin=T0,
            records=(make_record("192.0.2.1", 10), make_record("192.0.2.2", 3)),
        ),
        now=T0 + DAY + timedelta(hours=1),
    )
    _store(
        repo,
        make_report(
            report_id="2",
            org="yahoo.com",
            begin=T0 + DAY,
            p=Disposition.QUARANTINE,
            records=(make_record("192.0.2.1", 4, dkim_aligned=AlignResult.FAIL),),
        ),
        now=T0 + 2 * DAY + timedelta(hours=1),
    )
    _store(
        repo,
        make_report(
            report_id="3",
            domain="other.org",
            begin=T0 + 2 * DAY,
            records=(make_record("198.51.100.1", 1, header_from="other.org"),),
        ),
        now=T0 + 3 * DAY + timedelta(hours=1),
    )
    return repo


def test_records_for_period_boundaries(seeded: Repository) -> None:
    rows = seeded.records_for_period(T0, T0 + 2 * DAY)  # start inclusive, end exclusive
    assert [(r.source_ip, r.count) for r in rows] == [
        ("192.0.2.1", 10),
        ("192.0.2.2", 3),
        ("192.0.2.1", 4),
    ]
    assert rows[0].org_name == "google.com"
    assert rows[0].policy_domain == "example.com"
    assert rows[0].date_begin == T0
    assert rows[0].date_end == T0 + DAY
    assert rows[0].received_at == T0 + DAY + timedelta(hours=1)
    assert rows[0].dmarc_pass
    assert rows[2].dkim_aligned is AlignResult.FAIL
    assert rows[2].spf_aligned is AlignResult.PASS

    assert seeded.records_for_period(T0 + timedelta(seconds=1), T0 + DAY) == []
    assert len(seeded.records_for_period(T0 + DAY, T0 + DAY + timedelta(seconds=1))) == 1
    assert seeded.records_for_period(T0, T0 + 2 * DAY, domain="other.org") == []
    only = seeded.records_for_period(T0, T0 + 4 * DAY, domain="other.org")
    assert [r.source_ip for r in only] == ["198.51.100.1"]
    assert seeded.records_for_period(T0 - DAY, T0) == []


def test_records_rebuild_types(repo: Repository, rich_report: AggregateReport) -> None:
    _store(repo, rich_report)
    rows = repo.records_for_period(T0, T0 + DAY)
    first = rows[0]
    assert first.reasons == rich_report.records[0].reasons
    assert first.dkim_auth == rich_report.records[0].dkim_auth
    assert first.spf_auth == rich_report.records[0].spf_auth
    assert first.disposition is Disposition.QUARANTINE
    assert first.source_ip == "2001:db8::1"


def test_records_received_between(seeded: Repository) -> None:
    base = T0 + DAY + timedelta(hours=1)
    rows = seeded.records_received_between(base, base + DAY)
    assert [r.count for r in rows] == [10, 3]  # report 1 only; end exclusive
    assert len(seeded.records_received_between(base, base + DAY + timedelta(seconds=1))) == 3
    assert seeded.records_received_between(base + timedelta(seconds=1), base + DAY) == []


def test_reports_for_period(seeded: Repository) -> None:
    rows = seeded.reports_for_period(T0, T0 + 3 * DAY)
    assert [r.report_id for r in rows] == ["1", "2", "3"][:3]
    first = rows[0]
    assert first.message_count == 13
    assert first.record_count == 2
    assert first.policy.domain == "example.com"
    assert first.policy_domain == "example.com"
    assert first.org_email == "noreply@google.com"
    assert first.errors == ()
    assert first.message_row_id is None
    assert len(first.raw_sha256) == 64
    assert [r.report_id for r in seeded.reports_for_period(T0, T0 + 2 * DAY)] == ["1", "2"]
    assert [
        r.report_id for r in seeded.reports_for_period(T0, T0 + 3 * DAY, domain="example.com")
    ] == [
        "1",
        "2",
    ]
    assert seeded.reports_for_period(T0 + timedelta(seconds=1), T0 + DAY) == []


def test_policy_history(seeded: Repository, make_report: MakeReport) -> None:
    _store(
        seeded,
        make_report(report_id="4", begin=T0 + 3 * DAY, p=Disposition.QUARANTINE),
        now=T0 + 4 * DAY,
    )
    _store(
        seeded, make_report(report_id="5", begin=T0 + 4 * DAY, p=Disposition.NONE), now=T0 + 5 * DAY
    )
    hist = seeded.policy_history("example.com")
    assert [h.policy.p for h in hist] == [Disposition.NONE, Disposition.QUARANTINE]
    none, quar = hist
    assert none.report_count == 2
    assert none.first_date_begin == T0
    assert none.last_date_begin == T0 + 4 * DAY
    assert none.first_received_at == T0 + DAY + timedelta(hours=1)
    assert none.last_received_at == T0 + 5 * DAY
    assert quar.report_count == 2
    assert quar.first_date_begin == T0 + DAY
    assert quar.policy.domain == "example.com"
    assert quar.policy.adkim is Alignment.RELAXED
    assert seeded.policy_history("nonexistent.example") == []


def test_policy_history_distinguishes_sp_null(repo: Repository, make_report: MakeReport) -> None:
    _store(repo, make_report(report_id="a", sp=None))
    _store(repo, make_report(report_id="b", begin=T0 + DAY, sp=Disposition.REJECT))
    _store(repo, make_report(report_id="c", begin=T0 + 2 * DAY, sp=None))
    hist = repo.policy_history("example.com")
    assert [(h.policy.sp, h.report_count) for h in hist] == [(None, 2), (Disposition.REJECT, 1)]


def test_reporter_activity(seeded: Repository) -> None:
    acts = seeded.reporter_activity(T0, T0 + 3 * DAY)
    assert [(a.org_name, a.policy_domain, a.report_count) for a in acts] == [
        ("google.com", "example.com", 1),
        ("google.com", "other.org", 1),
        ("yahoo.com", "example.com", 1),
    ]
    google = acts[0]
    assert google.last_date_end == T0 + DAY
    assert google.last_received_at == T0 + DAY + timedelta(hours=1)
    assert [a.org_name for a in seeded.reporter_activity(T0, T0 + DAY)] == ["google.com"]
    assert seeded.reporter_activity(T0 + timedelta(seconds=1), T0 + DAY) == []


def test_source_first_seen(seeded: Repository) -> None:
    seen = seeded.source_first_seen()
    assert seen == {
        ("example.com", "192.0.2.1"): T0,
        ("example.com", "192.0.2.2"): T0,
        ("other.org", "198.51.100.1"): T0 + 2 * DAY,
    }
    assert seeded.source_first_seen("other.org") == {("other.org", "198.51.100.1"): T0 + 2 * DAY}
    assert seeded.source_first_seen("nope.example") == {}


def test_latest_received_by_domain(repo: Repository, make_report: MakeReport) -> None:
    assert repo.latest_received_by_domain() == {}
    _store(repo, make_report(report_id="a"), now=NOW - 3 * DAY)
    _store(repo, make_report(report_id="b"), now=NOW - DAY)
    _store(repo, make_report(report_id="c", domain="sub.example.com"), now=NOW - 5 * DAY)
    assert repo.latest_received_by_domain() == {
        "example.com": NOW - DAY,
        "sub.example.com": NOW - 5 * DAY,
    }
