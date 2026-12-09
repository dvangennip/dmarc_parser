"""All SQL for the service lives here. Queries are parameterised; values never reach SQL text.

Conventions:
* Every ``datetime`` argument and result is timezone-aware UTC. Stored as epoch seconds, so
  sub-second precision is dropped.
* ``now`` is always supplied by the caller; this module never reads the clock.
"""

from __future__ import annotations

import gzip
import json
import sqlite3
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from dmarc_parser.models import (
    AggregateReport,
    Alignment,
    AlignResult,
    Disposition,
    DkimAuth,
    DkimResult,
    Event,
    FetchedMessage,
    Finding,
    IngestStatus,
    MailboxCursor,
    OverrideReason,
    PolicyPublished,
    PolicySeen,
    Record,
    RecordRow,
    ReporterActivity,
    ReportRow,
    Severity,
    SpfAuth,
    SpfResult,
)
from dmarc_parser.storage.db import Database

_SEVERITY_RANK = {Severity.INFO: 0, Severity.WARNING: 1, Severity.CRITICAL: 2}

# --------------------------------------------------------------------------
# Row-mapping helpers (reusable by further queries)
# --------------------------------------------------------------------------


def to_epoch(value: datetime) -> int:
    """Convert an aware datetime to epoch seconds; naive datetimes are a programming error."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return int(value.timestamp())


def from_epoch(value: int) -> datetime:
    return datetime.fromtimestamp(value, tz=UTC)


def _opt_from_epoch(value: int | None) -> datetime | None:
    return None if value is None else from_epoch(value)


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def encode_reasons(reasons: Sequence[OverrideReason]) -> str:
    return _dumps([{"type": r.type, "comment": r.comment} for r in reasons])


def encode_dkim_auth(auth: Sequence[DkimAuth]) -> str:
    return _dumps(
        [{"domain": a.domain, "result": a.result.value, "selector": a.selector} for a in auth]
    )


def encode_spf_auth(auth: Sequence[SpfAuth]) -> str:
    return _dumps([{"domain": a.domain, "result": a.result.value, "scope": a.scope} for a in auth])


def decode_reasons(text: str) -> tuple[OverrideReason, ...]:
    return tuple(OverrideReason(type=d["type"], comment=d["comment"]) for d in json.loads(text))


def decode_dkim_auth(text: str) -> tuple[DkimAuth, ...]:
    return tuple(
        DkimAuth(domain=d["domain"], result=DkimResult(d["result"]), selector=d["selector"])
        for d in json.loads(text)
    )


def decode_spf_auth(text: str) -> tuple[SpfAuth, ...]:
    return tuple(
        SpfAuth(domain=d["domain"], result=SpfResult(d["result"]), scope=d["scope"])
        for d in json.loads(text)
    )


def policy_from_row(row: sqlite3.Row, domain_column: str = "policy_domain") -> PolicyPublished:
    sp = row["sp"]
    return PolicyPublished(
        domain=row[domain_column],
        p=Disposition(row["p"]),
        sp=None if sp is None else Disposition(sp),
        pct=row["pct"],
        adkim=Alignment(row["adkim"]),
        aspf=Alignment(row["aspf"]),
    )


def record_from_row(row: sqlite3.Row) -> Record:
    return Record(
        source_ip=row["source_ip"],
        count=row["count"],
        disposition=Disposition(row["disposition"]),
        dkim_aligned=AlignResult(row["dkim_aligned"]),
        spf_aligned=AlignResult(row["spf_aligned"]),
        header_from=row["header_from"],
        envelope_from=row["envelope_from"],
        envelope_to=row["envelope_to"],
        reasons=decode_reasons(row["reasons"]),
        dkim_auth=decode_dkim_auth(row["dkim_auth"]),
        spf_auth=decode_spf_auth(row["spf_auth"]),
    )


def record_row_from_row(row: sqlite3.Row) -> RecordRow:
    rec = record_from_row(row)
    return RecordRow(
        report_row_id=row["report_row_id"],
        org_name=row["org_name"],
        policy_domain=row["policy_domain"],
        date_begin=from_epoch(row["date_begin"]),
        date_end=from_epoch(row["date_end"]),
        received_at=from_epoch(row["received_at"]),
        source_ip=rec.source_ip,
        count=rec.count,
        disposition=rec.disposition,
        dkim_aligned=rec.dkim_aligned,
        spf_aligned=rec.spf_aligned,
        header_from=rec.header_from,
        envelope_from=rec.envelope_from,
        envelope_to=rec.envelope_to,
        reasons=rec.reasons,
        dkim_auth=rec.dkim_auth,
        spf_auth=rec.spf_auth,
    )


def report_row_from_row(row: sqlite3.Row) -> ReportRow:
    return ReportRow(
        row_id=row["id"],
        org_name=row["org_name"],
        org_email=row["org_email"],
        report_id=row["report_id"],
        date_begin=from_epoch(row["date_begin"]),
        date_end=from_epoch(row["date_end"]),
        received_at=from_epoch(row["received_at"]),
        policy=policy_from_row(row),
        errors=tuple(json.loads(row["errors"])),
        message_count=row["message_total"],
        record_count=row["record_total"],
        raw_sha256=row["raw_sha256"],
        message_row_id=row["message_row_id"],
    )


def event_from_row(row: sqlite3.Row) -> Event:
    return Event(
        id=row["id"],
        occurred_at=from_epoch(row["occurred_at"]),
        kind=row["kind"],
        severity=Severity(row["severity"]),
        account=row["account"],
        message=row["message"],
        data=json.loads(row["data"]),
    )


def finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        rule=row["rule"],
        severity=Severity(row["severity"]),
        title=row["title"],
        detail=row["detail"],
        key=row["key"],
        domain=row["domain"],
        data=json.loads(row["data"]),
    )


# Column list shared by queries that build RecordRow.
_RECORD_ROW_SELECT = """
    SELECT rp.id AS report_row_id, rp.org_name, rp.policy_domain, rp.date_begin, rp.date_end,
           rp.received_at, rc.source_ip, rc.count, rc.disposition, rc.dkim_aligned,
           rc.spf_aligned, rc.header_from, rc.envelope_from, rc.envelope_to, rc.reasons,
           rc.dkim_auth, rc.spf_auth
    FROM records rc JOIN reports rp ON rp.id = rc.report_id
"""


# --------------------------------------------------------------------------
# Repository
# --------------------------------------------------------------------------


class Repository:
    def __init__(self, db: Database) -> None:
        self._db = db

    @property
    def _conn(self) -> sqlite3.Connection:
        return self._db.connection

    # -- mailbox cursors -----------------------------------------------------

    def get_cursor(self, account: str, folder: str) -> MailboxCursor | None:
        row = self._conn.execute(
            "SELECT uidvalidity, last_uid FROM mailbox_cursors WHERE account = ? AND folder = ?",
            (account, folder),
        ).fetchone()
        if row is None:
            return None
        return MailboxCursor(uidvalidity=row["uidvalidity"], last_uid=row["last_uid"])

    def set_cursor(self, account: str, folder: str, cursor: MailboxCursor) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO mailbox_cursors (account, folder, uidvalidity, last_uid)"
                " VALUES (?, ?, ?, ?)"
                " ON CONFLICT (account, folder) DO UPDATE SET"
                " uidvalidity = excluded.uidvalidity, last_uid = excluded.last_uid",
                (account, folder, cursor.uidvalidity, cursor.last_uid),
            )

    # -- message log ---------------------------------------------------------

    def log_message(
        self, msg: FetchedMessage, status: IngestStatus, detail: str | None, now: datetime
    ) -> int:
        with self._db.transaction() as conn:
            row = conn.execute(
                "INSERT INTO messages (account, folder, uidvalidity, uid, message_id, from_addr,"
                " subject, sent_at, size, status, detail, processed_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (account, folder, uidvalidity, uid) DO UPDATE SET"
                " message_id = excluded.message_id, from_addr = excluded.from_addr,"
                " subject = excluded.subject, sent_at = excluded.sent_at, size = excluded.size,"
                " status = excluded.status, detail = excluded.detail,"
                " processed_at = excluded.processed_at"
                " RETURNING id",
                (
                    msg.account,
                    msg.folder,
                    msg.uidvalidity,
                    msg.uid,
                    msg.message_id,
                    msg.from_addr,
                    msg.subject,
                    None if msg.date is None else to_epoch(msg.date),
                    msg.size,
                    status.value,
                    detail,
                    to_epoch(now),
                ),
            ).fetchone()
        return int(row["id"])

    def message_seen(self, account: str, folder: str, uidvalidity: int, uid: int) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM messages"
            " WHERE account = ? AND folder = ? AND uidvalidity = ? AND uid = ?",
            (account, folder, uidvalidity, uid),
        ).fetchone()
        return row is not None

    # -- reports -------------------------------------------------------------

    def store_report(
        self,
        report: AggregateReport,
        *,
        raw_xml: bytes | None,
        raw_sha256: str,
        message_row_id: int | None,
        now: datetime,
    ) -> int | None:
        """Store a report with its records and raw XML atomically.

        Returns the new row id, or ``None`` (writing nothing) if the dedup key exists.
        """
        # Compress before taking the write lock.
        xml_gz = None if raw_xml is None else gzip.compress(raw_xml, mtime=0)
        with self._db.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO reports (org_name, org_email, report_id, policy_domain, date_begin,"
                " date_end, p, sp, pct, adkim, aspf, errors, message_total, record_total,"
                " received_at, message_row_id, raw_sha256)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (org_name, report_id, policy_domain, date_begin, date_end)"
                " DO NOTHING",
                (
                    report.org_name,
                    report.org_email,
                    report.report_id,
                    report.policy.domain,
                    to_epoch(report.date_begin),
                    to_epoch(report.date_end),
                    report.policy.p.value,
                    None if report.policy.sp is None else report.policy.sp.value,
                    report.policy.pct,
                    report.policy.adkim.value,
                    report.policy.aspf.value,
                    _dumps(list(report.errors)),
                    report.message_count,
                    len(report.records),
                    to_epoch(now),
                    message_row_id,
                    raw_sha256,
                ),
            )
            if cur.rowcount == 0:
                return None
            row_id = cur.lastrowid
            assert row_id is not None
            self._insert_records(conn, row_id, report.records)
            if xml_gz is not None:
                self._insert_raw(conn, row_id, xml_gz, now)
        return row_id

    @staticmethod
    def _insert_records(
        conn: sqlite3.Connection, report_row_id: int, records: Iterable[Record]
    ) -> None:
        conn.executemany(
            "INSERT INTO records (report_id, source_ip, count, disposition, dkim_aligned,"
            " spf_aligned, header_from, envelope_from, envelope_to, reasons, dkim_auth, spf_auth)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    report_row_id,
                    r.source_ip,
                    r.count,
                    r.disposition.value,
                    r.dkim_aligned.value,
                    r.spf_aligned.value,
                    r.header_from,
                    r.envelope_from,
                    r.envelope_to,
                    encode_reasons(r.reasons),
                    encode_dkim_auth(r.dkim_auth),
                    encode_spf_auth(r.spf_auth),
                )
                for r in records
            ],
        )

    @staticmethod
    def _insert_raw(
        conn: sqlite3.Connection, report_row_id: int, xml_gz: bytes, now: datetime
    ) -> None:
        conn.execute(
            "INSERT INTO raw_reports (report_id, xml_gz, stored_at) VALUES (?, ?, ?)",
            (report_row_id, xml_gz, to_epoch(now)),
        )

    def get_report(self, row_id: int) -> AggregateReport | None:
        conn = self._conn
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (row_id,)).fetchone()
        if row is None:
            return None
        records = tuple(
            record_from_row(r)
            for r in conn.execute(
                "SELECT * FROM records WHERE report_id = ? ORDER BY id", (row_id,)
            )
        )
        return AggregateReport(
            org_name=row["org_name"],
            report_id=row["report_id"],
            date_begin=from_epoch(row["date_begin"]),
            date_end=from_epoch(row["date_end"]),
            policy=policy_from_row(row),
            records=records,
            org_email=row["org_email"],
            errors=tuple(json.loads(row["errors"])),
        )

    def get_raw_xml(self, row_id: int) -> bytes | None:
        row = self._conn.execute(
            "SELECT xml_gz FROM raw_reports WHERE report_id = ?", (row_id,)
        ).fetchone()
        if row is None:
            return None
        return gzip.decompress(row["xml_gz"])

    # -- events --------------------------------------------------------------

    def add_event(
        self,
        kind: str,
        severity: Severity,
        message: str,
        now: datetime,
        *,
        account: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> int:
        with self._db.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO events (occurred_at, kind, severity, account, message, data)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (to_epoch(now), kind, severity.value, account, message, _dumps(data or {})),
            )
        assert cur.lastrowid is not None
        return cur.lastrowid

    def events_between(self, start: datetime, end: datetime) -> list[Event]:
        rows = self._conn.execute(
            "SELECT * FROM events WHERE occurred_at >= ? AND occurred_at < ?"
            " ORDER BY occurred_at, id",
            (to_epoch(start), to_epoch(end)),
        ).fetchall()
        return [event_from_row(r) for r in rows]

    # -- findings ------------------------------------------------------------

    def upsert_finding(self, finding: Finding, now: datetime) -> bool:
        """Insert or refresh a finding. Returns True if the key is new.

        An existing finding keeps its ``first_seen`` and ``last_notified_at``.
        """
        ts = to_epoch(now)
        with self._db.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO findings (key, rule, severity, domain, title, detail, data,"
                " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (key) DO NOTHING",
                (
                    finding.key,
                    finding.rule,
                    finding.severity.value,
                    finding.domain,
                    finding.title,
                    finding.detail,
                    _dumps(finding.data),
                    ts,
                    ts,
                ),
            )
            if cur.rowcount == 1:
                return True
            # An issue that got worse is announced again straight away instead of
            # waiting for the weekly reminder: forget that it was notified.
            conn.execute(
                "UPDATE findings SET last_notified_at = NULL WHERE key = ? AND"
                " (CASE severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END) < ?",
                (finding.key, _SEVERITY_RANK[finding.severity]),
            )
            conn.execute(
                "UPDATE findings SET rule = ?, severity = ?, domain = ?, title = ?, detail = ?,"
                " data = ?, last_seen = ? WHERE key = ?",
                (
                    finding.rule,
                    finding.severity.value,
                    finding.domain,
                    finding.title,
                    finding.detail,
                    _dumps(finding.data),
                    ts,
                    finding.key,
                ),
            )
        return False

    def findings_pending(
        self,
        now: datetime,
        renotify_after: timedelta,
        active_within: timedelta = timedelta(days=1),
    ) -> list[Finding]:
        """Findings never notified, plus ongoing ones due for a reminder.

        A reminder is due when the last notification is older than
        ``renotify_after`` and the issue was still seen within ``active_within``
        of ``now``; an issue that has since stopped is not repeated.
        """
        threshold = to_epoch(now - renotify_after)
        active = to_epoch(now - active_within)
        rows = self._conn.execute(
            "SELECT * FROM findings WHERE last_notified_at IS NULL"
            " OR (last_notified_at < ? AND last_seen > last_notified_at AND last_seen >= ?)"
            " ORDER BY first_seen, key",
            (threshold, active),
        ).fetchall()
        return [finding_from_row(r) for r in rows]

    def mark_findings_notified(self, keys: Iterable[str], now: datetime) -> None:
        ts = to_epoch(now)
        with self._db.transaction() as conn:
            conn.executemany(
                "UPDATE findings SET last_notified_at = ? WHERE key = ?",
                [(ts, key) for key in keys],
            )

    # -- job state -----------------------------------------------------------

    def get_state(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    def set_state(self, key: str, value: str, now: datetime) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO state (key, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT (key) DO UPDATE SET"
                " value = excluded.value, updated_at = excluded.updated_at",
                (key, value, to_epoch(now)),
            )

    # -- reverse DNS cache -----------------------------------------------------

    def get_rdns(self, ip: str, now: datetime, max_age: timedelta) -> tuple[bool, str | None]:
        """Return ``(cache_hit, hostname)``. A cached negative result is ``(True, None)``."""
        row = self._conn.execute(
            "SELECT hostname FROM rdns_cache WHERE ip = ? AND looked_up_at > ?",
            (ip, to_epoch(now - max_age)),
        ).fetchone()
        if row is None:
            return (False, None)
        return (True, row["hostname"])

    def set_rdns(self, ip: str, hostname: str | None, now: datetime) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO rdns_cache (ip, hostname, looked_up_at) VALUES (?, ?, ?)"
                " ON CONFLICT (ip) DO UPDATE SET"
                " hostname = excluded.hostname, looked_up_at = excluded.looked_up_at",
                (ip, hostname, to_epoch(now)),
            )

    # -- retention -----------------------------------------------------------

    def prune(
        self,
        now: datetime,
        *,
        raw_retention_days: int,
        message_log_retention_days: int,
        rdns_retention_days: int = 30,
    ) -> dict[str, int]:
        """Delete expired rows. ``raw_retention_days == 0`` removes every raw XML row."""
        if min(raw_retention_days, message_log_retention_days, rdns_retention_days) < 0:
            raise ValueError("retention days must not be negative")
        raw_cutoff = to_epoch(now - timedelta(days=raw_retention_days))
        log_cutoff = to_epoch(now - timedelta(days=message_log_retention_days))
        rdns_cutoff = to_epoch(now - timedelta(days=rdns_retention_days))
        with self._db.transaction() as conn:
            if raw_retention_days == 0:
                raw = conn.execute("DELETE FROM raw_reports")
            else:
                raw = conn.execute("DELETE FROM raw_reports WHERE stored_at < ?", (raw_cutoff,))
            messages = conn.execute("DELETE FROM messages WHERE processed_at < ?", (log_cutoff,))
            events = conn.execute("DELETE FROM events WHERE occurred_at < ?", (log_cutoff,))
            rdns = conn.execute("DELETE FROM rdns_cache WHERE looked_up_at < ?", (rdns_cutoff,))
        return {
            "raw_reports": raw.rowcount,
            "messages": messages.rowcount,
            "events": events.rowcount,
            "rdns_cache": rdns.rowcount,
        }

    # -- status --------------------------------------------------------------

    def counts(self) -> dict[str, Any]:
        conn = self._conn
        by_status = {
            r["status"]: r["n"]
            for r in conn.execute("SELECT status, COUNT(*) AS n FROM messages GROUP BY status")
        }
        last = conn.execute("SELECT MAX(received_at) AS t FROM reports").fetchone()["t"]
        return {
            "reports": conn.execute("SELECT COUNT(*) AS n FROM reports").fetchone()["n"],
            "records": conn.execute("SELECT COUNT(*) AS n FROM records").fetchone()["n"],
            "raw_reports": conn.execute("SELECT COUNT(*) AS n FROM raw_reports").fetchone()["n"],
            "messages": by_status,
            "messages_total": sum(by_status.values()),
            "last_report_received_at": _opt_from_epoch(last),
            "schema_version": self._db.schema_version(),
        }

    # -- analysis queries ----------------------------------------------------

    def records_for_period(
        self, start: datetime, end: datetime, *, domain: str | None = None
    ) -> list[RecordRow]:
        """Records of reports whose ``date_begin`` lies in ``[start, end)``."""
        sql = _RECORD_ROW_SELECT + " WHERE rp.date_begin >= ? AND rp.date_begin < ?"
        params: list[Any] = [to_epoch(start), to_epoch(end)]
        if domain is not None:
            sql += " AND rp.policy_domain = ?"
            params.append(domain)
        sql += " ORDER BY rp.date_begin, rp.id, rc.id"
        return [record_row_from_row(r) for r in self._conn.execute(sql, params)]

    def records_received_between(self, start: datetime, end: datetime) -> list[RecordRow]:
        """Records of reports whose ``received_at`` lies in ``[start, end)``."""
        sql = (
            _RECORD_ROW_SELECT + " WHERE rp.received_at >= ? AND rp.received_at < ?"
            " ORDER BY rp.received_at, rp.id, rc.id"
        )
        return [
            record_row_from_row(r)
            for r in self._conn.execute(sql, (to_epoch(start), to_epoch(end)))
        ]

    def reports_for_period(
        self, start: datetime, end: datetime, *, domain: str | None = None
    ) -> list[ReportRow]:
        """Report metadata for reports whose ``date_begin`` lies in ``[start, end)``."""
        sql = "SELECT * FROM reports WHERE date_begin >= ? AND date_begin < ?"
        params: list[Any] = [to_epoch(start), to_epoch(end)]
        if domain is not None:
            sql += " AND policy_domain = ?"
            params.append(domain)
        sql += " ORDER BY date_begin, id"
        return [report_row_from_row(r) for r in self._conn.execute(sql, params)]

    def policy_history(self, domain: str) -> list[PolicySeen]:
        """Distinct published policies for ``domain``, ordered by when first seen."""
        rows = self._conn.execute(
            "SELECT policy_domain, p, sp, pct, adkim, aspf,"
            " MIN(date_begin) AS first_begin, MAX(date_begin) AS last_begin,"
            " MIN(received_at) AS first_received, MAX(received_at) AS last_received,"
            " COUNT(*) AS n"
            " FROM reports WHERE policy_domain = ?"
            " GROUP BY p, sp, pct, adkim, aspf"
            " ORDER BY first_begin, first_received",
            (domain,),
        ).fetchall()
        return [
            PolicySeen(
                policy=policy_from_row(r),
                first_date_begin=from_epoch(r["first_begin"]),
                last_date_begin=from_epoch(r["last_begin"]),
                first_received_at=from_epoch(r["first_received"]),
                last_received_at=from_epoch(r["last_received"]),
                report_count=r["n"],
            )
            for r in rows
        ]

    def reporter_activity(self, start: datetime, end: datetime) -> list[ReporterActivity]:
        """Per (org, policy domain) activity for reports with ``date_begin`` in ``[start, end)``."""
        rows = self._conn.execute(
            "SELECT org_name, policy_domain, COUNT(*) AS n, MAX(date_end) AS last_end,"
            " MAX(received_at) AS last_received"
            " FROM reports WHERE date_begin >= ? AND date_begin < ?"
            " GROUP BY org_name, policy_domain ORDER BY org_name, policy_domain",
            (to_epoch(start), to_epoch(end)),
        ).fetchall()
        return [
            ReporterActivity(
                org_name=r["org_name"],
                policy_domain=r["policy_domain"],
                report_count=r["n"],
                last_date_end=from_epoch(r["last_end"]),
                last_received_at=from_epoch(r["last_received"]),
            )
            for r in rows
        ]

    def source_first_seen(self, domain: str | None = None) -> dict[tuple[str, str], datetime]:
        """``(policy_domain, source_ip) -> earliest report date_begin``."""
        sql = (
            "SELECT rp.policy_domain, rc.source_ip, MIN(rp.date_begin) AS first_begin"
            " FROM records rc JOIN reports rp ON rp.id = rc.report_id"
        )
        params: list[Any] = []
        if domain is not None:
            sql += " WHERE rp.policy_domain = ?"
            params.append(domain)
        sql += " GROUP BY rp.policy_domain, rc.source_ip"
        return {
            (r["policy_domain"], r["source_ip"]): from_epoch(r["first_begin"])
            for r in self._conn.execute(sql, params)
        }

    def latest_received_by_domain(self) -> dict[str, datetime]:
        """``policy_domain -> latest received_at`` over all stored reports."""
        rows = self._conn.execute(
            "SELECT policy_domain, MAX(received_at) AS last_received FROM reports"
            " GROUP BY policy_domain"
        ).fetchall()
        return {r["policy_domain"]: from_epoch(r["last_received"]) for r in rows}
