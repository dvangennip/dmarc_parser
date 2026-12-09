"""Shared data types. This module does no I/O and imports no sibling domain."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

# --------------------------------------------------------------------------
# DMARC aggregate report (RFC 7489 appendix C)
# --------------------------------------------------------------------------


class Disposition(StrEnum):
    NONE = "none"
    QUARANTINE = "quarantine"
    REJECT = "reject"


class AlignResult(StrEnum):
    """DMARC-aligned result from <policy_evaluated>."""

    PASS = "pass"  # noqa: S105
    FAIL = "fail"


class Alignment(StrEnum):
    RELAXED = "r"
    STRICT = "s"


class DkimResult(StrEnum):
    NONE = "none"
    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    POLICY = "policy"
    NEUTRAL = "neutral"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"


class SpfResult(StrEnum):
    NONE = "none"
    NEUTRAL = "neutral"
    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    SOFTFAIL = "softfail"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"


@dataclass(frozen=True, slots=True)
class PolicyPublished:
    domain: str
    p: Disposition
    sp: Disposition | None = None
    pct: int = 100
    adkim: Alignment = Alignment.RELAXED
    aspf: Alignment = Alignment.RELAXED


@dataclass(frozen=True, slots=True)
class DkimAuth:
    domain: str
    result: DkimResult
    selector: str | None = None


@dataclass(frozen=True, slots=True)
class SpfAuth:
    domain: str
    result: SpfResult
    scope: str | None = None  # "mfrom" or "helo"


@dataclass(frozen=True, slots=True)
class OverrideReason:
    type: str
    comment: str | None = None


@dataclass(frozen=True, slots=True)
class Record:
    source_ip: str  # canonical text form from ipaddress
    count: int
    disposition: Disposition
    dkim_aligned: AlignResult
    spf_aligned: AlignResult
    header_from: str
    envelope_from: str | None = None
    envelope_to: str | None = None
    reasons: tuple[OverrideReason, ...] = ()
    dkim_auth: tuple[DkimAuth, ...] = ()
    spf_auth: tuple[SpfAuth, ...] = ()

    @property
    def dmarc_pass(self) -> bool:
        return self.dkim_aligned is AlignResult.PASS or self.spf_aligned is AlignResult.PASS


@dataclass(frozen=True, slots=True)
class AggregateReport:
    org_name: str
    report_id: str
    date_begin: datetime  # timezone-aware, UTC
    date_end: datetime  # timezone-aware, UTC
    policy: PolicyPublished
    records: tuple[Record, ...]
    org_email: str | None = None
    errors: tuple[str, ...] = ()  # errors declared by the reporter

    @property
    def message_count(self) -> int:
        return sum(r.count for r in self.records)


@dataclass(frozen=True, slots=True)
class ParsedAttachment:
    report: AggregateReport
    xml: bytes  # decompressed XML document exactly as received


# --------------------------------------------------------------------------
# Mail
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Attachment:
    filename: str  # sanitised, informational only; never used as a path
    content_type: str  # lower-cased
    data: bytes


@dataclass(frozen=True, slots=True)
class MailboxCursor:
    uidvalidity: int
    last_uid: int


@dataclass(frozen=True, slots=True)
class FetchedMessage:
    account: str
    folder: str
    uidvalidity: int
    uid: int
    size: int
    message_id: str | None = None
    subject: str = ""  # sanitised, truncated
    from_addr: str = ""  # sanitised, truncated
    date: datetime | None = None
    attachments: tuple[Attachment, ...] = ()
    oversized: bool = False  # skipped without download because it exceeded limits
    malformed: bool = False  # could not be parsed as a MIME message
    # The server refused or garbled the download. Unlike ``malformed`` this may be
    # temporary, so the message is retried before it is given up on.
    fetch_failed: bool = False
    # Recognised but unsupported report kind: "tlsrpt" or "forensic". None otherwise.
    skipped_kind: str | None = None


# --------------------------------------------------------------------------
# Ingestion bookkeeping
# --------------------------------------------------------------------------


class IngestStatus(StrEnum):
    STORED = "stored"  # at least one new report stored
    DUPLICATE = "duplicate"  # report(s) already known
    NOT_DMARC = "not_dmarc"  # no report-shaped attachment
    REJECTED = "rejected"  # attachment unsafe or invalid
    FOREIGN_DOMAIN = "foreign_domain"  # valid report for a domain we do not monitor
    OVERSIZED = "oversized"
    SKIPPED_KIND = "skipped_kind"  # TLS-RPT or forensic report; counted, not parsed
    ERROR = "error"  # unexpected failure while processing


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str  # stable rule identifier, e.g. "known_sender_failing"
    severity: Severity
    title: str
    detail: str
    key: str  # stable dedup key; the same ongoing issue yields the same key
    domain: str | None = None
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Digest:
    subject: str
    body: str  # plain text
    # Keys of the findings actually listed in the body. A long digest is capped, and only
    # these may be marked as notified; the rest stay pending for the next digest.
    finding_keys: tuple[str, ...] = ()


# --------------------------------------------------------------------------
# Storage query rows (returned by the repository, consumed by analysis and reporting)
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Event:
    id: int
    occurred_at: datetime
    kind: str
    severity: Severity
    message: str
    account: str | None = None
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RecordRow:
    """A record flattened together with the context of its report."""

    report_row_id: int
    org_name: str
    policy_domain: str
    date_begin: datetime
    date_end: datetime
    received_at: datetime
    source_ip: str
    count: int
    disposition: Disposition
    dkim_aligned: AlignResult
    spf_aligned: AlignResult
    header_from: str
    envelope_from: str | None = None
    envelope_to: str | None = None
    reasons: tuple[OverrideReason, ...] = ()
    dkim_auth: tuple[DkimAuth, ...] = ()
    spf_auth: tuple[SpfAuth, ...] = ()

    @property
    def dmarc_pass(self) -> bool:
        return self.dkim_aligned is AlignResult.PASS or self.spf_aligned is AlignResult.PASS


@dataclass(frozen=True, slots=True)
class ReportRow:
    """Report-level metadata (no records)."""

    row_id: int
    org_name: str
    org_email: str | None
    report_id: str
    date_begin: datetime
    date_end: datetime
    received_at: datetime
    policy: PolicyPublished
    errors: tuple[str, ...]
    message_count: int  # sum of record counts
    record_count: int
    raw_sha256: str
    message_row_id: int | None

    @property
    def policy_domain(self) -> str:
        return self.policy.domain


@dataclass(frozen=True, slots=True)
class PolicySeen:
    """One distinct published policy for a domain and when it was observed."""

    policy: PolicyPublished
    first_date_begin: datetime
    last_date_begin: datetime
    first_received_at: datetime
    last_received_at: datetime
    report_count: int


@dataclass(frozen=True, slots=True)
class ReporterActivity:
    org_name: str
    policy_domain: str
    report_count: int
    last_date_end: datetime
    last_received_at: datetime


# --------------------------------------------------------------------------
# Weekly statistics (produced by analysis, rendered by reporting)
# --------------------------------------------------------------------------


def _rate(part: int, whole: int) -> float | None:
    return None if whole <= 0 else 100.0 * part / whole


class SourceCategory(StrEnum):
    KNOWN = "known"  # matches a configured sender
    FORWARDER = "forwarder"  # legitimate mail relayed by someone else (DKIM survives, SPF fails)
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class PeriodFigures:
    """Volume and authentication figures for one domain (or all) over one period."""

    messages: int = 0
    dmarc_pass: int = 0
    dkim_aligned: int = 0
    spf_aligned: int = 0
    dispositions: dict[str, int] = field(default_factory=dict)  # Disposition value -> messages
    reports: int = 0
    reporters: int = 0  # distinct org names

    @property
    def pass_rate(self) -> float | None:
        """Percentage passing DMARC, or None without messages."""
        return _rate(self.dmarc_pass, self.messages)

    @property
    def dkim_rate(self) -> float | None:
        return _rate(self.dkim_aligned, self.messages)

    @property
    def spf_rate(self) -> float | None:
        return _rate(self.spf_aligned, self.messages)


@dataclass(frozen=True, slots=True)
class SourceSummary:
    """One line of the "top sources" table: a known sender, forwarders, or one unknown IP."""

    category: SourceCategory
    label: str  # sender name (trusted), "Forwarded mail", or rDNS/IP (untrusted)
    messages: int
    dmarc_pass: int
    ip_count: int
    ip: str | None = None  # set for unknown sources
    rdns: str | None = None  # untrusted
    rdns_confirmed: bool = False

    @property
    def pass_rate(self) -> float | None:
        return _rate(self.dmarc_pass, self.messages)


@dataclass(frozen=True, slots=True)
class UnknownSource:
    """An unclassified source IP whose mail failed DMARC."""

    ip: str
    messages: int
    failed: int
    failure: str  # plain-English summary of what failed
    header_from: tuple[str, ...]  # untrusted
    rdns: str | None = None  # untrusted
    rdns_confirmed: bool = False


@dataclass(frozen=True, slots=True)
class SenderIssue:
    """A configured sender whose mail fails DMARC, with a diagnosis."""

    sender: str
    domain: str
    messages: int
    failed: int
    mechanism: str  # short label for action lists, e.g. "DKIM signing"
    problems: tuple[str, ...]  # what was seen (may contain untrusted domains/selectors)
    fix: str  # what to do


class ReadinessVerdict(StrEnum):
    READY = "ready"  # can move one step stricter
    NOT_READY = "not_ready"
    ENFORCED = "enforced"  # already p=reject at pct=100
    NO_DATA = "no_data"


@dataclass(frozen=True, slots=True)
class Readiness:
    verdict: ReadinessVerdict
    advice: str  # one or two sentences
    next_step: str | None = None  # e.g. "p=quarantine" or "pct=100"
    legit_pass_rate: float | None = None
    legit_messages: int = 0
    days_of_data: int = 0
    blockers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DomainStats:
    domain: str
    current: PeriodFigures
    previous: PeriodFigures
    policy: PolicyPublished | None
    readiness: Readiness
    top_sources: tuple[SourceSummary, ...] = ()
    unknown_failing: tuple[UnknownSource, ...] = ()
    unknown_failing_total: int = 0  # all unknown failing sources, including unlisted ones
    sender_issues: tuple[SenderIssue, ...] = ()


@dataclass(frozen=True, slots=True)
class WeeklyStats:
    start: datetime  # inclusive, UTC
    end: datetime  # exclusive, UTC
    domains: tuple[DomainStats, ...]
    total: PeriodFigures
    previous_total: PeriodFigures
    actions: tuple[str, ...]  # prioritised; may contain untrusted hostnames
