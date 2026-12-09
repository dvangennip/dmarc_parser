"""Shared fixtures for analysis and reporting tests: config, records and a seeded store."""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from dmarc_parser.analysis import Analyzer
from dmarc_parser.config import (
    Config,
    DigestConfig,
    EnrichmentConfig,
    SenderConfig,
    SmtpConfig,
    Thresholds,
)
from dmarc_parser.models import (
    AggregateReport,
    Alignment,
    AlignResult,
    Disposition,
    DkimAuth,
    DkimResult,
    OverrideReason,
    PolicyPublished,
    Record,
    RecordRow,
    SpfAuth,
    SpfResult,
)
from dmarc_parser.storage import Database, Repository

NOW = datetime(2026, 12, 8, 6, 0, tzinfo=UTC)  # a Tuesday, 17:00 in Sydney
MIDNIGHT = datetime(2026, 12, 8, tzinfo=UTC)
DAY = timedelta(days=1)

GOOGLE_IP = "209.85.220.41"
GOOGLE_HOST = "mail-sor-f41.google.com"
MAILCHIMP_IP = "198.2.128.5"
FORWARDER_IP = "192.0.2.50"

GOOGLE = SenderConfig(
    name="Google Workspace",
    rdns_suffixes=("google.com",),
)
MAILCHIMP = SenderConfig(
    name="Mailchimp", dkim_domains=("mcsv.net",), envelope_domains=("mcsv.net",)
)
OFFICE = SenderConfig(name="Office printer", ip_ranges=(ipaddress.ip_network("203.0.113.128/25"),))


def make_config(
    *,
    domains: Sequence[str] = ("example.com",),
    senders: Sequence[SenderConfig] = (GOOGLE, MAILCHIMP, OFFICE),
    thresholds: Thresholds | None = None,
    enrichment: EnrichmentConfig | None = None,
    tz: str = "Australia/Sydney",
) -> Config:
    return Config(
        domains=tuple(domains),
        accounts=(),
        smtp=SmtpConfig(host="smtp.example.com", from_addr="dmarc@example.com"),
        digest=DigestConfig(recipients=("owner@example.com",)),
        timezone=ZoneInfo(tz),
        senders=tuple(senders),
        thresholds=thresholds or Thresholds(),
        enrichment=enrichment or EnrichmentConfig(),
    )


def rec(
    ip: str,
    count: int,
    *,
    dkim: str = "pass",  # aligned result
    spf: str = "pass",  # aligned result
    header_from: str = "example.com",
    dkim_auth: Iterable[tuple[str, str, str | None]] | None = None,
    spf_auth: Iterable[tuple[str, str]] | None = None,
    disposition: Disposition = Disposition.NONE,
    reasons: Sequence[str] = (),
    envelope_from: str | None = None,
) -> Record:
    if dkim_auth is None:
        dkim_auth = [(header_from, "pass", "s1")] if dkim == "pass" else []
    if spf_auth is None:
        spf_auth = [(header_from, "pass" if spf == "pass" else "fail")]
    return Record(
        source_ip=ip,
        count=count,
        disposition=disposition,
        dkim_aligned=AlignResult(dkim),
        spf_aligned=AlignResult(spf),
        header_from=header_from,
        envelope_from=envelope_from,
        reasons=tuple(OverrideReason(r) for r in reasons),
        dkim_auth=tuple(DkimAuth(d, DkimResult(r), s) for d, r, s in dkim_auth),
        spf_auth=tuple(SpfAuth(d, SpfResult(r), "mfrom") for d, r in spf_auth),
    )


def google(count: int = 30, **kw: Any) -> Record:
    return rec(GOOGLE_IP, count, **kw)


def mailchimp(count: int = 10, **kw: Any) -> Record:
    kw.setdefault("spf", "fail")
    kw.setdefault("spf_auth", [("mcsv.net", "pass")])
    kw.setdefault("dkim_auth", [("example.com", "pass", "k1"), ("mcsv.net", "pass", "k1")])
    return rec(MAILCHIMP_IP, count, **kw)


def forwarded(count: int = 5, **kw: Any) -> Record:
    kw.setdefault("spf", "fail")
    kw.setdefault("spf_auth", [("lists.example.org", "fail")])
    return rec(FORWARDER_IP, count, **kw)


def normal_day() -> list[Record]:
    return [google(), mailchimp(), forwarded()]


@dataclass
class Seeder:
    repo: Repository
    counter: int = 0
    policy: dict[str, Any] = field(default_factory=dict)

    def report(
        self,
        records: Sequence[Record],
        *,
        day: int = 1,
        org: str = "google.com",
        domain: str = "example.com",
        received: datetime | None = None,
        begin: datetime | None = None,
        **policy: Any,
    ) -> int | None:
        """Store a one-day report for ``day`` days before MIDNIGHT (day 1 = yesterday)."""
        self.counter += 1
        begin = begin or MIDNIGHT - day * DAY
        end = begin + DAY
        settings = {**self.policy, **policy}
        report = AggregateReport(
            org_name=org,
            report_id=f"r{self.counter}",
            date_begin=begin,
            date_end=end,
            policy=PolicyPublished(
                domain=domain,
                p=settings.get("p", Disposition.NONE),
                sp=settings.get("sp"),
                pct=settings.get("pct", 100),
                adkim=settings.get("adkim", Alignment.RELAXED),
                aspf=settings.get("aspf", Alignment.RELAXED),
            ),
            records=tuple(records),
            org_email=f"noreply@{org}",
        )
        digest = hashlib.sha256(report.report_id.encode()).hexdigest()
        return self.repo.store_report(
            report,
            raw_xml=None,
            raw_sha256=digest,
            message_row_id=None,
            now=received or end + timedelta(hours=3),
        )

    def days(
        self,
        first: int,
        last: int,
        records: Sequence[Record] | None = None,
        *,
        orgs: Sequence[str] = ("google.com", "Yahoo"),
        domain: str = "example.com",
        **policy: Any,
    ) -> None:
        """One report per org per day for days ``first..last`` (inclusive)."""
        for d in range(first, last + 1):
            for i, org in enumerate(orgs):
                recs = normal_day() if records is None else list(records)
                if i:  # second reporter sees a smaller share
                    recs = [Record(**{**_fields(r), "count": max(1, r.count // 3)}) for r in recs]
                self.report(recs, day=d, org=org, domain=domain, **policy)


def _fields(r: Record) -> dict[str, Any]:
    return {f: getattr(r, f) for f in Record.__dataclass_fields__}


def baseline(seeder: Seeder, **policy: Any) -> None:
    """Normal traffic for days 3..16 (received before the 48 h recent window)."""
    seeder.days(3, 16, **policy)


class FakeDns:
    """PTR and forward lookups from dicts; records every call."""

    def __init__(
        self,
        ptr: dict[str, str | None] | None = None,
        forward: dict[str, list[str]] | None = None,
    ) -> None:
        self.ptr = ptr if ptr is not None else {GOOGLE_IP: GOOGLE_HOST}
        self.fwd = forward if forward is not None else {GOOGLE_HOST: [GOOGLE_IP]}
        self.ptr_calls: list[str] = []
        self.fwd_calls: list[str] = []

    def resolve(self, ip: str) -> str | None:
        self.ptr_calls.append(ip)
        return self.ptr.get(ip)

    def forward(self, host: str) -> list[str]:
        self.fwd_calls.append(host)
        return self.fwd.get(host, [])


def analyzer(config: Config, repo: Repository, dns: FakeDns | None = None) -> Analyzer:
    dns = dns or FakeDns()
    return Analyzer(config, repo, resolver=dns.resolve, forward_resolver=dns.forward)


def open_db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "dmarc.sqlite")
    db.migrate()
    return db


def row(record: Record, *, domain: str = "example.com", org: str = "google.com") -> RecordRow:
    """A RecordRow for pure-function tests (no database)."""
    return RecordRow(
        report_row_id=1,
        org_name=org,
        policy_domain=domain,
        date_begin=MIDNIGHT - DAY,
        date_end=MIDNIGHT,
        received_at=MIDNIGHT,
        **_fields(record),
    )
