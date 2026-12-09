from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from dmarc_parser.models import (
    AggregateReport,
    Alignment,
    AlignResult,
    Disposition,
    DkimAuth,
    DkimResult,
    FetchedMessage,
    OverrideReason,
    PolicyPublished,
    Record,
    SpfAuth,
    SpfResult,
)
from dmarc_parser.storage import Database, Repository

T0 = datetime(2026, 3, 1, 0, 0, tzinfo=UTC)
DAY = timedelta(days=1)


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "data" / "dmarc.sqlite")
    database.migrate()
    yield database
    database.close()


@pytest.fixture
def repo(db: Database) -> Repository:
    return Repository(db)


def _record(ip: str = "192.0.2.1", count: int = 5, **kw: object) -> Record:
    base: dict[str, object] = {
        "source_ip": ip,
        "count": count,
        "disposition": Disposition.NONE,
        "dkim_aligned": AlignResult.PASS,
        "spf_aligned": AlignResult.PASS,
        "header_from": "example.com",
    }
    base.update(kw)
    return Record(**base)  # type: ignore[arg-type]


@pytest.fixture
def make_record() -> Callable[..., Record]:
    return _record


@pytest.fixture
def make_report() -> Callable[..., AggregateReport]:
    def factory(
        *,
        org: str = "google.com",
        report_id: str = "r1",
        domain: str = "example.com",
        begin: datetime = T0,
        records: tuple[Record, ...] | None = None,
        p: Disposition = Disposition.NONE,
        sp: Disposition | None = None,
        pct: int = 100,
        errors: tuple[str, ...] = (),
        org_email: str | None = "noreply@google.com",
    ) -> AggregateReport:
        return AggregateReport(
            org_name=org,
            report_id=report_id,
            date_begin=begin,
            date_end=begin + DAY,
            policy=PolicyPublished(domain=domain, p=p, sp=sp, pct=pct),
            records=(_record(),) if records is None else records,
            org_email=org_email,
            errors=errors,
        )

    return factory


@pytest.fixture
def rich_report() -> AggregateReport:
    return AggregateReport(
        org_name="Ünïcode Org 株式会社 \U0001f4e7",
        report_id="rich-1",
        date_begin=T0,
        date_end=T0 + DAY,
        policy=PolicyPublished(
            domain="example.com",
            p=Disposition.QUARANTINE,
            sp=Disposition.REJECT,
            pct=50,
            adkim=Alignment.STRICT,
            aspf=Alignment.RELAXED,
        ),
        records=(
            Record(
                source_ip="2001:db8::1",
                count=12,
                disposition=Disposition.QUARANTINE,
                dkim_aligned=AlignResult.FAIL,
                spf_aligned=AlignResult.PASS,
                header_from="example.com",
                envelope_from="bounce.example.com",
                envelope_to="rcpt.example.net",
                reasons=(
                    OverrideReason("forwarded", "via list é"),
                    OverrideReason("local_policy"),
                ),
                dkim_auth=(
                    DkimAuth("example.com", DkimResult.PASS, "s1"),
                    DkimAuth("other.org", DkimResult.FAIL),
                    DkimAuth("third.net", DkimResult.TEMPERROR, "kü"),
                ),
                spf_auth=(
                    SpfAuth("bounce.example.com", SpfResult.SOFTFAIL, "mfrom"),
                    SpfAuth("helo.example.com", SpfResult.NONE),
                ),
            ),
            Record(
                source_ip="198.51.100.7",
                count=1,
                disposition=Disposition.NONE,
                dkim_aligned=AlignResult.PASS,
                spf_aligned=AlignResult.FAIL,
                header_from="sub.example.com",
            ),
        ),
        org_email=None,
        errors=("some error", "another ☃"),
    )


@pytest.fixture
def make_message() -> Callable[..., FetchedMessage]:
    def factory(uid: int = 1, **kw: object) -> FetchedMessage:
        base: dict[str, object] = {
            "account": "acc",
            "folder": "INBOX",
            "uidvalidity": 7,
            "uid": uid,
            "size": 1234,
            "message_id": f"<m{uid}@x>",
            "subject": "Report Domain: example.com",
            "from_addr": "noreply@google.com",
            "date": T0,
        }
        base.update(kw)
        return FetchedMessage(**base)  # type: ignore[arg-type]

    return factory
