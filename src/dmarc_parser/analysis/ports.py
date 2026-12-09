"""The storage queries analysis needs. ``storage.Repository`` satisfies this structurally."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Protocol

from dmarc_parser.models import PolicySeen, RecordRow, ReporterActivity, ReportRow


class ReportStore(Protocol):
    def records_for_period(
        self, start: datetime, end: datetime, *, domain: str | None = None
    ) -> list[RecordRow]: ...

    def records_received_between(self, start: datetime, end: datetime) -> list[RecordRow]: ...

    def reports_for_period(
        self, start: datetime, end: datetime, *, domain: str | None = None
    ) -> list[ReportRow]: ...

    def policy_history(self, domain: str) -> list[PolicySeen]: ...

    def reporter_activity(self, start: datetime, end: datetime) -> list[ReporterActivity]: ...

    def latest_received_by_domain(self) -> dict[str, datetime]: ...

    def get_rdns(self, ip: str, now: datetime, max_age: timedelta) -> tuple[bool, str | None]: ...

    def set_rdns(self, ip: str, hostname: str | None, now: datetime) -> None: ...
