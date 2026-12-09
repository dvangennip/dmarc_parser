"""Due-time calculation for digests. Pure functions; no clock, no I/O.

Digests are tied to *slots*: the scheduled local wall-clock moments. The
service remembers the last slot it handled, so a restart never sends twice and
a slot missed during downtime is caught up once.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo


def _require_aware(moment: datetime) -> None:
    if moment.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")


def latest_daily_slot(now: datetime, at: time, tz: ZoneInfo) -> datetime:
    """The most recent daily slot at or before ``now``, as UTC."""
    _require_aware(now)
    local = now.astimezone(tz)
    slot = datetime.combine(local.date(), at, tzinfo=tz)
    if slot > local:
        slot = datetime.combine(local.date() - timedelta(days=1), at, tzinfo=tz)
    return slot.astimezone(UTC)


def latest_weekly_slot(now: datetime, weekday: int, at: time, tz: ZoneInfo) -> datetime:
    """The most recent weekly slot (Monday = 0) at or before ``now``, as UTC."""
    _require_aware(now)
    if not 0 <= weekday <= 6:
        raise ValueError("weekday must be 0..6")
    local = now.astimezone(tz)
    day = local.date() - timedelta(days=(local.weekday() - weekday) % 7)
    slot = datetime.combine(day, at, tzinfo=tz)
    if slot > local:
        slot = datetime.combine(day - timedelta(days=7), at, tzinfo=tz)
    return slot.astimezone(UTC)


def next_daily_slot(now: datetime, at: time, tz: ZoneInfo) -> datetime:
    """The first daily slot strictly after ``now``, as UTC."""
    _require_aware(now)
    local = now.astimezone(tz)
    slot = datetime.combine(local.date(), at, tzinfo=tz)
    if slot <= local:
        slot = datetime.combine(local.date() + timedelta(days=1), at, tzinfo=tz)
    return slot.astimezone(UTC)


def next_weekly_slot(now: datetime, weekday: int, at: time, tz: ZoneInfo) -> datetime:
    """The first weekly slot strictly after ``now``, as UTC."""
    _require_aware(now)
    if not 0 <= weekday <= 6:
        raise ValueError("weekday must be 0..6")
    local = now.astimezone(tz)
    day = local.date() + timedelta(days=(weekday - local.weekday()) % 7)
    slot = datetime.combine(day, at, tzinfo=tz)
    if slot <= local:
        slot = datetime.combine(day + timedelta(days=7), at, tzinfo=tz)
    return slot.astimezone(UTC)


def backoff_seconds(failures: int, base: int, cap: int) -> int:
    """Exponential backoff: ``base`` after the first failure, doubling up to ``cap``."""
    if failures <= 0:
        return 0
    return int(min(cap, base * 2 ** min(failures - 1, 20)))
