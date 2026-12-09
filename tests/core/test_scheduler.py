from datetime import UTC, datetime, time
from zoneinfo import ZoneInfo

import pytest

from dmarc_parser.scheduler import (
    backoff_seconds,
    latest_daily_slot,
    latest_weekly_slot,
    next_daily_slot,
    next_weekly_slot,
)

SYD = ZoneInfo("Australia/Sydney")


def utc(*a):
    return datetime(*a, tzinfo=UTC)


def test_daily_slots_in_local_time():
    # 2026-12-08 07:00 AEDT (UTC+11) == 2026-12-07 20:00 UTC
    slot = utc(2026, 12, 7, 20, 0)
    assert latest_daily_slot(utc(2026, 12, 7, 20, 0), time(7), SYD) == slot
    assert latest_daily_slot(utc(2026, 12, 7, 19, 59), time(7), SYD) == utc(2026, 12, 6, 20, 0)
    assert next_daily_slot(utc(2026, 12, 7, 19, 59), time(7), SYD) == slot
    assert next_daily_slot(slot, time(7), SYD) == utc(2026, 12, 8, 20, 0)


def test_weekly_slots():
    # Monday 2026-12-07 07:30 AEDT == Sunday 2026-12-06 20:30 UTC
    slot = utc(2026, 12, 6, 20, 30)
    assert latest_weekly_slot(utc(2026, 12, 8, 0, 0), 0, time(7, 30), SYD) == slot
    assert latest_weekly_slot(slot, 0, time(7, 30), SYD) == slot
    assert latest_weekly_slot(utc(2026, 12, 6, 20, 29), 0, time(7, 30), SYD) == utc(
        2026, 11, 29, 20, 30
    )
    assert next_weekly_slot(slot, 0, time(7, 30), SYD) == utc(2026, 12, 13, 20, 30)
    assert next_weekly_slot(utc(2026, 12, 6, 20, 29), 0, time(7, 30), SYD) == slot


def test_slots_across_dst_change_stay_at_local_wall_time():
    # Sydney leaves DST on 2026-04-05: 07:00 moves from UTC+11 to UTC+10.
    before = latest_daily_slot(utc(2026, 4, 4, 0, 0), time(7), SYD)
    after = latest_daily_slot(utc(2026, 4, 6, 0, 0), time(7), SYD)
    assert before.astimezone(SYD).hour == 7 and after.astimezone(SYD).hour == 7
    assert before == utc(2026, 4, 3, 20, 0)
    assert after == utc(2026, 4, 5, 21, 0)


def test_naive_and_bad_weekday_rejected():
    with pytest.raises(ValueError):
        latest_daily_slot(datetime(2026, 1, 1), time(7), SYD)
    with pytest.raises(ValueError):
        latest_weekly_slot(utc(2026, 1, 1), 7, time(7), SYD)
    with pytest.raises(ValueError):
        next_weekly_slot(utc(2026, 1, 1), -1, time(7), SYD)


def test_backoff():
    assert backoff_seconds(0, 60, 3600) == 0
    assert [backoff_seconds(n, 60, 3600) for n in (1, 2, 3, 7, 50)] == [60, 120, 240, 3600, 3600]
