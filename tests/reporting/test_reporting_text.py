from __future__ import annotations

from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from dmarc_parser.reporting import defang, sanitize
from dmarc_parser.reporting.text import day_range, num, pct, points, table, wrap

HOSTILE = [
    "line1\r\nBcc: victim@example.net",
    "nul\x00byte",
    "bidi \u202egnp.exe\u202c",
    "zero\u200bwidth\u200d\ufeff",
    "sep\u2028arator\u2029x",
    "tag\U000e0041chars",
    "esc\x1b[31mred",
    "tabs\tand\x0bvt\x0cff",
    "\x85next-line",
]


@pytest.mark.parametrize("value", HOSTILE)
def test_sanitize_removes_invisible_and_control_characters(value: str) -> None:
    out = sanitize(value)
    assert out == out.strip()
    assert all(c.isprintable() for c in out)
    assert not any(c in out for c in "\r\n\x00\u202e\u200b\ufeff\u2028\U000e0041\x1b\x85")


def test_sanitize_collapses_whitespace_and_truncates() -> None:
    assert sanitize("  a \n\n  b\t c  ") == "a b c"
    assert sanitize("x" * 300, 20) == "x" * 17 + "..."
    assert len(sanitize("y" * 1000)) == 200
    assert sanitize(None) == ""
    assert sanitize(42) == "42"
    org = "Ünïcode \u682a\u5f0f\u4f1a\u793e \U0001f4e7"
    assert sanitize(org) == org


def test_defang() -> None:
    text = "go to https://evil.example/login or http://x.y, mail bad@evil.example"
    out = defang(text)
    assert "https://" not in out and "http://" not in out
    assert "hxxps[:]//evil[.]example/login" in out
    assert "bad@evil[.]example" in out
    assert defang("javascript:alert(1)") == "javascript[:]alert(1)"


def test_defang_keeps_monitored_domains() -> None:
    keep = ["example.com"]
    assert (
        defang("example.com and _dmarc.example.com", keep) == "example.com and _dmarc.example.com"
    )
    assert defang("badexample.com", keep) == "badexample[.]com"
    assert defang("example.com.evil.net", keep) == "example[.]com[.]evil[.]net"


def test_defang_leaves_numbers_and_prose_alone() -> None:
    text = "99.2% of 1,240 messages (e.g. from 203.0.113.9); p=none. Done."
    assert defang(text) == text


def test_number_formats() -> None:
    assert num(1234567) == "1,234,567"
    assert pct(99.24) == "99.2%"
    assert pct(None) == "-"
    assert points(99.0, 98.5) == "+0.5 pt"
    assert points(98.0, 98.0) == "same"
    assert points(None, 1.0) == "-"


def test_day_range_in_timezone() -> None:
    tz = ZoneInfo("Australia/Sydney")
    a = datetime(2026, 11, 30, 20, tzinfo=UTC)  # 1 Dec 07:00 in Sydney
    b = datetime(2026, 12, 6, 20, tzinfo=UTC)
    assert day_range(a, b, tz) == "1\u20137 Dec"
    assert day_range(datetime(2026, 11, 28, 1, tzinfo=UTC), b, tz) == "28 Nov\u20137 Dec"


def test_wrap_never_splits_long_tokens() -> None:
    token = "a" * 100
    lines = wrap(f"see {token} here")
    assert token in "\n".join(lines)
    assert all(len(line) <= 78 or token in line for line in lines)


def test_table_alignment_and_truncation() -> None:
    lines = table(["Name", "N"], [["short", "1"], ["x" * 50, "1,000"]], right=[False, True])
    assert lines[1].endswith("    1") and lines[2].endswith("1,000")
    assert len({len(line) for line in lines}) == 1
    assert "..." in lines[2]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("b\u00fccher.de", "b\u00fccher[.]de"),
        (
            "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444",
            "\u043f\u0440\u0438\u043c\u0435\u0440[.]\u0440\u0444",
        ),
        ("mail.b\u00fccher.example", "mail[.]b\u00fccher[.]example"),
        ("evil\u3002example", "evil[.]example"),
        ("evil\uff0eexample\uff61com", "evil[.]example[.]com"),
    ],
)
def test_defang_covers_internationalised_names(text: str, expected: str) -> None:
    assert defang(text) == expected
    assert defang(f"see {text} now") == f"see {expected} now"


def test_defang_keeps_monitored_international_domain() -> None:
    assert defang("b\u00fccher.de", ["b\u00fccher.de"]) == "b\u00fccher.de"
