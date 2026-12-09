"""Plain-text helpers: sanitising untrusted strings, defanging, number formats, layout.

Every string that came from a report or an email is untrusted. It goes through
``sanitize`` (one line, printable, bounded) and, where it may contain host names or
URLs, ``defang`` (``evil[.]example``, ``hxxp://``) so mail clients do not turn it into
a clickable link. Monitored domains are left as they are.
"""

from __future__ import annotations

import re
import textwrap
import unicodedata
from collections.abc import Iterable, Sequence
from datetime import datetime
from zoneinfo import ZoneInfo

WIDTH = 78
ELLIPSIS = "..."
EN_DASH = chr(0x2013)

# Unicode categories removed outright: controls, format characters (bidi overrides,
# zero-width joiners/spaces, BOM, tag characters), surrogates, private use, unassigned,
# and line/paragraph separators.
_DROP = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})

# Characters mail clients and browsers accept as the dot of a host name: the ASCII
# full stop and the ideographic and full/half-width full stops.
_DOTS = ".\u3002\uff0e\uff61"
# A dotted name ending in a label of 2+ characters that starts with a letter
# ("evil.example"). Letters and digits of any script count, so an internationalised
# name is caught as well.
_HOST_RE = re.compile(
    rf"(?<![\w{_DOTS}-])(?:[\w-]{{1,63}}[{_DOTS}])+[^\W\d_][\w-]{{0,61}}[^\W_](?![\w-])"
)
_DOT_RE = re.compile(f"[{_DOTS}]")
_SCHEME_RE = re.compile(r"\b(h)(tt)(ps?)(:)//", re.IGNORECASE)
_OTHER_SCHEME_RE = re.compile(r"\b(ftp|file|mailto|javascript|data)(:)", re.IGNORECASE)


def sanitize(value: object, max_len: int = 200) -> str:
    """Return ``value`` as one line of printable text of at most ``max_len`` characters.

    Removes control characters (CR, LF, NUL, ...), bidi and zero-width characters, and
    other invisible code points; turns every kind of whitespace into a single space.
    """
    text = "" if value is None else str(value)
    text = unicodedata.normalize("NFC", text)
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "\t\n\r\x0b\x0c" or cat.startswith("Z"):
            out.append(" ")
        elif cat in _DROP:
            continue
        else:
            out.append(ch)
    clean = " ".join("".join(out).split())
    if len(clean) > max_len:
        clean = clean[: max(0, max_len - len(ELLIPSIS))].rstrip() + ELLIPSIS
    return clean


def defang(text: str, keep: Iterable[str] = ()) -> str:
    """Make host names and URLs in ``text`` non-clickable, except under ``keep`` domains."""
    keep_list = [k.lower().rstrip(".") for k in keep]

    def host(match: re.Match[str]) -> str:
        name = match.group(0)
        lower = name.lower()
        if any(lower == k or lower.endswith("." + k) for k in keep_list):
            return name
        return _DOT_RE.sub("[.]", name)

    text = _SCHEME_RE.sub(lambda m: "hxx" + m.group(3) + "[:]//", text)
    text = _OTHER_SCHEME_RE.sub(lambda m: m.group(1) + "[:]", text)
    return _HOST_RE.sub(host, text)


class Cleaner:
    """Applies ``sanitize`` + ``defang`` with the monitored domains as the allow-list."""

    def __init__(self, keep: Sequence[str]) -> None:
        self.keep = tuple(keep)

    def __call__(self, value: object, max_len: int = 200) -> str:
        return defang(sanitize(value, max_len), self.keep)


# -- numbers and dates -------------------------------------------------------


def num(n: int) -> str:
    return f"{n:,}"


def pct(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f}%"


def points(new: float | None, old: float | None) -> str:
    if new is None or old is None:
        return "-"
    diff = new - old
    if abs(diff) < 0.05:
        return "same"
    return f"{diff:+.1f} pt"


def day(when: datetime, tz: ZoneInfo, *, year: bool = True) -> str:
    local = when.astimezone(tz)
    return f"{local.day} {local:%b %Y}" if year else f"{local.day} {local:%b}"


def stamp(when: datetime, tz: ZoneInfo) -> str:
    local = when.astimezone(tz)
    return f"{local:%a} {local.day} {local:%b %Y %H:%M} ({tz.key})"


def day_range(start: datetime, end_inclusive: datetime, tz: ZoneInfo) -> str:
    a, b = start.astimezone(tz), end_inclusive.astimezone(tz)
    if (a.year, a.month) == (b.year, b.month):
        return f"{a.day}{EN_DASH}{b.day} {b:%b}"
    return f"{a.day} {a:%b}{EN_DASH}{b.day} {b:%b}"


# -- layout ------------------------------------------------------------------


def wrap(text: str, indent: str = "  ", subsequent: str | None = None) -> list[str]:
    """Wrap one paragraph to ``WIDTH``; long tokens (host names) are never split."""
    return textwrap.wrap(
        text,
        width=WIDTH,
        initial_indent=indent,
        subsequent_indent=indent if subsequent is None else subsequent,
        break_long_words=False,
        break_on_hyphens=False,
    ) or [indent.rstrip()]


def fit(text: str, width: int) -> str:
    return text if len(text) <= width else text[: max(0, width - len(ELLIPSIS))] + ELLIPSIS


def table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    *,
    right: Sequence[bool],
    indent: str = "  ",
    max_first: int = 30,
) -> list[str]:
    """Simple aligned table. Column 0 is truncated to ``max_first`` characters."""
    rows = [[fit(r[0], max_first), *r[1:]] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]

    def line(cells: Sequence[str]) -> str:
        parts = [
            c.rjust(w) if right[i] else c.ljust(w)
            for i, (c, w) in enumerate(zip(cells, widths, strict=True))
        ]
        return (indent + "  ".join(parts)).rstrip()

    return [line(headers), *(line(r) for r in rows)]


def heading(title: str) -> list[str]:
    return [title, "-" * min(len(title), WIDTH)]
