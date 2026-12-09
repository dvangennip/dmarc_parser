"""Daily and weekly digest composition (plain text)."""

from dmarc_parser.reporting.daily import build_daily
from dmarc_parser.reporting.text import defang, sanitize
from dmarc_parser.reporting.weekly import build_weekly

__all__ = ["build_daily", "build_weekly", "defang", "sanitize"]
