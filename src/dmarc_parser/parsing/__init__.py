"""Turn one untrusted attachment into a validated DMARC aggregate report.

Everything here works purely in memory and treats its input as hostile. The
only exception that leaves this package is ``ReportRejected``.
"""

from __future__ import annotations

from dmarc_parser.config import Limits
from dmarc_parser.models import ParsedAttachment
from dmarc_parser.parsing.decompress import decompress
from dmarc_parser.parsing.errors import RejectCode, ReportRejected
from dmarc_parser.parsing.xmlreport import parse_xml

__all__ = ["RejectCode", "ReportRejected", "decompress", "parse_attachment", "parse_xml"]


def parse_attachment(
    data: bytes, *, filename: str, content_type: str, limits: Limits
) -> ParsedAttachment:
    """Decompress, parse and validate one report attachment.

    ``filename`` and ``content_type`` are untrusted hints and do not influence
    how the content is interpreted: the format is decided by sniffing bytes.
    Raises ``ReportRejected`` (with a message safe to log and email) for any
    unsafe or invalid input, and never anything else.
    """
    del filename, content_type  # hints only; never trusted
    try:
        xml = decompress(data, limits)
    except ReportRejected:
        raise
    except Exception as exc:  # pragma: no cover - decompress already wraps its errors
        raise ReportRejected(
            RejectCode.BAD_ARCHIVE, f"attachment could not be processed ({type(exc).__name__})"
        ) from None
    report = parse_xml(xml, limits)
    return ParsedAttachment(report=report, xml=xml)
