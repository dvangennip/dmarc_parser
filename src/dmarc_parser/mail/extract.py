"""MIME parsing: pick report-shaped attachments out of an untrusted message.

Everything here treats the message as hostile. Only the parts that look like a
DMARC aggregate report (zip, gzip or XML) are decoded; text and HTML bodies are
never decoded, rendered or followed. The walk over MIME parts is bounded in
count and depth, and part sizes are checked before decoding.
"""

from __future__ import annotations

import logging
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from email import errors as email_errors
from email.header import decode_header
from email.message import Message
from email.parser import BytesParser
from email.policy import compat32
from email.utils import parseaddr, parsedate_to_datetime

from dmarc_parser.config import Limits
from dmarc_parser.models import Attachment

log = logging.getLogger(__name__)

# Bounds on the MIME walk, so that a "MIME bomb" (thousands of parts, deep
# nesting) costs little more than parsing the bytes once.
MAX_PARTS = 100
MAX_DEPTH = 10
_MAX_HEADER_BYTES = 256 * 1024

REPORT_CONTENT_TYPES = frozenset(
    {
        "application/zip",
        "application/x-zip-compressed",
        "application/gzip",
        "application/x-gzip",
        "text/xml",
        "application/xml",
    }
)
REPORT_EXTENSIONS = (".xml", ".xml.gz", ".gz", ".zip")
TLSRPT_CONTENT_TYPES = frozenset({"application/tlsrpt+gzip", "application/tlsrpt+json"})

_STRUCTURAL_DEFECTS = (
    email_errors.NoBoundaryInMultipartDefect,
    email_errors.StartBoundaryNotFoundDefect,
    email_errors.MultipartInvariantViolationDefect,
)


@dataclass(frozen=True, slots=True)
class ExtractedMessage:
    message_id: str | None
    subject: str
    from_addr: str
    date: datetime | None
    attachments: tuple[Attachment, ...]
    # True when the bytes could not be parsed as a sane MIME message, or the
    # walk hit the part-count or depth cap (attachments found before that are kept).
    malformed: bool
    # "tlsrpt" or "forensic" for recognised but unsupported report kinds, else None.
    skipped_kind: str | None


# --------------------------------------------------------------------------
# Text sanitising
# --------------------------------------------------------------------------


def sanitize_text(value: str, max_length: int) -> str:
    """Make untrusted text safe to log, store and put in a header.

    Control characters, CR, LF, NUL and line/paragraph separators become spaces;
    format characters (including bidi overrides and zero-width characters),
    surrogates, private-use and unassigned code points are dropped; whitespace is
    collapsed; the result is truncated to ``max_length`` characters.
    """
    if max_length <= 0:
        return ""
    # Bound the work on hostile, very long values before the per-character pass.
    value = value[: max_length * 4 + 1024]
    out: list[str] = []
    for ch in value:
        category = unicodedata.category(ch)
        if category in ("Cc", "Zl", "Zp"):
            out.append(" ")
        elif category[0] == "C":
            continue
        else:
            out.append(ch)
    return " ".join("".join(out).split())[:max_length]


def _bytes_to_text(data: bytes, charset: str | None) -> str:
    if charset and charset.lower() not in ("unknown-8bit", "x-unknown"):
        try:
            return data.decode(charset, "replace")
        except LookupError, ValueError, TypeError:
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def decode_header_text(value: object) -> str:
    """Decode an RFC 2047 header value into text without ever raising."""
    try:
        text = str(value)
    except Exception:
        return ""
    text = text[:65536]
    if "=?" not in text:
        return text
    try:
        chunks = decode_header(text)
    except Exception:
        return text
    out: list[str] = []
    for chunk, charset in chunks:
        if isinstance(chunk, str):
            out.append(chunk)
        elif charset is None:
            out.append(chunk.decode("ascii", "replace"))
        else:
            out.append(_bytes_to_text(chunk, charset))
    return "".join(out)


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------


def extract_message(raw: bytes, limits: Limits) -> ExtractedMessage:
    """Parse ``raw`` and return its headers and report-shaped attachments.

    Never raises for any input.
    """
    try:
        return _extract(bytes(raw), limits)
    except Exception as exc:
        log.debug("MIME parse failed: %s", type(exc).__name__)
    # The body defeated the parser (e.g. nesting deep enough for RecursionError):
    # keep what the headers say, report the message as malformed, extract nothing.
    try:
        head = bytes(raw[:_MAX_HEADER_BYTES])
        root = BytesParser(policy=compat32).parsebytes(head, headersonly=True)
        message_id, subject, from_addr, date = _headers(root, limits)
    except Exception:
        message_id, subject, from_addr, date = None, "", "", None
    return ExtractedMessage(
        message_id=message_id,
        subject=subject,
        from_addr=from_addr,
        date=date,
        attachments=(),
        malformed=True,
        skipped_kind=None,
    )


def _headers(root: Message, limits: Limits) -> tuple[str | None, str, str, datetime | None]:
    return (
        _header(root, "message-id", limits) or None,
        _header(root, "subject", limits),
        _from_addr(root, limits),
        _parse_date(_header(root, "date", limits)),
    )


_BOUNDARY_RE = re.compile(rb'boundary\s*=\s*(?:"([^"\r\n]{1,200})"|([^\s;"]{1,200}))', re.I)
_DASH_LINE_RE = re.compile(rb"(?m)^--")


def _truncate_parts(raw: bytes) -> tuple[bytes, bool]:
    """Cut ``raw`` just before the boundary delimiter line that starts part MAX_PARTS + 1.

    The stdlib parser builds every part eagerly, so a message with 100 000 tiny
    parts would take seconds to parse even though the walk stops after
    MAX_PARTS. Each part is preceded by at most two delimiter lines (its own
    opening delimiter and the closing delimiter of an earlier sibling container),
    so keeping 2 * (MAX_PARTS + 1) delimiters keeps every part the walk visits.
    Delimiters are only counted for boundaries declared in the message.
    """
    boundaries = {m.group(1) or m.group(2) for m in _BOUNDARY_RE.finditer(raw)}
    if not boundaries:
        return raw, False
    budget = 2 * (MAX_PARTS + 1)
    for match in _DASH_LINE_RE.finditer(raw):
        start = match.end()
        end = raw.find(b"\n", start)
        line = raw[start : end if end != -1 else len(raw)].rstrip()
        if line in boundaries or (line.endswith(b"--") and line[:-2] in boundaries):
            budget -= 1
            if budget < 0:
                return raw[: match.start()], True
    return raw, False


def _extract(raw: bytes, limits: Limits) -> ExtractedMessage:
    data, truncated = _truncate_parts(raw)
    root = BytesParser(policy=compat32).parsebytes(data)
    malformed = truncated or not root.keys()
    message_id, subject, from_addr, date = _headers(root, limits)

    skipped_kind: str | None = None
    attachments: list[Attachment] = []
    stack: list[tuple[Message, int]] = [(root, 0)]
    parts_seen = 0
    while stack:
        part, depth = stack.pop()
        parts_seen += 1
        if parts_seen > MAX_PARTS:
            malformed = True
            break
        if any(isinstance(d, _STRUCTURAL_DEFECTS) for d in part.defects):
            malformed = True
        ctype = _content_type(part)
        skipped_kind = skipped_kind or _report_kind(part, ctype)

        if part.is_multipart():
            children = part.get_payload()
            if depth >= MAX_DEPTH:
                malformed = True
                continue
            if isinstance(children, list):
                stack.extend((c, depth + 1) for c in reversed(children) if isinstance(c, Message))
            continue

        if len(attachments) >= limits.max_attachments_per_message:
            continue  # keep walking only to recognise TLS-RPT / forensic reports
        attachment = _attachment(part, ctype, limits)
        if attachment is not None:
            attachments.append(attachment)

    if skipped_kind is not None:
        attachments = []
    return ExtractedMessage(
        message_id=message_id,
        subject=subject,
        from_addr=from_addr,
        date=date,
        attachments=tuple(attachments),
        malformed=malformed,
        skipped_kind=skipped_kind,
    )


def _header(msg: Message, name: str, limits: Limits) -> str:
    try:
        value = msg.get(name)
    except Exception:
        return ""
    if value is None:
        return ""
    return sanitize_text(decode_header_text(value), limits.max_text_length)


def _from_addr(msg: Message, limits: Limits) -> str:
    text = _header(msg, "from", limits)
    try:
        _, addr = parseaddr(text)
    except Exception:
        addr = ""
    if "@" in addr:
        return sanitize_text(addr, limits.max_text_length)
    return text


def _parse_date(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except Exception:
        return None


def _content_type(part: Message) -> str:
    try:
        ctype = part.get_content_type()
    except Exception:
        return "application/octet-stream"
    return sanitize_text(ctype.lower(), 100)


def _param(part: Message, name: str) -> str:
    try:
        value = part.get_param(name)
    except Exception:
        return ""
    if isinstance(value, tuple):  # RFC 2231 (charset, language, value)
        value = value[2]
    return str(value).strip().lower() if value else ""


def _report_kind(part: Message, ctype: str) -> str | None:
    if ctype in TLSRPT_CONTENT_TYPES:
        return "tlsrpt"
    if ctype == "message/feedback-report":
        return "forensic"
    if ctype == "multipart/report":
        report_type = _param(part, "report-type")
        if report_type == "tlsrpt":
            return "tlsrpt"
        if report_type == "feedback-report":
            return "forensic"
    return None


def _filename(part: Message, limits: Limits) -> str:
    try:
        name = part.get_filename()
    except Exception:
        return ""
    if not name:
        return ""
    text = sanitize_text(decode_header_text(name), max(limits.max_text_length, 1) * 4)
    # Informational only, never used as a path: keep the last path component.
    text = text.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if text in (".", ".."):
        return ""
    return text[: limits.max_text_length]


def is_report_shaped(content_type: str, filename: str) -> bool:
    """True if a part with this (lower-case) content type and filename may hold a report."""
    if content_type == "text/html" or content_type.startswith(("multipart/", "message/")):
        return False
    if filename.lower().endswith(REPORT_EXTENSIONS):
        return True
    return content_type in REPORT_CONTENT_TYPES


def _attachment(part: Message, ctype: str, limits: Limits) -> Attachment | None:
    filename = _filename(part, limits)
    if not is_report_shaped(ctype, filename):
        return None
    payload = part.get_payload()
    if not isinstance(payload, str):
        return None
    encoding = str(part.get("content-transfer-encoding", "")).strip().lower()
    if encoding == "base64":
        significant = len(payload) - sum(payload.count(c) for c in "\r\n\t ")
        estimated = significant * 3 // 4
    else:
        estimated = len(payload)
    if estimated > limits.max_attachment_bytes:
        return None
    data = part.get_payload(decode=True)
    if not isinstance(data, bytes) or not data or len(data) > limits.max_attachment_bytes:
        return None
    return Attachment(filename=filename, content_type=ctype, data=data)
