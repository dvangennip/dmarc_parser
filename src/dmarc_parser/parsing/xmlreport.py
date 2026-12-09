"""Safe parsing and validation of DMARC aggregate report XML.

Parsing is streamed through ``defusedxml``'s parser (DTDs, entity declarations
and external references are all forbidden) into a small purpose-built target
that enforces the depth and element-count limits as each start tag arrives.
Only elements on known report paths are retained; everything else is counted
and dropped. Each ``<record>`` is validated and converted as soon as it
closes and is then discarded, so memory follows the size of the output rather
than the size of the document.

Tolerant-versus-strict decisions (see also the tests):

- Namespaces and attributes are ignored; tag names are matched on their
  lower-cased local name, so RFC 7489, ``dmarc-xml/0.1`` and DMARCbis
  (``urn:ietf:params:xml:ns:dmarc-2.0``) documents all parse. Unknown
  elements, element order and repeated singleton elements (first wins) are
  tolerated. DMARCbis-only elements (``np``, ``testing``,
  ``discovery_method``, ``human_result``, ...) are accepted and ignored.
- Enum values are matched case-insensitively after trimming whitespace.
- Required and strictly validated (``INVALID_FIELD`` on failure): org_name,
  report_id, date_range, policy domain and ``p``, and per record source_ip,
  count, disposition, aligned dkim/spf (pass/fail) and header_from. Optional
  policy fields (``sp``, ``pct``, ``adkim``, ``aspf``) are defaulted when
  absent or empty and rejected when present with an invalid value.
- A record with ``count`` 0 carries no messages and is dropped silently; a
  report left with no records is rejected.
- ``header_from``/``envelope_from`` holding a full address are reduced to the
  part after the last ``@``. An invalid envelope_from/envelope_to becomes None.
- Auth results never sink a report: a DKIM/SPF entry whose result is unknown
  (after mapping common synonyms such as ``hardfail`` -> ``fail``) or whose
  domain is invalid is dropped. An unknown SPF scope becomes None.
- Free text is stripped of control/format characters (CR, LF, NUL, bidi
  overrides, zero-width characters, ...), whitespace runs are collapsed and
  the result is truncated to ``limits.max_text_length``. At most
  ``MAX_REPORTER_ERRORS`` reporter errors are kept.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import DefusedXMLParser, ParseError

from dmarc_parser.config import Limits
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
    SpfAuth,
    SpfResult,
)
from dmarc_parser.parsing.errors import RejectCode, ReportRejected

__all__ = ["parse_xml", "sanitize_text"]

MAX_COUNT = 10**9
MAX_RANGE = timedelta(days=31)
MIN_DATE = datetime(2010, 1, 1, tzinfo=UTC)
FUTURE_SLACK = timedelta(days=2)
MAX_CHILDREN = 100  # retained children of one known element (e.g. <dkim> in a record)
MAX_REPORTER_ERRORS = 20
_FEED_CHUNK = 64 * 1024

# Known report structure: path of a retained element -> names of children to keep.
_KNOWN: dict[tuple[str, ...], frozenset[str]] = {
    ("feedback",): frozenset({"report_metadata", "policy_published"}),
    ("feedback", "report_metadata"): frozenset(
        {"org_name", "email", "report_id", "date_range", "error"}
    ),
    ("feedback", "report_metadata", "date_range"): frozenset({"begin", "end"}),
    ("feedback", "policy_published"): frozenset({"domain", "p", "sp", "pct", "adkim", "aspf"}),
    ("record",): frozenset({"row", "identifiers", "auth_results"}),
    ("record", "row"): frozenset({"source_ip", "count", "policy_evaluated"}),
    ("record", "row", "policy_evaluated"): frozenset({"disposition", "dkim", "spf", "reason"}),
    ("record", "row", "policy_evaluated", "reason"): frozenset({"type", "comment"}),
    ("record", "identifiers"): frozenset({"header_from", "envelope_from", "envelope_to"}),
    ("record", "auth_results"): frozenset({"dkim", "spf"}),
    ("record", "auth_results", "dkim"): frozenset({"domain", "selector", "result"}),
    ("record", "auth_results", "spf"): frozenset({"domain", "scope", "result"}),
}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$"
)
_INT_RE = re.compile(r"^\+?\d{1,12}$")
_EPOCH_RE = re.compile(r"^\+?(\d{1,12})(?:\.\d{0,9})?$")
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co"})

_DKIM_SYNONYMS = {"hardfail": "fail", "softfail": "fail", "temperr": "temperror",
                  "permerr": "permerror"}  # fmt: skip
_SPF_SYNONYMS = {"hardfail": "fail", "temperr": "temperror", "permerr": "permerror"}


# --------------------------------------------------------------------------
# Text helpers
# --------------------------------------------------------------------------


def sanitize_text(value: str, max_length: int) -> str:
    """Strip control and format characters, collapse whitespace, truncate."""
    kept: list[str] = []
    for ch in value:
        if ch.isspace():
            kept.append(" ")
        elif unicodedata.category(ch) not in _DROP_CATEGORIES:
            kept.append(ch)
    return " ".join("".join(kept).split())[:max_length].rstrip()


def _excerpt(value: str, length: int = 40) -> str:
    """A short, ASCII-only, quoted excerpt of an attacker string for messages."""
    text = " ".join(value.split())
    safe = "".join(ch if " " <= ch <= "~" else "?" for ch in text[:length])
    if len(text) > length:
        safe += "..."
    return repr(safe)


def _invalid(where: str, problem: str, value: str | None = None) -> ReportRejected:
    detail = f"{where}: {problem}"
    if value is not None:
        detail += f" ({_excerpt(value)})"
    return ReportRejected(RejectCode.INVALID_FIELD, detail)


def _domain(raw: str) -> str | None:
    """Normalise and validate a DNS name; None if it is not acceptable."""
    value = raw.strip().lower().removesuffix(".")
    if not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return value if _DOMAIN_RE.match(value) else None


# --------------------------------------------------------------------------
# Streaming tree builder
# --------------------------------------------------------------------------


class _Node:
    __slots__ = ("children", "overflow", "tag", "text_len", "texts")

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.children: list[_Node] = []
        self.texts: list[str] = []
        self.text_len = 0
        self.overflow = False

    def child(self, name: str) -> _Node | None:
        for c in self.children:
            if c.tag == name:
                return c
        return None

    def all(self, name: str) -> list[_Node]:
        return [c for c in self.children if c.tag == name]

    @property
    def text(self) -> str:
        return "".join(self.texts)


def _local(tag: str) -> str:
    return tag.rpartition("}")[2].lower()


class _Target:
    """Parser target enforcing limits while building only the known structure."""

    def __init__(self, limits: Limits, on_record: Callable[[_Node, int], None]) -> None:
        self._limits = limits
        self._on_record = on_record
        self._text_cap = 4 * limits.max_text_length + 1024
        self.depth = 0
        self.elements = 0
        self.records = 0
        self.root: _Node | None = None
        # Stack of (path, node); node is None inside an unretained subtree.
        self._stack: list[tuple[tuple[str, ...], _Node | None]] = []

    def start(self, tag: str, attrib: object) -> None:
        self.depth += 1
        self.elements += 1
        if self.depth > self._limits.max_xml_depth:
            raise ReportRejected(
                RejectCode.XML_LIMITS, f"XML nesting exceeds depth {self._limits.max_xml_depth}"
            )
        if self.elements > self._limits.max_xml_elements:
            raise ReportRejected(
                RejectCode.XML_LIMITS,
                f"XML has more than {self._limits.max_xml_elements} elements",
            )
        name = _local(tag)
        if not self._stack:
            if name != "feedback":
                raise ReportRejected(
                    RejectCode.NOT_DMARC, f"root element is {_excerpt(name)}, not 'feedback'"
                )
            self.root = _Node(name)
            self._stack.append((("feedback",), self.root))
            return
        parent_path, parent = self._stack[-1]
        if parent is None:
            self._stack.append(((), None))
            return
        if parent_path == ("feedback",) and name == "record":
            self.records += 1
            if self.records > self._limits.max_records:
                raise ReportRejected(
                    RejectCode.TOO_MANY_RECORDS,
                    f"report has more than {self._limits.max_records} records",
                )
            # A record is built detached from the root and released on close.
            self._stack.append((("record",), _Node(name)))
            return
        allowed = _KNOWN.get(parent_path)
        if allowed is None or name not in allowed:
            self._stack.append(((), None))
            return
        if len(parent.children) >= MAX_CHILDREN:
            raise ReportRejected(
                RejectCode.XML_LIMITS,
                f"more than {MAX_CHILDREN} <{parent.tag}> child elements",
            )
        node = _Node(name)
        parent.children.append(node)
        self._stack.append(((*parent_path, name), node))

    def end(self, tag: str) -> None:
        self.depth -= 1
        path, node = self._stack.pop()
        if path == ("record",) and node is not None:
            self._on_record(node, self.records)

    def data(self, data: str) -> None:
        node = self._stack[-1][1] if self._stack else None
        if node is None or node.overflow:
            return
        room = self._text_cap - node.text_len
        if len(data) > room:
            # Keep a prefix: enough for truncated free text; strict fields reject it.
            node.overflow = True
            data = data[:room]
        node.text_len += len(data)
        node.texts.append(data)

    def close(self) -> _Node | None:
        return self.root


# --------------------------------------------------------------------------
# Field conversion
# --------------------------------------------------------------------------


class _Fields:
    def __init__(self, limits: Limits, now: datetime) -> None:
        self.limits = limits
        self.now = now

    # -- generic -----------------------------------------------------------

    @staticmethod
    def raw(node: _Node | None, where: str) -> str | None:
        """Stripped text of ``node``; None if absent or empty."""
        if node is None:
            return None
        if node.overflow:
            raise _invalid(where, "value is too long")
        value = node.text.strip()
        return value or None

    def required(self, parent: _Node, name: str, where: str) -> str:
        value = self.raw(parent.child(name), where)
        if value is None:
            raise _invalid(where, "is missing or empty")
        return value

    def text(self, node: _Node | None) -> str | None:
        """Sanitised free text; None if absent or empty after cleaning."""
        if node is None:
            return None
        value = sanitize_text(node.text, self.limits.max_text_length)
        return value or None

    def required_text(self, parent: _Node, name: str, where: str) -> str:
        value = self.text(parent.child(name))
        if value is None:
            raise _invalid(where, "is missing or empty")
        return value

    @staticmethod
    def enum[E: (Disposition, AlignResult, Alignment)](cls: type[E], value: str, where: str) -> E:
        try:
            return cls(value.lower())
        except ValueError:
            raise _invalid(where, "has an unrecognised value", value) from None

    # -- report level --------------------------------------------------------

    def epoch(self, parent: _Node, name: str, where: str) -> datetime:
        value = self.required(parent, name, where)
        m = _EPOCH_RE.match(value)
        if m is None:
            raise _invalid(where, "is not a Unix timestamp", value)
        seconds = int(m.group(1))
        low, high = MIN_DATE, self.now + FUTURE_SLACK
        if not low.timestamp() <= seconds <= high.timestamp():
            raise _invalid(where, "is outside the accepted date range", value)
        return datetime.fromtimestamp(seconds, UTC)

    def policy(self, node: _Node | None) -> PolicyPublished:
        if node is None:
            raise _invalid("policy_published", "is missing")
        where = "policy_published"
        domain_raw = self.required(node, "domain", f"{where}.domain")
        domain = _domain(domain_raw)
        if domain is None:
            raise _invalid(f"{where}.domain", "is not a valid domain name", domain_raw)
        p = self.enum(Disposition, self.required(node, "p", f"{where}.p"), f"{where}.p")
        sp_raw = self.raw(node.child("sp"), f"{where}.sp")
        sp = None if sp_raw is None else self.enum(Disposition, sp_raw, f"{where}.sp")
        pct = 100
        pct_raw = self.raw(node.child("pct"), f"{where}.pct")
        if pct_raw is not None:
            if not _INT_RE.match(pct_raw) or int(pct_raw) > 100:
                raise _invalid(f"{where}.pct", "must be an integer from 0 to 100", pct_raw)
            pct = int(pct_raw)
        return PolicyPublished(
            domain=domain,
            p=p,
            sp=sp,
            pct=pct,
            adkim=self.alignment(node, "adkim"),
            aspf=self.alignment(node, "aspf"),
        )

    def alignment(self, node: _Node, name: str) -> Alignment:
        where = f"policy_published.{name}"
        value = self.raw(node.child(name), where)
        if value is None:
            return Alignment.RELAXED
        lowered = value.lower()
        if lowered in ("relaxed", "strict"):
            lowered = lowered[0]
        return self.enum(Alignment, lowered, where)

    # -- records -------------------------------------------------------------

    def record(self, node: _Node, index: int) -> Record | None:
        where = f"record {index}"
        row = node.child("row")
        if row is None:
            raise _invalid(f"{where}.row", "is missing")
        ip_raw = self.required(row, "source_ip", f"{where}.source_ip")
        try:
            if "%" in ip_raw:
                raise ValueError(ip_raw)
            source_ip = str(ipaddress.ip_address(ip_raw))
        except ValueError:
            raise _invalid(f"{where}.source_ip", "is not a valid IP address", ip_raw) from None
        count_raw = self.required(row, "count", f"{where}.count")
        if not _INT_RE.match(count_raw) or int(count_raw) > MAX_COUNT:
            raise _invalid(f"{where}.count", f"must be an integer up to {MAX_COUNT}", count_raw)
        count = int(count_raw)
        if count == 0:
            return None

        pe = row.child("policy_evaluated")
        if pe is None:
            raise _invalid(f"{where}.policy_evaluated", "is missing")
        pw = f"{where}.policy_evaluated"
        disposition = self.enum(
            Disposition, self.required(pe, "disposition", f"{pw}.disposition"), f"{pw}.disposition"
        )
        dkim_aligned = self.enum(AlignResult, self.required(pe, "dkim", f"{pw}.dkim"), f"{pw}.dkim")
        spf_aligned = self.enum(AlignResult, self.required(pe, "spf", f"{pw}.spf"), f"{pw}.spf")
        reasons = []
        for r in pe.all("reason"):
            rtype = self.text(r.child("type"))
            if rtype is not None:
                reasons.append(
                    OverrideReason(type=rtype.lower(), comment=self.text(r.child("comment")))
                )

        ident = node.child("identifiers")
        if ident is None:
            raise _invalid(f"{where}.identifiers", "is missing")
        hf_raw = self.required(ident, "header_from", f"{where}.header_from")
        header_from = _domain(hf_raw.rpartition("@")[2])
        if header_from is None:
            raise _invalid(f"{where}.header_from", "is not a valid domain name", hf_raw)

        dkim: list[DkimAuth] = []
        spf: list[SpfAuth] = []
        auth = node.child("auth_results")
        if auth is not None:
            dkim = [a for a in map(self.dkim_auth, auth.all("dkim")) if a is not None]
            spf = [a for a in map(self.spf_auth, auth.all("spf")) if a is not None]

        return Record(
            source_ip=source_ip,
            count=count,
            disposition=disposition,
            dkim_aligned=dkim_aligned,
            spf_aligned=spf_aligned,
            header_from=header_from,
            envelope_from=self.optional_domain(ident.child("envelope_from")),
            envelope_to=self.optional_domain(ident.child("envelope_to")),
            reasons=tuple(reasons),
            dkim_auth=tuple(dkim),
            spf_auth=tuple(spf),
        )

    @staticmethod
    def optional_domain(node: _Node | None) -> str | None:
        if node is None or node.overflow:
            return None
        return _domain(node.text.rpartition("@")[2])

    def dkim_auth(self, node: _Node) -> DkimAuth | None:
        domain = self.optional_domain(node.child("domain"))
        result = _result(DkimResult, _DKIM_SYNONYMS, node.child("result"))
        if domain is None or result is None:
            return None
        return DkimAuth(domain=domain, result=result, selector=self.text(node.child("selector")))

    def spf_auth(self, node: _Node) -> SpfAuth | None:
        domain = self.optional_domain(node.child("domain"))
        result = _result(SpfResult, _SPF_SYNONYMS, node.child("result"))
        if domain is None or result is None:
            return None
        scope_node = node.child("scope")
        scope = None
        if scope_node is not None and not scope_node.overflow:
            scope = scope_node.text.strip().lower()
            scope = scope if scope in ("mfrom", "helo") else None
        return SpfAuth(domain=domain, result=result, scope=scope)


def _result[R: (DkimResult, SpfResult)](
    cls: type[R], synonyms: dict[str, str], node: _Node | None
) -> R | None:
    if node is None or node.overflow:
        return None
    value = node.text.strip().lower()
    try:
        return cls(synonyms.get(value, value))
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def parse_xml(xml: bytes, limits: Limits, *, now: datetime | None = None) -> AggregateReport:
    """Parse and validate one aggregate report document.

    ``now`` bounds the accepted dates (defaults to the current time). Raises
    ``ReportRejected`` for anything unsafe or invalid, and nothing else.
    """
    try:
        return _parse(xml, limits, now or datetime.now(UTC))
    except ReportRejected:
        raise
    except Exception as exc:  # defensive: never leak an unexpected exception type
        raise ReportRejected(
            RejectCode.XML_MALFORMED, f"XML could not be processed ({type(exc).__name__})"
        ) from None


def _parse(xml: bytes, limits: Limits, now: datetime) -> AggregateReport:
    fields = _Fields(limits, now)
    records: list[Record] = []

    def on_record(node: _Node, index: int) -> None:
        rec = fields.record(node, index)
        if rec is not None:
            records.append(rec)

    target = _Target(limits, on_record)
    parser = DefusedXMLParser(
        target=target, forbid_dtd=True, forbid_entities=True, forbid_external=True
    )
    try:
        view = memoryview(xml)
        for start in range(0, len(xml), _FEED_CHUNK):
            parser.feed(bytes(view[start : start + _FEED_CHUNK]))
        parser.close()
    except DefusedXmlException:
        raise ReportRejected(
            RejectCode.XML_FORBIDDEN, "XML contains a DTD, entity or external reference"
        ) from None
    except LookupError as exc:
        if type(exc) is not LookupError:  # KeyError/IndexError: a bug, handled by caller
            raise
        raise ReportRejected(RejectCode.XML_MALFORMED, "XML declares an unknown encoding") from None
    except ParseError as exc:
        line, column = getattr(exc, "position", (0, 0))
        raise ReportRejected(
            RejectCode.XML_MALFORMED, f"XML is not well-formed (line {line}, column {column})"
        ) from None

    root = target.root
    if root is None:  # pragma: no cover - expat rejects documents without a root
        raise ReportRejected(RejectCode.XML_MALFORMED, "XML has no root element")
    meta = root.child("report_metadata")
    if meta is None:
        raise _invalid("report_metadata", "is missing")
    date_range = meta.child("date_range")
    if date_range is None:
        raise _invalid("report_metadata.date_range", "is missing")
    begin = fields.epoch(date_range, "begin", "date_range.begin")
    end = fields.epoch(date_range, "end", "date_range.end")
    if begin > end:
        raise _invalid("date_range", "begin is after end")
    if end - begin > MAX_RANGE:
        raise _invalid("date_range", f"spans more than {MAX_RANGE.days} days")
    policy = fields.policy(root.child("policy_published"))
    if not records:
        raise _invalid("record", "report contains no records with messages")

    errors = [e for e in map(fields.text, meta.all("error")) if e is not None]
    return AggregateReport(
        org_name=fields.required_text(meta, "org_name", "report_metadata.org_name"),
        report_id=fields.required_text(meta, "report_id", "report_metadata.report_id"),
        date_begin=begin,
        date_end=end,
        policy=policy,
        records=tuple(records),
        org_email=fields.text(meta.child("email")),
        errors=tuple(errors[:MAX_REPORTER_ERRORS]),
    )
