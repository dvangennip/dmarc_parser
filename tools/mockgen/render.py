"""Render :class:`AggregateReport` ground truth to XML in real-world dialects, and package it.

Styles (see :data:`STYLES`)
---------------------------
``google``      no namespace, ``<?xml version="1.0" encoding="UTF-8" ?>``
``microsoft``   root with ``xmlns:xsd``/``xmlns:xsi``, ``<version>1.0</version>``
``rfc7489_ns``  default namespace ``http://dmarc.org/dmarc-xml/0.1``
``dmarcbis``    namespace ``urn:ietf:params:xml:ns:dmarc-2.0``; no ``<pct>``; extra
                ``<np>``, ``<testing>``, ``<discovery_method>`` elements
``minimal``     no declaration, no namespace, and every optional element that equals its
                default (or is ``None``) is omitted.

Round trip: a strict parser reads back exactly the input report for every style, with one
exception -- ``dmarcbis`` has no ``pct``, so the parsed ``pct`` is the model default (100);
round-trip equality there needs ``report.policy.pct == 100`` (see :func:`roundtrip_safe`).
``minimal`` never loses information: a non-default value is still written, only defaults and
``None`` are dropped, so equality always holds (a parser must apply the schema defaults:
``adkim``/``aspf`` = ``r``, ``pct`` = 100).
"""

import gzip
import io
import re
import zipfile
from dataclasses import dataclass
from typing import Literal

from dmarc_parser.models import AggregateReport, Alignment, Record

__all__ = [
    "ENCODINGS",
    "STYLES",
    "attachment_basename",
    "package",
    "roundtrip_safe",
    "to_xml",
    "xml_escape",
]

Encoding = Literal["xml", "gzip", "zip"]
ENCODINGS: tuple[str, ...] = ("xml", "gzip", "zip")

_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿\ud800-\udfff]")


def xml_escape(text: str) -> str:
    """Escape text for element content; raises on characters XML 1.0 cannot represent."""
    if _ILLEGAL.search(text):
        raise ValueError(f"text contains characters illegal in XML 1.0: {text[:40]!r}")
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@dataclass(frozen=True, slots=True)
class _Style:
    decl: str
    root_open: str
    version: str | None = None
    extra_contact: bool = False
    pct: bool = True
    policy_order: tuple[str, ...] = ("domain", "adkim", "aspf", "p", "sp", "pct")
    policy_extras: tuple[tuple[str, str], ...] = ()
    omit_defaults: bool = False


STYLES: dict[str, _Style] = {
    "google": _Style(
        decl='<?xml version="1.0" encoding="UTF-8" ?>',
        root_open="<feedback>",
        extra_contact=True,
        policy_extras=(("fo", "0"),),
    ),
    "microsoft": _Style(
        decl='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        root_open=(
            '<feedback xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        ),
        version="1.0",
        policy_extras=(("fo", "0"),),
    ),
    "rfc7489_ns": _Style(
        decl='<?xml version="1.0" encoding="utf-8"?>',
        root_open='<feedback xmlns="http://dmarc.org/dmarc-xml/0.1">',
        policy_extras=(("fo", "0"),),
    ),
    "dmarcbis": _Style(
        decl='<?xml version="1.0" encoding="UTF-8"?>',
        root_open='<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">',
        version="1.0",
        pct=False,
        policy_order=("domain", "adkim", "aspf", "p", "sp", "np"),
        policy_extras=(("testing", "n"), ("discovery_method", "treewalk"), ("fo", "0")),
    ),
    "minimal": _Style(decl="", root_open="<feedback>", omit_defaults=True),
}


def roundtrip_safe(report: AggregateReport, style: str) -> bool:
    """True if a strict parser would reproduce ``report`` exactly from ``style`` output."""
    if style not in STYLES:
        raise ValueError(f"unknown style {style!r}; known: {sorted(STYLES)}")
    return not (style == "dmarcbis" and report.policy.pct != 100)


class _Writer:
    def __init__(self, pretty: bool) -> None:
        self.pretty = pretty
        self.depth = 0
        self.parts: list[str] = []

    def line(self, text: str) -> None:
        self.parts.append((("  " * self.depth) + text + "\n") if self.pretty else text)

    def open(self, tag: str) -> None:
        self.line(f"<{tag}>")
        self.depth += 1

    def close(self, tag: str) -> None:
        self.depth -= 1
        self.line(f"</{tag}>")

    def leaf(self, tag: str, text: object) -> None:
        self.line(f"<{tag}>{xml_escape(str(text))}</{tag}>")


def _write_record(w: _Writer, rec: Record, st: _Style) -> None:
    w.open("record")
    w.open("row")
    w.leaf("source_ip", rec.source_ip)
    w.leaf("count", rec.count)
    w.open("policy_evaluated")
    w.leaf("disposition", rec.disposition.value)
    w.leaf("dkim", rec.dkim_aligned.value)
    w.leaf("spf", rec.spf_aligned.value)
    for reason in rec.reasons:
        w.open("reason")
        w.leaf("type", reason.type)
        if reason.comment is not None:
            w.leaf("comment", reason.comment)
        w.close("reason")
    w.close("policy_evaluated")
    w.close("row")
    w.open("identifiers")
    if rec.envelope_to is not None:
        w.leaf("envelope_to", rec.envelope_to)
    if rec.envelope_from is not None:
        w.leaf("envelope_from", rec.envelope_from)
    w.leaf("header_from", rec.header_from)
    w.close("identifiers")
    if rec.dkim_auth or rec.spf_auth or not st.omit_defaults:
        w.open("auth_results")
        for d in rec.dkim_auth:
            w.open("dkim")
            w.leaf("domain", d.domain)
            w.leaf("result", d.result.value)
            if d.selector is not None:
                w.leaf("selector", d.selector)
            w.close("dkim")
        for s in rec.spf_auth:
            w.open("spf")
            w.leaf("domain", s.domain)
            if s.scope is not None:
                w.leaf("scope", s.scope)
            w.leaf("result", s.result.value)
            w.close("spf")
        w.close("auth_results")
    w.close("record")


def to_xml(report: AggregateReport, *, style: str = "google", pretty: bool = True) -> bytes:
    """Serialise ``report`` as UTF-8 XML in the given dialect (see module docstring)."""
    try:
        st = STYLES[style]
    except KeyError:
        raise ValueError(f"unknown style {style!r}; known: {sorted(STYLES)}") from None
    w = _Writer(pretty)
    if st.decl:
        w.parts.append(st.decl + ("\n" if pretty else ""))
    w.line(st.root_open)
    w.depth += 1
    if st.version:
        w.leaf("version", st.version)
    w.open("report_metadata")
    w.leaf("org_name", report.org_name)
    if report.org_email is not None:
        w.leaf("email", report.org_email)
    if st.extra_contact:
        w.leaf("extra_contact_info", "https://support.example/dmarc")
    w.leaf("report_id", report.report_id)
    w.open("date_range")
    w.leaf("begin", int(report.date_begin.timestamp()))
    w.leaf("end", int(report.date_end.timestamp()))
    w.close("date_range")
    for err in report.errors:
        w.leaf("error", err)
    w.close("report_metadata")

    pol = report.policy
    w.open("policy_published")
    values: dict[str, str | None] = {
        "domain": pol.domain,
        "adkim": pol.adkim.value,
        "aspf": pol.aspf.value,
        "p": pol.p.value,
        "sp": pol.sp.value if pol.sp is not None else None,
        "pct": str(pol.pct) if st.pct else None,
        "np": (pol.sp or pol.p).value,
    }
    defaults = {"adkim": Alignment.RELAXED.value, "aspf": Alignment.RELAXED.value, "pct": "100"}
    for tag in st.policy_order:
        val = values.get(tag)
        if val is None or (st.omit_defaults and defaults.get(tag) == val):
            continue
        w.leaf(tag, val)
    if not st.omit_defaults:
        for tag, val in st.policy_extras:
            w.leaf(tag, val)
    w.close("policy_published")
    for rec in report.records:
        _write_record(w, rec, st)
    w.depth -= 1
    w.line("</feedback>")
    return "".join(w.parts).encode("utf-8")


# --------------------------------------------------------------------------
# Packaging
# --------------------------------------------------------------------------

_CONTENT_TYPES = {"xml": "text/xml", "gzip": "application/gzip", "zip": "application/zip"}
_ZIP_DATE = (2024, 1, 1, 0, 0, 0)


def attachment_basename(
    report: AggregateReport, *, receiver: str, with_id: bool = False, unique_id: str | None = None
) -> str:
    """``receiver!policy-domain!begin!end[!id].xml`` (RFC 7489 section 7.2.1.1)."""
    name = (
        f"{receiver}!{report.policy.domain}!{int(report.date_begin.timestamp())}"
        f"!{int(report.date_end.timestamp())}"
    )
    if with_id:
        name += f"!{unique_id or report.report_id}"
    return name + ".xml"


def package(
    xml: bytes, *, encoding: Encoding, inner_name: str, content_type: str | None = None
) -> tuple[bytes, str, str]:
    """Wrap ``xml`` as an attachment: returns ``(data, filename, content_type)``.

    ``inner_name`` is the conventional ``....xml`` name (see :func:`attachment_basename`).
    ``xml`` -> the name as is; ``gzip`` -> ``<name>.gz``; ``zip`` -> ``<name minus .xml>.zip``
    holding one member called ``inner_name``. Output is deterministic (fixed mtimes).
    """
    if encoding == "xml":
        data, filename = xml, inner_name
    elif encoding == "gzip":
        data, filename = gzip.compress(xml, compresslevel=9, mtime=0), inner_name + ".gz"
    elif encoding == "zip":
        buf = io.BytesIO()
        info = zipfile.ZipInfo(inner_name, _ZIP_DATE)
        info.compress_type = zipfile.ZIP_DEFLATED
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            zf.writestr(info, xml)
        data = buf.getvalue()
        filename = inner_name.removesuffix(".xml") + ".zip"
    else:
        raise ValueError(f"unknown encoding {encoding!r}; known: {ENCODINGS}")
    return data, filename, content_type or _CONTENT_TYPES[encoding]
