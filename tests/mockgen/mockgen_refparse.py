"""A deliberately simple reference parser used to prove the renderer round-trips."""

import xml.etree.ElementTree as ET
from datetime import UTC, datetime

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


def parse(xml: bytes) -> AggregateReport:
    root = ET.fromstring(xml)
    for el in root.iter():
        el.tag = el.tag.rpartition("}")[2]

    def text(parent: ET.Element, path: str) -> str | None:
        el = parent.find(path)
        return None if el is None else (el.text or "")

    def req(parent: ET.Element, path: str) -> str:
        v = text(parent, path)
        assert v is not None, f"missing {path}"
        return v

    meta = root.find("report_metadata")
    pol = root.find("policy_published")
    assert meta is not None
    assert pol is not None
    sp = text(pol, "sp")
    policy = PolicyPublished(
        domain=req(pol, "domain"),
        p=Disposition(req(pol, "p")),
        sp=Disposition(sp) if sp is not None else None,
        pct=int(text(pol, "pct") or 100),
        adkim=Alignment(text(pol, "adkim") or "r"),
        aspf=Alignment(text(pol, "aspf") or "r"),
    )
    records = []
    for rec in root.findall("record"):
        row = rec.find("row")
        assert row is not None
        ev = row.find("policy_evaluated")
        assert ev is not None
        ident = rec.find("identifiers")
        assert ident is not None
        auth = rec.find("auth_results")
        dkim = []
        spf = []
        if auth is not None:
            for d in auth.findall("dkim"):
                dkim.append(
                    DkimAuth(req(d, "domain"), DkimResult(req(d, "result")), text(d, "selector"))
                )
            for s in auth.findall("spf"):
                spf.append(SpfAuth(req(s, "domain"), SpfResult(req(s, "result")), text(s, "scope")))
        records.append(
            Record(
                source_ip=req(row, "source_ip"),
                count=int(req(row, "count")),
                disposition=Disposition(req(ev, "disposition")),
                dkim_aligned=AlignResult(req(ev, "dkim")),
                spf_aligned=AlignResult(req(ev, "spf")),
                header_from=req(ident, "header_from"),
                envelope_from=text(ident, "envelope_from"),
                envelope_to=text(ident, "envelope_to"),
                reasons=tuple(
                    OverrideReason(req(r, "type"), text(r, "comment")) for r in ev.findall("reason")
                ),
                dkim_auth=tuple(dkim),
                spf_auth=tuple(spf),
            )
        )
    assert meta is not None
    return AggregateReport(
        org_name=req(meta, "org_name"),
        report_id=req(meta, "report_id"),
        date_begin=datetime.fromtimestamp(int(req(meta, "date_range/begin")), UTC),
        date_end=datetime.fromtimestamp(int(req(meta, "date_range/end")), UTC),
        policy=policy,
        records=tuple(records),
        org_email=text(meta, "email"),
        errors=tuple(e.text or "" for e in meta.findall("error")),
    )
