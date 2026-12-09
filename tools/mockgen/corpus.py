"""Corpus writing, ground-truth (de)serialisation and the manifest.

``write_corpus`` is the entry point used by the CLI and by the app's end-to-end tests:

>>> entries = write_corpus(tmp_path, seed=1, reports=50, noise=50)   # doctest: +SKIP
>>> truth = {e.file: report_from_dict(e.ground_truth) for e in entries if e.kind == "report"}

The manifest (``manifest.json``) lists one entry per ``.eml``: its kind (``report`` / ``noise`` /
``hostile``), the ``IngestStatus`` a correct pipeline should record (``expected``, plus every
``acceptable`` status), reject codes for hostile mail and, for reports, the ground truth as JSON.
"""

import json
import random
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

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

from .emails import NoiseKind, noise_mail, report_email
from .hostile import hostile_emails
from .render import ENCODINGS, roundtrip_safe
from .reports import (
    DEFAULT_START,
    REPORTERS,
    Scenario,
    ScenarioPlan,
    make_report,
    make_timeline,
)

__all__ = [
    "ManifestEntry",
    "read_manifest",
    "report_from_dict",
    "report_to_dict",
    "write_corpus",
]

# --------------------------------------------------------------------------
# Ground truth <-> JSON
# --------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def report_to_dict(report: AggregateReport) -> dict[str, Any]:
    """JSON-safe dict of a report (enums as their values, datetimes as ISO-8601 UTC)."""
    p = report.policy
    return {
        "org_name": report.org_name,
        "org_email": report.org_email,
        "report_id": report.report_id,
        "date_begin": _iso(report.date_begin),
        "date_end": _iso(report.date_end),
        "errors": list(report.errors),
        "policy": {
            "domain": p.domain,
            "p": p.p.value,
            "sp": p.sp.value if p.sp else None,
            "pct": p.pct,
            "adkim": p.adkim.value,
            "aspf": p.aspf.value,
        },
        "records": [
            {
                "source_ip": r.source_ip,
                "count": r.count,
                "disposition": r.disposition.value,
                "dkim_aligned": r.dkim_aligned.value,
                "spf_aligned": r.spf_aligned.value,
                "header_from": r.header_from,
                "envelope_from": r.envelope_from,
                "envelope_to": r.envelope_to,
                "reasons": [{"type": x.type, "comment": x.comment} for x in r.reasons],
                "dkim_auth": [
                    {"domain": d.domain, "result": d.result.value, "selector": d.selector}
                    for d in r.dkim_auth
                ],
                "spf_auth": [
                    {"domain": s.domain, "result": s.result.value, "scope": s.scope}
                    for s in r.spf_auth
                ],
            }
            for r in report.records
        ],
    }


def _parse_dt(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def report_from_dict(d: dict[str, Any]) -> AggregateReport:
    """Inverse of :func:`report_to_dict`; ``report_from_dict(report_to_dict(r)) == r``."""
    p = d["policy"]
    return AggregateReport(
        org_name=d["org_name"],
        report_id=d["report_id"],
        date_begin=_parse_dt(d["date_begin"]),
        date_end=_parse_dt(d["date_end"]),
        policy=PolicyPublished(
            domain=p["domain"],
            p=Disposition(p["p"]),
            sp=Disposition(p["sp"]) if p["sp"] else None,
            pct=p["pct"],
            adkim=Alignment(p["adkim"]),
            aspf=Alignment(p["aspf"]),
        ),
        records=tuple(
            Record(
                source_ip=r["source_ip"],
                count=r["count"],
                disposition=Disposition(r["disposition"]),
                dkim_aligned=AlignResult(r["dkim_aligned"]),
                spf_aligned=AlignResult(r["spf_aligned"]),
                header_from=r["header_from"],
                envelope_from=r["envelope_from"],
                envelope_to=r["envelope_to"],
                reasons=tuple(OverrideReason(x["type"], x["comment"]) for x in r["reasons"]),
                dkim_auth=tuple(
                    DkimAuth(x["domain"], DkimResult(x["result"]), x["selector"])
                    for x in r["dkim_auth"]
                ),
                spf_auth=tuple(
                    SpfAuth(x["domain"], SpfResult(x["result"]), x["scope"]) for x in r["spf_auth"]
                ),
            )
            for r in d["records"]
        ),
        org_email=d["org_email"],
        errors=tuple(d["errors"]),
    )


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------


@dataclass(slots=True)
class ManifestEntry:
    file: str  # file name inside the corpus directory ("" if not written, e.g. large)
    kind: str  # "report" | "noise" | "hostile"
    name: str  # noise kind / hostile case name / report id
    expected: str  # IngestStatus value a correct pipeline records
    acceptable: list[str] = field(default_factory=list)  # every acceptable status
    reject_codes: list[str] = field(default_factory=list)  # hostile: acceptable RejectCodes
    ground_truth: dict[str, Any] | None = None  # reports: report_to_dict(...)
    note: str = ""
    large: bool = False  # hostile: bigger than max_message_bytes
    skipped: bool = False  # listed but not written (large without --large)

    def report(self) -> AggregateReport | None:
        return report_from_dict(self.ground_truth) if self.ground_truth else None


def read_manifest(path: str | Path) -> list[ManifestEntry]:
    p = Path(path)
    if p.is_dir():
        p = p / "manifest.json"
    raw = json.loads(p.read_text(encoding="utf-8"))
    return [ManifestEntry(**e) for e in raw["entries"]]


def _slug(s: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "-" for c in s)[:60]


DEFAULT_REPORTERS = (
    "google",
    "outlook",
    "enterprise_outlook",
    "yahoo",
    "mailru",
    "fastmail",
    "comcast",
)


def write_corpus(
    out_dir: str | Path,
    *,
    seed: int = 1,
    domains: tuple[str, ...] | list[str] = ("example.com", "example.org"),
    reports: int = 20,
    noise: int = 20,
    hostile: bool = False,
    large: bool = False,
    days: int = 7,
    foreign: int = 0,
    to_addr: str = "dmarc@example.com",
    limits: Limits | None = None,
) -> list[ManifestEntry]:
    """Write ``.eml`` files plus ``manifest.json`` into ``out_dir`` and return the entries.

    * ``reports`` distinct aggregate-report mails for ``domains`` (expected ``stored``); the
      timeline is extended beyond ``days`` if more are needed, and reporters, XML styles and
      attachment encodings are varied.
    * ``foreign`` reports for an unmonitored domain (expected ``foreign_domain``).
    * ``noise`` non-DMARC mails cycling through every :class:`NoiseKind`.
    * ``hostile``: every hostile email; ``large`` also writes the over-``max_message_bytes`` one.
    """
    limits = limits or Limits()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    entries: list[ManifestEntry] = []
    counter = 0

    def write(kind: str, name: str, data: bytes) -> str:
        nonlocal counter
        counter += 1
        fname = f"{counter:04d}-{kind}-{_slug(name)}.eml"
        (out / fname).write_bytes(data)
        return fname

    domains = [d.lower() for d in domains]
    per_day = len(domains) * len(DEFAULT_REPORTERS)
    n_days = max(days, -(-reports // per_day)) if reports else days
    timeline = make_timeline(
        rng,
        domains=domains,
        days=n_days,
        reporters=DEFAULT_REPORTERS,
        scenario_plan=ScenarioPlan(default=Scenario.MIXED),
    )
    rng.shuffle(timeline)
    chosen = timeline[:reports]
    if len(chosen) < reports:
        raise ValueError("could not generate enough distinct reports")

    foreign_reports = [
        make_report(
            rng,
            domain="unmonitored.example",
            reporter=rng.choice(DEFAULT_REPORTERS),
            begin=DEFAULT_START + timedelta(days=i),
            scenario=Scenario.ALL_PASS,
        )
        for i in range(foreign)
    ]

    for rep, expected in [(r, "stored") for r in chosen] + [
        (r, "foreign_domain") for r in foreign_reports
    ]:
        prof = next(p for p in REPORTERS.values() if p.org_name == rep.org_name)
        style = rng.choice([prof.xml_style] * 6 + ["minimal", "dmarcbis"])
        if not roundtrip_safe(rep, style):
            style = prof.xml_style
        encoding = prof.encoding if rng.random() < 0.7 else rng.choice(ENCODINGS)
        data = report_email(
            rep, style=style, encoding=encoding, to_addr=to_addr, rng=rng, reporter=prof
        )
        fname = write("report", f"{rep.policy.domain}-{prof.key}", data)
        entries.append(
            ManifestEntry(
                file=fname,
                kind="report",
                name=rep.report_id,
                expected=expected,
                acceptable=[expected],
                ground_truth=report_to_dict(rep),
                note=f"style={style} encoding={encoding} reporter={prof.key}",
            )
        )

    kinds = list(NoiseKind)
    for i in range(noise):
        nm = noise_mail(rng, kinds[i % len(kinds)])
        fname = write("noise", nm.kind.value, nm.data)
        entries.append(
            ManifestEntry(
                file=fname,
                kind="noise",
                name=nm.kind.value,
                expected=nm.outcome,
                acceptable=sorted(nm.acceptable),
            )
        )

    if hostile:
        for he in hostile_emails(limits):
            skip = he.large and not large
            fname = "" if skip else write("hostile", he.name, he.data)
            expected = (
                "rejected" if "rejected" in he.expect_statuses else sorted(he.expect_statuses)[0]
            )
            entries.append(
                ManifestEntry(
                    file=fname,
                    kind="hostile",
                    name=he.name,
                    expected=expected,
                    acceptable=sorted(he.expect_statuses),
                    reject_codes=sorted(c.value for c in he.expect),
                    note=he.note,
                    large=he.large,
                    skipped=skip,
                )
            )

    manifest = {
        "seed": seed,
        "domains": domains,
        "entries": [asdict(e) for e in entries],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return entries
