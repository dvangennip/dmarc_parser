"""Weekly statistics, policy readiness and the action list.

Periods are by report period start (``date_begin``): "this week" is ``[start, end)``,
"previous" is the same length immediately before, and the readiness window is the
``readiness_min_days`` days before ``end``. Everything comes from two record/report queries
plus one small policy-history query per domain.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from dmarc_parser.analysis.classify import (
    SourceClass,
    classify_all,
    describe_failure,
    diagnose_sender,
    ips_by_volume,
)
from dmarc_parser.analysis.enrich import RdnsInfo
from dmarc_parser.config import Config
from dmarc_parser.models import (
    AlignResult,
    Disposition,
    DomainStats,
    PeriodFigures,
    PolicyPublished,
    Readiness,
    ReadinessVerdict,
    RecordRow,
    ReportRow,
    SenderIssue,
    SourceCategory,
    SourceSummary,
    UnknownSource,
    WeeklyStats,
)

if TYPE_CHECKING:
    from dmarc_parser.analysis.analyzer import Analyzer

TOP_SOURCES = 10
TOP_UNKNOWN = 10
MAX_ACTION_SOURCES = 3
FORWARDED_LABEL = "Forwarded mail"


def figures(records: Iterable[RecordRow], reports: Iterable[ReportRow]) -> PeriodFigures:
    messages = dmarc = dkim = spf = 0
    disp: Counter[str] = Counter()
    for r in records:
        messages += r.count
        dmarc += r.count if r.dmarc_pass else 0
        dkim += r.count if r.dkim_aligned is AlignResult.PASS else 0
        spf += r.count if r.spf_aligned is AlignResult.PASS else 0
        disp[r.disposition.value] += r.count
    report_list = list(reports)
    return PeriodFigures(
        messages=messages,
        dmarc_pass=dmarc,
        dkim_aligned=dkim,
        spf_aligned=spf,
        dispositions={d.value: disp.get(d.value, 0) for d in Disposition},
        reports=len(report_list),
        reporters=len({r.org_name for r in report_list}),
    )


def _top_sources(
    records: Sequence[RecordRow],
    classes: dict[str, SourceClass],
    rdns: dict[str, RdnsInfo | None],
) -> tuple[SourceSummary, ...]:
    groups: dict[tuple[SourceCategory, str], list[RecordRow]] = {}
    for r in records:
        c = classes.get(r.source_ip, SourceClass(SourceCategory.UNKNOWN))
        key: tuple[SourceCategory, str]
        if c.category is SourceCategory.KNOWN:
            key = (c.category, c.sender or "")
        elif c.category is SourceCategory.FORWARDER:
            key = (c.category, FORWARDED_LABEL)
        else:
            key = (c.category, r.source_ip)
        groups.setdefault(key, []).append(r)
    out = []
    for (category, name), recs in groups.items():
        ips = {r.source_ip for r in recs}
        if category is SourceCategory.UNKNOWN:
            info = rdns.get(name)
            summary = SourceSummary(
                category=category,
                label=info.hostname if info else name,
                messages=sum(r.count for r in recs),
                dmarc_pass=sum(r.count for r in recs if r.dmarc_pass),
                ip_count=1,
                ip=name,
                rdns=info.hostname if info else None,
                rdns_confirmed=bool(info and info.confirmed),
            )
        else:
            summary = SourceSummary(
                category=category,
                label=name,
                messages=sum(r.count for r in recs),
                dmarc_pass=sum(r.count for r in recs if r.dmarc_pass),
                ip_count=len(ips),
            )
        out.append(summary)
    out.sort(key=lambda s: (-s.messages, s.category.value, s.label))
    return tuple(out[:TOP_SOURCES])


def _unknown_failing(
    records: Sequence[RecordRow],
    classes: dict[str, SourceClass],
    rdns: dict[str, RdnsInfo | None],
) -> list[UnknownSource]:
    by_ip: dict[str, list[RecordRow]] = {}
    for r in records:
        c = classes.get(r.source_ip)
        if c is None or c.category is SourceCategory.UNKNOWN:
            by_ip.setdefault(r.source_ip, []).append(r)
    out = []
    for ip, recs in by_ip.items():
        failed = sum(r.count for r in recs if not r.dmarc_pass)
        if failed == 0:
            continue
        info = rdns.get(ip)
        out.append(
            UnknownSource(
                ip=ip,
                messages=sum(r.count for r in recs),
                failed=failed,
                failure=describe_failure(recs),
                header_from=tuple(sorted({r.header_from for r in recs if not r.dmarc_pass}))[:5],
                rdns=info.hostname if info else None,
                rdns_confirmed=bool(info and info.confirmed),
            )
        )
    out.sort(key=lambda u: (-u.failed, u.ip))
    return out


def _sender_issues(
    domain: str, records: Sequence[RecordRow], classes: dict[str, SourceClass], minimum: int
) -> list[SenderIssue]:
    by_sender: dict[str, list[RecordRow]] = {}
    for r in records:
        c = classes.get(r.source_ip)
        if c is not None and c.category is SourceCategory.KNOWN and c.sender:
            by_sender.setdefault(c.sender, []).append(r)
    issues = []
    for sender, recs in sorted(by_sender.items()):
        issue = diagnose_sender(sender, domain, recs)
        if issue is not None and issue.failed >= minimum:
            issues.append(issue)
    issues.sort(key=lambda i: (-i.failed, i.sender))
    return issues


def _rank(d: Disposition) -> int:
    return {Disposition.NONE: 0, Disposition.QUARANTINE: 1, Disposition.REJECT: 2}[d]


def readiness(
    config: Config,
    domain: str,
    policy: PolicyPublished | None,
    window: Sequence[RecordRow],
    classes: dict[str, SourceClass],
    first_seen: datetime | None,
    end: datetime,
) -> Readiness:
    """Can ``domain`` move one step stricter (none -> quarantine -> reject, pct ramp to 100)?

    Ready when: at least ``readiness_min_days`` of report history, senders are configured,
    mail from configured senders over the last ``readiness_min_days`` days passes DMARC at
    ``readiness_pass_rate``% or better, and no configured sender has
    ``known_sender_fail_min_messages``+ failing messages in that window.
    """
    t = config.thresholds
    if policy is None or first_seen is None:
        return Readiness(
            verdict=ReadinessVerdict.NO_DATA,
            advice=f"No reports about {domain} yet, so no verdict.",
        )
    days = max(0, (end - first_seen).days)
    legit = [
        r
        for r in window
        if (c := classes.get(r.source_ip)) is not None and c.category is SourceCategory.KNOWN
    ]
    legit_total = sum(r.count for r in legit)
    legit_pass = sum(r.count for r in legit if r.dmarc_pass)
    rate = None if legit_total == 0 else 100.0 * legit_pass / legit_total

    blockers: list[str] = []  # prerequisites for any verdict
    concerns: list[str] = []  # problems with your own mail
    if days < t.readiness_min_days:
        blockers.append(
            f"Only {days} days of reports so far; {t.readiness_min_days} are needed "
            "for a reliable verdict."
        )
    if not config.senders:
        blockers.append(
            "No sending services are configured, so your own mail cannot be told apart "
            "from spoofing. List them under [[senders]] in the configuration."
        )
    elif rate is None:
        blockers.append(
            f"None of your configured senders appear in the last {t.readiness_min_days} "
            "days of reports."
        )
    elif rate < t.readiness_pass_rate:
        concerns.append(
            f"Only {rate:.1f}% of mail from your own services passes DMARC "
            f"(needed: {t.readiness_pass_rate:.1f}%)."
        )
    for issue in _sender_issues(domain, window, classes, t.known_sender_fail_min_messages):
        concerns.append(
            f"{issue.sender} still fails DMARC ({issue.failed:,} messages): "
            f"fix its {issue.mechanism}."
        )

    p, pct = policy.p, policy.pct
    sp_note = ""
    if policy.sp is not None and _rank(policy.sp) < _rank(p):
        sp_note = f" Note: subdomains use the weaker sp={policy.sp.value}."
    if p is Disposition.REJECT and pct >= 100:
        advice = "Fully protected: p=reject applies to all mail. Keep an eye on these summaries."
        if concerns:
            advice += " Some of your own mail is failing and may be rejected; see below."
        return Readiness(
            verdict=ReadinessVerdict.ENFORCED,
            advice=advice + sp_note,
            next_step=None,
            legit_pass_rate=rate,
            legit_messages=legit_total,
            days_of_data=days,
            blockers=tuple(concerns),
        )
    if pct < 100:
        next_step = "pct=100"
        ready_advice = (
            f"Ready to raise pct from {pct} to 100 (keep p={p.value}). If you prefer, "
            "go in steps (for example 50, then 100) a week apart."
        )
    elif p is Disposition.NONE:
        next_step = "p=quarantine"
        ready_advice = (
            f"Ready to move to p=quarantine. Change the TXT record at _dmarc.{domain} from "
            "p=none to p=quarantine; to be careful start with pct=25 and raise it to 100 "
            "over a few weeks while watching these summaries."
        )
    else:
        next_step = "p=reject"
        ready_advice = (
            f"Ready to move to p=reject. Change the TXT record at _dmarc.{domain} from "
            "p=quarantine to p=reject; to be careful start with pct=25 and raise it to 100 "
            "over a few weeks."
        )
    blockers += concerns
    if blockers:
        return Readiness(
            verdict=ReadinessVerdict.NOT_READY,
            advice=(
                f"Not ready to move to {next_step} yet (currently p={p.value}, pct={pct})."
                + sp_note
            ),
            next_step=next_step,
            legit_pass_rate=rate,
            legit_messages=legit_total,
            days_of_data=days,
            blockers=tuple(blockers),
        )
    return Readiness(
        verdict=ReadinessVerdict.READY,
        advice=ready_advice + sp_note,
        next_step=next_step,
        legit_pass_rate=rate,
        legit_messages=legit_total,
        days_of_data=days,
    )


def _actions(
    config: Config, domains: Sequence[DomainStats], history: dict[str, datetime | None]
) -> tuple[str, ...]:
    actions: list[str] = []
    for d in domains:
        if d.current.messages == 0 and d.domain in config.domains:
            if history.get(d.domain) is None:
                actions.append(
                    f"No reports received for {d.domain} yet: make sure its DMARC record "
                    f"(TXT at _dmarc.{d.domain}) has rua=mailto: pointing to the report mailbox."
                )
            else:
                actions.append(
                    f"No reports received for {d.domain} this week: check that the DMARC "
                    "record's rua= address still points to the report mailbox."
                )
    issues = sorted(
        (i for d in domains for i in d.sender_issues), key=lambda i: (-i.failed, i.sender)
    )
    for issue in issues:
        actions.append(
            f"Fix {issue.mechanism} for {issue.sender} on {issue.domain} "
            f"({issue.failed:,} messages failed)."
        )
    minimum = config.thresholds.new_source_min_messages
    unknown = sorted(
        ((u, d.domain) for d in domains for u in d.unknown_failing if u.failed >= minimum),
        key=lambda pair: (-pair[0].failed, pair[0].ip, pair[1]),
    )
    for u, domain in unknown[:MAX_ACTION_SOURCES]:
        name = f" ({u.rdns})" if u.rdns else ""
        actions.append(
            f"Identify or ignore source {u.ip}{name}: {u.failed:,} messages failing "
            f"DMARC for {domain}. Add it as a sender if it is yours."
        )
    if len(unknown) > MAX_ACTION_SOURCES:
        actions.append(
            f"... and {len(unknown) - MAX_ACTION_SOURCES} more unknown sources failing "
            "DMARC (listed below)."
        )
    ready = [d for d in domains if d.readiness.verdict is ReadinessVerdict.READY]
    for d in ready:
        actions.append(f"Tighten the DMARC policy of {d.domain}: {d.readiness.next_step}.")
    if not ready:
        if actions:
            actions.append("No DMARC record changes needed.")
        else:
            actions.append("Nothing to do: your own mail passes and no DMARC changes are needed.")
    return tuple(actions)


def weekly_stats(analyzer: Analyzer, start: datetime, end: datetime) -> WeeklyStats:
    config, store = analyzer.config, analyzer.store
    t = config.thresholds
    span = end - start
    prev_start = start - span
    ready_start = end - timedelta(days=t.readiness_min_days)
    query_start = min(prev_start, ready_start)

    records = [
        r for r in store.records_for_period(query_start, end) if config.monitors(r.policy_domain)
    ]
    reports = [
        r for r in store.reports_for_period(prev_start, end) if config.monitors(r.policy_domain)
    ]
    current = [r for r in records if r.date_begin >= start]
    rdns = analyzer.enricher.lookup_many(ips_by_volume(current), end)
    classes = classify_all(records, rdns, config.senders)

    names = set(config.domains)
    names.update(r.policy_domain for r in records if r.date_begin >= prev_start)
    names.update(r.policy_domain for r in reports)

    domains: list[DomainStats] = []
    history: dict[str, datetime | None] = {}
    for name in sorted(names, key=lambda n: (n not in config.domains, n)):
        cur = [r for r in current if r.policy_domain == name]
        mine = [r for r in records if r.policy_domain == name]
        prev = [r for r in mine if prev_start <= r.date_begin < start]
        window = [r for r in mine if r.date_begin >= ready_start]
        cur_reports = [r for r in reports if r.policy_domain == name and r.date_begin >= start]
        prev_reports = [r for r in reports if r.policy_domain == name and r.date_begin < start]
        seen = store.policy_history(name)
        first_seen = min((s.first_date_begin for s in seen), default=None)
        history[name] = first_seen
        if cur_reports:
            policy: PolicyPublished | None = max(
                cur_reports, key=lambda r: (r.date_begin, r.received_at, r.row_id)
            ).policy
        elif seen:
            policy = max(seen, key=lambda s: (s.last_date_begin, s.last_received_at)).policy
        else:
            policy = None
        unknown = _unknown_failing(cur, classes, rdns)
        domains.append(
            DomainStats(
                domain=name,
                current=figures(cur, cur_reports),
                previous=figures(prev, prev_reports),
                policy=policy,
                readiness=readiness(config, name, policy, window, classes, first_seen, end),
                top_sources=_top_sources(cur, classes, rdns),
                unknown_failing=tuple(unknown[:TOP_UNKNOWN]),
                unknown_failing_total=len(unknown),
                sender_issues=tuple(
                    _sender_issues(name, cur, classes, t.known_sender_fail_min_messages)
                ),
            )
        )
    week_reports = [r for r in reports if r.date_begin >= start]
    return WeeklyStats(
        start=start,
        end=end,
        domains=tuple(domains),
        total=figures(current, week_reports),
        previous_total=figures(
            [r for r in records if prev_start <= r.date_begin < start],
            [r for r in reports if r.date_begin < start],
        ),
        actions=_actions(config, domains, history),
    )
