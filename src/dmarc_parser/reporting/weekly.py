"""Weekly summary: always sent, so it doubles as a heartbeat."""

from __future__ import annotations

from datetime import datetime, timedelta

from dmarc_parser.config import Config
from dmarc_parser.models import (
    Digest,
    DomainStats,
    PeriodFigures,
    PolicyPublished,
    SourceCategory,
    SourceSummary,
    WeeklyStats,
)
from dmarc_parser.reporting.text import (
    Cleaner,
    day,
    day_range,
    heading,
    num,
    pct,
    points,
    sanitize,
    table,
    wrap,
)


def _policy(p: PolicyPublished | None) -> str:
    if p is None:
        return "unknown"
    text = f"p={p.p.value}"
    if p.sp is not None and p.sp is not p.p:
        text += f" sp={p.sp.value}"
    if p.pct != 100:
        text += f" pct={p.pct}"
    return text


def _source_label(s: SourceSummary, clean: Cleaner) -> str:
    if s.category is SourceCategory.KNOWN:
        return clean(s.label, 40)
    if s.category is SourceCategory.FORWARDER:
        return f"{s.label} ({s.ip_count} servers)" if s.ip_count != 1 else s.label
    ip = sanitize(s.ip or s.label, 45)
    if s.rdns:
        mark = "" if s.rdns_confirmed else "?"
        return f"{ip} {clean(s.rdns, 60)}{mark}"
    return ip


def _figures_table(cur: PeriodFigures, prev: PeriodFigures) -> list[str]:
    rows = [
        ["Messages", num(cur.messages), num(prev.messages)],
        ["Passing DMARC", pct(cur.pass_rate), pct(prev.pass_rate)],
        ["DKIM aligned", pct(cur.dkim_rate), pct(prev.dkim_rate)],
        ["SPF aligned", pct(cur.spf_rate), pct(prev.spf_rate)],
        [
            "Delivered / quar. / rej.",
            "/".join(num(cur.dispositions.get(k, 0)) for k in ("none", "quarantine", "reject")),
            "/".join(num(prev.dispositions.get(k, 0)) for k in ("none", "quarantine", "reject")),
        ],
        [
            "Reports (reporters)",
            f"{cur.reports} ({cur.reporters})",
            f"{prev.reports} ({prev.reporters})",
        ],
    ]
    return table(["", "This week", "Previous"], rows, right=[False, True, True])


def _domain_section(d: DomainStats, clean: Cleaner, config: Config) -> list[str]:
    name = clean(d.domain, 80)
    lines = heading(name)
    lines.append(f"  Published policy: {_policy(d.policy)}")
    lines.append("")
    lines += _figures_table(d.current, d.previous)
    lines.append("")

    r = d.readiness
    lines += wrap(f"Policy readiness: {clean(r.advice, 400)}", "  ", "    ")
    if r.legit_pass_rate is not None:
        lines += wrap(
            f"Your own services: {pct(r.legit_pass_rate)} of {num(r.legit_messages)} messages "
            f"passing over the last {config.thresholds.readiness_min_days} days.",
            "    ",
        )
    for b in r.blockers:
        lines += wrap(clean(b, 300), "    - ", "      ")
    lines.append("")

    if d.sender_issues:
        lines.append("  Your senders with problems")
        for issue in d.sender_issues:
            lines += wrap(
                f"{clean(issue.sender, 40)}: {num(issue.failed)} of {num(issue.messages)} "
                f"messages failed. {clean('; '.join(issue.problems), 400)}.",
                "  - ",
                "    ",
            )
            lines += wrap(f"Fix: {clean(issue.fix, 400)}", "    ")
        lines.append("")

    if d.top_sources:
        lines.append("  Top sources (? = name not verified)")
        rows = [[_source_label(s, clean), num(s.messages), pct(s.pass_rate)] for s in d.top_sources]
        lines += table(
            ["Sender", "Messages", "Passing"],
            rows,
            right=[False, True, True],
            indent="    ",
            max_first=44,
        )
        lines.append("")

    if d.unknown_failing:
        title = "  Unknown sources failing DMARC (please identify)"
        if d.unknown_failing_total > len(d.unknown_failing):
            title += f": top {len(d.unknown_failing)} of {d.unknown_failing_total}"
        lines.append(title)
        for u in d.unknown_failing:
            host = ""
            if u.rdns:
                host = " " + clean(u.rdns, 70) + ("" if u.rdns_confirmed else " (unverified)")
            lines += wrap(f"{sanitize(u.ip, 45)}{host}", "  - ", "    ")
            froms = ", ".join(clean(h, 60) for h in u.header_from) or "-"
            lines += wrap(
                f"{num(u.failed)} of {num(u.messages)} failed ({clean(u.failure, 120)}); "
                f"From: {froms}",
                "    ",
            )
        lines += wrap(
            "If one of these is a service you use, add it under [[senders]] in the "
            "configuration and set up DKIM for it. Otherwise it is probably someone "
            "forging your address.",
            "    ",
        )
        lines.append("")
    return lines


def build_weekly(stats: WeeklyStats, *, config: Config, now: datetime) -> Digest:
    clean = Cleaner(config.domains)
    tz = config.timezone
    # The week usually ends at the send time on the digest day; name the last full day.
    last = max(stats.start, stats.end - timedelta(days=1))
    span = day_range(stats.start, last, tz)
    total = stats.total
    verdict = f"{pct(total.pass_rate)} passing" if total.messages else "no reports received"
    subject = sanitize(f"{config.digest.subject_prefix} Weekly summary {span}: {verdict}", 160)

    lines = [
        f"DMARC weekly summary: {day(stats.start, tz, year=False)} to {day(last, tz)} ({tz.key})",
        "",
    ]
    lines += heading("In short")
    if total.messages:
        line = (
            f"{pct(total.pass_rate)} of {num(total.messages)} messages sent as your domains "
            "passed DMARC"
        )
        if stats.previous_total.messages:
            line += f" (previous week: {pct(stats.previous_total.pass_rate)})"
        lines += wrap(line + ".")
        failing = total.messages - total.dmarc_pass
        if failing:
            lines += wrap(
                f"{num(failing)} failed. Failing mail is mostly spoofing or forwarding; "
                "the list below says what needs you."
            )
    else:
        lines += wrap(
            "No DMARC reports arrived this week. If you sent email this week, the reporting "
            "address in your DMARC record or the report mailbox may be broken."
        )
    lines.append("")

    lines += heading("What to do")
    for i, action in enumerate(stats.actions, 1):
        lines += wrap(clean(action, 300), f"  {i}. ", " " * (len(str(i)) + 4))
    lines.append("")

    if stats.domains:
        lines += heading("Overview")
        rows = []
        for d in stats.domains:
            rows.append(
                [
                    clean(d.domain, 80),
                    num(d.current.messages),
                    pct(d.current.pass_rate),
                    points(d.current.pass_rate, d.previous.pass_rate),
                    _policy(d.policy),
                ]
            )
        lines += table(
            ["Domain", "Messages", "Passing", "Change", "Policy"],
            rows,
            right=[False, True, True, True, False],
        )
        lines.append("")
        for d in stats.domains:
            lines += _domain_section(d, clean, config)

    lines.append("--")
    lines += wrap(
        f"Sent by dmarc-parser on {day(now, tz)}. This summary is sent every week, "
        "even when all is well.",
        "",
    )
    return Digest(subject=subject, body="\n".join(lines) + "\n")
