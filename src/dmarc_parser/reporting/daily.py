"""Daily anomaly digest: sent only when a finding or a WARNING+ event needs attention."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from dmarc_parser.config import Config
from dmarc_parser.models import Digest, Event, Finding, Severity
from dmarc_parser.reporting.text import Cleaner, heading, num, sanitize, stamp, wrap

MAX_ITEMS = 40
MAX_BREAKDOWN = 5
MAX_TODO = 10
TIMES = chr(0xD7)  # multiplication sign

_ORDER = {Severity.CRITICAL: 0, Severity.WARNING: 1, Severity.INFO: 2}
# Within a severity: the most actionable rules first.
_RULE_ORDER = {
    "policy_changed": 0,
    "known_sender_failing": 1,
    "no_reports_at_all": 2,
    "new_unknown_source": 3,
    "fail_rate_spike": 4,
    "reporter_silent": 5,
}
_TAG = {Severity.CRITICAL: "[URGENT]", Severity.WARNING: "[WARNING]", Severity.INFO: "[NOTE]"}

# kind -> (singular, plural, advice, data key used for the breakdown)
_EVENTS: dict[str, tuple[str, str, str, str | None]] = {
    "attachment_rejected": (
        "attachment rejected",
        "attachments rejected",
        "Unsafe or invalid attachments were discarded without being opened. Nothing to do "
        "unless this keeps happening for a reporter you trust.",
        "code",
    ),
    "foreign_domain": (
        "report about a domain you do not monitor",
        "reports about domains you do not monitor",
        "If you recently added a domain, add it to the configuration. Otherwise these may be "
        "forged reports and can be ignored; they were not stored.",
        "domain",
    ),
    "message_oversized": (
        "oversized message skipped",
        "oversized messages skipped",
        "Messages above the size limit were left unread. If they are real reports, raise "
        "limits.max_message_bytes.",
        None,
    ),
    "ingest_error": (
        "message could not be processed",
        "messages could not be processed",
        "An internal error occurred; the service log has the details.",
        None,
    ),
    "imap_error": (
        "mailbox connection problem",
        "mailbox connection problems",
        "Check the mailbox server name, user name and password (environment variable). "
        "The service keeps retrying.",
        None,
    ),
    "smtp_error": (
        "digest could not be sent",
        "digests could not be sent",
        "Check the outgoing mail (SMTP) settings and password. The service keeps retrying.",
        None,
    ),
    "recipient_refused": (
        "digest recipient refused by the mail server",
        "digest recipients refused by the mail server",
        "",
        "recipient",
    ),
    "imap_recovered": ("mailbox reachable again", "mailbox recoveries", "", None),
}


@dataclass(frozen=True, slots=True)
class _EventGroup:
    kind: str
    severity: Severity
    events: tuple[Event, ...]

    @property
    def count(self) -> int:
        return len(self.events)


def _group_events(events: Sequence[Event]) -> list[_EventGroup]:
    groups: dict[tuple[str, Severity], list[Event]] = {}
    for e in events:
        groups.setdefault((e.kind, e.severity), []).append(e)
    out = [_EventGroup(k, s, tuple(evs)) for (k, s), evs in groups.items()]
    out.sort(key=lambda g: (_ORDER[g.severity], -g.count, g.kind))
    return out


def _event_summary(group: _EventGroup, clean: Cleaner) -> tuple[str, list[str]]:
    singular, plural, advice, key = _EVENTS.get(
        group.kind, (sanitize(group.kind, 40), sanitize(group.kind, 40), "", None)
    )
    text = f"{num(group.count)} {singular if group.count == 1 else plural}"
    if key is not None:
        counts = Counter(clean(e.data.get(key, "?"), 40) for e in group.events)
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        parts = [f"{k} {TIMES}{n}" for k, n in ranked]
        extra = len(parts) - MAX_BREAKDOWN
        shown = ", ".join(parts[:MAX_BREAKDOWN]) + (f", +{extra} more" if extra > 0 else "")
        text += f" ({shown})"
    accounts = sorted({clean(e.account, 40) for e in group.events if e.account})
    lines: list[str] = []
    if accounts:
        lines.append(f"Mailbox: {', '.join(accounts[:3])}")
    if key is None:
        lines.append(f"Latest: {clean(group.events[-1].message, 160)}")
    if advice:
        lines.append(advice)
    return text, lines


def _domains_text(domains: Sequence[str]) -> str:
    shown = ", ".join(domains[:2])
    return shown + (f" +{len(domains) - 2} more" if len(domains) > 2 else "")


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def build_daily(
    findings: Sequence[Finding], events: Sequence[Event], *, config: Config, now: datetime
) -> Digest | None:
    """Compose the daily digest, or return None when nothing needs attention.

    INFO events never cause a digest on their own; they are listed under "Also noted"
    when one is sent anyway.
    """
    groups = _group_events(events)
    loud = [g for g in groups if g.severity is not Severity.INFO]
    quiet = [g for g in groups if g.severity is Severity.INFO]
    if not findings and not loud:
        return None

    clean = Cleaner(config.domains)
    ordered = sorted(
        findings,
        key=lambda f: (_ORDER[f.severity], f.domain or "", _RULE_ORDER.get(f.rule, 99), f.key),
    )
    attention = [f for f in ordered if f.severity is not Severity.INFO]
    notes = [f for f in ordered if f.severity is Severity.INFO]
    urgent = any(f.severity is Severity.CRITICAL for f in findings) or any(
        g.severity is Severity.CRITICAL for g in loud
    )
    domains: list[str] = []
    for f in ordered:
        name = sanitize(f.domain or "", 80)
        if name and name not in domains:
            domains.append(name)

    # -- subject -----------------------------------------------------------
    issues = len(attention) + len(loud)
    if attention:
        summary = (
            f"{_plural(issues, 'issue needs', 'issues need')} attention: {_domains_text(domains)}"
        )
    elif loud:
        summary = _plural(len(loud), "report processing problem", "report processing problems")
        if notes:
            summary += f", {_plural(len(notes), 'notice', 'notices')}"
    else:
        summary = f"{_plural(len(notes), 'notice', 'notices')}: {_domains_text(domains)}"
    if urgent:
        summary = "Urgent: " + summary
    subject = sanitize(f"{config.digest.subject_prefix} {summary}", 160)

    # -- body --------------------------------------------------------------
    tz = config.timezone
    lines = [f"DMARC daily check - {stamp(now, tz)}", ""]
    if issues:
        crit = sum(1 for f in attention if f.severity is Severity.CRITICAL)
        crit += sum(1 for g in loud if g.severity is Severity.CRITICAL)
        head = f"In short: {_plural(issues, 'thing needs', 'things need')} your attention"
        head += f" ({crit} urgent)." if crit else "."
    else:
        head = f"In short: nothing is broken; {_plural(len(notes), 'notice', 'notices')} below."
    lines += wrap(head, "")
    lines.append("")

    todo: list[str] = []
    for f in attention:
        action = clean(f.data.get("action") or f.title, 150)
        todo.append(("URGENT: " if f.severity is Severity.CRITICAL else "") + action)
    if loud:
        todo.append("Look at the report-processing problems listed below.")
    if todo:
        lines += heading("What to do")
        for i, item in enumerate(todo[:MAX_TODO], 1):
            lines += wrap(item, f"  {i}. ", " " * (len(str(i)) + 4))
        if len(todo) > MAX_TODO:
            lines.append(f"  ... and {len(todo) - MAX_TODO} more (see below)")
        lines.append("")

    # Only findings count against the cap: the most severe come first, and those that do
    # not fit stay pending and lead a later digest. Events are already grouped by kind,
    # so they are few and are always listed (they are reported once and never again).
    shown_keys = {f.key for f in ordered[:MAX_ITEMS]}
    hidden = len(ordered) - len(shown_keys)

    by_domain: dict[str, list[Finding]] = {}
    for f in ordered:
        by_domain.setdefault(f.domain or "", []).append(f)
    domain_order = sorted(
        by_domain, key=lambda d: (min(_ORDER[f.severity] for f in by_domain[d]), d == "", d)
    )
    for dom in domain_order:
        section: list[str] = []
        for f in by_domain[dom]:
            if f.key not in shown_keys:
                continue
            section += wrap(f"{_TAG[f.severity]} {clean(f.title, 160)}", "", "  ")
            section += wrap(clean(f.detail, 2000))
            section.append("")
        if section:
            lines += heading(clean(dom, 80) if dom else "General")
            lines += section

    loud_lines: list[str] = []
    for g in loud:
        text, extra = _event_summary(g, clean)
        loud_lines += wrap(f"{_TAG[g.severity]} {text}", "", "  ")
        for line in extra:
            loud_lines += wrap(line)
        loud_lines.append("")
    if loud_lines:
        lines += heading("Report processing")
        lines += loud_lines

    quiet_lines: list[str] = []
    for g in quiet:
        text, _ = _event_summary(g, clean)
        quiet_lines += wrap(text, "  - ", "    ")
    if quiet_lines:
        lines += heading("Also noted")
        lines += quiet_lines
        lines.append("")

    if hidden:
        more = _plural(hidden, "more finding is", "more findings are")
        lines += wrap(f"... and {more} not shown here; the next daily digest will list them.", "")
        lines.append("")

    lines += [
        "--",
        "Sent by dmarc-parser. An ongoing issue is repeated at most once a week.",
    ]
    return Digest(
        subject=subject,
        body="\n".join(lines) + "\n",
        finding_keys=tuple(f.key for f in ordered[:MAX_ITEMS]),
    )
