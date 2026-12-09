"""Daily anomaly rules. Each rule is a pure function of a ``RuleContext``.

Windows (``now`` is the time of the daily run):

* **recent**: records of reports *received* in ``[now - RECENT_WINDOW, now)`` (48 h) whose
  period ended no more than ``STALE_AFTER`` (7 days) before ``now``. Using the receive time
  means a late report is still looked at once; the 48 h overlap means a daily run that was
  missed or ran early does not lose anything, and findings simply keep the same key on the
  second day. Old reports that arrive late (e.g. a mailbox backfill on first install) are
  history, not news, and go to the baseline instead.
* **baseline**: records of reports whose period *began* in
  ``[now - RECENT_WINDOW - baseline_days, now)``, minus the recent reports.

Keys are built only from the rule, the domain and a stable subject (sender name, source
group, reporter, policy change), so an ongoing issue yields the same key every day.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from dmarc_parser.analysis.classify import (
    SourceClass,
    clip,
    describe_failure,
    diagnose_sender,
    domain_matches,
    source_group,
    source_label,
)
from dmarc_parser.analysis.enrich import RdnsInfo
from dmarc_parser.config import Config
from dmarc_parser.models import (
    Disposition,
    Finding,
    PolicyPublished,
    RecordRow,
    ReporterActivity,
    ReportRow,
    Severity,
    SourceCategory,
)

RECENT_WINDOW = timedelta(hours=48)
STALE_AFTER = timedelta(days=7)
NEW_SOURCE_WINDOW = timedelta(days=4)
MAX_GROUP_FINDINGS = 5  # per domain; further new unknown sources are summarised in one finding
POLICY_PREVIOUS_SAMPLE = 5  # latest baseline reports that define the "previous" policy

_RANK = {Disposition.NONE: 0, Disposition.QUARANTINE: 1, Disposition.REJECT: 2}


@dataclass(frozen=True, slots=True)
class RuleContext:
    config: Config
    now: datetime
    recent: Sequence[RecordRow]
    baseline: Sequence[RecordRow]
    classes: dict[str, SourceClass]  # source IP -> class
    rdns: dict[str, RdnsInfo | None]
    recent_reports: Sequence[ReportRow] = ()  # reports behind ``recent``
    baseline_reports: Sequence[ReportRow] = ()  # reports behind ``baseline``
    activity: Sequence[ReporterActivity] = ()
    latest_received: dict[str, datetime] = field(default_factory=dict)

    def cls(self, ip: str) -> SourceClass:
        return self.classes.get(ip, SourceClass(SourceCategory.UNKNOWN))

    def fmt_date(self, when: datetime) -> str:
        local = when.astimezone(self.config.timezone)
        return f"{local.day} {local:%b %Y}"


def _pct(value: float) -> str:
    return f"{value:.1f}%"


def _by(records: Iterable[RecordRow], key: Any) -> dict[Any, list[RecordRow]]:
    out: dict[Any, list[RecordRow]] = {}
    for rec in records:
        out.setdefault(key(rec), []).append(rec)
    return out


def _total(records: Iterable[RecordRow]) -> int:
    return sum(r.count for r in records)


def _failed(records: Iterable[RecordRow]) -> int:
    return sum(r.count for r in records if not r.dmarc_pass)


def _policy_note(records: Sequence[RecordRow]) -> str:
    """Say whether failing mail was delivered, quarantined or rejected."""
    disp = Counter[Disposition]()
    for r in records:
        if not r.dmarc_pass:
            disp[r.disposition] += r.count
    if not disp:
        return ""
    if set(disp) == {Disposition.NONE}:
        return "Receivers delivered them normally because your policy does not block anything."
    parts = [
        f"{n:,} {d.value}d" if d is not Disposition.NONE else f"{n:,} delivered"
        for d, n in sorted(disp.items(), key=lambda kv: _RANK[kv[0]])
    ]
    return "Receivers handled them as follows: " + ", ".join(parts) + "."


# --------------------------------------------------------------------------
# 1. Known sender failing
# --------------------------------------------------------------------------


def known_sender_failing(ctx: RuleContext) -> list[Finding]:
    """A configured sender has ``known_sender_fail_min_messages``+ recent DMARC failures."""
    minimum = ctx.config.thresholds.known_sender_fail_min_messages
    known = [r for r in ctx.recent if ctx.cls(r.source_ip).category is SourceCategory.KNOWN]
    findings = []
    groups = _by(known, lambda r: (r.policy_domain, ctx.cls(r.source_ip).sender or ""))
    for (domain, sender), records in sorted(groups.items()):
        issue = diagnose_sender(sender, domain, records)
        if issue is None or issue.failed < minimum:
            continue
        blocked = any(not r.dmarc_pass and r.disposition is not Disposition.NONE for r in records)
        detail = (
            f"{issue.failed:,} of {issue.messages:,} messages that {sender} sent as {domain} "
            f"in the last two days failed DMARC. What we saw: {'; '.join(issue.problems)}. "
            f"{_policy_note(records)} What to do: {issue.fix}"
        )
        findings.append(
            Finding(
                rule="known_sender_failing",
                severity=Severity.CRITICAL if blocked else Severity.WARNING,
                title=f"{sender} is failing DMARC for {domain}",
                detail=" ".join(detail.split()),
                key=f"known_sender_failing:{domain}:{sender}",
                domain=domain,
                data={
                    "sender": sender,
                    "messages": issue.messages,
                    "failed": issue.failed,
                    "mechanism": issue.mechanism,
                    "problems": list(issue.problems),
                    "action": f"Fix {issue.mechanism} for {sender} on {domain}",
                },
            )
        )
    return findings


# --------------------------------------------------------------------------
# 2. New unknown source
# --------------------------------------------------------------------------


def new_unknown_source(ctx: RuleContext) -> list[Finding]:
    """Unknown sources that are new and send failing mail.

    "New" means the earliest report period in which the (domain, IP) appears, within the
    whole look-back (baseline + recent), started less than ``NEW_SOURCE_WINDOW`` (4 days)
    ago. That keeps the same source "new" for two or three daily runs, so its key is
    stable, while anything seen earlier in the baseline is not new.

    New IPs are grouped (confirmed rDNS organisational domain, else /24 or /48). A group
    with ``new_source_min_messages``+ failing messages gets its own finding, at most
    ``MAX_GROUP_FINDINGS`` per domain; everything else that is new, unknown and failing is
    summed into one ``...:other`` finding if that sum reaches the threshold. Unknown
    sources whose mail passes DMARC raise nothing (they show up in the weekly summary).
    """
    minimum = ctx.config.thresholds.new_source_min_messages
    first_seen: dict[tuple[str, str], datetime] = {}
    for r in (*ctx.baseline, *ctx.recent):
        pair = (r.policy_domain, r.source_ip)
        if pair not in first_seen or r.date_begin < first_seen[pair]:
            first_seen[pair] = r.date_begin
    new_since = ctx.now - NEW_SOURCE_WINDOW
    candidates = [
        r
        for r in ctx.recent
        if ctx.cls(r.source_ip).category is SourceCategory.UNKNOWN
        and first_seen[(r.policy_domain, r.source_ip)] >= new_since
    ]
    findings: list[Finding] = []
    for domain, records in sorted(_by(candidates, lambda r: r.policy_domain).items()):
        groups: dict[str, tuple[str, list[RecordRow]]] = {}
        for rec in records:
            key, label = source_group(rec.source_ip, ctx.rdns.get(rec.source_ip))
            groups.setdefault(key, (label, []))[1].append(rec)
        ranked = sorted(groups.items(), key=lambda kv: (-_failed(kv[1][1]), kv[0]))
        rest: list[RecordRow] = []
        rest_groups = 0
        emitted = 0
        for gkey, (label, recs) in ranked:
            failed = _failed(recs)
            if failed == 0:
                continue
            if failed >= minimum and emitted < MAX_GROUP_FINDINGS:
                findings.append(_new_source_finding(ctx, domain, gkey, label, recs))
                emitted += 1
            else:
                rest.extend(recs)
                rest_groups += 1
        if _failed(rest) >= minimum:
            findings.append(_scattered_finding(ctx, domain, rest, rest_groups))
    return findings


def _ips_text(ctx: RuleContext, records: Sequence[RecordRow], limit: int = 3) -> str:
    per_ip = Counter[str]()
    for r in records:
        per_ip[r.source_ip] += r.count
    ips = sorted(per_ip, key=lambda ip: (-per_ip[ip], ip))
    shown = ", ".join(source_label(ip, ctx.rdns.get(ip)) for ip in ips[:limit])
    return shown + (f" and {len(ips) - limit} more" if len(ips) > limit else "")


def _new_source_finding(
    ctx: RuleContext, domain: str, gkey: str, label: str, records: Sequence[RecordRow]
) -> Finding:
    failed = _failed(records)
    ips = sorted({r.source_ip for r in records})
    froms = sorted({clip(r.header_from) for r in records})
    detail = (
        f"{failed:,} messages using {domain} as the sender failed DMARC and came from "
        f"{_ips_text(ctx, records)}. This source has not sent as {domain} in the last "
        f"{ctx.config.thresholds.baseline_days} days and is not one of your configured senders. "
        f"What failed: {describe_failure(records)}. {_policy_note(records)} "
        "This is most likely someone spoofing your domain, or a service you use that "
        "has not been set up yet. What to do: if you recognise it (for example a new "
        "newsletter, shop or invoicing tool), add it as a sender in the configuration and "
        "set up DKIM for it there; if not, no action is needed now: a stricter DMARC "
        "policy (quarantine or reject) will stop such mail."
    )
    return Finding(
        rule="new_unknown_source",
        severity=Severity.WARNING,
        title=f"Unknown source sending as {domain}: {label}",
        detail=" ".join(detail.split()),
        key=f"new_unknown_source:{domain}:{gkey}",
        domain=domain,
        data={
            "group": gkey,
            "ips": ips[:20],
            "ip_count": len(ips),
            "messages": _total(records),
            "failed": failed,
            "header_from": froms[:5],
            "rdns": {ip: info.hostname for ip in ips[:20] if (info := ctx.rdns.get(ip))},
            "action": f"Identify or ignore new source {label} ({failed:,} failing messages)",
        },
    )


def _scattered_finding(
    ctx: RuleContext, domain: str, records: Sequence[RecordRow], groups: int
) -> Finding:
    failed = _failed(records)
    ips = {r.source_ip for r in records}
    detail = (
        f"{failed:,} further messages using {domain} as the sender failed DMARC and came from "
        f"{len(ips):,} other new, unknown servers ({groups:,} networks), for example "
        f"{_ips_text(ctx, records)}. Mail from many unrelated servers at once usually means "
        f"a spam run forging your address. {_policy_note(records)} What to do: nothing "
        "unless you recognise them; a stricter DMARC policy (quarantine or reject) stops this."
    )
    return Finding(
        rule="new_unknown_source",
        severity=Severity.WARNING,
        title=f"Many unknown servers sending as {domain}",
        detail=" ".join(detail.split()),
        key=f"new_unknown_source:{domain}:other",
        domain=domain,
        data={
            "group": "other",
            "ip_count": len(ips),
            "network_count": groups,
            "messages": _total(records),
            "failed": failed,
            "action": (
                f"Likely spoofing: {len(ips):,} unknown servers sent {failed:,} failing "
                f"messages as {domain}; no action unless you recognise them"
            ),
        },
    )


# --------------------------------------------------------------------------
# 3. Fail-rate spike
# --------------------------------------------------------------------------


def fail_rate_spike(ctx: RuleContext) -> list[Finding]:
    """Per domain: recent fail rate >= baseline rate + ``fail_rate_spike_points``.

    Both windows need ``fail_rate_min_messages``+ messages. Forwarder-like sources are left
    out of both rates, so forwarding noise cannot cause a spike.
    """
    t = ctx.config.thresholds

    def direct(records: Iterable[RecordRow]) -> list[RecordRow]:
        return [r for r in records if ctx.cls(r.source_ip).category is not SourceCategory.FORWARDER]

    recent = _by(direct(ctx.recent), lambda r: r.policy_domain)
    base = _by(direct(ctx.baseline), lambda r: r.policy_domain)
    findings = []
    for domain, records in sorted(recent.items()):
        r_total, b_records = _total(records), base.get(domain, [])
        b_total = _total(b_records)
        if r_total < t.fail_rate_min_messages or b_total < t.fail_rate_min_messages:
            continue
        r_rate = 100.0 * _failed(records) / r_total
        b_rate = 100.0 * _failed(b_records) / b_total
        if r_rate - b_rate < t.fail_rate_spike_points:
            continue
        per_ip = Counter[str]()
        for r in records:
            if not r.dmarc_pass:
                per_ip[r.source_ip] += r.count
        top = sorted(per_ip, key=lambda ip: (-per_ip[ip], ip))[:3]
        tops = []
        for ip in top:
            c = ctx.cls(ip)
            who = c.sender if c.sender else source_label(ip, ctx.rdns.get(ip))
            tops.append(f"{who}: {per_ip[ip]:,}")
        detail = (
            f"{_pct(r_rate)} of {r_total:,} messages for {domain} failed DMARC in the last two "
            f"days, against {_pct(b_rate)} normally (previous {t.baseline_days} days). "
            f"Largest sources of failing mail: {'; '.join(tops)}. "
            "What to do: if a known service is among them, fix its DKIM/SPF setup (see the "
            "other items); unknown servers are most likely spoofing, which a stricter policy "
            "blocks."
        )
        findings.append(
            Finding(
                rule="fail_rate_spike",
                severity=Severity.WARNING,
                title=f"More mail for {domain} is failing DMARC ({_pct(b_rate)} -> {_pct(r_rate)})",
                detail=" ".join(detail.split()),
                key=f"fail_rate_spike:{domain}",
                domain=domain,
                data={
                    "recent_rate": round(r_rate, 2),
                    "baseline_rate": round(b_rate, 2),
                    "recent_messages": r_total,
                    "baseline_messages": b_total,
                    "recent_failed": _failed(records),
                    "top_sources": top,
                    "action": f"Check what is failing for {domain}",
                },
            )
        )
    return findings


# --------------------------------------------------------------------------
# 4. Policy changed
# --------------------------------------------------------------------------


def _effective(p: PolicyPublished) -> tuple[Disposition, Disposition, int, str, str]:
    return (p.p, p.sp or p.p, p.pct, p.adkim.value, p.aspf.value)


def _majority(reports: Sequence[ReportRow]) -> PolicyPublished:
    """Most common policy; ties go to the most recently begun report."""
    counts = Counter(_effective(r.policy) for r in reports)
    latest = {_effective(r.policy): i for i, r in enumerate(reports)}
    best = max(counts, key=lambda k: (counts[k], latest[k]))
    return next(r.policy for r in reversed(reports) if _effective(r.policy) == best)


def describe_policy(p: PolicyPublished) -> str:
    parts = [f"p={p.p.value}"]
    if p.sp is not None and p.sp is not p.p:
        parts.append(f"sp={p.sp.value}")
    if p.pct != 100:
        parts.append(f"pct={p.pct}")
    if p.adkim.value != "r":
        parts.append(f"adkim={p.adkim.value}")
    if p.aspf.value != "r":
        parts.append(f"aspf={p.aspf.value}")
    return "; ".join(parts)


def policy_changes(old: PolicyPublished, new: PolicyPublished) -> tuple[list[str], bool]:
    """Human-readable field changes and whether any of them weakens protection."""
    changes: list[str] = []
    weaker = False
    pairs = [("p", old.p, new.p)]
    if old.sp is not None or new.sp is not None:  # an absent sp just follows p
        pairs.append(("sp", old.sp or old.p, new.sp or new.p))
    for name, a, b in pairs:
        if a is not b:
            changes.append(f"{name}: {a.value} -> {b.value}")
            weaker |= _RANK[b] < _RANK[a]
    if old.pct != new.pct:
        changes.append(f"pct: {old.pct} -> {new.pct}")
        # pct only matters while p stays the same and enforces something: with a stricter p,
        # unsampled mail still gets the previous (lower) policy, so nothing is lost.
        weaker |= new.pct < old.pct and new.p is old.p and new.p is not Disposition.NONE
    for name, x, y in (("adkim", old.adkim, new.adkim), ("aspf", old.aspf, new.aspf)):
        if x is not y:
            changes.append(f"{name}: {x.value} -> {y.value}")
            weaker |= x.value == "s"
    return changes, weaker


def policy_changed(ctx: RuleContext) -> list[Finding]:
    """Majority policy in the recent reports differs from the majority policy of the latest
    ``POLICY_PREVIOUS_SAMPLE`` baseline reports (by period start).

    CRITICAL when any field weakens protection (p/sp lower, pct lower, strict -> relaxed),
    INFO when the change only tightens it.
    """

    def order(reports: Iterable[ReportRow]) -> dict[str, list[ReportRow]]:
        return _by_domain(sorted(reports, key=lambda r: (r.date_begin, r.received_at, r.row_id)))

    recent_by_domain = order(ctx.recent_reports)
    before_by_domain = order(ctx.baseline_reports)
    findings = []
    for domain, recent in sorted(recent_by_domain.items()):
        before = before_by_domain.get(domain, [])
        if not before:
            continue
        old = _majority(before[-POLICY_PREVIOUS_SAMPLE:])
        new = _majority(recent)
        changes, weaker = policy_changes(old, new)
        if not changes:
            continue
        since = min(r.received_at for r in recent if _effective(r.policy) == _effective(new))
        old_s, new_s = describe_policy(old), describe_policy(new)
        if weaker:
            advice = (
                "This makes it easier for others to send mail pretending to be you. If you "
                f"did not make this change, check the TXT record at _dmarc.{domain} and the "
                "login of your DNS provider right away."
            )
        else:
            advice = (
                "This tightens protection. If you made this change, nothing to do; watch the "
                "next digests for legitimate mail being blocked."
            )
        detail = (
            f"Reports received since {ctx.fmt_date(since)} show a different published DMARC "
            f'policy for {domain}: {", ".join(changes)} (was "{old_s}", now "{new_s}"). ' + advice
        )
        findings.append(
            Finding(
                rule="policy_changed",
                severity=Severity.CRITICAL if weaker else Severity.INFO,
                title=(
                    f"DMARC policy for {domain} was weakened"
                    if weaker
                    else f"DMARC policy for {domain} was tightened"
                ),
                detail=detail,
                key=f"policy_changed:{domain}:{old_s}->{new_s}",
                domain=domain,
                data={
                    "from": old_s,
                    "to": new_s,
                    "changes": changes,
                    "weakened": weaker,
                    "action": (
                        f"Check the DMARC record of {domain} (now {new_s})"
                        if weaker
                        else f"No action if you tightened {domain} on purpose"
                    ),
                },
            )
        )
    return findings


def _by_domain(reports: Iterable[ReportRow]) -> dict[str, list[ReportRow]]:
    out: dict[str, list[ReportRow]] = {}
    for r in reports:
        out.setdefault(r.policy_domain, []).append(r)
    return out


# --------------------------------------------------------------------------
# 5. Silent reporters / no reports at all
# --------------------------------------------------------------------------


def no_reports_at_all(ctx: RuleContext) -> list[Finding]:
    """No report about a configured domain (or its subdomains) received for
    ``silent_reporter_days``+ days. Never fires for a domain with no report history at all."""
    days = ctx.config.thresholds.silent_reporter_days
    findings = []
    for domain in ctx.config.domains:
        times = [t for d, t in ctx.latest_received.items() if domain_matches(d, [domain])]
        if not times:
            continue
        last = max(times)
        if ctx.now - last < timedelta(days=days):
            continue
        gap = (ctx.now - last).days
        detail = (
            f"No DMARC reports about {domain} have arrived since {ctx.fmt_date(last)} "
            f"({gap} days). Normally large mail providers send one every day. What to do: "
            f"check that the DMARC TXT record at _dmarc.{domain} still exists and its rua= "
            "address still points at the mailbox this service reads; check that the mailbox "
            "still receives mail (not full, password unchanged) and that this service can log "
            "in. If you simply sent no email in this period, you can ignore this."
        )
        findings.append(
            Finding(
                rule="no_reports_at_all",
                severity=Severity.WARNING,
                title=f"No DMARC reports for {domain} in {gap} days",
                detail=detail,
                key=f"no_reports_at_all:{domain}",
                domain=domain,
                data={
                    "last_received": last.isoformat(),
                    "days": gap,
                    "action": f"Check the DMARC record and report mailbox for {domain}",
                },
            )
        )
    return findings


def reporter_silent(ctx: RuleContext, quiet_domains: Iterable[str] = ()) -> list[Finding]:
    """A reporter that sent ``regular_reporter_min_reports``+ reports about a domain within
    ``baseline_days + silent_reporter_days`` has sent none for ``silent_reporter_days``.

    Skipped for domains already covered by ``no_reports_at_all`` (``quiet_domains``).
    """
    t = ctx.config.thresholds
    quiet = list(quiet_domains)
    findings = []
    for act in sorted(ctx.activity, key=lambda a: (a.policy_domain, a.org_name)):
        if domain_matches(act.policy_domain, quiet):
            continue
        if act.report_count < t.regular_reporter_min_reports:
            continue
        if ctx.now - act.last_received_at < timedelta(days=t.silent_reporter_days):
            continue
        org = clip(act.org_name)
        gap = (ctx.now - act.last_received_at).days
        detail = (
            f"{org} used to send DMARC reports about {act.policy_domain} regularly "
            f"({act.report_count} in the last {t.baseline_days + t.silent_reporter_days} days) "
            f"but none has arrived since {ctx.fmt_date(act.last_received_at)}. Other reporters "
            "are still sending, so your setup works. This usually just means less of your mail "
            f"went to {org}'s users. What to do: nothing, unless it continues for weeks."
        )
        findings.append(
            Finding(
                rule="reporter_silent",
                severity=Severity.INFO,
                title=f"{org} stopped sending reports for {act.policy_domain}",
                detail=detail,
                key=f"reporter_silent:{act.policy_domain}:{act.org_name[:100]}",
                domain=act.policy_domain,
                data={
                    "org_name": act.org_name,
                    "reports": act.report_count,
                    "days": gap,
                    "last_received": act.last_received_at.isoformat(),
                    "action": "None unless it continues",
                },
            )
        )
    return findings


def run_all(ctx: RuleContext) -> list[Finding]:
    no_reports = no_reports_at_all(ctx)
    findings = [
        *known_sender_failing(ctx),
        *new_unknown_source(ctx),
        *fail_rate_spike(ctx),
        *policy_changed(ctx),
        *no_reports,
        *reporter_silent(ctx, [f.domain for f in no_reports if f.domain]),
    ]
    return findings


__all__ = [
    "MAX_GROUP_FINDINGS",
    "NEW_SOURCE_WINDOW",
    "RECENT_WINDOW",
    "STALE_AFTER",
    "RuleContext",
    "fail_rate_spike",
    "known_sender_failing",
    "new_unknown_source",
    "no_reports_at_all",
    "policy_changed",
    "reporter_silent",
    "run_all",
]
