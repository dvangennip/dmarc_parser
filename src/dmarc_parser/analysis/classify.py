"""Who sent this mail? Map source IPs to configured senders, forwarders, or unknown.

A source (one IP) is classified from all of its records plus its reverse DNS:

1. **Known sender** if it matches a configured ``SenderConfig`` on ANY of:
   * the IP lies in one of ``ip_ranges``;
   * its *forward-confirmed* rDNS name equals or ends with ``"." + suffix`` for one of
     ``rdns_suffixes`` (an unconfirmed PTR name is attacker-controlled and never counts);
   * a DKIM signature that *passed* has a domain equal to / under one of ``dkim_domains``;
   * an SPF check that *passed* was for a domain equal to / under one of
     ``envelope_domains``. A bare envelope-from is not enough: it is chosen freely by
     whoever sends the message, so a spoofer could otherwise claim to be a known sender.
   Senders are tried in configuration order; the first match wins.
2. **Forwarder-like** if at least half of its messages look relayed: DKIM aligned and
   passing while SPF fails (the signature survived, the forwarding server is not in your
   SPF record), or the reporter gave a forwarding override reason.
3. **Unknown** otherwise.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from dmarc_parser.analysis.enrich import RdnsInfo
from dmarc_parser.config import SenderConfig
from dmarc_parser.models import (
    AlignResult,
    DkimResult,
    RecordRow,
    SenderIssue,
    SourceCategory,
    SpfResult,
)

FORWARD_REASONS = frozenset({"forwarded", "mailing_list", "trusted_forwarder"})
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go"})


@dataclass(frozen=True, slots=True)
class SourceClass:
    category: SourceCategory
    sender: str | None = None  # configured sender name when KNOWN


UNKNOWN = SourceClass(SourceCategory.UNKNOWN)
FORWARDER = SourceClass(SourceCategory.FORWARDER)


def clip(value: object, limit: int = 64) -> str:
    """Make an untrusted value safe to embed in a sentence: printable, one line, bounded.

    The reporting layer sanitises everything again; this only keeps analysis output tidy.
    """
    text = "".join(c if c.isprintable() else " " for c in str(value))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def domain_matches(domain: str | None, suffixes: Iterable[str]) -> bool:
    if not domain:
        return False
    d = domain.lower().rstrip(".")
    return any(d == s or d.endswith("." + s) for s in suffixes)


def base_domain(host: str) -> str:
    """Approximate organisational domain: last two labels, three for ``co.uk``-style names."""
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def aligned(domain: str | None, header_from: str) -> bool:
    """Relaxed alignment approximation (same organisational domain)."""
    return bool(domain) and base_domain(domain or "") == base_domain(header_from)


def is_forwarded(rec: RecordRow) -> bool:
    if any(r.type.lower() in FORWARD_REASONS for r in rec.reasons):
        return True
    return rec.dkim_aligned is AlignResult.PASS and rec.spf_aligned is AlignResult.FAIL


def sender_matches(
    sender: SenderConfig, ip: str, records: Sequence[RecordRow], rdns: RdnsInfo | None
) -> bool:
    if sender.ip_ranges:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            addr = None
        if addr is not None and any(
            addr.version == net.version and addr in net for net in sender.ip_ranges
        ):
            return True
    if rdns is not None and rdns.confirmed and domain_matches(rdns.hostname, sender.rdns_suffixes):
        return True
    for rec in records:
        if sender.dkim_domains and any(
            a.result is DkimResult.PASS and domain_matches(a.domain, sender.dkim_domains)
            for a in rec.dkim_auth
        ):
            return True
        if sender.envelope_domains and any(
            a.result is SpfResult.PASS and domain_matches(a.domain, sender.envelope_domains)
            for a in rec.spf_auth
        ):
            return True
    return False


def classify_source(
    ip: str,
    records: Sequence[RecordRow],
    rdns: RdnsInfo | None,
    senders: Sequence[SenderConfig],
) -> SourceClass:
    for sender in senders:
        if sender_matches(sender, ip, records, rdns):
            return SourceClass(SourceCategory.KNOWN, sender.name)
    total = sum(r.count for r in records)
    relayed = sum(r.count for r in records if is_forwarded(r))
    if total > 0 and relayed * 2 >= total:
        return FORWARDER
    return UNKNOWN


def classify_all(
    records: Iterable[RecordRow],
    rdns: dict[str, RdnsInfo | None],
    senders: Sequence[SenderConfig],
) -> dict[str, SourceClass]:
    by_ip: dict[str, list[RecordRow]] = {}
    for rec in records:
        by_ip.setdefault(rec.source_ip, []).append(rec)
    return {
        ip: classify_source(ip, recs, rdns.get(ip), senders) for ip, recs in sorted(by_ip.items())
    }


def ips_by_volume(records: Iterable[RecordRow]) -> list[str]:
    """Distinct source IPs, highest message count first (ties by IP), for lookup priority."""
    volume: dict[str, int] = {}
    for r in records:
        volume[r.source_ip] = volume.get(r.source_ip, 0) + r.count
    return sorted(volume, key=lambda ip: (-volume[ip], ip))


def source_group(ip: str, rdns: RdnsInfo | None) -> tuple[str, str]:
    """Group key and label so one operator's many IPs make one finding.

    Confirmed rDNS groups by organisational domain; otherwise IPv4 by /24, IPv6 by /48.
    """
    if rdns is not None and rdns.confirmed:
        base = base_domain(rdns.hostname)
        return f"rdns:{base}", f"servers under {base}"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return f"ip:{ip}", ip
    prefix = 24 if addr.version == 4 else 48
    net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    return f"net:{net}", f"network {net}"


def source_label(ip: str, rdns: RdnsInfo | None) -> str:
    if rdns is None:
        return ip
    suffix = "" if rdns.confirmed else ", unverified name"
    return f"{ip} ({rdns.hostname}{suffix})"


def describe_failure(records: Iterable[RecordRow]) -> str:
    """Short plain-English summary of why failing records failed, e.g. "SPF fail, no DKIM"."""
    spf: set[str] = set()
    dkim: set[str] = set()
    for rec in records:
        if rec.dmarc_pass:
            continue
        if not rec.spf_auth:
            spf.add("no SPF")
        for s in rec.spf_auth:
            if s.result is SpfResult.PASS:
                spf.add("SPF not aligned")
            else:
                spf.add(f"SPF {s.result.value}")
        if not rec.dkim_auth:
            dkim.add("no DKIM")
        for d in rec.dkim_auth:
            if d.result is DkimResult.PASS:
                dkim.add("DKIM not aligned")
            else:
                dkim.add(f"DKIM {d.result.value}")
    parts = sorted(spf) + sorted(dkim)
    return ", ".join(parts) if parts else "DMARC fail"


def diagnose_sender(sender: str, domain: str, records: Sequence[RecordRow]) -> SenderIssue | None:
    """Explain why a known sender's mail fails DMARC and how to fix it.

    Returns None if none of its messages fail.
    """
    failing = [r for r in records if not r.dmarc_pass]
    failed = sum(r.count for r in failing)
    if failed == 0:
        return None
    messages = sum(r.count for r in records)

    dkim_missing = 0
    dkim_unaligned: dict[str, int] = {}
    dkim_failing: dict[tuple[str, str], int] = {}
    spf_unaligned: dict[str, int] = {}
    spf_failing: dict[str, int] = {}
    for rec in failing:
        if not rec.dkim_auth:
            dkim_missing += rec.count
        for d in rec.dkim_auth:
            if d.result is DkimResult.PASS:
                if not aligned(d.domain, rec.header_from):
                    key = clip(d.domain)
                    dkim_unaligned[key] = dkim_unaligned.get(key, 0) + rec.count
            else:
                fkey = (clip(d.domain), clip(d.selector or "?", 40))
                dkim_failing[fkey] = dkim_failing.get(fkey, 0) + rec.count
        for s in rec.spf_auth:
            if s.result is SpfResult.PASS:
                if not aligned(s.domain, rec.header_from):
                    key = clip(s.domain)
                    spf_unaligned[key] = spf_unaligned.get(key, 0) + rec.count
            else:
                key = clip(s.domain)
                spf_failing[key] = spf_failing.get(key, 0) + rec.count

    def top(counts: dict[str, int]) -> str:
        names = sorted(counts, key=lambda k: (-counts[k], k))
        shown = ", ".join(names[:3])
        return shown + (f" and {len(names) - 3} more" if len(names) > 3 else "")

    problems: list[str] = []
    fixes: list[str] = []
    mechanism = ""
    if dkim_missing:
        problems.append(f"DKIM missing: {dkim_missing:,} messages were not signed at all")
    if dkim_unaligned:
        problems.append(f"DKIM not aligned: signed as {top(dkim_unaligned)} instead of {domain}")
    if dkim_missing or dkim_unaligned:
        mechanism = "DKIM signing"
        fixes.append(
            f"turn on DKIM signing with your own domain ({domain}) in {sender}'s settings "
            "and publish the DNS records it gives you (usually CNAME or TXT records)"
        )
    if dkim_failing:
        sels = sorted(dkim_failing, key=lambda k: (-dkim_failing[k], k))[:3]
        shown = ", ".join(f"selector {s} (d={d})" for d, s in sels)
        problems.append(f"DKIM failing: signature did not verify for {shown}")
        mechanism = mechanism or "DKIM key"
        selector, dom = sels[0][1], sels[0][0]
        fixes.append(
            f"check the DNS record {selector}._domainkey.{dom}: it may be missing, "
            f"mistyped or out of date; copy it again from {sender}'s settings"
        )
    if spf_unaligned:
        problems.append(
            f"SPF not aligned: SPF passed for {top(spf_unaligned)}, which is not {domain}"
        )
        mechanism = mechanism or "SPF alignment"
        fixes.append(
            f"set a custom return-path (also called 'custom MAIL FROM' or bounce domain) "
            f"under {domain} in {sender}, or make sure DKIM signs with {domain}"
        )
    if spf_failing:
        problems.append(f"SPF failing for {top(spf_failing)}: the server is not in the SPF record")
        mechanism = mechanism or "SPF record"
        fixes.append(f"add {sender}'s servers (its SPF 'include:') to the SPF record of {domain}")
    if not problems:
        problems.append("neither DKIM nor SPF was aligned with your domain")
        mechanism = "alignment"
        fixes.append(f"set up DKIM signing with {domain} in {sender}'s settings")
    fix = "; ".join(fixes)
    return SenderIssue(
        sender=sender,
        domain=domain,
        messages=messages,
        failed=failed,
        mechanism=mechanism,
        problems=tuple(problems),
        fix=fix[0].upper() + fix[1:] + ".",
    )
