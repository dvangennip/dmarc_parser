"""Ground-truth DMARC aggregate reports.

Everything here produces :class:`dmarc_parser.models.AggregateReport` objects in the canonical
form a strict parser yields: lower-case domains, canonical IP strings, UTC-aware datetimes on
whole seconds and tuples instead of lists. All randomness flows through a ``random.Random``
passed by the caller, so a given seed always yields the same reports.

Scenarios
---------
Each scenario is a member of :class:`Scenario`; the function implementing it is listed in
:data:`SCENARIO_FUNCTIONS` and its docstring is the documentation (see
:func:`scenario_description`). By default every scenario report also carries ``baseline``
traffic (the domain's known senders, all passing) so it looks like a real day; pass
``baseline=False`` for the scenario's records alone.
"""

import hashlib
import ipaddress
import random
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import lru_cache

from dmarc_parser.models import (
    AggregateReport,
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

__all__ = [
    "DEFAULT_START",
    "REPORTERS",
    "SCENARIO_FUNCTIONS",
    "Reporter",
    "Scenario",
    "ScenarioPlan",
    "Sender",
    "SenderPool",
    "canonical_ip",
    "get_reporter",
    "make_policy_change_pair",
    "make_report",
    "make_timeline",
    "scenario_description",
    "sender_pool",
]

DEFAULT_START = datetime(2025, 1, 6, tzinfo=UTC)  # a Monday
DAY = timedelta(days=1)

# --------------------------------------------------------------------------
# Reporters
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Reporter:
    """A report generator profile (who sends reports and how they look)."""

    key: str
    org_name: str  # <org_name>
    org_email: str  # <email> in the metadata; also the From address of the email
    submitter: str  # "Submitter:" in the email Subject
    receiver: str  # first component of the conventional attachment filename
    xml_style: str  # default render style (see render.STYLES)
    encoding: str  # default attachment encoding: "xml" | "gzip" | "zip"
    email_layout: str  # "bare" (single-part attachment) | "multipart"
    id_format: str  # report-id style, see _REPORT_ID_MAKERS
    weight: float  # relative message volume
    envelope_to: bool = False  # does the reporter emit <envelope_to>?
    receiver_domains: tuple[str, ...] = ("example.net",)
    extra_contact: str | None = None
    filename_id: bool = False  # append "!<report-id>" to the attachment name


def _digits(rng: random.Random, n: int) -> str:
    return str(rng.randint(1, 9)) + "".join(rng.choices("0123456789", k=n - 1))


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choices("0123456789abcdef", k=n))


def _ts(begin: datetime) -> int:
    return int(begin.timestamp())


_REPORT_ID_MAKERS: dict[str, Callable[[random.Random, datetime], str]] = {
    "google": lambda rng, b: _digits(rng, rng.choice((19, 20))),
    "microsoft": lambda rng, b: _hex(rng, 32),
    "yahoo": lambda rng, b: f"{_ts(b) + rng.randint(3600, 40000)}.{rng.randint(1000, 99999)}",
    "mailru": lambda rng, b: f"{_ts(b)}.{_digits(rng, 6)}",
    "fastmail": lambda rng, b: (
        f"{_hex(rng, 8)}-{_hex(rng, 4)}-{_hex(rng, 4)}-{_hex(rng, 4)}-{_hex(rng, 12)}"
    ),
    "comcast": lambda rng, b: f"comcast.net-{_ts(b)}-{_digits(rng, 6)}",
    "generic": lambda rng, b: f"rpt-{_ts(b)}-{_hex(rng, 8)}",
}

REPORTERS: dict[str, Reporter] = {
    r.key: r
    for r in (
        Reporter(
            key="google",
            org_name="google.com",
            org_email="noreply-dmarc-support@google.com",
            submitter="google.com",
            receiver="google.com",
            xml_style="google",
            encoding="zip",
            email_layout="bare",
            id_format="google",
            weight=1.0,
            receiver_domains=("gmail.com", "googlemail.com"),
            extra_contact="https://support.google.com/a/answer/2466580",
        ),
        Reporter(
            key="outlook",
            org_name="Outlook.com",
            org_email="dmarcreport@microsoft.com",
            submitter="outlook.com",
            receiver="outlook.com",
            xml_style="microsoft",
            encoding="gzip",
            email_layout="multipart",
            id_format="microsoft",
            weight=0.6,
            envelope_to=True,
            receiver_domains=("outlook.com", "hotmail.com", "live.com"),
        ),
        Reporter(
            key="enterprise_outlook",
            org_name="Enterprise Outlook",
            org_email="dmarcreport@microsoft.com",
            submitter="protection.outlook.com",
            receiver="enterprise.protection.outlook.com",
            xml_style="microsoft",
            encoding="gzip",
            email_layout="multipart",
            id_format="microsoft",
            weight=0.4,
            envelope_to=True,
            receiver_domains=("contoso.onmicrosoft.com", "fabrikam.com"),
        ),
        Reporter(
            key="yahoo",
            org_name="Yahoo",
            org_email="dmarchelp@yahooinc.com",
            submitter="yahoo.com",
            receiver="yahoo.com",
            xml_style="google",
            encoding="gzip",
            email_layout="multipart",
            id_format="yahoo",
            weight=0.3,
            receiver_domains=("yahoo.com", "ymail.com"),
            filename_id=True,
        ),
        Reporter(
            key="mailru",
            org_name="Mail.Ru",
            org_email="dmarc_support@corp.mail.ru",
            submitter="corp.mail.ru",
            receiver="mail.ru",
            xml_style="rfc7489_ns",
            encoding="gzip",
            email_layout="multipart",
            id_format="mailru",
            weight=0.15,
            receiver_domains=("mail.ru", "inbox.ru"),
        ),
        Reporter(
            key="fastmail",
            org_name="FastMail Pty Ltd",
            org_email="postmaster@messagingengine.com",
            submitter="fastmail.com",
            receiver="fastmail.com",
            xml_style="rfc7489_ns",
            encoding="zip",
            email_layout="multipart",
            id_format="fastmail",
            weight=0.05,
            receiver_domains=("fastmail.com", "messagingengine.com"),
        ),
        Reporter(
            key="comcast",
            org_name="Comcast",
            org_email="dmarc_agg@comcast.net",
            submitter="comcast.net",
            receiver="comcast.net",
            xml_style="google",
            encoding="gzip",
            email_layout="multipart",
            id_format="comcast",
            weight=0.1,
            receiver_domains=("comcast.net",),
        ),
        Reporter(
            key="generic",
            org_name="Example Receiver Inc",
            org_email="dmarc-reports@receiver.example",
            submitter="receiver.example",
            receiver="receiver.example",
            xml_style="rfc7489_ns",
            encoding="gzip",
            email_layout="multipart",
            id_format="generic",
            weight=0.05,
            receiver_domains=("receiver.example",),
        ),
    )
}


def get_reporter(reporter: Reporter | str) -> Reporter:
    if isinstance(reporter, Reporter):
        return reporter
    try:
        return REPORTERS[reporter]
    except KeyError:
        raise ValueError(f"unknown reporter {reporter!r}; known: {sorted(REPORTERS)}") from None


def reporter_for_report(report: AggregateReport) -> Reporter:
    """Best-effort reverse lookup of the profile that produced ``report`` (else generic)."""
    for r in REPORTERS.values():
        if r.org_name == report.org_name:
            return r
    return REPORTERS["generic"]


# --------------------------------------------------------------------------
# Sender pool: the IPs a domain legitimately (or semi-legitimately) sends from
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Sender:
    name: str
    ips: tuple[str, ...]
    selector: str
    # Own senders: label prepended to the From domain for the envelope-from ("" = same
    # domain). Third parties: absolute envelope and DKIM domains, which do NOT align.
    envelope_label: str = ""
    envelope_domain: str = ""
    dkim_domain: str = ""
    extra_dkim: tuple[tuple[str, str], ...] = ()  # additional (domain, selector) signatures


@dataclass(frozen=True, slots=True)
class SenderPool:
    domain: str
    own: tuple[Sender, ...]
    own_v6: tuple[str, ...]
    third_party: tuple[Sender, ...]
    default_policy: PolicyPublished


def _seed_for(text: str) -> int:
    return int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], "big")


def canonical_ip(value: str) -> str:
    """The text form a strict parser produces (``ipaddress``), e.g. compressed IPv6."""
    return str(ipaddress.ip_address(value))


_THIRD_PARTY = (
    ("sendgrid", "167.89.{a}.{b}", "sendgrid.net", "s1", "sendgrid.net"),
    ("mailchimp", "198.2.{a}.{b}", "mcsv.net", "k1", "mcsv.net"),
    ("mailgun", "198.61.{a}.{b}", "mailgun.org", "smtp", "mailgun.org"),
    ("zendesk", "192.161.{a}.{b}", "zendesk.com", "zendesk1", "mail.zendesk.com"),
    ("hubspot", "168.245.{a}.{b}", "hubspotemail.net", "hs1", "hubspotemail.net"),
)


@lru_cache(maxsize=256)
def sender_pool(domain: str) -> SenderPool:
    """Deterministic per-domain pool of known senders (stable across days and reporters)."""
    domain = domain.lower()
    r = random.Random(_seed_for("pool:" + domain))

    def ips(fmt: str, n: int, lo: int = 1, hi: int = 250) -> tuple[str, ...]:
        out: list[str] = []
        while len(out) < n:
            ip = canonical_ip(fmt.format(a=r.randint(0, 127), b=r.randint(lo, hi)))
            if ip not in out:
                out.append(ip)
        return tuple(out)

    own = (
        Sender("mail-server", ips("198.51.100.{b}", 2), "default", "", domain),
        Sender("google-workspace", ips("209.85.220.{b}", 2), "google", "", domain),
        Sender(
            "amazon-ses",
            ips("54.240.{a}.{b}", 1),
            "ses1",
            "bounce",
            extra_dkim=(("amazonses.com", "ses"),),
        ),
    )
    v6 = tuple(
        canonical_ip(f"2a02:{r.randint(0x1000, 0xFFFF):x}:{r.randint(0, 0xFFFF):x}::{i}")
        for i in (1, 2)
    )
    picks = r.sample(range(len(_THIRD_PARTY)), 2)
    third = []
    for i in picks:
        name, fmt, dkim_dom, selector, env_dom = _THIRD_PARTY[i]
        third.append(Sender(name, ips(fmt, 2), selector, "", env_dom, dkim_dom))
    p = r.choice((Disposition.NONE, Disposition.QUARANTINE, Disposition.REJECT))
    policy = PolicyPublished(domain=domain, p=p, sp=p, pct=100)
    return SenderPool(domain, own, v6, tuple(third), policy)


_BAD_WORDS = ("promo", "mailer", "bulk", "secure", "update", "account", "verify", "news")
_BAD_TLDS = ("ru", "cn", "top", "xyz", "info", "biz", "tk")
_V4_FIRST = (23, 31, 45, 62, 77, 91, 103, 109, 139, 176, 185, 193, 194, 212, 217)


def random_public_ipv4(rng: random.Random) -> str:
    while True:
        ip = ipaddress.IPv4Address(
            f"{rng.choice(_V4_FIRST)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}"
            f".{rng.randint(1, 254)}"
        )
        if ip.is_global:
            return str(ip)


def random_public_ipv6(rng: random.Random) -> str:
    while True:
        prefix = rng.choice((0x2A01, 0x2A03, 0x2600, 0x2604, 0x2A0B))
        ip = ipaddress.IPv6Address(
            (prefix << 112) | (rng.getrandbits(48) << 64) | rng.getrandbits(64)
        )
        if ip.is_global:
            return str(ip)


def _evil_domain(rng: random.Random) -> str:
    return f"{rng.choice(_BAD_WORDS)}-{_hex(rng, 5)}.{rng.choice(_BAD_TLDS)}"


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------


class Scenario(StrEnum):
    ALL_PASS = "all_pass"  # noqa: S105
    FORWARDED = "forwarded"
    MISALIGNED_SENDER = "misaligned_sender"
    SPOOF_BURST = "spoof_burst"
    NEW_SOURCE = "new_source"
    POLICY_CHANGE = "policy_change"
    SUBDOMAIN = "subdomain"
    IPV6 = "ipv6"
    MIXED = "mixed"


@dataclass(frozen=True, slots=True)
class _Ctx:
    domain: str
    header_from: str
    policy: PolicyPublished
    pool: SenderPool
    reporter: Reporter
    scale: float
    extra_ips: tuple[str, ...] = ()

    def disposition(self, fail: bool) -> Disposition:
        if not fail:
            return Disposition.NONE
        if self.header_from != self.domain and self.policy.sp is not None:
            return self.policy.sp
        return self.policy.p

    def count(self, rng: random.Random, lo: int, hi: int) -> int:
        return max(1, round(rng.randint(lo, hi) * self.scale * self.reporter.weight))

    def envelope_to(self, rng: random.Random) -> str | None:
        if not self.reporter.envelope_to:
            return None
        return rng.choice(self.reporter.receiver_domains)


def _rec(
    rng: random.Random,
    ctx: _Ctx,
    ip: str,
    count: int,
    *,
    dkim_ok: bool,
    spf_ok: bool,
    envelope_from: str | None,
    dkim_auth: tuple[DkimAuth, ...] = (),
    spf_auth: tuple[SpfAuth, ...] = (),
    reasons: tuple[OverrideReason, ...] = (),
) -> Record:
    return Record(
        source_ip=canonical_ip(ip),
        count=count,
        disposition=ctx.disposition(not (dkim_ok or spf_ok)),
        dkim_aligned=AlignResult.PASS if dkim_ok else AlignResult.FAIL,
        spf_aligned=AlignResult.PASS if spf_ok else AlignResult.FAIL,
        header_from=ctx.header_from,
        envelope_from=envelope_from,
        envelope_to=ctx.envelope_to(rng),
        reasons=reasons,
        dkim_auth=dkim_auth,
        spf_auth=spf_auth,
    )


def _own_records(
    rng: random.Random, ctx: _Ctx, lo: int = 20, hi: int = 800, senders: int | None = None
) -> list[Record]:
    out: list[Record] = []
    for sender in ctx.pool.own[:senders]:
        env = (
            ctx.header_from
            if not sender.envelope_label
            else (f"{sender.envelope_label}.{ctx.header_from}")
        )
        dkim = (
            DkimAuth(ctx.header_from, DkimResult.PASS, sender.selector),
            *(DkimAuth(d, DkimResult.PASS, s) for d, s in sender.extra_dkim),
        )
        for ip in sender.ips:
            out.append(
                _rec(
                    rng,
                    ctx,
                    ip,
                    ctx.count(rng, lo, hi),
                    dkim_ok=True,
                    spf_ok=True,
                    envelope_from=env,
                    dkim_auth=dkim,
                    spf_auth=(SpfAuth(env, SpfResult.PASS, "mfrom"),),
                )
            )
    return out


def _s_all_pass(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """Known sender IPs only; DKIM and SPF both pass and align. Disposition ``none``."""
    return _own_records(rng, ctx)


def _s_forwarded(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """Mail relayed by third-party forwarders: SPF fails (the forwarder's IP is not
    authorised) but the original DKIM signature survives, so DMARC passes. Small volume;
    some records carry a ``forwarded`` override reason."""
    out = []
    for _ in range(rng.randint(1, 3)):
        reasons: tuple[OverrideReason, ...] = ()
        if rng.random() < 0.4:
            reasons = (OverrideReason("forwarded", "Delivered through a mailing list"),)
        out.append(
            _rec(
                rng,
                ctx,
                random_public_ipv4(rng),
                ctx.count(rng, 1, 12),
                dkim_ok=True,
                spf_ok=False,
                envelope_from=ctx.header_from,
                dkim_auth=(DkimAuth(ctx.header_from, DkimResult.PASS, ctx.pool.own[0].selector),),
                spf_auth=(SpfAuth(ctx.header_from, SpfResult.FAIL, "mfrom"),),
                reasons=reasons,
            )
        )
    return out


def _s_misaligned(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """A legitimate third-party service (SendGrid, Mailchimp, ...) sends as the domain. SPF
    passes for the service's own envelope domain, so it is *not aligned*; DKIM is either absent
    or signed by the service's domain (unaligned). DMARC fails; steady volume; disposition
    follows the published policy."""
    vendor = ctx.pool.third_party[0]
    out = []
    for ip in vendor.ips:
        dkim_auth: tuple[DkimAuth, ...] = ()
        if rng.random() < 0.5:
            dkim_auth = (DkimAuth(vendor.dkim_domain, DkimResult.PASS, vendor.selector),)
        out.append(
            _rec(
                rng,
                ctx,
                ip,
                ctx.count(rng, 100, 400),
                dkim_ok=False,
                spf_ok=False,
                envelope_from=vendor.envelope_domain,
                dkim_auth=dkim_auth,
                spf_auth=(SpfAuth(vendor.envelope_domain, SpfResult.PASS, "mfrom"),),
            )
        )
    return out


def _s_spoof(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """A spoofing burst: many unknown IPs from unrelated ranges, everything fails SPF and
    DKIM alignment, high volume. Disposition equals the published policy."""
    n = rng.randint(8, 30)
    ips = list(ctx.extra_ips) or [random_public_ipv4(rng) for _ in range(n)]
    out = []
    for ip in ips:
        dkim_auth: tuple[DkimAuth, ...] = ()
        if rng.random() < 0.3:
            dkim_auth = (DkimAuth(ctx.header_from, DkimResult.FAIL, "default"),)
        env = rng.choice((ctx.header_from, _evil_domain(rng)))
        out.append(
            _rec(
                rng,
                ctx,
                ip,
                ctx.count(rng, 200, 3000),
                dkim_ok=False,
                spf_ok=False,
                envelope_from=env,
                dkim_auth=dkim_auth,
                spf_auth=(
                    SpfAuth(
                        env,
                        rng.choice((SpfResult.FAIL, SpfResult.SOFTFAIL, SpfResult.NONE)),
                        "mfrom",
                    ),
                ),
            )
        )
    return out


def _s_new_source(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """A previously unseen IP sends a moderate volume (30-150 messages, scaled). Half the time
    it authenticates via DKIM (a new legitimate service), otherwise everything fails."""
    ip = ctx.extra_ips[0] if ctx.extra_ips else random_public_ipv4(rng)
    dkim_ok = rng.random() < 0.5
    return [
        _rec(
            rng,
            ctx,
            ip,
            ctx.count(rng, 30, 150),
            dkim_ok=dkim_ok,
            spf_ok=False,
            envelope_from=ctx.header_from,
            dkim_auth=(
                DkimAuth(
                    ctx.header_from, DkimResult.PASS if dkim_ok else DkimResult.FAIL, "newsel"
                ),
            ),
            spf_auth=(SpfAuth(ctx.header_from, SpfResult.FAIL, "mfrom"),),
        )
    ]


def _s_policy_change(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """Report published *after* the policy tightened (see :func:`make_policy_change_pair`):
    the unaligned vendor's mail now gets the stricter disposition."""
    return _s_misaligned(rng, ctx)


def _s_subdomain(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """Traffic whose ``header_from`` is a subdomain (``mail.<domain>``); the policy is still
    published for the organisational domain, and ``sp`` governs failures."""
    return _own_records(rng, ctx, 10, 300)


def _s_ipv6(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """IPv6 sources: the domain's own v6 hosts pass; a couple of foreign v6 hosts fail."""
    out = []
    for ip in ctx.pool.own_v6:
        out.append(
            _rec(
                rng,
                ctx,
                ip,
                ctx.count(rng, 20, 400),
                dkim_ok=True,
                spf_ok=True,
                envelope_from=ctx.header_from,
                dkim_auth=(DkimAuth(ctx.header_from, DkimResult.PASS, "v6"),),
                spf_auth=(SpfAuth(ctx.header_from, SpfResult.PASS, "mfrom"),),
            )
        )
    for _ in range(rng.randint(1, 3)):
        out.append(
            _rec(
                rng,
                ctx,
                random_public_ipv6(rng),
                ctx.count(rng, 5, 200),
                dkim_ok=False,
                spf_ok=False,
                envelope_from=_evil_domain(rng),
                spf_auth=(SpfAuth(ctx.header_from, SpfResult.SOFTFAIL, "mfrom"),),
            )
        )
    return out


def _s_mixed(rng: random.Random, ctx: _Ctx) -> list[Record]:
    """Weighted blend: all-pass traffic plus, independently, forwarded (50%), misaligned
    sender (40%), IPv6 (30%), spoof burst (25%) and a new source (20%)."""
    out = _own_records(rng, ctx)
    for fn, p in (
        (_s_forwarded, 0.5),
        (_s_misaligned, 0.4),
        (_s_ipv6, 0.3),
        (_s_spoof, 0.25),
        (_s_new_source, 0.2),
    ):
        if rng.random() < p:
            out.extend(fn(rng, ctx))
    return out


SCENARIO_FUNCTIONS: dict[Scenario, Callable[[random.Random, _Ctx], list[Record]]] = {
    Scenario.ALL_PASS: _s_all_pass,
    Scenario.FORWARDED: _s_forwarded,
    Scenario.MISALIGNED_SENDER: _s_misaligned,
    Scenario.SPOOF_BURST: _s_spoof,
    Scenario.NEW_SOURCE: _s_new_source,
    Scenario.POLICY_CHANGE: _s_policy_change,
    Scenario.SUBDOMAIN: _s_subdomain,
    Scenario.IPV6: _s_ipv6,
    Scenario.MIXED: _s_mixed,
}

_NO_BASELINE = {Scenario.ALL_PASS, Scenario.SUBDOMAIN, Scenario.MIXED}


def scenario_description(scenario: Scenario | str) -> str:
    """The documentation of a scenario (the docstring of its implementation)."""
    fn = SCENARIO_FUNCTIONS[Scenario(scenario)]
    return " ".join((fn.__doc__ or "").split())


# --------------------------------------------------------------------------
# Single report
# --------------------------------------------------------------------------


def _utc_whole_seconds(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        raise ValueError("datetimes must be timezone-aware")
    return dt.astimezone(UTC).replace(microsecond=0)


def make_report(
    rng: random.Random,
    *,
    domain: str,
    reporter: Reporter | str = "google",
    begin: datetime,
    scenario: Scenario | str = Scenario.ALL_PASS,
    policy: PolicyPublished | None = None,
    volume_scale: float = 1.0,
    baseline: bool = True,
    report_id: str | None = None,
    errors: Sequence[str] = (),
    extra_ips: Sequence[str] = (),
    pool: SenderPool | None = None,
) -> AggregateReport:
    """Build a ground-truth report for one reporter, one domain, one 24 h period.

    ``policy`` defaults to the domain's stable default (so every report for a domain agrees);
    ``extra_ips`` pins the source addresses used by ``spoof_burst`` / ``new_source`` so they
    can recur across days. ``baseline`` adds the known senders' passing traffic to scenarios
    that do not already include it. The end of the period is ``begin + 24 h - 1 s``.
    """
    scenario = Scenario(scenario)
    prof = get_reporter(reporter)
    domain = domain.lower()
    pool = pool or sender_pool(domain)
    begin = _utc_whole_seconds(begin)
    pol = policy or pool.default_policy
    if scenario is Scenario.POLICY_CHANGE and policy is None:
        pol = replace(pool.default_policy, p=Disposition.QUARANTINE, sp=Disposition.QUARANTINE)
    header_from = domain
    if scenario is Scenario.SUBDOMAIN:
        header_from = f"{rng.choice(('mail', 'news', 'app', 'billing', 'eu'))}.{domain}"
    ctx = _Ctx(
        domain,
        header_from,
        pol,
        pool,
        prof,
        volume_scale,
        tuple(canonical_ip(i) for i in extra_ips),
    )
    records: list[Record] = []
    if baseline and scenario not in _NO_BASELINE:
        records.extend(_own_records(rng, ctx, 20, 300))
    records.extend(SCENARIO_FUNCTIONS[scenario](rng, ctx))
    rid = report_id or _REPORT_ID_MAKERS[prof.id_format](rng, begin)
    return AggregateReport(
        org_name=prof.org_name,
        report_id=rid,
        date_begin=begin,
        date_end=begin + DAY - timedelta(seconds=1),
        policy=pol,
        records=tuple(records),
        org_email=prof.org_email,
        errors=tuple(errors),
    )


def make_policy_change_pair(
    rng: random.Random,
    *,
    domain: str,
    reporter: Reporter | str = "google",
    begin: datetime,
    volume_scale: float = 1.0,
) -> tuple[AggregateReport, AggregateReport]:
    """Two consecutive-day reports for one domain/reporter; ``p`` changes none -> quarantine.

    The first report (``begin``) publishes ``p=none`` with an unaligned vendor whose failures
    are dispositioned ``none``; the second (``begin`` + 1 day) publishes ``p=quarantine`` and
    the same vendor's mail is quarantined.
    """
    pool = sender_pool(domain.lower())
    before_pol = replace(pool.default_policy, p=Disposition.NONE, sp=Disposition.NONE)
    after_pol = replace(pool.default_policy, p=Disposition.QUARANTINE, sp=Disposition.QUARANTINE)
    kw = {"domain": domain, "reporter": reporter, "volume_scale": volume_scale}
    before = make_report(
        rng, begin=begin, scenario=Scenario.MISALIGNED_SENDER, policy=before_pol, **kw
    )
    after = make_report(
        rng, begin=begin + DAY, scenario=Scenario.POLICY_CHANGE, policy=after_pol, **kw
    )
    return before, after


# --------------------------------------------------------------------------
# Timelines
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScenarioPlan:
    """Which scenario each (domain, day) uses. Day 0 is the first day of the timeline."""

    default: Scenario = Scenario.ALL_PASS
    by_day: Mapping[int, Scenario] = field(default_factory=dict)
    by_domain_day: Mapping[tuple[str, int], Scenario] = field(default_factory=dict)

    def scenario_for(self, domain: str, day: int) -> Scenario:
        return self.by_domain_day.get((domain, day)) or self.by_day.get(day) or self.default

    @classmethod
    def coerce(
        cls, plan: ScenarioPlan | Mapping[object, Scenario | str] | Scenario | str | None
    ) -> ScenarioPlan:
        """Accept a plan, a bare scenario (the default for all days), or a mapping whose keys
        are day indexes or ``(domain, day)`` tuples."""
        if plan is None:
            return cls()
        if isinstance(plan, ScenarioPlan):
            return plan
        if isinstance(plan, str):
            return cls(default=Scenario(plan))
        by_day: dict[int, Scenario] = {}
        by_dd: dict[tuple[str, int], Scenario] = {}
        for k, v in plan.items():
            if isinstance(k, tuple):
                by_dd[(k[0].lower(), k[1])] = Scenario(v)
            else:
                by_day[int(k)] = Scenario(v)  # type: ignore[call-overload]
        return cls(by_day=by_day, by_domain_day=by_dd)


def make_timeline(
    rng: random.Random,
    *,
    domains: Sequence[str],
    days: int,
    reporters: Sequence[Reporter | str],
    scenario_plan: ScenarioPlan | Mapping[object, Scenario | str] | Scenario | str | None = None,
    start: datetime | None = None,
    silent: Mapping[str, int] | None = None,
    volume_scale: float = 1.0,
) -> list[AggregateReport]:
    """A multi-day history: one report per reporter per domain per UTC day.

    ``silent={"yahoo": 3}`` makes that reporter send nothing on the last 3 days.
    ``start`` is midnight UTC of day 0 (default :data:`DEFAULT_START`). Weekends carry about
    60% of weekday volume. A ``POLICY_CHANGE`` day tightens the domain's policy (none ->
    quarantine -> reject) from that day onward. ``NEW_SOURCE`` / ``SPOOF_BURST`` days use
    source IPs that are the same for every reporter on that day (a new source keeps the same
    IP on later new-source days). Output is ordered by (day, domain, reporter).
    """
    plan = ScenarioPlan.coerce(scenario_plan)
    start = _utc_whole_seconds(start or DEFAULT_START).replace(hour=0, minute=0, second=0)
    profs = [get_reporter(r) for r in reporters]
    silent_days = {get_reporter(k).key: v for k, v in (silent or {}).items()}
    domains = [d.lower() for d in domains]
    policies = {d: sender_pool(d).default_policy for d in domains}
    new_ips: dict[str, str] = {}
    out: list[AggregateReport] = []
    for day in range(days):
        begin = start + day * DAY
        scale = volume_scale * (0.6 if begin.weekday() >= 5 else 1.0)
        for domain in domains:
            scenario = plan.scenario_for(domain, day)
            if scenario is Scenario.POLICY_CHANGE:
                cur = policies[domain]
                nxt = Disposition.QUARANTINE if cur.p is Disposition.NONE else Disposition.REJECT
                policies[domain] = replace(cur, p=nxt, sp=nxt)
            extra: list[str] = []
            if scenario is Scenario.NEW_SOURCE:
                extra = [new_ips.setdefault(domain, random_public_ipv4(rng))]
            elif scenario is Scenario.SPOOF_BURST:
                extra = [random_public_ipv4(rng) for _ in range(rng.randint(8, 30))]
            for prof in profs:
                if day >= days - silent_days.get(prof.key, 0):
                    continue
                out.append(
                    make_report(
                        rng,
                        domain=domain,
                        reporter=prof,
                        begin=begin,
                        scenario=scenario,
                        policy=policies[domain],
                        volume_scale=scale,
                        extra_ips=extra,
                    )
                )
    return out
