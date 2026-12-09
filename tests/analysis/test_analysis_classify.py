from __future__ import annotations

import pytest
from analysis_kit import (
    FORWARDER_IP,
    GOOGLE,
    GOOGLE_HOST,
    GOOGLE_IP,
    MAILCHIMP,
    OFFICE,
    forwarded,
    google,
    mailchimp,
    rec,
    row,
)

from dmarc_parser.analysis.classify import (
    base_domain,
    classify_source,
    describe_failure,
    diagnose_sender,
    domain_matches,
    source_group,
)
from dmarc_parser.analysis.enrich import RdnsInfo
from dmarc_parser.models import SourceCategory

SENDERS = (GOOGLE, MAILCHIMP, OFFICE)
CONFIRMED = RdnsInfo(GOOGLE_HOST, confirmed=True)
UNCONFIRMED = RdnsInfo(GOOGLE_HOST, confirmed=False)


def _classify(ip: str, *records: object, rdns: RdnsInfo | None = None) -> tuple[str, str | None]:
    c = classify_source(ip, [row(r) for r in records], rdns, SENDERS)  # type: ignore[arg-type]
    return c.category.value, c.sender


@pytest.mark.parametrize(
    ("ip", "record", "rdns", "expected"),
    [
        # ip_ranges
        (
            "203.0.113.200",
            rec("203.0.113.200", 3, dkim="fail", spf="fail"),
            None,
            ("known", "Office printer"),
        ),
        ("203.0.113.5", rec("203.0.113.5", 3, dkim="fail", spf="fail"), None, ("unknown", None)),
        # rDNS suffix: only when forward-confirmed
        (GOOGLE_IP, google(dkim="fail", spf="fail"), CONFIRMED, ("known", "Google Workspace")),
        (GOOGLE_IP, google(dkim="fail", spf="fail"), UNCONFIRMED, ("unknown", None)),
        (
            GOOGLE_IP,
            google(dkim="fail", spf="fail"),
            RdnsInfo("evilgoogle.com", True),
            ("unknown", None),
        ),
        (
            GOOGLE_IP,
            google(dkim="fail", spf="fail"),
            RdnsInfo("google.com", True),
            ("known", "Google Workspace"),
        ),
        # DKIM domain: only a passing signature counts, subdomains included
        (
            "198.2.128.9",
            rec(
                "198.2.128.9",
                3,
                dkim="fail",
                spf="fail",
                dkim_auth=[("k.mcsv.net", "pass", "k1")],
                spf_auth=[],
            ),
            None,
            ("known", "Mailchimp"),
        ),
        (
            "198.2.128.9",
            rec(
                "198.2.128.9",
                3,
                dkim="fail",
                spf="fail",
                dkim_auth=[("mcsv.net", "fail", "k1")],
                spf_auth=[],
            ),
            None,
            ("unknown", None),
        ),
        # envelope domain: only with a passing SPF check (a bare envelope-from is forgeable)
        (
            "198.2.128.9",
            rec(
                "198.2.128.9",
                3,
                dkim="fail",
                spf="fail",
                dkim_auth=[],
                spf_auth=[("bounce.mcsv.net", "pass")],
            ),
            None,
            ("known", "Mailchimp"),
        ),
        (
            "198.2.128.9",
            rec(
                "198.2.128.9",
                3,
                dkim="fail",
                spf="fail",
                dkim_auth=[],
                spf_auth=[("mcsv.net", "fail")],
                envelope_from="mcsv.net",
            ),
            None,
            ("unknown", None),
        ),
        # forwarder-like: DKIM aligned pass, SPF fail; or forwarding override reason
        (FORWARDER_IP, forwarded(), None, ("forwarder", None)),
        (
            FORWARDER_IP,
            rec(FORWARDER_IP, 3, dkim="fail", spf="fail", reasons=["mailing_list"]),
            None,
            ("forwarder", None),
        ),
        # passing direct mail from an unconfigured server is still unknown
        ("192.0.2.99", rec("192.0.2.99", 3), None, ("unknown", None)),
    ],
)
def test_classification_matrix(
    ip: str, record: object, rdns: RdnsInfo | None, expected: tuple[str, str | None]
) -> None:
    assert _classify(ip, record, rdns=rdns) == expected


def test_known_sender_beats_forwarder_and_first_sender_wins() -> None:
    both = rec(GOOGLE_IP, 4, spf="fail", spf_auth=[("mcsv.net", "pass")])
    assert _classify(GOOGLE_IP, both, rdns=CONFIRMED) == ("known", "Google Workspace")


def test_forwarder_needs_majority() -> None:
    relayed = rec("192.0.2.7", 2, spf="fail")
    direct = rec("192.0.2.7", 8, dkim="fail", spf="fail")
    assert _classify("192.0.2.7", relayed, direct) == ("unknown", None)
    assert _classify("192.0.2.7", relayed, rec("192.0.2.7", 2, dkim="fail", spf="fail")) == (
        "forwarder",
        None,
    )


def test_ipv6_range_does_not_match_ipv4() -> None:
    import ipaddress

    from dmarc_parser.config import SenderConfig

    v6 = SenderConfig(name="v6", ip_ranges=(ipaddress.ip_network("2001:db8::/32"),))
    c = classify_source("2001:db8::5", [row(rec("2001:db8::5", 1))], None, [v6])
    assert c.category is SourceCategory.KNOWN
    c = classify_source("192.0.2.1", [row(rec("192.0.2.1", 1))], None, [v6])
    assert c.category is SourceCategory.UNKNOWN


def test_domain_helpers() -> None:
    assert domain_matches("a.b.example.com.", ["example.com"])
    assert not domain_matches("badexample.com", ["example.com"])
    assert not domain_matches(None, ["example.com"])
    assert base_domain("mail.foo.co.uk") == "foo.co.uk"
    assert base_domain("mail-1.out.google.com") == "google.com"


def test_source_groups() -> None:
    assert source_group("203.0.113.9", None) == ("net:203.0.113.0/24", "network 203.0.113.0/24")
    assert source_group("2001:db8:1:2::9", None)[0] == "net:2001:db8:1::/48"
    assert source_group("203.0.113.9", RdnsInfo("a.mx.evil.example", True))[0] == (
        "rdns:evil.example"
    )
    # unconfirmed names are attacker-chosen and never used for grouping
    assert source_group("203.0.113.9", RdnsInfo("a.mx.evil.example", False))[0].startswith("net:")


def test_describe_failure() -> None:
    rows = [row(rec("192.0.2.1", 3, dkim="fail", spf="fail", dkim_auth=[]))]
    assert describe_failure(rows) == "SPF fail, no DKIM"
    assert describe_failure([row(rec("192.0.2.1", 3))]) == "DMARC fail"


@pytest.mark.parametrize(
    ("record", "mechanism", "problem", "fix"),
    [
        (
            google(dkim="fail", dkim_auth=[], spf="fail", spf_auth=[("example.com", "softfail")]),
            "DKIM signing",
            "DKIM missing",
            "SPF record of example.com",
        ),
        (
            mailchimp(dkim="fail", dkim_auth=[("mcsv.net", "pass", "k1")]),
            "DKIM signing",
            "signed as mcsv.net",
            "custom return-path",
        ),
        (
            google(
                dkim="fail",
                dkim_auth=[("example.com", "fail", "google")],
                spf="fail",
                spf_auth=[("example.com", "pass")],
            ),
            "DKIM key",
            "selector google (d=example.com)",
            "google._domainkey.example.com",
        ),
        (
            google(
                dkim="fail",
                dkim_auth=[("example.com", "pass", "s1")],
                spf="fail",
                spf_auth=[("bounce.esp.example", "pass")],
            ),
            "SPF alignment",
            "SPF passed for bounce.esp.example",
            "custom return-path",
        ),
    ],
)
def test_diagnose_sender(record: object, mechanism: str, problem: str, fix: str) -> None:
    issue = diagnose_sender("Svc", "example.com", [row(record), row(google())])  # type: ignore[arg-type]
    assert issue is not None
    assert issue.failed == record.count  # type: ignore[attr-defined]
    assert issue.messages == record.count + 30  # type: ignore[attr-defined]
    assert issue.mechanism == mechanism
    assert problem in " ".join(issue.problems)
    assert fix in issue.fix


def test_diagnose_sender_all_passing() -> None:
    assert diagnose_sender("Svc", "example.com", [row(google())]) is None
