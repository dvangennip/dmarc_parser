import ipaddress
import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from dmarc_parser.models import AlignResult, Disposition
from mockgen.corpus import report_from_dict, report_to_dict
from mockgen.reports import (
    REPORTERS,
    SCENARIO_FUNCTIONS,
    Scenario,
    ScenarioPlan,
    make_policy_change_pair,
    make_report,
    make_timeline,
    scenario_description,
    sender_pool,
)

BEGIN = datetime(2025, 3, 4, tzinfo=UTC)


def mk(scenario: Scenario, *, reporter: str = "google", seed: int = 5, **kw):
    return make_report(
        random.Random(seed),
        domain="Example.COM",
        reporter=reporter,
        begin=BEGIN,
        scenario=scenario,
        **kw,
    )


def test_every_scenario_has_documentation() -> None:
    assert set(SCENARIO_FUNCTIONS) == set(Scenario)
    for s in Scenario:
        assert len(scenario_description(s)) > 20


@pytest.mark.parametrize("scenario", list(Scenario))
@pytest.mark.parametrize("reporter", sorted(REPORTERS))
def test_canonical_form(scenario: Scenario, reporter: str) -> None:
    r = mk(scenario, reporter=reporter)
    assert r.policy.domain == "example.com"
    assert r.org_name == REPORTERS[reporter].org_name
    assert r.date_begin.tzinfo is UTC and r.date_end.tzinfo is UTC
    assert r.date_begin.microsecond == 0 and r.date_end.microsecond == 0
    assert r.date_end - r.date_begin == timedelta(days=1, seconds=-1)
    assert isinstance(r.records, tuple) and r.records
    assert isinstance(r.errors, tuple)
    for rec in r.records:
        assert rec.source_ip == str(ipaddress.ip_address(rec.source_ip))
        assert rec.count >= 1
        assert rec.header_from == rec.header_from.lower()
        assert isinstance(rec.reasons, tuple)
        assert isinstance(rec.dkim_auth, tuple) and isinstance(rec.spf_auth, tuple)
        if rec.envelope_from:
            assert rec.envelope_from == rec.envelope_from.lower()
        # the model's own invariant for dispositions: passing mail is never actioned
        if rec.dmarc_pass:
            assert rec.disposition is Disposition.NONE


def test_naive_begin_rejected() -> None:
    with pytest.raises(ValueError, match="timezone"):
        make_report(random.Random(1), domain="a.com", begin=datetime(2025, 1, 1))


def test_begin_is_normalised_to_utc_whole_seconds() -> None:
    from datetime import timezone

    b = datetime(2025, 3, 4, 1, 0, 0, 999, tzinfo=timezone(timedelta(hours=1)))
    r = make_report(random.Random(1), domain="a.com", begin=b)
    assert r.date_begin == datetime(2025, 3, 4, 0, 0, tzinfo=UTC)


def test_determinism() -> None:
    a = mk(Scenario.MIXED, seed=9)
    b = mk(Scenario.MIXED, seed=9)
    c = mk(Scenario.MIXED, seed=10)
    assert a == b
    assert a != c
    t1 = make_timeline(
        random.Random(3), domains=["a.com", "b.org"], days=4, reporters=["google", "yahoo"]
    )
    t2 = make_timeline(
        random.Random(3), domains=["a.com", "b.org"], days=4, reporters=["google", "yahoo"]
    )
    assert t1 == t2


def test_all_pass() -> None:
    r = mk(Scenario.ALL_PASS)
    pool = sender_pool("example.com")
    known = {ip for s in pool.own for ip in s.ips}
    assert {x.source_ip for x in r.records} <= known
    for rec in r.records:
        assert rec.dkim_aligned is AlignResult.PASS and rec.spf_aligned is AlignResult.PASS
        assert rec.disposition is Disposition.NONE


def test_forwarded() -> None:
    r = mk(Scenario.FORWARDED, baseline=False)
    assert 1 <= len(r.records) <= 3
    for rec in r.records:
        assert rec.spf_aligned is AlignResult.FAIL and rec.dkim_aligned is AlignResult.PASS
        assert rec.count <= 12
        assert rec.dmarc_pass


def test_misaligned_sender() -> None:
    r = mk(Scenario.MISALIGNED_SENDER, baseline=False)
    pool = sender_pool("example.com")
    vendor = pool.third_party[0]
    for rec in r.records:
        assert rec.source_ip in vendor.ips
        assert rec.spf_aligned is AlignResult.FAIL and rec.dkim_aligned is AlignResult.FAIL
        assert rec.spf_auth[0].result.value == "pass"
        assert rec.spf_auth[0].domain == vendor.envelope_domain != rec.header_from
        assert rec.disposition is r.policy.p
        # no DKIM signature for the domain itself
        assert all(d.domain != "example.com" for d in rec.dkim_auth)


def test_spoof_burst() -> None:
    r = mk(Scenario.SPOOF_BURST, baseline=False)
    pool = sender_pool("example.com")
    known = {ip for s in pool.own + pool.third_party for ip in s.ips}
    assert len(r.records) >= 8
    assert sum(x.count for x in r.records) >= 1000
    for rec in r.records:
        assert rec.source_ip not in known
        assert ipaddress.ip_address(rec.source_ip).is_global
        assert not rec.dmarc_pass
        assert rec.disposition is r.policy.p


def test_new_source_and_pinned_ips() -> None:
    r = mk(Scenario.NEW_SOURCE, baseline=False, extra_ips=["203.0.113.77"])
    assert [x.source_ip for x in r.records] == ["203.0.113.77"]
    r2 = mk(Scenario.NEW_SOURCE, baseline=False)
    pool = sender_pool("example.com")
    known = {ip for s in pool.own + pool.third_party for ip in s.ips}
    assert len(r2.records) == 1 and r2.records[0].source_ip not in known


def test_policy_change_pair() -> None:
    before, after = make_policy_change_pair(random.Random(2), domain="example.com", begin=BEGIN)
    assert before.policy.p is Disposition.NONE and after.policy.p is Disposition.QUARANTINE
    assert before.policy.domain == after.policy.domain
    assert after.date_begin - before.date_begin == timedelta(days=1)
    assert {x.disposition for x in before.records if not x.dmarc_pass} == {Disposition.NONE}
    assert {x.disposition for x in after.records if not x.dmarc_pass} == {Disposition.QUARANTINE}


def test_subdomain() -> None:
    r = mk(Scenario.SUBDOMAIN)
    assert r.policy.domain == "example.com"
    for rec in r.records:
        assert rec.header_from.endswith(".example.com") and rec.header_from != "example.com"


def test_ipv6() -> None:
    r = mk(Scenario.IPV6)
    v6 = [x for x in r.records if ipaddress.ip_address(x.source_ip).version == 6]
    assert len(v6) >= 3
    assert any(x.dmarc_pass for x in v6) and any(not x.dmarc_pass for x in v6)
    for x in v6:
        assert x.source_ip == x.source_ip.lower()


def test_mixed_varies() -> None:
    sizes = {len(mk(Scenario.MIXED, seed=s).records) for s in range(12)}
    assert len(sizes) > 3


def test_reporter_report_id_formats() -> None:
    g = mk(Scenario.ALL_PASS, reporter="google")
    assert g.report_id.isdigit() and len(g.report_id) >= 19
    m = mk(Scenario.ALL_PASS, reporter="outlook")
    assert len(m.report_id) == 32 and set(m.report_id) <= set("0123456789abcdef")
    assert mk(Scenario.ALL_PASS, reporter="comcast").report_id.startswith("comcast.net-")
    assert REPORTERS["outlook"].envelope_to and all(
        x.envelope_to for x in mk(Scenario.ALL_PASS, reporter="outlook").records
    )
    assert all(x.envelope_to is None for x in mk(Scenario.ALL_PASS, reporter="google").records)
    assert {
        "google",
        "outlook",
        "enterprise_outlook",
        "yahoo",
        "mailru",
        "fastmail",
        "comcast",
        "generic",
    } <= set(REPORTERS)
    assert REPORTERS["enterprise_outlook"].org_name == "Enterprise Outlook"


def test_explicit_policy_and_errors() -> None:
    from dmarc_parser.models import PolicyPublished

    pol = PolicyPublished("example.com", Disposition.REJECT, None, 50)
    r = mk(Scenario.SPOOF_BURST, policy=pol, errors=["something odd"])
    assert r.policy == pol and r.errors == ("something odd",)
    assert {x.disposition for x in r.records if not x.dmarc_pass} == {Disposition.REJECT}


def test_timeline_shape_and_uniqueness() -> None:
    domains = ["a.com", "b.org", "c.net"]
    reps = ["google", "outlook", "yahoo"]
    t = make_timeline(random.Random(1), domains=domains, days=10, reporters=reps)
    assert len(t) == 3 * 3 * 10
    keys = {(r.org_name, r.policy.domain, r.date_begin) for r in t}
    assert len(keys) == len(t)
    assert len({(r.org_name, r.report_id) for r in t}) == len(t)
    assert all(r.date_begin.hour == 0 and r.date_begin.minute == 0 for r in t)
    assert [r.date_begin for r in t] == sorted(r.date_begin for r in t)
    # policies are stable per domain unless a change is planned
    for d in domains:
        assert len({r.policy for r in t if r.policy.domain == d}) == 1


def test_timeline_silent_reporter() -> None:
    t = make_timeline(
        random.Random(1),
        domains=["a.com"],
        days=10,
        reporters=["google", "yahoo"],
        silent={"yahoo": 4},
    )
    yahoo = [r for r in t if r.org_name == "Yahoo"]
    google = [r for r in t if r.org_name == "google.com"]
    assert len(google) == 10 and len(yahoo) == 6
    assert max(r.date_begin for r in yahoo) == min(r.date_begin for r in google) + timedelta(days=5)


def test_timeline_scenario_plan() -> None:
    plan = {
        3: Scenario.SPOOF_BURST,
        ("a.com", 5): Scenario.POLICY_CHANGE,
        7: Scenario.NEW_SOURCE,
        8: Scenario.NEW_SOURCE,
    }
    t = make_timeline(
        random.Random(4),
        domains=["a.com", "b.com"],
        days=10,
        reporters=["google", "outlook"],
        scenario_plan=plan,
    )
    day = lambda r: (r.date_begin - t[0].date_begin).days  # noqa: E731
    a = [r for r in t if r.policy.domain == "a.com"]
    b = [r for r in t if r.policy.domain == "b.com"]
    assert {r.policy.p for r in a if day(r) < 5} == {sender_pool("a.com").default_policy.p}
    assert len({r.policy.p for r in a}) == 2  # changed from day 5 on, and stays changed
    assert len({r.policy.p for r in a if day(r) >= 5}) == 1
    assert len({r.policy for r in b}) == 1
    spoof_day = [r for r in b if day(r) == 3]
    assert all(len(r.records) > 8 for r in spoof_day)
    # the new source keeps its IP, shared by reporters
    pool = sender_pool("b.com")
    known = {ip for s in pool.own + pool.third_party for ip in s.ips}
    new_ips = {
        x.source_ip for r in b if day(r) in (7, 8) for x in r.records if x.source_ip not in known
    }
    assert len(new_ips) == 1


def test_scenario_plan_coerce() -> None:
    assert ScenarioPlan.coerce(None).default is Scenario.ALL_PASS
    assert ScenarioPlan.coerce("forwarded").default is Scenario.FORWARDED
    p = ScenarioPlan.coerce({2: "ipv6", ("X.com", 1): "subdomain"})
    assert (
        p.scenario_for("x.com", 1) is Scenario.SUBDOMAIN
        and p.scenario_for("y.com", 2) is Scenario.IPV6
    )


def test_ground_truth_json_roundtrip() -> None:
    for s in Scenario:
        r = replace(mk(s), errors=("e1",))
        assert report_from_dict(report_to_dict(r)) == r
