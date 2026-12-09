from __future__ import annotations

from datetime import timedelta

from analysis_kit import (
    DAY,
    GOOGLE_IP,
    NOW,
    FakeDns,
    Seeder,
    analyzer,
    baseline,
    forwarded,
    google,
    mailchimp,
    make_config,
    normal_day,
    rec,
)

from dmarc_parser.config import Thresholds
from dmarc_parser.models import Disposition, Finding, Record, Severity
from dmarc_parser.storage import Repository

SPOOF_IP = "203.0.113.9"


def _run(repo: Repository, now=NOW, dns: FakeDns | None = None, **cfg: object) -> list[Finding]:  # type: ignore[no-untyped-def]
    return analyzer(make_config(**cfg), repo, dns).run_rules(now)  # type: ignore[arg-type]


def _keys(findings: list[Finding]) -> list[str]:
    return sorted(f.key for f in findings)


def _spoof(count: int = 40, ip: str = SPOOF_IP) -> Record:
    return rec(ip, count, dkim="fail", spf="fail", dkim_auth=[])


# -- clean days -----------------------------------------------------------------


def test_clean_day_has_no_findings(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.days(1, 2)
    assert _run(repo) == []


def test_fresh_install_without_data(repo: Repository) -> None:
    assert _run(repo) == []


def test_fresh_install_first_reports_only_flags_real_problems(
    repo: Repository, seeder: Seeder
) -> None:
    seeder.days(1, 1)  # no baseline at all
    assert _run(repo) == []


def test_backfilled_old_reports_are_not_news(repo: Repository, seeder: Seeder) -> None:
    # A mailbox full of old reports ingested today: received now, but periods long past.
    for d in range(9, 30):
        seeder.report([*normal_day(), _spoof()], day=d, received=NOW - timedelta(hours=1))
    seeder.days(1, 2)
    assert _run(repo) == []


def test_forwarding_noise_raises_nothing(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    noisy = [
        google(),
        mailchimp(),
        forwarded(400),  # much more forwarding than usual
        rec("192.0.2.60", 300, dkim="fail", spf="fail", reasons=["mailing_list"]),
        rec("192.0.2.61", 200, dkim="pass", spf="fail", spf_auth=[("relay.example.net", "pass")]),
    ]
    seeder.days(1, 2, noisy)
    assert _run(repo) == []


# -- 1. known sender failing ----------------------------------------------------


def test_known_sender_failing(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.days(1, 2, [google(), mailchimp(dkim="fail", dkim_auth=[("mcsv.net", "pass", "k1")])])
    findings = [f for f in _run(repo) if f.rule == "known_sender_failing"]
    assert len(findings) == 1
    f = findings[0]
    assert f.key == "known_sender_failing:example.com:Mailchimp"
    assert f.severity is Severity.WARNING
    assert f.domain == "example.com"
    assert f.data["failed"] == 26 and f.data["mechanism"] == "DKIM signing"
    assert "signed as mcsv.net" in f.detail and "What to do" in f.detail


def test_known_sender_failing_threshold_edge(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([google(), rec(GOOGLE_IP, 5, dkim="fail", spf="fail", dkim_auth=[])], day=1)
    assert [f.data["failed"] for f in _run(repo) if f.rule == "known_sender_failing"] == [5]


def test_known_sender_below_threshold(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([google(), rec(GOOGLE_IP, 4, dkim="fail", spf="fail", dkim_auth=[])], day=1)
    assert [f for f in _run(repo) if f.rule == "known_sender_failing"] == []


def test_known_sender_failing_blocked_mail_is_critical(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder, p=Disposition.QUARANTINE)
    broken = rec(
        GOOGLE_IP, 9, dkim="fail", spf="fail", dkim_auth=[], disposition=Disposition.QUARANTINE
    )
    seeder.report([google(), broken], day=1, p=Disposition.QUARANTINE)
    (f,) = [f for f in _run(repo) if f.rule == "known_sender_failing"]
    assert f.severity is Severity.CRITICAL
    assert "9 quarantined" in f.detail


def test_unconfirmed_rdns_does_not_make_a_known_sender(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([google(), _spoof(20, "198.18.0.1")], day=1)
    dns = FakeDns(
        ptr={GOOGLE_IP: "mail-sor-f41.google.com", "198.18.0.1": "fake.google.com"},
        forward={"mail-sor-f41.google.com": [GOOGLE_IP], "fake.google.com": ["8.8.8.8"]},
    )
    findings = _run(repo, dns=dns)
    assert [f.rule for f in findings if f.rule != "fail_rate_spike"] == ["new_unknown_source"]
    assert "fake[.]google" not in findings[0].detail  # defanging is reporting's job
    assert "unverified name" in findings[0].detail


# -- 2. new unknown source ------------------------------------------------------


def test_new_unknown_source(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([*normal_day(), _spoof(40)], day=1)
    findings = [f for f in _run(repo) if f.rule == "new_unknown_source"]
    assert _keys(findings) == ["new_unknown_source:example.com:net:203.0.113.0/24"]
    f = findings[0]
    assert f.severity is Severity.WARNING
    assert f.data["ips"] == [SPOOF_IP] and f.data["failed"] == 40
    assert SPOOF_IP in f.detail and "spoofing" in f.detail


def test_new_unknown_source_threshold_edge(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([*normal_day(), _spoof(10)], day=1)
    assert len([f for f in _run(repo) if f.rule == "new_unknown_source"]) == 1


def test_new_unknown_source_below_threshold(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([*normal_day(), _spoof(9)], day=1)
    assert [f for f in _run(repo) if f.rule == "new_unknown_source"] == []


def test_source_seen_in_baseline_is_not_new(repo: Repository, seeder: Seeder) -> None:
    seeder.days(3, 16, [*normal_day(), _spoof(40)])
    seeder.days(1, 2, [*normal_day(), _spoof(40)])
    assert [f for f in _run(repo) if f.rule == "new_unknown_source"] == []


def test_passing_unknown_source_is_ignored(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([*normal_day(), rec("192.0.2.200", 500)], day=1)
    assert _run(repo) == []


def test_spoofing_run_across_many_ips_gives_few_findings(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    many = [_spoof(3, f"198.{18 + i // 200}.{i % 200}.{i % 7 + 1}") for i in range(300)]
    seeder.report([*normal_day(), *many], day=1)
    findings = [f for f in _run(repo) if f.rule == "new_unknown_source"]
    assert _keys(findings) == ["new_unknown_source:example.com:other"]
    assert findings[0].data["ip_count"] == 300 and findings[0].data["failed"] == 900


def test_one_network_is_one_finding(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([*normal_day(), *(_spoof(5, f"203.0.113.{i}") for i in range(1, 21))], day=1)
    findings = [f for f in _run(repo) if f.rule == "new_unknown_source"]
    assert _keys(findings) == ["new_unknown_source:example.com:net:203.0.113.0/24"]
    assert findings[0].data["ip_count"] == 20


def test_confirmed_rdns_groups_across_networks(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    ips = ["198.18.1.1", "198.18.2.1", "198.18.3.1"]
    seeder.report([*normal_day(), *(_spoof(5, ip) for ip in ips)], day=1)
    hosts = {ip: f"mx{i}.bulk-mailer.example" for i, ip in enumerate(ips)}
    dns = FakeDns(ptr=hosts, forward={h: [ip] for ip, h in hosts.items()})
    findings = [f for f in _run(repo, dns=dns) if f.rule == "new_unknown_source"]
    assert _keys(findings) == ["new_unknown_source:example.com:rdns:bulk-mailer.example"]


def test_new_source_findings_are_capped_per_domain(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    spoofs = [_spoof(50 - i, f"198.{18 + i}.0.1") for i in range(8)]
    seeder.report([*normal_day(), *spoofs], day=1)
    findings = [f for f in _run(repo) if f.rule == "new_unknown_source"]
    assert len(findings) == 6
    assert "new_unknown_source:example.com:other" in _keys(findings)
    assert "new_unknown_source:example.com:net:198.18.0.0/24" in _keys(findings)


# -- 3. fail-rate spike ---------------------------------------------------------


def test_fail_rate_spike(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.days(1, 2, [*normal_day(), _spoof(40)])
    (f,) = [f for f in _run(repo) if f.rule == "fail_rate_spike"]
    assert f.key == "fail_rate_spike:example.com"
    assert f.data["baseline_rate"] == 0.0 and f.data["recent_rate"] > 40
    assert SPOOF_IP in f.detail


def _spike_setup(seeder: Seeder, failing: int) -> None:
    # Baseline: a known-but-unconfigured server always passes, so it is not "new" later.
    seeder.days(3, 16, [google(100), rec("192.0.2.77", 1)], orgs=("google.com",))
    seeder.report(
        [google(100 - failing), rec("192.0.2.77", failing, dkim="fail", spf="fail")], day=1
    )


def test_fail_rate_spike_threshold_edge(repo: Repository, seeder: Seeder) -> None:
    _spike_setup(seeder, 15)  # exactly 15.0 points above a 0% baseline
    assert [f.rule for f in _run(repo) if f.rule == "fail_rate_spike"] == ["fail_rate_spike"]


def test_fail_rate_below_spike(repo: Repository, seeder: Seeder) -> None:
    _spike_setup(seeder, 14)
    assert [f for f in _run(repo) if f.rule == "fail_rate_spike"] == []


def test_fail_rate_spike_needs_volume(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.report([google(10), rec("192.0.2.77", 39, dkim="fail", spf="fail")], day=1)
    t = Thresholds(new_source_min_messages=1000)
    assert [f for f in _run(repo, thresholds=t) if f.rule == "fail_rate_spike"] == []


def test_fail_rate_spike_needs_baseline(repo: Repository, seeder: Seeder) -> None:
    seeder.days(1, 2, [*normal_day(), _spoof(40)])
    assert [f for f in _run(repo) if f.rule == "fail_rate_spike"] == []


# -- 4. policy changed ----------------------------------------------------------


def test_policy_weakened_is_critical(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder, p=Disposition.REJECT)
    seeder.days(1, 2, p=Disposition.NONE)
    (f,) = [f for f in _run(repo) if f.rule == "policy_changed"]
    assert f.severity is Severity.CRITICAL
    assert f.key == "policy_changed:example.com:p=reject->p=none"
    assert "p: reject -> none" in f.detail and "_dmarc.example.com" in f.detail
    assert f.data["changes"] == ["p: reject -> none"]
    assert f.data["weakened"] is True


def test_policy_tightened_is_info(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.days(1, 2, p=Disposition.QUARANTINE, pct=50)
    (f,) = [f for f in _run(repo) if f.rule == "policy_changed"]
    assert f.severity is Severity.INFO
    assert f.data["to"] == "p=quarantine; pct=50"


def test_policy_pct_lowered_is_weakening(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder, p=Disposition.REJECT)
    seeder.days(1, 2, p=Disposition.REJECT, pct=20)
    (f,) = [f for f in _run(repo) if f.rule == "policy_changed"]
    assert f.severity is Severity.CRITICAL and f.data["changes"] == ["pct: 100 -> 20"]


def test_policy_subdomain_policy_weakened(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder, p=Disposition.REJECT)
    seeder.days(1, 2, p=Disposition.REJECT, sp=Disposition.NONE)
    (f,) = [f for f in _run(repo) if f.rule == "policy_changed"]
    assert f.severity is Severity.CRITICAL and f.data["changes"] == ["sp: reject -> none"]


def test_policy_unchanged(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder, p=Disposition.REJECT)
    seeder.days(1, 2, p=Disposition.REJECT)
    assert [f for f in _run(repo) if f.rule == "policy_changed"] == []


def test_policy_lagging_reporter_does_not_hide_change(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder, p=Disposition.REJECT)
    seeder.days(1, 2, orgs=("google.com", "Microsoft"), p=Disposition.NONE)
    seeder.report(normal_day(), day=2, org="Lagging", p=Disposition.REJECT)  # stale DNS cache
    assert [f.key for f in _run(repo) if f.rule == "policy_changed"] == [
        "policy_changed:example.com:p=reject->p=none"
    ]


def test_policy_change_without_history_is_ignored(repo: Repository, seeder: Seeder) -> None:
    seeder.days(1, 2, p=Disposition.NONE)
    assert [f for f in _run(repo) if f.rule == "policy_changed"] == []


# -- 5. silent reporters --------------------------------------------------------


def test_reporter_silent(repo: Repository, seeder: Seeder) -> None:
    seeder.days(5, 16)  # google.com + Yahoo
    seeder.days(1, 4, orgs=("google.com",))  # Yahoo goes quiet
    findings = _run(repo)
    assert _keys(findings) == ["reporter_silent:example.com:Yahoo"]
    assert findings[0].severity is Severity.INFO


def test_irregular_reporter_silence_is_ignored(repo: Repository, seeder: Seeder) -> None:
    seeder.days(5, 16, orgs=("google.com",))
    seeder.days(5, 8, orgs=("Tiny ISP",))  # only 4 reports: not regular
    seeder.days(1, 4, orgs=("google.com",))
    assert _run(repo) == []


def test_reporter_silent_threshold_edge(repo: Repository, seeder: Seeder) -> None:
    seeder.days(1, 16, orgs=("google.com",))
    seeder.days(4, 16, orgs=("Yahoo",))  # last Yahoo report received 3 days + 21 h ago
    t = Thresholds(silent_reporter_days=4)
    assert _run(repo, thresholds=t) == []
    assert _keys(_run(repo, thresholds=Thresholds(silent_reporter_days=3))) == [
        "reporter_silent:example.com:Yahoo"
    ]


def test_no_reports_at_all(repo: Repository, seeder: Seeder) -> None:
    seeder.days(5, 16)
    findings = _run(repo)
    assert _keys(findings) == ["no_reports_at_all:example.com"]
    f = findings[0]
    assert f.severity is Severity.WARNING and "rua=" in f.detail


def test_no_reports_counts_subdomain_reports(repo: Repository, seeder: Seeder) -> None:
    seeder.days(5, 16)
    seeder.days(1, 2, domain="shop.example.com", orgs=("google.com",))
    assert "no_reports_at_all:example.com" not in _keys(_run(repo))


def test_no_reports_only_for_domain_with_history(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.days(1, 2)
    assert _run(repo, domains=("example.com", "example.org")) == []


# -- determinism and key stability ----------------------------------------------


def test_keys_stable_across_two_days(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder, p=Disposition.REJECT)
    broken = mailchimp(dkim="fail", dkim_auth=[("mcsv.net", "pass", "k1")])
    seeder.days(1, 2, [google(), broken, forwarded(), _spoof(40)], p=Disposition.NONE)
    day1 = _run(repo)
    day2 = _run(repo, now=NOW + DAY)
    expected = [
        "fail_rate_spike:example.com",
        "known_sender_failing:example.com:Mailchimp",
        "new_unknown_source:example.com:net:203.0.113.0/24",
        "policy_changed:example.com:p=reject->p=none",
    ]
    assert _keys(day1) == expected
    assert _keys(day2) == expected
    assert day1 == _run(repo)  # deterministic


def test_new_source_stops_being_new(repo: Repository, seeder: Seeder) -> None:
    baseline(seeder)
    seeder.days(1, 2, [*normal_day(), _spoof(40)])
    later = NOW + 4 * DAY
    for d in range(-3, 1):
        seeder.report([*normal_day(), _spoof(40)], day=d)
    assert [f for f in _run(repo, now=later) if f.rule == "new_unknown_source"] == []
