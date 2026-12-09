from __future__ import annotations

from datetime import datetime

import pytest
from analysis_kit import (
    DAY,
    MIDNIGHT,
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

from dmarc_parser.models import Disposition, ReadinessVerdict, SourceCategory, WeeklyStats
from dmarc_parser.storage import Database, Repository

START, END = MIDNIGHT - 7 * DAY, MIDNIGHT
SPOOF_IP = "203.0.113.9"


def _weekly(repo: Repository, dns: FakeDns | None = None, **cfg: object) -> WeeklyStats:
    return analyzer(make_config(**cfg), repo, dns).weekly_stats(START, END)  # type: ignore[arg-type]


def _sql(db: Database, start: datetime, end: datetime, domain: str) -> dict[str, int]:
    conn = db.connection
    row = conn.execute(
        "SELECT COALESCE(SUM(rc.count), 0) AS messages,"
        " COALESCE(SUM(CASE WHEN rc.dkim_aligned = 'pass' OR rc.spf_aligned = 'pass'"
        "   THEN rc.count ELSE 0 END), 0) AS pass,"
        " COALESCE(SUM(CASE WHEN rc.dkim_aligned = 'pass' THEN rc.count ELSE 0 END), 0) AS dkim,"
        " COALESCE(SUM(CASE WHEN rc.spf_aligned = 'pass' THEN rc.count ELSE 0 END), 0) AS spf,"
        " COALESCE(SUM(CASE WHEN rc.disposition = 'quarantine' THEN rc.count ELSE 0 END), 0)"
        "   AS quarantine"
        " FROM records rc JOIN reports rp ON rp.id = rc.report_id"
        " WHERE rp.date_begin >= ? AND rp.date_begin < ? AND rp.policy_domain = ?",
        (int(start.timestamp()), int(end.timestamp()), domain),
    ).fetchone()
    reports = conn.execute(
        "SELECT COUNT(*) AS n, COUNT(DISTINCT org_name) AS orgs FROM reports"
        " WHERE date_begin >= ? AND date_begin < ? AND policy_domain = ?",
        (int(start.timestamp()), int(end.timestamp()), domain),
    ).fetchone()
    return {**dict(row), "reports": reports["n"], "reporters": reports["orgs"]}


def _seed_mixed(seeder: Seeder) -> None:
    baseline(seeder)
    broken = mailchimp(dkim="fail", dkim_auth=[("mcsv.net", "pass", "k1")])
    seeder.days(
        1,
        2,
        [google(), broken, forwarded(), rec(SPOOF_IP, 40, dkim="fail", spf="fail", dkim_auth=[])],
    )
    seeder.report(
        [rec("198.51.100.3", 7, dkim="fail", spf="fail", disposition=Disposition.QUARANTINE)],
        day=3,
        org="Microsoft",
    )
    seeder.report([google(12)], day=2, domain="example.org", org="google.com")


def test_weekly_figures_match_sql(db: Database, repo: Repository, seeder: Seeder) -> None:
    _seed_mixed(seeder)
    stats = _weekly(repo, domains=("example.com", "example.org"))
    assert [d.domain for d in stats.domains] == ["example.com", "example.org"]
    for d in stats.domains:
        for figs, (a, b) in ((d.current, (START, END)), (d.previous, (START - 7 * DAY, START))):
            want = _sql(db, a, b, d.domain)
            assert figs.messages == want["messages"]
            assert figs.dmarc_pass == want["pass"]
            assert figs.dkim_aligned == want["dkim"]
            assert figs.spf_aligned == want["spf"]
            assert figs.dispositions["quarantine"] == want["quarantine"]
            assert figs.reports == want["reports"]
            assert figs.reporters == want["reporters"]
    com = stats.domains[0]
    assert com.current.reporters == 3
    assert com.current.pass_rate == pytest.approx(
        100 * com.current.dmarc_pass / com.current.messages
    )
    total = (
        _sql(db, START, END, "example.com")["messages"]
        + _sql(db, START, END, "example.org")["messages"]
    )
    assert stats.total.messages == total


def test_weekly_sources_issues_and_actions(repo: Repository, seeder: Seeder) -> None:
    _seed_mixed(seeder)
    dns = FakeDns(
        ptr={"209.85.220.41": "mail-sor-f41.google.com", SPOOF_IP: "mail.evil.example"},
        forward={"mail-sor-f41.google.com": ["209.85.220.41"]},
    )
    d = _weekly(repo, dns).domains[0]
    labels = {(s.category, s.label) for s in d.top_sources}
    assert (SourceCategory.KNOWN, "Google Workspace") in labels
    assert (SourceCategory.KNOWN, "Mailchimp") in labels
    assert (SourceCategory.FORWARDER, "Forwarded mail") in labels
    assert (SourceCategory.UNKNOWN, "mail.evil.example") in labels
    assert [s.messages for s in d.top_sources] == sorted(
        (s.messages for s in d.top_sources), reverse=True
    )

    top = d.unknown_failing[0]
    assert (top.ip, top.failed, top.rdns, top.rdns_confirmed) == (
        SPOOF_IP,
        106,
        "mail.evil.example",
        False,
    )
    assert top.failure == "SPF fail, no DKIM" and top.header_from == ("example.com",)
    assert d.unknown_failing_total == 2

    (issue,) = d.sender_issues
    assert (issue.sender, issue.failed, issue.mechanism) == ("Mailchimp", 26, "DKIM signing")

    actions = _weekly(repo, dns).actions
    assert actions[0] == "Fix DKIM signing for Mailchimp on example.com (26 messages failed)."
    assert actions[1].startswith("Identify or ignore source 203.0.113.9 (mail.evil.example): 106")
    assert actions[-1] == "No DMARC record changes needed."
    assert d.readiness.verdict is ReadinessVerdict.NOT_READY
    assert any("Mailchimp still fails" in b for b in d.readiness.blockers)


def _clean_history(seeder: Seeder, days: int = 16, **policy: object) -> None:
    seeder.days(1, days, **policy)


@pytest.mark.parametrize(
    ("policy", "verdict", "next_step", "advice"),
    [
        ({"p": Disposition.NONE}, ReadinessVerdict.READY, "p=quarantine", "pct=25"),
        ({"p": Disposition.QUARANTINE}, ReadinessVerdict.READY, "p=reject", "p=reject"),
        ({"p": Disposition.QUARANTINE, "pct": 50}, ReadinessVerdict.READY, "pct=100", "50 to 100"),
        ({"p": Disposition.REJECT}, ReadinessVerdict.ENFORCED, None, "Fully protected"),
    ],
)
def test_readiness_ladder(
    repo: Repository,
    seeder: Seeder,
    policy: dict[str, object],
    verdict: ReadinessVerdict,
    next_step: str | None,
    advice: str,
) -> None:
    _clean_history(seeder, **policy)
    stats = _weekly(repo)
    r = stats.domains[0].readiness
    assert (r.verdict, r.next_step) == (verdict, next_step)
    assert advice in r.advice
    assert r.legit_pass_rate == 100.0 and r.blockers == ()
    if verdict is ReadinessVerdict.READY:
        assert stats.actions[-1] == f"Tighten the DMARC policy of example.com: {next_step}."


def test_readiness_needs_enough_days(repo: Repository, seeder: Seeder) -> None:
    _clean_history(seeder, days=5)
    r = _weekly(repo).domains[0].readiness
    assert r.verdict is ReadinessVerdict.NOT_READY
    assert r.days_of_data == 5 and "Only 5 days" in r.blockers[0]


def test_readiness_pass_rate_edge(repo: Repository, seeder: Seeder) -> None:
    # 98 of 100 messages of your own services pass: exactly the threshold.
    seeder.days(3, 16, [google(100)], orgs=("google.com",))
    seeder.report([google(98), rec("209.85.220.41", 2, dkim="fail", spf="fail")], day=1)
    seeder.report([google(100)], day=2)
    from dmarc_parser.config import Thresholds

    t = Thresholds(known_sender_fail_min_messages=3)
    r = _weekly(repo, thresholds=t).domains[0].readiness
    assert r.legit_pass_rate is not None and r.legit_pass_rate > 99
    seeder.report([rec("209.85.220.41", 40, dkim="fail", spf="fail")], day=1, org="Yahoo")
    r = _weekly(repo, thresholds=t).domains[0].readiness
    assert r.verdict is ReadinessVerdict.NOT_READY
    assert any("passes DMARC (needed: 98.0%)" in b for b in r.blockers)


def test_readiness_without_configured_senders(repo: Repository, seeder: Seeder) -> None:
    _clean_history(seeder)
    r = _weekly(repo, senders=()).domains[0].readiness
    assert r.verdict is ReadinessVerdict.NOT_READY
    assert "[[senders]]" in r.blockers[0]


def test_readiness_at_reject_still_reports_failing_senders(
    repo: Repository, seeder: Seeder
) -> None:
    seeder.days(3, 16, p=Disposition.REJECT)
    seeder.days(
        1,
        2,
        [
            google(),
            rec("209.85.220.41", 20, dkim="fail", spf="fail", disposition=Disposition.REJECT),
        ],
        p=Disposition.REJECT,
    )
    r = _weekly(repo).domains[0].readiness
    assert r.verdict is ReadinessVerdict.ENFORCED
    assert any("Google Workspace still fails" in b for b in r.blockers)


def test_readiness_mentions_weaker_subdomain_policy(repo: Repository, seeder: Seeder) -> None:
    _clean_history(seeder, p=Disposition.QUARANTINE, sp=Disposition.NONE)
    assert "sp=none" in _weekly(repo).domains[0].readiness.advice


def test_empty_week_fresh_install(repo: Repository) -> None:
    stats = _weekly(repo)
    (d,) = stats.domains
    assert stats.total.messages == 0 and stats.total.pass_rate is None
    assert d.policy is None and d.top_sources == () and d.unknown_failing == ()
    assert d.readiness.verdict is ReadinessVerdict.NO_DATA
    assert stats.actions[0].startswith("No reports received for example.com yet")


def test_empty_week_after_history(repo: Repository, seeder: Seeder) -> None:
    seeder.days(10, 20, p=Disposition.QUARANTINE)
    stats = _weekly(repo)
    d = stats.domains[0]
    assert d.current.messages == 0 and d.previous.messages > 0
    assert d.policy is not None and d.policy.p is Disposition.QUARANTINE
    assert stats.actions[0].startswith("No reports received for example.com this week")


def test_clean_week_has_nothing_to_do_but_tighten(repo: Repository, seeder: Seeder) -> None:
    seeder.days(1, 16, [*normal_day()], p=Disposition.REJECT)
    assert _weekly(repo).actions == (
        "Nothing to do: your own mail passes and no DMARC changes are needed.",
    )
