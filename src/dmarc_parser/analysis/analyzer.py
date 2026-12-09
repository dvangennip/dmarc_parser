"""Entry point of the analysis domain."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta

from dmarc_parser.analysis import rules, stats
from dmarc_parser.analysis.classify import classify_all, ips_by_volume
from dmarc_parser.analysis.enrich import ForwardResolver, RdnsEnricher, RdnsInfo, Resolver
from dmarc_parser.analysis.ports import ReportStore
from dmarc_parser.config import Config
from dmarc_parser.models import Finding, RecordRow, WeeklyStats


class Analyzer:
    def __init__(
        self,
        config: Config,
        store: ReportStore,
        resolver: Resolver | None = None,
        forward_resolver: ForwardResolver | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.enricher = RdnsEnricher(store, config.enrichment, resolver, forward_resolver)

    def _rdns(self, records: Iterable[RecordRow], now: datetime) -> dict[str, RdnsInfo | None]:
        return self.enricher.lookup_many(ips_by_volume(records), now)

    def run_rules(self, now: datetime) -> list[Finding]:
        """Evaluate every anomaly rule; see ``rules`` for the windows used."""
        t = self.config.thresholds
        recent_start = now - rules.RECENT_WINDOW
        stale = now - rules.STALE_AFTER
        recent = [
            r
            for r in self.store.records_received_between(recent_start, now)
            if r.date_end >= stale and self.config.monitors(r.policy_domain)
        ]
        recent_ids = {r.report_row_id for r in recent}
        base_start = recent_start - timedelta(days=t.baseline_days)
        baseline = [
            r
            for r in self.store.records_for_period(base_start, now)
            if r.report_row_id not in recent_ids and self.config.monitors(r.policy_domain)
        ]
        rdns = self._rdns(recent, now)
        classes = classify_all([*recent, *baseline], rdns, self.config.senders)
        reports = [
            r
            for r in self.store.reports_for_period(base_start, now)
            if self.config.monitors(r.policy_domain)
        ]
        is_recent = [r.received_at >= recent_start and r.date_end >= stale for r in reports]
        ctx = rules.RuleContext(
            config=self.config,
            now=now,
            recent=recent,
            baseline=baseline,
            classes=classes,
            rdns=rdns,
            recent_reports=[r for r, new in zip(reports, is_recent, strict=True) if new],
            baseline_reports=[r for r, new in zip(reports, is_recent, strict=True) if not new],
            activity=self.store.reporter_activity(
                now - timedelta(days=t.baseline_days + t.silent_reporter_days), now
            ),
            latest_received=self.store.latest_received_by_domain(),
        )
        return rules.run_all(ctx)

    def weekly_stats(self, start: datetime, end: datetime) -> WeeklyStats:
        return stats.weekly_stats(self, start, end)
