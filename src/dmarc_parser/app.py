"""Composition root: the only module that wires the domains together.

``Service`` owns the ingest pipeline (mail → parsing → storage), the digest
jobs (analysis → reporting → mail) and the long-running loop.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from dmarc_parser import __version__, scheduler
from dmarc_parser.analysis import Analyzer
from dmarc_parser.config import AccountConfig, Config, Limits, get_secret
from dmarc_parser.mail import ImapFetcher, Mailer, MailError
from dmarc_parser.models import (
    Attachment,
    Digest,
    FetchedMessage,
    IngestStatus,
    MailboxCursor,
    Severity,
)
from dmarc_parser.parsing import RejectCode, ReportRejected, parse_attachment
from dmarc_parser.reporting import build_daily, build_weekly
from dmarc_parser.storage import Database, Repository

log = logging.getLogger(__name__)

TICK_SECONDS = 30
RENOTIFY_AFTER = timedelta(days=7)
POLL_BACKOFF_CAP_SECONDS = 6 * 3600
DIGEST_BACKOFF_BASE_SECONDS = 300
DIGEST_BACKOFF_CAP_SECONDS = 3600
PRUNE_INTERVAL = timedelta(hours=24)
# A message that cannot be downloaded or hits an internal error is tried again on later
# polls, holding the mailbox cursor in place, before it is skipped for good.
MAX_INGEST_ATTEMPTS = 5

# Rejections that only mean "this was not a DMARC report" are informational.
# Everything else suggests a hostile or broken sender and warrants attention.
_BENIGN_REJECTS = frozenset({RejectCode.NOT_DMARC, RejectCode.UNSUPPORTED_TYPE})

# Message outcome when attachments disagree: the most useful result wins.
_STATUS_RANK = {
    IngestStatus.STORED: 5,
    IngestStatus.DUPLICATE: 4,
    IngestStatus.FOREIGN_DOMAIN: 3,
    IngestStatus.REJECTED: 2,
    IngestStatus.NOT_DMARC: 1,
}


class Fetcher(Protocol):
    def fetch_new(self, cursor: MailboxCursor | None) -> Iterator[FetchedMessage]: ...
    def mark_processed(self, msg: FetchedMessage) -> None: ...


class Sender(Protocol):
    def send(self, subject: str, body: str, recipients: Sequence[str]) -> Sequence[str] | None:
        """Send one message; return the recipients the server refused, if any."""
        ...


FetcherFactory = Callable[[AccountConfig, Limits, str], AbstractContextManager[Fetcher]]


@dataclass(slots=True)
class AccountStatus:
    last_attempt: datetime | None = None
    last_success: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    next_attempt: datetime | None = None
    last_poll_counts: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class DigestStatus:
    last_sent: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    retry_at: datetime | None = None


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _default_fetcher(
    account: AccountConfig, limits: Limits, password: str
) -> AbstractContextManager[Fetcher]:
    return ImapFetcher(account, limits, password)


class Service:
    def __init__(
        self,
        config: Config,
        *,
        env: Mapping[str, str] | None = None,
        clock: Callable[[], datetime] = _utcnow,
        fetcher_factory: FetcherFactory = _default_fetcher,
        mailer: Sender | None = None,
        analyzer: Analyzer | None = None,
    ) -> None:
        self.config = config
        self._env = env
        self._clock = clock
        self._fetcher_factory = fetcher_factory
        self.db = Database(config.db_path)
        self.db.migrate()
        self.repo = Repository(self.db)
        self.mailer: Sender = mailer or Mailer(
            config.smtp, get_secret(config.smtp.password_env, env)
        )
        self.analyzer = analyzer or Analyzer(config, self.repo)

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._started_at = clock()
        self._last_tick: datetime | None = None
        self._last_prune: datetime | None = None
        self._accounts = {a.name: AccountStatus() for a in config.accounts}
        self._attempts: dict[tuple[str, int, int], int] = {}
        self._digests = {"daily": DigestStatus(), "weekly": DigestStatus()}

    # ------------------------------------------------------------------
    # Ingestion
    # ------------------------------------------------------------------

    def ingest_message(
        self, msg: FetchedMessage, now: datetime, *, final: bool = True
    ) -> IngestStatus:
        """Run one fetched message through parsing and storage. Never raises.

        ``IngestStatus.ERROR`` means the message could not be downloaded or an internal
        error occurred. With ``final=False`` such a failure is not recorded, because the
        caller will try the message again.
        """
        status: IngestStatus
        detail: str | None
        if msg.fetch_failed:
            status, detail = IngestStatus.ERROR, "message could not be downloaded from the mailbox"
        else:
            try:
                status, detail = self._ingest(msg, now)
            except Exception:
                log.exception(
                    "unexpected failure on message uid=%s account=%s", msg.uid, msg.account
                )
                status, detail = IngestStatus.ERROR, "internal error while processing"
        if status is IngestStatus.ERROR:
            if not final:
                return status
            self._event("ingest_error", Severity.WARNING, f"{detail}; skipped", now, msg)
        try:
            self.repo.log_message(msg, status, detail, now)
        except Exception:
            log.exception("could not log message uid=%s account=%s", msg.uid, msg.account)
        return status

    def _ingest(self, msg: FetchedMessage, now: datetime) -> tuple[IngestStatus, str | None]:
        if msg.oversized:
            reason = f"message of {msg.size} bytes exceeds the size limit; not downloaded"
            self._event("message_oversized", Severity.WARNING, reason, now, msg)
            return IngestStatus.OVERSIZED, reason
        if msg.skipped_kind:
            return IngestStatus.SKIPPED_KIND, msg.skipped_kind
        if not msg.attachments:
            return IngestStatus.NOT_DMARC, "malformed message" if msg.malformed else None

        row_id = self.repo.log_message(msg, IngestStatus.NOT_DMARC, None, now)
        best = IngestStatus.NOT_DMARC
        details: list[str] = []
        for attachment in msg.attachments:
            status, detail = self._ingest_attachment(msg, row_id, attachment, now)
            if _STATUS_RANK[status] > _STATUS_RANK[best]:
                best = status
            if detail:
                details.append(detail)
        return best, "; ".join(details)[:500] or None

    def _ingest_attachment(
        self, msg: FetchedMessage, row_id: int, attachment: Attachment, now: datetime
    ) -> tuple[IngestStatus, str | None]:
        data = attachment.data
        digest = hashlib.sha256(data).hexdigest()
        try:
            parsed = parse_attachment(
                data,
                filename=attachment.filename,
                content_type=attachment.content_type,
                limits=self.config.limits,
            )
        except ReportRejected as exc:
            benign = exc.code in _BENIGN_REJECTS
            self._event(
                "attachment_rejected",
                Severity.INFO if benign else Severity.WARNING,
                f"{exc.code.value}: {exc.message}",
                now,
                msg,
                {"code": exc.code.value, "sha256": digest, "size": len(data)},
            )
            status = IngestStatus.NOT_DMARC if benign else IngestStatus.REJECTED
            return status, exc.code.value

        report = parsed.report
        if not self.config.monitors(report.policy.domain):
            self._event(
                "foreign_domain",
                Severity.WARNING,
                f"report from {report.org_name} is about {report.policy.domain}, "
                "which is not a monitored domain; not stored",
                now,
                msg,
                {"domain": report.policy.domain, "org_name": report.org_name},
            )
            return IngestStatus.FOREIGN_DOMAIN, report.policy.domain

        keep_raw = self.config.raw_retention_days > 0
        stored = self.repo.store_report(
            report,
            raw_xml=parsed.xml if keep_raw else None,
            raw_sha256=hashlib.sha256(parsed.xml).hexdigest(),
            message_row_id=row_id,
            now=now,
        )
        if stored is None:
            return IngestStatus.DUPLICATE, None
        return IngestStatus.STORED, None

    def _event(
        self,
        kind: str,
        severity: Severity,
        message: str,
        now: datetime,
        msg: FetchedMessage | None = None,
        data: dict[str, Any] | None = None,
        account: str | None = None,
    ) -> None:
        payload = dict(data or {})
        if msg is not None:
            payload.update(uid=msg.uid, from_addr=msg.from_addr, subject=msg.subject)
            account = msg.account
        try:
            self.repo.add_event(kind, severity, message, now, account=account, data=payload)
        except Exception:
            log.exception("could not record event %s", kind)
        log.log(
            logging.WARNING if severity is not Severity.INFO else logging.INFO,
            "%s account=%s: %s",
            kind,
            account,
            message,
        )

    # ------------------------------------------------------------------
    # Polling
    # ------------------------------------------------------------------

    def poll_account(self, account: AccountConfig) -> bool:
        """Fetch and ingest new mail for one account. Returns True on success."""
        now = self._clock()
        status = self._accounts[account.name]
        with self._lock:
            status.last_attempt = now
        counts: dict[str, int] = {}
        try:
            password = get_secret(account.password_env, self._env)
            if not password:
                raise MailError(f"environment variable {account.password_env} is not set")
            cursor = self.repo.get_cursor(account.name, account.folder)
            with self._fetcher_factory(account, self.config.limits, password) as fetcher:
                for msg in fetcher.fetch_new(cursor):
                    if self._stop.is_set():
                        break
                    key = (account.name, msg.uidvalidity, msg.uid)
                    attempt = self._attempts.get(key, 0) + 1
                    final = attempt >= MAX_INGEST_ATTEMPTS
                    outcome = self.ingest_message(msg, self._clock(), final=final)
                    if outcome is IngestStatus.ERROR and not final:
                        # Leave the cursor where it is: this message, and the ones after
                        # it, are picked up again on the next poll.
                        self._attempts[key] = attempt
                        counts["retry_later"] = 1
                        log.warning(
                            "uid=%s account=%s failed (attempt %d of %d); will retry",
                            msg.uid,
                            account.name,
                            attempt,
                            MAX_INGEST_ATTEMPTS,
                        )
                        break
                    self._attempts.pop(key, None)
                    counts[outcome.value] = counts.get(outcome.value, 0) + 1
                    if account.mode == "dedicated" and outcome in (
                        IngestStatus.STORED,
                        IngestStatus.DUPLICATE,
                    ):
                        try:
                            fetcher.mark_processed(msg)
                        except MailError as exc:
                            log.warning("could not move uid=%s: %s", msg.uid, exc)
                    self.repo.set_cursor(
                        account.name, account.folder, MailboxCursor(msg.uidvalidity, msg.uid)
                    )
        except MailError as exc:
            self._poll_failed(account, status, str(exc), counts)
            return False
        except Exception:
            log.exception("unexpected failure polling %s", account.name)
            self._poll_failed(account, status, "internal error while polling", counts)
            return False

        done = self._clock()
        with self._lock:
            recovered = status.consecutive_failures > 0
            status.last_success = done
            status.last_error = None
            status.consecutive_failures = 0
            status.last_poll_counts = counts
            status.next_attempt = done + timedelta(minutes=self.config.poll_interval_minutes)
        if recovered:
            self._event(
                "imap_recovered",
                Severity.INFO,
                "mailbox reachable again",
                done,
                account=account.name,
            )
        if counts:
            log.info("polled %s: %s", account.name, counts)
        return True

    def _poll_failed(
        self, account: AccountConfig, status: AccountStatus, error: str, counts: dict[str, int]
    ) -> None:
        now = self._clock()
        with self._lock:
            status.consecutive_failures += 1
            failures = status.consecutive_failures
            status.last_error = error
            status.last_poll_counts = counts
            delay = scheduler.backoff_seconds(
                failures, self.config.poll_interval_minutes * 60, POLL_BACKOFF_CAP_SECONDS
            )
            status.next_attempt = now + timedelta(seconds=delay)
        if failures == 1:
            # One event per outage, not one per retry.
            self._event("imap_error", Severity.WARNING, error, now, account=account.name)
        else:
            log.warning("poll of %s failed again (%d in a row): %s", account.name, failures, error)

    def poll_all(self) -> bool:
        return all([self.poll_account(a) for a in self.config.accounts])

    # ------------------------------------------------------------------
    # Digests
    # ------------------------------------------------------------------

    def run_daily(self, now: datetime, *, dry_run: bool = False) -> Digest | None:
        """Evaluate rules and send the daily digest if anything needs attention."""
        for finding in self.analyzer.run_rules(now):
            self.repo.upsert_finding(finding, now)
        pending = self.repo.findings_pending(now, RENOTIFY_AFTER)
        since = self._state_time("daily_events_since") or now - timedelta(days=1)
        events = self.repo.events_between(since, now)
        digest = build_daily(pending, events, config=self.config, now=now)
        if dry_run:
            return digest
        if digest is not None:
            self._send(digest, now)
            # Only what the digest actually listed; findings cut by its length cap stay
            # pending and are sent with the next one.
            self.repo.mark_findings_notified(digest.finding_keys, now)
            log.info(
                "daily digest sent: %d of %d finding(s), %d event(s)",
                len(digest.finding_keys),
                len(pending),
                len(events),
            )
        self.repo.set_state("daily_events_since", now.isoformat(), now)
        return digest

    def run_weekly(
        self, now: datetime, *, period_end: datetime | None = None, dry_run: bool = False
    ) -> Digest:
        """Send the weekly summary for the seven days before ``period_end``."""
        end = period_end or now
        stats = self.analyzer.weekly_stats(end - timedelta(days=7), end)
        digest = build_weekly(stats, config=self.config, now=now)
        if not dry_run:
            self._send(digest, now)
            log.info("weekly digest sent")
        return digest

    def _send(self, digest: Digest, now: datetime) -> None:
        """Send a digest. A recipient the server refuses is noted, not retried.

        The other recipients already have the message at that point, so treating the
        send as failed would deliver it to them again on every retry.
        """
        refused = self.mailer.send(digest.subject, digest.body, self.config.digest.recipients)
        for address in refused or ():
            self._event(
                "recipient_refused",
                Severity.INFO,
                "the mail server refused a digest recipient",
                now,
                data={"recipient": address},
            )

    def _state_time(self, key: str) -> datetime | None:
        value = self.repo.get_state(key)
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    def _run_due_digest(self, name: str, slot: datetime, now: datetime) -> None:
        key = f"{name}_last_slot"
        last = self._state_time(key)
        if last is None:
            # First start: do not send for a slot that passed before we existed.
            self.repo.set_state(key, slot.isoformat(), now)
            return
        status = self._digests[name]
        if last >= slot or (status.retry_at is not None and now < status.retry_at):
            return
        try:
            if name == "daily":
                self.run_daily(now)
            else:
                self.run_weekly(now, period_end=slot)
        except Exception as exc:
            if isinstance(exc, MailError):
                error = str(exc)
            else:
                log.exception("%s digest failed", name)
                error = "internal error while building the digest"
            with self._lock:
                status.consecutive_failures += 1
                failures = status.consecutive_failures
                status.last_error = error
                status.retry_at = now + timedelta(
                    seconds=scheduler.backoff_seconds(
                        failures, DIGEST_BACKOFF_BASE_SECONDS, DIGEST_BACKOFF_CAP_SECONDS
                    )
                )
            if failures == 1:
                self._event("smtp_error", Severity.WARNING, f"{name} digest not sent: {error}", now)
            return
        self.repo.set_state(key, slot.isoformat(), now)
        with self._lock:
            status.last_sent = now
            status.last_error = None
            status.consecutive_failures = 0
            status.retry_at = None

    # ------------------------------------------------------------------
    # Loop
    # ------------------------------------------------------------------

    def tick(self) -> None:
        """One scheduler pass: poll what is due, send what is due, prune daily."""
        now = self._clock()
        for account in self.config.accounts:
            if self._stop.is_set():
                return
            due = self._accounts[account.name].next_attempt
            if due is None or now >= due:
                self.poll_account(account)

        now = self._clock()
        digest = self.config.digest
        tz = self.config.timezone
        self._run_due_digest("daily", scheduler.latest_daily_slot(now, digest.daily_time, tz), now)
        self._run_due_digest(
            "weekly",
            scheduler.latest_weekly_slot(now, digest.weekly_day, digest.weekly_time, tz),
            now,
        )

        if self._last_prune is None or now - self._last_prune >= PRUNE_INTERVAL:
            try:
                removed = self.repo.prune(
                    now,
                    raw_retention_days=self.config.raw_retention_days,
                    message_log_retention_days=self.config.message_log_retention_days,
                )
                if any(removed.values()):
                    log.info("pruned: %s", removed)
            except Exception:
                log.exception("prune failed")
            self._last_prune = now

    def run_forever(self) -> None:
        log.info(
            "dmarc-parser %s started: %d account(s), %d domain(s)",
            __version__,
            len(self.config.accounts),
            len(self.config.domains),
        )
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                log.exception("tick failed")
            with self._lock:
                self._last_tick = self._clock()
            self._stop.wait(TICK_SECONDS)
        log.info("stopped")

    def stop(self) -> None:
        self._stop.set()

    def close(self) -> None:
        self.db.close()

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------

    def health(self) -> tuple[bool, dict[str, Any]]:
        """Healthy while the loop keeps ticking. Mail outages do not count:
        restarting the container would not fix them, and /status shows them."""
        now = self._clock()
        with self._lock:
            reference = self._last_tick or self._started_at
        age = (now - reference).total_seconds()
        # A tick may legitimately block on slow mailboxes for a while.
        allowed = max(600, 3 * self.config.poll_interval_minutes * 60)
        return age <= allowed, {"last_tick_age_seconds": round(age)}

    def status(self) -> dict[str, Any]:
        now = self._clock()
        digest = self.config.digest
        tz = self.config.timezone
        with self._lock:
            accounts = {name: asdict(s) for name, s in self._accounts.items()}
            digests = {name: asdict(s) for name, s in self._digests.items()}
            last_tick = self._last_tick
        for account in self.config.accounts:
            accounts[account.name]["mode"] = account.mode
        digests["daily"]["next_slot"] = scheduler.next_daily_slot(now, digest.daily_time, tz)
        digests["weekly"]["next_slot"] = scheduler.next_weekly_slot(
            now, digest.weekly_day, digest.weekly_time, tz
        )
        healthy, health = self.health()
        return {
            "version": __version__,
            "healthy": healthy,
            **health,
            "now": now,
            "started_at": self._started_at,
            "last_tick": last_tick,
            "domains": list(self.config.domains),
            "accounts": accounts,
            "digests": digests,
            "database": self.repo.counts(),
        }
