"""Command-line entry point: ``python -m dmarc_parser <command>``."""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import signal
import sys
import urllib.error
import urllib.request
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from dmarc_parser import __version__
from dmarc_parser.config import Config, ConfigError, get_secret, load_config


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=level,
        stream=sys.stdout,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )


def _load() -> Config:
    try:
        return load_config()
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def _missing_secrets(config: Config) -> list[str]:
    names = [a.password_env for a in config.accounts]
    if config.smtp.password_env:
        names.append(config.smtp.password_env)
    if config.api.enabled:
        names.append(config.api.token_env)
    return [n for n in dict.fromkeys(names) if not get_secret(n)]


def cmd_run(_: argparse.Namespace) -> int:
    from dmarc_parser.api import StatusServer
    from dmarc_parser.app import Service

    config = _load()
    _setup_logging(config.log_level)
    log = logging.getLogger("dmarc_parser")
    for name in _missing_secrets(config):
        log.warning("environment variable %s is not set", name)

    service = Service(config)
    server = None
    if config.api.enabled:
        server = StatusServer(
            config.api.host,
            config.api.port,
            health_fn=service.health,
            status_fn=service.status,
            token=get_secret(config.api.token_env),
        )
        server.start()
        log.info("status API listening on port %d", server.port)

    def _stop(signum: int, _frame: object) -> None:
        log.info("received signal %d, stopping", signum)
        service.stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        service.run_forever()
    finally:
        if server is not None:
            server.stop()
        service.close()
    return 0


def cmd_check_config(args: argparse.Namespace) -> int:
    config = _load()
    print(f"configuration OK: {len(config.domains)} domain(s), {len(config.accounts)} account(s)")
    missing = _missing_secrets(config)
    for name in missing:
        print(f"missing environment variable: {name}")
    failed = bool(missing)
    if args.connect:
        from dmarc_parser.mail import ImapFetcher, Mailer, MailError

        for account in config.accounts:
            password = get_secret(account.password_env)
            if not password:
                continue
            try:
                with ImapFetcher(account, config.limits, password):
                    print(f"IMAP {account.name}: login and folder OK")
            except MailError as exc:
                print(f"IMAP {account.name}: FAILED: {exc}")
                failed = True
        if args.send_test:
            try:
                Mailer(config.smtp, get_secret(config.smtp.password_env)).send(
                    f"{config.digest.subject_prefix} test message",
                    "This is a test message from dmarc-parser. Digest delivery works.\n",
                    config.digest.recipients,
                )
                print("SMTP: test message sent")
            except MailError as exc:
                print(f"SMTP: FAILED: {exc}")
                failed = True
    return 1 if failed else 0


def cmd_poll_once(_: argparse.Namespace) -> int:
    from dmarc_parser.app import Service

    config = _load()
    _setup_logging(config.log_level)
    service = Service(config)
    try:
        return 0 if service.poll_all() else 1
    finally:
        service.close()


def cmd_digest(args: argparse.Namespace) -> int:
    from dmarc_parser.app import Service
    from dmarc_parser.mail import MailError

    config = _load()
    _setup_logging(config.log_level)
    service = Service(config)
    now = datetime.now(UTC)
    try:
        if args.kind == "daily":
            digest = service.run_daily(now, dry_run=not args.send)
        else:
            digest = service.run_weekly(now, dry_run=not args.send)
    except MailError as exc:
        print(f"not sent: {exc}", file=sys.stderr)
        return 1
    finally:
        service.close()
    if digest is None:
        print("nothing to report; no daily digest would be sent")
    else:
        print(f"Subject: {digest.subject}\n\n{digest.body}")
    return 0


def cmd_ingest_file(args: argparse.Namespace) -> int:
    """Ingest .eml files from disk (backfill or testing)."""
    from dmarc_parser.app import Service
    from dmarc_parser.mail import extract_message
    from dmarc_parser.models import FetchedMessage

    config = _load()
    _setup_logging(config.log_level)
    service = Service(config)
    counts: dict[str, int] = {}
    try:
        for path in args.paths:
            raw = Path(path).read_bytes()
            if len(raw) > config.limits.max_message_bytes:
                print(f"{path}: skipped, over the message size limit")
                continue
            extracted = extract_message(raw, config.limits)
            msg = FetchedMessage(
                account="file-import",
                folder="import",
                uidvalidity=0,
                uid=int(hashlib.sha256(raw).hexdigest()[:12], 16),
                size=len(raw),
                message_id=extracted.message_id,
                subject=extracted.subject,
                from_addr=extracted.from_addr,
                date=extracted.date,
                attachments=extracted.attachments,
                malformed=extracted.malformed,
                skipped_kind=extracted.skipped_kind,
            )
            status = service.ingest_message(msg, datetime.now(UTC))
            counts[status.value] = counts.get(status.value, 0) + 1
            print(f"{path}: {status.value}")
    finally:
        service.close()
    print(", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no files")
    return 0


def cmd_healthcheck(_: argparse.Namespace) -> int:
    """Exit 0 if the local status API reports healthy. Used by Docker."""
    try:
        api = load_config().api
    except ConfigError:
        return 1
    if not api.enabled:
        # Nothing listens to ask, so only the process itself can be vouched for: Docker
        # runs this inside the container, and a crashed service stops the container.
        return 0
    port = api.port
    port = int(os.environ.get("DMARC_HEALTHCHECK_PORT", port))
    try:
        url = f"http://127.0.0.1:{port}/healthz"
        with urllib.request.urlopen(url, timeout=4) as resp:
            return 0 if resp.status == 200 else 1
    except urllib.error.URLError, OSError:
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dmarc-parser", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("run", help="run the service").set_defaults(func=cmd_run)

    check = sub.add_parser("check-config", help="validate configuration and secrets")
    check.add_argument("--connect", action="store_true", help="also try logging in to each mailbox")
    check.add_argument(
        "--send-test", action="store_true", help="with --connect, also send a test email"
    )
    check.set_defaults(func=cmd_check_config)

    sub.add_parser("poll-once", help="poll every mailbox once and exit").set_defaults(
        func=cmd_poll_once
    )

    digest = sub.add_parser("digest", help="print a digest, or send it with --send")
    digest.add_argument("kind", choices=["daily", "weekly"])
    digest.add_argument("--send", action="store_true", help="send by email instead of printing")
    digest.set_defaults(func=cmd_digest)

    ingest = sub.add_parser("ingest-file", help="ingest .eml files from disk")
    ingest.add_argument("paths", nargs="+")
    ingest.set_defaults(func=cmd_ingest_file)

    sub.add_parser("healthcheck", help="exit 0 if the running service is healthy").set_defaults(
        func=cmd_healthcheck
    )

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
