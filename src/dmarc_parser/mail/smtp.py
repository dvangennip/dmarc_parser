"""Sending plain-text digests over SMTP with verified TLS."""

from __future__ import annotations

import contextlib
import logging
import re
import smtplib
from collections.abc import Sequence
from datetime import UTC, datetime
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import format_datetime, make_msgid

from dmarc_parser.config import SmtpConfig, is_valid_address
from dmarc_parser.mail.errors import MailError, scrub
from dmarc_parser.mail.extract import sanitize_text
from dmarc_parser.mail.imap import tls_context

MAX_SUBJECT_LENGTH = 200
MAX_RECIPIENTS = 100

log = logging.getLogger(__name__)


def _domain_of(address: str) -> str:
    domain = address.rsplit("@", 1)[-1]
    domain = re.sub(r"[^A-Za-z0-9.-]", "", domain).strip(".")
    return domain or "localhost"


class Mailer:
    """Sends plain-text UTF-8 mail through the configured SMTP server."""

    def __init__(self, smtp: SmtpConfig, password: str | None) -> None:
        self._smtp = smtp
        self._password = password

    def __repr__(self) -> str:
        return f"Mailer(host={self._smtp.host!r}, port={self._smtp.port})"

    def build_message(self, subject: str, body: str, recipients: Sequence[str]) -> EmailMessage:
        """Build the message ``send`` would send. Raises MailError for bad recipients."""
        if isinstance(recipients, str):
            recipients = [recipients]
        if not recipients:
            raise MailError("SMTP: no recipients")
        if len(recipients) > MAX_RECIPIENTS:
            raise MailError(f"SMTP: too many recipients ({len(recipients)})")
        for rcpt in recipients:
            if not isinstance(rcpt, str) or not is_valid_address(rcpt):
                raise MailError(f"SMTP: invalid recipient address {scrub(str(rcpt))[:100]!r}")
        if not is_valid_address(self._smtp.from_addr):
            raise MailError("SMTP: invalid from address")

        msg = EmailMessage(policy=SMTP_POLICY)
        msg["From"] = self._smtp.from_addr
        msg["To"] = ", ".join(recipients)
        msg["Subject"] = sanitize_text(subject, MAX_SUBJECT_LENGTH) or "(no subject)"
        msg["Date"] = format_datetime(datetime.now(UTC))
        msg["Message-ID"] = make_msgid(domain=_domain_of(self._smtp.from_addr))
        msg["Auto-Submitted"] = "auto-generated"
        msg["X-Auto-Response-Suppress"] = "All"
        msg.set_content(body.replace("\x00", ""), subtype="plain", charset="utf-8")
        return msg

    def send(self, subject: str, body: str, recipients: Sequence[str]) -> tuple[str, ...]:
        """Send one message and return the recipients the server refused (usually none).

        Raises MailError when the message reached nobody; never leaks the password.
        """
        msg = self.build_message(subject, body, recipients)
        cfg = self._smtp
        where = f"SMTP {cfg.host}:{cfg.port}"
        try:
            client = self._connect()
        except MailError:
            raise
        except (OSError, smtplib.SMTPException, ValueError) as exc:
            raise MailError(f"{where}: cannot connect: {self._describe(exc)}") from None
        try:
            if cfg.security == "starttls":
                client.ehlo()
                if not client.has_extn("starttls"):
                    raise MailError(f"{where}: server does not offer STARTTLS; refusing to send")
                client.starttls(context=tls_context())
                client.ehlo()
            if cfg.username:
                if not self._password:
                    raise MailError(f"{where}: SMTP password is not set")
                client.login(cfg.username, self._password)
            refused = client.send_message(msg, from_addr=cfg.from_addr, to_addrs=list(recipients))
            if refused:
                # The server accepted the message for everyone else, so this is a
                # delivery, not a failure: retrying would send those people a duplicate.
                log.warning("%s: %d recipient(s) refused", where, len(refused))
            return tuple(refused)
        except MailError:
            raise
        except smtplib.SMTPAuthenticationError as exc:
            raise MailError(f"{where}: login failed: {self._describe(exc)}") from None
        except (OSError, smtplib.SMTPException, ValueError) as exc:
            raise MailError(f"{where}: send failed: {self._describe(exc)}") from None
        finally:
            try:
                client.quit()
            except Exception:
                with contextlib.suppress(Exception):
                    client.close()

    def _connect(self) -> smtplib.SMTP:
        cfg = self._smtp
        if cfg.security == "ssl":
            return smtplib.SMTP_SSL(
                cfg.host, cfg.port, timeout=cfg.timeout_seconds, context=tls_context()
            )
        if cfg.security in ("starttls", "none"):
            return smtplib.SMTP(cfg.host, cfg.port, timeout=cfg.timeout_seconds)
        raise MailError(f"SMTP: unsupported security {cfg.security!r}")

    def _describe(self, exc: BaseException) -> str:
        if isinstance(exc, smtplib.SMTPResponseException):
            raw = exc.smtp_error
            detail = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
            text = f"{exc.smtp_code} {detail}"
        else:
            text = str(exc) or type(exc).__name__
        return scrub(text, self._password)
