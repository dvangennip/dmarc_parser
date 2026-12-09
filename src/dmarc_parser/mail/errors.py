"""Errors raised by the mail domain."""

from __future__ import annotations


class MailError(Exception):
    """An IMAP or SMTP connection, authentication or protocol failure.

    The message is safe to log: it never contains a password or message content.
    """


def scrub(text: str, *secrets: str | None) -> str:
    """Remove secrets from ``text`` and make it a single printable line of bounded length."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    text = "".join(c if c.isprintable() else " " for c in text)
    text = " ".join(text.split())
    return text[:300]
