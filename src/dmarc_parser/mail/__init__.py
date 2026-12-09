"""Mail domain: IMAP fetching, MIME attachment extraction and SMTP sending."""

from dmarc_parser.mail.errors import MailError
from dmarc_parser.mail.extract import ExtractedMessage, extract_message, sanitize_text
from dmarc_parser.mail.imap import ImapFetcher
from dmarc_parser.mail.smtp import Mailer

__all__ = [
    "ExtractedMessage",
    "ImapFetcher",
    "MailError",
    "Mailer",
    "extract_message",
    "sanitize_text",
]
