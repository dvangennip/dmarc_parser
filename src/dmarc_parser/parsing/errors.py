"""Rejection reasons for untrusted attachments."""

from __future__ import annotations

from enum import StrEnum


class RejectCode(StrEnum):
    TOO_LARGE = "too_large"  # compressed attachment over the size cap
    UNSUPPORTED_TYPE = "unsupported_type"  # not XML, gzip or zip by content sniffing
    BAD_ARCHIVE = "bad_archive"  # corrupt or truncated gzip/zip
    ARCHIVE_MEMBERS = "archive_members"  # zip does not hold exactly one file
    NESTED_ARCHIVE = "nested_archive"  # archive inside an archive
    ENCRYPTED_ARCHIVE = "encrypted_archive"
    DECOMPRESSED_TOO_LARGE = "decompressed_too_large"
    COMPRESSION_RATIO = "compression_ratio"
    XML_FORBIDDEN = "xml_forbidden"  # DTD, entity or external reference
    XML_MALFORMED = "xml_malformed"
    XML_LIMITS = "xml_limits"  # depth or element count exceeded
    NOT_DMARC = "not_dmarc"  # well-formed XML that is not an aggregate report
    INVALID_FIELD = "invalid_field"  # a required field is missing or fails validation
    TOO_MANY_RECORDS = "too_many_records"


class ReportRejected(Exception):
    """An attachment was refused. ``message`` is safe to log and to email."""

    def __init__(self, code: RejectCode, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message
