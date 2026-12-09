"""Tiny hand-rolled RFC 5322 / MIME writer.

The stdlib ``email`` package generates random boundaries and Message-IDs, and refuses to emit
some of the malformed things the hostile corpus needs, so messages are assembled by hand: bytes
in, bytes out, CRLF line endings, fully deterministic.
"""

import base64
from collections.abc import Iterable, Sequence
from datetime import datetime
from email.utils import format_datetime

CRLF = b"\r\n"

__all__ = [
    "CRLF",
    "attachment",
    "b64_lines",
    "header_block",
    "message",
    "multipart",
    "param",
    "rfc_date",
    "text_part",
]


def rfc_date(dt: datetime) -> str:
    return format_datetime(dt)


def param(name: str, value: str) -> str:
    """A MIME parameter: quoted-string when ASCII, RFC 2231 ``name*=utf-8''...`` otherwise."""
    if value.isascii() and all(c >= " " and c != "\x7f" for c in value):
        return f'{name}="{value.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"'
    from urllib.parse import quote

    return f"{name}*=utf-8''{quote(value, safe='')}"


def header_block(headers: Iterable[tuple[str, str | bytes]]) -> bytes:
    out = bytearray()
    for k, v in headers:
        vb = v if isinstance(v, bytes) else v.encode("utf-8")
        out += k.encode("ascii") + b": " + vb + CRLF
    return bytes(out)


def b64_lines(data: bytes, width: int = 76) -> bytes:
    enc = base64.b64encode(data)
    lines = [enc[i : i + width] for i in range(0, len(enc), width)]
    return CRLF.join(lines) + CRLF if lines else b""


def text_part(text: str, subtype: str = "plain", charset: str = "utf-8") -> bytes:
    body = text.replace("\r\n", "\n").replace("\n", "\r\n").encode(charset)
    hdr = [
        ("Content-Type", f"text/{subtype}; charset={charset}"),
        ("Content-Transfer-Encoding", "8bit" if not body.isascii() else "7bit"),
    ]
    return header_block(hdr) + CRLF + body + (b"" if body.endswith(CRLF) else CRLF)


def attachment(
    filename: str,
    content_type: str,
    data: bytes,
    *,
    disposition: str = "attachment",
    extra_headers: Sequence[tuple[str, str]] = (),
) -> bytes:
    """A base64 MIME part with ``name`` and ``filename`` parameters."""
    hdr = [
        ("Content-Type", f"{content_type}; {param('name', filename)}"),
        ("Content-Disposition", f"{disposition}; {param('filename', filename)}"),
        ("Content-Transfer-Encoding", "base64"),
        *extra_headers,
    ]
    return header_block(hdr) + CRLF + b64_lines(data)


def multipart(parts: Iterable[bytes], boundary: str) -> bytes:
    out = bytearray()
    for p in parts:
        out += b"--" + boundary.encode() + CRLF + p
        if not p.endswith(CRLF):
            out += CRLF
    out += b"--" + boundary.encode() + b"--" + CRLF
    return bytes(out)


def message(headers: Iterable[tuple[str, str | bytes]], body: bytes) -> bytes:
    return header_block(headers) + CRLF + body
