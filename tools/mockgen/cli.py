"""Command line: ``python -m mockgen generate|deliver`` (see :func:`main`)."""

import argparse
import email
import imaplib
import os
import ssl
import sys
import time
from collections.abc import Sequence
from email.utils import parsedate_to_datetime
from pathlib import Path

from .corpus import write_corpus


def deliver(
    directory: str | Path,
    *,
    host: str,
    port: int | None,
    user: str,
    password: str,
    folder: str = "INBOX",
    security: str = "ssl",
    verify: bool = True,
) -> int:
    """APPEND every ``*.eml`` in ``directory`` (sorted) to ``folder``; returns the count."""
    files = sorted(Path(directory).glob("*.eml"))
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    imap: imaplib.IMAP4
    if security == "ssl":
        imap = imaplib.IMAP4_SSL(host, port or 993, ssl_context=ctx)
    else:
        imap = imaplib.IMAP4(host, port or 143)
        if security == "starttls":
            imap.starttls(ssl_context=ctx)
    try:
        imap.login(user, password)
        mailbox = f'"{folder}"' if " " in folder and not folder.startswith('"') else folder
        if folder.upper() != "INBOX":
            imap.create(mailbox)  # fine if it exists: the server answers NO
        delivered = 0
        for f in files:
            data = f.read_bytes()
            # Hostile messages can break the stdlib parser, so read only the header block.
            head = data.split(b"\n\n", 1)[0].split(b"\r\n\r\n", 1)[0][:65536]
            try:
                sent = parsedate_to_datetime(email.message_from_bytes(head).get("Date") or "")
                when = imaplib.Time2Internaldate(sent.timestamp())
            except Exception:
                when = imaplib.Time2Internaldate(time.time())
            try:
                typ, resp = imap.append(mailbox, "", when, data)
            except imaplib.IMAP4.error as exc:
                typ, resp = "NO", [str(exc).encode()]
            if typ != "OK":
                sys.stderr.write(f"warning: server refused {f.name}: {typ} {resp!r:.120}\n")
                continue
            delivered += 1
    finally:
        try:
            imap.logout()
        except imaplib.IMAP4.error, OSError:
            sys.stderr.write("warning: IMAP logout failed\n")
    return delivered


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mockgen", description="DMARC test-data generator")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="write .eml files and manifest.json")
    g.add_argument("--out", required=True, help="output directory")
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--domains", default="example.com,example.org", help="comma separated")
    g.add_argument("--reports", type=int, default=20, help="number of report mails")
    g.add_argument("--noise", type=int, default=20, help="number of non-DMARC mails")
    g.add_argument("--days", type=int, default=7, help="minimum timeline length in days")
    g.add_argument("--foreign", type=int, default=0, help="reports for an unmonitored domain")
    g.add_argument("--hostile", action="store_true", help="include the hostile mail corpus")
    g.add_argument("--large", action="store_true", help="also write the over-size message (~25 MB)")
    g.add_argument("--to", default="dmarc@example.com", help="To: address of report mails")

    d = sub.add_parser("deliver", help="APPEND .eml files to an IMAP mailbox")
    d.add_argument("directory")
    d.add_argument("--imap-host", required=True)
    d.add_argument("--imap-port", type=int)
    d.add_argument("--user", required=True)
    d.add_argument("--password-env", required=True, help="env var holding the password")
    d.add_argument("--folder", default="INBOX")
    d.add_argument("--security", choices=("ssl", "starttls", "none"), default="ssl")
    d.add_argument("--insecure", action="store_true", help="do not verify the TLS certificate")

    args = ap.parse_args(argv)
    if args.cmd == "generate":
        entries = write_corpus(
            args.out,
            seed=args.seed,
            domains=[x.strip() for x in args.domains.split(",") if x.strip()],
            reports=args.reports,
            noise=args.noise,
            hostile=args.hostile,
            large=args.large,
            days=args.days,
            foreign=args.foreign,
            to_addr=args.to,
        )
        kinds: dict[str, int] = {}
        for e in entries:
            if not e.skipped:
                kinds[e.kind] = kinds.get(e.kind, 0) + 1
        summary = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items()))
        print(f"wrote {summary} to {args.out} (manifest.json)")
        return 0
    password = os.environ.get(args.password_env)
    if password is None:
        ap.error(f"environment variable {args.password_env} is not set")
    n = deliver(
        args.directory,
        host=args.imap_host,
        port=args.imap_port,
        user=args.user,
        password=password,
        folder=args.folder,
        security=args.security,
        verify=not args.insecure,
    )
    print(f"appended {n} messages to {args.folder}")
    return 0
