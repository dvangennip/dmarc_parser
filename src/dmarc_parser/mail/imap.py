"""IMAP fetching over verified TLS.

Every IMAP command goes through :meth:`ImapFetcher._call`, which checks it
against an allow-list. In readonly mode only non-mutating commands are allowed
(EXAMINE instead of SELECT, BODY.PEEK fetches, no STORE/COPY/MOVE/EXPUNGE/
CREATE), so a coding mistake elsewhere fails loudly instead of touching a
shared mailbox.
"""

from __future__ import annotations

import base64
import imaplib
import logging
import re
import ssl
from collections.abc import Iterator, Sequence
from types import TracebackType
from typing import Any

from dmarc_parser.config import AccountConfig, Limits
from dmarc_parser.mail.errors import MailError, scrub
from dmarc_parser.mail.extract import extract_message
from dmarc_parser.models import FetchedMessage, MailboxCursor

log = logging.getLogger(__name__)

# Bound once, so that tests may replace imaplib.IMAP4 with a fake.
_IMAP_ERROR = imaplib.IMAP4.error
_IMAP_ABORT = imaplib.IMAP4.abort

# Commands that never change mailbox state.
READ_COMMANDS = frozenset(
    {"CAPABILITY", "EXAMINE", "STATUS", "LIST", "UID SEARCH", "UID FETCH", "NOOP", "LOGOUT"}
)
# Commands that may change mailbox state; refused in readonly mode. SELECT is
# here because it opens the mailbox read-write (and clears \Recent).
WRITE_COMMANDS = frozenset({"SELECT", "CREATE", "UID MOVE", "UID COPY", "UID STORE", "UID EXPUNGE"})

_SIZE_BATCH = 100
_MAX_UID = 2**32 - 1
_UID_RE = re.compile(rb"\bUID\s+(\d{1,10})\b", re.I)
_SIZE_RE = re.compile(rb"\bRFC822\.SIZE\s+(\d{1,12})\b", re.I)
_BODY_RE = re.compile(rb"\bBODY\[\](?:<\d+>)?\s*\{\d+\}\s*$", re.I)
_UIDVALIDITY_RE = re.compile(rb"\bUIDVALIDITY\s+(\d{1,10})\b", re.I)


class _CommandFailed(MailError):
    """The server answered NO or BAD to one command; the connection is still usable."""


def tls_context() -> ssl.SSLContext:
    """A client context with certificate and hostname verification and TLS >= 1.2."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def encode_mailbox(name: str) -> str:
    """Encode a mailbox name as RFC 3501 modified UTF-7 and quote it."""
    out: list[str] = []
    pending: list[str] = []

    def flush() -> None:
        if pending:
            raw = "".join(pending).encode("utf-16-be")
            b64 = base64.b64encode(raw).rstrip(b"=").replace(b"/", b",").decode("ascii")
            out.append(f"&{b64}-")
            pending.clear()

    for ch in name:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            pending.append(ch)
    flush()
    encoded = "".join(out).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{encoded}"'


def _describe(exc: BaseException, *secrets: str | None) -> str:
    text = str(exc) or type(exc).__name__
    return scrub(text, *secrets)


class ImapFetcher:
    """Fetches new messages from one account's folder. Use as a context manager."""

    def __init__(self, account: AccountConfig, limits: Limits, password: str) -> None:
        self._account = account
        self._limits = limits
        self._password: str | None = password
        # Anything other than an explicit "dedicated" is treated as readonly.
        self._readonly = account.mode != "dedicated"
        self._imap: imaplib.IMAP4 | None = None
        self._capabilities: frozenset[str] = frozenset()
        self._uidvalidity: int | None = None
        self._processed_folder_ready = False

    def __repr__(self) -> str:
        a = self._account
        return f"ImapFetcher(account={a.name!r}, host={a.host!r}, folder={a.folder!r})"

    # ------------------------------------------------------------------ session

    def __enter__(self) -> ImapFetcher:
        try:
            self._connect()
            self._login()
            self._capabilities = self._read_capabilities()
            self._open_folder()
        except BaseException:
            self.close()
            raise
        finally:
            self._password = None
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Log out. Always safe to call, also when not connected."""
        imap, self._imap = self._imap, None
        if imap is None:
            return
        try:
            imap.logout()
        except Exception:
            try:
                imap.shutdown()
            except Exception:
                log.debug("IMAP shutdown failed for account %s", self._account.name)

    @property
    def uidvalidity(self) -> int:
        if self._uidvalidity is None:
            raise MailError(f"IMAP account {self._account.name}: not connected")
        return self._uidvalidity

    @property
    def capabilities(self) -> frozenset[str]:
        return self._capabilities

    def _where(self) -> str:
        a = self._account
        return f"IMAP {a.host}:{a.port} ({a.name})"

    def _connect(self) -> None:
        a = self._account
        context = tls_context()
        try:
            if a.security == "ssl":
                self._imap = imaplib.IMAP4_SSL(
                    a.host, a.port, ssl_context=context, timeout=a.timeout_seconds
                )
            elif a.security == "starttls":
                self._imap = imaplib.IMAP4(a.host, a.port, timeout=a.timeout_seconds)
                self._imap.starttls(ssl_context=context)
                if not getattr(self._imap, "_tls_established", False):
                    raise MailError(f"{self._where()}: STARTTLS did not establish TLS")
            elif a.security == "none":
                self._imap = imaplib.IMAP4(a.host, a.port, timeout=a.timeout_seconds)
            else:
                raise MailError(f"{self._where()}: unsupported security {a.security!r}")
        except MailError:
            raise
        except (OSError, _IMAP_ERROR, ValueError) as exc:
            step = "STARTTLS failed" if self._imap is not None else "cannot connect"
            raise MailError(f"{self._where()}: {step}: {_describe(exc, self._password)}") from None

    def _login(self) -> None:
        imap = self._require()
        try:
            typ, data = imap.login(self._account.username, self._password or "")
        except (OSError, _IMAP_ERROR, ValueError) as exc:
            raise MailError(
                f"{self._where()}: login failed: {_describe(exc, self._password)}"
            ) from None
        if typ != "OK":
            raise MailError(f"{self._where()}: login failed: {self._text(data)}")

    def _read_capabilities(self) -> frozenset[str]:
        # Servers often advertise more (MOVE, UIDPLUS) once authenticated.
        typ, data = self._call("CAPABILITY")
        tokens: list[str] = []
        if typ == "OK":
            for item in data:
                if isinstance(item, bytes):
                    tokens.extend(item.decode("ascii", "replace").upper().split())
        if not tokens:
            tokens = [str(c).upper() for c in getattr(self._require(), "capabilities", ())]
        return frozenset(tokens)

    def _open_folder(self) -> None:
        imap = self._require()
        mailbox = encode_mailbox(self._account.folder)
        command = "EXAMINE" if self._readonly else "SELECT"
        typ, data = self._call(command, mailbox)
        if typ != "OK":
            raise MailError(
                f"{self._where()}: cannot open folder {self._account.folder!r}: {self._text(data)}"
            )
        value: int | None = None
        try:
            _, codes = imap.response("UIDVALIDITY")
        except Exception:
            codes = []
        for item in codes or []:
            if isinstance(item, bytes) and item.strip().isdigit():
                value = int(item.strip())
                break
        if value is None:
            typ, data = self._call("STATUS", mailbox, "(UIDVALIDITY)")
            for item in data if typ == "OK" else []:
                match = _UIDVALIDITY_RE.search(item) if isinstance(item, bytes) else None
                if match:
                    value = int(match.group(1))
                    break
        if value is None:
            raise MailError(f"{self._where()}: server did not report UIDVALIDITY")
        self._uidvalidity = value

    def _require(self) -> imaplib.IMAP4:
        if self._imap is None:
            raise MailError(f"IMAP account {self._account.name}: not connected")
        return self._imap

    # ------------------------------------------------------------------ guard

    def _allow(self, command: str) -> None:
        if command in READ_COMMANDS:
            return
        if command in WRITE_COMMANDS and not self._readonly:
            return
        if command in WRITE_COMMANDS:
            raise MailError(f"{self._where()}: refusing {command}: account is readonly")
        raise MailError(f"{self._where()}: refusing unknown IMAP command {command}")

    def _call(self, command: str, *args: str) -> tuple[str, list[Any]]:
        """Run one allow-listed IMAP command. Raises MailError on connection failure.

        Returns the status ("OK", "NO") and data. A BAD response raises
        ``_CommandFailed``; a lost connection raises ``MailError``.
        """
        self._allow(command)
        imap = self._require()
        try:
            if command.startswith("UID "):
                typ, data = imap.uid(command[4:], *args)
            elif command == "EXAMINE":
                typ, data = imap.select(args[0], readonly=True)
            elif command == "SELECT":
                typ, data = imap.select(args[0], readonly=False)
            elif command == "CAPABILITY":
                typ, data = imap.capability()
            elif command == "STATUS":
                typ, data = imap.status(args[0], args[1])
            elif command == "LIST":
                typ, data = imap.list(args[0], args[1])
            elif command == "CREATE":
                typ, data = imap.create(args[0])
            elif command == "NOOP":
                typ, data = imap.noop()
            else:  # pragma: no cover - _allow rejects everything else
                raise MailError(f"{self._where()}: no dispatcher for {command}")
        except _IMAP_ABORT as exc:
            raise MailError(
                f"{self._where()}: connection lost during {command}: {_describe(exc)}"
            ) from None
        except OSError as exc:
            raise MailError(f"{self._where()}: {command} failed: {_describe(exc)}") from None
        except (_IMAP_ERROR, ValueError) as exc:
            raise _CommandFailed(f"{self._where()}: {command} failed: {_describe(exc)}") from None
        return str(typ), list(data or [])

    @staticmethod
    def _text(data: Sequence[Any]) -> str:
        parts = [d.decode("utf-8", "replace") for d in data if isinstance(d, bytes)]
        return scrub(" ".join(parts)) or "no detail"

    # ------------------------------------------------------------------ fetching

    def fetch_new(self, cursor: MailboxCursor | None) -> Iterator[FetchedMessage]:
        """Yield messages above ``cursor`` in ascending UID order.

        Starts from UID 1 when there is no cursor or the folder's UIDVALIDITY
        changed. At most ``limits.max_messages_per_poll`` messages are yielded.
        """
        start = 1
        if cursor is not None and cursor.uidvalidity == self.uidvalidity:
            start = max(cursor.last_uid + 1, 1)
        if start > _MAX_UID:
            return
        uids = self._search(start)[: self._limits.max_messages_per_poll]
        for offset in range(0, len(uids), _SIZE_BATCH):
            batch = uids[offset : offset + _SIZE_BATCH]
            try:
                sizes = self._sizes(batch)
            except _CommandFailed as exc:
                log.warning(
                    "%s: batch size fetch failed, retrying per message: %s", self._where(), exc
                )
                sizes = {}
            for uid in batch:
                size = sizes.get(uid)
                if size is None:
                    try:
                        size = self._sizes([uid]).get(uid)
                    except _CommandFailed as exc:
                        log.warning("%s: size of UID %d unavailable: %s", self._where(), uid, exc)
                        yield self._message(uid, 0, fetch_failed=True)
                        continue
                if size is None:
                    log.info("%s: UID %d disappeared before fetch", self._where(), uid)
                    continue
                yield self._fetch_one(uid, size)

    def _search(self, start: int) -> list[int]:
        criteria = ["UID", f"{start}:*"]
        if not self._readonly:
            criteria.append("UNDELETED")  # copies left behind without UIDPLUS
        typ, data = self._call("UID SEARCH", *criteria)
        if typ != "OK":
            raise MailError(f"{self._where()}: UID SEARCH failed: {self._text(data)}")
        found: set[int] = set()
        for item in data:
            if not isinstance(item, bytes):
                continue
            for token in item.split():
                if token.isdigit() and len(token) <= 10:
                    uid = int(token)
                    # "n:*" also matches the highest UID when it is below n.
                    if start <= uid <= _MAX_UID:
                        found.add(uid)
        return sorted(found)

    def _sizes(self, uids: Sequence[int]) -> dict[int, int]:
        wanted = set(uids)
        typ, data = self._call("UID FETCH", ",".join(str(u) for u in uids), "(UID RFC822.SIZE)")
        if typ != "OK":
            raise _CommandFailed(f"{self._where()}: size fetch failed: {self._text(data)}")
        sizes: dict[int, int] = {}
        for item in data:
            head = item[0] if isinstance(item, tuple) and item else item
            if not isinstance(head, bytes):
                continue
            uid_match = _UID_RE.search(head)
            size_match = _SIZE_RE.search(head)
            if uid_match and size_match:
                uid = int(uid_match.group(1))
                if uid in wanted:  # ignore unsolicited FETCH responses
                    sizes[uid] = int(size_match.group(1))
        return sizes

    def _fetch_one(self, uid: int, size: int) -> FetchedMessage:
        if size > self._limits.max_message_bytes:
            return self._message(uid, size, oversized=True)
        try:
            typ, data = self._call("UID FETCH", str(uid), "(UID BODY.PEEK[])")
            if typ != "OK":
                raise _CommandFailed(f"{self._where()}: body fetch failed: {self._text(data)}")
            body = parse_body_response(data, uid)
            if body is None:
                raise _CommandFailed(f"{self._where()}: no body in FETCH response")
        except _CommandFailed as exc:
            log.warning("%s: UID %d could not be fetched: %s", self._where(), uid, exc)
            return self._message(uid, size, fetch_failed=True)
        if len(body) > self._limits.max_message_bytes:
            return self._message(uid, len(body), oversized=True)
        extracted = extract_message(body, self._limits)
        return FetchedMessage(
            account=self._account.name,
            folder=self._account.folder,
            uidvalidity=self.uidvalidity,
            uid=uid,
            size=len(body),
            message_id=extracted.message_id,
            subject=extracted.subject,
            from_addr=extracted.from_addr,
            date=extracted.date,
            attachments=extracted.attachments,
            malformed=extracted.malformed,
            skipped_kind=extracted.skipped_kind,
        )

    def _message(
        self, uid: int, size: int, *, oversized: bool = False, fetch_failed: bool = False
    ) -> FetchedMessage:
        return FetchedMessage(
            account=self._account.name,
            folder=self._account.folder,
            uidvalidity=self.uidvalidity,
            uid=uid,
            size=size,
            oversized=oversized,
            fetch_failed=fetch_failed,
        )

    # ------------------------------------------------------------------ moving

    def mark_processed(self, msg: FetchedMessage) -> None:
        """Move ``msg`` to the processed folder (dedicated mode); no-op in readonly mode."""
        if self._readonly:
            return
        if (
            msg.account != self._account.name
            or msg.folder != self._account.folder
            or msg.uidvalidity != self.uidvalidity
        ):
            raise MailError(
                f"{self._where()}: refusing to move UID {msg.uid}: it belongs to another "
                "account, folder or UIDVALIDITY"
            )
        if not 1 <= msg.uid <= _MAX_UID:
            raise MailError(f"{self._where()}: invalid UID {msg.uid}")
        self._ensure_processed_folder()
        uid = str(msg.uid)
        target = encode_mailbox(self._account.processed_folder)
        try:
            if "MOVE" in self._capabilities:
                self._ok("UID MOVE", uid, target)
            elif "UIDPLUS" in self._capabilities:
                self._ok("UID COPY", uid, target)
                self._ok("UID STORE", uid, "+FLAGS.SILENT", r"(\Deleted)")
                self._ok("UID EXPUNGE", uid)
            else:
                # Without UIDPLUS a plain EXPUNGE would remove every \Deleted
                # message in the folder, so the original is only flagged.
                self._ok("UID COPY", uid, target)
                self._ok("UID STORE", uid, "+FLAGS.SILENT", r"(\Deleted \Seen)")
        except _CommandFailed as exc:
            raise MailError(str(exc)) from None

    def _ok(self, command: str, *args: str) -> None:
        typ, data = self._call(command, *args)
        if typ != "OK":
            raise MailError(f"{self._where()}: {command} failed: {self._text(data)}")

    def _ensure_processed_folder(self) -> None:
        if self._processed_folder_ready:
            return
        mailbox = encode_mailbox(self._account.processed_folder)
        typ, data = self._call("LIST", '""', mailbox)
        exists = typ == "OK" and any(item is not None and item != b"" for item in data)
        if not exists:
            typ, data = self._call("CREATE", mailbox)
            if typ != "OK" and "ALREADYEXISTS" not in self._text(data).upper():
                raise MailError(
                    f"{self._where()}: cannot create folder "
                    f"{self._account.processed_folder!r}: {self._text(data)}"
                )
        self._processed_folder_ready = True


def parse_body_response(data: Sequence[Any], uid: int) -> bytes | None:
    """Find the ``BODY[]`` literal for ``uid`` in an imaplib FETCH response.

    imaplib returns ``[(b'1 (UID 5 BODY[] {123}', b'<literal>'), b')', ...]``;
    servers differ in the order of FETCH items (the UID may come after the
    literal, in the following bytes element) and may interleave unsolicited
    FETCH responses for other messages.
    """
    candidates: list[tuple[int | None, bytes]] = []
    for index, item in enumerate(data):
        if not (isinstance(item, tuple) and len(item) >= 2):
            continue
        head, literal = item[0], item[1]
        if not (isinstance(head, bytes) and isinstance(literal, bytes)):
            continue
        if not _BODY_RE.search(head):
            continue
        match = _UID_RE.search(head)
        if match is None and index + 1 < len(data) and isinstance(data[index + 1], bytes):
            match = _UID_RE.search(data[index + 1])
        candidates.append((int(match.group(1)) if match else None, literal))
    for found, literal in candidates:
        if found == uid:
            return literal
    if len(candidates) == 1 and candidates[0][0] is None:
        return candidates[0][1]  # lenient: a lone body without a UID item
    return None
