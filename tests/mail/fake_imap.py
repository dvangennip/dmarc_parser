"""A small in-memory IMAP server double that mimics imaplib's return shapes."""

from __future__ import annotations

import imaplib
import re
from dataclasses import dataclass, field
from typing import Any

_Result = tuple[str, list[Any]]


@dataclass
class FakeMessage:
    body: bytes
    flags: set[str] = field(default_factory=set)
    reported_size: int | None = None  # what RFC822.SIZE claims; defaults to len(body)


@dataclass
class FakeServer:
    capabilities: tuple[str, ...] = ("IMAP4REV1",)
    post_login_capabilities: tuple[str, ...] | None = None
    uidvalidity: int = 1000
    folders: dict[str, dict[int, FakeMessage]] = field(default_factory=dict)
    next_uid: dict[str, int] = field(default_factory=dict)
    password: str = "s3cret-pw"
    log: list[str] = field(default_factory=list)
    connections: list[dict[str, Any]] = field(default_factory=list)
    # Response-shape knobs
    uid_after_literal: bool = False
    unsolicited: bool = False
    report_uidvalidity_in_select: bool = True
    # Failure knobs
    refuse_connect: bool = False
    no_on_body_fetch: set[int] = field(default_factory=set)
    abort_on_body_fetch: set[int] = field(default_factory=set)
    select_fails: bool = False

    def add(self, folder: str, body: bytes, **kwargs: Any) -> int:
        box = self.folders.setdefault(folder, {})
        uid = self.next_uid.get(folder, 1)
        self.next_uid[folder] = uid + 1
        box[uid] = FakeMessage(body, **kwargs)
        return uid

    def snapshot(self) -> dict[str, dict[int, tuple[bytes, frozenset[str]]]]:
        return {
            name: {uid: (m.body, frozenset(m.flags)) for uid, m in box.items()}
            for name, box in self.folders.items()
        }

    def commands(self) -> list[str]:
        return [
            entry.split(" ", 2)[0]
            if not entry.startswith("UID ")
            else " ".join(entry.split(" ", 2)[:2])
            for entry in self.log
        ]


def _unquote(name: str) -> str:
    if len(name) >= 2 and name[0] == name[-1] == '"':
        return name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return name


def _uid_set(spec: str) -> list[int]:
    out: list[int] = []
    for piece in spec.split(","):
        if ":" in piece:
            lo, hi = piece.split(":")
            out.extend(range(int(lo), int(hi) + 1))
        else:
            out.append(int(piece))
    return out


class FakeIMAP:
    """Stands in for imaplib.IMAP4 / IMAP4_SSL."""

    error = imaplib.IMAP4.error
    abort = imaplib.IMAP4.abort

    def __init__(self, server: FakeServer, kind: str, host: str, port: int, **kwargs: Any):
        if server.refuse_connect:
            raise ConnectionRefusedError(61, "Connection refused")
        self.server = server
        self.capabilities = server.capabilities
        self._tls_established = kind == "ssl"
        self.selected: str | None = None
        self.readonly = False
        self._untagged: dict[str, list[bytes]] = {}
        server.connections.append({"kind": kind, "host": host, "port": port, **kwargs})

    def _log(self, line: str) -> None:
        self.server.log.append(line)

    # -- session
    def starttls(self, ssl_context: Any = None) -> _Result:
        if "STARTTLS" not in self.capabilities:
            raise self.abort("TLS not supported by server")
        self._log("STARTTLS")
        self._tls_established = True
        return "OK", [b"Begin TLS"]

    def login(self, user: str, password: str) -> _Result:
        self._log(f"LOGIN {user} ***")
        if password != self.server.password:
            raise self.error(b"[AUTHENTICATIONFAILED] Authentication failed.")
        if self.server.post_login_capabilities is not None:
            self.capabilities = self.server.post_login_capabilities
        return "OK", [b"Logged in"]

    def capability(self) -> _Result:
        self._log("CAPABILITY")
        return "OK", [" ".join(self.capabilities).encode()]

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> _Result:
        self._log(f"{'EXAMINE' if readonly else 'SELECT'} {mailbox}")
        name = _unquote(mailbox)
        if self.server.select_fails or name not in self.server.folders:
            return "NO", [b"Mailbox doesn't exist"]
        self.selected = name
        self.readonly = readonly
        self._untagged = {}
        if self.server.report_uidvalidity_in_select:
            self._untagged["UIDVALIDITY"] = [str(self.server.uidvalidity).encode()]
        return "OK", [str(len(self.server.folders[name])).encode()]

    def response(self, code: str) -> _Result:
        return code, self._untagged.pop(code, [None])

    def status(self, mailbox: str, names: str) -> _Result:
        self._log(f"STATUS {mailbox} {names}")
        return "OK", [f"{mailbox} (UIDVALIDITY {self.server.uidvalidity})".encode()]

    def list(self, directory: str = '""', pattern: str = "*") -> _Result:
        self._log(f"LIST {directory} {pattern}")
        name = _unquote(pattern)
        if name in self.server.folders:
            return "OK", [f'(\\HasNoChildren) "/" {pattern}'.encode()]
        return "OK", [None]

    def create(self, mailbox: str) -> _Result:
        self._log(f"CREATE {mailbox}")
        self.server.folders.setdefault(_unquote(mailbox), {})
        return "OK", [b"Created"]

    def noop(self) -> _Result:
        self._log("NOOP")
        return "OK", [b""]

    def logout(self) -> _Result:
        self._log("LOGOUT")
        return "BYE", [b"Logging out"]

    def shutdown(self) -> None:
        pass

    # -- UID commands
    def uid(self, command: str, *args: str) -> _Result:
        command = command.upper()
        self._log(" ".join(["UID", command, *args]))
        assert self.selected is not None
        box = self.server.folders[self.selected]
        if command == "SEARCH":
            return self._search(box, args)
        if command == "FETCH":
            return self._fetch(box, args[0], args[1])
        if self.readonly:
            return "NO", [b"[READ-ONLY] mailbox is read-only"]
        if command in ("MOVE", "COPY"):
            target = self.server.folders.setdefault(_unquote(args[1]), {})
            for uid in _uid_set(args[0]):
                if uid in box:
                    new_uid = self.server.next_uid.get(_unquote(args[1]), 1)
                    self.server.next_uid[_unquote(args[1])] = new_uid + 1
                    target[new_uid] = FakeMessage(box[uid].body, set(box[uid].flags))
                    if command == "MOVE":
                        del box[uid]
            return "OK", [None]
        if command == "STORE":
            flags = set(args[2].strip("()").split())
            for uid in _uid_set(args[0]):
                if uid in box:
                    box[uid].flags |= flags
            return "OK", [None]
        if command == "EXPUNGE":
            for uid in _uid_set(args[0]):
                if uid in box and "\\Deleted" in box[uid].flags:
                    del box[uid]
            return "OK", [None]
        raise self.error(f"unknown UID command {command}")

    def _search(self, box: dict[int, FakeMessage], args: tuple[str, ...]) -> _Result:
        assert args[0] == "UID"
        start = int(args[1].split(":")[0])
        top = max(box, default=0)
        lo, hi = sorted((start, top))  # n:* includes the highest UID even if below n
        hits = [
            u
            for u in sorted(box)
            if lo <= u <= hi and not ("UNDELETED" in args and "\\Deleted" in box[u].flags)
        ]
        return "OK", [" ".join(str(u) for u in hits).encode()]

    def _fetch(self, box: dict[int, FakeMessage], spec: str, items: str) -> _Result:
        out: list[Any] = []
        if self.server.unsolicited:
            out.append(b"99 (FLAGS (\\Seen))")
        for seq, uid in enumerate(_uid_set(spec), start=1):
            if uid not in box:
                continue
            msg = box[uid]
            if "RFC822.SIZE" in items:
                size = msg.reported_size if msg.reported_size is not None else len(msg.body)
                out.append(f"{seq} (UID {uid} RFC822.SIZE {size})".encode())
            if "BODY" in items:
                assert re.search(r"BODY\.PEEK\[\]", items), items
                if uid in self.server.abort_on_body_fetch:
                    raise self.abort("socket error: EOF")
                if uid in self.server.no_on_body_fetch:
                    return "NO", [b"[UNAVAILABLE] try later"]
                if self.server.uid_after_literal:
                    out.append((f"{seq} (BODY[] {{{len(msg.body)}}}".encode(), msg.body))
                    out.append(f" UID {uid} FLAGS (\\Seen))".encode())
                else:
                    out.append((f"{seq} (UID {uid} BODY[] {{{len(msg.body)}}}".encode(), msg.body))
                    out.append(b")")
                if self.server.unsolicited:
                    out.append(b"98 (FLAGS (\\Answered))")
        return "OK", out or [None]
