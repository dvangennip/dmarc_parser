from __future__ import annotations

import gzip
import ssl
from email.message import EmailMessage

import pytest
from fake_imap import FakeServer

from dmarc_parser.config import AccountConfig, Limits
from dmarc_parser.mail import ImapFetcher, MailError
from dmarc_parser.mail.imap import READ_COMMANDS, encode_mailbox, parse_body_response
from dmarc_parser.models import FetchedMessage, MailboxCursor

PASSWORD = "s3cret-pw"
MUTATING = {"STORE", "MOVE", "COPY", "EXPUNGE", "CREATE", "APPEND", "DELETE", "SELECT", "RENAME"}


def account(**kwargs: object) -> AccountConfig:
    base: dict[str, object] = {
        "name": "main",
        "host": "imap.example.com",
        "username": "dmarc@example.com",
        "password_env": "IMAP_PASSWORD",
    }
    base.update(kwargs)
    return AccountConfig(**base)  # type: ignore[arg-type]


def report_mail(n: int = 0) -> bytes:
    msg = EmailMessage()
    msg["From"] = "noreply-dmarc@reporter.example"
    msg["Subject"] = f"Report {n}"
    msg["Message-ID"] = f"<r{n}@reporter.example>"
    msg.set_content("report attached")
    msg.add_attachment(
        gzip.compress(b"<feedback/>"),
        maintype="application",
        subtype="gzip",
        filename=f"r{n}.xml.gz",
    )
    return msg.as_bytes()


def fetch_all(
    acct: AccountConfig, cursor: MailboxCursor | None = None, limits: Limits | None = None
) -> list[FetchedMessage]:
    with ImapFetcher(acct, limits or Limits(), PASSWORD) as fetcher:
        return list(fetcher.fetch_new(cursor))


def verbs(server: FakeServer) -> set[str]:
    out = set()
    for line in server.log:
        words = line.split()
        out.add(words[1] if words[0] == "UID" else words[0])
    return out


# --------------------------------------------------------------------------
# Readonly guarantee
# --------------------------------------------------------------------------


def test_readonly_never_mutates(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "MOVE", "UIDPLUS")
    for i in range(3):
        server.add("INBOX", report_mail(i))
    server.add("INBOX", b"x" * 5000)  # oversized
    before = server.snapshot()
    acct = account(mode="readonly")
    with ImapFetcher(acct, Limits(max_message_bytes=3000), PASSWORD) as fetcher:
        messages = list(fetcher.fetch_new(None))
        for msg in messages:
            fetcher.mark_processed(msg)
    assert len(messages) == 4
    assert not verbs(server) & MUTATING
    assert any(line.startswith("EXAMINE ") for line in server.log)
    body_fetches = [line for line in server.log if line.startswith("UID FETCH") and "BODY" in line]
    assert body_fetches and all("BODY.PEEK[]" in line for line in body_fetches)
    assert server.snapshot() == before
    assert all(
        line.split()[0] in {"LOGIN", "CAPABILITY", "EXAMINE", "UID", "LOGOUT"}
        for line in server.log
    )


@pytest.mark.parametrize(
    "command",
    [
        "UID STORE",
        "UID MOVE",
        "UID COPY",
        "UID EXPUNGE",
        "CREATE",
        "SELECT",
        "APPEND",
        "DELETE",
        "EXPUNGE",
    ],
)
def test_readonly_guard_refuses_mutating_commands(server: FakeServer, command: str) -> None:
    with ImapFetcher(account(mode="readonly"), Limits(), PASSWORD) as fetcher:
        logged = len(server.log)
        with pytest.raises(MailError, match="refusing"):
            fetcher._call(command, "1", '"Processed"')
        assert len(server.log) == logged


def test_unknown_mode_is_treated_as_readonly(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "MOVE")
    server.add("INBOX", report_mail())
    with ImapFetcher(account(mode="Dedicated "), Limits(), PASSWORD) as fetcher:
        for msg in fetcher.fetch_new(None):
            fetcher.mark_processed(msg)
    assert not verbs(server) & MUTATING


def test_read_commands_contain_nothing_mutating() -> None:
    assert not {c.split()[-1] for c in READ_COMMANDS} & MUTATING


# --------------------------------------------------------------------------
# Fetching and cursors
# --------------------------------------------------------------------------


def test_fetch_populates_messages(server: FakeServer) -> None:
    server.uidvalidity = 77
    server.add("INBOX", report_mail(1))
    server.add("INBOX", b"From: a@b.example\r\nSubject: hello\r\n\r\njust text\r\n")
    [first, second] = fetch_all(account())
    assert (first.account, first.folder, first.uidvalidity, first.uid) == ("main", "INBOX", 77, 1)
    assert first.subject == "Report 1"
    assert first.message_id == "<r1@reporter.example>"
    assert first.from_addr == "noreply-dmarc@reporter.example"
    assert [a.filename for a in first.attachments] == ["r1.xml.gz"]
    assert first.size == len(report_mail(1))
    assert not first.oversized and not first.malformed
    assert second.uid == 2 and second.attachments == ()


def test_dedicated_mode_also_peeks(server: FakeServer) -> None:
    server.add("INBOX", report_mail())
    fetch_all(account())
    assert any(line.startswith("SELECT ") for line in server.log)
    assert all("BODY.PEEK[]" in line for line in server.log if "BODY" in line)


def test_cursor_continues_after_last_uid(server: FakeServer) -> None:
    for i in range(5):
        server.add("INBOX", report_mail(i))
    messages = fetch_all(account(), MailboxCursor(uidvalidity=1000, last_uid=3))
    assert [m.uid for m in messages] == [4, 5]
    assert any("UID SEARCH UID 4:*" in line for line in server.log)


def test_search_star_quirk_highest_uid_below_start_is_filtered(server: FakeServer) -> None:
    for i in range(3):
        server.add("INBOX", report_mail(i))
    assert fetch_all(account(), MailboxCursor(uidvalidity=1000, last_uid=3)) == []
    # The server did return UID 3 for "4:*"; the fetcher must not have fetched it.
    assert not any(line.startswith("UID FETCH") for line in server.log)


def test_uidvalidity_change_restarts_from_one(server: FakeServer) -> None:
    for i in range(3):
        server.add("INBOX", report_mail(i))
    server.uidvalidity = 2000
    messages = fetch_all(account(), MailboxCursor(uidvalidity=1000, last_uid=3))
    assert [m.uid for m in messages] == [1, 2, 3]
    assert {m.uidvalidity for m in messages} == {2000}


def test_uidvalidity_via_status_when_select_omits_it(server: FakeServer) -> None:
    server.report_uidvalidity_in_select = False
    server.uidvalidity = 31
    with ImapFetcher(account(mode="readonly"), Limits(), PASSWORD) as fetcher:
        assert fetcher.uidvalidity == 31
    assert any(line.startswith("STATUS") for line in server.log)


def test_max_messages_per_poll(server: FakeServer) -> None:
    for i in range(10):
        server.add("INBOX", report_mail(i))
    messages = fetch_all(account(), limits=Limits(max_messages_per_poll=4))
    assert [m.uid for m in messages] == [1, 2, 3, 4]


def test_ascending_order_and_large_batches(server: FakeServer) -> None:
    for _ in range(250):
        server.add("INBOX", b"Subject: x\r\n\r\nx\r\n")
    messages = fetch_all(account())
    assert [m.uid for m in messages] == list(range(1, 251))
    size_fetches = [line for line in server.log if "RFC822.SIZE" in line]
    assert len(size_fetches) == 3  # batches of 100


def test_oversized_not_downloaded(server: FakeServer) -> None:
    server.add("INBOX", b"x" * 1000)
    server.add("INBOX", report_mail())
    big, small = fetch_all(account(), limits=Limits(max_message_bytes=900))
    assert big.oversized and big.size == 1000 and big.attachments == ()
    assert not small.oversized
    assert not any(line.startswith("UID FETCH 1 ") and "BODY" in line for line in server.log)


def test_body_larger_than_reported_size_is_oversized(server: FakeServer) -> None:
    server.add("INBOX", b"x" * 1000, reported_size=10)
    [msg] = fetch_all(account(), limits=Limits(max_message_bytes=900))
    assert msg.oversized and msg.attachments == ()


def test_uid_after_literal_and_unsolicited_responses(server: FakeServer) -> None:
    server.uid_after_literal = True
    server.unsolicited = True
    server.add("INBOX", report_mail(1))
    server.add("INBOX", report_mail(2))
    messages = fetch_all(account())
    assert [m.subject for m in messages] == ["Report 1", "Report 2"]


def test_skipped_kind_and_malformed_are_copied(server: FakeServer) -> None:
    server.add("INBOX", b"\x00\xff garbage")
    server.add(
        "INBOX",
        b"Content-Type: multipart/report; report-type=tlsrpt; boundary=R\r\n\r\n"
        b"--R\r\nContent-Type: application/tlsrpt+json\r\n\r\n{}\r\n--R--\r\n",
    )
    garbage, tlsrpt = fetch_all(account())
    assert garbage.malformed
    assert tlsrpt.skipped_kind == "tlsrpt"


def test_one_bad_message_does_not_stop_the_rest(server: FakeServer) -> None:
    for i in range(3):
        server.add("INBOX", report_mail(i))
    server.no_on_body_fetch = {2}
    messages = fetch_all(account())
    assert [(m.uid, m.fetch_failed) for m in messages] == [(1, False), (2, True), (3, False)]
    assert not any(m.malformed for m in messages)  # a refused download may be temporary


def test_connection_lost_mid_fetch_raises_mail_error(server: FakeServer) -> None:
    for i in range(3):
        server.add("INBOX", report_mail(i))
    server.abort_on_body_fetch = {2}
    seen: list[int] = []
    with (
        pytest.raises(MailError, match="connection lost"),
        ImapFetcher(account(), Limits(), PASSWORD) as fetcher,
    ):
        seen.extend(m.uid for m in fetcher.fetch_new(None))
    assert seen == [1]


# --------------------------------------------------------------------------
# Moving processed mail
# --------------------------------------------------------------------------


def _process_all(server: FakeServer, **kwargs: object) -> None:
    server.add("INBOX", report_mail(1))
    server.add("INBOX", report_mail(2))
    with ImapFetcher(account(**kwargs), Limits(), PASSWORD) as fetcher:
        for msg in fetcher.fetch_new(None):
            fetcher.mark_processed(msg)


def test_move_with_move_capability(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "MOVE", "UIDPLUS")
    _process_all(server)
    assert 'UID MOVE 1 "Processed"' in server.log
    assert verbs(server) & {"COPY", "STORE", "EXPUNGE"} == set()
    assert server.folders["INBOX"] == {}
    assert len(server.folders["Processed"]) == 2
    assert sum(line.startswith("CREATE") for line in server.log) == 1


def test_move_capability_advertised_only_after_login(server: FakeServer) -> None:
    server.post_login_capabilities = ("IMAP4REV1", "MOVE")
    _process_all(server)
    assert 'UID MOVE 1 "Processed"' in server.log


def test_move_with_uidplus(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "UIDPLUS")
    _process_all(server)
    assert server.log[-4:-1] == [
        'UID COPY 2 "Processed"',
        "UID STORE 2 +FLAGS.SILENT (\\Deleted)",
        "UID EXPUNGE 2",
    ]
    assert 'UID COPY 1 "Processed"' in server.log
    assert "UID STORE 1 +FLAGS.SILENT (\\Deleted)" in server.log
    assert "UID EXPUNGE 1" in server.log
    assert server.folders["INBOX"] == {}


def test_move_without_move_or_uidplus_never_expunges(server: FakeServer) -> None:
    other = server.add(
        "INBOX", b"Subject: someone else's deleted mail\r\n\r\nx", flags={"\\Deleted"}
    )
    _process_all(server)
    assert "EXPUNGE" not in verbs(server)
    assert "UID STORE 2 +FLAGS.SILENT (\\Deleted \\Seen)" in server.log
    assert other in server.folders["INBOX"]  # untouched, not expunged
    assert all("\\Deleted" in m.flags for m in server.folders["INBOX"].values())
    assert len(server.folders["Processed"]) == 2


def test_existing_processed_folder_is_not_created(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "MOVE")
    server.folders["Processed"] = {}
    _process_all(server)
    assert "CREATE" not in verbs(server)


def test_folder_names_are_quoted_and_encoded(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "MOVE")
    server.folders["DMARC Reports"] = {}
    server.add("DMARC Reports", report_mail())
    with ImapFetcher(
        account(folder="DMARC Reports", processed_folder="Verwerkt é"), Limits(), PASSWORD
    ) as fetcher:
        for msg in fetcher.fetch_new(None):
            fetcher.mark_processed(msg)
    assert 'SELECT "DMARC Reports"' in server.log
    assert 'CREATE "Verwerkt &AOk-"' in server.log
    assert 'UID MOVE 1 "Verwerkt &AOk-"' in server.log


def test_mark_processed_refuses_stale_uidvalidity(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "MOVE")
    server.add("INBOX", report_mail())
    stale = FetchedMessage(account="main", folder="INBOX", uidvalidity=1, uid=1, size=1)
    with (
        ImapFetcher(account(), Limits(), PASSWORD) as fetcher,
        pytest.raises(MailError, match="refusing"),
    ):
        fetcher.mark_processed(stale)
    assert "MOVE" not in verbs(server)


def test_encode_mailbox() -> None:
    assert encode_mailbox("INBOX") == '"INBOX"'
    assert encode_mailbox("A & B") == '"A &- B"'
    assert encode_mailbox("日本語") == '"&ZeVnLIqe-"'
    assert encode_mailbox('a"b\\c') == '"a\\"b\\\\c"'


# --------------------------------------------------------------------------
# Connection security and errors
# --------------------------------------------------------------------------


def test_ssl_uses_verified_context_and_timeout(server: FakeServer) -> None:
    with ImapFetcher(account(port=993, timeout_seconds=17), Limits(), PASSWORD):
        pass
    [conn] = server.connections
    assert conn["kind"] == "ssl" and conn["port"] == 993 and conn["timeout"] == 17
    ctx = conn["ssl_context"]
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_starttls_upgrades_before_login(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1", "STARTTLS")
    with ImapFetcher(account(security="starttls", port=143), Limits(), PASSWORD):
        pass
    assert server.connections[0]["kind"] == "plain"
    assert server.log.index("STARTTLS") < next(
        i for i, line in enumerate(server.log) if line.startswith("LOGIN")
    )


def test_starttls_not_offered_refuses_login(server: FakeServer) -> None:
    server.capabilities = ("IMAP4REV1",)
    with pytest.raises(MailError, match="STARTTLS"):
        ImapFetcher(account(security="starttls", port=143), Limits(), PASSWORD).__enter__()
    assert not any(line.startswith("LOGIN") for line in server.log)


def test_plain_mode(server: FakeServer) -> None:
    with ImapFetcher(account(security="none", port=143), Limits(), PASSWORD):
        pass
    assert server.connections[0]["kind"] == "plain"
    assert "STARTTLS" not in server.log


def test_login_failure_does_not_leak_password(server: FakeServer) -> None:
    secret = "wrong-Pa55word!"
    fetcher = ImapFetcher(account(), Limits(), secret)
    with pytest.raises(MailError) as info:
        fetcher.__enter__()
    err = info.value
    assert "login failed" in str(err)
    for text in (str(err), repr(err), repr(fetcher)):
        assert secret not in text
    assert err.__cause__ is None and err.__suppress_context__
    assert server.log[-1] == "LOGOUT"


def test_password_echoed_by_server_is_scrubbed(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fake_imap

    def echo(self: fake_imap.FakeIMAP, user: str, password: str) -> None:
        raise self.error(f"bad password {password}".encode())

    monkeypatch.setattr(fake_imap.FakeIMAP, "login", echo)
    with pytest.raises(MailError) as info:
        ImapFetcher(account(), Limits(), "hunter2-xyz").__enter__()
    assert "hunter2-xyz" not in str(info.value)


def test_connection_refused_is_mail_error(server: FakeServer) -> None:
    server.refuse_connect = True
    with pytest.raises(MailError, match="cannot connect"):
        ImapFetcher(account(), Limits(), PASSWORD).__enter__()


def test_missing_folder_is_mail_error(server: FakeServer) -> None:
    with pytest.raises(MailError, match="cannot open folder"):
        ImapFetcher(account(folder="Nope"), Limits(), PASSWORD).__enter__()
    assert server.log[-1] == "LOGOUT"


def test_close_is_always_safe(server: FakeServer) -> None:
    fetcher = ImapFetcher(account(), Limits(), PASSWORD)
    fetcher.close()
    with fetcher:
        pass
    fetcher.close()
    with pytest.raises(MailError, match="not connected"):
        list(fetcher.fetch_new(None))


# --------------------------------------------------------------------------
# FETCH response parsing
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        [(b"1 (UID 5 BODY[] {4}", b"BODY"), b")"],
        [(b"1 (BODY[] {4}", b"BODY"), b" UID 5)"],
        [(b"1 (FLAGS (\\Seen) UID 5 BODY[] {4}", b"BODY"), b")"],
        [(b"1 (X-GM-THRID 123 X-GM-MSGID 456 UID 5 BODY[] {4}", b"BODY"), b")"],
        [b"7 (FLAGS (\\Seen))", (b"1 (UID 5 BODY[] {4}", b"BODY"), b")", b"9 (FLAGS ())"],
        [(b"2 (UID 4 BODY[] {5}", b"OTHER"), b")", (b"1 (UID 5 BODY[] {4}", b"BODY"), b")"],
        [(b"1 (BODY[] {4}", b"BODY"), b")"],  # no UID anywhere: lenient
    ],
)
def test_parse_body_response_shapes(data: list[object]) -> None:
    assert parse_body_response(data, 5) == b"BODY"


@pytest.mark.parametrize(
    "data",
    [
        [None],
        [b"1 (UID 5 FLAGS (\\Seen))"],
        [(b"2 (UID 4 BODY[] {5}", b"OTHER"), b")"],
        [(b"1 (UID 5 BODY[HEADER] {4}", b"HEAD"), b")"],
    ],
)
def test_parse_body_response_missing(data: list[object]) -> None:
    assert parse_body_response(data, 5) is None
