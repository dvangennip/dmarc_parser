from __future__ import annotations

import smtplib
import ssl
from email import message_from_bytes, policy
from email.message import EmailMessage
from typing import Any, ClassVar

import pytest

from dmarc_parser.config import SmtpConfig
from dmarc_parser.mail import Mailer, MailError

PASSWORD = "smtp-Secret-123"


class FakeSMTP:
    instances: ClassVar[list[FakeSMTP]] = []
    extensions: ClassVar[set[str]] = {"starttls", "auth"}
    login_error: ClassVar[Exception | None] = None
    connect_error: ClassVar[Exception | None] = None

    def __init__(self, host: str, port: int = 0, **kwargs: Any) -> None:
        if FakeSMTP.connect_error is not None:
            raise FakeSMTP.connect_error
        self.kind = "plain"
        self.host, self.port, self.kwargs = host, port, kwargs
        self.calls: list[str] = []
        self.sent: list[tuple[EmailMessage, str, list[str]]] = []
        FakeSMTP.instances.append(self)

    def ehlo(self) -> None:
        self.calls.append("ehlo")

    def has_extn(self, name: str) -> bool:
        return name.lower() in self.extensions

    starttls_context: ssl.SSLContext | None = None

    def starttls(self, context: ssl.SSLContext | None = None) -> None:
        self.calls.append("starttls")
        self.starttls_context = context

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login {user}")
        if FakeSMTP.login_error is not None:
            raise FakeSMTP.login_error

    def send_message(
        self, msg: EmailMessage, from_addr: str, to_addrs: list[str]
    ) -> dict[str, Any]:
        self.calls.append("send")
        self.sent.append((msg, from_addr, to_addrs))
        return {}

    def quit(self) -> None:
        self.calls.append("quit")

    def close(self) -> None:
        self.calls.append("close")


class FakeSMTPSSL(FakeSMTP):
    def __init__(self, host: str, port: int = 0, **kwargs: Any) -> None:
        super().__init__(host, port, **kwargs)
        self.kind = "ssl"


@pytest.fixture(autouse=True)
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeSMTP.instances = []
    FakeSMTP.extensions = {"starttls", "auth"}
    FakeSMTP.login_error = None
    FakeSMTP.connect_error = None
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTPSSL)


def config(**kwargs: Any) -> SmtpConfig:
    base: dict[str, Any] = {
        "host": "smtp.example.com",
        "from_addr": "dmarc-digest@example.com",
        "username": "digest",
        "password_env": "SMTP_PASSWORD",
    }
    base.update(kwargs)
    return SmtpConfig(**base)


def sent_message() -> tuple[EmailMessage, str, list[str]]:
    [client] = FakeSMTP.instances
    [sent] = client.sent
    return sent


def test_headers_and_body() -> None:
    Mailer(config(), PASSWORD).send(
        "[DMARC] Daily — 2 issues", "Hëllo\nworld\n", ["a@example.com", "b@example.org"]
    )
    msg, from_addr, to_addrs = sent_message()
    assert from_addr == "dmarc-digest@example.com"
    assert to_addrs == ["a@example.com", "b@example.org"]
    parsed = message_from_bytes(msg.as_bytes(), policy=policy.default)
    assert parsed["From"] == "dmarc-digest@example.com"
    assert parsed["To"] == "a@example.com, b@example.org"
    assert parsed["Subject"] == "[DMARC] Daily — 2 issues"
    assert parsed["Auto-Submitted"] == "auto-generated"
    assert parsed["X-Auto-Response-Suppress"] == "All"
    assert parsed["Date"].datetime.tzinfo is not None
    assert parsed["Message-ID"].endswith("@example.com>")
    assert parsed.get_content_type() == "text/plain"
    assert parsed.get_content_charset() == "utf-8"
    assert not parsed.is_multipart()
    assert parsed.get_content().replace("\r\n", "\n") == "Hëllo\nworld\n"


def test_subject_injection_is_neutralised() -> None:
    evil = "Hi\r\nBcc: victim@evil.example\r\n\r\nbody\x00‮" + "x" * 1000
    Mailer(config(), PASSWORD).send(evil, "b", ["a@example.com"])
    msg, _, _ = sent_message()
    raw = msg.as_bytes()
    headers = raw.split(b"\r\n\r\n", 1)[0]
    assert b"\nBcc:" not in headers
    parsed = message_from_bytes(raw, policy=policy.default)
    assert "Bcc" not in parsed
    subject = parsed["Subject"]
    assert "\n" not in subject and "\r" not in subject and "\x00" not in subject
    assert "‮" not in subject
    assert subject.startswith("Hi Bcc: victim@evil.example body")
    assert len(subject) <= 200


@pytest.mark.parametrize(
    "recipients",
    [
        [],
        ["not-an-address"],
        ["a@example.com\r\nBcc: x@evil.example"],
        ["a@b.example, c@d.example"],
    ],
)
def test_bad_recipients_rejected(recipients: list[str]) -> None:
    with pytest.raises(MailError):
        Mailer(config(), PASSWORD).send("s", "b", recipients)
    assert FakeSMTP.instances == []


def test_starttls_mandatory_and_verified() -> None:
    Mailer(config(port=587, timeout_seconds=9), PASSWORD).send("s", "b", ["a@example.com"])
    [client] = FakeSMTP.instances
    assert client.kind == "plain" and client.kwargs["timeout"] == 9
    assert client.calls == ["ehlo", "starttls", "ehlo", "login digest", "send", "quit"]
    ctx = client.starttls_context
    assert ctx is not None
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_starttls_not_offered_refuses_to_send() -> None:
    FakeSMTP.extensions = {"auth"}
    with pytest.raises(MailError, match="STARTTLS"):
        Mailer(config(), PASSWORD).send("s", "b", ["a@example.com"])
    [client] = FakeSMTP.instances
    assert "login digest" not in client.calls and "send" not in client.calls
    assert client.calls[-1] == "quit"


def test_ssl_mode() -> None:
    Mailer(config(security="ssl", port=465), PASSWORD).send("s", "b", ["a@example.com"])
    [client] = FakeSMTP.instances
    assert client.kind == "ssl"
    ctx = client.kwargs["context"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert "starttls" not in client.calls


def test_plain_mode_without_auth() -> None:
    cfg = config(security="none", port=25, username=None, password_env=None)
    Mailer(cfg, None).send("s", "b", ["a@example.com"])
    [client] = FakeSMTP.instances
    assert client.calls == ["send", "quit"]


def test_username_without_password_fails() -> None:
    with pytest.raises(MailError, match="password"):
        Mailer(config(), None).send("s", "b", ["a@example.com"])


def test_auth_failure_does_not_leak_password() -> None:
    FakeSMTP.login_error = smtplib.SMTPAuthenticationError(
        535, f"5.7.8 bad credentials {PASSWORD}".encode()
    )
    with pytest.raises(MailError) as info:
        Mailer(config(), PASSWORD).send("s", "b", ["a@example.com"])
    err = info.value
    assert "login failed" in str(err) and "535" in str(err)
    assert PASSWORD not in str(err) and PASSWORD not in repr(err)
    assert err.__cause__ is None and err.__suppress_context__
    assert PASSWORD not in repr(Mailer(config(), PASSWORD))


@pytest.mark.parametrize(
    "error",
    [
        ConnectionRefusedError(61, "refused"),
        ssl.SSLCertVerificationError("bad cert"),
        TimeoutError("timed out"),
    ],
)
def test_connect_failures_become_mail_error(error: Exception) -> None:
    FakeSMTP.connect_error = error
    with pytest.raises(MailError, match="cannot connect"):
        Mailer(config(), PASSWORD).send("s", "b", ["a@example.com"])


def test_partly_refused_recipients_are_returned_not_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # smtplib returns this dict only when at least one other recipient was accepted, so
    # the message has been delivered and must not be reported as a failure.
    monkeypatch.setattr(
        FakeSMTP,
        "send_message",
        lambda self, msg, from_addr, to_addrs: {"a@example.com": (550, b"no")},
    )
    refused = Mailer(config(), PASSWORD).send("s", "b", ["a@example.com", "b@example.com"])
    assert refused == ("a@example.com",)


def test_all_recipients_refused_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: object, msg: object, from_addr: str, to_addrs: list[str]) -> None:
        raise smtplib.SMTPRecipientsRefused({a: (550, b"no") for a in to_addrs})

    monkeypatch.setattr(FakeSMTP, "send_message", refuse)
    with pytest.raises(MailError, match="send failed"):
        Mailer(config(), PASSWORD).send("s", "b", ["a@example.com"])


def test_normal_send_reports_no_refusals() -> None:
    assert Mailer(config(), PASSWORD).send("s", "b", ["a@example.com"]) == ()
