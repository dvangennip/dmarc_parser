from __future__ import annotations

import imaplib
from collections.abc import Callable
from typing import Any

import pytest
from fake_imap import FakeIMAP, FakeServer


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> FakeServer:
    """A fake IMAP server patched in for imaplib.IMAP4_SSL and imaplib.IMAP4."""
    srv = FakeServer()
    srv.folders["INBOX"] = {}

    def factory(kind: str) -> Callable[..., FakeIMAP]:
        def make(host: str, port: int = 0, **kwargs: Any) -> FakeIMAP:
            return FakeIMAP(srv, kind, host, port, **kwargs)

        return make

    monkeypatch.setattr(imaplib, "IMAP4_SSL", factory("ssl"))
    monkeypatch.setattr(imaplib, "IMAP4", factory("plain"))
    return srv
