import http.client
import json

import pytest

from dmarc_parser.api import StatusServer


class State:
    healthy = True
    fail_status = False


@pytest.fixture
def server():
    state = State()

    def status():
        if state.fail_status:
            raise RuntimeError("secret detail")
        return {"reports": 3}

    srv = StatusServer(
        "127.0.0.1",
        0,
        health_fn=lambda: (state.healthy, {"last_tick_age_seconds": 1}),
        status_fn=status,
        token="s3cret-token",
    )
    srv.start()
    yield srv, state
    srv.stop()


def call(srv, method, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    conn.request(method, path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, (json.loads(body) if body else None), resp


def test_healthz(server):
    srv, state = server
    status, body, _ = call(srv, "GET", "/healthz")
    assert status == 200 and body["status"] == "ok"
    state.healthy = False
    status, body, _ = call(srv, "GET", "/healthz")
    assert status == 503 and body["status"] == "unhealthy"


def test_status_requires_token(server):
    srv, _ = server
    assert call(srv, "GET", "/status")[0] == 401
    assert call(srv, "GET", "/status", {"Authorization": "Bearer wrong"})[0] == 401
    assert call(srv, "GET", "/status", {"Authorization": "s3cret-token"})[0] == 401
    assert call(srv, "GET", "/status?token=s3cret-token")[0] == 401
    status, body, resp = call(srv, "GET", "/status", {"Authorization": "Bearer s3cret-token"})
    assert status == 200 and body == {"reports": 3}
    assert resp.getheader("Cache-Control") == "no-store"
    assert "Python" not in (resp.getheader("Server") or "")


def test_status_errors_do_not_leak(server):
    srv, state = server
    state.fail_status = True
    status, body, _ = call(srv, "GET", "/status", {"Authorization": "Bearer s3cret-token"})
    assert status == 500 and body == {"error": "internal error"}


def test_unknown_paths_and_methods(server):
    srv, _ = server
    assert call(srv, "GET", "/")[0] == 404
    assert call(srv, "GET", "/../etc/passwd")[0] == 404
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        assert call(srv, method, "/status")[0] == 405


def test_status_disabled_without_token():
    srv = StatusServer(
        "127.0.0.1", 0, health_fn=lambda: (True, {}), status_fn=lambda: {}, token=None
    )
    srv.start()
    try:
        assert call(srv, "GET", "/status", {"Authorization": "Bearer "})[0] == 503
        assert call(srv, "GET", "/healthz")[0] == 200
    finally:
        srv.stop()
