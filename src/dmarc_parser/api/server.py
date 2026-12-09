"""Read-only status API.

``GET /healthz`` needs no authentication and reveals nothing but liveness.
``GET /status`` needs ``Authorization: Bearer <token>``. Nothing else exists.
"""

from __future__ import annotations

import hmac
import json
import logging
import threading
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

log = logging.getLogger(__name__)

HealthFn = Callable[[], tuple[bool, dict[str, Any]]]
StatusFn = Callable[[], dict[str, Any]]


class _Handler(BaseHTTPRequestHandler):
    server_version = "dmarc-parser"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 10  # seconds per socket operation; bounds slow clients

    server: StatusServer

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._healthz()
        elif path == "/status":
            self._status()
        else:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_HEAD(self) -> None:
        self._send(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method not allowed"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD

    def _healthz(self) -> None:
        try:
            ok, body = self.server.health_fn()
        except Exception:
            log.exception("health check failed")
            ok, body = False, {}
        body = {"status": "ok" if ok else "unhealthy", **body}
        self._send(HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE, body)

    def _status(self) -> None:
        token = self.server.token
        if not token:
            self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "status token is not configured"})
            return
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {token}"
        if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header("WWW-Authenticate", "Bearer")
            self._finish({"error": "unauthorized"})
            return
        try:
            body = self.server.status_fn()
        except Exception:
            log.exception("status failed")
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})
            return
        self._send(HTTPStatus.OK, body)

    def _send(self, status: HTTPStatus, body: dict[str, Any]) -> None:
        self.send_response(status)
        self._finish(body)

    def _finish(self, body: dict[str, Any]) -> None:
        payload = json.dumps(body, default=str, sort_keys=True).encode("utf-8")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:
        log.debug("api %s %s", self.address_string(), format % args)


class StatusServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        host: str,
        port: int,
        *,
        health_fn: HealthFn,
        status_fn: StatusFn,
        token: str | None,
    ) -> None:
        super().__init__((host, port), _Handler)
        self.health_fn = health_fn
        self.status_fn = status_fn
        self.token = token
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def start(self) -> None:
        self._thread = threading.Thread(target=self.serve_forever, name="status-api", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
