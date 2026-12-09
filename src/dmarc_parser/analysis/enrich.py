"""Reverse DNS enrichment for source IPs, cached in the store.

PTR records are controlled by whoever owns the IP block, so a hostname is only
trusted for sender matching once it is *forward-confirmed*: the name must
resolve back to the same IP. Unconfirmed names are kept for display only.

Cache encoding (``rdns_cache.hostname``):

* ``NULL``          no usable PTR name (negative result)
* ``"host.name"``   forward-confirmed name
* ``"~host.name"``  PTR name that is not (or could not be) forward-confirmed

Timeouts and resolver errors are *not* cached, so a short DNS outage does not
blank out names for ``rdns_cache_days``. A run stops resolving after
``_MAX_FAILURES`` such failures so a broken resolver cannot stall the service.

Every lookup runs in a daemon thread joined with a timeout; a lookup that never
returns is abandoned (the thread holds one slot of a small global semaphore
until it ends, so hung lookups cannot pile up without bound).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from dmarc_parser.analysis.ports import ReportStore
from dmarc_parser.config import EnrichmentConfig

log = logging.getLogger(__name__)

Resolver = Callable[[str], str | None]
"""PTR lookup: IP text -> hostname, or None if there is none."""

ForwardResolver = Callable[[str], Iterable[str]]
"""Forward lookup: hostname -> its IP addresses."""

_UNCONFIRMED = "~"
_MAX_FAILURES = 3
_MAX_OUTSTANDING = 16
_outstanding = threading.BoundedSemaphore(_MAX_OUTSTANDING)

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME_RE = re.compile(rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?$")


@dataclass(frozen=True, slots=True)
class RdnsInfo:
    hostname: str  # validated, lower-case
    confirmed: bool  # forward-confirmed; only then usable for sender matching


def normalize_hostname(name: object) -> str | None:
    """Return a lower-case hostname if ``name`` is a sane DNS name, else None."""
    if not isinstance(name, str) or len(name) > 254:
        return None
    host = name.strip().lower().rstrip(".")
    if not host.isascii() or not _HOSTNAME_RE.match(host):
        return None
    return host


def system_ptr(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError, UnicodeError:  # socket.herror and socket.gaierror are OSErrors
        return None


def system_forward(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except OSError, UnicodeError:
        return []
    return [str(info[4][0]) for info in infos]


class _Timeout(Exception):
    pass


def call_with_timeout[A, R](fn: Callable[[A], R], arg: A, timeout: float) -> R:
    """Run ``fn(arg)`` in a daemon thread; raise ``_Timeout`` if it does not finish in time.

    Exceptions raised by ``fn`` propagate. If too many earlier calls are still hung,
    fail fast instead of starting another thread.
    """
    if not _outstanding.acquire(blocking=False):
        raise _Timeout
    result: list[R] = []
    error: list[BaseException] = []

    def target() -> None:
        try:
            result.append(fn(arg))
        except BaseException as exc:  # handed back to the caller
            error.append(exc)
        finally:
            _outstanding.release()

    thread = threading.Thread(target=target, name="rdns-lookup", daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise _Timeout
    if error:
        raise error[0]
    return result[0]


def _same_ip(a: str, b: str) -> bool:
    try:
        return ipaddress.ip_address(a.split("%")[0]) == ipaddress.ip_address(b.split("%")[0])
    except ValueError:
        return False


def decode_cached(value: str | None) -> RdnsInfo | None:
    if value is None:
        return None
    confirmed = not value.startswith(_UNCONFIRMED)
    host = normalize_hostname(value if confirmed else value[1:])
    return None if host is None else RdnsInfo(host, confirmed)


class RdnsEnricher:
    """Resolves source IPs to hostnames, honouring ``EnrichmentConfig`` and the cache.

    With the default resolvers (``resolver=None``) names are forward-confirmed through
    the system resolver. With an injected ``resolver`` and no ``forward_resolver``,
    names are never considered confirmed.
    """

    def __init__(
        self,
        store: ReportStore,
        config: EnrichmentConfig,
        resolver: Resolver | None = None,
        forward_resolver: ForwardResolver | None = None,
    ) -> None:
        self._store = store
        self._config = config
        if resolver is None:
            self._resolver: Resolver = system_ptr
            self._forward: ForwardResolver | None = forward_resolver or system_forward
        else:
            self._resolver = resolver
            self._forward = forward_resolver

    def lookup_many(self, ips: Iterable[str], now: datetime) -> dict[str, RdnsInfo | None]:
        """Resolve IPs in the given order (put the most important first).

        Every IP is in the result; IPs not resolved this run (disabled, over the
        lookup budget, timed out) map to None.
        """
        out: dict[str, RdnsInfo | None] = {}
        if not self._config.rdns:
            return dict.fromkeys(ips)
        max_age = timedelta(days=self._config.rdns_cache_days)
        budget = self._config.rdns_max_lookups_per_run
        failures = 0
        for ip in ips:
            if ip in out:
                continue
            hit, cached = self._store.get_rdns(ip, now, max_age)
            if hit:
                out[ip] = decode_cached(cached)
                continue
            if budget <= 0 or failures >= _MAX_FAILURES:
                out[ip] = None
                continue
            budget -= 1
            info, failed = self._resolve(ip)
            if failed:
                failures += 1
            else:
                encoded = None
                if info is not None:
                    encoded = info.hostname if info.confirmed else _UNCONFIRMED + info.hostname
                self._store.set_rdns(ip, encoded, now)
            out[ip] = info
        return out

    def _resolve(self, ip: str) -> tuple[RdnsInfo | None, bool]:
        """Return ``(info, transient_failure)``. Transient failures are not cached."""
        timeout = self._config.rdns_timeout_seconds
        try:
            raw = call_with_timeout(self._resolver, ip, timeout)
        except _Timeout:
            log.info("reverse DNS for %s timed out", ip)
            return None, True
        except Exception:
            log.warning("reverse DNS for %s failed", ip, exc_info=True)
            return None, True
        host = normalize_hostname(raw) if raw else None
        if host is None:
            return None, False
        if self._forward is None:
            return RdnsInfo(host, confirmed=False), False
        try:
            addresses = list(call_with_timeout(self._forward, host, timeout))
        except _Timeout:
            log.info("forward DNS for %s timed out", host)
            return RdnsInfo(host, confirmed=False), True
        except Exception:
            log.warning("forward DNS for %s failed", host, exc_info=True)
            return RdnsInfo(host, confirmed=False), True
        return RdnsInfo(host, any(_same_ip(ip, a) for a in addresses)), False
