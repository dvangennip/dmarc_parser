from __future__ import annotations

import threading
import time
from datetime import timedelta

import pytest
from analysis_kit import GOOGLE_HOST, GOOGLE_IP, NOW, FakeDns

from dmarc_parser.analysis.enrich import (
    RdnsEnricher,
    RdnsInfo,
    call_with_timeout,
    normalize_hostname,
)
from dmarc_parser.config import EnrichmentConfig
from dmarc_parser.storage import Repository


def _enricher(repo: Repository, dns: FakeDns, **cfg: object) -> RdnsEnricher:
    return RdnsEnricher(repo, EnrichmentConfig(**cfg), dns.resolve, dns.forward)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Mail-1.Example.COM.", "mail-1.example.com"),
        ("_spf.example.com", "_spf.example.com"),
        ("localhost", None),  # no dot
        ("1.2.3.4", None),  # numeric TLD: an IP pretending to be a name
        ("evil.example\r\nBcc: x@y.z", None),
        ("mäil.example", None),
        ("a" * 64 + ".example", None),
        ("x." * 130 + "com", None),
        ("-bad.example", None),
        ("", None),
        (None, None),
        (123, None),
    ],
)
def test_normalize_hostname(raw: object, expected: str | None) -> None:
    assert normalize_hostname(raw) == expected


def test_forward_confirmed_and_cached(repo: Repository) -> None:
    dns = FakeDns()
    out = _enricher(repo, dns).lookup_many([GOOGLE_IP], NOW)
    assert out == {GOOGLE_IP: RdnsInfo(GOOGLE_HOST, True)}
    assert repo.get_rdns(GOOGLE_IP, NOW, timedelta(days=1)) == (True, GOOGLE_HOST)
    # second run is served from the cache
    again = _enricher(repo, dns).lookup_many([GOOGLE_IP], NOW + timedelta(days=1))
    assert again == out
    assert dns.ptr_calls == [GOOGLE_IP]


def test_unconfirmed_name_kept_for_display_only(repo: Repository) -> None:
    dns = FakeDns(ptr={"203.0.113.9": "mail.google.com"}, forward={"mail.google.com": ["8.8.8.8"]})
    out = _enricher(repo, dns).lookup_many(["203.0.113.9"], NOW)
    assert out["203.0.113.9"] == RdnsInfo("mail.google.com", confirmed=False)
    assert repo.get_rdns("203.0.113.9", NOW, timedelta(days=1)) == (True, "~mail.google.com")
    assert _enricher(repo, dns).lookup_many(["203.0.113.9"], NOW)["203.0.113.9"] == RdnsInfo(
        "mail.google.com", confirmed=False
    )


def test_injected_resolver_without_forward_is_never_confirmed(repo: Repository) -> None:
    dns = FakeDns()
    enricher = RdnsEnricher(repo, EnrichmentConfig(), dns.resolve)
    assert enricher.lookup_many([GOOGLE_IP], NOW)[GOOGLE_IP] == RdnsInfo(GOOGLE_HOST, False)


def test_negative_result_cached(repo: Repository) -> None:
    dns = FakeDns(ptr={})
    assert _enricher(repo, dns).lookup_many(["192.0.2.1"], NOW) == {"192.0.2.1": None}
    assert repo.get_rdns("192.0.2.1", NOW, timedelta(days=1)) == (True, None)
    _enricher(repo, dns).lookup_many(["192.0.2.1"], NOW + timedelta(days=1))
    assert dns.ptr_calls == ["192.0.2.1"]


def test_hostile_ptr_is_rejected_and_cached_negative(repo: Repository) -> None:
    dns = FakeDns(ptr={"192.0.2.1": "evil.example\nX-Injected: 1"})
    assert _enricher(repo, dns).lookup_many(["192.0.2.1"], NOW) == {"192.0.2.1": None}
    assert dns.fwd_calls == []
    assert repo.get_rdns("192.0.2.1", NOW, timedelta(days=1)) == (True, None)


def test_cache_expiry(repo: Repository) -> None:
    dns = FakeDns()
    _enricher(repo, dns, rdns_cache_days=2).lookup_many([GOOGLE_IP], NOW)
    _enricher(repo, dns, rdns_cache_days=2).lookup_many([GOOGLE_IP], NOW + timedelta(days=3))
    assert dns.ptr_calls == [GOOGLE_IP, GOOGLE_IP]


def test_disabled_never_resolves(repo: Repository) -> None:
    dns = FakeDns()
    assert _enricher(repo, dns, rdns=False).lookup_many([GOOGLE_IP], NOW) == {GOOGLE_IP: None}
    assert dns.ptr_calls == []
    assert repo.get_rdns(GOOGLE_IP, NOW, timedelta(days=1)) == (False, None)


def test_lookup_budget(repo: Repository) -> None:
    dns = FakeDns(ptr={})
    ips = [f"192.0.2.{i}" for i in range(1, 6)]
    out = _enricher(repo, dns, rdns_max_lookups_per_run=2).lookup_many(ips, NOW)
    assert dns.ptr_calls == ips[:2]  # in the given priority order
    assert set(out) == set(ips)
    # unresolved IPs are not cached, so the next run picks them up
    assert repo.get_rdns(ips[2], NOW, timedelta(days=1)) == (False, None)


def test_timeout_is_bounded_not_cached_and_stops_after_repeated_failures(
    repo: Repository,
) -> None:
    release = threading.Event()
    calls: list[str] = []

    def hanging(ip: str) -> str | None:
        calls.append(ip)
        release.wait(5)
        return None

    enricher = RdnsEnricher(repo, EnrichmentConfig(rdns_timeout_seconds=0.05), hanging)
    ips = [f"192.0.2.{i}" for i in range(1, 8)]
    started = time.monotonic()
    out = enricher.lookup_many(ips, NOW)
    elapsed = time.monotonic() - started
    release.set()
    assert elapsed < 2
    assert all(v is None for v in out.values())
    assert len(calls) == 3  # gives up after three failures in one run
    assert repo.get_rdns(ips[0], NOW, timedelta(days=1)) == (False, None)


def test_forward_timeout_keeps_name_unconfirmed_and_uncached(repo: Repository) -> None:
    release = threading.Event()

    def slow_forward(host: str) -> list[str]:
        release.wait(5)
        return [GOOGLE_IP]

    enricher = RdnsEnricher(
        repo, EnrichmentConfig(rdns_timeout_seconds=0.05), FakeDns().resolve, slow_forward
    )
    out = enricher.lookup_many([GOOGLE_IP], NOW)
    release.set()
    assert out[GOOGLE_IP] == RdnsInfo(GOOGLE_HOST, confirmed=False)
    assert repo.get_rdns(GOOGLE_IP, NOW, timedelta(days=1)) == (False, None)


def test_resolver_exception_is_transient(repo: Repository) -> None:
    def broken(ip: str) -> str | None:
        raise RuntimeError("boom")

    out = RdnsEnricher(repo, EnrichmentConfig(), broken).lookup_many(["192.0.2.1"], NOW)
    assert out == {"192.0.2.1": None}
    assert repo.get_rdns("192.0.2.1", NOW, timedelta(days=1)) == (False, None)


def test_call_with_timeout_propagates_result_and_errors() -> None:
    assert call_with_timeout(lambda x: x * 2, 21, 1.0) == 42
    with pytest.raises(ZeroDivisionError):
        call_with_timeout(lambda x: 1 // x, 0, 1.0)
