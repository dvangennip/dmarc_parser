"""Configuration loading and validation.

Structure comes from a TOML file (path in ``DMARC_CONFIG``, default
``/config/config.toml``) or from the ``DMARC_CONFIG_TOML`` environment variable
holding the TOML text itself. Secrets are never in the TOML: it names the
environment variables that hold them.
"""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import time
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_CONFIG_PATH = "/config/config.toml"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$"
)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
# The one definition of an acceptable address, shared with the mailer so that an
# address which passes the config check cannot be refused when a digest is sent.
_EMAIL_RE = re.compile(r"^[^@\s<>,;:\"()\[\]\\]{1,64}@[A-Za-z0-9.-]{1,253}$")
_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


class ConfigError(Exception):
    """The configuration is missing or invalid."""


@dataclass(frozen=True, slots=True)
class Limits:
    max_message_bytes: int = 25 * 1024 * 1024
    max_attachment_bytes: int = 10 * 1024 * 1024
    max_decompressed_bytes: int = 50 * 1024 * 1024
    max_compression_ratio: int = 200
    max_attachments_per_message: int = 5
    max_records: int = 50_000
    max_xml_depth: int = 12
    max_xml_elements: int = 2_000_000
    max_text_length: int = 255
    max_messages_per_poll: int = 500


@dataclass(frozen=True, slots=True)
class AccountConfig:
    name: str
    host: str
    username: str
    password_env: str
    port: int = 993
    security: str = "ssl"  # "ssl", "starttls", or "none" (dev only)
    folder: str = "INBOX"
    mode: str = "dedicated"  # "dedicated" or "readonly"
    processed_folder: str = "Processed"
    timeout_seconds: int = 60


@dataclass(frozen=True, slots=True)
class SmtpConfig:
    host: str
    from_addr: str
    port: int = 587
    security: str = "starttls"  # "starttls", "ssl", or "none" (dev only)
    username: str | None = None
    password_env: str | None = None
    timeout_seconds: int = 60


@dataclass(frozen=True, slots=True)
class DigestConfig:
    recipients: tuple[str, ...]
    daily_time: time = time(7, 0)
    weekly_day: int = 0  # Monday = 0
    weekly_time: time = time(7, 30)
    subject_prefix: str = "[DMARC]"


@dataclass(frozen=True, slots=True)
class SenderConfig:
    """A legitimate sending service. A source matches if any criterion matches."""

    name: str
    ip_ranges: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    rdns_suffixes: tuple[str, ...] = ()
    dkim_domains: tuple[str, ...] = ()
    envelope_domains: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Thresholds:
    new_source_min_messages: int = 10
    known_sender_fail_min_messages: int = 5
    fail_rate_spike_points: float = 15.0  # percentage points above baseline
    fail_rate_min_messages: int = 50
    baseline_days: int = 14
    silent_reporter_days: int = 3
    regular_reporter_min_reports: int = 5  # in baseline window, to count as regular
    readiness_pass_rate: float = 98.0  # percent, for recommending a stricter policy
    readiness_min_days: int = 14


@dataclass(frozen=True, slots=True)
class EnrichmentConfig:
    rdns: bool = True
    rdns_timeout_seconds: float = 2.0
    rdns_cache_days: int = 7
    rdns_max_lookups_per_run: int = 200


@dataclass(frozen=True, slots=True)
class ApiConfig:
    enabled: bool = True
    host: str = "0.0.0.0"  # noqa: S104 - inside a container; exposure is decided by compose
    port: int = 8080
    token_env: str = "DMARC_API_TOKEN"  # noqa: S105 - name of an env var, not a secret


@dataclass(frozen=True, slots=True)
class Config:
    domains: tuple[str, ...]
    accounts: tuple[AccountConfig, ...]
    smtp: SmtpConfig
    digest: DigestConfig
    data_dir: Path = Path("/data")
    timezone: ZoneInfo = field(default_factory=lambda: ZoneInfo("UTC"))
    poll_interval_minutes: int = 15
    log_level: str = "INFO"
    raw_retention_days: int = 90
    message_log_retention_days: int = 180
    senders: tuple[SenderConfig, ...] = ()
    limits: Limits = field(default_factory=Limits)
    thresholds: Thresholds = field(default_factory=Thresholds)
    enrichment: EnrichmentConfig = field(default_factory=EnrichmentConfig)
    api: ApiConfig = field(default_factory=ApiConfig)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "dmarc.sqlite"

    def monitors(self, domain: str) -> bool:
        """True if ``domain`` is a configured domain or a subdomain of one."""
        d = domain.lower().rstrip(".")
        return any(d == m or d.endswith("." + m) for m in self.domains)


def get_secret(env_name: str | None, env: Mapping[str, str] | None = None) -> str | None:
    """Read a secret from the environment. Returns None if unset or empty."""
    if not env_name:
        return None
    value = (env if env is not None else os.environ).get(env_name)
    return value or None


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


def load_config(env: Mapping[str, str] | None = None) -> Config:
    env = env if env is not None else os.environ
    inline = env.get("DMARC_CONFIG_TOML")
    if inline:
        text, source = inline, "DMARC_CONFIG_TOML"
    else:
        path = Path(env.get("DMARC_CONFIG", DEFAULT_CONFIG_PATH))
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read config file {path}: {exc.strerror}") from exc
        source = str(path)
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{source}: invalid TOML: {exc}") from exc
    return parse_config(raw)


def parse_config(raw: Mapping[str, Any]) -> Config:
    _reject_unknown(
        raw,
        "",
        {
            "general",
            "domains",
            "accounts",
            "smtp",
            "digest",
            "senders",
            "limits",
            "thresholds",
            "enrichment",
            "api",
            "retention",
        },
    )
    general = _table(raw, "general")
    _reject_unknown(
        general,
        "general",
        {"data_dir", "timezone", "poll_interval_minutes", "log_level", "allow_insecure_mail"},
    )

    domains = tuple(_domain(d, "domains") for d in _str_list(raw, "domains", "domains"))
    if not domains:
        raise ConfigError("domains: at least one monitored domain is required")

    accounts_raw = raw.get("accounts", [])
    if not isinstance(accounts_raw, list) or not accounts_raw:
        raise ConfigError("accounts: at least one [[accounts]] entry is required")
    insecure = general.get("allow_insecure_mail", False)
    if not isinstance(insecure, bool):
        raise ConfigError("general.allow_insecure_mail: must be true or false")
    accounts = tuple(_account(a, i, insecure) for i, a in enumerate(accounts_raw))
    names = [a.name for a in accounts]
    if len(set(names)) != len(names):
        raise ConfigError("accounts: names must be unique")

    tz_name = _str(general, "timezone", "general", "UTC")
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(f"general.timezone: unknown timezone {tz_name!r}") from exc

    log_level = _str(general, "log_level", "general", "INFO").upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise ConfigError("general.log_level: must be DEBUG, INFO, WARNING or ERROR")

    retention = _table(raw, "retention")
    _reject_unknown(retention, "retention", {"raw_reports_days", "message_log_days"})

    senders_raw = raw.get("senders", [])
    if not isinstance(senders_raw, list):
        raise ConfigError("senders: must be an array of tables")

    return Config(
        domains=domains,
        accounts=accounts,
        smtp=_smtp(_table(raw, "smtp", required=True), insecure),
        digest=_digest(_table(raw, "digest", required=True)),
        data_dir=Path(_str(general, "data_dir", "general", "/data")),
        timezone=tz,
        poll_interval_minutes=_int(general, "poll_interval_minutes", "general", 15, 1, 1440),
        log_level=log_level,
        raw_retention_days=_int(retention, "raw_reports_days", "retention", 90, 0, 3650),
        message_log_retention_days=_int(retention, "message_log_days", "retention", 180, 1, 3650),
        senders=tuple(_sender(s, i) for i, s in enumerate(senders_raw)),
        limits=_simple(Limits, _table(raw, "limits"), "limits"),
        thresholds=_simple(Thresholds, _table(raw, "thresholds"), "thresholds"),
        enrichment=_simple(EnrichmentConfig, _table(raw, "enrichment"), "enrichment"),
        api=_api(_table(raw, "api")),
    )


# --------------------------------------------------------------------------
# Section parsers
# --------------------------------------------------------------------------


def _security(raw: Mapping[str, Any], where: str, default: str, insecure: bool) -> str:
    value = _str(raw, "security", where, default)
    if value not in {"ssl", "starttls", "none"}:
        raise ConfigError(f"{where}.security: must be 'ssl' or 'starttls'")
    if value == "none" and not insecure:
        raise ConfigError(
            f"{where}.security: 'none' sends credentials unencrypted and is only allowed "
            "with general.allow_insecure_mail = true (local testing)"
        )
    return value


def _account(raw: Any, index: int, insecure: bool = False) -> AccountConfig:
    where = f"accounts[{index}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: must be a table")
    _reject_unknown(
        raw,
        where,
        {
            "name",
            "host",
            "port",
            "username",
            "password_env",
            "security",
            "folder",
            "mode",
            "processed_folder",
            "timeout_seconds",
        },
    )
    name = _str(raw, "name", where)
    if not _NAME_RE.match(name):
        raise ConfigError(f"{where}.name: letters, digits, space, '.', '_' and '-' only")
    mode = _str(raw, "mode", where, "dedicated")
    if mode not in {"dedicated", "readonly"}:
        raise ConfigError(f"{where}.mode: must be 'dedicated' or 'readonly'")
    folder = _mailbox(_str(raw, "folder", where, "INBOX"), f"{where}.folder")
    processed = _mailbox(
        _str(raw, "processed_folder", where, "Processed"), f"{where}.processed_folder"
    )
    if mode == "dedicated" and processed == folder:
        raise ConfigError(f"{where}.processed_folder: must differ from folder")
    security = _security(raw, where, "ssl", insecure)
    return AccountConfig(
        name=name,
        host=_host(_str(raw, "host", where), f"{where}.host"),
        port=_int(raw, "port", where, 993 if security == "ssl" else 143, 1, 65535),
        security=security,
        username=_str(raw, "username", where),
        password_env=_env_name(_str(raw, "password_env", where), f"{where}.password_env"),
        folder=folder,
        mode=mode,
        processed_folder=processed,
        timeout_seconds=_int(raw, "timeout_seconds", where, 60, 5, 600),
    )


def _smtp(raw: Mapping[str, Any], insecure: bool = False) -> SmtpConfig:
    _reject_unknown(
        raw,
        "smtp",
        {"host", "port", "security", "username", "password_env", "from_addr", "timeout_seconds"},
    )
    security = _security(raw, "smtp", "starttls", insecure)
    username = raw.get("username")
    password_env = raw.get("password_env")
    if username is not None and not isinstance(username, str):
        raise ConfigError("smtp.username: must be a string")
    if bool(username) != bool(password_env):
        raise ConfigError("smtp: username and password_env must be set together")
    return SmtpConfig(
        host=_host(_str(raw, "host", "smtp"), "smtp.host"),
        port=_int(raw, "port", "smtp", 465 if security == "ssl" else 587, 1, 65535),
        security=security,
        username=username or None,
        password_env=_env_name(password_env, "smtp.password_env") if password_env else None,
        from_addr=_email(_str(raw, "from_addr", "smtp"), "smtp.from_addr"),
        timeout_seconds=_int(raw, "timeout_seconds", "smtp", 60, 5, 600),
    )


def _digest(raw: Mapping[str, Any]) -> DigestConfig:
    _reject_unknown(
        raw,
        "digest",
        {"recipients", "daily_time", "weekly_day", "weekly_time", "subject_prefix"},
    )
    recipients = tuple(
        _email(r, "digest.recipients") for r in _str_list(raw, "recipients", "digest")
    )
    if not recipients:
        raise ConfigError("digest.recipients: at least one recipient is required")
    day = _str(raw, "weekly_day", "digest", "mon").lower()[:3]
    if day not in _WEEKDAYS:
        raise ConfigError("digest.weekly_day: must be one of " + ", ".join(_WEEKDAYS))
    prefix = _str(raw, "subject_prefix", "digest", "[DMARC]")
    if len(prefix) > 40 or any(ord(c) < 32 or ord(c) == 127 for c in prefix):
        raise ConfigError("digest.subject_prefix: at most 40 printable characters")
    return DigestConfig(
        recipients=recipients,
        daily_time=_time(raw, "daily_time", "digest", time(7, 0)),
        weekly_day=_WEEKDAYS.index(day),
        weekly_time=_time(raw, "weekly_time", "digest", time(7, 30)),
        subject_prefix=prefix,
    )


def _sender(raw: Any, index: int) -> SenderConfig:
    where = f"senders[{index}]"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: must be a table")
    _reject_unknown(
        raw, where, {"name", "ip_ranges", "rdns_suffixes", "dkim_domains", "envelope_domains"}
    )
    networks = []
    for item in _str_list(raw, "ip_ranges", where):
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ConfigError(f"{where}.ip_ranges: {item!r} is not an IP network") from exc
    sender = SenderConfig(
        name=_str(raw, "name", where),
        ip_ranges=tuple(networks),
        rdns_suffixes=tuple(
            _domain(d.lstrip("."), f"{where}.rdns_suffixes")
            for d in _str_list(raw, "rdns_suffixes", where)
        ),
        dkim_domains=tuple(
            _domain(d, f"{where}.dkim_domains") for d in _str_list(raw, "dkim_domains", where)
        ),
        envelope_domains=tuple(
            _domain(d, f"{where}.envelope_domains")
            for d in _str_list(raw, "envelope_domains", where)
        ),
    )
    if not (
        sender.ip_ranges or sender.rdns_suffixes or sender.dkim_domains or sender.envelope_domains
    ):
        raise ConfigError(f"{where}: needs at least one matching criterion")
    return sender


def _api(raw: Mapping[str, Any]) -> ApiConfig:
    _reject_unknown(raw, "api", {"enabled", "host", "port", "token_env"})
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ConfigError("api.enabled: must be true or false")
    return ApiConfig(
        enabled=enabled,
        host=_str(raw, "host", "api", "0.0.0.0"),  # noqa: S104
        port=_int(raw, "port", "api", 8080, 1, 65535),
        token_env=_env_name(_str(raw, "token_env", "api", "DMARC_API_TOKEN"), "api.token_env"),
    )


def _simple[T](cls: type[T], raw: Mapping[str, Any], where: str) -> T:
    """Build a dataclass of positive numbers/bools from a table, type-checked by default."""
    defaults = cls()
    fields = cls.__dataclass_fields__  # type: ignore[attr-defined]
    _reject_unknown(raw, where, set(fields))
    values: dict[str, Any] = {}
    for key, value in raw.items():
        default = getattr(defaults, key)
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise ConfigError(f"{where}.{key}: must be true or false")
        elif isinstance(default, int):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ConfigError(f"{where}.{key}: must be a positive integer")
        elif isinstance(default, float):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ConfigError(f"{where}.{key}: must be a positive number")
            value = float(value)
        values[key] = value
    return cls(**values)


# --------------------------------------------------------------------------
# Field helpers
# --------------------------------------------------------------------------


def _reject_unknown(raw: Mapping[str, Any], where: str, allowed: set[str]) -> None:
    unknown = sorted(set(raw) - allowed)
    if unknown:
        prefix = f"{where}: " if where else ""
        raise ConfigError(f"{prefix}unknown key(s): {', '.join(unknown)}")


def _table(raw: Mapping[str, Any], key: str, *, required: bool = False) -> Mapping[str, Any]:
    value = raw.get(key)
    if value is None:
        if required:
            raise ConfigError(f"[{key}] section is required")
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{key}: must be a table")
    return value


def _str(raw: Mapping[str, Any], key: str, where: str, default: str | None = None) -> str:
    value = raw.get(key, default)
    if value is None:
        raise ConfigError(f"{where}.{key}: is required")
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}.{key}: must be a non-empty string")
    return value.strip()


def _int(raw: Mapping[str, Any], key: str, where: str, default: int, low: int, high: int) -> int:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigError(f"{where}.{key}: must be an integer between {low} and {high}")
    return value


def _str_list(raw: Mapping[str, Any], key: str, where: str) -> list[str]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"{where}.{key}: must be a list of non-empty strings")
    return [v.strip() for v in value]


def _time(raw: Mapping[str, Any], key: str, where: str, default: time) -> time:
    value = raw.get(key)
    if value is None:
        return default
    if isinstance(value, time):
        return value.replace(tzinfo=None)
    if isinstance(value, str):
        try:
            return time.fromisoformat(value)
        except ValueError:
            pass
    raise ConfigError(f'{where}.{key}: must be a time such as "07:00"')


def _domain(value: str, where: str) -> str:
    domain = value.lower().rstrip(".")
    if not _DOMAIN_RE.match(domain):
        raise ConfigError(f"{where}: {value!r} is not a valid domain name")
    return domain


def _host(value: str, where: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        host = value.lower().rstrip(".")
        if host != "localhost" and not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", host):
            raise ConfigError(f"{where}: {value!r} is not a valid host name") from None
        return host
    return value


def is_valid_address(value: str) -> bool:
    """True if ``value`` is a plain ``local@domain`` address the mailer will accept."""
    return _EMAIL_RE.match(value) is not None


def _email(value: str, where: str) -> str:
    if not is_valid_address(value):
        raise ConfigError(f"{where}: {value!r} is not a valid email address")
    return value


def _env_name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _ENV_RE.match(value):
        raise ConfigError(f"{where}: must be an environment variable name (A-Z, 0-9, _)")
    return value


def _mailbox(value: str, where: str) -> str:
    if len(value) > 255 or any(ord(c) < 32 or c in '"\\%*' or ord(c) == 127 for c in value):
        raise ConfigError(f"{where}: invalid mailbox name")
    return value
