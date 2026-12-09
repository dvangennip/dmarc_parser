import copy
import tomllib
from datetime import time
from pathlib import Path

import pytest

from dmarc_parser.config import ConfigError, get_secret, load_config, parse_config

EXAMPLE = Path(__file__).parents[2] / "config.example.toml"


def base() -> dict:
    return copy.deepcopy(tomllib.loads(EXAMPLE.read_text()))


def test_example_config_is_valid():
    cfg = parse_config(base())
    assert cfg.domains == ("example.com",)
    assert cfg.accounts[0].mode == "dedicated"
    assert cfg.accounts[0].security == "ssl"
    assert cfg.accounts[0].port == 993
    assert cfg.digest.daily_time == time(7, 0)
    assert cfg.digest.weekly_day == 0
    assert cfg.raw_retention_days == 90
    assert cfg.db_path == Path("/data/dmarc.sqlite")


def test_load_from_inline_env_and_file(tmp_path):
    text = EXAMPLE.read_text()
    assert load_config({"DMARC_CONFIG_TOML": text}).domains == ("example.com",)
    path = tmp_path / "c.toml"
    path.write_text(text)
    assert load_config({"DMARC_CONFIG": str(path)}).domains == ("example.com",)
    with pytest.raises(ConfigError, match="cannot read"):
        load_config({"DMARC_CONFIG": str(tmp_path / "missing.toml")})
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config({"DMARC_CONFIG_TOML": "domains = ["})


def test_monitors_subdomains_but_not_lookalikes():
    cfg = parse_config(base())
    assert cfg.monitors("example.com")
    assert cfg.monitors("Mail.Example.com.")
    assert not cfg.monitors("badexample.com")
    assert not cfg.monitors("example.com.evil.net")


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda c: c.update(domains=[]), "at least one monitored domain"),
        (lambda c: c.update(domains=["not a domain"]), "not a valid domain"),
        (lambda c: c.update(accounts=[]), "at least one"),
        (lambda c: c.update(surprise=1), "unknown key"),
        (lambda c: c["accounts"][0].update(password="hunter2"), "unknown key"),
        (lambda c: c["accounts"][0].update(mode="rw"), "mode"),
        (lambda c: c["accounts"][0].update(password_env="lower"), "environment variable"),
        (lambda c: c["accounts"][0].update(processed_folder="INBOX"), "must differ"),
        (lambda c: c["accounts"][0].update(folder='IN"BOX'), "invalid mailbox"),
        (lambda c: c["accounts"][0].update(security="none"), "unencrypted"),
        (lambda c: c["accounts"].append(dict(c["accounts"][0])), "unique"),
        (lambda c: c["smtp"].update(security="none"), "unencrypted"),
        (lambda c: c["smtp"].pop("password_env"), "set together"),
        (lambda c: c["smtp"].update(from_addr="a@b.c\r\nBcc: x@y.z"), "valid email"),
        (lambda c: c["digest"].update(recipients=[]), "at least one recipient"),
        (lambda c: c["digest"].update(recipients=["nope"]), "valid email"),
        (lambda c: c["digest"].update(recipients=["ops@my_host.example"]), "valid email"),
        (lambda c: c["smtp"].update(from_addr="a:b@example.com"), "valid email"),
        (lambda c: c["digest"].update(daily_time="25:00"), "must be a time"),
        (lambda c: c["digest"].update(weekly_day="someday"), "weekly_day"),
        (lambda c: c["digest"].update(subject_prefix="x\ny"), "printable"),
        (lambda c: c["general"].update(timezone="Mars/Olympus"), "unknown timezone"),
        (lambda c: c["general"].update(poll_interval_minutes=0), "between"),
        (lambda c: c["senders"].append({"name": "empty"}), "at least one matching"),
        (lambda c: c["senders"].append({"name": "x", "ip_ranges": ["1.2.3"]}), "IP network"),
        (lambda c: c.update(limits={"max_records": -1}), "positive integer"),
        (lambda c: c.update(limits={"nope": 1}), "unknown key"),
        (lambda c: c.update(thresholds={"fail_rate_spike_points": "x"}), "positive number"),
        (lambda c: c.update(api={"port": 70000}), "between"),
    ],
)
def test_invalid_config_is_rejected(mutate, match):
    raw = base()
    mutate(raw)
    with pytest.raises(ConfigError, match=match):
        parse_config(raw)


def test_insecure_mail_needs_explicit_opt_in():
    raw = base()
    raw["general"]["allow_insecure_mail"] = True
    raw["accounts"][0]["security"] = "none"
    raw["accounts"][0].pop("port")
    raw["smtp"]["security"] = "none"
    cfg = parse_config(raw)
    assert cfg.accounts[0].security == "none"
    assert cfg.accounts[0].port == 143


def test_overrides_are_applied():
    raw = base()
    raw["limits"] = {"max_records": 10}
    raw["thresholds"] = {"fail_rate_spike_points": 20}
    raw["digest"]["weekly_day"] = "Friday"
    cfg = parse_config(raw)
    assert cfg.limits.max_records == 10
    assert cfg.thresholds.fail_rate_spike_points == 20.0
    assert cfg.digest.weekly_day == 4


def test_get_secret():
    assert get_secret("A", {"A": "s"}) == "s"
    assert get_secret("A", {"A": ""}) is None
    assert get_secret("A", {}) is None
    assert get_secret(None, {}) is None


@pytest.mark.parametrize(
    "address",
    ["ops@my_host.example", "a b@example.com", "a@b@example.com", "a:b@example.com", "x@[1.2.3.4]"],
)
def test_config_and_mailer_agree_on_addresses(address):
    # Whatever the config check lets through, the mailer must be able to send to.
    from dmarc_parser.config import is_valid_address
    from dmarc_parser.mail import Mailer, MailError

    raw = base()
    raw["digest"]["recipients"] = [address]
    assert not is_valid_address(address)
    with pytest.raises(ConfigError, match="valid email"):
        parse_config(raw)
    raw["digest"]["recipients"] = ["ok@example.com"]
    with pytest.raises(MailError, match="invalid recipient"):
        Mailer(parse_config(raw).smtp, None).build_message("s", "b", [address])


def test_healthcheck_passes_when_status_api_is_disabled(monkeypatch):
    from dmarc_parser.__main__ import cmd_healthcheck

    raw = base()
    raw["api"] = {"enabled": False}
    monkeypatch.setattr("dmarc_parser.__main__.load_config", lambda: parse_config(raw))
    assert cmd_healthcheck(None) == 0

    # Enabled but nothing listening: still a failure.
    raw["api"] = {"enabled": True, "port": 1}
    monkeypatch.delenv("DMARC_HEALTHCHECK_PORT", raising=False)
    assert cmd_healthcheck(None) == 1
