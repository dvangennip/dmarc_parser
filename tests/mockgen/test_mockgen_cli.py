import email
import email.policy
import gzip
import imaplib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import ClassVar

import mockgen_refparse
import pytest

from mockgen import cli
from mockgen.corpus import ManifestEntry, read_manifest, report_from_dict, write_corpus
from mockgen.emails import NoiseKind

ROOT = Path(__file__).resolve().parents[2]
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "tools"), str(ROOT / "src")])}


def attachment_xml(raw: bytes) -> bytes:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    atts = [msg] if not msg.is_multipart() else list(msg.iter_attachments())
    assert len(atts) == 1
    data = atts[0].get_payload(decode=True)
    if zipfile.is_zipfile(io.BytesIO(data)):
        z = zipfile.ZipFile(io.BytesIO(data))
        assert len(z.namelist()) == 1
        return z.read(z.namelist()[0])
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    return data


def test_generate_manifest_matches_files(tmp_path: Path) -> None:
    entries = write_corpus(tmp_path, seed=7, reports=30, noise=25, foreign=3, hostile=False)
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert manifest["seed"] == 7 and len(manifest["entries"]) == len(entries) == 58
    emls = sorted(p.name for p in tmp_path.glob("*.eml"))
    assert emls == sorted(e.file for e in entries) and len(emls) == 58
    assert [e.kind for e in entries].count("report") == 33
    assert {e.kind for e in entries} == {"report", "noise"}

    stored = [e for e in entries if e.kind == "report" and e.expected == "stored"]
    assert len(stored) == 30
    assert [e.expected for e in entries if e.kind == "report"].count("foreign_domain") == 3
    ids = {(e.ground_truth["org_name"], e.ground_truth["report_id"]) for e in stored}
    assert len(ids) == 30  # distinct reports
    assert len({e.ground_truth["policy"]["domain"] for e in stored}) == 2
    assert len({e.ground_truth["org_name"] for e in stored}) >= 4

    for e in entries:
        raw = (tmp_path / e.file).read_bytes()
        assert re.fullmatch(r"\d{4}-(report|noise)-.+\.eml", e.file)
        if e.kind == "report":
            truth = report_from_dict(e.ground_truth)
            assert e.report() == truth
            assert mockgen_refparse.parse(attachment_xml(raw)) == truth  # file <-> ground truth
            assert re.search(rb"Report [Dd]omain: " + truth.policy.domain.encode(), raw)
        else:
            assert NoiseKind(e.name)
            assert e.expected in e.acceptable and e.ground_truth is None
    assert {e.name for e in entries if e.kind == "noise"} == {k.value for k in NoiseKind}
    assert read_manifest(tmp_path) == entries == read_manifest(tmp_path / "manifest.json")


def test_generate_is_deterministic(tmp_path: Path) -> None:
    write_corpus(tmp_path / "a", seed=3, reports=12, noise=10)
    write_corpus(tmp_path / "b", seed=3, reports=12, noise=10)
    write_corpus(tmp_path / "c", seed=4, reports=12, noise=10)
    names = sorted(p.name for p in (tmp_path / "a").iterdir())
    assert names == sorted(p.name for p in (tmp_path / "b").iterdir())
    for n in names:
        assert (tmp_path / "a" / n).read_bytes() == (tmp_path / "b" / n).read_bytes()
    assert (tmp_path / "a" / "manifest.json").read_bytes() != (
        tmp_path / "c" / "manifest.json"
    ).read_bytes()


def test_many_reports_extend_the_timeline(tmp_path: Path) -> None:
    entries = write_corpus(tmp_path, reports=50, noise=0, days=1)
    assert len(entries) == 50 and len({e.name for e in entries}) == 50


def test_hostile_corpus_written(tmp_path: Path) -> None:
    entries = write_corpus(tmp_path, reports=2, noise=0, hostile=True)
    hostile = [e for e in entries if e.kind == "hostile"]
    assert len(hostile) > 130
    big = [e for e in hostile if e.large]
    assert len(big) == 1 and big[0].skipped and big[0].file == ""
    assert sum(1 for p in tmp_path.glob("*hostile*.eml")) == len(hostile) - 1
    for e in hostile:
        assert e.expected in e.acceptable and e.note
        if not e.skipped:
            assert (tmp_path / e.file).is_file()
    bomb = next(e for e in hostile if e.name == "attach_zip_bomb_1gb")
    assert bomb.expected == "rejected" and "decompressed_too_large" in bomb.reject_codes


def test_manifest_entry_roundtrip() -> None:
    e = ManifestEntry(
        file="f.eml", kind="noise", name="html", expected="not_dmarc", acceptable=["not_dmarc"]
    )
    assert ManifestEntry(**json.loads(json.dumps(asdict(e)))) == e


def test_cli_generate_main(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        [
            "generate",
            "--out",
            str(tmp_path / "o"),
            "--seed",
            "2",
            "--domains",
            "a.com, b.org,c.net",
            "--reports",
            "9",
            "--noise",
            "4",
            "--days",
            "2",
        ]
    )
    assert rc == 0
    assert "9 report" in capsys.readouterr().out
    entries = read_manifest(tmp_path / "o")
    assert {e.ground_truth["policy"]["domain"] for e in entries if e.kind == "report"} <= {
        "a.com",
        "b.org",
        "c.net",
    }


@pytest.mark.parametrize(
    ("argv", "cwd"),
    [
        ([sys.executable, "-m", "mockgen"], ROOT / "tools"),
        ([sys.executable, "tools/mockgen"], ROOT),
    ],
)
def test_cli_invocations(argv: list[str], cwd: Path, tmp_path: Path) -> None:
    env = dict(ENV)
    if argv[1] != "-m":
        env.pop(
            "PYTHONPATH"
        )  # the script path must bootstrap by itself (dmarc_parser is installed)
    out = tmp_path / "out"
    r = subprocess.run(
        [*argv, "generate", "--out", str(out), "--reports", "3", "--noise", "2"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    assert "3 report" in r.stdout and len(list(out.glob("*.eml"))) == 5
    r = subprocess.run(
        [*argv, "--help"], cwd=cwd, env=env, capture_output=True, text=True, timeout=60
    )
    assert r.returncode == 0 and "deliver" in r.stdout


class FakeImap:
    instances: ClassVar[list[FakeImap]] = []

    def __init__(self, host: str, port: int, **kw: object) -> None:
        self.host, self.port, self.kw = host, port, kw
        self.log: list[tuple] = []
        FakeImap.instances.append(self)

    def starttls(self, ssl_context: object = None) -> None:
        self.log.append(("starttls",))

    def login(self, user: str, password: str) -> tuple[str, list]:
        self.log.append(("login", user, password))
        return "OK", []

    def create(self, name: str) -> tuple[str, list]:
        self.log.append(("create", name))
        return "NO", [b"exists"]

    def append(self, mailbox: str, flags: str, when: str, data: bytes) -> tuple[str, list]:
        self.log.append(("append", mailbox, flags, when, data))
        return "OK", []

    def logout(self) -> tuple[str, list]:
        self.log.append(("logout",))
        return "BYE", []


@pytest.mark.parametrize(
    ("security", "cls", "port"),
    [("ssl", "IMAP4_SSL", 993), ("starttls", "IMAP4", 143), ("none", "IMAP4", 143)],
)
def test_deliver_appends_every_eml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, security: str, cls: str, port: int
) -> None:
    write_corpus(tmp_path / "c", reports=3, noise=3)
    FakeImap.instances.clear()
    monkeypatch.setattr(imaplib, cls, FakeImap)
    monkeypatch.setenv("MOCK_PW", "s3cret")
    rc = cli.main(
        [
            "deliver",
            str(tmp_path / "c"),
            "--imap-host",
            "mail.test",
            "--user",
            "u",
            "--password-env",
            "MOCK_PW",
            "--security",
            security,
            "--folder",
            "Dev Inbox",
            "--insecure",
        ]
    )
    assert rc == 0
    (conn,) = FakeImap.instances
    assert (conn.host, conn.port) == ("mail.test", port)
    ops = [x[0] for x in conn.log]
    assert (
        ops.count("append") == 6
        and ops[-1] == "logout"
        and ("starttls" in ops) == (security == "starttls")
    )
    assert ("login", "u", "s3cret") in conn.log and ("create", '"Dev Inbox"') in conn.log
    sent = sorted(x[4] for x in conn.log if x[0] == "append")
    assert sent == sorted(p.read_bytes() for p in (tmp_path / "c").glob("*.eml"))
    assert all(
        x[1] == '"Dev Inbox"' and re.fullmatch(r'"\d\d-\w{3}-\d{4} .*"', x[3])
        for x in conn.log
        if x[0] == "append"
    )


def test_deliver_requires_password_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOPE_PW", raising=False)
    with pytest.raises(SystemExit):
        cli.main(
            [
                "deliver",
                str(tmp_path),
                "--imap-host",
                "h",
                "--user",
                "u",
                "--password-env",
                "NOPE_PW",
            ]
        )
