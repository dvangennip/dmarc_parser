"""Seeded fuzzing: for any input bytes the only outcomes are success or ReportRejected."""

from __future__ import annotations

import random
from collections import Counter
from collections.abc import Callable

import pytest
from parsing_samples import STYLES, gz, style, zipped

from dmarc_parser.config import Limits
from dmarc_parser.models import ParsedAttachment
from dmarc_parser.parsing import RejectCode, ReportRejected, parse_attachment

LIMITS = Limits(max_decompressed_bytes=2 * 1024 * 1024)
SEEDS = [style(name) for name in sorted(STYLES)]
TOKENS = [b"<", b">", b"</", b"/>", b"&", b";", b"&#0;", b"<!DOCTYPE x>", b"<![CDATA[",
          b"]]>", b"\x00", b"\xff\xfe", b"PK\x03\x04", b"\x1f\x8b", b"<record>", b"</record>",
          b"<feedback>", b"xmlns:a='x'", b"<a:b>", b"\r\n", b"9" * 30]  # fmt: skip


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(6)
        pos = rng.randrange(len(buf) + 1)
        if op == 0 and buf:  # flip
            buf[min(pos, len(buf) - 1)] ^= 1 << rng.randrange(8)
        elif op == 1:  # insert random bytes
            buf[pos:pos] = rng.randbytes(rng.randint(1, 16))
        elif op == 2:  # delete a span
            del buf[pos : pos + rng.randint(1, 64)]
        elif op == 3:  # insert a structural token
            buf[pos:pos] = rng.choice(TOKENS)
        elif op == 4:  # truncate
            del buf[pos:]
        else:  # duplicate a span
            start = rng.randrange(len(buf) + 1)
            buf[pos:pos] = buf[start : start + rng.randint(1, 200)]
    return bytes(buf)


def check(data: bytes) -> str:
    try:
        result = parse_attachment(data, filename="f", content_type="x", limits=LIMITS)
    except ReportRejected as exc:
        assert isinstance(exc.code, RejectCode)
        assert exc.message and len(exc.message) < 300
        assert all(" " <= ch <= "~" for ch in exc.message), exc.message
        return exc.code.value
    assert isinstance(result, ParsedAttachment)
    return "ok"


ENCODERS: dict[str, Callable[[bytes], bytes]] = {
    "xml": lambda b: b,
    "gzip": gz,
    "zip": lambda b: zipped(data=b),
}


def test_random_bytes() -> None:
    rng = random.Random(1234)
    outcomes: Counter[str] = Counter()
    prefixes = [b"", b"<", b"\x1f\x8b", b"\x1f\x8b\x08\x00", b"PK\x03\x04", b"PK\x05\x06",
                b"\xef\xbb\xbf<"]  # fmt: skip
    for _ in range(1500):
        data = rng.choice(prefixes) + rng.randbytes(rng.randint(0, 600))
        outcomes[check(data)] += 1
    assert outcomes["ok"] == 0
    assert len(outcomes) >= 3


@pytest.mark.parametrize("encoding", sorted(ENCODERS))
def test_mutated_plaintext_then_encoded(encoding: str) -> None:
    rng = random.Random(f"plain-{encoding}")
    outcomes: Counter[str] = Counter()
    for _ in range(600):
        outcomes[check(ENCODERS[encoding](mutate(rng, rng.choice(SEEDS))))] += 1
    assert outcomes["ok"] > 0 and sum(outcomes.values()) == 600


@pytest.mark.parametrize("encoding", ["gzip", "zip"])
def test_mutated_archives(encoding: str) -> None:
    rng = random.Random(f"archive-{encoding}")
    encoded = [ENCODERS[encoding](s) for s in SEEDS]
    outcomes: Counter[str] = Counter()
    for _ in range(600):
        outcomes[check(mutate(rng, rng.choice(encoded)))] += 1
    assert sum(outcomes.values()) == 600
    assert outcomes[RejectCode.BAD_ARCHIVE.value] > 0
