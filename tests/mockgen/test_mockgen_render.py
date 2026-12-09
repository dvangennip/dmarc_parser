import gzip
import io
import random
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import replace
from datetime import UTC, datetime

import mockgen_refparse
import pytest

from dmarc_parser.models import (
    AggregateReport,
    Alignment,
    Disposition,
    OverrideReason,
    PolicyPublished,
)
from mockgen.render import (
    ENCODINGS,
    STYLES,
    attachment_basename,
    package,
    roundtrip_safe,
    to_xml,
    xml_escape,
)
from mockgen.reports import REPORTERS, Scenario, make_report

BEGIN = datetime(2025, 3, 4, tzinfo=UTC)


def sample(
    scenario: Scenario = Scenario.MIXED, reporter: str = "outlook", seed: int = 1, **kw
) -> AggregateReport:
    return make_report(
        random.Random(seed),
        domain="example.com",
        reporter=reporter,
        begin=BEGIN,
        scenario=scenario,
        **kw,
    )


def local(tag: str) -> str:
    return tag.rpartition("}")[2]


@pytest.mark.parametrize("style", sorted(STYLES))
@pytest.mark.parametrize("pretty", [True, False])
@pytest.mark.parametrize("scenario", list(Scenario))
def test_well_formed_and_roundtrips(style: str, pretty: bool, scenario: Scenario) -> None:
    rep = sample(scenario, reporter=sorted(REPORTERS)[scenario.value.__len__() % len(REPORTERS)])
    data = to_xml(rep, style=style, pretty=pretty)
    root = ET.fromstring(data)
    assert local(root.tag) == "feedback"
    assert (b"\n" in data.strip()) == pretty
    assert mockgen_refparse.parse(data) == rep


def test_expected_values_present() -> None:
    rep = sample(Scenario.ALL_PASS, reporter="google")
    text = to_xml(rep, style="google").decode()
    assert f"<report_id>{rep.report_id}</report_id>" in text
    assert f"<begin>{int(rep.date_begin.timestamp())}</begin>" in text
    assert f"<count>{rep.records[0].count}</count>" in text
    assert f"<source_ip>{rep.records[0].source_ip}</source_ip>" in text
    assert "<p>" + rep.policy.p.value + "</p>" in text


def test_style_specifics() -> None:
    rep = sample()
    g = to_xml(rep, style="google")
    assert g.startswith(b'<?xml version="1.0" encoding="UTF-8" ?>')
    assert b"xmlns" not in g
    m = to_xml(rep, style="microsoft")
    assert (
        b'<feedback xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        in m
    )
    assert b"<version>1.0</version>" in m and b"<envelope_to>" in m
    ns = ET.fromstring(to_xml(rep, style="rfc7489_ns"))
    assert ns.tag == "{http://dmarc.org/dmarc-xml/0.1}feedback"
    bis = ET.fromstring(to_xml(rep, style="dmarcbis"))
    assert bis.tag == "{urn:ietf:params:xml:ns:dmarc-2.0}feedback"
    names = {local(e.tag) for e in bis.iter()}
    assert {"np", "testing", "discovery_method"} <= names and "pct" not in names
    assert not to_xml(rep, style="minimal").startswith(b"<?xml")


def test_dmarcbis_roundtrip_needs_default_pct() -> None:
    rep = sample()
    odd = replace(rep, policy=replace(rep.policy, pct=50))
    assert roundtrip_safe(rep, "dmarcbis") and not roundtrip_safe(odd, "dmarcbis")
    assert roundtrip_safe(odd, "google")
    assert mockgen_refparse.parse(to_xml(odd, style="google")) == odd
    assert mockgen_refparse.parse(to_xml(odd, style="minimal")) == odd


def test_minimal_omits_defaults() -> None:
    rep = sample(Scenario.ALL_PASS, reporter="google")
    rep = replace(
        rep,
        org_email=None,
        policy=PolicyPublished("example.com", Disposition.NONE),
        records=tuple(
            replace(r, envelope_to=None, envelope_from=None, reasons=(), dkim_auth=(), spf_auth=())
            for r in rep.records
        ),
    )
    text = to_xml(rep, style="minimal").decode()
    for tag in (
        "<sp>",
        "<pct>",
        "<adkim>",
        "<aspf>",
        "<email>",
        "<envelope_to>",
        "<envelope_from>",
        "<reason>",
        "<auth_results>",
        "<selector>",
    ):
        assert tag not in text, tag
    assert mockgen_refparse.parse(text.encode()) == rep
    # non-default values survive in minimal
    strict = replace(rep, policy=replace(rep.policy, adkim=Alignment.STRICT, sp=Disposition.REJECT))
    out = to_xml(strict, style="minimal").decode()
    assert "<adkim>s</adkim>" in out and "<sp>reject</sp>" in out and "<aspf>" not in out


def test_escaping() -> None:
    rep = sample(Scenario.ALL_PASS)
    nasty = replace(
        rep,
        org_name="A&B <c> \"d\" 'e' ]]>",
        errors=("x < y & z",),
        records=(replace(rep.records[0], reasons=(OverrideReason("other", "<b>&amp;</b>"),)),),
    )
    for style in STYLES:
        data = to_xml(nasty, style=style)
        assert b"<c>" not in data
        assert mockgen_refparse.parse(data) == nasty
    assert xml_escape("a&b<c>") == "a&amp;b&lt;c&gt;"


@pytest.mark.parametrize("bad", ["a\x00b", "a\x01b", "a￾b", "x\x1fy"])
def test_illegal_xml_characters_rejected(bad: str) -> None:
    with pytest.raises(ValueError, match="illegal"):
        to_xml(replace(sample(), org_name=bad))


def test_unknown_style() -> None:
    with pytest.raises(ValueError, match="unknown style"):
        to_xml(sample(), style="nope")


def test_unicode_text() -> None:
    rep = replace(sample(), org_name="Müller — 日本語 ✓")
    assert mockgen_refparse.parse(to_xml(rep, style="google")) == rep


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_package_roundtrip(encoding: str) -> None:
    rep = sample(reporter="yahoo")
    xml = to_xml(rep, style="google")
    inner = attachment_basename(rep, receiver="yahoo.com", with_id=True)
    data, filename, ctype = package(xml, encoding=encoding, inner_name=inner)
    assert (data, filename, ctype) == package(
        xml, encoding=encoding, inner_name=inner
    )  # deterministic
    span = f"{int(rep.date_begin.timestamp())}!{int(rep.date_end.timestamp())}"
    base = f"yahoo.com!example.com!{span}!{rep.report_id}"
    assert inner == base + ".xml"
    if encoding == "xml":
        assert data == xml and filename == base + ".xml" and ctype == "text/xml"
    elif encoding == "gzip":
        assert (
            gzip.decompress(data) == xml
            and filename == base + ".xml.gz"
            and ctype == "application/gzip"
        )
    else:
        zf = zipfile.ZipFile(io.BytesIO(data))
        assert zf.namelist() == [inner] and zf.read(inner) == xml
        assert zf.infolist()[0].compress_type == zipfile.ZIP_DEFLATED
        assert filename == base + ".zip" and ctype == "application/zip"


def test_package_content_type_override_and_bad_encoding() -> None:
    _, _, ctype = package(
        b"<a/>", encoding="gzip", inner_name="x.xml", content_type="application/x-gzip"
    )
    assert ctype == "application/x-gzip"
    with pytest.raises(ValueError, match="encoding"):
        package(b"<a/>", encoding="rar", inner_name="x.xml")  # type: ignore[arg-type]


def test_attachment_basename_without_id() -> None:
    rep = sample()
    assert attachment_basename(rep, receiver="google.com").count("!") == 3
