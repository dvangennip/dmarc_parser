"""Sample reports and archive builders for the parsing tests."""

from __future__ import annotations

import gzip
import io
import struct
import zipfile
from datetime import UTC, datetime, timedelta

_DAY = 86400
BEGIN = (int((datetime.now(UTC) - timedelta(days=3)).timestamp()) // _DAY) * _DAY
END = BEGIN + _DAY - 1

GOOGLE = """<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <version>1.0</version>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <extra_contact_info>https://support.google.com/a/answer/2466580</extra_contact_info>
    <report_id>12345678901234567890</report_id>
    <date_range>
      <begin>{begin}</begin>
      <end>{end}</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>none</p>
    <sp>none</sp>
    <pct>100</pct>
    <np>none</np>
  </policy_published>
  <record>
    <row>
      <source_ip>209.85.220.41</source_ip>
      <count>12</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain>
        <result>pass</result>
        <selector>google</selector>
      </dkim>
      <spf>
        <domain>example.com</domain>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>2001:0db8:0000:0000:0000:0000:0000:0001</source_ip>
      <count>3</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <spf>
        <domain>spoofer.example.net</domain>
        <result>softfail</result>
      </spf>
    </auth_results>
  </record>
</feedback>
"""

MICROSOFT = """<?xml version="1.0"?>
<feedback xmlns:xs="http://www.w3.org/2001/XMLSchema"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <version>1.0</version>
  <report_metadata>
    <org_name>Enterprise Outlook</org_name>
    <email>dmarcreport@microsoft.com</email>
    <report_id>a1b2c3d4e5f60718293a4b5c6d7e8f90</report_id>
    <date_range>
      <begin>{begin}</begin>
      <end>{end}</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>Example.COM</domain>
    <adkim>s</adkim>
    <aspf>r</aspf>
    <p>quarantine</p>
    <sp>reject</sp>
    <pct>50</pct>
    <fo>1</fo>
  </policy_published>
  <record>
    <row>
      <source_ip>40.107.22.95</source_ip>
      <count>1</count>
      <policy_evaluated>
        <disposition>quarantine</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
        <reason>
          <type>local_policy</type>
          <comment>arc=pass</comment>
        </reason>
      </policy_evaluated>
    </row>
    <identifiers>
      <envelope_to>contoso.com</envelope_to>
      <envelope_from>bounces.example.com</envelope_from>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain>
        <selector>selector1</selector>
        <result>fail</result>
      </dkim>
      <dkim>
        <domain>example.onmicrosoft.com</domain>
        <selector>selector2</selector>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>bounces.example.com</domain>
        <scope>mfrom</scope>
        <result>fail</result>
      </spf>
    </auth_results>
  </record>
</feedback>
"""

DMARC_ORG_NS = """<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="http://dmarc.org/dmarc-xml/0.1">
  <report_metadata>
    <org_name>Yahoo</org_name>
    <email>dmarchelp@yahooinc.com</email>
    <report_id>1700000000.123456</report_id>
    <date_range><begin>{begin}</begin><end>{end}</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com.</domain>
    <adkim>r</adkim><aspf>r</aspf><p>reject</p><pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>198.51.100.7</source_ip>
      <count>40</count>
      <policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><result>permerror</result></dkim>
      <spf><domain>example.com</domain><result>fail</result></spf>
    </auth_results>
  </record>
</feedback>
"""

DMARCBIS = """<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
  <version>1.0</version>
  <report_metadata>
    <org_name>Example Receiver</org_name>
    <email>dmarc@receiver.example</email>
    <report_id>bis-2026-0001</report_id>
    <date_range><begin>{begin}</begin><end>{end}</end></date_range>
    <generator>receiver-mta 4.2</generator>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <p>Quarantine</p>
    <sp>NONE</sp>
    <np>reject</np>
    <testing>n</testing>
    <discovery_method>treewalk</discovery_method>
  </policy_published>
  <record>
    <row>
      <source_ip>203.0.113.9</source_ip>
      <count>7</count>
      <policy_evaluated>
        <disposition>NONE</disposition>
        <dkim>PASS</dkim>
        <spf>Fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <envelope_from>mail.example.com</envelope_from>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain>
        <selector>s2026</selector>
        <result>Pass</result>
        <human_result>good signature</human_result>
      </dkim>
      <spf>
        <domain>mail.example.com</domain>
        <scope>HELO</scope>
        <result>none</result>
        <human_result>no record</human_result>
      </spf>
    </auth_results>
  </record>
</feedback>
"""

STYLES = {"google": GOOGLE, "microsoft": MICROSOFT, "dmarc_org_ns": DMARC_ORG_NS, "bis": DMARCBIS}


def style(name: str, begin: int = BEGIN, end: int = END) -> bytes:
    return STYLES[name].format(begin=begin, end=end).encode()


# --------------------------------------------------------------------------
# Configurable report builder
# --------------------------------------------------------------------------


def record(
    *,
    ip: str = "192.0.2.1",
    count: str = "5",
    disposition: str = "none",
    dkim: str = "pass",
    spf: str = "pass",
    header_from: str = "example.com",
    identifiers_extra: str = "",
    evaluated_extra: str = "",
    auth: str | None = (
        "<auth_results><dkim><domain>example.com</domain><result>pass</result></dkim>"
        "<spf><domain>example.com</domain><result>pass</result></spf></auth_results>"
    ),
) -> str:
    return (
        f"<record><row><source_ip>{ip}</source_ip><count>{count}</count>"
        f"<policy_evaluated><disposition>{disposition}</disposition><dkim>{dkim}</dkim>"
        f"<spf>{spf}</spf>{evaluated_extra}</policy_evaluated></row>"
        f"<identifiers>{identifiers_extra}<header_from>{header_from}</header_from></identifiers>"
        f"{auth or ''}</record>"
    )


def report(
    *,
    records: list[str] | None = None,
    org_name: str = "Reporter Inc",
    report_id: str = "rid-1",
    begin: str | int = BEGIN,
    end: str | int = END,
    policy: str = "<domain>example.com</domain><p>none</p>",
    metadata_extra: str = "",
    root: str = "feedback",
    prolog: str = '<?xml version="1.0"?>',
) -> bytes:
    recs = "".join(records if records is not None else [record()])
    return (
        f"{prolog}<{root}><report_metadata><org_name>{org_name}</org_name>"
        f"<report_id>{report_id}</report_id>"
        f"<date_range><begin>{begin}</begin><end>{end}</end></date_range>{metadata_extra}"
        f"</report_metadata><policy_published>{policy}</policy_published>{recs}</{root}>"
    ).encode()


# --------------------------------------------------------------------------
# Archive builders
# --------------------------------------------------------------------------


def gz(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


def zipped(
    members: list[tuple[str, bytes]] | None = None,
    *,
    data: bytes = b"",
    method: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=method) as zf:
        for name, content in members if members is not None else [("report.xml", data)]:
            if name.endswith("/"):
                zf.writestr(zipfile.ZipInfo(name), b"")
            else:
                zf.writestr(name, content)
    return buf.getvalue()


def zero_stream_gzip(total: int, chunk: int = 1 << 20) -> bytes:
    """A gzip stream of ``total`` zero bytes, built without allocating ``total``."""
    import zlib

    c = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = bytes(chunk)
    parts = []
    for _ in range(total // chunk):
        parts.append(c.compress(block))
    parts.append(c.flush())
    return b"".join(parts)


def zero_stream_zip(total: int, chunk: int = 1 << 20) -> bytes:
    """A zip with one deflated member of ``total`` zero bytes (zip64 if needed)."""
    buf = io.BytesIO()
    with (
        zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf,
        zf.open("bomb.xml", "w", force_zip64=total >= 0xFFFFFFFF) as fh,
    ):
        block = bytes(chunk)
        for _ in range(total // chunk):
            fh.write(block)
    return buf.getvalue()


def central_dir_offset(data: bytes) -> int:
    return data.rfind(b"PK\x01\x02")


def patch_zip(data: bytes, **fields: int) -> bytes:
    """Patch fields of the (last) central directory header and its local header.

    Supported: flag_bits, compress_type, compress_size, file_size.
    """
    out = bytearray(data)
    cd = central_dir_offset(data)
    (local,) = struct.unpack_from("<I", out, cd + 42)
    layout = {"flag_bits": (8, 6, "<H"), "compress_type": (10, 8, "<H"),
              "compress_size": (20, 18, "<I"), "file_size": (24, 22, "<I")}  # fmt: skip
    for name, value in fields.items():
        cd_off, local_off, fmt = layout[name]
        struct.pack_into(fmt, out, cd + cd_off, value)
        struct.pack_into(fmt, out, local + local_off, value)
    return bytes(out)
