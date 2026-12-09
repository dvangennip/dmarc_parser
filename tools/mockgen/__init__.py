"""mockgen: synthetic DMARC reports, report emails, noise mail and a hostile corpus.

Everything is deterministic for a given ``random.Random`` seed. See the sub-modules:
``reports`` (ground truth), ``render`` (XML + packaging), ``emails`` (messages), ``hostile``
(attack corpus), ``corpus`` (writing a corpus + manifest) and ``cli``.
"""

from .corpus import ManifestEntry, read_manifest, report_from_dict, report_to_dict, write_corpus
from .emails import NOISE_OUTCOMES, NoiseKind, NoiseMail, noise_email, noise_mail, report_email
from .hostile import HostileCase, HostileEmail, hostile_attachments, hostile_emails
from .render import ENCODINGS, STYLES, attachment_basename, package, roundtrip_safe, to_xml
from .reports import (
    REPORTERS,
    Reporter,
    Scenario,
    ScenarioPlan,
    make_policy_change_pair,
    make_report,
    make_timeline,
)

__all__ = [
    "ENCODINGS",
    "NOISE_OUTCOMES",
    "REPORTERS",
    "STYLES",
    "HostileCase",
    "HostileEmail",
    "ManifestEntry",
    "NoiseKind",
    "NoiseMail",
    "Reporter",
    "Scenario",
    "ScenarioPlan",
    "attachment_basename",
    "hostile_attachments",
    "hostile_emails",
    "make_policy_change_pair",
    "make_report",
    "make_timeline",
    "noise_email",
    "noise_mail",
    "package",
    "read_manifest",
    "report_email",
    "report_from_dict",
    "report_to_dict",
    "roundtrip_safe",
    "to_xml",
    "write_corpus",
]
