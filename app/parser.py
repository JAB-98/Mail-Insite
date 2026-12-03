"""Extract and parse DMARC aggregate reports from emails / attachments.

Handles .zip, .gz and plain .xml payloads (detected by magic bytes, since
reporters label content types inconsistently), DMARC 1.0 reports without a
namespace and DMARC 2.0 (dmarc-2.0 namespace) reports.
"""
from __future__ import annotations

import gzip
import io
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET

from . import config


class ReportParseError(ValueError):
    pass


@dataclass
class ParsedRecord:
    source_ip: str
    count: int
    disposition: str | None
    dkim_aligned: bool
    spf_aligned: bool
    header_from: str | None
    envelope_from: str | None
    envelope_to: str | None
    dkim_results: list[dict] = field(default_factory=list)
    spf_results: list[dict] = field(default_factory=list)
    reasons: list[dict] = field(default_factory=list)

    @property
    def dmarc_pass(self) -> bool:
        return self.dkim_aligned or self.spf_aligned


@dataclass
class ParsedReport:
    org_name: str
    org_email: str | None
    report_id: str
    date_begin: datetime
    date_end: datetime
    policy_domain: str
    adkim: str | None
    aspf: str | None
    p: str | None
    sp: str | None
    pct: int | None
    records: list[ParsedRecord]

    @property
    def message_count(self) -> int:
        return sum(r.count for r in self.records)


# ---------------------------------------------------------------- decompression

def _read_limited(stream, limit: int) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ReportParseError(f"Decompressed report exceeds {limit} bytes")
    return data


MAX_MEMBERS = 50  # files in one zip
MAX_DEPTH = 3     # archives inside archives


class _Budget:
    """Total decompressed bytes allowed for one attachment, shared by everything nested in it."""

    def __init__(self, limit: int):
        self.left = limit

    def take(self, data: bytes) -> bytes:
        self.left -= len(data)
        if self.left < 0:
            raise ReportParseError("Attachment decompresses to more than the allowed size")
        return data


def payload_to_xml_documents(data: bytes, filename: str | None = None, _budget: _Budget | None = None,
                             _depth: int = 0) -> list[bytes]:
    """Return the XML (DMARC) and JSON (TLS-RPT) documents contained in an attachment payload.
    Zip and gzip are unpacked with limits on total size, member count and nesting, so a
    crafted archive (zip bomb) can't exhaust memory."""
    limit = config.MAX_REPORT_BYTES
    budget = _budget or _Budget(limit)
    if data[:4] == b"PK\x03\x04" or data[:2] == b"\x1f\x8b":
        if _depth >= MAX_DEPTH:
            raise ReportParseError("Archives nested too deeply")
    if data[:4] == b"PK\x03\x04":
        docs = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            members = [i for i in zf.infolist() if not i.is_dir()]
            if len(members) > MAX_MEMBERS:
                raise ReportParseError(f"Zip has more than {MAX_MEMBERS} files")
            for info in members:
                if info.file_size > min(limit, budget.left):
                    raise ReportParseError(f"Zip member {info.filename} too large")
                with zf.open(info) as fh:
                    inner = budget.take(_read_limited(fh, min(limit, budget.left)))
                docs.extend(payload_to_xml_documents(inner, info.filename, budget, _depth + 1))
        return docs
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            inner = budget.take(_read_limited(gz, min(limit, budget.left)))
        return payload_to_xml_documents(inner, filename, budget, _depth + 1)
    stripped = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith(b"<") or stripped.startswith(b"{"):
        return [stripped]
    return []


# ---------------------------------------------------------------- XML parsing

def _strip_ns(root: Element) -> None:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]


def _text(el: Element | None, path: str, default: str | None = None) -> str | None:
    if el is None:
        return default
    found = el.find(path)
    if found is None or found.text is None:
        return default
    return found.text.strip()


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None


def _ts(value: str | None) -> datetime:
    n = _int(value)
    if n is None:
        raise ReportParseError(f"Bad timestamp: {value!r}")
    return datetime.fromtimestamp(n, tz=timezone.utc)


def _children_as_dicts(el: Element | None, tag: str) -> list[dict]:
    if el is None:
        return []
    out = []
    for child in el.findall(tag):
        out.append({c.tag: (c.text or "").strip() for c in child})
    return out


def parse_report_xml(xml: bytes) -> ParsedReport:
    try:
        root = SafeET.fromstring(xml)
    except Exception as exc:
        raise ReportParseError(f"Invalid XML: {exc}") from exc
    _strip_ns(root)
    if root.tag != "feedback":
        raise ReportParseError(f"Not a DMARC aggregate report (root <{root.tag}>)")

    meta = root.find("report_metadata")
    pol = root.find("policy_published")
    if meta is None or pol is None:
        raise ReportParseError("Missing report_metadata or policy_published")

    policy_domain = (_text(pol, "domain") or "").lower().rstrip(".")
    from .dmarc_record import is_valid_domain

    if policy_domain and not is_valid_domain(policy_domain):
        raise ReportParseError("The report's policy domain is not a valid domain name")
    if not policy_domain:
        raise ReportParseError("Missing policy_published/domain")

    records: list[ParsedRecord] = []
    for rec in root.findall("record"):
        row = rec.find("row")
        pe = row.find("policy_evaluated") if row is not None else None
        ids = rec.find("identifiers")
        auth = rec.find("auth_results")
        records.append(
            ParsedRecord(
                source_ip=_text(row, "source_ip", "") or "",
                count=_int(_text(row, "count")) or 0,
                disposition=(_text(pe, "disposition") or "").lower() or None,
                dkim_aligned=(_text(pe, "dkim") or "").lower() == "pass",
                spf_aligned=(_text(pe, "spf") or "").lower() == "pass",
                header_from=(_text(ids, "header_from") or "").lower() or None,
                envelope_from=(_text(ids, "envelope_from") or "").lower() or None,
                envelope_to=(_text(ids, "envelope_to") or "").lower() or None,
                dkim_results=_children_as_dicts(auth, "dkim"),
                spf_results=_children_as_dicts(auth, "spf"),
                reasons=_children_as_dicts(pe, "reason"),
            )
        )

    return ParsedReport(
        org_name=_text(meta, "org_name", "unknown") or "unknown",
        org_email=_text(meta, "email"),
        report_id=_text(meta, "report_id", "") or "",
        date_begin=_ts(_text(meta, "date_range/begin")),
        date_end=_ts(_text(meta, "date_range/end")),
        policy_domain=policy_domain,
        adkim=_text(pol, "adkim"),
        aspf=_text(pol, "aspf"),
        p=_text(pol, "p"),
        sp=_text(pol, "sp"),
        pct=_int(_text(pol, "pct")),
        records=records,
    )


# ---------------------------------------------------------------- email handling

def parse_email(raw: bytes) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[return-value]


@dataclass
class Extracted:
    dmarc: list[ParsedReport] = field(default_factory=list)
    tls: list = field(default_factory=list)  # list[ParsedTlsReport]
    errors: list[str] = field(default_factory=list)

    def add_document(self, doc: bytes, label: str) -> None:
        from .tlsrpt_parser import TlsReportParseError, looks_like_tls_report, parse_tls_report

        try:
            if doc.lstrip().startswith(b"{"):
                if looks_like_tls_report(doc):
                    self.tls.append(parse_tls_report(doc))
                else:
                    self.errors.append(f"{label}: JSON document is not a TLS report")
            else:
                self.dmarc.append(parse_report_xml(doc))
        except (ReportParseError, TlsReportParseError) as exc:
            self.errors.append(f"{label}: {exc}")


def reports_from_email(msg: EmailMessage) -> Extracted:
    """Extract DMARC and TLS-RPT reports from every report-looking part of the email."""
    out = Extracted()
    errors = out.errors
    budget = _Budget(config.MAX_REPORT_BYTES)  # one size allowance for the whole email
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        if ctype.startswith("text/") and ctype not in ("text/xml", "text/json") and not filename:
            continue  # message body text
        try:
            payload = part.get_payload(decode=True)
        except Exception:
            continue
        if not payload:
            continue
        try:
            docs = payload_to_xml_documents(payload, filename, budget)
        except (ReportParseError, zipfile.BadZipFile, OSError, EOFError) as exc:
            errors.append(f"{filename or ctype}: {exc}")
            continue
        for doc in docs:
            out.add_document(doc, filename or ctype)
    return out


def reports_from_file(data: bytes, filename: str | None = None) -> Extracted:
    """Accept a raw report file (.xml/.json/.gz/.zip) or a whole .eml message."""
    head = data.lstrip()[:2000].lower()
    looks_like_email = data[:4] != b"PK\x03\x04" and data[:2] != b"\x1f\x8b" and not head.startswith((b"<", b"{")) and (
        b"\ncontent-type:" in b"\n" + head or b"\nfrom:" in b"\n" + head or b"\nreceived:" in b"\n" + head
    )
    if looks_like_email:
        return reports_from_email(parse_email(data))
    out = Extracted()
    try:
        for doc in payload_to_xml_documents(data, filename):
            out.add_document(doc, filename or "upload")
    except (ReportParseError, zipfile.BadZipFile, OSError, EOFError) as exc:
        out.errors.append(str(exc))
    return out
