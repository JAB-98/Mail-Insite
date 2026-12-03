"""Parse SMTP TLS reports (RFC 8460 JSON)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone


class TlsReportParseError(ValueError):
    pass


@dataclass
class ParsedTlsFailure:
    result_type: str
    sending_mta_ip: str | None
    receiving_mx_hostname: str | None
    receiving_mx_helo: str | None
    receiving_ip: str | None
    failed_session_count: int
    additional_information: str | None
    failure_reason_code: str | None


@dataclass
class ParsedTlsPolicy:
    policy_domain: str
    policy_type: str
    policy_strings: list[str]
    mx_hosts: list[str]
    success_count: int
    failure_count: int
    failures: list[ParsedTlsFailure] = field(default_factory=list)


@dataclass
class ParsedTlsReport:
    org_name: str
    report_id: str
    contact_info: str | None
    date_begin: datetime
    date_end: datetime
    policies: list[ParsedTlsPolicy]


def _dt(value) -> datetime:
    if not isinstance(value, str):
        raise TlsReportParseError(f"Bad date-time: {value!r}")
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise TlsReportParseError(f"Bad date-time: {value!r}") from exc
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _str(v) -> str | None:
    return None if v is None else str(v)[:2000]


def looks_like_tls_report(doc: bytes) -> bool:
    head = doc.lstrip()[:4096]
    return head.startswith(b"{") and b"policies" in doc[:200000]


def parse_tls_report(doc: bytes) -> ParsedTlsReport:
    try:
        data = json.loads(doc)
    except (ValueError, UnicodeDecodeError) as exc:
        raise TlsReportParseError(f"Invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or "policies" not in data:
        raise TlsReportParseError("Not a TLS-RPT report (no 'policies')")
    dr = data.get("date-range") or {}
    policies = []
    for p in data.get("policies") or []:
        pol = p.get("policy") or {}
        summ = p.get("summary") or {}
        domain = str(pol.get("policy-domain") or "").lower().rstrip(".")
        if not domain:
            raise TlsReportParseError("Policy without policy-domain")
        from .dmarc_record import is_valid_domain

        if not is_valid_domain(domain):
            raise TlsReportParseError("The report's policy domain is not a valid domain name")
        policies.append(
            ParsedTlsPolicy(
                policy_domain=domain,
                policy_type=str(pol.get("policy-type") or "no-policy-found"),
                policy_strings=[str(x) for x in pol.get("policy-string") or []],
                mx_hosts=[str(x) for x in pol.get("mx-host") or []],
                success_count=_int(summ.get("total-successful-session-count")),
                failure_count=_int(summ.get("total-failure-session-count")),
                failures=[
                    ParsedTlsFailure(
                        result_type=str(f.get("result-type") or "unknown"),
                        sending_mta_ip=_str(f.get("sending-mta-ip")),
                        receiving_mx_hostname=_str(f.get("receiving-mx-hostname")),
                        receiving_mx_helo=_str(f.get("receiving-mx-helo")),
                        receiving_ip=_str(f.get("receiving-ip")),
                        failed_session_count=_int(f.get("failed-session-count")),
                        additional_information=_str(f.get("additional-information")),
                        failure_reason_code=_str(f.get("failure-reason-code")),
                    )
                    for f in p.get("failure-details") or []
                ],
            )
        )
    return ParsedTlsReport(
        org_name=str(data.get("organization-name") or "unknown"),
        report_id=str(data.get("report-id") or ""),
        contact_info=_str(data.get("contact-info")),
        date_begin=_dt(dr.get("start-datetime")),
        date_end=_dt(dr.get("end-datetime")),
        policies=policies,
    )
