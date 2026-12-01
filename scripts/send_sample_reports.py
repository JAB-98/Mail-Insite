"""Generate realistic sample DMARC aggregate reports and send them to the SMTP receiver.

    python scripts/send_sample_reports.py --host localhost --port 2525 --days 30

Useful for trying the dashboard before real reports arrive. Uses only the stdlib.
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import random
import smtplib
import ssl
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

DOMAINS = ["example.com", "example.net", "shop.example.org"]
REPORTERS = [("google.com", "noreply-dmarc-support@google.com", "zip"),
             ("Outlook.com", "dmarcreport@microsoft.com", "gz"),
             ("Yahoo", "dmarchelp@yahooinc.com", "xml")]
GOOD_IPS = ["209.85.220.41", "209.85.220.69", "40.107.22.51", "198.51.100.10"]
BAD_IPS = ["203.0.113.66", "192.0.2.200", "185.220.101.4"]


def build_xml(domain, org, email, rid, begin, end, rng: random.Random) -> str:
    rows = []
    for ip in GOOD_IPS:
        n = rng.randint(20, 400)
        rows.append((ip, n, "pass", "pass", "none"))
    if rng.random() < 0.8:  # forwarded mail: DKIM ok, SPF broken
        rows.append(("66.102.0.5", rng.randint(1, 30), "pass", "fail", "none"))
    for ip in rng.sample(BAD_IPS, rng.randint(0, 2)):
        rows.append((ip, rng.randint(1, 40), "fail", "fail", rng.choice(["none", "quarantine", "reject"])))
    recs = "".join(
        f"""
  <record>
    <row><source_ip>{ip}</source_ip><count>{n}</count>
      <policy_evaluated><disposition>{disp}</disposition><dkim>{dk}</dkim><spf>{sp}</spf></policy_evaluated></row>
    <identifiers><header_from>{domain}</header_from><envelope_from>{domain if sp == 'pass' else 'bounce.other.example'}</envelope_from></identifiers>
    <auth_results>
      <dkim><domain>{domain if dk == 'pass' else 'spoof.example'}</domain><selector>s1</selector><result>{dk}</result></dkim>
      <spf><domain>{domain if sp == 'pass' else 'bounce.other.example'}</domain><result>{sp if sp == 'pass' else 'softfail'}</result></spf>
    </auth_results>
  </record>"""
        for ip, n, dk, sp, disp in rows
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>{org}</org_name><email>{email}</email><report_id>{rid}</report_id>
    <date_range><begin>{int(begin.timestamp())}</begin><end>{int(end.timestamp())}</end></date_range>
  </report_metadata>
  <policy_published><domain>{domain}</domain><adkim>r</adkim><aspf>r</aspf><p>{'reject' if domain == 'example.com' else 'none'}</p><sp>none</sp><pct>100</pct></policy_published>{recs}
</feedback>
"""


def make_message(domain, org, email, kind, xml: str, rid: str, begin, end, to: str) -> EmailMessage:
    base = f"{org}!{domain}!{int(begin.timestamp())}!{int(end.timestamp())}"
    msg = EmailMessage()
    msg["From"] = email
    msg["To"] = to
    msg["Subject"] = f"Report Domain: {domain} Submitter: {org} Report-ID: {rid}"
    msg.set_content("This is an aggregate DMARC report.")
    data = xml.encode()
    if kind == "zip":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(base + ".xml", data)
        msg.add_attachment(buf.getvalue(), maintype="application", subtype="zip", filename=base + ".zip")
    elif kind == "gz":
        msg.add_attachment(gzip.compress(data), maintype="application", subtype="gzip", filename=base + ".xml.gz")
    else:
        msg.add_attachment(data, maintype="text", subtype="xml", filename=base + ".xml")
    return msg


TLS_REPORTERS = [("Google Inc.", "smtp-tls-reporting@google.com"), ("Microsoft Corporation", "tlsrpt-noreply@microsoft.com")]


def build_tls_json(domain, org, contact, rid, begin, end, rng: random.Random) -> dict:
    ok = rng.randint(200, 3000)
    failures = []
    if rng.random() < 0.35:
        failures.append({"result-type": rng.choice(["certificate-expired", "starttls-not-supported", "certificate-host-mismatch"]),
                         "sending-mta-ip": rng.choice(["209.85.220.41", "40.107.22.51"]),
                         "receiving-mx-hostname": f"mx2.{domain}", "receiving-ip": "198.51.100.25",
                         "failed-session-count": rng.randint(1, 60)})
    if rng.random() < 0.1:
        failures.append({"result-type": "sts-policy-fetch-error", "sending-mta-ip": "209.85.220.69",
                         "receiving-mx-hostname": f"mx1.{domain}", "failed-session-count": rng.randint(1, 10)})
    return {
        "organization-name": org,
        "date-range": {"start-datetime": begin.strftime("%Y-%m-%dT%H:%M:%SZ"), "end-datetime": end.strftime("%Y-%m-%dT%H:%M:%SZ")},
        "contact-info": contact,
        "report-id": rid,
        "policies": [{
            "policy": {"policy-type": "sts" if domain == "example.com" else "no-policy-found",
                       "policy-string": ["version: STSv1", "mode: enforce", f"mx: mx1.{domain}", "max_age: 604800"] if domain == "example.com" else [],
                       "policy-domain": domain, "mx-host": [f"mx1.{domain}"]},
            "summary": {"total-successful-session-count": ok, "total-failure-session-count": sum(f["failed-session-count"] for f in failures)},
            "failure-details": failures,
        }],
    }


def make_tls_message(domain, org, contact, report: dict, begin, to: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = contact
    msg["To"] = to
    msg["Subject"] = f"Report Domain: {domain} Submitter: {org} Report-ID: <{report['report-id']}>"
    msg["TLS-Report-Domain"] = domain
    msg["TLS-Report-Submitter"] = org
    msg.set_content("This is an aggregate TLS report.")
    fname = f"{org.split()[0].lower()}!{domain}!{int(begin.timestamp())}!{int(begin.timestamp()) + 86399}!{report['report-id']}.json.gz"
    msg.add_attachment(gzip.compress(json.dumps(report).encode()), maintype="application", subtype="tlsrpt+gzip", filename=fname)
    return msg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=2525)
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--to", default="dmarc@reports.example.com", help="DMARC mailbox")
    ap.add_argument("--tls-to", default="tlsrpt@reports.example.com", help="TLS-RPT mailbox")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--no-starttls", action="store_true", help="Send in plain text even if STARTTLS is offered")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    sent = 0
    with smtplib.SMTP(args.host, args.port) as s:
        s.ehlo()
        if s.has_extn("starttls") and not args.no_starttls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # test data to your own server; self-signed is fine
            s.starttls(context=ctx)
            s.ehlo()
            print(f"STARTTLS: {s.sock.version()}")
        for d in range(args.days, 0, -1):
            begin = today - timedelta(days=d)
            end = begin + timedelta(days=1) - timedelta(seconds=1)
            for domain in DOMAINS:
                for org, email, kind in REPORTERS:
                    rid = f"{org[:3].lower()}-{domain}-{begin:%Y%m%d}"
                    xml = build_xml(domain, org, email, rid, begin, end, rng)
                    msg = make_message(domain, org, email, kind, xml, rid, begin, end, args.to)
                    s.send_message(msg)
                    sent += 1
                for org, contact in TLS_REPORTERS:
                    rid = f"{begin:%Y-%m-%d}T00:00:00Z_{domain}_{org.split()[0].lower()}"
                    rep = build_tls_json(domain, org, contact, rid, begin, end, rng)
                    s.send_message(make_tls_message(domain, org, contact, rep, begin, args.tls_to))
                    sent += 1
    print(f"Sent {sent} report emails to {args.host}:{args.port}")


if __name__ == "__main__":
    main()
