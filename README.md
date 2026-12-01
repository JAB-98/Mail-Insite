# DMARC Monitor

Receives DMARC aggregate (rua) reports and SMTP TLS reports (TLS-RPT) by email
and shows, per domain and optionally per customer: DMARC pass/fail, DKIM/SPF
alignment, sending sources, TLS success/failures and volume over time. Includes
DMARC and TLS-RPT record checkers and generators.

```
                         dmarc@MAIL_DOMAIN   ┌──────────┐        ┌──────────┐
reporters ── MX/forward ───────────────────► │  smtp    │ ─────► │ postgres │ ◄── web :8080
(Google, Microsoft, …)   tlsrpt@MAIL_DOMAIN  │  :25     │        └──────────┘    (dashboard, tools, API)
                                             └──────────┘
```

* **smtp**: receive-only SMTP server (Python/aiosmtpd) with two mailboxes. It
  never relays and rejects every other address. It unpacks `.zip`, `.gz`,
  `.xml` and `.json` attachments, parses DMARC 1.0/2.0 XML and RFC 8460 TLS-RPT
  JSON, and ignores duplicates.
* **web**: FastAPI app with server-rendered pages: no JS build step, no CDN.
* **db**: PostgreSQL 16, data in the `pgdata` volume. New columns are added
  automatically on upgrade.

## Run

```bash
cp .env.example .env        # set POSTGRES_PASSWORD and MAIL_DOMAIN, optional basic auth
docker compose up -d --build
open http://localhost:8080
```

Try it with fake data (30 days of DMARC and TLS reports for three example domains):

```bash
python3 scripts/send_sample_reports.py --host localhost --port 25 --days 30 \
    --to dmarc@$MAIL_DOMAIN --tls-to tlsrpt@$MAIL_DOMAIN
```

To clear the sample data afterwards: `docker compose down -v` (deletes the database volume).

## Mailboxes and getting real reports in

Set `MAIL_DOMAIN`, e.g. `reports.yourcompany.com`. The SMTP server then accepts
exactly two addresses:

| Mailbox | Address | Used in |
|---|---|---|
| DMARC | `dmarc@reports.yourcompany.com` | `rua=` of each domain's `_dmarc` TXT record |
| TLS-RPT | `tlsrpt@reports.yourcompany.com` | `rua=` of each domain's `_smtp._tls` TXT record |

Rename them with `DMARC_MAILBOX` / `TLSRPT_MAILBOX`, or give full addresses with
`DMARC_ADDRESS` / `TLSRPT_ADDRESS`. Without `MAIL_DOMAIN`, `dmarc@` and `tlsrpt@`
at any domain are accepted (fine on a private network only). The **Ingest log**
page shows the active addresses, and both generators pre-fill them.

1. Point the MX record for `MAIL_DOMAIN` at this host and open port 25, **or**
   have your existing mail server forward those two addresses to this host.
2. Publish records with the generators (**Generate records** page), e.g.
   `_dmarc.customer.com  "v=DMARC1; p=none; rua=mailto:dmarc@reports.yourcompany.com;"` and
   `_smtp._tls.customer.com  "v=TLSRPTv1; rua=mailto:tlsrpt@reports.yourcompany.com;"`.
3. For DMARC only: when a monitored domain differs from `MAIL_DOMAIN`'s
   organisation, the reporting domain must authorise it (RFC 7489 §7.1) with a
   TXT record `customer.com._report._dmarc.reports.yourcompany.com  "v=DMARC1;"`.
   The DMARC checker tells you if it is missing. TLS-RPT needs no authorisation.

Older reports sitting in a mailbox can be imported on the **Ingest log** page
(upload `.eml`, `.zip`, `.gz`, `.xml` or `.json` files).

## DNS record tools (DMARC and TLS-RPT)

* **Check records** (`/tools/check`, TLS-RPT tab `/tools/tlsrpt/check`): live
  lookup and validation. DMARC: every tag, weak settings (p=none, pct<100,
  sp=none), duplicate records, missing SPF, inherited policies, and external
  `rua`/`ruf` authorisation. TLS-RPT: version, required `rua`, valid
  `mailto:`/`https://` destinations, duplicates, and whether MTA-STS is published.
* **Generate records** (`/tools/generate`, `/tools/tlsrpt/generate`): forms with
  a live preview, copy buttons and notes. "Edit in generator" on a checker
  result pre-fills it with the domain's current record.

The dashboard follows your system's light/dark setting by default; the button
at the top right switches between Auto, Light and Dark (remembered per browser).

## Configuration

| Variable | Default | |
|---|---|---|
| `POSTGRES_PASSWORD` | `dmarc` | Database password |
| `MAIL_DOMAIN` | (any) | Domain of the two mailboxes |
| `DMARC_MAILBOX` / `TLSRPT_MAILBOX` | `dmarc` / `tlsrpt` | Mailbox local parts |
| `DMARC_ADDRESS` / `TLSRPT_ADDRESS` | (derived) | Full addresses, overriding the above |
| `SMTP_PUBLISH_PORT` | `25` | Host port for SMTP |
| `WEB_PUBLISH_PORT` | `8080` | Host port for the dashboard |
| `BASIC_AUTH_USER` / `BASIC_AUTH_PASSWORD` | (off) | Protect the dashboard |
| `STORE_RAW_MESSAGES` | `true` | Keep each received email for download/re-processing |
| `SMTP_MAX_MESSAGE_BYTES` | 25 MB | Largest accepted email |
| `DNS_RESOLVERS` | (Docker's) | DNS servers the record checkers use |

## Data model

```
Customer 1──* Domain 1──* Report 1──* Record                  DMARC
                     1──* TlsPolicy 1──* TlsFailure            TLS-RPT (TlsReport 1──* TlsPolicy)
IncomingMessage: every email received, with mailbox and processing status
```

`Domain.customer_id` is nullable: domains work on their own and can be grouped
under customers at any time from the **Customers** page.

## JSON API

* `GET /api/domains?range=30d`: DMARC and TLS totals per domain
* `GET /api/domains/{domain}?range=90d`: totals, daily series, sources, TLS failures
* `GET /api/customers?range=30d`: totals per customer
* `GET /api/check/{domain}`: live DMARC record check
* `GET /api/check-tlsrpt/{domain}`: live TLS-RPT record check

`range` is one of `7d`, `30d`, `90d`, `365d`, `all`.

## Development

```bash
pip install -r requirements.txt pytest httpx
python -m pytest
DATABASE_URL=sqlite:///dev.db uvicorn app.web:app --reload   # web
DATABASE_URL=sqlite:///dev.db SMTP_PORT=2525 python -m app.smtp_server
```
