# DMARC Monitor

Receives DMARC aggregate (rua) reports by email and shows pass/fail, DKIM/SPF
alignment, sending sources and volume over time, per domain and optionally per
customer.

```
           MX / forward            ┌──────────┐        ┌──────────┐
reporters ───────────────► :25 ──► │  smtp    │ ─────► │ postgres │ ◄── web :8080 (dashboard + JSON API)
(Google, Microsoft, …)             └──────────┘        └──────────┘
```

* **smtp**: receive-only SMTP server (Python/aiosmtpd). It never relays. It unpacks
  `.zip`, `.gz` and plain `.xml` attachments, parses DMARC 1.0 and 2.0 reports
  and ignores duplicates (same reporter + report ID + domain).
* **web**: FastAPI app with server-rendered pages, so no JS build step and no CDN.
* **db**: PostgreSQL 16, data in the `pgdata` volume.

## Run

```bash
cp .env.example .env        # set POSTGRES_PASSWORD, SMTP_ACCEPT_DOMAINS, optional basic auth
docker compose up -d --build
open http://localhost:8080
```

Try it with fake data (sends 30 days of reports for three example domains):

```bash
python3 scripts/send_sample_reports.py --host localhost --port 25 --days 30
```

To clear the sample data afterwards: `docker compose down -v` (deletes the database volume).

## Getting real reports in

1. Pick an address, e.g. `dmarc@reports.yourcompany.com`.
2. Point the MX record for `reports.yourcompany.com` at this host and open port 25,
   **or** have your existing mail server forward/BCC that mailbox to this host.
3. Set `SMTP_ACCEPT_DOMAINS=reports.yourcompany.com` so nothing else is accepted.
4. Add it to each domain's DMARC record: `rua=mailto:dmarc@reports.yourcompany.com`.
5. If a monitored domain is different from the reporting domain, the reporting
   domain must authorise it (RFC 7489 §7.1), e.g. a TXT record
   `customer.com._report._dmarc.reports.yourcompany.com  "v=DMARC1"`.

Older reports sitting in a mailbox can be imported on the **Ingest log** page
(upload `.eml`, `.zip`, `.gz` or `.xml` files).

## DNS record tools (DMARC and TLS-RPT)

* **Check record** (`/tools/check`): looks up `_dmarc.<domain>` live, validates
  every tag, flags weak settings (p=none, pct<100, sp=none), duplicate records,
  missing SPF, policies inherited from a parent domain, and whether external
  `rua`/`ruf` domains have published the `_report._dmarc` authorisation record.
  Also at `GET /api/check/<domain>`. Each domain page links to it.
* **Generate record** (`/tools/generate`): form with a live preview of the TXT
  record and copy buttons. It explains each option and tells you about any
  authorisation record you need. "Edit in generator" on the checker pre-fills
  it with a domain's current record. Set `DMARC_RUA_ADDRESS` so `rua=` defaults
  to this monitor's address.
* **TLS-RPT** (same pages, TLS-RPT tab): checks `_smtp._tls.<domain>` (version,
  required `rua`, valid `mailto:`/`https://` destinations, duplicate records)
  and whether MTA-STS is published; the generator builds the record with a live
  preview. Also at `GET /api/check-tlsrpt/<domain>`. Set `TLSRPT_RUA_ADDRESS`
  to pre-fill the generator.

The dashboard follows your system's light/dark setting by default; the button
at the top right switches between Auto, Light and Dark (remembered per browser).

## Configuration

| Variable | Default | |
|---|---|---|
| `POSTGRES_PASSWORD` | `dmarc` | Database password |
| `SMTP_ACCEPT_DOMAINS` | (any) | Comma-separated recipient domains to accept |
| `SMTP_PUBLISH_PORT` | `25` | Host port for SMTP |
| `WEB_PUBLISH_PORT` | `8080` | Host port for the dashboard |
| `BASIC_AUTH_USER` / `BASIC_AUTH_PASSWORD` | (off) | Protect the dashboard |
| `STORE_RAW_MESSAGES` | `true` | Keep each received email for download/re-processing |
| `SMTP_MAX_MESSAGE_BYTES` | 25 MB | Largest accepted email |
| `DMARC_RUA_ADDRESS` | (none) | Default `rua=` address in the generator |
| `TLSRPT_RUA_ADDRESS` | (none) | Default `rua=` in the TLS-RPT generator |
| `DNS_RESOLVERS` | (Docker's) | DNS servers the record checker uses |

## Data model

```
Customer 1──* Domain 1──* Report 1──* Record
                                  IncomingMessage (every email received, with status)
```

`Domain.customer_id` is nullable: domains work on their own and can be grouped
under customers at any time from the **Customers** page.

## JSON API

* `GET /api/domains?range=30d`: totals per domain
* `GET /api/domains/{domain}?range=90d`: totals, daily series, sources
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
