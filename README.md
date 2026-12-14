# DMARC Monitor

Self-hosted monitoring for **DMARC aggregate reports** and **SMTP TLS reports
(TLS-RPT)**, with its own receive-only mail server, customer management and a
DNS setup guide for every customer domain. Runs as a three-container Docker
Compose stack.

For anyone with Reid for a name it costs $7 per company

![Dashboard](docs/screenshot-dashboard.png)

| Domains | Domain detail | Not reporting |
|---|---|---|
| ![](docs/screenshot-overview.png) | ![](docs/screenshot-domain.png) | ![](docs/screenshot-not-reporting.png) |

| Client report | Global report | IT Glue domain check |
|---|---|---|
| ![](docs/screenshot-report-client.png) | ![](docs/screenshot-report-global.png) | ![](docs/screenshot-itglue-check.png) |

| Dashboard, dark | Customer DNS setup | Alert settings | SPF generator | Hygiene history |
|---|---|---|---|---|
| ![](docs/screenshot-dashboard-dark.png) | ![](docs/screenshot-customer-dns.png) | ![](docs/screenshot-alerts-settings.png) | ![](docs/screenshot-generate-spf.png) | ![](docs/screenshot-hygiene-history.png) |

<p><img src="docs/screenshot-phone.png" alt="Dashboard on a phone" width="260"> <img src="docs/screenshot-setup.png" alt="Setup wizard" width="520"></p>

## Features

* **Dashboard**: DMARC, SPF, DKIM and TLS pass rates as glass-style daily line
  charts over the chosen range (7 days to all time), one combined chart plus a
  card per measure with its overall rate and trend, and a count of domains
  sending reports and a **mail hygiene** card (SPF, DKIM, DMARC enforced,
  DNSSEC, MTA-STS, TLS-RPT, BIMI and more, as a share of domains, with a
  per-domain table and a history chart for every check behind it). Filter by customer; hover or use the arrow keys for each
  day's numbers, or open them as a table.
* **Reports**: a client-friendly **email security report** per customer (grade
  A to F, plain-language status for each domain, pass-rate chart, recommended
  next steps, glossary) and a **global report** across every customer (grades,
  pass rates, enforcement, silent domains, open alerts, CSV). Both print cleanly
  or save as PDF.
* **Not reporting**: domains and customers whose DMARC reports stopped or never
  started, with the likely cause from the last DNS check.
* **Built-in SMTP receiver** with two mailboxes on your mail domain
  (`dmarc@` and `tlsrpt@`, renamable); everything else is rejected and nothing
  is relayed. STARTTLS on port 25 and implicit TLS on port 465.
* **TLS certificates**: Let's Encrypt (HTTP-01, issued and renewed automatically)
  or a self-signed fallback, reloaded by the SMTP server without a restart.
* **Per-customer and per-domain switches**: turn DMARC or TLS-RPT monitoring
  off for a customer (all its domains) or for one domain. Switched off, new
  reports for it are not stored, its record is left out of the DNS guide and
  Cloudflare publishing, and it raises no alerts. A domain can follow its
  customer or override it.
* **Updates from the web**: Settings, Updates checks GitHub for a new version.
  On the Proxmox/LXC install, *Update now* installs it (and new versions can be
  installed automatically); the Docker page shows the pull command.
* **Domain and customer pages**: DMARC pass rate, DKIM/SPF
  alignment, sending sources, reporters, quarantine/reject counts, TLS session
  success, TLS failure types per MX, all over 7/30/90/365 days.
* **Customers**: add customers with their domains, see their combined stats,
  and get a **DNS setup guide** listing every record they (and you) must publish:
  `_dmarc`, `_smtp._tls`, the delegated-reporting authorisation record, with live
  status, existing policies preserved, copy buttons, zone-file download and a
  printable view to send to the customer.
* **Record tools**: DMARC and TLS-RPT checkers (live DNS) and generators, plus
  checkers for **SPF** (lookup count, void lookups, include tree, flattened
  ranges), **DKIM** (common and seen selectors, key size), **BIMI** (logo,
  certificate, DMARC enforcement) and **MTA-STS** (record, policy file, MX match,
  with a policy builder). Generators for every record: **SPF** (pick the sending
  services, prefilled from the current record and the senders seen in reports,
  with a lookup count), **DKIM** (Microsoft 365 CNAMEs, Google, or any selector
  and public key), **BIMI** and **MTA-STS** (DNS record plus policy file, MX
  hosts filled from the last DNS check).
* **Sender identification**: every sending IP is named by reverse DNS, network
  owner (Team Cymru) and DKIM signer, grouped into services (Microsoft 365, Google
  Workspace, Mailchimp, SendGrid, Amazon SES and about 20 more), with a plain
  "what to do" fix for each one that fails.
* **DNS change tracking**: each domain's MX, SPF, DMARC, TLS-RPT, MTA-STS, BIMI
  and DKIM records are checked daily, with a history of every change.
* **Alerts**: report import errors, failed background jobs, DNS problems (DMARC
  record missing, DMARC record not sending reports here, delegated reporting,
  TLS-RPT, SPF, DKIM), DNS changes, low pass rate, a sender failing DMARC, TLS
  failures, reports that stopped arriving, certificate problems and IT Glue
  domains out of step. Each type has its own On, Email and Ticket switch, and
  DMARC, DNS and TLS-RPT alerts can be turned off per customer or domain.
  Delivered by **email** (through your SMTP relay) and/or as **Autotask PSA
  tickets**, with a note on the ticket when the alert clears.
* **Users and roles**: local accounts and **SAML 2.0 single sign-on** (Entra ID,
  Okta, Google Workspace, JumpCloud, Authentik…). Roles are viewer, editor and
  admin, set by hand or mapped from IdP groups. Any user can be limited to
  chosen customers.
* **IT Glue**: pick organisations from a searchable list, review the domains
  from each one's Domain Tracker, and import them as customers. A daily **domain
  check** lists domains new in IT Glue or no longer there, to add, remove or
  ignore (ignore lists per customer and global, with wildcards).
* **Relay mode**: failures from your own relays, gateways and forwarders are
  left out of pass rates and alerts, and shown separately.
* **Delete a domain** with all of its data (admins, confirmed by typing the
  domain name).
* **Cloudflare DNS**: when a domain's name servers are on Cloudflare, publish
  the missing or outdated records (customer and mail server) in one click after
  a preview. Existing DMARC policies and report destinations are kept.
* **CIPP (Microsoft 365)**: link a customer to its tenant in CIPP, then add
  aliases such as postmaster@ or dmarc@ to its shared mailboxes, distribution
  lists and Microsoft 365 groups through CIPP's delegated (GDAP) access. Set up
  a CIPP-API client in CIPP and enter it under Settings, Integrations.
* **Cloudflare Tunnel**: paste a tunnel token in the setup wizard or Settings
  and the app runs the connector itself (cloudflared is bundled), so the web app
  is published without opening a web port. Let's Encrypt can validate through Cloudflare DNS.
* **First-run setup wizard**, **Settings** page in tabs (everything editable,
  DMARC and TLS-RPT can each be switched off, time zone), API token.
* **Branding**: name, logo, accent colour, copyright holder and footer text.
  Version, commit and build date in the footer and on the About page.
* Sidebar layout made for widescreen (16:9) monitors, slide-out menu on phones.
  Light, dark and automatic themes. JSON API.

## Quick start

### Run the published image (no build)

```bash
mkdir mail-insite && cd mail-insite
curl -fsSLO https://raw.githubusercontent.com/JAB-98/Mail-Insite/main/deploy/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/JAB-98/Mail-Insite/main/deploy/.env.example -o .env
nano .env                         # set POSTGRES_PASSWORD; adjust host ports if needed
docker compose up -d
docker compose logs web | grep -A1 "setup code"
```

The image is `ghcr.io/jab-98/mail-insite` (amd64 and arm64), published by the
*Publish image* workflow: `latest` from `main`, and `1.3.0` / `1.3` from version
tags. Pin a release with `MAIL_INSITE_VERSION=1.3.0` in `.env`. Upgrade with
`docker compose pull && docker compose up -d`.

### Proxmox LXC

On the Proxmox host, as root:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/JAB-98/Mail-Insite/main/deploy/proxmox/create-lxc.sh)"
```

A setup menu opens. **Default settings** creates an unprivileged Debian 12
container straight away (2 cores, 2 GB RAM, 8 GB disk, DHCP on `vmbr0`, the
host's time zone and English locale).
**Advanced settings** asks for the container ID, host name, root password,
storage, disk, CPU, RAM, bridge, static IP and gateway, VLAN, Debian 12 or 13,
time zone, English locale (US, UK, Australia, New Zealand and others),
native or Docker install, and an optional Cloudflare Tunnel token, then shows a
summary to confirm.

The script installs Mail Insite natively (PostgreSQL, Python, two systemd
services, no Docker) and prints the address and setup code.

By default the container has **no root password**: the Proxmox console logs in
as root automatically, and SSH password login stays off. Set a password in
Advanced settings, or later with `pct exec <id> -- passwd`.

For scripted installs, skip the menu with `--yes` and pass options such as
`--id`, `--ip 192.0.2.20/24 --gw 192.0.2.1`, `--storage`, `--bridge`, `--vlan`,
`--os debian-13`, `--password`, `--cloudflare-token` and `--docker` (runs the
published image with Docker inside the container instead). See the top of the
script for all of them.

Already have a Debian or Ubuntu container or VM? Run the installer in it:

```bash
curl -fsSL https://raw.githubusercontent.com/JAB-98/Mail-Insite/main/deploy/lxc/install.sh | bash
```

| | Native install |
|---|---|
| Code | `/opt/mail-insite` |
| Settings | `/etc/mail-insite/mail-insite.env` (database URL, ports) |
| Data | `/var/lib/mail-insite` (certificates, Let's Encrypt) |
| Services | `mail-insite-web` (8080, and 80 for Let's Encrypt), `mail-insite-smtp` (25, 465) |
| Setup code | `journalctl -u mail-insite-web \| grep "setup code"` |
| Update | `bash /opt/mail-insite/src/deploy/lxc/install.sh --update` |

The installer stops Postfix (included in Proxmox's Debian templates) so port 25
is free; pass `--keep-mta` to leave it. Forward TCP 25, 465 and 80 from your
router or firewall to the container.

### Build from source

```bash
git clone https://github.com/JAB-98/Mail-Insite.git mail-insite && cd mail-insite
cp .env.example .env              # set POSTGRES_PASSWORD; adjust host ports if needed
make up                           # or: docker compose up -d --build
make setup-code                   # or: docker compose logs web | grep -A1 "setup code"
```

Open `http://<server>:8080`. The setup wizard asks for the one-time setup code
from the log (so only someone with server access can claim the install), then:

1. **Admin account**: username and password.
2. **Branding**: name, logo, colour, copyright holder.
3. **Mailboxes**: mail domain (e.g. `reports.example.com`), mail host name
   (e.g. `mx.reports.example.com`), server IP, and DMARC / TLS-RPT on or off.
4. **TLS certificate**: Let's Encrypt, self-signed or off.
5. **DNS records**: the records for your mail domain, checked live.

Then add customers under **Customers** and follow each one's **DNS setup** page.

Try it with sample data (30 days of DMARC and TLS reports for three example domains):

```bash
python3 scripts/send_sample_reports.py --host localhost --port 25 \
    --to dmarc@reports.example.com --tls-to tlsrpt@reports.example.com
```

## How reports get here

```
customer.com DNS                                  your DNS (reports.example.com)
  _dmarc      TXT "v=DMARC1; p=none; rua=mailto:dmarc@reports.example.com"
  _smtp._tls  TXT "v=TLSRPTv1; rua=mailto:tlsrpt@reports.example.com"
                                                    MX    10 mx.reports.example.com
                                                    mx    A  <server IP>
                                                    *._report._dmarc  TXT "v=DMARC1;"
Google, Microsoft, Yahoo, …  ──── SMTP :25 (STARTTLS) ────►  smtp ─► postgres ◄─ web :8080
```

* The `*._report._dmarc` wildcard is **delegated reporting** (RFC 7489 §7.1):
  without it, providers drop DMARC reports for domains outside your mail
  domain's organisation. The customer DNS guide shows the per-domain form too.
* TLS-RPT needs no delegation.
* Inbound ports 25 and 465 must be reachable; for Let's Encrypt, port 80 must
  reach the web container (`ACME_HTTP_PORT`). If a reverse proxy owns port 80,
  remove that mapping and proxy `/.well-known/acme-challenge/` to `web:8080`.

## Configuration

Runtime settings (mail domain, mailboxes, features, certificate, branding) live
in the database and are edited in the web UI. Environment variables (`.env`)
cover the infrastructure:

| Variable | Default | |
|---|---|---|
| `POSTGRES_PASSWORD` | `dmarc` | Database password |
| `WEB_PUBLISH_PORT` | `8080` | Dashboard |
| `SMTP_PUBLISH_PORT` | `25` | SMTP with STARTTLS |
| `SMTPS_PUBLISH_PORT` | `465` | SMTP with implicit TLS |
| `ACME_HTTP_PORT` | `80` | Let's Encrypt HTTP-01 challenge |
| `TUNNEL_TOKEN` | | Cloudflare Tunnel token (with `--profile cloudflare`) |
| `DNS_RESOLVERS` | Docker's | DNS servers for the checkers, e.g. `1.1.1.1,8.8.8.8` |
| `TRUSTED_PROXIES` | `127.0.0.1,::1` | Reverse proxies whose `X-Forwarded-*` headers are believed (IPs, CIDRs, or `cloudflare`) |
| `MAIL_INSITE_SECRET_KEY` | | Encryption key(s) for stored credentials, e.g. injected from Azure Key Vault |
| `MAIL_INSITE_SECRET_KEY_FILE` | `/data/secret.key` | Key file used when the variable above is empty |
| `APP_VERSION`, `BUILD_COMMIT`, `BUILD_DATE`, `SOURCE_URL` | | Build info (set by `make up`) |

Optional first-start defaults, used only before the wizard runs: `MAIL_DOMAIN`,
`SMTP_HOSTNAME`, `DMARC_MAILBOX`, `TLSRPT_MAILBOX`, `APP_NAME`, `TLS_MODE`,
`LETSENCRYPT_EMAIL`, `PUBLIC_IPV4`, `PUBLIC_IPV6`, `DMARC_ENABLED`, `TLSRPT_ENABLED`.

## Users, roles and SSO

| Role | Can |
|---|---|
| Viewer | See dashboards, reports and DNS guides; use the record tools |
| Editor | Also add and edit customers and domains, import from IT Glue, publish DNS through Cloudflare, see the ingest log |
| Admin | Also manage users and all settings |

Untick *Can see every customer* on a user to limit them to chosen customers;
they then see only those customers' domains, reports and API data.

**SAML SSO** (Settings, SAML single sign-on):

1. Set the **Public URL** under Settings, Sign-in and users (must be `https://`).
2. In your IdP create a SAML app with Entity ID `https://<public url>/saml/metadata`
   and Reply/ACS URL `https://<public url>/saml/acs` (or upload the metadata from
   `/saml/metadata`). Send the email and, for role mapping, a groups claim.
3. Paste the IdP's metadata XML (or its URL) into the SAML form, set the group
   names (or Entra group object IDs) for admin, editor and viewer, and turn SSO on.
4. Once SSO works you can turn off local sign-in.

Sign-in starts from this app (SP-initiated); responses must be signed and match
a request this app sent within the last 10 minutes.

## Security

**Sessions.** Sign-ins last at most 12 hours (Settings, Access: 1 to 12, default 12) and the
cookie is dropped when the browser closes. Cookies are `HttpOnly`, `SameSite=Lax` and `Secure`
over HTTPS. Settings, Users and changes to integrations ask for the password again when the
last sign-in is older than 15 minutes (configurable); SSO users are sent back to the identity
provider with ForceAuthn, so Conditional Access applies again. A SAML session also ends when
the IdP's `SessionNotOnOrAfter` says so.

**Revocation.** Each user has a session version stored on the server. Changing a password,
role, customer access, or disabling the account signs out every session of that user.
*Account, Sign out other sessions* and *Users, Sign out everywhere* do the same on demand.

**Stored credentials.** Cloudflare, IT Glue, Autotask, tunnel and relay credentials, the SAML
key and the session secret are encrypted (Fernet) in the database. The key is not in the
database: it comes from `MAIL_INSITE_SECRET_KEY` (best: inject it from Azure Key Vault,
Docker/Kubernetes secrets or systemd credentials) or from the key file
(`/data/secret.key` in Docker, `/etc/mail-insite/secret.key` on LXC), created on first
start. **Back up the key separately from the database**: without it the saved credentials
can't be read. Secrets are never sent back to the browser or the API; Settings shows when each
was saved and suggests rotating after 180 days. Use narrowly scoped tokens (Cloudflare: Zone
DNS Edit on the customer's zones only; IT Glue: a read-only key). Rotate the encryption key:

```bash
python -m app.secretbox new-key            # prints a new key
# put "NEW,OLD" in the key file (or the variable), restart, then:
python -m app.secretbox rotate             # re-encrypts everything with NEW; remove OLD afterwards
```

The API token is stored only as a hash and shown once when created.

**Raw email.** Incoming report emails are not kept by default: only the parsed report
data is stored. Settings, Privacy can keep raw messages for troubleshooting, for 1 to 30
days (default 14), encrypted with the same key and downloadable by admins only. Expired
messages are deleted daily, turning the option off deletes them all, and *Delete stored
emails now* purges on demand.

**Reverse proxies.** `X-Forwarded-For` and `X-Forwarded-Proto` are only believed from
`TRUSTED_PROXIES` (default: this host, which covers the bundled Cloudflare Tunnel and a
local nginx). Behind Cloudflare's proxy without a tunnel, set `TRUSTED_PROXIES=cloudflare`;
behind a load balancer, add its address.

**Updates** are signed; see below.

## Relay mode

Mail relayed through a gateway (Mimecast, Proofpoint, a smart host), a forwarder or a
mailing list often fails DMARC at the final receiver although the sender is genuine.
Turn on relay mode in Settings, Mail and certificate, and list your relays one per
line: IPs, ranges (CIDR), service names or reverse DNS suffixes. Customers can add their
own on the customer page. Failures from those relays, and failures the receiver marked
as `forwarded`, `trusted_forwarder` or `mailing_list`, are left out of pass rates,
failure counts and alerts, and shown separately. Passing mail is never affected.
New reports are checked every 15 minutes.


**Tidy-up.** Relayed failures are kept for 90 days by default (Settings, Relay
mode, *Delete relayed records older than*). A daily background job deletes
older ones, and any report left with no records, to keep the database small.
Set 0 to keep them. Deleted records are gone for good, even if your relay list
changes later; until then, changing the list re-marks all stored history.

## IT Glue

Add an IT Glue API key (read-only is enough) and its data centre under Settings,
Integrations. Then Customers, **Import from IT Glue**. Imported customers keep a
link to their organisation; the DNS setup page has **Sync domains from IT Glue**.
Domains already assigned to another customer are only moved if you tick them.


**Domain check.** *Customers, IT Glue domain check* compares each imported
customer's Domain Tracker with its domains here (every 24 hours by default,
Settings, Integrations; or *Check now*). It lists domains that are new in IT
Glue (add them to the customer, or ignore them) and domains here that are no
longer in IT Glue (remove them from the customer, keeping their history, or
ignore them). Ignore lists take domains or wildcards such as
`*.onmicrosoft.com`: one for every customer in Settings, Integrations, and one
on each customer. The *IT Glue domains out of step* alert (System group) raises
one alert per customer with differences.

## Cloudflare

Settings, Integrations has two tokens. **Your zone token** is used only for records in
your own zone (the mail domain): the delegated reporting records
(`customer.example._report._dmarc.<mail domain>`) that let this server receive reports
for customer domains, the mail server records and the Let's Encrypt DNS check. Give it
Zone, DNS, Edit on that one zone. **Customer default token** is used for customer zones
(`_dmarc`, `_smtp._tls`) unless the customer has its own token. Without a zone token, the
default token is used for both.

**DNS records.** Create an API token with *Zone: Read* and *DNS: Edit* for your
zones and save it under Settings, Integrations. A customer can have its own token
(on the customer page) when its zones are in a different Cloudflare account.
Domains whose name servers are `*.ns.cloudflare.com` get a **Publish with
Cloudflare** button on the DNS setup page; the mail server page has one too.
Each run shows a preview first. Records in your mail domain (delegated
reporting) use the token from Settings. The mail server A record is always
created with the proxy off, because SMTP can't pass through Cloudflare's proxy.

**Tunnel.** In Cloudflare Zero Trust, go to Networks, Tunnels, create a tunnel
(type Cloudflared) and copy the token from the *Install and run a connector*
page (pasting the whole `cloudflared service install ...` command works too).
Add a public hostname, for example `dmarc.example.com`, with service
`http://localhost:8080`. Paste the token in the setup wizard (Access step) or
Settings, Cloudflare Tunnel, and turn it on. The web process runs
`cloudflared` and restarts it if it stops; its status and log are shown on the
same card. The Docker image and the LXC installer include `cloudflared`.

The separate `docker compose --profile cloudflare` service still works if you
prefer it (point its hostname at `http://web:8080` instead).

Once the tunnel works you can bind the web port to localhost only
(`WEB_PUBLISH_PORT=127.0.0.1:8080`). Mail still needs ports 25/465 open to the
internet and an MX host name with a grey-cloud (DNS only) A record; a tunnel only
carries the web app.

**Let's Encrypt without port 80.** In Settings, TLS certificate, choose
*DNS record through Cloudflare*. Certbot then proves ownership with a TXT record
using the Cloudflare token, so `ACME_HTTP_PORT` can be removed.

## Updates

Settings, Updates shows the running version and checks GitHub (daily, or with
*Check for updates*).

**Proxmox/LXC install.** *Update now* installs the latest **signed release** in
place and shows the log while it runs. The web app only drops a request file in
`/var/lib/mail-insite`; the root `mail-insite-update.path` unit picks it up and runs
`deploy/lxc/update-runner.sh`, which runs the installer with `--update`. The installer
downloads the release over HTTPS, checks its SSH signature against
`/opt/mail-insite/trust/allowed_signers` and the tarball's SHA-256 from the signed
checksum list, and installs nothing if either check fails. Settings and data are kept.
Turn on *Install new versions automatically* to do this when a new version is released.
Web updates are off until the repository has a release signing key (see
[deploy/keys/README.md](deploy/keys/README.md)).

Installs from before 1.4.0 have no signing key yet, so move them to 1.4 once from the
command line (this also installs the key and the update units):

```bash
curl -fsSL https://raw.githubusercontent.com/JAB-98/Mail-Insite/main/deploy/lxc/install.sh | bash -s -- --update --unsigned
```

**Docker.** Run `docker compose pull && docker compose up -d` on the Docker host.

## Reports

**Reports** in the menu lists every customer with its grade. Pick a range
(7 days to all time), then:

* **Client report** (one per customer): written for the customer, not for
  engineers. A grade from A to F (60% the share of email passing DMARC, 40% the
  share of domains at quarantine or reject), the number of emails checked, how
  many passed, how many domains are protected, secure delivery (TLS), a
  pass-rate chart, each domain's status in plain words (Protected, Monitoring
  only, At risk, No data), recommended next steps and a short glossary. Use
  *Print or save as PDF* to send it.
* **Global report**: every customer side by side with grade, domains,
  enforcement, messages, DMARC/SPF/DKIM/TLS rates, domains not reporting and
  open alerts, plus the combined pass-rate chart. *Download CSV* exports the
  table.

**Not reporting** (in the menu) lists DMARC-monitored domains whose reports
stopped (no report for a chosen number of days, default the alert setting) or
never started, with a by-customer summary and what the last DNS check found for
the DMARC record.

## Alerts

Alerts are checked every 15 minutes and listed on the **Alerts** page (the
count shows in the menu). Every domain's DNS is checked every 24 hours by
default; *Check all DNS now* and each domain's **DNS history** page run it on
demand. Under Settings, Alerts choose what to watch and the thresholds
(pass-rate %, period, minimum volume, failing-sender volume, TLS failure %,
days without reports, DNS check interval).

Two kinds of alert: **conditions** (low pass rate, missing record...) stay open
while they hold and close themselves when fixed; **events** (import error, DNS
change, job failure) are sent once. Dismissing a condition mutes it for 7 days.

**Choosing alerts.** Settings, Alerts lists every alert type in four groups:

| Group | Alert types |
|---|---|
| DMARC | low pass rate, a sending service failing, reports stopped arriving |
| DNS records | DMARC record missing, DMARC record not sending reports here, delegated reporting record, TLS-RPT record, SPF, DKIM key, DNS record changes |
| TLS-RPT | TLS delivery failures |
| System | report import errors, background job errors, certificate expiry or renewal |

Each type has its own **On**, **Email** and **Ticket** switch, so for example
DNS changes can show on the Alerts page and be emailed without opening an
Autotask ticket. The DMARC, DNS records and TLS-RPT groups can also be turned
off for one customer (customer page) or one domain (domain page, *On*, *Off* or
*Same as the customer*). Turning a type or group off closes its open alerts
quietly.

**Email.** The built-in SMTP server only receives, so alerts go through your
own relay: for example `smtp.office365.com` port 587 STARTTLS with a licensed
or SMTP AUTH-enabled mailbox, or `smtp.gmail.com` with an app password. One
digest email per run, filtered by minimum severity. *Send a test email* checks
it.

**Autotask PSA.** Create an API-only user (Admin, Resources, Security level
"API User") and copy its user name, secret and tracking identifier (integration
code). The zone URL is found automatically. Set the default company ID (use 0
for your own company) and optionally queue, ticket type, issue and sub-issue
type, source, priority and status IDs. Each new alert at or above the minimum
severity becomes one ticket; a customer's own *Autotask company ID* (on the
customer page) overrides the default. A note is added when the alert clears.
*Test connection* and *Create a test ticket* check the settings.

## Data model

```
User *──* Customer (when the user is limited to chosen customers)
Customer 1──* Domain 1──* Report 1──* Record                 DMARC
                     1──* TlsPolicy 1──* TlsFailure           TLS-RPT (TlsReport 1──* TlsPolicy)
Domain 1──* DnsSnapshot, DnsChange                          DNS tracking
Alert             open and past alerts with delivery state (email, Autotask ticket)
SourceInfo        cached reverse DNS / network owner / service per sending IP
IncomingMessage   every email received, with mailbox and processing status
Setting           key/value settings, logo
```

Tables are created on start; new columns are added automatically on upgrade.

## API

All endpoints need a login session or `Authorization: Bearer <token>` (create the
token in Settings, API; it is shown once and only its hash is stored).

* `GET /api/domains?range=30d`: DMARC and TLS totals per domain
* `GET /api/domains/{domain}?range=90d`: totals, daily series, sources, TLS failures
* `GET /api/customers?range=30d`: totals per customer
* `GET /api/check/{domain}`, `GET /api/check-tlsrpt/{domain}`: live record checks
* `GET /api/check-spf/{domain}`, `/api/check-dkim/{domain}`, `/api/check-bimi/{domain}`,
  `/api/check-mta-sts/{domain}`: SPF, DKIM, BIMI and MTA-STS checks

## Development

```bash
pip install -r requirements-dev.txt
make test        # pytest
make lint        # ruff
DATABASE_URL=sqlite:///dev.db DATA_DIR=./data uvicorn app.web:app --reload
DATABASE_URL=sqlite:///dev.db DATA_DIR=./data SMTP_PORT=2525 SMTPS_PORT=2465 python -m app.smtp_server
```

CI (`.github/workflows/ci.yml`) runs lint, tests, a Docker build with build
info, and a smoke test of the full stack.

## Releasing

Bump `VERSION`, add a `CHANGELOG.md` entry, commit and push, then build and sign the
release on the computer that holds the signing key:

```bash
scripts/sign-release.sh v1.5.0 --publish   # tarball + SHA256SUMS + SHA256SUMS.sig, tag, GitHub release
```

LXC installs only update to releases signed this way. `make up` bakes the version,
commit and date into the Docker image. Key setup and rotation: [deploy/keys/README.md](deploy/keys/README.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
