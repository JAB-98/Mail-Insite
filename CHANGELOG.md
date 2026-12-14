# Changelog

## Unreleased

* Known DKIM selectors are learned from mail: every DMARC report adds the selectors it shows for the domain and its subdomains (d= is the domain or a subdomain), with message counts, DKIM pass rate and first and last seen. Reports already stored are learned once on upgrade. Each domain page has a new *DKIM selectors* card with the key state from the last DNS check and a Check link.
* The daily DNS check looks up the key of every selector used in the last 90 days (subdomains included) and alerts when one is missing. Selectors learned on any domain are also tried on the others, so a key published under a common name (such as `selector1` for Microsoft 365) is found and counts towards *DKIM signing* in mail hygiene, and later changes to it show in the DNS history. The DKIM checker tries learned selectors before the common list.

## 1.5.2 (2026-12-04)

* Delete customers from the Customers list (domains and their history are kept, without a customer). On a customer's page, admins can also tick *Also delete its domains and all their data* and type the customer's name to confirm.
* Domains without a customer: the drop-down now fits the card and reads *Customer…*; picking a customer moves the domain straight away. Admins can tick domains and delete them with all their data.

## 1.5.1 (2026-12-03)

Security fixes from a review of the whole project.

* Fix (stored XSS): a customer or user name containing a quote could run script in the "Delete ...?" confirmation on the customer, DNS setup, IT Glue check and user pages. Confirmations no longer put names inside script.
* Fix (privilege escalation on LXC installs): the root update runner wrote its log and status into the app's data folder and followed symlinks there, so a compromised web app could have changed root-owned files. It now writes them as the app's user. The installer no longer follows a symlink when moving an old encryption key.
* Cross-site form posts are refused: every form post must come from this site (Origin or Referer check), on top of SameSite cookies. This also covers sibling subdomains. SAML responses are exempt.
* Security headers on every page: Content-Security-Policy (no framing, no plugins, scripts and styles only from this site), X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy same-origin, and HSTS over HTTPS.
* Report attachments: zip and gzip are unpacked within one size allowance per email, at most 50 files per zip and 3 levels of nesting, so a crafted archive can't exhaust memory.
* Reports must name a valid domain; anything else is rejected. New setting (Settings, Mailboxes and features): *Add new domains when their reports arrive*. Turn it off once your domains are set up, so reports for domains you haven't added are refused.
* BIMI and MTA-STS checks no longer fetch from private, loopback or link-local addresses, and read at most the size they need.
* Sign-in: redirects after sign-in only go to pages on this site (also blocks `/\host` and tab tricks); a wrong user name takes as long as a wrong password; the failure counter's memory is bounded. The first-run setup code is longer (64 bits).
* The global report CSV can't carry spreadsheet formulas in customer names.

## 1.5.0 (2026-12-03)

First signed release: native (LXC) installs can update from the web from here on. Windows users can sign releases with `scripts/sign-release.ps1`.

* Mail hygiene history: each check's share of domains is stored daily and drawn over time, on the dashboard (DMARC enforced, SPF, DKIM and DNSSEC together, for the selected range) and on the Mail hygiene page (a glass chart per check with the change over the range, a range picker and a table view). Earlier days are filled in from stored DNS checks and reports on upgrade. *Reporting here* now means DMARC reports are actually arriving (within the silent-days setting), so forwarded or delegated report addresses count. Newly added domains get their first DNS check within 15 minutes instead of waiting for the daily run. A `rua` address with a size limit (`!10m`) now counts as reporting here.
* Record generators for SPF, DKIM, BIMI and MTA-STS alongside DMARC and TLS-RPT (Generate records). SPF is prefilled from the domain's current record and the services seen in its reports, and shows the lookup count; DKIM gives Microsoft 365's two CNAMEs for the tenant, or the TXT record for Google or any selector and key; BIMI warns when DMARC isn't at enforcement; MTA-STS gives the DNS record and the policy file, with MX hosts from the last DNS check.
* Mail hygiene on the dashboard: share of domains with DMARC published, reporting here, valid SPF, DKIM signing, DMARC enforced, DNSSEC, MTA-STS, TLS-RPT, BIMI, MX, mail passing DMARC and TLS delivery, each with a bar and count. *View* opens a per-domain table that can be filtered by missing check and customer. The daily DNS check now also looks up DS records for DNSSEC.
* Relay tidy-up: a daily background job deletes relayed failing records from reports older than a set number of days (Settings, Relay mode; default 90, 0 keeps them) and reports left empty. *Save and tidy up now* runs it straight away.
* New Reports section: a client-friendly email security report per customer (grade A to F, plain-language status for each domain, pass-rate chart, recommended next steps and a short glossary) and a global report across every customer (grades, pass rates, enforcement, silent domains, open alerts, CSV download). Both print cleanly or save as PDF.
* Delete a domain and its data (admins, at the bottom of the domain page; type the domain name to confirm): its DMARC reports, TLS-RPT results, DNS history, alerts and received emails that held only its data.
* IT Glue domain check (Customers, IT Glue domain check): compares each imported customer's Domain Tracker with its domains here, daily (configurable) and on demand. New domains can be added to the customer (moving them from another customer if needed) or ignored; domains no longer in IT Glue can be removed from the customer (history kept) or ignored. Ignore lists per customer and for everyone (wildcards such as `*.onmicrosoft.com`). A new System alert, on by default, flags customers that are out of step.
* New Not reporting page: every DMARC-monitored domain whose reports have stopped (silent for a chosen number of days, default the alert setting) or never started, with last report, reports in the last 30 days and what the last DNS check found for its DMARC record; a by-customer summary, a customer filter and links to check the record or open the customer's DNS setup. The dashboard shows how many domains are reporting.
* Customisable alerts: Settings, Alerts lists every alert type grouped as DMARC, DNS records, TLS-RPT and System, each with its own On, Email and Ticket switch. DNS problems are split into DMARC record missing, DMARC record not sending reports here, delegated reporting, TLS-RPT record, SPF and DKIM. DMARC, DNS and TLS-RPT alerts can be turned off per customer, and per domain (On, Off or same as the customer). Turning a type off closes its open alerts without a notice. Existing settings carry over.
* New Dashboard page: DMARC, SPF, DKIM and TLS pass rates as glass-style line charts over the selected range, with a customer filter, a card per measure (overall rate, change from the first to the second half of the range, volume), hover and keyboard tooltips and a table view. Days without reports leave a gap rather than a zero.
* New look: sidebar navigation with icons that uses the full width of widescreen (16:9) monitors, a slide-out menu on phones and tablets, larger touch targets, two-column stat tiles and a phone-sized chart on small screens, refreshed cards, tables, buttons and focus styles in light and dark mode.
* Top senders on domain and customer pages: senders grouped by service, each with a breakdown by From domain (including subdomains) showing messages, share, DMARC/DKIM/SPF pass rates and the envelope (SPF) domains used.
* Fix: the "All" date range broke the sender lookup on domain and customer pages.

## 1.4.0 (2026-12-01)

Security hardening. **Everyone is signed out once by the upgrade.** The existing API token keeps working; from now on only its hash is stored.

* Sessions last at most 12 hours (configurable 1 to 12) and end when the browser closes. Cookies are HttpOnly, SameSite=Lax and Secure over HTTPS.
* Re-authentication for Settings, Users and integration changes after 15 minutes (configurable); SSO users go back to the IdP with ForceAuthn. SAML sessions also end at the IdP's SessionNotOnOrAfter.
* Server-side session revocation: password, role, access or account changes sign the user out everywhere; new "Sign out other sessions" and "Sign out everywhere" buttons.
* Stored credentials (Cloudflare, IT Glue, Autotask, tunnel, relay, SAML key, session secret) are encrypted with a key kept outside the database (`MAIL_INSITE_SECRET_KEY` or a key file), with a rotation command. Existing values are encrypted on first start. Settings shows when each secret was saved.
* The API token is stored only as a hash and shown once.
* Raw report emails are no longer stored by default. When turned on (Settings, Privacy) they are encrypted, kept 1 to 30 days, admin-only, and can be purged at any time. `STORE_RAW_MESSAGES` is gone.
* Forwarded headers are only trusted from `TRUSTED_PROXIES` (default this host; `cloudflare` adds Cloudflare's ranges).
* Updates on the LXC install only install signed releases: SSH signature over SHA256SUMS plus the tarball's SHA-256, checked before anything is installed. New `scripts/sign-release.sh` and `deploy/keys/README.md`. Existing LXC installs move to 1.4 once with `install.sh --update --unsigned`.
* Separate Cloudflare token for your own zone (the mail domain): delegated reporting records (`<domain>._report._dmarc.<mail domain>`), mail server records and the Let's Encrypt DNS check use it; customer records keep using the customer's token or the customer default. Falls back to the default token when not set.
* Settings is split into tabs: Mail and certificate, Sign-in and SSO, Integrations, Alerts, Privacy and API, Updates.
* Domains list: search box (domain or customer name, filters as you type; press / to jump to it) and sortable columns (domain, customer, policy, messages, pass rates, failures, TLS success, last report). New Customer column.
* Relay mode (Settings, Mail and certificate): DMARC failures from your relays (IPs, ranges, service names such as Mimecast, or reverse DNS suffixes; global and per customer) and mail the receiver marked as forwarded, trusted forwarder or mailing list are left out of pass rates, failure counts and alerts, and shown separately as relayed.
* Time zone setting: every time in the app, alert emails and Autotask tickets is shown in the chosen zone (default: the server's zone, else Pacific/Auckland).
* Fix: purging raw emails with a retention period could fail on SQLite.

## 1.3.0 (2026-12-01)

* DMARC and TLS-RPT monitoring can be switched off per customer and per domain (a domain follows its customer unless set). Switched-off reports are not stored ("ignored" in the ingest log), and the domain is left out of the DNS guide, Cloudflare publishing, DNS problem checks and alerts.
* Updates from the web: Settings, Updates checks GitHub for new versions; on the LXC install "Update now" updates in place with a live log, optionally automatically for new versions.
* Proxmox container script: setup menu with default and advanced settings (ID, host name, password, storage, disk, CPU, RAM, network, VLAN, OS, install type, tunnel token). `--yes` skips it.
* New containers have no root password by default; the Proxmox console logs in as root automatically.
* Time zone and English locale for new containers (defaults from the Proxmox host); `--timezone`, `--locale`.
* Fix: the web app failed to start in a new container ("cannot use a string pattern on a bytes-like object") because PostgreSQL created the database as SQL_ASCII without a locale. The database is now created as UTF-8, the app always talks UTF-8, and `install.sh --update` recreates an empty SQL_ASCII database.
* Fix: cloudflared is installed from Cloudflare's GitHub release package (the apt repository key had changed).
* The first-run setup code is also written to `DATA_DIR/setup-code` (removed when setup completes), so the installers can always show it.
* No more locale warnings during install.

## 1.2.0 (2026-12-01)

* Sender identification: sending IPs named by reverse DNS, network owner and DKIM signer, grouped into known services with a fix for each failing one. New "Sending services" card on domain and customer pages.
* SPF, DKIM, BIMI and MTA-STS checkers (SPF lookup counting and flattening, DKIM key size, BIMI logo and certificate, MTA-STS policy fetch and builder) with JSON endpoints.
* Daily DNS check of every domain with change history (DNS history page per domain).
* Alerts: import errors, job failures, DNS problems and changes, low pass rate, failing senders, TLS failures, missing reports, certificate problems. Alerts page with dismiss.
* Alert delivery by email through an SMTP relay and as Autotask PSA tickets (per-customer company ID, note on resolve), with test buttons.
* Cloudflare Tunnel set up from the setup wizard (new Access step) and Settings; the web process runs the bundled cloudflared connector.

* Docker image published to `ghcr.io/jab-98/mail-insite` (amd64 and arm64) by a GitHub workflow, with a ready-to-run `deploy/docker-compose.yml`.
* Proxmox LXC support: `deploy/proxmox/create-lxc.sh` creates a container and installs the app; `deploy/lxc/install.sh` installs natively on Debian/Ubuntu with systemd services.
* `python -m app.serve` runs the web app on the web port and the Let's Encrypt port in one process.

## 1.1.0 (2026-12-01)

* Multiple users with viewer, editor and admin roles, optionally limited to chosen customers.
* SAML 2.0 single sign-on with IdP group to role mapping and automatic user creation; local sign-in can be turned off.
* My account page for changing your own password. The single admin from 1.0 becomes the first admin user on upgrade.
* Import customers and their Domain Tracker domains from IT Glue, with a preview and a per-customer re-sync.
* Publish missing or outdated DNS records through the Cloudflare API, for customer domains and the mail server, after a preview.
* Optional Cloudflare Tunnel service (`docker compose --profile cloudflare`).
* Let's Encrypt DNS-01 validation through Cloudflare (no port 80 needed).

## 1.0.0 (2026-12-01)

* Built-in receive-only SMTP server with DMARC and TLS-RPT mailboxes, STARTTLS (25) and implicit TLS (465).
* Let's Encrypt certificates with automatic renewal; self-signed fallback.
* DMARC aggregate (XML, zip/gzip) and TLS-RPT (JSON, gzip) report parsing with de-duplication.
* Dashboards per domain and customer; JSON API with token auth.
* Customers with domains and a live DNS setup guide including delegated reporting records.
* DMARC and TLS-RPT record checkers and generators.
* First-run setup wizard, settings page, admin login, branding, light/dark theme.
