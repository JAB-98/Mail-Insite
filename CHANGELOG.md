# Changelog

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
