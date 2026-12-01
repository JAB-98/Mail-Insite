# Changelog

## Unreleased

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
