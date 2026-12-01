# Security

* The first-run setup wizard requires a one-time code printed to the web container's log.
* The dashboard requires a login; the JSON API accepts a bearer token from the Settings page.
  Failed logins are rate limited per IP.
* Roles (viewer, editor, admin) and per-customer limits are enforced on every request, including the API.
* SAML responses must be signed by the configured IdP certificate, addressed to this app, and answer a
  request this app made in the last 10 minutes (unsolicited IdP-initiated responses are refused).
* IT Glue keys and Cloudflare tokens are stored in the database and never shown again after saving.
  Give Cloudflare tokens only Zone: Read and DNS: Edit on the zones they need. Back up and protect the database.
* Put the dashboard behind HTTPS (a reverse proxy or Cloudflare Tunnel) when it is reachable from the internet.
* The SMTP server only accepts mail for its two mailboxes and never relays.
* Report attachments are parsed with size limits (zip/gzip bombs) and defusedxml.

Please report vulnerabilities privately to the maintainers rather than in a public issue.
