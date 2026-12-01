# Security

* The first-run setup wizard requires a one-time code printed to the web container's log.
* The dashboard requires a login; the JSON API accepts a bearer token from the Settings page.
  Failed logins are rate limited per IP.
* Put the dashboard behind HTTPS (e.g. a reverse proxy) when it is reachable from the internet.
* The SMTP server only accepts mail for its two mailboxes and never relays.
* Report attachments are parsed with size limits (zip/gzip bombs) and defusedxml.

Please report vulnerabilities privately to the maintainers rather than in a public issue.
