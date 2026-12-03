# Security

* The first-run setup wizard requires a one-time code printed to the web container's log.
* The dashboard requires a login; the JSON API accepts a bearer token from the Settings page.
  Failed logins are rate limited per IP.
* Roles (viewer, editor, admin) and per-customer limits are enforced on every request, including the API.
* SAML responses must be signed by the configured IdP certificate, addressed to this app, and answer a
  request this app made in the last 10 minutes (unsolicited IdP-initiated responses are refused).
* IT Glue keys, Cloudflare tokens and other secrets are encrypted in the database with a key kept outside it, and never shown again after saving.
  Give Cloudflare tokens only Zone: Read and DNS: Edit on the zones they need. Back up and protect the database.
* Put the dashboard behind HTTPS (a reverse proxy or Cloudflare Tunnel) when it is reachable from the internet.
* The SMTP server only accepts mail for its two mailboxes and never relays.
* Report attachments are parsed with defusedxml and limits on total size, files per zip and nesting (zip/gzip bombs).
  Reports must name a valid domain; turn off *Add new domains when their reports arrive* once your domains are set up.
* Form posts must come from this site (Origin/Referer check plus SameSite=Lax cookies), and every page sends a
  Content-Security-Policy that forbids framing.
* BIMI and MTA-STS checks only fetch over HTTPS from public addresses, without following redirects.
* On LXC installs, updates install only releases signed with the key in `deploy/keys/allowed_signers`; the root
  update runner never writes into the app's data folder as root.

Please report vulnerabilities privately to the maintainers rather than in a public issue.
