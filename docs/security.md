# Security notes

## What this server is for

It accepts authenticated submissions from your applications and delivers them
to the internet, and it accepts a narrow class of inbound mail (bounce
notifications, DMARC reports, mail to postmaster@ and abuse@) for the domains
you register. It hosts no mailboxes and is not an open relay.

## Decisions worth knowing about

**Host networking.** Docker's bridge port publishing bypasses UFW, so a
published port stays reachable even when the firewall says otherwise. With
`network_mode: host` the mail ports are bound by the container process itself
and UFW and Fail2ban apply to them directly. The cost is that the containers
share the host network namespace.

**Rspamd instead of OpenDKIM.** OpenDKIM has three unpatched vulnerabilities
with public exploits (CVE-2026-100888, CVE-2026-100889, CVE-2026-101277) and
its vendor has not responded. Rspamd is actively maintained and signs in the
same milter role. It is configured to sign and to enforce one rule: a settings
block limits authenticated mail to the DKIM signing symbol plus the
`FROM_AUTH_DOMAIN` prefilter, and its action thresholds are pushed out of reach
so its own scoring can never reject or mark a message.

**The From: header is authorized before signing.** The policy service checks
the envelope sender against the account's domains at RCPT time. The MIME
`From:` header is checked by the `FROM_AUTH_DOMAIN` Rspamd rule after DATA and
before DKIM signing: the mail agent renders `/etc/rspamd/from_auth.map` with
one line per enabled account (`username domain1,domain2`), and the rule rejects
the message when the authenticated user is unknown, has no allowed domain, or
any `From:` address is outside those domains (an exact domain or a subdomain of
one). Rspamd watches the map file, so no service reload is needed. As a second
line of defense `dkim_signing.conf` sets `allow_hdrfrom_mismatch = false` and
`allow_username_mismatch = false`, so a mismatch can never be signed even if
the rule were disabled.

**Fail closed on policy errors.** If the policy service does not answer, Postfix
defers the message (`smtpd_policy_service_default_action = 451`). Mail is
retried rather than accepted without the sender-domain and quota checks.

**Bounces are verified before they suppress.** A delivery status notification
arrives unauthenticated, so anyone who can reach `bounces@<domain>` could
otherwise suppress an arbitrary address. A failure only changes suppression
state when it is tied to a delivery record this server created for that
recipient and sending domain: through the bounce token in the envelope sender
(`bounces+<token>@<domain>`) or by matching recent delivery records within
`BOUNCE_CORRELATION_DAYS`. Unverified failures are stored with
`verified: false` and suppress nothing, and suppressions are scoped to the
sending domain.

**Scoped API keys.** The admin token keeps full access; additional API keys
carry `read`, `write` or `admin` scopes, are stored as SHA-256 hashes and are
shown once at creation. A read-only key cannot change accounts, domains or
suppressions.

**Dashboard.** The embedded dashboard is static HTML/CSS/JS served by the admin
API with no external dependencies, no inline scripts or styles, and a strict
`Content-Security-Policy` (`default-src 'self'`, `frame-ancestors 'none'`, no
`unsafe-inline`). Static assets require no authentication and contain no data;
the token is entered in the browser, sent only as a `Bearer` header, and kept
in that tab's `sessionStorage` so closing the tab signs out. No server-side
session or cookie exists to steal via CSRF, and Caddy still adds HSTS and
anti-framing headers.

**Webhooks are SSRF-safe and signed.** Endpoint URLs must be HTTPS without
credentials or fragments; hostnames must be fully qualified and public.
Loopback, private, link-local, carrier-grade NAT, multicast and documentation
ranges are rejected when saved and re-checked against every resolved address
immediately before dialing, with HTTP proxies disabled and redirects treated
as failures. This also prevents DNS rebinding and metadata-service access.
Secrets are generated server-side, shown once at creation or rotation, omitted
from all list/detail responses and stored in the 0600 SQLite state database.
Each attempt is signed with HMAC-SHA256 over the timestamp and raw body, has a
timeout and bounded response read, and fails into a durable retry queue with
exponential backoff and a dead-letter state that operators can retry manually.

**No AUTH on port 25.** Authentication is disabled globally and enabled only on
587 and 465, and `smtpd_tls_auth_only` keeps credentials off unencrypted
connections.

**Credentials.** Passwords are bcrypt hashes (cost 12) written by the agent
into a Dovecot password file with mode 0600. The admin API never stores or
returns a password after the create or rotate call.

**Tokens.** Three separate secrets: the admin token for the API, an agent token
for the control channel, and an internal token for the intake. The agent, the
policy service and the API listen on loopback only.

**No Docker socket.** The admin API never talks to the Docker daemon. The
agent runs inside the mail container and performs the Postfix operations
itself, so nothing outside that container can run commands as the MTA.

**Pipe transport credentials.** Postfix runs pipe commands with a minimal
environment, so the intake transports get the agent and internal tokens through
`export_environment`, with a fallback file at `/etc/vps-smtp/agent.env` owned by
`nobody` with mode 0600 (the transports run as `nobody`). Only the delivery
agent needs these values, and only inside the mail container.

**Least privilege.** The admin API runs as an unprivileged user with all
capabilities dropped and `no-new-privileges`. The mail container runs as root
because Postfix and Dovecot require it.

**Chroot disabled.** Postfix services run unchrooted inside the container. The
container is the isolation boundary, and this keeps certificate, map and SASL
socket paths identical for every daemon.

**Brute force.** Failed authentication is slowed by Postfix's error sleep and
Dovecot's failure delay, and banned by Fail2ban. The relay-abuse jail only
matches "Relay access denied", so a legitimate sender whose bounce notification
we reject is never banned. The admin API additionally rate limits each client
IP (`API_RATE_LIMIT_PER_MINUTE`), so a guessed or stolen token cannot be used
to hammer it; the limit can be combined with restricting the API to a source
network via `install.sh --allow-cidr`.

## Known gaps

- **No inbound filtering.** Mail that reaches the intake addresses is stored,
  not scanned. Records are pruned after `RETENTION_DAYS` (30 by default).
- **Fail2ban's default ban action** uses iptables. On a host that has moved
  entirely to nftables, adjust `banaction` in `jail.local`.

## Reporting a problem

If you find a vulnerability in this project, please report it privately to the
maintainer rather than through a public issue.
