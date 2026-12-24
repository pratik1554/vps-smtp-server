# vps-smtp-server

A production-shaped outbound SMTP relay for a single VPS: authenticated
submission, DKIM signing, per-domain warm-up quotas, bounce and DMARC intake,
signed webhooks, a web dashboard, and a small REST API to manage it all. One
command installs it on a fresh Ubuntu 24.04 server.

It wraps battle-tested mail software instead of reimplementing SMTP: Postfix
does the protocol, queuing and retries, Dovecot verifies credentials, Rspamd
signs DKIM, Caddy provisions certificates, and UFW plus Fail2ban lock the host
down. The Go code in `admin-api/` is the part that does not exist elsewhere: a
Postfix policy service that enforces sender domains and warm-up quotas, a
control agent inside the mail container, and an admin API over both.

## Requirements

Software is the easy part. The server also has to satisfy the receivers:

| Requirement | Why | How to check |
| --- | --- | --- |
| Outbound port 25 open | Without it nothing can be delivered | `./install.sh --preflight` |
| PTR record for the IP | Gmail, Yahoo and Microsoft all require forward and reverse DNS to agree | `dig -x <ip>` |
| IP not on a blacklist | A listed IP is rejected or spam-foldered | preflight checks Spamhaus, SpamCop, Barracuda and PSBL |
| Ubuntu 24.04, 2 vCPU, 2 GB RAM | Rspamd and Postfix are not heavy, but 1 GB is tight | preflight |

Many providers block port 25 by default. If the preflight says it is blocked,
open a support ticket before going further: no configuration can work around
it.

## Install

```bash
git clone <this repository> vps-smtp-server
cd vps-smtp-server

./install.sh --preflight                      # nothing is changed
sudo ./install.sh --domain example.com --acme-email you@example.com
```

The installer checks the host, installs Docker, UFW and Fail2ban, writes `.env`,
builds and starts the stack, registers the domain, creates the first SMTP
account and prints the DNS records to publish. Running it again is safe: tokens
and state are kept.

Then:

```bash
./scripts/generate-dns.sh                     # records to paste into your DNS zone
./scripts/healthcheck.sh                      # verifies DNS, TLS, ports, agent, queue
```

Open `https://smtp-admin.<domain>/` for the dashboard and sign in with
`ADMIN_TOKEN` from `.env`.

The PTR record is not in that list on purpose: it is set in the VPS provider's
control panel, not in DNS.

## What runs

| Port | Service | Purpose |
| --- | --- | --- |
| 25 | Postfix | Inbound bounce notifications and DMARC reports for your own domains. Nothing else is accepted. |
| 587 | Postfix | Submission with STARTTLS, SASL required |
| 465 | Postfix | Submission with implicit TLS, SASL required |
| 80, 443 | Caddy | ACME challenges and the admin API over HTTPS |
| loopback only | admin API (8080), policy service (9090), mail agent (9081), Rspamd milter (11332) | Not reachable from outside |

Three containers, all on the host network so that UFW and Fail2ban apply to
mail traffic directly:

- **mail** — Postfix, Dovecot (authentication only), Rspamd (DKIM signing
  only), rsyslog and the mail agent.
- **admin-api** — the REST API, the Postfix policy service and the state store.
- **caddy** — the only ACME client; the mail agent copies its certificate into
  Postfix and reloads it.

## Dashboard and webhooks

The admin hostname serves a single-page dashboard at `/` with strict CSP and
no external dependencies: health, accounts, domains/DKIM, delivery history,
bounces, suppressions, queue, logs, webhooks and API keys. The operator signs
in with `ADMIN_TOKEN` or a scoped API key; it is kept only in that tab's
`sessionStorage` and sent as a `Bearer` header. The admin API container serves
the dashboard as well as the REST API, policy service and webhook worker.

Webhooks are durable outbox deliveries from SQLite with HMAC-SHA256 signatures,
timestamped signatures, bounded timeouts, exponential-backoff retries, a
dead-letter state with manual retry, and delivery history. Endpoints must be
public HTTPS URLs: SSRF protection validates the URL on save and re-checks
every resolved IP at dial time, disables proxies and never follows redirects.
Events cover message lifecycle, bounces, DMARC, suppressions, domain and DKIM
changes, account changes and API key lifecycle; subscriptions support `*`,
category wildcards (`message.*`) and exact event names. Secrets are shown once
at creation or rotation and omitted from list/detail responses. See
[docs/api.md](docs/api.md) for the API contract and verification example, and
[docs/runbook.md](docs/runbook.md) for day-to-day operation.

## What the policy service enforces

Every recipient passes through the policy service before Postfix accepts it:

- unauthenticated mail may only reach `bounces@`, `dmarc@`, `postmaster@` and
  `abuse@` at your own domains;
- an authenticated account may only use sender domains it is allowed to use,
  and only registered ones;
- the `From:` header must use one of those domains too: Rspamd rejects a
  mismatch after DATA, before the message is DKIM signed;
- an address on the suppression list is refused at submission time;
- per-account and per-domain daily quotas, with a warm-up ramp that starts at
  50 messages and grows by 1.5x per day until it reaches the configured limit;
- mail addressed to your own domains is refused, because this server hosts no
  mailboxes.

The per-message recipient limit (`SMTP_MAX_RECIPIENTS`) is enforced by Postfix
itself, so the third recipient of an over-sized message is refused before the
policy service is even asked.

If the policy service cannot answer, mail is deferred and retried rather than
accepted unchecked.

## Delivery tracking and verified bounces

Every accepted recipient is recorded as a delivery record with its lifecycle
(`submitted` → `queued` → `delivered` / `deferred` / `bounced`), and the
end-of-data policy hook links the Postfix queue id so that results read from
the mail log land on the right record:

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/messages?limit=50
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/messages/<id>/events
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/stats/delivery
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/stats/domains
```

A bounce notification is unauthenticated, so it may only change suppression
state when it can be tied to a message this server actually accepted: either
through the bounce token a client puts in the envelope sender
(`bounces+<token>@<domain>`, taken from the record's `bounce_token`) or by
matching the recipient against recent delivery records of the sending domain
(`BOUNCE_CORRELATION_DAYS`, 30 by default). An unverified bounce is still
stored, with `verified: false`, and never suppresses. Suppressions are scoped
to the sending domain, so one tenant's bounce cannot stop another tenant's mail.

State lives in a single SQLite database (WAL mode) in the state directory; a
state directory written by an older version is imported once on start.

## Repository layout

```text
install.sh, uninstall.sh   host bootstrap and teardown
docker-compose.yml         the three services
config/                    Postfix, Dovecot, Rspamd, Caddy, Fail2ban, rsyslog, logrotate
mail/                      mail container image and entrypoint
caddy/                     Caddy image and Caddyfile generator
admin-api/                 Go module: REST API, policy service, mail agent, webhooks and embedded dashboard
scripts/                   preflight, DNS output, health check, backup, restore, smoke test
docs/                      runbook, API reference, security notes, deliverability guide
```

## Operations

```bash
docker compose ps                      # container state
docker compose logs -f mail            # mail container logs
./scripts/healthcheck.sh               # everything a monitor would check
./scripts/backup.sh                    # state, DKIM keys and .env
./scripts/restore.sh /var/backups/...  # restore from an archive
```

`docs/runbook.md` covers the day-to-day tasks: adding domains and accounts,
rotating passwords and DKIM keys, reading the queue, and interpreting bounces.

## Testing

```bash
# the admin API runs as uid 10001 and needs to own its state directory
mkdir -p /var/lib/vps-smtp/admin
sudo chown 10001:10001 /var/lib/vps-smtp/admin

SMTP_TEST_MODE=true docker compose up -d --build
ADMIN_TOKEN=$(sed -n 's/^ADMIN_TOKEN=//p' .env) \
SINK_DIR=/var/log/vps-smtp/sink \
python3 scripts/smoke-test.py
```

Test mode uses a self-signed certificate, skips ACME and routes all outbound
mail to a sink, so nothing leaves the machine. The smoke test asserts the exact
SMTP reply for every refusal: unauthenticated relay, mail to a mailbox at your
own domain, an envelope sender or `From:` header the account may not use, a
message over the recipient limit, the daily quota, and a suppressed recipient.
It also checks that AUTH is hidden before STARTTLS, that a submitted message is
DKIM signed and that the signature verifies cryptographically (body hash and
RSA signature against the domain's published key), that bounce
suppression only happens for a verified 5.1.1 bounce, that delivery records
reach `delivered` with lifecycle events, that API keys are scoped and
revocable, and that the dashboard, webhook management, safe URL rejection and
webhook worker retry bookkeeping work. CI runs the same test on every push, followed by
`scripts/test-recovery.sh`, which exercises backup, restore, rollback and
restart recovery against the live stack (`sudo` is required).

Useful variables: `SMOKE_DOMAIN`, `SMOKE_SECOND_DOMAIN`, `SMOKE_RECIPIENT_DOMAIN`
(must have a real MX record, which is why it defaults to `gmail.com`) and
`SMOKE_MAX_RECIPIENTS`, which must match the container's `SMTP_MAX_RECIPIENTS`.

## Known limitations

- Only a confirmed 5.1.1 "user unknown" bounce suppresses an address. Other
  permanent failures (mailbox full, policy rejection) are recorded and stay
  mailable, because they can be fixed.
- Intake mail is stored unfiltered and pruned after `RETENTION_DAYS` (30 by
  default); the admin API is rate limited per client IP
  (`API_RATE_LIMIT_PER_MINUTE`, 300 by default).
- There is no inbound spam filtering and no mailbox hosting. This is a relay.
- IPv6 is off by default; enable it only with a matching IPv6 PTR record.

## License

Apache License 2.0. See [LICENSE](LICENSE).
