# Runbook

Every command assumes you are in the repository directory on the server. The
admin token is in `.env`:

```bash
export ADMIN_TOKEN=$(sed -n 's/^ADMIN_TOKEN=//p' .env)
export API=https://smtp-admin.example.com
```

Run the API calls from a machine that can reach the admin hostname. On the
server itself you can use `http://127.0.0.1:8080` instead of `$API`.

## Dashboard

Open `https://smtp-admin.example.com/` (the admin hostname from `.env`) and
sign in with `ADMIN_TOKEN` (or a scoped API key). The dashboard is served by
the admin API itself; it shows health, delivery records, bounces, queue, logs
and lets you manage accounts, domains, quotas, DKIM rotation, suppressions,
webhooks and API keys within the token's scopes.

The token stays in the browser tab's `sessionStorage` and is sent only as a
`Bearer` header. Closing the tab signs out. Use a read-only key on a shared
monitoring screen if you do not want that browser to be able to change state.

## Webhooks

Create an endpoint with the dashboard (Webhooks → New webhook) or the API:

```bash
curl -X POST $API/v1/webhooks \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"billing","url":"https://hooks.example.com/vps-smtp","events":["message.delivered","bounce.*","suppression.*"]}'
```

The response includes a `whsec_...` signing secret exactly once; store it in
the receiver. Use `*` for every event or category wildcards such as
`message.*`; `GET /v1/webhook-events` lists every event type. Save the secret
before leaving the dialog, verify `X-VPS-SMTP-Signature` against the raw
request body as shown in [api.md](api.md), and treat `X-VPS-SMTP-Event-ID` as
the idempotency key.

Use **Test** (or `POST /v1/webhooks/<id>/test`) to enqueue a `webhook.test`
event, then watch the delivery table on the Webhooks page:

- `pending`: queued or retrying with exponential backoff; the table shows the
  next attempt time and last error.
- `dead`: all `WEBHOOK_MAX_ATTEMPTS` attempts failed. Fix the receiver or URL
  and press **Retry** (`POST /v1/webhook-deliveries/<id>/retry`).
- `succeeded`: the receiver returned a 2xx response.

Click **Details** on a delivery to see the exact JSON payload and every
attempt. Delivery secrets are never listed again; if one leaks, rotate it
with **Rotate secret** and update the receiver immediately. Webhook targets
must be public HTTPS URLs — private addresses, localhost and redirects are
blocked deliberately. Tune `WEBHOOK_TIMEOUT`, `WEBHOOK_MAX_ATTEMPTS`,
`WEBHOOK_RETRY_BASE` and `WEBHOOK_RETRY_MAX` in `.env` if your receiver needs a
different retry profile, then `docker compose up -d admin-api`.

## Add a sending domain

```bash
curl -X POST $API/v1/domains \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"domain": "example.com"}'
```

The response contains the DKIM key. Publish the records it lists:

```bash
./scripts/generate-dns.sh example.com
```

Wait for DNS to propagate, then confirm the records are correct:

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/domains/example.com/verify
```

Every check should report `"ok": true`. The PTR check only passes once the
provider has set the reverse record.

## Add an SMTP account

```bash
curl -X POST $API/v1/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"username": "invoices@example.com", "domains": ["example.com"], "daily_limit": 200}'
```

The password is in the response and is shown exactly once. An empty `domains`
list lets the account use any registered domain.

Change an account without touching its password:

```bash
curl -X PUT $API/v1/users/invoices@example.com \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"daily_limit": 500, "enabled": true}'
```

## Rotate a password

```bash
curl -X POST $API/v1/users/invoices@example.com/password \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

Omit the body to have a password generated. The new password is returned once.
Rotate immediately if a credential may have leaked, and check the suppression
and bounce lists for signs of abuse.

## Rotate DKIM keys

Rotation is two-phase so that mail is never signed with a key that DNS does not
know yet.

```bash
# 1. create a new key and print its record
curl -X POST $API/v1/domains/example.com/dkim/prepare \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# 2. publish that record, then confirm it is visible
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/domains/example.com/verify

# 3. switch signing to the new key
curl -X POST $API/v1/domains/example.com/dkim/activate \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

The old key stays on disk and in the domain record for reference. Keep the old
DNS record published for a few days after activating, so that messages already
in flight still verify.

## Quotas and warm-up

```bash
curl -X PUT $API/v1/domains/example.com/quota \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"daily_limit": 2000, "ramp_start": 50, "ramp_growth": 1.5, "ramp_cap": 2000}'
```

`GET /v1/domains/example.com` shows the limit that applies today and how much of
it has been used. See [deliverability.md](deliverability.md) before raising
limits on a new IP.

## The queue

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/queue
curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/queue/<queue-id>
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/queue/flush
```

A growing deferred queue usually means a receiving domain is rate limiting or
blocking you. Read the `delay_reason` of the queued recipients before flushing:
flushing repeatedly makes a bad situation worse.

## Logs

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" "$API/v1/logs?lines=200"
docker compose logs -f mail
tail -f /var/log/vps-smtp/mail.log
```

The mail log is what Fail2ban reads, and it is rotated by logrotate with
`copytruncate`.

## Bounces, suppressions and DMARC

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/bounces?limit=50
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/suppressions?limit=50
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/dmarc/reports?limit=20
curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/suppressions/user@example.com
```

Removing a suppression is the right move after the address has been fixed or
when it was added by mistake. Only a confirmed 5.1.1 "user unknown" bounce that
was verified against a message this server accepted adds an address; a 5.2.2
mailbox-full or 5.7.1 policy rejection is recorded in `/v1/bounces` with
`suppress: false`, and a notification for a recipient that was never mailed is
recorded with `verified: false`. Both leave the address mailable. Add a
suppression by hand with
`POST /v1/suppressions {"domain": "...", "email": "...", "reason": "..."}`.

## Delivery tracking

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/messages?limit=50
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/messages/<id>/events
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/stats/delivery
curl -H "Authorization: Bearer $ADMIN_TOKEN" $API/v1/stats/domains
```

A record that stays `submitted` means the end-of-data policy query or the mail
log is not reaching the admin API; check `docker compose logs -f admin-api`.
Delivery history, intake records and audit lines are pruned after
`RETENTION_DAYS` (30 by default).

## API keys

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"monitoring","scopes":["read"]}' $API/v1/api-keys
```

The token is shown once. Use `read` for dashboards and monitoring, `write` for
automation that must change state, and `admin` only for key management.

## Backup and restore

```bash
sudo ./scripts/backup.sh
sudo ./scripts/restore.sh /var/backups/vps-smtp/vps-smtp-<timestamp>.tar.gz
```

The admin API keeps its state in SQLite (WAL mode). `backup.sh` does not copy
the live database files: it runs `smtp-admin snapshot` inside the admin
container, which uses SQLite `VACUUM INTO` to take a transactionally consistent
snapshot (including transactions still in the WAL) while the stack is running.
If the stack is stopped, a one-off container takes the same snapshot. The rest
of the state (`mail/`, `dkim/`, `.env`) is copied as-is.

The backup is written atomically with a `.sha256` checksum beside it, which
restore verifies before touching anything. The archive contains `.env`, so it
holds the admin and agent tokens. Store it somewhere only root can read, or
encrypt it:

```bash
sudo BACKUP_PASSPHRASE='<long passphrase>' ./scripts/backup.sh
sudo BACKUP_PASSPHRASE='<same passphrase>' ./scripts/restore.sh /var/backups/vps-smtp/vps-smtp-<timestamp>.tar.gz.enc
```

Restore verifies and stages the archive before stopping the stack. It refuses
to continue if the checksum fails or the stack cannot be stopped, and if the
swap or `docker compose up` fails it rolls back: the previous state directories
and `.env` are put back and the previous stack is started again. The destination
directory is taken from the `DATA_DIR` recorded in the archived `.env`, so
restoring onto a host with a different layout still lands in the right place.

`scripts/test-recovery.sh` exercises all of this end to end on a running test
stack: a backup while the stack is stopped and one while it is writing, plain
and encrypted archives, a corrupted archive being refused, a fault injected
after the swap (which must roll back), restore from the encrypted archive and
recovery across a restart. CI runs it after the smoke test.

## Monitoring, metrics and disk alerts

`GET /healthz` reports `ok` or `degraded`; the mail agent checks Postfix, the
Dovecot auth socket, the Rspamd milter, the TLS certificate and the filesystems
behind the queue, log and DKIM directories, while the admin API checks its own
state filesystem. When a filesystem reaches `DISK_WARN_PERCENT` (85 by
default), the corresponding `disk-*` check fails and `/healthz` turns
`degraded`. The disk checks carry the used percentage and free space, and
`/metrics` exports:

```text
vpssmtp_disk_used_percent{path="/var/lib/vps-smtp/admin"} 12.3
vpssmtp_disk_free_bytes{path="/var/lib/vps-smtp/admin"} 42123415552
vpssmtp_disk_used_percent{path="/var/spool/postfix"} 4.1
vpssmtp_disk_used_percent{path="/var/log/mail"} 9.8
vpssmtp_disk_used_percent{path="/var/lib/rspamd/dkim"} 3.2
```

Example Prometheus alert rule (the metric paths are inside the containers; use
a `/healthz` blackbox probe to alert on `status != ok` as well):

```yaml
groups:
  - name: vps-smtp
    rules:
      - alert: VpsSmtpDiskAlmostFull
        expr: vpssmtp_disk_used_percent{job="vps-smtp"} >= 85
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "vps-smtp filesystem {{ $labels.path }} is {{ $value }}% full"
```

Use a read-scoped API key for Prometheus (`POST /v1/api-keys` with
`{"name": "prometheus", "scopes": ["read"]}`); the key is shown once.

## Upgrade

```bash
git pull
docker compose build
docker compose up -d
./scripts/healthcheck.sh
```

The mail queue and DKIM keys live on volumes and survive a rebuild.

## When something is wrong

| Symptom | Where to look |
| --- | --- |
| Submission is refused with 450 | The daily quota was reached; `GET /v1/domains/<d>` shows usage |
| Submission is refused with 550 about the sender domain | The account may not use that domain, or the domain is not registered |
| Mail leaves unsigned | `GET /healthz` shows the DKIM key status; the agent reports `missing` or `mismatch` |
| TLS errors on 587 | The certificate is still self-signed; Caddy has not delivered one. Check `docker compose logs caddy` |
| Nothing reaches Gmail | `./scripts/healthcheck.sh`, then the PTR and SPF checks in its output |
| Health says `degraded` with a `disk-*` check | A filesystem crossed `DISK_WARN_PERCENT`; free space on the queue, log, DKIM or state volume |
| Fail2ban bans a legitimate host | `fail2ban-client status vps-smtp-sasl`, then `fail2ban-client set vps-smtp-sasl unbanip <ip>` |
