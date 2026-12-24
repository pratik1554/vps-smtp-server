# Runbook

Every command assumes you are in the repository directory on the server. The
admin token is in `.env`:

```bash
export ADMIN_TOKEN=$(sed -n 's/^ADMIN_TOKEN=//p' .env)
export API=https://smtp-admin.example.com
```

Run the API calls from a machine that can reach the admin hostname. On the
server itself you can use `http://127.0.0.1:8080` instead of `$API`.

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

The backup is written atomically with a `.sha256` checksum beside it, which
restore verifies before touching anything. The archive contains `.env`, so it
holds the admin and agent tokens. Store it somewhere only root can read, or
encrypt it:

```bash
sudo BACKUP_PASSPHRASE='<long passphrase>' ./scripts/backup.sh
sudo BACKUP_PASSPHRASE='<same passphrase>' ./scripts/restore.sh /var/backups/vps-smtp/vps-smtp-<timestamp>.tar.gz.enc
```

Restore stops the stack first and refuses to continue if it cannot, then
places the state under the `DATA_DIR` recorded in the archived `.env`.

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
| Fail2ban bans a legitimate host | `fail2ban-client status vps-smtp-sasl`, then `fail2ban-client set vps-smtp-sasl unbanip <ip>` |
