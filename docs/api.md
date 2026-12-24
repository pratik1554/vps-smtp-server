# Admin API reference

The API listens on loopback and is published by Caddy over HTTPS. Every
endpoint except `GET /livez` requires the admin bearer token:

```
Authorization: Bearer <ADMIN_TOKEN>
```

The token is in `.env` on the server. Requests are JSON; errors are
`{"error": "..."}` with a meaningful status code.

## Dashboard

The same hostname serves an embedded single-page dashboard at `/` (assets
under `/assets/`). It is static HTML, CSS and JavaScript with no external
dependencies and a strict Content-Security-Policy. The operator enters the
admin token (or a scoped API key) in the browser; the dashboard sends it only
as a Bearer header and keeps it in that tab's `sessionStorage`, never in a URL
or `localStorage`. The static files require no authentication, while every API
request they make is authenticated and scope-checked exactly like any other
client.

`GET /v1/me` describes the caller without revealing the token:

```json
{"name": "admin token", "scopes": ["read", "write", "admin"], "api_key": false}
```

An API key returns `api_key: true`, its `key_id`, its name and its scopes. The
dashboard uses this to disable actions the current token cannot perform.

## Health and metrics

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/livez` | Liveness only. No authentication, no details. |
| `GET` | `/healthz` | Full health: agent checks, last reconciliation, DKIM key status, disk usage and a `webhooks` summary. `status` is `ok` or `degraded`. |
| `GET` | `/metrics` | Prometheus text format: policy decisions, record counts, webhook endpoint/delivery gauges and disk usage (`vpssmtp_disk_used_percent`, `vpssmtp_disk_free_bytes`). |
| `POST` | `/v1/sync` | Force a reconciliation with the mail agent. |
| `GET` | `/v1/me` | Current credential name, type and scopes. |

`/healthz` answers `200` even when degraded, so that a monitor can read the
detail instead of only the status code. The agent's `checks` include
`disk-queue`, `disk-log` and `disk-dkim`; its `disks` list and the admin's
`disk` object carry `used_percent`, `free_bytes` and `total_bytes`. A check
fails when the filesystem reaches `DISK_WARN_PERCENT` (85 by default).

## Accounts

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/users` | List accounts with today's usage. |
| `POST` | `/v1/users` | Create an account. Returns the password once. |
| `PUT` | `/v1/users/{username}` | Update `domains`, `daily_limit` or `enabled`. Only the fields present are changed. |
| `DELETE` | `/v1/users/{username}` | Delete an account. |
| `POST` | `/v1/users/{username}/password` | Rotate the password. Optional body `{"password": "..."}`; otherwise one is generated. |

```bash
curl -X POST $API/v1/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"username": "invoices@example.com", "domains": ["example.com"], "daily_limit": 200}'
```

```json
{
  "username": "invoices@example.com",
  "domains": ["example.com"],
  "daily_limit": 200,
  "enabled": true,
  "created_at": "2026-12-23T10:00:00Z",
  "updated_at": "2026-12-23T10:00:00Z",
  "usage_today": 0,
  "password": "k3Jd8..."
}
```

Usernames must be email addresses. Passwords are at least 12 and at most 72
bytes, and are stored as bcrypt hashes.

## Domains and DKIM

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/domains` | List domains with keys, quota, today's usage and the limit that applies now. |
| `POST` | `/v1/domains` | Register a domain and create its first DKIM key. |
| `GET` | `/v1/domains/{domain}` | One domain. |
| `DELETE` | `/v1/domains/{domain}` | Remove a domain and its keys from the record. |
| `PUT` | `/v1/domains/{domain}/quota` | Set `daily_limit`, `ramp_start`, `ramp_growth`, `ramp_cap`. |
| `GET` | `/v1/domains/{domain}/dns` | The records to publish, with notes. |
| `GET` | `/v1/domains/{domain}/verify` | Look the records up in DNS and compare them with what this server signs with. |
| `POST` | `/v1/domains/{domain}/dkim/prepare` | Create a new key without switching signing to it. |
| `POST` | `/v1/domains/{domain}/dkim/activate` | Switch signing to the prepared key. |

`POST /v1/domains` accepts an optional `selector` and an optional `quota`
object; without a quota the defaults from `.env` apply.

Each key carries a `status` from the last reconciliation: `ok`, `missing` (the
private key is not on disk) or `mismatch` (the key on disk does not match the
record that was published). Anything other than `ok` means mail from that
domain is not being signed correctly.

## Queue and logs

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/queue` | The Postfix queue, as `postqueue -j` reports it. |
| `DELETE` | `/v1/queue/{id}` | Delete one message. |
| `POST` | `/v1/queue/flush` | Ask Postfix to retry everything now. |
| `GET` | `/v1/logs?lines=200` | The last lines of the mail log (maximum 5000). |

## Delivery tracking

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/messages?domain=&account=&status=&limit=` | Delivery records, newest first. Each has `status` (`submitted`, `queued`, `delivered`, `deferred`, `bounced`), `queue_id` and a `bounce_token`. |
| `GET` | `/v1/messages/{id}` | One delivery record. |
| `GET` | `/v1/messages/{id}/events` | The lifecycle events of one record. |
| `GET` | `/v1/stats/delivery?days=7` | Counts by status over the period. |
| `GET` | `/v1/stats/domains?days=7` | Per-domain submitted/delivered/deferred/bounced counts. |

## Inbound mail

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/inbound` | Every message that reached the intake, newest first. |
| `GET` | `/v1/inbound/{id}/raw` | The stored raw message of an intake record. |
| `GET` | `/v1/bounces` | Parsed delivery status notifications. Each failure has `status`, `hard`, `category` (`user_unknown`, `permanent`, `temporary`, `unknown`), `suppress`, `verified` and `message_id`. |
| `GET` | `/v1/suppressions?domain=` | Suppressed addresses, optionally for one sending domain. |
| `POST` | `/v1/suppressions` | Add a suppression by hand: `{"domain": "...", "email": "...", "reason": "..."}`. |
| `DELETE` | `/v1/suppressions/{email}?domain=` | Remove an address from the suppression list (all domains without `domain`). |
| `GET` | `/v1/dmarc/reports` | Metadata of the DMARC aggregate reports received. |

A bounce failure only suppresses an address when it was verified against a
delivery record of that sending domain; otherwise it is stored with
`verified: false` and changes nothing.

`POST /internal/v1/inbound` is the endpoint the mail agent uses to hand over an
intake message. It is authenticated with the `INTERNAL_TOKEN` header rather
than the admin token and is not meant for direct use.

## Webhooks

Webhooks deliver signed JSON events to HTTPS endpoints from a durable SQLite
outbox. Events are fanned out to every enabled endpoint whose subscription
matches; matching patterns are `*`, a category wildcard such as `message.*`, or
an exact event name. `GET /v1/webhook-events` returns the catalogue with
descriptions.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/webhook-events` | Supported event types and their categories. |
| `GET` | `/v1/webhooks` | List endpoints (signing secrets are never returned). |
| `POST` | `/v1/webhooks` | Create an endpoint: `{"name": "...", "url": "https://...", "events": ["message.delivered", "bounce.*"], "description": "...", "enabled": true}`. The response includes `secret` once. |
| `GET` | `/v1/webhooks/{id}` | One endpoint, without its secret. |
| `PUT` | `/v1/webhooks/{id}` | Change `name`, `url`, `events`, `description` or `enabled`; only fields present are changed. |
| `DELETE` | `/v1/webhooks/{id}` | Delete an endpoint and its delivery history. |
| `POST` | `/v1/webhooks/{id}/rotate-secret` | Generate a new signing secret; returned once. |
| `POST` | `/v1/webhooks/{id}/test` | Queue a `webhook.test` event for the endpoint. |
| `GET` | `/v1/webhook-deliveries?webhook_id=&status=&limit=` | Recent deliveries (`pending`, `succeeded` or `dead`), newest first. |
| `GET` | `/v1/webhook-deliveries/{id}` | One delivery with its exact payload and attempt history. |
| `POST` | `/v1/webhook-deliveries/{id}/retry` | Reset a delivery and send it again. |

Event types are `message.submitted`, `message.queued`, `message.delivered`,
`message.deferred`, `message.bounced`, `bounce.received`, `dmarc.received`,
`suppression.created`, `suppression.deleted`, `domain.created`,
`domain.updated`, `domain.deleted`, `domain.dkim.prepared`,
`domain.dkim.rotated`, `user.created`, `user.updated`, `user.deleted`,
`api_key.created`, `api_key.deleted` and `webhook.test`. Account and API key
events never contain passwords, SMTP hashes or API tokens.

Every request carries:

```
Content-Type: application/json
User-Agent: vps-smtp-server-webhook/1.0
X-VPS-SMTP-Event: message.delivered
X-VPS-SMTP-Event-ID: evt_...
X-VPS-SMTP-Delivery: dlv_...
X-VPS-SMTP-Attempt: 1
X-VPS-SMTP-Timestamp: 1798113600
X-VPS-SMTP-Signature: t=1798113600,v1=<hex hmac-sha256>
```

The envelope body is:

```json
{
  "id": "evt_...",
  "type": "message.delivered",
  "created_at": "2026-12-24T12:00:00Z",
  "data": { "message": { "...": "..." }, "detail": "250 2.0.0 OK" }
}
```

The signature is `HMAC-SHA256(secret, "<timestamp>.<raw request body>")`,
hex-encoded. `id` is stable across retries so receivers can deduplicate;
`X-VPS-SMTP-Delivery` identifies the queued delivery and `X-VPS-SMTP-Attempt`
counts attempts. Verify the signature in constant time and reject timestamps
older than your replay tolerance (for example five minutes):

```python
import hashlib, hmac, time

def verify_webhook(secret: str, header: str, body: bytes, tolerance: int = 300) -> bool:
    parts = dict(part.split("=", 1) for part in header.split(","))
    timestamp = int(parts.get("t", "0"))
    if abs(time.time() - timestamp) > tolerance:
        return False
    expected = hmac.new(
        secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))
```

Delivery rules:

- Only `https://` URLs without credentials or fragments are accepted.
- The hostname must be fully qualified and public. Loopback, private,
  link-local, carrier-grade NAT, multicast and documentation IP ranges are
  rejected when the endpoint is saved and again after DNS resolution
  immediately before every dial; redirects and proxy environment variables are
  not used. Response bodies are read only up to a small limit.
- A 2xx response succeeds. Anything else (including 3xx) is a failed attempt.
  Failures back off exponentially (`WEBHOOK_RETRY_BASE` × 2^(attempt-1), capped
  at `WEBHOOK_RETRY_MAX`) until `WEBHOOK_MAX_ATTEMPTS` then become `dead`.
  `POST /v1/webhook-deliveries/{id}/retry` resets a delivery for a fresh set of
  attempts. `WEBHOOK_TIMEOUT` limits each attempt. Defaults are 10s, 8
  attempts, 15s and 6h.
- Pending and finished deliveries follow `RETENTION_DAYS` pruning. Disabling
  an endpoint pauses its queued deliveries; deleting it removes them.

Reading endpoints, event types and deliveries needs `read`; creating, updating,
rotating, testing, deleting and retrying need `write`.

## API keys

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/api-keys` | Scoped API keys (never the token itself). |
| `POST` | `/v1/api-keys` | Issue a key: `{"name": "...", "scopes": ["read"]}`. The token is returned once. |
| `DELETE` | `/v1/api-keys/{id}` | Revoke a key. |

Scopes are `read`, `write` (implies `read`) and `admin` (implies both, and is
required for key management). The `ADMIN_TOKEN` keeps full access.

## Status codes

| Code | Meaning |
| --- | --- |
| `200`, `201`, `202`, `204` | Success (`202` means accepted asynchronously, for queue flush, test webhooks and retries) |
| `400` | Invalid input, or the mail agent refused the request |
| `401` | Missing or wrong bearer token |
| `403` | The API key does not have the scope this endpoint needs |
| `404` | No such account, domain, message or suppression |
| `409` | The record already exists, or the state does not allow the operation |
| `429` | Rate limit exceeded for this client IP (see `API_RATE_LIMIT_PER_MINUTE`); honour `Retry-After` |
| `502` | The mail agent is unreachable; the change was stored and will be retried |
