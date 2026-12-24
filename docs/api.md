# Admin API reference

The API listens on loopback and is published by Caddy over HTTPS. Every
endpoint except `GET /livez` requires the admin bearer token:

```
Authorization: Bearer <ADMIN_TOKEN>
```

The token is in `.env` on the server. Requests are JSON; errors are
`{"error": "..."}` with a meaningful status code.

## Health and metrics

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/livez` | Liveness only. No authentication, no details. |
| `GET` | `/healthz` | Full health: agent checks, last reconciliation, DKIM key status. `status` is `ok` or `degraded`. |
| `GET` | `/metrics` | Prometheus text format: policy decisions and record counts. |
| `POST` | `/v1/sync` | Force a reconciliation with the mail agent. |

`/healthz` answers `200` even when degraded, so that a monitor can read the
detail instead of only the status code.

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

## Inbound mail

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/inbound` | Every message that reached the intake, newest first. |
| `GET` | `/v1/bounces` | Parsed delivery status notifications. Each failure has `status`, `hard`, `category` (`user_unknown`, `permanent`, `temporary`, `unknown`) and `suppress`. |
| `GET` | `/v1/suppressions` | Addresses suppressed by a confirmed 5.1.1 bounce. |
| `DELETE` | `/v1/suppressions/{email}` | Remove an address from the suppression list. |
| `GET` | `/v1/dmarc/reports` | Metadata of the DMARC aggregate reports received. |

`POST /internal/v1/inbound` is the endpoint the mail agent uses to hand over an
intake message. It is authenticated with the `INTERNAL_TOKEN` header rather
than the admin token and is not meant for direct use.

## Status codes

| Code | Meaning |
| --- | --- |
| `200`, `201`, `202`, `204` | Success |
| `400` | Invalid input, or the mail agent refused the request |
| `401` | Missing or wrong bearer token |
| `404` | No such account, domain or suppression |
| `409` | The record already exists, or the state does not allow the operation |
| `429` | Rate limit exceeded for this client IP (see `API_RATE_LIMIT_PER_MINUTE`); honour `Retry-After` |
| `502` | The mail agent is unreachable; the change was stored and will be retried |
