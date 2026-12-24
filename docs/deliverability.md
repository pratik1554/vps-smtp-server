# Deliverability

Software can be perfect and mail can still land in the spam folder. This
document covers what has to be true outside the server.

## The records

`./scripts/generate-dns.sh` prints the exact records for a domain. They are:

| Record | Value | Why |
| --- | --- | --- |
| `A` for `mail.example.com` | your public IP | The address receivers connect to and check against your PTR record |
| `MX` for `example.com` | `10 mail.example.com` | Where bounce notifications and DMARC reports are delivered |
| `TXT` for `example.com` | `v=spf1 mx ip4:<ip> -all` | Declares that only this server may send as the domain |
| `TXT` for `<selector>._domainkey.example.com` | the DKIM public key | Verifies the signature on every message |
| `TXT` for `_dmarc.example.com` | `v=DMARC1; p=none; rua=mailto:dmarc@example.com` | Tells receivers what to do when SPF and DKIM do not align |

The PTR record is not in DNS. It is set in the VPS provider's control panel and
must resolve the public IP back to `mail.example.com`. Gmail, Yahoo and
Microsoft all require forward and reverse DNS to agree, and a mismatch is one
of the most common reasons for silent delivery failure.

## What the receivers require

As of late 2026:

- **Gmail** requires TLS, valid forward and reverse DNS, and SPF or DKIM for
  every sender. Above 5,000 messages a day to Gmail it also requires both SPF
  and DKIM, a DMARC record (p=none is enough), alignment between the From:
  domain and the SPF or DKIM domain, a spam rate under 0.3% in Postmaster
  Tools, and one-click unsubscribe for marketing mail.
- **Yahoo** requires SPF or DKIM for everyone and both plus DMARC for bulk
  senders, with a working unsubscribe mechanism for marketing mail.
- **Microsoft** rejects mail from domains sending more than 5,000 messages a
  day to Outlook.com that do not pass SPF and DKIM with at least p=none DMARC.
  The rejection is `550 5.7.515`.

This stack satisfies the authentication, alignment, TLS and DNS requirements.
Marketing mail needs the unsubscribe headers added by the sending application;
that is not something the relay can do on its own.

## Warm-up

A new IP has no reputation. Sending thousands of messages on day one is the
fastest way to end up in a spam folder.

The policy service enforces the schedule for you. A newly registered domain
starts at 50 recipients a day and the limit grows by 1.5x per day until it
reaches the configured daily limit:

| Day | Limit |
| --- | --- |
| 1 | 50 |
| 2 | 75 |
| 3 | 112 |
| 4 | 168 |
| 5 | 253 |
| 6 | 379 |
| 7 | 500 (the default cap) |

Send to engaged recipients during this period. Complaints and bounces count
against you far more than volume does.

To change the schedule:

```bash
curl -X PUT https://smtp-admin.example.com/v1/domains/example.com/quota \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"daily_limit": 2000, "ramp_start": 100, "ramp_growth": 1.5, "ramp_cap": 2000}'
```

Setting `ramp_start` to 0 disables ramping, which is only sensible on an IP that
already has a reputation.

## Bounces

Delivery status notifications for your own envelope senders arrive at
`bounces@<domain>` and are parsed by the admin API:

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://smtp-admin.example.com/v1/bounces?limit=20
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://smtp-admin.example.com/v1/suppressions
```

Only a confirmed 5.1.1 "user unknown" adds the address to the suppression
list, and only when the notification could be verified against a message this
server accepted for that recipient and sending domain. Other permanent failures
(5.2.2 mailbox full, 5.7.1 policy rejection), temporary ones (4.x.x) and
unverified notifications are recorded with their category and stay mailable,
because they can be fixed or cannot be trusted. A suppressed address is refused
at submission time with
`550 5.1.1 ... address is suppressed after a previous bounce`, so the relay
never mails a dead address twice and repeated hard bounces do not damage the
reputation of the whole IP. Suppressions are scoped to the sending domain.

Use a plus-addressed envelope sender such as `bounces+<id>@example.com` if you
want to tie a bounce back to a specific message or campaign; the intake accepts
it. Use the delivery record's `bounce_token` as `<id>` and the bounce is matched
to that exact message:

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://smtp-admin.example.com/v1/messages?limit=1
```

Without a token, a bounce is matched against the most recent delivery record
for the same recipient and sending domain within `BOUNCE_CORRELATION_DAYS`
(30 by default).

## DMARC

Start with `p=none` and read the aggregate reports that arrive at
`dmarc@<domain>`:

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://smtp-admin.example.com/v1/dmarc/reports?limit=10
```

After two to four weeks with no unexpected sources, move to
`p=quarantine`, and then to `p=reject`. Change the record in DNS, not on the
server.

## Not configured

- **MTA-STS and TLS-RPT.** They improve transport security for mail addressed
  *to* your domain, which this relay does not accept. Skip them.
- **DANE.** Requires DNSSEC on the zone and is rarely worth it for a relay.
- **BIMI.** Needs a VMC certificate and a strong DMARC policy; out of scope.
