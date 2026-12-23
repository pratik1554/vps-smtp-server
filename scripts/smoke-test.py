#!/usr/bin/env python3
"""Integration test for a running vps-smtp-server stack.

Start the stack in test mode first, then run this on the same host:

    mkdir -p /var/lib/vps-smtp/admin && sudo chown 10001:10001 /var/lib/vps-smtp/admin
    SMTP_TEST_MODE=true docker compose up -d --build
    python3 scripts/smoke-test.py

Environment:

    ADMIN_TOKEN             admin API bearer token (required)
    API_URL                 default http://127.0.0.1:8080
    SINK_DIR                directory the sink transport writes to,
                            default /tmp/vps-smtp-log/sink
    SMOKE_DOMAIN            sending domain to register, default example.com
    SMOKE_RECIPIENT_DOMAIN  domain to send to, default example.net

The sending and recipient domains must resolve in DNS, because the submission
service rejects unknown recipient domains. Nothing is ever delivered: in test
mode every outbound message is routed to the sink transport.
"""

from __future__ import annotations

import json
import os
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.request

API = os.environ.get("API_URL", "http://127.0.0.1:8080")
SINK_DIR = os.environ.get("SINK_DIR", "/tmp/vps-smtp-log/sink")
DOMAIN = os.environ.get("SMOKE_DOMAIN", "example.com")
RECIPIENT_DOMAIN = os.environ.get("SMOKE_RECIPIENT_DOMAIN", "example.net")
USERNAME = f"smoke@{DOMAIN}"

failures = 0


def check(name: str, condition: bool, detail: object = "") -> None:
    global failures
    if condition:
        print(f"  PASS  {name}")
    else:
        failures += 1
        print(f"  FAIL  {name} {detail}")


def api(method: str, path: str, body: object = None, expect: int = 200) -> object:
    token = os.environ.get("ADMIN_TOKEN")
    if not token:
        raise SystemExit("ADMIN_TOKEN is not set")

    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(API + path, data=data, method=method)
    request.add_header("Authorization", "Bearer " + token)
    if data is not None:
        request.add_header("Content-Type", "application/json")

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = response.read().decode()
            status = response.status
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode()
        status = exc.code

    if status != expect:
        raise AssertionError(f"{method} {path} returned {status}, expected {expect}: {payload}")
    return json.loads(payload) if payload else {}


def insecure_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def wait_for(fetch, predicate, timeout: int = 60):
    deadline = time.time() + timeout
    result = None
    while time.time() < deadline:
        result = fetch()
        if predicate(result):
            return result
        time.sleep(2)
    return result


def wait_for_sink(before: set, timeout: int = 60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.isdir(SINK_DIR):
            new = [f for f in os.listdir(SINK_DIR) if f.endswith(".eml") and f not in before]
            if new:
                return os.path.join(SINK_DIR, sorted(new)[-1])
        time.sleep(2)
    return None


def build_dsn() -> str:
    boundary = "SMOKEBOUND"
    lines = [
        "From: MAILER-DAEMON@remote.test",
        f"To: bounces@{DOMAIN}",
        "Subject: Undelivered Mail Returned to Sender",
        "MIME-Version: 1.0",
        f'Content-Type: multipart/report; report-type=delivery-status; boundary="{boundary}"',
        "",
        f"--{boundary}",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "This is the mail system at host remote.test.",
        f"--{boundary}",
        "Content-Type: message/delivery-status",
        "",
        "Reporting-MTA: dns; remote.test",
        "",
        f"Final-Recipient: rfc822; gone@{RECIPIENT_DOMAIN}",
        "Action: failed",
        "Status: 5.1.1",
        "Diagnostic-Code: smtp; 550 5.1.1 User unknown",
        "",
        f"--{boundary}--",
        "",
    ]
    return "\r\n".join(lines)


def build_dmarc() -> str:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<feedback>"
        "<report_metadata>"
        "<org_name>remote.test</org_name>"
        "<email>noreply@remote.test</email>"
        "<report_id>smoke-1</report_id>"
        "<date_range><begin>1700000000</begin><end>1700086400</end></date_range>"
        "</report_metadata>"
        "<record><row><source_ip>203.0.113.9</source_ip><count>1</count>"
        "<policy_evaluated><disposition>none</disposition>"
        "<dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>"
        f"<identifiers><header_from>{DOMAIN}</header_from></identifiers></record>"
        "</feedback>"
    )
    lines = [
        "From: noreply@remote.test",
        f"To: dmarc@{DOMAIN}",
        f"Subject: Report domain: {DOMAIN}",
        "MIME-Version: 1.0",
        'Content-Type: application/xml; name="report.xml"',
        "Content-Transfer-Encoding: 8bit",
        "",
        xml,
        "",
    ]
    return "\r\n".join(lines)


def submit(message, username: str, password: str, sender: str, recipients: list) -> None:
    with smtplib.SMTP("127.0.0.1", 587, timeout=30) as smtp:
        smtp.ehlo("smoke.test")
        smtp.starttls(context=insecure_context())
        smtp.ehlo("smoke.test")
        smtp.login(username, password)
        smtp.sendmail(sender, recipients, message)


def main() -> int:
    print("== waiting for the stack ==")
    health = wait_for(lambda: api("GET", "/healthz"), lambda h: h.get("status") == "ok", timeout=180)
    check("the admin API reports a healthy stack", health.get("status") == "ok", health)

    print("\n== accounts and domains ==")
    domain = api("POST", "/v1/domains", {"domain": DOMAIN}, expect=201)
    selector = domain["keys"][0]["selector"]
    check("the domain is registered", domain["domain"] == DOMAIN, domain)
    check("a DKIM key was created", bool(selector), domain)

    user = api(
        "POST",
        "/v1/users",
        {"username": USERNAME, "domains": [DOMAIN], "daily_limit": 2},
        expect=201,
    )
    password = user.get("password", "")
    check("an SMTP account was created with a password", bool(password), user)

    print("\n== the server is not an open relay ==")
    try:
        with smtplib.SMTP("127.0.0.1", 25, timeout=30) as smtp:
            smtp.ehlo("smoke.test")
            smtp.sendmail(
                "attacker@example.org",
                [f"victim@{RECIPIENT_DOMAIN}"],
                "Subject: relay attempt\r\n\r\nbody\r\n",
            )
        check("an unauthenticated relay attempt is refused", False, "it was accepted")
    except smtplib.SMTPException:
        check("an unauthenticated relay attempt is refused", True)

    print("\n== authentication requires TLS ==")
    with smtplib.SMTP("127.0.0.1", 587, timeout=30) as smtp:
        smtp.ehlo("smoke.test")
        check("AUTH is not offered before STARTTLS", "auth" not in smtp.esmtp_features, smtp.esmtp_features)

    print("\n== authenticated submission and DKIM ==")
    message = (
        f"From: sender@{DOMAIN}\r\n"
        f"To: recipient@{RECIPIENT_DOMAIN}\r\n"
        "Subject: smoke test\r\n"
        "\r\n"
        "hello from the smoke test\r\n"
    )

    before = set(os.listdir(SINK_DIR)) if os.path.isdir(SINK_DIR) else set()
    submit(message, USERNAME, password, f"sender@{DOMAIN}", [f"recipient@{RECIPIENT_DOMAIN}"])
    check("the message was accepted", True)

    sink_file = wait_for_sink(before)
    check("the message reached the sink", sink_file is not None, SINK_DIR)
    if sink_file:
        with open(sink_file, encoding="utf-8", errors="replace") as handle:
            raw = handle.read()
        check("the message body arrived", "hello from the smoke test" in raw)
        check("the message is DKIM signed", "DKIM-Signature:" in raw, raw[:300])
        check(f"the signature uses d={DOMAIN}", f"d={DOMAIN}" in raw, raw[:300])
        check(f"the signature uses s={selector}", f"s={selector}" in raw, raw[:300])

    print("\n== daily quota ==")
    try:
        submit(message, USERNAME, password, f"sender@{DOMAIN}", [f"recipient@{RECIPIENT_DOMAIN}"])
        check("the second message is accepted", True)
    except smtplib.SMTPException as exc:
        check("the second message is accepted", False, str(exc))

    try:
        submit(message, USERNAME, password, f"sender@{DOMAIN}", [f"recipient@{RECIPIENT_DOMAIN}"])
        check("the third message is deferred by the quota", False, "it was accepted")
    except smtplib.SMTPException:
        check("the third message is deferred by the quota", True)

    print("\n== sender and recipient rules ==")
    try:
        submit(message, USERNAME, password, f"sender@{DOMAIN}", [f"someone@{DOMAIN}"])
        check("mail to a mailbox at our own domain is refused", False, "it was accepted")
    except smtplib.SMTPException:
        check("mail to a mailbox at our own domain is refused", True)

    try:
        submit(message, USERNAME, password, "sender@not-registered.test", [f"recipient@{RECIPIENT_DOMAIN}"])
        check("an unregistered sender domain is refused", False, "it was accepted")
    except smtplib.SMTPException:
        check("an unregistered sender domain is refused", True)

    print("\n== bounce intake ==")
    with smtplib.SMTP("127.0.0.1", 25, timeout=30) as smtp:
        smtp.ehlo("remote.test")
        smtp.sendmail("MAILER-DAEMON@remote.test", [f"bounces@{DOMAIN}"], build_dsn())

    bounces = wait_for(lambda: api("GET", "/v1/bounces?limit=10"), lambda b: len(b) > 0)
    check("the bounce was stored", bool(bounces), bounces)
    if bounces:
        failure = bounces[0]["failures"][0]
        check(
            "the failed recipient was parsed",
            failure["final_recipient"] == f"gone@{RECIPIENT_DOMAIN}",
            failure,
        )
        check("the bounce was recognised as permanent", failure["hard"] is True, failure)

    suppressions = api("GET", "/v1/suppressions?limit=10")
    check(
        "the hard bounce suppressed the address",
        any(s["email"] == f"gone@{RECIPIENT_DOMAIN}" for s in suppressions),
        suppressions,
    )

    print("\n== DMARC intake ==")
    with smtplib.SMTP("127.0.0.1", 25, timeout=30) as smtp:
        smtp.ehlo("remote.test")
        smtp.sendmail("noreply@remote.test", [f"dmarc@{DOMAIN}"], build_dmarc())

    reports = wait_for(lambda: api("GET", "/v1/dmarc/reports?limit=10"), lambda r: len(r) > 0)
    check("the DMARC report was stored", bool(reports), reports)
    if reports:
        check("the reporting organisation was parsed", reports[0]["org_name"] == "remote.test", reports[0])

    print("\n== queue, logs and DKIM rotation ==")
    queue = api("GET", "/v1/queue")
    check("the queue endpoint answers", isinstance(queue, list), queue)

    logs = api("GET", "/v1/logs?lines=50")
    check("the log endpoint answers", isinstance(logs.get("lines"), list), logs)

    prepared = api("POST", f"/v1/domains/{DOMAIN}/dkim/prepare", {})
    check("a pending DKIM key was prepared", prepared["selector"] != selector, prepared)

    activated = api("POST", f"/v1/domains/{DOMAIN}/dkim/activate", {})
    active = [k for k in activated["keys"] if k["active"]]
    check(
        "the pending key became active",
        len(active) == 1 and active[0]["selector"] == prepared["selector"],
        activated,
    )

    print(f"\n{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
