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
    SMOKE_SECOND_DOMAIN     second registered domain, default example.org
    SMOKE_RECIPIENT_DOMAIN  domain to send to, default gmail.com
    SMOKE_MAX_RECIPIENTS    must match the container's SMTP_MAX_RECIPIENTS,
                            default 50

The recipient domain must resolve in DNS (the submission service rejects
unknown recipient domains), which is why the default is gmail.com rather than a
documentation domain: those publish a null MX and are refused as senders too.
Nothing is ever delivered: in test mode every outbound message is routed to the
sink transport.

Every refusal is asserted on the exact SMTP reply, so a change in the policy
service, in Postfix or in Rspamd that alters what a client sees fails here.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.request

API = os.environ.get("API_URL", "http://127.0.0.1:8080")
SINK_DIR = os.environ.get("SINK_DIR", "/tmp/vps-smtp-log/sink")
DOMAIN = os.environ.get("SMOKE_DOMAIN", "example.com")
SECOND_DOMAIN = os.environ.get("SMOKE_SECOND_DOMAIN", "example.org")
RECIPIENT_DOMAIN = os.environ.get("SMOKE_RECIPIENT_DOMAIN", "gmail.com")
MAX_RECIPIENTS = int(os.environ.get("SMOKE_MAX_RECIPIENTS", "50"))

MAIN_USER = f"smoke@{DOMAIN}"
QUOTA_USER = f"quota@{DOMAIN}"
LIMIT_USER = f"limit@{DOMAIN}"
ANY_USER = f"any@{DOMAIN}"
OTHER_USER = f"other@{SECOND_DOMAIN}"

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
    return api_as(token, method, path, body, expect)


def api_as(token: str, method: str, path: str, body: object = None, expect: int = 200) -> object:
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


def unauthenticated_get(path: str) -> tuple[int, object, bytes]:
    """Fetches a public dashboard asset without any Authorization header."""
    request = urllib.request.Request(API + path)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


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


def sink_snapshot() -> set:
    return set(os.listdir(SINK_DIR)) if os.path.isdir(SINK_DIR) else set()


def sink_text(path: str) -> str:
    """Reads a sink message, recording a failure instead of raising."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError as exc:
        check(f"the sink file {os.path.basename(path)} is readable", False, str(exc))
        return ""


def sink_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as exc:
        check(f"the sink file {os.path.basename(path)} is readable", False, str(exc))
        return b""


# --- DKIM verification -------------------------------------------------------
# A small RFC 6376 verifier in the standard library, so the test proves the
# signature actually validates against the domain's published key (both the
# body hash and the RSA signature), not merely that a DKIM-Signature header
# exists. Rspamd signs with rsa-sha256; both canonicalization modes are
# implemented.

def _dkim_b64(text: str) -> bytes:
    return base64.b64decode("".join(text.split()))


def _dkim_split(raw: bytes) -> tuple[list[bytes], bytes]:
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = raw.find(sep)
        if idx >= 0:
            head, body = raw[:idx], raw[idx + len(sep):]
            break
    else:
        raise ValueError("message has no header/body separator")
    head = head.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    body = body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    headers: list[bytes] = []
    current: bytes | None = None
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and current is not None:
            current += b"\r\n" + line
        else:
            if current is not None:
                headers.append(current)
            current = line
    if current is not None:
        headers.append(current)
    return headers, body


def _dkim_canon_header(raw: bytes, mode: str) -> bytes:
    if mode == "simple":
        return raw + b"\r\n"
    name, value = raw.split(b":", 1)
    value = value.replace(b"\r\n", b"")
    value = re.sub(rb"[ \t]+", b" ", value).strip(b" \t")
    return name.strip().lower() + b":" + value + b"\r\n"


def _dkim_canon_body(body: bytes, mode: str) -> bytes:
    if mode == "simple":
        if not body:
            return b"\r\n"
        if not body.endswith(b"\r\n"):
            body += b"\r\n"
        while body.endswith(b"\r\n\r\n"):
            body = body[:-2]
        return body
    lines = []
    for line in body.split(b"\r\n"):
        lines.append(re.sub(rb"[ \t]+", b" ", line).rstrip(b" \t"))
    while lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return b""  # RFC 6376 3.4.4: an empty body is a null input
    return b"\r\n".join(lines) + b"\r\n"


def _dkim_tags(header: bytes) -> dict[str, str]:
    value = header.split(b":", 1)[1].decode("ascii", "replace").replace("\r\n", "")
    tags: dict[str, str] = {}
    for part in value.split(";"):
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        key = key.strip()
        tags[key] = re.sub(r"\s+", "", val) if key in ("b", "bh") else val.strip()
    return tags


def _dkim_strip_b(header: bytes) -> bytes:
    # RFC 6376 3.7: the value of the b= tag is treated as empty when the
    # DKIM-Signature header itself is hashed; the tag name and "=" remain.
    fws = rb"(?:(?:\s*\r?\n)?\s+)?"
    regex = re.compile(
        rb"([;:]\s*b" + fws + rb"=)(?:" + fws + rb"[a-zA-Z0-9+/=])*(?:\r?\n\Z)?",
        re.IGNORECASE,
    )
    return regex.sub(lambda match: match.group(1), header, count=1)


def _der_next(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]
    pos += 1
    first = data[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = first
    return tag, data[pos:pos + length], pos + length


def _rsa_key_from_spki(der: bytes) -> tuple[int, int]:
    tag, seq, _ = _der_next(der, 0)
    if tag != 0x30:
        raise ValueError("public key is not a SubjectPublicKeyInfo")
    _, _, pos = _der_next(seq, 0)  # AlgorithmIdentifier
    tag, bit_string, _ = _der_next(seq, pos)
    if tag != 0x03 or not bit_string or bit_string[0] != 0:
        raise ValueError("public key has no RSA bit string")
    tag, rsa_seq, _ = _der_next(bit_string[1:], 0)
    if tag != 0x30:
        raise ValueError("public key is not an RSAPublicKey")
    tag, n_bytes, pos = _der_next(rsa_seq, 0)
    if tag != 0x02:
        raise ValueError("RSA modulus is not an integer")
    tag, e_bytes, _ = _der_next(rsa_seq, pos)
    if tag != 0x02:
        raise ValueError("RSA exponent is not an integer")
    return int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")


def _rsa_verify_sha256(n: int, e: int, signature: bytes, data: bytes) -> bool:
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    encoded = pow(s, e, n).to_bytes(size, "big")
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
    padding = size - len(digest_info) - 3
    if padding < 8:
        return False
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + digest_info
    return encoded == expected


def verify_dkim(raw: bytes, domain: str, selector: str, dns_txt: str) -> tuple[bool, str]:
    """Verifies the DKIM-Signature on raw against a DKIM TXT record."""
    try:
        headers, body = _dkim_split(raw)
        # Match the signature for this domain and selector. Fall back to the
        # topmost signature so a mismatch is reported against our own header
        # rather than an unrelated one.
        sig_header = None
        for header in headers:
            if header.split(b":", 1)[0].strip().lower() != b"dkim-signature":
                continue
            if sig_header is None:
                sig_header = header
            candidate = _dkim_tags(header)
            if (candidate.get("d", "").lower() == domain.lower()
                    and candidate.get("s", "").lower() == selector.lower()):
                sig_header = header
                break
        if sig_header is None:
            return False, "no DKIM-Signature header"
        tags = _dkim_tags(sig_header)
        if tags.get("v") != "1":
            return False, f"unsupported v={tags.get('v')!r}"
        if tags.get("a", "").lower() != "rsa-sha256":
            return False, f"unsupported algorithm a={tags.get('a')!r}"
        if tags.get("d", "").lower() != domain.lower():
            return False, f"d={tags.get('d')!r}, expected {domain}"
        if tags.get("s", "").lower() != selector.lower():
            return False, f"s={tags.get('s')!r}, expected {selector}"
        canon = tags.get("c", "simple/simple").lower()
        header_mode, _, body_mode = canon.partition("/")
        if not body_mode:
            body_mode = "simple"
        if header_mode not in ("simple", "relaxed") or body_mode not in ("simple", "relaxed"):
            return False, f"unsupported canonicalization c={canon!r}"
        if "l" in tags:
            return False, "the verifier does not support the l= body length limit"

        body_hash = base64.b64encode(hashlib.sha256(_dkim_canon_body(body, body_mode)).digest()).decode()
        if body_hash != tags.get("bh"):
            return False, f"body hash mismatch: computed {body_hash}, signed {tags.get('bh')}"

        signed_names = [n.strip().lower() for n in tags.get("h", "").split(":") if n.strip()]
        if not signed_names:
            return False, "the signature lists no signed headers"
        signed_headers = []
        remaining = list(headers)
        for name in signed_names:
            match = None
            for i in range(len(remaining) - 1, -1, -1):
                if remaining[i].split(b":", 1)[0].strip().lower() == name.encode():
                    match = i
                    break
            if match is None:
                # RFC 6376 oversigning: Rspamd adds one extra h= entry for
                # every (o)/(x) header, without hashing anything for it. A
                # listed name with no remaining field contributes nothing.
                continue
            signed_headers.append(remaining.pop(match))

        data = b"".join(_dkim_canon_header(h, header_mode) for h in signed_headers)
        data += _dkim_canon_header(_dkim_strip_b(sig_header), header_mode)
        # RFC 6376 3.7: the trailing CRLF of the DKIM-Signature header field
        # itself is not included in the signed data.
        if data.endswith(b"\r\n"):
            data = data[:-2]

        public_key = None
        for part in dns_txt.split(";"):
            if "=" in part:
                key, val = part.split("=", 1)
                if key.strip() == "p":
                    public_key = _dkim_b64(val)
        if not public_key:
            return False, "the DNS record has no p= public key"
        n, e = _rsa_key_from_spki(public_key)
        if not _rsa_verify_sha256(n, e, _dkim_b64(tags.get("b", "")), data):
            return False, "the RSA signature does not verify"
        return True, f"verified ({canon})"
    except Exception as exc:  # a malformed message must fail the check, not crash
        return False, f"verification error: {exc}"


def flush_queue() -> None:
    """Asks Postfix to attempt delivery now instead of at the next scan."""
    try:
        api("POST", "/v1/queue/flush", {}, expect=202)
    except AssertionError as exc:
        check("the queue can be flushed", False, str(exc))


def build_message(from_header: str | None, to_addr: str, subject: str,
                  body: str = "hello from the smoke test\r\n") -> str:
    headers = []
    if from_header is not None:
        headers.append(f"From: {from_header}")
    headers += [f"To: {to_addr}", f"Subject: {subject}", "", body]
    return "\r\n".join(headers)


def build_dsn(recipient: str, status: str, diagnostic: str) -> str:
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
        f"Final-Recipient: rfc822; {recipient}",
        "Action: failed",
        f"Status: {status}",
        f"Diagnostic-Code: smtp; {diagnostic}",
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


# --- SMTP helpers ------------------------------------------------------------


def reply_text(reply) -> str:
    code, message = reply
    if isinstance(message, bytes):
        message = message.decode("utf-8", "replace")
    return f"{code} {message}".strip()


def expect_reply(name: str, reply, code: int, text: str) -> None:
    got = reply_text(reply)
    want = f"{code} {text}"
    check(name, got == want, f"got {got!r}, want {want!r}")


def expect_code(name: str, reply, code: int) -> None:
    check(name, reply[0] == code, f"got {reply_text(reply)!r}, want code {code}")


@contextlib.contextmanager
def session(username: str | None = None, password: str | None = None):
    """A submission session: STARTTLS first, then AUTH when credentials given."""
    smtp = smtplib.SMTP("127.0.0.1", 587, timeout=30)
    try:
        smtp.ehlo("smoke.test")
        smtp.starttls(context=insecure_context())
        smtp.ehlo("smoke.test")
        if username is not None:
            smtp.login(username, password)
        yield smtp
    finally:
        with contextlib.suppress(smtplib.SMTPException, OSError):
            smtp.quit()


@contextlib.contextmanager
def inbound_session():
    smtp = smtplib.SMTP("127.0.0.1", 25, timeout=30)
    try:
        smtp.ehlo("remote.test")
        yield smtp
    finally:
        with contextlib.suppress(smtplib.SMTPException, OSError):
            smtp.quit()


def rcpt_replies(smtp, sender: str, recipients: list[str]) -> list:
    expect_code("MAIL FROM is accepted", smtp.mail(sender), 250)
    return [smtp.rcpt(recipient) for recipient in recipients]


def deliver_inbound(sender: str, recipient: str, message: str, name: str) -> None:
    """Sends one message to a port 25 intake address, asserting each reply."""
    with inbound_session() as smtp:
        expect_code(f"{name}: MAIL FROM is accepted", smtp.mail(sender), 250)
        expect_code(f"{name}: RCPT TO is accepted", smtp.rcpt(recipient), 250)
        expect_code(f"{name}: the message is accepted", smtp.data(message), 250)


def deliver(username: str, password: str, sender: str, recipient: str,
            message: str):
    """Returns (stage, reply): stage is 'rcpt' or 'data'."""
    with session(username, password) as smtp:
        expect_code("MAIL FROM is accepted", smtp.mail(sender), 250)
        reply = smtp.rcpt(recipient)
        if reply[0] not in (250, 251):
            return "rcpt", reply
        try:
            return "data", smtp.data(message)
        except smtplib.SMTPDataError as exc:
            # A refusal that arrives before the 354 continuation still belongs
            # to the DATA stage.
            return "data", (exc.smtp_code, exc.smtp_error)


def deliver_until_accepted(username: str, password: str, sender: str,
                           recipient: str, message: str, timeout: int = 60):
    """Submits until the message is accepted.

    Rspamd reloads from_auth.map by watching the file, which is asynchronous
    with the admin API call that created the account. A refusal that names the
    From header authorization map is therefore retried; anything else is
    returned to the caller for an exact assertion.
    """
    deadline = time.time() + timeout
    while True:
        stage, reply = deliver(username, password, sender, recipient, message)
        if reply[0] in (250, 251):
            return stage, reply
        if "not authorized" not in reply_text(reply) or time.time() >= deadline:
            return stage, reply
        time.sleep(1)


def wait_for_accepted(username: str, password: str, sender: str, recipient: str,
                      message: str, name: str):
    before = sink_snapshot()
    stage, reply = deliver_until_accepted(username, password, sender, recipient, message)
    check(name, stage == "data" and reply[0] == 250, f"got {reply_text(reply)!r}")
    flush_queue()
    return wait_for_sink(before, timeout=120)


# --- test body ---------------------------------------------------------------


def main() -> int:
    print("== waiting for the stack ==")
    health = wait_for(lambda: api("GET", "/healthz"), lambda h: h.get("status") == "ok", timeout=180)
    check("the admin API reports a healthy stack", health.get("status") == "ok", health)

    print("\n== accounts and domains ==")
    # The domains are registered without a quota of their own so that the
    # account-level quota test below is the only thing that can defer mail.
    unlimited = {"daily_limit": 0, "ramp_start": 0, "ramp_growth": 0}
    domain = api("POST", "/v1/domains", {"domain": DOMAIN, "quota": unlimited}, expect=201)
    selector = domain["keys"][0]["selector"]
    check("the domain is registered", domain["domain"] == DOMAIN, domain)
    check("a DKIM key was created", bool(selector), domain)

    second = api("POST", "/v1/domains", {"domain": SECOND_DOMAIN, "quota": unlimited}, expect=201)
    second_selector = second["keys"][0]["selector"]
    check("a second domain is registered", second["domain"] == SECOND_DOMAIN, second)

    # Every account is created up front: the agent rewrites from_auth.map with
    # all accounts on every change, so once one account is accepted by Rspamd
    # the map is known to contain the others too.
    accounts = {}
    for username, body in (
        (MAIN_USER, {"username": MAIN_USER, "domains": [DOMAIN]}),
        (QUOTA_USER, {"username": QUOTA_USER, "domains": [DOMAIN], "daily_limit": 2}),
        (LIMIT_USER, {"username": LIMIT_USER, "domains": [DOMAIN]}),
        # An account without a domain list may use every registered domain.
        (ANY_USER, {"username": ANY_USER}),
        (OTHER_USER, {"username": OTHER_USER, "domains": [SECOND_DOMAIN]}),
    ):
        user = api("POST", "/v1/users", body, expect=201)
        accounts[username] = user.get("password", "")
        check(f"account {username} was created with a password", bool(accounts[username]), user)

    main_pw = accounts[MAIN_USER]
    quota_pw = accounts[QUOTA_USER]
    limit_pw = accounts[LIMIT_USER]
    any_pw = accounts[ANY_USER]
    other_pw = accounts[OTHER_USER]

    print("\n== the server is not an open relay ==")
    with inbound_session() as smtp:
        replies = rcpt_replies(smtp, "attacker@example.org", [f"victim@{RECIPIENT_DOMAIN}"])
        expect_reply(
            "an unauthenticated relay attempt is refused",
            replies[0],
            554,
            f"5.7.1 <victim@{RECIPIENT_DOMAIN}>: Relay access denied",
        )

    with inbound_session() as smtp:
        replies = rcpt_replies(smtp, "attacker@example.org", [f"someone@{DOMAIN}"])
        expect_reply(
            "inbound mail to a mailbox at our domain is refused",
            replies[0],
            550,
            f"5.1.1 <someone@{DOMAIN}>: Recipient address rejected: mailbox unavailable",
        )

    print("\n== authentication requires TLS ==")
    # Creating the accounts above reloads Postfix; a connection that lands in
    # the middle of a reload can be closed before the greeting, so retry.
    features = None
    for _ in range(10):
        try:
            with smtplib.SMTP("127.0.0.1", 587, timeout=30) as smtp:
                smtp.ehlo("smoke.test")
                features = dict(smtp.esmtp_features)
            break
        except (smtplib.SMTPServerDisconnected, ConnectionError, OSError):
            time.sleep(2)
    check("AUTH is not offered before STARTTLS",
          features is not None and "auth" not in features, features)

    print("\n== authenticated submission and DKIM ==")
    message = build_message(f"sender@{DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}", "smoke test")
    sink_file = wait_for_accepted(
        MAIN_USER, main_pw, f"sender@{DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
        message, "an authenticated message is accepted",
    )
    check("the message reached the sink", sink_file is not None, SINK_DIR)
    if sink_file:
        raw = sink_text(sink_file)
        check("the message body arrived", "hello from the smoke test" in raw)
        check("the message is DKIM signed", "DKIM-Signature:" in raw, raw[:300])
        check(f"the signature uses d={DOMAIN}", f"d={DOMAIN}" in raw, raw[:300])
        check(f"the signature uses s={selector}", f"s={selector}" in raw, raw[:300])
        current = api("GET", f"/v1/domains/{DOMAIN}")
        dns_txt = next((k["dns_txt"] for k in current.get("keys", []) if k["selector"] == selector), "")
        verified, detail = verify_dkim(sink_bytes(sink_file), DOMAIN, selector, dns_txt)
        check("the DKIM signature verifies against the published key", verified, detail)

    print("\n== delivery tracking ==")
    # The policy service records the accepted recipient, the end-of-data hook
    # links the Postfix queue id, and the agent reads the delivery result from
    # the mail log, so the record must reach "delivered".
    tracked_recipient = f"recipient@{RECIPIENT_DOMAIN}"
    tracked = wait_for(
        lambda: api("GET", "/v1/messages?limit=100"),
        lambda msgs: any(m["recipient"] == tracked_recipient and m["status"] == "delivered" for m in msgs),
        timeout=180,
    )
    record = next((m for m in tracked if m["recipient"] == tracked_recipient
                   and m["status"] == "delivered"), None)
    check("the delivered message is tracked", record is not None, tracked[:3])
    if record:
        events = api("GET", f"/v1/messages/{record['id']}/events")
        types = {e["type"] for e in events}
        check("the lifecycle events were recorded",
              {"submitted", "queued", "delivered"}.issubset(types), sorted(types))
        check("the record carries a bounce token", bool(record.get("bounce_token")), record)
        check("the record is linked to a queue id", bool(record.get("queue_id")), record)

    delivery_stats = api("GET", "/v1/stats/delivery")
    check("delivery statistics are reported", delivery_stats.get("delivered", 0) >= 1, delivery_stats)
    domain_stats = api("GET", "/v1/stats/domains")
    check("per-domain statistics are reported",
          any(entry["domain"] == DOMAIN for entry in domain_stats), domain_stats)

    print("\n== the From header must belong to the account ==")
    spoofed = build_message("spoof@evil.test", f"recipient@{RECIPIENT_DOMAIN}", "spoofed")
    stage, reply = deliver(MAIN_USER, main_pw, f"sender@{DOMAIN}",
                           f"recipient@{RECIPIENT_DOMAIN}", spoofed)
    check("the mismatch is caught after DATA", stage == "data", stage)
    expect_reply(
        "a From header in an unregistered domain is refused",
        reply,
        554,
        "5.7.1 From header domain <evil.test> is not authorized for this account",
    )

    cross = build_message(f"boss@{SECOND_DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}", "cross domain")
    stage, reply = deliver(MAIN_USER, main_pw, f"sender@{DOMAIN}",
                           f"recipient@{RECIPIENT_DOMAIN}", cross)
    expect_reply(
        "a From header in another registered domain is refused",
        reply,
        554,
        f"5.7.1 From header domain <{SECOND_DOMAIN}> is not authorized for this account",
    )

    two_from = (
        f"From: sender@{DOMAIN}\r\n"
        "From: spoof@evil.test\r\n"
        f"To: recipient@{RECIPIENT_DOMAIN}\r\n"
        "Subject: two from headers\r\n"
        "\r\nbody\r\n"
    )
    stage, reply = deliver(MAIN_USER, main_pw, f"sender@{DOMAIN}",
                           f"recipient@{RECIPIENT_DOMAIN}", two_from)
    expect_reply(
        "a second From header outside the account is refused",
        reply,
        554,
        "5.7.1 From header domain <evil.test> is not authorized for this account",
    )

    # A message without a From: header is not tested: Postfix's cleanup server
    # synthesizes one from the envelope sender, which the policy service has
    # already authorized, so Rspamd never sees an empty From.

    subdomain = build_message(f"news@sub.{DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}", "subdomain")
    sink_file = wait_for_accepted(
        MAIN_USER, main_pw, f"news@sub.{DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
        subdomain, "a subdomain From header is accepted",
    )
    if sink_file:
        raw = sink_text(sink_file)
        check(f"the subdomain message is signed with d={DOMAIN}", f"d={DOMAIN}" in raw, raw[:300])

    print("\n== sender domain rules ==")
    stage, reply = deliver(MAIN_USER, main_pw, f"sender@{SECOND_DOMAIN}",
                           f"recipient@{RECIPIENT_DOMAIN}", message)
    check("the envelope sender rule applies at RCPT", stage == "rcpt", stage)
    expect_reply(
        "an envelope sender domain the account may not use is refused",
        reply,
        550,
        f"5.7.1 <recipient@{RECIPIENT_DOMAIN}>: Recipient address rejected: "
        f"Sender domain <{SECOND_DOMAIN}> is not permitted for this account",
    )

    stage, reply = deliver(ANY_USER, any_pw, "sender@unknown.test",
                           f"recipient@{RECIPIENT_DOMAIN}", message)
    expect_reply(
        "an unregistered envelope sender domain is refused",
        reply,
        550,
        f"5.7.1 <recipient@{RECIPIENT_DOMAIN}>: Recipient address rejected: "
        "Sender domain <unknown.test> is not registered on this server",
    )

    unrestricted = build_message(f"hello@{SECOND_DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
                                 "unrestricted account")
    wait_for_accepted(
        ANY_USER, any_pw, f"hello@{SECOND_DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
        unrestricted, "an account without a domain list may use any registered domain",
    )

    stage, reply = deliver(MAIN_USER, main_pw, f"sender@{DOMAIN}", f"someone@{DOMAIN}", message)
    expect_reply(
        "mail to a mailbox at our own domain is refused",
        reply,
        550,
        f"5.1.1 <someone@{DOMAIN}>: Recipient address rejected: mailbox unavailable",
    )

    other_message = build_message(f"hello@{SECOND_DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
                                  "second domain")
    sink_file = wait_for_accepted(
        OTHER_USER, other_pw, f"hello@{SECOND_DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
        other_message, "the second domain account can send",
    )
    if sink_file:
        raw = sink_text(sink_file)
        check(f"the second domain is signed with d={SECOND_DOMAIN}", f"d={SECOND_DOMAIN}" in raw, raw[:300])
        check(f"the second domain uses s={second_selector}", f"s={second_selector}" in raw, raw[:300])
        second_txt = next((k["dns_txt"] for k in second.get("keys", []) if k["selector"] == second_selector), "")
        verified, detail = verify_dkim(sink_bytes(sink_file), SECOND_DOMAIN, second_selector, second_txt)
        check("the second domain's DKIM signature verifies", verified, detail)

    print(f"\n== per-message recipient limit ({MAX_RECIPIENTS}) ==")
    with session(LIMIT_USER, limit_pw) as smtp:
        expect_code("MAIL FROM is accepted", smtp.mail(f"sender@{DOMAIN}"), 250)
        for i in range(MAX_RECIPIENTS):
            reply = smtp.rcpt(f"rcpt{i}@{RECIPIENT_DOMAIN}")
            if reply[0] != 250:
                check(f"recipient {i + 1} of {MAX_RECIPIENTS} is accepted", False, reply_text(reply))
                break
        else:
            check(f"the first {MAX_RECIPIENTS} recipients are accepted", True)
        reply = smtp.rcpt(f"one-too-many@{RECIPIENT_DOMAIN}")
        expect_reply(
            "one recipient over the limit is refused by Postfix",
            reply,
            452,
            "4.5.3 Error: too many recipients",
        )
        expect_code("the transaction can be reset", smtp.rset(), 250)

    print("\n== daily quota ==")
    for i in range(2):
        quota_message = build_message(f"sender@{DOMAIN}", f"quota{i}@{RECIPIENT_DOMAIN}",
                                      f"quota {i}")
        stage, reply = deliver(QUOTA_USER, quota_pw, f"sender@{DOMAIN}",
                               f"quota{i}@{RECIPIENT_DOMAIN}", quota_message)
        check(f"quota message {i + 1} of 2 is accepted", stage == "data" and reply[0] == 250,
              reply_text(reply))

    quota_message = build_message(f"sender@{DOMAIN}", f"quota2@{RECIPIENT_DOMAIN}", "quota 3")
    stage, reply = deliver(QUOTA_USER, quota_pw, f"sender@{DOMAIN}",
                           f"quota2@{RECIPIENT_DOMAIN}", quota_message)
    check("the quota is enforced at RCPT", stage == "rcpt", stage)
    expect_reply(
        "the third message is deferred by the quota",
        reply,
        450,
        f"4.7.1 <quota2@{RECIPIENT_DOMAIN}>: Recipient address rejected: "
        f"Daily sending limit reached for {QUOTA_USER}",
    )

    print("\n== bounce intake and classification ==")
    bounces = [
        (f"gone@{RECIPIENT_DOMAIN}", "5.1.1", "550 5.1.1 User unknown"),
        (f"full@{RECIPIENT_DOMAIN}", "5.2.2", "552 5.2.2 Mailbox full"),
        (f"blocked@{RECIPIENT_DOMAIN}", "5.7.1", "550 5.7.1 Message rejected by policy"),
        (f"temp@{RECIPIENT_DOMAIN}", "4.2.2", "452 4.2.2 Mailbox full"),
    ]
    # A bounce may only change suppression state when it can be tied to a
    # message this server accepted, so each recipient is mailed first.
    for recipient, _, _ in bounces:
        body = build_message(f"sender@{DOMAIN}", recipient, "bounce correlation")
        stage, reply = deliver(MAIN_USER, main_pw, f"sender@{DOMAIN}", recipient, body)
        check(f"a message to {recipient} is accepted", stage == "data" and reply[0] == 250,
              reply_text(reply))
    flush_queue()

    with inbound_session() as smtp:
        for recipient, status, diagnostic in bounces:
            expect_code(f"bounce for {recipient}: MAIL FROM is accepted",
                        smtp.mail("MAILER-DAEMON@remote.test"), 250)
            expect_code(f"bounce for {recipient}: RCPT TO is accepted",
                        smtp.rcpt(f"bounces@{DOMAIN}"), 250)
            expect_code(f"bounce for {recipient}: the message is accepted",
                        smtp.data(build_dsn(recipient, status, diagnostic)), 250)
        # A notification for a recipient this server never mailed must be
        # recorded but must not suppress anything.
        expect_code("unverified bounce: MAIL FROM is accepted",
                    smtp.mail("MAILER-DAEMON@remote.test"), 250)
        expect_code("unverified bounce: RCPT TO is accepted",
                    smtp.rcpt(f"bounces@{DOMAIN}"), 250)
        expect_code("unverified bounce: the message is accepted",
                    smtp.data(build_dsn(f"never-mailed@{RECIPIENT_DOMAIN}", "5.1.1",
                                        "550 5.1.1 User unknown")), 250)
    flush_queue()

    wanted = {recipient for recipient, _, _ in bounces}

    def stored_failures():
        out = {}
        for bounce in api("GET", "/v1/bounces?limit=50"):
            for failure in bounce.get("failures", []):
                out[failure["final_recipient"]] = failure
        return out

    found = wait_for(lambda: stored_failures(), lambda f: wanted.issubset(f), timeout=90)
    check("every bounce was stored", wanted.issubset(found), sorted(found))

    expected = {
        f"gone@{RECIPIENT_DOMAIN}": ("5.1.1", True, True, "user_unknown"),
        f"full@{RECIPIENT_DOMAIN}": ("5.2.2", True, False, "permanent"),
        f"blocked@{RECIPIENT_DOMAIN}": ("5.7.1", True, False, "permanent"),
        f"temp@{RECIPIENT_DOMAIN}": ("4.2.2", False, False, "temporary"),
    }
    for recipient, (status, hard, suppress, category) in expected.items():
        failure = found.get(recipient)
        if failure is None:
            check(f"the failure for {recipient} was parsed", False, sorted(found))
            continue
        check(f"{status} for {recipient} was parsed", failure["status"] == status, failure)
        check(f"{status} for {recipient} has hard={hard}", failure["hard"] is hard, failure)
        check(f"{status} for {recipient} has suppress={suppress}", failure["suppress"] is suppress, failure)
        check(f"{status} for {recipient} has category {category}", failure["category"] == category, failure)
        check(f"{status} for {recipient} was correlated with a sent message",
              failure.get("verified") is True and bool(failure.get("message_id")), failure)

    unverified = found.get(f"never-mailed@{RECIPIENT_DOMAIN}")
    if unverified is None:
        check("the unverified bounce was stored", False, sorted(found))
    else:
        check("an unverified bounce is recorded but not verified",
              unverified.get("verified") is False and not unverified.get("message_id"), unverified)

    suppressions = wait_for(
        lambda: api("GET", f"/v1/suppressions?domain={DOMAIN}&limit=50"),
        lambda s: any(entry["email"] == f"gone@{RECIPIENT_DOMAIN}" for entry in s),
        timeout=60,
    )
    emails = {entry["email"] for entry in suppressions}
    check("the verified 5.1.1 bounce suppressed the address", f"gone@{RECIPIENT_DOMAIN}" in emails, suppressions)
    check("the suppression is scoped to the sending domain",
          all(entry.get("domain") == DOMAIN for entry in suppressions), suppressions)
    check("5.2.2, 5.7.1 and the unverified bounce did not suppress", not (emails & {
        f"full@{RECIPIENT_DOMAIN}", f"blocked@{RECIPIENT_DOMAIN}", f"temp@{RECIPIENT_DOMAIN}",
        f"never-mailed@{RECIPIENT_DOMAIN}",
    }), suppressions)

    stage, reply = deliver(MAIN_USER, main_pw, f"sender@{DOMAIN}",
                           f"gone@{RECIPIENT_DOMAIN}", message)
    check("the suppression is enforced at RCPT", stage == "rcpt", stage)
    expect_reply(
        "a suppressed recipient is refused at submission time",
        reply,
        550,
        f"5.1.1 <gone@{RECIPIENT_DOMAIN}>: Recipient address rejected: "
        "address is suppressed after a previous bounce",
    )

    # One transaction per recipient: the container under test enforces a small
    # per-message recipient limit, and three RCPT commands in one transaction
    # would trip it instead of the suppression list.
    for recipient in (
        f"full@{RECIPIENT_DOMAIN}",
        f"blocked@{RECIPIENT_DOMAIN}",
        f"temp@{RECIPIENT_DOMAIN}",
    ):
        with session(MAIN_USER, main_pw) as smtp:
            expect_code("MAIL FROM is accepted", smtp.mail(f"sender@{DOMAIN}"), 250)
            reply = smtp.rcpt(recipient)
            check(f"{recipient} is still mailable", reply[0] == 250, reply_text(reply))
            expect_code("the transaction can be reset", smtp.rset(), 250)

    print("\n== DMARC intake ==")
    deliver_inbound("noreply@remote.test", f"dmarc@{DOMAIN}", build_dmarc(), "DMARC report")
    flush_queue()

    reports = wait_for(lambda: api("GET", "/v1/dmarc/reports?limit=10"), lambda r: len(r) > 0)
    check("the DMARC report was stored", bool(reports), reports)
    if reports:
        check("the reporting organisation was parsed", reports[0]["org_name"] == "remote.test", reports[0])

    print("\n== queue, logs and DKIM rotation ==")
    flush_queue()
    queue = api("GET", "/v1/queue")
    check("the queue endpoint answers", isinstance(queue, list), queue)
    check("the queue is empty after the test", queue == [], queue)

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

    # The agent writes dkim_selectors.map before answering the API request and
    # Rspamd watches it, so give the watcher a moment before submitting.
    time.sleep(3)
    rotated_message = build_message(f"sender@{DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
                                    "after the DKIM rotation")
    rotated_sink = wait_for_accepted(
        MAIN_USER, main_pw, f"sender@{DOMAIN}", f"recipient@{RECIPIENT_DOMAIN}",
        rotated_message, "a message after the DKIM rotation is accepted",
    )
    if rotated_sink:
        rotated_txt = next((k["dns_txt"] for k in activated["keys"]
                            if k["selector"] == prepared["selector"]), "")
        verified, detail = verify_dkim(sink_bytes(rotated_sink), DOMAIN, prepared["selector"], rotated_txt)
        check("the rotated DKIM key signs and verifies", verified, detail)

    print("\n== dashboard and webhooks ==")
    status, headers, body = unauthenticated_get("/")
    check("the dashboard is served without authentication",
          status == 200 and b"vps-smtp-server" in body, status)
    check("the dashboard sends a strict content security policy",
          "default-src 'self'" in headers.get("Content-Security-Policy", "")
          and "unsafe-inline" not in headers.get("Content-Security-Policy", ""),
          headers.get("Content-Security-Policy", ""))
    js_status, js_headers, js_body = unauthenticated_get("/assets/dashboard.js")
    check("the dashboard script is served as JavaScript",
          js_status == 200 and "javascript" in js_headers.get("Content-Type", "")
          and b"/v1/webhooks" in js_body,
          f"{js_status} {js_headers.get('Content-Type', '')}")

    me = api("GET", "/v1/me")
    check("the admin token identity is reported",
          me.get("api_key") is False and "admin" in me.get("scopes", []), me)

    events = api("GET", "/v1/webhook-events")
    check("the webhook event catalogue is available",
          any(event.get("type") == "message.delivered" for event in events), events)
    hook = api("POST", "/v1/webhooks", {
        "name": "smoke-webhook",
        "url": "https://hooks.example.invalid/vps-smtp",
        "description": "smoke test endpoint",
        "events": ["message.delivered", "bounce.received"],
    }, expect=201)
    hook_id = hook.get("id", "")
    hook_secret = hook.get("secret", "")
    check("a webhook endpoint is created with a signing secret shown once",
          bool(hook_id) and hook_secret.startswith("whsec_"), hook)
    listed = api("GET", "/v1/webhooks")
    check("the webhook list omits the signing secret",
          any(entry.get("id") == hook_id for entry in listed)
          and all("secret" not in entry for entry in listed)
          and hook_secret not in json.dumps(listed), listed)
    try:
        api("POST", "/v1/webhooks", {
            "name": "bad-webhook", "url": "https://127.0.0.1/hook", "events": ["*"],
        }, expect=400)
        check("a private webhook URL is refused", True)
    except AssertionError as exc:
        check("a private webhook URL is refused", False, str(exc))
    updated = api("PUT", f"/v1/webhooks/{hook_id}", {"description": "smoke test updated"})
    check("a webhook endpoint can be updated",
          updated.get("description") == "smoke test updated", updated)
    test_delivery = api("POST", f"/v1/webhooks/{hook_id}/test", {}, expect=202)
    check("a test webhook delivery is queued",
          bool(test_delivery.get("id")) and test_delivery.get("event_type") == "webhook.test",
          test_delivery)

    def attempted_delivery():
        rows = api("GET", f"/v1/webhook-deliveries?webhook_id={hook_id}")
        return rows[0] if rows else None

    delivery = wait_for(attempted_delivery, lambda d: bool(d and d.get("attempts", 0) >= 1), timeout=60)
    check("the webhook worker attempts the test delivery",
          bool(delivery and delivery.get("attempts", 0) >= 1), delivery)
    if delivery:
        detail = api("GET", f"/v1/webhook-deliveries/{delivery['id']}")
        payload = (detail.get("delivery") or {}).get("payload") or {}
        attempts = detail.get("attempts") or []
        check("the webhook payload carries the test event",
              payload.get("type") == "webhook.test" and bool(payload.get("id")), detail)
        check("the failed webhook attempt is recorded",
              bool(attempts) and bool(attempts[-1].get("error")), attempts)
        retried = api("POST", f"/v1/webhook-deliveries/{delivery['id']}/retry", {}, expect=202)
        check("a failed webhook delivery can be retried", retried.get("status") == "pending", retried)
    api("DELETE", f"/v1/webhooks/{hook_id}", expect=204)
    try:
        api("GET", f"/v1/webhooks/{hook_id}", expect=404)
        check("the webhook endpoint is deleted", True)
    except AssertionError as exc:
        check("the webhook endpoint is deleted", False, str(exc))

    print("\n== scoped API keys ==")
    key = api("POST", "/v1/api-keys", {"name": "smoke-read", "scopes": ["read"]}, expect=201)
    key_token = key.get("token", "")
    check("an API key was issued", bool(key_token), key)
    if key_token:
        api_as(key_token, "GET", "/v1/users")
        check("a read key may read", True)
        try:
            api_as(key_token, "POST", "/v1/users",
                   {"username": f"nope@{DOMAIN}", "domains": [DOMAIN]}, expect=403)
            check("a read key may not write", True)
        except AssertionError as exc:
            check("a read key may not write", False, str(exc))
        try:
            api_as(key_token, "POST", "/v1/webhooks",
                   {"name": "nope", "url": "https://hooks.example.invalid/x", "events": ["*"]}, expect=403)
            check("a read key may not manage webhooks", True)
        except AssertionError as exc:
            check("a read key may not manage webhooks", False, str(exc))
        try:
            api_as(key_token, "GET", "/v1/api-keys", expect=403)
            check("a read key may not manage keys", True)
        except AssertionError as exc:
            check("a read key may not manage keys", False, str(exc))
        api("DELETE", f"/v1/api-keys/{key['id']}", expect=204)
        try:
            api_as(key_token, "GET", "/v1/users", expect=401)
            check("a revoked key is rejected", True)
        except AssertionError as exc:
            check("a revoked key is rejected", False, str(exc))

    if failures:
        dump_diagnostics()

    print(f"\n{failures} failure(s)")
    return 1 if failures else 0


def dump_diagnostics() -> None:
    """Prints the queue and the tail of the mail log, best effort."""
    print("\n== diagnostics ==")
    try:
        print("queue:")
        for entry in api("GET", "/v1/queue"):
            print(f"  {entry}")
    except Exception as exc:  # diagnostics must never mask the real failure
        print(f"  cannot read the queue: {exc}")
    try:
        print("last mail log lines:")
        for line in api("GET", "/v1/logs?lines=300").get("lines", []):
            print(f"  {line}")
    except Exception as exc:
        print(f"  cannot read the mail log: {exc}")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        # An unexpected exception is a failure too; dump the state that
        # explains it instead of a bare traceback.
        import traceback

        traceback.print_exc()
        dump_diagnostics()
        sys.exit(1)
