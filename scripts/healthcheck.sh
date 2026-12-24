#!/usr/bin/env bash
# Verifies a running installation: containers, ports, TLS, DNS, queue and
# Fail2ban. Exits non-zero when something is broken.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/healthcheck.sh [--domain DOMAIN]...

Checks the running stack. Without --domain the primary domain from .env is
verified. Repeat --domain to check several sending domains.
EOF
}

DOMAINS=()
while [ $# -gt 0 ]; do
	case $1 in
	--domain)
		DOMAINS+=("${2:-}")
		shift 2
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument: $1" ;;
	esac
done

load_env
require_cmd curl
if [ ${#DOMAINS[@]} -eq 0 ]; then
	DOMAINS=("$PRIMARY_DOMAIN")
fi

failures=0
warnings=0
pass() {
	printf '  PASS  %s\n' "$*"
}
fail() {
	printf '  FAIL  %s\n' "$*"
	failures=$((failures + 1))
}
note() {
	printf '  WARN  %s\n' "$*"
	warnings=$((warnings + 1))
}
info() { printf '        %s\n' "$*"; }

printf '\n== containers ==\n'
if have docker; then
	for container in vps-smtp-mail vps-smtp-admin vps-smtp-caddy; do
		state=$(docker inspect -f '{{.State.Status}}' "$container" 2>/dev/null || echo missing)
		health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container" 2>/dev/null || echo none)
		if [ "$state" = "missing" ]; then
			if [ "$container" = "vps-smtp-caddy" ]; then
				info "$container is not running (only needed with the tls profile)"
			else
				fail "$container is not running"
			fi
		elif [ "$health" = "unhealthy" ]; then
			fail "$container is running but unhealthy"
		elif [ "$health" = "starting" ]; then
			note "$container is still starting"
		else
			pass "$container is $state${health:+, health $health}"
		fi
	done
else
	fail "docker is not available"
fi

printf '\n== ports ==\n'
for port in 25 465 587; do
	if port_in_use "$port"; then
		pass "port $port is listening"
	else
		fail "port $port is not listening"
	fi
done

printf '\n== TLS ==\n'
if have openssl; then
	for spec in "587 starttls" "465 implicit"; do
		port=${spec%% *}
		mode=${spec##* }
		args=(-connect "127.0.0.1:${port}" -servername "$SMTP_HOSTNAME")
		if [ "$mode" = "starttls" ]; then
			args+=(-starttls smtp)
		fi

		if ! cert=$(timeout 20 openssl s_client "${args[@]}" </dev/null 2>/dev/null |
			openssl x509 -noout -subject -issuer -enddate 2>/dev/null); then
			fail "no usable TLS certificate on port $port"
			continue
		fi
		subject=$(sed -n 's/^subject=//p' <<<"$cert")
		issuer=$(sed -n 's/^issuer=//p' <<<"$cert")
		not_after=$(sed -n 's/^notAfter=//p' <<<"$cert")
		info "subject: $subject"
		info "expires: $not_after"

		if timeout 20 openssl s_client "${args[@]}" </dev/null 2>/dev/null |
			openssl x509 -checkend 2592000 >/dev/null 2>&1; then
			pass "the certificate on port $port is valid for more than 30 days"
		else
			fail "the certificate on port $port expires within 30 days"
		fi

		if [ "$subject" = "$issuer" ]; then
			note "the certificate on port $port is self-signed; Caddy has not delivered a real one yet"
		fi
	done
else
	note "openssl is not installed; skipping the TLS checks"
fi

printf '\n== admin API and agent ==\n'
if health=$(api_call GET /healthz 2>/dev/null); then
	status=$(printf '%s' "$health" | jq -r '.status' 2>/dev/null || echo unknown)
	if [ "$status" = "ok" ]; then
		pass "the admin API and the mail agent agree on the state"
	else
		fail "the admin API reports status=$status"
		printf '%s' "$health" | jq -r '.agent.checks[]? | "        agent \(.name): \(if .ok then "ok" else "FAILED" end) \(.detail // "")"'
		printf '%s' "$health" | jq -r '.sync.warnings[]? | "        warning: \(.)"'
		printf '%s' "$health" | jq -r '.disk? // empty | "        admin state disk: \(.used_percent)% used, \(.free_bytes) bytes free"'
		printf '%s' "$health" | jq -r '.disk_error? // empty | "        admin state disk error: \(.)"'
	fi

	keys=$(printf '%s' "$health" | jq -r '.sync.keys // {} | to_entries[] | select(.value != "ok") | "\(.key) is \(.value)"')
	if [ -n "$keys" ]; then
		while IFS= read -r line; do
			fail "DKIM key $line"
		done <<<"$keys"
	fi

	dead=$(printf '%s' "$health" | jq -r '.webhooks.dead_deliveries // 0' 2>/dev/null || echo 0)
	if [ "${dead:-0}" -gt 0 ]; then
		note "$dead webhook delivery/deliveries are dead; inspect the Webhooks page or /v1/webhook-deliveries?status=dead"
	fi
else
	fail "the admin API is not answering on 127.0.0.1:8080"
fi

if curl -fsS --max-time 10 -o /dev/null http://127.0.0.1:8080/ 2>/dev/null; then
	pass "the dashboard is served on the admin API"
else
	fail "the dashboard is not being served"
fi

printf '\n== DNS ==\n'
for domain in "${DOMAINS[@]}"; do
	if ! verify=$(api_call GET "/v1/domains/${domain}/verify" 2>/dev/null); then
		fail "$domain is not registered"
		continue
	fi
	checks=$(printf '%s' "$verify" | jq -r '.checks[] | "\(.ok)\t\(.name)\t\(.detail)"')
	while IFS=$'\t' read -r ok name detail; do
		if [ "$ok" = "true" ]; then
			pass "$domain $name: $detail"
		else
			fail "$domain $name: $detail"
		fi
	done <<<"$checks"
done

printf '\n== queue and log ==\n'
if queue=$(api_call GET /v1/queue 2>/dev/null); then
	count=$(printf '%s' "$queue" | jq 'length')
	if [ "$count" -gt 100 ]; then
		note "the queue holds $count messages"
	else
		pass "the queue holds $count messages"
	fi
else
	fail "cannot read the queue"
fi

if [ -d "$LOG_DIR" ]; then
	info "log directory: $(du -sh "$LOG_DIR" 2>/dev/null | cut -f1)"
fi

printf '\n== fail2ban ==\n'
if have fail2ban-client; then
	if status=$(fail2ban-client status vps-smtp-sasl 2>/dev/null); then
		banned=$(awk '/Currently banned/ {print $NF}' <<<"$status")
		pass "jail vps-smtp-sasl is active (${banned:-0} banned)"
	else
		fail "jail vps-smtp-sasl is not running"
	fi
else
	note "fail2ban-client is not installed"
fi

printf '\n== summary ==\n'
printf '  %d failure(s), %d warning(s)\n\n' "$failures" "$warnings"
[ "$failures" -eq 0 ]
