#!/usr/bin/env bash
# Pre-flight checks: is this VPS able to run the stack and to deliver mail?
#
# This script changes nothing. Run it before installing, and again after a
# provider has opened port 25 or set the PTR record.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/preflight.sh [--hostname mail.example.com] [--domain example.com]

  --hostname HOST   mail hostname to check forward and reverse DNS against
  --domain DOMAIN   primary sending domain (used for the MX check)
  -h, --help        show this help

Exit status is 0 when nothing failed, 1 otherwise.
EOF
}

HOSTNAME_ARG=""
DOMAIN_ARG=""
while [ $# -gt 0 ]; do
	case $1 in
	--hostname)
		HOSTNAME_ARG=${2:-}
		shift 2
		;;
	--domain)
		DOMAIN_ARG=${2:-}
		shift 2
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument: $1" ;;
	esac
done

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

printf '\n== system ==\n'

if [ -r /etc/os-release ]; then
	# shellcheck disable=SC1091
	. /etc/os-release
	if [ "${ID:-}" = "ubuntu" ] && [ "${VERSION_ID:-}" = "24.04" ]; then
		pass "Ubuntu ${VERSION_ID} (${PRETTY_NAME:-})"
	else
		note "expected Ubuntu 24.04, found ${PRETTY_NAME:-unknown}; the installer only supports Ubuntu"
	fi
else
	note "/etc/os-release is missing; cannot identify the distribution"
fi

arch=$(uname -m)
case "$arch" in
x86_64 | aarch64) pass "architecture $arch" ;;
*) note "architecture $arch is unusual for this stack" ;;
esac

if have free; then
	mem_mb=$(free -m | awk '/^Mem:/ {print $2}')
	if [ "${mem_mb:-0}" -ge 1800 ]; then
		pass "memory ${mem_mb} MB"
	else
		note "only ${mem_mb} MB of memory; 2 GB or more is recommended"
	fi
fi

if have df; then
	avail_kb=$(df -Pk /var | awk 'NR==2 {print $4}')
	if [ "${avail_kb:-0}" -ge 10485760 ]; then
		pass "disk space on /var: $((avail_kb / 1024)) MB free"
	else
		note "only $((avail_kb / 1024)) MB free on /var; 10 GB or more is recommended"
	fi
fi

printf '\n== network ==\n'

public_ip=${PUBLIC_IP:-$(detect_public_ip)}
if [ -n "$public_ip" ]; then
	pass "public IPv4 address $public_ip"
else
	fail "could not determine the public IPv4 address; pass --public-ip to install.sh"
fi

# Outbound port 25 is the single most common reason a new server cannot send.
printf '\n== outbound port 25 ==\n'
reachable=0
for target in gmail-smtp-in.l.google.com mail.protection.outlook.com mx.zoho.com; do
	if can_connect "$target" 25; then
		pass "port 25 reachable: $target"
		reachable=$((reachable + 1))
	else
		info "no answer on port 25 from $target"
	fi
done
if [ "$reachable" -eq 0 ]; then
	fail "outbound port 25 is blocked"
	info "Ask your provider to unblock it. Until then no mail can leave this server."
	info "Common alternatives: a provider that allows port 25 by default, or a smarthost."
else
	pass "outbound port 25 works ($reachable of 3 targets answered)"
fi

printf '\n== DNS ==\n'
if ! have dig; then
	note "dig is not installed; install bind9-dnsutils for the DNS checks"
else
	if [ -n "$public_ip" ]; then
		ptr=$(dig +short +time=5 +tries=2 -x "$public_ip" 2>/dev/null | head -n 1 || true)
		ptr=${ptr%.}
		if [ -z "$ptr" ]; then
			fail "no PTR record for $public_ip"
			info "Set it in the VPS provider's control panel, not in your DNS zone."
		elif [ -n "$HOSTNAME_ARG" ] && [ "$ptr" != "$HOSTNAME_ARG" ]; then
			fail "PTR for $public_ip is $ptr, expected $HOSTNAME_ARG"
		else
			pass "PTR for $public_ip is $ptr"
		fi
	fi

	if [ -n "$HOSTNAME_ARG" ]; then
		addrs=$(dig +short +time=5 +tries=2 A "$HOSTNAME_ARG" 2>/dev/null || true)
		if [ -z "$addrs" ]; then
			fail "$HOSTNAME_ARG has no A record"
		elif [ -n "$public_ip" ] && ! grep -qx "$public_ip" <<<"$addrs"; then
			fail "$HOSTNAME_ARG resolves to $(tr '\n' ' ' <<<"$addrs"), not $public_ip"
		else
			pass "$HOSTNAME_ARG resolves to $(tr '\n' ' ' <<<"$addrs")"
		fi
	fi

	if [ -n "$DOMAIN_ARG" ]; then
		mx=$(dig +short +time=5 +tries=2 MX "$DOMAIN_ARG" 2>/dev/null || true)
		if [ -z "$mx" ]; then
			note "$DOMAIN_ARG has no MX record yet; ./scripts/generate-dns.sh prints the one to add"
		else
			pass "$DOMAIN_ARG MX: $(tr '\n' ' ' <<<"$mx")"
		fi
	fi
fi

printf '\n== IP reputation ==\n'
if [ -n "$public_ip" ] && have dig; then
	rev=$(reverse_ip "$public_ip")
	for zone in zen.spamhaus.org bl.spamcop.net b.barracudacentral.org psbl.surriel.com; do
		answer=$(dig +short +time=5 +tries=2 "${rev}.${zone}" 2>/dev/null || true)
		case "$answer" in
		127.255.255.*) note "$zone refused the query; check with a local resolver" ;;
		127.*) fail "$zone lists this address ($answer)" ;;
		"") pass "$zone: not listed" ;;
		*) note "$zone returned an unexpected answer: $answer" ;;
		esac
	done
else
	note "skipped: dig or the public IP is unavailable"
fi

printf '\n== ports in use ==\n'
for port in 25 465 587 80 443; do
	if port_in_use "$port"; then
		fail "port $port is already in use"
	else
		pass "port $port is free"
	fi
done

printf '\n== software ==\n'
if have docker && docker compose version >/dev/null 2>&1; then
	pass "docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '?') with the compose plugin"
else
	note "Docker with the compose plugin is not installed; install.sh will install it"
fi

for svc in postfix exim4 sendmail; do
	if systemctl is-active --quiet "$svc" 2>/dev/null; then
		fail "the host MTA $svc is running and will fight over port 25; install.sh stops it"
	fi
done

printf '\n== summary ==\n'
printf '  %d failure(s), %d warning(s)\n' "$failures" "$warnings"
if [ "$failures" -gt 0 ]; then
	printf '  Fix the failures before installing.\n\n'
	exit 1
fi
printf '  This host looks ready.\n\n'
