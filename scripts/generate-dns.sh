#!/usr/bin/env bash
# Prints the DNS records that must be published for a sending domain.
#
# The admin API is the source of truth for DKIM keys, so this script asks it
# rather than reading key files.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/generate-dns.sh [DOMAIN]

Prints the A, MX, SPF, DKIM and DMARC records for DOMAIN. Without an argument
the primary domain from .env is used.

The PTR record is not shown because it is not a DNS record: it is set in the
VPS provider's control panel and must point at SMTP_HOSTNAME.
EOF
}

case ${1:-} in
-h | --help)
	usage
	exit 0
	;;
esac

load_env
domain=${1:-$PRIMARY_DOMAIN}

response=$(api_call GET "/v1/domains/${domain}/dns")

if have jq; then
	printf '\nDNS records for %s\n\n' "$domain"
	printf '%-6s %-40s %s\n' TYPE NAME VALUE
	printf '%-6s %-40s %s\n' ---- ---- -----
	printf '%s' "$response" | jq -r '.records[] | [.type, .name, .value] | @tsv' |
		while IFS=$'\t' read -r type name value; do
			printf '%-6s %-40s %s\n' "$type" "$name" "$value"
		done

	printf '\nNotes\n\n'
	printf '%s' "$response" | jq -r '.records[] | select(.note != null) | "  \(.type) \(.name): \(.note)"'
	printf '%s' "$response" | jq -r '.notes[] | "  \(.)"'
	printf '\n'
else
	warn "jq is not installed; printing raw JSON"
	printf '%s\n' "$response"
fi
