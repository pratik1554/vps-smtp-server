#!/bin/sh
# =============================================================================
# Caddy entrypoint.
#
# The Caddyfile is generated here rather than mounted, so that the ACME contact
# address can be omitted when it is not set. Caddy is the only ACME client in
# this stack: it obtains certificates for both the admin hostname and the mail
# hostname, and the mail agent copies the mail certificate into Postfix.
# =============================================================================
set -eu

: "${SMTP_HOSTNAME:?SMTP_HOSTNAME is required}"
: "${ADMIN_HOSTNAME:?ADMIN_HOSTNAME is required}"

CADDYFILE=/tmp/Caddyfile

{
	echo "{"
	if [ -n "${ACME_EMAIL:-}" ]; then
		echo "	email ${ACME_EMAIL}"
	fi
	cat <<'EOF'
	storage file_system {
		root /data
	}
}

EOF
	cat <<EOF
${ADMIN_HOSTNAME} {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8080
	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		X-Content-Type-Options "nosniff"
		X-Frame-Options "DENY"
		Referrer-Policy "no-referrer"
		-Server
	}
}

# This site exists so that Caddy obtains and renews a certificate for the mail
# hostname. SMTP itself is served by Postfix on ports 25, 465 and 587.
${SMTP_HOSTNAME} {
	respond "vps-smtp-server: SMTP is served on ports 25, 465 and 587." 200
}
EOF
} > "$CADDYFILE"

caddy validate --config "$CADDYFILE" --adapter caddyfile
exec caddy run --config "$CADDYFILE" --adapter caddyfile
