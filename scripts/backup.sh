#!/usr/bin/env bash
# Backs up everything that cannot be regenerated: the admin API state, the DKIM
# private keys, the agent specification and the secrets in .env.
#
# The mail queue is deliberately not included: it is transient, and a queued
# message is worth less than a clean restore.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/backup.sh [DESTINATION]

Writes DESTINATION/vps-smtp-<timestamp>.tar.gz (default /var/backups/vps-smtp).
The archive contains .env, so it holds the admin and agent tokens: keep it
somewhere only root can read.
EOF
}

case ${1:-} in
-h | --help)
	usage
	exit 0
	;;
esac

load_env
require_cmd tar

dest=${1:-/var/backups/vps-smtp}
stamp=$(date -u +%Y%m%dT%H%M%SZ)
target="$dest/vps-smtp-${stamp}.tar.gz"

mkdir -p "$dest"
chmod 0700 "$dest"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp "$REPO_ROOT/.env" "$work/env"
for dir in admin mail dkim; do
	if [ -d "$DATA_DIR/$dir" ]; then
		cp -a "$DATA_DIR/$dir" "$work/$dir"
	else
		warn "$DATA_DIR/$dir does not exist yet"
	fi
done

tar -C "$work" -czf "$target" .
chmod 0600 "$target"

log "wrote $target ($(du -h "$target" | cut -f1))"
log "restore with: ./scripts/restore.sh $target"
