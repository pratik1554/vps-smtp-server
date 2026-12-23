#!/usr/bin/env bash
# Restores a backup written by backup.sh.
#
# The stack must be stopped first, because the archive replaces the state
# directories the containers write to.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/restore.sh ARCHIVE

Stops the stack, replaces the state directories with the ones in ARCHIVE,
restores .env and starts the stack again. Run as root.
EOF
}

case ${1:-} in
-h | --help | "")
	usage
	exit 0
	;;
esac

archive=$1
[ -f "$archive" ] || die "$archive does not exist"
[ "$(id -u)" -eq 0 ] || die "run as root"

load_env

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -C "$work" -xzf "$archive"
[ -f "$work/env" ] || die "$archive does not contain an env file"

log "stopping the stack"
(cd "$REPO_ROOT" && docker compose down) || warn "docker compose down failed"

cp "$work/env" "$REPO_ROOT/.env"
chmod 0600 "$REPO_ROOT/.env"

for dir in admin mail dkim; do
	if [ -d "$work/$dir" ]; then
		rm -rf "${DATA_DIR:?}/$dir"
		cp -a "$work/$dir" "$DATA_DIR/$dir"
		log "restored $DATA_DIR/$dir"
	fi
done

# The admin API runs as uid 10001 inside its container.
chown -R 10001:10001 "$DATA_DIR/admin" 2>/dev/null || warn "cannot chown $DATA_DIR/admin"

log "starting the stack"
(cd "$REPO_ROOT" && docker compose up -d)

log "restored. Check the result with ./scripts/healthcheck.sh"
