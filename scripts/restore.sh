#!/usr/bin/env bash
# Restores a backup written by backup.sh.
#
# The stack is stopped before any state directory is replaced, because the
# containers write to them. If the stack cannot be stopped the restore aborts
# instead of copying over live state. The data directory is taken from the
# .env inside the archive, not from the .env currently in the repository, so
# restoring onto a host with a different layout still lands in the right place.
set -euo pipefail
umask 077
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/restore.sh ARCHIVE

Verifies ARCHIVE against its .sha256 checksum when one is present, stops the
stack, replaces the state directories with the ones in ARCHIVE, restores .env
and starts the stack again. Encrypted archives (backup.sh with
BACKUP_PASSPHRASE set) need the same BACKUP_PASSPHRASE here. Run as root.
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
require_cmd tar
require_cmd sha256sum

archive_dir=$(cd "$(dirname "$archive")" && pwd)
archive_base=$(basename "$archive")

if [ -f "$archive.sha256" ]; then
	log "verifying checksum"
	(cd "$archive_dir" && sha256sum -c "$archive_base.sha256" >/dev/null) ||
		die "checksum verification failed for $archive_base; refusing to restore"
else
	warn "no checksum file found next to $archive_base; continuing without verification"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

plain="$archive"
case $archive in
*.enc)
	[ -n "${BACKUP_PASSPHRASE:-}" ] ||
		die "encrypted archive: set BACKUP_PASSPHRASE to the passphrase used at backup time"
	require_cmd openssl
	plain="$work/archive.tar.gz"
	log "decrypting archive"
	openssl enc -d -aes-256-cbc -salt -pbkdf2 -pass env:BACKUP_PASSPHRASE \
		-in "$archive" -out "$plain" || die "decryption failed (wrong BACKUP_PASSPHRASE?)"
	;;
esac

log "unpacking archive"
tar -C "$work" -xzf "$plain" || die "archive is corrupt or not a backup.tar.gz"
[ -f "$work/env" ] || die "archive does not contain an env file"

# The destination layout comes from the archived .env.
restore_data_dir=$(sed -n 's/^DATA_DIR=//p' "$work/env" | tail -n 1 | tr -d "\"'\r")
if [ -z "$restore_data_dir" ]; then
	restore_data_dir=${DATA_DIR:-/var/lib/vps-smtp}
	warn "archive has no DATA_DIR; falling back to $restore_data_dir"
fi
mkdir -p "$restore_data_dir"

log "stopping the stack"
(cd "$REPO_ROOT" && docker compose down) ||
	die "docker compose down failed; stop the stack manually, then re-run the restore"

cp "$work/env" "$REPO_ROOT/.env"
chmod 0600 "$REPO_ROOT/.env"

for dir in admin mail dkim; do
	if [ -d "$work/$dir" ]; then
		rm -rf "${restore_data_dir:?}/$dir"
		cp -a "$work/$dir" "$restore_data_dir/$dir"
		log "restored $restore_data_dir/$dir"
	fi
done

# The admin API runs as uid 10001 inside its container.
if [ -d "$restore_data_dir/admin" ]; then
	chown -R 10001:10001 "$restore_data_dir/admin" 2>/dev/null ||
		warn "cannot chown $restore_data_dir/admin"
fi

log "starting the stack"
(cd "$REPO_ROOT" && docker compose up -d)

log "restored. Check the result with ./scripts/healthcheck.sh"
