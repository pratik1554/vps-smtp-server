#!/usr/bin/env bash
# Backs up everything that cannot be regenerated: the admin API state, the DKIM
# private keys, the agent specification and the secrets in .env. The SQLite
# database is snapshotted with VACUUM INTO inside the admin container, so the
# archive holds a consistent database even while the stack is writing.
#
# The mail queue is deliberately not included: it is transient, and a queued
# message is worth less than a clean restore.
#
# The archive is built under a temporary name, verified, checksummed and only
# then renamed into place, so a failed backup never leaves a half-written
# archive behind. Set BACKUP_PASSPHRASE to encrypt the archive with
# AES-256-CBC (openssl, PBKDF2); restore.sh decrypts it again.
set -euo pipefail
umask 077
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/backup.sh [DESTINATION]

Writes DESTINATION/vps-smtp-<timestamp>.tar.gz (default /var/backups/vps-smtp)
plus a .sha256 checksum next to it. The archive contains .env, so it holds the
admin and agent tokens: keep it somewhere only root can read. Set
BACKUP_PASSPHRASE in the environment to encrypt the archive instead
(restored with the same variable set).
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
require_cmd sha256sum

# snapshot_admin_db OUT writes a transactionally consistent copy of the admin
# API's SQLite database to OUT. Copying the live state.db files while the admin
# container is writing can capture a torn database or miss WAL contents, so
# the database is snapshotted by smtp-admin (VACUUM INTO) inside the container
# instead. If the stack is stopped, a one-off container reads the files.
snapshot_admin_db() {
	local out=$1 running=""
	require_cmd docker
	running=$(cd "$REPO_ROOT" && docker compose ps --status running --quiet admin-api 2>/dev/null) || running=""
	if [ -n "$running" ]; then
		(cd "$REPO_ROOT" && docker compose exec -T admin-api \
			/usr/local/bin/smtp-admin snapshot /var/lib/vps-smtp/admin -) >"$out"
	else
		# --entrypoint is explicit because compose run, unlike exec, would
		# prepend the image ENTRYPOINT (already smtp-admin) to the command.
		(cd "$REPO_ROOT" && docker compose run --rm --no-deps -T \
			--entrypoint /usr/local/bin/smtp-admin admin-api \
			snapshot /var/lib/vps-smtp/admin -) >"$out"
	fi
}

dest=${1:-/var/backups/vps-smtp}
stamp=$(date -u +%Y%m%dT%H%M%SZ)
target="$dest/vps-smtp-${stamp}.tar.gz"

mkdir -p "$dest"
chmod 0700 "$dest"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

[ -f "$REPO_ROOT/.env" ] || die "$REPO_ROOT/.env does not exist"
cp "$REPO_ROOT/.env" "$work/env"
for dir in mail dkim; do
	if [ -d "$DATA_DIR/$dir" ]; then
		cp -a "$DATA_DIR/$dir" "$work/$dir"
	else
		warn "$DATA_DIR/$dir does not exist yet"
	fi
done

if [ -d "$DATA_DIR/admin" ]; then
	mkdir -p "$work/admin"
	# Everything except the live SQLite files is copied as-is (legacy state
	# files from before SQLite may still be useful).
	for entry in "$DATA_DIR/admin"/* "$DATA_DIR/admin"/.[!.]* "$DATA_DIR/admin"/..?*; do
		[ -e "$entry" ] || continue
		case $(basename "$entry") in
		state.db | state.db-wal | state.db-shm) continue ;;
		esac
		cp -a "$entry" "$work/admin/"
	done
	if [ -f "$DATA_DIR/admin/state.db" ]; then
		snapshot_admin_db "$work/admin/state.db" ||
			die "cannot take a consistent snapshot of $DATA_DIR/admin/state.db"
		[ "$(head -c 15 "$work/admin/state.db")" = "SQLite format 3" ] ||
			die "the state snapshot is not a SQLite database"
		chmod 0600 "$work/admin/state.db"
	else
		warn "$DATA_DIR/admin/state.db does not exist; nothing to snapshot"
	fi
else
	warn "$DATA_DIR/admin does not exist yet"
fi

tmp="$target.tmp.$$"
trap 'rm -rf "$work"; rm -f "$tmp"' EXIT
tar -C "$work" -czf "$tmp" .

# Refuse to keep an archive tar cannot read back.
tar -tzf "$tmp" >/dev/null || die "verification failed: the new archive is unreadable"

if [ -n "${BACKUP_PASSPHRASE:-}" ]; then
	require_cmd openssl
	enc="$tmp.enc"
	openssl enc -aes-256-cbc -salt -pbkdf2 -pass env:BACKUP_PASSPHRASE \
		-in "$tmp" -out "$enc" || die "encryption failed"
	# Decrypt once to prove the passphrase and ciphertext agree.
	openssl enc -d -aes-256-cbc -salt -pbkdf2 -pass env:BACKUP_PASSPHRASE \
		-in "$enc" | tar -tzf - >/dev/null || die "verification failed: the encrypted archive does not decrypt cleanly"
	rm -f "$tmp"
	tmp="$enc"
	target="$target.enc"
fi

chmod 0600 "$tmp"
mv "$tmp" "$target"
trap - EXIT
rm -rf "$work"

# The checksum names the final file, so restore can verify it in place.
(cd "$dest" && sha256sum "$(basename "$target")" >"$(basename "$target").sha256")
chmod 0600 "$dest/$(basename "$target").sha256"

log "wrote $target ($(du -h "$target" | cut -f1)) and $target.sha256"
log "restore with: ./scripts/restore.sh $target"
