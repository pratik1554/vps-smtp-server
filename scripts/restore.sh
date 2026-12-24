#!/usr/bin/env bash
# Restores a backup written by backup.sh.
#
# The archive is verified and unpacked into a staging directory before the
# running stack is touched. The stack is then stopped, the current state
# directories are moved aside and the staged ones are moved into place. If the
# swap or starting the stack fails, the previous directories and .env are put
# back and the old stack is started again, so a failed restore never leaves the
# host with neither the new nor the old state.
#
# The data directory is taken from the .env inside the archive, not from the
# .env currently in the repository, so restoring onto a host with a different
# layout still lands in the right place.
set -euo pipefail
umask 077
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
	cat <<'EOF'
usage: ./scripts/restore.sh ARCHIVE

Verifies ARCHIVE against its .sha256 checksum when one is present, stops the
stack, replaces the state directories with the ones in ARCHIVE, restores .env
and starts the stack again. If the swap or the restart fails, the previous
state and .env are put back. Encrypted archives (backup.sh with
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
require_cmd docker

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
stage=""
rollback=""
swapping=0
cleanup() {
	rm -rf "$work"
	# Until the swap begins, the staging and rollback directories only hold
	# copies made by this run. Once it begins, the rollback directory holds
	# the previous state and must survive an interrupted run.
	if [ "$swapping" -eq 0 ]; then
		if [ -n "$stage" ]; then rm -rf "$stage"; fi
		if [ -n "$rollback" ]; then rm -rf "$rollback"; fi
	fi
}
trap cleanup EXIT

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
case $restore_data_dir in
/*) ;;
*) die "DATA_DIR in the archived .env is not an absolute path: $restore_data_dir" ;;
esac
if [ ! -d "$restore_data_dir" ]; then
	# Under umask 077 mkdir would make the directories 0700, locking the
	# unprivileged admin container out of its bind mount.
	(umask 022 && mkdir -p "$restore_data_dir") || die "cannot create $restore_data_dir"
fi

# Refuse obvious corruption before stopping anything.
for dir in admin mail dkim; do
	if [ -f "$work/$dir/state.db" ]; then
		[ "$(head -c 15 "$work/$dir/state.db")" = "SQLite format 3" ] ||
			die "the admin state database in the archive is not a SQLite database"
	fi
done

# Stage the new directories on the same filesystem as the live ones so the
# final swap is a set of renames. A failure here leaves the stack untouched.
stage="$restore_data_dir/.restore-stage.$$"
mkdir -p "$stage" || die "cannot create the staging directory $stage"
dirs=()
for dir in admin mail dkim; do
	if [ -d "$work/$dir" ]; then
		cp -a "$work/$dir" "$stage/$dir" || die "cannot stage $restore_data_dir/$dir"
		dirs+=("$dir")
	fi
done
if [ "${#dirs[@]}" -eq 0 ]; then
	warn "archive contains no state directories; only .env will be restored"
fi
# The admin API runs as uid 10001 inside its container.
if [ -d "$stage/admin" ]; then
	chown -R 10001:10001 "$stage/admin" 2>/dev/null ||
		warn "cannot chown $stage/admin"
fi

log "stopping the stack"
(cd "$REPO_ROOT" && docker compose down) ||
	die "docker compose down failed; stop the stack manually, then re-run the restore"

rollback="$restore_data_dir/.restore-rollback.$$"
mkdir -p "$rollback" || die "cannot create the rollback directory $rollback"
if [ -f "$REPO_ROOT/.env" ]; then
	cp "$REPO_ROOT/.env" "$rollback/env" || die "cannot save the current .env"
fi
swapping=1

moved_old=()
installed=()

# rollback_restore puts the previous directories, .env and stack back. It is
# best effort: each step is attempted even if an earlier one failed.
rollback_restore() {
	local dir
	set +e
	warn "restore failed; putting the previous state back"
	for dir in "${installed[@]}"; do
		rm -rf "${restore_data_dir:?}/$dir"
	done
	for dir in "${moved_old[@]}"; do
		mv "$rollback/$dir" "$restore_data_dir/$dir"
	done
	if [ -f "$rollback/env" ]; then
		cp "$rollback/env" "$REPO_ROOT/.env"
		chmod 0600 "$REPO_ROOT/.env"
	else
		rm -f "$REPO_ROOT/.env"
	fi
	if (cd "$REPO_ROOT" && docker compose up -d); then
		log "the previous state is running again"
		rm -rf "$rollback"
		swapping=0
		set -e
		return 0
	fi
	warn "could not start the stack with the previous state; inspect $rollback"
	return 1
}

apply_restore() {
	local dir
	for dir in "${dirs[@]}"; do
		if [ -e "$restore_data_dir/$dir" ]; then
			mv "$restore_data_dir/$dir" "$rollback/$dir" || return 1
			moved_old+=("$dir")
		fi
	done
	for dir in "${dirs[@]}"; do
		mv "$stage/$dir" "$restore_data_dir/$dir" || return 1
		installed+=("$dir")
	done
	# Test hook used by scripts/test-recovery.sh to prove the rollback path.
	if [ "${RESTORE_TEST_FAIL_AFTER_SWAP:-0}" = "1" ]; then
		warn "test fault injection: failing after the swap"
		return 1
	fi
	cp "$work/env" "$REPO_ROOT/.env" || return 1
	chmod 0600 "$REPO_ROOT/.env" || return 1
	(cd "$REPO_ROOT" && docker compose up -d) || return 1
	return 0
}

if ! apply_restore; then
	rollback_restore ||
		die "restore failed and the previous stack could not be restarted; see $rollback"
	die "restore failed; the previous state was put back"
fi

rm -rf "$stage" "$rollback"
swapping=0
log "restored. Check the result with ./scripts/healthcheck.sh"
