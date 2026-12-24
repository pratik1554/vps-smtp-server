#!/usr/bin/env bash
# End-to-end recovery test for a running stack.
#
# Verifies that backup.sh takes a consistent snapshot of the live SQLite state
# while the stack is writing, that restore.sh refuses a corrupted archive
# without touching the running stack, that a failure during the swap rolls back
# to the previous state and restarts the old stack, and that a good restore
# brings back the state from the archive.
#
# Destructive: the stack's state is replaced with a backup taken at the start.
# Run it in CI or on a disposable test host, as root, after the smoke test.
set -euo pipefail
umask 077
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[ "$(id -u)" -eq 0 ] || die "run as root (restore.sh requires it)"
require_cmd curl
require_cmd docker
load_env

primary=${PRIMARY_DOMAIN:?PRIMARY_DOMAIN is not set in .env}
suffix=$$
marker="restore-marker-${suffix}@${primary}"
other="after-backup-${suffix}@${primary}"
pass="recovery-test-$$"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

has_user() {
	local users
	users=$(api_call GET /v1/users)
	grep -q "\"username\":\"$1\"" <<<"$users"
}

wait_healthy() {
	local body attempt=0
	while [ "$attempt" -lt 90 ]; do
		attempt=$((attempt + 1))
		body=$(curl -fsS --max-time 3 -H "Authorization: Bearer ${ADMIN_TOKEN:?}" \
			http://127.0.0.1:8080/healthz 2>/dev/null) || body=""
		if grep -q '"status":"ok"' <<<"$body"; then
			return 0
		fi
		sleep 2
	done
	die "the admin API did not return to health within 3 minutes"
}

log "waiting for the stack"
wait_healthy

log "creating marker account $marker"
api_call POST /v1/users "{\"username\":\"$marker\",\"domains\":[\"$primary\"]}" >/dev/null
has_user "$marker" || die "the marker account was not created"

log "taking a backup while the stack is stopped"
(cd "$REPO_ROOT" && docker compose stop) || die "docker compose stop failed"
bash "$REPO_ROOT/scripts/backup.sh" "$work/stopped" >/dev/null
stopped=$(find "$work/stopped" -maxdepth 1 -name 'vps-smtp-*.tar.gz' -print -quit)
[ -n "$stopped" ] || die "backup.sh wrote no archive while the stack was stopped"
[ -f "$stopped.sha256" ] || die "backup.sh wrote no checksum for the stopped-stack archive"
stopped_list=$(tar -tzf "$stopped") || die "the stopped-stack archive is unreadable"
grep -q '^\./admin/state\.db$' <<<"$stopped_list" ||
	die "the stopped-stack backup has no admin state database"
(cd "$REPO_ROOT" && docker compose start) || die "docker compose start failed"
wait_healthy
has_user "$marker" || die "the marker account did not survive a stopped-stack backup"

log "taking a plain backup"
bash "$REPO_ROOT/scripts/backup.sh" "$work/plain" >/dev/null
plain=$(find "$work/plain" -maxdepth 1 -name 'vps-smtp-*.tar.gz' -print -quit)
[ -n "$plain" ] || die "backup.sh wrote no plain archive"
[ -f "$plain.sha256" ] || die "backup.sh wrote no checksum for the plain archive"

log "taking an encrypted backup"
BACKUP_PASSPHRASE=$pass bash "$REPO_ROOT/scripts/backup.sh" "$work/enc" >/dev/null
enc=$(find "$work/enc" -maxdepth 1 -name 'vps-smtp-*.tar.gz.enc' -print -quit)
[ -n "$enc" ] || die "backup.sh wrote no encrypted archive"
[ -f "$enc.sha256" ] || die "backup.sh wrote no checksum for the encrypted archive"

log "mutating the state after the backup"
api_call DELETE "/v1/users/$marker" >/dev/null
api_call POST /v1/users "{\"username\":\"$other\",\"domains\":[\"$primary\"]}" >/dev/null
has_user "$marker" && die "the marker account is still present after delete"
has_user "$other" || die "the post-backup account was not created"

log "an archive with a bad checksum must be refused"
bad="$work/bad"
mkdir -p "$bad"
cp "$plain" "$bad/$(basename "$plain")"
cp "$plain.sha256" "$bad/$(basename "$plain").sha256"
printf 'corrupt' | dd of="$bad/$(basename "$plain")" bs=1 seek=32 conv=notrunc status=none
if bash "$REPO_ROOT/scripts/restore.sh" "$bad/$(basename "$plain")" >"$work/bad.log" 2>&1; then
	die "restore accepted an archive with a bad checksum"
fi
grep -q "checksum" "$work/bad.log" ||
	die "restore did not fail on the checksum: $(cat "$work/bad.log")"
has_user "$marker" && die "the state changed after a refused restore"
has_user "$other" || die "the running state was lost after a refused restore"

log "a failure during the swap must roll back"
if RESTORE_TEST_FAIL_AFTER_SWAP=1 BACKUP_PASSPHRASE=$pass \
	bash "$REPO_ROOT/scripts/restore.sh" "$enc" >"$work/rollback.log" 2>&1; then
	die "restore succeeded despite the injected fault"
fi
grep -q "putting the previous state back" "$work/rollback.log" ||
	die "restore did not attempt a rollback: $(cat "$work/rollback.log")"
wait_healthy
has_user "$other" || die "the rollback did not restore the pre-restore state"
has_user "$marker" && die "the rolled-back state contains the archived marker account"

log "restoring from the encrypted archive"
BACKUP_PASSPHRASE=$pass bash "$REPO_ROOT/scripts/restore.sh" "$enc"
wait_healthy
has_user "$marker" || die "the restored state is missing the marker account"
has_user "$other" && die "the restored state still contains the post-backup account"

log "restarting the stack to verify restart recovery"
(cd "$REPO_ROOT" && docker compose restart) || die "docker compose restart failed"
wait_healthy
has_user "$marker" || die "the marker account did not survive a restart"
has_user "$other" && die "the post-backup account reappeared after a restart"

log "recovery test passed"
