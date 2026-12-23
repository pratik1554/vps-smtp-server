#!/usr/bin/env bash
# Removes the stack and the host configuration it installed.
#
# Mail data (queue, DKIM keys, admin state) is left in place unless --purge is
# given, because deleting DKIM keys makes every published record useless.
set -euo pipefail
# shellcheck source=scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/scripts/lib.sh"

usage() {
	cat <<'EOF'
usage: ./uninstall.sh [--purge]

  --purge   also delete DATA_DIR and LOG_DIR (irreversible)

Stops and removes the containers, the UFW rules for the mail ports, the
Fail2ban jails and the logrotate configuration.
EOF
}

PURGE=false
while [ $# -gt 0 ]; do
	case $1 in
	--purge)
		PURGE=true
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument: $1" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root: sudo ./uninstall.sh"

if [ -f "$REPO_ROOT/.env" ]; then
	load_env
else
	warn "$REPO_ROOT/.env is missing; using default paths"
	DATA_DIR=/var/lib/vps-smtp
	LOG_DIR=/var/log/vps-smtp
fi

log "stopping and removing the containers"
(cd "$REPO_ROOT" && docker compose down --remove-orphans) || warn "docker compose down failed"

log "removing firewall rules"
if have ufw; then
	for rule in 25/tcp 465/tcp 587/tcp 80/tcp 443/tcp; do
		ufw delete allow "$rule" >/dev/null 2>&1 || true
	done
fi

log "removing Fail2ban configuration"
rm -f /etc/fail2ban/jail.local \
	/etc/fail2ban/filter.d/vps-smtp-sasl.conf \
	/etc/fail2ban/filter.d/vps-smtp-relay.conf
if systemctl is-active --quiet fail2ban 2>/dev/null; then
	systemctl reload fail2ban || systemctl restart fail2ban || true
fi

rm -f /etc/logrotate.d/vps-smtp

if [ "$PURGE" = true ]; then
	printf 'This deletes %s and %s, including DKIM private keys.\n' "$DATA_DIR" "$LOG_DIR"
	read -r -p 'Type "delete" to confirm: ' answer
	if [ "$answer" = "delete" ]; then
		rm -rf "${DATA_DIR:?}" "${LOG_DIR:?}"
		log "data directories removed"
	else
		log "data directories kept"
	fi
else
	log "data in $DATA_DIR and $LOG_DIR was kept; re-run with --purge to delete it"
fi

log "uninstalled"
