#!/usr/bin/env bash
# =============================================================================
# Mail container entrypoint.
#
# Renders the configuration from /opt/config, then supervises rsyslog, Postfix,
# Dovecot, Rspamd and the mail agent. If any of them exits, the whole container
# stops so that Docker's restart policy can bring it back cleanly.
# =============================================================================
set -euo pipefail

log() { printf '%s mail-entrypoint: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
die() { log "FATAL: $*"; exit 1; }

: "${SMTP_HOSTNAME:?SMTP_HOSTNAME is required}"
: "${AGENT_TOKEN:?AGENT_TOKEN is required}"
: "${INTERNAL_TOKEN:?INTERNAL_TOKEN is required}"

CONFIG_DIR=${CONFIG_DIR:-/opt/config}
POSTFIX_DIR=/etc/postfix
DOVECOT_DIR=/etc/dovecot
RSPAMD_DIR=/etc/rspamd
DKIM_DIR=/var/lib/rspamd/dkim
AGENT_STATE_DIR=/var/lib/vps-smtp/mail
LOG_DIR=/var/log/mail
TLS_DIR=$POSTFIX_DIR/tls
TEST_MODE=${SMTP_TEST_MODE:-false}
SINK_DIR=${SINK_DIR:-/var/log/mail/sink}

case "${ENABLE_IPV6:-false}" in
true) POSTFIX_INET_PROTOCOLS=all ;;
false) POSTFIX_INET_PROTOCOLS=ipv4 ;;
*) die "ENABLE_IPV6 must be true or false" ;;
esac
export POSTFIX_INET_PROTOCOLS

mkdir -p "$LOG_DIR" "$TLS_DIR" "$AGENT_STATE_DIR" "$DKIM_DIR" "$SINK_DIR" /run/rspamd
if id _rspamd >/dev/null 2>&1; then
	chown _rspamd:_rspamd /run/rspamd || true
fi
# A stale pidfile from an ungraceful restart would stop rsyslogd from starting.
rm -f /run/rsyslogd.pid

# The queue directory is a volume, so the subdirectories the package creates
# at install time are missing on a fresh host. Create them explicitly;
# postfix check below repairs their ownership.
for queue_dir in active bounce corrupt defer deferred hold incoming maildrop private public saved trace; do
	mkdir -p "/var/spool/postfix/$queue_dir"
done
# The distribution's rsyslog snippet adds a syslog socket inside the queue
# directory. Without the directory rsyslogd logs an error on every start.
mkdir -p /var/spool/postfix/dev
chown postfix:postfix /var/spool/postfix/dev || true
mkdir -p /var/lib/postfix

# rsyslog drops privileges to the syslog user after startup. Without this it
# cannot create mail.log inside the bind-mounted log directory, exits, and the
# supervisor stops the whole container.
if id syslog >/dev/null 2>&1; then
	log_owner=syslog
else
	log_owner=root
fi
touch "$LOG_DIR/mail.log"
chown "$log_owner:adm" "$LOG_DIR" "$LOG_DIR/mail.log" || true
chmod 0775 "$LOG_DIR" || true
chmod 0660 "$LOG_DIR/mail.log" || true

# --- pipe transport environment ----------------------------------------------
# Postfix runs pipe commands with a minimal environment. export_environment in
# main.cf carries these variables, and this file is the fallback the agent
# reads when they are missing. Only the pipe transports (running as nobody)
# need it, so it is owned by nobody and readable only by its owner.
mkdir -p /etc/vps-smtp
{
	printf 'AGENT_TOKEN=%s\n' "$AGENT_TOKEN"
	printf 'INTERNAL_TOKEN=%s\n' "$INTERNAL_TOKEN"
	printf 'SMTP_HOSTNAME=%s\n' "$SMTP_HOSTNAME"
	printf 'ADMIN_API_URL=%s\n' "${ADMIN_API_URL:-http://127.0.0.1:8080}"
	printf 'SINK_DIR=%s\n' "$SINK_DIR"
	printf 'SMTP_TEST_MODE=%s\n' "$TEST_MODE"
} >/etc/vps-smtp/agent.env
chown nobody:nogroup /etc/vps-smtp/agent.env
chmod 0600 /etc/vps-smtp/agent.env

# --- render configuration ----------------------------------------------------
# The variable list is explicit so that Postfix's own $variables survive:
# envsubst only touches the names listed here.

# Postfix's smtpd_recipient_limit enforces the per-message recipient limit on
# the submission services (master.cf.tmpl). Validate it here so a typo stops
# the container instead of silently disabling the limit.
SMTP_MAX_RECIPIENTS=${SMTP_MAX_RECIPIENTS:-50}
case "$SMTP_MAX_RECIPIENTS" in
	''|*[!0-9]*) die "SMTP_MAX_RECIPIENTS must be a positive integer" ;;
esac
if [ "$SMTP_MAX_RECIPIENTS" -le 0 ]; then
	die "SMTP_MAX_RECIPIENTS must be a positive integer"
fi
export SMTP_MAX_RECIPIENTS

# shellcheck disable=SC2016 # the names are literal: envsubst expands them
VARS='${SMTP_HOSTNAME} ${PRIMARY_DOMAIN} ${POSTFIX_INET_PROTOCOLS} ${MESSAGE_SIZE_LIMIT} ${SMTP_DEST_CONCURRENCY} ${SMTP_DEST_RATE_DELAY} ${SMTP_MAX_RECIPIENTS}'
envsubst "$VARS" <"$CONFIG_DIR/postfix/main.cf.tmpl" >"$POSTFIX_DIR/main.cf"
envsubst "$VARS" <"$CONFIG_DIR/postfix/master.cf.tmpl" >"$POSTFIX_DIR/master.cf"
chmod 0644 "$POSTFIX_DIR/main.cf" "$POSTFIX_DIR/master.cf"
install -m 0644 "$CONFIG_DIR/dovecot/dovecot.conf" "$DOVECOT_DIR/dovecot.conf"

if [ "$TEST_MODE" = "true" ]; then
	log "test mode: all outbound mail is routed to the sink transport"
	# Both transports are needed: relayed mail (the normal case here) goes
	# through relay_transport, not default_transport, so setting only the
	# latter would let test mail attempt real delivery.
	printf '\n# --- SMTP_TEST_MODE ---\ndefault_transport = testsink:\nrelay_transport = testsink:\n' >>"$POSTFIX_DIR/main.cf"
	# The sink transport runs as nobody, so it needs to be able to write here.
	chmod 0777 "$SINK_DIR"
fi

# State files the agent owns. They must exist before the daemons start: a
# missing regexp map is fatal for Postfix, and a missing map makes Rspamd
# complain on every message.
touch "$POSTFIX_DIR/relay_domains" "$POSTFIX_DIR/transport" "$DOVECOT_DIR/users" \
	"$RSPAMD_DIR/dkim_selectors.map" "$RSPAMD_DIR/dkim_paths.map" "$RSPAMD_DIR/from_auth.map"
chmod 0600 "$DOVECOT_DIR/users"

# --- TLS ---------------------------------------------------------------------
# Caddy provisions the real certificate; until it appears, a self-signed
# certificate keeps Postfix from starting with TLS disabled.
if [ ! -s "$TLS_DIR/mail.crt" ] || [ ! -s "$TLS_DIR/mail.key" ]; then
	log "no certificate for $SMTP_HOSTNAME yet; generating a temporary self-signed one"
	/usr/local/bin/smtp-agent selfsign --host "$SMTP_HOSTNAME" --dir "$TLS_DIR"
fi
chmod 0644 "$TLS_DIR/mail.crt"
chmod 0600 "$TLS_DIR/mail.key"

# --- validate ----------------------------------------------------------------
if ! postconf -n >/dev/null 2>&1; then
	postconf -n || true
	die "invalid Postfix configuration"
fi
if ! doveconf -n >/dev/null 2>&1; then
	doveconf -n || true
	die "invalid Dovecot configuration"
fi
if ! rspamadm configtest >/dev/null 2>&1; then
	log "WARNING: rspamadm configtest reported problems; DKIM signing may not work"
	rspamadm configtest || true
fi

# The queue lives on a volume, so permissions and missing directories are fixed
# up on every start: check creates anything still missing, set-permissions then
# repairs ownership of the whole tree.
postfix check || log "postfix check reported problems"
if ! set_permissions_out=$(postfix set-permissions 2>&1); then
	log "postfix set-permissions reported problems: $set_permissions_out"
fi

# set-permissions is not always able to repair a fresh volume (it reports
# problems and leaves the directories root-owned, which stops the postfix-owned
# daemons from using the queue), so state the ownership explicitly. The modes
# match postfix-files: queue directories are 0730, maildrop is setgid postdrop
# so that postdrop(1) can write dropped mail into it.
for queue_dir in active bounce corrupt defer deferred hold incoming private saved trace; do
	chown -R postfix:postfix "/var/spool/postfix/$queue_dir" ||
		log "WARNING: cannot chown /var/spool/postfix/$queue_dir"
	chmod 0730 "/var/spool/postfix/$queue_dir" || true
done
chown postfix:postdrop /var/spool/postfix/public /var/spool/postfix/maildrop ||
	log "WARNING: cannot chown the public and maildrop directories"
chmod 2755 /var/spool/postfix/public || true
chmod 2730 /var/spool/postfix/maildrop || true

# Say what we ended up with: a queue directory that the postfix-owned daemons
# cannot use shows up as undelivered mail, which is otherwise hard to diagnose
# from outside the container.
queue_state=$(stat -c '%U:%G %a %n' /var/spool/postfix/active /var/spool/postfix/incoming \
	/var/spool/postfix/maildrop /var/spool/postfix/public 2>&1 | tr '\n' ';')
log "queue ownership: $queue_state"

if ! check_out=$(postfix check 2>&1); then
	log "postfix check reported problems: $check_out"
elif [ -n "$check_out" ]; then
	log "postfix check: $check_out"
fi

# --- supervise ---------------------------------------------------------------
pids=()

start() {
	local name=$1
	shift
	log "starting $name"
	"$@" &
	pids+=("$!")
}

start rsyslog rsyslogd -n
start postfix postfix start-fg

# Dovecot's auth socket lives inside the Postfix queue directory, which the
# master daemon creates when it starts.
for _ in $(seq 1 60); do
	[ -d /var/spool/postfix/private ] && break
	sleep 0.5
done
[ -d /var/spool/postfix/private ] || die "Postfix did not create its private directory"

start dovecot dovecot -F
# Rspamd refuses to run workers as root; name the distribution account
# explicitly (the Ubuntu package creates the _rspamd user and group).
start rspamd rspamd -f -u _rspamd -g _rspamd
start agent /usr/local/bin/smtp-agent serve

shutdown() {
	log "stopping services"
	local i
	for i in "${!pids[@]}"; do
		kill -TERM "${pids[$i]}" 2>/dev/null || true
	done
	for i in "${!pids[@]}"; do
		wait "${pids[$i]}" 2>/dev/null || true
	done
}

trap 'shutdown; exit 0' TERM INT

set +e
wait -n
rc=$?
set -e

log "a supervised service exited with status $rc; stopping the container"
shutdown
exit 1
