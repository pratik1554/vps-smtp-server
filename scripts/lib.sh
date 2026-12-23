#!/usr/bin/env bash
# Shared helpers for the scripts in this repository.
# shellcheck shell=bash

REPO_ROOT=${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
warn() { printf '[%s] WARNING: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() {
	printf '[%s] ERROR: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2
	exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

require_cmd() {
	have "$1" || die "$1 is required but was not found in PATH"
}

# load_env [FILE] exports the variables of .env.
load_env() {
	local file=${1:-$REPO_ROOT/.env}
	[ -f "$file" ] || die "$file does not exist; run ./install.sh first"
	set -a
	# shellcheck disable=SC1090
	. "$file"
	set +a
}

# api_call METHOD PATH [BODY] prints the response body of an admin API call and
# fails on any non-2xx status.
api_call() {
	local method=$1 path=$2 body=${3:-}
	require_cmd curl
	local -a args=(-fsS -X "$method" -H "Authorization: Bearer ${ADMIN_TOKEN:?ADMIN_TOKEN is not set}")
	if [ -n "$body" ]; then
		args+=(-H 'Content-Type: application/json' --data "$body")
	fi
	curl "${args[@]}" "http://127.0.0.1:8080${path}"
}

# detect_public_ip prints the public IPv4 address of this host.
detect_public_ip() {
	local ip
	ip=$(curl -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)
	if [ -z "$ip" ]; then
		ip=$(dig +short +time=5 +tries=2 myip.opendns.com @resolver1.opendns.com 2>/dev/null || true)
	fi
	printf '%s' "$ip"
}

# can_connect HOST PORT succeeds when a TCP connection can be established.
can_connect() {
	local host=$1 port=$2
	if have nc; then
		nc -z -w 8 "$host" "$port" >/dev/null 2>&1
	else
		timeout 8 bash -c "exec 3<>/dev/tcp/${host}/${port}" >/dev/null 2>&1
	fi
}

# port_in_use PORT succeeds when something is already listening on the port.
port_in_use() {
	local port=$1
	if have ss; then
		ss -ltn "sport = :${port}" 2>/dev/null | grep -q LISTEN
	elif have netstat; then
		netstat -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}\$"
	else
		return 1
	fi
}

# reverse_ip IP prints the address in reversed dotted form, as DNSBLs expect.
reverse_ip() {
	awk -F. '{print $4"."$3"."$2"."$1}' <<<"$1"
}
