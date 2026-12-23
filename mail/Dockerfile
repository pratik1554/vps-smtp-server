# syntax=docker/dockerfile:1

# ---- build the mail agent ---------------------------------------------------
FROM golang:1-alpine AS build

WORKDIR /src
COPY admin-api/ ./

# go.sum is committed once the module has been resolved once; until then the
# build resolves dependencies itself so that a fresh clone still works.
RUN if [ ! -f go.sum ]; then go mod tidy; else go mod download; fi \
	&& CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
	-o /out/smtp-agent ./cmd/smtp-agent

# ---- mail runtime ------------------------------------------------------------
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Postfix is preseeded to "No configuration": main.cf and master.cf are rendered
# from this repository on every start.
RUN echo localhost >/etc/mailname \
	&& printf 'postfix postfix/main_mailer_type string "No configuration"\npostfix postfix/mailname string localhost\n' \
	| debconf-set-selections

RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
	ca-certificates \
	dovecot-core \
	gettext-base \
	postfix \
	rspamd \
	rsyslog \
	tini \
	&& rm -rf /var/lib/apt/lists/*

COPY --from=build /out/smtp-agent /usr/local/bin/smtp-agent
COPY mail/entrypoint.sh /usr/local/bin/mail-entrypoint
COPY config/rspamd/local.d/ /etc/rspamd/local.d/
COPY config/rspamd/override.d/ /etc/rspamd/override.d/
COPY config/rspamd/rspamd.local.lua /etc/rspamd/rspamd.local.lua

RUN chmod 0755 /usr/local/bin/mail-entrypoint /usr/local/bin/smtp-agent \
	&& mkdir -p /var/log/mail /var/lib/rspamd/dkim /var/lib/vps-smtp/mail

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/mail-entrypoint"]
