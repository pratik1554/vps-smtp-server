# syntax=docker/dockerfile:1
FROM caddy:2-alpine

COPY caddy/entrypoint.sh /usr/local/bin/caddy-entrypoint
RUN chmod 0755 /usr/local/bin/caddy-entrypoint

ENTRYPOINT ["/usr/local/bin/caddy-entrypoint"]
