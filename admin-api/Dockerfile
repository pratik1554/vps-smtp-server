# syntax=docker/dockerfile:1

FROM golang:1-alpine AS build

WORKDIR /src
COPY admin-api/ ./

# go.sum is committed once the module has been resolved; until then the build
# resolves dependencies itself so that a fresh clone still works.
RUN if [ ! -f go.sum ]; then go mod tidy; else go mod download; fi \
	&& CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
	-o /out/smtp-admin ./cmd/smtp-admin

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
	&& adduser -D -u 10001 -h /var/lib/vps-smtp smtpadmin

COPY --from=build /out/smtp-admin /usr/local/bin/smtp-admin

# The API only writes to its own state volume and talks HTTP, so it runs
# unprivileged. install.sh gives uid 10001 ownership of the state directory.
USER smtpadmin

ENTRYPOINT ["/usr/local/bin/smtp-admin"]
