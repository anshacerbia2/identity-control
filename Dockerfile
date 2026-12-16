# syntax=docker/dockerfile:1
#
# Two images from one build:
#
#   service   the Identity Control Service, on distroless static as a non-root user
#   migrate   the Control Database pipeline and the bootstrap ceremony, on the Postgres image,
#             because the pipeline needs psql and the ceremony runs once from an operator's shell
#
# Every base is pinned by digest (SAD-001 §7.6). The tag each digest was resolved from is beside it.

# golang:1.26.12-alpine, resolved from Docker Hub on 2026-12-16
FROM golang@sha256:426fae1bef2c468880e78a07e6d4ebf66488d516850a135b8fa2e8abdf45f3dd AS build
WORKDIR /src
COPY go.mod go.sum ./
# Overridable for networks that intercept proxy.golang.org: pass GOPROXY=direct as a build arg, and
# modules are fetched from their origins, which needs git -- installed in this stage only, and only
# in that mode. Integrity does not depend on the proxy either way: go.sum and the checksum database
# (GOSUMDB) verify every module. The default is Go's own.
ARG GOPROXY=https://proxy.golang.org,direct
RUN if [ "$GOPROXY" = "direct" ]; then apk add --no-cache git; fi && go mod download
COPY . .
# CGO off, so the binaries run on distroless static and on the Postgres image alike.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/identity-control ./cmd/identity-migrate ./cmd/identity-bootstrap ./cmd/identity-provider-bootstrap ./cmd/identity-signing-key

# arigaio/atlas:1.4.5, resolved from Docker Hub on 2026-12-16 (pushed 2026-12-15). 1.3.4 and 1.3.9
# carried andybalholm/brotli v1.2.0 (GO-2026-6888, Critical, in the CISA KEV catalogue) and
# klauspost/compress v1.18.7 (GO-2026-6865, High), which the gate found from 2026-11-05
# (TDD-identity-control-001 §The Migrate Image and Its Exceptions).
FROM arigaio/atlas@sha256:f8db9ae565ca207ce3a65897f54bac840f25c0e05ccffda8e29fec0a7a37a677 AS atlas

# postgres:17.12-alpine3.24, rebuilt upstream on 2026-12-16, resolved from Docker Hub on 2026-12-16 --
# the same image the Control Database runs, so psql matches the server.
FROM postgres@sha256:4d7624c35de186e00bff1f2f8af971310fb6f9e4e2ca2bdc370c33012839cf22 AS migrate
# CVE-2026-140044 (High, found 2026-12-11): the pinned base carries busybox 1.37.0-r31, and Alpine
# ships the fix as 1.37.0-r32. The constraint fails the build when no repository has it, and goes when
# the pin moves to an image that carries the fix (STD-GLB-009 rule 10).
RUN apk add --no-cache 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32'
COPY --from=atlas /atlas /usr/local/bin/atlas
# Atlas checks for a newer release over HTTPS around every command unless ATLAS_NO_UPDATE_NOTIFIER is
# set, and may send anonymous telemetry unless ATLAS_NO_ANON_TELEMETRY is true. With both off it
# connects to nothing but the database. scripts/atlas-execute-path.sh proves it on every scan, so a
# new advisory in this file is decided against current evidence (TDD-identity-control-001 §The
# Migrate Image and Its Exceptions).
ENV ATLAS_NO_UPDATE_NOTIFIER=true \
    ATLAS_NO_ANON_TELEMETRY=true
COPY --from=build /out/identity-migrate /out/identity-bootstrap /out/identity-provider-bootstrap /out/identity-signing-key /usr/local/bin/
WORKDIR /work
COPY atlas.hcl schema.hcl ./
COPY migrations ./migrations
COPY deploy/dev/migrate.sh /usr/local/bin/identity-dev-migrate
RUN chmod 0755 /usr/local/bin/identity-dev-migrate
# The image's own unprivileged user. The pipeline connects to the database as its superuser over
# the network; it needs no privilege in this container.
USER postgres
ENTRYPOINT ["identity-dev-migrate"]

# gcr.io/distroless/static-debian12:nonroot
FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS service
COPY --from=build /out/identity-control /identity-control
USER nonroot:nonroot
EXPOSE 8090
ENTRYPOINT ["/identity-control"]
