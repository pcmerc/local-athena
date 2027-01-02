# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# local-athena in a container: the web UI on port 8642, logs read from /data,
# the parsed-log cache (and S3 downloads) kept in /cache.
#
#   docker build -t local-athena .
#   docker run --rm -p 127.0.0.1:8642:8642 -v "$PWD/logs:/data:ro" -v local-athena-cache:/cache local-athena
#
# The default target compiles from source. Releases build the "release"
# target from the binaries already made for the GitHub release, passed as the
# build context "bin" (bin/<arch>/local-athena), so nothing is compiled
# under emulation:
#
#   docker buildx build --target release --build-context bin=./bin --platform linux/amd64,linux/arm64 .
#
# Base images are pinned by digest (the tag stays for reading); Dependabot
# moves the digests along.

# /data and a /cache the non-root user can write to. Runs on the build
# machine's platform; the directories are the same for every architecture.
FROM --platform=$BUILDPLATFORM busybox:stable@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 AS dirs
RUN mkdir -p /out/data /out/cache && chown 65532:65532 /out/cache

FROM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 GOFLAGS=-buildvcs=false go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" -o /out/local-athena . \
 && /out/local-athena version

# glibc and libstdc++, CA certificates for S3, no shell, runs as uid 65532.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS base
COPY --from=dirs /out/ /
# local-athena's own license (all rights reserved), and ua-parser's Apache-2.0 notice for
# the rules the binary bundles.
COPY LICENSE internal/useragent/LICENSE-uap-core /usr/share/doc/local-athena/
# Every flag can be set as LOCAL_ATHENA_<FLAG>; arguments to `docker run`
# still win. Listening on all interfaces is needed for -p to reach the UI;
# keep it on this machine by publishing to 127.0.0.1.
ENV LOCAL_ATHENA_CONTAINER=1 \
    LOCAL_ATHENA_SOURCE=/data \
    LOCAL_ATHENA_HOST=0.0.0.0 \
    LOCAL_ATHENA_NO_BROWSER=true \
    LOCAL_ATHENA_CACHE_DIR=/cache \
    LOCAL_ATHENA_QUERIES=/cache/queries \
    LOCAL_ATHENA_ALLOWLIST=/cache/allowlist.txt \
    LOCAL_ATHENA_HIDE_PATHS=/cache/hide-paths.txt \
    LOCAL_ATHENA_TEAM_DIR=/cache/team
WORKDIR /data
EXPOSE 8642
ENTRYPOINT ["/usr/local/bin/local-athena"]
LABEL org.opencontainers.image.title="local-athena" \
      org.opencontainers.image.description="Query AWS ALB access logs with SQL, locally" \
      org.opencontainers.image.source="https://github.com/pcmerc/local-athena" \
      org.opencontainers.image.licenses="LicenseRef-All-Rights-Reserved"

FROM base AS release
ARG TARGETARCH
COPY --from=bin --chmod=0755 ${TARGETARCH}/local-athena /usr/local/bin/local-athena

FROM base AS default
COPY --from=build /out/local-athena /usr/local/bin/local-athena
