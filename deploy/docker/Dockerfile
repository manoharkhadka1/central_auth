# syntax=docker/dockerfile:1.7
#
# Central Auth image. Build from the repository root:
#
#   docker build -f deploy/docker/Dockerfile -t centralauth:local .
#
# Stages:
#   web      build both React SPAs
#   build    compile authd + authctl with the SPAs embedded
#   dev      Go toolchain + air hot reload (used by compose.dev.yml)
#   runtime  distroless, non-root, static binaries only   <- default target

ARG GO_VERSION=1.27
ARG NODE_VERSION=26

# ---------------------------------------------------------------------------
FROM node:${NODE_VERSION}-alpine AS web
WORKDIR /src/frontend

# Manifests first so dependency install is cached until a lockfile changes.
COPY frontend/package.json frontend/package-lock.json ./
COPY frontend/apps/portal/package.json apps/portal/
COPY frontend/apps/console/package.json apps/console/
COPY frontend/packages/ui/package.json packages/ui/
COPY frontend/packages/i18n/package.json packages/i18n/
COPY frontend/packages/api/package.json packages/api/
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# ---------------------------------------------------------------------------
FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src/backend
ENV CGO_ENABLED=0 GOFLAGS=-trimpath

COPY backend/go.mod backend/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY backend/ ./
COPY --from=web /src/frontend/apps/portal/dist  ./internal/web/portal/dist
COPY --from=web /src/frontend/apps/console/dist ./internal/web/console/dist

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    LDFLAGS="-s -w \
      -X centralauth/internal/version.Version=${VERSION} \
      -X centralauth/internal/version.Commit=${COMMIT} \
      -X centralauth/internal/version.BuildTime=${BUILD_TIME}" && \
    go build -ldflags "$LDFLAGS" -o /out/authd   ./cmd/authd && \
    go build -ldflags "$LDFLAGS" -o /out/authctl ./cmd/authctl

# ---------------------------------------------------------------------------
FROM golang:${GO_VERSION}-alpine AS dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/air-verse/air@v1.68.0
# The dev container runs as the host user so files it writes into the bind
# mount stay owned by you. Go caches live in a world-writable dir that a named
# volume inherits on first mount.
RUN mkdir -p /go-cache/tmp && chmod -R 1777 /go-cache
# GOTMPDIR: /tmp is a noexec tmpfs, and `go run` executes from GOTMPDIR.
ENV GOMODCACHE=/go-cache/mod GOCACHE=/go-cache/build GOTMPDIR=/go-cache/tmp HOME=/tmp
WORKDIR /src/backend
ENTRYPOINT []
CMD ["air", "-c", ".air.toml"]

# ---------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian13:nonroot AS runtime

LABEL org.opencontainers.image.title="centralauth" \
      org.opencontainers.image.description="Central Auth — OIDC identity provider"

COPY --from=build /out/authd   /usr/local/bin/authd
COPY --from=build /out/authctl /usr/local/bin/authctl

USER nonroot:nonroot
EXPOSE 8080 8081
# No shell in distroless: the binary probes itself.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/authd", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/authd"]
CMD ["serve"]
