# Stages:
#   deps     Go toolchain and the module list; changes only with go.mod/go.sum
#   test     every test suite against a throwaway Postgres (Jenkins builds this target)
#   builder  the static binary
#   (last)   the runtime image
#
# test and builder mount the same Go module and build caches. They live in the
# build daemon between builds and never land in an image layer, so a commit
# recompiles only the packages it changed and the packages that import them,
# and `go test` reuses the result of every package whose inputs did not change.
# Jenkins builds test and the image at the same time.
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS deps

RUN apk add --no-cache ca-certificates && update-ca-certificates

ENV APPHOME=/app
WORKDIR $APPHOME

ENV GIT_TERMINAL_PROMPT=0

COPY go.mod go.sum ./

RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify

# scripts/ci-test.sh starts Postgres inside the RUN step (as pgrun: Postgres
# refuses root) and runs every suite. Tests run here, never in a `docker run`
# of an image: a container does not see the cache mounts and compiles every
# package from scratch. cgo is on for -race and for five test files that open
# SQLite (mattn/go-sqlite3); the binary is built without it.
FROM deps AS test

RUN apk add --no-cache bash gcc musl-dev postgresql16 postgresql16-client postgresql16-contrib \
 && adduser -D -H pgrun

COPY . ./

ENV CGO_ENABLED=1

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    scripts/ci-test.sh

FROM deps AS builder

COPY . ./

# Honor buildkit TARGETARCH so the same Dockerfile produces amd64 or arm64 binaries.
ARG TARGETARCH
ENV GOOS=linux
ENV GOARCH=${TARGETARCH}
ENV CGO_ENABLED=0

# Build identity, injected at link time and served at
# /authsec/uflow/version.
#
# Without these the endpoint reports "unknown", which is correct for a local
# `go build` and useless for a deployed image -- so every build that produces
# something deployable must pass them. The CI workflow does; a hand-run
# `docker build` that forgets will announce itself as unknown rather than
# quietly claiming to be some commit.
ARG GIT_COMMIT=unknown
ARG GIT_BRANCH=unknown
ARG BUILT_AT=unknown

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build \
      -ldflags "-s -w \
        -X github.com/authsec-ai/authsec/internal/buildinfo.Commit=${GIT_COMMIT} \
        -X github.com/authsec-ai/authsec/internal/buildinfo.Branch=${GIT_BRANCH} \
        -X github.com/authsec-ai/authsec/internal/buildinfo.BuiltAt=${BUILT_AT}" \
      -o /main ./cmd/main.go

FROM alpine:3.21

RUN apk add --no-cache ca-certificates curl && update-ca-certificates

RUN addgroup -g 1000 appgroup \
 && adduser -D -u 1000 -G appgroup appuser

ENV APPHOME=/app
WORKDIR $APPHOME
RUN chown 1000:1000 $APPHOME

# --chown on the copy: a chown -R after it would store the binary and the
# migrations a second time in another layer, and every release would push both.
COPY --from=builder --chown=1000:1000 /main ./
COPY --from=builder --chown=1000:1000 /app/migrations ./migrations

USER 1000

EXPOSE 7468

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -f http://localhost:7468/authsec/uflow/health || exit 1

CMD ["./main"]
