# The Playground's sample MCP server (cmd/playground-example-mcp).
# Build from the repository root:
#   docker build -f deploy/playground-example-mcp/Dockerfile -t authsec/playground-example-mcp:dev .
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/playground-example-mcp ./cmd/playground-example-mcp
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w" \
      -o /out/playground-example-mcp ./cmd/playground-example-mcp

# One static binary, no shell, non-root. Keep DATA_FILE on a volume so the
# workspaces AuthSec registered survive a restart (AuthSec registers them
# again if not).
FROM scratch
COPY --from=builder /out/playground-example-mcp /playground-example-mcp
USER 65532:65532
ENV PORT=7480 DATA_FILE=/data/tenants.json
VOLUME /data
EXPOSE 7480
ENTRYPOINT ["/playground-example-mcp"]
