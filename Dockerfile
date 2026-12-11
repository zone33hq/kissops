# Base images are pinned by digest (Dependabot bumps them); the tag is kept
# alongside for readability.
FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
ARG COMMIT=dev
ARG BUILDTIME=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w \
      -X github.com/zone33hq/kissops/internal/app.Version=${VERSION} \
      -X github.com/zone33hq/kissops/internal/app.Commit=${COMMIT} \
      -X github.com/zone33hq/kissops/internal/app.BuildTime=${BUILDTIME}" \
    -o /out/kissops ./cmd/kissops

# The vitals agent, for both architectures. The server serves these at
# /dl/<name> so a host on a private network can install the agent without
# reaching the internet — which is the whole point of shipping them in here
# rather than pointing at a CDN.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" \
      -o /out/dl/kissops-agent-linux-amd64 ./cmd/agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" \
      -o /out/dl/kissops-agent-linux-arm64 ./cmd/agent

# The kissops-cli, for Linux (CI runners) and macOS (developers), same reason
# and same directory as the agent above: served at /dl/<name> so the CLI a
# `curl | sh` one-liner installs always matches this server's version, even
# on a private network.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" \
      -o /out/dl/kissops-cli-linux-amd64 ./cmd/kissops-cli \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" \
      -o /out/dl/kissops-cli-linux-arm64 ./cmd/kissops-cli \
 && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" \
      -o /out/dl/kissops-cli-darwin-amd64 ./cmd/kissops-cli \
 && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" \
      -o /out/dl/kissops-cli-darwin-arm64 ./cmd/kissops-cli

# The data directory, created here so the runtime image can hand it to the
# non-root user: a fresh named volume copies this ownership.
RUN mkdir -p /out/data

# Runs as the distroless "nonroot" user (UID/GID 65532). A bind mount for
# /data or KISSOPS_BACKUP_DIR must be writable by it: chown -R 65532:65532 <dir>.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
WORKDIR /app
COPY --from=build /out/kissops /app/kissops
COPY --from=build /out/dl /app/dl
COPY --from=build --chown=65532:65532 /out/data /data
ENV KISSOPS_AGENT_DIR=/app/dl
EXPOSE 8080
VOLUME ["/data"]
USER 65532:65532
ENTRYPOINT ["/app/kissops"]
