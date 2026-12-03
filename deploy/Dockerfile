# Build context is the repo root (see compose.yaml). Targets: pi-stone (default, last stage) and pi-stone-agent.
#
# Base images are pinned by tag and digest. To update a digest:
#   docker buildx imagetools inspect <image>:<tag>
ARG GO_IMAGE=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
# Distroless publishes only moving tags (nonroot), so the digest is what pins it.
ARG SERVER_BASE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
# cloudflared for routing.mode tunnel (pi-stone runs it). A static binary.
ARG CLOUDFLARED_IMAGE=cloudflare/cloudflared:2026.11.2@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6
ARG AGENT_BASE=debian:12.13-slim@sha256:67b30a61dc87758f0caf819646104f29ecbda97d920aaf5edc834128ac8493d3

FROM ${CLOUDFLARED_IMAGE} AS cloudflared

FROM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum VERSION version.go ./
RUN go mod download
COPY cmd ./cmd
COPY pi/extension ./pi/extension
COPY internal ./internal
ARG COMMIT=unknown
RUN go build -trimpath -ldflags "-s -w -X main.commit=${COMMIT}" -o /out/ ./cmd/pi-stone ./cmd/pi-stone-agent ./cmd/pi-stonectl
# Distroless has no shell or mkdir: prepare the data directory here and copy it with its owner.
RUN mkdir -p /rootfs/var/lib/pi-stone /rootfs/opt/pi-stone/dist \
 && for a in amd64 arm64; do GOOS=linux GOARCH=$a go build -trimpath -ldflags "-s -w -X main.commit=${COMMIT}" -o /rootfs/opt/pi-stone/dist/pi-stone-agent-linux-$a ./cmd/pi-stone-agent; done

# Test agent. For tests only: it needs bash and python3 to run recipe cells. Do not use it to manage hosts.
FROM ${AGENT_BASE} AS pi-stone-agent
# Debian packages are not version-pinned here; the base image digest above is.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-minimal ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 pi-stone-agent \
 && useradd --uid 10001 --gid 10001 --home-dir /var/lib/pi-stone --shell /usr/sbin/nologin pi-stone-agent \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/pi-stone
COPY --from=build /out/pi-stone-agent /usr/local/bin/pi-stone-agent
USER 10001:10001
WORKDIR /var/lib/pi-stone
VOLUME /var/lib/pi-stone
ENTRYPOINT ["/usr/local/bin/pi-stone-agent"]
CMD ["run", "--config", "/etc/pi-stone/pi-stone-agent.yaml"]

# Server image: pi-stone plus pi-stonectl (so `docker compose exec pi-stone pi-stonectl ...` works with no shell).
FROM ${SERVER_BASE} AS pi-stone
COPY --from=build /out/pi-stone /out/pi-stonectl /usr/local/bin/
COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY --from=build --chown=65532:65532 /rootfs/var/lib/pi-stone /var/lib/pi-stone
# Agent builds that install links serve (dashboard: Enroll, or `pi-stonectl install-link create`).
COPY --from=build /rootfs/opt/pi-stone/dist /opt/pi-stone/dist
ENV PISTONE_AGENT_DIST_DIR=/opt/pi-stone/dist
USER 65532:65532
WORKDIR /var/lib/pi-stone
VOLUME /var/lib/pi-stone
# Agent API. The operator API binds to loopback by default and is not exposed.
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/pi-stone"]
CMD ["serve", "--config", "/etc/pi-stone/pi-stone.yaml"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=5 CMD ["/usr/local/bin/pi-stone", "healthcheck"]
