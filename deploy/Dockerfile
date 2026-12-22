# Stage 1: Build Angular Web UI
FROM node:22-alpine AS ui-builder
WORKDIR /src/web/ui
COPY web/ui/package.json web/ui/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY web/ui/ ./
RUN npm run build

# Stage 2: Build static Go binary with embedded UI
FROM golang:1.23-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui-builder /src/web/ui/dist/vortex-ui/browser /src/internal/web/dist
ARG VERSION=1.0.0
ARG COMMIT=docker
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -o /out/vortex ./cmd/vortex

# Stage 3: Minimal distroless runtime image (~20 MB total)
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=go-builder /out/vortex /usr/local/bin/vortex
COPY vortex.yaml /etc/vortex/vortex.yaml
VOLUME ["/var/lib/vortex"]

# DNS (UDP/TCP), DoT/DoQ (853), DoH (443), Web UI / REST API / Metrics (8080)
EXPOSE 53/udp 53/tcp 853/tcp 853/udp 443/tcp 8080/tcp

ENTRYPOINT ["/usr/local/bin/vortex"]
CMD ["serve", "-c", "/etc/vortex/vortex.yaml"]
