APP      := vortex
VERSION  ?= 1.0.0
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo 2026-01-01T00:00:00Z)
LDFLAGS  := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(DATE)

.PHONY: all ui build test vet bench loadtest release clean

all: ui build

## Build Angular Web UI and copy into internal/web/dist for go:embed
ui:
	cd web/ui && npm ci && npm run build
	rm -rf internal/web/dist && mkdir -p internal/web/dist
	cp -r web/ui/dist/vortex-ui/browser/* internal/web/dist/

## Build single static binary for the host OS/ARCH
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(APP) ./cmd/vortex

## Run go vet across all packages
vet:
	go vet ./...

## Run all unit tests with race detector
test:
	go test -v -race -count=1 ./...

## Run Go microbenchmarks for cache, filter, and full pipeline
bench:
	go test -bench=. -benchmem -run=^$$ ./internal/cache ./internal/filter ./internal/server

## Run dnsperf-style load test against a running Vortex instance on 127.0.0.1:5353
loadtest:
	go run scripts/dnsperf.go -server 127.0.0.1:5353 -workers 16 -duration 10s

## Cross-compile static release binaries for Linux (amd64/arm64/arm) and Windows (amd64)
release: ui
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64          go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(APP)-$(VERSION)-linux-amd64 ./cmd/vortex
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64          go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(APP)-$(VERSION)-linux-arm64 ./cmd/vortex
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm   GOARM=7  go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(APP)-$(VERSION)-linux-armv7 ./cmd/vortex
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64          go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(APP)-$(VERSION)-windows-amd64.exe ./cmd/vortex
	@ls -lh dist/

clean:
	rm -rf bin dist
