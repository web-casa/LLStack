# LLStack Panel v2 build/test targets.
# Pure-Go static builds only (CGO_ENABLED=0).

BINARY     := llstack
VERSION    ?= $(shell cat VERSION 2>/dev/null || echo dev)
COMMIT     := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILDTIME  := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
SOURCE_URL ?= https://github.com/web-casa/LLStack/tree/v2

LDFLAGS := -s -w \
	-X main.version=$(VERSION) \
	-X main.commit=$(COMMIT) \
	-X main.built=$(BUILDTIME) \
	-X main.sourceURL=$(SOURCE_URL)

.PHONY: check-web build build-amd64 build-arm64 test test-race test-failpoint test-web-unit test-web-e2e vet vuln run clean web

check-web:
	@test -f internal/webui/dist/index.html || { \
		echo "ERROR: internal/webui/dist/index.html is missing. Run 'make web' first so the UI is embedded into the binary." >&2; \
		exit 1; \
	}

PRIV_LDFLAGS := -s -w -X github.com/web-casa/llstack-panel/internal/priv.Version=$(VERSION)

build: check-web
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/llstack
	CGO_ENABLED=0 go build -trimpath -ldflags "$(PRIV_LDFLAGS)" -o bin/$(BINARY)-priv ./cmd/llstack-priv

build-amd64: check-web
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-amd64 ./cmd/llstack
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(PRIV_LDFLAGS)" -o bin/$(BINARY)-priv-linux-amd64 ./cmd/llstack-priv

build-arm64: check-web
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-arm64 ./cmd/llstack
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(PRIV_LDFLAGS)" -o bin/$(BINARY)-priv-linux-arm64 ./cmd/llstack-priv

test:
	CGO_ENABLED=0 go test ./...

test-race:
	go test -race ./...

test-failpoint:
	go test -tags failpoint -race -count=1 ./internal/failpoint ./internal/site ./internal/php ./internal/backup

test-web-unit:
	cd web && npm run test:unit

test-web-e2e: check-web
	cd web && npm run test:e2e

vet:
	CGO_ENABLED=0 go vet ./...

vuln:
	govulncheck ./...

run: check-web
	go run ./cmd/llstack -config configs/llstack.example.yaml

# Frontend build outputs directly into internal/webui/dist for go:embed.
web:
	cd web && npm ci --no-audit --no-fund && npm run build

clean:
	rm -rf bin
