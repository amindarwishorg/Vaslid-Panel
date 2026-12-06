# Vaslid Panel build helpers
VERSION ?= v0.0.0-dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
PKG     := github.com/amindarwishorg/vaslid-panel/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)
XRAY_VERSION ?= v1.260327.1-0.20261109052709-676eaf66f8f0 # Xray-core v26.11.9 (nodes, release build.sh)
TOOLS ?= $(CURDIR)/.tools

.PHONY: all web build test e2e xray vet clean

all: web build

web:
	cd web && npm ci --no-audit --no-fund && npm run build && npm test
	touch internal/webui/dist/.keep

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/vaslid-panel ./cmd/vaslid-panel
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/vaslid-agent ./cmd/vaslid-agent

vet:
	gofmt -l cmd internal | (! grep .)
	go vet ./...

test: vet
	go test -race -count=1 ./...

xray:
	mkdir -p $(TOOLS)
	GOBIN=$(TOOLS) go install github.com/xtls/xray-core/main@$(XRAY_VERSION)
	mv -f $(TOOLS)/main $(TOOLS)/xray

e2e: xray
	XRAY_BIN=$(TOOLS)/xray go test -count=1 -v ./internal/e2e/

clean:
	rm -rf bin dist .tools
