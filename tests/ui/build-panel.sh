#!/usr/bin/env bash
# Build bin/vaslid-panel for the UI tests like a release build: the node
# installer/updater sha256 pins are embedded (as scripts/release/build.sh does),
# so the "install command" popup shows a real checksum-pinned command.
# Run `make web` first (the SPA is embedded from internal/webui/dist).
set -euo pipefail
cd "$(dirname "$0")/../.."
sum() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
PKG=github.com/amindarwishorg/vaslid-panel/internal/version
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X $PKG.Version=v0.0.0-uitest -X $PKG.Commit=uitest \
  -X $PKG.NodeInstallerSHA256=$(sum scripts/install-node.sh) -X $PKG.NodeUpdaterSHA256=$(sum scripts/update-node.sh)" \
  -o bin/vaslid-panel ./cmd/vaslid-panel
