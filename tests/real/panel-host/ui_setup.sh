#!/bin/bash
# Playwright + Chromium in an isolated dir (test tooling only)
set -e
export PATH=/root/.vaslid-build/node/bin:$PATH
mkdir -p /root/.vaslid-build/ui && cd /root/.vaslid-build/ui
[ -f package.json ] || npm init -y >/dev/null
npm install --no-audit --no-fund playwright@1.49.1 >/dev/null 2>&1
PLAYWRIGHT_BROWSERS_PATH=/root/.vaslid-build/ui/browsers npx playwright install --with-deps chromium > install.log 2>&1
echo "playwright ready: $(ls browsers)"
