#!/bin/bash
# Builds a release (same build script as the official workflow) whose panel
# and agent fail at runtime, to test the updaters' automatic rollback.
set -euo pipefail
export PATH=/root/.vaslid-build/go/bin:/root/.vaslid-build/node/bin:$PATH GOPATH=/root/.vaslid-build/gopath GOCACHE=/root/.vaslid-build/gocache GOTOOLCHAIN=auto
B=/root/.vaslid-build; rm -rf $B/repo && git clone -q --depth 1 --branch claude/affectionate-hamilton-u6wtld https://github.com/amindarwishorg/Vaslid-Panel $B/repo
cd $B/repo && git log --oneline -1
python3 - <<'P'
for p in ("cmd/vaslid-panel/main.go", "cmd/vaslid-agent/main.go"):
    s = open(p).read()
    key = 'case "run":'
    assert key in s, p
    s = s.replace(key, key + '\n\t\tfmt.Fprintln(os.Stderr, "deliberately broken build (rollback test)")\n\t\tos.Exit(3)', 1)
    open(p, "w").write(s)
P
grep -c "deliberately broken" cmd/vaslid-panel/main.go cmd/vaslid-agent/main.go
ARCHES=amd64 bash scripts/release/build.sh v0.1.0-dev.99 > $B/build-broken.log 2>&1 || { tail -20 $B/build-broken.log; exit 1; }
ls -la dist/ | awk '{print $5, $NF}'
