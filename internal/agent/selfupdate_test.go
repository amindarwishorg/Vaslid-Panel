package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Node update over mTLS: only a GitHub release update-node.sh of the given
// version, only with the pinned sha256, started detached.
func TestAgentSelfUpdate(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	script := []byte("#!/bin/bash\necho update\n")
	sum := sha256.Sum256(script)
	good := UpdateRequest{URL: "https://github.com/amindarwishorg/Vaslid-Panel/releases/download/v0.1.0-rc.1/update-node.sh", SHA256: hex.EncodeToString(sum[:]), Version: "v0.1.0-rc.1"}
	fetched := ""
	orig := httpGet
	defer func() { httpGet = orig }()
	httpGet = func(_ context.Context, url string) ([]byte, error) { fetched = url; return script, nil }
	r.Outputs["systemctl is-active vaslid-node-update"] = []byte("inactive\n")
	for name, bad := range map[string]UpdateRequest{
		"other host":       {URL: "https://evil.example.com/v0.1.0-rc.1/update-node.sh", SHA256: good.SHA256, Version: good.Version},
		"other asset":      {URL: strings.Replace(good.URL, "update-node.sh", "x.sh", 1), SHA256: good.SHA256, Version: good.Version},
		"version mismatch": {URL: good.URL, SHA256: good.SHA256, Version: "v0.1.0-rc.2"},
		"bad sha":          {URL: good.URL, SHA256: "zz", Version: good.Version},
		"plain http":       {URL: strings.Replace(good.URL, "https", "http", 1), SHA256: good.SHA256, Version: good.Version},
	} {
		if err := a.StartUpdate(ctx, bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	wrong := good
	wrong.SHA256 = strings.Repeat("0", 64)
	if err := a.StartUpdate(ctx, wrong); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("checksum mismatch: %v", err)
	}
	if err := a.StartUpdate(ctx, good); err != nil {
		t.Fatal(err)
	}
	logf := filepath.Join(a.Cfg.DataDir, "update.log")
	if fetched != good.URL || !r.Called("systemd-run --unit=vaslid-node-update --collect --quiet -p StandardOutput=append:"+logf+" -p StandardError=append:"+logf+
		` /bin/bash -c bash "$0" --version "$1"; echo "vaslid-update-exit=$?" `+filepath.Join(a.Cfg.DataDir, "update-node.sh")+" v0.1.0-rc.1") {
		t.Fatalf("updater not started as expected: %v", r.Calls)
	}
	// Regression (real node): the log came from the unit's journal, which
	// after the run held only systemd's "Failed to open /run/systemd/
	// transient/..." lines. It now comes from the updater's own file.
	if st, _ := a.UpdateLog(ctx); st != "running" {
		t.Fatalf("state after start: %s", st)
	}
	if err := a.StartUpdate(ctx, good); err == nil {
		t.Fatal("second update started while one is running")
	}
	n := len(r.Calls)
	f, _ := os.OpenFile(logf, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("\x1b[32mVaslid:\x1b[0m current: vaslid-agent v0.1.0-rc.1\n\x1b[32mVaslid:\x1b[0m node updated to vaslid-agent v0.1.0-rc.2\nvaslid-update-exit=0\n")
	f.Close()
	st, log := a.UpdateLog(ctx)
	if st != "done" || !strings.HasSuffix(log, "Vaslid: node updated to vaslid-agent v0.1.0-rc.2") || strings.Contains(log, "\x1b") || strings.Contains(log, "exit=") {
		t.Fatalf("state %q log %q", st, log)
	}
	if len(r.Calls) != n {
		t.Fatalf("reading the update state ran commands (journal noise on real nodes): %v", r.Calls[n:])
	}
	os.WriteFile(logf, []byte("update to v0.1.0-rc.2\nVaslid error: download failed\nvaslid-update-exit=1\n"), 0o600)
	if st, _ := a.UpdateLog(ctx); st != "failed" {
		t.Fatalf("failed run reported as %s", st)
	}
	if fi, err := os.Stat(filepath.Join(a.Cfg.DataDir, "update-node.sh")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("script file %v %v", fi, err)
	}
}
