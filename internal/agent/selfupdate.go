package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Node update through the agent (mTLS, no SSH). The panel sends the URL and
// sha256 of the published update-node.sh of its own release; the agent
// downloads it, verifies the checksum and runs it detached (it restarts the
// agent and rolls back by itself on failure). Routine updates then need no
// SSH access to the node at all.

// UpdateRequest is the body of POST /v1/update.
type UpdateRequest struct {
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Version string `json:"version"`
}

var (
	updateURLRe     = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/v[0-9][0-9A-Za-z.+-]*/update-node\.sh$`)
	updateVersionRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
	sha256Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const updateUnit = "vaslid-node-update"

// httpGet is replaced in tests.
var httpGet = func(ctx context.Context, url string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// StartUpdate verifies and launches the published node updater.
func (a *Agent) StartUpdate(ctx context.Context, r UpdateRequest) error {
	if !updateURLRe.MatchString(r.URL) || !strings.HasSuffix(r.URL, "/"+r.Version+"/update-node.sh") {
		return errors.New("update URL must be a GitHub release update-node.sh of that version")
	}
	if !updateVersionRe.MatchString(r.Version) || !sha256Re.MatchString(r.SHA256) {
		return errors.New("invalid version or sha256")
	}
	if a.Cfg.DryRun {
		return nil
	}
	if a.active(ctx, updateUnit) {
		return errors.New("an update is already running")
	}
	body, err := httpGet(ctx, r.URL)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != r.SHA256 {
		return errors.New("update-node.sh checksum mismatch - not running it")
	}
	f := filepath.Join(a.Cfg.DataDir, "update-node.sh")
	if _, err := writeFileAtomic(f, body, 0o700); err != nil {
		return err
	}
	a.Runner.Run(ctx, "systemctl", "reset-failed", updateUnit) // a previous run's unit name
	if _, err := a.Runner.Run(ctx, "systemd-run", "--unit="+updateUnit, "--collect", "--quiet", "/bin/bash", f, "--version", r.Version); err != nil {
		return fmt.Errorf("start updater: %w", err)
	}
	a.Log.Info("node update started", "version", r.Version)
	return nil
}

// UpdateLog returns the state and the last lines of the updater run.
func (a *Agent) UpdateLog(ctx context.Context) (string, string) {
	state := "inactive"
	if a.active(ctx, updateUnit) {
		state = "running"
	}
	out, _ := a.Runner.Run(ctx, "journalctl", "-u", updateUnit, "-n", "40", "--no-pager", "-o", "cat")
	return state, strings.TrimSpace(string(out))
}
