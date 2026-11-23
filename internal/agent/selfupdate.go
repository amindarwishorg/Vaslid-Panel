package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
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

// The updater's output goes to its own file, ending with an exit marker.
// Reading the unit's journal instead showed only systemd noise on a real
// node: the transient unit is removed when it ends (--collect), and every
// later status query made systemd log "Failed to open
// /run/systemd/transient/vaslid-node-update.service" under the unit's name,
// pushing the real output ("node updated to ...") out of the last lines.
const (
	updateLogName = "update.log"
	updateExitTag = "vaslid-update-exit="
	updateStale   = 20 * time.Minute
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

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
	if state, _ := a.UpdateLog(ctx); state == "running" {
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
	logf := filepath.Join(a.Cfg.DataDir, updateLogName)
	if _, err := writeFileAtomic(logf, []byte("update to "+r.Version+" started "+time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return err
	}
	a.Runner.Run(ctx, "systemctl", "reset-failed", updateUnit) // a previous run's unit name
	// version and path are passed as arguments ($0, $1), never into the script text
	if _, err := a.Runner.Run(ctx, "systemd-run", "--unit="+updateUnit, "--collect", "--quiet",
		"-p", "StandardOutput=append:"+logf, "-p", "StandardError=append:"+logf,
		"/bin/bash", "-c", `bash "$0" --version "$1"; echo "`+updateExitTag+`$?"`, f, r.Version); err != nil {
		return fmt.Errorf("start updater: %w", err)
	}
	a.Log.Info("node update started", "version", r.Version)
	return nil
}

// UpdateLog returns the state ("inactive", "running", "done", "failed") and
// the last lines of the last updater run, from its own log file (no systemd
// queries: polling must not create journal noise). The file survives the
// agent restart the update causes.
func (a *Agent) UpdateLog(_ context.Context) (string, string) {
	logf := filepath.Join(a.Cfg.DataDir, updateLogName)
	b, err := os.ReadFile(logf)
	if err != nil {
		return "inactive", ""
	}
	lines := strings.Split(strings.TrimSpace(ansiRe.ReplaceAllString(string(b), "")), "\n")
	state := "running"
	var out []string
	for _, l := range lines {
		if code, ok := strings.CutPrefix(strings.TrimSpace(l), updateExitTag); ok {
			if state = "done"; code != "0" {
				state = "failed"
			}
			continue
		}
		out = append(out, strings.TrimRight(l, "\r"))
	}
	if state == "running" {
		if fi, err := os.Stat(logf); err == nil && time.Since(fi.ModTime()) > updateStale {
			state = "failed" // no output and no exit for 20 min: the runner died
			out = append(out, "(no result after 20 minutes)")
		}
	}
	if len(out) > 40 {
		out = out[len(out)-40:]
	}
	return state, strings.Join(out, "\n")
}
