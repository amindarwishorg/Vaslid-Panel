// Package agent is the Vaslid node agent: it receives the desired state from
// the panel over mutually authenticated TLS, renders daemon configuration
// (Xray, WireGuard, Hysteria2, strongSwan, xl2tpd, pptpd), manages services,
// shapes per-user bandwidth and reports usage and live sessions.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Runner executes programs. Commands are never passed through a shell, so
// values from the desired state cannot inject shell syntax.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Streamer is implemented by runners that can run a long-lived program and
// hand each line of its output to fn (event monitors).
type Streamer interface {
	Stream(ctx context.Context, fn func(line string), name string, args ...string) error
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Run executes name with args and returns combined output.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(lastLines(out.String(), 5)))
	}
	return out.Bytes(), nil
}

// Stream runs name until it exits or ctx ends, passing stdout line by line.
func (ExecRunner) Stream(ctx context.Context, fn func(line string), name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fn(sc.Text())
	}
	return cmd.Wait()
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, " | ")
}

// FakeRunner records commands for tests and returns canned output.
type FakeRunner struct {
	mu      sync.Mutex
	Calls   []string
	Outputs map[string][]byte   // prefix -> output
	Fail    map[string]error    // prefix -> error
	Streams map[string][]string // prefix -> lines a streamed command prints
}

// Stream replays canned lines of a long-lived command.
func (f *FakeRunner) Stream(_ context.Context, fn func(string), name string, args ...string) error {
	c := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.mu.Lock()
	f.Calls = append(f.Calls, c)
	var lines []string
	for p, ls := range f.Streams {
		if strings.HasPrefix(c, p) {
			lines = ls
		}
	}
	f.mu.Unlock()
	for _, l := range lines {
		fn(l)
	}
	return nil
}

// Run records the call.
func (f *FakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.Calls = append(f.Calls, c)
	for p, err := range f.Fail {
		if strings.HasPrefix(c, p) {
			return nil, err
		}
	}
	for p, out := range f.Outputs {
		if strings.HasPrefix(c, p) {
			return out, nil
		}
	}
	return nil, nil
}

// Called reports whether a command with the prefix ran.
func (f *FakeRunner) Called(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.Calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// writeFileAtomic writes data to path via a temp file + rename (+fsync).
// It returns changed=false if the content is identical.
func writeFileAtomic(path string, data []byte, mode os.FileMode) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vsl-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}
