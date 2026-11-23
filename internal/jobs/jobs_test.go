package jobs

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Regression (real SSH install from the panel): curl's progress meter (\r,
// no newline) left an unfinished line that was streamed early and never
// updated, so every line after it was lost in the browser.
func TestJobOutputTerminalSemantics(t *testing.T) {
	r := NewRegistry()
	release := make(chan struct{})
	j := r.Start("exec", "n1", 1, func(ctx context.Context, j *Job) error {
		j.Write([]byte("start\n"))
		j.Write([]byte("  0  0\r 23  7404k"))
		j.Write([]byte("\r100  30.7M"))
		<-release
		j.Write([]byte("\r\n")) // curl ends the meter with CRLF on some terminals
		j.Write([]byte("enrolled\npartial-end"))
		return nil
	})
	time.Sleep(20 * time.Millisecond)
	lines, _, _ := j.Snapshot(0)
	if strings.Join(lines, "|") != "start" {
		t.Fatalf("unfinished line must not be streamed early: %q", lines)
	}
	close(release)
	for i := 0; i < 100; i++ {
		if _, st, _ := j.Snapshot(0); st != Running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	lines, st, _ := j.Snapshot(0)
	if st != Success || strings.Join(lines, "|") != "start|100  30.7M|enrolled|partial-end" {
		t.Fatalf("status %s lines %q", st, lines)
	}
	for _, l := range lines {
		if strings.ContainsAny(l, "\r\n") {
			t.Fatalf("line with CR/LF: %q", l)
		}
	}
}
