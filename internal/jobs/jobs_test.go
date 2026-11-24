package jobs

import (
	"context"
	"fmt"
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
	lines, _, _, _ := j.Snapshot(0)
	if strings.Join(lines, "|") != "start" {
		t.Fatalf("unfinished line must not be streamed early: %q", lines)
	}
	close(release)
	for i := 0; i < 100; i++ {
		if _, _, st, _ := j.Snapshot(0); st != Running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	lines, _, st, _ := j.Snapshot(0)
	if st != Success || strings.Join(lines, "|") != "start|100  30.7M|enrolled|partial-end" {
		t.Fatalf("status %s lines %q", st, lines)
	}
	for _, l := range lines {
		if strings.ContainsAny(l, "\r\n") {
			t.Fatalf("line with CR/LF: %q", l)
		}
	}
}

// Long jobs keep the last 5000 lines; a streaming reader's absolute position
// keeps receiving new lines after the trim (it used to stall at 5000).
func TestSnapshotAfterTrim(t *testing.T) {
	j := &Job{Status: Running, notify: make(chan struct{})}
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(j, "line %d\n", i)
	}
	_, pos, _, _ := j.Snapshot(0)
	if pos != 5000 {
		t.Fatalf("pos %d", pos)
	}
	for i := 5000; i < 5100; i++ {
		fmt.Fprintf(j, "line %d\n", i)
	}
	lines, next, _, _ := j.Snapshot(pos)
	if len(lines) != 100 || lines[0] != "line 5000" || next != 5100 {
		t.Fatalf("after trim: %d lines, first %q, next %d", len(lines), lines[0], next)
	}
}
