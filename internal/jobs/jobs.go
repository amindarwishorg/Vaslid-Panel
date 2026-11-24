// Package jobs runs long operations (SSH install, update, terminal command,
// server migration) in the background and streams their output live to the
// browser over Server-Sent Events.
package jobs

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
)

// Status of a job.
const (
	Running = "running"
	Success = "success"
	Failed  = "failed"
)

// Job is a running or finished operation.
type Job struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	Status   string    `json:"status"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	OwnerID  int64     `json:"-"`

	mu      sync.Mutex
	lines   []string // complete lines, without the trailing newline
	partial string   // current unfinished line
	dropped int      // lines trimmed from the front (absolute positions)
	notify  chan struct{}
	cancel  context.CancelFunc
}

// Write implements io.Writer. Output is split into lines with terminal
// semantics: a carriage return rewrites the current line (progress meters),
// and only complete lines are published; the unfinished line is published
// when the job ends. Found on a real SSH install: curl's progress meter left
// an unfinished line that was streamed early and never updated, so the
// output after it never reached the browser, and raw \r inside a
// Server-Sent Event cut the event short.
func (j *Job) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := strings.ReplaceAll(string(p), "\r\n", "\n")
	for {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			break
		}
		j.partial = lastSegment(j.partial + s[:i])
		j.lines = append(j.lines, j.partial)
		j.partial = ""
		s = s[i+1:]
	}
	j.partial = lastSegment(j.partial + s)
	if len(j.lines) > 5000 {
		drop := len(j.lines) - 5000
		j.lines = j.lines[drop:]
		j.dropped += drop // positions stay absolute for streaming readers
	}
	close(j.notify)
	j.notify = make(chan struct{})
	return len(p), nil
}

// lastSegment keeps what a terminal would show after carriage returns: the
// text after the last non-trailing \r.
func lastSegment(s string) string {
	t := strings.TrimRight(s, "\r")
	if i := strings.LastIndexByte(t, '\r'); i >= 0 {
		return t[i+1:]
	}
	return t
}

// Logf appends a line.
func (j *Job) Logf(s string) { j.Write([]byte(s + "\n")) }

// Snapshot returns lines from index from and a channel closed on new output.
func (j *Job) Snapshot(from int) ([]string, int, string, <-chan struct{}) {
	j.mu.Lock()
	defer j.mu.Unlock()
	// from is an absolute line position (lines received so far); lines
	// already trimmed are skipped
	i := from - j.dropped
	if i < 0 {
		i = 0
	}
	if i > len(j.lines) {
		i = len(j.lines)
	}
	out := append([]string(nil), j.lines[i:]...)
	// next: the absolute position after the returned lines
	return out, j.dropped + len(j.lines), j.Status, j.notify
}

// Result returns the job's status and error.
func (j *Job) Result() (status, errText string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.Status, j.Error
}

// Cancel stops the job.
func (j *Job) Cancel() {
	if j.cancel != nil {
		j.cancel()
	}
}

// Registry tracks jobs.
type Registry struct {
	mu   sync.Mutex
	jobs map[string]*Job
}

// NewRegistry creates a registry.
func NewRegistry() *Registry { return &Registry{jobs: map[string]*Job{}} }

// Start runs fn in the background.
func (r *Registry) Start(kind, target string, owner int64, fn func(ctx context.Context, j *Job) error) *Job {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	j := &Job{ID: auth.RandomToken(12), Kind: kind, Target: target, Status: Running, Started: time.Now(), OwnerID: owner, notify: make(chan struct{}), cancel: cancel}
	r.mu.Lock()
	for id, old := range r.jobs {
		old.mu.Lock()
		expired := old.Status != Running && time.Since(old.Finished) > time.Hour
		old.mu.Unlock()
		if expired {
			delete(r.jobs, id)
		}
	}
	r.jobs[j.ID] = j
	r.mu.Unlock()
	go func() {
		defer cancel()
		err := fn(ctx, j)
		j.mu.Lock()
		if j.partial != "" {
			j.lines = append(j.lines, j.partial)
			j.partial = ""
		}
		j.Finished = time.Now()
		if err != nil {
			j.Status, j.Error = Failed, err.Error()
		} else {
			j.Status = Success
		}
		close(j.notify)
		j.notify = make(chan struct{})
		j.mu.Unlock()
	}()
	return j
}

// Get returns a job.
func (r *Registry) Get(id string) *Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobs[id]
}
