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

	mu     sync.Mutex
	lines  []string
	notify chan struct{}
	cancel context.CancelFunc
}

// Write implements io.Writer: output is split into lines.
func (j *Job) Write(p []byte) (int, error) {
	j.mu.Lock()
	s := strings.ReplaceAll(string(p), "\r\n", "\n")
	parts := strings.Split(s, "\n")
	if len(j.lines) > 0 && !strings.HasSuffix(j.lines[len(j.lines)-1], "\n") {
		j.lines[len(j.lines)-1] += parts[0]
		parts = parts[1:]
	}
	for i, l := range parts {
		if i < len(parts)-1 {
			l += "\n"
		}
		if l != "" {
			j.lines = append(j.lines, l)
		}
	}
	if len(j.lines) > 5000 {
		j.lines = j.lines[len(j.lines)-5000:]
	}
	close(j.notify)
	j.notify = make(chan struct{})
	j.mu.Unlock()
	return len(p), nil
}

// Logf appends a line.
func (j *Job) Logf(s string) { j.Write([]byte(s + "\n")) }

// Snapshot returns lines from index from and a channel closed on new output.
func (j *Job) Snapshot(from int) ([]string, string, <-chan struct{}) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if from > len(j.lines) {
		from = len(j.lines)
	}
	out := append([]string(nil), j.lines[from:]...)
	return out, j.Status, j.notify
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
		if old.Status != Running && time.Since(old.Finished) > time.Hour {
			delete(r.jobs, id)
		}
	}
	r.jobs[j.ID] = j
	r.mu.Unlock()
	go func() {
		defer cancel()
		err := fn(ctx, j)
		j.mu.Lock()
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
