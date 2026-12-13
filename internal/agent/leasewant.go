package agent

import (
	"context"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"sort"
	"sync"
	"time"
)

// Lease top-up requests (v1.3.0, byte lease v2).
//
// Before v1.3.0 a node learnt about a bigger lease only at the panel's next
// poll (5 s) and the panel kept a large share of the rest on every node the
// user had used in the last 15 minutes, so a user who moved to one node was
// cut on it while part of the quota sat unused on the other (known gap 56).
// Now the node asks: as soon as a user has spent half of its current lease
// (or is held while the panel may have more), the user is put on the want
// list and a long-poll from the panel (GET /v1/wait) returns at once; the
// panel collects this node and re-plans the leases (lower first, confirm,
// then raise), so a node in use gets the rest within about one round trip.
//
// The panel → node direction of the API is kept: the node never connects to
// the panel. A lost wake-up costs at most one poll interval (the regular
// cycle still runs).

// FeatureLeaseWait announces GET /v1/wait.
const FeatureLeaseWait = contract.FeatureLeaseWait

// leaseWant is the want list and its wake-up channel.
type leaseWant struct {
	mu   sync.Mutex
	gen  int64           // incremented when a user is added to the list
	ch   chan struct{}   // closed and replaced on every increment
	want map[int64]int64 // uid -> ceiling it asked for more at
	from map[int64]int64 // uid -> counter when its current ceiling was set
	// stage: how urgent the user's last request was (1 half spent, 2 runs
	// out within leaseAskWindow, 3 held). An unanswered request is repeated
	// when it becomes more urgent: real nodes (rc.7, 500 Mbit/s) — the
	// panel declined the half-spent request, the agent never asked again
	// and the user was held and cut 115 MiB before the quota.
	stage map[int64]int
}

func (w *leaseWant) init() {
	if w.ch == nil {
		w.ch = make(chan struct{})
		w.want = map[int64]int64{}
		w.from = map[int64]int64{}
		w.stage = map[int64]int{}
	}
}

// granted records new ceilings: the base of the "half spent" test, and a
// changed ceiling clears the user's request.
func (w *leaseWant) granted(limits map[int64]int64, removed []int64, cum map[int64]int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	for uid, c := range limits {
		if at, ok := w.want[uid]; !ok || at != c {
			delete(w.want, uid)
			delete(w.stage, uid)
		}
		w.from[uid] = cum[uid]
	}
	for _, uid := range removed {
		delete(w.want, uid)
		delete(w.from, uid)
		delete(w.stage, uid)
	}
}

// check adds users whose lease is at least half spent (counter + pending),
// who would spend the rest within leaseAskWindow at their measured rate
// (soon, from the lease watch) or who are held, and asks again for a user
// whose request became more urgent; returns true when the list grew.
func (w *leaseWant) check(lim, cum, pending map[int64]int64, held, soon map[int64]bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	grew := false
	for uid, ceiling := range lim {
		spent := cum[uid] + pending[uid]
		base, ok := w.from[uid]
		if !ok || base > ceiling {
			base = 0
		}
		size := ceiling - base
		stage := 0
		switch {
		case held[uid]:
			stage = 3
		case pending[uid] > 0 && soon[uid]:
			stage = 2
		case pending[uid] > 0 && (size <= 0 || spent-base >= size/2):
			stage = 1
		}
		if stage == 0 {
			continue
		}
		if _, asked := w.want[uid]; asked && w.stage[uid] >= stage {
			continue
		}
		w.want[uid] = ceiling
		w.stage[uid] = stage
		grew = true
	}
	if grew {
		w.gen++
		close(w.ch)
		w.ch = make(chan struct{})
	}
	return grew
}

// wake raises the generation without a new request: the panel's
// long-poll returns, collects this node and pushes the policies (v1.6.0:
// a device admitted here reaches the other nodes' device leases at once
// instead of after the next 5 s poll).
func (w *leaseWant) wake() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	w.gen++
	close(w.ch)
	w.ch = make(chan struct{})
}

// snapshot returns the generation, the wake-up channel and the sorted list.
func (w *leaseWant) snapshot() (int64, <-chan struct{}, []int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.init()
	out := make([]int64, 0, len(w.want))
	for uid := range w.want {
		out = append(out, uid)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return w.gen, w.ch, out
}

// WaitResponse is the answer of GET /v1/wait.
type WaitResponse struct {
	Gen  int64   `json:"gen"`
	Want []int64 `json:"want,omitempty"`
}

// WaitLease blocks until the want generation is above since, ctx ends or
// max passes.
func (a *Agent) WaitLease(ctx context.Context, since int64, max time.Duration) WaitResponse {
	t := time.NewTimer(max)
	defer t.Stop()
	for {
		gen, ch, list := a.want.snapshot()
		if gen > since {
			return WaitResponse{Gen: gen, Want: list}
		}
		select {
		case <-ch:
		case <-t.C:
			return WaitResponse{Gen: gen, Want: list}
		case <-ctx.Done():
			return WaitResponse{Gen: gen}
		}
	}
}

// leaseAskWindow: a user whose lease would end within this time at the rate
// the lease watch measures asks for more even before half of it is spent.
// v1.3.0 real test (Hetzner node <-> AWS node): a top-up took 0.6-1.8 s
// (wake, collection of the node, both policy phases), so at 100 Mbit/s the
// second half of a 16 MiB lease (0.67 s) ran out before it arrived and the
// user's first connection on the node it had moved to was cut.
const leaseAskWindow = 3 * time.Second

// noteWants evaluates the want list from the journal, the given uncollected
// counters (nil: none known) and the users about to run out (soon, may be
// nil).
func (a *Agent) noteWants(pending map[int64]int64, soon map[int64]bool) {
	_, cum, lim := a.journal.CumSnapshot()
	if len(lim) == 0 {
		return
	}
	a.mu.Lock()
	held := make(map[int64]bool, len(a.held)+len(a.softHeld))
	for k, v := range a.held {
		held[k] = v
	}
	for k := range a.softHeld { // stalled: the panel is to raise at once
		held[k] = true
	}
	rates := make(map[int64]int64, len(a.rates))
	for k, v := range a.rates {
		rates[k] = v
	}
	a.mu.Unlock()
	if pending == nil {
		// after a collection nothing is pending; a user transferring now is
		// one with a rate (its next bytes are about to arrive)
		pending = map[int64]int64{}
		for uid, r := range rates {
			if r > 0 {
				pending[uid] = 1
			}
		}
	}
	if a.want.check(lim, cum, pending, held, soon) {
		a.Log.Debug("lease top-up requested")
	}
}
