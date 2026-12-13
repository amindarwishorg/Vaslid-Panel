package agent

import (
	"context"
	"time"
)

// Shared speed caps (v1.6.0, V-20). A user with a total speed cap gets a
// share per node from the panel; a node where the user was idle keeps the
// floor (5 % of the cap). The panel re-splits from the rates it collects,
// so a download starting on such a node ran at the floor for 10-20 s (two
// polls; real test: 1.9 Mbit/s of a 40 Mbit/s cap in the first 10 s on two
// nodes). The agent now checks every second whether a user started using
// its share and then wakes the panel's long-poll: the panel collects this
// node and re-splits at once.
const (
	shareCheckEvery = time.Second
	// shareSaturated: like the panel's speedSaturated, the rate at which a
	// node asks for more of the cap
	shareSaturated = 0.6
	// shareWakeEvery: at most one wake per user in this time
	shareWakeEvery = 10 * time.Second
)

type shareWatch struct {
	at   time.Time
	gen  int64
	prev map[int64]int64
	sat  map[int64]bool // saturated in the previous sample
	woke map[int64]time.Time
}

// sharedSpeedCheck wakes the panel when a user whose share is below their
// cap starts using it (not saturated before, saturated now).
func (a *Agent) sharedSpeedCheck(ctx context.Context) {
	alloc := a.journal.SpeedAllocations()
	w := &a.share
	if len(alloc) == 0 {
		*w = shareWatch{}
		return
	}
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		return
	}
	users := map[int64]bool{}
	for uid, mb := range alloc {
		if mb > 0 && mb < st.SpeedLimits[uid] {
			users[uid] = true
		}
	}
	if len(users) == 0 {
		return
	}
	gen := a.collectGen.Load()
	now := time.Now()
	cur := a.pendingFor(ctx, st, users)
	if w.woke == nil {
		w.woke = map[int64]time.Time{}
	}
	sat := map[int64]bool{}
	if cur != nil && w.gen == gen && !w.at.IsZero() {
		// the same collection generation: the counters only grew
		if el := now.Sub(w.at).Seconds(); el > 0.2 {
			wake := false
			for uid := range users {
				d := cur[uid] - w.prev[uid]
				if d <= 0 {
					continue
				}
				if float64(d)*8/el/1e6 >= shareSaturated*float64(alloc[uid]) {
					sat[uid] = true
					if !w.sat[uid] && now.Sub(w.woke[uid]) >= shareWakeEvery {
						w.woke[uid] = now
						wake = true
					}
				}
			}
			if wake {
				a.want.wake()
			}
		}
	} else {
		sat = w.sat // a collection between the samples: no rate this time
	}
	w.at, w.gen, w.prev, w.sat = now, gen, cur, sat
}
