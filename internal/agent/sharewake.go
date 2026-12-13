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
	// every user with a share is measured (their rate is reported to the
	// panel, see shareRateFresh); only those below their cap can wake it
	users := map[int64]bool{}
	for uid, mb := range alloc {
		if mb > 0 {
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
			woke := map[int64]int64{} // uid -> rate (bytes/s) of the last second
			fresh := map[int64]int64{}
			for uid := range users {
				d := max(cur[uid]-w.prev[uid], 0)
				fresh[uid] = int64(float64(d) / el)
				if d == 0 {
					continue
				}
				if float64(d)*8/el/1e6 >= shareSaturated*float64(alloc[uid]) {
					sat[uid] = true
					if alloc[uid] < st.SpeedLimits[uid] && !w.sat[uid] && now.Sub(w.woke[uid]) >= shareWakeEvery {
						w.woke[uid] = now
						woke[uid] = int64(float64(d) / el)
					}
				}
			}
			a.mu.Lock()
			a.shareRate, a.shareRateAt = fresh, now
			a.mu.Unlock()
			if len(woke) > 0 {
				// The panel splits by the rates in this node's counters,
				// which /v1/usage returns as of the last collection: collect
				// now and report the rate of the last second (the average
				// since the last collection includes the idle time before
				// the start). Woken with stale rates the panel saw no
				// traffic here and even lowered the share (real test).
				if err := a.CollectOnce(ctx); err != nil {
					a.Log.Warn("collect for a shared speed wake", "err", err)
				}
				a.mu.Lock()
				if a.rates == nil {
					a.rates = map[int64]int64{}
				}
				for uid, r := range woke {
					a.rates[uid] = max(a.rates[uid], r)
				}
				a.mu.Unlock()
				a.want.wake()
				a.Log.Info("shared speed: share in use, panel woken", "rates_bps", woke, "shares_mbps", alloc)
				gen = a.collectGen.Load()
				cur = nil // counters were reset by the collection
			}
		}
	} else {
		sat = w.sat // a collection between the samples: no rate this time
	}
	w.at, w.gen, w.prev, w.sat = now, gen, cur, sat
}

// shareRateFresh: how long the rate of the last share check is reported to
// the panel in place of the collection's average. The panel splits a shared
// cap by these rates; the average over the last collection interval (5 s),
// read at the panel's next poll, was up to ~10 s old. Real nodes: after a
// raise to 36 Mbit/s the panel still saw 1.9 Mbit/s and cut the share back
// to 3 at its next poll (the share flapped 19 → 3 → 19 every 5 s).
const shareRateFresh = 2500 * time.Millisecond

// sharedRate returns the measured rate of a user with a shared cap when it
// is fresh. Called with a.mu held.
func (a *Agent) sharedRateLocked(uid int64, now time.Time) (int64, bool) {
	if a.shareRate == nil || now.Sub(a.shareRateAt) > shareRateFresh {
		return 0, false
	}
	r, ok := a.shareRate[uid]
	return r, ok
}
