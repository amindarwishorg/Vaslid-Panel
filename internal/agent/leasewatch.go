package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Lease watch. The regular collection runs every 5 s and the rate-based fast
// path only knows rates measured by earlier collections, so a user that goes
// from idle to line rate (measured: ~200 MB/s per node) could pass its
// ceiling by a whole collection interval before the agent noticed (real
// 2-node test: +674 MB on a 500 MiB allowance). Every leaseWatchEvery the
// agent now peeks at the counters not collected yet — without resetting them
// and without writing the journal — and collects (and holds) at once when a
// user's counter plus the pending bytes reaches its ceiling.
//
// Peeked planes: Xray (stats without -reset), Hysteria2 (traffic without
// clear) and WireGuard (counters minus the last baseline): the planes that
// carry line-rate traffic. IKEv2/XAuth/L2TP/PPTP are checked by the regular
// and rate-based collections.
//
// The watch runs every 100 ms. Xray counters come from xray's StatsService
// in-process (gRPC, xraystats.go: no process per read), Hysteria2 from its
// local HTTP API; WireGuard needs a `wg` process and is read every 500 ms, or
// every 100 ms while a user is within leaseCloseWindow of its ceiling.
const (
	leaseWatchEvery  = 100 * time.Millisecond
	leaseCloseWindow = 3 * time.Second
	// xrayCLIEvery bounds the fallback to `xray api statsquery` when the
	// in-process query fails.
	xrayCLIEvery = 500 * time.Millisecond
)

// leaseWatcher is the watch's state; only the agent loop goroutine uses it.
type leaseWatcher struct {
	tick    int
	close   bool
	at      time.Time
	pending map[int64]int64
	cliAt   time.Time // last CLI fallback read
	wgSeen  map[int64]int64
	wgGen   int64 // collection generation wgSeen belongs to
	// closeSet: users read every 100 ms (small lease left, or close to the
	// ceiling at their rate); decided at every full read (500 ms)
	closeSet map[int64]bool
}

// leaseWatch reports whether a non-held leased user has reached its ceiling
// counting the not-yet-collected bytes; such users are marked pre-held (the
// loop holds them at once and collects after).
func (a *Agent) leaseWatch(ctx context.Context) bool {
	_, cum, lim := a.journal.CumSnapshot()
	if len(lim) == 0 {
		return false
	}
	a.mu.Lock()
	st := a.state
	held := make(map[int64]bool, len(a.held))
	for k, v := range a.held {
		held[k] = v
	}
	a.mu.Unlock()
	watch := false
	for uid := range lim {
		if !held[uid] {
			watch = true
			break
		}
	}
	if !watch || st == nil {
		return false
	}
	w := &a.watch
	w.tick++
	// Every 500 ms all counters are read; in between (every 100 ms) only the
	// counters of the users in closeSet. Real tests: reading every counter
	// every 100 ms cost the agent up to 14 % of a core with 5000 users, and
	// reading only every 500 ms far from the ceiling let a user at 500 Mbit/s
	// overshoot by +124 MiB on 1000 MiB (rc.9).
	// a new ceiling from the panel decides the close set at once (real test,
	// rc.11: a small raise was used up at 500 Mbit/s before the next full read)
	forced := a.watchFull.Swap(false)
	full := w.tick%5 == 0 || w.pending == nil || forced
	if !full && !w.close && len(w.closeSet) == 0 {
		return false
	}
	now := time.Now()
	// the reads use the collectors' baselines (WireGuard), which a collection
	// started by a policy push (SetPolicyCounted) may be moving right now
	// (real node, rc.13: "concurrent map read and map write", agent crash)
	a.collectMu.Lock()
	var pending map[int64]int64
	if !full {
		pending = a.pendingFor(ctx, st, w.closeSet)
	}
	if pending == nil { // full read (or targeted read unavailable)
		full = true
		pending = a.pendingUsage(ctx, st, true)
	}
	a.collectMu.Unlock()
	hit := false
	for uid, ceiling := range lim {
		if !held[uid] && pending[uid] > 0 && cum[uid]+pending[uid] >= ceiling {
			hit = true
			a.mu.Lock()
			if a.preHeld == nil {
				a.preHeld = map[int64]int64{}
			}
			a.preHeld[uid] = a.collectGen.Load()
			a.mu.Unlock()
		}
	}
	if full {
		dt := now.Sub(w.at).Seconds()
		next := map[int64]bool{}
		for uid, ceiling := range lim {
			if held[uid] {
				continue
			}
			p := pending[uid]
			left := ceiling - cum[uid] - p
			if left < leaseSmall {
				next[uid] = true
				continue
			}
			if dt > 0 && dt < 5 {
				grown := p - w.pending[uid]
				if grown < 0 {
					grown = p // counters were collected (reset) in between
				}
				if float64(left) < float64(grown)/dt*leaseCloseWindow.Seconds() {
					next[uid] = true
				}
			}
		}
		w.closeSet, w.close, w.at, w.pending = next, len(next) > 0, now, pending
	}
	return hit
}

// pendingFor reads the uncollected counters of the given users only (xray
// QueryStats with one pattern per user, Hysteria2 in full — one local HTTP
// call — and the last WireGuard read). nil when the targeted read failed.
func (a *Agent) pendingFor(ctx context.Context, st *contract.NodeState, users map[int64]bool) map[int64]int64 {
	out := map[int64]int64{}
	if st.Xray != nil && len(st.Xray.Inbounds) > 0 {
		if len(users) == 0 {
			return nil
		}
		pats := make([]string, 0, len(users))
		for uid := range users {
			pats = append(pats, "user>>>"+contract.UserEmail(uid)+".")
		}
		m, err := xrayQueryPatterns(ctx, XrayAPIPort, pats)
		if err != nil {
			return nil
		}
		for uid, byProto := range ParseXrayStats(statsJSON(m)) {
			for _, v := range byProto {
				out[uid] += max(v[0], 0) + max(v[1], 0)
			}
		}
	}
	for _, h := range st.Hysteria2 {
		var traffic map[string]struct {
			TX int64 `json:"tx"`
			RX int64 `json:"rx"`
		}
		if a.hy.get(ctx, h.CoreID, "/traffic", &traffic) == nil {
			for name, t := range traffic {
				if uid, ok := contract.ParseUserEmail(name); ok {
					out[uid] += max(t.TX, 0) + max(t.RX, 0)
				}
			}
		}
	}
	w := &a.watch
	if w.wgGen == a.collectGen.Load() {
		for uid, v := range w.wgSeen {
			out[uid] += v
		}
	}
	return out
}

// pendingUsage returns, per user, the bytes (up+down) counted by the data
// planes since the last collection, leaving every counter untouched.
func (a *Agent) pendingUsage(ctx context.Context, st *contract.NodeState, withWG bool) map[int64]int64 {
	out := map[int64]int64{}
	w := &a.watch
	if st.Xray != nil && len(st.Xray.Inbounds) > 0 && a.Cfg.BinDir != "" {
		var raw []byte
		if m, err := xrayQueryStats(ctx, XrayAPIPort, "user>>>", false); err == nil {
			raw = statsJSON(m)
		} else if time.Since(w.cliAt) >= xrayCLIEvery {
			w.cliAt = time.Now()
			raw, _ = a.Runner.Run(ctx, filepath.Join(a.Cfg.BinDir, "xray"), "api", "statsquery", fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort), "-pattern", "user>>>")
		}
		for uid, byProto := range ParseXrayStats(raw) {
			for _, v := range byProto {
				out[uid] += max(v[0], 0) + max(v[1], 0)
			}
		}
	}
	for _, h := range st.Hysteria2 {
		var traffic map[string]struct {
			TX int64 `json:"tx"`
			RX int64 `json:"rx"`
		}
		if a.hy.get(ctx, h.CoreID, "/traffic", &traffic) == nil {
			for name, t := range traffic {
				if uid, ok := contract.ParseUserEmail(name); ok {
					out[uid] += max(t.TX, 0) + max(t.RX, 0)
				}
			}
		}
	}
	// a collection moves the WireGuard baseline: a cached read from before it
	// would count those bytes twice
	gen := a.collectGen.Load()
	if withWG || w.wgSeen == nil || w.wgGen != gen {
		w.wgGen = gen
		w.wgSeen = map[int64]int64{}
		for _, s := range st.WireGuard {
			for uid, v := range a.wg.Pending(ctx, s) {
				w.wgSeen[uid] += v
			}
		}
	}
	for uid, v := range w.wgSeen { // last WireGuard read (<= 500 ms old)
		out[uid] += v
	}
	return out
}

// Pending returns per user the bytes on the interface since the last
// Collect, without moving the baseline.
func (w *WGCollector) Pending(ctx context.Context, s contract.WireGuardSpec) map[int64]int64 {
	out := map[int64]int64{}
	raw, err := w.Runner.Run(ctx, "wg", "show", WGIface(s.CoreID), "dump")
	if err != nil {
		return out
	}
	byKey := map[string]int64{}
	for _, p := range s.Peers {
		byKey[p.PublicKey] = p.UserID
	}
	iface := WGIface(s.CoreID)
	_, known := w.Base[iface+"/@"]
	for _, p := range ParseWGDump(raw) {
		uid, ok := byKey[p.PublicKey]
		if !ok {
			continue
		}
		prev, seen := w.Base[iface+"/"+p.PublicKey]
		switch {
		case !seen && !known:
			continue // no history: the next Collect takes these as baseline
		case !seen, p.RX < prev[0] || p.TX < prev[1]:
			prev = [2]int64{0, 0}
		}
		out[uid] += (p.RX - prev[0]) + (p.TX - prev[1])
	}
	return out
}

// leaseSmall: a lease with less than this left is watched every 100 ms (a
// burst from idle can use it up before two 500 ms reads).
const leaseSmall = 128 << 20 // > 0.5 s at ~2 Gbit/s
