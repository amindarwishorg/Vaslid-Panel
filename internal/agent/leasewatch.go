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
// The watch runs every 500 ms, and every 250 ms while a user is within
// leaseCloseWindow of its ceiling at the rate seen between two peeks (each
// peek costs one `xray api` call, ~20 ms).
const (
	leaseWatchEvery  = 250 * time.Millisecond
	leaseCloseWindow = 3 * time.Second
)

// leaseWatcher is the watch's state; only the agent loop goroutine uses it.
type leaseWatcher struct {
	tick    int
	close   bool
	at      time.Time
	pending map[int64]int64
}

// leaseWatch reports whether a non-held leased user has reached its ceiling
// counting the not-yet-collected bytes.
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
	if !w.close && w.tick%2 == 1 {
		return false // 500 ms unless a user is close to its ceiling
	}
	now := time.Now()
	pending := a.pendingUsage(ctx, st)
	dt := now.Sub(w.at).Seconds()
	close, hit := false, false
	for uid, ceiling := range lim {
		if held[uid] {
			continue
		}
		p := pending[uid]
		if p > 0 && cum[uid]+p >= ceiling {
			hit = true
		}
		if dt > 0 && dt < 5 {
			grown := p - w.pending[uid]
			if grown < 0 {
				grown = p // counters were collected (reset) in between
			}
			if float64(ceiling-cum[uid]-p) < float64(grown)/dt*leaseCloseWindow.Seconds() {
				close = true
			}
		}
	}
	w.close, w.at, w.pending = close, now, pending
	return hit
}

// pendingUsage returns, per user, the bytes (up+down) counted by the data
// planes since the last collection, leaving every counter untouched.
func (a *Agent) pendingUsage(ctx context.Context, st *contract.NodeState) map[int64]int64 {
	out := map[int64]int64{}
	if st.Xray != nil && len(st.Xray.Inbounds) > 0 && a.Cfg.BinDir != "" {
		raw, err := a.Runner.Run(ctx, filepath.Join(a.Cfg.BinDir, "xray"), "api", "statsquery", fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort), "-pattern", "user>>>")
		if err == nil {
			for uid, byProto := range ParseXrayStats(raw) {
				for _, v := range byProto {
					out[uid] += max(v[0], 0) + max(v[1], 0)
				}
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
	for _, w := range st.WireGuard {
		for uid, v := range a.wg.Pending(ctx, w) {
			out[uid] += v
		}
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
