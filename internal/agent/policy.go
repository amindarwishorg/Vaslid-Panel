package agent

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Byte leases and shared speed shares (see docs/engineering-decisions.md).
//
// The panel sends, per user, an absolute ceiling for the user's cumulative
// raw byte counter on this node (journal.Cum). The agent holds the user —
// removes it from every data plane and kills its sessions — as soon as the
// counter reaches the ceiling, without waiting for the panel; with no panel
// the ceilings stay, so a node never lets a user go beyond its lease.

// nearLimitWindow: while a leased user could reach its ceiling within this
// time at its current rate, usage is collected every second.
const nearLimitWindow = 6 * time.Second

// SetPolicy applies a policy update from the panel.
func (a *Agent) SetPolicy(ctx context.Context, p contract.Policy) error {
	lifted := a.setDeviceLeases(p)
	bytesChanged, speedChanged, err := a.journal.ApplyPolicy(p)
	if err != nil {
		return err
	}
	if len(p.ByteLimits) > 0 || len(p.Remove) > 0 {
		_, cum, _ := a.journal.CumSnapshot()
		a.want.granted(p.ByteLimits, p.Remove, cum)
	}
	if lifted {
		if err := a.reapply(ctx); err != nil {
			a.Log.Warn("reapply after device limit change", "err", err)
		}
	}
	if bytesChanged {
		a.watchFull.Store(true)
		a.kqLeasesChanged(ctx, p)
		a.evalHolds(ctx)
	}
	if speedChanged {
		if len(p.SpeedMbps) > 0 || len(p.SpeedRemove) > 0 {
			a.Log.Info("shared speed shares", "mbps", p.SpeedMbps, "removed", p.SpeedRemove)
		}
		a.reshape(ctx)
	}
	return nil
}

// SetPolicyCounted applies p like SetPolicy and returns, for every user of p
// whose counter on this node is above its new ceiling, what this node has
// counted (its journal counter). When p lowers or sets a ceiling the
// not-yet-collected bytes are collected first, so they are included.
//
// Why: the panel computes a lowered ceiling from the counter it saw at its
// last poll. At a high rate the node has counted more by the time the push
// arrives, so the new ceiling can be below what was already spent; if the
// panel then hands the "freed" bytes to another node they are spent twice
// (real test, rc.11/rc.12: +110…+148 MiB on a 1000 MiB allowance at
// 500 Mbit/s per node, a node already 216 MB past its lowered ceiling). With
// the counted value the panel records max(ceiling, counted) as this node's
// lease, so those bytes stay accounted to this node.
func (a *Agent) SetPolicyCounted(ctx context.Context, p contract.Policy) (map[int64]int64, error) {
	epoch, _, before := a.journal.CumSnapshot()
	tighter := false
	if p.Epoch == epoch {
		for uid, v := range p.ByteLimits {
			if old, ok := before[uid]; !ok || v < old {
				tighter = true
				break
			}
		}
	}
	if err := a.SetPolicy(ctx, p); err != nil {
		return nil, err
	}
	if tighter {
		if err := a.CollectOnce(ctx); err != nil {
			a.Log.Warn("collect for a lowered lease", "err", err) // counters stay in memory
		}
	}
	epoch, cum, _ := a.journal.CumSnapshot()
	if p.Epoch != epoch {
		return nil, nil
	}
	var out map[int64]int64
	for uid, v := range p.ByteLimits {
		if cum[uid] > v {
			if out == nil {
				out = map[int64]int64{}
			}
			out[uid] = cum[uid]
		}
	}
	return out, nil
}

// evalHolds compares counters with ceilings and (un)holds users.
func (a *Agent) evalHolds(ctx context.Context) {
	_, cum, lim := a.journal.CumSnapshot()
	gen := a.collectGen.Load()
	next := map[int64]bool{}
	covered := a.kq.Covered() // before a.mu (lock order)
	a.mu.Lock()
	for uid, ceiling := range lim {
		if cum[uid] >= ceiling {
			next[uid] = true
		}
	}
	// held by the lease watch from uncollected counters: kept until the next
	// collection has recorded those bytes (then the counter decides)
	for uid, at := range a.preHeld {
		if _, leased := lim[uid]; leased && at == gen {
			next[uid] = true
		} else {
			delete(a.preHeld, uid)
		}
	}
	// soft hold: with the kernel quota in front of every plane of the user,
	// an exhausted lease first only stalls the user (the kernel drops its
	// packets at the threshold, connections stay open) while the panel is
	// asked for more — at the end of a lease that is not the end of the
	// quota the transfer continues instead of being cut (real node,
	// dev.192: trojan, 300 MiB in 3 s, cut at 297 MiB with the rest
	// granted 1.9 s later). No raise within leaseSoftHold: held as before.
	var softNew []int64
	now := time.Now()
	if a.softHeld == nil {
		a.softHeld = map[int64]time.Time{}
	}
	for uid := range a.softHeld {
		if !next[uid] {
			delete(a.softHeld, uid) // raised (or lease gone)
		}
	}
	for uid := range next {
		if a.held[uid] || !covered[uid] {
			continue
		}
		at, ok := a.softHeld[uid]
		if !ok {
			a.softHeld[uid] = now
			softNew = append(softNew, uid)
		}
		if !ok || now.Sub(at) < leaseSoftHold {
			delete(next, uid)
		}
	}
	if len(softNew) > 0 {
		defer a.noteWants(nil, nil)
		sort.Slice(softNew, func(i, j int) bool { return softNew[i] < softNew[j] })
		a.Log.Info("byte lease exhausted: user stalled by the kernel quota while the panel is asked for more", "users", softNew)
	}
	var added []int64
	changed := len(next) != len(a.held)
	for uid := range next {
		if !a.held[uid] {
			added = append(added, uid)
			changed = true
		}
	}
	a.held = next
	st := a.state
	a.mu.Unlock()
	if len(added) > 0 {
		// held: the panel may have more of the quota for this node
		defer a.noteWants(nil, nil)
	}
	if !changed || st == nil {
		return
	}
	sort.Slice(added, func(i, j int) bool { return added[i] < added[j] })
	t0 := time.Now()
	// Take the user out of xray and WireGuard at once (live API, in
	// parallel, tens of ms), then close its connections, then apply the
	// whole state (hundreds of ms) and close again. Real test (rc.8): with
	// only the kick first, a reconnecting client got back in during the full
	// apply.
	// the users' live xray connections, read before they leave the inbound
	a.xconn.read()
	live := a.xrayLiveIPs(ctx, st, added)
	a.fastRemove(ctx, added)
	// xray connections first (the line-rate plane, ms); Kick then ends the
	// other protocols' sessions (processes: slower on a loaded node — rc.15
	// under load: cut 125-212 ms when xray came after them)
	a.killXrayUsers(ctx, st.Xray, added, "", live)
	cutMs := time.Since(t0).Milliseconds()
	for _, uid := range added {
		a.Kick(ctx, contract.KickRequest{UserID: uid})
	}
	if err := a.reapply(ctx); err != nil {
		a.Log.Warn("apply after lease change", "err", err)
	}
	for _, uid := range added {
		a.Kick(ctx, contract.KickRequest{UserID: uid})
	}
	a.killXrayUsers(ctx, st.Xray, added, "", live)
	if len(added) > 0 {
		a.mu.Lock()
		steps := a.applyMs
		a.mu.Unlock()
		_, cumNow, limNow := a.journal.CumSnapshot()
		over := map[int64]int64{}
		for _, uid := range added {
			over[uid] = cumNow[uid] - limNow[uid] // collected past the ceiling (negative: held by the watch before the collection)
		}
		a.Log.Info("byte lease exhausted: user held on this node", "users", added, "over_bytes", over, "live_ips", len(live), "cut_ms", cutMs, "hold_ms", time.Since(t0).Milliseconds(), "apply_ms", steps)
	}
}

// leaseSoftHold: how long an exhausted lease only stalls a user in the
// kernel quota before the user is taken out (a top-up from the panel takes
// ~1-2 s: poll, policy, push).
const leaseSoftHold = 3 * time.Second

// softHoldDue reports a soft hold that ran out (the user is to be held).
func (a *Agent) softHoldDue() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, at := range a.softHeld {
		if time.Since(at) >= leaseSoftHold {
			return true
		}
	}
	return false
}

// isHeld reports whether a user is blocked by its byte lease.
func (a *Agent) isHeld(uid int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held[uid]
}

// nearLimit reports whether a leased user may reach its ceiling soon.
func (a *Agent) nearLimit() bool {
	_, cum, lim := a.journal.CumSnapshot()
	a.mu.Lock()
	defer a.mu.Unlock()
	for uid, ceiling := range lim {
		// an idle user is not near its ceiling: every idle user with a
		// quota holds a small lease (the panel's idle cap, 1 MiB) below the
		// margin, which made an idle node collect on every 100 ms tick
		// (real finding, v1.2.0: ~28 % CPU of 2 vCPUs, 4–5 full collections
		// per second). A user starting from idle is caught by the lease
		// watch (uncollected counters every 100 ms) until its rate is known.
		if a.held[uid] || a.rates[uid] <= 0 {
			continue
		}
		left := ceiling - cum[uid]
		margin := a.rates[uid] * int64(nearLimitWindow/time.Second)
		if margin < 2<<20 {
			margin = 2 << 20
		}
		if left < margin {
			return true
		}
	}
	return false
}

// counters reports cum/rate/held for every user the node has counted or
// leased.
//
// Only users with something to say are reported: held, with a current rate,
// or whose counter changed within counterRepeat (a lost report is repeated).
// A user left out is idle on this node for the panel. Real load test (5000
// users): reporting every user every cycle made the panel rewrite 10,000
// rows per poll.
func (a *Agent) counters() map[int64]contract.UserCounter {
	_, cum, _ := a.journal.CumSnapshot()
	recent := a.journal.ChangedSince(time.Now().Add(-counterRepeat))
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[int64]contract.UserCounter{}
	// a soft-held user (stalled by the kernel quota) is held for the panel:
	// it boosts the node's share and raises at once
	held := func(uid int64) bool { _, soft := a.softHeld[uid]; return a.held[uid] || soft }
	now := time.Now()
	rate := func(uid int64) int64 {
		if r, ok := a.sharedRateLocked(uid, now); ok {
			return r // shared speed cap: the rate of the last second
		}
		return a.rates[uid]
	}
	for uid, c := range cum {
		if held(uid) || rate(uid) > 0 || recent[uid] {
			out[uid] = contract.UserCounter{Cum: c, Rate: rate(uid), Held: held(uid)}
		}
	}
	// a user with a shared speed cap whose traffic just started here has no
	// counter yet; the panel needs the rate now to split the cap
	if now.Sub(a.shareRateAt) <= shareRateFresh {
		for uid, r := range a.shareRate {
			if _, ok := out[uid]; !ok && r > 0 {
				out[uid] = contract.UserCounter{Cum: cum[uid], Rate: r, Held: held(uid)}
			}
		}
	}
	for uid := range a.held {
		if _, ok := out[uid]; !ok && a.held[uid] {
			out[uid] = contract.UserCounter{Cum: cum[uid], Held: true}
		}
	}
	for uid := range a.softHeld {
		if _, ok := out[uid]; !ok {
			out[uid] = contract.UserCounter{Cum: cum[uid], Held: true}
		}
	}
	return out
}

// counterRepeat: a changed counter is reported for this long.
const counterRepeat = 30 * time.Second

// effectiveState is the state the data planes run: users held by their
// byte lease removed, shared speed shares applied. The panel's state is
// kept unchanged (a.state).
func (a *Agent) effectiveState(st *contract.NodeState) *contract.NodeState {
	if st == nil {
		return nil
	}
	a.mu.Lock()
	held := make(map[int64]bool, len(a.held))
	for k, v := range a.held {
		held[k] = v
	}
	a.mu.Unlock()
	alloc := a.journal.SpeedAllocations()
	if len(held) == 0 && len(alloc) == 0 {
		return st
	}
	c := *st
	if len(alloc) > 0 && len(st.SpeedLimits) > 0 {
		c.SpeedLimits = make(map[int64]int, len(st.SpeedLimits))
		for uid, m := range st.SpeedLimits {
			if s, ok := alloc[uid]; ok && m > 0 && s > 0 {
				m = s // only users that have a limit; xray's shaped set is unchanged
			}
			c.SpeedLimits[uid] = m
		}
	}
	if len(held) == 0 {
		return &c
	}
	if st.Xray != nil {
		x := *st.Xray
		x.Inbounds = make([]contract.XrayInbound, len(st.Xray.Inbounds))
		for i, ib := range st.Xray.Inbounds {
			us := make([]contract.XrayUser, 0, len(ib.Users))
			for _, u := range ib.Users {
				if !held[u.UserID] {
					us = append(us, u)
				}
			}
			ib.Users = us
			x.Inbounds[i] = ib
		}
		c.Xray = &x
	}
	c.WireGuard = make([]contract.WireGuardSpec, len(st.WireGuard))
	for i, w := range st.WireGuard {
		ps := make([]contract.WGPeer, 0, len(w.Peers))
		for _, p := range w.Peers {
			if !held[p.UserID] {
				ps = append(ps, p)
			}
		}
		w.Peers = ps
		c.WireGuard[i] = w
	}
	c.Hysteria2 = make([]contract.Hysteria2Spec, len(st.Hysteria2))
	for i, h := range st.Hysteria2 {
		us := make([]contract.HyUser, 0, len(h.Users))
		for _, u := range h.Users {
			if !held[u.UserID] {
				us = append(us, u)
			}
		}
		h.Users = us
		c.Hysteria2[i] = h
	}
	pass := func(in []contract.PassUser) []contract.PassUser {
		out := make([]contract.PassUser, 0, len(in))
		for _, u := range in {
			if !held[u.UserID] {
				out = append(out, u)
			}
		}
		return out
	}
	if st.StrongSwan != nil {
		ss := st.StrongSwan.Clone()
		for i := range ss.IKEv2Cores {
			ss.IKEv2Cores[i].Users = pass(ss.IKEv2Cores[i].Users)
		}
		for i := range ss.XAuthCores {
			ss.XAuthCores[i].Users = pass(ss.XAuthCores[i].Users)
		}
		for i := range ss.L2TPCores {
			ss.L2TPCores[i].Users = pass(ss.L2TPCores[i].Users)
		}
		c.StrongSwan = ss
	}
	return &c
}

// LeaseState exposes the journal epoch, counters and ceilings (tests, status).
func (a *Agent) LeaseState() (string, map[int64]int64, map[int64]int64) {
	return a.journal.CumSnapshot()
}

// IsHeld reports whether a user is held by its byte lease on this node.
func (a *Agent) IsHeld(uid int64) bool { return a.isHeld(uid) }

// fastRemove removes users from the running xray (rmu per inbound, in
// parallel) and from WireGuard (wg set … remove) without an apply.
func (a *Agent) fastRemove(ctx context.Context, uids []int64) {
	if a.Cfg.DryRun || len(uids) == 0 {
		return
	}
	want := map[int64]bool{}
	for _, uid := range uids {
		want[uid] = true
	}
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	var wg sync.WaitGroup
	if prev := a.loadXrayApplied(); prev != nil {
		rt := &XrayRuntime{Bin: a.xrayBin(), Runner: a.Runner}
		for _, ib := range prev.Spec.Inbounds {
			var emails []string
			for _, u := range ib.Users {
				if want[u.UserID] {
					emails = append(emails, u.Email(ib.Protocol))
				}
			}
			if len(emails) == 0 {
				continue
			}
			for _, e := range emails {
				wg.Add(1)
				go func(tag, email string) {
					defer wg.Done()
					// in-process (~1 ms); "not found" = already gone
					if err := xrayRemoveUser(ctx, XrayAPIPort, tag, email); err != nil && !strings.Contains(err.Error(), "not found") {
						a.xrayAPI(ctx, rt, "rmu", "-tag="+tag, email)
					}
				}(ib.Tag, e)
			}
		}
	}
	if st != nil {
		for _, w := range st.WireGuard {
			// the leaving peers' bytes since the last collection: their
			// counters are gone once removed
			keep := map[string]bool{}
			leaving := false
			for _, p := range w.Peers {
				if want[p.UserID] {
					leaving = true
				} else {
					keep[p.PublicKey] = true
				}
			}
			if leaving {
				a.wg.Capture(ctx, WGIface(w.CoreID), w.Peers, keep)
			}
			for _, p := range w.Peers {
				if want[p.UserID] {
					wg.Add(1)
					go func(iface, key string) {
						defer wg.Done()
						a.Runner.Run(ctx, "wg", "set", iface, "peer", key, "remove")
					}(WGIface(w.CoreID), p.PublicKey)
				}
			}
		}
	}
	wg.Wait()
}
