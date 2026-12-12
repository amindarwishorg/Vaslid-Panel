package agent

import (
	"context"
	"net"
	"os"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// EnableKernelQuota turns the kernel quota on (the agent binary; tests inject
// a fake kernel). Without nft on the host it stays off and the lease is
// enforced by the engine counters alone, as before v1.4.0.
func (a *Agent) EnableKernelQuota() bool {
	if a.Cfg.DryRun {
		return false
	}
	a.kq.K = newKQKernel(a.Runner)
	if os.Getenv("VASLID_KQ_DEBUG") == "1" {
		a.kq.Debug = func(msg string, args ...any) { a.Log.Info(msg, args...) }
	}
	return a.kq.Active()
}

// xrayMarks: the users that leave xray through their own marked outbound —
// the speed-limited ones (shaper) and, with the kernel quota, every user
// with a lease on this node. The set follows the leases, not the holds, so a
// hold never changes xray's routing.
func (a *Agent) xrayMarks(st *contract.NodeState) map[int64]int {
	if !a.kq.Active() {
		return st.SpeedLimits
	}
	_, _, lim := a.journal.CumSnapshot()
	if len(lim) == 0 {
		return st.SpeedLimits
	}
	out := make(map[int64]int, len(st.SpeedLimits)+len(lim))
	for uid, m := range st.SpeedLimits {
		out[uid] = m
	}
	for uid := range lim {
		if _, ok := out[uid]; !ok {
			out[uid] = 0
		}
	}
	return out
}

// kqMapFor builds the kernel quota mapping for the state st.
func (a *Agent) kqMapFor(ctx context.Context, st *contract.NodeState) (KQMap, map[int64]int64) {
	_, cum, lim := a.journal.CumSnapshot()
	m := KQMap{Users: map[int64]bool{}, Xray: map[int64]bool{}, Tunnel: map[string]int64{}, PPP: map[string]int64{}, Hy: map[string]int64{}, Kernel: map[int64]bool{}}
	if st == nil {
		return m, nil
	}
	for uid := range lim {
		m.Users[uid] = true
	}
	if len(m.Users) == 0 {
		return m, nil
	}
	if st.Xray != nil && len(st.Xray.Inbounds) > 0 {
		for uid := range lim {
			m.Xray[uid] = true
		}
	}
	for _, w := range st.WireGuard {
		for _, p := range w.Peers {
			if m.Users[p.UserID] {
				if ip := strings.TrimSuffix(p.AllowedIP, "/32"); net.ParseIP(ip) != nil {
					m.Tunnel[ip] = p.UserID
				}
			}
		}
	}
	if st.StrongSwan != nil {
		if sas, err := a.swan.ListSAs(ctx); err == nil {
			for _, sa := range sas {
				if uid, ok := contract.ParseUserEmail(sa.Identity); ok && sa.VirtualIP != "" && m.Users[uid] {
					m.Tunnel[sa.VirtualIP] = uid
					m.Kernel[uid] = true
				}
			}
		}
	}
	for _, s := range a.ppp.Live() {
		if uid, ok := contract.ParseUserEmail(s.User); ok && m.Users[uid] {
			m.PPP[s.Iface] = uid
			m.Kernel[uid] = true
		}
	}
	a.mu.Lock()
	for uid, cl := range a.hyClients {
		if !m.Users[uid] {
			continue
		}
		for addr := range cl {
			m.Hy[addr] = uid
		}
	}
	a.mu.Unlock()
	// kernel-forwarded planes only: not with a live xray connection or a
	// Hysteria2 client of the same user (their kernel bytes exceed the
	// engine's)
	if len(m.Kernel) > 0 {
		for uid := range m.Kernel {
			if len(a.xconn.of(map[int64]bool{uid: true}, "")) > 0 {
				delete(m.Kernel, uid)
			}
		}
		for _, uid := range m.Hy {
			delete(m.Kernel, uid)
		}
	}
	for _, h := range st.Hysteria2 {
		if h.Port > 0 {
			m.HyPorts = append(m.HyPorts, h.Port)
		}
	}
	// a new user's object starts at its allowance from the collected counter
	// (the next watch read moves it with the pending bytes)
	allowed := make(map[int64]int64, len(lim))
	for uid, c := range lim {
		allowed[uid] = c - cum[uid]
	}
	return m, allowed
}

// kqSync brings the kernel quota table in step with the state.
func (a *Agent) kqSync(ctx context.Context, st *contract.NodeState) error {
	if !a.kq.Active() {
		return nil
	}
	m, allowed := a.kqMapFor(ctx, st)
	hy := m.hyUsers()
	initial := make(map[int64]uint64, len(allowed))
	for uid, v := range allowed {
		initial[uid] = KQInitial(v, kqInitRatio(hy[uid], m.Kernel[uid]))
	}
	before := a.kq.initRatios()
	err := a.kq.Sync(ctx, m, initial)
	a.setService("kquota", nil, err == nil, err, nil)
	// a user whose initial ratio changed (an IKEv2 SA or ppp session came
	// up after the lease, or an xray/Hysteria2 flow joined) is re-armed at
	// the next watch read: real node, dev.258 — the lease arrived before
	// the SA, the threshold kept 1.05 and the burst passed it by 4.5 MiB
	if after := a.kq.initRatios(); err == nil {
		a.mu.Lock()
		for uid := range allowed {
			if before[uid] != after[uid] {
				if a.kqForce == nil {
					a.kqForce = map[int64]bool{}
				}
				a.kqForce[uid] = true
			}
		}
		a.mu.Unlock()
	}
	return err
}

// kqArm moves kernel thresholds from the counters just read: allowed =
// ceiling − collected − pending. force: users whose lease just changed.
// cum and lim must be the journal as of pending (read under collectMu), or
// pending nil right after a collection; with pending nil otherwise the
// threshold is generous by the uncollected bytes until the next read.
//
// exact: pending holds every uncollected byte (or none are uncollected).
func (a *Agent) kqArm(cum, lim, pending map[int64]int64, exact bool, only map[int64]bool, force map[int64]bool) {
	if !a.kq.Active() {
		return
	}
	allow := make(map[int64]KQAllow, len(lim))
	for uid, c := range lim {
		if only != nil && !only[uid] && !force[uid] {
			continue
		}
		e := cum[uid] + pending[uid]
		allow[uid] = KQAllow{Allowed: c - e, Engine: e, Inexact: !exact}
	}
	if err := a.kq.Arm(allow, force); err != nil {
		a.Log.Warn("kernel quota thresholds", "err", err)
	}
}

// kqLeasesChanged: a policy changed byte ceilings. Raised thresholds take
// effect at once (from the collected counter: generous by the pending bytes
// until the next watch read, ≤ 100 ms, moves them with the real ones); a new
// or removed lease changes the mapping (and xray's marked outbounds).
func (a *Agent) kqLeasesChanged(ctx context.Context, p contract.Policy) {
	if !a.kq.Active() {
		return
	}
	changed := map[int64]bool{}
	for uid := range p.ByteLimits {
		changed[uid] = true
	}
	a.mu.Lock()
	if a.kqForce == nil {
		a.kqForce = map[int64]bool{}
	}
	for uid := range changed {
		a.kqForce[uid] = true
	}
	a.mu.Unlock()
	_, _, lim := a.journal.CumSnapshot()
	if a.kqLeaseSetChanged(lim) {
		// new marked outbounds for new leases: a full apply (rare: a user
		// gets its first lease on this node or loses its last one)
		go func() {
			if err := a.reapply(context.Background()); err != nil {
				a.Log.Warn("apply after a lease set change", "err", err)
			}
		}()
		return
	}
	_, cum, lim2 := a.journal.CumSnapshot()
	a.kqArm(cum, lim2, nil, false, changed, changed)
}

// kqLeaseSetChanged reports whether the leased users differ from the last
// mapping applied.
func (a *Agent) kqLeaseSetChanged(lim map[int64]int64) bool {
	a.kq.mu.Lock()
	defer a.kq.mu.Unlock()
	if !a.kq.loaded {
		return false
	}
	if len(lim) != len(a.kq.have) {
		return true
	}
	for uid := range lim {
		if _, ok := a.kq.have[KQName(uid)]; !ok {
			return true
		}
	}
	return false
}

// takeKQForce returns and clears the users whose thresholds must move.
func (a *Agent) takeKQForce() map[int64]bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.kqForce
	a.kqForce = nil
	return f
}
