package agent

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Ending sessions of users a new state no longer serves (disabled, deleted,
// expired, over quota), at the apply instead of at the next collection.
// Xray connections are closed in applyXray; here IKEv2/XAuth SAs, PPP links
// and Hysteria2 clients, each in one batch (one `swanctl --list-sas`, one
// pass over the PPP sessions, one kick call per hysteria core), so a bulk
// delete of thousands of users costs a few calls, not one per user.
// Real test (v1.0.0): an IKEv2 SA the panel had not seen yet ended only at
// the node's next collection, 4.4-6.3 s after the disable.

// usersGone compares the users served by the previous and the new effective
// state; held users are left to the lease hold (evalHolds kicks them).
func (a *Agent) usersGone(prev, next *contract.NodeState) map[int64]bool {
	if prev == nil {
		return nil
	}
	now := servedUsers(next)
	a.mu.Lock()
	defer a.mu.Unlock()
	var gone map[int64]bool
	for uid := range servedUsers(prev) {
		if !now[uid] && !a.held[uid] {
			if gone == nil {
				gone = map[int64]bool{}
			}
			gone[uid] = true
		}
	}
	return gone
}

// endSessions ends the IKEv2/XAuth, PPP and Hysteria2 sessions of the users.
func (a *Agent) endSessions(ctx context.Context, prev *contract.NodeState, gone map[int64]bool) {
	if a.Cfg.DryRun || len(gone) == 0 || prev == nil {
		return
	}
	n := 0
	if ss := prev.StrongSwan; ss != nil && (len(ss.IKEv2Cores) > 0 || len(ss.XAuthCores) > 0) {
		if sas, err := a.swan.ListSAs(ctx); err == nil {
			for _, sa := range sas {
				if uid, ok := contract.ParseUserEmail(sa.Identity); ok && gone[uid] {
					a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strconv.Itoa(sa.ID), "--force")
					n++
				}
			}
		}
	}
	if len(l2tpCores(prev)) > 0 {
		n += a.ppp.KickUsers(ctx, gone)
	}
	if len(prev.Hysteria2) > 0 {
		uids := make([]int64, 0, len(gone))
		for uid := range gone {
			uids = append(uids, uid)
		}
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
		for _, h := range prev.Hysteria2 {
			a.hy.Kick(ctx, h.CoreID, uids, hyDeviceNames(h, uids)...)
		}
	}
	if n > 0 {
		a.Log.Info("sessions of users removed from this node ended at the apply", "users", len(gone), "sessions", n)
	}
}

// endScoped ends the sessions of users that a new state removed from some
// cores but still serves on others (v1.2.0: a user taken off one IP keeps
// its sessions on the other IPs and nodes): IPsec SAs on the connections of
// those cores, L2TP sessions on those daemons, Hysteria2 clients of those
// cores. Xray connections are closed per inbound in applyXray. Users gone
// from the node entirely are handled by endSessions.
func (a *Agent) endScoped(ctx context.Context, prev, next *contract.NodeState, gone map[int64]bool) {
	if a.Cfg.DryRun || prev == nil || next == nil {
		return
	}
	a.mu.Lock()
	held := make(map[int64]bool, len(a.held))
	for u := range a.held {
		held[u] = true
	}
	a.mu.Unlock()
	keepOut := func(uid int64) bool { return gone[uid] || held[uid] }
	n := 0
	// IPsec: core id -> users removed from it
	if prev.StrongSwan != nil {
		before, after := swanCoreUsers(prev.StrongSwan), swanCoreUsers(next.StrongSwan)
		removed := map[int64]map[int64]bool{}
		for core, us := range before {
			for uid := range us {
				if !after[core][uid] && !keepOut(uid) {
					if removed[core] == nil {
						removed[core] = map[int64]bool{}
					}
					removed[core][uid] = true
				}
			}
		}
		if len(removed) > 0 {
			if sas, err := a.swan.ListSAs(ctx); err == nil {
				for _, sa := range sas {
					uid, ok := contract.ParseUserEmail(sa.Identity)
					if ok && removed[SwanConnCore(sa.Conn)][uid] {
						a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strconv.Itoa(sa.ID), "--force")
						n++
					}
				}
			}
		}
	}
	// IPsec: SAs of app device credentials the new state no longer has
	// (device revoked, W-16); the user's other SAs stay
	if prev.StrongSwan != nil {
		before, after := swanDeviceNames(prev.StrongSwan), swanDeviceNames(next.StrongSwan)
		removed := map[string]bool{}
		for name := range before {
			if !after[name] {
				removed[name] = true
			}
		}
		if len(removed) > 0 {
			if sas, err := a.swan.ListSAs(ctx); err == nil {
				for _, sa := range sas {
					if removed[sa.Identity] {
						a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strconv.Itoa(sa.ID), "--force")
						n++
					}
				}
			}
		}
	}
	// L2TP: a live session whose daemon no longer admits its user
	if len(l2tpCores(prev)) > 0 {
		for _, s := range a.ppp.Live() {
			uid, ok := contract.ParseUserEmail(s.User)
			if !ok || keepOut(uid) || s.PID == "" || !a.ppp.isPPPD(s.PID) {
				continue
			}
			if us, known := a.l2tpUsersFor(next, s.Param); !known || !us[uid] {
				a.Runner.Run(ctx, "kill", "-TERM", s.PID)
				n++
			}
		}
	}
	// Hysteria2: per core
	nextHy := map[int64]map[int64]bool{}
	for _, h := range next.Hysteria2 {
		m := map[int64]bool{}
		for _, u := range h.Users {
			m[u.UserID] = true
		}
		nextHy[h.CoreID] = m
	}
	nextHyDev := map[int64]map[int64]bool{}
	for _, h := range next.Hysteria2 {
		m := map[int64]bool{}
		for _, u := range h.Users {
			if u.Device > 0 {
				m[u.Device] = true
			}
		}
		nextHyDev[h.CoreID] = m
	}
	for _, h := range prev.Hysteria2 {
		var uids []int64
		var devs []string
		for _, u := range h.Users {
			switch {
			case u.Device == 0 && !nextHy[h.CoreID][u.UserID] && !keepOut(u.UserID):
				uids = append(uids, u.UserID)
			case u.Device > 0 && !nextHyDev[h.CoreID][u.Device] && !keepOut(u.UserID):
				// one app device revoked (W-16): only its client
				devs = append(devs, contract.DeviceEmail(u.UserID, u.Device))
			}
		}
		if len(uids) > 0 || len(devs) > 0 {
			sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
			a.hy.Kick(ctx, h.CoreID, uids, append(hyDeviceNames(h, uids), devs...)...)
			n += len(uids) + len(devs)
		}
	}
	if n > 0 {
		a.Log.Info("sessions on cores a user may no longer use ended at the apply (other cores kept)", "sessions", n)
	}
}

// KickUsers ends the PPP sessions of the given users (one pass) and reports
// how many were signalled.
func (p *PPPCollector) KickUsers(ctx context.Context, uids map[int64]bool) int {
	n := 0
	for _, s := range p.Live() {
		uid, ok := contract.ParseUserEmail(s.User)
		if !ok || !uids[uid] || s.PID == "" || !p.isPPPD(s.PID) {
			continue
		}
		p.Runner.Run(ctx, "kill", "-TERM", s.PID)
		n++
	}
	return n
}

// isXrayProtocol reports whether a usage entry's protocol is one of xray's.
func isXrayProtocol(p string) bool {
	switch p {
	case contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP, contract.ProtoPPTP, contract.ProtoWireGuard, contract.ProtoHysteria2:
		return false
	}
	return true
}

// escalateProxyCut: with a trusted proxy/CDN, requests through it carry the
// client's address from X-Forwarded-For without a port, so a cut cannot
// close exactly that user's connection. If a user that was cut (held or no
// longer served) still transfers through xray more than one collection
// later, the connections on the WebSocket ports that are not mapped to a
// known client (the proxy's) are closed: the proxy's users reconnect, the cut
// user cannot; directly connected users are not touched.
func (a *Agent) escalateProxyCut(ctx context.Context, st *contract.NodeState, entries []contract.UsageEntry) {
	if a.Cfg.DryRun || st == nil || st.Xray == nil || st.Xray.ProxyHeader == "" {
		return
	}
	now := time.Now()
	bytes := map[int64]int64{}
	for _, e := range entries {
		if isXrayProtocol(e.Protocol) {
			bytes[e.UserID] += e.Up + e.Down
		}
	}
	a.mu.Lock()
	served := servedUsers(a.state)
	if a.cutSeen == nil {
		a.cutSeen = map[int64]time.Time{}
	}
	var late []int64
	for uid, b := range bytes {
		if !a.held[uid] && served[uid] {
			delete(a.cutSeen, uid)
			continue
		}
		first, ok := a.cutSeen[uid]
		if !ok {
			a.cutSeen[uid] = now // the first collection after the cut (bytes before it)
			continue
		}
		if now.Sub(first) > 6*time.Second && b > 64<<10 {
			late = append(late, uid)
		}
	}
	for uid, at := range a.cutSeen {
		if now.Sub(at) > 10*time.Minute {
			delete(a.cutSeen, uid)
		}
	}
	a.mu.Unlock()
	if len(late) == 0 {
		return
	}
	var wsPorts []string
	for _, ib := range st.Xray.Inbounds {
		if ib.Transport == "ws" {
			wsPorts = append(wsPorts, strconv.Itoa(ib.Port))
		}
	}
	if len(wsPorts) == 0 {
		return
	}
	known := a.xconn.snapshotKeys()
	var unknown []string
	for k := range a.xrayEstablished(ctx) {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	a.Log.Warn("cut user still transferring through the trusted proxy: closing the proxy's connections on the WebSocket ports", "users", late, "connections", len(unknown))
	for len(unknown) > 0 {
		n := min(len(unknown), xrayKillBatch)
		args := []string{"-K", "-t", "("}
		for i, k := range unknown[:n] {
			if i > 0 {
				args = append(args, "or")
			}
			j := strings.LastIndexByte(k, '|')
			ip := k[:j]
			if strings.Contains(ip, ":") {
				ip = "[" + ip + "]"
			}
			args = append(args, "(", "dst", ip, "and", "dport", "=", ":"+k[j+1:], ")")
		}
		args = append(args, ")", "and", "(")
		for i, p := range wsPorts {
			if i > 0 {
				args = append(args, "or")
			}
			args = append(args, "sport", "=", ":"+p)
		}
		args = append(args, ")")
		a.Runner.Run(ctx, "ss", args...)
		unknown = unknown[n:]
	}
}
