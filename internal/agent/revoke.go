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
	if ss := prev.StrongSwan; ss != nil && (ss.IKEv2 != nil || ss.XAuth != nil) {
		if out, err := a.Runner.Run(ctx, "swanctl", "--list-sas"); err == nil {
			for _, sa := range ParseListSAs(out) {
				if uid, ok := contract.ParseUserEmail(sa.Identity); ok && gone[uid] {
					a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strconv.Itoa(sa.ID), "--force")
					n++
				}
			}
		}
	}
	if l2tpOf(prev) != nil || prev.PPTP != nil {
		n += a.ppp.KickUsers(ctx, gone)
	}
	if len(prev.Hysteria2) > 0 {
		uids := make([]int64, 0, len(gone))
		for uid := range gone {
			uids = append(uids, uid)
		}
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
		for _, h := range prev.Hysteria2 {
			a.hy.Kick(ctx, h.CoreID, uids)
		}
	}
	if n > 0 {
		a.Log.Info("sessions of users removed from this node ended at the apply", "users", len(gone), "sessions", n)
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
