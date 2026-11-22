package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// WGIface returns the interface name of a wireguard core.
func WGIface(coreID int64) string { return "vsl" + strconv.FormatInt(coreID, 10) }

// RenderWireGuard renders a wg-quick configuration. NAT/forwarding is managed
// by the firewall module, not by PostUp hooks, so rules are idempotent.
func RenderWireGuard(s contract.WireGuardSpec, blocked map[string]bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by vaslid-agent. Do not edit.\n[Interface]\nAddress = %s\nListenPort = %d\nPrivateKey = %s\nMTU = %d\nSaveConfig = false\n", s.Address, s.Port, s.PrivateKey, s.MTU)
	for _, p := range s.Peers {
		if blocked[p.PublicKey] {
			continue
		}
		fmt.Fprintf(&b, "\n[Peer]\n# %s\nPublicKey = %s\nAllowedIPs = %s\n", contract.UserEmail(p.UserID), p.PublicKey, p.AllowedIP)
	}
	return b.String()
}

// WGPeerStat is one peer row of `wg show <if> dump`.
type WGPeerStat struct {
	PublicKey string
	Endpoint  string
	Handshake int64
	RX, TX    int64
}

// ParseWGDump parses `wg show <iface> dump` (first line is the interface).
func ParseWGDump(out []byte) []WGPeerStat {
	var res []WGPeerStat
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i, l := range lines {
		if i == 0 {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) < 7 {
			continue
		}
		hs, _ := strconv.ParseInt(f[4], 10, 64)
		rx, _ := strconv.ParseInt(f[5], 10, 64)
		tx, _ := strconv.ParseInt(f[6], 10, 64)
		ep := f[2]
		if ep == "(none)" {
			ep = ""
		}
		res = append(res, WGPeerStat{PublicKey: f[0], Endpoint: ep, Handshake: hs, RX: rx, TX: tx})
	}
	return res
}

// WGActiveWindow: a peer with a handshake newer than this is online.
const WGActiveWindow = 180 * time.Second

// WGCollector turns cumulative peer counters into deltas.
type WGCollector struct {
	Runner Runner
	// base holds last seen counters per iface/pubkey, persisted in the journal.
	Base map[string][2]int64
}

// Collect returns deltas per user and current sessions for one interface.
func (w *WGCollector) Collect(ctx context.Context, s contract.WireGuardSpec, now time.Time) (map[int64][2]int64, []contract.Session, error) {
	out, err := w.Runner.Run(ctx, "wg", "show", WGIface(s.CoreID), "dump")
	if err != nil {
		return nil, nil, err
	}
	byKey := map[string]int64{}
	for _, p := range s.Peers {
		byKey[p.PublicKey] = p.UserID
	}
	deltas := map[int64][2]int64{}
	var sessions []contract.Session
	iface := WGIface(s.CoreID)
	// The interface marker says "this journal has observed the interface
	// before". With it, a peer without a baseline is a peer that appeared
	// after the last sample (new user, or re-added after a kick) and its
	// counters started at zero, so they are counted in full. Without it (a
	// fresh or pre-0.1 journal) the current counters are the baseline, so an
	// agent that lost its journal never double counts old traffic.
	marker := iface + "/@"
	_, known := w.Base[marker]
	present := map[string]bool{marker: true}
	for _, p := range ParseWGDump(out) {
		uid, ok := byKey[p.PublicKey]
		if !ok {
			continue
		}
		k := iface + "/" + p.PublicKey
		present[k] = true
		prev, seen := w.Base[k]
		w.Base[k] = [2]int64{p.RX, p.TX}
		switch {
		case !seen && known:
			prev = [2]int64{0, 0} // new peer on a known interface
		case !seen:
			prev = [2]int64{p.RX, p.TX} // unknown history: baseline only
		case p.RX < prev[0] || p.TX < prev[1]:
			prev = [2]int64{0, 0} // interface or peer recreated: counters restarted
		}
		// rx on the server = upload by the client
		up, down := p.RX-prev[0], p.TX-prev[1]
		if up > 0 || down > 0 {
			d := deltas[uid]
			deltas[uid] = [2]int64{d[0] + up, d[1] + down}
		}
		if p.Handshake > 0 && now.Unix()-p.Handshake < int64(WGActiveWindow.Seconds()) {
			ip, _, _ := strings.Cut(p.Endpoint, ":")
			if strings.HasPrefix(p.Endpoint, "[") {
				ip = strings.Trim(strings.SplitN(p.Endpoint, "]", 2)[0], "[")
			}
			sessions = append(sessions, contract.Session{UserID: uid, Protocol: contract.ProtoWireGuard, DeviceKey: "wg:" + p.PublicKey[:12], RemoteIP: ip, StartedAt: p.Handshake})
		}
	}
	// Forget peers that left the interface: if they come back their counters
	// restart at zero and must be counted from zero.
	for k := range w.Base {
		if strings.HasPrefix(k, iface+"/") && !present[k] {
			delete(w.Base, k)
		}
	}
	w.Base[marker] = [2]int64{0, 0}
	return deltas, sessions, nil
}
