package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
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
		fmt.Fprintf(&b, "\n[Peer]\n# %s\nPublicKey = %s\nAllowedIPs = %s\n", contract.DeviceEmail(p.UserID, p.Device), p.PublicKey, p.AllowedIP)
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

// WGActiveWindow: a peer with a handshake newer than this is online when
// its traffic history is not known yet (right after an agent start).
const WGActiveWindow = 180 * time.Second

// WGTrafficWindow: a peer is online while it sent anything within this
// window. Client configs carry PersistentKeepalive = 25, so a connected client
// — idle or not — sends at least every 25 s. Real test (rc.3): with only the
// handshake rule a stopped WireGuard client still counted as a device for up
// to 3 minutes, so a user with a device limit of 1 who switched to IKEv2 was
// rejected as a second device.
const WGTrafficWindow = 40 * time.Second

// WGCollector turns cumulative peer counters into deltas.
type WGCollector struct {
	Runner Runner
	// mu guards Base, lastRx and carry: Capture runs from applies and holds,
	// outside the collection lock
	mu sync.Mutex
	// base holds last seen counters per iface/pubkey, persisted in the journal.
	Base map[string][2]int64
	// lastRx: when each peer's received bytes last grew (in memory).
	lastRx map[string]time.Time
	// carry: bytes read by Capture per interface and user, not yet handed
	// to the journal by Collect
	carry map[string]map[int64][2]int64
	// owner: user of each iface/pubkey seen by Collect (a peer of a user
	// removed from the state is still on the interface until the apply)
	owner map[string]int64
}

// Capture charges the bytes of an interface's peers since the last
// collection into the carry, right before peers leave it (lease hold, kick,
// apply): a removed peer's counters are gone, and a re-added peer starts at
// zero. keep: the public keys that stay on the interface; every other peer
// is leaving (its baseline is dropped, so it is counted from zero when it
// comes back). peers: the spec's peers (user of each key; keys seen by an
// earlier read are known as well). Real node (dev.192): every hold removed
// the peer with up to 5 s of traffic uncollected — 1 GiB downloaded,
// 44 MiB charged.
func (w *WGCollector) Capture(ctx context.Context, iface string, peers []contract.WGPeer, keep map[string]bool) {
	out, err := w.Runner.Run(ctx, "wg", "show", iface, "dump")
	if err != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.Base == nil {
		w.Base = map[string][2]int64{}
	}
	if _, known := w.Base[iface+"/@"]; !known {
		return // no history: nothing can be charged yet
	}
	byKey := map[string]int64{}
	for _, p := range peers {
		byKey[p.PublicKey] = p.UserID
	}
	for _, p := range ParseWGDump(out) {
		k := iface + "/" + p.PublicKey
		uid, ok := byKey[p.PublicKey]
		if !ok {
			if uid, ok = w.owner[k]; !ok {
				continue
			}
		}
		prev, seen := w.Base[k]
		if !seen || p.RX < prev[0] || p.TX < prev[1] {
			prev = [2]int64{0, 0}
		}
		if d := [2]int64{p.RX - prev[0], p.TX - prev[1]}; d[0] > 0 || d[1] > 0 {
			if w.carry == nil {
				w.carry = map[string]map[int64][2]int64{}
			}
			if w.carry[iface] == nil {
				w.carry[iface] = map[int64][2]int64{}
			}
			c := w.carry[iface][uid]
			w.carry[iface][uid] = [2]int64{c[0] + d[0], c[1] + d[1]}
		}
		if keep[p.PublicKey] {
			w.Base[k] = [2]int64{p.RX, p.TX}
		} else {
			delete(w.Base, k) // back on the interface: counted from zero
		}
	}
}

// BaseCopy returns the baselines (persisted in the journal).
func (w *WGCollector) BaseCopy() map[string][2]int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string][2]int64, len(w.Base))
	for k, v := range w.Base {
		out[k] = v
	}
	return out
}

// Collect returns deltas per user and current sessions for one interface.
func (w *WGCollector) Collect(ctx context.Context, s contract.WireGuardSpec, now time.Time) (map[int64][2]int64, []contract.Session, error) {
	out, err := w.Runner.Run(ctx, "wg", "show", WGIface(s.CoreID), "dump")
	if err != nil {
		return nil, nil, err
	}
	byKey := map[string]int64{}
	devOf := map[string]int64{}
	for _, p := range s.Peers {
		byKey[p.PublicKey] = p.UserID
		devOf[p.PublicKey] = p.Device
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.Base == nil {
		w.Base = map[string][2]int64{}
	}
	deltas := map[int64][2]int64{}
	for uid, c := range w.carry[WGIface(s.CoreID)] {
		deltas[uid] = c
	}
	delete(w.carry, WGIface(s.CoreID))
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
		if w.owner == nil {
			w.owner = map[string]int64{}
		}
		w.owner[k] = uid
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
		if w.lastRx == nil {
			w.lastRx = map[string]time.Time{}
		}
		if up > 0 {
			w.lastRx[k] = now
		}
		if up > 0 || down > 0 {
			d := deltas[uid]
			deltas[uid] = [2]int64{d[0] + up, d[1] + down}
		}
		active := p.Handshake > 0 && now.Unix()-p.Handshake < int64(WGActiveWindow.Seconds())
		if t, ok := w.lastRx[k]; ok && active {
			active = now.Sub(t) < WGTrafficWindow
		}
		if active {
			ip, _, _ := strings.Cut(p.Endpoint, ":")
			if strings.HasPrefix(p.Endpoint, "[") {
				ip = strings.Trim(strings.SplitN(p.Endpoint, "]", 2)[0], "[")
			}
			dk := "wg:" + p.PublicKey[:12]
			if d := devOf[p.PublicKey]; d > 0 {
				dk = contract.DeviceKeyOf(d) // an app device's own key (W-16)
			}
			sessions = append(sessions, contract.Session{UserID: uid, Protocol: contract.ProtoWireGuard, DeviceKey: dk, RemoteIP: ip, StartedAt: p.Handshake})
		}
	}
	// Forget peers that left the interface: if they come back their counters
	// restart at zero and must be counted from zero.
	for k := range w.Base {
		if strings.HasPrefix(k, iface+"/") && !present[k] {
			delete(w.Base, k)
			delete(w.lastRx, k)
		}
	}
	for k := range w.owner {
		if strings.HasPrefix(k, iface+"/") && !present[k] {
			delete(w.owner, k)
		}
	}
	w.Base[marker] = [2]int64{0, 0}
	return deltas, sessions, nil
}
