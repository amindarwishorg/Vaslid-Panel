package agent

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Device leases: local admission for device limits.
//
// The panel sends, per user with a device limit, the limit and the devices
// active on the other nodes (contract.DeviceLease). A new device is admitted
// on this node only while the union of this node's devices, the other nodes'
// devices and the new one stays within the limit — at login for Hysteria2,
// at ip-up for L2TP/PPTP, on the up event for IKEv2/XAuth, and within
// deviceCheckEvery for Xray (no login hook: its online IP list is read
// in-process and the extra device kicked). Before, the panel found extra
// devices only after a node collection and its own poll (~4–5 s).
//
// Two new devices on two nodes at the same moment can both be admitted (each
// node sees the other's only after the panel's next push). Since v1.6.0 a
// node that admits a new device wakes the panel's long-poll (GET /v1/wait):
// the panel collects it and pushes the leases at once, so the window is one
// collection (~0.1–0.5 s) instead of the 5 s poll; the panel's own
// enforcement (DevicePlan) still rejects the newer one if both got in.
// Without the panel the limit stays; the other nodes' devices are trusted for
// deviceOthersTTL, then only this node's devices count.

const (
	deviceOthersTTL   = 2 * time.Minute
	deviceAdmitMemory = 20 * time.Second       // a just-admitted device counts before the next collection sees it
	deviceCheckEvery  = 250 * time.Millisecond // v1.6.0: was 500 ms
)

// setDeviceLeases stores the leases of a policy update. It reports whether
// device-limit blocks were lifted (the data planes must be applied again).
func (a *Agent) setDeviceLeases(p contract.Policy) bool {
	if !p.DevicesSet {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.devLeases
	a.devLeases = p.Devices
	a.devAt = time.Now()
	return a.liftDeviceKicksLocked(old, p.Devices)
}

// liftDeviceKicksLocked ends the device-limit blocks (10 min) of users whose
// limit was removed or raised: the admin's change takes effect at once.
// Real finding (v1.2.0): with the limit removed, the refused device still
// got no traffic for the rest of the 10 minutes. The panel's device leases
// list every user with a limit, so a user missing from them has none.
// a.mu must be held.
func (a *Agent) liftDeviceKicksLocked(old, cur map[int64]contract.DeviceLease) bool {
	loosened := func(uid int64) bool {
		n, ok := cur[uid]
		if !ok || n.Limit <= 0 {
			return true
		}
		o, had := old[uid]
		return had && o.Limit > 0 && n.Limit > o.Limit
	}
	lifted := false
	for uid := range a.kickedUsers {
		if loosened(uid) {
			delete(a.kickedUsers, uid)
			lifted = true
		}
	}
	for _, m := range []map[string]kick{a.kickedXray, a.kickedHy} {
		for key := range m {
			id, _, _ := strings.Cut(key, "|")
			uid, err := strconv.ParseInt(id, 10, 64)
			if err == nil && loosened(uid) {
				delete(m, key)
				lifted = true
			}
		}
	}
	return lifted
}

// deviceAdmitLocked decides whether identity may be a device of uid now and
// records it when admitted. a.mu must be held.
func (a *Agent) deviceAdmitLocked(uid int64, identity string) bool {
	l, ok := a.devLeases[uid]
	if !ok || l.Limit <= 0 {
		return true
	}
	now := time.Now()
	// PPP sessions are identified by interface; only live ones count, so a
	// user's own reconnect (new pppN while the old one is still in the last
	// collection) is not taken for a second device
	livePPP := map[string]bool{}
	for _, s := range a.ppp.Live() {
		livePPP["ppp:"+s.Iface] = true
	}
	isPPP := func(id string) (string, bool) {
		for _, p := range []string{contract.ProtoL2TP + "|", contract.ProtoPPTP + "|"} {
			if strings.HasPrefix(id, p) {
				return strings.TrimPrefix(id, p), true
			}
		}
		return "", false
	}
	set := map[string]bool{}
	add := func(id string) {
		if key, ok := isPPP(id); ok && !livePPP[key] {
			return
		}
		set[id] = true
	}
	for _, s := range a.lastSess {
		if s.UserID == uid {
			add(contract.DeviceIdentity(s.Protocol, s.DeviceKey, s.RemoteIP))
		}
	}
	for id, at := range a.devAdmitted[uid] {
		if now.Sub(at) < deviceAdmitMemory {
			add(id)
		} else {
			delete(a.devAdmitted[uid], id) // bounded: IKE ids are new per connection
		}
	}
	if now.Sub(a.devAt) < deviceOthersTTL {
		for _, id := range l.Others {
			set[id] = true
		}
	}
	if !set[identity] && len(set) >= l.Limit {
		return false
	}
	if a.devAdmitted == nil {
		a.devAdmitted = map[int64]map[string]time.Time{}
	}
	if a.devAdmitted[uid] == nil {
		a.devAdmitted[uid] = map[string]time.Time{}
	}
	a.devAdmitted[uid][identity] = now
	if !set[identity] {
		// a new device of a limited user: the other nodes must count it
		// now, not after the panel's next poll (two new devices on two
		// nodes within one poll cycle could both get in)
		a.want.wake()
	}
	return true
}

func (a *Agent) deviceAdmit(uid int64, identity string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.deviceAdmitLocked(uid, identity)
}

// xrayDeviceCheck reads xray's online IPs of users with a device lease
// (in-process) and kicks the devices beyond the limit.
func (a *Agent) xrayDeviceCheck(ctx context.Context) {
	a.mu.Lock()
	var uids []int64
	for uid, l := range a.devLeases {
		if l.Limit > 0 {
			uids = append(uids, uid)
		}
	}
	st := a.state
	a.mu.Unlock()
	if len(uids) == 0 || st == nil || st.Xray == nil || len(st.Xray.Inbounds) == 0 {
		return
	}
	online, err := xrayOnlineUsers(ctx, XrayAPIPort)
	if err != nil {
		return
	}
	limited := map[int64]bool{}
	for _, uid := range uids {
		limited[uid] = true
	}
	type dev struct {
		uid   int64
		email string
		ip    string
		did   int64
		seen  int64
	}
	var devs []dev
	for _, email := range online {
		uid, _, did, ok := contract.ParseCred(email)
		if !ok || !limited[uid] {
			continue
		}
		ips, err := xrayOnlineIPs(ctx, XrayAPIPort, email)
		if err != nil {
			continue
		}
		for ip, at := range ips {
			devs = append(devs, dev{uid, email, NormalizeIP(ip), did, at})
		}
	}
	// oldest first, so a device that was already there keeps its place
	sort.Slice(devs, func(i, j int) bool { return devs[i].seen < devs[j].seen })
	for _, d := range devs {
		// an app device credential is one device wherever it connects from
		// (W-16); other clients are counted by source address
		key := "ip:" + d.ip
		if d.did > 0 {
			key = contract.DeviceKeyOf(d.did)
		}
		if !a.deviceAdmit(d.uid, key) {
			a.Log.Info("device limit: rejecting xray device", "user", d.uid, "device", key)
			_, proto, _ := contract.ParseXrayEmail(d.email)
			a.Kick(ctx, contract.KickRequest{UserID: d.uid, Protocol: proto, DeviceKey: key})
		}
	}
}
