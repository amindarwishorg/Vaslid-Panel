package agent

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kernel quota (v1.4.0, docs/v1.4.0-plan.md E2; completes plan D3 of v1.3.0).
//
// The byte lease is enforced by the engines' counters: the agent reads them
// (every 500 ms, 100 ms near the ceiling, 25 ms in the last moment) and cuts
// the user when the counter reaches the lease. What passes between the
// crossing and the cut is the overshoot: rate × (read interval + cut), which
// was +8.8…+13.5 MiB at 500 Mbit/s and up to +30 MiB unshaped (rc.8).
//
// The kernel quota adds a bound in the data plane itself. The nftables table
// inet vaslid_quota holds one named quota object per user with a lease on
// this node; every packet of the user is counted against it and dropped once
// it is used up — per packet, independent of the agent's reads, its loop and
// the panel, and also while the agent is down (the table stays).
//
// Mapping packets to users:
//   - Xray: every leased user leaves through its own outbound with the
//     socket mark ShapedMark(uid) (the speed shaper's mark); the output hook
//     counts by that mark and saves it as the connection mark, the input hook
//     counts the replies by the connection mark. The node-side (destination)
//     leg is counted: it carries the same payload the engine counts.
//   - Hysteria2: the client's QUIC flow (client address and port, known from
//     the auth hook) on the core's port, both directions.
//   - WireGuard, IKEv2, XAuth: the client's tunnel address in the forward
//     hook, both directions. L2TP: the session's ppp interface.
//
// Thresholds: a quota object counts monotonically from its creation; the
// agent moves its threshold, never resets it, so bytes the kernel has seen
// but the engine has not counted yet (socket buffers) are never allowed
// twice. threshold = used(kernel) + allowed × r × (1 + kqMargin) + kqSlack,
// where allowed = lease ceiling − engine counter (collected + pending) read
// just before the kernel's used, and r is the user's measured ratio of
// kernel to engine bytes (headers, ACKs, retransmissions the engine does not
// count; real node, REALITY download: 1.0065), at least 1. With the margin
// and the slack the kernel never cuts before the engine's ceiling — the
// lease alone decides when a user is cut — and only bounds the overshoot.
// The threshold is moved again when the lease changes, at every collection
// and watch read once the allowance fell below 3/4 of the last move, so the
// final bound is (r·margin) × (small allowance) + slack instead of rate ×
// latency.
const (
	KQTable = "vaslid_quota"
	kqSlack = 256 << 10
	// kqMargin: on top of the measured kernel/engine ratio of the user
	kqMargin = 0.02
	// ratio before one was measured: Xray (destination leg) and WireGuard;
	// Hysteria2 (QUIC framing, ACKs, Brutal's retransmissions); IPsec and
	// PPP only (KQMap.Kernel: the same packets on both sides)
	kqRatioInit     = 1.05
	kqRatioInitHy   = 1.15
	kqRatioInitKern = 1.0
	kqRatioMax      = 1.5
	// kqRatioMin: a measured ratio below 1 is used down to this. XAuth
	// measured 0.98 (ESP also carries the client's packets to the node,
	// which the forward chain does not see), WireGuard ~0.92 (encrypted
	// bytes): at a floor of 1 the threshold let the engine pass the lease
	// by up to the difference (real node, dev.261: XAuth +2.72 MiB on
	// 100 MiB). A kernel stall before the engine's ceiling is not a cut:
	// the next collection re-arms from the exact engine total.
	kqRatioMin = 0.8
	// kqRatioMinBytes: engine bytes between two moves needed to measure
	kqRatioMinBytes = 4 << 20
	// kqRefresh: thresholds older than this are recomputed (drift between
	// kernel and engine counts never accumulates over a long lease)
	kqRefresh = 30 * time.Second
)

// KQMap says whose packets are whose (from the applied state).
type KQMap struct {
	Users   map[int64]bool   // users with a lease on this node: one quota object each
	Xray    map[int64]bool   // users with a marked xray outbound
	Tunnel  map[string]int64 // client tunnel IPv4 (WireGuard / IKEv2 / XAuth) -> user
	PPP     map[string]int64 // ppp interface (L2TP) -> user
	Hy      map[string]int64 // Hysteria2 client "ip:port" -> user
	HyPorts []int            // Hysteria2 listen ports
	// Kernel: users whose flows here are IKEv2/XAuth/L2TP/PPTP only (an SA
	// or a ppp session, no live xray connection, no Hysteria2 client). The
	// engine counters of those planes count the same inner packets as the
	// kernel (measured 0.993), so before a measurement the ratio is 1 and
	// not kqRatioInit: those planes are not peeked by the lease watch, so a
	// burst inside one collection interval is stopped by the threshold
	// alone (real node, dev.257: IKEv2, 96 MiB lease, +3.77 MiB with 1.05).
	Kernel map[int64]bool
}

// KQName is the quota object of a user.
func KQName(uid int64) string { return "u" + strconv.FormatInt(uid, 10) }

// kqHyUsers: users mapped through a Hysteria2 flow (larger h).
func (m KQMap) hyUsers() map[int64]bool {
	out := map[int64]bool{}
	for _, uid := range m.Hy {
		out[uid] = true
	}
	return out
}

// RenderKQuotaSkeleton declares the table, its maps and chains (idempotent:
// "add" of an existing object of the same kind is a no-op) and replaces the
// chains' rules. Maps and sets are emptied here; the caller adds elements in
// the same transaction.
func RenderKQuotaSkeleton() string {
	var b strings.Builder
	t := "inet " + KQTable
	fmt.Fprintf(&b, "add table %s\n", t)
	for _, s := range []string{
		"map xm { type mark : quota; }",
		"set xs { type mark; }",
		"map t4 { type ipv4_addr : quota; }",
		"map pi { type ifname : quota; }",
		"map h4 { type ipv4_addr . inet_service : quota; }",
		"map h6 { type ipv6_addr . inet_service : quota; }",
		"set hp { type inet_service; }",
	} {
		fmt.Fprintf(&b, "add %s %s\n", strings.SplitN(s, " ", 2)[0], t+" "+strings.SplitN(s, " ", 2)[1])
	}
	for _, c := range []struct{ name, hook string }{{"qout", "output"}, {"qin", "input"}, {"qfwd", "forward"}} {
		// priority mangle: before the filter tables (the agent's iptables
		// chains); a packet dropped later is still counted, never the reverse
		fmt.Fprintf(&b, "add chain %s %s { type filter hook %s priority -150; policy accept; }\n", t, c.name, c.hook)
		fmt.Fprintf(&b, "flush chain %s %s\n", t, c.name)
	}
	for _, s := range []string{"xm", "xs", "t4", "pi", "h4", "h6", "hp"} {
		fmt.Fprintf(&b, "flush %s %s %s\n", map[bool]string{true: "set", false: "map"}[s == "xs" || s == "hp"], t, s)
	}
	rules := []string{
		// Xray: the user's outbound mark, saved for the replies
		"qout meta mark @xs ct mark set meta mark",
		"qout quota name meta mark map @xm drop",
		"qin quota name ct mark map @xm drop",
		// Hysteria2 client flows
		"qout udp sport @hp quota name ip daddr . udp dport map @h4 drop",
		"qout udp sport @hp quota name ip6 daddr . udp dport map @h6 drop",
		"qin udp dport @hp quota name ip saddr . udp sport map @h4 drop",
		"qin udp dport @hp quota name ip6 saddr . udp sport map @h6 drop",
		// tunnels: client address (WireGuard / IKEv2 / XAuth), ppp interface (L2TP)
		"qfwd quota name ip saddr map @t4 drop",
		"qfwd quota name ip daddr map @t4 drop",
		"qfwd quota name iifname map @pi drop",
		"qfwd quota name oifname map @pi drop",
	}
	for _, r := range rules {
		fmt.Fprintf(&b, "add rule %s %s\n", t, r)
	}
	return b.String()
}

// kqElements renders "add element" lines for the mapping m.
func kqElements(m KQMap) string {
	var b strings.Builder
	t := "inet " + KQTable
	for _, uid := range sortedUIDs(boolToInt(m.Xray)) {
		if !m.Users[uid] {
			continue
		}
		mk := fmt.Sprintf("0x%x", ShapedMark(uid))
		fmt.Fprintf(&b, "add element %s xm { %s : \"%s\" }\nadd element %s xs { %s }\n", t, mk, KQName(uid), t, mk)
	}
	for _, ip := range sortedKeys(m.Tunnel) {
		uid := m.Tunnel[ip]
		if p := net.ParseIP(ip); p == nil || p.To4() == nil || !m.Users[uid] {
			continue
		}
		fmt.Fprintf(&b, "add element %s t4 { %s : \"%s\" }\n", t, ip, KQName(uid))
	}
	for _, ifc := range sortedKeys(m.PPP) {
		uid := m.PPP[ifc]
		if !validIface(ifc) || !m.Users[uid] {
			continue
		}
		fmt.Fprintf(&b, "add element %s pi { \"%s\" : \"%s\" }\n", t, ifc, KQName(uid))
	}
	for _, addr := range sortedKeys(m.Hy) {
		uid := m.Hy[addr]
		host, port, err := net.SplitHostPort(addr)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !validPort(port) || !m.Users[uid] {
			continue
		}
		mp := "h4"
		if ip.To4() == nil {
			mp = "h6"
		}
		fmt.Fprintf(&b, "add element %s %s { %s . %s : \"%s\" }\n", t, mp, ip.String(), port, KQName(uid))
	}
	ports := append([]int(nil), m.HyPorts...)
	sort.Ints(ports)
	for _, p := range ports {
		if p > 0 && p < 65536 {
			fmt.Fprintf(&b, "add element %s hp { %d }\n", t, p)
		}
	}
	return b.String()
}

func boolToInt(m map[int64]bool) map[int64]int {
	out := make(map[int64]int, len(m))
	for k, v := range m {
		if v {
			out[k] = 1
		}
	}
	return out
}

// RenderKQuotaSync renders one transaction that moves the table from the
// objects `have` (name -> threshold) to the mapping m: the skeleton (rules,
// emptied maps), objects of users no longer leased deleted, new users'
// objects created with the threshold initial[uid], the map elements of m.
// Existing objects keep their counters.
func RenderKQuotaSync(have map[string]uint64, m KQMap, initial map[int64]uint64) string {
	var b strings.Builder
	t := "inet " + KQTable
	b.WriteString(RenderKQuotaSkeleton())
	for _, name := range sortedKeys(have) {
		uid, err := strconv.ParseInt(strings.TrimPrefix(name, "u"), 10, 64)
		if err != nil || !strings.HasPrefix(name, "u") || !m.Users[uid] {
			fmt.Fprintf(&b, "delete quota %s %s\n", t, name)
		}
	}
	for _, uid := range sortedUIDs(boolToInt(m.Users)) {
		if _, ok := have[KQName(uid)]; ok {
			continue
		}
		fmt.Fprintf(&b, "add quota %s %s { over %d bytes }\n", t, KQName(uid), max(initial[uid], 1))
	}
	b.WriteString(kqElements(m))
	return b.String()
}

// kqKernel reads and moves quota thresholds (netlink on Linux).
type kqKernel interface {
	// Quotas returns every quota object of the table: name -> (threshold, used).
	Quotas() (map[string][2]uint64, error)
	// SetOver moves the thresholds of existing objects (counters kept).
	SetOver(over map[string]uint64) error
}

type kqArm struct {
	over    uint64
	allowed int64
	at      time.Time
	used    uint64  // kernel counter at the ratio baseline
	engine  int64   // engine total (journal + pending) at the baseline (-1: none)
	ratio   float64 // measured kernel/engine ratio (0: none yet)
	// the threshold's anchor: the kernel counter that goes with the engine
	// total atEngine (the allowance is measured from that total)
	atUsed   uint64
	atEngine int64
}

// KQuota keeps the kernel quota table in step with the leases.
type KQuota struct {
	Runner Runner
	TmpDir string
	K      kqKernel // nil: the table is not used (no netlink / not Linux)
	// Debug: log every threshold decision (VASLID_KQ_DEBUG=1, real tests)
	Debug func(msg string, args ...any)

	mu      sync.Mutex
	loaded  bool              // existing objects read (agent start)
	have    map[string]uint64 // objects in the kernel -> threshold
	start   map[string]bool   // objects found at agent start (kept counters)
	mapping string            // rendered elements last applied
	armed   map[int64]kqArm   // last threshold per user
	hy      map[int64]bool    // users mapped through Hysteria2
	kern    map[int64]bool    // users on kernel-forwarded planes only (KQMap.Kernel)
	err     string
	now     func() time.Time
}

func (k *KQuota) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

// Err is the last error (empty when the table is in step).
func (k *KQuota) Err() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.err
}

// Active reports whether the kernel quota is in use.
func (k *KQuota) Active() bool { return k != nil && k.K != nil }

// Sync applies the mapping m. New users' objects start with the threshold
// initial[uid] (their allowance with header and slack margin).
func (k *KQuota) Sync(ctx context.Context, m KQMap, initial map[int64]uint64) error {
	if !k.Active() {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.loaded {
		q, err := k.K.Quotas()
		if err != nil {
			q = map[string][2]uint64{} // no table yet
		}
		k.have, k.start, k.armed = map[string]uint64{}, map[string]bool{}, map[int64]kqArm{}
		for name, v := range q {
			k.have[name] = v[0]
			k.start[name] = true
		}
		k.loaded = true
	}
	elems := kqElements(m)
	newUsers := false
	for uid := range m.Users {
		if _, ok := k.have[KQName(uid)]; !ok {
			newUsers = true
			break
		}
	}
	gone := false
	for name := range k.have {
		uid, _ := strconv.ParseInt(strings.TrimPrefix(name, "u"), 10, 64)
		if !m.Users[uid] {
			gone = true
			break
		}
	}
	k.hy = m.hyUsers()
	k.kern = m.Kernel
	if !newUsers && !gone && elems == k.mapping && k.err == "" {
		return nil
	}
	script := RenderKQuotaSync(k.have, m, initial)
	f := filepath.Join(k.TmpDir, "kquota.nft")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		k.err = err.Error()
		return err
	}
	if out, err := k.Runner.Run(ctx, "nft", "-f", f); err != nil {
		k.err = strings.TrimSpace(string(out) + " " + err.Error())
		k.loaded = false // read the kernel again next time
		return fmt.Errorf("kernel quota: %s", k.err)
	}
	for name := range k.have {
		uid, _ := strconv.ParseInt(strings.TrimPrefix(name, "u"), 10, 64)
		if !m.Users[uid] {
			delete(k.have, name)
			delete(k.start, name)
			delete(k.armed, uid)
		}
	}
	for uid := range m.Users {
		if _, ok := k.have[KQName(uid)]; !ok {
			k.have[KQName(uid)] = max(initial[uid], 1)
			// no ratio baseline yet (engine −1): the journal's total is not
			// 0 when the kernel's counter starts
			k.armed[uid] = kqArm{over: max(initial[uid], 1), allowed: kqAllowedOf(initial[uid]), at: k.clock(), engine: -1}
		}
	}
	k.mapping, k.err = elems, ""
	return nil
}

// kqAllowedOf inverts kqThreshold for a fresh object (used 0).
func kqAllowedOf(over uint64) int64 {
	if over <= kqSlack {
		return 0
	}
	return int64(float64(over-kqSlack) / (kqRatioInit * (1 + kqMargin)))
}

// KQInitial is the threshold of a new object for an allowance; init is the
// ratio before a measurement (kqInitRatio).
func KQInitial(allowed int64, init float64) uint64 {
	return kqThreshold(0, allowed, kqRatioOf(0, init))
}

// kqInitRatio is a user's ratio before a measurement: Hysteria2 first (its
// overhead is the largest), then kernel-forwarded planes only.
func kqInitRatio(hy, kern bool) float64 {
	switch {
	case hy:
		return kqRatioInitHy
	case kern:
		return kqRatioInitKern
	}
	return kqRatioInit
}

// initRatios are the users' current initial ratios (hy/kern classes).
func (k *KQuota) initRatios() map[int64]float64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make(map[int64]float64, len(k.hy)+len(k.kern))
	for uid := range k.hy {
		out[uid] = kqInitRatio(true, false)
	}
	for uid := range k.kern {
		out[uid] = kqInitRatio(k.hy[uid], true)
	}
	return out
}

func kqRatioOf(measured, init float64) float64 {
	if measured > 0 {
		return min(max(measured, kqRatioMin), kqRatioMax)
	}
	return init
}

func kqThreshold(used uint64, allowed int64, ratio float64) uint64 {
	if allowed < 0 {
		allowed = 0
	}
	add := float64(allowed)*ratio*(1+kqMargin) + kqSlack
	if add > math.MaxInt64/2 {
		add = math.MaxInt64 / 2
	}
	return used + uint64(add)
}

// KQAllow is one user's allowance with its engine total (journal + pending).
type KQAllow struct {
	Allowed int64
	Engine  int64
	// Inexact: Engine misses uncollected bytes (a move right after a lease
	// change): the threshold moves (generously) but the ratio baseline is
	// kept, or the next ratio would come out too low (an early cut)
	Inexact bool
}

// Arm moves thresholds for the given allowances (lease ceiling − engine
// counter, read just before). force: users whose lease changed (moved even
// when the allowance did not change much). A user's threshold is moved when
// it was never armed, the lease changed, its allowance fell below 3/4 of the
// last move (the end of the lease is near: a smaller bound) or grew by a
// quarter, or kqRefresh passed. Objects found at agent start keep the lower
// of their old and the new threshold the first time (bytes passed while the
// agent was down count).
func (k *KQuota) Arm(allow map[int64]KQAllow, force map[int64]bool) error {
	if !k.Active() || len(allow) == 0 {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.loaded {
		return nil // Sync creates the objects first
	}
	now := k.clock()
	due := map[int64]bool{}
	for uid, al := range allow {
		a := al.Allowed
		if _, ok := k.have[KQName(uid)]; !ok {
			if k.Debug != nil {
				k.Debug("kquota no object", "user", uid)
			}
			continue
		}
		prev, armed := k.armed[uid]
		switch {
		case !armed, force[uid], k.start[KQName(uid)]:
			due[uid] = true
		case prev.engine < 0 && !al.Inexact:
			due[uid] = true // the ratio baseline of a new object
		case a <= 0 && prev.allowed <= 0:
			// spent and already at the slack: nothing to move (held)
		case a < prev.allowed-prev.allowed/4, a > prev.allowed+prev.allowed/4+kqSlack:
			due[uid] = true
		case now.Sub(prev.at) >= kqRefresh:
			due[uid] = true
		}
	}
	if len(due) == 0 {
		return nil
	}
	q, err := k.K.Quotas()
	if err != nil {
		k.err = err.Error()
		return err
	}
	set := map[string]uint64{}
	for uid := range due {
		name := KQName(uid)
		cur, ok := q[name]
		if !ok {
			continue
		}
		al := allow[uid]
		prev, armed := k.armed[uid]
		ratio := prev.ratio
		// the ratio is measured from the first exact move on (cumulative):
		// over short windows the bytes in socket buffers (counted by the
		// kernel, not yet by the engine) make it swing ±25 % (real node)
		// The allowance is ceiling − engine total. When that total did not
		// move since the last move — a plane the lease watch does not read
		// (IKEv2/XAuth/L2TP/PPTP) between two collections, or no traffic —
		// what the kernel counted since is not in it yet: the threshold
		// stays anchored at the kernel counter of that total. Anchored at
		// the counter now, a move in the middle of a burst (re-arm, lease
		// change, 30 s refresh) handed the burst's bytes out again (real
		// node, dev.259: IKEv2, +38.6 MiB). The ratio is measured from the
		// same pair: the kernel counter now over a stale engine total came
		// out 1.40 (dev.260, +40.1 MiB).
		anchor := cur[1]
		if armed && al.Engine == prev.atEngine && cur[1] >= prev.atUsed {
			anchor = prev.atUsed
		}
		baseUsed, baseEngine := anchor, al.Engine
		switch {
		case !armed || cur[1] < prev.used || al.Engine < prev.engine:
			// first move, or the object / journal started over: new baseline
			ratio = 0
			if al.Inexact {
				baseEngine = -1 // no baseline yet
			}
		case prev.engine < 0:
			// no exact baseline yet: take this one if exact
			if al.Inexact {
				baseUsed, baseEngine = prev.used, prev.engine
			}
		default:
			baseUsed, baseEngine = prev.used, prev.engine
			if !al.Inexact && al.Engine-prev.engine >= kqRatioMinBytes {
				ratio = float64(anchor-prev.used) / float64(al.Engine-prev.engine)
			}
		}
		over := kqThreshold(anchor, al.Allowed, kqRatioOf(ratio, kqInitRatio(k.hy[uid], k.kern[uid])))
		if al.Allowed <= 0 {
			// spent: never move up (the kernel stops counting at the
			// threshold, so used+slack on every move let 256 KiB through
			// each time — real node, dev.191)
			over = min(over, cur[0])
		}
		if k.start[name] {
			// first threshold after an agent start: what passed while the
			// agent was down is in the kernel's counter, not in the engine's
			over = min(over, cur[0])
			delete(k.start, name)
		}
		if k.Debug != nil {
			k.Debug("kquota move", "user", uid, "used", cur[1], "allowed", al.Allowed, "engine", al.Engine, "ratio", ratio, "old", cur[0], "new", over)
		}
		if over != cur[0] {
			set[name] = over
		}
		k.armed[uid] = kqArm{over: over, allowed: al.Allowed, at: now, used: baseUsed, engine: baseEngine, ratio: ratio, atUsed: anchor, atEngine: al.Engine}
		k.have[name] = over
	}
	if len(set) == 0 {
		return nil
	}
	if err := k.K.SetOver(set); err != nil {
		k.err = err.Error()
		return err
	}
	return nil
}

// Covered returns the users with a kernel quota object (every plane of the
// user goes through it: Xray marks, tunnel addresses, PPP links, Hysteria2
// flows), nil when the kernel quota is off.
func (k *KQuota) Covered() map[int64]bool {
	if !k.Active() {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != "" {
		return nil // the table may not match the mapping
	}
	out := make(map[int64]bool, len(k.have))
	for name := range k.have {
		if uid, err := strconv.ParseInt(strings.TrimPrefix(name, "u"), 10, 64); err == nil {
			out[uid] = true
		}
	}
	return out
}

// Tripped returns the users whose kernel quota is used up right now.
func (k *KQuota) Tripped() map[int64]bool {
	if !k.Active() {
		return nil
	}
	q, err := k.K.Quotas()
	if err != nil {
		return nil
	}
	out := map[int64]bool{}
	for name, v := range q {
		if uid, err := strconv.ParseInt(strings.TrimPrefix(name, "u"), 10, 64); err == nil && v[1] >= v[0] {
			out[uid] = true
		}
	}
	return out
}
