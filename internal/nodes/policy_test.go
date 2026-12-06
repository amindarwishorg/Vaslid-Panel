package nodes

import (
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

const mb = int64(1 << 20)

func twoNodes() []polNode {
	return []polNode{{ID: 1, Ratio: 1, Epoch: "e1", Online: true}, {ID: 2, Ratio: 1, Epoch: "e2", Online: true}}
}

func rowsOf(rs ...store.PolicyRow) map[polKey]*store.PolicyRow {
	m := map[polKey]*store.PolicyRow{}
	for i := range rs {
		r := rs[i]
		m[polKey{r.NodeID, r.UserID}] = &r
	}
	return m
}

func outstanding(plan policyPlan, rows map[polKey]*store.PolicyRow, uid int64, nodes []polNode) int64 {
	var sum int64
	for _, n := range nodes {
		r := rows[polKey{n.ID, uid}]
		cum, lim := int64(0), int64(-1)
		if r != nil {
			cum, lim = r.Cum, r.ByteLimit
		}
		if p := plan[n.ID]; p != nil {
			if v, ok := p.ByteLimits[uid]; ok {
				lim = v
			}
		}
		if lim >= 0 {
			sum += lim - cum
		}
	}
	return sum
}

// The leases handed to all nodes together never exceed the user's
// remaining quota, and the busy node gets most of it.
func TestLeasesNeverExceedRemaining(t *testing.T) {
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 1000 * mb, UsedBytes: 900 * mb, Allowed: true}
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 500 * mb, Rate: 10 * mb, ByteLimit: -1}, store.PolicyRow{NodeID: 2, UserID: 7, Cum: 400 * mb, ByteLimit: -1})
	plan := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	a, b := plan[1].ByteLimits[7]-500*mb, int64(0)
	if plan[2] != nil {
		if v, ok := plan[2].ByteLimits[7]; ok {
			b = v - 400*mb
		}
	}
	// 100 MiB left is below leaseEndGame: the idle node holds only a
	// connection seed
	if a+b > 100*mb || a < 90*mb || b < 0 {
		t.Fatalf("leases busy=%d idle=%d of 100 MiB", a/mb, b/mb)
	}
	if got := outstanding(plan, rows, 7, nodes); got > 100*mb {
		t.Fatalf("outstanding %d > remaining", got)
	}
}

// A node's new lease is capped by what the other nodes still hold
// (confirmed), so a failed push to one node cannot double the quota.
func TestLeaseCappedByOthersConfirmed(t *testing.T) {
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 100 * mb, UsedBytes: 0, Allowed: true}
	// node 2 still holds 80 MiB from an earlier cycle; node 1 is the busy one now
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 0, Rate: 50 * mb, ByteLimit: 5 * mb, Held: true}, store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, ByteLimit: 80 * mb})
	lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
	if v, ok := lower[2].ByteLimits[7]; !ok || v >= 80*mb {
		t.Fatalf("idle node's lease must shrink in the lowering pass: %v", lower[2])
	}
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true) // node 2's decrease not confirmed yet
	if v := raise[1].ByteLimits[7]; v > 20*mb {
		t.Fatalf("raise ignored node 2's confirmed lease: %d MiB", v/mb)
	}
	rows[polKey{2, 7}].ByteLimit = lower[2].ByteLimits[7] // decrease confirmed
	raise = computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if v := raise[1].ByteLimits[7]; v < 80*mb {
		t.Fatalf("after the decrease the held busy node must get the quota: %d MiB", v/mb)
	}
}

// Disabled/limited users and users over quota get no more bytes; a user
// whose data limit was removed loses the lease; ratio 0 nodes have none.
func TestLeaseEdgeCases(t *testing.T) {
	nodes := []polNode{{ID: 1, Ratio: 1, Epoch: "e", Online: true}, {ID: 2, Ratio: 0, Epoch: "e", Online: true}}
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 30, ByteLimit: 100}, store.PolicyRow{NodeID: 2, UserID: 7, ByteLimit: 50}, store.PolicyRow{NodeID: 1, UserID: 8, ByteLimit: 70})
	users := []store.QuotaUser{{ID: 7, DataLimit: 100, UsedBytes: 20, Allowed: false}}
	plan := computePolicy(nodes, users, rows, nil, false)
	if plan[1].ByteLimits[7] != 30 {
		t.Fatalf("not allowed: ceiling must drop to the counter: %v", plan[1].ByteLimits)
	}
	if len(plan[2].Remove) != 1 || plan[2].Remove[0] != 7 {
		t.Fatalf("ratio 0 node keeps a lease: %+v", plan[2])
	}
	found := false
	for _, u := range plan[1].Remove {
		found = found || u == 8
	}
	if !found {
		t.Fatalf("user 8 has no data limit any more: lease must be removed: %+v", plan[1])
	}
}

// Shared speed by demand: alone on a node the user gets the whole cap; on
// two saturated nodes the cap is split; an idle node keeps only the floor;
// raises never push the confirmed total over the cap.
func TestSharedSpeedByDemand(t *testing.T) {
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, SpeedLimit: 20, Allowed: true, SharedSpeed: true}
	mbit := func(m float64) int64 { return int64(m * 1e6 / 8) }
	// node 1 saturated at its floor-less start, node 2 idle
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Rate: mbit(19), Speed: 20}, store.PolicyRow{NodeID: 2, UserID: 7, Speed: 1})
	plan := computePolicy(nodes, []store.QuotaUser{u}, rows, map[int64]map[int64]bool{7: {1: true}}, true)
	if plan[1] != nil && plan[1].SpeedMbps[7] != 0 {
		t.Fatalf("alone on node 1 the user keeps the cap: %v", plan[1].SpeedMbps)
	}
	// now both nodes saturated
	rows = rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Rate: mbit(19), Speed: 19}, store.PolicyRow{NodeID: 2, UserID: 7, Rate: mbit(1), Speed: 1})
	lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
	if speedIn(lower, 1, 7) != 10 {
		t.Fatalf("node 1 must come down to half: %v", lower[1])
	}
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if v := speedIn(raise, 2, 7); v > 1 {
		t.Fatalf("raise before the decrease is confirmed would exceed the cap: %d", v)
	}
	rows[polKey{1, 7}].Speed = 10
	raise = computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if v := speedIn(raise, 2, 7); v != 10 {
		t.Fatalf("node 2 must get the other half: %d", v)
	}
	if w := waterfill(20, map[int64]int{1: 20, 2: 1}, []int64{1, 2}); w[1]+w[2] > 20 || w[2] != 1 || w[1] != 19 {
		t.Fatalf("waterfill %v", w)
	}
}

// Regression (rc.5, real nodes): behind a 2 Mbit/s floor share TCP over a
// real path reached only ~65 % of the share, below the old 85 % saturation
// threshold, so the shares never grew (1.3 Mbit/s of a 40 Mbit/s cap on one
// node, 2.5 on two).
func TestSharedSpeedLeavesTheFloor(t *testing.T) {
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, SpeedLimit: 40, Allowed: true, SharedSpeed: true}
	mbit := func(m float64) int64 { return int64(m * 1e6 / 8) }
	// active on node 1 only, stuck at the floor at 65 %: node 1 gets the cap minus node 2's floor
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Rate: mbit(1.3), Speed: 2}, store.PolicyRow{NodeID: 2, UserID: 7, Speed: 2})
	if v := speedIn(computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true), 1, 7); v != 38 {
		t.Fatalf("single active node must get 38 of 40, got %d", v)
	}
	// active on both, each at 65 % of its floor share: both ask for more (20 + 20)
	rows = rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Rate: mbit(1.3), Speed: 2}, store.PolicyRow{NodeID: 2, UserID: 7, Rate: mbit(1.2), Speed: 2})
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if a, b := speedIn(raise, 1, 7), speedIn(raise, 2, 7); a+b > 40 || a < 18 || b < 18 {
		t.Fatalf("both active nodes must leave the floor fairly within the cap: %d + %d", a, b)
	}
}

func speedIn(p policyPlan, node, uid int64) int {
	if p[node] == nil {
		return 0
	}
	return p[node].SpeedMbps[uid]
}

// The device lease of a node lists the devices of the other nodes only.
func TestDeviceLeasesPerNode(t *testing.T) {
	nodes := twoNodes()
	sess := []store.ActiveSession{
		{UserID: 7, NodeID: 1, Protocol: "vless", DeviceKey: "ip:1.1.1.1", RemoteIP: "1.1.1.1"},
		{UserID: 7, NodeID: 2, Protocol: "hysteria2", DeviceKey: "hy2ip:2.2.2.2", RemoteIP: "2.2.2.2"},
		{UserID: 7, NodeID: 2, Protocol: "ikev2", DeviceKey: "ike:4", RemoteIP: "1.1.1.1"},      // same device as on node 1
		{UserID: 8, NodeID: 1, Protocol: "vless", DeviceKey: "ip:3.3.3.3", RemoteIP: "3.3.3.3"}, // no device limit
	}
	p := deviceLeases(nodes, map[int64]int{7: 2}, sess)
	if l := p[1][7]; l.Limit != 2 || len(l.Others) != 2 || l.Others[0] != "ip:1.1.1.1" || l.Others[1] != "ip:2.2.2.2" {
		t.Fatalf("node 1: %+v", l)
	}
	if l := p[2][7]; len(l.Others) != 1 || l.Others[0] != "ip:1.1.1.1" {
		t.Fatalf("node 2: %+v", l)
	}
	if _, ok := p[1][8]; ok {
		t.Fatal("lease for a user without a device limit")
	}
}

// A node that had spent more than the panel saw when its lease was lowered
// keeps those bytes as its lease (effectiveCeiling), so the other node's
// grant never includes them (real test rc.12: +117 MiB on 1000 MiB at
// 500 Mbit/s per node, a node 216 MB past its lowered ceiling).
func TestLoweredLeaseKeepsBytesAlreadySpent(t *testing.T) {
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 1000 * mb, UsedBytes: 100 * mb, Allowed: true}
	// panel's view: node 1 had a 600 MiB lease and showed 100 MiB used (charged);
	// node 2 is now the busy node (held, high rate)
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 100 * mb, ByteLimit: 600 * mb},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, Rate: 60 * mb, ByteLimit: 400 * mb, Held: true})
	lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
	sent, ok := lower[1].ByteLimits[7]
	if !ok || sent >= 600*mb {
		t.Fatalf("idle node's lease must shrink: %v", lower[1])
	}
	// node 1 had really counted 450 MiB when the push arrived
	rows[polKey{1, 7}].ByteLimit = effectiveCeiling(sent, 450*mb)
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	grant2 := raise[2].ByteLimits[7]
	if grant2 == 0 {
		grant2 = rows[polKey{2, 7}].ByteLimit
	}
	// worst case: node 1 spent 450 MiB in all (100 charged + 350 not yet
	// seen), node 2 spends its whole lease
	if total := 450*mb + grant2; total > u.DataLimit {
		t.Fatalf("bytes spent on node 1 granted again to node 2: %d MiB total of %d", total/mb, u.DataLimit/mb)
	}
	// without the counted value the same plan double-spends (the bug)
	rows[polKey{1, 7}].ByteLimit = sent
	bad := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)[2].ByteLimits[7]
	if 450*mb+bad <= u.DataLimit {
		t.Fatalf("test does not reproduce the double spend (%d MiB)", (450*mb+bad)/mb)
	}
	if effectiveCeiling(500, 100) != 500 || effectiveCeiling(100, 0) != 100 {
		t.Fatal("effectiveCeiling must only ever raise the sent ceiling")
	}
}

// Revoked users are kicked only where they have an open session; without
// session data every revoked user is kicked everywhere (node key 0).
func TestRevokeKicksOnlyConnectedUsers(t *testing.T) {
	sess := []store.ActiveSession{{UserID: 5, NodeID: 1}, {UserID: 5, NodeID: 1}, {UserID: 6, NodeID: 2}, {UserID: 9, NodeID: 1}}
	got := revokeKicks([]int64{5, 6, 7}, sess)
	if len(got[1]) != 1 || got[1][0] != 5 || len(got[2]) != 1 || got[2][0] != 6 || len(got[0]) != 0 {
		t.Fatalf("kicks: %v", got)
	}
	if fb := revokeKicks([]int64{5, 7}, nil); len(fb[0]) != 2 {
		t.Fatalf("no session data: all revoked users everywhere, got %v", fb)
	}
	if empty := revokeKicks([]int64{5}, []store.ActiveSession{}); len(empty) != 0 {
		t.Fatalf("known: nobody connected, got %v", empty)
	}
}

// Real node (v1.0.2): with the user idle on both nodes every pass split the
// rest evenly again, so near the end of the quota each new download on the
// node in use was cut at half of what was left. A node used recently keeps
// most of the rest; a node the user has not used gets a small share.
func TestRecentNodeKeepsMostOfTheRest(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 200 * mb, UsedBytes: 100 * mb, Allowed: true}
	// both idle now; node 1 had traffic 2 minutes ago, node 2 never
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 100 * mb, ByteLimit: 120 * mb, ActiveAt: 10000 - 120}, store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, ByteLimit: 50 * mb})
	lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
	if v, ok := lower[2].ByteLimits[7]; !ok || v > leaseIdleCap {
		t.Fatalf("the node not used must give its share back (keep at most its seed): %+v", lower[2])
	}
	if lower[1] != nil && lower[1].ByteLimits[7] != 0 {
		t.Fatalf("the node used recently must not be lowered: %+v", lower[1])
	}
	rows[polKey{2, 7}].ByteLimit = lower[2].ByteLimits[7]
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if v := raise[1].ByteLimits[7] - 100*mb; v < 100*mb-leaseIdleCap {
		t.Fatalf("the recent node must get most of the 100 MiB left: %d MiB", v/mb)
	}
	// v1.3.0 (byte lease v2): 20 minutes later nothing is recent, but the
	// node used last stays the anchor and keeps the bulk (before v1.3.0 the
	// split evened out again, so the next download there was cut at half)
	policyNow = func() int64 { return 10000 + 20*60 }
	rows[polKey{1, 7}].ByteLimit = raise[1].ByteLimits[7]
	if lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false); lower[1] != nil && lower[1].ByteLimits[7] != 0 {
		t.Fatalf("the anchor node must not be lowered while nobody is active: %+v", lower[1])
	}
}

// Known gap 56 (v1.2.0): a user who used node 1 and then only node 2 was cut
// early on node 2 because node 1 kept a large share of the rest for 15
// minutes. Byte lease v2: after leaseRecent seconds without traffic node 1
// keeps only its seed, and node 2 gets the rest in the same pass pair.
func TestMovedUserGetsTheRestAfterTheWindow(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 1000 * mb, UsedBytes: 600 * mb, Allowed: true}
	// node 1: last traffic 31 s ago, still holds 200 MiB; node 2: active now
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 300 * mb, ByteLimit: 500 * mb, ActiveAt: 10000 - leaseRecent - 1},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 300 * mb, ByteLimit: 480 * mb, Rate: 50 * mb, ActiveAt: 10000})
	lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
	v, ok := lower[1].ByteLimits[7]
	if !ok || v-300*mb > leaseIdleCap {
		t.Fatalf("the node left must keep only its seed (≤ leaseIdleCap), got %+v", lower[1])
	}
	rows[polKey{1, 7}].ByteLimit = v
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	got := raise[2].ByteLimits[7] - 300*mb
	if got < 400*mb-leaseIdleCap {
		t.Fatalf("the node in use must get the rest but the seed: %d MiB of 400", got/mb)
	}
	// the confirmed leases never exceed the remaining quota
	if (v-300*mb)+got > 400*mb {
		t.Fatalf("leases exceed the remaining quota: %d + %d", (v-300*mb)/mb, got/mb)
	}
	// inside the window the split is kept (a short pause is not a move):
	// node 1 keeps its share by weight (4 of 12 MiB/s: ~133 MiB), far more
	// than a seed
	rows = rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 300 * mb, ByteLimit: 500 * mb, ActiveAt: 10000 - 10},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 300 * mb, ByteLimit: 480 * mb, Rate: 8 * mb, ActiveAt: 10000})
	if l := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false); l[1] != nil && l[1].ByteLimits[7] != 0 && l[1].ByteLimits[7]-300*mb < leaseIdleCap {
		t.Fatalf("a node used 10 s ago must not be lowered to its seed: %+v", l[1])
	}
}

// Seeds of idle nodes shrink with the rest: at most half of the remainder
// is held by seeds, so a small remainder is not locked on idle nodes.
func TestIdleSeedShrinksWithTheRest(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 101 * mb, UsedBytes: 100 * mb, Allowed: true} // 1 MiB left
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 0, ByteLimit: -1},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, ByteLimit: -1, Rate: 1 * mb, ActiveAt: 10000})
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if seed := raise[1].ByteLimits[7]; seed > mb/4 {
		t.Fatalf("seed of the idle node with 1 MiB left on 2 nodes must be ≤ 256 KiB, got %d", seed)
	}
	if raise[1].ByteLimits[7]+raise[2].ByteLimits[7] > mb {
		t.Fatalf("leases exceed the rest: %d + %d", raise[1].ByteLimits[7], raise[2].ByteLimits[7])
	}
}

// Real node (v1.0.2-rc.3): an idle node whose lease was lowered to nothing
// reports the user as held; boosting that node gave it half of the rest on
// every pass. Only a node the user really uses is boosted when held.
func TestHeldIdleNodeNotBoosted(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 200 * mb, UsedBytes: 100 * mb, Allowed: true}
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 100 * mb, ByteLimit: 110 * mb, ActiveAt: 9990, Held: true},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, ByteLimit: 0, Held: true}) // held only because its lease is 0
	lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
	if lower[1] != nil && lower[1].ByteLimits[7] != 0 {
		t.Fatalf("the node in use must not be lowered: %+v", lower[1])
	}
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if v := raise[1].ByteLimits[7] - 100*mb; v < 90*mb {
		t.Fatalf("the held node in use must get most of the rest: %d MiB", v/mb)
	}
	if raise[2] != nil {
		if v := raise[2].ByteLimits[7]; v > 5*mb {
			t.Fatalf("the idle held node must stay small: %d MiB", v/mb)
		}
	}
}

// Real node (v1.1.0-rc.2, two nodes, user downloading on one at 20 Mbit/s):
// the idle node's proportional slice of the rest was still unused when the
// active node's lease ran out, so the user was cut ~1.5 MiB before the end
// of a 100 MiB quota. While the user is active somewhere, an idle node keeps
// at most leaseIdleCap and the active node gets the rest.
func TestIdleNodeSliceCappedWhileActiveElsewhere(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 100 * mb, UsedBytes: 0, Allowed: true}
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 0, ByteLimit: 10 * mb, Rate: 2500000, ActiveAt: 9999},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, ByteLimit: 10 * mb})
	lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
	if v, ok := lower[2].ByteLimits[7]; !ok || v > leaseIdleCap {
		t.Fatalf("idle node keeps at most %d bytes: %+v", leaseIdleCap, lower[2])
	}
	rows[polKey{2, 7}].ByteLimit = lower[2].ByteLimits[7]
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if v := raise[1].ByteLimits[7]; v < 100*mb-leaseIdleCap {
		t.Fatalf("the active node must get everything but the idle cap: %d of %d", v, 100*mb)
	}
	if got := raise[1].ByteLimits[7] + rows[polKey{2, 7}].ByteLimit; got > 100*mb {
		t.Fatalf("leases exceed the quota: %d", got)
	}
	// nobody active: the proportional split stays (no cap)
	rows = rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, ByteLimit: -1}, store.PolicyRow{NodeID: 2, UserID: 7, ByteLimit: -1})
	p := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if p[1].ByteLimits[7] < 40*mb || p[2].ByteLimits[7] < 40*mb {
		t.Fatalf("idle everywhere: even split expected, got %d / %d", p[1].ByteLimits[7], p[2].ByteLimits[7])
	}
}

// rc.5 (real nodes, 500 Mbit/s): near the end of a quota the idle node's
// seed (remaining / 2·online) made the node in use top up again and again,
// and the connection was cut 113 MiB before the quota. Below leaseEndGame
// the idle node gives its seed back except a connection seed (≤
// leaseEndSeed, so a switch can connect: dev.250) and the node in use gets
// all the rest.
func TestEndOfQuotaGoesToTheNodeInUse(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	for _, c := range []struct {
		left     int64
		wantSeed bool
	}{{200 * mb, false}, {leaseEndGame - mb, false}, {1000 * mb, true}} {
		u := store.QuotaUser{ID: 7, DataLimit: 2000 * mb, UsedBytes: 2000*mb - c.left, Allowed: true}
		used := 2000*mb - c.left
		// node 1 in use now, node 2 idle with a seed
		rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: used - 10*mb, ByteLimit: used, Rate: 60 * mb, ActiveAt: 10000},
			store.PolicyRow{NodeID: 2, UserID: 7, Cum: 10 * mb, ByteLimit: 10*mb + 30*mb, ActiveAt: 10000 - 3600})
		lower := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, false)
		seed := int64(-1)
		if lower[2] != nil {
			if v, ok := lower[2].ByteLimits[7]; ok {
				seed = v - 10*mb
			}
		}
		if !c.wantSeed && (seed <= 0 || seed > leaseEndSeed) {
			t.Fatalf("%d MiB left: the idle node must give its seed back but a connection seed (0 < seed ≤ %d), got %d", c.left/mb, leaseEndSeed, seed)
		}
		if c.wantSeed && seed == 0 {
			t.Fatalf("%d MiB left: the idle node keeps a seed", c.left/mb)
		}
		if seed >= 0 {
			rows[polKey{2, 7}].ByteLimit = 10*mb + seed
		}
		raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
		got := raise[1].ByteLimits[7] - (used - 10*mb)
		idle := rows[polKey{2, 7}].ByteLimit - 10*mb
		if !c.wantSeed && got < c.left-leaseEndSeed-mb {
			t.Fatalf("%d MiB left: the node in use must get all of it, got %d MiB", c.left/mb, got/mb)
		}
		if got+idle > c.left {
			t.Fatalf("leases exceed the rest: %d + %d > %d MiB", got/mb, idle/mb, c.left/mb)
		}
	}
}

// rc.6 (real nodes, 500 Mbit/s, 1300 MiB): the node in use held 1172 MiB,
// the idle node's 128 MiB seed was given back at once, but the node in use
// was raised only when less than half of its lease was left measured
// against the whole rest (~2 s at 500 Mbit/s): held and cut 115 MiB before
// the quota. A ceiling is raised when what is left lasts < leaseRaiseSecs.
func TestFastNodeRaisedBeforeItRunsOut(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 1300 * mb, UsedBytes: 1000 * mb, Allowed: true}
	// node 1: 250 MiB left of its lease at 62.5 MB/s (4 s), 300 MiB of quota
	// left; node 2 idle, its seed already given back
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 1000 * mb, ByteLimit: 1250 * mb, Rate: 62500000, ActiveAt: 10000},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, ByteLimit: 0, ActiveAt: 10000 - 3600})
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if raise[1] == nil || raise[1].ByteLimits[7] < 1290*mb || raise[1].ByteLimits[7] > 1300*mb {
		t.Fatalf("the fast node must get the rest before it runs out: %+v", raise[1])
	}
	// a slow node with the same lease is not pushed every cycle
	rows[polKey{1, 7}].Rate = 1 * mb
	if raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true); raise[1] != nil {
		if _, ok := raise[1].ByteLimits[7]; ok {
			t.Fatalf("slow node raised although 250 s are left: %+v", raise[1])
		}
	}
}

// rc.7: a user that asked a node for a top-up is raised even when the
// refresh hysteresis would wait (more than half of the lease left).
func TestAskedUserIsRaised(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	policyNow = func() int64 { return 10000 }
	nodes := twoNodes()
	u := store.QuotaUser{ID: 7, DataLimit: 1300 * mb, UsedBytes: 472 * mb, Allowed: true}
	rows := rowsOf(store.PolicyRow{NodeID: 1, UserID: 7, Cum: 472 * mb, ByteLimit: 1172 * mb, Rate: 55 * mb, ActiveAt: 10000},
		store.PolicyRow{NodeID: 2, UserID: 7, Cum: 0, ByteLimit: 0, ActiveAt: 10000 - 3600})
	if raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true); raise[1] != nil {
		if _, ok := raise[1].ByteLimits[7]; ok {
			t.Fatalf("not asked, 700 MiB left at 55 MiB/s: hysteresis keeps the lease: %+v", raise[1])
		}
	}
	nodes[0].Asked = map[int64]bool{7: true}
	raise := computePolicy(nodes, []store.QuotaUser{u}, rows, nil, true)
	if raise[1] == nil || raise[1].ByteLimits[7] < 1290*mb || raise[1].ByteLimits[7] > 1300*mb {
		t.Fatalf("asked: the node must get all of the rest: %+v", raise[1])
	}
}
