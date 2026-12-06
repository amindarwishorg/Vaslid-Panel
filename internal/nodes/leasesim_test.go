package nodes

import (
	"fmt"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Byte lease v2 (W-09): a simulation of the whole loop in one-second ticks.
// Three nodes, one limited user with one or two devices that move between
// the nodes and pause (disconnected, or connected without traffic). Every
// tick each device's node spends what its lease allows at the device's rate
// and asks for a top-up when less than 3 s are left or the device is held
// (as the agent does); the node reports the device's session; then the
// panel runs the lowering pass and the raising pass and the nodes confirm.
// Checked on every tick:
//   - Σ outstanding leases ≤ remaining quota (no overshoot possible);
//   - a node without a device of the user holds at most leaseIdleCap while
//     the user is in use elsewhere (no quota stranded on idle nodes);
//   - no device is held longer than the agent's soft hold while more than
//     1 MiB of quota is left: an exhausted lease drops packets but keeps
//     the connections for leaseSoftHold = 3 s while the panel is asked (a
//     node switch or a fast start may need one top-up; the real one took
//     0.6–1.8 s); held for more than 2 ticks = cut;
//
// and at the end the whole quota was used (no early cut).
const simMaxHeldTicks = 2

type simPattern struct {
	name       string
	every      int  // devices move to the next node every N ticks (0 = stay)
	pause, gap int  // traffic for pause−gap ticks, then gap ticks without (0 = never)
	keep       bool // sessions stay up during the pauses
	devices    int  // devices in use at the same time, on different nodes
}

func TestLeaseSimulationNoEarlyCutNoStrandedQuota(t *testing.T) {
	defer func(f func() int64) { policyNow = f }(policyNow)
	pats := []simPattern{
		{"stay", 0, 0, 0, false, 1},
		{"move-7s", 7, 0, 0, false, 1},
		{"move-31s", 31, 0, 0, false, 1},
		{"move-7s-pauses", 7, 60, 35, false, 1},
		{"pauses-connected", 0, 60, 35, true, 1},
		{"move-13s-pauses-connected", 13, 60, 35, true, 1},
		{"two-devices", 0, 0, 0, false, 2},
		{"two-devices-move-9s", 9, 0, 0, false, 2},
	}
	for _, quota := range []int64{100 * mb, 1000 * mb, 5 * 1024 * mb} {
		for _, rate := range []int64{1 * mb, 12500000, 62500000} {
			for _, pat := range pats {
				t.Run(fmt.Sprintf("%dMiB/%dMBps/%s", quota/mb, rate/1000000, pat.name), func(t *testing.T) {
					simulateLeases(t, quota, rate, pat)
				})
			}
		}
	}
}

func simulateLeases(t *testing.T, quota, rate int64, pat simPattern) {
	const uid = int64(7)
	now := int64(100000)
	policyNow = func() int64 { return now }
	nodes := []polNode{{ID: 1, Ratio: 1, Epoch: "e1", Online: true}, {ID: 2, Ratio: 1, Epoch: "e2", Online: true}, {ID: 3, Ratio: 1, Epoch: "e3", Online: true}}
	rows := map[polKey]*store.PolicyRow{}
	for _, n := range nodes {
		rows[polKey{n.ID, uid}] = &store.PolicyRow{NodeID: n.ID, UserID: uid, Epoch: n.Epoch, ByteLimit: -1}
	}
	used := func() int64 {
		var s int64
		for _, r := range rows {
			s += r.Cum
		}
		return s
	}
	apply := func(plan policyPlan) {
		for id, p := range plan {
			if v, ok := p.ByteLimits[uid]; ok {
				rows[polKey{id, uid}].ByteLimit = v
			}
		}
	}
	runPolicy := func(sessions map[int64]bool) {
		u := store.QuotaUser{ID: uid, DataLimit: quota, UsedBytes: used(), Allowed: true}
		act := map[int64]map[int64]bool{}
		if len(sessions) > 0 {
			act[uid] = sessions
		}
		apply(computePolicy(nodes, []store.QuotaUser{u}, rows, act, false))
		apply(computePolicy(nodes, []store.QuotaUser{u}, rows, act, true))
		for i := range nodes {
			nodes[i].Asked = nil
		}
	}
	// the user connects: two cycles hand out the first leases
	runPolicy(nil)
	runPolicy(nil)

	shift := 0                           // devices are on nodes (shift+k) % 3
	heldFor := make([]int, pat.devices)  // per device
	conn := make([]int64, pat.devices)   // node each device is connected to (0: none)
	devRate := rate / int64(pat.devices) // the user's rate shared by its devices
	maxTicks := int(quota/rate)*4 + 400
	if pat.pause > 0 {
		maxTicks = maxTicks * pat.pause / (pat.pause - pat.gap)
	}
	for tick := 1; tick <= maxTicks && used() < quota; tick++ {
		now++
		if pat.every > 0 && tick%pat.every == 0 {
			shift++
		}
		paused := pat.pause > 0 && tick%pat.pause >= pat.pause-pat.gap
		on := map[int64]int{} // node -> device
		for k := 0; k < pat.devices; k++ {
			on[nodes[(shift+k)%len(nodes)].ID] = k
		}
		for _, r := range rows {
			r.Rate, r.Held = 0, false
		}
		sessions := map[int64]bool{}
		for i, n := range nodes {
			k, ok := on[n.ID]
			if !ok {
				continue
			}
			r := rows[polKey{n.ID, uid}]
			if paused && !pat.keep {
				conn[k] = 0 // disconnected during the pause
				heldFor[k] = 0
				continue
			}
			// a new connection (moved, or back after a pause): the agent
			// takes a user whose lease is used up out of every data plane,
			// so the connection is refused and no session is reported —
			// the node must hold a seed for the user to get in at all
			if conn[k] != n.ID {
				if r.ByteLimit >= 0 && r.ByteLimit <= r.Cum {
					if left := quota - used(); left > mb {
						heldFor[k]++
						if heldFor[k] > simMaxHeldTicks {
							t.Fatalf("tick %d: device %d refused %d s on node %d with %d of %d MiB left (lease %d, cum %d): cannot connect",
								tick, k, heldFor[k], n.ID, left/mb, quota/mb, r.ByteLimit/mb, r.Cum/mb)
						}
					}
					continue
				}
				conn[k] = n.ID
			}
			sessions[n.ID] = true
			if paused {
				heldFor[k] = 0
				continue
			}
			got := int64(0)
			if r.ByteLimit >= 0 {
				got = min(devRate, max(r.ByteLimit-r.Cum, 0))
			}
			r.Cum += got
			r.Rate = got
			if got > 0 {
				r.ActiveAt = now
			}
			if left := quota - used(); got < devRate && left > mb {
				heldFor[k]++
				r.Held = true
				if heldFor[k] > simMaxHeldTicks {
					t.Fatalf("tick %d: device %d held %d s on node %d with %d of %d MiB left (lease %d, cum %d): cut",
						tick, k, heldFor[k], n.ID, left/mb, quota/mb, r.ByteLimit/mb, r.Cum/mb)
				}
			} else {
				heldFor[k] = 0
			}
			// the agent asks when less than 3 s are left at its rate (or held)
			if r.Held || r.ByteLimit-r.Cum < 3*devRate {
				nodes[i].Asked = map[int64]bool{uid: true}
			}
		}
		runPolicy(sessions)

		left := quota - used()
		var out int64
		for _, o := range rows {
			if o.ByteLimit < 0 {
				continue
			}
			lease := o.ByteLimit - o.Cum
			out += lease
			// idle: no device of the user there while it is in use elsewhere
			// (a user paused without sessions keeps the bulk on the node used
			// last, by design)
			_, here := on[o.NodeID]
			if !paused && !here && now-o.ActiveAt > leaseRecent && lease > leaseIdleCap {
				t.Fatalf("tick %d: idle node %d holds %d MiB (cap %d)", tick, o.NodeID, lease/mb, leaseIdleCap/mb)
			}
		}
		if out > left {
			t.Fatalf("tick %d: leases %d MiB > remaining %d MiB", tick, out/mb, left/mb)
		}
	}
	if u := used(); u < quota-mb || u > quota {
		t.Fatalf("used %d of %d MiB at the end (early cut or overshoot)", u/mb, quota/mb)
	}
}
