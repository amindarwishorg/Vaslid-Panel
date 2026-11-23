package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

func usersOf(st *contract.NodeState) (xray, wg, hy, ike int) {
	for _, ib := range st.Xray.Inbounds {
		xray += len(ib.Users)
	}
	for _, w := range st.WireGuard {
		wg += len(w.Peers)
	}
	for _, h := range st.Hysteria2 {
		hy += len(h.Users)
	}
	return xray, wg, hy, len(st.StrongSwan.IKEv2.Users)
}

// Byte leases: the node holds a user locally the moment its cumulative
// counter reaches the panel's ceiling (no round trip to the panel), keeps
// holding it across a restart, and releases it when the panel raises the
// ceiling.
func TestByteLeaseHoldsLocally(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	if err := a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}}); err != nil {
		t.Fatal(err)
	}
	if a.isHeld(7) {
		t.Fatal("held before using the lease")
	}
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Up: 100, Down: 950}}, nil, time.Now())
	n := len(r.Calls)
	a.evalHolds(ctx)
	if !a.isHeld(7) {
		t.Fatal("lease exhausted but user not held")
	}
	if x, w, h, k := usersOf(a.effectiveState(a.state)); x+w+h+k != 0 {
		t.Fatalf("held user still configured: xray %d wg %d hy %d ikev2 %d", x, w, h, k)
	}
	if x, _, _, _ := usersOf(a.state); x == 0 {
		t.Fatal("the panel's state must stay unchanged")
	}
	killed := false
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") || strings.Contains(c, "/kick") || strings.HasPrefix(c, "swanctl --list-sas") {
			killed = true
		}
	}
	if !killed {
		t.Fatalf("sessions of the held user were not killed: %v", r.Calls[n:])
	}
	if a.hyAuthenticate(3, hyAuthReq{Addr: "1.2.3.4:5", Auth: "u7:pw"}).OK {
		t.Fatal("held user can still log in to hysteria2")
	}
	// restart: the hold is restored from the journal before anything runs
	b, err := New(a.Cfg, r, a.Log)
	if err != nil {
		t.Fatal(err)
	}
	if !b.isHeld(7) {
		t.Fatal("restart released a held user")
	}
	// the panel grants more: released at once
	if err := a.SetPolicy(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 5000}}); err != nil {
		t.Fatal(err)
	}
	if a.isHeld(7) {
		t.Fatal("not released after a new lease")
	}
	// a ceiling for another journal epoch is ignored (stale)
	a.SetPolicy(ctx, contract.Policy{Epoch: "other", ByteLimits: map[int64]int64{7: 1}})
	if a.isHeld(7) {
		t.Fatal("stale-epoch ceiling applied")
	}
	c := a.counters()[7]
	if c.Cum != 1050 || c.Held {
		t.Fatalf("counter report %+v", c)
	}
}

// Shared speed: the panel's share replaces the value of a limited user
// without changing which users are shaped (no xray restart).
func TestSpeedShareOverridesValueOnly(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	st.SpeedLimits = map[int64]int{7: 20}
	a.Apply(ctx, st)
	a.SetPolicy(ctx, contract.Policy{SpeedMbps: map[int64]int{7: 6, 9: 4}})
	eff := a.effectiveState(a.state)
	if eff.SpeedLimits[7] != 6 || len(eff.SpeedLimits) != 1 {
		t.Fatalf("effective limits %v", eff.SpeedLimits)
	}
	a.SetPolicy(ctx, contract.Policy{SpeedRemove: []int64{7}})
	if a.effectiveState(a.state).SpeedLimits[7] != 20 {
		t.Fatal("removing the share must restore the node default")
	}
}

func TestNearLimitSpeedsUpCollection(t *testing.T) {
	a, _ := testAgent(t)
	epoch, _, _ := a.journal.CumSnapshot()
	a.journal.ApplyPolicy(contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 100 << 20}})
	if a.nearLimit() {
		t.Fatal("far from the ceiling")
	}
	a.mu.Lock()
	a.rates[7] = 20 << 20 // 20 MB/s -> 100 MB in 5 s
	a.mu.Unlock()
	if !a.nearLimit() {
		t.Fatal("within 6 s of the ceiling must collect every second")
	}
}

// Regression (real 2-node test): a user going from idle to line rate passed
// its ceiling by a whole collection interval (+674 MB on 500 MiB) because the
// fast path only knew rates from earlier collections. The lease watch peeks
// at the uncollected counters (no reset) and triggers the hold at once.
func TestLeaseWatchSeesUncollectedBytes(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}})
	xray := filepath.Join(a.Cfg.BinDir, "xray")
	peek := xray + " api statsquery --server=127.0.0.1:" + strconv.Itoa(XrayAPIPort) + " -pattern user>>>"
	r.Outputs[peek] = []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>downlink","value":400}]}`)
	a.watch.close = true // peek on this tick (else every other tick)
	if a.leaseWatch(ctx) {
		t.Fatal("400 of 1000 bytes: no collection needed yet")
	}
	r.Outputs[peek] = []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>downlink","value":1200}]}`)
	n := len(r.Calls)
	a.watch.close = true
	if !a.leaseWatch(ctx) {
		t.Fatal("ceiling passed in the uncollected counters but not detected")
	}
	for _, c := range r.Calls[n:] {
		if strings.Contains(c, "-reset") || strings.Contains(c, "clear=1") {
			t.Fatalf("the watch must not reset counters: %s", c)
		}
	}
	// once held the user is no longer watched
	r.Outputs[xray+" api statsquery --server=127.0.0.1:"+strconv.Itoa(XrayAPIPort)+" -pattern user>>> -reset"] = r.Outputs[peek]
	if err := a.CollectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if !a.isHeld(7) {
		t.Fatal("collection after the watch did not hold the user")
	}
	a.watch.close = true
	if a.leaseWatch(ctx) {
		t.Fatal("held user still watched")
	}
	// idle and far from the ceiling: every other tick only
	a.SetPolicy(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 1 << 40}})
	a.watch = leaseWatcher{}
	n = len(r.Calls)
	a.leaseWatch(ctx)
	a.leaseWatch(ctx)
	peeks := 0
	for _, c := range r.Calls[n:] {
		if c == peek {
			peeks++
		}
	}
	if peeks != 1 {
		t.Fatalf("idle watch should peek every 500 ms, got %d peeks in two ticks", peeks)
	}
}

// Regression (real 2-node test): a shared-speed share pushed by the panel
// changed the stored allocation but not the xray users' tc rate (it came
// from the plan of the last full apply).
func TestSpeedShareReshapesXrayUsers(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	st.SpeedLimits = map[int64]int{7: 40}
	if err := a.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.net.lastTC, "htb rate 40mbit") {
		t.Fatalf("limit not shaped:\n%s", a.net.lastTC)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	for _, share := range []int{38, 3} {
		if err := a.SetPolicy(ctx, contract.Policy{Epoch: epoch, SpeedMbps: map[int64]int{7: share}}); err != nil {
			t.Fatal(err)
		}
		if want := "htb rate " + strconv.Itoa(share) + "mbit"; !strings.Contains(a.net.lastTC, want) || strings.Contains(a.net.lastTC, "htb rate 40mbit") {
			t.Fatalf("share %d not applied to the xray user:\n%s", share, a.net.lastTC)
		}
	}
}

// Regression (real node, disk full): a failed usage-journal write returned
// from the collection before the leases were evaluated, so a user reaching
// its ceiling was not held while the disk was full, and the panel showed the
// node as healthy. Holds now come from the in-memory counters and the
// failure is reported in the node status.
func TestLeaseEnforcedWhenTheJournalCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}})
	collect := filepath.Join(a.Cfg.BinDir, "xray") + " api statsquery --server=127.0.0.1:" + strconv.Itoa(XrayAPIPort) + " -pattern user>>> -reset"
	r.Outputs[collect] = []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>downlink","value":1500}]}`)
	os.Chmod(a.Cfg.DataDir, 0o500) // "disk full"
	defer os.Chmod(a.Cfg.DataDir, 0o700)
	if err := a.CollectOnce(ctx); err == nil {
		t.Fatal("journal write should have failed")
	}
	if !a.isHeld(7) {
		t.Fatal("ceiling passed while the journal could not be written, but the user was not held")
	}
	if st := a.Status(); !strings.Contains(st.ApplyError, "usage journal not saved") {
		t.Fatalf("failure not reported to the panel: %q", st.ApplyError)
	}
	os.Chmod(a.Cfg.DataDir, 0o700)
	r.Outputs[collect] = []byte(`{"stat":[]}`)
	a.CollectOnce(ctx)
	if st := a.Status(); strings.Contains(st.ApplyError, "usage journal") {
		t.Fatal("error not cleared after the disk recovered")
	}
	if _, cum, _ := a.journal.CumSnapshot(); cum[7] != 1500 {
		t.Fatalf("usage lost: cum %d", cum[7])
	}
}
