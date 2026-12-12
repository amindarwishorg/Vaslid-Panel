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
	ss := st.StrongSwan.Clone()
	ss.Normalize()
	return xray, wg, hy, len(ss.IKEv2Cores[0].Users)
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
	// an idle user on its small idle lease (1 MiB left) is not near: the
	// node must not collect continuously for every idle user with a quota
	a.journal.ApplyPolicy(contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 100 << 20, 8: 1 << 20}})
	a.mu.Lock()
	a.rates[7] = 0
	a.mu.Unlock()
	if a.nearLimit() {
		t.Fatal("idle users with an idle lease kept the node collecting continuously")
	}
	a.mu.Lock()
	a.rates[8] = 1 << 10
	a.mu.Unlock()
	if !a.nearLimit() {
		t.Fatal("a transferring user 1 MiB before its ceiling is near")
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
	a.watch.close = true
	a.watch.cliAt = time.Time{} // no xray gRPC in tests: the CLI fallback reads
	if a.leaseWatch(ctx) {
		t.Fatal("400 of 1000 bytes: no collection needed yet")
	}
	r.Outputs[peek] = []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>downlink","value":1200}]}`)
	n := len(r.Calls)
	a.watch.close = true
	a.watch.cliAt = time.Time{}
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
	a.watch.cliAt = time.Time{}
	if a.leaseWatch(ctx) {
		t.Fatal("held user still watched")
	}
	// without xray's gRPC the CLI fallback runs at most every 500 ms, not on
	// every 100 ms tick (a small lease keeps the watch at 100 ms)
	a.SetPolicy(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 1 << 20}})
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
		t.Fatalf("CLI fallback must be rate limited, got %d peeks in two ticks", peeks)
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

// Regression (rc.4, real node with a full disk): the hold was decided but the
// held user stayed in xray (the apply returned on the config write before any
// live change), and the drift heal then restarted xray from the stale config
// on disk, bringing the user back (51.8 MiB through a 10 MiB lease). Without
// a writable disk the user must still leave xray (API) and WireGuard (wg set),
// and nothing may restart xray from the stale file.
func TestHeldUserLeavesTheDataPlanesWhenTheDiskIsFull(t *testing.T) {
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
	r.Outputs["wg show vsl2 peers"] = []byte("PUBKEY7xxxxxxxxxxxx\n")
	collect := filepath.Join(a.Cfg.BinDir, "xray") + " api statsquery --server=127.0.0.1:" + strconv.Itoa(XrayAPIPort) + " -pattern user>>> -reset"
	r.Outputs[collect] = []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>downlink","value":1500}]}`)
	full := []string{a.Cfg.DataDir, filepath.Join(a.Cfg.EtcDir, "xray"), a.Cfg.sys("/etc/wireguard"), a.Cfg.sys("/etc/swanctl/conf.d"), a.Cfg.sys("/etc/ppp")}
	for _, d := range full {
		os.Chmod(d, 0o500)
	}
	defer func() {
		for _, d := range full {
			os.Chmod(d, 0o700)
		}
	}()
	n := len(r.Calls)
	a.CollectOnce(ctx)
	if !a.isHeld(7) {
		t.Fatal("not held")
	}
	calls := strings.Join(r.Calls[n:], "\n")
	if !strings.Contains(calls, " api rmu --server=127.0.0.1:10085 -tag=vr u7.") || !strings.Contains(calls, " api rmu --server=127.0.0.1:10085 -tag=ss u7.") {
		t.Fatalf("held user not removed from xray through the API:\n%s", calls)
	}
	if !strings.Contains(calls, "wg set vsl2 peer PUBKEY7xxxxxxxxxxxx remove") {
		t.Fatalf("held user not removed from WireGuard:\n%s", calls)
	}
	if strings.Contains(calls, "systemctl restart vaslid-xray") {
		t.Fatal("xray restarted from a config that could not be written")
	}
	// the drift heal sees the user still counted in xray: live removal again, no restart
	r.Outputs["/bin/xray api inboundusercount --server=127.0.0.1:10085 -tag=vr"] = []byte(`{"count": 1}`)
	n = len(r.Calls)
	a.healXray(ctx)
	calls = strings.Join(r.Calls[n:], "\n")
	if strings.Contains(calls, "systemctl restart vaslid-xray") || !strings.Contains(calls, " api rmu ") {
		t.Fatalf("heal with a stale config must remove live, not restart:\n%s", calls)
	}
	// "not found" on a repeated removal is success, not a reason to restart
	if err := checkRemoved("remove user: u7.vless\nrpc error: code = Unknown desc = proxy/vless/inbound: User u7.vless not found.\nRemoved 0 user(s) in total.\n", 1); err != nil {
		t.Fatal(err)
	}
}

// A cached WireGuard read from before a collection must not be added to the
// counter that collection already includes (would hold users too early).
func TestLeaseWatchWGCacheNotDoubleCounted(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}})
	dump := func(rx int64) []byte {
		return []byte("priv\tpub\t51820\toff\nPUBKEY7xxxxxxxxxxxx\t(none)\t1.2.3.4:5\t10.66.0.8/32\t" + itoa(time.Now().Unix()) + "\t" + itoa(rx) + "\t0\t25\n")
	}
	r.Outputs["wg show vsl2 dump"] = dump(0)
	a.CollectOnce(ctx) // baseline
	r.Outputs["wg show vsl2 dump"] = dump(600)
	a.watch.close = true
	if a.leaseWatch(ctx) { // reads 600 pending (cached)
		t.Fatal("600 of 1000: no hold yet")
	}
	a.CollectOnce(ctx) // 600 now in cum, baseline moved
	a.watch.close = false
	a.watch.tick = 1 // a tick that would reuse the cached WireGuard read
	if a.leaseWatch(ctx) {
		t.Fatal("cached WireGuard bytes counted again after the collection")
	}
}

// Regression (rc.8, real nodes): on a hold the connections were closed
// before the user left xray (full apply, hundreds of ms), so a reconnecting
// client got back in. The user is removed live first, then kicked.
func TestHoldRemovesLiveBeforeKick(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 10}})
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Down: 20}}, nil, time.Now())
	n := len(r.Calls)
	a.evalHolds(ctx)
	rmu, wg, kill := -1, -1, -1
	for i, c := range r.Calls[n:] {
		switch {
		case rmu < 0 && strings.Contains(c, " api rmu ") && strings.Contains(c, "u7."):
			rmu = i
		case wg < 0 && strings.HasPrefix(c, "wg set vsl2 peer PUBKEY7xxxxxxxxxxxx remove"):
			wg = i
		case kill < 0 && strings.HasPrefix(c, "ss -K"):
			kill = i
		}
	}
	if rmu < 0 || wg < 0 {
		t.Fatalf("held user not removed live (rmu %d, wg %d):\n%s", rmu, wg, strings.Join(r.Calls[n:], "\n"))
	}
	if kill >= 0 && (kill < rmu || kill < wg) {
		t.Fatal("connections closed before the user left xray/WireGuard")
	}
	for _, c := range r.Calls[n:] {
		if c == "systemctl restart vaslid-xray" {
			t.Fatal("the repeated removal in the full apply restarted xray")
		}
	}
}

// Far from every ceiling the watch reads every 500 ms (CPU with thousands of
// users); a small lease or a user close to its ceiling keeps it at 100 ms.
func TestLeaseWatchAdaptiveInterval(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	peeks := func(limit int64, ticks int) int {
		a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: limit}})
		a.watch = leaseWatcher{}
		a.watchFull.Store(false)
		n := len(r.Calls)
		for i := 0; i < ticks; i++ {
			a.watch.cliAt = time.Time{}
			a.leaseWatch(ctx)
		}
		c := 0
		for _, x := range r.Calls[n:] {
			if strings.Contains(x, " api statsquery ") {
				c++
			}
		}
		return c
	}
	if n := peeks(1<<40, 10); n != 3 {
		t.Fatalf("far from the ceiling: %d reads in 10 ticks (want 3: the first, then every 500 ms)", n)
	}
	if n := peeks(1<<20, 10); n != 10 {
		t.Fatalf("small lease: %d reads in 10 ticks (want 10, every 100 ms)", n)
	}
}

// Counter reports carry only users with something to say (real load test:
// 5000 unchanged users per node were rewritten by the panel every poll).
func TestCountersReportOnlyChangedUsers(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	old := time.Now().Add(-time.Minute)
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Down: 10}, {UserID: 8, Protocol: "vless", Down: 10}}, nil, old)
	a.journal.Record([]contract.UsageEntry{{UserID: 9, Protocol: "vless", Down: 10}}, nil, time.Now())
	a.mu.Lock()
	a.held[8] = true
	a.mu.Unlock()
	c := a.counters()
	if _, ok := c[7]; ok {
		t.Fatal("idle, unchanged user reported")
	}
	if !c[8].Held || c[9].Cum != 10 {
		t.Fatalf("held or changed user missing: %+v", c)
	}
}

// A new ceiling forces a full read on the next tick, so a user given a small
// raise is watched every 100 ms at once (not after up to 500 ms).
func TestNewCeilingForcesFullRead(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1 << 40}})
	a.watch = leaseWatcher{}
	a.watch.cliAt = time.Time{}
	a.leaseWatch(ctx) // first full read
	a.watch.cliAt = time.Time{}
	n := len(r.Calls)
	a.leaseWatch(ctx) // tick 2: far from the ceiling, no read
	if len(r.Calls) != n {
		t.Fatal("read although far from every ceiling")
	}
	a.SetPolicy(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 1 << 41}})
	a.watch.cliAt = time.Time{}
	n = len(r.Calls)
	a.leaseWatch(ctx)
	read := false
	for _, c := range r.Calls[n:] {
		read = read || strings.Contains(c, " api statsquery ")
	}
	if !read {
		t.Fatal("a new ceiling did not force a full read")
	}
}

// A lowered ceiling below what the node has counted (bytes not collected yet
// included) is answered with the counted value, on every push of that
// ceiling, so the panel never hands those bytes to another node.
func TestLoweredLeaseReportsCounted(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	if c, err := a.SetPolicyCounted(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}}); err != nil || c != nil {
		t.Fatalf("nothing counted yet: %v %v", c, err)
	}
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Down: 300}}, nil, time.Now())
	// 300 more bytes counted by xray but not collected yet
	reset := filepath.Join(a.Cfg.BinDir, "xray") + " api statsquery --server=127.0.0.1:" + strconv.Itoa(XrayAPIPort) + " -pattern user>>> -reset"
	r.Outputs[reset] = []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>downlink","value":300}]}`)
	c, err := a.SetPolicyCounted(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 400}})
	if err != nil || c[7] != 600 {
		t.Fatalf("lowered to 400 after 600 counted: reported %v %v", c, err)
	}
	if !a.isHeld(7) {
		t.Fatal("user over its lowered ceiling not held")
	}
	delete(r.Outputs, reset)
	if c, _ := a.SetPolicyCounted(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 400}}); c[7] != 600 {
		t.Fatalf("a repeated push must report the counter again: %v", c)
	}
	if c, _ := a.SetPolicyCounted(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 5000}}); c != nil {
		t.Fatalf("raised above the counter: nothing to report, got %v", c)
	}
	if c, _ := a.SetPolicyCounted(ctx, contract.Policy{Epoch: "other", ByteLimits: map[int64]int64{7: 1}}); c != nil {
		t.Fatalf("another epoch's ceilings are ignored, got %v", c)
	}
}

// A user found over its ceiling in the uncollected counters is held before
// the collection runs, stays held until the collection has recorded the
// bytes, and is released by the collection if the bytes are not there.
func TestLeaseWatchHoldsBeforeCollecting(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}})
	xray := filepath.Join(a.Cfg.BinDir, "xray")
	peek := xray + " api statsquery --server=127.0.0.1:" + strconv.Itoa(XrayAPIPort) + " -pattern user>>>"
	r.Outputs[peek] = []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>downlink","value":1200}]}`)
	a.watch.close = true
	a.watch.cliAt = time.Time{}
	if !a.leaseWatch(ctx) {
		t.Fatal("not detected")
	}
	a.evalHolds(ctx)
	if !a.isHeld(7) {
		t.Fatal("the watch's hit must hold before the collection")
	}
	a.SetPolicy(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 1000, 8: 50}}) // an unrelated push re-evaluates
	if !a.isHeld(7) {
		t.Fatal("a policy push before the collection released the pre-held user")
	}
	// the collection finds nothing (counters gone, e.g. xray restarted): released
	delete(r.Outputs, peek) // (prefix of the collection's -reset query too)
	if err := a.CollectOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if a.isHeld(7) {
		t.Fatal("a pre-hold must not outlive the collection that did not confirm it")
	}
}

// A user whose connection is newer than the last collection (not in its
// sessions) still has its open xray connections closed on a hold: the IPs
// come from xray itself, read before the user leaves the inbound (real test
// dev.102: +760 MiB on 500 MiB, the connections ran on until the panel's kick).
func TestHoldClosesConnectionsNewerThanTheLastCollection(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	asked := []string{}
	old := xrayOnlineIPs
	xrayOnlineIPs = func(_ context.Context, _ int, email string) (map[string]int64, error) {
		asked = append(asked, email)
		if strings.HasPrefix(email, "u7.") {
			return map[string]int64{"203.0.113.9": time.Now().Unix()}, nil
		}
		return nil, nil
	}
	t.Cleanup(func() { xrayOnlineIPs = old })
	a.mu.Lock()
	a.lastSess = nil // the last collection did not see the connection yet
	a.mu.Unlock()
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}})
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Down: 2000}}, nil, time.Now())
	n := len(r.Calls)
	a.evalHolds(ctx)
	if !a.isHeld(7) {
		t.Fatal("not held")
	}
	killed := false
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K -t dst 203.0.113.9 ") {
			killed = true
		}
	}
	if !killed {
		t.Fatalf("live connection of the held user not closed (asked xray for %v)", asked)
	}
	for _, e := range asked {
		if !strings.HasPrefix(e, "u7.") {
			t.Fatalf("asked xray about another user: %s", e)
		}
	}
}

// The lease watch (agent loop) and a collection started by a policy push
// (HTTP handler) run concurrently on a real node; the WireGuard baselines
// they share must not race (rc.13: concurrent map read and map write).
// Run with -race.
func TestLeaseWatchAndPolicyCollectionDoNotRace(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	st := sampleState()
	if len(st.WireGuard) == 0 {
		t.Skip("sample state has no WireGuard")
	}
	iface := WGIface(st.WireGuard[0].CoreID)
	r.Outputs["wg show "+iface] = []byte("p\tq\t51820\toff\n")
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1 << 40}})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			// lowered each time: the push collects
			a.SetPolicyCounted(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: int64(1<<40) - int64(i)}})
		}
	}()
	for i := 0; i < 200; i++ {
		a.watch.pending = nil // force full reads (WireGuard included)
		a.leaseWatch(ctx)
	}
	<-done
}

// A user removed from xray by a new state (deleted, disabled, expired) has
// its open connections closed at the apply: removing it from the inbound
// alone leaves them running. Only users that are online are asked for IPs.
func TestXrayRemovalClosesOpenConnections(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	st.Xray.Inbounds[0].Users = append(st.Xray.Inbounds[0].Users, contract.XrayUser{UserID: 8, UUID: "uuid-8"}, contract.XrayUser{UserID: 9, UUID: "uuid-9"})
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	proto := st.Xray.Inbounds[0].Protocol
	oldU, oldI := xrayOnlineUsers, xrayOnlineIPs
	t.Cleanup(func() { xrayOnlineUsers, xrayOnlineIPs = oldU, oldI })
	xrayOnlineUsers = func(context.Context, int) ([]string, error) {
		return []string{contract.XrayEmail(7, proto), contract.XrayEmail(8, proto)}, nil
	}
	var asked []string
	xrayOnlineIPs = func(_ context.Context, _ int, email string) (map[string]int64, error) {
		asked = append(asked, email)
		if email == contract.XrayEmail(7, proto) {
			return map[string]int64{"203.0.113.7": 1}, nil
		}
		return map[string]int64{"203.0.113.8": 1}, nil
	}
	st2 := sampleState() // users 8 and 9 removed; 7 stays
	st2.Revision = st.Revision + 1
	n := len(r.Calls)
	if err := a.Apply(ctx, st2); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	var killed8, killed7, restarted bool
	for _, c := range r.Calls[n:] {
		killed8 = killed8 || strings.HasPrefix(c, "ss -K -t dst 203.0.113.8 ")
		killed7 = killed7 || strings.HasPrefix(c, "ss -K -t dst 203.0.113.7 ")
		restarted = restarted || c == "systemctl restart vaslid-xray"
	}
	if restarted {
		t.Skip("apply restarted xray (closes every connection anyway)")
	}
	if !killed8 {
		t.Fatalf("open connection of removed user 8 not closed: %v", r.Calls[n:])
	}
	if killed7 {
		t.Fatal("a user that stays was cut")
	}
	for _, e := range asked {
		if e != contract.XrayEmail(8, proto) {
			t.Fatalf("asked for IPs of %s (offline user 9 or a user that stays)", e)
		}
	}
}

// Sessions of users the node no longer serves at all are ended at the next
// collection; sessions of served (also held) users are left alone here.
func TestSweepRevokedEndsSessionsOfUnservedUsers(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	n := len(r.Calls)
	a.sweepRevoked(ctx, []contract.Session{
		{UserID: 7, Protocol: contract.ProtoIKEv2, DeviceKey: "ike:1"},
		{UserID: 7, Protocol: contract.ProtoL2TP, DeviceKey: "ppp:x"},
	})
	if len(r.Calls) != n {
		t.Fatalf("served user kicked: %v", r.Calls[n:])
	}
	a.sweepRevoked(ctx, []contract.Session{
		{UserID: 42, Protocol: contract.ProtoIKEv2, DeviceKey: "ike:2"},
		{UserID: 42, Protocol: contract.ProtoPPTP, DeviceKey: "ppp:y"},
	})
	lists := 0
	for _, c := range r.Calls[n:] {
		if c == "swanctl --list-sas" {
			lists++
		}
	}
	if lists != 1 {
		t.Fatalf("unserved user 42 must be kicked once (got %d kicks): %v", lists, r.Calls[n:])
	}
}

// Landing: a user whose lease ends within ~0.5 s at its rate is read every
// 25 ms (targeted, only that user) and pre-held as soon as the uncollected
// bytes reach the ceiling; users far from their ceiling are not read.
func TestLeaseLandingReadsOnlyEndingUsers(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 100 << 20, 8: 100 << 30}})
	var reads [][]string
	pend := int64(90 << 20)
	old := xrayQueryPatterns
	t.Cleanup(func() { xrayQueryPatterns = old })
	xrayQueryPatterns = func(_ context.Context, _ int, pats []string) (map[string]int64, error) {
		reads = append(reads, pats)
		return map[string]int64{"user>>>u7.vless>>>traffic>>>downlink": pend}, nil
	}
	w := &a.watch
	w.closeSet = map[int64]bool{7: true, 8: true}
	w.rate = map[int64]float64{7: 100 << 20, 8: 1 << 20} // 7: 10 MiB left at 100 MiB/s
	_, cum, lim := a.journal.CumSnapshot()
	w.landSet = a.landing(lim, cum, map[int64]bool{}, map[int64]int64{7: pend})
	if !w.landSet[7] || w.landSet[8] {
		t.Fatalf("landing set %v (want only 7)", w.landSet)
	}
	if a.leaseLand(ctx) {
		t.Fatal("90 of 100 MiB: no hit yet")
	}
	if len(reads) != 1 || len(reads[0]) != 1 || !strings.Contains(reads[0][0], "u7.") {
		t.Fatalf("landing must read user 7 only: %v", reads)
	}
	pend = 101 << 20
	if !a.leaseLand(ctx) {
		t.Fatal("ceiling passed during landing but not detected")
	}
	a.evalHolds(ctx)
	if !a.isHeld(7) {
		t.Fatal("landing hit did not hold the user")
	}
}

// With the kernel quota covering the user, an exhausted lease first only
// stalls the user (no removal, no kick) while the panel is asked; a raise
// within leaseSoftHold ends the stall, no raise holds the user as before.
func TestSoftHoldWithKernelQuota(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	a.kq.K = &fakeKQ{q: map[string][2]uint64{"u7": {2000, 0}}}
	a.kq.loaded, a.kq.have = true, map[string]uint64{"u7": 2000}
	a.kq.start, a.kq.armed = map[string]bool{}, map[int64]kqArm{}
	epoch, _, _ := a.journal.CumSnapshot()
	if err := a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 1000}}); err != nil {
		t.Fatal(err)
	}
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Up: 100, Down: 950}}, nil, time.Now())
	n := len(r.Calls)
	a.evalHolds(ctx)
	if a.isHeld(7) {
		t.Fatal("covered user taken out at once (no soft hold)")
	}
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") || strings.Contains(c, "/kick") {
			t.Fatalf("soft hold closed connections: %s", c)
		}
	}
	if a.softHoldDue() {
		t.Fatal("soft hold due at once")
	}
	// the panel raises the lease: the stall ends, nothing was cut
	if err := a.SetPolicy(ctx, contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 5000}}); err != nil {
		t.Fatal(err)
	}
	a.evalHolds(ctx)
	if a.isHeld(7) || len(a.softHeld) != 0 {
		t.Fatalf("raised lease: held %v soft %v", a.isHeld(7), a.softHeld)
	}
	// spent again and no raise within leaseSoftHold: held as before
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "vless", Down: 4000}}, nil, time.Now())
	a.evalHolds(ctx)
	if a.isHeld(7) {
		t.Fatal("held before the soft hold ran out")
	}
	a.mu.Lock()
	a.softHeld[7] = time.Now().Add(-leaseSoftHold)
	a.mu.Unlock()
	if !a.softHoldDue() {
		t.Fatal("expired soft hold not due")
	}
	a.evalHolds(ctx)
	if !a.isHeld(7) {
		t.Fatal("no raise within the soft hold: user not held")
	}
}
