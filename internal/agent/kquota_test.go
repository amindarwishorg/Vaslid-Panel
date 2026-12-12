package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// fakeKQ is an in-memory kernel: name -> (threshold, used).
type fakeKQ struct {
	q    map[string][2]uint64
	sets int
}

func (f *fakeKQ) Quotas() (map[string][2]uint64, error) {
	out := map[string][2]uint64{}
	for k, v := range f.q {
		out[k] = v
	}
	return out, nil
}

func (f *fakeKQ) SetOver(over map[string]uint64) error {
	f.sets++
	for k, v := range over {
		c := f.q[k]
		f.q[k] = [2]uint64{v, c[1]} // the counter is kept
	}
	return nil
}

// recRunner records commands and, for "nft -f", mirrors created quota
// objects into the fake kernel.
type kqRunner struct {
	calls []string
	k     *fakeKQ
	files []string
}

func (r *kqRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return nil, nil
}

func TestKQuotaRenderMapsEveryPlane(t *testing.T) {
	m := KQMap{
		Users:   map[int64]bool{7: true, 8: true, 9: true},
		Xray:    map[int64]bool{7: true, 8: true, 99: true}, // 99 has no lease: no element
		Tunnel:  map[string]int64{"10.66.0.2": 7, "10.73.0.3": 8, "bad": 7, "fd00::1": 7},
		PPP:     map[string]int64{"ppp0": 9, "ppp1;drop": 9},
		Hy:      map[string]int64{"203.0.113.5:40000": 7, "[2001:db8::5]:40001": 8, "203.0.113.6:99999": 7},
		HyPorts: []int{8443, 0},
	}
	s := RenderKQuotaSync(map[string]uint64{"u7": 5000, "u42": 10}, m, map[int64]uint64{8: 123456, 9: 1})
	for _, want := range []string{
		"add table inet vaslid_quota",
		"add map inet vaslid_quota xm { type mark : quota; }",
		"flush chain inet vaslid_quota qout",
		"add rule inet vaslid_quota qout meta mark @xs ct mark set meta mark",
		"add rule inet vaslid_quota qin quota name ct mark map @xm drop",
		"add rule inet vaslid_quota qfwd quota name ip daddr map @t4 drop",
		"delete quota inet vaslid_quota u42", // no lease any more
		"add quota inet vaslid_quota u8 { over 123456 bytes }",
		"add quota inet vaslid_quota u9 { over 1 bytes }",
		`add element inet vaslid_quota xm { 0x10000007 : "u7" }`,
		`add element inet vaslid_quota t4 { 10.66.0.2 : "u7" }`,
		`add element inet vaslid_quota t4 { 10.73.0.3 : "u8" }`,
		`add element inet vaslid_quota pi { "ppp0" : "u9" }`,
		`add element inet vaslid_quota h4 { 203.0.113.5 . 40000 : "u7" }`,
		`add element inet vaslid_quota h6 { 2001:db8::5 . 40001 : "u8" }`,
		"add element inet vaslid_quota hp { 8443 }",
	} {
		if !strings.Contains(s, want+"\n") {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	for _, bad := range []string{"u7 { over", "0x10000063", "bad", "fd00::1", "ppp1;drop", "99999", "hp { 0 }"} {
		if strings.Contains(s, bad) {
			t.Errorf("rendered %q:\n%s", bad, s)
		}
	}
	// objects of removed users are deleted after their elements were flushed
	if strings.Index(s, "flush map inet vaslid_quota xm") > strings.Index(s, "delete quota inet vaslid_quota u42") {
		t.Error("an object is deleted before the maps referencing it are flushed")
	}
}

func al(allowed, engine int64) map[int64]KQAllow {
	return map[int64]KQAllow{7: {Allowed: allowed, Engine: engine}}
}

func TestKQuotaThresholdsMoveNeverReset(t *testing.T) {
	k := &fakeKQ{q: map[string][2]uint64{}}
	r := &kqRunner{k: k}
	now := time.Unix(1000, 0)
	kq := &KQuota{Runner: r, TmpDir: t.TempDir(), K: k, now: func() time.Time { return now }}
	m := KQMap{Users: map[int64]bool{7: true}, Xray: map[int64]bool{7: true}}
	init := KQInitial(100<<20, kqRatioInit)
	if err := kq.Sync(context.Background(), m, map[int64]uint64{7: init}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 1 || !strings.HasPrefix(r.calls[0], "nft -f ") {
		t.Fatalf("calls %v", r.calls)
	}
	// unchanged mapping: no nft process
	kq.Sync(context.Background(), m, map[int64]uint64{7: init})
	if len(r.calls) != 1 {
		t.Fatalf("unchanged mapping ran nft again: %v", r.calls)
	}
	if want := kqThreshold(0, 100<<20, kqRatioInit); init != want {
		t.Fatalf("initial threshold %d, want %d", init, want)
	}
	// first arm (never armed): from the kernel's counter
	k.q["u7"] = [2]uint64{init, 0}
	kq.Arm(al(100<<20, 0), nil)
	sets := k.sets
	// 20 MiB used: allowance 80 MiB > 3/4 of 100: no move
	k.q["u7"] = [2]uint64{k.q["u7"][0], 20 << 20}
	kq.Arm(al(80<<20, 20<<20), nil)
	if k.sets != sets {
		t.Fatal("moved a threshold without need")
	}
	// allowance below 3/4: moved from the kernel's counter with the
	// measured ratio (kernel 62 MiB for 60 MiB engine), counter kept
	k.q["u7"] = [2]uint64{k.q["u7"][0], 62 << 20}
	kq.Arm(al(40<<20, 60<<20), nil)
	got := k.q["u7"]
	ratio := float64(62<<20) / float64(60<<20)
	if want := kqThreshold(62<<20, 40<<20, ratio); got[0] != want || got[1] != 62<<20 {
		t.Fatalf("threshold %v, want over %d with the counter kept", got, want)
	}
	// the bound near the end: allowance 1 MiB -> threshold within margin
	k.q["u7"] = [2]uint64{got[0], 101 << 20}
	kq.Arm(al(1<<20, 99<<20), nil)
	if over := k.q["u7"][0] - (101 << 20); over > kqThreshold(0, 1<<20, 1.04) || over < 1<<20 {
		t.Fatalf("final room %d bytes for a 1 MiB allowance", over)
	}
	// a raise of the lease (force) moves it up at once
	low := k.q["u7"][0]
	kq.Arm(al(300<<20, 99<<20), map[int64]bool{7: true})
	if k.q["u7"][0] <= low {
		t.Fatal("a raised lease did not raise the threshold")
	}
	// refresh after kqRefresh even without change
	now = now.Add(kqRefresh)
	sets = k.sets
	k.q["u7"] = [2]uint64{k.q["u7"][0], 102 << 20}
	kq.Arm(al(299<<20, 100<<20), nil)
	if k.sets == sets {
		t.Fatal("no refresh after kqRefresh")
	}
}

// The kernel never cuts before the engine's ceiling: with the kernel
// counting 3% more than the engine, a transfer that spends the allowance in
// many small reads stays under every threshold until the engine's ceiling.
func TestKQuotaNoEarlyCut(t *testing.T) {
	k := &fakeKQ{q: map[string][2]uint64{}}
	kq := &KQuota{Runner: &kqRunner{k: k}, TmpDir: t.TempDir(), K: k}
	m := KQMap{Users: map[int64]bool{7: true}, Xray: map[int64]bool{7: true}}
	const ceiling = 500 << 20
	kq.Sync(context.Background(), m, map[int64]uint64{7: KQInitial(ceiling, kqRatioInit)})
	k.q["u7"] = [2]uint64{KQInitial(ceiling, kqRatioInit), 0}
	var engine int64
	for engine < ceiling {
		step := int64(3 << 20)
		if engine+step > ceiling {
			step = ceiling - engine
		}
		engine += step
		used := uint64(float64(engine) * 1.03)
		if used > k.q["u7"][0] {
			t.Fatalf("kernel would cut at engine %d of %d (used %d > %d)", engine, ceiling, used, k.q["u7"][0])
		}
		k.q["u7"] = [2]uint64{k.q["u7"][0], used}
		kq.Arm(al(ceiling-engine, engine), nil)
	}
	// at the ceiling: the remaining room is the margin + slack, not MBs
	if room := k.q["u7"][0] - k.q["u7"][1]; room > kqSlack+(1<<20) {
		t.Fatalf("room %d bytes after the ceiling", room)
	}
}

func TestKQuotaKeepsKernelCountAcrossAgentRestart(t *testing.T) {
	// the agent was down: the kernel object passed 90 of 100 MiB while the
	// journal (engine) knows only 50; the first threshold after the start
	// keeps the lower of the two
	k := &fakeKQ{q: map[string][2]uint64{"u7": {100 << 20, 90 << 20}}}
	kq := &KQuota{Runner: &kqRunner{k: k}, TmpDir: t.TempDir(), K: k}
	m := KQMap{Users: map[int64]bool{7: true}, Xray: map[int64]bool{7: true}}
	kq.Sync(context.Background(), m, map[int64]uint64{7: KQInitial(50<<20, kqRatioInit)})
	kq.Arm(al(50<<20, 50<<20), nil)
	if got := k.q["u7"][0]; got != 100<<20 {
		t.Fatalf("threshold after restart %d, want the old 100 MiB (lower than 90 + 50 MiB)", got)
	}
	// afterwards thresholds follow the engine again
	kq.Arm(al(4<<20, 96<<20), nil)
	if got := k.q["u7"][0]; got != kqThreshold(90<<20, 4<<20, kqRatioInit) {
		t.Fatalf("threshold %d", got)
	}
}

func TestKQuotaHysteriaMargin(t *testing.T) {
	// threshold = used + allowed × ratio × (1 + margin) + slack
	if got, want := kqThreshold(5000, 1000, 1.0), uint64(5000+1020+kqSlack); got != want {
		t.Fatalf("threshold %d, want %d", got, want)
	}
	if KQInitial(10<<20, kqRatioInitHy) <= KQInitial(10<<20, kqRatioInit) {
		t.Fatal("Hysteria2 flows need the larger initial ratio")
	}
	if KQInitial(-5, kqRatioInit) != kqSlack {
		t.Fatal("a spent lease must leave only the slack")
	}
	if kqRatioOf(0.5, kqRatioInit) != kqRatioMin || kqRatioOf(9, kqRatioInit) != kqRatioMax || kqRatioOf(0.98, kqRatioInit) != 0.98 {
		t.Fatal("measured ratio not bounded to [min, max]")
	}
}

func TestKQuotaOffWithoutKernel(t *testing.T) {
	r := &kqRunner{}
	kq := &KQuota{Runner: r, TmpDir: t.TempDir()}
	if kq.Active() {
		t.Fatal("active without a kernel")
	}
	if err := kq.Sync(context.Background(), KQMap{Users: map[int64]bool{1: true}}, nil); err != nil || len(r.calls) != 0 {
		t.Fatalf("inactive quota ran %v (%v)", r.calls, err)
	}
	kq.Arm(map[int64]KQAllow{1: {Allowed: 5}}, nil)
}

func TestXrayMarksFollowLeasesWithKernelQuota(t *testing.T) {
	a, _ := testAgent(t)
	st := sampleState()
	epoch, _, _ := a.journal.CumSnapshot()
	if _, _, err := a.journal.ApplyPolicy(contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 1 << 30, 8: 1 << 30}}); err != nil {
		t.Fatal(err)
	}
	if m := a.xrayMarks(st); len(m) != len(st.SpeedLimits) {
		t.Fatalf("without the kernel quota only speed-limited users are marked: %v", m)
	}
	a.kq.K = &fakeKQ{q: map[string][2]uint64{}}
	m := a.xrayMarks(st)
	if _, ok := m[8]; !ok {
		t.Fatalf("leased user 8 not marked: %v", m)
	}
	for uid, v := range st.SpeedLimits {
		if m[uid] != v {
			t.Fatalf("speed limit of %d changed: %v", uid, m)
		}
	}
}

// A move right after a lease change misses uncollected bytes (Inexact): it
// must not become the ratio baseline, or the next measured ratio comes out
// too low and the threshold cuts before the engine's ceiling.
func TestKQuotaInexactMoveKeepsRatioBaseline(t *testing.T) {
	k := &fakeKQ{q: map[string][2]uint64{}}
	kq := &KQuota{Runner: &kqRunner{k: k}, TmpDir: t.TempDir(), K: k}
	m := KQMap{Users: map[int64]bool{7: true}, Xray: map[int64]bool{7: true}}
	kq.Sync(context.Background(), m, map[int64]uint64{7: KQInitial(200<<20, kqRatioInit)})
	k.q["u7"] = [2]uint64{KQInitial(200<<20, kqRatioInit), 0}
	kq.Arm(al(200<<20, 0), nil)
	// lease raised while 50 MiB were uncollected: engine seen 10, real 60
	k.q["u7"] = [2]uint64{k.q["u7"][0], 62 << 20}
	kq.Arm(map[int64]KQAllow{7: {Allowed: 290 << 20, Engine: 10 << 20, Inexact: true}}, map[int64]bool{7: true})
	// next exact read: engine 100 MiB, kernel 103 (ratio 1.03)
	k.q["u7"] = [2]uint64{k.q["u7"][0], 103 << 20}
	kq.Arm(al(200<<20, 100<<20), map[int64]bool{7: true})
	if r := kq.armed[7].ratio; r < 1.029 || r > 1.031 {
		t.Fatalf("ratio %.4f measured from the inexact baseline, want 1.03", r)
	}
}

// Regression (real node, dev.191): a new object got the engine baseline 0
// while the journal's total was 42 GB, so the measured ratio was 0.03.
func TestKQuotaNewObjectHasNoEngineBaseline(t *testing.T) {
	k := &fakeKQ{q: map[string][2]uint64{}}
	kq := &KQuota{Runner: &kqRunner{k: k}, TmpDir: t.TempDir(), K: k}
	m := KQMap{Users: map[int64]bool{7: true}, Xray: map[int64]bool{7: true}}
	kq.Sync(context.Background(), m, map[int64]uint64{7: KQInitial(1<<30, kqRatioInit)})
	k.q["u7"] = [2]uint64{KQInitial(1<<30, kqRatioInit), 0}
	const total = 42 << 30 // the journal's total before this lease
	kq.Arm(map[int64]KQAllow{7: {Allowed: 1 << 30, Engine: total}}, map[int64]bool{7: true})
	k.q["u7"] = [2]uint64{k.q["u7"][0], 505 << 20}
	kq.Arm(map[int64]KQAllow{7: {Allowed: 524 << 20, Engine: total + 500<<20}}, nil)
	if r := kq.armed[7].ratio; r < 1.009 || r > 1.011 {
		t.Fatalf("ratio %.4f, want 1.01", r)
	}
}

// IKEv2/XAuth/L2TP/PPTP are not peeked by the lease watch: a burst inside
// one collection interval is stopped by the kernel threshold alone. Their
// engine counters count the same inner packets as the kernel (measured
// 0.993), so a user only on those planes starts at ratio 1 (bound 2 % +
// slack); real node, dev.257: IKEv2, 96 MiB lease, +3.77 MiB with 1.05.
// A live xray connection or a Hysteria2 client of the same user keeps the
// larger ratio.
func TestKQuotaKernelPlanesStartAtRatioOne(t *testing.T) {
	a, _ := testAgent(t)
	epoch, _, _ := a.journal.CumSnapshot()
	if _, _, err := a.journal.ApplyPolicy(contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 96 << 20, 8: 96 << 20, 9: 96 << 20}}); err != nil {
		t.Fatal(err)
	}
	live := a.Cfg.sys(PPPLiveDir)
	os.MkdirAll(live, 0o755)
	for i, u := range []string{"u7", "u8", "u9"} {
		ifc := fmt.Sprintf("ppp%d", i)
		os.WriteFile(filepath.Join(live, ifc+".json"), []byte(`{"iface":"`+ifc+`","user":"`+u+`","param":"vaslid-l2tp","start":5,"pid":"7`+fmt.Sprint(i)+`"}`), 0o644)
		os.MkdirAll(filepath.Join(a.ppp.SysNet, ifc), 0o755)
	}
	a.xconn.conns["203.0.113.8|40000"] = xrayConn{uid: 8, seen: time.Now()}
	a.hyClients[9] = map[string]hyClient{"203.0.113.9:4000": {}}
	m, allowed := a.kqMapFor(context.Background(), &contract.NodeState{})
	if !m.Kernel[7] || m.Kernel[8] || m.Kernel[9] {
		t.Fatalf("kernel-plane users %v, want only 7 (8 has an xray connection, 9 a Hysteria2 client)", m.Kernel)
	}
	got := KQInitial(allowed[7], kqInitRatio(false, m.Kernel[7]))
	if bound := uint64(96<<20)*102/100 + kqSlack; got > bound {
		t.Fatalf("threshold %d above 2 %% + slack (%d)", got, bound)
	}
	if KQInitial(allowed[8], kqInitRatio(false, m.Kernel[8])) <= got || kqInitRatio(true, true) != kqRatioInitHy {
		t.Fatal("xray and Hysteria2 users keep their larger initial ratio")
	}
}

// The lease usually arrives before the IKEv2 SA or ppp session is up: the
// threshold was set with 1.05, and the burst after the SA came up passed it
// by 4.5 MiB (real node, dev.258). A user whose initial ratio changes is
// re-armed at the next watch read.
func TestKQuotaRearmsWhenKernelPlaneSessionComesUp(t *testing.T) {
	a, _ := testAgent(t)
	a.kq.K = &fakeKQ{q: map[string][2]uint64{}}
	epoch, _, _ := a.journal.CumSnapshot()
	if _, _, err := a.journal.ApplyPolicy(contract.Policy{Epoch: epoch, ByteLimits: map[int64]int64{7: 96 << 20}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.kqSync(ctx, &contract.NodeState{}); err != nil {
		t.Fatal(err)
	}
	a.takeKQForce()
	live := a.Cfg.sys(PPPLiveDir)
	os.MkdirAll(live, 0o755)
	os.WriteFile(filepath.Join(live, "ppp0.json"), []byte(`{"iface":"ppp0","user":"u7","param":"vaslid-l2tp","start":5,"pid":"70"}`), 0o644)
	os.MkdirAll(filepath.Join(a.ppp.SysNet, "ppp0"), 0o755)
	if err := a.kqSync(ctx, &contract.NodeState{}); err != nil {
		t.Fatal(err)
	}
	if f := a.takeKQForce(); !f[7] {
		t.Fatalf("user 7's session came up: threshold must be re-armed, force %v", f)
	}
	if err := a.kqSync(ctx, &contract.NodeState{}); err != nil {
		t.Fatal(err)
	}
	if f := a.takeKQForce(); f[7] {
		t.Fatal("no change: no re-arm")
	}
}

// Real node (dev.259): an IKEv2 user was re-armed 40 MiB into a burst. Its
// engine total is read only by collections, so the allowance still was the
// whole lease, and anchored at the kernel counter of that moment the new
// threshold handed the 40 MiB out again (+38.6 MiB). A move while the
// engine total stands still keeps the anchor of the last move.
func TestKQuotaMoveWithoutEngineProgressKeepsAnchor(t *testing.T) {
	k := &fakeKQ{q: map[string][2]uint64{}}
	kq := &KQuota{Runner: &kqRunner{k: k}, TmpDir: t.TempDir(), K: k}
	m := KQMap{Users: map[int64]bool{7: true}, Kernel: map[int64]bool{7: true}}
	kq.Sync(context.Background(), m, map[int64]uint64{7: KQInitial(96<<20, kqRatioInitKern)})
	k.q["u7"] = [2]uint64{KQInitial(96<<20, kqRatioInitKern), 0}
	const engine = 5 << 30
	kq.Arm(map[int64]KQAllow{7: {Allowed: 96 << 20, Engine: engine}}, map[int64]bool{7: true})
	first := k.q["u7"][0]
	// 40 MiB pass the kernel; no collection yet: re-arm and 30 s refresh
	k.q["u7"] = [2]uint64{first, 40 << 20}
	kq.Arm(map[int64]KQAllow{7: {Allowed: 96 << 20, Engine: engine}}, map[int64]bool{7: true})
	kq.now = func() time.Time { return time.Now().Add(kqRefresh + time.Second) }
	kq.Arm(map[int64]KQAllow{7: {Allowed: 96 << 20, Engine: engine}}, nil)
	if got, bound := k.q["u7"][0], uint64(96<<20)*102/100+kqSlack; got > bound {
		t.Fatalf("threshold %d MiB after moves without engine progress, bound %d MiB", got>>20, bound>>20)
	}
	// the collection: engine +40 MiB, allowance 56 MiB, anchored at 40 MiB
	kq.Arm(map[int64]KQAllow{7: {Allowed: 56 << 20, Engine: engine + 40<<20}}, map[int64]bool{7: true})
	if got, bound := k.q["u7"][0], uint64(40<<20)+uint64(56<<20)*102/100+kqSlack; got > bound || got < 96<<20 {
		t.Fatalf("threshold %d after the collection, want ≤ %d and ≥ the lease", got, bound)
	}
	// with a ratio baseline (dev.260): the next burst passes 40 MiB before
	// a collection; a move then must neither re-anchor nor measure the
	// ratio from the kernel counter now (it came out 1.40)
	k.q["u7"] = [2]uint64{k.q["u7"][0], 80 << 20}
	kq.Arm(map[int64]KQAllow{7: {Allowed: 16 << 20, Engine: engine + 80<<20}}, map[int64]bool{7: true})
	kq.Arm(map[int64]KQAllow{7: {Allowed: 96 << 20, Engine: engine + 80<<20}}, map[int64]bool{7: true}) // raised
	k.q["u7"] = [2]uint64{k.q["u7"][0], 120 << 20}
	kq.Arm(map[int64]KQAllow{7: {Allowed: 96 << 20, Engine: engine + 80<<20}}, map[int64]bool{7: true})
	if got, bound := k.q["u7"][0], uint64(80<<20)+uint64(96<<20)*102/100+kqSlack; got > bound {
		t.Fatalf("threshold %d MiB mid-burst with a ratio baseline, bound %d MiB (ratio %.2f)", got>>20, bound>>20, kq.armed[7].ratio)
	}
}

// Real node (dev.261): XAuth measured a kernel/engine ratio of 0.98; with
// the ratio floored at 1 a burst over a 96 MiB lease passed it by 5 MiB of
// engine bytes (+2.72 MiB over the quota). A measured ratio below 1 is
// used: the engine's overshoot stays within 2 % of the allowance + slack.
func TestKQuotaRatioBelowOneBoundsEngineOvershoot(t *testing.T) {
	k := &fakeKQ{q: map[string][2]uint64{}}
	kq := &KQuota{Runner: &kqRunner{k: k}, TmpDir: t.TempDir(), K: k}
	m := KQMap{Users: map[int64]bool{7: true}, Kernel: map[int64]bool{7: true}}
	kq.Sync(context.Background(), m, map[int64]uint64{7: KQInitial(200<<20, kqRatioInitKern)})
	k.q["u7"] = [2]uint64{KQInitial(200<<20, kqRatioInitKern), 0}
	const e0 = 3 << 30
	kq.Arm(map[int64]KQAllow{7: {Allowed: 200 << 20, Engine: e0}}, map[int64]bool{7: true})
	// a collection: engine +100 MiB, kernel +98 MiB; 96 MiB left
	k.q["u7"] = [2]uint64{k.q["u7"][0], 98 << 20}
	kq.Arm(map[int64]KQAllow{7: {Allowed: 96 << 20, Engine: e0 + 100<<20}}, map[int64]bool{7: true})
	// one burst without a collection: the kernel stops at the threshold
	room := float64(k.q["u7"][0] - k.q["u7"][1])
	over := room/0.98 - float64(96<<20)
	if bound := float64(96<<20)*kqMargin + float64(kqSlack)/0.98 + 1; over > bound {
		t.Fatalf("engine passes the lease by %.2f MiB, bound %.2f MiB", over/(1<<20), bound/(1<<20))
	}
}
