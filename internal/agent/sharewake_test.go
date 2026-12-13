package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// V-20: a user with a shared cap who starts using the node's share wakes the
// panel once (transition), not on every sample; a user at their full cap
// on this node, or below the share, does not wake it. The counters carry
// the rate of the last second for users with a share.
func TestSharedSpeedWake(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	st.SpeedLimits = map[int64]int{7: 40, 8: 40}
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	// 7: 2 Mbit/s share of 40; 8: the whole cap on this node
	if err := a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, SpeedMbps: map[int64]int{7: 2, 8: 40}}); err != nil {
		t.Fatal(err)
	}
	var b7, b8 int64
	old := xrayQueryPatterns
	t.Cleanup(func() { xrayQueryPatterns = old })
	xrayQueryPatterns = func(_ context.Context, _ int, pats []string) (map[string]int64, error) {
		return map[string]int64{"user>>>u7.vless>>>traffic>>>downlink": b7, "user>>>u8.vless>>>traffic>>>downlink": b8}, nil
	}
	gen := func() int64 { g, _, _ := a.want.snapshot(); return g }
	step := func(add int64) {
		a.share.at = a.share.at.Add(-time.Second) // one second between samples
		b7 += add
		b8 += 5_000_000 // 40 Mbit/s: at the full cap, never wakes
		a.sharedSpeedCheck(ctx)
	}
	g0 := gen()
	a.sharedSpeedCheck(ctx) // first sample: no rate yet
	step(50_000)            // 0.4 Mbit/s: below 60 % of 2
	if gen() != g0 {
		t.Fatal("woke below the share")
	}
	step(250_000) // 2 Mbit/s: uses the share
	if gen() != g0+1 {
		t.Fatalf("no wake when the share is used (gen %d)", gen()-g0)
	}
	a.mu.Lock()
	r7 := a.rates[7]
	a.mu.Unlock()
	if r7 < 200_000 {
		t.Fatalf("the panel must read the rate of the last second: %d B/s", r7)
	}
	// the panel reads the last second's rate for both users (not the
	// collection's average)
	if c := a.counters(); c[7].Rate < 200_000 || c[8].Rate < 4_000_000 {
		t.Fatalf("counters must carry the fresh rates: %+v %+v", c[7], c[8])
	}
	step(250_000) // still saturated: no new wake
	step(250_000)
	if gen() != g0+1 {
		t.Fatalf("woke again while saturated (gen %d)", gen()-g0)
	}
	step(0) // idle, then saturated again within 10 s: no wake
	step(250_000)
	if gen() != g0+1 {
		t.Fatal("woke again within shareWakeEvery")
	}
	a.share.woke[7] = time.Now().Add(-shareWakeEvery)
	step(0)
	step(250_000)
	if gen() != g0+2 {
		t.Fatal("no wake for a new start after shareWakeEvery")
	}
}
