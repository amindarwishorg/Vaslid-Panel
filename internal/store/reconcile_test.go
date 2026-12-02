package store

import (
	"context"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// A panel restored from a backup taken after batch 3 meets an agent whose
// journal the original panel acknowledged up to batch 6: the bytes of
// batches 4..6 are charged once, batch 7 by the normal ingest, and nothing
// is charged twice (v1.0.2).
func TestReconcileUsageGap(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	n, _ := s.CreateNode(ctx, NodeInput{Name: "n", Address: "n.example.com", AgentPort: 62050, UsageRatio: 1})
	u, _ := s.CreateUser(ctx, UserInput{Username: "gap_user", DataLimitGB: 100}, 0)
	v, _ := s.CreateUser(ctx, UserInput{Username: "idle_user", DataLimitGB: 100}, 0)
	w, _ := s.CreateUser(ctx, UserInput{Username: "old_user", DataLimitGB: 100}, 0)
	batch := func(seq, up, down int64) contract.UsageBatch {
		return contract.UsageBatch{Seq: seq, At: 1, Entries: []contract.UsageEntry{{UserID: u.ID, Protocol: "vless", Up: up, Down: down}}}
	}
	var cum int64
	for seq := int64(1); seq <= 3; seq++ {
		cum += 1000
		if _, err := s.IngestUsageCum(ctx, n.ID, "E1", []contract.UsageBatch{batch(seq, 100, 900)}, map[int64]int64{u.ID: cum}); err != nil {
			t.Fatal(err)
		}
	}
	// the counters the node reports are not the reference: one stale report
	// (as after a panel outage: the user was not active in the last 30 s)
	s.SaveCounters(ctx, n.ID, "E1", map[int64]contract.UserCounter{u.ID: {Cum: 0}, v.ID: {Cum: 5000}})
	// the backup is taken here; the original panel collects batches 4..6
	// (3 x 1000 bytes), then this database is restored
	cum += 3000
	b7 := batch(7, 200, 300)
	gap := map[int64]int64{u.ID: cum + 500, v.ID: 5000, w.ID: 9999}
	r, err := s.ReconcileUsageGap(ctx, n.ID, "E1", 6, gap, []contract.UsageBatch{b7})
	if err != nil {
		t.Fatal(err)
	}
	if r.Users != 1 || r.Bytes != 3000 {
		t.Fatalf("gap charge: %+v", r)
	}
	if _, err := s.IngestUsageCum(ctx, n.ID, "E1", []contract.UsageBatch{b7}, map[int64]int64{u.ID: cum + 500}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetUser(ctx, u.ID)
	if got.UsedBytes != 3000+3000+500 {
		t.Fatalf("used %d, want 6500", got.UsedBytes)
	}
	// repeated collections: the gap is closed
	if r, _ := s.ReconcileUsageGap(ctx, n.ID, "E1", 6, gap, nil); r.Users != 0 {
		t.Fatalf("charged twice: %+v", r)
	}
	// users without a reference (no batch charged by v1.0.2 yet) are never charged
	for _, id := range []int64{v.ID, w.ID} {
		if x, _ := s.GetUser(ctx, id); x.UsedBytes != 0 {
			t.Fatalf("user %d charged %d without a reference", id, x.UsedBytes)
		}
	}
	// another journal epoch: nothing (the epoch change path handles it)
	if r, _ := s.ReconcileUsageGap(ctx, n.ID, "E2", 99, gap, nil); r.Users != 0 {
		t.Fatal("other epoch reconciled")
	}
}

// Take-over after a restore elsewhere: the generation must exceed what the
// nodes reported (the other panel's), not only this panel's own.
func TestRaisePanelInstanceAbove(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	v1, _ := s.PanelInstance(ctx)
	v2, _ := s.RaisePanelInstanceAbove(ctx, 5)
	if v1[:2] != "1." || v2[:2] != "6." {
		t.Fatalf("%s -> %s", v1, v2)
	}
	v3, _ := s.RaisePanelInstance(ctx)
	if v3[:2] != "7." {
		t.Fatalf("%s", v3)
	}
}
