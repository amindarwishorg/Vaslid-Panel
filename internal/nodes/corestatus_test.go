package nodes

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Real finding (v1.1.0 -> v1.2.0-rc.2 test panel): after the split of a
// shared L2TP core into per-IP cores, a node still on agent v1.1.0 serves
// them through one connection (the first core, users united) and reports
// only that core: the other cores stayed "pending" forever. On such an
// agent the IPsec cores of a kind share the served core's status; on a
// v1.2.0 agent every core reports itself.
func TestLegacyAgentSharesIPsecCoreStatus(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	m := NewManager(s, nil, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "n", Address: "n.example.com", AgentPort: 62050, UsageRatio: 1})
	var ids []int64
	for _, name := range []string{"l2tp", "l2tp · ip2"} {
		c, err := s.SaveCore(ctx, &store.Core{Name: name, Protocol: "l2tp", Config: []byte(`{}`), Secrets: map[string]string{"psk": "x"}})
		if err != nil {
			t.Fatal(err)
		}
		s.SetCoreNodes(ctx, c.ID, []int64{n.ID})
		ids = append(ids, c.ID)
	}
	st := &contract.Status{Services: []contract.ServiceStatus{{Name: "strongswan", CoreIDs: []int64{ids[0]}, Running: true}}}
	status := func() []string {
		var out []string
		for _, id := range ids {
			c, _ := s.GetCore(ctx, id)
			out = append(out, c.Nodes[0].Status)
		}
		return out
	}
	n, _ = s.GetNode(ctx, n.ID) // no features: agent < v1.2.0
	m.updateCoreStatuses(ctx, n, st, "")
	if got := status(); got[0] != "running" || got[1] != "running" {
		t.Fatalf("old agent: %v", got)
	}
	n.Health = []byte(`{"features":["` + contract.FeatureIPCores + `"]}`)
	m.updateCoreStatuses(ctx, n, st, "")
	if got := status(); got[0] != "running" || got[1] != "pending" {
		t.Fatalf("v1.2.0 agent: every core reports itself: %v", got)
	}
}
