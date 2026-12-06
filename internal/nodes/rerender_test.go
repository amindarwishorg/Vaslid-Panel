package nodes

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

// After a panel update every node is sent a state rendered by the new
// version, once (real finding: the Shadowsocks UDP ingress fix of a
// panel-only update stayed unapplied on a node at its desired revision);
// "sync now" pushes again even when the node is at its revision.
func TestNodeStatesRerenderedAfterPanelUpdate(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	m := NewManager(s, nil, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a, _ := s.CreateNode(ctx, store.NodeInput{Name: "a", Address: "a.example.com", AgentPort: 62050, UsageRatio: 1})
	b, _ := s.CreateNode(ctx, store.NodeInput{Name: "b", Address: "b.example.com", AgentPort: 62050, UsageRatio: 1})
	rev := func(id int64) int64 { n, _ := s.GetNode(ctx, id); return n.DesiredRevision }
	a0, b0 := rev(a.ID), rev(b.ID)
	m.rerenderAfterUpdate(ctx) // first start of this version
	if rev(a.ID) != a0+1 || rev(b.ID) != b0+1 {
		t.Fatalf("not re-rendered after the update: %d→%d, %d→%d", a0, rev(a.ID), b0, rev(b.ID))
	}
	m.rerenderAfterUpdate(ctx) // restart of the same version
	if rev(a.ID) != a0+1 {
		t.Fatal("re-rendered again without an update")
	}
	s.SetSetting(ctx, store.SetStateRenderer, "v0.0.1-older")
	m.rerenderAfterUpdate(ctx)
	if rev(a.ID) != a0+2 || s.Setting(ctx, store.SetStateRenderer) != version.Version {
		t.Fatal("update from an older version")
	}
	m.SyncNow(ctx, b.ID) // offline node: the push waits for it, the revision is bumped
	if rev(b.ID) != b0+3 || rev(a.ID) != a0+2 {
		t.Fatalf("sync now: a %d b %d", rev(a.ID), rev(b.ID))
	}
}
