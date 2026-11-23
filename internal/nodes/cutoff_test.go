package nodes

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// fakeAgent records the order of calls and the users in pushed states.
type fakeAgent struct {
	mu    sync.Mutex
	calls []string
	users map[int64]bool // users present in the last pushed state
}

func (f *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.URL.Path == "/v1/state" {
		var st contract.NodeState
		json.NewDecoder(r.Body).Decode(&st)
		f.users = map[int64]bool{}
		for _, w := range st.WireGuard {
			for _, p := range w.Peers {
				f.users[p.UserID] = true
			}
		}
		io.WriteString(w, `{"applied_revision":1}`)
		return
	}
	io.WriteString(w, `{}`)
}

// Regression (real 2-node setup): on a quota cut-off the state without the
// user must reach every node BEFORE the kick, otherwise the kicked client
// reconnects while it is still configured and keeps that session.
func TestCutOffPushesStateBeforeKick(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	ca, err := certs.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	agents := map[int64]*fakeAgent{}
	srvs := map[int64]*httptest.Server{}
	m := NewManager(s, ca, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.Dial = func(n *store.Node) string { return srvs[n.ID].URL }
	wa, _ := protocols.Adapter(contract.ProtoWireGuard)
	cfg, sec, _ := wa.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, protocols.Env{})
	wc, _ := s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	var ids []int64
	for _, name := range []string{"n1", "n2"} {
		n, _ := s.CreateNode(ctx, store.NodeInput{Name: name, Address: name + ".example.com", AgentPort: 62050, UsageRatio: 1})
		s.SetNodeCert(ctx, n.ID, "CERT", "")
		s.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "online", Seen: true})
		fa := &fakeAgent{}
		agents[n.ID], srvs[n.ID] = fa, httptest.NewServer(fa)
		defer srvs[n.ID].Close()
		ids = append(ids, n.ID)
	}
	s.SetCoreNodes(ctx, wc.ID, ids)
	s.SaveHost(ctx, &store.Host{Remark: "wg", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID})
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "quota_user"}, 0)
	s.SetForcedStatus(ctx, []int64{u.ID}, store.StatusDisabled)

	m.cutOff(ctx, []int64{u.ID})
	for id, fa := range agents {
		state, kick := -1, -1
		for i, c := range fa.calls {
			if c == "PUT /v1/state" && state < 0 {
				state = i
			}
			if c == "POST /v1/kick" && kick < 0 {
				kick = i
			}
		}
		if state < 0 || kick < 0 || state > kick {
			t.Fatalf("node %d: state must be pushed before the kick: %v", id, fa.calls)
		}
		if fa.users[u.ID] {
			t.Fatalf("node %d: pushed state still contains the cut-off user", id)
		}
	}
}
