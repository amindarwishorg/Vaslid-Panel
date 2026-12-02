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
	"time"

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
	s.SaveHost(ctx, &store.Host{Remark: "wg", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID, Public: true})
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "quota_user"}, 0)
	// connected on both nodes (users without a known session are not kicked:
	// the agents end those sessions themselves)
	for _, id := range ids {
		s.SyncSessions(ctx, id, []contract.Session{{UserID: u.ID, Protocol: contract.ProtoWireGuard, DeviceKey: "wg:k", RemoteIP: "198.51.100.7", StartedAt: time.Now().Unix()}})
	}
	idle, _ := s.CreateUser(ctx, store.UserInput{Username: "idle_user"}, 0)
	s.SetForcedStatus(ctx, []int64{u.ID, idle.ID}, store.StatusDisabled)

	m.cutOff(ctx, []int64{u.ID, idle.ID})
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
		kicks := 0
		for _, c := range fa.calls {
			if c == "POST /v1/kick" {
				kicks++
			}
		}
		if kicks != 1 {
			t.Fatalf("node %d: only the connected user is kicked, got %d kicks", id, kicks)
		}
	}
}

// Regression (real 2-node setup): an admin disabling a user must reach
// every node even though the HTTP request (and its context) has ended; the
// kick used the request context and never arrived, so sessions survived.
func TestRevokeOutlivesRequestAndOrdersStateBeforeKick(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	ca, _ := certs.LoadOrCreateCA(t.TempDir())
	fa := &fakeAgent{}
	srv := httptest.NewServer(fa)
	defer srv.Close()
	m := NewManager(s, ca, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.Dial = func(*store.Node) string { return srv.URL }
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com"})
	s.SetNodeCert(ctx, n.ID, "CERT", "")
	s.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "online", Seen: true})
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "admin_disabled"}, 0)
	s.SyncSessions(ctx, n.ID, []contract.Session{{UserID: u.ID, Protocol: contract.ProtoWireGuard, DeviceKey: "wg:k", RemoteIP: "198.51.100.7", StartedAt: time.Now().Unix()}})
	s.SetForcedStatus(ctx, []int64{u.ID}, store.StatusDisabled)
	m.Revoke(u.ID)
	cancel() // the request is over
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		fa.mu.Lock()
		calls := append([]string(nil), fa.calls...)
		fa.mu.Unlock()
		if len(calls) >= 2 {
			if calls[0] != "PUT /v1/state" || calls[1] != "POST /v1/kick" {
				t.Fatalf("order: %v", calls)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("revoke never reached the node")
}

// Shared speed limit (speed_limit_scope=total): node defaults (before the
// demand-based policy arrives) and re-rendering when the user's set of nodes
// changes.
func TestSharedSpeedLimitSplit(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	defer d.Close()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	ca, _ := certs.LoadOrCreateCA(t.TempDir())
	m := NewManager(s, ca, func() protocols.Env { return protocols.Env{} }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	wa, _ := protocols.Adapter(contract.ProtoWireGuard)
	cfg, sec, _ := wa.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, protocols.Env{})
	wc, _ := s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	n1, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com", AgentPort: 62050, UsageRatio: 1})
	n2, _ := s.CreateNode(ctx, store.NodeInput{Name: "n2", Address: "n2.example.com", AgentPort: 62050, UsageRatio: 1})
	s.SetCoreNodes(ctx, wc.ID, []int64{n1.ID, n2.ID})
	s.SaveHost(ctx, &store.Host{Remark: "wg", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID, Public: true})
	u, _ := s.CreateUser(ctx, store.UserInput{Username: "speedy", SpeedLimitMbps: 10}, 0)
	limits := func() (int, int) {
		sn, err := protocols.LoadSnapshot(ctx, s, protocols.Env{})
		if err != nil {
			t.Fatal(err)
		}
		return sn.BuildNodeState(n1.ID, 1).SpeedLimits[u.ID], sn.BuildNodeState(n2.ID, 1).SpeedLimits[u.ID]
	}
	if a, b := limits(); a != 10 || b != 10 {
		t.Fatalf("per-node scope: %d %d", a, b)
	}
	s.SetSetting(ctx, store.SetSpeedScope, "total")
	sess := func(node int64) []contract.Session {
		return []contract.Session{{UserID: u.ID, Protocol: "wireguard", DeviceKey: "wg:k", RemoteIP: "1.2.3.4"}}
	}
	s.SyncSessions(ctx, n1.ID, sess(n1.ID))
	if a, b := limits(); a != 10 || b != 1 {
		t.Fatalf("on node 1 only: full there, floor elsewhere until a share arrives: %d %d", a, b)
	}
	before, _ := s.GetNode(ctx, n1.ID)
	m.checkSpeedShare(ctx) // first observation
	s.SyncSessions(ctx, n2.ID, sess(n2.ID))
	m.checkSpeedShare(ctx)
	after, _ := s.GetNode(ctx, n1.ID)
	if a, b := limits(); a != 1 || b != 1 {
		t.Fatalf("on both nodes the defaults are the floor (live shares come from the policy): %d %d", a, b)
	}
	if after.DesiredRevision <= before.DesiredRevision {
		t.Fatal("split change did not re-render the nodes")
	}
	again, _ := s.GetNode(ctx, n1.ID)
	m.checkSpeedShare(ctx)
	if n, _ := s.GetNode(ctx, n1.ID); n.DesiredRevision != again.DesiredRevision {
		t.Fatal("unchanged split must not bump revisions")
	}
}
