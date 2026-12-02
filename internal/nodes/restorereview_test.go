package nodes

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// After a restore the panel compares each node's applied state (digests)
// with its own before pushing: a user whose link was reset after the backup
// and a user revoked after it are disabled; an unchanged user stays active;
// a dedicated IP that changed owner is disabled; the review ends once every
// node was compared.
func TestPostRestoreReview(t *testing.T) {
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
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com", AgentPort: 62050, UsageRatio: 1})
	s.SetNodeCert(ctx, n.ID, "CERT", "")
	s.UpdateNodeHealth(ctx, n.ID, store.NodeHealthUpdate{Status: "online", Seen: true, Health: contract.Status{Features: []string{protocols.FeatureIPPool}, IPs: []contract.IPObservation{{LocalIP: "10.0.0.20", Present: true}}}})
	s.SetCoreNodes(ctx, wc.ID, []int64{n.ID})
	s.SaveHost(ctx, &store.Host{Remark: "wg", Address: "1.1.1.1", Protocol: "wireguard", CoreID: wc.ID, Public: true})
	same, _ := s.CreateUser(ctx, store.UserInput{Username: "same_user"}, 0)
	reset, _ := s.CreateUser(ctx, store.UserInput{Username: "reset_user"}, 0)
	gone, _ := s.CreateUser(ctx, store.UserInput{Username: "gone_user"}, 0)
	ip, _ := s.AddNodeIP(ctx, n.ID, store.NodeIPInput{PublicIP: "198.51.100.20", LocalIP: "10.0.0.20"}, "t")
	s.AssignNodeIP(ctx, ip.ID, same.ID, "t")

	// the node's newer state: same_user unchanged, reset_user with another
	// key, gone_user absent, the IP owned by reset_user
	sn, _ := protocols.LoadSnapshot(ctx, s, protocols.Env{})
	mine := sn.BuildNodeState(n.ID, 1)
	dg := contract.UserDigests(mine)
	nodeUsers := map[int64]string{same.ID: dg[same.ID], reset.ID: "0000"}
	if dg[same.ID] == "" || dg[reset.ID] == "" || dg[gone.ID] == "" {
		t.Fatalf("digests: %v", dg)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/applied" {
			json.NewEncoder(w).Encode(contract.AppliedDigest{Revision: 7, AppliedAt: time.Now().Unix(), Users: nodeUsers, PoolOwners: map[string]int64{"10.0.0.20": reset.ID}})
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	m.Dial = func(*store.Node) string { return srv.URL }
	s.SetSetting(ctx, store.SetRestoreReview, `{"backup_at":1}`)
	n, _ = s.GetNode(ctx, n.ID)
	m.restoreReview(context.WithValue(ctx, clientKey{}, srv.Client()), n)

	for _, c := range []struct {
		id   int64
		want string
	}{{same.ID, store.StatusActive}, {reset.ID, store.StatusDisabled}, {gone.ID, store.StatusDisabled}} {
		u, _ := s.GetUser(ctx, c.id)
		if u.Status != c.want {
			t.Fatalf("%s: %s, want %s", u.Username, u.Status, c.want)
		}
	}
	if got, _ := s.GetNodeIP(ctx, ip.ID); got.Status != store.IPDisabled {
		t.Fatalf("IP with another owner on the node: %s", got.Status)
	}
	if v := s.Setting(ctx, store.SetRestoreReview); v != "" {
		t.Fatalf("review not finished: %s", v)
	}
	// a node whose state is older than the backup is not compared
	s.SetForcedStatus(ctx, []int64{reset.ID, gone.ID}, store.StatusActive)
	s.SetSetting(ctx, store.SetRestoreReview, `{"backup_at":`+itoa(time.Now().Add(time.Hour).Unix())+`}`)
	m.restoreReview(context.WithValue(ctx, clientKey{}, srv.Client()), n)
	if u, _ := s.GetUser(ctx, gone.ID); u.Status != store.StatusActive {
		t.Fatal("a node state older than the backup must not hold users")
	}
}

func itoa(v int64) string { b, _ := json.Marshal(v); return string(b) }
