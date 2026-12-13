package protocols

import (
	"encoding/json"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func TestIPReadiness(t *testing.T) {
	h, _ := json.Marshal(map[string]any{
		"ips":   []contract.IPObservation{{LocalIP: "10.0.0.5", Present: true, Error: "bind failed"}},
		"certs": []contract.CertStatus{{Domain: "Pend.example.com", State: "pending"}, {Domain: "bad.example.com", State: "failed", Error: "port 80"}, {Domain: "ok.example.com", State: "ok"}, {Domain: "ok.example.com", RSA: true, State: "failed"}},
	})
	n := &store.Node{Status: "online", DesiredRevision: 5, AppliedRevision: 5, Health: h}
	ips := []*store.NodeIP{
		{ID: 1, Status: store.IPDisabled},
		{ID: 2, Status: store.IPError, LastError: "x"},
		{ID: 3, Status: store.IPAvailable, OSState: "missing"},
		{ID: 4, Status: store.IPAvailable, LocalIP: "10.0.0.5"},
		{ID: 5, Status: store.IPAvailable, Domain: "pend.example.com", CoreIDs: []int64{1}},
		{ID: 6, Status: store.IPAvailable, Domain: "bad.example.com"},
		{ID: 7, Status: store.IPAvailable, Domain: "ok.example.com", CoreIDs: []int64{1}},
		{ID: 8, Status: store.IPAvailable},
		{ID: 9, Status: store.IPProvisioning},
		{ID: 10, Status: store.IPAssigned, Kind: "primary"},
	}
	want := map[int64]string{1: ReadyDisabled, 2: ReadyError, 3: ReadyError, 4: ReadyError, 5: ReadyCertPending, 6: ReadyError, 7: ReadyOnline, 8: ReadyReady, 9: ReadyConfiguring, 10: ReadyOnline}
	got := IPReadinessOf(n, ips, true)
	for id, w := range want {
		if got[id].State != w {
			t.Errorf("ip %d: %+v, want %s", id, got[id], w)
		}
	}
	if got[6].Detail != "certificate: port 80" {
		t.Errorf("detail %q", got[6].Detail)
	}
	n.AppliedRevision = 4
	if s := IPReadinessOf(n, ips[7:8], true)[8].State; s != ReadyConfiguring {
		t.Errorf("pending apply: %s", s)
	}
}
