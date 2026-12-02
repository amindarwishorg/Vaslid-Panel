package api

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Changing only the access (public, groups, disabled) of an automatic host
// through the API must not mark it customized; changing its address must.
func TestAutoHostAccessEditNotCustomized(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	ctx := context.Background()
	n, _ := h.s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com"})
	wa, _ := protocols.Adapter("wireguard")
	cfg, sec, _ := wa.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, protocols.Env{})
	c, _ := h.s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	h.s.SetCoreNodes(ctx, c.ID, []int64{n.ID})
	if _, err := protocols.SyncAutoHosts(ctx, h.s, nil, true); err != nil {
		t.Fatal(err)
	}
	_, m := h.do("GET", "/api/hosts", nil, true)
	hosts := m["hosts"].([]any)
	if len(hosts) != 1 {
		t.Fatalf("hosts: %v", hosts)
	}
	body := hosts[0].(map[string]any)
	id := int64(body["id"].(float64))
	body["public"] = true
	if code, out := h.do("PUT", "/api/hosts/"+strconvI(id), body, true); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	got, _ := h.s.GetHost(ctx, id)
	if got.Customized || !got.Public {
		t.Fatalf("access-only edit: customized=%v public=%v", got.Customized, got.Public)
	}
	body["address"] = "other.example.com"
	h.do("PUT", "/api/hosts/"+strconvI(id), body, true)
	if got, _ = h.s.GetHost(ctx, id); !got.Customized {
		t.Fatal("address edit must mark the automatic host customized")
	}
}
