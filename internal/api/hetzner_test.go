package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func fakeHetzner(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hz-read-token" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":{"code":"unauthorized"}}`)
			return
		}
		switch r.URL.Path {
		case "/locations":
			fmt.Fprint(w, `{"locations":[]}`)
		case "/servers/7":
			fmt.Fprint(w, `{"server":{"id":7,"name":"nodetest","public_net":{"ipv4":{"ip":"203.0.113.10"},"floating_ips":[1,3]}}}`)
		case "/floating_ips/1":
			fmt.Fprint(w, `{"floating_ip":{"id":1,"ip":"198.51.100.1","type":"ipv4","server":7,"home_location":{"id":2,"name":"nbg1","city":"Nuremberg","country":"DE"}}}`)
		case "/floating_ips/3":
			fmt.Fprint(w, `{"floating_ip":{"id":3,"ip":"198.51.100.5","type":"ipv4","server":7}}`)
		default:
			t.Errorf("unexpected read %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	old := hetznerBase
	hetznerBase = srv.URL
	t.Cleanup(func() { hetznerBase = old; srv.Close() })
	return srv
}

// §19: the token is owner-only, checked before it is stored, sealed, never
// returned; discovery lists the server's Floating IPs that are not on the
// OS and the pool notes name Floating IPs assigned elsewhere.
func TestHetznerTokenAndDiscovery(t *testing.T) {
	fakeHetzner(t)
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	if code, m := h.do("PUT", "/api/settings/hetzner", map[string]string{"token": "wrong"}, true); code != 400 || !strings.Contains(fmt.Sprint(m), "unauthorized") {
		t.Fatalf("wrong token: %d %v", code, m)
	}
	if code, m := h.do("PUT", "/api/settings/hetzner", map[string]string{"token": "hz-read-token"}, true); code != 200 || m["configured"] != true {
		t.Fatalf("token: %d %v", code, m)
	}
	if v := h.s.Setting(ctx, store.SetHetznerToken); !strings.HasPrefix(v, "vsb1:") {
		t.Fatal("token not sealed")
	}
	_, m := h.do("GET", "/api/settings", nil, false)
	if b, _ := json.Marshal(m); strings.Contains(string(b), "hz-read-token") || strings.Contains(string(b), "hetzner_token") {
		t.Fatal("token returned")
	}
	if code, m := h.do("GET", "/api/settings/hetzner", nil, false); code != 200 || m["configured"] != true {
		t.Fatalf("get: %d %v", code, m)
	}
	// discovery: 198.51.100.1 is on the OS, .5 is assigned but not configured
	res := &contract.DiscoverResponse{Note: "Hetzner Cloud server 7", Addrs: []contract.LocalAddr{
		{Iface: "eth0", LocalIP: "203.0.113.10", Primary: true, Provider: "hetzner"},
		{Iface: "eth0", LocalIP: "198.51.100.1", Provider: "hetzner"}}}
	cloud := h.srv.hetznerCloud(ctx, res)
	if cloud["server_name"] != "nodetest" || len(res.Addrs) != 3 || res.Addrs[2].LocalIP != "198.51.100.5" || res.Addrs[2].Iface != "(not configured)" {
		t.Fatalf("cloud %v addrs %+v", cloud, res.Addrs)
	}
	notes := hetznerPoolNotes(cloud, []*store.NodeIP{{PublicIP: "198.51.100.2", Kind: "floating", Provider: "hetzner"},
		{PublicIP: "198.51.100.1", Kind: "floating", Provider: "hetzner"}, {PublicIP: "203.0.113.10", Kind: "primary", Provider: "hetzner"}})
	if len(notes) != 1 || !strings.Contains(notes[0], "198.51.100.2") || !strings.Contains(notes[0], "not report") {
		t.Fatalf("notes %v", notes)
	}
	// a non-Hetzner node is untouched
	if h.srv.hetznerCloud(ctx, &contract.DiscoverResponse{Addrs: []contract.LocalAddr{{LocalIP: "10.0.0.1", Provider: "aws"}}}) != nil {
		t.Fatal("aws node got hetzner data")
	}
	// removal
	if code, m := h.do("PUT", "/api/settings/hetzner", map[string]string{"token": ""}, true); code != 200 || m["configured"] != false {
		t.Fatalf("remove %d %v", code, m)
	}
}
