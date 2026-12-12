package nodes

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// v1.4.0 (W-28): every public pool IP gets a location automatically —
// lookup first, the fallback service when the first fails, the provider's
// data centre when no lookup answers; a manual entry is never touched, a
// stale location is kept when a refresh fails, and nothing private is sent.
func TestIPGeoAutomatic(t *testing.T) {
	ctx := context.Background()
	d, _ := db.OpenMemory()
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "n", Address: "n.example.com", AgentPort: 62050, UsageRatio: 1})
	add := func(ip, provider, region, kind string) *store.NodeIP {
		r, err := s.AddNodeIP(ctx, n.ID, store.NodeIPInput{PublicIP: ip, Provider: provider, Region: region, Kind: kind}, "test")
		if err != nil {
			t.Fatalf("%s: %v", ip, err)
		}
		return r
	}
	main := add("5.9.10.10", "hetzner", "fsn1", "primary")
	second := add("5.9.10.11", "aws", "eu-north-1", "")
	manual := add("5.9.10.12", "", "", "")
	s.SetIPGeo(ctx, manual.ID, &store.IPGeo{City: "Manual", Lat: 1, Lon: 2, Manual: true})

	var primaryUp atomic.Bool
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		ip := strings.Trim(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/b/"), "/json/"), "/a")
		switch {
		case strings.HasPrefix(r.URL.Path, "/a/") && primaryUp.Load():
			fmt.Fprintf(w, `{"success":true,"country":"Germany","country_code":"de","city":"Nuremberg","latitude":49.45,"longitude":11.08,"connection":{"isp":"Hetzner Online GmbH"}}`)
		case strings.HasPrefix(r.URL.Path, "/a/"):
			http.Error(w, "rate limited", 429)
		case strings.HasPrefix(r.URL.Path, "/b/") && ip == "5.9.10.10":
			fmt.Fprintf(w, `{"country_name":"Germany","country_code":"DE","city":"Falkenstein","latitude":50.47,"longitude":12.37,"org":"Hetzner"}`)
		default:
			fmt.Fprintf(w, `{"error":true,"reason":"RateLimited"}`)
		}
	}))
	defer srv.Close()
	s.SetSetting(ctx, store.SetGeoIP, "1")
	m := &Manager{S: s, GeoURL: srv.URL + "/a/", GeoURL2: srv.URL + "/b/{ip}/json/"}

	if got := m.RefreshIPGeo(ctx, false); got != 2 {
		t.Fatalf("updated %d addresses, want 2 (the manual one untouched)", got)
	}
	ips, _ := s.ListNodeIPs(ctx, n.ID)
	byIP := map[string]*store.NodeIP{}
	for _, ip := range ips {
		byIP[ip.PublicIP] = ip
	}
	if g := byIP[main.PublicIP].Geo; g == nil || g.City != "Falkenstein" || g.Source != "ipapi.co" {
		t.Fatalf("main IP: fallback service not used: %+v", g)
	}
	if g := byIP[second.PublicIP].Geo; g == nil || g.City != "Stockholm" || g.Source != "provider:aws" {
		t.Fatalf("second IP: provider data centre expected when no lookup answers: %+v", g)
	}
	if g := byIP[manual.PublicIP].Geo; g == nil || g.City != "Manual" || !g.Manual {
		t.Fatalf("manual location overwritten: %+v", g)
	}
	if nn, _ := s.GetNode(ctx, n.ID); nn.CountryCode != "DE" {
		t.Fatalf("node country from its main IP: %q", nn.CountryCode)
	}
	// failed lookups are not repeated before geoRetry; the stale location stays
	asked = nil
	m.RefreshIPGeo(ctx, false)
	for _, p := range asked {
		if strings.Contains(p, "5.9.10.11") {
			t.Fatalf("failed address asked again at once: %v", asked)
		}
	}
	// an administrator's refresh: the first service answers again and
	// replaces the provider fallback; the manual entry still stays
	primaryUp.Store(true)
	m.RefreshIPGeo(ctx, true)
	ips, _ = s.ListNodeIPs(ctx, n.ID)
	for _, ip := range ips {
		switch ip.PublicIP {
		case second.PublicIP:
			if ip.Geo == nil || ip.Geo.Source != "ipwho.is" || ip.Geo.CountryCode != "DE" {
				t.Fatalf("refresh did not replace the provider fallback: %+v", ip.Geo)
			}
		case manual.PublicIP:
			if !ip.Geo.Manual {
				t.Fatal("refresh overwrote the manual location")
			}
		}
	}
	// lookups off: no request at all
	s.SetSetting(ctx, store.SetGeoIP, "0")
	asked = nil
	m.RefreshIPGeo(ctx, true)
	if len(asked) != 0 {
		t.Fatalf("GeoIP disabled but asked %v", asked)
	}
	if geoPublic("10.0.0.1") || geoPublic("127.0.0.1") || geoPublic("100.64.1.1") || geoPublic("203.0.113.5") || !geoPublic("5.9.10.10") {
		t.Fatal("private address classification")
	}
}
