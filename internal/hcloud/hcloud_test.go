package hcloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeAPI serves server 11 (Floating IPs 1, 2=IPv6, 3=moved away) and
// records every path: the client must read only that server and its IPs.
func fakeAPI(t *testing.T, token string, paths *[]string) *httptest.Server {
	var mu sync.Mutex
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*paths = append(*paths, r.URL.Path)
		mu.Unlock()
		if r.Method != http.MethodGet {
			t.Errorf("write call %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":{"code":"unauthorized","message":"unable to authenticate"}}`)
			return
		}
		switch r.URL.Path {
		case "/locations":
			fmt.Fprint(w, `{"locations":[{"id":1,"name":"fsn1"}]}`)
		case "/servers/11":
			fmt.Fprint(w, `{"server":{"id":11,"name":"node-a","public_net":{"ipv4":{"ip":"203.0.113.10"},"floating_ips":[1,2,3]}}}`)
		case "/floating_ips/1":
			fmt.Fprint(w, `{"floating_ip":{"id":1,"ip":"198.51.100.1","type":"ipv4","server":11,"home_location":{"id":2,"name":"nbg1","city":"Nuremberg","country":"DE"}}}`)
		case "/floating_ips/2":
			fmt.Fprint(w, `{"floating_ip":{"id":2,"ip":"2001:db8::/64","type":"ipv6","server":11}}`)
		case "/floating_ips/3":
			fmt.Fprint(w, `{"floating_ip":{"id":3,"ip":"198.51.100.3","type":"ipv4","server":12}}`)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":{"code":"not_found"}}`)
		}
	}))
}

func TestServerFloatingIPsReadsOnlyThatServer(t *testing.T) {
	var paths []string
	srv := fakeAPI(t, "tok-read", &paths)
	defer srv.Close()
	c := &Client{Token: "tok-read", Base: srv.URL}
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	sv, fips, err := c.ServerFloatingIPs(context.Background(), 11)
	if err != nil {
		t.Fatal(err)
	}
	if sv.Name != "node-a" || sv.IPv4 != "203.0.113.10" || len(fips) != 1 || fips[0].IP != "198.51.100.1" || fips[0].HomeLocation != "nbg1" {
		t.Fatalf("server %+v fips %+v", sv, fips)
	}
	for _, p := range paths {
		if p == "/servers" || p == "/floating_ips" {
			t.Fatalf("project-wide list read: %s", p)
		}
	}
	if _, _, err := c.ServerFloatingIPs(context.Background(), 99); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("unknown server: %v", err)
	}
	if _, _, err := c.ServerFloatingIPs(context.Background(), 0); err == nil {
		t.Fatal("server 0 accepted")
	}
}

func TestErrorsNeverContainToken(t *testing.T) {
	var paths []string
	srv := fakeAPI(t, "tok-read", &paths)
	defer srv.Close()
	c := &Client{Token: "secret-wrong-token", Base: srv.URL}
	err := c.Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unauthorized") || strings.Contains(err.Error(), "secret-wrong-token") {
		t.Fatalf("error %v", err)
	}
	if err := (&Client{Base: srv.URL}).Check(context.Background()); err != ErrNoToken {
		t.Fatalf("no token: %v", err)
	}
	c = &Client{Token: "x", Base: "http://127.0.0.1:1/secret-path"}
	if err := c.Check(context.Background()); err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("unreachable %v", err)
	}
}

func TestLocationObjectOrString(t *testing.T) {
	var a, b FloatingIP
	if err := json.Unmarshal([]byte(`{"home_location":{"id":2,"name":"nbg1","city":"Nuremberg"}}`), &a); err != nil || a.HomeLocation != "nbg1" {
		t.Fatalf("object: %v %q", err, a.HomeLocation)
	}
	if err := json.Unmarshal([]byte(`{"home_location":"fsn1"}`), &b); err != nil || b.HomeLocation != "fsn1" {
		t.Fatalf("string: %v %q", err, b.HomeLocation)
	}
}
