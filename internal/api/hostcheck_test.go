package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// A node that serves a self-signed certificate (what it does when Let's
// Encrypt failed) must not pass as secure: the check reports the failed
// verification and why. A Cloudflare address is detected.
func TestHostCheckTLS(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	host, portS, _ := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	port, _ := strconv.Atoi(portS)
	n, _ := h.s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: host})
	c, _ := h.s.SaveCore(ctx, &store.Core{Name: "x", Protocol: "xray"})
	in, err := protocols.NormalizeInbound(c.ID, protocols.InboundInput{Tag: "t", Protocol: "trojan", Transport: "tcp", Security: "tls", Port: port, SNI: "node.example.com", TLSMode: "acme"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ib, _ := h.s.SaveInbound(ctx, in)
	hs, err := h.s.SaveHost(ctx, &store.Host{Remark: "r", Address: host, Protocol: "trojan", CoreID: c.ID, InboundID: &ib.ID, NodeID: &n.ID})
	if err != nil {
		t.Fatal(err)
	}
	res := h.srv.runHostCheck(ctx, hs)
	if !res.Reachable || res.Verified || res.OK || res.SNI != "node.example.com" || !res.DNSMatch {
		t.Fatalf("self-signed node must be reachable but not verified: %+v", res)
	}
	found := false
	for _, i := range res.Issues {
		found = found || strings.Contains(i, "certificate not valid for node.example.com")
	}
	if !found {
		t.Fatalf("issues: %v", res.Issues)
	}
	if !isCloudflare(net.ParseIP("104.16.1.1")) || isCloudflare(net.ParseIP("91.107.244.174")) {
		t.Fatal("cloudflare ranges")
	}
}

// Security review (SSRF): an admin with only the hosts permission must not
// use the host check to probe the panel's own network; the owner can check
// a node on a private address. The target is refused at connect time, so a
// name that resolves to loopback is refused too.
func TestHostCheckNonOwnerCannotReachPrivateTargets(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c, _ := h.s.SaveCore(ctx, &store.Core{Name: "x", Protocol: "xray"})
	in, err := protocols.NormalizeInbound(c.ID, protocols.InboundInput{Tag: "t", Protocol: "vless", Transport: "tcp", Security: "none", Port: port}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ib, _ := h.s.SaveInbound(ctx, in)
	var ids []int64
	for _, addr := range []string{"127.0.0.1", "localhost"} {
		hs, err := h.s.SaveHost(ctx, &store.Host{Remark: "r-" + addr, Address: addr, Protocol: "vless", CoreID: c.ID, InboundID: &ib.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, hs.ID)
	}
	check := func(id int64) map[string]any {
		code, m := h.do("POST", "/api/hosts/"+strconv.FormatInt(id, 10)+"/check", nil, true)
		if code != 200 {
			t.Fatalf("check host %d: %d %v", id, code, m)
		}
		return m
	}
	if h.login("owner", "owner-password-1", "") != 200 {
		t.Fatal("owner login")
	}
	for _, id := range ids {
		if m := check(id); m["reachable"] != true {
			t.Fatalf("owner: the listener must be reachable (control): %v", m)
		}
	}
	if _, err := h.s.CreateAdmin(ctx, "hostops", "hostops-password-1", false, []auth.Permission{auth.PermHosts}); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	h.c.Jar = jar
	if h.login("hostops", "hostops-password-1", "") != 200 {
		t.Fatal("hostops login")
	}
	for _, id := range ids {
		m := check(id)
		if m["reachable"] == true {
			t.Fatalf("non-owner admin reached a loopback target through the host check: %v", m)
		}
		if !strings.Contains(fmt.Sprint(m["issues"]), "not a public address") {
			t.Fatalf("issues must name the refusal: %v", m["issues"])
		}
	}
}
