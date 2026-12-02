package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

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
