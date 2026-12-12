package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/agent"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

// halfCloseTarget answers only after the client's EOF (like `printf | nc`
// to a server that reads its whole request first).
func halfCloseTarget(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(20 * time.Second))
				// "F" first: answer after 16 bytes (control); else after EOF
				first := make([]byte, 1)
				if _, err := io.ReadFull(c, first); err != nil {
					return
				}
				if first[0] == 'F' {
					rest := make([]byte, 15)
					io.ReadFull(c, rest)
					fmt.Fprintf(c, "GOT 16")
					return
				}
				b, _ := io.ReadAll(c) // until the client's FIN
				fmt.Fprintf(c, "GOT %d", len(b)+1)
			}(c)
		}
	}()
	return l.Addr().String()
}

// socksConfig: the client with a SOCKS5 inbound (Xray's HTTP CONNECT
// inbound does not keep half-close for any protocol: measured, so the
// test would only see the harness).
func socksConfig(t *testing.T, link string, port int) []byte {
	var cfg map[string]any
	json.Unmarshal(clientConfig(t, link, port), &cfg)
	cfg["inbounds"] = []any{map[string]any{"tag": "socks", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}}
	b, _ := json.Marshal(cfg)
	return b
}

// halfCloseSocks: the same through SOCKS5 CONNECT.
func halfCloseSocks(port int, target string, half bool) (string, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	host, ps, _ := net.SplitHostPort(target)
	var pn int
	fmt.Sscanf(ps, "%d", &pn)
	ip := net.ParseIP(host).To4()
	c.Write([]byte{5, 1, 0})
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 0 {
		return "", fmt.Errorf("socks auth %v %v", r, err)
	}
	c.Write(append(append([]byte{5, 1, 0, 1}, ip...), byte(pn>>8), byte(pn)))
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		return "", fmt.Errorf("socks connect %v %v", rep, err)
	}
	msg := "hello-half-close"
	if !half {
		msg = "F" + msg[1:]
	}
	c.Write([]byte(msg))
	if half {
		c.(*net.TCPConn).CloseWrite()
	}
	b := make([]byte, 64)
	n, err := io.ReadAtLeast(c, b, 6)
	return string(b[:n]), err
}

// TestXrayHalfClose (known gap 59, evidence for v1.5.0): every inbound
// carries a request/answer exchange (control); after a client's TCP
// half-close the answer is lost through Xray 26.11.9 for every protocol
// measured here (VLESS, VMess, SS-2022, SS classic; SOCKS and HTTP client
// inbounds alike): Xray-core's relay ends the connection on the first EOF.
// The result is logged, not asserted: when an Xray update keeps
// half-close, the log shows it and the gap can be closed.
func TestXrayHalfClose(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	target := halfCloseTarget(t)
	core, _ := e.s.SaveCore(ctx, &store.Core{Name: "xray-local", Protocol: "xray"})
	e.s.SetCoreNodes(ctx, core.ID, []int64{e.node.ID})
	inputs := []protocols.InboundInput{
		{Tag: "vless-ws", Protocol: "vless", Transport: "ws", Security: "none", Port: freePort(t), Path: "/ws"},
		{Tag: "vmess-ws", Protocol: "vmess", Transport: "ws", Security: "none", Port: freePort(t), Path: "/vm"},
		{Tag: "ss2022", Protocol: "shadowsocks", Port: freePort(t), SSMethod: "2022-blake3-aes-128-gcm"},
		{Tag: "ss-classic", Protocol: "shadowsocks", Port: freePort(t), SSMethod: "aes-256-gcm"},
	}
	for _, in := range inputs {
		ib, err := protocols.NormalizeInbound(core.ID, in, nil)
		if err != nil {
			t.Fatalf("%s: %v", in.Tag, err)
		}
		ib, _ = e.s.SaveInbound(ctx, ib)
		id := ib.ID
		e.s.SaveHost(ctx, &store.Host{Remark: in.Tag, Address: "127.0.0.1", Protocol: in.Protocol, CoreID: core.ID, InboundID: &id, NodeID: &e.node.ID, Public: true})
	}
	startXray(t, e.bin, e.renderServer(t, "127.0.0.1/32"), agent.XrayAPIPort)
	for _, in := range inputs {
		waitPort(in.Port, 5*time.Second)
	}
	sc, _ := subscription.Load(ctx, e.s, e.user)
	var lost []string
	for _, it := range sc.Build() {
		port := freePort(t)
		cp := filepath.Join(e.dir, fmt.Sprintf("hc-%d.json", it.HostID))
		os.WriteFile(cp, socksConfig(t, it.Link, port), 0o600)
		startXray(t, e.bin, cp, port)
		ctl, cerr := halfCloseSocks(port, target, false)
		got, err := halfCloseSocks(port, target, true)
		t.Logf("%s: control %q %v, half-close %q %v", it.Remark, ctl, cerr, got, err)
		if ctl != "GOT 16" {
			t.Errorf("%s: control failed (path broken)", it.Remark)
		}
		if got != "GOT 16" {
			lost = append(lost, it.Remark)
		}
	}
	t.Logf("half-close answer lost on: %v", lost)
}
