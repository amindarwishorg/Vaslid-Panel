package engine

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/proxy"

	"github.com/xtls/xray-core/core"
)

type testPlatform struct{ protected atomic.Int64 }

func (p *testPlatform) Protect(fd int) bool { p.protected.Add(1); return true }
func (p *testPlatform) Log(l int, m string) {}

func freePort(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	c, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func wgPub(priv string) string {
	k, _ := base64.StdEncoding.DecodeString(priv)
	p, _ := curve25519.X25519(k, curve25519.Basepoint)
	return base64.StdEncoding.EncodeToString(p)
}

// serverFor returns an Xray server inbound matching the client outbound and
// rewrites the outbound to dial 127.0.0.1:port.
func serverFor(t *testing.T, ob map[string]any) (map[string]any, bool) {
	s := ob["settings"].(map[string]any)
	switch ob["protocol"] {
	case "vless", "vmess":
		v := s["vnext"].([]any)[0].(map[string]any)
		port := freePort(t)
		v["address"], v["port"] = "127.0.0.1", port
		id := v["users"].([]any)[0].(map[string]any)["id"]
		in := map[string]any{"listen": "127.0.0.1", "port": port, "protocol": ob["protocol"],
			"settings": map[string]any{"clients": []any{map[string]any{"id": id}}, "decryption": "none"}}
		if ss, ok := ob["streamSettings"]; ok {
			in["streamSettings"] = ss
		}
		return in, true
	case "shadowsocks":
		v := s["servers"].([]any)[0].(map[string]any)
		port := freePort(t)
		v["address"], v["port"] = "127.0.0.1", port
		method, pw := v["method"].(string), v["password"].(string)
		set := map[string]any{"method": method, "password": pw, "network": "tcp,udp"}
		if strings.HasPrefix(method, "2022-") {
			parts := strings.SplitN(pw, ":", 2)
			set = map[string]any{"method": method, "password": parts[0], "network": "tcp,udp",
				"clients": []any{map[string]any{"password": parts[1]}}}
		}
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "shadowsocks", "settings": set}, true
	case "wireguard":
		var sk [32]byte
		rand.Read(sk[:])
		srvPriv := base64.StdEncoding.EncodeToString(sk[:])
		port := freeUDPPort(t)
		peer := s["peers"].([]any)[0].(map[string]any)
		peer["publicKey"], peer["endpoint"] = wgPub(srvPriv), fmt.Sprintf("127.0.0.1:%d", port)
		addr := s["address"].([]any)[0].(string)
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "wireguard", "settings": map[string]any{
			"secretKey": srvPriv, "mtu": 1420,
			"peers": []any{map[string]any{"publicKey": wgPub(s["secretKey"].(string)), "allowedIPs": []string{addr}}}}}, true
	}
	return nil, false
}

// Real traffic through the engine: an Xray server (in process, loopback)
// for each panel variant that needs no certificate, the engine client with
// its SOCKS inbound, and an HTTP server behind the tunnel.
func TestEngineCarriesTraffic(t *testing.T) {
	// a non-loopback address: WireGuard's netstack drops loopback
	// destinations (martian packets)
	host := "127.0.0.1"
	if addrs, _ := net.InterfaceAddrs(); addrs != nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				host = n.IP.String()
				break
			}
		}
	}
	ln, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Write([]byte("through-the-tunnel"))
	}))
	web.Listener.Close()
	web.Listener = ln
	web.Start()
	defer web.Close()
	tested := 0
	for _, raw := range endpoints(t) {
		var ep map[string]any
		json.Unmarshal(raw, &ep)
		ob := ep["outbound"].(map[string]any)
		ss, _ := ob["streamSettings"].(map[string]any)
		if ss != nil && ss["security"] != nil && ss["security"] != "none" {
			continue // TLS/REALITY/Hysteria need the real server (tests/real)
		}
		in, ok := serverFor(t, ob)
		if !ok {
			continue
		}
		name := ep["remark"].(string)
		if only := os.Getenv("ONLY"); only != "" && only != name {
			continue
		}
		t.Run(name, func(t *testing.T) {
			srvCfg, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "warning"}, "inbounds": []any{in},
				// Xray ≥ 26.11 blocks private targets on proxy inbounds by
				// default; the test target is a local address
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}}})
			if bin := os.Getenv("XRAY_SERVER_BIN"); bin != "" {
				// compatibility: the nodes' Xray release as the server
				f := filepath.Join(t.TempDir(), "server.json")
				os.WriteFile(f, srvCfg, 0o600)
				cmd := exec.Command(bin, "run", "-c", f)
				if err := cmd.Start(); err != nil {
					t.Fatalf("server: %v", err)
				}
				defer func() { cmd.Process.Kill(); cmd.Wait() }()
				time.Sleep(700 * time.Millisecond)
			} else {
				srv, err := core.StartInstance("json", srvCfg)
				if err != nil {
					t.Fatalf("server: %v", err)
				}
				defer srv.Close()
			}
			epb, _ := json.Marshal(ep)
			port := freePort(t)
			cfg, err := BuildConfig(string(epb), fmt.Sprintf(`{"tun":false,"socks_port":%d,"log_level":"%s"}`, port, os.Getenv("XLOG")))
			if err != nil {
				t.Fatal(err)
			}
			p := &testPlatform{}
			if err := Start(cfg, -1, p); err != nil {
				t.Fatal(err)
			}
			defer Stop()
			d, _ := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), nil, proxy.Direct)
			tr := &http.Transport{Dial: d.Dial}
			c := &http.Client{Timeout: 3 * time.Second, Transport: tr}
			var body []byte
			for i := 0; i < 5; i++ {
				resp, err := c.Post(web.URL, "text/plain", strings.NewReader(strings.Repeat("u", 64<<10)))
				if err == nil {
					body, _ = io.ReadAll(resp.Body)
					resp.Body.Close()
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			if string(body) != "through-the-tunnel" {
				t.Fatalf("no traffic through %s", name)
			}
			tr.CloseIdleConnections()
			time.Sleep(300 * time.Millisecond)
			var st map[string]int64
			json.Unmarshal([]byte(Stats()), &st)
			// Xray's counter misses the first payload sent with the request
			// header of some protocols (≈ 8 KiB): the app shows these
			// numbers, the panel's own accounting is server side
			if st["up"] < 48<<10 || st["down"] == 0 {
				t.Fatalf("stats not counted: %v", st)
			}
			if p.protected.Load() == 0 {
				t.Fatal("no socket was protected")
			}
			// the connection check goes through the running engine
			if ms := Check(web.URL, 5000); ms < 0 {
				t.Fatal("check through the running engine failed")
			}
			// the delay probe (no VPN running) reaches the same server
			Stop()
			Detach()
			if ms := Probe(string(epb), web.URL, 5000); ms < 0 {
				t.Fatal("probe failed")
			}
		})
		tested++
	}
	// VMess, Shadowsocks (AEAD, 2022), WireGuard; plain VLESS is not given
	// to the app any more (Xray ≥ 26.11 refuses it to public addresses)
	if tested < 4 {
		t.Fatalf("only %d variants carried traffic", tested)
	}
}
