package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/keys"
)

func testCert(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "tunnel.vaslid"}, DNSNames: []string{"tunnel.vaslid"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kd, _ := x509.MarshalECPrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
}

// carrierPair: the two sides of a carrier tunnel as the panel renders them.
func carrierPair(t *testing.T, engine string) (relay, exit contract.TunnelSpec) {
	relay, exit = tunPair()
	relay.Engine, exit.Engine = engine, engine
	priv, pub := keys.X25519()
	cert, key := testCert(t)
	base := contract.TunnelCarrier{Port: relay.Port, LocalPort: relay.Port + 2000, WGPort: relay.Port,
		UUID: "0f8c3a52-6c1e-4d7a-9b1f-2a3c4d5e6f70", ShortID: "a1b2c3d4e5f60718", ServerName: "www.apple.com",
		Password: "cGFzc3dvcmRwYXNzd29yZHBhc3N3b3Jk", Obfs: "b2Jmc29iZnNvYmZzb2Jmc29iZnNvYmZz"}
	if engine == contract.TunnelWGHysteria {
		base.Port += 1000
	}
	rc, ec := base, base
	rc.RealityPub = base64.RawURLEncoding.EncodeToString(pub)
	rc.CertSHA256 = carrierPinOf(cert)
	ec.RealityPriv = base64.RawURLEncoding.EncodeToString(priv)
	ec.CertPEM, ec.KeyPEM = cert, key
	relay.Carrier, exit.Carrier = &rc, &ec
	return
}

func TestValidCarrier(t *testing.T) {
	for _, e := range []string{contract.TunnelWGReality, contract.TunnelWGHysteria} {
		r, x := carrierPair(t, e)
		for _, s := range []contract.TunnelSpec{r, x} {
			if err := validTunnel(s, false); err != nil {
				t.Fatalf("%s %s: %v", e, s.Role, err)
			}
		}
		bad := []func(*contract.TunnelSpec){
			func(s *contract.TunnelSpec) { s.Carrier = nil },
			func(s *contract.TunnelSpec) { c := *s.Carrier; c.UUID = "x\"y"; s.Carrier = &c },
			func(s *contract.TunnelSpec) { c := *s.Carrier; c.ServerName = "a b\n"; s.Carrier = &c },
			func(s *contract.TunnelSpec) { c := *s.Carrier; c.Password = "short"; s.Carrier = &c },
			func(s *contract.TunnelSpec) { c := *s.Carrier; c.WGPort = 999; s.Carrier = &c },
			func(s *contract.TunnelSpec) { c := *s.Carrier; c.LocalPort = c.WGPort; s.Carrier = &c },
			func(s *contract.TunnelSpec) { c := *s.Carrier; c.CertSHA256, c.RealityPub = "", ""; s.Carrier = &c },
		}
		for i, f := range bad {
			if i == 3 && e == contract.TunnelWGReality || (i == 1 || i == 2) && e == contract.TunnelWGHysteria {
				continue // not a setting of this engine
			}
			s := r
			f(&s)
			if err := validTunnel(s, false); err == nil {
				t.Fatalf("%s bad %d accepted", e, i)
			}
		}
	}
}

func TestRenderCarrier(t *testing.T) {
	dir := t.TempDir()
	r, x := carrierPair(t, contract.TunnelWGReality)
	ex, files, err := RenderCarrier(x, dir)
	if err != nil || len(files) != 0 {
		t.Fatal(err)
	}
	var cfg map[string]any
	if json.Unmarshal([]byte(ex), &cfg) != nil {
		t.Fatal("exit config is not JSON")
	}
	// the exit forwards only to its own WireGuard port; the last rule denies
	for _, want := range []string{`"privateKey": "` + x.Carrier.RealityPriv, `"port": "40007"`, `"outboundTag": "deny"`, `"dest": "www.apple.com:443"`} {
		if !strings.Contains(ex, want) {
			t.Fatalf("exit config lacks %s:\n%s", want, ex)
		}
	}
	rel, _, _ := RenderCarrier(r, dir)
	if strings.Contains(rel, x.Carrier.RealityPriv) || !strings.Contains(rel, `"listen": "127.0.0.1"`) || !strings.Contains(rel, `"address": "98.84.45.65"`) {
		t.Fatalf("relay config:\n%s", rel)
	}
	r, x = carrierPair(t, contract.TunnelWGHysteria)
	hy, files, _ := RenderCarrier(x, dir)
	if len(files) != 2 || !strings.Contains(hy, "listen: :41007") || !strings.Contains(hy, "direct(127.0.0.1/32, udp/40007)") || !strings.Contains(hy, "reject(all)") || !strings.Contains(hy, "salamander") {
		t.Fatalf("hysteria exit:\n%s", hy)
	}
	hr, files, _ := RenderCarrier(r, dir)
	if len(files) != 0 || strings.Contains(hr, "PRIVATE") || !strings.Contains(hr, "pinSHA256: \""+r.Carrier.CertSHA256) || !strings.Contains(hr, "listen: 127.0.0.1:42007") || !strings.Contains(hr, "remote: 127.0.0.1:40007") {
		t.Fatalf("hysteria relay:\n%s", hr)
	}
	unit := carrierService(x, "/usr/local/lib/vaslid/bin/hysteria", "/c.yaml")
	if !strings.Contains(unit, "hysteria server -c /c.yaml") || !strings.Contains(unit, "CapabilityBoundingSet=\n") || !strings.Contains(unit, "NoNewPrivileges=true") {
		t.Fatalf("unit:\n%s", unit)
	}
}

// TestRenderCarrierFramed (v1.7.0): framed wg-reality moves the datagrams
// over Xray's TCP path: the relay's inbound is TCP on 127.0.0.1:LocalPort,
// the exit forwards only to the framer's TCP port; the framer units run
// the agent binary without capabilities.
func TestRenderCarrierFramed(t *testing.T) {
	dir := t.TempDir()
	r, x := carrierPair(t, contract.TunnelWGReality)
	r.Carrier.Framed, x.Carrier.Framed = true, true
	ex, _, _ := RenderCarrier(x, dir)
	lp := strconv.Itoa(x.Carrier.LocalPort)
	for _, want := range []string{`"port": "` + lp + `"`, `"network": "tcp"`, `"outboundTag": "deny"`} {
		if !strings.Contains(ex, want) {
			t.Fatalf("framed exit lacks %s:\n%s", want, ex)
		}
	}
	if strings.Contains(ex, `"port": "40007"`) {
		t.Fatalf("framed exit still forwards to the WireGuard UDP port:\n%s", ex)
	}
	rel, _, _ := RenderCarrier(r, dir)
	if !strings.Contains(rel, `"network": "tcp"`) || !strings.Contains(rel, `"port": `+lp) {
		t.Fatalf("framed relay:\n%s", rel)
	}
	if u := frameService(r, "/usr/local/bin/vaslid-agent"); !strings.Contains(u, "ExecStart=/usr/local/bin/vaslid-agent tunframe relay "+lp+"\n") || !strings.Contains(u, "CapabilityBoundingSet=\n") {
		t.Fatalf("relay framer unit:\n%s", u)
	}
	if u := frameService(x, "/usr/local/bin/vaslid-agent"); !strings.Contains(u, "tunframe exit "+lp+" 40007\n") {
		t.Fatalf("exit framer unit:\n%s", u)
	}
}

func TestCarrierIPTables(t *testing.T) {
	r, x := carrierPair(t, contract.TunnelWGReality)
	if doc := RenderTunnelIPTables([]contract.TunnelSpec{x}); !strings.Contains(doc, "-A VASLID-TUN-IN -s 91.107.246.197/32 -p tcp --dport 40007 -j ACCEPT") || strings.Contains(doc, "-p udp --dport 40007") {
		t.Fatalf("reality exit:\n%s", doc)
	}
	if doc := RenderTunnelIPTables([]contract.TunnelSpec{r}); strings.Contains(doc, "--dport 40007 -j ACCEPT") {
		t.Fatalf("relay opens a carrier port:\n%s", doc)
	}
	_, x = carrierPair(t, contract.TunnelWGHysteria)
	if doc := RenderTunnelIPTables([]contract.TunnelSpec{x}); !strings.Contains(doc, "-p udp --dport 41007 -j ACCEPT") {
		t.Fatalf("hysteria exit:\n%s", doc)
	}
}

// TestRealCarrier runs both carriers with the real binaries on loopback:
// a datagram sent to the relay's local port reaches the exit's WireGuard
// port (an echo here) and comes back; the exit forwards nothing else.
func TestRealCarrier(t *testing.T) {
	xb, hb := os.Getenv("XRAY_BIN"), os.Getenv("HYSTERIA_BIN")
	if xb == "" || hb == "" {
		t.Skip("set XRAY_BIN and HYSTERIA_BIN")
	}
	for _, e := range []string{contract.TunnelWGReality, contract.TunnelWGHysteria} {
		t.Run(e, func(t *testing.T) {
			dir := t.TempDir()
			r, x := carrierPair(t, e)
			wg := freeUDP(t)
			for _, s := range []*contract.TunnelSpec{&r, &x} {
				c := *s.Carrier
				c.WGPort, c.LocalPort = wg, freeUDP(t)
				if e == contract.TunnelWGHysteria {
					c.Port = freeUDP(t)
				} else {
					c.Port = freeTCP(t)
				}
				s.Carrier, s.Port = &c, wg
			}
			r.Carrier.Port = x.Carrier.Port
			r.PeerAddr = "127.0.0.1"
			echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: wg})
			if err != nil {
				t.Fatal(err)
			}
			defer echo.Close()
			go func() {
				b := make([]byte, 2048)
				for {
					n, a, err := echo.ReadFromUDP(b)
					if err != nil {
						return
					}
					echo.WriteToUDP(append([]byte("echo:"), b[:n]...), a)
				}
			}()
			start := func(s contract.TunnelSpec, name string) {
				body, files, err := RenderCarrier(s, dir)
				if err != nil {
					t.Fatal(err)
				}
				for p, c := range files {
					os.WriteFile(p, []byte(c), 0o600)
				}
				cfg := filepath.Join(dir, name+".json")
				if e == contract.TunnelWGHysteria {
					cfg = filepath.Join(dir, name+".yaml")
				}
				os.WriteFile(cfg, []byte(body), 0o600)
				var cmd *exec.Cmd
				if e == contract.TunnelWGHysteria {
					role := "client"
					if s.Role == "exit" {
						role = "server"
					}
					cmd = exec.Command(hb, role, "-c", cfg, "--disable-update-check")
				} else {
					cmd = exec.Command(xb, "run", "-c", cfg)
				}
				cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
			}
			start(x, "exit")
			time.Sleep(800 * time.Millisecond)
			start(r, "relay")
			time.Sleep(1500 * time.Millisecond)
			c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.Carrier.LocalPort})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			payload := strings.Repeat("w", 1300)
			got := ""
			for i := 0; i < 10 && got == ""; i++ {
				c.Write([]byte(payload))
				c.SetReadDeadline(time.Now().Add(time.Second))
				b := make([]byte, 2048)
				if n, err := c.Read(b); err == nil {
					got = string(b[:n])
				}
			}
			if got != "echo:"+payload {
				t.Fatalf("no echo through the %s carrier (got %d bytes)", e, len(got))
			}
			// not an open proxy: a relay asking for another local port gets nothing
			other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			hit := make(chan bool, 1)
			go func() {
				b := make([]byte, 2048)
				if _, _, err := other.ReadFromUDP(b); err == nil {
					hit <- true
				}
			}()
			r2 := r
			c2 := *r.Carrier
			c2.WGPort, c2.LocalPort = other.LocalAddr().(*net.UDPAddr).Port, freeUDP(t)
			r2.Carrier = &c2
			start(r2, "relay2")
			time.Sleep(1500 * time.Millisecond)
			d, _ := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c2.LocalPort})
			defer d.Close()
			for i := 0; i < 5; i++ {
				d.Write([]byte("probe"))
				time.Sleep(300 * time.Millisecond)
			}
			select {
			case <-hit:
				t.Fatalf("the %s exit forwarded to a port other than WireGuard's", e)
			case <-time.After(2 * time.Second):
			}
		})
	}
}

func freeUDP(t *testing.T) int {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func freeTCP(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestCarrierHealAndHandshake: a carrier tunnel's interface is healed like
// WireGuard's and its handshake age is collected (found on the real relay:
// the panel showed "no handshake" for a working carrier tunnel).
func TestCarrierHealAndHandshake(t *testing.T) {
	r, _ := carrierPair(t, contract.TunnelWGReality)
	sys := t.TempDir()
	os.MkdirAll(filepath.Join(sys, "sys/class/net/vt7"), 0o755)
	os.WriteFile(filepath.Join(sys, "sys/class/net/vt7/flags"), []byte("0x1090\n"), 0o644)
	ts := strconv.FormatInt(time.Now().Unix()-30, 10)
	fr := &FakeRunner{Outputs: map[string][]byte{"wg show vt7 latest-handshakes": []byte("peerkey=\t" + ts + "\n")}}
	a := &Agent{Runner: fr, Cfg: Config{SysRoot: sys, DataDir: t.TempDir()}, tun: newTunnelMgr()}
	a.tun.applied[7] = r
	a.tun.status[r.ID] = &contract.TunnelStatus{ID: r.ID, Up: true}
	a.tunHeal(context.Background())
	if !strings.Contains(strings.Join(fr.Calls, "\n"), "wg syncconf vt7") {
		t.Fatalf("carrier interface not healed: %v", fr.Calls)
	}
	a.tunCollect(context.Background())
	if age := a.tun.status[r.ID].HandshakeAge; age < 29 || age > 40 {
		t.Fatalf("handshake age %d", age)
	}
}

// TestTunFlushDNAT: a relay drops the conntrack entries of ports that leave
// or join a tunnel, and of every port of a removed tunnel (found on the real
// relay: a stale UDP 500 entry kept IKE going to a disabled tunnel's exit).
func TestTunFlushDNAT(t *testing.T) {
	r, _ := tunPair()
	n := r
	n.Ports = []contract.TunnelPort{{Proto: "tcp", Ingress: 443, Exit: 443}, {Proto: "udp", Ingress: 4500, Exit: 4500}}
	if got := tunPortsChanged(r, n); len(got) != 2 || got[0].Ingress != 500 || got[1].Ingress != 20000 {
		t.Fatalf("gone = %v", got)
	}
	if got := tunPortsChanged(n, r); len(got) != 1 || got[0].Ingress != 4500 {
		t.Fatalf("added = %v", got)
	}
	m := r
	m.ExitLocal = "172.31.26.73"
	if len(tunPortsChanged(r, m)) != len(r.Ports) {
		t.Fatal("new exit address: every port changes")
	}
	_, e := tunPair()
	if tunPortsChanged(e, e) != nil {
		t.Fatal("exit side has no DNAT")
	}
	fr := &FakeRunner{}
	a := &Agent{Runner: fr, Cfg: Config{SysRoot: t.TempDir(), DataDir: t.TempDir()}, tun: newTunnelMgr()}
	a.tunTeardown(context.Background(), r)
	got := strings.Join(fr.Calls, "\n")
	for _, want := range []string{"conntrack -D -p udp --orig-dst 91.107.246.197 --orig-port-dst 500", "conntrack -D -p tcp --orig-dst 91.107.246.197 --orig-port-dst 443"} {
		if !strings.Contains(got, want) {
			t.Fatalf("teardown misses %q:\n%s", want, got)
		}
	}
}
