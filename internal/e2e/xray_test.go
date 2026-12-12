// Package e2e holds integration tests that run real data-plane binaries.
// They are skipped unless the binaries are available:
//
//	XRAY_BIN=/path/to/xray go test ./internal/e2e/ -v
package e2e

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/agent"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func waitPort(port int, d time.Duration) error {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("port %d not listening", port)
}

func startXray(t *testing.T, bin, cfgPath string, waitFor int) *exec.Cmd {
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	logf, _ := os.Create(cfgPath + ".log")
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	if err := waitPort(waitFor, 10*time.Second); err != nil {
		b, _ := os.ReadFile(cfgPath + ".log")
		t.Fatalf("%v\n%s", err, b)
	}
	return cmd
}

type env struct {
	s     *store.Store
	node  *store.Node
	user  *store.User
	dir   string
	bin   string
	certs *agent.CertManager
}

func setup(t *testing.T) *env {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	ctx := context.Background()
	d, err := db.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	box, _ := secretbox.New(make([]byte, 32))
	s := store.New(d, box)
	s.EnsureDefaults(ctx)
	n, _ := s.CreateNode(ctx, store.NodeInput{Name: "local", Address: "127.0.0.1"})
	u, err := s.CreateUser(ctx, store.UserInput{Username: "e2e_user", DataLimitGB: 1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// the access log (client ip:port -> user, xrayconn.go) in the test dir
	oldLog := agent.XrayAccessLog
	agent.XrayAccessLog = filepath.Join(dir, "access.log")
	t.Cleanup(func() { agent.XrayAccessLog = oldLog })
	return &env{s: s, node: n, user: u, dir: dir, bin: bin, certs: &agent.CertManager{Dir: filepath.Join(dir, "certs"), CacheDir: filepath.Join(dir, "acme")}}
}

// renderServer renders the node's Xray config as the agent does. allow
// lists the test's own target addresses (CIDR): Xray ≥ 26.11 refuses
// private and loopback targets on proxy inbounds by default, and the local
// test servers can only listen on loopback; the allow is added to the
// freedom outbounds of the test copy only (never in the agent).
func (e *env) renderServer(t *testing.T, allow ...string) string {
	ctx := context.Background()
	sn, err := protocols.LoadSnapshot(ctx, e.s, protocols.Env{})
	if err != nil {
		t.Fatal(err)
	}
	st := sn.BuildNodeState(e.node.ID, 1)
	if st.Xray == nil {
		t.Fatal("no xray state rendered")
	}
	cfg, err := agent.RenderXray(st.Xray, st.SpeedLimits, func(ib contract.XrayInbound) (string, string) {
		c, k, _ := e.certs.Ensure(ctx, ib.TLS)
		return c, k
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(allow) > 0 {
		cfg = allowTargets(t, cfg, allow)
	}
	p := filepath.Join(e.dir, "server.json")
	os.WriteFile(p, cfg, 0o600)
	out, err := exec.Command(e.bin, "run", "-test", "-c", p).CombinedOutput()
	if err != nil {
		t.Fatalf("xray rejected rendered server config: %v\n%s\n%s", err, out, cfg)
	}
	return p
}

func allowTargets(t *testing.T, cfg []byte, allow []string) []byte {
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	obs, _ := m["outbounds"].([]any)
	for _, o := range obs {
		ob := o.(map[string]any)
		if ob["protocol"] != "freedom" {
			continue
		}
		st, _ := ob["settings"].(map[string]any)
		if st == nil {
			st = map[string]any{}
			ob["settings"] = st
		}
		st["finalRules"] = []any{map[string]any{"action": "allow", "ip": allow}}
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const forgedXFF = "203.0.113.77"

func clientConfig(t *testing.T, link string, httpPort int) []byte {
	po, err := protocols.ParseOutboundLink("proxy", link)
	if err != nil {
		t.Fatalf("parse %s: %v", link, err)
	}
	// every WebSocket client forges X-Forwarded-For, like an attacker hiding
	// its address: the server must ignore it (no trusted proxy configured)
	if ss, ok := po.Config["streamSettings"].(map[string]any); ok && ss["network"] == "ws" {
		ws, _ := ss["wsSettings"].(map[string]any)
		if ws == nil {
			ws = map[string]any{}
			ss["wsSettings"] = ws
		}
		ws["headers"] = map[string]any{"X-Forwarded-For": forgedXFF}
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{map[string]any{"tag": "http", "listen": "127.0.0.1", "port": httpPort, "protocol": "http"}},
		"outbounds": []any{po.Config},
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	return b
}

func fetchVia(proxyPort int, target string) (int, error) {
	pu, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort))
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := c.Get(target)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	return int(n), err
}

func TestXrayEndToEndAllInboundsAccountingAndQuota(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	payload := make([]byte, 256*1024)
	rand.Read(payload)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer origin.Close()
	// Local TLS 1.3 server used as the REALITY cover target (no internet in CI sandboxes).
	cover := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("cover")) }))
	cover.EnableHTTP2 = true
	cover.StartTLS()
	defer cover.Close()
	coverAddr := strings.TrimPrefix(cover.URL, "https://")

	core, _ := e.s.SaveCore(ctx, &store.Core{Name: "xray-local", Protocol: "xray"})
	e.s.SetCoreNodes(ctx, core.ID, []int64{e.node.ID})
	r := protocols.GenerateReality("example.com")
	inputs := []protocols.InboundInput{
		{Tag: "vless-reality", Protocol: "vless", Transport: "tcp", Security: "reality", Port: freePort(t), SNI: "example.com", RealityDest: coverAddr, RealityPriv: r.PrivateKey},
		{Tag: "vless-ws", Protocol: "vless", Transport: "ws", Security: "none", Port: freePort(t), Path: "/ws"},
		{Tag: "vmess-ws", Protocol: "vmess", Transport: "ws", Security: "none", Port: freePort(t), Path: "/vm"},
		{Tag: "trojan-grpc-tls", Protocol: "trojan", Transport: "grpc", Security: "tls", Port: freePort(t), SNI: "localhost", ServiceName: "tg", TLSMode: "self"},
		{Tag: "vless-grpc-reality", Protocol: "vless", Transport: "grpc", Security: "reality", Port: freePort(t), SNI: "example.com", ServiceName: "vg", RealityDest: coverAddr, RealityPriv: r.PrivateKey},
		{Tag: "ss2022", Protocol: "shadowsocks", Port: freePort(t), SSMethod: "2022-blake3-aes-128-gcm"},
		{Tag: "ss-classic", Protocol: "shadowsocks", Port: freePort(t), SSMethod: "aes-256-gcm"},
	}
	for _, in := range inputs {
		ib, err := protocols.NormalizeInbound(core.ID, in, nil)
		if err != nil {
			t.Fatalf("%s: %v", in.Tag, err)
		}
		ib, err = e.s.SaveInbound(ctx, ib)
		if err != nil {
			t.Fatal(err)
		}
		id := ib.ID
		if _, err := e.s.SaveHost(ctx, &store.Host{Remark: "{USERNAME}-" + in.Tag, Address: "127.0.0.1", Protocol: in.Protocol, CoreID: core.ID, InboundID: &id, NodeID: &e.node.ID, Public: true}); err != nil {
			t.Fatal(err)
		}
	}
	serverCfg := e.renderServer(t, "127.0.0.1/32")
	startXray(t, e.bin, serverCfg, agent.XrayAPIPort)
	for _, in := range inputs {
		waitPort(in.Port, 5*time.Second)
	}

	sc, _ := subscription.Load(ctx, e.s, e.user)
	items := sc.Build()
	if len(items) != len(inputs) {
		t.Fatalf("expected %d links, got %d", len(inputs), len(items))
	}
	ok := 0
	for _, it := range items {
		port := freePort(t)
		cp := filepath.Join(e.dir, fmt.Sprintf("client-%d.json", it.HostID))
		os.WriteFile(cp, clientConfig(t, it.Link, port), 0o600)
		startXray(t, e.bin, cp, port)
		n, err := fetchVia(port, origin.URL)
		if err != nil || n != len(payload) {
			t.Errorf("%s: fetch through tunnel failed: n=%d err=%v\nlink=%s", it.Remark, n, err, it.Link)
			continue
		}
		ok++
		t.Logf("OK %s", it.Remark)
	}
	if ok != len(items) {
		t.Fatalf("%d/%d inbounds passed", ok, len(items))
	}

	// Accounting: xray stats for the user, reset on read.
	rt := &agent.XrayRuntime{Bin: e.bin, Runner: agent.ExecRunner{}}
	stats, err := rt.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := stats.Total(e.user.ID)
	for _, it := range items {
		if stats[e.user.ID][it.Protocol][1] <= 0 {
			t.Errorf("no downlink attributed to protocol %s: %v", it.Protocol, stats[e.user.ID])
		}
	}
	if got[1] < int64(len(payload)*len(items)) {
		t.Fatalf("downlink %d < transferred %d", got[1], len(payload)*len(items))
	}
	again, _ := rt.Collect(ctx)
	if again.Total(e.user.ID)[1] != 0 {
		t.Fatal("stats were not reset (would double count)")
	}
	// The access log maps every proxied connection to its user with the
	// client's port (per-connection cut-off), checked against the real xray.
	logged, _ := os.ReadFile(agent.XrayAccessLog)
	mine := 0
	for k, uid := range agent.ParseXrayAccessConns(logged) {
		if uid == e.user.ID && !strings.HasSuffix(k, "|0") {
			mine++
		}
	}
	if mine < len(items) {
		t.Fatalf("access log: %d connections of the user mapped for %d inbounds:\n%s", mine, len(items), logged)
	}
	// a forged X-Forwarded-For must not become the client address
	if strings.Contains(string(logged), forgedXFF) {
		t.Fatalf("xray took the forged X-Forwarded-For as the client address:\n%s", logged)
	}
	// Ingest exactly once, then exhaust the quota and verify cut-off.
	batch := contract.UsageBatch{Seq: 1, At: time.Now().Unix(), Entries: []contract.UsageEntry{{UserID: e.user.ID, Protocol: "vless", Up: got[0], Down: got[1]}}}
	e.s.IngestUsage(ctx, e.node.ID, "e2e", []contract.UsageBatch{batch})
	e.s.IngestUsage(ctx, e.node.ID, "e2e", []contract.UsageBatch{batch})
	u, _ := e.s.GetUser(ctx, e.user.ID)
	if u.UsedBytes != got[0]+got[1] {
		t.Fatalf("used=%d want %d", u.UsedBytes, got[0]+got[1])
	}
	res, _ := e.s.IngestUsage(ctx, e.node.ID, "e2e", []contract.UsageBatch{{Seq: 2, At: time.Now().Unix(), Entries: []contract.UsageEntry{{UserID: e.user.ID, Protocol: "wireguard", Down: 1 << 30}}}})
	u, _ = e.s.GetUser(ctx, e.user.ID)
	if u.Status != store.StatusLimited || len(res.ChangedUsers) != 1 {
		t.Fatalf("quota shared with other protocols must limit the user: %s", u.Status)
	}
	// Re-render: the limited user must disappear from the data plane.
	sn, _ := protocols.LoadSnapshot(ctx, e.s, protocols.Env{})
	st := sn.BuildNodeState(e.node.ID, 2)
	for _, ib := range st.Xray.Inbounds {
		if len(ib.Users) != 0 {
			t.Fatalf("limited user still on inbound %s", ib.Tag)
		}
	}
	t.Log("quota enforcement: limited user removed from every inbound")
	_ = slog.Default()
}

// Xray ≥ 26.11 on the nodes (v1.4.0): a user cannot reach the node's
// loopback or private addresses through a proxy inbound, even before the
// kernel rules (VASLID-OUT) apply: the config the agent renders, without
// the test-only allow, refuses the loopback target the other test reaches.
func TestXrayRefusesPrivateTargets(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("private")) }))
	defer origin.Close()
	core, _ := e.s.SaveCore(ctx, &store.Core{Name: "xray-private", Protocol: "xray"})
	e.s.SetCoreNodes(ctx, core.ID, []int64{e.node.ID})
	in := protocols.InboundInput{Tag: "vless-ws", Protocol: "vless", Transport: "ws", Security: "none", Port: freePort(t), Path: "/ws"}
	ib, err := protocols.NormalizeInbound(core.ID, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	ib, err = e.s.SaveInbound(ctx, ib)
	if err != nil {
		t.Fatal(err)
	}
	id := ib.ID
	if _, err := e.s.SaveHost(ctx, &store.Host{Remark: "{USERNAME}-p", Address: "127.0.0.1", Protocol: "vless", CoreID: core.ID, InboundID: &id, NodeID: &e.node.ID, Public: true}); err != nil {
		t.Fatal(err)
	}
	startXray(t, e.bin, e.renderServer(t), agent.XrayAPIPort)
	waitPort(in.Port, 5*time.Second)
	sc, _ := subscription.Load(ctx, e.s, e.user)
	items := sc.Build()
	if len(items) != 1 {
		t.Fatalf("expected 1 link, got %d", len(items))
	}
	port := freePort(t)
	cp := filepath.Join(e.dir, "client-private.json")
	os.WriteFile(cp, clientConfig(t, items[0].Link, port), 0o600)
	startXray(t, e.bin, cp, port)
	if n, err := fetchVia(port, origin.URL); err == nil && n > 0 {
		t.Fatalf("loopback target reached through the tunnel (%d bytes)", n)
	}
}

// W-16 against a real Xray: an app device's own credentials carry real
// traffic on every Xray protocol, the bytes are the user's (split by
// protocol), and once the device is revoked its credentials stop working
// while the user's own links keep working.
func TestXrayDeviceCredentialsEndToEnd(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	payload := make([]byte, 128*1024)
	rand.Read(payload)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer origin.Close()
	cover := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("cover")) }))
	cover.EnableHTTP2 = true
	cover.StartTLS()
	defer cover.Close()
	coverAddr := strings.TrimPrefix(cover.URL, "https://")
	e.s.UpdateNodeHealth(ctx, e.node.ID, store.NodeHealthUpdate{Status: "online", Health: contract.Status{Features: []string{contract.FeatureDeviceCreds}}, Seen: true})
	core, _ := e.s.SaveCore(ctx, &store.Core{Name: "xray-dev", Protocol: "xray"})
	e.s.SetCoreNodes(ctx, core.ID, []int64{e.node.ID})
	r := protocols.GenerateReality("example.com")
	inputs := []protocols.InboundInput{
		{Tag: "vless-reality", Protocol: "vless", Transport: "tcp", Security: "reality", Port: freePort(t), SNI: "example.com", RealityDest: coverAddr, RealityPriv: r.PrivateKey},
		{Tag: "vmess-ws", Protocol: "vmess", Transport: "ws", Security: "none", Port: freePort(t), Path: "/vm"},
		{Tag: "trojan-grpc-tls", Protocol: "trojan", Transport: "grpc", Security: "tls", Port: freePort(t), SNI: "localhost", ServiceName: "tg", TLSMode: "self"},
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
	if _, err := e.s.DB.ExecContext(ctx, `INSERT INTO app_devices(user_id,key_id,public_key,created_at) VALUES(?,?,?,?)`, e.user.ID, "k-e2e", "pk", 1); err != nil {
		t.Fatal(err)
	}
	e.s.EnsureAppDeviceCreds(ctx)
	creds, _ := e.s.ActiveDeviceCreds(ctx)
	dev := creds[e.user.ID][0]
	links := func(asDevice bool) []subscription.Item {
		sc, _ := subscription.Load(ctx, e.s, e.user)
		if asDevice {
			sc.User, sc.DeviceID = dev.AsUser(e.user), dev.DeviceID
		}
		return sc.Build()
	}
	devLinks, userLinks := links(true), links(false)
	run := func(name string) *exec.Cmd {
		cfg := e.renderServer(t, "127.0.0.1/32")
		cmd := startXray(t, e.bin, cfg, agent.XrayAPIPort)
		for _, in := range inputs {
			waitPort(in.Port, 5*time.Second)
		}
		return cmd
	}
	fetch := func(it subscription.Item) (int, error) {
		port := freePort(t)
		cp := filepath.Join(e.dir, fmt.Sprintf("c-%d-%d.json", it.HostID, port))
		os.WriteFile(cp, clientConfig(t, it.Link, port), 0o600)
		cmd := startXray(t, e.bin, cp, port)
		defer cmd.Process.Kill()
		return fetchVia(port, origin.URL)
	}
	srv := run("with device")
	for _, it := range devLinks {
		if n, err := fetch(it); err != nil || n != len(payload) {
			t.Fatalf("%s: device credential carried no traffic: n=%d err=%v", it.Remark, n, err)
		}
	}
	rt := &agent.XrayRuntime{Bin: e.bin, Runner: agent.ExecRunner{}}
	stats, err := rt.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range devLinks {
		if stats[e.user.ID][it.Protocol][1] < int64(len(payload)) {
			t.Errorf("%s: device bytes not charged to the user: %v", it.Protocol, stats[e.user.ID])
		}
	}
	// revoke: the re-rendered state has no device credentials
	srv.Process.Kill()
	srv.Wait()
	if err := e.s.RevokeAppDevice(ctx, dev.DeviceID, "e2e"); err != nil {
		t.Fatal(err)
	}
	run("revoked")
	for _, it := range devLinks {
		if n, err := fetch(it); err == nil && n == len(payload) {
			t.Errorf("%s: revoked device credential still works", it.Remark)
		}
	}
	for _, it := range userLinks {
		if n, err := fetch(it); err != nil || n != len(payload) {
			t.Errorf("%s: the user's own link stopped with the device: n=%d err=%v", it.Remark, n, err)
		}
	}
}
