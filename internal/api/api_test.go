package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/agent"
	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/backup"
	"github.com/amindarwishorg/vaslid-panel/internal/certs"
	"github.com/amindarwishorg/vaslid-panel/internal/db"
	"github.com/amindarwishorg/vaslid-panel/internal/jobs"
	"github.com/amindarwishorg/vaslid-panel/internal/nodes"
	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/telemetry"
)

type harness struct {
	t    *testing.T
	srv  *Server
	ts   *httptest.Server
	s    *store.Store
	dir  string
	csrf string
	c    *http.Client
}

func newHarness(t *testing.T) *harness {
	dir := t.TempDir()
	d, err := db.Open(filepath.Join(dir, "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	key, _ := secretbox.LoadOrCreateKey(filepath.Join(dir, "master.key"))
	box, _ := secretbox.New(key)
	s := store.New(d, box)
	s.EnsureDefaults(context.Background())
	ca, err := certs.LoadOrCreateCA(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &Server{S: s, CA: ca, Jobs: jobs.NewRegistry(), Sampler: telemetry.New(), Log: log,
		Paths: backup.Paths{DBPath: filepath.Join(dir, "v.db"), MasterKey: filepath.Join(dir, "master.key"), PKIDir: filepath.Join(dir, "pki")}}
	srv.Nodes = nodes.NewManager(s, ca, srv.Env, log)
	srv.Nodes.GeoURL = ""
	srv.Web = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>spa</html>")) })
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar = jar
	if _, err := s.CreateAdmin(context.Background(), "owner", "owner-password-1", true, nil); err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, srv: srv, ts: ts, s: s, dir: dir, c: c}
}

func (h *harness) do(method, path string, body any, csrf bool) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.ts.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if csrf {
		req.Header.Set("X-CSRF-Token", h.csrf)
	}
	resp, err := h.c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		m = map[string]any{"_raw": string(raw)}
	}
	return resp.StatusCode, m
}

func (h *harness) login(user, pass, totp string) int {
	code, m := h.do("POST", "/api/auth/login", map[string]string{"username": user, "password": pass, "totp": totp}, false)
	if code == 200 {
		h.csrf = m["csrf"].(string)
	}
	return code
}

func TestAuthCSRFAndRBAC(t *testing.T) {
	h := newHarness(t)
	if code, _ := h.do("GET", "/api/users", nil, false); code != 401 {
		t.Fatalf("unauthenticated access: %d", code)
	}
	if h.login("owner", "wrong-password", "") != 401 {
		t.Fatal("wrong password accepted")
	}
	if h.login("owner", "owner-password-1", "") != 200 {
		t.Fatal("login failed")
	}
	if code, _ := h.do("POST", "/api/users", map[string]any{"username": "nocsrf"}, false); code != 403 {
		t.Fatalf("POST without CSRF token must be rejected: %d", code)
	}
	code, m := h.do("POST", "/api/users", map[string]any{"username": "ali_1", "data_limit_gb": 10, "device_limit": 2}, true)
	if code != 200 || m["username"] != "ali_1" {
		t.Fatalf("create user: %d %v", code, m)
	}
	// AJAX error message is returned in Persian with the reason
	code, m = h.do("POST", "/api/users", map[string]any{"username": "ali_1"}, true)
	if code != 400 || !strings.Contains(m["error"].(string), "قبلاً") {
		t.Fatalf("duplicate: %d %v", code, m)
	}
	code, m = h.do("POST", "/api/users/bulk", map[string]any{"prefix": "shop", "count": 3, "start_from": 5}, true)
	if code != 200 || m["created"].(float64) != 3 {
		t.Fatalf("bulk: %d %v", code, m)
	}
	code, m = h.do("GET", "/api/users?status=active&per_page=2&page=1", nil, false)
	if code != 200 || m["total"].(float64) != 4 || len(m["users"].([]any)) != 2 {
		t.Fatalf("list: %v", m)
	}
	// limited admin
	code, _ = h.do("POST", "/api/admins", map[string]any{"username": "support", "password": "support-pass-1", "permissions": []string{"users"}}, true)
	if code != 200 {
		t.Fatal("create admin", code)
	}
	// an admin with the settings permission (not owner)
	if code, _ = h.do("POST", "/api/admins", map[string]any{"username": "ops", "password": "ops-pass-12345", "permissions": []string{"settings"}}, true); code != 200 {
		t.Fatal("create settings admin", code)
	}
	code, m = h.do("POST", "/api/apikeys", map[string]any{"name": "bot"}, true)
	if code != 200 {
		t.Fatal("api key")
	}
	apiKey := m["key"].(string)
	h.do("POST", "/api/auth/logout", nil, true)
	if h.login("support", "support-pass-1", "") != 200 {
		t.Fatal("support login")
	}
	if code, _ := h.do("GET", "/api/users", nil, false); code != 200 {
		t.Fatal("support must access users")
	}
	for _, p := range []string{"/api/nodes/1", "/api/settings", "/api/cores/1", "/api/admins"} {
		if code, _ := h.do("GET", p, nil, false); code != 403 {
			t.Errorf("support must not access %s (%d)", p, code)
		}
	}
	if code, _ := h.do("POST", "/api/apikeys", map[string]any{"name": "x"}, true); code != 403 {
		t.Error("non-owner created an API key")
	}
	// the backup holds the master key and the CA key: owner only, also for an
	// admin with the settings permission
	h.do("POST", "/api/auth/logout", nil, true)
	if h.login("ops", "ops-pass-12345", "") != 200 {
		t.Fatal("settings admin login")
	}
	if code, _ := h.do("GET", "/api/settings", nil, false); code != 200 {
		t.Fatal("settings admin must read settings")
	}
	if code, _ := h.do("GET", "/api/settings/backup", nil, false); code != 403 {
		t.Fatalf("non-owner downloaded a backup (%d)", code)
	}
	// API key has full access without CSRF
	req, _ := http.NewRequest("GET", h.ts.URL+"/api/settings", nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, _ := h.ts.Client().Do(req)
	if resp.StatusCode != 200 {
		t.Fatal("api key rejected", resp.StatusCode)
	}
	// an API key may create another key (created_by is NULL, not admin 0)
	kreq, _ := http.NewRequest("POST", h.ts.URL+"/api/apikeys", strings.NewReader(`{"name":"bot2"}`))
	kreq.Header.Set("Authorization", "Bearer "+apiKey)
	kreq.Header.Set("Content-Type", "application/json")
	if kresp, err := h.ts.Client().Do(kreq); err != nil || kresp.StatusCode != 200 {
		t.Fatalf("API key could not create a key: %v %v", err, kresp.StatusCode)
	}
	req.Header.Set("Authorization", "Bearer vsl_wrong")
	resp, _ = h.ts.Client().Do(req)
	if resp.StatusCode != 401 {
		t.Fatal("bad api key accepted")
	}
}

func TestTwoFactorLogin(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	code, m := h.do("POST", "/api/auth/2fa/setup", nil, true)
	if code != 200 || !strings.HasPrefix(m["otpauth_url"].(string), "otpauth://totp/") {
		t.Fatal(m)
	}
	secret := m["secret"].(string)
	if code, _ := h.do("POST", "/api/auth/2fa/enable", map[string]string{"code": "000000", "password": "owner-password-1"}, true); code != 400 {
		t.Fatal("wrong code enabled 2fa")
	}
	cur, _ := auth.TOTPCode(secret, time.Now())
	if code, _ := h.do("POST", "/api/auth/2fa/enable", map[string]string{"code": cur, "password": "owner-password-1"}, true); code != 200 {
		t.Fatal("enable 2fa failed")
	}
	// a (stolen) session alone cannot replace the second factor
	if code, _ := h.do("POST", "/api/auth/2fa/setup", nil, true); code != 400 {
		t.Fatalf("2fa setup while enabled: %d", code)
	}
	h.do("POST", "/api/auth/logout", nil, true)
	code, m = h.do("POST", "/api/auth/login", map[string]string{"username": "owner", "password": "owner-password-1"}, false)
	if code != 401 || m["totp_required"] != true {
		t.Fatalf("2fa not required: %v", m)
	}
	// the enabling code was burned: the next step's code (accepted ±1 step)
	cur, _ = auth.TOTPCode(secret, time.Now().Add(30*time.Second))
	if h.login("owner", "owner-password-1", cur) != 200 {
		t.Fatal("2fa login failed")
	}
	// Security review: a TOTP code is single-use (no replay of a captured code)
	h.do("POST", "/api/auth/logout", nil, true)
	if code := h.login("owner", "owner-password-1", cur); code == 200 {
		t.Fatal("the same TOTP code was accepted twice")
	}
}

func TestLoginRateLimit(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 10; i++ {
		h.login("owner", "bad-password-x", "")
	}
	if code := h.login("owner", "owner-password-1", ""); code != 429 {
		t.Fatalf("brute force not limited: %d", code)
	}
}

func TestSubscriptionAndDeviceLimit(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "subuser", DeviceLimit: 1, DataLimitGB: 2}, 0)
	get := func(ua, hwid, accept string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", h.ts.URL+"/sub/"+u.SubToken, nil)
		req.Header.Set("User-Agent", ua)
		if hwid != "" {
			req.Header.Set("X-Hwid", hwid)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	resp, body := get("Mozilla/5.0 (Linux; Android 14)", "", "text/html")
	if resp.StatusCode != 200 || !strings.Contains(body, "subuser") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "nonce-") {
		t.Fatalf("sub page: %d", resp.StatusCode)
	}
	resp, body = get("v2rayNG/1.9.0", "device-A", "")
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Subscription-Userinfo"), "total=2147483648") {
		t.Fatalf("client fetch: %d %v", resp.StatusCode, resp.Header)
	}
	if _, err := base64.StdEncoding.DecodeString(body); err != nil {
		t.Fatal("body is not base64")
	}
	resp, _ = get("Hiddify/2.0", "device-B", "")
	if resp.StatusCode != 403 {
		t.Fatalf("second device must be rejected when limit is 1: %d", resp.StatusCode)
	}
	resp, _ = get("v2rayNG/1.9.0", "device-A", "")
	if resp.StatusCode != 200 {
		t.Fatal("known device rejected")
	}
	rep, _ := h.s.UserConnectionReport(ctx, u.ID)
	if len(rep.Access) < 3 {
		t.Fatal("access log not recorded")
	}
	if r, _ := h.ts.Client().Get(h.ts.URL + "/sub/notatoken"); r.StatusCode != 404 {
		t.Fatal("invalid token")
	}
	// self service reset requires the page CSRF value
	form := "csrf=" + h.srv.subCSRF(u.SubToken)
	c := h.ts.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r, _ := c.Post(h.ts.URL+"/sub/"+u.SubToken+"/reset", "application/x-www-form-urlencoded", strings.NewReader(form))
	if r.StatusCode != 303 {
		t.Fatalf("reset: %d", r.StatusCode)
	}
	if r, _ := c.Post(h.ts.URL+"/sub/"+u.SubToken+"/reset", "application/x-www-form-urlencoded", strings.NewReader("csrf=x")); r.StatusCode != 404 && r.StatusCode != 400 {
		t.Fatalf("old token still accepted: %d", r.StatusCode)
	}
}

func freePort(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestEnrollAndSyncWithRealAgent runs a real agent (fake system commands)
// over mutual TLS: enrolment with a one-time token, state push, usage ingest.
func TestEnrollAndSyncWithRealAgent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	port := freePort(t)
	code, m := h.do("POST", "/api/nodes", map[string]any{"name": "germany", "address": "127.0.0.1", "agent_port": port, "usage_ratio": 1}, true)
	if code != 200 {
		t.Fatal(m)
	}
	nodeID := int64(m["id"].(float64))
	tok, _ := h.s.CreateEnrollToken(ctx, nodeID, time.Hour)

	sum := sha256.Sum256(h.ts.Certificate().Raw)
	acfg := agent.Config{EtcDir: filepath.Join(h.dir, "agent-etc"), DataDir: filepath.Join(h.dir, "agent-data"), BinDir: "/bin", SysRoot: filepath.Join(h.dir, "root"), DryRun: true}
	if err := agent.Enroll(ctx, acfg, agent.EnrollOptions{PanelURL: h.ts.URL, Token: tok, Port: port, PanelSHA256: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatal(err)
	}
	if err := agent.Enroll(ctx, acfg, agent.EnrollOptions{PanelURL: h.ts.URL, Token: tok, Port: port, PanelSHA256: hex.EncodeToString(sum[:])}); err == nil {
		t.Fatal("enrolment token reused")
	}
	loaded, _ := agent.LoadConfig(filepath.Join(acfg.EtcDir, "agent.json"))
	loaded.DryRun, loaded.SysRoot, loaded.DataDir, loaded.BinDir = true, acfg.SysRoot, acfg.DataDir, "/bin"
	runner := &agent.FakeRunner{Outputs: map[string][]byte{"ip -o route get": []byte("1.1.1.1 dev eth0")}}
	ag, err := agent.New(loaded, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	go ag.Serve(actx)
	time.Sleep(300 * time.Millisecond)

	// a wireguard core active on the node, public host, one user
	code, m = h.do("POST", "/api/cores", map[string]any{"name": "wg-de", "protocol": "wireguard", "config": map[string]any{"port": 51820, "mtu": 1420}}, true)
	if code != 200 {
		t.Fatal(m)
	}
	coreID := m["id"].(float64)
	if code, m = h.do("PUT", fmt.Sprintf("/api/cores/%d/nodes", int(coreID)), map[string]any{"node_ids": []int64{nodeID}}, true); code != 200 {
		t.Fatal(m)
	}
	if code, m = h.do("POST", "/api/hosts", map[string]any{"remark": "wg-germany-host", "address": "de.example.com", "protocol": "wireguard", "core_id": coreID, "node_id": nodeID, "public": true}, true); code != 200 {
		t.Fatal(m)
	}
	wgHost := int64(m["id"].(float64))
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "wguser", DataLimitGB: 1}, 0)
	h.s.BumpRevisions(ctx, nil)

	// Saving cores/hosts also bumps revisions from background triggers; under
	// load one can land after the sync, so sync until the node caught up.
	var n *store.Node
	for i := 0; i < 10; i++ {
		code, m = h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", nodeID), nil, true)
		if code != 200 || m["online"] != true {
			t.Fatalf("sync: %v", m)
		}
		n, _ = h.s.GetNode(ctx, nodeID)
		if n.AppliedRevision == n.DesiredRevision {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if n.Status != "online" || n.AppliedRevision != n.DesiredRevision || n.AgentVersion == "" {
		t.Fatalf("node not online/applied: %+v", n)
	}
	st := ag.Status()
	if len(st.Services) == 0 {
		t.Fatal("agent did not apply wireguard")
	}
	// usage: wireguard counters grow -> ingested once
	iface := agent.WGIface(int64(coreID))
	dump := func(rx, tx int64) []byte {
		return []byte(fmt.Sprintf("p\tq\t51820\toff\n%s\t(none)\t1.2.3.4:5\t10.66.0.%d/32\t%d\t%d\t%d\t0\n", u.WGPublicKey, u.ID+1, time.Now().Unix()-3, rx, tx))
	}
	// the interface is known before the peer's first sample (the lease push
	// of the sync above may already have collected): the peer's first sample
	// counts from 0, so 5000+9000 bytes in all
	ag.CollectOnce(ctx)
	runner.Outputs["wg show "+iface] = dump(1000, 1000)
	ag.CollectOnce(ctx)
	runner.Outputs["wg show "+iface] = dump(5000, 9000)
	ag.CollectOnce(ctx)
	h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", nodeID), nil, true)
	h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", nodeID), nil, true) // retry must not double count
	got, _ := h.s.GetUser(ctx, u.ID)
	if got.UsedBytes != 14000 {
		t.Fatalf("usage via agent: %d", got.UsedBytes)
	}
	if !got.Online {
		t.Fatal("wireguard session must mark the user online")
	}
	// v1.2.0 status levels (§21): every level from its own evidence
	hst, _ := h.s.GetHost(ctx, wgHost)
	lv := h.srv.runHostCheck(ctx, hst).Levels
	if lv.Configured != "yes" || lv.Listening != "yes" || lv.Reachable != "unknown" || lv.Authenticated != "yes" || lv.TrafficVerified != "yes" {
		t.Fatalf("levels %+v", lv)
	}
	code, m = h.do("GET", fmt.Sprintf("/api/nodes/%d", nodeID), nil, false)
	if code != 200 || m["today_bytes"].(float64) != 14000 {
		t.Fatalf("node traffic: %v", m["today_bytes"])
	}
	code, m = h.do("GET", "/api/dashboard", nil, false)
	if code != 200 || m["nodes_online"].(float64) != 1 {
		t.Fatalf("dashboard: %v", m)
	}
	// wrong client certificate: a plain TLS client cannot talk to the agent
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: nil}, Timeout: 3 * time.Second}
	if _, err := plain.Get(fmt.Sprintf("https://127.0.0.1:%d/v1/status", port)); err == nil {
		t.Fatal("agent accepted a client without the panel certificate")
	}
	// Byte lease: the panel grants the node a ceiling for a limited user; the
	// node holds the user by itself once its counter reaches it (no panel
	// round trip), and the panel's grant never exceeds the remaining quota.
	upd, _ := h.s.GetUser(ctx, u.ID)
	lim := float64(upd.UsedBytes+50000) / float64(1<<30)
	if code, m = h.do("PUT", fmt.Sprintf("/api/users/%d", u.ID), map[string]any{"username": upd.Username, "data_limit_gb": lim, "group_ids": []int64{}}, true); code != 200 {
		t.Fatalf("set limit: %v", m)
	}
	h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", nodeID), nil, true)
	epoch, cum, ceil := agentLease(ag)
	if c, ok := ceil[u.ID]; !ok || c <= cum[u.ID] || c-cum[u.ID] > 50000 {
		t.Fatalf("lease (epoch %s): ceiling %d cum %d", epoch, ceil[u.ID], cum[u.ID])
	}
	runner.Outputs["wg show "+iface] = dump(5000, 9000+60000) // 60 kB more than the lease
	ag.CollectOnce(ctx)
	if !ag.IsHeld(u.ID) {
		t.Fatal("node did not hold the user at its lease")
	}
	// mTLS certificate rotation through the API: new key on the agent, served
	// without restart; afterwards only the new certificate is accepted.
	before, _ := h.s.NodeCertPins(ctx, int64(nodeID))
	code, m = h.do("POST", fmt.Sprintf("/api/nodes/%d/rotate-cert", nodeID), nil, true)
	if code != 200 {
		t.Fatalf("rotate: %d %v", code, m)
	}
	after, _ := h.s.NodeCertPins(ctx, int64(nodeID))
	if len(before) != 1 || len(after) != 1 || before[0] == after[0] {
		t.Fatalf("pins before %v after %v", before, after)
	}
	if code, m = h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", nodeID), nil, true); code != 200 || m["online"] != true {
		t.Fatalf("sync after rotation: %v", m)
	}
	// revocation: the panel stops trusting the node at once
	if code, _ = h.do("POST", fmt.Sprintf("/api/nodes/%d/revoke-cert", nodeID), nil, true); code != 200 {
		t.Fatal("revoke")
	}
	if code, m = h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", nodeID), nil, true); m["online"] == true {
		t.Fatalf("revoked node still trusted: %v", m)
	}
}

func TestPortConflictOnActivation(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	_, m := h.do("POST", "/api/nodes", map[string]any{"name": "n1", "address": "1.2.3.4"}, true)
	nid := m["id"]
	_, a := h.do("POST", "/api/cores", map[string]any{"name": "wg1", "protocol": "wireguard", "config": map[string]any{"port": 51820}}, true)
	_, b := h.do("POST", "/api/cores", map[string]any{"name": "hy", "protocol": "hysteria2", "config": map[string]any{"port": 51820}}, true)
	if code, _ := h.do("PUT", fmt.Sprintf("/api/cores/%v/nodes", a["id"]), map[string]any{"node_ids": []any{nid}}, true); code != 200 {
		t.Fatal("first activation")
	}
	code, m := h.do("PUT", fmt.Sprintf("/api/cores/%v/nodes", b["id"]), map[string]any{"node_ids": []any{nid}}, true)
	if code != 400 || !strings.Contains(m["error"].(string), "51820/udp") {
		t.Fatalf("udp port conflict must be rejected: %d %v", code, m)
	}
}

func TestSettingsValidation(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	if code, _ := h.do("PUT", "/api/settings", map[string]string{"sub_path": "/api"}, true); code != 400 {
		t.Fatal("sub path /api accepted")
	}
	if code, _ := h.do("PUT", "/api/settings", map[string]string{"panel_path": "/../etc"}, true); code != 400 {
		t.Fatal("bad panel path accepted")
	}
	if code, _ := h.do("PUT", "/api/settings", map[string]string{"evil": "1"}, true); code != 400 {
		t.Fatal("unknown setting accepted")
	}
	if code, _ := h.do("PUT", "/api/settings", map[string]string{"vpn_dns": "1.1.1.1,9.9.9.9", "server_name": "Vaslid DE"}, true); code != 200 {
		t.Fatal("valid settings rejected")
	}
	req, _ := http.NewRequest("GET", h.ts.URL+"/api/settings/backup", nil)
	resp, _ := h.c.Do(req)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || len(b) < 100 || b[0] != 0x1f {
		t.Fatalf("backup download: %d", resp.StatusCode)
	}
}

// SSH credentials: a malformed fingerprint is rejected, a valid one is kept
// as the expected host key, and the credentials can be deleted (they were
// kept forever before; found while revoking a one-off install key).
func TestSSHCredentialsFingerprintAndDelete(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	code, m := h.do("POST", "/api/nodes", map[string]any{"name": "n1", "address": "n1.example.com", "agent_port": 62050, "usage_ratio": 1}, true)
	if code != 200 {
		t.Fatal(m)
	}
	id := strconv.FormatInt(int64(m["id"].(float64)), 10)
	if code, _ := h.do("PUT", "/api/nodes/"+id+"/ssh", map[string]any{"username": "root", "auth_method": "password", "password": "x", "host_key_fingerprint": "md5:aa"}, true); code != 400 {
		t.Fatal("malformed fingerprint accepted")
	}
	fp := "SHA256:tDnf4vvczldEqlyUyj7A8mxrE6a5XVoXR2xRXDMTaBw"
	if code, m := h.do("PUT", "/api/nodes/"+id+"/ssh", map[string]any{"username": "root", "auth_method": "password", "password": "x", "host_key_fingerprint": fp}, true); code != 200 {
		t.Fatal(m)
	}
	if _, m := h.do("GET", "/api/nodes/"+id+"/ssh", nil, false); m["saved"] != true || m["host_key"] != fp {
		t.Fatalf("fingerprint not stored: %v", m)
	}
	if code, _ := h.do("DELETE", "/api/nodes/"+id+"/ssh", nil, true); code != 200 {
		t.Fatal("delete failed")
	}
	if _, m := h.do("GET", "/api/nodes/"+id+"/ssh", nil, false); m["saved"] != false {
		t.Fatalf("credentials still stored: %v", m)
	}
	// Security review: without a verified fingerprint the panel no longer
	// trusts whatever answers first, unless the admin explicitly chooses it.
	if code, _ := h.do("PUT", "/api/nodes/"+id+"/ssh", map[string]any{"username": "root", "auth_method": "password", "password": "x"}, true); code != 400 {
		t.Fatal("credentials without host-key fingerprint accepted")
	}
	if code, _ := h.do("PUT", "/api/nodes/"+id+"/ssh", map[string]any{"username": "root", "auth_method": "password", "password": "x", "accept_unverified_host_key": true}, true); code != 200 {
		t.Fatal("explicit first-use trust refused")
	}
	// panel SSH identity: public data only
	code, m = h.do("GET", "/api/settings/panel-ssh-key", nil, false)
	raw, _ := json.Marshal(m)
	if code != 200 || !strings.HasPrefix(m["fingerprint"].(string), "SHA256:") || strings.Contains(string(raw), "PRIVATE") || !strings.Contains(m["authorized_line"].(string), "ssh-ed25519 ") {
		t.Fatalf("panel key: %d %s", code, raw)
	}
	if code, m = h.do("PUT", "/api/nodes/"+id+"/ssh", map[string]any{"username": "root", "auth_method": "panel_key", "host_key_fingerprint": fp}, true); code != 200 {
		t.Fatalf("panel_key credentials: %v", m)
	}
	// Security review (High): migration sends the whole backup, master key
	// included; it must not trust an unverified host key.
	if code, m = h.do("POST", "/api/settings/migrate", map[string]any{"host": "203.0.113.9", "username": "root", "password": "x"}, true); code != 400 {
		t.Fatalf("migration without host-key fingerprint accepted: %d %v", code, m)
	}
}

func agentLease(a *agent.Agent) (string, map[int64]int64, map[int64]int64) { return a.LeaseState() }

// P1 install-error display: a failed one-command install (or enrolment with a
// used/expired token) shows its reason on the node page instead of a silent
// "pending"; untrusted text is cleaned; only the node's token is accepted.
func TestInstallErrorIsShownOnTheNode(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	ctx := context.Background()
	code, m := h.do("POST", "/api/nodes", map[string]any{"name": "n1", "address": "n1.example.com", "agent_port": 62050, "usage_ratio": 1}, true)
	if code != 200 {
		t.Fatal(m)
	}
	nodeID := int64(m["id"].(float64))
	tok, _ := h.s.CreateEnrollToken(ctx, nodeID, time.Hour)
	installErr := func() string {
		n, err := h.s.GetNode(ctx, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		return n.InstallError
	}
	if code, _ := h.do("POST", "/api/agent/install-report", map[string]string{"token": "wrongwrongwrongwrongwrong", "error": "x"}, false); code != 403 {
		t.Fatal("report with an unknown token accepted")
	}
	if code, _ := h.do("POST", "/api/agent/install-report", map[string]string{"token": tok, "error": "apt failed\x1b[31m <script>"}, false); code != 200 {
		t.Fatal("installer report refused")
	}
	if e := installErr(); e != "installer: apt failed [31m <script>" {
		t.Fatalf("stored %q", e)
	}
	// a used token: enrolment refused, reason stored
	h.s.ConsumeEnrollToken(ctx, tok)
	if code, _ := h.do("POST", "/api/agent/enroll", map[string]string{"token": tok, "csr": "x"}, false); code != 403 {
		t.Fatal("used token accepted")
	}
	if e := installErr(); !strings.HasPrefix(e, "enrolment refused: ") {
		t.Fatalf("enrolment failure not shown: %q", e)
	}
	// visible to the admin, cleared by a successful enrolment
	_, list := h.do("GET", "/api/nodes", nil, false)
	if !strings.Contains(fmt.Sprint(list), "enrolment refused") {
		t.Fatal("install error not in the node list")
	}
	h.s.SetNodeCert(ctx, nodeID, "", "")
	if e := installErr(); e != "" {
		t.Fatalf("not cleared after enrolment: %q", e)
	}
}

// Regression (rc.2, real servers): the migration target refused to set up
// because the panel domain still pointed to the old server — the documented
// order is migrate first, then switch DNS.
func TestMigrationSkipsTheDNSCheck(t *testing.T) {
	c := migrateSetupCmd("", "p.example.com")
	if !strings.Contains(c, "--restore /tmp/vaslid-migrate/backup.tar.gz") || !strings.Contains(c, "--skip-dns-check") || !strings.Contains(c, "--domain 'p.example.com'") {
		t.Fatal(c)
	}
}

// The rate limiter forgets inert keys, so a flood of addresses cannot grow
// it without bound.
func TestRateLimiterForgetsInertKeys(t *testing.T) {
	l := &rateLimiter{hits: map[string][]time.Time{}}
	old := time.Now().Add(-2 * time.Hour)
	for i := 0; i < 5000; i++ {
		l.hits[fmt.Sprintf("sub:198.51.%d.%d", i/256, i%256)] = []time.Time{old}
	}
	l.allow("sub:203.0.113.1", 120, time.Minute)
	if len(l.hits) != 1 {
		t.Fatalf("inert keys kept: %d", len(l.hits))
	}
}

// Audit log (SEC-07) and password change (SET-01): actions are recorded
// with their actor and shown in the notifications; a changed password
// replaces the old one.
func TestAuditAndPasswordChange(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	if code, _ := h.do("POST", "/api/users", map[string]any{"username": "audited"}, true); code != 200 {
		t.Fatal("create user", code)
	}
	if code, m := h.do("GET", "/api/notifications", nil, false); code != 200 || !strings.Contains(fmt.Sprint(m), "user_created") {
		t.Fatalf("notifications: %d %v", code, m)
	}
	// a password change also ends every session of the admin
	if code, m := h.do("POST", "/api/auth/password", map[string]string{"current": "owner-password-1", "new": "owner-password-2"}, true); code != 200 {
		t.Fatalf("change password: %d %v", code, m)
	}
	for _, action := range []string{"user_created", "password_changed"} {
		var n int
		h.s.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action=? AND actor='owner'`, action).Scan(&n)
		if n != 1 {
			t.Fatalf("audit %s: %d rows", action, n)
		}
	}
	if code, _ := h.do("GET", "/api/users", nil, false); code != 401 {
		t.Fatalf("session survived the password change: %d", code)
	}
	if h.login("owner", "owner-password-1", "") == 200 {
		t.Fatal("old password still accepted")
	}
	if h.login("owner", "owner-password-2", "") != 200 {
		t.Fatal("new password rejected")
	}
}

// The trusted-proxy header must be a secret-looking token, never a header
// clients or common proxies send themselves.
func TestTrustedProxyHeaderValidation(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	for _, bad := range []string{"X-Forwarded-For", "cf-connecting-ip", "X-Real-IP", "short", "bad header!"} {
		if code, _ := h.do("PUT", "/api/settings", map[string]any{"xray_proxy_header": bad}, true); code != 400 {
			t.Fatalf("%q accepted (%d)", bad, code)
		}
	}
	if code, m := h.do("PUT", "/api/settings", map[string]any{"xray_proxy_header": "X-My-Cdn-Secret-1234"}, true); code != 200 {
		t.Fatalf("valid header refused: %d %v", code, m)
	}
	if code, _ := h.do("PUT", "/api/settings", map[string]any{"xray_proxy_header": ""}, true); code != 200 {
		t.Fatal("clearing the header (trust nobody) refused")
	}
}
