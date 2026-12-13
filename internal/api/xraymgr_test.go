package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/agent"
	"github.com/amindarwishorg/vaslid-panel/internal/xrayver"
)

// fakeGitHub serves the release list, advisories and release assets.
func fakeGitHub(t *testing.T) *httptest.Server {
	var zb bytes.Buffer
	w := zip.NewWriter(&zb)
	f, _ := w.Create("xray")
	f.Write([]byte("bin"))
	w.Close()
	sum := sha256.Sum256(zb.Bytes())
	assets := `[{"name":"Xray-linux-64.zip"},{"name":"Xray-linux-64.zip.dgst"},{"name":"Xray-linux-arm64-v8a.zip"},{"name":"Xray-linux-arm64-v8a.zip.dgst"}]`
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases"):
			fmt.Fprintf(rw, `[{"tag_name":"v26.11.9","assets":%s},{"tag_name":"v26.10.31","assets":%s},{"tag_name":"v26.9.30","prerelease":true,"assets":%s},{"tag_name":"v26.3.27","assets":%s},{"tag_name":"v25.8.3","assets":%s}]`, assets, assets, assets, assets, assets)
		case strings.HasSuffix(r.URL.Path, "/security-advisories"):
			rw.Write([]byte(`[{"ghsa_id":"GHSA-5wf9-h793-w73c","severity":"low","vulnerabilities":[{"vulnerable_version_range":">= v26.1.13, < v26.7.11"}]}]`))
		case strings.HasSuffix(r.URL.Path, ".zip.dgst"):
			fmt.Fprintf(rw, "SHA2-256= %s\n", hex.EncodeToString(sum[:]))
		case strings.HasSuffix(r.URL.Path, ".zip"):
			rw.Write(zb.Bytes())
		default:
			rw.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	old := xrayReleases
	xrayReleases = &xrayver.Fetcher{Base: srv.URL, HTTP: srv.Client(), TTL: time.Hour}
	t.Cleanup(func() { xrayReleases = old })
	return srv
}

// enrollAgent enrols a real agent (dry run, fake commands) for node name.
func enrollAgent(t *testing.T, h *harness, name string, gh string, runner *agent.FakeRunner) int64 {
	ctx := context.Background()
	port := freePort(t)
	code, m := h.do("POST", "/api/nodes", map[string]any{"name": name, "address": "127.0.0.1", "agent_port": port, "usage_ratio": 1}, true)
	if code != 200 {
		t.Fatal(m)
	}
	id := int64(m["id"].(float64))
	tok, _ := h.s.CreateEnrollToken(ctx, id, time.Hour)
	sum := sha256.Sum256(h.ts.Certificate().Raw)
	d := filepath.Join(h.dir, name)
	acfg := agent.Config{EtcDir: filepath.Join(d, "etc"), DataDir: filepath.Join(d, "data"), BinDir: "/bin", SysRoot: filepath.Join(d, "root"), DryRun: true}
	if err := agent.Enroll(ctx, acfg, agent.EnrollOptions{PanelURL: h.ts.URL, Token: tok, Port: port, PanelSHA256: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatal(err)
	}
	loaded, _ := agent.LoadConfig(filepath.Join(acfg.EtcDir, "agent.json"))
	loaded.DryRun, loaded.SysRoot, loaded.DataDir, loaded.BinDir = true, acfg.SysRoot, acfg.DataDir, "/bin"
	loaded.XrayReleaseBase = gh + "/dl/"
	ag, err := agent.New(loaded, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	actx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go ag.Serve(actx)
	// wait until the agent listens (a fixed 300 ms sleep lost under load in
	// the full test run: "connection refused")
	for i := 0; i < 200; i++ {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code, m := h.do("POST", fmt.Sprintf("/api/nodes/%d/sync", id), nil, true); code != 200 || m["online"] != true {
		t.Fatalf("sync: %v", m)
	}
	return id
}

func TestXrayManagerAPI(t *testing.T) {
	h := newHarness(t)
	h.login("owner", "owner-password-1", "")
	gh := fakeGitHub(t)
	ver := func(tag string) []byte {
		return []byte("Xray " + strings.TrimPrefix(tag, "v") + " (Xray, Penetrates Everything.)\n")
	}
	// node a: the downloaded v26.11.9 reports a wrong version (install fails);
	// node b: correct binaries
	ra := &agent.FakeRunner{Outputs: map[string][]byte{"ip -o route get": []byte("1.1.1.1 dev eth0"), "/bin/xray version": ver("v26.10.31")}}
	rb := &agent.FakeRunner{Outputs: map[string][]byte{"ip -o route get": []byte("1.1.1.1 dev eth0"), "/bin/xray version": ver("v26.10.31")}}
	a := enrollAgent(t, h, "node-a", gh.URL, ra)
	b := enrollAgent(t, h, "node-b", gh.URL, rb)
	for _, x := range []struct {
		r  *agent.FakeRunner
		id int64
	}{{ra, a}, {rb, b}} {
		d := filepath.Join(h.dir, map[int64]string{a: "node-a", b: "node-b"}[x.id], "data", "xray-versions")
		x.r.Outputs[filepath.Join(d, "v26.10.31", "xray")+" version"] = ver("v26.10.31")
		x.r.Outputs[filepath.Join(d, "v26.11.9", "xray")+" version"] = ver("v26.11.9")
	}
	ra.Outputs[filepath.Join(h.dir, "node-a", "data", "xray-versions", "v26.11.9", "xray")+" version"] = ver("v1.0.0")

	code, m := h.do("GET", "/api/xray/releases", nil, false)
	if code != 200 || len(m["releases"].([]any)) != 5 || m["recommended"] != xrayver.Recommended {
		t.Fatalf("releases: %d %v", code, m)
	}
	code, m = h.do("GET", fmt.Sprintf("/api/nodes/%d/xray", b), nil, false)
	if code != 200 || m["supported"] != true || m["state"].(map[string]any)["current"] != "bundled" || m["setting"].(map[string]any)["auto_update"] != false {
		t.Fatalf("node xray: %v", m)
	}
	// refused by the panel: unknown, incompatible, no tag
	for _, v := range []string{"v99.0.0", "v25.8.3", "latest"} {
		if code, m := h.do("POST", fmt.Sprintf("/api/nodes/%d/xray/install", b), map[string]string{"version": v}, true); code != 400 {
			t.Errorf("%s: %d %v", v, code, m)
		}
	}
	// manual install of an older stable, then rollback
	code, m = h.do("POST", fmt.Sprintf("/api/nodes/%d/xray/install", b), map[string]string{"version": "v26.10.31"}, true)
	if code != 200 || m["state"].(map[string]any)["current"] != "v26.10.31" {
		t.Fatalf("install: %d %v", code, m)
	}
	code, m = h.do("POST", fmt.Sprintf("/api/nodes/%d/xray/rollback", b), nil, true)
	if code != 200 || m["state"].(map[string]any)["current"] != "bundled" {
		t.Fatalf("rollback: %d %v", code, m)
	}
	// automatic updates: off by default -> nothing happens
	code, m = h.do("POST", "/api/xray/auto/run", nil, true)
	if code != 200 || len(m["results"].([]any)) != 0 {
		t.Fatalf("auto off: %v", m)
	}
	// on for both: node a (first) fails, node b is not touched this round
	for _, id := range []int64{a, b} {
		if code, m := h.do("PUT", fmt.Sprintf("/api/nodes/%d/xray/auto", id), map[string]bool{"enabled": true}, true); code != 200 || m["auto_update"] != true {
			t.Fatalf("auto on: %v", m)
		}
	}
	code, m = h.do("POST", "/api/xray/auto/run", nil, true)
	res := fmt.Sprint(m["results"])
	if code != 200 || !strings.Contains(res, "node-a result:failed v26.11.9") || !strings.Contains(res, "node-b result:skipped: an earlier node") {
		t.Fatalf("staged round: %s", res)
	}
	// node a off: node b goes to the newest stable, non-vulnerable release
	h.do("PUT", fmt.Sprintf("/api/nodes/%d/xray/auto", a), map[string]bool{"enabled": false}, true)
	_, m = h.do("POST", "/api/xray/auto/run", nil, true)
	if res := fmt.Sprint(m["results"]); !strings.Contains(res, "node-b result:updated bundled -> v26.11.9") {
		t.Fatalf("auto update: %s", res)
	}
	_, m = h.do("POST", "/api/xray/auto/run", nil, true)
	if res := fmt.Sprint(m["results"]); !strings.Contains(res, "up to date") {
		t.Fatalf("second round: %s", res)
	}
	// node a kept the bundled build (the agent did not switch on failure)
	_, m = h.do("GET", fmt.Sprintf("/api/nodes/%d/xray", a), nil, false)
	if st := m["state"].(map[string]any); st["current"] != "bundled" || !strings.Contains(fmt.Sprint(st["last_error"]), "reports") {
		t.Fatalf("node a: %v", st)
	}
	if set := m["setting"].(map[string]any); !strings.Contains(fmt.Sprint(set["last_auto_result"]), "failed") {
		t.Errorf("node a result: %v", set)
	}
}
