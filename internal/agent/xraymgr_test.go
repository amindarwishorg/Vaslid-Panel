package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func xrayZip(t *testing.T) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range map[string]string{"xray": "#!/bin/true\n", "geoip.dat": "g", "geosite.dat": "s", "LICENSE": "l", "../evil": "x"} {
		f, _ := w.Create(name)
		f.Write([]byte(body))
	}
	w.Close()
	return b.Bytes()
}

func xmAgent(t *testing.T, zb []byte, dgstSum string) (*Agent, *FakeRunner, *[]string) {
	t.Helper()
	root := t.TempDir()
	cfg := Config{DataDir: filepath.Join(root, "data"), BinDir: filepath.Join(root, "bin"), EtcDir: filepath.Join(root, "etc"), SysRoot: root}
	for _, d := range []string{cfg.DataDir, cfg.BinDir, filepath.Join(cfg.EtcDir, "xray")} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(cfg.BinDir, "xray"), []byte("bundled"), 0o755)
	os.WriteFile(filepath.Join(cfg.EtcDir, "xray", "config.json"), []byte("{}"), 0o600)
	newBin := filepath.Join(cfg.DataDir, "xray-versions", "v26.10.31", "xray")
	r := &FakeRunner{Outputs: map[string][]byte{
		newBin + " version":                            []byte("Xray 26.10.31 (Xray, Penetrates Everything.) go1.25 (linux/amd64)\n"),
		filepath.Join(cfg.BinDir, "xray") + " version": []byte("Xray 26.11.9 (Xray, Penetrates Everything.)\n"),
		"systemctl is-active vaslid-xray":              []byte("active\n"),
	}}
	a := &Agent{Cfg: cfg, Runner: r, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), xm: &xrayMgr{arch: "amd64"}}
	var urls []string
	old := xrayFetch
	t.Cleanup(func() { xrayFetch = old })
	xrayFetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
		urls = append(urls, url)
		if strings.HasSuffix(url, ".dgst") {
			return []byte("MD5= 00\nSHA2-256= " + dgstSum + "\nSHA2-512= 00\n"), nil
		}
		return zb, nil
	}
	return a, r, &urls
}

func TestXrayInstallAndRollback(t *testing.T) {
	zb := xrayZip(t)
	sum := sha256.Sum256(zb)
	a, r, urls := xmAgent(t, zb, hex.EncodeToString(sum[:]))
	ctx := context.Background()
	st, err := a.InstallXray(ctx, "v26.10.31", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if st.Current != "v26.10.31" || st.Previous != XrayBundled || st.Running != "v26.10.31" || st.Bundled != "v26.11.9" {
		t.Fatalf("%+v", st)
	}
	if (*urls)[0] != "https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-linux-64.zip.dgst" {
		t.Errorf("urls %q", *urls)
	}
	dir := filepath.Join(a.Cfg.DataDir, "xray-versions", "v26.10.31")
	if fi, err := os.Stat(filepath.Join(dir, "xray")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("binary: %v", err)
	}
	for _, bad := range []string{"LICENSE", "evil", "../evil"} {
		if _, err := os.Stat(filepath.Join(dir, bad)); err == nil {
			t.Errorf("%s unpacked", bad)
		}
	}
	di, _ := os.ReadFile(a.xrayDropIn())
	if !strings.Contains(string(di), "ExecStart=\nExecStart="+filepath.Join(dir, "xray")+" run -c ") || !strings.Contains(string(di), "XRAY_LOCATION_ASSET="+dir) {
		t.Fatalf("drop-in:\n%s", di)
	}
	if a.xrayBin() != filepath.Join(dir, "xray") {
		t.Errorf("bin %s", a.xrayBin())
	}
	calls := strings.Join(r.Calls, "\n")
	for _, want := range []string{filepath.Join(dir, "xray") + " run -test -c", "systemctl daemon-reload", "systemctl restart vaslid-xray", "api statsquery"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q", want)
		}
	}
	// rollback to the bundled build: drop-in removed
	st, err = a.RollbackXray(ctx, "admin")
	if err != nil || st.Current != XrayBundled || st.Previous != "v26.10.31" {
		t.Fatalf("rollback: %+v %v", st, err)
	}
	if _, err := os.Stat(a.xrayDropIn()); err == nil {
		t.Error("drop-in kept after rollback to bundled")
	}
	if a.xrayBin() != filepath.Join(a.Cfg.BinDir, "xray") {
		t.Errorf("bin after rollback %s", a.xrayBin())
	}
	if h := a.loadXrayState().History; len(h) != 2 || h[0].Result != "ok" || h[1].To != XrayBundled {
		t.Errorf("history %+v", h)
	}
}

func TestXrayInstallFailures(t *testing.T) {
	zb := xrayZip(t)
	sum := sha256.Sum256(zb)
	good := hex.EncodeToString(sum[:])
	ctx := context.Background()

	a, _, _ := xmAgent(t, zb, strings.Repeat("0", 64))
	if _, err := a.InstallXray(ctx, "v26.10.31", "admin"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("checksum: %v", err)
	}
	if a.loadXrayState().Current != XrayBundled {
		t.Error("switched after a checksum mismatch")
	}
	if _, err := os.Stat(a.xrayDropIn()); err == nil {
		t.Error("drop-in written after a checksum mismatch")
	}
	for _, v := range []string{"latest", "v1.2", "../v1.2.3", "v26.10.31;reboot", "26.10.31"} {
		if _, err := a.InstallXray(ctx, v, "admin"); err == nil || !strings.Contains(err.Error(), "invalid Xray version") {
			t.Errorf("%q: %v", v, err)
		}
	}

	// the node's config is rejected by the new version
	a, r, _ := xmAgent(t, zb, good)
	r.Fail = map[string]error{filepath.Join(a.Cfg.DataDir, "xray-versions", "v26.10.31", "xray") + " run -test": errors.New("unknown field")}
	if _, err := a.InstallXray(ctx, "v26.10.31", "admin"); err == nil || !strings.Contains(err.Error(), "does not pass") {
		t.Fatalf("config test: %v", err)
	}
	if a.loadXrayState().Current != XrayBundled {
		t.Error("switched although the config test failed")
	}

	// the service does not stay up: automatic rollback
	a, r, _ = xmAgent(t, zb, good)
	r.Outputs["systemctl is-active vaslid-xray"] = []byte("failed\n")
	st, err := a.InstallXray(ctx, "v26.10.31", "auto")
	if err == nil || !strings.Contains(err.Error(), "rolled back") || st.Current != XrayBundled {
		t.Fatalf("smoke: %+v %v", st, err)
	}
	if _, err := os.Stat(a.xrayDropIn()); err == nil {
		t.Error("drop-in kept after the automatic rollback")
	}
	if h := a.loadXrayState().History; len(h) != 1 || h[0].Result != "rolled_back" || h[0].By != "auto" {
		t.Errorf("history %+v", h)
	}

	// one install at a time
	a, _, _ = xmAgent(t, zb, good)
	a.xm.mu.Lock()
	if _, err := a.InstallXray(ctx, "v26.10.31", "admin"); err == nil || !strings.Contains(err.Error(), "another Xray install") {
		t.Errorf("lock: %v", err)
	}
	a.xm.mu.Unlock()
	if _, err := xrayAsset("386"); err == nil {
		t.Error("386 accepted")
	}
	if n, _ := xrayAsset("arm64"); n != "Xray-linux-arm64-v8a.zip" {
		t.Error(n)
	}
}
