package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Xray version manager (v1.6.0, V-15/V-16). The release bundle ships one
// Xray build in BinDir (replaced by every node update). An admin can run
// another official release instead: the agent downloads it from the
// XTLS/Xray-core GitHub release (fixed URL, the version is the only input),
// verifies the SHA2-256 of the release's .dgst file, tests the current
// config with it, switches the vaslid-xray unit to it with a systemd drop-in
// (outside BinDir: node and panel updates keep the admin's choice), checks
// the service and its API, and switches back by itself if any step fails.

var (
	xrayTagRe  = regexp.MustCompile(`^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)
	dgstSHA256 = regexp.MustCompile(`(?m)^SHA2-256= *([0-9a-f]{64})\s*$`)
)

// XrayBundled names the release-bundled build (no drop-in).
const XrayBundled = "bundled"

const xrayReleaseBase = "https://github.com/XTLS/Xray-core/releases/download/"

// xrayFetch downloads url (at most max bytes); replaced in tests.
var xrayFetch = func(ctx context.Context, url string, max int64) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := (&http.Client{Timeout: 3 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("download %s: larger than %d bytes", url, max)
	}
	return b, err
}

// xrayAsset is the release zip for this machine.
func xrayAsset(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "Xray-linux-64.zip", nil
	case "arm64":
		return "Xray-linux-arm64-v8a.zip", nil
	}
	return "", fmt.Errorf("unsupported architecture %s", goarch)
}

type xrayMgr struct {
	mu   sync.Mutex // one install/rollback at a time
	arch string     // tests
}

func (a *Agent) xrayVersionsDir() string { return filepath.Join(a.Cfg.DataDir, "xray-versions") }
func (a *Agent) xrayDropIn() string {
	return a.Cfg.sys("/etc/systemd/system/vaslid-xray.service.d/50-vaslid-xray-version.conf")
}

func (a *Agent) loadXrayState() contract.XrayManagerState {
	var st contract.XrayManagerState
	if b, err := os.ReadFile(filepath.Join(a.xrayVersionsDir(), "state.json")); err == nil {
		json.Unmarshal(b, &st)
	}
	if st.Current == "" {
		st.Current = XrayBundled
	}
	return st
}

func (a *Agent) saveXrayState(st contract.XrayManagerState) error {
	if len(st.History) > 20 {
		st.History = st.History[len(st.History)-20:]
	}
	os.MkdirAll(a.xrayVersionsDir(), 0o700)
	b, _ := json.MarshalIndent(st, "", " ")
	_, err := writeFileAtomic(filepath.Join(a.xrayVersionsDir(), "state.json"), b, 0o600)
	return err
}

// xrayBin is the xray binary in use: the managed version when one is
// selected and present, else the bundled build.
func (a *Agent) xrayBin() string {
	st := a.loadXrayState()
	if st.Current != XrayBundled && xrayTagRe.MatchString(st.Current) {
		p := filepath.Join(a.xrayVersionsDir(), st.Current, "xray")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return filepath.Join(a.Cfg.BinDir, "xray")
}

// XrayManagerInfo is GET /v1/xray.
func (a *Agent) XrayManagerInfo(ctx context.Context) contract.XrayManagerState {
	st := a.loadXrayState()
	st.Arch = a.xmArch()
	st.Bundled = xrayVersionOf(ctx, a.Runner, filepath.Join(a.Cfg.BinDir, "xray"))
	st.Running = xrayVersionOf(ctx, a.Runner, a.xrayBin())
	return st
}

func (a *Agent) xmArch() string {
	if a.xm != nil && a.xm.arch != "" {
		return a.xm.arch
	}
	return runtime.GOARCH
}

// xrayVersionOf returns "v26.11.9" from `xray version`.
func xrayVersionOf(ctx context.Context, r Runner, bin string) string {
	out, err := r.Run(ctx, bin, "version")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	if len(f) > 1 && strings.EqualFold(f[0], "Xray") {
		return "v" + strings.TrimPrefix(f[1], "v")
	}
	return ""
}

// InstallXray switches the node to version (an official release tag or
// "bundled"). Synchronous: the result says what the node runs afterwards.
func (a *Agent) InstallXray(ctx context.Context, version, by string) (contract.XrayManagerState, error) {
	if a.xm == nil {
		return a.loadXrayState(), errors.New("xray manager not initialised")
	}
	if !a.xm.mu.TryLock() {
		return a.loadXrayState(), errors.New("another Xray install is running")
	}
	defer a.xm.mu.Unlock()
	if version != XrayBundled && !xrayTagRe.MatchString(version) {
		return a.loadXrayState(), fmt.Errorf("invalid Xray version %q", version)
	}
	st := a.loadXrayState()
	from := st.Current
	ev := contract.XrayEvent{At: time.Now().Unix(), From: from, To: version, By: by}
	fail := func(err error) (contract.XrayManagerState, error) {
		ev.Result, ev.Error = "failed", err.Error()
		st.History = append(st.History, ev)
		st.LastError = err.Error()
		a.saveXrayState(st)
		a.Log.Warn("xray install", "to", version, "err", err)
		return a.XrayManagerInfo(ctx), err
	}
	if version != XrayBundled {
		if err := a.fetchXray(ctx, version); err != nil {
			return fail(err)
		}
	}
	bin := filepath.Join(a.Cfg.BinDir, "xray")
	if version != XrayBundled {
		bin = filepath.Join(a.xrayVersionsDir(), version, "xray")
	}
	// the release must be what it says and accept the node's config
	if v := xrayVersionOf(ctx, a.Runner, bin); version != XrayBundled && v != version {
		return fail(fmt.Errorf("the downloaded binary reports %q, not %s", v, version))
	}
	cfg := filepath.Join(a.Cfg.EtcDir, "xray", "config.json")
	if _, err := os.Stat(cfg); err == nil {
		if out, err := a.Runner.Run(ctx, bin, "run", "-test", "-c", cfg); err != nil {
			return fail(fmt.Errorf("the node's config does not pass `xray run -test` with %s: %s", version, lastLines(string(out)+err.Error(), 3)))
		}
	}
	// switch (apply must not render or test with a half-switched binary)
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if err := a.switchXray(ctx, version); err != nil {
		a.switchXray(ctx, from)
		return fail(fmt.Errorf("switch: %v (switched back to %s)", err, from))
	}
	if err := a.xraySmoke(ctx); err != nil {
		if rerr := a.switchXray(ctx, from); rerr != nil {
			return fail(fmt.Errorf("smoke test: %v; switching back to %s failed too: %v", err, from, rerr))
		}
		ev.Result = "rolled_back"
		ev.Error = err.Error()
		st.History = append(st.History, ev)
		st.LastError = "smoke test failed, rolled back to " + from + ": " + err.Error()
		a.saveXrayState(st)
		return a.XrayManagerInfo(ctx), errors.New(st.LastError)
	}
	if from != version {
		st.Previous = from
	}
	st.Current, st.LastError = version, ""
	ev.Result = "ok"
	st.History = append(st.History, ev)
	if err := a.saveXrayState(st); err != nil {
		return fail(err)
	}
	a.pruneXray(st)
	a.Log.Info("xray version switched", "from", from, "to", version, "by", by)
	a.mu.Lock()
	a.xrayVersion = xrayVersionOf(ctx, a.Runner, a.xrayBin())
	a.mu.Unlock()
	return a.XrayManagerInfo(ctx), nil
}

// RollbackXray switches to the previous version.
func (a *Agent) RollbackXray(ctx context.Context, by string) (contract.XrayManagerState, error) {
	st := a.loadXrayState()
	prev := st.Previous
	if prev == "" {
		prev = XrayBundled
	}
	if prev == st.Current {
		return a.XrayManagerInfo(ctx), errors.New("no previous version to roll back to")
	}
	return a.InstallXray(ctx, prev, by+" (rollback)")
}

// fetchXray downloads and unpacks an official release into its own dir.
func (a *Agent) fetchXray(ctx context.Context, version string) error {
	asset, err := xrayAsset(a.xmArch())
	if err != nil {
		return err
	}
	dir := filepath.Join(a.xrayVersionsDir(), version)
	if fi, err := os.Stat(filepath.Join(dir, "xray")); err == nil && fi.Mode().IsRegular() {
		if b, err := os.ReadFile(filepath.Join(dir, ".sha256")); err == nil && len(b) == 64 {
			return nil // unpacked and verified before
		}
	}
	base := xrayReleaseBase
	if a.Cfg.XrayReleaseBase != "" {
		base = a.Cfg.XrayReleaseBase
	}
	url := base + version + "/" + asset
	dg, err := xrayFetch(ctx, url+".dgst", 4096)
	if err != nil {
		return err
	}
	m := dgstSHA256.FindSubmatch(dg)
	if m == nil {
		return errors.New("no SHA2-256 in " + asset + ".dgst")
	}
	want := string(m[1])
	zb, err := xrayFetch(ctx, url, 64<<20)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(zb)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("checksum mismatch for %s: %s, release says %s", asset, got, want)
	}
	zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		return fmt.Errorf("%s: %w", asset, err)
	}
	tmp := dir + ".tmp"
	os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	got := map[string]bool{}
	for _, f := range zr.File {
		name := f.Name
		mode := os.FileMode(0o644)
		switch name {
		case "xray":
			mode = 0o755
		case "geoip.dat", "geosite.dat":
		default:
			continue // LICENSE, README: not needed; nothing else is unpacked
		}
		if f.UncompressedSize64 > 256<<20 {
			return fmt.Errorf("%s in %s too large", name, asset)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 256<<20))
		rc.Close()
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, name), b, mode); err != nil {
			return err
		}
		got[name] = true
	}
	if !got["xray"] {
		return errors.New("no xray binary in " + asset)
	}
	for _, d := range []string{"geoip.dat", "geosite.dat"} {
		if !got[d] { // older zips: use the bundled data files
			if b, err := os.ReadFile(filepath.Join(a.Cfg.BinDir, d)); err == nil {
				os.WriteFile(filepath.Join(tmp, d), b, 0o644)
			}
		}
	}
	os.WriteFile(filepath.Join(tmp, ".sha256"), []byte(want), 0o600)
	os.RemoveAll(dir)
	return os.Rename(tmp, dir)
}

// switchXray points vaslid-xray at version and restarts it when it runs.
func (a *Agent) switchXray(ctx context.Context, version string) error {
	di := a.xrayDropIn()
	if version == XrayBundled || version == "" {
		os.Remove(di)
	} else {
		dir := filepath.Join(a.xrayVersionsDir(), version)
		conf := fmt.Sprintf("# managed by vaslid-agent (Xray version manager): Xray %s\n[Service]\nEnvironment=XRAY_LOCATION_ASSET=%s\nExecStart=\nExecStart=%s run -c %s\n",
			version, dir, filepath.Join(dir, "xray"), filepath.Join(a.Cfg.EtcDir, "xray", "config.json"))
		os.MkdirAll(filepath.Dir(di), 0o755)
		if _, err := writeFileAtomic(di, []byte(conf), 0o644); err != nil {
			return err
		}
	}
	st := a.loadXrayState()
	st.Current = version
	if version == "" {
		st.Current = XrayBundled
	}
	// xrayBin follows the state: write it before the restart
	if err := a.saveXrayState(st); err != nil {
		return err
	}
	if a.Cfg.DryRun {
		return nil
	}
	if _, err := a.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if !a.active(ctx, "vaslid-xray") {
		if _, err := os.Stat(filepath.Join(a.Cfg.EtcDir, "xray", "config.json")); err != nil {
			return nil // no xray core on this node: used from the next apply
		}
	}
	_, err := a.Runner.Run(ctx, "systemctl", "restart", "vaslid-xray")
	return err
}

// xraySmoke: the service stays up and its API answers.
func (a *Agent) xraySmoke(ctx context.Context) error {
	if a.Cfg.DryRun {
		return nil
	}
	if _, err := os.Stat(filepath.Join(a.Cfg.EtcDir, "xray", "config.json")); err != nil {
		return nil
	}
	var last error
	for i := 0; i < 10; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		if !a.active(ctx, "vaslid-xray") {
			last = errors.New("vaslid-xray is not active")
			continue
		}
		rt := &XrayRuntime{Bin: a.xrayBin(), Runner: a.Runner}
		if _, err := a.Runner.Run(ctx, rt.Bin, "api", "statsquery", fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort), "-pattern", "vaslid-smoke-none"); err != nil {
			last = fmt.Errorf("xray API: %v", err)
			continue
		}
		if i >= 2 { // up for a few seconds, not a crash loop
			return nil
		}
	}
	return last
}

// pruneXray keeps the current and previous versions only.
func (a *Agent) pruneXray(st contract.XrayManagerState) {
	ents, _ := os.ReadDir(a.xrayVersionsDir())
	for _, e := range ents {
		if e.IsDir() && e.Name() != st.Current && e.Name() != st.Previous {
			os.RemoveAll(filepath.Join(a.xrayVersionsDir(), e.Name()))
		}
	}
}
