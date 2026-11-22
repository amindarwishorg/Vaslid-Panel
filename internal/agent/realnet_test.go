package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRealNetfilterAcceptsRenderedRules feeds the rendered iptables document
// to the real iptables-restore in test mode (validates, never commits).
// It needs root and runs in CI (VASLID_REAL_NETFILTER=1); regressions it
// guards against were found on a real Ubuntu 24.04 node (nft backend):
// hashlimit burst units and the MSS clamping rules.
func TestRealNetfilterAcceptsRenderedRules(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	bin, err := exec.LookPath("iptables-restore")
	if err != nil {
		t.Skip("iptables-restore not installed")
	}
	p := NetPlan{MainIface: "lo", Pools: []string{"10.66.0.0/16", "10.73.0.0/16", "10.71.0.0/22"}, L2TP: true,
		XrayShape: map[int64]int{7: 5, 8: 100}, VIPShape: map[string]int{"10.73.0.2": 5, "10.73.0.3": 1}}
	f := filepath.Join(t.TempDir(), "rules")
	os.WriteFile(f, []byte(RenderIPTables(p)), 0o600)
	out, err := exec.Command(bin, "--test", "--noflush", f).CombinedOutput()
	if err != nil {
		t.Fatalf("iptables-restore rejected the rendered rules: %v\n%s\n%s", err, out, RenderIPTables(p))
	}
}
