package agent

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func ulPlan() NetPlan {
	return NetPlan{MainIface: "eth0", XrayShape: map[int64]int{7: 40},
		HyShape:  map[int64]HyShaped{7: {Mbps: 40, Addrs: []string{"198.51.100.7:40000", "[2001:db8::5]:41000"}}, 8: {Mbps: 100, Addrs: []string{"198.51.100.8:1"}}},
		VIPShape: map[string]int{"10.73.0.2": 40}, VIPUser: map[string]int64{"10.73.0.2": 7},
		WGShape: map[string]map[string]int{"vsl2": {"10.66.0.8": 40, "10.66.0.9": 20}}, WGUser: map[string]int64{"10.66.0.8": 7},
		PPPShape: map[string]int{"ppp3": 40}, PPPUser: map[string]int64{"ppp3": 7}}
}

// W-11: every upload path of a user (Xray, Hysteria2, IKEv2/XAuth,
// WireGuard, L2TP) draws from the user's one bucket.
func TestRenderUploadLimitOneBucketPerUser(t *testing.T) {
	s := RenderUploadLimit(ulPlan())
	for _, want := range []string{
		"add limit inet vaslid_ul u7 { rate over 5000000 bytes/second burst 10000000 bytes }",
		"add limit inet vaslid_ul u8 { rate over 12500000 bytes/second burst 25000000 bytes }",
		`add element inet vaslid_ul xm { 0x10000007 : "u7" }`,
		`add element inet vaslid_ul h4 { 198.51.100.7 . 40000 : "u7" }`,
		`add element inet vaslid_ul h6 { 2001:db8::5 . 41000 : "u7" }`,
		`add element inet vaslid_ul t4 { 10.73.0.2 : "u7" }`,
		`add element inet vaslid_ul t4 { 10.66.0.8 : "u7" }`,
		`add element inet vaslid_ul pi { "ppp3" : "u7" }`,
		"ulo limit name meta mark map @xm drop",
		"ulf limit name ip saddr map @t4 drop",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}
	if strings.Count(s, "add limit ") != 2 {
		t.Fatalf("one bucket per user expected:\n%s", s)
	}
	// an address without a known owner keeps only its own shaper
	if strings.Contains(s, "10.66.0.9") {
		t.Fatal("ownerless address joined a user's bucket")
	}
	// nothing shaped: the table is removed
	if e := RenderUploadLimit(NetPlan{}); e != "add table inet vaslid_ul\ndelete table inet vaslid_ul\n" {
		t.Fatalf("empty plan: %q", e)
	}
}

// The real nft accepts the rendered table (CI runs this as root).
func TestRealUploadLimitAccepted(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	f := t.TempDir() + "/ul.nft"
	defer exec.Command("nft", "delete", "table", "inet", ULTable).Run()
	for _, script := range []string{RenderUploadLimit(ulPlan()), RenderUploadLimit(ulPlan()), RenderUploadLimit(NetPlan{})} {
		os.WriteFile(f, []byte(script), 0o600)
		if out, err := exec.Command("nft", "-f", f).CombinedOutput(); err != nil {
			t.Fatalf("nft refused the upload limit table: %v\n%s\n%s", err, out, script)
		}
	}
	if out, _ := exec.Command("nft", "list", "tables").CombinedOutput(); strings.Contains(string(out), ULTable) {
		t.Fatal("table not removed when nothing is shaped")
	}
}
