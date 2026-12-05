//go:build linux

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// TestRealKernelQuota loads the rendered kernel quota table into a scratch
// network namespace with the real nft (root, VASLID_REAL_NETFILTER=1), then
// checks per-packet enforcement and the netlink threshold move: a marked
// flow passes until its quota is used up, is dropped after it, passes again
// once the threshold is raised over netlink, and the kernel's counter is kept
// across the raise (never reset).
func TestRealKernelQuota(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	for _, b := range []string{"nft", "ip", "ping"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " not installed")
		}
	}
	// two namespaces joined by a veth pair: the quota table in ns, the
	// destination (the "internet") in peer — over loopback a packet would
	// cross the output and the input hook of the same table
	ns, peer := "vqtest"+strconv.Itoa(os.Getpid()), "vqpeer"+strconv.Itoa(os.Getpid())
	for _, n := range []string{ns, peer} {
		if out, err := exec.Command("ip", "netns", "add", n).CombinedOutput(); err != nil {
			t.Fatalf("netns: %v %s", err, out)
		}
		defer exec.Command("ip", "netns", "del", n).Run()
	}
	run := func(n string, args ...string) ([]byte, error) {
		return exec.Command("ip", append([]string{"netns", "exec", n}, args...)...).CombinedOutput()
	}
	in := func(args ...string) ([]byte, error) { return run(ns, args...) }
	for _, c := range [][]string{
		{"ip", "link", "add", "vq0", "type", "veth", "peer", "name", "vq1", "netns", peer},
		{"ip", "addr", "add", "192.0.2.1/24", "dev", "vq0"},
		{"ip", "link", "set", "vq0", "up"},
	} {
		if out, err := in(c...); err != nil {
			t.Fatalf("%v: %v %s", c, err, out)
		}
	}
	for _, c := range [][]string{{"ip", "addr", "add", "192.0.2.2/24", "dev", "vq1"}, {"ip", "link", "set", "vq1", "up"}} {
		if out, err := run(peer, c...); err != nil {
			t.Fatalf("%v: %v %s", c, err, out)
		}
	}
	m := KQMap{
		Users:   map[int64]bool{7: true, 8: true},
		Xray:    map[int64]bool{7: true},
		Tunnel:  map[string]int64{"10.66.0.2": 8},
		PPP:     map[string]int64{"ppp0": 8},
		Hy:      map[string]int64{"203.0.113.5:40000": 8, "[2001:db8::5]:40001": 8},
		HyPorts: []int{8443},
	}
	f := filepath.Join(t.TempDir(), "kq.nft")
	// u7: room for two 1028-byte packets (request + reply), not a third
	os.WriteFile(f, []byte(RenderKQuotaSync(nil, m, map[int64]uint64{7: 2100, 8: 1 << 30})), 0o600)
	if out, err := in("nft", "-f", f); err != nil {
		b, _ := os.ReadFile(f)
		t.Fatalf("nft rejected the rendered table: %v\n%s\n%s", err, out, b)
	}
	// the same transaction again (an agent restart / re-sync) must apply
	if out, err := in("nft", "-f", f); err != nil {
		t.Fatalf("re-sync rejected: %v\n%s", err, out)
	}
	ping := func() bool {
		_, err := in("ping", "-c1", "-W1", "-s", "1000", "-m", strconv.Itoa(int(ShapedMark(7))), "192.0.2.2")
		return err == nil
	}
	if !ping() {
		t.Fatal("first marked packet dropped below the quota")
	}
	if ping() {
		t.Fatal("marked packet passed after the quota was used up")
	}
	if _, err := in("ping", "-c1", "-W1", "192.0.2.2"); err != nil {
		t.Fatal("unmarked traffic dropped by the user's quota")
	}
	fd, err := os.Open("/run/netns/" + ns)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	k := nlKernel{nsFd: int(fd.Fd())}
	q, err := k.Quotas()
	if err != nil {
		t.Fatalf("netlink read: %v", err)
	}
	used := q["u7"][1]
	if q["u7"][0] != 2100 || used < 2056 {
		t.Fatalf("u7 = %v, want threshold 2100 and >= 2056 bytes used", q["u7"])
	}
	if err := k.SetOver(map[string]uint64{"u7": used + 20000}); err != nil {
		t.Fatalf("netlink move: %v", err)
	}
	if !ping() {
		t.Fatal("raised threshold did not let the flow pass")
	}
	q, _ = k.Quotas()
	if q["u7"][0] != used+20000 || q["u7"][1] < used+2056 {
		t.Fatalf("after the raise u7 = %v: counter reset or threshold not moved (used before %d)", q["u7"], used)
	}
}
