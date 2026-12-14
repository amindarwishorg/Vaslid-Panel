package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

func fakeIMDS(t *testing.T, m map[string]string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/api/token" {
			w.Write([]byte("tok"))
			return
		}
		v, ok := m[strings.TrimPrefix(r.URL.Path, "/latest/meta-data/")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Write([]byte(v))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestConfigureIPAWS(t *testing.T) {
	srv := fakeIMDS(t, map[string]string{
		"instance-id":              "i-1",
		"network/interfaces/macs/": "0a:00:00:00:00:01/\n0a:00:00:00:00:02/",
		"network/interfaces/macs/0a:00:00:00:00:01/local-ipv4s":            "172.31.0.5\n172.31.0.11",
		"network/interfaces/macs/0a:00:00:00:00:01/subnet-ipv4-cidr-block": "172.31.0.0/20",
		"network/interfaces/macs/0a:00:00:00:00:02/local-ipv4s":            "172.31.9.7",
		"network/interfaces/macs/0a:00:00:00:00:02/subnet-ipv4-cidr-block": "172.31.8.0/22",
	})
	root := t.TempDir()
	for name, mac := range map[string]string{"ens5": "0a:00:00:00:00:01", "ens6": "0A:00:00:00:00:02"} {
		d := filepath.Join(root, "sys/class/net", name)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "address"), []byte(mac+"\n"), 0o644)
	}
	r := &FakeRunner{Outputs: map[string][]byte{"ip -o -4 addr show": []byte("2: ens5    inet 172.31.0.5/20 scope global ens5")}}
	a := &Agent{Cfg: Config{IMDSBase: srv.URL, SysRoot: root, DataDir: t.TempDir()}, Runner: r, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	// secondary private IP of the existing ENI
	oa, err := a.ConfigureIP(ctx, "172.31.0.11")
	if err != nil || oa.Iface != "ens5" || oa.Prefix != 20 {
		t.Fatalf("%+v %v", oa, err)
	}
	// address of a second (new) ENI: its own interface, brought up
	oa, err = a.ConfigureIP(ctx, "172.31.9.7")
	if err != nil || oa.Iface != "ens6" || oa.Prefix != 22 {
		t.Fatalf("%+v %v", oa, err)
	}
	calls := strings.Join(r.Calls, "\n")
	for _, want := range []string{"ip addr replace 172.31.0.11/20 dev ens5", "ip link set dev ens6 up", "ip addr replace 172.31.9.7/22 dev ens6"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	// not assigned to the instance / invalid / already configured
	if _, err := a.ConfigureIP(ctx, "172.31.0.99"); err == nil || !strings.Contains(err.Error(), "not assigned") {
		t.Errorf("foreign address: %v", err)
	}
	for _, bad := range []string{"127.0.0.1", "x; reboot", "::1", "169.254.169.254"} {
		if _, err := a.ConfigureIP(ctx, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	n := len(r.Calls)
	if oa, err := a.ConfigureIP(ctx, "172.31.0.5"); err != nil || oa.Iface != "ens5" || len(r.Calls) != n+1 {
		t.Errorf("present address: %+v %v %q", oa, err, r.Calls[n:])
	}
	// persisted and restored after a reboot
	if l := a.loadOSAddrs(); len(l) != 2 || l[0].LocalIP != "172.31.0.11" || l[1].Iface != "ens6" {
		t.Fatalf("saved: %+v", l)
	}
	r.Calls = nil
	a.restoreOSAddrs(ctx)
	if c := strings.Join(r.Calls, "\n"); !strings.Contains(c, "ip addr replace 172.31.0.11/20 dev ens5") || !strings.Contains(c, "ip addr replace 172.31.9.7/22 dev ens6") {
		t.Fatalf("restore: %s", c)
	}
}

func TestConfigureIPHetzner(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hetzner/v1/metadata/instance-id" {
			w.Write([]byte("12345"))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	r := &FakeRunner{Outputs: map[string][]byte{
		"ip -o route get 1.1.1.1": []byte("1.1.1.1 via 172.31.1.1 dev eth0 src 203.0.113.5 uid 0"),
		"ip -o -4 addr show":      []byte("2: eth0    inet 203.0.113.5/32 scope global dynamic eth0"),
	}}
	a := &Agent{Cfg: Config{IMDSBase: srv.URL, DataDir: t.TempDir()}, Runner: r, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	oa, err := a.ConfigureIP(context.Background(), "198.51.100.77")
	if err != nil || oa.Iface != "eth0" || oa.Prefix != 32 {
		t.Fatalf("%+v %v", oa, err)
	}
	if _, err := a.ConfigureIP(context.Background(), "10.0.0.7"); err == nil {
		t.Error("private address accepted as a Floating IP")
	}
}

func TestDiscoverSkipsTunnelIfaces(t *testing.T) {
	r := &FakeRunner{Outputs: map[string][]byte{
		"ip -o -4 addr show": []byte("2: ens5    inet 172.31.0.5/20 scope global ens5\n9: vt1    inet 100.100.0.1/30 scope global vt1\n10: vt12    inet 100.100.0.5/30 scope global vt12\n11: vtx    inet 10.9.9.9/24 scope global vtx"),
	}}
	a := &Agent{Cfg: Config{IMDSBase: "http://127.0.0.1:1"}, Runner: r}
	res := a.DiscoverIPs(context.Background())
	var got []string
	for _, x := range res.Addrs {
		got = append(got, x.Iface)
	}
	if strings.Join(got, ",") != "ens5,vtx" {
		t.Fatalf("%v", got)
	}
}

// Regression (AWS simulation, v1.8.0): after a reboot the pool address of a
// second ENI whose DHCP had not finished was added to the main interface
// (same VPC subnet), where EC2's source/destination check drops its
// traffic; the EIP stayed dead. On EC2 a pool address goes only on its own
// ENI's interface; while that interface is missing it is reported and
// retried, never put on another ENI.
func TestPoolAddrOnItsOwnENI(t *testing.T) {
	srv := fakeIMDS(t, map[string]string{
		"instance-id":              "i-1",
		"network/interfaces/macs/": "0a:00:00:00:00:01/\n0a:00:00:00:00:02/",
		"network/interfaces/macs/0a:00:00:00:00:01/local-ipv4s":            "172.31.27.86\n172.31.22.180",
		"network/interfaces/macs/0a:00:00:00:00:01/subnet-ipv4-cidr-block": "172.31.16.0/20",
		"network/interfaces/macs/0a:00:00:00:00:02/local-ipv4s":            "172.31.26.73",
		"network/interfaces/macs/0a:00:00:00:00:02/subnet-ipv4-cidr-block": "172.31.16.0/20",
	})
	root := t.TempDir()
	addIface := func(name, mac string) {
		d := filepath.Join(root, "sys/class/net", name)
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "address"), []byte(mac+"\n"), 0o644)
	}
	addIface("ens5", "0a:00:00:00:00:01")
	r := &FakeRunner{Outputs: map[string][]byte{"ip -o -4 addr show": []byte("2: ens5    inet 172.31.27.86/20 metric 100 scope global dynamic ens5")}}
	a := &Agent{Cfg: Config{IMDSBase: srv.URL, SysRoot: root, DataDir: t.TempDir()}, Runner: r, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	spec := &contract.IPPoolSpec{IPs: []contract.PoolIP{{LocalIP: "172.31.22.180"}, {LocalIP: "172.31.26.73"}}}
	obs := a.ensurePoolAddrs(context.Background(), spec, "ens5")
	calls := strings.Join(r.Calls, "\n")
	if strings.Contains(calls, "172.31.26.73/20 dev ens5") {
		t.Fatalf("second ENI's address put on the main interface:\n%s", calls)
	}
	if !strings.Contains(calls, "ip addr add 172.31.22.180/20 dev ens5") {
		t.Fatalf("secondary IP of the main ENI not added:\n%s", calls)
	}
	if obs[1].Present || !strings.Contains(obs[1].Error, "no interface with MAC") {
		t.Fatalf("missing ENI not reported: %+v", obs[1])
	}
	// the ENI's interface appears: the address goes there, with its subnet
	addIface("ens6", "0a:00:00:00:00:02")
	r.Calls = nil
	obs = a.ensurePoolAddrs(context.Background(), spec, "ens5")
	if c := strings.Join(r.Calls, "\n"); !strings.Contains(c, "ip addr add 172.31.26.73/20 dev ens6") || !obs[1].Present {
		t.Fatalf("not added to its ENI: %+v\n%s", obs[1], c)
	}
}

// Security review v1.8.0 L4: an out-of-range subnet from the metadata
// service (a /0 would install a route covering everything) is refused, and
// a host without a metadata service is not asked again on every apply.
func TestEC2AddrForValidatesIMDS(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "10.0.0.0/7", "fd00::/64"} {
		srv := fakeIMDS(t, map[string]string{
			"instance-id":              "i-1",
			"network/interfaces/macs/": "0a:00:00:00:00:01/",
			"network/interfaces/macs/0a:00:00:00:00:01/local-ipv4s":            "172.31.0.5",
			"network/interfaces/macs/0a:00:00:00:00:01/subnet-ipv4-cidr-block": cidr,
		})
		root := t.TempDir()
		d := filepath.Join(root, "sys/class/net/ens5")
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "address"), []byte("0a:00:00:00:00:01\n"), 0o644)
		a := &Agent{Cfg: Config{IMDSBase: srv.URL, SysRoot: root}, Runner: &FakeRunner{}}
		if oa, ec2, err := a.ec2AddrFor(context.Background(), "172.31.0.5"); !ec2 || err == nil {
			t.Fatalf("%s accepted: %+v %v %v", cidr, oa, ec2, err)
		}
	}
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.WriteHeader(404) }))
	defer srv.Close()
	a := &Agent{Cfg: Config{IMDSBase: srv.URL}, Runner: &FakeRunner{}}
	for i := 0; i < 3; i++ {
		if _, ec2, _ := a.ec2AddrFor(context.Background(), "10.0.0.5"); ec2 {
			t.Fatal("not EC2")
		}
	}
	if first := hits; first == 0 || first > 3 {
		t.Fatalf("metadata asked %d times for 3 lookups", first)
	}
}
