package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

type recRunner struct {
	calls []string
	out   map[string]string
}

func (r *recRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, c)
	for k, v := range r.out {
		if strings.HasPrefix(c, k) {
			return []byte(v), nil
		}
	}
	return nil, nil
}

func TestRedirect80RulesAndUndo(t *testing.T) {
	r := &recRunner{}
	c := &CertManager{Runner: r, LocalFor: func(string) []string { return []string{"172.31.19.95", "bad", "172.31.27.86"} }}
	ln, undo, pass, err := c.redirect80(context.Background(), "ip3.example.com", os.ErrExist)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if pass == nil {
		t.Fatal("no pass-through")
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if len(r.calls) != 3 {
		t.Fatalf("calls: %q", r.calls)
	}
	for _, want := range []string{"-I INPUT 1 -p tcp --dport", "-d 172.31.19.95/32 -p tcp --dport 80", "-d 172.31.27.86/32 -p tcp --dport 80"} {
		if !strings.Contains(strings.Join(r.calls, "\n"), want) {
			t.Errorf("missing %q in %q", want, r.calls)
		}
	}
	if !strings.Contains(r.calls[1], "REDIRECT --to-ports "+strconv.Itoa(port)) {
		t.Errorf("redirect port: %s", r.calls[1])
	}
	r.calls = nil
	undo()
	if len(r.calls) != 3 || !strings.Contains(r.calls[0], "-D PREROUTING -d 172.31.27.86/32") || !strings.Contains(r.calls[2], "-D INPUT") {
		t.Fatalf("undo: %q", r.calls)
	}
}


func TestRedirect80NoAddress(t *testing.T) {
	c := &CertManager{Runner: &recRunner{}, LocalFor: func(string) []string { return nil }}
	if _, _, _, err := c.redirect80(context.Background(), "x.example.com", os.ErrExist); err == nil || !strings.Contains(err.Error(), "does not resolve to an address of this node") {
		t.Fatalf("err = %v", err)
	}
	c = &CertManager{}
	if _, _, _, err := c.redirect80(context.Background(), "x.example.com", os.ErrExist); err == nil || !strings.Contains(err.Error(), "port 80 unavailable") {
		t.Fatalf("err = %v", err)
	}
}

func TestSweepACMERedirect(t *testing.T) {
	r := &recRunner{out: map[string]string{
		"iptables -w -t nat -S":    "-P PREROUTING ACCEPT\n-A PREROUTING -d 172.31.19.95/32 -p tcp -m tcp --dport 80 -m comment --comment vaslid-acme-80 -j REDIRECT --to-ports 41234\n-A PREROUTING -j VASLID-TUN-NAT\n",
		"iptables -w -t filter -S": "-A INPUT -p tcp -m tcp --dport 41234 -m conntrack --ctstate DNAT -m comment --comment \"vaslid-acme-80\" -j ACCEPT\n",
	}}
	SweepACMERedirect(context.Background(), r)
	var del []string
	for _, c := range r.calls {
		if strings.Contains(c, " -D ") {
			del = append(del, c)
		}
	}
	if len(del) != 2 || !strings.Contains(del[0], "-t nat -D PREROUTING -d 172.31.19.95/32") || !strings.Contains(del[1], "--comment vaslid-acme-80 -j ACCEPT") {
		t.Fatalf("deletes: %q", del)
	}
}

func TestCertStatus(t *testing.T) {
	dir := t.TempDir()
	c := &CertManager{Dir: dir, CacheDir: dir}
	// a valid certificate (self-signed is enough to be parsed)
	scp, _, _ := c.selfSigned("ok.example.com", nil)
	cp, _ := c.paths(acmeName("ok.example.com", false))
	b, _ := os.ReadFile(scp)
	os.WriteFile(cp, b, 0o644)
	c.asked = map[string]time.Time{"ok.example.com": time.Now(), "wait.example.com": time.Now(), "bad.example.com": time.Now(), "rsa:bad.example.com": time.Now(), "old.example.com": time.Now().Add(-2 * time.Hour)}
	c.acmeErr = map[string]string{"bad.example.com": "port 80 unavailable", "rsa:bad.example.com": "dns"}
	c.pending = map[string]bool{"wait.example.com": true}
	got := c.Status()
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	want := []string{"bad.example.com false failed", "bad.example.com true failed", "ok.example.com false ok", "wait.example.com false pending"}
	for i, s := range got {
		if g := s.Domain + " " + boolStr(s.RSA) + " " + s.State; g != want[i] {
			t.Errorf("%d: %s, want %s", i, g, want[i])
		}
	}
	if got[2].NotAfter == 0 || got[0].Error == "" {
		t.Errorf("%+v", got)
	}
	if _, ok := c.asked["old.example.com"]; ok {
		t.Error("old request kept")
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// TestRealACMERedirect80: a listener holds port 80 of an address (a node
// wide Xray WebSocket inbound on 80, found on a real AWS node); the
// redirect must deliver the challenge to the order's listener, pass other
// requests through, and leave no rule behind. Client in a network
// namespace (a host's own connections skip PREROUTING).
func TestRealACMERedirect80(t *testing.T) {
	if os.Getenv("VASLID_REAL_NETFILTER") != "1" || os.Geteuid() != 0 {
		t.Skip("set VASLID_REAL_NETFILTER=1 and run as root")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	sh := func(a ...string) string {
		out, err := exec.Command(a[0], a[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", a, err, out)
		}
		return string(out)
	}
	exec.Command("ip", "netns", "del", "vacme").Run()
	exec.Command("ip", "link", "del", "vacme0").Run()
	sh("ip", "netns", "add", "vacme")
	defer exec.Command("ip", "netns", "del", "vacme").Run()
	sh("ip", "link", "add", "vacme0", "type", "veth", "peer", "name", "vacme1")
	defer exec.Command("ip", "link", "del", "vacme0").Run()
	sh("ip", "link", "set", "vacme1", "netns", "vacme")
	sh("ip", "addr", "add", "10.252.0.1/30", "dev", "vacme0")
	sh("ip", "link", "set", "vacme0", "up")
	sh("ip", "netns", "exec", "vacme", "ip", "addr", "add", "10.252.0.2/30", "dev", "vacme1")
	sh("ip", "netns", "exec", "vacme", "ip", "link", "set", "vacme1", "up")
	busy, err := net.Listen("tcp", "10.252.0.1:80")
	if err != nil {
		t.Skipf("port 80 of the test address: %v", err)
	}
	defer busy.Close()
	go http.Serve(busy, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "core") }))
	c := &CertManager{Runner: ExecRunner{}, LocalFor: func(string) []string { return []string{"10.252.0.1"} }}
	ln, undo, pass, err := c.redirect80(context.Background(), "t.example.com", os.ErrExist)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			io.WriteString(w, "token")
			return
		}
		pass.ServeHTTP(w, r)
	})}
	go srv.Serve(ln)
	get := func(path string) string {
		out, _ := exec.Command("ip", "netns", "exec", "vacme", "curl", "-s", "--max-time", "5", "http://10.252.0.1"+path).CombinedOutput()
		return string(out)
	}
	if g := get("/.well-known/acme-challenge/abc"); g != "token" {
		t.Fatalf("challenge through the redirect: %q", g)
	}
	if g := get("/ws"); g != "core" {
		t.Fatalf("pass-through: %q", g)
	}
	undo()
	srv.Close()
	if g := get("/.well-known/acme-challenge/abc"); g != "core" {
		t.Fatalf("after undo: %q", g)
	}
	for _, tb := range []string{"nat", "filter"} {
		if s := sh("iptables", "-w", "-t", tb, "-S"); strings.Contains(s, acmeRedirectComment) {
			t.Fatalf("rule left in %s:\n%s", tb, s)
		}
	}
}
