// Command epmatrix tests every endpoint the Vaslid VPN app receives, one by
// one, with the app's own engine code (engine.BuildConfig + engine.Start,
// the same Xray build as the APK).
//
// It signs in through the App API exactly like the app (challenge, enroll
// with a device key, rotating tokens), fetches /api/app/v1/config and, for
// every endpoint, runs the engine with a local SOCKS inbound (instead of the
// TUN) and checks: exit IP (HTTPS through the tunnel), DNS through the
// tunnel, UDP, download and upload counted by the receiver.
//
// Secrets (login code, tokens, device key, endpoint credentials) are only
// in the state file (mode 600) and in memory; nothing secret is printed.
//
//	epmatrix -panel https://paneltest.vaslid.com -state ~/.vaslid-test/epm-app1.json \
//	   -code-file ~/.vaslid-test/.code-app1 -echo 91.107.254.132 -out res.json [-only 29,71] [-expect exp.json]
//
// TEST ENVIRONMENTS ONLY: it refuses production hosts (see refused).
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"github.com/amindarwishorg/vaslid-panel/android/engine"
)

// refused: production addresses never contacted by this tool.
var refused = []string{"91.107.182.86", "98.84.45.65", "3.225.79.57", "32.196.104.242", "vaslid.vaslid.com", ".n.vaslid.com", "sub.vaslid.com"}

type state struct {
	Panel    string `json:"panel"`
	DeviceID int64  `json:"device_id"`
	KeyDER   []byte `json:"key_der"`
	Access   string `json:"access_token"`
	AccessAt int64  `json:"access_expires_at"`
	Refresh  string `json:"refresh_token"`
}

type endpoint struct {
	ID            int64           `json:"id"`
	Protocol      string          `json:"protocol"`
	Remark        string          `json:"remark"`
	Address       string          `json:"address"`
	Port          int             `json:"port"`
	Engine        string          `json:"engine"`
	Variant       string          `json:"variant"`
	Reason        string          `json:"reason"`
	NodeName      string          `json:"node_name"`
	Access        string          `json:"access"`
	SecurityClass string          `json:"security_class"`
	Raw           json.RawMessage `json:"-"`
}

// Result of one endpoint (no secrets).
type Result struct {
	ID        int64   `json:"id"`
	Remark    string  `json:"remark"`
	Protocol  string  `json:"protocol"`
	Variant   string  `json:"variant"`
	Engine    string  `json:"engine"`
	Node      string  `json:"node"`
	Address   string  `json:"address"`
	Port      int     `json:"port"`
	Access    string  `json:"access"`
	Status    string  `json:"status"` // PASS FAIL TIMEOUT AUTH_ERROR TLS_ERROR WRONG_EXIT NO_UPLOAD NO_DOWNLOAD DNS_ERROR UDP_ERROR UNSUPPORTED EXTERNAL
	Detail    string  `json:"detail,omitempty"`
	ExitIP    string  `json:"exit_ip,omitempty"`
	Expected  string  `json:"expected_exit,omitempty"`
	ConnectMs int64   `json:"connect_ms,omitempty"`
	DownMbps  float64 `json:"down_mbps,omitempty"`
	UpMbps    float64 `json:"up_mbps,omitempty"`
	DNS       bool    `json:"dns"`
	UDP       string  `json:"udp,omitempty"` // ok / fail / n/a
	Revision  string  `json:"config_version,omitempty"`
}

var (
	panel    = flag.String("panel", "https://paneltest.vaslid.com", "panel base URL (test panel)")
	stFile   = flag.String("state", "", "device state file (created, mode 600)")
	codeFile = flag.String("code-file", "", "file with the login code (enrolment only)")
	echoHost = flag.String("echo", "91.107.254.132", "vt-echo host (HTTP :18080, UDP :18054)")
	outFile  = flag.String("out", "", "results JSON")
	only     = flag.String("only", "", "comma-separated endpoint ids")
	expectF  = flag.String("expect", "", "JSON {endpoint id: expected exit IP}")
	sizeMB   = flag.Int("mb", 4, "download/upload size in MB")
	listOnly = flag.Bool("list", false, "only list the endpoints")
	dumpCfg  = flag.Int64("dump", 0, "write the engine config of this endpoint id to stderr with credentials masked")
	timeout  = flag.Duration("timeout", 25*time.Second, "per-check timeout")
	logout   = flag.Bool("logout", false, "sign the device out and exit")
	bases    = flag.Bool("bases", false, "print the official app addresses from /account and whoami's device id, then exit")
	child    = flag.String("child", "", "internal: test the endpoint in this file (JSON) and print the result")
	wgMTU    = flag.Int("wgmtu", 0, "override the WireGuard MTU of endpoints (diagnostics)")
	hardMax  = flag.Duration("hard", 150*time.Second, "kill an endpoint test after this long")
	speed    = flag.Bool("speed", false, "run the app's optional speed test (engine.SpeedTest, the app's sizes and URLs) on the selected endpoints instead of the matrix")
)

func main() {
	flag.Parse()
	if *child != "" {
		runChild()
		return
	}
	for _, r := range refused {
		if strings.Contains(*panel, r) {
			fatal("refused: production panel")
		}
	}
	st := loadState()
	if *logout {
		ensureAccess(st)
		appReq(st, "POST", "/logout", nil, nil)
		os.Remove(*stFile)
		fmt.Println("logged out")
		return
	}
	ensureAccess(st)
	if *bases {
		var acc struct {
			Bases []string `json:"bases"`
		}
		var who struct {
			DeviceID int64 `json:"device_id"`
		}
		if err := appReq(st, "GET", "/account", nil, &acc); err != nil {
			fatal("account: %v", err)
		}
		if err := appReq(st, "GET", "/whoami", nil, &who); err != nil {
			fatal("whoami: %v", err)
		}
		fmt.Printf("bases %v; whoami device %d\n", acc.Bases, who.DeviceID)
		return
	}
	var cfg struct {
		Version   string            `json:"version"`
		Blocked   string            `json:"blocked"`
		Endpoints []json.RawMessage `json:"endpoints"`
	}
	if err := appReq(st, "GET", "/config", nil, &cfg); err != nil {
		fatal("config: %v", err)
	}
	if cfg.Blocked != "" {
		fatal("account blocked: %s", cfg.Blocked)
	}
	var eps []endpoint
	for _, raw := range cfg.Endpoints {
		var e endpoint
		json.Unmarshal(raw, &e)
		e.Raw = raw
		for _, r := range refused {
			if strings.Contains(e.Address, r) {
				fatal("refused: endpoint %d points to a production address", e.ID)
			}
		}
		eps = append(eps, e)
	}
	sort.Slice(eps, func(i, j int) bool { return eps[i].ID < eps[j].ID })
	fmt.Printf("config %s: %d endpoints\n", short(cfg.Version), len(eps))
	if *listOnly {
		for _, e := range eps {
			fmt.Printf("%4d %-55s %-11s %-6s %-36s %s:%d %s %s\n", e.ID, trunc(e.Remark, 55), e.Protocol, e.Engine, trunc(e.Variant, 36), e.Address, e.Port, e.Access, e.Reason)
		}
		return
	}
	expect := map[string]string{}
	if *expectF != "" {
		b, err := os.ReadFile(*expectF)
		if err == nil {
			json.Unmarshal(b, &expect)
		}
	}
	want := map[int64]bool{}
	for _, s := range strings.Split(*only, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			want[id] = true
		}
	}
	engine.SetBootstrapDNS("")
	if *speed {
		// v1.8.0: the app's speed test with its own constants (MainViewModel:
		// 10 MB down, 2 MB up, 15 s; Cloudflare, never an AWS-hosted target)
		for _, e := range eps {
			if len(want) > 0 && !want[e.ID] {
				continue
			}
			t0 := time.Now()
			out := engine.SpeedTest(string(e.Raw), "https://speed.cloudflare.com/__down?bytes=10000000", "https://speed.cloudflare.com/__up", 10_000_000, 2_000_000, 15000)
			fmt.Printf("%4d %-55s %-9s speed %s (%.1fs)\n", e.ID, trunc(e.Remark, 55), e.Protocol, out, time.Since(t0).Seconds())
		}
		return
	}
	var results []Result
	for _, e := range eps {
		if len(want) > 0 && !want[e.ID] {
			continue
		}
		if *dumpCfg == e.ID {
			c, _ := engine.BuildConfig(string(e.Raw), `{"tun":false,"socks_port":10899}`)
			fmt.Fprintln(os.Stderr, maskJSON(c))
		}
		r := runIsolated(e, expect[strconv.FormatInt(e.ID, 10)])
		r.Revision = short(cfg.Version)
		fmt.Printf("%4d %-55s %-9s %-12s exit=%-15s dns=%-5v udp=%-4s down=%5.1f up=%5.1f %dms %s\n", r.ID, trunc(r.Remark, 55), r.Protocol, r.Status, r.ExitIP, r.DNS, r.UDP, r.DownMbps, r.UpMbps, r.ConnectMs, trunc(r.Detail, 120))
		results = append(results, r)
		if *outFile != "" {
			b, _ := json.MarshalIndent(results, "", " ")
			os.WriteFile(*outFile, b, 0o600)
		}
	}
	n := map[string]int{}
	for _, r := range results {
		n[r.Status]++
	}
	fmt.Println("summary:", n)
}

// runIsolated tests one endpoint in a child process (a hung engine or
// transport cannot stall the matrix; the child is killed after -hard).
func runIsolated(e endpoint, expected string) Result {
	f, err := os.CreateTemp("", "epm-*.json")
	if err != nil {
		fatal("temp: %v", err)
	}
	defer os.Remove(f.Name())
	os.Chmod(f.Name(), 0o600)
	json.NewEncoder(f).Encode(map[string]any{"endpoint": e.Raw, "expected": expected})
	f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *hardMax)
	defer cancel()
	args := []string{"-child", f.Name(), "-wgmtu", strconv.Itoa(*wgMTU), "-panel", *panel, "-echo", *echoHost, "-mb", strconv.Itoa(*sizeMB), "-timeout", timeout.String()}
	out, _ := exec.CommandContext(ctx, os.Args[0], args...).Output()
	var r Result
	if json.Unmarshal(lastLine(out), &r) != nil || r.Status == "" {
		r = Result{ID: e.ID, Remark: e.Remark, Protocol: e.Protocol, Variant: e.Variant, Engine: e.Engine, Node: e.NodeName,
			Address: e.Address, Port: e.Port, Access: e.Access, Expected: expected, Status: "TIMEOUT", Detail: "test did not finish (killed after " + hardMax.String() + ")"}
	}
	return r
}

func lastLine(b []byte) []byte {
	l := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	return l[len(l)-1]
}

func runChild() {
	var in struct {
		Endpoint json.RawMessage `json:"endpoint"`
		Expected string          `json:"expected"`
	}
	b, err := os.ReadFile(*child)
	if err != nil || json.Unmarshal(b, &in) != nil {
		fatal("child input")
	}
	var e endpoint
	json.Unmarshal(in.Endpoint, &e)
	e.Raw = in.Endpoint
	engine.SetBootstrapDNS("")
	r := testEndpoint(e, in.Expected)
	o, _ := json.Marshal(r)
	os.Stdout.Write(append([]byte("\n"), o...))
	os.Stdout.Write([]byte("\n"))
	os.Exit(0) // no engine.Stop: the process ends with everything it opened
}

type nopPlatform struct{}

func (nopPlatform) Protect(fd int) bool       { return true }
func (nopPlatform) Log(level int, msg string) {}

const socksPort = 10899

func testEndpoint(e endpoint, expected string) Result {
	r := Result{ID: e.ID, Remark: e.Remark, Protocol: e.Protocol, Variant: e.Variant, Engine: e.Engine, Node: e.NodeName,
		Address: e.Address, Port: e.Port, Access: e.Access, Expected: expected, UDP: "n/a"}
	switch e.Engine {
	case "xray":
	case "none":
		r.Status, r.Detail = "UNSUPPORTED", e.Reason
		return r
	default:
		r.Status, r.Detail = "EXTERNAL", "engine "+e.Engine+": tested with the IPsec harness"
		return r
	}
	raw := e.Raw
	if *wgMTU > 0 && e.Protocol == "wireguard" {
		var m map[string]any
		json.Unmarshal(raw, &m)
		if ob, _ := m["outbound"].(map[string]any); ob != nil {
			if st, _ := ob["settings"].(map[string]any); st != nil {
				st["mtu"] = *wgMTU
			}
		}
		raw, _ = json.Marshal(m)
	}
	c, err := engine.BuildConfig(string(raw), fmt.Sprintf(`{"tun":false,"socks_port":%d}`, socksPort))
	if err != nil {
		r.Status, r.Detail = "FAIL", "build: "+err.Error()
		return r
	}
	if err := engine.Start(c, -1, nopPlatform{}); err != nil {
		r.Status, r.Detail = "FAIL", "start: "+err.Error()
		return r
	}
	d, _ := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, &net.Dialer{Timeout: *timeout})
	cd := d.(proxy.ContextDialer)
	hc := &http.Client{Timeout: *timeout, Transport: &http.Transport{DialContext: cd.DialContext, TLSClientConfig: &tls.Config{}, DisableKeepAlives: true}}

	// 1. HTTPS through the tunnel (name resolved by the server): exit IP
	t0 := time.Now()
	var ip string
	for try := 0; try < 2; try++ {
		ip, err = getText(hc, strings.TrimRight(*panel, "/")+"/api/echo-ip")
		if err == nil {
			break
		}
	}
	if err != nil {
		r.Status, r.Detail = classify(err), "https: "+err.Error()
		return r
	}
	r.ConnectMs = time.Since(t0).Milliseconds()
	r.ExitIP = ip
	// 2. DNS through the tunnel: the engine's DNS (UDP 53 → dns-out → proxy)
	r.DNS = dnsViaSocks(socksPort, "paneltest.vaslid.com")
	// 3. UDP datagram to the echo observer (answers the source address)
	if u, err := udpEcho(socksPort, *echoHost+":18054"); err == nil {
		r.UDP = "ok"
		if u != ip {
			r.UDP = "ok(" + u + ")"
		}
	} else {
		r.UDP = "fail"
	}
	// 4. download / upload counted by the receiver (vt-echo)
	n := int64(*sizeMB) << 20
	t1 := time.Now()
	got, err := download(hc, fmt.Sprintf("http://%s:18080/bytes?n=%d", *echoHost, n))
	if err != nil || got != n {
		r.Status, r.Detail = "NO_DOWNLOAD", fmt.Sprintf("download %d/%d: %v", got, n, err)
		return r
	}
	r.DownMbps = float64(n*8) / time.Since(t1).Seconds() / 1e6
	t2 := time.Now()
	sent, err := upload(hc, fmt.Sprintf("http://%s:18080/sink", *echoHost), n)
	if err != nil || sent != n {
		r.Status, r.Detail = "NO_UPLOAD", fmt.Sprintf("upload receiver counted %d/%d: %v", sent, n, err)
		return r
	}
	r.UpMbps = float64(n*8) / time.Since(t2).Seconds() / 1e6
	switch {
	case expected != "" && ip != expected:
		r.Status, r.Detail = "WRONG_EXIT", "expected "+expected
	case !r.DNS:
		r.Status = "DNS_ERROR"
	case r.UDP == "fail" && e.Protocol != "trojan" && !strings.Contains(e.Variant, "tcp"):
		r.Status = "UDP_ERROR"
	default:
		r.Status = "PASS"
	}
	return r
}

func classify(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "x509") || strings.Contains(s, "tls:") || strings.Contains(s, "certificate"):
		return "TLS_ERROR"
	case strings.Contains(s, "Timeout") || strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "TIMEOUT"
	case strings.Contains(s, "auth"):
		return "AUTH_ERROR"
	}
	return "FAIL"
}

func getText(hc *http.Client, u string) (string, error) {
	resp, err := hc.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	s := strings.TrimSpace(string(b))
	var j struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(b, &j) == nil && j.IP != "" {
		s = j.IP
	}
	return s, nil
}

func download(hc *http.Client, u string) (int64, error) {
	resp, err := hc.Get(u)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return io.Copy(io.Discard, resp.Body)
}

func upload(hc *http.Client, u string, n int64) (int64, error) {
	buf := make([]byte, n)
	rand.Read(buf)
	resp, err := hc.Post(u, "application/octet-stream", bytes.NewReader(buf))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}

// socksUDP opens a SOCKS5 UDP association and returns the relay address.
func socksUDP(port int) (net.Conn, *net.UDPAddr, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		c.Close()
		return nil, nil, err
	}
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	h := make([]byte, 10)
	if _, err := io.ReadFull(c, h); err != nil || h[1] != 0 {
		c.Close()
		return nil, nil, fmt.Errorf("udp associate: %v", err)
	}
	ra := &net.UDPAddr{IP: net.IP(h[4:8]), Port: int(binary.BigEndian.Uint16(h[8:10]))}
	if ra.IP.IsUnspecified() {
		ra.IP = net.IPv4(127, 0, 0, 1)
	}
	c.SetDeadline(time.Time{})
	return c, ra, nil
}

func udpRoundTrip(port int, dst string, payload []byte) ([]byte, error) {
	ctl, ra, err := socksUDP(port)
	if err != nil {
		return nil, err
	}
	defer ctl.Close()
	u, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return nil, err
	}
	defer u.Close()
	host, ps, _ := net.SplitHostPort(dst)
	p, _ := strconv.Atoi(ps)
	ip := net.ParseIP(host).To4()
	hdr := append([]byte{0, 0, 0, 1}, ip...)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(p))
	buf := make([]byte, 2048)
	for try := 0; try < 4; try++ {
		u.Write(append(hdr, payload...))
		u.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := u.Read(buf)
		if err == nil && n > 10 {
			return buf[10:n], nil
		}
	}
	return nil, errors.New("no udp answer")
}

func udpEcho(port int, dst string) (string, error) {
	b, err := udpRoundTrip(port, dst, []byte("vaslid-epmatrix"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// dnsViaSocks sends an A query to 1.1.1.1:53 through the SOCKS UDP
// association (the engine routes UDP 53 to its DNS, which resolves through
// the proxy).
func dnsViaSocks(port int, name string) bool {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	b, err := udpRoundTrip(port, "1.1.1.1:53", q)
	return err == nil && len(b) > 12 && b[0] == 0x12 && b[1] == 0x34 && binary.BigEndian.Uint16(b[6:8]) > 0
}

// ---- App API client ----

func loadState() *state {
	if *stFile == "" {
		fatal("-state is required")
	}
	st := &state{Panel: *panel}
	if b, err := os.ReadFile(*stFile); err == nil {
		json.Unmarshal(b, st)
		if st.Panel != *panel {
			fatal("state belongs to another panel")
		}
		return st
	}
	if *codeFile == "" {
		fatal("no state: -code-file needed for enrolment")
	}
	cb, err := os.ReadFile(*codeFile)
	if err != nil {
		fatal("code file: %v", err)
	}
	code := strings.TrimSpace(string(cb))
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	kid := sha256.Sum256(spki)
	nonce := challenge()
	sig := sign(key, "vaslid-enroll\n"+nonce+"\n"+hex.EncodeToString(kid[:]))
	body := map[string]any{"code": code, "nonce": nonce, "public_key": base64.StdEncoding.EncodeToString(spki), "signature": sig,
		"device": map[string]any{"name": "epmatrix harness", "os_version": "harness", "app_version": "harness", "app_build": 1003000, "flavor": "direct"}}
	var resp struct {
		DeviceID int64  `json:"device_id"`
		Tokens   tokens `json:"tokens"`
	}
	if err := post("/enroll", "", body, &resp); err != nil {
		fatal("enroll: %v", err)
	}
	st.DeviceID, st.KeyDER = resp.DeviceID, der
	st.setTokens(resp.Tokens)
	saveState(st)
	fmt.Printf("enrolled as device %d\n", st.DeviceID)
	return st
}

type tokens struct {
	Access    string `json:"access_token"`
	AccessAt  int64  `json:"access_expires_at"`
	Refresh   string `json:"refresh_token"`
	RefreshAt int64  `json:"refresh_expires_at"`
}

func (st *state) setTokens(t tokens) {
	st.Access, st.AccessAt, st.Refresh = t.Access, t.AccessAt, t.Refresh
}

func saveState(st *state) {
	b, _ := json.Marshal(st)
	if err := os.WriteFile(*stFile, b, 0o600); err != nil {
		fatal("state: %v", err)
	}
}

func ensureAccess(st *state) {
	if st.Access != "" && st.AccessAt > time.Now().Unix()+60 {
		return
	}
	key, err := x509.ParseECPrivateKey(st.KeyDER)
	if err != nil {
		fatal("state key: %v", err)
	}
	nonce := challenge()
	var t struct {
		Tokens tokens `json:"tokens"`
	}
	err = post("/token", "", map[string]any{"device_id": st.DeviceID, "refresh_token": st.Refresh, "nonce": nonce,
		"signature": sign(key, "vaslid-refresh\n"+nonce+"\n"+strconv.FormatInt(st.DeviceID, 10))}, &t)
	if err != nil || t.Tokens.Refresh == "" {
		fatal("token: %v", err)
	}
	st.setTokens(t.Tokens)
	saveState(st)
}

func challenge() string {
	var c struct {
		Nonce string `json:"nonce"`
	}
	if err := post("/challenge", "", map[string]any{}, &c); err != nil {
		fatal("challenge: %v", err)
	}
	return c.Nonce
}

func sign(k *ecdsa.PrivateKey, msg string) string {
	h := sha256.Sum256([]byte(msg))
	s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	return base64.StdEncoding.EncodeToString(s)
}

var api = &http.Client{Timeout: 30 * time.Second}

func post(path, bearer string, body, out any) error {
	return call("POST", path, bearer, body, out)
}

func appReq(st *state, method, path string, body, out any) error {
	err := call(method, path, st.Access, body, out)
	if err != nil && strings.Contains(err.Error(), "HTTP 401") {
		st.AccessAt = 0 // the panel no longer accepts it: rotate once
		ensureAccess(st)
		err = call(method, path, st.Access, body, out)
	}
	return err
}

func call(method, path, bearer string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	u, _ := url.JoinPath(*panel, "/api/app/v1", path)
	req, _ := http.NewRequest(method, u, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vaslid-App-Version", "harness")
	req.Header.Set("X-Vaslid-App-Build", "1003000")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := api.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, e.Error)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// maskJSON replaces credential values in an engine config.
func maskJSON(s string) string {
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return "<unparsable>"
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				switch strings.ToLower(k) {
				case "id", "password", "secretkey", "auth", "publickey", "pinnedpeercertsha256", "shortid", "privatekey", "presharedkey", "psk":
					t[k] = "***"
				default:
					t[k] = walk(val)
				}
			}
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		}
		return x
	}
	b, _ := json.MarshalIndent(walk(v), "", " ")
	return string(b)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func trunc(s string, n int) string {
	if len([]rune(s)) > n {
		return string([]rune(s)[:n])
	}
	return s
}

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "epmatrix: "+f+"\n", a...)
	os.Exit(1)
}
