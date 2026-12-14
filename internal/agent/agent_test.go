package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

func testAgent(t *testing.T) (*Agent, *FakeRunner) {
	t.Helper()
	dir := t.TempDir()
	r := &FakeRunner{Outputs: map[string][]byte{"systemctl is-active": []byte("active\n"), "ip -o route get": []byte("1.1.1.1 via 10.0.0.1 dev ens3 src 10.0.0.5\n")}}
	cfg := Config{EtcDir: filepath.Join(dir, "etc"), DataDir: filepath.Join(dir, "data"), BinDir: "/bin", SysRoot: filepath.Join(dir, "root"),
		IMDSBase: "http://127.0.0.1:1"} // no cloud metadata (never the real 169.254.169.254)
	a, err := New(cfg, r, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return a, r
}

func sampleState() *contract.NodeState {
	return &contract.NodeState{Revision: 3, NodeID: 1,
		Xray: &contract.XraySpec{Inbounds: []contract.XrayInbound{
			{CoreID: 1, Tag: "vr", Protocol: "vless", Port: 443, Transport: "tcp", Security: "reality", Reality: &contract.Reality{PrivateKey: "k", Dest: "www.x.com:443", ServerNames: []string{"www.x.com"}, ShortIDs: []string{"ab"}},
				Users: []contract.XrayUser{{UserID: 7, UUID: "uuid-7", Flow: "xtls-rprx-vision"}}},
			{CoreID: 1, Tag: "ss", Protocol: "shadowsocks", Port: 8388, SSMethod: "2022-blake3-aes-128-gcm", SSServerKey: "srv", Users: []contract.XrayUser{{UserID: 7, Password: "usr"}}},
		}},
		WireGuard: []contract.WireGuardSpec{{CoreID: 2, Port: 51820, MTU: 1420, PrivateKey: "priv", Address: "10.66.0.1/16", Peers: []contract.WGPeer{{UserID: 7, PublicKey: "PUBKEY7xxxxxxxxxxxx", AllowedIP: "10.66.0.8/32"}}}},
		Hysteria2: []contract.Hysteria2Spec{{CoreID: 3, Port: 8443, ObfsPassword: "ob", BandwidthMbps: 50, TLS: contract.TLSSource{Mode: "inline", Domain: "h.example.com", CertPEM: "C", KeyPEM: "K"}, Users: []contract.HyUser{{UserID: 7, Password: "pw"}}}},
		StrongSwan: &contract.StrongSwanSpec{
			IKEv2: &contract.IKEv2Spec{CoreID: 4, Mode: "cert", ServerID: "vpn.example.com", PSK: "abcdefgh", CertPEM: "C", KeyPEM: "K", Pool: "10.73.0.0/16", DNS: []string{"1.1.1.1"}, Users: []contract.PassUser{{UserID: 7, Name: "u7", Password: "pw7"}}},
			XAuth: &contract.XAuthSpec{CoreID: 5, PSK: "xauthpsk", Pool: "10.72.0.0/16", DNS: []string{"1.1.1.1"}, Users: []contract.PassUser{{UserID: 7, Name: "u7", Password: "pw7"}}},
			L2TP:  &contract.L2TPSpec{CoreID: 6, PSK: "xauthpsk", LocalIP: "10.71.0.1", Range: "10.71.0.10-10.71.3.250", DNS: []string{"1.1.1.1"}, Users: []contract.PassUser{{UserID: 7, Name: "u7", Password: "pw7"}}},
		},
		PPTP:        &contract.PPTPSpec{CoreID: 7, LocalIP: "10.74.0.1", Range: "10.74.0.10-10.74.1.20", DNS: []string{"8.8.8.8"}, Users: []contract.PassUser{{UserID: 7, Name: "u7", Password: "pw7"}}},
		SpeedLimits: map[int64]int{7: 10},
	}
}

func TestApplyRendersEveryProtocol(t *testing.T) {
	a, r := testAgent(t)
	if err := a.Apply(context.Background(), sampleState()); err != nil {
		t.Fatal(err)
	}
	root := a.Cfg.SysRoot
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("missing %s", p)
		}
		return string(b)
	}
	xc := read(filepath.Join(a.Cfg.EtcDir, "xray", "config.json"))
	for _, want := range []string{`"email": "u7.vless"`, `"flow": "xtls-rprx-vision"`, `"network": "raw"`, `"realitySettings"`, `"method": "2022-blake3-aes-128-gcm"`, `"shaped-u7"`, `"statsUserOnline": true`} {
		if !strings.Contains(xc, want) {
			t.Errorf("xray config missing %s", want)
		}
	}
	if !json.Valid([]byte(xc)) {
		t.Fatal("xray config not JSON")
	}
	wg := read(filepath.Join(root, "etc/wireguard/vsl2.conf"))
	if !strings.Contains(wg, "ListenPort = 51820") || !strings.Contains(wg, "AllowedIPs = 10.66.0.8/32") {
		t.Fatal(wg)
	}
	hy := read(filepath.Join(a.Cfg.EtcDir, "hysteria", "3.yaml"))
	if !strings.Contains(hy, "type: http") || !strings.Contains(hy, `url: "http://127.0.0.1:10086/hysteria/auth/3"`) || strings.Contains(hy, "pw") || !strings.Contains(hy, "salamander") || !strings.Contains(hy, "50 mbps") || !strings.Contains(hy, "trafficStats") {
		t.Fatal(hy)
	}
	sw := read(filepath.Join(root, "etc/swanctl/conf.d/vaslid.conf"))
	for _, want := range []string{"vaslid-ikev2-4 {", "auth = eap-mschapv2", "vaslid-ikev2psk-4 {", "vaslid-xauth-5 {", "auth = xauth", "vaslid-l2tp-6 {", "mode = transport", "certs = vaslid-ikev2-4.pem", `id = "u7"`, `secret = "pw7"`, "addrs = 10.73.0.0/16"} {
		if !strings.Contains(sw, want) {
			t.Errorf("swanctl missing %q", want)
		}
	}
	if strings.Count(sw, `secret = "xauthpsk"`) != 1 {
		t.Error("identical IKEv1 PSKs must be emitted once")
	}
	chap := read(filepath.Join(root, "etc/ppp/chap-secrets"))
	if !strings.Contains(chap, "\"u7\"\tvaslid-l2tp\t\"pw7\"") || strings.Contains(chap, "vaslid-pptp") {
		t.Fatal(chap)
	}
	// PPTP was removed in v1.2.0: a state from an older panel that still
	// carries it never configures pptpd
	if _, err := os.Stat(filepath.Join(root, "etc/pptpd.conf")); err == nil {
		t.Fatal("pptpd configured")
	}
	if fi, _ := os.Stat(filepath.Join(root, "etc/ppp/ip-up.d/vaslid")); fi == nil || fi.Mode()&0o100 == 0 {
		t.Fatal("ppp hook not executable")
	}
	// Regression (real node): xray infers the format from the extension, so
	// the candidate config must be a .json file.
	if !calledSuffix(r, "run -test -c "+filepath.Join(a.Cfg.EtcDir, "xray", "config.next.json")) {
		t.Errorf("xray candidate config must end in .json: %v", r.Calls)
	}
	// Regression (real node): swanctl rejects "%any" as a port in a traffic selector.
	if strings.Contains(sw, "/%any]") || !strings.Contains(sw, "local_ts = dynamic[udp/1701]") {
		t.Errorf("invalid L2TP traffic selectors:\n%s", sw)
	}
	for _, c := range []string{"/bin/xray run -test -c", "systemctl restart vaslid-xray", "swanctl --load-all", "iptables-restore --noflush", "tc -force -batch"} {
		if !r.Called(c) {
			t.Errorf("expected command %q; calls=%v", c, r.Calls)
		}
	}
	st := a.Status()
	if st.AppliedRevision != 3 || st.ApplyError != "" {
		t.Fatalf("status %+v", st)
	}
	// Idempotent: second apply must not restart xray.
	r.Calls = nil
	a.Apply(context.Background(), sampleState())
	if r.Called("systemctl restart vaslid-xray") {
		t.Fatal("unchanged config restarted xray")
	}
	// Removal: empty state removes services.
	a.Apply(context.Background(), &contract.NodeState{Revision: 4, NodeID: 1})
	if _, err := os.Stat(filepath.Join(root, "etc/wireguard/vsl2.conf")); err == nil {
		t.Fatal("wireguard config not removed")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/swanctl/conf.d/vaslid.conf")); err == nil {
		t.Fatal("swanctl config not removed")
	}
}

func TestRenderNetPlan(t *testing.T) {
	p := NetPlan{MainIface: "ens3", Pools: []string{"10.66.0.0/16"}, XrayShape: map[int64]int{7: 10}, VIPShape: map[string]int{"10.73.0.5": 5},
		WGShape: map[string]map[string]int{"vsl2": {"10.66.0.8": 20}}, PPPShape: map[string]int{"ppp0": 3}, L2TP: true}
	ipt := RenderIPTables(p)
	for _, w := range []string{"-A VASLID-NAT -s 10.66.0.0/16 -o ens3 -j MASQUERADE", "--dport 1701 -m policy --dir in --pol none -j DROP", "--hashlimit-above 625kb/s", "CONNMARK --save-mark", "COMMIT", "--dir in -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1321:1536 -j TCPMSS --set-mss 1320", "-A VASLID-MSS -o ppp+ -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"} {
		if !strings.Contains(ipt, w) {
			t.Errorf("iptables missing %q", w)
		}
	}
	tc := RenderTC(p)
	for _, w := range []string{"htb rate 10mbit", "fw action police rate 10mbit", "u32 match ip dst 10.66.0.8/32", "match ip src 10.66.0.8/32 police rate 20mbit", "qdisc add dev ppp0 root tbf rate 3mbit", "action connmark"} {
		if !strings.Contains(tc, w) {
			t.Errorf("tc missing %q", w)
		}
	}
}

func TestParsers(t *testing.T) {
	stats := []byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>uplink","value":100},{"name":"user>>>u7.vless>>>traffic>>>downlink","value":"250"},{"name":"user>>>u7.trojan>>>traffic>>>downlink","value":40},{"name":"user>>>u7>>>traffic>>>downlink","value":1},{"name":"inbound>>>vr>>>traffic>>>uplink","value":9},{"name":"user>>>evil>>>traffic>>>uplink","value":5}]}`)
	d := ParseXrayStats(stats)
	// Regression (real node): traffic must be attributed per protocol, not
	// all to the first inbound's protocol.
	if d[7]["vless"] != [2]int64{100, 250} || d[7]["trojan"] != [2]int64{0, 40} || d[7][""] != [2]int64{0, 1} || len(d) != 1 || d.Total(7) != [2]int64{100, 291} {
		t.Fatalf("%v", d)
	}
	dump := []byte("privkey\tpubkey\t51820\toff\nPEER1xxxxxxxxxxxxx\t(none)\t5.6.7.8:1234\t10.66.0.2/32\t" + itoa(time.Now().Unix()-10) + "\t1000\t2000\t25\n")
	ps := ParseWGDump(dump)
	if len(ps) != 1 || ps[0].RX != 1000 || ps[0].Endpoint != "5.6.7.8:1234" {
		t.Fatalf("%+v", ps)
	}
	sas := []byte(`vaslid-ikev2: #12, ESTABLISHED, IKEv2, 1234_i 5678_r*
  local  'vpn.example.com' @ 203.0.113.5[4500]
  remote '192.168.1.10' @ 198.51.100.7[4500] EAP: 'u7' [10.73.0.1]
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
  established 120s ago
  vaslid-ikev2: #3, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-256
    installed 120s ago, rekeying in 3200s, expires in 3800s
    in  c5d1a2b3,  52341 bytes,   400 packets,     1s ago
    out 0e4f5a6b, 952341 bytes,   800 packets,     1s ago
    local  0.0.0.0/0
    remote 10.73.0.1/32
vaslid-xauth: #13, ESTABLISHED, IKEv1, 1_i 2_r*
  local  '203.0.113.5' @ 203.0.113.5[4500]
  remote '10.0.0.3' @ 198.51.100.9[4500] XAuth: 'u8' [10.72.0.4]
  vaslid-xauth: #4, reqid 2, INSTALLED, TUNNEL-in-UDP, ESP:AES_CBC-256/HMAC_SHA2_256_128
    in  aa000001,  10 bytes,   1 packets
    out bb000001,  20 bytes,   1 packets
`)
	parsed := ParseListSAs(sas)
	if len(parsed) != 2 || parsed[0].Identity != "u7" || parsed[0].VirtualIP != "10.73.0.1" || parsed[0].Children[0].In != 52341 || parsed[0].Children[0].Out != 952341 || parsed[1].Identity != "u8" {
		t.Fatalf("%+v", parsed)
	}
	sc := &SwanCollector{Runner: &FakeRunner{Outputs: map[string][]byte{"swanctl --list-sas": sas}}, Base: map[string][2]int64{}}
	deltas, sessions, _, err := sc.Collect(context.Background(), time.Now())
	if err != nil || deltas["ikev2"][7] != [2]int64{52341, 952341} || deltas["ipsec"][8] != [2]int64{10, 20} || len(sessions) != 2 {
		t.Fatalf("%v %v %v", deltas, sessions, err)
	}
	deltas, _, _, _ = sc.Collect(context.Background(), time.Now())
	if deltas["ikev2"][7] != [2]int64{0, 0} {
		t.Fatal("second read must produce zero delta (no double count)")
	}
}

func itoa(v int64) string { b, _ := json.Marshal(v); return string(b) }

func TestWGCollectorDeltas(t *testing.T) {
	now := time.Now()
	mk := func(rx, tx int64) []byte {
		return []byte("p\tq\t51820\toff\nPEERKEY7xxxxxxxxxx\t(none)\t1.2.3.4:5\t10.66.0.8/32\t" + itoa(now.Unix()-5) + "\t" + itoa(rx) + "\t" + itoa(tx) + "\t0\n")
	}
	r := &FakeRunner{Outputs: map[string][]byte{"wg show": mk(100, 200)}}
	w := &WGCollector{Runner: r, Base: map[string][2]int64{}}
	spec := contract.WireGuardSpec{CoreID: 2, Peers: []contract.WGPeer{{UserID: 7, PublicKey: "PEERKEY7xxxxxxxxxx"}}}
	d, s, _ := w.Collect(context.Background(), spec, now)
	if len(d) != 0 || len(s) != 1 {
		t.Fatalf("first observation sets the baseline: %v", d)
	}
	r.Outputs["wg show"] = mk(150, 260)
	d, _, _ = w.Collect(context.Background(), spec, now)
	if d[7] != [2]int64{50, 60} {
		t.Fatalf("%v", d)
	}
	r.Outputs["wg show"] = mk(10, 20) // interface recreated: counters reset
	d, _, _ = w.Collect(context.Background(), spec, now)
	if d[7] != [2]int64{10, 20} {
		t.Fatalf("reset handling: %v", d)
	}
}

// Regression (known gap 5): a peer added to an interface the journal already
// knows is counted from zero, so its first sample is not lost; a peer that
// leaves and comes back is counted from zero again; unknown history (fresh
// journal) still only sets the baseline.
func TestWGNewPeerFirstSampleCounted(t *testing.T) {
	now := time.Now()
	row := func(key string, rx, tx int64) string {
		return key + "\t(none)\t1.2.3.4:5\t10.66.0.8/32\t" + itoa(now.Unix()-5) + "\t" + itoa(rx) + "\t" + itoa(tx) + "\t0\n"
	}
	hdr := "p\tq\t51820\toff\n"
	a, b := "PEERKEYAxxxxxxxxxx", "PEERKEYBxxxxxxxxxx"
	r := &FakeRunner{Outputs: map[string][]byte{"wg show": []byte(hdr + row(a, 1000, 2000))}}
	w := &WGCollector{Runner: r, Base: map[string][2]int64{}}
	spec := contract.WireGuardSpec{CoreID: 3, Peers: []contract.WGPeer{{UserID: 1, PublicKey: a}, {UserID: 2, PublicKey: b}}}
	if d, _, _ := w.Collect(context.Background(), spec, now); len(d) != 0 {
		t.Fatalf("fresh journal must only set baselines: %v", d)
	}
	// peer B appears with 300/400 bytes already transferred before the sample
	r.Outputs["wg show"] = []byte(hdr + row(a, 1100, 2100) + row(b, 300, 400))
	d, _, _ := w.Collect(context.Background(), spec, now)
	if d[1] != [2]int64{100, 100} || d[2] != [2]int64{300, 400} {
		t.Fatalf("new peer on known interface must be counted in full: %v", d)
	}
	// B removed (kick), then re-added with fresh counters
	r.Outputs["wg show"] = []byte(hdr + row(a, 1100, 2100))
	w.Collect(context.Background(), spec, now)
	r.Outputs["wg show"] = []byte(hdr + row(a, 1100, 2100) + row(b, 50, 60))
	d, _, _ = w.Collect(context.Background(), spec, now)
	if d[2] != [2]int64{50, 60} || d[1] != [2]int64{} {
		t.Fatalf("re-added peer: %v", d)
	}
	// baselines survive an agent restart through the journal: no double count
	w2 := &WGCollector{Runner: r, Base: map[string][2]int64{}}
	for k, v := range w.Base {
		w2.Base[k] = v
	}
	if d, _, _ := w2.Collect(context.Background(), spec, now); len(d) != 0 {
		t.Fatalf("restart must not recount: %v", d)
	}
}

func TestPPPCollector(t *testing.T) {
	dir := t.TempDir()
	live, done, sys := filepath.Join(dir, "live"), filepath.Join(dir, "done"), filepath.Join(dir, "sys")
	os.MkdirAll(live, 0o755)
	os.MkdirAll(done, 0o755)
	os.MkdirAll(filepath.Join(sys, "ppp0", "statistics"), 0o755)
	os.WriteFile(filepath.Join(live, "ppp0.json"), []byte(`{"iface":"ppp0","user":"u9","remote":"10.71.0.10","param":"vaslid-l2tp","start":100,"pid":"42"}`), 0o644)
	os.WriteFile(filepath.Join(sys, "ppp0", "statistics", "rx_bytes"), []byte("300\n"), 0o644)
	os.WriteFile(filepath.Join(sys, "ppp0", "statistics", "tx_bytes"), []byte("700\n"), 0o644)
	r := &FakeRunner{}
	p := &PPPCollector{Runner: r, LiveDir: live, DoneDir: done, SysNet: sys, Base: map[string][2]int64{}}
	d, s := p.Collect(time.Now())
	if d["l2tp"][9] != [2]int64{300, 700} || len(s) != 1 {
		t.Fatalf("%v %v", d, s)
	}
	// session ends: final counters 500/900 -> delta 200/200, live file gone
	os.Remove(filepath.Join(live, "ppp0.json"))
	os.WriteFile(filepath.Join(done, "ppp0-1.json"), []byte(`{"session":{"iface":"ppp0","user":"u9","param":"vaslid-l2tp","start":100},"rx":5000,"tx":9000}`), 0o644)
	d, s = p.Collect(time.Now())
	if d["l2tp"][9] != [2]int64{200, 200} || len(s) != 0 {
		t.Fatalf("final delta %v", d)
	}
	os.WriteFile(filepath.Join(live, "ppp1.json"), []byte(`{"iface":"ppp1","user":"u9","param":"vaslid-l2tp","start":5,"pid":"77"}`), 0o644)
	os.MkdirAll(filepath.Join(sys, "ppp1"), 0o755)
	// a stale session file: PID 77 now belongs to another process
	p.Proc = filepath.Join(dir, "proc")
	os.MkdirAll(filepath.Join(p.Proc, "77"), 0o755)
	os.WriteFile(filepath.Join(p.Proc, "77", "comm"), []byte("sshd\n"), 0o644)
	p.Kick(context.Background(), 9, "l2tp", "")
	if r.Called("kill -TERM 77") {
		t.Fatal("killed a process that is not pppd")
	}
	os.WriteFile(filepath.Join(p.Proc, "77", "comm"), []byte("pppd\n"), 0o644)
	p.Kick(context.Background(), 9, "l2tp", "")
	if !r.Called("kill -TERM 77") {
		t.Fatal("kick did not kill pppd")
	}
}

func TestJournalExactlyOnceAndMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "j.json")
	j, _ := OpenJournal(path)
	j.Record([]contract.UsageEntry{{UserID: 1, Protocol: "vless", Up: 1, Down: 2}}, nil, time.Now())
	j.Record([]contract.UsageEntry{{UserID: 1, Protocol: "vless", Up: 3, Down: 4}}, map[string][2]int64{"wg:x": {5, 6}}, time.Now())
	epoch, b, _ := j.Pending(0, "")
	if len(b) != 2 || b[0].Seq != 1 || b[1].Seq != 2 {
		t.Fatalf("%+v", b)
	}
	// restart: reload from disk keeps unacked batches and baselines
	j2, _ := OpenJournal(path)
	if j2.Epoch != epoch || j2.Baseline()["wg:x"] != [2]int64{5, 6} {
		t.Fatal("journal not durable")
	}
	_, b, _ = j2.Pending(1, epoch)
	if len(b) != 1 || b[0].Seq != 2 {
		t.Fatalf("ack not applied: %+v", b)
	}
	_, b, _ = j2.Pending(2, epoch)
	if len(b) != 0 {
		t.Fatal("acked batches must be dropped")
	}
	// offline: never-sent batches are merged once the journal is full
	for i := 0; i < MaxPendingBatches+50; i++ {
		j2.Record([]contract.UsageEntry{{UserID: 2, Protocol: "wireguard", Up: 1}}, nil, time.Now())
	}
	_, b, _ = j2.Pending(2, epoch)
	var total int64
	for _, x := range b {
		for _, e := range x.Entries {
			total += e.Up
		}
	}
	if len(b) != MaxPendingBatches || total != int64(MaxPendingBatches+50) {
		t.Fatalf("merge lost usage: batches=%d total=%d", len(b), total)
	}
	// an ack from another epoch must not drop anything
	j2.Record([]contract.UsageEntry{{UserID: 3, Protocol: "vless", Up: 1}}, nil, time.Now())
	_, b, _ = j2.Pending(1<<40, "other-epoch")
	if len(b) == 0 {
		t.Fatal("foreign-epoch ack truncated the journal")
	}
	// corrupt journal -> new epoch
	os.WriteFile(path, []byte("{corrupt"), 0o600)
	j3, _ := OpenJournal(path)
	if j3.Epoch == epoch || j3.NextSeq != 1 {
		t.Fatal("corrupt journal must start a new epoch")
	}
}

func TestKickXrayAddsBlockRule(t *testing.T) {
	a, _ := testAgent(t)
	a.Apply(context.Background(), sampleState())
	if err := a.Kick(context.Background(), contract.KickRequest{UserID: 7, Protocol: "vless", DeviceKey: "ip:9.9.9.9"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(a.Cfg.EtcDir, "xray", "config.json"))
	if !strings.Contains(string(b), `"9.9.9.9"`) {
		t.Fatal("block rule missing")
	}
	a.Kick(context.Background(), contract.KickRequest{UserID: 7, Protocol: "wireguard", DeviceKey: "wg:x"})
	wg, _ := os.ReadFile(filepath.Join(a.Cfg.SysRoot, "etc/wireguard/vsl2.conf"))
	if strings.Contains(string(wg), "PUBKEY7") {
		t.Fatal("kicked wireguard peer still configured")
	}
}

func calledSuffix(f *FakeRunner, suffix string) bool {
	for _, c := range f.Calls {
		if strings.HasSuffix(c, suffix) {
			return true
		}
	}
	return false
}

// Regression (known gap 4): user changes and device kicks must not restart
// xray (a restart drops every user of the node); structural changes still do.
func TestXrayLiveUpdatesWithoutRestart(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	if !r.Called("systemctl restart vaslid-xray") {
		t.Fatal("first apply must start xray")
	}
	restarts := func() int {
		n := 0
		for _, c := range r.Calls {
			if c == "systemctl restart vaslid-xray" {
				n++
			}
		}
		return n
	}
	base := restarts()
	// 1) a second user is added, then user 7 is cut off (quota)
	st2 := sampleState()
	st2.Revision = 4
	st2.Xray.Inbounds[0].Users = append(st2.Xray.Inbounds[0].Users, contract.XrayUser{UserID: 8, UUID: "uuid-8", Flow: "xtls-rprx-vision"})
	a.Apply(ctx, st2)
	st3 := sampleState()
	st3.Revision = 5
	st3.Xray.Inbounds[0].Users = []contract.XrayUser{{UserID: 8, UUID: "uuid-8", Flow: "xtls-rprx-vision"}}
	st3.Xray.Inbounds[1].Users = nil
	a.Apply(ctx, st3)
	if restarts() != base {
		t.Fatalf("user changes restarted xray: %v", r.Calls)
	}
	if !calledContains(r, "api adu --server=127.0.0.1:10085") || !calledContains(r, "api rmu --server=127.0.0.1:10085 -tag=vr u7.vless") || !calledContains(r, "-tag=ss u7.shadowsocks") {
		t.Fatalf("expected live adu/rmu: %v", r.Calls)
	}
	// 2) device kick: live routing replacement + socket kill, no restart
	if err := a.Kick(ctx, contract.KickRequest{UserID: 8, Protocol: "vless", DeviceKey: "ip:9.9.9.9"}); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	if restarts() != base || !calledContains(r, "api adrules --server=127.0.0.1:10085") || !calledContains(r, "ss -K -t dst 9.9.9.9 ( sport = :443 or sport = :8388 )") {
		t.Fatalf("kick must be live: %v", r.Calls)
	}
	b, _ := os.ReadFile(filepath.Join(a.Cfg.EtcDir, "xray", "config.json"))
	if !strings.Contains(string(b), XrayKickTag(8, "9.9.9.9")) {
		t.Fatal("kick rule must also be persisted in the config")
	}
	// 3) a new inbound port is structural: restart
	st4 := sampleState()
	st4.Revision = 6
	st4.Xray.Inbounds[1].Port = 8389
	a.Apply(ctx, st4)
	if restarts() != base+1 {
		t.Fatalf("structural change must restart once, got %d", restarts()-base)
	}
	// 3b) regression (real node): adu exits 0 but reports "Added 0 user(s)"
	// when the inbound is incomplete; that must fall back to a restart.
	r.Outputs["/bin/xray api adu"] = []byte("processing inbound: vr\nfailed to build config\nAdded 0 user(s) in total.\n")
	st4b := sampleState()
	st4b.Revision = 61
	st4b.Xray.Inbounds[1].Port = 8389
	st4b.Xray.Inbounds[0].Users = append(st4b.Xray.Inbounds[0].Users, contract.XrayUser{UserID: 9, UUID: "uuid-9"})
	a.Apply(ctx, st4b)
	if restarts() != base+2 {
		t.Fatalf("adu reporting 0 users must fall back to restart, got %d", restarts()-base)
	}
	delete(r.Outputs, "/bin/xray api adu")
	// the adu document carries the complete inbound (port, stream settings)
	// 4) a failing API call falls back to a restart
	r.Fail = map[string]error{"/bin/xray api": errors.New("api down")}
	st5 := sampleState()
	st5.Revision = 7
	st5.Xray.Inbounds[1].Port = 8389
	st5.Xray.Inbounds[1].Users = nil
	a.Apply(ctx, st5)
	if restarts() != base+3 {
		t.Fatalf("API failure must fall back to restart, got %d", restarts()-base)
	}
}

func calledContains(f *FakeRunner, sub string) bool {
	for _, c := range f.Calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

// Regression (real node): a running xray whose users differ from the
// desired state (silently failed live update) is detected and restarted.
func TestXrayDriftHeals(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	r.Outputs["/bin/xray api inboundusercount --server=127.0.0.1:10085 -tag=vr"] = []byte(`{"count": 1}`)
	r.Outputs["/bin/xray api inboundusercount --server=127.0.0.1:10085 -tag=ss"] = []byte("{\n}\n")                 // xray omits zero
	if d := a.XrayDrift(ctx, a.state.Xray); len(d) != 1 || !strings.Contains(d[0], "ss: running 0 users, want 2") { // 1 user + the reserved SS-2022 user
		t.Fatalf("drift: %v", d)
	}
	n := len(r.Calls)
	a.healXray(ctx)
	healed := false
	for _, c := range r.Calls[n:] {
		if c == "systemctl restart vaslid-xray" {
			healed = true
		}
	}
	if !healed {
		t.Fatal("drift must restart xray")
	}
}

// Regression (real node): xray reports IPv6 sources in brackets; kicks must
// use the bare address (ss -K and routing rules reject the brackets), and
// the session carries the protocol from the email.
func TestXrayOnlineIPv6AndProtocol(t *testing.T) {
	r := &FakeRunner{Outputs: map[string][]byte{
		"/x api statsgetallonlineusers":                                     []byte(`{"users":["user>>>u2.vmess>>>online","user>>>u2.vless>>>online"]}`),
		"/x api statsonlineiplist --server=127.0.0.1:10085 -email u2.vmess": []byte(`{"ips":{"[2a01:4f9:c010:11a5::1]":1795000000,"65.109.212.75":1795000000}}`),
		"/x api statsonlineiplist --server=127.0.0.1:10085 -email u2.vless": []byte(`{"ips":{"65.109.212.75":1795000000}}`),
	}}
	got := (&XrayRuntime{Bin: "/x", Runner: r}).OnlineIPs(context.Background())
	if len(got[2]) != 2 || got[2][0].IP != "65.109.212.75" || got[2][1].IP != "2a01:4f9:c010:11a5::1" || got[2][1].Proto != "vmess" {
		t.Fatalf("%+v", got)
	}
	a, fr := testAgent(t)
	a.Apply(context.Background(), sampleState())
	a.Kick(context.Background(), contract.KickRequest{UserID: 7, Protocol: "vmess", DeviceKey: "ip:[2a01:4f9::1]"})
	if !calledContains(fr, "ss -K -t dst [2a01:4f9::1] (") {
		t.Fatalf("ipv6 kick: %v", fr.Calls)
	}
}

// Regression (real node): a PPP session that starts after the last Apply
// must be shaped on the next collection cycle (PPTP ran at 42 Mbit/s with a
// 5 Mbit/s limit).
// v1.2.0: PPTP removed. An agent update stops and deletes the pptpd an
// older agent configured; an admin's own pptpd is left alone.
func TestPPTPRemovedOnUpdate(t *testing.T) {
	a, r := testAgent(t)
	os.MkdirAll(filepath.Join(a.Cfg.SysRoot, "etc/ppp"), 0o755)
	os.WriteFile(a.Cfg.sys("/etc/pptpd.conf"), []byte("# Managed by vaslid-agent. Do not edit.\noption /etc/ppp/pptpd-options\n"), 0o644)
	os.WriteFile(a.Cfg.sys("/etc/ppp/pptpd-options"), []byte("name vaslid-pptp\n"), 0o644)
	a.Cfg.DryRun = false
	a.Apply(context.Background(), sampleState())
	if _, err := os.Stat(a.Cfg.sys("/etc/pptpd.conf")); err == nil {
		t.Fatal("vaslid pptpd.conf kept")
	}
	if !r.Called("systemctl disable --now pptpd") {
		t.Fatalf("pptpd not stopped: %v", r.Calls)
	}
	b, _ := testAgent(t)
	os.MkdirAll(filepath.Join(b.Cfg.SysRoot, "etc"), 0o755)
	os.WriteFile(b.Cfg.sys("/etc/pptpd.conf"), []byte("localip 192.168.0.1\n"), 0o644)
	b.Apply(context.Background(), sampleState())
	if _, err := os.Stat(b.Cfg.sys("/etc/pptpd.conf")); err != nil {
		t.Fatal("an admin's own pptpd.conf was removed")
	}
	// the PPP hook refuses a pptp session (no daemon of Vaslid serves it)
	if b.pppAdmit("u7", "vaslid-pptp") {
		t.Fatal("pptp session admitted")
	}
}

func TestReshapeShapesLateSessions(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	live := a.Cfg.sys(PPPLiveDir)
	os.MkdirAll(live, 0o755)
	os.WriteFile(filepath.Join(live, "ppp3.json"), []byte(`{"iface":"ppp3","user":"u7","param":"vaslid-l2tp","start":5,"pid":"77"}`), 0o644)
	os.MkdirAll(filepath.Join(a.ppp.SysNet, "ppp3"), 0o755)
	n := len(r.Calls)
	a.reshape(ctx)
	found := false
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "tc -force -batch") {
			found = true
		}
	}
	// the session's download joins user 7's class on the IFB device (Z-06),
	// its upload the user's iptables bucket
	if !found || !strings.Contains(a.net.lastTC, "filter add dev ppp3 parent 1: prio 1 protocol all matchall action skbedit priority 2:") ||
		!regexp.MustCompile(`class add dev \S+ parent 2: classid 2:\w+ htb rate 10mbit`).MatchString(a.net.lastTC) {
		t.Fatalf("late PPP session not shaped:\n%s", a.net.lastTC)
	}
	// unchanged sessions: no new tc batch
	n = len(r.Calls)
	a.reshape(ctx)
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "tc -force -batch") {
			t.Fatal("reshape must be idempotent")
		}
	}
}

// Hysteria2 auth through the agent: credentials are checked against the
// desired state, client addresses are learnt (sessions with real IPs,
// per-user shaping), and kicked devices are refused.
func TestHysteriaAuthHook(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	if r := a.hyAuthenticate(3, hyAuthReq{Addr: "198.51.100.7:40000", Auth: "u7:pw"}); !r.OK || r.ID != "u7" {
		t.Fatalf("valid login refused: %+v", r)
	}
	for _, bad := range []hyAuthReq{{Addr: "1.1.1.1:1", Auth: "u7:nope"}, {Addr: "1.1.1.1:1", Auth: "u8:pw"}, {Addr: "1.1.1.1:1", Auth: "garbage"}} {
		if a.hyAuthenticate(3, bad).OK {
			t.Fatalf("accepted %+v", bad)
		}
	}
	// Regression (V2Box): links carry the secret alone; clients send it as is.
	if r := a.hyAuthenticate(3, hyAuthReq{Addr: "198.51.100.7:40000", Auth: "pw"}); !r.OK || r.ID != "u7" {
		t.Fatalf("secret-only login refused: %+v", r)
	}
	if a.hyAuthenticate(3, hyAuthReq{Addr: "1.1.1.1:1", Auth: ""}).OK || a.hyAuthenticate(3, hyAuthReq{Addr: "1.1.1.1:1", Auth: "x7:pw"}).OK {
		t.Fatal("empty / malformed auth accepted")
	}
	if a.hyAuthenticate(99, hyAuthReq{Addr: "1.1.1.1:1", Auth: "u7:pw"}).OK {
		t.Fatal("unknown core accepted")
	}
	a.hyAuthenticate(3, hyAuthReq{Addr: "[2001:db8::5]:41000", Auth: "u7:pw"})
	ss := a.hySessions(map[int64]int{7: 2})
	if len(ss) != 2 || ss[0].DeviceKey != "hy2ip:198.51.100.7" || ss[1].RemoteIP != "2001:db8::5" {
		t.Fatalf("sessions: %+v", ss)
	}
	// per-user shaping of the learnt flows (user 7 has a 10 Mbit/s limit)
	hs := a.hyShape(map[int64]int{7: 10})
	tc := RenderTC(NetPlan{MainIface: "eth0", HyShape: hs})
	for _, want := range []string{
		"htb rate 10mbit",
		"protocol ip u32 match ip dst 198.51.100.7/32 match ip dport 40000 0xffff flowid 1:10",
		"protocol ipv6 u32 match ip6 dst 2001:db8::5/128 match ip6 dport 41000 0xffff flowid 1:10",
		"match ip src 198.51.100.7/32 match ip sport 40000 0xffff police rate 10mbit",
	} {
		if !strings.Contains(tc, want) {
			t.Errorf("tc missing %q:\n%s", want, tc)
		}
	}
	// device kick refuses that address, the other device can still log in
	a.Kick(ctx, contract.KickRequest{UserID: 7, Protocol: contract.ProtoHysteria2, DeviceKey: "hy2ip:2001:db8::5"})
	if a.hyAuthenticate(3, hyAuthReq{Addr: "[2001:db8::5]:41001", Auth: "u7:pw"}).OK {
		t.Fatal("kicked device re-authenticated")
	}
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "198.51.100.7:40001", Auth: "u7:pw"}).OK {
		t.Fatal("other device refused")
	}
	// user offline: addresses forgotten
	if len(a.hySessions(map[int64]int{})) != 0 || len(a.hyShape(map[int64]int{7: 10})) != 0 {
		t.Fatal("offline user still tracked")
	}
}

// Pinned (self-signed) hysteria certificates must not be refused by
// hysteria's sniGuard; ACME certificates keep the default guard.
func TestRenderHysteriaSNIGuard(t *testing.T) {
	spec := contract.Hysteria2Spec{CoreID: 3, Port: 8443, TLS: contract.TLSSource{Mode: "inline", Domain: "www.bing.com"}}
	if y := RenderHysteria(spec, "/c", "/k", "s"); !strings.Contains(y, "  sniGuard: disable\n") || !strings.Contains(y, "auth:\n  type: http") {
		t.Fatalf("inline:\n%s", y)
	}
	spec.TLS = contract.TLSSource{Mode: "acme", Domain: "n.example.com"}
	if y := RenderHysteria(spec, "/c", "/k", "s"); strings.Contains(y, "sniGuard") {
		t.Fatalf("acme:\n%s", y)
	}
}

// The agent API port is admitted only from the panel (found reachable from
// the internet on real nodes); unknown panel addresses keep it open.
func TestAgentPortGuard(t *testing.T) {
	p := NetPlan{AgentPort: 62050}
	if strings.Contains(RenderIPTables(p), "62050") || strings.Contains(RenderIP6Tables(p), "62050") {
		t.Fatal("guard without known panel addresses must not drop the port")
	}
	p.AgentAllow = []string{"65.109.212.75", "2a01:4f9:c010::1"}
	v4, v6 := RenderIPTables(p), RenderIP6Tables(p)
	for _, want := range []string{"-A VASLID-IN -p tcp --dport 62050 -s 65.109.212.75/32 -j ACCEPT", "-A VASLID-IN -p tcp --dport 62050 -j DROP", "-s 127.0.0.0/8 -j ACCEPT"} {
		if !strings.Contains(v4, want) {
			t.Errorf("v4 missing %q:\n%s", want, v4)
		}
	}
	if strings.Contains(v4, "2a01") || !strings.Contains(v6, "-s 2a01:4f9:c010::1/128 -j ACCEPT") || !strings.Contains(v6, "--dport 62050 -j DROP") {
		t.Fatalf("v6:\n%s", v6)
	}
	// sources: resolved panel host + learnt, persisted panel addresses
	a, _ := testAgent(t)
	a.Cfg.PanelURL = "https://p.example.com"
	a.Resolve = func(context.Context, string) ([]string, error) { return []string{"203.0.113.10"}, nil }
	a.learnPanelIP("198.51.100.4")
	a.learnPanelIP("127.0.0.1") // loopback is always allowed, never learnt
	if got := a.panelSources(context.Background()); strings.Join(got, ",") != "198.51.100.4,203.0.113.10" {
		t.Fatalf("sources %v", got)
	}
	b, _ := New(a.Cfg, a.Runner, a.Log)
	b.Resolve = func(context.Context, string) ([]string, error) { return nil, errors.New("dns down") }
	if got := b.panelSources(context.Background()); strings.Join(got, ",") != "198.51.100.4" {
		t.Fatalf("learnt address not persisted: %v", got)
	}
	// v1.3.0: an address not seen for panelIPTTL is dropped (previous panel
	// server after a move), but the newest one always stays (no lockout)
	b.mu.Lock()
	b.panelSeen = map[string]time.Time{"192.0.2.1": time.Now().Add(-panelIPTTL - time.Hour), "192.0.2.2": time.Now().Add(-panelIPTTL - 2*time.Hour), "198.51.100.4": time.Now().Add(-time.Minute)}
	b.mu.Unlock()
	if got := b.panelSources(context.Background()); strings.Join(got, ",") != "198.51.100.4" {
		t.Fatalf("stale panel addresses still admitted: %v", got)
	}
	b.mu.Lock()
	b.panelSeen = map[string]time.Time{"192.0.2.1": time.Now().Add(-30 * 24 * time.Hour), "192.0.2.2": time.Now().Add(-40 * 24 * time.Hour)}
	b.mu.Unlock()
	if got := b.panelSources(context.Background()); strings.Join(got, ",") != "192.0.2.1" {
		t.Fatalf("the newest learnt address must stay after a long outage: %v", got)
	}
}

func TestQuietProbes(t *testing.T) {
	var b strings.Builder
	q := quietProbes{&b}
	q.Write([]byte("2026/11/23 02:21:16 http: TLS handshake error from 65.109.212.75:50696: EOF\n"))
	q.Write([]byte("2026/11/23 02:21:16 http: TLS handshake error from 1.2.3.4:5: remote error: tls: bad certificate\n"))
	if strings.Contains(b.String(), ": EOF") || !strings.Contains(b.String(), "bad certificate") {
		t.Fatalf("%q", b.String())
	}
}

// Regression (real node): an SS-2022 inbound without users became a
// single-user inbound keyed by the server key (which every user's link
// contains): cut-off users could still connect, and live adds failed.
func TestSS2022KeepsReservedUser(t *testing.T) {
	a, _ := testAgent(t)
	st := sampleState()
	st.Xray.Inbounds[1].Users = nil // every SS user cut off
	spec := a.withSSPlaceholder(st.Xray)
	ss := spec.Inbounds[1]
	if ss.SSPlaceholder == "" || ss.SSPlaceholder == ss.SSServerKey || spec.Inbounds[0].SSPlaceholder != "" {
		t.Fatalf("placeholder: %+v", ss)
	}
	if again := a.withSSPlaceholder(st.Xray); again.Inbounds[1].SSPlaceholder != ss.SSPlaceholder {
		t.Fatal("placeholder must be stable (config would change on every apply)")
	}
	if st.Xray.Inbounds[1].SSPlaceholder != "" {
		t.Fatal("desired state must not be modified")
	}
	if fi, err := os.Stat(filepath.Join(a.Cfg.DataDir, "ss-reserved.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	b, err := RenderXray(&spec, nil, func(contract.XrayInbound) (string, string) { return "", "" })
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Settings struct {
				Clients []map[string]any `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	json.Unmarshal(b, &cfg)
	for _, ib := range cfg.Inbounds {
		if ib.Tag == "ss" && (len(ib.Settings.Clients) != 1 || ib.Settings.Clients[0]["email"] != SSPlaceholderEmail) {
			t.Fatalf("SS-2022 inbound without users must keep the reserved user: %+v", ib.Settings.Clients)
		}
	}
}

// Regression (known gap since session 3): adding or removing a user's speed
// limit restarted xray and dropped every user's connections. The shaped
// outbound is now added/removed live (ado / adrules / rmo).
func TestSpeedLimitChangeWithoutXrayRestart(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	noLimit := func(rev int64) *contract.NodeState {
		s := sampleState()
		s.Revision, s.SpeedLimits = rev, nil
		return s
	}
	if err := a.Apply(ctx, noLimit(3)); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	restarts := func() int {
		n := 0
		for _, c := range r.Calls {
			if c == "systemctl restart vaslid-xray" {
				n++
			}
		}
		return n
	}
	base := restarts()
	st := noLimit(4)
	st.SpeedLimits = map[int64]int{7: 5}
	n := len(r.Calls)
	a.Apply(ctx, st)
	calls := strings.Join(r.Calls[n:], "\n")
	if restarts() != base {
		t.Fatalf("adding a speed limit restarted xray:\n%s", calls)
	}
	if !strings.Contains(calls, " api ado ") || !strings.Contains(calls, " api adrules ") {
		t.Fatalf("shaped outbound not added live:\n%s", calls)
	}
	if strings.Index(calls, " api ado ") > strings.Index(calls, " api adrules ") {
		t.Fatal("rules must be replaced after the new outbound exists")
	}
	n = len(r.Calls)
	a.Apply(ctx, noLimit(5))
	calls = strings.Join(r.Calls[n:], "\n")
	if restarts() != base || !strings.Contains(calls, "rmo --server=127.0.0.1:10085 shaped-u7") {
		t.Fatalf("removing the limit must be live:\n%s", calls)
	}
	if strings.Index(calls, " api adrules ") > strings.Index(calls, " api rmo ") {
		t.Fatal("outbound removed before the rules stopped using it")
	}
}

// Regression (real node): a new L2TP/PPTP session was shaped only at the
// next collection. The ip-up hook calls the agent, which reshapes at once.
func TestPPPUpReshapesImmediately(t *testing.T) {
	if !strings.Contains(pppIPUp, "http://127.0.0.1:10086/ppp/up") {
		t.Fatal("ip-up hook does not notify the agent")
	}
	a, _ := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	a.Apply(ctx, st)
	ask := func(user string) string {
		rec := httptest.NewRecorder()
		a.hyAuthHandler().ServeHTTP(rec, hookReq(a, "/ppp/up?iface=ppp3&proto=vaslid-l2tp&ip=10.71.0.10&user="+user))
		return rec.Body.String()
	}
	if got := ask("u7"); got != "ok" {
		t.Fatalf("known user refused: %q", got)
	}
	select {
	case <-a.reshapeCh: // the session is shaped at once by the loop
	default:
		t.Fatal("no reshape requested after ppp up")
	}
}

// Fail-closed PPP admission (L2TP/PPTP): pppd authenticates against
// chap-secrets, which cannot be rewritten when the node's disk is full, so
// the ip-up hook asks the agent and ends the session unless the answer is
// "ok" — held, kicked and unknown users are refused, and so is everyone when
// the agent does not answer.
func TestPPPAdmissionFailClosed(t *testing.T) {
	for _, hook := range []string{pppIPPreUp, pppIPUp} {
		for _, want := range []string{`[ "$ans" != "ok" ]`, `kill "$pid"`, "user=$user"} {
			if !strings.Contains(hook, want) {
				t.Fatalf("PPP hook is not fail-closed (missing %q):\n%s", want, hook)
			}
		}
	}
	if !strings.Contains(pppIPPreUp, "stage=pre") {
		t.Fatal("ip-pre-up must ask before the interface is up")
	}
	for _, want := range []string{"pfifo limit 0", "matchall action drop"} {
		if !strings.Contains(pppIPPreUp, want) {
			t.Fatalf("a refused PPP interface must drop traffic before it comes up (missing %q)", want)
		}
	}
	a, _ := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	// both hooks are installed: the decision before the interface comes up,
	// the second check (and the session record) at ip-up
	for _, f := range []string{"/etc/ppp/ip-pre-up.d/vaslid", "/etc/ppp/ip-up.d/vaslid"} {
		if b, err := os.ReadFile(a.Cfg.sys(f)); err != nil || !strings.Contains(string(b), "127.0.0.1:10086/ppp/up") {
			t.Fatalf("%s not installed: %v", f, err)
		}
	}
	if !a.pppAdmit("u7", "vaslid-l2tp") {
		t.Fatal("allowed user refused")
	}
	for _, bad := range []string{"u99", "x", "", "u7;rm"} {
		if a.pppAdmit(bad, "vaslid-l2tp") {
			t.Fatalf("unknown peer %q admitted", bad)
		}
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 10}})
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "l2tp", Down: 20}}, nil, time.Now())
	a.evalHolds(ctx)
	if a.pppAdmit("u7", "vaslid-l2tp") {
		t.Fatal("held user admitted")
	}
	b, _ := testAgent(t) // no state yet (fresh start): refuse
	if b.pppAdmit("u7", "vaslid-l2tp") {
		t.Fatal("admitted without a state")
	}
}

// Regression (rc.1 on real nodes): parallel state pushes queued behind a long
// apply; the panel stopped waiting and the queued apply ran with a cancelled
// request context — every command failed ("kernel module l2tp_ppp is
// missing", "systemctl restart pptpd: context canceled") after the config
// files were already written, so the next apply saw nothing to restart.
func TestApplyOutlivesTheRequest(t *testing.T) {
	a, r := testAgent(t)
	a.Cfg.NodeID = 0
	st := sampleState()
	body, _ := json.Marshal(st)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the panel already gave up
	req := httptest.NewRequest(http.MethodPut, "/v1/state", bytes.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "context canceled") || strings.Contains(rec.Body.String(), "l2tp_ppp is missing") {
		t.Fatalf("apply aborted by the request context: %s", rec.Body.String())
	}
	restarted := false
	for _, c := range r.Calls {
		if strings.HasPrefix(c, "systemctl restart xl2tpd") {
			restarted = true
		}
	}
	if !restarted {
		t.Fatalf("xl2tpd not (re)started: %v", r.Calls)
	}
}

// Regression (rc.1, node n2): an interrupted apply wrote xl2tpd.conf but never
// restarted xl2tpd; later applies saw an unchanged file and a running service
// and left the install-time config in place (every L2TP user refused). A
// config file newer than the running instance now forces the restart.
func TestStaleServiceConfigIsRestarted(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	show := "systemctl show -p ActiveEnterTimestamp --timestamp=unix --value xl2tpd"
	restarts := func(ts int64) bool {
		r.Outputs[show] = []byte("@" + strconv.FormatInt(ts, 10) + "\n")
		n := len(r.Calls)
		a.Apply(ctx, st)
		for _, c := range r.Calls[n:] {
			if c == "systemctl restart xl2tpd" {
				return true
			}
		}
		return false
	}
	if !restarts(time.Now().Add(-time.Hour).Unix()) {
		t.Fatal("xl2tpd started before its config was written was not restarted")
	}
	if restarts(time.Now().Add(time.Hour).Unix()) {
		t.Fatal("xl2tpd restarted although it already runs the current config")
	}
}

// Regression (rc.3, real nodes): a stopped WireGuard client still counted as
// an online device for up to 3 minutes (handshake window), so a user with a
// device limit of 1 who switched to IKEv2 was rejected. With traffic history
// a peer is online only while it sent something within 40 s (keepalive 25 s).
func TestWGSessionEndsWhenTrafficStops(t *testing.T) {
	t0 := time.Now()
	hs := t0.Unix() - 5 // recent handshake throughout
	mk := func(rx int64) []byte {
		return []byte("p\tq\t51820\toff\nPEERKEY7xxxxxxxxxx\t(none)\t1.2.3.4:5\t10.66.0.8/32\t" + itoa(hs) + "\t" + itoa(rx) + "\t100\t25\n")
	}
	r := &FakeRunner{Outputs: map[string][]byte{"wg show": mk(1000)}}
	w := &WGCollector{Runner: r, Base: map[string][2]int64{}}
	spec := contract.WireGuardSpec{CoreID: 2, Peers: []contract.WGPeer{{UserID: 7, PublicKey: "PEERKEY7xxxxxxxxxx"}}}
	ctx := context.Background()
	if _, s, _ := w.Collect(ctx, spec, t0); len(s) != 1 {
		t.Fatal("no traffic history yet: the handshake decides (online)")
	}
	r.Outputs["wg show"] = mk(1032) // keepalive
	if _, s, _ := w.Collect(ctx, spec, t0.Add(20*time.Second)); len(s) != 1 {
		t.Fatal("keepalive traffic: online")
	}
	// the client stopped: no new bytes, handshake still recent
	if _, s, _ := w.Collect(ctx, spec, t0.Add(55*time.Second)); len(s) != 1 {
		t.Fatal("35 s since the last packet: still online")
	}
	if _, s, _ := w.Collect(ctx, spec, t0.Add(65*time.Second)); len(s) != 0 {
		t.Fatal("45 s without a packet: the device must be free again")
	}
	r.Outputs["wg show"] = mk(1100) // back
	if _, s, _ := w.Collect(ctx, spec, t0.Add(70*time.Second)); len(s) != 1 {
		t.Fatal("traffic again: online")
	}
}

// Regression (real node, 5000 users): the agent loop's reshape waited for a
// long apply and usage collection / lease enforcement stopped meanwhile.
func TestReshapeNeverWaitsForAnApply(t *testing.T) {
	a, _ := testAgent(t)
	a.Apply(context.Background(), sampleState())
	a.applyMu.Lock() // an apply is running
	done := make(chan struct{})
	go func() { a.reshape(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		a.applyMu.Unlock()
		t.Fatal("reshape blocked on a running apply")
	}
	a.applyMu.Unlock()
	if !a.reshapePending.Load() {
		t.Fatal("skipped reshape not marked for retry")
	}
	a.reshape(context.Background())
	if a.reshapePending.Load() {
		t.Fatal("retry did not clear the mark")
	}
}

// WireGuard peers are changed with one `wg set` for the difference while the
// interface is unchanged; the whole file (strip + syncconf) only when the
// interface changed, nothing is known yet, or `wg set` fails.
func TestWireGuardPeersSyncedIncrementally(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if len(st.WireGuard) == 0 {
		t.Skip("no WireGuard in the sample state")
	}
	iface := WGIface(st.WireGuard[0].CoreID)
	a.Apply(ctx, st)
	full := func(from int) (strip, set int) {
		for _, c := range r.Calls[from:] {
			if strings.HasPrefix(c, "wg-quick strip") {
				strip++
			}
			if strings.HasPrefix(c, "wg set "+iface) {
				set++
			}
		}
		return
	}
	// first live change after start: nothing known yet -> full path
	a.wgLive = map[string]*wgLiveState{}
	st2 := sampleState()
	st2.Revision = st.Revision + 1
	st2.WireGuard[0].Peers = append(st2.WireGuard[0].Peers, contract.WGPeer{UserID: 8, PublicKey: "PK8=", AllowedIP: "10.66.0.9/32"})
	n := len(r.Calls)
	a.Apply(ctx, st2)
	if s, _ := full(n); s != 1 {
		t.Fatalf("first change must use the full path: %v", r.Calls[n:])
	}
	// one peer removed, one added: one wg set with exactly that difference
	st3 := sampleState()
	st3.Revision = st2.Revision + 1
	st3.WireGuard[0].Peers = append(st3.WireGuard[0].Peers, contract.WGPeer{UserID: 9, PublicKey: "PK9=", AllowedIP: "10.66.0.10/32"})
	n = len(r.Calls)
	a.Apply(ctx, st3)
	if s, set := full(n); s != 0 || set != 1 {
		t.Fatalf("peer change must be one wg set (strip %d, set %d): %v", s, set, r.Calls[n:])
	}
	want := "wg set " + iface + " peer PK8= remove peer PK9= allowed-ips 10.66.0.10/32"
	if !r.Called(want) {
		t.Fatalf("missing %q in %v", want, r.Calls[n:])
	}
	// interface changed (port): full path
	st4 := sampleState()
	st4.Revision = st3.Revision + 1
	st4.WireGuard[0].Port++
	n = len(r.Calls)
	a.Apply(ctx, st4)
	if s, _ := full(n); s != 1 {
		t.Fatalf("interface change must use the full path: %v", r.Calls[n:])
	}
	// wg set fails: falls back to the full path
	r.Fail = map[string]error{"wg set " + iface: errors.New("boom")}
	st5 := sampleState()
	st5.Revision = st4.Revision + 1
	st5.WireGuard[0].Port = st4.WireGuard[0].Port
	st5.WireGuard[0].Peers = nil
	n = len(r.Calls)
	a.Apply(ctx, st5)
	if s, _ := full(n); s != 1 {
		t.Fatalf("a failed wg set must fall back to the full path: %v", r.Calls[n:])
	}
}

// Proxied users may not reach the node itself (xray API, agent hooks), the
// cloud metadata service or private ranges: every xray user outbound carries
// the proxy mark and the kernel rejects those destinations for it; hysteria
// refuses them in its ACL; VPN clients cannot reach link-local.
func TestProxyCannotReachTheNodeItself(t *testing.T) {
	cfg, err := RenderXray(sampleState().Xray, map[int64]int{7: 10}, func(contract.XrayInbound) (string, string) { return "c", "k" })
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Stream   struct {
				Sockopt struct {
					Mark uint32 `json:"mark"`
				} `json:"sockopt"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Outbounds {
		if o.Protocol == "freedom" && o.Stream.Sockopt.Mark&0xf0000000 != 0x10000000 {
			t.Fatalf("freedom outbound %s without the proxy mark (%#x)", o.Tag, o.Stream.Sockopt.Mark)
		}
	}
	v4, v6 := RenderIPTables(NetPlan{}), RenderIP6Tables(NetPlan{})
	for _, want := range []string{"-A VASLID-OUT -m mark --mark 0x10000000/0xf0000000 -d 127.0.0.0/8 -j REJECT", "-d 169.254.0.0/16 -j REJECT", "-A VASLID-FWD -d 169.254.0.0/16 -j DROP"} {
		if !strings.Contains(v4, want) {
			t.Fatalf("v4 missing %q:\n%s", want, v4)
		}
	}
	if !strings.Contains(v6, "-A VASLID-OUT6 -m mark --mark 0x10000000/0xf0000000 -d ::1/128 -j REJECT") {
		t.Fatalf("v6:\n%s", v6)
	}
	// v1.3.0: the node's own addresses (public, floating) too
	if !strings.Contains(v4, "-A VASLID-OUT -m mark --mark 0x10000000/0xf0000000 -m addrtype --dst-type LOCAL -j REJECT") ||
		!strings.Contains(v6, "-A VASLID-OUT6 -m mark --mark 0x10000000/0xf0000000 -m addrtype --dst-type LOCAL -j REJECT") {
		t.Fatalf("own addresses not refused:\n%s\n%s", v4, v6)
	}
	// v1.3.0 finding 106: tunnel clients (kernel WireGuard, IPsec, PPP)
	// reach the node through INPUT: only ICMP and DNS, nothing else
	tun := RenderIPTables(NetPlan{Pools: []string{"10.66.0.0/16", "10.73.0.0/16", "bad;pool"}, AgentPort: 62050, AgentAllow: []string{"203.0.113.9"}})
	for _, want := range []string{
		"-A VASLID-IN -s 10.66.0.0/16 -p icmp -j ACCEPT\n-A VASLID-IN -s 10.66.0.0/16 -p udp --dport 53 -j ACCEPT\n-A VASLID-IN -s 10.66.0.0/16 -p tcp --dport 53 -j ACCEPT\n-A VASLID-IN -s 10.66.0.0/16 -j REJECT\n",
		"-A VASLID-IN -s 10.73.0.0/16 -j REJECT\n",
	} {
		if !strings.Contains(tun, want) {
			t.Fatalf("tunnel clients not kept off the node %q:\n%s", want, tun)
		}
	}
	if strings.Contains(tun, "bad;pool") {
		t.Fatal("invalid pool rendered")
	}
	hySelf := RenderHysteria(contract.Hysteria2Spec{CoreID: 3, Port: 8443}, "c", "k", "s", "91.107.244.174", "2a01:4f8:c17::1", "bogus")
	for _, want := range []string{"reject(91.107.244.174/32)", "reject(2a01:4f8:c17::1/128)"} {
		if !strings.Contains(hySelf, want) {
			t.Fatalf("hysteria ACL missing own address %q:\n%s", want, hySelf)
		}
	}
	if strings.Contains(hySelf, "bogus") {
		t.Fatal("invalid address rendered into the hysteria ACL")
	}
	hy := RenderHysteria(contract.Hysteria2Spec{CoreID: 3, Port: 8443}, "c", "k", "s")
	for _, want := range []string{"acl:", "reject(localhost)", "reject(127.0.0.0/8)", "reject(169.254.0.0/16)", "reject(::1/128)"} {
		if !strings.Contains(hy, want) {
			t.Fatalf("hysteria ACL missing %q:\n%s", want, hy)
		}
	}
}

// An IP on a second interface (AWS second ENI) carries users too: their
// limits must apply there (real finding: 533 Mbit/s through ens6 with a
// 40 Mbit/s limit), and the download of both interfaces goes to the one IFB.
func TestRenderTCShapesEveryEgressInterface(t *testing.T) {
	p := NetPlan{MainIface: "ens5", IFB: "vslifb0", XrayShape: map[int64]int{2: 40}, VIPShape: map[string]int{"10.73.0.2": 10},
		NICs: []NICRoute{{Iface: "ens6", Index: 3, Locals: []string{"172.31.18.246"}}, {Iface: "bad;dev", Index: 4}}}
	tc := RenderTC(p)
	for _, dev := range []string{"ens5", "ens6"} {
		for _, want := range []string{
			"qdisc add dev " + dev + " root handle 1: htb",
			"class add dev " + dev + " parent 1: classid 1:10 htb rate 40mbit",
			"filter add dev " + dev + " parent 1: prio 2 protocol all handle 0x10000002 fw flowid 1:10",
			"filter add dev " + dev + " parent ffff: prio 2 protocol all handle 0x10000002 fw action mirred egress redirect dev vslifb0",
			"filter add dev " + dev + " parent 1: prio 3 protocol all handle 0x20000001 fw",
		} {
			if !strings.Contains(tc, want) {
				t.Errorf("missing on %s: %q", dev, want)
			}
		}
	}
	if strings.Count(tc, "qdisc add dev vslifb0 root") != 1 {
		t.Error("one IFB tree for every interface (one download limit per user)")
	}
	if strings.Contains(tc, "bad;dev") {
		t.Error("an invalid interface name must not reach the tc script")
	}
	if got := (NetPlan{MainIface: "eth0"}).shapeIfaces(); len(got) != 1 || got[0] != "eth0" {
		t.Errorf("single interface: %v", got)
	}
}

// A speed-limited Hysteria2 user is shaped by client address: a new address
// asks the loop for a reshape at once (real AWS node, rc.3: up to 5 s
// unshaped at 200+ Mbit/s before the next tick); a known address or a user
// without a limit does not.
func TestHysteriaNewClientReshapesAtOnce(t *testing.T) {
	a, _ := testAgent(t)
	a.Apply(context.Background(), sampleState())
	drain := func() bool {
		select {
		case <-a.reshapeCh:
			return true
		default:
			return false
		}
	}
	drain()
	a.mu.Lock()
	a.state.SpeedLimits = nil
	a.mu.Unlock()
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "198.51.100.7:40000", Auth: "u7:pw"}).OK || drain() {
		t.Fatal("unlimited user: no reshape expected")
	}
	a.mu.Lock()
	a.state.SpeedLimits = map[int64]int{7: 40}
	a.mu.Unlock()
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "198.51.100.7:40001", Auth: "u7:pw"}).OK || !drain() {
		t.Fatal("new address of a limited user: reshape not requested")
	}
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "198.51.100.7:40001", Auth: "u7:pw"}).OK || drain() {
		t.Fatal("known address: no second reshape expected")
	}
}

// Z-06: one user's download on a node — Xray, Hysteria2, IKEv2, WireGuard,
// PPP, every interface — shares one class on the IFB device, and the
// user's tunnel uploads share one hashlimit bucket. Found on a real AWS
// node: REALITY + Hysteria2 of one user ran at 27 + 27 Mbit/s with 40.
func TestOneSpeedClassPerUserOnTheNode(t *testing.T) {
	p := NetPlan{MainIface: "eth0", IFB: "vslifb0", NICs: []NICRoute{{Iface: "ens6", Index: 2, Locals: []string{"172.31.18.246"}}},
		XrayShape: map[int64]int{7: 40},
		HyShape:   map[int64]HyShaped{7: {Mbps: 40, Addrs: []string{"198.51.100.7:40000"}}},
		VIPShape:  map[string]int{"10.73.0.2": 40, "10.73.0.3": 40, "10.73.0.9": 5},
		VIPUser:   map[string]int64{"10.73.0.2": 7, "10.73.0.3": 7, "10.73.0.9": 9},
		WGShape:   map[string]map[string]int{"vsl1": {"10.66.0.2": 40}},
		WGUser:    map[string]int64{"10.66.0.2": 7},
		PPPShape:  map[string]int{"ppp3": 40},
		PPPUser:   map[string]int64{"ppp3": 7}}
	tc := RenderTC(p)
	ifbClasses := regexp.MustCompile(`(?m)^class add dev vslifb0 parent 2: classid 2:(\w+) htb rate (\d+)mbit`).FindAllStringSubmatch(tc, -1)
	// user 7 and user 9, nothing else (the default class is 100gbit)
	if len(ifbClasses) != 2 {
		t.Fatalf("IFB classes: %v\n%s", ifbClasses, tc)
	}
	c7 := ""
	for _, m := range ifbClasses {
		if m[2] == "40" {
			c7 = m[1]
		}
	}
	// every download path of user 7 ends in that class
	for _, want := range []string{
		"handle 0x10000007 fw flowid 2:" + c7, // xray (IFB filter)
		"match ip dst 198.51.100.7/32 match ip dport 40000 0xffff action skbedit priority 2:" + c7,
		"dev vsl1 parent 1: prio 1 protocol ip u32 match ip dst 10.66.0.2/32 action skbedit priority 2:" + c7,
		"dev ppp3 parent 1: prio 1 protocol all matchall action skbedit priority 2:" + c7,
	} {
		if !strings.Contains(tc, want) {
			t.Fatalf("missing %q:\n%s", want, tc)
		}
	}
	// both virtual IPs of user 7 (two devices) on both interfaces
	if n := strings.Count(tc, "fw action skbedit priority 2:"+c7+" pipe action mirred egress redirect dev vslifb0"); n != 4 {
		t.Fatalf("virtual IPs of user 7 redirected %d times, want 4 (2 IPs x 2 interfaces):\n%s", n, tc)
	}
	// no per-protocol class at the user's rate on the egress devices
	if regexp.MustCompile(`class add dev (eth0|ens6|vsl1|ppp3) parent 1: classid 1:\w+ htb rate 5mbit`).MatchString(tc) ||
		strings.Contains(tc, "root tbf") {
		t.Fatalf("a separate class remains:\n%s", tc)
	}
	ipt := RenderIPTables(p)
	bucket := "--hashlimit-name vu7r28 "
	for _, src := range []string{"-s 10.73.0.2/32 ", "-s 10.73.0.3/32 ", "-s 10.66.0.2/32 ", "-i ppp3 "} {
		if !strings.Contains(ipt, "-A VASLID-FWD "+src+"-m hashlimit "+bucket) {
			t.Fatalf("upload of %s not in user 7's bucket:\n%s", src, ipt)
		}
	}
	if strings.Contains(ipt, "--hashlimit-mode srcip") {
		t.Fatalf("per-address upload bucket left for owned addresses:\n%s", ipt)
	}
	// a new rate is a new table (a hashlimit table keeps its parameters)
	p.VIPShape["10.73.0.2"] = 20
	if !strings.Contains(RenderIPTables(p), "vu7r14 ") {
		t.Fatal("rate change kept the old bucket name")
	}
	// without an IFB device each kind keeps its own limit (old behaviour)
	p.IFB = ""
	if tc := RenderTC(p); strings.Contains(tc, "skbedit") || !strings.Contains(tc, "root tbf rate 40mbit") {
		t.Fatalf("fallback without IFB:\n%s", tc)
	}
}

// Regression (real node, dev.192): a lease hold removed the user's
// WireGuard peer with seconds of traffic uncollected; the counters went with
// the peer, and the re-added peer (new counters) overtook the old baseline,
// so whole lease cycles were never charged (1 GiB downloaded, 44 MiB
// charged). Capture before the removal charges them, Pending sees them, and
// the re-added peer is counted from zero.
func TestWGCaptureBeforePeerRemoval(t *testing.T) {
	now := time.Now()
	const key = "PEERKEY7xxxxxxxxxx"
	mk := func(rx, tx int64) []byte {
		return []byte("p\tq\t51820\toff\n" + key + "\t(none)\t1.2.3.4:5\t10.66.0.8/32\t" + itoa(now.Unix()-5) + "\t" + itoa(rx) + "\t" + itoa(tx) + "\t0\n")
	}
	r := &FakeRunner{Outputs: map[string][]byte{"wg show": mk(100, 1000)}}
	w := &WGCollector{Runner: r, Base: map[string][2]int64{}}
	spec := contract.WireGuardSpec{CoreID: 2, Peers: []contract.WGPeer{{UserID: 7, PublicKey: key}}}
	w.Collect(context.Background(), spec, now) // baseline (fresh journal)
	// 300 MB down since the collection, then the hold removes the peer
	r.Outputs["wg show"] = mk(200, 300_001_000)
	w.Capture(context.Background(), WGIface(2), spec.Peers, map[string]bool{})
	r.Outputs["wg show"] = []byte("p\tq\t51820\toff\n") // peer gone
	if p := w.Pending(context.Background(), spec); p[7] != 300_000_100 {
		t.Fatalf("pending after the removal %d, want 300000100", p[7])
	}
	// re-added after a lease raise: 400 MB more on fresh counters, which
	// exceed the old baseline (the case that hid the loss)
	r.Outputs["wg show"] = mk(50, 400_000_000)
	d, _, _ := w.Collect(context.Background(), spec, now)
	if want := [2]int64{100 + 50, 300_000_000 + 400_000_000}; d[7] != want {
		t.Fatalf("charged %v, want %v", d[7], want)
	}
	// nothing charged twice
	if d, _, _ := w.Collect(context.Background(), spec, now); d[7] != [2]int64{0, 0} {
		t.Fatalf("second collection %v", d[7])
	}
	// a peer that stays (keep) keeps counting from its baseline
	r.Outputs["wg show"] = mk(60, 400_000_500)
	w.Capture(context.Background(), WGIface(2), spec.Peers, map[string]bool{key: true})
	r.Outputs["wg show"] = mk(70, 400_000_900)
	if d, _, _ := w.Collect(context.Background(), spec, now); d[7] != [2]int64{20, 900} {
		t.Fatalf("kept peer charged %v, want [20 900]", d[7])
	}
}
