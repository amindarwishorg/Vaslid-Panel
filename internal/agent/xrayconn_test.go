package agent

import (
	"context"
	"fmt"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseXrayAccess(t *testing.T) {
	log := strings.Join([]string{
		"2026/11/24 12:00:00.000001 from tcp:198.51.100.7:40001 accepted tcp:example.com:443 [vmess-ws >> direct] email: u7.vmess",
		"2026/11/24 12:00:00.000002 from 198.51.100.7:40002 accepted tcp:example.com:443 [vless >> direct] email: u8.vless",
		"2026/11/24 12:00:00.000003 from tcp:[2001:db8::5]:40003 accepted tcp:example.com:443 [vless >> direct] email: u9.vless",
		"2026/11/24 12:00:00.000004 from tcp:203.0.113.1:0 accepted tcp:example.com:443 [vmess-ws >> direct] email: u7.vmess", // X-Forwarded-For
		"2026/11/24 12:00:00.000005 from tcp:198.51.100.7:40005 accepted tcp:example.com:443 [api >> api]",                    // no user
		"2026/11/24 12:00:00.000006 from tcp:198.51.100.7:40006 rejected  proxy/vless: invalid user",
		"",
	}, "\n")
	got := map[string]xrayConn{}
	parseXrayAccess([]byte(log), time.Now(), got)
	want := map[string]int64{"198.51.100.7|40001": 7, "198.51.100.7|40002": 8, "2001:db8::5|40003": 9}
	if len(got) != len(want) {
		t.Fatalf("parsed %v", got)
	}
	for k, uid := range want {
		if got[k].uid != uid {
			t.Fatalf("%s: got user %d, want %d (%v)", k, got[k].uid, uid, got)
		}
	}
}

func TestXrayConnTrackerReadsAndTruncates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	os.WriteFile(p, []byte("x from tcp:198.51.100.7:40001 accepted tcp:a:1 [i >> o] email: u7.vmess\nx from tcp:198.51.100.7:4000"), 0o600)
	tr := newXrayConnTracker(p)
	tr.read()
	if len(tr.conns) != 1 {
		t.Fatalf("complete lines only: %v", tr.conns)
	}
	// the partial line completes later
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("2 accepted tcp:a:1 [i >> o] email: u8.vmess\n")
	f.Close()
	tr.read()
	if tr.conns["198.51.100.7|40002"].uid != 8 {
		t.Fatalf("partial line not completed: %v", tr.conns)
	}
	// beyond the size bound the file is truncated and reading continues
	big := strings.Repeat("x from tcp:192.0.2.1:1 accepted tcp:a:1 [i >> o] email: u5.vmess\n", xrayConnMaxLog/60+10)
	f, _ = os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(big)
	f.Close()
	tr.read()
	if st, _ := os.Stat(p); st.Size() != 0 {
		t.Fatalf("not truncated: %d bytes", st.Size())
	}
	f, _ = os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("x from tcp:192.0.2.2:9 accepted tcp:a:1 [i >> o] email: u6.vmess\n")
	f.Close()
	tr.read()
	if tr.conns["192.0.2.2|9"].uid != 6 {
		t.Fatalf("reading after truncation: %v", tr.conns)
	}
	// pruned once no longer established
	tr.prune(map[string]bool{"192.0.2.2|9": true}, time.Now().Add(time.Minute))
	if len(tr.conns) != 1 {
		t.Fatalf("prune kept closed connections: %v", tr.conns)
	}
}

// Two users behind one IP: cutting user 7 closes only user 7's connections;
// user 8's stay. Without a known connection the IP is closed only when no
// other user is known to be connected from it.
func TestKillXrayUsersSparesOtherUsersBehindTheSameIP(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	now := time.Now()
	a.xconn.conns = map[string]xrayConn{
		"198.51.100.7|40001": {uid: 7, seen: now},
		"198.51.100.7|40002": {uid: 7, seen: now},
		"198.51.100.7|40003": {uid: 8, seen: now},
	}
	n := len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{7}, "", []string{"198.51.100.7"})
	var kills []string
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") {
			kills = append(kills, c)
		}
	}
	if len(kills) != 1 {
		t.Fatalf("want one precise ss -K call, got %v", kills)
	}
	k := kills[0]
	if !strings.Contains(k, "dst 198.51.100.7 and dport = :40001") || !strings.Contains(k, "dst 198.51.100.7 and dport = :40002") {
		t.Fatalf("user 7's connections not targeted: %s", k)
	}
	if strings.Contains(k, ":40003") {
		t.Fatalf("user 8's connection would be closed: %s", k)
	}
	// user 9 has no known connection; the IP is shared with users 7 and 8:
	// no IP-wide kill
	n = len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{9}, "", []string{"198.51.100.7"})
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") {
			t.Fatalf("IP-wide kill on a shared IP: %s", c)
		}
	}
	// an IP nobody else is known on: fallback closes it
	n = len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{9}, "", []string{"203.0.113.50"})
	if !r.Called("ss -K -t dst 203.0.113.50 ") {
		t.Fatalf("fallback by IP missing: %v", r.Calls[n:])
	}
	// device kick (one IP of a user): only that IP's connections of the user
	a.xconn.conns["192.0.2.9|50000"] = xrayConn{uid: 7, seen: now}
	n = len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{7}, "192.0.2.9", []string{"192.0.2.9"})
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") && strings.Contains(c, "198.51.100.7") {
			t.Fatalf("device kick touched another IP: %s", c)
		}
	}
}

// `ss` shows dual-stack sockets as ::ffff:a.b.c.d; the log has a.b.c.d. A
// prune must keep a live connection either way (rc.17: long downloads lost
// their mapping and survived a cut-off).
func TestXrayConnPruneKeepsMappedIPv4(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	port := st.Xray.Inbounds[0].Port
	r.Outputs["ss -tnH state established"] = []byte(fmt.Sprintf("0 0 [::ffff:10.0.0.5]:%d [::ffff:198.51.100.7]:40001\n0 0 10.0.0.5:%d 203.0.113.9:5000\n", port, port))
	old := time.Now().Add(-time.Minute)
	a.xconn.conns = map[string]xrayConn{"198.51.100.7|40001": {uid: 7, seen: old}, "203.0.113.9|5000": {uid: 8, seen: old}, "192.0.2.1|1": {uid: 9, seen: old}}
	a.xconn.prune(a.xrayEstablished(ctx), time.Now())
	if _, ok := a.xconn.conns["198.51.100.7|40001"]; !ok {
		t.Fatalf("live dual-stack connection pruned: %v", a.xconn.conns)
	}
	if _, ok := a.xconn.conns["203.0.113.9|5000"]; !ok || len(a.xconn.conns) != 2 {
		t.Fatalf("prune: %v", a.xconn.conns)
	}
}

// A user still online after the precise cut (a log line was lost) is cut by
// IP — unless another user is known on that IP.
func TestKillXrayUsersVerifiesAfterThePreciseCut(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	proto := st.Xray.Inbounds[0].Protocol
	oldU, oldI := xrayOnlineUsers, xrayOnlineIPs
	t.Cleanup(func() { xrayOnlineUsers, xrayOnlineIPs = oldU, oldI })
	xrayOnlineUsers = func(context.Context, int) ([]string, error) { return []string{contract.XrayEmail(7, proto)}, nil }
	ips := map[string]int64{"::ffff:203.0.113.20": 1}
	xrayOnlineIPs = func(context.Context, int, string) (map[string]int64, error) { return ips, nil }
	now := time.Now()
	a.xconn.conns = map[string]xrayConn{"203.0.113.20|40001": {uid: 7, seen: now}}
	n := len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{7}, "", nil)
	if !r.Called("ss -K -t dst 203.0.113.20 ") {
		t.Fatalf("still online after the precise cut but no IP cut: %v", r.Calls[n:])
	}
	// the same with another user known on that IP: no IP-wide cut
	a.xconn.conns = map[string]xrayConn{"198.51.100.7|40001": {uid: 7, seen: now}, "198.51.100.7|40009": {uid: 8, seen: now}}
	ips = map[string]int64{"198.51.100.7": 1}
	n = len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{7}, "", nil)
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K -t dst 198.51.100.7 ") {
			t.Fatalf("IP-wide cut on a shared IP: %s", c)
		}
	}
}

// v1.5.0: an address kick (the user's own credential beyond the device
// limit) spares a device credential of the same user behind that address
// (an external device or the app on the same host): real finding, the main
// link's refusal also cut the external device. The routing block names
// only the user's own emails.
func TestIPKickSparesDeviceCredentialsBehindTheAddress(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil && !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
	now := time.Now()
	a.xconn.conns = map[string]xrayConn{
		"192.0.2.9|50000": {uid: 7, seen: now},          // the user's own link
		"192.0.2.9|50001": {uid: 7, did: 12, seen: now}, // device 12 on the same host
	}
	n := len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{7}, "192.0.2.9", []string{"192.0.2.9"})
	var kills []string
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") {
			kills = append(kills, c)
		}
	}
	if len(kills) != 1 || !strings.Contains(kills[0], "dport = :50000") || strings.Contains(kills[0], ":50001") {
		t.Fatalf("address kick: %v", kills)
	}
	// only the device is known from the address: no address-wide fallback
	delete(a.xconn.conns, "192.0.2.9|50000")
	n = len(r.Calls)
	a.killXrayUsers(ctx, st.Xray, []int64{7}, "192.0.2.9", []string{"192.0.2.9"})
	for _, c := range r.Calls[n:] {
		if strings.HasPrefix(c, "ss -K") {
			t.Fatalf("address-wide kill with a device credential there: %s", c)
		}
	}
	for _, e := range xrayOwnEmails(st.Xray, 7) {
		if strings.Contains(e, ".d") {
			t.Fatalf("device email in the address block: %s", e)
		}
	}
}
