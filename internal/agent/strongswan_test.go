package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// swanSA renders one IKEv2 SA the way swanctl 5.9 prints it. remote is the
// whole "remote" line tail after the address.
func swanSA(conn string, ikeID int, state, remote string, childID int, spi string, in, out int64) string {
	return fmt.Sprintf(`%s: #%d, %s, IKEv2, 1234_i 5678_r*
  local  'n.vaslid.com' @ 203.0.113.5[4500]
  remote %s
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
  established 42s ago
  %s: #%d, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-256
    installed 40s ago
    in  %s,  %d bytes,   10 packets,     1s ago
    out cadd5f2f, %d bytes,  20 packets,     1s ago
    local  0.0.0.0/0
    remote 10.73.0.1/32
`, conn, ikeID, state, remote, conn, childID, spi, in, out)
}

// Regression (real phone): the client used its username as IKE identity, so
// swanctl printed no "EAP: '...'" field and the session was ignored: no
// usage charged, no device-limit session, kicks missed it.
func TestSwanIdentityFromIKEIDWhenEAPEqual(t *testing.T) {
	out := swanSA("vaslid-ikev2", 9, "ESTABLISHED", "'u2' @ 198.51.100.7[4500] [10.73.0.1]", 7, "c5d1a2b3", 40170, 5208015)
	sas := ParseListSAs([]byte(out))
	if len(sas) != 1 || sas[0].Identity != "u2" || sas[0].VirtualIP != "10.73.0.1" || sas[0].RemoteIP != "198.51.100.7" || sas[0].Age != 42 {
		t.Fatalf("%+v", sas)
	}
	// A differing EAP identity still wins over the IKE identity.
	sas = ParseListSAs([]byte(swanSA("vaslid-ikev2", 9, "ESTABLISHED", "'u5' @ 198.51.100.7[4500] EAP: 'u7' [10.73.0.1]", 7, "c5d1a2b3", 1, 1)))
	if sas[0].Identity != "u7" {
		t.Fatalf("%+v", sas)
	}
	sc := &SwanCollector{Runner: &FakeRunner{Outputs: map[string][]byte{"swanctl --list-sas": []byte(out)}}, Base: map[string][2]int64{}}
	d, sess, _, err := sc.Collect(context.Background(), time.Now())
	if err != nil || d["ikev2"][2] != [2]int64{40170, 5208015} || len(sess) != 1 || sess[0].UserID != 2 || sess[0].DeviceKey != "ike:9" {
		t.Fatalf("%v %+v %v", d, sess, err)
	}
	// The kick of a cut-off user must find the SA.
	a, r := testAgent(t)
	r.Outputs["swanctl --list-sas"] = []byte(out)
	a.state = sampleState()
	if err := a.Kick(context.Background(), contract.KickRequest{UserID: 2}); err != nil {
		t.Fatal(err)
	}
	if !r.Called("swanctl --terminate --ike-id 9") {
		t.Fatalf("SA of u2 not terminated: %v", r.Calls)
	}
}

// Regression: an IKE_SA rekey moves the child to a new IKE_SA id; keying the
// baseline by the IKE_SA id charged the whole child again.
func TestSwanNoDoubleCountOnIKERekeyOrTransientState(t *testing.T) {
	r := &FakeRunner{Outputs: map[string][]byte{}}
	sc := &SwanCollector{Runner: r, Base: map[string][2]int64{}}
	poll := func(out string) [2]int64 {
		r.Outputs["swanctl --list-sas"] = []byte(out)
		d, _, _, err := sc.Collect(context.Background(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return d["ikev2"][2]
	}
	rem := "'u2' @ 198.51.100.7[4500] [10.73.0.1]"
	if got := poll(swanSA("vaslid-ikev2", 9, "ESTABLISHED", rem, 7, "c5d1a2b3", 100, 1000)); got != [2]int64{100, 1000} {
		t.Fatal(got)
	}
	if got := poll(swanSA("vaslid-ikev2", 9, "REKEYING", rem, 7, "c5d1a2b3", 150, 1500)); got != [2]int64{50, 500} {
		t.Fatalf("REKEYING state must still be charged once: %v", got)
	}
	if got := poll(swanSA("vaslid-ikev2", 11, "ESTABLISHED", rem, 7, "c5d1a2b3", 160, 1600)); got != [2]int64{10, 100} {
		t.Fatalf("IKE rekey (new IKE id, same child) double counted: %v", got)
	}
	// legacy baseline key of agents <= alpha.3 is migrated, not re-counted
	sc2 := &SwanCollector{Runner: r, Base: map[string][2]int64{"11/7/c5d1a2b3": {160, 1600}}}
	r.Outputs["swanctl --list-sas"] = []byte(swanSA("vaslid-ikev2", 11, "ESTABLISHED", rem, 7, "c5d1a2b3", 170, 1700))
	d, _, _, _ := sc2.Collect(context.Background(), time.Now())
	if d["ikev2"][2] != [2]int64{10, 100} {
		t.Fatalf("legacy baseline not used: %v", d)
	}
}

// viciEnc encodes a message (test side of the wire format).
func viciEnc(m viciMsg) []byte {
	var b []byte
	nm := func(n string) { b = append(b, byte(len(n))); b = append(b, n...) }
	val := func(v string) { b = append(b, byte(len(v)>>8), byte(len(v))); b = append(b, v...) }
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			b = append(b, viciKeyValue)
			nm(k)
			val(v)
		case []string:
			b = append(b, viciListStart)
			nm(k)
			for _, it := range v {
				b = append(b, viciListItem)
				val(it)
			}
			b = append(b, viciListEnd)
		case viciMsg:
			b = append(b, viciSectionStart)
			nm(k)
			b = append(b, viciEnc(v)...)
			b = append(b, viciSectionEnd)
		}
	}
	return b
}

func viciPacket(typ byte, name string, body []byte) []byte {
	p := []byte{typ}
	if name != "" {
		p = append(p, byte(len(name)))
		p = append(p, name...)
	}
	p = append(p, body...)
	return append([]byte{byte(len(p) >> 24), byte(len(p) >> 16), byte(len(p) >> 8), byte(len(p))}, p...)
}

func viciIKE(state, ikeID string, children viciMsg) viciMsg {
	return viciMsg{"vaslid-ikev2": viciMsg{"uniqueid": ikeID, "state": state, "remote-id": "u2", "remote-host": "198.51.100.7", "remote-vips": []string{"10.73.0.1"}, "child-sas": children}}
}

func viciChild(id, spi string, in, out int64) viciMsg {
	return viciMsg{"uniqueid": id, "state": "INSTALLED", "spi-in": spi, "bytes-in": strconv.FormatInt(in, 10), "bytes-out": strconv.FormatInt(out, 10)}
}

// Regression: bytes a child SA moved after the last poll were lost when it
// was deleted (disconnect, rekey, kick) before the next poll. The agent now
// receives charon's SA events (VICI) with the final counters.
func TestSwanFinalCountersFromVICIEvents(t *testing.T) {
	rem := "'u2' @ 198.51.100.7[4500] [10.73.0.1]"
	live := swanSA("vaslid-ikev2", 9, "ESTABLISHED", rem, 7, "c5d1a2b3", 100, 1000)
	r := &FakeRunner{Outputs: map[string][]byte{"swanctl --list-sas": []byte(live)}}
	server, client := net.Pipe()
	sc := &SwanCollector{Runner: r, Base: map[string][2]int64{}, Dial: func() (net.Conn, error) { return client, nil }}
	if d, _, _, _ := sc.Collect(context.Background(), time.Now()); d["ikev2"][2] != [2]int64{100, 1000} {
		t.Fatal(d)
	}
	go func() { // fake charon
		br := bufio.NewReader(server)
		for range viciSAEvents {
			typ, name, _, err := viciRead(br)
			if err != nil || typ != viciEventRegister {
				return
			}
			_ = name
			server.Write(viciPacket(viciEventConfirm, "", nil))
		}
		// session 9 goes down with its final counters; a child rekey of an
		// unrelated short session reports old and new children.
		down := viciIKE("DELETING", "9", viciMsg{"vaslid-ikev2-7": viciChild("7", "c5d1a2b3", 40170, 5208015)})
		server.Write(viciPacket(viciEvent, "ike-updown", viciEnc(down)))
		rekey := viciIKE("ESTABLISHED", "12", viciMsg{"vaslid-ikev2": viciMsg{"old": viciChild("8", "d0000001", 300, 3000), "new": viciChild("10", "d0000002", 0, 0)}})
		server.Write(viciPacket(viciEvent, "child-rekey", viciEnc(rekey)))
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sc.Monitor(ctx, func() bool { return true }); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		sc.mu.Lock()
		n := len(sc.finals)
		sc.mu.Unlock()
		if n == 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	r.Outputs["swanctl --list-sas"] = nil // both SAs are gone
	d, sess, _, _ := sc.Collect(context.Background(), time.Now())
	if want := [2]int64{40170 - 100 + 300, 5208015 - 1000 + 3000}; d["ikev2"][2] != want || len(sess) != 0 {
		t.Fatalf("final counters: got %v want %v", d["ikev2"][2], want)
	}
	if d, _, _, _ := sc.Collect(context.Background(), time.Now()); d["ikev2"][2] != [2]int64{0, 0} {
		t.Fatalf("finals charged twice: %v", d)
	}
	// a late duplicate event of a deleted child is not charged again
	sc.Observe(viciSAs(viciIKE("DELETING", "9", viciMsg{"c": viciChild("7", "c5d1a2b3", 40170, 5208015)})))
	if d, _, _, _ := sc.Collect(context.Background(), time.Now()); d["ikev2"][2] != [2]int64{0, 0} {
		t.Fatalf("late event re-counted: %v", d)
	}
}

func TestVICIDecodeIdentity(t *testing.T) {
	m, err := viciDecode(viciEnc(viciMsg{"up": "yes", "vaslid-xauth": viciMsg{"uniqueid": "4", "state": "ESTABLISHED", "remote-id": "10.0.0.3", "remote-xauth-id": "u8", "child-sas": viciMsg{}}}))
	if err != nil {
		t.Fatal(err)
	}
	sas := viciSAs(m)
	if len(sas) != 1 || sas[0].Identity != "u8" || sas[0].ID != 4 || sas[0].Conn != "vaslid-xauth" {
		t.Fatalf("%+v", sas)
	}
	if _, err := viciDecode([]byte{viciKeyValue, 5, 'a'}); err == nil {
		t.Fatal("truncated message accepted")
	}
}

// Regression (real node): a new IKEv2 session was shaped only at the next
// collection, so it downloaded 40 MB in 0.5 s at a 5 Mbit/s limit. SA "up"
// events now trigger an immediate reshape.
func TestSwanUpEventTriggersReshape(t *testing.T) {
	n := 0
	sc := &SwanCollector{Base: map[string][2]int64{}, OnUp: func() { n++ }}
	sc.Observe(viciSAs(viciIKE("ESTABLISHED", "3", viciMsg{"c": viciChild("1", "c0000001", 0, 0)})))
	if n != 1 {
		t.Fatalf("established SA with a virtual IP: OnUp called %d times", n)
	}
	sc.Observe(viciSAs(viciIKE("DELETING", "3", viciMsg{"c": viciChild("1", "c0000001", 10, 10)})))
	noVIP := viciMsg{"vaslid-ikev2": viciMsg{"uniqueid": "4", "state": "ESTABLISHED", "remote-id": "u2", "child-sas": viciMsg{}}}
	sc.Observe(viciSAs(noVIP))
	if n != 1 {
		t.Fatalf("deleting SA / SA without virtual IP must not reshape: %d", n)
	}
}

// fakeViciShared is a VICI peer that keeps shared secrets by id and answers
// get-shared / unload-shared like charon.
func fakeViciShared(t *testing.T, ids map[string]bool, mu *sync.Mutex) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		server, client := net.Pipe()
		go func() {
			defer server.Close()
			r := bufio.NewReader(server)
			for {
				typ, name, body, err := viciRead(r)
				if err != nil || typ != viciCmdRequest {
					return
				}
				m, _ := viciDecode(body)
				mu.Lock()
				var resp viciMsg
				switch name {
				case "get-shared":
					var keys []string
					for k := range ids {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					resp = viciMsg{"keys": keys}
				case "load-shared":
					ids[m.str("id")] = true
					resp = viciMsg{"success": "yes"}
				case "unload-shared":
					if ids[m.str("id")] {
						delete(ids, m.str("id"))
						resp = viciMsg{"success": "yes"}
					} else {
						resp = viciMsg{"success": "no", "errmsg": "credential '" + m.str("id") + "' not found"}
					}
				}
				mu.Unlock()
				b := append([]byte{viciCmdResponse}, viciEnc(resp)...)
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
				server.Write(append(hdr[:], b...))
			}
		}()
		return client, nil
	}
}

// Fail-closed IKEv2/XAuth (disk full, real node): charon keeps the
// credentials it loaded; when the file cannot be rewritten a held user could
// log in again. The agent removes the held user's EAP and XAuth secrets from
// charon's memory (EAP and XAuth secrets are the same type: removing only
// one still let the user in on a real node), also when the write fails.
func TestSwanFailClosedUnloadsHeldSecrets(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	loaded := map[string]bool{"eap-u7": true, "xauth-u7": true, "eap-u8": true, "ike-v1psk-0": true}
	a.swan.Dial = fakeViciShared(t, loaded, &mu)
	a.Cfg.DryRun = false
	ss0 := sampleState().StrongSwan
	ss0.Normalize()
	if out := RenderSwanctl(ss0, nil, ""); !strings.Contains(out, "  eap-u7 {") || !strings.Contains(out, "  xauth-u7 {") {
		t.Fatalf("secrets must be named per user:\n%s", out)
	}
	epoch, _, _ := a.journal.CumSnapshot()
	a.SetPolicy(ctx, contract.Policy{Full: true, Epoch: epoch, ByteLimits: map[int64]int64{7: 10}})
	a.journal.Record([]contract.UsageEntry{{UserID: 7, Protocol: "ikev2", Down: 20}}, nil, time.Now())
	if !t.Run("write fails", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores permissions")
		}
		d := a.Cfg.sys("/etc/swanctl/conf.d")
		os.Chmod(d, 0o500)
		defer os.Chmod(d, 0o700)
		a.evalHolds(ctx)
		mu.Lock()
		defer mu.Unlock()
		if loaded["eap-u7"] || loaded["xauth-u7"] {
			t.Fatalf("held user's secrets still loaded in charon: %v", loaded)
		}
		if !loaded["ike-v1psk-0"] {
			t.Fatalf("the shared PSK must stay: %v", loaded)
		}
	}) {
		return
	}
	// charon restarted and reloaded the stale file: the reconnect hook unloads again
	mu.Lock()
	loaded["eap-u7"], loaded["xauth-u7"] = true, true
	mu.Unlock()
	a.swanFailClosed(ctx, nil)
	if ids, _ := a.swan.SharedIDs(); strings.Contains(strings.Join(ids, ","), "u7") {
		t.Fatalf("after a charon reload: %v", ids)
	}
	// a user disabled or deleted while the file cannot be rewritten (no
	// lease, not held): its secrets are not in the desired state, so they go
	// too ("eap-u8" was never in the state; the agent's own users stay)
	mu.Lock()
	loaded["eap-u9"], loaded["xauth-u9"] = true, true
	mu.Unlock()
	a.swanFailClosed(ctx, nil)
	mu.Lock()
	defer mu.Unlock()
	if loaded["eap-u9"] || loaded["xauth-u9"] || loaded["eap-u8"] {
		t.Fatalf("secrets of users outside the desired state still loaded: %v", loaded)
	}
	if !loaded["ike-v1psk-0"] {
		t.Fatal("non-user secret removed")
	}
}

// During an apply the new state decides: a user added by this apply must not
// be unloaded because the agent's previous state did not have it yet.
func TestSwanFailClosedUsesTheNewState(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	old := sampleState()
	if err := a.Apply(ctx, old); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	loaded := map[string]bool{"eap-u7": true, "eap-u8": true, "xauth-u7": true}
	a.swan.Dial = fakeViciShared(t, loaded, &mu)
	next := sampleState()
	next.StrongSwan.IKEv2.Users = append(next.StrongSwan.IKEv2.Users, contract.PassUser{UserID: 8, Name: "u8", Password: "pw8"})
	a.swanFailClosed(ctx, next) // as called from inside the apply of next
	mu.Lock()
	defer mu.Unlock()
	if !loaded["eap-u8"] || !loaded["eap-u7"] {
		t.Fatalf("allowed users unloaded: %v", loaded)
	}
}

// Regression (real node, 5000 users): every apply ran `swanctl --load-all`
// (~15 s with 10,000 secrets). User secrets are now synced incrementally
// over VICI; a full load only when connections/pools/PSKs change.
func TestSwanUserSecretsSyncedIncrementally(t *testing.T) {
	a, r := testAgent(t)
	ctx := context.Background()
	var mu sync.Mutex
	loaded := map[string]bool{}
	a.swan.Dial = fakeViciShared(t, loaded, &mu)
	st := sampleState()
	if err := a.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	full := func(from int) int {
		c := 0
		for _, x := range r.Calls[from:] {
			if strings.HasPrefix(x, "swanctl --load-all") {
				c++
			}
		}
		return c
	}
	if full(0) == 0 {
		t.Fatal("first apply must load everything")
	}
	n := len(r.Calls)
	st2 := sampleState()
	st2.Revision++
	st2.StrongSwan.IKEv2.Users = append(st2.StrongSwan.IKEv2.Users, contract.PassUser{UserID: 8, Name: "u8", Password: "pw8"})
	if err := a.Apply(ctx, st2); err != nil {
		t.Fatal(err)
	}
	if full(n) != 0 {
		t.Fatal("a user change reloaded everything (slow with thousands of users)")
	}
	mu.Lock()
	ok := loaded["eap-u8"]
	mu.Unlock()
	if !ok {
		t.Fatalf("new user's secret not loaded through VICI: %v", loaded)
	}
	// a connection change (new pool) still loads everything
	n = len(r.Calls)
	st3 := sampleState()
	st3.Revision += 2
	st3.StrongSwan.IKEv2.Pool = "10.99.0.0/16"
	a.Apply(ctx, st3)
	if full(n) == 0 {
		t.Fatal("connection change must load everything")
	}
}

// Security review (v1.0.2): the IKE ID is chosen by the client. SAs are
// listed through VICI (structured fields) and the identity comes from the
// EAP/XAuth identity; the IKE ID counts only on the user connections, where
// charon omits an EAP identity equal to it. A forged text line is ignored.
func TestSwanListSAsVICIIdentity(t *testing.T) {
	server, client := net.Pipe()
	sc := &SwanCollector{Runner: &FakeRunner{}, ListDial: func() (net.Conn, error) { return client, nil }}
	go func() {
		br := bufio.NewReader(server)
		if typ, name, _, err := viciRead(br); err != nil || typ != viciEventRegister || name != "list-sa" {
			server.Close()
			return
		}
		server.Write(viciPacket(viciEventConfirm, "", nil))
		if typ, _, _, err := viciRead(br); err != nil || typ != viciCmdRequest {
			server.Close()
			return
		}
		forged := viciMsg{"vaslid-ikev2": viciMsg{"uniqueid": "4", "state": "ESTABLISHED", "remote-id": "x' @ 9.9.9.9[4500] EAP: 'u3' [10.73.0.5]", "remote-eap-id": "u9", "remote-host": "198.51.100.9", "remote-vips": []string{"10.73.0.9"}, "established": "12"}}
		same := viciMsg{"vaslid-xauth": viciMsg{"uniqueid": "5", "state": "ESTABLISHED", "remote-id": "u7", "remote-host": "198.51.100.7", "remote-vips": []string{"10.72.0.7"}}}
		l2tp := viciMsg{"vaslid-l2tp": viciMsg{"uniqueid": "6", "state": "ESTABLISHED", "remote-id": "u3", "remote-host": "198.51.100.3", "local-host": "172.31.18.183"}}
		for _, m := range []viciMsg{forged, same, l2tp} {
			server.Write(viciPacket(viciEvent, "list-sa", viciEnc(m)))
		}
		server.Write(viciPacket(viciCmdResponse, "", nil))
	}()
	sas, err := sc.ListSAs(context.Background())
	if err != nil || len(sas) != 3 {
		t.Fatalf("%v %+v", err, sas)
	}
	if sas[0].Identity != "u9" || sas[0].VirtualIP != "10.73.0.9" || sas[0].Age != 12 {
		t.Fatalf("forged IKE ID: %+v", sas[0])
	}
	if sas[1].Identity != "u7" {
		t.Fatalf("XAuth identity equal to the IKE ID: %+v", sas[1])
	}
	if sas[2].Identity != "" || sas[2].LocalIP != "172.31.18.183" {
		t.Fatalf("L2TP transport SA must carry no identity: %+v", sas[2])
	}
	// the text fallback ignores a line built by a crafted IKE ID
	forgedText := swanSA("vaslid-ikev2", 9, "ESTABLISHED", "'x' @ 9.9.9.9[4500] EAP: 'u3' [10.73.0.5]' @ 198.51.100.9[4500] EAP: 'u9' [10.73.0.9]", 7, "c5d1a2b3", 100, 1000)
	for _, sa := range ParseListSAs([]byte(forgedText)) {
		if sa.Identity == "u3" {
			t.Fatalf("text parser took the forged identity: %+v", sa)
		}
	}
}

// v1.5.0: cores on the exit address of a strict IPsec-engine tunnel bind
// their inbound SAs to the tunnel's XFRM interface (if_id_in = slot); other
// cores and non-strict tunnels do not.
func TestSwanctlTunnelIfID(t *testing.T) {
	ss := &contract.StrongSwanSpec{
		IKEv2Cores: []contract.IKEv2Spec{{CoreID: 1, Mode: "psk", ServerID: "a.example.com", PSK: "abcdefgh12", Pool: "10.73.0.0/16", Local: "172.31.0.10"},
			{CoreID: 2, Mode: "psk", ServerID: "b.example.com", PSK: "abcdefgh12", Pool: "10.73.0.0/16", Local: "172.31.0.11"}},
		XAuthCores: []contract.XAuthSpec{{CoreID: 3, PSK: "abcdefgh12", Pool: "10.75.0.0/16", Local: "172.31.0.10"}},
		L2TPCores:  []contract.L2TPSpec{{CoreID: 4, PSK: "abcdefgh12", Local: "172.31.0.10"}},
	}
	exit := contract.TunnelSpec{Role: "exit", Engine: contract.TunnelIPsec, Strict: true, Slot: 2, ExitLocal: "172.31.0.10",
		Ports: []contract.TunnelPort{{Proto: "udp", Ingress: 500, Exit: 500}, {Proto: "udp", Ingress: 4500, Exit: 4500}}}
	ss.TunnelIfIDs = tunIPsecClientIfIDs([]contract.TunnelSpec{exit})
	conf := RenderSwanctl(ss, nil, "")
	if n := strings.Count(conf, "if_id_in = 2\n"); n != 3 {
		t.Fatalf("if_id_in on %d children, want 3 (IKEv2, XAuth, L2TP of 172.31.0.10):\n%s", n, conf)
	}
	for _, e := range []contract.TunnelSpec{func() contract.TunnelSpec { x := exit; x.Strict = false; return x }(),
		func() contract.TunnelSpec { x := exit; x.Engine = contract.TunnelWireGuard; return x }(),
		func() contract.TunnelSpec { x := exit; x.Ports = x.Ports[:0]; return x }()} {
		ss.TunnelIfIDs = tunIPsecClientIfIDs([]contract.TunnelSpec{e})
		if strings.Contains(RenderSwanctl(ss, nil, ""), "if_id_in") {
			t.Fatalf("if_id_in without a strict IPsec-engine tunnel carrying IPsec: %+v", e)
		}
	}
	if c := ss.Clone(); c.TunnelIfIDs == nil && ss.TunnelIfIDs != nil {
		t.Fatal("Clone drops TunnelIfIDs")
	}
}

// TestSwanctlReplayWindow: every client CHILD_SA gets a 1024-packet replay
// window (strongSwan's default is 32). Real (V-31): 32-64 concurrent flows
// through a relay tunnel reorder ESP packets beyond 32, and the exit dropped
// them as replays (XfrmInStateSeqError).
func TestSwanctlReplayWindow(t *testing.T) {
	ss := &contract.StrongSwanSpec{
		IKEv2Cores: []contract.IKEv2Spec{{CoreID: 1, Mode: "psk", ServerID: "a.example.com", PSK: "abcdefgh12", Pool: "10.73.0.0/16"},
			{CoreID: 2, Mode: "cert", ServerID: "b.example.com", PSK: "abcdefgh12", Pool: "10.74.0.0/16"}},
		XAuthCores: []contract.XAuthSpec{{CoreID: 3, PSK: "abcdefgh12", Pool: "10.75.0.0/16"}},
		L2TPCores:  []contract.L2TPSpec{{CoreID: 4, PSK: "abcdefgh12"}},
	}
	conf := RenderSwanctl(ss, nil, "")
	if c, r := strings.Count(conf, "esp_proposals"), strings.Count(conf, "replay_window = 1024\n"); c < 4 || r != c {
		t.Fatalf("%d children, %d with replay_window = 1024:\n%s", c, r, conf)
	}
}
