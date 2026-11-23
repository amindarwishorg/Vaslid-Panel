package agent

import (
	"context"
	"fmt"
	"strings"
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

// Regression: bytes a child SA moved after the last poll were lost when it
// was deleted (disconnect, kick) before the next poll.
func TestSwanFinalCountersFromMonitor(t *testing.T) {
	rem := "'u2' @ 198.51.100.7[4500] [10.73.0.1]"
	live := swanSA("vaslid-ikev2", 9, "ESTABLISHED", rem, 7, "c5d1a2b3", 100, 1000)
	down := swanSA("vaslid-ikev2", 9, "DELETING", rem, 7, "c5d1a2b3", 40170, 5208015)
	// a session that lived only between two polls
	short := swanSA("vaslid-ikev2", 12, "DELETING", rem, 8, "d0000001", 300, 3000)
	r := &FakeRunner{
		Outputs: map[string][]byte{"swanctl --list-sas": []byte(live)},
		Streams: map[string][]string{"swanctl --monitor-sa": strings.Split(live+down+short+"disconnecting...", "\n")},
	}
	sc := &SwanCollector{Runner: r, Base: map[string][2]int64{}, MonitorCmd: []string{"swanctl", "--monitor-sa"}}
	if d, _, _, _ := sc.Collect(context.Background(), time.Now()); d["ikev2"][2] != [2]int64{100, 1000} {
		t.Fatal(d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sc.Monitor(ctx, func() bool { return true }); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		sc.mu.Lock()
		n := len(sc.finals)
		sc.mu.Unlock()
		if n == 2 || time.Now().After(deadline) {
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
	sc.Observe(ParseListSAs([]byte(down)))
	if d, _, _, _ := sc.Collect(context.Background(), time.Now()); d["ikev2"][2] != [2]int64{0, 0} {
		t.Fatalf("late event re-counted: %v", d)
	}
}
