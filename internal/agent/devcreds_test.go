package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// deviceState: user 7 with its own credential plus app device 12 on every
// protocol the app uses (W-16).
func deviceState() *contract.NodeState {
	st := sampleState()
	for i := range st.Xray.Inbounds {
		ib := &st.Xray.Inbounds[i]
		d := ib.Users[0]
		d.Device = 12
		d.UUID, d.Password = "uuid-d12", "pw-d12"
		ib.Users = append(ib.Users, d)
	}
	st.WireGuard[0].Peers = append(st.WireGuard[0].Peers, contract.WGPeer{UserID: 7, Device: 12, PublicKey: "DEVKEY12xxxxxxxxxxxx", AllowedIP: "10.66.255.254/32"})
	st.Hysteria2[0].Users = append(st.Hysteria2[0].Users, contract.HyUser{UserID: 7, Device: 12, Password: "pw-d12"})
	st.StrongSwan.IKEv2.Users = append(st.StrongSwan.IKEv2.Users, contract.PassUser{UserID: 7, Device: 12, Name: "u7.d12", Password: "pw-d12"})
	return st
}

func TestDeviceCredEmailsAndRules(t *testing.T) {
	st := deviceState()
	got := strings.Join(XrayUserEmails(st.Xray, 7), ",")
	for _, want := range []string{"u7.vless", "u7.shadowsocks", "u7.vless.d12", "u7.shadowsocks.d12"} {
		if !strings.Contains(got, want) {
			t.Fatalf("routing emails of user 7 miss %s (speed/egress rules would not match the device): %s", want, got)
		}
	}
	if e := XrayEmails(st.Xray)[7]; len(e) != 4 {
		t.Fatalf("xray emails %v", e)
	}
	// revoking device 12: only its emails are gone; user 7 still served
	after := deviceState()
	for i := range after.Xray.Inbounds {
		after.Xray.Inbounds[i].Users = after.Xray.Inbounds[i].Users[:1]
	}
	dids, emails := xrayDevicesGone(st.Xray, after.Xray)
	if !dids[12] || len(dids) != 1 || strings.Join(emails, ",") != "u7.shadowsocks.d12,u7.vless.d12" {
		t.Fatalf("devices gone %v %v", dids, emails)
	}
	if g := xrayUsersGone(st.Xray, after.Xray); len(g) != 0 {
		t.Fatalf("the user must not be taken for gone: %v", g)
	}
	// stats of the device are the user's, split by protocol
	u := ParseXrayStats([]byte(`{"stat":[{"name":"user>>>u7.vless>>>traffic>>>uplink","value":10},{"name":"user>>>u7.vless.d12>>>traffic>>>uplink","value":5},{"name":"user>>>u7.vless.d12>>>traffic>>>downlink","value":7}]}`))
	if u[7]["vless"] != [2]int64{15, 7} {
		t.Fatalf("device bytes not added to the user: %v", u)
	}
}

// Revoking a device closes only that device's connections; a fallback cut by
// source IP never takes another credential's connections from the same NAT.
func TestKillXrayDevicesOnlyTheDevice(t *testing.T) {
	a, r := testAgent(t)
	now := time.Now()
	parseXrayAccess([]byte(
		"2026/12/12 10:00:00 from 9.9.9.9:4001 accepted tcp:x.com:443 [vr >> direct] email: u7.vless.d12\n"+
			"2026/12/12 10:00:00 from 9.9.9.9:4002 accepted tcp:x.com:443 [vr >> direct] email: u7.vless\n"+
			"2026/12/12 10:00:00 from 8.8.4.4:5000 accepted tcp:x.com:443 [vr >> direct] email: u8.vless\n"), now, a.xconn.conns)
	a.killXrayDevices(context.Background(), deviceState().Xray, map[int64]bool{12: true}, []string{"9.9.9.9"})
	var ss []string
	for _, c := range r.Calls {
		if strings.HasPrefix(c, "ss -K") {
			ss = append(ss, c)
		}
	}
	if len(ss) != 1 || !strings.Contains(ss[0], "dport = :4001") || strings.Contains(ss[0], ":4002") || strings.Contains(ss[0], "8.8.4.4") {
		t.Fatalf("ss calls %v", ss)
	}
}

func TestHysteriaDeviceCredential(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, deviceState()); err != nil {
		t.Fatal(err)
	}
	if r := a.hyAuthenticate(3, hyAuthReq{Addr: "1.2.3.4:5000", Auth: "pw-d12"}); !r.OK || r.ID != "u7.d12" {
		t.Fatalf("device login %+v", r)
	}
	if r := a.hyAuthenticate(3, hyAuthReq{Addr: "1.2.3.4:5001", Auth: "pw"}); !r.OK || r.ID != "u7" {
		t.Fatalf("user login %+v", r)
	}
	// the device is one device wherever it is; behind the same NAT as the
	// user's other client it still counts on its own
	sess := a.hySessions(map[int64]int{7: 2})
	keys := map[string]bool{}
	for _, s := range sess {
		keys[s.DeviceKey] = true
	}
	if !keys["dev:12"] || !keys["hy2ip:1.2.3.4"] {
		t.Fatalf("sessions %+v", sess)
	}
}

func TestSwanDeviceSecretsApart(t *testing.T) {
	st := deviceState()
	st.StrongSwan.Normalize()
	sec := swanUserSecretsOf(st.StrongSwan, nil)
	if sec["eap-u7"].Owner != "u7" || sec["eap-u7-d12"].Owner != "u7.d12" || sec["eap-u7-d12"].Secret != "pw-d12" {
		t.Fatalf("secrets %+v", sec)
	}
	if id := swanDeviceIdentity(IKESA{ID: 3, Identity: "u7.d12", RemoteIP: "1.2.3.4", Conn: "vaslid-ikev2"}); id != "dev:12" {
		t.Fatal(id)
	}
	if id := swanDeviceIdentity(IKESA{ID: 3, Identity: "u7", RemoteIP: "1.2.3.4", Conn: "vaslid-ikev2"}); id != "ip:1.2.3.4" {
		t.Fatal(id)
	}
}

// A device beyond the limit is refused by its credential: two app devices
// behind one NAT address are two devices (W-16), not one.
func TestDeviceLimitCountsAppDevicesApart(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	st := deviceState()
	st.Hysteria2[0].Users = append(st.Hysteria2[0].Users, contract.HyUser{UserID: 7, Device: 13, Password: "pw-d13"})
	if err := a.Apply(ctx, st); err != nil {
		t.Fatal(err)
	}
	a.SetPolicy(ctx, contract.Policy{DevicesSet: true, Devices: map[int64]contract.DeviceLease{7: {Limit: 1}}})
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "1.2.3.4:5000", Auth: "pw-d12"}).OK {
		t.Fatal("first app device refused")
	}
	if a.hyAuthenticate(3, hyAuthReq{Addr: "1.2.3.4:6000", Auth: "pw-d13"}).OK {
		t.Fatal("a second app device behind the same NAT address got around the limit")
	}
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "5.6.7.8:7000", Auth: "pw-d12"}).OK {
		t.Fatal("the same app device on a new address refused")
	}
}
