package contract

import "testing"

// W-16: device credentials are the user's for every counter; only the device
// tag tells revocation and device counting which installation it is.
func TestParseCredForms(t *testing.T) {
	cases := []struct {
		in    string
		uid   int64
		proto string
		did   int64
		ok    bool
	}{
		{"u7", 7, "", 0, true},
		{"u7.vless", 7, "vless", 0, true},
		{"u7.d12", 7, "", 12, true},
		{"u7.vless.d12", 7, "vless", 12, true},
		{"u7.shadowsocks.d3", 7, "shadowsocks", 3, true},
		{"u7.", 0, "", 0, false},
		{"u7.d0", 7, "d0", 0, true}, // not a device tag: a protocol name (never rendered)
		{"u7.vless.trojan", 0, "", 0, false},
		{"u7.vless.d12.x", 0, "", 0, false},
		{"x7.d12", 0, "", 0, false},
		{"u0.d1", 0, "", 0, false},
	}
	for _, c := range cases {
		uid, proto, did, ok := ParseCred(c.in)
		if uid != c.uid || proto != c.proto || did != c.did || ok != c.ok {
			t.Errorf("ParseCred(%q) = %d %q %d %v, want %d %q %d %v", c.in, uid, proto, did, ok, c.uid, c.proto, c.did, c.ok)
		}
	}
	if e := XrayDeviceEmail(7, 12, "vless"); e != "u7.vless.d12" {
		t.Fatal(e)
	}
	if e := XrayDeviceEmail(7, 0, "vless"); e != "u7.vless" {
		t.Fatal(e)
	}
	if e := DeviceEmail(7, 12); e != "u7.d12" {
		t.Fatal(e)
	}
	if u, p, ok := ParseXrayEmail("u7.vless.d12"); !ok || u != 7 || p != "vless" {
		t.Fatal(u, p, ok)
	}
	if u, ok := ParseUserEmail("u7.d12"); !ok || u != 7 {
		t.Fatal(u, ok)
	}
	if _, ok := ParseUserEmail("u7.vless"); ok {
		t.Fatal("ParseUserEmail must not accept an xray email")
	}
	if id := DeviceIdentity("vless", DeviceKeyOf(12), "1.2.3.4"); id != "dev:12" {
		t.Fatal(id)
	}
}

// The post-restore review compares these digests: app device credentials
// (rotated by every restore, removed by a revoke) must not make a user look
// like its links were reset.
func TestUserDigestsIgnoreDeviceCredentials(t *testing.T) {
	base := &NodeState{Xray: &XraySpec{Inbounds: []XrayInbound{{Tag: "a", Protocol: "vless", Users: []XrayUser{{UserID: 7, UUID: "u"}}}}},
		WireGuard: []WireGuardSpec{{Peers: []WGPeer{{UserID: 7, PublicKey: "k"}}}},
		Hysteria2: []Hysteria2Spec{{Users: []HyUser{{UserID: 7, Password: "p"}}}}}
	withDev := &NodeState{Xray: &XraySpec{Inbounds: []XrayInbound{{Tag: "a", Protocol: "vless", Users: []XrayUser{{UserID: 7, UUID: "u"}, {UserID: 7, Device: 3, UUID: "d"}}}}},
		WireGuard: []WireGuardSpec{{Peers: []WGPeer{{UserID: 7, PublicKey: "k"}, {UserID: 7, Device: 3, PublicKey: "dk"}}}},
		Hysteria2: []Hysteria2Spec{{Users: []HyUser{{UserID: 7, Password: "p"}, {UserID: 7, Device: 3, Password: "dp"}}}}}
	if UserDigests(base)[7] != UserDigests(withDev)[7] {
		t.Fatal("device credentials changed the user's digest")
	}
	reset := &NodeState{Xray: &XraySpec{Inbounds: []XrayInbound{{Tag: "a", Protocol: "vless", Users: []XrayUser{{UserID: 7, UUID: "new"}}}}}}
	if UserDigests(base)[7] == UserDigests(reset)[7] {
		t.Fatal("a real link reset must still change the digest")
	}
}
