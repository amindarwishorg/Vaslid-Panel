package contract

import (
	"reflect"
	"testing"
)

// v1.8.0: device ids per user (no secrets) and IPsec digests that agree for
// a normalised (agent) and a not normalised (panel) state.
func TestDeviceIDsAndIPsecDigests(t *testing.T) {
	st := &NodeState{
		Xray:      &XraySpec{Inbounds: []XrayInbound{{Users: []XrayUser{{UserID: 1, UUID: "u"}, {UserID: 1, Device: 7, UUID: "d"}}}}},
		WireGuard: []WireGuardSpec{{Peers: []WGPeer{{UserID: 1, Device: 3, PublicKey: "k"}, {UserID: 2, PublicKey: "k2"}}}},
		StrongSwan: &StrongSwanSpec{IKEv2: &IKEv2Spec{Users: []PassUser{{UserID: 2, Name: "b", Password: "p"}, {UserID: 2, Device: 9, Name: "b.9", Password: "q"}}},
			L2TPCores: []L2TPSpec{{Users: []PassUser{{UserID: 4, Name: "d", Password: "x"}}}}},
	}
	if got, want := DeviceIDs(st), map[int64][]int64{1: {3, 7}, 2: {9}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("devices: %v", got)
	}
	before := IPsecDigests(st)
	if len(before) != 2 || before[2] == "" || before[4] == "" {
		t.Fatalf("ipsec digests: %v", before)
	}
	if _, ok := UserDigests(st)[4]; ok {
		t.Fatal("UserDigests unchanged on purpose: older agents' digests stay comparable")
	}
	st.StrongSwan.Normalize()
	if after := IPsecDigests(st); !reflect.DeepEqual(before, after) {
		t.Fatalf("normalised state digests differ: %v %v", before, after)
	}
	st.StrongSwan.L2TPCores[0].Users[0].Password = "y"
	if IPsecDigests(st)[4] == before[4] {
		t.Fatal("a changed IPsec password must change the digest")
	}
	if len(DeviceIDs(nil)) != 0 || len(IPsecDigests(nil)) != 0 {
		t.Fatal("nil state")
	}
}
