package nodes

import (
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func TestDevicePlanAcrossProtocolsAndNodes(t *testing.T) {
	s := []store.ActiveSession{
		{ID: 1, NodeID: 1, Protocol: "wireguard", DeviceKey: "wg:aaa", StartedAt: 100},
		{ID: 2, NodeID: 2, Protocol: "ikev2", DeviceKey: "ike:5", StartedAt: 200},
		{ID: 3, NodeID: 1, Protocol: "vless", DeviceKey: "ip:1.1.1.1", StartedAt: 300},
		{ID: 4, NodeID: 2, Protocol: "vmess", DeviceKey: "ip:1.1.1.1", StartedAt: 310}, // same device, other protocol
		{ID: 5, NodeID: 2, Protocol: "l2tp", DeviceKey: "ppp:ppp0", StartedAt: 400},
	}
	rej := DevicePlan(s, 2)
	ids := map[int64]bool{}
	for _, r := range rej {
		ids[r.ID] = true
	}
	// oldest two devices (wg, ikev2) keep access; the third device (both xray
	// sessions from 1.1.1.1) and the fourth (l2tp) are rejected.
	if len(rej) != 3 || !ids[3] || !ids[4] || !ids[5] {
		t.Fatalf("unexpected plan: %+v", rej)
	}
	if DevicePlan(s, 0) != nil {
		t.Fatal("limit 0 = unlimited")
	}
	if len(DevicePlan(s, 4)) != 0 {
		t.Fatal("4 devices within limit 4")
	}
}

func TestPinnedInstallCommand(t *testing.T) {
	cmd := pinnedScript("install-node.sh", strings.Repeat("a", 64), "--token 'x'")
	for _, want := range []string{"sha256sum -c -", "--proto '=https'", "checksum mismatch - not running it", "rm -f \"$f\"; exit $r )"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("missing %q in %s", want, cmd)
		}
	}
	dev := pinnedScript("install-node.sh", "", "")
	if !strings.HasPrefix(dev, "( echo") {
		t.Fatal("dev build must refuse to run unpinned scripts")
	}
	if shellQuote("a'b") != `'a'\''b'` {
		t.Fatal("quoting")
	}
}
