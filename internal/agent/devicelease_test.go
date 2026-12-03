package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Local device admission (device leases): a device beyond the limit is
// refused on the node itself, counting the node's devices, the devices the
// panel reports on other nodes (trusted for 2 minutes) and admissions not yet
// seen by a collection. A user's own PPP reconnect is not a second device.
func TestDeviceAdmission(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	if err := a.Apply(ctx, sampleState()); err != nil {
		t.Fatal(err)
	}
	a.SetPolicy(ctx, contract.Policy{DevicesSet: true, Devices: map[int64]contract.DeviceLease{7: {Limit: 1}}})
	if !a.deviceAdmit(7, "ip:1.1.1.1") {
		t.Fatal("first device refused")
	}
	if !a.deviceAdmit(7, "ip:1.1.1.1") {
		t.Fatal("the same device again refused")
	}
	if a.deviceAdmit(7, "ip:2.2.2.2") {
		t.Fatal("second device admitted with limit 1")
	}
	if !a.deviceAdmit(8, "ip:2.2.2.2") {
		t.Fatal("user without a device lease refused")
	}
	// devices on other nodes count; after the TTL (panel gone) only local ones
	b, _ := testAgent(t)
	b.Apply(ctx, sampleState())
	b.SetPolicy(ctx, contract.Policy{DevicesSet: true, Devices: map[int64]contract.DeviceLease{7: {Limit: 1, Others: []string{"ip:9.9.9.9"}}}})
	if b.deviceAdmit(7, "ip:1.1.1.1") {
		t.Fatal("device on another node not counted")
	}
	b.mu.Lock()
	b.devAt = time.Now().Add(-3 * time.Minute)
	b.mu.Unlock()
	if !b.deviceAdmit(7, "ip:1.1.1.1") {
		t.Fatal("stale other-node devices must expire (panel unreachable)")
	}
	// PPP: a reconnect on a new interface while the old one is gone
	c, _ := testAgent(t)
	c.Apply(ctx, sampleState())
	c.SetPolicy(ctx, contract.Policy{DevicesSet: true, Devices: map[int64]contract.DeviceLease{7: {Limit: 1}}})
	live := c.ppp.LiveDir
	os.MkdirAll(live, 0o755)
	for _, i := range []string{"ppp0", "ppp1", "ppp2"} {
		os.MkdirAll(filepath.Join(c.ppp.SysNet, i), 0o755)
	}
	os.WriteFile(filepath.Join(live, "ppp0.json"), []byte(`{"iface":"ppp0","user":"u7","param":"vaslid-l2tp"}`), 0o644)
	if !c.deviceAdmit(7, "l2tp|ppp:ppp0") {
		t.Fatal("first ppp session refused")
	}
	os.Remove(filepath.Join(live, "ppp0.json")) // ip-down
	os.WriteFile(filepath.Join(live, "ppp1.json"), []byte(`{"iface":"ppp1","user":"u7","param":"vaslid-l2tp"}`), 0o644)
	if !c.deviceAdmit(7, "l2tp|ppp:ppp1") {
		t.Fatal("the user's own ppp reconnect was taken for a second device")
	}
	os.WriteFile(filepath.Join(live, "ppp2.json"), []byte(`{"iface":"ppp2","user":"u7","param":"vaslid-l2tp-3"}`), 0o644)
	if c.deviceAdmit(7, "l2tp|ppp:ppp2") {
		t.Fatal("a second simultaneous ppp session admitted with limit 1")
	}
}

// Hysteria2 logins beyond the device limit are refused before any traffic.
func TestHysteriaLoginDeviceLimit(t *testing.T) {
	a, _ := testAgent(t)
	ctx := context.Background()
	a.Apply(ctx, sampleState())
	a.SetPolicy(ctx, contract.Policy{DevicesSet: true, Devices: map[int64]contract.DeviceLease{7: {Limit: 1}}})
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "1.2.3.4:5000", Auth: "u7:pw"}).OK {
		t.Fatal("first device refused")
	}
	if !a.hyAuthenticate(3, hyAuthReq{Addr: "1.2.3.4:5001", Auth: "u7:pw"}).OK {
		t.Fatal("second connection of the same device refused")
	}
	if a.hyAuthenticate(3, hyAuthReq{Addr: "5.6.7.8:5000", Auth: "u7:pw"}).OK {
		t.Fatal("second device admitted")
	}
}
