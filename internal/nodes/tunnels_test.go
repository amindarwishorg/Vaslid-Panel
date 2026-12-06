package nodes

import (
	"encoding/json"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func tunNode(id int64, ts ...contract.TunnelStatus) *store.Node {
	h, _ := json.Marshal(contract.Status{Features: []string{contract.FeatureTunnel}, Tunnels: ts})
	return &store.Node{ID: id, Status: "online", Health: h}
}

func TestEvaluateTunnel(t *testing.T) {
	const now = int64(1_800_000_000)
	ip := &store.NodeIP{ID: 11, PublicIP: "3.225.79.57"}
	tn := &store.Tunnel{ID: 1, Enabled: true, ConfigVersion: 3, Status: store.TunProvisioning}
	relayOK := contract.TunnelStatus{ID: 1, Version: 3, Up: true, HandshakeAge: 20, ProbeAt: now - 5, RTTms: 103}
	exitOK := contract.TunnelStatus{ID: 1, Version: 3, Up: true, HandshakeAge: 20, Egress: "3.225.79.57", EgressAt: now - 30}

	u := EvaluateTunnel(tn, tunNode(6, relayOK), tunNode(5, exitOK), ip, now)
	if u.Status != store.TunActive || !u.Activated || !u.Healthy {
		t.Fatalf("healthy first check: %+v", u)
	}
	// the exit IP leaves from another address: never activated
	bad := exitOK
	bad.Egress = "98.84.45.65"
	if u := EvaluateTunnel(tn, tunNode(6, relayOK), tunNode(5, bad), ip, now); u.Status != store.TunFailed || u.Activated {
		t.Fatalf("wrong egress: %+v", u)
	}
	// egress not verified yet: provisioning, clients stay direct
	noEg := exitOK
	noEg.Egress = ""
	if u := EvaluateTunnel(tn, tunNode(6, relayOK), tunNode(5, noEg), ip, now); u.Status != store.TunProvisioning || u.Activated {
		t.Fatalf("unverified egress: %+v", u)
	}
	// a node still on the previous configuration
	old := relayOK
	old.Version = 2
	if u := EvaluateTunnel(tn, tunNode(6, old), tunNode(5, exitOK), ip, now); u.Status != store.TunProvisioning {
		t.Fatalf("old version: %+v", u)
	}
	// after activation: probes lost -> reconnecting (fail-closed, routes stay)
	at, hz := now-600, now-30
	act := &store.Tunnel{ID: 1, Enabled: true, ConfigVersion: 3, Status: store.TunActive, ActivatedAt: &at, HealthyAt: &hz}
	lost := relayOK
	lost.Loss, lost.HandshakeAge = 1, 200
	if u := EvaluateTunnel(act, tunNode(6, lost), tunNode(5, exitOK), ip, now); u.Status != store.TunReconnecting {
		t.Fatalf("lost: %+v", u)
	}
	// ... and failed once unhealthy for longer than 5 minutes
	long := now - 400
	act.HealthyAt = &long
	if u := EvaluateTunnel(act, tunNode(6, lost), tunNode(5, exitOK), ip, now); u.Status != store.TunFailed {
		t.Fatalf("long outage: %+v", u)
	}
	// healthy again after a failure: recovering
	act.Status = store.TunFailed
	if u := EvaluateTunnel(act, tunNode(6, relayOK), tunNode(5, exitOK), ip, now); u.Status != store.TunRecovering || u.Activated {
		t.Fatalf("recovery: %+v", u)
	}
	// a relay that does not report the tunnel (not rendered for it): waits,
	// then fails after 5 minutes so the automatic recovery applies it again
	applied := now - 60
	fresh := &store.Tunnel{ID: 1, Enabled: true, ConfigVersion: 3, Status: store.TunProvisioning, ActivatedAt: &at, UpdatedAt: applied}
	if u := EvaluateTunnel(fresh, tunNode(6), tunNode(5, exitOK), ip, now); u.Status != store.TunProvisioning {
		t.Fatalf("relay without the tunnel, just applied: %+v", u)
	}
	fresh.UpdatedAt = now - 400
	if u := EvaluateTunnel(fresh, tunNode(6), tunNode(5, exitOK), ip, now); u.Status != store.TunFailed || u.Error != "سرور ورودی پیکربندی تانل را اعمال نکرد" {
		t.Fatalf("relay without the tunnel for long: %+v", u)
	}
	if u := EvaluateTunnel(fresh, tunNode(6, relayOK), tunNode(5), ip, now); u.Status != store.TunFailed || u.Error != "نود خروجی پیکربندی تانل را اعمال نکرد" {
		t.Fatalf("exit without the tunnel for long: %+v", u)
	}
	// an agent without the tunnel feature (older version)
	plain := &store.Node{ID: 5, Status: "online", Health: []byte(`{}`)}
	if u := EvaluateTunnel(tn, tunNode(6, relayOK), plain, ip, now); u.Status != store.TunFailed {
		t.Fatalf("old agent: %+v", u)
	}
	// a relay that is offline
	off := tunNode(6, relayOK)
	off.Status = "offline"
	if u := EvaluateTunnel(tn, off, tunNode(5, exitOK), ip, now); u.Status != store.TunUnreachable {
		t.Fatalf("offline relay: %+v", u)
	}
	// disabled
	dis := *tn
	dis.Enabled = false
	if u := EvaluateTunnel(&dis, tunNode(6, relayOK), tunNode(5, exitOK), ip, now); u.Status != store.TunDisabled {
		t.Fatalf("disabled: %+v", u)
	}
}
