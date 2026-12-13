package nodes

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Relay tunnels (v1.4.0): every poll cycle the panel
//   - before the node syncs, works out the ports each enabled tunnel
//     carries (the exit IP's cores may have changed) and gives them relay
//     ports; a change is a new configuration for both nodes;
//   - after the syncs, judges each tunnel's health from what the relay and
//     the exit reported (handshake, probes through the tunnel, the exit
//     IP's egress check) and moves its status. The first healthy check
//     activates the tunnel: from then on its hosts point to the relay and,
//     in strict mode, the exit IP's forwarded ports refuse direct clients.

const (
	tunHandshakeMax = 180 // s: WireGuard renews every 2 min while keepalives flow
	tunProbeMax     = 60  // s
	tunEgressMax    = 300 // s
	tunLossDegraded = 0.1
	tunLossFailed   = 0.5
	tunReconnectFor = 5 * time.Minute // then failed
	tunRecoverEvery = 5 * time.Minute // auto recovery: apply again
)

// tunnelPorts recomputes the ports of every enabled tunnel.
func (m *Manager) tunnelPorts(ctx context.Context) {
	ts, err := m.S.ListTunnels(ctx)
	if err != nil || len(ts) == 0 {
		return
	}
	cores, err := m.S.ListCores(ctx, "")
	if err != nil {
		return
	}
	ipv, err := protocols.LoadIPView(ctx, m.S, cores)
	if err != nil {
		return
	}
	hosts, err := m.S.ListHosts(ctx, "")
	if err != nil {
		return
	}
	nodes := map[int64]*store.Node{}
	if ns, err := m.S.ListNodes(ctx); err == nil {
		for _, n := range ns {
			nodes[n.ID] = n
		}
	}
	for _, t := range ts {
		protocols.MarkTunnelIPsecClients(t, nodes[t.ExitNodeID])
		if !t.Enabled {
			continue
		}
		ingress := protocols.RelayIngressIP(t, nodes[t.RelayNodeID])
		if ingress == "" {
			continue
		}
		want := protocols.TunnelExitPorts(t, cores, ipv, hosts)
		used, err := m.S.RelayPortsInUse(ctx, t.RelayNodeID, t.ID, ingress)
		if err != nil {
			continue
		}
		// the relay's own services (agent API, SSH) are never ingress ports
		relay := nodes[t.RelayNodeID]
		if relay != nil {
			used[fmt.Sprintf("%d/tcp", relay.AgentPort)] = true
		}
		used["22/tcp"] = true
		got, skipped := protocols.AssignTunnelPorts(want, t.Ports, used)
		changed, err := m.S.SetTunnelPorts(ctx, t, ingress, got)
		if err != nil {
			m.Log.Warn("tunnel ports", "tunnel", t.ID, "err", err)
			continue
		}
		if changed {
			m.S.TunnelEvent(ctx, t.ID, "ports", fmt.Sprintf("%d ports, skipped %v", len(got), skipped))
			m.S.BumpRevisions(ctx, []int64{t.RelayNodeID, t.ExitNodeID})
		}
		m.mu.Lock()
		if m.tunSkipped == nil {
			m.tunSkipped = map[int64]string{}
		}
		m.tunSkipped[t.ID] = strings.Join(skipped, " ")
		m.mu.Unlock()
	}
}

func tunnelStatusOf(n *store.Node, id int64) *contract.TunnelStatus {
	if n == nil {
		return nil
	}
	var h struct {
		Tunnels []contract.TunnelStatus `json:"tunnels"`
	}
	if json.Unmarshal(n.Health, &h) != nil {
		return nil
	}
	for i := range h.Tunnels {
		if h.Tunnels[i].ID == id {
			return &h.Tunnels[i]
		}
	}
	return nil
}

// TunnelHealth is what the panel shows of a tunnel's last check.
type TunnelHealth struct {
	Relay          *contract.TunnelStatus `json:"relay"`
	Exit           *contract.TunnelStatus `json:"exit"`
	ExpectedEgress string                 `json:"expected_egress"`
	EgressOK       bool                   `json:"egress_ok"`
	Skipped        string                 `json:"skipped,omitempty"` // exit ports the relay cannot carry
}

// EvaluateTunnel decides a tunnel's status from both sides' reports.
func EvaluateTunnel(t *store.Tunnel, relay, exit *store.Node, ip *store.NodeIP, now int64) store.TunnelHealthUpdate {
	rs, es := tunnelStatusOf(relay, t.ID), tunnelStatusOf(exit, t.ID)
	h := TunnelHealth{Relay: rs, Exit: es}
	if ip != nil {
		h.ExpectedEgress = ip.PublicIP
	}
	u := store.TunnelHealthUpdate{Health: &h}
	if !t.Enabled {
		u.Status = store.TunDisabled
		return u
	}
	switch {
	case relay == nil || exit == nil || ip == nil:
		u.Status, u.Error = store.TunFailed, "سرور ورودی، نود خروجی یا IP خروجی وجود ندارد"
		return u
	case !protocols.NodeHasFeature(relay, contract.FeatureTunnel) || !protocols.NodeHasFeature(exit, contract.FeatureTunnel):
		u.Status, u.Error = store.TunFailed, "نسخه ایجنت سرور ورودی یا نود خروجی تانل را پشتیبانی نمی‌کند؛ ایجنت را آپدیت کنید"
		return u
	case contract.IsCarrierEngine(t.Engine) && (!protocols.NodeHasFeature(relay, contract.FeatureTunnelCarriers) || !protocols.NodeHasFeature(exit, contract.FeatureTunnelCarriers)):
		u.Status, u.Error = store.TunFailed, "موتور "+t.Engine+" ایجنت v1.6.0 روی هر دو سرور می‌خواهد؛ ایجنت را آپدیت کنید"
		return u
	case relay.Status == "offline" || relay.Status == "pending":
		u.Status, u.Error = store.TunUnreachable, "سرور ورودی در دسترس نیست"
		return u
	case exit.Status == "offline" || exit.Status == "pending":
		u.Status, u.Error = store.TunUnreachable, "نود خروجی در دسترس نیست"
		return u
	case rs == nil || es == nil || rs.Version != t.ConfigVersion || es.Version != t.ConfigVersion:
		u.Status = store.TunProvisioning
		if t.Status == store.TunPending || t.Status == store.TunDisabled {
			u.Status = store.TunPending
		}
		if rs != nil && rs.Error != "" {
			u.Status, u.Error = store.TunFailed, "سرور ورودی: "+rs.Error
		} else if es != nil && es.Error != "" {
			u.Status, u.Error = store.TunFailed, "نود خروجی: "+es.Error
		} else if u.Status == store.TunProvisioning && t.UpdatedAt > 0 && now-t.UpdatedAt > int64(tunReconnectFor/time.Second) {
			// a side that never reports this configuration: failed, so the
			// automatic recovery applies it again (found on a real relay that
			// was not re-rendered after its exit node's agent came back)
			side := "نود خروجی"
			if rs == nil || rs.Version != t.ConfigVersion {
				side = "سرور ورودی"
			}
			u.Status, u.Error = store.TunFailed, side+" پیکربندی تانل را اعمال نکرد"
		}
		return u
	case !rs.Up || !es.Up:
		u.Status, u.Error = store.TunFailed, strings.TrimSpace("تانل روی نودها برقرار نشد "+rs.Error+" "+es.Error)
		return u
	}
	hsOK := rs.HandshakeAge >= 0 && rs.HandshakeAge <= tunHandshakeMax
	probeOK := rs.ProbeAt > 0 && now-rs.ProbeAt <= tunProbeMax && rs.Loss < tunLossFailed
	egressKnown := es.Egress != "" && now-es.EgressAt <= tunEgressMax
	h.EgressOK = egressKnown && ip.PublicIP != "" && es.Egress == ip.PublicIP
	switch {
	case hsOK && probeOK && h.EgressOK:
		u.Healthy = true
		switch {
		case rs.Loss >= tunLossDegraded:
			u.Status, u.Error = store.TunDegraded, fmt.Sprintf("اتلاف بسته %.0f٪", rs.Loss*100)
		case t.Status == store.TunFailed || t.Status == store.TunReconnecting || t.Status == store.TunUnreachable:
			u.Status = store.TunRecovering
		default:
			u.Status = store.TunActive
		}
		u.Activated = t.ActivatedAt == nil
	case hsOK && probeOK && egressKnown && !h.EgressOK:
		// the exit IP leaves from another address: never activate
		u.Status, u.Error = store.TunFailed, "IP خروجی واقعی ("+es.Egress+") با IP انتخاب‌شده یکسان نیست"
	case hsOK && probeOK:
		u.Status, u.Error = store.TunProvisioning, "در انتظار تأیید IP خروجی"
		if t.ActivatedAt != nil {
			u.Status = store.TunDegraded
		}
	default:
		msg := "دست‌دهی (Handshake) تانل برقرار نیست"
		if hsOK {
			msg = fmt.Sprintf("بسته‌های آزمایشی از تانل عبور نمی‌کنند (اتلاف %.0f٪)", rs.Loss*100)
		}
		u.Error = msg
		switch {
		case t.ActivatedAt == nil:
			u.Status = store.TunProvisioning
			if t.CheckedAt != nil && t.UpdatedAt > 0 && now-t.UpdatedAt > int64(tunReconnectFor/time.Second) {
				u.Status = store.TunFailed
			}
		case t.HealthyAt != nil && now-*t.HealthyAt <= int64(tunReconnectFor/time.Second):
			u.Status = store.TunReconnecting
		default:
			u.Status = store.TunFailed
		}
	}
	return u
}

// tunnelPeers returns the nodes on the other side of every tunnel of nodeID.
func (m *Manager) tunnelPeers(ctx context.Context, nodeID int64) []int64 {
	ts, err := m.S.ListTunnels(ctx)
	if err != nil {
		return nil
	}
	var out []int64
	for _, t := range ts {
		switch nodeID {
		case t.RelayNodeID:
			out = append(out, t.ExitNodeID)
		case t.ExitNodeID:
			out = append(out, t.RelayNodeID)
		}
	}
	return out
}

// tunnelHealth evaluates every tunnel after the node syncs.
func (m *Manager) tunnelHealth(ctx context.Context) {
	ts, err := m.S.ListTunnels(ctx)
	if err != nil || len(ts) == 0 {
		return
	}
	ns, err := m.S.ListNodes(ctx)
	if err != nil {
		return
	}
	nodes := map[int64]*store.Node{}
	for _, n := range ns {
		nodes[n.ID] = n
	}
	now := m.S.Now().Unix()
	for _, t := range ts {
		ip, _ := m.S.GetNodeIP(ctx, t.ExitIPID)
		u := EvaluateTunnel(t, nodes[t.RelayNodeID], nodes[t.ExitNodeID], ip, now)
		m.mu.Lock()
		skipped := m.tunSkipped[t.ID]
		m.mu.Unlock()
		if h, ok := u.Health.(*TunnelHealth); ok && skipped != "" {
			h.Skipped = skipped
		}
		m.S.UpdateTunnelHealth(ctx, t, u)
		if u.Activated {
			// strict mode starts now on the exit; subscriptions now point to the relay
			m.S.TunnelEvent(ctx, t.ID, "activated", "")
			m.S.BumpRevisions(ctx, []int64{t.ExitNodeID})
		}
		// auto recovery: a failed tunnel is applied again every 5 min
		if t.Enabled && u.Status == store.TunFailed {
			m.mu.Lock()
			if m.tunRecover == nil {
				m.tunRecover = map[int64]time.Time{}
			}
			last := m.tunRecover[t.ID]
			due := time.Since(last) >= tunRecoverEvery
			if due {
				m.tunRecover[t.ID] = time.Now()
			}
			m.mu.Unlock()
			if due && !last.IsZero() {
				m.S.BumpTunnel(ctx, t.ID, "auto_recover")
			}
		}
	}
}

// CheckTunnels evaluates the tunnels now (after a manual test).
func (m *Manager) CheckTunnels(ctx context.Context) {
	m.tunnelPorts(ctx)
	m.tunnelHealth(ctx)
}

// TunnelBench sends one benchmark step to a node's agent.
func (m *Manager) TunnelBench(ctx context.Context, n *store.Node, req contract.TunnelBenchRequest, out any) error {
	// "listen" may start the IPsec daemon (≤ 10 s); runs are asynchronous
	return m.call(ctx, n, "POST", "/v1/tunnel/bench", req, out, 60*time.Second)
}
