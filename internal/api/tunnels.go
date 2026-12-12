package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Relay tunnels (v1.4.0, docs/tunnel.md). Relays are nodes with role
// "relay" (added, installed and updated like nodes: POST /api/nodes with
// role, then the node SSH install); tunnels join a relay to one exit IP.

func (s *Server) tunnelRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/tunnels", need(auth.PermNodes, s.listTunnels))
	m.HandleFunc("POST /api/tunnels", need(auth.PermNodes, s.createTunnel))
	m.HandleFunc("PUT /api/tunnels/{id}", need(auth.PermNodes, s.updateTunnel))
	m.HandleFunc("DELETE /api/tunnels/{id}", need(auth.PermNodes, s.deleteTunnel))
	m.HandleFunc("POST /api/tunnels/{id}/enable", need(auth.PermNodes, s.tunnelOnOff(true)))
	m.HandleFunc("POST /api/tunnels/{id}/disable", need(auth.PermNodes, s.tunnelOnOff(false)))
	m.HandleFunc("POST /api/tunnels/{id}/rotate-keys", need(auth.PermNodes, s.rotateTunnelKeys))
	m.HandleFunc("POST /api/tunnels/{id}/restart", need(auth.PermNodes, s.restartTunnel))
	m.HandleFunc("POST /api/tunnels/{id}/test", need(auth.PermNodes, s.testTunnel))
	m.HandleFunc("GET /api/tunnels/{id}/events", need(auth.PermNodes, s.tunnelEvents))
	m.HandleFunc("POST /api/tunnels/benchmark", need(auth.PermNodes, s.benchmarkTunnel))
	m.HandleFunc("GET /api/tunnels/benchmark", need(auth.PermNodes, s.lastBenchmark))
	m.HandleFunc("PUT /api/nodes/{id}/role", need(auth.PermNodes, s.setNodeRole))
}

// echoIP answers the caller's address (the exit IP verification of the
// tunnels: an exit node asks it from the exit IP's local address). Public,
// rate limited, no headers trusted beyond the configured proxies.
func (s *Server) echoIP(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.limiter.allow("echo:"+limiterSource(ip), 60, time.Minute) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if net.ParseIP(ip) == nil {
		http.Error(w, "unknown", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(ip + "\n"))
}

// tunnelView is a tunnel as the panel shows it.
type tunnelView struct {
	*store.Tunnel
	RelayName  string `json:"relay_name"`
	RelayAddr  string `json:"relay_address"`
	ExitName   string `json:"exit_name"`
	ExitIP     string `json:"exit_ip"`
	ExitDomain string `json:"exit_domain"`
	ExitKind   string `json:"exit_kind"`
	Endpoint   string `json:"endpoint"`
	Routes     bool   `json:"routes"` // clients are sent to the relay now
	Cores      int    `json:"cores"`
	Hosts      int    `json:"hosts"`
	// NotCarried: protocols of the exit IP the engine cannot carry (their
	// hosts stay direct), e.g. IKEv2/XAuth/L2TP with the IPsec engine
	NotCarried []string `json:"not_carried"`
	// IPsecHeldBy (v1.5.0): the tunnel on the same relay address that
	// holds udp 500/4500. IKE has no port or name to tell exits apart, so
	// one relay address carries the IPsec clients of one exit only; this
	// tunnel's IKEv2/XAuth/L2TP stay direct.
	IPsecHeldBy string `json:"ipsec_held_by,omitempty"`
}

type relayView struct {
	ID           int64   `json:"id"`
	Name         string  `json:"name"`
	Address      string  `json:"address"`
	Status       string  `json:"status"`
	LastError    string  `json:"last_error"`
	AgentVersion string  `json:"agent_version"`
	Supported    bool    `json:"supported"` // agent runs tunnels
	Country      string  `json:"country"`
	CountryCode  string  `json:"country_code"`
	Provider     string  `json:"provider"`
	Tunnels      int     `json:"tunnels"`
	Conns        int     `json:"conns"`
	CPU          float64 `json:"cpu_percent"`
	MemUsed      uint64  `json:"mem_used"`
	MemTotal     uint64  `json:"mem_total"`
	RxRate       uint64  `json:"rx_rate"`
	TxRate       uint64  `json:"tx_rate"`
	Enrolled     bool    `json:"enrolled"`
	HasSSH       bool    `json:"has_ssh"`
	LastSeenAt   *int64  `json:"last_seen_at"`
}

func (s *Server) listTunnels(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ts, err := s.S.ListTunnels(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	nodes, err := s.S.ListNodes(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	byID := map[int64]*store.Node{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	cores, _ := s.S.ListCores(ctx, "")
	ipv, _ := protocols.LoadIPView(ctx, s.S, cores)
	hosts, _ := s.S.ListHosts(ctx, "")
	coreByID := map[int64]*store.Core{}
	for _, c := range cores {
		coreByID[c.ID] = c
	}
	out := []tunnelView{}
	relayTun := map[int64]int{}
	for _, t := range ts {
		protocols.MarkTunnelIPsecClients(t, byID[t.ExitNodeID])
		v := tunnelView{Tunnel: t}
		relayTun[t.RelayNodeID]++
		if n := byID[t.RelayNodeID]; n != nil {
			v.RelayName, v.RelayAddr = n.Name, n.Address
			v.Endpoint = protocols.TunnelEndpoint(t, n)
		}
		if n := byID[t.ExitNodeID]; n != nil {
			v.ExitName = n.Name
		}
		if ip, err := s.S.GetNodeIP(ctx, t.ExitIPID); err == nil {
			v.ExitIP, v.ExitDomain, v.ExitKind = ip.PublicIP, ip.Domain, ip.Kind
		}
		v.Routes = protocols.TunnelRoutes(t)
		v.NotCarried = protocols.TunnelNotCarried(t, cores, ipv, hosts)
		if v.NotCarried == nil {
			v.NotCarried = []string{}
		}
		seen := map[int64]bool{}
		for _, c := range cores {
			for _, cn := range c.Nodes {
				if cn.NodeID == t.ExitNodeID {
					if ip := ipv.EffectiveIP(c.ID, t.ExitNodeID); ip != nil && ip.ID == t.ExitIPID && !seen[c.ID] {
						seen[c.ID] = true
					}
				}
			}
		}
		v.IPsecHeldBy = ipsecHolder(t, ts, byID, cores, ipv, hosts)
		v.Cores = len(seen)
		for _, h := range hosts {
			if h.NodeID != nil && *h.NodeID == t.ExitNodeID && ((h.IPID != nil && *h.IPID == t.ExitIPID) || (h.IPID == nil && seen[h.CoreID])) {
				v.Hosts++
			}
		}
		out = append(out, v)
	}
	relays := []relayView{}
	for _, n := range nodes {
		if n.Role != "relay" {
			continue
		}
		rv := relayView{ID: n.ID, Name: n.Name, Address: n.Address, Status: n.Status, LastError: n.LastError, AgentVersion: n.AgentVersion,
			Supported: protocols.NodeHasFeature(n, contract.FeatureTunnel), Country: n.Country, CountryCode: n.CountryCode, Provider: n.Provider,
			Tunnels: relayTun[n.ID], Enrolled: n.Enrolled, HasSSH: n.HasSSH, LastSeenAt: n.LastSeenAt}
		var h contract.Status
		if json.Unmarshal(n.Health, &h) == nil {
			rv.CPU, rv.MemUsed, rv.MemTotal, rv.RxRate, rv.TxRate = h.System.CPUPercent, h.System.MemUsed, h.System.MemTotal, h.System.NetRxRate, h.System.NetTxRate
			for _, t := range h.Tunnels {
				rv.Conns += t.Conns
			}
		}
		relays = append(relays, rv)
	}
	writeJSON(w, 200, map[string]any{"tunnels": out, "relays": relays})
}

func tunnelErr(w http.ResponseWriter, err error) {
	var pc *store.TunnelPortConflict
	if errors.As(err, &pc) {
		writeErr(w, pc.AsValidation())
		return
	}
	writeErr(w, err)
}

func (s *Server) createTunnel(w http.ResponseWriter, r *http.Request) {
	var in store.TunnelInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	t, err := s.S.CreateTunnel(r.Context(), in)
	if err != nil {
		tunnelErr(w, err)
		return
	}
	s.audit(r, "tunnel_created", t.Name, t.Engine)
	writeJSON(w, 200, t)
}

func (s *Server) updateTunnel(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in store.TunnelInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	t, err := s.S.UpdateTunnel(r.Context(), id, in)
	if err != nil {
		tunnelErr(w, err)
		return
	}
	s.audit(r, "tunnel_updated", t.Name, t.Engine)
	s.Nodes.Trigger()
	writeJSON(w, 200, t)
}

func (s *Server) deleteTunnel(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	t, err := s.S.GetTunnel(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteTunnel(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "tunnel_deleted", t.Name, "")
	s.Nodes.Trigger()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) tunnelOnOff(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := pathID(r, "id")
		if err != nil {
			writeErr(w, err)
			return
		}
		if on {
			// the relay ports are worked out first: an exit IP whose ports
			// cannot be placed is refused before anything is applied
			if t, err := s.S.GetTunnel(r.Context(), id); err == nil && len(t.Ports) == 0 {
				if err := s.tunnelPrepare(r.Context(), t); err != nil {
					tunnelErr(w, err)
					return
				}
			}
		}
		t, err := s.S.SetTunnelEnabled(r.Context(), id, on)
		if err != nil {
			writeErr(w, err)
			return
		}
		kind := "tunnel_disabled"
		if on {
			kind = "tunnel_enabled"
		}
		s.audit(r, kind, t.Name, "")
		s.Nodes.Trigger()
		writeJSON(w, 200, t)
	}
}

// tunnelPrepare assigns the relay ports of a tunnel (also before the first
// enable, so a conflict is shown at once).
func (s *Server) tunnelPrepare(ctx context.Context, t *store.Tunnel) error {
	cores, err := s.S.ListCores(ctx, "")
	if err != nil {
		return err
	}
	ipv, err := protocols.LoadIPView(ctx, s.S, cores)
	if err != nil {
		return err
	}
	hosts, err := s.S.ListHosts(ctx, "")
	if err != nil {
		return err
	}
	relay, err := s.S.GetNode(ctx, t.RelayNodeID)
	if err != nil {
		return err
	}
	if exit, err := s.S.GetNode(ctx, t.ExitNodeID); err == nil {
		protocols.MarkTunnelIPsecClients(t, exit)
	}
	ingress := protocols.RelayIngressIP(t, relay)
	if ingress == "" {
		return &store.ValidationError{Msg: "آدرس ورودی سرور Relay هنوز معلوم نیست (سرور باید آنلاین باشد یا IP ورودی را وارد کنید)"}
	}
	want := protocols.TunnelExitPorts(t, cores, ipv, hosts)
	if len(want) == 0 {
		return &store.ValidationError{Msg: "این IP خروجی هیچ هسته فعالی ندارد؛ ابتدا برای این IP هسته بسازید"}
	}
	used, err := s.S.RelayPortsInUse(ctx, t.RelayNodeID, t.ID, ingress)
	if err != nil {
		return err
	}
	used["22/tcp"] = true
	used[strconv.Itoa(relay.AgentPort)+"/tcp"] = true
	got, _ := protocols.AssignTunnelPorts(want, t.Ports, used)
	if len(got) == 0 {
		return &store.ValidationError{Msg: "هیچ پورت آزادی روی سرور ورودی برای این IP نماند"}
	}
	_, err = s.S.SetTunnelPorts(ctx, t, ingress, got)
	return err
}

func (s *Server) rotateTunnelKeys(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.RotateTunnelKeys(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "tunnel_keys_rotated", strconv.FormatInt(id, 10), "")
	s.Nodes.Trigger()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) restartTunnel(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.BumpTunnel(r.Context(), id, "restart"); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "tunnel_restarted", strconv.FormatInt(id, 10), "")
	s.Nodes.Trigger()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// testTunnel syncs both nodes now and returns the tunnel after a fresh check.
func (s *Server) testTunnel(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	t, err := s.S.GetTunnel(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	s.Nodes.SyncNow(ctx, t.RelayNodeID)
	s.Nodes.SyncNow(ctx, t.ExitNodeID)
	s.Nodes.CheckTunnels(ctx)
	t, _ = s.S.GetTunnel(r.Context(), id)
	writeJSON(w, 200, t)
}

func (s *Server) tunnelEvents(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	ev, err := s.S.TunnelEvents(r.Context(), id, 200)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"events": ev})
}

func (s *Server) setNodeRole(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.SetNodeRole(r.Context(), id, in.Role); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "node_role", strconv.FormatInt(id, 10), in.Role)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ipsecHolder: the name of another tunnel on t's relay address that holds
// udp 500 when t wants it but has not got it ("" otherwise).
func ipsecHolder(t *store.Tunnel, all []*store.Tunnel, nodes map[int64]*store.Node, cores []*store.Core, ipv *protocols.IPView, hosts []*store.Host) string {
	has := func(x *store.Tunnel) bool {
		for _, p := range x.Ports {
			if p.Proto == "udp" && p.IngressPort == 500 {
				return true
			}
		}
		return false
	}
	if !t.Enabled || has(t) {
		return ""
	}
	wants := false
	for _, p := range protocols.TunnelExitPorts(t, cores, ipv, hosts) {
		wants = wants || p.Kind == "ipsec"
	}
	if !wants {
		return ""
	}
	in := protocols.RelayIngressIP(t, nodes[t.RelayNodeID])
	for _, u := range all {
		if u.ID != t.ID && u.Enabled && u.RelayNodeID == t.RelayNodeID && has(u) && protocols.RelayIngressIP(u, nodes[u.RelayNodeID]) == in {
			return u.Name
		}
	}
	return ""
}
