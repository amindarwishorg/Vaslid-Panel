package protocols

import (
	"encoding/json"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// IP readiness (v1.6.0, V-13): one state per pool address that says what an
// admin adding an IP to an online node waits for. "discovered" addresses
// are the discovery list (not yet in the pool), so they never appear here.
const (
	ReadyConfiguring = "configuring"         // node has not applied the change yet
	ReadyCertPending = "certificate_pending" // Let's Encrypt order in progress
	ReadyReady       = "ready"               // on the node, no core uses it yet
	ReadyOnline      = "online"              // cores serve on it
	ReadyError       = "error"
	ReadyDisabled    = "disabled"
)

// IPReadiness is the state of one pool address and its detail (an error).
type IPReadiness struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

type nodeHealth struct {
	IPs   []contract.IPObservation `json:"ips"`
	Certs []contract.CertStatus    `json:"certs"`
}

// IPReadinessOf computes the readiness of the addresses of node n.
// nodeWide: the node has cores on its shared addresses (they serve on the
// main address too).
func IPReadinessOf(n *store.Node, ips []*store.NodeIP, nodeWide bool) map[int64]IPReadiness {
	var h nodeHealth
	if len(n.Health) > 0 {
		json.Unmarshal(n.Health, &h)
	}
	obs := map[string]contract.IPObservation{}
	for _, o := range h.IPs {
		obs[o.LocalIP] = o
	}
	certs := map[string]contract.CertStatus{}
	for _, c := range h.Certs {
		if c.RSA { // the ECDSA (TLS inbound) certificate decides
			if _, ok := certs[c.Domain]; ok {
				continue
			}
		}
		certs[strings.ToLower(c.Domain)] = c
	}
	out := map[int64]IPReadiness{}
	for _, ip := range ips {
		r := readiness(n, ip, obs, certs)
		if r.State == ReadyReady && nodeWide && ip.Kind == "primary" {
			r.State = ReadyOnline
		}
		out[ip.ID] = r
	}
	return out
}

func readiness(n *store.Node, ip *store.NodeIP, obs map[string]contract.IPObservation, certs map[string]contract.CertStatus) IPReadiness {
	switch {
	case ip.Status == store.IPDisabled:
		return IPReadiness{State: ReadyDisabled}
	case ip.Status == store.IPError:
		return IPReadiness{State: ReadyError, Detail: ip.LastError}
	case ip.OSState == "missing":
		return IPReadiness{State: ReadyError, Detail: "local address not configured on the node"}
	}
	if o, ok := obs[ip.LocalIP]; ok && o.Error != "" {
		return IPReadiness{State: ReadyError, Detail: o.Error}
	}
	if n.Status == "offline" {
		return IPReadiness{State: ReadyError, Detail: "node offline"}
	}
	if ip.Status == store.IPProvisioning || ip.Status == store.IPReleasing || n.AppliedRevision < n.DesiredRevision {
		return IPReadiness{State: ReadyConfiguring}
	}
	if d := strings.ToLower(ip.Domain); d != "" {
		if c, ok := certs[d]; ok {
			switch c.State {
			case "pending":
				return IPReadiness{State: ReadyCertPending}
			case "failed":
				return IPReadiness{State: ReadyError, Detail: "certificate: " + c.Error}
			}
		}
	}
	if len(ip.CoreIDs) > 0 {
		return IPReadiness{State: ReadyOnline}
	}
	return IPReadiness{State: ReadyReady}
}
