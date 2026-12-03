package protocols

import (
	"context"
	"encoding/json"
	"sort"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// FeatureIPPool is the agent capability required for dedicated IPs. A node
// whose agent does not report it never gets a dedicated owner: an older
// agent would ignore the pool and send the owner's traffic out of the
// node's shared address.
const FeatureIPPool = "ippool"

// FeatureL2TPPool (v1.0.2 agents): one xl2tpd per dedicated address, so an
// owner dials L2TP/IPsec on its own IP. Older agents serve L2TP only on the
// node's main address (port 1701 is never opened on their dedicated IPs).
const FeatureL2TPPool = "l2tp-pool"

// FeatureSharedMainListen (v1.0.2 agents): a shared Xray/Hysteria2 core may
// use the same port as a core bound to a dedicated IP (the agent moves the
// shared listener to the main address).
const FeatureSharedMainListen = "shared-main-listen"

// FeatureIPAccess (v1.1.0 agents): selected and public IPs (several users
// share one pool address; contract.PoolIP.Access). Older agents only know
// dedicated IPs: shared IPs are never activated on them.
const FeatureIPAccess = "ip-access"

// FeatureIPCores (v1.2.0 agents): independent IPsec cores per address,
// the main IP as a pool entity and egress by endpoint (contract.FeatureIPCores).
const FeatureIPCores = contract.FeatureIPCores

// IPView answers dedicated-IP questions for one render cycle.
type IPView struct {
	byID    map[int64]*store.NodeIP
	bind    map[[2]int64]int64         // (core, node) -> ip id
	owned   map[[2]int64]*store.NodeIP // (node, user) -> pool IP the user owns there (not the main IP)
	byNode  map[int64][]*store.NodeIP  // node -> pool
	proto   map[int64]string           // core -> protocol
	capable map[int64]bool             // node -> agent supports the pool
	l2tp    map[int64]bool             // node -> agent serves L2TP on dedicated IPs
	access  map[int64]bool             // node -> agent supports selected/public IPs
	// v1.2.0
	ipCores  map[int64]bool          // node -> agent has independent IP cores
	endpoint map[int64]bool          // node -> egress by endpoint (ip-cores, not owner_egress)
	main     map[int64]*store.NodeIP // node -> its main IP row (nil: not registered)
}

// LoadIPView reads the pools, the core bindings and the node capabilities.
func LoadIPView(ctx context.Context, s *store.Store, cores []*store.Core) (*IPView, error) {
	ips, err := s.ListNodeIPs(ctx, 0)
	if err != nil {
		return nil, err
	}
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	v := &IPView{byID: map[int64]*store.NodeIP{}, bind: map[[2]int64]int64{}, owned: map[[2]int64]*store.NodeIP{},
		byNode: map[int64][]*store.NodeIP{}, proto: map[int64]string{}, capable: map[int64]bool{}, l2tp: map[int64]bool{}, access: map[int64]bool{},
		ipCores: map[int64]bool{}, endpoint: map[int64]bool{}, main: map[int64]*store.NodeIP{}}
	for _, n := range nodes {
		v.capable[n.ID] = NodeHasFeature(n, FeatureIPPool)
		v.l2tp[n.ID] = NodeHasFeature(n, FeatureL2TPPool)
		v.access[n.ID] = NodeHasFeature(n, FeatureIPAccess)
		v.ipCores[n.ID] = NodeHasFeature(n, FeatureIPCores)
		v.endpoint[n.ID] = v.ipCores[n.ID] && !n.OwnerEgress
	}
	for _, ip := range ips {
		v.byID[ip.ID] = ip
		v.byNode[ip.NodeID] = append(v.byNode[ip.NodeID], ip)
		if ip.IsMain() {
			v.main[ip.NodeID] = ip
		}
		// ownership of the main IP is not pool ownership: outside the
		// endpoint model the main address is the node's shared source, and
		// its mode limits the node-wide cores instead (MayUse)
		if ip.OwnerUserID != nil && ip.Access == store.IPAccessDedicated && !ip.IsMain() {
			k := [2]int64{ip.NodeID, *ip.OwnerUserID}
			if v.owned[k] == nil || ip.ID < v.owned[k].ID {
				v.owned[k] = ip
			}
		}
	}
	for _, c := range cores {
		v.proto[c.ID] = c.Protocol
		for _, cn := range c.Nodes {
			if cn.IPID != nil {
				v.bind[[2]int64{c.ID, cn.NodeID}] = *cn.IPID
			}
		}
	}
	return v, nil
}

// NodeHasFeature reports whether the node's agent announced a capability.
func NodeHasFeature(n *store.Node, f string) bool {
	var h struct {
		Features []string `json:"features"`
	}
	if len(n.Health) == 0 || json.Unmarshal(n.Health, &h) != nil {
		return false
	}
	for _, x := range h.Features {
		if x == f {
			return true
		}
	}
	return false
}

// shared: a selected or public pool IP (several users).
func shared(ip *store.NodeIP) bool {
	return ip.Access == store.IPAccessSelected || ip.Access == store.IPAccessPublic
}

// Endpoint reports whether a node uses the v1.2.0 model: every IP (the
// main one included) independent, a session leaves from the IP it reached.
func (v *IPView) Endpoint(nodeID int64) bool { return v != nil && v.endpoint[nodeID] }

// IPCores reports whether the node's agent runs independent IP cores.
func (v *IPView) IPCores(nodeID int64) bool { return v != nil && v.ipCores[nodeID] }

// MainIP returns the node's main IP row (nil if not registered).
func (v *IPView) MainIP(nodeID int64) *store.NodeIP {
	if v == nil {
		return nil
	}
	return v.main[nodeID]
}

// active: the IP currently carries its users' traffic: a dedicated IP with
// an owner, or a selected/public IP on an agent that supports them. The
// node's main address: always in the pre-v1.2.0 model (shared by
// everyone); in the endpoint model like any other IP.
func (v *IPView) active(ip *store.NodeIP) bool {
	if ip == nil {
		return false
	}
	if ip.IsMain() && !v.endpoint[ip.NodeID] {
		return false // not a pool address: see EffectiveIP/MayUse
	}
	if ip.Status != store.IPAssigned || !v.capable[ip.NodeID] {
		return false
	}
	if shared(ip) {
		return v.access[ip.NodeID]
	}
	return ip.OwnerUserID != nil
}

// allows: may the user use the IP (access mode; status not considered)?
// Public IPs are for every user except owners of a dedicated IP on the
// node (they always leave from their own address).
func (v *IPView) allows(ip *store.NodeIP, userID int64) bool {
	if v.endpoint[ip.NodeID] {
		return ip.Allows(userID) // v1.2.0: owners of other IPs use public IPs too
	}
	if ip.Access == store.IPAccessPublic {
		return v.OwnedIP(ip.NodeID, userID) == nil
	}
	return ip.Allows(userID)
}

// EffectiveIP is the IP a core serves on a node in the endpoint model: the
// IP it is bound to, else the node's main IP (nil: no main IP registered,
// the core is public as before).
func (v *IPView) EffectiveIP(coreID, nodeID int64) *store.NodeIP {
	if v == nil {
		return nil
	}
	if id, ok := v.bind[[2]int64{coreID, nodeID}]; ok {
		if ip := v.byID[id]; ip != nil {
			return ip
		}
	}
	return v.main[nodeID]
}

// BoundIP returns the IP a core is bound to on a node (nil = shared).
func (v *IPView) BoundIP(coreID, nodeID int64) *store.NodeIP {
	if v == nil {
		return nil
	}
	if id, ok := v.bind[[2]int64{coreID, nodeID}]; ok {
		if ip := v.byID[id]; ip != nil && !ip.IsMain() {
			return ip
		}
	}
	return nil // shared core (or bound to the main address: the same)
}

// OwnedIP returns the IP a user owns on a node (any status), or nil.
func (v *IPView) OwnedIP(nodeID, userID int64) *store.NodeIP {
	if v == nil {
		return nil
	}
	return v.owned[[2]int64{nodeID, userID}]
}

// perUserEgress: protocols whose traffic the node can send out of a
// per-user address on a shared core (xray per-user outbound, kernel SNAT of
// the user's tunnel address). A shared Hysteria2 core has one outbound for
// all users, so a dedicated user is only served by a core bound to its IP.
func perUserEgress(proto string) bool { return proto != contract.ProtoHysteria2 }

// MayUse applies dedicated-IP ownership to an otherwise authorized
// (user, core, node):
//   - a core bound to an IP serves only the users the IP allows (its
//     owner; the selected users; everyone but dedicated owners if public),
//     while the IP is active;
//   - a user who owns an IP on the node is served only while that IP is
//     active (fail-closed: never through the node's shared address), and
//     on shared cores only for protocols with per-user egress.
//
// In the endpoint model (v1.2.0) it is simply: the core's IP (bound IP or
// the node's main IP) is in service and its mode allows the user. A user's
// dedicated IPs never hold it off other IPs.
//
// Outside the endpoint model a main IP that is not public (only possible
// when the node's agent was downgraded after the main IP got a v1.2.0 mode)
// keeps its mode on the node-wide cores, which leave from the main
// address: its owner or members only, nobody while it is free or disabled
// (fail-closed: never served to a user the main IP excludes).
func (v *IPView) MayUse(coreID, nodeID, userID int64) bool {
	if v == nil {
		return true
	}
	if v.endpoint[nodeID] {
		ip := v.EffectiveIP(coreID, nodeID)
		if ip == nil {
			return true
		}
		return v.active(ip) && v.allows(ip, userID)
	}
	own := v.OwnedIP(nodeID, userID)
	if own != nil && !v.active(own) {
		return false
	}
	// an old agent serves IPsec as one connection per kind on every
	// address (legacyStrongSwan): a user it would send out of a main IP
	// that excludes the user gets no IPsec core there at all (no link)
	if isIPsecProto(v.proto[coreID]) && !v.ipCores[nodeID] && !v.LegacyUnionAllows(nodeID, userID) {
		return false
	}
	if b := v.BoundIP(coreID, nodeID); b != nil {
		return v.active(b) && v.allows(b, userID)
	}
	if m := v.main[nodeID]; m != nil && !(m.Access == store.IPAccessPublic && m.Status == store.IPAssigned) {
		if m.Status != store.IPAssigned || !m.Allows(userID) {
			return false
		}
	}
	if own != nil && !perUserEgress(v.proto[coreID]) {
		return false
	}
	return true
}

func isIPsecProto(p string) bool {
	return p == contract.ProtoIKEv2 || p == contract.ProtoIPsec || p == contract.ProtoL2TP
}

// LegacyUnionAllows: may an old agent's union IPsec connection (one per
// kind, on every address) serve the user? Such an agent sends a user out
// of its own active dedicated pool IP, everyone else out of the main
// address; with a main IP that is not public (a v1.2.0 mode kept after an
// agent downgrade) only the users that mode allows may leave from it.
func (v *IPView) LegacyUnionAllows(nodeID, userID int64) bool {
	if v == nil {
		return true
	}
	if own := v.OwnedIP(nodeID, userID); own != nil && v.active(own) {
		return true
	}
	m := v.main[nodeID]
	if m == nil || (m.Access == store.IPAccessPublic && m.Status == store.IPAssigned) {
		return true
	}
	return m.Status == store.IPAssigned && m.Allows(userID)
}

// poolSpec renders the node's IP pool for the agent.
func (sn *Snapshot) poolSpec(nodeID int64) *contract.IPPoolSpec {
	v := sn.IPs
	if v == nil {
		return nil
	}
	endpoint := v.endpoint[nodeID]
	var pool []*store.NodeIP
	for _, ip := range v.byNode[nodeID] {
		// the main address is the shared source; in the endpoint model it is
		// also an entity with its own mode (PoolIP.Main, never filtered)
		if !ip.IsMain() || endpoint {
			pool = append(pool, ip)
		}
	}
	if len(pool) == 0 || endpoint && len(pool) == 1 && pool[0].IsMain() && pool[0].Access == store.IPAccessPublic && pool[0].Status == store.IPAssigned {
		return nil // only a public main IP: nothing for the agent to enforce
	}
	spec := &contract.IPPoolSpec{IPs: []contract.PoolIP{}, EndpointEgress: endpoint}
	ingress := map[int64][]string{}
	ipsec := map[int64]bool{}
	for _, c := range sn.Cores {
		for _, cn := range c.Nodes {
			if cn.NodeID != nodeID {
				continue
			}
			isIPsec := c.Protocol == contract.ProtoIKEv2 || c.Protocol == contract.ProtoIPsec || c.Protocol == contract.ProtoL2TP
			if cn.IPID != nil {
				if a, ok := Adapter(c.Protocol); ok {
					ingress[*cn.IPID] = append(ingress[*cn.IPID], a.Ports(c)...)
				}
				if isIPsec && v.ipCores[nodeID] {
					ipsec[*cn.IPID] = true
				}
			}
			if !isIPsec || v.ipCores[nodeID] {
				continue // v1.2.0 agents: an IPsec core answers on its own IP only
			}
			// older agents: one shared daemon per node; the owner reaches it
			// on its own address; the agent checks the address at login/up
			for _, ip := range pool {
				ipsec[ip.ID] = true
				if a, ok := Adapter(c.Protocol); ok {
					for _, p := range a.Ports(c) {
						// L2TP on a dedicated address needs the agent's
						// per-address xl2tpd (v1.0.2); an older agent's
						// shared xl2tpd sends from the main address, so a
						// session on a dedicated address never came up
						if p != "1701/udp" || v.l2tp[nodeID] {
							ingress[ip.ID] = append(ingress[ip.ID], p)
						}
					}
				}
			}
		}
	}
	if m := v.main[nodeID]; endpoint && m != nil {
		// node-wide cores answer on the main address
		for _, c := range sn.Cores {
			for _, cn := range c.Nodes {
				if cn.NodeID == nodeID && cn.IPID == nil {
					if a, ok := Adapter(c.Protocol); ok {
						ingress[m.ID] = append(ingress[m.ID], a.Ports(c)...)
					}
					if c.Protocol == contract.ProtoIKEv2 || c.Protocol == contract.ProtoIPsec || c.Protocol == contract.ProtoL2TP {
						ipsec[m.ID] = true
					}
				}
			}
		}
	}
	for _, ip := range pool {
		p := contract.PoolIP{ID: ip.ID, LocalIP: ip.LocalIP, PublicIP: ip.PublicIP, Active: v.active(ip), IPsec: ipsec[ip.ID], Main: ip.IsMain()}
		if ip.OwnerUserID != nil && !shared(ip) {
			p.Owner = *ip.OwnerUserID
		}
		if shared(ip) && v.access[nodeID] {
			p.Access = ip.Access
			if ip.Access == store.IPAccessSelected {
				p.Users = append([]int64{}, ip.UserIDs...)
				sort.Slice(p.Users, func(i, j int) bool { return p.Users[i] < p.Users[j] })
			}
		}
		ports := uniqStrings(ingress[ip.ID])
		sort.Strings(ports)
		p.Ingress = ports
		spec.IPs = append(spec.IPs, p)
	}
	return spec
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// FilterHosts keeps the hosts (already allowed by the access rule) the user
// may really use, with the same dedicated-IP rules the node state applies,
// so a subscription never lists a link the data plane would refuse:
//   - a host of a dedicated IP only for that IP's owner;
//   - a host on a node only if the user may use the core there (MayUse);
//     a host for all nodes of its core if the user may use it on one;
//   - an automatic host only once its core was applied on the node.
func (v *IPView) FilterHosts(u *store.User, hosts []*store.Host, cores map[int64]*store.Core) []*store.Host {
	out := []*store.Host{}
	for _, h := range hosts {
		if h.IPID != nil && v != nil {
			ip := v.byID[*h.IPID]
			if ip == nil {
				continue
			}
			if v.endpoint[ip.NodeID] {
				if !v.active(ip) || !v.allows(ip, u.ID) {
					continue
				}
			} else if !ip.IsMain() {
				if !v.active(ip) && shared(ip) || !v.allows(ip, u.ID) {
					continue
				}
				if h.Protocol == contract.ProtoL2TP && !v.l2tp[ip.NodeID] {
					continue // the node's agent serves L2TP only on its main address
				}
			}
		}
		c := cores[h.CoreID]
		if c == nil {
			continue
		}
		ok, matched := false, false
		for _, cn := range c.Nodes {
			if h.NodeID != nil && cn.NodeID != *h.NodeID {
				continue
			}
			matched = true
			if h.Origin == "auto" && cn.Status == "pending" {
				continue
			}
			if v.MayUse(c.ID, cn.NodeID, u.ID) {
				ok = true
				break
			}
		}
		if !matched && h.Origin != "auto" {
			ok = true // v1.0.0: a manual host of an inactive core is still listed
		}
		if ok {
			out = append(out, h)
		}
	}
	return out
}
