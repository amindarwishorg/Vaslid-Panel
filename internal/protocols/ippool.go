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

// IPView answers dedicated-IP questions for one render cycle.
type IPView struct {
	byID    map[int64]*store.NodeIP
	bind    map[[2]int64]int64         // (core, node) -> ip id
	owned   map[[2]int64]*store.NodeIP // (node, user) -> IP the user owns there
	byNode  map[int64][]*store.NodeIP  // node -> pool
	proto   map[int64]string           // core -> protocol
	capable map[int64]bool             // node -> agent supports the pool
	l2tp    map[int64]bool             // node -> agent serves L2TP on dedicated IPs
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
		byNode: map[int64][]*store.NodeIP{}, proto: map[int64]string{}, capable: map[int64]bool{}, l2tp: map[int64]bool{}}
	for _, n := range nodes {
		v.capable[n.ID] = NodeHasFeature(n, FeatureIPPool)
		v.l2tp[n.ID] = NodeHasFeature(n, FeatureL2TPPool)
	}
	for _, ip := range ips {
		v.byID[ip.ID] = ip
		v.byNode[ip.NodeID] = append(v.byNode[ip.NodeID], ip)
		if ip.OwnerUserID != nil {
			v.owned[[2]int64{ip.NodeID, *ip.OwnerUserID}] = ip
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

// active: the IP currently carries its owner's traffic.
func (v *IPView) active(ip *store.NodeIP) bool {
	return ip != nil && ip.Status == store.IPAssigned && ip.OwnerUserID != nil && v.capable[ip.NodeID]
}

// BoundIP returns the IP a core is bound to on a node (nil = shared).
func (v *IPView) BoundIP(coreID, nodeID int64) *store.NodeIP {
	if v == nil {
		return nil
	}
	if id, ok := v.bind[[2]int64{coreID, nodeID}]; ok {
		return v.byID[id]
	}
	return nil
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
//   - a core bound to an IP serves only that IP's owner, while the IP is
//     active;
//   - a user who owns an IP on the node is served only while that IP is
//     active (fail-closed: never through the node's shared address), and
//     on shared cores only for protocols with per-user egress.
func (v *IPView) MayUse(coreID, nodeID, userID int64) bool {
	if v == nil {
		return true
	}
	own := v.OwnedIP(nodeID, userID)
	if own != nil && !v.active(own) {
		return false
	}
	if b := v.BoundIP(coreID, nodeID); b != nil {
		return v.active(b) && *b.OwnerUserID == userID
	}
	if own != nil && !perUserEgress(v.proto[coreID]) {
		return false
	}
	return true
}

// poolSpec renders the node's IP pool for the agent.
func (sn *Snapshot) poolSpec(nodeID int64) *contract.IPPoolSpec {
	v := sn.IPs
	if v == nil || len(v.byNode[nodeID]) == 0 {
		return nil
	}
	spec := &contract.IPPoolSpec{IPs: []contract.PoolIP{}}
	ingress := map[int64][]string{}
	ipsec := map[int64]bool{}
	for _, c := range sn.Cores {
		for _, cn := range c.Nodes {
			if cn.NodeID != nodeID {
				continue
			}
			if cn.IPID != nil {
				if a, ok := Adapter(c.Protocol); ok {
					ingress[*cn.IPID] = append(ingress[*cn.IPID], a.Ports(c)...)
				}
			}
			switch c.Protocol {
			case contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP, contract.ProtoPPTP:
				// one shared daemon per node: the owner reaches it on its own
				// address; the agent checks the address at login/up
				for _, ip := range v.byNode[nodeID] {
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
	}
	for _, ip := range v.byNode[nodeID] {
		p := contract.PoolIP{ID: ip.ID, LocalIP: ip.LocalIP, PublicIP: ip.PublicIP, Active: v.active(ip), IPsec: ipsec[ip.ID]}
		if ip.OwnerUserID != nil {
			p.Owner = *ip.OwnerUserID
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
			if ip == nil || ip.OwnerUserID == nil || *ip.OwnerUserID != u.ID {
				continue
			}
			if h.Protocol == contract.ProtoL2TP && !v.l2tp[ip.NodeID] {
				continue // the node's agent serves L2TP only on its main address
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
