package protocols

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Automatic hosts.
//
// When a core is activated on a node (or an inbound is added to an active
// xray core, or the core is bound to a dedicated IP), the panel creates the
// hosts clients need: one per xray inbound, one per other core, and for the
// shared IPsec/PPP daemons one per pool IP of the node. They are created
// Ungrouped (usable by nobody) until the admin makes them Public or assigns
// them to groups: creating a host never grants access.
//
// Idempotent: every automatic host has a unique auto_key (core, node,
// inbound, IP); the unique index makes a concurrent second insert fail
// harmlessly, and reconciles are serialized in-process. A host the admin
// edited (customized) is never rewritten. A host whose activation is gone is
// removed only if it is unedited and grants nothing; otherwise it stays
// (state "error") so access the admin configured is not lost silently, and
// comes back to "ready" if the core is activated there again.

var autoMu sync.Mutex

type autoWant struct {
	key  string
	host store.Host
}

func autoKey(core, node, inbound, ip int64) string {
	return fmt.Sprintf("c%d:n%d:i%d:ip%d", core, node, inbound, ip)
}

func isDomain(a string) bool {
	return net.ParseIP(strings.Trim(a, "[]")) == nil && strings.Contains(a, ".")
}

// desiredAutoHosts lists the automatic hosts one core needs.
func desiredAutoHosts(c *store.Core, nodes map[int64]*store.Node, pool map[int64][]*store.NodeIP) []autoWant {
	var out []autoWant
	for _, cn := range c.Nodes {
		n := nodes[cn.NodeID]
		if n == nil {
			continue
		}
		nodeID := n.ID
		type target struct {
			addr string
			ip   *store.NodeIP
		}
		var targets []target
		switch {
		case cn.IPID != nil:
			for _, ip := range pool[n.ID] {
				if ip.ID == *cn.IPID {
					targets = append(targets, target{firstNonEmptyStr(ip.Domain, ip.PublicIP), ip})
				}
			}
		default:
			targets = append(targets, target{addr: n.Address})
			if (c.Protocol == contract.ProtoIKEv2 || c.Protocol == contract.ProtoIPsec || c.Protocol == contract.ProtoL2TP) && !NodeHasFeature(n, FeatureIPCores) {
				// agents before v1.2.0: each pool IP's owner dials its own
				// address of one shared daemon per node (IKEv2/XAuth check
				// the dialed address at login) or, for L2TP, one xl2tpd per
				// dedicated address (v1.0.2 agents; FilterHosts hides these
				// hosts on older ones). v1.2.0 agents: an IPsec core serves
				// only its own IP (one core per IP), like every other core.
				for _, ip := range pool[n.ID] {
					if ip.Status != store.IPDisabled && !ip.IsMain() {
						targets = append(targets, target{firstNonEmptyStr(ip.Domain, ip.PublicIP), ip})
					}
				}
			}
		}
		for _, t := range targets {
			var ipID int64
			var ipPtr *int64
			suffix := ""
			if t.ip != nil {
				ipID = t.ip.ID
				v := t.ip.ID
				ipPtr = &v
				suffix = " · " + t.ip.PublicIP
			}
			if c.Protocol == contract.ProtoXray {
				for _, ib := range c.Inbounds {
					ibID := ib.ID
					h := store.Host{Remark: n.Name + " · " + ib.Tag + suffix, Address: t.addr, Protocol: ib.Protocol, CoreID: c.ID,
						InboundID: &ibID, NodeID: &nodeID, IPID: ipPtr}
					// A TLS inbound with Let's Encrypt certificates: the node
					// obtains the certificate for its own domain (the host
					// SNI), so the link and the certificate always match.
					if ib.Security == "tls" && ib.Config.TLSMode == "acme" && isDomain(t.addr) {
						h.SNI = t.addr
					}
					out = append(out, autoWant{autoKey(c.ID, n.ID, ib.ID, ipID), h})
				}
				continue
			}
			h := store.Host{Remark: n.Name + " · " + c.Name + suffix, Address: t.addr, Protocol: c.Protocol, CoreID: c.ID, NodeID: &nodeID, IPID: ipPtr}
			out = append(out, autoWant{autoKey(c.ID, n.ID, 0, ipID), h})
		}
	}
	return out
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// AutoHostResult summarizes a reconcile.
type AutoHostResult struct {
	Created, Updated, Removed, Kept int
}

// SyncAutoHosts reconciles the automatic hosts of the given cores (nil =
// every core). create=false only updates/removes existing automatic hosts
// (used after node edits, so cores activated before v1.0.1 do not get new
// hosts the admin never asked for).
func SyncAutoHosts(ctx context.Context, s *store.Store, coreIDs []int64, create bool) (AutoHostResult, error) {
	autoMu.Lock()
	defer autoMu.Unlock()
	var res AutoHostResult
	cores, err := s.ListCores(ctx, "")
	if err != nil {
		return res, err
	}
	nodeList, err := s.ListNodes(ctx)
	if err != nil {
		return res, err
	}
	ips, err := s.ListNodeIPs(ctx, 0)
	if err != nil {
		return res, err
	}
	hosts, err := s.ListHosts(ctx, "")
	if err != nil {
		return res, err
	}
	nodes := map[int64]*store.Node{}
	for _, n := range nodeList {
		nodes[n.ID] = n
	}
	pool := map[int64][]*store.NodeIP{}
	for _, ip := range ips {
		pool[ip.NodeID] = append(pool[ip.NodeID], ip)
	}
	want := map[int64]bool{}
	for _, id := range coreIDs {
		want[id] = true
	}
	existing := map[string]*store.Host{}
	for _, h := range hosts {
		if h.Origin == "auto" && h.AutoKey != "" {
			existing[h.AutoKey] = h
		}
	}
	for _, c := range cores {
		if coreIDs != nil && !want[c.ID] {
			continue
		}
		seen := map[string]bool{}
		for _, w := range desiredAutoHosts(c, nodes, pool) {
			seen[w.key] = true
			h := w.host
			if old := existing[w.key]; old != nil {
				if old.Customized || store.SameHostSettings(old, &h) {
					continue
				}
				// keep the admin's access, state and order; refresh the rest
				h.ID, h.Public, h.GroupIDs, h.Disabled, h.Sort = old.ID, old.Public, nil, old.Disabled, old.Sort
				h.Origin, h.AutoKey = "auto", old.AutoKey
				h.Port, h.ALPN, h.Fingerprint, h.Path, h.HostHeader, h.Security = old.Port, old.ALPN, old.Fingerprint, old.Path, old.HostHeader, old.Security
				h.FragmentEnabled, h.FragmentLength, h.FragmentInterval, h.FragmentPackets = old.FragmentEnabled, old.FragmentLength, old.FragmentInterval, old.FragmentPackets
				if store.SameHostSettings(old, &h) {
					continue
				}
				if _, err := s.SaveHost(ctx, &h); err != nil {
					return res, err
				}
				res.Updated++
				continue
			}
			if !create {
				continue
			}
			h.Origin, h.AutoKey = "auto", w.key
			if _, err := s.SaveHost(ctx, &h); err != nil {
				if err == store.ErrConflict { // created concurrently (other process)
					continue
				}
				return res, err
			}
			res.Created++
		}
		// automatic hosts of this core that are no longer wanted
		prefix := fmt.Sprintf("c%d:", c.ID)
		for k, h := range existing {
			if !strings.HasPrefix(k, prefix) || seen[k] {
				continue
			}
			if !h.Customized && h.Access() == store.AccessUngrouped {
				if err := s.DeleteHost(ctx, h.ID); err == nil {
					res.Removed++
				}
				continue
			}
			res.Kept++
		}
	}
	return res, nil
}
