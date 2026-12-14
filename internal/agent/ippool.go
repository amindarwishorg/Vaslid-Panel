package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// IP pool on the node (docs/ip-pool.md).
//
// The panel sends the node's dedicated IPs (contract.IPPoolSpec): local
// address, owner, active. The agent guarantees, per protocol:
//   - egress: an owner's traffic leaves from its own address and nobody
//     else's does — xray: per-user outbound with sendThrough; WireGuard:
//     SNAT of the peer's fixed tunnel address; IKEv2/XAuth/L2TP/PPTP: SNAT of
//     the session's address, installed when the session comes up;
//     Hysteria2: only cores bound to the owner's address serve it (listen
//     and outbound on that address).
//   - fail-closed: while a pool is active, IPsec/PPP addresses the agent has
//     not mapped yet are dropped, and owners of inactive IPs are dropped;
//     an address the agent cannot configure is reported (the panel then
//     holds the owner off the node).
//   - ingress: a dedicated address accepts only its owner's cores (and the
//     IPsec/PPP daemons, where the agent checks the user against the dialed
//     address at login).

// FeatureIPPool is announced in the status (panel: protocols.FeatureIPPool).
const FeatureIPPool = "ippool"

// FeatureL2TPPool: one xl2tpd per dedicated address (panel:
// protocols.FeatureL2TPPool).
const FeatureL2TPPool = "l2tp-pool"

// FeatureSharedMainListen: a shared Xray/Hysteria2 listener moves to the
// node's main address when a core bound to a dedicated IP uses the same port
// (panel: protocols.FeatureSharedMainListen), so e.g. 443 serves both.
const FeatureSharedMainListen = "shared-main-listen"

// FeatureIPAccess: selected and public pool IPs (contract.PoolIP.Access;
// panel: protocols.FeatureIPAccess).
const FeatureIPAccess = "ip-access"

// Client pools of the shared IPsec/PPP daemons (protocols/render.go).
var strictPools = []string{"10.73.0.0/16", "10.72.0.0/16", "10.71.0.0/16", "10.74.0.0/22"}

// poolInfo is the pool of the applied state, derived once per apply.
//
// v1.2.0 (IPPoolSpec.EndpointEgress): every session leaves from the
// address it reached; ownership only decides who may use an address. The
// node's main address can be a pool address too (PoolIP.Main): its
// management plane is never filtered, its VPN users are restricted like on
// every other address. Without EndpointEgress (older panels, or nodes kept
// in the v1.1.0 model) an owner of a dedicated IP leaves from it on every
// core of the node (ownerLocal) and is held off the node while that IP is
// out of service (blocked).
type poolInfo struct {
	endpoint   bool             // v1.2.0 endpoint egress
	mainLocal  string           // the main address when managed as a pool address
	active     bool             // at least one IP has an owner or is shared and active
	ownerLocal map[int64]string // owner -> local address (IP active)
	blocked    map[int64]bool   // owners of inactive IPs: no traffic at all
	ownerOf    map[string]int64 // local address -> owner (any state)
	// v1.1.0: selected/public addresses (any state) and the ones in service
	shared     map[string]contract.PoolIP
	sharedLive map[string]bool
	dedLive    map[string]bool // endpoint model: dedicated addresses in service
	pool       map[string]bool // every pool address (not the main one)
	ips        []contract.PoolIP
}

// isOwner: uid owns a dedicated IP on the node (any state). In the
// endpoint model owners are ordinary users of public addresses.
func (p poolInfo) isOwner(uid int64) bool {
	if p.endpoint {
		return false
	}
	for _, o := range p.ownerOf {
		if o == uid {
			return true
		}
	}
	return false
}

// sessionEgress decides a tunnel session of uid that dialed the node
// address local: where its traffic leaves from, or refused (ok false):
//   - a dedicated address: only its owner, from that address;
//   - a selected/public address in service: the users it allows, from
//     that address (ingress = egress);
//   - another pool address (free, disabled, error, releasing): nobody;
//   - the main address or unknown (""): an owner from its own address,
//     everyone else from the shared one.
//
// Owners of an inactive dedicated IP are refused everywhere (fail-closed).
func (p poolInfo) sessionEgress(local string, uid int64) (string, bool) {
	if p.blocked[uid] {
		return EgressDrop, false
	}
	isMain := p.mainLocal != "" && local == p.mainLocal
	if owner, ok := p.ownerOf[local]; ok {
		if p.endpoint {
			if owner != uid || !p.dedLive[local] {
				return EgressDrop, false
			}
			if isMain {
				return EgressShared, true
			}
			return local, true
		}
		if owner != uid || p.ownerLocal[uid] == "" {
			return EgressDrop, false
		}
		return p.ownerLocal[uid], true
	}
	if ip, ok := p.shared[local]; ok {
		if !p.sharedLive[local] || !ip.Allows(uid, p.isOwner(uid)) {
			return EgressDrop, false
		}
		if isMain {
			return EgressShared, true
		}
		return local, true
	}
	if p.pool[local] || isMain {
		// a free, disabled, releasing or failed address (main included)
		return EgressDrop, false
	}
	if l := p.ownerLocal[uid]; l != "" && !p.endpoint {
		return l, true
	}
	return EgressShared, true
}

func (a *Agent) mainSource(ctx context.Context) string {
	out, err := a.Runner.Run(ctx, "ip", "-o", "route", "get", "1.1.1.1")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "src" {
			return f[i+1]
		}
	}
	return ""
}

// computePool derives the pool of a state. Before v1.2.0 an IP whose local
// address is the node's main source address could not be dedicated (every
// shared user leaves from it): its owner is held off (warning). In the
// endpoint model the main address is a pool address like the others
// (PoolIP.Main) and may be dedicated, shared, public, free or disabled.
func computePool(spec *contract.IPPoolSpec, mainSrc string) (poolInfo, []string) {
	p := poolInfo{ownerLocal: map[int64]string{}, blocked: map[int64]bool{}, ownerOf: map[string]int64{},
		shared: map[string]contract.PoolIP{}, sharedLive: map[string]bool{}, pool: map[string]bool{}, dedLive: map[string]bool{}}
	var warns []string
	if spec == nil {
		return p, nil
	}
	p.endpoint = spec.EndpointEgress
	p.ips = spec.IPs
	for _, ip := range spec.IPs {
		if ip.Main && p.endpoint && net.ParseIP(ip.LocalIP) != nil {
			p.mainLocal = ip.LocalIP
		}
	}
	for _, ip := range spec.IPs {
		valid := net.ParseIP(ip.LocalIP) != nil
		isMain := p.mainLocal != "" && ip.LocalIP == p.mainLocal
		onMainSrc := ip.LocalIP == mainSrc && mainSrc != ""
		if valid && !isMain && !onMainSrc {
			p.pool[ip.LocalIP] = true
		}
		if onMainSrc && !isMain {
			// the kernel's main source is not managed as the main IP: it
			// stays every node-wide user's address
			if ip.Shared() || ip.Owner != 0 {
				warns = append(warns, "IP pool: "+ip.LocalIP+" is the node's main address and cannot be restricted by an older panel")
				if ip.Owner != 0 && !p.endpoint {
					p.blocked[ip.Owner] = true
				}
			}
			continue
		}
		if ip.Shared() {
			if !valid {
				continue
			}
			p.shared[ip.LocalIP] = ip
			if ip.Active {
				p.sharedLive[ip.LocalIP] = true
				p.active = true
			}
			continue
		}
		if ip.Owner == 0 {
			if isMain {
				p.active = true // nobody may use the main address now
			}
			continue
		}
		p.active = true
		if valid {
			p.ownerOf[ip.LocalIP] = ip.Owner
		}
		if p.endpoint {
			if valid && ip.Active {
				p.dedLive[ip.LocalIP] = true
			}
			continue
		}
		switch {
		case !valid:
			p.blocked[ip.Owner] = true
		case ip.Active:
			if _, dup := p.ownerLocal[ip.Owner]; !dup {
				p.ownerLocal[ip.Owner] = ip.LocalIP
			}
		default:
			p.blocked[ip.Owner] = true
		}
	}
	for uid := range p.blocked {
		delete(p.ownerLocal, uid)
	}
	return p, warns
}

// poolSharedSrc: the address shared xray traffic leaves from on a node
// with a pool ("" = kernel default).
func (a *Agent) poolSharedSrc() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.poolShared
}

// poolBlockedUsers: owners held off this node by the pool (sorted).
func (a *Agent) poolBlockedUsers() []int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]int64, 0, len(a.pool.blocked))
	for uid, b := range a.pool.blocked {
		if b {
			out = append(out, uid)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// poolXrayEgress: owner -> local address for xray (copy).
func (a *Agent) poolXrayEgress() map[int64]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pool.ownerLocal) == 0 {
		return nil
	}
	out := make(map[int64]string, len(a.pool.ownerLocal))
	for k, v := range a.pool.ownerLocal {
		out[k] = v
	}
	return out
}

// poolAddrDrift: an address the agent added for the pool (a Floating IP,
// an AWS secondary private IP) is no longer on the node, e.g. removed by a
// systemd-networkd restart (unattended upgrades). The heal loop re-applies,
// which adds it again (v1.2.0, §18).
func (a *Agent) poolAddrDrift(ctx context.Context) bool {
	added := map[string]string{}
	if b, err := os.ReadFile(a.poolAddedPath()); err != nil || json.Unmarshal(b, &added) != nil || len(added) == 0 {
		return false
	}
	present := map[string]bool{}
	for _, x := range a.localAddrs(ctx) {
		present[x.ip] = true
	}
	for ip := range added {
		if !present[ip] {
			return true
		}
	}
	return false
}

// ---- local addresses ----

type ifAddr struct {
	iface, ip string
	prefix    int
	secondary bool
}

func (a *Agent) localAddrs(ctx context.Context) []ifAddr {
	out, err := a.Runner.Run(ctx, "ip", "-o", "-4", "addr", "show")
	if err != nil {
		return nil
	}
	return parseIPAddr(string(out))
}

// parseIPAddr reads `ip -o -4 addr show`.
func parseIPAddr(out string) []ifAddr {
	var res []ifAddr
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		ip, ipn, err := net.ParseCIDR(f[3])
		if err != nil || ip.IsLoopback() {
			continue
		}
		ones, _ := ipn.Mask.Size()
		res = append(res, ifAddr{iface: f[1], ip: ip.String(), prefix: ones, secondary: strings.Contains(l, " secondary")})
	}
	return res
}

func (a *Agent) poolAddedPath() string { return filepath.Join(a.Cfg.DataDir, "ippool-addrs.json") }

// ensurePoolAddrs configures the pool's local addresses that are not on an
// interface yet (AWS secondary private IPs after boot, a floating IP) and
// removes the ones the agent added for IPs that left the pool. Returns what
// the node sees for each pool address.
func (a *Agent) ensurePoolAddrs(ctx context.Context, spec *contract.IPPoolSpec, mainIface string) []contract.IPObservation {
	added := map[string]string{} // local ip -> "ip/prefix dev"
	if b, err := os.ReadFile(a.poolAddedPath()); err == nil {
		json.Unmarshal(b, &added)
	}
	want := map[string]bool{}
	if spec != nil {
		for _, ip := range spec.IPs {
			want[ip.LocalIP] = true
		}
	}
	addrs := a.localAddrs(ctx)
	present := map[string]bool{}
	for _, x := range addrs {
		present[x.ip] = true
	}
	changed := false
	for ip, cidrDev := range added {
		if want[ip] {
			continue
		}
		cidr, dev, _ := strings.Cut(cidrDev, " ")
		if present[ip] && !a.Cfg.DryRun {
			a.Runner.Run(ctx, "ip", "addr", "del", cidr, "dev", dev)
		}
		delete(added, ip)
		changed = true
	}
	var obs []contract.IPObservation
	if spec != nil {
		for _, ip := range spec.IPs {
			o := contract.IPObservation{LocalIP: ip.LocalIP, Present: present[ip.LocalIP]}
			l := net.ParseIP(ip.LocalIP)
			if !o.Present && l != nil && l.To4() != nil && !a.Cfg.DryRun {
				dev, prefix := mainIface, 32
				if oa, ec2, err := a.ec2AddrFor(ctx, ip.LocalIP); ec2 {
					// v1.8.0: on EC2 the address goes on its own ENI's
					// interface (by MAC); an ENI the OS does not show yet
					// (DHCP still running at boot) is retried at the next
					// apply. Before, it was added to the main interface by
					// subnet: every ENI of a VPC subnet shares it, and the
					// source/destination check then dropped its traffic.
					if err != nil {
						o.Error = lastLines(err.Error(), 1)
						obs = append(obs, o)
						continue
					}
					dev, prefix = oa.Iface, oa.Prefix
					a.Runner.Run(ctx, "ip", "link", "set", "dev", dev, "up")
				} else {
					for _, x := range addrs {
						if x.iface != mainIface {
							continue
						}
						if _, n, err := net.ParseCIDR(x.ip + "/" + strconv.Itoa(x.prefix)); err == nil && n.Contains(l) {
							prefix = x.prefix // same subnet
							break
						}
					}
				}
				cidr := ip.LocalIP + "/" + strconv.Itoa(prefix)
				if _, err := a.Runner.Run(ctx, "ip", "addr", "add", cidr, "dev", dev); err == nil {
					o.Present = true
					added[ip.LocalIP] = cidr + " " + dev
					changed = true
				} else {
					o.Error = "could not add " + cidr + " to " + dev + ": " + lastLines(err.Error(), 1)
				}
			}
			obs = append(obs, o)
		}
	}
	if changed {
		b, _ := json.Marshal(added)
		writeFileAtomic(a.poolAddedPath(), b, 0o600)
	}
	return obs
}

// applyPool runs at every apply: addresses, the pool view, the static plan
// (ingress rules, WireGuard egress and bindings).
func (a *Agent) applyPool(ctx context.Context, st *contract.NodeState, plan *NetPlan) {
	obs := a.ensurePoolAddrs(ctx, st.IPPool, plan.MainIface)
	p, warns := computePool(st.IPPool, a.mainSource(ctx))
	presentOK := map[string]bool{}
	for _, o := range obs {
		presentOK[o.LocalIP] = o.Present
	}
	for uid, local := range p.ownerLocal {
		if !presentOK[local] {
			// the address is not on the node: never fall back to the
			// shared one; the panel moves the IP to "error" from the status
			p.blocked[uid] = true
			delete(p.ownerLocal, uid)
		}
	}
	for local := range p.sharedLive {
		if !presentOK[local] {
			delete(p.sharedLive, local) // its sessions are refused (fail-closed)
		}
	}
	for local := range p.dedLive {
		if !presentOK[local] {
			delete(p.dedLive, local)
		}
	}
	shared := ""
	if st.IPPool != nil && len(st.IPPool.IPs) > 0 {
		if ms := a.mainSource(ctx); net.ParseIP(ms) != nil {
			shared = ms
		}
	}
	a.mu.Lock()
	a.pool = p
	a.poolObs = obs
	a.poolWarn = warns
	a.poolShared = shared
	a.mu.Unlock()
	if st.IPPool == nil {
		// no pool (or the panel was rolled back to a version without
		// one), but the interface may still carry extra addresses (EC2
		// secondary IPs configured by cloud-init): MASQUERADE would pick
		// the interface's first address, possibly one of them
		n := 0
		for _, x := range a.localAddrs(ctx) {
			if x.iface == plan.MainIface {
				n++
			}
		}
		if ms := a.mainSource(ctx); n > 1 && net.ParseIP(ms) != nil {
			plan.SharedSrc = ms
		}
		return
	}
	mainSrc := a.mainSource(ctx)
	if net.ParseIP(mainSrc) != nil {
		plan.SharedSrc = mainSrc
	}
	for _, ip := range st.IPPool.IPs {
		if ip.LocalIP == mainSrc || ip.LocalIP == p.mainLocal || net.ParseIP(ip.LocalIP) == nil {
			// never filter the node's own management address (agent API,
			// SSH, ACME): VPN users of the main IP are restricted by the
			// cores' user lists and the session checks, not by dropping
			// packets to the address
			continue
		}
		// 80/tcp: Let's Encrypt HTTP-01 for the IP's own domain (the agent
		// answers only ACME challenges there). Found on a real EC2 node: with
		// port 80 dropped every certificate of a dedicated IP failed and the
		// retries made the apply slower than the panel's timeout.
		ports := append([]string{"80/tcp"}, ip.Ingress...)
		plan.PoolIngress = append(plan.PoolIngress, PoolIngress{LocalIP: ip.LocalIP, Ports: ports, IPsec: ip.IPsec})
	}
	for _, w := range st.WireGuard {
		if w.BindIP != "" {
			plan.WGBind = append(plan.WGBind, WGBind{Port: w.Port, BindIP: w.BindIP})
		}
	}
	// dedicated addresses on another interface (second ENI): policy routing
	var locals []string
	for _, ip := range st.IPPool.IPs {
		if ip.LocalIP != mainSrc && ip.LocalIP != p.mainLocal && net.ParseIP(ip.LocalIP) != nil {
			locals = append(locals, ip.LocalIP)
		}
	}
	plan.NICs = nicRoutes(a.localAddrs(ctx), plan.MainIface, locals, func(i string) int { return a.ifIndex(ctx, i) }, func(x ifAddr) string { return a.ifGateway(ctx, x) })
	plan.EgressIface = map[string]string{}
	for _, r := range plan.NICs {
		for _, l := range r.Locals {
			plan.EgressIface[l] = r.Iface
		}
	}
	if !p.active {
		return
	}
	plan.StrictPools = append([]string(nil), strictPools...)
	if plan.Egress == nil {
		plan.Egress = map[string]string{}
	}
	for _, w := range st.WireGuard {
		_, boundShared := p.shared[w.BindIP]
		_, boundDed := p.ownerOf[w.BindIP]
		for _, peer := range w.Peers {
			src := strings.TrimSuffix(peer.AllowedIP, "/32")
			switch {
			case p.endpoint:
				// every peer leaves from the core's address (node-wide
				// cores: the main one); nobody while it is out of service
				local := w.BindIP
				if local == "" {
					local = p.mainLocal
				}
				if local == "" {
					continue // node-wide core, unmanaged main: shared NAT
				}
				if eg, ok := p.sessionEgress(local, peer.UserID); ok {
					if eg != EgressShared {
						plan.Egress[src] = eg
					}
				} else {
					plan.Egress[src] = EgressDrop
				}
			case boundShared || boundDed:
				// a core bound to a selected/public address: its peers
				// (the users the address allows, filtered by the panel)
				// leave from it; nobody while it is not in service
				if eg, ok := p.sessionEgress(w.BindIP, peer.UserID); ok {
					plan.Egress[src] = eg
				} else {
					plan.Egress[src] = EgressDrop
				}
			case p.blocked[peer.UserID]:
				plan.Egress[src] = EgressDrop
			case p.ownerLocal[peer.UserID] != "":
				plan.Egress[src] = p.ownerLocal[peer.UserID]
			}
		}
	}
}

// poolInboundEgress: xray inbounds bound to a pool address in service ->
// the address their traffic leaves from (ingress = egress). Inbounds bound
// to an address not in service get "" (their users were removed by the
// panel; anything left is blocked by the agent).
func (a *Agent) poolInboundEgress(ibs []contract.XrayInbound) map[string]string {
	a.mu.Lock()
	p := a.pool
	a.mu.Unlock()
	out := map[string]string{}
	for _, ib := range ibs {
		if ib.Listen == "" || !p.pool[ib.Listen] {
			continue
		}
		switch {
		case p.sharedLive[ib.Listen]:
			out[ib.Tag] = ib.Listen
		case p.endpoint && p.dedLive[ib.Listen]:
			out[ib.Tag] = ib.Listen
		case !p.endpoint && p.ownerOf[ib.Listen] != 0 && p.ownerLocal[p.ownerOf[ib.Listen]] == ib.Listen:
			out[ib.Tag] = ib.Listen
		default:
			out[ib.Tag] = EgressDrop
		}
	}
	return out
}

// poolDynamic maps the addresses of live IPsec and PPP sessions (called at
// every apply and reshape, and at once when a session comes up). Sessions of
// users not in the pool are allowed out of the shared address; an owner's
// session leaves from its own address; a session on another owner's address
// is not mapped (dropped) and terminated.
func (a *Agent) poolDynamic(ctx context.Context, sas []IKESA, plan *NetPlan) {
	a.mu.Lock()
	p := a.pool
	pending := make(map[string]pppPendingEntry, len(a.pppPending))
	for ip, pp := range a.pppPending {
		if time.Since(pp.at) < time.Minute {
			pending[ip] = pp
		} else {
			delete(a.pppPending, ip)
		}
	}
	a.mu.Unlock()
	if !p.active {
		return
	}
	if plan.Egress == nil {
		plan.Egress = map[string]string{}
	}
	// an address claimed by two sessions with different results is dropped
	// (never the last writer's egress; security review)
	owner := map[string]int64{}
	for src := range plan.Egress {
		owner[src] = -1 // static mapping (WireGuard peers)
	}
	mapUser := func(src string, uid int64, dialed string) {
		if net.ParseIP(src) == nil {
			return
		}
		v, _ := p.sessionEgress(dialed, uid)
		if prev, seen := owner[src]; seen && prev != uid {
			plan.Egress[src] = EgressDrop
			return
		}
		owner[src] = uid
		plan.Egress[src] = v
	}
	for _, sa := range sas {
		uid, ok := contract.ParseUserEmail(sa.Identity)
		if !ok || sa.VirtualIP == "" || sa.State != "ESTABLISHED" {
			continue
		}
		if !poolIngressOK(p, sa.LocalIP, uid) || !a.swanCoreAllows(sa.Conn, uid) {
			plan.Egress[sa.VirtualIP] = EgressDrop
			continue
		}
		mapUser(sa.VirtualIP, uid, sa.LocalIP)
	}
	live := map[string]bool{}
	for _, s := range a.ppp.Live() {
		live[s.Remote] = true
		if uid, ok := contract.ParseUserEmail(s.User); ok {
			mapUser(s.Remote, uid, a.pppSessionDialed(ctx, s))
		}
	}
	a.mu.Lock()
	for ip := range a.pppDialed {
		if _, p := pending[ip]; !p && !live[ip] {
			delete(a.pppDialed, ip)
		}
	}
	a.mu.Unlock()
	for ip, pe := range pending {
		mapUser(ip, pe.uid, pe.dialed) // same user as its live record, or a conflict (dropped)
	}
}

// pppSessionDialed: the node address a live PPP session dialed: the
// instance's address for a per-address L2TP daemon, else the address
// recorded at admission; "" = the main address (the shared L2TP daemon
// listens there only).
func (a *Agent) pppSessionDialed(ctx context.Context, s PPPSession) string {
	if l2tpParamSlot(s.Param) > 0 {
		if l, ok := a.l2tpSlotAddr(s.Param); ok {
			return l
		}
		return "-" // stale instance: not a known address, refused below
	}
	a.mu.Lock()
	d, ok := a.pppDialed[s.Remote]
	a.mu.Unlock()
	if ok {
		return d
	}
	return ""
}

// poolIngressOK: may a session of uid that dialed the node address local
// exist at all (sessionEgress)?
func poolIngressOK(p poolInfo, local string, uid int64) bool {
	if local == "-" {
		return false
	}
	_, ok := p.sessionEgress(local, uid)
	return ok
}

// pppPendingEntry: a PPP session admitted in ip-pre-up whose address must be
// mapped before its interface comes up (ip-up writes the live record later).
type pppPendingEntry struct {
	uid    int64
	dialed string
	at     time.Time
}

// pppPoolAdmit is the IP pool part of the PPP admission (ip-pre-up): the
// session's address is mapped before the interface carries traffic. A
// session that dialed another owner's dedicated address is refused.
func (a *Agent) pppPoolAdmit(ctx context.Context, uid int64, tunnelIP, dialed string) bool {
	a.mu.Lock()
	p := a.pool
	a.mu.Unlock()
	if !p.active {
		return true
	}
	if p.blocked[uid] || !poolIngressOK(p, dialed, uid) {
		return false
	}
	if net.ParseIP(tunnelIP) != nil {
		a.mu.Lock()
		if a.pppPending == nil {
			a.pppPending = map[string]pppPendingEntry{}
		}
		if a.pppDialed == nil {
			a.pppDialed = map[string]string{}
		}
		a.pppPending[tunnelIP] = pppPendingEntry{uid: uid, dialed: dialed, at: time.Now()}
		a.pppDialed[tunnelIP] = dialed
		a.mu.Unlock()
		// map it now (until then the strict pool drops the address)
		a.reshapeForce(ctx)
	}
	return true
}

// pppPoolAdmitDedicated admits a session of a per-address L2TP instance:
// only the users its address allows (the owner of a dedicated address, the
// users of a selected/public one), whatever the pool state otherwise says.
func (a *Agent) pppPoolAdmitDedicated(ctx context.Context, uid int64, tunnelIP, dialed string) bool {
	a.mu.Lock()
	p := a.pool
	a.mu.Unlock()
	if !p.pool[dialed] {
		return false
	}
	if _, ok := p.sessionEgress(dialed, uid); !ok {
		return false
	}
	return a.pppPoolAdmit(ctx, uid, tunnelIP, dialed)
}

// pppDialedAddr finds the node address an L2TP client dialed, from the
// IPsec transport SA of its outer address. "" when unknown.
func (a *Agent) pppDialedAddr(ctx context.Context, proto, outer, pppdPID string) string {
	if net.ParseIP(outer) == nil {
		return ""
	}
	sas, err := a.swan.ListSAs(ctx)
	if err != nil {
		return ""
	}
	for _, sa := range sas {
		if sa.RemoteIP == outer && strings.Contains(sa.Conn, "l2tp") {
			return sa.LocalIP
		}
	}
	return ""
}

// poolTerminateForeign ends IKE SAs that dialed another owner's dedicated
// address (their traffic is already dropped: not mapped).
func (a *Agent) poolTerminateForeign(ctx context.Context, sas []IKESA) {
	a.mu.Lock()
	p := a.pool
	a.mu.Unlock()
	if !p.active {
		return
	}
	for _, sa := range sas {
		uid, ok := contract.ParseUserEmail(sa.Identity)
		if !ok || (poolIngressOK(p, sa.LocalIP, uid) && a.swanCoreAllows(sa.Conn, uid)) {
			continue
		}
		a.Log.Info("ip pool: session on another user's dedicated address refused", "user", uid, "local", sa.LocalIP)
		a.Runner.Run(ctx, "swanctl", "--terminate", "--ike-id", strconv.Itoa(sa.ID), "--force", "--timeout", "2")
	}
}

// ---- discovery ----

// imds reads the EC2 instance metadata service (IMDSv2: session token, hop
// limit 1 on the instance keeps VPN clients out; the agent also drops
// forwarded traffic to 169.254.0.0/16). No credentials are read.
type imds struct {
	base  string
	http  *http.Client
	token string
}

func (m *imds) get(ctx context.Context, path string) (string, error) {
	if m.token == "" {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPut, m.base+"/latest/api/token", nil)
		req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
		resp, err := m.http.Do(req)
		if err != nil {
			return "", err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", errStatus(resp.StatusCode)
		}
		m.token = strings.TrimSpace(string(b))
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, m.base+"/latest/meta-data/"+path, nil)
	req.Header.Set("X-aws-ec2-metadata-token", m.token)
	resp, err := m.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return "", errStatus(resp.StatusCode)
	}
	return strings.TrimSpace(string(b)), nil
}

// hetznerMeta reads one key of the Hetzner Cloud metadata service (no
// credentials; plain text values).
func hetznerMeta(ctx context.Context, c *http.Client, base, key string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/hetzner/v1/metadata/"+key, nil)
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 {
		return "", errStatus(resp.StatusCode)
	}
	v := strings.TrimSpace(string(b))
	if strings.ContainsAny(v, "\n<{") || len(v) > 64 {
		return "", errStatus(0)
	}
	return v, nil
}

type errStatus int

func (e errStatus) Error() string { return "HTTP " + strconv.Itoa(int(e)) }

// tunIfaceRe: relay tunnel interfaces (vt<slot>, 100.100.0.x).
var tunIfaceRe = regexp.MustCompile(`^vt[0-9]+$`)

// DiscoverIPs lists the node's IPv4 addresses and, on EC2, the public IP
// associated with each private address.
func (a *Agent) DiscoverIPs(ctx context.Context) contract.DiscoverResponse {
	res := contract.DiscoverResponse{Addrs: []contract.LocalAddr{}}
	mainSrc := a.mainSource(ctx)
	for _, x := range a.localAddrs(ctx) {
		if strings.HasPrefix(x.iface, "wg") || strings.HasPrefix(x.iface, "vsl") || strings.HasPrefix(x.iface, "ppp") || strings.HasPrefix(x.iface, "docker") || tunIfaceRe.MatchString(x.iface) {
			continue
		}
		res.Addrs = append(res.Addrs, contract.LocalAddr{Iface: x.iface, LocalIP: x.ip, Prefix: x.prefix, Primary: x.ip == mainSrc})
	}
	base := a.Cfg.IMDSBase
	if base == "" {
		base = "http://169.254.169.254"
	}
	m := &imds{base: base, http: &http.Client{Timeout: 2 * time.Second}}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	inst, err := m.get(cctx, "instance-id")
	if err != nil {
		// Hetzner Cloud: the metadata service names the server; extra
		// public addresses on the interface are Floating/Primary IPs routed
		// to it (configured on the OS, as Hetzner requires)
		if id, herr := hetznerMeta(cctx, m.http, base, "instance-id"); herr == nil && id != "" {
			region, _ := hetznerMeta(cctx, m.http, base, "region")
			for i := range res.Addrs {
				res.Addrs[i].Provider, res.Addrs[i].Region = "hetzner", region
			}
			res.Note = "Hetzner Cloud server " + id
			return res
		}
		res.Note = "no EC2 instance metadata (not AWS, or IMDS disabled): public addresses must be entered by hand"
		return res
	}
	region, _ := m.get(cctx, "placement/region")
	res.InstanceType, _ = m.get(cctx, "instance-type")
	macs, _ := m.get(cctx, "network/interfaces/macs/")
	byLocal := map[string]contract.LocalAddr{}
	for _, mac := range strings.Fields(macs) {
		mac = strings.TrimSuffix(mac, "/")
		eni, _ := m.get(cctx, "network/interfaces/macs/"+mac+"/interface-id")
		locals, _ := m.get(cctx, "network/interfaces/macs/"+mac+"/local-ipv4s")
		for _, l := range strings.Fields(locals) {
			byLocal[l] = contract.LocalAddr{LocalIP: l, ENI: eni, Instance: inst, Region: region, Provider: "aws"}
		}
		pubs, _ := m.get(cctx, "network/interfaces/macs/"+mac+"/ipv4-associations/")
		for _, pub := range strings.Fields(pubs) {
			pub = strings.TrimSuffix(pub, "/")
			l, err := m.get(cctx, "network/interfaces/macs/"+mac+"/ipv4-associations/"+pub)
			if err != nil || net.ParseIP(l) == nil || net.ParseIP(pub) == nil {
				continue
			}
			e := byLocal[l]
			e.PublicIP = pub
			byLocal[l] = e
		}
	}
	seen := map[string]bool{}
	for i, x := range res.Addrs {
		if e, ok := byLocal[x.LocalIP]; ok {
			res.Addrs[i].PublicIP, res.Addrs[i].Provider, res.Addrs[i].ENI, res.Addrs[i].Instance, res.Addrs[i].Region = e.PublicIP, "aws", e.ENI, e.Instance, e.Region
		}
		seen[x.LocalIP] = true
	}
	// private addresses assigned to the ENI but not configured on the OS yet
	locals := make([]string, 0, len(byLocal))
	for l := range byLocal {
		locals = append(locals, l)
	}
	sort.Strings(locals)
	for _, l := range locals {
		if !seen[l] {
			e := byLocal[l]
			e.Iface = "(not configured)"
			res.Addrs = append(res.Addrs, e)
		}
	}
	return res
}

// ---- L2TP on dedicated IPs (ppp.go: RenderXL2TPDInstance) ----

func (a *Agent) l2tpSlotsPath() string { return filepath.Join(a.Cfg.DataDir, "l2tp-slots.json") }

func (a *Agent) loadL2TPSlots() map[string]int {
	m := map[string]int{}
	if b, err := os.ReadFile(a.l2tpSlotsPath()); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

// l2tpWantSlots assigns a stable slot to every pool address in service on
// this node now (a dedicated IP whose owner is served, a selected/public IP
// that is active; address present): local -> slot.
// Slots of addresses that left are freed by applyL2TPInstances.
func (a *Agent) l2tpWantSlots(ctx context.Context) map[string]int {
	a.mu.Lock()
	locals := make([]string, 0, len(a.pool.ownerLocal)+len(a.pool.sharedLive))
	for _, l := range a.pool.ownerLocal {
		locals = append(locals, l)
	}
	for l := range a.pool.sharedLive {
		locals = append(locals, l)
	}
	shared := a.poolShared
	a.mu.Unlock()
	if shared == "" || len(locals) == 0 {
		return nil // no main address to move the shared daemon to
	}
	return a.l2tpSlotsFor(locals)
}

// l2tpSlotsFor assigns stable slots to the given addresses (each runs its
// own xl2tpd): local -> slot.
func (a *Agent) l2tpSlotsFor(locals []string) map[string]int {
	locals = append([]string(nil), locals...)
	sort.Strings(locals)
	old := a.loadL2TPSlots()
	used := map[int]bool{}
	want := map[string]int{}
	for _, l := range locals {
		if n := old[l]; n >= 1 && n <= L2TPInstanceMax && !used[n] {
			want[l], used[n] = n, true
		}
	}
	next := 1
	for _, l := range locals {
		if _, ok := want[l]; ok {
			continue
		}
		for next <= L2TPInstanceMax && used[next] {
			next++
		}
		if next > L2TPInstanceMax {
			break
		}
		want[l], used[next] = next, true
	}
	return want
}

// applyL2TPInstances runs one xl2tpd per wanted slot and stops the others
// (specOf nil: stop all). specOf gives the L2TP core of an address.
func (a *Agent) applyL2TPInstances(ctx context.Context, specOf func(local string) *contract.L2TPSpec, want map[string]int) {
	old := a.loadL2TPSlots()
	if specOf == nil {
		want = nil
	}
	var warns []string
	if len(want) > 0 {
		if c, _ := writeFileAtomic(a.Cfg.sys("/etc/systemd/system/vaslid-xl2tpd@.service"), []byte(l2tpInstanceTemplate), 0o644); c {
			a.systemctl(ctx, "daemon-reload")
		}
	}
	for local, n := range want {
		spec := specOf(local)
		if spec == nil {
			continue
		}
		conf, opts, ok := RenderXL2TPDInstance(spec, n, local)
		if !ok {
			continue
		}
		c1, _ := writeFileAtomic(a.Cfg.sys(l2tpInstanceConf(n)), []byte(conf), 0o644)
		c2, _ := writeFileAtomic(a.Cfg.sys(l2tpInstanceOpts(n)), []byte(opts), 0o644)
		unit := l2tpInstanceUnit(n)
		if a.restartNeeded(ctx, unit, c1 || c2, a.Cfg.sys(l2tpInstanceConf(n)), a.Cfg.sys(l2tpInstanceOpts(n))) {
			a.systemctl(ctx, "enable", unit)
			if err := a.systemctl(ctx, "restart", unit); err != nil {
				warns = append(warns, "L2TP on "+local+": "+lastLines(err.Error(), 1))
			}
		}
	}
	running := map[int]bool{}
	for _, n := range want {
		running[n] = true
	}
	for _, n := range old {
		if running[n] || n < 1 || n > L2TPInstanceMax {
			continue
		}
		unit := l2tpInstanceUnit(n)
		if !a.Cfg.DryRun {
			// ends the instance's sessions: its address left the pool or
			// its owner is no longer served here (fail-closed)
			a.systemctl(ctx, "disable", "--now", unit)
		}
		os.Remove(a.Cfg.sys(l2tpInstanceConf(n)))
		os.Remove(a.Cfg.sys(l2tpInstanceOpts(n)))
	}
	b, _ := json.Marshal(want)
	if want == nil {
		b = []byte("{}")
	}
	writeFileAtomic(a.l2tpSlotsPath(), b, 0o600)
	a.mu.Lock()
	a.l2tpSlots = want
	a.poolWarn = append(a.poolWarn, warns...)
	a.mu.Unlock()
}

// l2tpSlotAddr: the dedicated address of an L2TP instance's ipparam.
func (a *Agent) l2tpSlotAddr(param string) (string, bool) {
	n := l2tpParamSlot(param)
	if n == 0 {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for l, s := range a.l2tpSlots {
		if s == n {
			return l, true
		}
	}
	return "", false
}

// poolLocals: the node's dedicated addresses in a state (rollback guard).
func poolLocals(st *contract.NodeState) []string {
	if st.IPPool == nil {
		return nil
	}
	var out []string
	for _, ip := range st.IPPool.IPs {
		if net.ParseIP(ip.LocalIP) != nil {
			out = append(out, ip.LocalIP)
		}
	}
	return out
}

// sharedOnMain: an inbound on every address and one bound to a dedicated
// address cannot both listen on one port (the wildcard socket takes it). On
// such ports the shared inbound listens on the node's main address only.
func sharedOnMain(ibs []contract.XrayInbound, main string) []contract.XrayInbound {
	if net.ParseIP(main) == nil {
		return ibs
	}
	bound := map[int]bool{}
	for _, ib := range ibs {
		if ib.Listen != "" {
			bound[ib.Port] = true
		}
	}
	if len(bound) == 0 {
		return ibs
	}
	out := make([]contract.XrayInbound, len(ibs))
	copy(out, ibs)
	for i := range out {
		if out[i].Listen == "" && bound[out[i].Port] {
			out[i].Listen = main
		}
	}
	return out
}
