package api

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// autoHosts reconciles automatic hosts after a change (see
// protocols.SyncAutoHosts); failures are logged, never fatal for the request.
func (s *Server) autoHosts(ctx context.Context, coreIDs []int64, create bool) {
	res, err := protocols.SyncAutoHosts(ctx, s.S, coreIDs, create)
	if err != nil {
		log.Printf("auto hosts: %v", err)
		return
	}
	if res.Created+res.Updated+res.Removed > 0 {
		s.S.Audit(ctx, "system", "auto_hosts", fmt.Sprint(coreIDs), fmt.Sprintf("created %d, updated %d, removed %d, kept %d", res.Created, res.Updated, res.Removed, res.Kept), "")
	}
}

// coresOnNode returns the ids of the cores active on a node.
func (s *Server) coresOnNode(ctx context.Context, nodeID int64) []int64 {
	cs, _ := s.S.ListCores(ctx, "")
	ids := []int64{}
	for _, c := range cs {
		for _, cn := range c.Nodes {
			if cn.NodeID == nodeID {
				ids = append(ids, c.ID)
			}
		}
	}
	return ids
}

// nodeWideCores: the node has cores on its shared addresses (no pool IP).
func (s *Server) nodeWideCores(ctx context.Context, nodeID int64) bool {
	cs, _ := s.S.ListCores(ctx, "")
	for _, c := range cs {
		for _, cn := range c.Nodes {
			if cn.NodeID == nodeID && cn.IPID == nil {
				return true
			}
		}
	}
	return false
}

// bindable: protocols whose core can be bound to one IP (every protocol
// since PPTP was removed). Xray, Hysteria2 and WireGuard listen on that
// address; IKEv2/XAuth/L2TP (v1.2.0 agents) get their own strongSwan
// connection (and xl2tpd) on it; older agents run one daemon per node and
// map each session by the address it dialed.
func bindable(proto string) bool {
	switch proto {
	case contract.ProtoXray, contract.ProtoHysteria2, contract.ProtoWireGuard,
		contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP:
		return true
	}
	return false
}

func (s *Server) nodeAndIP(w http.ResponseWriter, r *http.Request) (*store.Node, *store.NodeIP, bool) {
	nid, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return nil, nil, false
	}
	n, err := s.S.GetNode(r.Context(), nid)
	if err != nil {
		writeErr(w, err)
		return nil, nil, false
	}
	if r.PathValue("ipid") == "" {
		return n, nil, true
	}
	iid, err := pathID(r, "ipid")
	if err != nil {
		writeErr(w, err)
		return nil, nil, false
	}
	ip, err := s.S.GetNodeIP(r.Context(), iid)
	if err != nil || ip.NodeID != n.ID {
		writeErr(w, store.ErrNotFound)
		return nil, nil, false
	}
	return n, ip, true
}

// listNodeIPs: GET /api/nodes/{id}/ips — the pool, its capacity and history.
func (s *Server) listNodeIPs(w http.ResponseWriter, r *http.Request) {
	n, _, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	ips, err := s.S.ListNodeIPs(r.Context(), n.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	counts := map[string]int{}
	for _, ip := range ips {
		counts[ip.Status]++
	}
	events, _ := s.S.ListIPEvents(r.Context(), n.ID, 0, 100)
	syncedAt, syncErr := s.S.NodeIPSyncState(r.Context(), n.ID)
	var uids []int64
	for _, ip := range ips {
		uids = append(uids, ip.UserIDs...)
	}
	writeJSON(w, 200, map[string]any{
		"ips": ips, "counts": counts, "total": len(ips), "events": events,
		"readiness": protocols.IPReadinessOf(n, ips, s.nodeWideCores(r.Context(), n.ID)),
		"supported": protocols.NodeHasFeature(n, protocols.FeatureIPPool),
		"access":    protocols.NodeHasFeature(n, protocols.FeatureIPAccess),
		"l2tp":      protocols.NodeHasFeature(n, protocols.FeatureL2TPPool),
		"ip_cores":  protocols.NodeHasFeature(n, protocols.FeatureIPCores),
		// v1.2.0 model: every IP (main included) independent, a session
		// leaves from the IP it connected to
		"endpoint":     protocols.NodeHasFeature(n, protocols.FeatureIPCores) && !n.OwnerEgress,
		"owner_egress": n.OwnerEgress,
		"features":     nodeFeatures(n),
		"synced_at":    syncedAt,
		"sync_error":   syncErr,
		"user_names":   s.S.UsernamesByIDs(r.Context(), uids),
	})
}

// configureNodeIP: POST /api/nodes/{id}/ips/configure {local_ip} — the
// agent adds an address assigned at the provider (shown "(not configured)"
// by discovery) to the OS, then the pool is synced (v1.6.0).
func (s *Server) configureNodeIP(w http.ResponseWriter, r *http.Request) {
	n, _, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	if !protocols.NodeHasFeature(n, contract.FeatureConfigureIP) {
		badRequest(w, "ایجنت این نود تنظیم خودکار IP را پشتیبانی نمی‌کند؛ نود را آپدیت کنید یا آدرس را دستی روی سیستم‌عامل تنظیم کنید")
		return
	}
	var in struct {
		LocalIP string `json:"local_ip"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if ip := net.ParseIP(in.LocalIP); ip == nil || ip.To4() == nil {
		badRequest(w, "آدرس محلی باید IPv4 معتبر باشد")
		return
	}
	out, err := s.Nodes.ConfigureIP(r.Context(), n, in.LocalIP)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": "تنظیم آدرس روی نود انجام نشد: " + err.Error()})
		return
	}
	s.audit(r, "ip_configured", n.Name, in.LocalIP)
	writeJSON(w, 200, out)
}

func (s *Server) addNodeIP(w http.ResponseWriter, r *http.Request) {
	n, _, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	var in store.NodeIPInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	ip, err := s.S.AddNodeIP(r.Context(), n.ID, in, principal(r).Username)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "ip_added", n.Name, ip.PublicIP+" -> "+ip.LocalIP)
	s.autoHosts(r.Context(), s.coresOnNode(r.Context(), n.ID), true)
	s.changed(r)
	writeJSON(w, 200, ip)
}

func (s *Server) updateNodeIP(w http.ResponseWriter, r *http.Request) {
	n, ip, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	var in store.NodeIPInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := s.S.UpdateNodeIP(r.Context(), ip.ID, in, principal(r).Username)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "ip_updated", n.Name, out.PublicIP)
	// a domain for an IP whose automatic IKEv2/Hysteria2 cores are
	// self-signed: Let's Encrypt for the domain from now on
	up, err := s.upgradeToDomain(r.Context(), out, out.Domain)
	if err != nil {
		s.Log.Warn("core of the IP not switched to Let's Encrypt", "ip", out.PublicIP, "err", err)
	}
	for _, proto := range up {
		s.audit(r, proto+"_acme", n.Name, out.Domain)
	}
	s.autoHosts(r.Context(), s.coresOnNode(r.Context(), n.ID), false)
	s.changed(r)
	writeJSON(w, 200, out)
}

func (s *Server) deleteNodeIP(w http.ResponseWriter, r *http.Request) {
	n, ip, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	// automatic, unused hosts of the IP (IPsec/PPP daemons) go with it
	if hs, err := s.S.ListHosts(r.Context(), ""); err == nil {
		for _, h := range hs {
			if h.IPID != nil && *h.IPID == ip.ID && h.Origin == "auto" && !h.Customized && h.Access() == store.AccessUngrouped {
				s.S.DeleteHost(r.Context(), h.ID)
			}
		}
	}
	if err := s.S.DeleteNodeIP(r.Context(), ip.ID, principal(r).Username); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "ip_deleted", n.Name, ip.PublicIP)
	s.changed(r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ipAction: POST /api/nodes/{id}/ips/{ipid}/{assign|release|disable|enable|reserve}
func (s *Server) ipAction(w http.ResponseWriter, r *http.Request) {
	n, ip, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	actor := principal(r).Username
	var out *store.NodeIP
	var err error
	switch act := r.PathValue("action"); act {
	case "assign":
		var in struct {
			UserID int64 `json:"user_id"`
		}
		if err := decode(r, &in); err != nil {
			writeErr(w, err)
			return
		}
		if !protocols.NodeHasFeature(n, protocols.FeatureIPPool) {
			badRequest(w, "ایجنت این نود از IP اختصاصی پشتیبانی نمی‌کند؛ ابتدا نود را به v1.0.1 یا جدیدتر آپدیت کنید")
			return
		}
		if ip.OSState == "missing" {
			badRequest(w, "آدرس محلی این IP روی نود تنظیم نشده است؛ ابتدا آن را روی سرور تنظیم و همگام‌سازی کنید")
			return
		}
		if err = s.checkIPModeAllowed(r.Context(), n, ip, store.IPAccessDedicated, []int64{in.UserID}); err != nil {
			break
		}
		out, err = s.S.AssignNodeIP(r.Context(), ip.ID, in.UserID, actor)
		if err == store.ErrConflict {
			writeJSON(w, 409, map[string]string{"error": "این IP هم‌زمان به کاربر دیگری اختصاص یافت؛ صفحه را تازه کنید"})
			return
		}
	case "access":
		var in struct {
			Access  string  `json:"access"`
			UserIDs []int64 `json:"user_ids"`
		}
		if err := decode(r, &in); err != nil {
			writeErr(w, err)
			return
		}
		if !protocols.NodeHasFeature(n, protocols.FeatureIPAccess) {
			badRequest(w, "ایجنت این نود از IP اشتراکی/عمومی پشتیبانی نمی‌کند؛ ابتدا نود را به v1.1.0 یا جدیدتر آپدیت کنید")
			return
		}
		if ip.OSState == "missing" {
			badRequest(w, "آدرس محلی این IP روی نود تنظیم نشده است؛ ابتدا آن را روی سرور تنظیم و همگام‌سازی کنید")
			return
		}
		if err = s.checkIPModeAllowed(r.Context(), n, ip, in.Access, in.UserIDs); err != nil {
			break
		}
		var removed []int64
		out, removed, err = s.S.SetNodeIPAccess(r.Context(), ip.ID, in.Access, in.UserIDs, actor)
		s.Nodes.RevokeOnNode(n.ID, removed...) // their sessions on this address end now, others stay
	case "release":
		if err = s.checkIPModeAllowed(r.Context(), n, ip, "release", nil); err != nil {
			break
		}
		out, err = s.S.ReleaseNodeIP(r.Context(), ip.ID, actor)
		if err == nil {
			// close the previous users' sessions on this IP right away
			s.Nodes.RevokeOnNode(n.ID, ipUsers(ip)...)
		}
	case "disable":
		if err = s.checkIPModeAllowed(r.Context(), n, ip, "disable", nil); err != nil {
			break
		}
		out, err = s.S.SetNodeIPDisabled(r.Context(), ip.ID, true, actor)
		if err == nil {
			s.Nodes.RevokeOnNode(n.ID, ipUsers(ip)...)
		}
	case "enable":
		out, err = s.S.SetNodeIPDisabled(r.Context(), ip.ID, false, actor)
	case "reserve":
		out, err = s.S.SetNodeIPReserved(r.Context(), ip.ID, actor)
	default:
		writeErr(w, store.ErrNotFound)
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "ip_"+r.PathValue("action"), n.Name, ip.PublicIP)
	s.changed(r)
	go s.Nodes.SyncNow(context.Background(), n.ID)
	writeJSON(w, 200, out)
}

// discoverNodeIPs: GET /api/nodes/{id}/ips/discover — the node's local
// IPv4 addresses (and, on AWS, the public IP associated with each, read
// from the instance metadata service by the agent; no cloud credentials).
func (s *Server) discoverNodeIPs(w http.ResponseWriter, r *http.Request) {
	n, _, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	if !protocols.NodeHasFeature(n, protocols.FeatureIPPool) {
		badRequest(w, "ایجنت این نود از IP اختصاصی پشتیبانی نمی‌کند؛ ابتدا نود را آپدیت کنید")
		return
	}
	res, err := s.Nodes.DiscoverIPs(r.Context(), n)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": err.Error()})
		return
	}
	cloud := s.hetznerCloud(r.Context(), res)
	known, _ := s.S.ListNodeIPs(r.Context(), n.ID)
	inPool := map[string]bool{}
	for _, ip := range known {
		inPool[ip.LocalIP] = true
	}
	type row struct {
		contract.LocalAddr
		InPool bool `json:"in_pool"`
	}
	rows := []row{}
	for _, a := range res.Addrs {
		rows = append(rows, row{a, inPool[a.LocalIP]})
	}
	writeJSON(w, 200, map[string]any{"addrs": rows, "instance_type": res.InstanceType, "note": res.Note, "cloud": cloud})
}

// nodeFeatures: the capabilities the node's agent announced.
func nodeFeatures(n *store.Node) []string {
	out := []string{}
	for _, f := range []string{protocols.FeatureIPPool, protocols.FeatureL2TPPool, protocols.FeatureSharedMainListen, protocols.FeatureIPAccess, "agent-guard-1", contract.FeatureConfigureIP} {
		if protocols.NodeHasFeature(n, f) {
			out = append(out, f)
		}
	}
	return out
}

// syncNodeIPs: POST /api/nodes/{id}/ips/sync — reads every address of the
// node (agent; on AWS the associated public IPs from IMDSv2, on Hetzner the
// server from its metadata service; no provider credentials anywhere) and
// brings the pool in line (store.SyncNodeIPs: adds, refreshes, marks
// missing; never deletes or overwrites what the admin entered).
func (s *Server) syncNodeIPs(w http.ResponseWriter, r *http.Request) {
	n, _, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	if !protocols.NodeHasFeature(n, protocols.FeatureIPPool) {
		badRequest(w, "ایجنت این نود از IP Pool پشتیبانی نمی‌کند؛ ابتدا نود را آپدیت کنید")
		return
	}
	res, err := s.Nodes.DiscoverIPs(r.Context(), n)
	if err != nil {
		s.S.DB.ExecContext(r.Context(), `UPDATE nodes SET ip_sync_error=? WHERE id=?`, "node unreachable: "+err.Error(), n.ID)
		writeJSON(w, 502, map[string]string{"error": "نود در دسترس نیست: " + err.Error()})
		return
	}
	var found []store.SyncAddr
	notConfigured := []contract.LocalAddr{}
	for _, a := range res.Addrs {
		if a.Iface == "(not configured)" {
			// assigned at the provider but not on the OS yet: reported
			// (v1.6.0; it used to be skipped silently, so an admin saw only
			// part of the node's addresses)
			notConfigured = append(notConfigured, a)
			continue
		}
		found = append(found, store.SyncAddr{LocalIP: a.LocalIP, PublicIP: a.PublicIP, Iface: a.Iface, Primary: a.Primary,
			Provider: a.Provider, ENI: a.ENI, Instance: a.Instance, Region: a.Region})
	}
	out, err := s.S.SyncNodeIPs(r.Context(), n.ID, found, principal(r).Username)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "ip_sync", n.Name, fmt.Sprintf("added %d, updated %d, missing %d, back %d, errors %d", len(out.Added), len(out.Updated), len(out.Missing), len(out.Back), len(out.Errors)))
	if len(out.Added)+len(out.Back) > 0 {
		s.autoHosts(r.Context(), s.coresOnNode(r.Context(), n.ID), false)
	}
	s.changed(r)
	var cloudNotes []string
	if cloud := s.hetznerCloud(r.Context(), res); cloud != nil {
		pool, _ := s.S.ListNodeIPs(r.Context(), n.ID)
		cloudNotes = hetznerPoolNotes(cloud, pool)
		if e, ok := cloud["error"].(string); ok {
			cloudNotes = append(cloudNotes, e)
		}
	}
	writeJSON(w, 200, map[string]any{"result": out, "note": res.Note, "instance_type": res.InstanceType, "cloud_notes": cloudNotes,
		"not_configured": notConfigured, "configure": protocols.NodeHasFeature(n, contract.FeatureConfigureIP)})
}

// listAllIPs: GET /api/ips — every pool IP of every node (search/filter).
func (s *Server) listAllIPs(w http.ResponseWriter, r *http.Request) {
	ips, err := s.S.ListNodeIPs(r.Context(), 0)
	if err != nil {
		writeErr(w, err)
		return
	}
	nodes, _ := s.S.ListNodes(r.Context())
	names := map[int64]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	type row struct {
		*store.NodeIP
		NodeName string `json:"node_name"`
	}
	out := make([]row, 0, len(ips))
	for _, ip := range ips {
		out = append(out, row{ip, names[ip.NodeID]})
	}
	writeJSON(w, 200, out)
}

// bulkNodeIPs: POST /api/nodes/{id}/ips/bulk {ids, action} — release,
// disable, enable or access for many IPs; every item has its own result.
func (s *Server) bulkNodeIPs(w http.ResponseWriter, r *http.Request) {
	n, _, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	var in struct {
		IDs     []int64 `json:"ids"`
		Action  string  `json:"action"`
		Access  string  `json:"access"`
		UserIDs []int64 `json:"user_ids"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if len(in.IDs) == 0 || len(in.IDs) > 500 {
		badRequest(w, "بین ۱ تا ۵۰۰ IP انتخاب کنید")
		return
	}
	actor := principal(r).Username
	type res struct {
		ID    int64  `json:"id"`
		IP    string `json:"ip"`
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	out := []res{}
	for _, id := range in.IDs {
		ip, err := s.S.GetNodeIP(r.Context(), id)
		if err != nil || ip.NodeID != n.ID {
			out = append(out, res{ID: id, Error: "IP روی این نود نیست"})
			continue
		}
		switch in.Action {
		case "release":
			if err = s.checkIPModeAllowed(r.Context(), n, ip, "release", nil); err != nil {
				break
			}
			_, err = s.S.ReleaseNodeIP(r.Context(), id, actor)
			if err == nil {
				s.Nodes.RevokeOnNode(n.ID, ipUsers(ip)...)
			}
		case "disable", "enable":
			if in.Action == "disable" {
				if err = s.checkIPModeAllowed(r.Context(), n, ip, "disable", nil); err != nil {
					break
				}
			}
			_, err = s.S.SetNodeIPDisabled(r.Context(), id, in.Action == "disable", actor)
			if err == nil && in.Action == "disable" {
				s.Nodes.RevokeOnNode(n.ID, ipUsers(ip)...)
			}
		case "access":
			if !protocols.NodeHasFeature(n, protocols.FeatureIPAccess) {
				err = &store.ValidationError{Msg: "ایجنت این نود از IP اشتراکی/عمومی پشتیبانی نمی‌کند"}
				break
			}
			if err = s.checkIPModeAllowed(r.Context(), n, ip, in.Access, in.UserIDs); err != nil {
				break
			}
			var removed []int64
			_, removed, err = s.S.SetNodeIPAccess(r.Context(), id, in.Access, in.UserIDs, actor)
			s.Nodes.RevokeOnNode(n.ID, removed...)
		default:
			badRequest(w, "عملیات نامعتبر است")
			return
		}
		e := ""
		if err != nil {
			e = errText(err)
		}
		out = append(out, res{ID: id, IP: ip.PublicIP, OK: err == nil, Error: e})
	}
	s.audit(r, "ip_bulk_"+in.Action, n.Name, fmt.Sprintf("%d IPs", len(in.IDs)))
	s.changed(r)
	go s.Nodes.SyncNow(context.Background(), n.ID)
	writeJSON(w, 200, map[string]any{"results": out})
}

// userIPs: GET /api/users/{id}/ips — the dedicated IPs a user owns.
func (s *Server) userIPs(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	ips, err := s.S.UserNodeIPs(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, ips)
}

// applyCoreBindings validates and stores the dedicated-IP binding of a core
// per node (node id -> ip id, 0 = shared).
func (s *Server) applyCoreBindings(ctx context.Context, c *store.Core, bindings map[string]int64) error {
	if len(bindings) == 0 {
		return nil
	}
	for k, ipID := range bindings {
		nid, err := strconv.ParseInt(k, 10, 64)
		if err != nil {
			return &store.ValidationError{Msg: "شناسه نود نامعتبر است"}
		}
		if ipID != 0 && !bindable(c.Protocol) {
			return &store.ValidationError{Msg: "هسته‌های " + c.Protocol + " یک سرویس مشترک روی نود دارند و به IP خاصی متصل نمی‌شوند؛ IP اختصاصی کاربر برای این پروتکل خودکار اعمال می‌شود"}
		}
		var ptr *int64
		if ipID != 0 {
			n, err := s.S.GetNode(ctx, nid)
			if err != nil {
				return err
			}
			if !protocols.NodeHasFeature(n, protocols.FeatureIPPool) {
				return &store.ValidationError{Msg: "ایجنت نود " + n.Name + " از IP اختصاصی پشتیبانی نمی‌کند؛ ابتدا نود را آپدیت کنید"}
			}
			v := ipID
			ptr = &v
		}
		if err := s.S.SetCoreNodeIP(ctx, c.ID, nid, ptr); err != nil {
			return err
		}
	}
	return nil
}

// ipUsers: the users an IP currently admits by name (owner, selected).
// A public IP has no list: its users lose it through the new node state
// (v1.2.0 agents end their sessions on it at the apply).
func ipUsers(ip *store.NodeIP) []int64 {
	var out []int64
	if ip.OwnerUserID != nil {
		out = append(out, *ip.OwnerUserID)
	}
	return append(out, ip.UserIDs...)
}

// checkIPModeAllowed refuses IP changes only the v1.2.0 model can serve:
// a main IP that is not public (dedicated, selected, released = free,
// disabled) and a second dedicated IP of one user on one node need a node
// with an ip-cores agent in the endpoint egress model; otherwise the main
// IP is the shared source of every user and an owner leaves from its one
// IP on every core (v1.1.0 semantics, unchanged).
func (s *Server) checkIPModeAllowed(ctx context.Context, n *store.Node, ip *store.NodeIP, access string, userIDs []int64) error {
	endpoint := protocols.NodeHasFeature(n, protocols.FeatureIPCores) && !n.OwnerEgress
	why := "ایجنت نود باید v1.2.0 باشد و حالت خروجی «از همان IP اتصال» (endpoint) فعال باشد"
	if ip.IsMain() && access != "keep" && access != store.IPAccessPublic && !endpoint {
		return &store.ValidationError{Msg: "تغییر حالت IP اصلی نود ممکن نیست: " + why}
	}
	if access == store.IPAccessDedicated && len(userIDs) == 1 && !endpoint {
		ips, _ := s.S.ListNodeIPs(ctx, n.ID)
		for _, x := range ips {
			if x.ID != ip.ID && x.OwnerUserID != nil && *x.OwnerUserID == userIDs[0] && x.Access == store.IPAccessDedicated {
				return &store.ValidationError{Msg: "این کاربر روی این نود قبلاً یک IP اختصاصی دارد؛ چند IP اختصاصی برای یک کاربر: " + why}
			}
		}
	}
	return nil
}

// setEgressMode: POST /api/nodes/{id}/egress-mode {owner_egress} — switch a
// node between the v1.2.0 endpoint model and the v1.1.0 owner model.
func (s *Server) setEgressMode(w http.ResponseWriter, r *http.Request) {
	n, _, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	var in struct {
		OwnerEgress bool `json:"owner_egress"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if !in.OwnerEgress && !protocols.NodeHasFeature(n, protocols.FeatureIPCores) {
		badRequest(w, "ایجنت این نود v1.2.0 نیست؛ ابتدا نود را آپدیت کنید")
		return
	}
	if err := s.S.SetNodeOwnerEgress(r.Context(), n.ID, in.OwnerEgress, principal(r).Username); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "node_egress_mode", n.Name, map[bool]string{true: "owner (v1.1.0)", false: "endpoint (v1.2.0)"}[in.OwnerEgress])
	s.changed(r)
	go s.Nodes.SyncNow(context.Background(), n.ID)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
