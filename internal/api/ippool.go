package api

import (
	"context"
	"fmt"
	"log"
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

// bindable: protocols whose core can listen on one dedicated address.
func bindable(proto string) bool {
	return proto == contract.ProtoXray || proto == contract.ProtoHysteria2 || proto == contract.ProtoWireGuard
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
	writeJSON(w, 200, map[string]any{
		"ips": ips, "counts": counts, "total": len(ips), "events": events,
		"supported": protocols.NodeHasFeature(n, protocols.FeatureIPPool),
	})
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
		out, err = s.S.AssignNodeIP(r.Context(), ip.ID, in.UserID, actor)
		if err == store.ErrConflict {
			writeJSON(w, 409, map[string]string{"error": "این IP هم‌زمان به کاربر دیگری اختصاص یافت؛ صفحه را تازه کنید"})
			return
		}
	case "release":
		out, err = s.S.ReleaseNodeIP(r.Context(), ip.ID, actor)
		if err == nil && ip.OwnerUserID != nil {
			// close the old owner's sessions on the node right away
			s.Nodes.Revoke(*ip.OwnerUserID)
		}
	case "disable":
		out, err = s.S.SetNodeIPDisabled(r.Context(), ip.ID, true, actor)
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
	writeJSON(w, 200, map[string]any{"addrs": rows, "instance_type": res.InstanceType, "note": res.Note})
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
