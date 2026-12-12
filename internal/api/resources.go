package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/nodes"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"protocols":        contract.AllProtocols,
		"host_protocols":   store.HostProtocols,
		"xray_protocols":   contract.XrayProtocols,
		"statuses":         store.AllStatuses,
		"fingerprints":     protocols.Fingerprints,
		"ss_methods":       protocols.SSMethods,
		"transport_matrix": protocols.TransportMatrix,
		"remark_variables": subscription.RemarkVariables,
		"permissions":      auth.AllPermissions,
	})
}

// ---- groups ----

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := s.S.ListGroups(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	// "بدون گروه": users without a group; public and ungrouped hosts.
	var noGroupUsers int
	s.S.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM users u WHERE NOT EXISTS(SELECT 1 FROM user_groups g WHERE g.user_id=u.id)`).Scan(&noGroupUsers)
	hosts, _ := s.S.ListHosts(r.Context(), "")
	public, ungrouped := []int64{}, []int64{}
	cores := map[int64]bool{}
	for _, h := range hosts {
		switch h.Access() {
		case store.AccessPublic:
			public = append(public, h.ID)
			cores[h.CoreID] = true
		case store.AccessUngrouped:
			ungrouped = append(ungrouped, h.ID)
		}
	}
	writeJSON(w, 200, map[string]any{"groups": gs, "ungrouped": map[string]any{"user_count": noGroupUsers, "public_host_ids": public, "ungrouped_host_ids": ungrouped, "core_count": len(cores)}})
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	g, err := s.S.GetGroup(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	uids, _ := s.S.GroupUserIDs(r.Context(), id)
	writeJSON(w, 200, map[string]any{"group": g, "user_ids": uids})
}

func (s *Server) saveGroup(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.PathValue("id") != "" {
		var err error
		if id, err = pathID(r, "id"); err != nil {
			writeErr(w, err)
			return
		}
	}
	var in store.GroupInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	g, err := s.S.SaveGroup(r.Context(), id, in)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "group_saved", g.Name, fmt.Sprintf("hosts=%d users=%d", len(g.HostIDs), g.UserCount))
	s.changed(r)
	writeJSON(w, 200, g)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteGroup(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "group_deleted", strconvI(id), "")
	s.changed(r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// groupCandidates powers "کاربران این گروه": search or the 100 newest users.
func (s *Server) groupCandidates(w http.ResponseWriter, r *http.Request) {
	us, err := s.S.RecentUsers(r.Context(), 100, r.URL.Query().Get("search"))
	if err != nil {
		writeErr(w, err)
		return
	}
	type row struct {
		ID       int64   `json:"id"`
		Username string  `json:"username"`
		Status   string  `json:"status"`
		GroupIDs []int64 `json:"group_ids"`
	}
	out := []row{}
	for _, u := range us {
		out = append(out, row{u.ID, u.Username, u.Status, u.GroupIDs})
	}
	writeJSON(w, 200, out)
}

// ---- hosts ----

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Can(auth.PermHosts) && !p.Can(auth.PermGroups) {
		writeJSON(w, 403, map[string]string{"error": "شما به این بخش دسترسی ندارید"})
		return
	}
	hs, err := s.S.ListHosts(r.Context(), r.URL.Query().Get("protocol"))
	if err != nil {
		writeErr(w, err)
		return
	}
	counts, _ := s.S.HostCounts(r.Context())
	st := s.hostStatuses(r.Context(), hs)
	out := make([]hostView, 0, len(hs))
	for _, h := range hs {
		v := st[h.ID]
		out = append(out, hostView{h, h.Access(), v[0], v[1]})
	}
	writeJSON(w, 200, map[string]any{"hosts": out, "counts": counts})
}

func (s *Server) saveHost(w http.ResponseWriter, r *http.Request) {
	var h store.Host
	if err := decode(r, &h); err != nil {
		writeErr(w, err)
		return
	}
	h.ID = 0
	if r.PathValue("id") != "" {
		id, err := pathID(r, "id")
		if err != nil {
			writeErr(w, err)
			return
		}
		h.ID = id
	}
	// origin is server-owned: a client cannot mark a host automatic, and an
	// edit of an automatic host's connection settings protects it from later
	// syncs (access, enable/disable and sort are not "customizing")
	h.Origin, h.AutoKey, h.Customized = "manual", "", false
	if h.ID != 0 {
		old, err := s.S.GetHost(r.Context(), h.ID)
		if err != nil {
			writeErr(w, err)
			return
		}
		h.Origin, h.AutoKey = old.Origin, old.AutoKey
		h.Customized = old.Customized || (old.Origin == "auto" && !store.SameHostSettings(old, &h))
	}
	out, err := s.S.SaveHost(r.Context(), &h)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "host_saved", out.Remark, out.Protocol+" "+out.Address)
	s.changed(r)
	go s.pingHost(context.Background(), out)
	v := s.hostStatuses(r.Context(), []*store.Host{out})[out.ID]
	writeJSON(w, 200, hostView{out, out.Access(), v[0], v[1]})
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteHost(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "host_deleted", strconvI(id), "")
	s.changed(r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// pingHost measures connect latency from the panel to a host. UDP-only
// protocols cannot be probed with TCP, so the node agent's port is used as
// the latency reference for them.
func (s *Server) pingHost(ctx context.Context, h *store.Host) {
	port := 0
	switch {
	case store.IsXrayProto(h.Protocol):
		if h.Port != nil {
			port = int(*h.Port)
		} else if h.InboundID != nil {
			if ib, err := s.S.GetInbound(ctx, *h.InboundID); err == nil {
				port = ib.Port
			}
		}
	}
	addr := h.Address
	if port == 0 && h.NodeID != nil {
		if n, err := s.S.GetNode(ctx, *h.NodeID); err == nil {
			addr, port = n.Address, n.AgentPort
		}
	}
	if port == 0 {
		return
	}
	start := time.Now()
	// hosts are public endpoints: the periodic ping never dials the
	// panel's own network (security review: SSRF by admins with hosts)
	d := &net.Dialer{Timeout: 3 * time.Second, Control: publicDialControl}
	c, err := d.Dial("tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		s.S.SetHostPing(ctx, h.ID, nil)
		return
	}
	c.Close()
	ms := time.Since(start).Milliseconds()
	s.S.SetHostPing(ctx, h.ID, &ms)
}

// PingLoop refreshes host latencies every minute.
func (s *Server) PingLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		hs, _ := s.S.ListHosts(ctx, "")
		for _, h := range hs {
			s.pingHost(ctx, h)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---- nodes ----

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	ns, err := s.S.ListNodes(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	if !principal(r).Can(auth.PermNodes) {
		// minimal view for hosts/cores pages
		type lite struct {
			ID      int64  `json:"id"`
			Name    string `json:"name"`
			Address string `json:"address"`
			Status  string `json:"status"`
		}
		out := []lite{}
		for _, n := range ns {
			out = append(out, lite{n.ID, n.Name, n.Address, n.Status})
		}
		writeJSON(w, 200, out)
		return
	}
	writeJSON(w, 200, ns)
}

func (s *Server) createNode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		store.NodeInput
		Role string `json:"role"` // v1.4.0: "relay" for a tunnel relay
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.CreateNode(r.Context(), in.NodeInput)
	if err != nil {
		writeErr(w, err)
		return
	}
	if in.Role == "relay" {
		if err := s.S.SetNodeRole(r.Context(), n.ID, "relay"); err != nil {
			writeErr(w, err)
			return
		}
		n.Role = "relay"
	}
	s.audit(r, "node_created", n.Name, n.Address)
	writeJSON(w, 200, n)
}

func (s *Server) getNode(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.GetNode(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	ctx := r.Context()
	series, _ := s.S.TrafficSeries(ctx, id, 30)
	cores, _ := s.S.ListCores(ctx, "")
	type svc struct {
		CoreID   int64  `json:"core_id"`
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
		Status   string `json:"status"`
		Error    string `json:"error"`
	}
	services := []svc{}
	for _, c := range cores {
		for _, cn := range c.Nodes {
			if cn.NodeID == id {
				services = append(services, svc{c.ID, c.Name, c.Protocol, cn.Status, cn.Error})
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"node":        n,
		"superseded":  n.LastError == nodes.ErrSuperseded.Error(),
		"today_bytes": s.S.NodeTrafficTotal(ctx, id, 1),
		"d14_bytes":   s.S.NodeTrafficTotal(ctx, id, 14),
		"d30_bytes":   s.S.NodeTrafficTotal(ctx, id, 30),
		"daily":       series,
		"services":    services,
		"capacity":    s.nodeCapacity(ctx, n),
	})
}

func (s *Server) updateNode(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in store.NodeInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.UpdateNode(r.Context(), id, in)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "node_updated", n.Name, n.Address)
	s.autoHosts(r.Context(), s.coresOnNode(r.Context(), id), false)
	// spec: after editing, the connection is checked again
	res, _ := s.Nodes.SyncNow(r.Context(), id)
	n, _ = s.S.GetNode(r.Context(), id)
	writeJSON(w, 200, map[string]any{"node": n, "sync": res})
}

func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteNode(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.Nodes.Forget(id)
	s.audit(r, "node_deleted", strconvI(id), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) syncNode(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.Nodes.SyncNow(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

// agentUpdate updates a node through its agent (mTLS): the published,
// checksum-pinned update-node.sh of the panel's release; no SSH needed.
func (s *Server) agentUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.GetNode(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if r.Method == http.MethodGet {
		st, err := s.Nodes.AgentUpdateLog(r.Context(), n)
		if err != nil {
			badRequest(w, err.Error())
			return
		}
		writeJSON(w, 200, st)
		return
	}
	if err := s.Nodes.AgentUpdate(r.Context(), n); err != nil {
		badRequest(w, "آپدیت نود از طریق ایجنت شروع نشد: "+err.Error())
		return
	}
	s.audit(r, "node_agent_update", n.Name, version.Version)
	writeJSON(w, 200, map[string]any{"started": true, "version": version.Version})
}

// rotateNodeCert renews a node's mTLS certificate (new key on the node).
func (s *Server) rotateNodeCert(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.GetNode(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.Nodes.RotateCert(r.Context(), n); err != nil {
		badRequest(w, "تعویض گواهی ناموفق بود: "+err.Error())
		return
	}
	s.audit(r, "node_cert_rotated", n.Name, "")
	n, _ = s.S.GetNode(r.Context(), id)
	writeJSON(w, 200, map[string]any{"ok": true, "cert_not_after": n.CertNotAfter})
}

// revokeNodeCert withdraws trust in a node's certificate (lost or stolen
// node key): the panel stops talking to the node until it is enrolled again.
func (s *Server) revokeNodeCert(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.GetNode(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.RevokeNodeCert(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.Nodes.Forget(id)
	s.audit(r, "node_cert_revoked", n.Name, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) installCommand(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.GetNode(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	tok, err := s.S.CreateEnrollToken(r.Context(), id, time.Hour)
	if err != nil {
		writeErr(w, err)
		return
	}
	panel := nodes.PanelURL(s.S, r.Context())
	s.audit(r, "node_install_command", n.Name, "")
	writeJSON(w, 200, map[string]any{"command": nodes.InstallCommand(panel, tok, n.AgentPort), "update_command": nodes.UpdateCommand(), "expires_in": 3600, "panel_url": panel})
}

// enroll is called by a fresh agent with a one-time token.
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow("enroll:"+clientIP(r), 20, 10*time.Minute) {
		writeJSON(w, 429, map[string]string{"error": "too many attempts"})
		return
	}
	var in contract.EnrollRequest
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	nodeID, err := s.S.ConsumeEnrollToken(r.Context(), in.Token)
	if err != nil {
		if nodeID > 0 { // known token (used/expired): show why on the node page
			s.S.SetInstallError(r.Context(), nodeID, "enrolment refused: "+err.Error())
		}
		s.S.Audit(r.Context(), "agent", "enroll_failed", clientIP(r), err.Error(), clientIP(r))
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	cert, err := s.CA.SignNode(in.CSRPEM, nodeID)
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := s.S.SetNodeCert(r.Context(), nodeID, cert, clientIP(r)); err != nil {
		writeErr(w, err)
		return
	}
	s.Nodes.Forget(nodeID)
	n, _ := s.S.GetNode(r.Context(), nodeID)
	name := strconvI(nodeID)
	if n != nil {
		name = n.Name
	}
	s.S.Audit(r.Context(), "agent", "node_enrolled", name, in.Hostname+" "+in.AgentVersion, clientIP(r))
	go func() {
		time.Sleep(2 * time.Second) // let the agent start its listener
		s.Nodes.SyncNow(context.Background(), nodeID)
	}()
	writeJSON(w, 200, contract.EnrollResponse{NodeID: nodeID, CertPEM: cert, CACertPEM: string(s.CA.CertPEM), PanelCN: "vaslid-panel", PanelIP: s.S.Setting(r.Context(), store.SetPanelPublicIP)})
}

// ---- cores ----

// coreView adds secrets (shown in the edit form to authorised admins).
type coreView struct {
	*store.Core
	Secrets map[string]string `json:"secrets,omitempty"`
	Ports   []string          `json:"ports"`
}

func (s *Server) view(c *store.Core, withSecrets bool) coreView {
	a, _ := protocols.Adapter(c.Protocol)
	v := coreView{Core: c, Ports: []string{}}
	if a != nil {
		v.Ports = a.Ports(c)
	}
	if withSecrets {
		sec := map[string]string{}
		for k, val := range c.Secrets {
			if k != "key_pem" && k != "private_key" { // private keys stay server side
				sec[k] = val
			}
		}
		v.Secrets = sec
		for _, ib := range c.Inbounds {
			_ = ib
		}
	}
	return v
}

func (s *Server) listCores(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Can(auth.PermCores) && !p.Can(auth.PermHosts) && !p.Can(auth.PermGroups) && !p.Can(auth.PermNodes) {
		writeJSON(w, 403, map[string]string{"error": "شما به این بخش دسترسی ندارید"})
		return
	}
	cs, err := s.S.ListCores(r.Context(), r.URL.Query().Get("protocol"))
	if err != nil {
		writeErr(w, err)
		return
	}
	out := []coreView{}
	counts := map[string]int{}
	for _, pr := range contract.AllProtocols {
		counts[pr] = 0
	}
	for _, c := range cs {
		counts[c.Protocol]++
		out = append(out, s.view(c, false))
	}
	writeJSON(w, 200, map[string]any{"cores": out, "counts": counts})
}

func (s *Server) getCore(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	c, err := s.S.GetCore(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	v := s.view(c, true)
	ibSecrets := map[int64]map[string]string{}
	for _, ib := range c.Inbounds {
		ibSecrets[ib.ID] = map[string]string{"reality_private_key": ib.Secrets["reality_private_key"]}
	}
	writeJSON(w, 200, map[string]any{"core": v, "inbound_secrets": ibSecrets})
}

// corePlacement (v1.2.0, new cores only): where the core runs — one node,
// optionally one IP of it (the core then serves only that IP and its
// users), and the group its hosts join (0 = Ungrouped: usable by nobody
// until access is given). Done in the same request; a failed step removes
// the new core again, so no half-configured core or stray host is left.
type corePlacement struct {
	NodeID  int64 `json:"node_id"`
	IPID    int64 `json:"ip_id"`
	GroupID int64 `json:"group_id"`
}

func (s *Server) saveCore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		protocols.CoreInput
		Placement *corePlacement `json:"placement"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	in := body.CoreInput
	var prev *store.Core
	if r.PathValue("id") != "" {
		id, err := pathID(r, "id")
		if err != nil {
			writeErr(w, err)
			return
		}
		if prev, err = s.S.GetCore(r.Context(), id); err != nil {
			writeErr(w, err)
			return
		}
		in.Protocol = prev.Protocol
	}
	a, ok := protocols.Adapter(in.Protocol)
	if !ok {
		badRequest(w, "پروتکل نامعتبر است")
		return
	}
	cfg, sec, err := a.Normalize(in, prev, s.Env())
	if err != nil {
		writeErr(w, err)
		return
	}
	if panelCertIn(cfg) && (prev == nil || !panelCertIn(prev.Config)) && !principal(r).Owner {
		ownerOnlyPanelCert(w)
		return
	}
	c := &store.Core{Name: in.Name, Protocol: in.Protocol, Note: in.Note, Config: cfg, Secrets: sec}
	if prev != nil {
		c.ID = prev.ID
		if len(in.Config) == 0 && in.Protocol == contract.ProtoXray {
			c.Config = prev.Config
		}
	}
	pl := body.Placement
	if pl != nil && (prev != nil || pl.NodeID == 0) {
		pl = nil // placement only when creating, and only with a node
	}
	if pl != nil {
		n, err := s.S.GetNode(r.Context(), pl.NodeID)
		if err != nil {
			badRequest(w, "نود انتخاب‌شده وجود ندارد")
			return
		}
		if pl.IPID != 0 {
			ip, err := s.S.GetNodeIP(r.Context(), pl.IPID)
			if err != nil || ip.NodeID != n.ID {
				badRequest(w, "IP انتخاب‌شده متعلق به این نود نیست")
				return
			}
			if !bindable(in.Protocol) {
				badRequest(w, "این پروتکل به IP متصل نمی‌شود")
				return
			}
			if !ip.IsMain() && (in.Protocol == contract.ProtoIKEv2 || in.Protocol == contract.ProtoIPsec || in.Protocol == contract.ProtoL2TP) && !protocols.NodeHasFeature(n, protocols.FeatureIPCores) {
				badRequest(w, "ایجنت این نود هسته IPsec مستقل برای هر IP ندارد؛ ابتدا نود را به v1.2.0 آپدیت کنید")
				return
			}
		}
		if pl.GroupID != 0 {
			// giving the new hosts to a group decides who may use them:
			// the hosts permission, as POST /api/hosts/bulk-access
			if !principal(r).Can(auth.PermHosts) {
				writeJSON(w, 403, map[string]string{"error": "افزودن هاست‌ها به گروه به دسترسی «هاست‌ها» نیاز دارد"})
				return
			}
			if _, err := s.S.GetGroup(r.Context(), pl.GroupID); err != nil {
				badRequest(w, "گروه انتخاب‌شده وجود ندارد")
				return
			}
		}
	}
	// An existing core is checked before it is saved: the check used to run
	// after the save, so a rejected change stayed stored (real finding,
	// v1.2.0: an XAuth PSK refused for differing from the same IP's L2TP was
	// saved anyway and the node's state could no longer be rendered).
	// XAuth and L2TP on one IP share the PSK (IKEv1): a changed PSK is set
	// on the partner core in the same request, else it could never change.
	var partners []*store.Core
	if prev != nil {
		if (c.Protocol == contract.ProtoIPsec || c.Protocol == contract.ProtoL2TP) && c.Secrets["psk"] != prev.Secrets["psk"] {
			if partners, err = s.ikev1Partners(r.Context(), prev); err != nil {
				writeErr(w, err)
				return
			}
		}
		chk := *c
		chk.Nodes = prev.Nodes
		over := map[int64]*store.Core{}
		for _, pc := range partners {
			cp := *pc
			cp.Secrets = map[string]string{}
			for k, v := range pc.Secrets {
				cp.Secrets[k] = v
			}
			cp.Secrets["psk"] = c.Secrets["psk"]
			over[pc.ID] = &cp
		}
		if err := s.checkCoreNodesWith(r.Context(), &chk, over, nil); err != nil {
			writeErr(w, err)
			return
		}
	}
	out, err := s.S.SaveCore(r.Context(), c)
	if err != nil {
		writeErr(w, err)
		return
	}
	if len(partners) > 0 {
		ids := make([]int64, 0, len(partners))
		for _, pc := range partners {
			ids = append(ids, pc.ID)
		}
		if err := s.S.SetCoresPSK(r.Context(), ids, c.Secrets["psk"]); err != nil {
			writeErr(w, err)
			return
		}
		for _, pc := range partners {
			s.audit(r, "core_saved", pc.Name, "PSK shared with "+out.Name+" (same IP, IKEv1)")
		}
	}
	if pl != nil {
		if err := s.placeCore(r.Context(), out, pl); err != nil {
			s.S.DeleteCore(r.Context(), out.ID)
			writeErr(w, err)
			return
		}
		s.audit(r, "core_saved", out.Name, fmt.Sprintf("%s node %d ip %d group %d", out.Protocol, pl.NodeID, pl.IPID, pl.GroupID))
		s.changed(r)
		go s.Nodes.SyncNow(context.Background(), pl.NodeID)
		out, _ = s.S.GetCore(r.Context(), out.ID)
		writeJSON(w, 200, s.view(out, true))
		return
	}
	if err := s.checkCoreNodes(r.Context(), out, nil); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "core_saved", out.Name, out.Protocol)
	s.changed(r)
	writeJSON(w, 200, s.view(out, true))
}

func (s *Server) deleteCore(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteCore(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "core_deleted", strconvI(id), "")
	s.changed(r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// checkCoreNodes validates port conflicts on every node the core runs on
// (nodeIDs overrides the activation set being proposed).
func (s *Server) checkCoreNodes(ctx context.Context, core *store.Core, nodeIDs []int64, proposed ...map[string]int64) error {
	return s.checkCoreNodesWith(ctx, core, nil, nodeIDs, proposed...)
}

// checkCoreNodesWith is checkCoreNodes with other cores replaced by their
// proposed versions (over, by id).
func (s *Server) checkCoreNodesWith(ctx context.Context, core *store.Core, over map[int64]*store.Core, nodeIDs []int64, proposed ...map[string]int64) error {
	all, err := s.S.ListCores(ctx, "")
	if err != nil {
		return err
	}
	ipLocal := map[int64]string{}
	if ips, err := s.S.ListNodeIPs(ctx, 0); err == nil {
		for _, ip := range ips {
			ipLocal[ip.ID] = ip.LocalIP
		}
	}
	if nodeIDs == nil {
		for _, n := range core.Nodes {
			nodeIDs = append(nodeIDs, n.NodeID)
		}
	}
	for _, nid := range nodeIDs {
		set := []*store.Core{}
		for _, c := range all {
			if c.ID == core.ID {
				set = append(set, core)
				continue
			}
			for _, cn := range c.Nodes {
				if cn.NodeID == nid {
					if o := over[c.ID]; o != nil {
						set = append(set, o)
					} else {
						set = append(set, c)
					}
				}
			}
		}
		bindIP := func(coreID int64) string {
			if coreID == core.ID && len(proposed) > 0 && proposed[0] != nil {
				if v, ok := proposed[0][strconvI(nid)]; ok {
					return ipLocal[v]
				}
			}
			for _, c := range all {
				if c.ID != coreID {
					continue
				}
				for _, cn := range c.Nodes {
					if cn.NodeID == nid && cn.IPID != nil {
						return ipLocal[*cn.IPID]
					}
				}
			}
			return ""
		}
		sharedMain, ipCores, mainLocal := false, false, ""
		if nn, err := s.S.GetNode(ctx, nid); err == nil {
			sharedMain = protocols.NodeHasFeature(nn, protocols.FeatureSharedMainListen)
			ipCores = protocols.NodeHasFeature(nn, protocols.FeatureIPCores)
		}
		if ips, err := s.S.ListNodeIPs(ctx, nid); err == nil {
			for _, ip := range ips {
				if ip.IsMain() {
					mainLocal = ip.LocalIP
				}
			}
		}
		if mainLocal == "" {
			mainLocal = "main"
		}
		if err := protocols.PortConflictsNode(set, bindIP, sharedMain, ipCores, mainLocal); err != nil {
			n, _ := s.S.GetNode(ctx, nid)
			name := strconvI(nid)
			if n != nil {
				name = n.Name
			}
			return &store.ValidationError{Msg: "نود " + name + ": " + err.Error()}
		}
		for _, c := range set {
			for _, p := range func() []string { a, _ := protocols.Adapter(c.Protocol); return a.Ports(c) }() {
				if n, _ := s.S.GetNode(ctx, nid); n != nil && p == strconv.Itoa(n.AgentPort)+"/tcp" {
					return &store.ValidationError{Msg: "پورت " + p + " پورت ایجنت نود است"}
				}
			}
		}
	}
	return nil
}

func (s *Server) setCoreNodes(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in struct {
		NodeIDs []int64 `json:"node_ids"`
		// optional: node id -> pool IP id (0 = shared addresses)
		IPBindings map[string]int64 `json:"ip_bindings"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	c, err := s.S.GetCore(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	active := map[string]bool{}
	for _, n := range in.NodeIDs {
		active[strconvI(n)] = true
	}
	for k := range in.IPBindings {
		if !active[k] {
			delete(in.IPBindings, k) // a binding needs the activation
		}
	}
	if err := s.checkCoreNodes(r.Context(), c, in.NodeIDs, in.IPBindings); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.SetCoreNodes(r.Context(), id, in.NodeIDs); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.applyCoreBindings(r.Context(), c, in.IPBindings); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "core_nodes", c.Name, fmt.Sprint(in.NodeIDs, in.IPBindings))
	// hosts for the new activations (Ungrouped: no access until assigned)
	s.autoHosts(r.Context(), []int64{id}, true)
	s.changed(r)
	// apply right away so the UI can show the connection result quickly
	for _, nid := range in.NodeIDs {
		go s.Nodes.SyncNow(context.Background(), nid)
	}
	c, _ = s.S.GetCore(r.Context(), id)
	writeJSON(w, 200, s.view(c, false))
}

func (s *Server) saveInbound(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	c, err := s.S.GetCore(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if c.Protocol != contract.ProtoXray {
		badRequest(w, "اینباند فقط برای هسته Xray تعریف می‌شود")
		return
	}
	var in protocols.InboundInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	var prev *store.Inbound
	if r.PathValue("iid") != "" {
		iid, err := pathID(r, "iid")
		if err != nil {
			writeErr(w, err)
			return
		}
		for _, ib := range c.Inbounds {
			if ib.ID == iid {
				prev = ib
			}
		}
		if prev == nil {
			writeErr(w, store.ErrNotFound)
			return
		}
	}
	ib, err := protocols.NormalizeInbound(c.ID, in, prev)
	if err != nil {
		writeErr(w, err)
		return
	}
	if ib.Config.TLSMode == "panel" && (prev == nil || prev.Config.TLSMode != "panel") && !principal(r).Owner {
		ownerOnlyPanelCert(w)
		return
	}
	// port conflict check with the proposed inbound
	trial := *c
	trial.Inbounds = []*store.Inbound{}
	for _, x := range c.Inbounds {
		if prev == nil || x.ID != prev.ID {
			trial.Inbounds = append(trial.Inbounds, x)
		}
	}
	trial.Inbounds = append(trial.Inbounds, ib)
	if err := s.checkCoreNodes(r.Context(), &trial, nil); err != nil {
		writeErr(w, err)
		return
	}
	for _, x := range trial.Inbounds[:len(trial.Inbounds)-1] {
		if x.Port == ib.Port {
			badRequest(w, "پورت "+strconv.Itoa(ib.Port)+" در این هسته تکراری است")
			return
		}
	}
	out, err := s.S.SaveInbound(r.Context(), ib)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "inbound_saved", c.Name+"/"+out.Tag, out.Protocol+"/"+out.Transport+"/"+out.Security)
	s.autoHosts(r.Context(), []int64{c.ID}, true)
	s.changed(r)
	writeJSON(w, 200, out)
}

func (s *Server) deleteInbound(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	iid, err := pathID(r, "iid")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteInbound(r.Context(), id, iid); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "inbound_deleted", strconvI(iid), "")
	s.autoHosts(r.Context(), []int64{id}, false)
	s.changed(r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) storeOutbound(w http.ResponseWriter, r *http.Request, coreID int64, po *protocols.ParsedOutbound, src, note string) {
	cfg, _ := json.Marshal(po.Config)
	o, err := s.S.SaveOutbound(r.Context(), &store.Outbound{CoreID: coreID, Tag: po.Tag, Kind: po.Kind, Source: src, Config: cfg, Note: note})
	if err != nil {
		writeErr(w, err)
		return
	}
	o.Summary = po.Summary
	s.audit(r, "outbound_added", po.Tag, po.Kind)
	s.changed(r)
	writeJSON(w, 200, o)
}

func (s *Server) xrayCore(w http.ResponseWriter, r *http.Request) *store.Core {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return nil
	}
	c, err := s.S.GetCore(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return nil
	}
	if c.Protocol != contract.ProtoXray {
		badRequest(w, "فقط برای هسته Xray")
		return nil
	}
	return c
}

func (s *Server) addOutbound(w http.ResponseWriter, r *http.Request) {
	c := s.xrayCore(w, r)
	if c == nil {
		return
	}
	var in struct {
		Tag  string `json:"tag"`
		Link string `json:"link"`
		Note string `json:"note"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	po, err := protocols.ParseOutboundLink(strings.TrimSpace(in.Tag), in.Link)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.storeOutbound(w, r, c.ID, po, in.Link, in.Note)
}

func (s *Server) addWarp(w http.ResponseWriter, r *http.Request) {
	c := s.xrayCore(w, r)
	if c == nil {
		return
	}
	var in struct {
		Tag string `json:"tag"`
	}
	decode(r, &in)
	if in.Tag == "" {
		in.Tag = "warp"
	}
	po, err := protocols.RegisterWarp(r.Context(), in.Tag)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.storeOutbound(w, r, c.ID, po, "warp", "Cloudflare WARP (IPv4/IPv6)")
}

func (s *Server) deleteOutbound(w http.ResponseWriter, r *http.Request) {
	c := s.xrayCore(w, r)
	if c == nil {
		return
	}
	oid, err := pathID(r, "oid")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteOutbound(r.Context(), c.ID, oid); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "outbound_deleted", strconvI(oid), "")
	s.changed(r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) saveRouting(w http.ResponseWriter, r *http.Request) {
	c := s.xrayCore(w, r)
	if c == nil {
		return
	}
	var in protocols.XrayConfig
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	raw, _ := json.Marshal(in)
	a, _ := protocols.Adapter(contract.ProtoXray)
	cfg, _, err := a.Normalize(protocols.CoreInput{Config: raw}, c, s.Env())
	if err != nil {
		writeErr(w, err)
		return
	}
	// validate referenced outbound tags exist
	tags := map[string]bool{"direct": true, "block": true}
	for _, o := range c.Outbounds {
		tags[o.Tag] = true
	}
	for i, rr := range in.Rules {
		var m map[string]any
		json.Unmarshal(rr, &m)
		if t, ok := m["outboundTag"].(string); ok && !tags[t] {
			badRequest(w, fmt.Sprintf("قانون %d به خروجی ناموجود «%s» اشاره می‌کند", i+1, t))
			return
		}
	}
	c.Config = cfg
	if _, err := s.S.SaveCore(r.Context(), c); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "routing_saved", c.Name, strconv.Itoa(len(in.Rules))+" rules")
	s.changed(r)
	writeJSON(w, 200, map[string]any{"rules": in.Rules})
}

func (s *Server) importXray(w http.ResponseWriter, r *http.Request) {
	c := s.xrayCore(w, r)
	if c == nil {
		return
	}
	var in struct {
		JSON string `json:"json"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	imp, err := protocols.ImportXrayJSON([]byte(in.JSON))
	if err != nil {
		writeErr(w, err)
		return
	}
	created, errs := []string{}, []string{}
	for _, ii := range imp.Inbounds {
		ib, err := protocols.NormalizeInbound(c.ID, ii, nil)
		if err == nil {
			_, err = s.S.SaveInbound(r.Context(), ib)
		}
		if err != nil {
			errs = append(errs, ii.Tag+": "+err.Error())
			continue
		}
		created = append(created, ii.Tag)
	}
	for _, o := range imp.Outbounds {
		var m map[string]any
		json.Unmarshal(o, &m)
		tag, _ := m["tag"].(string)
		if tag == "" {
			continue
		}
		if _, err := s.S.SaveOutbound(r.Context(), &store.Outbound{CoreID: c.ID, Tag: tag, Kind: "json", Config: o}); err != nil {
			errs = append(errs, "outbound "+tag+": "+err.Error())
		}
	}
	if len(imp.Rules) > 0 {
		var xc protocols.XrayConfig
		json.Unmarshal(c.Config, &xc)
		xc.Rules = append(xc.Rules, imp.Rules...)
		c.Config, _ = json.Marshal(xc)
		s.S.SaveCore(r.Context(), c)
	}
	s.audit(r, "xray_imported", c.Name, fmt.Sprintf("%d inbounds", len(created)))
	s.changed(r)
	writeJSON(w, 200, map[string]any{"inbounds": created, "errors": errs, "skipped": imp.Skipped, "rules": len(imp.Rules), "outbounds": len(imp.Outbounds)})
}

func (s *Server) realityKeys(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SNI string `json:"sni"`
	}
	decode(r, &in)
	writeJSON(w, 200, protocols.GenerateReality(strings.TrimSpace(in.SNI)))
}

func (s *Server) selfSignedTool(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	decode(r, &in)
	if !store.ValidAddress(in.Name) {
		badRequest(w, "دامنه یا IP معتبر وارد کنید")
		return
	}
	cert, key, err := protocols.SelfSignedIKE(in.Name, 10*365*24*time.Hour)
	if err != nil {
		writeErr(w, err)
		return
	}
	_ = key // the private key never leaves the server; the core is saved with cert_source=self
	writeJSON(w, 200, map[string]string{"cert_pem": cert, "cert_path": "/etc/swanctl/x509/vaslid-ikev2.pem", "key_path": "/etc/swanctl/private/vaslid-ikev2.pem"})
}

func (s *Server) panelCertTool(w http.ResponseWriter, r *http.Request) {
	cert, key := "", ""
	if s.TLS != nil {
		cert, key = s.TLS.PanelCert(r.Context())
	}
	if cert == "" {
		badRequest(w, "پنل هنوز گواهی SSL ندارد؛ از تنظیمات › گواهی SSL گواهی بگیرید")
		return
	}
	_ = key // copied server side when the core is saved with cert_source=panel
	writeJSON(w, 200, map[string]string{"cert_pem": cert, "cert_path": "/etc/swanctl/x509/vaslid-ikev2.pem", "key_path": "/etc/swanctl/private/vaslid-ikev2.pem"})
}

// installReport lets the node installer report why it failed, so the node
// page shows the reason instead of a silent "pending". Authenticated by the
// node's one-time install token (also after it was used); rate limited.
func (s *Server) installReport(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow("install-report:"+clientIP(r), 20, 10*time.Minute) {
		writeJSON(w, 429, map[string]string{"error": "too many attempts"})
		return
	}
	var in struct {
		Token string `json:"token"`
		Error string `json:"error"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	nodeID, err := s.S.InstallReportNode(r.Context(), in.Token)
	if err != nil || strings.TrimSpace(in.Error) == "" {
		writeJSON(w, 403, map[string]string{"error": "invalid token"})
		return
	}
	s.S.SetInstallError(r.Context(), nodeID, "installer: "+in.Error)
	s.S.Audit(r.Context(), "agent", "install_failed", strconv.FormatInt(nodeID, 10), store.CleanReport(in.Error), clientIP(r))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// hostView is a host with its derived access and state (API responses).
type hostView struct {
	*store.Host
	Access      string `json:"access"`
	State       string `json:"state"`
	StateDetail string `json:"state_detail"`
}

// hostStatuses derives each host's state from its core's activation:
// ready (the core runs on the node(s) and the node is online), pending (not
// applied yet / node offline), error (apply or service error, core not
// active on the node, dedicated IP not usable) or disabled. An automatic
// host is never reported usable before its core is actually running.
func (s *Server) hostStatuses(ctx context.Context, hs []*store.Host) map[int64][2]string {
	out := map[int64][2]string{}
	cores, err := s.S.ListCores(ctx, "")
	if err != nil {
		return out
	}
	nodes, _ := s.S.ListNodes(ctx)
	online := map[int64]bool{}
	for _, n := range nodes {
		online[n.ID] = n.Status == "online"
	}
	ips := map[int64]*store.NodeIP{}
	if list, err := s.S.ListNodeIPs(ctx, 0); err == nil {
		for _, ip := range list {
			ips[ip.ID] = ip
		}
	}
	byCore := map[int64]*store.Core{}
	for _, c := range cores {
		byCore[c.ID] = c
	}
	for _, h := range hs {
		if h.Disabled {
			out[h.ID] = [2]string{"disabled", ""}
			continue
		}
		c := byCore[h.CoreID]
		if c == nil {
			out[h.ID] = [2]string{"error", "core missing"}
			continue
		}
		if h.IPID != nil {
			ip := ips[*h.IPID]
			if ip == nil || (ip.Status != store.IPAssigned && ip.Status != store.IPAvailable && ip.Status != store.IPReserved) {
				st := "missing"
				if ip != nil {
					st = ip.Status
				}
				out[h.ID] = [2]string{"error", "dedicated IP " + st}
				continue
			}
		}
		state, detail := "error", "core not active on the host's node"
		for _, cn := range c.Nodes {
			if h.NodeID != nil && cn.NodeID != *h.NodeID {
				continue
			}
			switch {
			case cn.Status == "running" && online[cn.NodeID]:
				state, detail = "ready", ""
			case cn.Status == "error" && state != "ready":
				state, detail = "error", cn.Error
			case state != "ready" && (state != "error" || detail == "core not active on the host's node"):
				state, detail = "pending", cn.Error
			}
		}
		out[h.ID] = [2]string{state, detail}
	}
	return out
}

// nodeCapacity summarizes live load and capacity of a node from measured
// values only (agent samples, live sessions, the IP pool): nothing is
// estimated that the node or the provider does not report.
func (s *Server) nodeCapacity(ctx context.Context, n *store.Node) map[string]any {
	out := map[string]any{"measured_at": n.LastSeenAt}
	sess, _ := s.S.ActiveSessions(ctx, 0)
	users := map[int64]bool{}
	count := 0
	for _, a := range sess {
		if a.NodeID == n.ID {
			count++
			users[a.UserID] = true
		}
	}
	out["active_sessions"], out["active_users"] = count, len(users)
	ips, _ := s.S.ListNodeIPs(ctx, n.ID)
	pool := map[string]int{"total": len(ips)}
	for _, ip := range ips {
		pool[ip.Status]++
	}
	out["ip_pool"] = pool
	var h contract.Status
	advice := []map[string]string{}
	add := func(level, fa, en string) {
		advice = append(advice, map[string]string{"level": level, "fa": fa, "en": en})
	}
	if len(n.Health) > 0 && json.Unmarshal(n.Health, &h) == nil {
		sys := h.System
		if sys.CPUCores > 0 && sys.Load1 > float64(sys.CPUCores) {
			add("warn", "بار پردازنده از تعداد هسته‌ها بیشتر است (اندازه‌گیری‌شده)؛ اگر ادامه دارد پردازنده بیشتر یا نود دیگری اضافه کنید.", "CPU load is above the number of cores (measured); if it persists add CPU or another node.")
		}
		if sys.MemTotal > 0 && float64(sys.MemUsed)/float64(sys.MemTotal) > 0.9 {
			add("warn", "بیش از ۹۰٪ حافظه مصرف شده است.", "More than 90% of the memory is in use.")
		}
		if sys.DiskTotal > 0 && float64(sys.DiskUsed)/float64(sys.DiskTotal) > 0.85 {
			add("bad", "بیش از ۸۵٪ دیسک پر است؛ با پر شدن دیسک نود به حالت امن (رد اتصال‌های جدید) می‌رود.", "More than 85% of the disk is used; a full disk puts the node in fail-closed mode (new logins refused).")
		}
	}
	if len(ips) > 0 && pool[store.IPAvailable] == 0 {
		add("info", "IP آزادی در Pool این نود نیست؛ برای کاربر جدید IP اضافه کنید (ظرفیت واقعی به سهمیه و محدودیت ENI ارائه‌دهنده بستگی دارد).", "No free IP left in this node's pool; add IPs for new users (real capacity depends on the provider's quota and ENI limits).")
	}
	if pool[store.IPError] > 0 {
		add("bad", "IP دارای خطا: مالک آن تا رفع مشکل روی این نود وصل نمی‌شود.", "An IP is in error: its owner cannot connect on this node until it is fixed.")
	}
	out["advice"] = advice
	return out
}

// takeOverNodes raises this panel's instance generation (agent fencing):
// nodes held by another copy of this panel (restored from the same backup,
// or the server this panel was migrated from) accept only this one from
// its next request on.
func (s *Server) takeOverNodes(w http.ResponseWriter, r *http.Request) {
	if s.Nodes == nil {
		badRequest(w, "node manager unavailable")
		return
	}
	v, err := s.Nodes.TakeOver(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	gen, _, _ := strings.Cut(v, ".")
	s.audit(r, "nodes_taken_over", "generation "+gen, "")
	writeJSON(w, 200, map[string]any{"ok": true, "generation": gen})
}

// The panel's own TLS certificate and key are copied to every node of a
// core that uses them (xray tls_mode=panel, IKEv2 cert_source=panel): a
// node (or its administrator) then holds the key of the panel's domain. Only
// the owner may choose this (security review); per-node Let's Encrypt or
// self-signed certificates keep the panel key on the panel.
func panelCertIn(cfg json.RawMessage) bool {
	var c struct {
		CertSource string `json:"cert_source"`
	}
	json.Unmarshal(cfg, &c)
	return c.CertSource == "panel"
}

func ownerOnlyPanelCert(w http.ResponseWriter) {
	writeJSON(w, 403, map[string]string{"error": "استفاده از گواهی خود پنل روی نودها (کلید خصوصی دامنه پنل به نودها کپی می‌شود) فقط برای ادمین اصلی مجاز است؛ گواهی Let's Encrypt هر نود یا خودامضا را انتخاب کنید"})
}

// placeCore activates a new core on one node (bound to one IP if given),
// creates its hosts and adds them to the group.
func (s *Server) placeCore(ctx context.Context, c *store.Core, pl *corePlacement) error {
	var bindings map[string]int64
	if pl.IPID != 0 {
		bindings = map[string]int64{strconvI(pl.NodeID): pl.IPID}
	}
	if err := s.checkCoreNodes(ctx, c, []int64{pl.NodeID}, bindings); err != nil {
		return err
	}
	if err := s.S.SetCoreNodes(ctx, c.ID, []int64{pl.NodeID}); err != nil {
		return err
	}
	if err := s.applyCoreBindings(ctx, c, bindings); err != nil {
		return err
	}
	s.autoHosts(ctx, []int64{c.ID}, true)
	if pl.GroupID == 0 {
		return nil
	}
	hosts, err := s.S.ListHosts(ctx, "")
	if err != nil {
		return err
	}
	var ids []int64
	for _, h := range hosts {
		if h.CoreID == c.ID {
			ids = append(ids, h.ID)
		}
	}
	for id, e := range s.S.BulkHostAccess(ctx, ids, store.HostAccessChange{Mode: "add_group", GroupID: pl.GroupID}) {
		if e != nil {
			return fmt.Errorf("host %d: %w", id, e)
		}
	}
	return nil
}

// ikev1Partners: the other XAuth/L2TP cores that share an address with core
// on one of its nodes (per IP on nodes with ip-cores, per node otherwise):
// IKEv1 main mode picks the PSK by address, so they must use core's PSK.
func (s *Server) ikev1Partners(ctx context.Context, core *store.Core) ([]*store.Core, error) {
	all, err := s.S.ListCores(ctx, "")
	if err != nil {
		return nil, err
	}
	ips, err := s.S.ListNodeIPs(ctx, 0)
	if err != nil {
		return nil, err
	}
	local, mainOf := map[int64]string{}, map[int64]string{}
	for _, ip := range ips {
		local[ip.ID] = ip.LocalIP
		if ip.IsMain() {
			mainOf[ip.NodeID] = ip.LocalIP
		}
	}
	ipCores := map[int64]bool{}
	where := func(cn store.CoreNode) string {
		if !ipCores[cn.NodeID] {
			return ""
		}
		if cn.IPID != nil && local[*cn.IPID] != "" {
			return local[*cn.IPID]
		}
		return mainOf[cn.NodeID]
	}
	var out []*store.Core
	seen := map[int64]bool{}
	for _, cn := range core.Nodes {
		if n, err := s.S.GetNode(ctx, cn.NodeID); err == nil {
			ipCores[cn.NodeID] = protocols.NodeHasFeature(n, protocols.FeatureIPCores)
		}
		w := where(cn)
		for _, c := range all {
			if c.ID == core.ID || seen[c.ID] || (c.Protocol != contract.ProtoIPsec && c.Protocol != contract.ProtoL2TP) {
				continue
			}
			for _, on := range c.Nodes {
				if on.NodeID == cn.NodeID && where(on) == w {
					seen[c.ID] = true
					out = append(out, c)
					break
				}
			}
		}
	}
	return out, nil
}
