package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/nodes"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

func strconvI(v int64) string { return strconv.FormatInt(v, 10) }

func atoi64(s string) int64 {
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func (s *Server) changed(r *http.Request) { s.Nodes.Changed(r.Context()) }

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.UserFilter{Status: q.Get("status"), Search: q.Get("search"), Page: int(atoi64(q.Get("page"))), PerPage: int(atoi64(q.Get("per_page")))}
	if g := q.Get("group"); g == "none" {
		f.GroupID = -1
	} else {
		f.GroupID = atoi64(g)
	}
	if f.Status != "" {
		ok := false
		for _, st := range store.AllStatuses {
			ok = ok || st == f.Status
		}
		if !ok {
			badRequest(w, "وضعیت نامعتبر است")
			return
		}
	}
	p, err := s.S.ListUsers(r.Context(), f)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) usersSummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.S.CountUsers(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	top, _ := s.S.TopUsers(ctx, 100)
	soon, _ := s.S.ExpiringSoon(ctx, 7)
	writeJSON(w, 200, map[string]any{"counts": c, "top": top, "expiring": soon})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in store.UserInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if in.CreateGroup && !principal(r).Can(auth.PermGroups) {
		writeJSON(w, 403, map[string]string{"error": "ساخت گروه به دسترسی «گروه‌ها» نیاز دارد"})
		return
	}
	u, err := s.S.CreateUser(r.Context(), in, principal(r).AdminID)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "user_created", u.Username, "")
	if in.CreateGroup {
		g := strings.TrimSpace(in.GroupName)
		if g == "" {
			g = u.Username
		}
		s.audit(r, "group_created", g, "with user "+u.Username)
	}
	s.changed(r)
	writeJSON(w, 200, u)
}

func (s *Server) bulkCreate(w http.ResponseWriter, r *http.Request) {
	var in store.BulkInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	names, err := s.S.BulkCreateUsers(r.Context(), in, principal(r).AdminID)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "users_bulk_created", in.Prefix, strconv.Itoa(len(names)))
	s.changed(r)
	writeJSON(w, 200, map[string]any{"created": len(names), "usernames": names})
}

func (s *Server) bulkAction(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs    []int64 `json:"ids"`
		All    bool    `json:"all"`
		Filter struct {
			Status string `json:"status"`
			Group  string `json:"group"`
			Search string `json:"search"`
		} `json:"filter"`
		Action string `json:"action"` // status:<s>|delete
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	ids := in.IDs
	if in.All {
		f := store.UserFilter{Status: in.Filter.Status, Search: in.Filter.Search}
		if in.Filter.Group == "none" {
			f.GroupID = -1
		} else {
			f.GroupID = atoi64(in.Filter.Group)
		}
		var err error
		if ids, err = s.S.MatchingUserIDs(r.Context(), f); err != nil {
			writeErr(w, err)
			return
		}
	}
	if len(ids) == 0 {
		badRequest(w, "هیچ کاربری انتخاب نشده است")
		return
	}
	var n int
	var err error
	switch {
	case in.Action == "delete":
		n, err = s.S.DeleteUsers(r.Context(), ids)
	case strings.HasPrefix(in.Action, "status:"):
		n, err = s.S.SetForcedStatus(r.Context(), ids, strings.TrimPrefix(in.Action, "status:"))
	default:
		badRequest(w, "عملیات نامعتبر است")
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "users_bulk_"+in.Action, strconv.Itoa(n)+" users", "")
	if in.Action == "delete" || in.Action == "status:"+store.StatusDisabled || in.Action == "status:"+store.StatusLimited || in.Action == "status:"+store.StatusExpired {
		s.Nodes.Revoke(ids...) // bumps revisions, pushes state, then kicks
	} else {
		s.changed(r)
	}
	writeJSON(w, 200, map[string]int{"affected": n})
}

func (s *Server) userID(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return nil, false
	}
	u, err := s.S.GetUser(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return nil, false
	}
	return u, true
}

// UserDetail is the user popup payload.
type UserDetail struct {
	*store.User
	SubURL        string `json:"sub_url"`
	DevicesCount  int    `json:"devices_count"`
	ActiveDevices int    `json:"active_devices"`
	DaysLeft      int    `json:"days_left"`
}

func (s *Server) subURL(r *http.Request, u *store.User) string {
	ctx := r.Context()
	host := s.S.Setting(ctx, store.SetSubDomain)
	if host == "" {
		host = s.S.Setting(ctx, store.SetPanelDomain)
	}
	if host == "" {
		host = r.Host
	}
	port := s.S.Setting(ctx, store.SetPanelPort)
	base := "https://" + host
	if port != "" && port != "443" && !strings.Contains(host, ":") {
		base += ":" + port
	}
	p := strings.TrimRight(s.S.Setting(ctx, store.SetSubPath), "/")
	if p == "" {
		p = "/sub"
	}
	return base + p + "/" + u.SubToken
}

func (s *Server) detail(r *http.Request, u *store.User) *UserDetail {
	ds, _ := s.S.ListDevices(r.Context(), u.ID)
	as, _ := s.S.ActiveSessions(r.Context(), u.ID)
	devs := map[string]bool{}
	for _, a := range as {
		devs[a.Protocol+a.DeviceKey] = true
	}
	return &UserDetail{User: u, SubURL: s.subURL(r, u), DevicesCount: len(ds), ActiveDevices: len(devs), DaysLeft: subscription.DaysLeft(u, time.Now())}
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.userID(w, r); ok {
		writeJSON(w, 200, s.detail(r, u))
	}
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	var in store.UserInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	nu, err := s.S.UpdateUser(r.Context(), u.ID, in)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "user_updated", nu.Username, "")
	if !store.Allowed(nu.Status) {
		s.Nodes.Revoke(nu.ID)
	} else {
		s.changed(r)
	}
	writeJSON(w, 200, s.detail(r, nu))
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	if _, err := s.S.DeleteUsers(r.Context(), []int64{u.ID}); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "user_deleted", u.Username, "")
	s.Nodes.Revoke(u.ID)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) resetLinks(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	nu, err := s.S.ResetUserCredentials(r.Context(), u.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "user_links_reset", u.Username, "")
	s.Nodes.Revoke(u.ID) // new credentials on every node, then old sessions stop
	writeJSON(w, 200, s.detail(r, nu))
}

func (s *Server) resetUsage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	if err := s.S.ResetUsage(r.Context(), u.ID); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "user_usage_reset", u.Username, "")
	s.changed(r)
	nu, _ := s.S.GetUser(r.Context(), u.ID)
	writeJSON(w, 200, s.detail(r, nu))
}

func (s *Server) setUserStatus(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	var in struct {
		Status string `json:"status"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if _, err := s.S.SetForcedStatus(r.Context(), []int64{u.ID}, in.Status); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "user_status", u.Username, in.Status)
	nu, _ := s.S.GetUser(r.Context(), u.ID)
	if !store.Allowed(nu.Status) {
		s.Nodes.Revoke(u.ID)
	} else {
		s.changed(r)
	}
	writeJSON(w, 200, s.detail(r, nu))
}

// userSubscription returns everything the "لینک‌ها" popup shows.
func (s *Server) userSubscription(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	sc, err := subscription.Load(r.Context(), s.S, u)
	if err != nil {
		writeErr(w, err)
		return
	}
	rep, _ := s.S.UserConnectionReport(r.Context(), u.ID)
	items := []subscription.Item{}
	if store.Allowed(u.Status) {
		items = sc.Build()
	}
	writeJSON(w, 200, map[string]any{"sub_url": s.subURL(r, u), "items": items, "report": rep})
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	ds, err := s.S.ListDevices(r.Context(), u.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	sess, _ := s.S.ActiveSessions(r.Context(), u.ID)
	// live data-plane sessions from each device's last address (a device is
	// the app that opened the subscription; tunnels are matched by address)
	type devView struct {
		store.Device
		Sessions int  `json:"sessions"`
		Online   bool `json:"online"`
	}
	out := []devView{}
	for _, d := range ds {
		v := devView{Device: d}
		for _, a := range sess {
			if a.RemoteIP != "" && a.RemoteIP == d.IP {
				v.Sessions++
			}
		}
		v.Online = v.Sessions > 0
		out = append(out, v)
	}
	days := s.S.Setting(r.Context(), store.SetDeviceExpiryDays)
	writeJSON(w, 200, map[string]any{"username": u.Username, "limit": u.DeviceLimit, "devices": out, "sessions": sess, "expiry_days": days})
}

// renameDevice: PUT /api/users/{id}/devices/{did} {name}
func (s *Server) renameDevice(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	did, err := pathID(r, "did")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.RenameDevice(r.Context(), u.ID, did, in.Name); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "device_renamed", u.Username, strconvI(did))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// disconnectDevice: POST /api/users/{id}/devices/{did}/disconnect — ends
// the user's live sessions from the device's last address on every node.
func (s *Server) disconnectDevice(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	did, err := pathID(r, "did")
	if err != nil {
		writeErr(w, err)
		return
	}
	d, err := s.S.GetDevice(r.Context(), u.ID, did)
	if err != nil {
		writeErr(w, err)
		return
	}
	sess, _ := s.S.ActiveSessions(r.Context(), u.ID)
	n := 0
	for _, a := range sess {
		if d.IP != "" && a.RemoteIP == d.IP {
			s.Nodes.KickSession(r.Context(), a.NodeID, u.ID, a.Protocol, a.DeviceKey)
			n++
		}
	}
	s.audit(r, "device_disconnected", u.Username, fmt.Sprintf("device %d, %d sessions", did, n))
	writeJSON(w, 200, map[string]int{"sessions": n})
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	did, err := pathID(r, "did")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteDevices(r.Context(), u.ID, did); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "device_deleted", u.Username, strconvI(did))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) deleteAllDevices(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userID(w, r)
	if !ok {
		return
	}
	if err := s.S.DeleteDevices(r.Context(), u.ID, 0); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "devices_cleared", u.Username, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- dashboard ----

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.S.CountUsers(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	ns, _ := s.S.ListNodes(ctx)
	online := 0
	type nodeRow struct {
		ID          int64  `json:"id"`
		Name        string `json:"name"`
		Address     string `json:"address"`
		PublicIP    string `json:"public_ip"`
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Provider    string `json:"provider"`
	}
	rows := []nodeRow{}
	for _, n := range ns {
		if n.Status == "online" || n.Status == "error" {
			online++
		}
		rows = append(rows, nodeRow{n.ID, n.Name, n.Address, n.PublicIP, n.Status, n.Country, n.CountryCode, n.Provider})
	}
	conns, _ := s.S.ConnectionsByProtocol(ctx)
	sys := s.Sampler.Last()
	writeJSON(w, 200, map[string]any{
		"users":         c,
		"today_bytes":   s.S.NodeTrafficTotal(ctx, 0, 1),
		"nodes_total":   len(ns),
		"nodes_online":  online,
		"system":        sys,
		"nodes":         rows,
		"connections":   conns,
		"server_time":   time.Now().Unix(),
		"panel_uptime":  int64(time.Since(s.Started).Seconds()),
		"protocols":     contract.AllProtocols,
		"install_ready": nodes.InstallCommand("", "", 0) != "",
	})
}

func (s *Server) trafficSeries(w http.ResponseWriter, r *http.Request) {
	days := int(atoi64(r.URL.Query().Get("days")))
	switch days {
	case 1, 7, 14, 30:
	default:
		days = 7
	}
	series, err := s.S.TrafficSeries(r.Context(), atoi64(r.URL.Query().Get("node")), days)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, series)
}
