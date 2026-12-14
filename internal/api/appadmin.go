package api

import (
	"net/http"
	"sort"
	"strconv"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

// Admin side of the Vaslid app (v1.3.0): settings, statistics, releases,
// devices, per-user access and login codes, events. Login codes are shown
// to admins with the users permission only; every reveal and change is
// audited (the code itself never appears in the audit log).

func (s *Server) appAdminRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/app/settings", need(auth.PermSettings, s.apiAppSettings))
	m.HandleFunc("PUT /api/app/settings", need(auth.PermSettings, s.apiSaveAppSettings))
	m.HandleFunc("GET /api/app/text-keys", need(auth.PermSettings, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, store.AppTextKeys) }))
	m.HandleFunc("POST /api/app/popups/{name}/reset", need(auth.PermSettings, s.apiAppPopupReset))
	m.HandleFunc("POST /api/app/refresh-all", need(auth.PermUsers, s.apiAppRefreshAll))
	m.HandleFunc("GET /api/app/refresh-status", need(auth.PermUsers, s.apiAppRefreshStatus))
	m.HandleFunc("GET /api/app/refresh-users", need(auth.PermUsers, s.apiAppRefreshUsers))
	m.HandleFunc("POST /api/app/refresh-users/{id}", need(auth.PermUsers, s.apiAppRefreshUser))
	m.HandleFunc("GET /api/app/stats", need(auth.PermUsers, s.apiAppStats))
	m.HandleFunc("GET /api/app/events", need(auth.PermUsers, s.apiAppEvents))
	m.HandleFunc("GET /api/app/devices", need(auth.PermUsers, s.apiAppDevices))
	m.HandleFunc("POST /api/app/devices/{did}/{action}", need(auth.PermUsers, s.apiAppDeviceAction))
	m.HandleFunc("GET /api/app/releases", need(auth.PermSettings, s.apiAppReleases))
	m.HandleFunc("POST /api/app/releases", need(auth.PermSettings, s.apiAppReleaseUpload))
	m.HandleFunc("POST /api/app/releases/{id}/activate", need(auth.PermSettings, s.apiAppReleaseActivate))
	m.HandleFunc("DELETE /api/app/releases/{id}", need(auth.PermSettings, s.apiAppReleaseDelete))
	m.HandleFunc("GET /api/users/{id}/app", need(auth.PermUsers, s.apiUserApp))
	m.HandleFunc("POST /api/users/{id}/external-devices", need(auth.PermUsers, s.apiCreateExternalDevice))
	m.HandleFunc("GET /api/app/devices/{did}/link", need(auth.PermUsers, s.apiExternalDeviceLink))
	m.HandleFunc("PUT /api/users/{id}/app", need(auth.PermUsers, s.apiPatchUserApp))
	m.HandleFunc("POST /api/users/{id}/app/code", need(auth.PermUsers, s.apiUserAppCode))
	m.HandleFunc("POST /api/users/{id}/app/revoke-all", need(auth.PermUsers, s.apiUserAppRevokeAll))
	m.HandleFunc("POST /api/users/{id}/app/reset-downloads", need(auth.PermUsers, s.apiUserAppResetDownloads))
	m.HandleFunc("PUT /api/nodes/{id}/ips/{ipid}/geo", need(auth.PermNodes, s.apiSetIPGeo))
	m.HandleFunc("POST /api/nodes/ips/geo/refresh", need(auth.PermNodes, s.apiRefreshIPGeo))
}

// apiRefreshIPGeo looks up the location of every node address now (manual
// entries stay) — v1.4.0, W-28.
func (s *Server) apiRefreshIPGeo(w http.ResponseWriter, r *http.Request) {
	n := 0
	if s.Nodes != nil {
		n = s.Nodes.RefreshIPGeo(r.Context(), true)
	}
	s.audit(r, "ip_geo_refresh", "", strconv.Itoa(n))
	writeJSON(w, 200, map[string]int{"updated": n})
}

func (s *Server) apiAppSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.S.AppSettings(r.Context()))
}

func (s *Server) apiSaveAppSettings(w http.ResponseWriter, r *http.Request) {
	in := s.S.AppSettings(r.Context())
	// texts: the body's map replaces the saved one (decoding into the saved
	// map would keep overrides the admin removed); no "texts" keeps them
	prev := in.Texts
	in.Texts = nil
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if in.Texts == nil {
		in.Texts = prev
	}
	// a required update needs an APK to update to: the published direct
	// release (checksum and signer checked at upload), newer than the
	// minimum version the panel asks for
	if in.Popups.Update.Enabled && (in.Popups.Update.Required || !in.Popups.Update.Dismissible()) {
		rel, err := s.S.ActiveAppRelease(r.Context(), "direct")
		if err == nil && !s.appReleaseFileOK(r.Context(), rel) {
			err = store.ErrNotFound
		}
		if err != nil || rel.SHA256 == "" || rel.VersionCode <= 0 || (in.MinVersion > 0 && rel.VersionCode < int64(in.MinVersion)) {
			writeErr(w, &store.ValidationError{Msg: "به‌روزرسانی اجباری یا غیرقابل‌بستن فقط با یک نسخهٔ منتشرشدهٔ APK (با چک‌سام، موجود روی پنل) که از حداقل نسخه جدیدتر باشد ممکن است"})
			return
		}
	}
	out, err := s.S.SaveAppSettings(r.Context(), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_settings", "", "version "+strconv.Itoa(out.Version))
	writeJSON(w, 200, out)
}

func (s *Server) apiAppStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	writeJSON(w, 200, s.S.GetAppStats(ctx, s.S.DownloadDay(ctx, s.S.Now())))
}

func (s *Server) apiAppEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	uid, _ := strconv.ParseInt(q.Get("user_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	ev, err := s.S.ListAppEvents(r.Context(), q.Get("kind"), uid, limit)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, ev)
}

func (s *Server) apiAppDevices(w http.ResponseWriter, r *http.Request) {
	uid, _ := strconv.ParseInt(r.URL.Query().Get("user_id"), 10, 64)
	list, err := s.S.ListAppDevices(r.Context(), uid, 2000)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, list)
}

// apiAppDeviceAction: revoke | logout | rename.
func (s *Server) apiAppDeviceAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := pathID(r, "did")
	if err != nil {
		writeErr(w, err)
		return
	}
	d, err := s.S.GetAppDevice(ctx, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	switch r.PathValue("action") {
	case "revoke":
		err = s.S.RevokeAppDevice(ctx, id, "admin")
		if err == nil {
			s.changed(r) // its VPN credentials leave the nodes now (W-16)
		}
	case "logout":
		err = s.S.ForceLogoutAppDevice(ctx, id)
	case "rename":
		var in struct {
			Name string `json:"name"`
		}
		if err := decode(r, &in); err != nil {
			writeErr(w, err)
			return
		}
		err = s.S.RenameAppDevice(ctx, id, in.Name)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	s.S.AppEvent(ctx, "admin."+r.PathValue("action"), d.UserID, d.ID, clientIP(r), principal(r).Username)
	s.audit(r, "app_device_"+r.PathValue("action"), strconv.FormatInt(d.UserID, 10), "device "+strconv.FormatInt(d.ID, 10))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// apiUserApp: access row, devices and today's downloads. ?reveal=1 opens
// the sealed code (audited).
func (s *Server) apiUserApp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	reveal := r.URL.Query().Get("reveal") == "1"
	if s.S.AppSettings(ctx).AutoCode {
		s.S.EnsureLoginCode(ctx, uid)
	}
	a, err := s.S.GetAppAccess(ctx, uid, reveal)
	if err != nil {
		writeErr(w, err)
		return
	}
	if reveal && a.HasCode {
		s.audit(r, "app_code_reveal", strconv.FormatInt(uid, 10), "")
	}
	devs, _ := s.S.ListAppDevices(ctx, uid, 200)
	hist, _ := s.S.UserDownloadHistory(ctx, uid, 14)
	writeJSON(w, 200, map[string]any{"access": a, "devices": devs, "downloads": s.S.DownloadStatus(ctx, uid, "", ""), "download_history": hist})
}

func (s *Server) apiPatchUserApp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var p store.AppAccessPatch
	if err := decode(r, &p); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.PatchAppAccess(ctx, uid, p); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_access_update", strconv.FormatInt(uid, 10), "")
	a, _ := s.S.GetAppAccess(ctx, uid, false)
	writeJSON(w, 200, a)
}

// apiUserAppCode creates or replaces the login code: {"code": ""} = random.
func (s *Server) apiUserAppCode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	decode(r, &in)
	code, err := s.S.SetLoginCode(ctx, uid, in.Code)
	if err != nil {
		writeErr(w, err)
		return
	}
	how := "random"
	if in.Code != "" {
		how = "manual"
	}
	s.audit(r, "app_code_set", strconv.FormatInt(uid, 10), how)
	s.S.AppEvent(ctx, "admin.code_set", uid, 0, clientIP(r), how)
	writeJSON(w, 200, map[string]string{"code": code})
}

func (s *Server) apiUserAppRevokeAll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.S.RevokeUserAppDevices(ctx, uid, "admin")
	if err != nil {
		writeErr(w, err)
		return
	}
	s.changed(r) // W-16
	s.audit(r, "app_devices_revoke_all", strconv.FormatInt(uid, 10), strconv.Itoa(n)+" devices")
	writeJSON(w, 200, map[string]int{"revoked": n})
}

func (s *Server) apiUserAppResetDownloads(w http.ResponseWriter, r *http.Request) {
	uid, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.ResetDownloads(r.Context(), uid); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_downloads_reset", strconv.FormatInt(uid, 10), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// apiSetIPGeo sets (or clears with null) the location of a pool IP.
func (s *Server) apiSetIPGeo(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "ipid")
	if err != nil {
		writeErr(w, err)
		return
	}
	var g *store.IPGeo
	if err := decode(r, &g); err != nil {
		writeErr(w, err)
		return
	}
	if g != nil {
		g.Manual, g.Source = true, "manual"
	}
	if err := s.S.SetIPGeo(r.Context(), id, g); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "ip_geo_set", strconv.FormatInt(id, 10), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// apiCreateExternalDevice (v1.5.0) gives one external client of a user its
// own subscription link and credentials (counted as one device on the
// nodes; revoked like an app device).
func (s *Server) apiCreateExternalDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, err := pathID(r, "id")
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
	u, err := s.S.GetUser(ctx, uid)
	if err != nil {
		writeErr(w, err)
		return
	}
	d, tok, err := s.S.CreateExternalDevice(ctx, uid, in.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.changed(r) // its credentials go to the nodes
	s.S.AppEvent(ctx, "admin.external_create", uid, d.ID, clientIP(r), principal(r).Username)
	s.audit(r, "app_device_external_create", strconv.FormatInt(uid, 10), "device "+strconv.FormatInt(d.ID, 10))
	cp := *u
	cp.SubToken = tok
	writeJSON(w, 200, map[string]any{"device": d, "url": s.subURL(r, &cp)})
}

// apiExternalDeviceLink shows an external device's link again.
func (s *Server) apiExternalDeviceLink(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := pathID(r, "did")
	if err != nil {
		writeErr(w, err)
		return
	}
	d, err := s.S.GetAppDevice(ctx, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	tok, err := s.S.ExternalDeviceToken(ctx, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	u, err := s.S.GetUser(ctx, d.UserID)
	if err != nil {
		writeErr(w, err)
		return
	}
	cp := *u
	cp.SubToken = tok
	s.audit(r, "app_device_external_link", strconv.FormatInt(d.UserID, 10), "device "+strconv.FormatInt(id, 10))
	writeJSON(w, 200, map[string]any{"url": s.subURL(r, &cp)})
}

// apiAppPopupReset shows a popup again on every device (new revision).
func (s *Server) apiAppPopupReset(w http.ResponseWriter, r *http.Request) {
	out, err := s.S.ResetAppPopup(r.Context(), r.PathValue("name"))
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_popup_reset", r.PathValue("name"), "version "+strconv.Itoa(out.Version))
	writeJSON(w, 200, out)
}

// apiAppRefreshAll asks every app to fetch its endpoints again (X-11). At
// most once a minute; nothing is rotated, nobody is signed out.
func (s *Server) apiAppRefreshAll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SpreadSeconds *int `json:"spread_seconds"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			writeErr(w, err)
			return
		}
	}
	spread := 120
	if in.SpreadSeconds != nil {
		spread = *in.SpreadSeconds
	}
	if cur := s.S.AppRefreshRevision(r.Context()); cur.At > 0 && s.S.Now().Unix()-cur.At < 60 {
		writeJSON(w, 429, map[string]any{"error": "یک دقیقه پس از درخواست قبلی دوباره تلاش کنید", "retry_after": 60 - (s.S.Now().Unix() - cur.At)})
		return
	}
	rev, err := s.S.RequestAppRefresh(r.Context(), spread)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_refresh_all", "", "rev "+strconv.FormatInt(rev.Rev, 10))
	writeJSON(w, 200, rev)
}

func (s *Server) apiAppRefreshStatus(w http.ResponseWriter, r *http.Request) {
	rev, counts, devs, err := s.S.AppRefreshStatus(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	if devs == nil {
		devs = []store.AppRefreshDevice{}
	}
	writeJSON(w, 200, map[string]any{"revision": rev, "counts": counts, "devices": devs})
}

// apiAppRefreshUsers (v1.8.0) is the per-user view of the refresh: every
// user with app devices, what the app gets now (usable endpoints, their
// protocols and nodes) and, per device, the revision asked, received and
// applied, when it last fetched and whether that was the current
// configuration. Paged (limit 100): it builds each device's configuration.
func (s *Server) apiAppRefreshUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	byUser, err := s.S.AppRefreshUserDevices(ctx)
	if err != nil {
		writeErr(w, err)
		return
	}
	ids := make([]int64, 0, len(byUser))
	for id := range byUser {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	total := len(ids)
	if offset > total {
		offset = total
	}
	ids = ids[offset:min(total, offset+limit)]
	type userRow struct {
		ID        int64                        `json:"id"`
		Username  string                       `json:"username"`
		Status    string                       `json:"status"` // user status (active, limited...)
		Refresh   string                       `json:"refresh"`
		Endpoints int                          `json:"endpoints"`
		Protocols []string                     `json:"protocols"`
		Nodes     []string                     `json:"nodes"`
		Devices   []store.AppRefreshUserDevice `json:"devices"`
		Online    int                          `json:"online"`
		LastFetch int64                        `json:"last_fetch"`
	}
	rows := []userRow{}
	counts := map[string]int{}
	for _, id := range ids {
		u, err := s.S.GetUser(ctx, id)
		if err != nil {
			continue
		}
		row := userRow{ID: id, Username: u.Username, Status: u.Status, Devices: byUser[id], Protocols: []string{}, Nodes: []string{}}
		current := map[int64]string{}
		if store.Allowed(u.Status) {
			if sc, err := subscription.Load(ctx, s.S, u); err == nil {
				meta := s.hostMeta(ctx, sc)
				protos, nodes := map[string]bool{}, map[string]bool{}
				for _, e := range sc.AppConfigFor(meta, nil).Endpoints {
					if e.Reason != "" {
						continue // the app cannot use it
					}
					row.Endpoints++
					if p := e.Variant; p != "" && !protos[p] {
						protos[p] = true
						row.Protocols = append(row.Protocols, p)
					} else if p == "" && !protos[e.Protocol] {
						protos[e.Protocol] = true
						row.Protocols = append(row.Protocols, e.Protocol)
					}
					if e.NodeName != "" && !nodes[e.NodeName] {
						nodes[e.NodeName] = true
						row.Nodes = append(row.Nodes, e.NodeName)
					}
				}
				for _, d := range row.Devices {
					dev, _ := s.S.DeviceCredOf(ctx, d.ID)
					current[d.ID] = sc.AppConfigFor(meta, dev).Version
				}
			}
		} else {
			for _, d := range row.Devices {
				current[d.ID] = "blocked-" + u.Status
			}
		}
		for _, d := range row.Devices {
			if d.Online {
				row.Online++
			}
			if d.FetchedAt > row.LastFetch {
				row.LastFetch = d.FetchedAt
			}
		}
		row.Refresh = store.AppRefreshUserStatus(row.Devices, current)
		counts[row.Refresh]++
		rows = append(rows, row)
	}
	writeJSON(w, 200, map[string]any{"users": rows, "total": total, "offset": offset, "limit": limit, "counts": counts,
		"revision": s.S.AppRefreshRevision(ctx)})
}

// apiAppRefreshUser (v1.8.0): retry one user: their app devices fetch
// again at their next report. At most once per 30 s per user.
func (s *Server) apiAppRefreshUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, &store.ValidationError{Msg: "شناسه نامعتبر"})
		return
	}
	now := s.S.Now().Unix()
	s.refreshUserMu.Lock()
	if s.refreshUserAt == nil {
		s.refreshUserAt = map[int64]int64{}
	}
	if len(s.refreshUserAt) > 256 { // prune: only the last 30 s matter
		for k, at := range s.refreshUserAt {
			if now-at >= 30 {
				delete(s.refreshUserAt, k)
			}
		}
	}
	if at := s.refreshUserAt[id]; now-at < 30 {
		s.refreshUserMu.Unlock()
		writeJSON(w, 429, map[string]any{"error": "۳۰ ثانیه پس از درخواست قبلی دوباره تلاش کنید", "retry_after": 30 - (now - at)})
		return
	}
	s.refreshUserAt[id] = now
	s.refreshUserMu.Unlock()
	rev, err := s.S.RequestUserAppRefresh(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "app_refresh_user", strconv.FormatInt(id, 10), "rev "+strconv.FormatInt(rev, 10))
	writeJSON(w, 200, map[string]any{"rev": rev})
}
