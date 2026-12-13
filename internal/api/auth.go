package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func (s *Server) routes(m *http.ServeMux) {
	// session & security
	m.HandleFunc("GET /api/auth/me", s.me)
	m.HandleFunc("POST /api/auth/logout", s.logout)
	m.HandleFunc("POST /api/auth/password", s.changePassword)
	m.HandleFunc("POST /api/auth/2fa/setup", s.totpSetup)
	m.HandleFunc("POST /api/auth/2fa/enable", s.totpEnable)
	m.HandleFunc("POST /api/auth/2fa/disable", s.totpDisable)
	m.HandleFunc("GET /api/admins", need(auth.PermSettings, s.listAdmins))
	m.HandleFunc("POST /api/admins", ownerOnly(s.createAdmin))
	m.HandleFunc("PUT /api/admins/{id}", ownerOnly(s.updateAdmin))
	m.HandleFunc("DELETE /api/admins/{id}", ownerOnly(s.deleteAdmin))
	m.HandleFunc("GET /api/apikeys", need(auth.PermSettings, s.listAPIKeys))
	m.HandleFunc("POST /api/apikeys", ownerOnly(s.createAPIKey))
	m.HandleFunc("DELETE /api/apikeys/{id}", ownerOnly(s.deleteAPIKey))
	m.HandleFunc("GET /api/notifications", s.notifications)

	// Vaslid app (v1.3.0)
	s.appAdminRoutes(m)

	// dashboard
	m.HandleFunc("GET /api/dashboard", s.dashboard)
	m.HandleFunc("GET /api/dashboard/traffic", s.trafficSeries)

	// users
	m.HandleFunc("GET /api/users", need(auth.PermUsers, s.listUsers))
	m.HandleFunc("GET /api/users/summary", need(auth.PermUsers, s.usersSummary))
	m.HandleFunc("POST /api/users", need(auth.PermUsers, s.createUser))
	m.HandleFunc("POST /api/users/bulk", need(auth.PermUsers, s.bulkCreate))
	m.HandleFunc("POST /api/users/actions", need(auth.PermUsers, s.bulkAction))
	m.HandleFunc("GET /api/users/{id}", need(auth.PermUsers, s.getUser))
	m.HandleFunc("PUT /api/users/{id}", need(auth.PermUsers, s.updateUser))
	m.HandleFunc("DELETE /api/users/{id}", need(auth.PermUsers, s.deleteUser))
	m.HandleFunc("POST /api/users/{id}/reset-links", need(auth.PermUsers, s.resetLinks))
	m.HandleFunc("POST /api/users/{id}/reset-usage", need(auth.PermUsers, s.resetUsage))
	m.HandleFunc("POST /api/users/{id}/status", need(auth.PermUsers, s.setUserStatus))
	m.HandleFunc("GET /api/users/{id}/subscription", need(auth.PermUsers, s.userSubscription))
	m.HandleFunc("GET /api/users/{id}/devices", need(auth.PermUsers, s.listDevices))
	m.HandleFunc("DELETE /api/users/{id}/devices", need(auth.PermUsers, s.deleteAllDevices))
	m.HandleFunc("DELETE /api/users/{id}/devices/{did}", need(auth.PermUsers, s.deleteDevice))
	m.HandleFunc("PUT /api/users/{id}/devices/{did}", need(auth.PermUsers, s.renameDevice))
	m.HandleFunc("POST /api/users/{id}/devices/{did}/disconnect", need(auth.PermUsers, s.disconnectDevice))

	// groups
	m.HandleFunc("GET /api/groups", s.listGroups) // read by users/hosts pages too
	m.HandleFunc("POST /api/groups", need(auth.PermGroups, s.saveGroup))
	m.HandleFunc("GET /api/groups/{id}", need(auth.PermGroups, s.getGroup))
	m.HandleFunc("PUT /api/groups/{id}", need(auth.PermGroups, s.saveGroup))
	m.HandleFunc("DELETE /api/groups/{id}", need(auth.PermGroups, s.deleteGroup))
	m.HandleFunc("GET /api/groups-candidates", need(auth.PermGroups, s.groupCandidates))

	// hosts
	m.HandleFunc("GET /api/hosts", s.listHosts)
	m.HandleFunc("POST /api/hosts", need(auth.PermHosts, s.saveHost))
	m.HandleFunc("PUT /api/hosts/{id}", need(auth.PermHosts, s.saveHost))
	m.HandleFunc("DELETE /api/hosts/{id}", need(auth.PermHosts, s.deleteHost))
	m.HandleFunc("POST /api/hosts/{id}/check", need(auth.PermHosts, s.checkHost))
	m.HandleFunc("POST /api/hosts/bulk-access", need(auth.PermHosts, s.bulkHostAccess))

	// nodes
	s.tunnelRoutes(m)
	m.HandleFunc("GET /api/nodes", s.listNodes)
	m.HandleFunc("POST /api/nodes", need(auth.PermNodes, s.createNode))
	m.HandleFunc("POST /api/nodes/takeover", ownerOnly(s.takeOverNodes))
	m.HandleFunc("GET /api/nodes/{id}", need(auth.PermNodes, s.getNode))
	m.HandleFunc("PUT /api/nodes/{id}", need(auth.PermNodes, s.updateNode))
	m.HandleFunc("DELETE /api/nodes/{id}", need(auth.PermNodes, s.deleteNode))
	m.HandleFunc("POST /api/nodes/{id}/sync", need(auth.PermNodes, s.syncNode))
	m.HandleFunc("POST /api/nodes/{id}/install-command", need(auth.PermNodes, s.installCommand))
	m.HandleFunc("POST /api/nodes/{id}/rotate-cert", need(auth.PermNodes, s.rotateNodeCert))
	m.HandleFunc("POST /api/nodes/{id}/agent-update", need(auth.PermNodes, s.agentUpdate))
	m.HandleFunc("GET /api/nodes/{id}/agent-update", need(auth.PermNodes, s.agentUpdate))
	m.HandleFunc("POST /api/nodes/{id}/revoke-cert", need(auth.PermNodes, s.revokeNodeCert))
	m.HandleFunc("GET /api/nodes/{id}/ssh", need(auth.PermNodes, s.getSSH))
	m.HandleFunc("PUT /api/nodes/{id}/ssh", need(auth.PermNodes, s.saveSSH))
	m.HandleFunc("DELETE /api/nodes/{id}/ssh", need(auth.PermNodes, s.deleteSSH))
	m.HandleFunc("POST /api/nodes/{id}/ssh/install", need(auth.PermNodes, s.sshInstall))
	m.HandleFunc("POST /api/nodes/{id}/ssh/update", need(auth.PermNodes, s.sshUpdate))
	m.HandleFunc("POST /api/nodes/{id}/ssh/exec", need(auth.PermNodes, s.sshExec))
	m.HandleFunc("POST /api/nodes/{id}/ssh/adopt-panel-key", need(auth.PermNodes, s.adoptPanelKey))
	m.HandleFunc("POST /api/nodes/{id}/ssh/revoke-panel-key", need(auth.PermNodes, s.revokePanelKey))
	m.HandleFunc("GET /api/settings/panel-ssh-key", need(auth.PermNodes, s.getPanelSSHKey))
	m.HandleFunc("POST /api/settings/panel-ssh-key/rotate", ownerOnly(s.rotatePanelSSHKey))
	m.HandleFunc("GET /api/settings/hetzner", need(auth.PermSettings, s.getHetznerSettings))
	m.HandleFunc("PUT /api/settings/hetzner", ownerOnly(s.putHetznerSettings))
	m.HandleFunc("GET /api/jobs/{id}", s.jobStream)
	// IP pool (dedicated user IPs)
	m.HandleFunc("GET /api/nodes/{id}/ips", need(auth.PermNodes, s.listNodeIPs))
	m.HandleFunc("POST /api/nodes/{id}/ips", need(auth.PermNodes, s.addNodeIP))
	m.HandleFunc("GET /api/nodes/{id}/ips/discover", need(auth.PermNodes, s.discoverNodeIPs))
	m.HandleFunc("POST /api/nodes/{id}/ips/sync", need(auth.PermNodes, s.syncNodeIPs))
	m.HandleFunc("POST /api/nodes/{id}/ips/configure", need(auth.PermNodes, s.configureNodeIP))
	// v1.6.0: Xray version manager
	m.HandleFunc("GET /api/xray/releases", need(auth.PermNodes, s.listXrayReleases))
	m.HandleFunc("POST /api/xray/auto/run", need(auth.PermNodes, s.runXrayAuto))
	m.HandleFunc("GET /api/nodes/{id}/xray", need(auth.PermNodes, s.nodeXray))
	m.HandleFunc("POST /api/nodes/{id}/xray/install", need(auth.PermNodes, s.installNodeXray))
	m.HandleFunc("POST /api/nodes/{id}/xray/rollback", need(auth.PermNodes, s.rollbackNodeXray))
	m.HandleFunc("PUT /api/nodes/{id}/xray/auto", need(auth.PermNodes, s.autoNodeXray))
	m.HandleFunc("POST /api/nodes/{id}/ips/bulk", need(auth.PermNodes, s.bulkNodeIPs))
	m.HandleFunc("GET /api/ips", need(auth.PermNodes, s.listAllIPs))
	m.HandleFunc("POST /api/nodes/{id}/egress-mode", need(auth.PermNodes, s.setEgressMode))
	m.HandleFunc("GET /api/ip-wizard/options", need(auth.PermNodes, s.wizardOptions))
	// creates cores and hosts too: every permission involved is required
	// (security review v1.1.0: nodes alone would bypass RBAC)
	m.HandleFunc("POST /api/nodes/{id}/ips/{ipid}/provision", need(auth.PermNodes, need(auth.PermCores, need(auth.PermHosts, s.provisionIP))))
	m.HandleFunc("PUT /api/nodes/{id}/ips/{ipid}", need(auth.PermNodes, s.updateNodeIP))
	m.HandleFunc("DELETE /api/nodes/{id}/ips/{ipid}", need(auth.PermNodes, s.deleteNodeIP))
	m.HandleFunc("POST /api/nodes/{id}/ips/{ipid}/{action}", need(auth.PermNodes, s.ipAction))
	m.HandleFunc("GET /api/users/{id}/ips", need(auth.PermUsers, s.userIPs))

	// cores
	m.HandleFunc("GET /api/cores", s.listCores)
	m.HandleFunc("POST /api/cores", need(auth.PermCores, s.saveCore))
	m.HandleFunc("GET /api/cores/{id}", need(auth.PermCores, s.getCore))
	m.HandleFunc("PUT /api/cores/{id}", need(auth.PermCores, s.saveCore))
	m.HandleFunc("DELETE /api/cores/{id}", need(auth.PermCores, s.deleteCore))
	m.HandleFunc("PUT /api/cores/{id}/nodes", need(auth.PermCores, s.setCoreNodes))
	m.HandleFunc("POST /api/cores/{id}/inbounds", need(auth.PermCores, s.saveInbound))
	m.HandleFunc("PUT /api/cores/{id}/inbounds/{iid}", need(auth.PermCores, s.saveInbound))
	m.HandleFunc("DELETE /api/cores/{id}/inbounds/{iid}", need(auth.PermCores, s.deleteInbound))
	m.HandleFunc("POST /api/cores/{id}/outbounds", need(auth.PermCores, s.addOutbound))
	m.HandleFunc("POST /api/cores/{id}/warp", need(auth.PermCores, s.addWarp))
	m.HandleFunc("DELETE /api/cores/{id}/outbounds/{oid}", need(auth.PermCores, s.deleteOutbound))
	m.HandleFunc("PUT /api/cores/{id}/routing", need(auth.PermCores, s.saveRouting))
	m.HandleFunc("POST /api/cores/{id}/import", need(auth.PermCores, s.importXray))
	m.HandleFunc("POST /api/tools/reality-keys", need(auth.PermCores, s.realityKeys))
	m.HandleFunc("POST /api/tools/self-signed", need(auth.PermCores, s.selfSignedTool))
	m.HandleFunc("GET /api/tools/panel-cert", need(auth.PermCores, s.panelCertTool))
	m.HandleFunc("GET /api/meta", s.meta)

	// settings
	m.HandleFunc("GET /api/settings", need(auth.PermSettings, s.getSettings))
	m.HandleFunc("PUT /api/settings", need(auth.PermSettings, s.putSettings))
	m.HandleFunc("POST /api/settings/ssl", need(auth.PermSettings, s.obtainSSL))
	// owner only, like restore: a backup holds the master key and the CA key
	// (control of every node), more than the settings permission grants
	m.HandleFunc("GET /api/settings/backup", ownerOnly(s.downloadBackup))
	m.HandleFunc("POST /api/settings/restore", ownerOnly(s.restoreBackup))
	m.HandleFunc("POST /api/settings/restart", ownerOnly(s.restartPanel))
	m.HandleFunc("POST /api/settings/migrate", ownerOnly(s.migrate))
}

// ---- login / session ----

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp"`
}

// loginSlots bounds concurrent password checks: Argon2id takes 64 MiB per
// check, so unbounded parallel logins could exhaust the panel's memory
// (security review).
var loginSlots = make(chan struct{}, 4)

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in loginReq
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if len(in.Username) > 64 || len(in.Password) > 256 || len(in.TOTP) > 16 {
		writeJSON(w, 401, map[string]string{"error": "نام کاربری یا رمز عبور اشتباه است"})
		return
	}
	ip := clientIP(r)
	tooMany := func() {
		writeJSON(w, 429, map[string]string{"error": "تلاش‌های ناموفق زیاد؛ ۱۰ دقیقه دیگر دوباره امتحان کنید"})
	}
	// per source (an IPv6 /64 counts as one source) every attempt counts
	if !s.limiter.allow("ip:"+limiterSource(ip), 10, 10*time.Minute) {
		tooMany()
		return
	}
	select {
	case loginSlots <- struct{}{}:
	case <-time.After(10 * time.Second):
		tooMany()
		return
	case <-r.Context().Done():
		return
	}
	a, ok := s.S.CheckPassword(r.Context(), in.Username, in.Password)
	<-loginSlots
	// per username only failures count, and a correct password (plus its
	// second factor) still gets in: failed attempts by somebody else must
	// not lock the owner out (security review)
	userKey := "user:" + strings.ToLower(in.Username)
	if !ok {
		s.limiter.allow(userKey, 1<<30, 10*time.Minute) // record the failure
		s.S.Audit(r.Context(), in.Username, "login_failed", "", "", ip)
		if s.limiter.count(userKey, 10*time.Minute) > 10 {
			tooMany()
			return
		}
		writeJSON(w, 401, map[string]string{"error": "نام کاربری یا رمز عبور اشتباه است"})
		return
	}
	if a.TOTPEnabled {
		if in.TOTP == "" {
			writeJSON(w, 401, map[string]any{"error": "کد ورود دو مرحله‌ای را وارد کنید", "totp_required": true})
			return
		}
		// a code is single-use: a captured code cannot be replayed (review)
		if step, ok := auth.MatchTOTP(a.TOTPSecret(), in.TOTP, time.Now()); !ok || !s.S.UseTOTPStep(r.Context(), a.ID, step) {
			s.S.Audit(r.Context(), in.Username, "login_failed", "2fa", "", ip)
			writeJSON(w, 401, map[string]any{"error": "کد دو مرحله‌ای اشتباه است", "totp_required": true})
			return
		}
	}
	s.limiter.reset("user:" + strings.ToLower(in.Username))
	tok, csrf, err := s.S.CreateSession(r.Context(), a.ID, ip, r.UserAgent())
	if err != nil {
		writeErr(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: requestSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: int(store.SessionTTL.Seconds())})
	s.S.Audit(r.Context(), a.Username, "login", "", "", ip)
	writeJSON(w, 200, map[string]any{"admin": a, "csrf": csrf})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.APIKey {
		writeJSON(w, 200, map[string]any{"admin": map[string]any{"username": "api-key", "is_owner": true, "permissions": auth.AllPermissions}})
		return
	}
	c, _ := r.Cookie(sessionCookie)
	sess, err := s.S.LookupSession(r.Context(), c.Value)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": "نشست نامعتبر"})
		return
	}
	writeJSON(w, 200, map[string]any{"admin": sess.Admin, "csrf": sess.CSRF, "server_time": time.Now().Unix()})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.S.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: requestSecure(r), SameSite: http.SameSiteStrictMode})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) currentAdmin(w http.ResponseWriter, r *http.Request) *store.Admin {
	p := principal(r)
	if p.APIKey {
		badRequest(w, "این عملیات با کلید API ممکن نیست")
		return nil
	}
	a, err := s.S.GetAdmin(r.Context(), p.AdminID)
	if err != nil {
		writeErr(w, err)
		return nil
	}
	return a
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	a := s.currentAdmin(w, r)
	if a == nil {
		return
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if !s.checkOwnPassword(w, r, a, in.Current) {
		badRequest(w, "رمز عبور فعلی اشتباه است")
		return
	}
	if err := s.S.SetPassword(r.Context(), a.ID, in.New); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "password_changed", a.Username, "")
	writeJSON(w, 200, map[string]any{"ok": true, "relogin": true})
}

func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request) {
	a := s.currentAdmin(w, r)
	if a == nil {
		return
	}
	if a.TOTPEnabled {
		// a stolen session must not replace the second factor: disable it
		// first (needs the password and a current code)
		badRequest(w, "ورود دومرحله‌ای فعال است؛ برای تنظیم دوباره، ابتدا آن را غیرفعال کنید")
		return
	}
	secret := auth.NewTOTPSecret()
	if err := s.S.SetTOTPPending(r.Context(), a.ID, secret); err != nil {
		writeErr(w, err)
		return
	}
	issuer := "Vaslid"
	if d := s.S.Setting(r.Context(), store.SetPanelDomain); d != "" {
		issuer = "Vaslid " + d
	}
	writeJSON(w, 200, map[string]string{"secret": secret, "otpauth_url": auth.TOTPURL(issuer, a.Username, secret)})
}

func (s *Server) totpEnable(w http.ResponseWriter, r *http.Request) {
	a := s.currentAdmin(w, r)
	if a == nil {
		return
	}
	var in struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if a.TOTPEnabled {
		badRequest(w, "ورود دومرحله‌ای فعال است؛ برای تنظیم دوباره، ابتدا آن را غیرفعال کنید")
		return
	}
	// the password too: a stolen session must not be able to put a second
	// factor in front of the owner's account (security review)
	if !s.checkOwnPassword(w, r, a, in.Password) {
		badRequest(w, "رمز عبور اشتباه است")
		return
	}
	step, ok := auth.MatchTOTP(a.TOTPPending(), in.Code, time.Now())
	if a.TOTPPending() == "" || !ok || !s.S.UseTOTPStep(r.Context(), a.ID, step) {
		badRequest(w, "کد وارد‌شده درست نیست؛ ساعت گوشی را بررسی کنید و دوباره تلاش کنید")
		return
	}
	if err := s.S.EnableTOTP(r.Context(), a.ID); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "2fa_enabled", a.Username, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request) {
	a := s.currentAdmin(w, r)
	if a == nil {
		return
	}
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	step, ok := auth.MatchTOTP(a.TOTPSecret(), in.Code, time.Now())
	if !s.S.VerifyAdminPassword(a, in.Password) || !ok || !s.S.UseTOTPStep(r.Context(), a.ID, step) {
		badRequest(w, "رمز عبور یا کد دو مرحله‌ای اشتباه است")
		return
	}
	s.S.DisableTOTP(r.Context(), a.ID)
	s.audit(r, "2fa_disabled", a.Username, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- admins & api keys ----

func (s *Server) listAdmins(w http.ResponseWriter, r *http.Request) {
	as, err := s.S.ListAdmins(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"admins": as, "permissions": auth.AllPermissions})
}

type adminReq struct {
	Username    string            `json:"username"`
	Password    string            `json:"password"`
	Permissions []auth.Permission `json:"permissions"`
}

func (s *Server) createAdmin(w http.ResponseWriter, r *http.Request) {
	var in adminReq
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	a, err := s.S.CreateAdmin(r.Context(), in.Username, in.Password, false, in.Permissions)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "admin_created", a.Username, auth.EncodePermissions(a.Principal().Perms))
	writeJSON(w, 200, a)
}

func (s *Server) updateAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in adminReq
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.UpdateAdmin(r.Context(), id, in.Password, in.Permissions); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "admin_updated", strconvI(id), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) deleteAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteAdmin(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "admin_deleted", strconvI(id), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	ks, err := s.S.ListAPIKeys(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, ks)
}

func (s *Server) createAPIKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	key, meta, err := s.S.CreateAPIKey(r.Context(), in.Name, principal(r).AdminID)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "apikey_created", meta.Name, meta.Prefix)
	writeJSON(w, 200, map[string]any{"key": key, "meta": meta})
}

func (s *Server) deleteAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteAPIKey(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "apikey_deleted", strconvI(id), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) notifications(w http.ResponseWriter, r *http.Request) {
	since := int64(0)
	if v := r.URL.Query().Get("since"); v != "" {
		since = atoi64(v)
	}
	es, err := s.S.AuditList(r.Context(), 50, since)
	if err != nil {
		writeErr(w, err)
		return
	}
	// the activity log holds terminal commands, failed-login usernames and
	// admin addresses: admins without the settings permission see only
	// their own entries (security review)
	if p := principal(r); p != nil && !p.Owner && !p.Can(auth.PermSettings) {
		own := es[:0]
		for _, e := range es {
			if e.Actor == p.Username {
				own = append(own, e)
			}
		}
		es = own
	}
	writeJSON(w, 200, es)
}

// checkOwnPassword verifies a signed-in admin's password for a sensitive
// action, rate limited per admin and through the login slots (Argon2id:
// a stolen session must not brute-force the password; security review).
func (s *Server) checkOwnPassword(w http.ResponseWriter, r *http.Request, a *store.Admin, pw string) bool {
	if len(pw) > 256 || !s.limiter.allow("pw:"+strconv.FormatInt(a.ID, 10), 10, 10*time.Minute) {
		return false
	}
	select {
	case loginSlots <- struct{}{}:
	case <-time.After(10 * time.Second):
		return false
	}
	defer func() { <-loginSlots }()
	return s.S.VerifyAdminPassword(a, pw)
}
