package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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

	"github.com/amindarwishorg/vaslid-panel/internal/backup"
	"github.com/amindarwishorg/vaslid-panel/internal/jobs"
	"github.com/amindarwishorg/vaslid-panel/internal/nodes"
	"github.com/amindarwishorg/vaslid-panel/internal/sshx"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/version"
)

var editableSettings = map[string]bool{
	store.SetPanelDomain: true, store.SetPanelPath: true, store.SetSubDomain: true, store.SetSubPath: true,
	store.SetACMEEmail: true, store.SetGeoIP: true, store.SetServerName: true, store.SetDNS: true,
	store.SetSpeedScope: true, store.SetXrayProxyHeader: true, store.SetSubShowIP: true,
	store.SetDeviceExpiryDays: true, store.SetAppAllowInsecure: true,
}

// proxyHeaderRe: an HTTP header name (token) long enough to be a secret.
var proxyHeaderRe = regexp.MustCompile(`^[A-Za-z0-9-]{12,64}$`)

// publicForwardedHeaders are set by clients or common proxies: trusting one of
// them would let anybody forge the client address.
var publicForwardedHeaders = map[string]bool{
	"x-forwarded-for": true, "x-real-ip": true, "forwarded": true, "cf-connecting-ip": true,
	"true-client-ip": true, "x-client-ip": true, "x-forwarded-host": true, "x-forwarded-proto": true,
	"cdn-loop": true, "via": true, "x-original-forwarded-for": true, "fastly-client-ip": true,
}

var pathRe = regexp.MustCompile(`^/[A-Za-z0-9_-]{0,64}/?$`)

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	all, err := s.S.Settings(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	for k, v := range all {
		if store.IsSecretSetting(k, v) { // secrets are never returned (finding 100)
			delete(all, k)
		}
	}
	out := map[string]any{"settings": all, "version": version.Version, "commit": version.Commit}
	if s.TLS != nil {
		out["tls"] = s.TLS.Info(r.Context())
	}
	out["panel_public_ip"] = all[store.SetPanelPublicIP]
	writeJSON(w, 200, out)
}

func resolvesTo(ctx context.Context, domain, ip string) (bool, []string) {
	addrs, err := net.DefaultResolver.LookupHost(ctx, domain)
	if err != nil {
		return false, nil
	}
	for _, a := range addrs {
		if a == ip {
			return true, addrs
		}
	}
	return false, addrs
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	ctx := r.Context()
	warnings := []string{}
	myIP := s.S.Setting(ctx, store.SetPanelPublicIP)
	for k, v := range in {
		if !editableSettings[k] {
			badRequest(w, "تنظیم ناشناخته: "+k)
			return
		}
		v = strings.TrimSpace(v)
		switch k {
		case store.SetPanelDomain, store.SetSubDomain:
			if v != "" && !store.ValidAddress(v) {
				badRequest(w, "دامنه نامعتبر است: "+v)
				return
			}
			if v != "" && myIP != "" && net.ParseIP(v) == nil {
				if ok, addrs := resolvesTo(ctx, v, myIP); !ok {
					// spec: another domain is allowed but must point to this server's IP
					badRequest(w, fmt.Sprintf("دامنه %s به IP این سرور (%s) اشاره نمی‌کند (رکورد فعلی: %v). ابتدا رکورد A دامنه را تنظیم کنید", v, myIP, addrs))
					return
				}
			}
		case store.SetPanelPath, store.SetSubPath:
			if v == "" {
				v = "/"
			}
			if !pathRe.MatchString(v) {
				badRequest(w, "مسیر باید با / شروع شود و فقط شامل حروف انگلیسی، عدد، - و _ باشد")
				return
			}
			if k == store.SetSubPath && (v == "/" || strings.HasPrefix(v, "/api")) {
				badRequest(w, "مسیر اشتراک نمی‌تواند / یا /api باشد")
				return
			}
		case store.SetGeoIP:
			if v != "0" && v != "1" {
				v = "1"
			}
		case store.SetDNS:
			for _, d := range strings.Split(v, ",") {
				if net.ParseIP(strings.TrimSpace(d)) == nil {
					badRequest(w, "DNS باید فهرستی از IPها با کاما باشد")
					return
				}
			}
		case store.SetSubShowIP, store.SetAppAllowInsecure:
			if v != "0" && v != "1" {
				badRequest(w, "نمایش IP اختصاصی باید 0 یا 1 باشد")
				return
			}
		case store.SetSpeedScope:
			if v != "node" && v != "total" {
				badRequest(w, "حوزه محدودیت سرعت باید node یا total باشد")
				return
			}
		case store.SetXrayProxyHeader:
			// a secret header name the trusted proxy/CDN adds (empty = trust no
			// forwarded address, the default)
			if v != "" && (!proxyHeaderRe.MatchString(v) || publicForwardedHeaders[strings.ToLower(v)]) {
				badRequest(w, "نام هدر پراکسی مورد اعتماد باید ۱۲ تا ۶۴ نویسه (حروف، رقم، -) و غیرعمومی باشد")
				return
			}
		case store.SetDeviceExpiryDays:
			if n, err := strconv.Atoi(v); v != "" && (err != nil || n < 0 || n > 3650) {
				badRequest(w, "مدت انقضای دستگاه باید عددی بین ۰ تا ۳۶۵۰ روز باشد")
				return
			}
		case store.SetACMEEmail:
			if v != "" && !strings.Contains(v, "@") {
				badRequest(w, "ایمیل نامعتبر است")
				return
			}
		}
		in[k] = v
	}
	if p, sp := in[store.SetPanelPath], in[store.SetSubPath]; p != "" && sp != "" && strings.TrimRight(p, "/") == strings.TrimRight(sp, "/") {
		badRequest(w, "مسیر پنل و مسیر اشتراک نباید یکسان باشند")
		return
	}
	oldSub := s.S.Setting(ctx, store.SetSubDomain)
	for k, v := range in {
		if err := s.S.SetSetting(ctx, k, v); err != nil {
			writeErr(w, err)
			return
		}
	}
	if _, ok := in[store.SetSubDomain]; ok {
		// v1.7.0: the old name stays served for a while (apps move over)
		s.S.NoteSubDomainChange(ctx, oldSub, s.S.Setting(ctx, store.SetSubDomain), s.S.Setting(ctx, store.SetPanelDomain))
	}
	if d := in[store.SetPanelDomain]; d != "" && s.TLS != nil {
		go s.TLS.Obtain(context.Background(), d)
	}
	if d := in[store.SetSubDomain]; d != "" && s.TLS != nil {
		go s.TLS.Obtain(context.Background(), d)
	}
	if _, ok := in[store.SetXrayProxyHeader]; ok {
		s.audit(r, "xray_proxy_header_changed", "", "") // the name itself is a secret
	}
	if _, ok := in[store.SetSpeedScope]; ok {
		s.changed(r) // speed limits are rendered per node: push new states
	}
	s.audit(r, "settings_updated", "", fmt.Sprint(keys(in)))
	s.changed(r) // DNS / server name affect node state and remarks
	writeJSON(w, 200, map[string]any{"ok": true, "warnings": warnings})
}

func keys(m map[string]string) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

func (s *Server) obtainSSL(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain string `json:"domain"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	in.Domain = strings.TrimSpace(in.Domain)
	if !store.ValidAddress(in.Domain) || net.ParseIP(in.Domain) != nil {
		badRequest(w, "برای گواهی رایگان یک دامنه (نه IP) وارد کنید")
		return
	}
	if ip := s.S.Setting(r.Context(), store.SetPanelPublicIP); ip != "" {
		if ok, addrs := resolvesTo(r.Context(), in.Domain, ip); !ok {
			badRequest(w, fmt.Sprintf("دامنه %s به IP این سرور (%s) اشاره نمی‌کند (رکورد فعلی: %v)", in.Domain, ip, addrs))
			return
		}
	}
	if s.TLS == nil {
		badRequest(w, "مدیریت گواهی در این حالت اجرا فعال نیست")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := s.TLS.Obtain(ctx, in.Domain); err != nil {
		badRequest(w, "دریافت گواهی ناموفق بود: "+err.Error()+" (پورت 80 باید از اینترنت باز باشد)")
		return
	}
	if s.S.Setting(r.Context(), store.SetPanelDomain) == "" {
		s.S.SetSetting(r.Context(), store.SetPanelDomain, in.Domain)
	}
	s.audit(r, "ssl_obtained", in.Domain, "")
	writeJSON(w, 200, map[string]any{"ok": true, "tls": s.TLS.Info(r.Context())})
}

func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	name := "vaslid-backup-" + time.Now().Format("20060102-150405") + ".tar.gz"
	var buf bytes.Buffer
	if err := backup.Create(r.Context(), s.S.DB, s.Paths, &buf); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "backup_downloaded", name, "")
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(buf.Bytes())
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
	f, _, err := r.FormFile("file")
	if err != nil {
		badRequest(w, "فایل بکاپ را انتخاب کنید")
		return
	}
	defer f.Close()
	st, err := backup.Stage(f, 2<<30)
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	// Keep a safety copy of the current state first.
	var cur bytes.Buffer
	if err := backup.Create(r.Context(), s.S.DB, s.Paths, &cur); err == nil {
		os.WriteFile(s.Paths.DBPath+".before-restore-"+time.Now().Format("20060102-150405")+".tar.gz", cur.Bytes(), 0o600)
		// these copies hold the master key and the CA key: keep the 3 newest
		if old, _ := filepath.Glob(s.Paths.DBPath + ".before-restore-*.tar.gz"); len(old) > 3 {
			sort.Strings(old)
			for _, f := range old[:len(old)-3] {
				os.Remove(f)
			}
		}
	}
	s.audit(r, "backup_restored", st.Manifest.Version, "")
	s.S.DB.Close()
	if err := st.Install(s.Paths); err != nil {
		writeJSON(w, 500, map[string]string{"error": "بازیابی ناموفق بود: " + err.Error() + " — پنل با نسخه قبلی راه‌اندازی مجدد می‌شود"})
		go s.restartSoon()
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "restarting": true, "from_version": st.Manifest.Version})
	go s.restartSoon()
}

func (s *Server) restartSoon() {
	time.Sleep(700 * time.Millisecond)
	if s.Restart != nil {
		s.Restart()
	}
}

func (s *Server) restartPanel(w http.ResponseWriter, r *http.Request) {
	s.audit(r, "panel_restart", "", "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	go s.restartSoon()
}

// ---- SSH (node install / update / terminal) ----

type sshReq struct {
	Username   string `json:"username"`
	Port       int    `json:"port"`
	AuthMethod string `json:"auth_method"`
	Password   string `json:"password"`
	PrivateKey string `json:"private_key"`
	Passphrase string `json:"passphrase"`
	Command    string `json:"command"`
	// HostKeyFingerprint optionally pins the node's SSH host key before the
	// first connection ("SHA256:..." from the provider console).
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	// AcceptUnverifiedHostKey trusts the first host key seen (TOFU) when no
	// fingerprint is given; off by default.
	AcceptUnverifiedHostKey bool `json:"accept_unverified_host_key"`
}

var sshFPRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

func (s *Server) getSSH(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	c, err := s.S.GetSSH(r.Context(), id)
	if err != nil {
		writeJSON(w, 200, map[string]any{"saved": false})
		return
	}
	writeJSON(w, 200, map[string]any{"saved": true, "username": c.Username, "port": c.Port, "auth_method": c.AuthMethod, "host_key": c.HostKey})
}

func (s *Server) saveSSH(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in sshReq
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	secret := in.Password
	if in.AuthMethod == "key" {
		secret = in.PrivateKey
	}
	if _, err := s.S.GetNode(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	fp := strings.TrimSpace(in.HostKeyFingerprint)
	if fp != "" && !sshFPRe.MatchString(fp) {
		badRequest(w, "اثرانگشت کلید میزبان باید به شکل SHA256:... باشد (خروجی ssh-keygen -lf)")
		return
	}
	if fp == "" {
		if old, err := s.S.GetSSH(r.Context(), id); err == nil && old.HostKey != "" {
			fp = old.HostKey // already pinned
		} else if in.AcceptUnverifiedHostKey {
			fp = "TOFU"
		} else {
			badRequest(w, "اثرانگشت کلید میزبان سرور را وارد کنید (از کنسول ارائه‌دهنده یا ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)، یا پذیرش کلید در اولین اتصال را صریحاً انتخاب کنید")
			return
		}
	}
	if err := s.S.SaveSSH(r.Context(), store.SSHCred{NodeID: id, Username: in.Username, Port: in.Port, AuthMethod: in.AuthMethod, Secret: secret, Passphrase: in.Passphrase, HostKey: fp}); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "node_ssh_saved", strconvI(id), in.Username)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// deleteSSH forgets the node's SSH credentials, e.g. after a one-off install.
func (s *Server) deleteSSH(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.S.DeleteSSH(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "node_ssh_deleted", strconvI(id), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) sshTarget(ctx context.Context, nodeID int64) (*store.Node, sshx.Target, error) {
	n, err := s.S.GetNode(ctx, nodeID)
	if err != nil {
		return nil, sshx.Target{}, err
	}
	c, err := s.S.GetSSH(ctx, nodeID)
	if err != nil {
		return nil, sshx.Target{}, &store.ValidationError{Msg: "ابتدا اطلاعات ورود SSH را ذخیره کنید"}
	}
	t := sshx.Target{Host: n.Address, Port: c.Port, User: c.Username, HostKey: c.HostKey}
	switch c.HostKey {
	case "":
		// saved before fingerprints were required: refuse rather than trust
		// whatever answers
		return nil, sshx.Target{}, &store.ValidationError{Msg: "اثرانگشت کلید میزبان این نود ثبت نشده است؛ آن را در اطلاعات SSH وارد کنید"}
	case "TOFU":
		t.HostKey = "" // the admin chose to trust the first key; it is pinned after this connection
	}
	switch c.AuthMethod {
	case "key":
		t.PrivateKey, t.Passphrase = c.Secret, c.Passphrase
	case "panel_key":
		k, err := s.S.PanelSSHKey(ctx)
		if err != nil {
			return nil, sshx.Target{}, err
		}
		t.PrivateKey = k
	default:
		t.Password = c.Secret
	}
	return n, t, nil
}

// stdinScript marks a built command that is sent on stdin to a root shell.
const stdinScript = "\x00stdin\x00"

func (s *Server) runSSHJob(w http.ResponseWriter, r *http.Request, kind string, build func(n *store.Node) (string, error), after func(ctx context.Context, n *store.Node, j *jobs.Job) error) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	n, t, err := s.sshTarget(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	cmd, err := build(n)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "node_ssh_"+kind, n.Name, "")
	job := s.Jobs.Start(kind, n.Name, principal(r).AdminID, func(ctx context.Context, j *jobs.Job) error {
		j.Logf(fmt.Sprintf("» اتصال SSH به %s@%s:%d ...", t.User, t.Host, t.Port))
		c, err := sshx.Dial(ctx, t)
		if err != nil {
			return err
		}
		defer c.Close()
		if t.HostKey == "" || strings.HasPrefix(t.HostKey, "SHA256:") {
			s.S.PinSSHHostKey(context.Background(), n.ID, c.HostKey)
			if t.HostKey == "" {
				j.Logf("» کلید میزبان SSH (بدون اثرانگشت از پیش تأییدشده) ذخیره شد: " + c.Fingerprint + " — آن را با کنسول ارائه‌دهنده مقایسه کنید")
			} else {
				j.Logf("» اثرانگشت کلید میزبان SSH تأیید و ذخیره شد: " + c.Fingerprint)
			}
		}
		j.Logf("» اجرای دستور روی سرور نود ...")
		var stdin io.Reader
		run := cmd
		if body, ok := strings.CutPrefix(cmd, stdinScript); ok {
			run, stdin = "if [ \"$(id -u)\" = 0 ]; then bash -s; else sudo -n bash -s; fi", strings.NewReader(body+"\n")
		}
		if err := c.Run(ctx, run, stdin, j); err != nil {
			return fmt.Errorf("دستور با خطا پایان یافت: %w", err)
		}
		if after != nil {
			return after(ctx, n, j)
		}
		return nil
	})
	writeJSON(w, 200, map[string]string{"job_id": job.ID})
}

func (s *Server) waitOnline(ctx context.Context, n *store.Node, j *jobs.Job) error {
	j.Logf("» در انتظار آنلاین شدن نود در پنل ...")
	for i := 0; i < 24; i++ {
		res, err := s.Nodes.SyncNow(ctx, n.ID)
		if err == nil && res.Online {
			j.Logf("✔ نود آنلاین شد و با پنل همگام است. تمام شد.")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	return errors.New("نصب انجام شد اما نود در مهلت ۲ دقیقه آنلاین نشد؛ فایروال و پورت ایجنت را بررسی کنید")
}

func (s *Server) sshInstall(w http.ResponseWriter, r *http.Request) {
	s.runSSHJob(w, r, "install", func(n *store.Node) (string, error) {
		tok, err := s.S.CreateEnrollToken(r.Context(), n.ID, time.Hour)
		if err != nil {
			return "", err
		}
		cmd := nodes.InstallCommand(nodes.PanelURL(s.S, r.Context()), tok, n.AgentPort)
		// the command (with the one-time token) goes to the remote shell on
		// stdin, never into a command line (bash -c '...') the node's other
		// users could read while it runs (security review)
		return stdinScript + cmd, nil
	}, s.waitOnline)
}

func (s *Server) sshUpdate(w http.ResponseWriter, r *http.Request) {
	s.runSSHJob(w, r, "update", func(n *store.Node) (string, error) {
		cmd := nodes.UpdateCommand()
		return "if [ \"$(id -u)\" = 0 ]; then bash -c " + shq(cmd) + "; else sudo -n bash -c " + shq(cmd) + "; fi", nil
	}, s.waitOnline)
}

func (s *Server) sshExec(w http.ResponseWriter, r *http.Request) {
	var in sshReq
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if strings.TrimSpace(in.Command) == "" || len(in.Command) > 4000 {
		badRequest(w, "دستور را وارد کنید")
		return
	}
	// Terminal: the admin explicitly runs this command on their own node
	// (nodes permission required); it is audited verbatim.
	s.audit(r, "node_terminal", r.PathValue("id"), in.Command)
	s.runSSHJob(w, r, "terminal", func(*store.Node) (string, error) { return in.Command, nil }, nil)
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// jobStream streams job output as Server-Sent Events.
func (s *Server) jobStream(w http.ResponseWriter, r *http.Request) {
	j := s.Jobs.Get(r.PathValue("id"))
	if j == nil || (j.OwnerID != principal(r).AdminID && !principal(r).Owner) {
		writeErr(w, store.ErrNotFound)
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		badRequest(w, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	pos := 0
	for {
		lines, next, status, ch := j.Snapshot(pos)
		pos = next // absolute: lines trimmed meanwhile are skipped, never resent
		for _, l := range lines {
			// SSE lines end at \r or \n: neither may appear inside the data
			fmt.Fprintf(w, "data: %s\n\n", strings.NewReplacer("\r", " ", "\n", " ").Replace(l))
		}
		if status != jobs.Running {
			_, errText := j.Result()
			fmt.Fprintf(w, "event: done\ndata: {\"status\":%q,\"error\":%q}\n\n", status, errText)
			fl.Flush()
			return
		}
		fl.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-ch:
		case <-time.After(15 * time.Second):
			fmt.Fprint(w, ": keepalive\n\n")
		}
	}
}

// ---- migration ----

func (s *Server) migrate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host string `json:"host"`
		sshReq
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if !store.ValidAddress(in.Host) {
		badRequest(w, "آدرس سرور مقصد نامعتبر است")
		return
	}
	// The whole backup, master key included, goes to this server: it must be
	// the server the admin verified (security review: migration trusted
	// whatever host key answered).
	fp := strings.TrimSpace(in.HostKeyFingerprint)
	switch {
	case sshFPRe.MatchString(fp):
	case fp == "" && in.AcceptUnverifiedHostKey:
	default:
		badRequest(w, "اثرانگشت کلید میزبان سرور مقصد را وارد کنید (SHA256:... از کنسول ارائه‌دهنده)")
		return
	}
	t := sshx.Target{Host: in.Host, Port: in.Port, User: in.Username, Password: in.Password, PrivateKey: in.PrivateKey, Passphrase: in.Passphrase, HostKey: fp}
	if t.Port == 0 {
		t.Port = 22
	}
	s.audit(r, "migration_started", in.Host, fp)
	job := s.Jobs.Start("migrate", in.Host, principal(r).AdminID, func(ctx context.Context, j *jobs.Job) error {
		j.Logf("» ساخت بکاپ کامل از پنل ...")
		var buf bytes.Buffer
		if err := backup.Create(ctx, s.S.DB, s.Paths, &buf); err != nil {
			return err
		}
		bin, err := os.ReadFile(s.Executable)
		if err != nil {
			return fmt.Errorf("خواندن فایل اجرایی پنل: %w", err)
		}
		sum := sha256.Sum256(bin)
		j.Logf(fmt.Sprintf("» بکاپ %d بایت، فایل اجرایی %d بایت", buf.Len(), len(bin)))
		j.Logf(fmt.Sprintf("» اتصال SSH به %s@%s:%d ...", t.User, t.Host, t.Port))
		c, err := sshx.Dial(ctx, t)
		if err != nil {
			return err
		}
		defer c.Close()
		sudo := "if [ \"$(id -u)\" = 0 ]; then S=; else S='sudo -n'; fi; "
		j.Logf("» ارسال فایل‌ها به سرور مقصد ...")
		if err := c.Run(ctx, "umask 077; mkdir -p /tmp/vaslid-migrate && cat > /tmp/vaslid-migrate/vaslid-panel", bytes.NewReader(bin), j); err != nil {
			return err
		}
		if err := c.Run(ctx, "umask 077; cat > /tmp/vaslid-migrate/backup.tar.gz", bytes.NewReader(buf.Bytes()), j); err != nil {
			return err
		}
		check := fmt.Sprintf("echo '%s  /tmp/vaslid-migrate/vaslid-panel' | sha256sum -c -", hex.EncodeToString(sum[:]))
		if err := c.Run(ctx, check, nil, j); err != nil {
			return errors.New("فایل اجرایی ارسال‌شده سالم نیست (checksum)")
		}
		j.Logf("» نصب پنل و بازیابی اطلاعات روی سرور مقصد ...")
		domain := s.S.Setting(ctx, store.SetPanelDomain)
		if err := c.Run(ctx, migrateSetupCmd(sudo, domain), nil, j); err != nil {
			return fmt.Errorf("نصب روی مقصد ناموفق بود: %w", err)
		}
		j.Logf("✔ انتقال کامل شد. رکورد DNS دامنه " + domain + " را به IP سرور جدید (" + in.Host + ") تغییر دهید؛ نودها پس از تغییر DNS به پنل جدید وصل می‌مانند.")
		return nil
	})
	writeJSON(w, 200, map[string]string{"job_id": job.ID})
}

var _ = io.Discard

// migrateSetupCmd installs and restores the panel on the migration target.
// The DNS check is skipped: during a migration the domain still points to
// the old panel (which keeps serving) and is switched only afterwards; the
// TLS certificate comes from the backup. Real test (rc.2): the setup refused
// with "p.vaslid.com resolves to [old IP], not to this server".
func migrateSetupCmd(sudo, domain string) string {
	return sudo + "chmod 755 /tmp/vaslid-migrate/vaslid-panel && $S /tmp/vaslid-migrate/vaslid-panel setup --restore /tmp/vaslid-migrate/backup.tar.gz --domain " + shq(domain) + " --skip-dns-check --yes; r=$?; rm -rf /tmp/vaslid-migrate; exit $r"
}
