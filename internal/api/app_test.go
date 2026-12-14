package api

import (
	"time"

	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/apk"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// appDev simulates the app: a P-256 device key and its tokens.
type appDev struct {
	h       *harness
	key     *ecdsa.PrivateKey
	spki    []byte
	id      int64
	access  string
	refresh string
}

func newAppDev(h *harness) *appDev {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return &appDev{h: h, key: k, spki: spki}
}

func (d *appDev) sign(msg string) string {
	sum := sha256.Sum256([]byte(msg))
	sig, _ := ecdsa.SignASN1(rand.Reader, d.key, sum[:])
	return base64.StdEncoding.EncodeToString(sig)
}

func (d *appDev) call(method, path string, body any, bearer string) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, d.h.ts.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := d.h.ts.Client().Do(req)
	if err != nil {
		d.h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	raw, _ := io.ReadAll(resp.Body)
	if json.Unmarshal(raw, &m) != nil {
		m = map[string]any{"_raw": string(raw)}
	}
	return resp.StatusCode, m
}

func (d *appDev) nonce() string {
	code, m := d.call("POST", "/api/app/v1/challenge", nil, "")
	if code != 200 {
		d.h.t.Fatalf("challenge: %d %v", code, m)
	}
	return m["nonce"].(string)
}

func (d *appDev) enroll(code string) (int, map[string]any) {
	n := d.nonce()
	kid := keyID(d.spki)
	st, m := d.call("POST", "/api/app/v1/enroll", map[string]any{"code": code, "nonce": n, "public_key": base64.StdEncoding.EncodeToString(d.spki),
		"signature": d.sign("vaslid-enroll\n" + n + "\n" + kid), "device": map[string]any{"name": "Pixel test", "os_version": "16", "app_version": "1.0.0", "app_build": 1000000, "flavor": "direct"}}, "")
	if st == 200 {
		d.id = int64(m["device_id"].(float64))
		d.take(m)
	}
	return st, m
}

func (d *appDev) take(m map[string]any) {
	t := m["tokens"].(map[string]any)
	d.access, d.refresh = t["access_token"].(string), t["refresh_token"].(string)
}

func (d *appDev) refreshWith(rt string) (int, map[string]any) {
	n := d.nonce()
	return d.call("POST", "/api/app/v1/token", map[string]any{"device_id": d.id, "refresh_token": rt, "nonce": n,
		"signature": d.sign("vaslid-refresh\n" + n + "\n" + strconv.FormatInt(d.id, 10))}, "")
}

func TestAppEnrollTokensAndRevocation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "appuser", DataLimitGB: 5}, 0)
	code, err := h.s.SetLoginCode(ctx, u.ID, "")
	if err != nil || len(code) != 6 {
		t.Fatalf("code %q %v", code, err)
	}
	// info is public and says nothing about users
	d := newAppDev(h)
	if st, m := d.call("GET", "/api/app/v1/info", nil, ""); st != 200 || m["app_enabled"] != true {
		t.Fatalf("info %d %v", st, m)
	}
	// a wrong code: generic answer
	if st, m := d.enroll("ZZZZZ2"); st != 400 || m["error"] != "code_invalid" {
		t.Fatalf("bad code: %d %v", st, m)
	}
	// replaying a nonce fails
	n := d.nonce()
	body := map[string]any{"code": code, "nonce": n, "public_key": base64.StdEncoding.EncodeToString(d.spki), "signature": d.sign("vaslid-enroll\n" + n + "\n" + keyID(d.spki))}
	if st, _ := d.call("POST", "/api/app/v1/enroll", body, ""); st != 200 {
		t.Fatalf("enroll: %d", st)
	}
	if st, m := d.call("POST", "/api/app/v1/enroll", body, ""); st != 400 || m["error"] != "challenge_invalid" {
		t.Fatalf("nonce replay: %d %v", st, m)
	}
	// a signature by another key is refused
	other := newAppDev(h)
	n = other.nonce()
	if st, m := other.call("POST", "/api/app/v1/enroll", map[string]any{"code": code, "nonce": n, "public_key": base64.StdEncoding.EncodeToString(other.spki),
		"signature": d.sign("vaslid-enroll\n" + n + "\n" + keyID(other.spki))}, ""); st != 400 || m["error"] != "signature_invalid" {
		t.Fatalf("foreign signature: %d %v", st, m)
	}
	// lower-case code with a Persian digit and separators is accepted
	d2 := newAppDev(h)
	fancy := strings.ToLower(code[:3]) + "-" + code[3:]
	fancy = strings.NewReplacer("2", "۲", "3", "۳").Replace(fancy)
	if st, m := d2.enroll(fancy); st != 200 || m["confidence"] != "software" {
		t.Fatalf("normalized code: %d %v", st, m)
	}
	if st, m := d2.call("GET", "/api/app/v1/account", nil, d2.access); st != 200 || m["user"].(map[string]any)["username"] != "appuser" {
		t.Fatalf("account %d %v", st, m)
	}
	if st, m := d2.call("GET", "/api/app/v1/config", nil, d2.access); st != 200 || m["version"] == nil {
		t.Fatalf("config %d %v", st, m)
	}
	// refresh rotates; the old refresh token again revokes the device
	old := d2.refresh
	st, m := d2.refreshWith(old)
	if st != 200 {
		t.Fatalf("refresh %d %v", st, m)
	}
	d2.take(m)
	if st, m := d2.refreshWith(old); st != 401 || m["error"] != "device_revoked" {
		t.Fatalf("reuse: %d %v", st, m)
	}
	// revocation deletes the tokens: the access token is unknown, and the
	// app's refresh attempt learns that the device was revoked
	if st, _ := d2.call("GET", "/api/app/v1/account", nil, d2.access); st != 401 {
		t.Fatalf("revoked device still served: %d", st)
	}
	if st, m := d2.refreshWith(d2.refresh); st != 401 || m["error"] != "device_revoked" {
		t.Fatalf("refresh of a revoked device: %d %v", st, m)
	}
	// device limit 3 (default): third device ok, fourth refused (d2 revoked does not count)
	d3, d4, d5 := newAppDev(h), newAppDev(h), newAppDev(h)
	if st, _ := d3.enroll(code); st != 200 {
		t.Fatal("third")
	}
	if st, _ := d4.enroll(code); st != 200 {
		t.Fatal("fourth (one revoked)")
	}
	if st, m := d5.enroll(code); st != 403 || m["error"] != "device_limit" && m["error"] != "login_limit" {
		t.Fatalf("limit: %d %v", st, m)
	}
	// admin revoke → access token dead at once
	h.login("owner", "owner-password-1", "")
	if st, _ := h.do("POST", fmt.Sprintf("/api/app/devices/%d/revoke", d3.id), nil, true); st != 200 {
		t.Fatal("admin revoke")
	}
	if st, _ := d3.call("GET", "/api/app/v1/config", nil, d3.access); st != 401 {
		t.Fatal("revoked access token accepted")
	}
	// force logout: tokens dead, device not revoked
	if st, _ := h.do("POST", fmt.Sprintf("/api/app/devices/%d/logout", d4.id), nil, true); st != 200 {
		t.Fatal("admin logout")
	}
	if st, _ := d4.call("GET", "/api/app/v1/config", nil, d4.access); st != 401 {
		t.Fatal("logged out access token accepted")
	}
	if st, _ := d4.refreshWith(d4.refresh); st != 401 {
		t.Fatal("logged out refresh accepted")
	}
	// disabled user: config carries no endpoints
	d6 := newAppDev(h)
	h.s.PatchAppAccess(ctx, u.ID, store.AppAccessPatch{ResetLogins: true, MaxDevices: ptr(0)})
	if st, m := d6.enroll(code); st != 200 {
		t.Fatalf("d6 %d %v", st, m)
	}
	h.do("POST", fmt.Sprintf("/api/users/%d/status", u.ID), map[string]string{"status": "disabled"}, true)
	if st, m := d6.call("GET", "/api/app/v1/config", nil, d6.access); st != 200 || len(m["endpoints"].([]any)) != 0 || m["blocked"] == nil {
		t.Fatalf("disabled user config: %d %v", st, m)
	}
	// the audit log and events never contain the code
	ev, _ := h.s.ListAppEvents(ctx, "", 0, 1000)
	for _, e := range ev {
		if strings.Contains(e.Detail, code) {
			t.Fatal("code in events")
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestAppLoginBruteForceBudget(t *testing.T) {
	h := newHarness(t)
	d := newAppDev(h)
	blocked := 0
	for i := 0; i < enrollFailPerIP+3; i++ {
		st, _ := d.enroll("ABCDE" + string(store.CodeAlphabet[i%len(store.CodeAlphabet)]))
		if st == 429 {
			blocked++
		}
	}
	if blocked != 3 {
		t.Fatalf("blocked %d, want 3", blocked)
	}
	// even the right code is refused while the budget is spent
	ctx := context.Background()
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "bruteforce"}, 0)
	code, _ := h.s.SetLoginCode(ctx, u.ID, "")
	if st, _ := newAppDev(h).enroll(code); st != 429 {
		t.Fatal("budget not enforced for the right code")
	}
}

func TestAppSessionLimit(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "sess"}, 0)
	code, _ := h.s.SetLoginCode(ctx, u.ID, "")
	h.s.PatchAppAccess(ctx, u.ID, store.AppAccessPatch{MaxSessions: ptr(1)})
	a, b := newAppDev(h), newAppDev(h)
	a.enroll(code)
	b.enroll(code)
	before := time.Now().UnixMilli()
	_, m := a.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting", "protocol": "vless"}, a.access)
	// v1.4.0: the panel's clock, for the app's clock-skew check
	if ms, _ := m["server_time_ms"].(float64); int64(ms) < before || int64(ms) > time.Now().UnixMilli() {
		t.Fatalf("server_time_ms %v", m["server_time_ms"])
	}
	if m["allowed"] != true {
		t.Fatalf("first session refused %v", m)
	}
	if _, m := b.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting"}, b.access); m["allowed"] != false || m["reason"] != "session_limit" {
		t.Fatalf("second session allowed %v", m)
	}
	a.call("POST", "/api/app/v1/state", map[string]any{"state": "disconnected"}, a.access)
	if _, m := b.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting"}, b.access); m["allowed"] != true {
		t.Fatalf("slot not freed %v", m)
	}
}

// v1.4.0 (W-14, App + V2Box + a third device): the device limit is one
// limit for the app and the other clients. Limit 2: V2Box on phone B and a
// laptop online on the nodes -> the app on a third address is refused with
// device_limit; the app on the address of an online device (same NAT) is not
// a new device; once a device goes, the app connects.
func TestAppDeviceLimitSharedWithOtherClients(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "devshare", DeviceLimit: 2}, 0)
	code, _ := h.s.SetLoginCode(ctx, u.ID, "")
	n, _ := h.s.CreateNode(ctx, store.NodeInput{Name: "n", Address: "n.example.com", AgentPort: 62050, UsageRatio: 1})
	a := newAppDev(h)
	a.enroll(code)
	if _, m := a.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting", "protocol": "vless"}, a.access); m["allowed"] != true {
		t.Fatalf("app refused with no other device online: %v", m)
	}
	now := time.Now().Unix()
	h.s.SyncSessions(ctx, n.ID, []contract.Session{
		{UserID: u.ID, Protocol: "vless", DeviceKey: "ip:198.51.100.20", RemoteIP: "198.51.100.20", StartedAt: now},  // V2Box, phone B
		{UserID: u.ID, Protocol: "trojan", DeviceKey: "ip:198.51.100.30", RemoteIP: "198.51.100.30", StartedAt: now}, // laptop
	})
	if _, m := a.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting", "protocol": "vless"}, a.access); m["allowed"] != false || m["reason"] != "device_limit" {
		t.Fatalf("third device admitted: %v", m)
	}
	// the app behind the same address as an online device: not a new device
	h.s.SyncSessions(ctx, n.ID, []contract.Session{
		{UserID: u.ID, Protocol: "vless", DeviceKey: "ip:198.51.100.20", RemoteIP: "198.51.100.20", StartedAt: now},
		{UserID: u.ID, Protocol: "trojan", DeviceKey: "ip:127.0.0.1", RemoteIP: "127.0.0.1", StartedAt: now},
	})
	if _, m := a.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting", "protocol": "vless"}, a.access); m["allowed"] != true {
		t.Fatalf("app on an online device's address refused: %v", m)
	}
	// the laptop goes: room for the app
	h.s.SyncSessions(ctx, n.ID, []contract.Session{{UserID: u.ID, Protocol: "vless", DeviceKey: "ip:198.51.100.20", RemoteIP: "198.51.100.20", StartedAt: now}})
	if _, m := a.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting", "protocol": "vless"}, a.access); m["allowed"] != true {
		t.Fatalf("app refused with one other device online: %v", m)
	}
}

// uploadFixture publishes the test APK as the active release.
func uploadFixture(t *testing.T, h *harness) map[string]any {
	releasePackage = "com.vaslid.fixture"
	t.Cleanup(func() { releasePackage = AppPackage })
	data, err := os.ReadFile("../apk/testdata/fixture.apk")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "app.apk")
	fw.Write(data)
	mw.WriteField("flavor", "direct")
	mw.Close()
	req, _ := http.NewRequest("POST", h.ts.URL+"/api/app/releases", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", h.csrf)
	resp, err := h.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var rel map[string]any
	json.NewDecoder(resp.Body).Decode(&rel)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("upload %d %v", resp.StatusCode, rel)
	}
	if st, _ := h.do("POST", fmt.Sprintf("/api/app/releases/%d/activate", int64(rel["id"].(float64))), map[string]bool{"mandatory": false}, true); st != 200 {
		t.Fatal("activate")
	}
	return rel
}

func TestAppDownloadTicketsAndLimit(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	rel := uploadFixture(t, h)
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "dluser"}, 0)
	c := h.ts.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ticket := func() (string, int) {
		form := "csrf=" + h.srv.subAppCSRF(u.SubToken)
		r, err := c.Post(h.ts.URL+"/sub/"+u.SubToken+"/app/ticket", "application/x-www-form-urlencoded", strings.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.Header.Get("Location"), r.StatusCode
	}
	get := func(loc, method, rng string) (*http.Response, []byte) {
		req, _ := http.NewRequest(method, h.ts.URL+loc, nil)
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return r, b
	}
	// CSRF required
	if r, _ := c.Post(h.ts.URL+"/sub/"+u.SubToken+"/app/ticket", "application/x-www-form-urlencoded", strings.NewReader("csrf=x")); r.StatusCode != 400 {
		t.Fatalf("ticket without csrf: %d", r.StatusCode)
	}
	loc, st := ticket()
	if st != 303 || !strings.Contains(loc, "/app/get/") {
		t.Fatalf("ticket %d %q", st, loc)
	}
	// HEAD and ranges never count
	if r, _ := get(loc, "HEAD", ""); r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/vnd.android.package-archive" {
		t.Fatalf("head %d", r.StatusCode)
	}
	if s := h.s.DownloadStatus(ctx, u.ID, "", ""); s.User != 0 {
		t.Fatal("HEAD counted")
	}
	r, part := get(loc, "GET", "bytes=0-99")
	if r.StatusCode != 206 || len(part) != 100 {
		t.Fatalf("range %d %d", r.StatusCode, len(part))
	}
	r, full := get(loc, "GET", "")
	if r.StatusCode != 200 || !bytes.Equal(full[:100], part) {
		t.Fatal("full download")
	}
	if s := h.s.DownloadStatus(ctx, u.ID, "", ""); s.User != 1 {
		t.Fatalf("one ticket must count once: %d", s.User)
	}
	// the served file is stamped with the panel address and still valid
	info, err := apk.InspectBytes(full)
	if err != nil || info.SignerSHA256 != rel["signer_sha256"] {
		t.Fatalf("served APK: %v", err)
	}
	stamp, err := apk.ReadStamp(full)
	if err != nil || !strings.Contains(string(stamp), `"panel":"https://`) {
		t.Fatalf("stamp %q %v", stamp, err)
	}
	// second ticket: ok; third: limit (2 per day)
	loc2, _ := ticket()
	get(loc2, "GET", "")
	if _, st := ticket(); st != 429 {
		t.Fatalf("third download allowed: %d", st)
	}
	// admin reset → downloads again; parallel tickets cannot pass the limit
	if st, _ := h.do("POST", fmt.Sprintf("/api/users/%d/app/reset-downloads", u.ID), nil, true); st != 200 {
		t.Fatal("reset")
	}
	locs := []string{}
	for i := 0; i < 2; i++ {
		l, _ := ticket()
		locs = append(locs, l)
	}
	// tickets are issued while under the limit; issue a third before any is used
	h.s.NewDownloadTicket(ctx, ticketHash("x3"+strings.Repeat("A", 40)), u.ID, int64(rel["id"].(float64)), "", "", 600)
	locs = append(locs, "/sub/"+u.SubToken+"/app/get/x3"+strings.Repeat("A", 40)+"/f.apk")
	var wg sync.WaitGroup
	codes := make([]int, len(locs))
	for i, l := range locs {
		wg.Add(1)
		go func(i int, l string) {
			defer wg.Done()
			r, _ := get(l, "GET", "")
			codes[i] = r.StatusCode
		}(i, l)
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		}
	}
	if ok != 2 {
		t.Fatalf("parallel downloads: %v", codes)
	}
	// an unknown or expired ticket
	if r, _ := get("/sub/"+u.SubToken+"/app/get/"+strings.Repeat("B", 43)+"/f.apk", "GET", ""); r.StatusCode != 410 {
		t.Fatalf("unknown ticket %d", r.StatusCode)
	}
}

func TestSubscriptionPageShowsAppCodeAndDownload(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "pageuser"}, 0)
	page := func() string {
		req, _ := http.NewRequest("GET", h.ts.URL+"/sub/"+u.SubToken, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 15)")
		req.Header.Set("Accept", "text/html")
		r, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return string(b)
	}
	// no release yet: the code (auto-created) and the pairing link
	p := page()
	a, _ := h.s.GetAppAccess(ctx, u.ID, true)
	if !a.HasCode || !strings.Contains(p, ">"+a.Code+"<") || !strings.Contains(p, "vaslid://pair?panel=") || strings.Contains(p, "/app/ticket") {
		t.Fatal("app card without code/pairing link, or a download button without release")
	}
	uploadFixture(t, h)
	p = page()
	if !strings.Contains(p, `action="/sub/`+u.SubToken+`/app/ticket"`) || !strings.Contains(p, "1.2.3-test") {
		t.Fatal("download form missing")
	}
	// hidden code: not on the page
	h.s.PatchAppAccess(ctx, u.ID, store.AppAccessPatch{CodeVisible: ptr(0)})
	if strings.Contains(page(), ">"+a.Code+"<") {
		t.Fatal("hidden code shown")
	}
	// app disabled for the user: no card
	h.s.PatchAppAccess(ctx, u.ID, store.AppAccessPatch{AppEnabled: ptr(false)})
	if strings.Contains(page(), `id="vaslid-app"`) {
		t.Fatal("card shown with app disabled")
	}
}

// An app update downloads the release file itself: its sha256 is the one
// the ticket promised (the app refuses anything else). Found on the emulator:
// the update was served stamped and failed with hash_mismatch.
func TestAppUpdateTicketServesPromisedHash(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	rel := uploadFixture(t, h)
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "upduser"}, 0)
	code, err := h.s.SetLoginCode(ctx, u.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	d := newAppDev(h)
	st, m := d.enroll(code)
	if st != 200 {
		t.Fatalf("enroll %d %v", st, m)
	}
	d.take(m)
	st, tk := d.call("POST", "/api/app/v1/update-ticket", nil, d.access)
	if st != 200 || tk["sha256"] != rel["sha256"] {
		t.Fatalf("ticket %d %v", st, tk)
	}
	resp, err := h.ts.Client().Get(tk["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	sum := sha256.Sum256(body)
	if resp.StatusCode != 200 || hex.EncodeToString(sum[:]) != tk["sha256"] {
		t.Fatalf("update download %d: sha256 %x, ticket promised %v", resp.StatusCode, sum, tk["sha256"])
	}
	if stamp, err := apk.ReadStamp(body); err != nil || len(stamp) != 0 {
		t.Fatalf("update download stamped or unreadable: %q %v", stamp, err)
	}
}

// Security review 100: GET /api/settings returned the sealed panel SSH
// private key and the sealed login-code HMAC key to settings admins.
func TestSettingsNeverReturnSecrets(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	if _, err := h.s.SetLoginCode(ctx, mustUser(t, h, "secretsuser").ID, ""); err != nil { // creates app_code_key
		t.Fatal(err)
	}
	h.s.SetSetting(ctx, "panel_ssh_key", h.s.Box.MustSeal("-----BEGIN OPENSSH PRIVATE KEY----- test"))
	h.s.SetSetting(ctx, store.SetHetznerToken, h.s.Box.MustSeal("hz-test-token"))
	code, m := h.do("GET", "/api/settings", nil, false)
	if code != 200 {
		t.Fatal(code)
	}
	raw, _ := json.Marshal(m)
	for _, bad := range []string{"vsb1:", "panel_ssh_key", "app_code_key", "sub_csrf_key", "hetzner_token", "OPENSSH", "hz-test-token"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("settings response contains %q", bad)
		}
	}
}

func mustUser(t *testing.T, h *harness, name string) *store.User {
	u, err := h.s.CreateUser(context.Background(), store.UserInput{Username: name}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// v1.4.0 (W-36): app endpoints carry the country code and city of their
// IP's location (the node's primary IP when the host has no own IP) for the
// app's flags and groups.
func TestAppConfigEndpointGeo(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	n, _ := h.s.CreateNode(ctx, store.NodeInput{Name: "n1", Address: "n1.example.com"})
	ip, err := h.s.AddNodeIP(ctx, n.ID, store.NodeIPInput{PublicIP: "203.0.113.7", Kind: "primary"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.SetIPGeo(ctx, ip.ID, &store.IPGeo{Country: "Germany", CountryCode: "de", City: "Nuremberg", Lat: 49.45, Lon: 11.08, Source: "manual", Manual: true}); err != nil {
		t.Fatal(err)
	}
	wa, _ := protocols.Adapter("wireguard")
	cfg, sec, _ := wa.Normalize(protocols.CoreInput{Config: json.RawMessage(`{"port":51820}`)}, nil, protocols.Env{})
	c, _ := h.s.SaveCore(ctx, &store.Core{Name: "wg", Protocol: "wireguard", Config: cfg, Secrets: sec})
	h.s.SetCoreNodes(ctx, c.ID, []int64{n.ID})
	h.s.SetCoreNodeStatus(ctx, c.ID, n.ID, "running", "")
	if _, err := protocols.SyncAutoHosts(ctx, h.s, nil, true); err != nil {
		t.Fatal(err)
	}
	hosts, _ := h.s.ListHosts(ctx, "")
	for _, x := range hosts {
		x.Public = true
		if _, err := h.s.SaveHost(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "geouser", DataLimitGB: 5}, 0)
	code, _ := h.s.SetLoginCode(ctx, u.ID, "")
	d := newAppDev(h)
	if st, m := d.enroll(code); st != 200 {
		t.Fatalf("enroll %d %v", st, m)
	}
	st, m := d.call("GET", "/api/app/v1/config", nil, d.access)
	eps, _ := m["endpoints"].([]any)
	if st != 200 || len(eps) != 1 {
		t.Fatalf("config %d %v", st, m)
	}
	e := eps[0].(map[string]any)
	if e["country_code"] != "DE" || e["city"] != "Nuremberg" || e["country"] != "Germany" || e["node_name"] != "n1" {
		t.Fatalf("endpoint geo: %v", e)
	}
	// v1.4.0 (W-34): the subscription page shows the same location, in the
	// summary (with the number of configs there) and on the config
	req, _ := http.NewRequest("GET", h.ts.URL+"/sub/"+u.SubToken, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 15)")
	req.Header.Set("Accept", "text/html")
	r, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	p := string(b)
	loc := `<li><span class="flag" aria-hidden="true">🇩🇪</span><bdi>Nuremberg · Germany</bdi><span class="n"><span data-l="fa">۱</span>`
	if !strings.Contains(p, `id="locations"`) || !strings.Contains(p, loc) {
		t.Fatal("page without the server location summary")
	}
	if !strings.Contains(p, `<div class="place"><span class="flag" aria-hidden="true">🇩🇪</span><bdi>Nuremberg · Germany</bdi></div>`) {
		t.Fatal("config without its location")
	}
}

// TestAppTextsLegalExitIPAPI (V-17/V-18/V-19): the admin saves texts, legal
// information and the exit IP toggle; a removed override is gone (not kept
// by decoding into the saved map); the app's account response carries them.
func TestAppTextsLegalExitIPAPI(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	code, raw := h.do("GET", "/api/app/text-keys", nil, false)
	var keys []store.AppTextKey
	json.Unmarshal([]byte(raw["_raw"].(string)), &keys)
	if code != 200 || len(keys) < 10 || keys[0].Fa == "" {
		t.Fatalf("text keys: %d %d", code, len(keys))
	}
	_, set := h.do("GET", "/api/app/settings", nil, false)
	set["texts"] = map[string]any{"connect": map[string]any{"fa": "وصل شو", "en": "Go"}, "disconnect": map[string]any{"en": "Stop"}}
	set["legal"] = map[string]any{"operator_en": "Example Ltd", "privacy_url": "https://example.com/p"}
	set["hide_exit_ip"] = true
	if code, m := h.do("PUT", "/api/app/settings", set, true); code != 200 {
		t.Fatalf("save: %d %v", code, m)
	}
	delete(set, "texts")
	set["texts"] = map[string]any{"connect": map[string]any{"fa": "وصل شو", "en": "Go"}}
	if code, m := h.do("PUT", "/api/app/settings", set, true); code != 200 || len(m["texts"].(map[string]any)) != 1 {
		t.Fatalf("removed override kept: %d %v", code, m["texts"])
	}
	set["texts"] = map[string]any{"login_privacy": map[string]any{"fa": "x"}} // a fixed statement
	if code, _ := h.do("PUT", "/api/app/settings", set, true); code != 400 {
		t.Fatalf("unknown text key accepted: %d", code)
	}
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "textuser", DataLimitGB: 5}, 0)
	lc, _ := h.s.SetLoginCode(ctx, u.ID, "")
	d := newAppDev(h)
	if st, _ := d.enroll(lc); st != 200 {
		t.Fatal(st)
	}
	_, m := d.call("GET", "/api/app/v1/account", nil, d.access)
	s := m["settings"].(map[string]any)
	if s["hide_exit_ip"] != true || s["texts"].(map[string]any)["connect"].(map[string]any)["en"] != "Go" || s["legal"].(map[string]any)["operator_en"] != "Example Ltd" {
		t.Fatalf("app settings: %v", s)
	}
}

// v1.7.0 (X-11, X-12): "refresh every app": the revision reaches the apps
// with /state, /config records "received", /state with applied_rev records
// "applied"; an app before v1.4.0 is "unsupported"; at most once a minute;
// a required update needs a published APK; a popup reset bumps its revision
// and a normal save keeps it.
func TestAppRefreshAllAndPopups(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "refr"}, 0)
	code, _ := h.s.SetLoginCode(ctx, u.ID, "")
	h.s.PatchAppAccess(ctx, u.ID, store.AppAccessPatch{MaxDevices: ptr(5)})
	newer, old := newAppDev(h), newAppDev(h)
	newer.enroll(code)
	old.enroll(code)
	h.s.TouchAppDevice(ctx, newer.id, "198.51.100.7", "1.4.0", 1_004_000, "", "", 0)
	if st, m := h.do("POST", "/api/app/refresh-all", map[string]any{"spread_seconds": 30}, true); st != 200 || m["rev"].(float64) != 1 {
		t.Fatalf("refresh-all: %d %v", st, m)
	}
	if st, _ := h.do("POST", "/api/app/refresh-all", nil, true); st != 429 {
		t.Fatalf("second request within a minute: %d", st)
	}
	_, m := newer.call("POST", "/api/app/v1/state", map[string]any{"state": "connected"}, newer.access)
	if m["refresh_rev"].(float64) != 1 || m["refresh_spread_s"].(float64) != 30 {
		t.Fatalf("state answer: %v", m)
	}
	status := func() map[string]string {
		_, m := h.do("GET", "/api/app/refresh-status", nil, false)
		out := map[string]string{}
		for _, d := range m["devices"].([]any) {
			d := d.(map[string]any)
			out[fmt.Sprint(int64(d["device_id"].(float64)))] = d["status"].(string)
		}
		return out
	}
	id := func(d *appDev) string { return fmt.Sprint(d.id) }
	if s := status(); s[id(newer)] != "prepared" || s[id(old)] != "unsupported" {
		t.Fatalf("before fetch: %v", s)
	}
	if st, _ := newer.call("GET", "/api/app/v1/config", nil, newer.access); st != 200 {
		t.Fatal(st)
	}
	if s := status(); s[id(newer)] != "received" {
		t.Fatalf("after /config: %v", s)
	}
	newer.call("POST", "/api/app/v1/state", map[string]any{"state": "connected", "applied_rev": 1, "apply_error": "engine"}, newer.access)
	if s := status(); s[id(newer)] != "failed" {
		t.Fatalf("after a failed apply: %v", s)
	}
	newer.call("POST", "/api/app/v1/state", map[string]any{"state": "connected", "applied_rev": 1}, newer.access)
	// a revision the panel never issued is ignored
	newer.call("POST", "/api/app/v1/state", map[string]any{"state": "connected", "applied_rev": 99}, newer.access)
	if s := status(); s[id(newer)] != "applied" {
		t.Fatalf("after apply: %v", s)
	}

	// popups
	_, set := h.do("GET", "/api/app/settings", nil, false)
	set["popups"] = map[string]any{"update": map[string]any{"enabled": true, "required": true}}
	if st, _ := h.do("PUT", "/api/app/settings", set, true); st != 400 {
		t.Fatalf("required update without an APK accepted: %d", st)
	}
	// v1.8.0: a dialog that cannot be closed needs an APK just as much
	set["popups"] = map[string]any{"update": map[string]any{"enabled": true, "allow_dismiss": false}}
	if st, _ := h.do("PUT", "/api/app/settings", set, true); st != 400 {
		t.Fatalf("non-dismissible update without an APK accepted: %d", st)
	}
	set["popups"] = map[string]any{"welcome": map[string]any{"enabled": true, "text_fa": "خوش آمدید", "max_shows": 1},
		"maintenance": map[string]any{"enabled": true, "text_en": "maintenance ‮reversed"}}
	if st, _ := h.do("PUT", "/api/app/settings", set, true); st != 400 {
		t.Fatalf("bidi override accepted: %d", st)
	}
	set["popups"] = map[string]any{"welcome": map[string]any{"enabled": true, "text_fa": "خوش آمدید", "max_shows": 1}}
	set["refresh"] = map[string]any{"interval_minutes": 5}
	if st, _ := h.do("PUT", "/api/app/settings", set, true); st != 400 {
		t.Fatalf("5 min interval accepted: %d", st)
	}
	set["refresh"] = map[string]any{"interval_minutes": 360, "on_connect": true}
	set["hide_unsupported"] = true
	set["legal"] = map[string]any{"hidden": true, "title_fa": "قوانین", "order": []string{"terms", "privacy"}}
	if st, m := h.do("PUT", "/api/app/settings", set, true); st != 200 {
		t.Fatalf("save: %d %v", st, m)
	}
	// v1.8.0: the welcome dialog belongs to a sign-in; it has no reset
	if st, _ := h.do("POST", "/api/app/popups/welcome/reset", nil, true); st != 400 {
		t.Fatalf("welcome reset accepted: %d", st)
	}
	if st, m := h.do("POST", "/api/app/popups/maintenance/reset", nil, true); st != 200 || m["popups"].(map[string]any)["maintenance"].(map[string]any)["rev"].(float64) != 1 {
		t.Fatalf("reset: %d %v", st, m)
	}
	_, set = h.do("GET", "/api/app/settings", nil, false)
	set["popups"].(map[string]any)["maintenance"].(map[string]any)["rev"] = 0 // the form cannot lower it
	h.do("PUT", "/api/app/settings", set, true)
	_, m = newer.call("GET", "/api/app/v1/account", nil, newer.access)
	s := m["settings"].(map[string]any)
	w := s["popups"].(map[string]any)["welcome"].(map[string]any)
	mt := s["popups"].(map[string]any)["maintenance"].(map[string]any)
	up := s["popups"].(map[string]any)["update"].(map[string]any)
	legal := s["legal"].(map[string]any)
	if w["rev"].(float64) != 0 || mt["rev"].(float64) != 1 || up["allow_dismiss"] != true || w["text_fa"] != "خوش آمدید" || s["hide_unsupported"] != true ||
		s["refresh"].(map[string]any)["interval_minutes"].(float64) != 360 || legal["hidden"] != true ||
		fmt.Sprint(legal["order"]) != "[terms privacy operator notice links licenses]" {
		t.Fatalf("account settings: %v", s)
	}
}

// v1.8.0: the per-user refresh view and the per-user retry.
func TestAppRefreshUsers(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.login("owner", "owner-password-1", "")
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "perusr"}, 0)
	code, _ := h.s.SetLoginCode(ctx, u.ID, "")
	h.s.PatchAppAccess(ctx, u.ID, store.AppAccessPatch{MaxDevices: ptr(5)})
	a, b := newAppDev(h), newAppDev(h)
	a.enroll(code)
	b.enroll(code)
	h.s.TouchAppDevice(ctx, a.id, "198.51.100.7", "1.5.0", 1_005_000, "", "", 0)
	h.s.TouchAppDevice(ctx, b.id, "198.51.100.8", "1.5.0", 1_005_000, "", "", 0)
	row := func() map[string]any {
		st, m := h.do("GET", "/api/app/refresh-users", nil, false)
		if st != 200 {
			t.Fatalf("refresh-users: %d %v", st, m)
		}
		for _, r := range m["users"].([]any) {
			if r := r.(map[string]any); r["username"] == "perusr" {
				return r
			}
		}
		t.Fatal("user missing")
		return nil
	}
	if r := row(); r["refresh"] != "pending" || r["online"].(float64) != 2 || len(r["devices"].([]any)) != 2 {
		t.Fatalf("before any fetch: %v", r)
	}
	// one device fetches: the other still pending
	a.call("GET", "/api/app/v1/config", nil, a.access)
	if r := row(); r["refresh"] != "pending" || r["last_fetch"].(float64) == 0 {
		t.Fatalf("one fetched: %v", r)
	}
	b.call("GET", "/api/app/v1/config", nil, b.access)
	if r := row(); r["refresh"] != "updated" {
		t.Fatalf("both fetched: %v", r)
	}
	// retry for this user: a revision for its devices only, throttled
	st, m := h.do("POST", fmt.Sprintf("/api/app/refresh-users/%d", u.ID), nil, true)
	if st != 200 {
		t.Fatalf("retry: %d %v", st, m)
	}
	rev := m["rev"].(float64)
	if st, _ := h.do("POST", fmt.Sprintf("/api/app/refresh-users/%d", u.ID), nil, true); st != 429 {
		t.Fatalf("second retry within 30 s: %d", st)
	}
	_, s := a.call("POST", "/api/app/v1/state", map[string]any{"state": "connected"}, a.access)
	if s["refresh_rev"].(float64) != rev {
		t.Fatalf("device not asked: %v", s)
	}
	if r := row(); r["refresh"] != "pending" {
		t.Fatalf("after retry: %v", r)
	}
	for _, d := range []*appDev{a, b} {
		d.call("GET", "/api/app/v1/config", nil, d.access)
		d.call("POST", "/api/app/v1/state", map[string]any{"state": "connected", "applied_rev": rev}, d.access)
	}
	if r := row(); r["refresh"] != "updated" {
		t.Fatalf("after apply: %v", r)
	}
	// a device that goes offline before the next change is never "updated"
	h.s.DB.Exec(`UPDATE app_devices SET last_seen_at=? WHERE id=?`, time.Now().Unix()-3600, b.id)
	h.s.DB.Exec(`UPDATE app_devices SET cfg_version='old' WHERE id=?`, b.id)
	if r := row(); r["refresh"] != "offline" {
		t.Fatalf("offline device with an old configuration: %v", r)
	}
	if st, _ := h.do("POST", "/api/app/refresh-users/999999", nil, true); st != 400 {
		t.Fatalf("user without devices: %d", st)
	}
}
