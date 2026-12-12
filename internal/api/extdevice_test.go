package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func (h *harness) get(path, ua string) (int, string) {
	req, _ := http.NewRequest("GET", h.ts.URL+path, nil)
	req.Header.Set("User-Agent", ua)
	resp, err := h.c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// v1.5.0 external devices: an own link with own credentials, counted as one
// device next to the app, refused past the limit, revoked alone, rotated by
// a link reset; the link cannot reset the account or show the login code.
func TestExternalDeviceLinks(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if h.login("owner", "owner-password-1", "") != 200 {
		t.Fatal("login")
	}
	u, _ := h.s.CreateUser(ctx, store.UserInput{Username: "extdev", DeviceLimit: 2}, 0)
	core, _ := h.s.SaveCore(ctx, &store.Core{Name: "x", Protocol: "xray"})
	n, _ := h.s.CreateNode(ctx, store.NodeInput{Name: "n", Address: "n.example.com", AgentPort: 62050, UsageRatio: 1})
	h.s.SetCoreNodes(ctx, core.ID, []int64{n.ID})
	ib, _ := h.s.SaveInbound(ctx, &store.Inbound{CoreID: core.ID, Tag: "vl", Protocol: "vless", Transport: "ws", Security: "none", Port: 8080, Config: store.InboundConfig{Path: "/ws"}})
	h.s.SaveHost(ctx, &store.Host{Remark: "h", Address: "n.example.com", Protocol: "vless", CoreID: core.ID, InboundID: &ib.ID, NodeID: &n.ID, Public: true})

	st, m := h.do("POST", fmt.Sprintf("/api/users/%d/external-devices", u.ID), map[string]string{"name": "V2Box laptop"}, true)
	if st != 200 {
		t.Fatalf("create: %d %v", st, m)
	}
	url := m["url"].(string)
	tok := url[strings.LastIndex(url, "/")+1:]
	dev := int64(m["device"].(map[string]any)["id"].(float64))
	cred, err := h.s.DeviceCredOf(ctx, dev)
	if err != nil || cred.UUID == u.UUID {
		t.Fatalf("device credentials: %v %v", cred, err)
	}
	code, body := h.get("/sub/"+tok, "v2rayNG/1.9")
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if code != 200 || !strings.Contains(string(raw), cred.UUID) || strings.Contains(string(raw), u.UUID) {
		t.Fatalf("device link: %d, own uuid %v, user's uuid %v", code, strings.Contains(string(raw), cred.UUID), strings.Contains(string(raw), u.UUID))
	}
	_, page := h.get("/sub/"+tok, "Mozilla/5.0 (Windows NT 10.0) Chrome/130")
	if strings.Contains(page, `id="reset"`) {
		t.Fatal("reset form on a device page")
	}
	if c, _ := h.do("POST", "/sub/"+tok+"/reset", nil, false); c != 404 {
		t.Fatalf("reset through a device link: %d", c)
	}
	if c, _ := h.get("/sub/"+tok+"/app/ticket", "x"); c != 404 {
		t.Fatalf("app section through a device link: %d", c)
	}
	// the user's own link is unchanged and never registers the device twice
	if c, _ := h.get("/sub/"+u.SubToken, "v2rayNG/1.9"); c != 200 {
		t.Fatalf("user link: %d", c)
	}

	// app + external device online = the limit of 2: a third device is refused
	lc, _ := h.s.SetLoginCode(ctx, u.ID, "")
	a := newAppDev(h)
	a.enroll(lc)
	now := time.Now().Unix()
	h.s.SyncSessions(ctx, n.ID, []contract.Session{
		{UserID: u.ID, Protocol: "vless", DeviceKey: contract.DeviceKeyOf(dev), RemoteIP: "198.51.100.20", StartedAt: now},
		{UserID: u.ID, Protocol: "vless", DeviceKey: "ip:198.51.100.30", RemoteIP: "198.51.100.30", StartedAt: now},
	})
	if _, m := a.call("POST", "/api/app/v1/state", map[string]any{"state": "connecting", "protocol": "vless"}, a.access); m["allowed"] != false || m["reason"] != "device_limit" {
		t.Fatalf("third device admitted: %v", m)
	}
	// external devices stay within the device limit
	if st, _ := h.do("POST", fmt.Sprintf("/api/users/%d/external-devices", u.ID), map[string]string{"name": "second"}, true); st != 200 {
		t.Fatal("second external device refused")
	}
	if st, _ := h.do("POST", fmt.Sprintf("/api/users/%d/external-devices", u.ID), map[string]string{"name": "third"}, true); st != 400 {
		t.Fatalf("third external device: %d", st)
	}
	if st, _ := h.do("POST", fmt.Sprintf("/api/users/%d/external-devices", u.ID), map[string]string{"name": "<b>"}, true); st != 400 {
		t.Fatal("markup in a device name")
	}

	// revoke: the link and the credentials go, the user's link stays
	if st, _ := h.do("POST", fmt.Sprintf("/api/app/devices/%d/revoke", dev), nil, true); st != 200 {
		t.Fatal("revoke")
	}
	if c, _ := h.get("/sub/"+tok, "v2rayNG/1.9"); c != 404 {
		t.Fatalf("revoked device link: %d", c)
	}
	all, _ := h.s.ActiveDeviceCreds(ctx)
	for _, c := range all[u.ID] {
		if c.DeviceID == dev {
			t.Fatal("revoked device still rendered")
		}
	}
	if _, err := h.s.DeviceCredOf(ctx, dev); err == nil {
		t.Fatal("revoked device credentials")
	}

	// link reset: the other device gets a new link (the old one stops)
	devs, _ := h.s.ListAppDevices(ctx, u.ID, 50)
	var second int64
	for _, d := range devs {
		if d.Kind == "external" && d.RevokedAt == nil {
			second = d.ID
		}
	}
	old, _ := h.s.ExternalDeviceToken(ctx, second)
	if _, err := h.s.ResetUserCredentials(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if c, _ := h.get("/sub/"+old, "v2rayNG/1.9"); c != 404 {
		t.Fatalf("old device link after a reset: %d", c)
	}
	st, m = h.do("GET", fmt.Sprintf("/api/app/devices/%d/link", second), nil, false)
	nu := m["url"].(string)
	if c, _ := h.get(nu[strings.Index(nu, "/sub/"):], "v2rayNG/1.9"); st != 200 || c != 200 {
		t.Fatalf("new device link: %d %d", st, c)
	}
	// the app's own counters ignore external devices
	acc, _ := h.s.GetAppAccess(ctx, u.ID, false)
	if acc.Devices != 1 {
		t.Fatalf("app device count %d, want 1 (external devices excluded)", acc.Devices)
	}
}
