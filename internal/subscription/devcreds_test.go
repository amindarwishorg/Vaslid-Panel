package subscription

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// W-16: the app device's config carries the device's own credentials on
// nodes that know them, and never the user's there; on older nodes it keeps
// the user's (staged upgrade).
func TestAppConfigForDeviceCreds(t *testing.T) {
	f, sc := appFixture(t)
	dev := &store.DeviceCred{DeviceID: 42, UserID: f.user.ID, UUID: "0a1b2c3d-1111-4222-8333-944445555666", Secret: "DevSecretXYZ0123456789", WGPrivateKey: "aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvaGU=", WGPublicKey: "pub"}
	user := sc.AppConfig(nil)
	all := map[int64]HostMeta{}
	for _, e := range user.Endpoints {
		all[e.ID] = HostMeta{DevCreds: true}
	}
	cfg := sc.AppConfigFor(all, dev)
	if len(cfg.Endpoints) != len(user.Endpoints) || cfg.Version == user.Version {
		t.Fatalf("endpoints %d vs %d, version %s", len(cfg.Endpoints), len(user.Endpoints), cfg.Version)
	}
	usedDev := 0
	for _, e := range cfg.Endpoints {
		if e.Engine == "none" {
			continue
		}
		b, _ := json.Marshal(e)
		js := string(b)
		if strings.Contains(js, f.user.UUID) || strings.Contains(js, f.user.Secret) || strings.Contains(js, "\""+contract.UserEmail(f.user.ID)+"\"") {
			t.Errorf("%s: user credentials in a device config: %s", e.Remark, js)
		}
		if strings.Contains(js, dev.UUID) || strings.Contains(js, dev.Secret) || strings.Contains(js, contract.DeviceEmail(f.user.ID, dev.DeviceID)) {
			usedDev++
		}
	}
	if usedDev < 10 {
		t.Fatalf("device credentials used in %d endpoints only", usedDev)
	}
	// a node without the feature keeps the user's credentials
	none := sc.AppConfigFor(map[int64]HostMeta{}, dev)
	b1, _ := json.Marshal(none.Endpoints)
	b2, _ := json.Marshal(user.Endpoints)
	if string(b1) != string(b2) {
		t.Fatal("endpoints on nodes without device credentials changed")
	}
	// another user's device never applies
	other := *dev
	other.UserID = f.user.ID + 100
	if o := sc.AppConfigFor(all, &other); o.Version != user.Version {
		t.Fatal("a foreign device credential was used")
	}
}

// VMess links name the cipher: with "auto" sing-box based clients (Hiddify)
// choose no VMess encryption over TLS, which Xray 26 refuses (real test,
// Hiddify core 5.9.15 and 6.0.0).
func TestVMessLinkExplicitCipher(t *testing.T) {
	_, sc := appFixture(t)
	n := 0
	for _, it := range sc.Build() {
		if it.Protocol != "vmess" {
			continue
		}
		n++
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(it.Link, "vmess://"))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		json.Unmarshal(raw, &v)
		if v["scy"] != "aes-128-gcm" {
			t.Fatalf("vmess cipher %v", v["scy"])
		}
	}
	if n == 0 {
		t.Fatal("fixture has no vmess link")
	}
}
