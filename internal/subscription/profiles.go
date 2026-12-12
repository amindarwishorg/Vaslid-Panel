package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/keys"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

func xmlEsc(s string) string { return html.EscapeString(s) }

func stableUUID(seed string) string {
	// Deterministic per (user, host) so re-installing a profile replaces it.
	h := keys.DeriveSS2022UserKey(seed, 16)
	b, _ := base64.StdEncoding.DecodeString(h)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]))
}

// MobileConfig renders an Apple configuration profile for an IKEv2 host.
func (c *Context) MobileConfig(h *store.Host) (string, error) { return c.MobileConfigMode(h, false) }

// onDemandRules: connect whenever a network is up (Wi-Fi, cellular, any
// other), so iOS/macOS bring the tunnel up by themselves and again after a
// network change, sleep or reboot. This is Connect On Demand, not a kill
// switch: while the tunnel is being (re)established, apps can still reach
// the network directly (Apple's Always-On VPN, which blocks that, needs a
// supervised device and an MDM; docs/mobile-profiles.md).
const onDemandRules = `<key>OnDemandEnabled</key><integer>1</integer>
<key>OnDemandRules</key>
<array>
<dict><key>InterfaceTypeMatch</key><string>WiFi</string><key>Action</key><string>Connect</string></dict>
<dict><key>InterfaceTypeMatch</key><string>Cellular</string><key>Action</key><string>Connect</string></dict>
<dict><key>Action</key><string>Connect</string></dict>
</array>
<key>DisconnectOnIdle</key><integer>0</integer>
`

// MobileConfigMode renders the profile; onDemand adds Connect On Demand
// (a second profile with its own identifier, so both can be installed and
// the user picks one in Settings → VPN).
func (c *Context) MobileConfigMode(h *store.Host, onDemand bool) (string, error) {
	core := c.Cores[h.CoreID]
	if core == nil || core.Protocol != contract.ProtoIKEv2 {
		return "", fmt.Errorf("not an ikev2 host")
	}
	var ic protocols.IKEv2Config
	json.Unmarshal(core.Config, &ic)
	u := c.User
	remark := c.RenderRemark(h)
	auth := ""
	if ic.AuthMode == "psk" {
		auth = `<key>AuthenticationMethod</key><string>SharedSecret</string>
<key>SharedSecret</key><string>` + xmlEsc(core.Secrets["psk"]) + `</string>`
	} else {
		auth = `<key>AuthenticationMethod</key><string>None</string>`
	}
	caPayload := ""
	if ic.AuthMode == "cert" && pinsCert(ic) {
		// Self-signed server certificate: install it as a trusted root.
		caPayload = `<dict>
<key>PayloadCertificateFileName</key><string>vaslid-ca.cer</string>
<key>PayloadContent</key><data>` + protocols.CertBase64DER(core.Secrets["cert_pem"]) + `</data>
<key>PayloadDisplayName</key><string>Vaslid IKEv2 CA</string>
<key>PayloadIdentifier</key><string>com.vaslid.ca.` + stableUUID(fmt.Sprintf("ca%d", core.ID)) + `</string>
<key>PayloadType</key><string>com.apple.security.root</string>
<key>PayloadUUID</key><string>` + stableUUID(fmt.Sprintf("ca%d", core.ID)) + `</string>
<key>PayloadVersion</key><integer>1</integer>
</dict>`
	}
	seed := fmt.Sprintf("%d-%d", u.ID, h.ID)
	od := ""
	if onDemand {
		seed += "-od"
		remark += " (On Demand)"
		od = onDemandRules
	}
	vpnUUID := stableUUID("vpn-" + seed)
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>PayloadContent</key>
<array>
<dict>
<key>IKEv2</key>
<dict>
<key>RemoteAddress</key><string>` + xmlEsc(h.Address) + `</string>
<key>RemoteIdentifier</key><string>` + xmlEsc(ic.ServerAddress) + `</string>
<key>LocalIdentifier</key><string>` + xmlEsc(contract.UserEmail(u.ID)) + `</string>
` + auth + `
<key>ExtendedAuthEnabled</key><integer>1</integer>
<key>AuthName</key><string>` + xmlEsc(contract.UserEmail(u.ID)) + `</string>
<key>AuthPassword</key><string>` + xmlEsc(u.Secret) + `</string>
<key>DeadPeerDetectionRate</key><string>Medium</string>
<key>EnablePFS</key><integer>1</integer>
<key>IKESecurityAssociationParameters</key>
<dict><key>EncryptionAlgorithm</key><string>AES-256-GCM</string><key>IntegrityAlgorithm</key><string>SHA2-256</string><key>DiffieHellmanGroup</key><integer>19</integer></dict>
<key>ChildSecurityAssociationParameters</key>
<dict><key>EncryptionAlgorithm</key><string>AES-256-GCM</string><key>IntegrityAlgorithm</key><string>SHA2-256</string><key>DiffieHellmanGroup</key><integer>19</integer></dict>
<key>DisableMOBIKE</key><integer>0</integer>
` + od + `</dict>
<key>IPv4</key><dict><key>OverridePrimary</key><integer>1</integer></dict>
<key>PayloadDescription</key><string>Vaslid IKEv2</string>
<key>PayloadDisplayName</key><string>` + xmlEsc(remark) + `</string>
<key>PayloadIdentifier</key><string>com.vaslid.vpn.` + vpnUUID + `</string>
<key>PayloadType</key><string>com.apple.vpn.managed</string>
<key>PayloadUUID</key><string>` + vpnUUID + `</string>
<key>PayloadVersion</key><integer>1</integer>
<key>UserDefinedName</key><string>` + xmlEsc(remark) + `</string>
<key>VPNType</key><string>IKEv2</string>
</dict>
` + caPayload + `
</array>
<key>PayloadDisplayName</key><string>` + xmlEsc(remark) + `</string>
<key>PayloadIdentifier</key><string>com.vaslid.profile.` + stableUUID("p-"+seed) + `</string>
<key>PayloadRemovalDisallowed</key><false/>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>` + stableUUID("p-"+seed) + `</string>
<key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
`, nil
}

// pinsCert: the core's server certificate must travel in the profile (as
// the trusted CA). Not for publicly trusted certificates: "panel" (the
// panel's own) and "acme" (v1.5.0 fix: the node presents its Let's
// Encrypt certificate, while cert_pem holds only the self-signed
// placeholder it uses until issuance; pinning that placeholder made every
// downloaded strongSwan profile fail authentication and installed a
// needless root on Apple devices). The app does the same (appconfig.go).
func pinsCert(ic protocols.IKEv2Config) bool {
	return ic.CertSource != "panel" && ic.CertSource != "acme"
}

// SSwan renders a strongSwan Android VPN profile (.sswan) for cert mode IKEv2.
func (c *Context) SSwan(h *store.Host) (string, error) {
	core := c.Cores[h.CoreID]
	if core == nil || core.Protocol != contract.ProtoIKEv2 {
		return "", fmt.Errorf("not an ikev2 host")
	}
	var ic protocols.IKEv2Config
	json.Unmarshal(core.Config, &ic)
	p := map[string]any{
		"uuid":   strings.ToLower(stableUUID(fmt.Sprintf("sswan-%d-%d", c.User.ID, h.ID))),
		"name":   c.RenderRemark(h),
		"type":   "ikev2-eap",
		"remote": map[string]any{"addr": h.Address, "id": ic.ServerAddress},
		"local":  map[string]any{"eap_id": contract.UserEmail(c.User.ID)},
	}
	if pinsCert(ic) {
		p["remote"].(map[string]any)["cert"] = protocols.CertBase64DER(core.Secrets["cert_pem"])
	}
	if h.TunnelMTU > 0 {
		// through a relay (v1.5.0): packets sized to fit the tunnel
		p["mtu"] = h.TunnelMTU
	}
	b, err := json.MarshalIndent(p, "", "  ")
	return string(b), err
}

// XrayJSON renders full xray client configs (one per xray host) including
// the TLS fragment outbound, for clients that import JSON subscriptions.
func (c *Context) XrayJSON() ([]byte, error) {
	out := []any{}
	for _, h := range c.Hosts {
		if !store.IsXrayProto(h.Protocol) || h.InboundID == nil {
			continue
		}
		ib := c.Inbounds[*h.InboundID]
		core := c.Cores[h.CoreID]
		if ib == nil || core == nil || len(core.Nodes) == 0 {
			continue
		}
		link := c.XrayLink(h, ib)
		po, err := protocols.ParseOutboundLink("proxy", strings.Replace(link, "#", "#", 1))
		if err != nil {
			continue
		}
		proxy := po.Config
		outbounds := []any{proxy}
		if h.FragmentEnabled && resolve(h, ib).security == "tls" {
			ss, _ := proxy["streamSettings"].(map[string]any)
			if ss == nil {
				ss = map[string]any{}
				proxy["streamSettings"] = ss
			}
			ss["sockopt"] = map[string]any{"dialerProxy": "fragment"}
			outbounds = append(outbounds, map[string]any{"tag": "fragment", "protocol": "freedom",
				"settings": map[string]any{"fragment": map[string]any{"packets": h.FragmentPackets, "length": h.FragmentLength, "interval": h.FragmentInterval}}})
		}
		outbounds = append(outbounds, map[string]any{"tag": "direct", "protocol": "freedom"}, map[string]any{"tag": "block", "protocol": "blackhole"})
		out = append(out, map[string]any{
			"remarks":   c.RenderRemark(h),
			"log":       map[string]any{"loglevel": "warning"},
			"dns":       map[string]any{"servers": []string{"1.1.1.1", "8.8.8.8"}},
			"inbounds":  []any{map[string]any{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": map[string]any{"udp": true}, "sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls"}}}, map[string]any{"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"}},
			"outbounds": outbounds,
			"routing":   map[string]any{"domainStrategy": "AsIs", "rules": []any{map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"}}},
		})
	}
	return json.MarshalIndent(out, "", "  ")
}
