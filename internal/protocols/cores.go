// Package protocols holds the panel side of every protocol plugin: core and
// inbound validation, key generation and rendering of the typed per-node
// desired state (contract.NodeState). Each protocol is isolated behind the
// CoreAdapter interface so new protocols can be added without touching the
// others (see docs/plugin-development.md).
package protocols

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/keys"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// CoreInput is what the UI submits for a core.
type CoreInput struct {
	Name     string            `json:"name"`
	Note     string            `json:"note"`
	Protocol string            `json:"protocol"`
	Config   json.RawMessage   `json:"config"`
	Secrets  map[string]string `json:"secrets"`
}

// Env provides panel facts adapters may need (panel certificate etc).
type Env struct {
	PanelCertPEM string
	PanelKeyPEM  string
	PanelDomain  string
}

// CoreAdapter validates and normalises a protocol's core configuration.
type CoreAdapter interface {
	Protocol() string
	// Normalize validates input and returns the config and secrets to store.
	// prev is the stored core on update (nil on create).
	Normalize(in CoreInput, prev *store.Core, env Env) (json.RawMessage, map[string]string, error)
	// Ports returns the node ports the core binds ("500/udp").
	Ports(c *store.Core) []string
}

var registry = map[string]CoreAdapter{}

// Register adds an adapter (called from init of each protocol file).
func Register(a CoreAdapter) { registry[a.Protocol()] = a }

// Adapter returns the adapter of a protocol.
func Adapter(p string) (CoreAdapter, bool) {
	a, ok := registry[p]
	return a, ok
}

func verr(format string, a ...any) error {
	return &store.ValidationError{Msg: fmt.Sprintf(format, a...)}
}

func init() {
	Register(xrayCore{})
	Register(ikev2Core{})
	Register(pskOnlyCore{proto: contract.ProtoL2TP})
	Register(pskOnlyCore{proto: contract.ProtoIPsec})
	Register(hysteriaCore{})
	Register(wireguardCore{})
}

// ---- xray ----

// XrayConfig is the core-level xray configuration.
type XrayConfig struct {
	Rules []json.RawMessage `json:"rules"`
}

type xrayCore struct{}

func (xrayCore) Protocol() string { return contract.ProtoXray }
func (xrayCore) Normalize(in CoreInput, prev *store.Core, _ Env) (json.RawMessage, map[string]string, error) {
	var c XrayConfig
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &c); err != nil {
			return nil, nil, verr("پیکربندی مسیریابی نامعتبر است: %v", err)
		}
	} else if prev != nil {
		json.Unmarshal(prev.Config, &c)
	}
	if c.Rules == nil {
		c.Rules = []json.RawMessage{}
	}
	for i, r := range c.Rules {
		var m map[string]any
		if err := json.Unmarshal(r, &m); err != nil {
			return nil, nil, verr("قانون مسیریابی %d نامعتبر است", i+1)
		}
		if _, ok := m["outboundTag"]; !ok {
			if _, ok2 := m["balancerTag"]; !ok2 {
				return nil, nil, verr("قانون مسیریابی %d باید outboundTag داشته باشد", i+1)
			}
		}
	}
	b, _ := json.Marshal(c)
	return b, nil, nil
}
func (xrayCore) Ports(c *store.Core) []string {
	out := []string{}
	for _, ib := range c.Inbounds {
		out = append(out, strconv.Itoa(ib.Port)+"/tcp")
		// Shadowsocks carries UDP on the same port (network "tcp,udp"):
		// without it a dedicated IP's input filter dropped every UDP
		// datagram (DNS, QUIC, games) of Shadowsocks clients
		if ib.Protocol == "shadowsocks" {
			out = append(out, strconv.Itoa(ib.Port)+"/udp")
		}
	}
	return out
}

// ---- IKEv2 ----

// IKEv2Config is the stored IKEv2 configuration.
type IKEv2Config struct {
	AuthMode      string `json:"auth_mode"`      // cert|psk
	ServerAddress string `json:"server_address"` // domain or IP
	CertSource    string `json:"cert_source"`    // panel|self|custom|acme (v1.2.0: Let's Encrypt on the node for ServerAddress)
	CertPath      string `json:"cert_path"`
	KeyPath       string `json:"key_path"`
	CertNotAfter  int64  `json:"cert_not_after,omitempty"`
}

type ikev2Core struct{}

func (ikev2Core) Protocol() string { return contract.ProtoIKEv2 }
func (ikev2Core) Normalize(in CoreInput, prev *store.Core, env Env) (json.RawMessage, map[string]string, error) {
	var c IKEv2Config
	if err := json.Unmarshal(orEmpty(in.Config), &c); err != nil {
		return nil, nil, verr("پیکربندی IKEv2 نامعتبر است")
	}
	sec := mergeSecrets(prev, in.Secrets)
	c.ServerAddress = strings.TrimSpace(c.ServerAddress)
	if !store.ValidAddress(c.ServerAddress) {
		return nil, nil, verr("دامنه یا IP سرور الزامی است")
	}
	switch c.AuthMode {
	case "psk":
		if err := checkPSK(sec["psk"], true); err != nil {
			return nil, nil, err
		}
		delete(sec, "cert_pem")
		delete(sec, "key_pem")
		c.CertSource, c.CertPath, c.KeyPath, c.CertNotAfter = "", "", "", 0
	case "cert":
		if err := checkPSK(sec["psk"], false); err != nil {
			return nil, nil, err
		}
		switch c.CertSource {
		case "panel":
			if in.Secrets["cert_pem"] == "" {
				if env.PanelCertPEM == "" {
					return nil, nil, verr("پنل هنوز گواهی SSL ندارد؛ ابتدا از تنظیمات گواهی بگیرید یا گواهی خودامضا بسازید")
				}
				sec["cert_pem"], sec["key_pem"] = env.PanelCertPEM, env.PanelKeyPEM
			}
		case "self":
			if sec["cert_pem"] == "" || in.Secrets["regenerate"] == "1" {
				cert, key, err := SelfSignedIKE(c.ServerAddress, 10*365*24*time.Hour)
				if err != nil {
					return nil, nil, err
				}
				sec["cert_pem"], sec["key_pem"] = cert, key
			}
		case "acme":
			// the node obtains a Let's Encrypt certificate for the core's
			// own domain (v1.2.0 agents); a self-signed one is used until
			// it is issued (and by older agents)
			if !isDomain(c.ServerAddress) {
				return nil, nil, verr("گواهی Let's Encrypt برای IKEv2 به دامنه (نه IP) در آدرس سرور نیاز دارد")
			}
			if sec["cert_pem"] == "" || in.Secrets["regenerate"] == "1" || (prev != nil && serverAddrChanged(prev, c.ServerAddress)) {
				cert, key, err := SelfSignedIKE(c.ServerAddress, 10*365*24*time.Hour)
				if err != nil {
					return nil, nil, err
				}
				sec["cert_pem"], sec["key_pem"] = cert, key
			}
		case "custom":
		default:
			return nil, nil, verr("منبع گواهی سرور را انتخاب کنید")
		}
		delete(sec, "regenerate")
		na, err := checkCertPair(sec["cert_pem"], sec["key_pem"])
		if err != nil {
			return nil, nil, err
		}
		c.CertNotAfter = na
		c.CertPath = "/etc/swanctl/x509/vaslid-ikev2.pem"
		c.KeyPath = "/etc/swanctl/private/vaslid-ikev2.pem"
	default:
		return nil, nil, verr("روش احراز هویت را انتخاب کنید")
	}
	b, _ := json.Marshal(c)
	return b, sec, nil
}
func (ikev2Core) Ports(*store.Core) []string { return []string{"500/udp", "4500/udp"} }

// ---- L2TP / IPsec (PSK only) ----

type pskOnlyCore struct{ proto string }

func (p pskOnlyCore) Protocol() string { return p.proto }
func (p pskOnlyCore) Normalize(in CoreInput, prev *store.Core, _ Env) (json.RawMessage, map[string]string, error) {
	sec := mergeSecrets(prev, in.Secrets)
	if err := checkPSK(sec["psk"], true); err != nil {
		return nil, nil, err
	}
	return json.RawMessage(`{}`), map[string]string{"psk": sec["psk"]}, nil
}
func (p pskOnlyCore) Ports(*store.Core) []string {
	if p.proto == contract.ProtoL2TP {
		return []string{"500/udp", "4500/udp", "1701/udp"}
	}
	return []string{"500/udp", "4500/udp"}
}

// serverAddrChanged: the IKEv2 server address of a stored core differs.
func serverAddrChanged(prev *store.Core, addr string) bool {
	var p IKEv2Config
	json.Unmarshal(prev.Config, &p)
	return p.ServerAddress != addr
}

// PPTP was removed in v1.2.0 (MPPE/MS-CHAPv2 are broken): no adapter, so
// a PPTP core can neither be created nor activated.

// ---- Hysteria2 ----

// HysteriaConfig is the stored hysteria2 configuration.
type HysteriaConfig struct {
	Port          int    `json:"port"`
	BandwidthMbps int    `json:"bandwidth_mbps"` // 0 = unlimited
	CertPin       string `json:"cert_pin"`       // sha256 of the self-signed cert (pinSHA256)
	SNI           string `json:"sni"`
	// TLSMode "acme": every node obtains a Let's Encrypt certificate for the
	// domain of its own hysteria host (host SNI, else host address), and links
	// verify it normally. "self" (default of cores created before 0.1.0-alpha.4):
	// one self-signed certificate, links carry insecure=1 + pinSHA256. Clients
	// without pinSHA256 support (V2Box removed "allow insecure") need "acme".
	TLSMode string `json:"tls_mode,omitempty"`
}

type hysteriaCore struct{}

func (hysteriaCore) Protocol() string { return contract.ProtoHysteria2 }
func (hysteriaCore) Normalize(in CoreInput, prev *store.Core, _ Env) (json.RawMessage, map[string]string, error) {
	var c HysteriaConfig
	if err := json.Unmarshal(orEmpty(in.Config), &c); err != nil {
		return nil, nil, verr("پیکربندی Hysteria2 نامعتبر است")
	}
	if c.Port < 1 || c.Port > 65535 {
		return nil, nil, verr("پورت UDP نامعتبر است")
	}
	if c.BandwidthMbps < 0 || c.BandwidthMbps > 100000 {
		return nil, nil, verr("سقف نرخ نامعتبر است")
	}
	sec := mergeSecrets(prev, in.Secrets)
	if o := sec["obfs_password"]; o != "" && (len(o) < 4 || len(o) > 128) {
		return nil, nil, verr("رمز استتار باید ۴ تا ۱۲۸ کاراکتر باشد")
	}
	if c.SNI == "" {
		c.SNI = "www.bing.com"
	}
	switch c.TLSMode {
	case "":
		c.TLSMode = "self"
	case "self", "acme":
	default:
		return nil, nil, verr("حالت گواهی Hysteria2 نامعتبر است")
	}
	// The self-signed certificate must name the SNI: hysteria's sniGuard
	// refuses a handshake whose SNI is not in the certificate. Found on a real
	// node: changing the SNI kept the old certificate and every hysteria2
	// client failed with "tls: internal error".
	if sec["cert_pem"] == "" || !certNames(sec["cert_pem"], c.SNI) {
		cert, key, err := SelfSigned(c.SNI, 10*365*24*time.Hour)
		if err != nil {
			return nil, nil, err
		}
		sec["cert_pem"], sec["key_pem"] = cert, key
	}
	pin, err := CertPin(sec["cert_pem"])
	if err != nil {
		return nil, nil, err
	}
	c.CertPin = pin
	b, _ := json.Marshal(c)
	return b, sec, nil
}
func (hysteriaCore) Ports(c *store.Core) []string {
	var hc HysteriaConfig
	json.Unmarshal(c.Config, &hc)
	return []string{strconv.Itoa(hc.Port) + "/udp"}
}

// ---- WireGuard ----

// WireGuardConfig is the stored wireguard configuration.
type WireGuardConfig struct {
	Port      int    `json:"port"`
	MTU       int    `json:"mtu"`
	Subnet    string `json:"subnet"` // /16 network for peers
	PublicKey string `json:"public_key"`
}

type wireguardCore struct{}

func (wireguardCore) Protocol() string { return contract.ProtoWireGuard }
func (wireguardCore) Normalize(in CoreInput, prev *store.Core, _ Env) (json.RawMessage, map[string]string, error) {
	var c WireGuardConfig
	if err := json.Unmarshal(orEmpty(in.Config), &c); err != nil {
		return nil, nil, verr("پیکربندی WireGuard نامعتبر است")
	}
	if c.Port < 1 || c.Port > 65535 {
		return nil, nil, verr("پورت UDP نامعتبر است")
	}
	if c.MTU == 0 {
		c.MTU = 1420
	}
	if c.MTU < 1280 || c.MTU > 1500 {
		return nil, nil, verr("MTU باید بین 1280 تا 1500 باشد")
	}
	if prev != nil {
		var old WireGuardConfig
		json.Unmarshal(prev.Config, &old)
		if c.Subnet == "" {
			c.Subnet = old.Subnet
		}
	}
	if c.Subnet == "" {
		c.Subnet = "10.66.0.0/16"
	}
	_, n, err := net.ParseCIDR(c.Subnet)
	if err != nil || n.IP.To4() == nil {
		return nil, nil, verr("زیرشبکه WireGuard نامعتبر است")
	}
	if ones, _ := n.Mask.Size(); ones > 16 || ones < 8 {
		return nil, nil, verr("زیرشبکه WireGuard باید بین /8 تا /16 باشد")
	}
	sec := mergeSecrets(prev, in.Secrets)
	if sec["private_key"] == "" {
		sec["private_key"], _ = keys.WireGuardPair()
	}
	pub, err := keys.WireGuardPublic(sec["private_key"])
	if err != nil {
		return nil, nil, verr("کلید خصوصی WireGuard نامعتبر است")
	}
	c.PublicKey = pub
	b, _ := json.Marshal(c)
	return b, map[string]string{"private_key": sec["private_key"]}, nil
}
func (wireguardCore) Ports(c *store.Core) []string {
	var wc WireGuardConfig
	json.Unmarshal(c.Config, &wc)
	return []string{strconv.Itoa(wc.Port) + "/udp"}
}

// WireGuardPeerIP returns the address of a user inside a core subnet.
// The server is .0.1; users get base + 1 + userID.
func WireGuardPeerIP(subnet string, userID int64) (string, error) {
	_, n, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", err
	}
	ones, bits := n.Mask.Size()
	max := int64(1)<<(bits-ones) - 2
	off := userID + 1
	if off >= max {
		return "", fmt.Errorf("user id %d does not fit in %s", userID, subnet)
	}
	ip := n.IP.To4()
	v := uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	v += uint32(off)
	return fmt.Sprintf("%d.%d.%d.%d", v>>24, (v>>16)&255, (v>>8)&255, v&255), nil
}

// WireGuardDevicePeerIP is the tunnel address of an app device's own
// WireGuard key (W-16): allocated from the top of the subnet down (users
// from the bottom up), refused where the two would meet.
func WireGuardDevicePeerIP(subnet string, deviceID, maxUserID int64) (string, error) {
	_, n, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", err
	}
	ones, bits := n.Mask.Size()
	max := int64(1)<<(bits-ones) - 2 // last host offset
	off := max - deviceID + 1
	if deviceID <= 0 || off <= maxUserID+1 {
		return "", fmt.Errorf("device %d does not fit in %s", deviceID, subnet)
	}
	ip := n.IP.To4()
	v := uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	v += uint32(off)
	return fmt.Sprintf("%d.%d.%d.%d", v>>24, (v>>16)&255, (v>>8)&255, v&255), nil
}

// WireGuardServerIP returns the server address (with prefix) of a subnet.
func WireGuardServerIP(subnet string) string {
	_, n, _ := net.ParseCIDR(subnet)
	ip := n.IP.To4()
	ones, _ := n.Mask.Size()
	return fmt.Sprintf("%d.%d.%d.1/%d", ip[0], ip[1], ip[2], ones)
}

// ---- helpers ----

func orEmpty(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage(`{}`)
	}
	return b
}

// mergeSecrets keeps stored secrets for fields the UI left empty on edit.
func mergeSecrets(prev *store.Core, in map[string]string) map[string]string {
	out := map[string]string{}
	if prev != nil {
		for k, v := range prev.Secrets {
			out[k] = v
		}
	}
	for k, v := range in {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func checkPSK(psk string, required bool) error {
	if psk == "" {
		if required {
			return verr("کلید مشترک (PSK) الزامی است")
		}
		return nil
	}
	if len(psk) < 8 || len(psk) > 128 {
		return verr("کلید مشترک باید ۸ تا ۱۲۸ کاراکتر باشد")
	}
	// Restrict to characters that are safe in swanctl/ipsec secret files.
	for _, r := range psk {
		if r < 0x21 || r > 0x7e || r == '"' || r == '\\' || r == '#' {
			return verr("کلید مشترک فقط می‌تواند شامل حروف و نمادهای ASCII (بدون \" \\ # و فاصله) باشد")
		}
	}
	return nil
}

// GeneratePSK returns a random PSK.
func GeneratePSK() string { return auth.RandomAlnum(24) }

// SelfSigned creates a self-signed ECDSA certificate for name (domain or IP).
func SelfSigned(name string, validity time.Duration) (certPEM, keyPEM string, err error) {
	return selfSigned(name, validity, false)
}

// SelfSignedIKE creates the self-signed certificate of an IKEv2 core: an
// RSA-2048 key, because Android's built-in IKEv2 client (the Vaslid VPN
// app) verifies RSA signatures only (real test: an ECDSA server failed
// with "Unrecognized ASN.1 objects for Signature algorithm and Hash").
// iOS, macOS, Windows and strongSwan accept both.
func SelfSignedIKE(name string, validity time.Duration) (certPEM, keyPEM string, err error) {
	return selfSigned(name, validity, true)
}

// RSACert reports whether the first certificate of a PEM bundle has an RSA
// public key (an IKEv2 server certificate Android accepts).
func RSACert(certPEM string) bool {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil || b.Type != "CERTIFICATE" {
		return false
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return false
	}
	_, ok := c.PublicKey.(*rsa.PublicKey)
	return ok
}

func selfSigned(name string, validity time.Duration, rsaKey bool) (certPEM, keyPEM string, err error) {
	var signer crypto.Signer
	var keyBlock *pem.Block
	if rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return "", "", err
		}
		signer, keyBlock = k, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", "", err
		}
		kd, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return "", "", err
		}
		signer, keyBlock = k, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Vaslid"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	// IKE intermediate (1.3.6.1.5.5.8.2.2) is required by macOS/iOS for IKEv2 servers.
	tpl.UnknownExtKeyUsage = append(tpl.UnknownExtKeyUsage, []int{1, 3, 6, 1, 5, 5, 8, 2, 2})
	if ip := net.ParseIP(name); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, signer.Public(), signer)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(keyBlock)), nil
}

func checkCertPair(certPEM, keyPEM string) (int64, error) {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil || b.Type != "CERTIFICATE" {
		return 0, verr("گواهی سرور نامعتبر است (PEM)")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return 0, verr("گواهی سرور نامعتبر است")
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	if kb == nil {
		return 0, verr("کلید خصوصی گواهی نامعتبر است")
	}
	return c.NotAfter.Unix(), nil
}

// CertPin returns the hex sha256 fingerprint of the leaf certificate (hysteria2 pinSHA256).
// certNames reports whether a PEM certificate is valid for name.
func certNames(certPEM, name string) bool {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return false
	}
	crt, err := x509.ParseCertificate(b.Bytes)
	return err == nil && crt.VerifyHostname(name) == nil
}

func CertPin(certPEM string) (string, error) {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return "", verr("گواهی نامعتبر است")
	}
	sum := sha256.Sum256(b.Bytes)
	return fmt.Sprintf("%x", sum[:]), nil
}

// CertBase64DER returns the DER of a PEM certificate in base64 (mobileconfig payloads).
func CertBase64DER(certPEM string) string {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b.Bytes)
}
