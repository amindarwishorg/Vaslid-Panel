package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Relay tunnels (v1.4.0, docs/tunnel.md). A tunnel joins a relay node to
// one exit IP (node_ips row) and carries that IP's cores. Keys are sealed;
// the API never returns them.

// Tunnel statuses. Only "active", "degraded" and "recovering" carry
// traffic for sure; in strict mode the endpoints stay on the relay in every
// state after the first activation (fail-closed), in fallback mode they
// return to the exit IP while the tunnel is not healthy.
const (
	TunPending      = "pending"      // enabled, waiting for both nodes to apply
	TunProvisioning = "provisioning" // applied, no successful check yet
	TunActive       = "active"
	TunDegraded     = "degraded"     // carries traffic, but loss/latency/egress check is bad
	TunReconnecting = "reconnecting" // handshake lost recently
	TunUnreachable  = "unreachable"  // relay or exit node offline
	TunFailed       = "failed"       // apply error or no handshake for long
	TunDisabled     = "disabled"
	TunRecovering   = "recovering" // healthy again after a failure (one more check to active)
)

// Tunnel is one relay tunnel.
type Tunnel struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	RelayNodeID   int64           `json:"relay_node_id"`
	ExitNodeID    int64           `json:"exit_node_id"`
	ExitIPID      int64           `json:"exit_ip_id"`
	Engine        string          `json:"engine"`
	IngressIP     string          `json:"ingress_ip"`
	IngressDomain string          `json:"ingress_domain"`
	Mode          string          `json:"mode"`
	Scope         string          `json:"scope"`
	CoreIDs       []int64         `json:"core_ids"`
	Enabled       bool            `json:"enabled"`
	Status        string          `json:"status"`
	StatusError   string          `json:"status_error"`
	Slot          int             `json:"slot"`
	Port          int             `json:"port"`
	KeyRotatedAt  *int64          `json:"key_rotated_at"`
	ConfigVersion int64           `json:"config_version"`
	Health        json.RawMessage `json:"health"`
	CheckedAt     *int64          `json:"checked_at"`
	ActivatedAt   *int64          `json:"activated_at"`
	HealthyAt     *int64          `json:"healthy_at"`
	CreatedAt     int64           `json:"created_at"`
	UpdatedAt     int64           `json:"updated_at"`
	// ExitIPsecClients (computed, not stored): an IPsec-engine tunnel
	// carries the exit address's IPsec clients (strict mode and an exit
	// agent with contract.FeatureTunIPsecClients; v1.5.0). Set by
	// protocols.MarkTunnelIPsecClients.
	ExitIPsecClients bool         `json:"-"`
	Ports            []TunnelPort `json:"ports"`
	Keys             TunnelKeys   `json:"-"`
}

// TunnelKeys are the tunnel's secrets (sealed column).
type TunnelKeys struct {
	RelayPriv string `json:"relay_priv"` // WireGuard
	ExitPriv  string `json:"exit_priv"`
	WGPSK     string `json:"wg_psk"`
	IPsecPSK  string `json:"ipsec_psk"`
	// v1.6.0 carrier engines (created with the tunnel, or when an older
	// tunnel first switches to a carrier engine; rotated with the others)
	XUUID       string `json:"x_uuid,omitempty"`
	RealityPriv string `json:"reality_priv,omitempty"`
	ShortID     string `json:"short_id,omitempty"`
	HyPassword  string `json:"hy_password,omitempty"`
	HyObfs      string `json:"hy_obfs,omitempty"`
	HyCertPEM   string `json:"hy_cert_pem,omitempty"`
	HyKeyPEM    string `json:"hy_key_pem,omitempty"`
}

// HasCarrier reports whether the carrier secrets exist.
func (k TunnelKeys) HasCarrier() bool {
	return k.XUUID != "" && k.RealityPriv != "" && k.ShortID != "" && k.HyPassword != "" && k.HyObfs != "" && k.HyCertPEM != "" && k.HyKeyPEM != ""
}

// RealityPub derives the REALITY public key (base64url, no padding).
func (k TunnelKeys) RealityPub() string {
	b, err := base64.RawURLEncoding.DecodeString(k.RealityPriv)
	if err != nil || len(b) != 32 {
		return ""
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(pub)
}

// HyCertSHA256 is the pin of the Hysteria2 certificate (AA:BB:… form).
func (k TunnelKeys) HyCertSHA256() string {
	blk, _ := pem.Decode([]byte(k.HyCertPEM))
	if blk == nil {
		return ""
	}
	sum := sha256.Sum256(blk.Bytes)
	parts := make([]string, len(sum))
	for i, c := range sum {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return strings.Join(parts, ":")
}

// addCarrierKeys fills the carrier secrets.
func (k *TunnelKeys) addCarrierKeys() {
	rnd := func(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
	u := rnd(16)
	u[6], u[8] = (u[6]&0x0f)|0x40, (u[8]&0x3f)|0x80
	k.XUUID = fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	priv := rnd(32)
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	k.RealityPriv = base64.RawURLEncoding.EncodeToString(priv)
	k.ShortID = fmt.Sprintf("%x", rnd(8))
	k.HyPassword = base64.RawURLEncoding.EncodeToString(rnd(24))
	k.HyObfs = base64.RawURLEncoding.EncodeToString(rnd(24))
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "tunnel.vaslid"}, DNSNames: []string{"tunnel.vaslid"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	kd, _ := x509.MarshalECPrivateKey(key)
	k.HyCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	k.HyKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
}

// TunnelEngines lists the engines a tunnel can use.
var TunnelEngines = []string{"wireguard", "ipsec", "wg-reality", "wg-hysteria2"}

// RelayPub / ExitPub derive the WireGuard public keys.
func (k TunnelKeys) RelayPub() string { return wgPub(k.RelayPriv) }
func (k TunnelKeys) ExitPub() string  { return wgPub(k.ExitPriv) }

// TunnelPort is a port assignment on the relay.
type TunnelPort struct {
	Proto       string `json:"proto"`
	IngressPort int    `json:"ingress_port"`
	ExitPort    int    `json:"exit_port"`
	Kind        string `json:"kind"`
}

// TunnelInput is the editable part of a tunnel.
type TunnelInput struct {
	Name          string  `json:"name"`
	RelayNodeID   int64   `json:"relay_node_id"`
	ExitIPID      int64   `json:"exit_ip_id"`
	Engine        string  `json:"engine"`
	IngressIP     string  `json:"ingress_ip"`
	IngressDomain string  `json:"ingress_domain"`
	Mode          string  `json:"mode"`
	Scope         string  `json:"scope"`
	CoreIDs       []int64 `json:"core_ids"`
}

// Validation errors (shown in the panel).
var (
	ErrTunnelRelay   = &ValidationError{Msg: "سرور ورودی (Relay) معتبر نیست"}
	ErrTunnelExitIP  = &ValidationError{Msg: "IP خروجی معتبر نیست"}
	ErrTunnelExists  = &ValidationError{Msg: "برای این IP خروجی قبلاً تانل ساخته شده است"}
	ErrTunnelEngine  = &ValidationError{Msg: "نوع تانل پشتیبانی نمی‌شود"}
	ErrTunnelIngress = &ValidationError{Msg: "آدرس ورودی معتبر نیست"}
	ErrTunnelSlots   = &ValidationError{Msg: "ظرفیت تانل‌ها پر است"}
)

func (in *TunnelInput) normalize() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return &ValidationError{Msg: "نام تانل لازم است (حداکثر ۶۴ نویسه)"}
	}
	if in.Engine == "" {
		in.Engine = "wireguard"
	}
	if !slices.Contains(TunnelEngines, in.Engine) {
		return ErrTunnelEngine
	}
	if in.Mode == "" {
		in.Mode = "strict"
	}
	if in.Mode != "strict" && in.Mode != "fallback" {
		return &ValidationError{Msg: "حالت نامعتبر"}
	}
	if in.Scope == "" {
		in.Scope = "all"
	}
	if in.Scope != "all" && in.Scope != "selected" {
		return &ValidationError{Msg: "دامنه نامعتبر"}
	}
	in.IngressIP = strings.TrimSpace(in.IngressIP)
	if in.IngressIP != "" {
		if ip := net.ParseIP(in.IngressIP); ip == nil || ip.To4() == nil {
			return ErrTunnelIngress
		}
	}
	in.IngressDomain = strings.ToLower(strings.TrimSpace(in.IngressDomain))
	if in.IngressDomain != "" && !validDomain(in.IngressDomain) {
		return ErrTunnelIngress
	}
	return nil
}

const tunnelCols = `id,name,relay_node_id,exit_node_id,exit_ip_id,engine,ingress_ip,ingress_domain,mode,scope,enabled,status,status_error,slot,port,keys,key_rotated_at,config_version,health,checked_at,activated_at,healthy_at,created_at,updated_at`

func (s *Store) scanTunnel(r scanner) (*Tunnel, error) {
	var t Tunnel
	var keys, health string
	var kr, ck, act, hl sql.NullInt64
	if err := r.Scan(&t.ID, &t.Name, &t.RelayNodeID, &t.ExitNodeID, &t.ExitIPID, &t.Engine, &t.IngressIP, &t.IngressDomain, &t.Mode, &t.Scope, &t.Enabled,
		&t.Status, &t.StatusError, &t.Slot, &t.Port, &keys, &kr, &t.ConfigVersion, &health, &ck, &act, &hl, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	t.KeyRotatedAt, t.CheckedAt, t.ActivatedAt, t.HealthyAt = ptrInt(kr), ptrInt(ck), ptrInt(act), ptrInt(hl)
	t.Health = json.RawMessage(health)
	if keys != "" {
		json.Unmarshal([]byte(s.open(keys)), &t.Keys)
	}
	t.CoreIDs, t.Ports = []int64{}, []TunnelPort{}
	return &t, nil
}

// ListTunnels returns every tunnel with its cores and ports.
func (s *Store) ListTunnels(ctx context.Context) ([]*Tunnel, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+tunnelCols+` FROM tunnels ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var out []*Tunnel
	byID := map[int64]*Tunnel{}
	for rows.Next() {
		t, err := s.scanTunnel(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, t)
		byID[t.ID] = t
	}
	rows.Close()
	if out == nil {
		return []*Tunnel{}, nil
	}
	cr, err := s.DB.QueryContext(ctx, `SELECT tunnel_id, core_id FROM tunnel_cores ORDER BY core_id`)
	if err != nil {
		return nil, err
	}
	for cr.Next() {
		var tid, cid int64
		cr.Scan(&tid, &cid)
		if t := byID[tid]; t != nil {
			t.CoreIDs = append(t.CoreIDs, cid)
		}
	}
	cr.Close()
	pr, err := s.DB.QueryContext(ctx, `SELECT tunnel_id, proto, ingress_port, exit_port, kind FROM tunnel_ports ORDER BY exit_port, proto`)
	if err != nil {
		return nil, err
	}
	defer pr.Close()
	for pr.Next() {
		var tid int64
		var p TunnelPort
		pr.Scan(&tid, &p.Proto, &p.IngressPort, &p.ExitPort, &p.Kind)
		if t := byID[tid]; t != nil {
			t.Ports = append(t.Ports, p)
		}
	}
	return out, nil
}

// GetTunnel returns one tunnel.
func (s *Store) GetTunnel(ctx context.Context, id int64) (*Tunnel, error) {
	all, err := s.ListTunnels(ctx)
	if err != nil {
		return nil, err
	}
	for _, t := range all {
		if t.ID == id {
			return t, nil
		}
	}
	return nil, ErrNotFound
}

// tunnelRefs checks the relay and exit IP of an input and returns the exit node.
func (s *Store) tunnelRefs(ctx context.Context, in TunnelInput) (*Node, *NodeIP, error) {
	relay, err := s.GetNode(ctx, in.RelayNodeID)
	if err != nil || relay.Role != "relay" {
		return nil, nil, ErrTunnelRelay
	}
	ip, err := s.GetNodeIP(ctx, in.ExitIPID)
	if err != nil {
		return nil, nil, ErrTunnelExitIP
	}
	exit, err := s.GetNode(ctx, ip.NodeID)
	if err != nil || exit.Role == "relay" {
		return nil, nil, ErrTunnelExitIP
	}
	return relay, ip, nil
}

func newWGKey() string {
	var k [32]byte
	rand.Read(k[:])
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(k[:])
}

func wgPub(priv string) string {
	b, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(b) != 32 {
		return ""
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(pub)
}

func newTunnelKeys() TunnelKeys {
	var psk [32]byte
	rand.Read(psk[:])
	var ike [32]byte
	rand.Read(ike[:])
	k := TunnelKeys{RelayPriv: newWGKey(), ExitPriv: newWGKey(), WGPSK: base64.StdEncoding.EncodeToString(psk[:]),
		IPsecPSK: base64.RawURLEncoding.EncodeToString(ike[:])}
	k.addCarrierKeys()
	return k
}

// TunnelPortBase: the underlay port of a tunnel is TunnelPortBase+slot.
const TunnelPortBase = 40000

// CreateTunnel adds a tunnel (disabled; Enable starts it).
func (s *Store) CreateTunnel(ctx context.Context, in TunnelInput) (*Tunnel, error) {
	if err := in.normalize(); err != nil {
		return nil, err
	}
	_, ip, err := s.tunnelRefs(ctx, in)
	if err != nil {
		return nil, err
	}
	keys, _ := json.Marshal(newTunnelKeys())
	now := s.now()
	var id int64
	err = s.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tunnels WHERE exit_ip_id=?`, in.ExitIPID).Scan(&n)
		if n > 0 {
			return ErrTunnelExists
		}
		// lowest free slot
		slot := 1
		rows, err := tx.QueryContext(ctx, `SELECT slot FROM tunnels ORDER BY slot`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var x int
			rows.Scan(&x)
			if x == slot {
				slot++
			}
		}
		rows.Close()
		if slot > 16000 {
			return ErrTunnelSlots
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO tunnels(name,relay_node_id,exit_node_id,exit_ip_id,engine,ingress_ip,ingress_domain,mode,scope,enabled,status,slot,port,keys,key_rotated_at,created_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,0,'disabled',?,?,?,?,?,?)`, in.Name, in.RelayNodeID, ip.NodeID, in.ExitIPID, in.Engine, in.IngressIP, in.IngressDomain, in.Mode, in.Scope,
			slot, TunnelPortBase+slot, s.seal(string(keys)), now, now, now)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return setTunnelCores(ctx, tx, id, in)
	})
	if err != nil {
		return nil, err
	}
	s.TunnelEvent(ctx, id, "created", in.Engine)
	return s.GetTunnel(ctx, id)
}

func setTunnelCores(ctx context.Context, tx *sql.Tx, id int64, in TunnelInput) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_cores WHERE tunnel_id=?`, id); err != nil {
		return err
	}
	if in.Scope != "selected" {
		return nil
	}
	for _, c := range in.CoreIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO tunnel_cores(tunnel_id, core_id) SELECT ?, id FROM cores WHERE id=?`, id, c); err != nil {
			return err
		}
	}
	return nil
}

// UpdateTunnel edits a tunnel. A change of engine, relay or ingress is a
// new configuration (config_version+1); the exit IP cannot change (delete
// and create instead: the endpoint of an IP is never moved silently).
func (s *Store) UpdateTunnel(ctx context.Context, id int64, in TunnelInput) (*Tunnel, error) {
	old, err := s.GetTunnel(ctx, id)
	if err != nil {
		return nil, err
	}
	in.ExitIPID = old.ExitIPID
	if err := in.normalize(); err != nil {
		return nil, err
	}
	if _, _, err := s.tunnelRefs(ctx, in); err != nil {
		return nil, err
	}
	bump := in.Engine != old.Engine || in.RelayNodeID != old.RelayNodeID || in.IngressIP != old.IngressIP || in.Mode != old.Mode || in.Scope != old.Scope
	err = s.Tx(ctx, func(tx *sql.Tx) error {
		if !old.Keys.HasCarrier() {
			// a tunnel from before v1.6.0: add the carrier secrets (the
			// WireGuard and IPsec keys stay)
			k := old.Keys
			k.addCarrierKeys()
			b, _ := json.Marshal(k)
			if _, err := tx.ExecContext(ctx, `UPDATE tunnels SET keys=? WHERE id=?`, s.seal(string(b)), id); err != nil {
				return err
			}
		}
		v := old.ConfigVersion
		if bump {
			v++
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tunnels SET name=?, relay_node_id=?, engine=?, ingress_ip=?, ingress_domain=?, mode=?, scope=?, config_version=?, updated_at=? WHERE id=?`,
			in.Name, in.RelayNodeID, in.Engine, in.IngressIP, in.IngressDomain, in.Mode, in.Scope, v, s.now(), id); err != nil {
			return err
		}
		if in.RelayNodeID != old.RelayNodeID {
			if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_ports WHERE tunnel_id=?`, id); err != nil {
				return err
			}
		}
		return setTunnelCores(ctx, tx, id, in)
	})
	if err != nil {
		return nil, err
	}
	s.TunnelEvent(ctx, id, "updated", in.Engine+" "+in.Mode)
	s.BumpRevisions(ctx, []int64{old.RelayNodeID, in.RelayNodeID, old.ExitNodeID})
	return s.GetTunnel(ctx, id)
}

// SetTunnelEnabled turns a tunnel on (provisioning starts, endpoints move
// to the relay after the first healthy check) or off (endpoints back to
// the exit IP at once, the nodes remove the tunnel).
func (s *Store) SetTunnelEnabled(ctx context.Context, id int64, on bool) (*Tunnel, error) {
	t, err := s.GetTunnel(ctx, id)
	if err != nil {
		return nil, err
	}
	status := TunDisabled
	if on {
		status = TunPending
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE tunnels SET enabled=?, status=?, status_error='', activated_at=NULL, config_version=config_version+1, updated_at=? WHERE id=?`,
		on, status, s.now(), id); err != nil {
		return nil, err
	}
	kind := "disabled"
	if on {
		kind = "enabled"
	}
	s.TunnelEvent(ctx, id, kind, "")
	s.BumpRevisions(ctx, []int64{t.RelayNodeID, t.ExitNodeID})
	return s.GetTunnel(ctx, id)
}

// RotateTunnelKeys replaces every key of a tunnel (both sides renegotiate).
func (s *Store) RotateTunnelKeys(ctx context.Context, id int64) error {
	t, err := s.GetTunnel(ctx, id)
	if err != nil {
		return err
	}
	keys, _ := json.Marshal(newTunnelKeys())
	if _, err := s.DB.ExecContext(ctx, `UPDATE tunnels SET keys=?, key_rotated_at=?, config_version=config_version+1, updated_at=? WHERE id=?`,
		s.seal(string(keys)), s.now(), s.now(), id); err != nil {
		return err
	}
	s.TunnelEvent(ctx, id, "keys_rotated", "")
	s.BumpRevisions(ctx, []int64{t.RelayNodeID, t.ExitNodeID})
	return nil
}

// BumpTunnel makes the nodes apply the tunnel again (restart/reconnect).
func (s *Store) BumpTunnel(ctx context.Context, id int64, kind string) error {
	t, err := s.GetTunnel(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE tunnels SET config_version=config_version+1, updated_at=? WHERE id=?`, s.now(), id); err != nil {
		return err
	}
	s.TunnelEvent(ctx, id, kind, "")
	s.BumpRevisions(ctx, []int64{t.RelayNodeID, t.ExitNodeID})
	return nil
}

// DeleteTunnel removes a tunnel (only its own rows; nodes, IPs, cores,
// hosts, users and groups are untouched).
func (s *Store) DeleteTunnel(ctx context.Context, id int64) error {
	t, err := s.GetTunnel(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM tunnels WHERE id=?`, id); err != nil {
		return err
	}
	s.TunnelEvent(ctx, id, "deleted", t.Name)
	s.BumpRevisions(ctx, []int64{t.RelayNodeID, t.ExitNodeID})
	return nil
}

// TunnelPortConflict: an ingress port another tunnel of the relay holds.
type TunnelPortConflict struct {
	Proto string
	Port  int
}

// AsValidation shows the conflict to the admin.
func (e *TunnelPortConflict) AsValidation() *ValidationError { return &ValidationError{Msg: e.Error()} }

func (e *TunnelPortConflict) Error() string {
	return fmt.Sprintf("پورت %d/%s روی سرور ورودی در اختیار تانل دیگری است", e.Port, e.Proto)
}

// SetTunnelPorts stores the port assignments of a tunnel (transaction; the
// unique index refuses a port another tunnel of the relay uses). Reports
// whether anything changed.
func (s *Store) SetTunnelPorts(ctx context.Context, t *Tunnel, ingressIP string, ports []TunnelPort) (bool, error) {
	same := len(ports) == len(t.Ports)
	if same {
		for i := range ports {
			if ports[i] != t.Ports[i] {
				same = false
			}
		}
	}
	if same {
		return false, nil
	}
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_ports WHERE tunnel_id=?`, t.ID); err != nil {
			return err
		}
		for _, p := range ports {
			// a port kept by a disabled tunnel goes to the enabled one
			// (RelayPortsInUse no longer counts it)
			if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_ports WHERE relay_node_id=? AND ingress_ip=? AND proto=? AND ingress_port=? AND tunnel_id<>?
				AND tunnel_id IN (SELECT id FROM tunnels WHERE enabled=0)`, t.RelayNodeID, ingressIP, p.Proto, p.IngressPort, t.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO tunnel_ports(tunnel_id,relay_node_id,ingress_ip,proto,ingress_port,exit_port,kind) VALUES(?,?,?,?,?,?,?)`,
				t.ID, t.RelayNodeID, ingressIP, p.Proto, p.IngressPort, p.ExitPort, p.Kind); err != nil {
				if strings.Contains(err.Error(), "UNIQUE") {
					return &TunnelPortConflict{Proto: p.Proto, Port: p.IngressPort}
				}
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE tunnels SET config_version=config_version+1 WHERE id=?`, t.ID)
		return err
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// RelayPortsInUse: ingress ports of the relay held by other tunnels.
func (s *Store) RelayPortsInUse(ctx context.Context, relayID, exceptTunnel int64, ingressIP string) (map[string]bool, error) {
	// only enabled tunnels hold their ports (v1.6.0): a disabled tunnel
	// kept UDP 500/4500 of the relay address, so no other tunnel there could
	// carry IPsec clients until it was deleted. A disabled tunnel keeps its
	// previous assignment and gets it back on enable when still free.
	rows, err := s.DB.QueryContext(ctx, `SELECT p.proto, p.ingress_port FROM tunnel_ports p JOIN tunnels t ON t.id=p.tunnel_id
		WHERE p.relay_node_id=? AND p.ingress_ip=? AND p.tunnel_id<>? AND t.enabled=1`, relayID, ingressIP, exceptTunnel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var p string
		var n int
		rows.Scan(&p, &n)
		out[fmt.Sprintf("%d/%s", n, p)] = true
	}
	return out, nil
}

// TunnelHealthUpdate is the result of one health evaluation.
type TunnelHealthUpdate struct {
	Status, Error string
	Health        any
	Activated     bool // first healthy check since enabled
	Healthy       bool
}

// UpdateTunnelHealth stores a health evaluation (and an event on a status change).
func (s *Store) UpdateTunnelHealth(ctx context.Context, t *Tunnel, u TunnelHealthUpdate) {
	h, _ := json.Marshal(u.Health)
	now := s.now()
	q := `UPDATE tunnels SET status=?, status_error=?, health=?, checked_at=?`
	args := []any{u.Status, u.Error, string(h), now}
	if u.Activated {
		q += `, activated_at=?`
		args = append(args, now)
	}
	if u.Healthy {
		q += `, healthy_at=?`
		args = append(args, now)
	}
	args = append(args, t.ID, t.Enabled)
	s.DB.ExecContext(ctx, q+` WHERE id=? AND enabled=?`, args...)
	if u.Status != t.Status {
		s.TunnelEvent(ctx, t.ID, "status", t.Status+" → "+u.Status+" "+u.Error)
	}
}

// TunnelEvent records what happened to a tunnel.
func (s *Store) TunnelEvent(ctx context.Context, id int64, kind, detail string) {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	s.DB.ExecContext(ctx, `INSERT INTO tunnel_events(tunnel_id, at, kind, detail) VALUES(?,?,?,?)`, id, s.now(), kind, detail)
	// keep the last 500 events per tunnel
	s.DB.ExecContext(ctx, `DELETE FROM tunnel_events WHERE tunnel_id=? AND id NOT IN (SELECT id FROM tunnel_events WHERE tunnel_id=? ORDER BY id DESC LIMIT 500)`, id, id)
}

// TunnelEventRow is one logged event.
type TunnelEventRow struct {
	At     int64  `json:"at"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// TunnelEvents returns the latest events of a tunnel.
func (s *Store) TunnelEvents(ctx context.Context, id int64, limit int) ([]TunnelEventRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT at, kind, detail FROM tunnel_events WHERE tunnel_id=? ORDER BY id DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TunnelEventRow{}
	for rows.Next() {
		var e TunnelEventRow
		rows.Scan(&e.At, &e.Kind, &e.Detail)
		out = append(out, e)
	}
	return out, nil
}

// SaveTunnelBenchmark stores a benchmark.
func (s *Store) SaveTunnelBenchmark(ctx context.Context, relayID, ipID int64, results any, recommended string) (int64, error) {
	b, _ := json.Marshal(results)
	res, err := s.DB.ExecContext(ctx, `INSERT INTO tunnel_benchmarks(relay_node_id, exit_ip_id, results, recommended, created_at) VALUES(?,?,?,?,?)`, relayID, ipID, string(b), recommended, s.now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// TunnelBenchmark is a stored benchmark.
type TunnelBenchmark struct {
	ID          int64           `json:"id"`
	RelayNodeID int64           `json:"relay_node_id"`
	ExitIPID    int64           `json:"exit_ip_id"`
	Results     json.RawMessage `json:"results"`
	Recommended string          `json:"recommended"`
	CreatedAt   int64           `json:"created_at"`
}

// LatestTunnelBenchmark returns the newest benchmark of a relay and exit IP.
func (s *Store) LatestTunnelBenchmark(ctx context.Context, relayID, ipID int64) (*TunnelBenchmark, error) {
	var b TunnelBenchmark
	var r string
	err := s.DB.QueryRowContext(ctx, `SELECT id, relay_node_id, exit_ip_id, results, recommended, created_at FROM tunnel_benchmarks WHERE relay_node_id=? AND exit_ip_id=? ORDER BY id DESC LIMIT 1`,
		relayID, ipID).Scan(&b.ID, &b.RelayNodeID, &b.ExitIPID, &r, &b.Recommended, &b.CreatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	b.Results = json.RawMessage(r)
	return &b, nil
}

// SetNodeRole makes a node a relay or an exit node. A node with cores,
// users' IPs or tunnels cannot change role.
func (s *Store) SetNodeRole(ctx context.Context, id int64, role string) error {
	if role != "relay" && role != "exit" {
		return &ValidationError{Msg: "نقش نامعتبر"}
	}
	var n int
	s.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM core_nodes WHERE node_id=?) + (SELECT COUNT(*) FROM tunnels WHERE relay_node_id=? OR exit_node_id=?)`, id, id, id).Scan(&n)
	if n > 0 {
		return &ValidationError{Msg: "نودی که هسته یا تانل دارد نقشش تغییر نمی‌کند"}
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE nodes SET role=?, updated_at=? WHERE id=?`, role, s.now(), id)
	return err
}

var tunDomainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func validDomain(d string) bool { return len(d) <= 253 && tunDomainRe.MatchString(d) }

// NewTunnelKeysForBench: throwaway keys for a benchmark tunnel.
func NewTunnelKeysForBench() TunnelKeys { return newTunnelKeys() }
