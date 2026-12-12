package store

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
)

// Node is a data-plane server running the Vaslid agent.
type Node struct {
	ID           int64   `json:"id"`
	Name         string  `json:"name"`
	Address      string  `json:"address"`
	AgentPort    int     `json:"agent_port"`
	UsageRatio   float64 `json:"usage_ratio"`
	Status       string  `json:"status"`
	LastError    string  `json:"last_error"`
	LastSyncAt   *int64  `json:"last_sync_at"`
	LastSeenAt   *int64  `json:"last_seen_at"`
	AgentVersion string  `json:"agent_version"`
	XrayVersion  string  `json:"xray_version"`
	PublicIP     string  `json:"public_ip"`
	Country      string  `json:"country"`
	CountryCode  string  `json:"country_code"`
	Provider     string  `json:"provider"`
	CertPEM      string  `json:"-"`
	NextCertPEM  string  `json:"-"`
	CertNotAfter int64   `json:"cert_not_after"` // 0 = not enrolled
	// InstallError is the last installer/enrolment failure (cleared by a
	// successful enrolment).
	InstallError    string          `json:"install_error"`
	InstallErrorAt  int64           `json:"install_error_at"`
	DesiredRevision int64           `json:"desired_revision"`
	AppliedRevision int64           `json:"applied_revision"`
	LastUsageSeq    int64           `json:"-"`
	UsageEpoch      string          `json:"-"`
	Health          json.RawMessage `json:"health"`
	CreatedAt       int64           `json:"created_at"`
	UpdatedAt       int64           `json:"updated_at"`
	Enrolled        bool            `json:"enrolled"`
	HasSSH          bool            `json:"has_ssh"`
	// OwnerEgress (v1.2.0): the node keeps the v1.0.1–v1.1.0 egress model
	// (an owner of a dedicated IP leaves from it on every core of the node)
	// instead of "a session leaves from the IP it connected to". Set by the
	// upgrade on nodes that already had dedicated owners.
	OwnerEgress bool `json:"owner_egress"`
	// Role (v1.4.0): "exit" (a VPN node, every node before v1.4.0) or
	// "relay" (forwards tunnels to exit IPs; no cores, no users).
	Role string `json:"role"`
}

// NodeInput is the editable part of a node.
type NodeInput struct {
	Name       string  `json:"name"`
	Address    string  `json:"address"`
	AgentPort  int     `json:"agent_port"`
	UsageRatio float64 `json:"usage_ratio"`
}

func (in *NodeInput) validate() error {
	in.Name, in.Address = strings.TrimSpace(in.Name), strings.TrimSpace(in.Address)
	if in.Name == "" || len(in.Name) > 64 {
		return errf("نام نود الزامی است")
	}
	if !ValidAddress(in.Address) {
		return errf("آدرس سرور باید دامنه یا IP معتبر باشد")
	}
	if in.AgentPort == 0 {
		in.AgentPort = 62050
	}
	if in.AgentPort < 1 || in.AgentPort > 65535 {
		return errf("پورت ایجنت نامعتبر است")
	}
	if in.UsageRatio == 0 {
		in.UsageRatio = 1
	}
	if in.UsageRatio < 0 || in.UsageRatio > 100 {
		return errf("ضریب مصرف باید بین 0 تا 100 باشد")
	}
	return nil
}

const nodeCols = `id,name,address,agent_port,usage_ratio,status,last_error,last_sync_at,last_seen_at,agent_version,xray_version,public_ip,country,country_code,provider,cert_pem,next_cert_pem,desired_revision,applied_revision,last_usage_seq,usage_epoch,health_json,created_at,updated_at,
	EXISTS(SELECT 1 FROM node_ssh s WHERE s.node_id=nodes.id),install_error,install_error_at,owner_egress,role`

func scanNode(r scanner) (*Node, error) {
	var n Node
	var ls, lse sql.NullInt64
	var health string
	if err := r.Scan(&n.ID, &n.Name, &n.Address, &n.AgentPort, &n.UsageRatio, &n.Status, &n.LastError, &ls, &lse, &n.AgentVersion, &n.XrayVersion,
		&n.PublicIP, &n.Country, &n.CountryCode, &n.Provider, &n.CertPEM, &n.NextCertPEM, &n.DesiredRevision, &n.AppliedRevision, &n.LastUsageSeq, &n.UsageEpoch, &health, &n.CreatedAt, &n.UpdatedAt, &n.HasSSH, &n.InstallError, &n.InstallErrorAt, &n.OwnerEgress, &n.Role); err != nil {
		return nil, mapErr(err)
	}
	n.LastSyncAt, n.LastSeenAt = ptrInt(ls), ptrInt(lse)
	n.Health = json.RawMessage(health)
	n.Enrolled = n.CertPEM != ""
	n.CertNotAfter = certNotAfter(n.CertPEM)
	return &n, nil
}

// ListNodes returns all nodes.
func (s *Store) ListNodes(ctx context.Context) ([]*Node, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+nodeCols+` FROM nodes ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// GetNode returns one node.
func (s *Store) GetNode(ctx context.Context, id int64) (*Node, error) {
	return scanNode(s.DB.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id=?`, id))
}

// CreateNode adds a node.
func (s *Store) CreateNode(ctx context.Context, in NodeInput) (*Node, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	now := s.now()
	// Node ids are never reused: SQLite would hand a deleted node's id to the
	// next node (found on a real panel), which then inherited the deleted
	// node's traffic history. The id comes from a monotonic counter that also
	// covers ids still present in history tables.
	var id int64
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var next int64
		if err := tx.QueryRowContext(ctx, `SELECT MAX(
			COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='next_node_id'), 1),
			COALESCE((SELECT MAX(id) FROM nodes), 0) + 1,
			COALESCE((SELECT MAX(node_id) FROM node_usage_daily), 0) + 1,
			COALESCE((SELECT MAX(node_id) FROM usage_daily), 0) + 1,
			COALESCE((SELECT MAX(node_id) FROM usage_batches), 0) + 1)`).Scan(&next); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO nodes(id,name,address,agent_port,usage_ratio,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`,
			next, in.Name, in.Address, in.AgentPort, in.UsageRatio, now, now); err != nil {
			return err
		}
		id = next
		_, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES('next_node_id',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, fmt.Sprint(next+1))
		return err
	})
	if mapErr(err) == ErrConflict {
		return nil, errf("نودی با این نام وجود دارد")
	}
	if err != nil {
		return nil, err
	}
	return s.GetNode(ctx, id)
}

// UpdateNode edits a node.
func (s *Store) UpdateNode(ctx context.Context, id int64, in NodeInput) (*Node, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	var oldAddr string
	s.DB.QueryRowContext(ctx, `SELECT address FROM nodes WHERE id=?`, id).Scan(&oldAddr)
	res, err := s.DB.ExecContext(ctx, `UPDATE nodes SET name=?,address=?,agent_port=?,usage_ratio=?,updated_at=? WHERE id=?`,
		in.Name, in.Address, in.AgentPort, in.UsageRatio, s.now(), id)
	if mapErr(err) == ErrConflict {
		return nil, errf("نودی با این نام وجود دارد")
	}
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	if oldAddr != "" && !strings.EqualFold(oldAddr, in.Address) {
		// another server: the stored SSH password/key and host key belong to
		// the old one and are never sent to the new address (security review)
		s.DB.ExecContext(ctx, `UPDATE node_ssh SET secret='', passphrase='', host_key='' WHERE node_id=? AND auth_method<>'panel_key'`, id)
		s.DB.ExecContext(ctx, `UPDATE node_ssh SET host_key='' WHERE node_id=? AND auth_method='panel_key'`, id)
	}
	return s.GetNode(ctx, id)
}

// DeleteNode removes a node.
func (s *Store) DeleteNode(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM nodes WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// NodeHealthUpdate is written after each poll.
type NodeHealthUpdate struct {
	Status          string
	Error           string
	AgentVersion    string
	XrayVersion     string
	PublicIP        string
	AppliedRevision int64
	Health          any
	Seen            bool
}

// UpdateNodeHealth stores the result of a poll.
func (s *Store) UpdateNodeHealth(ctx context.Context, id int64, u NodeHealthUpdate) {
	now := s.now()
	h, _ := json.Marshal(u.Health)
	if u.Seen {
		s.DB.ExecContext(ctx, `UPDATE nodes SET status=?,last_error=?,agent_version=?,xray_version=?,public_ip=CASE WHEN ?<>'' THEN ? ELSE public_ip END,applied_revision=?,health_json=?,last_seen_at=?,last_sync_at=? WHERE id=?`,
			u.Status, u.Error, u.AgentVersion, u.XrayVersion, u.PublicIP, u.PublicIP, u.AppliedRevision, string(h), now, now, id)
		return
	}
	s.DB.ExecContext(ctx, `UPDATE nodes SET status=?,last_error=?,last_sync_at=? WHERE id=?`, u.Status, u.Error, now, id)
}

// SetNodeGeo stores IP geolocation.
func (s *Store) SetNodeGeo(ctx context.Context, id int64, country, code, provider string) {
	s.DB.ExecContext(ctx, `UPDATE nodes SET country=?,country_code=?,provider=? WHERE id=?`, country, code, provider, id)
}

// BumpRevisions increments the desired revision of the given nodes (nil = all).
func (s *Store) BumpRevisions(ctx context.Context, nodeIDs []int64) {
	if nodeIDs == nil {
		s.DB.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1`)
		return
	}
	if len(nodeIDs) == 0 {
		return
	}
	s.DB.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id IN (`+placeholders(len(nodeIDs))+`)`, int64Args(nodeIDs)...)
}

// ---- enrolment ----

// CreateEnrollToken issues a one-time enrolment token valid for ttl.
func (s *Store) CreateEnrollToken(ctx context.Context, nodeID int64, ttl time.Duration) (string, error) {
	tok := auth.RandomAlnum(40)
	now := s.now()
	// Older unused tokens of the node are revoked: only the latest command works.
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM node_enroll_tokens WHERE node_id=? AND used_at IS NULL`, nodeID); err != nil {
		return "", err
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO node_enroll_tokens(node_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)`,
		nodeID, auth.HashToken(tok), now+int64(ttl.Seconds()), now)
	return tok, err
}

// ConsumeEnrollToken atomically validates and burns a token, returning the node id.
func (s *Store) ConsumeEnrollToken(ctx context.Context, tok string) (int64, error) {
	var nodeID int64
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var id int64
		var exp int64
		var used sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT id,node_id,expires_at,used_at FROM node_enroll_tokens WHERE token_hash=?`, auth.HashToken(tok)).Scan(&id, &nodeID, &exp, &used)
		if err != nil {
			return errf("توکن ثبت نود نامعتبر است")
		}
		if used.Valid {
			return errf("توکن ثبت نود قبلاً استفاده شده است؛ در پنل دستور نصب جدید بسازید")
		}
		if s.now() > exp {
			return errf("توکن ثبت نود منقضی شده است؛ در پنل دستور نصب جدید بسازید")
		}
		_, err = tx.ExecContext(ctx, `UPDATE node_enroll_tokens SET used_at=? WHERE id=?`, s.now(), id)
		return err
	})
	return nodeID, err
}

// SetNodeCert stores the agent certificate issued at enrolment. It is the
// only certificate the panel accepts from that node (pinned); a previous one
// (re-enrolment) stops working at once. The usage cursor (epoch, last
// sequence) is kept: a re-enrolled node usually keeps its journal, and a
// reset made the panel ingest the last batches again (double charge); a new
// journal brings a new epoch, which IngestUsage handles.
func (s *Store) SetNodeCert(ctx context.Context, id int64, certPEM, publicIP string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE nodes SET cert_pem=?,next_cert_pem='',install_error='',install_error_at=0,public_ip=CASE WHEN ?<>'' THEN ? ELSE public_ip END,status='offline',applied_revision=0,desired_revision=desired_revision+1,updated_at=? WHERE id=?`,
		certPEM, publicIP, publicIP, s.now(), id)
	return err
}

// NodeCertPins returns the fingerprints the panel accepts from a node: the
// current certificate and, during a rotation, the next one.
func (s *Store) NodeCertPins(ctx context.Context, id int64) ([]string, error) {
	var cur, next string
	if err := s.DB.QueryRowContext(ctx, `SELECT cert_pem,next_cert_pem FROM nodes WHERE id=?`, id).Scan(&cur, &next); err != nil {
		return nil, mapErr(err)
	}
	var out []string
	for _, p := range []string{cur, next} {
		if fp := pemFingerprint(p); fp != "" {
			out = append(out, fp)
		}
	}
	return out, nil
}

// SetNodeNextCert records the certificate a rotation is installing.
func (s *Store) SetNodeNextCert(ctx context.Context, id int64, certPEM string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE nodes SET next_cert_pem=?,updated_at=? WHERE id=? AND cert_pem<>''`, certPEM, s.now(), id)
	return err
}

// PromoteNodeCert makes the rotated certificate the only accepted one.
func (s *Store) PromoteNodeCert(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE nodes SET cert_pem=next_cert_pem,next_cert_pem='',updated_at=? WHERE id=? AND next_cert_pem<>''`, s.now(), id)
	return err
}

// RevokeNodeCert withdraws trust in a node's certificate: the panel refuses
// to talk to it until it is enrolled again with a new install command.
func (s *Store) RevokeNodeCert(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE nodes SET cert_pem='',next_cert_pem='',status='offline',last_error=?,updated_at=? WHERE id=?`,
		"گواهی نود باطل شد؛ با دستور نصب دوباره ثبت کنید", s.now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func pemFingerprint(p string) string {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return ""
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:])
}

func certNotAfter(p string) int64 {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return 0
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return 0
	}
	return c.NotAfter.Unix()
}

// ---- SSH credentials ----

// SSHCred is stored (sealed) SSH access to a node.
type SSHCred struct {
	NodeID     int64  `json:"node_id"`
	Username   string `json:"username"`
	Port       int    `json:"port"`
	AuthMethod string `json:"auth_method"`
	Secret     string `json:"-"`
	Passphrase string `json:"-"`
	HostKey    string `json:"host_key"`
}

// SaveSSH stores SSH credentials for a node. An empty secret keeps the old one.
func (s *Store) SaveSSH(ctx context.Context, c SSHCred) error {
	if c.Username == "" || len(c.Username) > 64 || strings.ContainsAny(c.Username, " \t\n;'\"`$") {
		return errf("نام کاربری SSH نامعتبر است")
	}
	if c.Port == 0 {
		c.Port = 22
	}
	if c.Port < 1 || c.Port > 65535 {
		return errf("پورت SSH نامعتبر است")
	}
	if c.AuthMethod != "password" && c.AuthMethod != "key" && c.AuthMethod != "panel_key" {
		return errf("روش احراز هویت SSH نامعتبر است")
	}
	if c.AuthMethod == "panel_key" {
		c.Secret, c.Passphrase = "", "" // the panel's own key is used
		if c.HostKey == "" {
			if old, err := s.GetSSH(ctx, c.NodeID); err == nil {
				c.HostKey = old.HostKey
			}
		}
	} else if c.Secret == "" {
		old, err := s.GetSSH(ctx, c.NodeID)
		if err != nil || old.AuthMethod != c.AuthMethod {
			return errf("رمز عبور یا کلید خصوصی SSH الزامی است")
		}
		// the stored secret is only reused for the same server: with a new
		// host key it would be sent to whatever host answers now (security
		// review: address + fingerprint changed, then "update" leaked it)
		if c.HostKey != "" && old.HostKey != "" && c.HostKey != old.HostKey {
			return errf("کلید میزبان SSH تغییر کرده است؛ رمز عبور یا کلید خصوصی را دوباره وارد کنید")
		}
		c.Secret, c.Passphrase = old.Secret, old.Passphrase
		if c.HostKey == "" {
			c.HostKey = old.HostKey
		}
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO node_ssh(node_id,username,port,auth_method,secret,passphrase,host_key,updated_at) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET username=excluded.username,port=excluded.port,auth_method=excluded.auth_method,secret=excluded.secret,passphrase=excluded.passphrase,host_key=excluded.host_key,updated_at=excluded.updated_at`,
		c.NodeID, c.Username, c.Port, c.AuthMethod, s.seal(c.Secret), s.seal(c.Passphrase), c.HostKey, s.now())
	return err
}

// GetSSH loads SSH credentials.
func (s *Store) GetSSH(ctx context.Context, nodeID int64) (*SSHCred, error) {
	c := &SSHCred{NodeID: nodeID}
	var sec, pass string
	err := s.DB.QueryRowContext(ctx, `SELECT username,port,auth_method,secret,passphrase,host_key FROM node_ssh WHERE node_id=?`, nodeID).
		Scan(&c.Username, &c.Port, &c.AuthMethod, &sec, &pass, &c.HostKey)
	if err != nil {
		return nil, mapErr(err)
	}
	c.Secret, c.Passphrase = s.open(sec), s.open(pass)
	return c, nil
}

// PinSSHHostKey stores the host key seen on first connection.
func (s *Store) PinSSHHostKey(ctx context.Context, nodeID int64, key string) {
	// replaces an empty pin or a verified "SHA256:" fingerprint by the full key
	s.DB.ExecContext(ctx, `UPDATE node_ssh SET host_key=? WHERE node_id=? AND (host_key='' OR host_key='TOFU' OR host_key LIKE 'SHA256:%')`, key, nodeID)
}

// DeleteSSH removes stored SSH credentials.
func (s *Store) DeleteSSH(ctx context.Context, nodeID int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM node_ssh WHERE node_id=?`, nodeID)
	return err
}

// SetInstallError records an installer/enrolment failure for a node.
func (s *Store) SetInstallError(ctx context.Context, nodeID int64, msg string) {
	s.DB.ExecContext(ctx, `UPDATE nodes SET install_error=?,install_error_at=? WHERE id=?`, CleanReport(msg), s.now(), nodeID)
}

// InstallReportNode returns the node an installer failure report belongs
// to: the token must exist and be at most an hour past its expiry (a failure
// after enrolment, with the token already used, is still accepted).
func (s *Store) InstallReportNode(ctx context.Context, tok string) (int64, error) {
	var nodeID, exp int64
	err := s.DB.QueryRowContext(ctx, `SELECT node_id,expires_at FROM node_enroll_tokens WHERE token_hash=?`, auth.HashToken(tok)).Scan(&nodeID, &exp)
	if err != nil || s.now() > exp+3600 {
		return 0, ErrNotFound
	}
	return nodeID, nil
}

// CleanReport makes untrusted installer text safe to store and show:
// printable characters only, at most 400 runes.
func CleanReport(msg string) string {
	var b strings.Builder
	n := 0
	for _, r := range msg {
		if n >= 400 {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// SetNodeOwnerEgress switches a node between the v1.2.0 endpoint egress
// model (false) and the v1.1.0 owner egress model (true). Refused while a
// user owns several dedicated IPs of the node or owns the main IP (only
// the endpoint model can serve that).
func (s *Store) SetNodeOwnerEgress(ctx context.Context, id int64, on bool, actor string) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if on {
			var multi, mainOwned int
			tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT owner_user_id FROM node_ips WHERE node_id=? AND owner_user_id IS NOT NULL GROUP BY owner_user_id HAVING COUNT(*)>1)`, id).Scan(&multi)
			tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_ips WHERE node_id=? AND kind='primary' AND NOT (access='public' AND status='assigned')`, id).Scan(&mainOwned)
			if multi > 0 || mainOwned > 0 {
				return errf("حالت قدیمی خروجی (مالک از IP خودش) با چند IP اختصاصی برای یک کاربر یا IP اصلی غیرعمومی سازگار نیست")
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE nodes SET owner_egress=?,desired_revision=desired_revision+1,updated_at=? WHERE id=?`, on, s.now(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}
