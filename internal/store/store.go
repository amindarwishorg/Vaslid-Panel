// Package store is the persistence layer. It owns all SQL and transparently
// seals/opens secret columns with secretbox.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/secretbox"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned on unique constraint violations.
var ErrConflict = errors.New("already exists")

// Store bundles the database handle and the secret box.
type Store struct {
	DB  *sql.DB
	Box *secretbox.Box
	Now func() time.Time
	Loc *time.Location
}

// New creates a Store.
func New(db *sql.DB, box *secretbox.Box) *Store {
	loc, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		loc = time.UTC
	}
	return &Store{DB: db, Box: box, Now: time.Now, Loc: loc}
}

func (s *Store) now() int64 { return s.Now().Unix() }

// Day returns the accounting day key (server time zone) for t.
func (s *Store) Day(t time.Time) string { return t.In(s.Loc).Format("2006-01-02") }

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return ErrConflict
	}
	return err
}

func (s *Store) seal(v string) string { return s.Box.MustSeal(v) }

func (s *Store) open(v string) string {
	p, err := s.Box.Open(v)
	if err != nil {
		return ""
	}
	return p
}

// Tx runs fn in a write transaction.
func (s *Store) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ---- settings ----

// Setting keys.
const (
	SetPanelDomain   = "panel_domain"
	SetPanelPort     = "panel_port"
	SetPanelPath     = "panel_path" // secret admin path prefix
	SetSubDomain     = "sub_domain" // subscription host (may differ from panel)
	// SetSubDomainPrev (v1.7.0): previous subscription domains still served
	// (certificate, App API, subscriptions) until their time, JSON
	// {"domain": unix_until}, so apps on the old name learn the new one
	SetSubDomainPrev = "sub_domain_prev"
	SetSubPath       = "sub_path"   // e.g. /sub
	SetACMEEmail     = "acme_email"
	SetTLSMode       = "tls_mode" // acme|custom|none
	SetGeoIP         = "geoip_enabled"
	SetPanelPublicIP = "panel_public_ip"
	SetServerName    = "server_name" // {server_name} remark variable
	SetDNS           = "vpn_dns"     // comma separated DNS for IKEv2/L2TP/WG clients
	// SetSpeedScope: the speed limit scope of NEW users (v1.4.0: each user
	// has its own, users.speed_scope). "node" = the limit applies on every
	// node independently (2 nodes = up to 2x); "total" = one limit for the
	// user across every node, IP, protocol and device, split by demand
	// across the nodes where the user currently has sessions.
	SetSpeedScope = "speed_limit_scope"
	// SetXrayProxyHeader: name of a secret request header that a trusted
	// reverse proxy/CDN adds; only then is X-Forwarded-For taken as the
	// client address on WebSocket inbounds. Empty (default) = trust nobody.
	SetXrayProxyHeader = "xray_proxy_header"
	// SetSubShowIP: "1" (default) shows a user its own dedicated IPs on its
	// subscription page, "0" hides them.
	SetSubShowIP = "sub_show_dedicated_ip"
	// SetAppAllowInsecure: "1" lets the Vaslid VPN app use Xray configs
	// whose TLS certificate is not verified (no pin); default "0" (v1.4.0)
	SetAppAllowInsecure = "app_allow_insecure"
	// SetStateRenderer: panel version that last rendered the node states;
	// a different version at start sends every node a fresh state (a
	// render fix of a panel-only update reaches the nodes; v1.4.0)
	SetStateRenderer = "state_renderer"
	// SetSubCSRFKey: random key of the subscription page's form tokens
	// (never editable through the API, never returned by it).
	SetSubCSRFKey = "sub_csrf_key"
	// SetHetznerToken: sealed read-only Hetzner Cloud API token (Floating IP
	// discovery, v1.3.0)
	SetHetznerToken = "hetzner_token"
)

// DefaultSettings are written on first start.
var DefaultSettings = map[string]string{
	SetPanelPort:  "443",
	SetPanelPath:  "/",
	SetSubPath:    "/sub",
	SetTLSMode:    "acme",
	SetGeoIP:      "1",
	SetServerName: "Vaslid",
	SetDNS:        "1.1.1.1,8.8.8.8",
	SetSpeedScope: SpeedScopeTotal, // v1.4.0 (before: "node"; migration 0014 keeps existing users)
}

// EnsureDefaults inserts missing default settings.
func (s *Store) EnsureDefaults(ctx context.Context) error {
	for k, v := range DefaultSettings {
		if _, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)`, k, v); err != nil {
			return err
		}
	}
	// W-16: devices enrolled before v1.4.0 get their own VPN credentials
	if _, err := s.EnsureAppDeviceCreds(ctx); err != nil {
		return err
	}
	return nil
}

// IsSecretSetting reports settings that hold secrets: never returned by the
// API (security review 100), sealed or not.
func IsSecretSetting(key, value string) bool {
	switch key {
	case SetSubCSRFKey, SetAppCodeKey, setPanelSSHKey, setPanelSSHNext, SetHetznerToken:
		return true
	}
	return strings.HasPrefix(value, "vsb1:") // a sealed value, whatever its key
}

// Setting returns a setting or "".
func (s *Store) Setting(ctx context.Context, key string) string {
	var v string
	_ = s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

// Settings returns all settings.
func (s *Store) Settings(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key,value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetSetting upserts a setting.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---- audit ----

// AuditEntry is an activity/notification record.
type AuditEntry struct {
	ID     int64  `json:"id"`
	At     int64  `json:"at"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
	Detail string `json:"detail"`
	IP     string `json:"ip"`
}

// Audit records an action. Errors are logged by callers only; audit must not
// break the primary operation.
func (s *Store) Audit(ctx context.Context, actor, action, target, detail, ip string) {
	if len(detail) > 2000 {
		detail = detail[:2000]
	}
	// actor/target can come from unauthenticated input (a failed login's
	// username): bounded so the log cannot fill the disk (security review)
	if len(actor) > 64 {
		actor = actor[:64]
	}
	if len(target) > 256 {
		target = target[:256]
	}
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,target,detail,ip) VALUES(?,?,?,?,?,?)`,
		s.now(), actor, action, target, detail, ip)
}

// AuditList returns recent entries newest first; sinceID>0 returns newer only.
func (s *Store) AuditList(ctx context.Context, limit int, sinceID int64) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,at,actor,action,target,detail,ip FROM audit_log WHERE id>? ORDER BY id DESC LIMIT ?`, sinceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneAudit removes entries older than d.
func (s *Store) PruneAudit(ctx context.Context, d time.Duration) {
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM audit_log WHERE at<?`, s.Now().Add(-d).Unix())
}

func placeholders(n int) string {
	if n <= 0 {
		return "NULL"
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func int64Args(ids []int64) []any {
	out := make([]any, len(ids))
	for i, v := range ids {
		out[i] = v
	}
	return out
}

func nullInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func ptrInt(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// errf builds a validation error.
func errf(format string, a ...any) error { return &ValidationError{Msg: fmt.Sprintf(format, a...)} }

// ValidationError is a user facing input error.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }
