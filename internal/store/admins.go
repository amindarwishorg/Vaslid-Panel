package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
)

// Admin is a panel operator.
type Admin struct {
	ID          int64             `json:"id"`
	Username    string            `json:"username"`
	IsOwner     bool              `json:"is_owner"`
	Permissions []auth.Permission `json:"permissions"`
	TOTPEnabled bool              `json:"totp_enabled"`
	CreatedAt   int64             `json:"created_at"`
	LastLoginAt *int64            `json:"last_login_at"`
	hash        string
	totp        string
	totpPending string
}

// SessionTTL is the admin session lifetime.
const SessionTTL = 12 * time.Hour

func (s *Store) scanAdmin(r scanner) (*Admin, error) {
	var a Admin
	var perms string
	var owner, totp int
	var ll sql.NullInt64
	if err := r.Scan(&a.ID, &a.Username, &a.hash, &owner, &perms, &a.totp, &a.totpPending, &totp, &a.CreatedAt, &ll); err != nil {
		return nil, mapErr(err)
	}
	a.IsOwner, a.TOTPEnabled, a.LastLoginAt = owner == 1, totp == 1, ptrInt(ll)
	m, _ := auth.ParsePermissions(perms)
	a.Permissions = []auth.Permission{}
	for _, p := range auth.AllPermissions {
		if m[p] || a.IsOwner {
			a.Permissions = append(a.Permissions, p)
		}
	}
	a.totp, a.totpPending = s.open(a.totp), s.open(a.totpPending)
	return &a, nil
}

const adminCols = `id,username,password_hash,is_owner,permissions,totp_secret,totp_pending,totp_enabled,created_at,last_login_at`

// CountAdmins returns the number of admins.
func (s *Store) CountAdmins(ctx context.Context) int {
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&n)
	return n
}

// CreateAdmin adds an admin.
func (s *Store) CreateAdmin(ctx context.Context, username, password string, owner bool, perms []auth.Permission) (*Admin, error) {
	username = strings.TrimSpace(username)
	if !ValidUsername(username) {
		return nil, errf("نام کاربری ادمین نامعتبر است")
	}
	m, err := auth.ValidatePermissions(perms)
	if err != nil {
		return nil, errf("%s", err.Error())
	}
	if !owner && len(m) == 0 {
		return nil, errf("حداقل یک دسترسی انتخاب کنید")
	}
	h, err := auth.HashPassword(password)
	if err != nil {
		return nil, errf("رمز عبور باید حداقل ۸ کاراکتر باشد")
	}
	now := s.now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO admins(username,password_hash,is_owner,permissions,created_at,updated_at) VALUES(?,?,?,?,?,?)`,
		username, h, boolInt(owner), auth.EncodePermissions(m), now, now)
	if mapErr(err) == ErrConflict {
		return nil, errf("ادمینی با این نام کاربری وجود دارد")
	}
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetAdmin(ctx, id)
}

// GetAdmin loads an admin.
func (s *Store) GetAdmin(ctx context.Context, id int64) (*Admin, error) {
	return s.scanAdmin(s.DB.QueryRowContext(ctx, `SELECT `+adminCols+` FROM admins WHERE id=?`, id))
}

// GetAdminByName loads an admin by username.
func (s *Store) GetAdminByName(ctx context.Context, name string) (*Admin, error) {
	return s.scanAdmin(s.DB.QueryRowContext(ctx, `SELECT `+adminCols+` FROM admins WHERE username=?`, name))
}

// ListAdmins lists admins.
func (s *Store) ListAdmins(ctx context.Context) ([]*Admin, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+adminCols+` FROM admins ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Admin{}
	for rows.Next() {
		a, err := s.scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateAdminPerms changes a non-owner admin's permissions and optionally password.
func (s *Store) UpdateAdmin(ctx context.Context, id int64, password string, perms []auth.Permission) error {
	a, err := s.GetAdmin(ctx, id)
	if err != nil {
		return err
	}
	if a.IsOwner {
		return errf("دسترسی ادمین اصلی قابل تغییر نیست")
	}
	m, err := auth.ValidatePermissions(perms)
	if err != nil || len(m) == 0 {
		return errf("حداقل یک دسترسی معتبر انتخاب کنید")
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE admins SET permissions=?,updated_at=? WHERE id=?`, auth.EncodePermissions(m), s.now(), id); err != nil {
		return err
	}
	if password != "" {
		return s.SetPassword(ctx, id, password)
	}
	return nil
}

// DeleteAdmin removes a non-owner admin.
func (s *Store) DeleteAdmin(ctx context.Context, id int64) error {
	a, err := s.GetAdmin(ctx, id)
	if err != nil {
		return err
	}
	if a.IsOwner {
		return errf("ادمین اصلی قابل حذف نیست")
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM admins WHERE id=?`, id)
	return err
}

// RemoveAdminByName deletes an admin (owners included) from the server's
// command line. The last owner can never be removed. The admin's sessions are
// removed with it (API keys are not personal: created_by becomes NULL). Found when cleaning up a temporary test
// owner: the API (rightly) refuses owners and there was no other way.
func (s *Store) RemoveAdminByName(ctx context.Context, name string) error {
	a, err := s.GetAdminByName(ctx, name)
	if err != nil {
		return errf("ادمین پیدا نشد")
	}
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if a.IsOwner {
			var owners int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins WHERE is_owner=1`).Scan(&owners); err != nil {
				return err
			}
			if owners <= 1 {
				return errf("آخرین ادمین اصلی قابل حذف نیست")
			}
		}
		for _, q := range []string{`DELETE FROM admin_sessions WHERE admin_id=?`, `DELETE FROM admins WHERE id=?`} {
			if _, err := tx.ExecContext(ctx, q, a.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// CheckPassword verifies credentials. It always spends a hash computation to
// avoid username enumeration through timing.
func (s *Store) CheckPassword(ctx context.Context, username, password string) (*Admin, bool) {
	a, err := s.GetAdminByName(ctx, username)
	if err != nil {
		auth.VerifyPassword("$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", password)
		return nil, false
	}
	return a, auth.VerifyPassword(a.hash, password)
}

// VerifyAdminPassword checks an admin's current password.
func (s *Store) VerifyAdminPassword(a *Admin, pw string) bool { return auth.VerifyPassword(a.hash, pw) }

// SetPassword changes a password and revokes all sessions of the admin.
func (s *Store) SetPassword(ctx context.Context, id int64, pw string) error {
	h, err := auth.HashPassword(pw)
	if err != nil {
		return errf("رمز عبور باید حداقل ۸ کاراکتر باشد")
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE admins SET password_hash=?,updated_at=? WHERE id=?`, h, s.now(), id); err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id=?`, id)
	return err
}

// TOTPSecret returns the active TOTP secret.
func (a *Admin) TOTPSecret() string { return a.totp }

// TOTPPending returns the pending (unconfirmed) TOTP secret.
func (a *Admin) TOTPPending() string { return a.totpPending }

// SetTOTPPending stores a new secret awaiting confirmation.
func (s *Store) SetTOTPPending(ctx context.Context, id int64, secret string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE admins SET totp_pending=? WHERE id=?`, s.seal(secret), id)
	return err
}

// EnableTOTP activates the pending secret.
func (s *Store) EnableTOTP(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE admins SET totp_secret=totp_pending,totp_pending='',totp_enabled=1 WHERE id=? AND totp_pending<>''`, id)
	return err
}

// DisableTOTP turns two-factor off.
func (s *Store) DisableTOTP(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE admins SET totp_secret='',totp_pending='',totp_enabled=0 WHERE id=?`, id)
	return err
}

// Principal converts an admin to an auth principal.
func (a *Admin) Principal() *auth.Principal {
	m := map[auth.Permission]bool{}
	for _, p := range a.Permissions {
		m[p] = true
	}
	return &auth.Principal{AdminID: a.ID, Username: a.Username, Owner: a.IsOwner, Perms: m}
}

// ---- sessions ----

// Session is an authenticated browser session.
type Session struct {
	Admin *Admin
	CSRF  string
}

// CreateSession issues a session token (returned) and CSRF token.
func (s *Store) CreateSession(ctx context.Context, adminID int64, ip, ua string) (token, csrf string, err error) {
	token, csrf = auth.RandomToken(32), auth.RandomToken(24)
	now := s.now()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO admin_sessions(id,admin_id,csrf,created_at,expires_at,ip,user_agent) VALUES(?,?,?,?,?,?,?)`,
		auth.HashToken(token), adminID, csrf, now, now+int64(SessionTTL.Seconds()), ip, ua)
	if err == nil {
		s.DB.ExecContext(ctx, `UPDATE admins SET last_login_at=? WHERE id=?`, now, adminID)
		s.DB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at<?`, now)
	}
	return
}

// LookupSession validates a session token.
func (s *Store) LookupSession(ctx context.Context, token string) (*Session, error) {
	var adminID, exp int64
	var csrf string
	if err := s.DB.QueryRowContext(ctx, `SELECT admin_id,csrf,expires_at FROM admin_sessions WHERE id=?`, auth.HashToken(token)).Scan(&adminID, &csrf, &exp); err != nil {
		return nil, ErrNotFound
	}
	if s.now() > exp {
		return nil, ErrNotFound
	}
	a, err := s.GetAdmin(ctx, adminID)
	if err != nil {
		return nil, err
	}
	return &Session{Admin: a, CSRF: csrf}, nil
}

// DeleteSession logs a session out.
func (s *Store) DeleteSession(ctx context.Context, token string) {
	s.DB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id=?`, auth.HashToken(token))
}

// ---- API keys ----

// APIKey is metadata of an API key (the secret is shown once at creation).
type APIKey struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt *int64 `json:"last_used_at"`
}

// CreateAPIKey creates a key with full (owner equivalent) access.
func (s *Store) CreateAPIKey(ctx context.Context, name string, by int64) (string, *APIKey, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return "", nil, errf("نام کلید الزامی است")
	}
	key := "vsl_" + auth.RandomAlnum(40)
	res, err := s.DB.ExecContext(ctx, `INSERT INTO api_keys(name,key_hash,prefix,created_by,created_at) VALUES(?,?,?,?,?)`,
		name, auth.HashToken(key), key[:10], nullInt64(by), s.now()) // by 0: created with an API key
	if err != nil {
		return "", nil, err
	}
	id, _ := res.LastInsertId()
	return key, &APIKey{ID: id, Name: name, Prefix: key[:10], CreatedAt: s.now()}, nil
}

// ListAPIKeys lists keys.
func (s *Store) ListAPIKeys(ctx context.Context) ([]*APIKey, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,prefix,created_at,last_used_at FROM api_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*APIKey{}
	for rows.Next() {
		k := &APIKey{}
		var lu sql.NullInt64
		if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &k.CreatedAt, &lu); err != nil {
			return nil, err
		}
		k.LastUsedAt = ptrInt(lu)
		out = append(out, k)
	}
	return out, rows.Err()
}

// LookupAPIKey validates a bearer API key.
func (s *Store) LookupAPIKey(ctx context.Context, key string) (*APIKey, error) {
	k := &APIKey{}
	if err := s.DB.QueryRowContext(ctx, `SELECT id,name,prefix,created_at FROM api_keys WHERE key_hash=?`, auth.HashToken(key)).Scan(&k.ID, &k.Name, &k.Prefix, &k.CreatedAt); err != nil {
		return nil, ErrNotFound
	}
	s.DB.ExecContext(ctx, `UPDATE api_keys SET last_used_at=? WHERE id=?`, s.now(), k.ID)
	return k, nil
}

// DeleteAPIKey revokes a key.
func (s *Store) DeleteAPIKey(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM api_keys WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UseTOTPStep records a TOTP step as used; it fails if that step (or a later
// one) was already accepted for this admin, so a code works only once.
func (s *Store) UseTOTPStep(ctx context.Context, adminID, step int64) bool {
	res, err := s.DB.ExecContext(ctx, `UPDATE admins SET totp_last_step=? WHERE id=? AND totp_last_step<?`, step, adminID, step)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// nullInt64 stores 0 as NULL (no referenced row).
func nullInt64(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}
