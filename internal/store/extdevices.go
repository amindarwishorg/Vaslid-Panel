package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
)

// External devices (v1.5.0): one client outside the app with its own
// subscription link and VPN credentials (migration 0017).

// MaxExternalDevices per user, whatever the device limit.
const MaxExternalDevices = 20

// ErrExternalLimit: no more external devices for this user.
var ErrExternalLimit = &ValidationError{Msg: "سقف دستگاه‌های خارجی این کاربر پر است (حداکثر برابر محدودیت دستگاه کاربر و حداکثر ۲۰)"}

// CreateExternalDevice registers an external device of a user and returns it
// with its subscription token. With a device limit, the user's active
// external devices stay within it (the app's own devices have max_devices).
func (s *Store) CreateExternalDevice(ctx context.Context, uid int64, name string) (*AppDevice, string, error) {
	name = clipText(strings.TrimSpace(name), 60)
	if name == "" || strings.ContainsAny(name, "<>") {
		return nil, "", &ValidationError{Msg: "نام دستگاه ۱ تا ۶۰ نویسه و بدون < > باشد"}
	}
	var dev *AppDevice
	tok := auth.RandomAlnum(32)
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var limit int
		if err := tx.QueryRowContext(ctx, `SELECT device_limit FROM users WHERE id=?`, uid).Scan(&limit); err != nil {
			return mapErr(err)
		}
		var n int
		tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_devices WHERE user_id=? AND kind='external' AND revoked_at IS NULL`, uid).Scan(&n)
		if n >= MaxExternalDevices || (limit > 0 && n >= limit) {
			return ErrExternalLimit
		}
		now := s.now()
		vu, vs, wpriv, wpub := s.newDeviceCredCols()
		// key_id is unique and never a valid key: the device cannot sign in to the app API
		keyID := "external:" + auth.RandomAlnum(24)
		res, err := tx.ExecContext(ctx, `INSERT INTO app_devices(user_id, key_id, public_key, name, flavor, confidence, created_at, vpn_uuid, vpn_secret, wg_private_key, wg_public_key, kind, sub_token)
			VALUES(?,?,'',?,'external','external',?,?,?,?,?,'external',?)`, uid, keyID, name, now, vu, vs, wpriv, wpub, tok)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		dev = &AppDevice{ID: id, UserID: uid, KeyID: keyID, Name: name, Flavor: "external", Confidence: "external", CreatedAt: now, Kind: "external", SessionVersion: 1}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return dev, tok, nil
}

// ExternalDeviceToken returns the subscription token of an active external
// device ("" and ErrNotFound otherwise).
func (s *Store) ExternalDeviceToken(ctx context.Context, id int64) (string, error) {
	var tok string
	err := s.DB.QueryRowContext(ctx, `SELECT sub_token FROM app_devices WHERE id=? AND kind='external' AND revoked_at IS NULL AND sub_token!=''`, id).Scan(&tok)
	return tok, mapErr(err)
}

// GetUserByDeviceToken resolves an external device's subscription token:
// the user (with its groups) as that device sees it — the device's VPN
// credentials in place of the user's and the device token as its link.
func (s *Store) GetUserByDeviceToken(ctx context.Context, tok string) (*User, *DeviceCred, error) {
	if tok == "" {
		return nil, nil, ErrNotFound
	}
	c, err := s.scanDeviceCred(s.DB.QueryRowContext(ctx, `SELECT `+deviceCredCols+` FROM app_devices WHERE sub_token=? AND kind='external' AND revoked_at IS NULL AND vpn_uuid!=''`, tok))
	if err != nil {
		return nil, nil, mapErr(err)
	}
	u, err := s.GetUser(ctx, c.UserID)
	if err != nil {
		return nil, nil, err
	}
	du := c.AsUser(u)
	du.SubToken = tok
	return du, c, nil
}

// rotateExternalTokens gives every active external device of a user a new
// link (link reset: copied links stop working; the admin hands out the new
// ones).
func (s *Store) rotateExternalTokens(ctx context.Context, uid int64) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM app_devices WHERE user_id=? AND kind='external' AND revoked_at IS NULL`, uid)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if _, err := s.DB.ExecContext(ctx, `UPDATE app_devices SET sub_token=? WHERE id=?`, auth.RandomAlnum(32), id); err != nil {
			return err
		}
	}
	return nil
}
