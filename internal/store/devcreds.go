package store

import (
	"context"
	"database/sql"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/keys"
)

// DeviceCred is one app device's own VPN credential set (W-16). It is used
// only by that device (config API) and only on nodes whose agent has
// contract.FeatureDeviceCreds; everything it carries is counted as its user.
type DeviceCred struct {
	DeviceID     int64
	UserID       int64
	UUID         string // VLESS/VMess
	Secret       string // Trojan, Shadowsocks (derived per inbound), Hysteria2, EAP/XAuth
	WGPrivateKey string
	WGPublicKey  string
}

// AsUser returns a copy of u with the device's credentials in place of the
// user's (same id: every limit, counter and access rule stays the user's).
func (c *DeviceCred) AsUser(u *User) *User {
	cp := *u
	cp.UUID, cp.Secret, cp.WGPrivateKey, cp.WGPublicKey = c.UUID, c.Secret, c.WGPrivateKey, c.WGPublicKey
	return &cp
}

// newDeviceCredCols returns fresh column values: uuid, sealed secret, sealed
// WireGuard private key, public key.
func (s *Store) newDeviceCredCols() (string, string, string, string) {
	priv, pub := keys.WireGuardPair()
	return keys.UUID(), s.seal(auth.RandomAlnum(20)), s.seal(priv), pub
}

// EnsureAppDeviceCreds gives every registered (not revoked) device without
// credentials its own (devices enrolled before v1.4.0). Idempotent.
func (s *Store) EnsureAppDeviceCreds(ctx context.Context) (int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM app_devices WHERE revoked_at IS NULL AND vpn_uuid=''`)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	n := 0
	for _, id := range ids {
		u, sec, priv, pub := s.newDeviceCredCols()
		res, err := s.DB.ExecContext(ctx, `UPDATE app_devices SET vpn_uuid=?, vpn_secret=?, wg_private_key=?, wg_public_key=? WHERE id=? AND vpn_uuid=''`, u, sec, priv, pub, id)
		if err != nil {
			return n, err
		}
		if c, _ := res.RowsAffected(); c > 0 {
			n++
		}
	}
	return n, nil
}

// RotateUserDeviceCreds gives every registered device of a user new
// credentials (with a link reset: whatever was copied off a device stops
// working too). Devices pick the new ones up with their next config.
func (s *Store) RotateUserDeviceCreds(ctx context.Context, uid int64) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM app_devices WHERE user_id=? AND revoked_at IS NULL`, uid)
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
			u, sec, priv, pub := s.newDeviceCredCols()
			if _, err := tx.ExecContext(ctx, `UPDATE app_devices SET vpn_uuid=?, vpn_secret=?, wg_private_key=?, wg_public_key=? WHERE id=?`, u, sec, priv, pub, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) scanDeviceCred(sc interface{ Scan(...any) error }) (*DeviceCred, error) {
	c := &DeviceCred{}
	var sec, priv string
	if err := sc.Scan(&c.DeviceID, &c.UserID, &c.UUID, &sec, &priv, &c.WGPublicKey); err != nil {
		return nil, err
	}
	c.Secret, c.WGPrivateKey = s.open(sec), s.open(priv)
	return c, nil
}

const deviceCredCols = `id, user_id, vpn_uuid, vpn_secret, wg_private_key, wg_public_key`

// DeviceCredOf returns the credentials of a registered (not revoked) device
// (ErrNotFound for a revoked device or one without credentials).
func (s *Store) DeviceCredOf(ctx context.Context, deviceID int64) (*DeviceCred, error) {
	c, err := s.scanDeviceCred(s.DB.QueryRowContext(ctx, `SELECT `+deviceCredCols+` FROM app_devices WHERE id=? AND revoked_at IS NULL AND vpn_uuid!=''`, deviceID))
	return c, mapErr(err)
}

// ActiveDeviceCreds returns the credentials of every registered device, per
// user (rendered onto the nodes next to the user's own).
func (s *Store) ActiveDeviceCreds(ctx context.Context) (map[int64][]*DeviceCred, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+deviceCredCols+` FROM app_devices WHERE revoked_at IS NULL AND vpn_uuid!='' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]*DeviceCred{}
	for rows.Next() {
		c, err := s.scanDeviceCred(rows)
		if err != nil {
			return nil, err
		}
		out[c.UserID] = append(out[c.UserID], c)
	}
	return out, rows.Err()
}
