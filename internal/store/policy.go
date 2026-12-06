package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// PolicyRow is one node's counters and confirmed policy for one user.
type PolicyRow struct {
	NodeID, UserID int64
	Epoch          string
	Cum, Rate      int64
	Held           bool
	ByteLimit      int64 // -1 = none confirmed
	Speed          int   // 0 = none confirmed
	ActiveAt       int64 // last traffic of the user on the node, 0 = none
}

// MissingUsers returns the ids, of those given, that are not users (any
// more): a deleted user's policy rows go with it, so its byte lease and
// speed share stay on the nodes unless they are told (ids are not reused).
func (s *Store) MissingUsers(ctx context.Context, ids []int64) ([]int64, error) {
	have := make(map[int64]bool, len(ids))
	for start := 0; start < len(ids); start += 500 {
		chunk := ids[start:min(start+500, len(ids))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT id FROM users WHERE id IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			have[id] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	var out []int64
	for _, id := range ids {
		if !have[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// SaveCounters records a node's per-user counters. A new journal epoch
// invalidates the ceilings confirmed for the old one.
func (s *Store) SaveCounters(ctx context.Context, nodeID int64, epoch string, cs map[int64]contract.UserCounter) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE node_user_policy SET byte_limit=-1, cum=0, charged_cum=-1, epoch=? WHERE node_id=? AND epoch<>?`, epoch, nodeID, epoch); err != nil {
			return err
		}
		now := s.now()
		for uid, c := range cs {
			held := 0
			if c.Held {
				held = 1
			}
			active := int64(0)
			if c.Rate > 0 || c.Cum > 0 {
				active = now
			}
			// active_at moves only with traffic (the counter grew or a rate):
			// a node holding an idle user reports it too
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_user_policy(node_id,user_id,epoch,cum,rate,held,updated_at,active_at)
				SELECT ?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=?)
				ON CONFLICT(node_id,user_id) DO UPDATE SET epoch=excluded.epoch,cum=excluded.cum,rate=excluded.rate,held=excluded.held,updated_at=excluded.updated_at,
				active_at=CASE WHEN excluded.rate>0 OR excluded.cum<>node_user_policy.cum THEN excluded.updated_at ELSE node_user_policy.active_at END`,
				nodeID, uid, epoch, c.Cum, c.Rate, held, now, active, uid); err != nil {
				return err
			}
		}
		// users the node no longer reports are idle there
		_, err := tx.ExecContext(ctx, `UPDATE node_user_policy SET rate=0, held=0 WHERE node_id=? AND updated_at<? AND (rate<>0 OR held<>0)`, nodeID, now)
		return err
	})
}

// PolicyRows returns every row.
func (s *Store) PolicyRows(ctx context.Context) ([]PolicyRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT node_id,user_id,epoch,cum,rate,held,byte_limit,speed,active_at FROM node_user_policy`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyRow
	for rows.Next() {
		var r PolicyRow
		var held int
		if err := rows.Scan(&r.NodeID, &r.UserID, &r.Epoch, &r.Cum, &r.Rate, &held, &r.ByteLimit, &r.Speed, &r.ActiveAt); err != nil {
			return nil, err
		}
		r.Held = held == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// ConfirmPolicy stores what a node accepted. byteLimit -1 clears a lease;
// speed 0 clears a share.
func (s *Store) ConfirmPolicy(ctx context.Context, nodeID int64, epoch string, bytes map[int64]int64, speed map[int64]int) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for uid, b := range bytes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_user_policy(node_id,user_id,epoch,byte_limit,updated_at) SELECT ?,?,?,?,0 WHERE EXISTS(SELECT 1 FROM users WHERE id=?)
				ON CONFLICT(node_id,user_id) DO UPDATE SET byte_limit=excluded.byte_limit`, nodeID, uid, epoch, b, uid); err != nil {
				return err
			}
		}
		for uid, v := range speed {
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_user_policy(node_id,user_id,epoch,speed,updated_at) SELECT ?,?,?,?,0 WHERE EXISTS(SELECT 1 FROM users WHERE id=?)
				ON CONFLICT(node_id,user_id) DO UPDATE SET speed=excluded.speed`, nodeID, uid, epoch, v, uid); err != nil {
				return err
			}
		}
		return nil
	})
}

// QuotaUser is the input of the lease computation.
type QuotaUser struct {
	ID         int64
	DataLimit  int64
	UsedBytes  int64
	Allowed    bool
	SpeedLimit int
	// SharedSpeed: the speed limit is one limit across all nodes (scope total)
	SharedSpeed bool
}

// PolicyUsers returns users with a data limit or a speed limit.
func (s *Store) PolicyUsers(ctx context.Context) ([]QuotaUser, error) {
	def := s.DefaultSpeedScope(ctx)
	rows, err := s.DB.QueryContext(ctx, `SELECT id,data_limit,used_bytes,status,speed_limit_mbps,speed_scope FROM users WHERE data_limit>0 OR speed_limit_mbps>0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QuotaUser
	for rows.Next() {
		var u QuotaUser
		var st, scope string
		if err := rows.Scan(&u.ID, &u.DataLimit, &u.UsedBytes, &st, &u.SpeedLimit, &scope); err != nil {
			return nil, err
		}
		u.Allowed = Allowed(st)
		if scope != SpeedScopeNode && scope != SpeedScopeTotal {
			scope = def
		}
		u.SharedSpeed = scope == SpeedScopeTotal
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeviceLimits returns the device limit of every allowed user that has one.
func (s *Store) DeviceLimits(ctx context.Context) (map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,device_limit,status FROM users WHERE device_limit>0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var lim int
		var st string
		if err := rows.Scan(&id, &lim, &st); err != nil {
			return nil, err
		}
		if Allowed(st) {
			out[id] = lim
		}
	}
	return out, rows.Err()
}
