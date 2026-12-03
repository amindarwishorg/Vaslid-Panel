package store

import (
	"context"
	"database/sql"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// IngestResult reports the effect of applying usage batches.
type IngestResult struct {
	Applied      int     // batches newly applied
	Duplicates   int     // batches already applied earlier (ignored)
	MaxSeq       int64   // highest seq seen (to acknowledge)
	ChangedUsers []int64 // users whose data-plane permission changed
	Bytes        int64
}

// IngestUsage applies agent usage batches exactly once per (node, seq).
// Usage from every node and every protocol is added to the same per-user
// counter, so the quota is shared across the whole network. The node's usage
// ratio (ضریب مصرف) multiplies what is counted.
func (s *Store) IngestUsage(ctx context.Context, nodeID int64, epoch string, batches []contract.UsageBatch) (*IngestResult, error) {
	return s.IngestUsageCum(ctx, nodeID, epoch, batches, nil)
}

// IngestUsageCum is IngestUsage that also records, in the same transaction,
// each user's counter through the batches (contract.UsageResponse.BatchCum):
// the reference point for ReconcileUsageGap.
func (s *Store) IngestUsageCum(ctx context.Context, nodeID int64, epoch string, batches []contract.UsageBatch, batchCum map[int64]int64) (*IngestResult, error) {
	res := &IngestResult{}
	sort.Slice(batches, func(i, j int) bool { return batches[i].Seq < batches[j].Seq })
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var ratio float64
		var curEpoch string
		var lastSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT usage_ratio,usage_epoch,last_usage_seq FROM nodes WHERE id=?`, nodeID).Scan(&ratio, &curEpoch, &lastSeq); err != nil {
			return mapErr(err)
		}
		if epoch != curEpoch {
			// The agent's journal was recreated: its sequence restarts at 1.
			if _, err := tx.ExecContext(ctx, `DELETE FROM usage_batches WHERE node_id=?`, nodeID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE nodes SET usage_epoch=?, last_usage_seq=0 WHERE id=?`, epoch, nodeID); err != nil {
				return err
			}
			lastSeq = 0
		}
		touched := map[int64]bool{}
		now := s.now()
		for _, b := range batches {
			if b.Seq > res.MaxSeq {
				res.MaxSeq = b.Seq
			}
			var total int64
			for _, e := range b.Entries {
				if e.Up > 0 {
					total += e.Up
				}
				if e.Down > 0 {
					total += e.Down
				}
			}
			if b.Seq <= 0 || b.Seq <= lastSeq { // already applied (seq is acknowledged in order)
				res.Duplicates++
				continue
			}
			r, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO usage_batches(node_id,seq,received_at,bytes) VALUES(?,?,?,?)`, nodeID, b.Seq, now, total)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n == 0 {
				res.Duplicates++
				continue
			}
			res.Applied++
			at := time.Unix(b.At, 0)
			if b.At == 0 {
				at = time.Unix(now, 0)
			}
			day := s.Day(at)
			var nodeUp, nodeDown int64
			for _, e := range b.Entries {
				if e.Up < 0 || e.Down < 0 || (e.Up == 0 && e.Down == 0) {
					continue
				}
				up := int64(math.Round(float64(e.Up) * ratio))
				down := int64(math.Round(float64(e.Down) * ratio))
				nodeUp += e.Up
				nodeDown += e.Down
				r, err := tx.ExecContext(ctx, `UPDATE users SET used_bytes=used_bytes+?, lifetime_bytes=lifetime_bytes+?, last_online_at=? WHERE id=?`, up+down, up+down, b.At, e.UserID)
				if err != nil {
					return err
				}
				if n, _ := r.RowsAffected(); n == 0 {
					continue // user deleted meanwhile
				}
				res.Bytes += up + down
				touched[e.UserID] = true
				if _, err := tx.ExecContext(ctx, `INSERT INTO usage_daily(day,node_id,user_id,protocol,up,down) VALUES(?,?,?,?,?,?)
					ON CONFLICT(day,node_id,user_id,protocol) DO UPDATE SET up=up+excluded.up, down=down+excluded.down`, day, nodeID, e.UserID, e.Protocol, up, down); err != nil {
					return err
				}
			}
			if nodeUp+nodeDown > 0 {
				if _, err := tx.ExecContext(ctx, `INSERT INTO node_usage_daily(day,node_id,up,down) VALUES(?,?,?,?)
					ON CONFLICT(day,node_id) DO UPDATE SET up=up+excluded.up, down=down+excluded.down`, day, nodeID, nodeUp, nodeDown); err != nil {
					return err
				}
			}
		}
		if res.MaxSeq > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE nodes SET last_usage_seq=MAX(last_usage_seq,?) WHERE id=?`, res.MaxSeq, nodeID); err != nil {
				return err
			}
		}
		for uid, cum := range batchCum {
			if cum < 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_user_policy(node_id,user_id,epoch,charged_cum,updated_at) SELECT ?,?,?,?,0 WHERE EXISTS(SELECT 1 FROM users WHERE id=?)
				ON CONFLICT(node_id,user_id) DO UPDATE SET charged_cum=excluded.charged_cum, epoch=excluded.epoch,
				cum=CASE WHEN node_user_policy.epoch=excluded.epoch THEN node_user_policy.cum ELSE 0 END,
				byte_limit=CASE WHEN node_user_policy.epoch=excluded.epoch THEN node_user_policy.byte_limit ELSE -1 END`,
				nodeID, uid, epoch, cum, uid); err != nil {
				return err
			}
		}
		for uid := range touched {
			changed, err := s.recomputeTx(ctx, tx, uid, true)
			if err != nil {
				return err
			}
			if changed {
				res.ChangedUsers = append(res.ChangedUsers, uid)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// recomputeTx updates a user's status. activate=true means the user just
// used the data plane, which starts an on-hold subscription.
func (s *Store) recomputeTx(ctx context.Context, tx *sql.Tx, uid int64, activate bool) (bool, error) {
	u, err := s.scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, uid))
	if err != nil {
		return false, err
	}
	now := s.now()
	if activate && u.OnHold && u.ActivatedAt == nil && u.ForcedStatus == "" {
		u.ActivatedAt = &now
		exp := now + int64(u.OnHoldDays)*86400
		u.ExpireAt = &exp
		u.OnHold = false
		if _, err := tx.ExecContext(ctx, `UPDATE users SET activated_at=?,expire_at=?,on_hold=0 WHERE id=?`, now, exp, uid); err != nil {
			return false, err
		}
	}
	st := EffectiveStatus(u, now)
	if st == u.Status {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET status=? WHERE id=?`, st, uid); err != nil {
		return false, err
	}
	return Allowed(st) != Allowed(u.Status), nil
}

// ResetUsage zeroes the quota counter of a user (lifetime is kept).
func (s *Store) ResetUsage(ctx context.Context, uid int64) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET used_bytes=0 WHERE id=?`, uid); err != nil {
			return err
		}
		_, err := s.recomputeTx(ctx, tx, uid, false)
		return err
	})
}

// ---- sessions & devices ----

// ActiveSession is a live session as stored by the panel.
type ActiveSession struct {
	ID        int64  `json:"id"`
	UserID    int64  `json:"user_id"`
	NodeID    int64  `json:"node_id"`
	Protocol  string `json:"protocol"`
	DeviceKey string `json:"device_key"`
	RemoteIP  string `json:"remote_ip"`
	StartedAt int64  `json:"started_at"`
	LastSeen  int64  `json:"last_seen"`
}

// SyncSessions upserts the sessions an agent currently reports and closes
// sessions of that node that disappeared. Returns newly started sessions.
func (s *Store) SyncSessions(ctx context.Context, nodeID int64, sessions []contract.Session) ([]ActiveSession, error) {
	now := s.now()
	var started []ActiveSession
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS seen_sessions(id INTEGER PRIMARY KEY)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM seen_sessions`); err != nil {
			return err
		}
		for _, se := range sessions {
			if se.StartedAt == 0 {
				se.StartedAt = now
			}
			var id int64
			err := tx.QueryRowContext(ctx, `SELECT id FROM conn_sessions WHERE node_id=? AND protocol=? AND user_id=? AND device_key=? AND ended_at IS NULL`,
				nodeID, se.Protocol, se.UserID, se.DeviceKey).Scan(&id)
			if err == sql.ErrNoRows {
				r, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO conn_sessions(user_id,node_id,protocol,device_key,remote_ip,started_at,last_seen) SELECT ?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=?)`,
					se.UserID, nodeID, se.Protocol, se.DeviceKey, se.RemoteIP, se.StartedAt, now, se.UserID)
				if err != nil {
					return err
				}
				id, _ = r.LastInsertId()
				if n, _ := r.RowsAffected(); n == 0 {
					// the same session was closed earlier (a failed poll, or a
					// rejection whose kick did not reach the node) and is live
					// again: reopen it, otherwise it is never counted again
					// for the device limit
					err := tx.QueryRowContext(ctx, `UPDATE conn_sessions SET ended_at=NULL, rejected=0, last_seen=?, remote_ip=?
						WHERE node_id=? AND protocol=? AND user_id=? AND device_key=? AND started_at=? RETURNING id`,
						now, se.RemoteIP, nodeID, se.Protocol, se.UserID, se.DeviceKey, se.StartedAt).Scan(&id)
					if err == sql.ErrNoRows {
						continue // user gone
					} else if err != nil {
						return err
					}
				}
				started = append(started, ActiveSession{ID: id, UserID: se.UserID, NodeID: nodeID, Protocol: se.Protocol, DeviceKey: se.DeviceKey, RemoteIP: se.RemoteIP, StartedAt: se.StartedAt, LastSeen: now})
			} else if err != nil {
				return err
			} else if _, err := tx.ExecContext(ctx, `UPDATE conn_sessions SET last_seen=?, remote_ip=? WHERE id=?`, now, se.RemoteIP, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO seen_sessions(id) VALUES(?)`, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE users SET last_online_at=? WHERE id=?`, now, se.UserID); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE conn_sessions SET ended_at=? WHERE node_id=? AND ended_at IS NULL AND id NOT IN (SELECT id FROM seen_sessions)`, now, nodeID)
		return err
	})
	return started, err
}

// CloseNodeSessions ends every open session of an unreachable node.
func (s *Store) CloseNodeSessions(ctx context.Context, nodeID int64) {
	s.DB.ExecContext(ctx, `UPDATE conn_sessions SET ended_at=? WHERE node_id=? AND ended_at IS NULL`, s.now(), nodeID)
}

// ActiveSessions returns the open sessions of a user (0 = all users), oldest first.
func (s *Store) ActiveSessions(ctx context.Context, userID int64) ([]ActiveSession, error) {
	q := `SELECT id,user_id,node_id,protocol,device_key,remote_ip,started_at,last_seen FROM conn_sessions WHERE ended_at IS NULL AND rejected=0`
	args := []any{}
	if userID != 0 {
		q += ` AND user_id=?`
		args = append(args, userID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY started_at, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ActiveSession{}
	for rows.Next() {
		var a ActiveSession
		if err := rows.Scan(&a.ID, &a.UserID, &a.NodeID, &a.Protocol, &a.DeviceKey, &a.RemoteIP, &a.StartedAt, &a.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// MarkSessionRejected flags a session that was kicked for exceeding the device limit.
func (s *Store) MarkSessionRejected(ctx context.Context, id int64) {
	s.DB.ExecContext(ctx, `UPDATE conn_sessions SET rejected=1, ended_at=? WHERE id=?`, s.now(), id)
}

// Device is a device that opened the subscription link.
type Device struct {
	ID        int64  `json:"id"`
	UserID    int64  `json:"user_id"`
	HWID      string `json:"hwid"`
	Client    string `json:"client"`
	Platform  string `json:"platform"`
	UserAgent string `json:"user_agent"`
	IP        string `json:"ip"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	Fetches   int    `json:"fetches"`
	Name      string `json:"name"`       // set by the admin (v1.1.0)
	OSVersion string `json:"os_version"` // as stated by the client's User-Agent
}

// RegisterDevice records a subscription fetch. When the device limit is
// reached, new devices are rejected (returns false) while known ones pass.
// maxDeviceRows bounds a user's device records when the device limit is
// unlimited: every new X-Hwid or client added a row (security review: a
// leaked link could grow the database without bound).
const maxDeviceRows = 100

func clip(v string, n int) string {
	if len(v) > n {
		return v[:n]
	}
	return v
}

func (s *Store) RegisterDevice(ctx context.Context, userID int64, limit int, fp string, d Device) (bool, error) {
	now := s.now()
	allowed := true
	d.UserAgent, d.HWID, d.Client, d.Platform, d.IP, d.OSVersion = clip(d.UserAgent, 300), clip(d.HWID, 128), clip(d.Client, 64), clip(d.Platform, 64), clip(d.IP, 64), clip(d.OSVersion, 32)
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE sub_devices SET last_seen=?, ip=?, user_agent=?, os_version=?, fetches=fetches+1 WHERE user_id=? AND fingerprint=?`, now, d.IP, d.UserAgent, d.OSVersion, userID, fp)
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n > 0 {
			return nil
		}
		if limit > 0 {
			var cnt int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sub_devices WHERE user_id=?`, userID).Scan(&cnt); err != nil {
				return err
			}
			if cnt >= limit {
				allowed = false
				return nil
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO sub_devices(user_id,fingerprint,hwid,client,platform,user_agent,ip,first_seen,last_seen,os_version) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			userID, fp, d.HWID, d.Client, d.Platform, d.UserAgent, d.IP, now, now, d.OSVersion)
		if err != nil {
			return err
		}
		// unlimited devices: keep the most recently seen records only
		_, err = tx.ExecContext(ctx, `DELETE FROM sub_devices WHERE user_id=? AND id NOT IN (SELECT id FROM sub_devices WHERE user_id=? ORDER BY last_seen DESC, id DESC LIMIT ?)`, userID, userID, maxDeviceRows)
		return err
	})
	return allowed, err
}

// ListDevices lists subscription devices of a user.
func (s *Store) ListDevices(ctx context.Context, userID int64) ([]Device, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,user_id,hwid,client,platform,user_agent,ip,first_seen,last_seen,fetches,name,os_version FROM sub_devices WHERE user_id=? ORDER BY first_seen`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.UserID, &d.HWID, &d.Client, &d.Platform, &d.UserAgent, &d.IP, &d.FirstSeen, &d.LastSeen, &d.Fetches, &d.Name, &d.OSVersion); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteDevices removes one (id>0) or all (id==0) devices of a user.
func (s *Store) DeleteDevices(ctx context.Context, userID, id int64) error {
	if id == 0 {
		_, err := s.DB.ExecContext(ctx, `DELETE FROM sub_devices WHERE user_id=?`, userID)
		return err
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM sub_devices WHERE user_id=? AND id=?`, userID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RenameDevice sets the admin's name of a device ("" clears it).
func (s *Store) RenameDevice(ctx context.Context, userID, id int64, name string) error {
	name = strings.TrimSpace(name)
	if len(name) > 64 || strings.ContainsAny(name, "<>\x00") {
		return errf("نام دستگاه حداکثر ۶۴ نویسه و بدون < > است")
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE sub_devices SET name=? WHERE user_id=? AND id=?`, name, userID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetDevice returns one device of a user.
func (s *Store) GetDevice(ctx context.Context, userID, id int64) (*Device, error) {
	ds, err := s.ListDevices(ctx, userID)
	if err != nil {
		return nil, err
	}
	for i := range ds {
		if ds[i].ID == id {
			return &ds[i], nil
		}
	}
	return nil, ErrNotFound
}

// SetDeviceExpiry: subscription devices not seen for this many days are
// removed (they free a place in the device limit); 0 = never (default).
const SetDeviceExpiryDays = "device_expiry_days"

// PruneDevices removes devices not seen for days (0 = nothing). Returns
// the number removed.
func (s *Store) PruneDevices(ctx context.Context, days int) int64 {
	if days <= 0 {
		return 0
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM sub_devices WHERE last_seen < ?`, s.now()-int64(days)*86400)
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	return n
}

// LogSubAccess writes a subscription access record.
func (s *Store) LogSubAccess(ctx context.Context, userID int64, ip, ua, client, platform, result string) {
	if len(ua) > 300 {
		ua = ua[:300]
	}
	s.DB.ExecContext(ctx, `INSERT INTO sub_access_log(user_id,at,ip,user_agent,client,platform,result) VALUES(?,?,?,?,?,?,?)`, userID, s.now(), ip, ua, client, platform, result)
	s.DB.ExecContext(ctx, `DELETE FROM sub_access_log WHERE user_id=? AND id NOT IN (SELECT id FROM sub_access_log WHERE user_id=? ORDER BY id DESC LIMIT 200)`, userID, userID)
}

// SubAccess is a subscription access log row.
type SubAccess struct {
	At        int64  `json:"at"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Client    string `json:"client"`
	Platform  string `json:"platform"`
	Result    string `json:"result"`
}

// ConnectionReport lists recent subscription fetches and data-plane sessions.
type ConnectionReport struct {
	Access   []SubAccess     `json:"access"`
	Sessions []ActiveSession `json:"sessions"`
}

// UserConnectionReport returns the last 50 fetches and sessions of a user.
func (s *Store) UserConnectionReport(ctx context.Context, userID int64) (*ConnectionReport, error) {
	rep := &ConnectionReport{Access: []SubAccess{}, Sessions: []ActiveSession{}}
	rows, err := s.DB.QueryContext(ctx, `SELECT at,ip,user_agent,client,platform,result FROM sub_access_log WHERE user_id=? ORDER BY id DESC LIMIT 50`, userID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a SubAccess
		rows.Scan(&a.At, &a.IP, &a.UserAgent, &a.Client, &a.Platform, &a.Result)
		rep.Access = append(rep.Access, a)
	}
	rows.Close()
	rows, err = s.DB.QueryContext(ctx, `SELECT id,user_id,node_id,protocol,device_key,remote_ip,started_at,COALESCE(ended_at,last_seen) FROM conn_sessions WHERE user_id=? ORDER BY id DESC LIMIT 50`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a ActiveSession
		rows.Scan(&a.ID, &a.UserID, &a.NodeID, &a.Protocol, &a.DeviceKey, &a.RemoteIP, &a.StartedAt, &a.LastSeen)
		rep.Sessions = append(rep.Sessions, a)
	}
	return rep, rows.Err()
}

// ---- dashboard aggregates ----

// DayUsage is traffic of one day.
type DayUsage struct {
	Day  string `json:"day"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

// TrafficSeries returns per-day node traffic for the last n days (nodeID 0 = all).
func (s *Store) TrafficSeries(ctx context.Context, nodeID int64, days int) ([]DayUsage, error) {
	if days < 1 || days > 366 {
		days = 7
	}
	now := s.Now()
	out := make([]DayUsage, days)
	idx := map[string]int{}
	for i := 0; i < days; i++ {
		d := s.Day(now.AddDate(0, 0, -(days - 1 - i)))
		out[i] = DayUsage{Day: d}
		idx[d] = i
	}
	q := `SELECT day,SUM(up),SUM(down) FROM node_usage_daily WHERE day>=?`
	args := []any{out[0].Day}
	if nodeID != 0 {
		q += ` AND node_id=?`
		args = append(args, nodeID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` GROUP BY day`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		var up, down int64
		if err := rows.Scan(&d, &up, &down); err != nil {
			return nil, err
		}
		if i, ok := idx[d]; ok {
			out[i].Up, out[i].Down = up, down
		}
	}
	return out, rows.Err()
}

// NodeTrafficTotal sums a node's traffic over the last n days (including today).
func (s *Store) NodeTrafficTotal(ctx context.Context, nodeID int64, days int) int64 {
	var v sql.NullInt64
	from := s.Day(s.Now().AddDate(0, 0, -(days - 1)))
	q := `SELECT SUM(up+down) FROM node_usage_daily WHERE day>=?`
	args := []any{from}
	if nodeID != 0 {
		q += ` AND node_id=?`
		args = append(args, nodeID)
	}
	s.DB.QueryRowContext(ctx, q, args...).Scan(&v)
	return v.Int64
}

// ConnectionsByProtocol counts sessions started in the last 24 hours per protocol.
func (s *Store) ConnectionsByProtocol(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	for _, p := range HostProtocols {
		out[p] = 0
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT protocol,COUNT(*) FROM conn_sessions WHERE started_at>=? GROUP BY protocol`, s.now()-86400)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		var n int
		if err := rows.Scan(&p, &n); err != nil {
			return nil, err
		}
		out[p] = n
	}
	return out, rows.Err()
}

// PruneHistory removes old sessions, access logs and batch ledger rows.
func (s *Store) PruneHistory(ctx context.Context) {
	now := s.now()
	s.DB.ExecContext(ctx, `DELETE FROM conn_sessions WHERE ended_at IS NOT NULL AND ended_at<?`, now-30*86400)
	s.DB.ExecContext(ctx, `DELETE FROM usage_batches WHERE received_at<?`, now-30*86400)
	s.DB.ExecContext(ctx, `DELETE FROM usage_daily WHERE day<?`, s.Day(s.Now().AddDate(0, 0, -400)))
}

// ReconcileResult reports a restore-gap reconciliation.
type ReconcileResult struct {
	Users        int
	Bytes        int64
	ChangedUsers []int64
}

// ReconcileUsageGap charges the usage a panel restored from an older backup
// never saw: the batches the panel the backup came from acknowledged after
// the backup (the agent reports the highest acknowledged sequence, ackedSeq,
// and every user's cumulative counter taken with the batches, gapCum). Per
// user the missing bytes are gapCum − the counter this database saved at
// its last collection − the bytes of the batches about to be ingested; only
// positive amounts are charged (a counter saved slightly ahead never
// produces a charge: undercharging by at most one collection is preferred
// to charging bytes twice). Afterwards last_usage_seq = ackedSeq, so the
// gap is closed exactly once. Without a gap nothing happens.
func (s *Store) ReconcileUsageGap(ctx context.Context, nodeID int64, epoch string, ackedSeq int64, gapCum map[int64]int64, batches []contract.UsageBatch) (*ReconcileResult, error) {
	res := &ReconcileResult{}
	if len(gapCum) == 0 || ackedSeq <= 0 {
		return res, nil
	}
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var ratio float64
		var curEpoch string
		var lastSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT usage_ratio,usage_epoch,last_usage_seq FROM nodes WHERE id=?`, nodeID).Scan(&ratio, &curEpoch, &lastSeq); err != nil {
			return mapErr(err)
		}
		if epoch != curEpoch || ackedSeq <= lastSeq {
			return nil
		}
		// the reference is the counter through the batches this database
		// charged (charged_cum, written with them); the counters the node
		// reports are not (they come only for users active in the last 30 s,
		// and a real test double-charged 300 MiB collected after an outage).
		// Users without a reference are not charged: undercharging is
		// preferred to charging twice.
		saved := map[int64]int64{}
		rows, err := tx.QueryContext(ctx, `SELECT user_id,charged_cum FROM node_user_policy WHERE node_id=? AND epoch=? AND charged_cum>=0`, nodeID, epoch)
		if err != nil {
			return err
		}
		for rows.Next() {
			var uid, cum int64
			if err := rows.Scan(&uid, &cum); err != nil {
				rows.Close()
				return err
			}
			saved[uid] = cum
		}
		rows.Close()
		incoming := map[int64]int64{}
		for _, b := range batches {
			if b.Seq <= lastSeq {
				continue
			}
			for _, e := range b.Entries {
				if e.Up > 0 {
					incoming[e.UserID] += e.Up
				}
				if e.Down > 0 {
					incoming[e.UserID] += e.Down
				}
			}
		}
		now := s.now()
		day := s.Day(time.Unix(now, 0))
		var nodeBytes int64
		uids := make([]int64, 0, len(gapCum))
		for uid := range gapCum {
			uids = append(uids, uid)
		}
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
		for _, uid := range uids {
			ref, known := saved[uid]
			if !known {
				continue
			}
			missing := gapCum[uid] - ref - incoming[uid]
			if missing <= 0 {
				continue
			}
			charge := int64(math.Round(float64(missing) * ratio))
			r, err := tx.ExecContext(ctx, `UPDATE users SET used_bytes=used_bytes+?, lifetime_bytes=lifetime_bytes+? WHERE id=?`, charge, charge, uid)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n == 0 {
				continue // user deleted since
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO usage_daily(day,node_id,user_id,protocol,up,down) VALUES(?,?,?,?,0,?)
				ON CONFLICT(day,node_id,user_id,protocol) DO UPDATE SET down=down+excluded.down`, day, nodeID, uid, "restore-gap", charge); err != nil {
				return err
			}
			nodeBytes += missing
			res.Users++
			res.Bytes += charge
			changed, err := s.recomputeTx(ctx, tx, uid, false)
			if err != nil {
				return err
			}
			if changed {
				res.ChangedUsers = append(res.ChangedUsers, uid)
			}
		}
		if nodeBytes > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_usage_daily(day,node_id,up,down) VALUES(?,?,0,?)
				ON CONFLICT(day,node_id) DO UPDATE SET down=down+excluded.down`, day, nodeID, nodeBytes); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE nodes SET last_usage_seq=? WHERE id=?`, ackedSeq, nodeID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}
