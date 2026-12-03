package store

import (
	"context"
	"database/sql"
)

// CoreIDByAutoKey finds the core an automatic run created for a key
// (0 = none).
func (s *Store) CoreIDByAutoKey(ctx context.Context, key string) int64 {
	var id int64
	s.DB.QueryRowContext(ctx, `SELECT id FROM cores WHERE auto_key=?`, key).Scan(&id)
	return id
}

// SetCoreAutoKey tags a core created by an automatic run. ErrConflict: a
// concurrent run created the same core first.
func (s *Store) SetCoreAutoKey(ctx context.Context, coreID int64, key string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE cores SET auto_key=? WHERE id=?`, key, coreID)
	return mapErr(err)
}

// HostAccessChange is a bulk change of host access.
type HostAccessChange struct {
	Mode    string `json:"mode"`     // add_group | set_group | remove_group | ungroup | public
	GroupID int64  `json:"group_id"` // for the group modes
}

// BulkHostAccess changes the access of several hosts, each in its own
// transaction (one host's error never undoes the others). Hosts of a
// dedicated or shared pool IP keep that IP's rule whatever the groups say
// (protocols.FilterHosts), so a group change can never bypass IP ownership.
func (s *Store) BulkHostAccess(ctx context.Context, ids []int64, ch HostAccessChange) map[int64]error {
	out := map[int64]error{}
	if ch.Mode != "ungroup" && ch.Mode != "public" {
		var n int
		s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups WHERE id=?`, ch.GroupID).Scan(&n)
		if n == 0 {
			for _, id := range ids {
				out[id] = errf("گروه وجود ندارد")
			}
			return out
		}
	}
	for _, id := range ids {
		out[id] = s.Tx(ctx, func(tx *sql.Tx) error {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE id=?`, id).Scan(&n); err != nil || n == 0 {
				return ErrNotFound
			}
			var err error
			switch ch.Mode {
			case "add_group":
				_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO group_hosts(group_id,host_id) VALUES(?,?)`, ch.GroupID, id)
				if err == nil {
					_, err = tx.ExecContext(ctx, `UPDATE hosts SET public=0 WHERE id=?`, id)
				}
			case "set_group":
				if _, err = tx.ExecContext(ctx, `DELETE FROM group_hosts WHERE host_id=?`, id); err == nil {
					if _, err = tx.ExecContext(ctx, `INSERT INTO group_hosts(group_id,host_id) VALUES(?,?)`, ch.GroupID, id); err == nil {
						_, err = tx.ExecContext(ctx, `UPDATE hosts SET public=0 WHERE id=?`, id)
					}
				}
			case "remove_group":
				_, err = tx.ExecContext(ctx, `DELETE FROM group_hosts WHERE host_id=? AND group_id=?`, id, ch.GroupID)
			case "ungroup":
				if _, err = tx.ExecContext(ctx, `DELETE FROM group_hosts WHERE host_id=?`, id); err == nil {
					_, err = tx.ExecContext(ctx, `UPDATE hosts SET public=0 WHERE id=?`, id)
				}
			case "public":
				if _, err = tx.ExecContext(ctx, `DELETE FROM group_hosts WHERE host_id=?`, id); err == nil {
					_, err = tx.ExecContext(ctx, `UPDATE hosts SET public=1 WHERE id=?`, id)
				}
			default:
				return errf("عملیات نامعتبر است")
			}
			return err
		})
	}
	return out
}

// UsernamesByIDs maps user ids to usernames (missing ids are left out).
func (s *Store) UsernamesByIDs(ctx context.Context, ids []int64) map[int64]string {
	out := map[int64]string{}
	if len(ids) == 0 {
		return out
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,username FROM users WHERE id IN (`+placeholders(len(ids))+`)`, int64Args(ids)...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n string
		if rows.Scan(&id, &n) == nil {
			out[id] = n
		}
	}
	return out
}
