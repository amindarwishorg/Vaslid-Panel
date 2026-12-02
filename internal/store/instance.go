package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
)

// Panel instance (fencing, see agent/fence.go): "<generation>.<id>" sent to
// every agent. A restore raises the generation, so the panel the backup came
// from (or any older copy) is refused by every node the restored panel has
// reached.
const SetPanelInstance = "panel_instance"

// SetRestoreReview: non-empty after a restore until every node was compared
// with this panel's state (nodes.restoreReview).
const SetRestoreReview = "restore_review"

// PanelInstance returns the instance, creating generation 1 on first use.
func (s *Store) PanelInstance(ctx context.Context) (string, error) {
	if v := s.Setting(ctx, SetPanelInstance); v != "" {
		return v, nil
	}
	v := "1." + auth.RandomAlnum(20)
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, SetPanelInstance, v); err != nil {
		return "", err
	}
	return s.Setting(ctx, SetPanelInstance), nil
}

// RaisePanelInstance moves this panel to a new, higher generation (after a
// restore, or when the admin takes over nodes held by another instance).
func (s *Store) RaisePanelInstance(ctx context.Context) (string, error) {
	return s.RaisePanelInstanceAbove(ctx, 0)
}

// RaisePanelInstanceAbove raises the generation to more than both the
// current one and min (the newest generation a node reported).
func (s *Store) RaisePanelInstanceAbove(ctx context.Context, min int64) (string, error) {
	var v string
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		v, err = raisePanelInstanceTx(ctx, tx, min)
		return err
	})
	return v, err
}

// RaisePanelInstanceTx raises the generation inside tx (also used on a
// staged backup database before it is installed).
func RaisePanelInstanceTx(ctx context.Context, tx *sql.Tx) (string, error) {
	return raisePanelInstanceTx(ctx, tx, 0)
}

func raisePanelInstanceTx(ctx context.Context, tx *sql.Tx, min int64) (string, error) {
	var cur string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, SetPanelInstance).Scan(&cur); err != nil && err != sql.ErrNoRows {
		return "", err
	}
	gen := int64(1)
	if g, _, ok := strings.Cut(cur, "."); ok {
		if n, err := strconv.ParseInt(g, 10, 64); err == nil && n >= 1 {
			gen = n
		}
	}
	if min > gen {
		gen = min
	}
	v := fmt.Sprintf("%d.%s", gen+1, auth.RandomAlnum(20))
	_, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, SetPanelInstance, v)
	return v, err
}
