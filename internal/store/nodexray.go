package store

import (
	"context"
	"database/sql"
	"errors"
)

// NodeXray is the Xray version-manager setting of a node (v1.6.0).
type NodeXray struct {
	NodeID         int64  `json:"node_id"`
	AutoUpdate     bool   `json:"auto_update"`
	UpdatedAt      int64  `json:"updated_at"`
	LastAutoAt     int64  `json:"last_auto_at"`
	LastAutoResult string `json:"last_auto_result"`
}

// GetNodeXray returns the setting (auto update off when never set).
func (s *Store) GetNodeXray(ctx context.Context, nodeID int64) (*NodeXray, error) {
	x := &NodeXray{NodeID: nodeID}
	var auto int
	err := s.DB.QueryRowContext(ctx, `SELECT auto_update,updated_at,last_auto_at,last_auto_result FROM node_xray WHERE node_id=?`, nodeID).Scan(&auto, &x.UpdatedAt, &x.LastAutoAt, &x.LastAutoResult)
	if errors.Is(err, sql.ErrNoRows) {
		return x, nil
	}
	x.AutoUpdate = auto == 1
	return x, err
}

// SetNodeXrayAuto turns automatic Xray updates of a node on or off.
func (s *Store) SetNodeXrayAuto(ctx context.Context, nodeID int64, on bool) error {
	v := 0
	if on {
		v = 1
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO node_xray(node_id,auto_update,updated_at) VALUES(?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET auto_update=excluded.auto_update,updated_at=excluded.updated_at`, nodeID, v, s.Now().Unix())
	return err
}

// SetNodeXrayAutoResult records the last automatic run on a node.
func (s *Store) SetNodeXrayAutoResult(ctx context.Context, nodeID int64, result string) error {
	if len(result) > 2000 {
		result = result[:2000]
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO node_xray(node_id,last_auto_at,last_auto_result) VALUES(?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET last_auto_at=excluded.last_auto_at,last_auto_result=excluded.last_auto_result`, nodeID, s.Now().Unix(), result)
	return err
}

// AutoXrayNodes lists the nodes with automatic Xray updates on, by id.
func (s *Store) AutoXrayNodes(ctx context.Context) ([]int64, error) {
	return s.ids(ctx, `SELECT node_id FROM node_xray WHERE auto_update=1 ORDER BY node_id`)
}
