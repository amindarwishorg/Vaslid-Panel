package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Core is a configured protocol service that can be activated on nodes.
type Core struct {
	ID        int64             `json:"id"`
	Name      string            `json:"name"`
	Protocol  string            `json:"protocol"`
	Note      string            `json:"note"`
	Config    json.RawMessage   `json:"config"`
	Secrets   map[string]string `json:"-"`
	CreatedAt int64             `json:"created_at"`
	UpdatedAt int64             `json:"updated_at"`
	Nodes     []CoreNode        `json:"nodes"`
	Inbounds  []*Inbound        `json:"inbounds,omitempty"`
	Outbounds []*Outbound       `json:"outbounds,omitempty"`
}

// CoreNode is the activation of a core on a node.
type CoreNode struct {
	NodeID int64  `json:"node_id"`
	Status string `json:"status"`
	Error  string `json:"error"`
	// IPID: the pool IP the core is bound to on this node (nil = the node's
	// shared addresses). A bound core listens on that IP's local address and
	// only the IP's owner is authorized on it.
	IPID *int64 `json:"ip_id"`
}

// Inbound is an xray inbound belonging to an xray core.
type Inbound struct {
	ID        int64             `json:"id"`
	CoreID    int64             `json:"core_id"`
	Tag       string            `json:"tag"`
	Protocol  string            `json:"protocol"`
	Transport string            `json:"transport"`
	Security  string            `json:"security"`
	Port      int               `json:"port"`
	Config    InboundConfig     `json:"config"`
	Secrets   map[string]string `json:"-"`
	CreatedAt int64             `json:"created_at"`
}

// InboundConfig holds non secret inbound parameters.
type InboundConfig struct {
	SNI         string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Path        string   `json:"path,omitempty"`
	HostHeader  string   `json:"host_header,omitempty"`
	ServiceName string   `json:"service_name,omitempty"`
	SSMethod    string   `json:"ss_method,omitempty"`
	TLSMode     string   `json:"tls_mode,omitempty"` // acme|panel|self
	CertPin     string   `json:"cert_pin,omitempty"` // hex sha256 of a self-signed leaf (pcs)
	RealityDest string   `json:"reality_dest,omitempty"`
	RealityPub  string   `json:"reality_public_key,omitempty"`
	ShortIDs    []string `json:"short_ids,omitempty"`
}

// Outbound is an xray outbound (link import, wireguard or WARP).
type Outbound struct {
	ID        int64           `json:"id"`
	CoreID    int64           `json:"core_id"`
	Tag       string          `json:"tag"`
	Kind      string          `json:"kind"`
	Note      string          `json:"note"`
	Source    string          `json:"-"`
	Config    json.RawMessage `json:"-"`
	Summary   map[string]any  `json:"summary"`
	CreatedAt int64           `json:"created_at"`
}

func (s *Store) openMap(v string) map[string]string {
	m := map[string]string{}
	if p := s.open(v); p != "" {
		json.Unmarshal([]byte(p), &m)
	}
	return m
}

func (s *Store) sealMap(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	b, _ := json.Marshal(m)
	return s.seal(string(b))
}

func validProtocol(p string) bool {
	for _, x := range contract.AllProtocols {
		if x == p {
			return true
		}
	}
	return false
}

// ListCores returns cores (optionally of one protocol) with node activations
// and, for xray, inbounds/outbounds.
func (s *Store) ListCores(ctx context.Context, protocol string) ([]*Core, error) {
	q := `SELECT id,name,protocol,note,config,secrets,created_at,updated_at FROM cores`
	args := []any{}
	if protocol != "" {
		q += ` WHERE protocol=?`
		args = append(args, protocol)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Core{}
	idx := map[int64]*Core{}
	for rows.Next() {
		c := &Core{Nodes: []CoreNode{}}
		var cfg, sec string
		if err := rows.Scan(&c.ID, &c.Name, &c.Protocol, &c.Note, &cfg, &sec, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Config = json.RawMessage(cfg)
		c.Secrets = s.openMap(sec)
		out = append(out, c)
		idx[c.ID] = c
	}
	rows.Close()
	nr, err := s.DB.QueryContext(ctx, `SELECT core_id,node_id,status,error,ip_id FROM core_nodes ORDER BY node_id`)
	if err != nil {
		return nil, err
	}
	for nr.Next() {
		var cid int64
		var cn CoreNode
		var ipid sql.NullInt64
		if err := nr.Scan(&cid, &cn.NodeID, &cn.Status, &cn.Error, &ipid); err != nil {
			nr.Close()
			return nil, err
		}
		cn.IPID = ptrInt(ipid)
		if c := idx[cid]; c != nil {
			c.Nodes = append(c.Nodes, cn)
		}
	}
	nr.Close()
	ibs, err := s.ListInbounds(ctx, 0)
	if err != nil {
		return nil, err
	}
	for _, ib := range ibs {
		if c := idx[ib.CoreID]; c != nil {
			c.Inbounds = append(c.Inbounds, ib)
		}
	}
	obs, err := s.ListOutbounds(ctx, 0)
	if err != nil {
		return nil, err
	}
	for _, ob := range obs {
		if c := idx[ob.CoreID]; c != nil {
			c.Outbounds = append(c.Outbounds, ob)
		}
	}
	for _, c := range out {
		if c.Protocol == contract.ProtoXray {
			if c.Inbounds == nil {
				c.Inbounds = []*Inbound{}
			}
			if c.Outbounds == nil {
				c.Outbounds = []*Outbound{}
			}
		}
	}
	return out, nil
}

// GetCore returns one core.
func (s *Store) GetCore(ctx context.Context, id int64) (*Core, error) {
	cs, err := s.ListCores(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if c.ID == id {
			return c, nil
		}
	}
	return nil, ErrNotFound
}

// SaveCore inserts or updates a core row. Validation of protocol specific
// config is done by the protocols package before calling this.
func (s *Store) SaveCore(ctx context.Context, c *Core) (*Core, error) {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len(c.Name) > 64 {
		return nil, errf("نام هسته الزامی است")
	}
	if !validProtocol(c.Protocol) {
		return nil, errf("پروتکل هسته نامعتبر است")
	}
	if len(c.Config) == 0 {
		c.Config = json.RawMessage("{}")
	}
	now := s.now()
	if c.ID == 0 {
		res, err := s.DB.ExecContext(ctx, `INSERT INTO cores(name,protocol,note,config,secrets,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`,
			c.Name, c.Protocol, c.Note, string(c.Config), s.sealMap(c.Secrets), now, now)
		if mapErr(err) == ErrConflict {
			return nil, errf("هسته‌ای با این نام وجود دارد")
		}
		if err != nil {
			return nil, err
		}
		c.ID, _ = res.LastInsertId()
	} else {
		res, err := s.DB.ExecContext(ctx, `UPDATE cores SET name=?,note=?,config=?,secrets=?,updated_at=? WHERE id=?`,
			c.Name, c.Note, string(c.Config), s.sealMap(c.Secrets), now, c.ID)
		if mapErr(err) == ErrConflict {
			return nil, errf("هسته‌ای با این نام وجود دارد")
		}
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, ErrNotFound
		}
	}
	return s.GetCore(ctx, c.ID)
}

// SetCoresPSK sets the "psk" secret of the given cores in one transaction
// (XAuth and L2TP on one IP share it: IKEv1 picks the key by address).
func (s *Store) SetCoresPSK(ctx context.Context, ids []int64, psk string) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			var sec sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT secrets FROM cores WHERE id=?`, id).Scan(&sec); err != nil {
				return mapErr(err)
			}
			m := s.openMap(sec.String)
			m["psk"] = psk
			if _, err := tx.ExecContext(ctx, `UPDATE cores SET secrets=?, updated_at=? WHERE id=?`, s.sealMap(m), s.now(), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteCore deletes a core (cascades inbounds, hosts, activations).
func (s *Store) DeleteCore(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM cores WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetCoreNodes replaces the node activations of a core.
func (s *Store) SetCoreNodes(ctx context.Context, coreID int64, nodeIDs []int64) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		keep := map[int64]bool{}
		for _, n := range nodeIDs {
			keep[n] = true
		}
		cur, err := tx.QueryContext(ctx, `SELECT node_id FROM core_nodes WHERE core_id=?`, coreID)
		if err != nil {
			return err
		}
		existing := map[int64]bool{}
		for cur.Next() {
			var n int64
			cur.Scan(&n)
			existing[n] = true
		}
		cur.Close()
		for n := range existing {
			if !keep[n] {
				if _, err := tx.ExecContext(ctx, `DELETE FROM core_nodes WHERE core_id=? AND node_id=?`, coreID, n); err != nil {
					return err
				}
			}
		}
		for n := range keep {
			if !existing[n] {
				if _, err := tx.ExecContext(ctx, `INSERT INTO core_nodes(core_id,node_id) SELECT ?,id FROM nodes WHERE id=?`, coreID, n); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// SetCoreNodeStatus records the apply result of a core on a node.
func (s *Store) SetCoreNodeStatus(ctx context.Context, coreID, nodeID int64, status, msg string) {
	s.DB.ExecContext(ctx, `UPDATE core_nodes SET status=?,error=? WHERE core_id=? AND node_id=?`, status, msg, coreID, nodeID)
}

// ---- inbounds ----

// ListInbounds lists inbounds of a core (0 = all).
func (s *Store) ListInbounds(ctx context.Context, coreID int64) ([]*Inbound, error) {
	q := `SELECT id,core_id,tag,protocol,transport,security,port,config,secrets,created_at FROM inbounds`
	args := []any{}
	if coreID != 0 {
		q += ` WHERE core_id=?`
		args = append(args, coreID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Inbound{}
	for rows.Next() {
		ib := &Inbound{}
		var cfg, sec string
		if err := rows.Scan(&ib.ID, &ib.CoreID, &ib.Tag, &ib.Protocol, &ib.Transport, &ib.Security, &ib.Port, &cfg, &sec, &ib.CreatedAt); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(cfg), &ib.Config)
		ib.Secrets = s.openMap(sec)
		out = append(out, ib)
	}
	return out, rows.Err()
}

// GetInbound returns one inbound.
func (s *Store) GetInbound(ctx context.Context, id int64) (*Inbound, error) {
	all, err := s.ListInbounds(ctx, 0)
	if err != nil {
		return nil, err
	}
	for _, ib := range all {
		if ib.ID == id {
			return ib, nil
		}
	}
	return nil, ErrNotFound
}

// SaveInbound inserts or updates an inbound (validated by protocols package).
func (s *Store) SaveInbound(ctx context.Context, ib *Inbound) (*Inbound, error) {
	cfg, _ := json.Marshal(ib.Config)
	if ib.ID == 0 {
		res, err := s.DB.ExecContext(ctx, `INSERT INTO inbounds(core_id,tag,protocol,transport,security,port,config,secrets,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			ib.CoreID, ib.Tag, ib.Protocol, ib.Transport, ib.Security, ib.Port, string(cfg), s.sealMap(ib.Secrets), s.now())
		if mapErr(err) == ErrConflict {
			return nil, errf("نام داخلی (tag) تکراری است")
		}
		if err != nil {
			return nil, err
		}
		ib.ID, _ = res.LastInsertId()
	} else {
		res, err := s.DB.ExecContext(ctx, `UPDATE inbounds SET tag=?,protocol=?,transport=?,security=?,port=?,config=?,secrets=? WHERE id=? AND core_id=?`,
			ib.Tag, ib.Protocol, ib.Transport, ib.Security, ib.Port, string(cfg), s.sealMap(ib.Secrets), ib.ID, ib.CoreID)
		if mapErr(err) == ErrConflict {
			return nil, errf("نام داخلی (tag) تکراری است")
		}
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, ErrNotFound
		}
	}
	return s.GetInbound(ctx, ib.ID)
}

// DeleteInbound removes an inbound of a core.
func (s *Store) DeleteInbound(ctx context.Context, coreID, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM inbounds WHERE id=? AND core_id=?`, id, coreID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- outbounds ----

// ListOutbounds lists outbounds of a core (0 = all).
func (s *Store) ListOutbounds(ctx context.Context, coreID int64) ([]*Outbound, error) {
	q := `SELECT id,core_id,tag,kind,source,config,note,created_at FROM xray_outbounds`
	args := []any{}
	if coreID != 0 {
		q += ` WHERE core_id=?`
		args = append(args, coreID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Outbound{}
	for rows.Next() {
		o := &Outbound{}
		var src, cfg string
		if err := rows.Scan(&o.ID, &o.CoreID, &o.Tag, &o.Kind, &src, &cfg, &o.Note, &o.CreatedAt); err != nil {
			return nil, err
		}
		o.Source = s.open(src)
		o.Config = json.RawMessage(s.open(cfg))
		out = append(out, o)
	}
	return out, rows.Err()
}

// SaveOutbound inserts an outbound.
func (s *Store) SaveOutbound(ctx context.Context, o *Outbound) (*Outbound, error) {
	res, err := s.DB.ExecContext(ctx, `INSERT INTO xray_outbounds(core_id,tag,kind,source,config,note,created_at) VALUES(?,?,?,?,?,?,?)`,
		o.CoreID, o.Tag, o.Kind, s.seal(o.Source), s.seal(string(o.Config)), o.Note, s.now())
	if mapErr(err) == ErrConflict {
		return nil, errf("تگ خروجی تکراری است")
	}
	if err != nil {
		return nil, err
	}
	o.ID, _ = res.LastInsertId()
	return o, nil
}

// DeleteOutbound removes an outbound.
func (s *Store) DeleteOutbound(ctx context.Context, coreID, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM xray_outbounds WHERE id=? AND core_id=?`, id, coreID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
