package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// IP pool: the public IPv4 addresses of a node and the local address each
// one maps to on the node (on AWS a secondary private IP of the ENI with an
// Elastic IP associated; on a plain server the public address itself). An
// IP can be owned by one user: that user's traffic on the node leaves from
// it and nobody else's does. See docs/ip-pool.md.

// IP statuses.
const (
	IPAvailable    = "available"
	IPReserved     = "reserved"
	IPAssigned     = "assigned"
	IPProvisioning = "provisioning"
	IPReleasing    = "releasing"
	IPError        = "error"
	IPDisabled     = "disabled"
)

// NodeIP is one address of a node's IP pool.
type NodeIP struct {
	ID               int64  `json:"id"`
	NodeID           int64  `json:"node_id"`
	PublicIP         string `json:"public_ip"`
	LocalIP          string `json:"local_ip"`
	Provider         string `json:"provider"`
	Kind             string `json:"kind"`
	Region           string `json:"region"`
	Domain           string `json:"domain"`
	Status           string `json:"status"`
	OwnerUserID      *int64 `json:"owner_user_id"`
	OwnerName        string `json:"owner_name"`
	ReleaseUserID    *int64 `json:"release_user_id"`
	ReleaseRev       int64  `json:"release_rev"`
	Note             string `json:"note"`
	AWSAllocationID  string `json:"aws_allocation_id"`
	AWSAssociationID string `json:"aws_association_id"`
	AWSInstanceID    string `json:"aws_instance_id"`
	AWSENIID         string `json:"aws_eni_id"`
	OSState          string `json:"os_state"`
	ObservedEgress   string `json:"observed_egress"`
	CheckedAt        *int64 `json:"checked_at"`
	LastError        string `json:"last_error"`
	CreatedAt        int64  `json:"created_at"`
	UpdatedAt        int64  `json:"updated_at"`
	// v1.1.0: access mode (dedicated|selected|public), the users of a
	// selected IP, where the row came from and what the last sync saw
	Access       string  `json:"access"`
	Source       string  `json:"source"`
	Iface        string  `json:"iface"`
	LastSeenAt   *int64  `json:"last_seen_at"`
	MissingSince *int64  `json:"missing_since"`
	UserIDs      []int64 `json:"user_ids"`
	// bindings (read only)
	CoreIDs []int64 `json:"core_ids"`
	HostIDs []int64 `json:"host_ids"`
	// v1.3.0: approximate location (app mock location), nil = unknown
	Geo *IPGeo `json:"geo"`
}

// IP access modes (v1.1.0), independent of the operational status.
const (
	IPAccessDedicated = "dedicated" // one user: owner_user_id
	IPAccessSelected  = "selected"  // a set of users: node_ip_users
	IPAccessPublic    = "public"    // every eligible user
)

// MaxIPUsers bounds the users of one selected IP (node state size; above
// that, a public IP with host groups is the tool).
const MaxIPUsers = 1000

// IsMain: the node's own main address (kind primary). Since v1.2.0 it is an
// IP like the others (dedicated / selected / public / free / disabled) on a
// node whose agent has independent IP cores; the management plane on it
// (agent API, SSH, ACME) is never affected by its mode. On older nodes it
// stays public (enforced by the API).
func (ip *NodeIP) IsMain() bool { return ip != nil && ip.Kind == "primary" }

// InService: the IP carries traffic for its users (assigned, not disabled,
// releasing or in error).
func (ip *NodeIP) InService() bool { return ip != nil && ip.Status == IPAssigned }

// Allows reports whether a user may use the IP by its access mode (status
// not considered).
func (ip *NodeIP) Allows(uid int64) bool {
	switch ip.Access {
	case IPAccessPublic:
		return true
	case IPAccessSelected:
		for _, u := range ip.UserIDs {
			if u == uid {
				return true
			}
		}
		return false
	default:
		return ip.OwnerUserID != nil && *ip.OwnerUserID == uid
	}
}

// NodeIPInput is the editable part of an IP.
type NodeIPInput struct {
	PublicIP         string `json:"public_ip"`
	LocalIP          string `json:"local_ip"`
	Provider         string `json:"provider"`
	Kind             string `json:"kind"`
	Region           string `json:"region"`
	Domain           string `json:"domain"`
	Note             string `json:"note"`
	AWSAllocationID  string `json:"aws_allocation_id"`
	AWSAssociationID string `json:"aws_association_id"`
	AWSInstanceID    string `json:"aws_instance_id"`
	AWSENIID         string `json:"aws_eni_id"`
	// set by the IP sync only
	Source string `json:"-"`
	Iface  string `json:"-"`
}

var (
	ipProviders = map[string]bool{"manual": true, "aws": true, "hetzner": true, "other": true}
	ipKinds     = map[string]bool{"primary": true, "secondary": true, "elastic": true, "floating": true, "routed": true, "manual": true}
	awsIDRe     = regexp.MustCompile(`^$|^(eipalloc|eipassoc|i|eni)-[0-9a-f]{8,32}$`)
	regionRe    = regexp.MustCompile(`^[a-z0-9-]{0,32}$`)
)

// ValidIPv4 returns the canonical form of an IPv4 address or "".
func ValidIPv4(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.To4() == nil || strings.Contains(s, ":") {
		return ""
	}
	return ip.To4().String()
}

func (in *NodeIPInput) validate() error {
	pub, loc := ValidIPv4(in.PublicIP), ValidIPv4(in.LocalIP)
	if pub == "" {
		return errf("IP عمومی باید یک آدرس IPv4 معتبر باشد")
	}
	if p := net.ParseIP(pub); p.IsLoopback() || p.IsUnspecified() || p.IsMulticast() || p.IsLinkLocalUnicast() {
		return errf("IP عمومی نامعتبر است")
	}
	if in.LocalIP == "" {
		loc = pub // directly attached address (no 1:1 NAT)
	}
	if loc == "" {
		return errf("IP محلی باید یک آدرس IPv4 معتبر باشد")
	}
	if p := net.ParseIP(loc); p.IsLoopback() || p.IsUnspecified() || p.IsMulticast() || p.IsLinkLocalUnicast() {
		return errf("IP محلی نامعتبر است")
	}
	in.PublicIP, in.LocalIP = pub, loc
	if in.Provider == "" {
		in.Provider = "manual"
	}
	if in.Kind == "" {
		in.Kind = "secondary"
	}
	if !ipProviders[in.Provider] || !ipKinds[in.Kind] {
		return errf("ارائه‌دهنده یا نوع IP نامعتبر است")
	}
	in.Domain = strings.TrimSpace(strings.ToLower(in.Domain))
	if in.Domain != "" && (net.ParseIP(in.Domain) != nil || !ValidAddress(in.Domain) || !strings.Contains(in.Domain, ".")) {
		return errf("دامنه IP نامعتبر است")
	}
	if !regionRe.MatchString(in.Region) {
		return errf("Region نامعتبر است")
	}
	for _, id := range []string{in.AWSAllocationID, in.AWSAssociationID, in.AWSInstanceID, in.AWSENIID} {
		if !awsIDRe.MatchString(id) {
			return errf("شناسه AWS نامعتبر است: %s", id)
		}
	}
	if len(in.Note) > 500 {
		return errf("یادداشت بیش از حد طولانی است")
	}
	return nil
}

const nodeIPCols = `i.id,i.node_id,i.public_ip,i.local_ip,i.provider,i.kind,i.region,i.domain,i.status,i.owner_user_id,COALESCE(u.username,''),i.release_user_id,i.release_rev,i.note,
	i.aws_allocation_id,i.aws_association_id,i.aws_instance_id,i.aws_eni_id,i.os_state,i.observed_egress,i.checked_at,i.last_error,i.created_at,i.updated_at,
	i.access,i.source,i.iface,i.last_seen_at,i.missing_since,i.geo`

func scanNodeIP(r scanner) (*NodeIP, error) {
	var ip NodeIP
	var owner, rel, chk, seen, miss sql.NullInt64
	var geo string
	if err := r.Scan(&ip.ID, &ip.NodeID, &ip.PublicIP, &ip.LocalIP, &ip.Provider, &ip.Kind, &ip.Region, &ip.Domain, &ip.Status, &owner, &ip.OwnerName, &rel, &ip.ReleaseRev, &ip.Note,
		&ip.AWSAllocationID, &ip.AWSAssociationID, &ip.AWSInstanceID, &ip.AWSENIID, &ip.OSState, &ip.ObservedEgress, &chk, &ip.LastError, &ip.CreatedAt, &ip.UpdatedAt,
		&ip.Access, &ip.Source, &ip.Iface, &seen, &miss, &geo); err != nil {
		return nil, mapErr(err)
	}
	if geo != "" {
		g := &IPGeo{}
		if json.Unmarshal([]byte(geo), g) == nil && g.Valid() {
			ip.Geo = g
		}
	}
	ip.OwnerUserID, ip.ReleaseUserID, ip.CheckedAt = ptrInt(owner), ptrInt(rel), ptrInt(chk)
	ip.LastSeenAt, ip.MissingSince = ptrInt(seen), ptrInt(miss)
	ip.CoreIDs, ip.HostIDs, ip.UserIDs = []int64{}, []int64{}, []int64{}
	return &ip, nil
}

// ListNodeIPs returns the IP pool of a node (0 = every node) with bindings.
func (s *Store) ListNodeIPs(ctx context.Context, nodeID int64) ([]*NodeIP, error) {
	q := `SELECT ` + nodeIPCols + ` FROM node_ips i LEFT JOIN users u ON u.id=i.owner_user_id`
	args := []any{}
	if nodeID != 0 {
		q += ` WHERE i.node_id=?`
		args = append(args, nodeID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY i.node_id, i.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NodeIP{}
	idx := map[int64]*NodeIP{}
	for rows.Next() {
		ip, err := scanNodeIP(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ip)
		idx[ip.ID] = ip
	}
	rows.Close()
	if err := s.eachPair(ctx, `SELECT ip_id,core_id FROM core_nodes WHERE ip_id IS NOT NULL ORDER BY core_id`, func(a, b int64) {
		if ip := idx[a]; ip != nil {
			ip.CoreIDs = append(ip.CoreIDs, b)
		}
	}); err != nil {
		return nil, err
	}
	if err := s.eachPair(ctx, `SELECT ip_id,user_id FROM node_ip_users ORDER BY ip_id,user_id`, func(a, b int64) {
		if ip := idx[a]; ip != nil {
			ip.UserIDs = append(ip.UserIDs, b)
		}
	}); err != nil {
		return nil, err
	}
	err = s.eachPair(ctx, `SELECT ip_id,id FROM hosts WHERE ip_id IS NOT NULL ORDER BY id`, func(a, b int64) {
		if ip := idx[a]; ip != nil {
			ip.HostIDs = append(ip.HostIDs, b)
		}
	})
	return out, err
}

func (s *Store) eachPair(ctx context.Context, q string, f func(a, b int64)) error {
	rows, err := s.DB.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b int64
		if err := rows.Scan(&a, &b); err != nil {
			return err
		}
		f(a, b)
	}
	return rows.Err()
}

// GetNodeIP returns one IP with its bindings.
func (s *Store) GetNodeIP(ctx context.Context, id int64) (*NodeIP, error) {
	ip, err := scanNodeIP(s.DB.QueryRowContext(ctx, `SELECT `+nodeIPCols+` FROM node_ips i LEFT JOIN users u ON u.id=i.owner_user_id WHERE i.id=?`, id))
	if err != nil {
		return nil, err
	}
	if ip.CoreIDs, err = s.ids(ctx, `SELECT core_id FROM core_nodes WHERE ip_id=? ORDER BY core_id`, id); err != nil {
		return nil, err
	}
	if ip.HostIDs, err = s.ids(ctx, `SELECT id FROM hosts WHERE ip_id=? ORDER BY id`, id); err != nil {
		return nil, err
	}
	if ip.UserIDs, err = s.ids(ctx, `SELECT user_id FROM node_ip_users WHERE ip_id=? ORDER BY user_id`, id); err != nil {
		return nil, err
	}
	if ip.UserIDs == nil {
		ip.UserIDs = []int64{}
	}
	if ip.CoreIDs == nil {
		ip.CoreIDs = []int64{}
	}
	if ip.HostIDs == nil {
		ip.HostIDs = []int64{}
	}
	return ip, nil
}

func ipEvent(ctx context.Context, tx *sql.Tx, now, ipID, nodeID int64, actor, action, detail string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ip_events(ip_id,node_id,at,actor,action,detail) VALUES(?,?,?,?,?,?)`, ipID, nodeID, now, actor, action, detail)
	return err
}

// IPEvent is one entry of an IP's history.
type IPEvent struct {
	ID     int64  `json:"id"`
	IPID   int64  `json:"ip_id"`
	NodeID int64  `json:"node_id"`
	At     int64  `json:"at"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

// ListIPEvents returns the latest events of a node's pool (ipID 0 = all IPs).
func (s *Store) ListIPEvents(ctx context.Context, nodeID, ipID int64, limit int) ([]IPEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id,ip_id,node_id,at,actor,action,detail FROM ip_events WHERE node_id=?`
	args := []any{nodeID}
	if ipID != 0 {
		q += ` AND ip_id=?`
		args = append(args, ipID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IPEvent{}
	for rows.Next() {
		var e IPEvent
		if err := rows.Scan(&e.ID, &e.IPID, &e.NodeID, &e.At, &e.Actor, &e.Action, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddNodeIP registers an address in a node's pool (status available).
func (s *Store) AddNodeIP(ctx context.Context, nodeID int64, in NodeIPInput, actor string) (*NodeIP, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	var id int64
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes WHERE id=?`, nodeID).Scan(&n); err != nil || n == 0 {
			return ErrNotFound
		}
		now := s.now()
		res, err := tx.ExecContext(ctx, `INSERT INTO node_ips(node_id,public_ip,local_ip,provider,kind,region,domain,note,aws_allocation_id,aws_association_id,aws_instance_id,aws_eni_id,created_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, nodeID, in.PublicIP, in.LocalIP, in.Provider, in.Kind, in.Region, in.Domain, in.Note,
			in.AWSAllocationID, in.AWSAssociationID, in.AWSInstanceID, in.AWSENIID, now, now)
		if mapErr(err) == ErrConflict {
			return errf("این IP (عمومی یا محلی) قبلاً در Pool ثبت شده است")
		}
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		if in.Kind == "primary" {
			var n int
			tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_ips WHERE node_id=? AND kind='primary'`, nodeID).Scan(&n)
			if n > 1 {
				return errf("این نود قبلاً یک IP اصلی دارد")
			}
			if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET access=?,status=? WHERE id=?`, IPAccessPublic, IPAssigned, id); err != nil {
				return err
			}
		}
		if in.Source == "sync" {
			if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET source='sync',iface=?,last_seen_at=? WHERE id=?`, in.Iface, now, id); err != nil {
				return err
			}
		}
		return ipEvent(ctx, tx, now, id, nodeID, actor, "add", in.PublicIP+" -> "+in.LocalIP)
	})
	if err != nil {
		return nil, err
	}
	return s.GetNodeIP(ctx, id)
}

// UpdateNodeIP edits an IP. The addresses of an IP that is assigned, being
// released or bound to a core cannot change (that would move a user's
// traffic to another address); its metadata can.
func (s *Store) UpdateNodeIP(ctx context.Context, id int64, in NodeIPInput, actor string) (*NodeIP, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var nodeID int64
		var pub, loc, st string
		if err := tx.QueryRowContext(ctx, `SELECT node_id,public_ip,local_ip,status FROM node_ips WHERE id=?`, id).Scan(&nodeID, &pub, &loc, &st); err != nil {
			return mapErr(err)
		}
		var kind string
		tx.QueryRowContext(ctx, `SELECT kind FROM node_ips WHERE id=?`, id).Scan(&kind)
		if (kind == "primary") != (in.Kind == "primary") {
			return errf("نوع «IP اصلی» قابل تغییر نیست؛ IP اصلی با همگام‌سازی تعیین می‌شود")
		}
		if pub != in.PublicIP || loc != in.LocalIP {
			var bound int
			tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM core_nodes WHERE ip_id=?)+(SELECT COUNT(*) FROM hosts WHERE ip_id=?)`, id, id).Scan(&bound)
			if st == IPAssigned || st == IPReleasing || bound > 0 {
				return errf("آدرس IP اختصاص‌یافته یا متصل به هسته/هاست قابل تغییر نیست؛ ابتدا آن را آزاد کنید")
			}
		}
		now := s.now()
		_, err := tx.ExecContext(ctx, `UPDATE node_ips SET public_ip=?,local_ip=?,provider=?,kind=?,region=?,domain=?,note=?,aws_allocation_id=?,aws_association_id=?,aws_instance_id=?,aws_eni_id=?,updated_at=? WHERE id=?`,
			in.PublicIP, in.LocalIP, in.Provider, in.Kind, in.Region, in.Domain, in.Note, in.AWSAllocationID, in.AWSAssociationID, in.AWSInstanceID, in.AWSENIID, now, id)
		if mapErr(err) == ErrConflict {
			return errf("این IP (عمومی یا محلی) قبلاً در Pool ثبت شده است")
		}
		if err != nil {
			return err
		}
		return ipEvent(ctx, tx, now, id, nodeID, actor, "edit", in.PublicIP+" -> "+in.LocalIP)
	})
	if err != nil {
		return nil, err
	}
	return s.GetNodeIP(ctx, id)
}

// DeleteNodeIP removes an IP from the pool (not from the cloud provider).
// Refused while it is owned, being released or bound to a core or host.
func (s *Store) DeleteNodeIP(ctx context.Context, id int64, actor string) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		var nodeID int64
		var pub, st string
		if err := tx.QueryRowContext(ctx, `SELECT node_id,public_ip,status FROM node_ips WHERE id=?`, id).Scan(&nodeID, &pub, &st); err != nil {
			return mapErr(err)
		}
		if st == IPAssigned || st == IPReleasing {
			return errf("IP اختصاص‌یافته یا در حال آزادسازی قابل حذف نیست؛ ابتدا آن را آزاد کنید")
		}
		var bound int
		tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM core_nodes WHERE ip_id=?)+(SELECT COUNT(*) FROM hosts WHERE ip_id=?)`, id, id).Scan(&bound)
		if bound > 0 {
			return errf("این IP به هسته یا هاست متصل است؛ ابتدا اتصال‌ها را حذف کنید")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM node_ips WHERE id=?`, id); err != nil {
			return err
		}
		return ipEvent(ctx, tx, s.now(), id, nodeID, actor, "delete", pub)
	})
}

// AssignNodeIP gives an available (or reserved) IP to a user. One owner per
// IP (the row; since v1.2.0 a user may own several IPs, also of one node:
// the API allows that only on nodes with endpoint egress); the conditional
// UPDATE makes two concurrent assignments of the same IP impossible (the
// second changes no row).
func (s *Store) AssignNodeIP(ctx context.Context, id, userID int64, actor string) (*NodeIP, error) {
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var nodeID int64
		var pub, st string
		if err := tx.QueryRowContext(ctx, `SELECT node_id,public_ip,status FROM node_ips WHERE id=?`, id).Scan(&nodeID, &pub, &st); err != nil {
			return mapErr(err)
		}
		var uname string
		if err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id=?`, userID).Scan(&uname); err != nil {
			return errf("کاربر وجود ندارد")
		}
		if st != IPAvailable && st != IPReserved {
			return errf("فقط IP آزاد یا رزروشده قابل اختصاص است (وضعیت فعلی: %s)", st)
		}
		now := s.now()
		var kind string
		tx.QueryRowContext(ctx, `SELECT kind FROM node_ips WHERE id=?`, id).Scan(&kind)
		res, err := tx.ExecContext(ctx, `UPDATE node_ips SET status=?,owner_user_id=?,access=?,updated_at=? WHERE id=? AND status IN (?,?) AND owner_user_id IS NULL`,
			IPAssigned, userID, IPAccessDedicated, now, id, IPAvailable, IPReserved)
		if mapErr(err) == ErrConflict {
			return errf("این کاربر روی این نود قبلاً یک IP اختصاصی دارد")
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, nodeID); err != nil {
			return err
		}
		return ipEvent(ctx, tx, now, id, nodeID, actor, "assign", uname)
	})
	if err != nil {
		return nil, err
	}
	return s.GetNodeIP(ctx, id)
}

// ReleaseNodeIP takes an IP from its owner. It goes to "releasing" until
// the node has applied the state without the old owner (CompleteIPReleases);
// only then can it be assigned again.
func (s *Store) ReleaseNodeIP(ctx context.Context, id int64, actor string) (*NodeIP, error) {
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var nodeID int64
		var st string
		if err := tx.QueryRowContext(ctx, `SELECT node_id,status FROM node_ips WHERE id=?`, id).Scan(&nodeID, &st); err != nil {
			return mapErr(err)
		}
		var access, kind string
		var owner sql.NullInt64
		tx.QueryRowContext(ctx, `SELECT access,kind,owner_user_id FROM node_ips WHERE id=?`, id).Scan(&access, &kind, &owner)
		_ = kind
		switch st {
		case IPReserved:
			_, err := tx.ExecContext(ctx, `UPDATE node_ips SET status=?,updated_at=? WHERE id=?`, IPAvailable, s.now(), id)
			if err == nil {
				err = ipEvent(ctx, tx, s.now(), id, nodeID, actor, "unreserve", "")
			}
			return err
		case IPAssigned, IPDisabled, IPError:
		default:
			return errf("این IP به کاربری اختصاص ندارد")
		}
		if !owner.Valid && access != IPAccessDedicated {
			return releaseSharedTx(ctx, tx, s.now(), id, nodeID, access, actor)
		}
		if !owner.Valid {
			return errf("این IP به کاربری اختصاص ندارد")
		}
		return releaseTx(ctx, tx, s.now(), `i.id=?`, []any{id}, actor, "release")
	})
	if err != nil {
		return nil, err
	}
	return s.GetNodeIP(ctx, id)
}

// releaseTx moves the matching assigned IPs to "releasing" and bumps their
// nodes' revision; the release completes when that revision is applied.
func releaseTx(ctx context.Context, tx *sql.Tx, now int64, where string, args []any, actor, action string) error {
	rows, err := tx.QueryContext(ctx, `SELECT i.id,i.node_id,COALESCE(u.username,'#'||i.owner_user_id) FROM node_ips i LEFT JOIN users u ON u.id=i.owner_user_id WHERE i.owner_user_id IS NOT NULL AND `+where, args...)
	if err != nil {
		return err
	}
	type rel struct {
		id, node int64
		who      string
	}
	var rs []rel
	for rows.Next() {
		var r rel
		if err := rows.Scan(&r.id, &r.node, &r.who); err != nil {
			rows.Close()
			return err
		}
		rs = append(rs, r)
	}
	rows.Close()
	for _, r := range rs {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, r.node); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET status=?,release_user_id=owner_user_id,owner_user_id=NULL,
			release_rev=(SELECT desired_revision FROM nodes WHERE id=?),updated_at=? WHERE id=?`, IPReleasing, r.node, now, r.id); err != nil {
			return err
		}
		if err := ipEvent(ctx, tx, now, r.id, r.node, actor, action, r.who); err != nil {
			return err
		}
	}
	return nil
}

// releaseSharedTx releases a selected or public IP: nobody may use it from
// now on (members removed, status releasing); it is available again only
// after the node applied the revision without it (CompleteIPReleases).
func releaseSharedTx(ctx context.Context, tx *sql.Tx, now, id, nodeID int64, access, actor string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM node_ip_users WHERE ip_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET status=?,access=?,release_user_id=NULL,
		release_rev=(SELECT desired_revision FROM nodes WHERE id=?),updated_at=? WHERE id=?`, IPReleasing, IPAccessDedicated, nodeID, now, id); err != nil {
		return err
	}
	return ipEvent(ctx, tx, now, id, nodeID, actor, "release", access)
}

// SetNodeIPAccess makes an IP public or shared by a set of users
// (selected). Allowed on a free IP (available, reserved) and on an IP that
// already is public/selected (members change live: a removed user is no
// longer served on the address from the next node revision). A dedicated
// IP must be released first, so a change of owner always goes through the
// node's confirmation (releasing). Returns the users that lost access.
func (s *Store) SetNodeIPAccess(ctx context.Context, id int64, access string, userIDs []int64, actor string) (*NodeIP, []int64, error) {
	if access != IPAccessSelected && access != IPAccessPublic {
		return nil, nil, errf("حالت دسترسی نامعتبر است")
	}
	uniq := map[int64]bool{}
	users := []int64{}
	for _, u := range userIDs {
		if u > 0 && !uniq[u] {
			uniq[u] = true
			users = append(users, u)
		}
	}
	if len(users) > MaxIPUsers {
		return nil, nil, errf("حداکثر %d کاربر برای یک IP اشتراکی؛ برای تعداد بیشتر حالت «عمومی» با گروه هاست را به کار ببرید", MaxIPUsers)
	}
	if access == IPAccessSelected && len(users) == 0 {
		return nil, nil, errf("برای حالت «اشتراکی برای کاربران منتخب» حداقل یک کاربر انتخاب کنید")
	}
	if access == IPAccessPublic {
		users = nil
	}
	var removed []int64
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var nodeID int64
		var st, cur, kind string
		var owner sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT node_id,status,access,kind,owner_user_id FROM node_ips WHERE id=?`, id).Scan(&nodeID, &st, &cur, &kind, &owner); err != nil {
			return mapErr(err)
		}
		if owner.Valid {
			return errf("این IP به یک کاربر اختصاص دارد؛ ابتدا آن را آزاد کنید")
		}
		next := st
		switch st {
		case IPAvailable, IPReserved:
			next = IPAssigned
		case IPAssigned, IPDisabled, IPError:
			if st == IPAssigned && cur == IPAccessDedicated {
				return errf("وضعیت IP ناسازگار است؛ ابتدا آن را آزاد کنید")
			}
		default:
			return errf("IP در حال آزادسازی است؛ پس از تأیید نود دوباره تلاش کنید")
		}
		if len(users) > 0 {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id IN (`+placeholders(len(users))+`)`, int64Args(users)...).Scan(&n); err != nil {
				return err
			}
			if n != len(users) {
				return errf("یک یا چند کاربر انتخاب‌شده وجود ندارد")
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT user_id FROM node_ip_users WHERE ip_id=?`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var u int64
			rows.Scan(&u)
			if !uniq[u] || access == IPAccessPublic {
				removed = append(removed, u)
			}
		}
		rows.Close()
		now := s.now()
		if _, err := tx.ExecContext(ctx, `DELETE FROM node_ip_users WHERE ip_id=?`, id); err != nil {
			return err
		}
		for _, u := range users {
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_ip_users(ip_id,user_id,added_at) VALUES(?,?,?)`, id, u, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET access=?,status=?,updated_at=? WHERE id=?`, access, next, now, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, nodeID); err != nil {
			return err
		}
		detail := access
		if access == IPAccessSelected {
			var names []string
			r2, err := tx.QueryContext(ctx, `SELECT username FROM users WHERE id IN (`+placeholders(len(users))+`) ORDER BY username`, int64Args(users)...)
			if err == nil {
				for r2.Next() {
					var n string
					r2.Scan(&n)
					names = append(names, n)
				}
				r2.Close()
			}
			detail += ": " + strings.Join(names, ",")
		}
		if len(detail) > 900 {
			detail = detail[:900] + "…"
		}
		return ipEvent(ctx, tx, now, id, nodeID, actor, "access", detail)
	})
	if err != nil {
		return nil, nil, err
	}
	ip, err := s.GetNodeIP(ctx, id)
	return ip, removed, err
}

// ReleaseUserIPs starts the release of every IP a user owns (user deleted).
// The IPs stay in the pool; the cloud addresses are never released.
func (s *Store) ReleaseUserIPs(ctx context.Context, tx *sql.Tx, userIDs []int64, actor string) error {
	if len(userIDs) == 0 {
		return nil
	}
	return releaseTx(ctx, tx, s.now(), `i.owner_user_id IN (`+placeholders(len(userIDs))+`)`, int64Args(userIDs), actor, "release_user_deleted")
}

// CompleteIPReleases finishes releases the node has applied (called after
// a successful apply of revision applied): the old owner is gone from the
// node's state, its sessions on the node were closed by the agent.
func (s *Store) CompleteIPReleases(ctx context.Context, nodeID, applied int64) (int, error) {
	n := 0
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM node_ips WHERE node_id=? AND status=? AND release_rev>0 AND release_rev<=?`, nodeID, IPReleasing, applied)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			rows.Scan(&id)
			ids = append(ids, id)
		}
		rows.Close()
		now := s.now()
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET status=?,release_user_id=NULL,release_rev=0,updated_at=? WHERE id=?`, IPAvailable, now, id); err != nil {
				return err
			}
			if err := ipEvent(ctx, tx, now, id, nodeID, "node", "released", fmt.Sprintf("revision %d applied", applied)); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// SetNodeIPDisabled disables an IP (its owner keeps it but cannot connect
// on the node: fail-closed) or enables it again.
func (s *Store) SetNodeIPDisabled(ctx context.Context, id int64, disabled bool, actor string) (*NodeIP, error) {
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		var nodeID int64
		var st string
		var owner sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT node_id,status,owner_user_id FROM node_ips WHERE id=?`, id).Scan(&nodeID, &st, &owner); err != nil {
			return mapErr(err)
		}
		if st == IPReleasing {
			return errf("IP در حال آزادسازی است")
		}
		next := IPDisabled
		if !disabled {
			if st != IPDisabled && st != IPError {
				return nil
			}
			next = IPAvailable
			var access string
			tx.QueryRowContext(ctx, `SELECT access FROM node_ips WHERE id=?`, id).Scan(&access)
			if owner.Valid || access != IPAccessDedicated {
				next = IPAssigned
			}
		}
		now := s.now()
		if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET status=?,last_error=CASE WHEN ?='error' THEN last_error ELSE '' END,updated_at=? WHERE id=?`, next, next, now, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, nodeID); err != nil {
			return err
		}
		return ipEvent(ctx, tx, now, id, nodeID, actor, map[bool]string{true: "disable", false: "enable"}[disabled], "")
	})
	if err != nil {
		return nil, err
	}
	return s.GetNodeIP(ctx, id)
}

// SetNodeIPReserved reserves an available IP (kept free for a later owner).
func (s *Store) SetNodeIPReserved(ctx context.Context, id int64, actor string) (*NodeIP, error) {
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE node_ips SET status=?,updated_at=? WHERE id=? AND status=?`, IPReserved, s.now(), id, IPAvailable)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf("فقط IP آزاد قابل رزرو است")
		}
		var nodeID int64
		tx.QueryRowContext(ctx, `SELECT node_id FROM node_ips WHERE id=?`, id).Scan(&nodeID)
		return ipEvent(ctx, tx, s.now(), id, nodeID, actor, "reserve", "")
	})
	if err != nil {
		return nil, err
	}
	return s.GetNodeIP(ctx, id)
}

// IPObservation is what a node reports about one of its pool addresses.
type IPObservation struct {
	LocalIP string `json:"local_ip"`
	Present bool   `json:"present"` // configured on an interface
	Egress  string `json:"egress"`  // public address seen by an echo service ("" = not checked)
	Error   string `json:"error"`
}

// RecordIPObservations stores the node's view of its pool addresses. An
// address missing from the node puts an assigned IP in "error" (its owner
// is held off the node until it is back: fail-closed), and back again.
func (s *Store) RecordIPObservations(ctx context.Context, nodeID int64, obs []IPObservation) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		for _, o := range obs {
			var id int64
			var st, prevErr string
			var owner sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT id,status,owner_user_id,last_error FROM node_ips WHERE node_id=? AND local_ip=?`, nodeID, o.LocalIP).Scan(&id, &st, &owner, &prevErr); err != nil {
				continue
			}
			state := "missing"
			if o.Present {
				state = "ok"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET os_state=?,observed_egress=CASE WHEN ?<>'' THEN ? ELSE observed_egress END,checked_at=?,last_error=? WHERE id=?`,
				state, o.Egress, o.Egress, now, o.Error, id); err != nil {
				return err
			}
			switch {
			case !o.Present && st != IPError && st != IPDisabled:
				tx.ExecContext(ctx, `UPDATE node_ips SET status=?,last_error=?,updated_at=? WHERE id=?`, IPError, "local address not configured on the node", now, id)
				tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, nodeID)
				ipEvent(ctx, tx, now, id, nodeID, "node", "error", "local address missing")
			case o.Present && st == IPError && prevErr == "local address not configured on the node":
				next := IPAvailable
				var access string
				tx.QueryRowContext(ctx, `SELECT access FROM node_ips WHERE id=?`, id).Scan(&access)
				if owner.Valid || access != IPAccessDedicated {
					next = IPAssigned
				}
				tx.ExecContext(ctx, `UPDATE node_ips SET status=?,last_error='',updated_at=? WHERE id=?`, next, now, id)
				tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, nodeID)
				ipEvent(ctx, tx, now, id, nodeID, "node", "recovered", "local address present")
			}
		}
		return nil
	})
}

// UserNodeIPs returns the dedicated IPs a user owns (subscription page).
func (s *Store) UserNodeIPs(ctx context.Context, userID int64) ([]*NodeIP, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+nodeIPCols+` FROM node_ips i LEFT JOIN users u ON u.id=i.owner_user_id WHERE i.owner_user_id=? ORDER BY i.id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NodeIP{}
	for rows.Next() {
		ip, err := scanNodeIP(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// SetCoreNodeIP binds a core on a node to a pool IP (nil = unbind).
func (s *Store) SetCoreNodeIP(ctx context.Context, coreID, nodeID int64, ipID *int64) error {
	return s.Tx(ctx, func(tx *sql.Tx) error {
		if ipID != nil {
			var n int64
			var st string
			if err := tx.QueryRowContext(ctx, `SELECT node_id,status FROM node_ips WHERE id=?`, *ipID).Scan(&n, &st); err != nil {
				return errf("IP انتخاب‌شده وجود ندارد")
			}
			if n != nodeID {
				return errf("IP انتخاب‌شده متعلق به این نود نیست")
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE core_nodes SET ip_id=? WHERE core_id=? AND node_id=?`, nullInt(ipID), coreID, nodeID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf("هسته روی این نود فعال نیست")
		}
		_, err = tx.ExecContext(ctx, `UPDATE nodes SET desired_revision=desired_revision+1 WHERE id=?`, nodeID)
		return err
	})
}
