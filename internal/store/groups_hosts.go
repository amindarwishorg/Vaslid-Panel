package store

import (
	"context"
	"database/sql"
	"net"
	"regexp"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Group bundles users and the hosts they may access.
type Group struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	Note      string  `json:"note"`
	CreatedAt int64   `json:"created_at"`
	UserCount int     `json:"user_count"`
	HostIDs   []int64 `json:"host_ids"`
	CoreCount int     `json:"core_count"`
}

// GroupInput is the editable part of a group.
type GroupInput struct {
	Name    string  `json:"name"`
	Note    string  `json:"note"`
	HostIDs []int64 `json:"host_ids"`
	UserIDs []int64 `json:"user_ids"`
}

func (in *GroupInput) validate() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		return errf("نام گروه الزامی است (حداکثر ۶۴ کاراکتر)")
	}
	if len(in.Note) > 1000 {
		return errf("یادداشت بیش از حد طولانی است")
	}
	return nil
}

// ListGroups returns all groups with counts.
func (s *Store) ListGroups(ctx context.Context) ([]*Group, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT g.id,g.name,g.note,g.created_at,
		(SELECT COUNT(*) FROM user_groups ug WHERE ug.group_id=g.id),
		(SELECT COUNT(DISTINCT h.core_id) FROM group_hosts gh JOIN hosts h ON h.id=gh.host_id WHERE gh.group_id=g.id)
		FROM groups g ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Group{}
	idx := map[int64]*Group{}
	for rows.Next() {
		g := &Group{HostIDs: []int64{}}
		if err := rows.Scan(&g.ID, &g.Name, &g.Note, &g.CreatedAt, &g.UserCount, &g.CoreCount); err != nil {
			return nil, err
		}
		out = append(out, g)
		idx[g.ID] = g
	}
	rows.Close()
	hr, err := s.DB.QueryContext(ctx, `SELECT group_id,host_id FROM group_hosts ORDER BY host_id`)
	if err != nil {
		return nil, err
	}
	defer hr.Close()
	for hr.Next() {
		var gid, hid int64
		if err := hr.Scan(&gid, &hid); err != nil {
			return nil, err
		}
		if g := idx[gid]; g != nil {
			g.HostIDs = append(g.HostIDs, hid)
		}
	}
	return out, hr.Err()
}

// GetGroup returns a group.
func (s *Store) GetGroup(ctx context.Context, id int64) (*Group, error) {
	gs, err := s.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range gs {
		if g.ID == id {
			return g, nil
		}
	}
	return nil, ErrNotFound
}

// GroupUserIDs returns member ids of a group.
func (s *Store) GroupUserIDs(ctx context.Context, id int64) ([]int64, error) {
	return s.ids(ctx, `SELECT user_id FROM user_groups WHERE group_id=? ORDER BY user_id`, id)
}

// SaveGroup creates (id==0) or updates a group, replacing its hosts and members.
func (s *Store) SaveGroup(ctx context.Context, id int64, in GroupInput) (*Group, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if id == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO groups(name,note,created_at) VALUES(?,?,?)`, in.Name, in.Note, s.now())
			if mapErr(err) == ErrConflict {
				return errf("گروهی با این نام وجود دارد")
			}
			if err != nil {
				return err
			}
			id, _ = res.LastInsertId()
		} else {
			res, err := tx.ExecContext(ctx, `UPDATE groups SET name=?,note=? WHERE id=?`, in.Name, in.Note, id)
			if mapErr(err) == ErrConflict {
				return errf("گروهی با این نام وجود دارد")
			}
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM group_hosts WHERE group_id=?`, id); err != nil {
			return err
		}
		for _, h := range uniq(in.HostIDs) {
			var pub int
			if err := tx.QueryRowContext(ctx, `SELECT public FROM hosts WHERE id=?`, h).Scan(&pub); err != nil {
				continue // host deleted meanwhile
			}
			if pub == 1 {
				// Public and group access are exclusive: putting a public
				// host in a group would silently take it away from every
				// other user. The admin changes the host's access first.
				return errf("هاست عمومی را نمی‌توان به گروه اضافه کرد؛ ابتدا دسترسی هاست را از «عمومی» خارج کنید")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO group_hosts(group_id,host_id) VALUES(?,?)`, id, h); err != nil {
				return err
			}
		}
		if in.UserIDs != nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM user_groups WHERE group_id=?`, id); err != nil {
				return err
			}
			for _, u := range uniq(in.UserIDs) {
				if _, err := tx.ExecContext(ctx, `INSERT INTO user_groups(user_id,group_id) SELECT id,? FROM users WHERE id=?`, id, u); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.GetGroup(ctx, id)
}

// DeleteGroup deletes a group. Hosts only in this group become Ungrouped
// (usable by nobody), never public.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM groups WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- hosts ----

// Host is a client facing connection entry rendered into subscriptions.
type Host struct {
	ID               int64   `json:"id"`
	Remark           string  `json:"remark"`
	Address          string  `json:"address"`
	Protocol         string  `json:"protocol"`
	CoreID           int64   `json:"core_id"`
	InboundID        *int64  `json:"inbound_id"`
	NodeID           *int64  `json:"node_id"`
	Port             *int64  `json:"port"`
	SNI              string  `json:"sni"`
	ALPN             string  `json:"alpn"`
	Fingerprint      string  `json:"fingerprint"`
	Path             string  `json:"path"`
	HostHeader       string  `json:"host_header"`
	Security         string  `json:"security"`
	AllowInsecure    bool    `json:"allow_insecure"`
	FragmentEnabled  bool    `json:"fragment_enabled"`
	FragmentLength   string  `json:"fragment_length"`
	FragmentInterval string  `json:"fragment_interval"`
	FragmentPackets  string  `json:"fragment_packets"`
	Sort             int     `json:"sort"`
	LastPingMs       *int64  `json:"last_ping_ms"`
	PingAt           *int64  `json:"ping_at"`
	CreatedAt        int64   `json:"created_at"`
	GroupIDs         []int64 `json:"group_ids"`
	// Public: every eligible user may use the host. Mutually exclusive
	// with groups; a host that is neither public nor in a group is
	// Ungrouped and usable by nobody (the default of new hosts).
	Public bool `json:"public"`
	// Origin is "manual" or "auto" (created when a core was activated on a
	// node); Customized: an admin edited an automatic host, so syncs keep
	// its settings. Disabled hosts are in no subscription and grant nothing.
	Origin     string `json:"origin"`
	AutoKey    string `json:"-"`
	Customized bool   `json:"customized"`
	Disabled   bool   `json:"disabled"`
	// IPID: the dedicated IP (IP pool) the host belongs to, if any.
	IPID *int64 `json:"ip_id"`
	// TunnelID (v1.4.0, set in subscription copies only): the host's
	// endpoint was replaced by a relay tunnel's; TunnelPort is the relay
	// port for protocols whose port comes from the core (Hysteria2,
	// WireGuard). TunnelMTU is the largest client MTU (WireGuard; v1.5.0
	// also IKEv2/XAuth/L2TP) whose packets fit through the tunnel
	// unfragmented (0 = keep the core's / the client's default).
	TunnelID   int64 `json:"tunnel_id,omitempty"`
	TunnelPort int   `json:"-"`
	TunnelMTU  int   `json:"-"`
}

// Host access modes (derived from Public and GroupIDs).
const (
	AccessUngrouped = "ungrouped"
	AccessPublic    = "public"
	AccessGroups    = "groups"
)

// Access returns the host's access mode.
func (h *Host) Access() string {
	switch {
	case h.Public:
		return AccessPublic
	case len(h.GroupIDs) > 0:
		return AccessGroups
	}
	return AccessUngrouped
}

// UsableBy reports whether a user in the given groups may use the host by
// the access rule (Public: everyone, Assigned: group members, Ungrouped:
// nobody). Status, quota and dedicated-IP ownership are checked elsewhere.
func (h *Host) UsableBy(userGroups map[int64]bool) bool {
	if h.Disabled {
		return false
	}
	if h.Public {
		return true
	}
	for _, g := range h.GroupIDs {
		if userGroups[g] {
			return true
		}
	}
	return false
}

// SameHostSettings reports whether two hosts have the same connection
// settings (what an automatic host sync would write).
func SameHostSettings(a, b *Host) bool {
	eq := func(x, y *int64) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	return a.Remark == b.Remark && a.Address == b.Address && a.Protocol == b.Protocol && a.CoreID == b.CoreID &&
		eq(a.InboundID, b.InboundID) && eq(a.NodeID, b.NodeID) && eq(a.Port, b.Port) && eq(a.IPID, b.IPID) &&
		a.SNI == b.SNI && a.ALPN == b.ALPN && a.Fingerprint == b.Fingerprint && a.Path == b.Path && a.HostHeader == b.HostHeader &&
		a.Security == b.Security && a.AllowInsecure == b.AllowInsecure && a.FragmentEnabled == b.FragmentEnabled &&
		a.FragmentLength == b.FragmentLength && a.FragmentInterval == b.FragmentInterval && a.FragmentPackets == b.FragmentPackets
}

// HostProtocols are the selectable host protocols.
var HostProtocols = []string{"vless", "vmess", "trojan", "shadowsocks", "ikev2", "ipsec", "l2tp", "hysteria2", "wireguard"} // PPTP removed in v1.2.0

// IsXrayProto reports whether p is an xray inbound protocol.
func IsXrayProto(p string) bool {
	for _, x := range contract.XrayProtocols {
		if x == p {
			return true
		}
	}
	return false
}

var (
	rangeRe  = regexp.MustCompile(`^(\d{1,5})(-(\d{1,5}))?$`)
	hostRe   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$`)
	pathRe   = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*$`)
	fpValues = map[string]bool{"": true, "chrome": true, "firefox": true, "safari": true, "ios": true, "android": true, "edge": true, "360": true, "qq": true, "random": true, "randomized": true}
)

// ValidAddress accepts a hostname or IP literal.
func ValidAddress(a string) bool {
	if net.ParseIP(a) != nil {
		return true
	}
	return len(a) <= 253 && hostRe.MatchString(a)
}

// ValidFingerprint reports whether fp is a uTLS fingerprint xray understands.
func ValidFingerprint(fp string) bool { return fpValues[fp] }

func validRange(s string, lo, hi int) bool {
	m := rangeRe.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	a := atoi(m[1])
	b := a
	if m[3] != "" {
		b = atoi(m[3])
	}
	return a >= lo && b <= hi && a <= b
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func (s *Store) validateHost(ctx context.Context, h *Host) error {
	h.Remark, h.Address = strings.TrimSpace(h.Remark), strings.TrimSpace(h.Address)
	if h.Remark == "" || len(h.Remark) > 200 {
		return errf("نام نمایشی هاست الزامی است")
	}
	if !ValidAddress(h.Address) {
		return errf("آدرس هاست باید دامنه یا IP معتبر باشد")
	}
	valid := false
	for _, p := range HostProtocols {
		valid = valid || p == h.Protocol
	}
	if !valid {
		return errf("پروتکل نامعتبر است")
	}
	var coreProto string
	if err := s.DB.QueryRowContext(ctx, `SELECT protocol FROM cores WHERE id=?`, h.CoreID).Scan(&coreProto); err != nil {
		return errf("هسته انتخاب‌شده وجود ندارد")
	}
	if IsXrayProto(h.Protocol) {
		if coreProto != contract.ProtoXray || h.InboundID == nil {
			return errf("برای پروتکل‌های Xray انتخاب اینباند الزامی است")
		}
		var ibProto string
		var ibCore int64
		if err := s.DB.QueryRowContext(ctx, `SELECT protocol,core_id FROM inbounds WHERE id=?`, *h.InboundID).Scan(&ibProto, &ibCore); err != nil {
			return errf("اینباند انتخاب‌شده وجود ندارد")
		}
		if ibProto != h.Protocol || ibCore != h.CoreID {
			return errf("پروتکل اینباند با پروتکل هاست یکسان نیست")
		}
		if h.Port != nil && (*h.Port < 1 || *h.Port > 65535) {
			return errf("پورت نامعتبر است")
		}
		switch h.Security {
		case "", "none", "tls", "reality":
		default:
			return errf("امنیت نامعتبر است")
		}
		if !ValidFingerprint(h.Fingerprint) {
			return errf("اثرانگشت نامعتبر است")
		}
		if h.SNI != "" && !ValidAddress(h.SNI) {
			return errf("SNI نامعتبر است")
		}
		if h.HostHeader != "" && !ValidAddress(h.HostHeader) {
			return errf("Host header نامعتبر است")
		}
		if h.Path != "" && !pathRe.MatchString(h.Path) {
			return errf("مسیر باید با / شروع شود")
		}
		for _, a := range splitCSV(h.ALPN) {
			if a != "h2" && a != "http/1.1" && a != "h3" {
				return errf("ALPN نامعتبر است (h2، http/1.1، h3)")
			}
		}
		if h.FragmentEnabled {
			if !validRange(h.FragmentLength, 1, 2000) || !validRange(h.FragmentInterval, 0, 1000) {
				return errf("مقادیر تکه‌تکه کردن TLS نامعتبر است (مثلاً 40-60 و 10-20)")
			}
			if h.FragmentPackets == "" {
				h.FragmentPackets = "tlshello"
			}
			if h.FragmentPackets != "tlshello" && !validRange(h.FragmentPackets, 1, 100) {
				return errf("بسته هدف تکه‌تکه کردن نامعتبر است")
			}
		}
	} else {
		if coreProto != h.Protocol {
			return errf("پروتکل هسته با پروتکل هاست یکسان نیست")
		}
		h.InboundID, h.Port = nil, nil
		if h.Protocol != "hysteria2" {
			// Hysteria2 hosts keep their SNI: it is the certificate domain of
			// that node (tls_mode acme) and the sni of the link.
			h.SNI = ""
		}
		h.ALPN, h.Fingerprint, h.Path, h.HostHeader, h.Security = "", "", "", "", ""
		h.AllowInsecure, h.FragmentEnabled = false, false
	}
	if h.IPID != nil {
		var ipNode int64
		if err := s.DB.QueryRowContext(ctx, `SELECT node_id FROM node_ips WHERE id=?`, *h.IPID).Scan(&ipNode); err != nil {
			return errf("IP اختصاصی انتخاب‌شده وجود ندارد")
		}
		if h.NodeID == nil || *h.NodeID != ipNode {
			return errf("هاست IP اختصاصی باید روی نود همان IP باشد")
		}
	}
	if h.Public && len(h.GroupIDs) > 0 {
		return errf("هاست یا عمومی است یا به گروه اختصاص دارد، نه هر دو")
	}
	if h.Origin == "" {
		h.Origin = "manual"
	}
	if h.NodeID != nil {
		var ok int
		if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes WHERE id=?`, *h.NodeID).Scan(&ok); err != nil || ok == 0 {
			return errf("نود انتخاب‌شده وجود ندارد")
		}
	}
	if h.FragmentLength == "" {
		h.FragmentLength = "40-60"
	}
	if h.FragmentInterval == "" {
		h.FragmentInterval = "10-20"
	}
	if h.FragmentPackets == "" {
		h.FragmentPackets = "tlshello"
	}
	return nil
}

func splitCSV(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

const hostCols = `id,remark,address,protocol,core_id,inbound_id,node_id,port,sni,alpn,fingerprint,path,host_header,security,allow_insecure,fragment_enabled,fragment_length,fragment_interval,fragment_packets,sort,last_ping_ms,ping_at,created_at,public,origin,COALESCE(auto_key,''),customized,disabled,ip_id`

func scanHost(r scanner) (*Host, error) {
	var h Host
	var ib, nd, pt, lp, pa, ipid sql.NullInt64
	var ai, fe, pub, cust, dis int
	if err := r.Scan(&h.ID, &h.Remark, &h.Address, &h.Protocol, &h.CoreID, &ib, &nd, &pt, &h.SNI, &h.ALPN, &h.Fingerprint, &h.Path, &h.HostHeader, &h.Security,
		&ai, &fe, &h.FragmentLength, &h.FragmentInterval, &h.FragmentPackets, &h.Sort, &lp, &pa, &h.CreatedAt,
		&pub, &h.Origin, &h.AutoKey, &cust, &dis, &ipid); err != nil {
		return nil, mapErr(err)
	}
	h.InboundID, h.NodeID, h.Port, h.LastPingMs, h.PingAt, h.IPID = ptrInt(ib), ptrInt(nd), ptrInt(pt), ptrInt(lp), ptrInt(pa), ptrInt(ipid)
	h.AllowInsecure, h.FragmentEnabled = ai == 1, fe == 1
	h.Public, h.Customized, h.Disabled = pub == 1, cust == 1, dis == 1
	h.GroupIDs = []int64{}
	return &h, nil
}

// ListHosts returns hosts, optionally filtered by protocol.
func (s *Store) ListHosts(ctx context.Context, protocol string) ([]*Host, error) {
	q := `SELECT ` + hostCols + ` FROM hosts`
	args := []any{}
	if protocol != "" {
		q += ` WHERE protocol=?`
		args = append(args, protocol)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY sort, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Host{}
	idx := map[int64]*Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
		idx[h.ID] = h
	}
	rows.Close()
	gr, err := s.DB.QueryContext(ctx, `SELECT host_id,group_id FROM group_hosts`)
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	for gr.Next() {
		var hid, gid int64
		if err := gr.Scan(&hid, &gid); err != nil {
			return nil, err
		}
		if h := idx[hid]; h != nil {
			h.GroupIDs = append(h.GroupIDs, gid)
		}
	}
	return out, gr.Err()
}

// HostCounts returns host count per protocol.
func (s *Store) HostCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT protocol,COUNT(*) FROM hosts GROUP BY protocol`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for _, p := range HostProtocols {
		out[p] = 0
	}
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

// GetHost returns one host.
func (s *Store) GetHost(ctx context.Context, id int64) (*Host, error) {
	h, err := scanHost(s.DB.QueryRowContext(ctx, `SELECT `+hostCols+` FROM hosts WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	h.GroupIDs, err = s.ids(ctx, `SELECT group_id FROM group_hosts WHERE host_id=? ORDER BY group_id`, id)
	if h.GroupIDs == nil {
		h.GroupIDs = []int64{}
	}
	return h, err
}

// SaveHost creates (h.ID==0) or updates a host with its access (Public or
// the given groups; neither = Ungrouped), in one transaction.
func (s *Store) SaveHost(ctx context.Context, h *Host) (*Host, error) {
	if err := s.validateHost(ctx, h); err != nil {
		return nil, err
	}
	args := []any{h.Remark, h.Address, h.Protocol, h.CoreID, nullInt(h.InboundID), nullInt(h.NodeID), nullInt(h.Port), h.SNI, h.ALPN, h.Fingerprint, h.Path, h.HostHeader,
		h.Security, boolInt(h.AllowInsecure), boolInt(h.FragmentEnabled), h.FragmentLength, h.FragmentInterval, h.FragmentPackets, h.Sort,
		boolInt(h.Public), boolInt(h.Customized), boolInt(h.Disabled), nullInt(h.IPID)}
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if h.ID == 0 {
			var autoKey any
			if h.AutoKey != "" {
				autoKey = h.AutoKey
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO hosts(remark,address,protocol,core_id,inbound_id,node_id,port,sni,alpn,fingerprint,path,host_header,security,allow_insecure,fragment_enabled,fragment_length,fragment_interval,fragment_packets,sort,public,customized,disabled,ip_id,origin,auto_key,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, append(args, h.Origin, autoKey, s.now())...)
			if mapErr(err) == ErrConflict {
				return ErrConflict
			}
			if err != nil {
				return err
			}
			h.ID, _ = res.LastInsertId()
		} else {
			res, err := tx.ExecContext(ctx, `UPDATE hosts SET remark=?,address=?,protocol=?,core_id=?,inbound_id=?,node_id=?,port=?,sni=?,alpn=?,fingerprint=?,path=?,host_header=?,security=?,allow_insecure=?,fragment_enabled=?,fragment_length=?,fragment_interval=?,fragment_packets=?,sort=?,public=?,customized=?,disabled=?,ip_id=? WHERE id=?`,
				append(args, h.ID)...)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
		}
		if h.GroupIDs != nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM group_hosts WHERE host_id=?`, h.ID); err != nil {
				return err
			}
			for _, g := range uniq(h.GroupIDs) {
				if _, err := tx.ExecContext(ctx, `INSERT INTO group_hosts(group_id,host_id) SELECT id,? FROM groups WHERE id=?`, h.ID, g); err != nil {
					return err
				}
			}
		}
		if h.Public {
			var n int
			tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM group_hosts WHERE host_id=?`, h.ID).Scan(&n)
			if n > 0 {
				return errf("هاست یا عمومی است یا به گروه اختصاص دارد، نه هر دو")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.GetHost(ctx, h.ID)
}

// DeleteHost removes a host.
func (s *Store) DeleteHost(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM hosts WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetHostPing records a latency probe (nil = unreachable).
func (s *Store) SetHostPing(ctx context.Context, id int64, ms *int64) {
	s.DB.ExecContext(ctx, `UPDATE hosts SET last_ping_ms=?,ping_at=? WHERE id=?`, nullInt(ms), s.now(), id)
}

// AccessibleHosts implements the host access rule: Public hosts are for
// every user, hosts assigned to groups only for members of those groups,
// Ungrouped and disabled hosts for nobody. (v1.0.0 treated a host without a
// group as public; migration 0007 made those hosts explicitly Public.)
// Dedicated-IP ownership is checked by the caller (IPOwnerFilter).
func (s *Store) AccessibleHosts(ctx context.Context, userGroupIDs []int64) ([]*Host, error) {
	all, err := s.ListHosts(ctx, "")
	if err != nil {
		return nil, err
	}
	mine := map[int64]bool{}
	for _, g := range userGroupIDs {
		mine[g] = true
	}
	out := []*Host{}
	for _, h := range all {
		if h.UsableBy(mine) {
			out = append(out, h)
		}
	}
	return out, nil
}
