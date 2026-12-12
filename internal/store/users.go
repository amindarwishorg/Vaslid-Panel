package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/keys"
)

// User statuses.
const (
	StatusActive   = "active"
	StatusLimited  = "limited"
	StatusExpired  = "expired"
	StatusOnHold   = "on_hold"
	StatusDisabled = "disabled"
)

// AllStatuses in UI order.
var AllStatuses = []string{StatusActive, StatusLimited, StatusExpired, StatusOnHold, StatusDisabled}

const gib = int64(1024 * 1024 * 1024)

// User is a VPN subscriber.
type User struct {
	ID             int64  `json:"id"`
	Username       string `json:"username"`
	Status         string `json:"status"`
	ForcedStatus   string `json:"forced_status"`
	DataLimit      int64  `json:"data_limit"`
	UsedBytes      int64  `json:"used_bytes"`
	LifetimeBytes  int64  `json:"lifetime_bytes"`
	ExpireAt       *int64 `json:"expire_at"`
	OnHold         bool   `json:"on_hold"`
	OnHoldDays     int    `json:"on_hold_days"`
	ActivatedAt    *int64 `json:"activated_at"`
	DeviceLimit    int    `json:"device_limit"`
	SpeedLimitMbps int    `json:"speed_limit_mbps"`
	// SpeedScope (v1.4.0): "node" or "total" (SpeedScopeOf; "" = the panel's default)
	SpeedScope   string  `json:"speed_scope"`
	Note         string  `json:"note"`
	SubToken     string  `json:"sub_token"`
	UUID         string  `json:"-"`
	Secret       string  `json:"-"`
	WGPrivateKey string  `json:"-"`
	WGPublicKey  string  `json:"-"`
	CreatedAt    int64   `json:"created_at"`
	UpdatedAt    int64   `json:"updated_at"`
	LastOnlineAt *int64  `json:"last_online_at"`
	GroupIDs     []int64 `json:"group_ids"`
	Online       bool    `json:"online"`
}

// OnlineWindow is how recent traffic/session must be to count as online.
const OnlineWindow = 60

// EffectiveStatus computes the status from limits, expiry and overrides.
func EffectiveStatus(u *User, now int64) string {
	switch u.ForcedStatus {
	case StatusDisabled, StatusLimited, StatusExpired:
		return u.ForcedStatus
	}
	if u.OnHold && u.ActivatedAt == nil {
		return StatusOnHold
	}
	if u.ExpireAt != nil && now >= *u.ExpireAt {
		return StatusExpired
	}
	if u.DataLimit > 0 && u.UsedBytes >= u.DataLimit {
		return StatusLimited
	}
	return StatusActive
}

// Allowed reports whether the user may use the data plane. On-hold users are
// allowed: their first connection activates them.
func Allowed(status string) bool { return status == StatusActive || status == StatusOnHold }

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9_]{3,32}$`)

// ValidUsername enforces letters, digits and underscore (3-32).
func ValidUsername(u string) bool { return usernameRe.MatchString(u) }

// UserInput is the editable part of a user.
type UserInput struct {
	Username       string  `json:"username"`
	DataLimitGB    float64 `json:"data_limit_gb"` // 0 = unlimited
	ExpireAt       *int64  `json:"expire_at"`     // nil = never
	DeviceLimit    int     `json:"device_limit"`  // 0 = unlimited
	SpeedLimitMbps int     `json:"speed_limit_mbps"`
	// SpeedScope: "node" | "total"; "" = the panel's default for new users
	// on creation, unchanged on update
	SpeedScope string  `json:"speed_scope"`
	Note       string  `json:"note"`
	OnHold     bool    `json:"on_hold"`
	GroupIDs   []int64 `json:"group_ids"`
	// CreateGroup (create only, v1.1.0): also create a group named exactly
	// like the user and make the user its member, in the same transaction
	CreateGroup bool `json:"create_group"`
	// GroupName (create only, v1.2.0): with CreateGroup, the new group's
	// name ("" = the username). Created in the same transaction as the user
	// (an existing name is refused: nothing is created).
	GroupName string `json:"group_name"`
}

func (in *UserInput) validate(now int64) error {
	in.Username = strings.TrimSpace(in.Username)
	if !ValidUsername(in.Username) {
		return errf("نام کاربری باید ۳ تا ۳۲ کاراکتر و فقط شامل حروف انگلیسی، اعداد و _ باشد")
	}
	if in.DataLimitGB < 0 || in.DataLimitGB > 1e6 {
		return errf("حجم نامعتبر است")
	}
	if in.DeviceLimit < 0 || in.DeviceLimit > 1000 {
		return errf("محدودیت دستگاه نامعتبر است")
	}
	if in.SpeedLimitMbps < 0 || in.SpeedLimitMbps > 100000 {
		return errf("محدودیت سرعت نامعتبر است")
	}
	if in.SpeedScope != "" && in.SpeedScope != SpeedScopeNode && in.SpeedScope != SpeedScopeTotal {
		return errf("دامنه محدودیت سرعت نامعتبر است")
	}
	if len(in.Note) > 1000 {
		return errf("یادداشت بیش از حد طولانی است")
	}
	if in.OnHold && in.ExpireAt == nil {
		// "Start on first connection" without an expiry simply means no expiry.
		in.OnHold = false
	}
	return nil
}

func gbToBytes(gb float64) int64 { return int64(gb * float64(gib)) }

const userCols = `id,username,status,forced_status,data_limit,used_bytes,lifetime_bytes,expire_at,on_hold,on_hold_days,activated_at,device_limit,speed_limit_mbps,note,sub_token,uuid,secret,wg_private_key,wg_public_key,created_at,updated_at,last_online_at,speed_scope`

type scanner interface{ Scan(...any) error }

func (s *Store) scanUser(r scanner) (*User, error) {
	var u User
	var exp, act, lo sql.NullInt64
	var onHold int
	var secret, wgPriv string
	if err := r.Scan(&u.ID, &u.Username, &u.Status, &u.ForcedStatus, &u.DataLimit, &u.UsedBytes, &u.LifetimeBytes, &exp, &onHold, &u.OnHoldDays, &act,
		&u.DeviceLimit, &u.SpeedLimitMbps, &u.Note, &u.SubToken, &u.UUID, &secret, &wgPriv, &u.WGPublicKey, &u.CreatedAt, &u.UpdatedAt, &lo, &u.SpeedScope); err != nil {
		return nil, mapErr(err)
	}
	u.ExpireAt, u.ActivatedAt, u.LastOnlineAt = ptrInt(exp), ptrInt(act), ptrInt(lo)
	u.OnHold = onHold == 1
	u.Secret = s.open(secret)
	u.WGPrivateKey = s.open(wgPriv)
	u.Online = u.LastOnlineAt != nil && s.now()-*u.LastOnlineAt <= OnlineWindow
	return &u, nil
}

func (s *Store) checkGroups(ctx context.Context, q querier, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups WHERE id IN (`+placeholders(len(ids))+`)`, int64Args(ids)...).Scan(&n); err != nil {
		return err
	}
	if n != len(uniq(ids)) {
		return errf("گروه انتخاب‌شده وجود ندارد")
	}
	return nil
}

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func uniq(ids []int64) []int64 {
	seen := map[int64]bool{}
	out := []int64{}
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (s *Store) insertUser(ctx context.Context, tx *sql.Tx, in UserInput, createdBy int64) (int64, error) {
	now := s.now()
	u := &User{Username: in.Username, DataLimit: gbToBytes(in.DataLimitGB), ExpireAt: in.ExpireAt, OnHold: in.OnHold}
	onHoldDays := 0
	if in.OnHold && in.ExpireAt != nil {
		onHoldDays = int((*in.ExpireAt - now + 86399) / 86400)
		if onHoldDays < 1 {
			onHoldDays = 1
		}
		u.ExpireAt = nil
	}
	status := EffectiveStatus(u, now)
	wgPriv, wgPub := keys.WireGuardPair()
	// never reuse an id (migration 0006): nodes may still report usage for a
	// deleted user's id
	var next int64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(
		COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key='next_user_id'), 1),
		COALESCE((SELECT MAX(id) FROM users), 0) + 1)`).Scan(&next); err != nil {
		return 0, err
	}
	scope := in.SpeedScope
	if scope == "" {
		// read inside the transaction (SQLite: one connection; s.Setting
		// would wait for this transaction forever)
		var v string
		tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, SetSpeedScope).Scan(&v)
		scope = SpeedScopeTotal
		if v == SpeedScopeNode {
			scope = SpeedScopeNode
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO users(id,username,status,data_limit,expire_at,on_hold,on_hold_days,device_limit,speed_limit_mbps,note,sub_token,uuid,secret,wg_private_key,wg_public_key,created_at,updated_at,created_by,speed_scope)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		next, in.Username, status, u.DataLimit, nullInt(u.ExpireAt), boolInt(in.OnHold), onHoldDays, in.DeviceLimit, in.SpeedLimitMbps, in.Note,
		auth.RandomAlnum(24), keys.UUID(), s.seal(auth.RandomAlnum(20)), s.seal(wgPriv), wgPub, now, now, createdBy, scope)
	if err != nil {
		if mapErr(err) == ErrConflict {
			return 0, errf("نام کاربری %s قبلاً ثبت شده است", in.Username)
		}
		return 0, err
	}
	id, _ := res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES('next_user_id',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, fmt.Sprint(next+1)); err != nil {
		return 0, err
	}
	for _, g := range uniq(in.GroupIDs) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_groups(user_id,group_id) VALUES(?,?)`, id, g); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// CreateUser creates one user.
func (s *Store) CreateUser(ctx context.Context, in UserInput, createdBy int64) (*User, error) {
	if err := in.validate(s.now()); err != nil {
		return nil, err
	}
	var id int64
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkGroups(ctx, tx, in.GroupIDs); err != nil {
			return err
		}
		if in.CreateGroup {
			name := strings.TrimSpace(in.GroupName)
			if name == "" {
				name = in.Username
			}
			gi := GroupInput{Name: name}
			if err := gi.validate(); err != nil {
				return err
			}
			var n int
			tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups WHERE name=?`, name).Scan(&n)
			if n > 0 {
				return errf("گروهی با نام «%s» وجود دارد؛ نام دیگری انتخاب کنید یا کاربر را به همان گروه اضافه کنید", name)
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO groups(name,note,created_at) VALUES(?,?,?)`, name, "created with user "+in.Username, s.now())
			if err != nil {
				return mapErr(err)
			}
			gid, _ := res.LastInsertId()
			in.GroupIDs = append(append([]int64{}, in.GroupIDs...), gid)
		}
		var err error
		id, err = s.insertUser(ctx, tx, in, createdBy)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetUser(ctx, id)
}

// BulkInput describes group (batch) user creation.
type BulkInput struct {
	Prefix         string  `json:"prefix"`
	Count          int     `json:"count"`
	StartFrom      int     `json:"start_from"`
	DataLimitGB    float64 `json:"data_limit_gb"`
	ExpireAt       *int64  `json:"expire_at"`
	GroupIDs       []int64 `json:"group_ids"`
	DeviceLimit    int     `json:"device_limit"`
	SpeedLimitMbps int     `json:"speed_limit_mbps"`
	SpeedScope     string  `json:"speed_scope"`
	OnHold         bool    `json:"on_hold"`
	Note           string  `json:"note"`
}

// BulkCreateUsers creates prefix<start>..prefix<start+count-1> atomically:
// either every user is created or none (the error names the first conflict).
func (s *Store) BulkCreateUsers(ctx context.Context, in BulkInput, createdBy int64) ([]string, error) {
	if in.Count < 1 || in.Count > 1000 {
		return nil, errf("تعداد باید بین ۱ تا ۱۰۰۰ باشد")
	}
	if in.StartFrom < 0 {
		return nil, errf("مقدار «شروع از» نامعتبر است")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_]{1,24}$`).MatchString(in.Prefix) {
		return nil, errf("پیشوند فقط می‌تواند شامل حروف انگلیسی، اعداد و _ باشد")
	}
	names := make([]string, 0, in.Count)
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkGroups(ctx, tx, in.GroupIDs); err != nil {
			return err
		}
		for i := 0; i < in.Count; i++ {
			ui := UserInput{Username: fmt.Sprintf("%s%d", in.Prefix, in.StartFrom+i), DataLimitGB: in.DataLimitGB, ExpireAt: in.ExpireAt,
				GroupIDs: in.GroupIDs, DeviceLimit: in.DeviceLimit, SpeedLimitMbps: in.SpeedLimitMbps, SpeedScope: in.SpeedScope, OnHold: in.OnHold, Note: in.Note}
			if err := ui.validate(s.now()); err != nil {
				return err
			}
			if _, err := s.insertUser(ctx, tx, ui, createdBy); err != nil {
				return err
			}
			names = append(names, ui.Username)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return names, nil
}

// UpdateUser edits a user (same fields as creation).
func (s *Store) UpdateUser(ctx context.Context, id int64, in UserInput) (*User, error) {
	if err := in.validate(s.now()); err != nil {
		return nil, err
	}
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkGroups(ctx, tx, in.GroupIDs); err != nil {
			return err
		}
		u, err := s.scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
		if err != nil {
			return err
		}
		u.Username, u.DataLimit, u.DeviceLimit, u.SpeedLimitMbps, u.Note = in.Username, gbToBytes(in.DataLimitGB), in.DeviceLimit, in.SpeedLimitMbps, in.Note
		if in.SpeedScope != "" {
			u.SpeedScope = in.SpeedScope
		}
		now := s.now()
		if in.OnHold && u.ActivatedAt == nil {
			u.OnHold = true
			u.OnHoldDays = int((*in.ExpireAt - now + 86399) / 86400)
			if u.OnHoldDays < 1 {
				u.OnHoldDays = 1
			}
			u.ExpireAt = nil
		} else {
			u.OnHold = in.OnHold && u.ActivatedAt != nil
			u.ExpireAt = in.ExpireAt
			if !in.OnHold {
				u.OnHold, u.OnHoldDays = false, 0
			}
		}
		u.Status = EffectiveStatus(u, now)
		_, err = tx.ExecContext(ctx, `UPDATE users SET username=?,data_limit=?,expire_at=?,on_hold=?,on_hold_days=?,device_limit=?,speed_limit_mbps=?,note=?,status=?,updated_at=?,speed_scope=? WHERE id=?`,
			u.Username, u.DataLimit, nullInt(u.ExpireAt), boolInt(u.OnHold), u.OnHoldDays, u.DeviceLimit, u.SpeedLimitMbps, u.Note, u.Status, now, u.SpeedScope, id)
		if mapErr(err) == ErrConflict {
			return errf("نام کاربری %s قبلاً ثبت شده است", in.Username)
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_groups WHERE user_id=?`, id); err != nil {
			return err
		}
		for _, g := range uniq(in.GroupIDs) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_groups(user_id,group_id) VALUES(?,?)`, id, g); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.GetUser(ctx, id)
}

// GetUser loads a user with its groups.
func (s *Store) GetUser(ctx context.Context, id int64) (*User, error) {
	u, err := s.scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	return u, s.fillGroups(ctx, []*User{u})
}

// GetUserBySubToken loads a user by subscription token.
func (s *Store) GetUserBySubToken(ctx context.Context, tok string) (*User, error) {
	u, err := s.scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE sub_token=?`, tok))
	if err != nil {
		return nil, err
	}
	return u, s.fillGroups(ctx, []*User{u})
}

func (s *Store) fillGroups(ctx context.Context, us []*User) error {
	if len(us) == 0 {
		return nil
	}
	idx := map[int64]*User{}
	ids := make([]int64, 0, len(us))
	for _, u := range us {
		u.GroupIDs = []int64{}
		idx[u.ID] = u
		ids = append(ids, u.ID)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT user_id,group_id FROM user_groups WHERE user_id IN (`+placeholders(len(ids))+`) ORDER BY group_id`, int64Args(ids)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var uid, gid int64
		if err := rows.Scan(&uid, &gid); err != nil {
			return err
		}
		idx[uid].GroupIDs = append(idx[uid].GroupIDs, gid)
	}
	return rows.Err()
}

// UserFilter selects users for listing.
type UserFilter struct {
	Status  string // "" = all
	GroupID int64  // 0 = all groups, -1 = users without group
	Search  string
	Page    int
	PerPage int
}

func (f *UserFilter) where() (string, []any) {
	conds := []string{"1=1"}
	args := []any{}
	if f.Status != "" {
		conds = append(conds, "u.status=?")
		args = append(args, f.Status)
	}
	if f.GroupID > 0 {
		conds = append(conds, "EXISTS(SELECT 1 FROM user_groups g WHERE g.user_id=u.id AND g.group_id=?)")
		args = append(args, f.GroupID)
	} else if f.GroupID == -1 {
		conds = append(conds, "NOT EXISTS(SELECT 1 FROM user_groups g WHERE g.user_id=u.id)")
	}
	if q := strings.TrimSpace(f.Search); q != "" {
		conds = append(conds, "(u.username LIKE ? ESCAPE '\\' OR u.note LIKE ? ESCAPE '\\')")
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
		args = append(args, like, like)
	}
	return strings.Join(conds, " AND "), args
}

// UserPage is a paginated listing.
type UserPage struct {
	Users   []*User `json:"users"`
	Total   int     `json:"total"`
	Page    int     `json:"page"`
	PerPage int     `json:"per_page"`
}

// ListUsers returns a page of users (default 20 per page).
func (s *Store) ListUsers(ctx context.Context, f UserFilter) (*UserPage, error) {
	if f.PerPage <= 0 {
		f.PerPage = 20
	}
	if f.PerPage > 500 {
		f.PerPage = 500
	}
	if f.Page < 1 {
		f.Page = 1
	}
	where, args := f.where()
	p := &UserPage{Page: f.Page, PerPage: f.PerPage, Users: []*User{}}
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users u WHERE `+where, args...).Scan(&p.Total); err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+prefixCols("u.", userCols)+` FROM users u WHERE `+where+` ORDER BY u.id DESC LIMIT ? OFFSET ?`,
		append(args, f.PerPage, (f.Page-1)*f.PerPage)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		u, err := s.scanUser(rows)
		if err != nil {
			return nil, err
		}
		p.Users = append(p.Users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	return p, s.fillGroups(ctx, p.Users)
}

// MatchingUserIDs returns every id matching a filter (for "select all" bulk actions).
func (s *Store) MatchingUserIDs(ctx context.Context, f UserFilter) ([]int64, error) {
	where, args := f.where()
	return s.ids(ctx, `SELECT u.id FROM users u WHERE `+where, args...)
}

func (s *Store) ids(ctx context.Context, q string, args ...any) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func prefixCols(p, cols string) string {
	parts := strings.Split(cols, ",")
	for i := range parts {
		parts[i] = p + parts[i]
	}
	return strings.Join(parts, ",")
}

// StatusCounts returns user counts per status plus total and online.
type StatusCounts struct {
	Total    int            `json:"total"`
	Online   int            `json:"online"`
	Offline  int            `json:"offline"`
	ByStatus map[string]int `json:"by_status"`
}

// CountUsers returns status counts.
func (s *Store) CountUsers(ctx context.Context) (*StatusCounts, error) {
	c := &StatusCounts{ByStatus: map[string]int{}}
	for _, st := range AllStatuses {
		c.ByStatus[st] = 0
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT status, COUNT(*) FROM users GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		c.ByStatus[st] = n
		c.Total += n
	}
	rows.Close()
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE last_online_at>=?`, s.now()-OnlineWindow).Scan(&c.Online); err != nil {
		return nil, err
	}
	c.Offline = c.Total - c.Online
	return c, nil
}

// TopUsers returns the n users with the largest lifetime usage.
func (s *Store) TopUsers(ctx context.Context, n int) ([]*User, error) {
	return s.queryUsers(ctx, `SELECT `+userCols+` FROM users WHERE lifetime_bytes>0 ORDER BY lifetime_bytes DESC LIMIT ?`, n)
}

// ExpiringSoon returns users whose subscription ends within days.
func (s *Store) ExpiringSoon(ctx context.Context, days int) ([]*User, error) {
	now := s.now()
	return s.queryUsers(ctx, `SELECT `+userCols+` FROM users WHERE expire_at IS NOT NULL AND expire_at>? AND expire_at<=? AND status IN ('active','limited') ORDER BY expire_at ASC LIMIT 500`, now, now+int64(days)*86400)
}

// RecentUsers returns the n most recently created users.
func (s *Store) RecentUsers(ctx context.Context, n int, search string) ([]*User, error) {
	if search = strings.TrimSpace(search); search != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(search) + "%"
		return s.queryUsers(ctx, `SELECT `+userCols+` FROM users WHERE username LIKE ? ESCAPE '\' ORDER BY id DESC LIMIT ?`, like, n)
	}
	return s.queryUsers(ctx, `SELECT `+userCols+` FROM users ORDER BY id DESC LIMIT ?`, n)
}

func (s *Store) queryUsers(ctx context.Context, q string, args ...any) ([]*User, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := s.scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	return out, s.fillGroups(ctx, out)
}

// AllUsers returns every user (used by the state renderer).
func (s *Store) AllUsers(ctx context.Context) ([]*User, error) {
	return s.queryUsers(ctx, `SELECT `+userCols+` FROM users ORDER BY id`)
}

// SetForcedStatus applies an admin status change. "active" clears overrides,
// "on_hold" re-arms first-connection activation.
func (s *Store) SetForcedStatus(ctx context.Context, ids []int64, status string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	n := 0
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			u, err := s.scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
			if err == ErrNotFound {
				continue
			}
			if err != nil {
				return err
			}
			switch status {
			case StatusActive:
				u.ForcedStatus = ""
			case StatusDisabled, StatusLimited, StatusExpired:
				u.ForcedStatus = status
			case StatusOnHold:
				u.ForcedStatus = ""
				if !u.OnHold {
					days := 30
					if u.ExpireAt != nil {
						days = int((*u.ExpireAt - s.now() + 86399) / 86400)
						if days < 1 {
							days = 30
						}
					}
					u.OnHoldDays = days
				}
				u.OnHold, u.ActivatedAt, u.ExpireAt = true, nil, nil
			default:
				return errf("وضعیت نامعتبر: %s", status)
			}
			st := EffectiveStatus(u, s.now())
			if _, err := tx.ExecContext(ctx, `UPDATE users SET forced_status=?,on_hold=?,on_hold_days=?,activated_at=?,expire_at=?,status=?,updated_at=? WHERE id=?`,
				u.ForcedStatus, boolInt(u.OnHold), u.OnHoldDays, nullInt(u.ActivatedAt), nullInt(u.ExpireAt), st, s.now(), id); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// DeleteUsers deletes users.
func (s *Store) DeleteUsers(ctx context.Context, ids []int64) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var n int64
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		// dedicated IPs go back to the pool (after the nodes applied the
		// state without the user), never to another user directly
		if err := s.ReleaseUserIPs(ctx, tx, ids, "system"); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id IN (`+placeholders(len(ids))+`)`, int64Args(ids)...)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return int(n), err
}

// ResetUserCredentials rotates the subscription token and every protocol
// credential so all previously issued links stop working.
func (s *Store) ResetUserCredentials(ctx context.Context, id int64) (*User, error) {
	priv, pub := keys.WireGuardPair()
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET sub_token=?,uuid=?,secret=?,wg_private_key=?,wg_public_key=?,updated_at=? WHERE id=?`,
		auth.RandomAlnum(24), keys.UUID(), s.seal(auth.RandomAlnum(20)), s.seal(priv), pub, s.now(), id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	s.DB.ExecContext(ctx, `DELETE FROM sub_devices WHERE user_id=?`, id)
	if err := s.RotateUserDeviceCreds(ctx, id); err != nil {
		return nil, err
	}
	if err := s.rotateExternalTokens(ctx, id); err != nil {
		return nil, err
	}
	return s.GetUser(ctx, id)
}

// RefreshStatuses recomputes statuses (expiry over time) and returns ids whose
// data-plane permission changed.
// ExpireDue marks users whose expiry time has passed as expired and returns
// their ids. It only reads the few rows that are due, so it runs every poll
// cycle (≤ 5 s) instead of the full RefreshStatuses scan (found: expiry
// reached the nodes up to 30 s late).
func (s *Store) ExpireDue(ctx context.Context) ([]int64, error) {
	now := s.now()
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM users WHERE expire_at IS NOT NULL AND expire_at<=? AND status IN ('active','on_hold') AND forced_status=''`, now)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	var changed []int64
	for _, id := range ids {
		err := s.Tx(ctx, func(tx *sql.Tx) error {
			c, err := s.recomputeTx(ctx, tx, id, false)
			if c {
				changed = append(changed, id)
			}
			return err
		})
		if err != nil {
			return changed, err
		}
	}
	return changed, nil
}

func (s *Store) RefreshStatuses(ctx context.Context) ([]int64, error) {
	users, err := s.queryUsers(ctx, `SELECT `+userCols+` FROM users`)
	if err != nil {
		return nil, err
	}
	now := s.now()
	changed := []int64{}
	for _, u := range users {
		st := EffectiveStatus(u, now)
		if st != u.Status {
			// only if the user is unchanged since it was read: an admin who
			// extended the user meanwhile must not be overwritten with a
			// status computed from the old values
			r, err := s.DB.ExecContext(ctx, `UPDATE users SET status=? WHERE id=? AND status=? AND updated_at=?`, st, u.ID, u.Status, u.UpdatedAt)
			if err != nil {
				return nil, err
			}
			if n, _ := r.RowsAffected(); n == 0 {
				continue // changed meanwhile: the next pass decides
			}
			if Allowed(st) != Allowed(u.Status) {
				changed = append(changed, u.ID)
			}
		}
	}
	return changed, nil
}

// SpeedLimits returns user id -> speed limit (Mbps) of every limited user.
func (s *Store) SpeedLimits(ctx context.Context) (map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, speed_limit_mbps FROM users WHERE speed_limit_mbps > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var l int
		if err := rows.Scan(&id, &l); err != nil {
			return nil, err
		}
		out[id] = l
	}
	return out, rows.Err()
}

// Speed limit scopes (users.speed_scope).
const (
	SpeedScopeNode  = "node"
	SpeedScopeTotal = "total"
)

// DefaultSpeedScope is the scope new users get (setting SetSpeedScope).
func (s *Store) DefaultSpeedScope(ctx context.Context) string {
	if v := s.Setting(ctx, SetSpeedScope); v == SpeedScopeNode {
		return v
	}
	return SpeedScopeTotal
}

// SharedSpeed reports whether u's speed limit is one limit across all nodes.
// An empty scope (a row written by an older panel after a rollback and
// roll-forward) follows the panel's default.
func (s *Store) SharedSpeed(ctx context.Context, u *User) bool {
	if u.SpeedScope == SpeedScopeNode || u.SpeedScope == SpeedScopeTotal {
		return u.SpeedScope == SpeedScopeTotal
	}
	return s.DefaultSpeedScope(ctx) == SpeedScopeTotal
}

// SharedSpeedUsers returns the users with a speed limit whose scope is total.
func (s *Store) SharedSpeedUsers(ctx context.Context) (map[int64]bool, error) {
	def := s.DefaultSpeedScope(ctx)
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM users WHERE speed_limit_mbps > 0 AND (speed_scope = 'total' OR (speed_scope NOT IN ('node','total') AND ? = 'total'))`, def)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
