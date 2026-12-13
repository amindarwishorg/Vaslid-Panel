package store

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// IP sync (v1.1.0): the node reports every IPv4 address it has (and, on
// AWS, the public address associated with each private one); the panel
// brings its pool in line without ever losing what the admin entered:
//   - a new address is added (source "sync", status available, nobody may
//     use it until the admin decides);
//   - a known address is refreshed (interface, last seen); fields the admin
//     filled are never overwritten, empty ones are filled;
//   - an address the node no longer has is marked missing (missing_since,
//     an event); the row, its history and its owner stay;
//   - one row per local address and per public address (unique indexes):
//     a sync can never create a duplicate.

// ifaceRe: a Linux interface name (IFNAMSIZ 16).
var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)

// SyncAddr is one address the node reported.
type SyncAddr struct {
	LocalIP  string
	PublicIP string
	Iface    string
	Primary  bool // the node's main address
	Provider string
	ENI      string
	Instance string
	Region   string
}

// IPSyncResult summarizes a sync.
type IPSyncResult struct {
	Added     []string `json:"added"`
	Updated   []string `json:"updated"`
	Missing   []string `json:"missing"`
	Back      []string `json:"back"`
	Unchanged int      `json:"unchanged"`
	Skipped   []string `json:"skipped"` // reported but not usable (reason)
	Errors    []string `json:"errors"`
	SyncedAt  int64    `json:"synced_at"`
}

func isPublicV4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() &&
		!(ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64) // 100.64.0.0/10
}

// syncKind: the kind of a newly found address.
func syncKind(a SyncAddr) string {
	switch {
	case a.Primary:
		return "primary"
	case a.Provider == "aws" && a.PublicIP != a.LocalIP:
		return "elastic"
	case a.Provider == "hetzner":
		return "floating"
	default:
		return "secondary"
	}
}

// SyncNodeIPs applies a node's report to its pool.
func (s *Store) SyncNodeIPs(ctx context.Context, nodeID int64, found []SyncAddr, actor string) (*IPSyncResult, error) {
	res := &IPSyncResult{Added: []string{}, Updated: []string{}, Missing: []string{}, Back: []string{}, Skipped: []string{}, Errors: []string{}}
	known, err := s.ListNodeIPs(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	byLocal := map[string]*NodeIP{}
	for _, ip := range known {
		byLocal[ip.LocalIP] = ip
	}
	seen := map[string]bool{}
	found = append([]SyncAddr(nil), found...) // never reorder the caller's slice
	sort.Slice(found, func(i, j int) bool { return found[i].LocalIP < found[j].LocalIP })
	now := s.now()
	for _, a := range found {
		a.LocalIP = ValidIPv4(a.LocalIP)
		if !ifaceRe.MatchString(a.Iface) {
			a.Iface = "" // reported by the agent: only an interface name is stored
		}
		if a.LocalIP == "" {
			continue
		}
		seen[a.LocalIP] = true
		if a.PublicIP == "" && isPublicV4(a.LocalIP) {
			a.PublicIP = a.LocalIP // directly attached public address
		}
		a.PublicIP = ValidIPv4(a.PublicIP)
		if ip := byLocal[a.LocalIP]; ip != nil {
			changed, back, err := s.refreshSynced(ctx, ip, a, actor, now)
			switch {
			case err != nil:
				res.Errors = append(res.Errors, a.LocalIP+": "+err.Error())
			case back:
				res.Back = append(res.Back, ip.PublicIP)
			case changed:
				res.Updated = append(res.Updated, ip.PublicIP)
			default:
				res.Unchanged++
			}
			continue
		}
		if a.PublicIP == "" {
			res.Skipped = append(res.Skipped, a.LocalIP+": no public address (private address without an Elastic/public IP)")
			continue
		}
		in := NodeIPInput{PublicIP: a.PublicIP, LocalIP: a.LocalIP, Provider: a.Provider, Kind: syncKind(a), Region: a.Region,
			AWSInstanceID: a.Instance, AWSENIID: a.ENI, Source: "sync", Iface: a.Iface}
		if in.Provider == "" {
			in.Provider = "other"
		}
		if !awsIDRe.MatchString(in.AWSInstanceID) {
			in.AWSInstanceID = ""
		}
		if !awsIDRe.MatchString(in.AWSENIID) {
			in.AWSENIID = ""
		}
		if !regionRe.MatchString(in.Region) {
			in.Region = ""
		}
		if _, err := s.AddNodeIP(ctx, nodeID, in, actor); err != nil {
			res.Errors = append(res.Errors, a.PublicIP+": "+err.Error())
			continue
		}
		res.Added = append(res.Added, a.PublicIP)
	}
	for _, ip := range known {
		if seen[ip.LocalIP] || ip.MissingSince != nil {
			continue
		}
		err := s.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE node_ips SET missing_since=?,updated_at=? WHERE id=?`, now, now, ip.ID); err != nil {
				return err
			}
			return ipEvent(ctx, tx, now, ip.ID, nodeID, actor, "sync_missing", ip.LocalIP+" not on the node")
		})
		if err != nil {
			res.Errors = append(res.Errors, ip.PublicIP+": "+err.Error())
			continue
		}
		res.Missing = append(res.Missing, ip.PublicIP)
	}
	msg := strings.Join(res.Errors, "; ")
	if len(msg) > 900 {
		msg = msg[:900] + "…"
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE nodes SET ip_synced_at=?,ip_sync_error=? WHERE id=?`, now, msg, nodeID); err != nil {
		return nil, err
	}
	res.SyncedAt = now
	return res, nil
}

// refreshSynced updates a known address from a report: interface and last
// seen always; provider metadata only where empty; the public address only
// on a row the sync created that nobody uses (an Elastic IP re-associated
// to the private address). Anything else that differs is an event for the
// admin, never a silent change of a user's address.
func (s *Store) refreshSynced(ctx context.Context, ip *NodeIP, a SyncAddr, actor string, now int64) (changed, back bool, err error) {
	err = s.Tx(ctx, func(tx *sql.Tx) error {
		set := []string{"iface=?", "last_seen_at=?"}
		args := []any{a.Iface, now}
		if ip.MissingSince != nil {
			set = append(set, "missing_since=NULL")
			back = true
			if err := ipEvent(ctx, tx, now, ip.ID, ip.NodeID, actor, "sync_back", ip.LocalIP+" on the node again"); err != nil {
				return err
			}
		}
		fill := func(col, cur, v string, ok bool) {
			if cur == "" && v != "" && ok {
				set = append(set, col+"=?")
				args = append(args, v)
				changed = true
			}
		}
		fill("aws_eni_id", ip.AWSENIID, a.ENI, awsIDRe.MatchString(a.ENI))
		fill("aws_instance_id", ip.AWSInstanceID, a.Instance, awsIDRe.MatchString(a.Instance))
		fill("region", ip.Region, a.Region, regionRe.MatchString(a.Region))
		if a.PublicIP != "" && a.PublicIP != ip.PublicIP {
			unused := ip.Source == "sync" && (ip.Status == IPAvailable || ip.Status == IPReserved) && len(ip.CoreIDs) == 0 && len(ip.HostIDs) == 0 && !ip.IsMain()
			if ip.IsMain() {
				// the node's own (provider-assigned) address changed, e.g.
				// an AWS stop/start: it is what the node sends from now, so
				// the pool follows it (location looked up again unless set
				// by hand); with an owner or selected users the change is
				// also flagged, as their address is now another one
				set = append(set, "public_ip=?", "geo=CASE WHEN geo<>'' AND json_extract(geo,'$.manual') IS 1 THEN geo ELSE '' END")
				args = append(args, a.PublicIP)
				changed = true
				if ip.OwnerUserID != nil || len(ip.UserIDs) > 0 {
					set = append(set, "last_error=?")
					args = append(args, fmt.Sprintf("the node's main public address changed from %s to %s (provider); its users now use the new address", ip.PublicIP, a.PublicIP))
				} else if strings.Contains(ip.LastError, "reports public address") {
					set = append(set, "last_error=''")
				}
				if err := ipEvent(ctx, tx, now, ip.ID, ip.NodeID, actor, "sync_public", ip.PublicIP+" -> "+a.PublicIP+" (main address)"); err != nil {
					return err
				}
				// v1.7.0 (F-170-06): names the IP wizard made from the old
				// address ("ip-54-67-159-216-wireguard") follow it; names
				// the admin chose stay
				if err := renameAutoNames(ctx, tx, ip.PublicIP, a.PublicIP); err != nil {
					return err
				}
			} else if unused {
				set = append(set, "public_ip=?")
				args = append(args, a.PublicIP)
				changed = true
				if err := ipEvent(ctx, tx, now, ip.ID, ip.NodeID, actor, "sync_public", ip.PublicIP+" -> "+a.PublicIP); err != nil {
					return err
				}
			} else if !strings.Contains(ip.LastError, a.PublicIP) {
				set = append(set, "last_error=?")
				args = append(args, fmt.Sprintf("the node reports public address %s for %s (registered: %s); check the provider", a.PublicIP, ip.LocalIP, ip.PublicIP))
				changed = true
				if err := ipEvent(ctx, tx, now, ip.ID, ip.NodeID, actor, "sync_mismatch", "reported "+a.PublicIP); err != nil {
					return err
				}
			}
		}
		if changed || back {
			set = append(set, "updated_at=?")
			args = append(args, now)
		}
		_, err := tx.ExecContext(ctx, `UPDATE node_ips SET `+strings.Join(set, ",")+` WHERE id=?`, append(args, ip.ID)...)
		if mapErr(err) == ErrConflict {
			return errf("آدرس عمومی %s قبلاً برای IP دیگری ثبت شده است", a.PublicIP)
		}
		return err
	})
	return
}

// NodeIPSyncState: when the node's IPs were last synced and the errors.
func (s *Store) NodeIPSyncState(ctx context.Context, nodeID int64) (*int64, string) {
	var at sql.NullInt64
	var msg string
	s.DB.QueryRowContext(ctx, `SELECT ip_synced_at,ip_sync_error FROM nodes WHERE id=?`, nodeID).Scan(&at, &msg)
	return ptrInt(at), msg
}

// AutoNamePrefix is the prefix the IP wizard gives cores and hosts of an
// address without an owner ("ip-203-0-113-7-").
func AutoNamePrefix(ip string) string { return "ip-" + strings.ReplaceAll(ip, ".", "-") + "-" }

// renameAutoNames moves the auto-generated core names and host remarks of
// oldIP to newIP (a core name already taken keeps the old one). SQLite
// length/substr count characters: " · " is 3.
func renameAutoNames(ctx context.Context, tx *sql.Tx, oldIP, newIP string) error {
	if ValidIPv4(oldIP) == "" || ValidIPv4(newIP) == "" {
		return nil
	}
	o, n := AutoNamePrefix(oldIP), AutoNamePrefix(newIP)
	if _, err := tx.ExecContext(ctx, `UPDATE OR IGNORE cores SET name=?||substr(name,?) WHERE substr(name,1,?)=?`, n, len(o)+1, len(o), o); err != nil {
		return err
	}
	// host remarks are "<node> · <core name>[ · <address>]"
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET remark=replace(remark,?,?) WHERE instr(remark,?)>0`, o, n, o); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE hosts SET remark=substr(remark,1,length(remark)-?)||? WHERE substr(remark,-?)=?`,
		utf8.RuneCountInString(" · "+oldIP), " · "+newIP, utf8.RuneCountInString(" · "+oldIP), " · "+oldIP)
	return err
}
