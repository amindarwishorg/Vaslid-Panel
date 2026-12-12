package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// AppliedDigest (agent GET /v1/applied) summarizes the state a node applied
// last without any secret: per user a digest of its credentials on the node,
// and the owner of every dedicated address. A panel restored from a backup
// compares it with its own state before it pushes anything (post-restore
// review): users revoked or whose credentials were reset after the backup,
// and dedicated IPs that changed owner, are held for the admin.
type AppliedDigest struct {
	Revision   int64            `json:"revision"`
	AppliedAt  int64            `json:"applied_at"` // unix time of that apply (0 = unknown)
	Users      map[int64]string `json:"users"`
	PoolOwners map[string]int64 `json:"pool_owners"`
	// PoolAccess (v1.1.0): "selected:<sorted ids>" / "public" per shared
	// address (absent from older agents)
	PoolAccess map[string]string `json:"pool_access,omitempty"`
}

// UserDigests returns, per user served by st, the sha256 of its credentials
// in st (every protocol, sorted). Equal states give equal digests. App device
// credentials (W-16) are left out: they are the devices', a restore replaces
// them on purpose, and a revoked device is not a link reset of its user.
func UserDigests(st *NodeState) map[int64]string {
	parts := map[int64][]string{}
	add := func(uid int64, kind, v string) {
		if uid > 0 {
			parts[uid] = append(parts[uid], kind+"="+v)
		}
	}
	if st == nil {
		return map[int64]string{}
	}
	if st.Xray != nil {
		for _, ib := range st.Xray.Inbounds {
			for _, u := range ib.Users {
				if u.Device > 0 {
					continue // app device credentials: see below
				}
				add(u.UserID, "x", u.UUID+"|"+u.Password)
			}
		}
	}
	for _, w := range st.WireGuard {
		for _, p := range w.Peers {
			if p.Device > 0 {
				continue
			}
			add(p.UserID, "wg", p.PublicKey)
		}
	}
	for _, h := range st.Hysteria2 {
		for _, u := range h.Users {
			if u.Device > 0 {
				continue
			}
			add(u.UserID, "hy", u.Password)
		}
	}
	pass := func(kind string, us []PassUser) {
		for _, u := range us {
			if u.Device > 0 {
				continue
			}
			add(u.UserID, kind, u.Name+"|"+u.Password)
		}
	}
	if s := st.StrongSwan; s != nil {
		if s.IKEv2 != nil {
			pass("ike", s.IKEv2.Users)
		}
		if s.XAuth != nil {
			pass("xauth", s.XAuth.Users)
		}
		if s.L2TP != nil {
			pass("l2tp", s.L2TP.Users)
		}
	}
	if st.PPTP != nil {
		pass("pptp", st.PPTP.Users)
	}
	out := make(map[int64]string, len(parts))
	for uid, p := range parts {
		sort.Strings(p)
		h := sha256.Sum256([]byte(strings.Join(uniqSorted(p), "\n")))
		out[uid] = hex.EncodeToString(h[:])
	}
	return out
}

func uniqSorted(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// PoolOwners returns the owner of every dedicated address in st.
func PoolOwners(st *NodeState) map[string]int64 {
	out := map[string]int64{}
	if st == nil || st.IPPool == nil {
		return out
	}
	for _, ip := range st.IPPool.IPs {
		out[ip.LocalIP] = ip.Owner
	}
	return out
}

// PoolAccess returns the access of every selected/public address in st.
func PoolAccess(st *NodeState) map[string]string {
	out := map[string]string{}
	if st == nil || st.IPPool == nil {
		return out
	}
	for _, ip := range st.IPPool.IPs {
		if !ip.Shared() {
			continue
		}
		v := ip.Access
		if ip.Access == "selected" {
			ids := append([]int64{}, ip.Users...)
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
			v += ":" + fmt.Sprint(ids)
		}
		out[ip.LocalIP] = v
	}
	return out
}
