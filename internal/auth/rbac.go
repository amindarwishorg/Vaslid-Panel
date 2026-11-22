package auth

import (
	"encoding/json"
	"fmt"
)

// Permission is one section of the panel an admin may manage.
type Permission string

const (
	PermUsers    Permission = "users"
	PermHosts    Permission = "hosts"
	PermNodes    Permission = "nodes"
	PermCores    Permission = "cores"
	PermGroups   Permission = "groups"
	PermSettings Permission = "settings"
)

// AllPermissions lists every assignable permission.
var AllPermissions = []Permission{PermUsers, PermHosts, PermNodes, PermCores, PermGroups, PermSettings}

// Principal is the authenticated caller of a request.
type Principal struct {
	AdminID  int64
	Username string
	Owner    bool // owner (and API keys) hold every permission
	APIKey   bool
	Perms    map[Permission]bool
}

// Can reports whether the principal holds p.
func (p *Principal) Can(perm Permission) bool {
	if p == nil {
		return false
	}
	return p.Owner || p.Perms[perm]
}

// ParsePermissions decodes and validates a JSON permission list.
func ParsePermissions(js string) (map[Permission]bool, error) {
	var list []Permission
	if js == "" {
		js = "[]"
	}
	if err := json.Unmarshal([]byte(js), &list); err != nil {
		return nil, err
	}
	return ValidatePermissions(list)
}

// ValidatePermissions rejects unknown permissions.
func ValidatePermissions(list []Permission) (map[Permission]bool, error) {
	out := map[Permission]bool{}
	for _, p := range list {
		known := false
		for _, a := range AllPermissions {
			if a == p {
				known = true
			}
		}
		if !known {
			return nil, fmt.Errorf("unknown permission %q", p)
		}
		out[p] = true
	}
	return out, nil
}

// EncodePermissions serialises a permission set in canonical order.
func EncodePermissions(m map[Permission]bool) string {
	list := []Permission{}
	for _, p := range AllPermissions {
		if m[p] {
			list = append(list, p)
		}
	}
	b, _ := json.Marshal(list)
	return string(b)
}
