package store

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// SubDomainGrace is how long a replaced subscription domain keeps being
// served (certificate, App API, subscription pages; never the admin API).
const SubDomainGrace = 30 * 24 * time.Hour

func (s *Store) prevSubDomains(ctx context.Context) map[string]int64 {
	m := map[string]int64{}
	json.Unmarshal([]byte(s.Setting(ctx, SetSubDomainPrev)), &m)
	return m
}

// PrevSubDomains lists the replaced subscription domains still in their
// grace period.
func (s *Store) PrevSubDomains(ctx context.Context) []string {
	now := s.now()
	out := []string{}
	for d, until := range s.prevSubDomains(ctx) {
		if until > now {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// NoteSubDomainChange records a replaced subscription domain (not the panel
// domain, which stays served anyway) for the grace period; a domain set
// again leaves the list, expired ones are dropped.
func (s *Store) NoteSubDomainChange(ctx context.Context, old, cur, panelDomain string) error {
	old, cur, panelDomain = strings.ToLower(old), strings.ToLower(cur), strings.ToLower(panelDomain)
	m := s.prevSubDomains(ctx)
	now := s.now()
	for d, until := range m {
		if until <= now || d == cur || d == panelDomain {
			delete(m, d)
		}
	}
	if old != "" && old != cur && old != panelDomain {
		m[old] = now + int64(SubDomainGrace/time.Second)
	}
	b, _ := json.Marshal(m)
	return s.SetSetting(ctx, SetSubDomainPrev, string(b))
}
