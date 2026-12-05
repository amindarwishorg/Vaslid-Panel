package store

import (
	"context"
	"encoding/json"
	"math"
	"strings"
)

// IPGeo is the approximate location of a pool IP (v1.3.0).
type IPGeo struct {
	Country     string  `json:"country,omitempty"`
	CountryCode string  `json:"country_code,omitempty"`
	Region      string  `json:"region,omitempty"`
	City        string  `json:"city,omitempty"`
	Postal      string  `json:"postal,omitempty"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	AccuracyKm  float64 `json:"accuracy_km,omitempty"`
	Source      string  `json:"source,omitempty"` // lookup service or "manual"
	At          int64   `json:"at,omitempty"`
	Manual      bool    `json:"manual,omitempty"`
}

// Valid reports usable coordinates.
func (g *IPGeo) Valid() bool {
	return g != nil && !math.IsNaN(g.Lat) && !math.IsNaN(g.Lon) && g.Lat >= -90 && g.Lat <= 90 && g.Lon >= -180 && g.Lon <= 180 && (g.Lat != 0 || g.Lon != 0)
}

func (g *IPGeo) clean() {
	for _, p := range []*string{&g.Country, &g.CountryCode, &g.Region, &g.City, &g.Postal, &g.Source} {
		*p = clipText(strings.TrimSpace(*p), 80)
	}
	if g.AccuracyKm < 0 || g.AccuracyKm > 5000 || math.IsNaN(g.AccuracyKm) {
		g.AccuracyKm = 0
	}
}

// IPGeo returns the stored location of a pool IP (nil = unknown).
func (s *Store) IPGeo(ctx context.Context, ip string) *IPGeo {
	var raw string
	if s.DB.QueryRowContext(ctx, `SELECT geo FROM node_ips WHERE public_ip=? AND geo<>'' ORDER BY id LIMIT 1`, ip).Scan(&raw) != nil {
		return nil
	}
	g := &IPGeo{}
	if json.Unmarshal([]byte(raw), g) != nil || !g.Valid() {
		return nil
	}
	return g
}

// SetIPGeo stores a location for a pool IP row. A lookup never overwrites
// a manual entry (manual=false while the stored one is manual).
func (s *Store) SetIPGeo(ctx context.Context, id int64, g *IPGeo) error {
	if g == nil {
		_, err := s.DB.ExecContext(ctx, `UPDATE node_ips SET geo='' WHERE id=?`, id)
		return err
	}
	if !g.Valid() {
		return &ValidationError{Msg: "مختصات نامعتبر است"}
	}
	g.clean()
	if g.At == 0 {
		g.At = s.now()
	}
	b, _ := json.Marshal(g)
	q := `UPDATE node_ips SET geo=? WHERE id=?`
	if !g.Manual {
		q += ` AND (geo='' OR json_extract(geo,'$.manual') IS NOT 1)`
	}
	_, err := s.DB.ExecContext(ctx, q, string(b), id)
	return err
}

// UserUpDown returns a user's recorded upload and download (all time).
func (s *Store) UserUpDown(ctx context.Context, uid int64) (up, down int64) {
	s.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM usage_daily WHERE user_id=?`, uid).Scan(&up, &down)
	return
}
