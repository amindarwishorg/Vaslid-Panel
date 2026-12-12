package nodes

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Automatic location of the nodes' public addresses (v1.4.0, plan E5 /
// W-28). Every public IP of every node's pool gets an approximate location:
// an IP-geolocation lookup first (what services infer from the exit IP —
// the app's mock location must agree with it), the provider's data centre
// (Hetzner location, AWS region) when no lookup answered, and an
// administrator's manual entry always wins (never overwritten). Lookups are
// cached per IP for geoTTL; a failed refresh keeps the stale location. Only
// node addresses are ever looked up — never users' addresses. Network
// lookups are off with the GeoIP setting (the provider table still applies).

const (
	geoTTL   = 30 * 24 * time.Hour
	geoRetry = 6 * time.Hour // after a failed lookup, or over a provider fallback
	geoBatch = 20            // lookups per pass (free service limits)
	geoEvery = 10 * time.Minute
)

func (m *Manager) geoLoop(ctx context.Context) {
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.RefreshIPGeo(ctx, false)
			t.Reset(geoEvery)
		}
	}
}

// RefreshIPGeo looks up the locations that are missing, stale or a provider
// fallback; force: every non-manual address now (administrator's refresh).
// It returns the number of addresses updated.
func (m *Manager) RefreshIPGeo(ctx context.Context, force bool) int {
	enabled := m.S.Setting(ctx, store.SetGeoIP) == "1" && m.GeoURL != ""
	ns, err := m.S.ListNodes(ctx)
	if err != nil {
		return 0
	}
	now := time.Now()
	budget, updated := geoBatch, 0
	for _, n := range ns {
		ips, err := m.S.ListNodeIPs(ctx, n.ID)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if !geoPublic(ip.PublicIP) || (ip.Geo != nil && ip.Geo.Manual) {
				continue
			}
			fallback := ip.Geo != nil && strings.HasPrefix(ip.Geo.Source, "provider")
			due := force || ip.Geo == nil || now.Sub(time.Unix(ip.Geo.At, 0)) >= geoTTL || (fallback && enabled)
			if !due {
				continue
			}
			m.mu.Lock()
			failed, ok := m.geoFail[ip.PublicIP]
			m.mu.Unlock()
			if ok && !force && now.Sub(failed) < geoRetry && ip.Geo != nil {
				continue
			}
			var g *store.IPGeo
			var isp string
			if enabled && budget > 0 {
				budget--
				g, isp = m.lookupGeo(ctx, ip.PublicIP)
			}
			if g == nil {
				m.mu.Lock()
				if m.geoFail == nil {
					m.geoFail = map[string]time.Time{}
				}
				m.geoFail[ip.PublicIP] = now
				m.mu.Unlock()
				if ip.Geo != nil {
					continue // keep the stale location
				}
				if g = ProviderGeo(ip.Provider, ip.Region); g == nil {
					continue
				}
			}
			if m.S.SetIPGeo(ctx, ip.ID, g) == nil {
				updated++
				if ip.IsMain() && g.CountryCode != "" {
					m.S.SetNodeGeo(ctx, n.ID, g.Country, g.CountryCode, firstNonEmpty(isp, n.Provider))
				}
			}
		}
	}
	return updated
}

// geoNoLookup: ranges that are never a node's real public address
// (CGNAT, benchmarking, documentation): nothing to look up
var geoNoLookup = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func geoPublic(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil || p.To4() == nil || !p.IsGlobalUnicast() || p.IsPrivate() || p.IsLoopback() {
		return false
	}
	for _, n := range geoNoLookup {
		if n.Contains(p) {
			return false
		}
	}
	return true
}

// lookupGeo asks the lookup services in order (ipwho.is, ipapi.co).
func (m *Manager) lookupGeo(ctx context.Context, ip string) (*store.IPGeo, string) {
	if g, isp := m.geoQuery(ctx, m.GeoURL+url.PathEscape(ip), parseIPWho); g != nil {
		return g, isp
	}
	if m.GeoURL2 != "" {
		return m.geoQuery(ctx, strings.ReplaceAll(m.GeoURL2, "{ip}", url.PathEscape(ip)), parseIPAPI)
	}
	return nil, ""
}

func (m *Manager) geoQuery(ctx context.Context, u string, parse func([]byte) (*store.IPGeo, string)) (*store.IPGeo, string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, ""
	}
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, ""
	}
	g, isp := parse(b)
	if g == nil || !g.Valid() {
		return nil, ""
	}
	g.At = time.Now().Unix()
	return g, isp
}

func parseIPWho(b []byte) (*store.IPGeo, string) {
	var r struct {
		Success     bool    `json:"success"`
		Country     string  `json:"country"`
		CountryCode string  `json:"country_code"`
		Region      string  `json:"region"`
		City        string  `json:"city"`
		Postal      string  `json:"postal"`
		Lat         float64 `json:"latitude"`
		Lon         float64 `json:"longitude"`
		Connection  struct {
			ISP string `json:"isp"`
			Org string `json:"org"`
		} `json:"connection"`
	}
	if json.Unmarshal(b, &r) != nil || !r.Success {
		return nil, ""
	}
	return &store.IPGeo{Country: r.Country, CountryCode: strings.ToUpper(r.CountryCode), Region: r.Region, City: r.City,
		Postal: r.Postal, Lat: r.Lat, Lon: r.Lon, AccuracyKm: 25, Source: "ipwho.is"}, firstNonEmpty(r.Connection.ISP, r.Connection.Org)
}

func parseIPAPI(b []byte) (*store.IPGeo, string) {
	var r struct {
		Error       bool    `json:"error"`
		Country     string  `json:"country_name"`
		CountryCode string  `json:"country_code"`
		Region      string  `json:"region"`
		City        string  `json:"city"`
		Postal      string  `json:"postal"`
		Lat         float64 `json:"latitude"`
		Lon         float64 `json:"longitude"`
		Org         string  `json:"org"`
	}
	if json.Unmarshal(b, &r) != nil || r.Error {
		return nil, ""
	}
	return &store.IPGeo{Country: r.Country, CountryCode: strings.ToUpper(r.CountryCode), Region: r.Region, City: r.City,
		Postal: r.Postal, Lat: r.Lat, Lon: r.Lon, AccuracyKm: 25, Source: "ipapi.co"}, r.Org
}

type dcLoc struct {
	city, country, code string
	lat, lon            float64
}

// providerDC: data-centre locations of the providers' location / region
// names stored on pool IPs (Hetzner home location, AWS region).
var providerDC = map[string]dcLoc{
	"hetzner/fsn1":       {"Falkenstein", "Germany", "DE", 50.4779, 12.3713},
	"hetzner/nbg1":       {"Nuremberg", "Germany", "DE", 49.4521, 11.0767},
	"hetzner/hel1":       {"Helsinki", "Finland", "FI", 60.1699, 24.9384},
	"hetzner/ash":        {"Ashburn", "United States", "US", 39.0438, -77.4874},
	"hetzner/hil":        {"Hillsboro", "United States", "US", 45.5229, -122.9898},
	"hetzner/sin":        {"Singapore", "Singapore", "SG", 1.3521, 103.8198},
	"aws/eu-north-1":     {"Stockholm", "Sweden", "SE", 59.3293, 18.0686},
	"aws/eu-central-1":   {"Frankfurt", "Germany", "DE", 50.1109, 8.6821},
	"aws/eu-central-2":   {"Zurich", "Switzerland", "CH", 47.3769, 8.5417},
	"aws/eu-west-1":      {"Dublin", "Ireland", "IE", 53.3498, -6.2603},
	"aws/eu-west-2":      {"London", "United Kingdom", "GB", 51.5072, -0.1276},
	"aws/eu-west-3":      {"Paris", "France", "FR", 48.8566, 2.3522},
	"aws/eu-south-1":     {"Milan", "Italy", "IT", 45.4642, 9.19},
	"aws/us-east-1":      {"Ashburn", "United States", "US", 39.0438, -77.4874},
	"aws/us-east-2":      {"Columbus", "United States", "US", 39.9612, -82.9988},
	"aws/us-west-1":      {"San Francisco", "United States", "US", 37.7749, -122.4194},
	"aws/us-west-2":      {"Boardman", "United States", "US", 45.8399, -119.7006},
	"aws/ca-central-1":   {"Montreal", "Canada", "CA", 45.5019, -73.5674},
	"aws/ap-south-1":     {"Mumbai", "India", "IN", 19.076, 72.8777},
	"aws/ap-northeast-1": {"Tokyo", "Japan", "JP", 35.6762, 139.6503},
	"aws/ap-southeast-1": {"Singapore", "Singapore", "SG", 1.3521, 103.8198},
	"aws/me-central-1":   {"Dubai", "United Arab Emirates", "AE", 25.2048, 55.2708},
	"aws/me-south-1":     {"Manama", "Bahrain", "BH", 26.0667, 50.5577},
}

// ProviderGeo returns the data-centre location of a provider's location or
// region name (nil when unknown).
func ProviderGeo(provider, region string) *store.IPGeo {
	d, ok := providerDC[strings.ToLower(provider)+"/"+strings.ToLower(strings.TrimSpace(region))]
	if !ok {
		return nil
	}
	return &store.IPGeo{Country: d.country, CountryCode: d.code, City: d.city, Lat: d.lat, Lon: d.lon,
		AccuracyKm: 50, Source: "provider:" + strings.ToLower(provider), At: time.Now().Unix()}
}
