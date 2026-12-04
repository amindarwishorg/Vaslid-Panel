// Package hcloud reads Floating IPs and servers from the Hetzner Cloud API
// (v1.3.0, §19). Read only: the panel never assigns, creates or deletes
// anything at Hetzner; a token with "Read" permission is enough and
// recommended. The token is sealed in the panel database and sent only to
// api.hetzner.cloud over TLS.
package hcloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBase is the API endpoint (tests point the client elsewhere).
const DefaultBase = "https://api.hetzner.cloud/v1"

// Client is a minimal read-only API client.
type Client struct {
	Token string
	Base  string
	HTTP  *http.Client
}

// FloatingIP is the part of a Floating IP the panel uses.
type FloatingIP struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	IP           string `json:"ip"`
	Type         string `json:"type"`   // ipv4 | ipv6
	Server       *int64 `json:"server"` // assigned server id, nil = unassigned
	Blocked      bool   `json:"blocked"`
	HomeLocation string `json:"home_location"`
}

// Server is the part of a server the panel uses.
type Server struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	IPv4 string `json:"ipv4"`
}

// Error is an API answer with an error (the token is never part of it).
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string {
	switch e.Status {
	case http.StatusUnauthorized:
		return "Hetzner API: token rejected (unauthorized)"
	case http.StatusForbidden:
		return "Hetzner API: the token may not read this (forbidden)"
	case http.StatusTooManyRequests:
		return "Hetzner API: rate limited, try again later"
	}
	return fmt.Sprintf("Hetzner API: HTTP %d %s", e.Status, e.Code)
}

// ErrNoToken: nothing configured.
var ErrNoToken = errors.New("no Hetzner API token configured")

const maxBody = 4 << 20

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	if strings.TrimSpace(c.Token) == "" {
		return ErrNoToken
	}
	base := c.Base
	if base == "" {
		base = DefaultBase
	}
	u := base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("Hetzner API: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(b) > maxBody {
		return errors.New("Hetzner API: response too large or cut")
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		json.Unmarshal(b, &e)
		code := e.Error.Code
		if len(code) > 60 {
			code = code[:60]
		}
		return &Error{Status: resp.StatusCode, Code: code}
	}
	return json.Unmarshal(b, out)
}

// pages walks a paginated list (at most 20 pages of 50).
func (c *Client) pages(ctx context.Context, path string, each func(raw json.RawMessage) error, key string) error {
	for page := 1; page <= 20; page++ {
		var out map[string]json.RawMessage
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {"50"}}
		if err := c.get(ctx, path, q, &out); err != nil {
			return err
		}
		if err := each(out[key]); err != nil {
			return err
		}
		var meta struct {
			Pagination struct {
				NextPage *int `json:"next_page"`
			} `json:"pagination"`
		}
		if m, ok := out["meta"]; ok {
			json.Unmarshal(m, &meta)
		}
		if meta.Pagination.NextPage == nil {
			return nil
		}
	}
	return nil
}

// FloatingIPs lists the project's IPv4 Floating IPs.
func (c *Client) FloatingIPs(ctx context.Context) ([]FloatingIP, error) {
	var all []FloatingIP
	err := c.pages(ctx, "/floating_ips", func(raw json.RawMessage) error {
		var list []FloatingIP
		if err := json.Unmarshal(raw, &list); err != nil {
			return errors.New("Hetzner API: unexpected answer")
		}
		for _, f := range list {
			ip := net.ParseIP(f.IP)
			if f.Type != "ipv4" || ip == nil || ip.To4() == nil {
				continue // dedicated IPv6 is out of scope (v1.3.0 §21)
			}
			f.IP = ip.To4().String()
			f.Name, f.Description = clip(f.Name), clip(f.Description)
			all = append(all, f)
		}
		return nil
	}, "floating_ips")
	return all, err
}

// Servers lists the project's servers with their primary IPv4.
func (c *Client) Servers(ctx context.Context) ([]Server, error) {
	var all []Server
	err := c.pages(ctx, "/servers", func(raw json.RawMessage) error {
		var list []struct {
			ID        int64  `json:"id"`
			Name      string `json:"name"`
			PublicNet struct {
				IPv4 *struct {
					IP string `json:"ip"`
				} `json:"ipv4"`
			} `json:"public_net"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return errors.New("Hetzner API: unexpected answer")
		}
		for _, s := range list {
			v := Server{ID: s.ID, Name: clip(s.Name)}
			if s.PublicNet.IPv4 != nil {
				if ip := net.ParseIP(s.PublicNet.IPv4.IP); ip != nil && ip.To4() != nil {
					v.IPv4 = ip.To4().String()
				}
			}
			all = append(all, v)
		}
		return nil
	}, "servers")
	return all, err
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// Discovery is the Floating IP picture of one server.
type Discovery struct {
	ServerID   int64        `json:"server_id"`
	ServerName string       `json:"server_name"`
	Here       []FloatingIP `json:"here"`       // assigned to this server
	Elsewhere  []FloatingIP `json:"elsewhere"`  // assigned to another server of the project
	Unassigned []FloatingIP `json:"unassigned"` // in the project, not assigned
}

// Discover finds the server (by its id, else by its primary IPv4) and sorts
// the project's Floating IPs relative to it.
func (c *Client) Discover(ctx context.Context, serverID int64, mainIP string) (*Discovery, error) {
	servers, err := c.Servers(ctx)
	if err != nil {
		return nil, err
	}
	d := &Discovery{}
	for _, s := range servers {
		if (serverID > 0 && s.ID == serverID) || (serverID <= 0 && mainIP != "" && s.IPv4 == mainIP) {
			d.ServerID, d.ServerName = s.ID, s.Name
			break
		}
	}
	if d.ServerID == 0 {
		return nil, errors.New("Hetzner API: this node's server is not in the token's project")
	}
	fips, err := c.FloatingIPs(ctx)
	if err != nil {
		return nil, err
	}
	d.Here, d.Elsewhere, d.Unassigned = []FloatingIP{}, []FloatingIP{}, []FloatingIP{}
	for _, f := range fips {
		switch {
		case f.Server == nil:
			d.Unassigned = append(d.Unassigned, f)
		case *f.Server == d.ServerID:
			d.Here = append(d.Here, f)
		default:
			d.Elsewhere = append(d.Elsewhere, f)
		}
	}
	return d, nil
}
