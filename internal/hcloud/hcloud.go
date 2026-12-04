// Package hcloud reads one server and its Floating IPs from the Hetzner
// Cloud API (v1.3.0, §19). Read only: the panel never assigns, creates or
// deletes anything at Hetzner; a token with "Read" permission is enough and
// recommended. Least data: only the node's own server (id from the Hetzner
// metadata service) and the Floating IPs assigned to it are read, never a
// project-wide list. The token is sealed in the panel database and sent only to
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
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	IP           string   `json:"ip"`
	Type         string   `json:"type"`   // ipv4 | ipv6
	Server       *int64   `json:"server"` // assigned server id, nil = unassigned
	Blocked      bool     `json:"blocked"`
	HomeLocation Location `json:"home_location"`
}

// Location is a Hetzner location name ("nbg1"). The API returns the
// location as an object ({"name": "nbg1", "city": …}); a plain string is
// accepted too. It is sent on as the name only.
type Location string

func (l *Location) UnmarshalJSON(b []byte) error {
	var name string
	if json.Unmarshal(b, &name) == nil {
		*l = Location(clip(name))
		return nil
	}
	var obj struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	*l = Location(clip(obj.Name))
	return nil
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

// Check verifies the token with a call that reads no project resource
// (the list of Hetzner locations).
func (c *Client) Check(ctx context.Context) error {
	var out map[string]json.RawMessage
	return c.get(ctx, "/locations", url.Values{"per_page": {"1"}}, &out)
}

// ServerFloatingIPs reads one server and the Floating IPs assigned to it.
// Only this server is read: never a project-wide list (other servers of
// the project, possibly production ones, are none of the panel's business).
func (c *Client) ServerFloatingIPs(ctx context.Context, serverID int64) (*Server, []FloatingIP, error) {
	if serverID <= 0 {
		return nil, nil, errors.New("Hetzner API: unknown server id")
	}
	var sv struct {
		Server struct {
			ID        int64  `json:"id"`
			Name      string `json:"name"`
			PublicNet struct {
				IPv4 *struct {
					IP string `json:"ip"`
				} `json:"ipv4"`
				FloatingIPs []int64 `json:"floating_ips"`
			} `json:"public_net"`
		} `json:"server"`
	}
	if err := c.get(ctx, "/servers/"+strconv.FormatInt(serverID, 10), nil, &sv); err != nil {
		return nil, nil, err
	}
	srv := &Server{ID: sv.Server.ID, Name: clip(sv.Server.Name)}
	if v := sv.Server.PublicNet.IPv4; v != nil {
		if ip := net.ParseIP(v.IP); ip != nil && ip.To4() != nil {
			srv.IPv4 = ip.To4().String()
		}
	}
	ids := sv.Server.PublicNet.FloatingIPs
	if len(ids) > 64 {
		ids = ids[:64]
	}
	out := []FloatingIP{}
	for _, id := range ids {
		var f struct {
			FloatingIP FloatingIP `json:"floating_ip"`
		}
		if err := c.get(ctx, "/floating_ips/"+strconv.FormatInt(id, 10), nil, &f); err != nil {
			return nil, nil, err
		}
		x := f.FloatingIP
		ip := net.ParseIP(x.IP)
		if x.Type != "ipv4" || ip == nil || ip.To4() == nil {
			continue // dedicated IPv6 is out of scope (v1.3.0 §21)
		}
		if x.Server == nil || *x.Server != srv.ID {
			continue // moved between the two calls
		}
		x.IP, x.Name, x.Description = ip.To4().String(), clip(x.Name), clip(x.Description)
		out = append(out, x)
	}
	return srv, out, nil
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}
