package api

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/hcloud"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// v1.3.0 §19: Floating IP discovery through the Hetzner Cloud API with a
// read-only token. The panel only reads (servers, Floating IPs); it never
// assigns or creates anything. The token is sealed and never returned.

// hetznerBase is the API endpoint (tests replace it).
var hetznerBase = hcloud.DefaultBase

func (s *Server) hetznerClient(ctx context.Context) *hcloud.Client {
	v := s.S.Setting(ctx, store.SetHetznerToken)
	if v == "" {
		return nil
	}
	tok, err := s.S.Box.Open(v)
	if err != nil || tok == "" {
		return nil
	}
	return &hcloud.Client{Token: tok, Base: hetznerBase}
}

// GET /api/settings/hetzner
func (s *Server) getHetznerSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"configured": s.hetznerClient(r.Context()) != nil})
}

// PUT /api/settings/hetzner {"token": "..."} — empty token removes it.
// The token is checked (it must be able to list servers and Floating IPs)
// before it is stored.
func (s *Server) putHetznerSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	ctx := r.Context()
	tok := strings.TrimSpace(in.Token)
	if tok == "" {
		s.S.DB.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, store.SetHetznerToken)
		s.audit(r, "hetzner_token", "removed", "")
		writeJSON(w, 200, map[string]any{"configured": false})
		return
	}
	if len(tok) > 200 || strings.ContainsAny(tok, " \t\r\n") {
		badRequest(w, "توکن نامعتبر است")
		return
	}
	c := &hcloud.Client{Token: tok, Base: hetznerBase}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// a call that reads no project resource (least data)
	if err := c.Check(cctx); err != nil {
		badRequest(w, "توکن Hetzner پذیرفته نشد: "+err.Error())
		return
	}
	if err := s.S.SetSetting(ctx, store.SetHetznerToken, s.S.Box.MustSeal(tok)); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r, "hetzner_token", "set", "")
	writeJSON(w, 200, map[string]any{"configured": true})
}

var hetznerServerRe = regexp.MustCompile(`Hetzner Cloud server (\d+)`)

// hetznerCloud adds what the Hetzner API knows to an agent's discovery: the
// Floating IPs assigned to this server that are not on the OS yet (shown as
// "(not configured)", like AWS) and a summary. nil when not a Hetzner node
// or no token. Only this node's server is read (its id comes from the
// Hetzner metadata service through the agent).
func (s *Server) hetznerCloud(ctx context.Context, res *contract.DiscoverResponse) map[string]any {
	hetzner := false
	for _, a := range res.Addrs {
		if a.Provider == "hetzner" {
			hetzner = true
		}
	}
	if !hetzner {
		return nil
	}
	c := s.hetznerClient(ctx)
	if c == nil {
		return map[string]any{"provider": "hetzner", "configured": false}
	}
	var sid int64
	if m := hetznerServerRe.FindStringSubmatch(res.Note); m != nil {
		sid, _ = strconv.ParseInt(m[1], 10, 64)
	}
	if sid <= 0 {
		return map[string]any{"provider": "hetzner", "configured": true, "error": "the node did not report its Hetzner server id"}
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sv, fips, err := c.ServerFloatingIPs(cctx, sid)
	if err != nil {
		return map[string]any{"provider": "hetzner", "configured": true, "error": err.Error()}
	}
	onOS := map[string]bool{}
	for _, a := range res.Addrs {
		onOS[a.LocalIP] = true
	}
	for _, f := range fips {
		if !onOS[f.IP] {
			res.Addrs = append(res.Addrs, contract.LocalAddr{Iface: "(not configured)", LocalIP: f.IP, PublicIP: f.IP, Prefix: 32,
				Provider: "hetzner", Region: string(f.HomeLocation)})
		}
	}
	return map[string]any{"provider": "hetzner", "configured": true, "server_id": sv.ID, "server_name": sv.Name, "here": fips}
}

// hetznerPoolNotes: pool Floating IPs of a Hetzner node that Hetzner does
// not report as assigned to this node's server (traffic to them does not
// reach the node: moved to another server or unassigned).
func hetznerPoolNotes(cloud map[string]any, pool []*store.NodeIP) []string {
	here, ok := cloud["here"].([]hcloud.FloatingIP)
	if cloud == nil || !ok {
		return nil
	}
	assigned := map[string]bool{}
	for _, f := range here {
		assigned[f.IP] = true
	}
	var out []string
	for _, ip := range pool {
		if ip.Kind == "floating" && ip.Provider == "hetzner" && !assigned[ip.PublicIP] {
			out = append(out, ip.PublicIP+": Hetzner does not report this Floating IP as assigned to this server (moved or unassigned)")
		}
	}
	return out
}
