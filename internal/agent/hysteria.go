package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// HysteriaStatsPort returns the loopback traffic-stats API port of a core.
func HysteriaStatsPort(coreID int64) int { return 25000 + int(coreID%10000) }

func yamlQuote(s string) string {
	b, _ := json.Marshal(s) // JSON strings are valid YAML double-quoted scalars
	return string(b)
}

// RenderHysteria renders a hysteria2 server config (YAML). Users are not in
// the file: hysteria authenticates every connection against the agent
// (hyauth.go), so user changes never restart hysteria.
func RenderHysteria(s contract.Hysteria2Spec, certFile, keyFile, statsSecret string) string {
	var b strings.Builder
	listen := ""
	if ip := net.ParseIP(s.Listen); ip != nil && ip.To4() != nil {
		listen = ip.String() // core bound to a dedicated IP
	}
	fmt.Fprintf(&b, "# Managed by vaslid-agent. Do not edit.\nlisten: %s:%d\n\ntls:\n  cert: %s\n  key: %s\n", listen, s.Port, yamlQuote(certFile), yamlQuote(keyFile))
	if s.TLS.Mode != "acme" {
		// Self-signed (pinned) certificate: the link SNI is camouflage and the
		// pin is what clients verify, so hysteria must not refuse an SNI that
		// differs from the certificate (sniGuard, default dns-san since 2.6).
		b.WriteString("  sniGuard: disable\n")
	}
	b.WriteString("\n")
	if s.ObfsPassword != "" {
		fmt.Fprintf(&b, "obfs:\n  type: salamander\n  salamander:\n    password: %s\n\n", yamlQuote(s.ObfsPassword))
	}
	if s.BandwidthMbps > 0 {
		// Server bandwidth applies per client connection in hysteria2.
		fmt.Fprintf(&b, "bandwidth:\n  up: %d mbps\n  down: %d mbps\nignoreClientBandwidth: false\n\n", s.BandwidthMbps, s.BandwidthMbps)
	}
	fmt.Fprintf(&b, "auth:\n  type: http\n  http:\n    url: %s\n    insecure: false\n", yamlQuote(HyAuthURL(s.CoreID)))
	// users may not reach the node itself, link-local (cloud metadata) or
	// private ranges through the proxy (same list as xray's, netfilter.go);
	// hysteria resolves domains before matching IP rules
	b.WriteString("\nacl:\n  inline:\n    - reject(localhost)\n")
	for _, n := range append(append([]string{}, proxyBlocked4...), proxyBlocked6...) {
		fmt.Fprintf(&b, "    - reject(%s)\n", n)
	}
	if listen != "" {
		// the owner's traffic leaves from its own address, IPv4 only (no
		// dedicated IPv6: never out of the node's shared IPv6)
		fmt.Fprintf(&b, "\noutbounds:\n  - name: dedicated\n    type: direct\n    direct:\n      mode: 4\n      bindIPv4: %s\n", listen)
	} else if ip := net.ParseIP(s.SendFrom); ip != nil && ip.To4() != nil {
		fmt.Fprintf(&b, "\noutbounds:\n  - name: shared\n    type: direct\n    direct:\n      mode: 4\n      bindIPv4: %s\n", ip.String())
	}
	fmt.Fprintf(&b, "\ntrafficStats:\n  listen: 127.0.0.1:%d\n  secret: %s\n\nmasquerade:\n  type: string\n  string:\n    content: \"not found\"\n    statusCode: 404\n", HysteriaStatsPort(s.CoreID), yamlQuote(statsSecret))
	return b.String()
}

// HysteriaClient talks to the hysteria trafficStats API.
type HysteriaClient struct {
	HTTP   *http.Client
	Secret string
}

func (h *HysteriaClient) get(ctx context.Context, coreID int64, path string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(HysteriaStatsPort(coreID))+path, nil)
	req.Header.Set("Authorization", h.Secret)
	resp, err := h.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("hysteria api %s: %d", path, resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return json.Unmarshal(b, v)
}

// Collect returns traffic deltas (cleared on read) and live connection
// counts per user.
func (h *HysteriaClient) Collect(ctx context.Context, coreID int64, now time.Time) (map[int64][2]int64, map[int64]int, error) {
	var traffic map[string]struct {
		TX int64 `json:"tx"`
		RX int64 `json:"rx"`
	}
	if err := h.get(ctx, coreID, "/traffic?clear=1", &traffic); err != nil {
		return nil, nil, err
	}
	deltas := map[int64][2]int64{}
	for name, t := range traffic {
		if uid, ok := contract.ParseUserEmail(name); ok {
			// Measured on a real node: a client downloading 20 MB shows up as
			// rx≈20 MB, tx≈3 KB, i.e. hysteria reports from the client's side:
			// tx is the client's upload and rx its download.
			deltas[uid] = [2]int64{t.TX, t.RX}
		}
	}
	var online map[string]int
	counts := map[int64]int{}
	if h.get(ctx, coreID, "/online", &online) == nil {
		for name, cnt := range online {
			if uid, ok := contract.ParseUserEmail(name); ok {
				counts[uid] += cnt
			}
		}
	}
	return deltas, counts, nil
}

// Kick disconnects users from a hysteria core.
func (h *HysteriaClient) Kick(ctx context.Context, coreID int64, userIDs []int64) error {
	names := []string{}
	for _, u := range userIDs {
		names = append(names, contract.UserEmail(u))
	}
	body, _ := json.Marshal(names)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:"+strconv.Itoa(HysteriaStatsPort(coreID))+"/kick", strings.NewReader(string(body)))
	req.Header.Set("Authorization", h.Secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
