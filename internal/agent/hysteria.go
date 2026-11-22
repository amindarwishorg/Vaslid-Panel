package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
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

// RenderHysteria renders a hysteria2 server config (YAML).
func RenderHysteria(s contract.Hysteria2Spec, certFile, keyFile, statsSecret string, blocked map[int64]bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by vaslid-agent. Do not edit.\nlisten: :%d\n\ntls:\n  cert: %s\n  key: %s\n\n", s.Port, yamlQuote(certFile), yamlQuote(keyFile))
	if s.ObfsPassword != "" {
		fmt.Fprintf(&b, "obfs:\n  type: salamander\n  salamander:\n    password: %s\n\n", yamlQuote(s.ObfsPassword))
	}
	if s.BandwidthMbps > 0 {
		// Server bandwidth applies per client connection in hysteria2.
		fmt.Fprintf(&b, "bandwidth:\n  up: %d mbps\n  down: %d mbps\nignoreClientBandwidth: false\n\n", s.BandwidthMbps, s.BandwidthMbps)
	}
	b.WriteString("auth:\n  type: userpass\n  userpass:\n")
	users := append([]contract.HyUser(nil), s.Users...)
	sort.Slice(users, func(i, j int) bool { return users[i].UserID < users[j].UserID })
	n := 0
	for _, u := range users {
		if blocked[u.UserID] {
			continue
		}
		fmt.Fprintf(&b, "    %s: %s\n", contract.UserEmail(u.UserID), yamlQuote(u.Password))
		n++
	}
	if n == 0 {
		// hysteria refuses an empty userpass map; use an unguessable placeholder.
		fmt.Fprintf(&b, "    vaslid-disabled: %s\n", yamlQuote(statsSecret+"-none"))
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

// Collect returns traffic deltas (cleared on read) and live client counts.
func (h *HysteriaClient) Collect(ctx context.Context, coreID int64, now time.Time) (map[int64][2]int64, []contract.Session, error) {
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
	var sessions []contract.Session
	if h.get(ctx, coreID, "/online", &online) == nil {
		for name, cnt := range online {
			uid, ok := contract.ParseUserEmail(name)
			if !ok {
				continue
			}
			// hysteria reports only a connection count per user; each counts as a device.
			for i := 0; i < cnt; i++ {
				sessions = append(sessions, contract.Session{UserID: uid, Protocol: contract.ProtoHysteria2, DeviceKey: fmt.Sprintf("hy2:%d:%d", coreID, i), StartedAt: 0})
			}
		}
	}
	return deltas, sessions, nil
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
