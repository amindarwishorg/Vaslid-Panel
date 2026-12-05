package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Agent API exposure guard.
//
// The agent API requires the panel's client certificate (mTLS), but it was
// reachable from the whole internet (found on the real nodes). The firewall
// now admits the agent port only from the panel: the addresses of the panel
// URL's host (re-resolved every minute, so a panel moved to a new server with
// the same domain is admitted once DNS changes) plus addresses the panel was
// seen connecting from (persisted, covers a panel whose egress address is not
// in DNS). With no known address the port stays open rather than locking the
// panel out.

const maxPanelIPs = 8

// panelIPTTL: a learnt panel address not seen for this long is no longer
// admitted (v1.3.0; before, learnt addresses stayed until 8 newer ones came,
// so the address of a panel's previous server stayed open after a move).
// The most recently seen address always stays: a panel whose egress address
// is not in DNS must not be locked out after a long outage. An active panel
// refreshes its entry at least hourly (learnPanelIP).
const panelIPTTL = 7 * 24 * time.Hour

func (a *Agent) panelIPsPath() string { return filepath.Join(a.Cfg.DataDir, "panel-ips.json") }

// learnPanelIP records the source of an authenticated panel request.
func (a *Agent) learnPanelIP(ip string) {
	if net.ParseIP(ip) == nil || net.ParseIP(ip).IsLoopback() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.panelSeen == nil {
		a.panelSeen = a.loadPanelIPs()
	}
	if _, ok := a.panelSeen[ip]; ok && time.Since(a.panelSeen[ip]) < time.Hour {
		return
	}
	a.panelSeen[ip] = time.Now()
	if len(a.panelSeen) > maxPanelIPs { // keep the most recent ones
		type kv struct {
			ip string
			at time.Time
		}
		var l []kv
		for k, v := range a.panelSeen {
			l = append(l, kv{k, v})
		}
		sort.Slice(l, func(i, j int) bool { return l[i].at.After(l[j].at) })
		for _, x := range l[maxPanelIPs:] {
			delete(a.panelSeen, x.ip)
		}
	}
	b, _ := json.Marshal(a.panelSeen)
	writeFileAtomic(a.panelIPsPath(), b, 0o600)
}

func (a *Agent) loadPanelIPs() map[string]time.Time {
	m := map[string]time.Time{}
	if b, err := os.ReadFile(a.panelIPsPath()); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

// panelSources is the sorted set of addresses admitted to the agent port.
func (a *Agent) panelSources(ctx context.Context) []string {
	set := map[string]bool{}
	if u, err := url.Parse(a.Cfg.PanelURL); err == nil && u.Hostname() != "" {
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			set[ip.String()] = true
		} else if a.Resolve != nil {
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			ips, _ := a.Resolve(rctx, u.Hostname())
			cancel()
			for _, ip := range ips {
				set[ip] = true
			}
		}
	}
	a.mu.Lock()
	if a.panelSeen == nil {
		a.panelSeen = a.loadPanelIPs()
	}
	newest, newestAt := "", time.Time{}
	for ip, at := range a.panelSeen {
		if at.After(newestAt) {
			newest, newestAt = ip, at
		}
	}
	for ip, at := range a.panelSeen {
		if ip == newest || time.Since(at) < panelIPTTL {
			set[ip] = true
		}
	}
	a.mu.Unlock()
	out := make([]string, 0, len(set))
	for ip := range set {
		if p := net.ParseIP(ip); p != nil {
			out = append(out, p.String())
		}
	}
	sort.Strings(out)
	return out
}

// refreshGuard re-applies the firewall when the panel's addresses changed.
func (a *Agent) refreshGuard(ctx context.Context) {
	if a.Cfg.DryRun {
		return
	}
	src := a.panelSources(ctx)
	// never wait for a long apply here: this runs in the agent loop, which
	// must keep collecting and enforcing leases; retried next minute
	if !a.applyMu.TryLock() {
		return
	}
	defer a.applyMu.Unlock()
	a.mu.Lock()
	st, base := a.state, a.basePlan
	a.mu.Unlock()
	if st == nil || base == nil || equalStrings(base.AgentAllow, src) {
		return
	}
	base.AgentAllow = src
	plan := base.clone()
	a.shapeDynamic(a.effectiveState(st), plan) // shared speed shares and holds
	if err := a.net.Apply(ctx, *plan); err != nil {
		a.Log.Warn("agent port guard", "err", err)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// guardHandler learns the panel's address from authenticated requests.
func (a *Agent) guardHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				a.learnPanelIP(host)
			}
		}
		h.ServeHTTP(w, r)
	})
}

// defaultResolve looks up the A/AAAA addresses of host.
func defaultResolve(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}
