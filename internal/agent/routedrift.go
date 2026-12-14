package agent

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Routing drift (v1.8.0). systemd-networkd removes routing policy rules
// and routes it did not configure whenever it starts: `netplan apply`, a
// networkd restart by unattended-upgrades (a systemd update), a reboot
// order where networkd comes up after the agent. The agent's rules (the
// tunnels' 1298-1301, the multi-NIC 1400/1500) and its tables (3000+slot,
// 2000+ifindex) were then gone until the agent restarted: tunnels and the
// return path of a second ENI's addresses broke (found in the AWS
// simulation, kernel 7.0 run: every IPsec SA on the second ENI failed).
// Two defences: networkd is told to leave foreign rules and routes alone
// (networkdDropIn), and the heal loop re-applies when a rule or a table the
// last apply installed is missing.

// agentRulePrefs are the priorities of the agent's own rules.
var agentRulePrefs = map[string]bool{
	strconv.Itoa(tunSrcPref): true, strconv.Itoa(tunSrcDrop): true,
	strconv.Itoa(tunRulePref): true, strconv.Itoa(tunDropPref): true,
	strconv.Itoa(nicMarkPref): true, strconv.Itoa(nicFromPref): true,
}

// routingSnapshot returns the agent's rules (normalised `ip -4 rule show`
// lines of its priorities) and the tables they look up.
func (a *Agent) routingSnapshot(ctx context.Context) (rules []string, tables []string) {
	out, err := a.Runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || !agentRulePrefs[strings.TrimSuffix(f[0], ":")] {
			continue
		}
		rules = append(rules, strings.Join(f, " "))
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "lookup" && !seen[f[i+1]] {
				seen[f[i+1]] = true
				tables = append(tables, f[i+1])
			}
		}
	}
	sort.Strings(rules)
	sort.Strings(tables)
	return rules, tables
}

// recordRouting remembers what the apply that just ended installed.
func (a *Agent) recordRouting(ctx context.Context) {
	rules, tables := a.routingSnapshot(ctx)
	a.mu.Lock()
	a.lastRules, a.lastTables = rules, tables
	a.mu.Unlock()
}

// routingDrift: a rule or a table of the last apply is missing.
func (a *Agent) routingDrift(ctx context.Context) bool {
	a.mu.Lock()
	want, tables := a.lastRules, a.lastTables
	a.mu.Unlock()
	if len(want) == 0 {
		return false
	}
	have, _ := a.routingSnapshot(ctx)
	got := map[string]bool{}
	for _, r := range have {
		got[r] = true
	}
	for _, r := range want {
		if !got[r] {
			return true
		}
	}
	for _, t := range tables {
		out, err := a.Runner.Run(ctx, "ip", "-4", "route", "show", "table", t)
		if err == nil && strings.TrimSpace(string(out)) == "" {
			return true
		}
	}
	return false
}

const networkdDropIn = `# Vaslid node agent: keep the agent's policy rules and routing tables
# (tunnels, multiple network interfaces) when systemd-networkd starts or
# reloads (netplan apply, package updates). Safe to delete once the agent is removed.
[Network]
ManageForeignRoutingPolicyRules=no
ManageForeignRoutes=no
`

// ensureNetworkdDropIn installs the drop-in where systemd-networkd is used;
// it applies the next time networkd starts. Returns true when written.
func (a *Agent) ensureNetworkdDropIn() bool {
	if _, err := os.Stat(a.Cfg.sys("/lib/systemd/systemd-networkd")); err != nil {
		if _, err := os.Stat(a.Cfg.sys("/usr/lib/systemd/systemd-networkd")); err != nil {
			return false // no networkd on this node
		}
	}
	p := a.Cfg.sys("/etc/systemd/networkd.conf.d/60-vaslid-agent.conf")
	if b, err := os.ReadFile(p); err == nil && string(b) == networkdDropIn {
		return false
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return false
	}
	if _, err := writeFileAtomic(p, []byte(networkdDropIn), 0o644); err != nil {
		return false
	}
	return true
}
