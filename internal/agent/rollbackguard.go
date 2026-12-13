package agent

import (
	"context"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Rollback guard (v1.0.2).
//
// A node that served dedicated IPs may later run an older agent (rollback,
// update via an old script). Such an agent does not manage what the newer
// one set up, and without help it is unsafe:
//   - v1.0.0 has no IP pool: its MASQUERADE takes the interface's first
//     address, which on EC2 (cloud-init) can be a dedicated secondary IP, so
//     shared VPN users would leave from another user's IP; its daemons
//     listen on every address, so anybody could dial a dedicated IP; the
//     newer agent's pool chains stay behind with stale rules.
//   - v1.0.1 knows the pool but not the per-IP L2TP daemons: its PPP hooks
//     ignore their sessions, which would then run without admission,
//     accounting or limits.
//
// A warning in the panel is not enough, so the agent installs a guard that
// runs before every agent start (systemd ExecStartPre drop-in, outside the
// binary directory the updaters replace) and therefore also before an older
// agent: it stops the per-IP L2TP daemons and, for an agent without the IP
// pool, removes the stale pool chains, sends every VPN client pool (and
// anything from a dedicated address) out of the node's main address and
// refuses new connections to the dedicated addresses. The panel already
// holds dedicated-IP owners off a node whose agent lacks the pool feature,
// and keeps the ownership; when a v1.0.2+ agent starts again the guard
// removes itself and the agent restores the pool from the panel's state.

// FeatureAgentGuard is printed by `vaslid-agent features`; the guard script
// recognises an agent that manages everything itself by it.
const FeatureAgentGuard = "agent-guard-1"

// Features lists the capabilities of this agent build.
func Features() []string {
	return []string{FeatureIPPool, FeatureL2TPPool, FeatureAgentGuard, FeatureSharedMainListen, FeatureIPAccess, contract.FeatureIPCores, FeatureLeaseWait, contract.FeatureTunnel, contract.FeatureDeviceCreds, contract.FeatureTunIPsecClients, contract.FeatureCertStatus, contract.FeatureConfigureIP, contract.FeatureXrayManager, contract.FeatureTunnelCarriers, contract.FeatureTunnelFramed}
}

const (
	guardScriptPath = "/usr/local/lib/vaslid/agent-guard.sh"
	guardDropInPath = "/etc/systemd/system/vaslid-agent.service.d/10-vaslid-guard.conf"
	guardStateFile  = "netguard.state" // in the data dir (/var/lib/vaslid-agent)
)

const guardDropIn = `# Managed by vaslid-agent. Do not edit.
# Runs before every agent start, also before an older agent after a rollback
# (see /usr/local/lib/vaslid/agent-guard.sh).
[Service]
ExecStartPre=/bin/sh /usr/local/lib/vaslid/agent-guard.sh
`

// guardScript must stay POSIX sh and self-contained: it runs with whatever
// agent binary is installed. A failure stops the agent from starting
// (fail-closed) only for an older agent; a current one always starts.
const guardScript = `#!/bin/sh
# Managed by vaslid-agent (v1.0.2+). Do not edit.
# Runs before every start of vaslid-agent (ExecStartPre), also after an
# older agent was installed over a newer one (rollback). See
# internal/agent/guard.go in the Vaslid sources.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
AGENT=${VASLID_GUARD_AGENT:-/usr/local/lib/vaslid/bin/vaslid-agent}
STATE=${VASLID_GUARD_STATE:-/var/lib/vaslid-agent/netguard.state}

drop_chain() { # TABLE HOOK CHAIN
  while iptables -t "$1" -D "$2" -j "$3" 2>/dev/null; do :; done
  iptables -t "$1" -F "$3" 2>/dev/null
  iptables -t "$1" -X "$3" 2>/dev/null
  return 0
}
unguard() {
  drop_chain nat POSTROUTING VASLID-GUARD
  drop_chain filter INPUT VASLID-GUARDIN
  drop_chain filter FORWARD VASLID-GUARDFWD
}

# v1.4.0 relay tunnels: an agent without them would leave a relay
# forwarding, or an exit with fail-closed rules, that nobody manages any
# more: everything of the tunnels goes (the panel sees the missing feature
# and sends the clients to the exit IPs directly).
drop_tunnels() {
  for c in "mangle PREROUTING VASLID-TUN-PRE" "mangle OUTPUT VASLID-TUN-OUT" "mangle FORWARD VASLID-TUN-MSS" \
           "mangle POSTROUTING VASLID-TUN-MSS" "nat PREROUTING VASLID-TUN-NAT" "filter INPUT VASLID-TUN-IN" "filter FORWARD VASLID-TUN-FWD"; do
    set -- $c; while iptables -t "$1" -D "$2" -j "$3" 2>/dev/null; do :; done
  done
  for c in "mangle VASLID-TUN-PRE" "mangle VASLID-TUN-OUT" "mangle VASLID-TUN-MSS" "nat VASLID-TUN-NAT" "filter VASLID-TUN-IN" "filter VASLID-TUN-FWD"; do
    set -- $c; iptables -t "$1" -F "$2" 2>/dev/null; iptables -t "$1" -X "$2" 2>/dev/null
  done
  for p in 1298 1299 1300 1301; do while ip -4 rule del pref "$p" 2>/dev/null; do :; done; done
  for l in $(ls /sys/class/net 2>/dev/null | grep -Ex 'vt[0-9]+'); do ip link del "$l" 2>/dev/null; done
  systemctl disable --now vaslid-tunswan.service >/dev/null 2>&1
  return 0
}
"$AGENT" features 2>/dev/null | grep -qx 'tunnel' || drop_tunnels

if "$AGENT" features 2>/dev/null | grep -qx 'agent-guard-1'; then
  unguard
  exit 0
fi

# An older agent. Its PPP hooks do not know the per-IP L2TP daemons.
for u in $(systemctl list-units --all --plain --no-legend 'vaslid-xl2tpd@*' 2>/dev/null | awk '{print $1}'); do
  systemctl disable --now "$u" >/dev/null 2>&1
done
rm -f /etc/systemd/system/multi-user.target.wants/vaslid-xl2tpd@*.service

case "$("$AGENT" version 2>/dev/null)" in
  "vaslid-agent v1.0.1 "*) unguard; exit 0 ;; # manages the IP pool itself
esac

[ -r "$STATE" ] || { unguard; exit 0; }
is_ip() { printf '%s' "$1" | grep -Eqx '([0-9]{1,3}\.){3}[0-9]{1,3}'; }
is_net() { printf '%s' "$1" | grep -Eqx '([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}'; }
IFACE="" MAIN="" POOLS="" DED=""
while IFS='=' read -r k v; do
  case "$k" in
    iface) printf '%s' "$v" | grep -Eqx '[A-Za-z0-9_.-]{1,15}' && IFACE="$v" ;;
    main) is_ip "$v" && MAIN="$v" ;;
    pool) is_net "$v" && POOLS="$POOLS $v" ;;
    dedicated) is_ip "$v" && DED="$DED $v" ;;
  esac
done < "$STATE"
[ -n "$DED" ] || { unguard; exit 0; } # no dedicated addresses: nothing to guard
[ -n "$IFACE" ] || { echo "vaslid guard: no main interface recorded" >&2; exit 1; }

# the newer agent's pool chains (stale for an agent without the pool)
drop_chain nat POSTROUTING VASLID-EGRESS
drop_chain filter FORWARD VASLID-POOL
drop_chain filter INPUT VASLID-IPIN

fail() { echo "vaslid guard: $*" >&2; exit 1; }
iptables -t nat -N VASLID-GUARD 2>/dev/null; iptables -t nat -F VASLID-GUARD || fail "iptables nat"
iptables -N VASLID-GUARDFWD 2>/dev/null; iptables -F VASLID-GUARDFWD || fail "iptables filter"
if [ -n "$MAIN" ] && ip -o -4 addr show dev "$IFACE" 2>/dev/null | grep -q " $MAIN/"; then
  for p in $POOLS $DED; do
    iptables -t nat -A VASLID-GUARD -s "$p" -o "$IFACE" -j SNAT --to-source "$MAIN" || fail "snat $p"
  done
else
  # the main address is not there: VPN clients get no internet rather than
  # a dedicated address
  for p in $POOLS; do iptables -A VASLID-GUARDFWD -s "$p" -j DROP || fail "drop $p"; done
fi
iptables -t nat -C POSTROUTING -j VASLID-GUARD 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j VASLID-GUARD || fail "hook nat"
iptables -C FORWARD -j VASLID-GUARDFWD 2>/dev/null || iptables -I FORWARD 1 -j VASLID-GUARDFWD || fail "hook forward"
iptables -N VASLID-GUARDIN 2>/dev/null; iptables -F VASLID-GUARDIN || fail "iptables input"
for d in $DED; do
  iptables -A VASLID-GUARDIN -d "$d" -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN &&
  iptables -A VASLID-GUARDIN -d "$d" -p icmp -j RETURN &&
  iptables -A VASLID-GUARDIN -d "$d" -j DROP || fail "input $d"
done
iptables -C INPUT -j VASLID-GUARDIN 2>/dev/null || iptables -I INPUT 1 -j VASLID-GUARDIN || fail "hook input"
conntrack -F >/dev/null 2>&1
echo "vaslid guard: older agent without dedicated-IP support; dedicated addresses closed, VPN clients leave from $MAIN" >&2
exit 0
`

var ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// renderGuardState records what the guard needs: the main interface and
// address, the VPN client pools and the dedicated addresses (validated: the
// script parses it line by line and validates again).
func renderGuardState(plan NetPlan, mainSrc string, dedicated []string) string {
	var b strings.Builder
	b.WriteString("# Managed by vaslid-agent: read by agent-guard.sh\n")
	if ifaceNameRe.MatchString(plan.MainIface) {
		b.WriteString("iface=" + plan.MainIface + "\n")
	}
	if ip := net.ParseIP(mainSrc); ip != nil && ip.To4() != nil {
		b.WriteString("main=" + ip.String() + "\n")
	}
	pools := map[string]bool{}
	for _, p := range plan.Pools {
		if _, n, err := net.ParseCIDR(p); err == nil && n.IP.To4() != nil {
			pools[n.String()] = true
		}
	}
	for _, p := range sortedKeys(pools) {
		b.WriteString("pool=" + p + "\n")
	}
	sort.Strings(dedicated)
	for _, d := range dedicated {
		if ip := net.ParseIP(d); ip != nil && ip.To4() != nil && d != mainSrc {
			b.WriteString("dedicated=" + ip.String() + "\n")
		}
	}
	return b.String()
}

// writeGuard installs the guard and records the state it needs (every
// apply). The guard chains of an earlier rollback are removed once.
func (a *Agent) writeGuard(ctx context.Context, plan NetPlan, poolLocals []string) {
	writeFileAtomic(a.Cfg.sys(guardScriptPath), []byte(guardScript), 0o755)
	if c, _ := writeFileAtomic(a.Cfg.sys(guardDropInPath), []byte(guardDropIn), 0o644); c {
		a.systemctl(ctx, "daemon-reload")
	}
	writeFileAtomic(filepath.Join(a.Cfg.DataDir, guardStateFile), []byte(renderGuardState(plan, a.poolSharedSrcOr(ctx), poolLocals)), 0o600)
	a.mu.Lock()
	done := a.guardCleared
	a.guardCleared = true
	a.mu.Unlock()
	if done || a.Cfg.DryRun {
		return
	}
	for _, c := range [][3]string{{"nat", "POSTROUTING", "VASLID-GUARD"}, {"filter", "INPUT", "VASLID-GUARDIN"}, {"filter", "FORWARD", "VASLID-GUARDFWD"}} {
		for i := 0; i < 8; i++ {
			if _, err := a.Runner.Run(ctx, "iptables", "-t", c[0], "-D", c[1], "-j", c[2]); err != nil {
				break
			}
		}
		a.Runner.Run(ctx, "iptables", "-t", c[0], "-F", c[2])
		a.Runner.Run(ctx, "iptables", "-t", c[0], "-X", c[2])
	}
}

// poolSharedSrcOr: the main source address (pool view, else the route).
func (a *Agent) poolSharedSrcOr(ctx context.Context) string {
	if s := a.poolSharedSrc(); s != "" {
		return s
	}
	return a.mainSource(ctx)
}
