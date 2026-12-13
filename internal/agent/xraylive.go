package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Live xray updates.
//
// Restarting xray drops every established session on the node, so user
// changes (new user, quota cut-off, expiry) and device-limit kicks are applied
// through the xray API instead whenever the rest of the configuration (the
// "skeleton") is unchanged:
//   - HandlerService: `xray api adu` / `rmu` add and remove clients.
//   - RoutingService: `xray api adrules` replaces the routing rules when the
//     per user+IP block rules of device-limit kicks change.
// Neither closes connections that are already established (verified on a real
// node), so the caller also kills the affected sockets (KillXraySockets).

// xrayApplied is what the running xray was last configured with.
type xrayApplied struct {
	Skeleton string                     `json:"skeleton"`
	Spec     contract.XraySpec          `json:"spec"`
	Kicks    map[string]json.RawMessage `json:"kicks"`
	Shaped   []int64                    `json:"shaped,omitempty"` // users with a shaped outbound
	// UserOut: per-user outbounds of the running xray (shaped-*, egress-*,
	// ipout-*-u*)
	UserOut []string `json:"user_out,omitempty"`
}

// isUserOutbound: per-user outbounds (speed limit, dedicated IP egress)
// are added/removed live; everything else is in the skeleton.
//
// v1.1.0: "ipout-<address>-u<id>" (a shaped user on inbounds bound to a
// shared pool address) is per-user too. Found on a real node: it was left
// out, so a live update added the routing rule but not the outbound and
// xray dropped the user's traffic ("non existing outTag").
func isUserOutbound(tag string) bool {
	return strings.HasPrefix(tag, "shaped-") || strings.HasPrefix(tag, "egress-") ||
		strings.HasPrefix(tag, "ipout-") && strings.Contains(tag, "-u")
}

// isLiveOutbound: outbounds applied through the API instead of a restart:
// the per-user ones and (v1.6.0, V-29) the outbound of a pool address
// ("ipout-<address>"), which comes and goes when an IP is disabled and
// enabled again. Restarting xray for that made REALITY clients of the whole
// node wait 5-10 s: a new REALITY listener probes its target (5 s read
// deadline) and holds authenticated connections until the probe is done.
func isLiveOutbound(tag string) bool {
	return isUserOutbound(tag) || strings.HasPrefix(tag, "ipout-")
}

// XrayLiveOutbounds lists the outbound tags of a rendered config that are
// added and removed live (isLiveOutbound), sorted.
func XrayLiveOutbounds(rendered []byte) []string {
	var cfg struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	json.Unmarshal(rendered, &cfg)
	out := []string{}
	for _, o := range cfg.Outbounds {
		if isLiveOutbound(o.Tag) {
			out = append(out, o.Tag)
		}
	}
	sort.Strings(out)
	return out
}

// xrayRules is the routing rule list of a rendered config ("" when absent).
func xrayRules(rendered []byte) string {
	var cfg struct {
		Routing struct {
			Rules json.RawMessage `json:"rules"`
		} `json:"routing"`
	}
	if json.Unmarshal(rendered, &cfg) != nil {
		return ""
	}
	return string(cfg.Routing.Rules)
}

// XrayUserOutbounds lists the per-user outbound tags of a rendered config.
func XrayUserOutbounds(rendered []byte) []string {
	var cfg struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	json.Unmarshal(rendered, &cfg)
	out := []string{}
	for _, o := range cfg.Outbounds {
		if isUserOutbound(o.Tag) {
			out = append(out, o.Tag)
		}
	}
	sort.Strings(out)
	return out
}

// userOut is the per-user outbound set of an applied config (older agents
// recorded only the shaped user ids).
func (x *xrayApplied) userOut() []string {
	if x.UserOut != nil {
		return x.UserOut
	}
	out := []string{}
	for _, uid := range x.Shaped {
		out = append(out, "shaped-"+contract.UserEmail(uid))
	}
	sort.Strings(out)
	return out
}

func sameStrings(a, b []string) bool {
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

// shapedIDs returns the sorted users with a speed limit (one shaped outbound each).
func shapedIDs(limits map[int64]int) []int64 {
	out := make([]int64, 0, len(limits))
	for uid := range limits {
		out = append(out, uid)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sameIDs(a, b []int64) bool {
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

// XrayKickTag is the routing ruleTag of a device-limit kick.
func XrayKickTag(uid int64, ip string) string {
	return "vaslid-kick-" + strconv.FormatInt(uid, 10) + "-" + strings.NewReplacer(".", "_", ":", "_").Replace(ip)
}

// XraySkeleton is a digest of the configuration without clients and kick
// rules. Equal skeletons mean only users/kicks differ.
func XraySkeleton(spec *contract.XraySpec, limits map[int64]int, certFor func(contract.XrayInbound) (string, string)) (string, error) {
	sk := *spec
	sk.Egress = nil // per-user outbounds are applied live
	sk.Inbounds = make([]contract.XrayInbound, len(spec.Inbounds))
	for i, ib := range spec.Inbounds {
		ib.Users = nil
		sk.Inbounds[i] = ib
	}
	b, err := RenderXray(&sk, limits, certFor)
	if err != nil {
		return "", err
	}
	// v1.6.0 (V-29): routing rules (swapped live with adrules) and the live
	// outbounds (ado/rmo) are not part of the skeleton either
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return "", err
	}
	if r, ok := m["routing"].(map[string]any); ok {
		delete(r, "rules")
	}
	if obs, ok := m["outbounds"].([]any); ok {
		kept := obs[:0]
		for _, o := range obs {
			if om, ok := o.(map[string]any); ok {
				if t, _ := om["tag"].(string); isLiveOutbound(t) {
					continue
				}
			}
			kept = append(kept, o)
		}
		m["outbounds"] = kept
	}
	if b, err = json.Marshal(m); err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (a *Agent) xrayAppliedPath() string { return filepath.Join(a.Cfg.DataDir, "xray-applied.json") }

func (a *Agent) loadXrayApplied() *xrayApplied {
	b, err := os.ReadFile(a.xrayAppliedPath())
	if err != nil {
		return nil
	}
	var x xrayApplied
	if json.Unmarshal(b, &x) != nil || x.Skeleton == "" {
		return nil
	}
	return &x
}

func (a *Agent) saveXrayApplied(x *xrayApplied) {
	b, _ := json.Marshal(x)
	writeFileAtomic(a.xrayAppliedPath(), b, 0o600)
}

// xrayClients maps inbound tag -> email -> rendered client object, and tag ->
// rendered inbound (adu needs the complete inbound, port included: with only
// tag+clients xray prints "Listen on AnyIP but no Port(s) set", adds nothing
// and still exits 0).
func xrayClients(spec *contract.XraySpec, certFor func(contract.XrayInbound) (string, string)) (map[string]map[string]any, map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	inbounds := map[string]map[string]any{}
	for _, ib := range spec.Inbounds {
		m, err := xrayInboundTrusting(ib, certFor, xffTrustHeader(spec))
		if err != nil {
			return nil, nil, err
		}
		cl := map[string]any{}
		for _, c := range m["settings"].(map[string]any)["clients"].([]any) {
			cm := c.(map[string]any)
			cl[cm["email"].(string)] = cm
		}
		out[ib.Tag] = cl
		inbounds[ib.Tag] = m
	}
	return out, inbounds, nil
}

func (a *Agent) xrayAPI(ctx context.Context, rt *XrayRuntime, args ...string) (string, error) {
	full := append([]string{"api", args[0], fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort)}, args[1:]...)
	out, err := a.Runner.Run(ctx, rt.Bin, full...)
	return string(out), err
}

var xrayCountRe = regexp.MustCompile(`(?:Added|Removed) (\d+) user`)

// checkCount verifies the "Added/Removed N user(s)" summary of adu/rmu, which
// exit 0 even when nothing was changed.
func checkCount(out string, want int) error {
	if want == 0 {
		return nil
	}
	m := xrayCountRe.FindStringSubmatch(out)
	if m == nil {
		return nil // older xray without a summary: trust the exit code
	}
	if n, _ := strconv.Atoi(m[1]); n != want {
		return fmt.Errorf("xray changed %d of %d users: %s", n, want, lastLines(out, 2))
	}
	return nil
}

// checkRemoved is checkCount for removals: a client xray no longer has
// ("User … not found.") is already removed. This happens after a removal that
// could only be done live (disk full) and is repeated by the next apply;
// treating it as a failure would restart xray and drop every user.
func checkRemoved(out string, want int) error {
	gone := strings.Count(out, " not found.")
	if m := xrayCountRe.FindStringSubmatch(out); m != nil {
		if n, _ := strconv.Atoi(m[1]); n+gone == want {
			return nil
		}
	}
	return checkCount(out, want)
}

// xrayRemoveLive removes through the API only (no file written) every client
// the running xray has (prev) that next no longer contains. Used when the
// config cannot be written (disk full, measured on a real node): a user held
// by its byte lease or cut off must still leave the data plane.
func (a *Agent) xrayRemoveLive(ctx context.Context, rt *XrayRuntime, prev *xrayApplied, next *contract.XraySpec, certFor func(contract.XrayInbound) (string, string)) error {
	if a.Cfg.DryRun || prev == nil {
		return nil
	}
	before, _, err := xrayClients(&prev.Spec, certFor)
	if err != nil {
		return err
	}
	after, _, err := xrayClients(next, certFor)
	if err != nil {
		return err
	}
	tags := make([]string, 0, len(before))
	for t := range before {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		var removed []string
		for email := range before[tag] {
			if _, ok := after[tag][email]; !ok {
				removed = append(removed, email)
			}
		}
		if len(removed) == 0 {
			continue
		}
		sort.Strings(removed)
		out, err := a.xrayAPI(ctx, rt, append([]string{"rmu", "-tag=" + tag}, removed...)...)
		if err == nil {
			err = checkRemoved(out, len(removed))
		}
		if err != nil {
			return fmt.Errorf("rmu %s: %w", tag, err)
		}
	}
	return nil
}

// xrayLive moves the running xray from prev to next without a restart.
func (a *Agent) xrayLive(ctx context.Context, rt *XrayRuntime, prev *xrayApplied, next *contract.XraySpec, kicks map[string]json.RawMessage, userOut []string, rulesChanged bool, rendered []byte, certFor func(contract.XrayInbound) (string, string)) error {
	if a.Cfg.DryRun {
		return nil
	}
	before, _, err := xrayClients(&prev.Spec, certFor)
	if err != nil {
		return err
	}
	after, inbounds, err := xrayClients(next, certFor)
	if err != nil {
		return err
	}
	tags := make([]string, 0, len(after))
	for t := range after {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		var removed []string
		for email := range before[tag] {
			if _, ok := after[tag][email]; !ok {
				removed = append(removed, email)
			}
		}
		var added []any
		for email, c := range after[tag] {
			old, ok := before[tag][email]
			if !ok {
				added = append(added, c)
				continue
			}
			// credentials changed (link reset): replace the client
			ob, _ := json.Marshal(old)
			nb, _ := json.Marshal(c)
			if string(ob) != string(nb) {
				removed = append(removed, email)
				added = append(added, c)
			}
		}
		if len(removed) > 0 {
			sort.Strings(removed)
			out, err := a.xrayAPI(ctx, rt, append([]string{"rmu", "-tag=" + tag}, removed...)...)
			if err == nil {
				err = checkRemoved(out, len(removed))
			}
			if err != nil {
				return fmt.Errorf("rmu %s: %w", tag, err)
			}
		}
		if len(added) > 0 {
			ib := map[string]any{}
			for k, v := range inbounds[tag] {
				ib[k] = v
			}
			set := map[string]any{}
			for k, v := range inbounds[tag]["settings"].(map[string]any) {
				set[k] = v
			}
			set["clients"] = added
			ib["settings"] = set
			doc, _ := json.Marshal(map[string]any{"inbounds": []any{ib}})
			f := filepath.Join(a.Cfg.DataDir, "xray-adu.json")
			if _, err := writeFileAtomic(f, doc, 0o600); err != nil {
				return err
			}
			out, err := a.xrayAPI(ctx, rt, "adu", f)
			os.Remove(f)
			if err == nil {
				err = checkCount(out, len(added))
			}
			if err != nil {
				return fmt.Errorf("adu %s: %w", tag, err)
			}
		}
	}
	var cfg struct {
		Routing   json.RawMessage   `json:"routing"`
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(rendered, &cfg); err != nil || len(cfg.Routing) == 0 {
		return fmt.Errorf("routing section missing")
	}
	prevOut := prev.userOut()
	outChanged := !sameStrings(prevOut, userOut)
	if outChanged {
		// new per-user outbounds first, so the new rules never point to a
		// missing outbound
		had := map[string]bool{}
		for _, t := range prevOut {
			had[t] = true
		}
		want := map[string]bool{}
		for _, t := range userOut {
			if !had[t] {
				want[t] = true
			}
		}
		var add []json.RawMessage
		for _, o := range cfg.Outbounds {
			var t struct {
				Tag string `json:"tag"`
			}
			json.Unmarshal(o, &t)
			if want[t.Tag] {
				add = append(add, o)
			}
		}
		if len(add) > 0 {
			doc, _ := json.Marshal(map[string]any{"outbounds": add})
			f := filepath.Join(a.Cfg.DataDir, "xray-ado.json")
			if _, err := writeFileAtomic(f, doc, 0o600); err != nil {
				return err
			}
			_, err := a.xrayAPI(ctx, rt, "ado", f)
			os.Remove(f)
			if err != nil {
				return fmt.Errorf("ado: %w", err)
			}
		}
	}
	// Kick rules must precede admin and per-user rules, so a change of the
	// kick set (or of the per-user outbounds) replaces the whole routing rule
	// list (in rendered order) instead of appending: `adrules` without
	// -append swaps the router's rules.
	if !sameKeys(prev.Kicks, kicks) || outChanged || rulesChanged {
		doc, _ := json.Marshal(map[string]json.RawMessage{"routing": cfg.Routing})
		f := filepath.Join(a.Cfg.DataDir, "xray-rules.json")
		if _, err := writeFileAtomic(f, doc, 0o600); err != nil {
			return err
		}
		_, err := a.xrayAPI(ctx, rt, "adrules", f)
		os.Remove(f)
		if err != nil {
			return fmt.Errorf("adrules: %w", err)
		}
	}
	if outChanged {
		keep := map[string]bool{}
		for _, t := range userOut {
			keep[t] = true
		}
		var gone []string
		for _, t := range prevOut {
			if !keep[t] {
				gone = append(gone, t)
			}
		}
		if len(gone) > 0 {
			if _, err := a.xrayAPI(ctx, rt, append([]string{"rmo"}, gone...)...); err != nil {
				return fmt.Errorf("rmo: %w", err)
			}
		}
	}
	return nil
}

// KillXraySockets closes established xray connections from the given client
// IPs (xray keeps serving them after a user is removed or blocked). Other
// users behind the same IP reconnect transparently.
func (a *Agent) KillXraySockets(ctx context.Context, spec *contract.XraySpec, ips []string) {
	if a.Cfg.DryRun || spec == nil || len(ips) == 0 {
		return
	}
	ports := map[int]bool{}
	for _, ib := range spec.Inbounds {
		ports[ib.Port] = true
	}
	if len(ports) == 0 {
		return
	}
	pl := make([]int, 0, len(ports))
	for p := range ports {
		pl = append(pl, p)
	}
	sort.Ints(pl)
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		// ss reads "2a01::1" as host "2a01:" + port; IPv6 needs brackets.
		addr := ip
		if strings.Contains(ip, ":") {
			addr = "[" + ip + "]"
		}
		filter := []string{"-K", "-t", "dst", addr, "("}
		for i, p := range pl {
			if i > 0 {
				filter = append(filter, "or")
			}
			filter = append(filter, "sport", "=", ":"+strconv.Itoa(p))
		}
		filter = append(filter, ")")
		a.Runner.Run(ctx, "ss", filter...)
	}
}

func sameKeys(a, b map[string]json.RawMessage) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// XrayDrift reports inbounds whose live user count differs from the spec
// (a live update that silently did not apply). Unknown counts are ignored.
func (a *Agent) XrayDrift(ctx context.Context, spec *contract.XraySpec) []string {
	if a.Cfg.DryRun || spec == nil {
		return nil
	}
	rt := &XrayRuntime{Bin: a.xrayBin(), Runner: a.Runner}
	var drift []string
	for _, ib := range spec.Inbounds {
		out, err := a.xrayAPI(ctx, rt, "inboundusercount", "-tag="+ib.Tag)
		if err != nil {
			continue
		}
		var c struct {
			Count *int `json:"count"`
		}
		if json.Unmarshal([]byte(out), &c) != nil {
			continue
		}
		got := 0
		if c.Count != nil {
			got = *c.Count
		}
		want := len(ib.Users)
		if ib.Protocol == "shadowsocks" && ib.SSServerKey != "" {
			want++ // the node's reserved placeholder user (withSSPlaceholder)
		}
		if got != want {
			drift = append(drift, fmt.Sprintf("%s: running %d users, want %d", ib.Tag, got, want))
		}
	}
	return drift
}

// healXray restarts xray when its live users drifted from the desired state.
func (a *Agent) healXray(ctx context.Context) {
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	st = a.effectiveState(st) // held users are not running in xray
	if st == nil || st.Xray == nil || len(st.Xray.Inbounds) == 0 || !a.active(ctx, "vaslid-xray") {
		return
	}
	if d := a.XrayDrift(ctx, st.Xray); len(d) > 0 {
		a.mu.Lock()
		stale := a.xrayConfigStale
		a.mu.Unlock()
		if stale {
			// The config on disk could not be written: restarting would load
			// users that must be gone (real node, disk full: a held user came
			// back). Remove the extra users live and keep xray running.
			rt := &XrayRuntime{Bin: a.xrayBin(), Dir: filepath.Join(a.Cfg.EtcDir, "xray"), Runner: a.Runner}
			spec := a.withSSPlaceholder(st.Xray)
			noCert := func(contract.XrayInbound) (string, string) { return "", "" }
			err := a.xrayRemoveLive(ctx, rt, a.loadXrayApplied(), &spec, noCert)
			a.Log.Warn("xray users drifted while its config cannot be written; removed live, not restarting", "drift", strings.Join(d, "; "), "err", err)
			return
		}
		a.Log.Warn("xray users drifted from the desired state; restarting", "drift", strings.Join(d, "; "))
		os.Remove(a.xrayAppliedPath())
		a.systemctl(ctx, "restart", "vaslid-xray")
		a.mu.Lock()
		a.xrayRestarts++
		a.mu.Unlock()
	}
}
