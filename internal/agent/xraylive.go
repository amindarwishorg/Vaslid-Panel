package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
}

// XrayKickTag is the routing ruleTag of a device-limit kick.
func XrayKickTag(uid int64, ip string) string {
	return "vaslid-kick-" + strconv.FormatInt(uid, 10) + "-" + strings.NewReplacer(".", "_", ":", "_").Replace(ip)
}

// XraySkeleton is a digest of the configuration without clients and kick
// rules. Equal skeletons mean only users/kicks differ.
func XraySkeleton(spec *contract.XraySpec, limits map[int64]int, certFor func(contract.XrayInbound) (string, string)) (string, error) {
	sk := *spec
	sk.Inbounds = make([]contract.XrayInbound, len(spec.Inbounds))
	for i, ib := range spec.Inbounds {
		ib.Users = nil
		sk.Inbounds[i] = ib
	}
	b, err := RenderXray(&sk, limits, certFor)
	if err != nil {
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

// xrayClients maps inbound tag -> email -> rendered client object.
func xrayClients(spec *contract.XraySpec, certFor func(contract.XrayInbound) (string, string)) (map[string]map[string]any, map[string]string, error) {
	out := map[string]map[string]any{}
	protos := map[string]string{}
	for _, ib := range spec.Inbounds {
		protos[ib.Tag] = ib.Protocol
		m, err := xrayInbound(ib, certFor)
		if err != nil {
			return nil, nil, err
		}
		cl := map[string]any{}
		for _, c := range m["settings"].(map[string]any)["clients"].([]any) {
			cm := c.(map[string]any)
			cl[cm["email"].(string)] = cm
		}
		out[ib.Tag] = cl
	}
	return out, protos, nil
}

func (a *Agent) xrayAPI(ctx context.Context, rt *XrayRuntime, args ...string) error {
	full := append([]string{"api", args[0], fmt.Sprintf("--server=127.0.0.1:%d", XrayAPIPort)}, args[1:]...)
	_, err := a.Runner.Run(ctx, rt.Bin, full...)
	return err
}

// xrayLive moves the running xray from prev to next without a restart.
func (a *Agent) xrayLive(ctx context.Context, rt *XrayRuntime, prev *xrayApplied, next *contract.XraySpec, kicks map[string]json.RawMessage, rendered []byte, certFor func(contract.XrayInbound) (string, string)) error {
	if a.Cfg.DryRun {
		return nil
	}
	before, _, err := xrayClients(&prev.Spec, certFor)
	if err != nil {
		return err
	}
	after, protos, err := xrayClients(next, certFor)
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
			if err := a.xrayAPI(ctx, rt, append([]string{"rmu", "-tag=" + tag}, removed...)...); err != nil {
				return fmt.Errorf("rmu %s: %w", tag, err)
			}
		}
		if len(added) > 0 {
			doc, _ := json.Marshal(map[string]any{"inbounds": []any{map[string]any{"tag": tag, "protocol": protos[tag], "settings": map[string]any{"clients": added}}}})
			f := filepath.Join(a.Cfg.DataDir, "xray-adu.json")
			if _, err := writeFileAtomic(f, doc, 0o600); err != nil {
				return err
			}
			err := a.xrayAPI(ctx, rt, "adu", f)
			os.Remove(f)
			if err != nil {
				return fmt.Errorf("adu %s: %w", tag, err)
			}
		}
	}
	// Kick rules must precede admin and shaped rules, so a change of the kick
	// set replaces the whole routing rule list (in rendered order) instead of
	// appending: `adrules` without -append swaps the router's rules.
	if !sameKeys(prev.Kicks, kicks) {
		var cfg struct {
			Routing json.RawMessage `json:"routing"`
		}
		if err := json.Unmarshal(rendered, &cfg); err != nil || len(cfg.Routing) == 0 {
			return fmt.Errorf("routing section missing")
		}
		doc, _ := json.Marshal(map[string]json.RawMessage{"routing": cfg.Routing})
		f := filepath.Join(a.Cfg.DataDir, "xray-rules.json")
		if _, err := writeFileAtomic(f, doc, 0o600); err != nil {
			return err
		}
		err := a.xrayAPI(ctx, rt, "adrules", f)
		os.Remove(f)
		if err != nil {
			return fmt.Errorf("adrules: %w", err)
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
		filter := []string{"-K", "-t", "dst", ip, "("}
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
