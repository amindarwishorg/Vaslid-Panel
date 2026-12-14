package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// v1.6.0 (V-10/V-11/V-14): an address assigned at the provider (a secondary
// private IP of an ENI, an address of a new ENI, a Hetzner Floating IP) is
// configured on the OS by the agent, from the panel, instead of by hand
// (the owner's hot-add on AWS: the address was "(not configured)" until
// edited into netplan). The agent keeps its own list (os-addrs.json) and
// re-adds those addresses on start; netplan is never edited.

// OSAddr is an address the agent configured on an interface.
type OSAddr struct {
	LocalIP string `json:"local_ip"`
	Prefix  int    `json:"prefix"`
	Iface   string `json:"iface"`
}

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func (a *Agent) osAddrsPath() string { return filepath.Join(a.Cfg.DataDir, "os-addrs.json") }

func (a *Agent) loadOSAddrs() []OSAddr {
	var out []OSAddr
	if b, err := os.ReadFile(a.osAddrsPath()); err == nil {
		json.Unmarshal(b, &out)
	}
	return out
}

func (a *Agent) saveOSAddrs(l []OSAddr) error {
	sort.Slice(l, func(i, j int) bool { return l[i].LocalIP < l[j].LocalIP })
	b, _ := json.MarshalIndent(l, "", " ")
	_, err := writeFileAtomic(a.osAddrsPath(), b, 0o600)
	return err
}

// ConfigureIP configures local on the right interface: on EC2 only an
// address the instance metadata lists for one of its ENIs (interface found
// by the ENI's MAC, prefix from its subnet); on Hetzner a public IPv4 as /32
// on the main interface (Floating IP, verified by the panel through the
// Hetzner API). Already configured: nothing to do.
func (a *Agent) ConfigureIP(ctx context.Context, local string) (OSAddr, error) {
	ip := net.ParseIP(local)
	if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return OSAddr{}, fmt.Errorf("invalid address %q", local)
	}
	local = ip.To4().String()
	for _, x := range a.localAddrs(ctx) {
		if x.ip == local {
			return OSAddr{LocalIP: local, Prefix: x.prefix, Iface: x.iface}, nil
		}
	}
	oa, err := a.osAddrFor(ctx, local)
	if err != nil {
		return OSAddr{}, err
	}
	if !ifaceRe.MatchString(oa.Iface) || oa.Prefix < 8 || oa.Prefix > 32 {
		return OSAddr{}, fmt.Errorf("invalid interface %q/%d", oa.Iface, oa.Prefix)
	}
	if err := a.addOSAddr(ctx, oa); err != nil {
		return OSAddr{}, err
	}
	l := a.loadOSAddrs()
	keep := l[:0]
	for _, x := range l {
		if x.LocalIP != local {
			keep = append(keep, x)
		}
	}
	if err := a.saveOSAddrs(append(keep, oa)); err != nil {
		return oa, err
	}
	a.Log.Info("address configured on the OS", "local", local, "iface", oa.Iface, "prefix", oa.Prefix)
	return oa, nil
}

func (a *Agent) addOSAddr(ctx context.Context, oa OSAddr) error {
	if out, err := a.Runner.Run(ctx, "ip", "link", "set", "dev", oa.Iface, "up"); err != nil {
		return fmt.Errorf("ip link set %s up: %v %s", oa.Iface, err, strings.TrimSpace(string(out)))
	}
	if out, err := a.Runner.Run(ctx, "ip", "addr", "replace", oa.LocalIP+"/"+strconv.Itoa(oa.Prefix), "dev", oa.Iface); err != nil {
		return fmt.Errorf("ip addr add %s/%d dev %s: %v %s", oa.LocalIP, oa.Prefix, oa.Iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// restoreOSAddrs re-adds the agent's addresses after a reboot.
func (a *Agent) restoreOSAddrs(ctx context.Context) {
	have := map[string]bool{}
	for _, x := range a.localAddrs(ctx) {
		have[x.ip] = true
	}
	for _, oa := range a.loadOSAddrs() {
		if have[oa.LocalIP] || !ifaceRe.MatchString(oa.Iface) || net.ParseIP(oa.LocalIP) == nil {
			continue
		}
		if err := a.addOSAddr(ctx, oa); err != nil {
			a.Log.Warn("restore address", "local", oa.LocalIP, "err", err)
		}
	}
}

func (a *Agent) osAddrFor(ctx context.Context, local string) (OSAddr, error) {
	if oa, ec2, err := a.ec2AddrFor(ctx, local); ec2 {
		return oa, err
	}
	base := a.Cfg.IMDSBase
	if base == "" {
		base = "http://169.254.169.254"
	}
	m := &imds{base: base, http: &http.Client{Timeout: 2 * time.Second}}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if id, err := hetznerMeta(cctx, m.http, base, "instance-id"); err == nil && id != "" {
		ip := net.ParseIP(local)
		if ip.IsPrivate() {
			return OSAddr{}, fmt.Errorf("%s: a Hetzner Floating IP is public", local)
		}
		src := a.mainSource(ctx)
		for _, x := range a.localAddrs(ctx) {
			if x.ip == src {
				return OSAddr{LocalIP: local, Prefix: 32, Iface: x.iface}, nil
			}
		}
		return OSAddr{}, errors.New("main interface not found")
	}
	return OSAddr{}, errors.New("no cloud metadata (AWS or Hetzner): configure the address on the OS by hand")
}

// ec2AddrFor (v1.8.0) finds, on EC2, the interface and prefix of local:
// the ENI whose metadata lists it, by MAC. ec2 false: not an EC2 instance.
// An address of an ENI whose interface the OS does not show yet is an
// error, never the main interface: EC2's source/destination check drops
// traffic of an address on another ENI.
func (a *Agent) ec2AddrFor(ctx context.Context, local string) (oa OSAddr, ec2 bool, err error) {
	base := a.Cfg.IMDSBase
	if base == "" {
		base = "http://169.254.169.254"
	}
	if until := a.notEC2Until.Load(); until > 0 && time.Now().Unix() < until {
		return OSAddr{}, false, nil
	}
	m := &imds{base: base, http: &http.Client{Timeout: 2 * time.Second}}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if _, err := m.get(cctx, "instance-id"); err != nil {
		// not EC2 (or no metadata service): do not wait for it again on
		// every apply while it holds the apply lock
		a.notEC2Until.Store(time.Now().Add(10 * time.Minute).Unix())
		return OSAddr{}, false, nil
	}
	macs, _ := m.get(cctx, "network/interfaces/macs/")
	for _, mac := range strings.Fields(macs) {
		mac = strings.TrimSuffix(mac, "/")
		locals, _ := m.get(cctx, "network/interfaces/macs/"+mac+"/local-ipv4s")
		if !containsField(locals, local) {
			continue
		}
		cidr, _ := m.get(cctx, "network/interfaces/macs/"+mac+"/subnet-ipv4-cidr-block")
		_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return OSAddr{}, true, fmt.Errorf("subnet of %s: %q", mac, cidr)
		}
		prefix, _ := n.Mask.Size()
		if n.IP.To4() == nil || prefix < 8 || prefix > 32 {
			return OSAddr{}, true, fmt.Errorf("subnet of %s: %q out of range", mac, cidr)
		}
		iface := a.ifaceByMAC(mac)
		if iface == "" {
			return OSAddr{}, true, fmt.Errorf("no interface with MAC %s yet (a new ENI: wait until the OS sees it, then retry)", mac)
		}
		if !ifaceRe.MatchString(iface) {
			return OSAddr{}, true, fmt.Errorf("invalid interface %q", iface)
		}
		return OSAddr{LocalIP: local, Prefix: prefix, Iface: iface}, true, nil
	}
	return OSAddr{}, true, fmt.Errorf("%s is not assigned to this instance (EC2 metadata)", local)
}

func containsField(s, v string) bool {
	for _, f := range strings.Fields(s) {
		if f == v {
			return true
		}
	}
	return false
}

// ifaceByMAC finds the interface with mac in /sys/class/net.
func (a *Agent) ifaceByMAC(mac string) string {
	dir := a.Cfg.sys("/sys/class/net")
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "address"))
		if err == nil && strings.EqualFold(strings.TrimSpace(string(b)), mac) {
			return e.Name()
		}
	}
	return ""
}
