package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// IPsec tunnel engine: a second strongSwan daemon (charon-systemd) with its
// own configuration, ports (51500/51501), vici socket and systemd unit, so
// the node's IKEv2/XAuth/L2TP daemon on 500/4500 is never touched and a
// relay can forward the clients' 500/4500. Route-based: every tunnel is an
// XFRM interface vtS (if_id S) and its CHILD_SA carries if_id S, so its
// policies apply only to what is routed into vtS. IKEv2 with a per-tunnel
// 256-bit PSK, AES-256-GCM, X25519 (PFS on every rekey), forced UDP
// encapsulation (NAT on cloud addresses), DPD every 10 s; the relay
// initiates and restarts the SA whenever it drops.
//
// The agent configures the daemon over its VICI socket (connections and
// the PSK in memory, no secret on disk), not with swanctl: Ubuntu's
// AppArmor profile of swanctl allows only the standard configuration
// paths and /run/charon.vici (found on the real relay: "abort
// initialization due to invalid configuration"). After a daemon restart
// the agent loads them again within 10 s (tunHeal).

const (
	tunSwanDir  = "/etc/vaslid/tunswan"
	tunSwanUnit = "vaslid-tunswan.service"
	tunSwanVICI = "/run/vaslid-tunswan.vici"
	tunReqBase  = 20000 // reqids far from the node daemon's (1, 2, …)
)

const tunSwanConf = `# Managed by vaslid-agent. Do not edit.
# Tunnel IKE daemon (vaslid-tunswan.service), separate from the node's
# strongSwan: other ports, no routes, no virtual IPs, own vici socket.
charon-systemd {
  # only what a PSK tunnel needs. Without a list charon loads every plugin
  # of the build; farp then answers ARP for every address of a CHILD_SA's
  # remote selector, which on an exit (0.0.0.0/0) includes the default
  # gateway: the node lost all its addresses (found on the real AWS exit).
  load = random nonce openssl aes sha2 sha1 hmac kdf gcm chapoly curve25519 kernel-netlink socket-default vici
  port = 51500
  port_nat_t = 51501
  install_routes = no
  install_virtual_ip = no
  retransmit_tries = 4
  journal {
    default = -1
    ike = 0
    cfg = 0
  }
  plugins {
    vici {
      socket = unix:///run/vaslid-tunswan.vici
    }
  }
}
`

const tunSwanService = `# Managed by vaslid-agent. Do not edit.
[Unit]
Description=Vaslid relay tunnels (IKEv2/IPsec, ports 51500/51501)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
Environment=STRONGSWAN_CONF=/etc/vaslid/tunswan/strongswan.conf
ExecStart=/usr/sbin/charon-systemd
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`

// tunSwanConn is the VICI load-conn message of one tunnel (IKEv2, PSK,
// route-based with if_id = slot).
func tunSwanConn(t contract.TunnelSpec) map[string]any {
	name := "tun" + strconv.Itoa(t.Slot)
	local, remote := []string{"0.0.0.0/0"}, []string{t.ExitLocal + "/32", t.InnerPeer + "/32"}
	start, dpd := "start", "restart"
	if t.Role == "exit" {
		local, remote = []string{t.ExitLocal + "/32", t.InnerLocal + "/32"}, []string{"0.0.0.0/0"}
		start, dpd = "none", "clear"
	}
	slot := strconv.Itoa(t.Slot)
	return map[string]any{name: map[string]any{
		"version":      "2",
		"remote_addrs": []string{t.PeerAddr},
		"remote_port":  strconv.Itoa(contract.TunnelNATTPort),
		"encap":        "yes",
		"proposals":    []string{"aes256gcm16-prfsha256-x25519", "chacha20poly1305-prfsha256-x25519"},
		"dpd_delay":    "10s",
		"keyingtries":  "0",
		"rekey_time":   "4h",
		"over_time":    "10m",
		"if_id_in":     slot,
		"if_id_out":    slot,
		"local":        map[string]any{"auth": "psk", "id": t.LocalID},
		"remote":       map[string]any{"auth": "psk", "id": t.PeerID},
		"children": map[string]any{name: map[string]any{
			"local_ts":      local,
			"remote_ts":     remote,
			"esp_proposals": []string{"aes256gcm16-x25519", "chacha20poly1305-x25519"},
			"reqid":         strconv.Itoa(tunReqBase + t.Slot),
			"if_id_in":      slot,
			"if_id_out":     slot,
			"start_action":  start,
			"dpd_action":    dpd,
			"close_action":  start,
			"rekey_time":    "1h",
			"replay_window": "1024",
		}},
	}}
}

// RenderTunSwan describes the tunnels' daemon configuration as text (tests
// and diagnostics; the PSK is never part of it).
func RenderTunSwan(specs []contract.TunnelSpec) string {
	sort.Slice(specs, func(i, j int) bool { return specs[i].Slot < specs[j].Slot })
	var b strings.Builder
	var walk func(m map[string]any, ind string)
	walk = func(m map[string]any, ind string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch v := m[k].(type) {
			case string:
				fmt.Fprintf(&b, "%s%s = %s\n", ind, k, v)
			case []string:
				fmt.Fprintf(&b, "%s%s = %s\n", ind, k, strings.Join(v, ","))
			case map[string]any:
				fmt.Fprintf(&b, "%s%s {\n", ind, k)
				walk(v, ind+"  ")
				fmt.Fprintf(&b, "%s}\n", ind)
			}
		}
	}
	for _, t := range specs {
		walk(tunSwanConn(t), "")
	}
	return b.String()
}

// tunSwan runs the tunnel IKE daemon with the IPsec tunnels (stopped when
// there are none).
func (a *Agent) tunSwan(ctx context.Context, specs []contract.TunnelSpec) error {
	dir := a.Cfg.sys(tunSwanDir)
	unit := a.Cfg.sys("/etc/systemd/system/" + tunSwanUnit)
	if len(specs) == 0 {
		if _, err := os.Stat(unit); err == nil {
			a.systemctl(ctx, "disable", "--now", tunSwanUnit)
			os.Remove(unit)
			os.RemoveAll(dir)
			a.systemctl(ctx, "daemon-reload")
		}
		a.tun.swan, a.tun.swanKeys = "", nil
		return nil
	}
	if a.Cfg.DryRun {
		return nil
	}
	if _, err := os.Stat("/usr/sbin/charon-systemd"); err != nil {
		return fmt.Errorf("strongSwan (charon-systemd) is not installed")
	}
	os.MkdirAll(dir, 0o700)
	os.Remove(filepath.Join(dir, "swanctl.conf")) // dev builds wrote the PSK there
	writeFileAtomic(filepath.Join(dir, "strongswan.conf"), []byte(tunSwanConf), 0o600)
	if b, _ := os.ReadFile(unit); string(b) != tunSwanService {
		writeFileAtomic(unit, []byte(tunSwanService), 0o644)
		a.systemctl(ctx, "daemon-reload")
		a.systemctl(ctx, "enable", tunSwanUnit)
		a.systemctl(ctx, "restart", tunSwanUnit)
	} else if !a.active(ctx, tunSwanUnit) {
		if err := a.systemctl(ctx, "enable", "--now", tunSwanUnit); err != nil {
			return err
		}
	}
	return a.tunSwanLoad(specs)
}

// tunSwanDial connects to the tunnel daemon's VICI socket (it may still be
// starting: up to 10 s).
func tunSwanDial() (net.Conn, error) {
	var err error
	for i := 0; i < 20; i++ {
		var c net.Conn
		if c, err = net.DialTimeout("unix", tunSwanVICI, 2*time.Second); err == nil {
			return c, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil, fmt.Errorf("tunnel IKE daemon: %v", err)
}

// tunSwanLoad brings the daemon's connections and PSKs to the wanted
// tunnels: loads missing or changed ones, removes the others, and
// renegotiates a tunnel whose keys or peer changed.
func (a *Agent) tunSwanLoad(specs []contract.TunnelSpec) error {
	conn, err := tunSwanDial()
	if err != nil {
		return err
	}
	defer conn.Close()
	m, err := viciCommandAny(conn, "get-conns", nil)
	if err != nil {
		return err
	}
	loaded := map[string]bool{}
	if l, ok := m["conns"].([]string); ok {
		for _, n := range l {
			loaded[n] = true
		}
	}
	m, err = viciCommandAny(conn, "get-shared", nil)
	if err != nil {
		return err
	}
	secrets := map[string]bool{}
	if l, ok := m["keys"].([]string); ok {
		for _, n := range l {
			secrets[n] = true
		}
	}
	want := map[string]bool{}
	conf := RenderTunSwan(append([]contract.TunnelSpec(nil), specs...))
	var errs []string
	for _, t := range specs {
		name := "tun" + strconv.Itoa(t.Slot)
		want[name] = true
		prev, known := a.tun.swanKeys[t.Slot]
		stale := known && prev != tunSwanKey(t)
		if stale && loaded[name] {
			// new keys or peer: drop the SA (and the relay's connection, so
			// loading it again starts a new one)
			viciCommandAny(conn, "terminate", map[string]any{"ike": name, "force": "yes", "timeout": "3000"})
			viciCommandAny(conn, "unload-conn", map[string]any{"name": name})
			loaded[name] = false
		}
		if stale || !secrets["ike-"+name] {
			r, err := viciCommandAny(conn, "load-shared", map[string]any{"id": "ike-" + name, "type": "IKE", "data": t.PSK, "owners": []string{t.LocalID, t.PeerID}})
			if err != nil {
				return err
			}
			if r.str("success") != "yes" {
				errs = append(errs, name+" psk: "+r.str("errmsg"))
				continue
			}
		}
		if !loaded[name] || a.tun.swan != conf {
			// unchanged connections are left alone by charon
			r, err := viciCommandAny(conn, "load-conn", tunSwanConn(t))
			if err != nil {
				return err
			}
			if r.str("success") != "yes" {
				errs = append(errs, name+": "+r.str("errmsg"))
			}
		}
	}
	for n := range loaded {
		if strings.HasPrefix(n, "tun") && !want[n] {
			viciCommandAny(conn, "terminate", map[string]any{"ike": n, "force": "yes", "timeout": "3000"})
			viciCommandAny(conn, "unload-conn", map[string]any{"name": n})
		}
	}
	for id := range secrets {
		if strings.HasPrefix(id, "ike-tun") && !want[strings.TrimPrefix(id, "ike-")] {
			viciCommandAny(conn, "unload-shared", map[string]any{"id": id})
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	a.tun.swan = conf
	a.tun.swanKeys = tunSwanKeys(specs)
	return nil
}

// tunSwanComplete reports whether the daemon runs and has every tunnel's
// connection loaded (one VICI call).
func (a *Agent) tunSwanComplete(specs []contract.TunnelSpec) bool {
	conn, err := net.DialTimeout("unix", tunSwanVICI, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	m, err := viciCommandAny(conn, "get-conns", nil)
	if err != nil {
		return false
	}
	have := map[string]bool{}
	if l, ok := m["conns"].([]string); ok {
		for _, n := range l {
			have[n] = true
		}
	}
	for _, t := range specs {
		if !have["tun"+strconv.Itoa(t.Slot)] {
			return false
		}
	}
	return true
}

// tunSwanKey identifies what makes a tunnel's SA stale.
func tunSwanKey(t contract.TunnelSpec) string {
	return strings.Join([]string{t.PeerAddr, t.LocalID, t.PeerID, t.PSK, t.ExitLocal, t.InnerLocal}, "|")
}

func tunSwanKeys(specs []contract.TunnelSpec) map[int]string {
	out := map[int]string{}
	for _, t := range specs {
		out[t.Slot] = tunSwanKey(t)
	}
	return out
}

// tunSwanAge: 0 when the tunnel's CHILD_SA is installed, -1 otherwise
// (DPD removes a dead SA within ~40 s).
func (a *Agent) tunSwanAge(ctx context.Context, t contract.TunnelSpec) int64 {
	conn, err := net.DialTimeout("unix", tunSwanVICI, 2*time.Second)
	if err != nil {
		return -1
	}
	defer conn.Close()
	sas, err := viciListSAs(conn)
	if err != nil {
		return -1
	}
	name := "tun" + strconv.Itoa(t.Slot)
	for _, sa := range sas {
		if sa.Conn != name {
			continue
		}
		for _, c := range sa.Children {
			if c.State == "INSTALLED" {
				return 0
			}
		}
	}
	return -1
}
