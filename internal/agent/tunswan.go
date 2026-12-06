package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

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

const (
	tunSwanDir  = "/etc/vaslid/tunswan"
	tunSwanUnit = "vaslid-tunswan.service"
	tunSwanVICI = "unix:///run/vaslid-tunswan.vici"
	tunReqBase  = 20000 // reqids far from the node daemon's (1, 2, …)
)

const tunSwanConf = `# Managed by vaslid-agent. Do not edit.
# Tunnel IKE daemon (vaslid-tunswan.service), separate from the node's
# strongSwan: other ports, no routes, no virtual IPs, own vici socket.
charon-systemd {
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
    resolve {
      load = no
    }
    attr {
      load = no
    }
  }
}
swanctl {
  socket = unix:///run/vaslid-tunswan.vici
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
ExecStartPost=/usr/sbin/swanctl --load-all --noprompt --file /etc/vaslid/tunswan/swanctl.conf
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`

// RenderTunSwan renders the swanctl.conf of the IPsec tunnels.
func RenderTunSwan(specs []contract.TunnelSpec) string {
	sort.Slice(specs, func(i, j int) bool { return specs[i].Slot < specs[j].Slot })
	var b strings.Builder
	b.WriteString("# Managed by vaslid-agent. Do not edit.\nconnections {\n")
	for _, t := range specs {
		name := "tun" + strconv.Itoa(t.Slot)
		local, remote := "0.0.0.0/0", t.ExitLocal+"/32,"+t.InnerPeer+"/32"
		start, dpd := "start", "restart"
		if t.Role == "exit" {
			local, remote = t.ExitLocal+"/32,"+t.InnerLocal+"/32", "0.0.0.0/0"
			start, dpd = "none", "clear"
		}
		fmt.Fprintf(&b, "  %s {\n    version = 2\n    remote_addrs = %s\n    remote_port = %d\n    encap = yes\n", name, t.PeerAddr, contract.TunnelNATTPort)
		b.WriteString("    proposals = aes256gcm16-prfsha256-x25519,chacha20poly1305-prfsha256-x25519\n")
		b.WriteString("    dpd_delay = 10s\n    keyingtries = 0\n    rekey_time = 4h\n    over_time = 10m\n")
		fmt.Fprintf(&b, "    if_id_in = %d\n    if_id_out = %d\n", t.Slot, t.Slot)
		fmt.Fprintf(&b, "    local {\n      auth = psk\n      id = %s\n    }\n    remote {\n      auth = psk\n      id = %s\n    }\n", t.LocalID, t.PeerID)
		fmt.Fprintf(&b, "    children {\n      %s {\n        local_ts = %s\n        remote_ts = %s\n", name, local, remote)
		b.WriteString("        esp_proposals = aes256gcm16-x25519,chacha20poly1305-x25519\n")
		fmt.Fprintf(&b, "        reqid = %d\n        if_id_in = %d\n        if_id_out = %d\n", tunReqBase+t.Slot, t.Slot, t.Slot)
		fmt.Fprintf(&b, "        start_action = %s\n        dpd_action = %s\n        close_action = %s\n        rekey_time = 1h\n        replay_window = 1024\n      }\n    }\n  }\n", start, dpd, start)
	}
	b.WriteString("}\nsecrets {\n")
	for _, t := range specs {
		fmt.Fprintf(&b, "  ike-tun%d {\n    id-a = %s\n    id-b = %s\n    secret = \"%s\"\n  }\n", t.Slot, t.LocalID, t.PeerID, t.PSK)
	}
	b.WriteString("}\n")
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
	if _, err := os.Stat("/usr/sbin/charon-systemd"); err != nil && !a.Cfg.DryRun {
		return fmt.Errorf("strongSwan (charon-systemd) is not installed")
	}
	os.MkdirAll(dir, 0o700)
	writeFileAtomic(filepath.Join(dir, "strongswan.conf"), []byte(tunSwanConf), 0o600)
	unitChanged := false
	if b, _ := os.ReadFile(unit); string(b) != tunSwanService {
		writeFileAtomic(unit, []byte(tunSwanService), 0o644)
		a.systemctl(ctx, "daemon-reload")
		unitChanged = true
	}
	conf := RenderTunSwan(specs)
	changed := conf != a.tun.swan
	if changed {
		if _, err := writeFileAtomic(filepath.Join(dir, "swanctl.conf"), []byte(conf), 0o600); err != nil {
			return err
		}
	}
	if unitChanged || !a.active(ctx, tunSwanUnit) {
		if err := a.systemctl(ctx, "enable", "--now", tunSwanUnit); err != nil {
			return err
		}
		if unitChanged {
			a.systemctl(ctx, "restart", tunSwanUnit)
		}
		a.tun.swan = conf
		a.tun.swanKeys = tunSwanKeys(specs)
		return nil
	}
	if changed {
		if out, err := a.swanctlTun(ctx, "--load-all", "--noprompt", "--file", filepath.Join(tunSwanDir, "swanctl.conf")); err != nil {
			return fmt.Errorf("swanctl: %v %s", err, out)
		}
		// new keys or peers: renegotiate (the relay starts again by itself)
		for _, t := range specs {
			if prev, ok := a.tun.swanKeys[t.Slot]; ok && prev != tunSwanKey(t) {
				a.swanctlTun(ctx, "--terminate", "--ike", "tun"+strconv.Itoa(t.Slot), "--force", "--timeout", "3")
				if t.Role == "relay" {
					a.swanctlTun(ctx, "--initiate", "--child", "tun"+strconv.Itoa(t.Slot), "--timeout", "-1")
				}
			}
		}
		a.tun.swan = conf
		a.tun.swanKeys = tunSwanKeys(specs)
	}
	return nil
}

func (a *Agent) swanctlTun(ctx context.Context, args ...string) ([]byte, error) {
	// swanctl reads the socket from STRONGSWAN_CONF's swanctl section;
	// --uri is given too for older builds
	return a.Runner.Run(ctx, "env", append([]string{"STRONGSWAN_CONF=" + tunSwanDir + "/strongswan.conf", "swanctl"}, append(args, "--uri", tunSwanVICI)...)...)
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
	out, err := a.swanctlTun(ctx, "--list-sas", "--ike", "tun"+strconv.Itoa(t.Slot))
	if err != nil {
		return -1
	}
	if strings.Contains(string(out), "INSTALLED") {
		return 0
	}
	return -1
}
