package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
)

// Carrier engines (v1.6.0, V-06): the kernel WireGuard tunnel of the
// WireGuard engine (vtS, keys, AllowedIPs, fail-closed routing, real client
// address on the exit) whose UDP packets cross the relay→exit link inside
// another transport, run by a per-tunnel unit vaslid-tuncar-<slot>:
//
//	relay wg vtS → 127.0.0.1:LocalPort ─ carrier client ═(REALITY/TCP or Hysteria2/QUIC)═>
//	  exit carrier server :Port → 127.0.0.1:WGPort (the exit's wg vtS)
//
// The exit's carrier server forwards to nothing but its own WireGuard port
// on 127.0.0.1 (no open proxy); everything else is refused. Encryption and
// replay protection are WireGuard's (the carrier adds its own TLS/QUIC
// layer); key rotation rotates the carrier secrets too.

var (
	carrierUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	carrierB64Re  = regexp.MustCompile(`^[A-Za-z0-9_-]{32,64}$`)
	carrierSIDRe  = regexp.MustCompile(`^[0-9a-f]{2,16}$`)
	carrierPinRe  = regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`)
	carrierSNIRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

func validCarrier(t contract.TunnelSpec) error {
	c := t.Carrier
	if c == nil {
		return errors.New("carrier missing")
	}
	for _, p := range []int{c.Port, c.LocalPort, c.WGPort} {
		if p < 1024 || p > 65535 {
			return fmt.Errorf("carrier port %d", p)
		}
	}
	if c.WGPort != t.Port || c.LocalPort == c.WGPort {
		return errors.New("carrier ports")
	}
	switch t.Engine {
	case contract.TunnelWGReality:
		if !carrierUUIDRe.MatchString(c.UUID) || !carrierSIDRe.MatchString(c.ShortID) || !carrierSNIRe.MatchString(c.ServerName) {
			return errors.New("reality settings")
		}
		if t.Role == "exit" && !carrierB64Re.MatchString(c.RealityPriv) || t.Role == "relay" && !carrierB64Re.MatchString(c.RealityPub) {
			return errors.New("reality key")
		}
	case contract.TunnelWGHysteria:
		if !carrierB64Re.MatchString(c.Password) || !carrierB64Re.MatchString(c.Obfs) || c.Port == c.WGPort {
			return errors.New("hysteria2 settings")
		}
		if t.Role == "exit" {
			if blk, _ := pem.Decode([]byte(c.CertPEM)); blk == nil || blk.Type != "CERTIFICATE" {
				return errors.New("hysteria2 certificate")
			}
			if blk, _ := pem.Decode([]byte(c.KeyPEM)); blk == nil || !strings.Contains(blk.Type, "PRIVATE KEY") {
				return errors.New("hysteria2 key")
			}
		} else if !carrierPinRe.MatchString(c.CertSHA256) {
			return errors.New("hysteria2 pin")
		}
	}
	return nil
}

func carrierUnit(slot int) string { return "vaslid-tuncar-" + strconv.Itoa(slot) }

// frameUnit is the unit of a framed carrier's framer (v1.7.0).
func frameUnit(slot int) string { return "vaslid-tunframe-" + strconv.Itoa(slot) }

// frameService runs the agent binary as the framer of t (no capability,
// loopback ports above 1024 only).
func frameService(t contract.TunnelSpec, agentBin string) string {
	args := fmt.Sprintf("relay %d", t.Carrier.LocalPort)
	if t.Role == "exit" {
		args = fmt.Sprintf("exit %d %d", t.Carrier.LocalPort, t.Carrier.WGPort)
	}
	return fmt.Sprintf(`# Managed by vaslid-agent. Do not edit.
[Unit]
Description=Vaslid tunnel %d framer (%s, %s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s tunframe %s
Restart=always
RestartSec=1
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_UNIX
LimitNOFILE=1024

[Install]
WantedBy=multi-user.target
`, t.Slot, t.Engine, t.Role, agentBin, args)
}

// agentBinary is the path of the running agent (the framer runs it).
var agentBinary = func() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/local/bin/vaslid-agent"
}

// RenderCarrier renders the carrier config (xray JSON or hysteria YAML) of
// one side and the files it needs (Hysteria2 certificate and key).
func RenderCarrier(t contract.TunnelSpec, dir string) (string, map[string]string, error) {
	c := t.Carrier
	files := map[string]string{}
	wg := "127.0.0.1:" + strconv.Itoa(c.WGPort)
	switch t.Engine {
	case contract.TunnelWGReality:
		var cfg map[string]any
		// framed (v1.7.0): the datagrams arrive as a TCP stream from the
		// framer (relay) and go to the framer's TCP port (exit)
		netw, target := "udp", c.WGPort
		if c.Framed {
			netw, target = "tcp", c.LocalPort
		}
		if t.Role == "exit" {
			cfg = map[string]any{
				"log": map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{"tag": "carrier", "listen": "0.0.0.0", "port": c.Port, "protocol": "vless",
					"settings": map[string]any{"clients": []any{map[string]any{"id": c.UUID}}, "decryption": "none"},
					"streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
						"dest": c.ServerName + ":443", "serverNames": []string{c.ServerName}, "privateKey": c.RealityPriv, "shortIds": []string{c.ShortID}}}}},
				"outbounds": []any{map[string]any{"tag": "wg", "protocol": "freedom", "settings": map[string]any{
					// Xray 26.x blocks loopback targets of a freedom outbound
					// by default: allow exactly the WireGuard port (framed: the
					// framer's TCP port), block the rest
					"finalRules": []any{
						map[string]any{"action": "allow", "network": netw, "ip": []string{"127.0.0.1"}, "port": strconv.Itoa(target)},
						map[string]any{"action": "block"}}}},
					map[string]any{"tag": "deny", "protocol": "blackhole"}},
				// only the local WireGuard port: never an open proxy
				"routing": map[string]any{"rules": []any{
					map[string]any{"type": "field", "ip": []string{"127.0.0.1"}, "port": strconv.Itoa(target), "network": netw, "outboundTag": "wg"},
					map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "deny"}}},
			}
		} else {
			cfg = map[string]any{
				"log": map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{"tag": "wg", "listen": "127.0.0.1", "port": c.LocalPort, "protocol": "dokodemo-door",
					"settings": map[string]any{"address": "127.0.0.1", "port": target, "network": netw}}},
				"outbounds": []any{map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{
					"address": t.PeerAddr, "port": c.Port, "users": []any{map[string]any{"id": c.UUID, "encryption": "none"}}}}},
					"streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
						"serverName": c.ServerName, "publicKey": c.RealityPub, "shortId": c.ShortID, "fingerprint": "chrome"}}}},
			}
		}
		b, err := json.MarshalIndent(cfg, "", " ")
		return string(b), files, err
	case contract.TunnelWGHysteria:
		var b strings.Builder
		if t.Role == "exit" {
			cert, key := filepath.Join(dir, carrierUnit(t.Slot)+".crt"), filepath.Join(dir, carrierUnit(t.Slot)+".key")
			files[cert], files[key] = c.CertPEM, c.KeyPEM
			fmt.Fprintf(&b, "listen: :%d\ntls:\n  cert: %s\n  key: %s\nauth:\n  type: password\n  password: %q\n", c.Port, cert, key, c.Password)
			fmt.Fprintf(&b, "obfs:\n  type: salamander\n  salamander:\n    password: %q\n", c.Obfs)
			// only the local WireGuard port: never an open proxy
			fmt.Fprintf(&b, "acl:\n  inline:\n    - direct(127.0.0.1/32, udp/%d)\n    - reject(all)\n", c.WGPort)
			b.WriteString("disableUDP: false\n")
		} else {
			fmt.Fprintf(&b, "server: %s\nauth: %q\n", net.JoinHostPort(t.PeerAddr, strconv.Itoa(c.Port)), c.Password)
			// the certificate is pinned (self-signed, made by the panel)
			fmt.Fprintf(&b, "tls:\n  sni: tunnel.vaslid\n  insecure: true\n  pinSHA256: %q\n", c.CertSHA256)
			fmt.Fprintf(&b, "obfs:\n  type: salamander\n  salamander:\n    password: %q\n", c.Obfs)
			fmt.Fprintf(&b, "udpForwarding:\n  - listen: 127.0.0.1:%d\n    remote: %s\n    timeout: 300s\n", c.LocalPort, wg)
		}
		return b.String(), files, nil
	}
	return "", nil, fmt.Errorf("engine %q has no carrier", t.Engine)
}

// carrierService is the unit of one tunnel's carrier: root without any
// capability (ports above 1024), read-only system, no new privileges.
func carrierService(t contract.TunnelSpec, bin, cfg string) string {
	cmd := bin + " run -c " + cfg
	if t.Engine == contract.TunnelWGHysteria {
		role := "client"
		if t.Role == "exit" {
			role = "server"
		}
		cmd = bin + " " + role + " -c " + cfg + " --disable-update-check"
	}
	return fmt.Sprintf(`# Managed by vaslid-agent. Do not edit.
[Unit]
Description=Vaslid tunnel %d carrier (%s, %s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=2
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, t.Slot, t.Engine, t.Role, cmd)
}

// tunCarrier writes and (re)starts the carrier of t when it changed.
func (a *Agent) tunCarrier(ctx context.Context, t contract.TunnelSpec) error {
	dir := a.tunDir()
	name := carrierUnit(t.Slot)
	ext := ".json"
	bin := a.xrayBin()
	if t.Engine == contract.TunnelWGHysteria {
		ext, bin = ".yaml", filepath.Join(a.Cfg.BinDir, "hysteria")
	}
	cfgPath := filepath.Join(dir, name+ext)
	body, files, err := RenderCarrier(t, dir)
	if err != nil {
		return err
	}
	changed := false
	for p, content := range files {
		c, err := writeFileAtomic(p, []byte(content), 0o600)
		if err != nil {
			return err
		}
		changed = changed || c
	}
	c, err := writeFileAtomic(cfgPath, []byte(body), 0o600)
	if err != nil {
		return err
	}
	changed = changed || c
	// the other engine's leftovers of this slot
	for _, e := range []string{".json", ".yaml"} {
		if e != ext {
			os.Remove(filepath.Join(dir, name+e))
		}
	}
	unit := a.Cfg.sys("/etc/systemd/system/" + name + ".service")
	uc, err := writeFileAtomic(unit, []byte(carrierService(t, bin, cfgPath)), 0o644)
	if err != nil {
		return err
	}
	if uc {
		if out, err := a.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("daemon-reload: %v %s", err, out)
		}
	}
	if changed || uc || !a.active(ctx, name) || a.udpBuffersRaised {
		if out, err := a.Runner.Run(ctx, "systemctl", "enable", "--now", name); err != nil {
			return fmt.Errorf("start %s: %v %s", name, err, out)
		}
		if out, err := a.Runner.Run(ctx, "systemctl", "restart", name); err != nil {
			return fmt.Errorf("restart %s: %v %s", name, err, out)
		}
	}
	return a.tunFramer(ctx, t)
}

// tunFramer runs (framed carrier) or removes the framer of t.
func (a *Agent) tunFramer(ctx context.Context, t contract.TunnelSpec) error {
	name := frameUnit(t.Slot)
	unit := a.Cfg.sys("/etc/systemd/system/" + name + ".service")
	if t.Carrier == nil || !t.Carrier.Framed {
		if _, err := os.Stat(unit); err == nil {
			a.Runner.Run(ctx, "systemctl", "disable", "--now", name)
			os.Remove(unit)
			a.Runner.Run(ctx, "systemctl", "daemon-reload")
		}
		return nil
	}
	uc, err := writeFileAtomic(unit, []byte(frameService(t, agentBinary())), 0o644)
	if err != nil {
		return err
	}
	if uc {
		if out, err := a.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("daemon-reload: %v %s", err, out)
		}
	}
	if uc || !a.active(ctx, name) || a.udpBuffersRaised {
		if out, err := a.Runner.Run(ctx, "systemctl", "enable", "--now", name); err != nil {
			return fmt.Errorf("start %s: %v %s", name, err, out)
		}
		if out, err := a.Runner.Run(ctx, "systemctl", "restart", name); err != nil {
			return fmt.Errorf("restart %s: %v %s", name, err, out)
		}
	}
	return nil
}

// tunCarrierStop removes the carrier of slot (no-op when there is none).
func (a *Agent) tunCarrierStop(ctx context.Context, slot int) {
	if fu := a.Cfg.sys("/etc/systemd/system/" + frameUnit(slot) + ".service"); fileExists(fu) {
		a.Runner.Run(ctx, "systemctl", "disable", "--now", frameUnit(slot))
		os.Remove(fu)
		a.Runner.Run(ctx, "systemctl", "daemon-reload")
	}
	name := carrierUnit(slot)
	unit := a.Cfg.sys("/etc/systemd/system/" + name + ".service")
	if _, err := os.Stat(unit); err != nil {
		return
	}
	a.Runner.Run(ctx, "systemctl", "disable", "--now", name)
	os.Remove(unit)
	a.Runner.Run(ctx, "systemctl", "daemon-reload")
	for _, e := range []string{".json", ".yaml", ".crt", ".key"} {
		os.Remove(filepath.Join(a.tunDir(), name+e))
	}
}

// carrierPinOf is the AA:BB:… SHA-256 of a PEM certificate (tests).
func carrierPinOf(certPEM string) string {
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return ""
	}
	sum := sha256.Sum256(blk.Bytes)
	parts := make([]string, len(sum))
	for i, c := range sum {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return strings.Join(parts, ":")
}
