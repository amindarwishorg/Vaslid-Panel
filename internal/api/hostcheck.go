package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
	"github.com/amindarwishorg/vaslid-panel/internal/subscription"
)

// Cloudflare's published edge ranges (https://www.cloudflare.com/ips/): an
// address in them means the DNS record is proxied ("orange cloud").
var cloudflareNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
		"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14",
		"172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
		"2a06:98c0::/29", "2c0f:f248::/32"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func isCloudflare(ip net.IP) bool {
	for _, n := range cloudflareNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// HostCheck is the result of checking a host the way a client would.
type HostCheck struct {
	Address    string   `json:"address"`
	Port       int      `json:"port"`
	Security   string   `json:"security"` // none|tls|reality|(protocol)
	SNI        string   `json:"sni"`
	Resolved   []string `json:"resolved"`
	NodeIPs    []string `json:"node_ips"`
	Cloudflare bool     `json:"cloudflare"`
	DNSMatch   bool     `json:"dns_match"`
	Reachable  bool     `json:"reachable"`
	Verified   bool     `json:"verified"` // certificate chain valid for the SNI
	Insecure   bool     `json:"insecure"` // the link disables verification
	Pinned     bool     `json:"pinned"`
	Subject    string   `json:"subject,omitempty"`
	Issuer     string   `json:"issuer,omitempty"`
	NotAfter   int64    `json:"not_after,omitempty"`
	Issues     []string `json:"issues"`
	OK         bool     `json:"ok"`
	// Levels (v1.2.0, §21): how far the host is proven to work, each level
	// from its own evidence; a later level never implies an earlier one.
	Levels HostLevels `json:"levels"`
}

// HostLevels: yes | no | unknown (cannot be decided from the panel), with
// the evidence in Notes.
type HostLevels struct {
	Configured      string   `json:"configured"`       // the core is active on the host's node and applied
	Listening       string   `json:"listening"`        // the node reports the daemon running with the port open
	Reachable       string   `json:"reachable"`        // TCP/TLS from the panel; UDP: unknown
	Authenticated   string   `json:"authenticated"`    // a user session of this protocol on the node in the last 24 h
	TrafficVerified string   `json:"traffic_verified"` // bytes counted today for this protocol on the node
	Notes           []string `json:"notes"`
}

// checkHost: POST /api/hosts/{id}/check — resolves the host address,
// detects a Cloudflare-proxied record, and for TLS hosts makes a real TLS
// handshake with the link's server name and verifies the certificate chain
// (system roots) and name, like Hiddify/Xray clients do. Admin only; dials
// only the host's own address and port with short timeouts.
func (s *Server) checkHost(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	h, err := s.S.GetHost(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	ctx := r.Context()
	if !principal(r).Owner {
		// admins with the hosts permission cannot use the check to probe
		// the panel's own network (security review: SSRF)
		ctx = context.WithValue(ctx, publicOnlyKey{}, true)
	}
	writeJSON(w, 200, s.runHostCheck(ctx, h))
}

type publicOnlyKey struct{}

// publicDialControl refuses loopback, private, link-local, CGNAT and
// unspecified destinations (checked on the resolved address at connect
// time, so DNS rebinding does not bypass it).
func publicDialControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !publicIP(ip) {
		return fmt.Errorf("address %s is not a public address", host)
	}
	return nil
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func publicIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || cgnat.Contains(ip))
}

func (s *Server) runHostCheck(ctx context.Context, h *store.Host) *HostCheck {
	res := s.probeHost(ctx, h)
	res.Levels = s.hostLevels(ctx, h, res)
	return res
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// hostLevels computes the status levels of a host on its node (§21).
func (s *Server) hostLevels(ctx context.Context, h *store.Host, chk *HostCheck) HostLevels {
	lv := HostLevels{Configured: "no", Listening: "unknown", Reachable: "unknown", Authenticated: "unknown", TrafficVerified: "unknown", Notes: []string{}}
	c, err := s.S.GetCore(ctx, h.CoreID)
	if err != nil || h.NodeID == nil {
		lv.Notes = append(lv.Notes, "host without a core or node")
		return lv
	}
	nodeID := *h.NodeID
	for _, cn := range c.Nodes {
		if cn.NodeID == nodeID {
			lv.Configured = yesNo(cn.Status == "running")
			if cn.Status != "running" {
				lv.Notes = append(lv.Notes, "core on node: "+cn.Status+" "+cn.Error)
			}
		}
	}
	if n, err := s.S.GetNode(ctx, nodeID); err == nil && len(n.Health) > 0 && n.Status == "online" {
		var st contract.Status
		if json.Unmarshal(n.Health, &st) == nil {
			lv.Listening = "no"
			for _, sv := range st.Services {
				for _, id := range sv.CoreIDs {
					if id != c.ID {
						continue
					}
					port := chk.Port
					if port == 0 && h.Port != nil {
						port = int(*h.Port)
					}
					open := len(sv.Ports) == 0 || port == 0
					for _, p := range sv.Ports {
						if strings.HasPrefix(p, strconv.Itoa(port)+"/") {
							open = true
						}
					}
					if sv.Running && open {
						lv.Listening = "yes"
					} else if sv.Error != "" {
						lv.Notes = append(lv.Notes, sv.Name+": "+sv.Error)
					}
				}
			}
		}
	} else {
		lv.Notes = append(lv.Notes, "node offline: listening state unknown")
	}
	switch h.Protocol {
	case contract.ProtoWireGuard, contract.ProtoHysteria2, contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP:
		lv.Notes = append(lv.Notes, "UDP: reachability is proven by a real client (authenticated/traffic levels)")
	default:
		lv.Reachable = yesNo(chk.Reachable)
	}
	proto := c.Protocol
	if proto == contract.ProtoXray {
		proto = h.Protocol // xray sessions and usage carry the inbound protocol (vless, trojan...)
	}
	since := time.Now().Add(-24 * time.Hour).Unix()
	var sess, bytes int64
	s.S.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM conn_sessions WHERE node_id=? AND protocol=? AND rejected=0 AND last_seen>=?`, nodeID, proto, since).Scan(&sess)
	s.S.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(up+down),0) FROM usage_daily WHERE node_id=? AND protocol=? AND day=?`, nodeID, proto, time.Now().Format("2006-01-02")).Scan(&bytes)
	lv.Authenticated, lv.TrafficVerified = yesNo(sess > 0), yesNo(bytes > 0)
	lv.Notes = append(lv.Notes, "authenticated/traffic are per node and protocol ("+proto+"), not per host")
	return lv
}

func (s *Server) probeHost(ctx context.Context, h *store.Host) *HostCheck {
	res := &HostCheck{Address: h.Address, Security: h.Protocol, Issues: []string{}, Resolved: []string{}, NodeIPs: []string{}}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var ib *store.Inbound
	if h.InboundID != nil {
		ib, _ = s.S.GetInbound(ctx, *h.InboundID)
	}
	if ib != nil {
		t := subscription.HostTLSTarget(h, ib)
		res.Port, res.Security, res.SNI, res.Insecure, res.Pinned = t.Port, t.Security, t.SNI, t.Insecure, t.Pinned
	}
	// DNS of the dialed address
	var addrs []net.IP
	if ip := net.ParseIP(h.Address); ip != nil {
		addrs = []net.IP{ip}
	} else if ips, err := net.DefaultResolver.LookupIPAddr(ctx, h.Address); err == nil {
		for _, a := range ips {
			addrs = append(addrs, a.IP)
		}
	} else {
		res.Issues = append(res.Issues, "DNS: "+h.Address+" does not resolve")
	}
	for _, a := range addrs {
		res.Resolved = append(res.Resolved, a.String())
		if isCloudflare(a) {
			res.Cloudflare = true
		}
	}
	// the node's addresses (its public IP, its address, its pool IPs)
	nodeIPs := map[string]bool{}
	if h.NodeID != nil {
		if n, err := s.S.GetNode(ctx, *h.NodeID); err == nil {
			if n.PublicIP != "" {
				nodeIPs[n.PublicIP] = true
			}
			if ip := net.ParseIP(n.Address); ip != nil {
				nodeIPs[ip.String()] = true
			} else if ips, err := net.DefaultResolver.LookupIPAddr(ctx, n.Address); err == nil {
				for _, a := range ips {
					nodeIPs[a.IP.String()] = true
				}
			}
			if pool, err := s.S.ListNodeIPs(ctx, n.ID); err == nil {
				for _, p := range pool {
					nodeIPs[p.PublicIP] = true
				}
			}
		}
	}
	for ip := range nodeIPs {
		res.NodeIPs = append(res.NodeIPs, ip)
	}
	for _, a := range res.Resolved {
		if nodeIPs[a] {
			res.DNSMatch = true
		}
	}
	direct := ib == nil || !(ib.Transport == "ws" || ib.Transport == "grpc")
	if res.Cloudflare {
		if direct {
			res.Issues = append(res.Issues, "Cloudflare proxy (orange cloud) is on for "+h.Address+": this protocol/transport needs a direct connection — set the record to DNS only")
		} else {
			res.Issues = append(res.Issues, "Cloudflare proxy is on: clients see Cloudflare's certificate and only Cloudflare ports work (443, 2053, 2083, 2087, 2096, 8443)")
		}
	} else if len(nodeIPs) > 0 && len(res.Resolved) > 0 && !res.DNSMatch {
		res.Issues = append(res.Issues, "DNS: "+h.Address+" points to "+strings.Join(res.Resolved, ", ")+", not to this node")
	}
	if ib == nil {
		// non-xray: DNS checks only (UDP/IPsec handshakes are tested by the node)
		if h.Protocol == contract.ProtoHysteria2 && res.Cloudflare {
			res.Issues = append(res.Issues, "Hysteria2 (QUIC/UDP) cannot pass the Cloudflare proxy")
		}
		res.OK = len(res.Issues) == 0
		return res
	}
	target := net.JoinHostPort(h.Address, strconv.Itoa(res.Port))
	d := &net.Dialer{Timeout: 6 * time.Second}
	if v, _ := ctx.Value(publicOnlyKey{}).(bool); v {
		d.Control = publicDialControl
	}
	switch res.Security {
	case "tls":
		if res.Insecure && !res.Pinned {
			res.Issues = append(res.Issues, "allowInsecure is on: clients do not verify the certificate and show the config as insecure")
		}
		if res.Pinned {
			res.Issues = append(res.Issues, "self-signed certificate (pinned by hash): clients that ignore the pin show the config as insecure; use Let's Encrypt (ACME) for a verified certificate")
		}
		cfg := &tls.Config{ServerName: res.SNI, NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true}
		conn, err := tls.DialWithDialer(d, "tcp", target, cfg)
		if err != nil {
			res.Issues = append(res.Issues, "TLS handshake to "+target+" failed: "+err.Error())
			break
		}
		res.Reachable = true
		st := conn.ConnectionState()
		conn.Close()
		if len(st.PeerCertificates) == 0 {
			res.Issues = append(res.Issues, "no certificate")
			break
		}
		leaf := st.PeerCertificates[0]
		res.Subject, res.Issuer, res.NotAfter = leaf.Subject.CommonName, leaf.Issuer.CommonName, leaf.NotAfter.Unix()
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: res.SNI, Intermediates: inter}); err != nil {
			if !res.Pinned {
				res.Issues = append(res.Issues, "certificate not valid for "+res.SNI+": "+err.Error()+" (the node serves a self-signed certificate when Let's Encrypt failed: DNS must point to the node, port 80 open)")
			}
		} else {
			res.Verified = true
			if time.Until(leaf.NotAfter) < 10*24*time.Hour {
				res.Issues = append(res.Issues, "certificate expires in less than 10 days")
			}
		}
	default: // reality, none: the port must answer
		conn, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			res.Issues = append(res.Issues, "TCP "+target+": "+err.Error())
			break
		}
		conn.Close()
		res.Reachable = true
		if res.Security == "none" && ib.Protocol != "shadowsocks" {
			res.Issues = append(res.Issues, "no TLS: traffic is not encrypted by TLS (clients show it as insecure)")
		}
	}
	res.OK = len(res.Issues) == 0
	return res
}
